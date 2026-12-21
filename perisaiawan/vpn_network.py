import os
import re
import json
import time
import stat
import fcntl
import shutil
import tempfile
import subprocess

from pathlib import Path
from rich.console import Console

from .stage import CANCELLED, run_stage
from .assessment import assess_system, run_command
from .backup import STATE_DIR, ensure_private_directory
from .rollback import schedule_rollback, cancel_rollback
from .vpn_server import (
    VPN_NETWORK,
    VPN_PORT,
    VPN_INTERFACE,
    SERVICE,
)

console = Console()

GOLD = "#FFB432"
TIMEOUT = 300

BEFORE_RULES = Path("/etc/ufw/before.rules")
SYSCTL_CONFIG = Path("/etc/ufw/sysctl.conf")
VERIFY_LINK = STATE_DIR / "verify-network"

BACKUP_FILES = [
    BEFORE_RULES,
    SYSCTL_CONFIG,
    Path("/etc/ufw/user.rules"),
    Path("/etc/ufw/user6.rules"),
]

BLOCKED_DESTINATIONS = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
]

HELPER = r'''#!/usr/bin/python3
import os
import sys
import json
import time
import fcntl
import shutil
import tempfile
import subprocess

from pathlib import Path

folder = Path(__file__).resolve().parent
state = json.loads((folder / "state.json").read_text())
link = Path("/var/lib/perisaiawan/verify-network")


def restore_file(item):
    destination = Path(item["path"])
    source = folder / item["backup"]

    descriptor, temporary = tempfile.mkstemp(
        prefix=".perisaiawan-",
        dir=destination.parent,
    )

    os.close(descriptor)

    try:
        shutil.copyfile(source, temporary)
        os.chown(temporary, item["uid"], item["gid"])
        os.chmod(temporary, item["mode"])
        os.replace(temporary, destination)

    finally:
        Path(temporary).unlink(missing_ok=True)


with (folder / "transaction.lock").open("a") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)

    if os.geteuid() != 0:
        sys.exit("Root access required.")

    if len(sys.argv) != 2:
        sys.exit("Invalid request.")

    if sys.argv[1] == "rollback":

        if (folder / "committed").exists():
            sys.exit(0)

        if (folder / "rolled_back").exists():
            sys.exit(0)

        subprocess.run(
            ["sysctl", "-w", "net.ipv4.ip_forward=0"],
            check=True,
        )

        for item in state["files"]:
            restore_file(item)

        subprocess.run(
            ["ufw", "reload"],
            check=True,
            timeout=30,
        )

        nat_rule = state["nat_rule"]

        check = subprocess.run(
            ["iptables", "-t", "nat", "-C", *nat_rule],
            capture_output=True,
        )

        if check.returncode == 0:
            subprocess.run(
                ["iptables", "-t", "nat", "-D", *nat_rule],
                check=True,
            )

        elif check.returncode != 1:
            sys.exit("NAT rollback not verified.")

        subprocess.run(
            ["sysctl", "-w", "net.ipv4.ip_forward=0"],
            check=True,
        )

        (folder / "rolled_back").touch()

        if link.is_symlink() and link.resolve() == Path(__file__).resolve():
            link.unlink()

        print("VPN network rollback completed.")

    else:

        connection = sys.argv[1]

        valid = (
            (folder / "applied").exists()
            and not (folder / "committed").exists()
            and not (folder / "rolled_back").exists()
            and os.environ.get("SUDO_USER") == state["username"]
            and len(connection.split()) == 4
            and connection != state["connection"]
            and time.monotonic() < state["deadline"] - 5
        )

        if not valid:
            sys.exit("Use a new administrator SSH session.")

        (folder / "verified").touch()

        print("Administrator session: VERIFIED")
'''


def checked_command(command):
    result = run_command(command)

    if result is None or result.returncode != 0:
        raise RuntimeError(
            f"Command failed: {' '.join(command)}"
        )

    return result.stdout


def preflight():

    data = assess_system()

    if data is None:
        return None

    if not data["supported"] or not data["root"]:
        raise RuntimeError(
            "Supported Ubuntu and root access required"
        )

    username = os.environ.get("SUDO_USER", "")
    connection = os.environ.get("SSH_CONNECTION", "")

    if (
        not username
        or username == "root"
        or len(connection.split()) != 4
    ):
        raise RuntimeError(
            "Run from administrator SSH session using sudo"
        )

    checked_command(["systemctl", "is-active", SERVICE])

    routes = json.loads(
        checked_command(["ip", "-j", "-4", "route", "show", "default"])
    )

    if len(routes) != 1:
        raise RuntimeError(
            "Multiple or missing default routes require review"
        )

    external = routes[0].get("dev", "")

    if (
        not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", external)
        or external == VPN_INTERFACE
    ):
        raise RuntimeError(
            "External network interface not verified"
        )

    if checked_command(
        ["sysctl", "-n", "net.ipv4.ip_forward"]
    ).strip() != "0":

        raise RuntimeError(
            "Existing IP forwarding configuration requires review"
        )

    if checked_command(
        ["sysctl", "-n", "net.ipv6.conf.all.forwarding"]
    ).strip() != "0":

        raise RuntimeError(
            "Existing IPv6 forwarding configuration requires review"
        )

    nat = set(
        checked_command(
            ["iptables", "-t", "nat", "-S"]
        ).splitlines()
    )

    expected = {
        "-P PREROUTING ACCEPT",
        "-P INPUT ACCEPT",
        "-P OUTPUT ACCEPT",
        "-P POSTROUTING ACCEPT",
    }

    if nat != expected:
        raise RuntimeError("Existing NAT rules require review")

    if "*nat" in BEFORE_RULES.read_text():
        raise RuntimeError(
            "Existing UFW NAT configuration detected"
        )

    status = checked_command(["ufw", "status"])

    if "status: active" not in status.lower():
        raise RuntimeError("UFW must be active")

    rules = checked_command(["ufw", "show", "added"])

    if VPN_INTERFACE in rules or f"{VPN_PORT}/udp" in rules:
        raise RuntimeError(
            "Existing VPN firewall rules detected"
        )

    defaults = Path("/etc/default/ufw").read_text()

    if not re.search(
        r'(?m)^DEFAULT_FORWARD_POLICY=["\']?DROP["\']?\s*$',
        defaults,
    ):
        raise RuntimeError(
            "Default forwarding policy requires review"
        )

    if os.path.lexists(VERIFY_LINK):
        raise RuntimeError(
            "Previous network transaction requires review"
        )

    return username, connection, external


def replace_text(path, content):

    info = path.lstat()

    if not stat.S_ISREG(info.st_mode):
        raise RuntimeError(
            f"Unexpected configuration file: {path}"
        )

    descriptor, temporary = tempfile.mkstemp(
        prefix=".perisaiawan-",
        dir=path.parent,
    )

    try:
        with os.fdopen(descriptor, "w") as file:
            file.write(content)
            file.flush()
            os.fsync(file.fileno())

        os.chown(temporary, info.st_uid, info.st_gid)
        os.chmod(temporary, stat.S_IMODE(info.st_mode))

        os.replace(temporary, path)

    finally:
        Path(temporary).unlink(missing_ok=True)


def backup_configuration(folder):

    entries = []

    for number, path in enumerate(BACKUP_FILES):

        info = path.lstat()

        if not stat.S_ISREG(info.st_mode):
            raise RuntimeError(
                f"Unexpected configuration file: {path}"
            )

        name = f"backup-{number}"

        shutil.copy2(path, folder / name)

        entries.append(
            {
                "path": str(path),
                "backup": name,
                "uid": info.st_uid,
                "gid": info.st_gid,
                "mode": stat.S_IMODE(info.st_mode),
            }
        )

    return entries


def show_plan(external):

    console.print(
        "\nVPN NETWORK INTEGRATION",
        style=f"bold {GOLD}",
    )

    console.print(f"External interface: {external}")
    console.print(f"VPN interface: {VPN_INTERFACE}")
    console.print(f"VPN subnet: {VPN_NETWORK}")
    console.print(f"Inbound VPN port: UDP {VPN_PORT}")
    console.print("IPv4 forwarding: Enable")
    console.print("NAT masquerading: Enable")
    console.print("Default forwarding policy: Deny")
    console.print("Private and link-local destinations: Block")
    console.print(f"Rollback window: {TIMEOUT} seconds")


def deploy_network():

    unit = None
    helper = None
    committed = False

    try:
        identity = preflight()

        if identity is None:
            return False

        username, connection, external = identity

        show_plan(external)

        approval = console.input(
            "\nApply VPN network configuration? "
            "(yes/y to proceed, no/n or Enter to cancel): "
        ).strip().lower()

        if approval not in ("yes", "y"):
            console.print("Operation cancelled.")
            return CANCELLED

        ensure_private_directory(STATE_DIR)

        root = STATE_DIR / "network-transactions"
        ensure_private_directory(root)

        folder = Path(
            tempfile.mkdtemp(
                prefix="vpn-",
                dir=root,
            )
        )

        deadline = time.monotonic() + TIMEOUT

        nat_rule = [
            "POSTROUTING",
            "-s",
            str(VPN_NETWORK),
            "-o",
            external,
            "-j",
            "MASQUERADE",
        ]

        state = {
            "username": username,
            "connection": connection,
            "deadline": deadline,
            "files": backup_configuration(folder),
            "nat_rule": nat_rule,
        }

        (folder / "state.json").write_text(
            json.dumps(state)
        )

        helper = folder / "helper.py"
        helper.write_text(HELPER)
        helper.chmod(0o700)

        VERIFY_LINK.symlink_to(helper)

        nat_block = (
            "\n# PerisaiAwan VPN NAT\n"
            "*nat\n"
            ":POSTROUTING ACCEPT [0:0]\n"
            f"-A POSTROUTING -s {VPN_NETWORK} "
            f"-o {external} -j MASQUERADE\n"
            "COMMIT\n"
        )

        proposed_rules = BEFORE_RULES.read_text() + nat_block

        subprocess.run(
            ["iptables-restore", "--test"],
            input=proposed_rules,
            text=True,
            check=True,
            timeout=20,
        )

        unit = schedule_rollback(
            [
                "/usr/bin/python3",
                str(helper),
                "rollback",
            ],
            delay_seconds=TIMEOUT,
        )

        console.print(
            "\nAutomatic rollback armed.",
            style="green",
        )

        with (folder / "transaction.lock").open("a") as lock:

            fcntl.flock(lock, fcntl.LOCK_EX)

            replace_text(BEFORE_RULES, proposed_rules)

            replace_text(
                SYSCTL_CONFIG,
                SYSCTL_CONFIG.read_text()
                + "\n# PerisaiAwan VPN\n"
                + "net/ipv4/ip_forward=1\n",
            )

            for network in BLOCKED_DESTINATIONS:

                checked_command(
                    [
                        "ufw", "route", "deny",
                        "in", "on", VPN_INTERFACE,
                        "out", "on", external,
                        "from", str(VPN_NETWORK),
                        "to", network,
                    ]
                )

            checked_command(
                [
                    "ufw", "route", "allow",
                    "in", "on", VPN_INTERFACE,
                    "out", "on", external,
                    "from", str(VPN_NETWORK),
                ]
            )

            checked_command(["ufw", "reload"])

            checked_command(
                ["sysctl", "-w", "net.ipv4.ip_forward=1"]
            )

            checked_command(
                [
                    "iptables",
                    "-t", "nat",
                    "-C", *nat_rule,
                ]
            )

            checked_command(
                [
                    "ufw", "allow",
                    "in", "on", external,
                    "to", "any",
                    "port", str(VPN_PORT),
                    "proto", "udp",
                    "comment", "PerisaiAwan VPN",
                ]
            )

            checked_command(
                ["fail2ban-client", "status", "sshd"]
            )

            (folder / "applied").touch()

        console.print(
            checked_command(["ufw", "status", "verbose"])
        )

        console.print(
            "\nOpen a NEW administrator SSH session."
        )

        console.print(
            'sudo /var/lib/perisaiawan/verify-network "$SSH_CONNECTION"',
            markup=False,
            soft_wrap=True,
        )

        console.print(
            "\nWaiting for verification. Do not reboot.",
            style=GOLD,
        )

        while time.monotonic() < deadline - 5:

            if (folder / "rolled_back").exists():
                break

            if (folder / "verified").exists():

                with (folder / "transaction.lock").open(
                    "a"
                ) as lock:

                    fcntl.flock(lock, fcntl.LOCK_EX)

                    if (
                        (folder / "rolled_back").exists()
                        or time.monotonic() >= deadline - 5
                    ):
                        break

                    checked_command(
                        ["iptables", "-t", "nat", "-C", *nat_rule]
                    )

                    (folder / "committed").touch()
                    committed = True

                if not cancel_rollback(unit):
                    console.print(
                        "Timer cancellation not confirmed; "
                        "committed marker retained.",
                        style="yellow",
                    )

                if VERIFY_LINK.is_symlink():
                    if VERIFY_LINK.resolve() == helper:
                        VERIFY_LINK.unlink()

                console.print(
                    "\nVPN NETWORK INTEGRATION: PASS",
                    style="bold green",
                )

                console.print(
                    "Client connectivity test pending."
                )

                return True

            time.sleep(1)

    except (
        OSError,
        RuntimeError,
        ValueError,
        subprocess.SubprocessError,
        KeyboardInterrupt,
    ) as error:

        console.print(
            f"\nNetwork deployment stopped: {error}",
            style="red",
        )

    finally:

        if unit and helper and not committed:

            try:
                subprocess.run(
                    [
                        "/usr/bin/python3",
                        str(helper),
                        "rollback",
                    ],
                    check=True,
                    timeout=60,
                )

                cancel_rollback(unit)

            except (
                OSError,
                subprocess.SubprocessError,
            ):

                console.print(
                    "Network rollback not verified.",
                    style="red",
                )

        elif helper and not committed:

            if VERIFY_LINK.is_symlink():
                if VERIFY_LINK.resolve() == helper:
                    VERIFY_LINK.unlink()

    return False


def main():

    if "--apply" in os.sys.argv:
        return deploy_network()

    try:
        identity = preflight()

        if identity is not None:
            username, connection, external = identity

            show_plan(external)

            console.print(
                "\nMode: PREVIEW",
                style=GOLD,
            )

            console.print(
                "No network configuration changed."
            )

            return True

    except (OSError, RuntimeError, ValueError) as error:

        console.print(
            f"Preflight blocked: {error}",
            style="red",
        )

    return False


if __name__ == "__main__":
    run_stage(main)
