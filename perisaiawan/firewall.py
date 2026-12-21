import os
import sys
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

console = Console()

GOLD = "#FFB432"
TIMEOUT = 300

VERIFY_LINK = STATE_DIR / "verify-firewall"

CONFIG_FILES = [
    "/etc/default/ufw",
    "/etc/ufw/ufw.conf",
    "/etc/ufw/user.rules",
    "/etc/ufw/user6.rules",
]

HELPER = r'''#!/usr/bin/python3
import os
import sys
import json
import time
import stat
import fcntl
import shutil
import tempfile
import subprocess

from pathlib import Path

folder = Path(__file__).resolve().parent
state = json.loads((folder / "state.json").read_text())
link = Path("/var/lib/perisaiawan/verify-firewall")


def remove_link():
    if link.is_symlink() and link.resolve() == Path(__file__).resolve():
        link.unlink()


def restore_firewall():
    if (folder / "committed").exists():
        return

    if (folder / "rolled_back").exists():
        return

    subprocess.run(
        ["ufw", "disable"],
        check=True,
        timeout=20,
    )

    for item in state["files"]:
        path = Path(item["path"])

        if not item["exists"]:
            if os.path.lexists(path):
                if path.is_symlink() or not path.is_file():
                    raise RuntimeError("Unexpected firewall file")

                path.unlink()

            continue

        source = folder / item["backup"]

        descriptor, temporary = tempfile.mkstemp(
            prefix=".perisaiawan-",
            dir=path.parent,
        )

        os.close(descriptor)

        try:
            shutil.copyfile(source, temporary)

            os.chown(
                temporary,
                item["uid"],
                item["gid"],
            )

            os.chmod(temporary, item["mode"])

            os.replace(temporary, path)

        finally:
            Path(temporary).unlink(missing_ok=True)

    result = subprocess.run(
        ["ufw", "status"],
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
        env={**os.environ, "LC_ALL": "C"},
    )

    if "status: inactive" not in result.stdout.lower():
        raise RuntimeError("Firewall rollback not verified")

    (folder / "rolled_back").touch()

    remove_link()

    print("Firewall configuration restored.")


with (folder / "transaction.lock").open("a") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)

    if os.geteuid() != 0:
        sys.exit("Root access required.")

    if len(sys.argv) != 2:
        sys.exit("Invalid verification request.")

    if sys.argv[1] == "rollback":
        try:
            restore_firewall()

        except Exception:
            (folder / "rollback_failed").touch()
            raise

    else:
        connection = sys.argv[1]
        username = os.environ.get("SUDO_USER", "")

        valid = (
            (folder / "applied").exists()
            and not (folder / "committed").exists()
            and not (folder / "rolled_back").exists()
            and username == state["username"]
            and len(connection.split()) == 4
            and connection != state["connection"]
            and time.monotonic() < state["deadline"] - 5
        )

        if not valid:
            sys.exit(
                "Verification rejected. "
                "Use a fresh administrator SSH session."
            )

        (folder / "verified").touch()

        print("New administrator session: VERIFIED")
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

    port = int(connection.split()[3])

    if not 1 <= port <= 65535:
        raise RuntimeError("Invalid SSH port")

    status = checked_command(["ufw", "status"])

    if "status: inactive" not in status.lower():
        raise RuntimeError(
            "Existing active firewall requires manual review"
        )

    rules = checked_command(["ufw", "show", "added"])

    if "(None)" not in rules:
        raise RuntimeError(
            "Existing UFW rules require manual review"
        )

    expected = {
        "-P INPUT ACCEPT",
        "-P FORWARD ACCEPT",
        "-P OUTPUT ACCEPT",
    }

    for command in ("iptables", "ip6tables"):
        output = checked_command([command, "-S"])

        if set(output.splitlines()) != expected:
            raise RuntimeError(
                "Existing packet filter rules detected"
            )

    if checked_command(["nft", "list", "tables"]).strip():
        raise RuntimeError(
            "Existing nftables configuration detected"
        )

    settings = Path("/etc/default/ufw").read_text()

    if "IPV6=yes" not in settings.splitlines():
        raise RuntimeError(
            "IPv6 firewall configuration requires review"
        )

    if os.path.lexists(VERIFY_LINK):
        raise RuntimeError(
            "Previous firewall transaction requires review"
        )

    return username, connection, port


def save_configuration(folder):
    entries = []

    for number, name in enumerate(CONFIG_FILES):
        path = Path(name)

        record = {
            "path": name,
            "exists": os.path.lexists(path),
        }

        if record["exists"]:
            info = path.lstat()

            if not stat.S_ISREG(info.st_mode):
                raise RuntimeError(
                    f"Unexpected configuration file: {name}"
                )

            backup = f"config-{number}"

            shutil.copy2(path, folder / backup)

            record.update(
                {
                    "backup": backup,
                    "mode": stat.S_IMODE(info.st_mode),
                    "uid": info.st_uid,
                    "gid": info.st_gid,
                }
            )

        entries.append(record)

    return entries


def show_plan(port):
    console.print(
        "\nFIREWALL HARDENING PLAN",
        style=f"bold {GOLD}",
    )

    console.print("Current firewall: Inactive")
    console.print("Incoming traffic: Default deny")
    console.print("Outgoing traffic: Default allow")
    console.print("Forwarded traffic: Default deny")
    console.print(f"SSH access: Allow TCP {port}")
    console.print("IPv6 firewall: Enabled in configuration")
    console.print("OpenVPN access: Not opened yet")

    console.print(
        f"\nRollback window: {TIMEOUT} seconds"
    )


def apply_firewall():
    unit = None
    helper = None
    committed = False

    try:
        identity = preflight()

        if identity is None:
            return False

        username, connection, port = identity

        show_plan(port)

        approval = console.input(
            "\nApply firewall configuration? "
            "(yes/y to proceed, no/n or Enter to cancel): "
        ).strip().lower()

        if approval not in ("yes", "y"):
            console.print("Operation cancelled.")
            return CANCELLED

        ensure_private_directory(STATE_DIR)

        transaction_root = STATE_DIR / "fw-transactions"
        ensure_private_directory(transaction_root)

        folder = Path(
            tempfile.mkdtemp(
                prefix="fw-",
                dir=transaction_root,
            )
        )

        backup = save_configuration(folder)
        deadline = time.monotonic() + TIMEOUT

        state = {
            "username": username,
            "connection": connection,
            "deadline": deadline,
            "files": backup,
        }

        (folder / "state.json").write_text(
            json.dumps(state)
        )

        helper = folder / "helper.py"
        helper.write_text(HELPER)
        helper.chmod(0o700)

        VERIFY_LINK.symlink_to(helper)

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

            commands = [
                ["ufw", "default", "deny", "incoming"],
                ["ufw", "default", "allow", "outgoing"],
                ["ufw", "default", "deny", "routed"],
                [
                    "ufw",
                    "allow",
                    f"{port}/tcp",
                    "comment",
                    "PerisaiAwan SSH",
                ],
                ["ufw", "--force", "enable"],
            ]

            for command in commands:
                checked_command(command)

            status = checked_command(
                ["ufw", "status", "verbose"]
            )

            if "status: active" not in status.lower():
                raise RuntimeError("Firewall not active")

            (folder / "applied").touch()

        console.print(status)

        console.print(
            "\nOpen a NEW administrator SSH session."
        )

        console.print(
            'sudo /var/lib/perisaiawan/verify-firewall "$SSH_CONNECTION"',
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

                    status = checked_command(
                        ["ufw", "status"]
                    )

                    if "status: active" not in status.lower():
                        raise RuntimeError("Firewall not active")

                    (folder / "committed").touch()
                    committed = True

                cancelled = cancel_rollback(unit)

                if not cancelled:
                    console.print(
                        "Timer cancellation not confirmed; "
                        "committed marker retained.",
                        style="yellow",
                    )

                if VERIFY_LINK.is_symlink():
                    if VERIFY_LINK.resolve() == helper:
                        VERIFY_LINK.unlink()

                console.print(
                    "\nFIREWALL HARDENING: PASS",
                    style="bold green",
                )

                return True

            time.sleep(1)

    except (
        OSError,
        RuntimeError,
        ValueError,
        KeyboardInterrupt,
    ) as error:

        console.print(
            f"\nFirewall operation stopped: {error}",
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
                    timeout=45,
                    check=True,
                )

                cancel_rollback(unit)

            except (
                OSError,
                subprocess.SubprocessError,
            ):

                console.print(
                    "Rollback not verified.",
                    style="red",
                )

        elif helper and not committed:

            if VERIFY_LINK.is_symlink():
                if VERIFY_LINK.resolve() == helper:
                    VERIFY_LINK.unlink()

    return False


def main():
    if "--apply" in sys.argv:
        return apply_firewall()

    try:
        identity = preflight()

        if identity is not None:
            username, connection, port = identity

            show_plan(port)

            console.print(
                "\nMode: PREVIEW",
                style=GOLD,
            )

            console.print(
                "No firewall configuration changed."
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
