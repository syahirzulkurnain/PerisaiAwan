import os
import shlex
import shutil
import tempfile
import stat

from pathlib import Path

from rich.console import Console

from .backup import STATE_DIR, ensure_private_directory
from .rollback import schedule_rollback, cancel_rollback
from .vpn_remove import (
    exported_profiles,
    removal_plan,
    show_remove_preview,
    delete_command,
    BEFORE_RULES,
)
from .vpn_server import (
    SERVICE,
    CONFIG_FILE,
    DATA_DIR,
    VPN_NETWORK,
    BOOT_DROP_IN,
    BOOT_GUARD,
)
from .vpn_users import PROFILE_DIR
from .pki import PKI_DIR
from .vpn_revoke import run, require_success

console = Console()

SYSCTL_FILE = Path("/etc/ufw/sysctl.conf")

UFW_FILES = [
    BEFORE_RULES,
    Path("/etc/ufw/user.rules"),
    Path("/etc/ufw/user6.rules"),
    SYSCTL_FILE,
]

DROP_IN = BOOT_DROP_IN

VPN_DIRECTORIES = [
    DATA_DIR,
    PKI_DIR,
    PROFILE_DIR,
    STATE_DIR / "control-backups",
    STATE_DIR / "revocations",
    STATE_DIR / "crl-renewals",
    STATE_DIR / "network-transactions",
]

FORWARDING_BLOCK = (
    "# PerisaiAwan VPN\n"
    "net/ipv4/ip_forward=1\n"
)


def firewall_rules():
    output = require_success(
        "ufw", "show", "added"
    ).stdout

    return [
        shlex.split(line.strip())
        for line in output.splitlines()
        if line.strip().startswith("ufw ")
    ]


def replace_file(path, content):
    info = path.stat()

    fd, temporary = tempfile.mkstemp(
        prefix=".perisaiawan-",
        dir=path.parent,
    )

    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            file.write(content)
            os.fchmod(file.fileno(), stat.S_IMODE(info.st_mode))
            os.fchown(file.fileno(), info.st_uid, info.st_gid)
            file.flush()
            os.fsync(file.fileno())

        os.replace(temporary, path)

    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def prepare_rollback():
    ensure_private_directory(STATE_DIR)

    folder = Path(
        tempfile.mkdtemp(
            prefix="remove-safety-",
            dir=STATE_DIR,
        )
    )

    for path in UFW_FILES:
        info = path.lstat()

        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != 0
            or info.st_mode & 0o022
        ):
            raise RuntimeError(
                f"Unsafe firewall configuration: {path}"
            )

        shutil.copy2(path, folder / path.name)

    active = run(
        "systemctl", "is-active", SERVICE
    ).stdout.strip()

    enabled = run(
        "systemctl", "is-enabled", SERVICE
    ).stdout.strip()

    if enabled not in ("enabled", "disabled"):
        raise RuntimeError("Unexpected VPN startup state.")

    lines = [
        "#!/bin/sh",
        "set -eu",
        "base=$(dirname \"$0\")",
        "export PATH=/usr/sbin:/usr/bin:/sbin:/bin",
        "for name in before.rules user.rules user6.rules sysctl.conf; do",
        "    tmp=$(mktemp /etc/ufw/.perisaiawan-restore-XXXXXX)",
        "    cp -p \"$base/$name\" \"$tmp\"",
        "    mv -f \"$tmp\" \"/etc/ufw/$name\"",
        "done",
        "ufw reload",
        "sysctl -w net.ipv4.ip_forward=1",
    ]

    if enabled == "enabled":
        lines.append(f"systemctl enable {SERVICE}")

    if active == "active":
        lines.append(f"systemctl start {SERVICE}")

    helper = folder / "rollback.sh"

    helper.write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8",
    )

    helper.chmod(0o700)

    unit = schedule_rollback(
        ["/bin/sh", str(helper)],
        delay_seconds=300,
    )

    return folder, unit


def verify_network_removed(expected_rules):
    if firewall_rules() != expected_rules:
        raise RuntimeError(
            "Remaining firewall rules do not match the plan."
        )

    status = require_success(
        "ufw", "status"
    ).stdout

    if "Status: active" not in status:
        raise RuntimeError("Firewall is not active.")

    nat = require_success(
        "iptables", "-t", "nat", "-S"
    ).stdout

    if any(
        line.startswith("-A ")
        for line in nat.splitlines()
    ):
        raise RuntimeError(
            "Unexpected NAT rules remain."
        )

    forwarding = require_success(
        "sysctl", "-n", "net.ipv4.ip_forward"
    ).stdout.strip()

    if forwarding != "0":
        raise RuntimeError(
            "IPv4 forwarding has not returned to baseline."
        )

    require_success("sshd", "-t")

    require_success(
        "systemctl", "is-active", "fail2ban.service"
    )

    if run(
        "systemctl", "is-active", SERVICE
    ).stdout.strip() != "inactive":
        raise RuntimeError("VPN server is still running.")


def validate_delete_paths():
    for path in VPN_DIRECTORIES:
        if not os.path.lexists(path):
            continue

        info = path.lstat()

        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != 0
            or info.st_mode & 0o022
        ):
            raise RuntimeError(
                f"Unexpected VPN data directory: {path}"
            )

    for path in (CONFIG_FILE, DROP_IN, BOOT_GUARD):
        if not os.path.lexists(path):
            continue

        info = path.lstat()

        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != 0
            or info.st_mode & 0o022
        ):
            raise RuntimeError(
                f"Unexpected VPN configuration: {path}"
            )


def cleanup_management_socket():
    path = Path(
        "/run/openvpn-server/perisaiawan.sock"
    )

    if not os.path.lexists(path):
        return

    info = path.lstat()

    if (
        not stat.S_ISSOCK(info.st_mode)
        or info.st_uid != 0
        or info.st_mode & 0o077
    ):
        raise RuntimeError(
            "Unexpected management socket."
        )

    sockets = require_success(
        "ss", "-xapn"
    ).stdout

    if str(path) in sockets:
        raise RuntimeError(
            "Management socket is still in use."
        )

    path.unlink()

    console.print(
        "Stale management socket: Removed"
    )


def delete_vpn_data():
    validate_delete_paths()

    for path in (CONFIG_FILE, DROP_IN, BOOT_GUARD):
        if path.exists():
            path.unlink()

    try:
        DROP_IN.parent.rmdir()
    except OSError:
        pass  # absent, or holds files PerisaiAwan does not manage

    link = STATE_DIR / "verify-network"

    if link.is_symlink():
        if link.resolve().is_relative_to(
            STATE_DIR / "network-transactions"
        ):
            link.unlink()

    for path in VPN_DIRECTORIES:
        if path.exists():
            shutil.rmtree(path)

    require_success(
        "systemctl", "daemon-reload"
    )


def remove_vpn_server():
    if (
        os.geteuid() != 0
        or not os.environ.get("SSH_CONNECTION")
        or not os.environ.get("SUDO_USER")
        or os.environ.get("SUDO_USER") == "root"
    ):
        raise RuntimeError(
            "Verified remote sudo administrator session required."
        )

    show_remove_preview()

    plan = removal_plan()

    original_rules = firewall_rules()

    expected_rules = [
        rule for rule in original_rules
        if rule not in plan["firewall_rules"]
    ]

    if any(
        rule[1] == "route"
        for rule in expected_rules
    ):
        raise RuntimeError(
            "Other routed firewall rules detected. "
            "Manual removal review required."
        )

    nat = require_success(
        "iptables", "-t", "nat", "-S"
    ).stdout

    nat_rule = (
        f"-A POSTROUTING -s {VPN_NETWORK} "
        f"-o {plan['external']} -j MASQUERADE"
    )

    if [
        line for line in nat.splitlines()
        if line.startswith("-A ")
    ] != [nat_rule]:
        raise RuntimeError(
            "Other NAT rules detected."
        )

    sysctl = SYSCTL_FILE.read_text(
        encoding="utf-8"
    )

    if sysctl.count(FORWARDING_BLOCK) != 1:
        raise RuntimeError(
            "VPN forwarding configuration is ambiguous."
        )

    require_success(
        "systemctl", "is-active", "fail2ban.service"
    )

    validate_delete_paths()

    console.print(
        "\n[bold red]PERMANENT VPN REMOVAL[/]"
    )
    console.print("All managed VPN certificates will be deleted.")
    console.print("All connected VPN users will be disconnected.")
    console.print("IPv4 forwarding will return to disabled.")
    console.print("SSH and firewall protection will be retained.")

    console.print(
        "\nOnly proceed if no other service requires "
        "this VPS to perform IPv4 forwarding.",
        style="yellow",
    )

    confirmation = console.input(
        "\nType REMOVE to confirm permanent VPN removal: "
    ).strip()

    if confirmation != "REMOVE":
        console.print("Removal cancelled.")
        return

    exports = exported_profiles()
    delete_exports = False

    if exports:
        for path in exports:
            console.print(f"  {path}", markup=False)

        answer = console.input(
            f"\nDelete these {len(exports)} exported profile(s) "
            "from the server? (yes/y to delete, no/n or Enter to keep): "
        ).strip().lower()

        delete_exports = answer in ("yes", "y")

    folder, timer = prepare_rollback()

    console.print("\nAutomatic firewall rollback armed.")

    try:
        require_success(
            "systemctl", "stop", SERVICE
        )

        require_success(
            "systemctl", "disable", SERVICE
        )

        if run(
            "systemctl", "is-active", SERVICE
        ).stdout.strip() != "inactive":
            raise RuntimeError(
                "VPN server did not stop."
            )

        cleanup_management_socket()

        for rule in reversed(plan["firewall_rules"]):
            command = delete_command(
                rule,
                dry_run=False,
            )

            command.insert(1, "--force")

            require_success(*command)

        replace_file(
            BEFORE_RULES,
            plan["remaining_rules"],
        )

        replace_file(
            SYSCTL_FILE,
            sysctl.replace(FORWARDING_BLOCK, "", 1),
        )

        require_success("ufw", "reload")

        current_nat = require_success(
            "iptables", "-t", "nat",
            "-S", "POSTROUTING",
        ).stdout

        if nat_rule in current_nat.splitlines():
            require_success(
                "iptables", "-t", "nat", "-D",
                "POSTROUTING", "-s", str(VPN_NETWORK),
                "-o", plan["external"], "-j", "MASQUERADE",
            )

        require_success(
            "sysctl", "-w", "net.ipv4.ip_forward=0"
        )

        verify_network_removed(expected_rules)

        console.print(
            "\nVPN network removal: VERIFIED",
            style="green",
        )

        console.print(
            "Open a NEW SSH connection and verify sudo access."
        )

        console.print(
            "Complete verification within five minutes."
        )

        answer = console.input(
            "\nNew administrator connection verified? "
            "(yes/y to proceed, no/n to roll back): "
        ).strip().lower()

        if answer not in ("yes", "y"):
            console.print(
                "Removal not committed. "
                "Automatic rollback remains armed."
            )
            return

        require_success(
            "systemctl", "is-active", timer + ".timer"
        )

        verify_network_removed(expected_rules)

        if not cancel_rollback(timer):
            raise RuntimeError(
                "Rollback cancellation failed."
            )

        service_state = run(
            "systemctl", "is-active", timer + ".service"
        ).stdout.strip()

        if service_state in (
            "active", "activating", "deactivating"
        ):
            raise RuntimeError(
                "Rollback service is still running."
            )

        verify_network_removed(expected_rules)

    except BaseException:
        console.print(
            "\nRemoval interrupted. "
            "Check the rollback timer and recovery files.",
            style="red",
        )

        console.print(f"Safety files: {folder}")

        raise

    removed_exports = 0

    if delete_exports:
        # Re-check each file against the CA before the PKI is deleted.
        current = set(exported_profiles())

        for path in exports:
            if path in current:
                path.unlink()
                removed_exports += 1

    delete_vpn_data()
    shutil.rmtree(folder)

    console.print(
        "\nVPN SERVER REMOVED: PASS",
        style="bold green",
    )

    console.print("VPN certificates and managed profiles: Deleted")
    console.print("VPN firewall and NAT rules: Removed")
    console.print("Boot startup: Disabled; CRL boot guard removed")

    if exports:
        console.print(
            f"Exported profiles deleted: {removed_exports} "
            f"of {len(exports)}"
        )
    console.print("SSH, UFW and Fail2Ban: Retained")
    console.print("OpenVPN packages: Retained for redeployment")


if __name__ == "__main__":
    try:
        remove_vpn_server()

    except KeyboardInterrupt:
        console.print("\nOperation interrupted.")

    except Exception as error:
        console.print(
            f"ERROR: {error}",
            style="red",
            markup=False,
        )