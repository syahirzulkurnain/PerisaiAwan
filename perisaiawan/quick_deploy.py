import os
import sys
import shutil
import subprocess

from pathlib import Path

from rich.console import Console
from rich.table import Table

from .assessment import assess_system
from .backup import calculate_sha256
from .backup_menu import available_backups, read_manifest
from .pki import PKI_DIR, SERVER_NAME
from .vpn_server import (
    SERVICE,
    VPN_PORT,
    VPN_NETWORK,
    CONFIG_FILE,
    DATA_DIR,
)
from .vpn_control import connected_users
from .vpn_lifecycle import load_vpn_users
from .vpn_server_menu import validate_startup
from .vpn_revoke import (
    run,
    verify_certificate,
    SERVER_CRL,
)

console = Console()

GOLD = "#FFB432"

ACTIONS = {
    "backup": ("backup",),
    "administrator": ("administrator",),
    "ssh": ("ssh_hardening", "--apply"),
    "firewall": ("firewall", "--apply"),
    "intrusion": ("intrusion", "--apply"),
    "pki": ("pki",),
    "server": ("vpn_server",),
    "network": ("vpn_network", "--apply"),
    "control": ("vpn_control",),
    "user": ("vpn_users",),
}


def probe(*command):
    try:
        result = run(*command)

        if result.returncode == 0:
            return result.stdout.strip()

    except Exception:
        pass

    return None


def administrator_ready():
    user = os.environ.get("SUDO_USER")

    if (
        not user
        or user == "root"
        or not os.environ.get("SSH_CONNECTION")
    ):
        return False

    groups = probe("id", "-nG", user)

    return bool(groups and "sudo" in groups.split())


def backup_ready():
    try:
        for folder in available_backups():
            metadata = read_manifest(folder)

            archive = folder / "configuration.tar.gz"

            if calculate_sha256(archive) == metadata["sha256"]:
                return True

    except Exception:
        return False

    return False


def deployment_plan():
    stages = []

    def add(name, status, details, action=None):
        stages.append({
            "name": name,
            "status": status,
            "details": details,
            "action": action,
        })

    system = assess_system()

    if (
        not system
        or not system["supported"]
        or not system["root"]
        or not Path("/dev/net/tun").exists()
    ):
        add(
            "VPS Compatibility",
            "REVIEW",
            "Supported Ubuntu, root and TUN required",
        )
        return stages

    add("VPS Compatibility", "READY", "Ubuntu VPS supported")

    if backup_ready():
        add(
            "Configuration Backup",
            "READY",
            "Backup checksum verified",
        )
    else:
        add(
            "Configuration Backup",
            "PENDING",
            "Create configuration backup",
            "backup",
        )

    if administrator_ready():
        add(
            "Administrator Session",
            "READY",
            "Remote sudo administrator detected",
        )
    else:
        add(
            "Administrator Session",
            "PENDING",
            "Set up or reconnect as administrator",
            "administrator",
        )

    ssh = probe("sshd", "-T")

    settings = {}

    if ssh:
        for line in ssh.splitlines():
            if " " in line:
                key, value = line.split(" ", 1)
                settings[key] = value

    ssh_ready = all(
        settings.get(key) == value
        for key, value in {
            "permitrootlogin": "no",
            "passwordauthentication": "no",
            "kbdinteractiveauthentication": "no",
            "pubkeyauthentication": "yes",
            "authenticationmethods": "publickey",
        }.items()
    )

    if ssh_ready:
        add("SSH Hardening", "READY", "Baseline policy detected")

    elif settings:
        add(
            "SSH Hardening",
            "PENDING",
            "SSH security policy requires review",
            "ssh",
        )

    else:
        add("SSH Hardening", "REVIEW", "SSH policy unavailable")

    ufw = probe("ufw", "status", "verbose") or ""

    if (
        "Status: active" in ufw
        and "deny (incoming)" in ufw
        and "PerisaiAwan SSH" in ufw
    ):
        add(
            "Firewall Protection",
            "READY",
            "PerisaiAwan firewall detected",
        )

    elif "Status: inactive" in ufw:
        add(
            "Firewall Protection",
            "PENDING",
            "Enable firewall protection",
            "firewall",
        )

    else:
        add(
            "Firewall Protection",
            "REVIEW",
            "Existing or unknown firewall configuration",
        )

    if (
        probe("systemctl", "is-active", "fail2ban.service")
        == "active"
        and probe("fail2ban-client", "status", "sshd")
    ):
        add(
            "Intrusion Protection",
            "READY",
            "Fail2Ban SSH jail detected",
        )

    elif not shutil.which("fail2ban-client"):
        add(
            "Intrusion Protection",
            "PENDING",
            "Deploy Fail2Ban",
            "intrusion",
        )

    else:
        add(
            "Intrusion Protection",
            "REVIEW",
            "Existing Fail2Ban requires inspection",
        )

    pki_files = [
        PKI_DIR / "ca.crt",
        PKI_DIR / "private" / "ca.key",
        PKI_DIR / "private" / f"{SERVER_NAME}.key",
        PKI_DIR / "issued" / f"{SERVER_NAME}.crt",
        PKI_DIR / "crl.pem",
    ]

    if all(path.is_file() for path in pki_files):
        add("VPN PKI", "READY", "Required PKI files detected")

    elif PKI_DIR.exists():
        add("VPN PKI", "REVIEW", "Partial PKI configuration")

    else:
        add("VPN PKI", "PENDING", "Create VPN PKI", "pki")

    active = probe(
        "systemctl", "is-active", SERVICE
    ) == "active"

    if CONFIG_FILE.is_file() and active:
        try:
            validate_startup()

            add(
                "VPN Server",
                "READY",
                "OpenVPN active; CRL checks passed",
            )

        except Exception:
            add(
                "VPN Server",
                "REVIEW",
                "Certificate or CRL checks failed",
            )

    elif CONFIG_FILE.exists() or DATA_DIR.exists():
        add(
            "VPN Server",
            "REVIEW",
            "Existing deployment requires inspection",
        )

    else:
        add(
            "VPN Server",
            "PENDING",
            "Deploy OpenVPN server",
            "server",
        )

    forwarding = probe(
        "sysctl", "-n", "net.ipv4.ip_forward"
    )

    nat = probe(
        "iptables", "-t", "nat", "-S", "POSTROUTING"
    ) or ""

    vpn_firewall = (
        f"{VPN_PORT}/udp" in ufw
        and "PerisaiAwan VPN" in ufw
    )

    vpn_nat = (
        str(VPN_NETWORK) in nat
        and "MASQUERADE" in nat
    )

    if forwarding == "1" and vpn_firewall and vpn_nat:
        add(
            "VPN Network",
            "READY",
            "Forwarding, firewall and NAT detected",
        )

    elif forwarding == "0" and not vpn_firewall and not vpn_nat:
        add(
            "VPN Network",
            "PENDING",
            "Configure VPN networking",
            "network",
        )

    else:
        add(
            "VPN Network",
            "REVIEW",
            "Partial network configuration detected",
        )

    try:
        users_online = connected_users()

        add(
            "VPN Session Control",
            "READY",
            f"{len(users_online)} connected profile(s)",
        )

    except Exception:
        configuration = ""

        if CONFIG_FILE.is_file():
            configuration = CONFIG_FILE.read_text(
                encoding="utf-8"
            )

        if any(
            line.strip().startswith("management ")
            for line in configuration.splitlines()
        ):
            add(
                "VPN Session Control",
                "REVIEW",
                "Management interface unavailable",
            )
        else:
            add(
                "VPN Session Control",
                "PENDING",
                "Enable local session management",
                "control",
            )

    try:
        users = [
            user for user in load_vpn_users()
            if user["status"] == "VALID"
        ]

        for user in users:
            verify_certificate(
                PKI_DIR / "issued" / f"{user['name']}.crt",
                SERVER_CRL,
            )

        if users:
            add(
                "VPN User Profile",
                "READY",
                f"{len(users)} valid profile(s)",
            )

        else:
            add(
                "VPN User Profile",
                "PENDING",
                "Create first VPN profile",
                "user",
            )

    except Exception:
        if not PKI_DIR.exists():
            add(
                "VPN User Profile",
                "PENDING",
                "VPN PKI required first",
                "user",
            )

        else:
            add(
                "VPN User Profile",
                "REVIEW",
                "Certificate validation unavailable",
            )

    return stages


def show_plan(stages):
    table = Table(
        header_style=f"bold {GOLD}"
    )

    table.add_column("Stage")
    table.add_column("Status")
    table.add_column("Details")

    colours = {
        "READY": "green",
        "PENDING": "yellow",
        "REVIEW": "red",
    }

    for stage in stages:
        status = stage["status"]
        colour = colours[status]

        table.add_row(
            stage["name"],
            f"[{colour}]{status}[/]",
            stage["details"],
        )

    console.print(table)


def quick_deployment():
    while True:
        console.clear()

        console.print(
            "\n[bold #FFB432]QUICK DEPLOYMENT WIZARD[/]"
        )

        console.print(
            "━" * min(console.width, 60),
            style=GOLD,
        )

        stages = deployment_plan()

        show_plan(stages)

        pending = next(
            (
                stage for stage in stages
                if stage["status"] != "READY"
            ),
            None,
        )

        if not pending:
            console.print(
                "\nDeployment baseline detected.",
                style="bold green",
            )

            console.print(
                "No deployment changes required."
            )

            console.print(
                "\nComplete client connectivity "
                "and recovery validation separately."
            )

            console.input("\nPress Enter to return...")
            return

        console.print(
            f"\nNext stage: {pending['name']}"
        )

        if (
            pending["status"] == "REVIEW"
            or not pending["action"]
        ):
            console.print(
                "Manual review required. "
                "No automatic changes will be made.",
                style="yellow",
            )

            console.input("\nPress Enter to return...")
            return

        action = pending["action"]

        if (
            action not in ("backup", "administrator")
            and not administrator_ready()
        ):
            console.print(
                "Reconnect using a verified administrator "
                "SSH session before continuing.",
                style="yellow",
            )

            console.input("\nPress Enter to return...")
            return

        confirmation = console.input(
            "\nProceed with next stage? "
            "(yes/y to proceed, no/n or Enter to cancel): "
        ).strip().lower()

        if confirmation not in ("yes", "y"):
            return

        if action != "backup":
            recovery = console.input(
                "Recovery access and backup verified? "
                "(yes/y to proceed, no/n or Enter to cancel): "
            ).strip().lower()

            if recovery not in ("yes", "y"):
                return

        arguments = ACTIONS[action]

        result = subprocess.run(
            [
                sys.executable,
                "-m",
                f"perisaiawan.{arguments[0]}",
                *arguments[1:],
            ],
            check=False,
        )

        if result.returncode != 0:
            console.print(
                "\nStage did not complete successfully.",
                style="red",
            )

            return

        if action == "administrator":
            console.print(
                "\nReconnect using the administrator's "
                "SSH key and verify sudo access."
            )

            console.print(
                "Launch Quick Deployment again "
                "from the new session."
            )

            console.input("\nPress Enter to return...")
            return

        console.input(
            "\nPress Enter to reassess deployment..."
        )


if __name__ == "__main__":
    try:
        quick_deployment()

    except (KeyboardInterrupt, EOFError):
        console.print("\nQuick Deployment closed.")