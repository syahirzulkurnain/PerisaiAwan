import os
import re
import shlex
import subprocess

from pathlib import Path

from rich.console import Console
from rich.table import Table

from .vpn_server import (
    SERVICE,
    VPN_INTERFACE,
    VPN_NETWORK,
    VPN_PORT,
    CONFIG_FILE,
    DATA_DIR,
)

from .vpn_control import connected_users
from .vpn_users import certificate_pem, managed_exports
from .pki import PKI_DIR
from .vpn_revoke import run, require_success

console = Console()

GOLD = "#FFB432"

BEFORE_RULES = Path("/etc/ufw/before.rules")

PRIVATE_NETWORKS = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
]


def delete_command(rule, dry_run=True):
    command = ["ufw"]

    if dry_run:
        command.append("--dry-run")

    if rule[1] == "route":
        command.extend(["route", "delete"])
        command.extend(rule[2:])

    else:
        command.append("delete")
        command.extend(rule[1:])

    return command


def removal_plan():
    if not CONFIG_FILE.is_file() or not DATA_DIR.is_dir():
        raise RuntimeError(
            "VPN server deployment not found."
        )

    original = BEFORE_RULES.read_text(
        encoding="utf-8"
    )

    pattern = (
        r"(?m)^# PerisaiAwan VPN NAT\n"
        r"\*nat\n"
        r":POSTROUTING ACCEPT \[0:0\]\n"
        r"-A POSTROUTING -s "
        + re.escape(str(VPN_NETWORK))
        + r" -o ([A-Za-z0-9_.:-]+) -j MASQUERADE\n"
        r"COMMIT\n"
    )

    matches = list(re.finditer(pattern, original))

    if len(matches) != 1:
        raise RuntimeError(
            "VPN NAT block is missing or ambiguous."
        )

    external = matches[0].group(1)

    nat_block = matches[0].group(0)

    subnet = str(VPN_NETWORK)

    expected = []

    for network in PRIVATE_NETWORKS:
        expected.append([
            "ufw", "route", "deny",
            "in", "on", VPN_INTERFACE,
            "out", "on", external,
            "from", subnet,
            "to", network,
        ])

    expected.append([
        "ufw", "route", "allow",
        "in", "on", VPN_INTERFACE,
        "out", "on", external,
        "from", subnet,
    ])

    expected.append([
        "ufw", "allow",
        "in", "on", external,
        "to", "any",
        "port", str(VPN_PORT),
        "proto", "udp",
        "comment", "PerisaiAwan VPN",
    ])

    result = require_success(
        "ufw", "show", "added"
    )

    existing = [
        shlex.split(line.strip())
        for line in result.stdout.splitlines()
        if line.strip().startswith("ufw ")
    ]

    for rule in expected:
        if existing.count(rule) != 1:
            raise RuntimeError(
                "Expected VPN firewall rule "
                "is missing or ambiguous."
            )

    for rule in existing:
        if rule in expected:
            continue

        if (
            VPN_INTERFACE in rule
            or subnet in rule
            or "PerisaiAwan VPN" in rule
            or str(VPN_PORT) in rule
            or f"{VPN_PORT}/udp" in rule
        ):
            raise RuntimeError(
                "Additional VPN-related firewall "
                "rules require manual review."
            )

    nat = require_success(
        "iptables", "-t", "nat",
        "-S", "POSTROUTING",
    ).stdout

    expected_nat = (
        f"-A POSTROUTING -s {subnet} "
        f"-o {external} -j MASQUERADE"
    )

    if nat.splitlines().count(expected_nat) != 1:
        raise RuntimeError(
            "Active VPN NAT rule is not consistent."
        )

    for rule in expected:
        require_success(
            *delete_command(rule, dry_run=True)
        )

    return {
        "external": external,
        "firewall_rules": expected,
        "nat_block": nat_block,
        "remaining_rules": original.replace(
            nat_block, "", 1
        ),
    }


def current_ca_pem():
    ca = PKI_DIR / "ca.crt"

    if not ca.is_file():
        return None

    return certificate_pem(ca)


def exported_profiles():
    """Exported client profiles issued by this deployment's CA."""
    try:
        ca = current_ca_pem()

        if ca is None:
            return []

        return managed_exports(ca)

    except (OSError, subprocess.SubprocessError) as error:
        console.print(
            f"Exported profiles could not be inspected ({error}); "
            "none will be deleted.",
            style="yellow",
            markup=False,
        )
        return []


def show_export_notice(exports):
    if exports:
        console.print(
            "\nExported profiles issued by this deployment:",
            style=GOLD,
        )

        for path in exports:
            console.print(f"  {path}", markup=False)

        console.print(
            "They contain client keys for this VPN. You will be asked "
            "whether to delete them. Other .ovpn files are never touched."
        )

    console.print(
        "Profiles already copied to other devices cannot be removed "
        "from the server. They stop working because the CA is deleted.",
        style="yellow",
    )


def show_remove_preview():
    console.print(
        "\n[bold #FFB432]REMOVE VPN SERVER PREVIEW[/]"
    )

    if os.geteuid() != 0:
        raise RuntimeError("Administrator access required.")

    plan = removal_plan()

    service = run(
        "systemctl", "is-active", SERVICE
    ).stdout.strip()

    try:
        users = str(len(connected_users()))

    except Exception:
        users = "Unknown"

    table = Table(
        header_style=f"bold {GOLD}"
    )

    table.add_column("Component")
    table.add_column("Planned Action")

    table.add_row("OpenVPN", "Stop and disable")
    table.add_row("Current Service State", service.upper())
    table.add_row("Connected Users", users)
    table.add_row(
        "External Interface",
        plan["external"],
    )

    table.add_row(
        "VPN Firewall Rules",
        f"Remove {len(plan['firewall_rules'])} matching rules",
    )

    table.add_row("VPN NAT", "Remove identified NAT block")
    table.add_row("VPN Configuration", "Delete after verification")
    table.add_row("PKI and Client Profiles", "Delete managed data")

    exports = exported_profiles()

    table.add_row(
        "Exported Profiles (home)",
        f"{len(exports)} found: delete after confirmation"
        if exports else "None found",
    )
    table.add_row(
        "Boot Startup",
        "Disable; remove CRL boot guard",
    )
    table.add_row("Global IPv4 Forwarding", "Restore disabled baseline")
    table.add_row("SSH Security", "Retain")
    table.add_row("UFW Firewall", "Retain")
    table.add_row("Fail2Ban", "Retain")

    console.print(table)

    show_export_notice(exports)

    console.print(
        "\nFirewall removal simulation: PASS",
        style="green",
    )

    console.print(
        "REMOVE VPN PREFLIGHT: PASS",
        style="bold green",
    )

    console.print(
        "\nMode: DRY RUN",
        style=GOLD,
    )

    console.print(
        "No configuration or service changed."
    )


if __name__ == "__main__":
    try:
        show_remove_preview()

    except Exception as error:
        console.print(
            f"REMOVE PREFLIGHT BLOCKED: {error}",
            style="red",
            markup=False,
        )