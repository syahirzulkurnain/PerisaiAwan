import os
import shutil

from rich.console import Console
from rich.table import Table

from .assessment import assess_system, run_command

console = Console()

GOLD = "#FFB432"
GREY = "#777777"
PASS = "[green]PASS[/green]"
FAIL = "[red]FAIL[/red]"


def preflight_checks():
    data = assess_system()

    if data is None:
        return False

    console.print(
        "\nHARDENING PREFLIGHT",
        style=f"bold {GOLD}",
    )

    table = Table(
        header_style=f"bold {GOLD}",
        border_style=GREY,
    )

    table.add_column("Requirement")
    table.add_column("Details")
    table.add_column("Status")

    checks = [
        (
            "Supported OS",
            data["os"],
            data["supported"],
        ),
        (
            "Administrator Access",
            "Root" if data["root"] else "Non-root",
            data["root"],
        ),
        (
            "Sudo Availability",
            "Available" if shutil.which("sudo") else "Missing",
            shutil.which("sudo") is not None,
        ),
        (
            "Systemd Availability",
            "Available" if shutil.which("systemctl") else "Missing",
            shutil.which("systemctl") is not None,
        ),
    ]

    ssh_test = run_command(
        ["/usr/sbin/sshd", "-t"]
    )

    ssh_valid = (
        ssh_test is not None
        and ssh_test.returncode == 0
    )

    checks.append(
        (
            "SSH Configuration",
            "Valid" if ssh_valid else "Not verified",
            ssh_valid,
        )
    )

    for label, details, passed in checks:
        table.add_row(
            label,
            details,
            PASS if passed else FAIL,
        )

    console.print(table)

    if os.environ.get("SSH_CONNECTION"):
        console.print(
            "\nRemote SSH session detected.",
            style=GOLD,
        )
    else:
        console.print(
            "\nConnection type not verified.",
            style=GREY,
        )

    ready = all(check[2] for check in checks)

    if ready:
        console.print(
            "\nTechnical preflight passed.",
            style="green",
        )
    else:
        console.print(
            "\nHardening blocked. Resolve failed checks first.",
            style="red",
        )

    return ready


def show_hardening_plan():
    console.print(
        "\nSERVER SECURITY MANAGEMENT",
        style=f"bold {GOLD}",
    )

    if not preflight_checks():
        return

    console.print(
        "\nRECOMMENDED HARDENING PLAN",
        style=f"bold {GOLD}",
    )

    plan = [
        "Confirm recovery console and snapshot",
        "Back up existing configuration",
        "Set up administrative user",
        "Configure SSH public key authentication",
        "Verify new administrator login and sudo access",
        "Prepare timed rollback",
        "Secure SSH configuration",
        "Configure and verify firewall",
        "Install and configure Fail2Ban",
        "Run post-hardening security assessment",
    ]

    for number, item in enumerate(plan, start=1):
        console.print(
            f"[{GOLD}]{number:02d}[/{GOLD}]  {item}"
        )

    console.print(
        "\nMode: DRY RUN",
        style=f"bold {GOLD}",
    )

    console.print(
        "No packages installed. No configuration changed."
    )

    console.print(
        "\nRecovery access must be verified before "
        "applying changes.",
        style="yellow",
    )


if __name__ == "__main__":
    show_hardening_plan()