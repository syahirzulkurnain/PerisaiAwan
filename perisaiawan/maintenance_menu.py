import os
import shutil
import subprocess

from pathlib import Path
from datetime import datetime, timezone

from rich.console import Console
from rich.table import Table
from rich.text import Text

from .vpn_server import SERVICE, DATA_DIR, boot_status
from .vpn_revoke import (
    run,
    require_success,
    CA_FILE,
    SERVER_CRL,
)

from .vpn_server_menu import validate_startup
from .crl_renew import renew_crl

console = Console()

GOLD = "#FFB432"
GREY = "#777777"


def confirm(question):
    answer = console.input(
        f"{question} "
        "(yes/y to proceed, no/n or Enter to cancel): "
    ).strip().lower()

    return answer in ("yes", "y")


def show_system_health():
    console.print(
        "\n[bold #FFB432]SYSTEM HEALTH[/]\n"
    )

    memory = {}

    for line in Path("/proc/meminfo").read_text().splitlines():
        key, value = line.split(":", 1)
        memory[key] = value.strip()

    total = int(memory["MemTotal"].split()[0])
    available = int(memory["MemAvailable"].split()[0])

    used_percent = (total - available) / total * 100

    disk = shutil.disk_usage("/")
    disk_percent = disk.used / disk.total * 100

    uptime = run("uptime", "-p").stdout.strip()

    load = os.getloadavg()

    reboot = Path("/var/run/reboot-required").exists()

    table = Table(header_style=f"bold {GOLD}")

    table.add_column("Parameter")
    table.add_column("Details")

    table.add_row("Uptime", uptime)
    table.add_row("CPU Cores", str(os.cpu_count()))
    table.add_row(
        "Load Average",
        " / ".join(f"{item:.2f}" for item in load)
    )

    table.add_row(
        "Memory Usage",
        f"{used_percent:.1f}%"
    )

    table.add_row(
        "Storage Usage",
        f"{disk_percent:.1f}%"
    )

    table.add_row(
        "Free Storage",
        f"{disk.free / 1024**3:.2f} GiB"
    )

    table.add_row(
        "Reboot Required",
        "[yellow]YES[/]" if reboot else "No flag detected"
    )

    console.print(table)


def apt_command(*arguments):
    result = subprocess.run(
        ["apt-get", *arguments],
        env={**os.environ, "LC_ALL": "C"},
        check=False,
    )

    if result.returncode != 0:
        raise RuntimeError(
            f"APT operation failed: {result.returncode}"
        )


def refresh_packages():
    console.print(
        "\n[bold #FFB432]REFRESH PACKAGE LISTS[/]"
    )

    console.print(
        "Refresh available package information. "
        "No packages will be upgraded."
    )

    if not confirm("Refresh package lists?"):
        console.print("Operation cancelled.")
        return

    apt_command(
        "-o", "APT::Update::Error-Mode=any",
        "update",
    )

    console.print(
        "\nPACKAGE LIST REFRESH: PASS",
        style="green",
    )


def preview_updates():
    console.print(
        "\n[bold #FFB432]SYSTEM UPDATE PREVIEW[/]"
    )

    console.print(
        "Simulation based on cached package information."
    )

    console.print(
        "Refresh package lists for current information.\n"
    )

    apt_command(
        "--simulate",
        "--no-remove",
        "upgrade",
    )

    console.print(
        "\nPreview completed. No packages upgraded.",
        style=GREY,
    )


def apply_updates():
    preview_updates()

    console.print(
        "\nWarning: Package updates may restart services "
        "or interrupt VPN connectivity.",
        style="yellow",
    )

    if not confirm(
        "Have you verified recovery access and a recent backup?"
    ):
        console.print("Update cancelled.")
        return

    if not confirm("Apply system package updates?"):
        console.print("Update cancelled.")
        return

    apt_command(
        "--no-remove",
        "upgrade",
    )

    console.print(
        "\nAPT UPDATE COMPLETED",
        style="green",
    )

    show_system_health()

    console.print(
        "\nVerify SSH access and VPN connectivity."
    )


def certificate_expiry(*command):
    result = require_success(*command)

    text = result.stdout.strip().split("=", 1)[1]

    return datetime.strptime(
        text,
        "%b %d %H:%M:%S %Y %Z",
    ).replace(tzinfo=timezone.utc)


def show_certificate_status():
    console.print(
        "\n[bold #FFB432]VPN CERTIFICATE & CRL STATUS[/]\n"
    )

    checks = [
        (
            "CA Certificate",
            [
                "openssl", "x509",
                "-in", str(CA_FILE),
                "-noout", "-enddate",
            ],
        ),
        (
            "Server Certificate",
            [
                "openssl", "x509",
                "-in", str(DATA_DIR / "server.crt"),
                "-noout", "-enddate",
            ],
        ),
        (
            "Revocation List (CRL)",
            [
                "openssl", "crl",
                "-in", str(SERVER_CRL),
                "-noout", "-nextupdate",
            ],
        ),
    ]

    table = Table(header_style=f"bold {GOLD}")

    table.add_column("Component")
    table.add_column("Expiry (UTC)")
    table.add_column("Days Left")
    table.add_column("Status")

    now = datetime.now(timezone.utc)

    for label, command in checks:
        try:
            expires = certificate_expiry(*command)

            days = (expires - now).days

            if expires <= now:
                status = "[red]EXPIRED[/]"
            elif days <= 30:
                status = "[yellow]REVIEW[/]"
            else:
                status = "[green]VALID[/]"

            table.add_row(
                label,
                expires.strftime("%d %b %Y"),
                str(max(0, days)),
                status,
            )

        except Exception:
            table.add_row(
                label,
                "Unknown",
                "-",
                "[yellow]UNKNOWN[/]",
            )

    console.print(table)

    try:
        validate_startup()

    except Exception as error:
        console.print(
            f"Certificate consistency check: {error}",
            style="yellow",
            markup=False,
        )


def show_boot_status():
    console.print(
        "\n[bold #FFB432]VPN BOOT STARTUP[/]"
    )

    summary, enabled, guarded = boot_status()

    console.print(f"Service: {SERVICE}")
    console.print(f"Boot startup: {summary}")
    console.print(
        "CRL boot guard: "
        + ("Installed (runs before every OpenVPN start)"
           if guarded else "Not installed")
    )

    if not (enabled and guarded):
        console.print(
            "Use Quick Deployment to enable boot startup "
            "with the CRL boot guard.",
            style="yellow",
        )


def show_maintenance_menu():
    if os.geteuid() != 0:
        console.print(
            "Administrator access required.",
            style="red",
        )
        return

    menu = {
        "1": ("View System Health", show_system_health),
        "2": ("Refresh Package Lists", refresh_packages),
        "3": ("Preview System Updates", preview_updates),
        "4": ("Apply System Updates", apply_updates),
        "5": (
            "VPN Certificate & CRL Status",
            show_certificate_status,
        ),
        "6": ("View VPN Boot Startup", show_boot_status),
        "7": ("Renew CRL", renew_crl),
    }

    while True:
        console.clear()

        console.print(
            "\n[bold #FFB432]SYSTEM MAINTENANCE[/]"
        )

        console.print(
            "━" * min(console.width, 60),
            style=GOLD,
        )

        console.print()

        for number, (label, action) in menu.items():
            line = Text()
            line.append(f"[{number}] ", style=GOLD)
            line.append(label)
            console.print(line)

        console.print()
        console.print(
            Text("[0] Back to Main Menu", style=GREY)
        )

        choice = console.input(
            "\n[#FFB432]Select option > [/]"
        ).strip()

        if choice == "0":
            return

        try:
            if choice in menu:
                menu[choice][1]()

            else:
                console.print(
                    "Invalid selection.",
                    style="red",
                )

        except Exception as error:
            console.print(
                f"\nERROR: {error}",
                style="red",
                markup=False,
            )

        console.input("\nPress Enter to continue...")


if __name__ == "__main__":
    try:
        show_maintenance_menu()

    except (KeyboardInterrupt, EOFError):
        console.print("\nSystem Maintenance closed.")