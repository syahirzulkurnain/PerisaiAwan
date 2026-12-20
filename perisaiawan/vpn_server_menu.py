import os
import re

from datetime import datetime, timezone

from rich.console import Console
from rich.table import Table
from rich.text import Text

from .vpn_server import (
    SERVICE,
    VPN_PORT,
    VPN_INTERFACE,
    VPN_NETWORK,
    CONFIG_FILE,
    DATA_DIR,
)

from .vpn_control import connected_users
from .vpn_lifecycle import load_vpn_users
from .vpn_revoke import (
    run,
    require_success,
    CA_FILE,
    PKI_CRL,
    SERVER_CRL,
)

console = Console()

GOLD = "#FFB432"
GREY = "#777777"


def show_server_status():
    console.print(
        "\n[bold #FFB432]VPN SERVER STATUS[/]\n"
    )

    service = run(
        "systemctl", "is-active", SERVICE
    ).stdout.strip() or "unknown"

    startup = run(
        "systemctl", "is-enabled", SERVICE
    ).stdout.strip() or "unknown"

    forwarding = run(
        "sysctl", "-n", "net.ipv4.ip_forward"
    )

    interface = run(
        "ip", "-4", "address", "show",
        "dev", VPN_INTERFACE,
    )

    try:
        users = str(len(connected_users()))

    except Exception:
        users = "Unavailable"

    table = Table(header_style=f"bold {GOLD}")

    table.add_column("Parameter")
    table.add_column("Details")

    table.add_row("Service", "OpenVPN")
    table.add_row(
        "Service Status",
        "[green]ACTIVE[/]"
        if service == "active"
        else service.upper(),
    )

    table.add_row("Boot Startup", startup.upper())
    table.add_row("Protocol", "UDP")
    table.add_row("Configured Port", str(VPN_PORT))
    table.add_row("VPN Network", str(VPN_NETWORK))
    table.add_row("VPN Interface", VPN_INTERFACE)

    table.add_row(
        "Tunnel Interface",
        "Present" if interface.returncode == 0
        else "Not detected",
    )

    table.add_row(
        "IPv4 Forwarding",
        "Enabled"
        if forwarding.returncode == 0
        and forwarding.stdout.strip() == "1"
        else "Disabled or unknown",
    )

    table.add_row("Connected Users", users)

    console.print(table)

    console.print(
        "\nRead-only server status.",
        style=GREY,
    )


def validate_startup():
    if not CONFIG_FILE.is_file():
        raise RuntimeError(
            "VPN server configuration not found."
        )

    configuration = CONFIG_FILE.read_text(
        encoding="utf-8"
    )

    directives = [
        line.split()
        for line in configuration.splitlines()
        if line.strip().startswith("crl-verify ")
    ]

    if directives != [["crl-verify", str(SERVER_CRL)]]:
        raise RuntimeError(
            "Unexpected CRL configuration."
        )

    if PKI_CRL.read_bytes() != SERVER_CRL.read_bytes():
        raise RuntimeError(
            "CRL synchronization required before startup."
        )

    if CA_FILE.read_bytes() != (
        DATA_DIR / "ca.crt"
    ).read_bytes():
        raise RuntimeError(
            "VPN certificate authority mismatch."
        )

    require_success(
        "openssl", "verify",
        "-purpose", "sslserver",
        "-CAfile", str(CA_FILE),
        "-CRLfile", str(SERVER_CRL),
        "-crl_check",
        str(DATA_DIR / "server.crt"),
    )

    crl = require_success(
        "openssl", "crl",
        "-in", str(SERVER_CRL),
        "-noout", "-text",
    )

    revoked_serials = {
        int(value.replace(":", ""), 16)
        for value in re.findall(
            r"Serial Number:\s*([0-9A-Fa-f:]+)",
            crl.stdout,
        )
    }

    today = datetime.now(timezone.utc).date().isoformat()

    for user in load_vpn_users():
        if (
            user["status"] == "REVOKED"
            and user["expiry"] >= today
        ):
            if int(user["serial"], 16) not in revoked_serials:
                raise RuntimeError(
                    "A revoked certificate is missing "
                    "from the deployed CRL."
                )

    console.print(
        "Certificate and CRL startup checks: PASS",
        style="green",
    )


def manage_service(action):
    if action not in ("start", "stop", "restart"):
        raise RuntimeError("Unsupported service action.")

    console.print(
        f"\n[bold #FFB432]{action.upper()} VPN SERVER[/]"
    )

    if action in ("stop", "restart"):
        console.print(
            "Warning: Active VPN sessions may be disconnected.",
            style="yellow",
        )

        console.print(
            "Ensure direct SSH or recovery access is available.",
            style="yellow",
        )

    if action in ("start", "restart"):
        validate_startup()

    answer = console.input(
        f"\n{action.capitalize()} VPN server? "
        "(yes/y to proceed, no/n or Enter to cancel): "
    ).strip().lower()

    if answer not in ("yes", "y"):
        console.print("Operation cancelled.")
        return

    if action == "stop":
        require_success(
            "systemctl", "stop", SERVICE
        )

        status = run(
            "systemctl", "is-active", SERVICE
        ).stdout.strip()

        if status != "inactive":
            raise RuntimeError(
                f"Unexpected service state: {status}"
            )

    else:
        try:
            require_success(
                "systemctl", action, SERVICE
            )

            require_success(
                "systemctl", "is-active", SERVICE
            )

            require_success(
                "ip", "-4", "address",
                "show", "dev", VPN_INTERFACE,
            )

            connected_users()

        except BaseException:
            console.print(
                "Startup verification failed. "
                "Attempting to stop VPN service.",
                style="red",
            )

            require_success(
                "systemctl", "stop", SERVICE
            )

            raise

    console.print(
        f"\nVPN SERVER {action.upper()}: PASS",
        style="bold green",
    )

    show_server_status()


def show_vpn_server_menu():
    if os.geteuid() != 0:
        console.print(
            "Administrator access required.",
            style="red",
        )
        return

    menu = {
        "1": "Deploy VPN Server",
        "2": "View VPN Server Status",
        "3": "Start VPN Server",
        "4": "Stop VPN Server",
        "5": "Restart VPN Server",
        "6": "Remove VPN Server",
    }

    while True:
        console.clear()

        console.print(
            "\n[bold #FFB432]VPN SERVER MANAGEMENT[/]"
        )

        console.print(
            "━" * min(console.width, 60),
            style=GOLD,
        )

        console.print()

        for number, label in menu.items():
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
            if choice == "2":
                show_server_status()

            elif choice == "3":
                manage_service("start")

            elif choice == "4":
                manage_service("stop")

            elif choice == "5":
                manage_service("restart")

            elif choice == "1":
                from .quick_deploy import quick_deployment

                quick_deployment()

            elif choice == "6":
                from .vpn_remove_apply import remove_vpn_server

                remove_vpn_server()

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
        show_vpn_server_menu()

    except (KeyboardInterrupt, EOFError):
        console.print("\nVPN Server Management closed.")