import os
import sys

from pathlib import Path
from rich.console import Console
from rich.text import Text
from .assessment import show_assessment

console = Console()

VERSION = "0.1.0-beta"
AUTHOR = "syahirzulkurnain"

GOLD = "#FFB432"
GREY = "#777777"
WHITE = "#F5F5F5"

FONT = {
    "P": ["#### ", "#   #", "#   #", "#### ", "#    ", "#    ", "#    "],
    "E": ["#####", "#    ", "#    ", "#### ", "#    ", "#    ", "#####"],
    "R": ["#### ", "#   #", "#   #", "#### ", "# #  ", "#  # ", "#   #"],
    "I": ["#####", "  #  ", "  #  ", "  #  ", "  #  ", "  #  ", "#####"],
    "S": [" ####", "#    ", "#    ", " ### ", "    #", "    #", "#### "],
    "A": [" ### ", "#   #", "#   #", "#####", "#   #", "#   #", "#   #"],
    "W": ["#   #", "#   #", "#   #", "# # #", "# # #", "## ##", " # # "],
    "N": ["#   #", "##  #", "##  #", "# # #", "#  ##", "#  ##", "#   #"],
}

SHIELD = [
    "#############",
    "#           #",
    "#    ###    #",
    "#  #######  #",
    "# ######### #",
    "#           #",
    " #         # ",
    "  ###   ###  ",
    "     ###     ",
    "      #      ",
]

COMPACT_SHIELD = [
    "#######",
    "# ### #",
    " #   # ",
    "  ###  ",
]

MENU = {
    "1": "Quick Deployment (Recommended)",
    "2": "Server Security Management",
    "3": "VPN Server Management",
    "4": "VPN User Management",
    "5": "Security Assessment",
    "6": "Backup & Restore",
    "7": "System Maintenance",
    "0": "Exit",
}


def block_art(value):
    return value.replace("#", "█")


def supported_server():
    if sys.platform != "linux":
        return False

    try:
        release = {}

        for line in Path("/etc/os-release").read_text().splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                release[key] = value.strip("\"'")

        return (
            release.get("ID") == "ubuntu"
            and release.get("VERSION_ID") == "24.04"
        )

    except OSError:
        return False


def wordmark_line(row):
    line = Text()

    for word, colour in (
        ("PERISAI", GREY),
        ("AWAN", GOLD),
    ):
        if len(line):
            line.append("  ")

        for index, char in enumerate(word):
            if index:
                line.append(" ")

            line.append(
                block_art(FONT[char][row]),
                style=colour,
            )

    return line


def show_banner():
    console.clear()
    console.print()

    artwork = [
        wordmark_line(row)
        for row in range(7)
    ]

    details = [
        Text(
            "VPS Security & VPN Management Toolkit",
            style=WHITE,
        ),
        Text("Secure. Simple. Yours.", style=WHITE),
    ]

    author = Text(
        f"Developed by {AUTHOR} | ",
        style=GREY,
    )

    author.append(f"v{VERSION}", style=GOLD)
    details.append(author)

    width = max(line.cell_len for line in artwork)

    if console.width >= width + 15:

        for row in range(len(SHIELD)):
            line = Text(
                block_art(SHIELD[row]) + "  ",
                style=GOLD,
            )

            if row < len(artwork):
                line.append(artwork[row])

            else:
                line.append(details[row - len(artwork)])

            console.print(line)

    elif console.width >= width:

        for line in artwork:
            console.print(line)

        console.print()

        for row, shield in enumerate(COMPACT_SHIELD):
            line = Text(
                block_art(shield) + "  ",
                style=GOLD,
            )

            if row < len(details):
                line.append(details[row])

            console.print(line)

    else:

        console.print(
            f"[bold {GREY}]PERISAI[/]"
            f"[bold {GOLD}]AWAN[/]"
        )

        for detail in details:
            console.print(detail)

    console.print(
        "━" * min(console.width, 100),
        style=GOLD,
    )

    console.print(
        "Beta Preview | Ubuntu VPS"
        if supported_server()
        else "Beta Preview | Interface Only",
        style=GREY,
    )


def show_menu():
    console.print()

    for number, label in MENU.items():
        console.print(
            f"[{GOLD}][{number}][/{GOLD}] {label}",
            markup=True,
        )

    console.print()


def main():
    try:
        while True:
            show_banner()
            show_menu()

            choice = console.input(
                f"[{GOLD}]Select option > [/{GOLD}]"
            ).strip()

            if choice == "0":
                console.print(
                    "Thank you for using PerisaiAwan.",
                    style=GOLD,
                )
                break

            if choice in ("1", "2", "3", "4", "6", "7"):

                if not supported_server():
                    console.print(
                        "\nServer Management requires "
                        "an Ubuntu 24.04 VPS.",
                        style="yellow",
                    )

                elif os.geteuid() != 0:
                    console.print(
                        "\nAdministrator access required.",
                        style="red",
                    )

                else:
                    if choice == "1":
                        from .quick_deploy import quick_deployment
                        quick_deployment()
                    elif choice == "7":
                        from .maintenance_menu import show_maintenance_menu
                        show_maintenance_menu()
                    elif choice == "6":
                        from .backup_menu import show_backup_menu
                        show_backup_menu()
                    elif choice == "2":
                        from .security_menu import show_security_menu
                        show_security_menu()
                    elif choice == "3":
                        from .vpn_server_menu import show_vpn_server_menu
                        show_vpn_server_menu()
                    else:
                        from .vpn_menu import show_vpn_menu
                        show_vpn_menu()

                    continue

            elif choice == "5":
                show_assessment()

            elif choice in MENU:
                console.print(
                    f"\nSelected: {MENU[choice]}",
                    style=GOLD,
                )

                console.print(
                    "This module is under development."
                )

            else:
                console.print(
                    "Invalid selection. Please try again.",
                    style="red",
                )

            console.input(
                "\nPress Enter to continue..."
            )

    except (KeyboardInterrupt, EOFError):
        console.print(
            "\nPerisaiAwan closed.",
            style=GOLD,
        )


if __name__ == "__main__":
    main()