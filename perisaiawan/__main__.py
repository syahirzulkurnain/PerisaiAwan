from rich.console import Console
from rich.text import Text
from .assessment import show_assessment

console = Console()

VERSION = "0.1.0"
AUTHOR = "syahirzulkurnain"

GOLD = "#FFB432"
GREY = "#777777"
WHITE = "#F5F5F5"

FONT = {
    "P": ["#### ", "#   #", "#### ", "#    ", "#    "],
    "E": ["#####", "#    ", "#### ", "#    ", "#####"],
    "R": ["#### ", "#   #", "#### ", "#  # ", "#   #"],
    "I": ["#####", "  #  ", "  #  ", "  #  ", "#####"],
    "S": ["#####", "#    ", "#####", "    #", "#####"],
    "A": [" ### ", "#   #", "#####", "#   #", "#   #"],
    "W": ["#   #", "#   #", "# # #", "## ##", "#   #"],
    "N": ["#   #", "##  #", "# # #", "#  ##", "#   #"],
}

SHIELD = [
    "    ###    ",
    "  ##   ##  ",
    " #  ###  # ",
    " # ## ## # ",
    " # ##### # ",
    "  #     #  ",
    "   #####   ",
    "     #     ",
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


def show_banner():
    console.clear()
    console.print()

    if console.width >= 80:
        for row in range(8):
            line = Text()

            line.append(
                block_art(SHIELD[row]) + "  ",
                style=GOLD,
            )

            if row < 5:
                for char in "PERISAI":
                    line.append(
                        block_art(FONT[char][row]) + " ",
                        style=GREY,
                    )

                for char in "AWAN":
                    line.append(
                        block_art(FONT[char][row]) + " ",
                        style=GOLD,
                    )

            elif row == 5:
                line.append(
                    "VPS Security & VPN Management Toolkit",
                    style=WHITE,
                )

            elif row == 6:
                line.append(
                    "Secure. Simple. Yours.",
                    style=WHITE,
                )

            elif row == 7:
                line.append(
                    f"Developed by {AUTHOR} | v{VERSION}",
                    style=GREY,
                )

            console.print(line)

    else:
        console.print(
            f"[{GREY}]PERISAI[/{GREY}]"
            f"[bold {GOLD}]AWAN[/bold {GOLD}]"
        )

        console.print("VPS Security & VPN Management Toolkit")
        console.print("Secure. Simple. Yours.")
        console.print(
            f"Developed by {AUTHOR} | v{VERSION}",
            style=GREY,
        )

    console.print(
        "━" * min(console.width, 78),
        style=GOLD,
    )

    console.print(
        "Development Preview | Read-only Assessment",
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

            if choice == "5":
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

            console.input("\nPress Enter to continue...")

    except (KeyboardInterrupt, EOFError):
        console.print(
            "\nPerisaiAwan closed.",
            style=GOLD,
        )


if __name__ == "__main__":
    main()