import os
import sys
import subprocess

from rich.console import Console
from rich.text import Text

from .stage import EXIT_CANCELLED

console = Console()

GOLD = "#FFB432"
GREY = "#777777"

MODULES = {
    "hardening",
    "administrator",
    "ssh_hardening",
    "firewall",
    "intrusion",
    "assessment",
}


def run_module(module, *arguments):
    if module not in MODULES:
        raise RuntimeError("Unsupported security module.")

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            f"perisaiawan.{module}",
            *arguments,
        ],
        check=False,
    )

    if result.returncode == EXIT_CANCELLED:
        console.print("\nOperation cancelled.", style="yellow")

    elif result.returncode != 0:
        console.print(
            "\nOperation did not complete successfully "
            f"(exit code {result.returncode}).",
            style="red",
        )


def confirm(question):
    answer = console.input(
        f"{question} "
        "(yes/y to proceed, no/n or Enter to cancel): "
    ).strip().lower()

    return answer in ("yes", "y")


def administrator_setup():
    console.print(
        "\n[bold #FFB432]ADMINISTRATOR SETUP[/]"
    )

    console.print(
        "Create an administrative account "
        "with sudo and SSH public key access."
    )

    console.print(
        "\nAn SSH public key is required."
    )

    console.print(
        "Never enter or upload your SSH private key.",
        style="yellow",
    )

    if confirm("Proceed with administrator setup?"):
        run_module("administrator")

    else:
        console.print("Administrator setup cancelled.")


def security_workflow(module, title):
    console.print(
        f"\n[bold #FFB432]{title}[/]"
    )

    console.print("\n[1] Preview Configuration (Recommended)")
    console.print("[2] Apply Configuration")
    console.print("[0] Back")

    choice = console.input(
        "\n[#FFB432]Select option > [/]"
    ).strip()

    if choice == "0":
        return

    if choice == "1":
        run_module(module)
        return

    if choice != "2":
        console.print(
            "Invalid selection.",
            style="red",
        )
        return

    sudo_user = os.environ.get("SUDO_USER")
    ssh_connection = os.environ.get("SSH_CONNECTION")

    if not sudo_user or sudo_user == "root":
        console.print(
            "Apply mode requires a verified non-root "
            "administrator session.",
            style="red",
        )
        return

    if not ssh_connection:
        console.print(
            "SSH session could not be verified. "
            "Launch PerisaiAwan with SSH_CONNECTION preserved.",
            style="red",
        )
        return

    console.print(
        "\nWarning: Applying security configuration "
        "may affect remote access.",
        style="yellow",
    )

    console.print(
        "A recovery method and configuration backup "
        "must be available."
    )

    if not confirm(
        "Have you verified recovery access and backup?"
    ):
        console.print("Operation cancelled.")
        return

    run_module(module, "--apply")


def show_security_menu():
    if os.geteuid() != 0:
        console.print(
            "Administrator access required.",
            style="red",
        )
        return

    menu = {
        "1": "Server Hardening Preflight",
        "2": "Administrator & SSH Public Key Setup",
        "3": "SSH Security Hardening",
        "4": "Firewall Management",
        "5": "Fail2Ban Intrusion Protection",
        "6": "Security Assessment",
    }

    while True:
        console.clear()

        console.print(
            "\n[bold #FFB432]SERVER SECURITY MANAGEMENT[/]"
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
            if choice == "1":
                run_module("hardening")

            elif choice == "2":
                administrator_setup()

            elif choice == "3":
                security_workflow(
                    "ssh_hardening",
                    "SSH SECURITY HARDENING",
                )

            elif choice == "4":
                security_workflow(
                    "firewall",
                    "FIREWALL MANAGEMENT",
                )

            elif choice == "5":
                security_workflow(
                    "intrusion",
                    "FAIL2BAN INTRUSION PROTECTION",
                )

            elif choice == "6":
                run_module("assessment")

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
        show_security_menu()

    except (KeyboardInterrupt, EOFError):
        console.print(
            "\nServer Security Management closed."
        )