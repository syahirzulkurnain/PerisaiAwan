import os
import pwd
import re
import stat
import time
import subprocess

from pathlib import Path
from datetime import datetime, timezone

from rich.console import Console
from rich.text import Text

from .pki import PKI_DIR
from .vpn_users import PROFILE_DIR, create_vpn_user
from .vpn_lifecycle import show_vpn_users
from .vpn_control import show_connected_users, disconnect_user
from .vpn_revoke import (
    revoke_vpn_user,
    find_user,
    validate_name,
    verify_certificate,
    SERVER_CRL,
    online,
)

console = Console()

GOLD = "#FFB432"
GREY = "#777777"


def confirm(question):
    answer = console.input(
        f"{question} "
        "(yes/y to proceed, no/n or Enter to cancel): "
    ).strip().lower()

    return answer in ("yes", "y")


def fingerprint(path=None, data=None):
    command = [
        "openssl", "x509",
        "-noout", "-fingerprint", "-sha256",
    ]

    if path is not None:
        command.extend(["-in", str(path)])

    result = subprocess.run(
        command,
        input=data,
        capture_output=True,
        check=True,
        timeout=10,
    )

    return result.stdout.strip()


def export_vpn_profile():
    console.print(
        "\n[bold #FFB432]EXPORT VPN PROFILE[/]"
    )

    show_vpn_users()

    name = console.input(
        "\nEnter VPN profile name: "
    ).strip()

    if not validate_name(name):
        raise RuntimeError("Invalid profile name.")

    user = find_user(name)

    if user["status"] != "VALID":
        raise RuntimeError(
            "Only valid VPN profiles can be exported."
        )

    certificate = PKI_DIR / "issued" / f"{name}.crt"

    verify_certificate(
        certificate,
        SERVER_CRL,
    )

    source = PROFILE_DIR / f"{name}.ovpn"

    fd = os.open(
        source,
        os.O_RDONLY | os.O_NOFOLLOW,
    )

    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())

        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != 0
            or info.st_mode & 0o077
        ):
            raise RuntimeError(
                "Stored profile permissions are unsafe."
            )

        data = file.read()

    match = re.search(
        rb"<cert>\s*(.*?)\s*</cert>",
        data,
        re.DOTALL,
    )

    if not match:
        raise RuntimeError(
            "Stored profile certificate not found."
        )

    if fingerprint(data=match.group(1)) != fingerprint(
        path=certificate
    ):
        raise RuntimeError(
            "Stored profile certificate does not match."
        )

    sudo_user = os.environ.get("SUDO_USER")

    if not sudo_user or sudo_user == "root":
        raise RuntimeError(
            "Run PerisaiAwan using sudo "
            "from your administrator account."
        )

    account = pwd.getpwnam(sudo_user)
    home = Path(account.pw_dir)

    timestamp = datetime.now(
        timezone.utc
    ).strftime("%Y%m%d-%H%M%S")

    filename = f"{name}-export-{timestamp}.ovpn"

    console.print(f"\nProfile: {name}")
    console.print(f"Export location: {home / filename}")

    if not confirm("Export VPN profile?"):
        console.print("Export cancelled.")
        return

    home_fd = os.open(
        home,
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
    )

    try:
        home_info = os.fstat(home_fd)

        if (
            home_info.st_uid != account.pw_uid
            or home_info.st_mode & 0o022
        ):
            raise RuntimeError(
                "Administrator home permissions are unsafe."
            )

        output_fd = os.open(
            filename,
            os.O_WRONLY | os.O_CREAT
            | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=home_fd,
        )

        try:
            with os.fdopen(output_fd, "wb") as file:
                file.write(data)
                file.flush()
                os.fsync(file.fileno())

                os.fchown(
                    file.fileno(),
                    account.pw_uid,
                    account.pw_gid,
                )

                os.fchmod(file.fileno(), 0o600)

        except BaseException:
            os.unlink(filename, dir_fd=home_fd)
            raise

    finally:
        os.close(home_fd)

    console.print(
        "\nVPN PROFILE EXPORTED: PASS",
        style="bold green",
    )

    console.print(f"Location: {home / filename}")
    console.print("Do not share this file publicly.")


def disconnect_vpn_user():
    console.print(
        "\n[bold #FFB432]DISCONNECT VPN USER[/]"
    )

    show_connected_users()

    name = console.input(
        "\nEnter VPN profile name: "
    ).strip()

    if not validate_name(name):
        raise RuntimeError("Invalid profile name.")

    if not online(name):
        console.print("User is not connected.")
        return

    console.print(f"\nProfile: {name}")
    console.print("Action: Disconnect current session")
    console.print("Certificate: Unchanged")
    console.print(
        "The VPN client may reconnect automatically.",
        style="yellow",
    )

    if not confirm("Disconnect VPN user?"):
        console.print("Disconnection cancelled.")
        return

    disconnect_user(name)

    for attempt in range(10):
        if not online(name):
            console.print(
                "\nVPN USER DISCONNECTED: PASS",
                style="bold green",
            )
            return

        time.sleep(1)

    console.print(
        "Disconnection could not be confirmed, "
        "or the client has reconnected.",
        style="yellow",
    )


def show_vpn_menu():
    if os.geteuid() != 0:
        console.print(
            "Administrator access required.",
            style="red",
        )
        return

    menu = {
        "1": ("Create VPN User", create_vpn_user),
        "2": ("List All VPN Users", show_vpn_users),
        "3": ("View Connected Users", show_connected_users),
        "4": ("Export VPN Profile", export_vpn_profile),
        "5": ("Disconnect VPN User", disconnect_vpn_user),
        "6": (
            "Revoke VPN User (Delete Access)",
            revoke_vpn_user,
        ),
    }

    while True:
        console.clear()

        console.print(
            "\n[bold #FFB432]VPN USER MANAGEMENT[/]"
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
        console.print(Text("[0] Back to Main Menu", style=GREY))

        choice = console.input(
            "\n[#FFB432]Select option > [/]"
        ).strip()

        if choice == "0":
            return

        if choice not in menu:
            console.print(
                "Invalid selection.",
                style="red",
            )
        else:
            try:
                menu[choice][1]()

            except Exception as error:
                console.print(
                    f"\nERROR: {error}",
                    style="red",
                    markup=False,
                )

        console.input("\nPress Enter to continue...")


if __name__ == "__main__":
    try:
        show_vpn_menu()

    except (KeyboardInterrupt, EOFError):
        console.print("\nVPN User Management closed.")