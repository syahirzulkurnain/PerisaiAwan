import os
import re
from datetime import datetime, timezone

from rich.console import Console
from rich.table import Table

from .pki import PKI_DIR, SERVER_NAME
from .vpn_control import connected_users

console = Console()
GOLD = "#FFB432"


def load_vpn_users():
    index_file = PKI_DIR / "index.txt"

    if not index_file.is_file():
        raise RuntimeError("VPN certificate database not found.")

    users = []

    for line in index_file.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue

        fields = line.split("\t")

        if len(fields) != 6:
            raise RuntimeError("Invalid certificate database entry.")

        status, expiry, revoked, serial, filename, subject = fields

        match = re.fullmatch(r"/CN=([A-Za-z0-9_.-]+)", subject)

        if not match:
            raise RuntimeError("Unsupported certificate subject.")

        name = match.group(1)

        if name == SERVER_NAME:
            continue

        if len(expiry) == 13:
            year = int(expiry[:2])
            century = "19" if year >= 50 else "20"
            expiry = century + expiry

        expires = datetime.strptime(
            expiry, "%Y%m%d%H%M%SZ"
        ).replace(tzinfo=timezone.utc)

        if status == "R":
            state = "REVOKED"
        elif status == "E" or expires <= datetime.now(timezone.utc):
            state = "EXPIRED"
        elif status == "V":
            state = "VALID"
        else:
            state = "UNKNOWN"

        users.append({
            "name": name,
            "status": state,
            "expiry": expires.strftime("%Y-%m-%d"),
            "serial": serial,
        })

    return sorted(users, key=lambda user: user["name"])


def show_vpn_users():
    console.print("\n[bold #FFB432]VPN USER MANAGEMENT[/]")
    console.print("Registered VPN Users\n")

    if os.geteuid() != 0:
        console.print("Administrator access required.", style="red")
        return

    try:
        users = load_vpn_users()
    except Exception as error:
        console.print(str(error), style="red", markup=False)
        return

    try:
        online = {
            user["name"] for user in connected_users()
        }
    except Exception:
        online = None

    table = Table(header_style=f"bold {GOLD}")

    table.add_column("Profile")
    table.add_column("Certificate")
    table.add_column("Connection")
    table.add_column("Expiry (UTC)")

    for user in users:
        status = user["status"]

        status_display = {
            "VALID": "[green]VALID[/]",
            "REVOKED": "[red]REVOKED[/]",
            "EXPIRED": "[yellow]EXPIRED[/]",
            "UNKNOWN": "[yellow]UNKNOWN[/]",
        }[status]

        if online is None:
            connection = "[yellow]UNKNOWN[/]"
        elif user["name"] in online:
            connection = "[green]ONLINE[/]"
        else:
            connection = "[dim]OFFLINE[/]"

        table.add_row(
            user["name"],
            status_display,
            connection,
            user["expiry"],
        )

    console.print(table)

    console.print(f"\nTotal certificates: {len(users)}")

    if online is not None:
        console.print(f"Connected profiles: {len(online)}")

    console.print(
        "\nRead-only inspection. No certificates changed.",
        style="dim",
    )


if __name__ == "__main__":
    show_vpn_users()