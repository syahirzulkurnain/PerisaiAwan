import os
import re
import stat
import shutil
import socket
import time
import tempfile
import subprocess

from pathlib import Path
from rich.console import Console
from rich.table import Table

from .stage import CANCELLED, run_stage
from .assessment import assess_system, run_command
from .backup import STATE_DIR, ensure_private_directory
from .vpn_server import CONFIG_FILE, SERVICE

console = Console()

GOLD = "#FFB432"

SOCKET_PATH = Path(
    "/run/openvpn-server/perisaiawan.sock"
)

MANAGEMENT_CONFIG = f"""\
# PerisaiAwan local session management
management {SOCKET_PATH} unix
management-client-user root
management-client-group root
"""


def management_command(command):

    if os.geteuid() != 0:
        raise PermissionError("Root access required")

    if command != "status 3":

        if not re.fullmatch(
            r"kill [A-Za-z0-9][A-Za-z0-9_-]{0,30}",
            command,
        ):
            raise ValueError(
                "Unsupported management command"
            )

    info = SOCKET_PATH.lstat()

    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0:
        raise RuntimeError(
            "Management socket ownership not verified"
        )

    os.chmod(SOCKET_PATH, 0o600)

    response = []

    with socket.socket(
        socket.AF_UNIX,
        socket.SOCK_STREAM,
    ) as client:

        client.settimeout(5)
        client.connect(str(SOCKET_PATH))

        client.sendall(
            (command + "\n").encode()
        )

        deadline = time.monotonic() + 10

        with client.makefile("rb") as stream:

            while time.monotonic() < deadline:

                line = stream.readline(65536)

                if not line:
                    break

                line = line.decode(
                    errors="replace"
                ).strip()

                response.append(line)

                if command == "status 3":
                    if line == "END":
                        return response

                elif line.startswith(
                    ("SUCCESS:", "ERROR:")
                ):
                    return response

                if len(response) > 10000:
                    raise RuntimeError(
                        "Management response too large"
                    )

    raise RuntimeError(
        "Management response incomplete"
    )


def connected_users():

    response = management_command("status 3")
    users = []

    for line in response:

        fields = line.split("\t")

        if (
            len(fields) >= 4
            and fields[0] == "CLIENT_LIST"
        ):
            users.append(
                {
                    "name": fields[1],
                    "vpn_ip": fields[3],
                }
            )

    return users


def show_connected_users():

    table = Table(
        title="Connected VPN Users",
        header_style=f"bold {GOLD}",
    )

    table.add_column("Profile")
    table.add_column("VPN IPv4 Address")

    users = connected_users()

    for user in users:

        table.add_row(
            user["name"],
            user["vpn_ip"],
        )

    if users:
        console.print(table)

    else:
        console.print(
            "No VPN users currently connected."
        )

    console.print(
        f"Connected users: {len(users)}",
        style=GOLD,
    )


def disconnect_user(name):

    if not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9_-]{0,30}",
        name,
    ):
        raise ValueError("Invalid profile name")

    return management_command(f"kill {name}")


def replace_configuration(content):

    info = CONFIG_FILE.lstat()

    if not stat.S_ISREG(info.st_mode):
        raise RuntimeError(
            "Unexpected server configuration file"
        )

    descriptor, temporary = tempfile.mkstemp(
        prefix=".perisaiawan-",
        dir=CONFIG_FILE.parent,
    )

    try:

        with os.fdopen(descriptor, "w") as file:
            file.write(content)
            file.flush()
            os.fsync(file.fileno())

        os.chown(temporary, info.st_uid, info.st_gid)
        os.chmod(temporary, stat.S_IMODE(info.st_mode))

        os.replace(temporary, CONFIG_FILE)

    finally:
        Path(temporary).unlink(missing_ok=True)


def enable_session_control():

    original = None
    changed = False

    try:

        data = assess_system()

        if data is None:
            return False

        if not data["supported"] or not data["root"]:
            raise RuntimeError(
                "Supported Ubuntu and root access required"
            )

        result = run_command(
            ["systemctl", "is-active", SERVICE]
        )

        if result is None or result.returncode != 0:
            raise RuntimeError("OpenVPN is not active")

        original = CONFIG_FILE.read_text()

        if re.search(
            r"(?m)^\s*management(?:\s|-)",
            original,
        ):
            raise RuntimeError(
                "Existing management configuration "
                "requires review"
            )

        if os.path.lexists(SOCKET_PATH):
            raise RuntimeError(
                "Existing management socket detected"
            )

        console.print(
            "\nVPN SESSION CONTROL SETUP",
            style=f"bold {GOLD}",
        )

        console.print("Management interface: Local Unix socket")
        console.print("Allowed management user: root")
        console.print("TCP management port: None")
        console.print(
            "\nOpenVPN must restart to enable this function.",
            style="yellow",
        )

        console.print(
            "All existing VPN sessions will be disconnected."
        )

        approval = console.input(
            "\nEnable session control? "
            "(yes/y to proceed, no/n or Enter to cancel): "
        ).strip().lower()

        if approval not in ("yes", "y"):
            console.print("Operation cancelled.")
            return CANCELLED

        ensure_private_directory(STATE_DIR)

        backup_root = STATE_DIR / "control-backups"
        ensure_private_directory(backup_root)

        folder = Path(
            tempfile.mkdtemp(
                prefix="vpn-control-",
                dir=backup_root,
            )
        )

        shutil.copy2(
            CONFIG_FILE,
            folder / "perisaiawan.conf",
        )

        replace_configuration(
            original + "\n" + MANAGEMENT_CONFIG
        )

        changed = True

        subprocess.run(
            ["systemctl", "restart", SERVICE],
            check=True,
            timeout=30,
        )

        deadline = time.monotonic() + 10

        while not SOCKET_PATH.exists():

            if time.monotonic() >= deadline:
                raise RuntimeError(
                    "Management socket not created"
                )

            time.sleep(0.5)

        show_connected_users()

        console.print(
            "\nVPN SESSION CONTROL: PASS",
            style="bold green",
        )

        return True

    except (
        OSError,
        RuntimeError,
        ValueError,
        subprocess.SubprocessError,
        KeyboardInterrupt,
    ) as error:

        console.print(
            f"\nSession control setup stopped: {error}",
            style="red",
        )

        if changed and original is not None:

            try:
                replace_configuration(original)

                subprocess.run(
                    ["systemctl", "restart", SERVICE],
                    check=True,
                    timeout=30,
                )

                console.print(
                    "Original OpenVPN configuration restored.",
                    style="green",
                )

            except Exception:
                console.print(
                    "OpenVPN recovery not verified.",
                    style="red",
                )

        return False


if __name__ == "__main__":
    run_stage(enable_session_control)
