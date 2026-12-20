import os
import re
import stat
import base64
import hashlib
import subprocess

from pathlib import Path
from rich.console import Console

from .assessment import assess_system

console = Console()

GOLD = "#FFB432"


def validate_public_key(public_key):
    parts = public_key.strip().split(maxsplit=2)

    if len(parts) < 2 or parts[0] != "ssh-ed25519":
        return None

    try:
        raw = base64.b64decode(
            parts[1],
            validate=True,
        )
    except ValueError:
        return None

    header = (
        b"\x00\x00\x00\x0bssh-ed25519"
        b"\x00\x00\x00\x20"
    )

    if not raw.startswith(header):
        return None

    if len(raw) != len(header) + 32:
        return None

    digest = hashlib.sha256(raw).digest()

    fingerprint = (
        base64.b64encode(digest)
        .decode()
        .rstrip("=")
    )

    normalized = f"ssh-ed25519 {parts[1]} perisaiawan"

    return normalized, f"SHA256:{fingerprint}"


def setup_administrator():
    data = assess_system()

    if data is None:
        return False

    if not data["supported"] or not data["root"]:
        console.print(
            "Supported Ubuntu and root access required.",
            style="red",
        )
        return False

    import pwd
    import grp

    console.print(
        "\nSECURE ADMINISTRATOR SETUP",
        style=f"bold {GOLD}",
    )

    console.print(
        "\nCreate an administrator account using an SSH public key."
    )

    username = console.input(
        "\nEnter administrator username "
        "(default: perisaiadmin): "
    ).strip()

    if not username:
        username = "perisaiadmin"

    if (
        not re.fullmatch(
            r"[a-z_][a-z0-9_-]{0,30}",
            username,
        )
        or username == "root"
    ):
        console.print(
            "Invalid administrator username.",
            style="red",
        )
        return False

    try:
        pwd.getpwnam(username)

        console.print(
            "Username already exists. No changes made.",
            style="red",
        )
        return False

    except KeyError:
        pass

    try:
        grp.getgrnam(username)

        console.print(
            "Group already exists. Select another username.",
            style="red",
        )
        return False

    except KeyError:
        pass

    home = Path("/home") / username

    if os.path.lexists(home):
        console.print(
            "Home directory already exists. No changes made.",
            style="red",
        )
        return False

    public_key = console.input(
        "\nPaste your SSH public key "
        "(starts with ssh-ed25519): "
    ).strip()

    key_data = validate_public_key(public_key)

    if key_data is None:
        console.print(
            "Invalid ED25519 public key.",
            style="red",
        )
        return False

    key, fingerprint = key_data

    console.print(
        "\nCONFIGURATION REVIEW",
        style=f"bold {GOLD}",
    )

    console.print(f"Username: {username}")
    console.print("Administrator group: sudo")
    console.print(f"Home directory: {home}")
    console.print(f"SSH fingerprint: {fingerprint}")
    console.print("Existing root access: Retained")

    approval = console.input(
        "\nCreate administrator account? "
        "(yes/y to proceed, no/n or Enter to cancel): "
    ).strip().lower()

    if approval not in ("y", "yes"):
        console.print("Operation cancelled.")
        return False

    try:
        subprocess.run(
            [
                "useradd",
                "--create-home",
                "--home-dir",
                str(home),
                "--user-group",
                "--shell",
                "/bin/bash",
                "--groups",
                "sudo",
                username,
            ],
            check=True,
        )

        account = pwd.getpwnam(username)
        home_info = home.lstat()

        if (
            not stat.S_ISDIR(home_info.st_mode)
            or home_info.st_uid != account.pw_uid
        ):
            raise RuntimeError("Unexpected home directory")

        ssh_directory = home / ".ssh"

        ssh_directory.mkdir(mode=0o700)

        authorized_keys = ssh_directory / "authorized_keys"

        descriptor = os.open(
            authorized_keys,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )

        with os.fdopen(descriptor, "w") as file:
            file.write(key + "\n")

        os.chown(
            authorized_keys,
            account.pw_uid,
            account.pw_gid,
        )

        os.chown(
            ssh_directory,
            account.pw_uid,
            account.pw_gid,
        )

        console.print(
            "\nSet a strong password for administrator sudo access.",
            style=GOLD,
        )

        subprocess.run(
            ["passwd", username],
            check=True,
        )

        console.print(
            "\nAdministrator created successfully.",
            style="green",
        )

        console.print(f"Username: {username}")
        console.print("SSH public key: Configured")
        console.print("Sudo access: Configured")
        console.print("Root access: Retained")

        console.print(
            "\nVerify administrator SSH login and sudo "
            "before applying hardening.",
            style=GOLD,
        )

        return True

    except (
        OSError,
        RuntimeError,
        subprocess.CalledProcessError,
    ):
        console.print(
            "\nAdministrator setup failed.",
            style="red",
        )

        console.print(
            "A partially created account may exist. "
            "Do not proceed with SSH hardening."
        )

        return False


if __name__ == "__main__":
    setup_administrator()