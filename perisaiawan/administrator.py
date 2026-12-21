import os
import re
import stat
import base64
import hashlib
import json
import subprocess

try:
    import grp
    import pwd
except ImportError:  # pragma: no cover - non-Linux development hosts
    grp = pwd = None

from pathlib import Path
from rich.console import Console

from .stage import CANCELLED, run_stage
from .assessment import assess_system
from .backup import STATE_DIR, ensure_private_directory

console = Console()

GOLD = "#FFB432"

# Ownership record for the administrator account created by PerisaiAwan.
# Only an account recorded here can be resumed or removed by recovery.
ADMIN_RECORD = STATE_DIR / "administrator.json"

HOME_ROOT = Path("/home")

MAX_PASSWORD_ATTEMPTS = 3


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


def path_owner(path):
    return path.lstat().st_uid


def load_record():
    try:
        record = json.loads(ADMIN_RECORD.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None

    if (
        not isinstance(record, dict)
        or not isinstance(record.get("username"), str)
        or not isinstance(record.get("uid"), int)
        or record.get("status") not in ("incomplete", "complete")
    ):
        return None

    return record


def save_record(username, uid, status):
    ensure_private_directory(STATE_DIR)

    temporary = ADMIN_RECORD.with_suffix(".tmp")

    descriptor = os.open(
        temporary,
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
        0o600,
    )

    with os.fdopen(descriptor, "w", encoding="utf-8") as file:
        json.dump(
            {"username": username, "uid": uid, "status": status},
            file,
        )

    os.replace(temporary, ADMIN_RECORD)


def password_status(username):
    """Return the passwd -S status code: P (set), L (locked), NP (none)."""
    result = subprocess.run(
        ["passwd", "-S", username],
        capture_output=True,
        text=True,
        timeout=15,
        env={**os.environ, "LC_ALL": "C"},
    )

    fields = result.stdout.split()

    if result.returncode != 0 or len(fields) < 2:
        return None

    return fields[1]


def set_password(username):
    """Run passwd with a bounded number of attempts.

    The password is entered directly into passwd; PerisaiAwan never reads,
    logs or stores it.
    """
    console.print(
        "\nSet a strong password for administrator sudo access.",
        style=GOLD,
    )

    for attempt in range(1, MAX_PASSWORD_ATTEMPTS + 1):
        result = subprocess.run(["passwd", username], check=False)

        if (
            result.returncode == 0
            and password_status(username) == "P"
        ):
            return True

        console.print(
            f"Password was not set "
            f"(attempt {attempt} of {MAX_PASSWORD_ATTEMPTS}).",
            style="red",
        )

        if attempt == MAX_PASSWORD_ATTEMPTS:
            break

        retry = console.input(
            "Try again? (yes/y to retry, no/n or Enter to stop): "
        ).strip().lower()

        if retry not in ("yes", "y"):
            break

    return False


def report_success(username):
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


def report_incomplete(username):
    console.print(
        f"\nAdministrator password is not set for {username}.",
        style="red",
    )

    console.print(
        "The account is recorded as INCOMPLETE and cannot use sudo. "
        "Run Administrator Setup again to resume password setup "
        "or remove the incomplete account."
    )

    console.print(
        "Do not proceed with SSH hardening. Root access is retained.",
        style="yellow",
    )


def verify_owned_account(record):
    """Confirm the recorded account is the one PerisaiAwan created."""
    username = record["username"]

    try:
        account = pwd.getpwnam(username)
    except KeyError:
        return None

    home = HOME_ROOT / username

    if (
        account.pw_uid != record["uid"]
        or account.pw_uid < 1000
        or username == "root"
        or Path(account.pw_dir) != home
    ):
        return None

    try:
        if (
            not stat.S_ISDIR(home.lstat().st_mode)
            or path_owner(home) != account.pw_uid
        ):
            return None
    except OSError:
        return None

    return account


def account_in_use(account):
    result = subprocess.run(
        ["pgrep", "-u", str(account.pw_uid)],
        capture_output=True,
        text=True,
        timeout=15,
    )

    return result.returncode == 0


def remove_incomplete(record, account):
    username = record["username"]

    if os.environ.get("SUDO_USER") == username:
        console.print(
            "The current session belongs to this account. "
            "Remove it from a root or other administrator session.",
            style="red",
        )
        return False

    if account_in_use(account):
        console.print(
            "Processes are running for this account. "
            "Close its sessions and try again. No changes made.",
            style="red",
        )
        return False

    console.print(
        "\nINCOMPLETE ADMINISTRATOR REMOVAL",
        style=f"bold {GOLD}",
    )

    console.print(f"Username: {username} (UID {account.pw_uid})")
    console.print(f"Home directory: {HOME_ROOT / username} (will be deleted)")
    console.print("Created by: PerisaiAwan (ownership record verified)")
    console.print("Other accounts and root access: Unchanged")

    confirmation = console.input(
        f"\nType {username} to confirm removal "
        "(Enter to cancel): "
    ).strip()

    if confirmation != username:
        console.print("Removal cancelled.")
        return CANCELLED

    subprocess.run(
        ["userdel", "--remove", username],
        check=True,
        timeout=60,
    )

    try:
        pwd.getpwnam(username)
        raise RuntimeError("Account still exists after removal")
    except KeyError:
        pass

    ADMIN_RECORD.unlink()

    console.print(
        f"\nIncomplete administrator removed: {username}",
        style="green",
    )

    console.print(
        "Run Administrator Setup again to create the administrator."
    )

    return True


def recover_incomplete(record):
    username = record["username"]

    account = verify_owned_account(record)

    if account is None:
        console.print(
            f"Administrator record for {username} does not match "
            "the existing system account. Manual review required. "
            "No changes made.",
            style="red",
        )
        return False

    console.print(
        "\nINCOMPLETE ADMINISTRATOR DETECTED",
        style=f"bold {GOLD}",
    )

    console.print(f"Username: {username}")

    if password_status(username) == "P":
        save_record(username, account.pw_uid, "complete")

        console.print(
            "A password is already set. "
            "Administrator recorded as complete."
        )

        report_success(username)
        return True

    console.print("Password: Not set (sudo unavailable)")

    console.print("\n[1] Resume password setup")
    console.print("[2] Remove incomplete account")
    console.print("[0] Cancel")

    choice = console.input("\nSelect option > ").strip()

    try:
        if choice == "1":
            if set_password(username):
                save_record(username, account.pw_uid, "complete")
                report_success(username)
                return True

            report_incomplete(username)
            return False

        if choice == "2":
            return remove_incomplete(record, account)

    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        console.print(
            f"\nAdministrator recovery failed: {error}",
            style="red",
        )
        return False

    console.print("Operation cancelled.")
    return CANCELLED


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

    record = load_record()

    if (
        record is not None
        and record["status"] == "incomplete"
    ):
        return recover_incomplete(record)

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

    home = HOME_ROOT / username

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
        return CANCELLED

    created = False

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

        created = True

        account = pwd.getpwnam(username)

        save_record(username, account.pw_uid, "incomplete")

        if (
            not stat.S_ISDIR(home.lstat().st_mode)
            or path_owner(home) != account.pw_uid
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

        if not set_password(username):
            report_incomplete(username)
            return False

        save_record(username, account.pw_uid, "complete")

        report_success(username)

        return True

    except (
        OSError,
        RuntimeError,
        KeyError,
        subprocess.SubprocessError,
    ) as error:
        console.print(
            f"\nAdministrator setup failed: {error}",
            style="red",
        )

        if created:
            console.print(
                "The account is recorded as INCOMPLETE. "
                "Run Administrator Setup again to resume or remove it. "
                "Do not proceed with SSH hardening."
            )
        else:
            console.print("No account was created.")

        return False


if __name__ == "__main__":
    run_stage(setup_administrator)
