import os
import re
import sys
import json
import time
import stat
import fcntl
import tempfile
import subprocess

from pathlib import Path
from rich.console import Console

from .stage import CANCELLED, run_stage
from .assessment import assess_system, run_command
from .backup import STATE_DIR, ensure_private_directory
from .rollback import schedule_rollback, cancel_rollback

console = Console()

GOLD = "#FFB432"

CONFIG_DIR = Path("/etc/ssh/sshd_config.d")
DROP_IN = CONFIG_DIR / "00-perisaiawan.conf"

TIMEOUT = 300

POLICY = """\
# Managed by PerisaiAwan
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
"""

EXPECTED = {
    "permitrootlogin": "no",
    "passwordauthentication": "no",
    "kbdinteractiveauthentication": "no",
    "pubkeyauthentication": "yes",
    "authenticationmethods": "publickey",
}

HELPER = r'''
import os
import sys
import json
import time
import fcntl
import subprocess

from pathlib import Path

folder = Path(__file__).resolve().parent
state = json.loads((folder / "state.json").read_text())
config = Path("/etc/ssh/sshd_config.d/00-perisaiawan.conf")

with (folder / "transaction.lock").open("a") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)

    if os.geteuid() != 0:
        sys.exit("Root access required.")

    if sys.argv[1] == "verify":
        connection = os.environ.get("SSH_CONNECTION", "")
        username = os.environ.get("SUDO_USER", "")

        valid = (
            (folder / "applied").exists()
            and not (folder / "committed").exists()
            and not (folder / "rolled_back").exists()
            and username == state["username"]
            and len(connection.split()) == 4
            and connection != state["connection"]
            and time.monotonic() < state["deadline"] - 5
        )

        if not valid:
            sys.exit(
                "Verification rejected. "
                "Use a new administrator SSH session."
            )

        (folder / "verified").write_text(username)

        print("New administrator session: VERIFIED")

    elif sys.argv[1] == "rollback":

        if (folder / "committed").exists():
            sys.exit(0)

        if (folder / "rolled_back").exists():
            sys.exit(0)

        try:
            if os.path.lexists(config):
                expected = (folder / "policy.conf").read_bytes()

                if config.is_symlink():
                    raise RuntimeError("Unexpected configuration link")

                if config.read_bytes() != expected:
                    raise RuntimeError("Configuration mismatch")

                config.unlink()

            subprocess.run(
                ["/usr/sbin/sshd", "-t"],
                check=True,
                timeout=20,
            )

            subprocess.run(
                ["systemctl", "reload", "ssh.service"],
                check=True,
                timeout=20,
            )

            (folder / "rolled_back").touch()

            print("SSH rollback completed.")

        except Exception:
            (folder / "rollback_failed").touch()
            raise
'''


def checked_command(command):
    result = run_command(command)

    if result is None or result.returncode != 0:
        raise RuntimeError(f"Command failed: {command[0]}")

    return result.stdout


def read_ssh_settings():
    output = checked_command(
        ["/usr/sbin/sshd", "-T"]
    )

    settings = {}

    for line in output.splitlines():
        parts = line.split(maxsplit=1)

        if len(parts) == 2:
            settings[parts[0]] = parts[1]

    return settings


def validate_policy():
    checked_command(["/usr/sbin/sshd", "-t"])

    settings = read_ssh_settings()

    for key, expected in EXPECTED.items():
        if settings.get(key) != expected:
            raise RuntimeError(
                f"Effective SSH setting mismatch: {key}"
            )


def check_prerequisites():
    data = assess_system()

    if data is None:
        return None

    if not data["supported"] or not data["root"]:
        raise RuntimeError(
            "Supported Ubuntu and root access required"
        )

    username = os.environ.get("SUDO_USER", "")
    connection = os.environ.get("SSH_CONNECTION", "")

    if (
        not username
        or username == "root"
        or len(connection.split()) != 4
    ):
        raise RuntimeError(
            "Run from the administrator SSH session using sudo"
        )

    info = CONFIG_DIR.lstat()

    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != 0
        or info.st_mode & 0o022
    ):
        raise RuntimeError("Unsafe SSH configuration directory")

    if os.path.lexists(DROP_IN):
        raise RuntimeError(
            "PerisaiAwan configuration already exists"
        )

    files = [
        Path("/etc/ssh/sshd_config"),
        *CONFIG_DIR.glob("*.conf"),
    ]

    for path in files:
        for line in path.read_text().splitlines():
            if re.match(r"^\s*Match\s+", line, re.IGNORECASE):
                raise RuntimeError(
                    "Custom SSH Match rules require manual review"
                )

    checked_command(["/usr/sbin/sshd", "-t"])

    checked_command(
        ["systemctl", "is-active", "ssh.service"]
    )

    return username, connection


def install_policy():
    descriptor, temporary = tempfile.mkstemp(
        prefix=".perisaiawan-",
        dir=CONFIG_DIR,
    )

    try:
        with os.fdopen(descriptor, "w") as file:
            file.write(POLICY)
            file.flush()
            os.fsync(file.fileno())

        os.chmod(temporary, 0o644)

        os.link(temporary, DROP_IN)

    finally:
        Path(temporary).unlink(missing_ok=True)


def show_preview():
    console.print(
        "\nSSH HARDENING PLAN",
        style=f"bold {GOLD}",
    )

    settings = read_ssh_settings()

    for name, expected in EXPECTED.items():
        current = settings.get(name, "Unknown")

        console.print(
            f"{name}: {current} -> {expected}"
        )

    console.print(
        f"\nRollback window: {TIMEOUT} seconds"
    )

    console.print(
        "SSH port will not be changed."
    )


def apply_hardening():
    unit = None
    folder = None
    helper = None
    committed = False

    try:
        identity = check_prerequisites()

        if identity is None:
            return False

        username, connection = identity

        show_preview()

        approval = console.input(
            "\nApply SSH hardening? "
            "(yes/y to proceed, no/n or Enter to cancel): "
        ).strip().lower()

        if approval not in ("yes", "y"):
            console.print("Operation cancelled.")
            return CANCELLED

        ensure_private_directory(STATE_DIR)

        transaction_root = STATE_DIR / "ssh-transactions"
        ensure_private_directory(transaction_root)

        folder = Path(
            tempfile.mkdtemp(
                prefix="ssh-",
                dir=transaction_root,
            )
        )

        deadline = time.monotonic() + TIMEOUT

        metadata = {
            "username": username,
            "connection": connection,
            "deadline": deadline,
        }

        (folder / "state.json").write_text(
            json.dumps(metadata)
        )

        (folder / "policy.conf").write_text(POLICY)

        helper = folder / "helper.py"
        helper.write_text(HELPER)
        helper.chmod(0o600)

        unit = schedule_rollback(
            [
                "/usr/bin/python3",
                str(helper),
                "rollback",
            ],
            delay_seconds=TIMEOUT,
        )

        console.print(
            "Automatic rollback armed.",
            style="green",
        )

        with (folder / "transaction.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)

            install_policy()
            validate_policy()

            checked_command(
                ["systemctl", "reload", "ssh.service"]
            )

            (folder / "applied").touch()

        console.print(
            "\nSSH policy applied temporarily.",
            style=GOLD,
        )

        console.print(
            "Open a NEW administrator SSH connection."
        )

        console.print(
            "Run this command in the new connection:"
        )

        console.print(
            "sudo --preserve-env=SSH_CONNECTION "
            f"/usr/bin/python3 {helper} verify",
            markup=False,
            soft_wrap=True,
        )

        console.print(
            "\nWaiting for verification. "
            "Do not reboot the VPS.",
            style=GOLD,
        )

        while time.monotonic() < deadline - 5:

            if (folder / "rolled_back").exists():
                break

            if (folder / "verified").exists():

                with (folder / "transaction.lock").open(
                    "a"
                ) as lock:

                    fcntl.flock(lock, fcntl.LOCK_EX)

                    if (folder / "rolled_back").exists():
                        break

                    if time.monotonic() >= deadline - 5:
                        break

                    validate_policy()

                    if time.monotonic() >= deadline - 5:
                        break

                    (folder / "committed").touch()
                    committed = True

                cancelled = cancel_rollback(unit)

                if not cancelled:
                    console.print(
                        "Timer cancellation not confirmed; "
                        "committed marker retained.",
                        style="yellow",
                    )

                console.print(
                    "\nSSH HARDENING: PASS",
                    style="bold green",
                )

                console.print(
                    "Administrator session verified."
                )

                return True

            time.sleep(1)

        console.print(
            "\nVerification window expired.",
            style="yellow",
        )

    except (
        OSError,
        RuntimeError,
        ValueError,
        KeyboardInterrupt,
    ) as error:

        console.print(
            f"\nHardening stopped: {error}",
            style="red",
        )

    finally:

        if unit and helper and not committed:

            try:
                subprocess.run(
                    [
                        "/usr/bin/python3",
                        str(helper),
                        "rollback",
                    ],
                    check=True,
                    timeout=45,
                )

                cancel_rollback(unit)

                console.print(
                    "Original SSH configuration restored.",
                    style="green",
                )

            except (
                OSError,
                subprocess.SubprocessError,
            ):
                console.print(
                    "Rollback not verified. "
                    "Use recovery access if required.",
                    style="red",
                )

    return False


def main():
    if "--apply" in sys.argv:
        return apply_hardening()

    try:
        identity = check_prerequisites()

        if identity is not None:
            show_preview()

            console.print(
                "\nMode: PREVIEW",
                style=GOLD,
            )

            console.print(
                "No SSH configuration changed."
            )

            return True

    except (OSError, RuntimeError, ValueError) as error:
        console.print(
            f"Preflight blocked: {error}",
            style="red",
        )

    return False


if __name__ == "__main__":
    run_stage(main)
