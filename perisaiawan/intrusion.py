import os
import re
import sys
import json
import time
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
TIMEOUT = 300

CONFIG_DIR = Path("/etc/fail2ban/jail.d")
CONFIG_FILE = CONFIG_DIR / "99-perisaiawan.local"
VERIFY_LINK = STATE_DIR / "verify-intrusion"

PACKAGE_COMMAND = [
    "apt-get",
    "--no-install-recommends",
    "--no-remove",
    "install",
    "fail2ban",
    "python3-systemd",
]

HELPER = r'''#!/usr/bin/python3
import os
import sys
import json
import time
import fcntl
import subprocess

from pathlib import Path

folder = Path(__file__).resolve().parent
state = json.loads((folder / "state.json").read_text())

config = Path("/etc/fail2ban/jail.d/99-perisaiawan.local")
link = Path("/var/lib/perisaiawan/verify-intrusion")

with (folder / "transaction.lock").open("a") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)

    if os.geteuid() != 0:
        sys.exit("Root access required.")

    if len(sys.argv) != 2:
        sys.exit("Invalid request.")

    if sys.argv[1] == "rollback":

        if (folder / "committed").exists():
            sys.exit(0)

        if (folder / "rolled_back").exists():
            sys.exit(0)

        subprocess.run(
            ["systemctl", "disable", "--now", "fail2ban.service"],
            check=True,
            timeout=30,
        )

        if config.is_symlink():
            sys.exit("Unexpected configuration link.")

        expected_active = (folder / "active.conf").read_text()
        expected_inactive = (folder / "inactive.conf").read_text()

        if config.read_text() not in (
            expected_active,
            expected_inactive,
        ):
            sys.exit("Unexpected configuration content.")

        config.write_text(expected_inactive)

        (folder / "rolled_back").touch()

        if link.is_symlink():
            if link.resolve() == Path(__file__).resolve():
                link.unlink()

        print("Intrusion protection disabled safely.")

    else:

        connection = sys.argv[1]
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
            sys.exit("Use a new administrator SSH session.")

        subprocess.run(
            ["fail2ban-client", "status", "sshd"],
            check=True,
            timeout=15,
        )

        (folder / "verified").touch()

        print("Administrator session and SSH jail: VERIFIED")
'''


def checked_command(command):
    result = run_command(command)

    if result is None or result.returncode != 0:
        raise RuntimeError(
            f"Command failed: {' '.join(command)}"
        )

    return result.stdout


FAIL2BAN_DIR = Path("/etc/fail2ban")


def root_owned(path):
    return path.stat().st_uid == 0


def fail2ban_installed():
    package = run_command(
        ["dpkg-query", "-W", "-f=${Status}", "fail2ban"]
    )

    return (
        package is not None
        and package.returncode == 0
        and package.stdout.strip() == "install ok installed"
    )


def managed_inactive_configuration(text):
    """Return True if text is exactly PerisaiAwan's disabled SSH jail."""
    match = re.search(r"^port = (\d+)$", text, re.MULTILINE)

    if match is None:
        return False

    port = int(match.group(1))

    return 1 <= port <= 65535 and text == jail_configuration(port, False)


def unmanaged_files(package_files):
    """List files under /etc/fail2ban not owned by the package or us."""
    unknown = []

    for root, directories, files in os.walk(FAIL2BAN_DIR):
        for name in files:
            path = Path(root) / name

            if path == CONFIG_FILE:
                continue

            if str(path) not in package_files:
                unknown.append(path)

    return unknown


def previous_attempt_state():
    """Classify existing Fail2Ban state before deployment.

    Returns "clean" when nothing is installed, or "resume" when the only
    existing state is PerisaiAwan's own disabled configuration left by a
    rolled-back or interrupted attempt (with unmodified package files).
    Raises RuntimeError for anything else, so that third-party Fail2Ban
    installations are never modified.
    """
    if os.path.lexists(VERIFY_LINK):
        raise RuntimeError(
            "Existing intrusion transaction requires review"
        )

    installed = fail2ban_installed()

    if not installed and not os.path.lexists(FAIL2BAN_DIR):
        return "clean"

    if (
        not os.path.lexists(CONFIG_FILE)
        or CONFIG_FILE.is_symlink()
        or not CONFIG_FILE.is_file()
        or not root_owned(CONFIG_FILE)
        or not managed_inactive_configuration(
            CONFIG_FILE.read_text(encoding="utf-8")
        )
    ):
        raise RuntimeError(
            "Existing Fail2Ban installation requires review"
        )

    package_files = set()

    if installed:
        listing = checked_command(["dpkg-query", "-L", "fail2ban"])
        package_files = set(listing.splitlines())

        verify = run_command(["dpkg", "--verify", "fail2ban"])

        if verify is None:
            raise RuntimeError("Fail2Ban package state unavailable")

        # Only configuration matters here; documentation files excluded
        # by minimal images are reported as missing and are ignored.
        modified = [
            line for line in verify.stdout.splitlines()
            if line.split()
            and Path(line.split()[-1]).is_relative_to(FAIL2BAN_DIR)
        ]

        if modified:
            raise RuntimeError(
                "Modified Fail2Ban configuration requires review"
            )

    if unmanaged_files(package_files):
        raise RuntimeError(
            "Existing Fail2Ban configuration requires review"
        )

    service = run_command(
        ["systemctl", "is-active", "fail2ban.service"]
    )

    if service is not None and service.stdout.strip() == "active":
        raise RuntimeError(
            "Fail2Ban is already running and requires review"
        )

    return "resume"


def preflight():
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
            "Run from administrator SSH session using sudo"
        )

    port = int(connection.split()[3])

    if not 1 <= port <= 65535:
        raise RuntimeError("Invalid SSH port")

    firewall = checked_command(["ufw", "status"])

    if "status: active" not in firewall.lower():
        raise RuntimeError("UFW firewall must be active")

    resume = previous_attempt_state() == "resume"

    if resume:
        console.print(
            "Previous PerisaiAwan Fail2Ban attempt detected "
            "(rolled back or interrupted). The managed installation "
            "will be reused.",
            style=GOLD,
        )

    simulation = subprocess.run(
        [
            "apt-get",
            "--simulate",
            *PACKAGE_COMMAND[1:],
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
        env={**os.environ, "LC_ALL": "C"},
    )

    summary = re.search(
        r"0 upgraded, \d+ newly installed, 0 to remove",
        simulation.stdout,
    )

    if summary is None:
        raise RuntimeError(
            "Package upgrades or removals require review"
        )

    console.print(
        f"Package simulation: {summary.group()}",
        style="green",
    )

    return username, connection, port, resume


def jail_configuration(port, enabled):
    status = "true" if enabled else "false"

    return f"""\
# Managed by PerisaiAwan

[sshd]
enabled = {status}
port = {port}
backend = systemd
maxretry = 5
findtime = 10m
bantime = 10m
usedns = no
"""


def show_plan(port):
    console.print(
        "\nINTRUSION PROTECTION PLAN",
        style=f"bold {GOLD}",
    )

    console.print("Service: Fail2Ban")
    console.print(f"Protected service: SSH TCP {port}")
    console.print("Log backend: systemd")
    console.print("Maximum attempts: 5")
    console.print("Find time: 10 minutes")
    console.print("Ban duration: 10 minutes")
    console.print(f"Rollback window: {TIMEOUT} seconds")


def apply_intrusion_protection():
    unit = None
    helper = None
    committed = False
    staged = False

    try:
        identity = preflight()

        if identity is None:
            return False

        username, connection, port, resume = identity

        show_plan(port)

        approval = console.input(
            "\nInstall and configure Fail2Ban? "
            "(yes/y to proceed, no/n or Enter to cancel): "
        ).strip().lower()

        if approval not in ("yes", "y"):
            console.print("Operation cancelled.")
            return CANCELLED

        inactive = jail_configuration(port, False)
        active = jail_configuration(port, True)

        if resume:
            # Verified PerisaiAwan-managed state from a previous attempt.
            CONFIG_DIR.mkdir(parents=True, exist_ok=True)
            CONFIG_FILE.write_text(inactive)

        else:
            CONFIG_DIR.mkdir(parents=True)

            with CONFIG_FILE.open("x") as file:
                file.write(inactive)

        staged = True

        subprocess.run(
            [
                *PACKAGE_COMMAND[:3],
                "-y",
                *PACKAGE_COMMAND[3:],
            ],
            check=True,
            timeout=240,
        )

        checked_command(
            ["systemctl", "stop", "fail2ban.service"]
        )

        ensure_private_directory(STATE_DIR)

        transaction_root = STATE_DIR / "intrusion-transactions"
        ensure_private_directory(transaction_root)

        folder = Path(
            tempfile.mkdtemp(
                prefix="ids-",
                dir=transaction_root,
            )
        )

        deadline = time.monotonic() + TIMEOUT

        (folder / "state.json").write_text(
            json.dumps(
                {
                    "username": username,
                    "connection": connection,
                    "deadline": deadline,
                }
            )
        )

        (folder / "active.conf").write_text(active)
        (folder / "inactive.conf").write_text(inactive)

        helper = folder / "helper.py"
        helper.write_text(HELPER)
        helper.chmod(0o700)

        VERIFY_LINK.symlink_to(helper)

        unit = schedule_rollback(
            [
                "/usr/bin/python3",
                str(helper),
                "rollback",
            ],
            delay_seconds=TIMEOUT,
        )

        console.print(
            "\nAutomatic rollback armed.",
            style="green",
        )

        with (folder / "transaction.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)

            CONFIG_FILE.write_text(active)

            checked_command(["fail2ban-client", "-t"])

            checked_command(
                ["systemctl", "enable", "--now", "fail2ban.service"]
            )

            status = None

            for attempt in range(10):

                result = run_command(
                    ["fail2ban-client", "status", "sshd"]
                )

                if result is not None and result.returncode == 0:
                    status = result.stdout
                    break

                time.sleep(1)

            if status is None:
                raise RuntimeError("SSH jail not verified")

            (folder / "applied").touch()

        console.print(status)

        console.print(
            "\nOpen a NEW administrator SSH session."
        )

        console.print(
            'sudo /var/lib/perisaiawan/verify-intrusion "$SSH_CONNECTION"',
            markup=False,
            soft_wrap=True,
        )

        console.print(
            "\nWaiting for verification. Do not reboot.",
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

                    if (
                        (folder / "rolled_back").exists()
                        or time.monotonic() >= deadline - 5
                    ):
                        break

                    checked_command(
                        ["fail2ban-client", "status", "sshd"]
                    )

                    (folder / "committed").touch()
                    committed = True

                if not cancel_rollback(unit):
                    console.print(
                        "Timer cancellation not confirmed; "
                        "committed marker retained.",
                        style="yellow",
                    )

                if VERIFY_LINK.is_symlink():
                    if VERIFY_LINK.resolve() == helper:
                        VERIFY_LINK.unlink()

                console.print(
                    "\nINTRUSION PROTECTION: PASS",
                    style="bold green",
                )

                return True

            time.sleep(1)

    except (
        OSError,
        ValueError,
        RuntimeError,
        subprocess.SubprocessError,
        KeyboardInterrupt,
    ) as error:

        console.print(
            f"\nDeployment stopped: {error}",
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

            except (
                OSError,
                subprocess.SubprocessError,
            ):

                console.print(
                    "Intrusion rollback not verified.",
                    style="red",
                )

        elif staged and not committed:

            run_command(
                ["systemctl", "disable", "--now", "fail2ban.service"]
            )

            if helper and VERIFY_LINK.is_symlink():
                if VERIFY_LINK.resolve() == helper:
                    VERIFY_LINK.unlink()

            console.print(
                "Fail2Ban is disabled. Run the stage again to "
                "retry; the managed installation will be reused.",
                style="yellow",
            )

    return False


def main():
    if "--apply" in sys.argv:
        return apply_intrusion_protection()

    try:
        identity = preflight()

        if identity is not None:
            username, connection, port, resume = identity

            show_plan(port)

            console.print(
                "\nMode: PREVIEW",
                style=GOLD,
            )

            console.print(
                "No package or configuration changes made."
            )

            return True

    except (
        OSError,
        RuntimeError,
        ValueError,
        subprocess.SubprocessError,
    ) as error:

        console.print(
            f"Preflight blocked: {error}",
            style="red",
        )

    return False


if __name__ == "__main__":
    run_stage(main)
