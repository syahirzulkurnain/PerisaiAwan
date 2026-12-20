import time
import uuid
import tempfile

from pathlib import Path
from rich.console import Console

from .assessment import assess_system, run_command
from .backup import STATE_DIR, ensure_private_directory

console = Console()

GOLD = "#FFB432"


def schedule_rollback(command, delay_seconds=300):
    if not 5 <= delay_seconds <= 900:
        raise ValueError("Invalid rollback delay")

    unit = f"perisaiawan-rollback-{uuid.uuid4().hex[:12]}"

    result = run_command(
        [
            "systemd-run",
            f"--unit={unit}",
            f"--on-active={delay_seconds}s",
            "--timer-property=AccuracySec=1s",
            "--property=Type=oneshot",
            "--",
            *command,
        ]
    )

    if result is None or result.returncode != 0:
        raise RuntimeError("Unable to schedule rollback")

    status = run_command(
        ["systemctl", "is-active", f"{unit}.timer"]
    )

    if (
        status is None
        or status.returncode != 0
        or status.stdout.strip() != "active"
    ):
        raise RuntimeError("Rollback timer not verified")

    return unit


def cancel_rollback(unit):
    result = run_command(
        ["systemctl", "stop", f"{unit}.timer"]
    )

    if result is None or result.returncode != 0:
        return False

    status = run_command(
        ["systemctl", "is-active", f"{unit}.timer"]
    )

    return (
        status is not None
        and status.stdout.strip() in ("inactive", "unknown")
    )


def wait_for_file(path, timeout=15):
    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:
        if path.exists():
            return True

        time.sleep(0.5)

    return False


def test_rollback():
    data = assess_system()

    if data is None:
        return False

    if not data["supported"] or not data["root"]:
        console.print(
            "Supported Ubuntu and root access required.",
            style="red",
        )
        return False

    console.print(
        "\nTIMED ROLLBACK ENGINE",
        style=f"bold {GOLD}",
    )

    console.print(
        "Simulation mode. No SSH or firewall changes.\n"
    )

    try:
        ensure_private_directory(STATE_DIR)

        test_root = STATE_DIR / "rollback-tests"
        ensure_private_directory(test_root)

        folder = Path(
            tempfile.mkdtemp(
                prefix="test-",
                dir=test_root,
            )
        )

        pending = folder / "change.pending"
        restored = folder / "rollback.executed"

        pending.write_text("Simulated configuration change")

        console.print("[1] Schedule automatic rollback")

        unit = schedule_rollback(
            [
                "/usr/bin/mv",
                "--",
                str(pending),
                str(restored),
            ],
            delay_seconds=5,
        )

        console.print(
            f"    Timer: {unit}",
            style="#777777",
        )

        console.print(
            "    Rollback timer armed.",
            style="green",
        )

        with console.status(
            "    Waiting for automatic rollback...",
            spinner="dots",
        ):
            restored_ok = wait_for_file(restored)

        first_pass = restored_ok and not pending.exists()

        if first_pass:
            console.print(
                "    Automatic rollback: PASS",
                style="green",
            )
        else:
            console.print(
                "    Automatic rollback: FAIL",
                style="red",
            )
            return False

        console.print(
            "\n[2] Test rollback cancellation"
        )

        pending = folder / "verified.pending"
        restored = folder / "unexpected.rollback"

        pending.write_text("Simulated verified change")

        unit = schedule_rollback(
            [
                "/usr/bin/mv",
                "--",
                str(pending),
                str(restored),
            ],
            delay_seconds=8,
        )

        cancelled = cancel_rollback(unit)

        with console.status(
            "    Verifying cancelled timer...",
            spinner="dots",
        ):
            time.sleep(10)

        second_pass = (
            cancelled
            and pending.exists()
            and not restored.exists()
        )

        if second_pass:
            console.print(
                "    Rollback cancellation: PASS",
                style="green",
            )
        else:
            console.print(
                "    Rollback cancellation: FAIL",
                style="red",
            )
            return False

        console.print(
            "\nROLLBACK SIMULATION: PASS",
            style="bold green",
        )

        console.print(
            "SSH and firewall settings were not changed.",
            style=GOLD,
        )

        console.print(
            f"Test evidence: {folder}",
            style="#777777",
        )

        return True

    except (OSError, RuntimeError, ValueError):
        console.print(
            "\nRollback simulation failed.",
            style="red",
        )

        console.print(
            "Do not proceed with critical hardening changes."
        )

        return False


if __name__ == "__main__":
    test_rollback()