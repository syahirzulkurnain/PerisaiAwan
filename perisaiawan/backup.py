import os
import stat
import json
import hashlib
import tarfile
import tempfile

from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console

from .stage import CANCELLED, run_stage
from .assessment import assess_system

console = Console()

GOLD = "#FFB432"

STATE_DIR = Path("/var/lib/perisaiawan")
BACKUP_DIR = STATE_DIR / "backups"

CONFIG_PATHS = [
    "/etc/ssh/sshd_config",
    "/etc/ssh/sshd_config.d",
    "/etc/default/ssh",
    "/etc/ufw",
    "/etc/default/ufw",
    "/etc/fail2ban",
    "/etc/default/fail2ban",
]


def ensure_private_directory(path):
    path.mkdir(mode=0o700, exist_ok=True)

    info = path.lstat()

    if not stat.S_ISDIR(info.st_mode):
        raise PermissionError("Invalid backup directory")

    if info.st_uid != 0:
        raise PermissionError("Backup directory must be root-owned")

    if info.st_mode & 0o077:
        raise PermissionError("Backup directory is not private")


def calculate_sha256(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def clean_backup_label(value):
    return "".join(
        char for char in value.strip()
        if char.isprintable()
    )[:80]


def create_backup():
    data = assess_system()

    if data is None:
        return None

    if not data["supported"] or not data["root"]:
        console.print(
            "Backup requires supported Ubuntu and root access.",
            style="red",
        )
        return None

    console.print(
        "\nCONFIGURATION BACKUP",
        style=f"bold {GOLD}",
    )

    console.print("\nConfiguration scope:")

    for item in CONFIG_PATHS:
        if os.path.lexists(item):
            console.print(f"[green]FOUND[/green]   {item}")
        else:
            console.print(f"[yellow]ABSENT[/yellow]  {item}")

    console.print(
        "\nBackup will be stored locally on this VPS."
    )

    approval = console.input(
        "\nCreate configuration backup? (yes/y to proceed, no/n or Enter to cancel): "
    ).strip().lower()

    if approval not in ('y', 'yes'):
        console.print("Backup cancelled.")
        return CANCELLED

    label = clean_backup_label(
        console.input("Backup purpose (optional): ")
    ) or "Manual backup"

    try:
        ensure_private_directory(STATE_DIR)
        ensure_private_directory(BACKUP_DIR)

        timestamp = datetime.now(timezone.utc)

        folder = Path(
            tempfile.mkdtemp(
                prefix=timestamp.strftime("%Y%m%d-%H%M%S-"),
                dir=BACKUP_DIR,
            )
        )

        archive = folder / "configuration.tar.gz"
        manifest = folder / "manifest.json"

        present = []
        absent = []

        descriptor = os.open(
            archive,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )

        with os.fdopen(descriptor, "wb") as stream:
            with tarfile.open(
                fileobj=stream,
                mode="w:gz",
                dereference=False,
            ) as package:

                for item in CONFIG_PATHS:
                    path = Path(item)

                    if os.path.lexists(path):
                        package.add(
                            path,
                            arcname=str(path).lstrip("/"),
                        )
                        present.append(item)

                    else:
                        absent.append(item)

        with tarfile.open(archive, "r:gz") as package:
            entries = package.getmembers()

            if not entries:
                raise RuntimeError("Backup archive is empty")

        checksum = calculate_sha256(archive)

        metadata = {
            "label": label,
            "created_at": timestamp.isoformat(),
            "hostname": data["hostname"],
            "os": data["os"],
            "archive": archive.name,
            "sha256": checksum,
            "included_paths": present,
            "absent_paths": absent,
            "archive_entries": len(entries),
        }

        descriptor = os.open(
            manifest,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )

        with os.fdopen(descriptor, "w") as file:
            json.dump(metadata, file, indent=4)

        console.print(
            "\nBackup created successfully.",
            style="green",
        )

        console.print(f"Location: {folder}")
        console.print(f"Archive entries: {len(entries)}")
        console.print(f"SHA-256: {checksum}")

        console.print(
            "\nNo service or security settings changed.",
            style=GOLD,
        )

        return folder

    except (OSError, RuntimeError, tarfile.TarError):
        console.print(
            "\nBackup failed. Do not proceed with hardening.",
            style="red",
        )
        return None


if __name__ == "__main__":
    run_stage(create_backup)
