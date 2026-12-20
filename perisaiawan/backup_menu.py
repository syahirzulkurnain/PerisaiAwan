import os
import re
import stat
import json
import hmac
import hashlib
import tarfile
import shutil
import tempfile

from pathlib import PurePosixPath
from datetime import datetime
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from rich.console import Console
from rich.table import Table
from rich.text import Text

from .backup import (
    STATE_DIR,
    BACKUP_DIR,
    CONFIG_PATHS,
    create_backup,
    clean_backup_label,
    calculate_sha256,
    ensure_private_directory,
)

console = Console()

GOLD = "#FFB432"
GREY = "#777777"

STAGING_DIR = STATE_DIR / "restore-staging"


def check_private_path(path, directory=False):
    info = path.lstat()

    valid_type = (
        stat.S_ISDIR(info.st_mode)
        if directory
        else stat.S_ISREG(info.st_mode)
    )

    if (
        not valid_type
        or info.st_uid != 0
        or info.st_mode & 0o077
    ):
        raise RuntimeError(
            f"Unsafe backup permissions: {path}"
        )


def available_backups():
    if not BACKUP_DIR.exists():
        return []

    check_private_path(STATE_DIR, directory=True)
    check_private_path(BACKUP_DIR, directory=True)

    return sorted(
        [
            path for path in BACKUP_DIR.iterdir()
            if re.fullmatch(
                r"\d{8}-\d{6}-[A-Za-z0-9_-]+",
                path.name,
            )
            and path.is_dir()
            and not path.is_symlink()
        ],
        reverse=True,
    )


def read_manifest(folder):
    check_private_path(folder, directory=True)

    manifest = folder / "manifest.json"

    check_private_path(manifest)

    data = json.loads(
        manifest.read_text(encoding="utf-8")
    )

    if data.get("archive") != "configuration.tar.gz":
        raise RuntimeError("Invalid backup archive name.")

    checksum = data.get("sha256", "")

    if not isinstance(checksum, str) or not re.fullmatch(
        r"[0-9a-f]{64}", checksum
    ):
        raise RuntimeError("Invalid backup checksum.")

    included = data.get("included_paths")
    absent = data.get("absent_paths")

    if not isinstance(included, list) or not isinstance(
        absent, list
    ):
        raise RuntimeError("Invalid backup scope.")

    if set(included) & set(absent):
        raise RuntimeError("Conflicting backup scope.")

    if set(included) | set(absent) != set(CONFIG_PATHS):
        raise RuntimeError("Unexpected backup scope.")

    return data


def list_backups():
    folders = available_backups()

    console.print(
        "\n[bold #FFB432]AVAILABLE BACKUPS[/]\n"
    )

    if not folders:
        console.print("No backups found.")
        return folders

    zone_name = os.environ.get(
        "PERISAIAWAN_TZ",
        "Asia/Kuala_Lumpur",
    )

    try:
        display_zone = ZoneInfo(zone_name)

    except ZoneInfoNotFoundError:
        zone_name = "UTC"
        display_zone = ZoneInfo("UTC")

    console.print(
        f"Display timezone: {zone_name}\n",
        style=GREY,
        markup=False,
    )

    table = Table(
        header_style=f"bold {GOLD}"
    )

    table.add_column("No.")

    table.add_column(
        "Created (MYT)"
        if zone_name == "Asia/Kuala_Lumpur"
        else "Created"
    )

    table.add_column("Backup Purpose")
    table.add_column("Status")

    for number, folder in enumerate(folders, start=1):
        try:
            metadata = read_manifest(folder)

            created = datetime.fromisoformat(
                metadata["created_at"]
            )

            if created.tzinfo is None:
                raise ValueError("Missing timezone")

            created_at = created.astimezone(
                display_zone
            ).strftime("%d %b %Y %H:%M")

            label = clean_backup_label(
                str(metadata.get("label", "Unlabelled"))
            ) or "Unlabelled"

            status = "Available"

        except Exception:
            created_at = "Unknown"
            label = "Unavailable"
            status = "[red]Invalid[/]"

        table.add_row(
            str(number),
            created_at,
            Text(label),
            status,
        )

    console.print(table)

    return folders


def select_backup():
    folders = list_backups()

    if not folders:
        return None

    selection = console.input(
        "\nSelect backup number "
        "(0 to cancel): "
    ).strip()

    if selection == "0":
        return None

    if not selection.isdigit():
        raise RuntimeError("Invalid backup selection.")

    number = int(selection)

    if not 1 <= number <= len(folders):
        raise RuntimeError("Invalid backup selection.")

    return folders[number - 1]


def verify_backup(folder):
    metadata = read_manifest(folder)

    archive = folder / "configuration.tar.gz"

    check_private_path(archive)

    if not hmac.compare_digest(
        calculate_sha256(archive),
        metadata["sha256"],
    ):
        raise RuntimeError(
            "Backup checksum mismatch."
        )

    expected = {
        item.lstrip("/")
        for item in metadata["included_paths"]
    }

    seen = set()

    with tarfile.open(archive, "r:gz") as package:
        members = package.getmembers()

        if (
            not members
            or len(members) != metadata["archive_entries"]
        ):
            raise RuntimeError("Archive entry count mismatch.")

        for member in members:
            path = PurePosixPath(member.name)

            if (
                path.is_absolute()
                or ".." in path.parts
                or "\\" in member.name
            ):
                raise RuntimeError(
                    "Unsafe archive path detected."
                )

            normalized = str(path)

            if normalized in seen:
                raise RuntimeError(
                    "Duplicate archive path detected."
                )

            seen.add(normalized)

            if not any(
                normalized == root
                or normalized.startswith(root + "/")
                for root in expected
            ):
                raise RuntimeError(
                    "Archive entry outside approved scope."
                )

            if not (
                member.isfile()
                or member.isdir()
                or member.issym()
                or member.islnk()
            ):
                raise RuntimeError(
                    "Unsupported archive entry type."
                )

    if not expected.issubset(seen):
        raise RuntimeError(
            "Expected backup paths are missing."
        )

    console.print("\nSHA-256 integrity: PASS")
    console.print("Archive structure: PASS")
    console.print("Configuration scope: PASS")

    console.print(
        "\nBACKUP VERIFICATION: PASS",
        style="bold green",
    )

    return archive


def restore_staging(folder):
    archive = verify_backup(folder)

    console.print(
        "\n[bold #FFB432]RESTORE PREVIEW[/]"
    )

    console.print(f"Selected backup: {folder.name}")
    console.print("Restore target: Private staging directory")
    console.print("Live system configuration: Unchanged")

    approval = console.input(
        "\nRestore backup to staging? "
        "(yes/y to proceed, no/n or Enter to cancel): "
    ).strip().lower()

    if approval not in ("yes", "y"):
        console.print("Restore cancelled.")
        return

    ensure_private_directory(STATE_DIR)
    ensure_private_directory(STAGING_DIR)

    target = tempfile.mkdtemp(
        prefix="restore-",
        dir=STAGING_DIR,
    )

    from pathlib import Path
    target = Path(target)

    try:
        with tarfile.open(archive, "r:gz") as package:
            members = package.getmembers()

            if any(
                member.issym() or member.islnk()
                for member in members
            ):
                raise RuntimeError(
                    "Archive contains links. "
                    "Manual review required before restore."
                )

            package.extractall(
                path=target,
                members=members,
                filter="data",
            )

            for member in members:
                if not member.isfile():
                    continue

                source = package.extractfile(member)

                with source:
                    expected = hashlib.file_digest(
                        source, "sha256"
                    ).hexdigest()

                restored = target / member.name

                if calculate_sha256(restored) != expected:
                    raise RuntimeError(
                        "Restored file checksum mismatch."
                    )

    except BaseException:
        shutil.rmtree(target)
        raise

    console.print(
        "\nRESTORE STAGING: PASS",
        style="bold green",
    )

    console.print(f"Location: {target}")

    console.print(
        "No live configuration or service changed.",
        style=GREY,
    )


def label_existing_backup():
    folder = select_backup()

    if folder is None:
        return

    metadata = read_manifest(folder)

    console.print(
        f"\nBackup ID: {folder.name}",
        markup=False,
    )

    console.print(
        "Current purpose: "
        + str(metadata.get("label", "Unlabelled")),
        markup=False,
    )

    label = clean_backup_label(
        console.input("Enter new backup purpose: ")
    )

    if not label:
        console.print("Labelling cancelled.")
        return

    metadata["label"] = label

    descriptor, temporary = tempfile.mkstemp(
        prefix=".manifest-",
        dir=folder,
    )

    try:
        with os.fdopen(
            descriptor, "w", encoding="utf-8"
        ) as file:
            json.dump(metadata, file, indent=4)
            file.write("\n")
            os.fchmod(file.fileno(), 0o600)
            file.flush()
            os.fsync(file.fileno())

        os.replace(
            temporary,
            folder / "manifest.json",
        )

    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)

    console.print(
        "\nBACKUP LABEL UPDATED: PASS",
        style="green",
    )

    console.print(
        "Backup archive and checksum unchanged."
    )


def show_backup_menu():
    if os.geteuid() != 0:
        console.print(
            "Administrator access required.",
            style="red",
        )
        return

    menu = {
        "1": "Create Configuration Backup",
        "2": "List Available Backups",
        "3": "Verify Backup Integrity",
        "4": "Restore Configuration (Staging Preview)",
        "5": "Label Existing Backup",
    }

    while True:
        console.clear()

        console.print(
            "\n[bold #FFB432]BACKUP & RESTORE[/]"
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
                create_backup()

            elif choice == "2":
                list_backups()

            elif choice == "3":
                folder = select_backup()

                if folder:
                    verify_backup(folder)

            elif choice == "4":
                folder = select_backup()

                if folder:
                    restore_staging(folder)

            elif choice == "5":
                label_existing_backup()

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
        show_backup_menu()

    except (KeyboardInterrupt, EOFError):
        console.print("\nBackup & Restore closed.")