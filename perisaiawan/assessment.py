import os
import platform
import shutil
import subprocess
from pathlib import Path

from rich.console import Console
from rich.table import Table

console = Console()
GOLD = "#FFB432"
GREY = "#777777"

PASS = "[green]PASS[/green]"
REVIEW = "[yellow]REVIEW[/yellow]"
UNKNOWN = "[red]UNKNOWN[/red]"
INFO = "INFO"


def run_command(command):
    try:
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            env={**os.environ, "LC_ALL": "C"},
        )

    except (OSError, subprocess.TimeoutExpired):
        return None


def get_memory():
    memory = {}

    for line in Path("/proc/meminfo").read_text().splitlines():
        key, value = line.split(":", 1)
        memory[key] = int(value.strip().split()[0])

    return (
        memory["MemTotal"] / 1024**2,
        memory["MemAvailable"] / 1024**2,
    )


def assess_system():
    if platform.system() != "Linux":
        console.print(
            "[yellow]PerisaiAwan requires an Ubuntu VPS.[/yellow]"
        )
        console.print(
            "Windows is supported for development preview only."
        )
        return None

    os_info = platform.freedesktop_os_release()
    disk = shutil.disk_usage("/")
    ram_total, ram_available = get_memory()

    return {
        "os": os_info.get("PRETTY_NAME", "Unknown"),
        "supported": (
            os_info.get("ID") == "ubuntu"
            and os_info.get("VERSION_ID") == "24.04"
        ),
        "hostname": platform.node(),
        "architecture": platform.machine(),
        "kernel": platform.release(),
        "cpu": os.cpu_count(),
        "ram_total": ram_total,
        "ram_available": ram_available,
        "disk_total": disk.total / 1024**3,
        "disk_free": disk.free / 1024**3,
        "root": os.geteuid() == 0,
        "tun_present": Path("/dev/net/tun").exists(),
    }


def assess_ssh():
    rows = []

    result = run_command(["/usr/sbin/sshd", "-T"])

    if result is None or result.returncode != 0:
        return [
            ("SSH Configuration", "Unable to inspect", UNKNOWN)
        ]

    settings = {}

    for line in result.stdout.splitlines():
        parts = line.split(maxsplit=1)

        if len(parts) == 2:
            settings[parts[0]] = parts[1]

    checks = [
        (
            "SSH Root Login",
            "permitrootlogin",
            "no",
        ),
        (
            "SSH Password Login",
            "passwordauthentication",
            "no",
        ),
        (
            "SSH Interactive Authentication",
            "kbdinteractiveauthentication",
            "no",
        ),
        (
            "SSH Public Key Authentication",
            "pubkeyauthentication",
            "yes",
        ),
    ]

    for label, key, expected in checks:
        value = settings.get(key)

        if value is None:
            rows.append((label, "Unknown", UNKNOWN))
        else:
            rows.append(
                (
                    label,
                    value,
                    PASS if value == expected else REVIEW,
                )
            )

    rows.append(
        (
            "SSH Configured Port",
            settings.get("port", "Unknown"),
            INFO,
        )
    )

    return rows


def assess_firewall():
    result = run_command(["ufw", "status"])

    if result is None:
        return (
            "UFW Firewall",
            "Unavailable",
            REVIEW,
        )

    if result.returncode != 0:
        return (
            "UFW Firewall",
            "Unable to inspect",
            UNKNOWN,
        )

    output = result.stdout.lower()

    if "status: inactive" in output:
        return ("UFW Firewall", "Inactive", REVIEW)

    if "status: active" in output:
        return ("UFW Firewall", "Active", INFO)

    return ("UFW Firewall", "Unknown", UNKNOWN)


def assess_fail2ban():
    result = run_command(
        ["systemctl", "is-active", "fail2ban.service"]
    )

    if result is None:
        return [
            ("Fail2Ban Service", "Unknown", UNKNOWN)
        ]

    state = result.stdout.strip()

    if state != "active":
        return [
            (
                "Fail2Ban Service",
                state or "Unavailable",
                REVIEW,
            )
        ]

    rows = [
        ("Fail2Ban Service", "Active", INFO)
    ]

    jail = run_command(
        ["fail2ban-client", "status", "sshd"]
    )

    if jail is not None and jail.returncode == 0:
        rows.append(
            ("Fail2Ban SSH Jail", "Detected", INFO)
        )
    else:
        rows.append(
            ("Fail2Ban SSH Jail", "Not verified", REVIEW)
        )

    return rows


def assess_openvpn():
    result = run_command(
        ["dpkg-query", "-W", "-f=${Status}", "openvpn"]
    )

    if result is None:
        return ("OpenVPN", "Unknown", UNKNOWN)

    if (
        result.returncode != 0
        or result.stdout.strip() != "install ok installed"
    ):
        return ("OpenVPN", "Not detected", INFO)

    services = run_command(
        [
            "systemctl",
            "list-units",
            "--type=service",
            "--state=running",
            "--no-legend",
            "--no-pager",
            "openvpn-server@*.service",
            "openvpn@*.service",
        ]
    )

    if services is None or services.returncode != 0:
        return ("OpenVPN", "Installed; status unknown", UNKNOWN)

    if services.stdout.strip():
        return ("OpenVPN", "Running instance detected", INFO)

    return ("OpenVPN", "Installed; no running instance", INFO)


def create_table():
    table = Table(
        header_style=f"bold {GOLD}",
        border_style=GREY,
    )

    table.add_column("Parameter")
    table.add_column("Details")
    table.add_column("Status")

    return table


def show_assessment():
    console.print(
        "\nSYSTEM ASSESSMENT",
        style=f"bold {GOLD}",
    )

    console.print(
        "Read-only server inspection\n",
        style=GREY,
    )

    data = assess_system()

    if data is None:
        return

    table = create_table()

    table.add_row(
        "Operating System",
        data["os"],
        "[green]SUPPORTED[/green]"
        if data["supported"]
        else "[yellow]UNSUPPORTED[/yellow]",
    )

    table.add_row(
        "Hostname",
        data["hostname"],
        INFO,
    )

    table.add_row(
        "Architecture",
        data["architecture"],
        INFO,
    )

    table.add_row(
        "Kernel",
        data["kernel"],
        INFO,
    )

    table.add_row(
        "CPU",
        f'{data["cpu"]} logical cores',
        INFO,
    )

    table.add_row(
        "Memory",
        f'{data["ram_available"]:.2f} / '
        f'{data["ram_total"]:.2f} GiB available',
        INFO,
    )

    table.add_row(
        "Storage",
        f'{data["disk_free"]:.2f} / '
        f'{data["disk_total"]:.2f} GiB free',
        INFO,
    )

    table.add_row(
        "Administrator Access",
        "Root" if data["root"] else "Non-root",
        PASS if data["root"] else REVIEW,
    )

    table.add_row(
        "VPN TUN Device",
        "Present" if data["tun_present"] else "Not found",
        INFO if data["tun_present"] else REVIEW,
    )

    console.print(table)

    console.print(
        "\nSECURITY ASSESSMENT",
        style=f"bold {GOLD}",
    )

    if not data["supported"]:
        console.print(
            "Security checks require Ubuntu 24.04 LTS.",
            style="yellow",
        )
        return

    security = create_table()

    rows = assess_ssh()
    rows.append(assess_firewall())
    rows.extend(assess_fail2ban())
    rows.append(assess_openvpn())

    for row in rows:
        security.add_row(*row)

    console.print(security)

    console.print(
        "\nPASS: Selected setting meets the baseline.",
        style="green",
    )

    console.print(
        "REVIEW: Configuration requires attention.",
        style="yellow",
    )

    console.print(
        "INFO: Observed state, not a security guarantee.",
        style=GREY,
    )

    console.print(
        "UNKNOWN: Check could not be verified.",
        style="red",
    )

    console.print(
        "\nAssessment limitations:",
        style=GOLD,
    )

    console.print(
        "- SSH checks cover baseline configuration, "
        "not connection-specific Match rules."
    )

    console.print(
        "- Provider firewall and other firewall rules "
        "are not assessed."
    )

    console.print(
        "- VPN connectivity is not tested."
    )

    console.print(
        "\nAssessment completed. No system changes made.",
        style=GOLD,
    )


if __name__ == "__main__":
    show_assessment()