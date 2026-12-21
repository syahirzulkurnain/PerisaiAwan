import os
import sys
import json
import shutil
import ipaddress
import subprocess

from pathlib import Path
from rich.console import Console

from .stage import CANCELLED, run_stage
from .assessment import assess_system, run_command
from .backup import STATE_DIR, ensure_private_directory
from .pki import PKI_DIR, SERVER_NAME, validate_pki

console = Console()

GOLD = "#FFB432"

VPN_PORT = 1194
VPN_NETWORK = ipaddress.ip_network("10.8.0.0/24")
VPN_IPV6 = ipaddress.ip_network("fd10:8::/64")
VPN_INTERFACE = "tun-perisai"

SERVICE = "openvpn-server@perisaiawan.service"

SERVER_DIR = Path("/etc/openvpn/server")
DATA_DIR = SERVER_DIR / "perisaiawan"
CONFIG_FILE = SERVER_DIR / "perisaiawan.conf"

# Boot startup: systemd runs a root-owned copy of the CRL boot guard before
# every OpenVPN start (boot, manual start, restart). A failed guard blocks the
# start, so the VPN never runs with missing, invalid or expired CRL material.
BOOT_GUARD = STATE_DIR / "vpn-boot-guard.py"
BOOT_GUARD_SOURCE = Path(__file__).with_name("vpn_boot_guard.py")
BOOT_DROP_IN = Path(
    "/etc/systemd/system/"
    "openvpn-server@perisaiawan.service.d/"
    "20-perisaiawan-crl-guard.conf"
)


def checked_command(command):
    result = run_command(command)

    if result is None or result.returncode != 0:
        raise RuntimeError(
            f"Command failed: {' '.join(command)}"
        )

    return result.stdout


def check_route_overlap(network, family):
    output = checked_command(
        ["ip", "-j", family, "route", "show", "table", "all"]
    )

    routes = json.loads(output)

    for route in routes:
        destination = route.get("dst", "default")

        if destination == "default":
            continue

        try:
            existing = ipaddress.ip_network(
                destination,
                strict=False,
            )

            if existing.overlaps(network):
                raise RuntimeError(
                    f"VPN network overlaps existing route: "
                    f"{destination}"
                )

        except ValueError:
            continue


def preflight():

    data = assess_system()

    if data is None:
        return False

    if not data["supported"] or not data["root"]:
        raise RuntimeError(
            "Supported Ubuntu and root access required"
        )

    if not data["tun_present"]:
        raise RuntimeError("TUN device not detected")

    if shutil.which("openvpn") is None:
        raise RuntimeError("OpenVPN is not installed")

    if (
        os.path.lexists(CONFIG_FILE)
        or os.path.lexists(DATA_DIR)
    ):
        raise RuntimeError(
            "Existing server configuration requires review"
        )

    if not PKI_DIR.is_dir():
        raise RuntimeError("PKI not found")

    firewall = checked_command(["ufw", "status"])

    if "status: active" not in firewall.lower():
        raise RuntimeError("Active UFW firewall required")

    check_route_overlap(VPN_NETWORK, "-4")
    check_route_overlap(VPN_IPV6, "-6")

    listener = checked_command(
        ["ss", "-Hlun", f"sport = :{VPN_PORT}"]
    )

    if listener.strip():
        raise RuntimeError("VPN UDP port already in use")

    interface = run_command(
        ["ip", "link", "show", "dev", VPN_INTERFACE]
    )

    if interface is None:
        raise RuntimeError("Unable to verify tunnel interface")

    if interface.returncode == 0:
        raise RuntimeError("VPN tunnel interface already exists")

    validate_pki()

    return True


def copy_file(source, destination, mode):

    descriptor = os.open(
        destination,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )

    with os.fdopen(descriptor, "wb") as target:
        with source.open("rb") as original:
            shutil.copyfileobj(original, target)

    os.chmod(destination, mode)


def create_server_config():

    DATA_DIR.mkdir(mode=0o755)

    files = [
        (
            PKI_DIR / "ca.crt",
            "ca.crt",
            0o644,
        ),
        (
            PKI_DIR / "issued" / f"{SERVER_NAME}.crt",
            "server.crt",
            0o644,
        ),
        (
            PKI_DIR / "private" / f"{SERVER_NAME}.key",
            "server.key",
            0o600,
        ),
        (
            PKI_DIR / "crl.pem",
            "crl.pem",
            0o644,
        ),
        (
            PKI_DIR / "tls-crypt.key",
            "tls-crypt.key",
            0o600,
        ),
    ]

    for source, filename, mode in files:

        copy_file(
            source,
            DATA_DIR / filename,
            mode,
        )

    configuration = f"""\
# Managed by PerisaiAwan

port {VPN_PORT}
proto udp4

dev {VPN_INTERFACE}
dev-type tun

topology subnet
server {VPN_NETWORK.network_address} {VPN_NETWORK.netmask}
server-ipv6 {VPN_IPV6}

ca {DATA_DIR / "ca.crt"}
cert {DATA_DIR / "server.crt"}
key {DATA_DIR / "server.key"}

dh none
tls-crypt {DATA_DIR / "tls-crypt.key"}
crl-verify {DATA_DIR / "crl.pem"}

tls-version-min 1.2
verify-client-cert require
remote-cert-tls client

data-ciphers AES-256-GCM:AES-128-GCM
disable-dco

push "redirect-gateway def1 ipv6"
push "dhcp-option DNS 1.1.1.1"
push "dhcp-option DNS 1.0.0.1"

block-ipv6

keepalive 10 120
persist-key
persist-tun

user nobody
group nogroup

verb 3
"""

    descriptor = os.open(
        CONFIG_FILE,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )

    with os.fdopen(descriptor, "w") as file:
        file.write(configuration)


def boot_drop_in_content():
    return (
        "# Managed by PerisaiAwan\n"
        "[Service]\n"
        f"ExecStartPre=/usr/bin/python3 -I {BOOT_GUARD}\n"
    )


def write_root_file(path, content, mode):
    temporary = path.with_name(f".{path.name}.tmp")

    descriptor = os.open(
        temporary,
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
        0o600,
    )

    with os.fdopen(descriptor, "wb") as file:
        file.write(content)
        file.flush()
        os.fsync(file.fileno())

    os.chmod(temporary, mode)
    os.replace(temporary, path)


def install_boot_guard():
    ensure_private_directory(STATE_DIR)

    write_root_file(
        BOOT_GUARD,
        BOOT_GUARD_SOURCE.read_bytes(),
        0o700,
    )

    BOOT_DROP_IN.parent.mkdir(mode=0o755, exist_ok=True)

    write_root_file(
        BOOT_DROP_IN,
        boot_drop_in_content().encode(),
        0o644,
    )

    checked_command(["systemctl", "daemon-reload"])


def boot_guard_installed():
    try:
        return (
            BOOT_DROP_IN.is_file()
            and not BOOT_DROP_IN.is_symlink()
            and BOOT_DROP_IN.read_text(encoding="utf-8")
            == boot_drop_in_content()
            and BOOT_GUARD.is_file()
            and BOOT_GUARD.read_bytes() == BOOT_GUARD_SOURCE.read_bytes()
        )

    except OSError:
        return False


def boot_status():
    """Return (summary, enabled, guarded) from the real systemd state."""
    result = run_command(["systemctl", "is-enabled", SERVICE])

    state = result.stdout.strip() if result is not None else ""
    enabled = state == "enabled"
    guarded = boot_guard_installed()

    if enabled and guarded:
        summary = "ENABLED (CRL guard active)"
    elif enabled:
        summary = "ENABLED WITHOUT CRL GUARD"
    elif guarded:
        summary = "DISABLED (CRL guard installed)"
    else:
        summary = (state or "unknown").upper()

    return summary, enabled, guarded


def enable_boot_startup():
    install_boot_guard()

    guard = subprocess.run(
        ["/usr/bin/python3", "-I", str(BOOT_GUARD)],
        capture_output=True,
        text=True,
        timeout=60,
    )

    if guard.returncode != 0:
        raise RuntimeError(
            "CRL boot guard blocked startup: "
            + (guard.stderr.strip() or "validation failed")
        )

    checked_command(["systemctl", "enable", SERVICE])

    summary, enabled, guarded = boot_status()

    if not (enabled and guarded):
        raise RuntimeError(f"Boot startup not verified: {summary}")

    return summary


def configure_boot_startup():
    """Enable boot startup for an existing, running deployment."""
    try:
        if not CONFIG_FILE.is_file():
            raise RuntimeError("VPN server configuration not found")

        checked_command(["systemctl", "is-active", SERVICE])

        summary, enabled, guarded = boot_status()

        console.print(
            "\nVPN BOOT STARTUP",
            style=f"bold {GOLD}",
        )

        console.print(f"Service: {SERVICE}")
        console.print(f"Current state: {summary}")
        console.print(
            "Planned state: ENABLED, with the CRL boot guard run "
            "before every start"
        )
        console.print(
            "If the CRL or certificates are missing, invalid or "
            "expired, OpenVPN will not start (fail closed)."
        )

        approval = console.input(
            "\nEnable VPN boot startup? "
            "(yes/y to proceed, no/n or Enter to cancel): "
        ).strip().lower()

        if approval not in ("yes", "y"):
            console.print("Operation cancelled.")
            return CANCELLED

        summary = enable_boot_startup()

        console.print(
            f"\nVPN BOOT STARTUP: PASS ({summary})",
            style="bold green",
        )

        return True

    except (
        OSError,
        RuntimeError,
        subprocess.SubprocessError,
    ) as error:

        console.print(
            f"\nBoot startup configuration stopped: {error}",
            style="red",
        )

        console.print("Boot startup was not enabled.")

        return False


def deploy_server():

    start_attempted = False

    try:

        if not preflight():
            return False

        console.print(
            "\nOPENVPN SERVER DEPLOYMENT",
            style=f"bold {GOLD}",
        )

        console.print(f"Transport: UDP {VPN_PORT}")
        console.print(f"VPN subnet: {VPN_NETWORK}")
        console.print(f"Tunnel interface: {VPN_INTERFACE}")
        console.print("VPN mode: IPv4 full tunnel")
        console.print("IPv6: Block through VPN policy")
        console.print("VPN DNS: 1.1.1.1 / 1.0.0.1")
        console.print("Firewall port: Not opened")
        console.print("Automatic startup: Enabled after CRL boot guard validation")

        approval = console.input(
            "\nConfigure and start OpenVPN? "
            "(yes/y to proceed, no/n or Enter to cancel): "
        ).strip().lower()

        if approval not in ("yes", "y"):
            console.print("Operation cancelled.")
            return CANCELLED

        create_server_config()

        install_boot_guard()

        start_attempted = True

        subprocess.run(
            ["systemctl", "start", SERVICE],
            check=True,
            timeout=30,
        )

        checked_command(
            ["systemctl", "is-active", SERVICE]
        )

        listener = checked_command(
            ["ss", "-Hlun", f"sport = :{VPN_PORT}"]
        )

        tunnel = checked_command(
            ["ip", "-4", "addr", "show", "dev", VPN_INTERFACE]
        )

        if not listener.strip():
            raise RuntimeError("VPN listener not detected")

        if "10.8.0.1/24" not in tunnel:
            raise RuntimeError(
                "Unexpected VPN tunnel address"
            )

        boot = enable_boot_startup()

        console.print(
            "\nOPENVPN SERVER: PASS",
            style="bold green",
        )

        console.print(f"Service: {SERVICE}")
        console.print(f"Boot startup: {boot}")
        console.print(f"UDP listener: {VPN_PORT}")
        console.print("VPN gateway: 10.8.0.1")
        console.print("Firewall access: Pending")
        console.print("Internet forwarding: Pending")
        console.print("Client configuration: Pending")

        return True

    except (
        OSError,
        RuntimeError,
        ValueError,
        subprocess.SubprocessError,
        KeyboardInterrupt,
    ) as error:

        if start_attempted:
            run_command(["systemctl", "stop", SERVICE])
            run_command(["systemctl", "disable", SERVICE])

        console.print(
            f"\nServer deployment stopped: {error}",
            style="red",
        )

        console.print(
            "Partial configuration may remain. "
            "Review before retrying."
        )

        return False


def main():
    if "--enable-boot" in sys.argv:
        return configure_boot_startup()

    return deploy_server()


if __name__ == "__main__":
    run_stage(main)
