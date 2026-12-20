import os
import re
import subprocess

from pathlib import Path
from rich.console import Console

from .assessment import assess_system, run_command
from .backup import STATE_DIR, ensure_private_directory

console = Console()

GOLD = "#FFB432"

PKI_DIR = STATE_DIR / "pki"
EASYRSA_DIR = Path("/usr/share/easy-rsa")
EASYRSA = EASYRSA_DIR / "easyrsa"

SERVER_NAME = "perisaiawan-server"

PACKAGES = [
    "openvpn",
    "easy-rsa",
]


def preflight():

    data = assess_system()

    if data is None:
        return False

    if not data["supported"] or not data["root"]:
        raise RuntimeError(
            "Supported Ubuntu and root access required"
        )

    if not data["tun_present"]:
        raise RuntimeError("VPN TUN device not detected")

    if os.path.lexists(PKI_DIR):
        raise RuntimeError(
            "Existing PerisaiAwan PKI requires review"
        )

    existing_configs = [
        *Path("/etc/openvpn").glob("*.conf"),
        *Path("/etc/openvpn/server").glob("*.conf"),
        *Path("/etc/openvpn/client").glob("*.conf"),
    ]

    if existing_configs:
        raise RuntimeError(
            "Existing OpenVPN configuration requires review"
        )

    firewall = run_command(["ufw", "status"])

    if (
        firewall is None
        or firewall.returncode != 0
        or "status: active" not in firewall.stdout.lower()
    ):
        raise RuntimeError("Active UFW firewall required")

    simulation = subprocess.run(
        [
            "apt-get",
            "--simulate",
            "--no-install-recommends",
            "install",
            *PACKAGES,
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

    return True


def easyrsa_command(*arguments):

    environment = {
        **os.environ,
        "EASYRSA_PKI": str(PKI_DIR),
        "EASYRSA_ALGO": "ec",
        "EASYRSA_CURVE": "prime256v1",
        "EASYRSA_CRL_DAYS": "180",
    }

    subprocess.run(
        [
            str(EASYRSA),
            "--batch",
            *arguments,
        ],
        cwd=EASYRSA_DIR,
        env=environment,
        timeout=300,
        check=True,
    )


def validate_pki():

    required = [
        PKI_DIR / "ca.crt",
        PKI_DIR / "private" / "ca.key",
        PKI_DIR / "issued" / f"{SERVER_NAME}.crt",
        PKI_DIR / "private" / f"{SERVER_NAME}.key",
        PKI_DIR / "crl.pem",
        PKI_DIR / "tls-crypt.key",
    ]

    for path in required:

        if not path.is_file() or path.stat().st_size == 0:
            raise RuntimeError(
                f"Missing PKI component: {path.name}"
            )

        console.print(
            f"[green]FOUND[/green]  {path.name}"
        )

    private_ca = PKI_DIR / "private" / "ca.key"

    with private_ca.open("r") as file:
        header = "".join(file.readline() for _ in range(4))

    if (
        "ENCRYPTED PRIVATE KEY" not in header
        and "Proc-Type: 4,ENCRYPTED" not in header
    ):
        raise RuntimeError(
            "Encrypted CA private key not verified"
        )

    subprocess.run(
        [
            "openssl",
            "verify",
            "-purpose",
            "sslserver",
            "-CAfile",
            str(PKI_DIR / "ca.crt"),
            str(
                PKI_DIR
                / "issued"
                / f"{SERVER_NAME}.crt"
            ),
        ],
        check=True,
        timeout=20,
    )

    subprocess.run(
        [
            "openssl",
            "crl",
            "-in",
            str(PKI_DIR / "crl.pem"),
            "-noout",
            "-nextupdate",
        ],
        check=True,
        timeout=20,
    )


def deploy_pki():

    original_umask = os.umask(0o077)

    try:

        if not preflight():
            return False

        console.print(
            "\nOPENVPN PKI DEPLOYMENT",
            style=f"bold {GOLD}",
        )

        console.print("Certificate authority: PerisaiAwan-CA")
        console.print(f"Server identity: {SERVER_NAME}")
        console.print("Algorithm: Elliptic Curve")
        console.print("CA protection: Encrypted private key")
        console.print(f"PKI directory: {PKI_DIR}")

        console.print(
            "\nThe CA passphrase will be required "
            "to issue and revoke certificates.",
            style=GOLD,
        )

        approval = console.input(
            "\nCreate OpenVPN PKI? "
            "(yes/y to proceed, no/n or Enter to cancel): "
        ).strip().lower()

        if approval not in ("yes", "y"):
            console.print("Operation cancelled.")
            return False

        subprocess.run(
            [
                "apt-get",
                "--no-install-recommends",
                "--no-remove",
                "-y",
                "install",
                *PACKAGES,
            ],
            check=True,
            timeout=240,
        )

        ensure_private_directory(STATE_DIR)

        console.print(
            "\n[1] Initialize certificate infrastructure",
            style=GOLD,
        )

        easyrsa_command("init-pki")

        ensure_private_directory(PKI_DIR)

        console.print(
            "\n[2] Create Certificate Authority",
            style=GOLD,
        )

        console.print(
            "Set a strong CA passphrase and remember it."
        )

        easyrsa_command(
            "--req-cn=PerisaiAwan-CA",
            "build-ca",
        )

        console.print(
            "\n[3] Generate server certificate",
            style=GOLD,
        )

        easyrsa_command(
            "build-server-full",
            SERVER_NAME,
            "nopass",
        )

        console.print(
            "\n[4] Generate Certificate Revocation List",
            style=GOLD,
        )

        easyrsa_command("gen-crl")

        console.print(
            "\n[5] Generate TLS Crypt key",
            style=GOLD,
        )

        subprocess.run(
            [
                "openvpn",
                "--genkey",
                "secret",
                str(PKI_DIR / "tls-crypt.key"),
            ],
            check=True,
            timeout=20,
        )

        os.chmod(PKI_DIR / "tls-crypt.key", 0o600)

        console.print(
            "\n[6] Validate PKI",
            style=GOLD,
        )

        validate_pki()

        console.print(
            "\nPKI DEPLOYMENT: PASS",
            style="bold green",
        )

        console.print(
            "VPN server configuration not yet deployed."
        )

        console.print(
            "No firewall ports opened.",
            style=GOLD,
        )

        return True

    except (
        OSError,
        RuntimeError,
        subprocess.SubprocessError,
        KeyboardInterrupt,
    ) as error:

        console.print(
            f"\nPKI deployment stopped: {error}",
            style="red",
        )

        console.print(
            "Packages or partial PKI files may remain. "
            "Review before retrying."
        )

        return False

    finally:
        os.umask(original_umask)


if __name__ == "__main__":
    deploy_pki()