import os
import re
import stat
import shutil
import subprocess

from pathlib import Path
from rich.console import Console

from .stage import CANCELLED, run_stage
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


KEY_MATERIAL_SUFFIXES = (
    ".key", ".crt", ".pem", ".req", ".p12", ".csr", ".inline",
)


def root_owned(path):
    return path.lstat().st_uid == 0


def required_files():
    return [
        PKI_DIR / "ca.crt",
        PKI_DIR / "private" / "ca.key",
        PKI_DIR / "issued" / f"{SERVER_NAME}.crt",
        PKI_DIR / "private" / f"{SERVER_NAME}.key",
        PKI_DIR / "crl.pem",
        PKI_DIR / "tls-crypt.key",
    ]


def pki_files():
    files = []

    for root, directories, names in os.walk(PKI_DIR):
        for name in names:
            files.append(Path(root) / name)

    return files


def encrypted_key(path):
    with path.open("r") as file:
        header = "".join(file.readline() for _ in range(4))

    return (
        "ENCRYPTED PRIVATE KEY" in header
        or "Proc-Type: 4,ENCRYPTED" in header
    )


def index_subjects():
    index = PKI_DIR / "index.txt"

    if not index.is_file():
        return []

    return [
        line.split("\t")[-1]
        for line in index.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def pki_state():
    """Classify the managed PKI directory.

    absent    - no PKI directory
    complete  - all required files present
    empty     - incomplete attempt with no keys, certificates or
                certificate records (safe to remove after confirmation)
    resumable - an encrypted CA exists and only server, CRL or
                tls-crypt steps are missing; no client identities
    review    - anything else; never modified automatically
    """
    if not os.path.lexists(PKI_DIR):
        return "absent"

    info = PKI_DIR.lstat()

    if (
        not stat.S_ISDIR(info.st_mode)
        or not root_owned(PKI_DIR)
        or os.path.ismount(PKI_DIR)
    ):
        return "review"

    if all(path.is_file() and path.stat().st_size for path in required_files()):
        return "complete"

    files = pki_files()

    if any(path.is_symlink() for path in files):
        return "review"

    material = [
        path for path in files
        if path.name.endswith(KEY_MATERIAL_SUFFIXES)
    ]

    if not material and not index_subjects():
        return "empty"

    ca_cert = PKI_DIR / "ca.crt"
    ca_key = PKI_DIR / "private" / "ca.key"

    if not (ca_cert.is_file() and ca_key.is_file()):
        return "review"

    if not encrypted_key(ca_key):
        return "review"

    allowed = {
        ca_cert,
        ca_key,
        PKI_DIR / "private" / f"{SERVER_NAME}.key",
        PKI_DIR / "reqs" / f"{SERVER_NAME}.req",
        PKI_DIR / "issued" / f"{SERVER_NAME}.crt",
        PKI_DIR / "crl.pem",
        PKI_DIR / "tls-crypt.key",
        PKI_DIR / "inline" / f"{SERVER_NAME}.inline",
    }

    if any(path not in allowed for path in material):
        return "review"

    if any(
        not re.search(rf"(?:^|/)CN={re.escape(SERVER_NAME)}(?:/|$)", subject)
        for subject in index_subjects()
    ):
        return "review"

    return "resumable"


def remove_incomplete_pki():
    """Delete the PKI directory only if it holds no key material."""
    if pki_state() != "empty":
        raise RuntimeError("PKI is not an empty incomplete attempt")

    shutil.rmtree(PKI_DIR)

    console.print(
        "Incomplete PKI removed (no keys or certificates).",
        style="green",
    )


def offer_cleanup():
    state = pki_state()

    if state == "empty":
        console.print(
            "\nThe incomplete PKI contains no CA, keys or certificates.",
            style=GOLD,
        )

        answer = console.input(
            "Remove it now so the stage can be retried? "
            "(yes/y to remove, no/n or Enter to keep): "
        ).strip().lower()

        if answer in ("yes", "y"):
            remove_incomplete_pki()
        else:
            console.print(
                "Kept. Run the VPN PKI stage again to remove it and retry."
            )

    elif state == "resumable":
        console.print(
            "\nThe CA was created and is kept. Run the VPN PKI stage "
            "again to complete the remaining steps "
            "(the CA passphrase is required).",
            style=GOLD,
        )

    elif state == "review":
        console.print(
            "PKI state requires manual review. "
            "No files were deleted automatically.",
            style="yellow",
        )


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

    state = pki_state()

    if state == "complete":
        raise RuntimeError("PerisaiAwan PKI already exists")

    if state == "review":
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

    return state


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

    for path in required_files():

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
    started = False

    try:

        state = preflight()

        if not state:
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

        if state == "empty":
            console.print(
                "\nIncomplete PKI from a previous attempt detected. "
                "It contains no CA, keys or certificates and will be "
                "removed before the PKI is created again.",
                style="yellow",
            )

        elif state == "resumable":
            console.print(
                "\nExisting PerisaiAwan CA detected. It will be kept and "
                "only the missing steps will be completed. "
                "Enter the existing CA passphrase when asked.",
                style="yellow",
            )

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
            return CANCELLED

        started = True

        if state == "empty":
            remove_incomplete_pki()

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

        server_key = PKI_DIR / "private" / f"{SERVER_NAME}.key"
        server_req = PKI_DIR / "reqs" / f"{SERVER_NAME}.req"
        server_crt = PKI_DIR / "issued" / f"{SERVER_NAME}.crt"

        if not (PKI_DIR / "ca.crt").is_file():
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
                "Set a strong CA passphrase and remember it. "
                "You will type it twice."
            )

            easyrsa_command(
                "--req-cn=PerisaiAwan-CA",
                "build-ca",
            )

        if not server_crt.is_file():
            console.print(
                "\n[3] Generate server certificate",
                style=GOLD,
            )

            console.print("Enter the CA passphrase to sign it.")

            if server_key.is_file() and server_req.is_file():
                easyrsa_command("sign-req", "server", SERVER_NAME)

            elif server_key.exists() or server_req.exists():
                raise RuntimeError(
                    "Server key/request state requires review"
                )

            else:
                easyrsa_command(
                    "build-server-full",
                    SERVER_NAME,
                    "nopass",
                )

        if not (PKI_DIR / "crl.pem").is_file():
            console.print(
                "\n[4] Generate Certificate Revocation List",
                style=GOLD,
            )

            console.print("Enter the CA passphrase to sign it.")

            easyrsa_command("gen-crl")

        if not (PKI_DIR / "tls-crypt.key").is_file():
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

        if started:
            try:
                offer_cleanup()
            except (OSError, RuntimeError, EOFError, KeyboardInterrupt) as cleanup_error:
                console.print(
                    f"PKI cleanup not completed: {cleanup_error}",
                    style="yellow",
                )

        return False

    finally:
        os.umask(original_umask)


if __name__ == "__main__":
    run_stage(deploy_pki)
