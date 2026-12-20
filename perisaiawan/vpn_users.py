import os
import re
import stat
import ipaddress
import subprocess

from pathlib import Path
from rich.console import Console

from .assessment import assess_system, run_command
from .backup import STATE_DIR, ensure_private_directory
from .pki import PKI_DIR, easyrsa_command, SERVER_NAME
from .vpn_server import VPN_PORT, SERVICE

console = Console()

GOLD = "#FFB432"

PROFILE_DIR = STATE_DIR / "profiles"


def validate_endpoint(endpoint):

    try:
        return ipaddress.ip_address(endpoint).version == 4

    except ValueError:
        return bool(
            re.fullmatch(
                r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}",
                endpoint,
            )
            and ".." not in endpoint
        )


def certificate_pem(path):

    result = subprocess.run(
        [
            "openssl",
            "x509",
            "-in",
            str(path),
            "-outform",
            "PEM",
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=20,
    )

    return result.stdout.strip()


def write_private_file(path, content, owner=None):

    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )

    with os.fdopen(descriptor, "w") as file:

        file.write(content)
        file.flush()
        os.fsync(file.fileno())

        os.fchmod(file.fileno(), 0o600)

        if owner is not None:

            uid, gid = owner

            os.fchown(
                file.fileno(),
                uid,
                gid,
            )


def identity_exists(name):

    paths = [
        PKI_DIR / "issued" / f"{name}.crt",
        PKI_DIR / "private" / f"{name}.key",
        PKI_DIR / "reqs" / f"{name}.req",
        PROFILE_DIR / f"{name}.ovpn",
    ]

    if any(os.path.lexists(path) for path in paths):
        return True

    index = PKI_DIR / "index.txt"

    if index.is_file():

        for line in index.read_text().splitlines():

            subject = line.split("\t")[-1]

            if re.search(
                rf"(?:^|/)CN={re.escape(name)}(?:/|$)",
                subject,
            ):
                return True

    return False


def build_profile(name, endpoint):

    ca = certificate_pem(PKI_DIR / "ca.crt")

    certificate = certificate_pem(
        PKI_DIR / "issued" / f"{name}.crt"
    )

    private_key = (
        PKI_DIR / "private" / f"{name}.key"
    ).read_text().strip()

    tls_key = (
        PKI_DIR / "tls-crypt.key"
    ).read_text().strip()

    return f"""\
# PerisaiAwan VPN Profile
# Identity: {name}

client
dev tun
proto udp4

remote {endpoint} {VPN_PORT}
resolv-retry infinite
nobind

persist-key
persist-tun

remote-cert-tls server
verify-x509-name {SERVER_NAME} name
tls-version-min 1.2

data-ciphers AES-256-GCM:AES-128-GCM

verb 3

<ca>
{ca}
</ca>

<cert>
{certificate}
</cert>

<key>
{private_key}
</key>

<tls-crypt>
{tls_key}
</tls-crypt>
"""


def create_vpn_user():

    data = assess_system()

    if data is None:
        return False

    if not data["supported"] or not data["root"]:
        console.print(
            "Supported Ubuntu and root access required.",
            style="red",
        )
        return False

    import pwd

    try:

        administrator = os.environ.get("SUDO_USER", "")

        if not administrator or administrator == "root":
            raise RuntimeError(
                "Run from administrator account using sudo"
            )

        account = pwd.getpwnam(administrator)
        home = Path(account.pw_dir)
        home_info = home.lstat()

        if (
            not stat.S_ISDIR(home_info.st_mode)
            or home_info.st_uid != account.pw_uid
        ):
            raise RuntimeError(
                "Administrator home directory not verified"
            )

        service = run_command(
            ["systemctl", "is-active", SERVICE]
        )

        if service is None or service.returncode != 0:
            raise RuntimeError("OpenVPN server not active")

        console.print(
            "\nCREATE VPN USER",
            style=f"bold {GOLD}",
        )

        name = console.input(
            "\nEnter VPN profile name: "
        ).strip()

        if (
            not re.fullmatch(
                r"[A-Za-z0-9][A-Za-z0-9_-]{0,30}",
                name,
            )
            or name.lower() in (
                "ca",
                "server",
                SERVER_NAME.lower(),
            )
        ):
            raise RuntimeError("Invalid VPN profile name")

        if identity_exists(name):
            raise RuntimeError(
                "VPN identity already exists"
            )

        endpoint = console.input(
            "Enter VPS public IPv4 address or hostname: "
        ).strip()

        if not validate_endpoint(endpoint):
            raise RuntimeError("Invalid VPN endpoint")

        export = home / f"{name}.ovpn"

        if os.path.lexists(export):
            raise RuntimeError(
                "An exported profile with this name already exists"
            )

        console.print(
            "\nVPN PROFILE REVIEW",
            style=f"bold {GOLD}",
        )

        console.print(f"Profile name: {name}")
        console.print(f"VPN endpoint: {endpoint}:{VPN_PORT}")
        console.print("Authentication: Client certificate")
        console.print("Client private key: Passphrase protected")
        console.print(f"Export location: {export}")

        approval = console.input(
            "\nCreate VPN user? "
            "(yes/y to proceed, no/n or Enter to cancel): "
        ).strip().lower()

        if approval not in ("yes", "y"):
            console.print("Operation cancelled.")
            return False

        console.print(
            "\nCreate a passphrase for the VPN client key.",
            style=GOLD,
        )

        console.print(
            "You will also be asked for the existing CA passphrase."
        )

        easyrsa_command(
            "build-client-full",
            name,
        )

        key_path = PKI_DIR / "private" / f"{name}.key"

        with key_path.open("r") as file:
            header = "".join(
                file.readline() for _ in range(4)
            )

        if (
            "ENCRYPTED PRIVATE KEY" not in header
            and "Proc-Type: 4,ENCRYPTED" not in header
        ):
            raise RuntimeError(
                "Client key encryption not verified"
            )

        subprocess.run(
            [
                "openssl",
                "verify",
                "-purpose",
                "sslclient",
                "-CAfile",
                str(PKI_DIR / "ca.crt"),
                str(
                    PKI_DIR
                    / "issued"
                    / f"{name}.crt"
                ),
            ],
            check=True,
            timeout=20,
        )

        ensure_private_directory(STATE_DIR)
        ensure_private_directory(PROFILE_DIR)

        profile = build_profile(name, endpoint)

        write_private_file(
            PROFILE_DIR / f"{name}.ovpn",
            profile,
        )

        write_private_file(
            export,
            profile,
            owner=(
                account.pw_uid,
                account.pw_gid,
            ),
        )

        console.print(
            "\nVPN USER CREATED: PASS",
            style="bold green",
        )

        console.print(f"Profile: {name}")
        console.print(f"Export: {export}")

        console.print(
            "\nTransfer the .ovpn file using SCP.",
            style=GOLD,
        )

        console.print(
            "Do not share the profile publicly."
        )

        return True

    except (
        OSError,
        RuntimeError,
        ValueError,
        KeyError,
        subprocess.SubprocessError,
        KeyboardInterrupt,
    ) as error:

        console.print(
            f"\nVPN user creation stopped: {error}",
            style="red",
        )

        console.print(
            "Partial certificate or profile files may remain. "
            "Review before retrying."
        )

        return False


if __name__ == "__main__":
    create_vpn_user()