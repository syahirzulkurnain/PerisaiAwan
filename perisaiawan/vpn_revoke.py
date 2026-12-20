import os
import re
import time
import uuid
import shutil
import tempfile
import subprocess
from pathlib import Path

from rich.console import Console

from .pki import PKI_DIR, easyrsa_command
from .vpn_server import DATA_DIR, CONFIG_FILE, SERVICE
from .vpn_lifecycle import load_vpn_users
from .vpn_control import connected_users, disconnect_user
from .backup import ensure_private_directory

console = Console()

GOLD = "#FFB432"

CA_FILE = PKI_DIR / "ca.crt"
PKI_CRL = PKI_DIR / "crl.pem"
SERVER_CRL = DATA_DIR / "crl.pem"
AUDIT_DIR = PKI_DIR.parent / "revocations"


def run(*command):
    return subprocess.run(
        list(command),
        capture_output=True,
        text=True,
        timeout=60,
        env={**os.environ, "LC_ALL": "C"},
    )


def require_success(*command):
    result = run(*command)

    if result.returncode != 0:
        raise RuntimeError(
            result.stderr.strip()
            or f"Command failed: {command[0]}"
        )

    return result


def validate_name(name):
    return bool(
        re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", name)
    )


def find_user(name):
    matches = [
        user for user in load_vpn_users()
        if user["name"] == name
    ]

    if len(matches) != 1:
        raise RuntimeError(
            "Profile not found or certificate identity is ambiguous."
        )

    return matches[0]


def verify_certificate(cert, crl, revoked=False):
    result = run(
        "openssl", "verify",
        "-purpose", "sslclient",
        "-CAfile", str(CA_FILE),
        "-CRLfile", str(crl),
        "-crl_check",
        str(cert),
    )

    output = result.stdout + result.stderr

    if revoked:
        if (
            result.returncode != 0
            and "error 23 at 0 depth" in output.lower()
            and "certificate revoked" in output.lower()
        ):
            return

        raise RuntimeError(
            "Certificate revocation could not be verified."
        )

    if result.returncode != 0:
        raise RuntimeError(
            "Certificate validation failed."
        )


def online(name):
    return any(
        user["name"] == name
        for user in connected_users()
    )


def publish_crl():
    fd, temporary = tempfile.mkstemp(
        prefix=".crl-",
        dir=DATA_DIR,
    )

    try:
        with os.fdopen(fd, "wb") as file:
            file.write(PKI_CRL.read_bytes())
            os.fchmod(file.fileno(), 0o644)
            file.flush()
            os.fsync(file.fileno())

        os.replace(temporary, SERVER_CRL)

        directory = os.open(DATA_DIR, os.O_DIRECTORY)

        try:
            os.fsync(directory)
        finally:
            os.close(directory)

    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def revoke_vpn_user():
    console.print(
        "\n[bold #FFB432]REVOKE VPN USER[/]"
    )

    if os.geteuid() != 0:
        console.print(
            "Administrator access required.",
            style="red",
        )
        return

    name = console.input(
        "\nEnter VPN profile name to revoke: "
    ).strip()

    if not validate_name(name):
        console.print(
            "Invalid profile name.",
            style="red",
        )
        return

    user = find_user(name)

    if user["status"] != "VALID":
        raise RuntimeError(
            "Only valid certificates can be revoked."
        )

    certificate = PKI_DIR / "issued" / f"{name}.crt"

    if not certificate.is_file():
        raise RuntimeError("Certificate not found.")

    require_success(
        "systemctl", "is-active", SERVICE
    )

    config = CONFIG_FILE.read_text(encoding="utf-8")

    crl_directives = [
        line.split()
        for line in config.splitlines()
        if line.strip().startswith("crl-verify ")
    ]

    if crl_directives != [["crl-verify", str(SERVER_CRL)]]:
        raise RuntimeError(
            "Unexpected server CRL configuration."
        )

    if PKI_CRL.read_bytes() != SERVER_CRL.read_bytes():
        raise RuntimeError(
            "PKI and deployed CRL differ. Repair required."
        )

    verify_certificate(
        certificate,
        SERVER_CRL,
    )

    is_online = online(name)

    console.print("\nVPN REVOCATION REVIEW")
    console.print(f"Profile: {name}")
    console.print("Certificate: VALID")
    console.print(
        f"Connection: {'ONLINE' if is_online else 'OFFLINE'}"
    )
    console.print("Action: Permanent certificate revocation")
    console.print("Existing profile copies will be retained.")

    console.print(
        "\nWarning: This operation cannot be undone.",
        style="yellow",
    )

    console.print(
        "If revocation fails after it begins, "
        "the VPN service will be stopped for safety. "
        "This may disconnect all VPN users.",
        style="yellow",
    )

    confirmation = console.input(
        "\nRevoke VPN user? "
        "(yes/y to proceed, no/n or Enter to cancel): "
    ).strip().lower()

    if confirmation not in ("yes", "y"):
        console.print("Revocation cancelled.")
        return

    ensure_private_directory(AUDIT_DIR)

    evidence = Path(
        tempfile.mkdtemp(
            prefix=f"{name}-",
            dir=AUDIT_DIR,
        )
    )

    certificate_copy = evidence / "certificate.crt"

    shutil.copyfile(
        certificate,
        certificate_copy,
    )

    shutil.copyfile(
        SERVER_CRL,
        evidence / "previous-crl.pem",
    )

    guard = "perisaiawan-revoke-" + uuid.uuid4().hex[:12]

    require_success(
        "systemd-run",
        "--quiet",
        f"--unit={guard}",
        "--on-active=300s",
        "--timer-property=AccuracySec=1s",
        "/usr/bin/systemctl",
        "stop",
        SERVICE,
    )

    try:
        require_success(
            "systemctl", "is-active", guard + ".timer"
        )

        console.print("\nSafety timer armed.")

        console.print("\n[1] Revoke client certificate")
        easyrsa_command("revoke", name)

        if find_user(name)["status"] != "REVOKED":
            raise RuntimeError(
                "Certificate database was not updated."
            )

        console.print("\n[2] Generate updated CRL")
        easyrsa_command("gen-crl")

        console.print("\n[3] Validate updated CRL")

        verify_certificate(
            certificate_copy,
            PKI_CRL,
            revoked=True,
        )

        for other in load_vpn_users():
            if other["status"] == "VALID":
                other_name = other["name"]

                if not validate_name(other_name):
                    raise RuntimeError(
                        "Unsupported certificate identity."
                    )

                verify_certificate(
                    PKI_DIR / "issued" / f"{other_name}.crt",
                    PKI_CRL,
                )

        console.print("Revoked certificate: VERIFIED")
        console.print("Other valid profiles: VERIFIED")

        console.print("\n[4] Publish updated CRL")
        publish_crl()

        verify_certificate(
            certificate_copy,
            SERVER_CRL,
            revoked=True,
        )

        console.print("Deployed CRL: VERIFIED")

        console.print("\n[5] Terminate existing VPN session")

        if online(name):
            disconnect_user(name)

        for attempt in range(10):
            if not online(name):
                break

            time.sleep(1)
        else:
            raise RuntimeError(
                "VPN session remains connected."
            )

        require_success(
            "systemctl", "is-active", SERVICE
        )

        require_success(
            "systemctl", "stop", guard + ".timer"
        )

    except BaseException:
        console.print(
            "\nRevocation interrupted or failed.",
            style="red",
        )

        try:
            require_success(
                "systemctl", "stop", SERVICE
            )

            console.print(
                "VPN service stopped. "
                "CRL recovery required before restart.",
                style="yellow",
            )

            require_success(
                "systemctl", "stop", guard + ".timer"
            )

        except Exception:
            console.print(
                "Emergency stop could not be confirmed. "
                "Safety timer may still be active. "
                "Check service status immediately.",
                style="red",
            )

        raise

    console.print(
        "\nVPN USER REVOKED: PASS",
        style="bold green",
    )

    console.print(f"Profile: {name}")
    console.print("Certificate: REVOKED")
    console.print("Connection: OFFLINE")
    console.print("CRL: Updated")
    console.print("VPN server: Active")
    console.print(f"Evidence: {evidence}")


def main():
    try:
        revoke_vpn_user()

    except KeyboardInterrupt:
        console.print("\nOperation interrupted.")

    except Exception as error:
        console.print(
            f"\nERROR: {error}",
            style="red",
            markup=False,
        )


if __name__ == "__main__":
    main()