import os
import uuid
import shutil
import tempfile

from pathlib import Path
from datetime import datetime, timezone

from rich.console import Console

from .pki import PKI_DIR, easyrsa_command
from .backup import ensure_private_directory
from .vpn_server import SERVICE, DATA_DIR
from .vpn_lifecycle import load_vpn_users
from .vpn_boot_guard import (
    verify_boot,
    validate_revocation_index,
    INDEX_FILE,
)
from .vpn_revoke import (
    require_success,
    publish_crl,
    verify_certificate,
    CA_FILE,
    PKI_CRL,
    SERVER_CRL,
)

console = Console()

AUDIT_DIR = PKI_DIR.parent / "crl-renewals"


def get_expiry(crl):
    result = require_success(
        "openssl", "crl",
        "-in", str(crl),
        "-noout", "-nextupdate",
    )

    value = result.stdout.strip().split("=", 1)[1]

    return datetime.strptime(
        value,
        "%b %d %H:%M:%S %Y %Z",
    ).replace(tzinfo=timezone.utc)


def renew_crl():
    console.print(
        "\n[bold #FFB432]RENEW CERTIFICATE REVOCATION LIST[/]"
    )

    if os.geteuid() != 0:
        raise RuntimeError("Administrator access required.")

    require_success(
        "systemctl", "is-active", SERVICE
    )

    verify_boot()

    previous_expiry = get_expiry(SERVER_CRL)

    console.print(
        f"\nCurrent CRL expiry: "
        f"{previous_expiry:%d %b %Y %H:%M:%S UTC}"
    )

    console.print("Existing certificates: Retained")
    console.print("Revoked certificates: Retained")
    console.print("VPN restart: Not required if successful")

    console.print(
        "If renewal fails after it begins, "
        "the VPN service may be stopped for safety.",
        style="yellow",
    )

    confirmation = console.input(
        "\nRenew CRL? "
        "(yes/y to proceed, no/n or Enter to cancel): "
    ).strip().lower()

    if confirmation not in ("yes", "y"):
        console.print("CRL renewal cancelled.")
        return

    ensure_private_directory(AUDIT_DIR)

    evidence = Path(
        tempfile.mkdtemp(
            prefix="crl-renew-",
            dir=AUDIT_DIR,
        )
    )

    shutil.copyfile(
        SERVER_CRL,
        evidence / "previous-crl.pem",
    )

    previous_index = INDEX_FILE.read_bytes()

    guard = "perisaiawan-crl-" + uuid.uuid4().hex[:12]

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

        console.print("\n[1] Generate updated CRL")

        easyrsa_command("gen-crl")

        new_expiry = get_expiry(PKI_CRL)

        if new_expiry <= previous_expiry:
            raise RuntimeError(
                "CRL validity was not extended."
            )

        if INDEX_FILE.read_bytes() != previous_index:
            raise RuntimeError(
                "Certificate database changed during renewal."
            )

        console.print("\n[2] Validate new CRL")

        require_success(
            "openssl", "verify",
            "-purpose", "sslserver",
            "-CAfile", str(CA_FILE),
            "-CRLfile", str(PKI_CRL),
            "-crl_check",
            str(DATA_DIR / "server.crt"),
        )

        result = require_success(
            "openssl", "crl",
            "-in", str(PKI_CRL),
            "-noout", "-text",
        )

        validate_revocation_index(
            INDEX_FILE.read_text(encoding="utf-8"),
            result.stdout,
            datetime.now(timezone.utc),
        )

        for user in load_vpn_users():
            if user["status"] == "VALID":
                verify_certificate(
                    PKI_DIR / "issued" / f"{user['name']}.crt",
                    PKI_CRL,
                )

        console.print("Revocation records: VERIFIED")
        console.print("Valid certificates: VERIFIED")

        console.print("\n[3] Publish updated CRL")

        publish_crl()

        verify_boot()

        require_success(
            "systemctl", "is-active", SERVICE
        )

        require_success(
            "systemctl", "stop", guard + ".timer"
        )

    except BaseException:
        console.print(
            "\nCRL renewal failed or was interrupted.",
            style="red",
        )

        try:
            require_success(
                "systemctl", "stop", SERVICE
            )

            require_success(
                "systemctl", "stop", guard + ".timer"
            )

            console.print(
                "VPN service stopped. "
                "CRL recovery required before restart.",
                style="yellow",
            )

        except Exception:
            console.print(
                "Emergency stop could not be confirmed. "
                "Check service status immediately.",
                style="red",
            )

        raise

    console.print(
        "\nCRL RENEWAL: PASS",
        style="bold green",
    )

    console.print(
        f"Previous expiry: "
        f"{previous_expiry:%d %b %Y %H:%M:%S UTC}"
    )

    console.print(
        f"New expiry: "
        f"{new_expiry:%d %b %Y %H:%M:%S UTC}"
    )

    console.print("VPN service: Active")
    console.print(f"Evidence: {evidence}")


if __name__ == "__main__":
    try:
        renew_crl()

    except KeyboardInterrupt:
        console.print("\nOperation interrupted.")

    except Exception as error:
        console.print(
            f"ERROR: {error}",
            style="red",
            markup=False,
        )