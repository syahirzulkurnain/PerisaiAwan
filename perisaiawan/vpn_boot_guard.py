import os
import re
import stat
import sys
import subprocess

from pathlib import Path
from datetime import datetime, timezone

STATE_DIR = Path("/var/lib/perisaiawan")
PKI_DIR = STATE_DIR / "pki"

DATA_DIR = Path("/etc/openvpn/server/perisaiawan")
CONFIG_FILE = Path("/etc/openvpn/server/perisaiawan.conf")

PKI_CRL = PKI_DIR / "crl.pem"
SERVER_CRL = DATA_DIR / "crl.pem"
INDEX_FILE = PKI_DIR / "index.txt"


def check_path(path, directory=False):
    info = path.lstat()

    expected_type = (
        stat.S_ISDIR(info.st_mode)
        if directory
        else stat.S_ISREG(info.st_mode)
    )

    if (
        not expected_type
        or info.st_uid != 0
        or info.st_mode & 0o022
    ):
        raise RuntimeError(f"Unsafe path: {path}")


def openssl(*arguments):
    result = subprocess.run(
        ["/usr/bin/openssl", *arguments],
        capture_output=True,
        text=True,
        timeout=20,
        env={**os.environ, "LC_ALL": "C"},
    )

    if result.returncode != 0:
        raise RuntimeError("OpenSSL verification failed")

    return result.stdout


def parse_expiry(value):
    if len(value) == 13:
        century = "19" if int(value[:2]) >= 50 else "20"
        value = century + value

    return datetime.strptime(
        value,
        "%Y%m%d%H%M%SZ",
    ).replace(tzinfo=timezone.utc)


def check_crl_dates(dates, now):
    """Reject a CRL that is not yet valid or has expired.

    `dates` is the output of `openssl crl -noout -lastupdate -nextupdate`.
    """
    values = dict(
        line.split("=", 1)
        for line in dates.splitlines()
        if "=" in line
    )

    try:
        last_update = datetime.strptime(
            values["lastUpdate"].strip(),
            "%b %d %H:%M:%S %Y %Z",
        ).replace(tzinfo=timezone.utc)

        next_update = datetime.strptime(
            values["nextUpdate"].strip(),
            "%b %d %H:%M:%S %Y %Z",
        ).replace(tzinfo=timezone.utc)

    except (KeyError, ValueError):
        raise RuntimeError("CRL validity dates unavailable")

    if now < last_update:
        raise RuntimeError("CRL is not yet valid")

    if now >= next_update:
        raise RuntimeError("CRL has expired; renew the CRL")


def validate_revocation_index(index, crl_text, now):
    serials = {
        int(serial.replace(":", ""), 16)
        for serial in re.findall(
            r"Serial Number:\s*([0-9A-Fa-f:]+)",
            crl_text,
        )
    }

    for line in index.splitlines():
        if not line.strip():
            continue

        fields = line.split("\t")

        if len(fields) != 6:
            raise RuntimeError("Invalid PKI database entry")

        status, expiry, revoked, serial, filename, subject = fields

        if status not in ("V", "R", "E"):
            raise RuntimeError("Unknown certificate status")

        expires = parse_expiry(expiry)

        serial_number = int(serial, 16)

        if (
            status == "R"
            and expires > now
            and serial_number not in serials
        ):
            raise RuntimeError(
                "Revoked certificate missing from CRL"
            )

        if (
            status == "V"
            and expires > now
            and serial_number in serials
        ):
            raise RuntimeError(
                "Certificate database conflicts with CRL"
            )


def verify_boot():
    for directory in (
        STATE_DIR,
        PKI_DIR,
        DATA_DIR,
    ):
        check_path(directory, directory=True)

    for file in (
        CONFIG_FILE,
        INDEX_FILE,
        PKI_CRL,
        SERVER_CRL,
        PKI_DIR / "ca.crt",
        DATA_DIR / "ca.crt",
        DATA_DIR / "server.crt",
    ):
        check_path(file)

    config = CONFIG_FILE.read_text(encoding="utf-8")

    directives = [
        line.split()
        for line in config.splitlines()
        if line.strip().startswith("crl-verify ")
    ]

    if directives != [["crl-verify", str(SERVER_CRL)]]:
        raise RuntimeError("Unexpected CRL configuration")

    if PKI_CRL.read_bytes() != SERVER_CRL.read_bytes():
        raise RuntimeError("Deployed CRL is out of sync")

    if (
        PKI_DIR.joinpath("ca.crt").read_bytes()
        != DATA_DIR.joinpath("ca.crt").read_bytes()
    ):
        raise RuntimeError("Certificate authority mismatch")

    if not SERVER_CRL.stat().st_mode & stat.S_IROTH:
        raise RuntimeError("Deployed CRL is not publicly readable")

    check_crl_dates(
        openssl(
            "crl",
            "-in", str(SERVER_CRL),
            "-noout",
            "-lastupdate",
            "-nextupdate",
        ),
        datetime.now(timezone.utc),
    )

    openssl(
        "verify",
        "-purpose", "sslserver",
        "-CAfile", str(DATA_DIR / "ca.crt"),
        "-CRLfile", str(SERVER_CRL),
        "-crl_check",
        str(DATA_DIR / "server.crt"),
    )

    crl_text = openssl(
        "crl",
        "-in", str(SERVER_CRL),
        "-noout",
        "-text",
    )

    validate_revocation_index(
        INDEX_FILE.read_text(encoding="utf-8"),
        crl_text,
        datetime.now(timezone.utc),
    )

    print("VPN BOOT GUARD: PASS")


def self_test():
    now = datetime(
        2026, 12, 21,
        tzinfo=timezone.utc,
    )

    index = (
        "R\t490101000000Z\t261220000000Z"
        "\tABCD\tunknown\t/CN=test"
    )

    validate_revocation_index(
        index,
        "Serial Number: ABCD",
        now,
    )

    print("Valid revocation record: PASS")

    try:
        validate_revocation_index(
            index,
            "",
            now,
        )

    except RuntimeError:
        print("Missing revoked serial rejection: PASS")

    else:
        raise RuntimeError("Invalid CRL was accepted")

    print("VPN BOOT GUARD SELF-TEST: PASS")


def main():
    try:
        if sys.argv[1:] == ["--self-test"]:
            self_test()

        elif not sys.argv[1:]:
            verify_boot()

        else:
            raise RuntimeError("Unsupported argument")

        return 0

    except Exception as error:
        print(
            f"VPN BOOT GUARD: BLOCKED - {error}",
            file=sys.stderr,
        )

        return 1


if __name__ == "__main__":
    sys.exit(main())