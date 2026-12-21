"""D-05: incomplete PKI detection, safe cleanup, retry and protection."""

import unittest
import subprocess

from unittest import mock

from tests import support  # noqa: F401
from tests.support import Inputs, TempDirTestCase, quiet

from perisaiawan import pki

ENCRYPTED_KEY = "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n"
PLAIN_KEY = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
CERT = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
SERVER = pki.SERVER_NAME


class PkiTestCase(TempDirTestCase):
    def setUp(self):
        super().setUp()

        self.pki = self.tmp / "pki"

        for patch in (
            mock.patch.object(pki, "PKI_DIR", self.pki),
            mock.patch.object(pki, "root_owned", return_value=True),
            mock.patch.object(pki, "ensure_private_directory"),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def write(self, relative, content=""):
        path = self.pki / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        return path

    def skeleton(self):
        """Exact state observed in UAT after build-ca failed (D-05)."""
        for directory in (
            "certs_by_serial", "inline", "issued", "private", "reqs",
            "revoked/certs_by_serial", "revoked/private_by_serial",
            "revoked/reqs_by_serial",
        ):
            (self.pki / directory).mkdir(parents=True, exist_ok=True)

        self.write("index.txt")
        self.write("index.txt.attr", "unique_subject = no\n")
        self.write("openssl-easyrsa.cnf", "# easy-rsa\n")
        self.write("serial", "01\n")

    def ca(self, key=ENCRYPTED_KEY):
        self.skeleton()
        self.write("ca.crt", CERT)
        self.write("private/ca.key", key)

    def complete(self):
        self.ca()
        self.write(f"issued/{SERVER}.crt", CERT)
        self.write(f"private/{SERVER}.key", PLAIN_KEY)
        self.write(f"reqs/{SERVER}.req", "req")
        self.write("crl.pem", "crl")
        self.write("tls-crypt.key", "tls")
        self.write("index.txt", f"V\t290325000000Z\t\t01\tunknown\t/CN={SERVER}\n")


class PkiStateTests(PkiTestCase):
    def test_absent(self):
        self.assertEqual(pki.pki_state(), "absent")

    def test_failed_ca_creation_skeleton_is_empty(self):
        self.skeleton()

        self.assertEqual(pki.pki_state(), "empty")

    def test_complete_pki(self):
        self.complete()

        self.assertEqual(pki.pki_state(), "complete")

    def test_existing_encrypted_ca_is_resumable(self):
        self.ca()

        self.assertEqual(pki.pki_state(), "resumable")

    def test_server_request_without_certificate_is_resumable(self):
        self.ca()
        self.write(f"private/{SERVER}.key", PLAIN_KEY)
        self.write(f"reqs/{SERVER}.req", "req")

        self.assertEqual(pki.pki_state(), "resumable")

    def test_unencrypted_ca_key_requires_review(self):
        self.ca(key=PLAIN_KEY)

        self.assertEqual(pki.pki_state(), "review")

    def test_ca_key_without_certificate_requires_review(self):
        self.skeleton()
        self.write("private/ca.key", ENCRYPTED_KEY)

        self.assertEqual(pki.pki_state(), "review")

    def test_client_identity_requires_review(self):
        self.ca()
        self.write("issued/client01.crt", CERT)
        self.write("private/client01.key", ENCRYPTED_KEY)

        self.assertEqual(pki.pki_state(), "review")

    def test_index_record_without_files_requires_review(self):
        self.skeleton()
        self.write("index.txt", "V\t290325000000Z\t\t01\tunknown\t/CN=client01\n")

        self.assertEqual(pki.pki_state(), "review")

    def test_inline_key_bundle_is_key_material(self):
        self.skeleton()
        self.write("inline/client01.inline", "<key>...</key>")

        self.assertEqual(pki.pki_state(), "review")

    def test_not_root_owned_requires_review(self):
        self.skeleton()

        with mock.patch.object(pki, "root_owned", return_value=False):
            self.assertEqual(pki.pki_state(), "review")


class CleanupTests(PkiTestCase):
    def test_remove_empty_skeleton(self):
        self.skeleton()

        quiet(pki.remove_incomplete_pki)

        self.assertFalse(self.pki.exists())

    def test_valid_ca_is_never_removed(self):
        self.ca()

        with self.assertRaises(RuntimeError):
            pki.remove_incomplete_pki()

        self.assertTrue((self.pki / "private" / "ca.key").exists())

    def test_complete_pki_is_never_removed(self):
        self.complete()

        with self.assertRaises(RuntimeError):
            pki.remove_incomplete_pki()

        self.assertTrue((self.pki / "ca.crt").exists())

    def test_offer_cleanup_can_be_declined(self):
        self.skeleton()

        with mock.patch.object(pki.console, "input", Inputs("")):
            quiet(pki.offer_cleanup)

        self.assertTrue(self.pki.exists())


class DeploymentRetryTests(PkiTestCase):
    """Simulated Easy-RSA: build-ca fails on passphrase mismatch."""

    def easyrsa(self, fail_build_ca):
        calls = []

        def command(*arguments):
            calls.append(arguments)

            if arguments == ("init-pki",):
                self.skeleton()

            elif arguments[-1] == "build-ca":
                if fail_build_ca:
                    raise subprocess.CalledProcessError(1, "easyrsa build-ca")
                self.write("ca.crt", CERT)
                self.write("private/ca.key", ENCRYPTED_KEY)

            elif arguments[0] == "build-server-full":
                self.write(f"issued/{SERVER}.crt", CERT)
                self.write(f"private/{SERVER}.key", PLAIN_KEY)

            elif arguments[0] == "sign-req":
                self.write(f"issued/{SERVER}.crt", CERT)

            elif arguments == ("gen-crl",):
                self.write("crl.pem", "crl")

        return calls, command

    def deploy(self, state, answers, fail_build_ca=False):
        calls, command = self.easyrsa(fail_build_ca)

        def run(arguments, **keywords):
            if arguments[0] == "openvpn":
                self.write("tls-crypt.key", "tls")
            return support.Completed(0)

        with mock.patch.object(pki, "preflight", return_value=state), \
                mock.patch.object(pki, "easyrsa_command", side_effect=command), \
                mock.patch.object(pki, "validate_pki"), \
                mock.patch.object(pki.os, "chmod"), \
                mock.patch.object(pki.subprocess, "run", side_effect=run), \
                mock.patch.object(pki.console, "input", Inputs(*answers)):
            result = quiet(pki.deploy_pki)

        return result, calls

    def test_failed_ca_creation_then_cleanup_and_retry(self):
        result, _ = self.deploy("absent", ["y", "y"], fail_build_ca=True)

        self.assertFalse(result)
        self.assertFalse(self.pki.exists(), "empty PKI removed after consent")

        result, calls = self.deploy("absent", ["y"])

        self.assertTrue(result)
        self.assertEqual(pki.pki_state(), "complete")
        self.assertIn(("--req-cn=PerisaiAwan-CA", "build-ca"), calls)

    def test_retry_from_kept_empty_skeleton(self):
        self.skeleton()

        result, calls = self.deploy("empty", ["y"])

        self.assertTrue(result)
        self.assertEqual(pki.pki_state(), "complete")
        self.assertEqual(calls[0], ("init-pki",))

    def test_resume_keeps_existing_ca(self):
        self.ca()
        original = (self.pki / "private" / "ca.key").read_text()

        result, calls = self.deploy("resumable", ["y"])

        self.assertTrue(result)
        self.assertNotIn(("init-pki",), calls)
        self.assertFalse(any(call[-1] == "build-ca" for call in calls))
        self.assertEqual((self.pki / "private" / "ca.key").read_text(), original)

    def test_resume_signs_existing_server_request(self):
        self.ca()
        self.write(f"private/{SERVER}.key", PLAIN_KEY)
        self.write(f"reqs/{SERVER}.req", "req")

        result, calls = self.deploy("resumable", ["y"])

        self.assertTrue(result)
        self.assertIn(("sign-req", "server", SERVER), calls)

    def test_cancel_returns_cancelled_without_changes(self):
        self.skeleton()

        result, calls = self.deploy("empty", [""])

        self.assertIs(result, pki.CANCELLED)
        self.assertEqual(calls, [])
        self.assertTrue(self.pki.exists())


if __name__ == "__main__":
    unittest.main()
