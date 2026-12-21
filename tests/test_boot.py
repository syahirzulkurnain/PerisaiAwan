"""D-07: VPN boot startup, CRL boot guard and removal cleanup."""

import io
import unittest

from contextlib import redirect_stderr

from datetime import datetime, timezone
from unittest import mock

from tests import support  # noqa: F401
from tests.support import Completed, Inputs, TempDirTestCase, quiet

from perisaiawan import vpn_boot_guard, vpn_server, vpn_remove_apply

NOW = datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)

VALID = (
    "lastUpdate=Dec 21 03:12:07 2026 GMT\n"
    "nextUpdate=Jun 19 03:12:07 2027 GMT\n"
)
EXPIRED = (
    "lastUpdate=Jun 21 03:12:07 2026 GMT\n"
    "nextUpdate=Dec 18 03:12:07 2026 GMT\n"
)
FUTURE = (
    "lastUpdate=Jan 01 00:00:00 2027 GMT\n"
    "nextUpdate=Jun 30 00:00:00 2027 GMT\n"
)


class CrlValidityTests(unittest.TestCase):
    def test_valid_crl_accepted(self):
        vpn_boot_guard.check_crl_dates(VALID, NOW)

    def test_expired_crl_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "expired"):
            vpn_boot_guard.check_crl_dates(EXPIRED, NOW)

    def test_not_yet_valid_crl_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "not yet valid"):
            vpn_boot_guard.check_crl_dates(FUTURE, NOW)

    def test_unreadable_dates_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "unavailable"):
            vpn_boot_guard.check_crl_dates("", NOW)


class BootGuardTestCase(TempDirTestCase):
    def setUp(self):
        super().setUp()

        self.state = self.tmp / "var-lib-perisaiawan"
        self.state.mkdir()
        self.drop_in = (
            self.tmp / "systemd" / "openvpn-server@perisaiawan.service.d"
            / "20-perisaiawan-crl-guard.conf"
        )
        self.guard = self.state / "vpn-boot-guard.py"

        for patch in (
            mock.patch.object(vpn_boot_guard, "STATE_DIR", self.state),
            mock.patch.object(vpn_boot_guard, "PKI_DIR", self.state / "pki"),
            mock.patch.object(vpn_boot_guard, "DATA_DIR", self.tmp / "data"),
            mock.patch.object(vpn_boot_guard, "CONFIG_FILE", self.tmp / "server.conf"),
            mock.patch.object(vpn_boot_guard, "PKI_CRL", self.state / "pki" / "crl.pem"),
            mock.patch.object(vpn_boot_guard, "SERVER_CRL", self.tmp / "data" / "crl.pem"),
            mock.patch.object(vpn_boot_guard, "INDEX_FILE", self.state / "pki" / "index.txt"),
        ):
            patch.start()
            self.addCleanup(patch.stop)


class BootGuardRejectionTests(BootGuardTestCase):
    def test_missing_crl_blocks_startup(self):
        errors = io.StringIO()

        data = self.tmp / "data"
        data.mkdir()
        (self.tmp / "server.conf").write_text(f"crl-verify {data / 'crl.pem'}\n")

        # Ownership/permission checks pass; only the CRL files are absent.
        with mock.patch.object(vpn_boot_guard, "check_path"), \
                mock.patch.object(vpn_boot_guard.sys, "argv", ["guard"]), \
                redirect_stderr(errors):
            code = quiet(vpn_boot_guard.main)

        self.assertEqual(code, 1)
        self.assertIn("BLOCKED", errors.getvalue())
        self.assertIn("crl.pem", errors.getvalue())

    def test_expired_crl_blocks_startup(self):
        data = self.tmp / "data"
        pki = self.state / "pki"
        data.mkdir()
        pki.mkdir()

        for path in (data / "crl.pem", pki / "crl.pem"):
            path.write_text("crl")
        for path in (data / "ca.crt", pki / "ca.crt"):
            path.write_text("ca")
        (self.tmp / "server.conf").write_text(f"crl-verify {data / 'crl.pem'}\n")
        (pki / "index.txt").write_text("")

        def openssl(*arguments):
            if "-nextupdate" in arguments:
                return EXPIRED
            return ""

        with mock.patch.object(vpn_boot_guard, "check_path"), \
                mock.patch.object(vpn_boot_guard, "openssl", side_effect=openssl), \
                mock.patch.object(vpn_boot_guard.sys, "argv", ["guard"]), \
                mock.patch.object(vpn_boot_guard, "datetime") as clock:
            clock.now.return_value = NOW
            clock.strptime = datetime.strptime
            errors = io.StringIO()

            with redirect_stderr(errors):
                code = quiet(vpn_boot_guard.main)

        self.assertEqual(code, 1)
        self.assertIn("CRL has expired", errors.getvalue())


class BootConfigurationTestCase(TempDirTestCase):
    def setUp(self):
        super().setUp()

        self.state = self.tmp / "state"
        self.state.mkdir()
        self.guard = self.state / "vpn-boot-guard.py"
        self.drop_in = self.tmp / "unit.d" / "20-perisaiawan-crl-guard.conf"
        self.commands = []
        self.enabled = "disabled"
        self.guard_result = Completed(0)

        for patch in (
            mock.patch.object(vpn_server, "STATE_DIR", self.state),
            mock.patch.object(vpn_server, "BOOT_GUARD", self.guard),
            mock.patch.object(vpn_server, "BOOT_DROP_IN", self.drop_in),
            mock.patch.object(vpn_server, "ensure_private_directory"),
            mock.patch.object(vpn_server.os, "chmod"),
            mock.patch.object(vpn_server, "checked_command", side_effect=self.checked),
            mock.patch.object(vpn_server, "run_command", side_effect=self.run_command),
            mock.patch.object(
                vpn_server.subprocess, "run",
                side_effect=lambda *a, **k: self.guard_result,
            ),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def checked(self, command):
        self.commands.append(command)

        if command[:2] == ["systemctl", "enable"]:
            self.enabled = "enabled"

        return ""

    def run_command(self, command):
        if command[:2] == ["systemctl", "is-enabled"]:
            return Completed(0 if self.enabled == "enabled" else 1, self.enabled + "\n")

        raise AssertionError(command)


class BootConfigurationTests(BootConfigurationTestCase):
    def test_install_writes_guard_and_drop_in(self):
        vpn_server.install_boot_guard()

        self.assertEqual(
            self.guard.read_bytes(),
            vpn_server.BOOT_GUARD_SOURCE.read_bytes(),
        )
        content = self.drop_in.read_text()
        self.assertIn("[Service]", content)
        self.assertIn(f"ExecStartPre=/usr/bin/python3 -I {self.guard}", content)
        self.assertIn(["systemctl", "daemon-reload"], self.commands)
        self.assertTrue(vpn_server.boot_guard_installed())

    def test_enable_boot_startup(self):
        summary = vpn_server.enable_boot_startup()

        self.assertEqual(summary, "ENABLED (CRL guard active)")
        self.assertIn(["systemctl", "enable", vpn_server.SERVICE], self.commands)

    def test_guard_failure_prevents_enable(self):
        self.guard_result = Completed(1, stderr="VPN BOOT GUARD: BLOCKED - CRL has expired")

        with self.assertRaisesRegex(RuntimeError, "CRL has expired"):
            vpn_server.enable_boot_startup()

        self.assertNotIn(["systemctl", "enable", vpn_server.SERVICE], self.commands)

    def test_status_reports_real_state(self):
        self.assertEqual(vpn_server.boot_status()[0], "DISABLED")

        vpn_server.install_boot_guard()
        self.assertEqual(vpn_server.boot_status()[0], "DISABLED (CRL guard installed)")

        self.enabled = "enabled"
        self.assertEqual(vpn_server.boot_status()[0], "ENABLED (CRL guard active)")

        self.drop_in.unlink()
        self.assertEqual(vpn_server.boot_status()[0], "ENABLED WITHOUT CRL GUARD")

    def test_modified_drop_in_is_not_trusted(self):
        vpn_server.install_boot_guard()
        self.drop_in.write_text("[Service]\nExecStartPre=/bin/true\n")

        self.assertFalse(vpn_server.boot_guard_installed())

    def test_configure_boot_startup_can_be_cancelled(self):
        config = self.tmp / "server.conf"
        config.write_text("# Managed by PerisaiAwan\n")

        with mock.patch.object(vpn_server, "CONFIG_FILE", config), \
                mock.patch.object(vpn_server.console, "input", Inputs("")):
            result = quiet(vpn_server.configure_boot_startup)

        self.assertIs(result, vpn_server.CANCELLED)
        self.assertNotIn(["systemctl", "enable", vpn_server.SERVICE], self.commands)

    def test_deploy_plan_no_longer_says_pending(self):
        text = (support.ROOT / "perisaiawan" / "vpn_server.py").read_text()

        self.assertNotIn('"Automatic startup: Pending"', text)


class RemovalCleanupTests(TempDirTestCase):
    def test_removal_deletes_boot_configuration(self):
        config = self.tmp / "server.conf"
        drop_in = self.tmp / "unit.d" / "20-perisaiawan-crl-guard.conf"
        guard = self.tmp / "vpn-boot-guard.py"
        data = self.tmp / "data"
        unrelated = self.tmp / "unrelated.conf"

        drop_in.parent.mkdir()
        data.mkdir()
        for path in (config, drop_in, guard, unrelated):
            path.write_text("x")

        commands = []

        with mock.patch.object(vpn_remove_apply, "CONFIG_FILE", config), \
                mock.patch.object(vpn_remove_apply, "DROP_IN", drop_in), \
                mock.patch.object(vpn_remove_apply, "BOOT_GUARD", guard), \
                mock.patch.object(vpn_remove_apply, "VPN_DIRECTORIES", [data]), \
                mock.patch.object(vpn_remove_apply, "STATE_DIR", self.tmp), \
                mock.patch.object(vpn_remove_apply, "validate_delete_paths"), \
                mock.patch.object(
                    vpn_remove_apply, "require_success",
                    side_effect=lambda *command: commands.append(command),
                ):
            vpn_remove_apply.delete_vpn_data()

        for path in (config, drop_in, guard, data, drop_in.parent):
            self.assertFalse(path.exists(), path)

        self.assertTrue(unrelated.exists())
        self.assertIn(("systemctl", "daemon-reload"), commands)

    def test_foreign_drop_in_directory_content_is_kept(self):
        drop_in = self.tmp / "unit.d" / "20-perisaiawan-crl-guard.conf"
        foreign = self.tmp / "unit.d" / "10-admin.conf"
        drop_in.parent.mkdir()
        drop_in.write_text("x")
        foreign.write_text("y")

        with mock.patch.object(vpn_remove_apply, "CONFIG_FILE", self.tmp / "none"), \
                mock.patch.object(vpn_remove_apply, "DROP_IN", drop_in), \
                mock.patch.object(vpn_remove_apply, "BOOT_GUARD", self.tmp / "none2"), \
                mock.patch.object(vpn_remove_apply, "VPN_DIRECTORIES", []), \
                mock.patch.object(vpn_remove_apply, "STATE_DIR", self.tmp), \
                mock.patch.object(vpn_remove_apply, "validate_delete_paths"), \
                mock.patch.object(vpn_remove_apply, "require_success"):
            vpn_remove_apply.delete_vpn_data()

        self.assertFalse(drop_in.exists())
        self.assertTrue(foreign.exists())


if __name__ == "__main__":
    unittest.main()
