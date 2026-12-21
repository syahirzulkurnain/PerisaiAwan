"""D-04: Fail2Ban rollback must leave a state that deployment can resume."""

import unittest
import subprocess

from unittest import mock

from tests import support  # noqa: F401
from tests.support import Completed, Inputs, TempDirTestCase, quiet

from perisaiawan import intrusion


class Fail2BanStateTestCase(TempDirTestCase):
    def setUp(self):
        super().setUp()

        self.etc = self.tmp / "etc" / "fail2ban"
        self.config = self.etc / "jail.d" / "99-perisaiawan.local"
        self.link = self.tmp / "state" / "verify-intrusion"
        self.installed = True
        self.verify_output = ""
        self.service = "inactive"
        self.disabled = False

        patches = [
            mock.patch.object(intrusion, "FAIL2BAN_DIR", self.etc),
            mock.patch.object(intrusion, "CONFIG_DIR", self.config.parent),
            mock.patch.object(intrusion, "CONFIG_FILE", self.config),
            mock.patch.object(intrusion, "VERIFY_LINK", self.link),
            mock.patch.object(intrusion, "root_owned", return_value=True),
            mock.patch.object(
                intrusion, "fail2ban_installed",
                side_effect=lambda: self.installed,
            ),
            mock.patch.object(
                intrusion, "checked_command",
                side_effect=self.checked_command,
            ),
            mock.patch.object(
                intrusion, "run_command",
                side_effect=self.run_command,
            ),
        ]

        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def package_files(self):
        return [self.etc / "jail.conf", self.etc / "jail.d" / "defaults-debian.conf"]

    def install_package_files(self):
        for path in self.package_files():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("[DEFAULT]\n")

    def checked_command(self, command):
        if command[:2] == ["dpkg-query", "-L"]:
            return "\n".join(str(path) for path in self.package_files()) + "\n"

        raise AssertionError(command)

    def run_command(self, command):
        if command[:2] == ["dpkg", "--verify"]:
            return Completed(0, self.verify_output)

        if command[:2] == ["systemctl", "disable"]:
            self.disabled = True
            return Completed(0)

        if command[:2] == ["systemctl", "is-active"]:
            return Completed(0 if self.service == "active" else 3, self.service + "\n")

        raise AssertionError(command)

    def rolled_back_state(self, port=22):
        """State left by the rollback helper (UAT D-04 scenario)."""
        self.install_package_files()
        self.config.parent.mkdir(parents=True, exist_ok=True)
        self.config.write_text(intrusion.jail_configuration(port, False))


class PreviousAttemptStateTests(Fail2BanStateTestCase):
    def test_clean_system(self):
        self.installed = False

        self.assertEqual(intrusion.previous_attempt_state(), "clean")

    def test_rolled_back_managed_state_is_resumable(self):
        self.rolled_back_state()

        self.assertEqual(intrusion.previous_attempt_state(), "resume")

    def test_interrupted_before_package_install_is_resumable(self):
        self.installed = False
        self.config.parent.mkdir(parents=True)
        self.config.write_text(intrusion.jail_configuration(22, False))

        self.assertEqual(intrusion.previous_attempt_state(), "resume")

    def test_third_party_installation_is_refused(self):
        self.install_package_files()

        with self.assertRaisesRegex(RuntimeError, "requires review"):
            intrusion.previous_attempt_state()

    def test_unrelated_configuration_file_is_refused(self):
        self.rolled_back_state()
        (self.etc / "jail.d" / "custom.local").write_text("[sshd]\n")

        with self.assertRaisesRegex(RuntimeError, "configuration requires review"):
            intrusion.previous_attempt_state()

    def test_modified_package_file_is_refused(self):
        self.rolled_back_state()
        self.verify_output = f"??5?????? c {self.etc / 'jail.conf'}\n"

        with self.assertRaisesRegex(RuntimeError, "Modified"):
            intrusion.previous_attempt_state()

    def test_edited_managed_file_is_refused(self):
        self.rolled_back_state()
        self.config.write_text(
            intrusion.jail_configuration(22, False) + "ignoreip = 0.0.0.0/0\n"
        )

        with self.assertRaises(RuntimeError):
            intrusion.previous_attempt_state()

    def test_enabled_managed_jail_is_not_treated_as_rolled_back(self):
        self.rolled_back_state()
        self.config.write_text(intrusion.jail_configuration(22, True))

        with self.assertRaises(RuntimeError):
            intrusion.previous_attempt_state()

    def test_missing_documentation_files_are_ignored(self):
        self.rolled_back_state()
        self.verify_output = "missing     /usr/share/doc/fail2ban/README.md\n"

        self.assertEqual(intrusion.previous_attempt_state(), "resume")

    def test_running_service_is_refused(self):
        self.rolled_back_state()
        self.service = "active"

        with self.assertRaisesRegex(RuntimeError, "already running"):
            intrusion.previous_attempt_state()

    def test_pending_transaction_is_refused(self):
        self.rolled_back_state()
        self.link.parent.mkdir(parents=True)
        self.link.write_text("helper")

        with self.assertRaisesRegex(RuntimeError, "transaction"):
            intrusion.previous_attempt_state()

    def test_managed_configuration_matcher(self):
        self.assertTrue(
            intrusion.managed_inactive_configuration(
                intrusion.jail_configuration(2222, False)
            )
        )
        self.assertFalse(
            intrusion.managed_inactive_configuration(
                intrusion.jail_configuration(2222, True)
            )
        )
        self.assertFalse(intrusion.managed_inactive_configuration("[sshd]\n"))


class RedeploymentTests(Fail2BanStateTestCase):
    def test_retry_after_rollback_restages_managed_config(self):
        """Second attempt must not fail on the existing directory or file."""
        self.rolled_back_state()

        apt = subprocess.CalledProcessError(100, "apt-get")

        with mock.patch.object(
            intrusion, "preflight",
            return_value=("perisaiadmin", "a 1 b 22", 22, True),
        ), mock.patch.object(intrusion.console, "input", Inputs("y")), \
                mock.patch.object(intrusion.subprocess, "run", side_effect=apt):
            result = quiet(intrusion.apply_intrusion_protection)

        self.assertFalse(result)
        self.assertTrue(self.disabled)
        self.assertEqual(
            self.config.read_text(),
            intrusion.jail_configuration(22, False),
        )
        # The failed retry leaves the same resumable state again.
        self.assertEqual(intrusion.previous_attempt_state(), "resume")

    def test_fresh_install_still_refuses_existing_file(self):
        """Without resume, the original exclusive-create safeguard remains."""
        self.rolled_back_state()

        with mock.patch.object(
            intrusion, "preflight",
            return_value=("perisaiadmin", "a 1 b 22", 22, False),
        ), mock.patch.object(intrusion.console, "input", Inputs("y")):
            result = quiet(intrusion.apply_intrusion_protection)

        self.assertFalse(result)

    def test_cancel_returns_cancelled(self):
        with mock.patch.object(
            intrusion, "preflight",
            return_value=("perisaiadmin", "a 1 b 22", 22, False),
        ), mock.patch.object(intrusion.console, "input", Inputs("")):
            result = quiet(intrusion.apply_intrusion_protection)

        self.assertIs(result, intrusion.CANCELLED)


class RollbackHelperTests(unittest.TestCase):
    def test_rollback_helper_writes_the_resumable_configuration(self):
        """The helper restores inactive.conf, which preflight accepts."""
        self.assertIn("config.write_text(expected_inactive)", intrusion.HELPER)
        self.assertIn('"disable", "--now", "fail2ban.service"', intrusion.HELPER)


if __name__ == "__main__":
    unittest.main()
