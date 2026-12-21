"""D-02: stage results must map to real exit statuses."""

import re
import unittest

from unittest import mock

from tests import support  # noqa: F401  (installs POSIX stubs)
from tests.support import Completed, Inputs, quiet

from perisaiawan import stage, quick_deploy

STAGE_MODULES = {
    "backup": "create_backup",
    "administrator": "setup_administrator",
    "ssh_hardening": "main",
    "firewall": "main",
    "intrusion": "main",
    "pki": "deploy_pki",
    "vpn_server": "main",
    "vpn_network": "main",
    "vpn_control": "enable_session_control",
    "vpn_users": "create_vpn_user",
}


class ExitCodeTests(unittest.TestCase):
    def test_success_values(self):
        self.assertEqual(stage.exit_code(True), stage.EXIT_SUCCESS)
        self.assertEqual(stage.exit_code("folder"), stage.EXIT_SUCCESS)

    def test_failure_values(self):
        self.assertEqual(stage.exit_code(False), stage.EXIT_FAILED)
        self.assertEqual(stage.exit_code(None), stage.EXIT_FAILED)

    def test_cancelled_is_distinct_and_falsy(self):
        self.assertEqual(stage.exit_code(stage.CANCELLED), stage.EXIT_CANCELLED)
        self.assertFalse(stage.CANCELLED)

    def test_run_stage_exits_with_status(self):
        for result, code in (
            (True, 0),
            (False, 1),
            (None, 1),
            (stage.CANCELLED, 2),
        ):
            with self.assertRaises(SystemExit) as raised:
                stage.run_stage(lambda: result)

            self.assertEqual(raised.exception.code, code)

    def test_interrupt_is_failure_not_cancellation(self):
        def interrupted():
            raise KeyboardInterrupt

        with self.assertRaises(SystemExit) as raised:
            quiet(stage.run_stage, interrupted)

        self.assertEqual(raised.exception.code, stage.EXIT_FAILED)

    def test_all_stage_modules_use_run_stage(self):
        root = support.ROOT / "perisaiawan"

        for module, function in STAGE_MODULES.items():
            text = (root / f"{module}.py").read_text(encoding="utf-8")

            self.assertRegex(
                text,
                re.escape(f'if __name__ == "__main__":\n    run_stage({function})'),
                module,
            )


class QuickDeploymentOutcomeTests(unittest.TestCase):
    def run_wizard(self, returncode, action="pki", name="VPN PKI"):
        plan = [{
            "name": name,
            "status": "PENDING",
            "details": "",
            "action": action,
        }]

        inputs = Inputs("y", "y", "")

        with mock.patch.object(quick_deploy, "deployment_plan", return_value=plan), \
                mock.patch.object(quick_deploy, "administrator_ready", return_value=True), \
                mock.patch.object(quick_deploy.console, "input", inputs), \
                mock.patch.object(quick_deploy.console, "clear"), \
                mock.patch.object(quick_deploy, "show_plan"), \
                mock.patch.object(quick_deploy.console, "print") as printed, \
                mock.patch.object(
                    quick_deploy.subprocess,
                    "run",
                    return_value=Completed(returncode),
                ):
            quick_deploy.quick_deployment()

        return " ".join(str(call.args[0]) for call in printed.call_args_list if call.args)

    def test_failed_stage_is_reported_as_failure(self):
        output = self.run_wizard(1)

        self.assertIn("STAGE FAILED: VPN PKI", output)

    def test_failed_administrator_stage_shows_no_success_guidance(self):
        output = self.run_wizard(1, "administrator", "Administrator Session")

        self.assertIn("STAGE FAILED", output)
        self.assertNotIn("Reconnect using the administrator", output)

    def test_cancelled_stage_is_reported_as_cancelled(self):
        output = self.run_wizard(stage.EXIT_CANCELLED)

        self.assertIn("Stage cancelled: VPN PKI", output)
        self.assertNotIn("STAGE FAILED", output)

    def test_successful_administrator_stage_gives_reconnect_guidance(self):
        output = self.run_wizard(0, "administrator", "Administrator Session")

        self.assertIn("Reconnect using the administrator", output)


if __name__ == "__main__":
    unittest.main()
