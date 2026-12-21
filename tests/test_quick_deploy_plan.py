"""Quick Deployment reassessment offers recovery instead of blocking."""

import unittest

from unittest import mock

from tests import support  # noqa: F401
from tests.support import TempDirTestCase

from perisaiawan import quick_deploy

SSHD = "\n".join([
    "permitrootlogin no",
    "passwordauthentication no",
    "kbdinteractiveauthentication no",
    "pubkeyauthentication yes",
    "authenticationmethods publickey",
])
REAL_PATH = quick_deploy.Path

UFW = "Status: active\nDefault: deny (incoming)\n22/tcp ALLOW IN Anywhere # PerisaiAwan SSH\n"


class PlanTestCase(TempDirTestCase):
    def setUp(self):
        super().setUp()

        self.probes = {
            ("sshd", "-T"): SSHD,
            ("ufw", "status", "verbose"): UFW,
            ("systemctl", "is-active", "fail2ban.service"): "inactive",
            ("sysctl", "-n", "net.ipv4.ip_forward"): "0",
            ("iptables", "-t", "nat", "-S", "POSTROUTING"): "",
        }
        self.admin_ready = True
        self.record = None
        self.intrusion = "clean"
        self.pki = "absent"

        tun = self.tmp / "tun"
        tun.write_text("")

        for patch in (
            mock.patch.object(quick_deploy, "assess_system",
                              return_value={"supported": True, "root": True}),
            mock.patch.object(quick_deploy, "Path",
                              side_effect=lambda value: tun if value == "/dev/net/tun"
                              else REAL_PATH(value)),
            mock.patch.object(quick_deploy, "backup_ready", return_value=True),
            mock.patch.object(quick_deploy, "administrator_ready",
                              side_effect=lambda: self.admin_ready),
            mock.patch.object(quick_deploy, "load_record",
                              side_effect=lambda: self.record),
            mock.patch.object(quick_deploy, "probe",
                              side_effect=lambda *command: self.probes.get(command)),
            mock.patch.object(quick_deploy, "previous_attempt_state",
                              side_effect=self.intrusion_state),
            mock.patch.object(quick_deploy, "pki_state",
                              side_effect=lambda: self.pki),
            mock.patch.object(quick_deploy, "PKI_DIR", self.tmp / "pki"),
            mock.patch.object(quick_deploy, "CONFIG_FILE", self.tmp / "server.conf"),
            mock.patch.object(quick_deploy, "DATA_DIR", self.tmp / "data"),
            mock.patch.object(quick_deploy, "connected_users",
                              side_effect=RuntimeError("no socket")),
            mock.patch.object(quick_deploy, "load_vpn_users",
                              side_effect=RuntimeError("no pki")),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def intrusion_state(self):
        if self.intrusion == "review":
            raise RuntimeError("third-party")
        return self.intrusion

    def stage(self, name):
        for stage in quick_deploy.deployment_plan():
            if stage["name"] == name:
                return stage
        raise AssertionError(f"{name} not assessed")


class AdministratorPlanTests(PlanTestCase):
    def test_incomplete_administrator_is_offered_recovery(self):
        self.admin_ready = False
        self.record = {"username": "perisaiadmin", "uid": 1000, "status": "incomplete"}

        stage = self.stage("Administrator Session")

        self.assertEqual(stage["status"], "PENDING")
        self.assertEqual(stage["action"], "administrator")
        self.assertIn("Incomplete administrator perisaiadmin", stage["details"])


class IntrusionPlanTests(PlanTestCase):
    def test_rolled_back_fail2ban_is_retryable(self):
        self.intrusion = "resume"

        stage = self.stage("Intrusion Protection")

        self.assertEqual(stage["status"], "PENDING")
        self.assertEqual(stage["action"], "intrusion")

    def test_third_party_fail2ban_requires_review(self):
        self.intrusion = "review"

        stage = self.stage("Intrusion Protection")

        self.assertEqual(stage["status"], "REVIEW")
        self.assertIsNone(stage["action"])


class PkiPlanTests(PlanTestCase):
    def test_empty_incomplete_pki_is_retryable(self):
        self.pki = "empty"

        stage = self.stage("VPN PKI")

        self.assertEqual(stage["status"], "PENDING")
        self.assertEqual(stage["action"], "pki")

    def test_resumable_pki_is_offered_completion(self):
        self.pki = "resumable"

        self.assertEqual(self.stage("VPN PKI")["action"], "pki")

    def test_unknown_pki_requires_review(self):
        self.pki = "review"

        stage = self.stage("VPN PKI")

        self.assertEqual(stage["status"], "REVIEW")
        self.assertIsNone(stage["action"])


class BootPlanTests(PlanTestCase):
    def setUp(self):
        super().setUp()
        (self.tmp / "server.conf").write_text("x")
        self.probes[("systemctl", "is-active", quick_deploy.SERVICE)] = "active"

    def assess(self, enabled, guarded):
        with mock.patch.object(quick_deploy, "validate_startup"), \
                mock.patch.object(
                    quick_deploy, "boot_status",
                    return_value=("STATE", enabled, guarded),
                ):
            return self.stage("VPN Server")

    def test_boot_disabled_is_pending_not_ready(self):
        stage = self.assess(False, False)

        self.assertEqual(stage["status"], "PENDING")
        self.assertEqual(stage["action"], "boot")

    def test_enabled_without_guard_is_pending(self):
        self.assertEqual(self.assess(True, False)["action"], "boot")

    def test_enabled_with_guard_is_ready(self):
        self.assertEqual(self.assess(True, True)["status"], "READY")

    def test_boot_action_runs_enable_boot(self):
        self.assertEqual(
            quick_deploy.ACTIONS["boot"],
            ("vpn_server", "--enable-boot"),
        )


if __name__ == "__main__":
    unittest.main()
