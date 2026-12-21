"""D-01 / D-03: administrator creation, password retry and recovery."""

import json
import base64
import unittest

from unittest import mock

from tests import support
from tests.support import Account, Completed, Inputs, TempDirTestCase, quiet

from perisaiawan import administrator as admin
from perisaiawan.stage import CANCELLED

KEY = "ssh-ed25519 " + base64.b64encode(
    b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes(range(32))
).decode() + " tester"

SUPPORTED = {"supported": True, "root": True}


class FakeSystem:
    """Simulated useradd/passwd/userdel and account database."""

    def __init__(self, home_root, passwd_results=(0,), status="P"):
        self.home_root = home_root
        self.accounts = {}
        self.passwd_results = list(passwd_results)
        self.status = status
        self.calls = []

    def add_account(self, name, uid=1001, create_home=True):
        home = self.home_root / name

        if create_home:
            home.mkdir()

        self.accounts[name] = Account(name, uid, home)
        return self.accounts[name]

    def owner(self, path):
        for account in self.accounts.values():
            if support.Path(account.pw_dir) == path:
                return account.pw_uid
        return 0

    def getpwnam(self, name):
        if name not in self.accounts:
            raise KeyError(name)

        return self.accounts[name]

    def run(self, command, **keywords):
        self.calls.append(command)

        if command[0] == "useradd":
            self.add_account(command[-1])
            return Completed(0)

        if command[:2] == ["passwd", "-S"]:
            return Completed(0, f"{command[2]} {self.status} 2026-12-21\n")

        if command[0] == "passwd":
            code = self.passwd_results.pop(0) if self.passwd_results else 1
            self.status = "P" if code == 0 else "L"
            return Completed(code)

        if command[0] == "pgrep":
            return Completed(1)

        if command[0] == "userdel":
            name = command[-1]
            support.shutil.rmtree(self.accounts[name].pw_dir)
            del self.accounts[name]
            return Completed(0)

        raise AssertionError(f"Unexpected command: {command}")

    def commands(self, name):
        return [call for call in self.calls if call[0] == name]


class AdministratorTestCase(TempDirTestCase):
    def setUp(self):
        super().setUp()

        self.home_root = self.tmp / "home"
        self.home_root.mkdir()
        self.state = self.tmp / "state"
        self.state.mkdir()

        patches = [
            mock.patch.object(admin, "HOME_ROOT", self.home_root),
            mock.patch.object(admin, "STATE_DIR", self.state),
            mock.patch.object(admin, "ADMIN_RECORD", self.state / "administrator.json"),
            mock.patch.object(admin, "ensure_private_directory"),
            mock.patch.object(admin, "assess_system", return_value=SUPPORTED),
            mock.patch.object(admin.os, "chown", create=True),
            mock.patch.object(admin.grp, "getgrnam", side_effect=KeyError("none")),
        ]

        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def use_system(self, system):
        for patch in (
            mock.patch.object(admin.subprocess, "run", side_effect=system.run),
            mock.patch.object(admin.pwd, "getpwnam", side_effect=system.getpwnam),
            mock.patch.object(admin, "path_owner", side_effect=system.owner),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def record(self):
        return json.loads((self.state / "administrator.json").read_text())

    def write_record(self, name, uid, status="incomplete"):
        (self.state / "administrator.json").write_text(
            json.dumps({"username": name, "uid": uid, "status": status})
        )

    def setup(self, *answers):
        inputs = Inputs(*answers)

        with mock.patch.object(admin.console, "input", inputs):
            result = quiet(admin.setup_administrator)

        return result, inputs


class CreationTests(AdministratorTestCase):
    def test_successful_creation(self):
        system = FakeSystem(self.home_root, passwd_results=[0])
        self.use_system(system)

        result, _ = self.setup("perisaiadmin", KEY, "y")

        self.assertTrue(result)
        self.assertEqual(self.record()["status"], "complete")
        keys = self.home_root / "perisaiadmin" / ".ssh" / "authorized_keys"
        self.assertTrue(keys.read_text().startswith("ssh-ed25519 "))

    def test_password_mismatch_then_retry_succeeds(self):
        system = FakeSystem(self.home_root, passwd_results=[1, 0])
        self.use_system(system)

        result, inputs = self.setup("perisaiadmin", KEY, "y", "y")

        self.assertTrue(result)
        password_runs = [
            call for call in system.commands("passwd") if call[1] != "-S"
        ]
        self.assertEqual(len(password_runs), 2)
        self.assertTrue(any("Try again?" in prompt for prompt in inputs.prompts))
        self.assertEqual(self.record()["status"], "complete")

    def test_password_attempts_are_bounded(self):
        system = FakeSystem(self.home_root, passwd_results=[1, 1, 1, 1])
        self.use_system(system)

        result, _ = self.setup("perisaiadmin", KEY, "y", "y", "y")

        self.assertFalse(result)
        password_runs = [
            call for call in system.commands("passwd") if call[1] != "-S"
        ]
        self.assertEqual(len(password_runs), admin.MAX_PASSWORD_ATTEMPTS)
        self.assertEqual(self.record()["status"], "incomplete")

    def test_password_retry_can_be_declined(self):
        system = FakeSystem(self.home_root, passwd_results=[1])
        self.use_system(system)

        result, _ = self.setup("perisaiadmin", KEY, "y", "")

        self.assertFalse(result)
        self.assertEqual(self.record()["status"], "incomplete")

    def test_cancel_before_changes(self):
        system = FakeSystem(self.home_root)
        self.use_system(system)

        result, _ = self.setup("perisaiadmin", KEY, "")

        self.assertIs(result, CANCELLED)
        self.assertEqual(system.calls, [])

    def test_existing_account_without_record_is_preserved(self):
        system = FakeSystem(self.home_root)
        system.add_account("perisaiadmin", uid=1000)
        self.use_system(system)

        result, _ = self.setup("perisaiadmin")

        self.assertFalse(result)
        self.assertEqual(system.calls, [])
        self.assertIn("perisaiadmin", system.accounts)

    def test_password_never_passed_on_command_line(self):
        system = FakeSystem(self.home_root, passwd_results=[0])
        self.use_system(system)

        self.setup("perisaiadmin", KEY, "y")

        for call in system.commands("passwd"):
            self.assertIn(call, (["passwd", "perisaiadmin"], ["passwd", "-S", "perisaiadmin"]))


class RecoveryTests(AdministratorTestCase):
    def incomplete(self, system, name="perisaiadmin", uid=1001):
        system.add_account(name, uid=uid)
        self.write_record(name, uid)

    def test_resume_password_setup(self):
        system = FakeSystem(self.home_root, passwd_results=[0], status="L")
        self.incomplete(system)
        self.use_system(system)

        result, _ = self.setup("1")

        self.assertTrue(result)
        self.assertEqual(self.record()["status"], "complete")
        self.assertEqual(system.commands("userdel"), [])

    def test_remove_incomplete_account_with_typed_confirmation(self):
        system = FakeSystem(self.home_root, status="L")
        self.incomplete(system)
        self.use_system(system)

        result, _ = self.setup("2", "perisaiadmin")

        self.assertTrue(result)
        self.assertEqual(
            system.commands("userdel"),
            [["userdel", "--remove", "perisaiadmin"]],
        )
        self.assertFalse((self.state / "administrator.json").exists())

    def test_removal_requires_exact_username(self):
        system = FakeSystem(self.home_root, status="L")
        self.incomplete(system)
        self.use_system(system)

        result, _ = self.setup("2", "yes")

        self.assertIs(result, CANCELLED)
        self.assertEqual(system.commands("userdel"), [])
        self.assertIn("perisaiadmin", system.accounts)

    def test_record_uid_mismatch_blocks_recovery(self):
        system = FakeSystem(self.home_root, status="L")
        system.add_account("perisaiadmin", uid=1005)
        self.write_record("perisaiadmin", 1001)
        self.use_system(system)

        result, inputs = self.setup()

        self.assertFalse(result)
        self.assertEqual(inputs.prompts, [])
        self.assertEqual(system.commands("userdel"), [])

    def test_system_account_is_never_removed(self):
        system = FakeSystem(self.home_root, status="L")
        self.incomplete(system, name="daemonuser", uid=200)
        self.use_system(system)

        result, _ = self.setup()

        self.assertFalse(result)
        self.assertEqual(system.commands("userdel"), [])

    def test_account_in_use_is_not_removed(self):
        system = FakeSystem(self.home_root, status="L")
        self.incomplete(system)

        original = system.run

        def busy(command, **keywords):
            if command[0] == "pgrep":
                system.calls.append(command)
                return Completed(0, "1234\n")
            return original(command, **keywords)

        system.run = busy
        self.use_system(system)

        result, _ = self.setup("2")

        self.assertFalse(result)
        self.assertEqual(system.commands("userdel"), [])

    def test_password_already_set_marks_complete(self):
        system = FakeSystem(self.home_root, status="P")
        self.incomplete(system)
        self.use_system(system)

        result, inputs = self.setup()

        self.assertTrue(result)
        self.assertEqual(inputs.prompts, [])
        self.assertEqual(self.record()["status"], "complete")

    def test_complete_record_does_not_trigger_recovery(self):
        system = FakeSystem(self.home_root)
        system.add_account("perisaiadmin", uid=1001)
        self.write_record("perisaiadmin", 1001, status="complete")
        self.use_system(system)

        result, _ = self.setup("perisaiadmin")

        self.assertFalse(result)
        self.assertEqual(system.commands("userdel"), [])


if __name__ == "__main__":
    unittest.main()
