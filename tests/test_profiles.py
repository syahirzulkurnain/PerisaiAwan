"""D-06: managed exported profile identification and cleanup."""

import os
import unittest

from unittest import mock

from tests import support
from tests.support import Account, TempDirTestCase

from perisaiawan import vpn_users

CURRENT_CA = "-----BEGIN CERTIFICATE-----\nCURRENT\n-----END CERTIFICATE-----"
OLD_CA = "-----BEGIN CERTIFICATE-----\nPREVIOUS\n-----END CERTIFICATE-----"


def profile(name, ca):
    return (
        "# PerisaiAwan VPN Profile\n"
        f"# Identity: {name}\n\nclient\n\n<ca>\n{ca}\n</ca>\n\n"
        "<key>\nencrypted\n</key>\n"
    )


class ProfileTestCase(TempDirTestCase):
    def setUp(self):
        super().setUp()

        self.home_root = self.tmp / "home"
        self.admin_home = self.home_root / "perisaiadmin"
        self.admin_home.mkdir(parents=True)
        self.uid = 1000
        self.owners = {}

        self.accounts = [Account("perisaiadmin", 1000, self.admin_home)]

        for patch in (
            mock.patch.object(vpn_users, "HOME_ROOT", self.home_root),
            mock.patch.object(
                support.sys.modules["pwd"], "getpwall",
                side_effect=lambda: self.accounts,
            ),
            mock.patch.object(
                vpn_users, "path_owner",
                side_effect=lambda path: self.owners.get(path, self.uid),
            ),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def export(self, filename, content):
        path = self.admin_home / filename
        path.write_text(content)
        return path

    def exports(self):
        return vpn_users.managed_exports(CURRENT_CA)


class IdentificationTests(ProfileTestCase):
    def test_profile_header_parsing(self):
        self.assertEqual(vpn_users.profile_identity(profile("client01", CURRENT_CA)), "client01")
        self.assertIsNone(vpn_users.profile_identity("client\nremote x 1194\n"))
        self.assertEqual(vpn_users.embedded_ca(profile("a", CURRENT_CA)), CURRENT_CA)

    def test_current_deployment_export_is_selected(self):
        path = self.export("client01.ovpn", profile("client01", CURRENT_CA))

        self.assertEqual(self.exports(), [path])

    def test_timestamped_menu_export_is_selected(self):
        path = self.export(
            "client01-export-20261221-031500.ovpn",
            profile("client01", CURRENT_CA),
        )

        self.assertEqual(self.exports(), [path])

    def test_export_name_pattern(self):
        self.assertTrue(vpn_users.export_name_matches("a.ovpn", "a"))
        self.assertTrue(vpn_users.export_name_matches("a-export-20261221-031500.ovpn", "a"))
        self.assertFalse(vpn_users.export_name_matches("a-copy.ovpn", "a"))
        self.assertFalse(vpn_users.export_name_matches("ab.ovpn", "a"))

    def test_unrelated_profiles_are_never_selected(self):
        self.export("work.ovpn", "client\nremote vpn.example 1194\n")
        self.export("client02.ovpn", profile("client02", OLD_CA))
        self.export("renamed.ovpn", profile("client03", CURRENT_CA))
        self.export("notes.txt", profile("notes", CURRENT_CA))

        self.assertEqual(self.exports(), [])

    def test_system_accounts_and_other_roots_are_skipped(self):
        other = self.tmp / "srv" / "svc"
        other.mkdir(parents=True)
        (other / "client01.ovpn").write_text(profile("client01", CURRENT_CA))
        self.accounts.append(Account("svc", 1001, other))
        self.accounts.append(Account("daemon", 1, self.admin_home))

        self.assertEqual(self.exports(), [])

    @unittest.skipUnless(hasattr(os, "symlink"), "symlinks unavailable")
    def test_symlinked_profile_is_not_selected(self):
        target = self.tmp / "elsewhere.ovpn"
        target.write_text(profile("client01", CURRENT_CA))

        try:
            (self.admin_home / "client01.ovpn").symlink_to(target)
        except OSError:
            self.skipTest("symlink creation not permitted")

        self.assertEqual(self.exports(), [])

    def test_file_owned_by_another_user_is_not_selected(self):
        path = self.export("client01.ovpn", profile("client01", CURRENT_CA))
        self.owners[path] = 0

        self.assertEqual(self.exports(), [])
        self.assertIsNone(vpn_users.read_owned_profile(path, self.uid))


class StaleExportTests(ProfileTestCase):
    def test_previous_deployment_export_is_stale(self):
        path = self.export("client01.ovpn", profile("client01", OLD_CA))

        self.assertTrue(vpn_users.stale_export(path, "client01", self.uid, CURRENT_CA))

    def test_current_export_is_not_stale(self):
        path = self.export("client01.ovpn", profile("client01", CURRENT_CA))

        self.assertFalse(vpn_users.stale_export(path, "client01", self.uid, CURRENT_CA))

    def test_unrelated_file_with_same_name_is_not_stale(self):
        path = self.export("client01.ovpn", "client\nremote vpn.example 1194\n")

        self.assertFalse(vpn_users.stale_export(path, "client01", self.uid, CURRENT_CA))

    def test_identity_mismatch_is_not_stale(self):
        path = self.export("client01.ovpn", profile("other", OLD_CA))

        self.assertFalse(vpn_users.stale_export(path, "client01", self.uid, CURRENT_CA))


if __name__ == "__main__":
    unittest.main()
