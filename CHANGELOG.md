# Changelog

All notable changes to PerisaiAwan are documented here.

## v0.2.0-beta - 2026-12-21

A remediation release. It fixes the seven defects found during the
v0.1.0-beta fresh-server user acceptance test (UAT). No new features were
added. This is still beta software and is not production-ready.

### Fixed

- **Administrator setup recovery.** A failed or interrupted password setup no
  longer blocks Quick Deployment. PerisaiAwan records the account it creates in
  `/var/lib/perisaiawan/administrator.json`. On the next run, an incomplete
  account can be resumed, or removed after its username is typed. Removal is
  refused unless the account matches the record (uid, home directory and
  ownership) and has no running processes. Existing accounts that PerisaiAwan
  did not create are never modified.
- **Password retry.** Administrator password setup allows up to three
  attempts, and each retry can be declined. The password is entered only into
  `passwd` and is never logged, stored or passed as an argument.
- **Stage outcome reporting.** Every stage now exits with success (0), failure
  (1) or cancellation (2). Quick Deployment reports `STAGE FAILED` or
  `Stage cancelled`, and shows the administrator reconnect guidance only after
  success. An interrupted stage counts as a failure.
- **Fail2Ban redeployment after rollback.** If verification is not completed
  in time, the existing rollback still disables Fail2Ban. The stage can now be
  retried and reuses the installed package. A retry is allowed only when the
  sole non-package file is PerisaiAwan's disabled jail, no packaged Fail2Ban
  configuration was modified and the service is inactive. Third-party
  installations still require manual review.
- **Incomplete PKI recovery.** After a failed CA creation (for example, a
  passphrase mismatch), an incomplete PKI that contains no keys, certificates
  or certificate records can be removed after confirmation and created again.
  If the encrypted CA already exists, it is kept and only the missing steps are
  completed. Any other PKI state requires manual review and is never deleted
  automatically.
- **Exported VPN profiles on removal.** VPN server removal lists the exported
  profiles in administrator home directories that were issued by the current
  deployment, and deletes them only after a separate confirmation. Other
  `.ovpn` files are never touched. Creating a profile whose exported file is
  left over from a previous deployment offers to replace it.
- **VPN boot startup.** Deployment now enables `openvpn-server@perisaiawan` at
  boot behind a CRL boot guard. The guard is a systemd `ExecStartPre` drop-in
  that runs a root-owned copy of the guard before every start. Startup is
  blocked if the CRL or certificates are missing, invalid, expired or not yet
  valid. Status views report the real boot and guard state, and VPN removal
  deletes the startup configuration.

### Changed

- The SSH hardening verification command is printed on a single line.
- VPN user creation states that no files were created when it stops before
  issuing a certificate.
- The README documents recovery behaviour, boot startup and validation status.

### Added

- An automated regression test suite (`tests/`, Python standard library
  `unittest`). Privileged operations are mocked. Run it with
  `python -m unittest discover -s tests -t .`.

### Validation

- The automated suite passes (98 tests) on Windows and Ubuntu 24.04.
- An 18-case fresh-server regression passed on Ubuntu 24.04 LTS. It covered:
  - administrator creation, resume and removal
  - stage outcome reporting
  - Fail2Ban timeout, rollback and retry
  - PKI failure, cleanup and retry
  - full deployment, VPN client connectivity, and IPv6 and DNS leak checks
  - certificate revocation, CRL renewal and backup verification
  - reboot persistence
  - rejection of a missing or expired CRL under systemd
  - VPN removal, redeployment and stale profile replacement

### Upgrading from v0.1.0-beta

- Update the installation, for example by checking out the `v0.2.0-beta` tag
  in `/opt/perisaiawan`, then run Quick Deployment. On an existing deployment,
  the VPN Server stage offers to enable boot startup with the CRL boot guard.
- Administrator accounts created by v0.1.0-beta have no ownership record. A
  partially created account from v0.1.0-beta is therefore not eligible for
  in-app removal and must be reviewed manually.
- After a future application update changes the boot guard, status shows boot
  startup as not guarded until Quick Deployment enables it again.

### Known limitations

- After an incomplete administrator account is removed, Quick Deployment
  still displays the generic administrator reconnect guidance.
- Recovery from an expired or damaged CRL is not automated beyond routine CRL
  renewal. An expired CRL blocks VPN startup by design.
- Configuration restore extracts backups to a staging directory only.
- Running several PerisaiAwan instances at the same time is not prevented.
- An independent security review has not been performed.

## v0.1.0-beta

Initial public beta release.
