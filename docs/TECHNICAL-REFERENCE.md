# PerisaiAwan Technical Reference

Release: **v0.2.0-beta**. This document describes how PerisaiAwan works, what
it changes on the server, and how it recovers from failures. For a
step-by-step deployment, see the [Beginner's Deployment Guide](BEGINNERS-GUIDE.md).

## Contents

- [Design approach and safeguards](#design-approach-and-safeguards)
- [Session requirements](#session-requirements)
- [Quick Deployment stages](#quick-deployment-stages)
- [Recovery behaviour](#recovery-behaviour)
- [Packages and system changes](#packages-and-system-changes)
- [VPN profiles](#vpn-profiles)
- [VPN server removal](#vpn-server-removal)
- [Validation status](#validation-status)
- [Running the tests](#running-the-tests)

## Design approach and safeguards

The main risk when hardening a remote server is losing access to it. Changes
therefore follow a staged workflow. The safeguards below apply where stated.
Not every operation has automatic rollback.

| Safeguard | Where it applies |
|---|---|
| Preflight checks | Change workflows check the operating system, root access and existing configuration before acting. They stop for manual review when they find custom SSH `Match` rules, existing UFW or NAT rules, or an existing Fail2Ban installation. |
| Configuration previews | SSH hardening, firewall and Fail2Ban have a preview mode that changes nothing. These workflows and VPN networking display the planned settings before asking to apply them. Package installations are simulated first and refused if they would upgrade or remove other packages. |
| Explicit confirmation | Every change requires a `yes` or `y` answer. Higher-risk changes also ask the operator to confirm recovery access and a recent backup. |
| Configuration backups | Backup & Restore archives SSH, UFW and Fail2Ban configuration with a SHA-256 checksum. Quick Deployment does not move past its backup stage until a backup passes checksum verification. |
| Guarded changes and timed rollback | SSH hardening, firewall activation, Fail2Ban deployment, VPN networking and the network changes made during VPN server removal arm a 300-second systemd rollback timer. The change is reverted unless access is confirmed in time. VPN user revocation arms a separate safety timer that stops the VPN service if the revocation does not complete. |
| Administrator session verification | SSH hardening, firewall, Fail2Ban and VPN networking changes are applied by a non-root sudo administrator over SSH, then confirmed from a second, new SSH session before they are kept. |
| Deployment reassessment | Quick Deployment re-reads the server state after every stage and marks each stage `READY`, `PENDING` or `REVIEW`. State left by an interrupted or failed PerisaiAwan stage is recognised and offered as a retry (`PENDING`). A stage marked `REVIEW` stops the wizard for manual inspection. |
| Stage outcome reporting | Each stage exits with success (0), failure (1) or cancellation (2). Quick Deployment reports a failed stage as `STAGE FAILED` and a cancelled stage as `Stage cancelled`, and never continues with success guidance. |

Administrator creation, PKI creation, VPN server configuration, VPN user
creation, CRL renewal and system updates are confirmed before they run but do
not have automatic rollback. Administrator, Fail2Ban and PKI stages can be
retried after a failure (see [Recovery behaviour](#recovery-behaviour)).

## Session requirements

PerisaiAwan is launched with:

```bash
sudo --preserve-env=SSH_CONNECTION /bin/sh -c 'cd /opt/perisaiawan && .venv/bin/python -m perisaiawan'
```

It uses two environment variables to confirm who is making changes and how
they are connected:

- `SUDO_USER` identifies the administrator who launched PerisaiAwan through sudo.
- `SSH_CONNECTION` identifies the SSH session in use, including its port.

sudo resets the environment by default, which removes `SSH_CONNECTION`. The
launch command preserves it. If it is missing, Apply mode for SSH hardening,
firewall and Fail2Ban is refused, Quick Deployment cannot verify the
administrator session, and VPN networking and server removal will not run.

Creating and exporting VPN profiles requires `SUDO_USER` to be a non-root
administrator, because profiles are written to that administrator's home
directory.

## Quick Deployment stages

| # | Stage | Action | Guarded (5-minute verification) |
|---|---|---|---|
| 1 | VPS Compatibility | Checks Ubuntu 24.04, root and `/dev/net/tun` | - |
| 2 | Configuration Backup | Creates and verifies a configuration backup | - |
| 3 | Administrator Session | Creates the sudo administrator with an ED25519 key, or resumes or removes an incomplete one | - |
| 4 | SSH Hardening | Key-only SSH, root login disabled | Yes |
| 5 | Firewall Protection | Enables UFW | Yes |
| 6 | Intrusion Protection | Installs and enables Fail2Ban for SSH | Yes |
| 7 | VPN PKI | Creates the encrypted CA, server certificate, CRL and tls-crypt key | - |
| 8 | VPN Server | Configures and starts OpenVPN; enables boot startup with the CRL guard | - |
| 9 | VPN Network | Forwarding, NAT, UDP 1194 and private-destination blocking | Yes |
| 10 | VPN Session Control | Enables the local OpenVPN management socket | - |
| 11 | VPN User Profile | Creates the first VPN profile | - |

Stages 4 onward require a verified administrator session: PerisaiAwan
launched through sudo by a non-root member of the `sudo` group over SSH.

Verification commands, run from a new administrator SSH session:

| Stage | Command |
|---|---|
| SSH Hardening | Shown on screen: `sudo --preserve-env=SSH_CONNECTION /usr/bin/python3 /var/lib/perisaiawan/ssh-transactions/<id>/helper.py verify` |
| Firewall Protection | `sudo /var/lib/perisaiawan/verify-firewall "$SSH_CONNECTION"` |
| Intrusion Protection | `sudo /var/lib/perisaiawan/verify-intrusion "$SSH_CONNECTION"` |
| VPN Network | `sudo /var/lib/perisaiawan/verify-network "$SSH_CONNECTION"` |

## Recovery behaviour

A typing mistake or a late verification does not block Quick Deployment.
Run Quick Deployment again; the affected stage is shown as `PENDING` with a
recovery option. Only state that PerisaiAwan can prove it created is changed.

| Situation | Recovery offered |
|---|---|
| Administrator password not set (mismatch or interrupted) | Up to three password attempts during setup. On the next run: resume password setup, or remove the incomplete account after typing its username. Only the account recorded in `/var/lib/perisaiawan/administrator.json` is eligible; it must not be in use. Existing accounts are never modified. |
| Fail2Ban verification not completed (rollback ran) | The stage can be retried and reuses the installed package. Allowed only when the sole non-package file is PerisaiAwan's disabled jail and no packaged Fail2Ban configuration was modified. Third-party installations stay in `REVIEW`. |
| CA passphrase mismatch during PKI creation | An incomplete PKI with no keys, certificates or certificate records can be removed after confirmation and created again. If the encrypted CA already exists, only the missing server certificate, CRL or tls-crypt steps are completed. Any other PKI state stays in `REVIEW` and is never deleted. |
| VPN boot startup not enabled (for example, deployed with v0.1.0-beta) | Quick Deployment offers to enable boot startup with the CRL boot guard. |

The administrator account must still be verified by logging in with its SSH
key and using sudo before SSH hardening is applied.

SSH hardening disables root login, password authentication and
keyboard-interactive authentication. It does not change the SSH port.

If the VPS provider uses an external firewall, allow the SSH port (TCP) and
the VPN port (UDP 1194) there separately.

## Packages and system changes

| Workflow | Packages installed | Main changes |
|---|---|---|
| SSH hardening | None | Adds `/etc/ssh/sshd_config.d/00-perisaiawan.conf` |
| Firewall | None | Enables UFW: deny incoming, allow outgoing, deny routed, allow the SSH port in use |
| Fail2Ban | `fail2ban`, `python3-systemd` | Adds an SSH jail in `/etc/fail2ban/jail.d/99-perisaiawan.local` (5 attempts in 10 minutes, 10-minute ban) |
| VPN PKI | `openvpn`, `easy-rsa` | Creates a passphrase-protected elliptic-curve certificate authority under `/var/lib/perisaiawan/pki`. The server key has no passphrase so that the service can start unattended; it is readable by root only. The CRL is valid for 180 days. |
| VPN server | None | Adds `/etc/openvpn/server/perisaiawan.conf`, runs `openvpn-server@perisaiawan` on UDP 1194 with subnet `10.8.0.0/24`, and enables it at boot with the CRL boot guard (`/var/lib/perisaiawan/vpn-boot-guard.py`, run through the systemd drop-in `openvpn-server@perisaiawan.service.d/20-perisaiawan-crl-guard.conf`) |
| VPN networking | None | Enables IPv4 forwarding and NAT for the VPN subnet, allows UDP 1194 and blocks VPN traffic to private and link-local destinations |
| System Maintenance | Upgrades installed packages | Runs `apt-get upgrade` without removing packages, after a preview and confirmation |

Packages are installed with `--no-install-recommends`. The OpenVPN server uses
TLS 1.2 or later, `tls-crypt`, AES-GCM data ciphers and CRL checking. It pushes
DNS servers 1.1.1.1 and 1.0.0.1 to clients and blocks IPv6 through the tunnel.

The CRL boot guard runs before every OpenVPN start, including at boot, and
blocks the start if the CRL or certificates are missing, invalid, expired or
not yet valid (fail closed).

**CRL renewal.** The CRL is valid for 180 days (`EASYRSA_CRL_DAYS=180`).
**System Maintenance > VPN Certificate & CRL Status** shows its expiry. The
status becomes `REVIEW` at 30 days or fewer.

**System Maintenance > Renew CRL** re-signs the CRL with the CA passphrase.
It requires the VPN service to be active, and arms a 300-second safety timer
that stops the service if renewal does not complete. It validates and
publishes the new CRL without a restart.

Because renewal requires an active service, an expired CRL cannot be renewed
in-app after the guard has stopped the VPN. Renew before expiry.

PerisaiAwan keeps its backups, PKI, profiles and transaction records in
`/var/lib/perisaiawan`, which must be root-owned and private.

## VPN profiles

| Action | Result |
|---|---|
| Create VPN User | Issues a client certificate with a passphrase-protected key (the client key passphrase, then the CA passphrase, are requested). Stores the profile in `/var/lib/perisaiawan/profiles` (root only) and writes a copy to `/home/<administrator>/<profile-name>.ovpn` (owner only, `600`). |
| Export VPN Profile | Writes `<profile-name>-export-<YYYYMMDD-HHMMSS>.ovpn` (UTC) to the administrator's home directory, owned by the administrator with permissions `600`. Revoked or mismatched profiles are not exported. |
| Disconnect VPN User | Ends the current session only. The certificate stays valid and the client may reconnect. |
| Revoke VPN User | Invalidates the certificate permanently and updates the CRL. Requires the CA passphrase. The profile name cannot be reused. |

Profile names: letters, digits, `-` and `_`, starting with a letter or digit,
at most 31 characters; `ca` and `server` are reserved.

Transfer a profile from the client computer, as the administrator:

```bash
scp <ADMIN-USER>@<VPS-IP>:~/<PROFILE-NAME>.ovpn .
```

Add `-P <ssh-port>` if SSH does not use port 22. Delete the copy from the
VPS once the transfer is complete. Treat VPN profiles as sensitive
credentials.

## VPN server removal

**VPN Server Management > Remove VPN Server** shows a preview, requires
typing `REMOVE`, and applies the network changes under a guarded rollback
verified from a new administrator session. It permanently deletes the managed
PKI and VPN profiles and removes the boot startup configuration. Exported
profiles in administrator home directories that were issued by the deployment
are listed and deleted only after confirmation; other `.ovpn` files are never
touched. Copies already transferred to other devices cannot be removed from
the server. They stop working because the CA is deleted, but should still be
deleted securely.

## Validation status

The v0.1.0-beta release completed a full fresh-server UAT on an Ubuntu 24.04
VPS. The result was CONDITIONAL PASS: 38 test cases, with core security and VPN
functions working (SSH hardening, UFW, Fail2Ban, OpenVPN connectivity without
IPv6 or DNS leaks, revocation, CRL renewal, backup, removal and
redeployment). The main weakness found was recovery from failed or
interrupted stages.

Version 0.2.0-beta fixes the seven UAT defects. It passed an 18-case regression
test on a freshly installed Ubuntu 24.04 VPS, covering administrator,
Fail2Ban and PKI recovery, stage outcome reporting, VPN removal and
redeployment, client connectivity, reboot persistence, and CRL rejection by
the boot guard under systemd. See the [changelog](../CHANGELOG.md).

| Area | Current status |
|---|---|
| Automated regression tests | `tests/`, Python `unittest`. Privileged operations are mocked. The suite also passes on Ubuntu 24.04. |
| v0.2.0-beta fresh-server regression | Passed (18 of 18 cases) on Ubuntu 24.04. |
| Independent security review | Pending. |
| Configuration restore | Staging only. Backups are extracted to a private staging directory and live configuration is not restored. |
| VPN boot startup | Enabled by deployment with a CRL boot guard. Verified across a reboot; a missing or expired CRL blocks startup. |
| IPv6 and DNS leak protection | Verified with a Windows OpenVPN Connect client (v0.1.0-beta and v0.2.0-beta). Not tested with other clients. |
| System update recovery | Update application and failure recovery require further testing. |
| CRL recovery | An expired or damaged CRL blocks VPN startup (fail closed). Rebuilding a damaged CRL is not automated. Routine CRL renewal is available. |
| Administrator accounts created by v0.1.0-beta | Not recorded as PerisaiAwan-created, so a partial account from v0.1.0-beta is not eligible for in-app removal. |
| Security assessment | Selected baseline inspection, not a complete audit. |

## Running the tests

On a development machine with Python 3.12 or later and the requirements
installed:

```bash
python -m unittest discover -s tests -t .
```

Windows is supported for interface development and preview only. One test,
which depends on symbolic links, is skipped on Windows.

---

[Back to README](../README.md) · [Beginner's Deployment Guide](BEGINNERS-GUIDE.md)
