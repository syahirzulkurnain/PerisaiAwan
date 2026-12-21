![PerisaiAwan - VPS Security & OpenVPN Management Toolkit](assets/branding/github-banner.png)

# PerisaiAwan

VPS Security & OpenVPN Management Toolkit

Secure. Simple. Yours.

[![Version](https://img.shields.io/badge/version-v0.2.0--beta-orange)](https://github.com/syahirzulkurnain/PerisaiAwan/releases/tag/v0.2.0-beta)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Ubuntu 24.04 LTS](https://img.shields.io/badge/Ubuntu-24.04%20LTS-E95420?logo=ubuntu&logoColor=white)](#requirements)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white)](#requirements)

Developed by Syahir Zulkurnain.

## Overview

PerisaiAwan is an interactive terminal toolkit for securing an Ubuntu VPS and
running a personal OpenVPN server on it. A single menu guides the operator
through server hardening, VPN deployment, VPN user profiles, configuration
backups and routine maintenance. Each workflow shows what it will change and
asks for confirmation before it applies anything.

The toolkit is intended for:

- Individual VPS operators securing a single server
- Self-hosted VPN users running a personal OpenVPN service
- Cybersecurity learners studying server hardening and VPN operations
- Laboratory and evaluation environments

Version 0.2.0-beta is an early public beta. It remediates the defects found
in the v0.1.0-beta fresh-server UAT and passed a fresh-server regression test.
It is not a production-ready or enterprise security product and does not replace an independent security
assessment.

## Design Approach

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
| Stage outcome reporting | Each stage exits with success, failure or cancellation. Quick Deployment reports a failed stage as `STAGE FAILED` and never continues with success guidance. |

Administrator creation, PKI creation, VPN server configuration, VPN user
creation, CRL renewal and system updates are confirmed before they run but do
not have automatic rollback. Administrator, Fail2Ban and PKI stages can be
retried after a failure (see [Recovery behaviour](#recovery-behaviour)).

## Features

| Module | Capabilities |
|---|---|
| Quick Deployment | Assesses the server and works through deployment one stage at a time: compatibility, configuration backup, administrator session, SSH hardening, firewall, Fail2Ban, VPN PKI, OpenVPN server, VPN networking, session control and the first VPN user profile. Stages already in place are detected and left unchanged. |
| Server Security Management | Hardening preflight, administrator account setup with an ED25519 SSH public key and sudo access, SSH hardening, UFW firewall management, Fail2Ban SSH intrusion protection and security assessment. |
| VPN Server Management | Server status, start, stop and restart with certificate and CRL startup checks, guarded server removal, and deployment through the Quick Deployment wizard. |
| VPN User Management | Create, list, export, disconnect and revoke VPN profiles, and view connected users. |
| Security Assessment | Read-only report covering the operating system, resources, administrator access, TUN device, SSH authentication settings, UFW, Fail2Ban and OpenVPN status. |
| Backup & Restore | Create, list, label and verify configuration backups, and restore a backup to a private staging directory for review. |
| System Maintenance | System health, package list refresh, update preview and application, VPN certificate and CRL status, VPN boot startup status and CRL renewal. |

## Requirements

- Ubuntu 24.04 LTS VPS with systemd. Server management is disabled on other releases.
- Python 3.12, the Ubuntu 24.04 default.
- Root access for initial setup, then a non-root administrator account in the `sudo` group.
- SSH access and a provider recovery console.
- Public IPv4 connectivity and a TUN device (`/dev/net/tun`).
- UFW installed. The firewall stage enables it, and the PKI and VPN networking stages require it to be active.
- A dedicated server without conflicting firewall, NAT or routing configuration.

Windows is supported for interface development and preview only.

## Getting Started

> **Beta software:** Use a disposable VPS or lab environment first.
> Review the source and confirm recovery access before running privileged
> operations. Do not deploy on production infrastructure without independent
> security validation.

### 1. Prepare an SSH key on your local computer

The administrator account accepts ED25519 public keys only.

```bash
ssh-keygen -t ed25519
```

Transfer only the public key to the VPS. Keep the private key and its
passphrase on your local computer.

### 2. Install prerequisites

On your Ubuntu VPS:

```bash
sudo apt update
sudo apt install git python3-venv ufw
```

### 3. Clone the repository

```bash
sudo git clone https://github.com/syahirzulkurnain/PerisaiAwan.git /opt/perisaiawan
```

To install a specific published release, clone its tag instead. For this
release:

```bash
sudo git clone --branch v0.2.0-beta --single-branch https://github.com/syahirzulkurnain/PerisaiAwan.git /opt/perisaiawan
```

Replace the tag to use another release, for example `v0.1.0-beta`.

### 4. Set up the Python environment

```bash
sudo python3 -m venv /opt/perisaiawan/.venv
sudo /opt/perisaiawan/.venv/bin/python -m pip install -r /opt/perisaiawan/requirements.txt
```

### 5. Launch PerisaiAwan

Run this from an SSH session on the VPS:

```bash
sudo --preserve-env=SSH_CONNECTION /bin/sh -c 'cd /opt/perisaiawan && .venv/bin/python -m perisaiawan'
```

Select **Quick Deployment** and follow the interactive instructions.

### Session requirements

PerisaiAwan uses two environment variables to confirm who is making changes and
how they are connected:

- `SUDO_USER` identifies the administrator who launched PerisaiAwan through sudo.
- `SSH_CONNECTION` identifies the SSH session in use, including its port.

sudo resets the environment by default, which removes `SSH_CONNECTION`. The
launch command preserves it. If it is missing, Apply mode for SSH hardening, firewall
and Fail2Ban is refused, Quick Deployment cannot verify the administrator
session, and VPN networking and server removal will not run.

### Typical first deployment

1. Launch PerisaiAwan over SSH and open Quick Deployment. After the
   compatibility check, the first stage creates a configuration backup.
2. If no verified administrator session is detected, Quick Deployment offers to
   create an administrator account. Enter a username (default `perisaiadmin`)
   and your ED25519 public key, then set a password for sudo. Root access is
   retained at this point.
3. Reconnect as the administrator using your SSH key, confirm that sudo works,
   and launch Quick Deployment again.
4. Continue through each stage. Guarded stages display a verification command
   that must be run from a new SSH session before the rollback timer expires.
   Keep the original session open until the stage reports a pass.
5. The PKI stage asks for a CA passphrase, which is needed again whenever
   certificates are issued or revoked.
6. The VPN server stage enables boot startup. A CRL boot guard runs before
   every OpenVPN start and blocks the start if the CRL or certificates are
   missing, invalid or expired.

### Recovery behaviour

A typing mistake or a late verification no longer blocks Quick Deployment.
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

### Packages and system changes

| Workflow | Packages installed | Main changes |
|---|---|---|
| SSH hardening | None | Adds `/etc/ssh/sshd_config.d/00-perisaiawan.conf` |
| Firewall | None | Enables UFW: deny incoming, allow outgoing, deny routed, allow the SSH port in use |
| Fail2Ban | `fail2ban`, `python3-systemd` | Adds an SSH jail in `/etc/fail2ban/jail.d/99-perisaiawan.local` (5 attempts in 10 minutes, 10-minute ban) |
| VPN PKI | `openvpn`, `easy-rsa` | Creates a passphrase-protected certificate authority under `/var/lib/perisaiawan/pki` |
| VPN server | None | Adds `/etc/openvpn/server/perisaiawan.conf`, runs `openvpn-server@perisaiawan` on UDP 1194 with subnet `10.8.0.0/24`, and enables it at boot with the CRL boot guard (`/var/lib/perisaiawan/vpn-boot-guard.py`, run through the systemd drop-in `openvpn-server@perisaiawan.service.d/20-perisaiawan-crl-guard.conf`) |
| VPN networking | None | Enables IPv4 forwarding and NAT for the VPN subnet, allows UDP 1194 and blocks VPN traffic to private and link-local destinations |
| System Maintenance | Upgrades installed packages | Runs `apt-get upgrade` without removing packages, after a preview and confirmation |

Packages are installed with `--no-install-recommends`. The OpenVPN server uses
TLS 1.2 or later, `tls-crypt`, AES-GCM data ciphers and CRL checking. It pushes
DNS servers 1.1.1.1 and 1.0.0.1 to clients and blocks IPv6 through the tunnel.

PerisaiAwan keeps its backups, PKI, profiles and transaction records in
`/var/lib/perisaiawan`, which must be root-owned and private.

## VPN Client Setup

1. Create a profile through **VPN User Management > Create VPN User**, or in the
   final Quick Deployment stage. Enter a profile name, set a passphrase for the
   client key and enter the CA passphrase. The profile is stored on the server
   in `/var/lib/perisaiawan/profiles`, readable by root only.
2. Export it through **VPN User Management > Export VPN Profile**. PerisaiAwan
   must be launched through sudo from the administrator account. The export is
   written to the administrator's home directory as
   `<profile-name>-export-<YYYYMMDD-HHMMSS>.ovpn` (UTC timestamp), owned by the
   administrator with permissions `600`. Revoked or mismatched profiles are not
   exported.
3. Transfer the file from your local computer:

   ```bash
   scp <admin-user>@<vps-address>:~/<profile-name>-export-<timestamp>.ovpn .
   ```

   Add `-P <ssh-port>` if SSH does not use port 22. The exported file belongs
   to the administrator, so the transfer does not need sudo. Delete the
   exported copy from the VPS once the transfer is complete.
4. Import the profile into an OpenVPN-compatible client.
5. Connect using the client key passphrase.
6. Verify connectivity and confirm that your public IPv4 address is the VPS
   address.

Disconnecting a user ends the current session only. The certificate stays
valid and the client may reconnect. Revoking a user invalidates the
certificate permanently.

Treat VPN profiles as sensitive credentials. Do not commit them to GitHub
or share them publicly.

## Validation Status

The v0.1.0-beta release completed a full fresh-server UAT on an Ubuntu 24.04
VPS. The result was CONDITIONAL PASS: 38 test cases, with core security and VPN
functions working (SSH hardening, UFW, Fail2Ban, OpenVPN connectivity
without IPv6 or DNS leaks, revocation, CRL renewal, backup, removal and
redeployment). The main weakness found was recovery from failed or
interrupted stages.

Version 0.2.0-beta fixes the seven UAT defects. It passed an 18-case regression
test on a freshly installed Ubuntu 24.04 VPS, covering administrator,
Fail2Ban and PKI recovery, stage outcome reporting, VPN removal and
redeployment, client connectivity, reboot persistence, and CRL rejection by
the boot guard under systemd. See the [changelog](CHANGELOG.md) for details.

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

Run the tests on a development machine with:

```bash
python -m unittest discover -s tests -t .
```

## Security Considerations

Always maintain recovery access and a recent backup before applying changes.

Configuration backups cover SSH, UFW and Fail2Ban settings only. They do not
include the VPN PKI, OpenVPN configuration or client profiles.

Never publish private SSH keys, VPN profiles, CA keys, server credentials,
personal configuration archives or production server information.

Removing the VPN server permanently deletes its managed PKI and VPN profiles,
and removes the boot startup configuration. Exported profiles in
administrator home directories that were issued by the deployment are listed
and deleted only after confirmation; other `.ovpn` files are never touched.
Copies already transferred to other devices cannot be removed from the server.
They stop working because the CA is deleted, but should still be deleted
securely.

## License

Released under the [MIT License](LICENSE).

Copyright (c) 2026 Syahir Zulkurnain.
