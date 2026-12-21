![PerisaiAwan - VPS Security & OpenVPN Management Toolkit](assets/branding/github-banner.png)

# PerisaiAwan

VPS Security & OpenVPN Management Toolkit

**Secure. Simple. Yours.**

Developed by Syahir Zulkurnain.

[![Version](https://img.shields.io/badge/version-v0.2.0--beta-orange)](https://github.com/syahirzulkurnain/PerisaiAwan/releases/tag/v0.2.0-beta)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Ubuntu 24.04 LTS](https://img.shields.io/badge/Ubuntu-24.04%20LTS-E95420?logo=ubuntu&logoColor=white)](#3-system-requirements)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white)](#3-system-requirements)

## New to Linux or VPS? Start Here

> [!TIP]
> **👉 [Open the Beginner's Deployment Guide](docs/BEGINNERS-GUIDE.md)**
>
> No Linux, SSH or VPN experience is needed. The guide takes you through 20
> steps, from renting an Ubuntu VPS to a working VPN on your Windows computer.
> It tells you exactly which window to use, what to type, what you should
> see, and what to do if something goes wrong.

## Contents

1. [Product overview](#1-product-overview)
2. [Features and capabilities](#2-features-and-capabilities)
3. [System requirements](#3-system-requirements)
4. [Quick Start for experienced users](#4-quick-start-for-experienced-users)
5. [Beginner's Deployment Guide](#5-beginners-deployment-guide)
6. [Security architecture overview](#6-security-architecture-overview)
7. [Troubleshooting](#7-troubleshooting)
8. [Technical documentation](#8-technical-documentation)
9. [Known limitations and beta status](#9-known-limitations-and-beta-status)
10. [License and author](#10-license-and-author)

## 1. Product overview

PerisaiAwan is an interactive terminal toolkit that secures an Ubuntu VPS and
runs your own personal OpenVPN server on it. One menu guides you through
everything, and every change is explained and confirmed before it is applied.

- **Secure.** Key-only SSH, a firewall, intrusion protection, an encrypted
  certificate authority, and a VPN that will not start with an invalid
  revocation list.
- **Simple.** Quick Deployment works out what is already done and guides you
  through the next stage. Risky changes are undone automatically if you lose
  access.
- **Yours.** Your server, your certificate authority and your VPN profiles.
  No third-party VPN provider or account is involved.

PerisaiAwan is intended for:

- individuals securing a single VPS
- self-hosted VPN users who run a personal OpenVPN service
- cybersecurity learners studying server hardening and VPN operations
- laboratory and evaluation environments

```text
 Your device                                   Your Ubuntu VPS
 ┌──────────────────┐    encrypted VPN    ┌───────────────────────────────┐
 │ OpenVPN Connect  │ ══════════════════▶ │ OpenVPN (UDP 1194)            │──▶ Internet
 │ + .ovpn profile  │                     │ UFW · Fail2Ban · key-only SSH │
 └──────────────────┘                     └───────────────────────────────┘
```

## 2. Features and capabilities

| Module | What it does |
|---|---|
| **Quick Deployment** | Assesses the server and completes deployment one stage at a time: compatibility, backup, administrator, SSH hardening, firewall, Fail2Ban, VPN PKI, OpenVPN server, VPN networking, session control and the first VPN profile. Completed stages are detected and left unchanged. Failed stages can be retried. |
| **Server Security Management** | Hardening preflight, administrator account with an ED25519 SSH key and sudo, SSH hardening, UFW firewall and Fail2Ban SSH protection. |
| **VPN Server Management** | Server status, start, stop and restart with certificate and CRL checks, and guarded server removal. |
| **VPN User Management** | Create, list, export, disconnect and revoke VPN profiles, and view connected users. |
| **Security Assessment** | Read-only report covering the operating system, resources, administrator access, SSH, UFW, Fail2Ban and OpenVPN. |
| **Backup & Restore** | Create, list, label and verify configuration backups, and restore a backup to a private staging directory for review. |
| **System Maintenance** | System health, package updates with preview, certificate and CRL status, VPN boot startup status and CRL renewal. |

VPN highlights:

- OpenVPN over UDP 1194 with TLS 1.2 or later, `tls-crypt` and AES-GCM.
- A passphrase-protected client key for every profile.
- DNS through the tunnel (1.1.1.1 / 1.0.0.1) and IPv6 blocked to prevent leaks.
- Starts automatically at boot behind a CRL boot guard.

## 3. System requirements

**Server**

| Requirement | Details |
|---|---|
| Operating system | **Ubuntu 24.04 LTS** with systemd. Other releases are refused. |
| Server type | A new, dedicated VPS without existing firewall, NAT, routing, Fail2Ban or custom SSH `Match` rules |
| Network | Public IPv4 address. TUN device (`/dev/net/tun`, usually available on KVM plans). |
| Access | Root access for the first setup, SSH, and the provider's browser or recovery console |
| Software | `git`, `python3-venv` and `ufw` (Python 3.12 is the Ubuntu 24.04 default) |
| Provider firewall, if any | Allow TCP 22 (SSH) and UDP 1194 (OpenVPN) |

**Your computer**

- An SSH client, such as OpenSSH, which is built into Windows 10 and 11.
- An ED25519 SSH key pair.
- An OpenVPN-compatible client. Validated with OpenVPN Connect for Windows.

Windows is supported for interface development and preview only. Server
management runs on the VPS.

## 4. Quick Start for experienced users

> [!WARNING]
> Beta software. Use a disposable VPS first, review the source and keep the
> provider's recovery console available.

On the VPS, as root or a sudo user:

```bash
sudo apt update
sudo apt install -y git python3-venv ufw
sudo git clone --branch v0.2.0-beta --single-branch https://github.com/syahirzulkurnain/PerisaiAwan.git /opt/perisaiawan
sudo python3 -m venv /opt/perisaiawan/.venv
sudo /opt/perisaiawan/.venv/bin/python -m pip install -r /opt/perisaiawan/requirements.txt
sudo --preserve-env=SSH_CONNECTION /bin/sh -c 'cd /opt/perisaiawan && .venv/bin/python -m perisaiawan'
```

Then choose **1. Quick Deployment**:

1. Create the configuration backup and the administrator account. You need your `ssh-ed25519` public key.
2. Reconnect as the administrator, check `sudo`, and launch PerisaiAwan again from that session. Every later stage must run from the administrator session.
3. Continue stage by stage. SSH hardening, firewall, Fail2Ban and VPN networking display a verification command. Run it from a **new** administrator SSH session within **300 seconds**, or the change is rolled back.
4. The PKI stage creates the CA passphrase. You need it again to create users, revoke users and renew the CRL. It cannot be recovered.
5. The final stage creates a profile at `~/<profile-name>.ovpn` in the administrator's home directory. Copy it to your device:

   ```bash
   scp <ADMIN-USER>@<VPS-IP>:~/<PROFILE-NAME>.ovpn .
   ```

Renew the CRL before its 180-day validity ends (see [CRL renewal](#crl-renewal-every-180-days)).
`--preserve-env=SSH_CONNECTION` is required; the security stages use it to
protect your current session. To use another release, replace the tag, for
example `v0.1.0-beta`.

## 5. Beginner's Deployment Guide

The **[Beginner's Deployment Guide](docs/BEGINNERS-GUIDE.md)** is written for
people with little or no experience of Linux, SSH, certificates or VPNs. Every
step explains what you are doing, why, where to type it, the exact command,
the expected result, and what to do if it fails.

| Part | Steps |
|---|---|
| 1. Prepare | 01 Purchase an Ubuntu VPS · 02 Prepare Windows PowerShell · 03 Generate an SSH key · 04 Configure SSH key access · 05 Connect to the VPS |
| 2. Install | 06 Install prerequisites · 07 Download the release · 08 Install, launch and back up |
| 3. Secure | 09 Create the administrator · 10 Verify administrator access · 11 SSH hardening · 12 Firewall · 13 Intrusion protection |
| 4. Deploy the VPN | 14 VPN PKI · 15 OpenVPN server · 16 VPN networking and session control · 17 First VPN user |
| 5. Connect | 18 Transfer the profile · 19 Import into OpenVPN Connect · 20 Connect and verify |

The guide also includes a
[password and passphrase reference](docs/BEGINNERS-GUIDE.md#passwords-and-passphrases),
which explains every credential you create, who needs it and how to store it.

> [!IMPORTANT]
> **VPN users only need their own `.ovpn` profile and its client key
> passphrase.** They never need the server, administrator or CA credentials.

## 6. Security architecture overview

| Layer | Protection |
|---|---|
| **Access** | A dedicated sudo administrator with an ED25519 key. SSH allows public keys only. Root login and password login are disabled. |
| **Firewall** | UFW denies incoming and routed traffic by default and allows only SSH and, after VPN networking, UDP 1194. |
| **Intrusion protection** | Fail2Ban bans an address for 10 minutes after 5 failed SSH logins in 10 minutes. |
| **Certificate authority** | An elliptic-curve CA with an encrypted private key, stored in `/var/lib/perisaiawan/pki` (root only). Every client key is passphrase protected. |
| **VPN** | OpenVPN with TLS 1.2+, `tls-crypt`, AES-GCM and CRL checking. DNS is pushed through the tunnel, IPv6 is blocked, and VPN clients cannot reach private or link-local addresses. |
| **Fail-closed startup** | A CRL boot guard runs before every OpenVPN start. A missing, invalid or expired CRL or certificate keeps the VPN off. |

How PerisaiAwan protects you while it makes changes:

- **Preview and confirm.** Every change is shown first and needs an explicit `yes`/`y`.
- **Backup first.** Quick Deployment requires a verified configuration backup before changing anything.
- **Timed rollback.** SSH, firewall, Fail2Ban and VPN networking changes are temporary until verified from a **new** SSH session. They are undone automatically after 300 seconds otherwise.
- **Safe recovery.** Failed stages can be retried. PerisaiAwan only cleans up what it can prove it created, and never touches existing accounts, third-party configuration or valid keys.
- **No secret handling.** Passwords and passphrases are typed directly into `passwd`, Easy-RSA and OpenSSL, and are never logged or stored by PerisaiAwan.

Never publish private SSH keys, VPN profiles, CA keys, server credentials or
configuration archives.

## 7. Troubleshooting

| Problem | Where to look |
|---|---|
| Cannot connect over SSH, or the host key changed | [SSH connection failure](docs/BEGINNERS-GUIDE.md#ssh-connection-failure), [Host key changed](docs/BEGINNERS-GUIDE.md#ssh-host-key-changed-after-vps-reinstallation) |
| `Permission denied (publickey)` | [SSH public key authentication failure](docs/BEGINNERS-GUIDE.md#ssh-public-key-authentication-failure) |
| `/opt/perisaiawan` already exists | [Repository directory already exists](docs/BEGINNERS-GUIDE.md#repository-directory-already-exists) |
| sudo does not work for the administrator | [Administrator sudo access failure](docs/BEGINNERS-GUIDE.md#administrator-sudo-access-failure) |
| Verification window expired, or the change was rolled back | [SSH hardening timeout](docs/BEGINNERS-GUIDE.md#ssh-hardening-verification-timeout), [Firewall timeout](docs/BEGINNERS-GUIDE.md#firewall-verification-timeout), [Automatic rollback](docs/BEGINNERS-GUIDE.md#automatic-rollback) |
| Forgotten CA passphrase | [Forgotten CA passphrase](docs/BEGINNERS-GUIDE.md#forgotten-ca-passphrase) |
| VPN asks for a password, or rejects the passphrase | [Incorrect VPN client passphrase](docs/BEGINNERS-GUIDE.md#incorrect-vpn-client-passphrase) |
| Profile download fails | [SCP permission errors](docs/BEGINNERS-GUIDE.md#scp-permission-errors) |
| VPN does not connect, or has no internet | [OpenVPN connection failure](docs/BEGINNERS-GUIDE.md#openvpn-connection-failure), [Connected but no internet](docs/BEGINNERS-GUIDE.md#vpn-connected-but-no-internet-access) |

A stage marked `REVIEW` found configuration that PerisaiAwan did not create.
It makes no automatic changes in that case. A `STAGE FAILED` message is safe
to retry: run Quick Deployment again.

## 8. Technical documentation

| Document | Contents |
|---|---|
| [Beginner's Deployment Guide](docs/BEGINNERS-GUIDE.md) | Full deployment walkthrough, credentials, day-to-day tasks and troubleshooting |
| [Technical Reference](docs/TECHNICAL-REFERENCE.md) | Safeguards, session requirements, stage details, recovery behaviour, packages and files changed, VPN profiles, removal, validation status and tests |
| [Changelog](CHANGELOG.md) | Changes in each release and upgrade notes |
| [Releases](https://github.com/syahirzulkurnain/PerisaiAwan/releases) | Published versions and release notes |

## 9. Known limitations and beta status

Version **0.2.0-beta** is an early public beta. It fixes the defects found in
the v0.1.0-beta fresh-server acceptance test and passed an 18-case
fresh-server regression test on Ubuntu 24.04. It is **not** a production-ready
or enterprise security product, and it does not replace an independent
security assessment.

- **Independent security review:** pending.
- **CRL lifetime:** the revocation list is valid for 180 days and must be renewed before it expires (see below). Recovery from an expired or damaged CRL is not automated.
- **CA passphrase:** cannot be recovered. Losing it means removing and redeploying the VPN and issuing new profiles.
- **Configuration restore** extracts backups to a staging directory only. Live configuration is not restored automatically.
- **Backups** cover SSH, UFW and Fail2Ban settings only, not the VPN PKI or profiles.
- **Leak protection** was verified with OpenVPN Connect on Windows only.
- **System update** application and failure recovery need further testing.
- **Concurrent sessions:** running several PerisaiAwan sessions at once is not prevented. Use one at a time.
- **Upgrading from v0.1.0-beta:** partial administrator accounts created by v0.1.0-beta are not eligible for in-app removal. See the [changelog](CHANGELOG.md).

### CRL renewal every 180 days

> [!WARNING]
> The certificate revocation list (CRL) is valid for **180 days** from when it
> was created or last renewed. When it expires, the CRL boot guard **stops the
> VPN from starting**, and all VPN users are disconnected. Renewal in
> PerisaiAwan requires the VPN server to be running, so **renew before the
> expiry date**.

Supported renewal procedure, from the administrator SSH session:

1. Launch PerisaiAwan and open **System Maintenance (`7`) > VPN Certificate & CRL Status (`5`)**. Check the **Revocation List (CRL)** row: `Days Left` and `Status`. The status changes to `REVIEW` when 30 days or fewer remain.
2. Open **System Maintenance (`7`) > Renew CRL (`7`)**, confirm, and enter the CA passphrase.
3. Confirm `CRL RENEWAL: PASS` and the new expiry date. Existing VPN profiles keep working, and no restart is required.

Set a calendar reminder about 30 days before the expiry shown in step 1.
Details: [Beginner's Guide - Renewing the CRL](docs/BEGINNERS-GUIDE.md#renewing-the-crl-every-180-days).

## 10. License and author

Released under the [MIT License](LICENSE).

Copyright (c) 2026 Syahir Zulkurnain.
