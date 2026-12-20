# PerisaiAwan

**VPS Security & OpenVPN Management Toolkit**

*Secure. Simple. Yours.*

Version **0.1.0-beta** | Ubuntu 24.04 LTS | Terminal CLI | MIT License

Developed by **Syahir Zulkurnain**.

## Overview

PerisaiAwan is a terminal-based toolkit designed to simplify the deployment,
security hardening and management of a personal OpenVPN server on an Ubuntu VPS.

It brings security assessment, guided configuration, VPN management and
system maintenance into a unified interactive interface.

## Features

| Module | Capabilities |
|---|---|
| Quick Deployment | Guided deployment and existing configuration detection |
| Server Security | Administrator setup, SSH hardening, UFW and Fail2Ban |
| VPN Server | Deploy, start, stop, restart and remove OpenVPN |
| VPN Users | Create, list, export, disconnect and revoke VPN profiles |
| Security Assessment | Read-only system and security inspection |
| Backup & Restore | Configuration backup, integrity verification and staging restore |
| System Maintenance | Resource monitoring, update preview and CRL renewal |

## Supported Environment

- Ubuntu 24.04 LTS VPS with systemd.
- Python 3.12 or later.
- Administrator or root access.
- SSH access and a recovery console.
- Public IPv4 connectivity and a TUN device.
- A dedicated VPN environment without conflicting firewall or routing configurations.

Windows is supported for interface development and preview only.

## Getting Started

> **Beta software:** Use a disposable VPS or lab environment first.
> Review the source and confirm recovery access before running privileged
> operations. Do not deploy on production infrastructure without independent
> security validation.

### 1. Install prerequisites

On your Ubuntu VPS:

```bash
sudo apt update
sudo apt install git python3-venv ufw
```

### 2. Clone the repository

```bash
sudo git clone https://github.com/syahirzulkurnain/PerisaiAwan.git /opt/perisaiawan
```

### 3. Set up the Python environment

```bash
sudo python3 -m venv /opt/perisaiawan/.venv
sudo /opt/perisaiawan/.venv/bin/python -m pip install -r /opt/perisaiawan/requirements.txt
```

### 4. Launch PerisaiAwan

```bash
sudo --preserve-env=SSH_CONNECTION /bin/sh -c 'cd /opt/perisaiawan && .venv/bin/python -m perisaiawan'
```

Select **Quick Deployment** and follow the interactive instructions.

Prepare an SSH key on your local computer before administrator setup.
Transfer only the public key to the VPS. Keep the private key and its
passphrase on your local computer.

Some security changes require a new SSH connection to verify administrator
access before the automatic rollback timer expires.

If the VPS provider uses an external firewall, configure the required SSH
and VPN ports separately.

## VPN Client Setup

1. Create a VPN user through VPN User Management.
2. Transfer the exported `.ovpn` profile securely using SCP.
3. Import the profile into an OpenVPN-compatible client.
4. Connect using the client key passphrase.
5. Verify connectivity and the expected public IPv4 address.

Treat VPN profiles as sensitive credentials. Do not commit them to GitHub
or share them publicly.

## Validation

The project has been tested in an Ubuntu 24.04 VPS lab.

Completed lab validation includes:

- SSH public-key authentication and administrator access.
- UFW firewall and Fail2Ban configuration.
- OpenVPN PKI and server deployment.
- IPv4 VPN connectivity.
- VPN profile creation, export and session control.
- Certificate revocation and rejected reconnection.
- CRL renewal.
- Server removal and redeployment.
- Configuration backup integrity and staging extraction.
- Reboot persistence with a manually configured startup guard.

## Current Beta Limitations

- End-to-end deployment from a completely fresh VPS requires further testing.
- Live configuration restore is not available; restore currently uses staging.
- Automatic boot guard installation is not yet integrated into deployment.
- Removal and redeployment required manual stale socket cleanup in one test;
  a source fix has been added and requires regression testing.
- IPv6 and DNS leak protection require further independent validation.
- Recovery from an expired or damaged CRL is not yet automated.
- Package update application and failure recovery require further testing.
- The security assessment is a selected baseline inspection, not a complete audit.
- Automated regression testing and independent security review are pending.

## Security Considerations

Always maintain recovery access and a recent backup before applying changes.

Never publish private SSH keys, VPN profiles, CA keys, server credentials,
personal configuration archives or production server information.

Removing the VPN server permanently deletes its managed PKI and VPN profiles.
Existing exported copies become obsolete and should be handled securely.

## License

MIT License.
