# PerisaiAwan Beginner's Deployment Guide

**Secure. Simple. Yours.**

This guide takes you from an empty Ubuntu VPS to a working personal VPN on
your Windows computer. You do not need previous Linux, SSH or VPN experience.
Follow the steps in order and do not skip the verification steps.

Release covered: **v0.2.0-beta** on **Ubuntu 24.04 LTS**, with a
**Windows 10 or 11** computer.

> [!NOTE]
> **How this guide was checked.** The server steps, menu choices and expected
> messages were checked against the v0.2.0-beta source code. The deployment
> flow was carried out on a freshly installed Ubuntu 24.04 VPS with a Windows
> client and OpenVPN Connect during release testing. The following parts are
> general guidance and were **not** part of that test:
>
> - Step 04 Option B (copying the key with the root password)
> - provider control-panel steps
> - the Windows Settings path for OpenSSH Client
> - the OpenVPN Connect button names
> - the IP-check web services in Step 20
> - the "expired CRL" and "forgotten CA passphrase" recovery paths
>
> Screens and wording may differ slightly on your system.

> [!WARNING]
> PerisaiAwan is beta software. Use a new, empty VPS that you can reinstall if
> something goes wrong. Do not use a server that already runs other services
> or websites.

## Contents

- [Before you begin](#before-you-begin)
  - [What you will build](#what-you-will-build)
  - [Where each command is typed](#where-each-command-is-typed)
  - [Commands and placeholders](#commands-and-placeholders)
  - [Passwords and passphrases](#passwords-and-passphrases)
- [Part 1 - Prepare the VPS and your computer](#part-1---prepare-the-vps-and-your-computer) (Steps 01-05)
- [Part 2 - Install PerisaiAwan](#part-2---install-perisaiawan) (Steps 06-08)
- [Part 3 - Secure the server](#part-3---secure-the-server) (Steps 09-13)
- [Part 4 - Deploy the VPN](#part-4---deploy-the-vpn) (Steps 14-17)
- [Part 5 - Connect your computer](#part-5---connect-your-computer) (Steps 18-20)
- [After deployment](#after-deployment)
- [Troubleshooting](#troubleshooting)

---

## Before you begin

### What you will build

```text
 Your Windows PC                              Your Ubuntu VPS
 ┌────────────────────┐   encrypted VPN    ┌──────────────────────────────┐
 │ OpenVPN Connect    │ ═════════════════▶ │ OpenVPN server (UDP 1194)    │──▶ Internet
 │ + your .ovpn file  │                    │ UFW firewall, Fail2Ban       │
 └────────────────────┘                    │ SSH: key login only, no root │
                                           └──────────────────────────────┘
```

When connected, websites see the VPS address instead of your home address.
DNS requests go through the VPN, and IPv6 is blocked so that it cannot bypass
the tunnel.

You will need:

- An Ubuntu 24.04 LTS VPS with a public IPv4 address (Step 01).
- A Windows 10 or 11 computer with administrator rights to install OpenVPN Connect.
- A password manager to store the passwords you create.
- Uninterrupted time. Four stages give you **5 minutes** to confirm access
  from a second window. If you are interrupted, the change is undone
  automatically and you can try again.

### Where each command is typed

Every step shows a label that tells you where to work. Each label is a
different window or program.

| Label | What it is | How you recognise it |
|---|---|---|
| 💻 **Windows PowerShell** | A PowerShell window on your own computer | Prompt like `PS C:\Users\you>` |
| 🟥 **Root SSH session** | A PowerShell window connected to the VPS as `root` | Prompt ends with `#`, for example `root@myvps:~#` |
| 🟩 **Administrator SSH session** | A PowerShell window connected to the VPS as your administrator | Prompt ends with `$`, for example `perisaiadmin@myvps:~$` |
| 🟦 **New verification session** | A **second, newly opened** administrator SSH session, used only to confirm that you can still log in | Same prompt as 🟩, but in a separate window opened during the stage |
| 🛡️ **PerisaiAwan menu** | The PerisaiAwan program running inside an SSH session | Gold `PerisaiAwan` banner and `Select option >` |
| 🔐 **OpenVPN Connect** | The VPN app on your Windows computer | OpenVPN Connect window |

> [!TIP]
> Keep each window open until a step tells you to close it. Opening a fresh
> PowerShell window for each new session (`Start` menu > type **PowerShell** >
> Enter) avoids confusion.

### Commands and placeholders

- Text in a grey code box is a command. Type or paste it, then press **Enter**.
- Paste in a PowerShell window with **right-click** or **Ctrl+V**.
- Anything inside `<ANGLE-BRACKETS>` is a placeholder. Replace the **whole**
  placeholder, including the `<` and `>`, with your own value.
- Everything else must be copied **exactly**, including quotation marks.

| Placeholder | Replace with | Example |
|---|---|---|
| `<VPS-IP>` | Your VPS public IPv4 address, from your provider's control panel | `203.0.113.10` |
| `<ADMIN-USER>` | The administrator username you create in Step 09 (default `perisaiadmin`) | `perisaiadmin` |
| `<PROFILE-NAME>` | The VPN profile name you create in Step 17 | `laptop-home` |

Example: `ssh <ADMIN-USER>@<VPS-IP>` becomes `ssh perisaiadmin@203.0.113.10`.

> [!NOTE]
> When Linux asks for a password, **nothing appears on screen while you type**:
> no dots or stars. This is normal. Type carefully and press **Enter**.

### Passwords and passphrases

You will create several different secrets. **Use a different, strong value
for each one** and store them in a password manager. Never reuse one secret
for another purpose.

| Credential | Created | Needed when | Who should know it | If it is lost |
|---|---|---|---|---|
| **VPS root password** (from your provider) | When the VPS is created | Logging in before Step 11; logging in through the provider's browser console (recovery) | Server owner only | Reset it in the provider's control panel |
| **SSH private key passphrase** | Step 03 (optional but recommended) | Every SSH connection and file transfer from your computer | Server owner only | Create a new key; add its public key through the provider console |
| **Administrator sudo password** | Step 09 | Launching PerisaiAwan, and every verification command | Server owner and other trusted administrators only | Reset it as root from the provider's browser console (`passwd <ADMIN-USER>`) |
| **CA passphrase** (certificate authority) | Step 14 | Building the VPN server certificate, creating VPN users, revoking VPN users, renewing the CRL | Server owner only | **Cannot be recovered.** See [Forgotten CA passphrase](#forgotten-ca-passphrase) |
| **VPN client key passphrase** | Step 17, once for each VPN profile | Every time that profile connects in OpenVPN Connect | The person who uses that VPN profile | Revoke the profile and create a new one |

Not used in this release:

- **VPN server key passphrase.** The VPN server key has no passphrase so the
  server can start automatically after a reboot. It is protected by
  root-only file permissions instead.
- **Administrator SSH password.** After Step 11 the administrator logs in
  with the SSH key only. The administrator password is used only for `sudo`.

> [!IMPORTANT]
> **VPN users only need two things:** their own `.ovpn` profile file and its
> client key passphrase. They never need the root password, the administrator
> password, your SSH key or the CA passphrase. Send the profile file and the
> passphrase through **different** channels, never together in one message.

---

## Part 1 - Prepare the VPS and your computer

### Step 01 - Purchase and prepare an Ubuntu VPS

**What:** Rent a virtual private server (VPS) and install Ubuntu 24.04 LTS.

**Why:** PerisaiAwan supports only Ubuntu 24.04 LTS, and it changes system
security settings. A new, empty server avoids conflicts with existing
software.

**Where:** Your VPS provider's website and control panel.

Choose a plan that provides:

| Requirement | Why |
|---|---|
| **Ubuntu 24.04 LTS** (64-bit) | The only supported system. Other versions are refused. |
| **KVM virtualisation** (or another type that provides a TUN device) | OpenVPN needs `/dev/net/tun`. Most KVM plans provide it. |
| **Public IPv4 address** | Your computer connects to this address. |
| **Root access** | Needed for the first setup. |
| **Browser or recovery console** in the control panel | Your emergency access if SSH stops working. |

After the VPS is created, write down:

- the **public IPv4 address** (`<VPS-IP>`)
- the **root password**, if the provider set one (store it in your password manager)

**Provider firewall:** some providers have their own firewall in the control
panel, separate from the VPS. If yours does, allow:

- **TCP 22** (SSH)
- **UDP 1194** (OpenVPN)

**If it fails:** if the provider does not offer Ubuntu 24.04 LTS, choose
another plan or provider. PerisaiAwan stops with `Supported Ubuntu, root and
TUN required` on unsupported systems.

**Security:** find the provider's browser console now and confirm that you
can open it. It works even when SSH is locked, so it is your recovery path.

### Step 02 - Prepare Windows PowerShell

**What:** Check that your computer has the SSH tools.

**Why:** You use `ssh` to control the VPS, and `scp` to copy the VPN profile
to your computer.

**Where:** 💻 Windows PowerShell. Click **Start**, type `PowerShell`, and
open **Windows PowerShell**. You do not need "Run as administrator".

```powershell
ssh -V
```

**Expected output:** a version line that starts with `OpenSSH_for_Windows`. The
version number may differ.

**If it fails:** if you see `ssh : The term 'ssh' is not recognized`, install
the OpenSSH Client:

1. Open **Settings > System > Optional features** (on Windows 10: **Settings > Apps > Optional features**).
2. Choose **Add a feature** (or **View features**).
3. Find **OpenSSH Client** and install it.
4. Close and reopen PowerShell, then run `ssh -V` again.

### Step 03 - Generate an SSH key pair

**What:** Create a key pair: a **private key**, which stays on your computer,
and a **public key**, which you give to the server.

**Why:** After Step 11, the server accepts logins with this key only. Logging
in with a password will no longer work. Keys are much harder to attack than
passwords.

**Where:** 💻 Windows PowerShell.

```powershell
ssh-keygen -t ed25519 -C "perisaiawan-admin"
```

Answer the questions:

1. `Enter file in which to save the key` - press **Enter** to accept the default.
2. `Enter passphrase` - type a new passphrase (recommended), then press Enter.
3. `Enter same passphrase again` - type it again.

**Expected output:**

```text
Your identification has been saved in C:\Users\you/.ssh/id_ed25519
Your public key has been saved in C:\Users\you/.ssh/id_ed25519.pub
The key fingerprint is:
SHA256:...... perisaiawan-admin
```

Now display your **public** key:

```powershell
Get-Content $env:USERPROFILE\.ssh\id_ed25519.pub
```

**Expected output:** one long line that starts with `ssh-ed25519 AAAA` and
ends with `perisaiawan-admin`. You will paste this whole line in Steps 04 and
09.

**If it fails:**

- `Overwrite (y/n)?` means a key already exists. Type `n` to keep it. You can use the existing key if it is an `ed25519` key, or create one with a different file name.
- PerisaiAwan accepts **ED25519** keys only. RSA keys are refused with `Invalid ED25519 public key.`

**Security:**

- The file **without** `.pub` (`id_ed25519`) is your private key. Never send, upload or paste it anywhere.
- Only the `.pub` file is shared with the server.
- Back up the private key securely, for example in your password manager. If you lose it after Step 11, you can only get back in through the provider's browser console.

### Step 04 - Configure SSH public key access

**What:** Let the VPS recognise your key for the first `root` login.

**Why:** Logging in as root with your key is safer than with the provider's
password. This step is optional: the administrator account you create in
Step 09 receives your key separately.

**Where:** your provider's control panel, or 💻 Windows PowerShell.

Choose **one** option:

- **Option A - Provider control panel (simplest).** Many providers let you
  add an SSH public key when installing the operating system, or in the VPS
  settings. Paste the line from Step 03. If you add it during installation,
  the provider reinstalls the VPS.
- **Option B - From PowerShell, using the root password.** Replace
  `<VPS-IP>`, run the command and type the root password when asked:

  ```powershell
  Get-Content $env:USERPROFILE\.ssh\id_ed25519.pub | ssh root@<VPS-IP> "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
  ```

  On the first connection, SSH asks you to confirm the server's identity. See Step 05.
- **Option C - Skip.** Log in as root with the provider's password in Step 05.

**Expected output (Option B):** the command returns to the `PS` prompt
without an error.

**If it fails:** `Permission denied` means the root password is wrong or the
provider has disabled root password login. Use Option A, or reset the root
password in the control panel.

### Step 05 - Connect to the VPS

**What:** Open your first SSH session to the server as `root`.

**Where:** 💻 Windows PowerShell. This window becomes the 🟥 **Root SSH session**.

```powershell
ssh root@<VPS-IP>
```

The first time you connect, SSH shows:

```text
The authenticity of host '<VPS-IP>' can't be established.
ED25519 key fingerprint is SHA256:xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx.
Are you sure you want to continue connecting (yes/no/[fingerprint])?
```

**Why this matters:** the fingerprint proves that you are talking to your
server and not an impostor. To check it:

1. Open your provider's **browser console** and log in as `root`.
2. Run this command there:

   ```bash
   ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
   ```

3. If the `SHA256:` value matches the one in PowerShell, type `yes` in PowerShell and press Enter.

Then type your SSH key passphrase (Option A or B) or the root password
(Option C).

**Expected output:** a welcome message, then a prompt like
`root@yourserver:~#`. You are now in the 🟥 Root SSH session.

**If it fails:** see [SSH connection failure](#ssh-connection-failure) and
[SSH public key authentication failure](#ssh-public-key-authentication-failure).

**Security:** never type `yes` to a fingerprint you have not checked. Do not
continue if you see `REMOTE HOST IDENTIFICATION HAS CHANGED`; see
[Host key changed](#ssh-host-key-changed-after-vps-reinstallation).

---

## Part 2 - Install PerisaiAwan

### Step 06 - Install prerequisites

**What:** Install the three tools PerisaiAwan needs.

| Tool | Purpose |
|---|---|
| `git` | Downloads PerisaiAwan |
| `python3-venv` | Gives PerisaiAwan its own private Python environment |
| `ufw` | The firewall that PerisaiAwan configures |

**Where:** 🟥 Root SSH session.

```bash
sudo apt update
sudo apt install -y git python3-venv ufw
```

The guide uses `sudo` in every command, so the same command works for root
and for the administrator. It is harmless when you are already root.

**Expected output:** package download lines, then the `#` prompt again with
no `E:` error lines. If a tool is already installed, you see
`... is already the newest version`. That is fine.

**If it fails:** `Could not get lock /var/lib/dpkg/lock-frontend` means Ubuntu
is installing automatic updates in the background. Wait 5 minutes, then run
the command again. Do not delete lock files.

### Step 07 - Download the published PerisaiAwan release

**What:** Download the exact published release v0.2.0-beta into `/opt/perisaiawan`.

**Why:** A published release tag is a fixed, tested version. The `main`
branch may change after the release.

**Where:** 🟥 Root SSH session.

```bash
sudo git clone --branch v0.2.0-beta --single-branch https://github.com/syahirzulkurnain/PerisaiAwan.git /opt/perisaiawan
```

**Expected output:** `Cloning into '/opt/perisaiawan'...` followed by a note
that says `You are in 'detached HEAD' state`. This note is **normal** when
downloading a release tag.

Confirm the version:

```bash
sudo git -C /opt/perisaiawan describe --tags
```

**Expected output:** `v0.2.0-beta`

**If it fails:**

- `destination path '/opt/perisaiawan' already exists` - see [Repository directory already exists](#repository-directory-already-exists).
- `Could not resolve host: github.com` - the VPS has no internet or DNS access. Check the provider's network status.

### Step 08 - Install and launch PerisaiAwan

**What:** Install PerisaiAwan's Python environment, start the program and
create the first configuration backup.

**Where:** 🟥 Root SSH session, then 🛡️ PerisaiAwan menu.

**8a. Install the Python environment** (one time only):

```bash
sudo python3 -m venv /opt/perisaiawan/.venv
sudo /opt/perisaiawan/.venv/bin/python -m pip install -r /opt/perisaiawan/requirements.txt
```

**Expected output:** the last line contains `Successfully installed` (or
`Requirement already satisfied`).

**8b. Launch PerisaiAwan.** Copy this command exactly. Save it in a note;
you will use it again many times:

```bash
sudo --preserve-env=SSH_CONNECTION /bin/sh -c 'cd /opt/perisaiawan && .venv/bin/python -m perisaiawan'
```

**Why this exact command:** `--preserve-env=SSH_CONNECTION` passes your SSH
connection details to PerisaiAwan. PerisaiAwan uses them to make sure that a
security change does not lock out the session you are using. Without this
part, the security stages refuse to run.

**Expected output:** the PerisaiAwan banner and the main menu:

```text
[1] Quick Deployment (Recommended)
[2] Server Security Management
[3] VPN Server Management
[4] VPN User Management
[5] Security Assessment
[6] Backup & Restore
[7] System Maintenance
[0] Exit
Select option >
```

**8c. Start Quick Deployment.** Type `1` and press Enter.

Quick Deployment shows a table of 11 stages. Each stage has a status:

| Status | Meaning |
|---|---|
| `READY` | Done. Nothing to do. |
| `PENDING` | Not done yet, or a previous attempt can be retried. Quick Deployment can do it. |
| `REVIEW` | Something unexpected was found. Quick Deployment stops and changes nothing. |

The stages run in this order. Quick Deployment always starts with the first
stage that is not `READY`.

| # | Stage | Guide step |
|---|---|---|
| 1 | VPS Compatibility | Checked automatically |
| 2 | Configuration Backup | Step 08 (below) |
| 3 | Administrator Session | Steps 09-10 |
| 4 | SSH Hardening | Step 11 |
| 5 | Firewall Protection | Step 12 |
| 6 | Intrusion Protection | Step 13 |
| 7 | VPN PKI | Step 14 |
| 8 | VPN Server | Step 15 |
| 9 | VPN Network | Step 16 |
| 10 | VPN Session Control | Step 16 |
| 11 | VPN User Profile | Step 17 |

**8d. Create the configuration backup.** Under the table you see
`Next stage: Configuration Backup`.

1. `Proceed with next stage?` - type `y`, then Enter.
2. Review the list of files to back up. At `Create configuration backup?`, type `y`.
3. `Backup purpose (optional):` - type a short label such as `before-deployment`, or just press Enter.

**Expected output:** `Backup created successfully.`, then `Press Enter to
reassess deployment...`. Press Enter. Configuration Backup is now `READY`.

Every later stage first asks two questions:

- `Proceed with next stage?`
- `Recovery access and backup verified?`

Answer `y` to the second question only when you can open the provider's
browser console (Step 01) and the backup stage is `READY`.

**If it fails:** `Supported Ubuntu, root and TUN required` (VPS Compatibility
shows `REVIEW`) means the server is not Ubuntu 24.04 or has no TUN device.
Contact your provider or choose another plan.

---

## Part 3 - Secure the server

### Step 09 - Create the secure administrator account

**What:** Create a personal administrator account that logs in with your SSH
key and uses `sudo` for administrative tasks.

**Why:** Step 11 disables SSH logins as root. You need this account to keep
managing the server.

**Where:** 🛡️ PerisaiAwan menu, in the 🟥 Root SSH session.

Quick Deployment shows `Next stage: Administrator Session`.

1. `Proceed with next stage?` - `y`
2. `Recovery access and backup verified?` - `y`
3. `Enter administrator username (default: perisaiadmin):` - press Enter for `perisaiadmin`, or type your own name. Use lowercase letters, numbers, `-` or `_`, starting with a letter. Do not use `root`.
4. `Paste your SSH public key (starts with ssh-ed25519):` - paste the whole line from Step 03, then press Enter.
5. Check `CONFIGURATION REVIEW`. The `SSH fingerprint` should match the fingerprint shown in Step 03. To display it again in a 💻 Windows PowerShell window, run:

   ```powershell
   ssh-keygen -lf $env:USERPROFILE\.ssh\id_ed25519.pub
   ```

6. `Create administrator account?` - `y`
7. `New password:` and `Retype new password:` - create the **administrator sudo password**. Nothing appears while you type.

**Expected output:**

```text
Administrator created successfully.
Username: perisaiadmin
SSH public key: Configured
Sudo access: Configured
Root access: Retained
```

Then Quick Deployment shows `Reconnect using the administrator's SSH key and
verify sudo access.` Press Enter. At the main menu, type `0` to exit.

**Keep the root window open** until Step 11 passes.

**If it fails:**

- `Password was not set (attempt 1 of 3)` - the two passwords did not match. Answer `y` to `Try again?`. You have three attempts.
- If all attempts fail, the account is recorded as **INCOMPLETE**. Launch Quick Deployment again. It offers `[1]` to resume setting the password, or `[2]` to remove the incomplete account. Removal asks you to type the username to confirm.
- `Username already exists. No changes made.` - choose a different username. PerisaiAwan never changes existing accounts.
- `Invalid ED25519 public key.` - you pasted the wrong text. Paste the line from the `.pub` file only, starting with `ssh-ed25519`.

**Security:** the administrator password is entered directly into Ubuntu's
`passwd` program. PerisaiAwan never sees, stores or logs it.

### Step 10 - Verify administrator access

**What:** Log in as the new administrator and confirm that `sudo` works.

**Why:** If this account does not work, Step 11 could lock you out.
PerisaiAwan requires the next stages to run from this account.

**Where:** a **new** 💻 Windows PowerShell window. It becomes the 🟩
**Administrator SSH session**.

```powershell
ssh <ADMIN-USER>@<VPS-IP>
```

Type your SSH key passphrase if asked. You should **not** be asked for the
administrator password here.

**Expected output:** a prompt like `perisaiadmin@yourserver:~$`.

Test sudo:

```bash
sudo whoami
```

Type the administrator sudo password. **Expected output:** `root`

Now launch PerisaiAwan from this administrator session (the same command as
Step 08b):

```bash
sudo --preserve-env=SSH_CONNECTION /bin/sh -c 'cd /opt/perisaiawan && .venv/bin/python -m perisaiawan'
```

Type `1` for Quick Deployment. **Expected output:** `Administrator Session`
shows `READY - Remote sudo administrator detected`.

From now on, **always run PerisaiAwan from the 🟩 Administrator SSH session.**

**If it fails:**

- `Permission denied (publickey)` - see [SSH public key authentication failure](#ssh-public-key-authentication-failure).
- `Sorry, try again.` or `is not in the sudoers file` - see [Administrator sudo access failure](#administrator-sudo-access-failure).
- `Reconnect using a verified administrator SSH session before continuing.` - you launched PerisaiAwan from the root window. Use the administrator window.

### How the guarded stages work (Steps 11, 12, 13 and 16)

SSH hardening, the firewall, Fail2Ban and VPN networking could lock you out
if something goes wrong. PerisaiAwan protects you with a timed safety check:

1. The change is applied **temporarily**, and a **300-second (5-minute)** automatic undo timer starts.
2. PerisaiAwan shows a **verification command** and waits.
3. You open a **brand-new** 🟦 verification session and run that command. This proves that a new login still works after the change.
4. PerisaiAwan reports `PASS` and keeps the change.
5. If you do not verify in time, the change is **undone automatically** and nothing is lost. Run Quick Deployment again to retry.

> [!IMPORTANT]
> - Run the verification command in a **new** SSH window, not in the window where PerisaiAwan is running. The original session does not count and is rejected with `Verification rejected. Use a new administrator SSH session.`
> - Do not close the PerisaiAwan window while it is waiting.
> - Do not reboot the VPS during the 5 minutes.
> - Before you answer `y` to apply, open a second PowerShell window and leave it ready.

### Step 11 - Apply and verify SSH hardening

**What:** Make SSH accept key logins only, and stop root from logging in over SSH.

**Why:** Password guessing and root login attempts are the most common
attacks on a new VPS.

**Where:** 🛡️ PerisaiAwan menu in the 🟩 Administrator SSH session, plus a 🟦
New verification session.

Quick Deployment shows `Next stage: SSH Hardening`.

1. `Proceed with next stage?` - `y`
2. `Recovery access and backup verified?` - `y`
3. Review the preview, for example `permitrootlogin: yes -> no`, `Rollback window: 300 seconds` and `SSH port will not be changed.`
4. `Apply SSH hardening?` - `y`

PerisaiAwan shows:

```text
SSH policy applied temporarily.
Open a NEW administrator SSH connection.
Run this command in the new connection:
sudo --preserve-env=SSH_CONNECTION /usr/bin/python3 /var/lib/perisaiawan/ssh-transactions/<random-id>/helper.py verify
```

The `<random-id>` part is different every time, so **copy the command from
your screen**: select it with the mouse, then press Enter or right-click to
copy. Do not type it from this guide.

**In a new 💻 Windows PowerShell window (🟦 New verification session):**

```powershell
ssh <ADMIN-USER>@<VPS-IP>
```

Paste the command you copied, press Enter and type the administrator sudo
password.

**Expected output:**

- 🟦 Verification session: `New administrator session: VERIFIED`
- 🛡️ PerisaiAwan window: `SSH HARDENING: PASS` and `Administrator session verified.` Press Enter to continue.

Close the verification window by typing `exit`.

**Confirm root can no longer log in.** In a 💻 Windows PowerShell window:

```powershell
ssh root@<VPS-IP>
```

**Expected output:** `root@<VPS-IP>: Permission denied (publickey).` This is
correct. You can now close the 🟥 Root SSH session window by typing `exit`.

**If it fails:** see [SSH hardening verification timeout](#ssh-hardening-verification-timeout).

**Security:**

- After this step, only your SSH key can log in. Keep a backup of the private key from Step 03.
- If you lose the key, use the provider's browser console as root.
- The SSH port remains 22.

### Step 12 - Apply and verify firewall protection

**What:** Turn on the UFW firewall. It blocks all incoming connections except
SSH.

**Why:** A firewall closes every service that you did not intend to expose.

**Where:** 🛡️ PerisaiAwan menu in the 🟩 Administrator SSH session, plus a 🟦
New verification session.

1. `Proceed with next stage?` - `y`, then `Recovery access and backup verified?` - `y`
2. Review the plan: `Incoming traffic: Default deny`, `SSH access: Allow TCP 22`, `OpenVPN access: Not opened yet`.
3. `Apply firewall configuration?` - `y`

PerisaiAwan shows `Open a NEW administrator SSH session.` and this command.
It is the same every time, and the quotation marks are required:

```bash
sudo /var/lib/perisaiawan/verify-firewall "$SSH_CONNECTION"
```

**In a new PowerShell window (🟦):** run `ssh <ADMIN-USER>@<VPS-IP>`, then run
the command above and type the administrator sudo password.

**Expected output:**

- 🟦 Verification session: `New administrator session: VERIFIED`
- 🛡️ PerisaiAwan window: `FIREWALL HARDENING: PASS`

Type `exit` in the verification window.

**If it fails:** see [Firewall verification timeout](#firewall-verification-timeout).

### Step 13 - Deploy intrusion protection

**What:** Install Fail2Ban. It temporarily blocks addresses that repeatedly
fail to log in over SSH.

**Why:** It slows down automated attacks. Settings: 5 failures within 10
minutes cause a 10-minute ban.

**Where:** 🛡️ PerisaiAwan menu in the 🟩 Administrator SSH session, plus a 🟦
New verification session.

1. `Proceed with next stage?` - `y`, then `Recovery access and backup verified?` - `y`
2. `Install and configure Fail2Ban?` - `y`. The packages are installed. This can take a minute.

Verification command (shown by PerisaiAwan; type it in a new 🟦 session):

```bash
sudo /var/lib/perisaiawan/verify-intrusion "$SSH_CONNECTION"
```

**Expected output:**

- 🟦 Verification session: `Administrator session and SSH jail: VERIFIED`
- 🛡️ PerisaiAwan window: `INTRUSION PROTECTION: PASS`

**If it fails:** if the 5 minutes run out, PerisaiAwan reports `Intrusion
protection disabled safely.` and `STAGE FAILED: Intrusion Protection`. Run
Quick Deployment again. The stage shows `Retry Fail2Ban (previous attempt
rolled back)` and reuses the installed package.

**Security:**

- If you type your SSH key passphrase or password wrongly many times, Fail2Ban can block your own address for 10 minutes. Wait, then try again.
- The provider's browser console is not affected.

---

## Part 4 - Deploy the VPN

### Step 14 - Configure VPN PKI

**What:** Create your own certificate authority (CA). The CA issues the
certificates that the VPN server and every VPN user need.

**Why:** Certificates prove that the server and the users are genuine. Only
certificates signed by your CA can connect.

**Where:** 🛡️ PerisaiAwan menu in the 🟩 Administrator SSH session.

1. `Proceed with next stage?` - `y`, then `Recovery access and backup verified?` - `y`
2. Review `OPENVPN PKI DEPLOYMENT` and the warning `The CA passphrase will be required to issue and revoke certificates.`
3. `Create OpenVPN PKI?` - `y`. The `openvpn` and `easy-rsa` packages are installed.

You will type the **CA passphrase four times** in this stage:

| Section shown on screen | What to type |
|---|---|
| `[2] Create Certificate Authority` - "Set a strong CA passphrase and remember it. You will type it twice." | A **new** CA passphrase, then the same passphrase again to confirm |
| `[3] Generate server certificate` - "Enter the CA passphrase to sign it." | The CA passphrase |
| `[4] Generate Certificate Revocation List` - "Enter the CA passphrase to sign it." | The CA passphrase |

**Expected output:** `[5] Generate TLS Crypt key`, `[6] Validate PKI`,
then `PKI DEPLOYMENT: PASS`.

**If it fails:**

- `Passphrases do not match!` when creating the CA - the stage stops. PerisaiAwan offers to remove the incomplete PKI (it contains no keys). Answer `y`, then run Quick Deployment again.
- A wrong passphrase at `[3]` or `[4]` - the stage stops. Run Quick Deployment again. The existing CA is kept, and only the missing steps are repeated.

**Security:**

- The CA passphrase is the most important secret in your VPN. Use a long, unique passphrase.
- Store it in your password manager now.
- It **cannot be recovered**. Without it, you cannot add or revoke VPN users, or renew the revocation list.

### Step 15 - Deploy the OpenVPN server

**What:** Configure and start the OpenVPN server, and enable it at boot.

**Where:** 🛡️ PerisaiAwan menu in the 🟩 Administrator SSH session.

1. `Proceed with next stage?` - `y`, then `Recovery access and backup verified?` - `y`
2. Review the settings: `UDP 1194`, `VPN DNS: 1.1.1.1 / 1.0.0.1`, `IPv6: Block through VPN policy`, `Automatic startup: Enabled after CRL boot guard validation`.
3. `Configure and start OpenVPN?` - `y`

**Expected output:** `OPENVPN SERVER: PASS` and boot startup `ENABLED (CRL
guard active)`. The VPN port is not open yet; Step 16 opens it.

**What the CRL boot guard does:** before OpenVPN starts, including after a
reboot, PerisaiAwan checks that the certificates and the certificate
revocation list (CRL) are present and valid. If they are not, the VPN stays
off rather than run unsafely.

> [!WARNING]
> The CRL created in Step 14 is valid for **180 days**. You must renew it
> before then, while the VPN is running. See
> [Renewing the CRL](#renewing-the-crl-every-180-days).

### Step 16 - Configure VPN networking and session control

**What:** Two stages, one after the other:

- **VPN Network** - lets VPN traffic reach the internet through the VPS, opens UDP 1194 and blocks VPN access to private networks. This is a guarded stage.
- **VPN Session Control** - lets PerisaiAwan list and disconnect connected VPN users.

**Where:** 🛡️ PerisaiAwan menu in the 🟩 Administrator SSH session, plus a 🟦
New verification session for VPN Network.

**VPN Network:**

1. `Proceed with next stage?` - `y`, then `Recovery access and backup verified?` - `y`
2. `Apply VPN network configuration?` - `y`
3. In a new 🟦 session, run the command that PerisaiAwan shows:

   ```bash
   sudo /var/lib/perisaiawan/verify-network "$SSH_CONNECTION"
   ```

**Expected output:**

- 🟦 Verification session: `Administrator session: VERIFIED`
- 🛡️ PerisaiAwan window: `VPN NETWORK INTEGRATION: PASS`

**VPN Session Control:**

1. `Proceed with next stage?` - `y`, then `Recovery access and backup verified?` - `y`
2. PerisaiAwan warns `All existing VPN sessions will be disconnected.` No users are connected yet, so this is fine. At `Enable session control?`, type `y`.

**Expected output:** `VPN SESSION CONTROL: PASS`

### Step 17 - Create the first VPN user

**What:** Create a VPN profile: a `.ovpn` file that contains everything a
device needs to connect.

**Why:** Each person or device should have its own profile, so you can revoke
one without affecting the others.

**Where:** 🛡️ PerisaiAwan menu in the 🟩 Administrator SSH session.

1. `Proceed with next stage?` - `y`, then `Recovery access and backup verified?` - `y`
2. `Enter VPN profile name:` - for example `laptop-home`. Use letters, numbers, `-` or `_`, starting with a letter or number, with at most 31 characters. `ca` and `server` are not allowed.
3. `Enter VPS public IPv4 address or hostname:` - type your `<VPS-IP>`. This is the address the VPN app will connect to.
4. Check `VPN PROFILE REVIEW`. It shows `Export location: /home/<ADMIN-USER>/<PROFILE-NAME>.ovpn`.
5. `Create VPN user?` - `y`
6. "Create a passphrase for the VPN client key." Type a **new client key passphrase**, then type it again to confirm. This passphrase belongs to the VPN user.
7. "You will also be asked for the existing CA passphrase." Type the **CA passphrase** from Step 14.

**Expected output:**

```text
VPN USER CREATED: PASS
Profile: laptop-home
Export: /home/perisaiadmin/laptop-home.ovpn
Transfer the .ovpn file using SCP.
```

Press Enter. Quick Deployment reassesses: every stage is `READY` and it shows
`Deployment baseline detected.` Press Enter, then type `0` to exit.

**If it fails:**

- `VPN identity already exists` - that name has been used before, even if it was revoked. Choose another name.
- `A file with this name already exists in the administrator home.` - choose another profile name.
- `Stale profile found` - the file was created by a previous deployment and can no longer connect. Answer `y` to replace it.
- If a passphrase was typed wrongly, the stage stops. Run Quick Deployment again, or use **VPN User Management** (main menu `4`) > `1` Create VPN User.

**Security:**

- The `.ovpn` file contains the user's certificate and encrypted private key.
- Treat it like a key to your network: never post it publicly or commit it to GitHub.

---

## Part 5 - Connect your computer

### Step 18 - Transfer the VPN profile to your computer

**What:** Copy the `.ovpn` file from the VPS to your computer.

**Where:** a 💻 Windows PowerShell window on your computer. **Not** an SSH
session.

```powershell
scp <ADMIN-USER>@<VPS-IP>:~/<PROFILE-NAME>.ovpn "$HOME\Downloads"
```

Example: `scp perisaiadmin@203.0.113.10:~/laptop-home.ovpn "$HOME\Downloads"`

Type your SSH key passphrase if asked.

**Expected output:** a progress line such as `laptop-home.ovpn 100% ...`. The file is now in
your **Downloads** folder.

Delete the copy on the VPS. On the server, PerisaiAwan keeps its own protected
copy, which you can export again later through main menu `4` > `4` Export VPN
Profile. In the 🟩 Administrator SSH session:

```bash
rm ~/<PROFILE-NAME>.ovpn
```

**If it fails:** see [SCP permission errors](#scp-permission-errors).

**Security:** if the profile is for another person, give them the file
securely, and give them the client key passphrase through a different channel.

### Step 19 - Import the profile into OpenVPN Connect

**What:** Install the official VPN app and load your profile.

**Where:** your web browser, then 🔐 OpenVPN Connect.

1. Download **OpenVPN Connect** for Windows from the official OpenVPN website (`openvpn.net`) and install it.
2. Open OpenVPN Connect.
3. Choose to import a profile from a file (**Import Profile > Upload File**; the wording may differ between app versions).
4. Select the `.ovpn` file in your **Downloads** folder.
5. Confirm with **Add** or **Connect**.

**Expected output:** the profile appears in OpenVPN Connect. Its server
address is your `<VPS-IP>`.

After importing, delete the `.ovpn` file from Downloads, or move it to secure
storage. OpenVPN Connect keeps its own copy.

### Step 20 - Connect and verify VPN functionality

**What:** Connect, then prove that your traffic goes through the VPS.

**Where:** 🔐 OpenVPN Connect, then 💻 Windows PowerShell.

1. In OpenVPN Connect, turn on the profile.
2. When asked for the private key password, type the **VPN client key passphrase** from Step 17.
3. Wait for the status **Connected**.

**Check 1 - Your public IPv4 address is now the VPS address.** In PowerShell:

```powershell
Invoke-RestMethod https://api.ipify.org
```

**Expected output:** your `<VPS-IP>`. Disconnect, run the command again, and
you should see your normal home address.

**Check 2 - DNS goes through the VPN.**

```powershell
Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object ServerAddresses
```

**Expected output:** the OpenVPN adapter lists `1.1.1.1` and `1.0.0.1`. Its
name contains `OpenVPN`, `TAP` or `Wintun`.

**Check 3 - IPv6 is blocked.**

```powershell
Invoke-RestMethod https://api6.ipify.org -TimeoutSec 10
```

**Expected output:** an error or timeout while connected. This is correct.
If your home internet has no IPv6, it also fails when disconnected.

**Check 4 - The server sees you.** In the 🟩 Administrator SSH session,
launch PerisaiAwan and choose `4` VPN User Management > `3` View Connected
Users. Your profile is listed.

🎉 **Your PerisaiAwan VPN is working.**

**If it fails:** see [OpenVPN connection failure](#openvpn-connection-failure),
[Incorrect VPN client passphrase](#incorrect-vpn-client-passphrase) and
[VPN connected but no internet access](#vpn-connected-but-no-internet-access).

---

## After deployment

Launch PerisaiAwan from the 🟩 Administrator SSH session for all of these tasks.

| Task | Menu path | Notes |
|---|---|---|
| Add another VPN user | `4` > `1` Create VPN User | Then repeat Steps 18-20 on that device. |
| Export a profile again | `4` > `4` Export VPN Profile | Writes `<PROFILE-NAME>-export-<date-time>.ovpn` to your home folder. |
| See who is connected | `4` > `3` View Connected Users | |
| Disconnect a session | `4` > `5` Disconnect VPN User | The user can reconnect. |
| Permanently remove a user's access | `4` > `6` Revoke VPN User (Delete Access) | Needs the CA passphrase. Cannot be undone. |
| Check certificate and CRL expiry | `7` > `5` VPN Certificate & CRL Status | |
| **Renew the CRL** | `7` > `7` Renew CRL | Every 180 days at most. See below. |
| Check VPN boot startup | `7` > `6` View VPN Boot Startup | |
| Server security report | `5` Security Assessment | Read-only. |
| Configuration backup | `6` Backup & Restore | Backs up SSH, UFW and Fail2Ban settings only. |
| Ubuntu updates | `7` > `3` Preview, then `4` Apply System Updates | |

### Renewing the CRL (every 180 days)

**What:** Re-sign the certificate revocation list (CRL), the server's list
of cancelled VPN profiles.

**Why:** The CRL is valid for **180 days** from when it was created (Step 14)
or last renewed. When it expires, the CRL boot guard **stops the VPN from
starting**, and nobody can connect.

> [!WARNING]
> Renew **before** the expiry date. Renewal in PerisaiAwan works only while
> the VPN server is running. After the CRL has expired, the VPN stops, and
> recovery is not automated in this release (see
> [OpenVPN connection failure](#openvpn-connection-failure)).

**Where:** 🛡️ PerisaiAwan menu in the 🟩 Administrator SSH session.

**1. Check the expiry date.** Choose `7` System Maintenance > `5` VPN
Certificate & CRL Status. In the **Revocation List (CRL)** row:

| Column | Meaning |
|---|---|
| `Expiry (UTC)` | The date the CRL stops being valid |
| `Days Left` | Days remaining |
| `Status` | `VALID`; `REVIEW` when 30 days or fewer remain (renew now); `EXPIRED` |

**2. Renew.** Choose `7` System Maintenance > `7` Renew CRL.

1. Check `Current CRL expiry`. The screen confirms that existing and revoked certificates are kept and no VPN restart is required.
2. `Renew CRL?` - `y`
3. At `[1] Generate updated CRL`, type the **CA passphrase**.

**Expected output:** `[2] Validate new CRL`, `[3] Publish updated CRL`, then
`CRL RENEWAL: PASS`, `Previous expiry`, `New expiry` and `VPN service: Active`.
The VPN is not restarted.

**If it fails:** PerisaiAwan reports `CRL renewal failed or was interrupted.`
If it says `VPN service stopped. CRL recovery required before restart.`, see
[OpenVPN connection failure](#openvpn-connection-failure).

**Tip:** after each renewal, set a calendar reminder for about 150 days
later.

---

## Troubleshooting

### SSH connection failure

Symptoms: `Connection timed out`, `Connection refused` or `Could not resolve hostname`.

1. Check that `<VPS-IP>` is correct and the VPS is running in the control panel.
2. Test the port from 💻 PowerShell:

   ```powershell
   Test-NetConnection <VPS-IP> -Port 22
   ```

   `TcpTestSucceeded : True` means SSH is reachable. Try `ssh` again.
3. If it shows `False`, check the provider firewall (TCP 22 allowed).
4. Short network interruptions happen. Wait a minute and retry.
5. If you failed several logins, Fail2Ban may have blocked your address for 10 minutes. Wait.
6. Still failing: log in through the provider's browser console and check `sudo ufw status`. It must show `22/tcp ALLOW`.

### SSH host key changed after VPS reinstallation

Symptom: `WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!`

A reinstalled VPS gets a new identity, so this warning is expected after a
reinstall. It can also mean an attack.

1. Check the new fingerprint in the provider's browser console: `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`.
2. Only if you reinstalled the VPS, remove the old entry in 💻 PowerShell:

   ```powershell
   ssh-keygen -R <VPS-IP>
   ```

3. Connect again and compare the fingerprint before typing `yes` (Step 05).

### Repository directory already exists

Symptom: `fatal: destination path '/opt/perisaiawan' already exists and is not an empty directory.`

1. Check what is there:

   ```bash
   sudo git -C /opt/perisaiawan describe --tags
   ```

2. If it prints `v0.2.0-beta`, the release is already downloaded. Continue with Step 08.
3. Otherwise, move the old folder aside instead of deleting it, then repeat Step 07:

   ```bash
   sudo mv /opt/perisaiawan /opt/perisaiawan.old
   ```

PerisaiAwan's deployment data is stored in `/var/lib/perisaiawan`, not in
`/opt/perisaiawan`.

### SSH public key authentication failure

Symptom: `Permission denied (publickey)`.

- **As root after Step 11:** this is expected. Log in as `<ADMIN-USER>`.
- **As the administrator:**
  1. Check the username: `ssh <ADMIN-USER>@<VPS-IP>`.
  2. Point to the key explicitly:

     ```powershell
     ssh -i $env:USERPROFILE\.ssh\id_ed25519 <ADMIN-USER>@<VPS-IP>
     ```

  3. Make sure the key pasted in Step 09 came from this computer's `id_ed25519.pub`.
  4. If the key is wrong or lost, log in as root through the provider's browser console. Open `/home/<ADMIN-USER>/.ssh/authorized_keys` and replace its content with your current public key.
- **Detailed diagnosis:** run `ssh -v <ADMIN-USER>@<VPS-IP>` and look for `Offering public key` lines.

### Administrator sudo access failure

- `Sorry, try again.` - wrong administrator password. Check Caps Lock and the keyboard layout.
- sudo never accepts the password, or PerisaiAwan reported `Administrator password is not set` - administrator setup did not finish. Quick Deployment shows `Incomplete administrator <ADMIN-USER>: resume or remove`. Launch Quick Deployment from the 🟥 Root SSH session and choose `[1]` to resume the password setup.
- Forgotten administrator password: log in as root through the provider's browser console and run `passwd <ADMIN-USER>`.

### SSH hardening verification timeout

Symptom: `Verification window expired.` then `Original SSH configuration restored.`

Nothing is broken. The old SSH settings are back.

1. Press Enter, then launch Quick Deployment again. SSH Hardening is still `PENDING`.
2. Before you answer `y` to apply, open a second PowerShell window.
3. When the command appears, run `ssh <ADMIN-USER>@<VPS-IP>` in the second window. Copy the **whole** command from the screen, including `--preserve-env=SSH_CONNECTION`.

`Verification rejected. Use a new administrator SSH session.` means the
command ran in the wrong window, the window was opened before the stage
started, or the time ran out.

### Firewall verification timeout

If the command is not run in a new session within 5 minutes, the firewall is
returned to its previous state and the stage stops. Run Quick Deployment
again. Firewall Protection is still `PENDING`. Type the verification command
exactly, including `"$SSH_CONNECTION"` with the quotation marks.

### Automatic rollback

Rollback is a safety feature, not an error. It happens when:

- the 5-minute verification window ends without verification, or
- the PerisaiAwan window closes or the connection drops during the wait.

| Stage | After rollback | What to do |
|---|---|---|
| SSH Hardening | Previous SSH settings restored | Run Quick Deployment again |
| Firewall Protection | Previous firewall state restored | Run Quick Deployment again |
| Intrusion Protection | `Intrusion protection disabled safely.` Fail2Ban stays installed but off | Run Quick Deployment again. It offers `Retry Fail2Ban (previous attempt rolled back)` |
| VPN Network | Network changes removed | Run Quick Deployment again |

A stage that shows `REVIEW` instead of `PENDING` found something it does not
recognise. PerisaiAwan makes no automatic changes in that case. Check the
message and the [technical reference](TECHNICAL-REFERENCE.md).

### Forgotten CA passphrase

The CA passphrase cannot be recovered or reset. Existing profiles keep
working for now, but you cannot add users, revoke users or renew the CRL.
When the CRL expires (180 days), the VPN stops starting.

To start again with a new CA:

1. Launch PerisaiAwan and choose `3` VPN Server Management > `6` Remove VPN Server.
2. Read the preview, type `REMOVE` to confirm and complete the guarded verification.
3. Run Quick Deployment again from Step 14, with a new CA passphrase that you store safely.
4. Create new profiles for every user. Old profiles stop working because they belong to the deleted CA.

Removal does not need the CA passphrase. This recovery path follows the
tested removal and redeployment procedure, but it has not been tested with a
forgotten passphrase.

### Incorrect VPN client passphrase

OpenVPN Connect reports an error about the private key or its password.

- Retype the client key passphrase from Step 17, not the CA or administrator password. Check Caps Lock.
- If it is forgotten, it cannot be recovered:
  1. Revoke the profile (`4` > `6`).
  2. Create a new profile with a **new name** (`4` > `1`).
  3. Repeat Steps 18-20.

### SCP permission errors

| Message | Cause and fix |
|---|---|
| `Permission denied (publickey)` | Use `<ADMIN-USER>`, not `root`. See [SSH public key authentication failure](#ssh-public-key-authentication-failure). |
| `No such file or directory` (remote) | Check the file name in the 🟩 Administrator SSH session with `ls ~/*.ovpn`. Profiles created in Step 17 are named `<PROFILE-NAME>.ovpn`; exports are named `<PROFILE-NAME>-export-<date-time>.ovpn`. |
| `Permission denied` (local) | The destination folder is not writable. Use `"$HOME\Downloads"`. |
| File deleted from the VPS | Export it again with `4` > `4` Export VPN Profile. |

### OpenVPN connection failure

1. **Is the server running?** In PerisaiAwan, choose `3` > `2` View VPN Server Status. If it is stopped, choose `3` > `3` Start VPN Server.
2. **Is UDP 1194 allowed?** Check the provider firewall (Step 01).
3. **Has the CRL expired?** Check `7` > `5` VPN Certificate & CRL Status. If the CRL row shows `EXPIRED`, the CRL boot guard keeps the VPN off by design. **Renew CRL cannot run while the VPN is stopped**, and recovery from an expired CRL is not automated in this release. The in-app way to start again is the same as for a [forgotten CA passphrase](#forgotten-ca-passphrase): remove the VPN server and deploy it again, then issue new profiles. This recovery path has not been tested with an expired CRL. To avoid it, [renew the CRL before it expires](#renewing-the-crl-every-180-days).
4. **Was the profile revoked, or made by an earlier deployment?** If so, create a new profile. A profile from a removed deployment cannot connect.
5. Check that the profile's server address is the current `<VPS-IP>`. If the VPS address changed, create a new profile with the new address.
6. Some networks (hotels, offices, schools) block UDP VPN traffic. Try another network.

### VPN connected but no internet access

1. Run Quick Deployment. `VPN Network` must be `READY`. If it is `PENDING`, complete Step 16.
2. Disconnect and reconnect OpenVPN Connect.
3. Run the DNS check from Step 20. The OpenVPN adapter should list `1.1.1.1` and `1.0.0.1`.
4. By design, the VPN blocks access to **private network addresses** (such as `192.168.x.x` and `10.x.x.x`) and to IPv6. Internet websites work over IPv4.
5. Run `5` Security Assessment and check that UFW and OpenVPN are active.

---

[Back to README](../README.md) · [Technical reference](TECHNICAL-REFERENCE.md) · [Changelog](../CHANGELOG.md)
