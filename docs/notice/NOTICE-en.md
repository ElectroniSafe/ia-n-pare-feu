# IA-N Pare-feu — Installation and user guide

**Software version: 0.4.3.** A guide for small business owners and installers setting up their first box. No networking knowledge is needed: follow the steps in order.

> **Read this first.** IA-N Pare-feu is free and open-source software (GPL-3.0 licence). It is a **prototype proven on a test bench**: it is not yet in service at any customer site. The box **limits the damage** of an attack. It does not replace an unplugged backup, nor a well-configured Microsoft Defender on each PC.

> **"Recent feature" label.** Some features are written and tested outside the box, but have not yet passed the full test bench. They are marked *Recent feature*. Try them outside working hours first.

The screenshots in this guide come from the interface preview, with **demonstration data** (made-up device names and addresses).

## Contents

1. [What to buy](#1-what-to-buy)
2. [Wiring diagram](#2-wiring-diagram)
3. [Install Ubuntu, then the box](#3-install-ubuntu-then-the-box)
4. [First start](#4-first-start)
5. [Transparent bridge or router, zones and ports](#5-transparent-bridge-or-router-zones-and-ports)
6. [IP addresses and DHCP](#6-ip-addresses-and-dhcp)
7. [VPN: working remotely](#7-vpn-working-remotely)
8. [Agent for Windows PCs](#8-agent-for-windows-pcs)
9. [Backups and restore](#9-backups-and-restore)
10. [A machine is isolated: what to do](#10-a-machine-is-isolated-what-to-do)
11. [Updates](#11-updates)
12. [Web filtering, countries, bandwidth, mailboxes](#12-web-filtering-countries-bandwidth-mailboxes)
13. [Uninstalling](#13-uninstalling)
14. [Troubleshooting](#14-troubleshooting)
15. [Limits](#15-limits)
16. [Glossary](#16-glossary)

---

## 1. What to buy

### The small computer that becomes the box

Buy a **dedicated mini PC**. It will be used only for the box.

| Item | Minimum | Recommended |
|---|---|---|
| Network ports (Ethernet sockets) | **2** (Internet + local network) | **4** (Internet, PCs, cameras, servers) |
| Processor | Intel N100 / N150 or equivalent | Intel N100 / N150 or newer |
| Memory | **8 GB** | 8 to 16 GB |
| System storage | 64 GB SSD | 128 GB SSD or more |
| Graphics card | none | none |
| Screen and keyboard | for installation only | — |

- On the test bench, the box uses **2.9 GB of memory** with all protections on. 8 GB is enough.
- Example models: mini PCs sold as "firewall mini PC" or "software router", with 4 × 2.5 Gbit/s Ethernet ports and an Intel N100 or N150 processor. No brand is required.
- Choose **Intel** network cards when possible: Ubuntu supports them well.

> **Measured throughput.** On our test server, an older-generation server (2010 Dell R610, 2 × Xeon L5639 at 2.13 GHz, no AVX), with the cores chosen automatically by the firewall: **TCP 1.24 Gb/s, HTTP 1.12 Gb/s, HTTPS 2.30 Gb/s** (HTTPS is inspected during its handshake, then bypassed). No figure is given for Intel N97, N100 or N150 processors: we have not measured them. For a 1 Gbit/s connection or faster, choose a recent processor.

### The backup disk

For **untouchable backups**, provide a **dedicated disk** (SSD or hard disk), internal or USB. Take at least twice the size of the data to back up.

> **Warning.** This disk will be **erased** when it is prepared. Leave nothing on it.

### Optional: a managed switch

A **managed switch** can block direct traffic between PCs ("port isolation"). Without one, two PCs plugged into the same switch talk to each other without going through the box. See [section 8](#8-agent-for-windows-pcs) and the document `docs/POSTES-ISOLES-SWITCH.md` (in French).

### Also needed

- Ethernet cables (one per port used).
- An **8 GB USB stick** to install Ubuntu.
- A **phone** with a two-factor authentication app: FreeOTP, Aegis, Google Authenticator or Microsoft Authenticator.
- A quiet moment for the switch-over: **about 1 minute** without Internet.

---

## 2. Wiring diagram

### Recommended mode: transparent bridge

The box sits **between the Internet router and the company network**. It acts like a **smart cable**: everything passes, except what is dangerous. No address changes. Nothing needs to be set on the PCs.

```
  BEFORE                                  AFTER

  [ Internet router ]                     [ Internet router ]
         |                                       |
         |                               port 1  |  INTERNET
         |                               +-------+--------------+
         |                               |   IA-N Pare-feu      |
         |                               +--+-------+-------+---+
         |                          port 2  |  port 3|  port 4|
         |                             PCs  | CAMERAS| SERVERS
  [ PC switch ]                    [ PC switch ]  [Cameras] [NAS, server]
   |    |    |                       |    |    |
  PC   PC   PC                      PC   PC   PC
```

- **Port 1**: the Internet router.
- **Port 2**: the PC switch.
- **Port 3** (optional): cameras. They get no Internet access and are kept apart from the PCs.
- **Port 4** (optional): servers, NAS, video recorder.
- With nothing on ports 3 and 4, everything works on port 2, just without separation.

> **Beware of loops.** **Never** connect two switches that are plugged into two different ports of the box. The network would be flooded.

### Other mode: router

In **router** mode, the box replaces the router: each port carries a separate network with its own addresses. It is more complete, but harder to set up. See [section 5](#5-transparent-bridge-or-router-zones-and-ports).

```
  [ Internet router ] --- port 1 (Internet access)
                              |
                        IA-N Pare-feu (router)
                        |           |            |
                 port 2: PCs   port 3: Cameras   port 4: Servers
                 192.168.2.x   10.10.0.x         (one network per port)
```

---

## 3. Install Ubuntu, then the box

### 3.1 Install Ubuntu Server

The box runs on **Ubuntu 26.04 LTS** (tested version). **Do not use Debian 13 with 0.4.3**: the installer accepts it, but the inspection engine does not start there and the box inspects nothing. A fix is planned for 0.4.4. The installer also accepts Ubuntu 24.04, without full testing.

1. On another computer, download **Ubuntu Server 26.04 LTS** from the official site `ubuntu.com`.
2. Write the image to the USB stick with a tool such as balenaEtcher or Rufus.
3. Plug the stick, a screen and a keyboard into the mini PC. Boot from the stick.
4. Follow the installer:
    - language and keyboard: yours;
    - network: keep the automatic setting on **port 1**, connected to the Internet router for now;
    - disk: install on the **system SSD**, not on the backup disk;
    - account: choose a name and a strong password;
    - tick **"Install OpenSSH server"** so you can manage the box remotely.
5. Reboot, remove the stick, sign in with your account.

### 3.2 Install IA-N Pare-feu (one command)

Get the software sources, then run the installer:

```
V=0.4.3; F=FB434D1330D2090F4DFC6A4F6098CD9F21B1A258; git clone https://github.com/ElectroniSafe/ia-n-pare-feu.git && cd ia-n-pare-feu && gpg --import etc/cle-etiquettes-editeur.asc && git verify-tag --raw "v$V" 2>&1 | grep -qE "^\[GNUPG:\] VALIDSIG .* $F$" && git checkout --detach "v$V" && sudo ./install.sh --production
```

> **No access to GitHub from the machine?** Copy the cloned and verified folder, **including its `.git` folder**, to the machine (USB stick), then run `sudo ./install.sh --production` in that folder.

- The command imports the publisher key shipped in the repository and stops unless the tag is signed **by the key with fingerprint** `FB434D1330D2090F4DFC6A4F6098CD9F21B1A258` (compare it with the one published on parefeu.electronisafe.cloud); `git checkout --detach` installs EXACTLY that code; `install.sh --production` checks it again and refuses otherwise. Compare the key fingerprint printed at the end with the one published by ElectroniSafe (website, paper notice).
- Packages come from Ubuntu and from the **signed repositories of the publishers** of Suricata, CrowdSec and Rspamd. Threat lists and rules are then downloaded every day.
- In `--production` mode, **nothing changes on the network**: the bridge is not active yet.
- Network cards are **detected automatically**: the card leading to the Internet box is proposed as Internet, another connected card as PCs; the card carrying your administration session (SSH) is never put in the bridge. The installer shows the chosen layout ("Cartes : Internet=… PC=…").
- At the end, the installer shows the **setup code** and the **certificate fingerprint**. They also appear on the box screen. Write them down.

> **If the installer refuses to start** with the message "clé publique des versions" (release public key): the signing key is missing from the sources. Without it, the box could never receive a fix. For a **simple trial** only: `sudo IANPF_SANS_CLE=oui ./install.sh --production`.

If the card layout does not match your cables, fix it **before** the switch-over in `/etc/ianpf/ianpf.conf` (lines `PORT_WAN`, `PORT_LAN`, `PORT_CAM`, `PORT_SRV`).

To try without any risk, `sudo ./install.sh` (no option) builds a fully virtual **test bench**, without touching the network cards.

### 3.3 Switch-over day

1. Run: `sudo /opt/ianpf/bin/ianpf-activer-pont`
    The script keeps the old configuration, prepares the bridge and waits for the Internet router.
2. Move the cable: the cable that goes **from the Internet router to the switch**, unplug it from the switch and plug it into **port 1**. Connect **port 2** to the PC switch.
3. If it works, the script shows **"Pont actif"** (bridge active), the box address and the certificate fingerprint.
4. Later, if you wish: cameras on **port 3**, servers and NAS on **port 4**.

> **Automatic rollback.** If the Internet router is not found, the script **goes back to the old configuration by itself after 2 minutes** and shows "ÉCHEC… retour automatique" (failure, automatic rollback).
>
> **Manual rollback in 10 seconds**: plug the Internet router cable straight back into the switch.

---

## 4. First start

### 4.1 Open the interface

1. From a PC on the local network, open `https://<box address>:8443` in the browser. The address is shown by `ianpf-activer-pont` and on the box screen.
2. The browser warns that the certificate is unknown. This is normal: it belongs to your box.
3. **Compare the certificate fingerprint** shown by the browser with the one shown by the box. If they match, continue.

> **Warning.** The administration is **never** open from the Internet. Open it from the office, or over the VPN with an authorised account.

### 4.2 The setup wizard (4 steps)

**Step 1: language and code.** Choose the language (24 languages). Enter the one-time **setup code** (12 characters). It is erased from the box and its screen once setup is complete.

![Step 1: language and setup code](captures/en/01-setup-code.png)

**Step 2: password.** Choose the administrator password: **at least 12 characters**. There is no default password.

![Step 2: administrator password](captures/en/02-setup-password.png)

**Step 3: two-factor authentication (mandatory).** Open the app on your phone, scan the QR code, then enter the 6-digit code shown.

- Recommended app: **FreeOTP** or **Aegis** (open source). Google Authenticator and Microsoft Authenticator also work.
- If you cannot scan, type in the key shown below the QR code.
- Keep that key in a password vault: if the phone is lost, it lets you recreate the code.

![Step 3: two-factor authentication](captures/en/03-setup-two-factor.png)

**Step 4: your protections.** The recommended choices are already selected:

- **Machine behaving like ransomware**: "Isolate it immediately and notify me" (recommended) or "Only notify me".
- **Cameras**: "No Internet access and kept separate from PCs" (recommended).
- **Anonymous statistics**: box **unticked by default**; nothing is sent unless you tick it. Ticked: one message a day, 8 fields with no personal data (listed under the box). The firewall's IP address is seen when sending but never recorded.

![Step 4: your protections](captures/en/04-setup-protections.png)

### 4.3 Signing in afterwards

Enter the user name, the password and the 6-digit code from the phone.

![Sign in](captures/en/05-sign-in.png)

- After **5 wrong passwords** from the same PC, that PC waits 15 minutes.
- After **10 wrong 6-digit codes**, the account is locked for 15 minutes.

### 4.4 Reading the dashboard

![Dashboard](captures/en/06-dashboard.png)

| Colour | Meaning | What to do |
|---|---|---|
| **Green** | All is well. | Nothing. |
| **Orange** | The box saw unusual things, without cutting anything off. | Read "What happened?". |
| **Red** | The box blocked or isolated something in the last 24 hours. | Read "What happened?" and follow the recommended actions. |

The **"What happened?"** page sums up the last 24 hours or 7 days in plain sentences.

![What happened?](captures/en/07-what-happened.png)

The interface has two views: **Simple mode** (the essentials) and **Advanced mode** (all settings). The switch is at the top right.

The **Network › Devices** page lists the devices on the network, flags new devices and checks camera factory passwords on request.

![Devices](captures/en/27-devices.png)

The **System › What is sent** page shows everything that leaves the box: anonymous statistics, portal (subscription included, see § 11), AI assistant. The "Disable sending" button stops the statistics. To change your mind: the box in **Settings** or on this page (code required).

![What is sent](captures/en/26-what-is-sent.png)

---

## 5. Transparent bridge or router, zones and ports

### 5.1 Which one to choose?

| | Transparent bridge (default) | Router (*Recent feature*) |
|---|---|---|
| Device addresses | unchanged | new addresses, one network per port |
| Internet router | keeps its role | only provides Internet access |
| Setting up | nothing | a configuration file to write |
| For whom | most small businesses | network to rebuild, several zones, VLANs, dual Internet access |

**Advice: always start with the transparent bridge.** You can move to router mode later.

### 5.2 Zones and ports in bridge mode

Page **Network › IP addresses**, **"Zones and ports"** block (Advanced mode).

- Each physical port leads to a zone: Internet side, PCs, Cameras, Servers.
- To rename a zone, click **Rename**.
- To change which port goes to which zone: "Which port for which zone" block, tick "I have checked the cables on each port", then confirm. If it fails, the old layout is restored.
- The Internet port cannot be changed here.
- **What the bridge lets in from the Internet.**
  - Over IPv6: no new connection to the local network (PCs, servers, cameras). Only replies to connections opened from inside and the IPv6 messages the network needs get through. To make a server reachable over IPv6, open it in the rules.
  - Over IPv4: the Internet router already filters (NAT). Only the ports you forwarded on it come in; cameras stay closed.
- A device that announces another machine's hardware address over IPv6 is refused by the bridge: it cannot get that machine blamed in its place.

### 5.3 Switching to router mode (*Recent feature*)

Router mode is currently set with a file, not yet with a page of the interface. Do it with someone comfortable with the command line.

Example file `/root/reseau.json`:

```json
{
  "version": 1,
  "mode": "routeur",
  "wan": [{"id": "wan1", "port": "eno1", "type": "dhcp"}],
  "zones": [
    {"id": "pc", "nom": "PC", "port": "eno2", "vlan": null, "adresse": "192.168.2.1/24",
     "dhcp": {"actif": true, "debut": "192.168.2.100", "fin": "192.168.2.199", "bail_h": 24},
     "internet": true, "type": "lan"},
    {"id": "cam", "nom": "Cameras", "port": "eno3", "vlan": null, "adresse": "10.10.0.1/24",
     "dhcp": {"actif": true, "debut": "10.10.0.100", "fin": "10.10.0.199", "bail_h": 24},
     "internet": false, "type": "cameras"}
  ],
  "matrice": {"pc>cam": ["cameras"]}
}
```

The field names are in French and must stay as shown.

1. Write your network file on this model, for example `/root/reseau.json`.
2. Check it: `sudo /opt/ianpf/bin/ianpf-reseau valider /root/reseau.json`
3. Apply it: `sudo /opt/ianpf/bin/ianpf-reseau appliquer --nouveau /root/reseau.json --confirmation`
4. If everything answers, confirm **within 90 seconds**: `sudo /opt/ianpf/bin/ianpf-reseau confirmer`

> **Automatic rollback.** Without confirmation, or if the box loses its gateway or its interface, it **goes back by itself** to the old configuration after 90 seconds.

All fields (PPPoE access, dual Internet access, VLANs) are described in `docs/SCHEMA-RESEAU.md` (in French).

---

## 6. IP addresses and DHCP

Page **Network › IP addresses** (*Recent feature*).

![IP addresses](captures/en/10-ip-addresses.png)

### 6.1 Seeing and naming devices

The **"Devices seen"** block lists every device on the network: name, maker, IP address, zone, last seen.

1. Open the menu on a device's row.
2. **Rename**: give a readable name, for example `PC-ACCOUNTS-02`. Prefer the device's role to a person's name.
3. The device can then be reached by name, for example `pc-accounts-02.lan`. The box itself answers to `pare-feu.lan`.

### 6.2 Reserving a fixed address

1. In the row menu, enter the address in **Fixed address**, then **Reserve**.
2. The reservation appears in the **"Reservations"** block.

> **Note.** As long as the Internet router hands out addresses (default setting), a reservation is only **advice**: copy it into the Internet router, or move DHCP to the security box.

### 6.3 Moving DHCP to the security box, without interruption

By default, the **Internet router** hands out addresses. Nothing to do. For the security box to take over, follow the 3 steps of the **"DHCP server"** block:

1. **Check**: click "Look for DHCP servers". Normally only the Internet router answers.
2. **Turn on in the security box**: keep the same range as the Internet router. Tick "Keep the addresses already given out": each device keeps its own. While the Internet router still answers, the security box waits: there are never two servers at once.
3. **Turn off DHCP in the Internet router**, in its own interface (Freebox, Livebox, Bbox, SFR Box: the page shows where, depending on the model). Then look for servers again: only the security box should answer.

> **Warning.** Write down the Internet router's range **before** turning it off. Some routers need their own DHCP for the TV set-top box: if TV stops working, turn the Internet router's DHCP back on, then turn off the security box's DHCP.

### 6.4 Import and export

The **"Import / export"** block exchanges reservations and names as a CSV file (semicolon separator). Everything is checked before applying: at the slightest error, nothing changes.

### 6.5 Address alerts

The box reports in plain words: an **address conflict** (two devices with the same address), a **rogue DHCP server**, or **two DHCP servers** at the same time.

---

## 7. VPN: working remotely

Page **Network › VPN** (Advanced mode). The VPN uses **WireGuard**. *Recent feature*: named accounts, user portal, site-to-site and IPsec.

### 7.1 Prepare the Internet router

On the Internet router, **forward UDP port 51820** to the security box's address. In **VPN › Settings**, enter the box's **public address** (DNS name or IP address).

![VPN settings](captures/en/17-vpn-settings.png)

### 7.2 Create a group and its permissions

A group carries shared permissions. Example: "Accounting" may open the servers' file shares.

1. Open the **Groups and objects** tab.
2. **Create a group**: short identifier (`compta`) and name ("Accounting").
3. **Add a permission**: choose the destination (a zone, a device or a network) and the services (File shares, Remote desktop, Web…). No box ticked = all services.

![Groups and objects](captures/en/15-vpn-groups.png)

### 7.3 Create a user

1. **Users** tab, **Create a user** block.
2. Enter the identifier (`marie.dupont`), the display name, and tick the groups.
3. Options:
    - "All Internet traffic from their devices goes through the box": filtered DNS and inspection, even away from the office;
    - "Can open the box administration over the VPN": for administrators only.
4. Click **Create**.

![User list](captures/en/11-vpn-users.png)

The box shows a **one-time password**, valid for 7 days and shown only once. Give it to the person **by hand** or through a channel other than email.

![One-time password](captures/en/13-vpn-one-time-password.png)

### 7.4 Set their permissions

Open the account page. The **"Where they are allowed to go"** block shows the account's own permissions and those from its groups. Add or remove permissions there.

![VPN user account](captures/en/12-vpn-user-account.png)

On the same page:

- **Disable** cuts off all their devices, in one click.
- **Lost phone: reset the 6-digit code**.
- **New one-time password**.

### 7.5 Adding a device (two ways)

**Way 1: the user does it on the portal** (recommended).

1. From the office or over the VPN, they open `https://<box address>:8445`. The portal is **never** open from the Internet, so the first device is added at the office.
2. They sign in with their identifier and the one-time password.
3. They register their **6-digit code** in their phone app, then choose their own password.
4. They add their device and follow the portal's **Setup guide**.

**Way 2: the administrator creates it.** On the account page, **"Add a device to this account"** block, enter a name, then **Add**. The box shows the **QR code** and the configuration file.

![Device configuration: QR code and file](captures/en/14-vpn-configuration-qr.png)

> **Warning.** The device's secret key is shown **only once** and is stored nowhere on the box. Import the configuration right away.
>
> **Safest option**: create the key on the device itself, then paste only its **public key** into the field provided. The box never sees the secret key.

### 7.6 Install the WireGuard client

Install WireGuard only from `wireguard.com` or the official app store.

| System | Install from | Import the configuration |
|---|---|---|
| **Windows** | `wireguard.com/install` | "Import tunnel(s) from file", choose the file, then "Activate". |
| **Mac** | App Store | "Import tunnel(s) from file", allow the VPN configuration, then "Activate". |
| **Android** | Google Play or F-Droid | "+", "Scan from QR code", scan, name the tunnel, turn it on. |
| **iPhone / iPad** | App Store | "Add a tunnel", "Create from QR code", scan, allow, turn it on. |

**Lost or stolen device**: delete it from the portal (or **Revoke** on the account page). Its access is cut off immediately.

### 7.7 Linking two sites (*Recent feature*)

**Site-to-site** tab: links two IA-N Pare-feu boxes with an encrypted tunnel.

1. On box A: **Create invitation** (site name, public address). Copy the token.
2. On box B: paste the token, **Check token**.
3. The two administrators **read the fingerprint aloud** (by phone) and tick that they compared it.
4. Send the reply back to box A to finish.

![Site-to-site](captures/en/16-vpn-site-to-site.png)

Secret keys never leave their box. To connect equipment from another brand (Sophos, Fortinet, Freebox Pro), use the **IPsec** tab (off by default).

---

## 8. Agent for Windows PCs

Page **Network › Windows workstations** (Advanced mode). *Recent feature*: the agent has not yet been tried on a real Windows fleet.

The agent **does not replace the antivirus**. It configures Microsoft Defender, closes the doors ransomware uses to jump from PC to PC, places decoy files and sends a sign of life to the box.

> ⚠️ **Windows agent: only Documents and Desktop are watched (0.4.0 to 0.4.3).** The agent watches each user's Documents and Desktop folders (OneDrive included) and the root of USB sticks. Ransomware that encrypts another folder of the PC, for example Downloads or `C:\Accounts`, is neither reported nor stopped by the agent: 505 documents lost out of 505 in Downloads, in the lab, on 25/12/2026, with a development version that watches the same folders. **In the meantime:** keep work documents in Documents or on the Desktop, and keep an unplugged backup. Even in these folders, stopping the attack is not guaranteed. A fix is planned for 0.4.4.

![Windows workstations](captures/en/18-windows-pcs.png)

### 8.1 Create a pairing code

1. **"Add workstations"** block:
    - **Single workstation**: for one PC;
    - **Deployment**: for several PCs (up to 500), valid for 72 hours at most.
2. Click **Create a code**. The code is shown **only once**: write it down.

![Pairing code and install commands](captures/en/19-windows-pcs-code.png)

The page also shows the box's **certificate fingerprint** and ready-to-copy commands.

### 8.2 Manual install (one PC)

The agent package is the `postes/agent-windows/sortie` folder of the sources of **the same version** as the box: `IA-N-Agent.exe`, `installer-agent.ps1`, `desinstaller-agent.ps1`, `langues`, `LICENCE.txt`, `COPYING.txt` and `paquet.sha256` (the list of SHA-256 fingerprints of every file).

1. Copy this folder to the PC, **without adding anything**: an extra or modified file makes the installation refuse.
2. Open **PowerShell as administrator** in this folder.
3. Paste the command shown by the box, then type the code when prompted (it never appears on the command line). The command checks the script's fingerprint, then runs it with `powershell.exe -NoProfile -ExecutionPolicy Bypass -File …` for this run only: **the Windows execution policy is not changed**. The script then checks every file against the list shipped with the box.
4. The PC appears in the box with the status "Healthy".

> **"Unknown publisher" / SmartScreen.** The package is not signed with a paid code-signing certificate. After a download, Windows may show "unknown publisher", a SmartScreen warning, or refuse to open files by double-click: this is expected, Windows does not know the publisher. Do not open anything by double-click; use the box's command. Integrity does not rely on a certificate but on the `paquet.sha256` list, signed with the box version. To check by hand: `Get-FileHash .\paquet.sha256` must match the `-Sha256Liste` value of the command, and `Get-FileHash .\IA-N-Agent.exe` the `IA-N-Agent.exe` line of `paquet.sha256`.

### 8.3 Install by Group Policy (GPO)

1. Create a **Deployment** code: number of workstations at least equal to the fleet, valid 72 hours at most.
2. Copy the agent files to a **read-only** share.
3. Have the box's install command run as SYSTEM from this share, with the code passed through `-Code` as a `SecureString` (vault of your deployment tool).
4. After deployment, click **Cancel** on the code in the box: a code left on a share must no longer work.

There is no MSI package any more: it put the pairing code in clear on the command line. A PC whose agent was installed with the MSI of an earlier version is refused by the new command (French message "Agent installé par le MSI d'une version précédente"): first uninstall the old agent (**Settings > Apps**, "IA-N Agent", or `msiexec /x` from your deployment tool), then install with the box's command and a new code.

### 8.4 Install with Intune

1. Create a **Win32 app** with `IntuneWinAppUtil.exe` (whole `sortie` folder, nothing added).
2. Install command: the box's command (script fingerprint check, then `powershell.exe -NoProfile -ExecutionPolicy Bypass -File …`), with the code as a `SecureString`.
3. Uninstall command: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ProgramFiles%\IA-N\Agent\desinstaller-agent.ps1" -PosteRetireDeLaBox`
4. Detection: the `IANAgent` service exists.
5. Same "Deployment" code rules as for GPO.

### 8.5 Learning mode (7 days)

During the **first 7 days** (adjustable from 0 to 60), **nothing is blocked**. The agent watches:

- connections from one PC to another (file sharing, remote desktop…);
- the remote access tools in use;
- what Defender would have blocked.

The box offers to **authorise** connections between PCs; what Defender would have blocked is shown for information only (Defender exceptions are set in your Defender policy, the box creates none). You can also **End learning** or **Extend by 7 days**.

**Series of file renames** (the same suffix added to several documents) are reported in the box, **without isolating the PC** by default and without any message on the workstation. Click **Incident seen** once checked. You can choose to isolate in this case too, only if a decoy file is touched in the same window: isolation then lasts **4 hours at most** (or until **Release**).

After learning, every refused connection is **explained** in the box, with an **Authorise** button.

### 8.6 Remote access is never blocked

TeamViewer, AnyDesk, RustDesk, Splashtop, ScreenConnect, LogMeIn, Chrome Remote Desktop, Quick Assist, NinjaOne, Datto RMM, Kaseya, Atera, N-able, ManageEngine, RealVNC, TightVNC, UltraVNC, Supremo and DWService are on the **allow list**.

- Neither the agent nor the box blocks them.
- The box only warns when one of them appears for the first time, is started outside usual hours, or is not ticked in the list.

> **Warning.** A PC **isolated** by the box loses all network access, remote access included: that is the point of isolation. To troubleshoot, release it (see [section 10](#10-a-machine-is-isolated-what-to-do)).

### 8.7 Uninstalling the agent

First **Remove this workstation** in the box, then on the PC, as administrator: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ProgramFiles%\IA-N\Agent\desinstaller-agent.ps1" -PosteRetireDeLaBox` (add `-Purger` to also erase the agent's data).

> **Warning.** If you uninstall the agent without removing the workstation in the box, the box sees the agent stop while the PC is still plugged in, and **isolates the PC**. This is intended: ransomware that switched off the agent would be handled the same way.

---

## 9. Backups and restore

Page **Protection › Backups**.

![Untouchable backups](captures/en/20-backups.png)

### 9.1 Prepare the disk (once)

1. Find the dedicated disk: `ls -l /dev/disk/by-id/`
2. Enter it in `/etc/ianpf/ianpf.conf`: `SAUVEGARDE_DISQUE=/dev/disk/by-id/…`
3. Prepare it: `sudo /opt/ianpf/bin/ianpf-sauvegardes init --formater`

> **Warning.** `--formater` **erases the whole disk** given. Check its name twice.

### 9.2 Have the PCs back up

1. On the page, choose the **share password** (at least 12 characters).
2. In the PCs' backup software, enter the share `\\<box address>\sauvegardes` and the user shown on the page.
3. Every **15 minutes**, the box freezes a **read-only** copy, out of the network's reach. Ransomware can encrypt the share; it can neither change nor delete these copies.

Default retention: everything for 24 hours, then one copy per hour up to 7 days, then one per day up to 30 days.

### 9.3 Restore

- **One file or folder**: in Windows, right-click the file on the share, **Properties**, **"Previous Versions"** tab, choose the time, then **Restore** or **Copy**.
- **The whole share**: on the page, choose the time, **Restore…**, tick the confirmation. The box first keeps the current state: nothing is lost.

### 9.4 Purge suspended

If many files change at once (or slowly, more than 10 % in 24 hours), the box **stops deleting old copies**. Check the share from a clean PC, restore if needed, then click **"I have checked, resume the purge"**.

> **Note.** These backups do not replace an **unplugged copy** (a disk kept away from the office), to be made regularly.

### 9.5 Box configuration

The encrypted backup of the configuration by the portal is part of the **optional subscription** (prices shown on the Subscription page; see [§ 11](#11-updates)). It is encrypted on the box (AES-GCM) with a key derived from the **recovery code** shown once when linking: the portal keeps the file but **cannot read it**. **Back up** and **Restore** buttons on the Subscription page; they are hidden and refused if the licence does not include the backup. The portal keeps **7 backups at most**, deletes them after **30 days** and when the box is unlinked. It contains neither the administrator account nor the VPN access: recreate them after a restore.

---

## 10. A machine is isolated: what to do

The box isolates a machine when it behaves like ransomware. An isolated machine can only talk to the box. The dashboard turns **red** and shows the **"Isolated machines"** section with the reason.

Follow these steps **in order**:

1. **Unplug the machine from the network** (cable and Wi-Fi), without switching it off abruptly if possible.
2. **Note the time and the reason** shown (page "What happened?").
3. **Have the machine checked or reinstalled** by the person who looks after your IT.
4. If files were encrypted, **restore them** from the backups ([section 9](#9-backups-and-restore)).
5. In the **Dashboard**, "Isolated machines" section, click **Release**.
6. Plug the machine back in.

From the command line: `sudo /opt/ianpf/bin/ianpf-liberer <address>` (or `--toutes` for all).

> **If it is real ransomware.** Do not pay. Report it to the police. If personal data is affected, notify your data protection authority **within 72 hours**.

**Isolated by mistake?** Release the machine, then in **Settings** (Advanced mode) add its address to **"Addresses never isolated"**.

![Settings in advanced mode](captures/en/09-settings-advanced.png)

**No more automatic isolation**: in **Settings**, choose "Only notify me".

![Essential settings](captures/en/08-settings-simple.png)

> **Note.** An isolation triggered by a single clue lasts **4 hours**, then lifts by itself. The gateway and the box itself are never isolated.

---

## 11. Updates

Page **System › Updates** (Advanced mode).

![Updates](captures/en/21-updates.png)

1. Download the archive `ianpf-X.Y.Z.tar.gz` **and** its `.sig` file from the official releases page.
2. On the page, **"Send an update file"** block, choose both files, then **Send**.
3. In the **"Files ready to install"** block, click **"Install version X.Y.Z"**.
4. A problem afterwards? The **"Return to the previous version"** button brings back the old version. Note: this return **bypasses the anti-rollback protection** (only the one-time code protects it); if the previous version has a known flaw, use it only as a stopgap until a fixed version is installed.

- Each release is **checked before installation**: publisher signature, file list, checksums. A modified release is refused.
- Compare the **signing key fingerprint** shown with the one published by the publisher.
- After switching, the box checks its protections. **If something goes wrong, it goes back to the previous version by itself.**
- Threat lists and detection rules update **every night**, by themselves.
- From the command line: `sudo /opt/ianpf/bin/ianpf-maj telecharger` then `sudo /opt/ianpf/bin/ianpf-maj installer <archive> <signature>`.

**Automatic security fixes (since 0.4.3, no subscription).** Every 6 hours the box reads a small signed file that names the latest security version. If its version is older, it installs that version by itself, with the same checks and the same automatic rollback. You get an event, an alert and a line on the dashboard.

- **"Automatic security fixes"** card on the Updates page: **Install automatically** (default), **Notify only** or **Off**. **Postpone** installation by 24 hours, 3 days or 7 days; **Cancel postponement**. 6-digit code to change the setting or postpone.
- If the box **can no longer check** for 3 days (network, file not found, invalid signature), it sends an alert.
- What leaves the box: no data. The site serving the file (GitHub, Codeberg or your mirror) sees the box's IP address.
- **Box on 0.4.0, 0.4.1 or 0.4.2**: move to 0.4.3 **once by hand** (steps 1 to 3 above), preferably when the box is idle. If it rolls back by itself to the old version (busy box), it stays protected: try again 30 minutes later. The channel runs after that.
- Details and proofs: `docs/MISES-A-JOUR-SECURITE.md`.

**Feature releases** are installed **by hand** in the free version. The optional subscription installs them automatically.

> **If ElectroniSafe's servers are down.** The box protects in exactly the same way. Updates come from GitHub and Codeberg, threat lists come straight from their sources. Only the subscription options (automatic feature updates, portal backup, portal alerts, multi-site console) wait; local alerts (ntfy) carry on.

### Optional subscription (Subscription page)

**Subscription** page (Advanced mode). You buy from the box; the **customer area** account is created at purchase (see below):

1. **Show plans and prices**: the box asks ElectroniSafe's portal for them at that moment. No price is written in the software. If sales are not open, the page says so and the buttons stay greyed out.
2. **Choose** a plan (6-digit code): a button opens **Stripe's secure payment page** in a new tab of your browser. The box never opens it itself. The billing e-mail is asked for by Stripe, not by the box.
3. **Nothing to copy**: for 30 minutes, the box asks the portal for the status every 10 seconds. As soon as the payment is received, it fetches the licence and links itself; the **recovery code** is shown once: write it down, it is the only way to decrypt the portal backup. Later payment: **Refresh** button.
4. **Monthly**: **Stop renewal** (the service continues until the due date), then **Resume renewal** if you change your mind. **1 year, 2 years**: one-off payment, no renewal; **Renew** appears 60 days before the due date.
5. **I already have a key**: type a key given by ElectroniSafe (6-digit code). A key works for one firewall only.

**Options included in the subscription.** An option only acts if the portal offers it **and** you accept it on the box.

- **Automatic updates.**
- **Encrypted backup of the configuration** by the portal, unreadable by it ([§ 9.5](#95-box-configuration)).
- **Portal alerts on the phone**: notification in the free ntfy app, connected to ElectroniSafe's own ntfy server hosted in the EU (access created in the customer area: read-only account on a secret topic), and an optional fallback e-mail. Critical events only, **20 per hour at most**, kept **30 days**. They come on top of the **free** local alerts (ntfy; e-mail does not work in 0.4.3), which stay available with or without a subscription.
- **Multi-site console** in the customer area: status of each linked firewall, site name, last report.

**ElectroniSafe customer area**: `https://portail.electronisafe.cloud/pare-feu/espace/`. The account is created at purchase (invitation e-mail); **two-factor authentication** (TOTP) is mandatory. It holds: licences (due date, days left, masked key), cancellation, resumption and renewal, **"Release for reinstallation"** (TOTP code required, 3 times per 30 days at most), invoices, backups (download, delete), alerts (register the phone, send a test), the console, and the account (password, data export, deletion).

**Reinstalling the box.** In the customer area, click **Release**; on the reinstalled box, Subscription page, **I already have a key**: the licence comes back with its due date. Then click **Restore** and type the **old** recovery code.

The licence received is checked. When the publisher's public key ships with the software (installed as `/etc/ianpf/cle-licences-editeur.pem` by the installer and by every update), the **publisher's signature is mandatory**: a licence without a signature, with a wrong signature or changed in transit is refused with a clear message, and nothing is saved. Until that key ships, the licence is checked by the portal when linking. The key is kept only in `/etc/ianpf/portail.json` (root only); logs only show `***`.

**Without a subscription, or once it expires, the box protects in exactly the same way**: only the subscription options (automatic updates, portal backup, portal alerts, multi-site console) stop, on expiry as on cancellation. Local alerts (ntfy) and local backups carry on. Manual updates stay free.

**Exchanges with ElectroniSafe for the subscription.** **No request** until you click a button on the Subscription page: opening the page does not contact the portal. After that, the box only sends: an **installation identifier** drawn at random on the box (linked to nothing else, not even the anonymous statistics; the portal only keeps its hash), the chosen **plan**, the page **language** and, for "I already have a key", the typed **key**. Never your computers' IP addresses, machine names, e-mail addresses or network data. Once the box is linked, the status is asked again **once a day**. Every request is visible, secrets masked, in **System › What is sent**. **Legal basis**: performance of the contract (GDPR Art. 6(1)(b)).

### Third-party sources downloaded by the firewall

**Downloaded sources.** To stay up to date, the firewall downloads threat lists and signatures from their publishers every day (table below). It sends nothing about your network or your users. The publisher only sees your site's public address, as for any website visit. Exception: the mail antivirus (ClamAV) adds a random number specific to the installation.

For every source: one HTTPS request, no cookie, no box or customer identifier. The server sees the **site's public IP address** and a User-Agent (software name). **Legal basis** for each: legitimate interest, network security (GDPR Art. 6(1)(f)).

| Source | Who, country | When | What is sent | Turn off |
|---|---|---|---|---|
| HaGeZi "TIF mini" (malicious domains) | GitHub repository (GitHub Inc., United States); fallback jsDelivr (CDN, Poland / United States, Cloudflare and Fastly) | every night (`ianpf-listes.timer`) | site IP + User-Agent `IA-N Pare-feu-listes/1.0` | `sudo systemctl disable --now ianpf-listes.timer` (also stops the next 4 rows; lists are no longer updated) |
| dibdot DoH-IP-blocklists (encrypted DNS servers) | GitHub (United States); fallback jsDelivr | same | same | same |
| abuse.ch Feodo Tracker (command servers) | abuse.ch (Switzerland, EU adequacy decision) | same | same | same |
| Spamhaus DROP (hijacked networks) | The Spamhaus Project (Andorra / United Kingdom; EU adequacy decision for the UK) | same | same | same |
| ET Open (Suricata rules) | Proofpoint Inc. (United States), `rules.emergingthreats.net` | same, through `suricata-update` | site IP + suricata-update User-Agent (Suricata, system and Python versions, architecture); no box identifier | same; the built-in rule set stays active |
| ClamAV signatures (mail antivirus) | Cisco Talos (United States), `database.clamav.net`, Cloudflare CDN (United States) | several times a day (`clamav-freshclam`) | site IP + freshclam User-Agent (version, system, architecture) **+ a random identifier specific to the installation** (see below) | “Mailboxes” page, “Antivirus updates” card: untick “Update the antivirus signatures (ClamAV)” (code required); signatures then frozen, alert after 7 days |
| DB-IP "IP to Country Lite" (country blocking) | DB-IP (France) | monthly, only if a country is chosen | site IP + User-Agent `IA-N Pare-feu-pays/1.0` | choose no country (§ 12) |
| UT1 (web categories) | Université Toulouse Capitole (France); GitHub mirror (United States) | only for the chosen categories | site IP + User-Agent `IA-N Pare-feu-categories/1.0` | choose no category (§ 12) |
| CrowdSec hub (scenarios, parsers) | CrowdSec SAS (France), hub CDN | daily (`crowdsec-hubupdate.timer`), and once at installation (CrowdSec package script: hub index, upgrade of the retained items only, no data) | site IP + `cscli` User-Agent (CrowdSec version) | `sudo systemctl disable --now crowdsec-hubupdate.timer`; CrowdSec sharing (CAPI) is a separate option, off by default |

**Upstream DNS resolvers.** The firewall's filtering DNS (Unbound) sends your network's DNS questions, the ones it does not block itself, to European public resolvers. It reaches them by address and checks DNSSEC. These resolvers see the **names asked** and the **site's public address**, never the address of a computer. They are DNS4EU, with its "protective" filtering (86.54.11.1, European consortium, European Union), then DNS.SB (185.222.222.222 and 45.11.45.11, xTom GmbH, Germany). Names under `.cloud`, including the ElectroniSafe portal, go to DNS4EU **unfiltered** (86.54.11.100 and 86.54.11.200), then to DNS.SB. Reason: DNS4EU's "protective" filtering wrongly blocked the portal (seen on 19/12/2026). These names are still filtered by the firewall's threat list. Quad9 is no longer used: it refuses requests coming from France. **Legal basis**: legitimate interest, network security (GDPR Art. 6(1)(f)).
| Security fixes (`SECURITE`, `SECURITE.sig` files and the named archive) | your mirror (`MAJ_URL`), otherwise GitHub Inc. (United States), then Codeberg e.V. (Germany) | every 6 hours (`ianpf-maj-securite.timer`) | site IP + User-Agent `IA-N-Pare-feu-securite/1` (archive: `IA-N-Pare-feu-maj/1`) | Updates page, **Off** (§ 11) |
| System packages (Ubuntu, OISF, CrowdSec) | Canonical (United Kingdom), Launchpad, packagecloud (United States) | automatic updates | site IP + apt User-Agent (apt version, distribution) | see `docs/SOURCES-PAQUETS.md` |

**CrowdSec community (CAPI): off by default.** The CrowdSec package never registers on its own: the installation answers “no” in advance (debconf setting `crowdsec/capi`). If you tick “Share attackers' addresses with the CrowdSec community” (**Settings** page, code required), the firewall registers with **CrowdSec SAS (France)**, `api.crowdsec.net`, then sends for each blocked attack: the **attacker's IP address**, the **time**, the detected **scenario** and the **machine identifier** created at registration. Nothing about your machines or your users. In return, it receives the community blocklist. **Legal basis**: legitimate interest, network and information security (GDPR Art. 6(1)(f), recital 49). **Turn off**: untick the box (code required); the registration stays on disk, nothing more is sent. The “What is sent” page repeats this.

**CrowdSec Console (app.crowdsec.net): not linked by default.** **System > Security** page: if you paste the enrollment key of **your** CrowdSec account and confirm with your code, the firewall runs `cscli console enroll`. The Console requires the community sharing above: if it is off, the page explains it and asks for your consent with a checkbox that is unticked by default, before anything is sent. Once linked, the firewall sends **CrowdSec SAS (France)** its **machine identifier** and its **alerts** (attacker's IP address, scenario, time) to show them in your Console, and receives your account's blocklists (free or paid at CrowdSec; IA-N Pare-feu neither sells nor redistributes any CrowdSec list). Nothing about your machines or your users. **Legal basis**: legitimate interest, network security (GDPR Art. 6(1)(f), recital 49). Opening the page does not contact CrowdSec; “Check status” only queries the local API. **The key** is written neither to disk nor to any log; `cscli` only accepts it as an argument: it appears in its command line during enrollment (1 to 2 s), invisible to the admin UI (unprivileged service, `ProtectProc=invisible`). **Unlink**: “Unlink” button (code required, `cscli console disable --all`); to remove the machine from your account, also delete it in the Console.

**ClamAV: a persistent identifier goes to the United States.** ClamAV's updater (freshclam) sends Cisco, along with the site's IP address, a **random number created at installation** and kept afterwards (file `freshclam.dat`). This number holds no name and no data about your network, but it stays the same from one update to the next: it is a **persistent pseudonym** of your firewall, sent to the United States. To avoid it, turn off antivirus updates: “Mailboxes” page, “Antivirus updates” card: untick “Update the antivirus signatures (ClamAV)” (code required) (setting `/etc/ianpf/antivirus-maj`, action `antivirus_maj`). No more contact with ClamAV. Consequence: the antivirus signatures stay frozen, and an alert warns you after **7 days** (“Outdated antivirus signatures”, once a day; that is the threshold at which ClamAV itself reports a database older than 7 days).

---

## 12. Web filtering, countries, bandwidth, mailboxes

These four features are **off by default**. They are all *Recent feature*.

### 12.1 Web filtering by category

Page **Protection › Web filtering**. The box refuses to look up the address of sites in the chosen categories (adult, gambling, social networks…), always or on a schedule.

1. **New policy**: name, addresses of the devices concerned (in bridge mode), categories ("Always" or "Schedule").
2. **Save policy**.
3. To check a site: **"Is this site blocked?"** block.

![Web filtering](captures/en/22-web-filtering.png)

The named log (who visited what) is **off by default**. It requires a legal basis and informing staff.

### 12.2 Country blocking

Page **Protection › Country blocking**. Refuses connections coming from chosen countries, or going to them. By default, nothing is blocked.

- Useful preset: **"VPN from the EU only"**. Warning: an employee travelling outside the EU can no longer connect.
- Add suppliers and partners to the **allow list**.

![Country blocking](captures/en/23-country-blocking.png)

### 12.3 Bandwidth priority

Page **Network › Bandwidth**. Keeps the connection smooth when it is busy: video calls stay clear during a backup.

1. Measure your subscription's real speeds, with priority turned off.
2. Enter them in **"Subscription rates"**.
3. Tick **Turn on**, then **Save and apply**. Priority is set and removed without cutting the network.

![Bandwidth](captures/en/24-bandwidth.png)

### 12.4 Mailbox cleaner

Page **Protection › Mailboxes**. The box moves scams into a folder called **"IA-N : arnaques"**, without ever deleting anything. For the first 7 days, it only flags.

1. **Connect a mailbox**.
2. Simplest method: **IMAP + app password** (Gmail, Orange, Free, SFR, La Poste…).
3. For Outlook / Microsoft 365: follow the "Microsoft" guide on the page.

![Mailbox cleaner](captures/en/25-mail-cleaner.png)

Analysis happens **on the box**: no message content goes anywhere else.

---

## 13. Uninstalling

1. If the bridge (or router mode) is active, **first plug the Internet router cable straight back into the switch**. Otherwise uninstalling is refused, so as not to cut the network.
2. Run: `sudo IANPF_CABLAGE_REMIS=oui /opt/ianpf/bin/ianpf-desinstaller`
    Settings and data are kept.
3. To **erase everything** as well, add `--tout`.
4. If the box was handing out addresses (DHCP), **turn the Internet router's DHCP back on**.

Uninstalling restores the original configuration of the services used. If anonymous statistics are on, a last "uninstall" message is sent, with no personal data.

---

## 14. Troubleshooting

| Problem | What to do |
|---|---|
| No Internet after the switch-over | Plug the Internet router cable straight back into the switch (10 seconds). Look for the cause later, calmly. |
| After a short Internet outage, new sites do not open (0.4.0 to 0.4.3) | On the box: `sudo systemctl restart ianpf-unbound`. Internet comes back at once. The command takes about ten seconds, during which names are not filtered by the box. Otherwise the wait is about 15 minutes. A fix is planned for 0.4.4. |
| `ianpf-activer-pont` shows "ÉCHEC" (failure) | The old configuration is already back. Check the Internet router cable is in **port 1**, then run it again. |
| The cards are in the wrong role | Fix `PORT_WAN`, `PORT_LAN`, `PORT_CAM`, `PORT_SRV` in `/etc/ianpf/ianpf.conf`, then run `ianpf-activer-pont` again. |
| The page `https://…:8443` does not open | Open it from a PC on the **local network**. Check the address shown on the box screen. |
| Setup code lost | It stays on the **box screen** until setup is complete. |
| Sign-in blocked | Wait 15 minutes. |
| Two-factor phone lost | Recreate the code with the key you saved at step 3 of setup. |
| Orange or red light | Read "What happened?" and follow the recommended actions. |
| "Protection starting" | Normal for a few minutes after bridge activation or a restart: intrusion detection is loading its rules. Nothing to do, the box goes away on its own. |
| "A protection is stopped" | Restart the box. If it continues, tell your IT person. Internet keeps working. |
| A legitimate PC was isolated by mistake | Release it, then add its address to "Addresses never isolated" ([section 10](#10-a-machine-is-isolated-what-to-do)). |
| PCs get no address (DHCP on an internal server) | An undeclared DHCP server is blocked. Add its address to `SERVEURS_DHCP` in `/etc/ianpf/ianpf.conf`, then `sudo systemctl restart ianpf-pare-feu`. |
| An old VPN (PPTP, old IPsec) no longer connects | Add `PROTOCOLES_PERMIS="gre"` (PPTP) or `"esp"` (IPsec), then `sudo systemctl restart ianpf-pare-feu`. Plan to replace PPTP, which is no longer safe. |
| Another internal subnet has no network | Declare it in `RESEAUX_INTERNES`. |
| Wake-on-LAN no longer works | Add `ETHERTYPES_PERMIS="0x0842"`. |
| A device has no network after changing port | Anti-spoofing protection: it recovers by itself within 10 minutes. |
| Network flooded, everything slow | Check that no cable links two switches plugged into two different ports of the box (loop). |
| The VPN does not connect | Check the **UDP 51820** forwarding on the Internet router and the public address in **VPN › Settings**. |
| The VPN portal (port 8445) does not open | It can only be reached from the office or the VPN, never from the Internet. |
| A Windows PC was isolated after uninstalling the agent | Release it, then click **Remove this workstation** on the Windows workstations page. |
| Backups page: "disk not ready" | Set `SAUVEGARDE_DISQUE`, then run `ianpf-sauvegardes init --formater` (erases that disk). |
| Update refused | Check that the archive and its `.sig` come from the publisher. A release older than the installed one is refused. |
| TV stops working after moving DHCP | Turn the Internet router's DHCP back on, then turn off the security box's DHCP. |

**Report a security flaw**: `security@electronisafe.fr`.

---

## 15. Limits

What the firewall does not do, or not yet, stated plainly. The figures come from lab tests on 0.4.3 (23/12/2026, one run per attack).

- **Known web attacks**: the attacker is banned, but the first request can reach the machine. HTTPS content is never inspected.
- **Password attempts and scans from the Internet**: flagged, not blocked (25 SSH attempts out of 25 arrived). For remote access, use the VPN and do not open these ports.
- **Ransomware**: the machine is isolated after the first files (25 out of 300 on a share). On a Windows PC, if it starts with the subfolders, the agent detects it without stopping it (508 files). Keep an unplugged backup.
- **Files downloaded from the web**: the box does not check them. Keep Microsoft Defender on.
- **Email alerts**: they are not sent in 0.4.3, and the box does not report it. Check the dashboard.
- **Mail gateway**: in 0.4.3, turning it on in the interface shows success, but the mail server is not configured. Do not point your mail to the box.
- **Inspection saturated or stopped**: Internet keeps working without content inspection. Filtering stays active.
- **Limit: address spoofing between two devices on the same switch.** Two devices plugged into the same switch behind the firewall talk to each other directly. That traffic never goes through the firewall, so it can neither see nor stop it. A malicious device can therefore impersonate another one towards its switch neighbours (ARP spoofing). Remedy: on a managed switch, enable **Dynamic ARP Inspection** (DAI) and, if the switch offers it, **DHCP snooping**.
- **Limit: security update of the filtering DNS.** When a security update of the unbound package is installed, the old version stays active until the service restarts. After a package update, the firewall restarts the affected services by itself, one at a time. For the filtering DNS this would be, depending on the measurement in progress, a handover without interruption or, failing that, a restart at 3 a.m. 

---

## 16. Glossary

| Word | Plain explanation |
|---|---|
| **Internet router** | The box supplied by your operator. |
| **Security box** | The mini PC running IA-N Pare-feu. |
| **Transparent bridge** | Mode where the box lets traffic through like a cable, filtering what is dangerous, without changing addresses. |
| **Router** | Mode where the box creates a separate network per port and handles the link to the Internet itself. |
| **Port** | An Ethernet socket on the box. |
| **Switch** | A device that links several Ethernet cables together. |
| **Zone** | A group of devices on the same port: PCs, cameras, servers. |
| **IP address** | A device's number on the network, for example 192.168.1.20. |
| **DHCP** | The service that gives devices an IP address automatically. |
| **Reservation** | An IP address always given to the same device. |
| **DNS** | The service that turns a site name into an IP address. The box uses it to block dangerous sites. |
| **VPN** | An encrypted tunnel linking a remote device to the company network. |
| **WireGuard** | The VPN software used by the box. |
| **QR code** | A square to scan with the phone to import a configuration. |
| **Two-factor authentication** | Signing in with the password **and** a 6-digit code from the phone. |
| **Certificate fingerprint** | A string that identifies your box. Comparing it avoids talking to a fake box. |
| **Ransomware** | Malicious software that encrypts files and demands a ransom. |
| **Isolation** | The box cutting a machine off the network; only the box can still be reached. |
| **Decoy file** | A fake document. Only ransomware has a reason to change it. |
| **Snapshot** | A frozen, read-only copy of the backup share. |
| **Agent** | A small program installed on a Windows PC, which talks to the box. |
| **Learning** | The period when the agent watches without blocking anything. |
| **GPO** | Windows Group Policy: pushes a setting to every PC in a domain. |
| **Intune** | Microsoft's tool for managing PCs remotely. |
| **IMAP** | The standard way to read a mailbox. |
| **Simple mode / Advanced mode** | The two views of the interface: the essentials, or all settings. |
| **Recent feature** | A feature written and tested outside the box, not yet proven on the full test bench. |

---

*IA-N Pare-feu — free software, GPL-3.0-or-later, published by ElectroniSafe SAS — https://electronisafe.cloud*
