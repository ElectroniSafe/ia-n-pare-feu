# IA-N Pare-feu

[Français](README.md) · **English**

> Source code: https://github.com/ElectroniSafe/ia-n-pare-feu — free software (GPL-3.0), published by ElectroniSafe SAS — https://electronisafe.cloud/en/

<p align="center">
  <a href="https://github.com/ElectroniSafe/ia-n-pare-feu/releases/latest"><img alt="Version" src="https://img.shields.io/github/v/release/ElectroniSafe/ia-n-pare-feu?label=version&color=0b7a3e"></a>
  <a href="COPYING"><img alt="License GPL-3.0" src="https://img.shields.io/badge/license-GPL--3.0-blue"></a>
  <img alt="Ubuntu 26.04 LTS" src="https://img.shields.io/badge/Ubuntu-26.04%20LTS-E95420?logo=ubuntu&logoColor=white">
  <img alt="Interface in 24 languages" src="https://img.shields.io/badge/interface-24%20languages-6f42c1">
  <img alt="Software designed in France" src="https://img.shields.io/badge/software-designed%20in%20France-002395">
</p>

<p align="center">
  <a href="https://parefeu.electronisafe.cloud/en/">Website</a> ·
  <a href="https://youtu.be/lrdpz93gQa0">Overview video</a> ·
  <a href="https://youtu.be/1Jfe9izsGiQ">Step-by-step installation (video)</a> ·
  <a href="#faq">FAQ</a> ·
  <a href="https://github.com/ElectroniSafe/ia-n-pare-feu/discussions">Discussions</a>
</p>

**IA-N Pare-feu protects a small business network against attacks from the Internet: it is free, open source (GPL-3.0) and designed in France by ElectroniSafe.**

> 🌍 **Languages**: the interface exists in 24 languages. **French** is the reference language; **the other 23 languages are machine translations, only partly reviewed**. Corrections by native speakers are welcome: see [CONTRIBUTING.en.md](CONTRIBUTING.en.md) ("Fixing a translation").

### 🛡️ What it protects against

- **Ransomware**: a PC that mass-renames files on a share, through the firewall, is cut off from the network. The first files are already hit: **25 out of 300** in our lab.
- **Intrusions**: known web attacks are detected in unencrypted traffic, and their source is banned. **The first request can reach the targeted machine.**
- **Dangerous websites**: domains known for phishing or malware are blocked for the devices behind the firewall.
- **Countries** you do not want connections from.
- **Compromised PCs**: they are set aside without cutting off the rest of the network.
- **Cameras**: plugged into a separate network port, they are kept off the Internet and separated from the PCs.
- **Email**: the optional mail gateway refuses viruses, booby-trapped attachments and fake senders. In 0.4.3, turning it on in the interface is **not enough** (see below).
- **Your files**: those on the firewall's backup share are copied every 15 minutes, read-only. A dedicated disk is needed.

### What it does not stop (0.4.3)

> ⚠️ **Debian 13: do not use 0.4.3.** Its inspection engine (Suricata) does not start there: the box inspects nothing (seen in the lab on 24/12/2026). Install it on **Ubuntu 26.04**. A fix is planned for 0.4.4.

> ⚠️ **Short Internet outage: up to 15 minutes without new sites (0.4.0 to 0.4.3).** Measured in the lab on 25/12/2026 on 0.4.3: after a 10-second outage, sites already visited open, but names never asked before keep failing for almost 15 minutes. **Workaround:** `sudo systemctl restart ianpf-unbound` on the box. Internet comes back at once; the command takes about ten seconds, during which names are not filtered by the box. A fix is planned for 0.4.4.

> ⚠️ **Windows agent: only Documents and Desktop are watched (0.4.0 to 0.4.3).** The agent watches each user's Documents and Desktop folders (OneDrive included) and the root of USB sticks. Ransomware that encrypts another folder of the PC, for example Downloads or `C:\Accounts`, is neither reported nor stopped by the agent: 505 documents lost out of 505 in Downloads, in the lab, on 25/12/2026, with a development version that watches the same folders. **In the meantime:** keep work documents in Documents or on the Desktop, and keep an unplugged backup. Even in these folders, stopping the attack is not guaranteed. A fix is planned for 0.4.4.

Attacks run in a lab on 23/12/2026 against the published version, default settings, **one run per attack**. The Windows PC test was separate, on the same day.

| Attack | Result |
|---|---|
| Log4Shell, over unencrypted HTTP | attacker banned, but **the first request reached the machine** |
| 25 SSH password attempts from the Internet | flagged, **not blocked**: all 25 arrived |
| Scan of 300 ports from the Internet | flagged, **not blocked** |
| Antivirus test file (EICAR) downloaded from the web, over HTTP and HTTPS | **not stopped**: the antivirus only checks email |
| Simulated ransomware, 300 documents on a share | PC cut off after **25 files were hit** |
| Same ransomware, but documents are replaced under the same name | **not detected**: 300 files hit out of 300 |
| Simulated ransomware on a Windows PC with the agent, subfolders first | detected, **not stopped**: 508 files encrypted |
| Requests for a known malicious domain | blocked, 4 out of 4 |
| IPv6 connections from the Internet to a PC | blocked, 4 out of 4 |
| False alarm: a small harmless program reads a web page, 6 times | **PC cut off by mistake**, 5 reads out of 6 lost |

**Also in 0.4.3: email alerts are not sent**, and the firewall does not report it. Fixes are planned for 0.4.4. Full list: [SECURITY.md](SECURITY.md#known-limitations).

### ⚙️ What it does, what you can do

| | |
|---|---|
| 🌐 **Web filtering** | by category and lists of dangerous domains |
| 👥 **CrowdSec** | collaborative defence: recognised attackers are banned |
| 🔎 **Suricata** | intrusion detection; a recognised attacker is then banned |
| 🔐 **VPN** | WireGuard for phones and laptops, with a QR code |
| 📶 **Bandwidth** | priority for what matters (QoS) |
| ✉️ **Email** | antivirus and mail filter (activation incomplete in 0.4.3) |
| 💻 **Windows agent** | watches each PC and can isolate it |
| 🚦 **Two modes** | simple (a traffic light) or advanced (all settings) |
| 🤖 **AI assistant** | local by preference; it can **never** turn off a protection |
| 🌍 **24 languages** | all the languages of the European Union |

### 🧩 Two parts

| | Part | Where | How to install it |
|---|---|---|---|
| 🛡️ | **The central firewall** (100 % Linux) | a small box, a mini-PC or an old PC running Linux, placed between the Internet router and the company network | **a single command**; a setup wizard then opens in the browser |
| 💻 | **The protection agent** (optional) | each Windows PC of the company | from the firewall's **"Windows workstations"** menu, which gives the command to run on the PC (a double-click `.msi` installer is planned, not shipped yet) |

```
   Internet
      │
 ┌────┴─────┐
 │ Internet │   (your router, unchanged)
 │ router   │
 └────┬─────┘
      │
 ┌────┴──────────────┐
 │ 🛡️ IA-N Pare-feu   │   filters, detects, blocks, backs up
 └──┬──────┬──────┬──┘
    │      │      │
   PC 💻  PC 💻  cameras, servers, printers…
 (agent) (agent)
```

It sits between the Internet router and the network **without changing any address** (transparent bridge).

### 🎬 In 30 seconds

![IA-N Pare-feu in 30 seconds](docs/video/ianpf-demo-0.4.0.gif)

[MP4 video (31 s, French and English subtitles)](docs/video/ianpf-demo-0.4.0.mp4). It shows the real log of an install on the test bench, then the installed 0.4.0 interface, with demo data.

| Dashboard | What happened? |
|---|---|
| ![Dashboard](docs/captures/v3_en_tableau.png) | ![What happened?](docs/captures/v3_en_recit.png) |
| **Windows workstations** | **Setup wizard** |
| ![Windows workstations](docs/captures/v3_en_postes.png) | ![Setup wizard](docs/captures/v3_en_assistant.png) |

More screenshots: [Devices](docs/captures/v3_en_appareils.png) · [Backups](docs/captures/v3_en_sauvegardes.png) · [Updates](docs/captures/v3_en_mises-a-jour.png) · [AI assistant](docs/captures/v3_en_ia.png)

**Videos**:

| Overview | Step-by-step installation |
|---|---|
| [![IA-N Pare-feu overview](https://img.youtube.com/vi/lrdpz93gQa0/hqdefault.jpg)](https://youtu.be/lrdpz93gQa0) | [![Step-by-step installation](https://img.youtube.com/vi/1Jfe9izsGiQ/hqdefault.jpg)](https://youtu.be/1Jfe9izsGiQ) |

French versions: [présentation](https://youtu.be/J-Vck5hIB_Q) · [installation pas à pas](https://youtu.be/ZsU9y_kfpi4)

### 💶 Free or subscription

| | Free | Subscription (optional) |
|---|:---:|:---:|
| All protections (firewall, intrusions, web filtering, CrowdSec, VPN, email, anti-ransomware, backups, Windows agent, AI assistant) | ✅ | ✅ |
| Signed security fixes | ✅ automatic (can be turned off or postponed) | ✅ automatic |
| Feature releases | ✅ by hand (a button or a command) | ✅ automatic |
| Licence signed by the publisher | — | ✅ |
| Multi-site console (customer area) | — | ✅ |
| Encrypted configuration backup by the portal (unreadable by it) | — | ✅ |
| Local alerts (ntfy on your phone; e-mail does not work in 0.4.3) | ✅ | ✅ |
| Portal alerts on your phone (ntfy app, ElectroniSafe server in the EU, fallback e-mail) | — | ✅ |
| Customer area (licences, invoices, reinstallation) | — | ✅ |
| Help | community | community |
| Remote support (pay per use) | coming soon | coming soon |

**No security feature depends on the subscription.** It adds automatic updates of feature releases, the portal backup, portal alerts and the multi-site console. Prices are on the **[Pricing](https://parefeu.electronisafe.cloud/en/#tarifs)** page.

### ⚡ One-command install

On a PC running Ubuntu 26.04 (tested), with at least 2 network ports:

```
V=0.4.3; F=FB434D1330D2090F4DFC6A4F6098CD9F21B1A258; git clone https://github.com/ElectroniSafe/ia-n-pare-feu.git && cd ia-n-pare-feu && gpg --import etc/cle-etiquettes-editeur.asc && git verify-tag --raw "v$V" 2>&1 | grep -qE "^\[GNUPG:\] VALIDSIG .* $F$" && git checkout --detach "v$V" && sudo ./install.sh --production
```

The command imports the publisher key shipped in the repository and stops unless the tag is signed **by the key with fingerprint** `FB434D1330D2090F4DFC6A4F6098CD9F21B1A258` (fingerprint of the actual signer, not just its presence in the keyring). Compare this fingerprint with the one published on [parefeu.electronisafe.cloud](https://parefeu.electronisafe.cloud/en/). Nothing changes on the network until you activate the bridge. Then open the address shown: the wizard guides you. Details below, in [Installation](#installation).

### 🔬 Security and method

> **Status: prototype proven on a test bench, not yet in production.**

- **Test bench**: version 0.4.3 (security-fix channel, Windows agent reworked, display fixes) ran the **full test suite** on 23/12/2026: 107 series, **0 failure** (2,337 checks). These series check that the software works; they do not prove that an attack never reaches its target: see [What it does not stop](#what-it-does-not-stop-043). The security-fix channel was tested in 9 scenarios on a brand-new virtual machine at the documented minimum (2 CPUs, 4 GB), starting from the published 0.4.2, with no intervention: a signed fix installed by itself; an unsigned archive, one signed by another key, an older one and one changed by one byte were refused; automatic rollback when the health check fails, with every protection active afterwards; deferral and disabling respected; an alert when the source cannot be reached. Under load, 4 automatic installs out of 4 succeeded. **Measured limit**: during an install, intrusion detection reloads its rules and traffic passes **77 to 103 s without content inspection** on that loaded hardware (nftables filtering stays active; 6 HTTPS requests out of 3,601 failed, all during those windows). The Windows agent was replayed in a Windows Server 2022 virtual machine: a modified install refused 5 times out of 5, simulated ransomware stopped 3 times out of 3 when it reaches the bait files early; when it reaches them last, it is detected but not stopped (limit described in docs/PREUVES-POSTES-WINDOWS.md).
- **Test bench (0.4.2)**: version 0.4.2 (comments and documents reworded, guides regenerated, no change in behaviour) ran the **full test suite** (105 series, on 21 and 22/12/2026). 3 series failed for reasons specific to the bench: timers re-enabled by the test update (stopped by the suite), and a test that, on an installed box, wrote the detection state outside its own folder. That test was fixed and the 2 affected series were replayed one by one, with no failure. The signed update from 0.4.1 to 0.4.2 succeeded on the bench (healthy version in 64 s); an archive signed by another key or changed by one byte is refused. On 22/12/2026, the published 0.4.2 installed with one command on a brand-new machine (Ubuntu 26.04), bridge enabled, with the whole setup assistant run in a real browser.
- **Test bench (0.4.1)**: version 0.4.1 ran the **full test suite** (104 series, on 20 and 21/12/2026). 4 series failed for reasons specific to the bench (files missing from the test copies, an expired test account); the bench was fixed and these 4 series were replayed one by one, with no failure. The fix for the false “Protection failure” banner is covered by a new test, and the series it affects were replayed on the final version, with no failure. On 21/12/2026, the one-command installation succeeded on a brand-new machine (Ubuntu 26.04), with the whole setup assistant run in a real browser.
- **Test bench (0.4.0)**: version 0.4.0 passed its **full test suite** (104 series, 0 failures, on 18/12/2026), then an end-to-end proof against the real subscription portal (13 checks out of 13, on 19/12/2026); the suite was replayed in full on 19 and 20/12/2026, and the 18 series affected by the last changes were replayed on the final version (0 failures). An installation on a brand-new machine then revealed a defect (the first start of the backups failed): it is fixed, covered by a new test, and the 9 affected series were replayed on 20/12/2026 with no failure. The bench is a fully virtual, isolated network on a test server, and no packet left for the Internet during these tests.
- **Real browser**: every form of the installed interface was tested in a real browser (737 tests out of 737).
- **Security review**: a full review was done before this release. Its fixes and the known limitations are in [SECURITY.md](SECURITY.md).
- **Updates**: every release is signed by the publisher, and the firewall refuses any modified archive.
- **Deployment**: IA-N Pare-feu is not yet installed at any customer.

### 🙋 Testers welcome

**Got an old PC and a small organisation? Try it and tell us what is missing or broken** (*Issues* tab). If you like the project, a ⭐ **Star** helps it get known, and **Watch** tells you about new releases.

### ⚖️ What about pfSense and OPNsense?

pfSense CE and OPNsense are excellent free firewalls, proven for years and backed by large communities. IA-N Pare-feu does not try to replace them everywhere: it targets the small business with nobody to administer a firewall. Here are the differences, honestly (always check each project's documentation).

| | IA-N Pare-feu | pfSense CE / OPNsense |
|---|---|---|
| **System** | installs on Ubuntu 26.04, on an existing PC | dedicated FreeBSD-based system, installed in place of the existing one |
| **Setup** | transparent bridge by default: no address changes | router by default; a bridge is possible, configured by hand |
| **For whom** | a non-technical person: traffic light, "What happened?" story, 24 languages | network administrators: many more settings |
| **Intrusions, collaborative defence** | Suricata and CrowdSec built in and pre-configured | Suricata built into OPNsense, a package on pfSense; CrowdSec as a plugin |
| **Ransomware** | cuts off a PC that mass-renames files on a share, after the first files are hit; read-only backups | no equivalent built-in feature, to our knowledge |
| **Mail** | built-in Rspamd + ClamAV gateway | plugins depending on the product |
| **Multi-WAN, high availability, site-to-site VPN** | no | yes |
| **Maturity** | first public release (0.4.0), not yet in production | years in production, very large installed base |
| **License** | GPL-3.0 | Apache 2.0 (pfSense CE), BSD 2-clause (OPNsense) |

If you need several Internet links, two firewalls in failover or a complex corporate network, pfSense or OPNsense are better choices today. Detailed comparison with two commercial firewalls (in French): [docs/COMPARATIF.md](docs/COMPARATIF.md).

### ❓ FAQ

<a id="faq"></a>

**Is it really free?** Yes. All the software is GPL-3.0, security updates included. The optional subscription only adds convenience (automatic updates of feature releases, portal backup, portal alerts, multi-site console). No protection is reserved for subscribers.

**What hardware do I need?** A PC running Ubuntu 26.04 with at least 2 network ports and 4 GB of memory (8 GB with the mail cleaner). No graphics card. Details: [Hardware](#hardware).

**Can I try it without touching my network?** Yes: `install.sh --production` prepares everything **without changing the network**; the bridge is only switched on by a separate command, on connection day.

**What if the firewall fails?** Plug the Internet router cable straight back into the switch: the network works as before within seconds. When the bridge is switched on, the firewall reverts to the previous configuration by itself after 2 minutes if it cannot reach the router.

**Does my data go anywhere?** No, unless you choose so. Anonymous statistics are **off by default**, and the "What is sent" page of the interface shows everything that leaves. See [Anonymous statistics](#anonymous-statistics-exactly-what-is-sent).

**Does the firewall decrypt HTTPS?** No, on purpose (privacy, broken applications). Encrypted traffic is inspected during its handshake; threats, countries, DNS and quarantines still apply to every packet.

**Why Ubuntu rather than a dedicated system?** To rely on Ubuntu's packages and fixes, on a PC you already own. Suricata, CrowdSec and Rspamd come from their publishers' signed repositories ([docs/SOURCES-PAQUETS.md](docs/SOURCES-PAQUETS.md), in French).

**Who is behind it?** ElectroniSafe SAS, a small company in Savoie (France) that installs security systems. Software designed in France.

**How can I help?** Try it, open an *Issue* for anything that breaks, ask questions in *Discussions*, fix a translation ([CONTRIBUTING.en.md](CONTRIBUTING.en.md)). A ⭐ helps the project get known.

---

## In detail

- **Firewall** (nftables) as a transparent 4-port bridge: Internet, PCs, cameras, servers. Cameras are cut off from the Internet and kept separate from the PCs. Over IPv6, no new connection from the Internet reaches the local network (PCs, servers, cameras): only replies to connections opened from inside get through, plus whatever the administrator opens in the rules. Over IPv4, the Internet router already does this (NAT): only the ports forwarded on it come in.
- **Intrusion detection** (Suricata, ET Open rules plus in-house rules) and **collaborative defence** (CrowdSec). In 0.4.3 the rules **flag** without cutting: a serious attack from the Internet gets its source banned (1 hour by the firewall, 4 hours by CrowdSec), for the box and for the machines behind it, but the first requests can get through.
- **DNS filtering** of malicious domains (Unbound, about 135,000 domains from public lists). DNS questions are intercepted even if a PC changes its resolver. Encrypted DNS is held back: port 853 is blocked, as are `use-application-dns.net` and about twenty known DoH servers. Limit: a DoH server reached directly by its IP address remains possible.
- **Mail gateway**: viruses (ClamAV), executable or disguised attachments refused, SPF / DKIM / DMARC spoofing (Rspamd). In 0.4.3, turning it on in the interface does not configure the mail server: it receives nothing.
- **WireGuard VPN** for phones and laptops (QR code).
- **Anti-ransomware**: a machine is **isolated** on a **strong** sign, so after the first files are hit:
  - it mass-renames files on a share to an unusual extension;
  - it renames or encrypts a decoy file;
  - it genuinely exchanges data (back and forth) with a confirmed command server.

  **Weak** signs, which can be faked (ransom note, network scan, DNS request or contact to a command address, write to a decoy), first raise an alert; **two different kinds within 10 minutes** isolate the machine for **4 hours**.

  The isolation is released with one click. It can also be set to "only notify me".
  So that an attacker cannot get healthy machines cut off with forged packets: an isolation triggered by a **signature alone** lasts **4 hours** (unlimited only if the command server is confirmed by the Feodo list), there are **at most 3 "weak" isolations at the same time**, and the gateway and the firewall itself can **never** be put in quarantine by a lying ARP reply.
- **Untouchable backups**: a backup share on the firewall, a read-only snapshot every 15 minutes, out of reach of the network; Windows "Previous versions"; one-click restore; purge frozen if mass encryption is detected, including **slow** encryption (cumulative over 24 hours: more than 10% of files, starting from 200 files; setting `SAUVEGARDE_GEL_JOUR_POURCENT`).
- **Network inventory**: list of devices, new device flagged, an "objects" zone in one click, on-demand check of factory passwords.
- **AI assistant of your choice** (local AI recommended, Mistral, Claude, ChatGPT or other), with guardrails coded into the firewall: the AI can neither turn off a protection, nor open a port, nor change a setting.
- **Simple interface in 24 EU languages**: traffic light, the "What happened?" page, the "What is sent outside the firewall" page.
- **Signed updates** (Ed25519), A/B switch with automatic rollback, CycloneDX SBOM. **Automatic security fixes** with no subscription (on by default, can be turned off, postponed from 24 h to 7 days; alert if checking has been impossible for 3 days): [docs/MISES-A-JOUR-SECURITE.md](docs/MISES-A-JOUR-SECURITE.md). If the main key is lost or compromised, it can be revoked and replaced on a signed order from a **backup key** kept offline.

The detail, against Sophos XGS and Fortinet FortiGate: [docs/COMPARATIF.md](docs/COMPARATIF.md). **Step-by-step guide** (installation, VPN, Windows agent, backups, troubleshooting), with screenshots: [docs/notice/NOTICE-en.md](docs/notice/NOTICE-en.md) or as a PDF: [docs/notice/NOTICE-en.pdf](docs/notice/NOTICE-en.pdf). In French: [docs/notice/NOTICE-fr.md](docs/notice/NOTICE-fr.md).

## Hardware

No CPU model is required: any **x86-64 PC** will do. Minimum **measured** on the test bench (details,
method and limits, in French: [docs/MATERIEL.md](docs/MATERIEL.md)):

- **CPU**: **2 x86-64 cores from 2010 or later**. Suricata (IPS mode, full ET Open ruleset) runs **one inspection
  thread per core**: one 2010 core (Xeon L5639, 2.13 GHz) fully inspects **about 0.12 Gb/s**, and throughput **grows
  with the cores** (measured: 0.25 Gb/s with 2 cores, 0.5 with 4, 0.9 with 12, **1.4 Gb/s with 24 logical cores**).
  **Encrypted** traffic (HTTPS, SSH) is inspected during its handshake only, then **bypassed** (whitelist, proofs and
  limits: [docs/MATERIEL.md § 4.3](docs/MATERIEL.md)); threat lists, countries, DNS and quarantines still apply to
  every packet. Beyond the inspection capacity, or if Suricata stops, traffic **passes without content
  inspection** (filtering stays active); a strict setting cuts it instead. Recent Core i5 mini-PC: **about 1 Gb/s fully inspected, estimated, not measured**. No graphics card
  is needed.
- **Memory**: **4 GB** without the mail cleaner, **8 GB** with it (measured: 2.6 GB used by the services, everything
  active; 2.9 GB with 13 web categories).
- **Network ports**: **2 at least** (Internet + local network); **4 or 8** to separate zones (PCs, cameras, servers,
  guests). Ethernet cards are **detected automatically** at installation, in the system's order: 1st = Internet,
  2nd = PC, 3rd = cameras, 4th = servers. If that order does not suit, fix it in `/etc/ianpf/ianpf.conf`
  (`PORT_WAN`, `PORT_LAN`, `PORT_CAM`, `PORT_SRV`) before enabling the bridge.
- **Hardware examples**: Core i3/i5 mini-PC with 2 × 2.5 G ports (small office); recycled desktop PC + 4-port
  network card (SME); 8-port server (many zones).
- **Profiles**: small office (2 ports, 100 to 300 Mb/s): covered by the measurement from 2 cores; SME (4 ports,
  1 Gb/s): ≥ 1 Gb/s fully inspected **measured** with 24 logical 2010 cores (1.4 Gb/s; 0.9 with 12), **estimated**
  on 4 to 6 recent cores; larger (8 ports, 2.5 to 10 Gb/s): to be measured on the target hardware.
- **System**: Ubuntu 26.04 LTS (tested). **Debian 13: not to be used with 0.4.3**, the installer accepts it but
  inspection does not start there. The installer accepts Ubuntu 24.04, without a full test.
- **Untouchable backups**: a **dedicated disk** (set in `SAUVEGARDE_DISQUE`). Without it, the module stays on standby.

## Installation

Public repository: **https://github.com/ElectroniSafe/ia-n-pare-feu**. Tested on Ubuntu 26.04:

```
V=0.4.3   # wanted release number (never read from the cloned tree)
F=FB434D1330D2090F4DFC6A4F6098CD9F21B1A258; git clone https://github.com/ElectroniSafe/ia-n-pare-feu.git && cd ia-n-pare-feu && gpg --import etc/cle-etiquettes-editeur.asc && git verify-tag --raw "v$V" 2>&1 | grep -qE "^\[GNUPG:\] VALIDSIG .* $F$" && git checkout --detach "v$V" && sudo ./install.sh --production   # prepares the firewall without changing anything on the network
sudo /opt/ianpf/bin/ianpf-activer-pont   # on connection day (automatic rollback after 2 min on failure)
```

- **Signature bound to the installed code**: the commands are chained with `&&` (a bad signature stops everything) and `git checkout --detach` puts the tree EXACTLY on the verified tag. In `--production`, `install.sh` checks it itself (`outils/verifier-arbre-signe.sh`: HEAD = signed tag `v<VERSION>`, no modified or added file) and refuses otherwise, touching nothing. Compare the publisher key fingerprint with the one published **outside the repository** (website, paper notice); at the end the installer prints the fingerprint of the release key it installed: it must match.

- `install.sh` installs packages from Ubuntu and from the signed repositories of Suricata, CrowdSec and Rspamd (no redistributed binary) and prepares the services. In `--production` mode, **the bridge is not enabled**: nothing changes on the network. At the end, the installation shows the **commissioning code** and the certificate fingerprint, in the terminal **and** on the firewall machine's screen.
- `--production` is **refused without the release public key** (`etc/cle-versions.pem`): without it, the firewall could never receive a signed fix. For a simple trial: `sudo IANPF_SANS_CLE=oui IANPF_SANS_VERIFICATION=oui ./install.sh --production`.
- `sudo ./install.sh --banc` sets up the isolated **test bench** (virtual networks, no physical card touched). Without options, `install.sh` refuses: bench mode is never the default.

## Connecting: the transparent bridge

The firewall behaves like a **smart cable**: everything passes, except what is dangerous. No address changes, no setting on the PCs or the cameras.

```
 Internet router ──cable── [port 1  PORT_WAN  INTERNET]
                            IA-N Pare-feu (bridge br0, keeps the address the Internet card had)
                           [port 2  PORT_LAN  PCs]        ──cable── PC switch
                           [port 3  PORT_CAM  CAMERAS]    ──cable── camera switch (optional)
                           [port 4  PORT_SRV  SERVERS]    ──cable── servers, NAS, recorders (optional)
```

- The cards for each port are read from `/etc/ianpf/ianpf.conf`.
- With no cable on ports 3 and 4 (or without a 3rd and 4th card), everything stays on port 2 and works, just without separation between cameras / PCs / servers.
- **Never link together two switches plugged into two different ports of the firewall**: that would create a loop. The anti-loop protocol (STP) is turned off on the bridge, and STP frames coming from the internal ports are dropped, so that a workstation cannot make a port of the firewall block.
- Only **IPv4, IPv6 and ARP** cross the firewall. For another frame type (for example `0x0842`, wake-on-LAN), add it to `ETHERTYPES_PERMIS`. The other network settings are in the manual.
- `ianpf-activer-pont` **goes back by itself to the old configuration after 2 minutes** if it does not find the Internet router again. On success, it restarts all the firewall's services with the new address and updates the firewall machine's screen.
- **Rollback in 10 seconds**: plug the Internet router's cable straight back into the switch.

## First start

1. Open `https://<firewall address>:8443` from a PC on the local network. The administration is **closed on the Internet side**.
2. Compare the **certificate fingerprint** shown by the browser with the one shown by the firewall.
3. Enter the one-time **commissioning code** (12 characters). It is shown at the end of the installation and on the firewall machine's screen, and it is erased (including from the screen) after commissioning.
4. Choose a **password** (12 characters minimum).
5. Turn on **two-factor authentication (TOTP)**, mandatory: scan the QR code with FreeOTP, Aegis, Google Authenticator or Microsoft Authenticator.
6. Choose the **protections**: automatic isolation, separate cameras, anonymous statistics.

**There is no default password.**

## Anonymous statistics: exactly what is sent

To know how many installations exist and are in use, the firewall can send **once a day** this message, and **nothing else**:

```json
{
  "id": "uuid4 drawn at random, renewed every 13 months",
  "evenement": "installation | actif | maj | desinstallation",
  "jour": "AAAA-MM-JJ",
  "version": "0.4.0",
  "langue": "fr",
  "offre": "gratuit | payant",
  "alertes_traitees": 12,
  "menaces_bloquees": 340
}
```

(The field names are in French, as in the real message: `evenement` = event, `jour` = day, `langue` = language, `offre` = plan (free or paid), `alertes_traitees` = alerts handled, `menaces_bloquees` = threats blocked.)

`alertes_traitees` and `menaces_bloquees` are **totals since installation** (the server only keeps the difference from one day to the next). `jour` is the date in universal time (UTC).

- **Never**: network IP address, hardware address, machine name, domain name, file name, licence number, customer identity.
- The identifier is **linked neither to the machine, nor to the person, nor to the address**. It only serves to count active installations.
- On the server side (France): **the IP address of the sender is not recorded**. Only daily totals are kept, plus a salted fingerprint of the identifier to count active installations. Everything is erased after 13 months.
- **Can be turned off at any time**: the question is asked at commissioning, and the choice can be changed in Settings (or with `STATS_ANONYMES=non` in `/etc/ianpf/ianpf.conf`).
- To see the message before it is sent: `sudo python3 /opt/ianpf/agent/ianpf_stats.py apercu`.
- The code is short and readable: `agent/ianpf_stats.py`.

**Why it is on by default.** The CNIL guidelines (article 82 of the French Data Protection Act) exempt from consent an audience measurement that is **strictly limited to anonymous statistics** for the publisher. This requires an identifier limited to 13 months, no cross-referencing, clear information and a simple way to object. That is what this module does.

## Security

- **Administration**: one-time commissioning code, hashed password (scrypt), mandatory two-factor authentication, an address is locked after 5 failures (15 min, then 30 min, 1 h… up to 4 h on repeat), the account is locked after 10 wrong passwords or 5 wrong second factors from any address (last resort: 300 failures in 15 min) **except for the emergency access** — the box console, declared admin PCs ("Add my PC") and addresses of successful logins in the last 30 days —, the "too many attempts, X min" reason is shown, unlock and forgotten account from the console: `sudo /opt/ianpf/bin/ianpf-secours deverrouiller` or `reinitialiser` (new commissioning code, all sessions closed), HTTPS with a certificate specific to the firewall, port 8443 closed on the Internet side, no script in the pages.
- **Privilege separation**: the interface runs **without root rights**, under a dedicated account (`ianpf-ui`). Whatever needs root goes through a small service (`ianpf-action`) that accepts only a **closed list** of actions, each one checked. Suricata also drops root rights after starting (account `ianpf-suricata`).
- **Privacy**: nothing is decrypted; DNS questions are not logged (only the blocks); logs kept 30 days at most; email alerts off by default. The "What is sent outside the firewall" page of each firewall shows everything that leaves.
- **Audit**: three independent offensive reviews were done (web interface, AI assistant, network and scripts), then an adversarial security audit for 0.4.0. The flaws found were fixed in this version.

### Reporting a vulnerability

`security@electronisafe.fr`. See also `/.well-known/security.txt` and the "Security policy" page of each firewall.

First reply within 5 working days. Coordinated disclosure; no legal action against good-faith research. There is no bounty.

## CrowdSec: how the firewall uses it (and what we do not sell)

“CrowdSec”, “CrowdSec Console” and “Hub” (CrowdSec Hub) are trademarks of their owner, CrowdSec SAS (France), named here to describe compatibility. IA-N Pare-feu is neither affiliated with nor endorsed by CrowdSec SAS.

- **Local API (LAPI).** The CrowdSec engine runs on the firewall and reads its logs (Suricata alerts, SSH…). Its decisions (“ban this address”) are stored by its local API, which only listens on the firewall (inside the box's network namespace when there is one). The admin UI never talks to it directly: it goes through the root action service, which runs `cscli` (read decisions, lift a ban, link the Console).
- **nftables bouncer** (`crowdsec-firewall-bouncer-nftables`). It reads the local API's decisions and puts them into nft sets (IPv4 and IPv6) that the firewall checks: a banned address is dropped, for the firewall and for the machines behind it. A guard (`agent/ianpf_listes_protegees.py`) removes any decision that would target a protected address (gateway, upstream DNS, local network, portal…) and logs it.
- **CAPI (CrowdSec community): off by default.** The package never registers on its own (debconf setting). If the administrator ticks “Share with the CrowdSec community” (Settings, code required), the firewall registers with CrowdSec SAS, sends for each attack the attacker's IP address, the scenario, the time and the machine identifier, and receives the community blocklist. Unticking stops sending and purges the decisions received (`bin/ianpf-crowdsec-capi`).
- **CrowdSec Console: linked with YOUR key.** System > Security page: you paste the enrollment key of your app.crowdsec.net account, and the firewall runs `cscli console enroll`. The Console requires the CAPI: if it is off, the page explains it and asks for your consent (unticked by default) and your code before anything is sent. The blocklists of your account, free or paid at CrowdSec, then arrive on their own through the local API. “Unlink” runs `cscli console disable --all`. The key is written neither to disk nor to any log, and opening the page does not contact CrowdSec (`bin/ianpf-crowdsec-console`).
- **CrowdSec Hub.** Scenarios and parsers come from the Hub (index downloaded by the package; details and how to turn it off: manual § 11).

**Installers:** linking your customers' firewalls to YOUR CrowdSec Console account requires a CrowdSec plan that allows use on behalf of third parties (per https://app.crowdsec.net/pricing, the free “Community” plan does not). Each customer can also link the firewall to their own account.

**We neither sell nor redistribute CrowdSec's lists.** The community list and your account's lists come directly from CrowdSec, under your account and your terms with CrowdSec; a subscription to their lists is settled with CrowdSec. ElectroniSafe's optional subscription described below contains no CrowdSec list.

## Free, with an optional subscription

The complete software **and its security updates** are free for everyone, with local alerts (ntfy; e-mail does not work in 0.4.3) and local backups. Since 0.4.3, **security fixes install by themselves**, with no subscription (can be turned off or postponed: [docs/MISES-A-JOUR-SECURITE.md](docs/MISES-A-JOUR-SECURITE.md)); feature releases are installed by hand, with a command or a button.

ElectroniSafe sells an **optional subscription** (monthly, 1 year or 2 years), paid through Stripe from the firewall's Subscription page (prices shown on that page):
- automatic updates of feature releases;
- encrypted backup of the configuration by the portal, which cannot read it (AES-GCM, key derived from the recovery code shown once when linking; dated and authenticated: a backup older than the last one sent is refused; 7 backups kept at most, deleted after 30 days and on unlinking; it contains neither the administrator account, nor the release keys, nor the VPN accesses, which must be recreated after a restore);
- portal alerts on the phone: notification in the free ntfy app, connected to ElectroniSafe's own ntfy server hosted in the EU (nothing to set up on the firewall), and an optional fallback e-mail; critical events only, 20 per hour at most, kept 30 days;
- multi-site console in the customer area: status of each linked firewall, site name, last report.

An option only acts if the portal offers it **and** the administrator accepts it on the firewall. On expiry or cancellation, only these options stop: protection stays identical.

The **customer area** (`https://portail.electronisafe.cloud/pare-feu/espace/`, account created at purchase, two-factor authentication mandatory) groups licences, cancellation and renewal, release for reinstallation, invoices, backups, alerts, the console and the account (password, export, deletion).

**The subscription does not include support**: help comes from the community, as with the free version; paid remote support will be sold separately (coming soon). **No security feature depends on it.** The connector is off by default and its code is here, under the GPL.

## Licence

GPL-3.0-or-later: notice in `LICENCE`, full text in `COPYING`. The components used (Suricata, nftables, Unbound, Rspamd, ClamAV, CrowdSec, Samba…) keep their own licences. They are installed from Ubuntu's repositories or their publishers' signed repositories, and no binary of these components is redistributed.

Exception: the fallback ruleset `regles/reference-et-open.rules` is an extract of Emerging Threats Open (sids 2000000 to 2799999), © 2003-2026 Emerging Threats, redistributed under the BSD licence: see `regles/LICENCE-ET-OPEN.txt`.

### Data sources and licences

Each firewall downloads this data itself, from the source; neither the repository (except the ET Open extract above) nor the subscription redistributes it.

- Malicious domains: HaGeZi DNS Blocklists, Threat Intelligence Feeds (GPL-3.0) — https://github.com/hagezi/dns-blocklists
- Command-and-control servers: Feodo Tracker, abuse.ch — https://feodotracker.abuse.ch/
- Encrypted DNS resolvers (option): DoH-IP-blocklists, Dirk Brenken (GPL-3.0) — https://github.com/dibdot/DoH-IP-blocklists
- Countries (option): IP Geolocation by DB-IP (CC BY 4.0) — https://db-ip.com
- Web categories (option): UT1 blacklists, Université Toulouse Capitole, Fabrice Prigent (CC BY-SA 4.0) — https://dsi.ut-capitole.fr/blacklists/ ; modified: domains only, normalised, converted to an RPZ zone
- Intrusion rules: Emerging Threats Open (BSD) — https://rules.emergingthreats.net/
- Antivirus signatures: ClamAV (Cisco Talos) — https://www.clamav.net/

IA-N Pare-feu is neither affiliated with nor endorsed by any of these publishers.
