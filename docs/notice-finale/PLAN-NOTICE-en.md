# Final user guide plan (EN): preparation

> **Status: PREPARATION, not the final text.** The guide will be written **after the security audit**, from the
> validated product. This plan fixes the structure, screenshots, call-out boxes and the **source of truth** to
> re-read for each section. Any feature changed or removed by the audit must be reviewed here before writing.
> Same identifiers as the French plan (`PLAN-NOTICE-fr.md`). Screenshots: `LISTE-CAPTURES.md`. Template and build
> chain: `gabarit/LISEZMOI.md`. The English guide is a **translation of the validated French guide** (same chapters,
> same figure numbers), written for an international reader: no French-only references without an equivalent
> (e.g. CNIL → "your data protection authority (in France: CNIL)").

## 0. Writing rules (whole document)

- **Reader**: small-business owner or first-time installer, **not an IT professional**. One action per step,
  imperative verbs, short sentences, every technical term explained (glossary at the end).
- **Mandatory wording**: "**firewall**" for our machine, **never "box"**. "Internet router" (or "ISP box") is the
  operator's device. ⚠️ The current guide (`docs/notice/NOTICE-en.md`) still says "the box" dozens of times: it is
  rewritten, not copied.
- **Honesty**: **measured** figures quoted as such with their source (`docs/MATERIEL.md`); estimates are labelled
  "estimated". No promise of absolute security. A feature not yet proven on the test bench keeps the "Recent
  feature" label, or is left out.
- **Call-outs**: **Warning** (amber, triangle) when a mistake cuts the network, erases data or exposes something.
  **Tip** (green, light bulb) for a time saver. **At most 2 call-outs per page.**
- **Layout**: see `gabarit/LISEZMOI.md`. Every screenshot has a caption "Figure N.M — …" and is introduced by a
  sentence ending with ":" (the template keeps sentence and screenshot together). The template report must say
  "DÉFAUTS : aucun" (no defects) and the page-by-page image review must find zero defects before delivery.
- **GDPR**: every chapter where personal data is processed (VPN, Windows agent, mail cleaner, web filtering, AI,
  logs) has a short **"Your obligations"** box pointing to the template file `docs/RGPD-MODELE-CLIENT.md` (records of
  processing, staff information). ElectroniSafe's role: software publisher, not the controller at the customer's site.
- Screenshots: **light theme**, **English interface** (`?lang=en`), **demo data** of the preview tool
  (`outils/apercu-interface.py`). Never real customer data.

Legend: **Goal** · **Screenshots** (identifier, see `LISTE-CAPTURES.md`; EN file names there) · **Diagrams** ·
**Call-outs** · **Source of truth** (files to re-read when writing).

---

## Front matter

| Item | Planned content | Source of truth |
|---|---|---|
| Cover | logo, "IA-N Pare-feu", title "Installation and user guide", subtitle (target reader), small diagram S1, version, date, electronisafe.cloud, GPL-3.0 | `VERSION`, `ui/statique/logo.svg` |
| Page 2 | publisher ElectroniSafe SAS, licence, trademarks (`TRADEMARKS.md`), **product status after the audit** (validated sentence), security contact `security@electronisafe.fr` | `README.en.md`, `TRADEMARKS.md`, `LICENCE` |
| Contents | clickable, automatic page numbers | template |
| How to read this guide | call-outs, "Recent feature", glossary, simple / advanced mode | `ui/gabarits/base.html` |

## 1. Before you start
**1.1 What IA-N Pare-feu does** — diagram S1. Source: `README.en.md`, `README.md` § Ce qu'il fait.
**1.2 What it does not do** — honest limits (no substitute for an offline backup or a well-configured Microsoft
Defender; encrypted traffic inspected during the handshake only; DoH by IP address possible; inspected throughput
limited by the CPU). Warning box. Source: `docs/MATERIEL.md` § 4.3, § 5; `docs/FILTRAGE-WEB.md` § 6;
`docs/BLOCAGE-PAYS.md` § 8; `docs/QOS.md` § 9.
**1.3 The six steps** — diagram S9 (buy → install → connect → first start → configure → maintain).

## 2. What to buy
**2.1 The firewall machine: any x86-64 PC that runs smoothly** — **measured** minimum: 2 x86-64 cores from 2010 or later,
4 GB RAM (8 GB with the mail cleaner), 2 network ports, 32 GB disk recommended (estimate); inspected throughput by
number of cores. Source: `docs/MATERIEL.md` § 1, 2, 4.2, 4.5 (recent Core i5 = **estimated**).
**2.2 Three examples** — table + diagram S3: small office (Core i3/i5 mini-PC, two 2.5 G ports), SME (recycled
desktop + 4-port NIC), larger (8-port server). Tip "a recycled PC works: add a 4-port card". Source: `docs/MATERIEL.md` § 2.
**2.3 Disk for immutable backups (optional)** — Warning "the disk will be fully erased". Source:
`docs/INTEGRATION-sauvegardes.md` § 1b, § 2e.
**2.4 Managed switch (optional)** — isolated-workstation mode. Source: `docs/POSTES-ISOLES-SWITCH.md`.
**2.5 Also needed** — cables, 8 GB USB stick, screen and keyboard, a 30-minute slot, a phone with an authenticator app.

## 3. Connecting: transparent bridge or router
**3.1 Which one?** — 4-line decision table. Source: `docs/SCHEMA-RESEAU.md`.
**3.2 Bridge mode (recommended)** — diagrams S1, S2a. Warnings: never link two switches plugged into two different
ports (loop). Tip: 10-second rollback. Source: `README.en.md`, `bin/ianpf-activer-pont`, `bin/ianpf-reseau`.
**3.3 Router mode** — diagram S2b. Source: `docs/SCHEMA-RESEAU.md`, `ui/modules/interfaces.py`.

## 4. Installing
**4.1 Install Ubuntu Server** — text only (no third-party installer screenshots). Tested OS list as validated after
the audit. Source: `README.md` § Matériel, `install.sh`.
**4.2 Install IA-N Pare-feu: one command** — download, **verify the signature**, `install.sh --production`; note the
**setup code** and **certificate fingerprint**. Visual: end-of-install output as a **text block** copied from the
real installer after the audit. Warning: install refused without the release public key (expected). Tip: use the
commissioning sheet (appendix A). Source: `install.sh`, `docs/INTEGRATION-maj.md` § 2, § 4.
**4.3 Switch-over day** — `ianpf-activer-pont`, cabling, "Bridge active", automatic rollback after 2 minutes. Text
blocks + diagram S2a. Warning: do it outside working hours. Source: `bin/ianpf-activer-pont`.

## 5. First start
**5.1 Open the interface** — `https://<address>:8443`, browser warning, **compare the fingerprint**. Screenshot C05b
(manual) or diagram S10. Warning: stop if the fingerprint differs. Source: `ui/ianpf_ui.py`, `bin/ianpf-certificats`.
**5.2 Setup wizard** — step 1 language + setup code **C01**; step 2 password **C02**; step 3 mandatory two-factor
authentication **C03**; step 4 protections **C04**. Warning: there is no default password. Source:
`ui/gabarits/installation.html`, `ui/ianpf_ui.py`, `README.md` § Sécurité.
**5.3 Signing in** — **C05**; lock-outs. **5.4 Dashboard** — **C06** (red state, one isolated machine); green /
amber / red table. **5.5 "What happened?" and alerts** — **C07**, **C07b**. **5.6 Simple and advanced modes,
basic settings** — **C08**, **C09**. Sources: `ui/gabarits/tableau.html`, `recit.html`, `alertes.html`,
`reglages.html`, `ui/modules/recit.py`.

## 6. Interfaces and zones
**6.1** Ports and zones — **C10**. **6.2** Switching to router mode safely (preview → timed trial → confirm,
automatic rollback after 90 s) — **C11**, **C12**, **C13**; Warning: stay on the page during the trial. **6.3** Zone
matrix — **C14**. **6.4** Readable rules and port forwarding (advanced) — **C15**, **C16**; Warning: a port forward
exposes a device to the Internet. Sources: `ui/modules/interfaces.py`, `ui/gabarits/interfaces*.html`,
`docs/REGLES.md`, `ui/modules/regles.py`.

## 7. IP addresses and DHCP
**7.1** Devices — **C17**, **C18**. **7.2** Fixed address — **C19**. **7.3** Moving DHCP to the firewall without
interruption (per-ISP-router notes) — **C20**; Warning: two DHCP servers = random failures. **7.4** Import / export,
alerts. Sources: `docs/ADRESSES-IP.md` § 1, 3, 4, 6; `ui/modules/adresses.py`; keys `adr.box.*` in
`ui/langues/adresses/en.json`.

## 8. VPN: remote work
**8.1** Prepare the Internet router (one UDP port); Tip: dynamic DNS. **8.2** Groups — **C24**. **8.3** Users —
**C22**, **C23**, **C25** (initial password shown once — Warning). **8.4** Adding a device: QR code or file — **C26**
(demo QR). **8.5** The users' VPN portal — **C27a-d** (manual method). **8.6** WireGuard client (text + official link).
**8.7** Site-to-site — **C28**, diagram S4b. **8.8** VPN settings and log — **C29**, **C29b**; "Your obligations".
Diagram S4. Sources: `docs/INTEGRATION-vpn.md`, `ui/modules/vpn.py`, `ui/gabarits/vpn_*.html`,
`ui/portail_vpn/*`, `docs/RGPD-MODELE-CLIENT.md` § 2.6.

## 9. Agent for Windows PCs
**9.1** What it does (Defender, neighbour isolation, decoy files, heartbeat; **never blocks remote support**) —
diagram S7. **9.2** Pairing code — **C30**, **C31**. **9.3** Manual MSI install — **C32a-c** (manual). **9.4** Group
Policy — **C33** (manual) or text. **9.5** Intune — **C34** (manual, test tenant) or text. **9.6** Learning mode
(7 days, 0 to 60) — **C35**. **9.7** Remote support is never blocked — Tip. **9.8** What the agent sends; uninstalling;
"Your obligations". Sources: `docs/AGENT-POSTES.md`, `docs/ISOLEMENT-POSTES.md`, `postes/agent-windows/*`,
`docs/RGPD-MODELE-CLIENT.md` § 2.3, § 4.2.

## 10. Backups and restore
**10.1** Principle — diagram S5. **10.2** Prepare the disk (Warning: erased). **10.3** PCs back up — **C36**.
**10.4** Restore a file (Windows Previous Versions — **C37**, manual) or a folder — **C38**; Warning: a full restore
replaces current content. **10.5** Purge frozen on mass encryption; retention ("Your obligations"). **10.6** Back up
the firewall configuration (encrypted backup by the portal: subscription option, Back up / Restore buttons on the
Subscription page, hidden if the licence does not include it; see § 20). Sources: `docs/INTEGRATION-sauvegardes.md`, `bin/ianpf-sauvegardes`,
`ui/gabarits/sauvegardes.html`, `docs/RGPD-MODELE-CLIENT.md` § 2.9.

## 11. A machine is isolated: what to do
**11.1** Why (strong / weak indicators, 4 h, at most 3 "weak" isolations) — diagram S8, **C39**. **11.2** Steps in
order (unplug, scan, release) — **C40**; Warning: never release an unchecked machine. **11.3** "Notify me only"
setting. Sources: `README.md` (Anti-rançon), `agent/ianpf_agent.py`, `bin/ianpf-liberer`, `ui/gabarits/machine.html`,
`ui/gabarits/guide.html`.

## 12. Updates
**12.1** Free for everyone, signature-checked — **C41**. **12.2** Manual update (button or command), A/B rollback —
**C42**. **12.3** Offline site. Sources: `docs/INTEGRATION-maj.md`, `bin/ianpf-maj`, `docs/INTEGRATION-portail.md` § 6.

## 13. Web filtering by category
**C43**, **C43b**; limits (HTTPS: no readable block page); "Your obligations". Source: `docs/FILTRAGE-WEB.md`,
`ui/modules/web.py`.

## 14. Country blocking
**C44**; presets, allow-list, limits. Source: `docs/BLOCAGE-PAYS.md`, `ui/modules/pays.py`.

## 15. Bandwidth priority (QoS)
**C45**. Source: `docs/QOS.md`, `ui/modules/qos.py`.

## 16. Mailbox cleaner and human challenge
**16.1** What it does (local analysis) — **C46**. **16.2** Linking a mailbox (Gmail, Microsoft 365, IMAP) — **C47**,
**C47b**, **C47c**; Warning: app passwords. **16.3** Human challenge (unknown sender: verification message,
quarantine, release) — **C48**. **16.4** What was sent — **C49**; "Your obligations". Sources:
`docs/NETTOYEUR-MAIL.md`, `agent/ianpf_courrier_defi.py`, `ui/modules/courrier.py`, `docs/RGPD-MODELE-CLIENT.md` § 2.4, § 4.4.

## 17. AI assistant and self-defence
**17.1** Choosing an AI (local recommended) and what leaves the site — **C50**. **17.2** Hard-coded guardrails
("can / can never" table) — **C51**. **17.3** Kill switch and undo — Tip; "Your obligations" (EU AI Act /
information). Source: `docs/IA-AUTONOME.md` (§ 1 to 9).

## 18. System, privacy and what is sent
**18.1** Anonymous statistics: the exact message, opt-out — **C52**. **18.2** Remote logs, SNMP, dynamic DNS,
certificate, reports — **C53**, **C53b**. **18.3** Your GDPR file. Sources: `README.en.md`, `agent/ianpf_stats.py`,
`docs/SYSTEME.md`, `docs/RGPD-MODELE-CLIENT.md`.

## 19. Support
**19.1** Free: community. **19.2** Paid (optional) — **C54**; prices shown before payment, consent for each action,
access closed automatically. Sources: `docs/ASSISTANCE.md`, `docs/ASSISTANCE-PAYANTE.md`. README now
says: the subscription includes no support; paid remote support is sold separately, with a subscriber rate and a
non-subscriber rate (per 15-minute block, `docs/ASSISTANCE-PAYANTE.md`). Only prices and terms published on the portal on the
writing date will be quoted.

## 20. The optional subscription (prices shown on the Subscription page)
**20.1** What it adds (automatic updates; encrypted configuration backup by the portal, unreadable by it; portal
alerts on the phone; multi-site console) / what stays free (complete software, all security updates, all
protections, local e-mail / ntfy alerts, local backups) (table). Tip: no security feature depends on it; on expiry or
cancellation only these options stop. Note: an option only acts if the portal offers it and the administrator
accepts it on the firewall. **20.2** Subscribing step by step from the firewall's Subscription page (plans: monthly,
1 year, 2 years → Stripe payment page → the firewall links itself; customer-area account created at purchase,
invitation e-mail, mandatory TOTP) — **P01-P04**. **20.3** Linking the firewall with the key — **C55**, **C56**,
**C57** (recovery code shown once, the only way to decrypt the portal backup — Warning). **20.4** Customer area
(`https://portail.electronisafe.cloud/pare-feu/espace/`: licences, cancel / resume, renew, invoices, backups,
account) and multi-site console (status of each linked firewall, site name, last report) — **P05**, **P06**.
**20.4 bis** Portal alerts on the phone (create the access in the customer area, add it to the free ntfy app,
test; ElectroniSafe's own ntfy server hosted in the EU; optional fallback e-mail; critical events only,
20 per hour at most, kept 30 days; separate from the free local alerts). **20.4 ter** Reinstalling ("Release for
reinstallation" in the customer area, TOTP code, 3 times per 30 days → "I already have a key" → "Restore" with the
old recovery code). **20.5** Exactly what is sent to the portal. **20.6** Cancelling (customer area + "Unlink" on
the firewall; everything keeps working after expiry) — **P07**, **C58**. Sources: `docs/INTEGRATION-portail.md`,
`ui/gabarits/portail.html`, `ui/langues/portail/en.json`, `agent/ianpf_portail.py`, ElectroniSafe portal (other team).

## 21. Uninstalling
Restore the original cabling **first** (otherwise refused); `ianpf-desinstaller` or `--tout`. Warning. Source:
`bin/ianpf-desinstaller`.

## 22. Troubleshooting
"Symptom → likely cause → what to do" table (same rows as the French plan). Sources: `docs/notice/NOTICE-en.md`
§ 14, `docs/MATERIEL.md` § 4.4, audit findings.

## 23. Limits

"Limits" part of the manual (`docs/notice/NOTICE-en.md` § 15), same text: ARP spoofing between two devices on the same
downstream switch (remedy: DAI + DHCP snooping on the switch; **not in the DPIA**); unbound security update (the old version stays
active until the service restarts; services restarted by themselves, one at a time; DNS: handover without
interruption or restart at 3 a.m. depending on the measurement, **to realign after pass 14**). Throughput is no longer a limit: measured figures in manual § 1 (2010 test server, cores chosen automatically: TCP 1.24, HTTP 1.12, HTTPS 2.30 Gb/s; no figure for N97/N100/N150, not measured; 1 Gbit/s and more = recent processor).

## 24. Glossary
Same terms as the French plan, English definitions. Source: `docs/notice/NOTICE-en.md` § 15.

## Appendices
A. Commissioning sheet (never the password). B. Specifications and measurements (`docs/MATERIEL.md` § 1, with the
measurement date). C. Free software used and licences (SBOM, `ui/statique/LICENCE-icones.txt`, UT1 lists, DB-IP Lite).

## Diagrams
Same list S1 to S10 as the French plan, with English labels (one SVG per language; text kept in the SVG, not in
images).

## Checks after the audit, before writing
Same 6 points as the French plan (features changed by the audit, product status sentence, 2FA recovery and
lock-out values, support prices and terms, interface wording — no "box" for our machine in the English strings —,
OS actually tested).
