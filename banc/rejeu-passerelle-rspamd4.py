#!/usr/bin/env python3
# IA-N Pare-feu — REJEU AU BANC de la passerelle mail sous Rspamd 4.x (audit « courrier », COU-8, COU-9, COU-13 ;
# décision RGPD du 09/12 : M12 côté passerelle). À LANCER AU DÉGEL, en root, sur le banc, passerelle installée
# (MAIL_PASSERELLE=oui, Rspamd 4.x du dépôt de l'éditeur, D15). Rien n'est modifié : on lit la configuration produite,
# on envoie quelques messages d'essai par SMTP et on écoute le réseau.
#   python3 banc/rejeu-passerelle-rspamd4.py --hote <adresse de la passerelle> --rcpt <boîte d'essai du domaine relayé>
# Messages envoyés (contenu synthétique, domaines d'essai) :
#   1. EICAR                                   -> refus 5xx (CLAM_VIRUS)
#   2. archive de 10 050 fichiers vides (zip)  -> refus 5xx (CLAM_NON_ANALYSE_LIMITES, MaxFiles dépassé) — exige
#                                                AlertExceedsMax dans clamd.conf (D-COU-1, install.sh)
#   3. faux Authentication-Results « mx.google.com ; dmarc=pass » au nom d'un domaine en p=reject -> refus 5xx
#      (DMARC_POLICY_REJECT : Rspamd ne croit pas l'en-tête de l'expéditeur, il vérifie lui-même)
#   4. message banal                           -> accepté (250)
# Contrôles de configuration (rspamadm configdump) : version 4.x, task_timeout >= 45, soft_reject_on_timeout, fuzzy
# coupé, listes rspamd.com coupées, motifs « non analysé » de ClamAV, objet marqué à 6.
# M12 côté passerelle : tcpdump pendant les envois -> AUCUNE requête DNS vers *.rspamd.com, aucun paquet UDP 11335.
# Reste à faire à la main (destructif ou lent, hors de ce rejeu) : clamd volontairement ralenti (COU-9 : refus
# temporaire attendu), archive chiffrée (AlertEncrypted*).
# Licence : GPL-3.0-or-later
import argparse, io, json, os, re, shutil, smtplib, subprocess, sys, time, zipfile
from email.message import EmailMessage

ap = argparse.ArgumentParser()
ap.add_argument("--hote", required=True, help="adresse de la passerelle (port 25)")
ap.add_argument("--rcpt", required=True, help="destinataire d'essai dans le domaine relayé")
# 10/12/2026 (passage 10) : « essai@expediteur-essai.test » n'existait dans AUCUNE zone du banc -> 450 4.1.8 « Domain
# not found » (reject_unknown_sender_domain) AVANT tout contrôle de contenu : EICAR, COU-8 et message banal jamais
# mesurés. Expéditeur par défaut = domaine du faux Internet du banc (MX, A, SPF : etc/unbound-ianpf.conf, bloc banc),
# comme preuves.sh J1-J4. COU-4 : domaine du banc en DMARC p=reject (usurpe.test) au lieu de paypal.com (DNS réel).
ap.add_argument("--expediteur", default="compta@exemple.test")
ap.add_argument("--usurpe", default="pdg@usurpe.test", help="adresse d'un domaine publiant DMARC p=reject")
# 10/12/2026 (passage 10, COU-4 en IPv4) : envoyé depuis la box elle-même (10.99.0.1, plage privée = « locale » pour
# Rspamd, qui n'y applique pas DMARC) le faux Authentication-Results passait (250) ; le MÊME message depuis
# 2001:db8:99::1 (adresse non privée) était refusé 5.7.1 DMARC. Un « expéditeur extérieur » doit venir de l'extérieur :
# les envois partent de l'espace réseau du faux Internet (--client-ns rp-net, --source 198.51.100.25 /
# 2001:db8:100::25), comme preuves.sh ; l'écoute M12 reste sur les interfaces de la box.
ap.add_argument("--client-ns", default="", help="espace réseau d'où partent les envois SMTP (faux Internet : rp-net)")
ap.add_argument("--source", default="", help="adresse source des envois (dans --client-ns)")
ap.add_argument("--envoi-seul", action="store_true", help=argparse.SUPPRESS)   # usage interne : un envoi, message sur stdin
a = ap.parse_args()


def envoi_direct(m, source=None):
    source = a.source if source is None else source
    try:
        with smtplib.SMTP(a.hote, 25, timeout=180, source_address=(source, 0) if source else None) as s:
            s.ehlo("rejeu-essai.test")
            s.send_message(m)
        return 250, ""
    except smtplib.SMTPResponseException as e:
        return e.smtp_code, e.smtp_error.decode("utf-8", "replace") if isinstance(e.smtp_error, bytes) else str(e.smtp_error)
    except smtplib.SMTPRecipientsRefused as e:
        c = list(e.recipients.values())[0]
        return c[0], str(c[1])
    except smtplib.SMTPDataError as e:
        return e.smtp_code, str(e.smtp_error)
    except (OSError, smtplib.SMTPException) as e:   # connexion impossible : ÉCHEC dit, jamais un plantage sans compte
        return 0, f"envoi impossible : {e}"


if a.envoi_seul:
    import email, email.policy
    print(json.dumps(envoi_direct(email.message_from_bytes(sys.stdin.buffer.read(), policy=email.policy.default))))
    sys.exit(0)
if os.geteuid() != 0:
    raise SystemExit("à lancer en root sur le banc (tcpdump, rspamadm)")
ok = ko = 0


def verifier(nom, cond, detail=""):
    global ok, ko
    ok, ko = (ok + 1, ko) if cond else (ok, ko + 1)
    print("OK   " if cond else "ECHEC", nom, "" if cond else str(detail)[:400])


def dump(section):
    p = subprocess.run(["rspamadm", "configdump", "-j", section], capture_output=True, text=True, timeout=120)
    try:
        j = json.loads(p.stdout or "{}")
        return j[section] if isinstance(j, dict) and list(j) == [section] and isinstance(j[section], dict) else j
    except ValueError:
        return {}


# ------------------------------------------------------------------ configuration produite
v = subprocess.run(["rspamd", "--version"], capture_output=True, text=True).stdout
verifier("Rspamd 4.x installé", re.search(r"\b4\.\d+", v) is not None, v.strip())
o = dump("options")
tt = o.get("task_timeout", 0)
verifier("COU-9 task_timeout >= 45 s", float(str(tt).rstrip("s") or 0) >= 45, tt)
verifier("COU-9 soft_reject_on_timeout = true", str(o.get("soft_reject_on_timeout")).lower() == "true", o.get("soft_reject_on_timeout"))
f = dump("fuzzy_check")
verifier("fuzzy coupé (RGPD 09/12)", str(f.get("enabled", True)).lower() == "false", f.get("enabled"))
r = dump("rbl").get("rbls", {})
for n in ("RSPAMD_EMAILBL", "RSPAMD_URIBL", "MSBL_EBL", "SURBL_HASHBL"):
    verifier(f"{n} coupée", str((r.get(n) or {}).get("enabled", True)).lower() == "false", r.get(n))
av = json.dumps(dump("antivirus"))
verifier("COU-8 motifs « non analysé » de ClamAV chargés", "CLAM_NON_ANALYSE_LIMITES" in av and "CLAM_NON_ANALYSE_CHIFFRE" in av)
act = dump("actions")
verifier("COU-13 objet marqué à 6, refus à 15", str(act.get("rewrite_subject")) in ("6", "6.0") and str(act.get("reject")) in ("15", "15.0"), act)
lg = dump("logging")
verifier("COU-23 journal Rspamd réduit (niveau warning : plus de ligne par message)", str(lg.get("level", "")).lower() == "warning", lg.get("level"))
cc = open("/etc/clamav/clamd.conf", encoding="utf-8", errors="replace").read()
verifier("COU-8 clamd : AlertExceedsMax yes (D-COU-1)", re.search(r"^AlertExceedsMax\s+(yes|true)", cc, re.M | re.I) is not None)

# ------------------------------------------------------------------ envois, sous écoute réseau (M12 côté passerelle)
ecoute = None
if shutil.which("tcpdump"):
    ecoute = subprocess.Popen(["tcpdump", "-n", "-l", "-i", "any", "udp port 53 or tcp port 53 or udp port 11335"],
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    time.sleep(2)


def envoyer(nom, m):
    if not a.client_ns:
        return envoi_direct(m)
    cmd = ["ip", "netns", "exec", a.client_ns, sys.executable, "-I", os.path.abspath(__file__), "--envoi-seul",
           "--hote", a.hote, "--rcpt", a.rcpt] + (["--source", a.source] if a.source else [])
    try:
        p = subprocess.run(cmd, input=m.as_bytes(), capture_output=True, timeout=240)
        c, t = json.loads(p.stdout.decode("utf-8", "replace").strip().splitlines()[-1])
        return c, t
    except Exception as e:   # noqa: BLE001 — l'envoi n'a pas eu lieu : ÉCHEC dit avec la cause
        return 0, f"envoi depuis {a.client_ns} impossible : {e}"


def message(objet, de=None, corps="Bonjour.\n"):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = de or a.expediteur, a.rcpt, objet
    m.set_content(corps)
    return m


m = message("rejeu EICAR")
# chaîne EICAR assemblée à l'exécution (jamais en clair dans le dépôt : un antivirus du poste de développement la mettrait
# en quarantaine)
eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-" + b"ANTIVIRUS-TEST-FILE!$H+H*"
m.add_attachment(eicar, maintype="application",
                 subtype="octet-stream", filename="eicar.com")
c, t = envoyer("eicar", m)
verifier("EICAR refusé (5xx)", 500 <= c < 600, (c, t))
z = io.BytesIO()
with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as zf:
    for i in range(10_050):
        zf.writestr(f"f{i}.txt", b"")
m = message("rejeu archive au-delà de MaxFiles")
m.add_attachment(z.getvalue(), maintype="application", subtype="zip", filename="archive.zip")
c, t = envoyer("maxfiles", m)
verifier("COU-8 archive que clamd ne lit pas entièrement : refusée (5xx), jamais « propre »", 500 <= c < 600, (c, t))
m = message("rejeu faux Authentication-Results", de=a.usurpe)
m["Authentication-Results"] = "mx.google.com; dkim=pass header.d=paypal.com; dmarc=pass header.from=paypal.com"
c, t = envoyer("faux-ar", m)
verifier("COU-4 faux Authentication-Results d'un expéditeur extérieur : ignoré, DMARC vérifié -> refus 5xx", 500 <= c < 600, (c, t))
c, t = envoyer("banal", message("rejeu banal"))
verifier("message banal accepté (250)", c == 250, (c, t))
# 10/12/2026 (local_addrs) : le MÊME faux PDG envoyé depuis le réseau local (la box elle-même, 10.99.0.1 : plage
# privée) doit être refusé par DMARC comme depuis Internet ; un message légitime du LAN reste accepté.
if a.client_ns:
    m = message("rejeu faux Authentication-Results depuis le LAN", de=a.usurpe)
    m["Authentication-Results"] = "mx.google.com; dkim=pass header.d=usurpe.test; dmarc=pass header.from=usurpe.test"
    c, t = envoi_direct(m, source="")
    verifier("COU-4 depuis le réseau local (adresse privée) : DMARC appliqué -> refus 5xx", 500 <= c < 600, (c, t))
    c, t = envoi_direct(message("rejeu banal depuis le LAN"), source="")
    verifier("message banal depuis le réseau local : accepté (250), le LAN n'est pas bloqué", c == 250, (c, t))

if ecoute:
    time.sleep(5)
    ecoute.terminate()
    try:
        sortie = ecoute.communicate(timeout=10)[0]
    except subprocess.TimeoutExpired:
        ecoute.kill(); sortie = ecoute.communicate()[0]
    verifier("M12 passerelle : aucune requête DNS vers *.rspamd.com pendant les envois",
             "rspamd.com" not in sortie.lower(), [l for l in sortie.splitlines() if "rspamd.com" in l.lower()][:5])
    verifier("M12 passerelle : aucun paquet UDP 11335 (fuzzy)", ".11335" not in sortie, [l for l in sortie.splitlines() if ".11335" in l][:5])
else:
    verifier("M12 passerelle : écoute réseau (tcpdump) présente — jamais sautée en silence", False, "tcpdump absent")
print(f"\n{ok} réussi(s), {ko} échec(s) — à joindre à CORRECTIFS.md (preuves au dégel)")
print(f"ok={ok} ko={ko}")
sys.exit(1 if ko else 0)
