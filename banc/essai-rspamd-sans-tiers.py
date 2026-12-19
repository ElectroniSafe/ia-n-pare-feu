#!/usr/bin/env python3
# IA-N Pare-feu — essai : AUCUN service en ligne de rspamd.com (fuzzy, listes DNS, ASN, PhishTank), décision RGPD
# du 09/12/2026 (audit DUR-6). Valable pour Rspamd 3.8 (universe) et 4.x (dépôt de l'éditeur).
#   1. modèles etc/rspamd/local.d (hors ligne, partout) : fuzzy_check « enabled = false », aucune règle fuzzy ni
#      serveur externe, RSPAMD_EMAILBL, RSPAMD_URIBL, MSBL_EBL et SURBL_HASHBL coupées, asn coupé, PhishTank et OpenPhish coupés ;
#   1b. D-RSPAMD-SURBL (09/12/2026) : module rbl COUPÉ EN ENTIER, ou TOUTES ses listes d'origine coupées (sinon
#      « il a manqué SURBL ») ; url_redirector coupé ; cartes maps.rspamd.com lues dans un miroir LOCAL (install.sh) ;
#      réactivation seulement par bin/ianpf-courrier-tiers (case cochée : override.d/rbl.conf « enabled = true ») ;
#   2. configuration PRODUITE (sur une box ou le banc, si rspamadm est là) : « rspamadm configdump -j » de chaque
#      module → fuzzy_check désactivé, ou sinon AUCUN serveur hors boucle locale ; mêmes contrôles pour rbl, asn, phishing.
#   python3 banc/essai-rspamd-sans-tiers.py        → code 0 si tout passe
# Licence : GPL-3.0-or-later
import json, os, re, shutil, subprocess, sys

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ETC = os.path.join(RACINE, "etc") if os.path.isdir(os.path.join(RACINE, "etc")) else os.path.join(RACINE, "etc-modeles")  # copie installée : etc-modeles
D = os.path.join(ETC, "rspamd", "local.d")
ok, ko = 0, 0


def verifier(nom, cond, detail=""):
    global ok, ko
    ok, ko = (ok + 1, ko) if cond else (ok, ko + 1)
    print("OK   " if cond else "ECHEC", nom, "" if cond else detail)


def lire(n):
    p = os.path.join(D, n)
    if not os.path.exists(p):
        return ""
    with open(p, encoding="utf-8") as f:
        return re.sub(r"#[^\n]*", "", f.read())


def local(hote):
    h = hote.strip().strip("[]").split(":")[0] if hote.count(":") <= 1 else hote.strip().strip("[]").rsplit(":", 1)[0].strip("[]")
    return h in ("127.0.0.1", "::1", "localhost") or h.startswith("/")


def serveurs(texte):
    """Toutes les valeurs « servers = … » d'un texte UCL, découpées en hôtes (round-robin:, master-slave:, service=…)."""
    out = []
    for v in re.findall(r'servers\s*=\s*"([^"]*)"', texte):
        v = re.sub(r"^[a-z-]+:", "", v)
        out += [x for x in re.split(r"[,;\s]+", v) if x]
    return out


# ======================================================================= 1. modèles
fz = lire("fuzzy_check.conf")
verifier("modèle fuzzy_check : « enabled = false »", re.search(r"^\s*enabled\s*=\s*false\s*;", fz, re.M) is not None, fz)
verifier("modèle fuzzy_check : aucune règle ni serveur ajouté", "rule" not in fz and not serveurs(fz), fz)
tous = "".join(lire(n) for n in os.listdir(D) if ".bak" not in n)
ext = [s for s in serveurs(tous) if not local(s)]
verifier("aucun modèle local.d ne vise un serveur externe (servers = …)", not ext, ext)
verifier("aucun modèle local.d ne cite rspamd.com hors commentaire", "rspamd.com" not in tous)
rb = lire("rbl.conf")
for r in ("RSPAMD_EMAILBL", "RSPAMD_URIBL", "MSBL_EBL", "SURBL_HASHBL"):
    verifier(f"modèle rbl : {r} coupée", re.search(r + r"\s*\{\s*enabled\s*=\s*false\s*;\s*\}", rb) is not None, rb)
# --- 1b. D-RSPAMD-SURBL (09/12/2026) : toutes les listes d'origine (règles du module rbl de Rspamd 4.3.2) ; si
# /etc/rspamd/modules.d/rbl.conf est là (box, banc), ses règles sont lues en plus
DEFAUTS = {"spamhaus", "mailspike", "sem", "semIPv6", "dnswl", "virusfree", "blocklistde", "dnswl_dwl", "RSPAMD_EMAILBL",
           "MSBL_EBL", "SURBL_MULTI", "SURBL_HASHBL", "URIBL_MULTI", "RSPAMD_URIBL", "DBL", "SEM_URIBL_UNKNOWN",
           "SEM_URIBL_FRESH15_UNKNOWN"}
MD = os.environ.get("IANPF_RSPAMD_MODULES_RBL", "/etc/rspamd/modules.d/rbl.conf")
if os.path.exists(MD):
    with open(MD, encoding="utf-8", errors="replace") as f:
        DEFAUTS |= set(re.findall(r"^    ([A-Za-z0-9_]+)\s*\{", f.read(), re.M))
hors = re.sub(r"rbls\s*\{(?:[^{}]|\{[^{}]*\})*\}", "", rb)   # niveau du module (hors bloc rbls)
module_coupe = re.search(r"^\s*enabled\s*=\s*false\s*;", hors, re.M) is not None
manque = sorted(n for n in DEFAUTS if not re.search(re.escape(n) + r"\s*\{\s*enabled\s*=\s*false\s*;\s*\}", rb))
verifier("modèle rbl : module coupé en entier, ou TOUTES les listes d'origine coupées",
         module_coupe or not manque, "il a manqué : " + ", ".join(manque))
verifier("modèle rbl : SURBL (multi.surbl.org) coupée", module_coupe or "SURBL_MULTI" not in manque, "il a manqué SURBL")
verifier("modèle rbl : aucune liste ajoutée par IA-N", not re.search(r"^\s*(rbl|dkim_rbl|url_rbl)\s*=", rb, re.M), rb)
verifier("modèle url_redirector : « enabled = false » (liens raccourcis jamais suivis)",
         re.search(r"^\s*enabled\s*=\s*false\s*;", lire("url_redirector.conf"), re.M) is not None)
IS = os.path.join(RACINE, "install.sh")
inst = open(IS, encoding="utf-8").read() if os.path.exists(IS) else ""
m = re.search(r"^Environment=RSPAMD_MAPS_MIRROR=(\S+)", inst, re.M)
verifier("install.sh : cartes d'origine lues dans un miroir LOCAL (RSPAMD_MAPS_MIRROR=file:///…, pas maps.rspamd.com)",
         not inst or (m is not None and m.group(1).startswith("file:///")), m.group(1) if m else "absent")
verifier("install.sh : choix de l'administrateur remis (ianpf-courrier-tiers appliquer)",
         not inst or re.search(r"^/opt/ianpf/bin/ianpf-courrier-tiers appliquer", inst, re.M) is not None)
TB = os.path.join(RACINE, "bin", "ianpf-courrier-tiers")
if os.path.exists(TB):
    with open(TB, encoding="utf-8") as f:
        tb = f.read()
    ecrit = re.findall(r"printf '%s\\n([^']*)' \"\$MARQUE\" > \"\$F\.tmp\"", tb)
    verifier("ianpf-courrier-tiers : la case n'écrit que override.d/rbl.conf « enabled = true » (aucune règle ajoutée)",
             "F=$OV/rbl.conf" in tb and len(ecrit) == 1 and "enabled = true;" in ecrit[0] and "{" not in ecrit[0]
             and not re.search(r"\b(rbl|rbls|url)\s*=", ecrit[0]), ecrit)
verifier("modèle asn : « enabled = false » (IP de l'expéditeur vers asn.rspamd.com)",
         re.search(r"^\s*enabled\s*=\s*false\s*;", lire("asn.conf"), re.M) is not None)
ph = lire("phishing.conf")
verifier("modèle phishing : PhishTank et OpenPhish coupés",
         re.search(r"phishtank_enabled\s*=\s*false", ph) is not None and re.search(r"openphish_enabled\s*=\s*false", ph) is not None, ph)

verifier("modèle rspamd_update : « enabled = false » (règles en ligne updates.rspamd.com, explicite contre une nouvelle version du paquet)",
         re.search(r"^\s*enabled\s*=\s*false\s*;", lire("rspamd_update.conf"), re.M) is not None)

# ======================================================================= 1c. TIERS ZÉRO (09/12/2026) : chaque carte distante
# Toute adresse http(s):// de la configuration d'origine (modules.d) ou des valeurs par défaut des modules (plugins/*.lua)
# doit passer par le miroir local (env.MAPS_MIRROR, posé par install.sh) ou appartenir à un module COUPÉ par local.d.
# Lu dans IANPF_RSPAMD_ORIG (défaut /etc/rspamd) et IANPF_RSPAMD_LUA (défaut /usr/share/rspamd/plugins) : sur la box ou
# le banc, en lecture seule ; ailleurs, partie sautée (annoncé).
ORIG = os.environ.get("IANPF_RSPAMD_ORIG", "/etc/rspamd")
LUA = os.environ.get("IANPF_RSPAMD_LUA", "/usr/share/rspamd/plugins")
DOC = re.compile(r"https?://(rspamd\.com/doc|docs\.rspamd\.com|rspamd\.com/schema|github\.com|tools\.ietf\.org|www\.apache\.org|en\.wikipedia)")
LOCAL_URL = re.compile(r"https?://(127\.0\.0\.1|localhost|\[::1\])[:/]")


def inerte(module, cle):
    """« openphish_map » / « openphish_url » inerte si local.d/<module>.conf dit « openphish_enabled = false »."""
    m = re.match(r"(\w+?)_(map|url)$", cle or "")
    return bool(m) and re.search(r"^\s*" + m.group(1) + r"_enabled\s*=\s*false", lire(module + ".conf"), re.M) is not None




def coupe(module):
    return re.search(r"^\s*enabled\s*=\s*false\s*;", lire(module + ".conf"), re.M) is not None


if os.path.isdir(os.path.join(ORIG, "modules.d")):
    restes = []
    for f in sorted(os.listdir(os.path.join(ORIG, "modules.d"))):
        m = f[:-5] if f.endswith(".conf") else f
        with open(os.path.join(ORIG, "modules.d", f), encoding="utf-8", errors="replace") as fh:
            for i, l in enumerate(fh, 1):
                l2 = l.split("#", 1)[0]
                for u in re.findall(r"https?://[^\s\"']+", l2):
                    k = re.match(r"\s*(\w+)\s*=", l2)
                    if DOC.match(u) or LOCAL_URL.match(u) or "MAPS_MIRROR" in l2 or coupe(m) or inerte(m, k and k.group(1)):
                        continue
                    restes.append(f"modules.d/{f}:{i} {u}")
    verifier("configuration d'origine : chaque carte distante passe par le miroir local ou son module est coupé", not restes, restes)
    restes = []
    if os.path.isdir(LUA):
        for f in sorted(os.listdir(LUA)):
            if not f.endswith(".lua"):
                continue
            m = f[:-4]
            src = open(os.path.join(LUA, f), encoding="utf-8", errors="replace").read()
            conf = ""
            pc = os.path.join(ORIG, "modules.d", m + ".conf")
            if os.path.exists(pc):
                conf = open(pc, encoding="utf-8", errors="replace").read()
            for k, u in re.findall(r"(\w+)\s*=\s*\{?\s*['\"](https?://[^'\"]+)['\"]", src):
                if DOC.match(u) or LOCAL_URL.match(u) or coupe(m) or inerte(m, k):
                    continue
                # valeur par défaut remplacée par modules.d (même clé, via le miroir)
                if re.search(r"\b" + re.escape(k) + r"\s*=\s*\[?[^;\]]*?MAPS_MIRROR", conf, re.S):
                    continue
                restes.append(f"plugins/{f} {k} = {u}")
        verifier("valeurs par défaut des modules (lua) : aucune carte distante restée active", not restes, restes)
    sfx = []
    for f in ("asn", "fuzzy_check", "rbl", "url_redirector", "greylist", "rspamd_update", "gpt", "known_senders"):
        if not coupe(f):
            sfx.append(f)
    verifier("services en ligne : asn, fuzzy_check, rbl, url_redirector, greylist, rspamd_update, gpt, known_senders coupés dans local.d", not sfx, sfx)
else:
    print(f"(partie 1c sautée : {ORIG}/modules.d absent ; à lancer sur la box ou le banc, en lecture seule)")

# ======================================================================= 2. configuration produite (box / banc)
RA = shutil.which("rspamadm")
# P16Q (10/12/2026) : « rspamadm » initialise le résolveur de Rspamd sur /etc/resolv.conf AVANT de lire la
# configuration (dns.nameserver de options.inc ignoré à ce stade) : sur le banc, une connexion TCP vers 127.0.0.53:53
# (systemd-resolved) par appel, 5 SYN jetés par la garde -> preuve-rejeu-courrier rc=97 (passage 16 quinquies).
# configdump n'a besoin d'AUCUN réseau : il est lancé dans un espace réseau VIDE (unshare -n, bouclage seul), où
# aucun paquet ne peut quitter le processus. Sans unshare (pas root), la partie 2 est SAUTÉE, jamais jouée sur le réseau.
HORS_RESEAU = ["unshare", "--net", "--", "sh", "-c", 'ip link set lo up 2>/dev/null; exec "$0" "$@"']


def isolement_possible():
    if os.geteuid() != 0 or not shutil.which("unshare"):
        return False
    try:
        return subprocess.run(HORS_RESEAU + ["true"], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


if not RA:
    print("(partie 2 sautée : rspamadm absent ; à lancer au dégel sur le banc, passerelle installée)")
elif not isolement_possible():
    print("(partie 2 sautée : espace réseau vide impossible (root et unshare requis) ; rspamadm n'est jamais lancé sur le réseau)")
else:
    def dump(module):
        p = subprocess.run(HORS_RESEAU + [RA, "configdump", "-j", module], capture_output=True, text=True, timeout=120)
        try:
            j = json.loads(p.stdout or "{}")
            # selon la version, la section est rendue seule ou enveloppée sous son nom
            return j[module] if isinstance(j, dict) and list(j) == [module] and isinstance(j[module], dict) else j
        except ValueError:
            return {"_brut": p.stdout + p.stderr}

    def actif(sec):
        e = sec.get("enabled", True)
        return not (e is False or str(e).lower() in ("false", "no", "off", "0")) and sec.get("disabled") not in (True, "true", "yes")

    f = dump("fuzzy_check")
    if actif(f):
        ext = [s for s in serveurs(json.dumps(f).replace('": "', '" = "')) if not local(s)]
        regles = f.get("rule", {})
        ext += [str(r.get("servers")) for r in (regles.values() if isinstance(regles, dict) else []) if isinstance(r, dict)
                and r.get("servers") and not all(local(x) for x in re.split(r"[,;\s]+", re.sub(r"^[a-z-]+:", "", str(r["servers"]))) if x)]
        verifier("produit : fuzzy_check actif mais AUCUN serveur externe", not ext, ext)
    else:
        verifier("produit : fuzzy_check désactivé", True)
    rd = dump("rbl")
    coche = os.path.exists("/etc/ianpf/courrier-tiers") and open("/etc/ianpf/courrier-tiers").read().strip() == "oui"
    verifier("produit : module rbl désactivé (SURBL, URIBL, Spamhaus…), sauf case cochée par l'administrateur",
             coche or not actif(rd), "il a manqué SURBL : rbl actif sans case cochée")
    verifier("produit : url_redirector désactivé", not actif(dump("url_redirector")))
    r = rd.get("rbls", {})
    for n in ("RSPAMD_EMAILBL", "RSPAMD_URIBL", "MSBL_EBL", "SURBL_HASHBL"):
        verifier(f"produit : {n} coupée", n not in r or not actif(r[n]), r.get(n))
    verifier("produit : asn coupé", not actif(dump("asn")))
    p = dump("phishing")
    verifier("produit : PhishTank et OpenPhish coupés",
             str(p.get("phishtank_enabled", False)).lower() in ("false", "0") and str(p.get("openphish_enabled", False)).lower() in ("false", "0"), p)

print(f"\n{ok} réussi(s), {ko} échec(s)")
sys.exit(1 if ko else 0)
