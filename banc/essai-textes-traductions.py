#!/usr/bin/env python3
# IA-N Pare-feu — contrôle de PORTE des textes et des traductions (passage 31, 16/12/2026). Hors ligne, sans droits.
#   python3 -I banc/essai-textes-traductions.py [racine]        (racine par défaut : dossier parent de banc/)
# 1. Traductions de l'interface (ui/langues/*.json et ui/langues/<module>/*.json) : JSON valide, objet de chaînes,
#    EXACTEMENT les mêmes clés que fr.json (langue de référence), et dans chaque chaîne les mêmes {variables} que fr.
# 2. Messages de l'agent Windows (postes/agent-windows/langues/*.txt, format clé=texte) : mêmes clés et mêmes {n}
#    que fr.txt (contrôlé seulement si le dossier est présent : il ne fait pas partie de l'archive de la box).
# 3. Expressions retirées (décision du 16/12/2026) : « PC pare-feu » et ses équivalents dans les 24 langues ne doivent
#    revenir nulle part dans les textes (interface, guides, documentation, notices, code) : le produit est « le
#    pare-feu ». L'identifiant technique « pc-pare-feu » (minuscules, tiret) n'est pas concerné, ni l'expression CITÉE
#    entre guillemets (« … », "…", “…”) dans une règle ou une consigne (CONTRIBUTING, ce contrôle).
# 4. Aucun secret ni lien de paiement (URL Stripe) dans les fichiers de traduction ni dans le guide des contributeurs
#    (le NOM du domaine dans un message d'erreur, « checkout.stripe.com », est permis : ce n'est pas un lien).
# Licence : GPL-3.0-or-later
import json
import os
import re
import sys

RACINE = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), ".."))
CE_FICHIER = os.path.abspath(__file__)
ok = ko = 0


def verifier(nom, cond, detail=""):
    global ok, ko
    if cond:
        ok += 1
        print("OK    " + nom)
    else:
        ko += 1
        print("ECHEC " + nom + (("\n      " + str(detail)[:900]) if detail else ""))


RE_VAR = re.compile(r"\{[A-Za-z0-9_]*\}")


def variables(t):
    return sorted(set(RE_VAR.findall(t)))   # ensemble : les formes plurielles répètent {n}


# ------------------------------------------------------------------ 1. ui/langues
def dossiers_langues():
    base = os.path.join(RACINE, "ui", "langues")
    yield base
    for n in sorted(os.listdir(base)):
        p = os.path.join(base, n)
        if os.path.isdir(p) and not n.startswith((".", "_")):
            yield p


def langues_de(d):
    return sorted(f[:-5] for f in os.listdir(d) if f.endswith(".json") and re.fullmatch(r"[a-z]{2}\.json", f))


# L'interface charge ui/langues/<l>.json puis le COMPLÈTE par ui/langues/<module>/<l>.json (setdefault, modules dans
# l'ordre alphabétique : ui/ianpf_ui.py, langues()). Deux règles : (a) chaque fichier de module a exactement les clés
# du fr.json de son module ; (b) la vue FUSIONNÉE de chaque langue (ce que l'interface affiche) a exactement les clés
# de la vue fusionnée française, et chaque chaîne les mêmes {variables}.
def charger(f, rel):
    try:
        t = json.load(open(f, encoding="utf-8"))
    except (ValueError, UnicodeDecodeError) as e:
        verifier(f"{rel} : JSON valide (UTF-8)", False, e)
        return None
    if not isinstance(t, dict) or not all(isinstance(v, str) for v in t.values()):
        verifier(f"{rel} : objet de chaînes", False)
        return None
    return t


BASE = os.path.join(RACINE, "ui", "langues")
total_fichiers = 0
fusion = {}
for l in langues_de(BASE):
    total_fichiers += 1
    t = charger(os.path.join(BASE, l + ".json"), f"ui/langues/{l}.json")
    if t is not None:
        fusion[l] = dict(t)
for mod in sorted(os.listdir(BASE)):
    d = os.path.join(BASE, mod)
    if not os.path.isdir(d) or mod.startswith((".", "_")) or not langues_de(d):
        continue
    ls = langues_de(d)
    frm = charger(os.path.join(d, "fr.json"), f"ui/langues/{mod}/fr.json") if "fr" in ls else None
    if frm is None:
        verifier(f"ui/langues/{mod} : fr.json (langue de référence) présent et valide", False, ls)
    for l in ls:
        total_fichiers += 1
        t = frm if l == "fr" else charger(os.path.join(d, l + ".json"), f"ui/langues/{mod}/{l}.json")
        if t is None:
            continue
        if frm is not None and set(t) != set(frm):
            verifier(f"ui/langues/{mod}/{l}.json : mêmes clés que ui/langues/{mod}/fr.json", False,
                     f"manquantes {sorted(set(frm) - set(t))[:12]} ; en trop {sorted(set(t) - set(frm))[:12]}")
        if l in fusion:
            for k, v in t.items():
                fusion[l].setdefault(k, v)
FR = fusion.get("fr")
if FR is None:
    verifier("ui/langues/fr.json (langue de référence) présent et valide", False)
else:
    for l, t in sorted(fusion.items()):
        manque = sorted(set(FR) - set(t))
        trop = sorted(set(t) - set(FR))
        if manque or trop:
            verifier(f"langue {l} (vue de l'interface) : mêmes clés que fr", False,
                     f"manquantes {manque[:12]} ; en trop {trop[:12]}")
        diff = [k for k in FR if k in t and variables(FR[k]) != variables(t[k])]
        if diff:
            verifier(f"langue {l} (vue de l'interface) : mêmes {{variables}} que fr", False,
                     "; ".join(f"{k} : fr {variables(FR[k])} / {l} {variables(t[k])}" for k in diff[:8]))
verifier(f"traductions de l'interface : {len(fusion)} langues, {total_fichiers} fichiers JSON valides, mêmes clés et "
         f"mêmes {{variables}} que fr", ko == 0 and len(fusion) >= 24)

# ------------------------------------------------------------------ 2. agent Windows
AW = os.path.join(RACINE, "postes", "agent-windows", "langues")


def lire_txt(f):
    r = {}
    for ligne in open(f, encoding="utf-8-sig"):
        ligne = ligne.rstrip("\r\n")
        if not ligne.strip() or ligne.lstrip().startswith("#") or "=" not in ligne:
            continue
        k, v = ligne.split("=", 1)
        r[k.strip()] = v
    return r


if os.path.isdir(AW):
    av = ko
    frt = lire_txt(os.path.join(AW, "fr.txt"))
    n = 0
    for f in sorted(os.listdir(AW)):
        if not re.fullmatch(r"[a-z]{2}\.txt", f):
            continue
        n += 1
        t = lire_txt(os.path.join(AW, f))
        if set(t) != set(frt):
            verifier(f"agent Windows {f} : mêmes clés que fr.txt", False,
                     f"manquantes {sorted(set(frt) - set(t))[:8]} ; en trop {sorted(set(t) - set(frt))[:8]}")
        diff = [k for k in frt if k in t and variables(frt[k]) != variables(t[k])]
        if diff:
            verifier(f"agent Windows {f} : mêmes {{n}} que fr.txt", False, diff[:8])
    verifier(f"agent Windows : {n} fichiers de messages, mêmes clés et mêmes {{n}} que fr.txt", ko == av and n >= 24)

# ------------------------------------------------------------------ 3. expressions retirées
# Formes résiduelles par langue (insensibles à la casse) ; chaque motif n'attrape PAS la nouvelle forme.
RETIREES = {
    "fr": r"\bPC[\s\u00a0]+pare-feu",
    "en": r"\bfirewall[\s\u00a0-]+PCs?\b",
    "de": r"\bfirewall-?pcs?\b",
    "nl": r"\bfirewall-?pc(?:'s|&#x27;s)?\b",
    "da": r"\bfirewall-?pc\b",
    "sv": r"brandväggs-?(?:dator|pc)\w*",
    "es": r"\bPCs?\s+cortafuegos\b",
    "it/pt": r"\bPCs?\s+firewall\b",
    "ro": r"\bPC(?:-(?:ul|ului|uri|urile|urilor))?\s+firewall\b",   # cs/sk « PC firewallu » (= machine du pare-feu) reste permis
    "mt": r"\bPCs?\s+tal-firewall\b",
    "pl": r"\bkomputer\w*\s+ze?\s+zapor\w*",
    "cs/sk": r"\bfirewallov\w*\s+(?:PC|počítač\w*)|\bPC\s+brány\s+firewall|počítač\w*\s+(?:s\s+firewall|brány\s+firewall)",
    "sl": r"\bračunalni\w*\s+[sz]\s+požarnim\s+zidom\b|požarn\w*\s+računalni|računalni\w*\s+požarnega\s+zidu",
    "hr": r"\bvatrozidn\w*\s+računal\w*",   # « vatrozidna pravila » (règles du pare-feu) reste permis
    "lv": r"ugunsmūr\w*[\s-]*dator",
    "et": r"tulemüür\w*[\s-]*arvut",
    "fi": r"palomuur\w*[\s-]*(?:tietokon|PC\b)",
    "bg": r"компютър\w*[- ](?:на\s+)?(?:със\s+)?защитн|компютр\w*-защитн",
    "el": r"υπολογιστ\w*\s+(?:του\s+)?τείχους\s+προστασίας",
    "ga": r"ríomhair\w*\s+(?:an\s+)?[bm]?h?balla\s+dóiteáin",
    "hu": r"tűzfal-?\s?(?:PC|gép)\b",
    "lt": r"(?:ugniasienės|užkardos)\s+kompiuter",
}
MOTIFS = [(l, re.compile(m, re.I)) for l, m in RETIREES.items()]
EXT = (".py", ".sh", ".json", ".html", ".md", ".txt", ".js", ".css", ".conf", ".svg", ".service", ".timer", ".yaml",
       ".yml", ".ps1", ".wxs", ".rules", ".nft", ".j2", ".xml", ".cfg", ".ini", ".toml", ".asc", "")
EXCLUS_DOSSIERS = {".git", "__pycache__", "node_modules", "sortie", "versions-construites"}
trouves = []
nb = 0
for racine, dossiers, fichiers in os.walk(RACINE):
    dossiers[:] = [x for x in dossiers if x not in EXCLUS_DOSSIERS]
    for f in fichiers:
        p = os.path.join(racine, f)
        if ".bak" in f or ".tmp_" in f or os.path.abspath(p) == CE_FICHIER or os.path.splitext(f)[1].lower() not in EXT:
            continue
        try:
            texte = open(p, encoding="utf-8").read()
        except (UnicodeDecodeError, OSError):
            continue
        nb += 1
        for l, m in MOTIFS:
            for x in m.finditer(texte):
                avant = texte[max(0, x.start() - 2):x.start()]
                if avant.endswith(("«\u00a0", "« ", "\"", "“", "&quot;", "«")):   # citation VOULUE (règle, consigne)
                    continue
                ligne = texte.count("\n", 0, x.start()) + 1
                trouves.append(f"{os.path.relpath(p, RACINE)}:{ligne} [{l}] {x.group(0)!r}")
verifier(f"expression « PC pare-feu » et équivalents absents ({nb} fichiers texte, {len(RETIREES)} langues contrôlées)",
         not trouves, "\n      ".join(trouves[:25]))

# ------------------------------------------------------------------ 4. ni secret ni lien de paiement
SECRET = re.compile(r"(sk|pk|rk)_(live|test)_[A-Za-z0-9]{8,}|whsec_[A-Za-z0-9]{8,}|https?://(buy|checkout|billing|pay)\.stripe\.com/"
                    r"|-----BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|xox[bp]-[A-Za-z0-9-]{10,}")
cibles = []
for d in dossiers_langues():
    cibles += [os.path.join(d, x) for x in os.listdir(d) if x.endswith(".json") and ".bak" not in x]
if os.path.isdir(AW):
    cibles += [os.path.join(AW, x) for x in os.listdir(AW) if x.endswith(".txt") and ".bak" not in x]
for x in ("CONTRIBUTING.md", "CONTRIBUTING.en.md"):
    if os.path.exists(os.path.join(RACINE, x)):
        cibles.append(os.path.join(RACINE, x))
gh = os.path.join(RACINE, ".github")
if os.path.isdir(gh):
    for r, _, fs in os.walk(gh):
        cibles += [os.path.join(r, x) for x in fs if ".bak" not in x]
fuites = []
for p in cibles:
    for x in SECRET.finditer(open(p, encoding="utf-8", errors="replace").read()):
        fuites.append(f"{os.path.relpath(p, RACINE)} : {x.group(0)[:12]}…")
verifier(f"aucun secret ni lien de paiement ({len(cibles)} fichiers de traduction et de contribution)", not fuites, fuites[:10])

print(f"== essai-textes-traductions : {ok} OK, {ko} échec(s)")
sys.exit(1 if ko else 0)
