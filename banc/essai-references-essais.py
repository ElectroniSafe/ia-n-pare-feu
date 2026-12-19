#!/usr/bin/env python3
# IA-N Pare-feu — contrôle de PORTE (passage 31, 16/12/2026) : AUCUN essai orphelin. Hors ligne, sans droits.
#   python3 -I banc/essai-references-essais.py [racine]
# Tout fichier banc/essai-* et banc/preuve-* doit être JOUÉ par la porte (outils/construire-version.sh) ou par la
# batterie (banc/batterie.sh : liste LISTE, branches de séries, fonctions), directement ou par un script lui-même joué
# (fermeture transitive). Une mention dans un COMMENTAIRE ne compte pas. Exceptions : banc/essais-exceptions.txt
# (« nom<TAB>raison », raison obligatoire) ; une exception inutile (essai en réalité joué) ou sans fichier est un échec.
# Contexte : trois essais écrits mais joués nulle part ont été trouvés le 16/12 (élévation, interfaces, clés brutes).
# Licence : GPL-3.0-or-later
import os
import re
import sys

RACINE = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), ".."))
BANC = os.path.join(RACINE, "banc")
ok = ko = 0


def verifier(nom, cond, detail=""):
    global ok, ko
    if cond:
        ok += 1
        print("OK    " + nom)
    else:
        ko += 1
        print("ECHEC " + nom + (("\n      " + str(detail)[:1500]) if detail else ""))


def lire(p):
    try:
        return open(p, encoding="utf-8", errors="replace").read()
    except OSError:
        return ""


def sans_commentaires(texte):
    """Lignes de code seulement (commentaires shell/Python retirés, docstrings d'en-tête comprises)."""
    r = []
    for l in texte.splitlines():
        s = l.strip()
        if not s or s.startswith("#"):
            continue
        # commentaire en fin de ligne : retiré si « # » précédé d'une espace (approximation sûre : on retire trop)
        l = re.sub(r"\s#\s.*$", "", l)
        r.append(l)
    return "\n".join(r)


ESSAIS = sorted(f for f in os.listdir(BANC)
                if re.match(r"(essai|preuve)-.*\.(sh|py|ps1)$", f) and ".bak" not in f and ".tmp" not in f)
SCRIPTS = sorted(f for f in os.listdir(BANC)
                 if re.search(r"\.(sh|py|ps1)$", f) and ".bak" not in f and ".tmp" not in f)
CODE = {f: sans_commentaires(lire(os.path.join(BANC, f))) for f in SCRIPTS}


def cites(code, nom):
    tige = os.path.splitext(nom)[0]
    return re.search(r"(?<![\w-])" + re.escape(nom) + r"(?![\w-])", code) is not None or \
        re.search(r"(?<![\w.-])" + re.escape(tige) + r"(?![\w.-])", code) is not None and nom.endswith(".sh")


# racines : la porte et la batterie
porte = sans_commentaires(lire(os.path.join(RACINE, "outils", "construire-version.sh")))
batterie = CODE.get("batterie.sh", "") + "\n" + CODE.get("batterie-fonctions.sh", "")
m = re.search(r"LISTE=\$\{LISTE:-([^}]*)\}", lire(os.path.join(BANC, "batterie.sh")))
liste = set(m.group(1).split()) if m else set()
verifier("batterie : liste des séries LISTE lue", bool(liste))
joues = set()
for f in SCRIPTS:
    if cites(porte, f) or cites(batterie, f) or os.path.splitext(f)[0] in liste:
        joues.add(f)
joues |= {"batterie.sh", "batterie-fonctions.sh"}
# exceptions écrites
EXC = {}
pexc = os.path.join(BANC, "essais-exceptions.txt")
for l in lire(pexc).splitlines():
    if not l.strip() or l.lstrip().startswith("#"):
        continue
    nom, _, raison = l.partition("\t")
    EXC[nom.strip()] = raison.strip()
joues_seuls = set(joues)
joues |= {e for e in EXC if e in SCRIPTS}
# fermeture transitive : un script joué qui en cite un autre (hors commentaire) le joue
change = True
while change:
    change = False
    for f in SCRIPTS:
        if f in joues:
            continue
        if any(cites(CODE[j], f) for j in joues if j in CODE):
            joues.add(f)
            change = True

verifier("exceptions : chaque ligne a une raison écrite", all(EXC.values()), [k for k, v in EXC.items() if not v])
verifier("exceptions : chaque exception désigne un essai existant", all(k in ESSAIS for k in EXC),
         [k for k in EXC if k not in ESSAIS])
joues_couverts = set(joues_seuls)
change = True
while change:
    change = False
    for f in SCRIPTS:
        if f not in joues_couverts and any(cites(CODE[j], f) for j in joues_couverts if j in CODE):
            joues_couverts.add(f)
            change = True
verifier("exceptions : aucune exception inutile (essai en réalité joué)", not [k for k in EXC if k in joues_couverts],
         [k for k in EXC if k in joues_couverts])
orphelins = [f for f in ESSAIS if f not in joues and f not in EXC]
verifier(f"aucun essai orphelin ({len(ESSAIS)} essais et preuves, {len(EXC)} exception(s) écrite(s))", not orphelins,
         "\n      ".join(orphelins))
print(f"== essai-references-essais : {ok} OK, {ko} échec(s)")
sys.exit(1 if ko else 0)
