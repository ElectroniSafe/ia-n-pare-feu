#!/usr/bin/env python3
# IA-N Pare-feu — libellés du MENU latéral toujours résolus en FR et en EN (travail CS, 12/12/2026), sans fastapi.
# Cause du défaut vu au banc (« postes.menu » brut dans le menu Réseau) : archive de transfert faite par
# « tar --exclude=postes » (motif non ancré) -> ui/langues/postes/ absent de l'arbre installé. Les libellés du menu
# (MENU des modules, entrées du début et de la fin, groupes, entrées courtes, textes du cadre) doivent donc vivre dans
# les fichiers PRINCIPAUX ui/langues/fr.json et en.json, avec la même valeur que dans leur sous-dossier.
# Le rendu réel de toutes les pages (menus sans clé brute, arbre incomplet simulé) : banc/essai-cles-brutes.py, M1-M3.
#   python3 -I banc/essai-libelles-menu.py [racine]        code 0 = tout passe
# Licence : GPL-3.0-or-later
import json, os, re, sys

R = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
L = os.path.join(R, "ui", "langues")
ko = 0


def verifier(nom, cond, detail=""):
    global ko
    ko += 0 if cond else 1
    print(("OK   " if cond else "ECHEC"), nom, ("— " + str(detail)[:400]) if detail != "" and not cond else "")


cles = set()
for f in sorted(os.listdir(os.path.join(R, "ui", "modules"))):
    if f.endswith(".py"):
        m = re.search(r'^MENU\s*=\s*(\[.*?\])', open(os.path.join(R, "ui", "modules", f), encoding="utf-8").read(), re.M | re.S)
        if m:
            cles |= set(re.findall(r'"/[^"]*",\s*"([^"]+)"', m.group(1)))
ui = open(os.path.join(R, "ui", "ianpf_ui.py"), encoding="utf-8").read()
for nom in ("MENU_DEBUT", "MENU_FIN", "LIBELLES_COURTS"):
    m = re.search(nom + r"\s*=\s*([\[{].*?[\]}])\n", ui, re.S)
    cles |= set(re.findall(r'"(?:/[^"]*)",\s*"([a-z_.]+)"', m.group(1))) if m else {"(" + nom + " introuvable)"}
m = re.search(r"GROUPES_MENU\s*=\s*\[(.*?)\]\n", ui, re.S)
cles |= {"groupe." + g for g in re.findall(r'\("([a-z]+)",\s*\(', m.group(1))} if m else {"(GROUPES_MENU introuvable)"}
base = open(os.path.join(R, "ui", "gabarits", "base.html"), encoding="utf-8").read()
cles |= set(re.findall(r"_\('(menu\.[a-z_]+)'\)", base))
verifier(f"{len(cles)} libellés du menu relevés (modules, début/fin, groupes, cadre)", len(cles) > 30 and not any(k.startswith("(") for k in cles),
         sorted(cles))
for c in ("fr", "en"):
    princ = json.load(open(os.path.join(L, c + ".json"), encoding="utf-8"))
    manque = sorted(k for k in cles if not princ.get(k))
    verifier(f"{c}.json : chaque libellé du menu est dans le fichier principal (aucun sous-dossier requis)", not manque, manque)
    ecarts = []
    for d in sorted(os.listdir(L)):
        p = os.path.join(L, d, c + ".json")
        if os.path.isfile(p):
            for k, v in json.load(open(p, encoding="utf-8")).items():
                if k in cles and k in princ and princ[k] != v:
                    ecarts.append(f"{d}/{c}.json:{k}")
    verifier(f"{c} : même valeur dans le fichier principal et dans le sous-dossier", not ecarts, ecarts)
print(f"== essai-libelles-menu : {'OK' if not ko else str(ko) + ' échec(s)'}")
sys.exit(1 if ko else 0)
