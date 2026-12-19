#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE : aucune fonction ni classe de PREMIER NIVEAU n'est définie deux fois dans un même
# module (ui/, agent/, bin/*.py, outils/*.py). Une 2e définition écrase la 1re sans bruit : le 09/12, deux éditions
# simultanées de ui/ianpf_ui.py avaient redéfini inter_sites (correctif B1 affaibli) et retour_sur (500 sur /langue).
# Analyse statique (ast) seulement : rien n'est importé ni exécuté. Les copies de sauvegarde (*.bak_*) sont ignorées.
#   python3 banc/essai-redefinitions.py        → code 0 si aucun doublon, 1 sinon (liste des doublons)
# Licence : GPL-3.0-or-later
import ast, glob, os, sys

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
fichiers = sorted(set(glob.glob(os.path.join(RACINE, "ui", "**", "*.py"), recursive=True)
                      + glob.glob(os.path.join(RACINE, "agent", "**", "*.py"), recursive=True)
                      + glob.glob(os.path.join(RACINE, "bin", "*.py")) + glob.glob(os.path.join(RACINE, "outils", "*.py"))))
fautes, lus, illisibles = [], 0, []
for f in fichiers:
    try:
        arbre = ast.parse(open(f, encoding="utf-8").read(), filename=f)
    except (SyntaxError, UnicodeDecodeError, OSError) as e:
        illisibles.append(f"{os.path.relpath(f, RACINE)} : {e}")
        continue
    lus += 1
    vus = {}
    for n in arbre.body:     # premier niveau seulement (les méthodes et fonctions imbriquées ne comptent pas)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if n.name in vus:
                fautes.append(f"{os.path.relpath(f, RACINE)} : « {n.name} » défini ligne {vus[n.name]} puis ligne {n.lineno}")
            else:
                vus[n.name] = n.lineno
for x in fautes:
    print("ECHEC", x)
for x in illisibles:
    print("ECHEC illisible", x)
print(f"{lus} modules analysés ; {len(fautes)} redéfinition(s) ; {len(illisibles)} illisible(s)")
# COMPTE OBLIGATOIRE (10/12/2026) : un module analysé sans redéfinition = 1 réussi ; redéfinition ou illisible = 1 échec
print(f"== essai-redefinitions : {lus - len({f.split(' : ')[0] for f in fautes})} OK, {len(fautes) + len(illisibles)} échec(s)")
print(f"ok={lus - len({f.split(' : ')[0] for f in fautes})} ko={len(fautes) + len(illisibles)}")
sys.exit(1 if fautes or illisibles else 0)
