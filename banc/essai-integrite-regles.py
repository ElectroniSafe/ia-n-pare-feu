#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE (porte) : FIN-14BIS P9 (10/12/2026). Si notre jeu de règles perd des règles ou si sa
# référence embarquée disparaît, l'alerte « Détection d'intrusion inactive » part.
# Au passage 14 bis (preuve-maj-ppa P9 : dossier réduit à 50 règles, référence retirée, 42 règles chargées, AUCUNE
# alerte), Suricata avait bien rechargé (statistiques écrites après le redémarrage) ; le contrôle « règles » aurait
# alerté (42 < 5 + 100), mais la garde INSTALLÉE sortait au contrôle des files (2 sur 24) AVANT lui — défaut déjà corrigé
# par P14B-GARDE-IDS (e9ce519, pas encore dans le paquet de ce passage). Restaient deux trous, fermés ici :
#   R1-R3  perte MASSIVE au-dessus du plancher de 100 (600 règles sur 4531) : muette -> alerte « regles » sous 1000
#          (+ maison), le plancher même sous lequel ianpf-signatures refuse un jeu ET ;
#   R4-R5  référence embarquée absente ou vide : muette -> alerte « reference » ;
#   R6     garde complète (fichiers) : référence absente + 42 règles -> les deux causes ;
#   R7     ordre : le contrôle des règles passe AVANT la sortie du contrôle des files (P14B-GARDE-IDS gardé).
# Licence : GPL-3.0-or-later
import json, os, sys, tempfile, time

ICI = os.path.dirname(os.path.abspath(__file__)); RACINE = os.path.dirname(ICI)
OK = KO = 0


def v(nom, cond, detail=""):
    global OK, KO
    if cond:
        OK += 1; print("OK    " + nom)
    else:
        KO += 1; print("ECHEC " + nom + (" — " + str(detail)[:300] if detail else ""))


T = tempfile.mkdtemp()
REF = os.path.join(T, "reference-et-open.rules")
open(REF, "w").write("".join(f"alert tcp any any -> any any (msg:\"ref {i}\"; sid:{2000000 + i}; rev:1;)\n" for i in range(4531)))
os.environ["IANPF_REGLES_REFERENCE_FICHIER"] = REF
sys.path.insert(0, os.path.join(RACINE, "agent"))
import ianpf_suricata_garde as G  # noqa: E402


def st(regles, pkts=100):
    return {"detect": {"engines": [{"id": 0, "rules_loaded": regles, "rules_failed": 0}]}, "decoder": {"pkts": pkts}}


def causes(regles, reference=4531, maison=5):
    try:
        _e, a = G.evaluer(1_800_000_000, st(regles), 10, {}, 1_800_000_000, maison=maison, reference=reference)
    except TypeError as e:
        return {"erreur": str(e)}
    return {x["cause"] for x in a}


v("R1 jeu complet (4531 règles) : aucune alerte", causes(4531) == set(), causes(4531))
v("R2 perte massive au-dessus du plancher de 100 (600 règles) : alerte « regles »", causes(600) == {"regles"}, causes(600))
v("R3 limite : 1004 règles (maison 5) -> alerte ; 1005 -> rien", causes(1004) == {"regles"} and causes(1005) == set(),
  (causes(1004), causes(1005)))
v("R4 référence embarquée absente ou vide (0 règle) : alerte « reference » même jeu complet", causes(4531, reference=0) == {"reference"},
  causes(4531, reference=0))
open(os.path.join(T, "vide.rules"), "w").write("# rien\n")
v("R5 compte de la référence : fichier réel 4531, vide 0, absent 0",
  G.nb_reference(REF) == 4531 and G.nb_reference(os.path.join(T, "vide.rules")) == 0 and G.nb_reference(os.path.join(T, "x")) == 0)
# R6 : garde complète, cas exact du passage 14 bis (42 règles chargées, référence retirée)
stats = os.path.join(T, "stats.json")
open(stats, "w").write(json.dumps({"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S.000000+0100"), "stats": st(42)}) + "\n")
os.makedirs(os.path.join(T, "etat"))
G.STATS, G.REFERENCE, G.MAISON = stats, os.path.join(T, "retiree.rules"), os.path.join(T, "maison-absente")
os.environ["IANPF_NFT_CONFIES"] = "100"
r = G.garde(os.path.join(T, "etat"))
v("R6 garde : 42 règles chargées, référence retirée -> causes « regles » ET « reference »",
  {x["cause"] for x in r["alertes"]} >= {"regles", "reference"} and r["regles"] == 42, r)
ga = open(os.path.join(RACINE, "bin", "ianpf-inspection-garde"), encoding="utf-8").read()
i9, i1 = ga.find("ianpf_suricata_garde.py --garde"), ga.find("# 1. files sans lecteur")
v("R7 garde de la minute : contrôle des règles AVANT le contrôle des files (qui peut sortir)", 0 < i9 < i1, (i9, i1))
manque = [c for c in "bg cs da de el en es et fi fr ga hr hu it lt lv mt nl pl pt ro sk sl sv".split()
          if not json.load(open(os.path.join(RACINE, "ui", "langues", c + ".json"), encoding="utf-8")).get("detection.cause.reference")]
ui = open(os.path.join(RACINE, "ui", "ianpf_ui.py"), encoding="utf-8").read()
v("R8 cause « reference » traduite (24 langues) et affichée", not manque and '("regles", "paquets", "stats", "reference")' in ui, manque)
print(f"Bilan : {OK} réussis, {KO} échoués.")
sys.exit(1 if KO else 0)
