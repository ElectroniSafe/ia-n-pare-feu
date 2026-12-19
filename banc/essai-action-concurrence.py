#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE (porte, sans droits) de la revue de sécurité n° 21 (16/12/2026) : deux requêtes root
# simultanées ne se remplacent plus leurs fichiers de travail.
#   - réseau « appliquer » : le plan lancé est celui que CETTE requête a contrôlé ; la seconde voit « occupe »
#     sans avoir touché au fichier proposé ;
#   - mise à jour « installer » : l'archive lancée est celle préparée par la requête ; la seconde ne vide pas
#     le dossier à installer de la première.
# agent/ianpf_action.py est importé ; systemd, la validation et les copies sont REMPLACÉS (dossier temporaire).
# Usage : python3 -I banc/essai-action-concurrence.py      Licence : GPL-3.0-or-later
import json, os, shutil, sys, tempfile, threading, time

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.dirname(ICI)
sys.path.insert(0, os.path.join(RACINE, "agent"))
T = tempfile.mkdtemp(prefix="ianpf-concurrence-")
os.environ.setdefault("IANPF_CONF", os.path.join(T, "ianpf.conf"))
open(os.environ["IANPF_CONF"], "w").write('MODE="banc"\n')
import ianpf_action as A

OK = [0, 0]


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK    " if cond else "ECHEC ") + nom + ("" if cond else f"  {detail}"), flush=True)


ACTIVES, LANCES = set(), []
VERROU_FAUX = threading.Lock()


def faux_unite_active(u):
    with VERROU_FAUX:
        return u in ACTIVES


def faux_lancer_unite(unite, cmd, description, **k):
    time.sleep(0.05)
    with VERROU_FAUX:
        if unite in ACTIVES:
            return False
        if unite == A.UNITE_RESEAU:
            LANCES.append(("reseau", json.load(open(A.RESEAU_PROPOSE))["marque"]))
        else:
            LANCES.append(("maj", open(cmd[2]).read()))
        ACTIVES.add(unite)
        return True


def fausse_ecriture(chemin, donnees, mode):
    with open(chemin, "w") as f:
        json.dump(donnees, f)


def faux_reseau_cmd(args, *a):
    time.sleep(0.15)   # validation lente : fenêtre où l'autre requête écrivait par-dessus
    return 0, ""


A.unite_active = faux_unite_active
A.lancer_unite = faux_lancer_unite
A.ecrire_json_root = fausse_ecriture
A._reseau_cmd = faux_reseau_cmd
A.RESEAU_PROPOSE = os.path.join(T, "reseau-propose.json")
A.RESEAU_A_VALIDER = os.path.join(T, "reseau-a-valider.json")
A.RESEAU_JSON = os.path.join(T, "reseau.json")
A.lire_json_sur = lambda chemin, defaut, taille: defaut
A._ids = lambda d, g: set()

RES = {}


def requete(cle, marque):
    try:
        RES[cle] = A.a_reseau({"op": "appliquer", "reseau": {"marque": marque, "zones": []}})
    except A.Refus as e:
        RES[cle] = "refus:" + str(e)


fils = [threading.Thread(target=requete, args=(c, c)) for c in ("plan-A", "plan-B")]
for f in fils:   # B part 30 ms après A : pendant la validation de A (avant : B écrivait par-dessus le plan de A)
    f.start(); time.sleep(0.03)
for f in fils:
    f.join()
lances = [m for g, m in LANCES if g == "reseau"]
gagnant = [c for c, r in RES.items() if isinstance(r, dict) and r.get("lance")]
verifier("n° 21 réseau : une seule application lancée, l'autre « occupe »",
         len(lances) == 1 and len(gagnant) == 1 and sum(str(r).startswith("refus:occupe") for r in RES.values()) == 1, (RES, LANCES))
verifier("n° 21 réseau : le plan lancé est celui que la requête gagnante a contrôlé",
         lances == gagnant and json.load(open(A.RESEAU_PROPOSE))["marque"] == gagnant[0], (lances, gagnant))
# ------------------------------------------------------------------ mise à jour
AI = os.path.join(T, "a-installer")
os.mkdir(AI, 0o700)


def fausse_preparation(nom):
    for n in os.listdir(AI):
        os.unlink(os.path.join(AI, n))
    a = os.path.join(AI, nom)
    open(a, "w").write(nom)
    time.sleep(0.15)
    return a, a + ".sig"


A.preparer_installation = fausse_preparation
RES.clear()


def installer(nom):
    try:
        A.lancer_installation(nom)
        RES[nom] = "lance"
    except A.Refus as e:
        RES[nom] = "refus:" + str(e)


fils = [threading.Thread(target=installer, args=(n,)) for n in ("ianpf-1.0.1.tar.gz", "ianpf-1.0.2.tar.gz")]
for f in fils:
    f.start(); time.sleep(0.03)
for f in fils:
    f.join()
maj = [m for g, m in LANCES if g == "maj"]
lancee = [n for n, r in RES.items() if r == "lance"]
verifier("n° 21 MAJ : une seule installation lancée, l'autre « occupe »", len(maj) == 1 and len(lancee) == 1, (RES, maj))
verifier("n° 21 MAJ : l'archive lancée est celle préparée par la requête (dossier non vidé par l'autre)",
         maj == lancee and os.listdir(AI) == lancee, (maj, lancee, os.listdir(AI)))
src = open(os.path.join(RACINE, "agent", "ianpf_action.py"), encoding="utf-8").read()
verifier("verrous dédiés (pas de VERROU_LANCEMENT réentré : lancer_unite le prend lui-même)",
         "with VERROU_RESEAU_PROPOSE:" in src and "with VERROU_PREP_MAJ:" in src)
shutil.rmtree(T, ignore_errors=True)
print(f"== essai-action-concurrence : {OK[0]} OK, {OK[1]} échec(s)")
sys.exit(1 if OK[1] else 0)
