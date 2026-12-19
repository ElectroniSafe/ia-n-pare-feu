#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE (porte) : des files d'inspection sans lecteur se voient EN ROUGE chez le client
# (GARDE-TOUTES-UNITÉS point 3, 10/12/2026). Passage 14 : la garde d'inspection a vu « 2 file(s) écoutée(s) sur 24 »
# (07:02:29) ; c'était une alerte critique (journal, courriel/ntfy, portail) mais le feu restait ORANGE et rien ne
# disait sur la page que la protection était en panne tant que la panne durait.
#   F1  bin/ianpf-inspection-garde (bloc réel, extrait et joué avec des témoins) : 2/24 depuis plus de 3 min ->
#       /var/lib/ianpf/inspection-files.json « incomplete » (lues, attendues) ; moins de 3 min -> rien ;
#       24/24 ensuite -> « ok » ; l'alerte critique (courriel) part toujours, une fois par heure
#   F2  interface : « Protection en panne » pp.inspection_files tant que l'état est « incomplete » (récent), couleur
#       globale ROUGE ; disparaît dès « ok »
#   F3  texte pp.inspection_files dans les 24 langues, avec {lues} et {attendues}
# Aucun réseau ; tout vit dans un dossier temporaire.
# Licence : GPL-3.0-or-later
import json, os, re, shutil, subprocess, sys, tempfile, time

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.dirname(ICI)
TMP = tempfile.mkdtemp(prefix="ianpf-inspection-files-")
LIB = os.path.join(TMP, "lib"); os.makedirs(LIB)
ETAT = os.path.join(TMP, "etat"); os.makedirs(ETAT)
FICHIER = os.path.join(LIB, "inspection-files.json")
OK = [0, 0]


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK   " if cond else "ECHEC"), nom, ("— " + str(detail)[:300]) if detail and not cond else "", flush=True)


def lire():
    try:
        return json.load(open(FICHIER, encoding="utf-8"))
    except (OSError, ValueError):
        return None


# ------------------------------------------------------------------ F1. bloc réel de la garde
g = open(os.path.join(RACINE, "bin", "ianpf-inspection-garde"), encoding="utf-8").read().replace("\r", "")
d = g.find("FICHIER_FILES=")
f = g.find('rm -f "$ETAT/manque-depuis"\n', d)
f = g.find("\n", g.find("\n", f) + 1) if f > 0 else -1   # + la ligne qui remet « ok »
bloc = g[d:f] if d > 0 and f > d else ""
verifier("F1 bloc « files sans lecteur » de la garde trouvé (FICHIER_FILES … remise à « ok »)", bool(bloc) and "etat_files ok" in bloc)


def jouer(lues, attendues, manque_depuis):
    p = os.path.join(ETAT, "manque-depuis")
    if manque_depuis is None:
        if os.path.exists(p): os.remove(p)
    else:
        open(p, "w").write(str(int(time.time() - manque_depuis)) + "\n")
    script = ("set -u\nETAT=%s\nLIES=%d\nN=%d\nALERTES=%s\n" % (ETAT, lues, attendues, os.path.join(TMP, "alertes"))
              + 'une_fois() { local f=$ETAT/$1 t; t=$(date +%s); if [ -f "$f" ] && [ $((t - $(cat "$f"))) -lt "$2" ]; then return 1; fi; echo "$t" > "$f"; }\n'
              + 'alerter() { echo "$1 $2" >> "$ALERTES"; }\n' + bloc + "\n")
    return subprocess.run(["bash", "-c", script], env=dict(os.environ, IANPF_INSPECTION_FILES=FICHIER),
                          capture_output=True, text=True, timeout=30)


if bloc:
    jouer(2, 24, 60)
    verifier("F1 2/24 depuis 1 min (démarrage normal de Suricata) : aucun état de panne écrit", lire() is None, lire())
    r = jouer(2, 24, 200)
    e = lire() or {}
    verifier("F1 2/24 depuis plus de 3 min : état « incomplete » 2/24 écrit (lisible par l'interface, 0644)",
             e.get("etat") == "incomplete" and e.get("lues") == 2 and e.get("attendues") == 24
             and (os.name == "nt" or oct(os.stat(FICHIER).st_mode & 0o777) == "0o644"), (e, r.stderr[-200:]))
    al = open(os.path.join(TMP, "alertes")).read() if os.path.exists(os.path.join(TMP, "alertes")) else ""
    verifier("F1 alerte critique msg.inspection_files_manquantes (journal + courriel/ntfy) toujours envoyée",
             "critique msg.inspection_files_manquantes" in al, al)
    jouer(2, 24, 260)
    al2 = open(os.path.join(TMP, "alertes")).read()
    verifier("F1 alerte au plus une fois par heure, état « incomplete » tenu à jour", al2.count("msg.inspection_files_manquantes") == 1
             and (lire() or {}).get("etat") == "incomplete", al2)
    jouer(24, 24, 300)
    verifier("F1 24/24 ensuite : état remis à « ok »", (lire() or {}).get("etat") == "ok", lire())

# ------------------------------------------------------------------ F2. interface
os.environ.update(IANPF_CONF=os.path.join(TMP, "ianpf.conf"), IANPF_LANGUES=os.path.join(RACINE, "ui", "langues"),
                  IANPF_VAR=LIB, IANPF_EVTS=os.path.join(LIB, "evenements.jsonl"))
open(os.environ["IANPF_CONF"], "w").write('MODE="banc"\nBOX_IP="10.99.0.1"\nBOX_RESEAU="10.99.0.0/24"\n')
src_ui = open(os.path.join(RACINE, "ui", "ianpf_ui.py"), encoding="utf-8").read()
try:
    sys.path.insert(0, os.path.join(RACINE, "agent")); sys.path.insert(0, os.path.join(RACINE, "ui"))
    import ianpf_ui as U
    U.A.lire_texte = lambda nom: None
    U.VAR_IANPF = LIB
    U.services_etat = lambda: []
    json.dump({"etat": "incomplete", "lues": 2, "attendues": 24, "depuis": time.time() - 400, "ts": time.time()}, open(FICHIER, "w"))
    U._CACHE.clear()
    p = dict(U.pannes_protection())
    verifier("F2 interface : « Protection en panne » pp.inspection_files (2 sur 24)",
             p.get("pp.inspection_files", {}).get("lues") == "2" and p["pp.inspection_files"].get("attendues") == "24", p)
    sy = U.synthese(evts=[], etat={"isolees": {}})
    verifier("F2 interface : couleur globale ROUGE", sy["couleur"] == "rouge", sy["couleur"])
    json.dump({"etat": "ok", "ts": time.time()}, open(FICHIER, "w"))
    U._CACHE.clear()
    verifier("F2 panne finie (« ok ») : plus de bandeau", "pp.inspection_files" not in dict(U.pannes_protection()))
except ImportError as x:
    verifier("F2 interface (contrôle du code, " + type(x).__name__ + ") : pp.inspection_files lu depuis inspection-files",
             'lire_var("inspection-files")' in src_ui and '"pp.inspection_files"' in src_ui and "or pannes_protection()" in src_ui)

# ------------------------------------------------------------------ F3. textes
manque = []
for n in sorted(os.listdir(os.path.join(RACINE, "ui", "langues"))):
    if not n.endswith(".json"): continue
    t = json.load(open(os.path.join(RACINE, "ui", "langues", n), encoding="utf-8")).get("pp.inspection_files", "")
    if "{lues}" not in t or "{attendues}" not in t: manque.append(n)
verifier("F3 pp.inspection_files dans les 24 langues, avec {lues} et {attendues}", not manque and
         len([n for n in os.listdir(os.path.join(RACINE, "ui", "langues")) if n.endswith(".json")]) == 24, manque)

shutil.rmtree(TMP, ignore_errors=True)
print(f"Bilan : {OK[0]} réussis, {OK[1]} échoués.")
sys.exit(1 if OK[1] else 0)
