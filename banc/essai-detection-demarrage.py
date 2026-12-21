#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE (porte) : « Protection en cours de démarrage », jamais « en panne » quand tout
# fonctionne ; une VRAIE panne reste ROUGE (DEMARRAGE-DETECTION, 0.4.1, 21/12/2026).
# Constat (machine Ubuntu 26.04 neuve, 20/12/2026) : à l'activation du pont, Suricata redémarre et charge ~53 000
# règles pendant plusieurs minutes ; la garde voyait des statistiques absentes ou celles de l'instance précédente,
# levait « Détection d'intrusion inactive » et le tableau de bord restait rouge UNE HEURE (« … inactive : . », cause
# vide : les paramètres IANPF_P_* étaient retirés par ianpf_variables en production avant d'être lus).
#   S1  garde (agent/ianpf_suricata_garde.py) : démarrage (statistiques absentes ou antérieures au départ, moins de
#       10 min) -> aucune alerte, « demarrage » vrai ; départ inconnu, plus de 10 min sans statistique, règles
#       manquantes pendant le démarrage, statistiques figées d'une instance qui tourne -> alerte (rien de masqué)
#   S2  bloc RÉEL de bin/ianpf-inspection-garde joué avec des témoins : detection-etat.json « demarrage » /
#       « inactive » (avec la cause) / « active » ; alerte critique seulement sur une vraie cause
#   S3  paramètres de l'alerte (cause, regles) GARDÉS quand ianpf_commun retire les IANPF_P_* (production) :
#       fonction alerter() réelle, module commun remplacé par un témoin qui les retire à l'import
#   S4  interface : démarrage -> pas de rouge, encadré neutre « Protection en cours de démarrage » ; alerte suivie de
#       « active » -> rouge levé ; alerte sans état, état « inactive », « active » plus ancien que l'alerte -> ROUGE
#   S5  textes pd.titre / pd.detection dans les 24 langues
# Aucun réseau, aucun root ; tout vit dans un dossier temporaire.
# Licence : GPL-3.0-or-later
import json, os, re, subprocess, sys, tempfile, time

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.dirname(ICI)
TMP = tempfile.mkdtemp(prefix="ianpf-detection-demarrage-")
LIB = os.path.join(TMP, "lib"); os.makedirs(LIB)
OK = [0, 0]


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK   " if cond else "ECHEC"), nom, ("— " + str(detail)[:300]) if detail and not cond else "", flush=True)


def lire(rel):
    return open(os.path.join(RACINE, rel), encoding="utf-8").read().replace("\r\n", "\n")


# ------------------------------------------------------------------ S1. garde
sys.path.insert(0, os.path.join(RACINE, "agent"))
import ianpf_suricata_garde as G  # noqa: E402


def st(regles=53767, pkts=100):
    return {"detect": {"engines": [{"id": 0, "rules_loaded": regles, "rules_failed": 0}]}, "decoder": {"pkts": pkts}}


t0 = 1_800_000_000
causes = lambda a: [x["cause"] for x in a]   # noqa: E731
_, a = G.evaluer(None, None, 0, {}, t0, maison=5, demarre=120)
verifier("S1 démarrage : statistiques encore absentes, Suricata parti il y a 2 min -> aucune alerte",
         a == [] and G.en_demarrage(None, None, t0, 120), a)
_, a = G.evaluer(t0 - 900, st(), 0, {}, t0, maison=5, demarre=200)
verifier("S1 démarrage : statistiques de l'instance PRÉCÉDENTE (avant le départ) -> aucune alerte",
         a == [] and G.en_demarrage(t0 - 900, st(), t0, 200), a)
_, a = G.evaluer(None, None, 0, {}, t0, maison=5)
verifier("S1 départ inconnu (appel d'avant) -> « stats », comme avant", causes(a) == ["stats"], a)
_, a = G.evaluer(None, None, 0, {}, t0, maison=5, demarre=700)
verifier("S1 VRAIE panne : plus de 10 min sans aucune statistique -> « stats »",
         causes(a) == ["stats"] and not G.en_demarrage(None, None, t0, 700), a)
_, a = G.evaluer(t0 - 30, st(regles=5), 0, {}, t0, maison=5, demarre=120)
verifier("S1 VRAIE panne pendant le démarrage : instance déjà en statistiques avec 5 règles -> « regles »",
         causes(a) == ["regles"] and not G.en_demarrage(t0 - 30, st(regles=5), t0, 120), a)
_, a = G.evaluer(t0 - 700, st(), 0, {}, t0, maison=5, demarre=5000)
verifier("S1 VRAIE panne : statistiques figées d'une instance qui tourne depuis longtemps -> « stats »",
         causes(a) == ["stats"], a)
_, a = G.evaluer(t0 - 30, st(), 0, {}, t0, maison=5, demarre=120)
verifier("S1 démarrage terminé : statistiques de cette instance, règles chargées -> aucune alerte, plus « demarrage »",
         a == [] and not G.en_demarrage(t0 - 30, st(), t0, 120), a)
verifier("S1 valeurs de départ refusées (négatif, booléen, texte) -> pas de démarrage",
         not any(G.en_demarrage(None, None, t0, x) for x in (-1, True, "120", None)))
d = os.path.join(TMP, "etat-g"); os.makedirs(d)
G.STATS, G.NFQ, G.MAISON = os.path.join(TMP, "absent-stats.json"), os.path.join(TMP, "absent-nfq"), os.path.join(TMP, "absent-maison")
G.REFERENCE = os.path.join(RACINE, "regles", "reference-et-open.rules")
r = G.garde(d, demarre=90)
verifier("S1 garde() bout en bout, stats.json absent 90 s après le départ : « demarrage » vrai, aucune alerte",
         r.get("demarrage") is True and r.get("alertes") == [], r)
r = G.garde(d)
verifier("S1 garde() sans départ connu : « demarrage » faux, alerte « stats »",
         r.get("demarrage") is False and causes(r.get("alertes") or []) == ["stats"], r)
src_g = lire("agent/ianpf_suricata_garde.py")
verifier("S1 option « --depuis <secondes> » lue en ARGUMENT (pas en variable IANPF_*, retirée en production)",
         'sys.argv[3] == "--depuis"' in src_g and "garde(sys.argv[2], demarre=int(sys.argv[4]))" in src_g)

# ------------------------------------------------------------------ S2. bloc réel de la garde
g = lire("bin/ianpf-inspection-garde")
i = g.find("FICHIER_DETECTION=")
j = g.find("\n# 1. files sans lecteur", i)
bloc = g[i:j] if 0 < i < j else ""
verifier("S2 bloc « détection » de la garde trouvé (FICHIER_DETECTION … fin du contrôle)",
         bool(bloc) and "etat_detection demarrage" in bloc and "--depuis" in bloc)
FDET = os.path.join(LIB, "detection-etat.json")


def jouer(det, depuis, lies=24, n=24, actif=True):
    etat = tempfile.mkdtemp(dir=TMP)
    al = os.path.join(TMP, "alertes"); open(al, "w").close()
    b = bloc.replace('det=$(', 'det=$(cat "$DET_JSON"; : ', 1)
    script = ("set -u\nETAT=%s\nLIES=%d\nN=%d\nDEPUIS=%d\nA=''\nALERTES=%s\n" % (etat, lies, n, depuis, al)
              + "systemctl() { %s; }\n" % ("return 0" if actif else "return 3")
              + "X() { \"$@\"; }\nnft() { :; }\n"
              + 'une_fois() { local f=$ETAT/$1 t; t=$(date +%s); if [ -f "$f" ] && [ $((t - $(cat "$f"))) -lt "$2" ]; then return 1; fi; echo "$t" > "$f"; }\n'
              + 'alerter() { echo "$1 $2 ${*:5}" >> "$ALERTES"; }\n' + b + "\n")
    dj = os.path.join(TMP, "det.json"); open(dj, "w").write(json.dumps(det) if det is not None else "")
    if os.path.exists(FDET):
        os.remove(FDET)
    p = subprocess.run(["bash", "-c", script], env=dict(os.environ, IANPF_DETECTION_ETAT=FDET, DET_JSON=dj),
                       capture_output=True, text=True, timeout=60)
    try:
        e = json.load(open(FDET, encoding="utf-8"))
    except (OSError, ValueError):
        e = None
    return e, open(al).read(), p


if bloc:
    e, al, p = jouer({"alertes": [], "regles": None, "demarrage": True}, 60, lies=10)
    verifier("S2 démarrage (files pas encore toutes lues, stats absentes) -> « demarrage », AUCUNE alerte",
             e and e["etat"] == "demarrage" and al == "", (e, al, p.stderr[-300:]))
    e, al, p = jouer(None, 90)
    verifier("S2 moins de 3 min, toutes files lues (contrôle complet à 3 min) -> « demarrage », aucune alerte",
             e and e["etat"] == "demarrage" and al == "", (e, al, p.stderr[-300:]))
    e, al, p = jouer(None, 90, actif=False)
    verifier("S2 Suricata NON actif (départ inconnu) -> jamais « demarrage »", e is None and al == "", (e, al))
    e, al, p = jouer({"alertes": [{"cause": "stats"}], "regles": None, "demarrage": False}, 900)
    verifier("S2 VRAIE panne -> « inactive » avec la cause, alerte critique avec cause=stats",
             e and e["etat"] == "inactive" and e["cause"] == "stats" and "msg.inspection_detection_inactive" in al
             and "cause=stats" in al, (e, al, p.stderr[-300:]))
    e, al, p = jouer({"alertes": [], "regles": 53767, "demarrage": False}, 900)
    verifier("S2 détection qui fonctionne -> « active », aucune alerte", e and e["etat"] == "active" and al == "", (e, al))
    verifier("S2 fichier d'état lisible par l'interface (0644)", e is not None and oct(os.stat(FDET).st_mode & 0o777) == "0o644",
             oct(os.stat(FDET).st_mode & 0o777) if os.path.exists(FDET) else "absent")

# ------------------------------------------------------------------ S3. paramètres de l'alerte en production
TEM = os.path.join(TMP, "agent-temoin"); os.makedirs(TEM)
SORTIE = os.path.join(TMP, "evenement.json")
open(os.path.join(TEM, "ianpf_commun.py"), "w").write(
    "import json, os\n"
    "for k in [k for k in os.environ if k.startswith('IANPF_P_')]:\n    os.environ.pop(k)   # comme ianpf_variables en production\n"
    "def evenement(*a, **k):\n    open(%r, 'w').write(json.dumps(k))\n"
    "def prevenir(*a, **k):\n    pass\n" % SORTIE)
for fichier, debut, appel in (("bin/ianpf-inspection-garde", "alerter() {",
                               'alerter critique msg.inspection_detection_inactive "s" "t" cause=stats regles=53767'),
                              ("bin/ianpf-pare-feu", None, None)):
    src = lire(fichier)
    lecture = src.find("p = {k[8:]")
    avant = src.rfind("import os, re, sys", 0, lecture)
    k = src.find("import ianpf_commun as C", avant)
    verifier("S3 %s : paramètres IANPF_P_* lus AVANT l'import d'ianpf_commun" % fichier,
             src.count("p = {k[8:]") == 1 and 0 < avant < lecture < k, (avant, lecture, k))
    if debut:
        a_ = src.find(debut); f_ = src.find("\n}\n", a_)
        fn = src[a_:f_ + 3].replace("/opt/ianpf/agent", TEM).replace("python3 -I -", "python3 -")
        if os.path.exists(SORTIE):
            os.remove(SORTIE)
        subprocess.run(["bash", "-c", "set -u\nlogger() { :; }\n" + fn + appel + "\n"], capture_output=True, text=True, timeout=60)
        try:
            ev = json.load(open(SORTIE))
        except (OSError, ValueError):
            ev = {}
        verifier("S3 alerter() réelle, IANPF_P_* retirés à l'import : l'évènement garde cause et regles",
                 ev.get("cause") == "stats" and ev.get("regles") == "53767", ev)

# ------------------------------------------------------------------ S4. interface
os.environ.update(IANPF_CONF=os.path.join(TMP, "ianpf.conf"), IANPF_LANGUES=os.path.join(RACINE, "ui", "langues"),
                  IANPF_VAR=LIB, IANPF_JOURNAUX=os.path.join(TMP, "log"))
open(os.environ["IANPF_CONF"], "w").write('MODE="banc"\nBOX_IP="10.99.0.1"\nBOX_RESEAU="10.99.0.0/24"\n')
src_ui = lire("ui/ianpf_ui.py")
base = lire("ui/gabarits/base.html")
try:
    sys.path.insert(0, os.path.join(RACINE, "ui"))
    import ianpf_ui as U
    EVS = []
    U.A.lire_texte = lambda nom: None
    U.A.lire_evenements = lambda n=300, depuis=0.0, types=None: [e for e in EVS if e["ts"] >= depuis]
    U.VAR_IANPF = LIB
    U.services_etat = lambda: []
    for n in os.listdir(LIB):
        os.remove(os.path.join(LIB, n))

    def cas(evs, etat):
        EVS[:] = evs
        if os.path.exists(FDET):
            os.remove(FDET)
        if etat is not None:
            json.dump(etat, open(FDET, "w"))
        U._CACHE.clear()
        return dict(U.pannes_protection()), U.demarrages_protection(), U.synthese(evts=evs, etat={"isolees": {}})["couleur"]

    t = time.time()
    p, dm, c = cas([], {"etat": "demarrage", "cause": "", "ts": t - 30})
    verifier("S4 démarrage normal : aucun rouge, encadré « en cours de démarrage », feu vert",
             p == {} and dm == ["pd.detection"] and c == "vert", (p, dm, c))
    p, dm, c = cas([], {"etat": "demarrage", "cause": "", "ts": t - 900})
    verifier("S4 « demarrage » vieux de 15 min (garde arrêtée) : plus d'encadré de démarrage", dm == [], dm)
    ev = {"ts": t - 600, "gravite": "critique", "type": "inspection", "cle": "msg.inspection_detection_inactive",
          "params": {"cause": "stats", "regles": "None"}}
    p, dm, c = cas([ev], {"etat": "active", "cause": "", "ts": t - 60})
    verifier("S4 alerte puis détection constatée « active » APRÈS elle : rouge levé (avant : une heure)",
             "pp.detection" not in p and c != "rouge", (p, c))
    p, dm, c = cas([ev], {"etat": "inactive", "cause": "paquets", "ts": t - 60})
    verifier("S4 VRAIE panne (état « inactive ») : ROUGE, cause affichée", p.get("pp.detection", {}).get("cause") == "stats" and c == "rouge", (p, c))
    p, dm, c = cas([ev], None)
    verifier("S4 alerte sans état de la garde (fichier absent) : ROUGE, comme avant", "pp.detection" in p and c == "rouge", (p, c))
    p, dm, c = cas([ev], {"etat": "active", "cause": "", "ts": t - 900})
    verifier("S4 « active » ANTÉRIEUR à l'alerte : ROUGE", "pp.detection" in p and c == "rouge", (p, c))
    p, dm, c = cas([ev], {"etat": "demarrage", "cause": "", "ts": t - 30})
    verifier("S4 alerte puis redémarrage en cours : ROUGE gardé jusqu'au constat « active »", "pp.detection" in p and c == "rouge", (p, c))
    ev2 = dict(ev, params={"sig": "texte"})
    p, dm, c = cas([ev2], {"etat": "inactive", "cause": "stats", "ts": t - 60})
    verifier("S4 alerte d'une 0.4.0 sans cause : cause reprise de l'état de la garde (plus de « inactive : . »)",
             p.get("pp.detection", {}).get("cause") == "stats", p)
    tr = U.traducteur("fr")
    from jinja2 import Environment, FileSystemLoader
    env = Environment(loader=FileSystemLoader(os.path.join(RACINE, "ui", "gabarits")), autoescape=True)
    try:
        h = env.from_string(base[base.find("{% if demarrages %}"):base.find("{% endif %}", base.find("{% if demarrages %}")) + 11]).render(
            demarrages=["pd.detection"], _=tr)
    except Exception as x:   # noqa: BLE001
        h = "rendu impossible : %s" % x
    verifier("S4 encadré rendu : neutre (pas « erreur »), rôle « status », titre « Protection en cours de démarrage »",
             'id="protection-demarrage"' in h and "erreur" not in h and 'role="status"' in h
             and "Protection en cours de démarrage" in h and "panne" not in h.lower(), h[:300])
except ImportError as x:
    verifier("S4 interface (contrôle du code, " + type(x).__name__ + ")",
             "def demarrages_protection" in src_ui and 'de.get("etat") == "active"' in src_ui and "protection-demarrage" in base)

# ------------------------------------------------------------------ S5. textes
dl = os.path.join(RACINE, "ui", "langues")
codes = sorted(f[:-5] for f in os.listdir(dl) if re.fullmatch(r"[a-z]{2}\.json", f))
manque = []
for c in codes:
    t_ = json.load(open(os.path.join(dl, c + ".json"), encoding="utf-8"))
    for k in ("pd.titre", "pd.detection"):
        if not str(t_.get(k, "")).strip() or "{" in str(t_.get(k, "")):
            manque.append(c + ":" + k)
fr = json.load(open(os.path.join(dl, "fr.json"), encoding="utf-8"))
verifier("S5 pd.titre et pd.detection présents dans les %d langues" % len(codes), len(codes) == 24 and not manque, manque)
verifier("S5 texte honnête : « démarrage », jamais « panne », dit que le trafic n'est pas analysé pendant ce temps",
         "panne" not in (fr["pd.titre"] + fr["pd.detection"]).lower() and "pas analysé" in fr["pd.detection"])

print("Bilan : %d réussis, %d échoués." % tuple(OK))   # format lu par batterie.sh (a_un_total)
sys.exit(1 if OK[1] else 0)
