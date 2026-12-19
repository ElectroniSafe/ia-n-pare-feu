#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE : sur le banc (MODE=banc), le VRAI portail n'est jamais joint ni même demandé au DNS.
# Passage 8 (09/12/2026) : preuve-pays demandait portail.electronisafe.cloud au vrai DNS de l'hôte (ianpf_pays.proteges,
# HOTES_BOX) ; la tâche quotidienne ianpf-stats du banc envoyait au vrai portail (STATS_URL vide = adresse par défaut).
#   python3 banc/essai-portail-ferme.py      (aucun réseau : getaddrinfo et l'envoi HTTP sont simulés)
# Code de sortie 0 = tout passe.
# Licence : GPL-3.0-or-later
import json, os, shutil, socket, sys, tempfile

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.dirname(ICI)
TMP = tempfile.mkdtemp(prefix="ianpf-portail-ferme-")
CONF = os.path.join(TMP, "ianpf.conf")
os.environ.update(IANPF_CONF=CONF, IANPF_VAR=TMP, IANPF_JOURNAUX=os.path.join(TMP, "log"))
sys.path.insert(0, os.path.join(RACINE, "agent"))
import ianpf_commun as C
C.EVTS, C.VERROU, C.ETAT = (os.path.join(TMP, n) for n in ("evenements.jsonl", ".verrou", "etat.json"))
C.resolveurs_amont = lambda: set()
import ianpf_pays as P
import ianpf_stats as S

DEMANDES = []


def faux_getaddrinfo(hote, *a, **k):
    DEMANDES.append(hote)
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.77", 443))]


socket.getaddrinfo = faux_getaddrinfo
P.socket.getaddrinfo = faux_getaddrinfo
P.PORTAIL_JSON = os.path.join(TMP, "portail.json")
OK = [0, 0]


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK   " if cond else "ECHEC"), nom, ("— " + str(detail)[:300]) if detail and not cond else "", flush=True)


def conf(**kv):
    open(CONF, "w").write("".join(f'{k}="{v}"\n' for k, v in kv.items()))


def portail(url):
    if url is None:
        if os.path.exists(P.PORTAIL_JSON):
            os.remove(P.PORTAIL_JSON)
    else:
        json.dump({"url": url, "site": "site-banc", "jeton": "b" * 40}, open(P.PORTAIL_JSON, "w"))   # box reliée


def tout(reseau=None):
    v4, v6 = P.proteges(reseau or {})
    return {str(n) for n in v4 + v6}


# ---- banc : aucun nom réel demandé
conf(MODE="banc", BOX_IP="10.99.0.1", PORTAIL_URL="https://portail.electronisafe.cloud")
portail(None)
DEMANDES.clear(); tout()
verifier("banc, box non reliée : portail.electronisafe.cloud jamais demandé au DNS", not DEMANDES, DEMANDES)
portail("https://portail.electronisafe.cloud")
DEMANDES.clear(); tout()
verifier("banc, portail.json vers le vrai portail : toujours aucune demande DNS", not DEMANDES, DEMANDES)
conf(MODE="banc", BOX_IP="10.99.0.1", MAJ_URL="https://github.com/x/y", ALERTE_NTFY="https://ntfy.sh/z", PORTAIL_URL="https://198.51.100.90:8443/")
DEMANDES.clear(); tout()
verifier("banc : MAJ_URL / ALERTE_NTFY réels non résolus non plus", not DEMANDES, DEMANDES)
portail("https://198.51.100.90:8443/")
DEMANDES.clear(); p = tout()
verifier("banc : faux portail joint par ADRESSE, protégé sans DNS", not DEMANDES and "198.51.100.90/32" in p, (DEMANDES, sorted(p)[:5]))
portail("https://portail.ianpf.test")
DEMANDES.clear(); tout()
verifier("banc : nom réservé (.test) résolu normalement (faux DNS)", DEMANDES == ["portail.ianpf.test"], DEMANDES)

# ---- production (09/12) : le portail n'est résolu (et protégé du blocage par pays) que si la box est RELIÉE
conf(MODE="pont", BOX_IP="10.99.0.1")
portail(None)
DEMANDES.clear(); p = tout()
verifier("production, box non reliée : aucun nom demandé au DNS", not DEMANDES, DEMANDES)
conf(MODE="pont", BOX_IP="10.99.0.1", PORTAIL_URL="https://portail.electronisafe.cloud")
json.dump({"url": "https://portail.electronisafe.cloud", "site": "site-essai"}, open(P.PORTAIL_JSON, "w"))
DEMANDES.clear(); tout()
verifier("production, PORTAIL_URL mais liaison incomplète (sans jeton) : aucun nom demandé", not DEMANDES, DEMANDES)
json.dump({"url": "https://portail.electronisafe.cloud", "site": "site-essai", "jeton": "a" * 40}, open(P.PORTAIL_JSON, "w"))
DEMANDES.clear(); p = tout()
verifier("production, box reliée : portail résolu et protégé",
         "portail.electronisafe.cloud" in DEMANDES and "192.0.2.77/32" in p, (DEMANDES, sorted(p)[:5]))
conf(MODE="pont", BOX_IP="10.99.0.1")
DEMANDES.clear(); tout()
verifier("production, liaison présente mais PORTAIL_URL vide : aucun nom demandé", not DEMANDES, DEMANDES)
portail(None)

# ---- statistiques : jamais l'adresse par défaut sur le banc
conf(MODE="banc")
verifier("banc, STATS_URL vide : aucun envoi (adresse refusée)", S.adresse() == "", S.adresse())
os.environ["IANPF_STATS_ESSAI"] = "1"
conf(MODE="banc", STATS_ANONYMES="oui", STATS_CHOIX="2026-12-09T00:00:00")   # D-STATS-1 : accord daté
ENVOIS = []
S.urllib.request.urlopen = lambda *a, **k: ENVOIS.append(a) or (_ for _ in ()).throw(OSError("simulé"))
S.LIRE = getattr(S, "LIRE", None)
try:
    r = S.envoyer("actif")
except Exception as x:   # état illisible dans le dossier temporaire : sans importance, seul l'envoi compte
    r = type(x).__name__
verifier("banc : envoyer() ne part pas vers le vrai portail", not ENVOIS and r == "adresse refusée", (r, ENVOIS[:1]))
conf(MODE="banc", STATS_URL="http://127.0.0.1:8091/api/ianpf/stats/v1")
verifier("banc : STATS_URL du faux portail écrite exprès = permise", S.adresse().startswith("http://127.0.0.1:8091"))
conf(MODE="pont")
verifier("production, STATS_URL vide : adresse par défaut du portail", S.adresse() == S.URL_DEFAUT)

# ---- batterie : la tâche statistiques reste suspendue pendant les séries
b = open(os.path.join(ICI, "batterie.sh"), encoding="utf-8").read()
verifier("batterie : ianpf-stats.timer dans les sorties réelles suspendues", "ianpf-stats.timer" in b.split("SORTIES_REELLES=", 1)[1].split("\n", 1)[0])

# ---- audit SYS-11 / passage 10 (P6) : alertes au portail seulement si PROPOSÉES et ACCEPTÉES sur la box
import ianpf_portail as PO
import ianpf_action as A
A.ACCORDS_PORTAIL = PO.ACCORDS = os.path.join(TMP, "portail-accords.json")
A.C.evenement = lambda *a, **k: {}
etat_p = {"propositions": {"alertes": True, "sauvegarde": False, "maj_auto": False}}
verifier("SYS-11 : alertes proposées, sans accord local -> inactives", PO.options_actives(etat_p).get("alertes") is False)
A.a_portail({"op": "accord", "option": "alertes", "accepter": True})
verifier("SYS-11 : accord par le code du bouton -> alertes actives", PO.options_actives(etat_p).get("alertes") is True,
         open(A.ACCORDS_PORTAIL).read() if os.path.exists(A.ACCORDS_PORTAIL) else "accords absents")
verifier("SYS-11 : accordée localement mais NON proposée par le portail -> inactive",
         PO.options_actives({"propositions": {"alertes": False}}).get("alertes") is False)

shutil.rmtree(TMP, ignore_errors=True)
print(f"Bilan : {OK[0]} réussis, {OK[1]} échoués.")
sys.exit(0 if OK[1] == 0 else 1)
