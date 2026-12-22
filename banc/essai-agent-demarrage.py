#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE : DÉMARRAGE À BLANC de l'agent anti-rançon (09/12/2026 : l'agent mourait
# au démarrage sur « TypeError: _etape() got an unexpected keyword argument 'n' » et aucun essai ne le voyait).
#   python3 banc/essai-agent-demarrage.py        (Linux / WSL / Windows ; aucun réseau, rien d'écrit hors d'un dossier
#                                                 temporaire ; nftables, systemctl et l'envoi des alertes sont simulés)
# Ce qui est vérifié :
#   1. import de l'agent et de ses modules ;
#   2. main() tourne VRAIMENT : remise des isolements, évènement de démarrage, lancement des 7 capteurs, 5 tours de
#      boucle (dont la branche « isolements non appliqués » du 5e tour), puis la branche « capteur arrêté »
#      (sys.exit attendu) — chaque appel _etape(…, n=…, auteur=…, detail=…) est donc exécuté au moins une fois ;
#   3. de faux évènements passent dans chaque capteur (Suricata, noyau, Unbound, balayage ARP, audit Samba, stats) ;
#   4. aucune exception autre que la sortie attendue, aucun « étape … impossible » sur la sortie d'erreur ;
#   5. toutes les clés msg.* que l'agent journalise existent dans ui/langues/fr.json.
# Code de sortie 0 = tout passe. Utilisé aussi par outils/construire-version.sh (un build qui échoue n'est pas livré).
# Licence : GPL-3.0-or-later
import io, json, os, re, shutil, sys, tempfile, threading, time, contextlib

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.dirname(ICI)
TMP = tempfile.mkdtemp(prefix="ianpf-agent-demarrage-")
LIB = os.path.join(TMP, "lib")
os.makedirs(LIB)
os.environ.update(IANPF_CONF=os.path.join(TMP, "ianpf.conf"), IANPF_LANGUES=os.path.join(RACINE, "ui", "langues"),
                  IANPF_VAR=LIB, IANPF_JOURNAUX=os.path.join(TMP, "log"), IANPF_HORLOGE_FIABLE="1",
                  IANPF_BALAYAGE_ARP=os.path.join(LIB, "balayage-arp.jsonl"))
open(os.environ["IANPF_CONF"], "w").write('MODE="banc"\nBOX_IP="10.99.0.1"\nBOX_RESEAU="10.99.0.0/24"\n'
                                          'ISOLEMENT_AUTO="non"\n')
sys.path.insert(0, os.path.join(RACINE, "agent"))

OK = [0, 0]


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK   " if cond else "ECHEC"), nom, ("— " + str(detail)[:400]) if detail and not cond else "", flush=True)


class Res:
    def __init__(self, rc=0, out=""):
        self.returncode, self.stdout, self.stderr = rc, out, ""


try:
    import ianpf_commun as C
    C.EVTS, C.VERROU, C.ETAT = (os.path.join(LIB, n) for n in ("evenements.jsonl", ".verrou", "etat.json"))
    C.nft = lambda *a, **k: Res()
    C.mac_de = lambda ip, sonder=True: ""
    import subprocess
    C.subprocess = type("S", (), {"run": staticmethod(lambda *a, **k: Res()), "SubprocessError": Exception,
                                  "CalledProcessError": subprocess.CalledProcessError, "TimeoutExpired":
                                  subprocess.TimeoutExpired, "Popen": subprocess.Popen, "DEVNULL": subprocess.DEVNULL,
                                  "PIPE": subprocess.PIPE})
    C._prevenir_direct = lambda sujet, texte: None
    import ianpf_agent as A
    verifier("import de l'agent", True)
except Exception as e:      # noqa: BLE001 — tout échec d'import est un échec de l'essai
    verifier("import de l'agent", False, f"{type(e).__name__}: {e}")
    print(f"Bilan : {OK[0]} réussis, {OK[1]} échoués.")
    sys.exit(1)

# état : une machine isolée « non appliquée » -> branche « isolements non appliqués » du 5e tour
json.dump({"isolees": {"10.99.0.10": {"jusqu": time.time() + 3600, "applique": False, "ts": time.time()}},
           "bannies": {}}, open(C.ETAT, "w"))

FAUX = {
    "eve.json": [{"event_type": "alert", "src_ip": "10.99.0.10", "dest_ip": "198.51.100.66", "dest_port": 443,
                  "proto": "TCP", "alert": {"signature": "ET MALWARE essai démarrage", "signature_id": 1, "severity": 1,
                                            "category": "A Network Trojan was detected"}},
                 {"event_type": "dns", "src_ip": "10.99.0.10", "dns": {"rrname": "essai.exemple.com"}}],
    "noyau": ["ianpf-zone IN=br0 OUT=br0 SRC=10.99.0.20 DST=10.99.0.10 LEN=60 PROTO=TCP SPT=40000 DPT=445"],
    "unbound.log": ["[1700000000] unbound[1:0] info: 10.99.0.10 essai.exemple.com. A IN"],
    "balayage-arp": [{"ip": "10.99.0.10", "n": 100, "s": 1, "ts": time.time()}],
    "smb-audit": ["essai|10.99.0.10|PC|pwrite|ok|/partage/a.docx"],
    "stats.json": [{"stats": {"capture": {"kernel_packets": 10, "kernel_drops": 0}}}],
}
VUS = {}
ERREURS_CAPTEURS = []
A.erreur_capteur = lambda nom, e: ERREURS_CAPTEURS.append(f"{nom}: {type(e).__name__}: {e}")


def faux_fichier(chemin, fonction, json_=False, nom=None, rester=True):
    nom = nom or os.path.basename(chemin)
    for x in FAUX.get(nom, []):
        try:
            fonction(x)
        except Exception as e:  # noqa: BLE001
            ERREURS_CAPTEURS.append(f"{nom}: {type(e).__name__}: {e}")
    VUS[nom] = True
    if rester:
        time.sleep(3600)    # un capteur vivant ne rend jamais la main


def fausse_commande(cmd, fonction, nom=None):
    faux_fichier("", fonction, False, nom or cmd[0])


class FausseFin(Exception):
    pass


ARRET_NFLOG = threading.Event()


def faux_nflog(fonction, netns="", erreur=None, actif=None):
    faux_fichier("", fonction, False, "noyau-nflog", rester=False)
    VUS["nflog"] = True
    ARRET_NFLOG.wait()      # « meurt » au 6e tour : la branche « capteur arrêté » doit journaliser puis sortir


A.suivre_fichier, A.suivre_commande = faux_fichier, fausse_commande
C.purge_due = lambda *a, **k: True      # branche « purge du journal » exécutée à chaque tour
# le pare-feu (simulé) applique tout : pour exécuter la branche « isolements non appliqués », la vue de la BOUCLE voit
# une machine non appliquée (la remise des isolements, elle, garde le vrai état du dossier temporaire)
A.charger_etat = lambda: {"isolees": {"10.99.0.10": {"applique": False}}, "bannies": {}}
A.ianpf_nflog.suivre = faux_nflog
FAUX["noyau-nflog"] = FAUX["noyau"]
TOURS = [0]
vrai_sleep = time.sleep


def faux_sleep(s):
    if threading.current_thread() is not threading.main_thread():
        return vrai_sleep(min(s, 3600))
    TOURS[0] += 1
    vrai_sleep(0.05)
    if TOURS[0] == 6:
        ARRET_NFLOG.set()
        vrai_sleep(0.2)
    if TOURS[0] > 8:
        raise FausseFin()


A.time = type("T", (), {"sleep": staticmethod(faux_sleep), "time": staticmethod(time.time),
                        "monotonic": staticmethod(time.monotonic), "strftime": staticmethod(time.strftime),
                        "localtime": staticmethod(time.localtime), "gmtime": staticmethod(time.gmtime)})
# controle_disque et battement : VRAIS appels (ils écrivent dans IANPF_VAR, dossier temporaire)

err = io.StringIO()
fin = None
with contextlib.redirect_stderr(err):
    try:
        A.main()
    except SystemExit as e:
        fin = ("sortie", str(e))
    except FausseFin:
        fin = ("boucle", "")
    except Exception as e:  # noqa: BLE001
        import traceback
        fin = ("exception", f"{type(e).__name__}: {e}\n{traceback.format_exc()}")
sortie_err = err.getvalue()

verifier("main() sans exception (TypeError & co)", fin and fin[0] != "exception", fin)
verifier("la boucle a fait au moins 5 tours (branche du 5e tour exécutée)", TOURS[0] >= 5, TOURS[0])
verifier("capteur arrêté -> sortie propre pour relance systemd", fin and fin[0] == "sortie" and "nflog" in fin[1], fin)
verifier("aucune étape « impossible » (aucune erreur avalée par _etape)", "impossible" not in sortie_err, sortie_err)
verifier("faux évènements traités par les capteurs sans erreur", not ERREURS_CAPTEURS, ERREURS_CAPTEURS)
verifier("les 7 capteurs ont démarré", len(VUS) >= 7, sorted(VUS))
try:
    evs = [json.loads(l) for l in open(C.EVTS, encoding="utf-8") if l.strip()]
except OSError:
    evs = []
cles = {e.get("cle") for e in evs}
for c in ("msg.demarrage", "msg.isolements_non_appliques", "msg.agent_arrete"):
    verifier(f"évènement {c} journalisé", c in cles, sorted(x for x in cles if x))
# autotest DNS de la box (nom d'essai demandé par 127.0.0.1) : « info » msg.dns_autotest, jamais « important » ni compté ;
# le même nom demandé par une machine du réseau reste « important » (machine neuve du 22/12/2026 : « Attention » au 1er écran)
def _evs():
    try:
        return [json.loads(l) for l in open(C.EVTS, encoding="utf-8") if l.strip()]
    except OSError:
        return []
n0 = len(_evs())
A.traiter_unbound("[1700000000] unbound[1:0] info: rpz: applied [menaces] essai-maj.c2-test.banc-ianpf.example. "
                  "rpz-nxdomain 127.0.0.1@41234 essai-maj.c2-test.banc-ianpf.example. A IN")
nouv = _evs()[n0:]
verifier("autotest DNS de la box : un évènement « info » msg.dns_autotest, aucun « important »",
         [(e.get("gravite"), e.get("cle")) for e in nouv] == [("info", "msg.dns_autotest")], nouv)
n0 = len(_evs())
A.traiter_unbound("[1700000000] unbound[1:0] info: rpz: applied [menaces] essai-maj.c2-test.banc-ianpf.example. "
                  "rpz-nxdomain 10.99.0.30@41234 essai-maj.c2-test.banc-ianpf.example. A IN")
nouv = _evs()[n0:]
verifier("même nom demandé par une machine du réseau : évènement « important » msg.dns_bloque",
         ("important", "msg.dns_bloque") in [(e.get("gravite"), e.get("cle")) for e in nouv], nouv)
# toutes les clés msg.* de l'agent existent en français
fr = json.load(open(os.path.join(RACINE, "ui", "langues", "fr.json"), encoding="utf-8"))
src = open(os.path.join(RACINE, "agent", "ianpf_agent.py"), encoding="utf-8").read()
manquantes = sorted({k for k in re.findall(r'"(msg\.[a-z0-9_]*[a-z0-9])"', src) if k not in fr})
verifier("clés msg.* de l'agent présentes dans fr.json", not manquantes, manquantes)

shutil.rmtree(TMP, ignore_errors=True)
print(f"Bilan : {OK[0]} réussis, {OK[1]} échoués.")
sys.exit(0 if OK[1] == 0 else 1)
