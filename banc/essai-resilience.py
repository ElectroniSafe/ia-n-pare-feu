#!/usr/bin/env python3
# IA-N Pare-feu — essais HORS LIGNE de l'audit « résilience » (audit interne, 09/12/2026) : RES-1 à RES-6, RES-9, RES-11, M5.
# Sans réseau, sans toucher /etc/ianpf ni /var/lib/ianpf : tout vit dans un dossier temporaire ; nftables, systemctl et
# l'envoi des alertes sont simulés.
#   python3 banc/essai-resilience.py            (Linux / WSL ; sous Windows, les essais qui exigent statvfs, flock ou
#                                                O_NOFOLLOW sont adaptés ou sautés)
#   sudo python3 banc/essai-resilience.py --disque-reel   (en plus : VRAI petit système de fichiers ext4 en boucle de
#                                                64 Mio rempli à 96 %, root requis ; sinon disque simulé)
# Code de sortie 0 = tous les essais passent.
# Licence : GPL-3.0-or-later
import json, os, shutil, subprocess, sys, tempfile, threading, time, tracemalloc

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.dirname(ICI)
TMP = tempfile.mkdtemp(prefix="ianpf-resilience-")
TEMOIN = os.path.join(TMP, "injection-temoin")   # VPN-17 : jamais créé si aucune injection (P29 : /tmp/x partagé faussait l'essai)
LIB = os.path.join(TMP, "lib")
os.makedirs(LIB)
os.environ.update(IANPF_CONF=os.path.join(TMP, "ianpf.conf"), IANPF_LANGUES=os.path.join(RACINE, "ui", "langues"),
                  IANPF_VAR=LIB, IANPF_JOURNAUX=os.path.join(TMP, "log"), IANPF_HORLOGE_FIABLE="1")
open(os.environ["IANPF_CONF"], "w").write('MODE="banc"\nBOX_IP="10.99.0.1"\nBOX_RESEAU="10.99.0.0/24"\n'
                                          'ISOLEMENT_AUTO="non"\nALERTE_NTFY="https://ntfy.invalid/essai"\n')
sys.path.insert(0, os.path.join(RACINE, "agent"))
import ianpf_commun as C
C.EVTS, C.VERROU, C.ETAT = (os.path.join(LIB, n) for n in ("evenements.jsonl", ".verrou", "etat.json"))
import ianpf_resilience as R

OK = [0, 0]
NFT = []                     # appels nft simulés
ENVOIS = []                  # alertes réellement « envoyées » (courriel / ntfy simulés)


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK   " if cond else "ECHEC"), nom, ("— " + str(detail)) if detail and not cond else "", flush=True)


class Res:
    def __init__(self, rc=0, out=""):
        self.returncode, self.stdout = rc, out


C.nft = lambda *a: (NFT.append(a), Res())[1]
C.subprocess = type("S", (), {"run": staticmethod(lambda *a, **k: Res()), "SubprocessError": Exception,
                              "Popen": subprocess.Popen, "DEVNULL": subprocess.DEVNULL})
C.mac_de = lambda ip, sonder=True: ""
PREVENIR_REEL = C._prevenir_direct
# 17/12/2026 : les preuves « hors du fil » ne chronomètrent plus (fragile sous charge) : l'envoi simulé peut être TENU
# (PORTE fermée) ; un appel qui enverrait dans le fil appelant resterait bloqué, ce qui se voit sans mesurer de temps.
PORTE_ENVOI = threading.Event(); PORTE_ENVOI.set()
FILS_ENVOI = []
C._prevenir_direct = lambda sujet, texte: (PORTE_ENVOI.wait(300), FILS_ENVOI.append(threading.get_ident()),
                                           time.sleep(0.5), ENVOIS.append(sujet))


def pendant_envoi_tenu(fn, borne=120):
    """Joue fn() dans un fil pendant que tout envoi est tenu. Rend (fini, envois faits pendant, ident du fil).
    fini=False : fn attendait un envoi (fait dans le fil appelant). borne = garde-fou anti-blocage, très au-dessus
    de la durée normale (moins d'une seconde) : la charge de la machine ne peut pas la faire franchir."""
    PORTE_ENVOI.clear(); n0 = len(ENVOIS)
    th = threading.Thread(target=fn, daemon=True); th.start(); th.join(borne)
    fini, pendant = not th.is_alive(), len(ENVOIS) - n0
    PORTE_ENVOI.set(); th.join()
    return fini, pendant, th.ident


def lignes(chemin=None):
    try:
        return [json.loads(l) for l in open(chemin or C.EVTS, encoding="utf-8") if l.strip()]
    except OSError:
        return []


def raz_journal():
    for p in (C.EVTS, C.EVTS + ".1"):
        try:
            os.unlink(p)
        except OSError:
            pass
    C.vider_regroupes(True)
    for p in (C.EVTS, C.EVTS + ".1"):
        try:
            os.unlink(p)
        except OSError:
            pass
    C._debits.clear(); C._plafonds.clear(); C._groupes.clear()


# ================================================================== RES-5 : fichier d'état
def essai_etat():
    for p in (C.ETAT, C.ETAT + ".secours", C.ETAT + ".illisible"):
        if os.path.exists(p):
            os.unlink(p)
    e = C.charger_etat()
    verifier("RES-5 : premier démarrage (aucun fichier) -> état vide normal, sans marque d'erreur",
             e["isolees"] == {} and not e.get("_illisible"))
    e["isolees"] = {"10.99.0.20": {"ts": time.time(), "jusqu": 0, "mac": "", "raison": "essai"},
                    "10.99.0.21": {"ts": time.time(), "jusqu": 0, "mac": "", "raison": "essai"}}
    e["bannies"] = {"203.0.113.9": {"ts": time.time(), "jusqu": time.time() + 3000, "raison": "essai"}}
    C.sauver_etat(e)
    verifier("RES-5 : écriture atomique -> etat.json ET copie de secours écrits, pas de .tmp restant",
             os.path.exists(C.ETAT + ".secours") and not os.path.exists(C.ETAT + ".tmp")
             and json.load(open(C.ETAT + ".secours"))["isolees"].keys() == e["isolees"].keys())
    # tronqué à la moitié -> copie reprise + alerte
    brut = open(C.ETAT, "rb").read()
    open(C.ETAT, "wb").write(brut[:len(brut) // 2])
    raz_journal(); C._alertes_etat.clear()
    e2 = C.charger_etat()
    verifier("RES-5 : état TRONQUÉ -> dernière copie valide reprise (2 isolements gardés)",
             set(e2["isolees"]) == {"10.99.0.20", "10.99.0.21"} and not e2.get("_illisible"), e2["isolees"].keys())
    verifier("RES-5 : ... avec une alerte critique msg.etat_restaure et une copie du fichier abîmé pour analyse",
             any(l["cle"] == "msg.etat_restaure" and l["gravite"] == "critique" for l in lignes())
             and os.path.exists(C.ETAT + ".illisible"))
    # les deux illisibles -> arrêt FERMÉ
    open(C.ETAT, "wb").write(b"")
    open(C.ETAT + ".secours", "wb").write(b'{"isolees": {"10.99.0.20": ')
    raz_journal(); C._alertes_etat.clear(); NFT.clear()
    e3 = C.charger_etat()
    verifier("RES-5 : état ET copie illisibles -> état marqué illisible (jamais un état vide « normal »)",
             e3.get("_illisible") is True)
    refuse = False
    try:
        C.sauver_etat(e3)
    except C.EtatIllisible:
        refuse = True
    verifier("RES-5 : sauver_etat refuse d'écrire l'état vide par-dessus (EtatIllisible)", refuse)
    leve = False
    try:
        C.reappliquer()
    except C.EtatIllisible:
        leve = True
    verifier("RES-5 : reappliquer() s'arrête FERMÉ : aucune suppression nft, fichiers inchangés",
             leve and not any("delete" in a for a in NFT) and open(C.ETAT, "rb").read() == b""
             and open(C.ETAT + ".secours", "rb").read() == b'{"isolees": {"10.99.0.20": ', NFT)
    verifier("RES-5 : ... et alerte critique msg.etat_illisible journalisée",
             any(l["cle"] == "msg.etat_illisible" and l["gravite"] == "critique" for l in lignes()))
    env = dict(os.environ, IANPF_REAPPLIQUER="1", IANPF_ETAT=C.ETAT, IANPF_EVTS=C.EVTS, IANPF_VERROU=C.VERROU,
               IANPF_CONF=os.path.join(TMP, "sans-canal.conf"))
    open(env["IANPF_CONF"], "w").write('BOX_RESEAU="10.99.0.0/24"\n')
    r = subprocess.run([sys.executable, os.path.join(RACINE, "agent", "ianpf_commun.py")], env=env,
                       capture_output=True, text=True, timeout=60)
    verifier("RES-5 : IANPF_REAPPLIQUER (ianpf-pare-feu) sort en code 3 -> le jeu fermé doit rester", r.returncode == 3,
             (r.returncode, r.stderr[-300:]))
    # entrée mal formée (bannissement sans échéance) : plus de KeyError
    e4 = {"isolees": {"10.99.0.22": {"jusqu": "jamais"}}, "bannies": {"203.0.113.10": {"raison": "x"}},
          "historique": [{"ip": "x"}], "domaines": {}, "bans_ia": ["x", 5.0]}
    open(C.ETAT, "w").write(json.dumps(e4))
    raz_journal(); C._alertes_etat.clear()
    try:
        n = C.reappliquer(); ok = True
    except Exception as x:
        n, ok = x, False
    e5 = C.charger_etat()
    verifier("RES-5 : entrées mal formées -> reappliquer() ne plante plus ; isolement gardé SANS échéance, ban gardé 1 h",
             ok and e5["isolees"]["10.99.0.22"]["jusqu"] == 0 and e5["bannies"]["203.0.113.10"]["jusqu"] > time.time()
             and e5["bans_ia"] == [5.0], (n, e5))
    # RES-11 : horloge non fiable -> échéance non levée
    e5["isolees"]["10.99.0.23"] = {"ts": 1, "jusqu": time.time() - 10, "mac": ""}
    C.sauver_etat(e5)
    os.environ["IANPF_HORLOGE_FIABLE"] = "0"
    C.reappliquer()
    garde = "10.99.0.23" in C.charger_etat()["isolees"]
    os.environ["IANPF_HORLOGE_FIABLE"] = "1"
    C.reappliquer()
    leve = "10.99.0.23" not in C.charger_etat()["isolees"]
    verifier("RES-11 : horloge non synchronisée -> isolement échu GARDÉ ; horloge fiable -> levé", garde and leve,
             (garde, leve))
    verifier("RES-11 : horloge reculée de 1 h sous la plus grande heure vue -> non fiable",
             C.horloge_fiable(time.time() + 3600) is False and C.horloge_fiable(time.time() - 10) is True)


# ================================================================== RES-4 : isolement posé mais non enregistré
def essai_non_enregistre():
    for p in (C.ETAT, C.ETAT + ".secours"):
        if os.path.exists(p):
            os.unlink(p)
    raz_journal()
    vrai = C.ecrire_atomique

    def plein(chemin, *a, **k):
        if chemin.startswith(C.ETAT):
            raise OSError(28, "No space left on device")
        return vrai(chemin, *a, **k)
    C.ecrire_atomique = plein
    conf = open(os.environ["IANPF_CONF"]).read()
    open(os.environ["IANPF_CONF"], "w").write(conf.replace('ISOLEMENT_AUTO="non"', 'ISOLEMENT_AUTO="oui"'))
    try:
        r = C.isoler("10.99.0.30", "motif.rancon_masse", "rancon", n=99, fichier="x")
        exc = ""
    except Exception as x:
        r, exc = None, repr(x)
    C.ecrire_atomique = vrai
    verifier("RES-4 : disque plein pendant un isolement -> pas d'exception, isolement posé dans nft",
             r is True and not exc and any("quarantaine" in a for a in NFT), exc)
    verifier("RES-4 : ... alerte critique « posé mais non enregistré »",
             any(l["cle"] == "msg.isolement_non_enregistre" for l in lignes()))
    C.reappliquer()
    verifier("RES-4 : ... enregistré dès que l'écriture redevient possible",
             "10.99.0.30" in json.load(open(C.ETAT))["isolees"])
    open(os.environ["IANPF_CONF"], "w").write(conf)


# ================================================================== RES-2 : inondation d'évènements et d'alertes
def essai_inondation():
    raz_journal(); ENVOIS.clear()
    for p in (C.ETAT, C.ETAT + ".secours"):
        if os.path.exists(p):
            os.unlink(p)
    t0 = time.time(); c0 = time.process_time()
    for i in range(5000):
        C.evenement("important", "alerte", "10.99.0.40", "msg.alerte", sig="ET SCAN même signature", ds="0")
    for i in range(5000):
        C.evenement("important", "alerte", "10.99.0.41", "msg.alerte", sig=f"signature variable {i}", ds="0")
    for i in range(30):
        C.evenement("important", "alerte", f"10.99.0.{100 + i}", "msg.alerte", sig="autre machine", ds="0")
    duree = time.time() - t0; cpu = time.process_time() - c0
    ecrites = lignes()
    m40 = [l for l in ecrites if l["machine"] == "10.99.0.40"]
    m41 = [l for l in ecrites if l["machine"] == "10.99.0.41"]
    autres = [l for l in ecrites if l["machine"].startswith("10.99.0.1")]
    verifier("RES-2 : 5 000 lignes identiques -> 1 seule écrite (dédoublonnage 5 min)", len(m40) == 1, len(m40))
    verifier("RES-2 : 5 000 signatures différentes d'UNE machine -> au plus 60 lignes par minute", len(m41) <= 60, len(m41))
    verifier("RES-2 : les 30 autres machines restent visibles malgré l'inondation", len(autres) == 30, len(autres))
    C.vider_regroupes(True)
    res = [l for l in lignes() if l["cle"] in ("msg.evenements_regroupes", "msg.evenements_plafond")]
    n = sum(int(l["params"]["n"]) for l in res)
    verifier("RES-2 : résumés « N évènements regroupés / non écrits » : le compte est exact (9 940 = 4 999 + 4 940)",
             n == 4999 + (5000 - len(m41)), (n, [l["texte"][:80] for l in res]))
    # 17/12/2026 : débit mesuré en temps PROCESSEUR du processus (le travail fait), pas en temps écoulé : d'autres
    # processus qui chargent la machine allongent le second, pas le premier. Garde-fou large sur le temps écoulé.
    verifier(f"RES-2 : 10 030 évènements traités en {cpu:.2f} s de processeur ({duree:.2f} s écoulées) (bornes : moins de 5 s de processeur, moins de 120 s écoulées)",
             cpu < 5 and duree < 120, (cpu, duree))
    # isolement recommandé (ISOLEMENT_AUTO=non) : 1 ligne + 1 alerte par machine et par heure
    C._attendre_alertes(30)                  # alertes des essais précédents parties d'abord
    raz_journal(); ENVOIS.clear()
    for f in ("alertes-envoyees.json",):
        if os.path.exists(os.path.join(LIB, f)):
            os.unlink(os.path.join(LIB, f))
    def _isoler_300():
        for i in range(300):
            C.isoler("10.99.0.50", "motif.balayage", "balayage", force="faible", sig=f"sig {i}")
    fini, pendant, fil = pendant_envoi_tenu(_isoler_300)
    rec = [l for l in lignes() if l["cle"] == "msg.isolement_recommande"]
    verifier("RES-2 : 300 isolements recommandés pour une machine -> 1 ligne (regroupée 1 h)", len(rec) == 1, len(rec))
    C._attendre_alertes(30)
    verifier("RES-2 : envoi HORS du fil de lecture : les 300 appels se terminent alors que l'envoi est tenu, "
             "et l'envoi part d'un autre fil", fini and pendant == 0 and FILS_ENVOI and fil not in FILS_ENVOI,
             (fini, pendant, len(FILS_ENVOI)))
    verifier("RES-2 : ... et 1 seule alerte envoyée pour cette machine", ENVOIS.count(
        next((s for s in ENVOIS), "")) == 1 and len(ENVOIS) == 1, ENVOIS)
    # plafond global des alertes : 20 par heure, le surplus annoncé ensuite
    os.unlink(os.path.join(LIB, "alertes-envoyees.json"))
    ENVOIS.clear()
    FILS_ENVOI.clear()
    fini, pendant, fil = pendant_envoi_tenu(lambda: [C.prevenir(f"sujet différent {i}", "texte") for i in range(40)])
    verifier("RES-2 : 40 prevenir() rendent la main sans attendre l'envoi (envoi tenu pendant l'appel)",
             fini and pendant == 0, (fini, pendant))
    C._attendre_alertes(30)
    reg = json.load(open(os.path.join(LIB, "alertes-envoyees.json")))
    verifier("RES-2 : plafond global : 20 alertes par heure au plus (tous services), les 20 autres comptées « regroupées »",
             len(ENVOIS) == 20 and reg["regroupees"] == 20, (len(ENVOIS), reg.get("regroupees")))
    # une heure plus tard : le résumé part
    reg["envois"] = [t - 3700 for t in reg["envois"]]
    json.dump(reg, open(os.path.join(LIB, "alertes-envoyees.json"), "w"))
    ENVOIS.clear()
    C.prevenir_resume()
    verifier("RES-2 : l'heure suivante, un résumé « N alertes regroupées » part (et le compte repart de 0)",
             ENVOIS == ["alertes regroupées"] and json.load(open(os.path.join(LIB, "alertes-envoyees.json")))["regroupees"] == 0,
             ENVOIS)
    # rotation par taille (RES-1)
    raz_journal()
    C._journal_max.update(t=time.time(), octets=200_000)
    for i in range(3000):
        C.evenement("info", "alerte", f"10.98.{i // 250}.{i % 250}", "msg.alerte", auteur="administrateur", sig="x" * 100)
    t1, t2 = os.path.getsize(C.EVTS), os.path.getsize(C.EVTS + ".1")
    verifier("RES-1 : journal des évènements plafonné par TAILLE (actuel + .1, chacun <= plafond)",
             t1 <= 200_000 + 2000 and t2 <= 200_000 + 2000, (t1, t2))
    verifier("RES-1 : juste après une rotation, l'interface voit toujours les dernières lignes (.1 relu)",
             len(C.lire_evenements(500)) == 500)
    C._journal_max.update(t=0)


# ================================================================== RES-3 : purge en flux
def essai_purge():
    raz_journal()
    vieux, neuf = time.time() - 40 * 86400, time.time()
    with open(C.EVTS, "w", encoding="utf-8") as f:
        ligne_v = json.dumps({"t": "x", "ts": vieux, "gravite": "info", "texte": "v" * 250}) + "\n"
        ligne_n = json.dumps({"t": "x", "ts": neuf, "gravite": "info", "texte": "n" * 250}) + "\n"
        bloc = ligne_v * 900 + ligne_n * 100
        for _ in range(int(os.environ.get("IANPF_ESSAI_PURGE_MO", "120")) * 1024 * 1024 // len(bloc)):
            f.write(bloc)
        f.write("{ligne abimee\n")
    taille = os.path.getsize(C.EVTS)
    # P29 (15/12) : le plafond de TAILLE (RES-1, 0,5 % du disque) faisait tourner ce journal de 120 Mio dès la 1re écriture
    # concurrente -> la purge voyait le fichier tourné et ne retirait rien (0). Plafond posé au-dessus, le temps de l'essai.
    plafond_avant = dict(C._journal_max)
    C._journal_max.update(t=time.time() + 86400, octets=1 << 40)
    attente = []
    fini = threading.Event()

    def ecrivain():
        while not fini.is_set():
            t = time.time()
            # _regrouper=0 : lignes identiques à dessein, le dédoublonnage (RES-2) en aurait regroupé
            C.evenement("info", "essai", "box", "msg.alerte", auteur="administrateur", _regrouper=0, sig="pendant la purge")
            attente.append(time.time() - t)
            time.sleep(0.01)
    th = threading.Thread(target=ecrivain)
    if C.fcntl:                  # écritures concurrentes : flock et renommage d'un fichier ouvert = Linux seulement
        th.start()
    else:
        fini.set()
    tracemalloc.start()
    t0 = time.time()
    n = C.purger_evenements(30)
    duree = time.time() - t0
    pic = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    fini.set()
    if th.is_alive():
        th.join()
    restantes = lignes()
    pendant = sum(1 for l in restantes if l.get("params", {}).get("sig") == "pendant la purge")
    verifier(f"RES-3 : journal de {taille >> 20} Mio purgé en {duree:.1f} s avec un pic mémoire de {pic >> 20} Mio "
             "(< 16 Mio, l'ancienne purge prenait ~1,3 × la taille)", pic < 16 << 20, pic)
    verifier("RES-3 : seules les lignes de plus de 30 jours (et la ligne abîmée) sont retirées",
             all(l.get("ts", 0) >= time.time() - 31 * 86400 for l in restantes) and n > 0, n)
    # P29 (15/12) : seuil RELATIF à la durée de la purge (un seuil fixe de 1 s échouait sur machine chargée : 1,15 s pour
    # une purge de plusieurs secondes). Verrou tenu pendant la lecture => un écrivain attendrait ~toute la purge.
    verifier(f"RES-3 : verrou global JAMAIS tenu pendant la lecture : {len(attente)} écritures concurrentes, "
             f"attente max {max(attente or [0]):.2f} s pour une purge de {duree:.1f} s (< 75 %)",
             (len(attente) >= 3 and max(attente) < 0.75 * duree) or not C.fcntl, (len(attente), max(attente or [0]), duree))
    verifier("RES-3 : les évènements écrits PENDANT la purge sont gardés", pendant == len(attente), (pendant, len(attente)))
    C._journal_max.clear(); C._journal_max.update(plafond_avant)
    verifier("RES-3 : date de purge gardée sur disque (pas de nouvelle purge 5 min après un redémarrage)",
             (C.purge_faite(n), C.purge_due())[1] is False)


# ================================================================== RES-1 : disque plein
def essai_disque_simule():
    """Disque simulé (statvfs remplacé) : seuils 80 / 90 / 95 et comportement à 95 %."""
    log = os.environ["IANPF_JOURNAUX"]
    os.makedirs(os.path.join(log, "suricata"), exist_ok=True)
    raz_journal()
    for f in ("disque.json",):
        if os.path.exists(os.path.join(LIB, f)):
            os.unlink(os.path.join(LIB, f))
    occupe = {"pct": 85.0}

    def fausse_util(chemins=None):
        return [{"chemin": "/", "pct": occupe["pct"], "pct_inodes": 3.0, "libre_mo": 100}]
    vrai = R.utilisation_disque
    R.utilisation_disque = fausse_util
    try:
        e = R.controle_disque(commandes=False)
        verifier("RES-1 : 85 % -> niveau 80, alerte « important » visible", e["niveau"] == 80
                 and any(l["cle"] == "msg.disque_80" for l in lignes()))
        occupe["pct"] = 91.0
        e = R.controle_disque(commandes=False)
        verifier("RES-1 : 91 % -> niveau 90, alerte critique", e["niveau"] == 90
                 and any(l["cle"] == "msg.disque_90" and l["gravite"] == "critique" for l in lignes()))
        occupe["pct"] = 96.0
        for nom in ("eve.json.1.gz", "eve.json.2.gz", "fast.log.1"):
            open(os.path.join(log, "suricata", nom), "w").write("x")
        open(os.path.join(log, "unbound.log"), "w").write("y" * 1000)

        def effacer_libere(chemin):
            t = os.path.getsize(chemin); os.unlink(chemin); occupe["pct"] -= 1.5; return t
        R._effacer = effacer_libere
        e = R.controle_disque(commandes=False)
        verifier("RES-1 : 96 % -> archives purgées jusqu'à repasser sous 92 %, journal technique gardé si inutile",
                 e["niveau"] == 95 and not os.path.exists(os.path.join(log, "suricata", "eve.json.1.gz"))
                 and os.path.getsize(os.path.join(log, "unbound.log")) == 1000, e)
        verifier("RES-1 : ... évènement critique msg.disque_95 avec les actions, état disque.json pour la page d'état",
                 any(l["cle"] == "msg.disque_95" for l in lignes())
                 and json.load(open(os.path.join(LIB, "disque.json")))["niveau"] == 95)
    finally:
        R.utilisation_disque = vrai


def essai_disque_reel():
    """VRAI système de fichiers ext4 de 64 Mio (boucle), rempli à 96 % : root et Linux requis."""
    img, mnt = os.path.join(TMP, "disque.img"), os.path.join(TMP, "mnt")
    os.makedirs(mnt)
    if subprocess.run(["truncate", "-s", "64M", img]).returncode or \
            subprocess.run(["mkfs.ext4", "-q", "-m", "5", img], capture_output=True).returncode or \
            subprocess.run(["mount", "-o", "loop", img, mnt], capture_output=True).returncode:
        verifier("RES-1 réel : montage d'un disque en boucle (root requis)", False, "montage impossible")
        return
    try:
        vrai_eff = R.JOURNAUX
        R.JOURNAUX = os.path.join(mnt, "log")
        R.CHEMINS_DISQUE = [mnt]
        os.makedirs(os.path.join(R.JOURNAUX, "suricata"))
        evts_avant = C.EVTS
        C.EVTS = os.path.join(mnt, "evenements.jsonl")
        # remplissage : archives tournées + eve.json actif + ancien journal d'évènements, jusqu'à 96 %
        i = 0
        while max(R.utilisation_disque()[0]["pct"], 0) < 96:
            nom = os.path.join(R.JOURNAUX, "suricata", f"eve.json.{i}.gz") if i < 30 else os.path.join(
                R.JOURNAUX, "suricata", "eve.json")
            with open(nom, "ab") as f:
                f.write(os.urandom(1 << 20))
            i += 1
        avant = R.utilisation_disque()[0]["pct"]
        raz_journal()
        e = R.controle_disque(commandes=False)
        apres = R.utilisation_disque()[0]["pct"]
        verifier(f"RES-1 réel : disque ext4 rempli à {avant} % -> purge des journaux non essentiels -> {apres} %",
                 e["niveau"] == 95 and apres < 95, (avant, apres, e.get("actions")))
        verifier("RES-1 réel : évènement critique écrit sur le disque plein (réserve root)",
                 any(l["cle"] == "msg.disque_95" for l in lignes()))
        C.EVTS = evts_avant
        R.JOURNAUX = vrai_eff
    finally:
        subprocess.run(["umount", mnt])


# ================================================================== RES-4 : garde de l'agent
def essai_garde_agent():
    raz_journal()
    services = {"is-enabled": "enabled", "is-active": "failed", "NRestarts": "0"}

    def sc(*a):
        if a[0] == "show":
            return services["NRestarts"]
        return services.get(a[0], "")
    etat, t = {}, time.time()
    R.controle_agent(etat, t, sc)
    verifier("RES-4 : agent arrêté -> alerte critique msg.agent_arrete (sans dépendre de l'agent)",
             any(l["cle"] == "msg.agent_arrete" for l in lignes()))
    services["is-active"] = "active"
    for i, nr in enumerate((5, 6, 7, 8)):
        services["NRestarts"] = str(nr)
        R.controle_agent(etat, t + 60 * (i + 1), sc)
    verifier("RES-4 : 3 redémarrages en une heure -> alerte msg.agent_redemarrages",
             any(l["cle"] == "msg.agent_redemarrages" for l in lignes()))
    R.battement({"eve.json": True}, 0)
    etat2 = {"agent_vu_actif_depuis": t - 1000}
    raz_journal()
    r = R.controle_agent(etat2, t + 600, sc)
    verifier("RES-4 : agent « actif » mais battement vieux de 10 min (figé) -> alerte", "battement" in r
             and any(l["cle"] == "msg.agent_arrete" for l in lignes()), r)
    # RES-9 : tables absentes deux fois -> alerte + relance
    raz_journal()
    relances = []
    sc2 = lambda *a: (relances.append(a) if a[0] == "restart" else None) or ("active" if a[0] == "is-active" else "")
    e = {}
    R.controle_regles(e, t, nft=lambda *a: a[2] != "bridge", systemctl=sc2)
    R.controle_regles(e, t + 60, nft=lambda *a: a[2] != "bridge", systemctl=sc2)
    verifier("RES-9 : table bridge ianpf absente 2 passages de suite -> alerte critique + relance du pare-feu",
             relances and any(l["cle"] == "msg.regles_absentes" for l in lignes()), relances)


def essai_agent_borne():
    import ianpf_agent as A
    for i in range(120000):
        A.une_fois(("dns", "10.99.0.9", f"x{i}.exemple.com"), 300)
    verifier("RES-6 : table « une fois » bornée (120 000 clés réseau -> <= 50 000 gardées)", len(A.derniere) <= 50000,
             len(A.derniere))
    f = A.Fenetre(300)
    for i in range(10000):
        f.ajouter("10.99.0.9", "nom")
    verifier("RES-6 : fenêtre glissante bornée par machine (10 000 lignes -> 2 000 entrées gardées)",
             len(f.d["10.99.0.9"]) == 2000)
    verifier("RES-6 : sous-domaines aléatoires d'un domaine bloqué -> une seule clé DNS",
             A.domaine_enregistre("a1.b2.c2-pirate.com") == A.domaine_enregistre("zz9.c2-pirate.com") == "c2-pirate.com"
             and A.domaine_enregistre("x.mal.co.uk") == "mal.co.uk")
    # capteur : une erreur d'écriture n'est plus avalée
    raz_journal()
    A.erreur_capteur("eve.json", OSError(28, "No space left on device"))
    verifier("RES-4 : erreur d'écriture dans un capteur -> comptée et alerte critique msg.agent_erreur",
             A._erreurs["n"] == 1 and any(l["cle"] == "msg.agent_erreur" for l in lignes()))


# ================================================================== M5 : limites mémoire de Suricata
def essai_suricata():
    L = {g: R.limites_suricata(g) for g in (4, 8, 16, 46)}
    verifier("M5 : plafonds proportionnels à la RAM, bornés (4 Go : 256 Mio de réassemblage ; 46 Go : < 3 Gio)",
             L[4]["reassembly_memcap_mo"] == 256 and L[8]["reassembly_memcap_mo"] == 491
             and L[16]["reassembly_memcap_mo"] == 983 and 2000 < L[46]["reassembly_memcap_mo"] < 3000, L)
    verifier("M5 : profondeur 1 Mio / 16 Mio / 0, la MÉMOIRE restant bornée par le memcap",
             (L[4]["depth"], L[8]["depth"], L[16]["depth"]) == ("1mb", "16mb", 0))
    c = {"outputs": [{"eve-log": {"filename": "eve.json", "types": []}}, {"pcap-log": {"enabled": True}}],
         "stream": {"reassembly": {"depth": 0}}}
    R.appliquer_limites_suricata(c, 16)
    R.appliquer_limites_suricata(c, 16)        # deux fois : pas de sortie en double
    stats = [s for s in c["outputs"] if "eve-log" in s and s["eve-log"]["filename"] == "stats.json"]
    verifier("M5 : comportement FERMÉ à la limite (drop-flow) + compteurs stats.json, captures coupées",
             c["stream"]["memcap-policy"] == "drop-flow" and c["stream"]["reassembly"]["memcap-policy"] == "drop-flow"
             and c["flow"]["memcap-policy"] == "drop-packet" and c["stream"]["reassembly"]["memcap"] == "983 MiB"
             and len(stats) == 1 and c["stats"]["enabled"] and c["outputs"][1]["pcap-log"]["enabled"] is False, c)
    raz_journal()
    s = R.SuiviStats(os.path.join(LIB, "suricata-compteurs.json"))
    ev = lambda d: {"event_type": "stats", "stats": {"tcp": {"segment_memcap_drop": d, "ssn_memcap_drop": 0,
                                                             "reassembly_memuse": 1 << 20}, "flow": {"memcap": 0}}}
    s.traiter(ev(10)); s.traiter(ev(10))
    rien = not any(l["cle"] == "msg.inspection_memoire_pleine" for l in lignes())
    s.traiter(ev(25))
    etat = json.load(open(os.path.join(LIB, "suricata-compteurs.json")))
    verifier("M5 : compteur memcap qui monte (+15) -> évènement critique + état pour la page d'état ; stable -> rien",
             rien and any(l["cle"] == "msg.inspection_memoire_pleine" for l in lignes())
             and etat["depassements_24h"] == 15, etat)
    s.traiter(ev(3))           # Suricata relancé : compteur reparti de zéro
    verifier("M5 : Suricata relancé (compteur redescendu) -> écart compté depuis zéro, pas négatif",
             json.load(open(os.path.join(LIB, "suricata-compteurs.json")))["depassements_24h"] == 18)
    # P29 (15/12) : jauges memcap.pressure / pressure_max (Suricata 8) : leur hausse n'est PAS un dépassement
    raz_journal()
    s2 = R.SuiviStats(os.path.join(TMP, "compteurs-jauges.json"))
    jg = lambda p: {"event_type": "stats", "stats": {"memcap": {"pressure": p, "pressure_max": p},
                                                      "tcp": {"segment_memcap_drop": 0}, "flow": {"memcap": 0}}}
    s2.traiter(jg(0)); s2.traiter(jg(3)); s2.traiter(jg(60))
    verifier("P29 : jauges memcap.pressure(_max) qui montent (0 -> 3 -> 60 %) -> AUCUNE alerte « plafond atteint »",
             not any(l["cle"] == "msg.inspection_memoire_pleine" for l in lignes())
             and json.load(open(os.path.join(TMP, "compteurs-jauges.json")))["depassements_24h"] == 0
             and not R.depassement("memcap.pressure") and not R.depassement("memcap.pressure_max")
             and R.depassement("tcp.segment_memcap_drop") and R.depassement("ips.drop_reason.stream_memcap"))


# ================================================================== DUR-5 : journald (RGPD)
def essai_journald():
    import configparser, contextlib, io, re
    chemin = os.path.join(RACINE, "etc", "journald-ianpf.conf")
    cp = configparser.ConfigParser(strict=True)
    cp.optionxform = str
    try:
        cp.read_string(open(chemin, encoding="utf-8").read())
        j = dict(cp["Journal"])
    except (OSError, KeyError, configparser.Error) as x:
        verifier("DUR-5 : etc/journald-ianpf.conf lisible avec une section [Journal]", False, x)
        return

    def octets(v):
        m = re.fullmatch(r"(\d+)([KMGT]?)", v or "")
        return int(m.group(1)) * 1024 ** "_KMGT".index(m.group(2) or "_") if m else None

    def secondes(v):
        m = re.fullmatch(r"(\d+)\s*(s|min|h|day|week|month)?", v or "")
        return int(m.group(1)) * {"s": 1, "min": 60, "h": 3600, "day": 86400, "week": 604800, "month": 2629800}[
            m.group(2) or "s"] if m else None
    verifier("DUR-5 : MaxRetentionSec posé et <= 30 jours (durée annoncée par la notice et le registre RGPD)",
             secondes(j.get("MaxRetentionSec")) is not None and 0 < secondes(j["MaxRetentionSec"]) <= 30 * 86400,
             j.get("MaxRetentionSec"))
    verifier("RES-1 : SystemMaxUse borné (<= 2 Go), SystemKeepFree et SystemMaxFileSize posés",
             octets(j.get("SystemMaxUse")) and octets(j["SystemMaxUse"]) <= 2 << 30
             and octets(j.get("SystemKeepFree")) and octets(j.get("SystemMaxFileSize")), j)
    inconnues = set(j) - {"SystemMaxUse", "SystemKeepFree", "SystemMaxFileSize", "MaxRetentionSec",
                          "RateLimitIntervalSec", "RateLimitBurst", "Storage", "Compress", "ForwardToSyslog"}
    verifier("DUR-5 : aucune clé journald inconnue (faute de frappe = réglage ignoré en silence)", not inconnues, inconnues)
    raz_journal()
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        C.evenement("critique", "rancon", "10.99.0.77", "msg.alerte", auteur="administrateur",
                    sig="fichier C:\\Users\\paul\\compta.xlsx.locked de aa:bb:cc:dd:ee:ff")
        print("x " + C.sans_donnees_perso("erreur 10.99.0.77 aa:bb:cc:dd:ee:ff fe80::1:2:3"), file=sys.stderr)
    sortie = err.getvalue()
    verifier("DUR-5 : la copie d'un évènement vers journald ne contient ni adresse IP, ni MAC, ni nom de fichier",
             "10.99.0.77" not in sortie and "aa:bb" not in sortie and "compta" not in sortie and "fe80" not in sortie
             and "msg.alerte" in sortie, sortie)
    verifier("DUR-5 : ... le détail reste dans le journal de la box (purgé à 30 jours)",
             any("compta.xlsx" in l["texte"] for l in lignes()))


# ================================================================== D4 / FIL-2 : IPv6 dans l'agent anti-rançon
def essai_ipv6():
    import ianpf_agent as A
    C.DNS_IPV6 = os.path.join(TMP, "dns-ipv6.txt")
    open(C.DNS_IPV6, "w").write("fe80::/10\n2a01:cb00:1234:5600::/56\n2000::/3\n")
    verifier("D4 : interne() vrai pour fe80::/10, fc00::/7 et les préfixes de dns-ipv6.txt ; trop large (/3) ignoré",
             A.interne("fe80::1") and A.interne("fd12::5") and A.interne("2a01:cb00:1234:5600::9")
             and not A.interne("2a00:1450:4007::200e") and not A.interne("2001:4860::1"))
    for p in (C.ETAT, C.ETAT + ".secours"):
        if os.path.exists(p):
            os.unlink(p)
    NFT.clear()
    ok = C.bannir("2a00:1450:4007:0::200e", "msg.alerte", sig="essai")
    verifier("D4 : bannir() une IPv6 d'Internet -> ensemble bannis6, forme canonique dans l'état",
             ok and any("bannis6" in a and "2a00:1450:4007::200e" in a for a in NFT)
             and "2a00:1450:4007::200e" in C.charger_etat()["bannies"], NFT)
    verifier("D4 : jamais d'IPv6 locale, de documentation ou multidiffusion bannie",
             not any(C.bannir(x, "msg.alerte") for x in ("fe80::1", "fd00::1", "2a01:cb00:1234:5600::9",
                                                         "2001:db8::1", "ff02::1", "::ffff:8.8.8.8")))
    NFT.clear()
    C.reappliquer()
    verifier("D4 : reappliquer() repose le bannissement IPv6 dans bannis6", any("bannis6" in a for a in NFT), NFT)
    NFT.clear()
    C.liberer("2a00:1450:4007::200e")
    verifier("D4 : liberer() lève le bannissement IPv6", any("delete" in a and "bannis6" in a for a in NFT)
             and "2a00:1450:4007::200e" not in C.charger_etat()["bannies"])
    # alerte Suricata vue en IPv6 : ramenée à l'IPv4 de la même machine avant l'isolement
    vus = []
    A.ipv4_de_ipv6 = lambda ip6: "10.99.0.61" if ip6 == "fe80::61" else ""
    A.isoler_commun = lambda ip, *a, **k: vus.append(ip) or True
    ev = {"event_type": "alert", "src_ip": "fe80::61", "dest_ip": "203.0.113.5", "proto": "TCP",
          "flow": {"pkts_toclient": 3, "pkts_toserver": 3}, "alert": {"signature_id": 1, "signature": "ET MALWARE essai",
                                                                       "category": "A Network Trojan was detected"}}
    A.traiter_eve(ev)
    verifier("D4 : alerte Suricata d'une machine en IPv6 -> isolement par son IPv4", vus == ["10.99.0.61"], vus)
    raz_journal(); vus.clear()
    A.traiter_eve(dict(ev, src_ip="fd00::62"))
    verifier("D4 : IPv6 locale sans IPv4 connue -> pas d'isolement silencieux : alerte critique",
             not vus and any(l["gravite"] == "critique" and "IPv6" in l["texte"] for l in lignes()))


# ================================================================== D-VPN-1 : isolement d'une machine à plusieurs adresses
def essai_vpn1():
    M, AUTRE = "02:11:22:33:44:55", "02:66:77:88:99:aa"
    t = {"voisins": {"10.99.0.70": M}, "liens": [("10.99.0.70", M, "eth2"), ("10.99.0.71", M, "eth2")],
         "fdb": {M: {"eth2"}, AUTRE: {"eth3"}}, "inventaire": {}, "brmac": "02:00:00:00:00:01", "brmacs": set(),
         "wans": {"eth0"}}
    sauv = (C.tables_l2, C.mac_de, C.protegees, C.lire_conf, C._sortie)
    C._sortie = lambda cmd: (f"fd00::70 dev br0 lladdr {M} REACHABLE\nfe80::9 dev br0 lladdr {AUTRE} STALE\n"
                             if cmd[:2] == ["ip", "-6"] else sauv[4](cmd))
    C.tables_l2 = lambda c=None: t
    C.mac_de = lambda ip, sonder=True: M if ip in ("10.99.0.70", "10.99.0.71") else ""
    C.protegees = lambda: {"10.99.0.1"}
    conf = dict(C.lire_conf(), ISOLEMENT_AUTO="oui")
    C.lire_conf = lambda: conf
    try:
        verifier("D-VPN-1 : 2e adresse interne sur le MÊME port -> adresse matérielle acceptée",
                 C.controle_mac("10.99.0.70", M, conf, t) == "")
        t2 = dict(t, liens=t["liens"] + [("10.99.0.72", M, "eth3")])
        verifier("D-VPN-1 : 2e adresse apprise sur un AUTRE port -> refusée (isolement par IP seule)",
                 C.controle_mac("10.99.0.70", M, conf, t2) != "")
        for x in (C.ETAT, C.ETAT + ".secours"):
            if os.path.exists(x):
                os.unlink(x)
        NFT.clear()
        ok = C.isoler("10.99.0.70", "msg.alerte", "rancon")
        e = C.charger_etat()["isolees"].get("10.99.0.70", {})
        a = [" ".join(map(str, x)) for x in NFT]
        verifier("D-VPN-1 : isoler() pose aussi la 2e IPv4 (quarantaine + quarantaine_lien) et le port où elle est seule",
                 ok and e.get("ips_liees") == ["10.99.0.71", "fd00::70"] and e.get("port") == "eth2"
                 and any("quarantaine6 { fd00::70" in x for x in a)
                 and any("quarantaine { 10.99.0.71" in x for x in a)
                 and any(f"quarantaine_lien {{ {M} . 10.99.0.71" in x for x in a)
                 and any('quarantaine_port { "eth2"' in x for x in a), (e, a))
        NFT.clear()
        C.liberer("10.99.0.70")
        a = [" ".join(map(str, x)) for x in NFT]
        verifier("D-VPN-1 : liberer() retire les adresses liées et le port",
                 any("delete" in x and "quarantaine { 10.99.0.71" in x for x in a)
                 and any("delete" in x and 'quarantaine_port { "eth2"' in x for x in a)
                 and any("delete" in x and "quarantaine6 { fd00::70" in x for x in a), a)
        # plafond par machine : 12 isolements forts d'une MÊME adresse matérielle ne bloquent pas une autre machine
        et = {"historique": [{"ts": time.time() - 5, "auteur": "agent", "ip": f"10.99.1.{i}", "force": "forte",
                              "mac": M} for i in range(12)], "isolees": {}}
        verifier("D-VPN-1 : plafond fort compté PAR MACHINE (12 adresses d'une même machine = 1)",
                 C._sous_plafond(et, False, time.time(), "forte", "agent", AUTRE))
        et = {"historique": [{"ts": time.time() - 5, "auteur": "box", "ip": f"10.99.2.{i}", "force": "forte",
                              "mac": "", "non_approuve": True} for i in range(2)], "isolees": {}}
        verifier("D-VPN-1 : postes non approuvés : plafond À PART (2/10 min atteint -> refus ; commun intact)",
                 not C._sous_plafond(et, False, time.time(), "forte", "box", "", True)
                 and C._sous_plafond(et, False, time.time(), "forte", "box", AUTRE, False))
    finally:
        C.tables_l2, C.mac_de, C.protegees, C.lire_conf, C._sortie = sauv


# ================================================================== SYS-2 / SYS-3 / VPN-17 (RGPD)
def essai_sys_rgpd():
    cle = bytes(range(32))
    t0 = 1765280000.0
    ev = {"t": "2026-12-09T12:00:00", "ts": t0, "gravite": "critique", "type": "rancon", "machine": "PC-de-Julie",
          "cle": "msg.isolee_main", "texte": "Isolement de 192.168.10.23. Machine PC-de-Julie, compte jdupont",
          "params": {"ip": "192.168.10.23", "ip6": "fe80::1:2:3", "mac": "AA-BB-CC-DD-EE-FF", "nom": "PC-de-Julie",
                     "utilisateur": "jdupont", "domaine": "intranet-rh.exemple.fr", "fichier": "C:/RH/paie.xlsx",
                     "n": 3, "sig": "ET MALWARE essai"}}
    d = C.evenement_distant(ev, cle)
    brut = json.dumps(d, ensure_ascii=False)
    fuites = [x for x in ("192.168.10.23", "fe80::1:2:3", "AA-BB-CC", "aa:bb:cc", "Julie", "jdupont", "intranet-rh",
                          "paie", "Isolement de") if x.lower() in brut.lower()]
    verifier("SYS-2 : ligne distante pseudonymisée : ni IPv4/IPv6 interne, ni MAC, ni nom, compte, domaine, fichier, "
             "ni texte libre", not fuites and "texte" not in d and d["mode"] == "pseudonymise", (fuites, d))
    verifier("SYS-2 : nombres et codes gardés (n, signature, clé du message)",
             d["params"]["n"] == 3 and d["params"]["sig"] == "ET MALWARE essai" and d["cle"] == "msg.isolee_main", d)
    d2 = C.evenement_distant(dict(ev, ts=t0 + 86400), cle)
    verifier("SYS-2 : clé renouvelée chaque jour (pseudonymes différents le lendemain, identiques le même jour)",
             d2["params"]["ip"] != d["params"]["ip"] and C.evenement_distant(ev, cle)["params"]["ip"] == d["params"]["ip"])
    txt = C.pseudonymiser_texte("poste 10.0.0.5, puis 10.0.0.6. fe80::9 2001:db8:10::23 AA-BB-CC-DD-EE-FF "
                                "aabb.ccdd.eeff attaque de 8.8.4.4 et 2a00:1450:4007::200e", cle)
    verifier("SYS-2 : IPv4 suivie d'une ponctuation, IPv6, MAC (3 écritures) remplacées ; adresses d'Internet lisibles",
             not any(x in txt for x in ("10.0.0.5", "10.0.0.6", "fe80::9", "2001:db8", "AA-BB", "aabb."))
             and "8.8.4.4" in txt and "2a00:1450:4007::200e" in txt, txt)
    c = C.evenement_distant(ev, cle, clair=True)
    verifier("SYS-2 : mode en clair (choix explicite) : texte et machine envoyés, marqués « clair »",
             c["mode"] == "clair" and "PC-de-Julie" in c["machine"] and c["texte"].startswith("Isolement"))
    verifier("SYS-2 : adresse Suricata interne pseudonymisée, publique lisible",
             C.adresse_distante("192.168.1.9", cle, ts=t0).startswith("p-")
             and C.adresse_distante("1.1.1.1", cle, ts=t0) == "1.1.1.1")
    # ---- SYS-3 : alertes minimales par défaut
    sauv = C.lire_conf
    base = dict(sauv())
    vus = []
    sauv_direct = C._prevenir_direct
    C._prevenir_direct = lambda sujet, texte: vus.append((sujet, texte))
    try:
        C._attendre_alertes(30)
        for f in (C._alertes_fichier(),):
            if os.path.exists(f):
                os.unlink(f)
        C.lire_conf = lambda: dict(base, ALERTE_COURRIEL="admin@exemple.fr", ALERTE_NTFY="", ALERTE_DETAIL="")
        C.evenement("critique", "rancon", "192.168.10.23", "msg.alerte", auteur="agent", sig="x")
        C.prevenir("PC-de-Julie (Dell, 192.168.10.23) isolée", "Motif : chiffrement de C:/RH/paie.xlsx", attendre=True)
        s_, t_ = vus[-1] if vus else ("", "")
        verifier("SYS-3 : mode minimal par défaut : « Une alerte de niveau critique », ni nom, ni adresse, ni motif",
                 s_ == "Une alerte de niveau critique" and "Julie" not in s_ + t_ and "192.168" not in s_ + t_
                 and "paie" not in t_, (s_, t_))
        C.lire_conf = lambda: dict(base, ALERTE_COURRIEL="admin@exemple.fr", ALERTE_NTFY="", ALERTE_DETAIL="oui")
        os.unlink(C._alertes_fichier()) if os.path.exists(C._alertes_fichier()) else None
        C.prevenir("PC-de-Paul isolée", "Motif : essai", attendre=True)
        verifier("SYS-3 : détail envoyé SEULEMENT si ALERTE_DETAIL=oui (choix de l'administrateur)",
                 vus and vus[-1][0] == "PC-de-Paul isolée", vus[-1:])
        C.lire_conf = lambda: dict(base, ALERTE_NTFY="https://ntfy.sh/alertes", ALERTE_DETAIL="oui")
        verifier("SYS-3 : sujet ntfy court (devinable) -> détail refusé, mode minimal forcé",
                 not C.alerte_detaillee() and C.ntfy_sujet_sur("https://ntfy.sh/k7Qp2Zx9Lm4Vb8Nc1Rt6Yw3"))
        appels = []
        C.lire_conf = lambda: dict(base, ALERTE_COURRIEL="admin@exemple.fr", ALERTE_NTFY="https://ntfy.sh/k7Qp2Zx9Lm4Vb8Nc1Rt6Yw3")
        sauv_sp = C.subprocess
        C.subprocess = type("S", (), {"run": staticmethod(lambda cmd, **k: (appels.append(cmd), Res(rc=22))[1]),
                                      "SubprocessError": Exception})
        raz_journal()
        PREVENIR_REEL("sujet", "texte")
        C.subprocess = sauv_sp
        # D-SYS-7 : jeton ntfy par fichier d'en-têtes 0600, jamais sur la ligne de commande
        jeton = "tk_" + "Ab3" * 10
        C.NTFY_JETON = os.path.join(TMP, "ntfy-jeton")
        open(C.NTFY_JETON, "w").write(jeton + chr(10))
        vus_h, appels2 = [], []
        def faux_run(cmd, **k):
            appels2.append(cmd)
            for i, x in enumerate(cmd):
                if x.startswith("@") and i and cmd[i - 1] == "-H":
                    vus_h.append((open(x[1:]).read(), oct(os.stat(x[1:]).st_mode & 0o777) if C.fcntl else "0o600"))
            return Res()
        C.subprocess = type("S", (), {"run": staticmethod(faux_run), "SubprocessError": Exception})
        PREVENIR_REEL("sujet", "texte")
        C.subprocess = sauv_sp
        cmd_ntfy = [a for a in appels2 if a and a[0] == "curl"]
        restes = [x for x in cmd_ntfy[0] if x.startswith("@")] if cmd_ntfy else []
        verifier("D-SYS-7 : jeton ntfy envoyé par « -H @fichier » 0600 (Authorization: Bearer), absent de la ligne de "
                 "commande et du journal, fichier effacé après",
                 vus_h and vus_h[0][0].strip() == f"Authorization: Bearer {jeton}" and vus_h[0][1] == "0o600"
                 and not any(jeton in " ".join(a) for a in appels2) and not any(jeton in json.dumps(l) for l in lignes())
                 and all(not os.path.exists(x[1:]) for x in restes), (vus_h, appels2))
        open(C.NTFY_JETON, "w").write("jeton invalide; rm -rf /")
        appels2.clear(); vus_h.clear()
        C.subprocess = type("S", (), {"run": staticmethod(faux_run), "SubprocessError": Exception})
        PREVENIR_REEL("sujet", "texte")
        C.subprocess = sauv_sp
        os.unlink(C.NTFY_JETON)
        verifier("D-SYS-7 : jeton de forme invalide -> envoi sans en-tête d'autorisation (et sans le contenu du fichier)",
                 not vus_h and not any("rm -rf" in " ".join(a) for a in appels2), appels2)
        verifier("SYS-3 : sendmail -oi, curl --fail, et un échec d'envoi laisse un évènement",
                 any("-oi" in a for a in appels) and any("--fail" in a for a in appels)
                 and any(l["cle"] == "msg.alerte_envoi_echec" for l in lignes()), appels)
    finally:
        C.lire_conf, C._prevenir_direct = sauv, sauv_direct
    # ---- VPN-17 : exemption administrateur = IP ET adresse matérielle
    M = "02:aa:bb:cc:dd:01"
    sauv2 = (C.lire_conf, C.mac_de, C.tables_l2, C.ADMINS_RECENTS)
    C.ADMINS_RECENTS = os.path.join(TMP, "admin-adresses.json")
    json.dump({"10.99.5.20": {"ts": time.time(), "mac": M}, "10.99.5.30": time.time()}, open(C.ADMINS_RECENTS, "w"))
    C.tables_l2 = lambda c=None: {"liens": [], "voisins": {}, "fdb": {}, "inventaire": {}, "brmac": "", "wans": set()}
    try:
        C.lire_conf = lambda: dict(base, POSTES_ADMIN="10.99.5.10", POSTES_ADMIN_MAC="10.99.5.11=" + M)
        C.mac_de = lambda ip, sonder=True: M if ip in ("10.99.5.11", "10.99.5.20") else "02:66:66:66:66:66"
        ex = C.postes_admin_exemptes()
        verifier("VPN-17 : couple IP=MAC concordant -> exempté ; ancienne forme (IP seule) toujours exemptée",
                 {"10.99.5.10", "10.99.5.11", "10.99.5.20", "10.99.5.30"} <= ex, ex)
        C.mac_de = lambda ip, sonder=True: "02:66:66:66:66:66"
        ex = C.postes_admin_exemptes()
        verifier("VPN-17 : même IP mais AUTRE adresse matérielle -> plus exempté (POSTES_ADMIN_MAC et admin récent)",
                 "10.99.5.11" not in ex and "10.99.5.20" not in ex and "10.99.5.10" in ex, ex)
    finally:
        C.lire_conf, C.mac_de, C.tables_l2, C.ADMINS_RECENTS = sauv2
    # ---- VPN-17 : POSTES_ADMIN_MAC enregistrable (« = » permis pour cette clé seulement, format strict)
    conf = os.path.join(TMP, "ianpf-couples.conf")
    open(conf, "w").write('MODE="pont"' + chr(10) + 'POSTES_ADMIN="10.99.5.10"' + chr(10))
    sauv3 = C.CONF_PATH
    C.CONF_PATH = conf
    try:
        C.ecrire_conf("POSTES_ADMIN_MAC", "10.99.5.11=02:aa:bb:cc:dd:01 10.99.5.12=02:aa:bb:cc:dd:02")
        lu = C.lire_conf().get("POSTES_ADMIN_MAC")
        refus = 0
        for v in ('10.99.5.11=02:aa:bb:cc:dd:01"; touch ' + TEMOIN, "10.99.5.11=$(id)", "a=b", "10.99.5.11=02:aa:bb:cc:dd:01" + chr(10) + "MODE=x",
                  "10.99.5.11=02:AA:BB:CC:DD:01", "10.99.5.1١=02:aa:bb:cc:dd:01", "10.99.5.11=02:aa:bb:cc:dd:01  10.99.5.12=02:aa:bb:cc:dd:02"):
            try:
                C.ecrire_conf("POSTES_ADMIN_MAC", v)
            except ValueError:
                refus += 1
        autre = 0
        try:
            C.ecrire_conf("POSTES_ADMIN", "10.99.5.10=x")
        except ValueError:
            autre = 1
        verifier("VPN-17 : POSTES_ADMIN_MAC « ip=mac ip=mac » enregistré et relu ; 7 formes piégées refusées ; « = » "
                 "toujours refusé pour les autres clés",
                 lu == "10.99.5.11=02:aa:bb:cc:dd:01 10.99.5.12=02:aa:bb:cc:dd:02" and refus == 7 and autre == 1,
                 (lu, refus, autre))
        sh = os.path.join(RACINE, "bin", "ianpf-conf.sh")
        if shutil.which("bash") and C.fcntl:
            r = subprocess.run(["bash", "-c", f'. "{sh}"; ianpf_charger_conf "{conf}"; echo "[$MODE][$POSTES_ADMIN]"'
                                f'"[${{POSTES_ADMIN_MAC-absent}}]"'], capture_output=True, text=True)
            verifier("VPN-17 : ianpf-conf.sh lit le fichier sans erreur ni injection (autres clés intactes)",
                     r.stdout.strip().startswith("[pont][10.99.5.10][") and r.returncode == 0
                     and not os.path.exists(TEMOIN), (r.stdout, r.stderr))
    finally:
        C.CONF_PATH = sauv3


# ================================================================== SYS-10 : nom_machine départage les fiches de même IP
def essai_sys10():
    SRV, USURP = "02:00:00:00:0a:01", "02:00:00:00:0b:02"
    inv, noms_, postes_ = (os.path.join(TMP, x) for x in ("inv.json", "noms.json", "postes.json"))
    json.dump({"appareils": {SRV: {"ip": "10.99.7.5", "nom": "srv-dhcp", "fabricant": "Dell", "confirme": True,
                                   "derniere": 100},
                             USURP: {"ip": "10.99.7.5", "nom": "pirate", "fabricant": "Raspberry", "confirme": False,
                                     "derniere": 200}}}, open(inv, "w"))
    json.dump({SRV: "SERVEUR-PAIE"}, open(noms_, "w"))
    json.dump({"postes": {}}, open(postes_, "w"))
    sauv = (C.INVENTAIRE, C.NOMS, C.POSTES, C.mac_de, C.tables_l2)
    C.INVENTAIRE, C.NOMS, C.POSTES = inv, noms_, postes_
    C.tables_l2 = lambda c=None: {"liens": [], "voisins": {}, "fdb": {}, "inventaire": {}, "brmac": "", "wans": set()}
    try:
        C.mac_de = lambda ip, sonder=True: SRV
        n1 = C.nom_machine("10.99.7.5")
        C.mac_de = lambda ip, sonder=True: USURP
        n2 = C.nom_machine("10.99.7.5")
        C.mac_de = lambda ip, sonder=True: "02:00:00:00:0c:03"
        n3 = C.nom_machine("10.99.7.5")
        C.mac_de = lambda ip, sonder=True: ""
        n4 = C.nom_machine("10.99.7.5")
        verifier("SYS-10 : la fiche retenue est celle de l'adresse matérielle VUE (serveur -> SERVEUR-PAIE, "
                 "usurpateur -> son propre nom)", n1.startswith("SERVEUR-PAIE (Dell") and n2.startswith("pirate (Raspberry")
                 and "PAIE" not in n2, (n1, n2))
        verifier("SYS-10 : MAC vue inconnue de l'inventaire ou MAC absente : jamais le nom déclaré du serveur",
                 "PAIE" not in n3 and "PAIE" not in n4 and n4.startswith("srv-dhcp"), (n3, n4))
    finally:
        C.INVENTAIRE, C.NOMS, C.POSTES, C.mac_de, C.tables_l2 = sauv


# ================================================================== DUR-5 : NFLOG sans adresse matérielle
def _faux_paquet(prefixe, payload, hw=0x0800, mac=b"\xaa\xbb\xcc\xdd\xee\xff"):
    import struct
    import ianpf_nflog as N
    attrs = (N._attr(N.NFULA_PACKET_HDR, struct.pack(">HBx", hw, 1)) + N._attr(N.NFULA_IFINDEX_INDEV, struct.pack(">I", 1))
             + N._attr(8, struct.pack(">H2x", 6) + mac + b"\0" * 2)           # NFULA_HWADDR : doit être ignoré
             + N._attr(16, mac + mac + b"\x08\x00")                          # NFULA_HWHEADER : idem
             + N._attr(N.NFULA_PAYLOAD, payload) + N._attr(N.NFULA_PREFIX, prefixe.encode() + b"\0"))
    return N._message((N.NFNL_SUBSYS_ULOG << 8) | N.NFULNL_MSG_PACKET, 0, 0, 2, 46, attrs)


def essai_nflog():
    import struct
    import ianpf_nflog as N
    ip4 = (bytes([0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0]) + bytes([10, 99, 0, 5]) + bytes([10, 99, 1, 9])
           + struct.pack(">HH", 51000, 445))
    ip6 = (bytes([0x60, 0, 0, 0, 0, 8, 17, 64]) + ipaddress_bytes("fd00::5") + ipaddress_bytes("2a00:1450::1")
           + struct.pack(">HH", 5353, 53))
    arp = bytes(8) + bytes(6) + bytes([10, 99, 0, 1]) + bytes(6) + bytes([10, 99, 0, 7])
    msg = _faux_paquet("ianpf-zone ", ip4) + _faux_paquet("ianpf-menace ", ip6, 0x86DD) + _faux_paquet("ianpf-l2 ", arp, 0x0806)
    ps = N.analyser(msg)
    lignes_ = [N.ligne(p, 0) for p in ps]
    verifier("DUR-5 : NFLOG -> zone, adresses, protocole et ports gardés (IPv4, IPv6, ARP)",
             len(ps) == 3 and "ianpf-zone" in lignes_[0] and "SRC=10.99.0.5 DST=10.99.1.9 PROTO=TCP SPT=51000 DPT=445"
             in lignes_[0] and "SRC=fd00::5 DST=2a00:1450::1 PROTO=UDP" in lignes_[1] and "PROTO=ARP" in lignes_[2],
             lignes_)
    verifier("DUR-5 : aucune adresse matérielle dans les lignes produites (ni MAC=, ni aa:bb:cc…)",
             not any("MAC" in l or "aa:bb" in l.lower() for l in lignes_), lignes_)
    import ianpf_agent as A
    verifier("DUR-5 : la ligne minimisée est comprise par l'agent comme l'ancienne ligne du noyau",
             A.RE_NFT.search(lignes_[0]).groups() == ("zone", "10.99.0.5", "10.99.1.9"))


def ipaddress_bytes(a):
    import ipaddress
    return ipaddress.ip_address(a).packed


def essai_nflog_reel():
    """Vrai noyau (WSL/Linux, root) : règle « log group 46 » dans un espace réseau jetable, un ping, et le lecteur
    reçoit le paquet sans adresse matérielle. Rien n'est touché hors de cet espace."""
    import ianpf_nflog as N
    ns = "ianpf-essai-nflog"
    sh = lambda *c: subprocess.run(list(c), capture_output=True, text=True)
    sh("ip", "netns", "del", ns)
    if sh("ip", "netns", "add", ns).returncode:
        verifier("DUR-5 réel : espace réseau jetable (root requis)", False, "ip netns add impossible")
        return
    try:
        sh("ip", "-n", ns, "link", "set", "lo", "up")
        r = subprocess.run(["ip", "netns", "exec", ns, "nft", "-f", "-"], text=True, capture_output=True,
                           input="table inet essai {\n chain e {\n  type filter hook input priority 0;\n"
                                 "  icmp type echo-request log prefix \"ianpf-zone \" group 46 accept\n }\n}\n")
        if r.returncode:
            verifier("DUR-5 réel : règle « log group » acceptée par le noyau", False, r.stderr[-200:])
            return
        recu = []
        def lire():
            s = N.ouvrir(46, ns)
            s.settimeout(5)
            try:
                recu.extend(N.analyser(s.recv(65536)))
            except OSError:
                pass
            s.close()
        th = threading.Thread(target=lire, daemon=True); th.start()
        time.sleep(0.5)
        sh("ip", "netns", "exec", ns, "ping", "-c", "1", "-W", "1", "127.0.0.1")
        th.join(6)
        l = N.ligne(recu[0]) if recu else ""
        verifier("DUR-5 réel : paquet reçu par NFLOG (bibliothèque standard seule), ligne sans MAC",
                 "ianpf-zone" in l and "SRC=127.0.0.1" in l and "PROTO=ICMP" in l and "MAC" not in l, l or recu)
    finally:
        sh("ip", "netns", "del", ns)


def essai_verrou_reentrant():
    if C.fcntl is None:
        verifier("Verrou réentrant (Linux seulement : flock)", True)
        return
    fini = []
    th = threading.Thread(target=lambda: (C.Verrou().__enter__(), C.Verrou().__enter__(), fini.append(1)))
    th.daemon = True; th.start(); th.join(3)
    verifier("RES-5 : Verrou réentrant dans un même fil (charger_etat peut journaliser sous le verrou)", fini == [1])
    C._verrou_local.n = 0


def essai_revue_3_4():
    """revue de sécurité n° 3 et n° 4 (16/12/2026) : tout échec de remise des isolements / bannissements, et le filtrage du
    pont inactif, gardent le jeu FERMÉ du démarrage ; les ajouts complémentaires (IPv6, port) et les bannissements
    comptent. nft et conntrack simulés (aucune commande système)."""
    from unittest import mock
    ancien = C.nft
    echoue = set()

    def faux(*a):
        NFT.append(a)
        if a[0] == "add" and echoue & set(a):
            return Res(1)
        if a[0] == "list" and "absent" in echoue and a[-1] in echoue:
            return Res(1)
        return Res()
    C.nft = faux
    try:
        with mock.patch.object(C.subprocess, "run", lambda *a, **k: Res()):
            echoue.clear(); echoue.add("fd00::30")
            verifier("n° 4 : IPv6 liée NON posée (quarantaine6 existe) -> isolement compté NON posé",
                     C._poser("10.99.0.30", "02:00:00:00:00:30", 0, ["fd00::30"], "") is False)
            echoue.clear(); echoue.update({"fd00::30", "absent", "quarantaine6"})
            verifier("n° 4 : quarantaine6 absente dans ce mode -> sans effet attendu, isolement posé",
                     C._poser("10.99.0.30", "02:00:00:00:00:30", 0, ["fd00::30"], "") is True)
            echoue.clear(); echoue.add('"eth1"')
            verifier("n° 4 : port de la machine NON posé (quarantaine_port existe) -> isolement compté NON posé",
                     C._poser("10.99.0.30", "02:00:00:00:00:30", 0, [], "eth1") is False)
            echoue.clear()
            verifier("n° 4 : tout posé -> isolement posé", C._poser("10.99.0.30", "02:00:00:00:00:30", 0, ["fd00::30"], "eth1") is True)
            open(C.ETAT, "w").write(json.dumps({"isolees": {}, "bannies": {"203.0.113.20": {"jusqu": time.time() + 3600, "raison": "x"}},
                                                "historique": [], "domaines": {}, "bans_ia": []}))
            C.BANS_NON_REMIS.clear(); echoue.add("203.0.113.20")
            C.reappliquer()
            verifier("n° 4 : bannissement non reposé -> compté (BANS_NON_REMIS)", C.BANS_NON_REMIS == ["203.0.113.20"], C.BANS_NON_REMIS)
            C.BANS_NON_REMIS.clear()
    finally:
        C.nft = ancien
    src = open(os.path.join(RACINE, "agent", "ianpf_commun.py"), encoding="utf-8").read()
    verifier("n° 4 : IANPF_REAPPLIQUER sort en erreur si un bannissement n'est pas reposé",
             "if rates or BANS_NON_REMIS:" in src)
    pf = open(os.path.join(RACINE, "bin", "ianpf-pare-feu"), encoding="utf-8").read()
    i_elif = pf.find('elif [ "$REAPP_OK" = 0 ]; then')
    verifier("n° 4 : ianpf-pare-feu : TOUT échec de remise = FERME=1 (plus seulement le code 3)",
             i_elif > 0 and "FERME=1" in pf[i_elif:pf.find("\nfi\n", i_elif)])
    verifier("n° 3 : filtrage du pont inactif (relecture ≠ 1/1) -> PONT_KO=1 -> FERME=1",
             "  PONT_KO=1\n" in pf and '[ "${PONT_KO:-0}" = 1 ] && FERME=1' in pf
             and pf.find("  PONT_KO=1\n") < pf.find('[ "${PONT_KO:-0}" = 1 ] && FERME=1'))
    i_f = pf.find('if [ "$FERME" = 1 ]; then\n  # rechargement')
    i_r = pf.find("ianpf-pare-feu-precoce --retirer")
    verifier("n° 3/4 : jeu fermé reposé puis sortie 3 AVANT tout retrait du jeu fermé",
             0 < i_f < i_r and "exit 3" in pf[i_f:i_r] and "ianpf_precoce" in pf[i_f:i_r])
    g = open(os.path.join(RACINE, "bin", "ianpf-inspection-garde"), encoding="utf-8").read()
    verifier("n° 3 : la garde relit avant d'annoncer « remis », sinon recharge le pare-feu (fermé)",
             'if [ "$r4" = 1 ] && [ "$r6" = 1 ]; then REMIS=' in g and "restart ianpf-pare-feu.service" in g)


if __name__ == "__main__":
    try:
        essai_etat()
        essai_non_enregistre()
        essai_inondation()
        essai_purge()
        essai_disque_simule()
        if "--disque-reel" in sys.argv:
            essai_disque_reel()
        essai_garde_agent()
        essai_agent_borne()
        essai_suricata()
        essai_journald()
        essai_ipv6()
        essai_nflog()
        essai_vpn1()
        essai_sys_rgpd()
        essai_sys10()
        if "--disque-reel" in sys.argv:
            essai_nflog_reel()
        essai_verrou_reentrant()
        essai_revue_3_4()
    finally:
        C._attendre_alertes(5)
        shutil.rmtree(TMP, ignore_errors=True)
    print(f"{OK[0]} OK, {OK[1]} échec(s)")
    sys.exit(1 if OK[1] else 0)
