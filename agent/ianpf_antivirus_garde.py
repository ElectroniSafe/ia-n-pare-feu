#!/usr/bin/env python3
# IA-N Pare-feu — « Antivirus du courrier inactif » (10/12/2026) : ClamAV ne doit JAMAIS tomber en silence.
# Lancé toutes les 2 minutes par ianpf-antivirus-garde.timer (root). Si l'antivirus est CHOISI (réglage du courrier
# IANPF_COURRIER_ANTIVIRUS = oui, ou « auto » avec clamd installé) et que clamd est arrêté, ne répond pas à « PING »
# sur son socket (délai borné), ou n'a pas de base de signatures :
#   1. UNE seule relance automatique par panne (systemctl restart), notée au journal ;
#   2. si clamd ne répond toujours pas : alerte critique « Antivirus du courrier inactif » (cause, nombre de courriers
#      « non analysés » depuis le début de la panne, que faire). Même chemin que « Détection d'intrusion inactive » :
#      journal (critique), courriel / ntfy local, portail si la box est reliée ; au plus une fois par heure ;
#      état écrit dans /var/lib/ianpf/antivirus-garde.json (feu rouge et bandeau « Protection en panne » de la page) ;
#   3. clamd de nouveau joignable : état « ok », l'alerte disparaît de la page.
# Antivirus NON choisi : aucune relance, aucune alerte ; état « non_choisi » (la page dit « antivirus non activé »).
# Ne télécharge rien (jamais freshclam) : seules les signatures déjà présentes comptent.
# Aucune donnée personnelle : un état, une cause, un compteur.
#   ianpf_antivirus_garde.py --garde      (sortie standard : UN objet JSON, le journal va sur la sortie d'erreur)
# Licence : GPL-3.0-or-later
import glob, json, os, socket, subprocess, sys, time
# Z-B4 (vérification de c287570) : variables IANPF_* d'essai retirées AVANT toute lecture (unité du produit)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ianpf_variables  # noqa: E402,F401
sys.path.pop(0)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

CLAMD = os.environ.get("IANPF_CLAMD", "/run/clamav/clamd.ctl")
CLAMD_BIN = os.environ.get("IANPF_CLAMD_BIN", "/usr/sbin/clamd")
UNITE = os.environ.get("IANPF_CLAMD_UNITE", "clamav-daemon")
BASE = os.environ.get("IANPF_CLAMAV_BASE", "/var/lib/clamav")
ETAT = os.environ.get("IANPF_ANTIVIRUS_ETAT", "/var/lib/ianpf/antivirus-garde.json")
COMPTEUR = os.environ.get("IANPF_ANTIVIRUS_COMPTEUR", "/var/lib/ianpf-courrier/antivirus.json")
DELAI_PING = float(os.environ.get("IANPF_ANTIVIRUS_DELAI_PING", "5"))
ATTENTE_RELANCE = float(os.environ.get("IANPF_ANTIVIRUS_ATTENTE", "150"))   # chargement des signatures : ~30-90 s
# QUATRE POINTS (10/12/2026) : délai de démarrage BORNÉ, y compris pendant « activating ». 180 s = clamd prêt en
# 18-19 s au banc (journal 09-10/12 : « Started » -> « Self checking », 4 démarrages), marge x10 sur la mesure du
# serveur-1 (Xeon L5639 de 2010 ; pas de mesure sur N100/N150 : décision de l'éditeur du 10/12/2026 : pas de mesure sur N100/N150, ce qui va vite sur le serveur-1 (2010) passe sur N97/N150) ; bien en deçà du TimeoutStartSec de clamav-daemon (7 min). Au-delà : contrôle normal
# (relance, puis alerte « Antivirus du courrier inactif » si clamd ne revient pas).
DEMARRAGE_GRACE = float(os.environ.get("IANPF_ANTIVIRUS_GRACE", "180"))   # clamd démarré depuis moins : pas de relance
PERIODE_ALERTE = 3600
CAUSES = ("arrete", "muet", "signatures")


def journal(*a):
    print(*a, file=sys.stderr, flush=True)


def choisi():
    v = os.environ.get("IANPF_COURRIER_ANTIVIRUS", "auto")
    return v == "oui" or (v == "auto" and os.path.exists(CLAMD_BIN))


def lire(p, defaut):
    try:
        with open(p, encoding="utf-8") as f:
            v = json.load(f)
        return v if isinstance(v, dict) else defaut
    except (OSError, ValueError):
        return defaut


def ecrire(v):
    os.makedirs(os.path.dirname(ETAT), exist_ok=True)
    t = ETAT + ".tmp"
    with open(t, "w", encoding="utf-8") as f:
        json.dump(v, f)
    os.chmod(t, 0o644)
    os.replace(t, ETAT)


def ping():
    """Vrai si clamd répond « PONG » sur son socket dans le délai."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(DELAI_PING)
    try:
        s.connect(CLAMD)
        s.sendall(b"zPING\0")
        r = s.recv(64)
        return r.rstrip(b"\0\n").endswith(b"PONG")
    except OSError:
        return False
    finally:
        s.close()


def signatures_presentes():
    return bool(glob.glob(os.path.join(BASE, "main.c[vl]d")) or glob.glob(os.path.join(BASE, "main.inc"))) \
        and bool(glob.glob(os.path.join(BASE, "daily.c[vl]d")) or glob.glob(os.path.join(BASE, "daily.inc")))


def actif():
    try:
        return subprocess.run(["systemctl", "is-active", "-q", UNITE], capture_output=True, timeout=15).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def en_demarrage():
    """PREUVE-MAJ (10/12/2026) : même défaut que la garde du DNS (Unbound tué en plein démarrage) : clamd charge ses
    signatures (~30-60 s, plus sur un petit PC) et ne répond pas encore au PING ; le relancer à ce moment le tuerait et
    recommencerait le chargement. Vrai si le service démarre (activating/reloading) ou est actif depuis moins de
    DEMARRAGE_GRACE secondes."""
    try:
        r = subprocess.run(["systemctl", "show", "-p", "ActiveState", "-p", "ActiveEnterTimestampMonotonic",
                            "-p", "InactiveExitTimestampMonotonic", UNITE],
                           capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        return False
    v = dict(l.split("=", 1) for l in r.stdout.splitlines() if "=" in l)
    etat = v.get("ActiveState")
    if etat not in ("activating", "reloading", "active"):
        return False
    # démarrage en cours : compté depuis la sortie de l'état arrêté ; actif : depuis l'entrée en service. Heure
    # inconnue = pas de délai (jamais d'attente sans fin)
    champ = "ActiveEnterTimestampMonotonic" if etat == "active" else "InactiveExitTimestampMonotonic"
    try:
        depuis = int(v.get(champ, "0"))
    except ValueError:
        return False
    return depuis > 0 and time.monotonic() - depuis / 1e6 < DEMARRAGE_GRACE


def diagnostic():
    """None si clamd répond ; sinon la cause : « signatures », « demarrage », « arrete » ou « muet »."""
    if not signatures_presentes():
        return "signatures"
    if ping():
        return None
    if en_demarrage():
        return "demarrage"
    return "muet" if actif() else "arrete"


def relancer():
    """UNE tentative : reset-failed + restart, puis « PING » jusqu'à ATTENTE_RELANCE secondes."""
    for cmd in (["systemctl", "reset-failed", UNITE], ["systemctl", "restart", UNITE]):
        try:
            subprocess.run(cmd, capture_output=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            pass
    fin = time.monotonic() + ATTENTE_RELANCE
    while True:
        if signatures_presentes() and ping():
            return True
        if time.monotonic() >= fin:
            return False
        time.sleep(min(5.0, max(0.2, ATTENTE_RELANCE / 30)))


def non_analyses():
    """Courriers non analysés par l'antivirus depuis le début de la panne (compteur du nettoyeur, remis à zéro dès
    que l'antivirus répond)."""
    try:
        return max(0, int(lire(COMPTEUR, {}).get("non_analyses", 0)))
    except (TypeError, ValueError):
        return 0


def _evenement(gravite, cle, **p):
    try:
        import ianpf_commun as C
        C.evenement(gravite, "inspection", "box", cle, auteur="box", **p)
        return C
    except Exception as e:   # l'alerte ne doit jamais faire tomber la garde
        journal("antivirus : évènement non écrit :", type(e).__name__)
        return None


def alerter(cause, n):
    texte = (f"Antivirus du courrier INACTIF ({cause}) : {n} courrier(s) non analysé(s) par l'antivirus depuis le début "
             "de la panne (signalés, jamais déclarés sains). Relance automatique tentée sans succès. Que faire : "
             "redémarrer la machine du pare-feu ; si l'alerte revient, appeler votre installateur.")
    journal(texte)
    try:
        subprocess.run(["logger", "-p", "daemon.crit", "-t", "ianpf-antivirus", "--", texte], capture_output=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        pass
    C = _evenement("critique", "msg.inspection_antivirus_inactif", sig=texte[:280], cause=cause, n=str(n))
    if C is not None:
        try:
            C.prevenir("Antivirus du courrier inactif", texte)
        except Exception as e:
            journal("antivirus : alerte non envoyée :", type(e).__name__)


def garde(maintenant=None):
    t = time.time() if maintenant is None else maintenant
    e = lire(ETAT, {})
    if not choisi():
        v = {"etat": "non_choisi", "t": t}
        ecrire(v)
        return v
    cause = diagnostic()
    en_panne = e.get("etat") == "panne"
    if cause == "demarrage":   # chargement des signatures en cours : ni relance, ni alerte (prochain passage)
        v = dict(e, t=t, demarrage=True) if en_panne else {"etat": "demarrage", "t": t}
        ecrire(v)
        return v
    if cause is None:
        if en_panne:
            journal("antivirus du courrier : de nouveau en service")
            _evenement("info", "msg.antivirus_retabli")
        v = {"etat": "ok", "t": t}
        ecrire(v)
        return v
    depuis = e.get("depuis") if en_panne and isinstance(e.get("depuis"), (int, float)) else t
    relance = None
    if not (en_panne and e.get("relance_tentee")):
        journal(f"antivirus du courrier : {cause} ; relance automatique de {UNITE} (une seule tentative)")
        _evenement("important", "msg.antivirus_relance", cause=cause)
        relance = relancer()
        if relance:
            journal("antivirus du courrier : relance réussie, aucune alerte")
            v = {"etat": "ok", "t": t, "relance": "reussie", "cause_avant": cause}
            ecrire(v)
            return v
        cause = diagnostic() or cause
    n = non_analyses()
    derniere = e.get("derniere_alerte", 0) if en_panne else 0
    v = {"etat": "panne", "cause": cause, "depuis": depuis, "relance_tentee": True, "non_analyses": n, "t": t,
         "derniere_alerte": derniere if isinstance(derniere, (int, float)) else 0}
    if relance is False:
        v["relance"] = "ratee"
    if t - v["derniere_alerte"] >= PERIODE_ALERTE:
        alerter(cause, n)
        v["derniere_alerte"] = t
        v["alerte"] = True
    ecrire(v)
    return v


if __name__ == "__main__":
    # P32F / AA-M1 (vérification de 9646e3b) : appel égaré hors root = sortie propre AVANT toute écriture
    sys.modules["ianpf_variables"].exiger_root("ianpf_antivirus_garde.py")
    if sys.argv[1:] == ["--garde"]:
        print(json.dumps(garde(), ensure_ascii=False))
    else:
        sys.exit("usage : ianpf_antivirus_garde.py --garde")
