# IA-N Pare-feu — fonctions communes (agent, interface, assistant IA, serveur MCP).
# Toute action sur le réseau passe par ici : mêmes garde-fous pour tout le monde.
# Licence : GPL-3.0-or-later
import atexit, collections, datetime, hashlib, hmac, ipaddress, json, os, queue, re, shutil, stat, subprocess, sys, threading, time
try:
    import fcntl
except ImportError:  # aperçu de l'interface hors Linux
    fcntl = None

# Y-B5 (vérification de 30a9359, 17/12/2026) : variables « IANPF_* » des ESSAIS refusées par PRÉFIXE dans un processus
# root de production (avant : une liste fermée, dans l'adaptateur seulement). Production = root, DANS une unité systemd
# du produit (ianpf-*, hors ianpf-banc*), /etc/ianpf/ianpf.conf à root et sans MODE=banc. Gardées : celles que le PRODUIT pose lui-même (unités,
# programmes qui en lancent d'autres), les chemins seulement à leur valeur de production. Les autres sont RETIRÉES
# de l'environnement avant toute lecture (valeurs de production prises), avec une ligne sur la sortie d'erreur.
# Z-B4 (vérification de c287570) : règle et listes dans le module léger ianpf_variables (importé en premier par chaque
# programme du produit qui lit une variable IANPF_*), joué à son import ; noms gardés ici pour les appelants.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ianpf_variables import (VARIABLES_PRODUIT, VALEURS_PRODUIT, MOTIFS_PRODUIT, _unite_produit,   # noqa: E402
                             _production_root, variables_essai_retirees, RETIREES as _RETIREES,
                             exiger_root, refuser_hors_root, sous_racine_produit)
sys.path.pop(0)

CONF_PATH = os.environ.get("IANPF_CONF", "/etc/ianpf/ianpf.conf")
ETAT = os.environ.get("IANPF_ETAT", "/var/lib/ianpf/etat.json")       # variables : essais hors ligne seulement
EVTS = os.environ.get("IANPF_EVTS", "/var/lib/ianpf/evenements.jsonl")
VERROU = os.environ.get("IANPF_VERROU", "/var/lib/ianpf/.verrou")
# V-M1 / V-H1 (vérification de 937cc39, 17/12) : le service du portail ne peut plus écrire dans /var/lib/ianpf (sauf
# son dossier portail/). Ses évènements vont dans CE fichier à lui ; l'agent (root) les relit chaque minute, les
# valide (type « portail », clés « msg.portail_* » seulement) et les verse au journal (importer_evenements_portail).
EVTS_PORTAIL = os.environ.get("IANPF_EVTS_PORTAIL_IMPORT", "/var/lib/ianpf/portail/evenements-service.jsonl")
EVTS_SERVICE = os.environ.get("IANPF_EVTS_SERVICE", "")   # posé SEULEMENT dans l'unité du service du portail
EVTS_SERVICE_MAX = 1024 * 1024
LANGUES = os.environ.get("IANPF_LANGUES", "/opt/ianpf/ui/langues")
RE_IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
RE_MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
RESEAU_VPN = ipaddress.ip_network("10.98.0.0/24")   # remplacé plus bas par RESEAU_VPN de ianpf.conf (brique VPN)
DUREE_FAIBLE = 4 * 3600          # isolement sur indices falsifiables : limité dans le temps
PLAFOND_AUTO = (3, 600)          # indices FAIBLES : au plus 3 isolements par 10 min, ensuite : alerte seule
PLAFOND_FAIBLES_ACTIFS = 3       # ... et jamais plus de 3 isolements « faibles » EN COURS en même temps
PLAFOND_FORT = (10, 600)         # indices FORTS (session réelle) : plafond séparé, non consommable par de faux paquets
PLAFOND_POSTES_NON_APPROUVES = (2, 600)   # audit VPN-5 : postes Windows NON approuvés, plafond À PART (ne consomme pas
                                          # le plafond commun : de faux postes ne peuvent pas l'épuiser)
PLAFOND_IA = (2, 86400)          # au plus 2 isolements décidés par une IA par 24 h
PLAFOND_BAN = (20, 3600)         # au plus 20 bannissements automatiques par heure
# --- autodéfense autonome par l'IA (docs/IA-AUTONOME.md) : garde-fous DURS, appliqués ici quel que soit l'appelant
PLAFOND_IA_AUTO = ((3, 3600), (10, 86400))   # isolements décidés par une IA : 3 par heure ET 10 par 24 h
PLAFOND_BAN_IA = (20, 3600)      # blocages d'adresses ou de domaines décidés par une IA : 20 par heure
DUREE_IA = 2 * 3600              # un isolement décidé par une IA est TOUJOURS temporaire (retour seul sans confirmation)
DUREE_BAN_IA = 3600              # blocage d'adresse / de domaine par une IA : 1 h (bornée à DUREE_IA)
ACTIONS_IA = ("isoler", "bloquer_ip", "bloquer_domaine")   # seules actions RÉSEAU qu'une IA peut demander ici
AUTODEFENSE_DIR = os.environ.get("IANPF_AUTODEFENSE", "/etc/ianpf/autodefense")   # root ; lecture seule pour ianpf-ia
UNBOUND_CONTROLE = "/usr/sbin/unbound-control"
IA_JSON = os.environ.get("IANPF_IA_JSON", "/etc/ianpf/ia.json")
RE_DOMAINE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
# domaines dont le pare-feu a besoin (mises à jour, listes, heure, DNS, IA) : jamais bloqués par une IA
DOMAINES_PROTEGES = ("debian.org", "ubuntu.com", "canonical.com", "github.com", "githubusercontent.com", "codeberg.org",
                     "jsdelivr.net", "spamhaus.org", "abuse.ch", "crowdsec.net", "letsencrypt.org", "ntp.org",
                     "quad9.net", "dns4eu.eu", "clamav.net", "mistral.ai", "anthropic.com", "openai.com", "ollama.com", "ollama.ai",
                     "electronisafe.fr", "ipify.org")
SUFFIXES_PUBLICS = {"co", "com", "org", "net", "gov", "gouv", "ac", "edu", "asso", "nom", "ltd", "plc", "or", "ne",
                    "gob", "gc", "govt", "mil", "gv", "go", "gen", "biz", "info", "int", "nic", "res", "web"}
# Hébergements et services PARTAGÉS (audit M5) : des milliers de clients sous un même domaine. Une IA ne bloque jamais
# ce domaine ni un de ses parents (seulement un nom précis en dessous : « site-pirate.github.io »).
HEBERGEURS_PARTAGES = frozenset("""windows.net azurewebsites.net azureedge.net cloudapp.net trafficmanager.net
microsoft.com microsoftonline.com office.com office365.com office.net live.com outlook.com sharepoint.com onmicrosoft.com
msftauth.net windowsupdate.com azure.com skype.com teams.microsoft.com amazonaws.com cloudfront.net amazon.com
awsstatic.com google.com googleapis.com gstatic.com googleusercontent.com googlevideo.com gvt1.com appspot.com
firebaseapp.com web.app youtube.com ytimg.com github.io gitlab.io bitbucket.io netlify.app vercel.app herokuapp.com
pages.dev workers.dev cloudflare.com cloudflare.net akamai.net akamaized.net akamaiedge.net edgekey.net edgesuite.net
fastly.net fastlylb.net apple.com icloud.com mzstatic.com facebook.com fbcdn.net whatsapp.net whatsapp.com
instagram.com ovh.net ovh.com blogspot.com wordpress.com wixsite.com squarespace.com shopify.com myshopify.com
dropbox.com dropboxusercontent.com box.com wetransfer.com zoom.us salesforce.com force.com zendesk.com
digitaloceanspaces.com linode.com scw.cloud""".split())
UNBOUND_CONF = os.environ.get("IANPF_UNBOUND", "/etc/ianpf/unbound.conf")
INVENTAIRE = os.environ.get("IANPF_INVENTAIRE", "/var/lib/ianpf/inventaire.json")
RE_IFACE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")


def lire_conf():
    c = {}
    try:
        for ligne in open(CONF_PATH, encoding="utf-8"):
            ligne = ligne.split("#", 1)[0].strip()
            if "=" in ligne:
                k, v = ligne.split("=", 1)
                c[k.strip()] = v.strip().strip('"')
    except OSError:
        pass
    return c


def _reseau_vpn():
    """Réseau du VPN : RESEAU_VPN de ianpf.conf (écrit par la page VPN), défaut 10.98.0.0/24 ; invalide = défaut."""
    defaut = ipaddress.ip_network("10.98.0.0/24")
    try:
        n = ipaddress.ip_network(lire_conf().get("RESEAU_VPN") or "10.98.0.0/24", strict=False)
    except ValueError:
        return defaut
    return n if n.version == 4 and 8 <= n.prefixlen <= 30 else defaut


RESEAU_VPN = _reseau_vpn()


_COUPLE = r"(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])=[0-9a-f]{2}(?::[0-9a-f]{2}){5}"
CONF_COUPLES = {"POSTES_ADMIN_MAC": rf"(?:{_COUPLE}(?: {_COUPLE}){{0,63}})?"}


def ecrire_conf(cle, valeur):
    """Change une seule clé du fichier de réglages. Liste blanche stricte de caractères :
    le fichier n'est jamais exécuté, mais on refuse tout ce qui pourrait l'être."""
    valeur = str(valeur)
    if not re.fullmatch(r"[A-Z_]{2,40}", cle):
        raise ValueError("réglage refusé")
    if cle in CONF_COUPLES:
        # VPN-17 : « ip=mac ip=mac » ; « = » permis pour CES clés seulement, au format strict (aucun guillemet,
        # « $ », accent grave, espace multiple ni saut de ligne : rien d'interprétable par bash ni systemd)
        if not re.fullmatch(CONF_COUPLES[cle], valeur):
            raise ValueError("réglage refusé")
    elif not re.fullmatch(r"[A-Za-z0-9@._:/+ -]{0,2000}", valeur):
        raise ValueError("réglage refusé")
    ligne = f'{cle}="{valeur}"'
    with Verrou():
        txt = open(CONF_PATH, encoding="utf-8").read()
        if re.search(rf"(?m)^{cle}=", txt):
            txt = re.sub(rf"(?m)^{cle}=.*$", lambda m: ligne, txt)
        else:
            txt += f"\n{ligne}\n"
        # audit résilience RES-5 : écriture atomique (fsync + renommage + fsync du dossier), propriétaire gardé
        ecrire_atomique(CONF_PATH, txt, mode=0o640, garder_proprietaire=True)


RE_PERSO_JOURNAL = re.compile(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b|\b\d{1,3}(?:\.\d{1,3}){3}\b"
                              r"|(?<![\w.:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])")


def sans_donnees_perso(texte, n=300):
    """Audit DUR-5 : texte destiné au journal SYSTÈME (journald, gardé hors de la purge du journal de la box) sans
    adresse matérielle ni adresse IP (v4/v6) ; borné."""
    return RE_PERSO_JOURNAL.sub("[adresse]", str(texte))[:n]


def _fsync_dossier(dossier):
    """fsync du DOSSIER après un renommage : sans lui, une coupure de courant peut faire « oublier » le renommage."""
    if not hasattr(os, "O_DIRECTORY"):
        return
    try:
        fd = os.open(dossier or ".", os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def ecrire_atomique(chemin, donnees, mode=0o600, garder_proprietaire=False):
    """Audit résilience RES-5 : écriture ATOMIQUE et durable d'un fichier d'état ou de réglages.
    Fichier temporaire du même dossier (jamais à travers un lien), écriture complète, fsync, renommage, fsync du dossier.
    Un échec (disque plein, coupure) laisse l'ancien fichier INTACT et lève OSError. garder_proprietaire : le nouveau
    fichier reprend propriétaire et groupe de l'ancien (ianpf.conf lu par le groupe de l'interface)."""
    refuser_hors_root(chemin)   # P32F / AA-M1 : jamais un fichier root écrit au nom d'un appelant non root
    if isinstance(donnees, str):
        donnees = donnees.encode("utf-8")
    tmp = chemin + ".tmp"
    try:
        os.unlink(tmp)          # reste d'une écriture interrompue (ou lien posé à la place) : jamais suivi
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
                 mode)
    try:
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, mode)          # le masque de création (umask) ne décide pas des droits
            if garder_proprietaire and hasattr(os, "fchown"):
                st = os.stat(chemin)
                os.fchown(fd, st.st_uid, st.st_gid)
        except (OSError, NotImplementedError):
            pass
        with os.fdopen(fd, "wb") as f:
            fd = None
            f.write(donnees)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, chemin)
    except BaseException:
        if fd is not None:
            os.close(fd)
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    _fsync_dossier(os.path.dirname(chemin))


_verrou_local = threading.local()
O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)


def fdopen_ordinaire(fd, mode="rb", **kw):
    """W-M2 (vérification de 732d921, 17/12) : os.fdopen d'un descripteur de LECTURE seulement s'il désigne un fichier
    ORDINAIRE (fstat AVANT fdopen : un dossier y lèverait IsADirectoryError sans fermer le descripteur) ; sinon le
    descripteur est fermé et OSError est levée. Aucune fuite de descripteur dans aucun cas."""
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(21, "pas un fichier ordinaire")
        return os.fdopen(fd, mode, **kw)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def ouvrir_sans_lien(chemin, mode="r", encoding=None, errors=None):
    """V-H1 (vérification de 937cc39, 17/12) : open() d'un fichier d'état de /var/lib/ianpf SANS suivre de lien
    (O_NOFOLLOW) ; en lecture, fichier ORDINAIRE seulement (jamais un tube : O_NONBLOCK + fstat). Modes « r », « rb »,
    « a » (création 0600). Un lien à la place du fichier = OSError (ELOOP), comme un fichier absent pour l'appelant."""
    if mode in ("r", "rb"):
        fd = os.open(chemin, os.O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
    elif mode == "a":
        fd = os.open(chemin, os.O_WRONLY | os.O_APPEND | os.O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
    else:
        raise ValueError(mode)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(22, "pas un fichier ordinaire", chemin)
        if not O_NOFOLLOW and os.path.islink(chemin):   # hors Linux (essais) : lien refusé quand même
            raise OSError(40, "lien refusé", chemin)
    except OSError:
        os.close(fd)
        raise
    return os.fdopen(fd, mode, encoding=encoding, errors=errors) if "b" not in mode else os.fdopen(fd, mode)


def flock_borne(f, delai):
    """flock exclusif à attente BORNÉE (Y-M1, vérification de 30a9359) : un service confiné compromis qui tient un
    verrou ne fige plus son détenteur légitime. Vrai = verrou pris ; Faux = toujours tenu après « delai » secondes."""
    if not fcntl:
        return True
    fin = time.monotonic() + delai
    while True:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            if time.monotonic() >= fin:
                return False
            time.sleep(0.05)


VERROU_SECONDAIRE_S = 60     # Y-M1 : attente des verrous de module (switchs, filtrage web, assistance, VPN)


def verrou_secondaire_tenu(nom):
    """Verrou de module tenu au-delà de VERROU_SECONDAIRE_S : erreur (jamais d'attente sans fin), trace au journal."""
    try:
        evenement("important", "systeme", "box", "msg.verrou_module_bloque", auteur="box", verrou=nom,
                  _regrouper=600)
    except Exception:
        pass
    return OSError(11, "verrou %s tenu par un autre processus" % nom)


def _ouvrir_verrou(chemin):
    """V-H1 : fichier de verrou ouvert SANS suivre de lien ; un lien, un tube ou un fichier à plusieurs noms posé à sa
    place est RETIRÉ (le dossier est à root) puis le verrou est recréé : jamais de création root à un chemin choisi."""
    for _essai in range(3):
        if not O_NOFOLLOW and os.path.islink(chemin):   # hors Linux (essais) : pas d'O_NOFOLLOW, lien retiré AVANT
            os.unlink(chemin)
        try:
            fd = os.open(chemin, os.O_RDWR | os.O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0o600)
        except OSError as e:
            if e.errno not in (40, 6, 31, 22):   # ELOOP (lien), ENXIO (tube), EMLINK, EINVAL
                raise
            fd = None
        if fd is not None:
            st = os.fstat(fd)
            if stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and not (not O_NOFOLLOW and os.path.islink(chemin)):
                return os.fdopen(fd, "a")
            os.close(fd)
        try:
            os.unlink(chemin)
        except FileNotFoundError:
            pass
    raise OSError(1, "verrou impossible (lien ou fichier étranger remis sans cesse)", chemin)


# X-M2 (vérification de 1c4adb8, 17/12) : un verrou tenu sans fin (service compromis qui ouvre le fichier en lecture et
# pose flock) figeait l'agent et le service d'actions SANS alerte (l'alerte elle-même prend ce verrou). Attente BORNÉE :
# essais non bloquants pendant VERROU_ATTENTE_S, puis alerte critique écrite SANS le verrou (ajout d'une ligne) et
# OSError « verrou global indisponible » : une panne visible au lieu d'un gel.
VERROU_ATTENTE_S = 120
_verrou_alerte = {"t": 0.0}


def _alerte_verrou_bloque(attente):
    maintenant = time.time()
    print(f"verrou global {VERROU} tenu plus de {int(attente)} s : opération abandonnée", file=sys.stderr, flush=True)
    if maintenant - _verrou_alerte["t"] < 600:
        return
    _verrou_alerte["t"] = maintenant
    params = {"attente": str(int(attente))}
    ev = {"t": time.strftime("%Y-%m-%dT%H:%M:%S"), "ts": maintenant, "gravite": "critique", "type": "systeme",
          "machine": "box", "cle": "msg.verrou_global_bloque", "params": params, "auteur": "box",
          "texte": texte_fr("msg.verrou_global_bloque", params)}
    try:   # une seule ligne en mode ajout, SANS le verrou (il est justement tenu)
        with os.fdopen(_ouvrir_prive(EVTS_SERVICE or EVTS, os.O_WRONLY | os.O_APPEND | os.O_CREAT), "a",
                       encoding="utf-8") as f:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")
    except OSError:
        pass
    # Y-B1 (vérification de 30a9359) : VRAIE alerte par le canal normal (courriel / téléphone), pas seulement une ligne
    # de journal. prevenir() ne prend jamais le verrou global (registre des alertes : son propre verrou, borné).
    try:
        prevenir(texte_fr("msg.verrou_global_bloque", params), texte_fr("msg.verrou_global_bloque", params),
                 gravite="critique", cle="msg.verrou_global_bloque", params=params)
    except Exception:
        pass


class Verrou:
    """Verrou GLOBAL (flock sur /var/lib/ianpf/.verrou) partagé par tous les services.
    Réentrant dans un même fil (audit résilience RES-5 : charger_etat() journalise une alerte alors que l'appelant
    tient déjà le verrou ; un second flock dans le même processus se bloquerait lui-même).
    X-M2 : attente bornée (VERROU_ATTENTE_S), puis alerte critique et OSError."""
    def __enter__(self):
        n = getattr(_verrou_local, "n", 0)
        if n == 0:
            os.makedirs(os.path.dirname(VERROU), exist_ok=True)
            f = _ouvrir_verrou(VERROU)
            if fcntl:
                # Y-B1 (vérification de 30a9359) : juste après un abandon, les prises suivantes du même processus
                # n'attendent que 2 s (une opération en plusieurs étapes ne bloque plus 120 s par étape)
                attente = 2 if time.time() < _verrou_alerte.get("indispo", 0) else VERROU_ATTENTE_S
                fin = time.monotonic() + attente
                while True:
                    try:
                        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        if time.monotonic() >= fin:
                            f.close()
                            _verrou_alerte["indispo"] = time.time() + 30
                            _alerte_verrou_bloque(attente)
                            raise OSError(11, "verrou global indisponible (tenu plus de %d s)" % attente,
                                          VERROU)
                        time.sleep(0.05)
            _verrou_local.f = f
        _verrou_local.n = n + 1
        return self

    def __exit__(self, *a):
        _verrou_local.n -= 1
        if _verrou_local.n == 0:
            f, _verrou_local.f = _verrou_local.f, None
            if fcntl:
                fcntl.flock(f, fcntl.LOCK_UN)
            f.close()


def unite_appelante(pid):
    """Unité systemd IA-N (« ianpf-….service ») qui contient le processus pid, lue dans /proc/<pid>/cgroup ;
    "" si le processus n'est dans aucune (session d'administration root, essais) ; "?" si illisible.
    Audit M2 : les services root SANS rôle d'administration (connecteur portail, catégories, IA…) tournent en uid 0 ;
    SO_PEERCRED seul ne les distingue pas d'un administrateur root. Les sockets root (action.sock, relais de
    l'assistance) les refusent par leur cgroup."""
    try:
        with open(f"/proc/{int(pid)}/cgroup", encoding="ascii", errors="replace") as f:
            brut = f.read(8192)
    except (OSError, ValueError):
        return "" if not os.path.isdir("/proc/self") else "?"
    m = re.search(r"/(ianpf-[A-Za-z0-9@:_.\-]{1,200}\.(?:service|scope))(?:/|$)", brut, re.M)
    return m.group(1) if m else ""


def deja_dans_netns(ns):
    """Vrai si ce processus est DÉJÀ dans l'espace réseau « ns » (NetworkNamespacePath=, setns)."""
    try:
        a, b = os.stat(f"/run/netns/{ns}"), os.stat("/proc/self/ns/net")
        return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)
    except OSError:
        return False


def dans_netns(cmd):
    # Passage 10 (09/12) : un service déjà placé dans l'espace de la box (ianpf-inventaire : NetworkNamespacePath= +
    # setns) passait quand même par « ip netns exec », qui doit monter /sys dans un nouvel espace de montage. Sous
    # SystemCallFilter=@system-service (pas de @mount, durcissement SYS-8) et ProtectKernelTunables, cela échoue :
    # aucune commande ip/bridge/nft n'aboutissait (ports du pont inconnus, ensemble « objets » vu absent). Déjà dans
    # l'espace : commande lancée telle quelle (elle hérite de l'espace réseau du processus).
    c = lire_conf()
    ns = c.get("NETNS")
    if not ns or deja_dans_netns(ns):
        return list(cmd)
    # Passage 11b (10/12) : ianpf-categories, placé dans l'espace de la box mais avec TemporaryFileSystem=/run:ro, ne
    # voit pas /run/netns/<ns> : deja_dans_netns() répondait « non », « ip netns exec » était tué par seccomp (mount,
    # ~5 fois par minute) et la table des voisins IPv6 restait vide. Espace introuvable d'ici = « ip netns exec » ne
    # peut de toute façon pas réussir (ip ouvre ce fichier) : commande telle quelle, dans l'espace du processus.
    if not os.path.exists(f"/run/netns/{ns}"):
        return list(cmd)
    return ["ip", "netns", "exec", ns] + list(cmd)


def nft(*args):
    # Y-B1 (vérification de 30a9359) : borné à 20 s (appelé sous le verrou global : un nft bloqué le tenait sans fin)
    try:
        return subprocess.run(dans_netns(["nft", *args]), capture_output=True, text=True, timeout=20)
    except subprocess.TimeoutExpired as e:
        return subprocess.CompletedProcess(e.cmd, 124, "", "nft : délai de 20 s dépassé")


def ipv4(ip):
    if not RE_IPV4.match(ip or ""):
        return False
    try:
        ipaddress.IPv4Address(ip)
        return True
    except ValueError:
        return False


# Adresse de gestion d'un switch (reçoit un secret SNMP). W-B6 (vérification de 732d921) : jamais une adresse que la
# passerelle enverrait sur Internet. RFC 1918 : toujours. Lien local 169.254/16 et espace partagé 100.64/10 (RFC 3927,
# RFC 6598) : Y-B4 (vérification de 30a9359, 17/12/2026) SEULEMENT si une interface INTERNE de la box porte une adresse
# du même sous-réseau (l'état RÉEL du système, jamais une déclaration restaurable : RESEAUX_INTERNES vient d'une
# sauvegarde). Sans adresse de la box dans cette plage, la requête SNMP suivrait la route par défaut (côté Internet en
# mode routeur, communauté v2c en clair) ; et une adresse de lien local se prend toute seule sur le segment.
# switchs.conf et SWITCH_SNMP ne portent que de l'IPv4 (IPv6 ULA : non concerné).
RESEAUX_SWITCH = tuple(ipaddress.ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
RESEAUX_SWITCH_SOUS_CONDITION = tuple(ipaddress.ip_network(x) for x in ("169.254.0.0/16", "100.64.0.0/10"))
RESEAU_PARTAGE = ipaddress.ip_network("100.64.0.0/10")
_INTERNES_CACHE = {"t": float("-inf"), "v": ()}   # AB (vu en passant, c7475cb) : jamais « vide » au démarrage
RESEAUX_INTERNES_ESSAI = None   # essais seulement (hors Linux) : tuple de réseaux IPv4 « portés par la box »


def _reseaux_internes_fichier():
    return os.path.join(os.path.dirname(ETAT), "reseaux-internes.json")


def _ip_internes():
    """Sous-réseaux IPv4 des interfaces INTERNES vus par « ip -4 -o addr » ; None si la commande échoue (processus
    sans vue du réseau : AF_NETLINK interdit, PrivateNetwork) : jamais confondu avec « aucune interface »."""
    try:
        r = subprocess.run(dans_netns(["ip", "-4", "-o", "addr", "show"]), capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    if r.returncode != 0:
        return None
    v, vu_autre = [], False
    wans = set((routeur() or {}).get("wans") or ())
    for l in (r.stdout or "").splitlines():
        m = re.match(r"\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+/\d+)", l)
        if not m:
            continue
        if m.group(1) != "lo":
            vu_autre = True
        if m.group(1) == "lo" or m.group(1).split("@")[0] in wans:
            continue
        try:
            v.append(ipaddress.ip_interface(m.group(2)).network)
        except ValueError:
            continue
    if not vu_autre:
        return None   # seule la boucle locale : espace réseau privé (PrivateNetwork=yes), pas la vue de la box
    return v


def ecrire_reseaux_internes():
    """Z-M2 (vérification de c287570) : l'agent (root, vue réelle du réseau de la box) écrit les sous-réseaux internes
    dans /var/lib/ianpf/reseaux-internes.json (lisible par les services confinés, écrit à chaque reappliquer) : le
    service du portail et l'application d'une restauration (sans vue du réseau) jugent sur le même relevé."""
    v = _ip_internes()
    if v is None:
        return False
    donnees = json.dumps({"t": int(time.time()), "reseaux": [str(n) for n in v]})
    ecrire_atomique(_reseaux_internes_fichier(), donnees, 0o644)
    return True


RELEVE_INTERNES_MAX_S = 900   # AA-B4 : relevé de l'agent plus vieux que 15 min = ignoré (agent arrêté)


def _reseau_releve_valide(x):
    """AA-B4 : réseau IPv4 de préfixe 8 à 30 seulement (jamais 0.0.0.0/0 ni une adresse seule)."""
    n = ipaddress.ip_network(str(x), strict=False)
    if n.version != 4 or not 8 <= n.prefixlen <= 30:
        raise ValueError("réseau hors bornes : %s" % n)
    return n


def lire_releve_internes(maintenant=None):
    """Relevé écrit par l'agent : tuple de réseaux, ou None (absent, illisible, trop vieux, réseau hors bornes)."""
    maintenant = maintenant or time.time()
    try:
        with open(_reseaux_internes_fichier(), encoding="utf-8") as f:
            d = json.loads(f.read(65536))
        if not (isinstance(d, dict) and isinstance(d.get("reseaux"), list) and _nombre(d.get("t"))):
            return None
        if not -60 <= maintenant - d["t"] <= RELEVE_INTERNES_MAX_S:
            return None
        return tuple(_reseau_releve_valide(x) for x in d["reseaux"][:256])
    except (OSError, ValueError, TypeError):
        return None


def reseaux_interfaces_internes():
    """Sous-réseaux IPv4 portés par une interface INTERNE de la box (jamais une interface Internet du mode routeur,
    jamais la boucle locale). AA-B4 (vérification de 9646e3b) : vue propre (« ip » de ce processus) d'abord ; le relevé
    écrit par l'agent (Z-M2) en REPLI seulement (processus sans vue du réseau), s'il a moins de 15 minutes et ne
    contient que des réseaux de préfixe 8 à 30. None = vue du réseau indisponible (dit comme tel par l'appelant,
    jamais pris pour « aucune interface ») ; 30 s en cache."""
    if RESEAUX_INTERNES_ESSAI is not None:
        return None if RESEAUX_INTERNES_ESSAI == "invisible" else tuple(RESEAUX_INTERNES_ESSAI)
    if time.monotonic() - _INTERNES_CACHE["t"] < 30:
        return _INTERNES_CACHE["v"]
    x = _ip_internes()
    v = tuple(x) if x is not None else lire_releve_internes()
    _INTERNES_CACHE.update(t=time.monotonic(), v=v)
    return v


def switch_sous_condition(a):
    """Vrai si l'adresse (169.254/16, 100.64/10) n'est permise que portée par une interface interne."""
    try:
        ip = ipaddress.IPv4Address(a)
    except ValueError:
        return False
    return any(ip in r for r in RESEAUX_SWITCH_SOUS_CONDITION)


def adresse_switch_permise(a, conf=None):
    if not ipv4(a):
        return False
    ip = ipaddress.IPv4Address(a)
    if any(ip in r for r in RESEAUX_SWITCH):
        return True
    if not any(ip in r for r in RESEAUX_SWITCH_SOUS_CONDITION):
        return False
    for n in reseaux_interfaces_internes() or ():   # vue indisponible : refus (dit par l'appelant, Z-M2)
        if n.version == 4 and ip in n and ip not in (n.network_address, n.broadcast_address) and n.prefixlen < 32:
            return True
    return False


def reseau():
    return ipaddress.ip_network(lire_conf().get("BOX_RESEAU", "192.168.0.0/16"), strict=False)


def routeur():
    """Résumé du MODE ROUTEUR (ianpf_reseau.vue_routeur : ponts, wans, réseaux, adresses de la box),
    ou None en mode pont / reseau.json absent ou invalide. Jamais d'exception (aperçu hors Linux compris)."""
    try:
        import ianpf_reseau
        return ianpf_reseau.vue_routeur()
    except Exception:
        return None


def dans_zones(ip):
    """Adresse d'une zone du mode routeur (toujours faux en mode pont)."""
    try:
        import ianpf_reseau
        return bool(ianpf_reseau.dans_zones(ip))
    except Exception:
        return False


def interne(ip):
    """Réseau local : BOX_RESEAU, VPN et, en MODE ROUTEUR, réseaux des zones (mode pont : inchangé)."""
    if not ipv4(ip):
        return False
    a = ipaddress.ip_address(ip)
    return a in reseau() or a in RESEAU_VPN or dans_zones(ip)


DNS_IPV6 = os.environ.get("IANPF_DNS_IPV6", "/var/lib/ianpf/dns-ipv6.txt")
_dns6 = {"mtime": None, "reseaux": ()}
INTERNES6_FIXES = (ipaddress.ip_network("fe80::/10"), ipaddress.ip_network("fc00::/7"))


def reseaux_internes6():
    """Audit FIL-2 (demande D4) : réseaux IPv6 du réseau local = lien local (fe80::/10), adresses uniques locales
    (fc00::/7) et préfixes relevés sur le pont + RESEAUX_INTERNES6 (/var/lib/ianpf/dns-ipv6.txt, écrit par
    ianpf-unbound-conf ; jamais plus large que /32, comme ianpf_categories.reseaux_dns6)."""
    try:
        mt = os.stat(DNS_IPV6).st_mtime
    except OSError:
        mt = None
    if mt != _dns6["mtime"]:
        nets = []
        try:
            with ouvrir_sans_lien(DNS_IPV6, encoding="ascii", errors="replace") as f:
                lus = f.read(16384).split()[:64]
        except OSError:
            lus = []
        for x in lus:
            try:
                n = ipaddress.IPv6Network(x, strict=False)
            except ValueError:
                continue
            if n.prefixlen >= 32 and not n.is_multicast:
                nets.append(n)
        _dns6.update(mtime=mt, reseaux=tuple(nets))
    return INTERNES6_FIXES + _dns6["reseaux"]


def interne6(ip):
    """Adresse IPv6 du réseau local (FIL-2). Toujours faux pour une IPv4 ou une valeur invalide."""
    try:
        a = ipaddress.IPv6Address(str(ip).split("%")[0])
    except ValueError:
        return False
    return any(a in n for n in reseaux_internes6())


def ensemble_ban(ip):
    """Ensemble nft des bannissements : « bannis » (IPv4) ou « bannis6 » (IPv6, posé par ianpf-pare-feu)."""
    return "bannis6" if ":" in str(ip) else "bannis"


def ip_bannissable(ip):
    """Adresse valide pour un bannissement : IPv4, ou IPv6 GLOBALE (jamais lien local, ULA, multidiffusion…)."""
    if ipv4(ip):
        return True
    try:
        a = ipaddress.IPv6Address(str(ip))
    except ValueError:
        return False
    return a.is_global and not a.is_multicast and a.ipv4_mapped is None


def resolveurs_amont():
    """Résolveurs DNS amont de la box (forward-addr d'Unbound) : jamais bannis (sinon plus de DNS)."""
    out = set()
    try:
        for ligne in open(UNBOUND_CONF, encoding="utf-8"):
            m = re.match(r"\s*forward-addr:\s*([0-9A-Fa-f.:]+)", ligne.split("#", 1)[0])
            if m:
                try:
                    out.add(str(ipaddress.ip_address(m.group(1).split("@")[0])))
                except ValueError:
                    pass
    except OSError:
        pass
    return out


def protegees():
    c = lire_conf()
    v = routeur()   # mode routeur : adresses de la box dans CHAQUE zone (passerelles des machines)
    return ({c.get("BOX_IP", ""), c.get("PASSERELLE", "")} | set(c.get("LISTE_BLANCHE", "").split())
            | set(c.get("DNS_INTERNES", "").split()) | resolveurs_amont()
            | {str(a) for a in ((v or {}).get("box") or [])}) - {""}


def ips_conf(cle, c=None):
    """Adresses IPv4 d'un réglage « séparées par des espaces » (valeurs invalides ignorées)."""
    c = c or lire_conf()
    return {x for x in str(c.get(cle, "")).split() if ipv4(x)}


ADMINS_RECENTS = os.environ.get("IANPF_ADMINS_RECENTS", "/var/lib/ianpf/admin-adresses.json")


def admins_recents(jours=30):
    """Adresses d'où l'administrateur s'est connecté à l'interface ces 30 derniers jours (écrites par ianpf-action à
    chaque connexion réussie, root 0600). Audit M4 : même si POSTES_ADMIN est vide, une IA n'isole jamais le poste de
    l'administrateur (il garderait « Suspendre » et « Annuler »)."""
    try:
        with ouvrir_sans_lien(ADMINS_RECENTS, encoding="utf-8") as f:
            v = json.load(f)
    except (OSError, ValueError):
        return set()
    t = time.time()
    if not isinstance(v, dict):
        return set()
    out = set()
    for k, x in v.items():
        ts = x.get("ts") if isinstance(x, dict) else x
        if ipv4(k) and _nombre(ts) and t - ts < jours * 86400:
            out.add(k)
    return out


def _admins_recents_mac(jours=30):
    """VPN-17 : {ip: mac} des connexions administrateur récentes enregistrées AVEC l'adresse matérielle
    (forme {ip: {"ts": …, "mac": …}} écrite par ianpf-action) ; l'ancienne forme {ip: ts} n'y figure pas."""
    try:
        with ouvrir_sans_lien(ADMINS_RECENTS, encoding="utf-8") as f:
            v = json.load(f)
    except (OSError, ValueError):
        return {}
    t = time.time()
    return {k: str(x["mac"]).lower() for k, x in (v.items() if isinstance(v, dict) else [])
            if ipv4(k) and isinstance(x, dict) and _nombre(x.get("ts")) and t - x["ts"] < jours * 86400
            and RE_MAC.match(str(x.get("mac", "")).lower())}


def postes_admin_mac(c=None):
    """VPN-17 : couples « ip=mac » du réglage POSTES_ADMIN_MAC -> {ip: mac} (valeurs invalides ignorées)."""
    c = c or lire_conf()
    out = {}
    for x in str(c.get("POSTES_ADMIN_MAC", "")).split():
        ip, _, mac = x.partition("=")
        if ipv4(ip) and RE_MAC.match(mac.lower()):
            out[ip] = mac.lower()
    return out


def mac_actuelle(ip, sonder=True):
    """Adresse matérielle VUE maintenant pour ip : ARP de la box, sinon liaison apprise sur le trafic (src_lien) si
    elle est unique. "" si inconnue. sonder=False : table ARP telle quelle, SANS ping (nom_machine : un message ne
    doit jamais attendre une machine, surtout une machine qu'on vient d'isoler et qui ne répond plus)."""
    m = (mac_de(ip, sonder) or "").lower()
    if m:
        return m
    try:
        lien = {mm for i, mm, _p in tables_l2().get("liens", []) if i == ip}
    except Exception:
        return ""
    return next(iter(lien)) if len(lien) == 1 else ""


def postes_admin_exemptes(c=None):
    """VPN-17 : postes administrateur exemptés des actions d'une IA. Une adresse liée à une adresse matérielle
    (POSTES_ADMIN_MAC ou connexion récente enregistrée avec sa MAC) n'est exemptée que si la machine qui a CETTE
    adresse a aussi CETTE adresse matérielle (sinon un poste qui prend l'IP de l'administrateur serait intouchable).
    Sans couple déclaré : comportement d'avant (adresse seule), pour rester compatible."""
    c = c or lire_conf()
    couples = dict(_admins_recents_mac())
    couples.update(postes_admin_mac(c))
    seules = (ips_conf("POSTES_ADMIN", c) | admins_recents()) - set(couples)
    out = set(seules)
    for ip, mac in couples.items():
        if mac_actuelle(ip) == mac:
            out.add(ip)
    return out


def protegees_ia(c=None):
    """Ce qu'une IA ne peut JAMAIS isoler ni bloquer, en plus de protegees() (pare-feu, passerelle, DNS,
    résolveurs, liste blanche) : postes administrateur, serveurs déclarés critiques, serveur de mail,
    serveurs DHCP, enregistreurs vidéo. Renvoie {adresse: raison}."""
    c = c or lire_conf()
    out = {ip: "protegee" for ip in protegees()}
    for cle in ("SERVEURS_CRITIQUES", "SERVEUR_MAIL", "SERVEURS_DHCP", "ENREGISTREURS"):
        for ip in ips_conf(cle, c):
            out.setdefault(ip, "serveur_critique")
    for ip in postes_admin_exemptes(c):
        out[ip] = "poste_admin"
    for ip in {c.get("BOX_IP", "")} | {str(a) for a in ((routeur() or {}).get("box") or [])}:
        if ip:
            out[ip] = "pc_parefeu"
    if c.get("PASSERELLE"):
        out[c["PASSERELLE"]] = "passerelle"
    for ip in set(c.get("DNS_INTERNES", "").split()) | resolveurs_amont():
        out[ip] = "dns"
    return out


def domaines_proteges_ia(c=None):
    c = c or lire_conf()
    out = set(DOMAINES_PROTEGES) | {d.lower().strip(".") for d in str(c.get("DOMAINES_PROTEGES", "")).split()}
    if c.get("DOMAINE_MAIL"):
        out.add(c["DOMAINE_MAIL"].lower().strip("."))
    try:   # l'hôte du fournisseur d'IA choisi (sinon l'IA pourrait se couper elle-même… ou couper son contrôle)
        h = re.match(r"https?://([^/:\]]+)", json.load(open(IA_JSON, encoding="utf-8")).get("adresse", ""))
        if h and not ipv4(h.group(1)):
            out.add(h.group(1).lower())
    except (OSError, ValueError, AttributeError):
        pass
    return {d for d in out if d}


def refus_ia(action, cible, c=None):
    """GARDE-FOU DUR : "" si une IA peut faire « action » sur « cible », sinon le code du refus.
    Appelé par isoler(), bannir() et bloquer_domaine() pour TOUT auteur « ia… » (assistant, MCP, autodéfense),
    quelle que soit la réponse du modèle. Codes : interdite, suspendue, invalide, protegee, passerelle,
    pc_parefeu, dns, serveur_critique, poste_admin, domaine_protege."""
    if action not in ACTIONS_IA:
        return "interdite"
    if autodefense_suspendue():
        return "suspendue"
    c = c or lire_conf()
    cible = str(cible or "").strip().lower()
    if action == "isoler":
        if not interne(cible):
            return "invalide"
        return protegees_ia(c).get(cible, "")
    if action == "bloquer_ip":
        if not ipv4(cible) or interne(cible) or any(ipaddress.ip_address(cible) in n for n in PRIVEES):
            return "invalide"
        return protegees_ia(c).get(cible, "")
    # bloquer_domaine
    if not RE_DOMAINE.match(cible) or cible.endswith((".arpa", ".local", ".lan", ".internal", ".localhost")):
        return "invalide"
    morceaux = cible.split(".")
    if len(morceaux) == 2 and morceaux[0] in SUFFIXES_PUBLICS:
        return "invalide"                  # « co.uk », « gouv.fr », « gob.es » : un suffixe public entier
    if len(morceaux) == 3 and morceaux[1] in SUFFIXES_PUBLICS and len(morceaux[2]) == 2:
        pass                               # « exemple.co.uk » : un vrai domaine sous un suffixe public
    for h in HEBERGEURS_PARTAGES:          # audit M5 : jamais un hébergement partagé entier (ni un parent)
        if cible == h or h.endswith("." + cible):
            return "hebergeur_partage"
    for d in domaines_proteges_ia(c):
        if cible == d or cible.endswith("." + d) or d.endswith("." + cible):
            return "domaine_protege"
    return ""


def autodefense_conf():
    """État de l'autodéfense : {"actif": bool, ...} (fichier root, en lecture seule pour le service ianpf-ia)."""
    try:
        d = json.load(open(os.path.join(AUTODEFENSE_DIR, "conf.json"), encoding="utf-8"))
        return d if isinstance(d, dict) else {"actif": False}
    except (OSError, ValueError):
        return {"actif": False}


def autodefense_suspendue():
    """Interrupteur humain PRIORITAIRE : le fichier « suspendue » coupe toute action d'une IA, tout de suite."""
    return os.path.exists(os.path.join(AUTODEFENSE_DIR, "suspendue"))


def autodefense_active():
    return autodefense_conf().get("actif") is True and not autodefense_suspendue()


def _ecrire_autodefense(nom, v):
    os.makedirs(AUTODEFENSE_DIR, mode=0o700, exist_ok=True)
    ecrire_atomique(os.path.join(AUTODEFENSE_DIR, nom), json.dumps(v, ensure_ascii=False))   # RES-5


def autodefense_regler(actif, auteur="administrateur"):
    """Active / désactive l'autodéfense (le service d'actions exige le code pour ACTIVER)."""
    _ecrire_autodefense("conf.json", {"actif": bool(actif), "depuis": time.strftime("%Y-%m-%d %H:%M:%S"), "par": auteur})
    evenement("important", "ia", "box", "msg.autodefense_active" if actif else "msg.autodefense_desactivee", auteur=auteur)


def suspendre_ia(auteur="administrateur"):
    """« Suspendre l'autodéfense » : à partir de cet instant, toute action d'une IA est refusée ici."""
    _ecrire_autodefense("suspendue", {"t": time.strftime("%Y-%m-%d %H:%M:%S"), "par": auteur})
    evenement("critique", "ia", "box", "msg.autodefense_suspendue", auteur=auteur)


def reprendre_ia(auteur="administrateur"):
    try:
        os.remove(os.path.join(AUTODEFENSE_DIR, "suspendue"))
    except FileNotFoundError:
        pass
    evenement("important", "ia", "box", "msg.autodefense_reprise", auteur=auteur)


def compteurs_ia(etat=None, maintenant=None):
    """Isolements et blocages décidés par une IA dans les fenêtres des plafonds."""
    etat = etat or charger_etat()
    maintenant = maintenant or time.time()
    hist = [h for h in etat.get("historique", []) if str(h.get("auteur", "")).startswith("ia")]
    bans = [t for t in etat.get("bans_ia", []) if isinstance(t, (int, float))]
    return {"isolements_heure": sum(1 for h in hist if h["ts"] > maintenant - PLAFOND_IA_AUTO[0][1]),
            "isolements_jour": sum(1 for h in hist if h["ts"] > maintenant - PLAFOND_IA_AUTO[1][1]),
            "blocages_heure": sum(1 for t in bans if t > maintenant - PLAFOND_BAN_IA[1]),
            "max_isolements_heure": PLAFOND_IA_AUTO[0][0], "max_isolements_jour": PLAFOND_IA_AUTO[1][0],
            "max_blocages_heure": PLAFOND_BAN_IA[0]}


# P14B-IA (10/12/2026) : 342 refus de l'IA en 3 min au banc (AU12) noyaient le journal de l'administrateur ET
# chassaient les vraies preuves de la fenêtre lue par l'IA. Refus IDENTIQUES (action, motif, cible) : une ligne par
# fenêtre REFUS_IA_S, les suivants comptés (résumé « N évènements identiques regroupés ») ; au-delà de
# REFUS_IA_CIBLES cibles différentes pour une même (action, motif) dans la fenêtre, les suivantes sont comptées sous
# une seule ligne « plusieurs cibles ». Un refus d'une NOUVELLE sorte (action ou motif) est écrit tout de suite.
REFUS_IA_S = 300
REFUS_IA_CIBLES = 10
_refus_ia_vus = {}        # (action, motif) -> [début de fenêtre, {cibles écrites}]


def _refus_ia_trace(action, cible, code, auteur, raison=""):
    cible = str(cible)[:64]
    t = time.time()
    with _ev_verrou:
        if len(_refus_ia_vus) > 256:
            _refus_ia_vus.clear()
        v = _refus_ia_vus.get((action, code))
        if v is None or t - v[0] >= REFUS_IA_S:
            v = _refus_ia_vus[(action, code)] = [t, set()]
        if cible in v[1] or len(v[1]) < REFUS_IA_CIBLES:
            v[1].add(cible)
            machine, cle_reg = cible or "box", ("ia_refus", action, code, cible)
        else:
            machine, cible, cle_reg = "box", "plusieurs", ("ia_refus", action, code, "*")
    evenement("important", "ia", machine, "msg.ia_auto_refus", auteur=auteur, _regrouper=REFUS_IA_S,
              _cle_regroupement=cle_reg, action=action, cible=cible, motif=code, raison=str(raison)[:200])


class EtatIllisible(OSError):
    """Audit résilience RES-5 : état ET copie de secours illisibles. Arrêt FERMÉ : on n'écrit JAMAIS un état vide
    par-dessus (les quarantaines et bannissements en place dans le pare-feu sont gardés tels quels)."""


_CHAMPS_ETAT = (("isolees", dict), ("bannies", dict), ("historique", list), ("domaines", dict), ("bans_ia", list))
_EN_ATTENTE = {}          # isolements posés dans le pare-feu mais pas encore ENREGISTRÉS (écriture impossible) : ip -> fiche
_HORS_FICHIER = set()     # AA-M3 : adresses de _EN_ATTENTE que le fichier d'attente n'a PAS pu recevoir (mémoire seule)
ATTENTE_LECTURE_MAX = 1 << 20
LIBERATION_GARDEE_S = 86400   # AA-M3 : une ligne « libere » survit aux purges 24 h (mémoire seule d'un autre processus)
RESTE_PURGE_AGE_S = 60        # AB-B1 : un reste « .purge-<pid> » plus vieux qu'une minute est mort (numéro repris ou non)


# Z-M1 (vérification de c287570) : les isolements en attente sont AUSSI déposés dans un fichier (ajout sans verrou),
# relu par tout charger_etat() (agent, rechargement du pare-feu, autre processus) : un processus qui se termine ou un
# rechargement ne lève jamais un isolement posé mais pas encore enregistré. Une libération y est notée de même.
def _attente_fichier():
    return os.path.join(os.path.dirname(ETAT), "isolements-attente.jsonl")


def _attente_noter(ip, fiche=None, t=None):
    """Ajout d'une ligne (fiche ou libération), durable (fsync : AA-B3). Rend True si la ligne est sur le disque."""
    try:
        fd = _ouvrir_prive(_attente_fichier(), os.O_WRONLY | os.O_APPEND | os.O_CREAT)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(json.dumps({"ip": ip, "fiche": fiche} if fiche is not None
                               else {"ip": ip, "libere": True, "t": t or time.time()}, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())
        return True
    except (OSError, TypeError, ValueError) as x:
        print("isolement en attente non déposé :", x, file=sys.stderr, flush=True)
        return False


def _attente_noter_lignes(lignes):
    """AB-B1 : plusieurs lignes ajoutées en UNE écriture durable (une ouverture, un fsync)."""
    try:
        fd = _ouvrir_prive(_attente_fichier(), os.O_WRONLY | os.O_APPEND | os.O_CREAT)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write("".join(json.dumps(x, ensure_ascii=False) + "\n" for x in lignes))
            f.flush()
            os.fsync(f.fileno())
        return True
    except (OSError, TypeError, ValueError) as x:
        print("isolements en attente non réécrits :", x, file=sys.stderr, flush=True)
        return False


def _fiche_attente(v, maintenant=None):
    """AA-B3 : une fiche en attente est validée comme une entrée de « isolees » (types sûrs pour reappliquer())."""
    if not isinstance(v, dict):
        return None
    v = dict(v)
    maintenant = maintenant or time.time()
    if not (v.get("jusqu") in (None, 0) or _nombre(v.get("jusqu"))):
        v["jusqu"] = 0
    if not _nombre(v.get("ts", 0)):
        v["ts"] = maintenant
    for k in ("mac", "port", "raison", "auteur", "type", "cle", "force", "depuis"):
        if k in v and not isinstance(v[k], str):
            v.pop(k)
    if "ips_liees" in v and not (isinstance(v["ips_liees"], list) and all(isinstance(x, str) for x in v["ips_liees"])):
        v["ips_liees"] = []
    if "params" in v and not isinstance(v["params"], dict):
        v["params"] = {}
    if "_hist" in v and not (isinstance(v["_hist"], dict) and _nombre(v["_hist"].get("ts"))):
        v.pop("_hist")
    elif "_hist" in v:   # AB-B1 : entrée d'historique gardée avec la fiche, types sûrs seulement
        v["_hist"] = {k: x for k, x in v["_hist"].items() if k in ("ts", "auteur", "ip", "force", "mac", "non_approuve")
                      and isinstance(x, (str, int, float, bool))}
    return v


def _attente_lignes(chemin):
    """Lignes du fichier : les DERNIÈRES (AA-B3 : au-delà de ATTENTE_LECTURE_MAX, les plus récentes comptent)."""
    with open(chemin, "rb") as f:
        f.seek(0, os.SEEK_END)
        taille = f.tell()
        f.seek(max(0, taille - ATTENTE_LECTURE_MAX))
        brut = f.read(ATTENTE_LECTURE_MAX)
    lignes = brut.decode("utf-8", "replace").splitlines()
    return lignes[1:] if taille > ATTENTE_LECTURE_MAX else lignes


def _mtime_ou_zero(p):
    try:
        return os.lstat(p).st_mtime
    except OSError:
        return 0


def _attente_lire(chemin=None, liberations=None, sure=None):
    """Isolements en attente du fichier : {ip: fiche} (une libération notée après annule). Sans chemin : AUSSI les
    restes d'une purge interrompue (« .purge-<pid> », AA-B3), lus AVANT le fichier courant (plus récent).
    liberations (dictionnaire) : reçoit {ip: heure de la dernière libération notée} (AA-M3).
    sure (dictionnaire) : AB-B1, reçoit {"sure": False} si un fichier existant n'a PAS pu être lu (absent = vide, sûr)."""
    out = {}
    if chemin:
        fichiers = [chemin]
    else:
        f0 = _attente_fichier()
        try:
            d, b = os.path.split(f0)
            restes = [os.path.join(d, n) for n in os.listdir(d or ".") if n.startswith(b + ".purge-")]
            restes.sort(key=lambda p: (_mtime_ou_zero(p), p))   # AC-B7 : du plus ancien au plus récent
        except OSError:
            restes = []
        fichiers = restes + [f0]
    for chemin_ in fichiers:
        try:
            lignes = _attente_lignes(chemin_)
        except FileNotFoundError:
            continue
        except OSError:
            if sure is not None:
                sure["sure"] = False
            continue
        for l in lignes:
            try:
                x = json.loads(l)
            except ValueError:
                continue
            if not isinstance(x, dict) or not ipv4(str(x.get("ip", ""))):
                continue
            if x.get("libere"):
                out.pop(x["ip"], None)
                if liberations is not None:
                    liberations[x["ip"]] = max(liberations.get(x["ip"], 0), x["t"] if _nombre(x.get("t")) else 0)
            else:
                v = _fiche_attente(x.get("fiche"))
                if v is not None:
                    out[x["ip"]] = v
    return out


def _attente_liberer(ip):
    """Libération ou échéance : l'adresse n'est plus en attente (mémoire ET fichier)."""
    _EN_ATTENTE.pop(ip, None)
    _HORS_FICHIER.discard(ip)
    # AA-M3 (vérification de 9646e3b) : la libération est TOUJOURS notée (heure comprise) : un autre processus qui
    # garde cet isolement en mémoire le lâche à son prochain charger_etat(), même si le fichier ne l'a jamais reçu
    _attente_noter(ip)
_alertes_etat = {}        # clé -> dernier envoi (une alerte par heure et par processus)


def _nombre(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def _valider_etat(e, maintenant=None):
    """Structure de etat.json vérifiée entrée par entrée (RES-5 : une entrée mal formée faisait planter reappliquer()
    et l'agent en boucle). Renvoie (état, nombre d'entrées corrigées) ou (None, 0) si ce n'est pas un état.
    Dans le doute, on reste FERMÉ : un isolement à l'échéance illisible devient sans échéance (libéré par un humain),
    un bannissement ou un blocage de domaine à l'échéance illisible est gardé 1 h."""
    if not isinstance(e, dict):
        return None, 0
    maintenant = maintenant or time.time()
    for k, t in _CHAMPS_ETAT:
        if e.get(k) is None:
            e[k] = t()
        elif not isinstance(e[k], t):
            return None, 0
    n = 0
    for ip in list(e["isolees"]):
        v = e["isolees"][ip]
        if not isinstance(v, dict):
            e["isolees"][ip] = v = {"raison": "entrée d'état mal formée (gardée isolée)", "auteur": "box", "ts": maintenant}
            n += 1
        if not (v.get("jusqu") in (None, 0) or _nombre(v.get("jusqu"))):
            v["jusqu"] = 0; n += 1
        if not _nombre(v.get("ts", 0)):
            v["ts"] = maintenant; n += 1
    for groupe in ("bannies", "domaines"):
        for k in list(e[groupe]):
            v = e[groupe][k]
            if not isinstance(v, dict):
                e[groupe].pop(k); n += 1; continue
            if not _nombre(v.get("jusqu")):
                v["jusqu"] = maintenant + 3600; n += 1
            if not _nombre(v.get("ts", 0)):
                v["ts"] = maintenant; n += 1
    hist = [h for h in e["historique"] if isinstance(h, dict) and _nombre(h.get("ts"))]
    n += len(e["historique"]) - len(hist)
    for h in hist:
        h.setdefault("auteur", "?")
    e["historique"] = hist
    bans = [t for t in e["bans_ia"] if _nombre(t)]
    n += len(e["bans_ia"]) - len(bans)
    e["bans_ia"] = bans
    return e, n


def _lire_etat_fichier(chemin):
    with ouvrir_sans_lien(chemin, encoding="utf-8") as f:
        return _valider_etat(json.load(f))


def _signaler_etat(cle, **params):
    """Alerte critique sur l'état (au plus 1 par heure et par processus). Jamais d'exception (disque plein…)."""
    print(f"[critique] état de la box : {cle} {params}", file=sys.stderr, flush=True)
    if time.time() - _alertes_etat.get(cle, 0) < 3600:
        return
    _alertes_etat[cle] = time.time()
    try:
        ev = evenement("critique", "pare-feu", "box", cle, auteur="box", **params)
        prevenir("état de la box : " + ("RESTAURÉ depuis la copie de secours" if cle == "msg.etat_restaure"
                                         else "ILLISIBLE, blocages gardés"), ev["texte"])
    except Exception as x:
        print("alerte d'état non journalisée :", x, file=sys.stderr, flush=True)


def _garder_illisible(chemin):
    """Copie (une seule, la PREMIÈRE) d'un fichier d'état abîmé, pour l'analyse : jamais écrasée ensuite."""
    dest = chemin + ".illisible"
    try:
        if os.path.exists(chemin) and not os.path.exists(dest):
            with ouvrir_sans_lien(chemin, "rb") as s:
                ecrire_atomique(dest, s.read(50_000_000))
    except OSError:
        pass


def charger_etat():
    """État de la box (isolements, bannissements, domaines bloqués…). Audit résilience RES-5 :
    - absent ET sans copie de secours : premier démarrage, état vide (normal) ;
    - illisible, tronqué, mal formé ou absent alors qu'une copie existe : on reprend la COPIE de la dernière version
      valide (etat.json.secours) + alerte critique ;
    - copie illisible aussi : état vide marqué « _illisible » + alerte critique ; sauver_etat() refusera de l'écrire
      (arrêt FERMÉ : les quarantaines posées dans le pare-feu restent, rien n'est levé)."""
    secours = ETAT + ".secours"
    try:
        e, n = _lire_etat_fichier(ETAT)
        motif = "structure invalide" if e is None else ""
    except FileNotFoundError:
        if not os.path.exists(secours):
            e, n = _valider_etat({})
            motif = ""
        else:
            e, n, motif = None, 0, "fichier absent"
    except (OSError, ValueError) as x:
        e, n, motif = None, 0, f"{type(x).__name__}"
    if e is None:
        try:
            e, n = _lire_etat_fichier(secours)
        except (OSError, ValueError):
            e, n = None, 0
        if e is not None:
            _garder_illisible(ETAT)
            _signaler_etat("msg.etat_restaure", motif=motif)
        else:
            _garder_illisible(ETAT)
            _signaler_etat("msg.etat_illisible", motif=motif)
            e, _n = _valider_etat({})
            e["_illisible"] = True
            n = 0
    if n:
        _signaler_etat("msg.etat_entrees_corrigees", n=n)
    if not e.get("_illisible"):
        # isolements posés mais pas encore enregistrés (RES-4), de ce processus ET des autres (Z-M1 : fichier).
        # AA-M3 (vérification de 9646e3b) : la mémoire du processus n'est réinjectée QUE si le fichier la confirme
        # encore (sinon un AUTRE processus l'a enregistrée ou LIBÉRÉE : elle sort de la mémoire) ; seule une fiche que
        # le fichier n'a jamais pu recevoir reste en mémoire seule.
        libres, sure = {}, {"sure": True}
        fichier = _attente_lire(liberations=libres, sure=sure)

        def liberee(ip, fiche):   # AB-B1 : libérée APRÈS la pose (mémoire OU fiche lue, quel que soit l'ordre des restes)
            fiche = fiche if isinstance(fiche, dict) else {}
            return ip in libres and libres[ip] >= (fiche.get("ts") if _nombre(fiche.get("ts")) else 0)
        for ip in list(_EN_ATTENTE):
            # AB-B1 : la mémoire n'est lâchée faute de confirmation QUE si la lecture du fichier est sûre (illisible =
            # inconnu : la fiche reste en mémoire, dernier recours)
            if (ip not in fichier and ip not in _HORS_FICHIER and sure["sure"]) or liberee(ip, _EN_ATTENTE[ip]):
                _EN_ATTENTE.pop(ip, None)     # enregistrée, ou LIBÉRÉE par un autre processus après la pose
                _HORS_FICHIER.discard(ip)
        memoire = [(ip, _EN_ATTENTE[ip]) for ip in _EN_ATTENTE if ip in _HORS_FICHIER or ip not in fichier]
        for ip, v in list(fichier.items()) + memoire:
            if liberee(ip, v):
                continue
            v = _fiche_attente(v)
            if v is None:
                continue
            h = v.pop("_hist", None)
            e["isolees"].setdefault(ip, v)
            # AA-B3 / AB-B1 : l'entrée d'historique (plafond des isolements automatiques) suit la fiche en attente
            if isinstance(h, dict) and _nombre(h.get("ts")) and not any(
                    isinstance(x, dict) and x.get("ts") == h["ts"] and x.get("ip") == ip for x in e["historique"]):
                e["historique"].append(dict(h, ip=ip))
    return e


def _ouvrir_prive(chemin, drapeaux):
    """Fichier d'état ou journal de la box : 0600 (audit B4 : adresses, noms de machines, requêtes DNS — RGPD art. 5
    et 32), jamais à travers un lien ; un fichier existant trop ouvert est resserré."""
    fd = os.open(chemin, drapeaux | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        if hasattr(os, "fchmod") and os.fstat(fd).st_mode & 0o077:
            os.fchmod(fd, 0o600)
    except OSError:
        pass
    return fd


def _attente_purger(ecrits):
    """Fichier d'attente : les adresses enregistrées en sortent ; les autres y restent (renommage atomique, puis
    réécriture des restantes : un ajout concurrent pendant la purge n'est jamais perdu)."""
    f = _attente_fichier()
    d, b = os.path.split(f)
    # AA-B3 : restes d'une purge INTERROMPUE (processus mort) repris ici, puis retirés (sinon relus pour toujours)
    # AB-B1 : un reste est MORT si son processus l'est, OU s'il a plus d'une minute (un numéro de processus repris
    # après une coupure par un programme qui dure ne le garde plus indéfiniment) ; une purge vivante touche son reste
    # AC-B7 (vérification de a68fa54) : nom UNIQUE par purge (« .purge-<pid>-<n> ») : le reste d'une purge abandonnée
    # de CE processus n'est plus écrasé par la suivante ; il est repris comme les autres (jamais en cours : une purge à
    # la fois par processus, sous le verrou)
    morts = []
    try:
        for n in os.listdir(d or "."):
            m = re.fullmatch(re.escape(b) + r"\.purge-(\d+)(?:-\d+)?", n)
            if not m:
                continue
            p = os.path.join(d, n)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            vieux = time.time() - st.st_mtime > RESTE_PURGE_AGE_S
            if int(m.group(1)) == os.getpid() or vieux or not _processus_vivant(int(m.group(1))):
                morts.append((st.st_mtime, p))
    except OSError:
        pass
    morts = [p for _t, p in sorted(morts)]     # AC-B7 : restes du plus ancien au plus récent
    if not os.path.exists(f) and not morts:
        return
    tmp = f + ".purge-%d-%d" % (os.getpid(), time.time_ns())
    try:
        os.replace(f, tmp)
        try:
            os.utime(tmp)          # AB-B1 : reste d'une purge VIVANTE = récent (jamais pris pour mort par un autre)
        except OSError:
            pass
    except FileNotFoundError:
        tmp = None
    except OSError:
        return
    lu, libres, sure = {}, {}, {"sure": True}
    for chemin in morts + ([tmp] if tmp else []):   # ordre : restes anciens, puis le fichier courant
        libres_k = {}
        fiches_k = _attente_lire(chemin, libres_k, sure)
        # AC-B7 : une libération du FICHIER COURANT (le plus récent) annule les fiches des restes par l'ORDRE ;
        # entre restes (ordre incertain), par l'heure. Appliquée AVANT les fiches de ce fichier (l'ordre interne au
        # fichier est déjà fait à la lecture : une fiche posée après la libération y reste)
        for ip, t in libres_k.items():
            if ip in lu and (chemin == tmp or (_nombre(lu[ip].get("ts")) and t >= lu[ip]["ts"])):
                lu.pop(ip, None)
            libres[ip] = max(libres.get(ip, 0), t)
        for ip, v in fiches_k.items():
            lu[ip] = v
    if not sure["sure"]:
        return                     # AB-B1 : un reste illisible n'est jamais retiré (relu à la purge suivante)
    restantes = {ip: v for ip, v in lu.items() if ip not in ecrits}
    # AA-M3 : les libérations récentes restent notées (un autre processus peut garder l'isolement en mémoire seule)
    lignes = [{"ip": ip, "fiche": v} for ip, v in restantes.items()]
    lignes += [{"ip": ip, "libere": True, "t": t} for ip, t in libres.items()
               if time.time() - t < LIBERATION_GARDEE_S and ip not in restantes]
    # AB-B1 : UNE ouverture et UN fsync pour toute la réécriture (avant : une ouverture et un fsync par ligne)
    if lignes and not _attente_noter_lignes(lignes):
        return                     # rien retiré : les restes seront repris à la purge suivante
    for chemin in morts + ([tmp] if tmp else []):
        try:
            os.remove(chemin)
        except OSError:
            pass


def _processus_vivant(pid):
    if os.name == "nt":      # os.kill(pid, 0) TERMINERAIT le processus sous Windows : jamais appelé (essais)
        return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except (OSError, ValueError, OverflowError):
        return True          # pas le droit de le sonder, ou système sans signaux : supposé vivant (rien retiré)
    return True


def sauver_etat(e):
    """Écriture atomique de l'état PUIS de sa copie de secours (RES-5). Refusée (EtatIllisible) pour un état de repli
    vide issu d'un fichier illisible : on n'écrase jamais les quarantaines par du vide."""
    if e.get("_illisible"):
        raise EtatIllisible("état de la box illisible sans copie valide : écriture refusée, blocages en place gardés")
    donnees = json.dumps(e, ensure_ascii=False, indent=1)
    ecrire_atomique(ETAT, donnees)
    # Z-M1 (vérification de c287570) : ne sortent de l'attente QUE les isolements réellement présents dans l'état écrit
    # (un autre fil a pu en poser un après le charger_etat() de l'appelant : il reste en attente)
    ecrits = e.get("isolees") if isinstance(e.get("isolees"), dict) else {}
    for ip in [ip for ip in _EN_ATTENTE if ip in ecrits]:
        _EN_ATTENTE.pop(ip, None)
        _HORS_FICHIER.discard(ip)
    _attente_purger(ecrits)
    try:
        ecrire_atomique(ETAT + ".secours", donnees)
    except OSError as x:       # l'état principal est écrit : la copie sera refaite à la prochaine écriture
        print("copie de secours de l'état non écrite :", x, file=sys.stderr, flush=True)


def reinitialiser_etat_illisible(auteur="administrateur"):
    """Sortie MANUELLE de l'arrêt fermé (service d'actions, après décision de l'administrateur) : le fichier abîmé est
    mis de côté (etat.json.illisible) et un état vide est écrit. Les éléments nftables en place ne sont pas touchés."""
    with Verrou():
        e = charger_etat()
        if not e.get("_illisible"):
            return False
        _garder_illisible(ETAT)
        e.pop("_illisible", None)
        sauver_etat(e)
    evenement("critique", "pare-feu", "box", "msg.etat_reinitialise", auteur=auteur)
    return True


_fr = None
# Textes français des clés ajoutées par l'audit résilience (09/12/2026), utilisés tant que ui/langues/fr.json ne les a
# pas encore : un évènement n'est jamais affiché sous la forme brute « msg.… ».
_TEXTES_DEFAUT = {
    "msg.etat_restaure": "État de la box illisible ({motif}) : dernière copie valide reprise, quarantaines et "
                         "bannissements gardés. Vérifiez le disque du pare-feu.",
    "msg.etat_illisible": "État de la box ILLISIBLE ({motif}) et copie de secours illisible : arrêt FERMÉ, les blocages "
                          "en place sont gardés et rien n'est réécrit. Intervention de l'administrateur nécessaire.",
    "msg.etat_entrees_corrigees": "{n} entrée(s) mal formée(s) dans l'état de la box : corrigées en restant fermé "
                                  "(isolements gardés sans échéance).",
    "msg.etat_reinitialise": "État de la box réinitialisé par l'administrateur après une erreur de lecture.",
    "msg.isolement_non_enregistre": "{ip} : isolement POSÉ dans le pare-feu mais NON ENREGISTRÉ ({erreur}). Il sera "
                                    "enregistré dès que l'écriture redevient possible ; un redémarrage avant cela le "
                                    "perdrait.",
    "msg.evenements_regroupes": "{n} évènement(s) identique(s) regroupé(s) en {minutes} min : {texte}",
    "msg.evenements_plafond": "{n} évènement(s) non écrit(s) en {secondes} s (plus de {max} par {secondes} s, "
                              "{portee}) : inondation du journal.",
    "msg.disque_80": "Disque du pare-feu rempli à {pct} % ({chemin}) : prévoir de la place.",
    "msg.disque_90": "Disque du pare-feu rempli à {pct} % ({chemin}) : à 95 %, les journaux non essentiels seront "
                     "purgés automatiquement.",
    "msg.disque_95": "Disque du pare-feu PLEIN à {pct} % ({chemin}) : filtrage maintenu, journaux non essentiels "
                     "purgés ({actions}) ; maintenant {apres} %.",
    "msg.disque_normal": "Place disque revenue à la normale ({pct} %, {chemin}).",
    "msg.agent_erreur": "Agent anti-rançon : {n} erreur(s) en {minutes} min dans « {capteur} » ({erreur}). La "
                        "détection continue mais une action a pu ne pas être enregistrée.",
    "msg.agent_degrade": "Agent anti-rançon en mode dégradé : {etape} impossible ({erreur}). La détection continue.",
    "msg.agent_arrete": "Agent anti-rançon ARRÊTÉ ou figé ({detail}) : plus aucune machine n'est isolée "
                        "automatiquement.",
    "msg.agent_redemarrages": "Agent anti-rançon redémarré {n} fois en une heure : il tombe en boucle.",
    "msg.inspection_memoire_pleine": "Inspection : plafond mémoire de Suricata atteint ({compteurs}). Les flux "
                                     "concernés sont COUPÉS (jamais passés sans inspection) : machine du pare-feu trop petite "
                                     "pour le trafic, ou attaque par saturation.",
    "msg.regles_absentes": "Règles du pare-feu ABSENTES ({tables}) : relance du pare-feu demandée.",
    "msg.ports_redetectes": "Cartes réseau re-détectées ({detail}) : réglages corrigés. Vérifiez que chaque câble est sur le bon port.",
    "msg.ports_introuvables": "Carte Internet ou PC introuvable ({detail}) : le pare-feu reste fermé. Vérifiez les cartes et les câbles.",
    "msg.inspection_detection_inactive": "Détection d'intrusion INACTIVE ({cause}) : Suricata tourne mais ne détecte "
                                         "plus rien (règles chargées : {regles}). Le trafic passe, sans être analysé.",
    "msg.inspection_antivirus_inactif": "Antivirus du courrier INACTIF ({cause}) : {n} courrier(s) non analysé(s) "
                                        "depuis le début de la panne. Relance automatique tentée sans succès. Que faire : "
                                        "redémarrer la machine du pare-feu ; si l'alerte revient, appeler votre installateur.",
    "msg.antivirus_relance": "Antivirus du courrier arrêté ou muet ({cause}) : relance automatique (une seule tentative).",
    "msg.antivirus_retabli": "Antivirus du courrier de nouveau en service.",
    "msg.debannie": "Bannissement levé depuis {depuis} : l'adresse n'est plus bloquée nulle part "
                    "(décisions CrowdSec supprimées : {decisions} ; liste blanche {grace} : {liste_blanche}).",
    "msg.videur_refuse": "Réglage du videur CrowdSec refusé ({origine}), ancien réglage conservé : {raison}",
    "msg.apres_paquets": "Mise à jour d'un paquet (Suricata ou CrowdSec) : réglages IA-N remis en ordre ({quoi}).",
    "msg.exception_annulee": "Exception de 24 h ANNULÉE depuis {depuis} : une nouvelle attaque depuis cette adresse sera de "
                             "nouveau bannie par le videur.",
    "msg.exception_annulee_echec": "Annulation de l'exception IMPOSSIBLE (CrowdSec injoignable ?) : l'adresse reste en "
                                   "liste blanche jusqu'à l'échéance.",
    "msg.debannie_incomplet": "Levée de bannissement INCOMPLÈTE : l'adresse est encore bloquée ({reste}).",
    "msg.inspection_tables_absentes": "Règles du pare-feu absentes : elles ont été rechargées automatiquement.",
    "msg.inspection_crowdsec_transit": "Blocage CrowdSec du trafic traversant absent : il a été remis en place.",
    "msg.inspection_plantage": "L'inspection (Suricata) s'est arrêtée brutalement : elle a été relancée.",
    "msg.inspection_connexions_pleine": "Table des connexions du pare-feu remplie à 80 % : de nouvelles connexions "
                                        "risquent d'être refusées.",
    "msg.ssh_local_bloque": "Un poste du réseau local est bloqué 15 min pour l'accès de maintenance (trop d'essais "
                            "de connexion).",
    "msg.ssh_admin_jamais_banni": "Blocage levé sur un poste d'administration : ces postes ne sont jamais bannis.",
    "msg.alerte_envoi_echec": "Une alerte n'a pas pu être envoyée par {canal} ({detail}). Vérifiez le réglage des "
                              "alertes.",
    "msg.pf_ports_serveurs":"Calcul des ports permis des postes vers les serveurs impossible : liste par "
                             "défaut recommandée appliquée à la place (jamais « tous les ports »). Vérifiez le réglage "
                             "des serveurs.",
    "msg.horloge_non_synchronisee":"Horloge du pare-feu non synchronisée : les échéances d'isolement et de "
                                    "bannissement ne sont pas levées tant qu'elle ne l'est pas.",
}


def texte_fr(cle, params):
    global _fr
    if _fr is None:
        try:
            _fr = json.load(open(os.path.join(LANGUES, "fr.json"), encoding="utf-8"))
        except (OSError, ValueError):
            _fr = {}
        # textes des modules : langues/<module>/fr.json
        try:
            for mod in sorted(os.listdir(LANGUES)):
                p = os.path.join(LANGUES, mod, "fr.json")
                if os.path.isfile(p):
                    for k, v in json.load(open(p, encoding="utf-8")).items():
                        _fr.setdefault(k, v)
        except (OSError, ValueError):
            pass
    modele = _fr.get(cle) or _TEXTES_DEFAUT.get(cle, cle)
    try:
        return modele.format(**params)
    except (KeyError, IndexError, ValueError):
        return modele


# --- Audit résilience RES-2 : inondation d'évènements -------------------------------------------------------------
# 1) dédoublonnage : une même ligne (type, machine, clé, texte) n'est écrite qu'UNE fois par fenêtre de 5 min, les
#    suivantes sont comptées puis résumées en une ligne « N évènements identiques regroupés » ;
# 2) plafonds par période : au plus 60 lignes par machine et 600 lignes au total par minute et par processus ; au-delà,
#    comptées et résumées (« N évènements non écrits ») ;
# 3) jamais regroupés : actions d'un humain, isolements réels (posés, échoués, levés), état de la box, disque.
REGROUPER_S = 300
PLAFOND_MACHINE = (60, 60)
PLAFOND_TOTAL = (600, 60)
GROUPES_MAX = 20000                  # mémoire bornée (audit RES-6 : clés choisies par le réseau)
JAMAIS_REGROUPES = {"msg.isolee", "msg.isolement_echec", "msg.liberee", "msg.demarrage", "msg.isolement_non_enregistre",
                    "msg.evenements_regroupes", "msg.evenements_plafond", "msg.ia_confirmee", "msg.ia_annulees"}
_ev_verrou = threading.Lock()
_groupes = {}                        # fenêtre (s) -> OrderedDict(clé -> [début, n supprimés, gravité, type, machine, texte])
_plafonds = collections.OrderedDict()   # ("machine", m) / ("total",) -> [début, n supprimés, gravité, type, machine]
_debits = {}                         # ("machine", m) / ("total",) -> deque des horodatages écrits
_journal_max = {"t": 0.0, "octets": 64 << 20}


def _exempt(cle, auteur):
    # décisions et refus d'une IA : trace d'audit complète (transparence, docs/IA-AUTONOME.md), déjà plafonnés à la
    # source (appels au modèle bornés) ; actions d'un humain : idem
    # P14B-IA : sauf les REFUS de l'IA (regroupés par _refus_ia_trace : identiques comptés, jamais perdus)
    if cle == "msg.ia_auto_refus":
        return False
    return (cle in JAMAIS_REGROUPES or str(cle).startswith(("msg.etat_", "msg.disque_", "msg.agent_", "msg.ia_",
                                                            "msg.autodefense_"))
            or auteur in ("administrateur", "admin") or str(auteur).startswith("ia"))


def _resume(gravite, type_, machine, cle, **params):
    p = {k: str(v)[:300] for k, v in params.items()}
    return {"t": time.strftime("%Y-%m-%dT%H:%M:%S"), "ts": time.time(), "gravite": gravite, "type": type_,
            "machine": str(machine)[:64], "cle": cle, "params": p, "auteur": "box", "texte": texte_fr(cle, p)}


def _expirer(maintenant, tout=False):
    """Groupes arrivés au bout de leur fenêtre : lignes de résumé à écrire (appelé sous _ev_verrou)."""
    out = []
    for fen, od in _groupes.items():
        while od:
            k, g = next(iter(od.items()))
            if not tout and maintenant - g[0] < fen and len(od) <= GROUPES_MAX:
                break
            od.popitem(last=False)
            if g[1]:
                out.append(_resume(g[2], g[3], g[4], "msg.evenements_regroupes", n=g[1],
                                   minutes=max(1, round((maintenant - g[0]) / 60)), texte=g[5][:200]))
    while _plafonds:
        k, g = next(iter(_plafonds.items()))
        if not tout and maintenant - g[0] < PLAFOND_TOTAL[1]:
            break
        _plafonds.popitem(last=False)
        if g[1]:
            out.append(_resume(g[2], g[3], g[4], "msg.evenements_plafond", n=g[1], secondes=PLAFOND_TOTAL[1],
                               max=PLAFOND_MACHINE[0] if k[0] == "machine" else PLAFOND_TOTAL[0],
                               portee="cette machine" if k[0] == "machine" else "toutes machines"))
    return out


def _filtrer(ev, regrouper, cle_reg):
    """Vrai si la ligne doit être écrite ; sinon elle est comptée dans son groupe (appelé sous _ev_verrou)."""
    maintenant = ev["ts"]
    od = cle_groupe = None
    if regrouper:
        od = _groupes.setdefault(regrouper, collections.OrderedDict())
        cle_groupe = cle_reg or (ev["type"], ev["machine"], ev["cle"], ev["texte"][:300])
        g = od.get(cle_groupe)
        if g is not None and maintenant - g[0] < regrouper:
            g[1] += 1
            return False
    for k, (n, fen) in ((("machine", ev["machine"]), PLAFOND_MACHINE), (("total",), PLAFOND_TOTAL)):
        q = _debits.get(k)
        if q is None:
            if len(_debits) > GROUPES_MAX:        # machines silencieuses oubliées (mémoire bornée)
                for kk in [kk for kk, qq in _debits.items() if not qq or qq[-1] < maintenant - fen]:
                    _debits.pop(kk, None)
            q = _debits[k] = collections.deque(maxlen=n)
        while q and q[0] < maintenant - fen:
            q.popleft()
        if len(q) >= n:
            p = _plafonds.get(k)
            if p is None:
                p = _plafonds[k] = [maintenant, 0, ev["gravite"], ev["type"], ev["machine"] if k[0] == "machine" else "box"]
            p[1] += 1
            if ev["gravite"] == "critique":
                p[2] = "critique"
            return False
    for k in (("machine", ev["machine"]), ("total",)):
        _debits[k].append(maintenant)
    if od is not None:
        od[cle_groupe] = [maintenant, 0, ev["gravite"], ev["type"], ev["machine"], ev["texte"]]
        od.move_to_end(cle_groupe)
    return True


def _taille_max_journal():
    """Plafond de taille du journal des évènements (RES-1) : JOURNAL_MAX_MO de ianpf.conf, sinon 0,5 % du disque
    borné entre 16 et 256 Mio (mini-PC 64 Go -> 256 Mio ; banc 8 Go -> 40 Mio). Deux fichiers au plus (actuel + .1)."""
    if time.time() - _journal_max["t"] < 60:
        return _journal_max["octets"]
    o = 0
    try:
        o = int(float(lire_conf().get("JOURNAL_MAX_MO", "0") or 0)) << 20
    except ValueError:
        pass
    if o <= 0:
        try:
            st = os.statvfs(os.path.dirname(EVTS))
            o = int(st.f_blocks * st.f_frsize * 0.005)
        except (OSError, AttributeError):
            o = 64 << 20
        o = max(16 << 20, min(256 << 20, o))
    _journal_max.update(t=time.time(), octets=max(1 << 20, o))
    return _journal_max["octets"]


def _ecrire_lignes(evs):
    """Ajoute des lignes au journal sous le verrou global ; rotation par TAILLE (RES-1) : au-delà du plafond, le
    fichier devient evenements.jsonl.1 (l'ancien .1 est effacé). Lève OSError (disque plein…).
    V-M1 : dans le service du portail (EVTS_SERVICE), les lignes vont dans SON fichier (borné à 1 Mio), jamais dans le
    journal de la box (lecture seule pour lui) ; l'agent les y verse après contrôle."""
    if EVTS_SERVICE:
        with Verrou():
            with os.fdopen(_ouvrir_prive(EVTS_SERVICE, os.O_WRONLY | os.O_APPEND | os.O_CREAT), "a", encoding="utf-8") as f:
                if os.fstat(f.fileno()).st_size < EVTS_SERVICE_MAX:
                    f.write("".join(json.dumps(e, ensure_ascii=False) + "\n" for e in evs))
        return
    try:
        with Verrou():
            with os.fdopen(_ouvrir_prive(EVTS, os.O_WRONLY | os.O_APPEND | os.O_CREAT), "a", encoding="utf-8") as f:
                f.write("".join(json.dumps(e, ensure_ascii=False) + "\n" for e in evs))
                f.flush()
                taille = os.fstat(f.fileno()).st_size
            if taille > _taille_max_journal():
                os.replace(EVTS, EVTS + ".1")
    except OSError as x:
        if getattr(x, "errno", None) != 11 or x.filename != VERROU:
            raise
        # Y-B2 (vérification de 30a9359) : verrou global tenu = lignes AJOUTÉES sans lui (ajout atomique en mode
        # O_APPEND, pas de rotation) plutôt que perdues
        with os.fdopen(_ouvrir_prive(EVTS, os.O_WRONLY | os.O_APPEND | os.O_CREAT), "a", encoding="utf-8") as f:
            f.write("".join(json.dumps(e, ensure_ascii=False) + "\n" for e in evs))
    for e in evs:
        # sur la sortie d'ERREUR (journal systemd) : sur la sortie standard, la ligne se mêlait aux réponses JSON des
        # outils en ligne de commande. Audit DUR-5 (RGPD art. 5.1.c/e) : SANS machine ni texte (adresses IP/MAC, noms
        # de fichiers, domaines) — le détail n'est que dans evenements.jsonl, purgé à 30 jours ; journald ne reçoit que
        # gravité, type et clé (de quoi suivre le service sans donnée personnelle).
        print(f"[{e['gravite']}] {e['type']} {e['cle']}", file=sys.stderr, flush=True)


def evenement(gravite, type_, machine, cle, auteur="agent", _regrouper=REGROUPER_S, _cle_regroupement=None, **params):
    """Ajoute une ligne au journal. Le texte est rangé par clé de traduction + paramètres.
    RES-2 : dédoublonnage (fenêtre _regrouper secondes, 0 = jamais ; _cle_regroupement remplace la clé par défaut
    type+machine+clé+texte) et plafonds par minute ; la ligne renvoyée porte « regroupe »: True si elle n'a pas été
    écrite (comptée dans un résumé)."""
    params = {k: str(v)[:300] for k, v in params.items()}
    ev = {"t": time.strftime("%Y-%m-%dT%H:%M:%S"), "ts": time.time(), "gravite": gravite, "type": type_,
          "machine": str(machine)[:64], "cle": cle, "params": params, "auteur": auteur, "texte": texte_fr(cle, params)}
    _derniere_gravite.g = gravite
    with _ev_verrou:
        a_ecrire = _expirer(ev["ts"])
        ecrire = _exempt(cle, auteur) or _filtrer(ev, _regrouper, _cle_regroupement)
    if ecrire:
        a_ecrire.append(ev)
    else:
        ev["regroupe"] = True
    if a_ecrire:
        _ecrire_lignes(a_ecrire)
    return ev


RE_CLE_PORTAIL = re.compile(r"msg\.portail_[a-z_]{1,40}")
GRAVITES_PORTAIL = ("info", "important")


IMPORT_PORTAIL_MAX = 20   # W-B1 : budget de l'import par tour de l'agent (une minute)
PARAMS_PORTAIL_INTERDITS = ("auteur", "machine", "cle", "gravite", "type_")


def ouvrir_fd_ordinaire(chemin, flags, mode=0o600, dir_fd=None):
    """W-M2 (vérification de 732d921, 17/12) : os.open SANS suivre de lien, puis fstat AVANT tout fdopen : si ce n'est
    pas un fichier ordinaire (dossier, tube…), le descripteur est FERMÉ et OSError est levée (jamais de fuite)."""
    kw = {"dir_fd": dir_fd} if dir_fd is not None else {}
    if not O_NOFOLLOW and dir_fd is None and os.path.islink(chemin):   # hors Linux (essais) : lien refusé quand même
        raise OSError(40, "lien refusé", chemin)
    fd = os.open(chemin, flags | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, mode, **kw)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(21, "pas un fichier ordinaire", chemin)
    except BaseException:
        os.close(fd)
        raise
    return fd


_import_bloque_t = {"t": 0.0}


def _import_bloque():
    """X-B9 : l'import des évènements du portail est bloqué (dossier non retirable à la place du fichier…) : évènement
    IMPORTANT d'auteur « box », au plus une fois par heure (le service ne fait plus disparaître ses traces en silence)."""
    if time.time() - _import_bloque_t["t"] < 3600:
        return
    _import_bloque_t["t"] = time.time()
    try:
        evenement("important", "systeme", "box", "msg.portail_import_bloque", auteur="box")
    except Exception:
        pass


def importer_evenements_portail(chemin=None, maxi=500):
    """V-M1 (vérification de 937cc39, 17/12) : verse au journal de la box les évènements écrits par le service du
    portail dans SON fichier. Le fichier est d'abord RENOMMÉ (dans le dossier ouvert sans suivre de lien : le service
    continue d'écrire dans un nouveau), puis lu sans suivre de lien (fichier ordinaire, 1 Mio au plus), puis effacé.
    Seules les lignes de type « portail », clé « msg.portail_*  », gravité info/important, paramètres courts (noms en
    minuscules, jamais « _… ») sont reprises (le service compromis ne peut ni forger une alerte critique, ni un
    évènement d'un autre composant).
    W-M1 / W-M2 (vérification de 732d921, 17/12) : rien de ce que le service écrit ne peut la faire lever (sinon
    l'agent écrirait lui-même une alerte critique « étape impossible ») ; un dossier posé à la place du fichier ou de « .import » est retiré
    (rmdir) ; aucun descripteur n'est perdu. W-B1 : 20 lignes au plus par tour, machine « portail », regroupement
    ordinaire ; le surplus est compté dans UNE ligne de résumé.
    Droits du produit : dossier /var/lib/ianpf/portail à root 0700 (install.sh), agent root : il le lit. Agent lancé
    HORS root (essai-maj-chaine sous nobody, 17/12) = situation normale, rien à importer (aucune étape « impossible ») ;
    sous root, un refus d'accès est ANORMAL et reste visible (seule erreur qui remonte : étape signalée par l'agent).
    Renvoie le nombre de lignes versées."""
    chemin = chemin or EVTS_PORTAIL
    dossier, nom = os.path.split(chemin)
    pris = nom + ".import"
    dfd = None
    if os.open in getattr(os, "supports_dir_fd", set()) and hasattr(os, "O_DIRECTORY"):
        try:
            dfd = os.open(dossier, os.O_RDONLY | os.O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        except FileNotFoundError:
            return 0
        except PermissionError:
            if hasattr(os, "geteuid") and os.geteuid() != 0:
                return 0
            raise
        except OSError:
            return 0                                   # lien ou autre chose qu'un dossier : rien à importer
    kw = {"dir_fd": dfd} if dfd is not None else {}
    loc = (lambda n: n) if dfd is not None else (lambda n: os.path.join(dossier, n))
    brut = b""
    try:
        for x in (pris, nom):                          # un DOSSIER à la place : retiré (vide ou non)
            try:
                if stat.S_ISDIR(os.stat(loc(x), follow_symlinks=False, **kw).st_mode):
                    try:
                        os.rmdir(loc(x), **kw)
                    except OSError:
                        # X-B9 (vérification de 1c4adb8, 17/12) : dossier NON vide posé par le service : retiré en
                        # entier, par descripteur de dossier, SANS suivre de lien (rmtree résistant aux liens) ;
                        # sinon (plate-forme sans cette garantie) laissé et signalé plus bas
                        if dfd is not None and getattr(shutil.rmtree, "avoids_symlink_attacks", False):
                            shutil.rmtree(x, dir_fd=dfd)
            except OSError:
                pass
        try:
            if dfd is not None:
                os.rename(nom, pris, src_dir_fd=dfd, dst_dir_fd=dfd)
            else:
                os.replace(loc(nom), loc(pris))
        except FileNotFoundError:
            return 0                                   # rien d'écrit par le service : cas normal
        except OSError:
            _import_bloque()                           # X-B9 : import impossible = signalé (une fois par heure)
            return 0
        try:
            fd = ouvrir_fd_ordinaire(loc(pris), os.O_RDONLY, dir_fd=dfd)
            with os.fdopen(fd, "rb") as f:
                brut = f.read(EVTS_SERVICE_MAX)
        except OSError:
            brut = b""
        finally:
            try:
                os.unlink(loc(pris), **kw)
            except OSError:
                pass
    except Exception:
        return 0
    finally:
        if dfd is not None:
            os.close(dfd)
    n = surplus = 0
    for ligne in brut.decode("utf-8", "replace").split("\n")[:maxi]:
        try:
            e = json.loads(ligne)
            if not isinstance(e, dict) or e.get("type") != "portail" or e.get("gravite") not in GRAVITES_PORTAIL \
                    or not isinstance(e.get("cle"), str) or not RE_CLE_PORTAIL.fullmatch(e["cle"]):
                continue
            if n >= IMPORT_PORTAIL_MAX:
                surplus += 1
                continue
            p = e.get("params") if isinstance(e.get("params"), dict) else {}
            p = {str(k): str(v)[:120] for k, v in list(p.items())[:10]
                 if isinstance(k, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,31}", k) and k not in PARAMS_PORTAIL_INTERDITS}
            evenement(e["gravite"], "portail", "portail", e["cle"], auteur="portail", **p)
            n += 1
        except Exception:
            continue
    if surplus:
        try:
            evenement("info", "portail", "portail", "msg.portail_evenements_ignores", auteur="portail", n=surplus)
        except Exception:
            pass
    return n


def vider_regroupes(tout=False):
    """Écrit les résumés des groupes arrivés à échéance (tout=True : tous, à l'arrêt du processus).
    Appelé chaque minute par l'agent, et à la sortie de tout processus. Renvoie le nombre de résumés écrits."""
    with _ev_verrou:
        a_ecrire = _expirer(time.time(), tout)
    if a_ecrire:
        try:
            _ecrire_lignes(a_ecrire)
        except OSError as x:
            print("résumés d'évènements non écrits :", x, file=sys.stderr, flush=True)
            return 0
    return len(a_ecrire)


atexit.register(vider_regroupes, True)


def lire_evenements(n=300, depuis=0.0, types=None):
    """Lit la fin du journal seulement (le fichier peut grossir sous une attaque). Juste après une rotation par
    taille (RES-1), le complément est pris à la fin de evenements.jsonl.1.
    P14B-IA : « types » = seuls ces types d'évènements, filtrés AVANT de garder les n derniers (et sans la borne des
    5000 dernières lignes) : une inondation d'évènements d'autres types ne chasse plus une preuve de la fenêtre."""
    budget = 2_000_000
    morceaux = []
    for chemin in (EVTS, EVTS + ".1"):
        if budget <= 0:
            break
        try:
            with ouvrir_sans_lien(chemin, "rb") as f:
                f.seek(0, 2)
                taille = f.tell()
                f.seek(max(0, taille - budget))
                brut = f.read(budget)
        except OSError:
            continue
        lignes = brut.decode("utf-8", "replace").splitlines()
        if taille > budget:
            lignes = lignes[1:]          # première ligne coupée
        morceaux.insert(0, lignes)
        budget -= len(brut)
    lignes = [l for m in morceaux for l in m]
    out = []
    if types:
        types = set(types)
        marques = tuple('"type": "%s"' % x for x in types)
        lignes = [l for l in lignes if any(m in l for m in marques)]
    else:
        lignes = lignes[-5000:]
    for l in lignes:
        try:
            e = json.loads(l)
        except ValueError:
            continue
        if not isinstance(e, dict) or (types and e.get("type") not in types):
            continue
        ts = e.get("ts", 0)
        if isinstance(ts, (int, float)) and ts > depuis:
            out.append(e)
    return out[-n:]



# ZONE-CIBLES-RÉSEAU point 2 (décision de l'éditeur, 10/12/2026) : une action déclenchée par une ALERTE
# vise la machine de CETTE alerte, citée par son repère et revérifiée ici. Jamais de cible par défaut ni de « dernière
# connue ». Repère NON secret (horodatage, machine, clé de l'évènement) : l'interface le calcule ; il ne part jamais
# vers un tiers (le repère envoyé au service d'IA, lui, est salé : ianpf_ia.ref_evenement).
RE_REF_ALERTE = re.compile(r"a[0-9a-f]{16}")


def ref_alerte(e):
    cle = "%r|%s|%s|%s" % (e.get("ts", ""), e.get("machine", ""), e.get("cle", ""), e.get("type", ""))
    return "a" + hashlib.sha256(cle.encode()).hexdigest()[:16]


def cible_alerte(e):
    """Adresse visée par un évènement : params.ip si elle est donnée (switch.refus_serveur…), sinon la machine."""
    p = e.get("params") if isinstance(e.get("params"), dict) else {}
    ip = p.get("ip")
    return ip if isinstance(ip, str) and ipv4(ip) else str(e.get("machine", ""))


def verifier_alerte(ref, cible, cles=None, types=None, fenetre=86400, maintenant=None):
    """"" si l'alerte citée existe, a moins de « fenetre » secondes, a la bonne clé / le bon type et vise EXACTEMENT
    « cible » ; sinon le motif : sans_alerte, alerte_inconnue, alerte_ancienne, alerte_type, alerte_autre_cible."""
    if not ref:
        return "sans_alerte"
    if not isinstance(ref, str) or not RE_REF_ALERTE.fullmatch(ref):
        return "alerte_inconnue"
    t = maintenant if maintenant is not None else time.time()
    e = next((x for x in reversed(lire_evenements(2000, t - 7 * 86400)) if ref_alerte(x) == ref), None)
    if e is None:
        return "alerte_inconnue"
    if not isinstance(e.get("ts"), (int, float)) or t - e["ts"] > fenetre:
        return "alerte_ancienne"
    if (cles and e.get("cle") not in cles) or (types and e.get("type") not in types):
        return "alerte_type"
    if cible_alerte(e) != cible:
        return "alerte_autre_cible"
    return ""

RE_TS = re.compile(rb'"ts":\s*([0-9]{1,12}(?:\.[0-9]{1,9})?)[,}]')
LIGNE_MAX = 1 << 20          # une « ligne » plus longue (fichier abîmé) est jetée morceau par morceau, jamais chargée


def _ligne_recente(ligne, limite):
    m = RE_TS.search(ligne, 0, 200)           # « ts » est la 2e clé écrite par evenement() : lecture rapide
    if m:
        return float(m.group(1)) >= limite
    try:
        t = json.loads(ligne).get("ts", 0)
        return _nombre(t) and t >= limite
    except (ValueError, AttributeError):
        return False


def _purger_fichier(chemin, limite):
    """Purge EN FLUX (audit résilience RES-3) : lecture ligne à ligne vers un fichier temporaire SANS le verrou global ;
    le verrou n'est pris que pour recopier les lignes arrivées pendant la lecture et renommer. Mémoire constante
    (une ligne à la fois), quelle que soit la taille du journal. Renvoie le nombre de lignes retirées."""
    try:
        src = ouvrir_sans_lien(chemin, "rb")
    except FileNotFoundError:
        return 0
    tmp = chemin + ".purge"
    retirees = gardees = 0
    with src:
        ino = os.fstat(src.fileno()).st_ino
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        with os.fdopen(_ouvrir_prive(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL), "wb") as dst:
            reliquat = b""
            jeter = False                      # suite d'une ligne trop longue
            while True:
                ligne = src.readline(LIGNE_MAX)
                if not ligne:
                    break
                if not ligne.endswith(b"\n"):
                    if len(ligne) >= LIGNE_MAX:
                        if not jeter:
                            retirees += 1
                        jeter = True
                        continue
                    reliquat = ligne           # dernière ligne en cours d'écriture : reprise sous le verrou
                    break
                if jeter:
                    jeter = False
                    continue
                if _ligne_recente(ligne, limite):
                    dst.write(ligne); gardees += 1
                else:
                    retirees += 1
            if not retirees:
                dst.close()
                os.unlink(tmp)
                return 0
            dst.flush()
            os.fsync(dst.fileno())             # le gros fsync AVANT le verrou : sous le verrou, seule la fin est écrite
            with Verrou():
                try:
                    if os.stat(chemin).st_ino != ino:     # tourné pendant la lecture : on recommencera plus tard
                        raise FileNotFoundError
                except FileNotFoundError:
                    dst.close(); os.unlink(tmp)
                    return 0
                dst.write(reliquat)
                while True:                    # lignes ajoutées pendant la lecture : récentes par construction
                    bloc = src.read(1 << 20)
                    if not bloc:
                        break
                    dst.write(bloc)
                dst.flush()
                os.fsync(dst.fileno())
                src.close()                     # tout est lu (et Windows refuse de renommer un fichier ouvert)
                dst.close()
                if gardees == 0 and not reliquat and dst.tell() == 0 and chemin.endswith(".1"):
                    dst.close(); os.unlink(tmp); os.unlink(chemin)
                else:
                    os.replace(tmp, chemin)
                _fsync_dossier(os.path.dirname(chemin))
    return retirees


def purger_evenements(jours=30):
    """RGPD : le journal des événements (adresses, noms d'appareils) n'est gardé que N jours (fichier actuel et
    fichier tourné .1). En flux, sans tenir le verrou global pendant la lecture (RES-3)."""
    limite = time.time() - max(1, int(jours)) * 86400
    n = 0
    for chemin in (EVTS + ".1", EVTS):
        try:
            n += _purger_fichier(chemin, limite)
        except OSError as x:
            print("purge du journal impossible :", chemin, x, file=sys.stderr, flush=True)
            try:
                os.unlink(chemin + ".purge")
            except OSError:
                pass
    return n


def _purge_etat():
    return os.path.join(os.path.dirname(EVTS), "purge.json")


def purge_due(intervalle=86400):
    """Vrai si la dernière purge date de plus d'« intervalle » (date gardée SUR DISQUE : un redémarrage de l'agent ne
    relance plus la purge, RES-3). Une date dans le futur (horloge reculée) compte comme due."""
    try:
        with ouvrir_sans_lien(_purge_etat(), encoding="utf-8") as f:
            t = json.load(f).get("t", 0)
    except (OSError, ValueError, AttributeError):
        return True
    return not _nombre(t) or not (0 <= time.time() - t < intervalle)


def purge_faite(n=0):
    try:
        ecrire_atomique(_purge_etat(), json.dumps({"t": time.time(), "retirees": int(n)}), mode=0o644)
    except OSError as x:
        print("date de purge non écrite :", x, file=sys.stderr, flush=True)


NOMS = "/var/lib/ianpf/noms.json"          # noms donnés par l'administrateur (adresse matérielle -> nom)
POSTES = "/var/lib/ianpf/postes.json"      # état des postes remonté par l'agent Windows (facultatif)
INVENTAIRE = "/var/lib/ianpf/inventaire.json"
RE_NOM_LISIBLE = re.compile(r"[^\w .()'&+,/@-]", re.U)


def _json_sur(chemin):
    try:
        with ouvrir_sans_lien(chemin, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def nom_machine(ip):
    """Nom lisible d'une machine pour les messages : « PC-COMPTA-02 (Dell, 192.168.10.23) ».
    Ordre : nom donné par l'administrateur, nom remonté par l'agent du poste, nom réseau
    (DHCP, mDNS, NetBIOS), fabricant. Sans aucun nom connu : l'adresse seule."""
    ip = str(ip)
    app = _json_sur(INVENTAIRE).get("appareils", {})
    # audit SYS-10 : plusieurs fiches peuvent porter la même IP (un poste peut se faire passer pour un autre) ;
    # on retient la fiche dont l'adresse matérielle est CELLE VUE MAINTENANT (ARP de la box, sinon src_lien) ;
    # si aucune ne colle, aucun nom déclaré n'est rendu (jamais le nom d'un serveur pour l'usurpateur)
    fiches = {m: v for m, v in (app.items() if isinstance(app, dict) else []) if isinstance(v, dict) and v.get("ip") == ip}
    # passage 10 (09/12) : SANS ping (sonder=False). Avec le ping, chaque message nommant une machine isolée attendait
    # 1 s (elle ne répond plus) : isoler() passait de 0,15 s à 2,2 s (2 messages) et le fil d'alertes de l'agent aussi
    vue = mac_actuelle(ip, sonder=False) if ipv4(ip) else ""
    mac, a = "", {}
    if vue:
        if vue in fiches:
            mac, a = vue, fiches[vue]
        else:
            mac = vue          # nom donné par l'administrateur à CETTE adresse matérielle, s'il existe
    elif len(fiches) == 1:
        mac, a = next(iter(fiches.items()))
    elif fiches:
        # adresse matérielle inconnue et plusieurs fiches : fiche confirmée la plus récente, SANS nom déclaré
        _m, a = max(fiches.items(), key=lambda x: (bool(x[1].get("confirme")), _nombre(x[1].get("derniere")) and x[1]["derniere"] or 0))
    noms = _json_sur(NOMS)
    postes = _json_sur(POSTES).get("postes", {})
    poste = {}
    if isinstance(postes, dict):
        poste = next((v for v in postes.values() if isinstance(v, dict) and v.get("ip") == ip), {})
    nom = (noms.get(mac) if mac else "") or poste.get("nom_poste") or a.get("nom") or ""
    fab = str(a.get("fabricant") or "").split(",")[0].strip()
    nom = RE_NOM_LISIBLE.sub("", str(nom))[:40].strip()
    fab = RE_NOM_LISIBLE.sub("", fab)[:24].strip()
    if nom and fab:
        return f"{nom} ({fab}, {ip})"
    if nom:
        return f"{nom} ({ip})"
    if fab:
        return f"{fab} ({ip})"
    return ip


RE_LIEN_NOTIF = re.compile(r"(?i)\b(?:https?|ftp|hxxps?)://\S+|\bwww\.\S+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|io|ru|cn|"
                           r"top|xyz|info|biz|fr|de|eu|be|ch|it|es|co|me|app|dev|link|click|online|site|shop)\b(?:/\S*)?")
RE_COURRIEL_NOTIF = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
RE_TEL_NOTIF = re.compile(r"(?:\+|00)?\d[\d .()/-]{7,}\d")


def texte_notification_ia(t, n=600):
    """Texte LIBRE d'un modèle envoyé par courriel / ntfy (audit B6) : sans lien, adresse de courriel ni numéro de
    téléphone (un modèle manipulé ne peut pas faire envoyer un hameçonnage « signé » par la box), borné."""
    t = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", " ", str(t or ""))
    t = RE_COURRIEL_NOTIF.sub("[adresse retirée]", t)
    t = RE_LIEN_NOTIF.sub("[lien retiré]", t)
    t = RE_TEL_NOTIF.sub("[numéro retiré]", t)
    return t[:n]


# --- Audit résilience RES-2 : alertes envoyées HORS du fil de lecture, plafonnées pour TOUS les processus ----------
PLAFOND_ALERTES = (20, 3600)          # au plus 20 envois par heure (réglage ALERTE_PLAFOND_HEURE), tous services
ALERTE_MEME_SUJET_S = 600             # un même sujet : au plus une fois par 10 min
_file_alertes = queue.Queue(maxsize=200)
_fil_alertes = {"t": None}
_debordees = [0]


def _alertes_fichier():
    return os.path.join(os.path.dirname(EVTS), "alertes-envoyees.json")


NTFY_SUJET_MIN = 22         # SYS-3 : un sujet ntfy court se devine (il vaut mot de passe sur un serveur public)
NIVEAUX_ALERTE = {"critique": "critique", "important": "importante", "importante": "importante", "info": "information"}


def alerte_detaillee(c=None):
    """SYS-3 (RGPD) : le détail (machine, adresse, motif) ne part vers le courriel / ntfy (tiers) que si
    l'administrateur l'a CHOISI (ALERTE_DETAIL=oui, posé par l'interface avec la mention du destinataire tiers) ;
    par défaut, alerte minimale. Un sujet ntfy trop court force aussi le mode minimal."""
    c = c or lire_conf()
    if str(c.get("ALERTE_DETAIL", "")).strip().lower() != "oui":
        return False
    url = _canaux(c)[1]
    return not url or ntfy_sujet_sur(url)


def ntfy_sujet_sur(url):
    sujet = url.rstrip("/").rsplit("/", 1)[-1]
    return len(sujet) >= NTFY_SUJET_MIN and len(set(sujet)) >= 8


_trad_courriel = {}


def textes_langue(langue):
    """Textes de ui/langues/<langue>.json (cache) ; {} si absent."""
    if langue not in _trad_courriel:
        try:
            _trad_courriel[langue] = json.load(open(os.path.join(LANGUES, f"{langue}.json"), encoding="utf-8"))
        except (OSError, ValueError):
            _trad_courriel[langue] = {}
    return _trad_courriel[langue]


def langue_site(c=None):
    """P14B-GARDE-IDS : langue du site (LANGUE de ianpf.conf, choisie à l'installation) ; à défaut le français."""
    l = str((c or lire_conf()).get("LANGUE", "")).strip().lower()
    return l if re.fullmatch(r"[a-z]{2}", l) and textes_langue(l) else "fr"


def texte_langue(cle, params=None, langue=None):
    """Texte de la clé dans la langue donnée (paramètres remplis) ; None si la langue ne l'a pas."""
    modele = textes_langue(langue or langue_site()).get(cle)
    if not isinstance(modele, str):
        return None
    try:
        return modele.format(**(params or {}))
    except (KeyError, IndexError, ValueError):
        return modele


# P14B-GARDE-IDS (10/12/2026) : le courriel d'alerte était en FRANÇAIS quelle que soit la langue du site, et une panne
# de l'inspection partait en « Une alerte de niveau critique » (mode minimal), sans rien dire de la panne. Une panne
# de la box (clés msg.inspection_* : compteurs seulement, aucune machine, adresse, nom ni fichier) part désormais avec
# son objet et son texte dans la langue du site ; toute autre alerte en mode minimal, traduite elle aussi.
CLES_PANNE_BOX = re.compile(r"msg\.inspection_[a-z_]{1,30}")


def alerte_panne_box(cle, params, langue=None):
    """(sujet, texte) d'une panne de la box dans la langue du site, ou None (clé non couverte / non traduite)."""
    if not (isinstance(cle, str) and CLES_PANNE_BOX.fullmatch(cle)):
        return None
    l = langue or langue_site()
    p = {k: str(v)[:100] for k, v in (params or {}).items() if re.fullmatch(r"[a-z_]{1,20}", str(k))}
    texte = texte_langue(cle, p, l)
    prefixe = texte_langue("courriel.panne_sujet", {}, l)
    if not texte or not prefixe:
        return None
    titre = re.split(r"\s*[:：]\s", texte, 1)[0].strip()[:90]
    voir = texte_langue("courriel.voir_interface", {}, l) or ""
    return f"{prefixe} {titre}", texte + ("\n\n" + voir if voir else "")


def alerte_minimale(gravite="important", langue=None):
    """(sujet, texte) envoyés quand le détail n'est pas choisi : aucun nom, adresse, motif ni fichier ; dans la langue
    du site (P14B-GARDE-IDS), français à défaut."""
    niveau = NIVEAUX_ALERTE.get(str(gravite), "importante")
    l = langue or langue_site()
    n = texte_langue("courriel.niveau_" + niveau, {}, l)
    s = texte_langue("courriel.alerte_sujet", {"niveau": n}, l) if n else None
    x = texte_langue("courriel.alerte_texte", {"niveau": n}, l) if n else None
    if s and x:
        return s, x
    return (f"Une alerte de niveau {niveau}",
            f"Une alerte de niveau {niveau} a été levée par le pare-feu.\n"
            "Le détail (machine, motif) n'est visible que dans l'interface du pare-feu : il n'est pas envoyé par "
            "ce canal.")


# SYS-2 (RGPD) : lignes des journaux distants (relais syslog de ianpf_systeme) reconstruites ICI à partir de la clé
# du message et de paramètres typés, jamais du texte libre (où noms, comptes, fichiers et domaines sont fondus).
RE_P_IP4 = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?!\.?\d)(?![\w])")
RE_P_IP6 = re.compile(r"(?<![\w:.])((?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?:%[\w.-]+)?)(?![\w:])")
RE_P_MAC = re.compile(r"(?i)(?<![0-9a-f:.-])([0-9a-f]{2}([:-])[0-9a-f]{2}(?:\2[0-9a-f]{2}){4}|[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})"
                      r"(?![0-9a-f:.-])")
PARAMS_SURS = {"n", "nb", "minutes", "heures", "jours", "duree", "seuil", "pourcent", "taux", "sid", "signature", "sig",
               "categorie", "gravite", "proto", "port", "dport", "canal", "code", "niveau", "total", "motif_code",
               "action", "capteur", "max", "occupe", "libre", "version"}


def cle_pseudo_jour(cle, ts=None, rotation="jour"):
    """Clé dérivée : renouvelée chaque jour (UTC) par défaut, pour qu'un prestataire ne relie pas les pseudonymes d'un
    jour à l'autre ; rotation="aucune" garde les mêmes pseudonymes (choix de l'administrateur)."""
    if rotation == "aucune":
        return cle
    jour = datetime.datetime.fromtimestamp(float(ts or time.time()), datetime.timezone.utc).strftime("%Y-%m-%d")
    return hmac.new(cle, b"jour:" + jour.encode(), hashlib.sha256).digest()


def pseudo(valeur, cle, prefixe="p"):
    return f"{prefixe}-" + hmac.new(cle, str(valeur).strip().lower().encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:12]


def _adresse_publique(a):
    """Adresse d'Internet hors du préfixe de l'entreprise (attaquant, serveur extérieur) : laissée lisible."""
    try:
        x = ipaddress.ip_address(a.split("%")[0])
    except ValueError:
        return False
    if not x.is_global or x.is_multicast:
        return False
    return not (x.version == 6 and interne6(str(x))) and not (x.version == 4 and interne(str(x)))


def pseudonymiser_texte(texte, cle):
    """Toute adresse interne (IPv4, IPv6) et toute adresse matérielle (a:b, a-b, aaaa.bbbb) -> pseudonyme. Les
    adresses publiques d'Internet restent lisibles (sources d'attaque)."""
    def ip(m):
        a = m.group(1)
        try:
            ipaddress.ip_address(a.split("%")[0])
        except ValueError:
            return a
        return a if _adresse_publique(a) else pseudo(ipaddress.ip_address(a.split("%")[0]), cle)

    def mac(m):
        h = re.sub(r"[^0-9a-f]", "", m.group(1).lower())
        return pseudo(":".join(h[i:i + 2] for i in range(0, 12, 2)), cle)
    t = RE_P_MAC.sub(mac, str(texte))
    t = RE_P_IP6.sub(ip, t)
    return RE_P_IP4.sub(ip, t)


def _param_distant(k, v, cle):
    if isinstance(v, bool) or isinstance(v, (int, float)):
        return v
    v = str(v)
    if k in PARAMS_SURS and len(v) <= 200:
        return pseudonymiser_texte(v, cle)
    if ipv4(v) or ":" in v and RE_P_IP6.fullmatch(v):
        return pseudonymiser_texte(v, cle)
    return pseudo(v, cle, "n")       # nom de machine, poste, compte VPN, utilisateur, fichier, processus, domaine, motif


def evenement_distant(ev, cle, clair=False, rotation="jour"):
    """Évènement du journal -> champs envoyés au serveur de journaux distant.
    Pseudonymisé (défaut) : heure, gravité, type, clé du message, machine (pseudonyme) et paramètres TYPÉS (nombres
    et codes gardés ; adresses internes et matérielles pseudonymisées ; tout autre texte -> pseudonyme) ; JAMAIS le
    texte en français. clair=True (choix explicite de l'administrateur, avec mention) : machine et texte en clair."""
    base = {"t": str(ev.get("t", ""))[:19], "gravite": str(ev.get("gravite", "info"))[:12],
            "type": str(ev.get("type", ""))[:32], "cle": str(ev.get("cle", ""))[:64]}
    if clair:
        return dict(base, machine=str(ev.get("machine", ""))[:64], texte=str(ev.get("texte", ""))[:600], mode="clair")
    k = cle_pseudo_jour(cle, ev.get("ts"), rotation)
    params = ev.get("params") if isinstance(ev.get("params"), dict) else {}
    m = str(ev.get("machine", ""))[:64]
    return dict(base, machine=(pseudonymiser_texte(m, k) if (ipv4(m) or ":" in m) else (pseudo(m, k, "n") if m else "")),
                params={str(a)[:32]: _param_distant(str(a), b, k) for a, b in list(params.items())[:20]},
                mode="pseudonymise")


def adresse_distante(a, cle, clair=False, ts=None, rotation="jour"):
    """Adresse d'une alerte Suricata (src / dst) pour le serveur distant."""
    a = str(a or "")[:45]
    return a if clair or not a else pseudonymiser_texte(a, cle_pseudo_jour(cle, ts, rotation))


def _canaux(c):
    dest = c.get("ALERTE_COURRIEL", "").strip()
    url = c.get("ALERTE_NTFY", "").strip()
    return (dest if re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", dest) else "",
            url if re.fullmatch(r"https://[A-Za-z0-9.-]+(:\d+)?/[A-Za-z0-9._/-]*", url) else "")


def _autoriser_envoi(sujet, maintenant=None, resume=False):
    """Registre partagé (fichier + flock propre, jamais le verrou global) : (envoyer ?, alertes regroupées à annoncer).
    Une alerte refusée est COMPTÉE ; le compte part avec le prochain envoi permis (« N alertes regroupées »)."""
    maintenant = maintenant or time.time()
    try:
        n_max = max(1, int(lire_conf().get("ALERTE_PLAFOND_HEURE", PLAFOND_ALERTES[0]) or PLAFOND_ALERTES[0]))
    except ValueError:
        n_max = PLAFOND_ALERTES[0]
    chemin = _alertes_fichier()
    try:
        os.makedirs(os.path.dirname(chemin), exist_ok=True)
        verrou = _ouvrir_verrou(chemin + ".verrou")
    except OSError:
        return True, 0                       # registre impossible : on n'étouffe pas l'alerte
    try:
        # Y-M1 : registre tenu par un autre (service confiné compromis) = l'alerte part quand même, sans compte
        if not flock_borne(verrou, 30):
            return True, 0
        try:
            with ouvrir_sans_lien(chemin, encoding="utf-8") as f:
                r = json.load(f)
            if not isinstance(r, dict):
                raise ValueError
        except (OSError, ValueError):
            r = {}
        envois = [t for t in r.get("envois", []) if _nombre(t) and maintenant - PLAFOND_ALERTES[1] < t <= maintenant + 60]
        sujets = {s: t for s, t in (r.get("sujets") or {}).items() if _nombre(t) and maintenant - t < ALERTE_MEME_SUJET_S}
        regroupees = int(r.get("regroupees", 0) or 0) + _debordees[0]
        _debordees[0] = 0
        ok = len(envois) < n_max and (regroupees > 0 if resume else sujet not in sujets)
        annonce = 0
        if ok:
            envois.append(maintenant)
            if not resume:
                sujets[sujet] = maintenant
            annonce, regroupees = regroupees, 0
        elif not resume:
            regroupees += 1
        r = {"envois": envois, "sujets": dict(list(sujets.items())[-500:]), "regroupees": regroupees}
        try:
            ecrire_atomique(chemin, json.dumps(r, ensure_ascii=False))
        except OSError:
            pass
        return ok, annonce
    finally:
        verrou.close()


def _envoyer_alerte(sujet, texte, resume=False, gravite="important", cle=None, params=None):
    c = lire_conf()
    pb = None if resume else alerte_panne_box(cle, params, langue_site(c))
    if pb:                               # panne de la box : objet et texte traduits, sans donnée personnelle
        sujet, texte = pb
    sujet = re.sub(r"[\x00-\x1f\x7f]", " ", str(sujet))[:200]     # jamais de saut de ligne dans l'en-tête Subject
    if not any(_canaux(c)):
        return False
    ok, annonce = _autoriser_envoi(sujet, resume=resume)   # regroupement sur le VRAI sujet (pas sur le sujet minimal)
    if not ok:
        return False
    if resume and not annonce:
        return False
    if not alerte_detaillee(c) and not pb:
        # SYS-3 : mode minimal (défaut) : rien qui désigne une machine ou une personne ne sort vers le tiers
        if not resume:                   # le résumé ne porte qu'un nombre : inchangé
            sujet, texte = alerte_minimale(gravite, langue_site(c))
    if annonce:
        texte = (f"{texte}\n\n" if texte else "") + (f"(+ {annonce} autre(s) alerte(s) regroupée(s) depuis le dernier "
                                                      "envoi : voir le journal du pare-feu)")
    _prevenir_direct(sujet, texte)
    return True


def _fil_envoi():
    while True:
        sujet, texte, gravite, cle, params = _file_alertes.get()
        try:
            _envoyer_alerte(sujet, texte, gravite=gravite, cle=cle, params=params)
        except Exception as x:
            print("alerte non envoyée :", x, file=sys.stderr, flush=True)
        finally:
            _file_alertes.task_done()


def _attendre_alertes(delai=35):
    """À la sortie d'un processus court (garde, pare-feu, outils) : les alertes en file partent avant la fin."""
    fin = time.time() + delai
    while _file_alertes.unfinished_tasks and time.time() < fin:
        time.sleep(0.1)


atexit.register(_attendre_alertes)


def prevenir(sujet, texte, attendre=False, gravite=None, cle=None, params=None):
    """Courriel / ntfy à l'administrateur. RES-2 : jamais dans le fil appelant (sendmail et curl peuvent prendre 35 s :
    le fil qui lit eve.json ne doit pas attendre) ; file bornée + fil d'envoi ; plafond global par heure et même sujet
    au plus une fois par 10 min, le surplus étant annoncé (« N alertes regroupées ») avec l'envoi suivant ou dans le
    résumé horaire (prevenir_resume). attendre=True : envoi dans le fil appelant (outils, essais)."""
    # SYS-3 : gravité du mode minimal = celle de l'évènement écrit juste avant par ce fil (sinon « importante »)
    gravite = gravite or getattr(_derniere_gravite, "g", "important")
    if attendre:
        return _envoyer_alerte(sujet, texte, gravite=gravite, cle=cle, params=params)
    if _fil_alertes["t"] is None or not _fil_alertes["t"].is_alive():
        _fil_alertes["t"] = threading.Thread(target=_fil_envoi, name="ianpf-alertes", daemon=True)
        _fil_alertes["t"].start()
    try:
        _file_alertes.put_nowait((str(sujet)[:200], str(texte)[:20000], gravite, cle, dict(params or {})))
    except queue.Full:
        _debordees[0] += 1
    return True


def prevenir_resume():
    """Résumé des alertes regroupées (appelé chaque minute par l'agent) : part dès qu'un envoi est de nouveau permis."""
    try:
        return _envoyer_alerte("alertes regroupées", "", resume=True)
    except Exception as x:
        print("résumé d'alertes non envoyé :", x, file=sys.stderr, flush=True)
        return False


def _prevenir_direct(sujet, texte):
    c = lire_conf()
    dest = c.get("ALERTE_COURRIEL", "").strip()
    if dest and re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", dest):
        # P14B-GARDE-IDS : objet encodé (RFC 2047) : les 24 langues (grec, bulgare…) passent intactes
        from email.header import Header
        objet = Header(f"[IA-N Pare-feu] {sujet}", "utf-8").encode()
        msg = (f"To: {dest}\nSubject: {objet}\nMIME-Version: 1.0\n"
               f"Content-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: 8bit\n\n{texte}\n")
        try:
            # SYS-3 : -oi (une ligne réduite à « . » ne coupe plus le message) ; échec = évènement, plus de silence
            # SORTIE JSON (10/12/2026) : sortie capturée (jamais héritée : un « --cli » répond en JSON sur stdout)
            # P14B-GARDE-IDS : IANPF_SENDMAIL (banc : récepteur de test pendant la batterie ; défaut : sendmail du système)
            r = subprocess.run([os.environ.get("IANPF_SENDMAIL") or "/usr/sbin/sendmail", "-oi", "-t"], input=msg, text=True, timeout=20, capture_output=True)
            if getattr(r, "returncode", 0):
                _echec_canal("courriel", f"code {r.returncode}")
        except Exception as e:
            _echec_canal("courriel", type(e).__name__)
    url = c.get("ALERTE_NTFY", "").strip()
    if re.fullmatch(r"https://[A-Za-z0-9.-]+(:\d+)?/[A-Za-z0-9._/-]*", url):
        entetes = ""
        try:
            entetes = _entetes_ntfy()          # D-SYS-7 : jeton jamais sur la ligne de commande (ps) ni dans un journal
            r = subprocess.run(["curl", "-s", "--fail", "-m", "10", "--proto", "=https", "--data-binary", "@-", "-H",
                                f"Title: IA-N Pare-feu - {sujet}", *(["-H", "@" + entetes] if entetes else []), url],
                               input=texte, text=True, timeout=15, capture_output=True)   # réponse du serveur ntfy : jamais sur stdout
            if getattr(r, "returncode", 0):
                _echec_canal("ntfy", f"code {r.returncode}")
        except Exception as e:
            _echec_canal("ntfy", type(e).__name__)
        finally:
            if entetes:
                try:
                    os.unlink(entetes)
                except OSError:
                    pass


NTFY_JETON = os.environ.get("IANPF_NTFY_JETON", "/etc/ianpf/ntfy-jeton")   # root 0600, posé par l'action ntfy_jeton
RE_JETON_NTFY = re.compile(r"[A-Za-z0-9._~+/=-]{8,256}")


def _entetes_ntfy():
    """D-SYS-7 : jeton ntfy (facultatif) -> fichier d'en-têtes temporaire 0600 pour « curl -H @fichier » (curl >= 7.55).
    Absent, illisible ou de forme invalide : "" (envoi sans jeton, comme avant). Le jeton n'est jamais journalisé."""
    try:
        with open(NTFY_JETON, encoding="ascii") as f:
            jeton = f.read(300).strip()
    except (OSError, UnicodeError):
        return ""
    if not RE_JETON_NTFY.fullmatch(jeton):
        _echec_canal("ntfy", "jeton de forme invalide")
        return ""
    import tempfile
    fd, chemin = tempfile.mkstemp(prefix="ianpf-ntfy-", suffix=".h")   # 0600, dossier privé (PrivateTmp)
    try:
        os.write(fd, f"Authorization: Bearer {jeton}\n".encode("ascii"))
    finally:
        os.close(fd)
    return chemin


_echecs_canal = {}
_derniere_gravite = threading.local()


def _echec_canal(canal, detail):
    """SYS-3 : un envoi d'alerte raté laisse une trace (au plus 1 par heure et par canal), sans destinataire ni URL."""
    t = time.time()
    print(f"alerte {canal} non envoyée : {detail}", file=sys.stderr, flush=True)
    if t - _echecs_canal.get(canal, 0) < 3600:
        return
    _echecs_canal[canal] = t
    try:
        evenement("important", "systeme", "", "msg.alerte_envoi_echec", auteur="box", _regrouper=3600,
                  canal=canal, detail=str(detail)[:40])
    except Exception:
        pass


def _sortie(cmd):
    try:
        return subprocess.run(dans_netns(cmd), capture_output=True, text=True, timeout=10).stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""


def sonde_hors_espace():
    """P17S (11/12/2026) : vrai si une SONDE réseau (ping) lancée maintenant partirait de l'espace réseau de l'HÔTE
    alors que la box vit dans un espace à part (NETNS réglé) qu'on ne peut ni rejoindre (/run/netns/<ns> absent) ni
    habiter déjà : dans_netns() lancerait alors la commande telle quelle et la sonde sortirait par l'interface de
    l'hôte (au banc : eno2, réseau du bureau). La sonde est alors refusée : seule la table ARP est lue.
    Espace inconnaissable (/proc/1/ns/net illisible) : prudence, pas de sonde."""
    ns = lire_conf().get("NETNS")
    if not ns or deja_dans_netns(ns) or os.path.exists(f"/run/netns/{ns}"):
        return False
    try:   # IANPF_NS_HOTE : espace « hôte » de référence (essai hors ligne dans un espace jetable)
        return os.stat("/proc/self/ns/net").st_ino == os.stat(os.environ.get("IANPF_NS_HOTE", "/proc/1/ns/net")).st_ino
    except OSError:
        return True


def mac_de(ip, sonder=True):
    """Adresse matérielle annoncée pour une machine (table ARP de la box, après un ping si sonder).
    ATTENTION : une réponse ARP peut mentir ; toujours la passer par controle_mac().
    P17S : jamais de ping depuis l'hôte quand l'espace de la box est réglé mais injoignable (sonde_hors_espace)."""
    if not ipv4(ip):
        return ""
    if sonder and not sonde_hors_espace():
        _sortie(["ping", "-c1", "-W1", ip])
    m = re.search(r"lladdr ([0-9a-f:]{17})", _sortie(["ip", "neigh", "show", ip]))
    return m.group(1) if m and RE_MAC.match(m.group(1)) else ""


def tables_l2(c=None):
    """Ce que la box sait des adresses matérielles, en lecture seule :
    table ARP de la box, table du pont, apprentissage anti-usurpation et inventaire passif."""
    c = c or lire_conf()
    pont = c.get("PONT", "") if RE_IFACE.match(c.get("PONT", "")) else ""
    # mode routeur : un pont « br-<id> » par zone, chacun avec sa table d'apprentissage
    v = routeur()
    ponts = list(dict.fromkeys(([pont] if pont else []) + [p for p in ((v or {}).get("ponts") or [])
                                                            if isinstance(p, str) and RE_IFACE.match(p)]))
    voisins = {}
    for l in _sortie(["ip", "-4", "neigh", "show"]).splitlines()[:20000]:
        m = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3}) .*lladdr ([0-9a-f]{2}(?::[0-9a-f]{2}){5})", l)
        if m and "FAILED" not in l and ipv4(m.group(1)):
            voisins[m.group(1)] = m.group(2)
    fdb = {}
    for br in ponts:
        for l in _sortie(["bridge", "fdb", "show", "br", br]).splitlines()[:20000]:
            if "permanent" in l or " self" in l:
                continue
            m = re.match(r"^([0-9a-f]{2}(?::[0-9a-f]{2}){5}) dev ([A-Za-z0-9_.-]{1,15})\b", l)
            if m:
                fdb.setdefault(m.group(1), set()).add(m.group(2))
    liens = re.findall(r'(\d{1,3}(?:\.\d{1,3}){3}) \. ([0-9a-f]{2}(?::[0-9a-f]{2}){5}) \. "?([A-Za-z0-9_.-]{1,15})"?',
                       nft("list", "set", "bridge", "ianpf", "src_lien").stdout or "")
    inventaire = {}
    try:
        with ouvrir_sans_lien(INVENTAIRE, encoding="utf-8") as f:
            app = json.load(f).get("appareils", {})
        for m, a in (app.items() if isinstance(app, dict) else []):
            if RE_MAC.match(m) and isinstance(a, dict) and ipv4(a.get("ip", "")):
                inventaire[m] = a["ip"]
    except (OSError, ValueError, AttributeError):
        pass
    brmac = _sortie(["cat", f"/sys/class/net/{pont}/address"]).strip() if pont else ""
    brmacs = {brmac} if brmac else set()
    for br in ponts:
        if br != pont:
            m = _sortie(["cat", f"/sys/class/net/{br}/address"]).strip()
            if RE_MAC.match(m):
                brmacs.add(m)
    # ports d'accès Internet : PORT_WAN (pont) et, en mode routeur, ceux de reseau.json (port et ppp-<id>)
    wans = {c["PORT_WAN"]} if RE_IFACE.match(c.get("PORT_WAN", "")) else set()
    wans |= {w for w in ((v or {}).get("wans") or []) if isinstance(w, str) and RE_IFACE.match(w)}
    return {"voisins": voisins, "fdb": fdb, "liens": liens, "inventaire": inventaire, "brmac": brmac,
            "brmacs": brmacs, "wans": wans}


def controle_mac(ip, mac, c=None, t=None, complet=True):
    """Vérifie qu'une adresse matérielle désigne bien la machine « ip » avant de l'isoler par elle.
    Un poste peut répondre à l'ARP de la box pour la machine X avec l'adresse matérielle de la
    passerelle : isoler cette adresse couperait Internet à toute l'entreprise.
    Renvoie "" si l'adresse est sûre, sinon la raison du refus (l'isolement se fait alors par IP seule).
    complet=False (reappliquer) : seuls les signes d'un équipement protégé ou du port Internet comptent
    (une machine isolée qui change d'IP ne doit pas s'échapper de la quarantaine matérielle)."""
    c = c or lire_conf()
    t = t or tables_l2(c)
    if not RE_MAC.match(mac or ""):
        return "adresse matérielle inconnue"
    if int(mac[:2], 16) & 1 or mac == "00:00:00:00:00:00":
        return "adresse matérielle de groupe ou nulle"
    if mac == t["brmac"] or mac in t.get("brmacs", ()):
        return "adresse matérielle du pare-feu"
    prot = {p for p in protegees() if ipv4(p)}
    ips = {i for i, m in t["voisins"].items() if m == mac} | {i for i, m, _ in t["liens"] if m == mac}
    if t["inventaire"].get(mac):
        ips.add(t["inventaire"][mac])
    if ips & prot:
        return "adresse matérielle d'un équipement protégé (pare-feu, passerelle, DNS, liste blanche)"
    ports = t["fdb"].get(mac, set())
    wans = t.get("wans") or ({c["PORT_WAN"]} if c.get("PORT_WAN") else set())
    if ports & wans:
        return "adresse matérielle apprise sur le port Internet"
    if not complet:
        return ""
    autres = ips - {ip}
    if autres:
        # audit VPN-1 (D-VPN-1) : une machine qui s'est donné une 2e adresse reste UNE machine : acceptée si toutes ses
        # adresses sont internes, non protégées (vérifié plus haut) et apprises sur le MÊME port que l'adresse isolée
        ports_autres = {p for i, m, p in t["liens"] if m == mac}
        if not all(interne(i) for i in autres) or len(ports_autres) > 1 or (ports and ports_autres - ports):
            return "adresse matérielle liée à plusieurs adresses IP"
    if len(ports) > 1:
        return "adresse matérielle vue sur plusieurs ports"
    macs_ip = {m for i, m, _ in t["liens"] if i == ip}
    ports_ip = {p for i, _, p in t["liens"] if i == ip}
    if macs_ip and macs_ip != {mac}:
        return "l'adresse IP est apprise avec une autre adresse matérielle"
    if ports_ip and ports != ports_ip:
        return "l'adresse matérielle n'est pas sur le port de l'adresse IP"
    if not ports:
        return "adresse matérielle absente de la table du pont"
    return ""


def _sous_plafond(etat, auteur_ia, maintenant, force="forte", auteur="", mac="", non_approuve=False):
    hist = [h for h in etat["historique"] if h["ts"] > maintenant - 86400]
    etat["historique"] = hist
    if force == "faible":
        # nombre d'isolements faibles EN COURS (pas seulement le rythme) : de faux paquets
        # étalés dans le temps ne peuvent pas isoler peu à peu toute l'entreprise
        actifs = [v for v in etat["isolees"].values() if v.get("force") == "faible"
                  and v.get("auteur") != "administrateur" and (v.get("jusqu") or 0) > maintenant]
        if len(actifs) >= PLAFOND_FAIBLES_ACTIFS:
            return False
    if auteur_ia:
        ia = [h for h in hist if str(h["auteur"]).startswith("ia")]
        if auteur == "ia-auto":   # autodéfense : 3 par heure ET 10 par 24 h, toutes IA confondues
            return all(sum(1 for h in ia if h["ts"] > maintenant - fen) < n for n, fen in PLAFOND_IA_AUTO)
        n, fen = PLAFOND_IA
        pris = [h for h in ia if h["ts"] > maintenant - fen]
    elif non_approuve:
        # audit VPN-5 : poste Windows non approuvé -> plafond propre, compté à part
        n, fen = PLAFOND_POSTES_NON_APPROUVES
        pris = [h for h in hist if h["ts"] > maintenant - fen and h.get("non_approuve")]
    else:
        n, fen = PLAFOND_AUTO if force == "faible" else PLAFOND_FORT
        pris = [h for h in hist if h["ts"] > maintenant - fen and h["auteur"] != "administrateur"
                and h.get("force", "forte") == force and not h.get("non_approuve")]
        if force != "faible":
            # audit VPN-1 : compté PAR MACHINE (adresse matérielle, sinon IP) : une machine qui change d'adresse ne
            # consomme pas un isolement de plus
            machines = {h.get("mac") or h.get("ip") for h in pris}
            return (bool(mac) and mac in machines) or len(machines) < n
    return len(pris) < n


def _ajout_compte(ensemble, valeur, t):
    """revue de sécurité n° 4 : ajout dans un ensemble COMPLÉMENTAIRE du pont (quarantaine6, quarantaine_port) ; un échec
    compte comme isolement non posé, sauf si l'ensemble n'existe pas dans ce mode (aucun effet attendu)."""
    if nft("add", "element", "bridge", "ianpf", ensemble, "{", valeur, *t, "}").returncode == 0:
        return True
    return nft("list", "set", "bridge", "ianpf", ensemble).returncode != 0


BANS_NON_REMIS = []   # revue de sécurité n° 4 : bannissements que reappliquer() n'a pas pu reposer


def _poser(ip, mac, duree, liees=(), port=""):
    """Pose la quarantaine dans le pare-feu. Renvoie False si nftables a refusé un élément.
    D-VPN-1 : liees = autres IPv4 de la MÊME machine (même adresse matérielle, même port), posées aussi dans
    quarantaine et quarantaine_lien ; port = port du pont où cette machine est SEULE (ensemble quarantaine_port,
    posé par ianpf-pare-feu ; absent = sans effet, l'isolement par adresses reste)."""
    t = ["timeout", f"{duree}s"] if duree else []
    if RESEAU_VPN.overlaps(ipaddress.ip_network(ip + "/32")):
        ok = nft("add", "element", "inet", "ianpf", "quarantaine_vpn", "{", ip, *t, "}").returncode == 0
    else:
        ok = nft("add", "element", "bridge", "ianpf", "quarantaine", "{", ip, *t, "}").returncode == 0
        if mac:
            ok = nft("add", "element", "bridge", "ianpf", "quarantaine_mac", "{", mac, *t, "}").returncode == 0 and ok
            ok = nft("add", "element", "bridge", "ianpf", "quarantaine_lien", "{", mac, ".", ip, *t, "}").returncode == 0 and ok
            for autre in liees:
                if ":" in autre:      # IPv6 de la même machine -> quarantaine6 (posé par ianpf-pare-feu, D-VPN-1b)
                    # revue de sécurité n° 4 : l'échec compte (l'IPv6 d'une machine isolée restait ouverte sans alerte)
                    ok = _ajout_compte("quarantaine6", autre, t) and ok
                    subprocess.run(dans_netns(["conntrack", "-D", "-f", "ipv6", "-s", autre]), capture_output=True)
                    continue
                ok = nft("add", "element", "bridge", "ianpf", "quarantaine", "{", autre, *t, "}").returncode == 0 and ok
                ok = nft("add", "element", "bridge", "ianpf", "quarantaine_lien", "{", mac, ".", autre, *t,
                         "}").returncode == 0 and ok
                subprocess.run(dans_netns(["conntrack", "-D", "-s", autre]), capture_output=True)
        if port and RE_IFACE.match(port):
            ok = _ajout_compte("quarantaine_port", f'"{port}"', t) and ok   # complément (revue de sécurité n° 4)
    subprocess.run(dans_netns(["conntrack", "-D", "-s", ip]), capture_output=True)
    return ok


def _retirer_mac(ip, mac):
    nft("delete", "element", "bridge", "ianpf", "quarantaine_mac", "{", mac, "}")
    nft("delete", "element", "bridge", "ianpf", "quarantaine_lien", "{", mac, ".", ip, "}")


def _retirer_liees(info):
    """D-VPN-1 : retire les adresses liées et le port posés avec un isolement."""
    mac = info.get("mac", "") if RE_MAC.match(info.get("mac", "") or "") else ""
    for autre in info.get("ips_liees") or []:
        if ":" in str(autre):
            try:
                nft("delete", "element", "bridge", "ianpf", "quarantaine6", "{", str(ipaddress.IPv6Address(autre)), "}")
            except ValueError:
                pass
        elif ipv4(autre):
            nft("delete", "element", "bridge", "ianpf", "quarantaine", "{", autre, "}")
            if mac:
                nft("delete", "element", "bridge", "ianpf", "quarantaine_lien", "{", mac, ".", autre, "}")
    if RE_IFACE.match(info.get("port", "") or ""):
        nft("delete", "element", "bridge", "ianpf", "quarantaine_port", "{", f'"{info["port"]}"', "}")


def _complements(ip, mac, t, c=None):
    """D-VPN-1 : (autres IPv4 de la machine, port du pont où elle est seule) pour une adresse matérielle VALIDÉE."""
    if not mac or not t:
        return [], ""
    prot = protegees()
    liees = sorted({i for i, m, _p in t["liens"] if m == mac and i != ip and ipv4(i) and interne(i) and i not in prot})
    liees += _ipv6_de_mac(mac, prot)
    ports = t["fdb"].get(mac, set())
    port = ""
    if len(ports) == 1:
        p = next(iter(ports))
        seuls = [m for m, ps in t["fdb"].items() if p in ps]
        if seuls == [mac] and p not in (t.get("wans") or set()):
            port = p
    return liees, port


def _ipv6_de_mac(mac, prot=()):
    """D-VPN-1 : adresses IPv6 internes de la machine (table des voisins IPv6 de la box), pour quarantaine6."""
    out = set()
    for l in _sortie(["ip", "-6", "neigh", "show"]).splitlines()[:20000]:
        m = re.match(r"^([0-9a-fA-F:]+) .*lladdr ([0-9a-f]{2}(?::[0-9a-f]{2}){5})", l)
        if not m or m.group(2) != mac or "FAILED" in l:
            continue
        try:
            a = str(ipaddress.IPv6Address(m.group(1)))
        except ValueError:
            continue
        if interne6(a) and a not in prot:
            out.add(a)
    return sorted(out)[:16]


def _mac_sure(ip, c, t):
    """D-VPN-1 point 3 : adresse matérielle de la machine, par l'ARP de la box puis, à défaut ou si refusée, par la
    liaison apprise sur le trafic (src_lien) ; la première qui passe controle_mac(). Renvoie (mac, refus)."""
    candidats = []
    m = mac_de(ip)
    if m:
        candidats.append(m)
    lien = {mm for i, mm, _p in (t or {}).get("liens", []) if i == ip}
    if len(lien) == 1 and next(iter(lien)) not in candidats:
        candidats.append(next(iter(lien)))
    refus = "adresse matérielle inconnue"
    for m in candidats:
        refus = controle_mac(ip, m, c, t)
        if not refus:
            return m, ""
    return "", refus


def _crochet_switch(action, ip):
    """Option SWITCH_COUPURE (agent/ianpf_switch.py) : couper / rouvrir le port du switch de la machine.
    Processus DÉTACHÉ : ne peut ni retarder ni faire échouer l'isolement posé par la box."""
    try:
        import sys, threading
        if lire_conf().get("SWITCH_COUPURE", "non") != "oui" and not (
                action == "rouvrir" and os.path.exists(os.environ.get("IANPF_SWITCH_ETAT", "/var/lib/ianpf/switch-ports.json"))):
            return
        p = subprocess.Popen([sys.executable or "/usr/bin/python3", "-I", "-B",
                              os.path.join(os.path.dirname(os.path.abspath(__file__)), "ianpf_switch.py"), "--" + action, ip],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             close_fds=True, start_new_session=True)
        threading.Thread(target=p.wait, daemon=True).start()   # pas de processus zombie
    except Exception:
        pass


def isoler(ip, cle_motif, type_, auteur="agent", force="forte", approuve=None, **params):
    """Met une machine INTERNE en quarantaine (IP + adresse matérielle).
    - jamais la box, la passerelle, les DNS internes, les résolveurs amont ni la liste blanche ;
    - l'adresse matérielle n'est retenue que si controle_mac() la confirme ; sinon (adresse
      inconnue, mensonge ARP possible) l'isolement se fait par adresse IP SEULE : la machine
      reste coupée tant qu'elle garde cette IP, mais pas en IPv6 ni si elle change d'IP ;
    - indices « faibles » (falsifiables par un tiers) : isolement limité à 4 h ;
    - plafonds : au-delà, simple alerte (une attaque par faux paquets ne peut pas couper toute l'entreprise) ;
      comptés par MACHINE (adresse matérielle) ; approuve=False (poste Windows non approuvé) : plafond à part ;
    - D-VPN-1 : les autres IPv4 de la même machine (même adresse matérielle, même port) sont isolées avec elle, et
      le port du pont aussi quand elle y est seule."""
    c = lire_conf()
    par_ia = str(auteur).startswith("ia")
    if not par_ia and (not interne(ip) or ip in protegees()):
        return False
    if par_ia:
        # GARDE-FOU DUR (docs/IA-AUTONOME.md) : quelle que soit la réponse du modèle ou l'appelant (assistant,
        # MCP, autodéfense), une IA n'isole jamais le pare-feu, la passerelle, un DNS, un serveur critique
        # ni un poste administrateur, et rien du tout pendant une suspension
        code = refus_ia("isoler", ip, c)
        if code:
            _refus_ia_trace("isoler", ip, code, auteur, params.get("raison", ""))
            return False
    raison = texte_fr(cle_motif, params)
    maintenant = time.time()
    humain = auteur == "administrateur"
    # autodéfense ACTIVÉE par l'administrateur (avec son code) : vaut accord d'isolement automatique pour l'IA
    auto = humain or c.get("ISOLEMENT_AUTO", "oui") == "oui" or (auteur == "ia-auto" and autodefense_active())
    non_enregistre = ""
    # Y-B1 (vérification de 30a9359) : la sécurité d'abord. Verrou global tenu au-delà de son attente = l'isolement est
    # FAIT quand même (règle posée dans le pare-feu), gardé en mémoire et enregistré dès que le verrou revient (RES-4),
    # avec alerte « isolée mais non enregistrée ». Avant : opération abandonnée, machine NON isolée.
    verrou = Verrou()
    sans_verrou = ""
    try:
        verrou.__enter__()
    except OSError as x:
        if getattr(x, "errno", None) != 11:
            raise
        sans_verrou = "verrou global indisponible"
    try:
        etat = charger_etat()
        if ip in etat["isolees"] and (not etat["isolees"][ip].get("jusqu") or etat["isolees"][ip]["jusqu"] > maintenant):
            return False
        non_approuve = type_ == "poste" and approuve is False and not humain and not par_ia
        mac, refus, liees, port, t = "", "", [], "", None
        if auto and not RESEAU_VPN.overlaps(ipaddress.ip_network(ip + "/32")):
            t = tables_l2(c)
            mac, refus = _mac_sure(ip, c, t)
        if auto and not humain and not _sous_plafond(etat, par_ia, maintenant, force, auteur, mac, non_approuve):
            auto = False
            raison = raison + " — plafond d'isolements automatiques atteint, décision laissée à l'humain"
        ok = True
        if auto:
            duree = DUREE_FAIBLE if force == "faible" else 0
            if par_ia:
                duree = DUREE_IA   # toujours temporaire : retour automatique si l'administrateur ne confirme pas
            liees, port = _complements(ip, mac, t, c)
            ok = _poser(ip, mac, duree, *((liees, port) if liees or port else ()))   # sans complément : appel inchangé
            etat["isolees"][ip] = {"depuis": time.strftime("%Y-%m-%d %H:%M:%S"), "ts": maintenant, "mac": mac,
                                   "jusqu": maintenant + duree if duree else 0, "cle": cle_motif, "params": params,
                                   "raison": raison, "type": type_, "auteur": auteur, "force": force, "applique": ok,
                                   "mac_refusee": refus, "ips_liees": liees, "port": port}
            etat["historique"].append({"ts": maintenant, "auteur": auteur, "ip": ip, "force": force, "mac": mac,
                                       "non_approuve": non_approuve})
            try:
                if sans_verrou:
                    raise OSError(11, sans_verrou)
                sauver_etat(etat)
            except OSError as x:
                # RES-4 : l'isolement EST posé dans le pare-feu ; on ne l'avale pas en silence. Gardé en mémoire et
                # réinjecté dans le prochain état chargé (enregistré dès que l'écriture redevient possible).
                # AA-B3 / AB-B1 : l'entrée d'historique (plafond des isolements automatiques) part AVEC la fiche
                _EN_ATTENTE[ip] = dict(etat["isolees"][ip], _hist=etat["historique"][-1])
                if not _attente_noter(ip, _EN_ATTENTE[ip]):   # Z-M1 : survit au processus et au rechargement
                    _HORS_FICHIER.add(ip)                        # AA-M3 : mémoire seule, gardée telle quelle
                non_enregistre = str(x)[:200]
    finally:
        if not sans_verrou:
            verrou.__exit__(None, None, None)
    if non_enregistre:
        try:
            evenement("critique", type_, ip, "msg.isolement_non_enregistre", auteur="box", ip=ip, erreur=non_enregistre)
        except OSError:
            pass
        prevenir(f"{nom_machine(ip)} isolée mais NON ENREGISTRÉE",
                 f"La machine {nom_machine(ip)} est isolée dans le pare-feu, mais l'état n'a pas pu être écrit "
                 f"({non_enregistre}). Vérifiez le disque du pare-feu : un redémarrage avant réparation lèverait "
                 "cet isolement.")
    if auto and not ok:
        # la règle n'a pas pu être posée : on ne prétend PAS que la machine est isolée
        evenement("critique", type_, ip, "msg.isolement_echec", auteur=auteur, ip=ip, raison=raison)
        prevenir(f"ÉCHEC de l'isolement de {nom_machine(ip)}", f"Le pare-feu a voulu isoler la machine {nom_machine(ip)} mais le filtrage a refusé "
                 f"la règle : la machine N'EST PAS isolée.\nMotif : {raison}\n\nDébranchez-la du réseau.")
    elif auto:
        evenement("critique", type_, ip, "msg.isolee", auteur=auteur, raison=raison, force=force)
        prevenir(f"{nom_machine(ip)} isolée", f"Le pare-feu a isolé la machine {nom_machine(ip)}.\nMotif : {raison}\n\n"
                 "Elle ne peut plus parler qu'au pare-feu. Débranchez-la, faites-la nettoyer, "
                 "puis libérez-la depuis l'interface.")
    else:
        # RES-2 : au plus UNE ligne et UNE alerte par machine et par heure (le journal du banc en comptait 588 par
        # minute pour une seule machine) ; les suivantes sont comptées dans le résumé « N évènements regroupés »
        ev = evenement("critique", type_, ip, "msg.isolement_recommande", auteur=auteur, raison=raison,
                       _regrouper=3600, _cle_regroupement=("recommande", ip))
        if not ev.get("regroupe"):
            prevenir(f"{nom_machine(ip)} : comportement suspect", raison)
    if auto and ok:
        _crochet_switch("couper", ip)
    return auto


def liberer(ip, auteur="admin"):
    if ":" in str(ip) and ip_bannissable(ip):
        # FIL-2 (D4) : levée d'un bannissement IPv6 (les isolements restent IPv4 / adresse matérielle)
        ip = str(ipaddress.IPv6Address(ip))
        with Verrou():
            e = charger_etat()
            nft("delete", "element", "inet", "ianpf", "bannis6", "{", ip, "}")
            e["bannies"].pop(ip, None)
            sauver_etat(e)
        evenement("info", "liberation", ip, "msg.liberee", auteur=auteur)
        return True
    if not ipv4(ip):
        return False
    with Verrou():
        e = charger_etat()
        info = e["isolees"].pop(ip, {})
        _attente_liberer(ip)   # Z-M1 : une libération n'est jamais annulée par un isolement « en attente »
        for famille, ens, val in (("bridge", "quarantaine", ip), ("inet", "quarantaine_vpn", ip),
                                  ("inet", "bannis", ip)):
            nft("delete", "element", famille, "ianpf", ens, "{", val, "}")
        if isinstance(info, dict):
            _retirer_liees(info)                 # D-VPN-1 : autres adresses de la machine et port du pont
        if RE_MAC.match(info.get("mac", "") or ""):
            _retirer_mac(ip, info["mac"])
        e["bannies"].pop(ip, None)
        sauver_etat(e)
    evenement("info", "liberation", ip, "msg.liberee", auteur=auteur)
    _crochet_switch("rouvrir", ip)
    return True


# ------------------------------------------------------------------ DÉBANNIR (09/12/2026, exigence produit)
# Passage 10 : une adresse bannie par CrowdSec restait dans l'ensemble nft du videur (« ip crowdsec ») alors que sa
# décision était supprimée (cscli decisions delete) : le trafic restait jeté jusqu'à l'échéance (4 h). Lever un
# bannissement = (1) ensembles « bannis »/« bannis6 » de la box, (2) décisions CrowdSec de TOUTES origines, (3) liste
# blanche CrowdSec temporaire (le videur ne la repose pas : ni une liste communautaire, ni une décision rejouée),
# (4) l'adresse retirée de TOUS les ensembles des tables crowdsec* (effet immédiat, sans attendre le videur),
# (5) contrôle : l'adresse n'est plus dans aucun ensemble, sinon « incomplet » (journal, gravité importante).
CSCLI = os.environ.get("IANPF_CSCLI", "/usr/bin/cscli")
LISTE_DEBANNIES = "ianpf-debannies"
DEBANNIR_GRACE = os.environ.get("IANPF_DEBANNIR_GRACE", "24h")   # liste blanche CrowdSec : 24 h puis expirée seule
RE_TABLE_CS = re.compile(r"^crowdsec[A-Za-z0-9_-]{0,30}$")
RE_DEC_SUPPR = re.compile(r"(\d+)\s+decision\(s\)\s+deleted", re.I)


def _cscli(*args, timeout=20):
    try:
        return subprocess.run(dans_netns([CSCLI, *args]), capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None


def _nft_json(*args):
    r = nft("-j", *args)
    try:
        return json.loads(r.stdout or "{}").get("nftables", []) if r.returncode == 0 else []
    except ValueError:
        return []


def ensembles_ban(ip):
    """[(famille, table, ensemble)] où une adresse bannie peut se trouver : ensemble de la box (inet ianpf
    bannis/bannis6) et TOUS les ensembles d'adresses de la bonne famille des tables crowdsec* (videur)."""
    v6 = ":" in str(ip)
    out = [("inet", "ianpf", ensemble_ban(ip))]
    tables = [o["table"] for o in _nft_json("list", "tables") if isinstance(o.get("table"), dict)]
    for t in tables:
        fam, nom = t.get("family"), str(t.get("name", ""))
        if not RE_TABLE_CS.match(nom) or fam not in (("ip6", "inet") if v6 else ("ip", "inet")):
            continue
        for o in _nft_json("list", "table", fam, nom):
            e = o.get("set")
            if isinstance(e, dict) and e.get("type") == ("ipv6_addr" if v6 else "ipv4_addr"):
                out.append((fam, nom, str(e.get("name"))))
    return out


def ou_est_bannie(ip, ensembles=None):
    """Ensembles nft qui contiennent ENCORE l'adresse (« famille table ensemble »)."""
    reste = []
    for fam, tab, ens in (ensembles if ensembles is not None else ensembles_ban(ip)):
        rc = nft("get", "element", fam, tab, ens, "{", str(ip), "}").returncode
        if rc == 0:
            reste.append(f"{fam} {tab} {ens}")
        elif rc == 124:   # Z-B7 (vérification de c287570) : nft sans réponse = INCONNU, jamais pris pour « absente »
            reste.append(f"{fam} {tab} {ens} (?)")
    return reste


def _liste_blanche_crowdsec(ip):
    """Adresse dans la liste blanche CrowdSec temporaire (DEBANNIR_GRACE) ; vrai si posée."""
    args = ("allowlists", "add", LISTE_DEBANNIES, ip, "--expiration", DEBANNIR_GRACE,
            "--comment", "bannissement leve par l'administrateur (IA-N)")
    r = _cscli(*args)
    if r is not None and r.returncode != 0:   # liste absente (première levée) : créée puis nouvel essai
        _cscli("allowlists", "create", LISTE_DEBANNIES, "--description", "IA-N : bannissements leves par l'administrateur")
        r = _cscli(*args)
    return r is not None and r.returncode == 0


def debannir(ip, auteur="administrateur", depuis="?"):
    """Lève le bannissement d'une adresse partout (box + CrowdSec + videur). None = adresse invalide ; sinon
    {"fait", "decisions", "liste_blanche", "reste"}. Toujours inscrit au journal (qui, quand, quelle adresse, d'où)."""
    ip = str(ip).strip()
    if ":" in ip:
        try:
            ip = str(ipaddress.IPv6Address(ip))
        except ValueError:
            return None
    elif not ipv4(ip):
        return None
    # Y-B2 (vérification de 30a9359) : levée ET exception inscrites dans la MÊME prise du verrou, AVANT CrowdSec
    # (drapeau « en_cours ») : un abandon du verrou entre deux étapes ne laisse plus une liste blanche CrowdSec posée
    # sans exception visible ni annulable dans l'interface.
    fiche = {"jusqu_a": int(time.time()) + _grace_s(), "auteur": str(auteur)[:32],
             "cree": time.strftime("%Y-%m-%dT%H:%M:%S"), "depuis": str(depuis)[:64]}
    with Verrou():
        e = charger_etat()
        nft("delete", "element", "inet", "ianpf", ensemble_ban(ip), "{", ip, "}")
        e["bannies"].pop(ip, None)
        ex = e.get("exceptions") if isinstance(e.get("exceptions"), dict) else {}
        avant = ex.get(ip)
        if isinstance(avant, dict) and avant.get("en_cours"):
            avant = avant.get("avant")        # levée précédente interrompue : son « avant » à elle
        # AA-B8 (vérification de 9646e3b) : l'exception d'AVANT est gardée dans la fiche « en_cours » : une reprise
        # par la veille la remet si CrowdSec refuse (jamais une liste blanche encore valide devenue invisible)
        ex[ip] = dict(fiche, en_cours=True, **({"avant": avant} if isinstance(avant, dict) else {}))
        e["exceptions"] = ex
        sauver_etat(e)
    r = _cscli("decisions", "delete", "--ip", ip)
    m = RE_DEC_SUPPR.search(((r.stdout or "") + (r.stderr or "")) if r is not None else "")
    decisions = int(m.group(1)) if m else (0 if r is not None and r.returncode == 0 else -1)
    blanche = _liste_blanche_crowdsec(ip)
    try:   # D-DEBANNIR-2 : exception visible (et annulable) dans l'interface ; sans liste blanche : remise d'avant
        with Verrou():
            e = charger_etat()
            ex = e.get("exceptions") if isinstance(e.get("exceptions"), dict) else {}
            # Z-B7 (vérification de c287570) : relue sous CETTE prise : une exception changée entre-temps (annulée par
            # l'administrateur, reprise par la veille, autre levée) n'est jamais écrasée par notre état d'avant
            if ex.get(ip) == dict(fiche, en_cours=True, **({"avant": avant} if isinstance(avant, dict) else {})):
                if blanche:
                    ex[ip] = fiche
                elif avant is not None:
                    ex[ip] = avant
                else:
                    ex.pop(ip, None)
                e["exceptions"] = ex
                sauver_etat(e)
    except OSError as x:
        if getattr(x, "errno", None) != 11:
            raise
        # verrou tenu : l'exception reste inscrite « en_cours » (visible, annulable, échéance bornée)
    ens = ensembles_ban(ip)
    for fam, tab, nom in ens:
        nft("delete", "element", fam, tab, nom, "{", ip, "}")
    reste = ou_est_bannie(ip, ens)
    params = dict(depuis=depuis, decisions=decisions if decisions >= 0 else "?", grace=DEBANNIR_GRACE,
                  liste_blanche="oui" if blanche else "non")
    if reste:
        evenement("important", "debannissement", ip, "msg.debannie_incomplet", auteur=auteur, _regrouper=0,
                  reste=", ".join(reste), **params)
    else:
        evenement("info", "debannissement", ip, "msg.debannie", auteur=auteur, _regrouper=0, **params)
    return {"fait": not reste, "decisions": decisions, "liste_blanche": blanche, "reste": reste}


DEBANNIR_EN_COURS_MAX_S = 300   # Z-B7 : levée interrompue (verrou abandonné, processus arrêté) reprise par la veille


def reprendre_debannir_en_cours(maintenant=None):
    """Z-B7 (vérification de c287570) : exception de levée restée « en_cours » (processus arrêté ou verrou abandonné
    entre la levée et la fin) : la veille de l'agent la REPREND : liste blanche CrowdSec reposée (idempotent) ; posée =
    exception ordinaire ; refusée = exception retirée (rien de visible qui ne soit vrai). Rend le nombre repris."""
    t = time.time() if maintenant is None else maintenant
    try:
        e = charger_etat()
    except Exception:
        return 0
    ex = e.get("exceptions") if isinstance(e.get("exceptions"), dict) else {}
    vieilles = [ip for ip, v in ex.items() if isinstance(v, dict) and v.get("en_cours")
                and t - (_date_iso(v.get("cree")) or 0) > DEBANNIR_EN_COURS_MAX_S]
    n = 0
    for ip in vieilles:
        blanche = _liste_blanche_crowdsec(ip)
        with Verrou():
            e = charger_etat()
            ex = e.get("exceptions") if isinstance(e.get("exceptions"), dict) else {}
            v = ex.get(ip)
            if not (isinstance(v, dict) and v.get("en_cours")):
                continue
            if blanche:
                ex[ip] = {k: x for k, x in v.items() if k not in ("en_cours", "avant")}
            elif isinstance(v.get("avant"), dict) and _nombre(v["avant"].get("jusqu_a")) \
                    and v["avant"]["jusqu_a"] > t:
                ex[ip] = {k: x for k, x in v["avant"].items() if k not in ("en_cours", "avant")}   # AA-B8
            else:
                ex.pop(ip, None)
            e["exceptions"] = ex
            sauver_etat(e)
        n += 1
    return n


def _date_iso(s):
    try:
        return time.mktime(time.strptime(str(s), "%Y-%m-%dT%H:%M:%S"))
    except (ValueError, OverflowError):
        return None


def _grace_s():
    m = re.fullmatch(r"(\d{1,4})([hm])", DEBANNIR_GRACE.strip())
    return int(m.group(1)) * (3600 if m.group(2) == "h" else 60) if m else 86400


def exceptions_debannir():
    """D-DEBANNIR-2 : exceptions en cours (liste blanche CrowdSec posée par debannir) :
    [{"adresse", "jusqu_a" (horodatage), "auteur", "cree"}] ; les échues sont retirées de l'état."""
    t = time.time()
    with Verrou():
        e = charger_etat()
        ex = e.get("exceptions") if isinstance(e.get("exceptions"), dict) else {}
        vives = {ip: v for ip, v in ex.items() if isinstance(v, dict) and v.get("jusqu_a", 0) > t}
        if vives != ex:
            e["exceptions"] = vives
            sauver_etat(e)
    return [{"adresse": ip, "jusqu_a": v.get("jusqu_a", 0), "auteur": v.get("auteur", ""), "cree": v.get("cree", "")}
            for ip, v in sorted(vives.items())]


def annuler_exception(ip, auteur="administrateur", depuis="?"):
    """D-DEBANNIR-2 : retire l'adresse de la liste blanche CrowdSec (une nouvelle attaque est de nouveau bannie par le
    videur). None = adresse invalide ; sinon {"fait"}. Toujours inscrit au journal (qui, quand, adresse, d'où)."""
    ip = str(ip).strip()
    if ":" in ip:
        try:
            ip = str(ipaddress.IPv6Address(ip))
        except ValueError:
            return None
    elif not ipv4(ip):
        return None
    r = _cscli("allowlists", "remove", LISTE_DEBANNIES, ip)
    fait = r is not None and r.returncode == 0
    with Verrou():
        e = charger_etat()
        ex = e.get("exceptions") if isinstance(e.get("exceptions"), dict) else {}
        connue = ex.pop(ip, None) is not None
        e["exceptions"] = ex
        sauver_etat(e)
    evenement("important" if not fait else "info", "exception_annulee", ip,
              "msg.exception_annulee" if fait else "msg.exception_annulee_echec", auteur=auteur, _regrouper=0,
              depuis=depuis, connue="oui" if connue else "non")
    return {"fait": fait}


def liste_bannies(maxi=500):
    """Adresses bannies (box + videur CrowdSec) pour l'interface : [{"ip", "source", "jusqu"}], au plus maxi."""
    out, vues = [], set()
    e = charger_etat()
    for ip, v in (e.get("bannies") or {}).items():
        vues.add(ip)
        out.append({"ip": ip, "source": "box", "jusqu": (v or {}).get("jusqu", 0) if isinstance(v, dict) else 0})
    for v6 in (False, True):
        for fam, tab, nom in ensembles_ban("::1" if v6 else "127.0.0.1")[1:]:
            for o in _nft_json("list", "set", fam, tab, nom):
                for el in ((o.get("set") or {}).get("elem") or []):
                    val = el.get("elem", {}).get("val") if isinstance(el, dict) and isinstance(el.get("elem"), dict) else el
                    if isinstance(val, str) and val not in vues and len(out) < maxi:
                        vues.add(val)
                        out.append({"ip": val, "source": "crowdsec", "jusqu": 0})
    return out


PRIVEES = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
                                             "169.254.0.0/16", "0.0.0.0/8", "224.0.0.0/3", "100.64.0.0/10")]


def bannir(ip, cle_motif, auteur="agent", duree=3600, **params):
    """Bannit une adresse EXTERNE pour un temps limité (jamais une adresse interne ni privée)."""
    par_ia = str(auteur).startswith("ia")
    ip = str(ip)
    if ":" in ip:        # FIL-2 (D4) : IPv6 globale seulement, jamais une adresse du réseau local
        try:
            ip = str(ipaddress.IPv6Address(ip))      # forme canonique (une seule clé par adresse)
        except ValueError:
            return False
    if not par_ia and (not ip_bannissable(ip) or interne(ip) or interne6(ip) or ip in protegees()
                       or (ipv4(ip) and any(ipaddress.ip_address(ip) in n for n in PRIVEES))):
        return False
    if par_ia:
        code = refus_ia("bloquer_ip", ip)
        if code:
            _refus_ia_trace("bloquer_ip", ip, code, auteur, params.get("raison", ""))
            return False
        duree = min(int(duree), DUREE_IA)
    duree = max(60, min(int(duree), 86400))
    maintenant = time.time()
    with Verrou():
        etat = charger_etat()
        if ip in etat["bannies"] and etat["bannies"][ip]["jusqu"] > maintenant:
            return False
        recents = [b for b in etat["bannies"].values() if b.get("ts", 0) > maintenant - PLAFOND_BAN[1]]
        if auteur != "administrateur" and len(recents) >= PLAFOND_BAN[0]:
            return False
        if par_ia:   # plafond PROPRE aux IA (blocages d'adresses + de domaines), hors de portée du modèle
            etat["bans_ia"] = [t for t in etat["bans_ia"] if t > maintenant - PLAFOND_BAN_IA[1]]
            if len(etat["bans_ia"]) >= PLAFOND_BAN_IA[0]:
                return False
            etat["bans_ia"].append(maintenant)
        r = nft("add", "element", "inet", "ianpf", ensemble_ban(ip), "{", ip, "timeout", f"{duree}s", "}")
        if ":" in ip and getattr(r, "returncode", 0) != 0:
            return False     # ensemble bannis6 absent (pare-feu plus ancien) : on ne prétend pas avoir banni
        etat["bannies"] = {k: v for k, v in etat["bannies"].items() if v["jusqu"] > maintenant}
        etat["bannies"][ip] = {"jusqu": maintenant + duree, "ts": maintenant, "raison": texte_fr(cle_motif, params), "auteur": auteur}
        sauver_etat(etat)
    evenement("important", "bannissement", ip, "msg.banni", auteur=auteur, raison=texte_fr(cle_motif, params))
    return True


def _unbound(*args):
    try:
        r = subprocess.run([UNBOUND_CONTROLE, "-c", UNBOUND_CONF, *args], capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0 and "error" not in (r.stdout or "").lower()


def bloquer_domaine(nom, cle_motif, auteur="agent", duree=DUREE_BAN_IA, **params):
    """Bloque un domaine (et ses sous-domaines) dans le DNS filtrant, pour un temps LIMITÉ (réponse NXDOMAIN).
    Réservé aux IA (autodéfense) et à l'administrateur ; jamais un domaine dont le pare-feu a besoin."""
    nom = str(nom or "").strip().lower().strip(".")
    par_ia = str(auteur).startswith("ia")
    code = refus_ia("bloquer_domaine", nom) if par_ia else ("" if RE_DOMAINE.match(nom) else "invalide")
    if code:
        if par_ia:
            _refus_ia_trace("bloquer_domaine", nom, code, auteur, params.get("raison", ""))
        return False
    duree = max(60, min(int(duree), DUREE_IA if par_ia else 86400))
    maintenant = time.time()
    with Verrou():
        etat = charger_etat()
        if nom in etat["domaines"] and etat["domaines"][nom].get("jusqu", 0) > maintenant:
            return False
        if par_ia:
            etat["bans_ia"] = [t for t in etat["bans_ia"] if t > maintenant - PLAFOND_BAN_IA[1]]
            if len(etat["bans_ia"]) >= PLAFOND_BAN_IA[0]:
                return False
        if not _unbound("local_zone", nom + ".", "always_nxdomain"):
            evenement("important", "ia" if par_ia else "dns", nom, "msg.domaine_echec", auteur=auteur, nom=nom)
            return False
        if par_ia:
            etat["bans_ia"].append(maintenant)
        etat["domaines"][nom] = {"jusqu": maintenant + duree, "ts": maintenant, "auteur": auteur,
                                 "raison": texte_fr(cle_motif, params)}
        sauver_etat(etat)
    evenement("important", "dns", nom, "msg.domaine_bloque", auteur=auteur, nom=nom, duree=duree // 60,
              raison=texte_fr(cle_motif, params))
    return True


def debloquer_domaine(nom, auteur="administrateur"):
    nom = str(nom or "").strip().lower().strip(".")
    if not RE_DOMAINE.match(nom):
        return False
    with Verrou():
        etat = charger_etat()
        etat["domaines"].pop(nom, None)
        _unbound("local_zone_remove", nom + ".")
        sauver_etat(etat)
    evenement("info", "dns", nom, "msg.domaine_debloque", auteur=auteur, nom=nom)
    return True


def actions_ia_en_cours(etat=None, maintenant=None):
    """Tout ce qu'une IA a posé et qui est encore en place : [(type, cible, info)]."""
    etat = etat or charger_etat()
    maintenant = maintenant or time.time()
    out = []
    for ip, v in etat["isolees"].items():
        if str(v.get("auteur", "")).startswith("ia") and (not v.get("jusqu") or v["jusqu"] > maintenant):
            out.append(("isoler", ip, v))
    for ip, v in etat["bannies"].items():
        if str(v.get("auteur", "")).startswith("ia") and v.get("jusqu", 0) > maintenant:
            out.append(("bloquer_ip", ip, v))
    for nom, v in etat["domaines"].items():
        if str(v.get("auteur", "")).startswith("ia") and v.get("jusqu", 0) > maintenant:
            out.append(("bloquer_domaine", nom, v))
    return out


def annuler_ia(auteur="administrateur", seulement=None):
    """« Annuler toutes les actions de l'IA » : libère, débloque, retire tout ce qu'une IA a posé
    (seulement = une cible précise). Renvoie (machines, adresses, domaines)."""
    etat = charger_etat()
    n = [0, 0, 0]
    for typ, cible, _v in _toutes_actions_ia(etat):
        if seulement and cible != seulement:
            continue
        if typ == "isoler":
            n[0] += bool(liberer(cible, auteur=auteur))
        elif typ == "bloquer_ip":
            with Verrou():
                e = charger_etat()
                e["bannies"].pop(cible, None)
                nft("delete", "element", "inet", "ianpf", ensemble_ban(cible), "{", cible, "}")
                sauver_etat(e)
            n[1] += 1
        else:
            n[2] += bool(debloquer_domaine(cible, auteur=auteur))
    if not seulement or any(n):
        evenement("important", "ia", "box", "msg.ia_annulees", auteur=auteur, n=n[0], b=n[1], d=n[2])
    return tuple(n)


def _toutes_actions_ia(etat):
    """Actions IA présentes dans l'état, échues comprises (l'annulation retire aussi les restes)."""
    out = [("isoler", ip, v) for ip, v in etat["isolees"].items() if str(v.get("auteur", "")).startswith("ia")]
    out += [("bloquer_ip", ip, v) for ip, v in etat["bannies"].items() if str(v.get("auteur", "")).startswith("ia")]
    out += [("bloquer_domaine", d, v) for d, v in etat["domaines"].items() if str(v.get("auteur", "")).startswith("ia")]
    return out


def confirmer_ia(ip, auteur="administrateur"):
    """L'administrateur CONFIRME un isolement décidé par une IA : il devient permanent (jusqu'à libération)."""
    if not ipv4(ip):
        return False
    with Verrou():
        etat = charger_etat()
        v = etat["isolees"].get(ip)
        if not v or not str(v.get("auteur", "")).startswith("ia") or not v.get("jusqu") or v["jusqu"] <= time.time():
            return False
        # l'élément nftables a un délai : on le retire puis on le repose sans délai
        for famille, ens in (("bridge", "quarantaine"), ("inet", "quarantaine_vpn")):
            nft("delete", "element", famille, "ianpf", ens, "{", ip, "}")
        _retirer_liees(v)
        if RE_MAC.match(v.get("mac", "") or ""):
            _retirer_mac(ip, v["mac"])
        _plus = ([x for x in v.get("ips_liees") or [] if ipv4(x) or ":" in x], v.get("port", "") or "")
        v["applique"] = _poser(ip, v.get("mac", "") if RE_MAC.match(v.get("mac", "") or "") else "", 0,
                               *(_plus if any(_plus) else ()))
        v["jusqu"], v["confirme_par"], v["confirme_le"] = 0, auteur, time.strftime("%Y-%m-%d %H:%M:%S")
        sauver_etat(etat)
    evenement("important", "ia", ip, "msg.ia_confirmee", auteur=auteur)
    return True


def expirer_ia(maintenant=None, auteur="echeance-ia"):
    """Retour AUTOMATIQUE à l'échéance de ce qu'une IA a posé sans confirmation humaine (isolements 2 h,
    blocages d'adresses et de domaines). Appelé chaque minute par le service d'actions ; « maintenant »
    ne sert qu'au banc (horloge simulée, voir agent/ianpf_ia.py --echeances). Repose aussi les blocages
    de domaines encore valables (un redémarrage d'Unbound les efface)."""
    maintenant = time.time() if maintenant is None else maintenant
    etat = charger_etat()
    echus = [(t, c_) for t, c_, v in _toutes_actions_ia(etat) if v.get("jusqu") and v["jusqu"] <= maintenant]
    for typ, cible in echus:
        if typ == "isoler":
            liberer(cible, auteur=auteur)
            evenement("important", "ia", cible, "msg.ia_echeance", auteur=auteur)
        elif typ == "bloquer_ip":
            with Verrou():
                e = charger_etat()
                e["bannies"].pop(cible, None)
                nft("delete", "element", "inet", "ianpf", ensemble_ban(cible), "{", cible, "}")
                sauver_etat(e)
        else:
            debloquer_domaine(cible, auteur=auteur)
    for nom, v in etat["domaines"].items():
        if v.get("jusqu", 0) > maintenant and (nom not in [c_ for _, c_ in echus]):
            _unbound("local_zone", nom + ".", "always_nxdomain")
    return len(echus)


def reappliquer():
    """Remet en place les isolements et bannissements encore valides (après un rechargement)."""
    maintenant = time.time()
    c = lire_conf()
    messages = []   # journalisés APRÈS le verrou (evenement() reprend le même verrou)
    with Verrou():
        etat = charger_etat()
        if etat.get("_illisible"):
            # RES-5 : arrêt FERMÉ. État illisible sans copie valide : rien n'est retiré, rien n'est réécrit ; les
            # éléments déjà dans le pare-feu restent (l'alerte critique est partie de charger_etat).
            raise EtatIllisible("état de la box illisible : isolements et bannissements en place gardés, rien réécrit")
        # RES-11 : horloge non fiable (non synchronisée, ou reculée) -> aucune échéance n'est levée ; les éléments
        # sont reposés pour 15 min et réexaminés au passage suivant (toutes les 5 min)
        fiable = horloge_fiable(etat.get("horloge_max", 0), maintenant)
        if fiable:
            etat["horloge_max"] = max(maintenant, etat.get("horloge_max", 0) if _nombre(etat.get("horloge_max")) else 0)
        t = tables_l2(c) if any(RE_MAC.match(v.get("mac", "") or "") for v in etat["isolees"].values()) else None
        for ip in list(etat["isolees"]):
            v = etat["isolees"][ip]
            if not ipv4(ip):
                etat["isolees"].pop(ip); continue
            duree = int(v["jusqu"] - maintenant) if v.get("jusqu") else 0
            if v.get("jusqu") and duree <= 0:
                if fiable:
                    etat["isolees"].pop(ip); _attente_liberer(ip); continue
                duree = 900                     # échéance gardée telle quelle, isolement maintenu, réexaminé plus tard
            mac = v.get("mac", "") if RE_MAC.match(v.get("mac", "") or "") else ""
            refus = controle_mac(ip, mac, c, t, complet=False) if mac else ""
            if refus:
                # même contrôle qu'à l'isolement : l'adresse matérielle est désormais celle d'un
                # équipement protégé ou du port Internet -> retirée, isolement par IP seule
                _retirer_liees(v)
                _retirer_mac(ip, mac)
                v["mac"], v["mac_refusee"], mac = "", refus, ""
                v["ips_liees"], v["port"] = [], ""
                messages.append((v.get("type", "rancon"), ip, refus))
            _plus = ([x for x in v.get("ips_liees") or [] if ipv4(x) or ":" in x], v.get("port", "") or "") if mac else ([], "")
            v["applique"] = _poser(ip, mac, duree, *(_plus if any(_plus) else ()))
        for ip in list(etat["bannies"]):
            b = etat["bannies"][ip]
            reste = int(b.get("jusqu", 0) - maintenant)        # entrée validée par charger_etat (RES-5)
            if not ip_bannissable(ip):
                etat["bannies"].pop(ip); continue
            if reste <= 60:
                if fiable:
                    etat["bannies"].pop(ip); continue
                reste = 900
            if nft("add", "element", "inet", "ianpf", ensemble_ban(ip), "{", ip, "timeout", f"{reste}s", "}").returncode != 0:
                BANS_NON_REMIS.append(ip)   # revue de sécurité n° 4 : compté (avant : ignoré)
        sauver_etat(etat)
    try:   # Z-M2 : relevé des sous-réseaux internes pour les services sans vue du réseau
        ecrire_reseaux_internes()
    except Exception as x:
        print("relevé des réseaux internes non écrit :", type(x).__name__, file=sys.stderr, flush=True)
    for type_, ip, refus in messages:
        evenement("critique", type_, ip, "msg.mac_retiree", auteur="box", ip=ip, refus=refus)
    if not fiable:
        evenement("critique", "pare-feu", "box", "msg.horloge_non_synchronisee", auteur="box",
                  _regrouper=6 * 3600, _cle_regroupement=("horloge",))
    return len(etat["isolees"])


_horloge = {"t": 0.0, "synchro": True}


def horloge_fiable(horloge_max=0, maintenant=None):
    """Audit résilience RES-11. Faux si l'heure a RECULÉ de plus de 5 min sous la plus grande heure déjà vue par
    reappliquer(), ou si systemd dit explicitement « NTPSynchronized=no » APRÈS 30 min de fonctionnement (au démarrage,
    chrony a besoin d'un moment). timedatectl absent (essais, autre système) : fiable."""
    maintenant = maintenant or time.time()
    if _nombre(horloge_max) and maintenant < horloge_max - 300:
        return False
    if os.environ.get("IANPF_HORLOGE_FIABLE") in ("0", "1"):     # essais
        return os.environ["IANPF_HORLOGE_FIABLE"] == "1"
    if time.monotonic() - _horloge["t"] > 60 or not _horloge["t"]:
        _horloge["t"] = time.monotonic()
        try:
            r = subprocess.run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"], capture_output=True,
                               text=True, timeout=5)
            depuis = float(open("/proc/uptime").read().split()[0])
            _horloge["synchro"] = not (r.returncode == 0 and r.stdout.strip() == "no" and depuis > 1800)
        except (OSError, subprocess.SubprocessError, ValueError):
            _horloge["synchro"] = True
    return _horloge["synchro"]


if __name__ == "__main__" and os.environ.get("IANPF_REAPPLIQUER"):
    try:
        print(reappliquer())
    except EtatIllisible as x:
        # code 3 : ianpf-pare-feu doit GARDER le jeu fermé du démarrage et alerter (pas d'état vide réécrit)
        print(x, file=sys.stderr)
        raise SystemExit(3)
    rates = [ip for ip, v in charger_etat()["isolees"].items() if not v.get("applique", True)]
    if rates or BANS_NON_REMIS:
        raise SystemExit(f"{len(rates)} isolement(s) et {len(BANS_NON_REMIS)} bannissement(s) non posé(s) par le pare-feu")
