#!/usr/bin/env python3
# IA-N Pare-feu — brique « Système » : journaux distants (syslog), agent SNMP en lecture seule,
# DNS dynamique, certificat Let's Encrypt pour l'interface, rapports hebdomadaires et mensuels.
#
# TOUTES CES FONCTIONS SONT DÉSACTIVÉES PAR DÉFAUT. Rien ne sort de la box tant que l'administrateur
# ne les a pas activées une par une (code à 6 chiffres exigé : actions sensibles du service root).
#
# Séparation des privilèges (même principe que le reste de la box) :
#   - l'interface (ianpf-ui, sans droits) appelle le service d'actions root (agent/ianpf_action.py),
#     actions « systeme » (écritures, liste fermée d'opérations) et « systeme_lire » (lectures) ;
#   - ce module REVALIDE chaque paramètre (adresse, port, nom, réseau, secret), écrit
#     /etc/ianpf/systeme.json (root 0600) et les secrets dans /etc/ianpf/secrets/ (root 0600),
#     puis demande à systemd l'unité « ianpf-systeme-appliquer » qui génère les fichiers de
#     configuration (rsyslog, snmpd), pose la règle SNMP du pare-feu et (dés)active les unités ;
#   - aucune commande passée par un shell (sauf les crochets certbot, chaîne CONSTANTE sans donnée),
#     aucun secret en argument de commande ni dans un journal, aucune redirection HTTP suivie,
#     aucun mandataire pris dans l'environnement.
#
# Usage (root, unités systemd déclarées par « installer-unites ») :
#   ianpf_systeme.py appliquer                   régénère et (dés)active tout selon systeme.json
#   ianpf_systeme.py relais                      relais des événements vers le fichier lu par rsyslog
#   ianpf_systeme.py ddns [--forcer]             met à jour le DNS dynamique SI l'adresse publique a changé
#   ianpf_systeme.py certificat                  cycle Let's Encrypt (demande, renouvellement, repli)
#   ianpf_systeme.py acme-hook auth|nettoyer     crochets DNS-01 appelés par certbot
#   ianpf_systeme.py acme-port ouvrir|fermer     crochets HTTP-01 (port 80 ouvert le temps du défi)
#   ianpf_systeme.py rapport hebdo|mensuel|maintenant
#   ianpf_systeme.py regle-snmp                  ligne nftables de la chaîne « box » (vide si SNMP coupé)
#   ianpf_systeme.py installer-unites            écrit les unités systemd (appelé par install.sh)
# Licence : GPL-3.0-or-later
import base64, datetime, hashlib, hmac, ipaddress, json, os, re, secrets, shutil, socket, ssl, stat, subprocess, sys, time
import urllib.error, urllib.parse, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ianpf_commun as C

# ------------------------------------------------------------------ chemins
CONF = "/etc/ianpf/systeme.json"
SECRETS = "/etc/ianpf/secrets"
DOSSIER = "/var/lib/ianpf/systeme"
RAPPORTS = "/var/lib/ianpf/rapports"
ENVOIS = "/var/lib/ianpf/systeme/envois.jsonl"            # ce qui est réellement parti (page « Ce qui est envoyé »)
SORTIE_SYSLOG = "/var/log/ianpf/syslog-distant.log"       # lu par l'instance rsyslog dédiée (imfile)
EVE = "/var/log/ianpf/suricata/eve.json"
RSYSLOG_DIR = "/etc/rsyslog.d/ianpf"                      # sous-dossier : JAMAIS inclus par le rsyslog du système
RSYSLOG_CONF = RSYSLOG_DIR + "/distant.conf"              # (qui n'inclut que /etc/rsyslog.d/*.conf)
RSYSLOG_CA = RSYSLOG_DIR + "/ca.pem"
# file d'attente de l'instance dédiée : PAS sous /var/spool/rsyslog (0700 syslog:adm sur Ubuntu) — l'unité tourne sans
# aucune capacité (CapabilityBoundingSet= vide) : root n'y entrait pas, rsyslogd -N1 échouait, rien n'était envoyé
RSYSLOG_SPOOL = "/var/lib/ianpf/syslog-file"
CA_SYSTEME = "/etc/ssl/certs/ca-certificates.crt"
SNMP_DIR = "/etc/ianpf/snmp"
SNMP_CONF = SNMP_DIR + "/snmpd.conf"
SNMP_PERSIST = "/var/lib/ianpf/snmp"
ACME_CONF = "/etc/ianpf/acme"
ACME_TRAVAIL = "/var/lib/ianpf/acme"
ACME_JOURNAUX = "/var/log/ianpf/acme"
# D-SYS-1b (contrat de l'agent filtrage, agent/ianpf_categories.py) : HTTP-01 par --webroot. Le service root crée
# ACME_WEBROOT/.well-known/acme-challenge/ le temps de l'opération ; tant qu'il existe, ianpf-blocage (SANS root)
# écoute BOX_IP:80 et y sert les jetons en lecture seule. Personne n'écoute BOX_IP:80 dans le délai -> repli
# --standalone (certbot écoute lui-même le port 80). Dossier retiré à la fin, quoi qu'il arrive.
ACME_WEBROOT = os.environ.get("IANPF_ACME_WEBROOT", "/run/ianpf-acme")
ACME_ATTENTE_S = 15
TLS = "/etc/ianpf/tls"
TLS_AUTOSIGNE = "/etc/ianpf/tls/autosigne"
AGENT = "/opt/ianpf/agent/ianpf_systeme.py"               # chemin STABLE (lien /opt/ianpf -> version en service)
SAUV_BIN = "/opt/ianpf/bin/ianpf-sauvegardes"
MAJ_ETAT = "/var/lib/ianpf/maj/etat.json"
UNITES = "/etc/systemd/system"
PY = "/usr/bin/python3"
_ICI = os.path.dirname(os.path.abspath(__file__))
UI = "/opt/ianpf/ui" if os.path.isdir("/opt/ianpf/ui") else os.path.join(_ICI, "..", "ui")

CODES = ["bg", "cs", "da", "de", "el", "en", "es", "et", "fi", "fr", "ga", "hr", "hu", "it",
         "lt", "lv", "mt", "nl", "pl", "pt", "ro", "sk", "sl", "sv"]
RAPPORTS_MAX = 12                  # conservation : les 12 rapports les plus récents, les autres sont effacés
RAPPORTS_JOURS = 90                # audit SYS-7 : et jamais plus de 90 jours (30 si les rapports sont coupés)
RAPPORTS_JOURS_COUPES = 30
SORTIE_MAX = 5 * 1024 * 1024       # fichier d'envoi syslog : 5 Mo puis rotation (1 ancien gardé)
ENVOIS_MAX = 200                   # lignes gardées dans le journal « ce qui est parti »
PEN = 32473                        # numéro d'entreprise réservé à la documentation (RFC 5612) : SD-ID ianpf@32473
FACILITE = 21                      # local5

# ------------------------------------------------------------------ configuration par défaut : TOUT COUPÉ
CATEGORIES = ("securite", "admin", "systeme", "appareils")
TYPES_CATEGORIE = {   # type d'événement -> catégorie (tout type inconnu = « securite »)
    "admin": "admin",
    "demarrage": "systeme", "maj": "systeme", "maj-auto": "systeme", "maj-etat": "systeme", "mise-a-jour": "systeme",
    "sauvegarde": "systeme", "sauvegardes": "systeme", "systeme": "systeme", "pare-feu": "systeme",
    "portail": "systeme", "ia": "systeme",
    "inventaire": "appareils", "inventaire-etat": "appareils", "inventaire-conseil": "appareils",
    "inventaire-saturation": "appareils", "adresses": "appareils", "dhcp": "appareils", "objets": "appareils",
    "mot-de-passe-verif": "appareils", "mot-de-passe": "appareils", "poste": "appareils",
}
TRANSPORTS = {"tls": 6514, "tcp": 514, "udp": 514}
FOURNISSEURS_DDNS = {   # base HTTPS FIXE (jamais saisie) ; txt = défi DNS-01 possible par l'API du fournisseur
    "duckdns": {"base": "https://www.duckdns.org", "txt": True, "secret": "jeton", "suffixe": ".duckdns.org"},
    "dynu": {"base": "https://api.dynu.com", "txt": False, "secret": "mdp"},
    "noip": {"base": "https://dynupdate.no-ip.com", "txt": False, "secret": "mdp"},
    "ovh": {"base": "https://www.ovh.com", "txt": False, "secret": "mdp"},
    "cloudflare": {"base": "https://api.cloudflare.com", "txt": True, "secret": "jeton"},
}
DETECTIONS = {   # service qui renvoie l'adresse publique (HTTPS) ; « interface » : adresse publique d'une carte de la box
    "interface": "",
    "ipify": "https://api.ipify.org",
    "cloudflare": "https://1.1.1.1/cdn-cgi/trace",
}
# transferts hors UE (RGPD art. 44-49) : choix permis seulement avec la case « hors UE » cochée
HORS_UE = {"duckdns", "dynu", "noip", "cloudflare", "ipify"}
ACME = {"production": "https://acme-v02.api.letsencrypt.org/directory",
        "essai": "https://acme-staging-v02.api.letsencrypt.org/directory"}
DEFAUT = {
    "version": 1,
    "syslog": {"actif": False, "hote": "", "port": 6514, "transport": "tls", "nom_tls": "",
               "categories": ["securite"], "suricata": False, "pseudonymiser": True, "ca_perso": False,
               "clair_accord": None, "pseudo_rotation": "jour"},
    "snmp": {"actif": False, "adresse": "", "reseau_admin": "", "utilisateur": "ianpf-supervision",
             "lieu": "", "contact": ""},
    "ddns": {"actif": False, "fournisseur": "duckdns", "nom": "", "utilisateur": "", "zone": "",
             "detection": "interface", "url_detection": "", "hors_ue": ""},
    "certificat": {"actif": False, "nom": "", "methode": "dns", "courriel": "", "conditions": "", "serveur": "production"},
    "rapports": {"hebdo": False, "mensuel": False, "envoyer": False, "courriel": ""},
    "banc": {"url": "", "acme": ""},   # pris en compte SEULEMENT si MODE=banc (faux fournisseur, serveur ACME d'essai)
}
BRIQUES = ("syslog", "snmp", "ddns", "certificat", "rapports")

RE_NOM_DNS = re.compile(r"(?=.{4,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+")
RE_SOUS_DOMAINE = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)")
RE_UTILISATEUR_SNMP = re.compile(r"[a-z][a-z0-9_-]{2,31}")
RE_TEXTE_COURT = re.compile(r"[\w .,@()+'/-]{0,64}", re.U)
RE_COURRIEL = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,180}\.[A-Za-z]{2,24}")
RE_SECRET = re.compile(r"[\x21-\x7e]{8,200}")
RE_IDENT_DDNS = re.compile(r"[A-Za-z0-9._@+-]{1,128}")
RE_PEM = re.compile(r"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]{100,12000}-----END CERTIFICATE-----")
RE_ID_RAPPORT = re.compile(r"(hebdo-\d{4}-S\d{2}|mensuel-\d{4}-\d{2}|maintenant-\d{8}-\d{4})")


class Refus(Exception):
    """Refus propre : un code court, jamais de détail interne (le service d'actions le relaie tel quel)."""
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def journal(*a):
    # SORTIE JSON (10/12/2026, règle produit) : le journal ne va JAMAIS sur la sortie standard, qui ne porte que les
    # réponses JSON (cause du défaut de la liaison VPN du passage 12) ; journald garde la sortie d'erreur de même.
    print(*a, file=sys.stderr, flush=True)


def banc():
    return C.lire_conf().get("MODE") == "banc"


def reseau_cmd(cmd):
    """Commande réseau dans l'espace de noms de la box. Une unité déjà placée dedans par systemd
    (NetworkNamespacePath, banc) porte IANPF_DEJA_NETNS=1 : pas de « ip netns exec » (ni CAP_SYS_ADMIN)."""
    return cmd if os.environ.get("IANPF_DEJA_NETNS") == "1" else C.dans_netns(cmd)


def nft(*args):
    try:
        return subprocess.run(reseau_cmd(["nft", *args]), capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return subprocess.CompletedProcess(args, 99, "", "")

# ------------------------------------------------------------------ fichiers (jamais à travers un lien)
O_SUR = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)


def lire(chemin, maxi=1024 * 1024, fin=False):
    """Fichier ORDINAIRE (jamais un lien ni un tube), borné ; fin=True : les derniers octets seulement."""
    try:
        fd = os.open(chemin, O_SUR)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            return None
        if fin and st.st_size > maxi:
            f.seek(st.st_size - maxi)
            b = f.read(maxi)
            return b.split(b"\n", 1)[1] if b"\n" in b else b""
        return f.read(maxi)


def lire_acme(chemin, maxi=256 * 1024):
    """Fichiers de certbot : live/ contient des LIENS vers archive/ ; on suit le lien seulement s'il
    reste dans le dossier de certbot de la box."""
    reel = os.path.realpath(chemin)
    if not reel.startswith(os.path.join(os.path.realpath(ACME_CONF), "archive") + os.sep):
        return None
    return lire(reel, maxi)


def lire_json(chemin, defaut):
    b = lire(chemin, 4 * 1024 * 1024)
    try:
        v = json.loads(b.decode("utf-8")) if b is not None else defaut
    except (ValueError, UnicodeDecodeError):
        return defaut
    return v if isinstance(v, type(defaut)) else defaut


def ecrire(chemin, contenu, mode=0o600, uid=0, gid=0):
    """Écriture atomique (fichier temporaire + rename), propriétaire et droits imposés, jamais à travers un lien."""
    if isinstance(contenu, str):
        contenu = contenu.encode("utf-8")
    tmp = chemin + ".tmp"
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), mode)
    with os.fdopen(fd, "wb") as f:
        if hasattr(os, "fchown") and hasattr(os, "geteuid") and os.geteuid() == 0:
            os.fchown(f.fileno(), uid, gid)
        if hasattr(os, "fchmod"):
            os.fchmod(f.fileno(), mode)
        f.write(contenu)
        f.flush(); os.fsync(f.fileno())
    os.replace(tmp, chemin)


def ecrire_json(chemin, v, mode=0o600):
    ecrire(chemin, json.dumps(v, ensure_ascii=False, indent=1), mode)


def dossier(chemin, mode=0o700, uid=0, gid=0):
    os.makedirs(chemin, mode=mode, exist_ok=True)
    st = os.lstat(chemin)
    if not stat.S_ISDIR(st.st_mode):
        raise Refus("fichier")
    try:
        if hasattr(os, "geteuid") and os.geteuid() == 0 and (st.st_uid != uid or st.st_gid != gid):
            os.chown(chemin, uid, gid)
        if stat.S_IMODE(st.st_mode) != mode:
            os.chmod(chemin, mode)
    except OSError:   # unité sans CAP_CHOWN : le dossier a déjà été préparé par installer-unites
        pass


def gid_de(nom, defaut=0):
    try:
        import grp
        return grp.getgrnam(nom).gr_gid
    except (ImportError, KeyError):
        return defaut


def uid_de(nom):
    try:
        import pwd
        return pwd.getpwnam(nom).pw_uid
    except (ImportError, KeyError):
        return None

# ------------------------------------------------------------------ configuration et état
def conf():
    """systeme.json complété par les valeurs par défaut (une clé inconnue est ignorée)."""
    brut = lire_json(CONF, {})
    c = json.loads(json.dumps(DEFAUT))
    for b, d in c.items():
        if isinstance(d, dict) and isinstance(brut.get(b), dict):
            for k, v in brut[b].items():
                if k in d and type(v) is type(d[k]):
                    d[k] = v
    return c


def etat(brique):
    return lire_json(os.path.join(DOSSIER, f"etat-{brique}.json"), {})


def poser_etat(brique, **kv):
    dossier(DOSSIER, 0o750, 0, gid_de("ianpf-ui"))
    e = etat(brique)
    e.update(kv)
    e["vu"] = time.time()
    ecrire_json(os.path.join(DOSSIER, f"etat-{brique}.json"), e, 0o640)
    return e


def secret_chemin(nom):
    if not re.fullmatch(r"[a-z0-9-]{1,32}", nom):
        raise Refus("parametre")
    return os.path.join(SECRETS, nom)


def lire_secret(nom):
    b = lire(secret_chemin(nom), 16384)
    if b is None:
        return ""
    try:   # un fichier de secret lisible par d'autres que root est refusé (comme ianpf_switch)
        st = os.stat(secret_chemin(nom))
        if st.st_mode & 0o077 or (hasattr(os, "geteuid") and st.st_uid != os.geteuid()):
            journal("secret refusé (droits trop ouverts) :", nom)
            return ""
    except OSError:
        return ""
    return b.decode("utf-8", "replace").strip()


def poser_secret(nom, valeur):
    dossier(SECRETS, 0o700)
    ecrire(secret_chemin(nom), valeur.strip() + "\n", 0o600)


def effacer_secret(nom):
    try:
        os.unlink(secret_chemin(nom))
    except FileNotFoundError:
        pass


def noter_envoi(fonction, adresse, champs, resultat):
    """Journal de ce qui est réellement parti (sans aucun secret : l'adresse est notée sans sa requête)."""
    ligne = json.dumps({"t": time.strftime("%Y-%m-%dT%H:%M:%S"), "fonction": fonction, "adresse": adresse,
                        "champs": champs, "resultat": resultat}, ensure_ascii=False)
    try:
        dossier(DOSSIER, 0o750, 0, gid_de("ianpf-ui"))
        with C.Verrou():
            b = lire(ENVOIS, 2 * 1024 * 1024)
            lignes = b.decode("utf-8", "replace").splitlines()[-(ENVOIS_MAX - 1):] if b else []
            ecrire(ENVOIS, "\n".join(lignes + [ligne]) + "\n", 0o640)
    except OSError as e:
        journal("journal des envois impossible :", type(e).__name__)

# ------------------------------------------------------------------ validation (revalidée côté root, toujours)
def _ip(v):
    try:
        a = ipaddress.ip_address(v)
    except ValueError:
        return None
    if a.version == 6 and a.ipv4_mapped is not None:
        a = a.ipv4_mapped
    return a


def adresses_box():
    """Adresses IPv4 portées par la box (espace de noms du banc compris)."""
    try:
        r = subprocess.run(reseau_cmd(["ip", "-j", "-4", "addr", "show"]), capture_output=True, text=True, timeout=10)
        out = set()
        for itf in json.loads(r.stdout or "[]"):
            for a in itf.get("addr_info", []):
                if a.get("family") == "inet" and _ip(a.get("local", "")):
                    out.add(a["local"])
        return out
    except (OSError, ValueError, subprocess.SubprocessError):
        return set()


def valider_nom_dns(v):
    v = (v or "").strip().lower().rstrip(".")
    if not RE_NOM_DNS.fullmatch(v) or v.endswith((".local", ".localhost", ".internal", ".lan", ".home.arpa")):
        raise Refus("nom")
    return v


def valider_destination_syslog(hote, transport, nom_tls):
    """Serveur syslog : une adresse IP ou un nom.
    En clair (UDP, TCP) : SEULEMENT une adresse IP privée (réseau local, VPN) ; sur Internet : TLS obligatoire.
    Jamais la box elle-même, le bouclage, le lien local, la multidiffusion ni une adresse réservée."""
    hote = (hote or "").strip().lower()
    if transport not in TRANSPORTS:
        raise Refus("transport")
    a = _ip(hote)
    if a is not None:
        if a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified or (a.is_reserved and not a.is_private):
            raise Refus("adresse")
        if str(a) in adresses_box() or str(a) == C.lire_conf().get("BOX_IP", ""):
            raise Refus("adresse")
        if transport != "tls" and not a.is_private:
            raise Refus("clair_internet")
        hote = str(a)
    else:
        hote = valider_nom_dns(hote)
        if transport != "tls":
            raise Refus("clair_internet")
    nom_tls = (nom_tls or "").strip().lower().rstrip(".")
    if transport == "tls":
        nom_tls = nom_tls or (hote if a is None else "")
        if not nom_tls:
            raise Refus("nom_tls")
        nom_tls = valider_nom_dns(nom_tls)
    else:
        nom_tls = ""
    return hote, nom_tls


def valider_port(v, defaut):
    try:
        p = int(str(v).strip() or defaut)
    except ValueError:
        raise Refus("port")
    if not 1 <= p <= 65535:
        raise Refus("port")
    return p


def valider_pem(texte):
    """Autorité de certification du serveur syslog (facultative) : 1 à 4 certificats PEM, rien d'autre."""
    texte = (texte or "").replace("\r\n", "\n").strip()
    if not texte:
        return ""
    blocs = RE_PEM.findall(texte)
    if not 1 <= len(blocs) <= 4 or len(texte) > 16000:
        raise Refus("ca")
    reste = RE_PEM.sub("", texte).strip()
    if reste:
        raise Refus("ca")
    for b in blocs:
        corps = "".join(b.splitlines()[1:-1])
        try:
            der = base64.b64decode(corps, validate=True)
        except ValueError:
            raise Refus("ca")
        try:
            from cryptography import x509
            x509.load_der_x509_certificate(der)
        except ImportError:
            if not der.startswith(b"\x30"):
                raise Refus("ca")
        except ValueError:
            raise Refus("ca")
    return "\n".join(blocs) + "\n"


def valider_reseau_admin(v):
    try:
        n = ipaddress.ip_network((v or "").strip(), strict=False)
    except ValueError:
        raise Refus("reseau")
    if n.version != 4 or n.prefixlen < 8 or not n.is_private or n.network_address.is_loopback or n.network_address.is_link_local:
        raise Refus("reseau")
    return str(n)


def valider_texte_court(v):
    v = (v or "").strip()
    if not RE_TEXTE_COURT.fullmatch(v):
        raise Refus("texte")
    return v


def valider_courriel(v, vide=True):
    v = (v or "").strip()
    if not v and vide:
        return ""
    if not RE_COURRIEL.fullmatch(v):
        raise Refus("courriel")
    return v


def url_https_publique(url):
    """https:// vers un hôte public (adresse ou nom résolu en entier) ; aucune redirection ne sera suivie."""
    try:
        u = urllib.parse.urlsplit(url)
        hote, port = u.hostname, u.port
    except ValueError:
        return False
    if u.scheme != "https" or not hote or "@" in u.netloc or u.query or u.fragment or len(url) > 300:
        return False
    a = _ip(hote)
    if a is not None:
        return a.is_global and not a.is_multicast
    try:
        infos = socket.getaddrinfo(hote, port or 443, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return False
    ips = {_ip(str(i[4][0]).split("%")[0]) for i in infos}
    return bool(ips) and all(x is not None and x.is_global and not x.is_multicast for x in ips)

# ------------------------------------------------------------------ 1. JOURNAUX DISTANTS (syslog RFC 5424)
def cle_pseudo(creer=False):
    """Clé locale de pseudonymisation (jamais envoyée) : mêmes pseudonymes d'un envoi à l'autre, non réversibles.
    Créée à l'activation (service d'actions, « appliquer ») ; le relais (sans écriture dans /etc) la lit seulement."""
    k = lire_secret("syslog-pseudo")
    if not re.fullmatch(r"[0-9a-f]{64}", k):
        if not creer:
            return None
        k = secrets.token_hex(32)
        poser_secret("syslog-pseudo", k)
    return bytes.fromhex(k)


ROTATIONS_PSEUDO = ("jour", "aucune")


def mode_clair(cfg):
    """Audit SYS-2 : envoi EN CLAIR seulement si la pseudonymisation est désactivée ET qu'un accord de
    l'administrateur est tracé ({auteur, date}, posé avec la mention RGPD par enregistrer()). Sinon pseudonymisé."""
    a = cfg.get("clair_accord")
    return (cfg.get("pseudonymiser") is False and isinstance(a, dict)
            and bool(str(a.get("auteur", "")).strip()) and bool(str(a.get("date", "")).strip()))


def rotation_pseudo(cfg):
    r = cfg.get("pseudo_rotation", "jour")
    return r if r in ROTATIONS_PSEUDO else "jour"


def _sd(v):
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")


def _ascii(v, maxi):
    return re.sub(r"[^\x21-\x7e]", "", str(v))[:maxi] or "-"


def ligne_5424(gravite_syslog, ts, hote, appli, msgid, params, message):
    """Une ligne RFC 5424 complète : <PRI>1 HORODATAGE HÔTE APPLI - MSGID [SD] MSG (MSG en JSON ASCII)."""
    pri = FACILITE * 8 + max(0, min(7, int(gravite_syslog)))
    horo = datetime.datetime.fromtimestamp(float(ts), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    sd = "[ianpf@%d %s]" % (PEN, " ".join(f'{k}="{_sd(v)}"' for k, v in params.items())) if params else "-"
    msg = json.dumps(message, ensure_ascii=True, separators=(",", ":"))
    return f"<{pri}>1 {horo} {_ascii(hote, 255)} {_ascii(appli, 48)} - {_ascii(msgid, 32)} {sd} {msg}"


GRAVITE_SYSLOG = {"critique": 2, "important": 4, "info": 6}


def categorie(type_):
    return TYPES_CATEGORIE.get(str(type_), "securite")


def ligne_evenement(ev, cfg, hote, cle=None):
    """Événement de la box -> ligne RFC 5424, ou None si sa catégorie n'est pas choisie (ou clé absente).
    Audit SYS-2 : champs construits par C.evenement_distant. Pseudonymisé (défaut) : heure, gravité, type, clé du
    message, machine pseudonymisée, paramètres typés (nombres et codes ; adresses internes / matérielles et tout
    autre texte -> pseudonymes ; adresses d'Internet lisibles), JAMAIS le texte français. En clair : seulement
    pseudonymisation désactivée + accord tracé (mode_clair)."""
    cat = categorie(ev.get("type", ""))
    if cat not in cfg.get("categories", []):
        return None
    clair = mode_clair(cfg)
    if not clair and not cle:
        return None                     # jamais d'envoi en clair par erreur
    g = ev.get("gravite") if ev.get("gravite") in GRAVITE_SYSLOG else "info"
    msg = C.evenement_distant(ev, cle, clair=clair, rotation=rotation_pseudo(cfg))
    msg["gravite"] = g
    return ligne_5424(GRAVITE_SYSLOG[g], ev.get("ts", time.time()), hote, "ianpf", ev.get("type", "evenement"),
                      {"gravite": g, "categorie": cat}, msg)


def ligne_suricata(a, cfg, hote, cle=None):
    """Alerte Suricata (eve.json, event_type=alert) -> ligne RFC 5424 réduite : jamais la charge utile,
    ni les noms d'hôte, ni les en-têtes HTTP/TLS ; seulement signature, catégorie, gravité, adresses, ports."""
    if not isinstance(a, dict) or a.get("event_type") != "alert" or not isinstance(a.get("alert"), dict):
        return None
    al = a["alert"]
    clair = mode_clair(cfg)
    if not clair and not cle:
        return None
    try:
        ts = datetime.datetime.fromisoformat(str(a.get("timestamp", "")).replace("Z", "+00:00")).timestamp()
    except ValueError:
        ts = time.time()
    rot = rotation_pseudo(cfg)
    src = C.adresse_distante(a.get("src_ip"), cle, clair, ts, rot)
    dst = C.adresse_distante(a.get("dest_ip"), cle, clair, ts, rot)
    sev = al.get("severity", 3) if isinstance(al.get("severity"), int) else 3
    msg = {"t": str(a.get("timestamp", ""))[:32], "signature": str(al.get("signature", ""))[:200],
           "sid": al.get("signature_id", 0) if isinstance(al.get("signature_id"), int) else 0,
           "categorie": str(al.get("category", ""))[:100], "gravite": sev, "action": str(al.get("action", ""))[:16],
           "proto": str(a.get("proto", ""))[:8], "src": src, "dst": dst,
           "dport": a.get("dest_port", 0) if isinstance(a.get("dest_port"), int) else 0}
    return ligne_5424({1: 2, 2: 4}.get(sev, 5), ts, hote, "ianpf-suricata", "alerte",
                      {"categorie": "suricata", "sid": msg["sid"]}, msg)


def conf_rsyslog(cfg):
    """Configuration de l'instance rsyslog DÉDIÉE (unité ianpf-syslog) : elle ne lit QUE le fichier d'envoi
    préparé par le relais (aucun journal du système n'est jamais transmis) et l'envoie, avec file d'attente
    sur disque bornée (50 Mo), en UDP, TCP (trames RFC 6587 octet-counted) ou TLS (RFC 5425, gnutls)."""
    hote, port, tr = cfg["hote"], int(cfg["port"]), cfg["transport"]
    if not re.fullmatch(r"[a-z0-9.:-]{1,253}", hote) or tr not in TRANSPORTS:
        raise Refus("parametre")
    l = ["# IA-N Pare-feu — envoi des journaux vers un serveur syslog.",
         "# FICHIER GÉNÉRÉ par /opt/ianpf/agent/ianpf_systeme.py (page Système) : ne pas modifier à la main.",
         "# Instance rsyslog DÉDIÉE (unité ianpf-syslog) : jamais incluse par le rsyslog du système.",
         "global(workDirectory=\"%s\" maxMessageSize=\"16k\"" % RSYSLOG_SPOOL]
    if tr == "tls":
        ca = RSYSLOG_CA if cfg.get("ca_perso") else CA_SYSTEME
        l.append(f'       defaultNetstreamDriver="gtls" defaultNetstreamDriverCAFile="{ca}"')
    l[-1] += ")"
    l += ['module(load="imfile")',
          'template(name="IanpfBrut" type="string" string="%rawmsg%")',
          f'input(type="imfile" File="{SORTIE_SYSLOG}" Tag="ianpf" ruleset="ianpf_distant"',
          '      freshStartTail="on" reopenOnTruncate="on")',
          'ruleset(name="ianpf_distant") {',
          f'  action(type="omfwd" target="{hote}" port="{port}" protocol="{"udp" if tr == "udp" else "tcp"}" template="IanpfBrut"']
    if tr != "udp":
        l.append('         TCP_Framing="octet-counted"')
    if tr == "tls":
        l.append(f'         StreamDriver="gtls" StreamDriverMode="1" StreamDriverAuthMode="x509/name"'
                 f' StreamDriverPermittedPeers="{cfg["nom_tls"]}"')
    l += ['         queue.type="LinkedList" queue.filename="ianpf_distant" queue.maxDiskSpace="50m"',
          '         queue.size="20000" queue.saveOnShutdown="on"',
          '         action.resumeRetryCount="-1" action.resumeInterval="30")',
          '}', '']
    return "\n".join(l)


def ouvrir_sortie():
    """Fichier d'envoi : root:adm 0640 (lisible par rsyslog s'il abandonne root), rotation à 5 Mo."""
    os.makedirs(os.path.dirname(SORTIE_SYSLOG), exist_ok=True)
    try:
        if os.lstat(SORTIE_SYSLOG).st_size > SORTIE_MAX:
            os.replace(SORTIE_SYSLOG, SORTIE_SYSLOG + ".1")
    except FileNotFoundError:
        pass
    fd = os.open(SORTIE_SYSLOG, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o640)
    if hasattr(os, "fchown") and os.geteuid() == 0:
        try:
            os.fchown(fd, 0, gid_de("adm", 0))
        except OSError:
            pass
    return os.fdopen(fd, "a", encoding="ascii", errors="replace")


RELAIS_ETAT = "/var/lib/ianpf/systeme/relais.json"
TEST_SYSLOG = "/var/lib/ianpf/systeme/test-syslog"


def lire_evenements_depuis(depuis, maxi=20000):
    """Événements postérieurs à « depuis », lus en entier (journal borné à 30 jours par la box)."""
    out = []
    try:
        with open(C.EVTS, "rb") as f:
            for brut in f:
                try:
                    e = json.loads(brut)
                except ValueError:
                    continue
                if isinstance(e, dict) and isinstance(e.get("ts"), (int, float)) and e["ts"] > depuis:
                    out.append(e)
                    if len(out) > maxi:
                        out = out[-maxi:]
    except OSError:
        pass
    return out


BLOC_RELAIS = 4 * 1024 * 1024
EMPREINTES_RELAIS = 64      # empreintes des dernières lignes envoyées, par fichier (reprise après une purge)


def _empreinte_ligne(brut):
    return hashlib.sha256(brut.rstrip(b"\r\n")).hexdigest()[:20]


def _reprise_apres_purge(f, taille, vues):
    """Audit SYS-12 : fichier remplacé (purge RGPD, rotation) -> position juste APRÈS la dernière ligne déjà envoyée
    qu'il contient encore (empreintes), sinon 0 (tout ce qu'il contient est neuf). Lecture ligne à ligne, bornée."""
    if not vues:
        return 0
    vues, pos, reprise = set(vues), 0, 0
    f.seek(0)
    for brut in f:
        pos += len(brut)
        if brut.endswith(b"\n") and _empreinte_ligne(brut) in vues:
            reprise = pos
        if pos >= taille:
            break
    return reprise


def nouvelles_lignes(chemin, st, prefixe, depart_fin):
    """Lignes COMPLÈTES ajoutées depuis la dernière passe. Audit SYS-12 : l'avancement se suit par fichier (inode) et
    POSITION seulement (plus aucun filtre par horodatage : lignes écrites dans le désordre par plusieurs processus, ou
    horloge qui recule, ne sont plus perdues). Fichier remplacé ou raccourci : reprise juste après la dernière ligne
    déjà envoyée qu'il contient encore (empreintes des dernières lignes), pas de doublon. Bloc de 4 Mo sans fin de
    ligne : la ligne est SAUTÉE (st[prefixe + "_sautees"] augmente, le relais lève un évènement) au lieu de bloquer.
    depart_fin : la toute première fois, on part de la fin (rien du passé n'est envoyé)."""
    ki, kp, kv = prefixe + "_ino", prefixe + "_pos", prefixe + "_vues"
    try:
        fd = os.open(chemin, O_SUR)
    except OSError:
        return []
    with os.fdopen(fd, "rb") as f:
        s_ = os.fstat(f.fileno())
        if not stat.S_ISREG(s_.st_mode):
            return []
        pos = st.get(kp, -1)
        vues = [v for v in st.get(kv, []) if isinstance(v, str)][-EMPREINTES_RELAIS:]
        if not isinstance(pos, int) or st.get(ki) != s_.st_ino or pos < 0 or pos > s_.st_size:
            pos = s_.st_size if depart_fin else _reprise_apres_purge(f, s_.st_size, vues)
        f.seek(pos)
        bloc = f.read(BLOC_RELAIS)
        fin = bloc.rfind(b"\n") + 1
        if fin == 0 and len(bloc) == BLOC_RELAIS:
            # ligne de plus de 4 Mo : on la saute jusqu'à sa fin (ou jusqu'à la fin actuelle du fichier)
            saut = pos + len(bloc)
            while True:
                morceau = f.read(1024 * 1024)
                if not morceau:
                    break
                i = morceau.find(b"\n")
                if i >= 0:
                    saut += i + 1
                    break
                saut += len(morceau)
            st[ki], st[kp] = s_.st_ino, saut
            st[prefixe + "_sautees"] = int(st.get(prefixe + "_sautees", 0) or 0) + 1
            return []
        lignes = bloc[:fin].splitlines()
        st[ki], st[kp] = s_.st_ino, pos + fin
        if lignes:
            st[kv] = (vues + [_empreinte_ligne(l) for l in lignes[-EMPREINTES_RELAIS:]])[-EMPREINTES_RELAIS:]
        return lignes


def relais_passe(cfg, hote=None):
    """Une passe du relais : nouveaux événements (catégories choisies) + alertes Suricata (si choisi)
    -> lignes RFC 5424 ajoutées au fichier d'envoi. Renvoie le nombre de lignes écrites.
    Pseudonymisation demandée mais clé absente : RIEN n'est écrit (jamais d'envoi en clair par erreur)."""
    hote = hote or socket.gethostname()
    st = lire_json(RELAIS_ETAT, {})
    maintenant = time.time()
    if not isinstance(st.get("ts"), (int, float)):   # première activation : rien du passé n'est envoyé
        st = {"ts": maintenant}
    # audit SYS-12 : recul de l'horloge signalé (il ne bloque plus rien : l'avancement suit la position)
    h = st.get("horloge")
    if isinstance(h, (int, float)) and maintenant < h - 5:
        C.evenement("important", "systeme", "box", "sys.msg.relais_horloge_recul", secondes=str(int(h - maintenant)))
    st["horloge"] = maintenant
    cle = None
    if not mode_clair(cfg):              # audit SYS-2 : sans accord tracé, pseudonymisé même si la case est décochée
        cle = cle_pseudo()
        if cle is None:
            poser_etat("syslog", erreur="cle_pseudo")
            return 0
    lignes = []
    depart = not st.get("init_evt")
    st["init_evt"] = True
    for brut in nouvelles_lignes(C.EVTS, st, "evt", depart):
        try:
            ev = json.loads(brut)
        except ValueError:
            continue
        # audit SYS-12 : plus de filtre par horodatage (la position et les empreintes évitent les doublons)
        if not isinstance(ev, dict) or not isinstance(ev.get("ts"), (int, float)):
            continue
        st["ts"] = max(st["ts"], ev["ts"])
        l = ligne_evenement(ev, cfg, hote, cle)
        if l:
            lignes.append(l)
    if cfg.get("suricata"):
        depart = not st.get("init_eve")
        st["init_eve"] = True
        for brut in nouvelles_lignes(EVE, st, "eve", depart):
            if b'"event_type":"alert"' not in brut.replace(b" ", b""):
                continue
            try:
                l = ligne_suricata(json.loads(brut), cfg, hote, cle)
            except ValueError:
                l = None
            if l:
                lignes.append(l)
    else:
        for k in ("eve_ino", "eve_pos", "init_eve"):   # réactivé plus tard : les anciennes alertes ne partent pas
            st.pop(k, None)
    if os.path.exists(TEST_SYSLOG):
        try:
            os.unlink(TEST_SYSLOG)
        except OSError:
            pass
        lignes.append(ligne_5424(6, maintenant, hote, "ianpf", "test", {"gravite": "info", "categorie": "test"},
                                 {"t": time.strftime("%Y-%m-%dT%H:%M:%S"), "texte": "IA-N Pare-feu : message d'essai"}))
    for pre in ("evt", "eve"):   # audit SYS-12 : ligne de plus de 4 Mo sautée -> évènement (jamais de blocage muet)
        n = st.pop(pre + "_sautees", 0)
        if n:
            C.evenement("important", "systeme", "box", "sys.msg.relais_ligne_sautee",
                        fichier="evenements" if pre == "evt" else "suricata", n=str(n))
    if lignes:
        with ouvrir_sortie() as f:
            f.write("\n".join(lignes) + "\n")
    ecrire_json(RELAIS_ETAT, st)
    return len(lignes)


def relais():
    """Démon (unité ianpf-syslog-relais, sans réseau) : une passe toutes les 2 s ; s'arrête si la fonction est coupée."""
    while True:
        cfg = conf()["syslog"]
        if not cfg["actif"]:
            journal("journaux distants : fonction coupée, relais arrêté")
            return 0
        try:
            n = relais_passe(cfg)
            if n:
                poser_etat("syslog", relayees=etat("syslog").get("relayees", 0) + n, derniere=time.time())
        except Exception as e:   # le relais ne s'arrête jamais sur une ligne malformée
            journal("relais :", type(e).__name__)
        time.sleep(2)

# ------------------------------------------------------------------ 2. AGENT SNMP (lecture seule, SNMPv3 authPriv seulement)
VUE_SNMP = [(".1.3.6.1.2.1.1", "system (nom, durée de fonctionnement)"),
            (".1.3.6.1.2.1.2", "interfaces (IF-MIB ifTable)"),
            (".1.3.6.1.2.1.31.1.1", "interfaces (IF-MIB ifXTable, compteurs 64 bits)"),
            (".1.3.6.1.4.1.2021.10", "charge (UCD-SNMP laTable)"),
            (".1.3.6.1.4.1.2021.11", "processeur (UCD-SNMP systemStats)")]
COMMENTAIRE_SNMP = "ianpf-systeme snmp"


def conf_snmpd(cfg, auth, priv):
    """snmpd.conf de l'instance dédiée : SNMPv3 SEULEMENT (aucune communauté v1/v2c), utilisateur en
    lecture seule avec authentification ET chiffrement obligatoires (authPriv), vue restreinte, écoute
    sur l'adresse de gestion seulement. Le fichier contient les secrets : root 0600."""
    for v in (auth, priv):
        if not re.fullmatch(r"[A-Za-z0-9]{20,64}", v or ""):
            raise Refus("secret")
    if not RE_UTILISATEUR_SNMP.fullmatch(cfg["utilisateur"]) or not _ip(cfg["adresse"]):
        raise Refus("parametre")
    lieu, contact = valider_texte_court(cfg.get("lieu")), valider_texte_court(cfg.get("contact"))
    l = ["# IA-N Pare-feu — agent SNMP en lecture seule (SNMPv3 authPriv seulement).",
         "# FICHIER GÉNÉRÉ par /opt/ianpf/agent/ianpf_systeme.py (page Système) : ne pas modifier à la main.",
         f"agentAddress udp:{cfg['adresse']}:161",
         "# aucune communauté : SNMPv1 et SNMPv2c ne reçoivent AUCUNE réponse",
         f'createUser {cfg["utilisateur"]} SHA-256 "{auth}" AES "{priv}"']
    for oid, quoi in VUE_SNMP:
        # commentaire sur sa PROPRE ligne : snmpd ne connaît pas les commentaires en fin de ligne (« # » y était
        # lu comme masque de la vue -> vue invalide, « No Such Object » même avec les bons identifiants)
        l += [f"# {quoi}", f"view ianpfVue included {oid}"]
    l += [f"rouser -s usm {cfg['utilisateur']} priv -V ianpfVue",
          "# identité : ni version du noyau ni nom de distribution",
          "sysDescr IA-N Pare-feu", "sysObjectID .1.3.6.1.4.1.8072.3.2.10", "sysServices 72",
          f"sysLocation {lieu or '-'}", f"sysContact {contact or '-'}",
          "dontLogTCPWrappersConnects yes", "load 12 10 5", ""]
    return "\n".join(l)


def adresse_snmp(cfg):
    """Adresse de gestion effective : celle choisie si la box la porte encore, sinon BOX_IP (le jour du
    branchement, « ianpf-activer-pont » donne à la box l'adresse de l'ancienne carte Internet)."""
    a = cfg.get("adresse", "")
    if a and a in adresses_box():
        return a
    b = C.lire_conf().get("BOX_IP", "")
    return b if _ip(b) else a


def regle_snmp(cfg=None):
    """Règle de la chaîne « box » (nftables) : SNMP joignable depuis le réseau d'administration, vers
    l'adresse de gestion seulement. Placée APRÈS « rien d'autre depuis Internet » : jamais côté Internet."""
    cfg = cfg or conf()["snmp"]
    if not cfg.get("actif"):
        return ""
    try:
        reseau = valider_reseau_admin(cfg.get("reseau_admin"))
    except Refus:
        return ""
    a = _ip(adresse_snmp(cfg))
    if a is None or a.version != 4:
        return ""
    return f'ip saddr {reseau} ip daddr {a} udp dport 161 accept comment "{COMMENTAIRE_SNMP}"'


def _handles(commentaire):
    r = nft("-a", "list", "chain", "inet", "ianpf", "box")
    return re.findall(r'comment "%s".*# handle (\d+)' % re.escape(commentaire), r.stdout or "")


def _mots(regle):
    """Découpe une règle en arguments (le commentaire entre guillemets reste UN argument, avec ses guillemets)."""
    return [m for m in re.findall(r'"[^"]*"|\S+', regle)]


def poser_regle(commentaire, regle, debut=False):
    """Pose (ou retire si regle == "") la règle portant ce commentaire dans inet ianpf box. Idempotent."""
    for h in _handles(commentaire):
        nft("delete", "rule", "inet", "ianpf", "box", "handle", h)
    if regle:
        r = nft("insert" if debut else "add", "rule", "inet", "ianpf", "box", *_mots(regle))
        return r.returncode == 0
    return True


def secrets_snmp(nouveaux=False):
    a, p = lire_secret("snmp-auth"), lire_secret("snmp-priv")
    if nouveaux or not re.fullmatch(r"[A-Za-z0-9]{32}", a or "") or not re.fullmatch(r"[A-Za-z0-9]{32}", p or ""):
        alpha = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
        a = "".join(secrets.choice(alpha) for _ in range(32))
        p = "".join(secrets.choice(alpha) for _ in range(32))
        poser_secret("snmp-auth", a)
        poser_secret("snmp-priv", p)
    return a, p

# ------------------------------------------------------------------ 3. DNS DYNAMIQUE (client HTTPS maison)
class SansRedirection(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None   # une redirection devient une erreur : aucun secret ne part ailleurs


def contexte_tls():
    """Vérification TLS normale (autorités du système). Sur le banc SEULEMENT : autorité d'essai du banc."""
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ca = os.path.join(DOSSIER, "banc-ca.pem")
    if banc() and conf()["banc"]["url"] and os.path.isfile(ca):
        ctx.load_verify_locations(ca)
    return ctx


def https(url, methode="GET", entetes=None, corps=None, maxi=65536, delai=20):
    """Requête HTTPS bornée : https seulement, aucune redirection, aucun mandataire, 64 Ko au plus.
    Renvoie (statut, octets) ; lève Refus("injoignable") si la connexion échoue."""
    if not url.startswith("https://"):
        raise Refus("https")
    ouvreur = urllib.request.build_opener(urllib.request.ProxyHandler({}), SansRedirection,
                                          urllib.request.HTTPSHandler(context=contexte_tls()))
    h = {"User-Agent": "IA-N-Pare-feu/1 (+https://github.com/ElectroniSafe/ia-n-pare-feu)", **(entetes or {})}
    req = urllib.request.Request(url, data=corps, method=methode, headers=h)
    try:
        with ouvreur.open(req, timeout=delai) as r:
            return r.status, r.read(maxi + 1)[:maxi]
    except urllib.error.HTTPError as e:
        try:
            b = e.read(maxi)
        except OSError:
            b = b""
        e.close()
        return e.code, b
    except (urllib.error.URLError, OSError, ValueError, ssl.SSLError):
        raise Refus("injoignable")


def base_fournisseur(f):
    u = conf()["banc"]["url"]
    if banc() and re.fullmatch(r"https://198\.51\.100\.\d{1,3}(:\d{1,5})?", u or ""):
        return u   # banc : faux fournisseur HTTPS dans rp-net (198.51.100.0/24), autorité d'essai
    return FOURNISSEURS_DDNS[f]["base"]


def nom_complet(cfg):
    n = cfg.get("nom", "")
    suf = FOURNISSEURS_DDNS.get(cfg.get("fournisseur"), {}).get("suffixe", "")
    return n + suf if suf and not n.endswith(suf) else n


def ip_publique(cfg):
    """Adresse IPv4 publique actuelle (jamais envoyée ailleurs qu'au service de détection choisi)."""
    det = cfg.get("detection", "interface")
    if det == "interface":
        pub = sorted(a for a in adresses_box() if _ip(a) and _ip(a).is_global)
        return pub[0] if pub else ""
    if det == "banc" and banc():
        url = base_fournisseur(cfg.get("fournisseur", "duckdns")) + "/ip"
    elif det == "perso":
        url = cfg.get("url_detection", "")
        if not url_https_publique(url):
            raise Refus("detection")
    elif det in DETECTIONS:
        url = DETECTIONS[det]
    else:
        raise Refus("detection")
    code, b = https(url, maxi=4096)
    if code != 200:
        raise Refus("detection")
    t = b.decode("ascii", "replace")
    m = re.search(r"(?m)^ip=(\S+)$", t) if det == "cloudflare" else None
    v = (m.group(1) if m else t).strip()
    a = _ip(v)
    if a is None or a.version != 4 or not (a.is_global or banc()):
        raise Refus("detection")
    return str(a)


def ip_seconde_source(cfg):
    """Audit SYS-9 : seconde source pour confirmer un CHANGEMENT d'adresse publique. Adresse publique d'une carte de la
    box si la détection passe par un service ; sinon l'autre service de détection, seulement si l'administrateur a
    déjà accepté les transferts hors UE (hors_ue). None : pas de seconde source -> confirmation par une seconde lecture
    concordante à la passe suivante (5 min)."""
    det = cfg.get("detection", "interface")
    if det == "banc":
        return None
    if det != "interface":
        pub = sorted(a for a in adresses_box() if _ip(a) and _ip(a).is_global)
        if pub:
            return pub[0]
    if cfg.get("hors_ue"):
        for autre in ("cloudflare", "ipify"):
            if autre != det:
                try:
                    return ip_publique(dict(cfg, detection=autre))
                except Refus:
                    continue
    return None


def confirmer_changement_ip(cfg, st, ip):
    """True si le changement vers ip est confirmé (seconde source concordante, ou même lecture à la passe
    précédente). Désaccord -> évènement IMPORTANT, aucune mise à jour du nom."""
    seconde = ip_seconde_source(cfg)
    if seconde is not None:
        if seconde == ip:
            return True
        C.evenement("important", "systeme", "box", "sys.msg.ddns_desaccord", nom=nom_complet(cfg), source1=ip,
                    source2=seconde)
        poser_etat("ddns", ip_a_confirmer="", verifie=time.time())
        return False
    if st.get("ip_a_confirmer") == ip:
        return True
    poser_etat("ddns", ip_a_confirmer=ip, verifie=time.time())
    return False


def _basic(utilisateur, secret):
    return "Basic " + base64.b64encode(f"{utilisateur}:{secret}".encode()).decode()


def _cloudflare(cfg, secret, methode, chemin, corps=None):
    base = base_fournisseur("cloudflare")
    code, b = https(base + "/client/v4" + chemin, methode,
                    {"Authorization": "Bearer " + secret, "Content-Type": "application/json"},
                    json.dumps(corps).encode() if corps is not None else None)
    try:
        r = json.loads(b.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise Refus("reponse")
    if code != 200 or not isinstance(r, dict) or not r.get("success"):
        raise Refus("refuse" if code in (401, 403) else "reponse")
    return r.get("result")


def _cloudflare_zone(cfg, secret):
    zone = cfg.get("zone", "")
    res = _cloudflare(cfg, secret, "GET", "/zones?name=" + urllib.parse.quote(zone))
    if not isinstance(res, list) or not res or not re.fullmatch(r"[0-9a-f]{32}", str(res[0].get("id", ""))):
        raise Refus("zone")
    return res[0]["id"]


def ddns_envoyer(cfg, secret, ip):
    """Mise à jour chez le fournisseur. Renvoie l'adresse appelée SANS requête (pour le journal des envois)."""
    f, nom = cfg["fournisseur"], nom_complet(cfg)
    base = base_fournisseur(f)
    if f == "duckdns":
        sous = nom[: -len(".duckdns.org")] if nom.endswith(".duckdns.org") else nom
        q = urllib.parse.urlencode({"domains": sous, "token": secret, "ip": ip})
        code, b = https(f"{base}/update?{q}")
        if code != 200 or not b.strip().startswith(b"OK"):
            raise Refus("refuse" if b.strip().startswith(b"KO") else "reponse")
        return base + "/update"
    if f in ("dynu", "noip", "ovh"):
        params = {"hostname": nom, "myip": ip}
        if f == "ovh":
            params = {"system": "dyndns", **params}
        code, b = https(f"{base}/nic/update?" + urllib.parse.urlencode(params),
                        entetes={"Authorization": _basic(cfg["utilisateur"], secret)})
        r = b.decode("ascii", "replace").strip().split(" ")[0].lower()
        if code == 200 and r in ("good", "nochg"):
            return base + "/nic/update"
        raise Refus({"badauth": "refuse", "nohost": "nom", "notfqdn": "nom", "abuse": "abus",
                     "911": "fournisseur", "!donator": "refuse"}.get(r, "reponse"))
    if f == "cloudflare":
        zid = _cloudflare_zone(cfg, secret)
        recs = _cloudflare(cfg, secret, "GET", f"/zones/{zid}/dns_records?type=A&name=" + urllib.parse.quote(nom))
        corps = {"type": "A", "name": nom, "content": ip, "ttl": 120, "proxied": False}
        if isinstance(recs, list) and recs and re.fullmatch(r"[0-9a-f]{32}", str(recs[0].get("id", ""))):
            _cloudflare(cfg, secret, "PUT", f"/zones/{zid}/dns_records/{recs[0]['id']}", corps)
        else:
            _cloudflare(cfg, secret, "POST", f"/zones/{zid}/dns_records", corps)
        return base + "/client/v4/zones/…/dns_records"
    raise Refus("fournisseur")


def empreinte_cible(cfg):
    return hashlib.sha256(json.dumps([cfg.get("fournisseur"), nom_complet(cfg), cfg.get("utilisateur"),
                                      cfg.get("zone")]).encode()).hexdigest()[:16]


DDNS_PAUSE_ERREUR = 1800   # après un refus du fournisseur : 30 min sans réessayer (évite un blocage pour abus)


def ddns(forcer=False):
    """Vérifie l'adresse publique ; envoie une mise à jour SEULEMENT si elle a changé (ou si le nom,
    le fournisseur ou le compte ont changé, ou sur demande). Renvoie "inchange", "maj", "inactif" ou une erreur."""
    cfg = conf()["ddns"]
    if not cfg["actif"]:
        return "inactif"
    drapeau = os.path.join(DOSSIER, "ddns-forcer")
    if os.path.exists(drapeau):
        forcer = True
        os.unlink(drapeau)
    secret = lire_secret("ddns")
    if not secret:
        poser_etat("ddns", erreur="secret", verifie=time.time())
        return "secret"
    st = etat("ddns")
    try:
        ip = ip_publique(cfg)
    except Refus as e:
        poser_etat("ddns", erreur=e.code, verifie=time.time())
        return e.code
    if not ip:
        poser_etat("ddns", erreur="detection", verifie=time.time())
        return "detection"
    cible = empreinte_cible(cfg)
    if not forcer and st.get("ip") == ip and st.get("cible") == cible and not st.get("erreur"):
        poser_etat("ddns", verifie=time.time())
        return "inchange"
    if not forcer and st.get("erreur") and time.time() - st.get("essai", 0) < DDNS_PAUSE_ERREUR and st.get("ip_essai") == ip:
        return "pause"
    # audit SYS-9 : un CHANGEMENT d'adresse (déjà publiée) n'est publié qu'une fois confirmé par deux sources
    if not forcer and st.get("ip") and st.get("ip") != ip and not confirmer_changement_ip(cfg, st, ip):
        return "a_confirmer"
    try:
        adresse = ddns_envoyer(cfg, secret, ip)
    except Refus as e:
        noter_envoi("ddns", FOURNISSEURS_DDNS[cfg["fournisseur"]]["base"], {"nom": nom_complet(cfg), "ip": ip}, e.code)
        poser_etat("ddns", erreur=e.code, essai=time.time(), ip_essai=ip, verifie=time.time())
        C.evenement("important", "systeme", "box", "sys.msg.ddns_erreur", nom=nom_complet(cfg), erreur=e.code)
        return e.code
    noter_envoi("ddns", adresse, {"nom": nom_complet(cfg), "ip": ip}, "ok")
    poser_etat("ddns", ip=ip, cible=cible, erreur="", maj=time.time(), verifie=time.time(),
               envois=st.get("envois", 0) + 1, ip_a_confirmer="")
    if st.get("ip") and st.get("ip") != ip:
        # audit SYS-9 : changement de l'adresse publique = évènement IMPORTANT avec l'ancienne et la nouvelle
        C.evenement("important", "systeme", "box", "sys.msg.ddns_change", nom=nom_complet(cfg), ancienne=st["ip"],
                    nouvelle=ip)
    else:
        C.evenement("info", "systeme", "box", "sys.msg.ddns_maj", nom=nom_complet(cfg))
    return "maj"


def acme_txt(action, domaine, valeur):
    """Défi DNS-01 posé par l'API du fournisseur DNS dynamique (DuckDNS, Cloudflare)."""
    cfg = conf()["ddns"]
    secret = lire_secret("ddns")
    f = cfg["fournisseur"]
    if not secret or not FOURNISSEURS_DDNS.get(f, {}).get("txt"):
        raise Refus("fournisseur")
    if not re.fullmatch(r"[A-Za-z0-9_-]{20,128}", valeur or "") and action == "auth":
        raise Refus("parametre")
    base = base_fournisseur(f)
    if f == "duckdns":
        nom = nom_complet(cfg)
        if domaine != nom:
            raise Refus("nom")
        q = {"domains": nom[: -len(".duckdns.org")] if nom.endswith(".duckdns.org") else nom, "token": secret,
             "txt": valeur if action == "auth" else "removed", "verbose": "true"}
        if action != "auth":
            q["clear"] = "true"
        code, b = https(f"{base}/update?" + urllib.parse.urlencode(q))
        if code != 200 or not b.strip().startswith(b"OK"):
            raise Refus("reponse")
        noter_envoi("certificat", base + "/update", {"nom": nom, "txt": "défi ACME" if action == "auth" else "effacé"}, "ok")
        return
    zid = _cloudflare_zone(cfg, secret)
    nom_txt = "_acme-challenge." + domaine
    if action == "auth":
        _cloudflare(cfg, secret, "POST", f"/zones/{zid}/dns_records",
                    {"type": "TXT", "name": nom_txt, "content": valeur, "ttl": 60})
    else:
        recs = _cloudflare(cfg, secret, "GET", f"/zones/{zid}/dns_records?type=TXT&name=" + urllib.parse.quote(nom_txt))
        for r in recs if isinstance(recs, list) else []:
            if re.fullmatch(r"[0-9a-f]{32}", str(r.get("id", ""))):
                _cloudflare(cfg, secret, "DELETE", f"/zones/{zid}/dns_records/{r['id']}")
    noter_envoi("certificat", base + "/client/v4/zones/…/dns_records", {"nom": nom_txt}, "ok")

# ------------------------------------------------------------------ 4. CERTIFICAT LET'S ENCRYPT (certbot, Apache-2.0)
CERTBOT = "/usr/bin/certbot"
HOOK = f"{PY} -I -B {AGENT}"      # chaîne CONSTANTE : certbot passe ses crochets par un shell
ATTENTE_DNS = 60                  # secondes laissées à la propagation du TXT (banc : 2 s)
COMMENTAIRE_ACME = "ianpf-systeme acme"


def certbot():
    """certbot de la distribution. Banc SEULEMENT (MODE=banc) : un certbot simulé posé par banc/preuve-systeme.sh
    dans /run/ianpf-banc-systeme/ peut le remplacer, quand aucun serveur ACME d'essai (pebble) n'est installable."""
    alt = os.environ.get("IANPF_CERTBOT_BANC", "")
    if alt and banc() and re.fullmatch(r"/run/ianpf-banc-systeme/[a-z-]{1,32}", alt) and os.path.isfile(alt):
        return alt
    return CERTBOT


def certbot_base():
    return [certbot(), "--non-interactive", "--config-dir", ACME_CONF, "--work-dir", ACME_TRAVAIL,
            "--logs-dir", ACME_JOURNAUX, "--max-log-backups", "5"]


def serveur_acme(cfg):
    u = conf()["banc"]["acme"]
    if banc() and re.fullmatch(r"https://198\.51\.100\.\d{1,3}(:\d{1,5})?/[A-Za-z0-9/_-]{1,40}", u or ""):
        return u
    return ACME["essai" if cfg.get("serveur") == "essai" else "production"]


def env_certbot():
    e = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8", "HOME": "/root"}
    ca = os.path.join(DOSSIER, "banc-ca.pem")
    if banc() and conf()["banc"]["acme"] and os.path.isfile(ca):
        e["REQUESTS_CA_BUNDLE"] = ca   # banc : serveur ACME d'essai (pebble) signé par l'autorité du banc
    return e


def openssl(*args, entree=None):
    try:
        return subprocess.run(["openssl", *args], input=entree, capture_output=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return subprocess.CompletedProcess(args, 99, b"", b"")


def lire_pem(chemin, maxi=256 * 1024):
    return lire_acme(chemin, maxi) if chemin.startswith(ACME_CONF + "/") else lire(chemin, maxi)


def info_cert(chemin):
    """{"sujet", "emetteur", "fin" (epoch), "noms": [...], "sha256"} ou {} si illisible."""
    b = lire_pem(chemin)
    if not b:
        return {}
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        c = x509.load_pem_x509_certificate(b)
        try:
            noms = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            noms = []
        fin = getattr(c, "not_valid_after_utc", None) or c.not_valid_after.replace(tzinfo=datetime.timezone.utc)
        return {"sujet": c.subject.rfc4514_string(), "emetteur": c.issuer.rfc4514_string(), "fin": fin.timestamp(),
                "noms": list(noms), "sha256": c.fingerprint(hashes.SHA256()).hex(), "autosigne": c.subject == c.issuer}
    except Exception:
        return {}


def cle_correspond(cert, cle):
    a = openssl("x509", "-in", cert, "-noout", "-pubkey").stdout
    b = openssl("pkey", "-in", cle, "-pubout").stdout
    return bool(a) and a == b


def installer_cert(fullchain, privkey, origine):
    """Pose le certificat de l'interface (copie atomique, clé 0640 root:ianpf-ui) et redémarre l'interface.
    Le certificat auto-signé d'origine est gardé une fois pour toutes dans tls/autosigne/ (repli)."""
    if not cle_correspond(fullchain, privkey):
        raise Refus("cle")
    actuel = info_cert(os.path.join(TLS, "cert.pem"))
    dossier(TLS_AUTOSIGNE, 0o700)
    if actuel.get("autosigne") and not os.path.exists(os.path.join(TLS_AUTOSIGNE, "cert.pem")):
        shutil.copy2(os.path.join(TLS, "cert.pem"), os.path.join(TLS_AUTOSIGNE, "cert.pem"))
        shutil.copy2(os.path.join(TLS, "cle.pem"), os.path.join(TLS_AUTOSIGNE, "cle.pem"))
        os.chmod(os.path.join(TLS_AUTOSIGNE, "cle.pem"), 0o600)
    gid = gid_de("ianpf-ui")
    cle, chaine = lire_pem(privkey, 64 * 1024), lire_pem(fullchain)
    if not cle or not chaine:
        raise Refus("fichier")
    ecrire(os.path.join(TLS, "cle.pem"), cle, 0o640, 0, gid)
    ecrire(os.path.join(TLS, "cert.pem"), chaine, 0o644, 0, gid)
    subprocess.run(["systemctl", "restart", "ianpf-ui"], capture_output=True, timeout=120)
    C.evenement("info", "systeme", "box", "sys.msg.cert_pose", origine=origine,
                nom=", ".join(info_cert(os.path.join(TLS, "cert.pem")).get("noms", []))[:200])


def repli_autosigne(raison):
    """Retour au certificat auto-signé d'origine (fonction coupée, ou certificat public expiré)."""
    c, k = os.path.join(TLS_AUTOSIGNE, "cert.pem"), os.path.join(TLS_AUTOSIGNE, "cle.pem")
    if not os.path.isfile(c) or not os.path.isfile(k):
        return False
    if info_cert(os.path.join(TLS, "cert.pem")).get("sha256") == info_cert(c).get("sha256"):
        return True
    installer_cert(c, k, "autosigne")
    C.evenement("important", "systeme", "box", "sys.msg.cert_repli", raison=raison)
    return True


def _ecoute_80(attente=ACME_ATTENTE_S):
    """Quelqu'un (ianpf-blocage) écoute-t-il BOX_IP:80 ? Essais toutes les secondes pendant « attente »."""
    ip = C.lire_conf().get("BOX_IP", "")
    if not C.ipv4(ip):
        return False
    fin = time.time() + attente
    while True:
        try:
            with socket.create_connection((ip, 80), timeout=1):
                return True
        except OSError:
            pass
        if time.time() >= fin:
            return False
        time.sleep(1)


def preparer_webroot():
    """D-SYS-1b : crée le dossier des jetons (0755, root ; certbot y écrit les jetons 0644) et attend que
    ianpf-blocage écoute BOX_IP:80. True -> --webroot ; False -> dossier retiré, repli --standalone."""
    try:
        if os.path.islink(ACME_WEBROOT):
            return False
        dossier(ACME_WEBROOT, 0o755)
        dossier(os.path.join(ACME_WEBROOT, ".well-known"), 0o755)
        dossier(os.path.join(ACME_WEBROOT, ".well-known", "acme-challenge"), 0o755)
    except (OSError, Refus):
        retirer_webroot()
        return False
    if _ecoute_80():
        return True
    retirer_webroot()
    return False


def retirer_webroot():
    if os.path.isdir(ACME_WEBROOT) and not os.path.islink(ACME_WEBROOT):
        shutil.rmtree(ACME_WEBROOT, ignore_errors=True)


def args_http01(webroot):
    """--webroot si ianpf-blocage sert le dossier des jetons, sinon --standalone. Dans les deux cas le port 80 n'est
    ouvert sur Internet que pendant l'opération (crochets acme-port + ouverture/fermeture autour de certbot)."""
    crochets = ["--pre-hook", HOOK + " acme-port ouvrir", "--post-hook", HOOK + " acme-port fermer"]
    if webroot:
        return ["--webroot", "-w", ACME_WEBROOT, "--preferred-challenges", "http"] + crochets
    return ["--standalone", "--preferred-challenges", "http", "--http-01-port", "80"] + crochets


def certificat():
    """Cycle complet, idempotent (unité ianpf-certificat, chaque jour et sur demande) :
    fonction coupée -> retour à l'auto-signé ; sinon demande (ou renouvellement si < 30 j), pose,
    et repli sur l'auto-signé si le certificat public expire dans moins de 7 jours."""
    cfg = conf()["certificat"]
    live = os.path.join(ACME_CONF, "live", "ianpf")
    if not cfg["actif"]:
        acme_port("fermer")   # D-SYS-1 : fonction coupée = port 80 fermé, ancienne règle retirée
        repli_autosigne("inactif")
        poser_etat("certificat", statut="inactif")
        return "inactif"
    if not os.path.exists(certbot()):
        poser_etat("certificat", statut="erreur", erreur="certbot")
        return "certbot"
    dossier(ACME_CONF, 0o700); dossier(ACME_TRAVAIL, 0o700); dossier(ACME_JOURNAUX, 0o750)
    demande = hashlib.sha256(json.dumps([cfg["nom"], cfg["methode"], serveur_acme(cfg)]).encode()).hexdigest()[:16]
    st = etat("certificat")
    info = info_cert(os.path.join(live, "fullchain.pem"))
    webroot = cfg["methode"] != "dns" and preparer_webroot()   # D-SYS-1b
    if st.get("demande") != demande or not info or cfg["nom"] not in info.get("noms", []):
        cmd = certbot_base() + ["certonly", "--agree-tos", "--no-eff-email", "--cert-name", "ianpf", "-d", cfg["nom"],
                                "--server", serveur_acme(cfg), "--key-type", "ecdsa", "--elliptic-curve", "secp256r1",
                                "--force-renewal"]
        cmd += ["-m", cfg["courriel"]] if cfg["courriel"] else ["--register-unsafely-without-email"]
        if cfg["methode"] == "dns":
            cmd += ["--manual", "--preferred-challenges", "dns", "--manual-auth-hook", HOOK + " acme-hook auth",
                    "--manual-cleanup-hook", HOOK + " acme-hook nettoyer"]
        else:
            cmd += args_http01(webroot)
        operation = "demande"
    else:
        cmd = certbot_base() + ["renew", "--cert-name", "ianpf"]
        if cfg["methode"] != "dns":   # D-SYS-1b : la méthode du moment remplace celle enregistrée au premier certificat
            cmd += args_http01(webroot)
        operation = "renouvellement"
    http = cfg["methode"] != "dns"
    try:
        # D-SYS-1 : HTTP-01 -> port 80 ouvert AVANT certbot (aussi pour « renew », dont les crochets enregistrés
        # rappellent acme-port) ; ouverture refusée = certbot NON lancé ; fermé dans tous les cas (finally)
        if http and not acme_port("ouvrir"):
            C.evenement("important", "systeme", "box", "sys.msg.cert_echec", operation="port80", nom=cfg["nom"])
            ok = False
        else:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=900, env=env_certbot())
            ok = r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        ok = False
    finally:
        if http:
            acme_port("fermer")
            retirer_webroot()   # D-SYS-1b : plus de jetons servis ni d'écoute BOX_IP:80 pour eux
    info = info_cert(os.path.join(live, "fullchain.pem"))
    valide = bool(info) and cfg["nom"] in info.get("noms", []) and info["fin"] > time.time() + 7 * 86400
    if valide:
        if info_cert(os.path.join(TLS, "cert.pem")).get("sha256") != info["sha256"]:
            installer_cert(os.path.join(live, "fullchain.pem"), os.path.join(live, "privkey.pem"), "letsencrypt")
        # la demande en cours est « servie » dès qu'un certificat valable pour ce nom existe
        poser_etat("certificat", statut="ok", erreur="" if ok else operation, demande=demande, fin=info["fin"],
                   noms=info["noms"], emetteur=info["emetteur"][:200], essai=time.time())
        return "ok"
    repli_autosigne("echec")
    poser_etat("certificat", statut="erreur", erreur=operation, essai=time.time())
    C.evenement("important", "systeme", "box", "sys.msg.cert_echec", operation=operation, nom=cfg["nom"])
    return "erreur"


def acme_hook(quoi):
    """Crochets DNS-01 appelés par certbot (variables CERTBOT_DOMAIN, CERTBOT_VALIDATION)."""
    dom = os.environ.get("CERTBOT_DOMAIN", "").lower()
    val = os.environ.get("CERTBOT_VALIDATION", "")
    if dom != conf()["certificat"]["nom"]:
        raise SystemExit("domaine inattendu")
    acme_txt("auth" if quoi == "auth" else "nettoyer", dom, val)
    if quoi == "auth":
        time.sleep(2 if banc() else ATTENTE_DNS)


PARE_FEU = os.environ.get("IANPF_PARE_FEU_BIN", "/opt/ianpf/bin/ianpf-pare-feu")
ACME_MINUTES = 15   # >= délai de certbot (900 s), jamais plus : le noyau referme seul à l'échéance


def _retirer_ancienne_regle_80():
    """Audit SYS-1 (D-SYS-1) : une règle « tcp dport 80 accept » posée en TÊTE de box par une ancienne version
    (commentée « ianpf-systeme acme », ou sans commentaire en toute première règle) est retirée, par handle."""
    poser_regle(COMMENTAIRE_ACME, "")
    r = nft("-a", "list", "chain", "inet", "ianpf", "box")
    for l in (r.stdout or "").splitlines():
        l = l.strip()
        if not l or l.startswith(("chain ", "type ", "policy ", "}")) or l.endswith("{"):
            continue
        m = re.fullmatch(r"tcp dport 80 accept # handle (\d+)", l)   # PREMIÈRE règle seulement
        if m:
            nft("delete", "rule", "inet", "ianpf", "box", "handle", m.group(1))
        break


def acme_port(quoi):
    """HTTP-01 (audit SYS-1, contrat D-SYS-1 de l'agent filtrage) : port 80 ouvert depuis Internet par l'ensemble
    « acme_ouvert » du pare-feu (règle APRÈS menaces, bannis et quarantaines), pour ACME_MINUTES au plus : le noyau
    referme seul même si certbot est tué. Plus aucune règle posée en tête de chaîne. Renvoie True si l'état voulu est
    atteint (« ouvrir » : ouvert ; « fermer » : fermé ou pare-feu absent)."""
    if quoi == "ouvrir":
        _retirer_ancienne_regle_80()
    arg = ["on", str(ACME_MINUTES)] if quoi == "ouvrir" else ["off"]
    try:
        r = subprocess.run([PARE_FEU, "--acme", *arg], capture_output=True, text=True, timeout=60,
                           env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8"})
        ok = r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        ok = False
    if quoi == "fermer":
        _retirer_ancienne_regle_80()
    return ok

# ------------------------------------------------------------------ 5. RAPPORTS (HTML imprimable, PDF si WeasyPrint)
TYPES_HORS_COMPTE = ("demarrage", "liberation", "admin", "inventaire-conseil", "inventaire-etat", "objets",
                     "mot-de-passe-verif", "systeme")
TYPES_MENACES = ("menace-bloquee", "dns", "bannissement", "alerte")


def periode(kind, maintenant=None):
    """(début, fin, identifiant) en heure locale : semaine précédente (lundi -> lundi), mois précédent,
    ou les 7 derniers jours (« maintenant »)."""
    m = datetime.datetime.fromtimestamp(maintenant or time.time())
    if kind == "hebdo":
        fin = (m - datetime.timedelta(days=m.weekday())).replace(hour=0, minute=0, second=0, microsecond=0)
        debut = fin - datetime.timedelta(days=7)
        a, s, _j = debut.isocalendar()
        return debut.timestamp(), fin.timestamp(), f"hebdo-{a}-S{s:02d}"
    if kind == "mensuel":
        fin = m.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        debut = (fin - datetime.timedelta(days=1)).replace(day=1)
        return debut.timestamp(), fin.timestamp(), f"mensuel-{debut.year}-{debut.month:02d}"
    if kind == "maintenant":
        return (m - datetime.timedelta(days=7)).timestamp(), m.timestamp(), "maintenant-" + m.strftime("%Y%m%d-%H%M")
    raise Refus("parametre")


def _jour(ts):
    return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d")


def _sauvegardes():
    try:
        r = subprocess.run([SAUV_BIN, "etat"], capture_output=True, text=True, timeout=30,
                           env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8"})
        e = dict(re.findall(r"(?m)^([a-z_]{1,20})=([0-9a-z]{0,20})$", r.stdout))
    except (OSError, subprocess.SubprocessError):
        e = {}
    return {"pret": e.get("monte") == "oui", "nb": int(e["nb"]) if e.get("nb", "").isdigit() else 0,
            "pct": int(e["pct"]) if e.get("pct", "").isdigit() else 0,
            "gel": e.get("gel", "") if e.get("gel", "") in ("rancon", "recul", "saut") else ""}


def donnees_rapport(kind, maintenant=None, evts=None, etat_box=None, sauv=None, maj=None):
    """Synthèse de la période, sans aucune adresse IP SEULE : chaque machine est nommée par nom_machine()
    (« PC-COMPTA (Dell, 192.168.10.23) ») ; une machine sans nom connu est « sans nom (adresse) »."""
    debut, fin, ident = periode(kind, maintenant)
    evts = evts if evts is not None else lire_evenements_depuis(debut - 1, 200000)
    evts = [e for e in evts if debut <= e.get("ts", 0) < fin]
    etat_box = etat_box if etat_box is not None else C.charger_etat()
    compte = [e for e in evts if e.get("type") not in TYPES_HORS_COMPTE]

    def nom(ip):
        n = C.nom_machine(ip)
        return {"nom": n, "nomme": n != ip}
    jours = {}
    for e in compte:
        j = _jour(e["ts"])
        if e.get("cle") in ("msg.isolee", "msg.banni"):
            jours[j] = "rouge"
        elif e.get("gravite") in ("critique", "important") and jours.get(j) != "rouge":
            jours[j] = "orange"
    n_jours = max(1, round((fin - debut) / 86400))
    feu_jours = {"rouge": sum(1 for v in jours.values() if v == "rouge"),
                 "orange": sum(1 for v in jours.values() if v == "orange")}
    feu_jours["vert"] = max(0, n_jours - feu_jours["rouge"] - feu_jours["orange"])
    recents = [e for e in compte if e["ts"] > fin - 86400]
    if etat_box.get("isolees") or any(e.get("cle") in ("msg.isolee", "msg.banni") for e in recents):
        feu = "rouge"
    elif any(e.get("gravite") in ("critique", "important") for e in recents):
        feu = "orange"
    else:
        feu = "vert"
    isolements = []
    for e in evts:
        if e.get("cle") in ("msg.isolee", "msg.isolee_main") and C.ipv4(e.get("machine", "")):
            isolements.append({**nom(e["machine"]), "quand": datetime.datetime.fromtimestamp(e["ts"]).strftime("%Y-%m-%d %H:%M"),
                               "motif": str((e.get("params") or {}).get("raison", ""))[:200],
                               "libere": any(x.get("cle") == "msg.liberee" and x.get("machine") == e["machine"]
                                             and x["ts"] > e["ts"] for x in evts)})
    domaines, machines = {}, {}
    for e in compte:
        if e.get("type") == "dns":
            d = str((e.get("params") or {}).get("nom", ""))[:120]
            if d:
                domaines[d] = domaines.get(d, 0) + 1
        if e.get("gravite") in ("critique", "important") and C.ipv4(e.get("machine", "")) and C.interne(e["machine"]):
            machines[e["machine"]] = machines.get(e["machine"], 0) + 1
    if maj is None:
        mj = lire_json(MAJ_ETAT, {})
        maj = {"courante": str(mj.get("courante", ""))[:40], "date": str(mj.get("date", ""))[:19].replace("T", " "),
               "precedente": str(mj.get("precedente", ""))[:40]}
    return {
        "id": ident, "type": kind, "debut": _jour(debut), "fin": _jour(fin - 1), "cree": time.strftime("%Y-%m-%d %H:%M"),
        "box": socket.gethostname()[:63], "feu": feu, "feu_jours": feu_jours,
        "menaces": sum(1 for e in compte if e.get("type") in TYPES_MENACES),
        "critiques": sum(1 for e in compte if e.get("gravite") == "critique"),
        "importants": sum(1 for e in compte if e.get("gravite") == "important"),
        "isolements": isolements[-20:],
        "isolees_maintenant": [nom(ip) for ip in sorted(etat_box.get("isolees", {})) if C.ipv4(ip)][:20],
        "top_domaines": [{"nom": d, "n": n} for d, n in sorted(domaines.items(), key=lambda x: (-x[1], x[0]))[:10]],
        "top_machines": [{**nom(ip), "n": n} for ip, n in sorted(machines.items(), key=lambda x: (-x[1], x[0]))[:10]],
        "sauvegardes": sauv if sauv is not None else _sauvegardes(),
        "maj": maj,
    }


def traducteur(lang):
    """Textes de la brique (ui/langues/systeme/<code>.json), repli sur le français."""
    base = os.path.join(UI, "langues", "systeme")
    fr = lire_json(os.path.join(base, "fr.json"), {})
    t = lire_json(os.path.join(base, f"{lang}.json"), {}) if lang in CODES else {}

    def _(cle, **p):
        modele = t.get(cle) or fr.get(cle) or cle
        try:
            return modele.format(**p)
        except (KeyError, IndexError, ValueError):
            return modele
    return _


def rendre_rapport(d, lang, css_en_ligne=True):
    """HTML autonome du rapport (gabarit ui/gabarits/rapport.html). css_en_ligne : courriel et PDF ;
    sinon feuille /statique/rapport.css (l'interface interdit les styles en ligne : CSP)."""
    from jinja2 import Environment, FileSystemLoader, select_autoescape
    env = Environment(loader=FileSystemLoader(os.path.join(UI, "gabarits")), autoescape=select_autoescape(["html"]))
    css = ""
    if css_en_ligne:
        b = lire(os.path.join(UI, "statique", "rapport.css"), 64 * 1024)
        css = b.decode("utf-8", "replace") if b else ""
    return env.get_template("rapport.html").render(r=d, _=traducteur(lang), lang=lang, css=css, en_ligne=css_en_ligne)


def pdf(html, sortie):
    """PDF par WeasyPrint (BSD-3-Clause) s'il est installé, SANS aucun accès réseau ni fichier : sinon rien."""
    try:
        from weasyprint import HTML
    except Exception:
        return False

    def aucun(url, *a, **k):
        raise ValueError("ressource externe refusée")
    try:
        HTML(string=html, url_fetcher=aucun).write_pdf(sortie)
        os.chmod(sortie, 0o640)
        return True
    except Exception as e:
        journal("PDF impossible :", type(e).__name__)
        return False


def purger_rapports(jours=RAPPORTS_JOURS):
    """Conservation : les RAPPORTS_MAX rapports les plus récents ET de moins de « jours » jours (audit SYS-7 : douze
    rapports mensuels faisaient un an de données par machine) ; les autres (JSON, HTML, PDF) sont effacés."""
    try:
        noms = [n[:-5] for n in os.listdir(RAPPORTS) if n.endswith(".json") and RE_ID_RAPPORT.fullmatch(n[:-5])]
    except OSError:
        return 0
    noms.sort(key=lambda n: os.path.getmtime(os.path.join(RAPPORTS, n + ".json")), reverse=True)
    limite = time.time() - jours * 86400
    n = 0
    for vieux in noms[RAPPORTS_MAX:] + [x for x in noms[:RAPPORTS_MAX]
                                        if os.path.getmtime(os.path.join(RAPPORTS, x + ".json")) < limite]:
        for f in os.listdir(RAPPORTS):
            if f.startswith(vieux + "."):
                os.unlink(os.path.join(RAPPORTS, f)); n += 1
    return n


def langues_rapport():
    lang = C.lire_conf().get("LANGUE", "fr")
    return ["fr"] + ([lang] if lang in CODES and lang != "fr" else [])


def envoyer_rapport(d, courriel):
    """Courriel (sendmail de la box, comme les alertes) : texte + HTML (langue de l'interface) + PDF joints."""
    from email.message import EmailMessage
    lang = langues_rapport()[-1]
    _ = traducteur(lang)
    m = EmailMessage()
    m["To"] = courriel
    m["Subject"] = "[IA-N Pare-feu] " + _("sys.rap.sujet_" + d["type"], debut=d["debut"], fin=d["fin"], box=d["box"])
    m.set_content(_("sys.rap.courriel_texte", debut=d["debut"], fin=d["fin"], menaces=d["menaces"],
                    isolements=len(d["isolements"]), feu=_("sys.rap.feu_" + d["feu"])))
    m.add_alternative(rendre_rapport(d, lang, True), subtype="html")
    for l in langues_rapport():
        p = os.path.join(RAPPORTS, f"{d['id']}.{l}.pdf")
        b = lire(p, 8 * 1024 * 1024)
        if b:
            m.add_attachment(b, maintype="application", subtype="pdf", filename=f"ianpf-{d['id']}-{l}.pdf")
    try:
        r = subprocess.run(["/usr/sbin/sendmail", "-t", "-oi"], input=m.as_bytes(), capture_output=True, timeout=60)
        ok = r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        ok = False
    noter_envoi("rapports", "courriel:" + courriel, {"rapport": d["id"], "pieces": "HTML + PDF"}, "ok" if ok else "echec")
    return ok


def rapport(kind, envoyer=None):
    cfg = conf()["rapports"]
    if kind in ("hebdo", "mensuel") and not cfg[kind]:
        return "inactif"
    d = donnees_rapport(kind)
    dossier(RAPPORTS, 0o750, 0, gid_de("ianpf-ui"))
    ecrire_json(os.path.join(RAPPORTS, d["id"] + ".json"), d, 0o640)
    for lang in langues_rapport():
        pdf(rendre_rapport(d, lang, True), os.path.join(RAPPORTS, f"{d['id']}.{lang}.pdf"))
    purger_rapports()
    envoyer = cfg["envoyer"] if envoyer is None else envoyer
    dest = cfg["courriel"] or C.lire_conf().get("ALERTE_COURRIEL", "")
    if envoyer and RE_COURRIEL.fullmatch(dest or ""):
        envoyer_rapport(d, dest)
    poser_etat("rapports", dernier=d["id"], quand=time.time())
    C.evenement("info", "systeme", "box", "sys.msg.rapport", id=d["id"])
    return d["id"]


def liste_rapports():
    try:
        noms = [n[:-5] for n in os.listdir(RAPPORTS) if n.endswith(".json") and RE_ID_RAPPORT.fullmatch(n[:-5])]
    except OSError:
        return []
    out = []
    for n in sorted(noms, key=lambda n: os.path.getmtime(os.path.join(RAPPORTS, n + ".json")), reverse=True):
        d = lire_json(os.path.join(RAPPORTS, n + ".json"), {})
        out.append({"id": n, "type": d.get("type", ""), "debut": d.get("debut", ""), "fin": d.get("fin", ""),
                    "feu": d.get("feu", ""), "pdf": sorted(l for l in CODES if os.path.exists(os.path.join(RAPPORTS, f"{n}.{l}.pdf")))})
    return out

# ------------------------------------------------------------------ appliquer (unité ianpf-systeme-appliquer, root)
def systemctl(*args):
    try:
        return subprocess.run(["systemctl", *args], capture_output=True, text=True, timeout=120).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def unite_existe(nom):
    return os.path.exists(os.path.join(UNITES, nom))


def unite_active_systeme(unite):
    try:
        r = subprocess.run(["systemctl", "is-active", unite], capture_output=True, text=True, timeout=15)
        return r.stdout.strip() in ("active", "activating", "deactivating")
    except (OSError, subprocess.SubprocessError):
        return False


def appliquer():
    """Met la box dans l'état décrit par systeme.json (idempotent). Chaque brique est indépendante :
    l'échec de l'une n'empêche pas les autres."""
    c = conf()
    res = {}
    # 1. journaux distants
    s = c["syslog"]
    try:
        if s["actif"]:
            dossier(RSYSLOG_DIR, 0o755)
            dossier(RSYSLOG_SPOOL, 0o700)
            if not mode_clair(s):
                cle_pseudo(creer=True)
            if s["ca_perso"]:   # autorité du serveur syslog (publique par nature) : lisible par rsyslog
                ca = lire(os.path.join(SECRETS, "syslog-ca.pem"), 32 * 1024)
                if not ca or not valider_pem(ca.decode("ascii", "replace")):
                    raise Refus("ca")
                ecrire(RSYSLOG_CA, ca, 0o644)
            ecrire(RSYSLOG_CONF, conf_rsyslog(s), 0o644)
            ouvrir_sortie().close()
            ok = systemctl("enable", "--now", "ianpf-syslog-relais.service") & systemctl("enable", "ianpf-syslog.service") \
                & systemctl("restart", "ianpf-syslog.service")
            res["syslog"] = "ok" if ok else "service"
        else:
            systemctl("disable", "--now", "ianpf-syslog.service", "ianpf-syslog-relais.service")
            # RGPD : rien ne reste en attente d'envoi quand la fonction est coupée
            for p in (RSYSLOG_CONF, SORTIE_SYSLOG, SORTIE_SYSLOG + ".1", RELAIS_ETAT):
                try:
                    os.unlink(p)
                except FileNotFoundError:
                    pass
            shutil.rmtree(RSYSLOG_SPOOL, ignore_errors=True)
            res["syslog"] = "inactif"
    except (Refus, OSError) as e:
        res["syslog"] = getattr(e, "code", "fichier")
    poser_etat("syslog", statut=res["syslog"])
    # 2. agent SNMP
    n = c["snmp"]
    try:
        if n["actif"]:
            a, p = secrets_snmp()
            dossier(SNMP_DIR, 0o700)
            u = uid_de("Debian-snmp")
            dossier(SNMP_PERSIST, 0o700, u if u is not None else 0, gid_de("Debian-snmp") if u is not None else 0)
            ecrire(SNMP_CONF, conf_snmpd({**n, "adresse": adresse_snmp(n)}, a, p), 0o600)
            ok = systemctl("enable", "ianpf-snmpd.service") & systemctl("restart", "ianpf-snmpd.service")
            ok &= poser_regle(COMMENTAIRE_SNMP, regle_snmp(n))
            res["snmp"] = "ok" if ok else "service"
        else:
            systemctl("disable", "--now", "ianpf-snmpd.service")
            poser_regle(COMMENTAIRE_SNMP, "")
            for f in (SNMP_CONF,):
                try:
                    os.unlink(f)
                except FileNotFoundError:
                    pass
            res["snmp"] = "inactif"
    except (Refus, OSError) as e:
        res["snmp"] = getattr(e, "code", "fichier")
    poser_etat("snmp", statut=res["snmp"])
    # D-SYS-1 : port 80 refermé à chaque passage (démarrage compris), sauf pendant un renouvellement en cours
    if not unite_active_systeme("ianpf-certificat.service"):
        acme_port("fermer")
    # 3. DNS dynamique, 4. certificat, 5. rapports : minuteries (dés)activées ; un premier passage tout de suite
    for brique, minuteries, service in (("ddns", ["ianpf-ddns.timer"], "ianpf-ddns.service"),
                                        ("certificat", ["ianpf-certificat.timer"], "ianpf-certificat.service")):
        if c[brique]["actif"]:
            systemctl("enable", "--now", *minuteries)
            systemctl("start", "--no-block", service)
        else:
            systemctl("disable", "--now", *minuteries)
            if brique == "certificat":
                systemctl("start", "--no-block", service)   # repli sur le certificat auto-signé
        res[brique] = "ok" if c[brique]["actif"] else "inactif"
    for k in ("hebdo", "mensuel"):
        systemctl("enable" if c["rapports"][k] else "disable", "--now", f"ianpf-rapport-{k}.timer")
    # audit SYS-7 : purge par âge à chaque passage, plus courte quand les rapports automatiques sont coupés
    try:
        purger_rapports(RAPPORTS_JOURS if (c["rapports"]["hebdo"] or c["rapports"]["mensuel"]) else RAPPORTS_JOURS_COUPES)
    except OSError:
        pass
    res["rapports"] = "ok"
    journal("appliquer :", json.dumps(res))
    return res

# ------------------------------------------------------------------ service d'actions : liste fermée d'opérations
OPS_SENSIBLES = {"enregistrer", "snmp_secrets", "snmp_nouveaux_secrets"}
OPS_ECRITURE = OPS_SENSIBLES | {"syslog_test", "ddns_maintenant", "certificat_maintenant", "rapport_generer"}
OPS_LECTURE = {"etat", "rapports", "rapport", "rapport_pdf"}


def _txt(p, cle, maxi, defaut=""):
    v = p.get(cle, defaut)
    if not isinstance(v, str) or len(v) > maxi:
        raise Refus("parametre")
    return v.strip()


def _bool(p, cle):
    v = p.get(cle, False)
    if not isinstance(v, bool):
        raise Refus("parametre")
    return v


def enregistrer(brique, p):
    """Valide TOUT avant la première écriture (pas de demi-réglage), écrit systeme.json + secrets."""
    if brique not in BRIQUES or not isinstance(p, dict):
        raise Refus("parametre")
    c = conf()
    n = dict(c[brique])
    a_poser = {}
    if brique == "syslog":
        n["actif"] = _bool(p, "actif")
        n["transport"] = _txt(p, "transport", 8, "tls")
        n["port"] = valider_port(p.get("port", ""), TRANSPORTS.get(n["transport"], 6514))
        cats = p.get("categories", [])
        if not isinstance(cats, list) or any(x not in CATEGORIES for x in cats):
            raise Refus("categories")
        n["categories"] = [x for x in CATEGORIES if x in cats]
        n["suricata"] = _bool(p, "suricata")
        n["pseudonymiser"] = _bool(p, "pseudonymiser")
        # audit SYS-2 : rotation des pseudonymes (jour par défaut) et accord TRACÉ pour l'envoi en clair
        rot = _txt(p, "pseudo_rotation", 8) or "jour"
        if rot not in ROTATIONS_PSEUDO:
            raise Refus("pseudo_rotation")
        n["pseudo_rotation"] = rot
        if n["pseudonymiser"]:
            n["clair_accord"] = None
        elif p.get("clair_accord") is True:
            qui = str(p.get("ip", ""))[:64]
            n["clair_accord"] = {"auteur": "administrateur" + ("@" + qui if re.fullmatch(r"[0-9A-Fa-f.:]{2,64}", qui) else ""),
                                 "date": time.strftime("%Y-%m-%dT%H:%M:%S")}
            C.evenement("important", "admin", "box", "sys.msg.syslog_clair_accord", auteur="administrateur")
        elif not mode_clair(c[brique]):
            n["clair_accord"] = None    # case décochée sans accord : on reste pseudonymisé (mode_clair faux)
        ca = valider_pem(_txt(p, "ca", 16000))
        if ca:
            a_poser["ca"] = ca
            n["ca_perso"] = True
        elif _bool(p, "ca_systeme"):
            n["ca_perso"] = False
        if n["actif"] or _txt(p, "hote", 253):
            n["hote"], n["nom_tls"] = valider_destination_syslog(_txt(p, "hote", 253), n["transport"], _txt(p, "nom_tls", 253))
        if n["actif"] and not (n["categories"] or n["suricata"]):
            raise Refus("categories")
        if n["actif"] and not mode_clair(n):
            cle_pseudo(creer=True)
    elif brique == "snmp":
        n["actif"] = _bool(p, "actif")
        adr = _txt(p, "adresse", 15) or C.lire_conf().get("BOX_IP", "")
        a = _ip(adr)
        if a is None or a.version != 4 or (n["actif"] and adr not in adresses_box()):
            raise Refus("adresse")
        n["adresse"] = str(a)
        reseau = _txt(p, "reseau_admin", 18)
        n["reseau_admin"] = valider_reseau_admin(reseau) if (reseau or n["actif"]) else ""
        u = _txt(p, "utilisateur", 32) or n["utilisateur"]
        if not RE_UTILISATEUR_SNMP.fullmatch(u):
            raise Refus("utilisateur")
        n["utilisateur"] = u
        n["lieu"], n["contact"] = valider_texte_court(_txt(p, "lieu", 64)), valider_texte_court(_txt(p, "contact", 64))
    elif brique == "ddns":
        n["actif"] = _bool(p, "actif")
        f = _txt(p, "fournisseur", 16)
        if f not in FOURNISSEURS_DDNS:
            raise Refus("fournisseur")
        n["fournisseur"] = f
        nom = _txt(p, "nom", 253).lower().rstrip(".")
        if f == "duckdns":
            nom = nom[: -len(".duckdns.org")] if nom.endswith(".duckdns.org") else nom
            if nom and not RE_SOUS_DOMAINE.fullmatch(nom):
                raise Refus("nom")
        elif nom:
            nom = valider_nom_dns(nom)
        n["nom"] = nom
        n["utilisateur"] = _txt(p, "utilisateur", 128)
        if f in ("dynu", "noip", "ovh") and (n["utilisateur"] or n["actif"]) and not RE_IDENT_DDNS.fullmatch(n["utilisateur"]):
            raise Refus("utilisateur")
        n["zone"] = valider_nom_dns(_txt(p, "zone", 253)) if f == "cloudflare" and (_txt(p, "zone", 253) or n["actif"]) else ""
        if f == "cloudflare" and n["zone"] and not (nom == n["zone"] or nom.endswith("." + n["zone"])):
            raise Refus("zone")
        det = _txt(p, "detection", 16, "interface")
        if det not in DETECTIONS and det != "perso" and not (det == "banc" and banc()):
            raise Refus("detection")
        n["detection"] = det
        n["url_detection"] = _txt(p, "url_detection", 300) if det == "perso" else ""
        if det == "perso" and not url_https_publique(n["url_detection"]):
            raise Refus("detection")
        s = _txt(p, "secret", 200)
        if s:
            if not RE_SECRET.fullmatch(s):
                raise Refus("secret")
            a_poser["ddns"] = s
        if n["actif"] and not n["nom"]:
            raise Refus("nom")
        hors_ue = f in HORS_UE or det in HORS_UE or (det == "cloudflare")
        if n["actif"] and hors_ue:
            if _txt(p, "hors_ue", 3) != "oui":
                raise Refus("hors_ue")
            n["hors_ue"] = n["hors_ue"] or time.strftime("%Y-%m-%d %H:%M:%S")
        elif not n["actif"]:
            n["hors_ue"] = ""
        if n["actif"] and not s and not lire_secret("ddns"):
            raise Refus("secret")
    elif brique == "certificat":
        n["actif"] = _bool(p, "actif")
        nom = _txt(p, "nom", 253)
        n["nom"] = valider_nom_dns(nom) if (nom or n["actif"]) else ""
        m = _txt(p, "methode", 8, "dns")
        if m not in ("dns", "http"):
            raise Refus("methode")
        n["methode"] = m
        n["courriel"] = valider_courriel(_txt(p, "courriel", 254))
        sv = _txt(p, "serveur", 16, "production")
        if sv not in ACME:
            raise Refus("parametre")
        n["serveur"] = sv
        if n["actif"]:
            if _txt(p, "conditions", 3) != "oui":
                raise Refus("conditions")
            n["conditions"] = n["conditions"] or time.strftime("%Y-%m-%d %H:%M:%S")
            if m == "dns":   # DNS-01 : seulement par l'API du fournisseur de DNS dynamique, et pour SON nom
                d = c["ddns"]
                if not d["actif"] or not FOURNISSEURS_DDNS[d["fournisseur"]]["txt"]:
                    raise Refus("dns01")
                if d["fournisseur"] == "duckdns" and n["nom"] != nom_complet(d):
                    raise Refus("dns01")
                if d["fournisseur"] == "cloudflare" and not (n["nom"] == d["zone"] or n["nom"].endswith("." + d["zone"])):
                    raise Refus("dns01")
        else:
            n["conditions"] = ""
    elif brique == "rapports":
        n["hebdo"], n["mensuel"], n["envoyer"] = _bool(p, "hebdo"), _bool(p, "mensuel"), _bool(p, "envoyer")
        n["courriel"] = valider_courriel(_txt(p, "courriel", 254))
    # --- écritures (tout est validé)
    for nom_s, v in a_poser.items():
        if nom_s == "ca":
            dossier(SECRETS, 0o700)
            ecrire(os.path.join(SECRETS, "syslog-ca.pem"), v, 0o600)   # recopiée dans /etc/rsyslog.d/ianpf par « appliquer »
        else:
            poser_secret(nom_s, v)
    c[brique] = n
    ecrire_json(CONF, {k: v for k, v in c.items()}, 0o600)
    C.evenement("info", "systeme", "box", "sys.msg.config", brique=brique, actif="oui" if n.get("actif", n.get("hebdo")) else "non")
    return {"brique": brique}


def demarrer(unite):
    if not unite_existe(unite.split("@")[0] + ("@.service" if "@" in unite else "")):
        raise Refus("unites_absentes")
    if not systemctl("start", "--no-block", unite):
        raise Refus("echec")


def resume_conf(c):
    """Configuration renvoyée à l'interface : jamais un secret, seulement « présent / absent »."""
    out = json.loads(json.dumps(c))
    out.pop("banc", None)
    out["secrets"] = {"ddns": bool(lire_secret("ddns")), "snmp": bool(lire_secret("snmp-auth")),
                      "ca_syslog": os.path.exists(os.path.join(SECRETS, "syslog-ca.pem"))}
    return out


def queue_envoi(n=20):
    b = lire(SORTIE_SYSLOG, 200_000) if os.path.exists(SORTIE_SYSLOG) else None
    if not b:
        return []
    return [l for l in b.decode("ascii", "replace").splitlines()[-n:] if l.startswith("<")]


def action(p, lancer=None):
    """Point d'entrée du service d'actions root (agent/ianpf_action.py). p = {"op": ..., ...}."""
    op = p.get("op") if isinstance(p, dict) else None
    if op not in OPS_ECRITURE | OPS_LECTURE:
        raise Refus("parametre")
    if op == "etat":
        c = conf()
        cert = info_cert(os.path.join(TLS, "cert.pem"))
        envois = []
        b = lire(ENVOIS, 400_000)
        for l in (b.decode("utf-8", "replace").splitlines()[-30:] if b else []):
            try:
                envois.append(json.loads(l))
            except ValueError:
                pass
        return {"conf": resume_conf(c), "etats": {b_: etat(b_) for b_ in BRIQUES},
                "cert_actuel": {k: cert.get(k) for k in ("sujet", "emetteur", "fin", "noms", "sha256", "autosigne")},
                "syslog_envoi": queue_envoi(), "envois": envois[::-1], "adresses": sorted(adresses_box()),
                "box_ip": C.lire_conf().get("BOX_IP", ""), "banc": banc(),
                "pdf_possible": _weasyprint(), "certbot": os.path.exists(CERTBOT),
                "fournisseurs": {k: {"txt": v["txt"], "secret": v["secret"]} for k, v in FOURNISSEURS_DDNS.items()},
                "vue_snmp": [o for o, _q in VUE_SNMP]}
    if op == "rapports":
        return {"rapports": liste_rapports()}
    if op in ("rapport", "rapport_pdf"):
        ident = _txt(p, "id", 40)
        if not RE_ID_RAPPORT.fullmatch(ident):
            raise Refus("parametre")
        if op == "rapport":
            d = lire_json(os.path.join(RAPPORTS, ident + ".json"), {})
            if not d:
                raise Refus("absent")
            return {"rapport": d}
        lang = _txt(p, "lang", 2)
        if lang not in CODES:
            raise Refus("parametre")
        b = lire(os.path.join(RAPPORTS, f"{ident}.{lang}.pdf"), 6 * 1024 * 1024)
        if not b:
            raise Refus("absent")
        return {"pdf": base64.b64encode(b).decode("ascii")}
    if op == "enregistrer":
        r = enregistrer(_txt(p, "brique", 16), p.get("cfg", {}))
        demarrer("ianpf-systeme-appliquer.service")
        return r
    if op == "snmp_secrets":
        a, pr = lire_secret("snmp-auth"), lire_secret("snmp-priv")
        if not a or not pr:
            raise Refus("absent")
        c = conf()["snmp"]
        C.evenement("info", "systeme", "box", "sys.msg.snmp_secrets_vus")
        return {"utilisateur": c["utilisateur"], "auth": a, "priv": pr, "adresse": c["adresse"]}
    if op == "snmp_nouveaux_secrets":
        secrets_snmp(nouveaux=True)
        C.evenement("info", "systeme", "box", "sys.msg.snmp_secrets_changes")
        demarrer("ianpf-systeme-appliquer.service")
        return {}
    if op == "syslog_test":
        if not conf()["syslog"]["actif"]:
            raise Refus("inactif")
        dossier(DOSSIER, 0o750, 0, gid_de("ianpf-ui"))
        ecrire(TEST_SYSLOG, "1\n", 0o600)
        return {}
    if op == "ddns_maintenant":
        if not conf()["ddns"]["actif"]:
            raise Refus("inactif")
        dossier(DOSSIER, 0o750, 0, gid_de("ianpf-ui"))
        ecrire(os.path.join(DOSSIER, "ddns-forcer"), "1\n", 0o600)
        demarrer("ianpf-ddns.service")
        return {}
    if op == "certificat_maintenant":
        demarrer("ianpf-certificat.service")
        return {}
    if op == "rapport_generer":
        demarrer("ianpf-rapport@maintenant.service")
        return {}
    raise Refus("parametre")


def _weasyprint():
    try:
        import importlib.util
        return importlib.util.find_spec("weasyprint") is not None
    except (ImportError, ValueError):
        return False

# ------------------------------------------------------------------ unités systemd (appelé par install.sh)
def texte_unites(nsopt="", dep=""):
    """Unités de la brique. nsopt/dep : espace de noms réseau du banc (même rôle que $NSOPT/$DEP d'install.sh).
    Une unité placée dans l'espace de noms porte IANPF_DEJA_NETNS=1 (pas de « ip netns exec » à l'intérieur)."""
    def durci(*sans, umask="0077"):
        lignes = ["NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes",
                  "ProtectKernelModules=yes", "ProtectKernelLogs=yes", "ProtectKernelTunables=yes",
                  "ProtectControlGroups=yes", "ProtectClock=yes", "ProtectHostname=yes", "RestrictSUIDSGID=yes",
                  "RestrictRealtime=yes", "LockPersonality=yes", "SystemCallArchitectures=native", f"UMask={umask}"]
        return "\n".join(l for l in lignes if l.split("=")[0] not in sans)
    a = f"{PY} -I -B {AGENT}"
    ns = (nsopt + "\nEnvironment=IANPF_DEJA_NETNS=1") if nsopt else ""
    snmp_u = " -u Debian-snmp -g Debian-snmp" if uid_de("Debian-snmp") is not None else ""
    u = {}
    u["ianpf-systeme-appliquer.service"] = f"""[Unit]
Description=IA-N Pare-feu - applique les fonctions systeme (journaux distants, SNMP, DNS dynamique, certificat, rapports)
After=ianpf-pare-feu.service
[Service]
Type=oneshot
ExecStart={a} appliquer
TimeoutStartSec=5min
"""
    u["ianpf-syslog-relais.service"] = f"""[Unit]
Description=IA-N Pare-feu - relais des evenements choisis vers le fichier d'envoi syslog (sans reseau)
After=ianpf-agent.service
[Service]
ExecStart={a} relais
Restart=on-failure
RestartSec=10
Nice=10
MemoryMax=64M
CPUQuota=10%
TasksMax=8
{durci(umask="0027")}
PrivateNetwork=yes
PrivateDevices=yes
ReadWritePaths=/var/lib/ianpf /var/log/ianpf
CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_CHOWN
RestrictAddressFamilies=AF_UNIX
[Install]
WantedBy=multi-user.target
"""
    u["ianpf-syslog.service"] = f"""[Unit]
Description=IA-N Pare-feu - envoi au serveur syslog (instance rsyslog dediee, lit seulement le fichier d'envoi)
After=network-online.target ianpf-syslog-relais.service
{dep}
ConditionPathExists={RSYSLOG_CONF}
[Service]
{nsopt}
ExecStartPre=/usr/sbin/rsyslogd -N1 -f {RSYSLOG_CONF}
ExecStart=/usr/sbin/rsyslogd -n -f {RSYSLOG_CONF} -i /run/ianpf-rsyslog.pid
Restart=on-failure
RestartSec=15
MemoryMax=96M
TasksMax=16
{durci()}
PrivateDevices=yes
ReadWritePaths={RSYSLOG_SPOOL} /run
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
[Install]
WantedBy=multi-user.target
"""
    u["ianpf-snmpd.service"] = f"""[Unit]
Description=IA-N Pare-feu - agent SNMP en lecture seule (SNMPv3 authPriv, adresse de gestion seulement)
After=ianpf-pare-feu.service
{dep}
ConditionPathExists={SNMP_CONF}
[Service]
{nsopt}
Environment=SNMP_PERSISTENT_DIR={SNMP_PERSIST}
ExecStart=/usr/sbin/snmpd -f -C -c {SNMP_CONF} -LS4d -I -smux,mteTrigger,mteTriggerConf -p /run/ianpf-snmpd.pid{snmp_u}
Restart=on-failure
RestartSec=10
MemoryMax=64M
TasksMax=8
{durci("ProtectKernelTunables")}
PrivateDevices=yes
ReadWritePaths={SNMP_PERSIST} /run
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_SETUID CAP_SETGID CAP_CHOWN
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
[Install]
WantedBy=multi-user.target
"""
    u["ianpf-ddns.service"] = f"""[Unit]
Description=IA-N Pare-feu - DNS dynamique (mise a jour seulement si l'adresse publique change)
After=network-online.target
# pas de limite de démarrages systemd (5 en 10 s) : « Mettre à jour maintenant » cliqué plusieurs fois laissait l'unité
# en échec (« start-limit-hit ») ; le code ne joint le fournisseur que si l'adresse change et fait une pause après un refus
StartLimitIntervalSec=0
{dep}
[Service]
Type=oneshot
{ns}
ExecStart={a} ddns
Nice=10
MemoryMax=64M
TimeoutStartSec=2min
{durci()}
PrivateDevices=yes
ReadWritePaths=/var/lib/ianpf
ReadOnlyPaths=/etc/ianpf
InaccessiblePaths=-/etc/ianpf/tls -/etc/ianpf/vpn -/etc/ianpf/admin.json -/etc/ianpf/ia.json
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
"""
    u["ianpf-ddns.timer"] = """[Unit]
Description=IA-N Pare-feu - verification de l'adresse publique toutes les 5 minutes
[Timer]
OnBootSec=2min
OnUnitActiveSec=5min
RandomizedDelaySec=30
[Install]
WantedBy=timers.target
"""
    u["ianpf-certificat.service"] = f"""[Unit]
Description=IA-N Pare-feu - certificat Let's Encrypt de l'interface (demande, renouvellement, repli auto-signe)
After=network-online.target ianpf-ddns.service
{dep}
[Service]
Type=oneshot
{ns}
ExecStart={a} certificat
# D-SYS-1 : port 80 refermé quoi qu'il arrive (fin normale, échec, arrêt, délai dépassé)
ExecStopPost=-/opt/ianpf/bin/ianpf-pare-feu --acme off
TimeoutStartSec=20min
Nice=10
{durci(umask="0027")}
ReadWritePaths=/etc/ianpf /var/lib/ianpf /var/log/ianpf /run
InaccessiblePaths=-/etc/ianpf/vpn -/etc/ianpf/admin.json -/etc/ianpf/ia.json
# CAP_SYS_ADMIN (« ip netns exec ») au BANC seulement (audit SYS-1, D-SYS-1)
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_CHOWN{" CAP_SYS_ADMIN" if nsopt else ""}
# D-SYS-SW-2 / SYS-8 : appels système et familles d'adresses bornés (« ip netns exec » au banc : montages permis)
SystemCallFilter=@system-service{" @mount" if nsopt else ""}
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
ProtectControlGroups=yes
"""
    u["ianpf-certificat.timer"] = """[Unit]
Description=IA-N Pare-feu - certificat de l'interface verifie chaque jour (renouvele a 30 jours de la fin)
[Timer]
OnBootSec=15min
OnCalendar=daily
RandomizedDelaySec=4h
Persistent=true
[Install]
WantedBy=timers.target
"""
    u["ianpf-rapport@.service"] = f"""[Unit]
Description=IA-N Pare-feu - rapport %i (HTML, PDF si disponible, courriel facultatif)
After=ianpf-agent.service
[Service]
Type=oneshot
ExecStart={a} rapport %i
Nice=15
IOSchedulingClass=idle
MemoryMax=384M
TimeoutStartSec=10min
Environment=HOME=/var/lib/ianpf/systeme XDG_CACHE_HOME=/var/lib/ianpf/systeme/cache
# pas de NoNewPrivileges : l'envoi par sendmail passe par postdrop (setgid) de Postfix
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ReadWritePaths=/var/lib/ianpf /var/spool/postfix
# audit SYS-8 : textes venus du réseau passés dans Jinja et WeasyPrint -> aucun réseau (sendmail = postdrop, fichiers
# locaux ; WeasyPrint ne charge rien d'extérieur), capacités réduites, secrets invisibles (à prouver au banc)
RestrictAddressFamilies=AF_UNIX
CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_CHOWN CAP_FOWNER CAP_SETGID CAP_SETUID
InaccessiblePaths=-/etc/ianpf/secrets -/etc/ianpf/admin.json -/etc/ianpf/vpn -/etc/ianpf/courrier -/etc/ianpf/ia.json -/etc/crowdsec
ProtectKernelTunables=yes
LockPersonality=yes
RestrictRealtime=yes
SystemCallArchitectures=native
# D-SYS-SW-2 / SYS-8 : appels système bornés
SystemCallFilter=@system-service
"""
    u["ianpf-rapport-hebdo.timer"] = """[Unit]
Description=IA-N Pare-feu - rapport hebdomadaire (lundi matin, semaine precedente)
[Timer]
OnCalendar=Mon *-*-* 07:00
RandomizedDelaySec=20min
Persistent=true
Unit=ianpf-rapport@hebdo.service
[Install]
WantedBy=timers.target
"""
    u["ianpf-rapport-mensuel.timer"] = """[Unit]
Description=IA-N Pare-feu - rapport mensuel (le 1er, mois precedent)
[Timer]
OnCalendar=*-*-01 07:30
RandomizedDelaySec=20min
Persistent=true
Unit=ianpf-rapport@mensuel.service
[Install]
WantedBy=timers.target
"""
    return {k: re.sub(r"\n{2,}", "\n", v) for k, v in u.items()}


APPARMOR_RSYSLOG = "/etc/apparmor.d/local/usr.sbin.rsyslogd"
BLOC_APPARMOR = f"""# IA-N Pare-feu (debut) — instance rsyslog dediee aux journaux distants
  {RSYSLOG_DIR}/ r,
  {RSYSLOG_DIR}/** r,
  {SORTIE_SYSLOG}* r,
  {RSYSLOG_SPOOL}/ rw,
  {RSYSLOG_SPOOL}/** rwk,
  /run/ianpf-rsyslog.pid{{,.tmp}} rwk,
# IA-N Pare-feu (fin)
"""


def installer_unites():
    """Écrit les unités (espace de noms du banc pris dans ianpf.conf), ajoute à AppArmor la lecture des
    fichiers de l'instance rsyslog dédiée (rien n'est retiré), recharge systemd. Aucune unité n'est activée :
    c'est « appliquer » qui le fait quand l'administrateur active une fonction."""
    ns = C.lire_conf().get("NETNS", "")
    nsopt, dep = "", ""
    if re.fullmatch(r"[a-z0-9-]{1,15}", ns or ""):
        nsopt = f"NetworkNamespacePath=/run/netns/{ns}"
        dep = "Requires=ianpf-banc.service\nAfter=ianpf-banc.service\nPartOf=ianpf-banc.service"
    for nom, t in texte_unites(nsopt, dep).items():
        ecrire(os.path.join(UNITES, nom), t, 0o644)
    for d, m in ((DOSSIER, 0o750), (RAPPORTS, 0o750)):
        dossier(d, m, 0, gid_de("ianpf-ui"))
    dossier(SECRETS, 0o700)
    if os.path.isdir(os.path.dirname(APPARMOR_RSYSLOG)):
        ancien = (lire(APPARMOR_RSYSLOG) or b"").decode("utf-8", "replace")
        ancien = re.sub(r"# IA-N Pare-feu \(debut\).*?# IA-N Pare-feu \(fin\)\n", "", ancien, flags=re.S)
        ecrire(APPARMOR_RSYSLOG, ancien + BLOC_APPARMOR, 0o644)
        if os.path.exists("/etc/apparmor.d/usr.sbin.rsyslogd"):
            subprocess.run(["apparmor_parser", "-r", "/etc/apparmor.d/usr.sbin.rsyslogd"], capture_output=True, timeout=60)
    systemctl("daemon-reload")
    return sorted(texte_unites())

# ------------------------------------------------------------------ ligne de commande
def principal(args):
    if not args:
        raise SystemExit(__doc__ or "usage : voir l'en-tête du fichier")
    cmd = args[0]
    if cmd == "regle-snmp":
        print(regle_snmp()); return 0
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        raise SystemExit("ianpf_systeme : à lancer en root (unités ianpf-*)")
    os.umask(0o077)
    if cmd == "appliquer":
        r = appliquer(); return 0 if all(v in ("ok", "inactif") for v in r.values()) else 1
    if cmd == "relais":
        return relais()
    if cmd == "ddns":
        r = ddns(forcer="--forcer" in args); print(r); return 0 if r in ("maj", "inchange", "inactif", "pause") else 1
    if cmd == "certificat":
        r = certificat(); print(r); return 0 if r in ("ok", "inactif") else 1
    if cmd == "acme-hook" and len(args) == 2 and args[1] in ("auth", "nettoyer"):
        try:
            acme_hook(args[1]); return 0
        except Refus as e:
            raise SystemExit("défi DNS : " + e.code)
    if cmd == "acme-port" and len(args) == 2 and args[1] in ("ouvrir", "fermer"):
        return 0 if acme_port(args[1]) else 1   # « ouvrir » raté : certbot (--pre-hook) s'arrête
    if cmd == "rapport" and len(args) >= 2 and args[1] in ("hebdo", "mensuel", "maintenant"):
        print(rapport(args[1], envoyer=True if "--envoyer" in args else None)); return 0
    if cmd == "installer-unites":
        print("\n".join(installer_unites())); return 0
    raise SystemExit("commande inconnue")


if __name__ == "__main__":
    # P32F / AA-M1 (vérification de 9646e3b) : appel égaré hors root = sortie propre AVANT toute écriture
    sys.modules["ianpf_variables"].exiger_root("ianpf_systeme.py")
    sys.exit(principal(sys.argv[1:]))
