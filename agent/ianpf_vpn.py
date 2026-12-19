#!/usr/bin/env python3
# IA-N Pare-feu — VPN complet (logique root) : accès distant WireGuard par utilisateur, site à site
# WireGuard entre deux IA-N Pare-feu, IPsec IKEv2 (strongSwan) vers un Sophos / Fortinet / Freebox Pro.
#
# Rôles de ce fichier (toujours root) :
#   1. bibliothèque des actions d'ADMINISTRATION (utilisateurs, groupes, droits, objets, appareils, sites,
#      IPsec, réglages), branchées dans le service d'actions (agent/ianpf_action.py, liste fermée) par
#      actions_admin() / SENSIBLES_ADMIN : l'interface ne touche jamais aux clés ni aux comptes ;
#   2. service « ianpf-vpn » (--service) : applique la configuration au démarrage, tient le journal des
#      connexions (poignées de main WireGuard, adresse publique TRONQUÉE, durée de conservation bornée)
#      et sert le PORTAIL UTILISATEUR par une socket séparée /run/ianpf-vpn/portail.sock
#      (dossier root:ianpf-vpnp 0750, socket root:ianpf-vpnp 0660, appelant contrôlé par SO_PEERCRED : uid de ianpf-vpnp ou root seulement).
#      Le portail ne peut agir que sur le compte dont il présente un jeton de session, jeton délivré ICI
#      après mot de passe + code TOTP : un portail compromis ne peut rien sur les autres comptes ;
#   3. compilation des droits en nftables : tables « inet ianpf_vpn_acces » (chaîne vpn_acces, accroche
#      forward priorité -5, AVANT le filtre de ianpf-pare-feu), « bridge ianpf_vpn_acces » (mode pont :
#      port de sortie réel contrôlé) et « ip ianpf_vpn » (traduction d'adresse + DNS forcé), chargées
#      en UNE transaction nft (tout ou rien) ;
#   4. contrat /var/lib/ianpf/vpn-utilisateurs.json {utilisateur: {ip: [...], groupes: [...]}} lu par la
#      brique « règles lisibles ».
#
# Marques (ct mark, recopiées dans meta mark pour les paquets venant du VPN) :
#   0x0fff0000  bits « destination permise » : un bit par zone (index de la zone), tous = sans contrainte
#               de port de sortie ; en mode pont, la chaîne bridge ianpf_vpn_acces/sortie vérifie que le
#               port de sortie réel du pont a son bit (un droit « serveurs » ne sort jamais par le port
#               caméras, même si les deux zones partagent le même sous-réseau) ;
#   0x10000000  connexion VPN acceptée par les droits ;
#   0x20000000  connexion sortante (réseau local -> site distant) acceptée par les droits ;
#   0x40000000  connexion VERS LA BOX acceptée par la chaîne box_vpn (ping, DNS, portail, administration des
#               comptes admin_box) : ianpf-pare-feu / ianpf-reseau n'ouvrent au VPN que DNS et portail sans
#               elle (fermé par défaut si cette table est absente, 07/12).
# Les accès acceptés ici continuent dans les chaînes de ianpf-pare-feu : quarantaine_vpn, menaces,
# bannis, inspection Suricata (NFQUEUE) — un « accept » d'une chaîne de base n'arrête pas les suivantes.
#
# Usage : ianpf_vpn.py --service            service (unité ianpf-vpn)
#         ianpf_vpn.py --appliquer          applique tout (WireGuard, sites, IPsec, nftables, contrat)
#         ianpf_vpn.py --appliquer-nft      recharge seulement les règles (appelé par ianpf-pare-feu)
#         ianpf_vpn.py --historique <nom> [adresse publique]   compatibilité ianpf-vpn-ajouter
#         ianpf_vpn.py --cli <action> '<json>'                 action d'administration (root, banc)
# Licence : GPL-3.0-or-later
import base64, collections, hashlib, hmac, ipaddress, json, os, re, secrets, socket, stat, struct, subprocess, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ianpf_commun as C

try:
    import fcntl
except ImportError:   # essais locaux hors Linux
    fcntl = None

# ------------------------------------------------------------------ chemins (surchargeables pour le banc : 2e instance)
ETC_VPN = os.environ.get("IANPF_VPN_DIR", "/etc/ianpf/vpn")
CONF = os.path.join(ETC_VPN, "vpn.json")
CLE_SERVEUR = os.path.join(ETC_VPN, "serveur.cle")
PUB_SERVEUR = os.path.join(ETC_VPN, "serveur.pub")
ANCIENS = os.path.join(ETC_VPN, "clients")              # accès de l'ancien ianpf-vpn-ajouter (migrés)
ATTENTE = os.path.join(ETC_VPN, "attente")              # clés privées générées par la box, en attente de retrait
SITES = os.path.join(ETC_VPN, "sites")
IPSEC = os.path.join(ETC_VPN, "ipsec")
SWANCTL = os.path.join(IPSEC, "swanctl-ianpf.conf")     # /etc/swanctl/conf.d/ianpf.conf est un lien vers ce fichier
VAR_VPN = os.environ.get("IANPF_VPN_VAR", "/var/lib/ianpf/vpn")
JOURNAL = os.path.join(VAR_VPN, "connexions.jsonl")
ETAT_PAIRS = os.path.join(VAR_VPN, "pairs.json")
DRAPEAU_IPSEC = os.path.join(VAR_VPN, "ipsec-actif")    # lu par ianpf-pare-feu : ports IKE/ESP ouverts seulement s'il existe
NFT_FICHIER = os.path.join(VAR_VPN, "vpn.nft")
CONTRAT = os.environ.get("IANPF_VPN_CONTRAT", "/var/lib/ianpf/vpn-utilisateurs.json")
RESEAU_JSON = os.environ.get("IANPF_RESEAU", "/etc/ianpf/reseau.json")
SERVICES_JSON = os.environ.get("IANPF_SERVICES", "/etc/ianpf/services.json")
OBJETS_JSON = os.environ.get("IANPF_OBJETS", "/etc/ianpf/regles.json")   # objets communs (brique « règles lisibles »)
SOCKET_PORTAIL = os.environ.get("IANPF_VPN_SOCK", "/run/ianpf-vpn/portail.sock")
UTILISATEUR_PORTAIL = "ianpf-vpnp"
GROUPE_UI = "ianpf-ui"

# Banc : une 2e instance minimale (site distant simulé) écrit son propre journal et ne touche jamais au
# strongSwan de la box (IANPF_VPN_SANS_IPSEC=1). Sans effet en production (variables absentes).
if os.environ.get("IANPF_EVTS"):
    C.EVTS = os.environ["IANPF_EVTS"]
    C.VERROU = os.environ["IANPF_EVTS"] + ".verrou"
SANS_IPSEC = os.environ.get("IANPF_VPN_SANS_IPSEC") == "1"

IF_ACCES = "wg-ianpf"
PREFIXE_SITE = "wg-s-"
IF_IPSEC = "xfrm-ianpf"
IF_ID_IPSEC = 421
BIT_VPN = 0x10000000
BIT_SORTANT = 0x20000000
BIT_BOX = 0x40000000      # connexion vers la box acceptée par box_vpn (lue par la chaîne « box » de inet ianpf)
BITS_ZONES = 0x0fff0000
ZONES_MAX = 12
MARQUES_PONT = {"lan": 0x20, "cam": 0x30, "srv": 0x40}   # repère d'entrée posé par le pont (ianpf-pare-feu)

REGLAGES_DEFAUT = {"port": 51820, "point_acces": "", "reseau": "10.98.0.0/24", "journal_jours": 180,
                   "portail": True, "portail_port": 8445, "portail_ecoute": "", "mtu": 1420,
                   "transit": "10.97.0.0/24", "port_sites": 51821, "appareils_max": 10, "invitation_jours": 7,
                   "attente_min": 15}
DUREE_SESSION = 8 * 3600
INACTIVITE = 30 * 60
ESSAIS_COMPTE = (5, 900)          # 5 échecs en 15 min : compte bloqué 15 min
ECHECS_GLOBAL_MAX = 60            # au-delà (15 min, tous comptes) : réponses « occupe »
HANDSHAKE_ACTIF = 180             # s : une poignée de main plus récente = appareil connecté
HANDSHAKE_PERDU = 330

# Mots-clés de services : les mêmes que PORTS_SERVEURS de ianpf-pare-feu (TCP et UDP), + ping et tout.
MOTS_SERVICES = {"base": "53 67 123", "fichiers": "137-139 445", "web": "80 443 8080 8443",
                 "impression": "515 631 9100", "messagerie": "25 110 143 465 587 993 995",
                 "logiciels_metier": "1433 1434 3050 3306 5432",
                 "domaine": "88 135 389 464 636 3268 3269 9389 49152-65535", "bureau_distant": "3389",
                 "administration": "22 3389 5985 5986 5900"}
PROPOSITIONS_IKE = ["aes256gcm16-prfsha384-ecp384", "aes256gcm16-prfsha256-ecp256",
                    "aes128gcm16-prfsha256-ecp256", "aes256gcm16-prfsha512-ecp521"]
PROPOSITIONS_ESP = ["aes256gcm16-ecp384", "aes256gcm16-ecp256", "aes128gcm16-ecp256", "aes256gcm16-ecp521"]
MOTS_DE_PASSE_COURANTS = {"motdepasse", "password", "azertyuiop", "qwertyuiop", "123456789012", "soleil123456",
                          "bonjour12345", "administrateur", "changeme1234", "motdepasse123", "password1234",
                          "azerty123456", "electronisafe", "iapf-motdepasse", "ianpf2026!!!"}

RE_UTILISATEUR = re.compile(r"[a-z][a-z0-9._-]{1,31}")
RE_ID = re.compile(r"[a-z][a-z0-9_]{0,15}")
RE_ID_SITE = re.compile(r"[a-z][a-z0-9]{0,9}")          # wg-s-<id> : 15 caractères au plus (IFNAMSIZ)
RE_ID_APPAREIL = re.compile(r"[0-9a-f]{8}")
RE_CLE_WG = re.compile(r"[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=")
RE_HOTE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
RE_PORTS = re.compile(r"(\d{1,5})(?:-(\d{1,5}))?")
RE_SERVICE_PERSO = re.compile(r"(tcp|udp|tcp\+udp)/(\d{1,5}(?:-\d{1,5})?)|icmp")
RE_SESSION = re.compile(r"[A-Za-z0-9_-]{40,64}")
RE_IKE_ID = re.compile(r"[A-Za-z0-9@._:=,/ -]{1,128}")
RE_TEXTE_LIBRE = re.compile(r"[^\w .,'()&+/@-]", re.U)


class Refus(Exception):
    """Refus propre : la réponse porte seulement ce code court."""
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def journal(*a):
    # Passage 12 (10/12/2026, preuve-vpn S2) : le journal allait sur la SORTIE STANDARD. En « --cli », une erreur
    # d'application (ex. « vpn : application : ports:… », chaîne box_vpn_ports absente) précédait la réponse JSON :
    # réponse illisible (jq : « Invalid numeric literal »), jeton de retour perdu, liaison jamais finalisée. Journal sur
    # la sortie d'erreur (journald la garde de même pour le service) ; la sortie standard ne porte que la réponse.
    print(*a, file=sys.stderr, flush=True)

# ------------------------------------------------------------------ validation
def texte(p, cle, maxi, defaut=""):
    v = p.get(cle, defaut)
    if not isinstance(v, str) or len(v) > maxi:
        raise Refus("parametre")
    return v


def booleen(p, cle, defaut=False):
    v = p.get(cle, defaut)
    if not isinstance(v, bool):
        raise Refus("parametre")
    return v


def entier(p, cle, mini, maxi, defaut=None):
    v = p.get(cle, defaut)
    if not isinstance(v, int) or isinstance(v, bool) or not mini <= v <= maxi:
        raise Refus("parametre")
    return v


def liste(p, cle, maxi, defaut=None):
    v = p.get(cle, [] if defaut is None else defaut)
    if not isinstance(v, list) or len(v) > maxi or not all(isinstance(x, str) and len(x) <= 64 for x in v):
        raise Refus("parametre")
    return v


def nom_lisible(v, maxi=60):
    v = RE_TEXTE_LIBRE.sub("", v).strip()[:maxi]
    return v


def ident(v, motif=RE_ID):
    if not isinstance(v, str) or not motif.fullmatch(v):
        raise Refus("identifiant")
    return v


def reseau_ipv4(v, hote_seul=False):
    """Réseau IPv4 « a.b.c.d/n » ou adresse seule ; jamais 0.0.0.0/0, bouclage, multidiffusion, lien local."""
    try:
        n = ipaddress.ip_network(v.strip(), strict=False)
    except (ValueError, AttributeError):
        raise Refus("reseau")
    if n.version != 4 or n.prefixlen < 8 or n.is_loopback or n.is_multicast or n.is_link_local or n.is_unspecified:
        raise Refus("reseau")
    if hote_seul and n.prefixlen != 32:
        raise Refus("reseau")
    return n


PLAGES_DISTANTES = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")]


def reseau_distant(v):
    """Audit VPN-10 : réseau annoncé par un site ou un pair distant = plage PRIVÉE seulement (RFC 1918, 100.64/10).
    Une plage publique annoncée (le résolveur DNS de la box, par exemple) détournerait le trafic de la box elle-même
    dans le tunnel du partenaire."""
    n = reseau_ipv4(v) if not isinstance(v, ipaddress.IPv4Network) else v
    if not any(n.subnet_of(pl) for pl in PLAGES_DISTANTES):
        raise Refus("reseau_public")
    return n


def cle_wg(v):
    if not isinstance(v, str) or not RE_CLE_WG.fullmatch(v.strip()):
        raise Refus("cle")
    v = v.strip()
    if len(base64.b64decode(v)) != 32:
        raise Refus("cle")
    return v


def point_acces(v, port_defaut):
    """« hôte » ou « hôte:port » (nom DNS ou IPv4). Renvoie « hôte:port »."""
    v = v.strip()
    if not v:
        return ""
    hote, _s, port = v.rpartition(":") if v.count(":") == 1 else (v, "", "")
    if not _s:
        hote, port = v, str(port_defaut)
    if not RE_HOTE.fullmatch(hote) or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise Refus("point_acces")
    return f"{hote}:{int(port)}"

# ------------------------------------------------------------------ fichiers (jamais à travers un lien)
O_SUR = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)


def lire_sur(chemin, maxi):
    try:
        fd = os.open(chemin, O_SUR)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            return None
        return f.read(maxi)


def lire_json(chemin, defaut, maxi=4 * 1024 * 1024):
    b = lire_sur(chemin, maxi)
    try:
        v = json.loads(b.decode("utf-8")) if b is not None else defaut
    except (ValueError, UnicodeDecodeError):
        return defaut
    return v if isinstance(v, type(defaut)) else defaut


def _racine():
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _essai_sans_root():
    """Porte de construction (10/12/2026) : « --cli » jouable SANS root par les essais hors ligne, à condition que TOUT
    soit redirigé hors des dossiers du produit (IANPF_VPN_ESSAI_SANS_ROOT=1 + IANPF_CONF, IANPF_VPN_DIR, IANPF_VPN_VAR
    posés, aucun sous /etc ni /var/lib/ianpf). Un compte sans droits n'y touche de toute façon qu'à ses propres
    fichiers ; le refus reste la règle pour tout autre appel sans root."""
    if os.environ.get("IANPF_VPN_ESSAI_SANS_ROOT") != "1":
        return False
    for k in ("IANPF_CONF", "IANPF_VPN_DIR", "IANPF_VPN_VAR"):
        v = os.path.realpath(os.environ.get(k, "") or "/etc")
        if v == "/etc" or v.startswith(("/etc/", "/var/lib/ianpf", "/opt/ianpf", "/run/")):
            return False
    return True


def ecrire(chemin, contenu, mode=0o600, groupe=None):
    """Écriture atomique, propriétaire root, mode imposé ; groupe facultatif (nom)."""
    os.makedirs(os.path.dirname(chemin), exist_ok=True)
    tmp = chemin + ".tmp"
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), mode)
    with os.fdopen(fd, "wb") as f:
        if _racine():
            gid = 0
            if groupe:
                try:
                    import grp
                    gid = grp.getgrnam(groupe).gr_gid
                except (KeyError, ImportError):
                    gid = 0
            os.fchown(f.fileno(), 0, gid)
        if hasattr(os, "fchmod"):
            os.fchmod(f.fileno(), mode)
        f.write(contenu if isinstance(contenu, bytes) else contenu.encode("utf-8"))
        f.flush(); os.fsync(f.fileno())
    os.replace(tmp, chemin)


def effacer(chemin):
    """Effacement d'un secret : réécrit de zéros puis supprimé (au mieux : sur SSD, rien n'est garanti)."""
    try:
        fd = os.open(chemin, os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            n = os.fstat(fd).st_size
            os.write(fd, b"\0" * n); os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass
    try:
        os.unlink(chemin)
    except OSError:
        pass


class Verrou:
    """Verrou inter-processus (service ianpf-vpn, service d'actions, ligne de commande)."""
    _local = threading.RLock()

    def __enter__(self):
        Verrou._local.acquire()
        self.f = None
        try:
            os.makedirs(ETC_VPN, mode=0o700, exist_ok=True)
            self.f = open(os.path.join(ETC_VPN, ".verrou"), "a")
        except OSError:
            pass
        if self.f and not C.flock_borne(self.f, C.VERROU_SECONDAIRE_S):   # Y-M1 : attente bornée
            self.f.close()
            self.f = None
            Verrou._local.release()
            raise C.verrou_secondaire_tenu("VPN")
        return self

    def __exit__(self, *a):
        if self.f:
            if fcntl:
                fcntl.flock(self.f, fcntl.LOCK_UN)
            self.f.close()
        Verrou._local.release()

# ------------------------------------------------------------------ configuration
def conf_vide():
    return {"version": 1, "reglages": dict(REGLAGES_DEFAUT), "groupes": {}, "utilisateurs": {}, "objets": {},
            "sites": {}, "ipsec": {"actif": False, "pairs": {}}}


def charger():
    c = lire_json(CONF, {})
    base = conf_vide()
    for k, v in base.items():
        if not isinstance(c.get(k), type(v)):
            c[k] = v
    for k, v in REGLAGES_DEFAUT.items():
        if not isinstance(c["reglages"].get(k), type(v)):
            c["reglages"][k] = v
    if not isinstance(c["ipsec"].get("pairs"), dict):
        c["ipsec"]["pairs"] = {}
    return c


def sauver(c):
    os.makedirs(ETC_VPN, mode=0o700, exist_ok=True)
    ecrire(CONF, json.dumps(c, ensure_ascii=False, indent=1), 0o600)


def reseau_vpn(c=None):
    c = c or charger()
    return ipaddress.ip_network(c["reglages"]["reseau"], strict=False)


def ip_box_vpn(c=None):
    return str(next(reseau_vpn(c).hosts()))

# ------------------------------------------------------------------ commandes système (jamais de shell)
def cmd(args, entree=None, delai=30, netns=True):
    try:
        r = subprocess.run(C.dans_netns(args) if netns else args, input=entree, capture_output=True,
                           text=isinstance(entree, str) or entree is None, timeout=delai)
        return r.returncode, r.stdout, r.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, "", type(e).__name__


def nft_charger(texte_regles):
    ecrire(NFT_FICHIER, texte_regles, 0o600)
    code, _o, err = cmd(["nft", "-f", NFT_FICHIER], delai=60)
    return code == 0, err.strip()[:300]


def paire_cles():
    """(privée, publique) WireGuard, en base64. Python (cryptography) si présent, sinon « wg »."""
    try:
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        from cryptography.hazmat.primitives import serialization as S
        k = X25519PrivateKey.generate()
        priv = k.private_bytes(S.Encoding.Raw, S.PrivateFormat.Raw, S.NoEncryption())
        pub = k.public_key().public_bytes(S.Encoding.Raw, S.PublicFormat.Raw)
        return base64.b64encode(priv).decode(), base64.b64encode(pub).decode()
    except ImportError:
        pass
    code, priv, _e = cmd(["wg", "genkey"], netns=False)
    if code != 0:
        raise Refus("wg")
    code, pub, _e = cmd(["wg", "pubkey"], entree=priv, netns=False)
    if code != 0:
        raise Refus("wg")
    return priv.strip(), pub.strip()


def cle_publique_de(priv):
    try:
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        from cryptography.hazmat.primitives import serialization as S
        k = X25519PrivateKey.from_private_bytes(base64.b64decode(priv))
        return base64.b64encode(k.public_key().public_bytes(S.Encoding.Raw, S.PublicFormat.Raw)).decode()
    except ImportError:
        code, pub, _e = cmd(["wg", "pubkey"], entree=priv, netns=False)
        return pub.strip() if code == 0 else ""


def qr_svg(contenu):
    """QR code SVG (qrencode), ou "" s'il est absent. Le contenu passe par l'entrée standard."""
    try:
        r = subprocess.run(["qrencode", "-t", "SVG", "-l", "M", "-m", "2", "-o", "-"], input=contenu.encode("utf-8"),
                           capture_output=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    if r.returncode != 0 or len(r.stdout) > 400_000:
        return ""
    return r.stdout.decode("utf-8", "replace")


def serveur_cles():
    """Clé du serveur d'accès (la même que l'ancien ianpf-vpn-ajouter : aucun appareil existant n'est perdu)."""
    b = lire_sur(CLE_SERVEUR, 256)
    if b and b.strip():
        priv = b.decode().strip()
        pub = (lire_sur(PUB_SERVEUR, 256) or b"").decode().strip() or cle_publique_de(priv)
        return priv, pub
    priv, pub = paire_cles()
    ecrire(CLE_SERVEUR, priv + "\n", 0o600)
    ecrire(PUB_SERVEUR, pub + "\n", 0o644)
    return priv, pub

# ------------------------------------------------------------------ mots de passe et TOTP
def hacher_mdp(mdp):
    """argon2id (python3-argon2) si présent, sinon scrypt (N=2^15, r=8, p=1) comme le compte administrateur."""
    try:
        from argon2 import PasswordHasher
        return "argon2$" + PasswordHasher(time_cost=3, memory_cost=65536, parallelism=1).hash(mdp)
    except ImportError:
        sel = secrets.token_bytes(16)
        h = hashlib.scrypt(mdp.encode("utf-8"), salt=sel, n=2 ** 15, r=8, p=1, maxmem=2 ** 26)
        return f"scrypt${sel.hex()}${h.hex()}"


def verifier_mdp(mdp, h):
    if not isinstance(h, str) or not isinstance(mdp, str) or not mdp:
        return False
    if h.startswith("argon2$"):
        try:
            from argon2 import PasswordHasher
            from argon2.exceptions import VerificationError, InvalidHashError
            try:
                return PasswordHasher().verify(h[7:], mdp)
            except (VerificationError, InvalidHashError):
                return False
        except ImportError:
            return False
    try:
        _t, sel, val = h.split("$")
        calc = hashlib.scrypt(mdp.encode("utf-8"), salt=bytes.fromhex(sel), n=2 ** 15, r=8, p=1, maxmem=2 ** 26).hex()
    except (ValueError, AttributeError):
        return False
    return hmac.compare_digest(calc, val)


HACHE_LEURRE = None


def verifier_leurre(mdp):
    """Même coût qu'une vraie vérification (compte inconnu : pas d'énumération par le temps de réponse)."""
    global HACHE_LEURRE
    if HACHE_LEURRE is None:
        HACHE_LEURRE = hacher_mdp(secrets.token_urlsafe(16))
    verifier_mdp(mdp or "x", HACHE_LEURRE)
    return False


def politique_mdp(mdp, utilisateur=""):
    """None si le mot de passe est accepté, sinon un code d'erreur."""
    if not isinstance(mdp, str) or len(mdp) < 12:
        return "mdp_court"
    if len(mdp) > 256:
        return "mdp_long"
    bas = mdp.lower()
    if utilisateur and len(utilisateur) >= 3 and utilisateur.lower() in bas:
        return "mdp_identifiant"
    if bas in MOTS_DE_PASSE_COURANTS or len(set(mdp)) < 6:
        return "mdp_faible"
    classes = sum(bool(re.search(m, mdp)) for m in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))
    if len(mdp) < 16 and classes < 3:
        return "mdp_faible"
    return None


def mdp_initial():
    """Mot de passe à usage unique remis par l'administrateur (20 caractères, ~99 bits)."""
    alpha = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"
    s = "".join(secrets.choice(alpha) for _ in range(20))
    return "-".join(s[i:i + 5] for i in range(0, 20, 5))


def totp(secret_b32, pas):
    cle = base64.b32decode(secret_b32)
    h = hmac.new(cle, struct.pack(">Q", pas), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"


def totp_valide(secret, code, dernier=-1):
    if not isinstance(code, str) or not re.fullmatch(r"[0-9]{6}", code, re.ASCII) or not secret:
        return None
    maintenant = int(time.time() // 30)
    for d in (0, -1, 1):
        p = maintenant + d
        if p > dernier and hmac.compare_digest(totp(secret, p).encode(), code.encode()):
            return p
    return None


def nouveau_secret_totp():
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def uri_totp(utilisateur, secret):
    from urllib.parse import quote
    emetteur = "IA-N Pare-feu VPN"
    return (f"otpauth://totp/{quote(emetteur)}:{quote(utilisateur)}?secret={secret}"
            f"&issuer={quote(emetteur)}&algorithm=SHA1&digits=6&period=30")

# ------------------------------------------------------------------ zones, services, objets
def lire_conf_box():
    return C.lire_conf()


def mode_reseau():
    r = lire_json(RESEAU_JSON, {})
    return "routeur" if r.get("mode") == "routeur" else "pont"


def reseaux_locaux_conf(cb=None):
    cb = cb or lire_conf_box()
    out = []
    for v in [cb.get("BOX_RESEAU", "")] + cb.get("RESEAUX_INTERNES", "").replace(",", " ").split():
        try:
            n = ipaddress.ip_network(v, strict=False)
            if n.version == 4:
                out.append(n)
        except ValueError:
            pass
    return out


def zones():
    """Zones de destination : [{id, nom, reseaux, port, marque, bit}]. La pseudo-zone « internet » est
    toujours présente (hors réseaux locaux). En mode pont : les ports du pont (même sous-réseau)."""
    cb = lire_conf_box()
    r = lire_json(RESEAU_JSON, {})
    out = []
    if r.get("mode") == "routeur":
        for z in r.get("zones", []) if isinstance(r.get("zones"), list) else []:
            if not isinstance(z, dict) or not isinstance(z.get("id"), str) or not RE_ID.fullmatch(z["id"]) or z["id"] == "internet":
                continue
            try:
                n = ipaddress.ip_network(str(z.get("adresse", "")), strict=False)
            except ValueError:
                continue
            if n.version != 4:
                continue
            out.append({"id": z["id"], "nom": nom_lisible(str(z.get("nom", z["id"])), 40), "reseaux": [n],
                        "port": None, "marque": None, "type": str(z.get("type", "lan"))[:16]})
    else:
        locaux = reseaux_locaux_conf(cb)
        for zid, cle, nom in (("lan", "PORT_LAN", "PC"), ("cam", "PORT_CAM", "Caméras"), ("srv", "PORT_SRV", "Serveurs")):
            port = cb.get(cle, "")
            if port and C.RE_IFACE.match(port):
                out.append({"id": zid, "nom": nom, "reseaux": locaux, "port": port, "marque": MARQUES_PONT[zid],
                            "type": {"lan": "lan", "cam": "cameras", "srv": "serveurs"}[zid],
                            "defaut": True})   # nom par défaut : l'interface l'affiche dans la langue de l'utilisateur
        # noms donnés dans reseau.json (mode pont : zones décrites sans adresse)
        for z in r.get("zones", []) if isinstance(r.get("zones"), list) else []:
            if isinstance(z, dict):
                for o in out:
                    if o["port"] and z.get("port") == o["port"] and isinstance(z.get("nom"), str):
                        o["nom"] = nom_lisible(z["nom"], 40)
                        o["defaut"] = False
    port_wan = cb.get("PORT_WAN", "") if mode_reseau() == "pont" else ""
    out.append({"id": "internet", "nom": "Internet", "reseaux": [], "port": port_wan if C.RE_IFACE.match(port_wan or "-") else None,
                "marque": 0x10, "type": "internet", "defaut": True})
    out = out[:ZONES_MAX]
    for i, z in enumerate(out):
        z["bit"] = 1 << (16 + i)
    return out


def tous_les_locaux():
    nets = list(reseaux_locaux_conf())
    for z in zones():
        nets += z["reseaux"]
    return list(ipaddress.collapse_addresses(nets))


def services():
    """{nom: {"tcp": [(a, b)], "udp": [(a, b)], "icmp": bool, "tout": bool}}"""
    out = {"tout": {"tcp": [], "udp": [], "icmp": False, "tout": True},
           "ping": {"tcp": [], "udp": [], "icmp": True, "tout": False}}
    for nom, ports in MOTS_SERVICES.items():
        p = [_plage(x) for x in ports.split()]
        out[nom] = {"tcp": p, "udp": p, "icmp": False, "tout": False}
    perso = lire_json(SERVICES_JSON, {})
    for nom, defs in perso.items():
        if not isinstance(nom, str) or not RE_ID.fullmatch(nom) or nom in out or not isinstance(defs, list):
            continue
        s = {"tcp": [], "udp": [], "icmp": False, "tout": False}
        ok = True
        for d in defs[:64]:
            m = RE_SERVICE_PERSO.fullmatch(str(d))
            if not m:
                ok = False; break
            if d == "icmp":
                s["icmp"] = True; continue
            pl = _plage(m.group(2))
            if pl is None:
                ok = False; break
            for proto in m.group(1).split("+"):
                s[proto].append(pl)
        if ok:
            out[nom] = s
    return out


def _plage(t):
    m = RE_PORTS.fullmatch(t)
    if not m:
        return None
    a = int(m.group(1)); b = int(m.group(2) or a)
    if not 1 <= a <= b <= 65535:
        return None
    return (a, b)


def objets(c=None):
    """{id: {nom, adresses: [réseaux]}} : objets propres au VPN, puis objets communs de la brique « règles
    lisibles » (/etc/ianpf/regles.json : objets.machines {id: {ip, libelle}} et objets.reseaux {id: {cidr,
    libelle}}), prioritaires en cas de même identifiant."""
    c = c or charger()
    out = {}

    def ajouter(oid, nom, adresses):
        if not isinstance(oid, str) or not RE_ID.fullmatch(oid):
            return
        adr = []
        for a in adresses:
            try:
                adr.append(reseau_ipv4(str(a)))
            except Refus:
                pass
        if adr:
            out[oid] = {"nom": nom_lisible(str(nom or oid), 40) or oid, "adresses": adr}
    for oid, o in c.get("objets", {}).items():
        if isinstance(o, dict) and isinstance(o.get("adresses"), list):
            ajouter(oid, o.get("nom"), o["adresses"])
    communs = lire_json(OBJETS_JSON, {}).get("objets", {})
    if isinstance(communs, dict):
        for oid, o in (communs.get("machines") or {}).items() if isinstance(communs.get("machines"), dict) else []:
            if isinstance(o, dict) and o.get("ip"):
                ajouter(oid, o.get("libelle"), [o["ip"]])
        for oid, o in (communs.get("reseaux") or {}).items() if isinstance(communs.get("reseaux"), dict) else []:
            if isinstance(o, dict) and o.get("cidr"):
                ajouter(oid, o.get("libelle"), [o["cidr"]])
    return out


def objets_communs():
    communs = lire_json(OBJETS_JSON, {}).get("objets", {})
    if not isinstance(communs, dict):
        return set()
    return {k for g in ("machines", "reseaux") if isinstance(communs.get(g), dict) for k in communs[g]}


# ------------------------------------------------------------------ droits
def valider_droit(c, d, sens="entrant"):
    """Un droit : {"vers": "zone:<id>" | "objet:<id>" | "reseau:<cidr>" | "site:<id>" | "ipsec:<id>",
    "services": ["tout"] | [mots-clés]}. Pour les droits SORTANTS d'un site : {"de": "zone:<id>" | "reseau:<cidr>"}."""
    if not isinstance(d, dict):
        raise Refus("droit")
    cle = "de" if sens == "sortant" else "vers"
    v = d.get(cle)
    if not isinstance(v, str) or ":" not in v or len(v) > 64:
        raise Refus("droit")
    genre, _s, val = v.partition(":")
    if genre == "zone":
        if val not in {z["id"] for z in zones()} or (sens == "sortant" and val == "internet"):
            raise Refus("droit")
    elif genre == "objet" and sens == "entrant":
        ident(val)
    elif genre == "reseau":
        val = str(reseau_ipv4(val))
    elif genre == "site" and sens == "entrant":
        ident(val, RE_ID_SITE)
    elif genre == "ipsec" and sens == "entrant":
        ident(val)
    else:
        raise Refus("droit")
    svc = d.get("services", ["tout"])
    connus = services()
    if not isinstance(svc, list) or not svc or len(svc) > 16 or not all(isinstance(s, str) and s in connus for s in svc):
        raise Refus("services")
    if "tout" in svc:
        svc = ["tout"]
    return {cle: f"{genre}:{val}", "services": sorted(set(svc))}


def droits_effectifs(c, u):
    out = list(u.get("droits", []))
    for g in u.get("groupes", []):
        out += c["groupes"].get(g, {}).get("droits", [])
    return out

# ------------------------------------------------------------------ compilation nftables
def _ports_nft(plages):
    if not plages:
        return ""
    fusion = []
    for a, b in sorted(plages):
        if fusion and a <= fusion[-1][1] + 1:
            fusion[-1][1] = max(fusion[-1][1], b)
        else:
            fusion.append([a, b])
    return "{ " + ", ".join(str(a) if a == b else f"{a}-{b}" for a, b in fusion) + " }"


def _filtres_services(noms, connus):
    """Fragments nft (un par protocole) pour une liste de services ; [""] = tout."""
    tcp, udp, icmp = [], [], False
    for n in noms:
        s = connus.get(n)
        if not s:
            continue
        if s["tout"]:
            return [""]
        tcp += s["tcp"]; udp += s["udp"]; icmp = icmp or s["icmp"]
    out = []
    if tcp and sorted(tcp) == sorted(udp):
        out.append("meta l4proto { tcp, udp } th dport " + _ports_nft(tcp))
    else:
        if tcp:
            out.append("tcp dport " + _ports_nft(tcp))
        if udp:
            out.append("udp dport " + _ports_nft(udp))
    if icmp:
        out.append("icmp type echo-request")
    return out


def _ensemble(nets):
    l = [str(n) if n.prefixlen < 32 else str(n.network_address) for n in ipaddress.collapse_addresses(nets)]
    return "{ " + ", ".join(l) + " }" if l else ""


def _destinations(c, vers, zs, tous_bits, sites_actifs, pairs_actifs, objs):
    """[(fragment de destination, bits)] pour un droit « vers »."""
    genre, _s, val = vers.partition(":")
    if genre == "zone":
        z = next((x for x in zs if x["id"] == val), None)
        if not z:
            return []
        if z["id"] == "internet":
            return [("ip daddr != @locaux ip daddr != @distants", z["bit"])]
        if z["port"]:   # mode pont : sous-réseau commun, le port de sortie est vérifié au niveau 2
            return [("ip daddr @locaux", z["bit"])]
        e = _ensemble(z["reseaux"])
        return [(f"ip daddr {e}", z["bit"])] if e else []
    if genre == "objet":
        o = objs.get(val)
        return [(f"ip daddr {_ensemble(o['adresses'])}", tous_bits)] if o else []
    if genre == "reseau":
        return [(f"ip daddr {_ensemble([ipaddress.ip_network(val)])}", tous_bits)]
    if genre == "site":
        s = sites_actifs.get(val)
        if not s or not s.get("reseaux_distants"):
            return []
        e = _ensemble([ipaddress.ip_network(x) for x in s["reseaux_distants"]])
        return [(f'oifname "{PREFIXE_SITE}{val}" ip daddr {e}', tous_bits)]
    if genre == "ipsec":
        pr = pairs_actifs.get(val)
        if not pr:
            return []
        e = _ensemble([ipaddress.ip_network(x) for x in pr["reseaux_distants"]])
        return [(f'oifname "{IF_IPSEC}" ip daddr {e}', tous_bits)]
    return []


def compiler_nft(c):
    """Texte nft complet (une transaction) : tables inet/bridge ianpf_vpn_acces et ip ianpf_vpn."""
    cb = lire_conf_box()
    zs = zones()
    tous_bits = 0
    for z in zs:
        tous_bits |= z["bit"]
    rv = reseau_vpn(c)
    box_vpn = ip_box_vpn(c)
    objs = objets(c)
    connus = services()
    sites_actifs = {sid: s for sid, s in c["sites"].items() if s.get("etat") == "actif"}
    pairs_actifs = {pid: pr for pid, pr in c["ipsec"]["pairs"].items() if c["ipsec"].get("actif") and pr.get("actif", True)}
    ifs = [IF_ACCES] + [PREFIXE_SITE + sid for sid in sorted(sites_actifs)] + ([IF_IPSEC] if pairs_actifs else [])
    ifs_txt = "{ " + ", ".join(f'"{i}"' for i in ifs) + " }"
    sorties = [PREFIXE_SITE + sid for sid in sorted(sites_actifs)] + ([IF_IPSEC] if pairs_actifs else [])
    locaux = tous_les_locaux()
    distants = [rv]
    for s in sites_actifs.values():
        distants += [ipaddress.ip_network(x) for x in s.get("reseaux_distants", [])]
    for pr in pairs_actifs.values():
        distants += [ipaddress.ip_network(x) for x in pr.get("reseaux_distants", [])]
    reglages = c["reglages"]
    ui_port = cb.get("UI_PORT", "8443") if (cb.get("UI_PORT", "8443") or "").isdigit() else "8443"
    # audit VPN-3 : port du récepteur des battements des postes Windows (agent IA-N)
    pp = cb.get("POSTES_PORT", "8444") if (cb.get("POSTES_PORT", "8444") or "").isdigit() else "8444"
    pp = pp if 1024 <= int(pp) <= 65535 else "8444"

    L = ["# IA-N Pare-feu — droits du VPN (généré par ianpf_vpn.py, ne pas modifier à la main)",
         "table inet ianpf_vpn_acces", "delete table inet ianpf_vpn_acces",
         "table bridge ianpf_vpn_acces", "delete table bridge ianpf_vpn_acces",
         "table ip ianpf_vpn", "delete table ip ianpf_vpn", "",
         "table inet ianpf_vpn_acces {"]
    L.append(f"  set locaux {{ type ipv4_addr; flags interval; auto-merge;{' elements = ' + _ensemble(locaux) + ';' if locaux else ''} }}")
    L.append(f"  set distants {{ type ipv4_addr; flags interval; auto-merge; elements = {_ensemble(distants)}; }}")
    admins, regles = [], []
    n_ens = 0
    for uid in sorted(c["utilisateurs"]):
        u = c["utilisateurs"][uid]
        ips = [a["ip"] for a in u.get("appareils", {}).values() if a.get("ip")]
        if not u.get("actif", True) or not ips:
            continue
        n_ens += 1
        nom_ens = f"u{n_ens}"
        L.append(f"  set {nom_ens} {{ type ipv4_addr; elements = {{ {', '.join(sorted(ips))} }}; }}  # {uid}")
        if u.get("admin_box"):
            admins += ips
        for d in droits_effectifs(c, u):
            for dst, bits in _destinations(c, d.get("vers", ""), zs, tous_bits, sites_actifs, pairs_actifs, objs):
                for svc in _filtres_services(d.get("services", []), connus):
                    regles.append(f"    iifname \"{IF_ACCES}\" ip saddr @{nom_ens} {dst} {svc} ct mark set ct mark or {bits:#x}".replace("  ct", " ct"))
    for sid, s in sorted(sites_actifs.items()):
        for d in s.get("droits_entrants", []):
            for dst, bits in _destinations(c, d.get("vers", ""), zs, tous_bits, sites_actifs, pairs_actifs, objs):
                for svc in _filtres_services(d.get("services", []), connus):
                    regles.append(f"    iifname \"{PREFIXE_SITE}{sid}\" {dst} {svc} ct mark set ct mark or {bits:#x}".replace("  ct", " ct"))
    for pid, pr in sorted(pairs_actifs.items()):
        src = _ensemble([ipaddress.ip_network(x) for x in pr.get("reseaux_distants", [])])
        for d in pr.get("droits_entrants", []):
            for dst, bits in _destinations(c, d.get("vers", ""), zs, tous_bits, sites_actifs, pairs_actifs, objs):
                for svc in _filtres_services(d.get("services", []), connus):
                    regles.append(f"    iifname \"{IF_IPSEC}\" ip saddr {src} {dst} {svc} ct mark set ct mark or {bits:#x}".replace("  ct", " ct"))
    L.append(f"  set admins {{ type ipv4_addr;{' elements = { ' + ', '.join(sorted(set(admins))) + ' };' if admins else ''} }}")
    L.append("  set postes_debit { type ipv4_addr; size 1024; flags dynamic,timeout; timeout 1m; }")
    L += ["",
          "  # accroche : AVANT le filtre de ianpf-pare-feu (priorité 0) et l'inspection Suricata (10)",
          "  chain vpn_acces {",
          "    type filter hook forward priority -5; policy accept;",
          f"    iifname {ifs_txt} jump entrant"]
    if sorties:
        L.append(f"    oifname {{ {', '.join(chr(34) + i + chr(34) for i in sorties)} }} jump sortant")
    L += ["  }", "",
          "  chain entrant {",
          "    meta nfproto ipv6 counter drop comment \"VPN : IPv4 seulement\"",
          "    ct state invalid counter drop",
          "    meta mark set ct mark",
          "    ct state established,related accept",
          "    meta l4proto { tcp, udp } th dport 853 counter drop comment \"DNS chiffré (DoT) : il contournerait le DNS filtrant\"",
          # audit B12 : un droit large (« reseau:10.0.0.0/8 », objet couvrant RESEAU_VPN) ne rouvre JAMAIS le passage
          # d'un utilisateur VPN vers un autre : avant toute règle de droits
          f"    iifname \"{IF_ACCES}\" oifname \"{IF_ACCES}\" counter drop comment \"VPN : jamais d'un utilisateur a un autre\""]
    L += regles
    L += ["    ct mark & 0x0fff0000 == 0 limit rate 5/second log prefix \"ianpf-vpn-refus \"",
          "    ct mark & 0x0fff0000 == 0 counter drop comment \"VPN : hors droits\"",
          f"    ct mark set ct mark or {BIT_VPN:#x}",
          "    meta mark set ct mark",
          "    accept",
          "  }"]
    # sortant : réseau local -> sites distants / IPsec
    sortants = []
    for sid, s in sorted(sites_actifs.items()):
        e = _ensemble([ipaddress.ip_network(x) for x in s.get("reseaux_distants", [])])
        if not e:
            continue
        for d in s.get("droits_sortants", []):
            for src in _sources(d.get("de", ""), zs):
                for svc in _filtres_services(d.get("services", []), connus):
                    sortants.append(f"    oifname \"{PREFIXE_SITE}{sid}\" {src} ip daddr {e} {svc} ct mark set ct mark or {BIT_SORTANT:#x}".replace("  ct", " ct"))
    for pid, pr in sorted(pairs_actifs.items()):
        e = _ensemble([ipaddress.ip_network(x) for x in pr.get("reseaux_distants", [])])
        for d in pr.get("droits_sortants", []):
            for src in _sources(d.get("de", ""), zs):
                for svc in _filtres_services(d.get("services", []), connus):
                    sortants.append(f"    oifname \"{IF_IPSEC}\" {src} ip daddr {e} {svc} ct mark set ct mark or {BIT_SORTANT:#x}".replace("  ct", " ct"))
    L += ["",
          "  chain sortant {",
          "    ct state invalid counter drop",
          "    ct state established,related accept"]
    L += sortants
    L += [f"    ct mark & {BIT_SORTANT:#x} == 0 counter drop comment \"vers un site : hors droits\"",
          "  }", ""]
    # la box elle-même vue depuis le VPN : DNS, portail, ping ; administration pour les comptes « admin_box »
    L += ["  chain box {",
          "    type filter hook input priority -5; policy accept;",
          f"    iifname {ifs_txt} jump box_vpn",
          "  }",
          "  chain box_vpn {",
          "    ct state invalid counter drop",
          "    ct state established,related accept",
          # chaque connexion acceptée ici porte BIT_BOX : la chaîne « box » de inet ianpf (priorité 0) n'accepte
          # depuis le VPN que DNS, portail et ce qui porte cette marque (sans cette table : fermé)
          f"    icmp type echo-request ct mark set ct mark or {BIT_BOX:#x} accept",
          f"    iifname \"{IF_ACCES}\" meta l4proto {{ tcp, udp }} th dport 53 ct mark set ct mark or {BIT_BOX:#x} accept",
          ]
    if reglages.get("portail"):
        L.append(f"    iifname \"{IF_ACCES}\" tcp dport {int(reglages['portail_port'])} ct mark set ct mark or {BIT_BOX:#x} accept comment \"portail VPN\"")
    # audit VPN-3 : un portable en VPN doit pouvoir signaler « compromis » (avant : 8444 jeté ici, le portable attaqué
    # n'était ni signalé ni coupé). Seulement vers le récepteur, depuis une adresse du VPN, débit borné comme côté
    # réseau local ; accepté même pour un accès en quarantaine_vpn (la chaîne « box » de inet ianpf le laisse passer)
    L += [f"    iifname \"{IF_ACCES}\" ip saddr {rv} tcp dport {int(pp)} ct state new add @postes_debit {{ ip saddr limit rate over 60/minute burst 30 packets }} counter drop comment \"postes Windows en VPN : débit borné\"",
          f"    iifname \"{IF_ACCES}\" ip saddr {rv} tcp dport {int(pp)} ct mark set ct mark or {BIT_BOX:#x} accept comment \"battements des postes Windows (agent IA-N) par le VPN\""]
    L += [f"    iifname \"{IF_ACCES}\" ip saddr @admins tcp dport {{ 22, {int(ui_port)} }} ct mark set ct mark or {BIT_BOX:#x} accept comment \"administration (comptes autorisés)\"",
          "    counter drop comment \"rien d'autre vers la box depuis le VPN\"",
          "  }",
          "}", ""]
    # niveau 2 (mode pont) : le port de sortie réel doit porter le bit de la zone permise
    pont = [z for z in zs if z["port"]]
    L += ["table bridge ianpf_vpn_acces {",
          "  chain sortie {",
          "    type filter hook output priority 0; policy accept;",
          f"    meta mark & {BIT_VPN:#x} == 0 accept"]
    for z in pont:
        L.append(f"    oifname \"{z['port']}\" meta mark & {z['bit']:#x} == 0 counter drop comment \"VPN : zone {z['id']} non permise\"")
    L += ["  }", "}", ""]
    # traduction d'adresse (mode pont) et DNS de la box imposé aux appareils
    pont_nom = cb.get("PONT", "")
    sources_nat = [rv] + [n for n in distants if n != rv]
    L += ["table ip ianpf_vpn {",
          "  chain nat {",
          "    type nat hook postrouting priority srcnat; policy accept;"]
    if mode_reseau() == "pont" and C.RE_IFACE.match(pont_nom or "-"):
        L.append(f"    oifname \"{pont_nom}\" ip saddr {_ensemble(sources_nat)} masquerade")
    else:
        wans = [w.get("port") for w in lire_json(RESEAU_JSON, {}).get("wan", []) if isinstance(w, dict) and C.RE_IFACE.match(str(w.get("port") or "-"))]
        if wans:
            L.append(f"    oifname {{ {', '.join(chr(34) + w + chr(34) for w in wans)} }} ip saddr {_ensemble([rv])} masquerade")
    L += ["  }",
          "  chain dns {",
          "    type nat hook prerouting priority dstnat; policy accept;",
          f"    iifname \"{IF_ACCES}\" meta l4proto {{ tcp, udp }} th dport 53 ip daddr != {box_vpn} dnat to {box_vpn}",
          "  }",
          "}"]
    return "\n".join(L) + "\n"


def _sources(de, zs):
    genre, _s, val = de.partition(":")
    if genre == "zone":
        z = next((x for x in zs if x["id"] == val), None)
        if not z:
            return []
        if z["port"] and z["marque"]:
            return [f"meta mark & 0xf0 == {z['marque']:#x}"]
        e = _ensemble(z["reseaux"])
        return [f"ip saddr {e}"] if e else []
    if genre == "reseau":
        return [f"ip saddr {_ensemble([ipaddress.ip_network(val)])}"]
    return []

# ------------------------------------------------------------------ application (WireGuard, sites, IPsec, nft, contrat)
def garde_routage_presente():
    code, out, _e = cmd(["nft", "list", "chain", "inet", "ianpf", "filtre"], delai=15)
    return code == 0 and "garde-routage" in out


def lien_existe(nom):
    return cmd(["ip", "link", "show", nom], delai=10)[0] == 0


def appliquer_acces(c):
    """Interface wg-ianpf : un pair par appareil actif. « wg syncconf » : les sessions en cours sont gardées."""
    err = []
    pairs = []
    for uid, u in sorted(c["utilisateurs"].items()):
        if not u.get("actif", True):
            continue
        for aid, a in sorted(u.get("appareils", {}).items()):
            if a.get("pub") and a.get("ip"):
                pairs.append((a["pub"], a["ip"]))
    if not pairs and not lien_existe(IF_ACCES):
        return err
    priv, _pub = serveur_cles()
    rv = reseau_vpn(c)
    if not lien_existe(IF_ACCES):
        if cmd(["ip", "link", "add", IF_ACCES, "type", "wireguard"])[0] != 0:
            return ["wg_interface"]
    adr = f"{ip_box_vpn(c)}/{rv.prefixlen}"
    code, out, _e = cmd(["ip", "-4", "-o", "addr", "show", "dev", IF_ACCES])
    if adr not in out:
        cmd(["ip", "addr", "flush", "dev", IF_ACCES])
        cmd(["ip", "addr", "add", adr, "dev", IF_ACCES])
    cmd(["ip", "link", "set", IF_ACCES, "mtu", str(int(c["reglages"]["mtu"])), "up"])
    txt = ["[Interface]", f"PrivateKey = {priv}", f"ListenPort = {int(c['reglages']['port'])}", ""]
    for pub, ip in pairs:
        txt += ["[Peer]", f"PublicKey = {pub}", f"AllowedIPs = {ip}/32", ""]
    tmp = os.path.join(ETC_VPN, ".wg-acces.conf")
    ecrire(tmp, "\n".join(txt), 0o600)
    code, _o, e = cmd(["wg", "syncconf", IF_ACCES, tmp])
    effacer(tmp)
    if code != 0:
        err.append("wg_syncconf:" + e.strip()[:120])
    err += activer_routage()
    return err


def activer_routage():
    """Mode pont : routage seulement si la garde de routage du pare-feu est en place (sinon une caméra qui
    prendrait la box pour passerelle sortirait de sa zone). Mode routeur : déjà actif (brique routeur)."""
    if mode_reseau() == "pont" and not garde_routage_presente():
        return ["garde_routage_absente"]
    # audit filtrage M3 : mode routeur, jamais de routage sans les règles du mode routeur chargées
    if mode_reseau() == "routeur" and cmd(["nft", "list", "chain", "inet", "ianpf", "nat_sortie"])[0] != 0:
        return ["pare_feu_absent"]
    cmd(["sysctl", "-qw", "net.ipv6.conf.all.forwarding=0"])
    cmd(["sysctl", "-qw", "net.ipv4.ip_forward=1"])
    return []


def garder_point_hors_tunnel(point, reseaux):
    """Le point d'accès du pair (adresse IP) tombe DANS un réseau distant routé vers le tunnel (ex. box d'un site
    jointe par son adresse de réseau local, sans traduction d'adresse) : sans route d'hôte, les paquets chiffrés
    vers le pair partiraient… dans le tunnel lui-même (boucle, liaison jamais établie). Route d'hôte posée par la
    route par défaut (comme wg-quick)."""
    hote = (point or "").rsplit(":", 1)[0].strip("[]")
    try:
        a = ipaddress.ip_address(hote)
        if a.version != 4 or not any(a in ipaddress.ip_network(n, strict=False) for n in reseaux):
            return
    except ValueError:
        return   # nom DNS ou vide : rien à faire
    _c, out, _e = cmd(["ip", "-4", "route", "show", "default"])
    m = re.search(r"default via (\S+) dev (\S+)", out or "")
    if m:
        cmd(["ip", "route", "replace", f"{a}/32", "via", m.group(1), "dev", m.group(2)])


def appliquer_sites(c):
    err = []
    voulus = set()
    for sid, s in sorted(c["sites"].items()):
        if s.get("etat") not in ("actif", "offre"):
            continue
        nom_if = PREFIXE_SITE + sid
        voulus.add(nom_if)
        cle = lire_sur(os.path.join(SITES, f"{sid}.cle"), 256)
        if not cle:
            err.append(f"site_{sid}_cle"); continue
        if not lien_existe(nom_if) and cmd(["ip", "link", "add", nom_if, "type", "wireguard"])[0] != 0:
            err.append(f"site_{sid}_interface"); continue
        tl = s.get("transit_local", "")
        code, out, _e = cmd(["ip", "-4", "-o", "addr", "show", "dev", nom_if])
        if tl and f"{tl}/30" not in out:
            cmd(["ip", "addr", "flush", "dev", nom_if])
            cmd(["ip", "addr", "add", f"{tl}/30", "dev", nom_if])
        cmd(["ip", "link", "set", nom_if, "mtu", str(int(c["reglages"]["mtu"])), "up"])
        txt = ["[Interface]", f"PrivateKey = {cle.decode().strip()}", f"ListenPort = {int(s['port'])}", ""]
        if s.get("etat") == "actif" and s.get("pub_distante"):
            permis = list(s.get("reseaux_distants", [])) + ([s["transit_distant"] + "/32"] if s.get("transit_distant") else [])
            txt += ["[Peer]", f"PublicKey = {s['pub_distante']}", f"AllowedIPs = {', '.join(permis)}", "PersistentKeepalive = 25"]
            psk = lire_sur(os.path.join(SITES, f"{sid}.psk"), 256)
            if psk:
                txt.append(f"PresharedKey = {psk.decode().strip()}")
            if s.get("point_distant"):
                txt.append(f"Endpoint = {s['point_distant']}")
            txt.append("")
        tmp = os.path.join(SITES, f".{sid}.conf")
        ecrire(tmp, "\n".join(txt), 0o600)
        code, _o, e = cmd(["wg", "syncconf", nom_if, tmp])
        effacer(tmp)
        if code != 0:
            err.append(f"site_{sid}_wg:" + e.strip()[:100])
        if s.get("etat") == "actif":
            garder_point_hors_tunnel(s.get("point_distant", ""), s.get("reseaux_distants", []))
            for n in s.get("reseaux_distants", []):
                cmd(["ip", "route", "replace", n, "dev", nom_if])
    # interfaces de sites supprimés
    code, out, _e = cmd(["ip", "-o", "link", "show", "type", "wireguard"])
    for l in out.splitlines():
        m = re.match(r"\d+: ([^:@]+)", l)
        if m and m.group(1).startswith(PREFIXE_SITE) and m.group(1) not in voulus:
            cmd(["ip", "link", "del", m.group(1)])
    if voulus:
        err += activer_routage()
    return err


def swanctl_texte(c):
    """Configuration strongSwan (swanctl). Propositions modernes seulement : AES-GCM, PRF SHA-256+, DH 19/20/21."""
    if not c["ipsec"].get("actif"):
        return "# IA-N Pare-feu : IPsec désactivé\n"
    cb = lire_conf_box()
    conns, secrets_ = [], []
    for pid, pr in sorted(c["ipsec"]["pairs"].items()):
        if not pr.get("actif", True):
            continue
        n = f"ianpf-{pid}"
        id_local = pr.get("id_local") or cb.get("BOX_IP", "%any")
        id_distant = pr.get("id_distant") or pr["adresse"]
        if pr["auth"] == "certificat":
            loc = [f"        auth = pubkey", f"        certs = {os.path.join(IPSEC, pid + '-cert.pem')}", f"        id = \"{id_local}\""]
            dist = [f"        auth = pubkey", f"        cacerts = {os.path.join(IPSEC, pid + '-ca.pem')}", f"        id = \"{id_distant}\""]
            secrets_.append(f"  private-{pid} {{\n    file = {os.path.join(IPSEC, pid + '-cle.pem')}\n  }}")
        else:
            loc = ["        auth = psk", f"        id = \"{id_local}\""]
            dist = ["        auth = psk", f"        id = \"{id_distant}\""]
            psk = (lire_sur(os.path.join(IPSEC, pid + ".psk"), 512) or b"").strip()
            secrets_.append(f"  ike-{pid} {{\n    id-1 = \"{id_local}\"\n    id-2 = \"{id_distant}\"\n"
                            f"    secret = 0s{base64.b64encode(psk).decode()}\n  }}")
        conns.append("\n".join([
            f"  {n} {{", "    version = 2", f"    remote_addrs = {pr['adresse']}",
            f"    proposals = {pr['ike']}", "    dpd_delay = 30s", "    rekey_time = 4h", "    mobike = no",
            f"    if_id_in = {IF_ID_IPSEC}", f"    if_id_out = {IF_ID_IPSEC}",
            "    local {", *loc, "    }", "    remote {", *dist, "    }",
            "    children {", f"      {n} {{",
            f"        local_ts = {', '.join(pr['reseaux_locaux'])}",
            f"        remote_ts = {', '.join(pr['reseaux_distants'])}",
            f"        esp_proposals = {pr['esp']}", "        rekey_time = 1h", "        start_action = start",
            "        dpd_action = restart", "        close_action = start", "      }", "    }", "  }"]))
    return ("# IA-N Pare-feu — généré par ianpf_vpn.py (ne pas modifier à la main)\nconnections {\n" + "\n".join(conns)
            + "\n}\nsecrets {\n" + "\n".join(secrets_) + "\n}\n")


def appliquer_ipsec(c):
    err = []
    os.makedirs(IPSEC, mode=0o700, exist_ok=True)
    ecrire(SWANCTL, swanctl_texte(c), 0o600)
    actifs = {pid: pr for pid, pr in c["ipsec"]["pairs"].items() if pr.get("actif", True)}
    voulu = bool(c["ipsec"].get("actif") and actifs)
    if voulu != os.path.exists(DRAPEAU_IPSEC):
        # le pare-feu n'ouvre UDP 500/4500 et ESP vers la box que si ce drapeau existe : rechargement (sans perte d'état)
        if voulu:
            ecrire(DRAPEAU_IPSEC, "1" + chr(10), 0o644)
        else:
            effacer(DRAPEAU_IPSEC)
        cmd(["systemctl", "restart", "--no-block", "ianpf-pare-feu"], netns=False, delai=30)   # --no-block : le pare-feu rappelle --appliquer-nft, qui prend le même verrou
    if voulu:
        if not lien_existe(IF_IPSEC):
            code, out, _e = cmd(["ip", "route", "show", "default"])
            m = re.search(r"dev (\S+)", out)
            args = ["ip", "link", "add", IF_IPSEC, "type", "xfrm"] + (["dev", m.group(1)] if m else []) + ["if_id", str(IF_ID_IPSEC)]
            if cmd(args)[0] != 0:
                err.append("ipsec_interface")
        cmd(["ip", "link", "set", IF_IPSEC, "up"])
        for pr in actifs.values():
            for n in pr["reseaux_distants"]:
                cmd(["ip", "route", "replace", n, "dev", IF_IPSEC])
        cmd(["systemctl", "start", "strongswan"], netns=False, delai=60)
        code, _o, e = cmd(["swanctl", "--load-all", "--noprompt"], netns=False, delai=60)
        if code != 0:
            err.append("swanctl:" + e.strip()[:120])
        err += activer_routage()
    else:
        if cmd(["systemctl", "is-active", "-q", "strongswan"], netns=False, delai=15)[0] == 0:
            cmd(["swanctl", "--load-all", "--noprompt"], netns=False, delai=60)
            cmd(["systemctl", "stop", "strongswan"], netns=False, delai=60)
        if lien_existe(IF_IPSEC):
            cmd(["ip", "link", "del", IF_IPSEC])
    return err


def ecrire_contrat(c):
    """CONTRAT (lu par la brique « règles lisibles ») : {utilisateur: {ip: [...], groupes: [...]}}.
    Seulement les comptes actifs ; ni clé, ni empreinte, ni secret. 0640 root:ianpf-ui."""
    out = {}
    for uid, u in sorted(c["utilisateurs"].items()):
        if not u.get("actif", True):
            continue
        out[uid] = {"ip": sorted(a["ip"] for a in u.get("appareils", {}).values() if a.get("ip")),
                    "groupes": sorted(g for g in u.get("groupes", []) if g in c["groupes"])}
    texte_ = json.dumps(out, ensure_ascii=False, indent=1)
    avant = lire_sur(CONTRAT, 4 * 1024 * 1024)
    ecrire(CONTRAT, texte_, 0o640, GROUPE_UI)
    if avant is not None and avant.decode("utf-8", "replace") == texte_:
        return
    regles = "/opt/ianpf/bin/ianpf-regles"   # contrat : « après chaque changement du fichier : ianpf-regles recharger »
    if os.path.exists(regles) and not os.environ.get("IANPF_EVTS"):
        cmd([regles, "recharger"], netns=False, delai=60)


def appliquer_nft(c=None):
    c = c or charger()
    ok, err = nft_charger(compiler_nft(c))
    if not ok:
        C.evenement("critique", "vpn", "box", "vpn.msg.nft_refus", auteur="vpn", detail=err)
        return ["nft:" + err]
    return []


PARE_FEU = os.environ.get("IANPF_PARE_FEU", "/opt/ianpf/bin/ianpf-pare-feu")


def recharger_ports_vpn():
    """Audit VPN-21 : le pare-feu n'ouvre les ports du VPN (WireGuard des accès s'il existe un appareil, sites actifs,
    IKE/ESP depuis les pairs) que d'après vpn.json, dans la chaîne inet ianpf box_vpn_ports. Après chaque changement
    enregistré, la chaîne est rechargée seule (« ianpf-pare-feu --vpn-ports », sans toucher au reste du pare-feu).
    Échec = événement, jamais bloquant : l'enregistrement est fait, la chaîne sera reprise au prochain chargement."""
    if not os.path.isfile(PARE_FEU):
        return ""
    code, _o, err = cmd([PARE_FEU, "--vpn-ports"], delai=60, netns=False)   # le script entre lui-même dans NETNS
    if code != 0:
        detail = (err or "").strip().splitlines()[-1:] or [f"code {code}"]
        C.evenement("important", "vpn", "box", "vpn.msg.ports_refus", auteur="vpn", detail=detail[0][:200])
        return "ports:" + detail[0][:200]
    return ""


def appliquer(c=None):
    """Tout, dans l'ordre : nftables d'abord (les droits existent avant que le tunnel ne monte)."""
    with Verrou():
        c = c or charger()
        err = appliquer_nft(c)
        if err:   # droits non chargés : on ne monte aucun nouveau tunnel (rien ne s'ouvre sans droits)
            return err
        err += appliquer_acces(c)
        err += appliquer_sites(c)
        if not SANS_IPSEC:
            err += appliquer_ipsec(c)
        ecrire_contrat(c)
    e_ports = recharger_ports_vpn()   # VPN-21 : appareils, sites et pairs passent tous par appliquer() après sauver()
    if e_ports:
        err.append(e_ports)
    for e in err:
        journal("vpn : application :", e)
    return err


def couper_flux(ip):
    """Révocation : les connexions déjà ouvertes par cette adresse sont coupées tout de suite."""
    if not C.ipv4(ip or ""):
        return
    for sens in ("-s", "-d"):
        cmd(["conntrack", "-D", sens, ip], delai=15)


def couper_flux_utilisateurs(c, uids):
    """Audit VPN-9 : après un retrait de droit, un changement de groupe ou d'objet, les connexions DÉJÀ ouvertes des
    appareils concernés sont purgées (APRÈS l'application des nouvelles règles) : une session ouverte avant le retrait
    ne continue plus sans limite. Les nouvelles connexions repassent par les droits à jour."""
    for uid in sorted(set(uids)):
        u = c["utilisateurs"].get(uid) or {}
        for a in u.get("appareils", {}).values():
            couper_flux(a.get("ip", ""))

# ------------------------------------------------------------------ appareils
def allouer_ip(c):
    rv = reseau_vpn(c)
    pris = {ip_box_vpn(c)}
    for u in c["utilisateurs"].values():
        for a in u.get("appareils", {}).values():
            pris.add(a.get("ip"))
    for h in rv.hosts():
        if str(h) not in pris:
            return str(h)
    raise Refus("plus_d_adresse")


def cles_utilisees(c):
    _p, pub_srv = serveur_cles() if os.path.exists(CLE_SERVEUR) else ("", "")
    out = {pub_srv}
    for u in c["utilisateurs"].values():
        for a in u.get("appareils", {}).values():
            out.add(a.get("pub"))
    return out


def point_acces_defaut(cb=None):
    """Adresse que les appareils joignent quand l'administrateur n'a pas réglé « point_acces ».
    Mode pont : l'adresse de la box (la Freebox redirige le port UDP vers elle) — comportement historique.
    Mode routeur : la box EST l'accès Internet ; l'adresse intérieure serait injoignable de l'extérieur.
    D'abord le nom du DNS dynamique s'il est actif (il suit les changements d'adresse), sinon l'adresse
    IPv4 de wan1 (le WAN de plus haute priorité : statique lue dans reseau.json, DHCP/PPPoE lue sur la carte),
    et seulement à défaut l'adresse de la box."""
    cb = cb or lire_conf_box()
    if mode_reseau() == "routeur":
        try:
            import ianpf_systeme as S
            d = S.conf().get("ddns", {})
            nom = S.nom_complet(d) if d.get("actif") else ""
            if nom and re.fullmatch(r"[A-Za-z0-9.-]{1,253}", nom):
                return nom
        except Exception:
            pass
        try:
            import ianpf_reseau as R
            w = R.plan(chemin=RESEAU_JSON)["wans"][0]
            if w.get("adresse"):
                return str(ipaddress.IPv4Interface(w["adresse"]).ip)
            rc, out, _e = cmd(["ip", "-4", "-o", "addr", "show", "dev", w["ifname"], "scope", "global"], delai=5)
            m = re.search(r"\binet (\d{1,3}(?:\.\d{1,3}){3})/", out or "") if rc == 0 else None
            if m:
                return m.group(1)
        except Exception:
            pass
    return cb.get("BOX_IP", "")


def config_client(c, u, a, priv=None, point=""):
    """Configuration WireGuard de l'appareil. priv=None : clé générée sur l'appareil (ligne à compléter)."""
    cb = lire_conf_box()
    _p, pub_srv = serveur_cles()
    reg = c["reglages"]
    point = point or reg.get("point_acces") or f"{point_acces_defaut(cb)}:{reg['port']}"
    if ":" not in point:
        point = f"{point}:{reg['port']}"
    if u.get("tunnel_complet"):
        # audit VPN-14 : « ::/0 » aussi, sinon l'IPv6 de l'appareil sort hors du tunnel (non filtrée, non inspectée) ;
        # la box jette l'IPv6 du tunnel : en tunnel complet, l'appareil n'a donc plus d'IPv6 vers Internet (voulu)
        permis = ["0.0.0.0/0", "::/0"]
    else:
        nets = [ipaddress.ip_network(ip_box_vpn(c) + "/32")] + tous_les_locaux()
        if C.ipv4(cb.get("BOX_IP", "")):
            nets.append(ipaddress.ip_network(cb["BOX_IP"] + "/32"))   # audit VPN-3 : battements de l'agent vers la box
        for s in c["sites"].values():
            if s.get("etat") == "actif":
                nets += [ipaddress.ip_network(x) for x in s.get("reseaux_distants", [])]
        if c["ipsec"].get("actif"):
            for pr in c["ipsec"]["pairs"].values():
                nets += [ipaddress.ip_network(x) for x in pr.get("reseaux_distants", [])]
        permis = [str(n) for n in ipaddress.collapse_addresses(nets)]
    return "\n".join([
        "[Interface]",
        f"PrivateKey = {priv}" if priv else "# PrivateKey : la clé privée reste dans l'application WireGuard de cet appareil",
        f"Address = {a['ip']}/32",
        f"DNS = {ip_box_vpn(c)}",
        f"MTU = {int(reg['mtu'])}",
        "",
        "[Peer]",
        f"PublicKey = {pub_srv}",
        f"Endpoint = {point}",
        f"AllowedIPs = {', '.join(permis)}",
        "PersistentKeepalive = 25",
        ""])


def ajouter_appareil(c, uid, nom, pub="", garder_cle=False):
    """Ajoute un appareil. pub fournie : clé générée sur l'appareil (la box ne voit jamais la clé privée).
    Sinon : paire générée ici ; garder_cle=True (portail) la range 15 min au plus pour UN retrait,
    garder_cle=False (administration) la renvoie tout de suite et ne l'écrit jamais."""
    u = c["utilisateurs"].get(uid)
    if not u:
        raise Refus("inconnu")
    if len(u.get("appareils", {})) >= int(c["reglages"]["appareils_max"]):
        raise Refus("trop_d_appareils")
    nom = nom_lisible(nom, 40) or "appareil"
    priv = None
    if pub:
        pub = cle_wg(pub)
    else:
        priv, pub = paire_cles()
    if pub in cles_utilisees(c):
        raise Refus("cle_deja")
    aid = secrets.token_hex(4)
    while aid in u.get("appareils", {}):
        aid = secrets.token_hex(4)
    a = {"nom": nom, "pub": pub, "ip": allouer_ip(c), "cree": int(time.time()),
         "origine": "box" if priv else "appareil"}
    u.setdefault("appareils", {})[aid] = a
    if priv and garder_cle:
        ecrire(os.path.join(ATTENTE, f"{aid}.cle"), priv + "\n", 0o600)
        a["attente_jusqu"] = int(time.time()) + 60 * int(c["reglages"]["attente_min"])
    return aid, a, priv


def retirer_appareil(c, uid, aid):
    u = c["utilisateurs"].get(uid)
    if not u or aid not in u.get("appareils", {}):
        raise Refus("inconnu")
    a = u["appareils"].pop(aid)
    effacer(os.path.join(ATTENTE, f"{aid}.cle"))
    # accès repris de l'ancien ianpf-vpn-ajouter : son fichier clients/<nom>.pub doit partir aussi, sinon
    # migrer_anciens() le réimporterait au prochain démarrage du service (révocation qui ne tient pas)
    if os.path.isdir(ANCIENS) and a.get("pub"):
        for f in os.listdir(ANCIENS):
            if f.endswith(".pub") and (lire_sur(os.path.join(ANCIENS, f), 256) or b"").decode().strip() == a["pub"]:
                for x in (f, f[:-4] + ".ip", f[:-4] + ".cle"):
                    effacer(os.path.join(ANCIENS, x))
    return a


def evenement(gravite, cle, machine="vpn", auteur="administrateur", **p):
    try:
        C.evenement(gravite, "vpn", machine, cle, auteur=auteur, **p)
    except OSError:
        journal("vpn : journal des événements inaccessible :", cle)

# ------------------------------------------------------------------ jeton d'appairage (site à site)
def empreinte(octets):
    """Empreinte à lire à voix haute : 6 groupes de 4 chiffres (SHA-256, ~80 bits)."""
    n = int.from_bytes(hashlib.sha256(octets).digest()[:10], "big")
    ch = f"{n:024d}"[-24:]
    return " ".join(ch[i:i + 4] for i in range(0, 24, 4))


def jeton_encoder(charge):
    brut = json.dumps(charge, separators=(",", ":"), sort_keys=True).encode("utf-8")
    controle = hashlib.sha256(brut).hexdigest()[:8]
    return "IANPF1-" + base64.urlsafe_b64encode(brut).decode().rstrip("=") + "-" + controle, empreinte(brut)


def jeton_decoder(jeton):
    """Vérifie la forme et la somme de contrôle (erreur de copie). L'AUTHENTICITÉ, elle, se vérifie par
    l'empreinte comparée à voix haute avec l'administrateur de l'autre box (canal indépendant)."""
    jeton = re.sub(r"\s+", "", jeton or "")
    m = re.fullmatch(r"IANPF1-([A-Za-z0-9_-]{20,4000})-([0-9a-f]{8})", jeton)
    if not m:
        raise Refus("jeton")
    try:
        brut = base64.urlsafe_b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4))
        charge = json.loads(brut.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise Refus("jeton")
    if not hmac.compare_digest(hashlib.sha256(brut).hexdigest()[:8], m.group(2)) or not isinstance(charge, dict):
        raise Refus("jeton")
    if charge.get("v") != 1 or charge.get("r") not in ("offre", "reponse"):
        raise Refus("jeton")
    cle_wg(charge.get("pub", ""))
    if charge.get("point"):
        point_acces(str(charge["point"]), 51821)
    res = charge.get("reseaux")
    if not isinstance(res, list) or not 1 <= len(res) <= 32:
        raise Refus("jeton")
    charge["reseaux"] = [str(reseau_distant(str(x))) for x in res]
    if charge["r"] == "offre":
        try:
            t = ipaddress.ip_network(str(charge.get("transit", "")), strict=False)
        except ValueError:
            raise Refus("jeton")
        if t.version != 4 or t.prefixlen != 30:
            raise Refus("jeton")
        reseau_distant(t)
        if not re.fullmatch(r"[A-Za-z0-9+/]{43}=", str(charge.get("psk", ""))):
            raise Refus("jeton")
    else:
        if not re.fullmatch(r"\d{4}( \d{4}){5}", str(charge.get("ref", ""))):
            raise Refus("jeton")
    charge["nom"] = nom_lisible(str(charge.get("nom", "")), 40)
    return charge, empreinte(brut)


def _chevauche(c, nets, sauf_site=None, sauf_pair=None):
    """Refus si un réseau distant chevauche un réseau local, le VPN, le transit ou un autre site / pair IPsec, ou une
    adresse dont la box dépend (audit VPN-10 : passerelle, résolveurs DNS amont, DNS internes, adresses de la box,
    liste blanche). sauf_pair : le pair IPsec en cours de MODIFICATION (audit VPN-11 : contrôle aussi en modification)."""
    deja = tous_les_locaux() + [reseau_vpn(c)]
    for sid, s in c["sites"].items():
        if sid != sauf_site:
            deja += [ipaddress.ip_network(x) for x in s.get("reseaux_distants", [])]
            if s.get("transit"):
                deja.append(ipaddress.ip_network(s["transit"]))
    for pid, pr in c["ipsec"]["pairs"].items():
        if pid != sauf_pair:
            deja += [ipaddress.ip_network(x) for x in pr.get("reseaux_distants", [])]
    for a in C.protegees():
        if C.ipv4(a):
            deja.append(ipaddress.ip_network(a + "/32"))
    return any(n.overlaps(d) for n in nets for d in deja)


def _port_site_libre(c):
    pris = {int(s.get("port", 0)) for s in c["sites"].values()} | {int(c["reglages"]["port"])}
    for p in range(int(c["reglages"]["port_sites"]), int(c["reglages"]["port_sites"]) + 19):
        if p not in pris:
            return p
    raise Refus("plus_de_port")


def _transit_libre(c):
    """Bloc /30 de transit tiré AU HASARD dans la plage (les deux box ont souvent la même plage par défaut :
    un tirage aléatoire rend très improbable qu'une box reçoive une offre sur un bloc qu'elle utilise déjà)."""
    t = ipaddress.ip_network(c["reglages"]["transit"], strict=False)
    pris = {s.get("transit") for s in c["sites"].values()}
    libres = [sous for sous in t.subnets(new_prefix=30) if str(sous) not in pris]
    if not libres:
        raise Refus("plus_de_transit")
    return secrets.choice(libres)

# ------------------------------------------------------------------ journal des connexions
_ETAT_PAIRS = {}


def tronquer_ip(point):
    """Adresse publique RGPD : IPv4 tronquée au /24, IPv6 au /48 ; port retiré."""
    if not point or point == "(none)":
        return ""
    hote = point.rsplit(":", 1)[0].strip("[]")
    try:
        a = ipaddress.ip_address(hote)
    except ValueError:
        return ""
    if a.version == 4:
        return str(ipaddress.ip_network(f"{a}/24", strict=False))
    return str(ipaddress.ip_network(f"{a}/48", strict=False))


def index_cles(c):
    out = {}
    for uid, u in c["utilisateurs"].items():
        for aid, a in u.get("appareils", {}).items():
            out[a.get("pub")] = ("acces", uid, aid, a.get("ip", ""))
    for sid, s in c["sites"].items():
        if s.get("pub_distante"):
            out[s["pub_distante"]] = ("site", sid, "", s.get("transit_distant", ""))
    return out


def ecrire_journal(ligne):
    os.makedirs(VAR_VPN, mode=0o700, exist_ok=True)
    fd = os.open(JOURNAL, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.write(json.dumps(ligne, ensure_ascii=False) + "\n")


def releve_poignees():
    """Un passage : « wg show all dump » -> connexions / déconnexions au journal, état par pair."""
    c = charger()
    idx = index_cles(c)
    code, out, _e = cmd(["wg", "show", "all", "dump"], delai=15)
    if code != 0:
        return
    maintenant = int(time.time())
    vus = {}
    for l in out.splitlines():
        ch = l.split("\t")
        if len(ch) != 9:
            continue   # ligne d'interface
        iface, pub, _psk, point, _permis, hs, rx, tx, _ka = ch
        if pub not in idx:
            continue
        hs, rx, tx = int(hs or 0), int(rx or 0), int(tx or 0)
        genre, qui, aid, ip = idx[pub]
        actif = hs > 0 and maintenant - hs < HANDSHAKE_ACTIF
        avant = _ETAT_PAIRS.get(pub, {})
        info = {"dernier": hs, "rx": rx, "tx": tx, "publique": tronquer_ip(point), "actif": actif}
        base = {"ts": maintenant, "t": time.strftime("%Y-%m-%dT%H:%M:%S"), "genre": genre, "utilisateur": qui,
                "appareil": aid, "ip_vpn": ip, "rx": rx, "tx": tx}
        if actif and not avant.get("actif"):
            ecrire_journal({**base, "evt": "connexion", "publique": info["publique"]})
        elif avant.get("actif") and not actif:
            if hs == 0 or maintenant - hs > HANDSHAKE_PERDU:
                ecrire_journal({**base, "evt": "deconnexion", "publique": avant.get("publique", "")})
            else:
                info["actif"] = True   # entre deux renégociations de clé : toujours connecté
        vus[pub] = info
    _ETAT_PAIRS.clear(); _ETAT_PAIRS.update(vus)
    ecrire(ETAT_PAIRS, json.dumps(vus), 0o600)


def purger_journal(jours):
    limite = time.time() - max(1, int(jours)) * 86400
    with Verrou():
        b = lire_sur(JOURNAL, 64 * 1024 * 1024)
        if not b:
            return 0
        gardees, n = [], 0
        for l in b.decode("utf-8", "replace").splitlines():
            try:
                if json.loads(l).get("ts", 0) >= limite:
                    gardees.append(l)
                    continue
            except ValueError:
                pass
            n += 1
        if n:
            ecrire(JOURNAL, "\n".join(gardees) + ("\n" if gardees else ""), 0o600)
        return n


def purger_attente(c=None):
    """Clé privée générée par la box et jamais retirée : clé effacée ET appareil retiré (personne ne l'a)."""
    with Verrou():
        c = c or charger()
        maintenant, change = time.time(), []
        for uid, u in c["utilisateurs"].items():
            for aid, a in list(u.get("appareils", {}).items()):
                if a.get("attente_jusqu") and maintenant > a["attente_jusqu"]:
                    retirer_appareil(c, uid, aid)
                    change.append((uid, a))
        if change:
            sauver(c)
    for uid, a in change:
        evenement("info", "vpn.msg.attente_expiree", a.get("ip", "vpn"), auteur="vpn", utilisateur=uid, appareil=a.get("nom", ""))
    if change:
        appliquer()

# ------------------------------------------------------------------ ACTIONS D'ADMINISTRATION (service d'actions)
def _public_utilisateur(c, uid, u, etat_pairs):
    app = []
    for aid, a in sorted(u.get("appareils", {}).items(), key=lambda x: x[1].get("cree", 0)):
        e = etat_pairs.get(a.get("pub"), {})
        app.append({"id": aid, "nom": a.get("nom", ""), "ip": a.get("ip", ""), "cree": a.get("cree", 0),
                    "origine": a.get("origine", ""), "attente": bool(a.get("attente_jusqu")),
                    "dernier": e.get("dernier", 0), "rx": e.get("rx", 0), "tx": e.get("tx", 0),
                    "publique": e.get("publique", ""), "actif": e.get("actif", False)})
    return {"id": uid, "nom": u.get("nom", ""), "groupes": u.get("groupes", []), "droits": u.get("droits", []),
            "actif": u.get("actif", True), "admin_box": u.get("admin_box", False),
            "tunnel_complet": u.get("tunnel_complet", False), "totp_actif": u.get("totp_actif", False),
            "doit_changer": u.get("doit_changer", False), "technique": u.get("technique", False),
            "bloque": u.get("bloque_jusqu", 0) > time.time() or any(isinstance(v, (int, float)) and v > time.time() for v in (u.get("bloque_reseaux") or {}).values()), "cree": u.get("cree", 0),
            "invitation_jusqu": u.get("invitation_jusqu", 0), "appareils": app}


def a_vpn_etat(p):
    c = charger()
    ep = lire_json(ETAT_PAIRS, {})
    _p, pub = serveur_cles() if os.path.exists(CLE_SERVEUR) else ("", "")
    sites = []
    for sid, s in sorted(c["sites"].items()):
        e = ep.get(s.get("pub_distante"), {})
        sites.append({"id": sid, "nom": s.get("nom", ""), "etat": s.get("etat", ""), "port": s.get("port"),
                      "point_distant": s.get("point_distant", ""), "reseaux_locaux": s.get("reseaux_locaux", []),
                      "reseaux_distants": s.get("reseaux_distants", []), "droits_entrants": s.get("droits_entrants", []),
                      "droits_sortants": s.get("droits_sortants", []), "empreinte": s.get("empreinte", ""),
                      "dernier": e.get("dernier", 0), "actif": e.get("actif", False)})
    pairs = [{"id": pid, **{k: v for k, v in pr.items() if k not in ("psk",)}} for pid, pr in sorted(c["ipsec"]["pairs"].items())]
    return {"reglages": c["reglages"], "mode": mode_reseau(),
            "utilisateurs": [_public_utilisateur(c, uid, u, ep) for uid, u in sorted(c["utilisateurs"].items())],
            "groupes": [{"id": g, "nom": v.get("nom", g), "droits": v.get("droits", [])} for g, v in sorted(c["groupes"].items())],
            "objets": [{"id": o, "nom": v["nom"], "adresses": [str(x) for x in v["adresses"]],
                        "commun": o in objets_communs()} for o, v in sorted(objets(c).items())],
            "zones": [{"id": z["id"], "nom": z["nom"], "defaut": bool(z.get("defaut"))} for z in zones()],
            "services": sorted(services()), "sites": sites,
            "ipsec": {"actif": c["ipsec"].get("actif", False), "pairs": pairs,
                      "propositions_ike": PROPOSITIONS_IKE, "propositions_esp": PROPOSITIONS_ESP},
            "serveur": {"pub": pub, "interface": lien_existe(IF_ACCES) if pub else False}}


def a_vpn_journal(p):
    n = entier(p, "n", 1, 5000, 500)
    filtre = texte(p, "utilisateur", 32, "")
    b = lire_sur(JOURNAL, 8 * 1024 * 1024) or b""
    out = []
    for l in b.decode("utf-8", "replace").splitlines():
        try:
            e = json.loads(l)
        except ValueError:
            continue
        if isinstance(e, dict) and (not filtre or e.get("utilisateur") == filtre):
            out.append(e)
    return {"lignes": out[-n:], "jours": charger()["reglages"]["journal_jours"]}


def _droit_op(conteneur, op, p, c, cle="droits"):
    """Ajoute ou retire un droit. cle : « droits » (compte, groupe), « droits_entrants » ou « droits_sortants »
    (site, pair IPsec)."""
    sens = "sortant" if cle == "droits_sortants" else "entrant"
    if op == "droit_ajouter":
        d = valider_droit(c, p.get("droit"), sens)
        l = conteneur.setdefault(cle, [])
        if d in l:
            raise Refus("deja")
        if len(l) >= 64:
            raise Refus("trop_de_droits")
        l.append(d)
    else:
        i = entier(p, "index", 0, 63)
        l = conteneur.get(cle, [])
        if i >= len(l):
            raise Refus("parametre")
        l.pop(i)


def a_vpn_utilisateur(p):
    op = texte(p, "op", 20)
    with Verrou():
        c = charger()
        if op == "creer":
            uid = ident(texte(p, "id", 32), RE_UTILISATEUR)
            if uid in c["utilisateurs"] or uid == "historique":
                raise Refus("deja")
            if len(c["utilisateurs"]) >= 500:
                raise Refus("trop")
            groupes = [ident(g) for g in liste(p, "groupes", 16)]
            if any(g not in c["groupes"] for g in groupes):
                raise Refus("groupe")
            m = mdp_initial()
            c["utilisateurs"][uid] = {
                "nom": nom_lisible(texte(p, "nom", 120)), "groupes": groupes, "droits": [], "actif": True,
                "admin_box": booleen(p, "admin_box"), "tunnel_complet": booleen(p, "tunnel_complet"),
                "mdp": hacher_mdp(m), "totp": "", "totp_actif": False, "dernier_pas": -1, "doit_changer": True,
                "invitation_jusqu": int(time.time()) + 86400 * int(c["reglages"]["invitation_jours"]),
                "cree": int(time.time()), "gen": 1, "echecs": [], "bloque_jusqu": 0, "appareils": {}}
            sauver(c)
            evenement("info", "vpn.msg.utilisateur_cree", utilisateur=uid)
            return {"mdp_initial": m, "jours": c["reglages"]["invitation_jours"]}
        uid = ident(texte(p, "id", 32), RE_UTILISATEUR)
        u = c["utilisateurs"].get(uid)
        if not u:
            raise Refus("inconnu")
        res, appliquer_apres, cle_evt = {}, True, "vpn.msg.utilisateur_modifie"
        appliquer_apres_revocation = False
        if op == "modifier":
            groupes = [ident(g) for g in liste(p, "groupes", 16)]
            if any(g not in c["groupes"] for g in groupes):
                raise Refus("groupe")
            u.update(nom=nom_lisible(texte(p, "nom", 120)), groupes=groupes, admin_box=booleen(p, "admin_box"),
                     tunnel_complet=booleen(p, "tunnel_complet"))
        elif op == "activer":
            u["actif"] = booleen(p, "oui")
            u["gen"] = u.get("gen", 0) + 1
            cle_evt = "vpn.msg.utilisateur_active" if u["actif"] else "vpn.msg.utilisateur_desactive"
        elif op == "supprimer":
            for aid in list(u.get("appareils", {})):
                a = retirer_appareil(c, uid, aid)
                couper_flux(a.get("ip", ""))
            c["utilisateurs"].pop(uid)
            cle_evt = "vpn.msg.utilisateur_supprime"
        elif op in ("reinit_mdp", "reinit_totp"):
            # audit VPN-15 : la clé WireGuard d'un appareil donne l'accès sans mot de passe ni code ; un compte réinitialisé
            # (compromis ?) peut voir ses appareils révoqués dans le même geste (revoquer_appareils=oui)
            if booleen(p, "revoquer_appareils"):
                for aid in list(u.get("appareils", {})):
                    a = retirer_appareil(c, uid, aid)
                    couper_flux(a.get("ip", ""))
                res["appareils_revoques"] = True
                appliquer_apres_revocation = True
            m = mdp_initial()
            u.update(mdp=hacher_mdp(m), doit_changer=True, gen=u.get("gen", 0) + 1, echecs=[], bloque_jusqu=0, bloque_reseaux={},
                     invitation_jusqu=int(time.time()) + 86400 * int(c["reglages"]["invitation_jours"]))
            if op == "reinit_totp":   # nouveau 2e facteur : il s'enrôle avec un NOUVEAU mot de passe à usage unique
                u.update(totp="", totp_actif=False, dernier_pas=-1)
            res.update(mdp_initial=m, jours=c["reglages"]["invitation_jours"])
            appliquer_apres = appliquer_apres_revocation
            cle_evt = "vpn.msg.mdp_reinitialise" if op == "reinit_mdp" else "vpn.msg.totp_reinitialise"
        elif op == "debloquer":
            u.update(echecs=[], bloque_jusqu=0, bloque_reseaux={})
            appliquer_apres, cle_evt = False, "vpn.msg.utilisateur_debloque"
        elif op in ("droit_ajouter", "droit_retirer"):
            _droit_op(u, op, p, c)
            cle_evt = "vpn.msg.droits_modifies"
        else:
            raise Refus("parametre")
        sauver(c)
    if op in ("activer",) and not u["actif"]:
        for a in u.get("appareils", {}).values():
            couper_flux(a.get("ip", ""))
    evenement("important" if op in ("supprimer", "reinit_totp") else "info", cle_evt, utilisateur=uid)
    if appliquer_apres:
        res["erreurs"] = appliquer()
        if op in ("modifier", "droit_retirer"):
            couper_flux_utilisateurs(c, [uid])   # audit VPN-9 : APRÈS les nouvelles règles
    return res


def a_vpn_groupe(p):
    op = texte(p, "op", 20)
    gid = ident(texte(p, "id", 16))
    with Verrou():
        c = charger()
        if op == "creer":
            if gid in c["groupes"]:
                raise Refus("deja")
            c["groupes"][gid] = {"nom": nom_lisible(texte(p, "nom", 120)) or gid, "droits": []}
        elif gid not in c["groupes"]:
            raise Refus("inconnu")
        membres = [uid for uid, u in c["utilisateurs"].items() if gid in u.get("groupes", [])]   # avant tout changement
        if op == "creer":
            pass   # déjà fait ci-dessus (régression du 09/12 : « creer » tombait dans le refus « parametre »)
        elif op == "supprimer":
            c["groupes"].pop(gid)
            for u in c["utilisateurs"].values():
                u["groupes"] = [g for g in u.get("groupes", []) if g != gid]
        elif op in ("droit_ajouter", "droit_retirer"):
            _droit_op(c["groupes"][gid], op, p, c)
        else:
            raise Refus("parametre")
        sauver(c)
    evenement("info", "vpn.msg.groupe_modifie", groupe=gid)
    err = appliquer()
    if op in ("supprimer", "droit_retirer"):
        couper_flux_utilisateurs(c, membres)   # audit VPN-9 : groupe supprimé ou droit retiré au groupe
    return {"erreurs": err}


def a_vpn_objet(p):
    op = texte(p, "op", 20)
    oid = ident(texte(p, "id", 16))
    with Verrou():
        c = charger()
        concernes = [uid for uid, u in c["utilisateurs"].items()   # avant le changement (audit VPN-9)
                     if any(str(d.get("vers", "")) == f"objet:{oid}" for d in droits_effectifs(c, u))]
        if op == "enregistrer":
            adr = [str(reseau_ipv4(a)) for a in liste(p, "adresses", 32)]
            if not adr:
                raise Refus("reseau")
            c["objets"][oid] = {"nom": nom_lisible(texte(p, "nom", 120)) or oid, "adresses": adr}
        elif op == "supprimer":
            if oid not in c["objets"]:
                raise Refus("inconnu")
            c["objets"].pop(oid)
        else:
            raise Refus("parametre")
        sauver(c)
    evenement("info", "vpn.msg.objet_modifie", objet=oid)
    err = appliquer()
    couper_flux_utilisateurs(c, concernes)   # audit VPN-9 : objet réduit ou supprimé -> sessions ouvertes purgées
    return {"erreurs": err}


def a_vpn_appareil(p):
    op = texte(p, "op", 20)
    uid = ident(texte(p, "utilisateur", 32), RE_UTILISATEUR)
    with Verrou():
        c = charger()
        if op == "ajouter":
            aid, a, priv = ajouter_appareil(c, uid, texte(p, "nom", 80), texte(p, "pub", 64).strip(), garder_cle=False)
            sauver(c)
            u = c["utilisateurs"][uid]
            conf = config_client(c, u, a, priv)
        elif op == "revoquer":
            aid = ident(texte(p, "appareil", 8), RE_ID_APPAREIL)
            a = retirer_appareil(c, uid, aid)
            sauver(c)
        else:
            raise Refus("parametre")
    err = appliquer()
    if op == "ajouter":
        evenement("info", "vpn.msg.appareil_ajoute", a["ip"], utilisateur=uid, appareil=a["nom"])
        return {"conf": conf, "qr": qr_svg(conf) if priv else "", "nom_fichier": f"ianpf-{uid}-{aid}.conf",
                "cle_appareil": priv is None, "erreurs": err}
    couper_flux(a.get("ip", ""))
    evenement("important", "vpn.msg.appareil_revoque", a.get("ip", "vpn"), utilisateur=uid, appareil=a.get("nom", ""))
    return {"erreurs": err}


def a_vpn_reglages(p):
    with Verrou():
        c = charger()
        r = c["reglages"]
        if "port" in p:
            r["port"] = entier(p, "port", 1024, 65535)
        if "point_acces" in p:
            r["point_acces"] = point_acces(texte(p, "point_acces", 260), r["port"])
        if "journal_jours" in p:
            r["journal_jours"] = entier(p, "journal_jours", 30, 365)
        if "portail" in p:
            r["portail"] = booleen(p, "portail")
        if "portail_port" in p:
            pp = entier(p, "portail_port", 1024, 65535)
            # audit VPN-12 : jamais le port d'un autre service de la box (administration, postes, page des machines
            # isolées, WireGuard…) : il serait ouvert à tous les comptes VPN et à toutes les zones internes
            cb = lire_conf_box()
            pris = {22, 25, 53, 80, 443, 853, 8090}
            for k, d in (("UI_PORT", "8443"), ("POSTES_PORT", "8444"), ("PAGE_ISOLEE_PORT", "8090")):
                v = str(cb.get(k, d) or d)
                if v.isdigit():
                    pris.add(int(v))
            if pp in pris:
                raise Refus("port_pris")
            r["portail_port"] = pp
        if "mtu" in p:
            r["mtu"] = entier(p, "mtu", 1280, 1500)
        if "reseau" in p:
            n = reseau_ipv4(texte(p, "reseau", 20))
            if not 16 <= n.prefixlen <= 26 or not n.is_private:
                raise Refus("reseau")
            if str(n) != r["reseau"]:
                if any(u.get("appareils") for u in c["utilisateurs"].values()):
                    raise Refus("reseau_utilise")   # renuméroter tous les appareils : jamais en silence
                if any(n.overlaps(x) for x in tous_les_locaux()):
                    raise Refus("reseau")
                r["reseau"] = str(n)
                C.ecrire_conf("RESEAU_VPN", str(n))   # lu par ianpf_commun et la brique « règles lisibles »
        if "invitation_jours" in p:
            r["invitation_jours"] = entier(p, "invitation_jours", 1, 30)
        avant = charger()["reglages"]
        portail_change = any(avant.get(k) != r.get(k) for k in ("portail", "portail_port", "journal_jours"))
        sauver(c)
    evenement("info", "vpn.msg.reglages")
    err = appliquer()
    if portail_change:   # le portail lit ses réglages au démarrage
        cmd(["systemctl", "restart", "ianpf-vpn-portail"], netns=False, delai=60)
    return {"erreurs": err}


def a_vpn_site(p):
    op = texte(p, "op", 20)
    if op == "lire":   # lecture d'un jeton reçu : aucun effet, empreinte à comparer
        charge, emp = jeton_decoder(texte(p, "jeton", 6000))
        return {"charge": {k: charge.get(k) for k in ("r", "nom", "point", "reseaux", "transit")}, "empreinte": emp}
    with Verrou():
        c = charger()
        cb = lire_conf_box()
        if op == "offre":
            sid = ident(texte(p, "id", 10), RE_ID_SITE)
            if sid in c["sites"]:
                raise Refus("deja")
            locaux = [str(reseau_ipv4(x)) for x in liste(p, "reseaux_locaux", 32)] or [str(n) for n in tous_les_locaux()]
            port = _port_site_libre(c)
            transit = _transit_libre(c)
            hotes = list(transit.hosts())
            priv, pub = paire_cles()
            psk = base64.b64encode(secrets.token_bytes(32)).decode()
            point = point_acces(texte(p, "point", 260), port) or f"{c['reglages'].get('point_acces', '').rsplit(':', 1)[0] or cb.get('BOX_IP', '')}:{port}"
            os.makedirs(SITES, mode=0o700, exist_ok=True)
            ecrire(os.path.join(SITES, f"{sid}.cle"), priv + "\n", 0o600)
            ecrire(os.path.join(SITES, f"{sid}.psk"), psk + "\n", 0o600)
            charge = {"v": 1, "r": "offre", "nom": nom_lisible(texte(p, "nom_box", 60)) or "IA-N Pare-feu", "pub": pub,
                      "point": point, "reseaux": locaux, "transit": str(transit), "psk": psk, "ts": int(time.time())}
            jeton, emp = jeton_encoder(charge)
            c["sites"][sid] = {"nom": nom_lisible(texte(p, "nom", 120)) or sid, "etat": "offre", "port": port,
                               "pub_locale": pub, "reseaux_locaux": locaux, "transit": str(transit),
                               "transit_local": str(hotes[0]), "transit_distant": str(hotes[1]), "empreinte": emp,
                               "droits_entrants": [], "droits_sortants": [], "cree": int(time.time())}
            sauver(c)
            res = {"jeton": jeton, "empreinte": emp}
        elif op == "accepter":
            if not booleen(p, "empreinte_confirmee"):
                raise Refus("empreinte")
            charge, emp = jeton_decoder(texte(p, "jeton", 6000))
            if charge["r"] != "offre":
                raise Refus("jeton")
            sid = ident(texte(p, "id", 10), RE_ID_SITE)
            if sid in c["sites"]:
                raise Refus("deja")
            distants = [ipaddress.ip_network(x) for x in charge["reseaux"]]
            transit = ipaddress.ip_network(charge["transit"])
            if _chevauche(c, distants + [transit]):
                raise Refus("chevauchement")
            locaux = [str(reseau_ipv4(x)) for x in liste(p, "reseaux_locaux", 32)] or [str(n) for n in tous_les_locaux()]
            port = _port_site_libre(c)
            hotes = list(transit.hosts())
            priv, pub = paire_cles()
            os.makedirs(SITES, mode=0o700, exist_ok=True)
            ecrire(os.path.join(SITES, f"{sid}.cle"), priv + "\n", 0o600)
            ecrire(os.path.join(SITES, f"{sid}.psk"), charge["psk"] + "\n", 0o600)
            point = point_acces(texte(p, "point", 260), port)
            reponse = {"v": 1, "r": "reponse", "nom": nom_lisible(texte(p, "nom_box", 60)) or "IA-N Pare-feu", "pub": pub,
                       "point": point, "reseaux": locaux, "ref": emp, "ts": int(time.time())}
            jeton_r, emp_r = jeton_encoder(reponse)
            c["sites"][sid] = {"nom": nom_lisible(texte(p, "nom", 120)) or charge["nom"] or sid, "etat": "actif",
                               "port": port, "pub_locale": pub, "pub_distante": charge["pub"],
                               "point_distant": charge.get("point", ""), "reseaux_locaux": locaux,
                               "reseaux_distants": charge["reseaux"], "transit": str(transit),
                               "transit_local": str(hotes[1]), "transit_distant": str(hotes[0]),
                               "empreinte": emp, "empreinte_reponse": emp_r, "droits_entrants": [], "droits_sortants": [],
                               "cree": int(time.time())}
            sauver(c)
            res = {"jeton": jeton_r, "empreinte": emp_r}
        elif op == "finaliser":
            if not booleen(p, "empreinte_confirmee"):
                raise Refus("empreinte")
            sid = ident(texte(p, "id", 10), RE_ID_SITE)
            s = c["sites"].get(sid)
            if not s or s.get("etat") != "offre":
                raise Refus("inconnu")
            charge, emp = jeton_decoder(texte(p, "jeton", 6000))
            if charge["r"] != "reponse" or not hmac.compare_digest(charge["ref"], s["empreinte"]):
                raise Refus("jeton_autre")   # réponse à une AUTRE offre : refus
            distants = [ipaddress.ip_network(x) for x in charge["reseaux"]]
            if _chevauche(c, distants, sauf_site=sid):
                raise Refus("chevauchement")
            s.update(etat="actif", pub_distante=charge["pub"], point_distant=charge.get("point", ""),
                     reseaux_distants=charge["reseaux"], empreinte_reponse=emp)
            sauver(c)
            res = {"empreinte": emp}
        elif op in ("droit_ajouter", "droit_retirer"):
            sid = ident(texte(p, "id", 10), RE_ID_SITE)
            s = c["sites"].get(sid)
            if not s:
                raise Refus("inconnu")
            sens = texte(p, "sens", 10)
            if sens not in ("entrant", "sortant"):
                raise Refus("parametre")
            _droit_op(s, op, p, c, "droits_" + sens + "s")
            sauver(c)
            res = {}
        elif op == "supprimer":
            sid = ident(texte(p, "id", 10), RE_ID_SITE)
            if sid not in c["sites"]:
                raise Refus("inconnu")
            c["sites"].pop(sid)
            for ext in (".cle", ".psk"):
                effacer(os.path.join(SITES, sid + ext))
            sauver(c)
            res = {}
        else:
            raise Refus("parametre")
    evenement("important" if op in ("accepter", "finaliser", "supprimer") else "info", f"vpn.msg.site_{op}", site=sid)
    res["erreurs"] = appliquer()
    return res


def _pem(v, debut):
    v = (v or "").strip().replace("\r\n", "\n")
    if not v:
        return ""
    if len(v) > 12000 or not re.fullmatch(rf"-----BEGIN {debut}-----\n[A-Za-z0-9+/=\n]+\n-----END {debut}-----", v):
        raise Refus("pem")
    return v + "\n"


def a_vpn_ipsec(p):
    op = texte(p, "op", 20)
    if op == "etat":
        code, out, _e = cmd(["swanctl", "--list-sas", "--noblock"], netns=False, delai=15)
        return {"sas": out[-8000:] if code == 0 else "", "actif": charger()["ipsec"].get("actif", False)}
    with Verrou():
        c = charger()
        if op == "activer":
            c["ipsec"]["actif"] = booleen(p, "oui")
            pid = "-"
        elif op == "enregistrer":
            pid = ident(texte(p, "id", 16))
            adresse = texte(p, "adresse", 253).strip()
            if not RE_HOTE.fullmatch(adresse):
                raise Refus("adresse")
            auth = texte(p, "auth", 12)
            if auth not in ("psk", "certificat"):
                raise Refus("parametre")
            ike, esp = texte(p, "ike", 64), texte(p, "esp", 64)
            if ike not in PROPOSITIONS_IKE or esp not in PROPOSITIONS_ESP:
                raise Refus("propositions")
            locaux = [str(reseau_ipv4(x)) for x in liste(p, "reseaux_locaux", 16)]
            distants = [str(reseau_distant(x)) for x in liste(p, "reseaux_distants", 16)]
            if not locaux or not distants:
                raise Refus("reseau")
            # audit VPN-11 : contrôlé AUSSI quand on modifie un pair existant (sauf ses propres réseaux d'avant)
            if _chevauche(c, [ipaddress.ip_network(x) for x in distants], sauf_pair=pid):
                raise Refus("chevauchement")
            ids = {}
            for k in ("id_local", "id_distant"):
                v = texte(p, k, 128).strip()
                if v and not RE_IKE_ID.fullmatch(v):
                    raise Refus("identite")
                ids[k] = v
            os.makedirs(IPSEC, mode=0o700, exist_ok=True)
            genere = ""
            if auth == "psk":
                psk = texte(p, "psk", 256).strip()
                if not psk and os.path.exists(os.path.join(IPSEC, pid + ".psk")):
                    pass   # clé déjà enregistrée, gardée
                else:
                    if not psk:
                        psk = genere = base64.b64encode(secrets.token_bytes(32)).decode()
                    if len(psk) < 24 or not re.fullmatch(r"[\x21-\x7e]+", psk):
                        raise Refus("psk_faible")
                    ecrire(os.path.join(IPSEC, pid + ".psk"), psk, 0o600)
            else:
                for champ, fichier, debut in (("cert", "-cert.pem", "CERTIFICATE"), ("ca", "-ca.pem", "CERTIFICATE"),
                                              ("cle", "-cle.pem", "(?:EC |RSA )?PRIVATE KEY")):
                    v = _pem(texte(p, champ, 12000), debut)
                    if v:
                        ecrire(os.path.join(IPSEC, pid + fichier), v, 0o600)
                    elif not os.path.exists(os.path.join(IPSEC, pid + fichier)):
                        raise Refus("pem")
            c["ipsec"]["pairs"][pid] = {"nom": nom_lisible(texte(p, "nom", 120)) or pid, "adresse": adresse, "auth": auth,
                                        "ike": ike, "esp": esp, "reseaux_locaux": locaux, "reseaux_distants": distants,
                                        **ids, "actif": booleen(p, "actif", True),
                                        "droits_entrants": c["ipsec"]["pairs"].get(pid, {}).get("droits_entrants", []),
                                        "droits_sortants": c["ipsec"]["pairs"].get(pid, {}).get("droits_sortants", [])}
        elif op in ("droit_ajouter", "droit_retirer"):
            pid = ident(texte(p, "id", 16))
            pr = c["ipsec"]["pairs"].get(pid)
            if not pr:
                raise Refus("inconnu")
            sens = texte(p, "sens", 10)
            if sens not in ("entrant", "sortant"):
                raise Refus("parametre")
            _droit_op(pr, op, p, c, "droits_" + sens + "s")
        elif op == "supprimer":
            pid = ident(texte(p, "id", 16))
            if pid not in c["ipsec"]["pairs"]:
                raise Refus("inconnu")
            c["ipsec"]["pairs"].pop(pid)
            for ext in (".psk", "-cert.pem", "-ca.pem", "-cle.pem"):
                effacer(os.path.join(IPSEC, pid + ext))
        else:
            raise Refus("parametre")
        sauver(c)
    evenement("important", "vpn.msg.ipsec_modifie", pair=pid)
    res = {"erreurs": appliquer()}
    if op == "enregistrer" and genere:
        res["psk_generee"] = genere   # montrée UNE fois à l'administrateur (à saisir sur l'autre équipement)
    return res


def a_vpn_appliquer(p):
    return {"erreurs": appliquer()}


ACTIONS_ADMIN_BRUTES = {
    "vpn_etat": a_vpn_etat, "vpn_journal": a_vpn_journal, "vpn_utilisateur": a_vpn_utilisateur,
    "vpn_groupe": a_vpn_groupe, "vpn_objet": a_vpn_objet, "vpn_appareil": a_vpn_appareil,
    "vpn_reglages": a_vpn_reglages, "vpn_site": a_vpn_site, "vpn_ipsec": a_vpn_ipsec, "vpn_appliquer": a_vpn_appliquer,
}
# Reconfirmation par code (élévation) : tout ce qui OUVRE un accès ou touche un secret. Ce qui RETIRE un accès
# (révoquer un appareil, désactiver un compte, supprimer un site) se fait en un clic, sans code.
SENSIBLES_ADMIN = {
    "vpn_utilisateur": lambda p: not (p.get("op") == "activer" and p.get("oui") is False),
    "vpn_groupe": None, "vpn_objet": None, "vpn_reglages": None,
    "vpn_appareil": lambda p: p.get("op") != "revoquer",
    "vpn_site": lambda p: p.get("op") not in ("lire", "supprimer"),
    "vpn_ipsec": lambda p: p.get("op") != "etat",
}
SILENCIEUSES_ADMIN = {"vpn_etat", "vpn_journal"}


def actions_admin(RefusHote):
    """Actions prêtes à brancher dans ianpf_action.ACTIONS : nos refus deviennent ceux du service hôte."""
    def adapter(nom, fn):
        def f(p):
            try:
                return fn(p)
            except Refus as e:
                raise RefusHote(e.code)
        f.__name__ = nom
        return f
    return {nom: adapter(nom, fn) for nom, fn in ACTIONS_ADMIN_BRUTES.items()}

# ------------------------------------------------------------------ PORTAIL UTILISATEUR (socket séparée)
SESSIONS = {}                       # sha256(jeton) -> {u, gen, exp, vu, etat, totp_attente}
VERROU_SESSIONS = threading.Lock()
ECHECS_GLOBAL = collections.deque()
SCRYPT = threading.BoundedSemaphore(2)


def _empreinte_jeton(j):
    if not isinstance(j, str) or not RE_SESSION.fullmatch(j):
        return None
    return hashlib.sha256(j.encode("ascii")).hexdigest()


def _session(p, etats=("ok",)):
    e = _empreinte_jeton(p.get("jeton"))
    if not e:
        raise Refus("session")
    with VERROU_SESSIONS:
        s = SESSIONS.get(e)
        maintenant = time.time()
        if not s or maintenant > s["exp"] or maintenant - s["vu"] > INACTIVITE:
            SESSIONS.pop(e, None)
            raise Refus("session")
        s["vu"] = maintenant
    c = charger()
    u = c["utilisateurs"].get(s["u"])
    if not u or not u.get("actif", True) or u.get("gen", 0) != s["gen"]:
        with VERROU_SESSIONS:
            SESSIONS.pop(e, None)
        raise Refus("session")
    if s["etat"] not in etats:
        raise Refus("etape")
    return e, s, c, u


def _nouvelle_session(uid, gen, etat):
    j = secrets.token_urlsafe(36)
    maintenant = time.time()
    with VERROU_SESSIONS:
        for k in [k for k, v in SESSIONS.items() if v["exp"] < maintenant or maintenant - v["vu"] > INACTIVITE]:
            SESSIONS.pop(k, None)
        while len(SESSIONS) >= 512:
            SESSIONS.pop(min(SESSIONS, key=lambda k: SESSIONS[k]["vu"]))
        SESSIONS[hashlib.sha256(j.encode()).hexdigest()] = {"u": uid, "gen": gen, "exp": maintenant + DUREE_SESSION,
                                                           "vu": maintenant, "etat": etat, "totp_attente": ""}
    return j


ECHECS_RESEAU = {}                  # préfixe /24 (ou adresse IPv6 /64) -> échecs récents (audit B13)
ECHECS_RESEAU_MAX = 30              # échecs en 15 min depuis un même réseau : réponses « occupe » pour CE réseau


def _prefixe(ip):
    """Réseau de l'appelant (/24 en IPv4, /64 en IPv6) : le blocage d'un compte et le plafond « occupe » sont
    tenus PAR RÉSEAU, un poste d'un autre réseau ne peut pas bloquer un utilisateur ni tout le portail (audit B13)."""
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return "?"
    return str(ipaddress.ip_network(f"{a}/{24 if a.version == 4 else 64}", strict=False))


def p_connexion(p):
    """Mot de passe PUIS second facteur. Toute erreur d'identification (compte inconnu, mot de passe ou code faux,
    compte bloqué pour ce réseau) donne la MÊME réponse « identifiants », après le même calcul scrypt : ni
    énumération des comptes, ni oracle du second facteur (examiné seulement si le mot de passe est juste)."""
    uid = texte(p, "utilisateur", 64).strip().lower()
    mdp, code = texte(p, "mdp", 256), texte(p, "code", 16).strip()
    ip = texte(p, "ip", 64, "?")
    res = _prefixe(ip)
    maintenant = time.time()
    while ECHECS_GLOBAL and ECHECS_GLOBAL[0] < maintenant - 900:
        ECHECS_GLOBAL.popleft()
    q = ECHECS_RESEAU.setdefault(res, collections.deque())
    while q and q[0] < maintenant - 900:
        q.popleft()
    if len(ECHECS_RESEAU) > 4096:
        for k in [k for k, v in ECHECS_RESEAU.items() if not v][:2048]:
            ECHECS_RESEAU.pop(k, None)
    if len(q) >= ECHECS_RESEAU_MAX or len(ECHECS_GLOBAL) >= ECHECS_GLOBAL_MAX * 10:
        raise Refus("occupe")
    if not SCRYPT.acquire(timeout=30):
        raise Refus("occupe")
    try:
        with Verrou():
            c = charger()
            u = c["utilisateurs"].get(uid) if RE_UTILISATEUR.fullmatch(uid) else None
            if u is None or not u.get("mdp") or u.get("technique"):
                verifier_leurre(mdp)
                ECHECS_GLOBAL.append(maintenant); q.append(maintenant)
                raise Refus("identifiants")
            # échecs et blocage PAR RÉSEAU d'origine : [[t, réseau], …] ; {réseau: fin}
            u["echecs"] = [e for e in u.get("echecs", []) if isinstance(e, list) and len(e) == 2
                           and isinstance(e[0], (int, float)) and e[0] > maintenant - ESSAIS_COMPTE[1]]
            bl = u.get("bloque_reseaux") if isinstance(u.get("bloque_reseaux"), dict) else {}
            bl = {k: v for k, v in bl.items() if isinstance(v, (int, float)) and v > maintenant}
            u["bloque_reseaux"] = bl
            bloque_ici = bl.get(res, 0) > maintenant or u.get("bloque_jusqu", 0) > maintenant
            ok_mdp = verifier_mdp(mdp, u["mdp"])          # toujours calculé (même durée)
            pas = None
            if ok_mdp and u.get("totp_actif") and not bloque_ici:
                pas = totp_valide(u.get("totp", ""), code, u.get("dernier_pas", -1))
            ok = (not bloque_ici) and ok_mdp and (pas is not None or not u.get("totp_actif"))
            if ok and not u.get("totp_actif") and u.get("invitation_jusqu", 0) < maintenant:
                raise Refus("invitation_expiree")   # mot de passe initial expiré avant l'enrôlement du 2e facteur
            if not ok:
                if not bloque_ici:
                    u["echecs"].append([maintenant, res])
                    ECHECS_GLOBAL.append(maintenant); q.append(maintenant)
                    if sum(1 for e in u["echecs"] if e[1] == res) >= ESSAIS_COMPTE[0]:
                        bl[res] = maintenant + ESSAIS_COMPTE[1]
                        u["echecs"] = [e for e in u["echecs"] if e[1] != res]
                        evenement("important", "vpn.msg.compte_bloque", ip[:64], auteur="portail", utilisateur=uid)
                sauver(c)
                raise Refus("identifiants")
            if not u.get("actif", True):
                raise Refus("desactive")
            u["echecs"] = [e for e in u["echecs"] if e[1] != res]
            if pas is not None:
                u["dernier_pas"] = pas
            sauver(c)
            etat = "totp" if not u.get("totp_actif") else ("mdp" if u.get("doit_changer") else "ok")
            j = _nouvelle_session(uid, u.get("gen", 0), etat)
    finally:
        SCRYPT.release()
    evenement("info", "vpn.msg.portail_connexion", ip[:64], auteur="portail", utilisateur=uid)
    return {"jeton": j, "etat": etat}


def p_session(p):
    _e, s, c, u = _session(p, ("ok", "totp", "mdp"))
    return {"utilisateur": s["u"], "nom": u.get("nom", ""), "etat": s["etat"],
            "appareils_max": c["reglages"]["appareils_max"]}


def p_totp_debut(p):
    e, s, c, u = _session(p, ("totp",))
    secret = nouveau_secret_totp()
    with VERROU_SESSIONS:
        s["totp_attente"] = secret
    uri = uri_totp(s["u"], secret)
    return {"secret": " ".join(secret[i:i + 4] for i in range(0, len(secret), 4)), "uri": uri, "qr": qr_svg(uri)}


def p_totp_valider(p):
    e, s, c, u = _session(p, ("totp",))
    secret = s.get("totp_attente", "")
    pas = totp_valide(secret, texte(p, "code", 16).strip())
    if pas is None:
        raise Refus("code")
    with Verrou():
        c = charger()
        u = c["utilisateurs"].get(s["u"])
        if not u or u.get("gen", 0) != s["gen"]:
            raise Refus("session")
        if u.get("totp_actif"):
            # une autre session (parallèle, même étape) a déjà enrôlé le 2e facteur : il n'est JAMAIS remplacé
            # par cette voie (audit B14) ; réenrôlement = réinitialisation par l'administrateur
            raise Refus("etape")
        # gen+1 : toutes les AUTRES sessions du compte (dont une session parallèle à l'étape « totp ») sont closes
        u.update(totp=secret, totp_actif=True, dernier_pas=pas, gen=u.get("gen", 0) + 1)
        sauver(c)
        gen = u["gen"]
    with VERROU_SESSIONS:
        for k in [k for k, v in SESSIONS.items() if v["u"] == s["u"] and k != e]:
            SESSIONS.pop(k, None)
        s["totp_attente"] = ""
        s["gen"] = gen
        s["etat"] = "mdp" if u.get("doit_changer") else "ok"
    evenement("info", "vpn.msg.totp_active", auteur="portail", utilisateur=s["u"])
    return {"etat": s["etat"]}


def p_changer_mdp(p):
    e, s, c, u = _session(p, ("ok", "mdp"))
    ancien, nouveau = texte(p, "ancien", 256), texte(p, "nouveau", 300)
    err = politique_mdp(nouveau, s["u"])
    if err:
        raise Refus(err)
    if not SCRYPT.acquire(timeout=30):
        raise Refus("occupe")
    try:
        with Verrou():
            c = charger()
            u = c["utilisateurs"].get(s["u"])
            if not u or not verifier_mdp(ancien, u.get("mdp", "")):
                raise Refus("ancien")
            if verifier_mdp(nouveau, u["mdp"]):
                raise Refus("mdp_identique")
            u.update(mdp=hacher_mdp(nouveau), doit_changer=False, gen=u.get("gen", 0) + 1, invitation_jusqu=0)
            sauver(c)
            gen = u["gen"]
    finally:
        SCRYPT.release()
    with VERROU_SESSIONS:   # les AUTRES sessions de ce compte sont fermées ; celle-ci continue
        for k in [k for k, v in SESSIONS.items() if v["u"] == s["u"] and k != e]:
            SESSIONS.pop(k, None)
        s["gen"], s["etat"] = gen, "ok"
    evenement("info", "vpn.msg.mdp_change", auteur="portail", utilisateur=s["u"])
    return {"etat": "ok"}


def p_appareils(p):
    _e, s, c, u = _session(p)
    ep = lire_json(ETAT_PAIRS, {})
    return {"appareils": _public_utilisateur(c, s["u"], u, ep)["appareils"], "max": c["reglages"]["appareils_max"],
            "tunnel_complet": u.get("tunnel_complet", False)}


def p_ajouter(p):
    _e, s, _c, _u = _session(p)
    with Verrou():
        c = charger()
        aid, a, priv = ajouter_appareil(c, s["u"], texte(p, "nom", 80), texte(p, "pub", 64).strip(), garder_cle=True)
        sauver(c)
    err = appliquer()
    evenement("info", "vpn.msg.appareil_ajoute", a["ip"], auteur="portail", utilisateur=s["u"], appareil=a["nom"])
    return {"id": aid, "origine": a["origine"], "erreurs": err}


def p_configuration(p):
    """Configuration de l'appareil. Clé générée par la box : rendue UNE seule fois puis effacée."""
    _e, s, _c, _u = _session(p)
    aid = ident(texte(p, "id", 8), RE_ID_APPAREIL)
    with Verrou():
        c = charger()
        u = c["utilisateurs"][s["u"]]
        a = u.get("appareils", {}).get(aid)
        if not a:
            raise Refus("inconnu")
        priv = None
        if a.get("origine") == "box":
            chemin = os.path.join(ATTENTE, f"{aid}.cle")
            b = lire_sur(chemin, 256)
            if not b or time.time() > a.get("attente_jusqu", 0):
                raise Refus("deja_retiree")
            priv = b.decode().strip()
            effacer(chemin)
            a.pop("attente_jusqu", None)
            sauver(c)
        conf = config_client(c, u, a, priv)
    if priv:
        evenement("info", "vpn.msg.cle_retiree", a["ip"], auteur="portail", utilisateur=s["u"], appareil=a["nom"])
    return {"conf": conf, "qr": qr_svg(conf) if priv else "", "nom_fichier": f"ianpf-{re.sub('[^a-z0-9]', '', a['nom'].lower())[:20] or aid}.conf",
            "cle_appareil": priv is None}


def p_supprimer(p):
    _e, s, _c, _u = _session(p)
    aid = ident(texte(p, "id", 8), RE_ID_APPAREIL)
    with Verrou():
        c = charger()
        a = retirer_appareil(c, s["u"], aid)
        sauver(c)
    err = appliquer()
    couper_flux(a.get("ip", ""))
    evenement("important", "vpn.msg.appareil_revoque", a.get("ip", "vpn"), auteur="portail", utilisateur=s["u"], appareil=a.get("nom", ""))
    return {"erreurs": err}


def p_deconnexion(p):
    e = _empreinte_jeton(p.get("jeton"))
    if e:
        with VERROU_SESSIONS:
            SESSIONS.pop(e, None)
    return {}


def p_reglages(p):
    """Ce dont le portail a besoin pour démarrer (aucun secret)."""
    c = charger()
    cb = lire_conf_box()
    ecoute = c["reglages"].get("portail_ecoute") or ("127.0.0.1" if cb.get("MODE") == "banc" else "0.0.0.0")
    return {"actif": bool(c["reglages"]["portail"]), "port": int(c["reglages"]["portail_port"]), "ecoute": ecoute,
            "langue": cb.get("LANGUE", "fr"), "banc": cb.get("MODE") == "banc",
            "journal_jours": int(c["reglages"]["journal_jours"])}


ACTIONS_PORTAIL = {"connexion": p_connexion, "session": p_session, "totp_debut": p_totp_debut,
                   "totp_valider": p_totp_valider, "changer_mdp": p_changer_mdp, "appareils": p_appareils,
                   "ajouter": p_ajouter, "configuration": p_configuration, "supprimer": p_supprimer,
                   "deconnexion": p_deconnexion, "reglages": p_reglages, "ping": lambda p: {}}

# ------------------------------------------------------------------ serveur de la socket du portail
TAILLE_MAX = 32 * 1024
PLACES = threading.BoundedSemaphore(16)


def _recevoir(s):
    fin = time.monotonic() + 5
    brut = bytearray()
    while True:
        reste = fin - time.monotonic()
        if reste <= 0:
            raise Refus("delai")
        s.settimeout(reste)
        b = s.recv(16384)
        if not b:
            return bytes(brut)
        brut += b
        if len(brut) > TAILLE_MAX:
            raise Refus("trop_long")


def _servir_client(s, uids):
    try:
        cred = s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", cred)
    except OSError:
        return
    nom = "?"
    if uid not in uids:
        rep = {"ok": False, "erreur": "refuse"}
        journal(f"portail : refus appelant uid={uid}")
    else:
        try:
            req = json.loads(_recevoir(s).decode("utf-8"))
            if not isinstance(req, dict) or req.get("action") not in ACTIONS_PORTAIL or not isinstance(req.get("p", {}), dict):
                raise Refus("format")
            nom = req["action"]
            rep = {"ok": True, **ACTIONS_PORTAIL[nom](req.get("p", {}))}
        except Refus as e:
            rep = {"ok": False, "erreur": e.code}
        except (ValueError, UnicodeDecodeError):
            rep = {"ok": False, "erreur": "format"}
        except Exception as e:   # jamais de détail interne vers le portail
            journal(f"portail : action {nom} : erreur interne {type(e).__name__}")
            rep = {"ok": False, "erreur": "interne"}
    if not rep.get("ok") and nom not in ("session",):
        journal(f"portail : {nom} : {rep.get('erreur')}")
    try:
        s.settimeout(30)
        s.sendall(json.dumps(rep, ensure_ascii=False).encode("utf-8"))
    except OSError:
        pass


def servir_portail():
    import grp, pwd
    try:
        uid_p = pwd.getpwnam(UTILISATEUR_PORTAIL).pw_uid
        gid_p = grp.getgrnam(UTILISATEUR_PORTAIL).gr_gid
    except KeyError:
        journal(f"portail : utilisateur {UTILISATEUR_PORTAIL} absent : portail désactivé")
        return
    d = os.path.dirname(SOCKET_PORTAIL)
    try:
        os.mkdir(d, 0o750)
    except FileExistsError:
        pass
    st = os.lstat(d)
    if not stat.S_ISDIR(st.st_mode):
        raise SystemExit(f"{d} n'est pas un dossier")
    os.chown(d, 0, gid_p)
    os.chmod(d, 0o750)
    try:
        if stat.S_ISSOCK(os.lstat(SOCKET_PORTAIL).st_mode):
            os.unlink(SOCKET_PORTAIL)
        else:
            raise SystemExit(f"{SOCKET_PORTAIL} existe et n'est pas une socket")
    except FileNotFoundError:
        pass
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    ancien = os.umask(0o177)
    try:
        srv.bind(SOCKET_PORTAIL)
    finally:
        os.umask(ancien)
    os.chown(SOCKET_PORTAIL, 0, gid_p)
    os.chmod(SOCKET_PORTAIL, 0o660)
    srv.listen(32)
    uids = {0, uid_p}
    journal(f"ianpf-vpn : portail à l'écoute sur {SOCKET_PORTAIL}")
    while True:
        try:
            s, _a = srv.accept()
        except OSError:
            time.sleep(0.2); continue
        if not PLACES.acquire(blocking=False):
            try:
                s.settimeout(1); s.sendall(b'{"ok": false, "erreur": "occupe"}')
            except OSError:
                pass
            s.close(); continue

        def fil(s=s):
            try:
                _servir_client(s, uids)
            finally:
                s.close(); PLACES.release()
        threading.Thread(target=fil, daemon=True).start()

# ------------------------------------------------------------------ migration de l'ancien ianpf-vpn-ajouter
def migrer_anciens():
    """Chaque ancien accès (clients/<nom>.pub + .ip) devient un appareil du compte technique « historique »
    (sans mot de passe : jamais de connexion au portail), avec le droit qu'il avait : tout le réseau local.
    Rien n'est coupé ; l'administrateur rattache ou révoque ensuite."""
    if not os.path.isdir(ANCIENS):
        return 0
    n = 0
    with Verrou():
        c = charger()
        connues = cles_utilisees(c)
        for f in sorted(os.listdir(ANCIENS)):
            if not f.endswith(".pub"):
                continue
            nom = f[:-4]
            pub = (lire_sur(os.path.join(ANCIENS, f), 256) or b"").decode().strip()
            ip = (lire_sur(os.path.join(ANCIENS, nom + ".ip"), 64) or b"").decode().strip()
            try:
                cle_wg(pub)
                if ipaddress.ip_address(ip) not in reseau_vpn(c):
                    continue
            except (Refus, ValueError):
                continue
            if pub in connues:
                continue
            h = c["utilisateurs"].setdefault("historique", {
                "nom": "Accès créés avant les comptes", "groupes": [], "actif": True, "technique": True,
                "droits": [{"vers": f"reseau:{n_}", "services": ["tout"]} for n_ in [str(x) for x in reseaux_locaux_conf()]],
                "mdp": "", "totp": "", "totp_actif": False, "dernier_pas": -1, "doit_changer": False,
                "cree": int(time.time()), "gen": 1, "echecs": [], "bloque_jusqu": 0, "appareils": {}})
            aid = hashlib.sha256(pub.encode()).hexdigest()[:8]
            h["appareils"][aid] = {"nom": nom_lisible(nom, 40), "pub": pub, "ip": ip, "cree": int(os.path.getmtime(os.path.join(ANCIENS, f))),
                                   "origine": "appareil"}
            connues.add(pub)
            n += 1
        if n:
            sauver(c)
    if n:
        evenement("info", "vpn.msg.migration", auteur="vpn", n=n)
    return n


def cli_historique(nom, point=""):
    """Compatibilité « ianpf-vpn-ajouter <nom> [adresse] » : appareil du compte technique « historique »,
    configuration affichée une seule fois (clé privée jamais écrite sur disque)."""
    if not re.fullmatch(r"[a-z0-9_-]{1,32}", nom):
        raise SystemExit("nom refusé (a-z, 0-9, - et _ seulement)")
    migrer_anciens()
    with Verrou():
        c = charger()
        point = point_acces(point, c["reglages"]["port"]) if point else ""   # pour CETTE configuration seulement
        if "historique" not in c["utilisateurs"]:
            c["utilisateurs"]["historique"] = {
                "nom": "Accès créés avant les comptes", "groupes": [], "actif": True, "technique": True,
                "droits": [{"vers": f"reseau:{x}", "services": ["tout"]} for x in [str(n_) for n_ in reseaux_locaux_conf()]],
                "mdp": "", "totp": "", "totp_actif": False, "dernier_pas": -1, "doit_changer": False,
                "cree": int(time.time()), "gen": 1, "echecs": [], "bloque_jusqu": 0, "appareils": {}}
        if any(a.get("nom") == nom for a in c["utilisateurs"]["historique"]["appareils"].values()):
            raise SystemExit(f"« {nom} » existe déjà.")
        try:
            aid, a, priv = ajouter_appareil(c, "historique", nom)
        except Refus as e:
            if e.code == "trop_d_appareils":
                raise SystemExit(f"refusé : le compte « historique » a déjà {len(c['utilisateurs']['historique']['appareils'])} "
                                 f"appareil(s) (maximum {c['reglages']['appareils_max']}) ; révoquer un ancien accès "
                                 "(page « VPN ») ou créer un compte nominatif.")
            raise SystemExit(f"refusé : {e.code}")
        sauver(c)
        conf = config_client(c, c["utilisateurs"]["historique"], a, priv, point)
    err = appliquer()
    print(f"Accès VPN « {nom} » créé. Configuration à importer dans l'application WireGuard (affichée une seule fois) :")
    print(conf)
    try:
        subprocess.run(["qrencode", "-t", "ansiutf8"], input=conf.encode(), timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        pass
    for e in err:
        print("attention :", e, file=sys.stderr)
    evenement("info", "vpn.msg.appareil_ajoute", a["ip"], auteur="administrateur", utilisateur="historique", appareil=nom)

# ------------------------------------------------------------------ service
def boucle_journal():
    derniere_purge = 0.0
    while True:
        try:
            releve_poignees()
            purger_attente()
            if time.time() - derniere_purge > 3600:
                purger_journal(charger()["reglages"]["journal_jours"])
                derniere_purge = time.time()
        except Exception as e:
            journal("vpn : journal :", type(e).__name__)
        time.sleep(30)


def servir():
    if not _racine():
        raise SystemExit("ianpf_vpn : à lancer en root (unité ianpf-vpn)")
    os.umask(0o077)
    for d in (ETC_VPN, ATTENTE, SITES, IPSEC):
        os.makedirs(d, mode=0o700, exist_ok=True)
    os.makedirs(VAR_VPN, mode=0o700, exist_ok=True)
    migrer_anciens()
    err = appliquer()
    if err:
        evenement("important", "vpn.msg.application_partielle", auteur="vpn", detail=", ".join(err)[:280])
    threading.Thread(target=boucle_journal, daemon=True).start()
    servir_portail()
    while True:   # portail désactivé (utilisateur absent) : le journal continue
        time.sleep(3600)


if __name__ == "__main__":
    # P32F / AA-M1 (vérification de 9646e3b) : appel égaré hors root = sortie propre AVANT toute écriture
    sys.modules["ianpf_variables"].exiger_root("ianpf_vpn.py")
    a = sys.argv[1:]
    if a == ["--service"]:
        servir()
    elif a == ["--appliquer"]:
        sys.exit(1 if appliquer() else 0)
    elif a == ["--appliquer-nft"]:
        with Verrou():
            sys.exit(1 if appliquer_nft() else 0)
    elif a[:1] == ["--historique"] and 2 <= len(a) <= 3:
        cli_historique(a[1], a[2] if len(a) == 3 else "")
    elif a[:1] == ["--cli"] and len(a) in (2, 3):
        if not _racine() and not _essai_sans_root():
            raise SystemExit("--cli : à lancer en root")
        tous = {**ACTIONS_ADMIN_BRUTES, **{"portail_" + k: v for k, v in ACTIONS_PORTAIL.items()}}
        if a[1] not in tous:
            raise SystemExit("action inconnue : " + ", ".join(sorted(tous)))
        try:
            print(json.dumps({"ok": True, **tous[a[1]](json.loads(a[2]) if len(a) == 3 else {})}, ensure_ascii=False))
        except Refus as e:
            print(json.dumps({"ok": False, "erreur": e.code}))
            sys.exit(2)
    elif a == ["--nft"]:
        sys.stdout.write(compiler_nft(charger()))   # affichage seul (relecture, banc)
    else:
        raise SystemExit("usage : ianpf_vpn.py --service | --appliquer | --appliquer-nft | --nft | "
                         "--historique <nom> [adresse] | --cli <action> '<json>'")
