#!/usr/bin/env python3
# IA-N Pare-feu — service d'actions privilégiées de l'interface (séparation des privilèges).
#
# L'interface d'administration tourne sous l'utilisateur système « ianpf-ui », sans aucun droit
# root ni accès en écriture à systemd. Tout ce qui exige root passe par ce petit service :
#   - socket Unix /run/ianpf/action.sock (root:ianpf-ui 0660), appelant contrôlé par SO_PEERCRED
#     (uid de ianpf-ui ou root, rien d'autre) ;
#   - un message = UN objet JSON {"action": "<nom>", "p": {...}} d'au plus 64 Ko, une réponse JSON ;
#   - LISTE FERMÉE d'actions (ACTIONS en bas du fichier), chaque paramètre validé ici, côté root,
#     même si l'interface l'a déjà fait (une interface compromise ne doit rien pouvoir de plus) ;
#   - actions SENSIBLES (réglages de sécurité, IA, portail, mises à jour, restauration, libération…) :
#     exigent en plus une élévation par code à 6 chiffres vérifiée ICI (action « elever », « mode sudo ») ;
#   - « isoler » (mise en sécurité) reste sans code mais PLAFONNÉE : ISOLER_SANS_CODE par heure, au-delà le
#     code est exigé (une interface compromise ne peut pas isoler tout le réseau) ; arrêter / désactiver l'IA :
#     sans code ; la (re)démarrer quand elle est arrêtée, l'activer ou élargir ses droits : avec code ;
#   - aucune commande passée par un shell, aucune chaîne de commande construite ;
#   - délais bornés partout (lecture du message, commandes, verrous non bloquants).
# Fichiers de l'interface : ianpf.conf et la clé TLS sont lisibles par le groupe ianpf-ui
# (« --droits », lancé au démarrage de l'interface et toutes les 60 s ici) ; admin.json, ia.json,
# portail.json, le code d'installation et les clés de signature des versions restent root seul.
# Usage : ianpf_action.py            service (systemd, unité ianpf-action)
#         ianpf_action.py --droits   remet les droits des fichiers de l'interface (install, démarrage UI)
# Licence : GPL-3.0-or-later
import base64, collections, hashlib, hmac, ipaddress, json, os, re, socket, stat, struct, subprocess, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ianpf_commun as C
import ianpf_verrous                  # Y-M1 : verrous de la box hors de portée des unités passagères confinées
import ianpf_vpn                     # VPN complet : actions vpn_* (agent/ianpf_vpn.py, docs/INTEGRATION-vpn.md § 5.1)

SOCKET = os.environ.get("IANPF_ACTION_SOCK", "/run/ianpf/action.sock")
UTILISATEUR_UI = "ianpf-ui"
TAILLE_MAX = 64 * 1024            # message reçu
DELAI_LECTURE = 5                 # secondes pour recevoir le message complet
PLACES = threading.BoundedSemaphore(16)   # requêtes traitées en même temps au plus

ETC = "/etc/ianpf"
ADMIN = "/etc/ianpf/admin.json"
CODE_INSTALL = "/etc/ianpf/code-installation"
# porte (17/12, essai-sortie-json) : même variable que ianpf_commun.IA_JSON (essais seulement : jamais posée par une unité)
IA_CONF = os.environ.get("IANPF_IA_JSON", "/etc/ianpf/ia.json")
CONF_PORTAIL = "/etc/ianpf/portail.json"
CLE = "/etc/ianpf/cle-versions.pem"
CLE_SECOURS = "/etc/ianpf/cle-versions-secours.pem"
TLS = "/etc/ianpf/tls"
VARLIB = "/var/lib/ianpf"
MAJ = "/var/lib/ianpf/maj"
DEPOT = "/var/lib/ianpf/maj/depot"
RECU = "/var/lib/ianpf/maj/recu"
A_INSTALLER = "/var/lib/ianpf/maj/a-installer"      # copie root de l'archive : l'interface ne peut plus la changer
DOSSIER_PORTAIL = "/var/lib/ianpf/portail"
ETAT_PORTAIL = os.path.join(DOSSIER_PORTAIL, "etat.json")
VERIFICATION = os.path.join(DOSSIER_PORTAIL, "verification.json")
# N4 (vérification du 17/12) : sauvegarde ouverte et son résumé, dans un dossier root 0700 hors de portée du service
# du portail ; écrits seulement par les unités d'opération lancées ici, lus ici pour l'interface
DOSSIER_RESTAURATION = "/var/lib/ianpf-restauration"
PROPOSITION_RESTAURATION = os.path.join(DOSSIER_RESTAURATION, "restauration-proposee.json")
RESUME_RESTAURATION = os.path.join(DOSSIER_RESTAURATION, "resume.json")
# PF-M1 / PF-H3 (revue du 17/12, restauration) : demande (licence, code de récupération, case des 30 jours, empreinte
# montrée) et code de récupération à montrer : dans le dossier root masqué au service du portail, plus dans le sien
DEMANDE_PORTAIL = os.path.join(DOSSIER_RESTAURATION, "demande.json")
CODE_A_MONTRER = os.path.join(DOSSIER_RESTAURATION, "code-a-montrer")
AGENT_DIR = "/opt/ianpf/agent"
AGENT_PORTAIL = "/opt/ianpf/agent/ianpf_portail.py"
MAJ_BIN = "/opt/ianpf/bin/ianpf-maj"
SAUV_BIN = "/opt/ianpf/bin/ianpf-sauvegardes"
RSPAMD_LOG = "/var/log/rspamd/rspamd.log"
UNITE_MAJ = "ianpf-maj-operation"
UNITE_PORTAIL = "ianpf-portail-operation"
# GARDE-RESTAURATION (17/12, porte G9/G7b) : plus d'unité MIXTE. « ianpf-portail-operation » joint l'espace de la box
# (relier, délier, sauvegarder, ouvrir une sauvegarde) ; appliquer et abandonner une restauration, SANS réseau
# (PrivateNetwork=yes), tournent sous un AUTRE nom : une garde ou un complément systemd posé par nom ne peut plus
# donner à l'une l'espace réseau de l'autre. Les deux s'excluent (portail_occupe).
UNITE_PORTAIL_SANS_RESEAU = "ianpf-portail-sans-reseau"
# ABO (11/12/2026) : page « Abonnement » (agent/ianpf_abonnement.py, contrat du portail du 11/12/2026)
AGENT_ABONNEMENT = "/opt/ianpf/agent/ianpf_abonnement.py"
UNITE_ABONNEMENT = "ianpf-abonnement-operation"
UNITE_ABONNEMENT_SUIVI = "ianpf-abonnement-suivi"     # paiement puis suivi de « etat » (10 s, 30 min au plus)
ETAT_ABONNEMENT = os.path.join(DOSSIER_PORTAIL, "abonnement.json")
# PF-M1 / PF-H3 appliqués à l'abonnement (17/12) : la clé saisie (« J'ai déjà une clé ») et l'offre passent par le
# dossier root 0700 masqué au service du portail, plus par le sien (/var/lib/ianpf/portail, où ce service écrit)
DEMANDE_ABONNEMENT = os.path.join(DOSSIER_RESTAURATION, "abonnement-demande.json")
PY = "/usr/bin/python3"

CODES = ["bg", "cs", "da", "de", "el", "en", "es", "et", "fi", "fr", "ga", "hr", "hu", "it",
         "lt", "lv", "mt", "nl", "pl", "pt", "ro", "sk", "sl", "sv"]
FOURNISSEURS = {
    "aucune": {},
    "locale": {"adresse": "http://127.0.0.1:11434", "modele": "qwen3:4b", "api": "ollama", "hors_ue": False},
    "mistral": {"adresse": "https://api.mistral.ai", "modele": "mistral-medium-latest", "api": "openai", "hors_ue": False},
    "claude": {"adresse": "https://api.anthropic.com", "modele": "claude-opus-5-5", "api": "anthropic", "hors_ue": True},
    "chatgpt": {"adresse": "https://api.openai.com", "modele": "gpt-5", "api": "openai", "hors_ue": True},
    "autre": {"adresse": "", "modele": "", "api": "openai", "hors_ue": True},
}
RE_VERSION = r"\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[a-z0-9]{1,16})?"
RE_ARCHIVE = re.compile(rf"ianpf-({RE_VERSION})\.tar\.gz")
RE_INSTANTANE = re.compile(r"@GMT-\d{4}\.\d{2}\.\d{2}-\d{2}\.\d{2}\.\d{2}")
RE_LICENCE = re.compile(r"[A-Z0-9]{4,8}(-[A-Z0-9]{4,8}){2,6}")
RE_HTTPS = re.compile(r"https://[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(?::\d{1,5})?(?:/[A-Za-z0-9._-]{1,64}){0,6}")
RE_ADRESSE_IA = re.compile(r"https?://[A-Za-z0-9.\-\[\]:]+(/[A-Za-z0-9._/-]*)?")
RE_MAC = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")
RE_MACHINE = re.compile(r"[0-9A-Za-z.:?_-]{1,64}")
URL_BANC = "http://198.51.100.90:8090"   # faux portail du banc : seulement si MODE=banc
TAILLE_ARCHIVE_MAX = 50 * 1024 * 1024


class Refus(Exception):
    """Refus propre : la réponse porte seulement ce code court (jamais de détail interne)."""
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def journal(*a):
    # SORTIE JSON (10/12/2026, règle produit) : le journal ne va JAMAIS sur la sortie standard, qui ne porte que les
    # réponses JSON (cause du défaut de la liaison VPN du passage 12) ; journald garde la sortie d'erreur de même.
    print(*a, file=sys.stderr, flush=True)

# ------------------------------------------------------------------ validation des paramètres
def texte(p, cle, maxi, defaut=""):
    v = p.get(cle, defaut)
    if not isinstance(v, str) or len(v) > maxi:
        raise Refus("parametre")
    return v


def booleen(p, cle):
    v = p.get(cle, False)
    if not isinstance(v, bool):
        raise Refus("parametre")
    return v


def entier(p, cle, mini, maxi):
    v = p.get(cle)
    if not isinstance(v, int) or isinstance(v, bool) or not mini <= v <= maxi:
        raise Refus("parametre")
    return v


def machine(p):
    m = texte(p, "ip", 64, "?") or "?"
    return m if RE_MACHINE.fullmatch(m) else "?"

# ------------------------------------------------------------------ adresses sortantes (anti-SSRF)
NOMS_INTERNES = (".localhost", ".local", ".internal", ".lan", ".home.arpa", ".intranet", ".corp")


def _ip(a):
    if a.version == 6 and a.ipv4_mapped is not None:
        return a.ipv4_mapped
    return a


def ip_publique(a):
    """Adresse joignable sur Internet : ni bouclage, ni lien local (169.254.169.254…), ni privée,
    ni partagée (100.64/10), ni documentation, ni réservée, ni multidiffusion."""
    a = _ip(a)
    return a.is_global and not a.is_multicast and not a.is_link_local and not a.is_loopback and not a.is_private


def ip_locale(a):
    """Machine elle-même ou réseau privé (IA locale) ; jamais le lien local ni « 0.0.0.0 »."""
    a = _ip(a)
    return ((a.is_loopback or a.is_private) and not a.is_link_local and not a.is_multicast
            and not a.is_unspecified and not a.is_reserved and a not in ipaddress.ip_network("0.0.0.0/8"))


def decouper_url(url):
    from urllib.parse import urlsplit
    try:
        u = urlsplit(url)
        hote, port = u.hostname, u.port
    except ValueError:
        return None
    if not hote or "@" in u.netloc or u.scheme not in ("http", "https"):
        return None
    return u.scheme, hote.lower().rstrip("."), port


def adresses(hote, port):
    """Adresses IP de l'hôte (nom résolu, au plus 5 s). None si la résolution échoue."""
    try:
        return {ipaddress.ip_address(hote)}
    except ValueError:
        pass
    res = {}

    def resoudre():
        try:
            res["v"] = socket.getaddrinfo(hote, port, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError):
            res["v"] = []
    t = threading.Thread(target=resoudre, daemon=True)
    t.start(); t.join(5)
    out = set()
    for *_x, sa in res.get("v") or []:
        try:
            out.add(ipaddress.ip_address(str(sa[0]).split("%")[0]))
        except ValueError:
            return None
    return out or None


def url_publique(url):
    """https vers un hôte PUBLIC seulement (adresse littérale ou nom, qui doit s'y résoudre en entier)."""
    p = decouper_url(url)
    if not p or p[0] != "https":
        return False
    _s, hote, port = p
    if hote == "localhost" or hote.endswith(NOMS_INTERNES):
        return False
    ips = adresses(hote, port or 443)
    return bool(ips) and all(ip_publique(a) for a in ips)


def url_locale(url):
    """IA locale : http ou https vers la box elle-même ou le réseau privé (jamais le lien local)."""
    p = decouper_url(url)
    if not p:
        return False
    _s, hote, port = p
    if hote == "localhost":
        return True
    ips = adresses(hote, port or (443 if p[0] == "https" else 80))
    return bool(ips) and all(ip_locale(a) for a in ips)

# ------------------------------------------------------------------ fichiers (jamais à travers un lien)
O_SUR = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)


def lire_sur(chemin, maxi, fin=False):
    """Contenu d'un fichier ORDINAIRE (pas un lien, pas un tube), borné.
    fin=True : les derniers octets seulement, première ligne coupée jetée."""
    try:
        fd = os.open(chemin, O_SUR)
    except OSError:
        return None
    try:
        f = C.fdopen_ordinaire(fd, "rb")     # W-M2 : fstat AVANT fdopen, descripteur fermé sinon
    except OSError:
        return None
    with f:
        st = os.fstat(f.fileno())
        if fin and st.st_size > maxi:
            f.seek(st.st_size - maxi)
            b = f.read(maxi)
            return b.split(b"\n", 1)[1] if b"\n" in b else b""
        return f.read(maxi)


def lire_json_sur(chemin, defaut, maxi=4 * 1024 * 1024):
    b = lire_sur(chemin, maxi)
    try:
        v = json.loads(b.decode("utf-8")) if b is not None else defaut
    except (ValueError, UnicodeDecodeError):
        return defaut
    return v if isinstance(v, type(defaut)) else defaut


def _exiger_root_etc(chemin):
    # P32F (porte p32f) : hors root, jamais d'écriture sous /etc/ianpf, /var/lib/ianpf, /run/ianpf (auth-verrou.json
    # était créé au nom de « nobody » par _auth_sauver)
    C.refuser_hors_root(chemin)


def ecrire_json_root(chemin, v, mode=0o600):
    """Écriture atomique, propriétaire root:root, mode imposé (le dossier peut être setgid).
    Porte du 17/12 (essai-sortie-json sous « nobody ») : hors root, JAMAIS d'écriture dans /etc/ianpf (avant : fichier
    créé au nom de l'appelant, propriétaire faux, là où le dossier se laissait écrire)."""
    _exiger_root_etc(chemin)
    tmp = chemin + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        if hasattr(os, "fchown") and os.geteuid() == 0:
            os.fchown(f.fileno(), 0, 0)
        if hasattr(os, "fchmod"):
            os.fchmod(f.fileno(), mode)
        json.dump(v, f, ensure_ascii=False)
        f.flush(); os.fsync(f.fileno())
    os.replace(tmp, chemin)

# ------------------------------------------------------------------ droits des fichiers de l'interface
def _ajuster(chemin, uid=None, gid=None, ajouter=0, retirer=0, exact=None, dossier=False):
    try:
        fd = os.open(chemin, O_SUR | (getattr(os, "O_DIRECTORY", 0) if dossier else 0))
    except FileNotFoundError:
        return
    except OSError as e:
        journal("droits :", chemin, type(e).__name__); return
    try:
        st = os.fstat(fd)
        if (stat.S_ISDIR(st.st_mode) if dossier else stat.S_ISREG(st.st_mode)) is False:
            return
        if (uid is not None and st.st_uid != uid) or (gid is not None and st.st_gid != gid):
            os.fchown(fd, -1 if uid is None else uid, -1 if gid is None else gid)
        mode = stat.S_IMODE(os.fstat(fd).st_mode)
        nouveau = exact if exact is not None else (mode | ajouter) & ~retirer
        if nouveau != mode:
            try:
                os.fchmod(fd, nouveau)
            except PermissionError:
                # Service d'actions : RestrictSUIDSGID=yes (systemd) refuse TOUT chmod portant setuid/setgid (EPERM).
                # Passage 8 (09/12) : « droits : /etc/ianpf PermissionError » chaque minute, sans fin. Le setgid est
                # posé hors bac à sable (installation, ExecStartPre « + » de ianpf-ui) ; ici : les autres bits
                # seulement, et le setgid manquant signalé au plus une fois par heure.
                speciaux = nouveau & (stat.S_ISUID | stat.S_ISGID)
                if not speciaux:
                    raise
                sans = nouveau & ~(stat.S_ISUID | stat.S_ISGID)
                if not (mode & (stat.S_ISUID | stat.S_ISGID)) and sans != mode:
                    os.fchmod(fd, sans)
                if _signaler_une_fois(("setgid", chemin)):
                    journal("droits :", chemin, "setgid à poser hors bac à sable (redémarrage de ianpf-ui ou "
                            "« ianpf_action.py --droits » en root) ; autres droits remis")
    except OSError as e:
        if _signaler_une_fois(("droits", chemin, type(e).__name__)):
            journal("droits :", chemin, type(e).__name__)
    finally:
        os.close(fd)


_SIGNALES = {}


def _signaler_une_fois(cle, secondes=3600):
    """Un même défaut de droits n'est écrit qu'une fois par heure (la réparation tourne chaque minute)."""
    maintenant = time.time()
    if maintenant - _SIGNALES.get(cle, 0) < secondes:
        return False
    _SIGNALES[cle] = maintenant
    return True


def _dossier(chemin, mode):
    try:
        os.mkdir(chemin, mode)
    except FileExistsError:
        pass


def reparer_droits():
    """Droits minimaux de l'interface (idempotent, ne suit jamais un lien) :
    - /etc/ianpf : groupe ianpf-ui, setgid (les fichiers récrits gardent le groupe), g+rx ;
    - ianpf.conf, certificat et clé TLS de l'interface : lisibles par le groupe ianpf-ui ;
    - admin.json, ia.json, code d'installation : root seul (0600) ;
    - dépôt des mises à jour : propriété de ianpf-ui ; copie à installer : root seul.
    Porte p32e (17/12/2026) : hors root, ne fait RIEN (avant : un appel sous un autre compte créait
    /var/lib/ianpf/maj et ses sous-dossiers au nom de ce compte, et le root les trouvait ensuite tout faits)."""
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return False
    import grp, pwd
    try:
        gid = grp.getgrnam(UTILISATEUR_UI).gr_gid
        uid = pwd.getpwnam(UTILISATEUR_UI).pw_uid
    except KeyError:
        journal("droits : utilisateur", UTILISATEUR_UI, "absent"); return False
    _ajuster(ETC, 0, gid, ajouter=0o2050, retirer=0o020, dossier=True)
    _ajuster(os.path.join(ETC, "ianpf.conf"), None, gid, ajouter=0o040, retirer=0o020)
    _ajuster(TLS, 0, gid, ajouter=0o050, retirer=0o020, dossier=True)
    _ajuster(os.path.join(TLS, "cle.pem"), 0, gid, exact=0o640)
    _ajuster(os.path.join(TLS, "cert.pem"), 0, gid, ajouter=0o040, retirer=0o022)
    for p in (ADMIN, IA_CONF, CODE_INSTALL, os.path.join(ETC, "abonnement-installation")):   # ABO : secret de l'abonnement
        _ajuster(p, 0, 0, exact=0o600)
    for p in (CLE, CLE_SECOURS):            # clés de signature : root seul en écriture, jamais le groupe UI
        _ajuster(p, 0, 0, retirer=0o022)
    _ajuster(VARLIB, 0, gid, ajouter=0o010, retirer=0o024, dossier=True)   # traversée seulement (ni liste : audit B4)
    for nom in ("evenements.jsonl", "etat.json"):   # journal et état de la box : root seul (audit B4, RGPD)
        # AD-B4 / AE-B5 (5f42abc, a1168d0) : groupe root ET bits 0600 rendus, comme le contrôle les exige
        _ajuster(os.path.join(VARLIB, nom), 0, 0, ajouter=0o600, retirer=0o077)
    _dossier(MAJ, 0o750)
    _ajuster(MAJ, 0, gid, ajouter=0o050, retirer=0o027, dossier=True)   # audit interne ROO-7 : plus lisible par tous
    _ajuster(os.path.join(MAJ, "etat.json"), 0, gid, exact=0o640)
    for p, m in ((DEPOT, 0o750), (RECU, 0o700)):
        _dossier(p, m)
        _ajuster(p, uid, gid, exact=m, dossier=True)
    _dossier(A_INSTALLER, 0o700)
    _ajuster(A_INSTALLER, 0, 0, exact=0o700, dossier=True)
    try:   # postes Windows : réglages root, lisibles par le seul récepteur (groupe ianpf-postes)
        _ajuster(os.path.join(ETC, "postes"), 0, grp.getgrnam("ianpf-postes").gr_gid, exact=0o750, dossier=True)
    except KeyError:
        pass
    _ajuster(os.path.join(ETC, "secrets"), 0, 0, exact=0o700, dossier=True)   # mots de passe PPPoE : root seul
    try:   # domaine interne du courrier : lu par Rspamd seul (passage 8 : une restauration l'avait remis en root:root)
        _ajuster(os.path.join(ETC, "mail-domaine-interne.map"), 0, grp.getgrnam("_rspamd").gr_gid, exact=0o640)
    except KeyError:
        pass
    for d in ("vpn", "courrier", "autodefense"):   # VPN, coffre du nettoyeur mail, interrupteur de l'IA : root seul
        _ajuster(os.path.join(ETC, d), 0, 0, exact=0o700, dossier=True)
    # paires TLS du récepteur des postes et du portail VPN (bin/ianpf-certificats) : root seul, remises par
    # LoadCredential à LEUR service ; jamais le groupe de l'interface (durcissement 07/12)
    for d in ("tls-postes", "tls-vpn"):
        _ajuster(os.path.join(ETC, d), 0, 0, exact=0o700, dossier=True)
        _ajuster(os.path.join(ETC, d, "cle.pem"), 0, 0, exact=0o600)
    # audit interne DUR-1 : identifiants des API CrowdSec root seul (une mise à jour du paquet peut les recréer en 0644)
    for p in ("/etc/crowdsec/local_api_credentials.yaml", "/etc/crowdsec/online_api_credentials.yaml",
              "/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml.local"):
        _ajuster(p, 0, 0, exact=0o600)
    return True

# ------------------------------------------------------------------ comptes, TOTP (identique à ui/ianpf_ui.py)
def verifier_mdp_admin(mdp, h):
    try:
        sel, val = h.split("$")
        calc = hashlib.scrypt(mdp.encode(), salt=bytes.fromhex(sel), n=2 ** 15, r=8, p=1, maxmem=2 ** 26).hex()
    except (ValueError, AttributeError):
        return False
    return hmac.compare_digest(calc, val)


def totp(secret_b32, pas):
    cle = base64.b32decode(secret_b32)
    h = hmac.new(cle, struct.pack(">Q", pas), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"


def totp_valide(secret, code, dernier=-1):
    if not isinstance(code, str) or not re.fullmatch(r"[0-9]{6}", code, re.ASCII):
        return None
    maintenant = int(time.time() // 30)
    for d in (0, -1, 1):
        p = maintenant + d
        if p > dernier and hmac.compare_digest(totp(secret, p).encode(), code.encode()):
            return p
    return None


VERROU_ADMIN = threading.Lock()
SCRYPT = threading.BoundedSemaphore(2)

# ------------------------------------------------------------------ verrou d'authentification CÔTÉ ROOT (audit H1, 08/12)
# Les plafonds de l'interface (par adresse, en mémoire) ne protègent pas contre une interface compromise : elle
# appellerait « connexion » / « elever » / « verifier_code » sans limite. Ici, dans le service root, PERSISTANT
# (un redémarrage du service ou de la box ne remet pas les compteurs à zéro), horloge murale :
#   - mot de passe (ou utilisateur) faux : AUTH_PAR_IP par adresse annoncée en AUTH_FENETRE -> adresse bloquée,
#     durée qui double à chaque récidive (24 h), 4 h au plus ; AUTH_COMPTE essais avec le BON identifiant ou
#     AUTH_GLOBAL (dernier recours, très haut) toutes adresses confondues -> tout bloqué SAUF l'accès de secours
#     (console locale, POSTES_ADMIN, adresses des connexions réussies : adresses_secours) — audit interne AUT-1 ;
#   - second facteur faux alors que le mot de passe est juste (connexion) OU code d'élévation faux : AUTH_SECOND
#     en AUTH_FENETRE -> connexion ET élévation bloquées AUTH_BLOCAGE (évènement « critique ») ;
#   - code de mise en service faux (verifier_code ET mise_en_service) : AUTH_INSTALL en AUTH_FENETRE -> bloqué.
# Le second facteur n'est JAMAIS examiné ni renvoyé tant que le mot de passe n'est pas juste, et la réponse ne dit
# jamais lequel des deux est faux ; le calcul scrypt est fait dans tous les cas (temps constant).
AUTH_ETAT = "/var/lib/ianpf/auth-verrou.json"      # root 0600
AUTH_FENETRE = 900
AUTH_BLOCAGE = 900
AUTH_BLOCAGE_MAX = 4 * 3600   # délai qui augmente (récidive) : 15 min, 30, 1 h, 2 h, 4 h au plus
AUTH_RECIDIVE = 86400         # une récidive se compte sur 24 h
AUTH_PAR_IP = 5
AUTH_COMPTE = 10              # mot de passe faux avec le BON identifiant, toutes adresses confondues
AUTH_GLOBAL = 300             # dernier recours (audit interne AUT-1) : jamais pour les adresses de secours
AUTH_SECOND = 5
AUTH_INSTALL_PAR_IP = 5       # code de mise en service : par adresse (audit interne AUT-3)
AUTH_INSTALL_INTERVALLE = 1.0  # et une vérification par seconde au plus, toutes adresses (le code fait ~60 bits)
AUTH_IPS_MAX = 2048
VERROU_AUTH = threading.Lock()
RE_IP_AUTH = re.compile(r"[0-9A-Fa-f.:]{2,45}")
RE_CLE_AUTH = re.compile(r"(install:)?[0-9A-Fa-f.:]{2,45}")
_AUTH_MEMOIRE = {"etat": None, "ecriture_ko": False}   # audit interne AUT-5 : copie en mémoire si le disque refuse
_INSTALL_DERNIER = [float("-inf")]  # -inf = jamais (0.0 = démarrage du système)
CLES_BLOCAGE = ("bloque_global", "bloque_compte", "bloque_second", "bloque_cnx2", "bloque_install")
CLES_LISTES = ("global", "compte", "second", "cnx2", "install")


def adresses_secours(c=None):
    """Accès de secours (audit interne AUT-1) : jamais touché par les verrous GLOBAUX (compte, dernier recours,
    second facteur de connexion). Console locale de la box (127.0.0.1, ::1), postes d'administration déclarés
    (POSTES_ADMIN, posés par « Ajouter mon poste » : choisis, jamais tapés en mode simple) et adresses d'où
    l'administrateur s'est connecté avec succès ces 30 derniers jours. Le verrou PAR ADRESSE s'applique toujours."""
    try:
        c = c or C.lire_conf()
        out = C.postes_admin_exemptes(c)   # D-SYS-3 / VPN-17 : adresse liée à sa MAC quand elle est connue
    except Exception:
        out = set()
    return out | {"127.0.0.1", "::1"}


def _auth_charger():
    e = lire_json_sur(AUTH_ETAT, {}, 512 * 1024)
    if _AUTH_MEMOIRE["ecriture_ko"] and isinstance(_AUTH_MEMOIRE["etat"], dict):
        e = _AUTH_MEMOIRE["etat"]   # le fichier n'a pas pu être écrit : la mémoire fait foi (fermé, pas ouvert)
    if not isinstance(e, dict):
        e = {}
    t = time.time()
    nombres = lambda v: [x for x in v if isinstance(x, (int, float)) and t - AUTH_FENETRE < x <= t + 60] \
        if isinstance(v, list) else []
    ips = e.get("ip") if isinstance(e.get("ip"), dict) else {}
    out = {"ip": {k: nombres(v) for k, v in ips.items() if isinstance(k, str) and RE_CLE_AUTH.fullmatch(k)}}
    for k in CLES_LISTES:
        out[k] = nombres(e.get(k))
    out["ip"] = {k: v for k, v in out["ip"].items() if v}
    # audit interne AUT-12 : une fin de blocage n'est jamais crue au-delà du plus long blocage possible
    borne = lambda v: min(v, t + AUTH_BLOCAGE_MAX)
    bl = e.get("bloque_ip") if isinstance(e.get("bloque_ip"), dict) else {}
    out["bloque_ip"] = {k: borne(v) for k, v in bl.items() if isinstance(k, str) and isinstance(v, (int, float)) and v > t}
    rc = e.get("recidive") if isinstance(e.get("recidive"), dict) else {}
    out["recidive"] = {k: [x for x in v if isinstance(x, (int, float)) and t - AUTH_RECIDIVE < x <= t + 60][-8:]
                       for k, v in rc.items() if isinstance(k, str) and isinstance(v, list)}
    out["recidive"] = {k: v for k, v in out["recidive"].items() if v}
    for k in CLES_BLOCAGE:
        v = e.get(k)
        out[k] = borne(v) if isinstance(v, (int, float)) and v > t else 0
    return out


def _auth_sauver(e):
    _AUTH_MEMOIRE["etat"] = json.loads(json.dumps(e))
    try:
        ecrire_json_root(AUTH_ETAT, e)
        _AUTH_MEMOIRE["ecriture_ko"] = False
    except OSError as x:
        journal("verrou d'authentification : écriture impossible", type(x).__name__)
        if not _AUTH_MEMOIRE["ecriture_ko"]:
            _AUTH_MEMOIRE["ecriture_ko"] = True
            try:
                C.evenement("critique", "admin", "box", "msg.verrou_connexion", auteur="box")
            except Exception:
                pass


def _ip_auth(p):
    ip = p.get("ip")
    return ip if isinstance(ip, str) and RE_IP_AUTH.fullmatch(ip) else "?"


def _duree_recidive(e, cle, t):
    """15 min, puis le double à chaque nouveau blocage de la même clé en 24 h, 4 h au plus."""
    n = len(e["recidive"].get(cle, []))
    e["recidive"].setdefault(cle, []).append(t)
    if len(e["recidive"]) > AUTH_IPS_MAX:
        for k in sorted(e["recidive"], key=lambda k: max(e["recidive"][k], default=0))[:len(e["recidive"]) - AUTH_IPS_MAX]:
            e["recidive"].pop(k, None)
    return min(AUTH_BLOCAGE * (2 ** min(n, 8)), AUTH_BLOCAGE_MAX)


def auth_bloque(e, ip, quoi, secours=None):
    """Minutes de blocage restantes (0 = libre). quoi : 'mdp' (connexion), 'second' (élévation),
    'install' (code de mise en service). Les verrous globaux de la connexion épargnent l'accès de secours."""
    t = time.time()
    if quoi == "install":
        fin = e["bloque_ip"].get("install:" + ip, 0)
    elif quoi == "second":
        fin = e["bloque_second"]
    else:
        fin = e["bloque_ip"].get(ip, 0)
        if len(e["ip"].get(ip, [])) >= AUTH_PAR_IP:   # essais en cours (réservés) : plafond atteint (audit interne AUT-7)
            fin = max(fin, t + 60)
        if ip not in (adresses_secours() if secours is None else secours):
            fin = max(fin, e["bloque_global"], e["bloque_compte"], e["bloque_cnx2"])
    return int((fin - t) // 60) + 1 if fin > t else 0


def auth_echec(e, ip, quoi, deja=None, compte=False):
    """Note un échec ; pose le blocage si un plafond est atteint (évènement au verrouillage).
    deja : horodatage déjà réservé pour cet essai (audit interne AUT-7) ; compte : identifiant juste."""
    t = time.time()
    if quoi == "install":
        q = e["ip"].setdefault("install:" + ip, [])
        q.append(t)
        if len(q) >= AUTH_INSTALL_PAR_IP:
            e["bloque_ip"]["install:" + ip] = t + _duree_recidive(e, "install:" + ip, t)
            e["ip"]["install:" + ip] = []
            C.evenement("important", "admin", ip if C.ipv4(ip) else "box", "msg.verrou_installation", auteur="box")
        return
    if quoi == "second":   # code d'élévation faux
        e["second"].append(t)
        if len(e["second"]) >= AUTH_SECOND and e["bloque_second"] <= t:
            e["bloque_second"] = t + AUTH_BLOCAGE
            e["second"] = []
            C.evenement("critique", "admin", ip if C.ipv4(ip) else "box", "msg.elevation_bloquee", auteur="box")
        return
    if quoi == "cnx2":     # mot de passe juste, second facteur faux, à la CONNEXION (audit interne AUT-2 : compteur
        e["cnx2"].append(t)   # séparé : ne bloque plus l'élévation des sessions ouvertes, ni l'accès de secours)
        if len(e["cnx2"]) >= AUTH_SECOND and e["bloque_cnx2"] <= t:
            e["bloque_cnx2"] = t + _duree_recidive(e, "cnx2", t)
            e["cnx2"] = []
            C.evenement("critique", "admin", ip if C.ipv4(ip) else "box", "msg.elevation_bloquee", auteur="box")
        return
    q = e["ip"].setdefault(ip, [])
    if deja is None:
        q.append(t)
        e["global"].append(t)
    if compte:
        e["compte"].append(t)
    if len(e["ip"]) > AUTH_IPS_MAX:   # mémoire bornée : les adresses les plus anciennes sont oubliées
        for k in sorted(e["ip"], key=lambda k: max(e["ip"][k], default=0))[:len(e["ip"]) - AUTH_IPS_MAX]:
            e["ip"].pop(k, None)
    if len(q) >= AUTH_PAR_IP:
        e["bloque_ip"][ip] = t + _duree_recidive(e, ip, t)
        e["ip"][ip] = []
        C.evenement("important", "admin", ip if C.ipv4(ip) else "box", "msg.verrou_adresse", auteur="box")
    if len(e["compte"]) >= AUTH_COMPTE and e["bloque_compte"] <= t:
        e["bloque_compte"] = t + _duree_recidive(e, "compte", t)
        e["compte"] = []
        C.evenement("critique", "admin", "box", "msg.verrou_connexion", auteur="box")
    if len(e["global"]) >= AUTH_GLOBAL and e["bloque_global"] <= t:
        e["bloque_global"] = t + AUTH_BLOCAGE
        e["global"] = []
        C.evenement("critique", "admin", "box", "msg.verrou_connexion", auteur="box")


def auth_reserver(e, ip):
    """Réserve l'essai AVANT la vérification (audit interne AUT-7) : 16 requêtes parallèles ne passent plus."""
    t = time.time()
    e["ip"].setdefault(ip, []).append(t)
    e["global"].append(t)
    return t


def auth_liberer(e, ip, t):
    for q in (e["ip"].get(ip, []), e["global"]):
        if t in q:
            q.remove(t)


def lire_admin():
    a = lire_json_sur(ADMIN, {}, 64 * 1024)
    ok = (isinstance(a.get("utilisateur"), str) and isinstance(a.get("mdp"), str) and isinstance(a.get("totp"), str))
    return a if ok else None


def _code_install_juste(code):
    b = lire_sur(CODE_INSTALL, 256)
    attendu = b.decode("ascii", "replace").strip() if b else ""
    # comparaison faite même sans code attendu (temps constant)
    juste = hmac.compare_digest(code.encode("utf-8"), (attendu or "\0" * 12).encode("utf-8"))
    return bool(attendu) and juste


def _install_ralentir():
    """Une vérification du code de mise en service par seconde au plus, toutes adresses (audit interne AUT-3) :
    ralentit sans jamais bloquer le bon code."""
    attente = _INSTALL_DERNIER[0] + AUTH_INSTALL_INTERVALLE - time.monotonic()
    if attente > 0:
        time.sleep(min(attente, AUTH_INSTALL_INTERVALLE))
    _INSTALL_DERNIER[0] = time.monotonic()


def a_verifier_code(p):
    code = texte(p, "code", 64).strip().upper()
    ip = _ip_auth(p)
    with VERROU_AUTH:
        e = _auth_charger()
        m = auth_bloque(e, ip, "install")
        if m:
            return {"valide": False, "bloque_min": m}
        _install_ralentir()
        juste = _code_install_juste(code) and not os.path.exists(ADMIN)
        if not juste:
            auth_echec(e, ip, "install")
            _auth_sauver(e)
        return {"valide": juste, "bloque_min": 0}


def _ports_module():
    import ianpf_ports   # agent/ianpf_ports.py (P26-ADMIN)
    return ianpf_ports


def a_ports_inventaire(p):
    """P26-ADMIN : cartes de la box pour l'étape « Réseau » de l'assistant (avant toute mise en service seulement) :
    état du lien, route par défaut, carte d'administration en cours (navigateur de l'assistant, session SSH), choix
    proposé (jamais une carte d'administration) et choix actuel de ianpf.conf. Au banc : ports virtuels, lecture seule."""
    if os.path.exists(ADMIN):
        raise Refus("deja")
    ip = _ip_auth(p)
    c = C.lire_conf()
    actuel = {k: c.get(k, "") for k in ("PORT_WAN", "PORT_LAN", "PORT_CAM", "PORT_SRV")}
    if c.get("MODE") == "banc":
        return {"banc": True, "cartes": [], "proposition": actuel, "actuel": actuel}
    P = _ports_module()
    inv = P.inventaire(client=ip if C.ipv4(ip) else None)
    # P31-ASSISTANT (16/12) : pont déjà actif (cas normal chez un client : aucun service avant ianpf-activer-pont) =
    # état en lecture seule ; les choix de cartes ne s'appliquent plus (le pont est construit)
    return {"banc": False, "cartes": inv, "proposition": P.proposer(inv), "actuel": actuel,
            "pont_actif": P.pont_actif(c.get("PONT", "br0"))}


def _ports_choisis(p, ip):
    """Choix Internet / PC de l'assistant -> réglages PORT_* (production seulement). Refus si une carte choisie porte
    l'administration en cours sans la case « je confirme » (la session serait coupée à l'activation du pont)."""
    wan, lan = texte(p, "port_wan", 15), texte(p, "port_lan", 15)
    if not wan and not lan:
        return {}                                   # ancien formulaire : choix de l'installation gardé
    if C.lire_conf().get("MODE") == "banc":
        return {}
    P = _ports_module()
    if P.pont_actif(C.lire_conf().get("PONT", "br0")):
        return {}                                   # P31-ASSISTANT : pont actif, cartes déjà dans le pont, rien à changer
    cartes = P.cartes_physiques()
    if wan not in cartes or lan not in cartes or wan == lan:
        raise Refus("ports")
    admin = P.cartes_admin(ip if C.ipv4(ip) else None)
    if (wan in admin or lan in admin) and texte(p, "admin_ok", 3) != "oui":
        raise Refus("carte_admin")
    reste = [x for x in cartes if x not in (wan, lan) and x not in admin]
    return {"PORT_WAN": wan, "PORT_LAN": lan, "PORT_CAM": reste[0] if reste else "",
            "PORT_SRV": reste[1] if len(reste) > 1 else ""}


def a_mise_en_service(p):
    code = texte(p, "code", 64).strip().upper()
    h, secret = texte(p, "hash", 200), texte(p, "totp", 64)
    pas = entier(p, "pas", 0, 2 ** 40)
    if not re.fullmatch(r"[0-9a-f]{32}\$[0-9a-f]{128}", h) or not re.fullmatch(r"[A-Z2-7]{32}", secret):
        raise Refus("parametre")
    if not int(time.time() // 30) - 70 <= pas <= int(time.time() // 30) + 1:
        raise Refus("parametre")
    reg = {}
    for cle, champ, oui_defaut in (("ISOLEMENT_AUTO", "isolement", False), ("ZONES_STRICTES", "zones", False),
                                   ("STATS_ANONYMES", "stats", False)):   # D-STATS-1 : case non cochée
        v = texte(p, champ, 3, "oui" if oui_defaut else "non")
        if v not in ("oui", "non"):
            raise Refus("parametre")
        reg[cle] = v
    langue = texte(p, "langue", 2)
    if langue:
        if langue not in CODES:
            raise Refus("parametre")
        reg["LANGUE"] = langue
    ip = _ip_auth(p)
    ports = _ports_choisis(p, ip)   # P26-ADMIN : vérifié AVANT tout changement (refus = rien n'est écrit)
    with VERROU_AUTH:   # même plafond que verifier_code : mise_en_service n'est pas un oracle sans limite
        e = _auth_charger()
        if auth_bloque(e, ip, "install"):
            raise Refus("code")
        _install_ralentir()
        if not _code_install_juste(code):
            auth_echec(e, ip, "install")
            _auth_sauver(e)
            raise Refus("code")
    with VERROU_ADMIN:
        if not _code_install_juste(code):
            raise Refus("code")
        if os.path.exists(ADMIN):
            raise Refus("deja")
        for k, v in reg.items():
            C.ecrire_conf(k, v)
        for k, v in ports.items():
            C.ecrire_conf(k, v)
        if ports:   # adresses matérielles notées pour la re-détection (ianpf-ports)
            subprocess.run(["/opt/ianpf/bin/ianpf-ports", "enregistrer"], capture_output=True, timeout=30)
        C.ecrire_conf("STATS_CHOIX", _horodatage_choix())   # D-STATS-1 : choix explicite fait dans l'assistant
        _marque_stats()
        ecrire_json_root(ADMIN, {"utilisateur": "admin", "mdp": h, "totp": secret, "dernier_pas": pas,
                                 "cree": time.strftime("%Y-%m-%d %H:%M:%S")})
        try:
            os.remove(CODE_INSTALL)   # code à usage unique
        except OSError:
            pass
    for u in ("ianpf-agent", "ianpf-pare-feu"):
        systemctl("restart", u, 120)
    C.evenement("info", "admin", machine(p), "msg.mise_en_service", auteur="interface")
    return {}


ADMINS_RECENTS_JOURS = 30   # C.ADMINS_RECENTS (root 0600) : adresses des connexions admin réussies


def noter_adresse_admin(ip):
    """Adresse d'une connexion administrateur réussie (30 jours, root seul) : une IA ne peut pas isoler le poste
    d'où l'administrateur se connecte, même si POSTES_ADMIN est vide (audit M4). RGPD : adresse IP interne de
    l'administrateur, finalité sécurité, 30 jours, jamais transmise."""
    if not C.ipv4(ip):
        return
    t = time.time()

    def quand(x):
        x = x.get("ts") if isinstance(x, dict) else x
        return x if isinstance(x, (int, float)) and not isinstance(x, bool) else 0
    v = lire_json_sur(C.ADMINS_RECENTS, {}, 64 * 1024)
    v = {k: x for k, x in v.items() if C.ipv4(k) and t - quand(x) < ADMINS_RECENTS_JOURS * 86400}
    # D-SYS-3 / VPN-17 : connexion enregistrée AVEC l'adresse matérielle vue maintenant (forme {ts, mac}) ;
    # MAC inconnue -> ancienne forme {ip: ts}. C.admins_recents() lit les deux.
    try:
        mac = (C.mac_actuelle(ip) or "").lower()
    except Exception:
        mac = ""
    v[ip] = {"ts": t, "mac": mac} if RE_MAC.fullmatch(mac) else t
    if len(v) > 64:
        v = dict(sorted(v.items(), key=lambda kv: -quand(kv[1]))[:64])
    try:
        ecrire_json_root(C.ADMINS_RECENTS, v)
    except OSError:
        pass


def a_connexion(p):
    """Vérifie mot de passe PUIS 2e facteur ; le code accepté est consommé (jamais réutilisable).
    Réponse : {"valide", "pas", "bloque_min"} — jamais « mot de passe juste » seul : le 2e facteur n'est examiné
    (et son pas renvoyé) que si le mot de passe est juste ; un échec ne dit pas lequel des deux est faux.
    Verrou côté root (voir AUTH_*). admin.json (empreinte et secret TOTP) n'est jamais lisible par l'interface."""
    u, mdp, code = texte(p, "utilisateur", 200), texte(p, "mdp", 1024), texte(p, "code", 32).strip()
    ip = _ip_auth(p)
    secours = adresses_secours()
    with VERROU_AUTH:
        e = _auth_charger()
        m = auth_bloque(e, ip, "mdp", secours)
        if not m:
            reserve = auth_reserver(e, ip)   # audit interne AUT-7 : compté AVANT la vérification
            _auth_sauver(e)
    if m:
        # audit interne AUT-2 : même calcul qu'un vrai essai, la durée ne dit rien du mot de passe
        if SCRYPT.acquire(timeout=30):
            try:
                a = lire_admin()
                if a is not None:
                    verifier_mdp_admin(mdp, a["mdp"])
            finally:
                SCRYPT.release()
        return {"valide": False, "pas": None, "bloque_min": m}
    if not SCRYPT.acquire(timeout=30):
        with VERROU_AUTH:
            e = _auth_charger(); auth_liberer(e, ip, reserve); _auth_sauver(e)
        raise Refus("occupe")
    try:
        with VERROU_ADMIN:
            a = lire_admin()
            if a is None:
                raise Refus("absent")
            # scrypt calculé dans TOUS les cas (utilisateur faux compris) : même durée
            ok_u = hmac.compare_digest(u.encode(), a["utilisateur"].encode())
            ok_mdp = verifier_mdp_admin(mdp, a["mdp"]) and ok_u
            pas = None
            if ok_mdp:
                dernier = a.get("dernier_pas", -1) if isinstance(a.get("dernier_pas"), int) else -1
                try:
                    pas = totp_valide(a["totp"], code, dernier)
                except ValueError:
                    pas = None
            else:
                try:   # même travail que le contrôle du code (temps constant), résultat ignoré
                    totp_valide(a["totp"], "000000", -1)
                except ValueError:
                    pass
            valide = bool(ok_mdp and pas is not None)
            if valide:
                a["dernier_pas"] = pas
                ecrire_json_root(ADMIN, a)
    finally:
        SCRYPT.release()
    with VERROU_AUTH:
        e = _auth_charger()
        if valide:
            auth_liberer(e, ip, reserve)
            # un blocage posé PENDANT le calcul (essais parallèles) l'emporte
            m = max(e["bloque_ip"].get(ip, 0), 0 if ip in secours else max(e["bloque_cnx2"], e["bloque_global"]))
            if m > time.time():
                _auth_sauver(e)
                return {"valide": False, "pas": None, "bloque_min": auth_bloque(e, ip, "mdp", secours)}
            e["ip"].pop(ip, None)
            e["cnx2"] = []
            _auth_sauver(e)
        elif ok_mdp:   # second facteur faux : ne compte pas comme mot de passe faux
            auth_liberer(e, ip, reserve)
            auth_echec(e, ip, "cnx2")
            _auth_sauver(e)
            return {"valide": False, "pas": None, "bloque_min": auth_bloque(e, ip, "mdp", secours)}
        else:
            auth_echec(e, ip, "mdp", deja=reserve, compte=ok_u)
            _auth_sauver(e)
            return {"valide": False, "pas": None, "bloque_min": auth_bloque(e, ip, "mdp", secours)}
    noter_adresse_admin(ip)
    return {"valide": True, "pas": pas, "bloque_min": 0}

# ------------------------------------------------------------------ reconfirmation par code (« mode sudo »)
# Les actions SENSIBLES (SENSIBLES, en bas du fichier) exigent une ÉLÉVATION : l'administrateur retape le
# code à 6 chiffres de son application, vérifié ICI contre admin.json (root seul), avec la même règle que la
# connexion : ±30 s, et un code n'est jamais accepté deux fois (dernier_pas est partagé avec la connexion).
# L'élévation vaut DUREE_ELEVATION pour l'empreinte sha256 de l'identifiant de session fourni par l'interface ;
# elle n'existe qu'en mémoire (un redémarrage du service les efface toutes). Une interface compromise connaît
# les identifiants de session, mais pas le code : elle ne peut déclencher seule aucune action sensible.
# AUTH_SECOND codes faux en 15 min (2e facteur de la connexion compris, compteur PERSISTANT, voir AUTH_*) bloquent
# l'élévation 15 min pour TOUTES les sessions (une interface compromise pourrait changer d'identifiant à chaque essai). Un code juste mais déjà utilisé est refusé sans compter.
DUREE_ELEVATION = 600
ELEVATIONS_MAX = 64
ELEVATIONS = {}                      # sha256(session) -> fin (horloge monotone)
VERROU_ELEVATION = threading.Lock()
RE_SESSION = re.compile(r"[A-Za-z0-9_-]{32,128}")


def empreinte_session(p):
    s = p.get("session")
    if not isinstance(s, str) or not RE_SESSION.fullmatch(s):
        return None
    return hashlib.sha256(s.encode("ascii")).hexdigest()


DUREE_CODE_FRAIS = 120
FRAIS = {}                           # sha256(session) -> [début de l'élévation (monotone), déjà utilisée ?]


def eleve_frais(p):
    """Audit interne IA-5 / IA-15 : code FRAIS. Vrai seulement si l'élévation de la session a été obtenue il y a moins
    de DUREE_CODE_FRAIS secondes ET n'a encore servi à aucune autre action « à code frais » (la consomme)."""
    e = empreinte_session(p)
    if e is None or not eleve(p):
        return False
    with VERROU_ELEVATION:
        f = FRAIS.get(e)
        if not f or f[1] or time.monotonic() - f[0] > DUREE_CODE_FRAIS:
            return False
        f[1] = True
        return True


def eleve(p):
    """Vrai si la session fournie (champ « session ») a une élévation encore valable."""
    e = empreinte_session(p)
    if e is None:
        return False
    with VERROU_ELEVATION:
        fin = ELEVATIONS.get(e)
        if fin is not None and time.monotonic() < fin:
            return True
        ELEVATIONS.pop(e, None)
        return False


def a_elever(p):
    """{session, code} : ouvre une élévation de DUREE_ELEVATION ; {session, abandon: true} : la ferme."""
    e = empreinte_session(p)
    if e is None:
        raise Refus("parametre")
    if booleen(p, "abandon"):   # déconnexion : retirer un droit ne demande aucun code
        with VERROU_ELEVATION:
            ELEVATIONS.pop(e, None)
            FRAIS.pop(e, None)
        return {}
    code = texte(p, "code", 32).strip()
    ip = _ip_auth(p)
    with VERROU_ELEVATION:   # tout le contrôle sous verrou : des essais en parallèle ne dépassent pas le plafond
        maintenant = time.monotonic()
        # plafond PERSISTANT partagé avec le 2e facteur de la connexion (audit H1) : AUTH_SECOND codes faux
        # en AUTH_FENETRE, connexion comprise, bloquent l'élévation (et la connexion) AUTH_BLOCAGE
        with VERROU_AUTH:
            ea = _auth_charger()
            if auth_bloque(ea, ip, "second"):
                raise Refus("elevation_bloquee")
        with VERROU_ADMIN:
            a = lire_admin()
            if a is None:
                raise Refus("absent")
            dernier = a.get("dernier_pas", -1) if isinstance(a.get("dernier_pas"), int) else -1
            try:
                pas = totp_valide(a["totp"], code, dernier)
                rejoue = pas is None and totp_valide(a["totp"], code, -1) is not None
            except ValueError:
                pas, rejoue = None, False
            if pas is not None:
                a["dernier_pas"] = pas
                ecrire_json_root(ADMIN, a)
        if pas is None:
            if rejoue:
                raise Refus("code_utilise")
            with VERROU_AUTH:
                ea = _auth_charger()
                auth_echec(ea, ip, "second")
                _auth_sauver(ea)
                if auth_bloque(ea, ip, "second"):
                    raise Refus("elevation_bloquee")
            raise Refus("code")
        with VERROU_AUTH:
            ea = _auth_charger()
            ea["second"] = []
            _auth_sauver(ea)
        for k in [k for k, fin in ELEVATIONS.items() if fin <= maintenant]:
            ELEVATIONS.pop(k, None)
        while len(ELEVATIONS) >= ELEVATIONS_MAX:
            ELEVATIONS.pop(min(ELEVATIONS, key=ELEVATIONS.get))
        ELEVATIONS[e] = maintenant + DUREE_ELEVATION
        FRAIS[e] = [maintenant, False]
        for k in [k for k in FRAIS if k not in ELEVATIONS]:
            FRAIS.pop(k, None)
    C.evenement("info", "admin", machine(p), "msg.elevation", auteur="administrateur")
    return {"duree": DUREE_ELEVATION}

# ------------------------------------------------------------------ réglages, journal, unités
def _oui_non(v):
    return v in ("oui", "non")


def _entier_borne(mini, maxi):
    return lambda v: v.isdigit() and mini <= int(v) <= maxi


# D16 (passerelle mail, DUR-2/D14) : validation STRICTE, vide permis (passerelle fermée)
RE_DOMAINE_MAIL = re.compile(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}")
RE_HOTE_MAIL = re.compile(r"(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*")


def _serveur_mail(v):
    """Adresse IP (v4 ou v6, ni boucle locale, ni multidiffusion, ni « tout ») ou nom d'hôte."""
    if v == "":
        return True
    try:
        a = ipaddress.ip_address(v)
        return not (a.is_loopback or a.is_unspecified or a.is_multicast or a.is_link_local)
    except ValueError:
        return bool(RE_HOTE_MAIL.fullmatch(v)) and not re.fullmatch(r"[0-9.]+", v)


REGLAGES = {
    "ISOLEMENT_AUTO": _oui_non, "ZONES_STRICTES": _oui_non, "STATS_ANONYMES": _oui_non,
    "LANGUE": lambda v: v in CODES,
    "ALERTE_COURRIEL": lambda v: v == "" or re.fullmatch(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,180}\.[A-Za-z]{2,24}", v),
    "SEUIL_FICHIERS_MINUTE": _entier_borne(5, 1000), "SEUIL_BALAYAGE_CIBLES": _entier_borne(5, 1000),
    "LISTE_BLANCHE": lambda v: v == " ".join(v.split()) and len(v.split()) <= 256 and all(C.ipv4(x) for x in v.split()),
    "ALERTE_NTFY": lambda v: v == "" or bool(re.fullmatch(r"https://[A-Za-z0-9.-]+(:\d+)?/[A-Za-z0-9._/-]*", v)),
    # D-SYS-3 / SYS-3 : détail (machine, adresse, motif) dans les alertes courriel / ntfy seulement sur choix
    "ALERTE_DETAIL": lambda v: v in ("", "oui", "non"),
    # D16 : passerelle mail (page Réglages, mode avancé ; code exigé comme tout réglage hors LANGUE)
    "MAIL_PASSERELLE": _oui_non,
    "DOMAINE_MAIL": lambda v: v == "" or bool(RE_DOMAINE_MAIL.fullmatch(v)),
    "SERVEUR_MAIL": _serveur_mail,
}


def a_conf(p):
    reg = p.get("reglages")
    if not isinstance(reg, dict) or not 0 < len(reg) <= len(REGLAGES):
        raise Refus("parametre")
    for k, v in reg.items():   # tout est contrôlé AVANT la première écriture (pas de demi-réglage)
        if (k not in REGLAGES or not isinstance(v, str) or not re.fullmatch(r"[A-Za-z0-9@._:/+ -]{0,2000}", v)
                or not REGLAGES[k](v)):
            raise Refus("reglage")
    if reg.get("ALERTE_NTFY"):   # D-SYS-3 / SYS-3 : jamais un hôte interne, jamais un sujet qui se devine
        if not url_publique(reg["ALERTE_NTFY"]):
            raise Refus("ntfy_hote")
        if not C.ntfy_sujet_sur(reg["ALERTE_NTFY"]):
            raise Refus("ntfy_sujet")
    for k, v in reg.items():
        C.ecrire_conf(k, v)
    if "STATS_ANONYMES" in reg:   # D-STATS-1 : choix explicite de l'administrateur (Réglages, Transparence)
        _noter_choix_stats(reg["STATS_ANONYMES"])
    return {"changes": sorted(reg)}


# D-STATS-1 (décision du 09/12/2026) : compteurs anonymes = participation VOLONTAIRE, case non cochée par défaut.
def _horodatage_choix():
    return time.strftime("%Y-%m-%dT%H:%M:%S")


# Passage 11b (10/12/2026) : ianpf-stats.service ne s'exécute QUE si cette marque existe (ConditionPathExists= de
# l'unité) ; elle reflète le choix daté (STATS_ANONYMES=oui ET STATS_CHOIX). Sans « oui », systemd saute l'unité :
# aucun processus, aucune connexion (avant : l'installation relançait le minuteur, Persistent=true le rattrapait et le
# service tournait, hors de la garde du banc, pour écrire « désactivé »). ianpf_stats.py garde son propre contrôle.
MARQUE_STATS = os.path.join(VARLIB, "stats-oui")


def effacer_stats():
    """AC-B1 (vérification de a68fa54, RGPD) : statistiques arrêtées = identifiant et journal des envois EFFACÉS, nouveaux
    noms (stats/) et anciens (version d'avant), restes d'écriture compris ; un nouveau « oui » tire un nouvel
    identifiant. Chemins pris à côté de la marque (un essai qui la détourne ne touche jamais la machine)."""
    d = os.path.dirname(MARQUE_STATS)
    # AE-B9 (vérification de a1168d0) : UNE liste, celle d'ianpf_stats (chemins posés à côté de la marque)
    import ianpf_stats as S
    for f in (os.path.join(d, os.path.relpath(p, os.path.dirname(S.ANCIEN_ETAT)))
              for p in (S.ETAT, S.JOURNAL, S.ANCIEN_ETAT, S.ANCIEN_JOURNAL)):
        for x in (f, f + ".tmp"):
            try:
                os.remove(x)
            except FileNotFoundError:
                pass
            except OSError as e:
                journal("statistiques : effacement impossible", x, e.strerror or "")


def _marque_stats():
    c = C.lire_conf()
    oui = c.get("STATS_ANONYMES") == "oui" and bool(c.get("STATS_CHOIX"))
    try:
        if oui:
            tmp = MARQUE_STATS + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(c.get("STATS_CHOIX", "") + "\n")
            os.chmod(tmp, 0o644)
            os.replace(tmp, MARQUE_STATS)
        else:
            os.remove(MARQUE_STATS)
    except FileNotFoundError:
        pass
    except OSError:
        return oui
    if not oui:
        # AD-B1 (vérification de 5f42abc) : un envoi en cours est ARRÊTÉ d'abord (il réécrivait état et journal après
        # l'effacement) ; ianpf_stats relit aussi l'accord avant toute écriture qui suit la requête
        systemctl("stop", "ianpf-stats.service", 30)
        # AE-B3 (vérification de a1168d0) : un envoi arrêté en cours laisse l'unité « en échec » (signal) : remise à zéro
        systemctl("reset-failed", "ianpf-stats.service", 15)
        effacer_stats()
    # minuteur démarré au « oui » (l'installation ne le démarre jamais) ; au banc il reste arrêté : la batterie exige
    # ianpf-stats.timer inactif (preuve-stats lance ianpf_stats.py elle-même)
    if oui and c.get("MODE") != "banc":
        systemctl("start", "ianpf-stats.timer", 30)
    return oui


def _noter_choix_stats(choix):
    C.ecrire_conf("STATS_CHOIX", _horodatage_choix())
    _marque_stats()
    C.evenement("important" if choix == "oui" else "info", "admin", "box",
                "msg.stats_anonymes_oui" if choix == "oui" else "msg.stats_anonymes_non", auteur="administrateur")


def a_stats_anonymes(p):
    """Choix des compteurs anonymes : « oui » / « non » (avec code, réversible, évènement) ; « etat » sans code."""
    choix = p.get("choix")
    if choix == "etat":
        c = C.lire_conf()
        return {"choix": "oui" if c.get("STATS_ANONYMES") == "oui" and c.get("STATS_CHOIX") else "non",
                "date": c.get("STATS_CHOIX", "")}
    if choix not in ("oui", "non"):
        raise Refus("parametre")
    C.ecrire_conf("STATS_ANONYMES", choix)
    _noter_choix_stats(choix)
    return {"choix": choix}


# D-SYS-3 (option) : jeton ntfy (serveur ntfy protégé). Fichier root 0600 HORS de /etc/ianpf/secrets (que l'agent
# anti-rançon ne voit pas) : lu par l'agent anti-rançon (root) ; l'interface (ianpf-ui) et les services à compte
# dédié ne peuvent pas le lire ; jamais renvoyé, jamais archivé dans la sauvegarde du portail.
NTFY_JETON = "/etc/ianpf/ntfy-jeton"
RE_NTFY_JETON = re.compile(r"[A-Za-z0-9_-]{8,128}")


def a_ntfy_jeton(p):
    j = p.get("jeton")
    if not isinstance(j, str) or (j and not RE_NTFY_JETON.fullmatch(j)):
        raise Refus("parametre")
    if not j:
        try:
            os.remove(NTFY_JETON)
        except FileNotFoundError:
            pass
        return {"jeton": False}
    tmp = NTFY_JETON + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as f:
        if hasattr(os, "fchown") and os.geteuid() == 0:
            os.fchown(f.fileno(), 0, 0)
        os.fchmod(f.fileno(), 0o600)
        f.write(j)
    os.replace(tmp, NTFY_JETON)
    return {"jeton": True}


# D-CAPI-1 (RGPD, 09/12/2026) : partage avec la communauté CrowdSec (CAPI, CrowdSec SAS) : désactivé par défaut,
# choix de l'administrateur (code exigé). « oui » enregistre si nécessaire puis active ; « non » désactive sans jamais
# supprimer les identifiants (réversible). Le travail est fait par bin/ianpf-crowdsec-capi.
CAPI_BIN = "/opt/ianpf/bin/ianpf-crowdsec-capi"


def a_crowdsec_capi(p):
    choix = p.get("choix")
    if choix == "etat":
        r = subprocess.run([CAPI_BIN, "etat"], capture_output=True, text=True, timeout=15)
        try:
            return json.loads(r.stdout)
        except ValueError:
            raise Refus("echec")
    if choix not in ("oui", "non"):
        raise Refus("parametre")
    r = subprocess.run([CAPI_BIN, choix], capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        C.evenement("important", "admin", "box", "msg.crowdsec_capi_echec", auteur="administrateur")
        raise Refus("enregistrement" if choix == "oui" else "echec")
    C.evenement("important", "admin", "box", "msg.crowdsec_capi_active" if choix == "oui" else "msg.crowdsec_capi_desactivee",
                auteur="administrateur")
    return {"choix": choix}


# Travail CS (12/12/2026) : liaison à la Console CrowdSec avec la clé d'enrôlement de l'administrateur. « etat » lit des
# fichiers seulement (ouverture de la page : aucune commande cscli, rien vers CrowdSec) ; « verifier » = bouton (cscli
# console status + décisions de l'API locale) ; « lier » / « delier » = code exigé (SENSIBLES). La clé n'est JAMAIS
# journalisée (le journal du service ne porte que le nom de l'action et son résultat) ni passée en argument : elle est
# remise à bin/ianpf-crowdsec-console par l'entrée standard. Prérequis : CAPI active (D-CAPI-1) ; « capi_accord »
# (case cochée par l'administrateur, non cochée par défaut) l'active d'abord, comme la case des Réglages.
CONSOLE_BIN = "/opt/ianpf/bin/ianpf-crowdsec-console"
CONSOLE_CMD = [CONSOLE_BIN]
RE_CLE_CONSOLE = re.compile(r"[A-Za-z0-9]{10,64}")


def _console(op, entree=None, delai=30):
    r = subprocess.run(CONSOLE_CMD + [op], input=entree if entree is not None else "", capture_output=True, text=True,
                       timeout=delai)
    try:
        d = json.loads(r.stdout) if r.returncode == 0 else {}
    except ValueError:
        d = {}
    return r.returncode, d if isinstance(d, dict) else {}


def a_crowdsec_console(p):
    op = p.get("op")
    if op in ("etat", "verifier"):
        rc, d = _console(op, delai=20 if op == "etat" else 150)
        if rc != 0 or not d:
            raise Refus("absent" if rc == 5 else "echec")
        return d
    if op == "lier":
        cle = p.get("cle")
        if not isinstance(cle, str) or not RE_CLE_CONSOLE.fullmatch(cle):
            raise Refus("cle")   # format refusé AVANT tout appel
        if p.get("capi_accord") is True:
            rc, e = _console("etat", delai=20)
            if not (e.get("capi") == "oui" and e.get("identifiants") is True):
                r = subprocess.run([CAPI_BIN, "oui"], capture_output=True, text=True, timeout=120)
                if r.returncode != 0:
                    C.evenement("important", "admin", "box", "msg.crowdsec_capi_echec", auteur="administrateur")
                    raise Refus("enregistrement")
                C.evenement("important", "admin", "box", "msg.crowdsec_capi_active", auteur="administrateur")
        rc, _d = _console("lier", entree=cle + "\n", delai=90)
        if rc == 4:
            raise Refus("capi")
        if rc == 2:
            raise Refus("cle")
        if rc != 0:
            C.evenement("important", "admin", "box", "msg.crowdsec_console_echec", auteur="administrateur")
            raise Refus("absent" if rc == 5 else "echec")
        C.evenement("important", "admin", "box", "msg.crowdsec_console_liee", auteur="administrateur")
        return {"lie": True}
    if op == "delier":
        rc, _d = _console("delier", delai=90)
        if rc != 0:
            C.evenement("important", "admin", "box", "msg.crowdsec_console_echec", auteur="administrateur")
            raise Refus("absent" if rc == 5 else "echec")
        C.evenement("important", "admin", "box", "msg.crowdsec_console_deliee", auteur="administrateur")
        return {"lie": False}
    raise Refus("parametre")


TIERS_BIN = "/opt/ianpf/bin/ianpf-courrier-tiers"


def a_courrier_tiers(p):
    """D-RSPAMD-SURBL (RGPD, 09/12/2026) : listes de réputation de tiers de Rspamd (Spamhaus, SURBL, URIBL, DNSWL…),
    coupées par défaut ; « oui » = case cochée par l'administrateur (code), « non » = retour à la coupure. Réversible."""
    choix = p.get("choix")
    if choix == "etat":
        r = subprocess.run([TIERS_BIN, "etat"], capture_output=True, text=True, timeout=15)
        try:
            return json.loads(r.stdout)
        except ValueError:
            raise Refus("echec")
    if choix not in ("oui", "non"):
        raise Refus("parametre")
    r = subprocess.run([TIERS_BIN, choix], capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        C.evenement("important", "admin", "box", "msg.courrier_tiers_echec", auteur="administrateur")
        raise Refus("echec")
    C.evenement("important", "admin", "box", "msg.courrier_tiers_actives" if choix == "oui" else "msg.courrier_tiers_desactives",
                auteur="administrateur")
    return {"choix": choix}


ANTIVIRUS_MAJ_BIN = "/opt/ianpf/bin/ianpf-antivirus-maj"
INSPECTION_STRICT_BIN = "/opt/ianpf/bin/ianpf-inspection-strict"


def a_inspection_strict(p):
    """GEL-SURICATA (10/12/2026) : option « inspection stricte », DÉSACTIVÉE par défaut. Activée : Suricata arrêté, figé
    ou saturé = trafic inspecté COUPÉ (au lieu de passer sans inspection). Le choix est écrit dans le journal. Réversible."""
    choix = p.get("choix")
    if choix == "etat":
        r = subprocess.run([INSPECTION_STRICT_BIN, "etat"], capture_output=True, text=True, timeout=15)
        try:
            return json.loads(r.stdout)
        except ValueError:
            raise Refus("echec")
    if choix not in ("oui", "non"):
        raise Refus("parametre")
    r = subprocess.run([INSPECTION_STRICT_BIN, choix], capture_output=True, text=True, timeout=240)
    if r.returncode != 0:
        C.evenement("important", "admin", "box", "msg.inspection_strict_echec", auteur="administrateur")
        raise Refus("echec")
    C.evenement("important", "admin", "box", "msg.inspection_strict_active" if choix == "oui" else "msg.inspection_strict_coupee",
                auteur="administrateur")
    return {"strict": choix}


def a_antivirus_maj(p):
    """FRESHCLAM (10/12/2026, décision option a) : mises à jour des signatures ClamAV (Cisco, États-Unis : adresse IP du
    site et identifiant aléatoire de l'installation) ; ACTIVÉES par défaut, l'exploitant peut les couper (code exigé).
    Coupées = signatures figées, alerte « signatures antivirus anciennes » après 7 jours. Réversible."""
    choix = p.get("choix")
    if choix == "etat":
        r = subprocess.run([ANTIVIRUS_MAJ_BIN, "etat"], capture_output=True, text=True, timeout=15)
        try:
            return json.loads(r.stdout)
        except ValueError:
            raise Refus("echec")
    if choix not in ("oui", "non"):
        raise Refus("parametre")
    r = subprocess.run([ANTIVIRUS_MAJ_BIN, choix], capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        C.evenement("important", "admin", "box", "msg.antivirus_maj_echec", auteur="administrateur")
        raise Refus("echec")
    C.evenement("important", "admin", "box", "msg.antivirus_maj_activee" if choix == "oui" else "msg.antivirus_maj_coupee",
                auteur="administrateur")
    return {"choix": choix}


EVTS_UI_INTERFACE = {"msg.echec_installation", "msg.echec_connexion", "msg.connexion"}
EVTS_UI = {("admin", "msg.echec_installation"), ("admin", "msg.echec_connexion"), ("admin", "msg.connexion"),
           ("admin", "msg.config"), ("maj", "msg.maj_deposee"), ("maj", "msg.maj_lancee"),
           ("portail", "msg.portail_demande")}


def a_evenement(p):
    g, typ, cle, auteur = texte(p, "gravite", 16), texte(p, "type", 16), texte(p, "cle", 64), texte(p, "auteur", 16)
    params = p.get("params", {})
    # audit interne ROO-8 : jamais « critique » depuis l'interface (elle ne peut ni fabriquer ni noyer les alertes
    # critiques) ; connexion et échecs sont signés « interface » (root les compte lui-même dans a_connexion)
    if g not in ("info", "important") or (typ, cle) not in EVTS_UI or auteur not in ("interface", "administrateur") \
            or (auteur == "administrateur" and cle in EVTS_UI_INTERFACE):
        raise Refus("parametre")
    if not isinstance(params, dict) or len(params) > 6 or any(
            not re.fullmatch(r"[a-z_]{1,20}", k) or not isinstance(v, str) or len(v) > 300 for k, v in params.items()):
        raise Refus("parametre")
    C.evenement(g, typ, machine(p), cle, auteur=auteur, **params)
    return {}


def systemctl(op, unite, delai=120):
    try:
        return subprocess.run(["systemctl", op, unite], capture_output=True, text=True, timeout=delai).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def unite_active(unite):
    try:
        r = subprocess.run(["systemctl", "is-active", unite], capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return True   # dans le doute : « occupée »
    return r.stdout.strip() in ("active", "activating", "reloading", "deactivating")


UNITES_PERMISES = {("restart", "ianpf-pare-feu"), ("restart", "ianpf-agent"), ("restart", "ianpf-ia"), ("stop", "ianpf-ia")}


def a_unite(p):
    op, nom = texte(p, "op", 16), texte(p, "nom", 64)
    if (op, nom) not in UNITES_PERMISES:
        raise Refus("parametre")
    if not systemctl(op, nom):
        raise Refus("echec")
    return {}


VERROU_LANCEMENT = threading.Lock()
# revue de sécurité n° 21 (16/12) : fichiers de travail root partagés (plan réseau proposé, archive à installer) tenus du
# PREMIER écrit jusqu'au lancement de l'unité qui les lit ; une fois l'unité lancée, la requête suivante voit
# « occupe » AVANT de toucher au fichier. Avant : une seconde requête simultanée pouvait remplacer le contenu
# entre les contrôles de la première et son lancement.
VERROU_RESEAU_PROPOSE = threading.Lock()
VERROU_PREP_MAJ = threading.Lock()


def lancer_unite(unite, cmd, description, netns=False, proprietes=()):
    """Unité systemd passagère (survit à l'interface) ; refus si la même opération tourne déjà.
    proprietes : durcissement systemd supplémentaire (« Nom=valeur », constantes du code, jamais d'un appelant)."""
    with VERROU_LANCEMENT:
        if unite_active(unite):
            return False
        ns = C.lire_conf().get("NETNS", "")
        prop = [f"--property=NetworkNamespacePath=/run/netns/{ns}"] if netns and re.fullmatch(r"[a-z0-9-]{1,15}", ns) else []
        # Y-M1 (vérification de 30a9359) : unité passagère confinée = verrous qu'elle ne peut pas écrire masqués
        prop += [f"--property={x}" for x in ianpf_verrous.proprietes(proprietes)]
        try:
            r = subprocess.run(["systemd-run", "--quiet", "--collect", f"--unit={unite}", *prop,
                                f"--description={description}", *cmd], capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            return False
        return r.returncode == 0

# ------------------------------------------------------------------ réseau : isoler, libérer, zone objets, compteur
# Isoler = mise en sécurité : un administrateur doit pouvoir le faire VITE, sans code. Mais une interface compromise
# (qui connaît les jetons, pas le code) pourrait isoler toutes les machines (déni de service) : au-delà de
# ISOLER_SANS_CODE isolements manuels sur la fenêtre glissante (toutes sessions confondues), le code est exigé.
# Le compteur est réservé AVANT l'effet (16 requêtes simultanées ne dépassent pas le plafond) ; un isolement
# fait avec une élévation valable ne consomme rien.
ISOLER_SANS_CODE = (5, 3600)
ISOLEMENTS_SANS_CODE = collections.deque()
VERROU_ISOLER = threading.Lock()


def _isoler_sensible(p):
    """Vrai (code exigé) quand le plafond d'isolements sans code est atteint ; sinon réserve une place."""
    ip = p.get("ip_cible")
    if not isinstance(ip, str) or not C.ipv4(ip.strip()):
        return False     # audit I1 : adresse invalide = refus « adresse » par a_isoler, SANS consommer le plafond
    if eleve(p):
        return True      # élévation valable : le garde laisse passer sans consommer le plafond
    with VERROU_ISOLER:
        maintenant = time.monotonic()
        while ISOLEMENTS_SANS_CODE and ISOLEMENTS_SANS_CODE[0] < maintenant - ISOLER_SANS_CODE[1]:
            ISOLEMENTS_SANS_CODE.popleft()
        if len(ISOLEMENTS_SANS_CODE) >= ISOLER_SANS_CODE[0]:
            journal("isoler : plafond sans code atteint, code exigé")
            return True
        ISOLEMENTS_SANS_CODE.append(maintenant)
        return False


def a_isoler(p):
    ip = texte(p, "ip_cible", 64).strip()
    if not C.ipv4(ip):
        raise Refus("adresse")
    return {"fait": bool(C.isoler(ip, "msg.isolee_main", "isolement-manuel", auteur="administrateur"))}


def _unite_sensible(p):
    """(Re)démarrer l'assistant IA quand il est ARRÊTÉ = le réactiver : code exigé. L'arrêter, ou redémarrer
    un assistant déjà en marche (prise en compte d'un réglage), reste sans code."""
    return p.get("op") == "restart" and p.get("nom") == "ianpf-ia" and not unite_active("ianpf-ia")


def a_liberer(p):
    ip = texte(p, "ip_cible", 64).strip()
    if not C.ipv4(ip):
        raise Refus("adresse")
    return {"fait": bool(C.liberer(ip, auteur="administrateur"))}



def a_debannir(p):
    """Bouton « Débannir » (exigence produit 09/12/2026) : l'adresse sort de TOUS les ensembles (box, videur CrowdSec)
    en moins d'une minute, décisions CrowdSec supprimées, liste blanche CrowdSec temporaire (le videur ne la repose
    pas). Code exigé (SENSIBLES). Journal : qui (administrateur), quand, quelle adresse, d'où (adresse de l'admin)."""
    r = C.debannir(texte(p, "ip_cible", 64), auteur="administrateur", depuis=machine(p))
    if r is None:
        raise Refus("adresse")
    return r


def a_bannissements(p):
    """Lecture (sans code) : adresses bannies par la box et par le videur CrowdSec (500 au plus) et exceptions de 24 h
    en cours (D-DEBANNIR-2)."""
    return {"bannies": C.liste_bannies(), "exceptions": C.exceptions_debannir()}


def a_debannir_annuler_exception(p):
    """D-DEBANNIR-2 : « Annuler l'exception » (code exigé) : retire la liste blanche CrowdSec de l'adresse."""
    # la route de l'interface (agent des pages) envoie {"ip_cible", "ip"} ; « adresse » accepté aussi (nom de D-DEBANNIR-2)
    r = C.annuler_exception(texte(p, "ip_cible", 64) or texte(p, "adresse", 64), auteur="administrateur", depuis=machine(p))
    if r is None:
        raise Refus("adresse")
    return r

_INV = {}
VERROU_INV = threading.Lock()


def inventaire():
    with VERROU_INV:
        if "m" not in _INV:
            import ianpf_inventaire
            ianpf_inventaire.charger_textes()
            _INV["m"] = ianpf_inventaire
        return _INV["m"]


def _mac(p):
    inv = inventaire()
    mac = texte(p, "mac", 17).strip().lower()
    if not RE_MAC.fullmatch(mac) or not inv.mac_valide(mac):
        raise Refus("adresse")
    return mac


def a_objets(p):
    mac, oui = _mac(p), booleen(p, "oui")
    err = inventaire().mettre_en_zone_objets(mac, oui, auteur="administrateur")
    if err:
        raise Refus(err if err in ("adresse", "nft", "protegee") else "nft")
    return {}


EN_COURS_MAX = 120


AGENT_SWITCH = "/opt/ianpf/agent/ianpf_switch.py"
UNITE_SWITCH_ACCORD = "ianpf-switch-accord"
# même confinement que l'entretien (install.sh, ianpf-switch-entretien.service)
PROPRIETES_SWITCH = ("NoNewPrivileges=yes", "ProtectSystem=strict", "ReadWritePaths=/var/lib/ianpf",
                     "RuntimeDirectory=ianpf-switch", "RuntimeDirectoryMode=0700", "RuntimeDirectoryPreserve=yes",
                     "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes", "ProtectKernelModules=yes",
                     "ProtectKernelTunables=yes", "ProtectControlGroups=yes", "SystemCallFilter=@system-service",
                     "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK", "TimeoutStartSec=300",
                     "InaccessiblePaths=-/etc/ianpf/admin.json -/etc/ianpf/vpn -/etc/ianpf/courrier -/etc/ianpf/ia.json "
                     "-/etc/ianpf/code-installation -/etc/ianpf/portail.json -/etc/ianpf/abonnement-installation -/etc/crowdsec")


def a_switch_couper_accord(p):
    """D-SYS-SW-2 (SYS-5) : coupure du port d'un équipement DÉCLARÉ (serveur, poste administrateur…), décidée par
    l'administrateur après « switch.refus_serveur ». Code exigé (SENSIBLES). La machine doit être isolée sans limite
    de durée ; tous les autres contrôles (switch, port protégé, emplacement confirmé…) restent dans le module."""
    ip = texte(p, "cible", 15) or texte(p, "ip", 15)   # la page Switchs envoie {"ip": …}
    if not C.ipv4(ip):
        raise Refus("adresse")
    # ZONE-CIBLES-RÉSEAU point 2 : action DÉCLENCHÉE par l'alerte « switch.refus_serveur » : cette alerte est citée
    # (repère) et doit viser CETTE adresse, depuis moins de 24 h (l'administrateur lit l'alerte dans la journée ; au-delà
    # le bail DHCP ou l'emplacement ont pu changer) ; sinon refus motivé, au journal, aucune coupure
    motif = C.verifier_alerte(texte(p, "alerte", 17), ip, cles=("switch.refus_serveur",), fenetre=86400)
    if motif:
        journal("switch_couper_accord %s refusé : %s" % (ip, motif))
        raise Refus("cible_non_prouvee")
    v = C.charger_etat().get("isolees", {}).get(ip)
    if not isinstance(v, dict) or v.get("jusqu"):   # isolement à durée limitée (ou fini) : pas de coupure du port
        raise Refus("non_isolee")
    if not lancer_unite(UNITE_SWITCH_ACCORD, [PY, "-I", "-B", AGENT_SWITCH, "--couper-accord", ip],
                        "IA-N Pare-feu - coupure du port du switch (accord administrateur)", netns=True,
                        proprietes=PROPRIETES_SWITCH):
        raise Refus("occupe")
    C.evenement("important", "admin", ip, "msg.switch_couper_accord", auteur="administrateur")
    return {}


# D-SYS-SW-5 : page « Switchs » -> /etc/ianpf/switchs.conf (root 600) et secrets SNMPv3 en fichiers root 600 dans
# /etc/ianpf/switchs/, écrits ICI seulement (jamais par l'interface). Code exigé pour toute écriture. Les mots de passe
# ne sont jamais relus vers l'interface. Format lu par agent/ianpf_switch.py (charger_switchs).
SWITCHS_CONF = os.environ.get("IANPF_SWITCHS", "/etc/ianpf/switchs.conf")
SWITCHS_SECRETS = os.environ.get("IANPF_SWITCHS_SECRETS", "/etc/ianpf/switchs")
AUTHS_SW = ("SHA", "SHA-224", "SHA-256", "SHA-384", "SHA-512")   # SNMPv3 fort seulement (mode faible : à la main)
PRIVS_SW = ("AES", "AES-192", "AES-256")
RE_UTIL_SW = re.compile(r"[A-Za-z0-9._-]{1,32}")
RE_SECRET_SW = re.compile(r"[!$%&()*+,\-./0-9:;<=>?@A-Z\[\]^_`a-z{|}~]{8,128}")   # comme ianpf_switch.RE_SECRET
# RE_PORTS_SW retiré : ports protégés validés par ianpf_switch.valider_ports_switch (règle unique)
VERROU_SW = threading.Lock()


def _adresse_switch(a):
    if not C.ipv4(a):
        return False
    x = ipaddress.ip_address(a)
    return x.is_private and not x.is_loopback and not x.is_multicast and not x.is_link_local


def _lignes_switchs():
    b = lire_sur(SWITCHS_CONF, 256 * 1024)
    out = []
    for l in (b.decode("utf-8", "replace").splitlines() if b else [])[:200]:
        t = l.split("#", 1)[0].split()
        if len(t) >= 2 and _adresse_switch(t[0]):
            opts = dict(o.split("=", 1) for o in t[2:] if "=" in o)
            out.append((t[0], t[1].lower(), opts))
    return out


def _ecrire_switchs(lignes):
    os.makedirs(os.path.dirname(SWITCHS_CONF), exist_ok=True)
    texte_ = "# écrit par le service d'actions (page Switchs) ; secrets en fichiers root 600\n" + "".join(
        f"{a} {v} " + " ".join(f"{k}={x}" for k, x in opts.items() if x != "") + "\n" for a, v, opts in lignes)
    tmp = SWITCHS_CONF + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        if hasattr(os, "fchown") and os.geteuid() == 0:
            os.fchown(f.fileno(), 0, 0)
        os.fchmod(f.fileno(), 0o600)
        f.write(texte_)
    os.replace(tmp, SWITCHS_CONF)


def _secret_switch(adresse, quoi, valeur):
    os.makedirs(SWITCHS_SECRETS, mode=0o700, exist_ok=True)
    chemin = os.path.join(SWITCHS_SECRETS, f"{adresse}.{quoi}")
    tmp = chemin + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        if hasattr(os, "fchown") and os.geteuid() == 0:
            os.fchown(f.fileno(), 0, 0)
        os.fchmod(f.fileno(), 0o600)
        f.write(valeur)
    os.replace(tmp, chemin)
    return chemin


def a_switchs(p):
    op = texte(p, "op", 16)
    if op == "etat":
        sws = [{"adresse": a, "version": v, "utilisateur": o.get("utilisateur", ""), "auth": o.get("auth", ""),
                "priv": o.get("priv", ""), "proteges": o.get("proteges", ""), "max_mac": o.get("max_mac", ""),
                "mac": o.get("mac", ""), "mdp": bool(o.get("mdp_auth"))} for a, v, o in _lignes_switchs()]
        return {"switchs": sws, "faible": C.lire_conf().get("SWITCH_SNMP_FAIBLE", "non") == "oui"}
    if op == "faible":
        if not isinstance(p.get("oui"), bool):
            raise Refus("parametre")
        C.ecrire_conf("SWITCH_SNMP_FAIBLE", "oui" if p["oui"] else "non")
        C.evenement("important" if p["oui"] else "info", "admin", "box",
                    "msg.switch_faible_oui" if p["oui"] else "msg.switch_faible_non", auteur="administrateur")
        return {}
    adresse = texte(p, "adresse", 15)
    if not _adresse_switch(adresse):
        raise Refus("adresse")
    with VERROU_SW:
        lignes = _lignes_switchs()
        ancien = next((o for a, _v, o in lignes if a == adresse), None)
        if op == "retirer":
            if ancien is None:
                raise Refus("inconnu")
            _ecrire_switchs([x for x in lignes if x[0] != adresse])
            for quoi in ("auth", "priv"):
                try:
                    os.remove(os.path.join(SWITCHS_SECRETS, f"{adresse}.{quoi}"))
                except FileNotFoundError:
                    pass
            C.evenement("info", "admin", "box", "msg.switch_retire", switch=adresse, auteur="administrateur")
            return {}
        if op != "enregistrer":
            raise Refus("parametre")
        util, auth, priv = texte(p, "utilisateur", 32), texte(p, "auth", 8), texte(p, "priv", 8)
        mdp_a, mdp_p = p.get("mdp_auth", ""), p.get("mdp_priv", "")
        import ianpf_switch   # règle UNIQUE des ports protégés (numéro ou nom « Gi1/0/1 »), partagée avec la page
        liste_ports = ianpf_switch.valider_ports_switch(texte(p, "proteges", 2200))
        mac = texte(p, "mac", 17).lower()
        max_mac = p.get("max_mac", 3)
        if not RE_UTIL_SW.fullmatch(util):
            raise Refus("utilisateur")
        if auth not in AUTHS_SW:
            raise Refus("auth")
        if priv not in PRIVS_SW:
            raise Refus("priv")
        if not isinstance(mdp_a, str) or not isinstance(mdp_p, str) \
                or any(m and not RE_SECRET_SW.fullmatch(m) for m in (mdp_a, mdp_p)) \
                or (ancien is None and not (mdp_a and mdp_p)):
            raise Refus("mdp")
        if liste_ports is None:
            raise Refus("proteges")
        proteges = ",".join(liste_ports)
        if isinstance(max_mac, bool) or not isinstance(max_mac, int) or not 1 <= max_mac <= 64:
            raise Refus("max_mac")
        if mac and not RE_MAC.fullmatch(mac):
            raise Refus("mac")
        opts = {"utilisateur": util, "niveau": "authPriv", "auth": auth,
                "mdp_auth": _secret_switch(adresse, "auth", mdp_a) if mdp_a else (ancien or {}).get("mdp_auth", ""),
                "priv": priv,
                "mdp_priv": _secret_switch(adresse, "priv", mdp_p) if mdp_p else (ancien or {}).get("mdp_priv", ""),
                "proteges": proteges, "max_mac": str(max_mac), "mac": mac}
        if not opts["mdp_auth"].startswith("/") or not opts["mdp_priv"].startswith("/"):
            raise Refus("mdp")     # ancienne ligne avec secret en clair : il faut ressaisir les deux mots de passe
        _ecrire_switchs([x for x in lignes if x[0] != adresse] + [(adresse, "v3", opts)])
    C.evenement("info", "admin", "box", "msg.switch_enregistre", switch=adresse, auteur="administrateur")
    return {}


def a_verifier_mdp(p):
    """Vérification opt-in du mot de passe d'usine d'UN appareil (caméra ou objet connecté)."""
    inv = inventaire()
    mac = _mac(p)
    with VERROU_INV:
        app_ = inv.lire_inventaire()
        a = app_.get(mac)
        if not a:
            raise Refus("adresse")
        if a.get("categorie") not in ("camera", "objet"):
            raise Refus("categorie")
        ip = a.get("ip", "")
        if not inv.adresse_verifiable(ip):   # réseau de la box seulement : ni VPN, ni box, ni passerelle
            raise Refus("adresse")
        maintenant = time.time()
        if any((x.get("mdp") or {}).get("resultat") == "en_cours" and maintenant - x["mdp"].get("quand", 0) < EN_COURS_MAX
               for x in app_.values()):
            raise Refus("occupe")
        inv.maj_appareil(mac, mdp={"resultat": "en_cours", "quand": maintenant, "compte": ""})
    C.evenement("info", "mot-de-passe-verif", ip, "inv.msg.mdp_lance", auteur="administrateur", mac=mac)
    agent = os.path.join(AGENT_DIR, "ianpf_inventaire.py")
    try:
        proc = subprocess.Popen(C.dans_netns([PY, "-I", agent, "--verifier-mdp", ip, mac]), stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        threading.Thread(target=proc.wait, daemon=True).start()
    except OSError:
        inv.maj_appareil(mac, mdp={"resultat": "injoignable", "quand": maintenant, "compte": ""})
    return {}


def a_compteur_menaces(p):
    r = C.nft("list", "table", "inet", "ianpf").stdout
    m = re.search(r"@menaces.*?counter packets (\d+)", r)
    return {"paquets": int(m.group(1)) if m else 0}

# ------------------------------------------------------------------ adresses IP (agent/ianpf_adresses.py)
_ADR = {}


def adresses_mod():
    with VERROU_INV:
        if "m" not in _ADR:
            import ianpf_adresses
            ianpf_adresses.charger_textes()
            _ADR["m"] = ianpf_adresses
        return _ADR["m"]


OPS_ADRESSES_SENSIBLES = ("reserver", "supprimer", "importer", "zone_ports", "dhcp_regler", "dhcp_activer", "dhcp_desactiver")


def a_adresses(p):
    """Opérations de la page « Adresses IP » : liste fermée OPS de ianpf_adresses, chaque paramètre revalidé là-bas.
    (Le renommage d'une machine reste l'action « renommer », unique : voir a_renommer.)"""
    op = texte(p, "op", 24)
    m = adresses_mod()
    if op not in m.OPS or op == "renommer":   # renommer : action « renommer » seule (sensible), jamais contournée ici
        raise Refus("parametre")
    try:
        return m.action(op, {k: v for k, v in p.items() if k not in ("op", "session")})
    except m.Refus as e:
        raise Refus(e.code)

# ------------------------------------------------------------------ postes Windows (agent IA-N)
def a_postes(p):
    """Opérations revalidées dans ianpf_postes.action (liste fermée : etat, code, code_revoquer, reglages, poste)."""
    import ianpf_postes as P
    try:
        return P.action({k: v for k, v in p.items() if k != "session"})
    except P.Refus as e:
        raise Refus(e.code)

# ------------------------------------------------------------------ priorité de bande passante (QoS)
def a_qos(p):
    """Opérations revalidées dans ianpf_qos.action (liste fermée : etat, enregistrer, activer, mesurer)."""
    import ianpf_qos as Q
    try:
        return Q.action({k: v for k, v in p.items() if k != "session"})
    except Q.Refus as e:
        raise Refus(e.code if re.fullmatch(r"[a-z_]{1,32}", str(e.code)) else "echec")

# ------------------------------------------------------------------ mode routeur (bin/ianpf-reseau, docs/SCHEMA-RESEAU.md)
# Appliquer : validation complète par « ianpf-reseau valider », puis unité passagère « ianpf-reseau appliquer
# --nouveau <fichier> --confirmation » : retour SEUL à l'ancienne configuration en 90 s si la box perd sa
# passerelle ou l'interface, OU si l'interface n'a pas confirmé (« op: confirmer ») — la page qui suit le
# changement confirme seulement si le navigateur de l'administrateur joint encore la box.
RESEAU_BIN = "/opt/ianpf/bin/ianpf-reseau"
RESEAU_JSON = "/etc/ianpf/reseau.json"
SERVICES_JSON = "/etc/ianpf/services.json"
RESEAU_PROPOSE = "/var/lib/ianpf/reseau-propose.json"        # celui que l'unité appliquera
RESEAU_A_VALIDER = "/var/lib/ianpf/reseau-a-valider.json"    # simple contrôle (jamais appliqué)
RESEAU_EN_COURS = "/var/lib/ianpf/reseau-en-cours.json"
RESEAU_ETAT_WAN = "/var/lib/ianpf/wan-etat.json"
SECRETS = "/etc/ianpf/secrets"
UNITE_RESEAU = "ianpf-reseau-operation"
RESEAU_MAX = 256 * 1024
RE_ID_WAN = re.compile(r"[a-z][a-z0-9_]{0,10}")


def _reseau_cmd(args, delai=60):
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8"}
    try:
        r = subprocess.run([RESEAU_BIN, *args], capture_output=True, text=True, timeout=delai, env=env)
        return r.returncode, (r.stdout or "")[-20000:]
    except (OSError, subprocess.TimeoutExpired):
        return 99, ""


def _ids(r, cle):
    return {str(x.get("id")) for x in (r.get(cle) if isinstance(r.get(cle), list) else []) if isinstance(x, dict)}


# Ports physiques (page « Interfaces / ports ») : lecture seule, dans l'espace réseau de la box (NETNS du banc).
# Écartés : ponts, VLAN, PPPoE, VPN, tunnels et interfaces logicielles ; sur le banc (MODE=banc), les ports
# sont des paires virtuelles « veth » et restent listés.
RE_PORT_PHYSIQUE = re.compile(r"[A-Za-z0-9_-]{1,15}")
PREFIXES_VIRTUELS = ("br-", "ppp", "wg", "xfrm", "docker", "virbr", "veth-ns", "lo")
GENRES_PHYSIQUES = ("", "bond")


def _ports_physiques():
    try:
        liens = json.loads(C._sortie(["ip", "-j", "-d", "link", "show"]) or "[]")
    except ValueError:
        liens = []
    banc = C.lire_conf().get("MODE") == "banc"
    out = []
    for l in liens[:256] if isinstance(liens, list) else []:
        if not isinstance(l, dict):
            continue
        nom = str(l.get("ifname", ""))
        genre = str((l.get("linkinfo") or {}).get("info_kind", "")) if isinstance(l.get("linkinfo"), dict) else ""
        if (not RE_PORT_PHYSIQUE.fullmatch(nom) or l.get("link_type") != "ether" or nom.startswith(PREFIXES_VIRTUELS)
                or not (genre in GENRES_PHYSIQUES or (banc and genre == "veth"))):
            continue
        vitesse = C._sortie(["cat", f"/sys/class/net/{nom}/speed"]).strip()
        mac = str(l.get("address", "")).lower()
        drapeaux = l.get("flags") if isinstance(l.get("flags"), list) else []
        out.append({"nom": nom, "lien": "up" if "LOWER_UP" in drapeaux else "down",
                    "vitesse": int(vitesse) if vitesse.isdigit() and 0 < int(vitesse) <= 400000 else None,
                    "mac": mac if RE_MAC.fullmatch(mac) else "",
                    "pont": str(l.get("master", ""))[:15] if RE_PORT_PHYSIQUE.fullmatch(str(l.get("master", ""))) else ""})
        if len(out) >= 64:
            break
    return sorted(out, key=lambda x: x["nom"])


def a_reseau(p):
    """Mode routeur : lire, ports physiques, valider, appliquer (SENSIBLE), confirmer, état des accès,
    mot de passe PPPoE (SENSIBLE)."""
    op = texte(p, "op", 16)
    if op == "ports":
        return {"ports": _ports_physiques()}
    if op == "lire":
        en_cours = lire_json_sur(RESEAU_EN_COURS, {}, 64 * 1024)
        return {"reseau": lire_json_sur(RESEAU_JSON, {}, RESEAU_MAX), "services": lire_json_sur(SERVICES_JSON, {}, RESEAU_MAX),
                "en_cours": {"limite": en_cours.get("limite")} if en_cours else None,
                "wan": lire_json_sur(RESEAU_ETAT_WAN, {}, 256 * 1024)}
    if op == "confirmer":
        rc, _s = _reseau_cmd(["confirmer"], 15)
        return {"fait": rc == 0}
    if op == "pppoe_secret":
        wid, mdp = texte(p, "wan", 11), texte(p, "mdp", 128)
        if not RE_ID_WAN.fullmatch(wid) or not mdp or any(ord(c) < 32 or ord(c) == 127 for c in mdp):
            raise Refus("parametre")
        _dossier(SECRETS, 0o700)
        _ajuster(SECRETS, 0, 0, exact=0o700, dossier=True)
        chemin = os.path.join(SECRETS, wid + ".pppoe")
        tmp = chemin + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            os.fchown(f.fileno(), 0, 0); os.fchmod(f.fileno(), 0o600)
            f.write(mdp + "\n"); f.flush(); os.fsync(f.fileno())
        os.replace(tmp, chemin)
        return {"secret": chemin}   # le chemin seulement (à reporter dans reseau.json), jamais le mot de passe
    if op in ("valider", "appliquer"):
        nouveau = p.get("reseau")
        if not isinstance(nouveau, dict):
            raise Refus("parametre")
        brut = json.dumps(nouveau, ensure_ascii=False, indent=2) + "\n"
        if len(brut) > RESEAU_MAX:
            raise Refus("parametre")
        with VERROU_RESEAU_PROPOSE:   # revue de sécurité n° 21 : de l'écriture au lancement, une requête à la fois
            return _reseau_valider_appliquer(op, nouveau)
    if op == "etat":
        return {"wan": lire_json_sur(RESEAU_ETAT_WAN, {}, 256 * 1024)}
    raise Refus("parametre")


def _reseau_valider_appliquer(op, nouveau):
    """Sous VERROU_RESEAU_PROPOSE (revue de sécurité n° 21)."""
    if op == "appliquer" and unite_active(UNITE_RESEAU):
        raise Refus("occupe")
    cible = RESEAU_PROPOSE if op == "appliquer" else RESEAU_A_VALIDER
    ecrire_json_root(cible, nouveau, 0o600)
    rc, sortie = _reseau_cmd(["valider", cible])
    if rc != 0:
        return {"refuse": True, "erreurs": [l[3:][:300] for l in sortie.splitlines() if l.startswith(" - ")][:50]}
    if op == "valider":
        return {"valide": True}
    # contrat des règles lisibles (docs/REGLES.md § 4) : jamais retirer une zone ou un accès qu'une règle utilise
    ancien = lire_json_sur(RESEAU_JSON, {}, RESEAU_MAX)
    zones_avant = _ids(ancien, "zones") or {"pc", "cam", "srv"}
    retires = [("zone", z) for z in sorted(zones_avant - _ids(nouveau, "zones"))]
    retires += [("wan", w) for w in sorted(_ids(ancien, "wan") - _ids(nouveau, "wan"))]
    if retires:
        try:
            import ianpf_regles as RG
            utilises = [f"{g}:{i}" for g, i in retires if RG.utilise(g, i)]
        except Exception:
            utilises = ["regles"]   # prudence : règles illisibles = on ne retire rien dessous
        if utilises:
            return {"refuse": True, "utilise": utilises[:20]}
    if not lancer_unite(UNITE_RESEAU, [RESEAU_BIN, "appliquer", "--nouveau", RESEAU_PROPOSE, "--confirmation"],
                        "IA-N Pare-feu - application de la configuration reseau"):
        raise Refus("occupe")
    return {"lance": True, "delai": 90}

# ------------------------------------------------------------------ sauvegardes intouchables
VERROU_SAUV = threading.Lock()
INSTANTANE = {"t": float("-inf")}  # -inf = jamais (0.0 = démarrage du système)
OPS_SAUV = {"etat": 20, "liste": 30, "restaurer": 900, "instantane": 300, "degeler": 120, "mdp": 60}


def a_sauvegardes(p):
    op = texte(p, "op", 16)
    if op not in OPS_SAUV:
        raise Refus("parametre")
    args, entree = [op], None
    if op == "restaurer":
        nom = texte(p, "nom", 40)
        if not RE_INSTANTANE.fullmatch(nom):
            raise Refus("parametre")
        args.append(nom)
    elif op == "instantane":
        args.append("--manuel")
    elif op == "mdp":
        m = texte(p, "mdp", 128)
        if not 12 <= len(m) <= 128 or any(ord(c) < 32 or ord(c) == 127 for c in m):
            raise Refus("mdp")
        entree = m + "\n"
    lourd = op in ("restaurer", "instantane")
    if lourd and not VERROU_SAUV.acquire(blocking=False):
        raise Refus("occupe")
    try:
        if op == "instantane":
            if time.monotonic() - INSTANTANE["t"] < 60 and INSTANTANE["t"]:
                return {"rc": 3, "sortie": ""}
            INSTANTANE["t"] = time.monotonic()
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8", "IANPF_AUTEUR": "administrateur"}
        try:
            r = subprocess.run([SAUV_BIN, *args], input=entree, capture_output=True, text=True,
                               timeout=OPS_SAUV[op], env=env)
            return {"rc": r.returncode, "sortie": r.stdout[-1_000_000:]}
        except (OSError, subprocess.TimeoutExpired):
            return {"rc": 99, "sortie": ""}
    finally:
        if lourd:
            VERROU_SAUV.release()

# ------------------------------------------------------------------ mises à jour, portail
def copier_sur(src, dst, maxi):
    try:
        fd = os.open(src, O_SUR)
    except OSError:
        raise Refus("fichier")
    try:
        f = C.fdopen_ordinaire(fd, "rb")     # W-M2
    except OSError:
        raise Refus("fichier")
    with f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= maxi:
            raise Refus("fichier")
        tmp = dst + ".partiel"
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        out_fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(out_fd, "wb") as out:
            reste = maxi + 1
            while True:
                b = f.read(min(1 << 20, reste))
                if not b:
                    break
                reste -= len(b)
                if reste <= 0:
                    raise Refus("fichier")
                out.write(b)
    os.replace(tmp, dst)


def preparer_installation(nom):
    """Copie (root, dossier 0700) de l'archive et de sa signature prises dans le dépôt de l'interface :
    l'interface ne peut plus changer le fichier entre la vérification de signature et l'installation."""
    if not RE_ARCHIVE.fullmatch(nom):
        raise Refus("fichier")
    st = os.lstat(DEPOT)
    if not stat.S_ISDIR(st.st_mode):
        raise Refus("fichier")
    moi = os.geteuid()   # root en service
    _dossier(A_INSTALLER, 0o700)
    _ajuster(A_INSTALLER, moi, moi, exact=0o700, dossier=True)
    st = os.lstat(A_INSTALLER)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != moi or stat.S_IMODE(st.st_mode) != 0o700:
        raise Refus("fichier")
    for n in os.listdir(A_INSTALLER):
        p = os.path.join(A_INSTALLER, n)
        if not os.path.isdir(p) or os.path.islink(p):
            os.unlink(p)
    a, s = os.path.join(A_INSTALLER, nom), os.path.join(A_INSTALLER, nom + ".sig")
    copier_sur(os.path.join(DEPOT, nom), a, TAILLE_ARCHIVE_MAX)
    copier_sur(os.path.join(DEPOT, nom + ".sig"), s, 4096)
    return a, s


def lancer_installation(nom):
    # revue de sécurité n° 21 : préparation ET lancement sous le même verrou (avant : lancement hors verrou, une seconde
    # préparation pouvait vider A_INSTALLER et y copier une autre archive entre les deux)
    with VERROU_PREP_MAJ:
        if unite_active(UNITE_MAJ):
            raise Refus("occupe")
        a, s = preparer_installation(nom)
        if not lancer_unite(UNITE_MAJ, [MAJ_BIN, "installer", a, s], "IA-N Pare-feu - operation de mise a jour"):
            raise Refus("occupe")


def a_maj(p):
    op = texte(p, "op", 16)
    if op == "installer":
        lancer_installation(texte(p, "fichier", 80))
    elif op == "retour":
        # action SENSIBLE (code exigé) : c'est le geste explicite de l'administrateur qui autorise de passer sous le
        # plancher anti-retour (audit B7)
        if not lancer_unite(UNITE_MAJ, [MAJ_BIN, "retour", "--autoriser-ancienne"], "IA-N Pare-feu - operation de mise a jour"):
            raise Refus("occupe")
    else:
        raise Refus("parametre")
    return {}


def url_portail(url):
    url = url.strip().rstrip("/")
    if url == URL_BANC and C.lire_conf().get("MODE") == "banc":
        return url
    return url if RE_HTTPS.fullmatch(url) and ".." not in url and url_publique(url) else ""


def deposer_demande(demande, chemin=None):
    """Demande au connecteur portail ou abonnement (licence, code de récupération, offre) : fichier root 0600, effacé
    à la lecture. PF-M1 : dossier root 0700 hors de portée du service du portail."""
    chemin = chemin or DEMANDE_PORTAIL
    os.makedirs(os.path.dirname(chemin), mode=0o700, exist_ok=True)
    ecrire_json_root(chemin, {**demande, "t": time.time()})


def retirer_demande(chemin=None):
    try:
        os.remove(chemin or DEMANDE_PORTAIL)
    except OSError:
        pass


VERROU_DEMANDE_PORTAIL = threading.Lock()


UNITE_ASSISTANCE_REAPPLIQUER = "ianpf-assistance-operation-reappliquer"   # W-B4 : ouvre une sauvegarde du portail


def portail_occupe():
    """W-B4 (vérification de 732d921, 17/12) : les DEUX unités du portail ET la réapplication de l'assistance."""
    return unite_active(UNITE_PORTAIL) or unite_active(UNITE_PORTAIL_SANS_RESEAU) \
        or unite_active(UNITE_ASSISTANCE_REAPPLIQUER)


def deposer_et_lancer(unite, demande, cmd, desc, netns=False, proprietes=(), chemin=None, occupe=None):
    """PF-B2 (revue du 17/12, restauration) : dépôt de la demande ET lancement sous un même verrou (deux requêtes
    simultanées ne se croisent plus) ; lancement en échec = demande effacée aussitôt (le code de récupération ne reste
    pas sur le disque). Sert aussi à l'abonnement (chemin = DEMANDE_ABONNEMENT).
    W-B4 (vérification de 732d921, 17/12) : SEUL chemin de lancement des opérations du portail (demande=None : sans
    demande) : contrôle des deux noms d'unité puis lancement, sous le même verrou."""
    with VERROU_DEMANDE_PORTAIL:
        if (occupe or portail_occupe)():
            return False
        if demande is not None:
            deposer_demande(demande, chemin)
        ok = lancer_unite(unite, cmd, desc, netns=netns, proprietes=proprietes)
        if not ok and demande is not None:
            retirer_demande(chemin)
        return ok


def a_portail(p):
    op = texte(p, "op", 32)
    agent = [PY, "-I", AGENT_PORTAIL]
    desc = "IA-N Pare-feu - operation portail"
    if op == "relier":
        licence = re.sub(r"\s", "", texte(p, "licence", 80)).upper()
        url = url_portail(texte(p, "url", 400))
        if not RE_LICENCE.fullmatch(licence) or not url or os.path.exists(CONF_PORTAIL):
            raise Refus("licence")
        if portail_occupe():
            raise Refus("occupe")
        ok = deposer_et_lancer(UNITE_PORTAIL, {"action": "relier", "licence": licence, "url": url},
                               [*agent, "relier", "--demande"], desc, netns=True, proprietes=PROPRIETES_RELIER)
    elif op in ("delier", "sauvegarder"):
        # PF-H3 / PF-M7 : plus jamais en root sans durcissement ; « sauvegarder » avec les masques du service du portail
        if portail_occupe():
            raise Refus("occupe")
        ok = deposer_et_lancer(UNITE_PORTAIL, None, [*agent, op], desc, netns=True,
                               proprietes=PROPRIETES_RELIER if op == "delier" else PROPRIETES_SAUVEGARDER)
    elif op == "restaurer":
        code = re.sub(r"[\s-]", "", texte(p, "code", 80)).upper()
        if not re.fullmatch(r"[A-Z2-9]{30}", code):
            raise Refus("confirmer")
        if portail_occupe():
            raise Refus("occupe")
        # 1er temps (revue du 17/12, H2) : ouvrir et résumer seulement ; n'écrit que dans /var/lib/ianpf
        ok = deposer_et_lancer(UNITE_PORTAIL, {"action": "restaurer", "code": code}, [*agent, "restaurer", "--demande"],
                               desc, netns=True, proprietes=PROPRIETES_RESTAURATION_OUVRIR)
    elif op == "appliquer_restauration":
        # 2e temps : après confirmation (code exigé, voir SENSIBLES) ; sans réseau, système en lecture seule
        # sauf /etc/ianpf et /var/lib/ianpf
        if portail_occupe():
            raise Refus("occupe")
        # PF-M3 : empreinte du résumé AFFICHÉ (16 caractères hexadécimaux), comparée par l'unité à la proposition
        empreinte = texte(p, "empreinte", 16) if isinstance(p.get("empreinte"), str) else ""
        if empreinte and not re.fullmatch(r"[0-9a-f]{16}", empreinte):
            raise Refus("parametre")
        ok = deposer_et_lancer(UNITE_PORTAIL_SANS_RESEAU, {"action": "appliquer-restauration",
                               "ancienne": booleen(p, "ancienne"), "empreinte": empreinte},
                               [*agent, "appliquer-restauration", "--demande"], desc,
                               proprietes=PROPRIETES_RESTAURATION_APPLIQUER)
    elif op == "abandonner_restauration":
        if portail_occupe():
            raise Refus("occupe")
        ok = deposer_et_lancer(UNITE_PORTAIL_SANS_RESEAU, None, [*agent, "abandonner-restauration"], desc,
                               proprietes=PROPRIETES_RESTAURATION_ABANDONNER)
    elif op == "verifier-maj":
        # sources publiques (GitHub Releases, Codeberg) par défaut ; refus seulement si tout a été coupé
        c = C.lire_conf()
        if c.get("MAJ_SOURCES_PUBLIQUES", "oui") == "non" and not any(
                u.startswith("https://") for u in [c.get("MAJ_URL", "")] + c.get("MAJ_MIROIRS", "").split()):
            raise Refus("erreur")
        ok = lancer_unite(UNITE_MAJ, [*agent, "verifier-maj"], desc)
    elif op == "installer":
        lancer_installation(texte(p, "fichier", 80))
        ok = True
    elif op == "accord":
        # audit SYS-11 : le portail propose, l'administrateur accepte ICI (code exigé pour accepter, pas pour retirer)
        option = texte(p, "option", 16)
        if option not in OPTIONS_PORTAIL or not isinstance(p.get("accepter"), bool):
            raise Refus("parametre")
        acc = lire_json_sur(ACCORDS_PORTAIL, {}, 64 * 1024)
        acc = {k: v for k, v in acc.items() if k in OPTIONS_PORTAIL and isinstance(v, dict)} if isinstance(acc, dict) else {}
        if p["accepter"]:
            acc[option] = {"date": time.strftime("%Y-%m-%dT%H:%M:%S"), "auteur": "administrateur"}
        else:
            acc.pop(option, None)
        ecrire_json_root(ACCORDS_PORTAIL, acc, 0o644)   # lu (lecture seule) par le service du portail
        C.evenement("important" if p["accepter"] else "info", "admin", machine(p),
                    "msg.portail_accord" if p["accepter"] else "msg.portail_accord_retire", option=option,
                    auteur="administrateur")
        ok = True
    else:
        raise Refus("parametre")
    if not ok:
        raise Refus("occupe")
    return {}


OPTIONS_PORTAIL = ("maj_auto", "sauvegarde", "alertes")
ACCORDS_PORTAIL = "/etc/ianpf/portail-accords.json"
# Revue du 17/12 (H2) : la restauration ne tourne plus en root sans durcissement
# N4 : la sauvegarde ouverte et son résumé vont dans /var/lib/ianpf-restauration (dossier posé par install.sh)
# (« - » : dossier absent = l'écriture échoue avec un résultat clair au lieu d'une unité qui ne démarre pas)
# PF-B5 (revue du 17/12, restauration) : bornes et durcissement complémentaires communs à TOUTES les opérations du portail
# V-H1 (vérification de 937cc39, 17/12) : défense en profondeur, TOUTES les opérations du portail et de l'abonnement
# ont les masques du service du portail (clés TLS, ACME, SNMP, courrier, réglages système), plus le code
# d'installation, le verrou d'authentification et CrowdSec ; V-B5 : durée bornée (RuntimeMaxSec), un verrou tenu sans
# fin ne fige plus une unité
MASQUES_OPERATIONS = ("InaccessiblePaths=-/etc/ianpf/vpn -/etc/ianpf/admin.json -/etc/ianpf/secrets",
                      "InaccessiblePaths=-/etc/ianpf/tls/cle.pem -/etc/ianpf/tls-postes -/etc/ianpf/tls-vpn",
                      "InaccessiblePaths=-/etc/ianpf/acme -/etc/ianpf/snmp -/etc/ianpf/systeme.json "
                      "-/etc/ianpf/courrier -/etc/ianpf/tls-mail",
                      "InaccessiblePaths=-/etc/ianpf/code-installation -/var/lib/ianpf/auth-verrou.json "
                      "-/etc/crowdsec -/var/lib/crowdsec")
_PROPRIETES_COMMUNES = ("NoNewPrivileges=yes", "ProtectHome=yes", "PrivateTmp=yes", "MemoryMax=256M",
                        "RuntimeMaxSec=3600") + MASQUES_OPERATIONS
PROPRIETES_RESTAURATION_OUVRIR = ("ProtectSystem=strict", "ReadWritePaths=/var/lib/ianpf",
                                  "ReadWritePaths=-" + DOSSIER_RESTAURATION) + _PROPRIETES_COMMUNES
PROPRIETES_RESTAURATION_APPLIQUER = ("ProtectSystem=strict", "ReadWritePaths=/etc/ianpf /var/lib/ianpf",
                                     "ReadWritePaths=-" + DOSSIER_RESTAURATION, "PrivateNetwork=yes") + _PROPRIETES_COMMUNES
PROPRIETES_RESTAURATION_ABANDONNER = ("PrivateNetwork=yes",) + PROPRIETES_RESTAURATION_OUVRIR
# PF-H3 (revue du 17/12, restauration) : « relier » (portail.json, PORTAIL_URL de ianpf.conf, abonnement-installation)
# et « délier » n'écrivent que /etc/ianpf, /var/lib/ianpf et le dossier de la restauration (code à montrer, demande)
PROPRIETES_RELIER = ("ProtectSystem=strict", "ReadWritePaths=/etc/ianpf /var/lib/ianpf",
                     "ReadWritePaths=-" + DOSSIER_RESTAURATION) + _PROPRIETES_COMMUNES
# PF-H3 / PF-M7 : « sauvegarder » lit /etc/ianpf avec les MÊMES masques que le service du portail (jamais secrets/,
# clés TLS, courrier, ACME, SNMP, réglages système) et n'écrit que /var/lib/ianpf
PROPRIETES_SAUVEGARDER = ("ProtectSystem=strict", "ReadWritePaths=/var/lib/ianpf",
                          "InaccessiblePaths=-" + DOSSIER_RESTAURATION) + _PROPRIETES_COMMUNES
RE_NOM_RESUME = re.compile(r"[A-Za-z0-9._@+/-]{1,300}")


def resume_restauration():
    """N4 : résumé de la sauvegarde ouverte, lu dans le dossier root hors de portée du service du portail (jamais dans
    l'état que ce service écrit) ; expiré = effacé avec la proposition (purge d'1 h, H2)."""
    r = lire_json_sur(RESUME_RESTAURATION, {}, 1024 * 1024)
    if not isinstance(r, dict) or not r:
        return {}
    if not isinstance(r.get("expire"), (int, float)) or r["expire"] < time.time() \
            or not os.path.isfile(PROPOSITION_RESTAURATION):
        for f in (PROPOSITION_RESTAURATION, RESUME_RESTAURATION):
            try:
                os.remove(f)
            except OSError:
                pass
        return {}
    listes = ("ajoutes", "changes", "supprimes", "refusees", "inconnues", "conf_ajoutees", "conf_changees",
              "conf_retirees", "ignores", "gardees", "a_refaire")   # V-M3, V-B3
    out = {k: [x for x in r[k] if isinstance(x, str) and RE_NOM_RESUME.fullmatch(x)][:200]
           for k in listes if isinstance(r.get(k), list)}
    for k in ("date", "jours", "ancienne", "renforcee", "autre_empreinte", "repli", "nombres", "expire"):
        if k in r:
            out[k] = r[k]
    # PF-M3 : empreinte du résumé montré (renvoyée par le formulaire « Appliquer ») ; PF-H2 : origine de l'ouverture
    if isinstance(r.get("empreinte"), str) and re.fullmatch(r"[0-9a-f]{16}", r["empreinte"]):
        out["empreinte"] = r["empreinte"]
    if r.get("origine") in ("administrateur", "assistance"):
        out["origine"] = r["origine"]
    # V-B1 : nombre de règles d'inspection locales avant / après
    if isinstance(r.get("regles"), list) and len(r["regles"]) == 2 and all(isinstance(x, int) and not isinstance(x, bool)
                                                                            for x in r["regles"]):
        out["regles"] = r["regles"]
    return out


def _dict(v):
    return v if isinstance(v, dict) else {}
CLES_ETAT_PORTAIL = ("statut", "options", "propositions", "expire", "dernier_rapport", "derniere_sauvegarde", "erreur", "operation", "ignorees",
                     "restauration", "non_sauvegardes")


# PF-B6 (revue du 17/12, restauration) : etat.json est écrit par le service du portail : chaque clé relayée à
# l'interface a SON type (sinon elle est omise) ; une valeur d'un autre type ne fait plus tomber la page /portail
TYPES_ETAT_PORTAIL = {"statut": str, "options": dict, "propositions": dict, "expire": (str, int, float),
                      "dernier_rapport": (int, float), "derniere_sauvegarde": (int, float), "erreur": str,
                      "operation": dict, "ignorees": dict}


def _etat_portail_type(e):
    out = {}
    for k, t in TYPES_ETAT_PORTAIL.items():
        v = e.get(k)
        if isinstance(v, t) and not isinstance(v, bool):
            out[k] = v[:200] if isinstance(v, str) else v
    if "operation" in out:
        out["operation"] = {k: str(v)[:60] for k, v in out["operation"].items()
                            if k in ("quoi", "resultat", "quand") and isinstance(v, str)}
        # W-B5 (vérification de 732d921, 17/12) : « en cours » sans unité active = unité tuée sans résultat
        if out["operation"].get("resultat") == "en_cours" and not portail_occupe():
            out["operation"]["resultat"] = "interrompue"
    # W-B9 : fichiers non sauvegardés (contrôle de la restauration), noms seulement
    ns = e.get("non_sauvegardes")
    if isinstance(ns, list):
        out["non_sauvegardes"] = [x for x in ns if isinstance(x, str) and re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,63}(?:/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,63}){0,3}", x)][:50]
    for k in ("options", "propositions"):
        if k in out:
            out[k] = {x: v for x, v in out[k].items() if x in OPTIONS_PORTAIL and isinstance(v, bool)}
    # V-B6 (vérification de 937cc39, 17/12) : structure INTERNE contrôlée aussi. « ignorees » : texte court + liste de
    # noms de clés ; horodatages bornés (1970 → 2100) : la page ne peut plus tomber en erreur 500 (bouton « Délier »)
    if "ignorees" in out:
        ig = out["ignorees"]
        cles = ig.get("cles") if isinstance(ig.get("cles"), list) else []
        out["ignorees"] = {"quand": ig["quand"][:40] if isinstance(ig.get("quand"), str) else "",
                           "cles": [c for c in cles if isinstance(c, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", c)][:40]}
    for k in ("dernier_rapport", "derniere_sauvegarde"):
        if k in out and not 0 <= out[k] <= 4102444800:
            del out[k]
    if isinstance(out.get("expire"), (int, float)) and not 0 <= out["expire"] <= 4102444800:
        del out["expire"]
    return out


def a_portail_etat(p):
    conf = lire_json_sur(CONF_PORTAIL, {}, 64 * 1024)
    e = _etat_portail_type(lire_json_sur(ETAT_PORTAIL, {}, 1024 * 1024))
    try:   # PF-B8 : code de récupération non consulté effacé au bout d'1 h (le service du portail ne le voit plus)
        if time.time() - os.path.getmtime(CODE_A_MONTRER) > 3600:
            os.remove(CODE_A_MONTRER)
    except OSError:
        pass
    relie = bool(conf.get("jeton"))
    code = ""
    # B7 (revue du 17/12) : le code n'est rendu (et effacé) que sur demande EXPLICITE de la page qui l'affiche ;
    # tout autre appel (transparence, contrôle de l'option sauvegarde…) le laisse en place
    if relie and p.get("montrer_code") is True:   # le code de récupération est montré UNE fois, puis effacé
        b = lire_sur(CODE_A_MONTRER, 64)
        if b is not None:
            try:
                os.remove(CODE_A_MONTRER)
            except OSError:
                pass
            code = b.decode("ascii", "replace").strip()
    lic = str(conf.get("licence", ""))
    return {"relie": relie, "site": str(conf.get("site", ""))[:200], "licence_fin": lic[-4:] if lic else "",
            "url": str(conf.get("url", ""))[:400],
            # N4 : « restauration » vient du dossier root de la restauration, jamais de l'état du service du portail
            "etat": dict({k: e[k] for k in CLES_ETAT_PORTAIL if k in e and k != "restauration"},
                         **({"restauration": resume_restauration()} if relie else {})),
            "verification": lire_json_sur(VERIFICATION, {}, 64 * 1024),
            "accords": sorted(k for k in _dict(lire_json_sur(ACCORDS_PORTAIL, {}, 64 * 1024)) if k in OPTIONS_PORTAIL),
            "code": code if re.fullmatch(r"[A-Z0-9-]{20,40}", code) else ""}

# ------------------------------------------------------------------ abonnement (ABO, 11/12/2026)
# Une seule action, « abonnement » : lire (fichier local, AUCUN réseau) ; offres et etat (lecture au portail, sans
# code) ; paiement, resiliation, reprise, activation (engagement ou liaison : code exigé, voir SENSIBLES).
# Aucune adresse n'est prise de l'interface : le portail est celui de ianpf.conf (PORTAIL_URL, root) ou l'adresse
# publiée. La clé saisie et l'offre passent par un fichier root 0600 effacé à la lecture, jamais en argument.
OFFRES_ABONNEMENT = ("mois", "an", "2ans")
OPS_ABONNEMENT_SENSIBLES = ("paiement", "resiliation", "reprise", "activation")
CLES_ETAT_ABONNEMENT = ("offres", "abonnement", "paiement", "suivi_jusqu", "operation", "liaison", "sans_objet", "maj", "pause_jusqu")


# PF-M1 / PF-H3 appliqués à l'abonnement (17/12) : les deux unités tournaient en root SANS durcissement. Elles
# n'écrivent que /etc/ianpf (liaison : portail.json, PORTAIL_URL, abonnement-installation), /var/lib/ianpf (état,
# journal) et le dossier de la restauration (demande lue et effacée, code de récupération à montrer)
PROPRIETES_ABONNEMENT = ("ProtectSystem=strict", "ReadWritePaths=/etc/ianpf /var/lib/ianpf",
                         "ReadWritePaths=-" + DOSSIER_RESTAURATION) + _PROPRIETES_COMMUNES
# W-B10 (vérification de 732d921, 17/12) : moindre privilège. « offres » n'écrit que son résultat (dossier du portail) et
# le verrou commun : ni /etc/ianpf, ni le dossier de la restauration. « etat » peut relier la box (portail.json, code
# de récupération) : il garde le jeu d'écriture.
PROPRIETES_ABONNEMENT_LECTURE = ("ProtectSystem=strict", "ReadWritePaths=" + DOSSIER_PORTAIL,
                                 "ReadWritePaths=-/var/lib/ianpf/.verrou") + _PROPRIETES_COMMUNES


def demande_abonnement_en_attente():
    """une demande d'abonnement déposée et pas encore lue (moins de 5 min) n'est jamais remplacée par une autre : les
    deux unités lisent le même fichier ; une fois lu (effacé), l'autre opération redevient possible"""
    try:
        return time.time() - os.lstat(DEMANDE_ABONNEMENT).st_mtime < 300
    except OSError:
        return False


def a_abonnement(p):
    op = texte(p, "op", 16)
    if op == "lire":
        e = lire_json_sur(ETAT_ABONNEMENT, {}, 256 * 1024)
        return {"etat": {k: e[k] for k in CLES_ETAT_ABONNEMENT if k in e},
                "en_cours": unite_active(UNITE_ABONNEMENT), "suivi": unite_active(UNITE_ABONNEMENT_SUIVI)}
    agent = [PY, "-I", AGENT_ABONNEMENT]
    desc = "IA-N Pare-feu - abonnement"
    if op in ("offres", "etat", "resiliation", "reprise"):
        ok = lancer_unite(UNITE_ABONNEMENT, [*agent, op], desc, netns=True,
                          proprietes=PROPRIETES_ABONNEMENT_LECTURE if op == "offres" else PROPRIETES_ABONNEMENT)
    elif op == "paiement":
        offre, langue = texte(p, "offre", 8), texte(p, "langue", 2, "fr")
        if offre not in OFFRES_ABONNEMENT:
            raise Refus("parametre")
        if unite_active(UNITE_ABONNEMENT_SUIVI):
            raise Refus("occupe")
        ok = deposer_et_lancer(UNITE_ABONNEMENT_SUIVI, {"action": "paiement", "offre": offre,
                               "langue": langue if langue in ("fr", "en") else "en"}, [*agent, "paiement", "--demande"],
                               desc, netns=True, proprietes=PROPRIETES_ABONNEMENT, chemin=DEMANDE_ABONNEMENT,
                               occupe=lambda: unite_active(UNITE_ABONNEMENT_SUIVI) or demande_abonnement_en_attente())
    elif op == "activation":
        licence = re.sub(r"\s", "", texte(p, "licence", 80)).upper()
        if not RE_LICENCE.fullmatch(licence):
            raise Refus("licence")
        if unite_active(UNITE_ABONNEMENT):
            raise Refus("occupe")
        ok = deposer_et_lancer(UNITE_ABONNEMENT, {"action": "activation", "licence": licence},
                               [*agent, "activation", "--demande"], desc, netns=True, proprietes=PROPRIETES_ABONNEMENT,
                               chemin=DEMANDE_ABONNEMENT,
                               occupe=lambda: unite_active(UNITE_ABONNEMENT) or demande_abonnement_en_attente())
    else:
        raise Refus("parametre")
    if not ok:
        raise Refus("occupe")
    return {}

# ------------------------------------------------------------------ assistant IA
def a_ia_lire(p):
    """Réglages SANS aucune clé (ni en clair, ni chiffrée) : seulement QUELS fournisseurs ont une clé enregistrée."""
    c = lire_json_sur(IA_CONF, {"fournisseur": "aucune", "droits": "lecture"}, 64 * 1024)
    cles = c.get("cles") if isinstance(c.get("cles"), dict) else {}
    presentes = sorted(k for k, v in cles.items() if k in FOURNISSEURS and v)
    if c.get("cle") and c.get("fournisseur") in FOURNISSEURS and c["fournisseur"] not in presentes:
        presentes.append(c["fournisseur"])   # ancienne clé en clair (avant chiffrement), migrée au prochain enregistrement
    return {"conf": {k: v for k, v in c.items() if k not in ("cle", "cles")},
            "cle_presente": c.get("fournisseur") in presentes, "cles_presentes": presentes}


def _cle_secrete_ia():
    """Clé de chiffrement des clés d'API (32 octets, root 0600), créée au premier besoin si install.sh ne l'a pas posée."""
    chemin = os.environ.get("IANPF_IA_CLE_FICHIER") or "/etc/ianpf/secrets/ia-cle"   # variable : essais seulement
    if not os.path.exists(chemin):
        _exiger_root_etc(chemin)   # porte du 17/12 : jamais un dossier de secrets créé au nom d'un autre que root
        os.makedirs(os.path.dirname(chemin), mode=0o700, exist_ok=True)
        fd = os.open(chemin, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(os.urandom(32).hex())


def _locale_installee(nouv):
    """« locale » choisie sans adresse ni modèle : ceux de l'IA locale installée par le bouton, si elle l'est."""
    try:
        import ianpf_ia_locale as L
        e = L.etat(avec_verdict=False)
    except Exception:
        return
    if e.get("installee") and e.get("modele"):
        nouv["adresse"], nouv["modele"], nouv["api"] = L.ADRESSE, e["modele"], "ollama"


def a_ia_conf(p):
    four = texte(p, "fournisseur", 16)
    if four not in FOURNISSEURS:
        raise Refus("parametre")
    ancien = lire_json_sur(IA_CONF, {}, 64 * 1024)
    d = FOURNISSEURS[four]
    nouv = {"fournisseur": four, "droits": "agir" if texte(p, "droits", 16) == "agir" else "lecture",
            "adresse": d.get("adresse", ""), "modele": d.get("modele", ""), "api": d.get("api", "")}
    adr = texte(p, "adresse", 300).strip() if four != "aucune" else ""
    meme_four = ancien.get("fournisseur") == four
    if adr:
        if not RE_ADRESSE_IA.fullmatch(adr):
            raise Refus("adresse")
        # audit interne IA-5 : Mistral, Claude, ChatGPT = adresse OFFICIELLE seulement (adresse libre : « autre », locale)
        if four in ("mistral", "claude", "chatgpt") and adr.rstrip("/") != d.get("adresse", "").rstrip("/"):
            raise Refus("adresse")
        nouv["adresse"] = adr.rstrip("/")
    elif meme_four and isinstance(ancien.get("adresse"), str) and ancien["adresse"]:
        nouv["adresse"] = ancien["adresse"]   # audit RTE-2 : champ non affiché (mode simple) = valeur actuelle gardée
    elif four == "locale":
        _locale_installee(nouv)               # IA locale installée en un clic : son adresse et SON modèle
    # anti-SSRF : l'IA locale (bouclage ou réseau privé) est le SEUL cas où une adresse interne est permise ;
    # tout autre fournisseur : https vers un hôte public (adresse ou nom résolu), jamais le lien local
    if four == "locale":
        if not url_locale(nouv["adresse"]):
            raise Refus("adresse")
    elif four != "aucune":
        defaut = nouv["adresse"] == d.get("adresse") and d.get("adresse", "").startswith("https://")
        if not nouv["adresse"] or not (defaut or url_publique(nouv["adresse"])):
            raise Refus("adresse")
    hote = (decouper_url(nouv["adresse"]) or ("", "", None))[1]
    ue = four == "locale" or hote == "api.mistral.ai"
    nouv["hors_ue"] = four != "aucune" and not ue
    meme_cible = ancien.get("fournisseur") == four and ancien.get("adresse") == nouv["adresse"]
    if nouv["hors_ue"] and texte(p, "consentement", 3) != "oui" and not (meme_cible and ancien.get("consentement")):
        raise Refus("consentement")
    # consentement déjà donné pour CE service à CETTE adresse : gardé tel quel (date d'origine), sinon daté maintenant
    nouv["consentement"] = (ancien.get("consentement") if meme_cible and ancien.get("consentement")
                            and texte(p, "consentement", 3) != "oui" else time.strftime("%Y-%m-%d %H:%M:%S")) \
        if nouv["hors_ue"] else ""
    mod = texte(p, "modele", 100).strip()
    if mod and re.fullmatch(r"[A-Za-z0-9._:/-]{1,100}", mod):
        nouv["modele"] = mod
    elif not mod and meme_four and isinstance(ancien.get("modele"), str) and ancien["modele"]:
        nouv["modele"] = ancien["modele"]     # audit RTE-2 : modèle non affiché = modèle actuel gardé
    cle = texte(p, "cle", 300).strip()
    import ianpf_ia
    # clés CHIFFRÉES (AES-256-GCM), une par fournisseur, liées à leur fournisseur ; jamais réaffichées
    cles = {k: v for k, v in (ancien.get("cles") or {}).items() if k in FOURNISSEURS and isinstance(v, str)} \
        if isinstance(ancien.get("cles"), dict) else {}
    _cle_secrete_ia()
    if ancien.get("cle") and ancien.get("fournisseur") in FOURNISSEURS and ancien["fournisseur"] not in cles:
        cles[ancien["fournisseur"]] = ianpf_ia.chiffrer_cle(ancien["cle"], ancien["fournisseur"])   # migration
    if four == "autre" and not meme_cible:
        cles.pop("autre", None)   # « autre » : la clé ne suit jamais vers une nouvelle adresse (IA-5 : même en
        #                           revenant à « autre » depuis un autre fournisseur)
    if four in ("mistral", "claude", "chatgpt") and nouv["adresse"] != d.get("adresse"):
        cles.pop(four, None)      # audit RTE-4 : la clé d'un service nommé ne suit jamais une adresse non officielle
    if ianpf_ia.RE_CLE_API.fullmatch(cle or ""):
        try:   # audit interne IA-3/IA-5 (D-IA3) : clé liée au fournisseur ET à l'hôte de l'adresse (format v2)
            cles[four] = ianpf_ia.chiffrer_cle(cle, four, nouv["adresse"])
        except ValueError:
            raise Refus("adresse")
    elif cle:
        raise Refus("cle")
    if cles:
        nouv["cles"] = ianpf_ia.migrer_cles({**nouv, "cles": cles})   # ancienne clé v1 du fournisseur courant -> v2
    ecrire_json_root(IA_CONF, nouv)
    C.evenement("info", "admin", machine(p), "msg.ia_config", auteur="administrateur", four=four, droits=nouv["droits"])
    systemctl("restart" if four != "aucune" else "stop", "ianpf-ia")
    return {}


# ------------------------------------------------------------------ « Tester » une clé de service en ligne
# GET /v1/models chez le fournisseur (adresse FIXE de FOURNISSEURS ; « autre » : adresse publique enregistrée ou
# donnée en mode avancé, contrôle anti-SSRF). Aucune alerte ni donnée du réseau n'est envoyée. Sans code (rien ne
# change sur le pare-feu), mais plafonné : TESTS_IA par minute, toutes sessions confondues.
TESTS_IA = (10, 60)
TESTS_IA_FAITS = collections.deque()
VERROU_TESTS_IA = threading.Lock()


def a_ia_tester(p):
    four = texte(p, "fournisseur", 16)
    if four not in FOURNISSEURS or four in ("aucune", "locale"):
        raise Refus("parametre")
    with VERROU_TESTS_IA:
        now = time.monotonic()
        while TESTS_IA_FAITS and TESTS_IA_FAITS[0] < now - TESTS_IA[1]:
            TESTS_IA_FAITS.popleft()
        if len(TESTS_IA_FAITS) >= TESTS_IA[0]:
            raise Refus("occupe")
        TESTS_IA_FAITS.append(now)
    import ianpf_ia
    conf = lire_json_sur(IA_CONF, {}, 64 * 1024)
    d = FOURNISSEURS[four]
    adresse = d.get("adresse", "")
    if four == "autre":
        adr = texte(p, "adresse", 300).strip().rstrip("/")
        adresse = adr or (conf.get("adresse", "") if conf.get("fournisseur") == "autre" else "")
        if not adresse or not RE_ADRESSE_IA.fullmatch(adresse) or not url_publique(adresse):
            raise Refus("adresse")
    cle = texte(p, "cle", 300).strip()
    if not cle:   # rien de collé : on teste la clé déjà enregistrée pour CE fournisseur (jamais réaffichée)
        cle = ianpf_ia.cle_de({**conf, "fournisseur": four}) if (four != "autre" or (
            conf.get("fournisseur") == "autre" and adresse == conf.get("adresse"))) else ""   # audit interne IA-5
        if not cle:
            raise Refus("cle_absente")
    elif not ianpf_ia.RE_CLE_API.fullmatch(cle):
        return {"resultat": "cle_refusee"}
    return {"resultat": ianpf_ia.tester_service(d.get("api", "openai"), adresse, cle)}

# ------------------------------------------------------------------ IA locale en un clic (agent/ianpf_ia_locale.py)
# Action FERMÉE : op ∈ {etat, installer, annuler, desinstaller} et RIEN d'autre (aucun paramètre libre : adresses,
# empreintes et modèle viennent du fichier ÉPINGLÉ de la version et du matériel). « installer » = reconfirmation par
# code (SENSIBLES) ; le travail lourd tourne dans l'unité passagère durcie UNITE_IA_LOCALE, les téléchargements sous
# l'utilisateur dédié ianpf-ollama. annuler / desinstaller retirent du pouvoir : sans code.
OPS_IA_LOCALE = ("etat", "installer", "annuler", "desinstaller")
CHAMPS_IA_LOCALE = {"op", "session", "ip"}
DURCI_IA_LOCALE = ("NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes",
                   "ReadWritePaths=/opt/ianpf-ia-locale /var/lib/ianpf-ia-locale /var/lib/ianpf /etc/ianpf /etc/systemd/system",
                   "InaccessiblePaths=-/etc/ianpf/admin.json -/etc/ianpf/secrets -/etc/ianpf/vpn -/etc/ianpf/tls "
                   "-/etc/ianpf/portail.json -/var/lib/ianpf/auth-verrou.json -/srv/ianpf-sauvegardes",
                   "ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectKernelLogs=yes", "ProtectClock=yes",
                   "ProtectHostname=yes", "RestrictNamespaces=yes", "RestrictRealtime=yes",
                   # PAS de RestrictSUIDSGID : son filtre répond ENOSYS à openat2, que GNU tar utilise pour extraire
                   # (« Cannot open: Function not implemented », banc 09/12/2026) ; les bits setuid/setgid sont retirés
                   # de chaque fichier extrait (mode & 0o755, ianpf_ia_locale.installer_moteur), sans CAP_FSETID
                   "LockPersonality=yes", "SystemCallArchitectures=native", "PrivateDevices=yes",
                   "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
                   # préfixes écrits en clair : systemd-run (unité passagère) refuse les noms « link-local » /
                   # « multicast » (« Failed to parse IP address prefix », systemd 259, banc 09/12/2026)
                   "IPAddressDeny=169.254.0.0/16 fe80::/10 224.0.0.0/4 ff00::/8",
                   "CapabilityBoundingSet=CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE CAP_SETUID CAP_SETGID CAP_KILL",
                   "Nice=10", "IOSchedulingClass=idle", "UMask=0022", "RuntimeMaxSec=86400")


def a_ia_locale(p):
    if set(p) - CHAMPS_IA_LOCALE:
        raise Refus("parametre")        # aucun paramètre libre (adresse, empreinte, modèle…) n'est accepté
    op = texte(p, "op", 16)
    if op not in OPS_IA_LOCALE:
        raise Refus("parametre")
    import ianpf_ia_locale as L
    en_cours = unite_active(L.UNITE_OP)
    if op == "etat":
        return {"etat": L.etat(en_cours=en_cours)}
    if op == "annuler":
        if en_cours:
            systemctl("stop", L.UNITE_OP, delai=60)
        L.marquer_annule()
        return {}
    if en_cours:
        raise Refus("occupe")
    if op == "desinstaller":
        # dans l'unité durcie, pas ici : ce service ne peut écrire ni /opt, ni /etc/systemd/system (ProtectSystem=strict),
        # l'effacement échouait en silence (banc 09/12/2026) ; on attend la fin (réponse synchrone, comme avant)
        if not lancer_unite(L.UNITE_OP, [PY, "-I", os.path.join(AGENT_DIR, "ianpf_ia_locale.py"), "desinstaller"],
                            "IA-N Pare-feu - désinstallation de l'IA locale", proprietes=DURCI_IA_LOCALE):
            raise Refus("occupe")
        for _ in range(240):
            time.sleep(0.5)
            if not unite_active(L.UNITE_OP):
                break
        return {}
    v = L.verdict()                   # installer : matériel, place, fichier épinglé vérifiés AVANT de lancer
    if not v["possible"]:
        raise Refus(v["raison"] or "materiel")
    L.ecrire_etat(etape="materiel", erreur="", modele=v["modele"], nom=v["nom"], version=v["version"])
    # ReadWritePaths de l'unité durcie : ces dossiers (posés par install.sh, gardés par la désinstallation) doivent
    # exister AVANT son lancement, sinon échec 226/NAMESPACE ; ce service (ProtectSystem=strict) ne peut les créer
    if not (os.path.isdir(L.OPT) and os.path.isdir(L.VAR)):
        L.ecrire_etat(etape="echec", erreur="interne")
        raise Refus("interne")
    if not lancer_unite(L.UNITE_OP, [PY, "-I", os.path.join(AGENT_DIR, "ianpf_ia_locale.py"), "installer"],
                        "IA-N Pare-feu - installation de l'IA locale", proprietes=DURCI_IA_LOCALE):
        L.ecrire_etat(etape="echec", erreur="occupe")
        raise Refus("occupe")
    C.evenement("info", "admin", machine(p), "msg.ia_locale_installation", auteur="administrateur", modele=v["modele"])
    return {}


VERROU_IA = threading.Lock()


def a_ia_decision(p):
    ident = texte(p, "id", 32)
    if not re.fullmatch(r"[0-9a-f]{12}", ident):
        raise Refus("parametre")
    accepter = booleen(p, "accepter")
    if not VERROU_IA.acquire(blocking=False):   # « suricata -T » peut durer : une décision à la fois
        raise Refus("occupe")
    try:
        import ianpf_ia
        if accepter:   # audit interne IA-14 : cible revérifiée côté root avant d'agir au nom de l'administrateur
            props = ianpf_ia.lire(ianpf_ia.PROPS, [])
            prop = next((x for x in props if isinstance(x, dict) and x.get("id") == ident
                         and x.get("statut") == "attente"), None) if isinstance(props, list) else None
            if prop and prop.get("type") in ("isoler", "bloquer_ip"):
                cible = str(prop.get("cible", ""))
                if prop["type"] == "isoler" and not C.interne(cible):
                    raise Refus("adresse")
                if prop["type"] == "bloquer_ip" and (not C.ipv4(cible) or C.interne(cible)):
                    raise Refus("adresse")
                # ZONE-CIBLES-RÉSEAU point 2 : la proposition garde le repère de l'alerte qui l'a fait naître ; elle
                # doit exister, avoir moins de 24 h (l'administrateur décide dans la journée) et viser CETTE cible
                motif = C.verifier_alerte(prop.get("alerte", ""), cible, fenetre=86400)
                if motif:
                    journal("ia_decision %s %s refusée : %s" % (prop["type"], cible, motif))
                    raise Refus("cible_non_prouvee")
                protegee = C.protegees_ia().get(cible, "")
                if protegee and not booleen(p, "forcer"):   # machine que l'IA seule n'aurait jamais pu toucher
                    raise Refus("cible_protegee")
        return {"fait": bool(ianpf_ia.decider(ident, accepter, auteur="administrateur"))}
    finally:
        VERROU_IA.release()


# ------------------------------------------------------------------ autodéfense autonome (docs/IA-AUTONOME.md)
# Une seule action « autodefense », LISTE FERMÉE d'opérations. Ce qui DONNE du pouvoir à l'IA ou libère une
# machine exige le code (SENSIBLES : activer, reprendre, annuler, annuler_un, reglages) ; ce qui en RETIRE
# passe sans code et tout de suite (suspendre, desactiver) ; confirmer un isolement (le rendre permanent) aussi.
OPS_AUTODEFENSE = ("etat", "materiel", "activer", "desactiver", "suspendre", "reprendre", "annuler", "annuler_un",
                   "confirmer", "reglages")
OPS_AUTODEFENSE_SENSIBLES = ("activer", "reprendre", "annuler", "annuler_un", "reglages",
                             "confirmer")   # audit interne IA-14 : rendre définitif un isolement de l'IA = code
REGLAGES_AUTODEFENSE = ("POSTES_ADMIN", "SERVEURS_CRITIQUES", "POSTES_ADMIN_MAC")
RE_MAC = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")


def _couples_ip_mac(v, postes):
    """VPN-17 : « ip=mac » séparés par des espaces ; IPv4 de POSTES_ADMIN seulement, MAC en minuscules (ni nulle ni
    de diffusion), une seule MAC par IP, 64 couples au plus."""
    if v != " ".join(v.split()) or len(v.split()) > 64:
        return False
    vues = set()
    for x in v.split():
        ip, sep, mac = x.partition("=")
        if not sep or not C.ipv4(ip) or ip in vues or ip not in postes or not RE_MAC.fullmatch(mac) \
                or mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            return False
        vues.add(ip)
    return True


def _liste_ipv4(v):
    return v == " ".join(v.split()) and len(v.split()) <= 64 and all(C.ipv4(x) for x in v.split())


def a_autodefense(p):
    op = texte(p, "op", 16)
    if op not in OPS_AUTODEFENSE:
        raise Refus("parametre")
    import ianpf_ia
    if op == "etat":
        conf_ia = lire_json_sur(IA_CONF, {}, 64 * 1024)
        c = C.lire_conf()
        mat = ianpf_ia.etat_materiel()
        installes = ianpf_ia.modeles_installes(conf_ia.get("adresse", "")) if conf_ia.get("api") == "ollama" else None
        en_cours = [{"type": t, "cible": cible, "jusqu": v.get("jusqu", 0), "depuis": v.get("depuis") or "",
                     "raison": str(v.get("raison", ""))[:300], "confirme": bool(v.get("confirme_par"))}
                    for t, cible, v in C.actions_ia_en_cours()]
        return {"conf": C.autodefense_conf(), "suspendue": C.autodefense_suspendue(), "active": C.autodefense_active(),
                "fournisseur": conf_ia.get("fournisseur", "aucune"), "modele": conf_ia.get("modele", ""),
                "compteurs": C.compteurs_ia(), "en_cours": en_cours, "duree_ia": C.DUREE_IA,
                "materiel": mat.get("materiel", {}), "conseil": mat.get("conseil", {}), "installes": installes,
                "reglages": {k: c.get(k, "") for k in REGLAGES_AUTODEFENSE}}
    if op == "materiel":
        return {"materiel": ianpf_ia.etat_materiel(rafraichir=True)}
    if op == "activer":
        if lire_json_sur(IA_CONF, {}, 64 * 1024).get("fournisseur", "aucune") == "aucune":
            raise Refus("ia_absente")
        C.autodefense_regler(True, auteur="administrateur")
        systemctl("restart", "ianpf-ia")
        return {}
    if op == "desactiver":
        C.autodefense_regler(False, auteur="administrateur")
        return {}
    if op == "suspendre":   # interrupteur humain prioritaire : sans code, effet immédiat (fichier lu à chaque action)
        C.suspendre_ia(auteur="administrateur")
        return {}
    if op == "reprendre":
        C.reprendre_ia(auteur="administrateur")
        return {}
    if op == "annuler":
        n = C.annuler_ia(auteur="administrateur")
        return {"machines": n[0], "adresses": n[1], "domaines": n[2]}
    if op in ("annuler_un", "confirmer"):
        cible = texte(p, "cible", 253).strip().lower()
        if not (C.ipv4(cible) or C.RE_DOMAINE.match(cible)):
            raise Refus("adresse")
        if op == "confirmer":
            return {"fait": bool(C.confirmer_ia(cible, auteur="administrateur"))}
        return {"fait": any(C.annuler_ia(auteur="administrateur", seulement=cible))}
    # reglages : postes administrateur et serveurs critiques (jamais isolés par une IA)
    reg = p.get("reglages")
    if not isinstance(reg, dict) or not reg or not set(reg) <= set(REGLAGES_AUTODEFENSE):
        raise Refus("parametre")
    postes = set((reg.get("POSTES_ADMIN") if isinstance(reg.get("POSTES_ADMIN"), str)
                  else C.lire_conf().get("POSTES_ADMIN", "")).split())
    for k, v in reg.items():
        if not isinstance(v, str) or len(v) > 1500:
            raise Refus("reglage")
        if not (_couples_ip_mac(v, postes) if k == "POSTES_ADMIN_MAC" else _liste_ipv4(v)):
            raise Refus("reglage")
    # POSTES_ADMIN_MAC d'abord : si l'écriture le refuse (C.ecrire_conf sans « = » permis), rien d'autre n'est changé
    for k, v in sorted(reg.items(), key=lambda kv: kv[0] != "POSTES_ADMIN_MAC"):
        try:
            C.ecrire_conf(k, v)
        except ValueError:
            raise Refus("reglage")
    C.evenement("info", "admin", machine(p), "msg.ia_postes_admin", auteur="administrateur")
    return {"changes": sorted(reg)}

# ------------------------------------------------------------------ lectures (fichiers root, liste fermée)
LECTURES = {   # nom -> (chemin, octets au plus, derniers octets ?)
    "evenements": ("/var/lib/ianpf/evenements.jsonl", 2_000_000, True),
    "etat": ("/var/lib/ianpf/etat.json", 2_000_000, False),
    "inventaire": ("/var/lib/ianpf/inventaire.json", 4_000_000, False),
    "ia-propositions": ("/var/lib/ianpf/ia/ia-propositions.json", 1_000_000, False),
    "resilience-garde": ("/var/lib/ianpf/resilience-garde.json", 64_000, False),
    "antivirus-garde": ("/var/lib/ianpf/antivirus-garde.json", 16_000, False),   # ANTIVIRUS INACTIF (10/12/2026)
    "inspection-gel": ("/var/lib/ianpf/inspection-gel.json", 4_000, False),   # GEL-SURICATA : inspection en panne ?
    "dns-menaces": ("/var/lib/ianpf/dns-menaces.json", 4_000, False),   # LISTES-RÉFÉRENCE : filtrage DNS des menaces inactif ?
    "videur-etat": ("/var/lib/ianpf/videur-etat.json", 16_000, False),   # VIDEUR -t : dernier réglage du videur refusé ?   # D16 : bandeau « Protection en panne »
    "ia-etat": ("/var/lib/ianpf/ia/ia-etat.json", 256_000, False),
    "listes-maj": ("/var/lib/ianpf/listes-maj", 256, False),
    "maj-etat": ("/var/lib/ianpf/maj/etat.json", 64_000, False),
    "stats-envoyes": ("/var/lib/ianpf/stats/stats-envoyes.jsonl", 400_000, True),   # AA-B4 : dossier stats/
    "portail-envoyes": ("/var/lib/ianpf/portail/envoyes.jsonl", 400_000, True),   # V-H1 : dans le dossier du service
    "ia-envoyes": ("/var/lib/ianpf/ia/ia-envoyes.jsonl", 400_000, True),
    "ia-autodefense": ("/var/lib/ianpf/ia/ia-autodefense.jsonl", 600_000, True),   # décisions de l'autodéfense
    "noms": ("/var/lib/ianpf/noms.json", 256_000, False),
    "postes": ("/var/lib/ianpf/postes.json", 1_000_000, False),
    "switch-ports": ("/var/lib/ianpf/switch-ports.json", 512_000, False),
}


RE_MAC_RENOM = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")
RE_NOM_RENOM = re.compile(r"[\w .()'&+,/@-]{0,40}", re.U)


def a_renommer(p):
    """Nom lisible donné par l'administrateur (source commune : noms.json). Nom vide = retour au nom détecté."""
    mac = texte(p, "mac", 17).strip().lower()
    nom = texte(p, "nom", 40).strip()
    if not RE_MAC_RENOM.fullmatch(mac) or not RE_NOM_RENOM.fullmatch(nom):
        raise Refus("parametre")
    chemin = "/var/lib/ianpf/noms.json"
    with C.Verrou():
        try:
            noms = json.load(open(chemin, encoding="utf-8"))
            if not isinstance(noms, dict):
                noms = {}
        except (OSError, ValueError):
            noms = {}
        if nom:
            noms[mac] = nom
        else:
            noms.pop(mac, None)
        if len(noms) > 5000:
            raise Refus("parametre")
        ecrire_json_root(chemin, noms, 0o640)
    # noms DNS locaux <nom>.lan (page Adresses IP) : régénérés tout de suite ; sinon la veille ianpf-adresses
    # les reprend à son prochain tour (une minute au plus). Ne fait jamais échouer le renommage.
    try:
        adresses_mod().appliquer(dns_immediat=True)
    except Exception as e:
        journal("renommer : noms locaux non régénérés :", type(e).__name__)
    return {"fait": True}


def a_lire(p):
    nom = texte(p, "fichier", 32)
    if nom not in LECTURES:
        raise Refus("parametre")
    chemin, maxi, fin = LECTURES[nom]
    b = lire_sur(chemin, maxi, fin)
    if nom == "evenements" and (b is None or len(b) < maxi):
        # audit résilience RES-1 (demande D8) : juste après une rotation par taille, le journal neuf est presque vide ;
        # le complément est pris à la FIN de evenements.jsonl.1 (lignes entières seulement)
        reste = maxi - len(b or b"")
        avant = lire_sur(chemin + ".1", reste, True) if reste > 4096 else None   # 1re ligne coupée déjà jetée
        if avant:
            b = avant + (b or b"")
    if b is None:
        return {"existe": False, "texte": ""}
    return {"existe": True, "texte": b.decode("utf-8", "replace")}


def a_etat_reinitialiser(p):
    """Audit résilience (demande D8) : sortie MANUELLE de l'arrêt fermé quand l'état de la box est illisible. Le
    fichier abîmé est gardé à part, un état vide est écrit ; les règles nftables en place ne sont pas touchées.
    Code exigé (SENSIBLES)."""
    return {"fait": bool(C.reinitialiser_etat_illisible(auteur="administrateur"))}


def a_empreintes(p):
    def empreinte(chemin):
        b = lire_sur(chemin, 16384)
        if not b:
            return ""
        m = re.search(rb"-----BEGIN PUBLIC KEY-----(.+?)-----END PUBLIC KEY-----", b, re.S)
        if not m:
            return ""
        try:
            der = base64.b64decode(b"".join(m.group(1).split()), validate=True)
        except ValueError:
            return ""
        h = hashlib.sha256(der).hexdigest()
        return "SHA256:" + " ".join(h[i:i + 8] for i in range(0, 64, 8))
    return {"cle": empreinte(CLE), "cle_secours": empreinte(CLE_SECOURS)}


def a_courriels_refuses(p):
    depuis = p.get("depuis", 0)
    if not isinstance(depuis, (int, float)) or isinstance(depuis, bool):
        raise Refus("parametre")
    b = lire_sur(RSPAMD_LOG, 5_000_000, True)
    if b is None:
        return {"n": 0}
    n = 0
    for l in b.decode("utf-8", "replace").splitlines():
        if "rspamd_task_write_log" not in l or "(reject)" not in l:
            continue
        try:
            t = time.mktime(time.strptime(l[:19], "%Y-%m-%d %H:%M:%S"))
        except ValueError:
            continue
        n += t >= depuis
    return {"n": n}


def a_exemple_stats(p):
    try:
        import ianpf_stats
        return {"exemple": json.dumps(ianpf_stats.message("actif", ianpf_stats.lire_etat()), ensure_ascii=False, indent=1)}
    except Exception:
        return {"exemple": ""}


def a_droits(p):
    return {"fait": reparer_droits()}


VERSION_PROTOCOLE = 1


def a_ping(p):
    return {"protocole": VERSION_PROTOCOLE}

# ------------------------------------------------------------------ filtrage web par catégories (agent/ianpf_categories.py)
# ZONE-CIBLES-RÉSEAU point 3 : deux unités distinctes (avant : une seule « ianpf-categories-operation » mixte)
#   maj       : télécharge les listes -> espace réseau de la box (NetworkNamespacePath)
#   appliquer : compile et recharge Unbound -> AUCUN réseau (PrivateNetwork=yes) : fichiers, unbound-control sur
#               /run/ianpf-unbound.ctl (socket Unix) et systemctl (D-Bus, socket Unix) seulement
UNITE_WEB_MAJ = "ianpf-categories-maj-operation"
UNITE_WEB_APPLIQUER = "ianpf-categories-appliquer"
PROPRIETES_WEB_APPLIQUER = ("PrivateNetwork=yes",)


def a_web(p):
    """Filtrage web par catégories : opérations revalidées dans ianpf_categories.action (liste fermée)."""
    import ianpf_categories as W
    try:
        r = W.action(p)
    except W.Refus as e:
        raise Refus(e.code)
    lancer = r.pop("lancer", None)
    if lancer in ("appliquer", "maj"):
        cmd = [PY, "-I", os.path.join(AGENT_DIR, "ianpf_categories.py"), lancer]
        if lancer == "maj":
            lance = lancer_unite(UNITE_WEB_MAJ, cmd, "IA-N Pare-feu - filtrage web : telechargement", netns=True)
        else:
            lance = lancer_unite(UNITE_WEB_APPLIQUER, cmd, "IA-N Pare-feu - filtrage web : application",
                                 proprietes=PROPRIETES_WEB_APPLIQUER)
        if not lance:
            r["occupe"] = True
    return r

# ------------------------------------------------------------------ règles de pare-feu lisibles (agent/ianpf_regles.py)
RE_JETON_REGLES = re.compile(r"[0-9a-f]{16}")


def a_regles(p):
    """Règles de pare-feu lisibles (agent/ianpf_regles.py) : tout est revalidé là-bas."""
    import ianpf_regles as RG
    op = texte(p, "op", 16)
    try:
        if op == "lire":
            return RG.etat_pour_interface()
        if op == "journal":
            return {"lignes": RG.journal(entier(p, "n", 1, 500))}
        if op == "simuler":
            f = p.get("flux")
            if not isinstance(f, dict) or len(f) > 12 or any(
                    not isinstance(k, str) or len(k) > 16 or not isinstance(v, str) or len(v) > 45 for k, v in f.items()):
                raise Refus("parametre")
            return {"resultat": RG.simuler_depuis(f)}
        if op == "confirmer":
            j = texte(p, "jeton", 16)
            if not RE_JETON_REGLES.fullmatch(j):
                raise Refus("parametre")
            return {"fait": RG.confirmer(j)}
        if op == "changer":
            ch = p.get("changement")
            if not isinstance(ch, dict):
                raise Refus("parametre")
            return RG.changer_et_appliquer(ch, texte(p, "base", 64), auteur="administrateur")
    except RG.ErreurRegles as e:
        return {"refuse": e.code, "detail": e.detail}
    raise Refus("parametre")

# ------------------------------------------------------------------ brique « Système » (agent/ianpf_systeme.py)
def _systeme(p, ops):
    import ianpf_systeme as S
    if not isinstance(p.get("op"), str) or p["op"] not in ops(S):
        raise Refus("parametre")
    try:
        return S.action(p)                 # revalide tout ; écritures dans /etc/ianpf et /var/lib/ianpf seulement
    except S.Refus as e:
        raise Refus(e.code)


def a_systeme(p):
    return _systeme(p, lambda S: S.OPS_ECRITURE)


def a_systeme_lire(p):
    return _systeme(p, lambda S: S.OPS_LECTURE)

# ------------------------------------------------------------------ blocage par pays (agent/ianpf_pays.py)
def a_pays(p):
    import ianpf_pays
    try:
        return ianpf_pays.action(p)
    except ianpf_pays.Refus as e:
        raise Refus(e.code)

# ------------------------------------------------------------------ nettoyeur de boîtes mail (relais validé)
OPS_COURRIER_LONGUES = ("ajouter_imap", "tester_imap", "oauth_code", "decision", "resume", "defi_decision", "defi_liste")


def a_courrier(p):
    """Relais vers ianpf-courrier (socket root seul). Paramètres revalidés ici (valider_requete) ;
    aucun secret ne revient jamais : le service ne renvoie que des états."""
    import ianpf_courrier as CO
    op = texte(p, "op", 32)
    q = p.get("p", {})
    if not isinstance(q, dict):
        raise Refus("parametre")
    try:
        q = CO.valider_requete(op, q)
    except ValueError as e:   # erreur précise d'un champ (« ch_hote_hote »…), jamais la valeur saisie
        raise Refus(str(e) if CO.RE_ERREUR_CHAMP.fullmatch(str(e)) else "parametre")
    r = CO.appeler(op, q, delai=120 if op in OPS_COURRIER_LONGUES else 30)
    if not r.get("ok"):
        e = str(r.get("erreur", ""))
        raise Refus(e if re.fullmatch(r"[a-z_]{1,40}", e) else "courrier")
    r.pop("ok", None)
    return r

# ------------------------------------------------------------------ assistance à distance ElectroniSafe (agent/ianpf_assistance.py)
# Page « Assistance » : état, aperçu du paquet, autoriser (SENSIBLE), accepter une demande (SENSIBLE), refuser,
# révoquer (sans code : retirer un accès ne demande jamais de code). Tout est revalidé dans ianpf_assistance.
# Le démon réseau (utilisateur ianpf-assistance) n'utilise PAS cette socket : il a sa propre socket relais
# (/run/ianpf-assistance/relais.sock), servie plus bas, limitée aux opérations OPS_RELAIS.
def a_assistance(p):
    import ianpf_assistance as AS
    op = texte(p, "op", 16)
    if op not in AS.OPS_INTERFACE:
        raise Refus("parametre")
    q = {"op": op}
    if op == "autoriser":
        q.update(niveau=entier(p, "niveau", 1, 2), duree=entier(p, "duree", 3600, 86400),
                 accord=texte(p, "accord", 8), empreinte=texte(p, "empreinte", 64))
    elif op in ("accorder", "refuser"):
        q["id"] = texte(p, "id", 20)
    elif op == "ticket":   # assistance payante (docs/ASSISTANCE-PAYANTE.md) : problème, diagnostic joint ou non, code (non abonné)
        q.update(texte=texte(p, "texte", 4000), joindre=booleen(p, "joindre"), empreinte=texte(p, "empreinte", 64),
                 code=texte(p, "code", 20), ia=booleen(p, "ia"))   # IA-4 : sans choix explicite, sans IA
    elif op == "message":
        q.update(texte=texte(p, "texte", 2000), humain=booleen(p, "humain"))
    try:
        r = AS.action_interface(q)
    except AS.Refus as e:
        raise Refus(e.code if re.fullmatch(r"[a-z_0-9]{1,40}", str(e.code)) else "echec")
    if op in ("autoriser", "accorder"):   # audit interne IA-15 : donner un accès = évènement important + notification
        C.evenement("important", "admin", machine(p), "msg.config", auteur="administrateur", quoi="assistance " + op)
        try:
            C.prevenir("Assistance ElectroniSafe : accès donné",
                       "Un accès d'assistance vient d'être " + ("ouvert" if op == "autoriser" else "accordé")
                       + " depuis l'interface d'administration. Si ce n'est pas vous : page Assistance, « Révoquer ».")
        except Exception:
            pass
    elif op in ("refuser", "revoquer", "ticket", "prolonger"):
        C.evenement("info", "admin", machine(p), "msg.config", auteur="administrateur")
    return r

# ------------------------------------------------------------------ LISTE FERMÉE
ACTIONS = {
    # mise en service et connexion
    "verifier_code": a_verifier_code, "mise_en_service": a_mise_en_service, "connexion": a_connexion,
    "ports_inventaire": a_ports_inventaire,   # P26-ADMIN : étape « Réseau » de l'assistant
    # réglages, journal, unités
    "conf": a_conf, "evenement": a_evenement, "unite": a_unite, "etat_reinitialiser": a_etat_reinitialiser,
    # réseau
    "isoler": a_isoler, "liberer": a_liberer, "debannir": a_debannir, "bannissements": a_bannissements,
    "debannir_annuler_exception": a_debannir_annuler_exception, "objets": a_objets, "verifier_mdp": a_verifier_mdp,
    "switch_couper_accord": a_switch_couper_accord, "ntfy_jeton": a_ntfy_jeton, "switchs": a_switchs,
    "crowdsec_capi": a_crowdsec_capi,
    "crowdsec_console": a_crowdsec_console,   # travail CS : Console CrowdSec (clé de l'administrateur)
    "courrier_tiers": a_courrier_tiers,
    "antivirus_maj": a_antivirus_maj,
    "inspection_strict": a_inspection_strict,
    "stats_anonymes": a_stats_anonymes,
    "compteur_menaces": a_compteur_menaces, "renommer": a_renommer,
    "adresses": a_adresses, "postes": a_postes, "qos": a_qos, "reseau": a_reseau, "regles": a_regles, "web": a_web,
    # briques intégrées le 07/12/2026, 2e passe (docs/integration/INTEGRATION-2.md) ; VPN : ACTIONS.update plus bas
    "systeme": a_systeme, "systeme_lire": a_systeme_lire, "pays": a_pays, "courrier": a_courrier,
    # sauvegardes, mises à jour, portail
    "sauvegardes": a_sauvegardes, "maj": a_maj, "portail": a_portail, "portail_etat": a_portail_etat,
    "abonnement": a_abonnement,   # ABO (11/12/2026) : page « Abonnement »
    # assistant IA
    "ia_lire": a_ia_lire, "ia_conf": a_ia_conf, "ia_decision": a_ia_decision, "autodefense": a_autodefense,
    "ia_tester": a_ia_tester, "ia_locale": a_ia_locale,
    # lectures
    "lire": a_lire, "empreintes": a_empreintes, "courriels_refuses": a_courriels_refuses,
    "exemple_stats": a_exemple_stats, "droits": a_droits, "ping": a_ping,
    # reconfirmation par code (« mode sudo »)
    "elever": a_elever,
    # assistance à distance (docs/ASSISTANCE.md)
    "assistance": a_assistance,
}
ACTIONS.update(ianpf_vpn.actions_admin(Refus))       # vpn_* : leurs refus deviennent les Refus de ce service

# Actions SENSIBLES : refusées ({"erreur": "elevation_requise"}) sans élévation valable de la session
# fournie (champ « session »). Le contrôle est fait AVANT toute validation ou effet. Pour chaque action :
# None = toujours sensible, sinon fonction(p) -> vrai si CET appel est sensible.
def _conf_sensible(p):
    reg = p.get("reglages")   # seule la langue se change sans code
    return not (isinstance(reg, dict) and reg and set(reg) <= {"LANGUE"})


SENSIBLES = {
    "conf": _conf_sensible,
    "etat_reinitialiser": None,   # demande D8 : repartir d'un état vide = code exigé
    "ia_conf": None,
    # accepter une proposition de l'IA (isoler, bloquer une adresse, règle Suricata) : code exigé (audit B2) ;
    # la refuser : sans code
    "ia_decision": lambda p: p.get("accepter") is not False,
    "autodefense": lambda p: p.get("op") in OPS_AUTODEFENSE_SENSIBLES,   # donner du pouvoir à l'IA / libérer
    # IA locale : installer (téléchargement de plusieurs Go, nouveau service) = code ; désinstaller = code aussi (audit
    # audit interne MAJ-2 : libère le port 11434 qu'un compte local pourrait ensuite occuper) ; état, annuler : sans
    "ia_locale": lambda p: p.get("op") in ("installer", "desinstaller"),
    "portail": lambda p: p.get("op") in ("relier", "delier", "restaurer", "appliquer_restauration", "installer")
    or (p.get("op") == "accord" and p.get("accepter") is not False),   # audit SYS-11 : accepter une option = code
    "maj": lambda p: p.get("op") in ("installer", "retour"),
    # ABO : payer, résilier, reprendre, saisir une clé = code ; lire, offres, etat : sans code
    "abonnement": lambda p: p.get("op") in OPS_ABONNEMENT_SENSIBLES,
    "sauvegardes": lambda p: p.get("op") in ("restaurer", "degeler", "mdp"),
    "liberer": None,
    "debannir": None,   # lever un bannissement = code exigé (comme libérer une machine)
    "debannir_annuler_exception": None,   # D-DEBANNIR-2 : annuler l'exception de 24 h = code exigé
    # isoler : sans code jusqu'au plafond ISOLER_SANS_CODE (mise en sécurité rapide), code exigé au-delà
    "isoler": _isoler_sensible,
    # unite : « stop ianpf-ia » sans code (mise en sécurité) ; « restart ianpf-ia » d'une IA arrêtée = la réactiver
    "unite": _unite_sensible,
    "objets": None,
    "renommer": None,
    # D-SYS-SW-2 : vérifier le mot de passe d'usine d'un appareil (connexion à l'appareil) et couper le port d'un
    # équipement déclaré : code exigé, sans condition ; jeton ntfy (secret) : code exigé
    "verifier_mdp": None,
    "switch_couper_accord": None,
    "ntfy_jeton": None,
    "crowdsec_capi": lambda p: p.get("choix") != "etat",   # D-CAPI-1 : partage CrowdSec = code (lecture libre)
    "crowdsec_console": lambda p: p.get("op") in ("lier", "delier"),   # CS : enrôler / délier = code (état, vérifier : libres)
    "inspection_strict": lambda p: p.get("choix") != "etat",   # GEL-SURICATA : changer = code (lecture libre)
    "antivirus_maj": lambda p: p.get("choix") != "etat",   # FRESHCLAM : couper/activer = code (lecture libre)
    "courrier_tiers": lambda p: p.get("choix") != "etat",  # D-RSPAMD-SURBL : listes de tiers = code (lecture libre)
    "stats_anonymes": lambda p: p.get("choix") != "etat",  # D-STATS-1 : changer le choix = code (lecture libre)
    "switchs": lambda p: p.get("op") != "etat",   # D-SYS-SW-5 : toute écriture (réglage, secret, mode faible) = code
    # briques intégrées le 07/12/2026 (docs/integration/INTEGRATION-1.md) : lecture sans code, tout changement avec
    "adresses": lambda p: p.get("op") in OPS_ADRESSES_SENSIBLES,
    "postes": lambda p: p.get("op") != "etat",
    "qos": lambda p: p.get("op") not in ("etat", "mesurer"),
    "reseau": lambda p: p.get("op") in ("appliquer", "pppoe_secret"),
    "regles": lambda p: p.get("op") == "changer",
    "web": lambda p: p.get("op") in ("politique", "supprimer", "reglages"),
    # 2e passe : système, pays, courrier (lecture sans code, tout changement / secret avec) ; VPN : update plus bas
    "systeme": lambda p: p.get("op") in ("enregistrer", "snmp_secrets", "snmp_nouveaux_secrets"),
    "pays": lambda p: p.get("op") != "etat",
    "courrier": lambda p: p.get("op") in ("ajouter_imap", "tester_imap", "ajouter_oauth", "oauth_code", "reglages",
                                          "defi_reglages", "defi_smtp")   # défi humain : réglages, serveur d'envoi
                          or (p.get("op") == "defi_liste" and isinstance(p.get("p"), dict)
                              and p["p"].get("operation") in ("ajouter", "reconstruire"))    # affaiblir le filtre : code
                          # audit RTE-6 : faire confiance à TOUT un domaine, ou ajouter un expéditeur à la liste blanche
                          or (p.get("op") == "decision" and isinstance(p.get("p"), dict) and p["p"].get("verdict") == "ham"
                              and p["p"].get("portee") == "domaine")
                          or (p.get("op") == "defi_decision" and isinstance(p.get("p"), dict)
                              and p["p"].get("choix") == "accepter"),
    # assistance : DONNER un accès (autoriser) ou laisser passer une action importante (accorder) exige le code ;
    # état, aperçu, refuser, révoquer : sans code
    "assistance": lambda p: p.get("op") in ("autoriser", "accorder", "ticket", "prolonger"),   # + payant : ouvrir un ticket, payer une prolongation
}
SENSIBLES.update(ianpf_vpn.SENSIBLES_ADMIN)          # tout ce qui OUVRE un accès VPN ou touche un secret


# audit interne IA-5 / IA-15 : donner du pouvoir à l'IA ou ouvrir un accès d'assistance exige un code FRAIS (élévation
# de moins de 2 min, une seule action) : une élévation obtenue pour autre chose ne suffit plus. Même refus
# « elevation_requise » : l'interface redemande le code comme d'habitude.
CODE_FRAIS = {
    "ia_conf": None,
    "assistance": lambda p: p.get("op") in ("autoriser", "accorder"),
    "autodefense": lambda p: p.get("op") in ("activer", "reprendre"),
    # PF-M3 (revue du 17/12, restauration) : appliquer une restauration réécrit /etc/ianpf (réglages, IA comprise) :
    # code FRAIS, jamais l'élévation de 10 min obtenue pour « Restaurer »
    "portail": lambda p: p.get("op") == "appliquer_restauration",
}


def _garder(nom, fn, condition):
    frais = CODE_FRAIS.get(nom, False)

    def garde(p):
        if (condition is None or condition(p)) and not eleve(p):
            raise Refus("elevation_requise")
        if frais is not False and (frais is None or frais(p)) and not eleve_frais(p):
            raise Refus("elevation_requise")
        return fn(p)
    garde.__name__ = f"sensible_{nom}"
    return garde


for _nom, _cond in SENSIBLES.items():
    ACTIONS[_nom] = _garder(_nom, ACTIONS[_nom], _cond)
SILENCIEUSES = {"lire", "empreintes", "courriels_refuses", "exemple_stats", "compteur_menaces", "portail_etat",
                "ia_lire", "evenement", "droits", "ping",
                "autodefense",   # la page IA lit l'état à chaque affichage (chaque changement trace son évènement)
                "ia_locale",     # idem (installer / désinstaller tracent leur évènement)
                "adresses",   # pas de ligne au journal quand tout va bien (adresses : chaque changement trace déjà le sien)
                "systeme_lire", "pays"}   # pays : la page lit l'état à chaque affichage (changements tracés par ianpf_pays)
SILENCIEUSES |= ianpf_vpn.SILENCIEUSES_ADMIN
SILENCIEUSES.add("assistance")
SILENCIEUSES.add("crowdsec_console")   # CS : la page Système > Sécurité lit l'état à chaque affichage ; lier / délier tracent leur évènement
SILENCIEUSES.add("abonnement")   # ABO : la page lit l'état à chaque affichage ; chaque changement trace son évènement   # la page lit l'état à chaque affichage ; chaque décision a son entrée au journal chaîné

# ------------------------------------------------------------------ serveur
UIDS = set()


def recevoir(s):
    fin = time.monotonic() + DELAI_LECTURE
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


def traiter(brut):
    try:
        req = json.loads(brut.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise Refus("format")
    if not isinstance(req, dict) or not isinstance(req.get("action"), str) or not isinstance(req.get("p", {}), dict):
        raise Refus("format")
    nom = req["action"]
    if nom not in ACTIONS:
        raise Refus("inconnue")
    return nom, ACTIONS[nom](req.get("p", {}))


RE_CG_SESSION = re.compile(r"/user\.slice/user-[0-9]{1,10}\.slice/session-[A-Za-z0-9]{1,32}\.scope")
PROC = os.environ.get("IANPF_PROC", "/proc")


def cgroup_appelant(pid):
    """Chemin du cgroup (v2 « 0:: », sinon « name=systemd ») du processus pid ; None si illisible."""
    try:
        with open(os.path.join(PROC, str(int(pid)), "cgroup"), encoding="ascii", errors="replace") as f:
            lignes = f.read(8192).splitlines()
    except (OSError, ValueError):
        return None
    for prefixe in ("0::", "1:name=systemd:"):
        for l in lignes:
            if l.startswith(prefixe):
                return l[len(prefixe):].strip()
    for l in lignes:
        if ":name=systemd:" in l:
            return l.split(":name=systemd:", 1)[1].strip()
    return None


def appelant_root_permis(pid):
    """Audit interne ROO-2/ROO-3 : un appelant root n'est admis QUE s'il vient d'une session d'administration
    (connexion console ou SSH : /user.slice/user-N.slice/session-X.scope) ou d'un système sans gestion des
    cgroups (« / » : essais). Tout le reste est refusé : services IA-N root (agent, statistiques, surveillant des
    postes, portail, catégories…), mais aussi unités passagères (systemd-run → run-uNNN.service) ou cgroup renommé.
    Renvoie "" si permis, sinon le cgroup (ou « ? » s'il est illisible)."""
    cg = cgroup_appelant(pid)
    if cg is None:
        return "?"
    if cg == "/" or RE_CG_SESSION.fullmatch(cg):
        return ""
    return cg.rsplit("/", 1)[-1][:120] or "?"


def appelant_refuse(uid, pid):
    """"" si l'appelant est permis, sinon la raison (texte court). Audit M2 + audit interne ROO-2/ROO-3 : uid 0 seulement
    depuis une session d'administration (liste POSITIVE, appelant_root_permis), jamais depuis un service."""
    if uid not in UIDS:
        return "uid"
    if uid == 0:
        return appelant_root_permis(pid)
    return ""


def servir_client(s):
    nom, uid = "?", -1
    try:
        cred = s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        pid, uid, _gid = struct.unpack("3i", cred)
    except OSError:
        return
    unite = appelant_refuse(uid, pid)
    if unite:
        journal(f"refus : appelant uid={uid} ({unite})")
        rep = {"ok": False, "erreur": "refuse"}
        try:   # message lu (borné) mais jamais interprété : sinon la fermeture coupe la réponse (RST)
            recevoir(s)
        except (Refus, OSError):
            pass
    else:
        try:
            brut = recevoir(s)
            try:
                nom = json.loads(brut.decode("utf-8")).get("action", "?")
                nom = nom if nom in ACTIONS else "?"
            except (ValueError, UnicodeDecodeError, AttributeError):
                pass
            nom, res = traiter(brut)
            rep = {"ok": True, **res}
        except Refus as e:
            rep = {"ok": False, "erreur": e.code}
        except Exception as e:   # jamais de détail interne vers l'interface
            journal(f"action {nom} : erreur interne {type(e).__name__}")
            rep = {"ok": False, "erreur": "interne"}
    if nom not in SILENCIEUSES or not rep.get("ok"):
        journal(f"action {nom} uid={uid} : {'ok' if rep.get('ok') else rep.get('erreur')}")
    try:
        s.settimeout(30)
        s.sendall(json.dumps(rep, ensure_ascii=False).encode("utf-8"))
    except OSError:
        pass


def preparer_socket():
    import grp
    gid = grp.getgrnam(UTILISATEUR_UI).gr_gid
    d = os.path.dirname(SOCKET)
    _dossier(d, 0o750)
    st = os.lstat(d)
    if not stat.S_ISDIR(st.st_mode):
        raise SystemExit(f"{d} n'est pas un dossier")
    _ajuster(d, 0, gid, exact=0o750, dossier=True)
    try:
        if stat.S_ISSOCK(os.lstat(SOCKET).st_mode):
            os.unlink(SOCKET)
        else:
            raise SystemExit(f"{SOCKET} existe et n'est pas une socket")
    except FileNotFoundError:
        pass
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    ancien = os.umask(0o177)
    try:
        srv.bind(SOCKET)
    finally:
        os.umask(ancien)
    os.chown(SOCKET, 0, gid)
    os.chmod(SOCKET, 0o660)
    srv.listen(32)
    return srv


# ------------------------------------------------------------------ effets demandés par l'assistant IA (audit M3)
# Le service ianpf-ia tourne sans AUCUNE capacité : il ne peut ni toucher nftables, ni Unbound, ni envoyer de
# courriel. Il DEMANDE ici, par une socket root seule (/run/ianpf-ia/effets.sock, 0600), une action de la liste
# fermée EFFETS_IA ; l'appelant doit être root ET dans l'unité ianpf-ia.service (ou une session d'administration
# root : outil en ligne de commande). Les garde-fous durs (refus_ia, plafonds, durée 2 h, suspension) sont dans
# ianpf_commun et s'appliquent ici, quel que soit le contenu de la demande ; l'auteur est TOUJOURS une IA.
SOCKET_EFFETS = os.environ.get("IANPF_IA_EFFETS_SOCK", "/run/ianpf-ia/effets.sock")
UTILISATEUR_IA = os.environ.get("IANPF_UTILISATEUR_IA", "ianpf-ia")


def appelant_effets_refuse(uid, pid, uid_ia):
    """Audit interne IA-3 : le compte ianpf-ia, et SEULEMENT depuis l'unité ianpf-ia.service ; ou root depuis une
    session d'administration (outil en ligne de commande, essais). Jamais root depuis un service."""
    if uid_ia is not None and uid == uid_ia:
        return "" if C.unite_appelante(pid) == "ianpf-ia.service" else "unite"
    if uid == 0:
        return appelant_root_permis(pid)
    return "uid"
RE_RAISON_IA = re.compile(r"[^\x00-\x08\x0b-\x1f\x7f]{0,400}")


PREVENIR_IA_HEURE = 10
PREVENIR_IA_FAITS = collections.deque()
VERROU_PREVENIR_IA = threading.Lock()


def _auteur_permis(auteur):
    """Audit interne IA-7 : root déduit de SON état ce que l'IA a le droit de faire, sans croire la demande.
    « ia-auto » : seulement si l'autodéfense est active ; « ia » : seulement si l'administrateur a donné à
    l'assistant le droit d'agir (ia.json, droits = agir)."""
    if auteur == "ia-auto":
        return bool(C.autodefense_active())
    if auteur == "ia":
        return lire_json_sur(IA_CONF, {}, 64 * 1024).get("droits") == "agir"
    return False


def effet_ia(op, p):
    if not isinstance(p, dict):
        raise Refus("parametre")
    raison = p.get("raison", "")
    if not isinstance(raison, str) or not RE_RAISON_IA.fullmatch(raison):
        raise Refus("parametre")
    auteur = p.get("auteur", "ia-auto")
    if auteur not in ("ia", "ia-auto"):
        raise Refus("parametre")
    if op in ("isoler", "bannir", "bloquer_domaine"):
        if not _auteur_permis(auteur):
            raise Refus("non_autorise")
        import ianpf_ia   # audit interne IA-6 : même filtre que le processus IA (liens, numéros, mention « écrit par l'IA »)
        raison = ianpf_ia.raison_ia(raison)
        # ZONE-CIBLES-RÉSEAU point 2 : la preuve (repère de l'événement cité) est REVÉRIFIÉE ici, côté root : même
        # contrôle que le processus IA (événement récent, grave, du bon type, visant EXACTEMENT cette cible) ; un
        # processus IA compromis ne peut viser aucune autre machine. Refus motivé au journal, aucun effet.
        preuve = p.get("preuve", "")
        if op == "bloquer_domaine":
            nom, racine = str(p.get("nom", "")).lower().strip("."), str(p.get("racine", "")).lower().strip(".")
            cible = racine if racine and (nom == racine or nom.endswith("." + racine)) else ""
        else:
            cible = p.get("ip") if isinstance(p.get("ip"), str) else ""
        motif = ianpf_ia.verifier_preuve({"isoler": "isoler", "bannir": "bloquer_ip"}.get(op, op), cible,
                                         preuve if isinstance(preuve, str) else "") if cible else "invalide"
        if motif:
            journal("effet IA %s %s refusé : %s" % (op, cible or "?", motif))
            raise Refus("cible_non_prouvee")
    if op == "isoler":
        ip, force = p.get("ip"), p.get("force", "faible")
        if not isinstance(ip, str) or not C.ipv4(ip) or force not in ("faible", "forte"):
            raise Refus("parametre")
        return C.isoler(ip, "motif.ia_auto" if auteur == "ia-auto" else "motif.ia", "ia", auteur=auteur, force=force,
                        raison=raison)
    if op == "bannir":
        ip, duree = p.get("ip"), p.get("duree", C.DUREE_BAN_IA)
        if not isinstance(ip, str) or not C.ipv4(ip) or not isinstance(duree, int) or not 60 <= duree <= C.DUREE_IA:
            raise Refus("parametre")
        return C.bannir(ip, "motif.ia_auto" if auteur == "ia-auto" else "motif.ia", auteur=auteur, duree=duree,
                        raison=raison)
    if op == "bloquer_domaine":
        nom = p.get("nom")
        if not isinstance(nom, str) or not C.RE_DOMAINE.match(nom.lower().strip(".")):
            raise Refus("parametre")
        return C.bloquer_domaine(nom, "motif.ia_auto", auteur="ia-auto", duree=C.DUREE_BAN_IA, raison=raison)
    if op == "noter":   # audit interne IA-3 : le service sans root n'écrit plus le journal lui-même
        cle = p.get("cle")
        if cle not in NOTES_IA:
            raise Refus("parametre")
        params = {}
        if cle == "msg.ia_alerte":
            params["raison"] = raison[:300]
        elif cle == "msg.ia_auto_plafond":
            n = p.get("n")
            if not isinstance(n, int) or not 0 <= n <= 100000:
                raise Refus("parametre")
            params["n"] = n
        elif cle == "msg.ia_auto_refus":
            action, cible, motif = p.get("action"), p.get("cible"), p.get("motif")
            if action not in C.ACTIONS_IA or not isinstance(cible, str) or not RE_CIBLE_IA.fullmatch(cible) \
                    or not isinstance(motif, str) or not re.fullmatch(r"[a-z_]{1,32}", motif):
                raise Refus("parametre")
            C._refus_ia_trace(action, cible, motif, "ia-auto", raison)
            return True
        C.evenement(NOTES_IA[cle], "ia", "box", cle, auteur="ia-auto", **params)
        return True
    if op == "verifier":   # garde-fou dur de root, consulté AVANT de demander (réponse : code du refus ou "")
        action, cible = p.get("action"), p.get("cible")
        if action not in C.ACTIONS_IA or not isinstance(cible, str) or not RE_CIBLE_IA.fullmatch(cible):
            raise Refus("parametre")
        return {"refus": C.refus_ia(action, cible)}
    if op == "lire":   # lecture seule de l'état utile à l'IA : le compte ianpf-ia ne lit aucun fichier root
        return lire_pour_ia(p)
    if op == "prevenir":
        quoi, t = p.get("quoi"), p.get("texte", "")
        sujets = {"alerte": "Alerte de l'IA (autodéfense)", "plafond": "Autodéfense : plafond atteint"}
        if quoi not in sujets or not isinstance(t, str) or len(t) > 2000:
            raise Refus("parametre")
        with VERROU_PREVENIR_IA:   # audit interne IA-7 : plafond côté root, 10 notifications de l'IA par heure
            t0 = time.monotonic()
            while PREVENIR_IA_FAITS and t0 - PREVENIR_IA_FAITS[0] > 3600:
                PREVENIR_IA_FAITS.popleft()
            if len(PREVENIR_IA_FAITS) >= PREVENIR_IA_HEURE:
                raise Refus("plafond")
            PREVENIR_IA_FAITS.append(t0)
        C.prevenir(sujets[quoi], C.texte_notification_ia(t))
        return True
    raise Refus("inconnue")


NOTES_IA = {"msg.ia_alerte": "critique", "msg.ia_auto_plafond": "critique", "msg.ia_auto_invalide": "important",
            "msg.ia_auto_refus": "important"}
RE_CIBLE_IA = re.compile(r"[A-Za-z0-9.:_-]{1,253}")
LECTURES_IA = ("conf", "ia", "garde", "evenements")


def lire_pour_ia(p):
    quoi = p.get("quoi")
    if quoi not in LECTURES_IA:
        raise Refus("parametre")
    if quoi == "conf":
        return {"conf": C.lire_conf()}
    if quoi == "ia":
        return {"ia": lire_json_sur(IA_CONF, {})}
    if quoi == "garde":
        etat, t = C.charger_etat(), time.time()
        return {"conf": C.autodefense_conf(), "active": bool(C.autodefense_active()),
                "suspendue": bool(C.autodefense_suspendue()), "compteurs": C.compteurs_ia(etat, t),
                "en_cours": [[a, b, (v or {}).get("jusqu", 0) if isinstance(v, dict) else 0]
                             for a, b, v in C.actions_ia_en_cours(etat, t)],
                "sous_plafond": {f: bool(C._sous_plafond(etat, True, t, f, "ia-auto")) for f in ("faible", "forte")}}
    n, depuis, types = p.get("n", 300), p.get("depuis", 0), p.get("types")
    if not isinstance(n, int) or not 1 <= n <= 400 or not isinstance(depuis, (int, float)):
        raise Refus("parametre")
    # P14B-IA : filtre par type (preuves) ; liste courte de noms simples, sinon refus
    if types is not None and (not isinstance(types, list) or not 1 <= len(types) <= 12
                              or not all(isinstance(x, str) and re.fullmatch(r"[a-z-]{1,32}", x) for x in types)):
        raise Refus("parametre")
    return {"evenements": C.lire_evenements(n, float(depuis), types)}


def servir_effets_ia(chemin=None):
    chemin = chemin or SOCKET_EFFETS
    try:   # audit interne IA-3 : le service ianpf-ia tourne sous son PROPRE compte sans root
        import pwd
        uid_ia = pwd.getpwnam(UTILISATEUR_IA).pw_uid
        gid_ia = pwd.getpwnam(UTILISATEUR_IA).pw_gid
    except (ImportError, KeyError):
        uid_ia, gid_ia = None, None
    d = os.path.dirname(chemin)
    _dossier(d, 0o700)
    st = os.lstat(d)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
        journal("effets IA : dossier", d, "refusé"); return
    # dossier root:ianpf-ia 0750 et socket 0660 : seul le compte ianpf-ia (et root) peut se connecter
    if gid_ia is not None:
        os.chown(d, os.geteuid(), gid_ia)
    os.chmod(d, 0o750 if gid_ia is not None else 0o700)
    try:
        if stat.S_ISSOCK(os.lstat(chemin).st_mode):
            os.unlink(chemin)
    except FileNotFoundError:
        pass
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    ancien = os.umask(0o177)
    try:
        srv.bind(chemin)
    finally:
        os.umask(ancien)
    if gid_ia is not None:
        os.chown(chemin, os.geteuid(), gid_ia)
    os.chmod(chemin, 0o660 if gid_ia is not None else 0o600)
    srv.listen(8)
    places = threading.BoundedSemaphore(4)

    def client(c):
        op = "?"
        try:
            pid, uid, _g = struct.unpack("3i", c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
            refus = appelant_effets_refuse(uid, pid, uid_ia)
            if refus:
                rep = {"ok": False, "erreur": "refuse"}
                try:   # message lu (borné) mais jamais interprété : sinon la fermeture coupe la réponse (RST)
                    recevoir(c)
                except (Refus, OSError):
                    pass
            else:
                m = json.loads(recevoir(c).decode("utf-8"))
                if not isinstance(m, dict) or not isinstance(m.get("op"), str):
                    raise Refus("format")
                op = m["op"][:32]
                r = effet_ia(op, m.get("p", {}))
                rep = {"ok": True, "fait": True, **r} if isinstance(r, dict) else {"ok": True, "fait": bool(r)}
        except Refus as e:
            rep = {"ok": False, "erreur": e.code}
        except (ValueError, UnicodeDecodeError, OSError):
            rep = {"ok": False, "erreur": "format"}
        except Exception as e:
            journal(f"effets IA {op} : erreur interne {type(e).__name__}")
            rep = {"ok": False, "erreur": "interne"}
        journal(f"effet IA {op} : {'fait' if rep.get('fait') else rep.get('erreur', 'non fait')}")
        try:
            c.settimeout(30)
            c.sendall(json.dumps(rep).encode("utf-8"))
        except OSError:
            pass

    while True:
        try:
            c, _a = srv.accept()
        except OSError:
            time.sleep(0.2); continue
        if not places.acquire(blocking=False):
            c.close(); continue

        def fil(c=c):
            try:
                client(c)
            finally:
                c.close(); places.release()
        threading.Thread(target=fil, daemon=True).start()


def servir():
    import pwd
    if os.geteuid() != 0:
        raise SystemExit("ianpf_action : à lancer en root (unité ianpf-action)")
    UIDS.update({0, pwd.getpwnam(UTILISATEUR_UI).pw_uid})
    os.umask(0o077)
    reparer_droits()
    srv = preparer_socket()

    def droits_periodiques():   # une restauration de configuration ou un script peut remettre root:root
        while True:
            time.sleep(60)
            try:
                reparer_droits()
            except Exception as e:
                journal("droits :", type(e).__name__)
            try:   # retour AUTOMATIQUE des actions d'une IA non confirmées à l'échéance (isolement 2 h…)
                C.expirer_ia()
            except Exception as e:
                journal("échéances IA :", type(e).__name__)
            try:   # assistance ElectroniSafe : fin AUTOMATIQUE à l'heure choisie par le client
                import ianpf_assistance
                ianpf_assistance.echeance()
            except Exception as e:
                journal("échéance assistance :", type(e).__name__)
    threading.Thread(target=droits_periodiques, daemon=True).start()
    try:   # relais du démon d'assistance (sans droits) : socket séparée, liste fermée OPS_RELAIS
        import ianpf_assistance
        threading.Thread(target=ianpf_assistance.servir_relais, daemon=True).start()
    except Exception as e:
        journal("relais assistance :", type(e).__name__)
    try:   # effets demandés par l'assistant IA sans capacité (audit M3)
        threading.Thread(target=servir_effets_ia, daemon=True).start()
    except Exception as e:
        journal("effets IA :", type(e).__name__)
    journal(f"ianpf-action : à l'écoute sur {SOCKET} ({len(ACTIONS)} actions)")
    while True:
        try:
            s, _a = srv.accept()
        except OSError:
            time.sleep(0.2); continue
        if not PLACES.acquire(blocking=False):   # nombre de fils borné : au-delà, réponse immédiate
            try:
                s.settimeout(1); s.sendall(b'{"ok": false, "erreur": "occupe"}')
            except OSError:
                pass
            s.close(); continue

        def fil(s=s):
            try:
                servir_client(s)
            finally:
                s.close(); PLACES.release()
        threading.Thread(target=fil, daemon=True).start()


if __name__ == "__main__":
    # P32F / AA-M1 (vérification de 9646e3b) : appel égaré hors root = sortie propre AVANT toute écriture
    sys.modules["ianpf_variables"].exiger_root("ianpf_action.py")
    if sys.argv[1:] == ["--droits"]:
        if os.geteuid() != 0:
            raise SystemExit("--droits : à lancer en root")
        sys.exit(0 if reparer_droits() else 1)
    if sys.argv[1:]:
        raise SystemExit("usage : ianpf_action.py [--droits]")
    servir()
