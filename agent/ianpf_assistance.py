#!/usr/bin/env python3
# IA-N Pare-feu — assistance à distance ElectroniSafe (service payant facultatif), côté pare-feu.
# Conception complète : docs/ASSISTANCE.md. Serveur de référence : assistance/bastion/.
#
# PRINCIPES (aucun n'est réglable) :
#   - TOUJOURS à l'initiative du client : rien n'existe tant que l'administrateur n'a pas cliqué
#     « Autoriser » (code à 6 chiffres exigé par ianpf-action, action « assistance » op « autoriser »).
#     Durée 1 h, 4 h ou 24 h, expiration automatique, révocation immédiate sans code.
#   - AUCUNE PORTE DÉROBÉE : aucun compte, aucune clé, aucun certificat d'ElectroniSafe n'est préinstallé.
#     La seule chose posée à l'avance est le certificat PUBLIC de l'autorité du serveur d'assistance
#     (/etc/ianpf/assistance/ac-serveur.crt), qui sert à reconnaître le serveur, jamais à entrer.
#     La clé privée du client est créée sur le pare-feu à chaque autorisation, puis détruite.
#   - CONNEXION SORTANTE UNIQUEMENT : HTTPS (TLS 1.3) avec certificat client (mTLS), interrogation longue.
#     Aucun port ouvert, aucune règle nftables ajoutée, aucun tunnel IP (pas de route vers le réseau).
#   - LISTE FERMÉE : le serveur ne peut envoyer que des DEMANDES (CATALOGUE ci-dessous), revalidées ici,
#     côté root, contre le niveau autorisé et un schéma strict. Aucune commande libre, aucune console.
#   - SÉPARATION DES PRIVILÈGES : la partie réseau (« demon ») tourne sous l'utilisateur sans droits
#     « ianpf-assistance », dans une unité qui ne peut joindre QUE l'adresse du serveur d'assistance
#     (IPAddressDeny=any + IPAddressAllow=<adresse résolue par root>). Elle passe les demandes à root par
#     la socket /run/ianpf-assistance/relais.sock (servie par ianpf-action, appelant vérifié par
#     SO_PEERCRED, liste fermée d'opérations OPS_RELAIS).
#   - TRAÇABILITÉ : journal chaîné par hachage (journal.jsonl, SHA-256 de l'entrée précédente) ; la tête
#     du journal part avec chaque résultat (ancrage croisé dans le journal du serveur) ; rapport de session.
#   - RGPD : paquet de diagnostic MINIMISÉ (filtrer_ligne + controle) ; adresses pseudonymisées par HMAC
#     avec une clé propre à la session, jamais transmise et détruite à la fin.
#
# PHASE 2 — assistance PAYANTE par ticket (docs/ASSISTANCE-PAYANTE.md) : même tunnel, même liste fermée.
#   - abonné (portail relié) : ticket + demande de paiement (Stripe Checkout, géré par le portail) ; une fois payé,
#     le portail rend un ticket signé et l'accès s'ouvre SEUL pour la durée payée (accord du client pour CHAQUE action) ;
#   - non abonné : paiement sur la page publique du portail, puis code à usage unique saisi ici ;
#   - l'agent IA (sur le bastion, JAMAIS ici) dialogue par des demandes « message » ; le client répond ici ;
#   - intégrité : empreintes des fichiers installés comparées au manifeste signé de la version (SHA256SUMS) ;
#     une version modifiée est signalée AVANT le paiement (assistance limitée au retour à la version officielle).
# Commandes :
#   ianpf_assistance.py demon                    partie réseau (utilisateur ianpf-assistance)
#   ianpf_assistance.py inscrire|cloturer        root, unité passagère dans l'espace réseau du pare-feu
#   ianpf_assistance.py reappliquer <demande>    root, unité passagère (réapplique la sauvegarde portail)
#   ianpf_assistance.py echeance                 root (aussi appelé chaque minute par ianpf-action)
#   ianpf_assistance.py apercu | etat | revoquer | accorder <id> | refuser <id>      root
#   ianpf_assistance.py autoriser --niveau 1|2 --duree 3600|14400|86400 [--accord chaque|auto]   root
#   ianpf_assistance.py ticket|code|suivre|prolonger    root, unités passagères (phase 2)
#   ianpf_assistance.py integrite                root : empreintes des fichiers installés
#   ianpf_assistance.py verifier-journal [fichier]   |   controler <paquet.json> [interdit...]
#   ianpf_assistance.py relais-banc              root, banc seulement (MODE=banc) : sert la socket relais
# Licence : GPL-3.0-or-later
import base64, collections, hashlib, hmac, http.client, ipaddress, json, os, re, secrets, socket, ssl, stat, \
    struct, subprocess, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ianpf_commun as C
try:
    import fcntl
except ImportError:   # essais hors Linux
    fcntl = None

DOSSIER = os.environ.get("IANPF_ASSISTANCE_DOSSIER", "/var/lib/ianpf/assistance")
CLIENT = os.path.join(DOSSIER, "client")             # clé + certificat de la session (groupe ianpf-assistance)
AC_CLIENT = os.path.join(CLIENT, "ac-serveur.crt")    # copie de l'AC publique lisible par le démon sans droits
SESSION = os.path.join(DOSSIER, "session.json")
DEMANDES = os.path.join(DOSSIER, "demandes.json")
JOURNAL = os.path.join(DOSSIER, "journal.jsonl")
ENVOYES = os.path.join(DOSSIER, "envoyes.jsonl")
RAPPORTS = os.path.join(DOSSIER, "rapports")
APERCU = os.path.join(DOSSIER, "apercu.json")
CLE_PSEUDO = os.path.join(DOSSIER, "cle-pseudo")
CLE_PSEUDO_ATTENTE = os.path.join(DOSSIER, "cle-pseudo-attente")
HORLOGE_BANC = os.path.join(DOSSIER, "horloge-banc")  # décalage d'horloge, lu SEULEMENT si MODE=banc
RELAIS = os.environ.get("IANPF_ASSISTANCE_RELAIS", "/run/ianpf-assistance/relais.sock")
DROPIN = "/run/systemd/system/ianpf-assistance.service.d/50-bastion.conf"
AC_DEFAUT = "/etc/ianpf/assistance/ac-serveur.crt"
UTILISATEUR = "ianpf-assistance"
UNITE = "ianpf-assistance.service"
UNITE_OP = "ianpf-assistance-operation"
MAJ_BIN = "/opt/ianpf/bin/ianpf-maj"
PY = "/usr/bin/python3"
URL_BANC = "https://198.51.100.95:8443"              # bastion simulé du banc (rp-es), seulement si MODE=banc
PROTOCOLE = 1
DUREES = (3600, 14400, 86400)
NIVEAUX = (1, 2)
ACCORDS = ("chaque", "auto")
APERCU_VIE = 1800
INSCRIPTION_MAX = 600
DELAI = 10                     # connexion
ATTENTE_LONGUE = 40            # lecture d'une interrogation longue (le serveur répond en 25 s au plus)
REPONSE_MAX = 512 * 1024
PAQUET_MAX = 200 * 1024
RELAIS_MAX = 64 * 1024
DEMANDES_MAX = 200
RAPPORTS_GARDES = 20
ENVOYES_MAX = 50
RE_SESSION = re.compile(r"s-[a-z2-7]{20}")
RE_DEMANDE = re.compile(r"d-[a-z2-7]{16}")
RE_TECH = re.compile(r"t-[a-z0-9]{1,16}")
RE_HEX64 = re.compile(r"[0-9a-f]{64}")
RE_SITE = re.compile(r"[a-z0-9_-]{4,40}")
RE_MOT = re.compile(r"[a-z][a-z0-9_-]{0,31}")
STATUTS = ("recue", "fait", "lancee", "echec", "refusee", "attente_accord", "refusee_client", "annulee")
SERVICES_REDEMARRABLES = ("ianpf-pare-feu", "ianpf-agent", "ianpf-suricata", "ianpf-unbound", "ianpf-inventaire",
                          "ianpf-adresses", "ianpf-categories", "ianpf-ui", "ianpf-portail", "crowdsec", "rspamd",
                          "clamav-daemon", "postfix")
# LISTE FERMÉE. niveau : niveau minimal autorisé ; accord : attend le clic du client si accord == "chaque" ;
# params : nom -> valeurs permises (tous obligatoires, aucun autre accepté).
CATALOGUE = {
    "diagnostic": {"niveau": 1, "accord": True, "params": {}},
    "autotests": {"niveau": 2, "accord": False, "params": {}},
    # audit IA-12 : redémarrer un service CHANGE l'état (fenêtre sans IPS ou sans DNS filtrant) : en mode « chaque »,
    # le clic du client est exigé ; dans tous les modes, plafond côté pare-feu (REDEMARRAGES_*)
    "redemarrer_service": {"niveau": 2, "accord": True, "params": {"service": SERVICES_REDEMARRABLES}},
    # « clic » : le clic du client est exigé MÊME en accord « auto » (audit B7) : revenir à une version plus ancienne ou
    # réappliquer une configuration ne se fait jamais sans un geste du client
    "retour_version": {"niveau": 2, "accord": True, "clic": True, "params": {}},
    "reappliquer_configuration": {"niveau": 2, "accord": True, "clic": True, "params": {}},
}
REDEMARRAGES_SESSION = 10            # redémarrages demandés par l'assistance, au plus, par session
REDEMARRAGE_INTERVALLE = 600         # un même service au plus une fois par 10 minutes
SERVICES_DIAG = ("ianpf-pare-feu", "ianpf-agent", "ianpf-suricata", "ianpf-unbound", "ianpf-action", "ianpf-ui",
                 "ianpf-inventaire", "ianpf-adresses", "ianpf-portail", "ianpf-wan", "ianpf-vpn", "crowdsec",
                 "rspamd", "clamav-daemon", "postfix")
JOURNAUX = ("ianpf-pare-feu", "ianpf-agent", "ianpf-suricata", "ianpf-unbound", "ianpf-action", "ianpf-ui",
            "ianpf-portail", "ianpf-maj-operation", "ianpf-inventaire", "crowdsec", "rspamd", "postfix")
REGLAGES_DIAG = ("MODE", "MODE_RESEAU", "ISOLEMENT_AUTO", "ZONES_STRICTES", "STATS_ANONYMES", "MAIL_PASSERELLE",
                 "LANGUE", "MAJ_SOURCES_PUBLIQUES")


# ---- phase 2 : assistance payante par ticket
RACINE = os.environ.get("IANPF_RACINE", "/opt/ianpf")
GENRES = ("info", "question", "action", "fin", "hors_perimetre", "escalade", "prolongation")
TEXTE_MAX = 2000
PROBLEME_MAX = 4000
PAIEMENT_MAX = 86400            # un ticket non payé est abandonné après 24 h
RE_TICKET = re.compile(r"t[kn]-[a-z2-7]{16}")
RE_CODE = re.compile(r"[A-HJ-NP-Z2-9]{4}(?:-[A-HJ-NP-Z2-9]{4}){2}")
RE_URL_PAIEMENT = re.compile(r"https://checkout\.stripe\.com/[A-Za-z0-9/#%._~=?&-]{1,900}|http://198\.51\.100\.91:8091/c/[A-Za-z0-9_]{1,80}")
OPTIONNELS_TICKET = {"ticket_id", "minutes", "offre", "agent", "prolongation"}
CATALOGUE["message"] = {"niveau": 1, "accord": False, "params": {"texte": ("texte", TEXTE_MAX), "genre": GENRES}}


class Refus(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


# ------------------------------------------------------------------ outils
def sans_unites():
    """Banc : pas d'unités passagères ni de démarrage du service (le script de preuve les lance lui-même)."""
    return bool(os.environ.get("IANPF_ASSISTANCE_SANS_UNITES"))


def horloge():
    t = time.time()
    if C.lire_conf().get("MODE") == "banc":
        try:
            t += float(open(HORLOGE_BANC, encoding="ascii").read(32).strip())
        except (OSError, ValueError):
            pass
    return t


def iso(t=None):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(horloge() if t is None else t))


def canon(v):
    return json.dumps(v, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def empreinte(v):
    return hashlib.sha256(canon(v).encode("utf-8")).hexdigest()


def gid_assistance():
    try:
        import grp
        return grp.getgrnam(UTILISATEUR).gr_gid
    except (ImportError, KeyError):
        return None


def uid_assistance():
    try:
        import pwd
        return pwd.getpwnam(UTILISATEUR).pw_uid
    except (ImportError, KeyError):
        return None


def lire_json(p, defaut):
    try:
        fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as f:
            v = json.loads(f.read(8 * 1024 * 1024).decode("utf-8"))
        return v if isinstance(v, type(defaut)) else defaut
    except (OSError, ValueError, UnicodeDecodeError):
        return defaut


def ecrire(p, donnees, mode=0o600, groupe=None):
    """Écriture atomique ; propriétaire root (si root) et groupe facultatif (ianpf-assistance)."""
    os.makedirs(os.path.dirname(p), mode=0o750, exist_ok=True)
    tmp = p + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), mode)
    with os.fdopen(fd, "wb") as f:
        if hasattr(os, "fchown") and os.geteuid() == 0:
            os.fchown(f.fileno(), 0, groupe if groupe is not None else 0)
        if hasattr(os, "fchmod"):
            os.fchmod(f.fileno(), mode)
        f.write(donnees if isinstance(donnees, bytes) else donnees.encode("utf-8"))
        f.flush()
        os.fsync(f.fileno())
    for essai in range(20):   # Windows (essais hors banc) : un lecteur concurrent bloque le remplacement un instant
        try:
            os.replace(tmp, p)
            return
        except PermissionError:
            if os.name != "nt" or essai == 19:
                raise
            time.sleep(0.05)


def ecrire_json(p, v, mode=0o600, groupe=None):
    ecrire(p, json.dumps(v, ensure_ascii=False, indent=1), mode, groupe)


def effacer(p):
    try:
        if os.path.isfile(p) and not os.path.islink(p):
            with open(p, "r+b") as f:
                f.write(b"\0" * os.path.getsize(p))
                f.flush()
                os.fsync(f.fileno())
        os.remove(p)
    except OSError:
        pass


class Verrou:
    """Un seul acteur à la fois (service d'actions multi-fils, unités passagères, essais). Réentrant."""
    _t = threading.RLock()
    _profondeur = 0
    _f = None

    def __enter__(self):
        Verrou._t.acquire()
        if Verrou._profondeur == 0:
            os.makedirs(DOSSIER, mode=0o750, exist_ok=True)
            try:
                Verrou._f = open(os.path.join(DOSSIER, ".verrou"), "a")
                if not C.flock_borne(Verrou._f, C.VERROU_SECONDAIRE_S):   # Y-M1 : attente bornée
                    Verrou._f.close()
                    raise C.verrou_secondaire_tenu("assistance")
            except BaseException:
                Verrou._t.release()
                raise
        Verrou._profondeur += 1
        return self

    def __exit__(self, *a):
        Verrou._profondeur -= 1
        if Verrou._profondeur == 0:
            if fcntl:
                fcntl.flock(Verrou._f, fcntl.LOCK_UN)
            Verrou._f.close()
        Verrou._t.release()


def evenement(gravite, cle, **p):
    try:
        C.evenement(gravite, "assistance", "pc-pare-feu", cle, auteur="assistance", **p)
    except OSError:
        pass


def systemctl(*args, delai=120):
    try:
        return subprocess.run(["systemctl", *args], capture_output=True, text=True, timeout=delai).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


# PF-H2 (revue du 17/12, restauration) : « réappliquer la configuration » ne fait plus qu'OUVRIR la sauvegarde (même
# chemin que « Restaurer » : filtres, résumé) ; l'unité n'écrit ni /etc ni ailleurs que /var/lib/ianpf et le dossier
# root de la restauration, sans privilège nouveau, mémoire bornée, secrets masqués (mêmes propriétés que l'ouverture
# d'une restauration par la page Portail, agent/ianpf_action.py PROPRIETES_RESTAURATION_OUVRIR)
PROPRIETES_OP = {
    "reappliquer": ("ProtectSystem=strict", "ReadWritePaths=/var/lib/ianpf", "ReadWritePaths=-/var/lib/ianpf-restauration",
                    "NoNewPrivileges=yes", "ProtectHome=yes", "PrivateTmp=yes", "MemoryMax=256M",
                    # V-H1 / V-B5 (vérification de 937cc39, 17/12) : mêmes masques et même durée bornée que les
                    # opérations du portail (agent/ianpf_action.py MASQUES_OPERATIONS)
                    "RuntimeMaxSec=3600",
                    "InaccessiblePaths=-/etc/ianpf/vpn -/etc/ianpf/admin.json -/etc/ianpf/secrets",
                    "InaccessiblePaths=-/etc/ianpf/tls/cle.pem -/etc/ianpf/tls-postes -/etc/ianpf/tls-vpn",
                    "InaccessiblePaths=-/etc/ianpf/acme -/etc/ianpf/snmp -/etc/ianpf/systeme.json "
                    "-/etc/ianpf/courrier -/etc/ianpf/tls-mail",
                    "InaccessiblePaths=-/etc/ianpf/code-installation -/var/lib/ianpf/auth-verrou.json "
                    "-/etc/crowdsec -/var/lib/crowdsec"),
}


def lancer_op(*args):
    """Unité passagère root dans l'espace réseau du pare-feu (NETNS au banc)."""
    if sans_unites():
        return True
    # W-B4 (vérification de 732d921, 17/12) : la réapplication ouvre une sauvegarde du portail : jamais pendant une
    # opération du portail (et le service d'actions compte cette unité dans portail_occupe)
    if args[0] == "reappliquer" and any(subprocess.run(["systemctl", "is-active", "--quiet", u], capture_output=True,
                                                         timeout=10).returncode == 0
                                        for u in ("ianpf-portail-operation", "ianpf-portail-sans-reseau")):
        return False
    ns = C.lire_conf().get("NETNS", "")
    prop = [f"--property=NetworkNamespacePath=/run/netns/{ns}"] if re.fullmatch(r"[a-z0-9-]{1,15}", ns or "") else []
    prop += [f"--property={x}" for x in PROPRIETES_OP.get(args[0], ())]
    try:
        return subprocess.run(["systemd-run", "--quiet", "--collect", f"--unit={UNITE_OP}-{args[0]}", *prop,
                               "--description=IA-N Pare-feu - assistance ElectroniSafe",
                               PY, "-I", "-B", os.path.abspath(__file__), *args],
                              capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


# ------------------------------------------------------------------ journal chaîné (infalsifiable)
ZERO = "0" * 64


def _hachage(prec, e):
    return hashlib.sha256((prec + canon({k: e[k] for k in ("n", "t", "quoi", "d")})).encode("utf-8")).hexdigest()


def tete_journal(chemin=JOURNAL):
    try:
        with open(chemin, "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - 65536))
            lignes = [l for l in f.read().decode("utf-8", "replace").splitlines() if l.strip()]
        e = json.loads(lignes[-1])
        return e["h"], int(e["n"])
    except (OSError, ValueError, KeyError, IndexError, TypeError):
        return ZERO, 0


def journaliser(quoi, **d):
    with Verrou():
        prec, n = tete_journal()
        e = {"n": n + 1, "t": iso(), "quoi": str(quoi)[:40],
             "d": {str(k)[:32]: (v if isinstance(v, (int, float, bool)) else str(v)[:200]) for k, v in d.items()}}
        e["prec"] = prec
        e["h"] = _hachage(prec, e)
        os.makedirs(DOSSIER, mode=0o750, exist_ok=True)
        fd = os.open(JOURNAL, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o640)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(json.dumps(e, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())
        return e["h"]


def verifier_journal(chemin=JOURNAL):
    """{"ok", "n", "erreur": numéro de ligne fautive (1 = première) ou 0}. Toute modification, insertion,
    suppression ou permutation d'une entrée casse la chaîne à partir de cette entrée."""
    prec, n = ZERO, 0
    try:
        f = open(chemin, encoding="utf-8")
    except OSError:
        return {"ok": True, "n": 0, "erreur": 0}
    with f:
        for i, l in enumerate(f, 1):
            if not l.strip():
                continue
            try:
                e = json.loads(l)
                ok = (e["prec"] == prec and int(e["n"]) == n + 1 and _hachage(prec, e) == e["h"])
            except (ValueError, KeyError, TypeError):
                ok = False
            if not ok:
                return {"ok": False, "n": n, "erreur": i}
            prec, n = e["h"], n + 1
    return {"ok": True, "n": n, "erreur": 0}


def noter_envoi(adresse, corps, resultat):
    """Transparence : chaque message vers le serveur, tel qu'il part (50 derniers). Un corps de plus de
    64 Ko est noté par sa taille et son empreinte ; son contenu complet reste visible dans la demande."""
    brut = canon(corps)
    vu = corps if len(brut) <= 65536 else {"taille": len(brut), "empreinte_sha256": hashlib.sha256(brut.encode()).hexdigest()}
    ligne = json.dumps({"t": iso(), "adresse": adresse, "corps": vu, "resultat": resultat}, ensure_ascii=False)
    with Verrou():
        try:
            lignes = open(ENVOYES, encoding="utf-8").read().splitlines()[-(ENVOYES_MAX - 1):]
        except OSError:
            lignes = []
        ecrire(ENVOYES, "\n".join(lignes + [ligne]) + "\n", 0o640)


# ------------------------------------------------------------------ minimisation (RGPD)
RE_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
RE_SECRET = re.compile(r"(?i)\b(pass(?:word|wd|phrase)?|mdp|mot[ _-]?de[ _-]?passe|secret|token|jeton|api[_-]?key|"
                       r"key|cl[eé]|psk|auth(?:orization)?|bearer|cookie|session|licen[cs]e|totp|otp|code)\b"
                       r"(\s*[=:]\s*|\s+)(\S+)")
RE_COURRIEL = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}")
RE_URL = re.compile(r"(?i)\b[a-z][a-z0-9+.-]{1,15}://\S+")
RE_GUILLEMETS = re.compile(r"'[^'\n]{0,300}'|\"[^\"\n]{0,300}\"|«[^»\n]{0,300}»")
RE_MAC = re.compile(r"(?i)\b[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}\b")
RE_IPV4 = re.compile(r"(?<![0-9.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![0-9]|\.[0-9])")
RE_IPV6_CAND = re.compile(r"(?i)(?<![0-9a-f:])[0-9a-f:]*:[0-9a-f:]*:[0-9a-f:.]*(?:%[A-Za-z0-9_.-]+)?")
RE_UNC = re.compile(r"\\\\[^\s\\]+")
RE_CHEMIN = re.compile(r"(?:(?<=[\s=(\[,:])|^)(?:~|\.{1,2})?/[^\s,;)\]]*|\b[A-Za-z]:\\[^\s,;]*")
RE_NOM_POINTE = re.compile(r"\b(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+\b")
RE_IDENTITE = re.compile(r"(?i)\b(host(?:name)?|nom[_-]?h[oô]te|machine|client|user(?:name)?|utilisateur|login|uid|"
                         r"name|nom|from|to|rcpt|sender|helo|ssid|domain|domaine|fichier|file|path|chemin|share|partage)"
                         r"(\s*[=:]\s*)(\S+)")
RE_JETON_LONG = re.compile(r"\b(?=[A-Za-z0-9+/_=-]*\d)(?=[A-Za-z0-9+/_=-]*[A-Za-z])[A-Za-z0-9+/_=-]{24,}\b")
PSEUDOS = ("ipi-", "ipe-", "<")


def pseudonyme(ip, cle):
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return "<adresse>"
    genre = "ipi" if (a.is_private or a.is_loopback or a.is_link_local) else "ipe"
    return genre + "-" + hmac.new(cle, a.compressed.encode(), hashlib.sha256).hexdigest()[:10]


def _ipv6(m, cle):
    t = m.group(0)
    try:
        ipaddress.ip_address(t.split("%")[0])
    except ValueError:
        return t   # heure (12:34:56), compteur… : laissé tel quel
    return pseudonyme(t, cle)


def filtrer_ligne(l, cle, noms=()):
    """Une ligne de journal → version sans donnée personnelle ni secret. L'ordre compte."""
    l = RE_CTRL.sub(" ", str(l)[:2000])
    if "-----BEGIN" in l or "PRIVATE KEY" in l:
        return "<ligne retirée : clé>"
    l = RE_SECRET.sub(lambda m: m.group(1) + m.group(2) + "***", l)
    l = RE_COURRIEL.sub("<courriel>", l)
    l = RE_URL.sub("<url>", l)
    l = RE_GUILLEMETS.sub("<texte>", l)
    l = RE_MAC.sub("<mac>", l)
    l = RE_IPV4.sub(lambda m: pseudonyme(m.group(0), cle), l)
    l = RE_IPV6_CAND.sub(lambda m: _ipv6(m, cle), l)
    l = RE_UNC.sub("<machine>", l)
    l = RE_CHEMIN.sub("<chemin>", l)
    l = RE_IDENTITE.sub(lambda m: m.group(1) + m.group(2) + (m.group(3) if m.group(3).startswith(PSEUDOS) else "***"), l)
    for n in noms:
        l = re.sub(r"(?i)(?<![\w-])" + re.escape(n) + r"(?![\w-])", "<machine>", l)
    l = RE_NOM_POINTE.sub("<nom>", l)
    l = RE_JETON_LONG.sub("<jeton>", l)
    return re.sub(r"\s+", " ", l).strip()[:240]


def noms_a_retirer():
    """Noms que le pare-feu connaît : son nom d'hôte, les noms donnés par l'administrateur, ceux de
    l'inventaire (DHCP, détection) et des postes Windows. Retirés partout où ils apparaissent."""
    noms = set()
    try:
        noms.add(socket.gethostname())
    except OSError:
        pass

    def fouiller(v, prof=0):
        if prof > 6 or len(noms) > 5000:
            return
        if isinstance(v, dict):
            for k, x in v.items():
                if isinstance(x, str) and k in ("nom", "nom_dhcp", "hostname", "nom_hote", "nom_detecte", "machine",
                                                "nom_netbios", "nom_poste", "utilisateur"):
                    noms.add(x)
                else:
                    fouiller(x, prof + 1)
        elif isinstance(v, list):
            for x in v[:5000]:
                fouiller(x, prof + 1)
    for p in (C.NOMS, C.INVENTAIRE, C.POSTES):
        fouiller(lire_json(p, {}))
    for x in lire_json(C.NOMS, {}).values():
        if isinstance(x, str):
            noms.add(x)
    return sorted({n.strip() for n in noms if isinstance(n, str) and 3 <= len(n.strip()) <= 64},
                  key=len, reverse=True)


def interdits_locaux():
    """Valeurs qui ne doivent JAMAIS partir : noms connus, licence et jeton du portail, nom d'hôte."""
    v = set(noms_a_retirer())
    p = lire_json("/etc/ianpf/portail.json", {})
    for k in ("licence", "jeton", "cle_sauvegarde"):
        if isinstance(p.get(k), str) and len(p[k]) >= 6:
            v.add(p[k])
    return sorted(v)


RE_CONTROLES = [("ipv4", RE_IPV4), ("mac", RE_MAC), ("courriel", RE_COURRIEL), ("url", RE_URL),
                ("cle", re.compile(r"-----BEGIN|PRIVATE KEY")),
                ("chemin", re.compile(r"(?<![<\w])/(?:etc|var|home|srv|opt|root|tmp|usr|mnt|media|run)\b")),
                ("fichier", re.compile(r"(?i)\b[\w-]+\.(?:docx?|xlsx?|pptx?|pdf|txt|csv|zip|exe|jpe?g|png|odt|ods|py|sh)\b"))]


def controle(objet, interdits=()):
    """Recherche AUTOMATIQUE de ce qui ne doit pas partir. Renvoie la liste des problèmes ([] = propre)."""
    s = canon(objet) if not isinstance(objet, str) else objet
    pb = [nom for nom, rx in RE_CONTROLES if rx.search(s)]
    bas = s.lower()
    pb += ["valeur_interdite"] * any(len(x) >= 4 and x.lower() in bas for x in interdits)
    return pb


# ------------------------------------------------------------------ audit IA-4 : IA du bastion = fournisseur tiers (RGPD)
# Fournisseur du modèle utilisé par l'agent IA de l'assistance payante (réglage ASSISTANCE_IA_FOURNISSEUR, choisi par
# ElectroniSafe ; défaut = « mistral », Mistral AI, France, API dans l'UE : décision de l'éditeur du 09/12/2026). Affiché AVANT
# l'ouverture du ticket ; le bastion ne démarre l'agent IA que si le client a dit OUI et si le fournisseur annoncé ici
# est bien le sien (sinon : technicien humain seulement).
FOURNISSEURS_IA = {
    "claude": {"nom": "Anthropic PBC (Claude)", "pays": "us", "hors_ue": True, "garantie": "cct"},
    # décision de l'éditeur (09/12/2026) : Mistral AI (France, API hébergée dans l'UE) = fournisseur PAR DÉFAUT
    "mistral": {"nom": "Mistral AI", "pays": "fr", "hors_ue": False, "garantie": "", "hebergement": "ue"},
    "bastion": {"nom": "ElectroniSafe", "pays": "ue", "hors_ue": False, "garantie": ""},
}


def fournisseur_ia():
    k = str(C.lire_conf().get("ASSISTANCE_IA_FOURNISSEUR", "mistral") or "mistral").strip().lower()
    k = k if k in FOURNISSEURS_IA else "mistral"
    return {"cle": k, **FOURNISSEURS_IA[k]}


RE_CIVILITE = re.compile(r"(?<![\w])(?:M\.|Mme|Mlle|Mr\.?|Mrs\.?|Ms\.?|Dr\.?|Me|Pr\.?|Monsieur|Madame|Mademoiselle|"
                         r"Herr|Frau|Sr\.|Sra\.|Sig\.|Sig\.ra|Dott\.|Signor|Signora|Señor|Señora|Senhor|Senhora|Mevrouw|"
                         r"Meneer|Pan|Pani|Kolega|collègue|technicien|technicienne|salarié|salariée|employé|employée|"
                         r"comptable|directeur|directrice|gérant|gérante|stagiaire)"
                         r"(?:\s+[A-ZÀ-ÖØ-Þ][\w'’-]*){1,3}", re.UNICODE)
RE_PRENOM_NOM = re.compile(r"\b[A-ZÀ-ÖØ-Þ][a-zà-öø-ÿ'’-]{1,30}\s+[A-ZÀ-ÖØ-Þ]{2,30}\b(?:[-\s][A-ZÀ-ÖØ-Þ]{2,30}\b)?")
RE_DEUX_MAJ = re.compile(r"\b([A-ZÀ-ÖØ-Þ][a-zà-öø-ÿ'’-]{1,30})\s+([A-ZÀ-ÖØ-Þ][a-zà-öø-ÿ'’-]{1,30})\b")
RE_MACHINE_NOM = re.compile(r"\b(?i:pc|srv|serveur|server|desktop|laptop|portable|nas|poste|ws|imprimante|printer)"
                            r"[-_][A-Za-z0-9_-]{1,40}\b|\bDESKTOP-[A-Z0-9]{5,10}\b|\b[A-Z]{2,}[0-9]{2,}[A-Z0-9-]*\b")
# mots capitalisés courants qui ne sont pas des noms de personnes (produits, jours, mois, termes du logiciel)
MOTS_NON_PERSONNES = {x.lower() for x in (
    "IA-N", "ElectroniSafe", "Windows", "Linux", "Ubuntu", "Debian", "Suricata", "CrowdSec", "Unbound", "Stripe", "Google",
    "Microsoft", "Office", "Outlook", "Teams", "Chrome", "Firefox", "Edge", "Safari", "Android", "Apple", "TeamViewer",
    "AnyDesk", "WireGuard", "OpenVPN", "IPsec", "Synology", "QNAP", "Orange", "Free", "Bouygues", "SFR", "Livebox",
    "Freebox", "Bbox", "Pare-feu", "Assistance", "Internet", "Wi-Fi", "Wifi", "Gmail", "Yahoo", "Hotmail", "Zoom", "Skype",
    "Lundi", "Mardi", "Mercredi", "Jeudi", "Vendredi", "Samedi", "Dimanche", "Janvier", "Février", "Mars", "Avril", "Mai",
    "Juin", "Juillet", "Août", "Septembre", "Octobre", "Novembre", "Décembre", "Bonjour", "Merci", "Depuis", "Quand",
    "Le", "La", "Les", "Un", "Une", "Mon", "Ma", "Mes", "Notre", "Nos", "Ce", "Cette", "Il", "Elle", "Je", "Nous", "Vous",
    "On", "Et", "Mais", "Ou", "Si", "Pas", "Plus", "Aucun", "Aucune", "Tout", "Tous", "Hier", "Aujourd", "Demain", "Depuis",
    "Après", "Avant", "Pendant", "Sur", "Dans", "Avec", "Sans", "Pour", "Par", "The", "My", "Our", "Since", "When",
    "Hello", "Thanks", "Mail", "Courriel", "Serveur", "Server", "Box", "Routeur", "Router", "Imprimante", "Printer")}


def _ipv6_texte(c, cle):
    """Candidat IPv6 dans un texte libre : la ponctuation finale (« . », « : ») n'en fait pas partie."""
    for fin in range(len(c), 1, -1):
        if fin < len(c) and c[fin] not in ".:":
            break
        try:
            ipaddress.ip_address(c[:fin].split("%")[0])
        except ValueError:
            continue
        return pseudonyme(c[:fin], cle) + c[fin:]
    return c


def minimiser_texte(t, cle, noms=(), maxi=PROBLEME_MAX):
    """Texte LIBRE écrit par le client (description du problème, réponses dans la conversation) avant qu'il parte
    vers le serveur d'assistance et, s'il l'a accepté, vers le fournisseur du modèle d'IA (audit IA-4, RGPD art. 5.1.c).
    Retirés : secrets, adresses de courriel, liens, adresses MAC ; adresses IP pseudonymisées (même clé que le
    diagnostic, gardée sur le pare-feu) ; noms de machines connus et noms de forme « machine » ; noms de domaine
    et d'hôte ; noms de personnes (civilité + nom, « Prénom NOM », deux mots capitalisés qui se suivent hors liste
    de mots courants) ; jetons longs. Les retours à la ligne sont gardés. Préfère retirer trop que pas assez."""
    t = RE_CTRL.sub(" ", str(t))[:maxi * 2]
    if "-----BEGIN" in t or "PRIVATE KEY" in t:
        t = re.sub(r"-----BEGIN[\s\S]*?(?:-----END[^-]*-----|$)", "<clé retirée>", t)
    t = RE_SECRET.sub(lambda m: m.group(1) + m.group(2) + "***", t)
    t = RE_COURRIEL.sub("<courriel>", t)
    t = RE_URL.sub("<url>", t)
    t = RE_MAC.sub("<mac>", t)
    t = RE_IPV4.sub(lambda m: pseudonyme(m.group(0), cle), t)
    t = RE_IPV6_CAND.sub(lambda m: _ipv6_texte(m.group(0), cle), t)
    t = RE_UNC.sub("<machine>", t)
    t = RE_CHEMIN.sub("<chemin>", t)
    for n in noms:
        t = re.sub(r"(?i)(?<![\w-])" + re.escape(n) + r"(?![\w-])", "<machine>", t)
    t = RE_MACHINE_NOM.sub("<machine>", t)
    t = RE_NOM_POINTE.sub("<nom>", t)
    t = RE_CIVILITE.sub(lambda m: m.group(0).split()[0] + " <personne>", t)
    t = RE_PRENOM_NOM.sub("<personne>", t)

    def deux(m):
        a, b = m.group(1), m.group(2)
        if a.lower() in MOTS_NON_PERSONNES or b.lower() in MOTS_NON_PERSONNES:
            return m.group(0)
        return "<personne>"
    t = RE_DEUX_MAJ.sub(deux, t)
    t = RE_JETON_LONG.sub("<jeton>", t)
    t = re.sub(r"[ \t]+", " ", t)
    return t.strip()[:maxi]


# ------------------------------------------------------------------ paquet de diagnostic
def _commande(cmd, delai=20):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=delai)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except (OSError, subprocess.TimeoutExpired):
        return 99, ""


def _mot(v, rx=re.compile(r"[A-Za-z0-9._+-]{1,64}")):
    v = str(v or "").strip()
    return v if rx.fullmatch(v) else "?"


def logiciel():
    v = "inconnue"
    try:
        v = os.path.basename(os.readlink("/opt/ianpf").rstrip("/"))
    except OSError:
        try:
            v = open("/opt/ianpf/VERSION", encoding="utf-8").read(40).strip()
        except OSError:
            pass
    e = lire_json("/var/lib/ianpf/maj/etat.json", {})
    return {"version": _mot(v), "precedente": _mot(e.get("precedente", "")) if e.get("precedente") else "",
            "derniere_operation": {k: _mot(e.get(k, "")) for k in ("op_type", "op_version", "op_statut")}}


def systeme():
    s = {"processeurs": os.cpu_count() or 0}
    try:
        u = os.uname()
        s.update(noyau=_mot(u.release), architecture=_mot(u.machine))
    except AttributeError:
        pass
    try:
        osr = dict(l.strip().split("=", 1) for l in open("/etc/os-release", encoding="utf-8") if "=" in l)
        s["distribution"] = _mot(osr.get("ID", "").strip('"')) + " " + _mot(osr.get("VERSION_ID", "").strip('"'))
    except (OSError, ValueError):
        pass
    try:
        s["demarre_depuis_h"] = int(float(open("/proc/uptime").read().split()[0]) // 3600)
        s["charge"] = [round(x, 2) for x in os.getloadavg()]
        m = {l.split(":")[0]: int(l.split()[1]) for l in open("/proc/meminfo") if l.split()[1:2] and l.split()[1].isdigit()}
        s["memoire_utilisee_pct"] = round(100 - 100 * m.get("MemAvailable", 0) / max(1, m.get("MemTotal", 1)))
    except (OSError, ValueError, IndexError, AttributeError):
        pass
    disques = {}
    for d in ("/", "/var"):
        try:
            st = os.statvfs(d)
            disques[d] = round(100 - 100 * st.f_bavail / max(1, st.f_blocks))
        except (OSError, AttributeError):
            pass
    s["disque_utilise_pct"] = {"racine": disques.get("/"), "var": disques.get("/var")}
    return s


def reglages():
    c = C.lire_conf()
    out = {k: (c[k] if re.fullmatch(r"[a-z]{1,12}", c.get(k, "")) else "?") for k in REGLAGES_DIAG if k in c}
    out["portail_relie"] = os.path.exists("/etc/ianpf/portail.json")
    return out


def services():
    out = {}
    for s in SERVICES_DIAG:
        rc, t = _commande(["systemctl", "is-active", s], 10)
        out[s] = t.strip() if re.fullmatch(r"[a-z-]{1,20}", t.strip()) else "inconnu"
    return out


def autotests(cle, noms):
    rc, t = _commande([MAJ_BIN, "sante"], 60)
    rc2, tables = _commande(C.dans_netns(["nft", "list", "tables"]), 15)
    return {"sante": "sain" if rc == 0 else ("absent" if rc == 99 else "pas_sain"),
            "detail": [filtrer_ligne(l, cle, noms) for l in t.splitlines()[:10] if l.strip()],
            "tables_nftables": sorted(set(re.findall(r"(?m)^table (?:inet|ip|ip6|bridge|arp|netdev) ([a-z0-9_]{1,32})$", tables)))}


def evenements_24h():
    compte = collections.Counter()
    for e in C.lire_evenements(5000, horloge() - 86400):
        t, g = str(e.get("type", "")), e.get("gravite")
        if RE_MOT.fullmatch(t) and g in ("critique", "important", "info"):
            compte[(t, g)] += 1
    return [{"type": t, "gravite": g, "nombre": n} for (t, g), n in sorted(compte.items())]


def journaux(cle, noms):
    out = {}
    for u in JOURNAUX:
        rc, t = _commande(["journalctl", "-u", u, "--since", "-24h", "-p", "notice", "-n", "30", "-o", "cat",
                           "--no-pager", "-q"], 20)
        lignes = []
        for l in t.splitlines()[-30:]:
            f = filtrer_ligne(l, cle, noms)
            if f and controle(f, noms):
                f = "<ligne retirée par le contrôle>"
            if f:
                lignes.append(f)
        if lignes:
            out[u] = lignes
    return out


def paquet(cle):
    noms = noms_a_retirer()
    p = {"format": 1, "cree": iso(), "logiciel": logiciel(), "systeme": systeme(), "reglages": reglages(),
         "services": services(), "autotests": autotests(cle, noms), "evenements_24h": evenements_24h(),
         "journaux": journaux(cle, noms),
         "pseudonymisation": "HMAC-SHA256 ; clé propre à la session, gardée sur le pare-feu, détruite à la fin"}
    while len(canon(p)) > PAQUET_MAX and p["journaux"]:
        p["journaux"].pop(sorted(p["journaux"])[-1])
    return p


def cle_pseudo(attente=False):
    p = CLE_PSEUDO_ATTENTE if attente else CLE_PSEUDO
    try:
        b = open(p, "rb").read(64)
        if len(b) == 32:
            return b
    except OSError:
        pass
    b = secrets.token_bytes(32)
    ecrire(p, b, 0o600)
    return b


# ------------------------------------------------------------------ réseau (client HTTPS + certificat)
def cible():
    """(hôte, port) du serveur d'assistance : ASSISTANCE_URL, https seulement, sans chemin."""
    c = C.lire_conf()
    url = c.get("ASSISTANCE_URL", "").strip().rstrip("/")
    m = re.fullmatch(r"https://([A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)(?::(\d{1,5}))?", url)
    if not m:
        return None
    port = int(m.group(2) or 443)
    return (m.group(1).lower(), port) if 0 < port < 65536 else None


def chemin_ac():
    """V-M3 (vérification de 937cc39, 17/12) : autorité du serveur d'assistance SEULEMENT dans /etc/ianpf/assistance/
    (dossier root, jamais archivé ni restauré) : avant, tout fichier de /etc/ianpf (dont un fichier texte restaurable
    de forme PEM) pouvait devenir l'autorité. ASSISTANCE_AC est en plus gardé à la restauration (CONF_GARDEES)."""
    p = C.lire_conf().get("ASSISTANCE_AC", "") or AC_DEFAUT
    return p if re.fullmatch(r"/etc/ianpf/assistance/[A-Za-z0-9._-]{1,120}", p) and ".." not in p else AC_DEFAUT


def configure():
    return bool(cible()) and os.path.isfile(chemin_ac())


def resoudre(hote, port):
    """Adresse à joindre, choisie par ROOT : publique seulement (anti-SSRF, anti-rebond DNS). Au banc,
    l'adresse exacte du bastion simulé est permise. Une seule adresse non publique = refus."""
    banc = C.lire_conf().get("MODE") == "banc"
    if banc and f"https://{hote}:{port}" == URL_BANC:
        return "198.51.100.95"
    try:
        ips = {ipaddress.ip_address(x[4][0].split("%")[0]) for x in socket.getaddrinfo(hote, port, type=socket.SOCK_STREAM)}
    except (OSError, ValueError, UnicodeError):
        raise Refus("resolution")
    if not ips or not all(a.is_global and not a.is_multicast for a in ips):
        raise Refus("adresse_interdite")
    return str(sorted(ips, key=lambda a: a.version)[0])


def contexte(cert=None, cle=None, ac=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=ac or chemin_ac())   # SEULE autorité reconnue : celle du serveur d'assistance
    if cert:
        ctx.load_cert_chain(cert, cle)
    return ctx


def requete(methode, chemin, corps, ip, hote, port, cert=None, cle=None, lecture=DELAI, maxi=REPONSE_MAX, ac=None):
    """Une requête ; (statut, dict). Connexion à l'adresse choisie par root, nom vérifié dans le certificat,
    aucune redirection, aucun mandataire, réponse bornée."""
    debut = time.monotonic()
    try:
        brut = socket.create_connection((ip, port), DELAI)
        s = contexte(cert, cle, ac).wrap_socket(brut, server_hostname=hote)
        s.settimeout(lecture)
        h = http.client.HTTPConnection(hote, port, timeout=lecture)
        h.sock = s
        donnees = json.dumps(corps, ensure_ascii=True).encode() if corps is not None else None
        entetes = {"User-Agent": f"IA-N-Pare-feu-assistance/{PROTOCOLE}", "Accept": "application/json"}
        if donnees is not None:
            entetes["Content-Type"] = "application/json"
        h.request(methode, chemin, body=donnees, headers=entetes)
        r = h.getresponse()
        morceaux, total = [], 0
        while True:
            b = r.read(65536)
            if not b:
                break
            total += len(b)
            if total > maxi or time.monotonic() - debut > lecture + DELAI + 5:
                raise Refus("reponse_trop_grande")
            morceaux.append(b)
        h.close()
    except (OSError, ssl.SSLError, http.client.HTTPException):
        raise Refus("injoignable")
    try:
        v = json.loads(b"".join(morceaux).decode("utf-8")) if morceaux else {}
    except (ValueError, UnicodeDecodeError):
        v = None
    return r.status, (v if isinstance(v, dict) else {})


# ------------------------------------------------------------------ session (root)
def session():
    return lire_json(SESSION, {})


def active(s=None):
    s = s if s is not None else session()
    return s.get("etat") == "active" and horloge() < float(s.get("fin", 0))


def lire_demandes():
    d = lire_json(DEMANDES, {})
    d.setdefault("liste", [])
    return d


def ecrire_demandes(d):
    d["liste"] = d["liste"][-DEMANDES_MAX:]
    ecrire_json(DEMANDES, d, 0o640)


def etat_interface():
    """Tout ce que la page Assistance affiche (aucun secret : ni clé, ni certificat, ni clé de pseudonymes)."""
    import ianpf_portail as P
    s = session()
    rapports = []
    try:
        for n in sorted(os.listdir(RAPPORTS), reverse=True)[:RAPPORTS_GARDES]:
            r = lire_json(os.path.join(RAPPORTS, n), {})
            if r:
                rapports.append(r)
    except OSError:
        pass
    try:
        envoyes = open(ENVOYES, encoding="utf-8").read().splitlines()[-20:]
    except OSError:
        envoyes = []
    rapports.sort(key=lambda r: r.get("fin_reelle", 0), reverse=True)
    pe = P.lire_etat()
    return {"configure": configure(), "portail": bool(P.conf_portail()) and pe.get("statut") == "relie",
            "session": {k: s.get(k) for k in ("id", "niveau", "duree", "accord", "debut", "fin", "etat", "raison", "ia", "offre",
                                              "ticket_id", "url_paiement", "prix", "prolongation", "diagnostic_joint",
                                              "modele_ia", "fournisseur_ia")},
            "fournisseur_ia": fournisseur_ia(),   # audit IA-4 : affiché AVANT l'ouverture du ticket
            "conversation": lire_demandes().get("conversation", []) if s else [],
            "active": active(s), "demandes": lire_demandes().get("liste", []) if s else [],
            "journal": verifier_journal(), "envoyes": envoyes, "rapports": rapports,
            "horloge": horloge()}


def apercu():
    """Paquet qui partira EN PREMIER si le client autorise : montré tel quel, empreinte comprise."""
    with Verrou():
        cle = cle_pseudo(attente=True)
        p = paquet(cle)
        pb = controle(p, interdits_locaux())
        v = {"t": horloge(), "paquet": p, "empreinte": empreinte(p), "controle": pb}
        ecrire_json(APERCU, v, 0o600)
        return v


def nouvel_id(prefixe, n):
    return prefixe + base64.b32encode(secrets.token_bytes(n)).decode().lower().rstrip("=")[:{"s-": 20, "d-": 16}[prefixe]]


def autoriser(niveau, duree, accord, empreinte_vue):
    """Décision du CLIENT (code à 6 chiffres déjà vérifié par ianpf-action). Crée la clé du pare-feu,
    la demande de certificat, puis lance l'inscription (unité passagère dans l'espace réseau)."""
    if niveau not in NIVEAUX or duree not in DUREES or accord not in ACCORDS:
        raise Refus("parametre")
    import ianpf_portail as P
    with Verrou():
        s = session()
        if s.get("etat") in ("inscription", "active", "cloture"):
            raise Refus("deja")
        if not configure():
            raise Refus("non_configure")
        if not P.conf_portail() or P.lire_etat().get("statut") != "relie":
            raise Refus("portail")
        ap = lire_json(APERCU, {})
        if ap.get("empreinte") != empreinte_vue or horloge() - float(ap.get("t", 0)) > APERCU_VIE or ap.get("controle"):
            raise Refus("apercu")
        try:
            os.replace(CLE_PSEUDO_ATTENTE, CLE_PSEUDO)
        except OSError:
            raise Refus("apercu")
        sid, csr_sha = preparer_cle()
        hote, port = cible()
        maintenant = horloge()
        s = {"id": sid, "site": P.conf_portail()["site"], "niveau": niveau, "duree": duree, "accord": accord,
             "debut": maintenant, "fin": maintenant + duree, "etat": "inscription", "hote": hote, "port": port,
             "csr_sha256": csr_sha}
        ecrire_json(SESSION, s, 0o600)
        ecrire_demandes({"session": sid, "liste": [], "initial": {"id": "initial", "statut": "fait", "donnees": ap["paquet"],
                                                                  "envoi": "a_faire", "empreinte": ap["empreinte"]}})
        effacer(APERCU)
        journaliser("autorisation", session=sid, niveau=niveau, duree=duree, accord=accord, paquet_initial=ap["empreinte"])
        evenement("info", "msg.assistance_autorisee", niveau=niveau, heures=duree // 3600)
    if not lancer_op("inscrire"):
        terminer("echec_inscription")
        raise Refus("occupe")
    return {"session": sid}


def preparer_cle():
    """Clé privée CRÉÉE ICI (jamais reçue), demande de certificat, copie de l'AC publique ; renvoie (session, empreinte)."""
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    sid = nouvel_id("s-", 15)
    cle = ec.generate_private_key(ec.SECP256R1())
    csr = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, sid)])).sign(cle, hashes.SHA256())
    gid = gid_assistance()
    os.makedirs(CLIENT, mode=0o750, exist_ok=True)
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        os.chown(CLIENT, 0, gid if gid is not None else 0)
        os.chmod(CLIENT, 0o750)
    ecrire(os.path.join(CLIENT, "cle.pem"), cle.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                              serialization.NoEncryption()), 0o640, gid)
    ecrire(os.path.join(CLIENT, "csr.pem"), csr.public_bytes(serialization.Encoding.PEM), 0o640, gid)
    ecrire(AC_CLIENT, open(chemin_ac(), "rb").read(65536), 0o640, gid)
    return sid, hashlib.sha256(csr.public_bytes(serialization.Encoding.DER)).hexdigest()


def _verifier_ticket(t, s, conf):
    tk, sig = t.get("ticket"), t.get("sig")
    if not (isinstance(tk, dict) and isinstance(sig, str) and len(sig) <= 200):
        raise Refus("ticket")
    attendu = {"v": 1, "session": s["id"], "csr_sha256": s["csr_sha256"], "niveau": s["niveau"]}
    if conf.get("site"):
        attendu["site"] = conf["site"]
    base = set(attendu) | {"site", "fin", "emis"}
    if any(tk.get(k) != v for k, v in attendu.items()) or not base <= set(tk) <= base | OPTIONNELS_TICKET:
        raise Refus("ticket")
    if not isinstance(tk.get("fin"), int) or not isinstance(tk.get("emis"), int):
        raise Refus("ticket")
    if s.get("ticket_id"):   # payant : la durée est celle PAYÉE, comptée depuis l'ouverture
        if tk.get("ticket_id") != s["ticket_id"] or tk.get("agent") not in ("ia", "humain") or not isinstance(tk.get("minutes"), int) \
                or tk["fin"] - tk["emis"] != tk["minutes"] * 60 or not 0 < tk["minutes"] <= 240:
            raise Refus("ticket")
        if not horloge() - 600 < tk["fin"] <= horloge() + 86400:
            raise Refus("ticket")
    elif abs(tk["fin"] - s["fin"]) > 300:
        raise Refus("ticket")
    return {"ticket": tk, "sig": sig}


def inscrire():
    """Root, dans l'espace réseau : ticket signé par le portail (prouve le service payant) + demande de
    certificat → serveur d'assistance → certificat court (fin = fin de l'autorisation)."""
    import ianpf_portail as P
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    with Verrou():
        s = session()
        if s.get("etat") != "inscription":
            return 1
    try:
        if s.get("ticket_signe"):   # payant : ticket rendu par le portail après le paiement
            ticket = s["ticket_signe"]
        else:
            conf = P.conf_portail()
            if not conf:
                raise Refus("portail")
            rep = P.appeler(conf["url"], "/api/v1/assistance/ticket",
                            {"protocole": PROTOCOLE, "site": conf["site"], "session": s["id"], "csr_sha256": s["csr_sha256"],
                             "niveau": s["niveau"], "duree": s["duree"]}, conf["jeton"])
            ticket = _verifier_ticket(rep, s, conf)
        ip = resoudre(s["hote"], s["port"])
        csr_pem = open(os.path.join(CLIENT, "csr.pem"), encoding="ascii").read(8192)
        corps = {**ticket, "csr": csr_pem, "integrite": integrite()}
        if s.get("ia"):
            corps["probleme"] = s.get("probleme", "")   # déjà minimisé par ticket_creer
            corps["diagnostic_joint"] = bool(s.get("diagnostic_joint"))
            corps["modele_ia"] = s.get("modele_ia") is True   # audit IA-4 : sans OUI explicite, aucun agent IA
            corps["fournisseur_ia"] = s.get("fournisseur_ia", "") if corps["modele_ia"] else ""
        statut, r = requete("POST", "/v1/inscription", corps, ip, s["hote"], s["port"])
        noter_envoi(f"https://{s['hote']}:{s['port']}/v1/inscription", corps, statut)
        pem = r.get("certificat")
        if statut != 200 or not isinstance(pem, str) or len(pem) > 8192:
            raise Refus(f"inscription_{statut}" if statut != 200 else "certificat")
        cert = x509.load_pem_x509_certificate(pem.encode("ascii"))
        cle = serialization.load_pem_private_key(open(os.path.join(CLIENT, "cle.pem"), "rb").read(), None)
        cn = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
        fin_cert = cert.not_valid_after_utc.timestamp()
        if (cert.public_key().public_numbers() != cle.public_key().public_numbers() or not cn or cn[0].value != s["id"]
                or fin_cert > s["fin"] + 300 + (7200 if s.get("ia") else 0)):
            raise Refus("certificat")
        ecrire(os.path.join(CLIENT, "cert.pem"), pem, 0o640, gid_assistance())
        with Verrou():
            s2 = session()
            if s2.get("id") != s["id"] or s2.get("etat") != "inscription":
                return 1   # révoquée pendant l'inscription
            s2.update(etat="active", ip=ip)
            ecrire_json(SESSION, s2, 0o600)
        journaliser("inscription", session=s["id"], certificat_fin=iso(fin_cert),
                    certificat_sha256=hashlib.sha256(pem.encode()).hexdigest())
        evenement("info", "msg.assistance_active", session=s["id"])
        demarrer_demon(ip)
        return 0
    except Refus as e:
        journaliser("inscription_refusee", session=s.get("id", ""), code=e.code)
        evenement("info", "msg.assistance_echec", code=e.code)
        with Verrou():
            s2 = session()
            s2["code"] = e.code
            ecrire_json(SESSION, s2, 0o600)
        terminer("echec_inscription")
        if sans_unites():
            cloturer()
        return 1
    except Exception as e:   # P.ErreurPortail, cryptographie…
        code = getattr(e, "code", type(e).__name__)[:40]
        journaliser("inscription_refusee", session=s.get("id", ""), code=code)
        evenement("info", "msg.assistance_echec", code=code)
        terminer("echec_inscription")
        if sans_unites():
            cloturer()
        return 1


def demarrer_demon(ip):
    """Le démon (sans droits) ne peut joindre QUE l'adresse du serveur : fichier de réglage passager de l'unité."""
    regle = f"[Service]\nIPAddressDeny=any\nIPAddressAllow={ipaddress.ip_address(ip)}\n"
    cible_dropin = os.path.join(DOSSIER, "dropin-essai.conf") if sans_unites() else DROPIN
    ecrire(cible_dropin, regle, 0o644)
    if sans_unites():
        return
    systemctl("daemon-reload")
    systemctl("start", "--no-block", UNITE)


def terminer(raison):
    """Fin de session : IMMÉDIATE côté pare-feu (plus aucune demande acceptée), puis clôture réseau."""
    with Verrou():
        s = session()
        if s.get("etat") not in ("inscription", "active"):
            return False
        s.update(etat="cloture", raison=raison, fin_reelle=horloge())
        ecrire_json(SESSION, s, 0o600)
        d = lire_demandes()
        for x in d["liste"]:
            if x.get("statut") == "attente_accord":
                x.update(statut="annulee", envoi="")
        ecrire_demandes(d)
        journaliser("fin", session=s.get("id", ""), raison=raison)
        evenement("info", "msg.assistance_fin", raison=raison)
    if not sans_unites():
        systemctl("stop", "--no-block", UNITE, delai=20)
        if not lancer_op("cloturer"):
            cloturer(reseau=False)
    return True


def revoquer():
    return {"fait": terminer("revoquee")}


def cloturer(reseau=True):
    """Prévient le serveur (qui révoque le certificat et rend SA partie du rapport), écrit le rapport de
    session, puis détruit la clé, le certificat et la clé des pseudonymes."""
    with Verrou():
        s = session()
        if s.get("etat") != "cloture":
            return 1
    bastion = {"recu": False}
    cert, cle = os.path.join(CLIENT, "cert.pem"), os.path.join(CLIENT, "cle.pem")
    if reseau and os.path.isfile(cert) and s.get("ip"):
        corps = {"raison": s.get("raison", ""), "tete": tete_journal()[0]}
        try:
            statut, r = requete("POST", "/v1/fin", corps, s["ip"], s["hote"], s["port"], cert, cle, lecture=15,
                                ac=AC_CLIENT if os.path.isfile(AC_CLIENT) else None)
            noter_envoi(f"https://{s['hote']}:{s['port']}/v1/fin", corps, statut)
            if statut == 200 and isinstance(r.get("rapport"), dict) and len(canon(r["rapport"])) < 262144:
                bastion = {"recu": True, **nettoyer_rapport_bastion(r["rapport"])}
        except Refus as e:
            noter_envoi(f"https://{s['hote']}:{s['port']}/v1/fin", corps, e.code)
    with Verrou():
        d = lire_demandes()
        rapport = {"session": s.get("id"), "niveau": s.get("niveau"), "accord": s.get("accord"), "debut": s.get("debut"),
                   "fin_prevue": s.get("fin"), "fin_reelle": s.get("fin_reelle", horloge()), "raison": s.get("raison"),
                   "code": s.get("code", "") if s.get("raison") == "echec_inscription" else "", "demandes": d.get("liste", []),
                   "initial": d.get("initial", {}), "conversation": d.get("conversation", []), "ticket_id": s.get("ticket_id", ""),
                   "offre": s.get("offre", ""),
                   "bastion": bastion}
        h = journaliser("rapport", session=s.get("id", ""), empreinte=empreinte(rapport), bastion_recu=bastion["recu"])
        rapport["journal_tete"] = h
        rapport["journal"] = verifier_journal()
        nom = time.strftime("%Y%m%d-%H%M%S", time.gmtime(horloge())) + "-" + str(s.get("id", "x"))
        ecrire_json(os.path.join(RAPPORTS, nom + ".json"), rapport, 0o640)
        try:
            for vieux in sorted(os.listdir(RAPPORTS))[:-RAPPORTS_GARDES]:
                os.remove(os.path.join(RAPPORTS, vieux))
        except OSError:
            pass
        for p in ("cle.pem", "csr.pem", "cert.pem", "ac-serveur.crt"):
            effacer(os.path.join(CLIENT, p))
        for p in (CLE_PSEUDO, CLE_PSEUDO_ATTENTE, SESSION, DEMANDES, os.path.join(DOSSIER, "dropin-essai.conf")):
            effacer(p)
    if not sans_unites() and os.path.exists(DROPIN):
        effacer(DROPIN)
        systemctl("daemon-reload")
    evenement("info", "msg.assistance_rapport")
    return 0


def nettoyer_rapport_bastion(r):
    """La partie du serveur est une donnée NON FIABLE : seulement des champs attendus, bien formés."""
    out = {}
    for x in r.get("demandes", [])[:DEMANDES_MAX] if isinstance(r.get("demandes"), list) else []:
        if isinstance(x, dict) and RE_DEMANDE.fullmatch(str(x.get("id", ""))):
            out.setdefault("demandes", []).append({
                "id": x["id"], "action": str(x.get("action", ""))[:40] if RE_MOT.fullmatch(str(x.get("action", ""))) else "?",
                "technicien": x["technicien"] if RE_TECH.fullmatch(str(x.get("technicien", ""))) else "?",
                "cree": x["cree"] if isinstance(x.get("cree"), (int, float)) else 0})
    if RE_HEX64.fullmatch(str(r.get("journal_tete", ""))):
        out["journal_tete"] = r["journal_tete"]
    if isinstance(r.get("resultats_recus"), int):
        out["resultats_recus"] = r["resultats_recus"]
    return out


def echeance():
    """Chaque minute (ianpf-action) : fin automatique à l'heure, inscription ou clôture bloquées."""
    s = session()
    e, maintenant = s.get("etat"), horloge()
    if e == "active" and maintenant >= float(s.get("fin", 0)):
        terminer("expiree")
    elif e == "inscription" and maintenant - float(s.get("debut", 0)) > INSCRIPTION_MAX:
        terminer("echec_inscription")
    elif e == "cloture" and maintenant - float(s.get("fin_reelle", 0)) > 600:
        cloturer(reseau=False)
    elif e == "paiement" and maintenant - float(s.get("debut", 0)) > PAIEMENT_MAX:
        with Verrou():
            s.update(etat="cloture", raison="paiement_abandonne", fin_reelle=maintenant)
            ecrire_json(SESSION, s, 0o600)
        cloturer(reseau=False)
    elif (e == "paiement" and s.get("ticket_id")) or (e == "active" and (s.get("prolongation") or {}).get("url")):
        lancer_op("suivre")
    return 0   # au banc (IANPF_ASSISTANCE_SANS_UNITES), le script de preuve lance « cloturer » dans l'espace réseau


# ------------------------------------------------------------------ phase 2 : intégrité de la version installée
def integrite():
    """Empreintes des fichiers installés comparées au manifeste de la version (SHA256SUMS, lui-même vérifié
    contre la SBOM et la signature Ed25519 par « ianpf-maj installer »). Le bastion compare l'empreinte du
    manifeste à celles des versions OFFICIELLES. HONNÊTETÉ : quelqu'un qui contrôle sa machine peut falsifier
    cette réponse ; elle sert de constat, la règle (CGV, journaux, signature) fait le reste."""
    racine = os.path.realpath(RACINE)
    v = _mot(os.path.basename(racine)) if re.fullmatch(r"\d{1,4}\.\d{1,4}\.\d{1,4}(-[a-z0-9]{1,16})?", os.path.basename(racine)) else "?"
    try:
        brut = open(os.path.join(racine, "SHA256SUMS"), "rb").read(4 * 1024 * 1024)
    except OSError:
        return {"version": v, "officielle": False, "raison": "sans_manifeste", "manifeste_sha256": "", "modifies": 0, "ajoutes": 0, "exemples": []}
    attendus = {}
    for l in brut.decode("utf-8", "replace").splitlines():
        m = re.fullmatch(r"([0-9a-f]{64}) [ *]([A-Za-z0-9._+/-]{1,200})", l.strip())
        if m and ".." not in m.group(2):
            attendus[m.group(2)] = m.group(1)
    modifies, presents = [], set()
    for rel, h in sorted(attendus.items()):
        try:
            with open(os.path.join(racine, rel), "rb") as f:
                if hashlib.sha256(f.read()).hexdigest() != h:
                    modifies.append(rel)
        except OSError:
            modifies.append(rel)
    for d, dossiers, fichiers in os.walk(racine):
        dossiers[:] = [x for x in dossiers if x != "__pycache__"]
        for f in fichiers:
            rel = os.path.relpath(os.path.join(d, f), racine).replace(os.sep, "/")
            if not f.endswith(".pyc") and rel != "SHA256SUMS":
                presents.add(rel)
    ajoutes = sorted(presents - set(attendus))
    return {"version": v, "officielle": not modifies and not ajoutes, "raison": "" if not modifies and not ajoutes else "fichiers_modifies",
            "manifeste_sha256": hashlib.sha256(brut).hexdigest(), "modifies": len(modifies), "ajoutes": len(ajoutes),
            "exemples": (modifies + ajoutes)[:10]}


# ------------------------------------------------------------------ phase 2 : conversation, ticket payant, code, prolongation
def ajouter_conversation(de, genre, texte, d=None):
    """Conversation affichée au client (ianpf-ui l'échappe). « de » : t-ia (l'IA), t-xx (un humain), client.
    d : état des demandes déjà chargé par l'appelant (il l'écrira lui-même)."""
    ecrire_ici = d is None
    d = lire_demandes() if d is None else d
    conv = d.setdefault("conversation", [])
    conv.append({"t": horloge(), "de": de if de == "client" or RE_TECH.fullmatch(str(de)) else "?",
                 "genre": genre if genre in GENRES + ("reponse", "humain") else "info", "texte": texte_sur(texte)})
    d["conversation"] = conv[-300:]
    if ecrire_ici:
        ecrire_demandes(d)


def message_client(texte, humain=False):
    """Réponse du client (ou « Parler à un humain ») : notée, puis envoyée par le démon (POST /v1/message)."""
    texte = texte_sur(texte)
    if not texte and not humain:
        raise Refus("parametre")
    with Verrou():
        s = session()
        if not active(s) or not s.get("ia"):
            raise Refus("inactive")
        genre = "humain" if humain else "reponse"
        ajouter_conversation("client", genre, texte or "-")
        envoi = minimiser_texte(texte, cle_pseudo(), interdits_locaux(), TEXTE_MAX) if texte else "-"   # audit IA-4
        d = lire_demandes()
        d.setdefault("sortants", []).append({"id": "m-" + secrets.token_hex(8), "chemin": "/v1/message",
                                             "corps": {"texte": envoi or "-", "genre": genre}})
        ecrire_demandes(d)
        journaliser("message_client", session=s["id"], genre=genre, taille=len(texte))
    return {}


def portail_assistance():
    """(adresse, jeton) du portail : celui de la liaison (abonné) ou ASSISTANCE_PORTAIL_URL (non abonné, sans jeton)."""
    import ianpf_portail as P
    conf = P.conf_portail()
    if conf:
        return conf["url"], conf["jeton"], conf["site"]
    url = P.url_permise(C.lire_conf().get("ASSISTANCE_PORTAIL_URL", ""))
    if not url:
        raise Refus("non_configure")
    return url, "", ""


def lien_paiement_ok(lien):
    """Lien montré au client : page Stripe Checkout seulement (faux Stripe du banc en http : MODE=banc seulement)."""
    return bool(RE_URL_PAIEMENT.fullmatch(lien)) and (lien.startswith("https://") or C.lire_conf().get("MODE") == "banc")


def ticket_creer(texte, joindre, empreinte_vue, code="", ia=None):
    """Le client décrit son problème (et joint ou non le diagnostic qu'il a vu). Abonné : demande de paiement au
    portail ; non abonné : code à usage unique obtenu après paiement sur la page publique du portail.
    ia (audit IA-4) : True SEULEMENT si le client a accepté, après l'avoir lu, que l'agent IA du fournisseur annoncé
    traite sa demande ; toute autre valeur (None, absent, « oui »…) = refus : technicien humain seulement.
    Le texte est MINIMISÉ ici (adresses, noms d'hôte, courriels, noms de personnes) : seule la version minimisée
    est gardée et envoyée."""
    import ianpf_portail as P
    texte = texte_sur(texte, PROBLEME_MAX)
    if len(texte) < 10 or not isinstance(joindre, bool):
        raise Refus("parametre")
    consentement_ia = ia is True
    if code and not RE_CODE.fullmatch(code):
        raise Refus("code")
    with Verrou():
        if session().get("etat") in ("paiement", "inscription", "active", "cloture"):
            raise Refus("deja")
        if not configure():
            raise Refus("non_configure")
        abonne = bool(P.conf_portail()) and P.lire_etat().get("statut") == "relie"
        if not abonne and not code:
            raise Refus("code")
        initial = None
        if joindre:
            ap = lire_json(APERCU, {})
            if ap.get("empreinte") != empreinte_vue or horloge() - float(ap.get("t", 0)) > APERCU_VIE or ap.get("controle"):
                raise Refus("apercu")
            try:
                os.replace(CLE_PSEUDO_ATTENTE, CLE_PSEUDO)
            except OSError:
                raise Refus("apercu")
            initial = {"id": "initial", "statut": "fait", "donnees": ap["paquet"], "envoi": "a_faire", "empreinte": ap["empreinte"]}
        texte = minimiser_texte(texte, cle_pseudo(), interdits_locaux())
        if controle(texte, interdits_locaux()):
            raise Refus("minimisation")   # ne devrait jamais arriver : rien ne part
        fournisseur = fournisseur_ia()
        sid, csr_sha = preparer_cle()
        hote, port = cible()
        s = {"id": sid, "niveau": 2, "accord": "chaque", "ia": True, "debut": horloge(), "fin": horloge() + PAIEMENT_MAX,
             "etat": "paiement", "hote": hote, "port": port, "csr_sha256": csr_sha, "offre": "abonne" if abonne else "non_abonne",
             "probleme": texte, "diagnostic_joint": joindre, "code": code,
             "modele_ia": consentement_ia, "fournisseur_ia": fournisseur["cle"] if consentement_ia else ""}
        ecrire_json(SESSION, s, 0o600)
        ecrire_demandes({"session": sid, "liste": [], "conversation": [], "initial": initial or {}})
        effacer(APERCU)
        journaliser("ticket", session=sid, offre=s["offre"], diagnostic_joint=joindre, probleme=empreinte(texte),
                    modele_ia=consentement_ia, fournisseur_ia=s["fournisseur_ia"],
                    paquet_initial=(initial or {}).get("empreinte", ""))
    if not lancer_op("ticket"):
        raise Refus("occupe")
    return {"session": sid}


def ticket_envoyer():
    """Unité passagère root (espace réseau) : abonné = demande de paiement ; non abonné = échange du code."""
    with Verrou():
        s = session()
        if s.get("etat") != "paiement":
            return 1
    try:
        url, jeton, site = portail_assistance()
        import ianpf_portail as P
        if s.get("code"):
            rep = P.appeler(url, "/api/v1/assistance/code", {"protocole": PROTOCOLE, "code": s["code"], "session": s["id"],
                                                             "csr_sha256": s["csr_sha256"]})
            tid = (rep.get("ticket") or {}).get("ticket_id") if isinstance(rep.get("ticket"), dict) else None
            if not (isinstance(tid, str) and RE_TICKET.fullmatch(tid)):
                raise Refus("code")
            with Verrou():
                s = session()
                s["ticket_id"] = tid
                ticket = _verifier_ticket(rep, s, {"site": ""})
                s.update(ticket_signe=ticket, fin=ticket["ticket"]["fin"], etat="inscription", code="")
                ecrire_json(SESSION, s, 0o600)
            journaliser("code_accepte", session=s["id"], ticket=tid)
            return inscrire()
        rep = P.appeler(url, "/api/v1/assistance/ticket-payant", {"protocole": PROTOCOLE, "site": site, "session": s["id"],
                                                                  "csr_sha256": s["csr_sha256"], "minutes": 15}, jeton)
        tid, lien = rep.get("ticket_id"), rep.get("url_paiement")
        prix = {k: rep.get(k) for k in ("montant", "devise", "mention", "minutes")}
        if not (isinstance(tid, str) and RE_TICKET.fullmatch(tid) and isinstance(lien, str) and lien_paiement_ok(lien)
                and isinstance(prix["montant"], int) and prix["devise"] == "eur" and prix["mention"] in ("HT", "TTC")):
            raise Refus("reponse_portail")
        with Verrou():
            s = session()
            s.update(ticket_id=tid, url_paiement=lien, prix=prix)
            ecrire_json(SESSION, s, 0o600)
        journaliser("paiement_demande", session=s["id"], ticket=tid, montant=prix["montant"], mention=prix["mention"])
        return 0
    except (Refus, Exception) as e:
        code = getattr(e, "code", type(e).__name__)
        journaliser("ticket_refuse", session=s.get("id", ""), code=str(code)[:40])
        with Verrou():
            s2 = session()
            s2.update(etat="cloture", raison="echec_inscription", fin_reelle=horloge(), code=str(code)[:40])
            ecrire_json(SESSION, s2, 0o600)
        cloturer(reseau=False)
        return 1


def suivre():
    """Unité passagère root : le paiement est-il validé ? (portail ; webhook Stripe vérifié côté portail)."""
    s = session()
    if not s.get("ticket_id") or (s.get("etat") != "paiement" and not (s.get("prolongation") or {}).get("url")):
        return 0
    import ianpf_portail as P
    try:
        url, jeton, site = portail_assistance()
        rep = P.appeler(url, "/api/v1/assistance/ticket-payant/" + s["ticket_id"], jeton=jeton, methode="GET")
    except Exception:
        return 1
    if rep.get("etat") != "paye":
        return 0
    with Verrou():
        s = session()
        if s.get("etat") == "paiement":
            ticket = _verifier_ticket(rep, s, {"site": site})
            s.update(ticket_signe=ticket, fin=ticket["ticket"]["fin"], etat="inscription", url_paiement="")
            ecrire_json(SESSION, s, 0o600)
            journaliser("paiement_valide", session=s["id"], ticket=s["ticket_id"])
            nouveau = True
        else:   # prolongation payée : le ticket signé porte la NOUVELLE fin, transmis aussi au bastion
            tk = rep.get("ticket") or {}
            if not (tk.get("prolongation") and tk.get("ticket_id") == s["ticket_id"] and tk.get("session") == s["id"]
                    and isinstance(tk.get("fin"), int) and s["fin"] < tk["fin"] <= s["fin"] + BLOC_PROLONGATION + 60):
                return 1
            s["fin"] = tk["fin"]
            s["prolongation"] = {}
            ecrire_json(SESSION, s, 0o600)
            d = lire_demandes()
            d.setdefault("sortants", []).append({"id": "p-" + secrets.token_hex(8), "chemin": "/v1/prolongation",
                                                 "corps": {"ticket": tk, "sig": rep.get("sig", "")}})
            ecrire_demandes(d)
            journaliser("prolongation_payee", session=s["id"], fin=iso(tk["fin"]))
            nouveau = False
    return inscrire() if nouveau else 0


BLOC_PROLONGATION = 15 * 60   # audit I6 : une prolongation payée ajoute UN bloc de 15 min (le PC refuse davantage)


def prolonger():
    """Le client accepte, dans la conversation, un bloc de 15 min de plus : nouvelle demande de paiement."""
    with Verrou():
        s = session()
        if not active(s) or not s.get("ia") or not s.get("ticket_id"):
            raise Refus("inactive")
    import ianpf_portail as P
    url, jeton, site = portail_assistance()
    rep = P.appeler(url, "/api/v1/assistance/prolongation", {"protocole": PROTOCOLE, "site": site, "ticket_id": s["ticket_id"],
                                                             "session": s["id"]}, jeton)
    lien = rep.get("url_paiement")
    if not (isinstance(lien, str) and lien_paiement_ok(lien)):
        raise Refus("reponse_portail")
    with Verrou():
        s = session()
        s["prolongation"] = {"url": lien, "t": horloge()}
        ecrire_json(SESSION, s, 0o600)
        journaliser("prolongation_demandee", session=s["id"])
    return 0


# ------------------------------------------------------------------ demandes du serveur (root)
def valider_demande(d):
    if not isinstance(d, dict) or not set(d) <= {"id", "action", "p", "technicien"}:
        return None
    if not (isinstance(d.get("id"), str) and RE_DEMANDE.fullmatch(d["id"])):
        return None
    a, p, t = d.get("action"), d.get("p", {}), d.get("technicien", "")
    return {"id": d["id"], "action": a if isinstance(a, str) and len(a) <= 40 else "?",
            "p": p if isinstance(p, dict) and len(canon(p)) <= 2048 else None,
            "technicien": t if isinstance(t, str) and RE_TECH.fullmatch(t) else "?"}


def params_valides(action, p):
    schema = CATALOGUE[action]["params"]

    def ok(k):
        v, regle = p[k], schema[k]
        if regle and regle[0] == "texte":
            return isinstance(v, str) and 0 < len(v) <= regle[1]
        return isinstance(v, str) and v in regle
    return isinstance(p, dict) and set(p) == set(schema) and all(ok(k) for k in schema)


def texte_sur(t, maxi=TEXTE_MAX):
    """Texte venu de l'extérieur, montré au client : caractères de contrôle et inversions retirés, borné.
    (L'interface l'échappe en plus : jamais interprété comme HTML.)"""
    t = re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", " ", str(t))
    return t.strip()[:maxi]


def executer(x, s, d=None):
    """Exécute UNE demande déjà validée. Renvoie (statut, données). Rien d'autre n'est possible."""
    a = x["action"]
    if a == "message":   # aucun effet sur le système : ajouté à la conversation affichée au client
        ajouter_conversation(x.get("technicien", "?"), x["p"]["genre"], x["p"]["texte"], d)
        return "fait", {}
    if a == "diagnostic":
        p = paquet(cle_pseudo())
        pb = controle(p, interdits_locaux())
        return ("fait", p) if not pb else ("echec", {"raison": "controle", "problemes": pb})
    if a == "autotests":
        return "fait", autotests(cle_pseudo(), noms_a_retirer())
    if a == "redemarrer_service":
        svc = x["p"]["service"]
        ok = systemctl("restart", svc + ".service", delai=120)
        rc, t = _commande(["systemctl", "is-active", svc], 10)
        return ("fait" if ok else "echec"), {"service": svc, "etat": t.strip() if re.fullmatch(r"[a-z-]{1,20}", t.strip()) else "?"}
    if a == "retour_version":
        if sans_unites():
            return "echec", {"raison": "banc"}
        try:
            ok = subprocess.run(["systemd-run", "--quiet", "--collect", "--unit=ianpf-maj-operation",
                                 # clic du client exigé avant (CATALOGUE « clic ») ; audit IA-13 : JAMAIS sous le
                                 # plancher de sécurité depuis l'assistance (pas de --autoriser-ancienne) : ianpf-maj
                                 # refuse alors, le client passe par la page Mises à jour s'il le veut vraiment
                                 "--description=IA-N Pare-feu - retour (assistance)", MAJ_BIN, "retour"],
                                capture_output=True, timeout=30).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            ok = False
        return ("lancee" if ok else "echec"), {}
    if a == "reappliquer_configuration":
        return ("lancee" if lancer_op("reappliquer", x["id"]) and not sans_unites() else "echec"), {}
    return "refusee", {"raison": "hors_liste"}


def plafond_redemarrage(d, service):
    """Audit IA-12 : vrai si la session a déjà demandé REDEMARRAGES_SESSION redémarrages, ou ce service-là depuis
    moins de REDEMARRAGE_INTERVALLE secondes (demandes refusées par le client ou par le plafond non comptées)."""
    compte = [x for x in d.get("liste", []) if x.get("action") == "redemarrer_service"
              and x.get("statut") not in ("refusee", "refusee_client", "annulee")]
    if len(compte) >= REDEMARRAGES_SESSION:
        return True
    return any((x.get("p") or {}).get("service") == service and horloge() - float(x.get("recu", 0)) < REDEMARRAGE_INTERVALLE
               for x in compte)


def traiter_demandes(liste):
    """Demandes reçues par le démon : revalidées ICI (niveau, liste fermée, schéma), puis exécutées,
    mises en attente de l'accord du client, ou refusées. Une demande déjà vue est ignorée (anti-rejeu)."""
    if not isinstance(liste, list):
        raise Refus("format")
    with Verrou():
        s = session()
        if not active(s):
            raise Refus("inactive")
        d = lire_demandes()
        vues = {x["id"] for x in d["liste"]}
        n = 0
        for brut in liste[:10]:
            x = valider_demande(brut)
            if x is None:
                journaliser("demande_illisible", session=s["id"])
                continue
            if x["id"] in vues:
                continue
            vues.add(x["id"])
            x.update(recu=horloge(), envoi="a_faire", statut="recue")
            a = x["action"]
            if a not in CATALOGUE:
                x.update(statut="refusee", raison="hors_liste", p={})
                evenement("important", "msg.assistance_hors_liste", action=re.sub(r"[^a-z0-9_-]", "?", a.lower())[:40])
            elif CATALOGUE[a]["niveau"] > s["niveau"]:
                x.update(statut="refusee", raison="niveau")
            elif not params_valides(a, x["p"]):
                x.update(statut="refusee", raison="parametre", p={})
            elif a == "redemarrer_service" and plafond_redemarrage(d, x["p"]["service"]):
                x.update(statut="refusee", raison="plafond")   # audit IA-12
                evenement("important", "msg.assistance_hors_liste", action="redemarrer_service (plafond)")
            elif a != "message" and ((CATALOGUE[a]["accord"] or s.get("ia")) and s.get("accord") != "auto"
                                     or CATALOGUE[a].get("clic")):
                # REFUS PAR DÉFAUT : seule la valeur EXACTE « auto » (choisie par le client) dispense de l'accord ;
                # toute autre valeur de la session (« chaque », vide, inconnue, abîmée) = attente de son clic.
                x.update(statut="attente_accord", envoi="a_faire_attente")
                evenement("info", "msg.assistance_accord", action=a)
            else:
                x["statut"], x["donnees"] = executer(x, s, d)
            journaliser("demande", session=s["id"], id=x["id"], action=x["action"] if a in CATALOGUE else "hors_liste",
                        technicien=x["technicien"], statut=x["statut"], raison=x.get("raison", ""),
                        p=canon(x.get("p") or {}))
            d["liste"].append(x)
            n += 1
        ecrire_demandes(d)
    return {"recues": n}


DECISION_ACCEPTER = "accepter"
ORIGINES_DECISION = ("interface", "console", "banc")


def decision_explicite(decision):
    """REFUS PAR DÉFAUT : seule la chaîne EXACTE « accepter » vaut accord. Tout le reste — « refuser », « refus »,
    « oui », True, 1, vide, None, casse ou espaces différents, valeur inconnue — vaut REFUS."""
    return isinstance(decision, str) and decision == DECISION_ACCEPTER


def decision_client(ident, decision, origine):
    """Clic du client sur une demande en attente (accepter : code exigé par ianpf-action).
    « decision » doit être EXACTEMENT « accepter » pour qu'une action s'exécute ; toute autre valeur = refus.
    L'accord est journalisé (journal chaîné) AVANT l'exécution : jamais d'action de dépannage sans accord tracé.
    Une demande déjà décidée ne peut plus l'être (la première décision gagne, une seconde est refusée)."""
    if not isinstance(ident, str) or not RE_DEMANDE.fullmatch(ident):
        raise Refus("parametre")
    if origine not in ORIGINES_DECISION:
        raise Refus("parametre")
    accepte = decision_explicite(decision)
    brut = decision if isinstance(decision, str) and re.fullmatch(r"[a-z_]{1,16}", decision) else "?"
    with Verrou():
        s = session()
        if not active(s):
            raise Refus("inactive")
        d = lire_demandes()
        x = next((x for x in d["liste"] if x.get("id") == ident and x.get("statut") == "attente_accord"), None)
        if x is None:
            raise Refus("absente")
        if accepte:
            # trace d'accord écrite et synchronisée sur disque AVANT toute exécution
            journaliser("accord_client", session=s["id"], id=ident, action=x.get("action", ""), origine=origine)
            x["statut"], x["donnees"] = executer(x, s)
        else:
            x["statut"] = "refusee_client"
        x["envoi"] = "a_faire"
        journaliser("decision_client", session=s["id"], id=ident, accepte=accepte, decision=brut, origine=origine,
                    statut=x["statut"])
        ecrire_demandes(d)
    return {"statut": x["statut"]}


def reappliquer(ident):
    """Unité passagère root : OUVRE la DERNIÈRE sauvegarde portail de CE pare-feu, déchiffrée avec la clé gardée
    localement (le portail ne peut pas la lire), par le MÊME chemin que « Restaurer » (PF-H2, revue du 17/12) :
    anti-rejeu, archive validée en entier, ianpf.conf filtré (liste blanche, réglages propres gardés), liste positive des
    fichiers, résumé. RIEN n'est appliqué ici : l'administrateur relit le résumé dans la page Portail et applique avec
    son code (deux temps, confirmation renforcée au-delà de 30 jours, empreinte du résumé montré)."""
    import ianpf_portail as P
    statut, donnees = "echec", {}
    try:
        if not P.conf_portail():
            raise Refus("portail")
        with P.Verrou():
            P.restaurer(None, cle_locale=True, origine="assistance")
        P.resultat("restaurer", "a_confirmer")
        statut, donnees = "fait", {"a_confirmer": True, "sauvegarde_du": str(P.lire_resume().get("date", ""))[:19]}
    except Refus as e:
        donnees = {"raison": e.code}
    except Exception as e:
        donnees = {"raison": re.sub(r"[^a-z0-9_]", "", str(getattr(e, "code", type(e).__name__)).lower())[:40]}
    with Verrou():
        d = lire_demandes()
        for x in d["liste"]:
            if x.get("id") == ident:
                x.update(statut=statut, donnees=donnees, envoi="a_faire")
        ecrire_demandes(d)
        journaliser("reapplication", id=ident, statut=statut, **donnees)
    return 0 if statut == "fait" else 1


# ------------------------------------------------------------------ relais (socket root ↔ démon sans droits)
def _corps_resultat(x, tete):
    return {"id": x["id"], "statut": x.get("statut", "echec"), "raison": x.get("raison", ""),
            "donnees": x.get("donnees", {}) if x.get("statut") not in ("attente_accord",) else {}, "tete": tete}


def relais_op(op, p):
    """Liste fermée des opérations du démon. Le démon ne voit ni clé de pseudonymes ni session complète."""
    if op == "session":
        s = session()
        if not active(s) or not s.get("ip"):
            return {"actif": False}
        return {"actif": True, **{k: s[k] for k in ("id", "fin", "ip", "hote", "port")}}
    if op == "demandes":
        return traiter_demandes(p.get("demandes"))
    if op == "a_envoyer":
        with Verrou():
            if not active():
                return {"envois": []}
            d = lire_demandes()
            tete = tete_journal()[0]
            envois = []
            ini = d.get("initial", {})
            if ini.get("envoi") == "a_faire":
                envois.append({"id": "initial", "corps": {"id": "initial", "statut": "fait", "raison": "",
                                                          "donnees": ini.get("donnees", {}), "tete": tete}})
            for x in d["liste"]:
                if x.get("envoi") in ("a_faire", "a_faire_attente") and len(envois) < 5:
                    x["en_vol"] = x.get("statut")   # le client peut décider PENDANT l'envoi : on saura s'il faut renvoyer
                    envois.append({"id": x["id"], "corps": _corps_resultat(x, tete)})
            for x in d.get("sortants", [])[:5]:
                envois.append({"id": x["id"], "chemin": x["chemin"], "corps": x["corps"]})
            ecrire_demandes(d)
            return {"envois": envois}
    if op == "envoye":
        ident, res = p.get("id"), p.get("resultat")
        if not (isinstance(ident, str) and (ident == "initial" or RE_DEMANDE.fullmatch(ident)
                                            or re.fullmatch(r"[mp]-[0-9a-f]{16}", ident))) or not isinstance(res, (int, str)):
            raise Refus("parametre")
        if ident[0] in "mp" and ident[1] == "-":
            with Verrou():
                d = lire_demandes()
                x = next((x for x in d.get("sortants", []) if x["id"] == ident), None)
                if x is None:
                    raise Refus("absente")
                if res in (200, "200"):
                    d["sortants"] = [y for y in d["sortants"] if y["id"] != ident]
                    ecrire_demandes(d)
                s = session()
            noter_envoi(f"https://{s.get('hote')}:{s.get('port')}{x['chemin']}", x["corps"], res)
            return {}
        with Verrou():
            d = lire_demandes()
            s = session()
            cible_x = d.get("initial", {}) if ident == "initial" else next((x for x in d["liste"] if x.get("id") == ident), None)
            if cible_x is None:
                raise Refus("absente")
            corps = _corps_resultat({"id": ident, **cible_x}, tete_journal()[0]) if ident != "initial" else \
                {"id": "initial", "statut": "fait", "donnees": cible_x.get("donnees", {})}
            if res in (200, "200"):
                if ident == "initial" or cible_x.get("en_vol") == cible_x.get("statut"):
                    cible_x["envoi"] = "attente" if cible_x.get("statut") == "attente_accord" else "fait"
                else:
                    cible_x["envoi"] = "a_faire"   # décision du client arrivée pendant l'envoi : le résultat final repart
                journaliser("envoi", session=s.get("id", ""), id=ident, empreinte=empreinte(corps.get("donnees", {})))
            ecrire_demandes(d)
        noter_envoi(f"https://{s.get('hote')}:{s.get('port')}/v1/resultat", corps, res)
        return {}
    if op == "fin_bastion":
        terminer("fin_bastion")
        return {}
    raise Refus("parametre")


OPS_RELAIS = ("session", "demandes", "a_envoyer", "envoye", "fin_bastion")


def servir_relais(chemin=RELAIS, permis=None):
    """Socket /run/ianpf-assistance/relais.sock : root:ianpf-assistance 0660, appelant vérifié (uid
    ianpf-assistance, ou root), un message JSON de 64 Ko au plus, OPS_RELAIS seulement. Lancé par ianpf-action."""
    gid, uid = gid_assistance(), uid_assistance()
    if gid is None or not hasattr(socket, "AF_UNIX"):
        return
    permis = permis if permis is not None else {0, uid}
    d = os.path.dirname(chemin)
    os.makedirs(d, mode=0o750, exist_ok=True)
    os.chown(d, 0, gid)
    os.chmod(d, 0o750)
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
    os.chown(chemin, 0, gid)
    os.chmod(chemin, 0o660)
    srv.listen(8)
    places = threading.BoundedSemaphore(4)

    def client(c):
        try:
            cred = c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            pid_c, uid_c, _g = struct.unpack("3i", cred)
            # audit M3 : uid 0 « générique » refusé s'il vient d'un service IA-N (IA, portail…) : seul le démon
            # d'assistance (son utilisateur) ou un administrateur root (session, essais) peuvent parler au relais
            if uid_c not in permis or (uid_c == 0 and C.unite_appelante(pid_c)):
                rep = {"ok": False, "erreur": "refuse"}
            else:
                brut, fin = bytearray(), time.monotonic() + 5
                while True:
                    c.settimeout(max(0.1, fin - time.monotonic()))
                    b = c.recv(16384)
                    if not b:
                        break
                    brut += b
                    if len(brut) > RELAIS_MAX or time.monotonic() > fin:
                        raise Refus("trop_long")
                m = json.loads(brut.decode("utf-8"))
                if not isinstance(m, dict) or m.get("op") not in OPS_RELAIS or not isinstance(m.get("p", {}), dict):
                    raise Refus("format")
                rep = {"ok": True, **relais_op(m["op"], m.get("p", {}))}
        except Refus as e:
            rep = {"ok": False, "erreur": e.code}
        except Exception as e:
            print("relais assistance :", type(e).__name__, file=sys.stderr, flush=True)
            rep = {"ok": False, "erreur": "interne"}
        try:
            c.settimeout(30)
            c.sendall(json.dumps(rep, ensure_ascii=False).encode("utf-8"))
        except OSError:
            pass

    while True:
        try:
            c, _a = srv.accept()
        except OSError:
            time.sleep(0.2)
            continue
        if not places.acquire(blocking=False):
            c.close()
            continue

        def fil(c=c):
            try:
                client(c)
            finally:
                c.close()
                places.release()
        threading.Thread(target=fil, daemon=True).start()


def relais(op, p=None, delai=150):
    """Côté démon : un appel au relais root."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(5)
        s.connect(RELAIS)
        s.sendall(json.dumps({"op": op, "p": p or {}}).encode())
        s.shutdown(socket.SHUT_WR)
        s.settimeout(delai)
        brut = bytearray()
        while True:
            b = s.recv(65536)
            if not b:
                break
            brut += b
            if len(brut) > 4 * 1024 * 1024:
                return {"ok": False, "erreur": "reponse"}
    except OSError:
        return {"ok": False, "erreur": "injoignable"}
    finally:
        s.close()
    try:
        r = json.loads(brut.decode("utf-8"))
        return r if isinstance(r, dict) else {"ok": False}
    except (ValueError, UnicodeDecodeError):
        return {"ok": False, "erreur": "reponse"}


# ------------------------------------------------------------------ démon (utilisateur sans droits)
def demon():
    """Deux fils : l'un ENVOIE (résultats, messages du client) dès qu'il y en a, l'autre INTERROGE le serveur
    (attente longue). S'arrête seul dès que la session n'est plus active (fin, révocation, expiration)."""
    cert, cle = os.path.join(CLIENT, "cert.pem"), os.path.join(CLIENT, "cle.pem")
    arret = threading.Event()

    def session_ok():
        s = relais("session")
        if not s.get("ok") or not s.get("actif") or time.time() >= float(s.get("fin", 0)) + 7320:
            arret.set()
            return None
        return s

    def fin_serveur(st):
        if st in (401, 403):
            relais("fin_bastion")
            arret.set()
            return True
        return False

    def expediteur():
        while not arret.is_set():
            s = session_ok()
            if s is None:
                return
            envois = relais("a_envoyer").get("envois", [])[:5]
            for e in envois:
                chemin = e.get("chemin") if e.get("chemin") in ("/v1/message", "/v1/prolongation") else "/v1/resultat"
                try:
                    st, _r = requete("POST", chemin, e["corps"], s["ip"], s["hote"], s["port"], cert, cle, lecture=20, ac=AC_CLIENT)
                except Refus:
                    break
                relais("envoye", {"id": e["id"], "resultat": st})
                if fin_serveur(st):
                    return
            arret.wait(1 if not envois else 0.1)

    fil = threading.Thread(target=expediteur, daemon=True)
    fil.start()
    pause = 5
    while not arret.is_set():
        s = session_ok()
        if s is None:
            break
        try:
            st, r = requete("GET", "/v1/demandes", None, s["ip"], s["hote"], s["port"], cert, cle,
                            lecture=ATTENTE_LONGUE, maxi=RELAIS_MAX - 1024, ac=AC_CLIENT)
            if fin_serveur(st):
                break
            if st == 200 and isinstance(r.get("demandes"), list) and r["demandes"]:
                relais("demandes", {"demandes": r["demandes"][:10]})
            pause = 5
        except Refus:
            arret.wait(pause * (0.8 + 0.4 * secrets.randbelow(1000) / 1000))
            pause = min(pause * 2, 60)
    arret.set()
    fil.join(30)
    return 0


# ------------------------------------------------------------------ interface (appelé par ianpf-action)
def action_interface(p):
    op = p.get("op")
    if op == "etat":
        return etat_interface()
    if op == "apercu":
        v = apercu()
        return {"paquet": v["paquet"], "empreinte": v["empreinte"], "controle": v["controle"]}
    if op == "autoriser":
        return autoriser(p.get("niveau"), p.get("duree"), p.get("accord", "chaque"), str(p.get("empreinte", ""))[:64])
    if op in ("accorder", "refuser"):   # « accorder » EXACT seulement ; tout le reste a déjà été refusé plus haut
        return decision_client(p.get("id"), DECISION_ACCEPTER if op == "accorder" else "refuser", "interface")
    if op == "revoquer":
        return revoquer()
    if op == "ticket":
        return ticket_creer(p.get("texte", ""), p.get("joindre"), str(p.get("empreinte", ""))[:64], str(p.get("code", ""))[:20].upper(),
                            ia=p.get("ia") is True)
    if op == "message":
        return message_client(p.get("texte", ""), bool(p.get("humain")))
    if op == "prolonger":
        if not lancer_op("prolonger"):
            raise Refus("occupe")
        return {}
    if op == "integrite":
        return integrite()
    raise Refus("parametre")


OPS_INTERFACE = ("etat", "apercu", "autoriser", "accorder", "refuser", "revoquer", "ticket", "message", "prolonger", "integrite")


# ------------------------------------------------------------------ commande
def principal(argv):
    cmd = argv[1] if len(argv) > 1 else ""
    try:
        if cmd == "demon":
            return demon()
        if cmd == "verifier-journal":
            v = verifier_journal(argv[2] if len(argv) > 2 else JOURNAL)
            print(json.dumps(v))
            return 0 if v["ok"] else 1
        if cmd == "controler" and len(argv) >= 3:
            pb = controle(open(argv[2], encoding="utf-8").read(), argv[3:])
            print(json.dumps({"problemes": pb}))
            return 0 if not pb else 1
        # AB-B3 (vérification de c7475cb) : sous-commandes de root (le service « demon » est sans root, et
        # verifier-journal / controler ne font que lire) : appel égaré hors root = sortie 77 AVANT toute écriture
        sys.modules["ianpf_variables"].exiger_root("ianpf_assistance.py")
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            print("à lancer en root", file=sys.stderr)
            return 2
        if cmd == "inscrire":
            return inscrire()
        if cmd == "cloturer":
            return cloturer()
        if cmd == "reappliquer" and len(argv) == 3 and RE_DEMANDE.fullmatch(argv[2]):
            return reappliquer(argv[2])
        if cmd == "echeance":
            return echeance()
        if cmd == "ticket":
            return ticket_envoyer()
        if cmd == "suivre":
            return suivre()
        if cmd == "prolonger":
            return prolonger()
        if cmd == "integrite":
            print(json.dumps(integrite(), indent=1))
            return 0
        if cmd == "apercu":
            print(json.dumps(apercu(), ensure_ascii=False, indent=1))
            return 0
        if cmd == "etat":
            print(json.dumps(etat_interface(), ensure_ascii=False, indent=1))
            return 0
        if cmd == "revoquer":
            print(json.dumps(revoquer()))
            return 0
        if cmd in ("accorder", "refuser") and len(argv) == 3:
            print(json.dumps(decision_client(argv[2], DECISION_ACCEPTER if cmd == "accorder" else "refuser", "console")))
            return 0
        if cmd == "autoriser":
            a = dict(zip(argv[2::2], argv[3::2]))
            v = apercu()   # console root : le paquet est affiché AVANT l'autorisation
            print(json.dumps({"paquet_initial": v["paquet"], "empreinte": v["empreinte"], "controle": v["controle"]},
                             ensure_ascii=False, indent=1))
            print(json.dumps(autoriser(int(a.get("--niveau", 1)), int(a.get("--duree", 3600)),
                                       a.get("--accord", "chaque"), v["empreinte"])))
            return 0
        if cmd == "relais-banc":
            if C.lire_conf().get("MODE") != "banc":
                print("banc seulement", file=sys.stderr)
                return 2
            servir_relais()
            return 0
    except Refus as e:
        print("REFUSÉ :", e.code, file=sys.stderr)
        return 1
    print(__doc__ or "usage : voir l'en-tête du fichier", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(principal(sys.argv))
