#!/usr/bin/env python3
# IA-N Pare-feu — connecteur du portail ElectroniSafe (offre « confort », facultative).
# DÉSACTIVÉ PAR DÉFAUT : sans /etc/ianpf/portail.json (clé de licence enregistrée), aucune connexion.
# Aucune fonction de sécurité ne dépend de ce connecteur ni de la licence.
#
# Ce que fait le connecteur (et rien d'autre) :
#   - rapport d'état MINIMISÉ toutes les 15 min (version, feu, compteurs ; jamais d'IP, d'adresse
#     matérielle, de nom d'appareil, de domaine ni de fichier) ;
#   - alertes critiques minimisées (type, heure, gravité) ;
#   - sauvegarde quotidienne de /etc/ianpf, chiffrée SUR LA BOX (AES-256-GCM, clé dérivée par scrypt
#     d'un code de récupération montré une seule fois) : le portail ne peut pas la lire ;
#   - mises à jour automatiques : le portail annonce un NUMÉRO de version ; le code vient des sources
#     publiques (GitHub Releases, Codeberg, miroirs : « ianpf-maj sources »), JAMAIS du portail, et passe
#     par « ianpf-maj telecharger » puis « ianpf-maj installer » (signature, SBOM, santé, retour
#     automatique). Le portail ne peut fournir ni code ni commande.
# Garde-fous réseau : HTTPS seulement (sauf l'adresse exacte du faux portail, banc seulement),
# aucune redirection suivie, aucun mandataire d'environnement, réponse bornée à 1 Mo,
# délais courts (10 s par opération réseau, 20 s pour lire une réponse, 30 s au total par appel,
# résolution du nom et goutte-à-goutte compris).
# PORTAIL INJOIGNABLE, LENT OU SATURÉ (500, 429…) = MODE DÉGRADÉ : la protection ne dépend pas du portail
# (aucun service de sécurité n'attend ce connecteur) ; seuls la console, la sauvegarde et les alertes
# téléphone attendent. Nouvelle tentative espacée : 15 min, 30 min, 1 h… jusqu'à 6 h, ±20 % de hasard
# (jamais toutes les box en même temps), « Retry-After » respecté dans ces bornes. File d'attente
# bornée : alertes de la dernière heure seulement, 20 par heure au plus ; une seule sauvegarde en attente.
# Toute clé inattendue d'une réponse est ignorée et notée.
#
#   ianpf_portail.py [demon]          boucle du service (s'arrête seule si la box n'est pas reliée)
#   ianpf_portail.py cycle            un cycle immédiat (rapport + alertes), pour essai
#   ianpf_portail.py rapport          affiche le rapport qui SERAIT envoyé (aucune connexion)
#   ianpf_portail.py relier [--demande]      licence puis adresse sur l'entrée standard (ou fichier de l'interface)
#   ianpf_portail.py delier
#   ianpf_portail.py sauvegarder
#   ianpf_portail.py restaurer [--demande]   code de récupération sur l'entrée standard (ou fichier de l'interface) :
#                                            ouvre et RÉSUME la sauvegarde (date, fichiers), n'applique rien
#   ianpf_portail.py appliquer-restauration [--demande | --ancienne]   applique la sauvegarde ouverte (confirmée)
#   ianpf_portail.py abandonner-restauration
#   ianpf_portail.py dechiffrer <fichier> <sortie>   code sur l'entrée standard (contrôle hors ligne)
#   ianpf_portail.py maj-auto <version>      lancé par le service dans une unité passagère
#   ianpf_portail.py verifier-maj            mise à jour GRATUITE à la main : ianpf-maj telecharger
# Licence : GPL-3.0-or-later
import base64, collections, hashlib, io, json, os, random, re, secrets, signal, struct, subprocess, sys, tarfile, \
    stat, threading, time
import http.client, ipaddress, urllib.error, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ianpf_commun as C
try:
    import fcntl
except ImportError:   # essais hors Linux
    fcntl = None

CONF_PORTAIL = os.environ.get("IANPF_PORTAIL_CONF", "/etc/ianpf/portail.json")
DOSSIER = os.environ.get("IANPF_PORTAIL_DOSSIER", "/var/lib/ianpf/portail")
ETC = os.environ.get("IANPF_ETC", "/etc/ianpf")
ETAT_P = os.path.join(DOSSIER, "etat.json")
VERIFICATION = os.path.join(DOSSIER, "verification.json")
# Revue du 17/12/2026 (H2, M5) : restauration en DEUX temps. « restaurer » déchiffre et DÉPOSE la sauvegarde
# ouverte (root 0600, 1 h au plus) avec son résumé (date authentifiée, fichiers ajoutés, changés, supprimés) ;
# « appliquer-restauration » ne l'applique qu'après la confirmation de l'administrateur.
# N4 (vérification du 17/12) : proposition, résumé, copie d'avant et date de la dernière restauration sont dans un
# dossier root 0700 HORS de portée du service du portail (face au réseau : InaccessiblePaths) ; seules les unités
# d'opération lancées par le service d'actions l'écrivent, et l'interface lit le résumé par le service d'actions.
DOSSIER_RESTAURATION = os.environ.get("IANPF_RESTAURATION_DOSSIER", "/var/lib/ianpf-restauration")
AVANT_RESTAURATION = os.path.join(DOSSIER_RESTAURATION, "avant-restauration.tar.gz")
PROPOSITION = os.path.join(DOSSIER_RESTAURATION, "restauration-proposee.json")
RESUME_RESTAURATION = os.path.join(DOSSIER_RESTAURATION, "resume.json")
DERNIERE_RESTAUREE = os.path.join(DOSSIER_RESTAURATION, "derniere-restauree.json")
# PF-M1 / PF-H3 (revue du 17/12, restauration) : la demande de l'interface (licence, code de récupération, case des
# 30 jours, empreinte montrée) et le code de récupération à montrer ne transitent plus par le dossier du service du
# portail (qui pouvait les lire, les remplacer ou y poser un lien) : dossier root 0700 masqué à ce service.
DEMANDE = os.path.join(DOSSIER_RESTAURATION, "demande.json")
CODE_A_MONTRER = os.path.join(DOSSIER_RESTAURATION, "code-a-montrer")
PROPOSITION_S = 3600
ANCIENNE_S = 30 * 86400                      # au-delà : confirmation renforcée
# M6 : réglages de ianpf.conf propres à CETTE installation, jamais repris d'une sauvegarde (valeurs d'avant remises)
CONF_GARDEES = ("MODE", "NETNS", "PORTAIL_URL", "MAJ_URL", "MAJ_MIROIRS", "MAJ_SOURCES_PUBLIQUES",
                "MAJ_DEPOT",   # PF-M6 : dépôt public des mises à jour, propre à CETTE installation comme MAJ_URL
                # V-M3 (vérification de 937cc39, 17/12) : la valeur de CE pare-feu reste en place, celle de l'archive
                # n'est JAMAIS reprise, pour tout ce qui (1) envoie des données vers l'extérieur, (2) désigne une
                # ancre de confiance, (3) dit qui peut joindre l'administration ou échapper aux blocages, (4) abaisse
                # une protection :
                # (1) envois : assistance, défi du courrier, alertes, statistiques anonymes (consentement), fournisseur d'IA
                "ASSISTANCE_URL", "ASSISTANCE_PORTAIL_URL", "ASSISTANCE_IA_FOURNISSEUR", "COURRIER_DEFI_PORTAIL_URL",
                "ALERTE_NTFY", "ALERTE_COURRIEL", "ALERTE_DETAIL", "STATS_ANONYMES", "STATS_CHOIX", "STATS_URL",
                # (2) ancre de confiance : autorité qui prouve le serveur d'assistance
                "ASSISTANCE_AC",
                # (3) accès à l'administration, exemptions de blocage
                "ADMIN_DEPUIS", "UI_ECOUTE", "UI_PORT", "POSTES_ADMIN", "POSTES_ADMIN_MAC", "LISTE_BLANCHE",
                # (4) abaissements : SSH par mot de passe, inspection allégée, SNMP v2c, désignation des switchs (qui
                #     reçoivent un secret SNMP) et coupure de port (V-M2)
                "SSH_CLES_SEULES", "CONTOURNEMENT", "SWITCH_SNMP", "SWITCH_SNMP_FAIBLE", "SWITCH_COUPURE",
                # W-M3 (vérification de 732d921, 17/12) : compléments. (3) carte d'administration ; machines exemptées
                # d'isolement (même nature que LISTE_BLANCHE) ; (4) niveau de protection ; alertes et durée de
                # l'historique ; passerelle de courrier
                "ADMIN_CARTE", "DNS_INTERNES", "PASSERELLE", "BOX_IP", "SERVEURS_CRITIQUES", "SERVEUR_MAIL",
                "SERVEURS_DHCP", "ENREGISTREURS", "ISOLEMENT_AUTO", "ZONES_STRICTES", "DOH_IP_BLOQUE",
                "ALERTE_PLAFOND_HEURE", "JOURNAL_JOURS", "JOURNAL_MAX_MO", "MAIL_PASSERELLE", "DOMAINE_MAIL",
                # X-B10 (vérification de 1c4adb8, 17/12) : propre à l'installation (préfixe des appâts), exemption
                # (ports protégés des switchs, comme SERVEURS_CRITIQUES), conservation (INVENTAIRE_JOURS, comme
                # JOURNAL_JOURS), dépense (IA_BUDGET_JOUR). Sur une box réinstallée, une valeur gardée et absente
                # localement n'est PAS reprise : elle est montrée sous « gardés » et se ressaisit à la main.
                "APPAT_PREFIXE", "SWITCH_PORTS_PROTEGES", "INVENTAIRE_JOURS", "IA_BUDGET_JOUR")
# W-M3 : familles gardées par leur préfixe (seuils de détection, gel des sauvegardes, durées de conservation)
CONF_GARDEES_PREFIXES = ("SEUIL_", "SAUVEGARDE_GEL_", "SAUVEGARDE_GARDER_")


def est_gardee(k):
    return k in CONF_GARDEES or k.startswith(CONF_GARDEES_PREFIXES)
# M6 : une restauration ne SUPPRIME que dans cette liste fermée de fichiers de réglages (absents de la sauvegarde)
# PF-H1 / PF-M3 (revue du 17/12, restauration) : smb-sauvegardes.conf (généré, lu par smbd root), ia.json et
# autodefense/suspendue (pouvoirs de l'IA et interrupteur humain : code frais ailleurs) ne sont plus jamais supprimés
SUPPRIMABLES = frozenset(("reseau.json", "regles.json", "services.json", "pays.json", "categories.json",
                          "qos.json", "menaces-locales.txt", "switchs.conf", "ports-mac.conf",
                          "mail-domaine-interne.map", "courrier-marques-local.json",
                          "postes/decisions.json", "regles/ia-validees.rules"))
TLS_GARDES = ("tls/", "tls-postes/", "tls-vpn/", "tls-mail/")
# H2 : noms qu'un fichier de réglages lu comme EnvironmentFile ne doit jamais définir (chargeur, interpréteurs,
# chemins du programme lui-même) : la ligne est retirée de ianpf.conf restauré
RE_CLE_ENV_INTERDITE = re.compile(r"(LD_|PYTHON|BASH|PERL|RUBY|NODE_|GCONV|MALLOC|SYSTEMD_|LISTEN_|NOTIFY_SOCKET|"
                                  r"CREDENTIALS_DIRECTORY|SSL_|OPENSSL|LC_|XDG_|DBUS_|GIT_|IANPF_|SHELL|HOSTALIASES|"
                                  r"RES_OPTIONS|LOCALDOMAIN|LOCPATH|NLSPATH|TERMINFO|PROMPT_COMMAND|CDPATH|GLOBIGNORE|"
                                  r"(HTTPS?|FTP|ALL|NO)_PROXY$|(ENV|PATH|HOME|IFS|TZ|LANG|LANGUAGE|TMPDIR|PS4|USER)$)")
RE_LIGNE_CONF = re.compile(r"([A-Z_][A-Z0-9_]{1,39})=(.*)")
# B7 (vérification du 17/12) : LISTE BLANCHE des réglages de ianpf.conf repris d'une sauvegarde (clés lues par
# bin/ianpf-conf.sh, bin/ianpf-sauvegardes, etc/ianpf.conf, install.sh, l'interface et les lecteurs de ianpf.conf du
# dépôt). Toute autre clé est IGNORÉE et signalée dans le résumé. Une clé ajoutée au produit doit être ajoutée ici.
CONF_CONNUES = frozenset("""
ADMIN_CARTE ADMIN_DEPUIS ALERTE_COURRIEL ALERTE_DETAIL ALERTE_NTFY ALERTE_PLAFOND_HEURE APPAT_PREFIXE
ASSISTANCE_AC ASSISTANCE_IA_FOURNISSEUR ASSISTANCE_MENTION ASSISTANCE_PORTAIL_URL ASSISTANCE_URL
BOX_IP BOX_RESEAU COURRIER_AUTHSERV COURRIER_DEFI_PORTAIL_URL DNS_DEBIT DNS_INTERNES DOH_IP_BLOQUE DOMAINES_PROTEGES
DOMAINE_MAIL ENREGISTREURS ETHERTYPES_PERMIS IA_BUDGET_JOUR INVENTAIRE_JOURS ISOLEMENT_AUTO JOURNAL_JOURS
JOURNAL_MAX_MO LANGUE LISTE_BLANCHE MAIL_PASSERELLE MAJ_MIROIRS MAJ_SOURCES_PUBLIQUES MAJ_URL MODE NETNS NOMS_JOURS
PAGE_ISOLEE_PORT PASSERELLE PONT PORTAIL_URL PORTS_SERVEURS PORT_CAM PORT_LAN PORT_SRV PORT_WAN POSTES_ADMIN
POSTES_ADMIN_MAC POSTES_PORT PROTOCOLES_PERMIS RESEAUX_INTERNES RESEAUX_INTERNES6 RESEAU_VPN
SAUVEGARDE_DISQUE SAUVEGARDE_IMAGE_GO SAUVEGARDE_GARDER_TOUT_H SAUVEGARDE_GARDER_HEURE_J SAUVEGARDE_GARDER_JOUR_J
SAUVEGARDE_GARDER_MOIS SAUVEGARDE_SEUIL_PLEIN SAUVEGARDE_GEL_POURCENT SAUVEGARDE_GEL_JOUR_POURCENT
SAUVEGARDE_GEL_FICHIERS SAUVEGARDE_RESERVE_GO CONTOURNEMENT SSH_CLES_SEULES MAJ_DEPOT SAUVEGARDE_TEST_MAINTENANT SECURITE_CANONICAL SERVEURS_CRITIQUES
SERVEURS_DHCP SERVEURS_VERS_PC SERVEUR_MAIL SEUIL_BALAYAGE_ARP SEUIL_BALAYAGE_CIBLES SEUIL_FICHIERS_MINUTE
STATS_ANONYMES STATS_CHOIX STATS_URL SURICATA_FILES SWITCH_COUPURE SWITCH_MAX_MAC_PORT SWITCH_MAX_PORTS
SWITCH_PORTS_PROTEGES SWITCH_SNMP SWITCH_SNMP_FAIBLE UI_ECOUTE UI_PORT VPN_INTERFACE ZONES_STRICTES
""".split())
# PF-M6 (revue du 17/12, restauration) : contrôle de VALEUR propre à certaines clés (les autres : jeu de caractères sûr
# commun). Valeurs reprises d'après les lecteurs : bin/ianpf-suricata-conf (CONTOURNEMENT), bin/ianpf-ssh-durcir
# (SSH_CLES_SEULES), bin/ianpf-maj (MAJ_DEPOT « propriétaire/dépôt »).
# V-B7 : bin/ianpf-ssh-durcir ne connaît que « auto » et « non » (« oui » était accepté puis ignoré)
CONF_VALEURS = {"CONTOURNEMENT": r"(?i:oui|non)?", "SSH_CLES_SEULES": r"(?:auto|non)?",
                "MAJ_DEPOT": r"(?:[A-Za-z0-9_.-]{1,64}/[A-Za-z0-9_.-]{1,100})?"}
ADAPTER = "/opt/ianpf/bin/ianpf-adapter"
# audit interne ROO-2 : le service du portail ne joint plus systemd (/run masqué). Il DÉPOSE ici la demande de mise à
# jour automatique ; l'unité fixe ianpf-maj-auto.path la voit et lance ianpf-maj-auto.service (root), qui la relit,
# la revalide et lance l'opération comme avant (unité ianpf-maj-operation).
DEMANDE_MAJ = os.path.join(DOSSIER, "maj-auto.json")
DEMANDE_MAJ_S = 3600
# TRANSPARENCE : chaque message envoyé au portail, tel qu'il part (licence masquée « *** » ; le jeton
# voyage en en-tête et n'est jamais écrit), une ligne par envoi, 50 dernières lignes seulement.
# Format FIXE, lu par la page commune « Ce qui est envoyé » :
#   {"t": "AAAA-MM-JJTHH:MM:SS", "adresse": "<url complète>", "corps": {...}, "resultat": "ok" | <code d'erreur>}
# V-H1 (vérification de 937cc39, 17/12) : dans le dossier du service (avant : /var/lib/ianpf/portail-envoyes.jsonl,
# ouvert en suivant les liens par les unités root) ; lu et réécrit sans suivre de lien, borné
JOURNAL_ENVOIS = os.environ.get("IANPF_PORTAIL_JOURNAL", os.path.join(DOSSIER, "envoyes.jsonl"))
JOURNAL_ANCIEN = "/var/lib/ianpf/portail-envoyes.jsonl"   # jamais relu ; retiré par ianpf-adapter
JOURNAL_MAX = 50
SECRETS_CORPS = ("licence", "jeton", "cle", "cle_sauvegarde", "code", "installation")   # ABO : identifiant d'installation de l'abonnement (contrat § 0)
INVENTAIRE = "/var/lib/ianpf/inventaire.json"
LIEN = "/opt/ianpf"
MAJ_BIN = "/opt/ianpf/bin/ianpf-maj"
DEPOT = "/var/lib/ianpf/maj/depot"
URL_BANC = "http://198.51.100.90:8090"     # faux portail du banc : seule exception à HTTPS, et seulement si MODE=banc
PROTOCOLE = 1
TAILLE_REPONSE = 1_000_000
DELAI = 10
DELAI_LECTURE = 20
DELAI_TOTAL = 30                             # un appel ne dure jamais plus (goutte-à-goutte, DNS lent)
PAUSE_MAX_S = 6 * 3600                       # attente maximale entre deux essais quand le portail va mal
GIGUE = 0.2                                  # ±20 % de hasard sur chaque attente
RAPPORT_S = 900
RAPPORT_EXPIRE_S = 6 * 3600
SAUVEGARDE_S = 86400
ALERTES_MAX_H = 20
ARCHIVE_MAX = 900_000                        # la sauvegarde doit pouvoir revenir dans une réponse de 1 Mo
CODE_A_MONTRER_S = 3600                      # le code non consulté est effacé au bout d'1 h
MAGIC = b"IANPFS02"   # 02 : la date de la sauvegarde est authentifiée (anti-rejeu d'une ancienne)
ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
RE_VERSION = re.compile(r"[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(-[a-z0-9]{1,16})?")
RE_TYPE = re.compile(r"[a-z][a-z0-9-]{0,31}")
RE_LICENCE = re.compile(r"[A-Z0-9]{4,8}(-[A-Z0-9]{4,8}){2,6}")
RE_SITE = re.compile(r"[a-z0-9_-]{4,40}")
RE_JETON = re.compile(r"[A-Za-z0-9_-]{32,128}")
RE_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
RE_PARTIE = re.compile(r"[A-Za-z0-9._@+-]{1,128}")
GRAVITES = ("critique", "important", "info")
CATEGORIES = ("camera", "objet", "pc", "inconnu")
OPTIONS = ("maj_auto", "sauvegarde", "alertes")
# audit SYS-11 : le portail PROPOSE seulement (etat["propositions"]) ; une option n'agit que si l'administrateur l'a
# acceptée SUR LA BOX (fichier root écrit par le service d'actions, code exigé, lecture seule pour ce service).
ACCORDS = os.path.join(ETC, "portail-accords.json")
REPONSE_ATTENDUE = {"ok", "options", "expire", "annonce"}
# même calcul que le feu du tableau de bord (ui/ianpf_ui.py, fonction tableau)
TYPES_HORS_FEU = {"demarrage", "liberation", "admin", "inventaire-conseil", "inventaire-etat", "objets",
                  "mot-de-passe-verif", "portail"}
SERVICES = ("ianpf-pare-feu", "ianpf-suricata", "ianpf-unbound", "ianpf-agent", "crowdsec", "rspamd",
            "clamav-daemon", "postfix")


class ErreurPortail(Exception):
    def __init__(self, code, attente=0, detail=""):
        super().__init__(code)
        self.code = code
        self.attente = attente   # secondes demandées par le portail (Retry-After), 0 = non précisé
        self.detail = detail     # ABO : code d'erreur du corps {"ok": false, "erreur": "<code>"} ([a-z_], 40 car.)


def detail_erreur(e):
    """Code « erreur » d'une réponse d'erreur JSON du portail (4 Kio lus au plus) ; "" sinon."""
    try:
        v = json.loads(e.read(4096).decode("utf-8")).get("erreur", "")
    except Exception:   # corps absent, illisible ou pas un objet : aucun détail
        return ""
    return v if isinstance(v, str) and re.fullmatch(r"[a-z0-9_]{1,40}", v) else ""


def retry_after(entetes):
    """Retry-After en secondes (forme numérique seulement), borné à [60 s, PAUSE_MAX_S] ; 0 si absent."""
    try:
        s = int(str((entetes or {}).get("Retry-After", "")).strip())
    except (TypeError, ValueError):
        return 0
    return min(max(s, 60), PAUSE_MAX_S) if s > 0 else 0


def avec_gigue(s):
    return s * random.uniform(1 - GIGUE, 1 + GIGUE)


def pause_apres_echec(etat, e):
    """Mode dégradé : prochain contact repoussé (15 min, 30 min, 1 h… 6 h), avec du hasard pour que
    des milliers de box ne reviennent pas à la même seconde. La protection, elle, ne s'arrête pas."""
    n = min(int(etat.get("echecs", 0)) + 1, 20)
    etat["echecs"] = n
    attente = min(RAPPORT_S * 2 ** (n - 1), PAUSE_MAX_S)
    attente = max(attente, getattr(e, "attente", 0) or 0)
    etat["pause_jusqu"] = time.time() + avec_gigue(attente)


class DelaiTotal:
    """Borne l'appel ENTIER (résolution, connexion, en-têtes, corps) : un portail qui répond au
    goutte-à-goutte ne peut pas retenir le connecteur. Minuterie SIGALRM, fil principal seulement."""
    def __init__(self, s):
        self.s = s
        self.actif = hasattr(signal, "setitimer") and threading.current_thread() is threading.main_thread()

    def _sonne(self, *a):
        raise ErreurPortail("trop_lente")

    def __enter__(self):
        if self.actif:
            self.ancien = signal.signal(signal.SIGALRM, self._sonne)
            signal.setitimer(signal.ITIMER_REAL, self.s)
        return self

    def __exit__(self, *a):
        if self.actif:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, self.ancien)


# ------------------------------------------------------------------ fichiers
# PF-H3 (revue du 17/12, restauration) : /var/lib/ianpf/portail appartient de fait au service du portail (il y crée,
# renomme et remplace ce qu'il veut, liens symboliques compris, et peut remplacer le dossier lui-même). Les unités
# root d'opération n'y suivent donc JAMAIS un lien : chaque fichier est ouvert RELATIVEMENT à un descripteur du dossier
# parent (ouvert sans suivre de lien, contrôlé : dossier, propriétaire = nous), avec O_NOFOLLOW, puis contrôlé par
# fstat (fichier ordinaire, propriétaire = nous) ; jamais « contrôler le chemin puis rouvrir ».
O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
AVEC_DIR_FD = os.open in getattr(os, "supports_dir_fd", set()) and bool(O_DIRECTORY)
LECTURE_MAX = 8 * 1024 * 1024


def _a_nous(st):
    """Propriétaire root ou nous-mêmes (un fichier d'un autre compte n'est jamais lu, écrasé ni remplacé)."""
    return not hasattr(os, "geteuid") or st.st_uid in (0, os.geteuid())


class _Parent:
    """Descripteur du dossier parent de p (Linux), ou rien (essais hors Linux : chemins ordinaires)."""
    def __init__(self, p):
        self.dossier, self.nom = os.path.split(os.path.abspath(p))
        self.fd = None

    def __enter__(self):
        if AVEC_DIR_FD:
            self.fd = os.open(self.dossier, os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            st = os.fstat(self.fd)
            if not stat.S_ISDIR(st.st_mode) or not _a_nous(st):
                os.close(self.fd)
                raise OSError(1, "dossier refusé (propriétaire)", self.dossier)
        return self

    def __exit__(self, *a):
        if self.fd is not None:
            os.close(self.fd)

    def chemin(self, nom=None):   # argument « chemin » des appels os.* : nom relatif (dir_fd) ou chemin complet
        nom = nom or self.nom
        return nom if self.fd is not None else os.path.join(self.dossier, nom)

    def kw(self):
        return {"dir_fd": self.fd} if self.fd is not None else {}

    def ouvrir(self, flags, mode=0o600, nom=None):
        if not O_NOFOLLOW and os.path.islink(self.chemin(nom)):   # hors Linux : pas d'O_NOFOLLOW, lien refusé quand même
            raise OSError(40, "lien refusé", self.chemin(nom))
        return os.open(self.chemin(nom), flags | O_NOFOLLOW | O_CLOEXEC, mode, **self.kw())


def lire_octets(p, maxi=LECTURE_MAX):
    """Contenu d'un fichier ORDINAIRE à nous (jamais à travers un lien, ni un tube), borné ; None sinon."""
    try:
        with _Parent(p) as d:
            fd = d.ouvrir(os.O_RDONLY | O_NONBLOCK)
            with C.fdopen_ordinaire(fd, "rb") as f:     # W-M2 : fstat AVANT fdopen
                st = os.fstat(f.fileno())
                if not stat.S_ISREG(st.st_mode) or not _a_nous(st):
                    return None
                return f.read(maxi)
    except OSError:
        return None


def lire_json(p, defaut):
    b = lire_octets(p)
    if b is None:
        return defaut
    try:
        v = json.loads(b.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return defaut
    return v if isinstance(v, type(defaut)) else defaut


def ecrire_octets(p, donnees, mode=0o600):
    """Écriture atomique (« .tmp » créé sans suivre de lien, puis renommé dans le MÊME dossier contrôlé)."""
    os.makedirs(os.path.dirname(os.path.abspath(p)), mode=0o700, exist_ok=True)
    with _Parent(p) as d:
        tmp = d.nom + ".tmp"
        try:
            os.unlink(d.chemin(tmp), **d.kw())
        except FileNotFoundError:
            pass
        fd = d.ouvrir(os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode, nom=tmp)
        with os.fdopen(fd, "wb") as f:
            if hasattr(os, "fchmod"):
                os.fchmod(f.fileno(), mode)
            f.write(donnees)
            f.flush()
            os.fsync(f.fileno())
        if d.fd is not None:
            os.replace(tmp, d.nom, src_dir_fd=d.fd, dst_dir_fd=d.fd)
        else:
            os.replace(d.chemin(tmp), d.chemin())


def ecrire_json(p, v, mode=0o600):
    ecrire_octets(p, json.dumps(v, ensure_ascii=False, indent=1).encode("utf-8"), mode)


def effacer(p):
    """Écrase puis supprime (effort raisonnable : sur SSD, l'écrasement n'est pas garanti). PF-H3 : ouvert sans suivre
    de lien, relativement au dossier contrôlé ; seul un fichier ordinaire à nous est écrasé ; un lien est seulement
    retiré (sa cible n'est jamais touchée)."""
    try:
        with _Parent(p) as d:
            try:
                fd = d.ouvrir(os.O_WRONLY | O_NONBLOCK)
            except OSError:
                fd = None   # absent, lien (O_NOFOLLOW), tube… : rien n'est écrit
            if fd is not None:
                with os.fdopen(fd, "wb") as f:
                    st = os.fstat(f.fileno())
                    if stat.S_ISREG(st.st_mode) and _a_nous(st):
                        f.write(b"\0" * min(st.st_size, 64 * 1024 * 1024))
                        f.flush()
                        os.fsync(f.fileno())
            os.unlink(d.chemin(), **d.kw())
    except OSError:
        pass


VERROU_ATTENTE_S = 120   # V-B5 : au-delà, « occupe » (un appel au portail dure DELAI_TOTAL au plus)
_verrou_p = threading.local()


class Verrou:
    """Un seul acteur à la fois (service, opération lancée par l'interface, essai). PF-H3 : verrou flock posé sur le
    DOSSIER lui-même (ouvert sans suivre de lien) : aucun fichier n'est ouvert ni créé (avant : « .verrou » ouvert en
    ajout en suivant le lien, d'où la création d'un fichier root au chemin choisi par le service du portail).
    V-B5 (vérification de 937cc39, 17/12) : le service du portail peut lui aussi prendre ce verrou (même dossier) ;
    plus jamais d'attente sans fin : essais non bloquants pendant « attente » secondes, puis ErreurPortail « occupe »
    (ou, avec continuer=True, on continue SANS le verrou : « délier » après l'arrêt du service). NB : _a_nous() admet
    l'uid 0, qui est aussi celui du service du portail : ce contrôle n'arrête que les autres comptes, jamais le service."""
    def __init__(self, attente=None, continuer=False):
        self.attente = VERROU_ATTENTE_S if attente is None else attente
        self.continuer = continuer

    def __enter__(self):
        # X-B8 (vérification de 1c4adb8, 17/12) : RÉENTRANT dans un même fil (sauvegarder() le prend autour de
        # archive_conf, aussi quand l'opération « sauvegarder » le tient déjà : un second flock se bloquerait lui-même)
        self.fd = None
        self.imbrique = getattr(_verrou_p, "n", 0) > 0
        if self.imbrique:
            _verrou_p.n += 1
            return self
        os.makedirs(DOSSIER, mode=0o700, exist_ok=True)
        if fcntl and O_DIRECTORY:
            self.fd = os.open(DOSSIER, os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            fin = time.monotonic() + self.attente
            while True:
                try:
                    fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= fin:
                        os.close(self.fd)
                        self.fd = None
                        if self.continuer:
                            return self
                        raise ErreurPortail("occupe")
                    time.sleep(0.2)
        _verrou_p.n = 1
        return self

    def __exit__(self, *a):
        if self.imbrique:
            _verrou_p.n -= 1
            return
        _verrou_p.n = 0
        if self.fd is not None:
            fcntl.flock(self.fd, fcntl.LOCK_UN)
            os.close(self.fd)


def conf_portail():
    c = lire_json(CONF_PORTAIL, {})
    if not (RE_LICENCE.fullmatch(str(c.get("licence", ""))) and RE_SITE.fullmatch(str(c.get("site", "")))
            and RE_JETON.fullmatch(str(c.get("jeton", ""))) and url_permise(c.get("url", ""))):
        return {}
    return c


def lire_etat():
    return lire_json(ETAT_P, {})


def ecrire_etat(e):
    ecrire_json(ETAT_P, e, 0o640)


def systemctl(*args):
    if os.environ.get("IANPF_PORTAIL_SANS_SYSTEMCTL"):
        return 0
    try:
        return subprocess.run(["systemctl", *args], capture_output=True, timeout=60).returncode
    except (OSError, subprocess.TimeoutExpired):
        return 99


def evenement(gravite, cle, **p):
    try:
        C.evenement(gravite, "portail", "box", cle, auteur="portail", **p)
    except OSError:
        pass


# ------------------------------------------------------------------ réseau
def url_permise(url):
    url = str(url or "").strip().rstrip("/")
    if url == URL_BANC and C.lire_conf().get("MODE") == "banc":
        return url
    if re.fullmatch(r"https://[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(?::\d{1,5})?(?:/[A-Za-z0-9._-]{1,64}){0,6}", url) \
            and ".." not in url:
        return url
    return ""


class SansRedirection(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None   # une redirection devient une erreur : le jeton ne part jamais ailleurs


# aucun mandataire pris dans l'environnement, aucune redirection suivie
OUVREUR = urllib.request.build_opener(urllib.request.ProxyHandler({}), SansRedirection)


def corps_visible(corps, octets):
    """Ce qui part, tel quel ; secrets remplacés par « *** » ; une sauvegarde chiffrée n'apparaît
    que par sa taille et son empreinte (SHA-256 du fichier chiffré envoyé)."""
    if corps is not None:
        return {k: ("***" if k in SECRETS_CORPS else v) for k, v in corps.items()}
    if octets is not None:
        return {"sauvegarde_chiffree": {"taille": len(octets), "empreinte_sha256": hashlib.sha256(octets).hexdigest()}}
    return {}


JOURNAL_OCTETS_MAX = 2 * 1024 * 1024


def journaliser(adresse, corps, resultat):
    """V-H1 : le journal est ouvert relativement à SON dossier, sans suivre de lien (fichier ordinaire à nous), verrouillé
    par flock sur lui-même (jamais le verrou global de /var/lib/ianpf), lu borné (2 Mio, fin du fichier) puis réécrit en
    place. Toute erreur (lien, contenu non UTF-8, disque plein) est rattrapée : un envoi n'échoue jamais pour le journal."""
    ligne = json.dumps({"t": time.strftime("%Y-%m-%dT%H:%M:%S"), "adresse": adresse, "corps": corps,
                        "resultat": resultat}, ensure_ascii=False)
    try:
        os.makedirs(os.path.dirname(os.path.abspath(JOURNAL_ENVOIS)), mode=0o700, exist_ok=True)
        with _Parent(JOURNAL_ENVOIS) as d:
            fd = d.ouvrir(os.O_RDWR | os.O_CREAT | O_NONBLOCK, 0o640)
            with os.fdopen(fd, "r+b") as f:
                st = os.fstat(f.fileno())
                if not stat.S_ISREG(st.st_mode) or not _a_nous(st) or st.st_nlink != 1:
                    raise OSError(1, "journal des envois refusé (pas un fichier ordinaire à nous)")
                # Z-B2 (vérification de c287570) : attente BORNÉE ; verrou toujours tenu = ajout simple en fin de
                # fichier, sans réécriture (l'envoi n'attend jamais le journal ; la ligne n'est pas perdue)
                if fcntl and not C.flock_borne(f.fileno(), C.VERROU_SECONDAIRE_S):
                    f.seek(0, 2)
                    f.write((ligne + "\n").encode("utf-8"))
                    f.flush()
                    return
                f.seek(max(0, st.st_size - JOURNAL_OCTETS_MAX))
                lignes = f.read(JOURNAL_OCTETS_MAX).decode("utf-8", "replace").split("\n")
                lignes = [l for l in lignes if l.strip()][-(JOURNAL_MAX - 1):]
                f.seek(0)
                f.truncate()
                f.write(("\n".join(lignes + [ligne]) + "\n").encode("utf-8"))
                f.flush()
    except (OSError, ValueError) as e:
        print("journal des envois impossible :", type(e).__name__, file=sys.stderr, flush=True)


def appeler(url, chemin, corps=None, jeton="", methode="POST", octets=None, brut=False, entetes=None):
    """Toute sortie vers le portail passe ici, et seulement ici : chaque appel est journalisé.
    entetes : dictionnaire rempli avec les en-têtes de la réponse (noms en minuscules), si fourni (B8)."""
    base = url_permise(url)
    if not base:
        raise ErreurPortail("adresse")   # rien n'est parti : rien à journaliser
    adresse = base + chemin
    try:
        rep = _appeler(base, chemin, corps, jeton, methode, octets, brut, entetes)
    except ErreurPortail as e:
        journaliser(adresse, corps_visible(corps, octets), e.code)
        raise
    journaliser(adresse, corps_visible(corps, octets), "ok")
    return rep


def _appeler(base, chemin, corps, jeton, methode, octets, brut, entetes_rep=None):
    if not base:
        raise ErreurPortail("adresse")
    if corps is not None:
        donnees, type_ = json.dumps(corps, ensure_ascii=True).encode(), "application/json"
    else:
        donnees, type_ = octets, "application/octet-stream"
    entetes = {"User-Agent": f"IA-N-Pare-feu-portail/{PROTOCOLE}", "Accept": "application/json, application/octet-stream"}
    if donnees is not None:
        entetes["Content-Type"] = type_
    if jeton:
        entetes["Authorization"] = "Bearer " + jeton
    req = urllib.request.Request(base + chemin, data=donnees, method=methode, headers=entetes)
    with DelaiTotal(DELAI_TOTAL):
        contenu = _lire(req, entetes_rep)
    if brut:
        return contenu
    try:
        rep = json.loads(contenu.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):   # M2 (17/12) : JSON imbriqué à l'extrême
        raise ErreurPortail("illisible")
    if not isinstance(rep, dict):
        raise ErreurPortail("illisible")
    return rep


def _lire(req, entetes_rep=None):
    debut = time.monotonic()
    try:
        with OUVREUR.open(req, timeout=DELAI) as r:
            if r.status != 200:
                raise ErreurPortail("statut")
            if isinstance(entetes_rep, dict):   # B8 : quelques en-têtes courts seulement (jamais le corps)
                for k, v in list(r.headers.items())[:64]:
                    entetes_rep[str(k).lower()[:64]] = str(v)[:256]
            morceaux, total = [], 0
            while True:
                b = r.read(65536)
                if not b:
                    break
                total += len(b)
                if total > TAILLE_REPONSE:
                    raise ErreurPortail("trop_grande")
                if time.monotonic() - debut > DELAI_LECTURE:
                    raise ErreurPortail("trop_lente")
                morceaux.append(b)
            contenu = b"".join(morceaux)
    except urllib.error.HTTPError as e:
        attente = retry_after(e.headers) if e.code in (429, 503) else 0
        detail = detail_erreur(e) if e.code not in (301, 302, 303, 307, 308) else ""
        e.close()
        if e.code in (301, 302, 303, 307, 308):
            raise ErreurPortail("redirection")
        if e.code in (401, 403):
            raise ErreurPortail("refuse", detail=detail)
        if e.code == 404:
            raise ErreurPortail("absent", detail=detail)
        raise ErreurPortail("statut", attente, detail)
    except ErreurPortail:
        raise
    # M2 (17/12) : réponse coupée, ligne d'état ou en-têtes illisibles (IncompleteRead, BadStatusLine, LineTooLong…)
    except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException):
        raise ErreurPortail("injoignable")
    return contenu


def nom_sur(k):
    return re.sub(r"[^a-z0-9_-]", "?", str(k).lower())[:32]


def lire_reponse(rep, etat, attendues=REPONSE_ATTENDUE):
    """Garde seulement ce qui est attendu et bien formé ; tout le reste est ignoré et noté."""
    ignorees = [nom_sur(k) for k in rep if k not in attendues]
    if "options" in rep:
        o = rep["options"]
        if isinstance(o, dict) and all(isinstance(o.get(k), bool) for k in OPTIONS):
            etat["propositions"] = {k: o[k] for k in OPTIONS}   # audit SYS-11 : proposition, jamais activation
            etat["options"] = options_actives(etat)
            ignorees += ["options." + nom_sur(k) for k in o if k not in OPTIONS]
        else:
            ignorees.append("options")
    if "expire" in rep:
        x = rep["expire"]
        if isinstance(x, str) and RE_DATE.fullmatch(x):
            etat["expire"] = x
        else:
            ignorees.append("expire")
    if "annonce" in rep:
        a = rep["annonce"]
        if a is None:
            etat.pop("annonce", None)
        elif isinstance(a, dict) and set(a) == {"version"} and isinstance(a["version"], str) \
                and RE_VERSION.fullmatch(a["version"]):
            etat["annonce"] = a["version"]
        else:
            ignorees.append("annonce")
    if ignorees:
        maintenant = time.time()
        etat["ignorees"] = {"quand": time.strftime("%Y-%m-%d %H:%M:%S"), "cles": sorted(set(ignorees))[:20]}
        if maintenant - etat.get("ignorees_journal", 0) > 3600:   # au plus 1 ligne de journal par heure
            etat["ignorees_journal"] = maintenant
            evenement("info", "msg.portail_reponse_ignoree", cles=", ".join(etat["ignorees"]["cles"]))
    return etat


def accords_locaux():
    """Options acceptées par l'administrateur sur la box : {option: {"date": ...}} (fichier root, jamais du portail)."""
    a = lire_json(ACCORDS, {})
    return {k: v for k, v in a.items() if k in OPTIONS and isinstance(v, dict) and v.get("date")} if isinstance(a, dict) else {}


def options_actives(etat):
    """Audit SYS-11 : une option n'agit que si le portail la propose ET que l'administrateur l'a acceptée localement."""
    prop = etat.get("propositions")
    if not isinstance(prop, dict):   # état d'avant SYS-11 : l'ancienne réponse ne vaut que proposition
        prop = etat.get("options") if isinstance(etat.get("options"), dict) else {}
    acc = accords_locaux()
    return {k: bool(prop.get(k) is True and k in acc) for k in OPTIONS}


def sauvegarde_proposee(etat):
    """Option 2 (16/12/2026) : la sauvegarde et sa restauration n'existent que si la licence les inclut (le portail les
    propose). Sauvegarder à la main vaut accord ; restaurer après une réinstallation n'attend pas l'accord local."""
    p = etat.get("propositions")
    return isinstance(p, dict) and p.get("sauvegarde") is True


def statut_licence(etat):
    x = etat.get("expire", "")
    if x and x < time.strftime("%Y-%m-%d"):
        return "expire"
    return "relie"


# ------------------------------------------------------------------ rapport minimisé
def version():
    try:
        v = os.path.basename(os.readlink(LIEN).rstrip("/"))
        if RE_VERSION.fullmatch(v):
            return v
    except OSError:
        pass
    try:
        v = open(os.path.join(LIEN, "VERSION"), encoding="utf-8").read().strip()
        return v if RE_VERSION.fullmatch(v) else "inconnue"
    except OSError:
        return "inconnue"


def heure_utc(ts):
    try:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(float(ts)))
    except (TypeError, ValueError, OverflowError):
        return ""


def actif(s):
    try:
        return subprocess.run(["systemctl", "is-active", s], capture_output=True, text=True,
                              timeout=10).stdout.strip() == "active"
    except (OSError, subprocess.TimeoutExpired):
        return False


def feu(evts, isolees):
    jour = [e for e in evts if e.get("type") not in TYPES_HORS_FEU]
    rouges = [e for e in jour if e.get("cle") in ("msg.isolee", "msg.banni")]
    oranges = [e for e in jour if e.get("gravite") in ("critique", "important") and e not in rouges]
    if os.environ.get("IANPF_PORTAIL_SANS_SYSTEMCTL"):
        panne = []
    else:
        panne = [s for s in SERVICES if not actif(s)]
    if isolees or rouges:
        return "rouge"
    if oranges or panne:
        return "orange"
    return "vert"


def appareils():
    inv = lire_json(INVENTAIRE, {}).get("appareils", {})
    liste = inv.values() if isinstance(inv, dict) else inv if isinstance(inv, list) else []
    n = collections.Counter()
    for a in liste:
        if isinstance(a, dict):
            n[a.get("categorie") if a.get("categorie") in CATEGORIES else "inconnu"] += 1
    return {k: n.get(k, 0) for k in CATEGORIES}


def rapport():
    """Le rapport : uniquement des compteurs et des mots d'un vocabulaire fermé. Rien de ce qui est
    écrit dans les événements (machine, paramètres, texte) n'en fait partie."""
    maintenant = time.time()
    evts = [e for e in C.lire_evenements(5000, maintenant - 86400) if isinstance(e, dict)]
    compte = collections.Counter()
    incidents = []
    for e in evts:
        t, g = str(e.get("type", "")), e.get("gravite")
        if not RE_TYPE.fullmatch(t) or g not in GRAVITES:
            continue
        compte[(t, g)] += 1
        if g == "critique":
            incidents.append({"type": t, "heure": heure_utc(e.get("ts")), "gravite": g})
    etat = C.charger_etat()
    isolees = sum(1 for ip, v in etat.get("isolees", {}).items()
                  if C.ipv4(ip) and isinstance(v, dict) and (not v.get("jusqu") or v["jusqu"] > maintenant))
    return {"protocole": PROTOCOLE, "version": version(), "feu": feu(evts, isolees),
            "evenements_24h": [{"type": t, "gravite": g, "nombre": n} for (t, g), n in sorted(compte.items())],
            "isolees": isolees, "appareils": appareils(), "incidents": incidents[-50:]}


# ------------------------------------------------------------------ chiffrement de la sauvegarde
def aesgcm(cle):
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        raise ErreurPortail("python3-cryptography_absent")
    return AESGCM(cle)


def nouveau_code():
    brut = "".join(secrets.choice(ALPHABET) for _ in range(30))           # ~148 bits
    return "-".join(brut[i:i + 5] for i in range(0, 30, 5))


def normaliser_code(code):
    c = re.sub(r"[\s-]", "", str(code or "")).upper()
    return c if len(c) == 30 and all(x in ALPHABET for x in c) else ""


def deriver(code, sel):
    c = normaliser_code(code)
    if not c:
        raise ErreurPortail("code_faux")
    return hashlib.scrypt(c.encode(), salt=sel, n=2 ** 15, r=8, p=1, maxmem=2 ** 26, dklen=32)


def chiffrer(cle, sel, clair, quand=None):
    """MAGIC | sel (16) | date (8, secondes UTC) | nonce (12) | chiffré. La date fait partie des
    données authentifiées : le portail ne peut ni la changer ni resservir une vieille sauvegarde
    en la faisant passer pour récente."""
    nonce = secrets.token_bytes(12)
    entete = MAGIC + sel + struct.pack(">Q", int(quand if quand is not None else time.time()))
    return entete + nonce + aesgcm(cle).encrypt(nonce, clair, entete)


def dechiffrer(code, blob):
    """Renvoie (clair, date de la sauvegarde)."""
    if len(blob) < 8 + 16 + 8 + 12 + 16 or blob[:8] != MAGIC:
        raise ErreurPortail("sauvegarde_illisible")
    entete, nonce = blob[:32], blob[32:44]
    sel, quand = blob[8:24], struct.unpack(">Q", blob[24:32])[0]
    try:
        return aesgcm(deriver(code, sel)).decrypt(nonce, blob[44:], entete), quand
    except ErreurPortail:
        raise
    except Exception:   # cryptography.exceptions.InvalidTag : mauvais code ou fichier modifié
        raise ErreurPortail("code_faux")


# ------------------------------------------------------------------ archive de /etc/ianpf
def exclu(rel):
    """tls/cle.pem n'est jamais archivée ; portail.json (jeton, clé de sauvegarde) et le code
    d'installation non plus ; ni les fichiers temporaires et copies de secours.
    Jamais non plus ce qui donne un accès ou décide de la confiance : compte administrateur,
    clés des versions et liste de révocation, accès VPN (une vieille sauvegarde rouvrirait
    un mot de passe changé, un accès VPN retiré ou une clé révoquée)."""
    nom = rel.rsplit("/", 1)[-1]
    return (rel in ("tls/cle.pem", "portail.json", "portail-accords.json", "ntfy-jeton", "code-installation", "admin.json", "cles-revoquees.txt",
                    "abonnement-installation")   # ABO : secret qui permet de reprendre la licence, propre à CETTE box
            or nom.startswith("cle-versions") or rel.startswith("vpn/") or rel == "vpn"
            # paires TLS propres au récepteur des postes et au portail VPN (durcissement 07/12) : jamais archivées
            or rel.startswith(("tls-postes/", "tls-vpn/"))
            # P25 (revue R2 #2) : masqués pour le service qui sauvegarde (InaccessiblePaths de ianpf-portail) : jamais
            # dans une sauvegarde, donc jamais effacés par une restauration (avant : courrier, ACME, SNMP et réglages
            # système supprimés à chaque restauration)
            or rel in ("systeme.json",) or rel.startswith(("courrier/", "acme/", "snmp/"))
            # M6 (revue du 17/12) : clés de confiance (clé publique des licences de l'éditeur, toute clé « cle-* »),
            # clé TLS du courrier, autorité de l'assistance, plancher anti-retour des mises à jour : jamais archivés,
            # jamais repris ni supprimés par une restauration
            or (nom.startswith("cle-") and nom.endswith((".pem", ".asc")))
            or rel.startswith(("tls-mail/", "assistance/")) or rel in ("tls-mail", "assistance", "maj-plancher")
            # PF-H1 / PF-M7 (revue du 17/12, restauration) : fichiers GÉNÉRÉS lus par des démons root (Samba, Unbound,
            # Suricata, dnsmasq) et secrets (clé des clés d'IA, mots de passe PPPoE) : jamais archivés, jamais repris
            or rel in ("smb-sauvegardes.conf", "unbound.conf", "unbound-noms-locaux.conf", "suricata.yaml",
                       "dnsmasq-ianpf.conf", "secrets")
            or rel.startswith("secrets/")
            or nom.endswith((".tmp", ".partiel", ".essai")) or ".bak_" in nom)


# PF-H1 (revue du 17/12, restauration) : LISTE POSITIVE des fichiers qu'une restauration peut écrire, chacun VALIDÉ
# selon son type. Tout le reste (fichiers lus par des démons root, réglages et pouvoirs de l'IA, autodéfense, codes des
# postes, inconnus…) est IGNORÉ et signalé dans le résumé (« ignores »), jamais écrit tel quel.
RESTAURABLES_JSON = frozenset(("reseau.json", "regles.json", "services.json", "pays.json", "categories.json",
                               "qos.json", "courrier-marques-local.json", "postes/decisions.json"))
_L_LISTE = r"[A-Za-z0-9.:/_*@ -]*(?:#[ -~]*)?"           # adresses, réseaux, domaines, commentaire ASCII
RESTAURABLES_TEXTE = {
    "menaces-locales.txt": _L_LISTE, "doh-ip.txt": _L_LISTE,
    "mail-domaine-interne.map": r"[A-Za-z0-9.@_ -]*(?:#[ -~]*)?",
    "switchs.conf": r"[A-Za-z0-9.:,=/_@ -]*(?:#[ -~]*)?",
    "ports-mac.conf": r"(?:[A-Z_]{1,40}=[0-9a-fA-F:]{0,17})?(?:#[ -~]*)?",
    # W-M3 (vérification de 732d921, 17/12) : les fichiers de CHOIX inspection-strict, antivirus-maj, crowdsec-capi et
    # courrier-tiers (niveau de protection ; envois vers un tiers sur accord de l'administrateur) ne sont PLUS repris
    # d'une sauvegarde (ni sauvegardés) : le choix de CE pare-feu reste, à refaire à la main après une réinstallation
}
RE_SECRET_SWITCH = re.compile(r"[!$%&()*+,\-./0-9:;<=>?@A-Z\[\]^_`a-z{|}~]{8,128}")   # comme ianpf_switch.RE_SECRET
RE_REGLE_SURICATA = re.compile(r"(?:alert|drop|reject|rejectsrc|rejectdst|rejectboth) [ -~]{1,8000}")
# mots-clés Suricata qui exécutent un script (lua), écrivent des fichiers (filestore, dataset) ou que l'on refuse
MOTS_SURICATA_INTERDITS = re.compile(r"(?i)(?:^|[;( ])(?:lua|luajit|filestore|dataset|datarep|iprep)\s*[:;]")
# V-B1 (vérification de 937cc39, 17/12) : mots-clés qui rendent l'inspection AVEUGLE ou réécrivent le trafic (Suricata
# en ligne) : « bypass » (flux plus inspecté), « noalert » / « flowbits:noalert » (règle muette), « replace »
MOTS_SURICATA_AVEUGLES = re.compile(r"(?i)(?:^|[;( ])(?:bypass|noalert|replace)\s*[:;]|flowbits\s*:\s*noalert")
# V-B1 : règles FOURNIES par la version (install.sh, ianpf-maj) : jamais reprises d'une sauvegarde
REGLES_DE_LA_VERSION = ("regles/ianpf.rules",)
# W-B7 (vérification de 732d921, 17/12) : SEUL fichier de règles repris d'une sauvegarde : celui des règles validées par
# l'IA (les autres regles/*.rules ne sont jamais chargés par Suricata : fichiers morts) ; « config » et « threshold »
# refusés en plus des mots aveuglants
REGLES_RESTAURABLES = ("regles/ia-validees.rules",)
RE_REGLE_IA_RESTAUREE = re.compile(r"(alert .*?) sid:(99010\d\d|9901[1-9]\d\d); rev:(\d{1,3});\)")
# X-M1 (vérification de 1c4adb8, 17/12) : « threshold » n'est plus refusé en bloc (ianpf_ia.regle_sure le permet et
# contrôle sa forme par RE_THRESHOLD ; le refuser écartait de la sauvegarde tout le fichier des règles validées)
MOTS_SURICATA_REFUSES_RESTAURATION = re.compile(r"(?i)(?:^|[;( ])(?:config|detection_filter)\s*:")
# V-M2 (vérification de 937cc39, 17/12) : switchs.conf restauré. Une ligne : <adresse IPv4 privée> <v2c|v3> options ;
# options d'une liste fermée ; « port » = 161 seulement ; un secret désigné par chemin seulement sous la forme
# /etc/ianpf/switchs/<nom> (secrets restaurables) ou /etc/ianpf/<nom>.auth|.priv|.commu (forme documentée), jamais un
# autre fichier root (avant : n'importe quel fichier 0600 d'un mot, envoyé comme communauté SNMP en clair)
OPTIONS_SWITCH = ("utilisateur", "auth", "mdp_auth", "priv", "mdp_priv", "communaute", "port", "niveau", "contexte",
                  "proteges", "max_mac", "mac")
RE_CHEMIN_SECRET_SWITCH = re.compile(r"/etc/ianpf/(?:switchs/[A-Za-z0-9._-]{1,64}|[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}\.(?:auth|priv|commu))")


def _texte_lignes(donnees, motif, maxi=4 * 1024 * 1024):
    if len(donnees) > maxi:
        return False
    try:
        t = donnees.decode("ascii")
    except UnicodeDecodeError:
        return False
    return all(re.fullmatch(motif, l.rstrip("\r").strip()) for l in t.split("\n"))


RESEAUX_SWITCH = C.RESEAUX_SWITCH   # règle commune : C.adresse_switch_permise


def adresse_switch_ok(a):
    """W-B6 : adresse d'un switch = IPv4 des trois plages privées de la RFC 1918 seulement (ni 192.0.2/24, ni
    198.18/15, ni 240/4, ni 0.0.0.0… que Python dit « privées » et qui partiraient vers la passerelle)."""
    # vérification de 1c4adb8 (17/12) : même règle que le service des switchs (C.adresse_switch_permise : RFC 1918,
    # lien local 169.254/16, 100.64/10 déclaré interne dans la configuration LOCALE)
    return C.adresse_switch_permise(a)


def switchs_conf_refuse(donnees, archive=()):
    """V-M2 : "" si switchs.conf est sûr, sinon la raison. archive = noms des fichiers de la sauvegarde : un secret
    /etc/ianpf/switchs/<nom> doit venir de la MÊME sauvegarde ou exister déjà sur ce pare-feu avec la même adresse
    (jamais un secret de ce pare-feu redirigé vers une autre machine).
    W-B6 (vérification de 732d921, 17/12) : archive = noms GARDÉS (validés) seulement ; un secret local n'est repris
    que pour la même adresse ET le même rôle (mdp_auth, mdp_priv, communaute : jamais un secret SNMPv3 réemployé en
    communauté v2c) ; adresse dans 10/8, 172.16/12 ou 192.168/16 seulement."""
    if not _texte_lignes(donnees, r"[A-Za-z0-9.:,=/_@ -]*(?:#[ -~]*)?", 256 * 1024):
        return "contenu_refuse"
    locales = {}
    for l in (lire_fichier("switchs.conf") or b"").decode("ascii", "replace").split("\n"):
        mots = l.split("#", 1)[0].split()
        for m in mots[2:]:
            if "=" in m and m.split("=", 1)[1].startswith("/"):
                locales.setdefault(m.split("=", 1)[1], set()).add((mots[0], m.split("=", 1)[0]))
    for l in donnees.decode("ascii").split("\n"):
        mots = l.split("#", 1)[0].split()
        if not mots:
            continue
        if len(mots) < 2 or not C.ipv4(mots[0]) or mots[1] not in ("v2c", "v3"):
            return "contenu_refuse"
        if not adresse_switch_ok(mots[0]):
            # Z-M2 : adresse 169.254/16 ou 100.64/10 jugée sans vue du réseau : écartée, et DIT comme tel
            if C.switch_sous_condition(mots[0]) and C.reseaux_interfaces_internes() is None:
                return "reseau_invisible"
            return "contenu_refuse"
        for m in mots[2:]:
            k, _, v = m.partition("=")
            if k not in OPTIONS_SWITCH or not v:
                return "contenu_refuse"
            if k == "port" and v != "161":
                return "contenu_refuse"
            if v.startswith("/"):
                if not RE_CHEMIN_SECRET_SWITCH.fullmatch(v):
                    return "secret_refuse"
                rel = v[len("/etc/ianpf/"):]
                if rel not in archive and (mots[0], k) not in locales.get(v, set()):
                    return "secret_refuse"
    return ""


# V-B3 : jamais sauvegardé (secrets, pouvoirs de l'IA, interrupteur humain, codes des postes, réservations faites
# hors /etc/ianpf) : dit dans le résumé, à refaire à la main après une réinstallation
A_REFAIRE = ("ia", "autodefense", "postes", "adresses")


def compter_regles(fichiers):
    n = 0
    for d in fichiers.values():
        for l in (d or b"").decode("ascii", "replace").split("\n"):
            l = l.strip()
            n += bool(l) and not l.startswith("#")
    return n


def nom_restaurable(rel):
    """V-B2 : la LISTE POSITIVE par le nom seul (sauvegarde ET restauration suivent la même liste)."""
    return (rel == "ianpf.conf" or rel in RESTAURABLES_JSON or rel in RESTAURABLES_TEXTE
            or (rel.startswith("switchs/") and rel.count("/") == 1)
            or rel in REGLES_RESTAURABLES)


def raison_non_restaurable(rel, donnees, archive=()):
    """PF-H1 : "" si le fichier peut être écrit par une restauration, sinon la raison (montrée par nom seulement)."""
    if not nom_restaurable(rel) or rel == "ianpf.conf":
        return "non_restaurable"
    if rel == "switchs.conf":
        return switchs_conf_refuse(donnees, archive)
    if rel in RESTAURABLES_JSON:
        if len(donnees) > 4 * 1024 * 1024:
            return "trop_grand"
        try:
            v = json.loads(donnees.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, RecursionError):
            return "json_invalide"
        return "" if isinstance(v, (dict, list)) else "json_invalide"
    if rel in RESTAURABLES_TEXTE:
        return "" if _texte_lignes(donnees, RESTAURABLES_TEXTE[rel]) else "contenu_refuse"
    if rel.startswith("switchs/") and rel.count("/") == 1:   # secret SNMPv3 d'un switch : une seule valeur
        t = donnees.decode("ascii", "replace").strip("\n")
        return "" if RE_SECRET_SWITCH.fullmatch(t) else "contenu_refuse"
    if rel in REGLES_RESTAURABLES:
        if not _texte_lignes(donnees, r"(?:#[ -~]*|[ -~]*)"):
            return "contenu_refuse"
        n, sids = 0, set()
        for l in donnees.decode("ascii").split("\n"):
            l = l.strip()
            if l and not l.startswith("#"):
                if not RE_REGLE_SURICATA.fullmatch(l) or MOTS_SURICATA_INTERDITS.search(l) or MOTS_SURICATA_AVEUGLES.search(l) \
                        or MOTS_SURICATA_REFUSES_RESTAURATION.search(l):
                    return "regle_refusee"   # « pass », bypass, noalert, replace, script, écriture : jamais repris
                # W-B7 : une règle de l'IA = UN sid de la plage réservée (9901000-9901999), jamais celui d'une règle de
                # la version (qu'un « rev » plus haut remplacerait au chargement), et repasse par ianpf_ia.regle_sure
                m = RE_REGLE_IA_RESTAUREE.fullmatch(l)
                if not m or len(re.findall(r"(?:^|[;( ])sid\s*:", l)) != 1 or m.group(2) in sids:
                    return "regle_refusee"
                try:
                    import ianpf_ia
                    sure = ianpf_ia.regle_sure(m.group(1) + ")")
                except Exception:
                    sure = ""
                # X-B1 (vérification de 1c4adb8, 17/12) : la ligne doit être IDENTIQUE à sa reconstruction (priority,
                # classtype, metadata et préfixe du msg IMPOSÉS par regle_sure, un seul rev) : jamais la gravité ni le
                # texte de l'archive (avant : une règle « priority:1 ; classtype » de l'archive était reprise telle quelle)
                if not sure or l != sure[:-1] + f" sid:{m.group(2)}; rev:{m.group(3)};)":
                    return "regle_refusee"
                sids.add(m.group(2))
                n += 1
        return "" if n else "regles_vides"   # V-B1 : un fichier vide ou tout en commentaires viderait les règles
    return "non_restaurable"


def fichiers_conf():
    out = []
    for racine, dossiers, fichiers in os.walk(ETC):
        dossiers[:] = sorted(d for d in dossiers if not os.path.islink(os.path.join(racine, d)))
        for f in sorted(fichiers):
            p = os.path.join(racine, f)
            rel = os.path.relpath(p, ETC).replace(os.sep, "/")
            if os.path.islink(p) or not os.path.isfile(p) or exclu(rel):
                continue
            # V-B2 (vérification de 937cc39, 17/12) : la sauvegarde suit la MÊME liste positive que la restauration
            # (avant : ia.json, autodefense/, postes/codes.json… partaient sans pouvoir revenir ; RGPD art. 5.1.c)
            if all(RE_PARTIE.fullmatch(x) for x in rel.split("/")) and nom_restaurable(rel):
                out.append(rel)
    return out


def ecartes_locaux(noms=None, raisons=None):
    """X-M1 (vérification de 1c4adb8, 17/12) : fichiers de CE pare-feu qu'une sauvegarde n'emporterait pas (contrôle de
    la restauration : W-B9) ; même jugement qu'archive_conf (switchs.conf en dernier, avec les noms gardés). Une
    restauration ne les SUPPRIME jamais : absents de l'archive parce qu'écartés, pas parce que retirés depuis."""
    noms = fichiers_conf() if noms is None else noms
    gardes, ecartes = [], []
    for rel in [r for r in noms if r != "switchs.conf"] + [r for r in noms if r == "switchs.conf"]:
        if rel == "ianpf.conf":
            gardes.append(rel)
            continue
        d = lire_fichier(rel)
        r = "illisible" if d is None else raison_non_restaurable(rel, d, set(gardes))
        if r:
            ecartes.append(rel)
            if raisons is not None:   # Y-B3 : raison dite dans la page
                raisons[rel] = r
        else:
            gardes.append(rel)
    return ecartes


REGLES_NON_JUGEES = []   # Z-B6 : fichiers de règles locales que le contrôle n'a PAS pu juger (rien retiré), dits au journal


def neutraliser_regles_locales(rel):
    """Y-B3 (vérification de 30a9359) : règles d'inspection LOCALES gardées à la restauration parce qu'elles ne passent
    pas le contrôle (héritées d'avant les correctifs IA-1 / IA-2, ou posées à la main) : chaque règle refusée est
    RETIRÉE (commentaires et règles saines gardés), jamais laissée en service après une restauration que
    l'administrateur croit complète. Rend le nombre de règles retirées.
    Z-B6 (vérification de c287570) : fichier impossible à juger (non ASCII, contrôle des règles de l'IA introuvable) :
    RIEN retiré, nom noté dans REGLES_NON_JUGEES (dit au journal) ; un sid en double (deuxième occurrence) est retiré ;
    le fichier obtenu est REJUGÉ en entier avant écriture (sinon rien n'est écrit) ; les lignes retirées sont gardées
    dans le dossier du service (regles-retirees-<date>.txt), jamais perdues."""
    if rel not in REGLES_RESTAURABLES:
        return 0
    d = lire_fichier(rel)
    if d is None:
        return 0
    try:
        lignes = d.decode("ascii").split("\n")
        import ianpf_ia
        if not callable(getattr(ianpf_ia, "regle_sure", None)):
            raise ImportError("regle_sure")
    except (UnicodeDecodeError, ImportError) as e:
        print("règles locales non jugées (%s) : %s" % (type(e).__name__, rel), file=sys.stderr, flush=True)
        REGLES_NON_JUGEES.append(rel)
        return 0
    gardees, ote, sids = [], [], set()
    for l in lignes:
        if not l.strip() or l.lstrip().startswith("#"):
            gardees.append(l)
            continue
        m = RE_REGLE_IA_RESTAUREE.fullmatch(l.strip())
        if raison_non_restaurable(rel, (l.strip() + "\n").encode("ascii"), set()) or (m and m.group(2) in sids):
            ote.append(l)
        else:
            if m:
                sids.add(m.group(2))
            gardees.append(l.strip())
    if not ote:
        return 0
    contenu = ("\n".join(gardees).rstrip("\n") + "\n" if any(x.strip() for x in gardees) else "").encode("ascii")
    if contenu and raison_non_restaurable(rel, contenu, set()):
        print("règles locales : résultat encore refusé, rien retiré : %s" % rel, file=sys.stderr, flush=True)
        REGLES_NON_JUGEES.append(rel)
        return 0
    # AA-B8 (vérification de 9646e3b) : copie de garde impossible = RIEN retiré (« jamais perdues » tenu) ; seules
    # les REGLES_RETIREES_GARDEES dernières copies sont gardées
    try:
        os.makedirs(DOSSIER, mode=0o700, exist_ok=True)
        garde = os.path.join(DOSSIER, "regles-retirees-%s.txt" % time.strftime("%Y%m%d-%H%M%S"))
        fd = os.open(garde, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "ab") as f:
            f.write(("# %s\n" % rel + "\n".join(ote) + "\n").encode("ascii", "replace")[:1024 * 1024])
            f.flush()
            os.fsync(f.fileno())
    except OSError as e:
        print("règles retirées non gardées (%s) : rien retiré : %s" % (type(e).__name__, rel), file=sys.stderr,
              flush=True)
        REGLES_NON_JUGEES.append(rel)
        return 0
    purger_regles_retirees()
    p = os.path.join(ETC, *rel.split("/"))
    mode = stat.S_IMODE(os.lstat(p).st_mode) if os.path.lexists(p) else 0o640
    tmp = _ecrire_partiel(p, contenu, mode, rel=rel)
    os.replace(tmp, p)
    return len(ote)


REGLES_RETIREES_GARDEES = 10


def purger_regles_retirees(garder=REGLES_RETIREES_GARDEES):
    """AA-B8 : copies « regles-retirees-<date>.txt » : les plus récentes gardées, les autres retirées (jamais un lien)."""
    try:
        noms = sorted(n for n in os.listdir(DOSSIER) if re.fullmatch(r"regles-retirees-\d{8}-\d{6}\.txt", n))
    except OSError:
        return 0
    n = 0
    for nom in noms[:-garder] if garder else noms:
        p = os.path.join(DOSSIER, nom)
        try:
            if stat.S_ISREG(os.lstat(p).st_mode):
                os.remove(p)
                n += 1
        except OSError:
            pass
    return n


# Y-B3 (vérification de 30a9359) : liste des noms OMIS par la sauvegarde, portée par l'archive (jamais un fichier de
# /etc/ianpf) : à la restauration, un nom déclaré omis n'est JAMAIS supprimé (une version plus stricte que celle qui
# restaure a pu omettre un fichier que la version locale juge valide)
OMIS_NOM = "ianpf-sauvegarde-omis.txt"


def archive_conf(omis=None):
    """omis (liste) : W-B9 (vérification de 732d921, 17/12) : fichiers NON sauvegardés parce qu'ils ne reviendraient
    pas (contrôle de la restauration), dits dans la page (noms seulement)."""
    buf = io.BytesIO()
    noms = fichiers_conf()
    pris = {}
    for rel in noms:
        with open(os.path.join(ETC, rel), "rb") as f:
            pris[rel] = f.read(ARCHIVE_MAX * 20 + 1)
    gardes = []
    # V-B2 : mêmes bornes et mêmes contrôles qu'à la restauration (un fichier qui serait ignoré au retour ne part pas :
    # l'administrateur ne croit plus sauvegardé ce qui ne reviendrait pas) ; W-H1 / W-B6 : switchs.conf jugé en
    # dernier, avec les seuls noms gardés
    omis_ici = []
    for rel in [r for r in noms if r != "switchs.conf"] + [r for r in noms if r == "switchs.conf"]:
        if rel != "ianpf.conf" and raison_non_restaurable(rel, pris[rel], set(gardes)):
            omis_ici.append(rel)
            if omis is not None:
                omis.append(rel)
            continue
        gardes.append(rel)
    with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=9) as t:
        if omis_ici:   # Y-B3 : noms seulement
            d = ("".join(r + "\n" for r in sorted(omis_ici))).encode("utf-8")
            ti = tarfile.TarInfo(OMIS_NOM)
            # Z-B6 (vérification de c287570) : date FIXE (la plus récente des fichiers gardés) : deux sauvegardes d'une
            # même configuration donnent le même contenu
            quand = max([int(os.stat(os.path.join(ETC, r)).st_mtime) for r in gardes] or [0])
            ti.size, ti.mode, ti.mtime, ti.uid, ti.gid, ti.uname, ti.gname = len(d), 0o600, quand, 0, 0, "root", "root"
            t.addfile(ti, io.BytesIO(d))
        for rel in gardes:
            p = os.path.join(ETC, rel)
            donnees = pris[rel]
            ti = tarfile.TarInfo(rel)
            ti.size, ti.mode, ti.mtime = len(donnees), os.stat(p).st_mode & 0o777, int(os.stat(p).st_mtime)
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = "root"
            t.addfile(ti, io.BytesIO(donnees))
            if buf.tell() > ARCHIVE_MAX:
                raise ErreurPortail("configuration_trop_grosse")
    data = buf.getvalue()
    if len(data) > ARCHIVE_MAX:
        raise ErreurPortail("configuration_trop_grosse")
    return data


CLAIR_MAX = 32 * 1024 * 1024   # PF-B5 : archive décompressée (en-têtes étendus compris) bornée AVANT tarfile


def decompresser_borne(clair):
    """PF-B5 (revue du 17/12, restauration) : gzip décompressé par morceaux, jamais plus de CLAIR_MAX octets en
    mémoire ; au-delà ou illisible : archive_invalide."""
    import zlib
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        brut = d.decompress(clair, CLAIR_MAX + 1)
    except zlib.error:
        raise ErreurPortail("archive_invalide")
    if len(brut) > CLAIR_MAX or d.unconsumed_tail or not d.eof:
        raise ErreurPortail("archive_invalide")
    return brut


def lire_archive(clair, exclus=None):
    """Valide TOUTE l'archive avant d'écrire quoi que ce soit. exclus (liste) : reçoit les noms exclus (PF-H1 : signalés
    dans le résumé, sauf les fichiers temporaires et copies de secours)."""
    entrees = {}
    total = 0
    brut = decompresser_borne(clair)
    try:
        with tarfile.open(fileobj=io.BytesIO(brut), mode="r:") as t:
            for n, m in enumerate(t):
                if n >= 3000:
                    raise ErreurPortail("archive_invalide")
                parties = m.name.split("/")
                if m.name.startswith("/") or any(p in ("", ".", "..") or not RE_PARTIE.fullmatch(p) for p in parties):
                    raise ErreurPortail("archive_invalide")
                if m.isdir():
                    continue
                if not m.isreg() or m.name in entrees:
                    raise ErreurPortail("archive_invalide")
                # fichier nommé comme un dossier (ou un lien) de CE pare-feu : refusé d'emblée, exclu ou non
                cible = os.path.join(ETC, *parties)
                if os.path.isdir(cible) or os.path.islink(cible):
                    raise ErreurPortail("archive_invalide")
                total += m.size
                if total > CLAIR_MAX:
                    raise ErreurPortail("archive_invalide")
                if m.name == OMIS_NOM:   # Y-B3 : liste des noms omis (jamais écrite dans /etc/ianpf)
                    if m.size > 65536:   # Z-B6 : jamais tronquée (un dernier nom coupé désignerait un autre fichier)
                        raise ErreurPortail("archive_invalide")
                    entrees[m.name] = (t.extractfile(m).read(65536), 0o600)
                    continue
                if exclu(m.name):
                    if exclus is not None and not m.name.endswith((".tmp", ".partiel", ".essai")) \
                            and ".bak_" not in m.name:
                        exclus.append(m.name)
                    continue
                entrees[m.name] = (t.extractfile(m).read(), m.mode)
    except (tarfile.TarError, OSError, EOFError):
        raise ErreurPortail("archive_invalide")
    if "ianpf.conf" not in entrees:
        raise ErreurPortail("archive_invalide")
    return entrees


def supprimable(rel):
    """M6 : une restauration ne supprime qu'un fichier de réglages de la liste fermée (jamais un fichier posé par une
    version plus récente que la sauvegarde, ni une clé, ni un accès)."""
    return rel in SUPPRIMABLES or (rel.startswith("switchs/") and rel.count("/") == 1)


def analyser_ligne_conf(ligne):
    """(statut, clé, valeur normalisée) d'une ligne de ianpf.conf ; statut « vide » (ligne vide ou commentaire),
    « ok » ou « refusee ». Même filtre de caractères que C.ecrire_conf pour la valeur ; jamais de caractère de contrôle
    ni de barre oblique inverse (suite de ligne de systemd) ; jamais une variable d'environnement qui change le chargeur
    ou un interpréteur (H2). La valeur s'arrête au premier « # » (comme bin/ianpf-conf.sh)."""
    if any((ord(x) < 32 and x != "\t") or ord(x) == 127 for x in ligne) or "\\" in ligne or "\ufffd" in ligne:
        return "refusee", "", ""
    # PF-B1 (revue du 17/12, restauration) : aucun séparateur de ligne Unicode (U+0085, U+2028, U+2029…), même dans un
    # commentaire : un lecteur en splitlines() y verrait une ligne de réglage que ce filtre n'a jamais validée
    if len(ligne.splitlines()) > 1:
        return "refusee", "", ""
    s = ligne.strip()
    if not s or s.startswith("#"):
        return "vide", "", ""
    m = RE_LIGNE_CONF.fullmatch(s)
    if not m:
        return "refusee", "", ""
    k, reste = m.groups()
    v = reste.split("#", 1)[0].strip()
    if len(v) >= 2 and v[0] == v[-1] == '"':
        v = v[1:-1]
    if RE_CLE_ENV_INTERDITE.match(k):
        return "refusee", k, ""
    if not re.fullmatch(C.CONF_COUPLES.get(k, r"[A-Za-z0-9@._:/+ -]{0,2000}"), v) \
            or (k in CONF_VALEURS and not re.fullmatch(CONF_VALEURS[k], v)):
        return "refusee", k, ""
    return "ok", k, v


def ligne_conf_sure(ligne):
    """(sûre, clé) : compatibilité (voir analyser_ligne_conf)."""
    statut, k, _ = analyser_ligne_conf(ligne)
    return statut != "refusee", k


def valeurs_conf(donnees):
    """{clé: valeur normalisée} des lignes valables de ianpf.conf ; la DERNIÈRE occurrence l'emporte (comme systemd
    et bin/ianpf-conf.sh) ; l'ordre est celui de la première apparition."""
    out = {}
    for l in donnees.decode("utf-8", "replace").split("\n"):
        statut, k, v = analyser_ligne_conf(l)
        if statut == "ok":
            out[k] = v
    return out


def filtrer_conf(donnees, actuelle):
    """ianpf.conf restauré, RÉÉCRIT (B7, vérification du 17/12) : chaque réglage repris devient une ligne normalisée
    K="v" (même forme que C.ecrire_conf ; la ligne d'origine n'est jamais recopiée) ; seules les clés de la liste
    blanche CONF_CONNUES sont reprises (les autres sont ignorées et signalées) ; lignes refusées retirées ; réglages
    propres à CETTE installation (CONF_GARDEES) remis aux valeurs d'avant (actuelle = contenu actuel) ; commentaires
    et lignes vides gardés (sans espace en tête). Renvoie (octets, clés refusées, clés inconnues)."""
    # V-B7 (vérification de 937cc39, 17/12) : une valeur gardée est RECOPIÉE TELLE QUELLE depuis le fichier de CE
    # pare-feu (ligne d'origine, sans repasser par le filtre : avant, un miroir ou un dépôt hors motif disparaissait
    # en silence) ; le fichier de la box n'est pas une donnée de l'archive
    gardees = gardees_brutes(actuelle)
    valeurs, ordre, refusees, inconnues = {}, [], [], []
    lignes = donnees.decode("utf-8", "replace").split("\n")   # « \n » seul : tout autre séparateur reste dans la ligne
    if lignes and lignes[-1] == "":
        lignes.pop()
    for l in lignes:
        statut, k, v = analyser_ligne_conf(l)
        if statut == "vide":
            ordre.append(("#", l.strip()))
            continue
        if statut == "refusee":
            refusees.append(k or "?")
            continue
        if k not in CONF_CONNUES:
            inconnues.append(k)
            continue
        if est_gardee(k):
            if k not in gardees:
                continue
            v = gardees[k]
        if k not in valeurs:
            ordre.append(("k", k))
        valeurs[k] = v
    for k in gardees:
        if k not in valeurs:
            ordre.append(("k", k))
            valeurs[k] = gardees[k]
    sortie = [x if t == "#" else (gardees[x] if x in gardees else '%s="%s"' % (x, valeurs[x])) for t, x in ordre]
    return ("\n".join(sortie) + "\n").encode("utf-8"), sorted(set(refusees))[:40], sorted(set(inconnues))[:40]


def gardees_brutes(actuelle):
    """{clé gardée: ligne d'origine} du ianpf.conf de CE pare-feu (dernière occurrence ; une ligne qui porterait un
    caractère de contrôle ou une suite de ligne n'est pas reprise)."""
    out = {}
    for l in actuelle.decode("utf-8", "replace").split("\n"):
        l = l.rstrip("\r").strip()
        m = RE_LIGNE_CONF.fullmatch(l)
        if not m or not est_gardee(m.group(1)) or len(l.splitlines()) > 1 or "\\" in l \
                or any(ord(x) < 32 and x != "\t" or ord(x) == 127 for x in l):
            continue
        out[m.group(1)] = l
    return out


def gardees_differentes(archive, actuelle):
    """V-M3 : NOMS des réglages gardés dont la sauvegarde portait une autre valeur (montrés dans le résumé)."""
    a, b = valeurs_conf(archive), valeurs_conf(actuelle)
    return sorted(k for k in a if est_gardee(k) and a[k] != b.get(k))


def difference_conf(nouvelle, actuelle):
    """B6 (vérification du 17/12) : NOMS des réglages de ianpf.conf ajoutés, changés, retirés (jamais les valeurs)."""
    a, n = valeurs_conf(actuelle), valeurs_conf(nouvelle)
    return (sorted(k for k in n if k not in a), sorted(k for k in n if k in a and n[k] != a[k]),
            sorted(k for k in a if k not in n))


def lire_fichier(rel):
    try:
        with open(os.path.join(ETC, *rel.split("/")), "rb") as f:
            return f.read(ARCHIVE_MAX * 60)
    except OSError:
        return None


def preparer_entrees(clair):
    """Archive validée, ianpf.conf filtré, fichiers gardés retirés : exactement ce qui serait écrit.
    Renvoie (entrées, infos) ; infos : clés refusées et inconnues de ianpf.conf (B7), fichiers IGNORÉS (PF-H1 : hors de
    la liste positive ou contenu refusé ; ni écrits, ni supprimés). Seul chemin vers appliquer_archive (restauration
    ET « réappliquer la configuration » de l'assistance, PF-H2)."""
    ignores = []
    entrees = lire_archive(clair, ignores)
    # Y-B3 : noms que la sauvegarde déclare omis : ni écrits, ni SUPPRIMÉS ici (comptés avec les ignorés)
    omis = entrees.pop(OMIS_NOM, (b"", 0))[0].decode("utf-8", "replace").splitlines()
    for n in omis:
        n = n.strip()
        if n and all(RE_PARTIE.fullmatch(p) and p not in (".", "..") for p in n.split("/")) and n not in ignores:
            ignores.append(n)
    d, m = entrees["ianpf.conf"]
    actuelle = lire_fichier("ianpf.conf") or b""
    gardees = gardees_differentes(d, actuelle)
    d, refusees, inconnues = filtrer_conf(d, actuelle)
    entrees["ianpf.conf"] = (d, m)
    garde, raisons = {}, {}
    for r, v in entrees.items():
        if r.startswith(TLS_GARDES) or exclu(r):
            continue
        if r == "switchs.conf":
            continue                                   # W-H1 / W-B6 : jugé APRÈS les secrets, avec les noms gardés
        rr = raison_non_restaurable(r, v[0], set(entrees)) if r != "ianpf.conf" else ""
        if rr:
            ignores.append(r)
            raisons[r] = rr
            continue
        garde[r] = v
    if "switchs.conf" in entrees:
        rr = raison_non_restaurable("switchs.conf", entrees["switchs.conf"][0], set(garde))
        if rr:
            ignores.append("switchs.conf")
            raisons["switchs.conf"] = rr
        else:
            garde["switchs.conf"] = entrees["switchs.conf"]
    # Z-M2 (vérification de c287570) : jamais d'omission silencieuse : chaque fichier écarté avec sa raison
    return garde, {"refusees": refusees, "inconnues": inconnues, "ignores": sorted(ignores)[:200],
                   "gardees": gardees[:60], "raisons_ignores": dict(sorted(raisons.items())[:200])}


def resume(entrees, ignores=()):
    """H2 / M5 : ce que la restauration changerait (montré AVANT toute application)."""
    actuels = [r for r in fichiers_conf() if not r.startswith(TLS_GARDES)]
    ajoutes = sorted(r for r in entrees if r not in actuels)
    # ianpf.conf réécrit en lignes normalisées (B7) : « changé » seulement si un RÉGLAGE change (pas la forme)
    changes = sorted(r for r in entrees if r in actuels and (
        valeurs_conf(lire_fichier(r) or b"") != valeurs_conf(entrees[r][0]) if r == "ianpf.conf"
        else lire_fichier(r) != entrees[r][0]))
    ecartes = set(ecartes_locaux())   # X-M1 : jamais supprimé (pas pu être sauvegardé)
    supprimes = sorted(r for r in actuels if r not in entrees and r not in ignores and supprimable(r)
                       and r not in ecartes)
    return ajoutes, changes, supprimes


# PF-B7 + GARDE-RESTAURATION (17/12) : droits d'un fichier NOUVEAU venu d'une sauvegarde = ceux que pose
# l'installation (install.sh, reparer_droits), JAMAIS ceux de l'archive. Un 0600 uniforme rendait illisibles des
# fichiers légitimes : règles Suricata (lues par Suricata sans root, 0644), listes lues par le nettoyeur de courrier
# (0644), domaine interne lu par Rspamd (0640, groupe _rspamd). Secrets des switchs et QoS : root seul.
MODES_NOUVEAUX = {"menaces-locales.txt": 0o644, "courrier-marques-local.json": 0o644, "doh-ip.txt": 0o644,
                  "mail-domaine-interne.map": 0o640, "qos.json": 0o600}
GROUPES_NOUVEAUX = {"mail-domaine-interne.map": "_rspamd",
                    "postes/decisions.json": "ianpf-postes"}   # V-B9 : lu par le récepteur des postes (groupe)


def mode_nouveau(rel):
    if rel.startswith("regles/") and rel.endswith(".rules"):
        return 0o644
    if rel.startswith("switchs/"):
        return 0o600
    return MODES_NOUVEAUX.get(rel, 0o640)   # 0640 : groupe du dossier (ianpf-ui, setgid), jamais les autres comptes


def _gid_nouveau(rel):
    try:
        import grp
        return grp.getgrnam(GROUPES_NOUVEAUX[rel]).gr_gid
    except (ImportError, KeyError):
        return None


def _ecrire_partiel(p, donnees, mode, droits_archive=False, rel=None):
    """Écrit p + « .partiel » (jamais à travers un lien) ; un fichier qui existe garde propriétaire, groupe, droits."""
    tmp = p + ".partiel"
    # PF-B7 (revue du 17/12, restauration) : un fichier NOUVEAU venu d'une sauvegarde reçoit les droits de
    # l'installation (mode_nouveau), jamais ceux de l'archive (ni exécution, ni écriture du groupe ou des autres) ;
    # seule la copie d'avant (prise sur CE pare-feu) remet ses propres droits (retour arrière)
    m = ((mode & 0o755) | 0o600) if droits_archive else (mode_nouveau(rel) if rel else 0o600)
    # Passage 8 (09/12) : la restauration recréait chaque fichier en root:root, avec les droits de l'ARCHIVE
    # (mail-domaine-interne.map perdait le groupe _rspamd : Rspamd « Permission denied »). Un fichier qui existe
    # garde son propriétaire, son groupe et ses droits (ceux posés par l'installation) ; seul le contenu change.
    try:
        avant = os.lstat(p)
        garde = stat.S_ISREG(avant.st_mode)
    except FileNotFoundError:
        garde = False
    if garde:
        m = stat.S_IMODE(avant.st_mode) & 0o777
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), m)
    with os.fdopen(fd, "wb") as f:
        if garde and hasattr(os, "fchown"):
            try:
                os.fchown(f.fileno(), avant.st_uid, avant.st_gid)
            except PermissionError:   # service sans CAP_CHOWN : reparer_droits (ianpf-action) remet le groupe
                pass
        elif not droits_archive and rel and hasattr(os, "fchown") and _gid_nouveau(rel) is not None:
            try:   # ex. domaine interne du courrier : groupe _rspamd dès sa création (comme install.sh)
                os.fchown(f.fileno(), -1, _gid_nouveau(rel))
            except PermissionError:
                pass
        f.write(donnees)
        f.flush()
        os.fsync(f.fileno())
        if hasattr(os, "fchmod"):
            os.fchmod(f.fileno(), m)
    return tmp


def retablir_avant(nouveaux):
    """B6 : remet /etc/ianpf comme avant la restauration (copie avant-restauration.tar.gz) et retire les fichiers
    que la restauration avait ajoutés. Vrai si tout a été remis."""
    ok = True
    try:
        with tarfile.open(AVANT_RESTAURATION, mode="r:gz") as t:
            for m in t:
                if not m.isreg() or m.name.startswith("/") or \
                        any(x in ("", ".", "..") or not RE_PARTIE.fullmatch(x) for x in m.name.split("/")):
                    continue
                p = os.path.join(ETC, *m.name.split("/"))
                try:
                    os.replace(_ecrire_partiel(p, t.extractfile(m).read(), m.mode, droits_archive=True), p)
                except OSError:
                    ok = False
    except (tarfile.TarError, OSError, EOFError):
        return False
    for rel in nouveaux:
        try:
            os.remove(os.path.join(ETC, *rel.split("/")))
        except FileNotFoundError:
            pass
        except OSError:
            ok = False
    return ok


def appliquer_archive(entrees, ignores=()):
    """Rend /etc/ianpf identique à l'archive (sauf tls*/ : certificats et clés de CETTE box gardés, et sauf les
    exclusions ; suppressions limitées à SUPPRIMABLES). Une copie de l'état d'avant est gardée (DOSSIER_RESTAURATION).
    B6 (revue du 17/12) : tout est d'abord écrit en « .partiel » (rien ne change si une écriture échoue), puis
    renommé ; une erreur pendant les renommages remet la copie d'avant. Échec : ErreurPortail « echec_retabli »
    (configuration d'avant en place) ou « echec_non_retabli »."""
    os.makedirs(os.path.dirname(AVANT_RESTAURATION), mode=0o700, exist_ok=True)
    fd = os.open(AVANT_RESTAURATION + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(archive_conf_sans_borne())
    os.replace(AVANT_RESTAURATION + ".tmp", AVANT_RESTAURATION)
    racine = os.path.realpath(ETC)
    plan = []
    for rel, (donnees, mode) in sorted(entrees.items()):
        if rel.startswith(TLS_GARDES) or exclu(rel):   # jamais d'accès ni de clé repris d'une sauvegarde
            continue
        # PF-H1 : défense en profondeur ; W-H1 (vérification de 732d921) : avec les noms GARDÉS (sinon un switch à
        # secrets par fichier rendait toute restauration impossible sur une box réinstallée)
        if rel != "ianpf.conf" and raison_non_restaurable(rel, donnees, set(entrees)):
            raise ErreurPortail("archive_invalide")
        p = os.path.join(ETC, *rel.split("/"))
        reel = os.path.realpath(os.path.dirname(p))   # contrôlé AVANT de créer : un lien ne fait jamais sortir de /etc/ianpf
        if reel != racine and not reel.startswith(racine + os.sep):
            raise ErreurPortail("chemin_interdit")
        if os.path.isdir(p) or os.path.islink(p):   # fichier nommé comme un dossier existant, ou lien : refusé d'emblée
            raise ErreurPortail("archive_invalide")
        plan.append((rel, p, donnees, mode))
    ecartes = set(ecartes_locaux())   # X-M1 : un fichier local écarté de la sauvegarde n'est jamais supprimé
    a_supprimer = [r for r in fichiers_conf() if r not in entrees and r not in ignores and not r.startswith(TLS_GARDES)
                   and supprimable(r) and r not in ecartes]
    partiels, faits = [], []
    try:
        for rel, p, donnees, mode in plan:            # 1. tout en « .partiel » : /etc/ianpf encore intact
            nouveau_dossier = not os.path.isdir(os.path.dirname(p))
            os.makedirs(os.path.dirname(p), mode=0o750, exist_ok=True)
            if nouveau_dossier and rel.startswith("postes/") and _gid_nouveau("postes/decisions.json") is not None \
                    and hasattr(os, "chown"):
                try:   # V-B9 : dossier des postes recréé = groupe du récepteur (comme reparer_droits)
                    os.chown(os.path.dirname(p), -1, _gid_nouveau("postes/decisions.json"))
                except PermissionError:
                    pass
            partiels.append((rel, p, _ecrire_partiel(p, donnees, mode, rel=rel)))
        for rel, p, tmp in partiels:                  # 2. renommages
            existait = os.path.lexists(p)
            os.replace(tmp, p)
            faits.append((rel, existait))
        for rel in a_supprimer:                       # 3. suppressions (liste fermée)
            os.remove(os.path.join(ETC, *rel.split("/")))
            faits.append((rel, True))
    except (OSError, ValueError) as e:
        for _, _, tmp in partiels:
            try:
                os.remove(tmp)
            except OSError:
                pass
        retabli = retablir_avant([r for r, existait in faits if not existait]) if faits else True
        print("restauration interrompue :", type(e).__name__, file=sys.stderr, flush=True)
        raise ErreurPortail("echec_retabli" if retabli else "echec_non_retabli")
    # Y-B3 : règles locales gardées mais refusées par le contrôle : retirées (sécurité : une règle qui désactive
    # l'inspection ne reste pas en service après la restauration)
    neutralisees = 0
    del REGLES_NON_JUGEES[:]
    for rel in sorted(ecartes):
        try:
            neutralisees += neutraliser_regles_locales(rel)
        except (OSError, ValueError):
            pass
    return neutralisees


def archive_conf_sans_borne():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for rel in fichiers_conf():
            t.add(os.path.join(ETC, rel), arcname=rel, recursive=False)
    return buf.getvalue()


# ------------------------------------------------------------------ opérations
def relier(licence, url):
    licence = str(licence or "").strip().upper()
    url = url_permise(url)
    if not RE_LICENCE.fullmatch(licence):
        raise ErreurPortail("licence_invalide")
    if not url:
        raise ErreurPortail("adresse")
    if conf_portail():
        raise ErreurPortail("deja_relie")
    # H1 (revue du 17/12) : la liaison porte l'identifiant d'installation (le même que /abonnement/v1/activation) ;
    # le portail refuse (409 licence_deja_activee) une licence attachée à une autre installation ou reliée ailleurs
    import ianpf_abonnement
    try:
        inst = ianpf_abonnement.installation(creer=True)
    except OSError:
        raise ErreurPortail("installation_impossible")
    try:
        rep = appeler(url, "/api/v1/liaison", {"protocole": PROTOCOLE, "licence": licence, "installation": inst,
                                               "version": version()})
    except ErreurPortail as e:
        if e.detail == "licence_deja_activee":
            raise ErreurPortail("licence_deja_activee", detail=e.detail)
        raise
    site, jeton, region = rep.get("site"), rep.get("jeton"), rep.get("region")
    if not (isinstance(site, str) and RE_SITE.fullmatch(site) and isinstance(jeton, str) and RE_JETON.fullmatch(jeton)):
        raise ErreurPortail("reponse_invalide")
    if region != "ue":        # déclaration contractuelle du portail : hébergement dans l'UE
        raise ErreurPortail("hors_ue")
    code = nouveau_code()
    sel = secrets.token_bytes(16)
    cle = deriver(code, sel)
    ecrire_json(CONF_PORTAIL, {"url": url, "licence": licence, "site": site, "jeton": jeton,
                               "sel": base64.b64encode(sel).decode(), "cle_sauvegarde": base64.b64encode(cle).decode(),
                               "lie_le": time.strftime("%Y-%m-%d %H:%M:%S")}, 0o600)
    etat = {"statut": "relie", "lie_le": time.strftime("%Y-%m-%d %H:%M:%S"),
            "options": {k: False for k in OPTIONS}, "alertes_depuis": time.time()}
    lire_reponse(rep, etat, REPONSE_ATTENDUE | {"site", "jeton", "region"})
    etat["statut"] = statut_licence(etat)
    ecrire_etat(etat)
    try:
        C.ecrire_conf("PORTAIL_URL", url)
    except (OSError, ValueError):
        pass
    evenement("info", "msg.portail_relie", site=site)
    systemctl("start", "ianpf-portail.service")
    return code


UNITES_APPLICATION = ("ianpf-portail-sans-reseau.service", "ianpf-assistance-operation-reappliquer.service")


def delier():
    conf = lire_json(CONF_PORTAIL, {})
    if conf_portail():
        try:   # politesse : le portail est prévenu ; son absence n'empêche rien
            appeler(conf["url"], "/api/v1/deliaison", {"protocole": PROTOCOLE, "site": conf["site"]}, conf["jeton"])
        except Exception:   # M2 (17/12) : AUCUNE réponse du portail ne peut empêcher l'effacement local
            pass
    # W-B4 (vérification de 732d921, 17/12) : une restauration en cours d'application (unité sans réseau) ou une
    # réapplication par l'assistance garde sa copie d'avant (seul retour possible si elle échoue)
    application = any(systemctl("is-active", "--quiet", u) == 0 for u in UNITES_APPLICATION)
    for p in (CONF_PORTAIL, CONF_PORTAIL + ".tmp", CODE_A_MONTRER, DEMANDE, ACCORDS, PROPOSITION, RESUME_RESTAURATION) \
            + (() if application else (AVANT_RESTAURATION,)):
        effacer(p)
    try:   # B8 (17/12) : l'adresse du portail est oubliée avec la liaison
        if C.lire_conf().get("PORTAIL_URL"):
            C.ecrire_conf("PORTAIL_URL", "")
    except (OSError, ValueError):
        pass
    ecrire_etat({"statut": "non_relie", "delie_le": time.strftime("%Y-%m-%d %H:%M:%S")})
    evenement("info", "msg.portail_delie")
    systemctl("stop", "ianpf-portail.service")


def sauvegarder(conf, etat):
    etat["sauvegarde_essai"] = time.time()
    omis = []
    # X-B8 (vérification de 1c4adb8, 17/12) : archive construite SOUS le verrou (locale et rapide) : jamais pendant
    # qu'une unité « appliquer-restauration » réécrit /etc/ianpf (archive mêlant ancien et nouveau)
    with Verrou():
        clair = archive_conf(omis)
    etat["non_sauvegardes"] = sorted(omis)[:50]      # W-B9 : dit dans la page (noms seulement)
    quand = int(time.time())
    blob = chiffrer(base64.b64decode(conf["cle_sauvegarde"]), base64.b64decode(conf["sel"]), clair, quand)
    rep = appeler(conf["url"], "/api/v1/sauvegarde", jeton=conf["jeton"], methode="PUT", octets=blob)
    lire_reponse(rep, etat)
    # PF-M2 (revue du 17/12, restauration) : l'AVANT-DERNIÈRE sauvegarde envoyée (date, empreinte) est gardée : c'est la
    # seule qu'un repli annoncé par le portail peut servir
    if isinstance(etat.get("derniere_sauvegarde"), (int, float)) and isinstance(etat.get("sauvegarde_empreinte"), str):
        etat["sauvegarde_precedente"] = {"quand": int(etat["derniere_sauvegarde"]), "empreinte": etat["sauvegarde_empreinte"]}
    etat.update(derniere_sauvegarde=quand, sauvegarde_taille=len(blob),
                sauvegarde_empreinte=hashlib.sha256(clair).hexdigest()[:16])   # gardée sur la box seulement
    evenement("info", "msg.portail_sauvegarde")


def derniere_restauree():
    """Date (secondes) de la dernière sauvegarde APPLIQUÉE sur ce pare-feu, ou None (fichier hors de portée du service
    du portail, N4)."""
    q = lire_json(DERNIERE_RESTAUREE, {}).get("quand")
    return int(q) if isinstance(q, (int, float)) and not isinstance(q, bool) else None


def lire_resume():
    """Résumé de la sauvegarde ouverte (N4 : lu dans DOSSIER_RESTAURATION, jamais dans l'état du service du portail) ;
    {} s'il n'y en a pas ou s'il a expiré."""
    r = lire_json(RESUME_RESTAURATION, {})
    if not r or not isinstance(r.get("expire"), (int, float)) or r["expire"] < time.time():
        return {}
    return r


def purger_restauration(maintenant=None):
    """Sauvegarde ouverte et non confirmée : effacée au bout d'1 h (H2). Sans effet (OSError rattrapée) dans le service
    du portail, qui ne voit pas DOSSIER_RESTAURATION (N4). Code de récupération non consulté (1 h) et demande restée
    sur le disque (PF-B2 : 5 min) effacés aussi."""
    maintenant = time.time() if maintenant is None else maintenant
    try:
        if maintenant - os.path.getmtime(DEMANDE) > 300:
            effacer(DEMANDE)
    except OSError:
        pass
    for p in (PROPOSITION, RESUME_RESTAURATION, CODE_A_MONTRER):
        try:
            if maintenant - os.path.getmtime(p) > PROPOSITION_S:
                effacer(p)
        except OSError:
            pass


def dechiffrer_cle_locale(conf, blob):
    """PF-H2 : sauvegarde de CE pare-feu déchiffrée avec la clé gardée localement (assistance) ; (clair, date)."""
    if len(blob) < 8 + 16 + 8 + 12 + 16 or blob[:8] != MAGIC or blob[8:24] != base64.b64decode(conf["sel"]):
        raise ErreurPortail("sauvegarde_illisible")
    entete, nonce = blob[:32], blob[32:44]
    try:
        clair = aesgcm(base64.b64decode(conf["cle_sauvegarde"])).decrypt(nonce, blob[44:], entete)
    except ErreurPortail:
        raise
    except Exception:
        raise ErreurPortail("sauvegarde_illisible")
    return clair, struct.unpack(">Q", blob[24:32])[0]


def restaurer(code, cle_locale=False, origine="administrateur"):
    """1er temps (H2, M5) : télécharge, déchiffre, vérifie et RÉSUME la sauvegarde ; rien n'est appliqué. La sauvegarde
    ouverte attend la confirmation de l'administrateur (appliquer_restauration) 1 h au plus.
    PF-H2 : cle_locale=True (« réappliquer la configuration » de l'assistance) : clé gardée sur CE pare-feu au lieu du
    code ; même chemin ensuite (résumé, deux temps, filtres), l'application reste le geste de l'administrateur."""
    conf = conf_portail()
    if not conf:
        raise ErreurPortail("non_relie")
    if not cle_locale and not normaliser_code(code):
        raise ErreurPortail("code_faux")
    if not sauvegarde_proposee(lire_etat()):
        raise ErreurPortail("option_non_incluse")
    effacer(PROPOSITION)
    effacer(RESUME_RESTAURATION)
    entetes = {}
    blob = appeler(conf["url"], "/api/v1/sauvegarde", jeton=conf["jeton"], methode="GET", brut=True, entetes=entetes)
    # B8 (vérification du 17/12) : la dernière sauvegarde est abîmée sur le portail, qui sert la précédente
    repli = entetes.get("x-ianpf-repli", "").strip() == "1"
    clair, quand = dechiffrer_cle_locale(conf, blob) if cle_locale else dechiffrer(code, blob)
    empreinte = hashlib.sha256(clair).hexdigest()
    etat = lire_etat()
    # anti-rejeu : jamais une sauvegarde plus ancienne que la dernière envoyée par CETTE box ; exception (B8) : la
    # sauvegarde de repli annoncée par le portail, si elle est plus récente que la dernière restaurée ici
    derniere = etat.get("derniere_sauvegarde")
    if isinstance(derniere, (int, float)) and quand + 60 < int(derniere):
        if not repli:
            raise ErreurPortail("sauvegarde_ancienne")
        restauree = derniere_restauree()
        if restauree is not None and quand <= restauree:
            raise ErreurPortail("sauvegarde_ancienne_repli")
        # PF-M2 (revue du 17/12, restauration) : le repli ne sert QUE l'avant-dernière sauvegarde envoyée par ce
        # pare-feu (date ET empreinte), jamais une plus ancienne ; il exige la confirmation renforcée (voir plus bas)
        prec = etat.get("sauvegarde_precedente")
        # V-B4 (vérification de 937cc39, 17/12) : SANS référence (box tout juste mise à jour, état effacé), le repli est
        # REFUSÉ (avant : toute sauvegarde authentique plus ancienne passait). La référence reste dans l'état : elle est
        # écrite à chaque sauvegarde, y compris par le service du portail (qui détient la clé des sauvegardes) ; la
        # ranger dans le dossier root n'ôterait rien à un service compromis, la confirmation renforcée reste exigée.
        if not (isinstance(prec, dict) and prec.get("quand") == quand and prec.get("empreinte") == empreinte[:16]):
            raise ErreurPortail("sauvegarde_ancienne_repli")
    if quand > time.time() + 86400:
        raise ErreurPortail("sauvegarde_illisible")
    entrees, infos = preparer_entrees(clair)
    ajoutes, changes, supprimes = resume(entrees, infos["ignores"])
    conf_aj, conf_ch, conf_re = difference_conf(entrees["ianpf.conf"][0], lire_fichier("ianpf.conf") or b"")
    # sur le MÊME pare-feu : la sauvegarde servie doit être la dernière envoyée par lui (sinon : déposée par un autre
    # détenteur de l'ancienne liaison, ou choisie par le portail)
    derniere_empreinte = etat.get("sauvegarde_empreinte")
    autre = isinstance(derniere_empreinte, str) and bool(derniere_empreinte) and derniere_empreinte != empreinte[:16]
    maintenant = time.time()
    ancienne = maintenant - quand > ANCIENNE_S
    # PF-M2 : repli et « autre empreinte » traités comme une sauvegarde ancienne (confirmation renforcée) ; PF-B4 : la
    # décision est prise à l'ouverture et rangée dans la proposition (la page montre la seconde case selon CETTE valeur)
    renforcee = bool(ancienne or repli or autre)
    ecrire_json(PROPOSITION, {"t": maintenant, "quand": quand, "empreinte": empreinte, "renforcee": renforcee,
                              "origine": origine, "clair": base64.b64encode(clair).decode()}, 0o600)
    # N4 : le résumé est écrit à côté de la proposition (dossier root 0700), plus dans l'état du service du portail
    raisons_locales = {}
    r = {"date": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(quand)),
         "jours": max(0, int((maintenant - quand) // 86400)),
         "ancienne": ancienne, "renforcee": renforcee, "autre_empreinte": autre, "repli": repli,
         "ignores": infos["ignores"], "origine": origine,
         "ignores_raisons": infos.get("raisons_ignores", {}),   # Z-M2 : raison de chaque fichier écarté
         "ajoutes": ajoutes[:200], "changes": changes[:200], "supprimes": supprimes[:200],
         "nombres": [len(ajoutes), len(changes), len(supprimes)], "refusees": infos["refusees"],
         "inconnues": infos["inconnues"], "conf_ajoutees": conf_aj[:200], "conf_changees": conf_ch[:200],
         "conf_retirees": conf_re[:200], "empreinte": empreinte[:16], "expire": maintenant + PROPOSITION_S,
         # V-M3 : réglages propres à ce pare-feu gardés alors que la sauvegarde en portait une autre valeur
         "gardees": infos.get("gardees", []),
         # X-M1 : fichiers de CE pare-feu absents de la sauvegarde parce qu'écartés (non sauvegardables) : GARDÉS
         "locaux_gardes": sorted(x for x in ecartes_locaux(raisons=raisons_locales) if x not in entrees)[:200],
         # Y-B3 : POURQUOI chacun est gardé (raison du contrôle), dit dans la page avec « à vérifier »
         "locaux_raisons": {k: v for k, v in raisons_locales.items() if k not in entrees},
         # V-B1 : nombre de règles d'inspection locales avant / après
         "regles": [compter_regles({r: lire_fichier(r) or b"" for r in fichiers_conf() if r.startswith("regles/")}),
                    compter_regles({r: v[0] for r, v in entrees.items() if r.startswith("regles/")})],
         # V-B3 : ce qu'aucune sauvegarde ne contient (à refaire à la main après une réinstallation)
         "a_refaire": list(A_REFAIRE)}
    ecrire_json(RESUME_RESTAURATION, r, 0o600)
    if etat.pop("restauration", None) is not None:   # résumé d'une version précédente (dans l'état) : retiré
        ecrire_etat(etat)
    evenement("info", "msg.portail_restauration_prete", date=r["date"])


def abandonner_restauration():
    effacer(PROPOSITION)
    effacer(RESUME_RESTAURATION)
    etat = lire_etat()
    if etat.pop("restauration", None) is not None:
        ecrire_etat(etat)


def appliquer_restauration(confirmer_ancienne=False, empreinte=None):
    """2e temps : applique la sauvegarde ouverte et MONTRÉE (même empreinte), après confirmation ; une sauvegarde de
    plus de 30 jours exige la confirmation renforcée. ianpf.conf filtré, réglages propres à la box gardés (M6).
    PF-M3 : empreinte = les 16 caractères du résumé AFFICHÉ (formulaire) ; autre proposition = refus
    « restauration_changee » (None : ligne de commande root, sans page)."""
    p = lire_json(PROPOSITION, {})
    # PF-B4 : âge borné des DEUX côtés (une horloge reculée ne prolonge plus la proposition ; 5 min de tolérance)
    if not p or not isinstance(p.get("t"), (int, float)) or not -300 <= time.time() - p["t"] <= PROPOSITION_S \
            or not isinstance(p.get("quand"), int) or not isinstance(p.get("clair"), str):
        abandonner_restauration()
        raise ErreurPortail("restauration_expiree")
    try:
        clair = base64.b64decode(p["clair"], validate=True)
    except ValueError:
        clair = b""
    if not clair or hashlib.sha256(clair).hexdigest() != p.get("empreinte"):
        abandonner_restauration()
        raise ErreurPortail("restauration_expiree")
    if empreinte is not None and not (isinstance(empreinte, str) and len(empreinte) == 16
                                      and empreinte == str(p.get("empreinte", ""))[:16]):
        raise ErreurPortail("restauration_changee")   # la proposition reste : la page montre CELLE-CI
    renforcee = p["renforcee"] if isinstance(p.get("renforcee"), bool) else time.time() - p["quand"] > ANCIENNE_S
    if renforcee and not confirmer_ancienne:
        raise ErreurPortail("confirmation_renforcee")   # la proposition reste : l'administrateur peut cocher
    entrees, infos = preparer_entrees(clair)
    abandonner_restauration()
    neutralisees = appliquer_archive(entrees, infos["ignores"])
    if neutralisees:   # Y-B3 : dit au journal (et donc dans l'interface)
        evenement("important", "msg.portail_regles_neutralisees", n=neutralisees)
    if REGLES_NON_JUGEES:   # Z-B6 : fichiers de règles locales impossibles à juger : rien retiré, dit au journal
        evenement("important", "msg.portail_regles_non_jugees", fichiers=", ".join(sorted(set(REGLES_NON_JUGEES))))
    try:   # B8 : date de la dernière sauvegarde appliquée ici (repli plus ancien refusé ensuite)
        ecrire_json(DERNIERE_RESTAUREE, {"quand": p["quand"], "t": int(time.time())}, 0o600)
    except OSError:
        pass
    evenement("important", "msg.portail_restauree")
    for s in ("ianpf-pare-feu.service", "ianpf-agent.service"):
        systemctl("restart", s)
    lancer_adapter()   # M6 : adaptation du système comme après une mise à jour


def alertes(conf, etat):
    maintenant = time.time()
    depuis = max(float(etat.get("alertes_depuis", maintenant)), maintenant - 3600)
    hist = [t for t in etat.get("alertes_envoyees", []) if isinstance(t, (int, float)) and t > maintenant - 3600]
    for e in C.lire_evenements(500, depuis):
        if e.get("gravite") != "critique" or not RE_TYPE.fullmatch(str(e.get("type", ""))) or e.get("type") == "portail":
            depuis = max(depuis, float(e.get("ts", depuis)))
            continue
        if len(hist) >= ALERTES_MAX_H:
            break
        try:
            appeler(conf["url"], "/api/v1/alerte", {"protocole": PROTOCOLE, "site": conf["site"], "type": e["type"],
                                                    "heure": heure_utc(e.get("ts")), "gravite": "critique"}, conf["jeton"])
        except ErreurPortail as x:
            if x.code == "refuse":   # M2 (17/12) : alerte refusée (401/403) = abandonnée, jamais renvoyée en boucle
                hist.append(maintenant)
                etat["alertes_depuis"] = max(depuis, float(e.get("ts", depuis)))
                etat["alertes_envoyees"] = hist
            raise
        hist.append(maintenant)
        depuis = max(depuis, float(e.get("ts", depuis)))
    etat["alertes_depuis"] = depuis
    etat["alertes_envoyees"] = hist


def comparer(a, b):
    try:
        r = subprocess.run([MAJ_BIN, "comparer", a, b], capture_output=True, text=True, timeout=20)
        return r.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def sources_maj_disponibles(conf=None):
    """Le code des mises à jour vient des sources publiques (GitHub Releases, Codeberg) ou d'un miroir
    (MAJ_URL, MAJ_MIROIRS) — jamais du portail. Faux seulement si tout a été coupé exprès."""
    c = conf if conf is not None else C.lire_conf()
    if c.get("MAJ_SOURCES_PUBLIQUES", "oui") != "non":
        return True
    return any(u.startswith("https://") for u in [c.get("MAJ_URL", "")] + c.get("MAJ_MIROIRS", "").split())


def proposer_maj(etat):
    """Seule « commande » possible du portail : vérifier une mise à jour signée d'un numéro donné."""
    v = etat.get("annonce", "")
    if not (options_actives(etat)["maj_auto"] and RE_VERSION.fullmatch(v or "") and etat.get("statut") == "relie"):
        return
    if comparer(v, version()) != ">":
        return
    maj = etat.get("maj", {})
    if maj.get("version") == v and time.time() - maj.get("t", 0) < 6 * 3600:
        return
    if not sources_maj_disponibles():
        etat["maj"] = {"version": v, "t": time.time(), "resultat": "maj_url_absent"}
        return
    try:   # demande déposée (fichier root 0600) ; ianpf-maj-auto.path la prend (audit interne ROO-2)
        ecrire_json(DEMANDE_MAJ, {"version": v, "t": time.time()}, 0o600)
        res = "lancee"
    except OSError:
        res = "occupee"
    etat["maj"] = {"version": v, "t": time.time(), "resultat": res}


def lire_demande_maj():
    """Relit PUIS efface la demande déposée par le service du portail : fichier ordinaire seulement, jamais à
    travers un lien ni bloqué par un tube, taille bornée. Renvoie la version demandée ou ""."""
    try:
        fd = os.open(DEMANDE_MAJ, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        try:   # 18/12 : illisible (lien, droits) = effacée quand même, sinon l'unité .path repart en boucle
            os.unlink(DEMANDE_MAJ)
        except OSError:
            pass
        return ""
    try:
        st = os.fstat(fd)
        brut = os.read(fd, 4097) if stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() else b""
    finally:
        os.close(fd)
        try:
            os.unlink(DEMANDE_MAJ)   # effacée d'abord : l'unité .path ne repart jamais en boucle
        except OSError:
            pass
    try:
        d = json.loads(brut.decode("utf-8")) if 0 < len(brut) <= 4096 else {}
    except (ValueError, UnicodeDecodeError):
        d = {}
    v, t = d.get("version"), d.get("t")
    if not (isinstance(v, str) and RE_VERSION.fullmatch(v) and isinstance(t, (int, float))
            and abs(time.time() - t) <= DEMANDE_MAJ_S):
        return ""
    return v


def maj_auto_demande():
    """Lancé par ianpf-maj-auto.service (root, hors bac à sable du portail) : revalide la demande contre l'état
    (option « mise à jour automatique » encore active, box reliée, version annoncée, plus récente que celle en
    service), puis lance l'opération dans l'unité ianpf-maj-operation, comme le faisait le service du portail."""
    v = lire_demande_maj()
    etat = lire_etat()
    if not v or not conf_portail() or etat.get("statut") != "relie" or not options_actives(etat)["maj_auto"] \
            or etat.get("annonce") != v or comparer(v, version()) != ">":
        return 1
    try:
        return subprocess.run(["systemd-run", "--quiet", "--collect", "--unit=ianpf-maj-operation",
                               "--description=IA-N Pare-feu - mise a jour automatique (portail)",
                               sys.executable, "-I", os.path.abspath(__file__), "maj-auto", v],
                              capture_output=True, timeout=30).returncode
    except (OSError, subprocess.TimeoutExpired):
        return 99


def lancer_adapter():
    """Après une restauration appliquée (unité root lancée par le service d'actions, JAMAIS par le service du portail) :
    ianpf-adapter dans une unité à part, hors du bac à sable de la restauration (il recharge AppArmor)."""
    if os.environ.get("IANPF_PORTAIL_SANS_SYSTEMCTL") or not os.path.isfile(ADAPTER):
        return
    try:
        subprocess.run(["systemd-run", "--quiet", "--collect", "--unit=ianpf-adapter-restauration",
                        "--description=IA-N Pare-feu - adaptation apres restauration", ADAPTER, "restauration"],
                       capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        pass


def maj_auto(v):
    if not RE_VERSION.fullmatch(v or ""):
        return 2
    r = subprocess.run([MAJ_BIN, "telecharger", v], capture_output=True, text=True, timeout=1200)
    if r.returncode != 0:
        evenement("info", "msg.portail_maj", version=v, resultat="telechargement_refuse")
        return 1
    a = os.path.join(DEPOT, f"ianpf-{v}.tar.gz")
    r = subprocess.run([MAJ_BIN, "installer", a, a + ".sig"], capture_output=True, text=True, timeout=1200)
    res = {0: "installee", 3: "retour_automatique"}.get(r.returncode, "refusee")
    if r.returncode == 0:
        # audit interne MAJ-4 : la version en service doit être EXACTEMENT celle annoncée par le portail
        try:
            en_place = os.path.basename(os.readlink("/opt/ianpf").rstrip("/"))
        except OSError:
            en_place = ""
        if en_place != v:
            res = "version_inattendue"
    evenement("info", "msg.portail_maj", version=v, resultat=res)
    return r.returncode


def verifier_maj():
    """Mise à jour gratuite à la main : téléchargement + vérification de signature, sans installation."""
    try:
        r = subprocess.run([MAJ_BIN, "telecharger"], capture_output=True, text=True, timeout=1200)
        rc, sortie = r.returncode, (r.stdout + r.stderr).strip().splitlines()
    except (OSError, subprocess.TimeoutExpired):
        rc, sortie = 99, ["ianpf-maj injoignable"]
    ligne = re.sub(r"[^\w .:/()=+-]", "", sortie[-1] if sortie else "")[:300]
    ecrire_json(VERIFICATION, {"quand": time.strftime("%Y-%m-%d %H:%M:%S"), "rc": rc, "sortie": ligne}, 0o640)
    return rc


def cycle(forcer=False):
    """W-B5 (vérification de 732d921, 17/12) : le verrou n'est tenu QUE pour lire et écrire l'état (jamais pendant les
    appels au portail, qui pouvaient dépasser les 120 s d'attente des opérations : « occupe » à tort, demande perdue).
    À l'écriture, seules les clés changées par le cycle sont reportées sur l'état RELU (une opération terminée entre-
    temps garde son résultat) ; rien n'est écrit si la box a été déliée pendant le cycle."""
    with Verrou():
        conf = conf_portail()
        etat = lire_etat()
        maintenant = time.time()
        try:   # le code non consulté ne reste pas sur le disque
            if maintenant - os.path.getmtime(CODE_A_MONTRER) > CODE_A_MONTRER_S:
                effacer(CODE_A_MONTRER)
        except OSError:
            pass
        # sauvegarde ouverte et non confirmée : effacée au bout d'1 h (H2) ; N4 : hors de portée du service du
        # portail, elle est purgée par les unités d'opération et par le service d'actions (lecture du résumé)
        purger_restauration(maintenant)
        if etat.pop("restauration", None) is not None:   # résumé d'une version précédente : retiré de l'état
            ecrire_etat(etat)
        if not conf:
            return None   # non relié : aucune connexion, jamais
    avant = json.loads(json.dumps(etat, default=str))
    # M2 (revue du 17/12) : l'état est TOUJOURS écrit (essai, prochaine échéance, temporisation), quelle que soit
    # l'exception ; avant, une réponse coupée faisait recommencer le rapport toutes les 30 s, sans limite
    try:
        _cycle_relie(conf, etat, maintenant, forcer)
    finally:
        with Verrou():
            if conf_portail():
                cur = lire_etat()
                for k in set(avant) | set(etat):
                    if k == "operation":
                        continue
                    if k not in etat:
                        cur.pop(k, None)
                    elif avant.get(k, None) != json.loads(json.dumps(etat[k], default=str)) or k not in avant:
                        cur[k] = etat[k]
                ecrire_etat(cur)
                etat = cur
    return etat


def _cycle_relie(conf, etat, maintenant, forcer):
    etat.setdefault("alertes_depuis", maintenant)
    intervalle = RAPPORT_EXPIRE_S if etat.get("statut") == "expire" else RAPPORT_S
    prochain = etat.get("prochain_rapport", etat.get("rapport_essai", 0) + intervalle)
    if forcer or maintenant >= prochain:
        etat["rapport_essai"] = maintenant
        try:
            r = rapport()
            rep = appeler(conf["url"], "/api/v1/rapport", {"site": conf["site"], **r}, conf["jeton"])
            etat.update(envoye=r, dernier_rapport=maintenant, erreur="", echecs=0, pause_jusqu=0)
            lire_reponse(rep, etat)
            ancien = etat.get("statut")
            etat["statut"] = statut_licence(etat)
            if etat["statut"] == "expire" and ancien != "expire":
                evenement("info", "msg.portail_expire")
            intervalle = RAPPORT_EXPIRE_S if etat["statut"] == "expire" else RAPPORT_S
            etat["prochain_rapport"] = maintenant + avec_gigue(intervalle)
            proposer_maj(etat)
        except ErreurPortail as e:
            etat["erreur"] = e.code
            if e.code == "refuse":
                if etat.get("statut") != "expire":
                    evenement("info", "msg.portail_expire")
                etat["statut"] = "expire"
                etat["prochain_rapport"] = maintenant + avec_gigue(RAPPORT_EXPIRE_S)
            else:   # injoignable, lent, 500, 429… : mode dégradé, on revient plus tard
                pause_apres_echec(etat, e)
                etat["prochain_rapport"] = etat["pause_jusqu"]
        except Exception as e:   # M2 : toute autre exception passe aussi par la temporisation d'échec
            etat["erreur"] = "inattendue"
            print("rapport portail :", type(e).__name__, file=sys.stderr, flush=True)
            pause_apres_echec(etat, e)
            etat["prochain_rapport"] = etat["pause_jusqu"]
    try:   # ABO : « etat » de l'abonnement une fois par jour (contrat § 4), si l'administrateur l'a déjà utilisé
        import ianpf_abonnement
        ianpf_abonnement.etat_quotidien()
    except Exception as e:   # jamais bloquant pour le connecteur
        print("abonnement :", type(e).__name__, file=sys.stderr, flush=True)
    opts = options_actives(etat) if etat.get("statut") == "relie" else {}
    etat["options"] = opts
    # portail en panne : alertes et sauvegarde ATTENDENT (file bornée), elles ne martèlent pas le portail
    en_pause = time.time() < etat.get("pause_jusqu", 0)
    if not opts.get("alertes"):
        etat["alertes_depuis"] = maintenant
    elif not en_pause and maintenant >= etat.get("alertes_pause_jusqu", 0):
        try:
            alertes(conf, etat)
        except Exception as e:
            _echec_envoi(etat, e, maintenant, alerte=True)
    en_pause = time.time() < etat.get("pause_jusqu", 0)
    if opts.get("sauvegarde") and not en_pause \
            and maintenant - etat.get("derniere_sauvegarde", 0) >= SAUVEGARDE_S \
            and maintenant - etat.get("sauvegarde_essai", 0) >= 3600:
        try:
            sauvegarder(conf, etat)
        except Exception as e:
            _echec_envoi(etat, e, maintenant)


def _echec_envoi(etat, e, maintenant, alerte=False):
    """M2 : échec d'une alerte ou d'une sauvegarde. Refus (401/403) d'une alerte : plus d'alerte avant 6 h ; refus d'une
    sauvegarde : nouvel essai dans 1 h (sauvegarde_essai) ; toute autre erreur : temporisation d'échec."""
    if isinstance(e, ErreurPortail):
        etat["erreur"] = e.code
        if e.code == "refuse":
            if alerte:
                etat["alertes_pause_jusqu"] = maintenant + avec_gigue(RAPPORT_EXPIRE_S)
            return
    else:
        etat["erreur"] = "inattendue"
        print("envoi portail :", type(e).__name__, file=sys.stderr, flush=True)
    pause_apres_echec(etat, e)


def demon():
    deja_dit = {}   # journal non inondé : une même erreur inattendue au plus une fois par heure
    while True:
        try:
            if cycle() is None and not conf_portail():
                return 0   # plus relié : le service s'arrête de lui-même
        except Exception as e:   # rien ne doit faire tomber le service en boucle
            nom = type(e).__name__
            if time.time() - deja_dit.get(nom, 0) >= 3600:
                deja_dit[nom] = time.time()
                print("cycle portail :", nom, file=sys.stderr, flush=True)
        time.sleep(30)


# ------------------------------------------------------------------ commande
def lire_demande(action):
    d = lire_json(DEMANDE, {})
    effacer(DEMANDE)
    if d.get("action") != action or not isinstance(d.get("t"), (int, float)) or abs(time.time() - d["t"]) > 300:
        raise ErreurPortail("demande_invalide")
    return d


def resultat(quoi, res):
    with Verrou():   # X-B8 : lecture-écriture de l'état sous le verrou (une écriture n'en écrase plus une autre)
        e = lire_etat()
        e["operation"] = {"quoi": quoi, "resultat": res, "quand": time.strftime("%Y-%m-%d %H:%M:%S")}
        ecrire_etat(e)


def principal(argv):
    cmd = argv[1] if len(argv) > 1 else "demon"
    demande = "--demande" in argv
    if cmd != "demon":   # N4 : chaque opération purge la sauvegarde ouverte expirée (le démon ne la voit plus)
        purger_restauration()
    try:
        # W-B5 : opération marquée « en cours » dès le départ ; une unité tuée (RuntimeMaxSec) sans résultat est rendue
        # « interrompue » par le service d'actions (aucune unité active)
        if cmd in ("relier", "delier", "sauvegarder", "restaurer", "appliquer-restauration", "abandonner-restauration"):
            try:
                resultat("restaurer" if cmd.endswith("-restauration") else cmd, "en_cours")
            except OSError:
                pass
        if cmd == "demon":
            return demon()
        if cmd == "rapport":
            print(json.dumps(rapport(), ensure_ascii=False, indent=1))
            return 0
        if cmd == "cycle":
            e = cycle(forcer=True)
            print(json.dumps({"statut": "non_relie"} if e is None else
                             {k: e.get(k) for k in ("statut", "erreur", "options", "expire", "annonce", "ignorees", "maj")},
                             ensure_ascii=False))
            return 0
        if cmd == "relier":
            if demande:
                d = lire_demande("relier")
                licence, url = d.get("licence", ""), d.get("url", "")
            else:
                licence, url = sys.stdin.readline().strip(), sys.stdin.readline().strip()
            with Verrou():
                code = relier(licence, url)
                if demande:   # l'interface l'affiche une fois puis l'efface ; jamais dans le journal
                    # PF-H3 : dossier root masqué au service du portail, écriture atomique sans suivre de lien
                    ecrire_octets(CODE_A_MONTRER, code.encode("ascii"), 0o600)
                else:
                    print("CODE=" + code)
            resultat("relier", "ok")
            return 0
        if cmd == "delier":
            # V-B5 : le service est arrêté D'ABORD (un service compromis qui tiendrait le verrou ne bloque plus
            # « délier »), puis verrou pris si possible en 30 s, sinon « délier » se fait sans lui (effacements idempotents)
            systemctl("stop", "ianpf-portail.service")
            with Verrou(attente=30, continuer=True):
                delier()
            resultat("delier", "ok")
            return 0
        if cmd == "sauvegarder":
            with Verrou():
                conf = conf_portail()
                if not conf:
                    raise ErreurPortail("non_relie")
                etat = lire_etat()
                if not sauvegarde_proposee(etat):
                    raise ErreurPortail("option_non_incluse")
                try:
                    sauvegarder(conf, etat)
                finally:
                    ecrire_etat(etat)
            resultat("sauvegarder", "ok")
            return 0
        if cmd == "restaurer":   # 1er temps : ouvrir et résumer (rien n'est appliqué)
            code = lire_demande("restaurer").get("code", "") if demande else sys.stdin.readline().strip()
            with Verrou():
                restaurer(code)
            resultat("restaurer", "a_confirmer")
            if not demande:
                print(json.dumps(lire_resume(), ensure_ascii=False, indent=1))
            return 0
        if cmd == "appliquer-restauration":   # 2e temps : après confirmation de l'administrateur
            if demande:
                d = lire_demande("appliquer-restauration")
                ancienne, empreinte = d.get("ancienne") is True, d.get("empreinte")
                empreinte = empreinte if isinstance(empreinte, str) else ""   # PF-M3 : toujours exigée de l'interface
            else:
                ancienne, empreinte = "--ancienne" in argv, None
            with Verrou():
                appliquer_restauration(ancienne, empreinte)
            resultat("restaurer", "ok")
            return 0
        if cmd == "abandonner-restauration":
            with Verrou():
                abandonner_restauration()
            resultat("restaurer", "abandonnee")
            return 0
        if cmd == "dechiffrer" and len(argv) == 4:
            with open(argv[2], "rb") as f:
                blob = f.read(TAILLE_REPONSE + 1)
            clair = dechiffrer(sys.stdin.readline().strip(), blob)[0]
            fd = os.open(argv[3], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(clair)
            return 0
        if cmd == "maj-auto" and len(argv) == 3:
            return maj_auto(argv[2])
        if cmd == "maj-auto-demande":
            return maj_auto_demande()
        if cmd == "verifier-maj":
            return verifier_maj()
    except (ErreurPortail, OSError, ValueError) as e:   # B6 (17/12) : toute erreur laisse un résultat pour l'interface
        code = e.code if isinstance(e, ErreurPortail) else "echec_" + type(e).__name__.lower()[:30]
        print("REFUSÉ :", code, file=sys.stderr)
        # X-B8 : « abandonner-restauration » écrit aussi son résultat (avant : état « en cours » rendu « interrompue »)
        if cmd in ("relier", "delier", "sauvegarder", "restaurer", "appliquer-restauration", "abandonner-restauration"):
            quoi = "restaurer" if cmd.endswith("-restauration") else cmd
            try:
                resultat(quoi, code)
            except OSError:
                pass
            if quoi == "restaurer" and cmd != "abandonner-restauration":
                evenement("info", "msg.portail_restauration_refusee", raison=code)
        return 1
    print(__doc__ or "usage : voir l'en-tête du fichier", file=sys.stderr)
    return 2


if __name__ == "__main__":
    # P32F / AA-M1 (vérification de 9646e3b) : appel égaré hors root = sortie propre AVANT toute écriture
    sys.modules["ianpf_variables"].exiger_root("ianpf_portail.py")
    sys.exit(principal(sys.argv))
