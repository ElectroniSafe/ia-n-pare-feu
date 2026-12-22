#!/usr/bin/env python3
# IA-N Pare-feu — « Agent IA-N pour postes Windows », côté BOX (battement de cœur, Security Heartbeat libre).
#
# Deux processus, deux privilèges (même fichier) :
#   ianpf_postes.py recepteur    écoute HTTPS sur l'adresse de la box, port 8444 (POSTES_PORT).
#                                Utilisateur SANS droits « ianpf-postes », aucune capacité. Reçoit les
#                                battements, les valide champ par champ, les range dans DOSSIER/postes.json.
#                                Il ne peut NI isoler, NI écrire le journal de la box, NI lire la clé TLS
#                                autrement que par LoadCredential (copie fournie par systemd).
#   ianpf_postes.py surveillant  root, bac à sable systemd. Relit postes.json (donnée NON fiable, revalidée)
#                                et décide : poste « compromis » -> C.isoler (force forte) ; poste muet
#                                au-delà du délai, vu sain auparavant, sans « arrêt propre » ET toujours
#                                présent sur le réseau -> C.isoler ; libération (C.liberer, bouton existant)
#                                -> incidents acquittés. Il journalise les événements du récepteur.
#   ianpf_postes.py action '<json>'   (essai) ; en service, ianpf_action.py appelle action(p).
#
# Garde-fous du récepteur : TLS 1.2+ avec le certificat de la box (épinglé par l'agent à l'appairage),
# message de 16 Ko au plus, 32 connexions simultanées, débit borné par adresse, délais de 5 s,
# chemins et champs en liste fermée, AUCUNE commande exécutée : un message ne fait que décrire l'état
# d'un poste ; la réponse ne contient que des réglages (listes d'adresses, d'outils, d'empreintes).
#
# RGPD : nom de poste haché par l'agent (ou nom choisi par l'administrateur), aucune liste de fichiers ni
# de processus ; seul le NOM DU PROCESSUS FAUTIF d'un incident (ou d'un blocage « audit » des règles
# anti-rançon) est transmis. Journal des messages reçus : 50 derniers, page « Postes » (transparence).
# Licence : GPL-3.0-or-later
import base64, collections, hashlib, hmac, http.server, ipaddress, json, os, re, secrets, socket, ssl, stat, sys
import threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ianpf_commun as C

PROTOCOLE = 1
DOSSIER = os.environ.get("IANPF_POSTES_DOSSIER", "/var/lib/ianpf/postes")          # ianpf-postes
ETC_P = os.environ.get("IANPF_POSTES_ETC", "/etc/ianpf/postes")                     # root, lu par ianpf-postes
SURV = os.environ.get("IANPF_POSTES_SURV", "/var/lib/ianpf/postes-surveillant.json")  # root seul en écriture
# paire TLS PROPRE au récepteur (durcissement 07/12, bin/ianpf-certificats) : jamais celle de l'interface ;
# c'est l'empreinte de CE certificat que les postes épinglent (affichée à l'appairage, page Postes Windows)
CERT = os.environ.get("IANPF_POSTES_CERT", "/etc/ianpf/tls-postes/cert.pem")
CLE = os.environ.get("IANPF_POSTES_CLE", "")
POSTES = os.path.join(DOSSIER, "postes.json")
A_JOURNALISER = os.path.join(DOSSIER, "a-journaliser.jsonl")
RECUS = os.path.join(DOSSIER, "recus.jsonl")
COMPTEURS = os.path.join(DOSSIER, "codes-essais.json")
REGLAGES = os.path.join(ETC_P, "reglages.json")
CODES = os.path.join(ETC_P, "codes.json")
DECISIONS = os.path.join(ETC_P, "decisions.json")

TAILLE_MAX = 16 * 1024
CONNEXIONS_MAX = 32
CONNEXIONS_PAR_IP = 4       # une adresse ne prend jamais plus de 4 places sur 32
DUREE_CONNEXION_MAX = 15    # s : durée TOTALE d'une connexion (poignée de main + requête), quel que soit le débit
DELAI_S = 5
DEBIT = (30, 60)            # 30 requêtes par minute et par adresse (battement : 1 par minute)
DEBIT_APPAIRAGE = (10, 3600)
ESSAIS_CODE = 10            # au-delà, le code est grillé
DEFIS_PAR_CODE = 600        # défis (avant appairage) par code : un déploiement de 500 postes en demande ~500
RECUS_MAX = 50
SEQ_SAUT_MAX = 1_000_000    # un battement par minute : 1 million = ~2 ans d'écart, au-delà = falsifié
ARRET_GRACE = 600           # s : un poste éteint / en veille ne répond plus au-delà
ARRET_GRACE_BANC = 60
POSTES_MAX = 2000
# un code de DÉPLOIEMENT est lisible par beaucoup de monde (script GPO). Les postes appairés par un tel
# code restent « à approuver » tant que l'administrateur ne les a pas approuvés : leurs déclarations « compromis »
# n'isolent qu'au rythme de ce plafond PROPRE (au-delà : alerte), ils ne peuvent donc pas épuiser le plafond commun.
PLAFOND_NON_APPROUVES = (2, 600)
APPAIRAGES_ALERTE = (20, 3600)   # plus de 20 appairages par le même code en 1 h : alerte (faux postes ?)
# santé RÉELLE du récepteur (refus faute de place, boucle d'acceptation vivante), écrite par le récepteur
SANTE_MAX = 60
# preuve PASSIVE d'éveil (trafic vu par la box après un arrêt annoncé), marge après l'annonce
ARRET_TRAFIC_MARGE = 120
# contrôle des isolements en place (toutes sources), au plus toutes les 60 s
VERIF_ISOLEMENTS_S = 60
IPS_PAR_MAC_MAX = 4               # adresses IPv4 apprises par adresse matérielle ET par port (src_lien, 10 min)
IPS_PAR_MAC_RAPPEL = 6 * 3600     # même machine signalée de nouveau au plus toutes les 6 h (ou si elle prend encore plus)
INCIDENTS_MAX = 20
INCIDENTS_JOURS = 90        # incidents gardés 90 jours au plus (ici et sur le poste), même non acquittés
# Renommages en série : alerte seule par défaut. Bornes des réglages (mêmes bornes côté agent, Rafale.cs / Reseau.cs).
RAFALE_SEUIL = (4, 64, 8)              # fichiers renommés avec le même suffixe…
RAFALE_FENETRE_S = (2, 60, 5)          # … en ce nombre de secondes, sur le poste
RAFALE_SIGNAUX = (2, 10, 2)            # isolement facultatif : signaux convergents exigés (rafales et appâts touchés)…
RAFALE_CONVERGENCE_MIN = (1, 120, 10)  # … dans cette fenêtre (minutes)
PROPOSITIONS_MAX = 100
BLOCAGES_MAX = 50
ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
RE_POSTE = re.compile(r"p[0-9a-f]{10}")
RE_NOM = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}")
RE_EXE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._()+-]{0,63}\.(exe|com|scr|dll|ps1|bat|cmd|js|vbs|msi)", re.I)
RE_GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
RE_VERSION = re.compile(r"\d{1,4}\.\d{1,4}\.\d{1,4}")
RE_SYSTEME = re.compile(r"\d{1,2}\.\d{1,2}\.\d{4,6}")
RE_JETON = re.compile(r"[A-Za-z0-9_-]{40,64}")
ETATS = ("sain", "compromis")
ARRETS = ("extinction", "veille", "service")
TYPES_INCIDENT = ("appat_modifie", "appat_renomme", "appat_supprime", "renommages_masse")
LIEUX = ("documents", "bureau", "amovible", "autre")
# « en_cours » : l'agent prévient AVANT d'identifier et d'arrêter le fautif (isolement plus rapide), puis complète
# le même incident (même id) au battement suivant
ARRET_PROC = ("en_cours", "fait", "echec", "non_tente", "systeme", "liste_blanche", "inconnu")
SERVICES = ("smb", "netbios", "rdp", "winrm", "rpc", "vnc", "autre")
CFA = ("bloque", "audit", "arret", "indisponible", "inconnu")
MODES_AV = ("normal", "passif", "tiers", "indisponible", "inconnu")
REGLES_PF = ("apprentissage", "appliquees", "erreur", "arret", "serveur")
EVTS_PEM = ("premiere_fois", "hors_heures", "hors_liste")

# Catalogue des logiciels de prise en main à distance (liste blanche par défaut, modifiable).
# processus : noms d'exécutables (minuscules) que l'agent reconnaît ; domaines : à ne JAMAIS filtrer
# côté box (voir docs/AGENT-POSTES.md, « Cohérence avec la box »). À revérifier sur VM Windows.
OUTILS = collections.OrderedDict([
    ("teamviewer", ("TeamViewer", ["teamviewer.exe", "teamviewer_service.exe", "tv_w32.exe", "tv_x64.exe"], ["teamviewer.com"])),
    ("anydesk", ("AnyDesk", ["anydesk.exe"], ["anydesk.com"])),
    ("rustdesk", ("RustDesk", ["rustdesk.exe"], ["rustdesk.com"])),
    ("splashtop", ("Splashtop", ["srservice.exe", "srmanager.exe", "srapp.exe", "strwinclt.exe"], ["splashtop.com"])),
    ("screenconnect", ("ConnectWise ScreenConnect", ["screenconnect.clientservice.exe", "screenconnect.windowsclient.exe",
                                                     "connectwisecontrol.client.exe"], ["screenconnect.com", "connectwise.com"])),
    ("logmein", ("LogMeIn", ["logmein.exe", "lmiguardiansvc.exe", "logmeinsystray.exe", "lmi_rescue.exe"], ["logmein.com", "logme.in"])),
    ("chrome_remote", ("Chrome Remote Desktop", ["remoting_host.exe", "remoting_desktop.exe"], ["remotedesktop.google.com"])),
    ("quickassist", ("Assistance rapide / Remote Help", ["quickassist.exe", "remotehelp.exe"], ["remoteassistance.support.services.microsoft.com"])),
    ("ninjaone", ("NinjaOne", ["ninjarmmagent.exe", "ninjarmmagentpatcher.exe", "ncstreamer.exe"], ["ninjarmm.com", "ninjaone.com"])),
    ("datto", ("Datto RMM", ["aemagent.exe", "cagservice.exe"], ["centrastage.net", "datto.com"])),
    ("kaseya", ("Kaseya", ["agentmon.exe", "kaseyaremotecontrolhost.exe"], ["kaseya.com", "kaseya.net"])),
    ("atera", ("Atera", ["ateraagent.exe"], ["atera.com"])),
    ("nable", ("N-able", ["basupsrvc.exe", "basuptshelper.exe", "winagent.exe"], ["n-able.com", "systemmonitor.eu.com"])),
    ("manageengine", ("ManageEngine", ["dcagentservice.exe", "dcagenttrayicon.exe"], ["manageengine.com"])),
    ("realvnc", ("RealVNC", ["vncserver.exe", "vncserverui.exe"], ["realvnc.com"])),
    ("tightvnc", ("TightVNC", ["tvnserver.exe"], [])),
    ("ultravnc", ("UltraVNC", ["winvnc.exe"], [])),
    ("supremo", ("Supremo", ["supremo.exe", "supremoservice.exe", "supremohelper.exe"], ["supremocontrol.com", "nanosystems.it"])),
    ("dwservice", ("DWService", ["dwagent.exe", "dwagsvc.exe"], ["dwservice.net"])),
])

REGLAGES_DEFAUT = {
    "outils": list(OUTILS),          # outils de prise en main habituels (alertes uniquement)
    "admins": [],                    # postes administrateurs : RDP, SMB, RPC, WinRM permis vers les postes
    "serveurs": [],                  # serveurs (contrôleur de domaine, RMM sur site…) : idem
    "exceptions": [],                # autres adresses permises sur TOUS les postes
    "delai_muet_s": 300,             # poste muet au-delà de ce délai -> isolement (s'il est toujours branché)
    "apprentissage_jours": 7,        # observation seule au départ (rien n'est bloqué)
    "heures": [7, 20],               # heures habituelles de prise en main (début, fin)
    "jours": [1, 2, 3, 4, 5],        # 1 = lundi
    "isoler_compromis": True,
    "isoler_muet": True,
    # renommages en série : alerte seule par défaut ; isolement seulement si l'administrateur le coche ET si
    # plusieurs signaux convergent dans la fenêtre ; isolement alors limité (force « faible » : 4 h au plus)
    "isoler_rafale": False,
    "rafale_seuil": RAFALE_SEUIL[2],
    "rafale_fenetre_s": RAFALE_FENETRE_S[2],
    "rafale_signaux": RAFALE_SIGNAUX[2],
    "rafale_convergence_min": RAFALE_CONVERGENCE_MIN[2],
    # moment où l'isolement a été (re)coché : les incidents reçus avant n'isolent jamais
    "isoler_compromis_depuis": 0,
    "isoler_rafale_depuis": 0,
}

BORNES_RAFALE = {"rafale_seuil": RAFALE_SEUIL, "rafale_fenetre_s": RAFALE_FENETRE_S,
                 "rafale_signaux": RAFALE_SIGNAUX, "rafale_convergence_min": RAFALE_CONVERGENCE_MIN}


def entier_borne(v, bornes):
    """Valeur entière dans ses bornes, sinon la valeur par défaut."""
    mini, maxi, defaut = bornes
    return v if isinstance(v, int) and not isinstance(v, bool) and mini <= v <= maxi else defaut


# ------------------------------------------------------------------ fichiers
# DOSSIER (/var/lib/ianpf/postes) appartient au récepteur SANS droits ; le surveillant (root) et le service
# d'actions (root) y lisent postes.json, recus.jsonl, a-journaliser.jsonl. Un récepteur compromis pourrait y poser un
# lien (vers /etc/ianpf/admin.json : fuite vers l'interface), un tube ou /dev/zero (blocage du root). Toute lecture
# passe donc par lire_sur() : ouverture RELATIVE au dossier déjà ouvert (openat), jamais de lien suivi (O_NOFOLLOW,
# dossier compris), sans blocage (O_NONBLOCK), fichier ORDINAIRE seulement, propriétaire = celui du dossier (ou root),
# taille bornée.
O_LECTURE = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
TAILLES_MAX = {"postes.json": 16 * 1024 * 1024, "recus.jsonl": 2 * 1024 * 1024}
TAILLE_DEFAUT = 4 * 1024 * 1024


def lire_sur(p, maxi=None):
    """Octets d'un fichier ORDINAIRE, sans suivre de lien, ou None (absent, lien, tube, périphérique, trop gros,
    propriétaire inattendu)."""
    maxi = maxi or TAILLES_MAX.get(os.path.basename(p), TAILLE_DEFAUT)
    if os.name != "posix":   # essais hors Linux : pas de dossier ouvrable ni de propriétaire
        try:
            with open(p, "rb") as f:
                b = f.read(maxi + 1)
            return b if len(b) <= maxi else None
        except OSError:
            return None
    dossier, nom = os.path.split(p)
    dfd = fd = None
    try:
        dfd = os.open(dossier or ".", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
                      | getattr(os, "O_CLOEXEC", 0))
        dst = os.fstat(dfd)
        fd = os.open(nom, O_LECTURE, dir_fd=dfd) if os.open in getattr(os, "supports_dir_fd", set()) \
            else os.open(p, O_LECTURE)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid not in (dst.st_uid, 0) or st.st_size > maxi:
            return None
        morceaux, lu = [], 0
        while lu <= maxi:
            b = os.read(fd, min(65536, maxi + 1 - lu))
            if not b:
                break
            morceaux.append(b); lu += len(b)
        return None if lu > maxi else b"".join(morceaux)
    except OSError:
        return None
    finally:
        for x in (fd, dfd):
            if x is not None:
                try:
                    os.close(x)
                except OSError:
                    pass


def lire_json(p, defaut):
    b = lire_sur(p)
    if b is None:
        return defaut
    try:
        v = json.loads(b.decode("utf-8"))
        return v if isinstance(v, type(defaut)) else defaut
    except (ValueError, UnicodeDecodeError, RecursionError):
        return defaut


def lire_lignes(p, maxi=None):
    b = lire_sur(p, maxi)
    return b.decode("utf-8", "replace").splitlines() if b is not None else []


def ecrire_json(p, v, mode=0o640):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    tmp = p + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(v, f, ensure_ascii=False, indent=1)
    os.replace(tmp, p)


class Cache:
    """Fichier relu seulement s'il a changé (le récepteur relit les réglages à chaque requête)."""
    def __init__(self, chemin, defaut):
        self.chemin, self.defaut, self.mt, self.v = chemin, defaut, None, defaut

    def get(self):
        try:
            mt = os.stat(self.chemin).st_mtime_ns
        except OSError:
            return self.defaut
        if mt != self.mt:
            self.v, self.mt = lire_json(self.chemin, self.defaut), mt
        return self.v


def conf():
    """Réglages de la box. Le récepteur (ianpf-postes) ne peut pas lire ianpf.conf : systemd le lui
    passe en variables d'environnement (EnvironmentFile, lu par systemd en root)."""
    c = C.lire_conf()
    return c or {k: os.environ[k] for k in ("BOX_IP", "POSTES_PORT", "MODE") if k in os.environ}


def ip_lan(v):
    """Adresse IPv4 privée (RFC 1918) seulement : jamais Internet, jamais 0.0.0.0, ni bouclage."""
    if not isinstance(v, str) or not C.ipv4(v):
        return False
    a = ipaddress.IPv4Address(v)
    return a.is_private and not a.is_loopback and not a.is_link_local and not a.is_unspecified


def liste_ip(v, maxi=256):
    return sorted({x for x in v if ip_lan(x)})[:maxi] if isinstance(v, list) else []


def reglages():
    r = dict(REGLAGES_DEFAUT)
    brut = lire_json(REGLAGES, {})
    r["outils"] = [o for o in brut.get("outils", r["outils"]) if o in OUTILS] if isinstance(brut.get("outils", []), list) else r["outils"]
    for k in ("admins", "serveurs", "exceptions"):
        r[k] = liste_ip(brut.get(k, []))
    d = brut.get("delai_muet_s", 300)
    mini = 20 if conf().get("MODE") == "banc" else 120
    r["delai_muet_s"] = d if isinstance(d, int) and mini <= d <= 86400 else 300
    j = brut.get("apprentissage_jours", 7)
    r["apprentissage_jours"] = j if isinstance(j, int) and 0 <= j <= 60 else 7
    h = brut.get("heures", [7, 20])
    r["heures"] = h if isinstance(h, list) and len(h) == 2 and all(isinstance(x, int) and 0 <= x <= 24 for x in h) and h[0] < h[1] else [7, 20]
    jo = brut.get("jours", [1, 2, 3, 4, 5])
    r["jours"] = sorted({x for x in jo if isinstance(x, int) and 1 <= x <= 7}) if isinstance(jo, list) else [1, 2, 3, 4, 5]
    for k in ("isoler_compromis", "isoler_muet"):
        r[k] = brut.get(k, True) is not False
    r["isoler_rafale"] = brut.get("isoler_rafale") is True
    for k, bornes in BORNES_RAFALE.items():
        r[k] = entier_borne(brut.get(k), bornes)
    for k in ("isoler_compromis_depuis", "isoler_rafale_depuis"):
        v = brut.get(k, 0)
        r[k] = int(v) if isinstance(v, (int, float)) and not isinstance(v, bool) and 0 <= v < 2 ** 40 else 0
    return r


def empreinte_cert(chemin=None):
    chemin = chemin or CERT
    # box mise à jour sans réinstallation (tls-postes/ pas encore créé) : le récepteur sert encore l'ancien tls/
    if chemin == "/etc/ianpf/tls-postes/cert.pem" and not os.path.exists(chemin):
        chemin = "/etc/ianpf/tls/cert.pem"
    try:
        der = ssl.PEM_cert_to_DER_cert(open(chemin, encoding="ascii").read())
    except (OSError, ValueError):
        return ""
    return hashlib.sha256(der).hexdigest()


def cle_code(code):
    """Clé dérivée du code d'appairage (le code lui-même n'est jamais gardé)."""
    return hashlib.sha256(("ianpf-postes-v1|" + code).encode()).hexdigest()


def normaliser_code(c):
    c = re.sub(r"[\s-]", "", str(c or "")).upper()
    return c if re.fullmatch(f"[{ALPHABET}]{{16}}", c) else ""


def preuve_defi(cle_hex, nonce, empreinte):
    return hmac.new(bytes.fromhex(cle_hex), f"defi|{nonce}|{empreinte}".encode(), hashlib.sha256).hexdigest()


def maintenant():
    return time.time()


# ------------------------------------------------------------------ validation d'un battement
def _entier(v, mini, maxi):
    return v if isinstance(v, int) and not isinstance(v, bool) and mini <= v <= maxi else None


def _choix(v, permis, defaut="inconnu"):
    return v if v in permis else defaut


def valider_battement(b):
    """Garde UNIQUEMENT les champs connus, bornés. Renvoie (dict propre, nb de champs ignorés)."""
    ign = 0
    out = {"etat": _choix(b.get("etat"), ETATS, "sain"), "seq": _entier(b.get("seq"), 1, 2 ** 40) or 0}
    out["agent"] = b["agent"] if isinstance(b.get("agent"), str) and RE_VERSION.fullmatch(b["agent"]) else "?"
    out["systeme"] = b["systeme"] if isinstance(b.get("systeme"), str) and RE_SYSTEME.fullmatch(b["systeme"]) else "?"
    d = b.get("defender") if isinstance(b.get("defender"), dict) else {}
    asr = d.get("asr") if isinstance(d.get("asr"), dict) else {}
    out["defender"] = {
        "temps_reel": d.get("temps_reel") if isinstance(d.get("temps_reel"), bool) else None,
        "cloud": d.get("cloud") if isinstance(d.get("cloud"), bool) else None,
        "cfa": _choix(d.get("cfa"), CFA),
        "asr": {k: _entier(asr.get(k), 0, 64) or 0 for k in ("bloque", "audit", "arret")},
        "falsification": d.get("falsification") if isinstance(d.get("falsification"), bool) else None,
        "mode": _choix(d.get("mode"), MODES_AV),
        "signatures_jours": _entier(d.get("signatures_jours"), 0, 9999),
        "strategie": d.get("strategie") is True,
    }
    pf = b.get("pare_feu") if isinstance(b.get("pare_feu"), dict) else {}
    out["pare_feu"] = {"regles": _choix(pf.get("regles"), REGLES_PF, "arret"),
                       "profils_actifs": _entier(pf.get("profils_actifs"), 0, 3),
                       "doublon_script": pf.get("doublon_script") is True}
    ap = b.get("appats") if isinstance(b.get("appats"), dict) else {}
    out["appats"] = {"poses": _entier(ap.get("poses"), 0, 10000) or 0, "surveilles": _entier(ap.get("surveilles"), 0, 10000) or 0}
    inc = []
    for i in (b.get("incidents") if isinstance(b.get("incidents"), list) else [])[:INCIDENTS_MAX]:
        if not isinstance(i, dict) or _entier(i.get("id"), 1, 2 ** 31) is None:
            ign += 1
            continue
        proc = i.get("processus") if isinstance(i.get("processus"), str) and RE_EXE.fullmatch(i["processus"]) else ""
        inc.append({"id": i["id"], "type": _choix(i.get("type"), TYPES_INCIDENT, "appat_modifie"),
                    "lieu": _choix(i.get("lieu"), LIEUX, "autre"), "processus": proc,
                    "arret": _choix(i.get("arret"), ARRET_PROC), "heure": _entier(i.get("heure"), 0, 2 ** 40) or 0})
    out["incidents"] = inc
    pem = []
    for e in (b.get("prises_en_main") if isinstance(b.get("prises_en_main"), list) else [])[:20]:
        if isinstance(e, dict) and e.get("outil") in OUTILS and e.get("evt") in EVTS_PEM:
            pem.append({"outil": e["outil"], "evt": e["evt"], "heure": _entier(e.get("heure"), 0, 23) or 0})
        else:
            ign += 1
    out["prises_en_main"] = pem
    a = b.get("apprentissage") if isinstance(b.get("apprentissage"), dict) else {}
    ent = []
    for e in (a.get("entrants") if isinstance(a.get("entrants"), list) else [])[:50]:
        if isinstance(e, dict) and ip_lan(e.get("ip")) and e.get("service") in SERVICES:
            ent.append({"ip": e["ip"], "service": e["service"], "n": _entier(e.get("n"), 1, 100000) or 1})
        else:
            ign += 1
    asr_a = []
    for e in (a.get("asr_audit") if isinstance(a.get("asr_audit"), list) else [])[:50]:
        if isinstance(e, dict) and isinstance(e.get("regle"), str) and RE_GUID.fullmatch(e["regle"]) \
                and isinstance(e.get("exe"), str) and RE_EXE.fullmatch(e["exe"]):
            # l'empreinte de chemin « h » des agents 0.4.0/0.4.1 n'est plus gardée : aucun usage depuis la 0.4.3
            asr_a.append({"regle": e["regle"], "exe": e["exe"]})
        else:
            ign += 1
    vus = [o for o in (a.get("outils_vus") if isinstance(a.get("outils_vus"), list) else [])[:40] if o in OUTILS]
    out["apprentissage"] = {"entrants": ent, "asr_audit": asr_a, "outils_vus": sorted(set(vus))}
    blo = []
    for e in (b.get("blocages") if isinstance(b.get("blocages"), list) else [])[:BLOCAGES_MAX]:
        if isinstance(e, dict) and ip_lan(e.get("ip")) and e.get("service") in SERVICES:
            blo.append({"ip": e["ip"], "service": e["service"], "n": _entier(e.get("n"), 1, 100000) or 1})
        else:
            ign += 1
    out["blocages"] = blo
    connus = {"v", "poste", "seq", "etat", "agent", "systeme", "defender", "pare_feu", "appats", "incidents",
              "prises_en_main", "apprentissage", "blocages"}
    ign += len(set(b) - connus)
    return out, ign


# ------------------------------------------------------------------ RÉCEPTEUR (utilisateur ianpf-postes)
class Etat:
    """postes.json : seul écrivain = le récepteur (verrou interne, écriture atomique)."""
    def __init__(self):
        self.v = threading.Lock()
        self.p = lire_json(POSTES, {})
        self.p = {k: v for k, v in self.p.items() if RE_POSTE.fullmatch(k) and isinstance(v, dict)}
        self.sale, self.ecrit = False, 0.0
        cpt = lire_json(COMPTEURS, {})
        e = cpt.get("echecs") if isinstance(cpt.get("echecs"), dict) else {}
        d = cpt.get("defis") if isinstance(cpt.get("defis"), dict) else {}
        self.echecs_code = collections.Counter({k: v for k, v in e.items() if isinstance(k, str) and isinstance(v, int)})
        self.defis = {k: v for k, v in d.items() if isinstance(k, str) and isinstance(v, int)}
        # 15/12/2026 : appairages CONSOMMÉS par code, persistants. Avant, le compte se faisait sur les
        # postes présents : retirer un poste rendait au code « unique » sa validité (poste suivant approuvé d'office).
        # Reprise d'un état ancien : au moins le nombre de postes présents portant ce code.
        u = cpt.get("conso") if isinstance(cpt.get("conso"), dict) else {}
        self.conso = {k: v for k, v in u.items() if isinstance(k, str) and isinstance(v, int) and v >= 0}
        for x in self.p.values():
            k = x.get("code")
            if isinstance(k, str):
                self.conso[k] = max(self.conso.get(k, 0), sum(1 for y in self.p.values() if y.get("code") == k))

    def sauver_compteurs(self):
        """Compteurs d'essais par code (défis, appairages faux), PERSISTANTS ; codes oubliés après 72 h."""
        connus = set(CACHE_CODES.get().get("codes", {}))
        self.echecs_code = collections.Counter({k: v for k, v in self.echecs_code.items() if k in connus})
        self.defis = {k: v for k, v in self.defis.items() if k in connus}
        self.conso = {k: v for k, v in self.conso.items() if k in connus}
        try:
            ecrire_json(COMPTEURS, {"echecs": dict(self.echecs_code), "defis": self.defis, "conso": self.conso}, 0o640)
        except OSError:
            pass

    def sauver(self, force=False):
        if self.sale and (force or maintenant() - self.ecrit > 5):
            ecrire_json(POSTES, self.p, 0o640)
            self.sale, self.ecrit = False, maintenant()


ETAT = None
CACHE_CODES = Cache(CODES, {})
CACHE_DECISIONS = Cache(DECISIONS, {})
CACHE_SURV = Cache(SURV, {})
DEBITS = {}
VERROU_DEBIT = threading.Lock()
PLACES = threading.BoundedSemaphore(CONNEXIONS_MAX)
EMPREINTE = ""
BOUCLE_ESSAI = False   # essais hors box seulement : écoute sur 127.0.0.1 ET IANPF_POSTES_ESSAI_BOUCLE=1


VIVANT = os.path.join(DOSSIER, "vivant")
VIVANT_MAX = 60             # s : au-delà, le récepteur est tenu pour en panne (disjoncteur des postes muets)
SANTE = os.path.join(DOSSIER, "sante.json")
# compteurs du service RÉELLEMENT rendu (et non un simple fil qui touche un fichier) :
#   boucle        dernière itération de la boucle d'acceptation (serve_forever) ;
#   dernier_refus dernière connexion d'un poste refusée faute de place (32 au total, ou 4 par adresse pour l'adresse
#                 d'un poste connu) ou par la limite de débit ; refus_places / refus_postes : totaux depuis le démarrage.
SANTE_V = {"boucle": 0.0, "dernier_refus": 0.0, "refus_places": 0, "refus_postes": 0, "max_occupees": 0}
IPS_POSTES = set()          # adresses des postes connus (relevées par l'écrivain toutes les 5 s)


def noter_refus(genre):
    SANTE_V["dernier_refus"] = maintenant()
    SANTE_V[genre] = SANTE_V.get(genre, 0) + 1


def ecrire_sante():
    """sante.json : lu par le surveillant (root) au travers de lire_sur(). Le témoin « vivant » n'est touché que si la
    boucle d'acceptation tourne vraiment (avant : un fil indépendant le touchait même récepteur bloqué)."""
    t = maintenant()
    occ = CONNEXIONS_MAX - getattr(PLACES, "_value", CONNEXIONS_MAX)
    SANTE_V["max_occupees"] = max(int(SANTE_V.get("max_occupees", 0)), occ)
    try:
        ecrire_json(SANTE, dict(SANTE_V, t=t, occupees=occ, places=CONNEXIONS_MAX), 0o640)
    except OSError:
        pass
    if t - SANTE_V["boucle"] < 15:
        vivant()


def sante_recepteur(t=None):
    """Vue du surveillant : (en_defaut, raison, dernier_refus). Fichier absent (récepteur d'avant le correctif) :
    seul le témoin « vivant » compte."""
    t = t or maintenant()
    if not recepteur_vivant():
        return True, "recepteur_arrete", 0.0
    s = lire_json(SANTE, {})
    if not s:
        return False, "", 0.0
    def nb(k):
        v = s.get(k, 0)
        return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else 0.0
    if t - nb("t") > SANTE_MAX:
        return True, "sante_figee", nb("dernier_refus")
    if t - nb("boucle") > SANTE_MAX:
        return True, "boucle_bloquee", nb("dernier_refus")
    return False, "", nb("dernier_refus")


def vivant():
    """Le récepteur signale qu'il tourne (date du fichier) : le surveillant distingue « tous muets parce que le
    récepteur est en panne » (disjoncteur) de « des agents tués » (isolement)."""
    try:
        fd = os.open(VIVANT, os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o640)
        try:
            os.utime(fd) if os.utime in getattr(os, "supports_fd", set()) else os.utime(VIVANT)
        finally:
            os.close(fd)
    except OSError:
        pass


def recepteur_vivant():
    try:
        st = os.lstat(VIVANT)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and maintenant() - st.st_mtime < VIVANT_MAX


def journaliser(gravite, cle, machine="box", **params):
    """Événement transmis au surveillant (le récepteur n'écrit jamais le journal de la box)."""
    ligne = json.dumps({"t": maintenant(), "gravite": gravite, "cle": cle, "machine": str(machine)[:64],
                        "params": {k: str(v)[:120] for k, v in params.items()}}, ensure_ascii=False)
    try:
        if os.path.exists(A_JOURNALISER) and os.path.getsize(A_JOURNALISER) > 1_000_000:
            return   # le surveillant ne suit plus : on ne remplit pas le disque
        with open(A_JOURNALISER, "a", encoding="utf-8") as f:
            f.write(ligne + "\n")
    except OSError:
        pass


def noter_recu(ip, chemin, corps, resultat):
    """Historique borné des messages validés. Un refus ne conserve aucun corps."""
    c = {}
    if resultat == 200 and isinstance(corps, dict):
        if chemin == "/v1/battement":
            c, _ = valider_battement(corps)
        elif chemin == "/v1/appairer":
            c = {"code": "***"}
            for cle, motif in (("agent", RE_VERSION), ("nom", RE_NOM)):
                if isinstance(corps.get(cle), str) and motif.fullmatch(corps[cle]):
                    c[cle] = corps[cle]
        elif chemin == "/v1/arret":
            c = {"raison": _choix(corps.get("raison"), ARRETS)}
        if isinstance(corps.get("poste"), str) and RE_POSTE.fullmatch(corps["poste"]):
            c["poste"] = corps["poste"]
        c["v"] = PROTOCOLE
    lignes = lire_lignes(RECUS)[-(RECUS_MAX - 1):]
    lignes.append(json.dumps({"t": time.strftime("%Y-%m-%dT%H:%M:%S"), "ip": ip, "chemin": chemin, "corps": c,
                              "resultat": resultat}, ensure_ascii=False))
    try:
        tmp = RECUS + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write("\n".join(lignes) + "\n")
        os.replace(tmp, RECUS)
    except OSError:
        pass


def debit_ok(ip, limite, cle=""):
    n, fen = limite
    t = maintenant()
    with VERROU_DEBIT:
        if len(DEBITS) > 4096:
            for k in [k for k, q in DEBITS.items() if not q or q[-1] < t - 3600]:
                DEBITS.pop(k)
        q = DEBITS.setdefault((ip, cle), collections.deque())
        while q and q[0] < t - fen:
            q.popleft()
        if len(q) >= n:
            return False
        q.append(t)
        return True


def poste_par_jeton(jeton):
    if not isinstance(jeton, str) or not RE_JETON.fullmatch(jeton):
        return None, None
    h = hashlib.sha256(jeton.encode()).hexdigest()
    for pid, p in ETAT.p.items():
        if hmac.compare_digest(p.get("jeton_h", ""), h):
            return pid, p
    return None, None


def appliquer_decisions():
    """Décisions de l'administrateur (root, /etc/ianpf/postes/decisions.json) : postes retirés effacés."""
    dec = CACHE_DECISIONS.get().get("postes", {})
    for pid in [k for k, d in dec.items() if isinstance(d, dict) and d.get("retire") and k in ETAT.p]:
        ETAT.p.pop(pid)
        ETAT.sale = True
        journaliser("info", "msg.poste_retire", pid, poste=pid)
    # durée de conservation : postes qui ne battent plus compris, au plus une passe par heure
    t = maintenant()
    if t - _PURGE[0] > 3600:
        _PURGE[0] = t
        for x in ETAT.p.values():
            if isinstance(x, dict) and purger_incidents(x, t):
                ETAT.sale = True


def reponse_reglages(pid, p):
    r = reglages()
    d = CACHE_DECISIONS.get().get("postes", {}).get(pid, {})
    d = d if isinstance(d, dict) else {}
    fin = d.get("apprentissage_fin")
    if not isinstance(fin, (int, float)):
        fin = p.get("cree", maintenant()) + r["apprentissage_jours"] * 86400
    surv = CACHE_SURV.get()
    acq = surv.get("acquitte", {}).get(pid, 0) if isinstance(surv.get("acquitte"), dict) else 0
    acq = max(acq if isinstance(acq, int) else 0, incident_vu(d))
    # La règle SMB du poste ne peut suivre qu'un isolement déjà décidé par le surveillant
    # pour CET incident et CETTE adresse. Pas de nouvelle instruction ni de port fourni par le serveur.
    isoles = surv.get("isoles")
    iso = isoles.get(pid) if isinstance(isoles, dict) else None
    numero = 0
    if isinstance(iso, dict) and iso.get("motif") in ("compromis", "rafale") and iso.get("ip") == p.get("ip"):
        numero = _entier(iso.get("incident"), 1, 2 ** 31) or 0
    box_ip = conf().get("BOX_IP", "")
    # un poste appairé par un code de déploiement (lisible dans un script GPO), pas encore approuvé
    # et encore en apprentissage (il n'applique AUCUNE règle) ne reçoit pas la liste des adresses de confiance
    cache = not approuve(p, d) and fin > maintenant()
    return {"v": PROTOCOLE, "ok": True, "intervalle": 60, "apprentissage_fin": int(fin),
            "outils_autorises": r["outils"], "admins": [] if cache else r["admins"], "serveurs": [] if cache else r["serveurs"],
            "exceptions": [] if cache else sorted(set(r["exceptions"]) | set(liste_ip(d.get("exceptions", []))))[:256],
            "box": box_ip if ip_lan(box_ip) else "", "heures": r["heures"], "jours": r["jours"],
            # plus aucune exclusion Defender poussée, même aux agents 0.4.0 et 0.4.1 (liste toujours vide)
            "asr_autorises": [],
            "rafale": {"seuil": r["rafale_seuil"], "fenetre_s": r["rafale_fenetre_s"]},
            "incident_isole": numero, "acquitte": acq}


def incident_vu(d):
    """Dernier incident marqué « vu » par l'administrateur (alerte seule, sans isolement)."""
    v = d.get("vu") if isinstance(d, dict) else None
    return v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 2 ** 31 else 0


def recu(i):
    """Heure de RÉCEPTION d'un incident par la box (horloge de la box) ; à défaut, heure annoncée par le poste."""
    for k in ("recu", "heure"):
        v = i.get(k)
        if isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0:
            return v
    return 0


def purger_incidents(p, t):
    """Durée de conservation des incidents (INCIDENTS_JOURS), acquittés ou non. Vrai si quelque chose a été retiré."""
    l = p.get("incidents") if isinstance(p.get("incidents"), list) else []
    garde = [i for i in l if isinstance(i, dict) and recu(i) > t - INCIDENTS_JOURS * 86400]
    if len(garde) != len(l):
        p["incidents"] = garde
        return True
    return False


_PURGE = [0.0]


def fusionner(liste_ancienne, nouveaux, cles, maxi):
    """Propositions / blocages : cumul par (ip, service) ou (h), bornés."""
    vus = {tuple(e.get(k) for k in cles): e for e in liste_ancienne if isinstance(e, dict)}
    for e in nouveaux:
        k = tuple(e.get(c) for c in cles)
        if k in vus:
            vus[k]["n"] = min(10 ** 6, vus[k].get("n", 1) + e.get("n", 1))
            vus[k]["vu"] = int(maintenant())
        else:
            vus[k] = dict(e, vu=int(maintenant()))
    return sorted(vus.values(), key=lambda e: -e.get("vu", 0))[:maxi]


def traiter(chemin, ip, corps, autorisation):
    """Renvoie (code HTTP, objet réponse)."""
    if chemin == "/v1/defi":
        if not debit_ok(ip, DEBIT_APPAIRAGE, "appairage"):
            return 429, {"erreur": "debit"}
        cid, nonce = corps.get("code_id"), corps.get("nonce")
        if not (isinstance(cid, str) and re.fullmatch(f"[{ALPHABET}]{{4}}", cid) and isinstance(nonce, str)
                and re.fullmatch(r"[A-Za-z0-9_-]{32,64}", nonce)):
            return 400, {"erreur": "parametre"}
        c = CACHE_CODES.get().get("codes", {}).get(cid)
        # chaque défi sur un code compte (DEFIS_PAR_CODE au plus, gardé dans postes-codes.json : un
        # redémarrage ne remet rien à zéro) ; réponse identique pour un code inconnu, expiré ou épuisé
        with ETAT.v:
            if isinstance(c, dict):
                ETAT.defis[cid] = ETAT.defis.get(cid, 0) + 1
                ETAT.sauver_compteurs()
            n = ETAT.defis.get(cid, 0)
        if not isinstance(c, dict) or c.get("expire", 0) < maintenant() or ETAT.echecs_code[cid] >= ESSAIS_CODE \
                or n > DEFIS_PAR_CODE:
            if n == DEFIS_PAR_CODE + 1:
                journaliser("important", "msg.poste_defi_refuse", ip)
            return 404, {"erreur": "code"}
        return 200, {"v": PROTOCOLE, "preuve": preuve_defi(c["k"], nonce, EMPREINTE)}

    if chemin == "/v1/appairer":
        if not debit_ok(ip, DEBIT_APPAIRAGE, "appairage"):
            return 429, {"erreur": "debit"}
        code = normaliser_code(corps.get("code"))
        if not code:
            return 400, {"erreur": "parametre"}
        cid = code[:4]
        c = CACHE_CODES.get().get("codes", {}).get(cid)
        if not isinstance(c, dict) or ETAT.echecs_code[cid] >= ESSAIS_CODE:
            return 403, {"erreur": "code"}
        if not hmac.compare_digest(cle_code(code), str(c.get("k", ""))) or c.get("expire", 0) < maintenant():
            with ETAT.v:
                ETAT.echecs_code[cid] += 1
                ETAT.sauver_compteurs()
            journaliser("important", "msg.poste_code_refuse", ip)
            return 403, {"erreur": "code"}
        nom = corps.get("nom") if isinstance(corps.get("nom"), str) and RE_NOM.fullmatch(corps["nom"]) else ""
        pid = "p" + secrets.token_hex(5)
        jeton = secrets.token_urlsafe(32)
        # quota vérifié, code consommé et poste ajouté SOUS LE MÊME VERROU (serveur multifil :
        # deux appairages simultanés passaient tous deux le contrôle) ; consommation persistante (retrait sans effet)
        with ETAT.v:
            appliquer_decisions()   # postes retirés : place libérée dans POSTES_MAX (jamais dans le code consommé)
            if ETAT.conso.get(cid, 0) >= int(c.get("max", 1)) or len(ETAT.p) >= POSTES_MAX:
                return 403, {"erreur": "code_epuise"}
            ETAT.conso[cid] = ETAT.conso.get(cid, 0) + 1
            ETAT.sauver_compteurs()
            ETAT.p[pid] = {"nom": nom or pid, "jeton_h": hashlib.sha256(jeton.encode()).hexdigest(), "code": cid,
                           "cree": int(maintenant()), "vu": 0, "ip": ip, "etat": "nouveau", "vu_sain": 0,
                           "agent": corps.get("agent") if isinstance(corps.get("agent"), str) and RE_VERSION.fullmatch(corps["agent"]) else "?",
                           "arret": "", "arret_ts": 0, "propositions": [], "asr_audit": [], "blocages": [], "outils_vus": [],
                           # code de déploiement = poste « à approuver » (voir PLAFOND_NON_APPROUVES)
                           "type_code": "deploiement" if c.get("type") == "deploiement" else "unique"}
            ETAT.sale = True
            ETAT.sauver(force=True)
            recents = sum(1 for x in ETAT.p.values() if x.get("code") == cid
                          and isinstance(x.get("cree"), (int, float)) and x["cree"] > maintenant() - APPAIRAGES_ALERTE[1])
        IPS_POSTES.add(ip)
        journaliser("info", "msg.poste_appaire", ip, poste=nom or pid)
        if recents > APPAIRAGES_ALERTE[0] and recents in (APPAIRAGES_ALERTE[0] + 1, 50, 100, 200, 500):
            journaliser("important", "msg.postes_appairages_nombreux", ip, n=recents, code=cid)
        return 200, {"v": PROTOCOLE, "poste": pid, "jeton": jeton, "intervalle": 60}

    if chemin in ("/v1/battement", "/v1/arret"):
        jeton = autorisation[7:] if autorisation.startswith("Bearer ") else ""
        with ETAT.v:
            appliquer_decisions()
            pid, p = poste_par_jeton(jeton)
            if not pid or corps.get("poste") != pid:
                journaliser("important", "msg.poste_jeton_refuse", ip)
                return 401, {"erreur": "jeton"}
            if chemin == "/v1/arret":
                raison = corps.get("raison")
                if raison not in ARRETS:
                    return 400, {"erreur": "parametre"}
                # un arrêt n'est cru que s'il vient de l'adresse du dernier battement (jeton du poste
                # déjà exigé) et d'un poste vu sain ; sinon il est journalisé et ignoré
                if p.get("ip") and ip != p.get("ip"):
                    journaliser("important", "msg.poste_arret_refuse", ip, poste=p.get("nom", pid))
                    return 409, {"erreur": "adresse"}
                p.update(arret=raison, arret_ts=int(maintenant()), ip=ip)
                if raison in ("extinction", "veille"):
                    journaliser("info", "msg.poste_arret", ip, poste=p.get("nom", pid), raison=raison)
                ETAT.sale = True
                ETAT.sauver(force=True)
                if raison == "service":
                    journaliser("important", "msg.poste_service_arrete", ip, poste=p.get("nom", pid))
                return 200, {"v": PROTOCOLE, "ok": True}
            b, ign = valider_battement(corps)
            dernier = p.get("seq", 0) if isinstance(p.get("seq"), int) else 0
            # seq absent, nul, rejoué (≤ dernier) ou saut énorme = refusé (409 + dernier seq : l'agent se
            # recale, Agent.cs) ; seq ne redescend JAMAIS (avant : seq=0 ou > 2^40 remettait le compteur à zéro)
            if b["seq"] <= dernier or (dernier and b["seq"] > dernier + SEQ_SAUT_MAX):
                return 409, {"erreur": "rejeu", "seq": dernier}
            ancien_etat = p.get("etat")
            p.update(vu=int(maintenant()), ip=ip, etat=b["etat"], seq=b["seq"], agent=b["agent"], systeme=b["systeme"],
                     defender=b["defender"], pare_feu=b["pare_feu"], appats=b["appats"], arret="", arret_ts=0)
            if b["etat"] == "sain":
                p["vu_sain"] = int(maintenant())
            anciens = {i.get("id"): i for i in p.get("incidents", []) if isinstance(i, dict)}
            # un incident déjà purgé (durée de conservation) ou plus ancien que le dernier connu n'est jamais repris
            plus_haut = p.get("incident_max") if isinstance(p.get("incident_max"), int) else max(
                [k for k in anciens if isinstance(k, int)] or [0])
            nouveaux = [i for i in b["incidents"] if i["id"] not in anciens and i["id"] > plus_haut]
            p["incident_max"] = max([plus_haut] + [i["id"] for i in nouveaux])
            for i in b["incidents"]:
                if i in nouveaux and i["type"] == "renommages_masse":
                    journaliser("critique", "msg.poste_rafale", ip, poste=p.get("nom", pid), lieu=i["lieu"])
                elif i in nouveaux:
                    journaliser("critique", "msg.poste_incident", ip, poste=p.get("nom", pid), processus=i["processus"] or "?",
                                lieu=i["lieu"], arret=i["arret"])
                elif i["id"] in anciens and anciens[i["id"]].get("arret") == "en_cours" and i["arret"] != "en_cours":
                    # incident déjà connu, complété par l'agent (programme identifié, arrêt fait ou non)
                    anciens[i["id"]].update(processus=i["processus"], arret=i["arret"])
                    journaliser("critique", "msg.poste_incident", ip, poste=p.get("nom", pid), processus=i["processus"] or "?",
                                lieu=i["lieu"], arret=i["arret"])
            p["incidents"] = (p.get("incidents", []) + [dict(i, recu=int(maintenant())) for i in nouveaux])[-INCIDENTS_MAX:]
            purger_incidents(p, maintenant())
            for e in b["prises_en_main"]:
                journaliser("important", "msg.poste_pem_" + e["evt"], ip, poste=p.get("nom", pid),
                            outil=OUTILS[e["outil"]][0], heure=e["heure"])
            a = b["apprentissage"]
            p["propositions"] = fusionner(p.get("propositions", []), a["entrants"], ("ip", "service"), PROPOSITIONS_MAX)
            p["asr_audit"] = fusionner(p.get("asr_audit", []), [dict(e, n=1) for e in a["asr_audit"]], ("exe", "regle"), PROPOSITIONS_MAX)
            p["outils_vus"] = sorted(set(p.get("outils_vus", [])) | set(a["outils_vus"]))[:40]
            p["blocages"] = fusionner(p.get("blocages", []), b["blocages"], ("ip", "service"), BLOCAGES_MAX)
            if ign:
                p["champs_ignores"] = p.get("champs_ignores", 0) + ign
            ETAT.sale = True
            ETAT.sauver(force=b["etat"] != ancien_etat or bool(b["incidents"]))
            rep = reponse_reglages(pid, p)
        return 200, rep
    return 404, {"erreur": "chemin"}


class Gestionnaire(http.server.BaseHTTPRequestHandler):
    server_version = "ianpf-postes"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = DELAI_S

    def log_message(self, *a):   # aucun journal d'accès (adresses) : RGPD
        pass

    def _repondre(self, code, obj):
        corps = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(corps)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(corps)
        self.close_connection = True

    def do_GET(self):
        self._repondre(405, {"erreur": "methode"})

    do_PUT = do_DELETE = do_HEAD = do_PATCH = do_OPTIONS = do_GET

    def do_POST(self):
        ip = self.client_address[0]
        if ip.startswith("::ffff:"):
            ip = ip[7:]
        chemin = self.path.split("?", 1)[0]
        if chemin not in ("/v1/defi", "/v1/appairer", "/v1/battement", "/v1/arret"):
            return self._repondre(404, {"erreur": "chemin"})
        if not ip_lan(ip) and not (C.ipv4(ip) and ipaddress.IPv4Address(ip) in C.RESEAU_VPN) and not BOUCLE_ESSAI:
            return self._repondre(403, {"erreur": "adresse"})
        if not debit_ok(ip, DEBIT):
            if ip in IPS_POSTES:
                noter_refus("refus_postes")   # un poste connu n'a pas pu battre
            return self._repondre(429, {"erreur": "debit"})
        lg = self.headers.get("Content-Length", "")
        if not lg.isdigit():
            return self._repondre(411, {"erreur": "longueur"})
        if int(lg) > TAILLE_MAX:
            return self._repondre(413, {"erreur": "trop_gros"})
        if (self.headers.get("Content-Type", "").split(";")[0].strip() != "application/json"):
            return self._repondre(415, {"erreur": "type"})
        brut = self.rfile.read(int(lg))
        try:
            corps = json.loads(brut.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            return self._repondre(400, {"erreur": "json"})
        if not isinstance(corps, dict) or corps.get("v", PROTOCOLE) != PROTOCOLE:
            return self._repondre(400, {"erreur": "version"})
        try:
            code, rep = traiter(chemin, ip, corps, self.headers.get("Authorization", "")[:200])
        except Exception as e:   # jamais de détail interne vers le poste
            print("erreur interne :", type(e).__name__, e, file=sys.stderr, flush=True)
            code, rep = 500, {"erreur": "interne"}
        if chemin != "/v1/defi":
            noter_recu(ip, chemin, corps if code != 413 else {}, code)
        self._repondre(code, rep)


PAR_IP = {}
VERROU_PLACES = threading.Lock()


def _fermer_brutalement(s):
    try:
        s.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


class Serveur(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, adresse, ctx):
        self.ctx = ctx
        super().__init__(adresse, Gestionnaire)

    def service_actions(self):
        SANTE_V["boucle"] = maintenant()   # la boucle d'acceptation tourne réellement

    def process_request(self, requete, adresse):
        ip = adresse[0] if isinstance(adresse, tuple) else "?"
        ip4 = ip[7:] if ip.startswith("::ffff:") else ip
        SANTE_V["boucle"] = maintenant()
        with VERROU_PLACES:
            par_ip = PAR_IP.get(ip, 0) >= CONNEXIONS_PAR_IP
            if par_ip or not PLACES.acquire(blocking=False):
                # un refus n'est plus muet. Plus de place du tout (saturation : n'importe quel poste peut
                # en pâtir) ou adresse d'un poste connu déjà à 4 connexions : le surveillant ne prendra pas le
                # silence qui suit pour un agent tué
                if not par_ip:
                    noter_refus("refus_places")
                elif ip4 in IPS_POSTES:
                    noter_refus("refus_postes")
                try:
                    requete.close()
                except OSError:
                    pass
                return
            PAR_IP[ip] = PAR_IP.get(ip, 0) + 1
        super().process_request(requete, adresse)

    def process_request_thread(self, requete, adresse):
        ip = adresse[0] if isinstance(adresse, tuple) else "?"
        # le délai par lecture (5 s) était remis à zéro à chaque octet reçu ; une connexion lente
        # gardait sa place indéfiniment. Ici : coupure au plus tard DUREE_CONNEXION_MAX après l'acceptation.
        # wrap_socket DÉTACHE la socket d'origine (descripteur -1) : la minuterie doit couper la socket COURANTE,
        # sinon une connexion lente APRÈS la poignée de main TLS n'était jamais coupée (preuve-postes 22, 09/12).
        courante = [requete]
        couper = threading.Timer(DUREE_CONNEXION_MAX, lambda: _fermer_brutalement(courante[0]))
        couper.daemon = True
        couper.start()
        try:
            requete.settimeout(DELAI_S)
            tls = self.ctx.wrap_socket(requete, server_side=True)   # poignée de main dans le fil, bornée
            courante[0] = tls
            tls.settimeout(DELAI_S)
            self.finish_request(tls, adresse)
            self.shutdown_request(tls)
        except (OSError, ssl.SSLError, ValueError):
            try:
                requete.close()
            except OSError:
                pass
        finally:
            couper.cancel()
            with VERROU_PLACES:
                PAR_IP[ip] = PAR_IP.get(ip, 1) - 1
                if PAR_IP[ip] <= 0:
                    PAR_IP.pop(ip, None)
            PLACES.release()


def recepteur():
    global ETAT, EMPREINTE, BOUCLE_ESSAI, CERT
    c = conf()
    ecoute = os.environ.get("IANPF_POSTES_ECOUTE", c.get("BOX_IP", ""))
    port = int(os.environ.get("IANPF_POSTES_PORT", c.get("POSTES_PORT", "8444")) or 8444)
    if not C.ipv4(ecoute) or not 1024 <= port <= 65535:
        raise SystemExit("ianpf-postes : adresse d'écoute (BOX_IP) ou port invalide")
    if hasattr(os, "geteuid") and os.geteuid() == 0 and not os.environ.get("IANPF_POSTES_ROOT_PERMIS"):
        raise SystemExit("ianpf-postes : refus de recevoir le réseau en root (unité ianpf-postes-recepteur)")
    # en service : certificat et clé fournis par systemd (LoadCredential depuis tls-postes/), dossiers tls*/ illisibles
    cred = os.environ.get("CREDENTIALS_DIRECTORY", "")
    if cred and not os.environ.get("IANPF_POSTES_CERT") and os.path.isfile(os.path.join(cred, "cert")):
        CERT = os.path.join(cred, "cert")
    cle = CLE or (os.path.join(cred, "cle") if cred else "/etc/ianpf/tls-postes/cle.pem")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(CERT, cle)
    ctx.options |= getattr(ssl, "OP_NO_COMPRESSION", 0) | getattr(ssl, "OP_NO_RENEGOTIATION", 0)
    EMPREINTE = empreinte_cert()
    BOUCLE_ESSAI = ecoute == "127.0.0.1" and os.environ.get("IANPF_POSTES_ESSAI_BOUCLE") == "1"
    os.makedirs(DOSSIER, exist_ok=True)
    ETAT = Etat()
    srv = Serveur((ecoute, port), ctx)
    SANTE_V["boucle"] = maintenant()
    IPS_POSTES.update(p.get("ip") for p in ETAT.p.values() if isinstance(p.get("ip"), str))
    ecrire_sante()
    print(f"ianpf-postes : écoute https://{ecoute}:{port} (empreinte {EMPREINTE[:16]}…)", file=sys.stderr, flush=True)

    def ecrivain():
        while True:
            time.sleep(5)
            with ETAT.v:
                appliquer_decisions()
                ETAT.sauver()
                ips = {p.get("ip") for p in ETAT.p.values() if isinstance(p.get("ip"), str)}
            IPS_POSTES.update(ips); IPS_POSTES.intersection_update(ips)
            ecrire_sante()   # « vivant » seulement si la boucle d'acceptation tourne
    threading.Thread(target=ecrivain, daemon=True).start()
    try:
        srv.serve_forever(poll_interval=1)
    finally:
        with ETAT.v:
            ETAT.sauver(force=True)


# ------------------------------------------------------------------ SURVEILLANT (root)
def mac_presente(ip):
    """Adresse matérielle qui répond MAINTENANT pour ip (ARP frais, REACHABLE, après un ping), ou ""."""
    if not C.ipv4(ip):
        return ""
    C._sortie(["ping", "-c", "2", "-W", "1", ip])
    m = re.search(r"lladdr ([0-9a-f:]{17}).*\bREACHABLE\b", C._sortie(["ip", "neigh", "show", ip]))
    return m.group(1) if m else ""


def present(ip, mac_attendue=""):
    """Le poste est-il TOUJOURS branché ? Réponse ARP fraîche (REACHABLE) après un ping.
    Un PC qui bloque le ping répond quand même à l'ARP. Un portable parti du bureau ne répond plus :
    il est « absent », jamais isolé pour silence. Si l'adresse matérielle du poste est connue (relevée
    quand il battait), une AUTRE machine qui a repris l'adresse IP (DHCP) n'est pas « le poste présent »."""
    mac = mac_presente(ip)
    return bool(mac) and (not mac_attendue or mac == mac_attendue)


SONDE_EVEIL = ("import socket,sys\n"
               "for p in (445,135,139,3389,5985):\n"
               " s=socket.socket(); s.settimeout(0.8)\n"
               " try:\n  s.connect((sys.argv[1],p)); print('eveille'); break\n"
               " except ConnectionRefusedError:\n  print('eveille'); break\n"
               " except OSError:\n  pass\n"
               " finally:\n  s.close()\n")


def eveille(ip):
    """Le système du poste RÉPOND-il (pas seulement sa carte réseau) ? Écho ICMP, ou réponse TCP (SYN-ACK ou RST)
    sur un port Windows courant. Une carte en veille avec « ARP offload » répond à l'ARP mais à rien de tout cela :
    un poste réellement éteint ou en veille n'est jamais pris pour menteur."""
    if not C.ipv4(ip):
        return False
    if re.search(r"\b1 received\b|\b1 packets received\b", C._sortie(["ping", "-c", "1", "-W", "1", ip])):
        return True
    return "eveille" in C._sortie([sys.executable or "/usr/bin/python3", "-I", "-c", SONDE_EVEIL, ip])


RE_DUREE = re.compile(r"(\d+)(ms|d|h|m|s)")
RE_LIEN = re.compile(r'(\d{1,3}(?:\.\d{1,3}){3}) \. ([0-9a-f]{2}(?::[0-9a-f]{2}){5}) \. "?([A-Za-z0-9_.-]{1,15})"?'
                     r'((?:\s+(?:timeout|expires)\s+[0-9dhms]+)*)')


def _secondes(txt):
    return sum(int(n) * {"d": 86400, "h": 3600, "m": 60, "s": 1, "ms": 0.001}[u] for n, u in RE_DUREE.findall(txt or ""))


def _nft_txt(*args):
    try:
        return C.nft(*args).stdout or ""
    except (OSError, ValueError, AttributeError):
        return ""


def lire_src_lien(t=None):
    """Liaisons anti-usurpation apprises SUR LE TRAFIC (ensemble bridge ianpf src_lien : IPv4 . adresse matérielle .
    port, 10 min renouvelées à chaque paquet) -> [(ip, mac, port, dernier_paquet)]. Lecture seule."""
    t = t or maintenant()
    txt = _nft_txt("list", "set", "bridge", "ianpf", "src_lien")
    m = re.search(r"^\s*timeout\s+([0-9dhms]+)\s*$", txt, re.M)
    defaut = _secondes(m.group(1)) if m else 600
    out = []
    for ip, mac, port, reste in RE_LIEN.findall(txt.split("elements", 1)[1] if "elements" in txt else ""):
        to = re.search(r"timeout\s+([0-9dhms]+)", reste)
        ex = re.search(r"expires\s+([0-9dhms]+)", reste)
        duree = _secondes(to.group(1)) if to else defaut
        out.append((ip, mac, port, t - max(0.0, duree - _secondes(ex.group(1))) if ex else t))
    return out


def trafic_depuis(ip, mac, depuis, liens=None):
    """La box a-t-elle vu passer un paquet IPv4 de ce poste (même adresse matérielle si elle est connue)
    APRÈS `depuis` ? Preuve PASSIVE : un poste qui a fermé ping et ports ne la cache pas (pare-feu local)."""
    for i, m, _p, dernier in (lire_src_lien() if liens is None else liens):
        if i == ip and (not mac or m == mac) and dernier > depuis:
            return True
    return False


def _ensemble(fam, nom, motif):
    txt = _nft_txt("list", "set", fam, "ianpf", nom)
    return set(re.findall(motif, txt.split("elements", 1)[1])) if "elements" in txt else set()


RE_IP4_TXT = r"\b\d{1,3}(?:\.\d{1,3}){3}\b"
RE_MAC_TXT = r"\b[0-9a-f]{2}(?::[0-9a-f]{2}){5}\b"


def voisins6():
    """Adresses IPv6 (lien local compris) connues de la box par adresse matérielle (table des voisins)."""
    out = {}
    for l in C._sortie(["ip", "-6", "neigh", "show"]).splitlines()[:20000]:
        m = re.match(r"^([0-9a-f:]+) .*lladdr ([0-9a-f]{2}(?::[0-9a-f]{2}){5})", l)
        if m and "FAILED" not in l:
            out.setdefault(m.group(2), set()).add(m.group(1))
    return out


def mac_completable(ip, mac, liens, c=None):
    """Peut-on mettre en quarantaine l'adresse matérielle ET toutes ses adresses ? Seulement si la liaison
    (ip, mac) est apprise SUR LE TRAFIC, sur UN seul port qui n'est pas un accès Internet, sans adresse protégée ni
    adresse hors du réseau local, et si ce n'est pas l'adresse du pare-feu. Sinon : "" + raison."""
    c = c or C.lire_conf()
    if not C.RE_MAC.match(mac or "") or int(mac[:2], 16) & 1:
        return set(), "adresse matérielle invalide"
    if not any(i == ip and m == mac for i, m, _p, _d in liens):
        return set(), "liaison non apprise sur le trafic"
    ips = {i for i, m, _p, _d in liens if m == mac}
    ports = {p for i, m, p, _d in liens if m == mac}
    t = C.tables_l2(c)
    ports |= set(t.get("fdb", {}).get(mac, set()))
    if mac == t.get("brmac") or mac in t.get("brmacs", ()):
        return set(), "adresse matérielle du pare-feu"
    if len(ports) != 1 or ports & set(t.get("wans") or ()):
        return set(), "plusieurs ports ou port Internet"
    if ips & {p for p in C.protegees() if C.ipv4(p)} or not all(C.interne(i) for i in ips):
        return set(), "adresse protégée ou hors du réseau local"
    return ips, ""


def verifier_isolements(s, isolees, t=None):
    """(toutes sources d'isolement : anti-rançon, postes, IA, administrateur) : vérifie qu'AUCUNE adresse
    d'une machine isolée ne passe encore. Une machine isolée par IP seule (adresse matérielle refusée) qui garde une
    autre adresse IPv4 ou parle en IPv6 n'est pas isolée. Si l'adresse matérielle est prouvée par le trafic (un seul
    port interne, rien de protégé), l'isolement est COMPLÉTÉ (adresse matérielle : IPv4 + IPv6 ; adresses IPv4 liées)
    et ces compléments sont retirés dès que la machine est libérée ; sinon (ou s'il reste une fuite) : alerte critique.
    Renvoie True si l'état du surveillant a changé."""
    t = t or maintenant()
    comp = s.setdefault("complements", {})
    fuites_vues = s.setdefault("fuites", {})
    change = False
    actifs = {ip: v for ip, v in isolees.items() if isinstance(v, dict) and C.ipv4(ip) and v.get("applique", True)
              and (not v.get("jusqu") or v["jusqu"] > t)}
    # 1. compléments d'une machine libérée (ou dont l'isolement a expiré) : retirés
    for ip in [x for x in comp if x not in actifs]:
        k = comp.pop(ip)
        if C.RE_MAC.match(k.get("mac", "") or "") and (isolees.get(ip) or {}).get("mac") != k["mac"]:
            C.nft("delete", "element", "bridge", "ianpf", "quarantaine_mac", "{", k["mac"], "}")
        for i in k.get("ips", []):
            if C.ipv4(i) and i not in isolees:
                C.nft("delete", "element", "bridge", "ianpf", "quarantaine", "{", i, "}")
            if C.RE_MAC.match(k.get("mac", "") or ""):
                C.nft("delete", "element", "bridge", "ianpf", "quarantaine_lien", "{", k["mac"], ".", i, "}")
        change = True
    for ip in [x for x in fuites_vues if x not in actifs]:
        fuites_vues.pop(ip); change = True
    if not actifs:
        return change
    c = C.lire_conf()
    liens = lire_src_lien(t)
    q4 = _ensemble("bridge", "quarantaine", RE_IP4_TXT)
    qmac = _ensemble("bridge", "quarantaine_mac", RE_MAC_TXT)
    qvpn = _ensemble("inet", "quarantaine_vpn", RE_IP4_TXT)
    v6 = None
    for ip, v in actifs.items():
        fuites = []
        if ipaddress.IPv4Address(ip) in C.RESEAU_VPN:
            # accès VPN : une seule adresse possible (AllowedIPs /32) ; quarantaine_vpn coupe tout le tunnel sauf ping et 8444
            if ip not in qvpn:
                fuites.append("accès VPN absent de la quarantaine VPN")
        else:
            mac = v.get("mac", "") if C.RE_MAC.match(v.get("mac", "") or "") else ""
            if ip not in q4:
                fuites.append(f"{ip} absente de la quarantaine")
            if mac:
                if mac not in qmac:
                    fuites.append("adresse matérielle absente de la quarantaine")
            else:
                # isolement par IP seule : quelles adresses matérielles émettent avec cette IP ?
                cands = {m for i, m, _p, _d in liens if i == ip}
                deja = (comp.get(ip) or {}).get("mac", "")
                if deja and deja in qmac:
                    cands = set()   # déjà complété : couvert
                for m in sorted(cands):
                    # deux adresses matérielles pour la même IP en 10 min : on ne choisit pas, alerte seulement
                    ips, refus = mac_completable(ip, m, liens, c) if len(cands) == 1 else (set(), "plusieurs adresses matérielles")
                    if not refus:
                        dur = int(v["jusqu"] - t) if v.get("jusqu") else 0
                        to = ["timeout", f"{max(dur, 1)}s"] if dur else []
                        ok = C.nft("add", "element", "bridge", "ianpf", "quarantaine_mac", "{", m, *to, "}").returncode == 0
                        for i in sorted(ips):
                            ok = C.nft("add", "element", "bridge", "ianpf", "quarantaine", "{", i, *to, "}").returncode == 0 and ok
                            C.nft("add", "element", "bridge", "ianpf", "quarantaine_lien", "{", m, ".", i, *to, "}")
                            C._sortie(["conntrack", "-D", "-s", i])
                        comp[ip] = {"mac": m, "ips": sorted(ips), "ts": int(t)}
                        change = True
                        C.evenement("critique", "isolement", ip, "msg.isolement_complete", auteur="box", ip=ip,
                                    adresses=", ".join(sorted(ips))[:120])
                        if not ok:
                            fuites.append("complément refusé par le pare-feu")
                    else:
                        autres = sorted({i for i, mm, _p, _d in liens if mm == m and i != ip and i not in q4})
                        if v6 is None:
                            v6 = voisins6()
                        fuites.append(f"isolement PARTIEL (IP seule : {refus})")
                        if autres:
                            fuites.append("autres adresses IPv4 : " + ", ".join(autres[:8]))
                        if v6.get(m):
                            fuites.append("IPv6 : " + ", ".join(sorted(v6[m])[:4]))
                        recents = sorted({i for i, mm, _p, d in liens if mm == m and i != ip and d > float(v.get("ts", 0)) + 5})
                        if recents:
                            fuites.append("trafic vu APRÈS l'isolement depuis " + ", ".join(recents[:8]))
                if not cands and not (deja and deja in qmac):
                    fuites.append("isolement PARTIEL (IP seule) : IPv6 et autres adresses de la machine non couvertes")
        sig = f"{v.get('ts', 0)}|" + "|".join(fuites)
        if fuites and fuites_vues.get(ip) != sig:
            fuites_vues[ip] = sig
            change = True
            texte = "; ".join(fuites)
            C.evenement("critique", "isolement", ip, "msg.isolement_partiel", auteur="box", ip=ip, fuites=texte[:120])
            conseil = ("" if c.get("SWITCH_COUPURE", "non") == "oui" else
                       " Activez la coupure du port du switch (page Switch) ou débranchez la machine.")
            C.prevenir(f"{C.nom_machine(ip)} : isolement PARTIEL",
                       f"La machine {C.nom_machine(ip)} est isolée, mais tout ne passe pas encore par la quarantaine : "
                       f"{texte}.{conseil}")
        elif not fuites and ip in fuites_vues:
            fuites_vues.pop(ip); change = True
    return change


def verifier_adresses(s, isolees, t=None):
    """(nftables ne sait pas compter des valeurs distinctes par clé : fait ici, sur src_lien) :
    1. une adresse matérielle qui s'attribue plus de IPS_PAR_MAC_MAX adresses IPv4 sur un même port (accaparement des
       adresses libres : les PC qui démarrent ensuite sont jetés comme usurpateurs) -> événement + notification ; les
       équipements déclarés (serveurs critiques, DHCP, mail, enregistreurs, passerelle, DNS, pare-feu, serveurs de la
       page Postes Windows) sont exemptés. Pas d'isolement automatique : un point d'accès en ARP mandataire ferait pareil.
    2. une machine isolée par son adresse matérielle qui apparaît sous une NOUVELLE adresse IPv4 : l'adresse est ajoutée à
       l'isolement (quarantaine + liaison), notée dans les compléments et retirée à la libération (verifier_isolements).
    Renvoie True si l'état du surveillant a changé."""
    t = t or maintenant()
    change = False
    liens = lire_src_lien(t)
    if not liens:
        return False
    c = C.lire_conf()
    # ---- 1. trop d'adresses pour une même machine sur un même port
    exempts = set(C.protegees_ia(c))
    try:
        r = reglages()
        exempts |= {i for i in r.get("serveurs", []) if C.ipv4(i)}
    except Exception:
        pass
    par = {}
    for ip, mac, port, _d in liens:
        par.setdefault((mac, port), set()).add(ip)
    vus = s.setdefault("ips_mac", {})
    for (mac, port), ips in par.items():
        cle = f"{mac}|{port}"
        if len(ips) <= IPS_PAR_MAC_MAX or ips & exempts:
            continue
        avant = vus.get(cle) or {}
        if t - avant.get("t", 0) < IPS_PAR_MAC_RAPPEL and len(ips) <= avant.get("n", 0):
            continue
        vus[cle] = {"t": int(t), "n": len(ips)}
        change = True
        liste = ", ".join(sorted(ips, key=lambda x: ipaddress.IPv4Address(x))[:12])
        C.evenement("important", "anomalie", sorted(ips)[0], "msg.adresses_nombreuses", auteur="box", mac=mac, port=port,
                    n=len(ips), ips=liste[:120])
        C.prevenir(f"Une machine s'attribue {len(ips)} adresses",
                   f"L'adresse matérielle {mac} (port {port}) émet avec {len(ips)} adresses IPv4 en 10 min : {liste}. "
                   f"Une machine qui accapare les adresses libres empêche les autres PC d'avoir du réseau. À vérifier.")
    for cle in [k for k, v in vus.items() if t - (v or {}).get("t", 0) > 2 * IPS_PAR_MAC_RAPPEL]:
        vus.pop(cle); change = True
    # ---- 2. machine isolée sous une nouvelle adresse
    comp = s.setdefault("complements", {})
    actifs = {ip: v for ip, v in isolees.items() if isinstance(v, dict) and C.ipv4(ip) and v.get("applique", True)
              and (not v.get("jusqu") or v["jusqu"] > t) and ipaddress.IPv4Address(ip) not in C.RESEAU_VPN}
    if not actifs:
        return change
    q4 = None
    prot = {p for p in C.protegees() if C.ipv4(p)} | {i for i, raison in C.protegees_ia(c).items() if raison != "poste_admin"}
    for ip, v in actifs.items():
        mac = v.get("mac", "") if C.RE_MAC.match(v.get("mac", "") or "") else (comp.get(ip) or {}).get("mac", "")
        if not C.RE_MAC.match(mac or ""):
            continue
        nouvelles = {i for i, m, _p, _d in liens if m == mac and i != ip and C.interne(i) and i not in prot
                     and i not in isolees and ipaddress.IPv4Address(i) not in C.RESEAU_VPN}
        if not nouvelles:
            continue
        if q4 is None:
            q4 = _ensemble("bridge", "quarantaine", RE_IP4_TXT)
        nouvelles -= q4
        if not nouvelles:
            continue
        dur = int(v["jusqu"] - t) if v.get("jusqu") else 0
        to = ["timeout", f"{max(dur, 1)}s"] if dur else []
        for i in sorted(nouvelles):
            C.nft("add", "element", "bridge", "ianpf", "quarantaine", "{", i, *to, "}")
            C.nft("add", "element", "bridge", "ianpf", "quarantaine_lien", "{", mac, ".", i, *to, "}")
            C._sortie(["conntrack", "-D", "-s", i])
        k = comp.setdefault(ip, {"mac": mac, "ips": [], "ts": int(t)})
        k.setdefault("mac", mac)
        k["ips"] = sorted(set(k.get("ips", [])) | nouvelles)
        change = True
        C.evenement("critique", "isolement", ip, "msg.isolement_complete", auteur="box", ip=ip,
                    adresses=", ".join(sorted(nouvelles))[:120])
    return change


def approuve(p, d=None):
    """Poste appairé par un code UNIQUE (fait pour lui par l'administrateur), ou approuvé dans la page
    Postes Windows. Un poste d'avant ce correctif (sans « type_code ») reste approuvé (aucune régression)."""
    d = d if isinstance(d, dict) else {}
    return d.get("approuve") is True or (isinstance(p, dict) and p.get("type_code", "unique") != "deploiement")


def postes_lus():
    """postes.json vient du récepteur (moins privilégié) : revalidé ici."""
    out = {}
    dec = lire_json(DECISIONS, {}).get("postes", {})
    dec = dec if isinstance(dec, dict) else {}
    for pid, p in lire_json(POSTES, {}).items():
        if not RE_POSTE.fullmatch(str(pid)) or not isinstance(p, dict):
            continue
        ip = p.get("ip", "")
        if not C.ipv4(ip):
            continue
        inc = [i for i in p.get("incidents", []) if isinstance(i, dict) and isinstance(i.get("id"), int)][-INCIDENTS_MAX:]
        out[pid] = {"ip": ip, "nom": str(p.get("nom", pid))[:40], "etat": p.get("etat") if p.get("etat") in ETATS else "nouveau",
                    "approuve": approuve(p, dec.get(pid)),
                    "vu": p.get("vu") if isinstance(p.get("vu"), (int, float)) else 0,
                    "vu_sain": p.get("vu_sain") if isinstance(p.get("vu_sain"), (int, float)) else 0,
                    "arret": p.get("arret") if p.get("arret") in ARRETS else "",
                    "arret_ts": p.get("arret_ts") if isinstance(p.get("arret_ts"), (int, float)) else 0,
                    "incidents": inc, "vu_admin": incident_vu(dec.get(pid))}
    return out


def relayer_journal():
    """Événements écrits par le récepteur : liste fermée de clés, paramètres bornés."""
    permis = {"msg.poste_appaire", "msg.poste_retire", "msg.poste_code_refuse", "msg.poste_jeton_refuse",
              "msg.poste_service_arrete", "msg.poste_incident", "msg.poste_rafale", "msg.poste_pem_premiere_fois",
              "msg.poste_pem_hors_heures", "msg.poste_pem_hors_liste", "msg.poste_arret", "msg.poste_arret_refuse",
              "msg.poste_defi_refuse", "msg.postes_appairages_nombreux"}
    try:
        os.rename(A_JOURNALISER, A_JOURNALISER + ".lu")
    except OSError:
        return
    lignes = lire_lignes(A_JOURNALISER + ".lu", 2 * 1024 * 1024)[-500:]
    try:
        os.remove(A_JOURNALISER + ".lu")
    except OSError:
        pass
    vus = collections.Counter()
    for l in lignes:
        try:
            e = json.loads(l)
        except ValueError:
            continue
        if not isinstance(e, dict) or e.get("cle") not in permis or e.get("gravite") not in ("info", "important", "critique"):
            continue
        vus[e["cle"]] += 1
        if e["cle"] in ("msg.poste_jeton_refuse", "msg.poste_code_refuse", "msg.poste_arret", "msg.poste_arret_refuse",
                        "msg.poste_defi_refuse") and vus[e["cle"]] > 5:
            continue   # pas d'inondation du journal
        params = {k: str(v)[:120] for k, v in (e.get("params") or {}).items() if re.fullmatch(r"[a-z_]{1,20}", str(k))}
        machine = str(e.get("machine", "box"))[:64]
        C.evenement(e["gravite"], "poste", machine if C.ipv4(machine) else "box", e["cle"], auteur="box", **params)


def decider(ouverts, r, t):
    """Décision d'isolement sur les incidents non acquittés d'un poste. Renvoie (motif, incident) ou None (alerte seule).
    - appât touché : isolement fort si « Isoler un poste attaqué » est coché (et l'incident reçu après l'avoir coché) ;
    - renommages en série : jamais seuls, même répétés (un long renommage en lot légitime produit une rafale toutes les
      30 s). Isolement seulement si « isoler_rafale » est coché et qu'au moins rafale_signaux signaux convergent dans
      les rafale_convergence_min dernières minutes, dont au moins une rafale ET au moins un appât touché. Tous reçus
      après que la case a été cochée."""
    appats = [i for i in ouverts if i.get("type") != "renommages_masse"]
    if r["isoler_compromis"]:
        recents = [i for i in appats if recu(i) >= r["isoler_compromis_depuis"]]
        if recents:
            return "compromis", recents[-1]
    if r["isoler_rafale"]:
        depuis = max(t - r["rafale_convergence_min"] * 60, r["isoler_rafale_depuis"])
        signaux = [i for i in ouverts if recu(i) >= depuis]
        rafales = [i for i in signaux if i.get("type") == "renommages_masse"]
        if rafales and len(rafales) < len(signaux) and len(signaux) >= r["rafale_signaux"]:
            return "rafale", rafales[-1]
    return None


def surveillant(une_fois=False, depart=None):
    depart = maintenant() if depart is None else depart   # délai de grâce au démarrage (box redémarrée)
    s = lire_json(SURV, {})
    for k in ("isoles", "acquitte", "absents", "presence", "signales", "muet_signale", "liberes", "macs", "arrets_faux",
              "complements", "fuites", "iso_non_approuves", "sature_signale", "ips_mac"):
        s[k] = s[k] if isinstance(s.get(k), dict) else {}
    disjoncte = 0.0
    verif = 0.0
    while True:
        try:
            relayer_journal()
        except OSError:
            pass
        r = reglages()
        postes = postes_lus()
        isolees = C.charger_etat()["isolees"]
        t = maintenant()
        change = False
        # 1. libérations faites par l'administrateur (bouton « libérer » existant) -> incidents acquittés
        for pid in list(s["isoles"]):
            v = s["isoles"][pid]
            iso = isolees.get(v.get("ip"))
            # isolement limité dans le temps (renommages en série) arrivé à échéance = libéré, comme par le bouton
            if pid not in postes or not isinstance(iso, dict) or (iso.get("jusqu") and iso["jusqu"] <= t):
                if pid in postes:
                    # TOUS les incidents connus à la libération sont acquittés, y compris ceux arrivés pendant
                    # l'isolement (sinon : isolé pour silence, incident pendant l'isolement, « Libérer »,
                    # ré-isolé aussitôt ; il fallait libérer deux fois)
                    connus = max([i["id"] for i in postes[pid]["incidents"]] or [0])
                    s["acquitte"][pid] = max(int(s["acquitte"].get(pid, 0)), int(v.get("incident", 0)), connus)
                    s["liberes"][pid] = int(t)   # même granularité que « vu_sain » (secondes entières)
                s["isoles"].pop(pid)
                change = True
        # adresse matérielle de chaque poste relevée quand il BAT (battement de moins de 2 min) ; une
        # autre machine qui reprend son adresse IP n'est jamais isolée à sa place
        for pid, p in postes.items():
            if p["vu"] and t - p["vu"] < 120 and (s["macs"].get(pid, {}).get("ip") != p["ip"]
                                                 or t - s["macs"].get(pid, {}).get("t", 0) > 3600):
                m = mac_presente(p["ip"])
                if m:
                    ancien = s["macs"].get(pid) or {}
                    s["macs"][pid] = {"ip": p["ip"], "mac": m, "t": int(t)}
                    # changement d'adresse IP du poste -> adresse matérielle d'AVANT gardée 1 h : un battement
                    # « compromis » venu d'une autre machine (jeton volé) ne fait pas isoler l'adresse d'un tiers
                    if ancien.get("ip") and ancien.get("ip") != p["ip"] and C.RE_MAC.match(ancien.get("mac", "") or ""):
                        s["macs"][pid]["avant"] = ancien["mac"]
                    elif ancien.get("avant") and ancien.get("ip") == p["ip"] and t - ancien.get("t", 0) < 3600:
                        s["macs"][pid]["avant"] = ancien["avant"]
                    change = True
        # « Incident vu » (alerte seule) : acquitté sans isolement
        for pid, p in postes.items():
            if p["vu_admin"] > int(s["acquitte"].get(pid, 0)):
                s["acquitte"][pid] = p["vu_admin"]
                change = True
        for k in ("acquitte", "signales", "muet_signale", "liberes", "absents", "presence", "macs", "arrets_faux"):
            for pid in [x for x in s[k] if x not in postes]:
                s[k].pop(pid)
                change = True
        # 2. poste compromis -> isolement fort sur appât touché ; renommages en série -> alerte seule, sauf réglage
        #    explicite ET signaux convergents (isolement « faible », limité dans le temps). Un incident reçu avant que
        #    l'isolement ait été coché n'isole jamais.
        for pid, p in postes.items():
            if pid in s["isoles"]:
                continue
            acquitte = int(s["acquitte"].get(pid, 0))
            ouverts = [i for i in p["incidents"] if i["id"] > acquitte]
            dernier = max([i["id"] for i in ouverts] or [0])
            if p["etat"] != "compromis" or dernier <= int(s["signales"].get(pid, 0)):
                continue
            decision = decider(ouverts, r, t)
            if not decision:
                s["signales"][pid] = dernier   # alerte seule : examinée une fois, jamais isolée plus tard pour elle seule
                change = True
                continue
            i = decision[1]
            vpn = ipaddress.IPv4Address(p["ip"]) in C.RESEAU_VPN
            # l'adresse visée doit être celle du POSTE (adresse matérielle relevée quand il battait),
            # pas celle d'une machine quelconque d'où vient un battement signé d'un jeton volé
            connue = s["macs"].get(pid) or {}
            ref = connue.get("avant") or (connue.get("mac") if connue.get("ip") == p["ip"] else "")
            vue = mac_presente(p["ip"]) if ref and not vpn else ""
            if ref and vue and vue != ref:
                C.evenement("critique", "poste", p["ip"], "msg.poste_autre_machine", auteur="box", poste=p["nom"])
                C.prevenir(f"Poste {p['nom']} : alerte venue d'une autre machine",
                           f"Le poste {p['nom']} se déclare attaqué depuis l'adresse {p['ip']}, mais c'est une autre "
                           "machine (adresse matérielle différente) qui y répond. Aucun isolement automatique : vérifiez "
                           "ce poste et cette adresse, puis isolez à la main si besoin.")
                s["signales"][pid] = dernier
                change = True
                continue
            # poste appairé par un code de déploiement et pas encore approuvé -> plafond PROPRE
            if not p["approuve"]:
                recents = [x for x in s["iso_non_approuves"].values() if isinstance(x, (int, float))
                           and t - x < PLAFOND_NON_APPROUVES[1]]
                if len(recents) >= PLAFOND_NON_APPROUVES[0]:
                    C.evenement("critique", "poste", p["ip"], "msg.poste_non_approuve_plafond", auteur="box",
                                poste=p["nom"], processus=i.get("processus") or "?")
                    C.prevenir(f"Poste {p['nom']} (non approuvé) se déclare attaqué",
                               f"Le poste {p['nom']} ({p['ip']}), appairé par un code de déploiement et pas encore "
                               "approuvé, se déclare attaqué. Plusieurs postes non approuvés viennent déjà d'être "
                               "isolés : celui-ci ne l'est pas automatiquement (protection contre de faux postes). "
                               "Vérifiez-le et isolez-le à la main si besoin ; approuvez vos postes dans « Postes Windows ».")
                    s["signales"][pid] = dernier
                    change = True
                    continue
            rafale = decision[0] == "rafale"
            motif = "motif.poste_rafale" if rafale else "motif.poste_compromis"
            params = {} if rafale else {"processus": i.get("processus") or "?"}
            if C.isoler(p["ip"], motif, "poste", auteur="box", force="faible" if rafale else "forte",
                        approuve=p["approuve"], poste=p["nom"], **params):
                s["isoles"][pid] = {"ip": p["ip"], "ts": t, "motif": decision[0], "incident": dernier}
                if not p["approuve"]:
                    s["iso_non_approuves"][pid] = t
                if vpn:
                    # poste en VPN isolé -> quarantaine_vpn (tout le tunnel sauf ping et battements) ;
                    # connexions déjà ouvertes VERS lui purgées aussi (C.isoler purge celles qu'il a ouvertes)
                    C._sortie(["conntrack", "-D", "-d", p["ip"]])
            else:
                # « me prévenir seulement », adresse protégée ou plafond : alerte UNE fois par incident
                s["signales"][pid] = dernier
            change = True
        # 3. poste muet (agent tué de force ?) -> isolement, seulement s'il est toujours branché
        if r["isoler_muet"]:
            delai = r["delai_muet_s"]
            grace = max(ARRET_GRACE_BANC if C.lire_conf().get("MODE") == "banc" else ARRET_GRACE, 3 * delai)
            muets, arret_a_verifier = [], set()
            cache_liens = []

            def liens_arret():
                if not cache_liens:
                    cache_liens.append(lire_src_lien(t))
                return cache_liens[0]
            for pid, p in postes.items():
                if pid in s["isoles"] or not p["vu_sain"] or s["muet_signale"].get(pid) == p["vu"]:
                    continue
                libere = s["liberes"].get(pid, 0)
                if libere and p["vu_sain"] < libere:
                    continue   # libéré : il doit de nouveau se déclarer sain avant d'être surveillé
                if t - p["vu"] > 86400:
                    continue   # silence de plus d'un jour = au-delà d'un bail DHCP, l'adresse n'est plus sûre
                if p["arret"] in ("extinction", "veille") and p["arret_ts"] >= p["vu"]:
                    # arrêt propre annoncé après le dernier battement. Un « arrêt » forgé (jeton volé) ne
                    # rend plus le poste invisible : passé le délai de grâce, s'il est TOUJOURS ÉVEILLÉ (répond au
                    # ping ou en TCP, pas seulement à l'ARP), l'arrêt était faux -> traité comme muet
                    if t - p["arret_ts"] < grace:
                        # un poste « en veille » que la box voit ÉMETTRE (trafic après l'annonce) n'attend
                        # pas le délai de grâce : vérifié dès le délai de silence
                        if t - p["arret_ts"] < delai or not trafic_depuis(p["ip"], (s["macs"].get(pid) or {}).get("mac", "")
                                                                          if (s["macs"].get(pid) or {}).get("ip") == p["ip"] else "",
                                                                          p["arret_ts"] + ARRET_TRAFIC_MARGE, liens_arret()):
                            continue
                    arret_a_verifier.add(pid)
                if t - max(p["vu"], depart, libere) < delai:
                    s["presence"].pop(pid, None)
                    continue
                if ipaddress.IPv4Address(p["ip"]) in C.RESEAU_VPN:
                    continue   # portable en VPN : présence non vérifiable, jamais isolé pour silence
                muets.append(pid)
            # le disjoncteur (beaucoup de postes muets d'un coup = panne de la BOX, pas un rançongiciel)
            # ne s'applique plus au simple nombre de muets (3 agents tués suffisaient à tout désarmer) : seulement
            # quand le RÉCEPTEUR lui-même ne tourne plus. Un réseau coupé rend les postes « absents » (pas d'ARP) :
            # ils ne sont de toute façon jamais isolés. Le plafond d'isolements forts (C.PLAFOND_FORT) reste la borne.
            en_defaut, raison, dernier_refus = sante_recepteur(t) if muets else (False, "", 0.0)
            if muets and en_defaut and t - depart > VIVANT_MAX:
                if t - disjoncte > 3600:
                    C.evenement("critique", "poste", "box", "msg.postes_disjoncteur", auteur="box", n=len(muets))
                    if raison != "recepteur_arrete":
                        C.prevenir("Postes Windows : récepteur des battements en défaut",
                                   f"Le récepteur des battements ne rend plus le service ({raison}). {len(muets)} poste(s) "
                                   "sans battement ne sont PAS isolés pour silence. Redémarrez la machine du pare-feu si cela dure.")
                    disjoncte = t
                muets = []
            # le récepteur a refusé une connexion (plus de place, ou poste connu bloqué par la limite) DEPUIS
            # le dernier battement de ce poste -> son silence peut venir de la box : jamais isolé, alerte à la place
            gardes = [pid for pid in muets if dernier_refus and dernier_refus >= postes[pid]["vu"] - 5]
            if gardes:
                muets = [pid for pid in muets if pid not in gardes]
                cle_sat = str(int(dernier_refus) // 3600)
                if s["sature_signale"].get("h") != cle_sat:
                    s["sature_signale"]["h"] = cle_sat
                    C.evenement("critique", "poste", "box", "msg.postes_recepteur_sature", auteur="box", n=len(gardes))
                    C.prevenir("Postes Windows : récepteur des battements saturé",
                               f"Le récepteur des battements a refusé des connexions faute de place : {len(gardes)} poste(s) "
                               "sans battement ne sont PAS isolés pour silence (ils ont peut-être été empêchés de battre). "
                               "Cherchez la machine qui occupe le port des postes (8444).")
                    change = True
            liens = liens_arret() if any(pid in arret_a_verifier for pid in muets) else None
            for pid in muets:
                p = postes[pid]
                mac = (s["macs"].get(pid) or {}).get("mac", "") if (s["macs"].get(pid) or {}).get("ip") == p["ip"] else ""
                if pid in arret_a_verifier and not eveille(p["ip"]) and not (
                        liens is not None and trafic_depuis(p["ip"], mac, p["arret_ts"] + ARRET_TRAFIC_MARGE, liens)):
                    s["presence"].pop(pid, None)
                    continue   # vraiment éteint ou en veille (ni sonde, ni trafic vu par la box) : rien à faire
                if present(p["ip"], mac):
                    n = s["presence"].get(pid, 0) + 1
                    s["presence"][pid] = n
                    if n >= 2:   # deux contrôles de présence d'affilée
                        dernier = max([i["id"] for i in p["incidents"]] or [0])
                        if pid in arret_a_verifier and s["arrets_faux"].get(pid) != p["arret_ts"]:
                            s["arrets_faux"][pid] = p["arret_ts"]
                            C.evenement("critique", "poste", p["ip"], "msg.poste_arret_faux", auteur="box", poste=p["nom"])
                        if C.isoler(p["ip"], "motif.poste_muet", "poste", auteur="box", force="forte", approuve=p["approuve"], poste=p["nom"],
                                    minutes=int((t - p["vu"]) // 60)):
                            s["isoles"][pid] = {"ip": p["ip"], "ts": t, "motif": "muet", "incident": dernier}
                        else:
                            s["muet_signale"][pid] = p["vu"]
                        s["presence"].pop(pid, None)
                    change = True
                else:
                    s["presence"].pop(pid, None)
                    if s["absents"].get(pid, 0) < p["vu"]:
                        C.evenement("info", "poste", p["ip"], "msg.poste_absent", auteur="box", poste=p["nom"])
                        s["absents"][pid] = t
                        change = True
        # 4. Aucune adresse d'une machine isolée (toutes sources) ne doit encore passer
        if t - verif >= VERIF_ISOLEMENTS_S:
            verif = t
            try:
                if isolees or s["complements"] or s["fuites"]:
                    change = verifier_isolements(s, isolees, t) or change
                # adresses par machine et par port ; machine isolée sous une nouvelle adresse
                change = verifier_adresses(s, isolees, t) or change
            except Exception as x:   # le contrôle ne doit jamais arrêter le surveillant
                print("contrôle des isolements :", type(x).__name__, x, file=sys.stderr, flush=True)
        if change:
            ecrire_json(SURV, s, 0o644)
        if une_fois:
            return s
        attendre_message(5)


def _mtime(chemin):
    try:
        return os.stat(chemin).st_mtime_ns
    except OSError:
        return None


def attendre_message(maxi):
    """Réveil du surveillant dès qu'un message est rangé par le récepteur (postes.json réécrit : tout de suite pour
    un poste qui passe « compromis »), au plus tard après `maxi` secondes (délais « poste muet »).
    Avec un simple sommeil de 5 s, jusqu'à 5 s perdues avant l'isolement d'un poste attaqué.
    Un stat() tous les 0,2 s : aucun canal nouveau du récepteur (sans droits) vers le surveillant (root)."""
    avant = _mtime(POSTES)
    fin = time.monotonic() + maxi
    while time.monotonic() < fin:
        time.sleep(0.2)
        if _mtime(POSTES) != avant:
            return True
    return False


# ------------------------------------------------------------------ ACTIONS (appelées par ianpf_action.py, root)
class Refus(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _ecrire_etc(chemin, v):
    """Fichiers de /etc/ianpf/postes : root, lisibles par le groupe ianpf-postes (0640)."""
    ecrire_json(chemin, v, 0o640)
    try:
        import grp
        os.chown(chemin, 0, grp.getgrnam("ianpf-postes").gr_gid)
    except (ImportError, KeyError, OSError):
        pass


def _pid(p):
    v = p.get("poste")
    if not isinstance(v, str) or not RE_POSTE.fullmatch(v):
        raise Refus("parametre")
    return v


def action(p):
    """Liste fermée d'opérations. Retourne un dict ; lève Refus(code)."""
    op = p.get("op")
    if op == "etat":
        return etat_pour_interface()
    if op == "code":
        typ = p.get("type")
        n = p.get("max", 1)
        h = p.get("heures", 24)
        if typ not in ("unique", "deploiement") or not isinstance(n, int) or not isinstance(h, int) \
                or not 1 <= n <= 500 or not 1 <= h <= 72:
            raise Refus("parametre")
        if typ == "unique":
            n = 1
        codes = lire_json(CODES, {}).get("codes", {})
        codes = {k: v for k, v in codes.items() if isinstance(v, dict) and v.get("expire", 0) > maintenant()}
        if len(codes) >= 20:
            raise Refus("trop_de_codes")
        while True:
            brut = "".join(secrets.choice(ALPHABET) for _ in range(16))
            if brut[:4] not in codes:
                break
        codes[brut[:4]] = {"k": cle_code(brut), "cree": int(maintenant()), "expire": int(maintenant() + h * 3600),
                           "max": n, "type": typ}
        _ecrire_etc(CODES, {"codes": codes})
        affiche = "-".join(brut[i:i + 4] for i in range(0, 16, 4))
        return {"code": affiche, "expire": codes[brut[:4]]["expire"], "max": n, "empreinte": empreinte_cert()}
    if op == "code_revoquer":
        cid = p.get("id")
        codes = lire_json(CODES, {}).get("codes", {})
        if not isinstance(cid, str) or cid not in codes:
            raise Refus("parametre")
        codes.pop(cid)
        _ecrire_etc(CODES, {"codes": codes})
        return {}
    if op == "reglages":
        brut = p.get("reglages")
        if not isinstance(brut, dict):
            raise Refus("parametre")
        r = {k: v for k, v in reglages().items()}
        if "outils" in brut:
            if not isinstance(brut["outils"], list) or any(o not in OUTILS for o in brut["outils"]):
                raise Refus("parametre")
            r["outils"] = [o for o in OUTILS if o in brut["outils"]]
        for k in ("admins", "serveurs", "exceptions"):
            if k in brut:
                if not isinstance(brut[k], list) or len(brut[k]) > 256 or any(not ip_lan(x) for x in brut[k]):
                    raise Refus("adresse")
                r[k] = sorted(set(brut[k]))
        if "delai_muet_s" in brut:
            mini = 20 if conf().get("MODE") == "banc" else 120
            if not isinstance(brut["delai_muet_s"], int) or not mini <= brut["delai_muet_s"] <= 86400:
                raise Refus("parametre")
            r["delai_muet_s"] = brut["delai_muet_s"]
        if "apprentissage_jours" in brut:
            if not isinstance(brut["apprentissage_jours"], int) or not 0 <= brut["apprentissage_jours"] <= 60:
                raise Refus("parametre")
            r["apprentissage_jours"] = brut["apprentissage_jours"]
        if "heures" in brut:
            h = brut["heures"]
            if not (isinstance(h, list) and len(h) == 2 and all(isinstance(x, int) and 0 <= x <= 24 for x in h) and h[0] < h[1]):
                raise Refus("parametre")
            r["heures"] = h
        if "jours" in brut:
            if not isinstance(brut["jours"], list) or any(not isinstance(x, int) or not 1 <= x <= 7 for x in brut["jours"]):
                raise Refus("parametre")
            r["jours"] = sorted(set(brut["jours"]))
        for k in ("isoler_compromis", "isoler_muet", "isoler_rafale"):
            if k in brut:
                if not isinstance(brut[k], bool):
                    raise Refus("parametre")
                # (re)coché : seuls les incidents reçus à partir de maintenant pourront isoler
                if k != "isoler_muet" and brut[k] and not r[k]:
                    r[k + "_depuis"] = int(maintenant())
                r[k] = brut[k]
        for k, (mini, maxi, _d) in BORNES_RAFALE.items():
            if k in brut:
                v = brut[k]
                if not isinstance(v, int) or isinstance(v, bool) or not mini <= v <= maxi:
                    raise Refus("parametre")
                r[k] = v
        _ecrire_etc(REGLAGES, r)
        return {"changes": sorted(brut)}
    if op == "poste":
        pid = _pid(p)
        dec = lire_json(DECISIONS, {})
        dec.setdefault("postes", {})
        d = dec["postes"].setdefault(pid, {})
        quoi = p.get("quoi")
        if quoi == "renommer":
            nom = p.get("nom")
            if not isinstance(nom, str) or not RE_NOM.fullmatch(nom):
                raise Refus("parametre")
            d["nom"] = nom
        elif quoi == "retirer":
            d["retire"] = True
        elif quoi == "approuver":
            d["approuve"] = True   # poste appairé par un code de déploiement, reconnu par l'administrateur
        elif quoi == "terminer_apprentissage":
            d["apprentissage_fin"] = int(maintenant())
        elif quoi == "prolonger_apprentissage":
            j = p.get("jours")
            if not isinstance(j, int) or not 1 <= j <= 30:
                raise Refus("parametre")
            d["apprentissage_fin"] = int(maintenant() + j * 86400)
        elif quoi == "autoriser_ip":
            ip = p.get("ip")
            if not ip_lan(ip):
                raise Refus("adresse")
            d["exceptions"] = sorted(set(liste_ip(d.get("exceptions", [])) + [ip]))[:256]
        elif quoi == "retirer_ip":
            ip = p.get("ip")
            d["exceptions"] = [x for x in liste_ip(d.get("exceptions", [])) if x != ip]
        elif quoi == "acquitter":
            # « Incident vu » : alerte seule acquittée, sans isolement ; numéro d'incident connu de ce poste seulement
            n = p.get("incident")
            poste = lire_json(POSTES, {}).get(pid, {})
            ids = [i.get("id") for i in poste.get("incidents", []) if isinstance(i, dict)] if isinstance(poste, dict) else []
            if not isinstance(n, int) or isinstance(n, bool) or n not in ids:
                raise Refus("parametre")
            d["vu"] = max(incident_vu(d), n)
        else:
            raise Refus("parametre")
        dec["postes"] = {k: v for k, v in dec["postes"].items() if RE_POSTE.fullmatch(k) and isinstance(v, dict)}
        _ecrire_etc(DECISIONS, dec)
        return {"fait": quoi}
    raise Refus("parametre")


def jusqu(iso):
    """Échéance d'un isolement (0 = jusqu'à « Libérer »)."""
    v = iso.get("jusqu") if isinstance(iso, dict) else 0
    return int(v) if isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0 else 0


def etat_pour_interface():
    """Vue de l'interface : jamais de jeton, d'empreinte de jeton ni de clé de code."""
    brut = lire_json(POSTES, {})
    dec = lire_json(DECISIONS, {}).get("postes", {})
    surv = lire_json(SURV, {})
    isolees = C.charger_etat()["isolees"]
    r = reglages()
    t = maintenant()
    postes = []
    for pid, p in brut.items():
        if not RE_POSTE.fullmatch(str(pid)) or not isinstance(p, dict):
            continue
        d = dec.get(pid, {}) if isinstance(dec.get(pid, {}), dict) else {}
        if d.get("retire"):
            continue
        fin = d.get("apprentissage_fin") if isinstance(d.get("apprentissage_fin"), (int, float)) \
            else p.get("cree", t) + r["apprentissage_jours"] * 86400
        ip = p.get("ip", "") if C.ipv4(p.get("ip", "")) else ""
        vu = p.get("vu", 0) if isinstance(p.get("vu"), (int, float)) else 0
        etat = p.get("etat") if p.get("etat") in ETATS else "nouveau"
        if ip and ip in isolees and (not jusqu(isolees[ip]) or jusqu(isolees[ip]) > t):
            affiche = "isole"
        elif etat == "compromis":
            affiche = "compromis"
        elif p.get("arret") in ("extinction", "veille"):
            affiche = "eteint"
        elif vu and t - vu > r["delai_muet_s"]:
            affiche = "muet"
        elif etat == "sain":
            affiche = "sain"
        else:
            affiche = "nouveau"
        exc = liste_ip(d.get("exceptions", []))
        props = [e for e in p.get("propositions", []) if isinstance(e, dict) and ip_lan(e.get("ip"))
                 and e.get("ip") not in exc and e.get("ip") not in r["admins"] + r["serveurs"] + r["exceptions"]]
        blocs = [e for e in p.get("blocages", []) if isinstance(e, dict) and ip_lan(e.get("ip")) and e.get("ip") not in exc]
        postes.append({
            "id": pid, "nom": str(d.get("nom") or p.get("nom") or pid)[:40], "ip": ip, "etat": affiche,
            "vu": time.strftime("%Y-%m-%d %H:%M", time.localtime(vu)) if vu else "—",
            "apprentissage": fin > t, "apprentissage_fin": time.strftime("%Y-%m-%d", time.localtime(fin)),
            "agent": str(p.get("agent", "?"))[:16], "systeme": str(p.get("systeme", "?"))[:16],
            "defender": p.get("defender", {}) if isinstance(p.get("defender"), dict) else {},
            "pare_feu": p.get("pare_feu", {}) if isinstance(p.get("pare_feu"), dict) else {},
            "appats": p.get("appats", {}) if isinstance(p.get("appats"), dict) else {},
            "incidents": [i for i in p.get("incidents", []) if isinstance(i, dict)][-5:],
            "propositions": props[:30], "blocages": blocs[:30],
            "asr_audit": [{"regle": e.get("regle"), "exe": e.get("exe"), "n": e.get("n", 1)}
                          for e in p.get("asr_audit", []) if isinstance(e, dict)][:30],
            "vu_admin": incident_vu(d), "isolement_jusqu": jusqu(isolees.get(ip)) if ip else 0,
            "outils_vus": [OUTILS[o][0] for o in p.get("outils_vus", []) if o in OUTILS],
            "exceptions": exc, "isole_par_poste": pid in surv.get("isoles", {}),
            "approuve": approuve(p, d), "type_code": "deploiement" if p.get("type_code") == "deploiement" else "unique",
        })
    postes.sort(key=lambda x: ({"isole": 0, "compromis": 1, "muet": 2}.get(x["etat"], 5), x["nom"]))
    conso = lire_json(COMPTEURS, {}).get("conso")   # consommations persistantes du récepteur
    conso = conso if isinstance(conso, dict) else {}
    codes = [{"id": k, "expire": time.strftime("%Y-%m-%d %H:%M", time.localtime(v.get("expire", 0))),
              "max": v.get("max", 1), "type": v.get("type", "unique"),
              "utilises": max(conso.get(k, 0) if isinstance(conso.get(k, 0), int) else 0,
                              sum(1 for p in brut.values() if isinstance(p, dict) and p.get("code") == k))}
             for k, v in lire_json(CODES, {}).get("codes", {}).items() if isinstance(v, dict) and v.get("expire", 0) > t]
    recus = []
    for l in lire_lignes(RECUS)[-10:]:   # donnée du récepteur (moins privilégié) : schéma revalidé
        try:
            x = json.loads(l)
        except ValueError:
            continue
        if isinstance(x, dict):
            recus.append({"t": str(x.get("t", ""))[:20], "ip": x.get("ip") if C.ipv4(str(x.get("ip", ""))) else "?",
                          "chemin": x.get("chemin") if x.get("chemin") in ("/v1/appairer", "/v1/battement", "/v1/arret") else "?",
                          "corps": x.get("corps") if isinstance(x.get("corps"), dict) else {},
                          "resultat": x.get("resultat") if isinstance(x.get("resultat"), int) else 0})
    return {"postes": postes, "reglages": r, "codes": codes, "empreinte": empreinte_cert(),
            "outils": [{"id": k, "nom": v[0], "processus": v[1]} for k, v in OUTILS.items()],
            "recus": recus[::-1], "port": int(C.lire_conf().get("POSTES_PORT", "8444") or 8444),
            "box_ip": C.lire_conf().get("BOX_IP", "")}


if __name__ == "__main__":
    # Appel égaré hors root = sortie propre AVANT toute écriture
    if sys.argv[1:2] != ["recepteur"]:
        sys.modules["ianpf_variables"].exiger_root("ianpf_postes.py")
    quoi = sys.argv[1] if len(sys.argv) > 1 else ""
    if quoi == "recepteur":
        recepteur()
    elif quoi == "surveillant":
        surveillant()
    elif quoi == "action" and len(sys.argv) > 2:
        try:
            print(json.dumps({"ok": True, **action(json.loads(sys.argv[2]))}, ensure_ascii=False, indent=1))
        except Refus as e:
            print(json.dumps({"ok": False, "erreur": e.code}))
            sys.exit(1)
    elif quoi == "empreinte":
        print(empreinte_cert())
    else:
        print(__doc__ or "usage : ianpf_postes.py recepteur | surveillant | action '<json>' | empreinte")
        sys.exit(2)
