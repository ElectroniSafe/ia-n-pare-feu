#!/usr/bin/env python3
# IA-N Pare-feu — APERÇU LOCAL de l'interface d'administration, SANS box (Windows, macOS, Linux).
# Sert l'interface réelle (ui/ianpf_ui.py, gabarits, styles, traductions) sur http://127.0.0.1:8765
# avec des données de DÉMONSTRATION en mémoire : ~70 événements sur 7 jours, 1 machine isolée,
# appareils, sauvegardes, portail relié, propositions de l'assistant IA.
# Le service d'actions root est remplacé par un faux client en mémoire (aucune commande système,
# aucun fichier écrit hors d'un dossier temporaire) ; la connexion est contournée (session d'aperçu).
#
# GARDE-FOUS : refus de démarrer sur une vraie box (/etc/ianpf présent) ou en root ; écoute sur
# 127.0.0.1 seulement ; rien n'est importé de /opt. Cet outil n'est PAS installé sur la box.
#
# Utilisation :   python outils/apercu-interface.py            (fastapi, uvicorn, jinja2 requis)
#                 python outils/apercu-interface.py --port 8766
# Pages : /  /recit  /recit?p=7  /alertes  /appareils  /reglages  /sauvegardes  /ia  /mises-a-jour
#         /portail  /transparence  /politique-securite  /a-propos  /guide  /connexion  /interfaces
#         /installation?etape=1..4  /confirmer
#         /adresses  /pays  /postes  /regles  /regles/edition?id=r1  /objets  /nat  /vpn  /vpn/utilisateur/direction
#         /vpn/groupes  /vpn/sites  /vpn/ipsec  /vpn/journal  /vpn/reglages   (box en mode pont, PME de démonstration ;
#         modifications gardées en mémoire, code à 6 chiffres : n'importe quels 6 chiffres)
# Forcer pour une capture (mémorisé ensuite par cookie, comme dans l'interface) :
#   ?theme=clair | ?theme=sombre | ?theme=auto       ?lang=fr | ?lang=de | ?lang=ga | …
#   ?mode=simple | ?mode=avance                      ex. http://127.0.0.1:8765/?theme=sombre&lang=en&mode=avance
# États de la page /portail (APERÇU seulement, pour les captures de la notice ; jamais mémorisés) :
#   /portail?portail=non_relie     box non reliée (formulaire « Relier »)
#   /portail?portail=code          code de récupération montré UNE fois (juste après « Relier »)
# Licence : GPL-3.0-or-later
import argparse, base64, calendar, contextvars, datetime, json, os, random, re, sys, tempfile, time

# ------------------------------------------------------------------ garde-fous
# Un /etc/ianpf VIDE n'est pas une box (porte de construction : dossier masqué par un tmpfs vide) ;
# tout autre cas (fichier, lien, dossier non vide ou illisible) = refus.
def _vraie_box():
    if not os.path.lexists("/etc/ianpf"):
        return False
    try:
        return os.path.islink("/etc/ianpf") or not os.path.isdir("/etc/ianpf") or bool(os.listdir("/etc/ianpf"))
    except OSError:
        return True


if _vraie_box():
    raise SystemExit("apercu-interface : /etc/ianpf existe — refus de démarrer sur une vraie box.")
if hasattr(os, "geteuid") and os.geteuid() == 0:
    raise SystemExit("apercu-interface : refus de tourner en root.")

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.dirname(ICI)
TMP = tempfile.mkdtemp(prefix="ianpf-apercu-")
CONF = os.path.join(TMP, "ianpf.conf")
with open(CONF, "w", encoding="utf-8") as f:
    f.write('MODE="apercu"\nBOX_IP="192.168.10.1"\nPASSERELLE="192.168.10.254"\nISOLEMENT_AUTO="oui"\n'
            'ZONES_STRICTES="oui"\nSTATS_ANONYMES="oui"\nLISTE_BLANCHE=""\nLANGUE="fr"\nALERTE_COURRIEL=""\n'
            'APPAT_PREFIXE="~$ianpf-7c2e"\nSEUIL_FICHIERS_MINUTE="40"\nSEUIL_BALAYAGE_CIBLES="25"\n'
            # ports du pont (mode pont) : lus par les pages Adresses, Règles et VPN de l'aperçu
            'BOX_RESEAU="192.168.10.0/24"\nPONT="br-ianpf"\nPORT_WAN="enp1s0"\nPORT_LAN="enp2s0"\nPORT_CAM="enp3s0"\n'
            'PORT_SRV="enp4s0"\nPOSTES_PORT="8444"\n')
os.environ["IANPF_CONF"] = CONF
os.environ["IANPF_LANGUES"] = os.path.join(RACINE, "ui", "langues")
os.environ["IANPF_ACTION_SOCK"] = os.path.join(TMP, "aucun.sock")
os.environ["IANPF_INVENTAIRE"] = os.path.join(TMP, "inventaire.json")
sys.path.insert(0, os.path.join(RACINE, "agent"))
sys.path.insert(0, os.path.join(RACINE, "ui"))

# ------------------------------------------------------------------ données de démonstration
import ianpf_commun as C0   # texte_fr : motifs rangés en français par l'agent, comme sur une vraie box
random.seed(7)
MAINTENANT = time.time()
ISOLEE = "192.168.10.23"
PC = ["192.168.10.11", "192.168.10.14", "192.168.10.18", "192.168.10.23", "192.168.10.31", "192.168.10.42"]
CAMS = ["192.168.20.11", "192.168.20.12", "192.168.20.15"]
MAC_CAM_ENTREPOT = "a4:14:37:8c:22:d0"
INTERNET = ["203.0.113.17", "198.51.100.44", "192.0.2.88", "203.0.113.205", "198.51.100.9"]
DOMAINES = ["cdn-update.example", "secure-login.example", "invoice-portal.example", "track.example", "dl.example"]
SIGNATURES = ["ET SCAN Nmap SYN scan", "ET POLICY SMBv1 use", "ET EXPLOIT Possible RDP brute force",
              "ET MALWARE Suspicious TLS SNI"]


MOTIF = {"n": "320", "fichier": "compta/budget-2026.xlsx.locked"}


def _evt(ts, gravite, type_, machine, cle, auteur="agent", **params):
    return {"t": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(ts)), "ts": ts, "gravite": gravite, "type": type_,
            "machine": machine, "cle": cle, "params": {k: str(v) for k, v in params.items()}, "auteur": auteur, "texte": ""}


def evenements_demo():
    ev = []
    for _i in range(64):
        ts = MAINTENANT - random.random() ** 1.3 * 7 * 86400
        r = random.random()
        if r < .34:
            ev.append(_evt(ts, "info", "menace-bloquee", random.choice(PC), "msg.menace_bloquee", dst=random.choice(INTERNET)))
        elif r < .56:
            ev.append(_evt(ts, "important", "dns", random.choice(PC), "msg.dns_bloque", nom=random.choice(DOMAINES)))
        elif r < .70:
            cam = random.choice(CAMS)
            ev.append(_evt(ts, "info", "zone", cam, "msg.zone_bloquee", src=cam, dst=random.choice(PC)))
        elif r < .86:
            ev.append(_evt(ts, "important", "alerte", random.choice(INTERNET), "msg.alerte", sig=random.choice(SIGNATURES)))
        else:
            ev.append(_evt(ts, "important", "bannissement", random.choice(INTERNET), "msg.banni",
                           raison=C0.texte_fr("motif.balayage", {"sig": random.choice(SIGNATURES)})))
    ev.append(_evt(MAINTENANT - 6.4 * 3600, "critique", "rancon", ISOLEE, "msg.isolee",
                   raison=C0.texte_fr("motif.rancon_masse", MOTIF), force="forte"))
    ev.append(_evt(MAINTENANT - 6.5 * 3600, "important", "rancon", ISOLEE, "msg.indice_appat", fichier="~$ianpf-7c2e-budget.xlsx"))
    ev.append(_evt(MAINTENANT - 2.2 * 86400, "important", "inventaire", "192.168.10.57", "inv.msg.nouveau",
                   nom="IMPRIMANTE-RDC", mac="3c:2a:f4:51:0e:9b"))
    ev.append(_evt(MAINTENANT - 1.4 * 86400, "important", "inventaire", "192.168.10.64", "inv.msg.nouveau",
                   nom="iPhone", mac="f0:99:b6:2c:41:7e"))
    ev.append(_evt(MAINTENANT - 3.1 * 86400, "critique", "mot-de-passe", "192.168.20.15", "inv.msg.mdp_trouve",
                   mac=MAC_CAM_ENTREPOT, compte="admin"))
    ev.append(_evt(MAINTENANT - 40 * 60, "info", "admin", "192.168.10.11", "msg.connexion", auteur="interface"))
    ev.append(_evt(MAINTENANT - 5 * 86400, "info", "demarrage", "", "msg.demarrage", n=0))
    # refus « équipement déclaré » (bouton « Couper quand même ») et listes non à jour
    ev.append(_evt(MAINTENANT - 3 * 3600, "important", "switch", "192.168.30.5", "switch.refus_serveur", ip="192.168.30.5"))
    ev.append(_evt(MAINTENANT - 9 * 3600, "important", "systeme", "", "msg.listes_non_a_jour", source="suricata",
                   depuis="2026-12-01T04:10:00", motif="telechargement"))
    # échec du changement des listes anti-spam de tiers
    ev.append(_evt(MAINTENANT - 2 * 3600, "important", "admin", "box", "msg.courrier_tiers_echec", auteur="administrateur"))
    # cause du bannissement de 203.0.113.45 (carte « Adresses bannies »)
    ev.append(_evt(MAINTENANT - 10 * 60, "important", "bannissement", "203.0.113.45", "msg.banni",
                   raison=C0.texte_fr("motif.balayage", {"sig": SIGNATURES[0]})))
    ev.sort(key=lambda e: e["ts"])
    return ev


def inventaire_demo():
    a = {}
    def app(mac, ip, nom, fab, zone, cat, jours, mdp=None, initial=True, classe=""):
        a[mac] = {"ip": ip, "nom": nom, "fabricant": fab, "zone": zone, "categorie": cat, "port": "", "classe": classe,
                  "premiere": MAINTENANT - jours * 86400, "derniere": MAINTENANT - random.randint(60, 7200),
                  "initial": initial, "confirme": True, "vues": 40}
        if mdp:
            a[mac]["mdp"] = mdp
    # noms annoncés sur le réseau (DHCP / mDNS / NetBIOS), comme les relève l'inventaire
    app("00:1b:21:3a:4f:10", "192.168.10.11", "PC-DIRECTION", "Dell Inc.", "pc", "pc", 60)
    app("00:1b:21:3a:4f:14", "192.168.10.14", "PC-COMPTA-01", "Dell Inc.", "pc", "pc", 60)
    app("00:1b:21:3a:4f:18", "192.168.10.18", "PC-ACCUEIL", "Lenovo", "pc", "pc", 60)
    app("00:1b:21:3a:4f:23", ISOLEE, "", "Dell Inc.", "pc", "pc", 60)            # nom remonté par l'agent du poste
    app("00:1b:21:3a:4f:31", "192.168.10.31", "PORTABLE-COMMERCIAL", "HP Inc.", "pc", "pc", 40)
    app("00:1b:21:3a:4f:42", "192.168.10.42", "", "Lenovo", "pc", "pc", 20)        # aucun nom : fabricant + type
    app("3c:2a:f4:51:0e:9b", "192.168.10.57", "IMPRIMANTE-RDC", "HP Inc.", "pc", "objet", 2.2, initial=False,
        classe="HP LaserJet Printer")
    app("f0:99:b6:2c:41:7e", "192.168.10.64", "iPhone", "Apple, Inc.", "pc", "objet", 1.4, initial=False, classe="iPhone")
    app("a4:14:37:8c:22:10", "192.168.20.11", "CAM-PARKING", "Hikvision", "cameras", "camera", 60)
    app("a4:14:37:8c:22:12", "192.168.20.12", "CAM-ENTREE", "Hikvision", "cameras", "camera", 60,
        mdp={"resultat": "aucun", "quand": MAINTENANT - 4 * 86400, "compte": ""})
    app(MAC_CAM_ENTREPOT, "192.168.20.15", "", "Hikvision", "pc", "camera", 30,
        mdp={"resultat": "trouve", "quand": MAINTENANT - 3.1 * 86400, "compte": "admin"})
    app("b8:27:eb:10:20:30", "192.168.30.5", "NAS-FICHIERS", "Synology", "serveurs", "pc", 60)
    return {"version": 2, "maj": MAINTENANT, "appareils": a, "objets": {}}


# nom donné par l'administrateur (noms.json), postes remontés par l'agent Windows (postes.json), ports du switch
NOMS = {MAC_CAM_ENTREPOT: "CAM-ENTREPOT"}
POSTES = {"postes": {"p-7c2e01": {"ip": ISOLEE, "nom_poste": "PC-COMPTA-02", "utilisateur": "s.bernard"},
                     "p-7c2e02": {"ip": "192.168.10.14", "nom_poste": "PC-COMPTA-01", "utilisateur": "c.leroy"}}}
PORTS = {"00:1b:21:3a:4f:23": {"switch": "SW-RDC", "port": "Gi1/0/12"}, MAC_CAM_ENTREPOT: {"switch": "SW-RDC", "port": "Gi1/0/3"}}


def gmt(ts):
    return time.strftime("@GMT-%Y.%m.%d-%H.%M.%S", time.gmtime(ts))


def instantanes_demo():
    t0 = int(MAINTENANT) // 900 * 900
    ts = [t0 - k * 900 for k in range(96)]                                     # 24 h : toutes les 15 minutes
    ts += [t0 // 3600 * 3600 - h * 3600 for h in range(24, 7 * 24)]           # jusqu'à 7 jours : une par heure
    ts += [t0 // 86400 * 86400 - j * 86400 for j in range(7, 30)]             # jusqu'à 30 jours : une par jour
    ts += [t0 // 86400 * 86400 - m * 30 * 86400 for m in range(1, 7)]         # puis une par mois (6 mois)
    return [gmt(t) for t in sorted(set(ts))]


INSTANTANES = instantanes_demo()
FICHIERS = {
    "evenements": "\n".join(json.dumps(e, ensure_ascii=False) for e in evenements_demo()),
    "etat": json.dumps({"isolees": {ISOLEE: {"depuis": time.strftime("%Y-%m-%d %H:%M", time.localtime(MAINTENANT - 6.4 * 3600)),
                                               "cle": "motif.rancon_masse", "params": MOTIF, "raison": C0.texte_fr("motif.rancon_masse", MOTIF)}},
                        "bannies": {}, "historique": []}),
    "listes-maj": time.strftime("%Y-%m-%dT%H:%M", time.localtime(MAINTENANT - 3 * 3600)),
    "inventaire": json.dumps(inventaire_demo()),
    "ia-etat": json.dumps({"derniere": time.strftime("%Y-%m-%d %H:%M", time.localtime(MAINTENANT - 2 * 3600)),
                           "analyse": "Activité concentrée sur PC-COMPTA-02 (isolé) : renommages massifs sur le "
                                      "partage comptabilité. Les autres alertes correspondent à des balayages Internet "
                                      "habituels, bloqués en amont."}),
    "ia-propositions": json.dumps([
        {"id": "a1b2c3d4e5f6", "statut": "attente", "type": "bloquer_ip", "cible": "203.0.113.17",
         "titre": "", "detail": "14 tentatives de connexion RDP en 10 minutes depuis cette adresse."},
        {"id": "0f9e8d7c6b5a", "statut": "attente", "type": "conseil", "cible": "", "titre": "Caméra hors de sa zone",
         "detail": "CAM-ENTREPOT est branchée sur le port des PC : la déplacer sur le port caméras."},
        {"id": "5e4d3c2b1a09", "statut": "attente", "type": "isoler", "cible": "192.168.30.5", "titre": "",
         "detail": "Trafic inhabituel vers l'extérieur (démonstration : serveur critique, donc machine protégée)."}]),
    # la mise à jour des signatures d'attaques a échoué (ClamAV, elle, est à jour)
    "signatures-etat": json.dumps({"suricata": {"dernier_succes": "2026-12-01T04:10:00", "dernier_echec": "2026-12-09T04:10:00"},
                                   "clamav": {"dernier_succes": "2026-12-09T03:00:00", "dernier_echec": None}}),
    "maj-etat": json.dumps({"courante": "0.4.0", "precedente": "0.3.2", "date": "2026-12-01T09:12:44",
                            "version_max_installee": "0.4.0", "op_type": "installation", "op_version": "0.4.0",
                            "op_statut": "reussie", "op_fin": "2026-12-01T09:14:02"}),
    # canal des correctifs de sécurité (0.4.3) : vérifié il y a 2 h, à jour, dernier correctif installé il y a 3 jours
    "maj-securite": json.dumps({"mode": "auto", "resultat": "ok", "cause": "", "dernier_essai": MAINTENANT - 7200,
                                "dernier_succes": MAINTENANT - 7200, "version_sure": "0.4.3", "attente": "",
                                "version_courante": "0.4.3", "sources": ["GitHub"], "installee": "0.4.3",
                                "installee_avant": "0.4.2", "dernier_install_resultat": "installee",
                                "dernier_install": MAINTENANT - 3 * 86400}),
    "stats-envoyes": json.dumps({"t": "2026-12-07T03:12:09", "adresse": "https://stats.example/api/v1", "resultat": "200",
                                 "corps": {"id": "3f6c…", "evenement": "actif", "jour": "2026-12-07", "version": "0.4.0",
                                           "langue": "fr", "offre": "gratuit", "alertes_traitees": 41, "menaces_bloquees": 1312}}),
    "portail-envoyes": json.dumps({"t": "2026-12-07T06:00:02", "adresse": "https://portail.example/api", "resultat": "200",
                                   "corps": {"type": "rapport", "version": "0.4.0", "alertes_24h": 12}}),
    "ia-envoyes": "",
    "noms": json.dumps(NOMS),
    "postes": json.dumps(POSTES),
    "switch-ports": json.dumps(PORTS),
}
# démonstration : IA locale déjà installée par le bouton « Installer l'IA locale » (propositions visibles) ;
# « Désinstaller » puis « Installer » rejoue l'installation simulée
IA_CONF = {"fournisseur": "locale", "droits": "lecture", "adresse": "http://127.0.0.1:11434", "modele": "qwen3:1.7b"}
IA_CLES = set()            # fournisseurs dont une clé est « enregistrée » (jamais la clé elle-même)
IA_LOCALE = {"debut": 0, "etape": "pret"}
VERDICT_DEMO = {"possible": True, "raison": "", "modele": "qwen3:1.7b", "nom": "Qwen3 1.7 B", "a_telecharger_mo": 2770,
                "libre_mo": 180000, "necessaire_mo": 9000, "lent": False, "carte": "", "ram_mo": 16384, "version": "0.40.17"}


def ia_locale_etat():
    """État au FORMAT de agent/ianpf_ia_locale.etat() ; progression simulée sur 30 s, puis « prête »."""
    e = {"etape": IA_LOCALE["etape"], "en_cours": False, "erreur": "", "modele": "qwen3:1.7b", "nom": "Qwen3 1.7 B",
         "version": "0.40.17", "fait_mo": 0, "total_mo": 0, "pourcent": 0, "installee": False, "verdict": dict(VERDICT_DEMO)}
    if IA_LOCALE["debut"]:
        x = (time.time() - IA_LOCALE["debut"]) / 30
        if x >= 1:
            IA_LOCALE.update(debut=0, etape="pret")
            IA_CONF.update(fournisseur="locale", adresse="http://127.0.0.1:11434", modele="qwen3:1.7b")
        else:
            e.update(en_cours=True, etape="telechargement" if x < 0.8 else "test", pourcent=int(x * 100),
                     fait_mo=int(2770 * x), total_mo=2770)
    if IA_LOCALE["etape"] == "pret":
        e.update(etape="pret", installee=True, pourcent=100)
    return e
ELEVEES = {}
# Actions sensibles : la table EXACTE du vrai service (agent/ianpf_action.py, SENSIBLES : None = toujours,
# sinon condition par opération), importée telle quelle pour ne jamais diverger. Simple import : aucune
# fonction du service n'est appelée, aucune socket n'est ouverte.
from ianpf_action import SENSIBLES, CODE_FRAIS, DUREE_CODE_FRAIS
FRAIS_APERCU = {}   # session -> [heure du code, déjà servi ?] : même règle « code frais » que le vrai service 
PROTEGEES_APERCU = ("192.168.10.11", "192.168.30.5")   # postes admin + serveurs critiques de la démonstration


def _sensible(action, p):
    if action not in SENSIBLES:
        return False
    cond = SENSIBLES[action]
    return cond is None or bool(cond(p))


# ------------------------------------------------------------------ modules de l'interface (données de démonstration)
# Réponses au FORMAT EXACT des fonctions de l'agent (ianpf_adresses.op_etat, ianpf_pays.etat_interface,
# ianpf_postes.etat_pour_interface, ianpf_regles.etat_pour_interface, ianpf_vpn.a_vpn_etat…). Constantes et
# fonctions PURES seulement (listes de pays, catalogue des outils, validation et simulation des règles) :
# aucune n'écrit de fichier ni ne lance de commande. Les modifications restent en mémoire (perdues à l'arrêt).
import copy, hashlib
import ianpf_pays as PAYS_MOD
import ianpf_postes as POSTES_MOD
import ianpf_regles as RG
import ianpf_vpn as VPN_MOD


def _conf_demo():
    c = {}
    for l in open(CONF, encoding="utf-8").read().splitlines():
        if "=" in l:
            k, v = l.split("=", 1)
            c[k.strip()] = v.strip().strip('"')
    return c


def _h(*morceaux, n=16):
    """Identifiant hexadécimal stable (démonstration)."""
    return hashlib.sha256("|".join(map(str, morceaux)).encode()).hexdigest()[:n]


# ---- Adresses IP (mode pont : un réseau, zones par port du pont)
PORT_ZONE = {"internet": "enp1s0", "pc": "enp2s0", "cameras": "enp3s0", "serveurs": "enp4s0"}
BOX_INTERNET = {"mac": "e4:9e:12:6a:03:b1", "ip": "192.168.10.254", "nom": "Box Internet", "fabricant": "Sagemcom"}
ADR = {
    "dhcp": {"etat": "oui", "debut": "192.168.10.100", "fin": "192.168.10.199", "bail_h": 12, "dns_local": True,
             "arme_depuis": 0.0, "reprendre": True},
    "reservations": {"00:1b:21:3a:4f:10": {"ip": "192.168.10.11", "zone": "pc", "depuis": MAINTENANT - 50 * 86400},
                     "00:1b:21:3a:4f:14": {"ip": "192.168.10.14", "zone": "pc", "depuis": MAINTENANT - 50 * 86400},
                     "3c:2a:f4:51:0e:9b": {"ip": "192.168.10.57", "zone": "pc", "depuis": MAINTENANT - 2 * 86400},
                     "a4:14:37:8c:22:10": {"ip": "192.168.20.11", "zone": "cameras", "depuis": MAINTENANT - 40 * 86400},
                     "b8:27:eb:10:20:30": {"ip": "192.168.30.5", "zone": "serveurs", "depuis": MAINTENANT - 60 * 86400}},
    "zones_noms": {"serveurs": "Baie serveurs"},
    # baux distribués par la box (adresse matérielle -> bail) : les PC sans réservation
    "baux": {"00:1b:21:3a:4f:18": ("192.168.10.18", "PC-ACCUEIL"), "00:1b:21:3a:4f:23": (ISOLEE, "PC-COMPTA-02"),
             "00:1b:21:3a:4f:31": ("192.168.10.31", "PORTABLE-COMMERCIAL"), "f0:99:b6:2c:41:7e": ("192.168.10.64", "iPhone")},
}


def _dns_local(nom):
    s = re.sub(r"[^a-z0-9-]+", "-", nom.lower()).strip("-")
    return f"{s}.lan" if s else ""


def adresses_etat():
    c = _conf_demo()
    inv = json.loads(FICHIERS["inventaire"])["appareils"]
    noms = json.loads(FICHIERS["noms"])
    sw = {inv[m]["ip"]: f'{v["switch"]} {v["port"]}' for m, v in json.loads(FICHIERS["switch-ports"]).items() if m in inv}
    isolees = set(json.loads(FICHIERS["etat"]).get("isolees", {}))
    machines = []
    for mac in sorted(set(inv) | set(ADR["reservations"]) | set(noms)):
        a, r = inv.get(mac, {}), ADR["reservations"].get(mac)
        bail_ip, bail_nom = ADR["baux"].get(mac, ("", ""))
        bail = {"ip": bail_ip, "exp": MAINTENANT + 9 * 3600, "nom": bail_nom} if bail_ip else None
        ip = bail_ip or a.get("ip", "") or (r or {}).get("ip", "")
        nom = noms.get(mac, "")
        nom_reseau = a.get("nom") or bail_nom
        nom_dns = nom or nom_reseau
        machines.append({
            "mac": mac, "ip": ip, "nom": nom, "nom_reseau": nom_reseau, "fabricant": a.get("fabricant", ""),
            "zone": a.get("zone", ""), "port": PORT_ZONE.get(a.get("zone", ""), ""), "port_switch": sw.get(ip, ""),
            "derniere": a.get("derniere", 0), "reservation": r, "bail": bail, "isolee": ip in isolees, "conflit": False,
            "dns": _dns_local(nom_dns) if (r or bail) and nom_dns else "", "aleatoire": bool(int(mac[:2], 16) & 2),
            "categorie": a.get("categorie", "")})
    b = BOX_INTERNET
    machines.append({"mac": b["mac"], "ip": b["ip"], "nom": b["nom"], "nom_reseau": "", "fabricant": b["fabricant"],
                     "zone": "internet", "port": PORT_ZONE["internet"], "port_switch": "", "derniere": MAINTENANT - 30,
                     "reservation": None, "bail": None, "isolee": False, "conflit": False, "dns": "", "aleatoire": False,
                     "categorie": "routeur"})
    ports = []
    for cle, zone in (("PORT_WAN", "internet"), ("PORT_LAN", "pc"), ("PORT_CAM", "cameras"), ("PORT_SRV", "serveurs")):
        iface = c.get(cle, "")
        ports.append({"iface": iface, "cle": cle, "zone": zone, "etat": "up", "nom_zone": ADR["zones_noms"].get(zone, ""),
                      "n": sum(1 for m in machines if m["port"] == iface)})
    ports.append({"iface": "enp5s0", "cle": "", "zone": "autre", "etat": "down", "nom_zone": "", "n": 0})
    d = ADR["dhcp"]
    pl = [{"id": "pont", "iface": c.get("PONT", ""), "reseau": c.get("BOX_RESEAU", ""), "debut": d["debut"], "fin": d["fin"],
           "passerelle": c.get("PASSERELLE", ""), "dns": c.get("BOX_IP", ""), "bail_h": d["bail_h"]}] if d["etat"] == "oui" else []
    return {
        "mode": "pont", "box_ip": c.get("BOX_IP", ""), "passerelle": c.get("PASSERELLE", ""), "reseau": c.get("BOX_RESEAU", ""),
        "domaine": "lan", "serveurs_declares": [c.get("BOX_IP", "")],
        "dhcp": {**d, "service": True, "plages": pl,
                 "proposition": {"debut": "192.168.10.100", "fin": "192.168.10.199", "n": 100}},
        "machines": machines, "ports": ports, "zones_routeur": [], "zones_noms": dict(ADR["zones_noms"]),
        "detections": {"pirates": {}, "conflits": {}, "box_internet": {},
                       "fixes": {"00:1b:21:3a:4f:42": {"ip": "192.168.10.42", "dans_plage": False, "nom": "",
                                                       "t": MAINTENANT - 3 * 3600}}},
        "noms_locaux": True, "switch": True, "bail_min_max": [1, 168],
    }


def adresses_action(p):
    op = p.get("op", "")
    if op == "etat":
        return adresses_etat()
    mac = str(p.get("mac", "")).lower()
    if op == "reserver":
        if not re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", mac) or not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", str(p.get("ip", ""))):
            return {"ok": False, "erreur": "ip"}
        if any(r["ip"] == p["ip"] and m != mac for m, r in ADR["reservations"].items()):
            return {"ok": False, "erreur": "ip_reservee"}
        ADR["reservations"][mac] = {"ip": p["ip"], "zone": p.get("zone", "pc"), "depuis": time.time()}
        return {"ok": True, "conseil": ADR["dhcp"]["etat"] != "oui"}
    if op == "supprimer":
        return {"ok": ADR["reservations"].pop(mac, None) is not None, "erreur": "absente"}
    if op == "zone_nom":
        z, nom = str(p.get("zone", "")), str(p.get("nom", "")).strip()[:32]
        if nom:
            ADR["zones_noms"][z] = nom
        else:
            ADR["zones_noms"].pop(z, None)
        return {"ok": True}
    if op == "zone_ports":
        return {"ok": True, "change": False}
    if op == "dhcp_regler":
        ADR["dhcp"].update(debut=str(p.get("debut", "")), fin=str(p.get("fin", "")), bail_h=int(p.get("bail_h", 12)))
        return {"ok": True}
    if op == "dhcp_activer":
        ADR["dhcp"]["etat"] = "oui"
        return {"ok": True, "etat": "oui", "serveurs": []}
    if op == "dhcp_desactiver":
        ADR["dhcp"]["etat"] = "non"
        return {"ok": True}
    if op == "sonder":
        c = _conf_demo()
        return {"ok": True, "serveurs": [{"nom": "IA-N Pare-feu", "mac": "00:e0:4c:68:01:2a", "serveur": c.get("BOX_IP", ""),
                                          "port": c.get("PORT_LAN", ""), "declare": True, "cote": "local"}]}
    if op == "exporter":
        noms = json.loads(FICHIERS["noms"])
        lignes = ["adresse_materielle;adresse_ip;nom;zone"]
        for m in sorted(set(ADR["reservations"]) | set(noms)):
            r = ADR["reservations"].get(m, {})
            lignes.append(f'{m};{r.get("ip", "")};{noms.get(m, "")};{r.get("zone", "")}')
        return {"ok": True, "csv": "\r\n".join(lignes) + "\r\n", "n": len(lignes) - 1}
    if op == "importer":
        n = sum(1 for l in str(p.get("csv", "")).splitlines()[1:] if l.strip())
        return {"ok": True, "applique": True, "n": n}
    return {"ok": False, "erreur": "parametre"}


# ---- Blocage par pays (base DB-IP simulée : tous les pays connus ont des données)
PAYS = {
    "politique": {"version": 1, "actif": True,
                  "entrant": {"bloques": ["CN", "KP", "RU"], "seulement": [], "services": []},
                  "sortant": {"bloques": ["KP"], "zones": ["pc", "cameras"], "journal": True},
                  "liste_blanche": ["198.51.100.0/24"]},
    "applique": True,
    "compteurs": {"CN": {"entrant": 2384, "sortant": 0}, "RU": {"entrant": 1917, "sortant": 0},
                  "KP": {"entrant": 12, "sortant": 3}, "BR": {"entrant": 0, "sortant": 0}},
}


def pays_etat():
    meta = {"pays": {cc: [1, 1] for cc in PAYS_MOD.CONTINENT_DE}}
    return {"politique": copy.deepcopy(PAYS["politique"]), "pays": PAYS_MOD.liste_pays(meta),
            "compteurs": copy.deepcopy(PAYS["compteurs"]), "seul": 0, "blanche": 46,
            "depuis": int(MAINTENANT - 34 * 86400),
            "base": {"source": "https://download.db-ip.com/free/dbip-country-lite-2026-12.csv.gz",
                     "quand": int(MAINTENANT - 6 * 86400), "pays": len(meta["pays"]), "plages": 612408, "lignes": 612408,
                     "essai": False, "sha256": _h("dbip-2026-12", n=64)},
            "nb_pays_base": len(meta["pays"]), "applique": PAYS["applique"], "sans_donnees": [], "mode": "pont",
            "zones": list(PAYS_MOD.ZONES_PONT), "prereglages": copy.deepcopy(PAYS_MOD.PREREGLAGES), "maj_en_cours": False,
            "attribution": {"texte": PAYS_MOD.ATTRIBUTION, "url": PAYS_MOD.URL_ATTRIBUTION, "licence": PAYS_MOD.LICENCE_BASE}}


def pays_action(p):
    op = p.get("op")
    if op == "etat":
        return pays_etat()
    if op == "politique":
        try:
            PAYS["politique"] = PAYS_MOD.valider_politique(p.get("politique"))   # validation pure (aucun effet)
        except PAYS_MOD.Refus as e:
            return {"ok": False, "erreur": e.code}
        PAYS["applique"] = PAYS["politique"]["actif"]
        return {"ok": True}
    if op == "retirer":
        PAYS["applique"] = False
        PAYS["politique"]["actif"] = False
        return {"ok": True}
    if op == "maj":
        return {"ok": True}
    return {"ok": False, "erreur": "parametre"}


# ---- Postes Windows (agent IA-N pour Windows)
def _poste(pid, nom, ip, etat, vu_s, **x):
    p = {"id": pid, "nom": nom, "ip": ip, "etat": etat,
         "vu": time.strftime("%Y-%m-%d %H:%M", time.localtime(MAINTENANT - vu_s)),
         "apprentissage": False, "apprentissage_fin": time.strftime("%Y-%m-%d", time.localtime(MAINTENANT - 20 * 86400)),
         "agent": "1.2.0", "systeme": "10.0.22631",
         "defender": {"temps_reel": True, "cloud": True, "cfa": "bloque", "asr": {"bloque": 14, "audit": 2, "arret": 0},
                      "falsification": True, "mode": "actif", "signatures_jours": 0, "strategie": False},
         "pare_feu": {"regles": "appliquees", "profils_actifs": 3, "doublon_script": False},
         "appats": {"poses": 24, "surveilles": 24}, "incidents": [], "propositions": [], "blocages": [], "asr_audit": [],
         "outils_vus": [], "exceptions": [], "isole_par_poste": False}
    p.update(x)
    return p


POSTES_MODULE = {
    "postes": [
        _poste("p7c2e01a4b3", "PC-COMPTA-02", ISOLEE, "isole", 6.4 * 3600, isole_par_poste=True,
               incidents=[{"id": "i" + _h("inc1", n=8), "type": "appat_renomme", "lieu": "documents",
                           "processus": "facture_scan.exe", "arret": "fait", "heure": int(MAINTENANT - 6.4 * 3600)},
                          {"id": "i" + _h("inc2", n=8), "type": "appat_modifie", "lieu": "bureau",
                           "processus": "facture_scan.exe", "arret": "fait", "heure": int(MAINTENANT - 6.4 * 3600 + 4)}]),
        _poste("p7c2e02c91d", "PC-COMPTA-01", "192.168.10.14", "sain", 90,
               blocages=[{"ip": "192.168.10.42", "service": "smb", "n": 7}], outils_vus=["TeamViewer"]),
        _poste("p7c2e03f05e", "PC-DIRECTION", "192.168.10.11", "sain", 240, apprentissage=True,
               apprentissage_fin=time.strftime("%Y-%m-%d", time.localtime(MAINTENANT + 3 * 86400)),
               defender={"temps_reel": True, "cloud": True, "cfa": "audit", "asr": {"bloque": 9, "audit": 7, "arret": 0},
                         "falsification": True, "mode": "actif", "signatures_jours": 1, "strategie": False},
               pare_feu={"regles": "apprentissage", "profils_actifs": 3, "doublon_script": False},
               propositions=[{"ip": "192.168.30.5", "service": "smb", "n": 42},
                             {"ip": "192.168.10.18", "service": "rdp", "n": 3}],
               asr_audit=[{"regle": "d4f940ab-401b-4efc-aadc-ad5f3c50688a",
                           "exe": "gc_sync.exe", "n": 1}]),
    ],
    "codes": [{"id": "K7QM", "type": "deploiement", "max": 10, "utilises": 3,
               "expire": time.strftime("%Y-%m-%d %H:%M", time.localtime(MAINTENANT + 30 * 3600))}],
    "reglages": {**POSTES_MOD.REGLAGES_DEFAUT, "outils": ["teamviewer"], "admins": ["192.168.10.11"],
                 "serveurs": ["192.168.30.5"], "exceptions": [], "delai_muet_s": 300, "apprentissage_jours": 7,
                 "heures": [7, 20], "jours": [1, 2, 3, 4, 5], "isoler_compromis": True, "isoler_muet": True},
    "recus": [{"t": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(MAINTENANT - 90)), "ip": "192.168.10.14",
               "chemin": "/v1/etat", "resultat": 200,
               "corps": {"v": 1, "poste": "p7c2e02c91d", "seq": 4182, "etat": "sain", "agent": "1.2.0",
                         "systeme": "10.0.22631", "jeton": "***",
                         "defender": {"temps_reel": True, "cloud": True, "cfa": "bloque"},
                         "pare_feu": {"regles": "appliquees", "profils_actifs": 3},
                         "appats": {"poses": 24, "surveilles": 24}, "incidents": [], "blocages": []}}],
}


def postes_etat():
    c = _conf_demo()
    return {"postes": copy.deepcopy(POSTES_MODULE["postes"]), "reglages": copy.deepcopy(POSTES_MODULE["reglages"]),
            "codes": copy.deepcopy(POSTES_MODULE["codes"]), "empreinte": _h("cert-postes", n=64),
            "outils": [{"id": k, "nom": v[0], "processus": v[1]} for k, v in POSTES_MOD.OUTILS.items()],
            "recus": copy.deepcopy(POSTES_MODULE["recus"]), "port": int(c.get("POSTES_PORT", "8444")), "box_ip": c.get("BOX_IP", "")}


# le dernier poste de démonstration s'est appairé par un code de déploiement et attend l'approbation
for _q in POSTES_MODULE["postes"]:
    _q.setdefault("approuve", True); _q.setdefault("type_code", "unique")
POSTES_MODULE["postes"][-1].update(approuve=False, type_code="deploiement")


def postes_action(p):
    op = p.get("op")
    if op == "etat":
        return postes_etat()
    if op == "code":
        brut = "".join(random.choice(POSTES_MOD.ALPHABET) for _i in range(16))
        n = 1 if p.get("type") == "unique" else int(p.get("max", 1))
        expire = int(time.time() + int(p.get("heures", 24)) * 3600)
        POSTES_MODULE["codes"].append({"id": brut[:4], "type": p.get("type", "unique"), "max": n, "utilises": 0,
                                       "expire": time.strftime("%Y-%m-%d %H:%M", time.localtime(expire))})
        return {"ok": True, "code": "-".join(brut[i:i + 4] for i in range(0, 16, 4)), "expire": expire, "max": n,
                "empreinte": _h("cert-postes", n=64)}
    if op == "code_revoquer":
        POSTES_MODULE["codes"] = [c for c in POSTES_MODULE["codes"] if c["id"] != p.get("id")]
        return {"ok": True}
    if op == "reglages":
        POSTES_MODULE["reglages"].update(p.get("reglages") or {})
        return {"ok": True}
    if op == "poste":
        pid, quoi = p.get("poste"), p.get("quoi")
        lst = POSTES_MODULE["postes"]
        x = next((q for q in lst if q["id"] == pid), None)
        if x is None:
            return {"ok": False, "erreur": "parametre"}
        if quoi == "renommer":
            x["nom"] = str(p.get("nom", ""))[:40]
        elif quoi == "retirer":
            lst.remove(x)
        elif quoi == "terminer_apprentissage":
            x["apprentissage"] = False
        elif quoi == "approuver":
            x["approuve"] = True
        elif quoi == "prolonger_apprentissage":
            x["apprentissage"] = True
            x["apprentissage_fin"] = time.strftime("%Y-%m-%d", time.localtime(time.time() + 7 * 86400))
        elif quoi == "autoriser_ip":
            x["propositions"] = [e for e in x["propositions"] if e["ip"] != p.get("ip")]
            x["blocages"] = [e for e in x["blocages"] if e["ip"] != p.get("ip")]
        elif quoi == "acquitter":
            x["vu_admin"] = p.get("incident", 0)
        return {"ok": True}
    return {"ok": False, "erreur": "parametre"}


# ---- VPN (comptes, groupes, objets, sites, IPsec) : comptes désignés par leur rôle, aucun nom de personne
def _appareil(uid, n, nom, ip, origine, jours, actif, rx_mo, tx_mo, publique="203.0.113.0/24", depuis_s=None):
    dernier = MAINTENANT - (depuis_s if depuis_s is not None else (60 if actif else 2 * 86400))
    return {"id": _h("app", uid, n, n=8), "nom": nom, "ip": ip, "cree": MAINTENANT - jours * 86400, "origine": origine,
            "attente": False, "dernier": dernier, "rx": int(rx_mo * 1048576), "tx": int(tx_mo * 1048576),
            "publique": publique, "actif": actif}


def _utilisateur(uid, nom, groupes, appareils, cree_j, **x):
    u = {"id": uid, "nom": nom, "groupes": groupes, "droits": [], "actif": True, "admin_box": False,
         "tunnel_complet": False, "totp_actif": True, "doit_changer": False, "technique": False, "bloque": False,
         "cree": MAINTENANT - cree_j * 86400, "invitation_jusqu": 0, "appareils": appareils}
    u.update(x)
    return u


VPN = {
    "reglages": {**VPN_MOD.REGLAGES_DEFAUT, "point_acces": "pare-feu.example.net"},
    "utilisateurs": [
        _utilisateur("commercial", "Commercial terrain", [], [
            _appareil("commercial", 1, "Portable commercial", "10.98.0.6", "box", 40, False, 812.4, 96.2, "198.51.100.0/24")],
            40, droits=[{"vers": "objet:erp", "services": ["web"]}]),
        _utilisateur("comptable", "Cabinet comptable (externe)", ["compta"], [
            _appareil("comptable", 1, "Poste du cabinet", "10.98.0.4", "appareil", 55, True, 145.7, 12.9, "198.51.100.0/24",
                      depuis_s=95)], 55),
        _utilisateur("direction", "Direction", ["direction"], [
            _appareil("direction", 1, "Portable direction", "10.98.0.2", "appareil", 90, True, 2311.0, 418.6),
            _appareil("direction", 2, "Téléphone direction", "10.98.0.3", "box", 60, False, 96.1, 14.3)], 90,
            admin_box=True, tunnel_complet=True),
        _utilisateur("stagiaire", "Accès temporaire", ["compta"], [], 2, totp_actif=False, doit_changer=True,
                     invitation_jusqu=MAINTENANT + 5 * 86400),
        _utilisateur("technicien", "Prestataire informatique", ["prestataires"], [
            _appareil("technicien", 1, "Poste de maintenance", "10.98.0.5", "appareil", 120, False, 58.2, 7.7,
                      "203.0.113.0/24", depuis_s=3 * 86400)], 120, actif=False),
    ],
    "groupes": [
        {"id": "compta", "nom": "Comptabilité", "droits": [{"vers": "objet:nas", "services": ["fichiers"]},
                                                           {"vers": "objet:erp", "services": ["web", "logiciels_metier"]}]},
        {"id": "direction", "nom": "Direction", "droits": [{"vers": "zone:lan", "services": ["tout"]},
                                                           {"vers": "zone:srv", "services": ["fichiers", "web"]}]},
        {"id": "prestataires", "nom": "Prestataires", "droits": [{"vers": "zone:srv", "services": ["administration"]}]},
    ],
    "objets_vpn": [{"id": "erp", "nom": "Serveur de gestion", "adresses": ["192.168.30.10/32"]}],
    "sites": [
        {"id": "agence", "nom": "Agence de Chambéry", "etat": "actif", "port": 51821, "point_distant": "198.51.100.44:51821",
         "reseaux_locaux": ["192.168.10.0/24", "192.168.30.0/24"], "reseaux_distants": ["192.168.50.0/24"],
         "droits_entrants": [{"vers": "objet:nas", "services": ["fichiers"]}, {"vers": "objet:erp", "services": ["web"]}],
         "droits_sortants": [{"de": "zone:lan", "services": ["impression", "web"]}],
         "empreinte": "4821 0937 5512 8846 2093 1170", "dernier": MAINTENANT - 75, "actif": True},
        {"id": "depot", "nom": "Dépôt (en cours)", "etat": "offre", "port": 51822, "point_distant": "",
         "reseaux_locaux": ["192.168.10.0/24"], "reseaux_distants": [], "droits_entrants": [], "droits_sortants": [],
         "empreinte": "7302 6619 0458 3375 9921 0864", "dernier": 0, "actif": False},
    ],
    "ipsec": {"actif": True, "pairs": [
        {"id": "siege", "nom": "Siège (pare-feu tiers)", "adresse": "203.0.113.205", "auth": "psk",
         "ike": VPN_MOD.PROPOSITIONS_IKE[0], "esp": VPN_MOD.PROPOSITIONS_ESP[0], "reseaux_locaux": ["192.168.10.0/24"],
         "reseaux_distants": ["10.20.0.0/16"], "id_local": "", "id_distant": "", "actif": True,
         "droits_entrants": [{"vers": "objet:erp", "services": ["web", "logiciels_metier"]}],
         "droits_sortants": [{"de": "zone:lan", "services": ["web", "messagerie"]}]}]},
}


def _vpn_objets():
    """Objets propres au VPN + objets communs de la page « Objets » (machines et réseaux), comme ianpf_vpn.objets()."""
    out = [dict(o, commun=False) for o in VPN["objets_vpn"]]
    ob = REGLES["conf"]["objets"]
    for k, m in ob["machines"].items():
        if m.get("ip"):
            out.append({"id": k, "nom": m.get("libelle") or k, "adresses": [m["ip"] + "/32"], "commun": True})
    for k, r in ob["reseaux"].items():
        out.append({"id": k, "nom": r.get("libelle") or k, "adresses": [r["cidr"]], "commun": True})
    return sorted(out, key=lambda o: o["id"])


def vpn_etat():
    return {"reglages": copy.deepcopy(VPN["reglages"]), "mode": "pont",
            "utilisateurs": copy.deepcopy(sorted(VPN["utilisateurs"], key=lambda u: u["id"])),
            "groupes": copy.deepcopy(VPN["groupes"]), "objets": _vpn_objets(),
            "zones": [{"id": "lan", "nom": "PC"}, {"id": "cam", "nom": "Caméras"}, {"id": "srv", "nom": "Serveurs"},
                      {"id": "internet", "nom": "Internet"}],
            "services": sorted(["tout", "ping", *VPN_MOD.MOTS_SERVICES]), "sites": copy.deepcopy(VPN["sites"]),
            "ipsec": {"actif": VPN["ipsec"]["actif"], "pairs": copy.deepcopy(VPN["ipsec"]["pairs"]),
                      "propositions_ike": list(VPN_MOD.PROPOSITIONS_IKE), "propositions_esp": list(VPN_MOD.PROPOSITIONS_ESP)},
            "serveur": {"pub": base64.b64encode(hashlib.sha256(b"apercu-serveur-wg").digest()).decode(), "interface": True}}


def vpn_journal_demo():
    lignes = []
    for u in VPN["utilisateurs"]:
        for a in u["appareils"]:
            for k in range(6):
                debut = a["dernier"] - k * 86400 - 3 * 3600
                commun = {"genre": "acces", "utilisateur": u["id"], "appareil": a["id"], "ip_vpn": a["ip"],
                          "publique": a["publique"]}
                lignes.append({**commun, "ts": debut, "evt": "connexion", "rx": 0, "tx": 0})
                if not (a["actif"] and k == 0):
                    lignes.append({**commun, "ts": debut + 2.5 * 3600, "evt": "deconnexion",
                                   "rx": a["rx"] // 6, "tx": a["tx"] // 6})
    for k in range(3):
        lignes.append({"genre": "site", "utilisateur": "agence", "appareil": "", "ip_vpn": "10.97.0.2",
                       "publique": "198.51.100.0/24", "ts": MAINTENANT - (k * 4 + 1) * 86400, "evt": "connexion",
                       "rx": 0, "tx": 0})
    lignes = [l for l in lignes if l["ts"] < time.time()]
    for l in lignes:
        l["t"] = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(l["ts"]))
    return sorted(lignes, key=lambda l: l["ts"])


SAS_DEMO = ("siege: #3, ESTABLISHED, IKEv2, 5f2c81e0a9d3b7c4_i* 9b1e03d7c2a84f65_r\n"
            "  local  '192.168.10.1' @ 192.168.10.1[4500]\n"
            "  remote '203.0.113.205' @ 203.0.113.205[4500]\n"
            "  AES_GCM_16-256/PRF_HMAC_SHA2_384/ECP_384\n"
            "  established 2843s ago, rekeying in 10317s\n"
            "  siege-net: #7, reqid 1, INSTALLED, TUNNEL-in-UDP, ESP:AES_GCM_16-256/ECP_384\n"
            "    installed 1204s ago, rekeying in 2087s, expires in 2756s\n"
            "    in  c61f0a2b,  48213904 bytes, 61402 packets,     3s ago\n"
            "    out 0d93be41,   9314077 bytes, 40977 packets,     3s ago\n"
            "    local  192.168.10.0/24\n"
            "    remote 10.20.0.0/16\n")


def _mdp_demo():
    return "-".join("".join(random.choice("abcdefghjkmnpqrstuvwxyz23456789") for _i in range(4)) for _j in range(4))


def _droit(liste, p):
    if p.get("op") == "droit_ajouter" and isinstance(p.get("droit"), dict):
        liste.append(p["droit"])
    elif p.get("op") == "droit_retirer" and isinstance(p.get("index"), int) and 0 <= p["index"] < len(liste):
        liste.pop(p["index"])


def vpn_action(action, p):
    op = p.get("op")
    if action == "vpn_etat":
        return vpn_etat()
    if action == "vpn_journal":
        qui = p.get("utilisateur", "")
        l = [x for x in vpn_journal_demo() if not qui or x["utilisateur"] == qui]
        return {"ok": True, "lignes": l[-int(p.get("n", 500)):], "jours": VPN["reglages"]["journal_jours"]}
    if action == "vpn_utilisateur":
        uid = p.get("id", "")
        u = next((x for x in VPN["utilisateurs"] if x["id"] == uid), None)
        if op == "creer":
            if u:
                return {"ok": False, "erreur": "deja"}
            VPN["utilisateurs"].append(_utilisateur(uid, p.get("nom", ""), p.get("groupes", []), [], 0, totp_actif=False,
                                                    doit_changer=True, invitation_jusqu=time.time() + 7 * 86400,
                                                    admin_box=bool(p.get("admin_box")), tunnel_complet=bool(p.get("tunnel_complet"))))
            return {"ok": True, "mdp_initial": _mdp_demo(), "jours": VPN["reglages"]["invitation_jours"]}
        if u is None:
            return {"ok": False, "erreur": "inconnu"}
        if op == "modifier":
            u.update(nom=p.get("nom", ""), groupes=p.get("groupes", []), admin_box=bool(p.get("admin_box")),
                     tunnel_complet=bool(p.get("tunnel_complet")))
        elif op == "activer":
            u["actif"] = bool(p.get("oui"))
        elif op == "supprimer":
            VPN["utilisateurs"].remove(u)
        elif op in ("reinit_mdp", "reinit_totp"):
            u.update(doit_changer=True, totp_actif=op != "reinit_totp" and u["totp_actif"])
            return {"ok": True, "mdp_initial": _mdp_demo(), "jours": VPN["reglages"]["invitation_jours"]}
        elif op == "debloquer":
            u["bloque"] = False
        elif op in ("droit_ajouter", "droit_retirer"):
            _droit(u["droits"], p)
        return {"ok": True}
    if action == "vpn_appareil":
        u = next((x for x in VPN["utilisateurs"] if x["id"] == p.get("utilisateur")), None)
        if u is None:
            return {"ok": False, "erreur": "inconnu"}
        if op == "revoquer":
            u["appareils"] = [a for a in u["appareils"] if a["id"] != p.get("appareil")]
            return {"ok": True}
        n = len(u["appareils"]) + 1
        ip = f"10.98.0.{20 + sum(len(x['appareils']) for x in VPN['utilisateurs'])}"
        a = _appareil(u["id"], f"n{time.time()}", p.get("nom") or f"Appareil {n}", ip, "appareil" if p.get("pub") else "box",
                      0, False, 0, 0, "")
        a.update(dernier=0, attente=not p.get("pub"))
        u["appareils"].append(a)
        c = _conf_demo()
        cle = base64.b64encode(hashlib.sha256(f"apercu-{a['id']}".encode()).digest()).decode()
        conf = (f"[Interface]\nPrivateKey = {cle if not p.get('pub') else '(clé gardée par l’appareil)'}\n"
                f"Address = {ip}/32\nDNS = {c.get('BOX_IP', '')}\nMTU = {VPN['reglages']['mtu']}\n\n[Peer]\n"
                f"PublicKey = {vpn_etat()['serveur']['pub']}\nAllowedIPs = 192.168.10.0/24, 192.168.20.0/24, 192.168.30.0/24\n"
                f"Endpoint = {VPN['reglages']['point_acces']}:{VPN['reglages']['port']}\nPersistentKeepalive = 25\n")
        return {"ok": True, "conf": conf, "qr": "", "nom_fichier": f"ianpf-{u['id']}-{n}.conf", "cle_appareil": not p.get("pub")}
    if action == "vpn_groupe":
        g = next((x for x in VPN["groupes"] if x["id"] == p.get("id")), None)
        if op == "creer":
            if g:
                return {"ok": False, "erreur": "deja"}
            VPN["groupes"].append({"id": p["id"], "nom": p.get("nom") or p["id"], "droits": []})
        elif g is None:
            return {"ok": False, "erreur": "inconnu"}
        elif op == "supprimer":
            VPN["groupes"].remove(g)
        else:
            _droit(g["droits"], p)
        return {"ok": True}
    if action == "vpn_objet":
        VPN["objets_vpn"] = [o for o in VPN["objets_vpn"] if o["id"] != p.get("id")]
        if op == "enregistrer":
            VPN["objets_vpn"].append({"id": p["id"], "nom": p.get("nom") or p["id"], "adresses": list(p.get("adresses", []))})
        return {"ok": True}
    if action == "vpn_reglages":
        VPN["reglages"].update({k: v for k, v in p.items() if k in VPN["reglages"]})
        return {"ok": True}
    if action == "vpn_site":
        emp = " ".join(f"{random.randint(0, 9999):04d}" for _i in range(6))
        if op == "lire":
            return {"ok": True, "charge": {"r": 1, "nom": "Agence (box distante)", "point": "198.51.100.9:51821",
                                           "reseaux": ["192.168.60.0/24"], "transit": "10.97.0.8/30"}, "empreinte": emp}
        if op in ("offre", "accepter"):
            jeton = "IANPF1-" + base64.urlsafe_b64encode(os.urandom(96)).decode().rstrip("=") + "-" + _h(emp, n=8)
            return {"ok": True, "jeton": jeton, "empreinte": emp}
        s = next((x for x in VPN["sites"] if x["id"] == p.get("id")), None)
        if s is None:
            return {"ok": False, "erreur": "inconnu"}
        if op == "supprimer":
            VPN["sites"].remove(s)
        elif op == "finaliser":
            s.update(etat="actif", actif=True, dernier=time.time())
        else:
            _droit(s["droits_entrants" if p.get("sens") == "entrant" else "droits_sortants"], p)
        return {"ok": True}
    if action == "vpn_ipsec":
        if op == "etat":
            return {"ok": True, "sas": SAS_DEMO if VPN["ipsec"]["actif"] else "", "actif": VPN["ipsec"]["actif"]}
        if op == "activer":
            VPN["ipsec"]["actif"] = bool(p.get("oui"))
            return {"ok": True}
        pairs = VPN["ipsec"]["pairs"]
        x = next((q for q in pairs if q["id"] == p.get("id")), None)
        if op == "enregistrer":
            champs = {k: p.get(k) for k in ("nom", "adresse", "auth", "ike", "esp", "reseaux_locaux", "reseaux_distants",
                                            "id_local", "id_distant", "actif")}
            if x:
                x.update(champs)
            else:
                pairs.append({"id": p["id"], **champs, "droits_entrants": [], "droits_sortants": []})
            if p.get("auth") == "psk" and not p.get("psk"):
                return {"ok": True, "psk_generee": base64.b64encode(os.urandom(33)).decode()}
            return {"ok": True}
        if x is None:
            return {"ok": False, "erreur": "inconnu"}
        if op == "supprimer":
            pairs.remove(x)
        else:
            _droit(x["droits_entrants" if p.get("sens") == "entrant" else "droits_sortants"], p)
        return {"ok": True}
    return {"ok": True}


# ---- Règles lisibles, objets, redirections de ports : validées et simulées par les fonctions PURES de
#      agent/ianpf_regles.py (contexte, valider, changer, simuler, empreinte) ; rien n'est compilé ni chargé.
VPN_CONTRAT = {"direction": {"ip": ["10.98.0.2", "10.98.0.3"], "groupes": ["direction"]},
               "comptable": {"ip": ["10.98.0.4"], "groupes": ["compta"]},
               "technicien": {"ip": ["10.98.0.5"], "groupes": ["prestataires"]},
               "commercial": {"ip": ["10.98.0.6"], "groupes": []}}


def regles_contexte():
    return RG.contexte(reseau={"mode": "pont"}, services={}, vpn=VPN_CONTRAT, conf_box=_conf_demo(), decalage_min=60)


REGLES_BRUT = {
    "version": 1, "prochain": 7,
    "objets": {
        "machines": {"nas": {"ip": "192.168.30.5", "libelle": "NAS-FICHIERS"},
                     "pc_direction": {"ip": "192.168.10.11", "mac": "00:1b:21:3a:4f:10", "libelle": "PC-DIRECTION"},
                     "pc_compta1": {"ip": "192.168.10.14", "libelle": "PC-COMPTA-01"},
                     "pc_compta2": {"ip": ISOLEE, "libelle": "PC-COMPTA-02"},
                     "imprimante": {"ip": "192.168.10.57", "libelle": "IMPRIMANTE-RDC"},
                     "cam_parking": {"ip": "192.168.20.11", "libelle": "CAM-PARKING"},
                     "cam_entrepot": {"mac": MAC_CAM_ENTREPOT, "libelle": "CAM-ENTREPOT"}},
        "groupes": {"compta": {"membres": ["pc_compta1", "pc_compta2"], "libelle": "Postes comptabilité"},
                    "cameras_site": {"membres": ["cam_parking", "cam_entrepot"], "libelle": "Caméras du site"}},
        "reseaux": {"reseau_cameras": {"cidr": "192.168.20.0/24", "libelle": "Réseau caméras"},
                    "reseau_serveurs": {"cidr": "192.168.30.0/24", "libelle": "Réseau serveurs"}},
        "services": {"logiciel_compta": {"ports": ["tcp/8085", "tcp/1433"], "libelle": "Logiciel de comptabilité"},
                     "enregistreur": {"ports": ["tcp/554", "tcp/8000"], "libelle": "Enregistreur vidéo"}},
        "horaires": {"bureau": {"jours": ["lun", "mar", "mer", "jeu", "ven"], "debut": "07:30", "fin": "19:00",
                                "libelle": "Heures de bureau"},
                     "sauvegarde_nuit": {"jours": ["lun", "mar", "mer", "jeu", "ven", "sam", "dim"], "debut": "01:00",
                                         "fin": "05:00", "libelle": "Sauvegarde de nuit"}}},
    "regles": [
        {"id": "r1", "nom": "Comptabilité vers le NAS", "actif": True, "source": ["groupe:compta"],
         "destination": ["machine:nas"], "service": ["fichiers", "logiciel_compta"], "horaire": "bureau",
         "action": "autoriser", "journaliser": False, "commentaire": "Partages Compta et logiciel de comptabilité."},
        {"id": "r2", "nom": "Caméras : pas d'Internet", "actif": True, "source": ["reseau:reseau_cameras"],
         "destination": ["internet"], "service": ["tout"], "horaire": None, "action": "bloquer", "journaliser": True,
         "commentaire": "Les caméras n'ont aucune raison de sortir sur Internet."},
        {"id": "r3", "nom": "Impression depuis les PC", "actif": True, "source": ["zone:pc"],
         "destination": ["machine:imprimante"], "service": ["impression"], "horaire": None, "action": "autoriser",
         "journaliser": False, "commentaire": ""},
        {"id": "r4", "nom": "VPN direction vers les serveurs", "actif": True, "source": ["vpngroupe:direction"],
         "destination": ["reseau:reseau_serveurs"], "service": ["fichiers", "web", "logiciel_compta"], "horaire": None,
         "action": "autoriser", "journaliser": True, "commentaire": ""},
        {"id": "r5", "nom": "Prestataire : administration des serveurs", "actif": True, "source": ["vpn:technicien"],
         "destination": ["zone:srv"], "service": ["administration"], "horaire": "bureau", "action": "autoriser",
         "journaliser": True, "commentaire": "Ouvert seulement en heures de bureau."},
        {"id": "r6", "nom": "Bureau à distance entre PC", "actif": False, "source": ["zone:pc"], "destination": ["zone:pc"],
         "service": ["bureau_distant"], "horaire": None, "action": "refuser", "journaliser": True,
         "commentaire": "À activer après l'inventaire des postes qui en ont besoin."}],
    # mode pont : une redirection ne peut être qu'inactive (préparée pour le passage en mode routeur)
    "nat": [{"id": "n1", "nom": "Enregistreur vidéo depuis l'extérieur", "actif": False, "wan": "wan1", "proto": "tcp",
             "port_ext": "9443", "ip_int": "192.168.20.11", "port_int": "443", "source_autorisee": ["reseau:reseau_serveurs"],
             "commentaire": "Préparée pour le passage en mode routeur."}],
}
REGLES = {"conf": RG.valider(REGLES_BRUT, regles_contexte()), "attente": None,
          "compteurs": {"rg_r1": 18234, "rg_r2": 412, "rg_r3": 2957, "rg_r4": 1288, "rg_r5": 64}}


def regles_journal():
    lignes = []
    for k, (rid, act, src, dst, proto, port) in enumerate([
            ("r2", "B", "192.168.20.12", "203.0.113.17", "TCP", "443"), ("r2", "B", "192.168.20.15", "198.51.100.9", "UDP", "123"),
            ("r4", "A", "10.98.0.2", "192.168.30.5", "TCP", "445"), ("r5", "A", "10.98.0.5", "192.168.30.10", "TCP", "22"),
            ("r2", "B", "192.168.20.11", "203.0.113.205", "TCP", "8883"), ("r4", "A", "10.98.0.2", "192.168.30.10", "TCP", "443")]):
        quand = time.strftime("%Y-%m-%dT%H:%M:%S+01:00", time.localtime(MAINTENANT - (k * 17 + 3) * 60))
        lignes.append({"quand": quand, "id": rid, "action": act, "src": src, "dst": dst, "proto": proto, "port": port})
    return lignes[::-1]


def regles_etat():
    ctx = regles_contexte()
    conf = REGLES["conf"]
    a = REGLES["attente"]
    if a and a["echeance"] < time.time():
        REGLES["conf"], REGLES["attente"] = a["precedente"], None        # retour arrière automatique (90 s)
        conf, a = REGLES["conf"], None
    inv = json.loads(FICHIERS["inventaire"])["appareils"]
    noms = {m: (json.loads(FICHIERS["noms"]).get(m) or v.get("nom") or v.get("fabricant", ""))[:60] for m, v in inv.items()}
    return {
        "conf": copy.deepcopy(conf), "base": RG.empreinte(conf), "erreur_fichier": "",
        "contexte": {"mode": ctx["mode"], "zones": [{"id": k, "nom": v["nom"]} for k, v in ctx["zones"].items()],
                     "wans": sorted(ctx["wans"]), "internet": bool(ctx.get("internet")),
                     "services": {k: [f"{p}/{a_}" + (f"-{b}" if b != a_ else "") if p != "icmp" else "icmp" for p, a_, b in v]
                                  for k, v in ctx["services"].items()},
                     "vpn_utilisateurs": sorted(ctx["vpn"]),
                     "vpn_groupes": sorted({g for u in ctx["vpn"].values() for g in u["groupes"]}),
                     "matrice": ctx["matrice"], "ignores": len(ctx["ignores"])},
        "noms": noms, "compteurs": dict(REGLES["compteurs"]), "accroche": True,
        "attente": {"jeton": a["jeton"], "reste": max(0, int(a["echeance"] - time.time()))} if a else None,
    }


def regles_action(p):
    op = p.get("op")
    try:
        if op == "lire":
            return regles_etat()
        if op == "journal":
            return {"lignes": regles_journal()[-int(p.get("n", 50)):]}
        if op == "simuler":
            return {"resultat": RG.simuler(REGLES["conf"], regles_contexte(), p.get("flux") or {})}
        if op == "confirmer":
            a = REGLES["attente"]
            fait = bool(a and a["jeton"] == p.get("jeton"))
            if fait:
                REGLES["attente"] = None
            return {"fait": fait}
        if op == "changer":
            conf = REGLES["conf"]
            if p.get("base") != RG.empreinte(conf):
                raise RG.ErreurRegles("conflit")
            nouvelle = RG.changer(conf, p.get("changement"), regles_contexte())
            precedente = REGLES["attente"]["precedente"] if REGLES["attente"] else conf
            REGLES["conf"] = nouvelle
            REGLES["attente"] = {"jeton": os.urandom(8).hex(), "echeance": time.time() + RG.DELAI_RETOUR,
                                 "precedente": precedente}
            return {"jeton": REGLES["attente"]["jeton"], "echeance": REGLES["attente"]["echeance"], "base": RG.empreinte(nouvelle)}
    except RG.ErreurRegles as e:
        return {"refuse": e.code, "detail": e.detail}
    return {"ok": False, "erreur": "parametre"}


def _ok(r):
    """Réponse du service : {"ok": True, **résultat}, sauf refus déjà formé ({"ok": False, ...})."""
    return r if r.get("ok") is False else {**r, "ok": True}


# ------------------------------------------------------------------ page « Interfaces et ports » (action « reseau »)
# Box de démonstration en pont (aucun reseau.json) ; « Appliquer » l'écrit EN MÉMOIRE (validation réelle par
# agent/ianpf_reseau.plan, fonction pure), essai de 90 s confirmé par « confirmer ». Aucun fichier, aucune commande.
import ianpf_reseau as R_APERCU
RESEAU_DEMO, ESSAI_DEMO = {}, {}
PORTS_DEMO = [{"nom": "enp1s0", "lien": "up", "vitesse": 1000, "mac": "00:e0:4c:68:01:a1", "pont": "br-ianpf"},
              {"nom": "enp2s0", "lien": "up", "vitesse": 1000, "mac": "00:e0:4c:68:01:a2", "pont": "br-ianpf"},
              {"nom": "enp3s0", "lien": "up", "vitesse": 100, "mac": "00:e0:4c:68:01:a3", "pont": "br-ianpf"},
              {"nom": "enp4s0", "lien": "up", "vitesse": 2500, "mac": "00:e0:4c:68:01:a4", "pont": "br-ianpf"},
              {"nom": "enp5s0", "lien": "down", "vitesse": None, "mac": "00:e0:4c:68:01:a5", "pont": ""}]


def faux_reseau(p):
    op = p.get("op")
    if ESSAI_DEMO and time.time() > ESSAI_DEMO["limite"]:          # pas de confirmation : retour automatique
        RESEAU_DEMO.clear(); RESEAU_DEMO.update(ESSAI_DEMO["ancien"]); ESSAI_DEMO.clear()
    if op == "lire":
        routeur = RESEAU_DEMO.get("mode") == "routeur"
        return {"ok": True, "reseau": json.loads(json.dumps(RESEAU_DEMO)),
                "services": R_APERCU.lire_json(os.path.join(RACINE, "etc", "services.json")),
                "en_cours": {"limite": ESSAI_DEMO["limite"]} if ESSAI_DEMO else None,
                "wan": {"actif": "wan1", "acces": {w["id"]: {"ok": True} for w in RESEAU_DEMO.get("wan", [])}} if routeur else {}}
    if op == "ports":
        return {"ok": True, "ports": [dict(x, pont="" if RESEAU_DEMO.get("mode") == "routeur" else x["pont"]) for x in PORTS_DEMO]}
    if op == "pppoe_secret":
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,10}", str(p.get("wan", ""))) or not p.get("mdp"):
            return {"ok": False, "erreur": "parametre"}
        return {"ok": True, "secret": f"/etc/ianpf/secrets/{p['wan']}.pppoe"}   # le mot de passe n'est gardé nulle part
    if op in ("valider", "appliquer"):
        r = p.get("reseau")
        if not isinstance(r, dict):
            return {"ok": False, "erreur": "parametre"}
        if r.get("mode") == "routeur":
            try:
                R_APERCU.plan(r, R_APERCU.charger_services(os.path.join(RACINE, "etc", "services.json")))
            except R_APERCU.Invalide as e:
                return {"ok": True, "refuse": True, "erreurs": e.erreurs[:50]}
        if op == "valider":
            return {"ok": True, "valide": True}
        if ESSAI_DEMO:
            return {"ok": False, "erreur": "occupe"}
        ESSAI_DEMO.update(limite=time.time() + 90, ancien=json.loads(json.dumps(RESEAU_DEMO)))
        RESEAU_DEMO.clear(); RESEAU_DEMO.update(json.loads(json.dumps(r)))
        return {"ok": True, "lance": True, "delai": 90}
    if op == "confirmer":
        fait = bool(ESSAI_DEMO)
        ESSAI_DEMO.clear()
        return {"ok": True, "fait": fait}
    if op == "etat":
        return {"ok": True, "wan": {}}
    return {"ok": False, "erreur": "parametre"}


def faux_service(action, p=None, delai=30):
    """Remplace le service d'actions root : réponses de démonstration, aucune commande système."""
    p = p or {}
    if _sensible(action, p) and time.time() > ELEVEES.get(p.get("session", ""), 0):
        return {"ok": False, "erreur": "elevation_requise"}
    fr = CODE_FRAIS.get(action, False)
    if _sensible(action, p) and fr is not False and (fr is None or fr(p)):   # code frais : < 2 min, une seule action
        f = FRAIS_APERCU.get(p.get("session", ""))
        if not f or f[1] or time.time() - f[0] > DUREE_CODE_FRAIS:
            return {"ok": False, "erreur": "elevation_requise"}
        f[1] = True
    if action == "ia_decision" and p.get("accepter") is not False and p.get("forcer") is not True:
        prop = next((x for x in json.loads(FICHIERS["ia-propositions"]) if x.get("id") == p.get("id")), {})
        if prop.get("type") in ("isoler", "bloquer_ip") and prop.get("cible") in PROTEGEES_APERCU:
            return {"ok": False, "erreur": "cible_protegee"}
    if action == "isoler" and p.get("ip_cible") in PROTEGEES_APERCU and p.get("forcer") is not True:
        return {"ok": False, "erreur": "cible_protegee"}
    if action == "ping":
        return {"ok": True}
    if action == "reseau":
        return faux_reseau(p)
    if action == "autodefense" and p.get("op") == "etat":   # autodéfense de l'assistant IA (page /ia) : désactivée
        return {"ok": True, "active": False, "suspendue": False, "fournisseur": IA_CONF.get("fournisseur", "locale"),
                "conf": {"actif": False}, "en_cours": [],
                "compteurs": {"isolements_heure": 0, "max_isolements_heure": 2, "isolements_jour": 0, "max_isolements_jour": 5,
                              "blocages_heure": 1, "max_blocages_heure": 20},
                "materiel": {"coeurs": 4, "ram_mo": 16384, "gpus": []},
                "conseil": {"modele": "qwen2.5:3b", "taille": "2 Go", "commande": "ollama pull qwen2.5:3b"},
                "installes": None, "reglages": {"POSTES_ADMIN": "192.168.10.11", "SERVEURS_CRITIQUES": "192.168.30.5"}}
    if action == "lire":
        t = FICHIERS.get(p.get("fichier", ""))
        return {"ok": True, "existe": t is not None, "texte": t or ""}
    if action == "elever":
        if p.get("abandon"):
            ELEVEES.pop(p.get("session", ""), None); return {"ok": True}
        if re.fullmatch(r"[0-9]{6}", str(p.get("code", ""))):
            ELEVEES[p.get("session", "")] = time.time() + 600
            FRAIS_APERCU[p.get("session", "")] = [time.time(), False]
            return {"ok": True, "duree": 600}
        return {"ok": False, "erreur": "code"}
    if action == "compteur_menaces":
        return {"ok": True, "paquets": 18342}
    if action == "courriels_refuses":
        return {"ok": True, "n": 7}
    if action == "exemple_stats":
        return {"ok": True, "exemple": json.dumps(json.loads(FICHIERS["stats-envoyes"])["corps"], ensure_ascii=False, indent=1)}
    if action == "ia_lire":
        return {"ok": True, "conf": dict(IA_CONF), "cle_presente": IA_CONF.get("fournisseur") in IA_CLES,
                "cles_presentes": sorted(IA_CLES)}
    if action == "ia_locale":   # IA locale en un clic : installation SIMULÉE (30 s), rien n'est téléchargé
        if set(p) - {"op", "session", "ip"} or p.get("op") not in ("etat", "installer", "annuler", "desinstaller"):
            return {"ok": False, "erreur": "parametre"}
        op = p["op"]
        if op == "installer":
            IA_LOCALE.update(debut=time.time(), etape="telechargement")
        elif op == "annuler":
            IA_LOCALE.update(debut=0, etape="annule")
        elif op == "desinstaller":
            IA_LOCALE.update(debut=0, etape="")
            if IA_CONF.get("fournisseur") == "locale":
                IA_CONF.update(fournisseur="aucune")
        return {"ok": True, "etat": ia_locale_etat()} if op == "etat" else {"ok": True}
    if action == "ia_tester":   # faux fournisseur : une clé de 8 caractères ou plus « marche », sauf si elle contient « refus »
        cle = str(p.get("cle", ""))
        if not cle:
            return {"ok": True, "resultat": "ok"} if p.get("fournisseur") in IA_CLES else {"ok": False, "erreur": "cle_absente"}
        return {"ok": True, "resultat": "cle_refusee" if len(cle) < 8 or "refus" in cle else "ok"}
    if action == "ia_conf":
        # comme le vrai service : un champ non envoyé (mode simple) garde la valeur actuelle
        IA_CONF.update({k: p[k] for k in ("fournisseur", "droits", "adresse", "modele") if p.get(k)})
        if p.get("cle"):
            IA_CLES.add(p["fournisseur"])
        return {"ok": True}
    if action == "renommer":   # action décrite pour agent/ianpf_action.py : noms.json (adresse matérielle -> nom)
        mac, nom = str(p.get("mac", "")).lower(), " ".join(str(p.get("nom", "")).split())
        if not re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", mac) or len(nom) > 40:
            return {"ok": False, "erreur": "parametre"}
        if nom:
            NOMS[mac] = nom
        else:
            NOMS.pop(mac, None)
        FICHIERS["noms"] = json.dumps(NOMS)
        return {"ok": True}
    if action == "empreintes":
        return {"ok": True, "cle": "SHA256:4f1c9a0e7b2d58c3a6e91f04d7b2c8a5e3f60d19b7c4a2e8f5d1036b9c7e2a41", "cle_secours": ""}
    if action == "abonnement":   # ABO (11/12/2026) : page Abonnement ; montants FICTIFS « 0.00 » (aperçu, jamais un prix)
        if p.get("op") != "lire":
            return {"ok": True}
        o_ = lambda c, d, r, cs, mp: {"code": c, "duree_mois": d, "prix_ht": "0.00", "prix_ttc": "0.00", "devise": "EUR",
                                      "renouvellement_auto": r, "conseille": cs, "meilleur_prix": mp}
        return {"ok": True, "en_cours": False, "suivi": False, "etat": {
            "offres": {"vente": "test", "tva": "20", "quand": time.time(),
                       "offres": [o_("mois", 1, True, False, False), o_("an", 12, False, True, False), o_("2ans", 24, False, False, True)]},
            "abonnement": {"etat": "active", "offre": "mois", "echeance": "2027-01-11", "jours_restants": 31, "renouvellement_auto": True,
                           "resiliation_programmee": False, "test": True, "licence_fin": "7Q2K", "signature": "verifiee",
                           "derniere_commande": {"commande": "PF-0A1B2C3D4E", "offre": "mois", "statut": "payee"}},
            "liaison": "ok", "maj": MAINTENANT - 120, "operation": {"quoi": "etat", "resultat": "ok", "detail": "", "quand": ""}}}
    if action == "portail_etat" and ETAT_PORTAIL.get() == "non_relie":
        return {"ok": True, "relie": False, "url": "", "verification": {}, "etat": {}}
    if action == "portail_etat" and ETAT_PORTAIL.get() == "code":
        return {"ok": True, "relie": True, "site": "Cabinet Martin — Annecy", "licence_fin": "7Q2K",
                "url": "https://portail.example", "verification": {}, "code": CODE_RECUPERATION_DEMO,
                "etat": {"statut": "actif", "options": {"maj_auto": True, "sauvegarde": True, "alertes": False},
                         "expire": "2027-11-30", "dernier_rapport": MAINTENANT - 60}}
    if action == "portail_etat":
        return {"ok": True, "relie": True, "site": "Cabinet Martin — Annecy", "licence_fin": "7Q2K",
                "url": "https://portail.example", "verification": {}, "accords": sorted(ACCORDS_APERCU),
                "etat": {"statut": "actif", "options": {k: k in ACCORDS_APERCU for k in ("maj_auto", "sauvegarde", "alertes")},
                         "propositions": {"maj_auto": True, "sauvegarde": True, "alertes": True},
                         "expire": "2027-11-30", "dernier_rapport": MAINTENANT - 3600 * 5,
                         "derniere_sauvegarde": MAINTENANT - 86400 * 2}}
    if action == "sauvegardes":
        op = p.get("op")
        if op == "etat":
            return {"ok": True, "rc": 0, "sortie": "configure=oui\nmonte=oui\ntotal=1000204886016\nutilise=412318826496\n"
                    f"pct=41\nnb={len(INSTANTANES)}\nseuil=85\nsmb=actif\ntout_h=24\nheure_j=7\njour_j=30\nmois=6\nmin_jours=7\nreserve_go=20\n"}
        if op == "liste":
            return {"ok": True, "rc": 0, "sortie": "\n".join(
                f"{n}\t{calendar.timegm(time.strptime(n, '@GMT-%Y.%m.%d-%H.%M.%S'))}\t" for n in INSTANTANES)}
        return {"ok": True, "rc": 0, "sortie": ""}
    if action == "conf":
        lignes = open(CONF, encoding="utf-8").read().splitlines()
        for k, v in p.get("reglages", {}).items():
            lignes = [l for l in lignes if not l.startswith(k + "=")] + [f'{k}="{v}"']
        open(CONF, "w", encoding="utf-8").write("\n".join(lignes) + "\n")
        return {"ok": True}
    if action in ("connexion", "verifier_code"):
        return {"ok": False, "erreur": "apercu"}
    if action == "adresses":
        return _ok(adresses_action(p))
    if action == "pays":
        return _ok(pays_action(p))
    if action == "postes":
        return _ok(postes_action(p))
    if action == "regles":
        return _ok(regles_action(p))
    if action.startswith("vpn_"):
        return _ok(vpn_action(action, p))
    if action == "courrier" and p.get("op") == "etat":   # nettoyeur mail + défi humain : données FICTIVES (.test)
        return {"ok": True, **COURRIER_APERCU}
    if action == "courrier" and p.get("op") == "reglages":   # gardé en mémoire, comme le vrai service
        COURRIER_APERCU["reglages"].update({k: v for k, v in (p.get("p") or {}).items() if k in COURRIER_APERCU["reglages"]})
        return {"ok": True}
    if action == "switchs":       # switchs SNMPv3 (secrets jamais rendus, comme le vrai service)
        return switchs_apercu(p)
    if action == "switch_couper_accord":
        return {"ok": True} if p.get("ip") == "192.168.30.5" else {"ok": False, "erreur": "absent"}
    if action == "bannissements":   # 2 adresses bannies (pare-feu, CrowdSec) + 1 exception
        return {"ok": True, "bannies": [dict(b) for b in BANNIES_APERCU], "exceptions": [dict(x) for x in EXCEPTIONS_APERCU]}
    if action == "debannir":
        ip = p.get("ip_cible")
        if ip not in [b["ip"] for b in BANNIES_APERCU]:
            return {"ok": False, "erreur": "adresse"}
        BANNIES_APERCU[:] = [b for b in BANNIES_APERCU if b["ip"] != ip]
        return {"ok": True, "fait": True, "decisions": 1, "liste_blanche": "oui", "reste": ""}
    if action == "debannir_annuler_exception":
        ip = p.get("ip_cible")
        if ip not in [x["adresse"] for x in EXCEPTIONS_APERCU]:
            return {"ok": False, "erreur": "adresse"}
        EXCEPTIONS_APERCU[:] = [x for x in EXCEPTIONS_APERCU if x["adresse"] != ip]
        return {"ok": True}
    if action == "stats_anonymes":   # compteurs anonymes, opt-in (aperçu : rien n'est envoyé)
        if p.get("choix") == "etat":
            return {"ok": True, "choix": STATS_APERCU["choix"], "date": STATS_APERCU["date"]}
        if p.get("choix") not in ("oui", "non"):
            return {"ok": False, "erreur": "parametre"}
        STATS_APERCU.update(choix=p["choix"], date=time.strftime("%Y-%m-%dT%H:%M:%S"))
        return {"ok": True, "choix": p["choix"]}
    if action == "courrier_tiers":   # listes anti-spam de tiers, coupées par défaut (aperçu : rien n'est interrogé)
        if p.get("choix") == "etat":
            return {"ok": True, "choix": TIERS_APERCU["choix"], "surcouche": TIERS_APERCU["choix"] == "oui"}
        if p.get("choix") not in ("oui", "non"):
            return {"ok": False, "erreur": "parametre"}
        TIERS_APERCU["choix"] = p["choix"]
        return {"ok": True, "choix": p["choix"]}
    if action == "crowdsec_capi":   # partage CrowdSec, désactivé par défaut, rien n'est envoyé (aperçu)
        if p.get("choix") == "etat":
            return {"ok": True, "choix": CAPI_APERCU["choix"], "identifiants": CAPI_APERCU["identifiants"], "surcouche": False}
        if p.get("choix") not in ("oui", "non"):
            return {"ok": False, "erreur": "parametre"}
        CAPI_APERCU.update(choix=p["choix"], identifiants=CAPI_APERCU["identifiants"] or p["choix"] == "oui")
        return {"ok": True, "choix": p["choix"]}
    if action == "crowdsec_console":   # travail CS : Console CrowdSec (aperçu : rien n'est envoyé, clé jamais gardée)
        if p.get("op") == "etat":
            return {"ok": True, "lie": CONSOLE_APERCU["lie"], "depuis": None, "capi": CAPI_APERCU["choix"],
                    "identifiants": CAPI_APERCU["identifiants"], "cscli": True}
        if p.get("op") == "verifier":
            return {"ok": True, "lie": CONSOLE_APERCU["lie"], "capi": CAPI_APERCU["choix"], "identifiants": CAPI_APERCU["identifiants"],
                    "options": {"custom": True, "manual": True, "tainted": True, "context": False, "console_management": False}
                    if CONSOLE_APERCU["lie"] else {}, "options_lues": True, "decisions": {"locales": 3, "listes": 1250, "total": 1253}}
        if p.get("op") == "lier":
            if not re.fullmatch(r"[A-Za-z0-9]{10,64}", str(p.get("cle", ""))):
                return {"ok": False, "erreur": "cle"}
            if p.get("capi_accord") is True:
                CAPI_APERCU.update(choix="oui", identifiants=True)
            if CAPI_APERCU["choix"] != "oui":
                return {"ok": False, "erreur": "capi"}
            CONSOLE_APERCU["lie"] = True
            return {"ok": True, "lie": True}
        if p.get("op") == "delier":
            CONSOLE_APERCU["lie"] = False
            return {"ok": True, "lie": False}
        return {"ok": False, "erreur": "parametre"}
    if action == "ntfy_jeton":    # jeton gardé « posé / absent » seulement
        return {"ok": True}
    if action == "portail" and p.get("op") == "accord":   # accord local d'une option proposée
        (ACCORDS_APERCU.add if p.get("accepter") else ACCORDS_APERCU.discard)(p.get("option"))
        return {"ok": True}
    if action == "assistance":   # assistance payante FICTIVE : formulaire de ticket + écran RGPD
        return assistance_apercu(p)
    return {"ok": True}       # autres actions (dont « reseau ») : réponse générique sans données


# nettoyeur de boîtes mail : une boîte fictive, le mode « défi humain » activé, 1 message en attente, 1 observation
# Assistance payante (aperçu) : fournisseur du modèle tel que l'annonce le vrai service (ianpf_assistance.FOURNISSEURS_IA,
# défaut Mistral AI, France, hébergement UE : choix ElectroniSafe du 09/12/2026) ; le ticket note le choix avec / sans IA, rien d'autre ne part.
ASSISTANCE_APERCU = {"session": {}, "conversation": []}


def assistance_apercu(p):
    op = p.get("op")
    if op == "etat":
        return {"ok": True, "configure": True, "portail": False, "active": ASSISTANCE_APERCU["session"].get("etat") == "active",
                "session": dict(ASSISTANCE_APERCU["session"]), "conversation": list(ASSISTANCE_APERCU["conversation"]),
                "demandes": [], "envoyes": [], "rapports": [], "journal": {"ok": True, "n": 0},
                "fournisseur_ia": {"cle": "mistral", "nom": "Mistral AI", "pays": "fr", "hors_ue": False, "garantie": "",
                                   "hebergement": "ue"}}
    if op == "apercu":
        return {"ok": True, "paquet": {"version": "apercu", "regles": 12}, "empreinte": "0" * 64, "controle": []}
    if op == "integrite":
        return {"ok": True, "officielle": True}
    if op == "ticket":
        ia = p.get("ia") is True   # comme le vrai service : seul True vaut accord
        ASSISTANCE_APERCU["session"] = {"id": "d-apercuapercuapercu", "etat": "active", "ia": True, "modele_ia": ia,
                                        "fournisseur_ia": "mistral" if ia else "", "niveau": 1, "fin": time.time() + 900}
        ASSISTANCE_APERCU["conversation"] = [{"de": "client", "t": time.time(), "texte": "[aperçu] demande reçue"}]
        return {"ok": True}
    if op in ("revoquer", "refuser"):
        ASSISTANCE_APERCU["session"], ASSISTANCE_APERCU["conversation"] = {}, []
        return {"ok": True}
    return {"ok": False, "erreur": "apercu"}


BANNIES_APERCU = [{"ip": "203.0.113.45", "source": "box", "jusqu": MAINTENANT + 50 * 60},
                  {"ip": "198.51.100.7", "source": "crowdsec", "jusqu": 0}]
EXCEPTIONS_APERCU = [{"adresse": "192.0.2.150", "jusqu_a": MAINTENANT + 20 * 3600, "auteur": "administrateur",
                      "cree": MAINTENANT - 4 * 3600}]
STATS_APERCU = {"choix": "non", "date": ""}   # compteurs anonymes non choisis par défaut
TIERS_APERCU = {"choix": "non"}   # listes de réputation de tiers coupées par défaut
CONSOLE_APERCU = {"lie": False}   # travail CS : Console CrowdSec non liée au départ
CAPI_APERCU = {"choix": "non", "identifiants": False}   # partage CrowdSec coupé par défaut
ACCORDS_APERCU = {"maj_auto", "sauvegarde"}   # options du portail acceptées sur la box (alertes : proposée, non acceptée)
SWITCHS_APERCU = {"faible": False, "switchs": [
    {"adresse": "192.168.1.2", "utilisateur": "ianpf", "auth": "SHA-256", "priv": "AES", "proteges": "24,25", "max_mac": 3,
     "mac": "00:1b:21:3a:4c:5d", "mdp": True}]}


def switchs_apercu(p):
    op, lst = p.get("op"), SWITCHS_APERCU["switchs"]
    if op == "etat":
        return {"ok": True, **copy.deepcopy(SWITCHS_APERCU)}
    if op == "faible":
        SWITCHS_APERCU["faible"] = bool(p.get("oui")); return {"ok": True}
    x = next((s for s in lst if s["adresse"] == p.get("adresse")), None)
    if op == "retirer":
        if not x:
            return {"ok": False, "erreur": "inconnu"}
        lst.remove(x); return {"ok": True}
    if op == "enregistrer":
        if not x and not (p.get("mdp_auth") and p.get("mdp_priv")):
            return {"ok": False, "erreur": "mdp"}
        v = {k: p.get(k) for k in ("adresse", "utilisateur", "auth", "priv", "proteges", "max_mac", "mac")}
        if x:
            x.update(v)
        else:
            lst.append(dict(v, mdp=True))
        return {"ok": True}
    return {"ok": False, "erreur": "parametre"}


COURRIER_APERCU = {
    "comptes": [{"id": "c-000000000a01", "type": "imap", "adresse": "essai@boite-essai.test", "etat": "actif", "erreur": "",
                 "cree": MAINTENANT - 86400 * 9, "derniere_connexion": MAINTENANT - 60, "observation": False, "observation_jusqu": 0,
                 "dossier": "IA-N - Arnaques", "attente": {}, "retard": 3}],
    "sante": {"antivirus": "absent", "rspamd": "ok"},
    "reglages": {"observation": "auto", "seuil_arnaque": 10.0, "seuil_suspect": 6.0, "resume_courriel": "", "ocr": "oui"},
    "entrees": [{"t": "2026-12-09T08:12:00", "score": 0, "categorie": "non_analyse", "domaine": "fa….test",
                 "raisons": ["non_analyse:taille"], "action": "signale", "traitee": True},
                {"t": "2026-12-09T07:40:00", "score": 0, "categorie": "illisible", "domaine": "pi….test",
                 "raisons": ["non_analyse:partie_illisible"], "action": "deplace", "traitee": True}], "aujourdhui": {"analyses": 12, "deplaces": 1, "signales": 0}, "resumes": [], "liste_blanche": 3,
    "defi": {"reglages": {"mode": "auto", "par_heure": 10, "par_jour": 30, "par_expediteur_h": 24, "liberation_jours": 0, "signature": "",
                          "automatiques": "laisser", "resume_courriel": "non", "lien": "non"},
             "attente": [{"id": "0123456789abcdef", "t": "2026-12-07T10:00:00", "compte": "c-000000000a01", "adresse": "jean@expediteur-essai.test",
                          "domaine": "ex….test", "etat": "attente", "raison": "", "defi": "envoye", "langue": "fr"}],
             "observation": [{"id": "0123456789abcde0", "t": "2026-12-06T09:00:00", "compte": "c-000000000a01", "adresse": "x@banque-essai.test",
                              "domaine": "ba….test", "etat": "observation", "raison": "usurpe", "defi": "non:usurpe", "langue": ""}],
             "liste": {"envoyes": 42, "lus": 17, "defi": 2}, "noire": 1, "debit": {"heure": 1, "jour": 3},
             "comptes": {"c-000000000a01": {"observation_jusqu": 0, "smtp": False, "attente_nom": "IA-N - En attente"}}, "portail": False},
}


# ------------------------------------------------------------------ QR code (APERÇU SEULEMENT)
# Petit encodeur QR en Python pur (mode octets, correction L, versions 1 à 6, choix du masque par pénalité),
# pour que l'aperçu sous Windows montre un VRAI QR scannable sans qrencode. Sur la box, ianpf_ui.qr_svg
# continue d'appeler qrencode : ce code n'est jamais installé ni utilisé ailleurs.
QR_CAPACITE = [19, 34, 55, 80, 108, 136]          # octets de données, correction L, versions 1 à 6
QR_EC = [7, 10, 15, 20, 26, 18]                  # octets de correction par bloc
QR_BLOCS = [1, 1, 1, 1, 1, 2]
QR_ALIGN = [[], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34]]


def _gf_mul(x, y):
    z = 0
    for i in range(7, -1, -1):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((y >> i) & 1) * x
    return z & 0xFF


def _rs_diviseur(degre):
    r = [0] * (degre - 1) + [1]
    racine = 1
    for _i in range(degre):
        for j in range(len(r)):
            r[j] = _gf_mul(r[j], racine)
            if j + 1 < len(r):
                r[j] ^= r[j + 1]
        racine = _gf_mul(racine, 0x02)
    return r


def _rs_reste(donnees, diviseur):
    r = [0] * len(diviseur)
    for b in donnees:
        f = b ^ r.pop(0)
        r.append(0)
        for i, c in enumerate(diviseur):
            r[i] ^= _gf_mul(c, f)
    return r


def qr_matrice(texte):
    data = texte.encode("utf-8")
    v = next(i for i in range(6) if (4 + 8 + 8 * len(data) + 7) // 8 <= QR_CAPACITE[i]) + 1
    cap = QR_CAPACITE[v - 1]
    bits = [0, 1, 0, 0] + [(len(data) >> i) & 1 for i in range(7, -1, -1)]
    for b in data:
        bits += [(b >> i) & 1 for i in range(7, -1, -1)]
    bits += [0] * min(4, cap * 8 - len(bits))
    bits += [0] * (-len(bits) % 8)
    octets = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]
    pad = 0xEC
    while len(octets) < cap:
        octets.append(pad)
        pad ^= 0xEC ^ 0x11
    nb, ec = QR_BLOCS[v - 1], QR_EC[v - 1]
    taille_bloc = cap // nb
    div = _rs_diviseur(ec)
    blocs = [octets[i * taille_bloc:(i + 1) * taille_bloc] for i in range(nb)]
    ecs = [_rs_reste(b, div) for b in blocs]
    final = [b[i] for i in range(taille_bloc) for b in blocs] + [e[i] for i in range(ec) for e in ecs]

    n = 17 + 4 * v
    m = [[False] * n for _ in range(n)]
    f = [[False] * n for _ in range(n)]

    def poser(x, y, val):
        m[y][x] = val
        f[y][x] = True

    for i in range(n):
        poser(6, i, i % 2 == 0)
        poser(i, 6, i % 2 == 0)
    for cx, cy in ((3, 3), (n - 4, 3), (3, n - 4)):
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                x, y = cx + dx, cy + dy
                if 0 <= x < n and 0 <= y < n:
                    d = max(abs(dx), abs(dy))
                    poser(x, y, d not in (2, 4))
    pos = QR_ALIGN[v - 1]
    for i, ay in enumerate(pos):
        for j, ax in enumerate(pos):
            if (i == 0 and j == 0) or (i == 0 and j == len(pos) - 1) or (i == len(pos) - 1 and j == 0):
                continue
            for dy in range(-2, 3):
                for dx in range(-2, 3):
                    poser(ax + dx, ay + dy, max(abs(dx), abs(dy)) != 1)

    def format_bits(masque):
        d = (1 << 3) | masque          # correction L = 01
        r = d
        for _i in range(10):
            r = (r << 1) ^ ((r >> 9) * 0x537)
        return ((d << 10) | r) ^ 0x5412

    def poser_format(masque):
        b = format_bits(masque)
        g = lambda i: (b >> i) & 1 == 1
        for i in range(6):
            poser(8, i, g(i))
        poser(8, 7, g(6)); poser(8, 8, g(7)); poser(7, 8, g(8))
        for i in range(9, 15):
            poser(14 - i, 8, g(i))
        for i in range(8):
            poser(n - 1 - i, 8, g(i))
        for i in range(8, 15):
            poser(8, n - 15 + i, g(i))
        poser(8, n - 8, True)

    poser_format(0)   # réserve les zones de format
    i = 0
    total = len(final) * 8
    droite = n - 1
    while droite >= 1:
        if droite == 6:
            droite = 5
        for vert in range(n):
            for j in range(2):
                x = droite - j
                monte = ((droite + 1) & 2) == 0
                y = n - 1 - vert if monte else vert
                if not f[y][x] and i < total:
                    m[y][x] = (final[i >> 3] >> (7 - (i & 7))) & 1 == 1
                    i += 1
        droite -= 2

    masques = [lambda x, y: (x + y) % 2 == 0, lambda x, y: y % 2 == 0, lambda x, y: x % 3 == 0,
               lambda x, y: (x + y) % 3 == 0, lambda x, y: (x // 3 + y // 2) % 2 == 0,
               lambda x, y: x * y % 2 + x * y % 3 == 0, lambda x, y: (x * y % 2 + x * y % 3) % 2 == 0,
               lambda x, y: ((x + y) % 2 + x * y % 3) % 2 == 0]

    def appliquer(k):
        for y in range(n):
            for x in range(n):
                if not f[y][x] and masques[k](x, y):
                    m[y][x] = not m[y][x]

    def penalite():
        p = 0
        for lignes in (m, [list(c) for c in zip(*m)]):
            for ligne in lignes:
                serie, prec = 0, None
                for c in ligne:
                    serie = serie + 1 if c == prec else 1
                    prec = c
                    if serie == 5:
                        p += 3
                    elif serie > 5:
                        p += 1
        for y in range(n - 1):
            for x in range(n - 1):
                if m[y][x] == m[y][x + 1] == m[y + 1][x] == m[y + 1][x + 1]:
                    p += 3
        noirs = sum(sum(l) for l in m)
        p += abs(noirs * 20 - n * n * 10) // (n * n) * 10
        return p

    meilleur, choix = None, 0
    for k in range(8):
        appliquer(k); poser_format(k)
        pk = penalite()
        if meilleur is None or pk < meilleur:
            meilleur, choix = pk, k
        appliquer(k)
    appliquer(choix); poser_format(choix)
    return m


def qr_svg_pur(texte):
    m = qr_matrice(texte)
    n = len(m)
    rects = "".join(f'<rect x="{x + 2}" y="{y + 2}" width="1" height="1"/>' for y in range(n) for x in range(n) if m[y][x])
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {n + 4} {n + 4}" shape-rendering="crispEdges">'
            f'<rect width="{n + 4}" height="{n + 4}" fill="#fff"/>{rects}</svg>')


import subprocess
_run = subprocess.run


def _run_apercu(args, *a, **k):
    """Aucune commande système dans l'aperçu : systemctl répond « inactive » (aucune opération en cours)."""
    if isinstance(args, (list, tuple)) and args and args[0] in ("systemctl", "nft", "qrencode", "systemd-run"):
        return subprocess.CompletedProcess(args, 3, "inactive\n", "")
    return _run(args, *a, **k)


subprocess.run = _run_apercu
import ianpf_action_client as K
K.appeler = faux_service          # AVANT l'import de l'interface (les modules gardent une référence)
import ianpf_ui as U

U.actif = lambda nom: True
U.nom_box = lambda: "ianpf-cabinet-01"
# aperçu : le navigateur local (127.0.0.1 / client d'essai) est présenté comme un poste du réseau de démonstration,
# pour que le bouton « Ajouter mon poste (adresse détectée : …) » de la page IA soit visible et essayable
_ip_client_reel = U.ip_client
U.ip_client = lambda req: "192.168.10.14" if _ip_client_reel(req) in ("127.0.0.1", "::1", "testclient", "?") else _ip_client_reel(req)
U.qr_svg = qr_svg_pur          # qrencode absent sous Windows : vrai QR calculé en Python (aperçu seulement)
CHEMIN = contextvars.ContextVar("chemin", default="")
ETAT_PORTAIL = contextvars.ContextVar("etat_portail", default="")   # ?portail=non_relie | code (aperçu seulement)
CODE_RECUPERATION_DEMO = "K7QF-2M9X-HW4R-PZ8C-T3NB"                # code FICTIF de démonstration
U.admin_existe = lambda: CHEMIN.get() != "/installation"
JETON = "apercu-" + os.urandom(12).hex()
SECRET_APERCU = base64.b32encode(os.urandom(20)).decode()   # aléatoire à chaque lancement, comme sur la box
for n in (1, 2, 3, 4):
    U.ASSISTANT[f"apercu-etape-{n}"] = {"etape": n, "debut": time.time() + 10 ** 7, "secret": SECRET_APERCU,
                                        "uri": f"otpauth://totp/IA-N%20Pare-feu:admin?secret={SECRET_APERCU}&issuer=IA-N%20Pare-feu"}


def session_apercu():
    s = U.SESSIONS.get(JETON)
    if not s:
        s = U.SESSIONS[JETON] = {"csrf": "apercu-csrf"}
    s.update(exp=time.time() + 8 * 3600, vu=time.time())
    return s


class Apercu:
    """Couche ASGI de l'aperçu : session d'aperçu, ?lang= / ?theme= / ?mode= transformés en cookies,
    étapes de l'assistant, page /confirmer, cookies sans « Secure » (servi en http sur 127.0.0.1)."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        chemin = scope.get("path", "")
        q = {k: v for k, v in (x.split("=", 1) for x in scope.get("query_string", b"").decode().split("&") if "=" in x)}
        cookies = {}
        for k, v in scope["headers"]:
            if k == b"cookie":
                for morceau in v.decode().split(";"):
                    if "=" in morceau:
                        a, b = morceau.strip().split("=", 1)
                        cookies[a] = b
        poser = {}
        if q.get("lang") in U.langues():
            poser["ianpf_l"] = q["lang"]
        if q.get("theme") in U.THEMES:
            poser["ianpf_t"] = q["theme"]
        if q.get("mode") in U.MODES:
            poser["ianpf_m"] = q["mode"]
        cookies.update(poser)
        if chemin not in ("/connexion", "/installation"):
            session_apercu()
            cookies["ianpf_s"] = JETON
        else:
            cookies.pop("ianpf_s", None)
        if chemin == "/installation":
            cookies["ianpf_a"] = "apercu-etape-" + (q.get("etape") if q.get("etape") in ("1", "2", "3", "4") else "1")
        if chemin == "/confirmer" and scope["method"] == "GET":
            s = session_apercu()
            if not s.get("attente"):
                s["attente"] = {"chemin": "/reglages", "t": time.time(), "erreur": "", "f": {"isolement": "oui"}}
        scope = dict(scope)
        scope["headers"] = [(k, v) for k, v in scope["headers"] if k != b"cookie"] + \
                           [(b"cookie", "; ".join(f"{k}={v}" for k, v in cookies.items()).encode())]
        jeton_chemin = CHEMIN.set(chemin)
        jeton_portail = ETAT_PORTAIL.set(q.get("portail", "") if chemin == "/portail"
                                         and q.get("portail") in ("non_relie", "code") else "")

        async def envoyer(msg):
            if msg["type"] == "http.response.start":
                h = [(k, re.sub(rb";\s*[Ss]ecure", b"", v) if k == b"set-cookie" else v) for k, v in msg.get("headers", [])
                     if k != b"strict-transport-security"]
                for k, v in poser.items():
                    h.append((b"set-cookie", f"{k}={v}; Path=/; Max-Age=31536000; SameSite=Strict; HttpOnly".encode()))
                msg = {**msg, "headers": h}
            await send(msg)
        try:
            await self.app(scope, receive, envoyer)
        finally:
            CHEMIN.reset(jeton_chemin)
            ETAT_PORTAIL.reset(jeton_portail)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Aperçu local de l'interface IA-N Pare-feu (données de démonstration)")
    ap.add_argument("--port", type=int, default=8765)
    a = ap.parse_args()
    import uvicorn
    print(f"Aperçu IA-N Pare-feu : http://127.0.0.1:{a.port}/   (?theme=clair|sombre|auto  ?lang=fr|en|de…  ?mode=simple|avance)")
    print(f"Données de démonstration en mémoire ; dossier temporaire : {TMP}")
    uvicorn.run(Apercu(U.app), host="127.0.0.1", port=a.port, log_level="warning")
