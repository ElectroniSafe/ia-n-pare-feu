#!/usr/bin/env python3
# IA-N Pare-feu — « Adresses IP » : logique ROOT (DHCP de la box, réservations, noms, détections).
#
# Appelé par le service d'actions (agent/ianpf_action.py, action « adresses ») et lancé en démon
# de veille (unité ianpf-adresses). L'interface ne touche jamais à ces fichiers elle-même.
#
# Deux modes, lus dans /etc/ianpf/reseau.json (docs/SCHEMA-RESEAU.md) ; fichier absent = mode pont :
#  - PONT (défaut) : la box est transparente. Le DHCP de la box Internet reste en place par défaut ;
#    le DHCP de la box (facultatif) sert UNE plage sur le pont (PONT), passerelle = box Internet
#    (PASSERELLE), DNS = la box (filtrage conservé). Réglage gardé dans /var/lib/ianpf/adresses.json.
#  - ROUTEUR : une plage par zone (port ou VLAN) d'après zones[].dhcp et zones[].adresse de
#    reseau.json ; passerelle et DNS = adresse de la box dans la zone.
# Moteur : dnsmasq en DHCP SEUL (port=0 : aucun DNS), unité ianpf-dhcp durcie. Il ne démarre JAMAIS si
# un autre serveur DHCP répond déjà (sonde DHCPDISCOVER, ExecStartPre=--avant-demarrage).
#
# Fichiers :
#   /var/lib/ianpf/noms.json            noms donnés par l'administrateur {adresse matérielle: nom} (source commune)
#   /var/lib/ianpf/adresses.json        réservations {mac: {ip, nom, zone}}, DHCP du mode pont, noms de zones
#   /var/lib/ianpf/adresses-detections.json   conflits, serveurs pirates, adresses fixes (7 jours au plus)
#   /etc/ianpf/dnsmasq-ianpf.conf       généré (modèle /opt/ianpf/etc-modeles/dnsmasq-ianpf.conf)
#   /var/lib/ianpf-dhcp/{hotes,baux,actif}   réservations pour dnsmasq, baux, marqueur « DHCP actif »
#   /etc/ianpf/unbound-noms-locaux.conf  noms <nom>.lan pour Unbound (inclus par unbound-ianpf.conf)
#
# RGPD : noms et réservations = décisions de l'administrateur (gardés jusqu'à suppression ; un nom sans
# réservation d'un appareil absent depuis NOMS_JOURS jours, 365 par défaut, est effacé). Détections : 7 jours.
# dnsmasq en « quiet-dhcp » : aucun bail écrit dans le journal système. Exports journalisés.
#
# Usage :
#   ianpf_adresses.py --veille            démon (détections, relais DHCP armé, noms DNS, purge)
#   ianpf_adresses.py --sonde             sonde DHCPDISCOVER, résultat JSON (dans l'espace réseau de la box)
#   ianpf_adresses.py --avant-demarrage   contrôle avant dnsmasq (ExecStartPre) : refus si un autre DHCP répond
#   ianpf_adresses.py --appliquer         régénère dnsmasq, réservations et noms DNS
# Licence : GPL-3.0-or-later
import csv, io, ipaddress, json, os, re, shutil, socket, stat, struct, subprocess, sys, time, unicodedata
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ianpf_commun as C
import ianpf_inventaire as INV

CONFIG = os.environ.get("IANPF_ADRESSES", "/var/lib/ianpf/adresses.json")
NOMS = os.environ.get("IANPF_NOMS", "/var/lib/ianpf/noms.json")
RESEAU = os.environ.get("IANPF_RESEAU", "/etc/ianpf/reseau.json")
DETECTIONS = os.environ.get("IANPF_DETECTIONS", "/var/lib/ianpf/adresses-detections.json")
SWITCH_PORTS = os.environ.get("IANPF_SWITCH_ETAT", "/var/lib/ianpf/switch-ports.json")
DOSSIER_DHCP = os.environ.get("IANPF_DHCP_DIR", "/var/lib/ianpf-dhcp")
BAUX = os.path.join(DOSSIER_DHCP, "baux")
HOTES = os.path.join(DOSSIER_DHCP, "hotes")
MARQUEUR = os.path.join(DOSSIER_DHCP, "actif")
CONF_DNSMASQ = os.environ.get("IANPF_CONF_DNSMASQ", "/etc/ianpf/dnsmasq-ianpf.conf")
MODELES = ("/opt/ianpf/etc-modeles/dnsmasq-ianpf.conf",
           os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "etc", "dnsmasq-ianpf.conf"))
NOMS_LOCAUX = os.environ.get("IANPF_NOMS_LOCAUX", "/etc/ianpf/unbound-noms-locaux.conf")
UNITE_DHCP, UNITE_DNS = "ianpf-dhcp", "ianpf-unbound"
UTILISATEUR_DHCP = "ianpf-dhcp"
DOMAINE = "lan"

MAX_RESERVATIONS = 1024
MAX_NOMS = 4096
MAX_LIGNES_CSV = 1024
BAIL_H = (1, 168, 12)                 # durée de bail : 1 h à 7 jours, 12 h par défaut
ARME_MAX_S = 86400                    # relais armé : abandonné au bout de 24 h
SONDE_S = 5.0                         # durée d'écoute d'une sonde (2 DISCOVER, à 0 et 2 s)
INTERVALLE_ARME = 20                  # sonde toutes les 20 s tant que le relais est armé
INTERVALLE_TOUR = 60
FENETRE_CONFLIT = 120                 # deux adresses matérielles pour une IP en 120 s = conflit
REPETITION_ALERTE = 3600              # une même alerte au plus une fois par heure
REPETITION_FIXE = 7 * 86400
BUDGET_ALERTES = (20, 600)            # au plus 20 alertes « adresses » par 10 min (anti-avalanche)
GARDE_DETECTIONS = 7 * 86400
NOMS_JOURS = 365
DEBOUNCE_DNS = 60
RE_MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
RE_ID = re.compile(r"^[a-z][a-z0-9_]{0,15}$")
RE_IFACE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
RE_NOM_INTERDIT = re.compile(r"[^\w .()'&+,/@-]", re.U)
RE_ETIQUETTE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
DEBUT_DANGEREUX = ("=", "+", "-", "@", "\t", "\r")
ROLES = {"lan": "PORT_LAN", "cam": "PORT_CAM", "srv": "PORT_SRV"}
ZONE_ROLE = {"PORT_WAN": "internet", "PORT_LAN": "pc", "PORT_CAM": "cameras", "PORT_SRV": "serveurs"}
NOMS_RESERVES = {"pare-feu", "box", "passerelle", "localhost", "wpad", "lan"}

ETH_P_ALL, ETH_P_IP = 0x0003, 0x0800
PACKET_OUTGOING = 4
SO_ATTACH_FILTER = 26
# filtre noyau (BPF classique) : ARP, ou UDP IPv4 non fragmenté de SOURCE 67 (réponses DHCP), jamais
# les copies sortantes ; le flux vidéo ne monte donc jamais jusqu'au démon.
FILTRE_BPF = [
    (0x20, 0, 0, 0xFFFFF004), (0x15, 11, 0, PACKET_OUTGOING),
    (0x28, 0, 0, 12), (0x15, 8, 0, 0x0806), (0x15, 0, 8, 0x0800),
    (0x30, 0, 0, 23), (0x15, 0, 6, 17),
    (0x28, 0, 0, 20), (0x45, 4, 0, 0x1FFF),
    (0xB1, 0, 0, 14), (0x48, 0, 0, 14), (0x15, 0, 1, 67),
    (0x06, 0, 0, 2048), (0x06, 0, 0, 0),
]


class Refus(Exception):
    """Refus propre : code court (traduit par l'interface : adr.e.<code>)."""
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def journal(*a):
    # SORTIE JSON (10/12/2026, règle produit) : le journal ne va JAMAIS sur la sortie standard, qui ne porte que les
    # réponses JSON (cause du défaut de la liaison VPN du passage 12) ; journald garde la sortie d'erreur de même.
    print(*a, file=sys.stderr, flush=True)

# ------------------------------------------------------------------ fichiers JSON (écriture atomique)
def lire_json(chemin, defaut=None):
    try:
        with open(chemin, encoding="utf-8") as f:
            v = json.load(f)
        return v if isinstance(v, dict) else ({} if defaut is None else defaut)
    except (OSError, ValueError):
        return {} if defaut is None else defaut


def ecrire_fichier(chemin, texte, mode=0o640, gid=None, uid=0):
    """Écriture atomique ; propriétaire et droits posés sur le DESCRIPTEUR (audit interne ROO-1 : jamais un chown /
    chmod par nom de chemin, qui suivrait un lien posé par un autre compte)."""
    os.makedirs(os.path.dirname(chemin) or ".", exist_ok=True)
    tmp = chemin + ".tmp"
    try:   # un reste .tmp (lien, tube…) n'est jamais suivi : retiré d'abord
        os.unlink(tmp)
    except OSError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), mode)
    os.fchmod(fd, mode)   # mode exact, quel que soit l'umask de l'appelant (service d'actions UMask=0077 -> 0600 :
    #                       dnsmasq, qui relit les réservations sous ianpf-dhcp, ne pouvait plus les lire)
    if gid is not None and hasattr(os, "fchown"):
        try:
            os.fchown(fd, uid, gid)
        except OSError:
            pass
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
        f.write(texte)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, chemin)


def ecrire_json(chemin, v, mode=0o640):
    ecrire_fichier(chemin, json.dumps(v, ensure_ascii=False, indent=1, sort_keys=True) + "\n", mode)


def _ouvrir_sur(chemin):
    """Descripteur en lecture d'un FICHIER ORDINAIRE : jamais à travers un lien, jamais bloqué par un tube
    (audit interne ROO-1, même modèle que lire_sur de ianpf_action / ianpf_postes)."""
    fd = os.open(chemin, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("pas un fichier ordinaire")
    except OSError:
        os.close(fd)
        raise
    return fd


def lire_texte(chemin, maxi=4_000_000):
    try:
        with os.fdopen(_ouvrir_sur(chemin), encoding="utf-8", errors="replace") as f:
            return f.read(maxi)
    except OSError:
        return ""

# ------------------------------------------------------------------ validation
def mac_ok(m):
    m = (m or "").strip().lower().replace("-", ":")
    if not RE_MAC.match(m) or not INV.mac_valide(m):
        raise Refus("mac")
    return m


def nom_ok(n, vide_permis=True):
    """Nom lisible : 1 à 40 caractères, lettres (toutes langues), chiffres, espace et . ( ) ' & + , / @ -,
    jamais au début un caractère qu'un tableur prendrait pour une formule (= + - @)."""
    if not isinstance(n, str):
        raise Refus("nom")
    n = unicodedata.normalize("NFC", n).strip()
    if not n:
        if vide_permis:
            return ""
        raise Refus("nom")
    if len(n) > 40 or RE_NOM_INTERDIT.search(n) or n.startswith(DEBUT_DANGEREUX) or any(ord(c) < 32 for c in n):
        raise Refus("nom")
    return " ".join(n.split())


def ip_ok(ip):
    ip = (ip or "").strip()
    if not C.ipv4(ip):
        raise Refus("ip")
    return ip


def etiquette(nom):
    """Nom DNS (étiquette) tiré d'un nom lisible : « PC Compta n°2 » -> « pc-compta-n2 »."""
    s = unicodedata.normalize("NFKD", nom or "").encode("ascii", "ignore").decode().lower()
    s = re.sub(r"[^a-z0-9]+", "-", s).strip("-")[:63].strip("-")
    return s if RE_ETIQUETTE.match(s) else ""

# ------------------------------------------------------------------ réseau : mode, zones, interfaces
def lire_reseau():
    r = lire_json(RESEAU)
    return r if r.get("mode") in ("pont", "routeur") else {"version": 1, "mode": "pont", "zones": []}


def mode():
    return lire_reseau().get("mode", "pont")


def interface_zone(z):
    """Interface IP d'une zone du mode routeur, celle où la box porte son adresse et sert le DHCP.
    Convention du cœur routeur (bin/ianpf-reseau, agent/ianpf_reseau.py) : chaque zone a SON pont « br-<id> »
    (le port ou la sous-interface VLAN « port.vlan » n'en est que le membre). ianpf-reseau écrit ce nom dans
    reseau.json (champ « interface ») ; à défaut, il est recalculé ici de la même façon."""
    i = z.get("interface")
    if isinstance(i, str) and RE_IFACE.match(i):
        return i
    zid = z.get("id", "")
    if isinstance(zid, str) and RE_ID.match(zid):
        nom = "br-" + zid
        return nom if len(nom) <= 15 else ""
    return ""


def zones_routeur(r=None):
    """Zones valides du mode routeur : [{id, nom, iface, reseau, box, dhcp}]."""
    r = r or lire_reseau()
    out = []
    for z in r.get("zones", []) if isinstance(r.get("zones"), list) else []:
        if not isinstance(z, dict) or not RE_ID.match(str(z.get("id", ""))):
            continue
        iface = interface_zone(z)
        try:
            itf = ipaddress.IPv4Interface(str(z.get("adresse", "")))
        except ValueError:
            itf = None
        d = z.get("dhcp") if isinstance(z.get("dhcp"), dict) else {}
        out.append({"id": z["id"], "nom": str(z.get("nom", z["id"]))[:32], "iface": iface, "type": str(z.get("type", "")),
                    "reseau": itf.network if itf else None, "box": str(itf.ip) if itf else "",
                    "vlan": z.get("vlan") if isinstance(z.get("vlan"), int) else None, "port": str(z.get("port", ""))[:15],
                    "dhcp": d})
    return out


def wans_routeur(r=None):
    r = r or lire_reseau()
    return {str(w.get("port")) for w in r.get("wan", []) if isinstance(w, dict) and RE_IFACE.match(str(w.get("port", "")))}


def reseaux_locaux(c=None):
    """Réseaux où une réservation a un sens : BOX_RESEAU (mode pont) ou réseaux des zones (routeur)."""
    c = c or C.lire_conf()
    if mode() == "routeur":
        return [z["reseau"] for z in zones_routeur() if z["reseau"]]
    try:
        return [ipaddress.IPv4Network(c.get("BOX_RESEAU", ""), strict=False)]
    except ValueError:
        return []


def ports_pont(c):
    """{interface: {"cle": PORT_*|"", "zone": ..., "etat": "up"|"down"}} pour chaque port du pont."""
    roles = {c.get(k, ""): k for k in ("PORT_WAN", "PORT_LAN", "PORT_CAM", "PORT_SRV") if c.get(k)}
    out = {i: {"cle": k, "zone": ZONE_ROLE[k], "etat": "absent"} for i, k in roles.items()}
    pont = c.get("PONT", "")
    if RE_IFACE.match(pont):
        for ligne in INV._cmd(["ip", "-o", "link", "show", "master", pont]).splitlines()[:256]:
            m = re.match(r"^\d+:\s+([A-Za-z0-9_.-]{1,15})[@:].*?\bstate (\w+)", ligne)
            if m:
                e = out.setdefault(m.group(1), {"cle": "", "zone": "autre", "etat": ""})
                e["etat"] = "up" if m.group(2) == "UP" else "down"
    return out


def interfaces_internes(c=None):
    """Interfaces où un serveur DHCP autre que la box est un PIRATE (côté Internet exclu)."""
    c = c or C.lire_conf()
    if mode() == "routeur":
        w = wans_routeur()
        out = set()
        for z in zones_routeur():
            if z["iface"]:
                out.add(z["iface"])
            if z["port"] and z["port"] not in w:
                out.add(z["port"])
        return out - w
    return {i for i in ports_pont(c) if i != c.get("PORT_WAN")}


def adresses_box(c=None):
    c = c or C.lire_conf()
    out = {c.get("BOX_IP", "")} - {""}
    for l in INV._cmd(["ip", "-4", "-o", "addr", "show"]).splitlines()[:512]:
        m = re.search(r"\binet (\d{1,3}(?:\.\d{1,3}){3})/", l)
        if m and C.ipv4(m.group(1)) and not m.group(1).startswith("127."):
            out.add(m.group(1))
    for z in zones_routeur() if mode() == "routeur" else []:
        if z["box"]:
            out.add(z["box"])
    return out


def serveurs_declares(c=None):
    c = c or C.lire_conf()
    return {x for x in c.get("SERVEURS_DHCP", "").replace(",", " ").split() if C.ipv4(x)}

# ------------------------------------------------------------------ configuration « adresses »
def lire_config():
    brut = lire_json(CONFIG)
    d = brut.get("dhcp") if isinstance(brut.get("dhcp"), dict) else {}
    cfg = {"version": 1,
           "dhcp": {"etat": d.get("etat") if d.get("etat") in ("non", "arme", "oui") else "non",
                    "debut": d.get("debut", "") if C.ipv4(d.get("debut", "")) else "",
                    "fin": d.get("fin", "") if C.ipv4(d.get("fin", "")) else "",
                    "bail_h": d["bail_h"] if isinstance(d.get("bail_h"), int) and BAIL_H[0] <= d["bail_h"] <= BAIL_H[1] else BAIL_H[2],
                    "dns_local": d.get("dns_local") is not False,
                    "arme_depuis": float(d["arme_depuis"]) if isinstance(d.get("arme_depuis"), (int, float)) else 0.0,
                    "reprendre": d.get("reprendre") is True,
                    # Z-H1 : « oui » écrit AVANT le démarrage (ExecStartPre relit le disque), marqué « en cours »
                    # jusqu'au démarrage confirmé ; la veille remet « non » si l'unité ne tourne pas
                    "en_cours": float(d["en_cours"]) if isinstance(d.get("en_cours"), (int, float)) else 0.0},
           "reservations": {}, "zones_noms": {}, "vus": {}}
    res = brut.get("reservations") if isinstance(brut.get("reservations"), dict) else {}
    for mac, r in list(res.items())[:MAX_RESERVATIONS]:
        if RE_MAC.match(mac) and isinstance(r, dict) and C.ipv4(r.get("ip", "")):
            z = r.get("zone", "") if isinstance(r.get("zone"), str) and (RE_ID.match(r.get("zone", "")) or r.get("zone") == "") else ""
            cfg["reservations"][mac] = {"ip": r["ip"], "zone": z, "depuis": float(r.get("depuis", 0) or 0)}
    zn = brut.get("zones_noms") if isinstance(brut.get("zones_noms"), dict) else {}
    for k, v in zn.items():
        if RE_ID.match(k) and isinstance(v, str):
            try:
                cfg["zones_noms"][k] = nom_ok(v)
            except Refus:
                pass
    vus = brut.get("vus") if isinstance(brut.get("vus"), dict) else {}
    for mac, t in list(vus.items())[:MAX_NOMS]:
        if RE_MAC.match(mac) and isinstance(t, (int, float)):
            cfg["vus"][mac] = float(t)
    return cfg


def ecrire_config(cfg):
    ecrire_json(CONFIG, cfg, 0o640)


def lire_noms():
    out = {}
    for mac, n in list(lire_json(NOMS).items())[:MAX_NOMS]:
        if RE_MAC.match(str(mac)) and isinstance(n, str):
            try:
                n = nom_ok(n)
            except Refus:
                continue
            if n:
                out[mac] = n
    return out


def ecrire_noms(noms):
    ecrire_json(NOMS, dict(sorted(noms.items())), 0o640)

# ------------------------------------------------------------------ observations (inventaire, baux, switch)
def inventaire():
    try:
        return INV.lire_inventaire()
    except Exception:
        return {}


def lire_baux():
    """Baux de dnsmasq : {mac: {ip, exp, nom}} (fichier « <expiration> <mac> <ip> <nom|*> <id|*> »)."""
    out = {}
    for l in lire_texte(BAUX, 2_000_000).splitlines()[:20000]:
        p = l.split()
        if len(p) >= 4 and p[0].isdigit() and RE_MAC.match(p[1]) and C.ipv4(p[2]):
            nom = p[3] if p[3] != "*" and INV.RE_NOM.match(p[3]) else ""
            out[p[1]] = {"ip": p[2], "exp": int(p[0]), "nom": nom}
    return out


def ports_switch():
    """{ip: "switch port"} d'après switch-ports.json (option SWITCH_COUPURE), s'il existe."""
    out = {}
    e = lire_json(SWITCH_PORTS)
    for ip, l in (e.get("ports") or {}).items() if isinstance(e.get("ports"), dict) else []:
        if C.ipv4(ip) and isinstance(l, list) and l and isinstance(l[0], dict):
            sw, pt = str(l[0].get("switch", ""))[:64], str(l[0].get("port", ""))[:16]
            if re.fullmatch(r"[A-Za-z0-9.:_-]{1,64}", sw) and re.fullmatch(r"[A-Za-z0-9/._-]{1,16}", pt):
                out[ip] = f"{sw} · {pt}"
    return out


def nom_lisible(mac, ip="", noms=None, inv=None):
    """Nom pour les alertes : nom de l'administrateur, nom réseau, fabricant, sinon l'adresse matérielle."""
    noms = lire_noms() if noms is None else noms
    inv = inventaire() if inv is None else inv
    a = inv.get(mac, {})
    nom = noms.get(mac) or a.get("nom") or ""
    fab = str(a.get("fabricant") or (INV.fabricant(mac) if RE_MAC.match(mac or "") else "")).split(",")[0].strip()[:24]
    if nom and fab:
        return f"{nom} ({fab})"
    return nom or fab or (ip or mac)

# ------------------------------------------------------------------ plages DHCP actives
def plages(c=None, cfg=None):
    """Plages servies par dnsmasq : [{id, iface, reseau, debut, fin, passerelle, dns, bail_h}].
    Pont : la plage unique d'adresses.json si le DHCP est « oui ». Routeur : chaque zone dont dhcp.actif."""
    c = c or C.lire_conf()
    cfg = cfg or lire_config()
    out = []
    if mode() == "routeur":
        for z in zones_routeur():
            d = z["dhcp"]
            if d.get("actif") is not True or not z["iface"] or not z["reseau"]:
                continue
            p = verifier_plage(d.get("debut", ""), d.get("fin", ""), z["reseau"], {z["box"]})
            if p:
                continue
            bail = d.get("bail_h") if isinstance(d.get("bail_h"), int) and BAIL_H[0] <= d["bail_h"] <= BAIL_H[1] else BAIL_H[2]
            out.append({"id": z["id"], "iface": z["iface"], "reseau": z["reseau"], "debut": d["debut"], "fin": d["fin"],
                        "passerelle": z["box"], "dns": z["box"] if d.get("dns_local", True) is not False else "",
                        "bail_h": bail})
        return out
    d = cfg["dhcp"]
    if d["etat"] != "oui":
        return out
    try:
        net = ipaddress.IPv4Network(c.get("BOX_RESEAU", ""), strict=False)
    except ValueError:
        return out
    if verifier_plage(d["debut"], d["fin"], net, {c.get("BOX_IP", ""), c.get("PASSERELLE", "")}):
        return out
    out.append({"id": "pont", "iface": c.get("PONT", ""), "reseau": net, "debut": d["debut"], "fin": d["fin"],
                "passerelle": c.get("PASSERELLE", ""), "dns": c.get("BOX_IP", "") if d["dns_local"] else "",
                "bail_h": d["bail_h"]})
    return out


def verifier_plage(debut, fin, net, interdites):
    """"" si la plage est valable, sinon un code d'erreur."""
    if not (C.ipv4(debut) and C.ipv4(fin)) or net is None:
        return "plage"
    a, b = ipaddress.IPv4Address(debut), ipaddress.IPv4Address(fin)
    if a not in net or b not in net or a > b:
        return "plage_reseau"
    if net.prefixlen < 31 and (a == net.network_address or b == net.broadcast_address):
        return "plage_reseau"
    if int(b) - int(a) + 1 > 65534:
        return "plage"
    for x in interdites:
        if C.ipv4(x) and a <= ipaddress.IPv4Address(x) <= b:
            return "plage_box"
    return ""


def dans_plages(ip, pl):
    if not C.ipv4(ip):
        return False
    a = ipaddress.IPv4Address(ip)
    return any(ipaddress.IPv4Address(p["debut"]) <= a <= ipaddress.IPv4Address(p["fin"]) for p in pl)

# ------------------------------------------------------------------ génération : dnsmasq, réservations, noms DNS
ENTETE_DNSMASQ = """# IA-N Pare-feu — serveur DHCP de la box (dnsmasq, DHCP SEUL)
port=0
no-resolv
no-hosts
no-poll
# @INTERFACES@
bind-dynamic
except-interface=lo
user=ianpf-dhcp
group=ianpf-dhcp
pid-file=/run/ianpf-dhcp/dnsmasq.pid
dhcp-leasefile=/var/lib/ianpf-dhcp/baux
dhcp-hostsfile=/var/lib/ianpf-dhcp/hotes
dhcp-authoritative
dhcp-lease-max=2000
quiet-dhcp
"""


def modele_dnsmasq():
    for p in MODELES:
        t = lire_texte(p, 64_000)
        if "# @INTERFACES@" in t and "port=0" in t:
            return t
    return ENTETE_DNSMASQ


def texte_dnsmasq(c, pl):
    ifaces = sorted({p["iface"] for p in pl if RE_IFACE.match(p["iface"] or "")})
    t = modele_dnsmasq().replace("# @INTERFACES@", "\n".join(f"interface={i}" for i in ifaces) or "# (aucune interface)")
    # garde-fou : le modèle ne doit jamais rallumer le DNS de dnsmasq ni lancer un script
    if not re.search(r"(?m)^port=0$", t) or re.search(r"(?m)^\s*(dhcp-script|conf-dir|conf-file|addn-hosts|server)=", t):
        t = ENTETE_DNSMASQ.replace("# @INTERFACES@", "\n".join(f"interface={i}" for i in ifaces))
    lignes = ["", "# --- plages (générées par ianpf_adresses.py, ne pas modifier)"]
    box = c.get("BOX_IP", "")
    for p in pl:
        tag = "z_" + p["id"]
        lignes.append(f"dhcp-range=set:{tag},{p['debut']},{p['fin']},{p['reseau'].netmask},{p['bail_h']}h")
        if C.ipv4(p["passerelle"]):
            lignes.append(f"dhcp-option=tag:{tag},option:router,{p['passerelle']}")
        if C.ipv4(p["dns"]):
            lignes.append(f"dhcp-option=tag:{tag},option:dns-server,{p['dns']}")
        ntp = p["passerelle"] if mode() == "routeur" else box
        if C.ipv4(ntp):
            lignes.append(f"dhcp-option=tag:{tag},option:ntp-server,{ntp}")
    lignes.append(f"dhcp-option=option:domain-name,{DOMAINE}")
    return t.rstrip("\n") + "\n" + "\n".join(lignes) + "\n"


def texte_hotes(cfg, pl):
    """Réservations servies : seulement celles qui tombent dans le réseau d'une plage active."""
    nets = [p["reseau"] for p in pl]
    out = ["# réservations IA-N Pare-feu (générées) : adresse matérielle,adresse IP"]
    for mac, r in sorted(cfg["reservations"].items()):
        if any(ipaddress.IPv4Address(r["ip"]) in n for n in nets):
            out.append(f"{mac},{r['ip']}")
    return "\n".join(out) + "\n"


def correspondances_noms(c=None, cfg=None, noms=None, inv=None, baux=None):
    """[(étiquette, ip, mac)] : machines réservées ou nommées, joignables par <étiquette>.lan."""
    c = c or C.lire_conf()
    cfg = cfg or lire_config()
    noms = lire_noms() if noms is None else noms
    inv = inventaire() if inv is None else inv
    baux = lire_baux() if baux is None else baux
    nets = reseaux_locaux(c)
    pris, out = set(NOMS_RESERVES), []
    macs = sorted(set(cfg["reservations"]) | set(noms))
    for mac in macs:
        nom = noms.get(mac) or ""
        r = cfg["reservations"].get(mac)
        ip = (r or {}).get("ip") or (baux.get(mac) or {}).get("ip") or (inv.get(mac) or {}).get("ip") or ""
        if not nom or not C.ipv4(ip) or not any(ipaddress.IPv4Address(ip) in n for n in nets):
            continue
        base = etiquette(nom)
        if not base:
            continue
        e, i = base, 2
        while e in pris:
            e, i = f"{base[:58]}-{i}", i + 1
        pris.add(e)
        out.append((e, ip, mac))
    return out


def texte_noms_locaux(c, corr):
    l = ["# IA-N Pare-feu — noms DNS locaux (générés par ianpf_adresses.py, ne pas modifier)", "server:",
         f'  local-zone: "{DOMAINE}." static']
    box = c.get("BOX_IP", "")
    if C.ipv4(box):
        l.append(f'  local-data: "pare-feu.{DOMAINE}. 300 IN A {box}"')
    for e, ip, _mac in corr:
        l.append(f'  local-data: "{e}.{DOMAINE}. 300 IN A {ip}"')
        l.append(f'  local-data-ptr: "{ip} 300 {e}.{DOMAINE}."')
    return "\n".join(l) + "\n"


def _gid(nom):
    try:
        import grp
        return grp.getgrnam(nom).gr_gid
    except (ImportError, KeyError):
        return None


def systemctl(op, unite, delai=60):
    try:
        return subprocess.run(["systemctl", op, unite], capture_output=True, text=True, timeout=delai).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _rr_noms(texte):
    """Lignes local-zone et enregistrements (forme RR) d'un fichier de noms locaux ; None si illisible."""
    zones, rr = [], set()
    for l in (texte or "").splitlines():
        l = l.strip()
        m = re.fullmatch(r'local-data: "([^"]+)"', l)
        if m:
            rr.add(m.group(1)); continue
        m = re.fullmatch(r'local-data-ptr: "(\S+) (\d+) (\S+)"', l)
        if m:
            try:
                rr.add(f"{ipaddress.ip_address(m.group(1)).reverse_pointer}. {m.group(2)} IN PTR {m.group(3)}")
            except ValueError:
                return None
            continue
        if l.startswith("local-zone:"):
            zones.append(l)
    return zones, rr


def _controle(args, entree=None):
    try:
        r = subprocess.run(["/usr/sbin/unbound-control", "-c", "/etc/ianpf/unbound.conf", *args], input=entree,
                           capture_output=True, text=True, timeout=120)
        return r.returncode == 0 and "error" not in r.stdout.lower()
    except (OSError, subprocess.SubprocessError):
        return False


def recharger_dns(ancien=None, nouveau=None):
    """Noms locaux changés. D'abord SANS rechargement : seuls les enregistrements ajoutés / retirés sont passés à
    Unbound (unbound-control local_datas / local_datas_remove) — un « reload » relit toutes les zones (menaces,
    catégories : ~15 s sans réponse DNS sur le banc, essais D5/D6). Sinon rechargement, et en dernier recours redémarrage."""
    if not actif(UNITE_DNS):
        return
    a, n = _rr_noms(ancien) if ancien is not None else None, _rr_noms(nouveau) if nouveau is not None else None
    if a and n and a[0] == n[0]:
        retires = sorted({x.split()[0] for x in a[1] - n[1]})
        ajouts = sorted(n[1] - a[1])
        # un nom retiré puis rajouté (adresse changée) : retrait de tout le nom, puis ajout des enregistrements actuels
        ajouts = sorted(set(ajouts) | {x for x in n[1] if x.split()[0] in set(retires)})
        if (not retires or _controle(["local_datas_remove"], "\n".join(retires) + "\n")) and \
                (not ajouts or _controle(["local_datas"], "\n".join(ajouts) + "\n")):
            return
    for op in ("reload_keep_cache", "reload"):
        try:
            r = subprocess.run(["/usr/sbin/unbound-control", "-c", "/etc/ianpf/unbound.conf", op],
                               capture_output=True, text=True, timeout=120)
            if r.returncode == 0 and "error" not in r.stdout.lower():
                return
        except (OSError, subprocess.SubprocessError):
            pass
    systemctl("try-restart", UNITE_DNS)


def actif(unite):
    try:
        return subprocess.run(["systemctl", "is-active", "-q", unite], timeout=10, capture_output=True).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def ecrire_si_change(chemin, texte, mode_=0o640, gid=None):
    if lire_texte(chemin, 8_000_000) == texte:
        try:   # contenu identique : droits quand même remis (fichier laissé en 0600 par une version précédente),
            fd = _ouvrir_sur(chemin)   # sur le DESCRIPTEUR du fichier ordinaire lu (audit interne ROO-1)
            try:
                st = os.fstat(fd)
                if st.st_mode & 0o7777 != mode_:
                    os.fchmod(fd, mode_)
                if gid is not None and st.st_gid != gid:
                    os.fchown(fd, 0, gid)
            finally:
                os.close(fd)
        except OSError:
            pass
        return False
    ecrire_fichier(chemin, texte, mode_, gid)
    return True


_DNS = {"t": float("-inf"), "attente": False}  # -inf = jamais (0.0 = démarrage du système)


def appliquer(c=None, cfg=None, recharger=True, dns_immediat=True):
    """Régénère dnsmasq, réservations et noms DNS ; recharge ce qui a changé.
    Renvoie {"dhcp": changé ?, "dns": changé ?}."""
    c = c or C.lire_conf()
    cfg = cfg or lire_config()
    pl = plages(c, cfg)
    gid = _gid(UTILISATEUR_DHCP)
    ch_conf = ecrire_si_change(CONF_DNSMASQ, texte_dnsmasq(c, pl), 0o644)
    ch_hotes = False
    if os.path.isdir(DOSSIER_DHCP):
        ch_hotes = ecrire_si_change(HOTES, texte_hotes(cfg, pl), 0o640, gid)
        if pl:
            ecrire_si_change(MARQUEUR, "actif\n", 0o644)
        elif os.path.exists(MARQUEUR):
            os.unlink(MARQUEUR)
    avant_dns = lire_texte(NOMS_LOCAUX, 8_000_000)
    if _DNS.get("charge") is None:
        _DNS["charge"] = avant_dns          # ce qu'Unbound a chargé à son dernier démarrage / rechargement
    ch_dns = ecrire_si_change(NOMS_LOCAUX, texte_noms_locaux(c, correspondances_noms(c, cfg)), 0o644)
    if recharger:
        if pl and actif(UNITE_DHCP):
            if ch_conf:
                systemctl("restart", UNITE_DHCP)
            elif ch_hotes:
                systemctl("reload", UNITE_DHCP)     # SIGHUP : dnsmasq relit le fichier des réservations
        if ch_dns or _DNS["attente"]:
            if dns_immediat or time.monotonic() - _DNS["t"] > DEBOUNCE_DNS:
                nouveau = lire_texte(NOMS_LOCAUX, 8_000_000)
                recharger_dns(_DNS.get("charge"), nouveau)
                _DNS.update(t=time.monotonic(), attente=False, charge=nouveau)
            else:
                _DNS["attente"] = True
    return {"dhcp": ch_conf or ch_hotes, "dns": ch_dns}

# ------------------------------------------------------------------ sonde DHCP (DHCPDISCOVER)
def somme_ip(h):
    s = 0
    for i in range(0, len(h), 2):
        s += (h[i] << 8) + h[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def trame_discover(mac, xid, type_msg=1, options=b""):
    """Trame Ethernet complète d'un DHCPDISCOVER diffusé (type_msg=3 + options 50/54 : DHCPREQUEST, pour le
    client d'essai du banc), drapeau « réponse en diffusion » levé (réponse vue quel que soit le port)."""
    mb = bytes(int(x, 16) for x in mac.split(":"))
    bootp = struct.pack("!BBBBIHH", 1, 1, 6, 0, xid, 0, 0x8000) + b"\0" * 16 + mb + b"\0" * 10 + b"\0" * 192
    opts = (b"\x63\x82\x53\x63" + bytes((53, 1, type_msg)) + bytes(options) + b"\x37\x04\x01\x03\x06\x36"
            + b"\x3c\x0bianpf-sonde" + b"\xff")
    charge = bootp + opts
    charge += b"\0" * max(0, 300 - len(charge))
    udp = struct.pack("!HHHH", 68, 67, 8 + len(charge), 0) + charge
    ip = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), xid & 0xFFFF, 0, 64, 17, 0,
                               b"\0\0\0\0", b"\xff\xff\xff\xff"))
    ip[10:12] = struct.pack("!H", somme_ip(bytes(ip)))
    return b"\xff" * 6 + mb + b"\x08\x00" + bytes(ip) + udp


def analyser_reponse(t):
    """Réponse DHCP (BOOTREPLY) -> {xid, type, serveur, yiaddr, mac_src, ip_src, chaddr} ou None. Jamais d'exception."""
    try:
        t = bytes(t)
        if len(t) < 14 + 20 + 8 + 240 or t[12:14] != b"\x08\x00" or t[14] >> 4 != 4:
            return None
        ihl = (t[14] & 0x0F) * 4
        total = struct.unpack("!H", t[16:18])[0]
        if ihl < 20 or 14 + total > len(t) or t[23] != 17 or struct.unpack("!H", t[20:22])[0] & 0x3FFF:
            return None
        u = 14 + ihl
        sport, _dport, ulen = struct.unpack("!HHH", t[u:u + 6])
        if sport != 67 or ulen < 8 + 240 or u + ulen > 14 + total:
            return None
        b = t[u + 8:u + ulen]
        if b[0] != 2 or b[1] != 1 or b[2] != 6 or b[236:240] != b"\x63\x82\x53\x63":
            return None
        vues, i, o = {}, 0, b[240:]
        while i < len(o):
            code = o[i]
            if code == 0:
                i += 1
                continue
            if code == 255 or i + 1 >= len(o):
                break
            lg = o[i + 1]
            v = o[i + 2:i + 2 + lg]
            if len(v) != lg:
                break
            if code in (3, 6, 53, 54) and code not in vues:
                vues[code] = v
            i += 2 + lg
        typ = vues.get(53, b"\0")[:1]
        nomtype = {b"\x02": "offer", b"\x05": "ack", b"\x06": "nak"}.get(typ, "")
        if not nomtype:
            return None
        serveur = socket.inet_ntoa(vues[54]) if len(vues.get(54, b"")) == 4 else ""
        premiere = lambda c: socket.inet_ntoa(vues[c][:4]) if len(vues.get(c, b"")) >= 4 else ""
        return {"xid": struct.unpack("!I", b[4:8])[0], "type": nomtype, "serveur": serveur,
                "routeur": premiere(3), "dns": premiere(6),
                "yiaddr": socket.inet_ntoa(b[16:20]), "mac_src": INV.mac_txt(t[6:12]),
                "ip_src": socket.inet_ntoa(t[26:30]), "chaddr": INV.mac_txt(b[28:34])}
    except (struct.error, IndexError, ValueError, OSError):
        return None


def attacher_filtre(s):
    import ctypes
    prog = b"".join(struct.pack("HBBI", *i) for i in FILTRE_BPF)
    tampon = ctypes.create_string_buffer(prog)
    s.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, struct.pack("HL", len(FILTRE_BPF), ctypes.addressof(tampon)))
    return tampon


def mac_interface(iface):
    try:
        with open(f"/sys/class/net/{iface}/address") as f:
            m = f.read().strip()
        return m if RE_MAC.match(m) else ""
    except OSError:
        return ""


def sonder(c=None, sorties=None, duree=SONDE_S):
    """Envoie un DHCPDISCOVER sur chaque interface de sortie (pont : PONT ; routeur : interfaces des zones à
    servir) et écoute TOUTES les réponses, sur tous les ports (avant le pare-feu : un serveur interne bloqué
    est vu aussi). Renvoie {"ok": bool, "serveurs": [{mac, ip, serveur, port, cote, declare, nom}]}.
    Les réponses de la box elle-même (adresses de la box) sont ignorées."""
    c = c or C.lire_conf()
    if not hasattr(socket, "AF_PACKET"):
        return {"ok": False, "erreur": "plateforme", "serveurs": []}
    if sorties is None:
        if mode() == "routeur":
            sorties = [z["iface"] for z in zones_routeur() if z["iface"] and (z["dhcp"] or {}).get("actif")]
            sorties = sorties or [z["iface"] for z in zones_routeur() if z["iface"]]
        else:
            sorties = [c.get("PONT", "")]
    sorties = [s for s in sorties if RE_IFACE.match(s or "")]
    internes = interfaces_internes(c)
    wan = {c.get("PORT_WAN", "")} if mode() == "pont" else wans_routeur()
    box, declares = adresses_box(c), serveurs_declares(c)
    try:
        ecoute = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        _garde = attacher_filtre(ecoute)
        ecoute.settimeout(0.2)
    except OSError as e:
        return {"ok": False, "erreur": "socket", "detail": type(e).__name__, "serveurs": []}
    xids, envois = {}, []
    try:
        for iface in sorties:
            mac = mac_interface(iface)
            if not mac:
                continue
            try:
                s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_IP))
                s.bind((iface, ETH_P_IP))
            except OSError:
                continue
            xid = int.from_bytes(os.urandom(4), "big")
            xids[xid] = iface
            envois.append((s, trame_discover(mac, xid)))
        if not envois:
            return {"ok": False, "erreur": "interface", "serveurs": []}
        vus, fin, second = {}, time.monotonic() + duree, time.monotonic() + 2.0
        for s, t in envois:
            s.send(t)
        relance = False
        while time.monotonic() < fin:
            if not relance and time.monotonic() >= second:
                for s, t in envois:
                    try:
                        s.send(t)
                    except OSError:
                        pass
                relance = True
            try:
                t, adr = ecoute.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            if adr[2] == PACKET_OUTGOING:
                continue
            r = analyser_reponse(t)
            if not r or r["xid"] not in xids:
                continue
            ident = r["serveur"] or r["ip_src"]
            if ident in box or r["ip_src"] in box:
                continue
            port = adr[0]
            cle = (r["mac_src"], ident)
            # même réponse vue sur le port puis sur le pont : on garde le PORT (plus précis)
            if cle in vus and vus[cle]["port"] in internes | wan:
                continue
            vus[cle] = {"mac": r["mac_src"], "ip": r["ip_src"], "serveur": ident, "port": port,
                        "cote": "internet" if port in wan else ("interne" if port in internes else "inconnu"),
                        "declare": ident in declares or r["ip_src"] in declares, "propose": r["yiaddr"]}
        noms, inv = lire_noms(), inventaire()
        out = list(vus.values())
        for v in out:
            v["nom"] = nom_lisible(v["mac"], v["ip"], noms, inv)
        return {"ok": True, "serveurs": out, "sorties": sorties}
    finally:
        for s, _t in envois:
            s.close()
        ecoute.close()


def sonder_netns(delai=30):
    """Sonde lancée depuis le service d'actions (hors espace réseau de la box) : sous-processus dans le netns."""
    try:
        r = subprocess.run(C.dans_netns([sys.executable or "/usr/bin/python3", "-I", "-B", os.path.abspath(__file__), "--sonde"]),
                           capture_output=True, text=True, timeout=delai)
        # lecture STRICTE (règle SORTIE JSON) : la sonde ne répond que par un JSON ; une ligne parasite = « sonde »
        v = json.loads(r.stdout) if r.stdout.strip() else {}
        return v if isinstance(v, dict) and isinstance(v.get("serveurs"), list) else {"ok": False, "erreur": "sonde", "serveurs": []}
    except (OSError, subprocess.SubprocessError, ValueError, IndexError):
        return {"ok": False, "erreur": "sonde", "serveurs": []}


def resume_serveurs(serveurs):
    return ", ".join(f"{s.get('nom') or s.get('mac')} [{s.get('serveur')}, {s.get('port')}]" for s in serveurs)[:280]

# ------------------------------------------------------------------ opérations (service d'actions)
def charger_textes():
    C.texte_fr("_", {})
    try:
        with open(os.path.join(C.LANGUES, "adresses", "fr.json"), encoding="utf-8") as f:
            for k, v in json.load(f).items():
                C._fr.setdefault(k, v)
    except (OSError, ValueError, AttributeError):
        pass


def _texte(p, cle, maxi):
    v = p.get(cle, "")
    if not isinstance(v, str) or len(v) > maxi:
        raise Refus("parametre")
    return v


def zone_de_ip(ip, c=None):
    if mode() != "routeur" or not C.ipv4(ip):
        return ""
    a = ipaddress.IPv4Address(ip)
    for z in zones_routeur():
        if z["reseau"] and a in z["reseau"]:
            return z["id"]
    return ""


def controle_reservation(mac, ip, cfg, c, inv=None, baux=None, zone=""):
    """"" ou code d'erreur. Adresse dans un réseau local (zone en routeur), ni réseau, ni diffusion, ni box,
    ni passerelle ; pas déjà réservée pour une autre machine ; pas utilisée par une autre machine vue < 24 h."""
    a = ipaddress.IPv4Address(ip)
    if mode() == "routeur":
        zs = [z for z in zones_routeur() if z["reseau"] and a in z["reseau"]]
        if not zs or (zone and zs[0]["id"] != zone):
            return "ip_zone"
        net, interdites = zs[0]["reseau"], {zs[0]["box"]}
    else:
        nets = reseaux_locaux(c)
        if not nets or a not in nets[0]:
            return "ip_reseau"
        net, interdites = nets[0], {c.get("BOX_IP", ""), c.get("PASSERELLE", "")}
    if net.prefixlen < 31 and a in (net.network_address, net.broadcast_address):
        return "ip_reseau"
    if ip in interdites or ip in adresses_box(c):
        return "ip_box"
    for m, r in cfg["reservations"].items():
        if m != mac and r["ip"] == ip:
            return "ip_reservee"
    inv = inventaire() if inv is None else inv
    baux = lire_baux() if baux is None else baux
    maintenant = time.time()
    for m, x in inv.items():
        if m != mac and x.get("ip") == ip and maintenant - x.get("derniere", 0) < 86400:
            return "ip_utilisee"
    for m, x in baux.items():
        if m != mac and x["ip"] == ip and x["exp"] > maintenant:
            return "ip_utilisee"
    return ""


def op_renommer(p):
    mac, nom = mac_ok(_texte(p, "mac", 17)), nom_ok(_texte(p, "nom", 120))
    with C.Verrou():
        noms = lire_noms()
        if nom:
            if mac not in noms and len(noms) >= MAX_NOMS:
                raise Refus("plein")
            noms[mac] = nom
        else:
            noms.pop(mac, None)
        ecrire_noms(noms)
    C.evenement("info", "adresses", mac, "adr.msg.renomme" if nom else "adr.msg.nom_efface", auteur="administrateur",
                mac=mac, nom=nom)
    appliquer(dns_immediat=True)
    return {}


def op_reserver(p):
    mac, ip = mac_ok(_texte(p, "mac", 17)), ip_ok(_texte(p, "ip", 15))
    nom = nom_ok(_texte(p, "nom", 120))
    zone = _texte(p, "zone", 16)
    if zone and not RE_ID.match(zone):
        raise Refus("parametre")
    c = C.lire_conf()
    with C.Verrou():
        cfg = lire_config()
        if mac not in cfg["reservations"] and len(cfg["reservations"]) >= MAX_RESERVATIONS:
            raise Refus("plein")
        err = controle_reservation(mac, ip, cfg, c, zone=zone)
        if err:
            raise Refus(err)
        cfg["reservations"][mac] = {"ip": ip, "zone": zone or zone_de_ip(ip, c), "depuis": time.time()}
        ecrire_config(cfg)
        if nom:
            noms = lire_noms()
            noms[mac] = nom
            ecrire_noms(noms)
    C.evenement("info", "adresses", ip, "adr.msg.reserve", auteur="administrateur", mac=mac, ip=ip,
                nom=nom or nom_lisible(mac, ip))
    appliquer(c, dns_immediat=True)
    return {"conseil": not plages(c)}


def op_supprimer(p):
    mac = mac_ok(_texte(p, "mac", 17))
    with C.Verrou():
        cfg = lire_config()
        r = cfg["reservations"].pop(mac, None)
        if r is None:
            raise Refus("absente")
        ecrire_config(cfg)
    C.evenement("info", "adresses", r["ip"], "adr.msg.reservation_supprimee", auteur="administrateur", mac=mac, ip=r["ip"])
    appliquer(dns_immediat=True)
    return {}


def op_zone_nom(p):
    zone, nom = _texte(p, "zone", 16), nom_ok(_texte(p, "nom", 120))
    if not RE_ID.match(zone):
        raise Refus("parametre")
    with C.Verrou():
        r = lire_json(RESEAU)
        ecrite = False
        if isinstance(r.get("zones"), list):
            for z in r["zones"]:
                if isinstance(z, dict) and z.get("id") == zone and nom:
                    z["nom"] = nom
                    ecrire_reseau(r)
                    ecrite = True
                    break
        if not ecrite:   # mode pont sans reseau.json : nom gardé dans adresses.json
            if mode() == "routeur":
                raise Refus("zone")
            cfg = lire_config()
            if nom:
                cfg["zones_noms"][zone] = nom
            else:
                cfg["zones_noms"].pop(zone, None)
            ecrire_config(cfg)
    C.evenement("info", "adresses", "box", "adr.msg.zone_nom", auteur="administrateur", zone=zone, nom=nom or "-")
    return {}


def ecrire_reseau(r):
    """Écrit reseau.json (copie de l'ancien d'abord : reseau.json.precedent), droits 640 root:ianpf-ui.
    Seules les parties « nom » et « dhcp » des zones sont écrites ici ; le reste appartient au cœur routeur."""
    if os.path.exists(RESEAU):
        try:
            shutil.copy2(RESEAU, RESEAU + ".precedent")
        except OSError:
            pass
    ecrire_fichier(RESEAU, json.dumps(r, ensure_ascii=False, indent=1) + "\n", 0o640, _gid("ianpf-ui"))


def op_zone_ports(p):
    """Mode pont : affectation des ports internes aux zones (PORT_LAN obligatoire ; PORT_WAN jamais changé ici).
    Écrit les clés PORT_* (ecrire_conf), recharge le pare-feu ; en cas d'échec, remet l'ancienne affectation."""
    if mode() != "pont":
        raise Refus("mode")
    c = C.lire_conf()
    ports = ports_pont(c)
    voulu = {}
    for role, cle in ROLES.items():
        v = _texte(p, role, 15).strip()
        if v and (not RE_IFACE.match(v) or v not in ports or v == c.get("PORT_WAN")):
            raise Refus("port")
        voulu[cle] = v
    if not voulu["PORT_LAN"]:
        raise Refus("port_lan")
    pris = [v for v in voulu.values() if v]
    if len(pris) != len(set(pris)):
        raise Refus("port_double")
    avant = {k: c.get(k, "") for k in voulu}
    if avant == voulu:
        return {"change": False}
    for k, v in voulu.items():
        if v != avant[k]:
            C.ecrire_conf(k, v)
    if not systemctl("restart", "ianpf-pare-feu", 120):
        for k, v in avant.items():
            C.ecrire_conf(k, v)
        systemctl("restart", "ianpf-pare-feu", 120)
        C.evenement("critique", "adresses", "box", "adr.msg.zone_ports_echec", auteur="administrateur")
        raise Refus("pare_feu")
    systemctl("try-restart", "ianpf-agent")
    C.evenement("important", "adresses", "box", "adr.msg.zone_ports", auteur="administrateur",
                lan=voulu["PORT_LAN"], cam=voulu["PORT_CAM"] or "-", srv=voulu["PORT_SRV"] or "-")
    return {"change": True}


def proposition_plage(c=None, inv=None):
    """Plage proposée pour reprendre le DHCP de la box Internet : enveloppe des adresses vues (réseau de la box),
    hors box et passerelle ; à défaut .100-.199."""
    c = c or C.lire_conf()
    inv = inventaire() if inv is None else inv
    try:
        net = ipaddress.IPv4Network(c.get("BOX_RESEAU", ""), strict=False)
    except ValueError:
        return {}
    exclues = {c.get("BOX_IP", ""), c.get("PASSERELLE", "")}
    ips = sorted({ipaddress.IPv4Address(a["ip"]) for a in inv.values()
                  if C.ipv4(a.get("ip", "")) and a.get("zone") != "internet" and a["ip"] not in exclues
                  and ipaddress.IPv4Address(a["ip"]) in net and time.time() - a.get("derniere", 0) < 7 * 86400})
    hotes = list(net.hosts())
    if not hotes:
        return {}
    if ips and len(ips) >= 3:
        debut, fin = ips[0], ips[-1]
    else:
        debut = hotes[min(99, len(hotes) - 1)]
        fin = hotes[min(198, len(hotes) - 1)]
    for x in exclues:   # la plage ne doit contenir ni la box ni la passerelle : on la décale si besoin
        if C.ipv4(x) and debut <= ipaddress.IPv4Address(x) <= fin:
            x = ipaddress.IPv4Address(x)
            if x - debut < fin - x:
                debut = x + 1
            else:
                fin = x - 1
    if debut > fin:
        return {}
    n = sum(1 for a in inv.values() if C.ipv4(a.get("ip", "")) and debut <= ipaddress.IPv4Address(a["ip"]) <= fin)
    return {"debut": str(debut), "fin": str(fin), "n": n}


def op_dhcp_regler(p):
    """Réglage de la plage. Pont : plage unique dans adresses.json. Routeur : zones[].dhcp de reseau.json."""
    c = C.lire_conf()
    debut, fin = ip_ok(_texte(p, "debut", 15)), ip_ok(_texte(p, "fin", 15))
    bail = p.get("bail_h", BAIL_H[2])
    if not isinstance(bail, int) or isinstance(bail, bool) or not BAIL_H[0] <= bail <= BAIL_H[1]:
        raise Refus("bail")
    dns_local = p.get("dns_local", True)
    if not isinstance(dns_local, bool):
        raise Refus("parametre")
    if mode() == "routeur":
        zone = _texte(p, "zone", 16)
        z = next((x for x in zones_routeur() if x["id"] == zone), None)
        if not z or not z["reseau"]:
            raise Refus("zone")
        err = verifier_plage(debut, fin, z["reseau"], {z["box"]})
        if err:
            raise Refus(err)
        with C.Verrou():
            r = lire_json(RESEAU)
            for x in r.get("zones", []):
                if isinstance(x, dict) and x.get("id") == zone:
                    d = x.get("dhcp") if isinstance(x.get("dhcp"), dict) else {}
                    d.update(debut=debut, fin=fin, bail_h=bail, dns_local=dns_local)
                    d.setdefault("actif", False)
                    x["dhcp"] = d
            ecrire_reseau(r)
    else:
        try:
            net = ipaddress.IPv4Network(c.get("BOX_RESEAU", ""), strict=False)
        except ValueError:
            raise Refus("plage")
        err = verifier_plage(debut, fin, net, {c.get("BOX_IP", ""), c.get("PASSERELLE", "")})
        if err:
            raise Refus(err)
        with C.Verrou():
            cfg = lire_config()
            cfg["dhcp"].update(debut=debut, fin=fin, bail_h=bail, dns_local=dns_local)
            ecrire_config(cfg)
    C.evenement("info", "dhcp", "box", "adr.msg.dhcp_regle", auteur="administrateur", debut=debut, fin=fin, bail=bail)
    if plages(c):
        appliquer(c)
    return {}


def prereprendre_baux(c, cfg):
    """Étape 2 de l'assistant : les adresses déjà données par la box Internet (vues par l'inventaire depuis
    moins de 24 h, dans la plage) sont recopiées comme baux : chaque machine garde son adresse au renouvellement."""
    if not os.path.isdir(DOSSIER_DHCP) or lire_baux():
        return 0
    pl = plages(c, cfg)
    if not pl:
        return 0
    maintenant, lignes, prises = time.time(), [], set()
    for mac, a in inventaire().items():
        ip = a.get("ip", "")
        if (C.ipv4(ip) and dans_plages(ip, pl) and ip not in prises and maintenant - a.get("derniere", 0) < 86400
                and a.get("confirme") and a.get("zone") != "internet" and mac not in cfg["reservations"]):
            prises.add(ip)
            lignes.append(f"{int(maintenant + pl[0]['bail_h'] * 3600)} {mac} {ip} * *")
    if lignes:
        try:
            import pwd
            uid_dhcp = pwd.getpwnam(UTILISATEUR_DHCP).pw_uid
        except (ImportError, KeyError):
            uid_dhcp = 0
        # propriétaire dnsmasq posé sur le descripteur du fichier neuf (audit interne ROO-1), jamais par nom
        ecrire_fichier(BAUX, "\n".join(lignes[:2000]) + "\n", 0o640, _gid(UTILISATEUR_DHCP) or 0, uid=uid_dhcp)
    return len(lignes)


def autres_serveurs(sonde):
    """Réponses qui empêchent le démarrage : toutes (la box elle-même est déjà exclue de la sonde)."""
    return [s for s in sonde.get("serveurs", [])]


def demarrer_dhcp(c, cfg):
    appliquer(c, cfg)
    if not systemctl("enable", UNITE_DHCP) or not systemctl("restart", UNITE_DHCP, 90):
        return False
    return actif(UNITE_DHCP)


def op_dhcp_activer(p):
    """Pont : active le DHCP de la box sur la plage réglée. Si un autre serveur répond :
       - c'est la box Internet (réponse sur le port Internet seulement) et « attendre » est demandé : relais ARMÉ
         (la veille sonde toutes les 20 s et démarre le DHCP dès que la box Internet ne répond plus) ;
       - sinon : REFUS, avec la liste des serveurs.
    Routeur : active le DHCP de la zone « zone » (refus si un autre serveur répond dans la zone)."""
    c = C.lire_conf()
    attendre = p.get("attendre", False)
    reprendre = p.get("reprendre", False)
    if not isinstance(attendre, bool) or not isinstance(reprendre, bool):
        raise Refus("parametre")
    if mode() == "routeur":
        zone = _texte(p, "zone", 16)
        z = next((x for x in zones_routeur() if x["id"] == zone), None)
        if not z or not z["iface"] or verifier_plage((z["dhcp"] or {}).get("debut", ""), (z["dhcp"] or {}).get("fin", ""),
                                                     z["reseau"], {z["box"]}):
            raise Refus("plage")
        s = sonder_netns()
        if not s.get("ok"):
            raise Refus("sonde")
        autres = [x for x in autres_serveurs(s)]
        if autres:
            C.evenement("important", "dhcp", "box", "adr.msg.dhcp_refus", auteur="administrateur", serveurs=resume_serveurs(autres))
            return {"etat": "refuse", "serveurs": autres}
        with C.Verrou():
            r = lire_json(RESEAU)
            for x in r.get("zones", []):
                if isinstance(x, dict) and x.get("id") == zone and isinstance(x.get("dhcp"), dict):
                    x["dhcp"]["actif"] = True
            ecrire_reseau(r)
        ok = demarrer_dhcp(c, lire_config())
        C.evenement("important" if ok else "critique", "dhcp", "box", "adr.msg.dhcp_actif" if ok else "adr.msg.dhcp_echec",
                    auteur="administrateur", zone=zone)
        return {"etat": "oui" if ok else "echec"}
    with C.Verrou():
        cfg = lire_config()
        d = cfg["dhcp"]
        try:
            net = ipaddress.IPv4Network(c.get("BOX_RESEAU", ""), strict=False)
        except ValueError:
            raise Refus("plage")
        err = verifier_plage(d["debut"], d["fin"], net, {c.get("BOX_IP", ""), c.get("PASSERELLE", "")})
        if err:
            raise Refus(err)
    # Y-B2 (vérification de 30a9359) : « reprendre » n'est plus écrit seul ici (une 2e prise abandonnée laissait un
    # réglage à moitié fait) ; il part avec l'état final, dans la MÊME écriture (armé, ou « oui » après démarrage)
    s = sonder_netns()
    if not s.get("ok"):
        raise Refus("sonde")
    autres = autres_serveurs(s)
    if autres:
        box_internet = all(x["cote"] == "internet" and not x["declare"] for x in autres)
        if attendre and box_internet:
            with C.Verrou():
                cfg = lire_config()
                cfg["dhcp"].update(etat="arme", arme_depuis=time.time(), reprendre=reprendre, en_cours=0.0)   # AA-B2
                ecrire_config(cfg)
            C.evenement("important", "dhcp", "box", "adr.msg.dhcp_arme", auteur="administrateur", serveurs=resume_serveurs(autres))
            return {"etat": "arme", "serveurs": autres}
        C.evenement("important", "dhcp", "box", "adr.msg.dhcp_refus", auteur="administrateur", serveurs=resume_serveurs(autres))
        return {"etat": "refuse", "serveurs": autres}
    return {"etat": basculer_oui(c, "administrateur", reprendre=reprendre)}


def basculer_oui(c, auteur, reprendre=None):
    """Passe le DHCP du mode pont à « oui » et le démarre (aucun autre serveur ne répond : déjà vérifié).
    Z-H1 (vérification de c287570) : « oui » est écrit AVANT le démarrage (l'ExecStartPre de ianpf-dhcp relit le
    disque : sans « oui », il refuse), en UNE prise, marqué « en_cours » ; démarrage confirmé = marque retirée ;
    échec = « non » remis en une prise. Si une prise est impossible (verrou tenu) : DHCP arrêté, et la veille remet
    « non » à tout « en_cours » dont l'unité ne tourne pas (nettoyer_en_cours) : jamais « oui » durable pour un DHCP
    qui ne tourne pas, jamais d'état à moitié écrit."""
    with C.Verrou():
        cfg = lire_config()
        cfg["dhcp"].update(etat="oui", arme_depuis=0.0, en_cours=time.time())
        if reprendre is not None:
            cfg["dhcp"]["reprendre"] = reprendre
        ecrire_config(cfg)
    n = prereprendre_baux(c, cfg) if cfg["dhcp"].get("reprendre") else 0
    ok = demarrer_dhcp(c, cfg)
    if ok:
        try:
            with C.Verrou():
                x = lire_config()
                if x["dhcp"]["etat"] == "oui":
                    x["dhcp"]["en_cours"] = 0.0
                    ecrire_config(x)
                else:
                    # AA-B2 (vérification de 9646e3b) : la seconde prise VÉRIFIE l'unité : « non » remis entre-temps
                    # (veille après un saut d'heure, désactivation) = DHCP arrêté, jamais en marche sur un « non »
                    systemctl("stop", UNITE_DHCP)
                    ok = False
        except OSError as e:
            if getattr(e, "errno", None) != 11:
                raise
            # marque laissée : l'unité tourne, la veille la retire (nettoyer_en_cours)
    if not ok:
        try:   # comme avant : échec = DHCP « non » (une veille armée ne réessaie pas toutes les 20 s) ; une seule écriture
            with C.Verrou():
                cfg = lire_config()
                cfg["dhcp"].update(etat="non", en_cours=0.0)
                ecrire_config(cfg)
        except OSError as e:
            if getattr(e, "errno", None) != 11:
                raise
            systemctl("stop", UNITE_DHCP)   # « oui » + « en_cours » restent : la veille remet « non »
        appliquer(c, cfg)
        C.evenement("critique", "dhcp", "box", "adr.msg.dhcp_echec", auteur=auteur, zone="pont")
        return "echec"
    C.evenement("important", "dhcp", "box", "adr.msg.dhcp_actif_pont", auteur=auteur,
                debut=cfg["dhcp"]["debut"], fin=cfg["dhcp"]["fin"], n=n)
    return "oui"


# AA-B2 (vérification de 9646e3b) : enable (60 s) + restart (90 s) + appliquer ; heure murale (partagée entre
# processus, time.monotonic ne l'est pas) : borne large, et la seconde prise de basculer_oui vérifie l'unité
EN_COURS_MAX_S = 300


def _echec_deja_signale(depuis):
    """AA-B2 : « échec du DHCP » déjà au journal depuis la marque (basculer_oui l'a écrit) : pas une seconde fois."""
    try:
        with open(C.EVTS, "rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - (256 << 10)))
            lignes = f.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return False
    for l in reversed(lignes):
        try:
            ev = json.loads(l)
        except ValueError:
            continue
        if isinstance(ev, dict) and ev.get("cle") == "adr.msg.dhcp_echec" and isinstance(ev.get("ts"), (int, float)) \
                and ev["ts"] >= depuis:
            return True
    return False


def nettoyer_en_cours(c=None):
    """Z-H1 : « oui » marqué « en_cours » : unité active = marque retirée ; unité arrêtée depuis plus de
    EN_COURS_MAX_S = « non » remis (démarrage raté dont la remise a été abandonnée). Rend l'état laissé."""
    cfg = lire_config()
    d = cfg["dhcp"]
    if mode() != "pont" or not d.get("en_cours"):
        return d["etat"]
    if d["etat"] != "oui":
        # AA-B2 (vérification de 9646e3b) : marque restée sur « non » ou « armé » : effacée, rien d'autre (un relais
        # armé n'est jamais remis à « non » par une marque d'un ancien démarrage)
        with C.Verrou():
            cfg = lire_config()
            if cfg["dhcp"].get("en_cours") and cfg["dhcp"]["etat"] != "oui":
                cfg["dhcp"]["en_cours"] = 0.0
                ecrire_config(cfg)
        return cfg["dhcp"]["etat"]
    tourne = actif(UNITE_DHCP)
    if not tourne and time.time() - d["en_cours"] < EN_COURS_MAX_S:
        return d["etat"]
    with C.Verrou():
        cfg = lire_config()
        if not cfg["dhcp"].get("en_cours"):
            return cfg["dhcp"]["etat"]
        depuis = cfg["dhcp"]["en_cours"]
        if cfg["dhcp"]["etat"] != "oui":
            cfg["dhcp"]["en_cours"] = 0.0
            ecrire_config(cfg)
            return cfg["dhcp"]["etat"]
        if tourne:
            cfg["dhcp"]["en_cours"] = 0.0
        else:
            cfg["dhcp"].update(etat="non", en_cours=0.0)
        ecrire_config(cfg)
    if not tourne and not _echec_deja_signale(depuis):   # AA-B2 : une seule alerte par démarrage raté
        C.evenement("critique", "dhcp", "box", "adr.msg.dhcp_echec", auteur="box", zone="pont")
    return cfg["dhcp"]["etat"]


def op_dhcp_desactiver(p):
    c = C.lire_conf()
    if mode() == "routeur":
        zone = _texte(p, "zone", 16)
        with C.Verrou():
            r = lire_json(RESEAU)
            trouve = False
            for x in r.get("zones", []):
                if isinstance(x, dict) and x.get("id") == zone and isinstance(x.get("dhcp"), dict):
                    x["dhcp"]["actif"], trouve = False, True
            if not trouve:
                raise Refus("zone")
            ecrire_reseau(r)
    else:
        with C.Verrou():
            cfg = lire_config()
            cfg["dhcp"].update(etat="non", arme_depuis=0.0, en_cours=0.0)   # AA-B2
            ecrire_config(cfg)
        zone = "pont"
    appliquer(c)
    if not plages(c):
        systemctl("stop", UNITE_DHCP)
        systemctl("disable", UNITE_DHCP)
    C.evenement("important", "dhcp", "box", "adr.msg.dhcp_coupe", auteur="administrateur", zone=zone)
    return {}


def op_sonder(p):
    s = sonder_netns()
    if not s.get("ok"):
        raise Refus("sonde")
    return {"serveurs": s["serveurs"]}

# ------------------------------------------------------------------ import / export CSV
COLONNES = ("adresse_materielle", "adresse_ip", "nom", "zone")
ALIAS = {"adresse_materielle": "mac", "mac": "mac", "adresse_ip": "ip", "ip": "ip", "nom": "nom", "name": "nom",
         "zone": "zone"}


def cellule_sure(v):
    """Aucune formule de tableur exécutable : une cellule qui commence par = + - @ (ou tabulation, retour)
    est préfixée d'une apostrophe."""
    v = str(v)
    return "'" + v if v.startswith(DEBUT_DANGEREUX) else v


def cellule_lue(v):
    v = (v or "").strip()
    if len(v) >= 2 and v[0] == "'" and v[1] in "=+-@\t\r":
        v = v[1:]
    return v


def op_exporter(p):
    cfg, noms = lire_config(), lire_noms()
    f = io.StringIO()
    w = csv.writer(f, delimiter=";", lineterminator="\r\n", quoting=csv.QUOTE_MINIMAL)
    w.writerow(COLONNES)
    n = 0
    for mac in sorted(set(cfg["reservations"]) | set(noms)):
        r = cfg["reservations"].get(mac, {})
        w.writerow([cellule_sure(mac), cellule_sure(r.get("ip", "")), cellule_sure(noms.get(mac, "")),
                    cellule_sure(r.get("zone", ""))])
        n += 1
    C.evenement("info", "adresses", "box", "adr.msg.export", auteur="administrateur", n=n)
    return {"csv": "﻿" + f.getvalue(), "n": n}


def lire_csv(texte):
    """-> (lignes valides [(mac, ip, nom, zone)], erreurs [(numéro, code)]). Validation stricte."""
    if not isinstance(texte, str) or len(texte) > 60_000:
        return [], [(0, "csv_taille")]
    texte = texte.lstrip("﻿")
    lignes = texte.splitlines()
    if not lignes:
        return [], [(0, "csv_vide")]
    sep = ";" if lignes[0].count(";") >= lignes[0].count(",") else ","
    try:
        rangs = list(csv.reader(io.StringIO(texte), delimiter=sep, strict=True))
    except csv.Error:
        return [], [(0, "csv_format")]
    entete = [ALIAS.get(cellule_lue(x).lower()) for x in rangs[0]]
    if "mac" not in entete or ("ip" not in entete and "nom" not in entete) or None in entete or len(set(entete)) != len(entete):
        return [], [(1, "csv_entete")]
    if len(rangs) - 1 > MAX_LIGNES_CSV:
        return [], [(0, "csv_taille")]
    ok, err, macs, ips = [], [], set(), set()
    for i, rang in enumerate(rangs[1:], start=2):
        if not any(x.strip() for x in rang):
            continue
        if len(rang) != len(entete):
            err.append((i, "csv_colonnes")); continue
        v = {k: cellule_lue(x) for k, x in zip(entete, rang)}
        if any(ord(ch) < 32 for x in v.values() for ch in x):
            err.append((i, "csv_caractere")); continue
        try:
            mac = mac_ok(v.get("mac", ""))
            ip = ip_ok(v["ip"]) if v.get("ip") else ""
            nom = nom_ok(v.get("nom", ""))
        except Refus as e:
            err.append((i, e.code)); continue
        zone = v.get("zone", "")
        if zone and not RE_ID.match(zone):
            err.append((i, "zone")); continue
        if not ip and not nom:
            err.append((i, "csv_vide_ligne")); continue
        if mac in macs or (ip and ip in ips):
            err.append((i, "csv_double")); continue
        macs.add(mac)
        if ip:
            ips.add(ip)
        ok.append((mac, ip, nom, zone))
    return ok, err


def op_importer(p):
    """Tout ou rien : la moindre ligne invalide et rien n'est appliqué (les erreurs sont rendues par ligne).
    remplacer=True : les réservations absentes du fichier sont retirées (les noms, eux, ne sont qu'ajoutés)."""
    texte = p.get("csv", "")
    remplacer = p.get("remplacer", False)
    if not isinstance(remplacer, bool):
        raise Refus("parametre")
    lignes, err = lire_csv(texte)
    c = C.lire_conf()
    if not err:
        with C.Verrou():
            cfg = lire_config()
            futur = {} if remplacer else dict(cfg["reservations"])
            inv, baux = inventaire(), lire_baux()
            for n, (mac, ip, nom, zone) in enumerate(lignes, start=2):
                if not ip:
                    continue
                essai = {"reservations": {m: r for m, r in futur.items() if m != mac}}
                e = controle_reservation(mac, ip, essai, c, inv, baux, zone)
                if e:
                    err.append((n, e))
                futur[mac] = {"ip": ip, "zone": zone or zone_de_ip(ip, c), "depuis": cfg["reservations"].get(mac, {}).get("depuis") or time.time()}
            if len(futur) > MAX_RESERVATIONS:
                err.append((0, "plein"))
            if not err:
                cfg["reservations"] = futur
                ecrire_config(cfg)
                noms = lire_noms()
                for mac, _ip, nom, _z in lignes:
                    if nom:
                        noms[mac] = nom
                ecrire_noms(noms)
    if err:
        return {"applique": False, "erreurs": [{"ligne": n, "code": code} for n, code in err[:50]]}
    C.evenement("info", "adresses", "box", "adr.msg.import", auteur="administrateur", n=len(lignes))
    appliquer(c, dns_immediat=True)
    return {"applique": True, "n": len(lignes)}

# ------------------------------------------------------------------ état complet pour l'interface
def lire_detections():
    d = lire_json(DETECTIONS)
    out = {}
    lim = time.time() - GARDE_DETECTIONS
    for k in ("pirates", "conflits", "fixes", "box_internet"):
        v = d.get(k) if isinstance(d.get(k), dict) else {}
        out[k] = {x: e for x, e in list(v.items())[:512] if isinstance(e, dict) and isinstance(e.get("t"), (int, float))
                  and e["t"] >= lim}
    return out


def op_etat(p):
    c = C.lire_conf()
    cfg, noms, inv, baux = lire_config(), lire_noms(), inventaire(), lire_baux()
    sw = ports_switch()
    etat_iso = C.charger_etat()
    isolees = {ip for ip, v in etat_iso.get("isolees", {}).items()
               if not v.get("jusqu") or v["jusqu"] > time.time()}
    pl = plages(c, cfg)
    det = lire_detections()
    corr = {mac: e for e, _ip, mac in correspondances_noms(c, cfg, noms, inv, baux)}
    conflits_ip = set(det["conflits"])
    maintenant = time.time()
    machines = []
    for mac in sorted(set(inv) | set(cfg["reservations"]) | set(baux) | set(noms))[:4096]:
        a, r, b = inv.get(mac, {}), cfg["reservations"].get(mac), baux.get(mac)
        ip = (b["ip"] if b and b["exp"] > maintenant else "") or a.get("ip", "") or (r or {}).get("ip", "")
        machines.append({
            "mac": mac, "ip": ip, "nom": noms.get(mac, ""), "nom_reseau": a.get("nom") or (b or {}).get("nom", ""),
            "fabricant": a.get("fabricant") or INV.fabricant(mac), "zone": a.get("zone", "") if mode() == "pont" else zone_de_ip(ip, c),
            "port": a.get("port", ""), "port_switch": sw.get(ip, ""), "derniere": a.get("derniere", 0),
            "reservation": r, "bail": b if b and b["exp"] > maintenant else None, "isolee": ip in isolees,
            "conflit": ip in conflits_ip, "dns": f"{corr[mac]}.{DOMAINE}" if mac in corr else "",
            "aleatoire": bool(int(mac[:2], 16) & 2), "categorie": a.get("categorie", "")})
    ports = []
    if mode() == "pont":
        for iface, v in sorted(ports_pont(c).items()):
            ports.append({"iface": iface, "cle": v["cle"], "zone": v["zone"], "etat": v["etat"],
                          "nom_zone": cfg["zones_noms"].get(v["zone"], ""),
                          "n": sum(1 for a in inv.values() if a.get("port") == iface)})
    zr = []
    for z in zones_routeur() if mode() == "routeur" else []:
        d = z["dhcp"] or {}
        zr.append({"id": z["id"], "nom": z["nom"], "iface": z["iface"], "port": z["port"], "vlan": z["vlan"],
                   "reseau": str(z["reseau"] or ""), "box": z["box"], "type": z["type"],
                   "dhcp": {"actif": d.get("actif") is True, "debut": d.get("debut", ""), "fin": d.get("fin", ""),
                            "bail_h": d.get("bail_h", BAIL_H[2]), "dns_local": d.get("dns_local", True) is not False}})
    return {
        "mode": mode(), "box_ip": c.get("BOX_IP", ""), "passerelle": c.get("PASSERELLE", ""),
        "reseau": c.get("BOX_RESEAU", ""), "domaine": DOMAINE, "serveurs_declares": sorted(serveurs_declares(c)),
        "dhcp": {**cfg["dhcp"], "service": actif(UNITE_DHCP),
                 "plages": [{**x, "reseau": str(x["reseau"])} for x in pl],
                 "proposition": proposition_plage(c, inv) if mode() == "pont" else {}},
        "machines": machines, "ports": ports, "zones_routeur": zr, "zones_noms": cfg["zones_noms"],
        "detections": det, "noms_locaux": os.path.exists(NOMS_LOCAUX),
        "switch": os.path.exists(SWITCH_PORTS), "bail_min_max": [BAIL_H[0], BAIL_H[1]],
    }


OPS = {"etat": op_etat, "renommer": op_renommer, "reserver": op_reserver, "supprimer": op_supprimer,
       "zone_nom": op_zone_nom, "zone_ports": op_zone_ports, "dhcp_regler": op_dhcp_regler,
       "dhcp_activer": op_dhcp_activer, "dhcp_desactiver": op_dhcp_desactiver, "sonder": op_sonder,
       "exporter": op_exporter, "importer": op_importer}
# exigent la reconfirmation par code (liste reprise dans SENSIBLES de ianpf_action.py)
OPS_SENSIBLES = ("reserver", "supprimer", "importer", "zone_ports", "dhcp_regler", "dhcp_activer", "dhcp_desactiver")


def action(op, p):
    """Point d'entrée du service d'actions : lève Refus(code) sur toute entrée invalide."""
    if op not in OPS or not isinstance(p, dict):
        raise Refus("parametre")
    return OPS[op](p)

# ------------------------------------------------------------------ veille (démon)
class Veille:
    def __init__(self):
        self.conf = C.lire_conf()
        self.arp = {}            # ip -> {mac: (instant, port)}
        self.alertes = {}        # clé -> instant de la dernière alerte
        self.budget = {}         # sorte d'alerte -> instants des dernières alertes (anti-avalanche)
        self.internes = interfaces_internes(self.conf)
        self.wan = {self.conf.get("PORT_WAN", "")} if mode() == "pont" else wans_routeur()
        self.box = adresses_box(self.conf)
        self.prochain_tour = 0.0
        self.prochaine_sonde = 0.0

    def alerter(self, cle_rep, gravite, type_, machine, cle, sujet=None, **params):
        maintenant = time.time()
        if maintenant - self.alertes.get(cle_rep, 0) < REPETITION_ALERTE:
            return False
        # budget PAR SORTE d'alerte : une avalanche d'« adresse fixe » (simples informations) ne doit jamais
        # faire taire un DHCP pirate ou un conflit d'adresse (vu sur le banc : 20 « ip-fixe » en 10 min -> 0 alerte pirate)
        b = [t for t in self.budget.get(type_, []) if t > maintenant - BUDGET_ALERTES[1]]
        if len(b) >= BUDGET_ALERTES[0]:
            self.budget[type_] = b
            return False
        b.append(maintenant)
        self.budget[type_] = b
        self.alertes[cle_rep] = maintenant
        if len(self.alertes) > 4096:
            self.alertes = {k: t for k, t in self.alertes.items() if t > maintenant - REPETITION_ALERTE}
        ev = C.evenement(gravite, type_, machine, cle, auteur="box", **params)
        if sujet:
            C.prevenir(sujet, ev["texte"])
        return True

    def noter(self, sorte, cle, valeur):
        with C.Verrou():
            d = lire_detections()
            valeur["t"] = time.time()
            d[sorte][cle] = valeur
            ecrire_json(DETECTIONS, d, 0o640)

    def trame(self, t, ifname, pkttype):
        if pkttype == PACKET_OUTGOING:
            return
        if t[12:14] == b"\x08\x06":
            r = INV.analyser_trame(t)
            if r and r.get("ip"):
                self.arp_vu(r["ip"], r["mac"], ifname)
            return
        r = analyser_reponse(t)
        if not r:
            return
        ident = r["serveur"] or r["ip_src"]
        if ident in self.box or r["ip_src"] in self.box:
            return
        declares = serveurs_declares(self.conf)
        if ifname in self.internes and ident not in declares and r["ip_src"] not in declares:
            nom = nom_lisible(r["mac_src"], r["ip_src"])
            self.noter("pirates", r["mac_src"], {"ip": r["ip_src"], "serveur": ident, "port": ifname, "nom": nom})
            self.alerter("pirate:" + r["mac_src"], "critique", "dhcp-pirate", r["ip_src"] or r["mac_src"], "adr.msg.dhcp_pirate",
                         sujet="serveur DHCP pirate", nom=nom, mac=r["mac_src"], ip=r["ip_src"], port=ifname)
        elif ifname in self.wan and mode() == "pont" and lire_config()["dhcp"]["etat"] == "oui":
            self.noter("box_internet", ident, {"ip": ident, "port": ifname})
            self.alerter("boxinternet:" + ident, "critique", "dhcp", ident, "adr.msg.dhcp_box_internet",
                         sujet="deux serveurs DHCP", ip=ident)

    def arp_vu(self, ip, mac, port):
        try:
            a = ipaddress.IPv4Address(ip)
        except ValueError:
            return
        if not any(a in n for n in reseaux_locaux(self.conf)):
            return
        maintenant = time.monotonic()
        d = self.arp.get(ip)
        if d is None:
            if len(self.arp) >= 8192:
                self.purger_arp()
                if len(self.arp) >= 8192:
                    return
            d = self.arp[ip] = {}
        d[mac] = (maintenant, port)
        for m in [m for m, (t, _p) in d.items() if t < maintenant - FENETRE_CONFLIT]:
            del d[m]
        if len(d) >= 2:
            macs = sorted(d)[:2]
            noms, inv = lire_noms(), inventaire()
            n1, n2 = nom_lisible(macs[0], "", noms, inv), nom_lisible(macs[1], "", noms, inv)
            self.noter("conflits", ip, {"macs": macs, "noms": [n1, n2], "ports": [d[macs[0]][1], d[macs[1]][1]]})
            self.alerter("conflit:" + ip, "critique", "conflit-ip", ip, "adr.msg.conflit", sujet=f"conflit d'adresse {ip}",
                         ip=ip, nom1=n1, mac1=macs[0], nom2=n2, mac2=macs[1])

    def purger_arp(self):
        lim = time.monotonic() - FENETRE_CONFLIT
        self.arp = {ip: d for ip, d in self.arp.items() if any(t >= lim for t, _p in d.values())}

    def relais_arme(self):
        """Relais armé (assistant, étape 2) : démarre le DHCP de la box dès que plus personne ne répond."""
        cfg = lire_config()
        if mode() != "pont" or cfg["dhcp"]["etat"] != "arme":
            return
        if time.time() - cfg["dhcp"]["arme_depuis"] > ARME_MAX_S:
            with C.Verrou():
                cfg = lire_config()
                cfg["dhcp"].update(etat="non", arme_depuis=0.0, en_cours=0.0)   # AA-B2
                ecrire_config(cfg)
            C.evenement("important", "dhcp", "box", "adr.msg.dhcp_arme_expire", auteur="box")
            return
        s = sonder(self.conf)
        if not s.get("ok"):
            return
        if s["serveurs"]:
            if any(x["cote"] != "internet" or x["declare"] for x in s["serveurs"]):
                with C.Verrou():
                    cfg = lire_config()
                    cfg["dhcp"].update(etat="non", arme_depuis=0.0, en_cours=0.0)   # AA-B2
                    ecrire_config(cfg)
                C.evenement("critique", "dhcp", "box", "adr.msg.dhcp_refus", auteur="box", serveurs=resume_serveurs(s["serveurs"]))
            return
        basculer_oui(self.conf, "box")

    def fixes(self, inv, cfg, baux):
        """DHCP de la box actif : machines en adresse fixe (ni bail, ni réservation) — hors plage : conseil ;
        DANS la plage : risque de conflit."""
        pl = plages(self.conf, cfg)
        if not pl:
            return
        maintenant = time.time()
        exclues = self.box | {self.conf.get("PASSERELLE", "")} | serveurs_declares(self.conf)
        d = lire_detections()["fixes"]
        for mac, a in inv.items():
            ip = a.get("ip", "")
            if (not C.ipv4(ip) or ip in exclues or a.get("zone") == "internet" or mac in cfg["reservations"]
                    or (baux.get(mac) or {}).get("ip") == ip or maintenant - a.get("derniere", 0) > 3600):
                continue
            if not any(ipaddress.IPv4Address(ip) in p["reseau"] for p in pl):
                continue
            if maintenant - d.get(mac, {}).get("t", 0) < REPETITION_FIXE and d.get(mac, {}).get("ip") == ip:
                continue
            dedans = dans_plages(ip, pl)
            nom = nom_lisible(mac, ip, None, inv)
            self.noter("fixes", mac, {"ip": ip, "dans_plage": dedans, "nom": nom})
            self.alerter("fixe:" + mac, "important" if dedans else "info", "ip-fixe", ip,
                         "adr.msg.fixe_dans_plage" if dedans else "adr.msg.fixe_hors_plage", nom=nom, mac=mac, ip=ip)

    def purger(self, inv, cfg):
        """RGPD : détections > 7 jours ; noms sans réservation d'appareils absents > NOMS_JOURS jours."""
        maintenant = time.time()
        with C.Verrou():
            d = lire_detections()
            ecrire_si_change(DETECTIONS, json.dumps(d, ensure_ascii=False, indent=1, sort_keys=True) + "\n", 0o640)
            cfg = lire_config()
            for mac, a in inv.items():
                cfg["vus"][mac] = max(cfg["vus"].get(mac, 0), float(a.get("derniere", 0)))
            noms = lire_noms()
            for mac in list(noms):
                cfg["vus"].setdefault(mac, maintenant)
            try:
                jours = max(30, min(3650, int(self.conf.get("NOMS_JOURS", NOMS_JOURS))))
            except ValueError:
                jours = NOMS_JOURS
            vieux = [m for m in noms if m not in cfg["reservations"] and cfg["vus"].get(m, maintenant) < maintenant - jours * 86400]
            for m in vieux:
                noms.pop(m, None)
            cfg["vus"] = {m: t for m, t in cfg["vus"].items() if m in noms or m in cfg["reservations"] or m in inv}
            if vieux:
                ecrire_noms(noms)
            ecrire_config(cfg)
        if vieux:
            C.evenement("info", "adresses", "box", "adr.msg.noms_purges", auteur="box", n=len(vieux), jours=jours)

    def tour(self):
        self.conf = C.lire_conf()
        self.internes = interfaces_internes(self.conf)
        self.wan = {self.conf.get("PORT_WAN", "")} if mode() == "pont" else wans_routeur()
        self.box = adresses_box(self.conf)
        self.purger_arp()
        inv, cfg, baux = inventaire(), lire_config(), lire_baux()
        self.fixes(inv, cfg, baux)
        self.purger(inv, cfg)
        appliquer(self.conf, dns_immediat=False)


def ouvrir_socket():
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    garde = attacher_filtre(s)
    for opt in (getattr(socket, "SO_RCVBUFFORCE", 33), socket.SO_RCVBUF):
        try:
            s.setsockopt(socket.SOL_SOCKET, opt, 1 << 20)
            break
        except OSError:
            continue
    s.settimeout(1.0)
    return s, garde


def veille():
    INV.entrer_netns()
    charger_textes()
    v = Veille()
    s, _garde = ouvrir_socket()
    journal(f"Veille des adresses démarrée (mode {mode()}, ports internes : {', '.join(sorted(v.internes)) or '-'})")
    erreurs = 0
    while True:
        try:
            t, adr = s.recvfrom(2048)
            v.trame(t, adr[0], adr[2])
        except socket.timeout:
            pass
        except Exception as e:   # une trame hostile ne doit jamais arrêter le démon
            erreurs += 1
            if erreurs % 100 == 1:
                journal("trame ignorée :", type(e).__name__)
        m = time.monotonic()
        try:
            if m >= v.prochaine_sonde:
                v.prochaine_sonde = m + INTERVALLE_ARME
                v.relais_arme()
                nettoyer_en_cours(v.conf)   # Z-H1 : « oui » d'un démarrage raté dont la remise a été abandonnée
            if m >= v.prochain_tour:
                v.prochain_tour = m + INTERVALLE_TOUR
                v.tour()
        except Exception as e:
            journal("tour de veille :", type(e).__name__, e)


def avant_demarrage():
    """ExecStartPre de ianpf-dhcp : refus (code 1) si aucune plage n'est active ou si un autre serveur répond."""
    INV.entrer_netns()
    charger_textes()
    c = C.lire_conf()
    pl = plages(c)
    if not pl:
        journal("DHCP de la box non activé : rien à servir")
        return 1
    s = sonder(c, sorties=[p["iface"] for p in pl])
    if not s.get("ok"):
        journal("sonde DHCP impossible :", s.get("erreur"))
        return 1
    if s["serveurs"]:
        C.evenement("critique", "dhcp", "box", "adr.msg.dhcp_refus", auteur="box", serveurs=resume_serveurs(s["serveurs"]))
        journal("REFUS : un autre serveur DHCP répond déjà :", resume_serveurs(s["serveurs"]))
        return 1
    appliquer(c, recharger=False)
    return 0


if __name__ == "__main__":
    # P32F / AA-M1 (vérification de 9646e3b) : appel égaré hors root = sortie propre AVANT toute écriture
    sys.modules["ianpf_variables"].exiger_root("ianpf_adresses.py")
    arg = sys.argv[1:]
    if arg == ["--veille"]:
        veille()
    elif arg == ["--sonde"]:
        INV.entrer_netns()
        print(json.dumps(sonder(), ensure_ascii=False))
    elif arg == ["--avant-demarrage"]:
        sys.exit(avant_demarrage())
    elif arg == ["--appliquer"]:
        charger_textes()
        print(json.dumps(appliquer(), ensure_ascii=False))
    else:
        sys.exit("usage : ianpf_adresses.py --veille | --sonde | --avant-demarrage | --appliquer")
