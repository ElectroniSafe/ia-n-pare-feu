#!/usr/bin/env python3
# IA-N Pare-feu — inventaire automatique et PASSIF du réseau.
#
# Le démon écoute, sans jamais rien envoyer, ce qui passe sur les ports du pont :
#  - ARP (qui a quelle adresse IP) ;
#  - DHCP (nom d'hôte, option 12 ; classe du fabricant, option 60) ;
# et complète toutes les 60 s avec la table d'apprentissage du pont
# (« bridge fdb ») pour savoir sur quel port, donc dans quelle zone, est chaque appareil.
# AUCUN balayage actif.
#
# Détecteur « balayage interne » (propagation latérale) : un PC qui balaie son propre réseau
# demande l'ARP de nombreuses adresses ; ces diffusions traversent la box même quand le PC
# attaque un voisin du MÊME commutateur (trafic que la box ne voit pas). Au-delà de
# SEUIL_BALAYAGE_ARP adresses différentes (40 par défaut) en 60 s, une ligne est ajoutée à
# /var/lib/ianpf/balayage-arp.jsonl ; l'agent anti-rançon (ianpf_agent.py) la lit et en fait
# un indice FAIBLE (falsifiable : l'adresse IP annoncée en ARP peut être usurpée).
# RGPD : seules l'IP, l'adresse matérielle, le port et le nombre d'adresses sont écrits ; fichier
# plafonné à 256 Ko et vidé au bout de 24 h (l'événement durable est dans le journal de la box).
#
# Il tient /var/lib/ianpf/inventaire.json (adresse matérielle, IP, nom, fabricant,
# zone, catégorie, première et dernière vue) :
#  - nouvel appareil            -> événement « important » ;
#  - caméra hors du port caméras -> conseil ;
#  - RGPD : un appareil absent depuis INVENTAIRE_JOURS jours (30 par défaut) est effacé.
# Zone « objets » : ensemble nftables bridge ianpf objets (adresses matérielles),
# réappliqué au démarrage et vérifié toutes les 60 s.
#
# Robustesse : toute trame est lue avec des bornes strictes ; une trame malformée ou
# hostile est ignorée, jamais fatale. Plafond d'appareils et de signalements pour
# qu'une avalanche de fausses adresses ne remplisse ni la mémoire ni le journal.
#
# Usage :
#   ianpf_inventaire.py                          démon (systemd)
#   ianpf_inventaire.py --reappliquer            remet la zone objets (après rechargement du pare-feu)
#   ianpf_inventaire.py --objets MAC oui|non     met / retire un appareil de la zone objets
#   ianpf_inventaire.py --verifier-mdp IP MAC    vérification opt-in du mot de passe d'usine
# Licence : GPL-3.0-or-later
import base64, collections, hashlib, http.client, ipaddress, json, os, re, secrets, socket, struct, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ianpf_commun as C
import ianpf_reseau as R   # mode routeur : un pont « br-<zone> » par zone (pont : None partout, rien ne change)

INVENTAIRE = os.environ.get("IANPF_INVENTAIRE", "/var/lib/ianpf/inventaire.json")
VERROU_MDP = os.environ.get("IANPF_VERROU_MDP", "/var/lib/ianpf/.inventaire-mdp")
OUI_FICHIERS = ("/usr/share/ieee-data/oui.txt",)
INTERVALLE = 60                 # table du pont, voisins, purge, zone objets
MAX_APPAREILS = 2048            # au-delà, les nouvelles adresses sont ignorées (avalanche de fausses adresses)
PLAFOND_NOUVEAUX = (20, 600)    # au plus 20 signalements « nouvel appareil » par 10 min
# P31-APPRENTISSAGE (16/12) : à la première mise en route, les tables ARP du pont tout neuf sont vides : le réseau déjà
# branché apparaît dans les minutes qui suivent et chaque appareil était signalé « important » (en-tête « Attention »
# 24 h dès la mise en service). Pendant APPRENTISSAGE_S après la première mise en route, un nouvel appareil est noté
# en INFORMATION (toujours au journal, jamais en silence) ; ensuite, de nouveau « important ».
APPRENTISSAGE_S = 900
APPRENTISSAGE = INVENTAIRE + ".apprentissage"
SATURATION_PORT = (64, 600)     # au-delà de 64 adresses nouvelles en 10 min sur un port : on compte sans enregistrer
NON_CONFIRME_S = 3600           # entrée vue une seule fois et jamais confirmée : effacée au bout d'1 h
VIEILLISSEMENT_FDB = 330        # la table du pont oublie en 300 s : présente au-delà = appareil réellement actif
SAUVEGARDE_MIN = 30             # le fichier est écrit au plus toutes les 30 s (sauf vrai nouvel appareil)
NOUVEAU_S = 7 * 86400           # un appareil reste « nouveau » (orange) 7 jours
JOURS_DEFAUT = 30
BALAYAGE_ARP = os.environ.get("IANPF_BALAYAGE_ARP", "/var/lib/ianpf/balayage-arp.jsonl")
FENETRE_ARP = 60                # adresses différentes demandées en ARP sur 60 s glissantes
SEUIL_ARP_DEFAUT = 40
MAX_SOURCES_ARP = 4096          # plafond mémoire du détecteur (avalanche de fausses sources)
SIGNAL_ARP_MIN_S = 5            # au plus un signal par machine toutes les 5 s
TAILLE_MAX_SIGNAUX = 256 * 1024
GARDE_SIGNAUX_S = 86400
ETH_P_ALL = 0x0003
PACKET_OUTGOING = 4
SO_ATTACH_FILTER = 26
RE_MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
RE_NOM = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}\Z")          # audit SYS-13 : \Z (« $ » accepte un saut de ligne final)
RE_CLASSE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._:/+()-]{0,63}\Z")
RE_FAB = re.compile(r"[^A-Za-z0-9 .,&()'/+-]")
ZONES = ("internet", "pc", "cameras", "serveurs", "autre", "inconnue")
CATEGORIES = ("camera", "objet", "pc", "inconnu")
RESULTATS_MDP = ("en_cours", "trouve", "aucun", "non_verifiable", "injoignable", "interrompu", "refuse")

# --------------------------------------------------------------------- fabricants
# Repli minimal si le paquet ieee-data est absent (préfixes publics IEEE les plus utiles ici).
REPLI_OUI = {
    "44:19:B6": "Hangzhou Hikvision Digital Technology", "BC:AD:28": "Hangzhou Hikvision Digital Technology",
    "C0:56:E3": "Hangzhou Hikvision Digital Technology", "28:57:BE": "Hangzhou Hikvision Digital Technology",
    "4C:BD:8F": "Hangzhou Hikvision Digital Technology",
    "3C:EF:8C": "Zhejiang Dahua Technology", "90:02:A9": "Zhejiang Dahua Technology",
    "E0:50:8B": "Zhejiang Dahua Technology", "4C:11:BF": "Zhejiang Dahua Technology",
    "00:40:8C": "Axis Communications", "AC:CC:8E": "Axis Communications", "B8:A4:4F": "Axis Communications",
    "00:09:18": "Hanwha Techwin (Samsung Techwin)", "00:02:D1": "Vivotek", "EC:71:DB": "Reolink Innovation",
    "00:04:63": "Bosch Security Systems",
    "24:0A:C4": "Espressif", "30:AE:A4": "Espressif", "A4:CF:12": "Espressif", "84:CC:A8": "Espressif",
    "24:6F:28": "Espressif", "EC:FA:BC": "Espressif", "5C:CF:7F": "Espressif", "18:FE:34": "Espressif",
    "00:17:88": "Philips Lighting (Hue)", "00:0E:58": "Sonos", "5C:AA:FD": "Sonos", "94:9F:3E": "Sonos",
    "28:6C:07": "Xiaomi", "64:09:80": "Xiaomi",
}
MOTS_CAMERA = ("hikvision", "dahua", "axis communications", "hanwha", "samsung techwin", "uniview", "reolink",
               "foscam", "vivotek", "bosch security", "ezviz", "imou", "milesight", "mobotix", "avigilon",
               "hanwha vision", "amcrest", "lorex", "tiandy", "provision-isr", "annke")
MOTS_OBJET = ("espressif", "tuya", "shelly", "allterco", "sonos", "amazon", "google", "nest labs", "philips lighting",
              "signify", "xiaomi", "yeelight", "lifx", "netatmo", "ring llc", "roku", "wyze", "broadlink",
              "itead", "ecobee", "tado", "somfy", "lumi united")
MOTS_PC = ("intel corporate", "dell", "hewlett", "hp inc", "lenovo", "apple", "asustek", "micro-star", "giga-byte",
           "gigabyte", "acer", "microsoft", "liteon", "azurewave", "fujitsu", "toshiba")
NOMS_CAMERA = re.compile(r"(^|[-_.])(ipc|ipcam|cam|camera|nvr|dvr|hikvision|dahua|axis)([-_.0-9]|$)", re.I)
NOMS_OBJET = re.compile(r"(^|[-_.])(esp|esp32|esp8266|shelly\w*|tasmota|sonoff|tuya|wled|hue|echo|chromecast|"
                        r"google-home|nest|sonos|yeelink|xiaomi)([-_.0-9]|$)", re.I)
NOMS_PC = re.compile(r"(^(desktop|laptop|pc|poste|win|macbook|imac)[-_.]|[-_.]pc$)", re.I)

_cache_oui = {}


def fabricant(mac):
    """Nom du fabricant (base IEEE hors ligne, puis repli). "" si inconnu ou adresse aléatoire."""
    if not RE_MAC.match(mac or ""):
        return ""
    if int(mac[:2], 16) & 0x02:       # adresse « administrée localement » : aléatoire (téléphones…)
        return ""
    p = mac[:8].upper()
    if p in _cache_oui:
        return _cache_oui[p]
    nom, cle = "", p.replace(":", "-")
    for f in OUI_FICHIERS:
        try:
            with open(f, encoding="utf-8", errors="replace") as fh:
                for ligne in fh:
                    if ligne.startswith(cle) and "(hex)" in ligne:
                        nom = ligne.split("(hex)", 1)[1].strip()
                        break
        except OSError:
            continue
        if nom:
            break
    nom = RE_FAB.sub("", nom or REPLI_OUI.get(p, ""))[:80].strip()
    if len(_cache_oui) > 4096:
        _cache_oui.clear()
    _cache_oui[p] = nom
    return nom


def categoriser(fab, nom, classe):
    f, n, c = (fab or "").lower(), nom or "", (classe or "").lower()
    if any(m in f for m in MOTS_CAMERA) or NOMS_CAMERA.search(n):
        return "camera"
    if any(m in f for m in MOTS_OBJET) or NOMS_OBJET.search(n):
        return "objet"
    if c.startswith("msft") or c.startswith("android-dhcp") or any(m in f for m in MOTS_PC) or NOMS_PC.search(n):
        return "pc"
    return "inconnu"

# --------------------------------------------------------------------- analyse des trames
def mac_txt(b):
    return ":".join(f"{x:02x}" for x in b)


def mac_valide(m):
    """Adresse matérielle d'un appareil : forme stricte, ni multidiffusion, ni nulle."""
    return bool(RE_MAC.match(m or "")) and not (int(m[:2], 16) & 0x01) and m != "00:00:00:00:00:00"


def ip_utile(b):
    try:
        a = ipaddress.IPv4Address(bytes(b))
    except (ValueError, ipaddress.AddressValueError):
        return ""
    if a.is_unspecified or a.is_multicast or a.is_loopback or a.is_reserved or str(a) == "255.255.255.255":
        return ""
    return str(a)


def _texte(v, motif):
    """Option DHCP texte : ASCII imprimable, sans zéros de fin, motif strict ; sinon rien."""
    v = bytes(v).rstrip(b"\x00")
    try:
        s = v.decode("ascii")
    except UnicodeDecodeError:
        return ""
    return s if motif.match(s) else ""


def options_dhcp(o):
    """Options DHCP, bornes vérifiées à chaque pas. Lève ValueError si une option déborde."""
    vues, i, n = {}, 0, len(o)
    while i < n:
        code = o[i]
        if code == 0:
            i += 1
            continue
        if code == 255:
            break
        if i + 1 >= n:
            raise ValueError("option tronquée")
        lg = o[i + 1]
        v = o[i + 2:i + 2 + lg]
        if len(v) != lg:
            raise ValueError("option qui déborde")
        if code in (12, 53, 60) and code not in vues:
            vues[code] = bytes(v)
        i += 2 + lg
    return vues


def analyser_arp(t):
    if len(t) < 42:
        return None
    htype, ptype, hlen, plen, oper = struct.unpack("!HHBBH", t[14:22])
    if htype != 1 or ptype != 0x0800 or hlen != 6 or plen != 4 or oper not in (1, 2):
        return None
    sha, spa = mac_txt(t[22:28]), t[28:32]
    if sha != mac_txt(t[6:12]) or not mac_valide(sha):
        return None   # adresse annoncée différente de l'émetteur réel : on ne croit pas
    return {"mac": sha, "ip": ip_utile(spa), "source": "arp", "reponse": False,
            "oper": oper, "cible": ip_utile(t[38:42])}


def analyser_dhcp(t):
    if len(t) < 14 + 20 + 8 + 240:
        return None
    vihl = t[14]
    if vihl >> 4 != 4:
        return None
    ihl = (vihl & 0x0F) * 4
    total = struct.unpack("!H", t[16:18])[0]
    if ihl < 20 or total < ihl + 8 or 14 + total > len(t):
        return None
    if t[23] != 17 or struct.unpack("!H", t[20:22])[0] & 0x3FFF:   # UDP, ni fragment
        return None
    u = 14 + ihl
    sport, dport, ulen = struct.unpack("!HHH", t[u:u + 6])
    if ulen < 8 + 240 or u + ulen > 14 + total:
        return None
    b = t[u + 8:u + ulen]
    if (sport, dport) not in ((68, 67), (67, 68)):
        return None
    op, htype, hlen = b[0], b[1], b[2]
    if op not in (1, 2) or htype != 1 or hlen != 6 or b[236:240] != b"\x63\x82\x53\x63":
        return None
    chaddr = mac_txt(b[28:34])
    if not mac_valide(chaddr):
        return None
    opts = options_dhcp(b[240:])
    type_msg = opts.get(53, b"\x00")[:1]
    if op == 1:
        if chaddr != mac_txt(t[6:12]):
            return None   # relais DHCP ou usurpation : le port d'entrée ne dit rien de cet appareil
        return {"mac": chaddr, "ip": ip_utile(b[12:16]), "source": "dhcp", "reponse": False,
                "nom": _texte(opts.get(12, b""), RE_NOM), "classe": _texte(opts.get(60, b""), RE_CLASSE)}
    if type_msg == b"\x05":   # DHCPACK : l'adresse attribuée, mais pas le port de l'appareil
        return {"mac": chaddr, "ip": ip_utile(b[16:20]), "source": "dhcp", "reponse": True}
    return None


def analyser_trame(t):
    """Trame Ethernet -> observation, ou None. Ne lève jamais d'exception."""
    try:
        if not isinstance(t, (bytes, bytearray, memoryview)) or len(t) < 14 or len(t) > 65535:
            return None
        t = bytes(t)
        et = struct.unpack("!H", t[12:14])[0]
        if et == 0x0806:
            return analyser_arp(t)
        if et == 0x0800:
            return analyser_dhcp(t)
    except (struct.error, IndexError, ValueError, TypeError):
        pass
    return None


# Filtre noyau (BPF classique) : seules ARP et UDP vers 67/68 non fragmentées montent
# jusqu'au démon ; le flux vidéo des caméras ne coûte donc rien au processeur.
FILTRE_BPF = [
    (0x20, 0, 0, 0xFFFFF004), (0x15, 12, 0, PACKET_OUTGOING),   # type de paquet (donnée annexe) : les copies
    # SORTANTES d'une trame relayée sur les autres ports sont jetées dans le noyau (1 trame lue au lieu de 6)
    (0x28, 0, 0, 12), (0x15, 9, 0, 0x0806), (0x15, 0, 9, 0x0800), (0x30, 0, 0, 23), (0x15, 0, 7, 17),
    (0x28, 0, 0, 20), (0x45, 5, 0, 0x1FFF), (0xB1, 0, 0, 14), (0x48, 0, 0, 16), (0x15, 1, 0, 67),
    (0x15, 0, 1, 68), (0x06, 0, 0, 2048), (0x06, 0, 0, 0),
]


_FILTRE_GARDE = None


def attacher_filtre(s):
    import ctypes
    prog = b"".join(struct.pack("HBBI", *i) for i in FILTRE_BPF)
    tampon = ctypes.create_string_buffer(prog)
    s.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, struct.pack("HL", len(FILTRE_BPF), ctypes.addressof(tampon)))
    return tampon

# --------------------------------------------------------------------- fichier d'inventaire
def _propre(mac, a, maintenant):
    """Relit une entrée du fichier en ne gardant que des champs de forme sûre."""
    if not RE_MAC.match(mac) or not isinstance(a, dict):
        return None
    def nb(k):
        v = a.get(k, 0)
        return float(v) if isinstance(v, (int, float)) and 0 <= v <= maintenant + 86400 else 0.0
    ip = a.get("ip", "") if isinstance(a.get("ip"), str) and C.ipv4(a.get("ip", "")) else ""
    e = {"mac": mac, "ip": ip,
         "nom": a["nom"] if isinstance(a.get("nom"), str) and RE_NOM.match(a["nom"]) else "",
         "classe": a["classe"] if isinstance(a.get("classe"), str) and RE_CLASSE.match(a["classe"]) else "",
         "fabricant": RE_FAB.sub("", a.get("fabricant", "") if isinstance(a.get("fabricant"), str) else "")[:80],
         "zone": a.get("zone") if a.get("zone") in ZONES or (isinstance(a.get("zone"), str) and R.RE_ID.match(a["zone"]))
                 else "inconnue",
         "port": a["port"] if isinstance(a.get("port"), str) and re.fullmatch(r"[A-Za-z0-9_.@-]{1,15}", a["port"]) else "",
         "categorie": a.get("categorie") if a.get("categorie") in CATEGORIES else "inconnu",
         "categorie_par_nom": a.get("categorie_par_nom") is True,
         "premiere": nb("premiere"), "derniere": nb("derniere"),
         "initial": a.get("initial") is True, "confirme": a.get("confirme") is True,
         "vues": int(a["vues"]) if isinstance(a.get("vues"), int) and 0 <= a["vues"] <= 10 ** 9 else 1,
         "conseil_zone": a.get("conseil_zone") is True}
    m = a.get("mdp")
    if isinstance(m, dict) and m.get("resultat") in RESULTATS_MDP:
        q = m.get("quand", 0)
        e["mdp"] = {"resultat": m["resultat"], "quand": float(q) if isinstance(q, (int, float)) else 0.0,
                    "compte": m["compte"] if m.get("compte") in ("admin", "root") else ""}
    return e


def _lire_brut():
    try:
        with open(INVENTAIRE, encoding="utf-8") as f:
            brut = json.load(f)
    except (OSError, ValueError):
        return {}
    return brut if isinstance(brut, dict) else {}


def lire_tout():
    """-> (appareils, objets).
    appareils : données d'OBSERVATION (IP, nom…), effacées après INVENTAIRE_JOURS (RGPD) ;
    objets    : DÉCISION de l'administrateur (adresse matérielle -> depuis, auteur), gardée
                indéfiniment, même si l'appareil n'est plus vu."""
    maintenant = time.time()
    brut = _lire_brut()
    app = brut.get("appareils", {})
    out = {}
    for mac, a in list(app.items())[:MAX_APPAREILS] if isinstance(app, dict) else []:
        e = _propre(mac, a, maintenant)
        if e:
            out[mac] = e
    objets = {}
    ob = brut.get("objets", {})
    for mac, v in list(ob.items())[:MAX_APPAREILS] if isinstance(ob, dict) else []:
        if mac_valide(mac) and isinstance(v, dict):
            d = v.get("depuis", 0)
            objets[mac] = {"depuis": float(d) if isinstance(d, (int, float)) else 0.0,
                           "auteur": v["auteur"] if v.get("auteur") in ("administrateur", "ia") else "administrateur"}
    if isinstance(app, dict):   # ancien format (version 1) : drapeau « objets » dans l'appareil
        for mac, a in app.items():
            if isinstance(a, dict) and a.get("objets") is True and mac_valide(mac) and mac not in objets:
                objets[mac] = {"depuis": 0.0, "auteur": "administrateur"}
    for mac, e in out.items():
        e["objets"] = mac in objets
    return out, objets


def lire_inventaire():
    return lire_tout()[0]


def lire_objets():
    return lire_tout()[1]


def ecrire_tout(app, objets):
    propre = {m: {k: v for k, v in a.items() if k != "objets"} for m, a in app.items()}
    tmp = INVENTAIRE + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"version": 2, "maj": time.time(), "appareils": propre, "objets": objets}, f,
                  ensure_ascii=False, indent=0)
    os.replace(tmp, INVENTAIRE)


def maj_appareil(mac, **champs):
    """Change quelques champs d'OBSERVATION d'un appareil (résultat du mot de passe), sous verrou."""
    if not RE_MAC.match(mac or ""):
        return False
    champs.pop("objets", None)
    with C.Verrou():
        app, objets = lire_tout()
        if mac not in app:
            return False
        app[mac].update(champs)
        ecrire_tout(app, objets)
    return True


def definir_objets(mac, oui, auteur="administrateur"):
    with C.Verrou():
        app, objets = lire_tout()
        if oui:
            objets.setdefault(mac, {"depuis": time.time(), "auteur": auteur})
        else:
            objets.pop(mac, None)
        ecrire_tout(app, objets)


def charger_textes():
    """Le journal range un texte français : on ajoute les phrases du module à celles de la box."""
    C.texte_fr("_", {})
    try:
        with open(os.path.join(C.LANGUES, "appareils", "fr.json"), encoding="utf-8") as f:
            for k, v in json.load(f).items():
                C._fr.setdefault(k, v)
    except (OSError, ValueError, AttributeError):
        pass

# --------------------------------------------------------------------- zone « objets »
def _ens_objets():
    r = C.nft("list", "set", "bridge", "ianpf", "objets")
    if r.returncode != 0:
        return None
    return set(re.findall(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", r.stdout))


def poser_objets(mac):
    return mac_valide(mac) and C.nft("add", "element", "bridge", "ianpf", "objets", "{", mac, "}").returncode == 0


def retirer_objets(mac):
    if not mac_valide(mac):
        return False
    ens = _ens_objets()
    if ens is not None and mac in ens:
        return C.nft("delete", "element", "bridge", "ianpf", "objets", "{", mac, "}").returncode == 0
    return True


def mettre_en_zone_objets(mac, oui, auteur="administrateur"):
    """Met (oui=True) ou retire un appareil de la zone objets. Renvoie "" ou un code d'erreur."""
    if not mac_valide(mac):
        return "adresse"
    app, objets = lire_tout()
    a = app.get(mac)
    if a is None and not (not oui and mac in objets):   # un objet absent (données purgées) peut être retiré
        return "adresse"
    a = a or {}
    if oui:
        c = C.lire_conf()
        brmac = adresse_pont(c.get("PONT", ""))
        if (a.get("ip") and a["ip"] in C.protegees()) or mac == brmac or mac in adresses_box(c):
            return "protegee"
        if not poser_objets(mac):
            return "nft"
        if C.ipv4(a.get("ip", "")):   # les connexions déjà ouvertes vers les PC sont coupées aussi
            _cmd(["conntrack", "-D", "-s", a["ip"]])
    elif not retirer_objets(mac):
        return "nft"
    definir_objets(mac, bool(oui), auteur=auteur)
    C.evenement("info", "objets", a.get("ip") or mac, "inv.msg.objets_mis" if oui else "inv.msg.objets_retire",
                auteur=auteur, mac=mac)
    return ""


def reappliquer_objets(objets=None):
    voulu = set(lire_objets() if objets is None else objets)
    ens = _ens_objets()
    if ens is None:
        return -1   # ensemble absent : pare-feu pas encore intégré
    for m in voulu - ens:
        poser_objets(m)
    return len(voulu)

# --------------------------------------------------------------------- réseau de la box
def entrer_netns():
    """Entre dans l'espace réseau de la box (banc) si on n'y est pas déjà (production : rien)."""
    ns = C.lire_conf().get("NETNS", "")
    if not ns:
        return
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", ns):
        sys.exit("NETNS refusé")
    chemin = f"/run/netns/{ns}"
    a, b = os.stat(chemin), os.stat("/proc/self/ns/net")
    if (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino):
        return
    fd = os.open(chemin, os.O_RDONLY)
    try:
        os.setns(fd, os.CLONE_NEWNET)
    finally:
        os.close(fd)


def _cmd(args, timeout=10):
    try:
        return subprocess.run(C.dans_netns(args), capture_output=True, text=True, timeout=timeout).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def adresse_pont(pont):
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", pont or ""):
        return ""
    m = re.search(r"link/ether ([0-9a-f:]{17})", _cmd(["ip", "-o", "link", "show", "dev", pont]))
    return m.group(1) if m else ""


def ports_du_pont(c):
    """{interface: zone} pour chaque port du pont ; un port non déclaré est « autre ».
    Mode routeur : {port de zone (ou sous-interface VLAN): id de la zone, accès Internet: « internet »}."""
    v = R.vue_routeur()
    if v:
        ports = dict(v["ports"])
        for w in v["wans"]:
            ports.setdefault(w, "internet")
        return ports
    roles = {c.get("PORT_WAN", ""): "internet", c.get("PORT_LAN", ""): "pc",
             c.get("PORT_CAM", ""): "cameras", c.get("PORT_SRV", ""): "serveurs"}
    roles.pop("", None)
    ports = dict(roles)
    pont = c.get("PONT", "")
    if re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", pont):
        for ligne in _cmd(["ip", "-o", "link", "show", "master", pont]).splitlines()[:256]:
            m = re.match(r"^\d+:\s+([A-Za-z0-9_.-]{1,15})[@:]", ligne)
            if m and m.group(1) not in ports:
                ports[m.group(1)] = "autre"
    return ports


def lire_fdb(pont):
    """Adresses apprises par le pont : [(mac, port)] (les entrées propres à la box sont ignorées)."""
    out = []
    v = R.vue_routeur()
    for pont in (v["ponts"] if v else [pont]):   # mode routeur : le pont de chaque zone
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", pont or ""):
            continue
        for ligne in _cmd(["bridge", "fdb", "show", "br", pont]).splitlines()[:20000]:
            if "permanent" in ligne or " self" in ligne:
                continue
            m = re.match(r"^([0-9a-f]{2}(?::[0-9a-f]{2}){5}) dev ([A-Za-z0-9_.-]{1,15})\b", ligne)
            if m:
                out.append(m.groups())
    return out


def lire_voisins(pont):
    """Table ARP de la box (lecture seule) : [(ip, mac)]."""
    out = []
    v = R.vue_routeur()
    for pont in (v["ponts"] if v else [pont]):   # mode routeur : le pont de chaque zone
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", pont or ""):
            continue
        for ligne in _cmd(["ip", "-4", "neigh", "show", "dev", pont]).splitlines()[:20000]:
            m = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3}) lladdr ([0-9a-f]{2}(?::[0-9a-f]{2}){5})\b", ligne)
            if m and "FAILED" not in ligne and "INCOMPLETE" not in ligne and C.ipv4(m.group(1)):
                out.append(m.groups())
    return out


def adresses_box(c):
    """Adresses matérielles de la box (pont ; mode routeur : pont de chaque zone)."""
    v = R.vue_routeur()
    return {m for m in (adresse_pont(p) for p in (v["ponts"] if v else [c.get("PONT", "")])) if m}


def zones_cameras():
    v = R.vue_routeur()
    return {"cameras"} | (v["cameras"] if v else set())

# --------------------------------------------------------------------- le démon
class Inventaire:
    def __init__(self):
        self.conf = C.lire_conf()
        self.pont = self.conf.get("PONT", "")
        self.brmac = adresse_pont(self.pont)
        self.brmacs = adresses_box(self.conf)
        self.zones_cam = zones_cameras()
        self.ports = ports_du_pont(self.conf)
        self.ports_lus = time.monotonic()
        self.premier = not os.path.exists(INVENTAIRE)
        self.apprentissage = 0.0
        if self.premier:
            self.apprentissage = time.time() + APPRENTISSAGE_S
            try:
                with open(APPRENTISSAGE, "w", encoding="utf-8") as f:
                    f.write(str(int(self.apprentissage)))
            except OSError:
                pass
        else:
            try:
                with open(APPRENTISSAGE, encoding="utf-8") as f:
                    t = float(f.read(20).strip())
                if 0 < t - time.time() <= APPRENTISSAGE_S:   # fenêtre plus longue que prévu (heure reculée) : ignorée
                    self.apprentissage = t
            except (OSError, ValueError):
                pass
        self.app, self.objets = lire_tout()
        self.signales = collections.deque()
        self.nouveaux_port = collections.defaultdict(lambda: collections.deque(maxlen=SATURATION_PORT[0]))
        self.saturation_evt = {}
        self.changements_port = {}   # audit SYS-10 : (mac, port) -> dernier signalement
        self.satures = collections.Counter()
        self.trop_signale = False
        self.ignores = 0
        self.sale = False
        self.urgent = False
        self.derniere_sauvegarde = float("-inf")  # -inf = jamais (0.0 = démarrage du système)
        self.arp_cibles = {}     # ip émettrice -> {adresse demandée: instant}
        self.arp_signale = {}    # ip émettrice -> instant du dernier signal

    def jours(self):
        try:
            return max(1, min(365, int(C.lire_conf().get("INVENTAIRE_JOURS", JOURS_DEFAUT))))
        except ValueError:
            return JOURS_DEFAUT

    def _signaler_nouveau(self, a):
        maintenant = time.time()
        while self.signales and self.signales[0] < maintenant - PLAFOND_NOUVEAUX[1]:
            self.signales.popleft()
        if len(self.signales) >= PLAFOND_NOUVEAUX[0]:
            if not self.trop_signale:
                self.trop_signale = True
                C.evenement("info" if maintenant < self.apprentissage else "important", "inventaire-saturation", "box",
                            "inv.msg.trop", n=len(self.signales))
            return
        self.trop_signale = False
        self.signales.append(maintenant)
        C.evenement("info" if time.time() < self.apprentissage else "important", "inventaire", a["ip"] or a["mac"],
                    "inv.msg.nouveau",
                    nom=a["nom"] or a["fabricant"] or a["mac"], mac=a["mac"])

    def _port_sature(self, port, maintenant):
        """Vrai si ce port a déjà vu 64 adresses NOUVELLES dans les 10 dernières minutes."""
        if not port:
            return False
        q = self.nouveaux_port[port]
        if len(q) >= SATURATION_PORT[0] and q[0] > maintenant - SATURATION_PORT[1]:
            self.satures[port] += 1
            if maintenant - self.saturation_evt.get(port, 0) > SATURATION_PORT[1]:
                self.saturation_evt[port] = maintenant
                C.evenement("critique", "inventaire-saturation", port, "inv.msg.saturation",
                            port=port, n=SATURATION_PORT[0])
            return True
        q.append(maintenant)
        return False

    def _declare(self, ip, a=None):
        """Audit SYS-10 : équipement déclaré (protegees_ia : serveurs critiques, DHCP, mail, enregistreurs, postes
        administrateur, passerelle, DNS, pare-feu) ou fiche de la zone « serveurs » : jamais renommé ni reclassé
        par une trame. Liste relue au plus toutes les 60 s."""
        if a is not None and a.get("zone") == "serveurs":
            return True
        if not ip:
            return False
        t = time.monotonic()
        if t - getattr(self, "_declares_t", -1e9) > 60:
            try:
                self._declares = set(C.protegees_ia())
            except Exception:
                self._declares = set()
            self._declares_t = t
        return ip in self._declares

    def observer(self, mac, ip="", zone=None, port="", nom="", classe="", initial=False, confirme=False):
        if not mac_valide(mac) or mac == self.brmac or mac in self.brmacs:
            return
        maintenant = time.time()
        a = self.app.get(mac)
        if a is None:
            if len(self.app) >= MAX_APPAREILS:
                self.ignores += 1
                return
            if not initial and self._port_sature(port, maintenant):
                return
            a = {"mac": mac, "ip": "", "nom": "", "classe": "", "fabricant": fabricant(mac), "zone": "inconnue",
                 "port": "", "categorie": "inconnu", "premiere": maintenant, "derniere": maintenant,
                 "initial": bool(initial), "confirme": bool(initial or confirme), "vues": 0,
                 "objets": mac in self.objets, "conseil_zone": False}
            self.app[mac] = a
            nouveau = True
        else:
            nouveau = False
        a["vues"] = min(a.get("vues", 0) + 1, 10 ** 9)
        # audit SYS-10 : une fiche CONFIRMÉE dont l'adresse matérielle apparaît sur un AUTRE port que le sien (machine
        # déplacée, ou poste qui emprunte son adresse) : l'emplacement suit, mais ni le nom ni la classe ne changent
        # (un poste ne renomme pas un serveur en « caméra ») ; changement signalé une fois par heure et par port
        autre_port = bool(not nouveau and a.get("confirme") and a.get("port") and port and port != a["port"])
        # le couple IP / adresse matérielle doit concorder : une trame (pas une réponse DHCP) qui annonce cette adresse
        # matérielle avec une AUTRE IP que celle de la fiche ne la renomme ni ne la reclasse
        discordant = bool(not nouveau and zone is not None and ip and a.get("ip") and ip != a["ip"])
        fige = not nouveau and (autre_port or discordant or (bool(a.get("nom")) and self._declare(a.get("ip") or ip, a)))
        if autre_port and maintenant - self.changements_port.get((mac, port), 0) > 3600:
            if len(self.changements_port) > 4096:
                self.changements_port.clear()
            self.changements_port[(mac, port)] = maintenant
            C.evenement("important", "inventaire", a["ip"] or mac, "inv.msg.changement_port", mac=mac,
                        nom=a["nom"] or a["fabricant"] or mac, avant=a["port"], port=port)
        if confirme:
            a["confirme"] = True
        avant = (a["ip"], a["zone"], a["nom"], a["classe"])
        if ip:
            a["ip"] = ip
        if zone:
            a["zone"], a["port"] = zone, port
        if nom and not fige:
            a["nom"] = nom
        if classe and not fige:
            a["classe"] = classe
        a["derniere"] = maintenant
        if nouveau or avant != (a["ip"], a["zone"], a["nom"], a["classe"]):
            cat = categoriser(a["fabricant"], a["nom"], a["classe"])
            sans_nom = categoriser(a["fabricant"], "", a["classe"])
            # « caméra » / « objet » déduit du SEUL nom : à la création de la fiche seulement (un nom se choisit)
            if nouveau or ((cat == sans_nom or a.get("categorie") == cat) and not self._declare(a.get("ip"), a)):
                a["categorie"] = cat
                a["categorie_par_nom"] = cat != sans_nom
        if nouveau and not initial:
            self.urgent = True   # seul un vrai nouvel appareil déclenche une écriture rapide
        self.sale = True
        if nouveau and not initial:
            self._signaler_nouveau(a)
        if a["categorie"] == "camera" and a["zone"] not in self.zones_cam | {"inconnue"}:
            if not a["conseil_zone"]:
                a["conseil_zone"] = True
                C.evenement("info", "inventaire-conseil", a["ip"] or mac, "inv.msg.conseil",
                            nom=a["nom"] or a["fabricant"] or mac, mac=mac)
        elif a["zone"] in self.zones_cam:
            a["conseil_zone"] = False

    def trame(self, t, ifname, pkttype):
        if pkttype == PACKET_OUTGOING:
            return
        zone = self.ports.get(ifname)
        if zone is None and time.monotonic() - self.ports_lus > 5:
            # port branché depuis le dernier tour : on relit la liste (au plus toutes les 5 s)
            self.ports = ports_du_pont(self.conf)
            self.ports_lus = time.monotonic()
            zone = self.ports.get(ifname)
        if zone is None:
            return   # pas un port du pont (le pont lui-même, la liaison de la box…)
        r = analyser_trame(t)
        if not r:
            return
        if r["reponse"]:   # réponse DHCP : l'adresse attribuée, pas l'emplacement de l'appareil
            if r["mac"] in self.app and r["ip"]:
                self.observer(r["mac"], ip=r["ip"], confirme=True)
            return
        if r.get("oper") == 1:
            self.demande_arp(r["ip"], r.get("cible", ""), r["mac"], ifname, zone)
        self.observer(r["mac"], ip=r["ip"], zone=zone, port=ifname, nom=r.get("nom", ""), classe=r.get("classe", ""),
                      confirme=r["source"] == "dhcp")

    def balayer_tables(self, initial=False):
        """Table du pont + table ARP de la box : lecture seule, aucun paquet envoyé."""
        self.ports = ports_du_pont(self.conf)
        self.ports_lus = time.monotonic()
        maintenant = time.time()
        for mac, port in lire_fdb(self.pont):
            zone = self.ports.get(port)
            if not zone:
                continue
            a = self.app.get(mac)
            if a is None:
                self.observer(mac, zone=zone, port=port, initial=initial)
            else:   # encore dans la table du pont après son délai d'oubli : appareil bien réel
                a["zone"], a["port"], a["derniere"] = zone, port, maintenant
                if maintenant - a["premiere"] > VIEILLISSEMENT_FDB:
                    a["confirme"] = True
                self.sale = True
        for ip, mac in lire_voisins(self.pont):
            if mac in self.app or initial:
                self.observer(mac, ip=ip, initial=initial)

    def fusionner_et_sauver(self):
        """Le fichier est partagé avec l'interface : on reprend ses champs (zone objets,
        mot de passe) avant d'écrire, sous le verrou commun."""
        with C.Verrou():
            disque, self.objets = lire_tout()
            for mac, d in disque.items():
                if mac in self.app and "mdp" in d:
                    self.app[mac]["mdp"] = d["mdp"]
            for mac, a in self.app.items():
                a["objets"] = mac in self.objets
            ecrire_tout(self.app, self.objets)
        self.sale = self.urgent = False
        self.derniere_sauvegarde = time.monotonic()

    def purger(self):
        """RGPD : efface les données d'OBSERVATION. La décision « zone objets » n'est pas touchée :
        un objet absent 30 jours reste dans la zone (elle ne garde que son adresse matérielle)."""
        jours = self.jours()
        maintenant = time.time()
        limite = maintenant - jours * 86400
        vieux = [m for m, a in self.app.items() if a["derniere"] < limite]
        fantomes = [m for m, a in self.app.items() if m not in vieux and not a.get("confirme")
                    and a.get("vues", 1) <= 1 and a["premiere"] < maintenant - NON_CONFIRME_S]
        for m in vieux + fantomes:
            del self.app[m]
        if vieux or fantomes:
            with C.Verrou():
                disque, objets = lire_tout()
                for m in vieux + fantomes:
                    disque.pop(m, None)
                ecrire_tout(disque, objets)
        if vieux:
            C.evenement("info", "inventaire-etat", "box", "inv.msg.purge", n=len(vieux), jours=jours)
        if fantomes:
            print(f"{len(fantomes)} adresse(s) vue(s) une seule fois et jamais confirmée(s) effacée(s)", file=sys.stderr, flush=True)

    # ----------------------------------------------------------------- balayage interne (ARP)
    def seuil_arp(self):
        try:
            return min(1000, max(10, int(self.conf.get("SEUIL_BALAYAGE_ARP", "") or SEUIL_ARP_DEFAUT)))
        except ValueError:
            return SEUIL_ARP_DEFAUT

    def demande_arp(self, ip, cible, mac, port, zone):
        """Compte les adresses DIFFÉRENTES demandées en ARP par une machine sur 60 s.
        Les exclusions (liste blanche, enregistreurs, serveurs DHCP) sont faites par l'agent."""
        if not ip or not cible or ip == cible or zone == "internet":
            return   # sonde DHCP (0.0.0.0), annonce gratuite, ou Internet
        maintenant = time.monotonic()
        d = self.arp_cibles.get(ip)
        if d is None:
            if len(self.arp_cibles) >= MAX_SOURCES_ARP:
                self.purger_arp(maintenant)
                if len(self.arp_cibles) >= MAX_SOURCES_ARP:
                    return
            d = self.arp_cibles[ip] = {}
        d[cible] = maintenant
        seuil = self.seuil_arp()
        if len(d) < seuil:
            return
        for c in [c for c, t in d.items() if t < maintenant - FENETRE_ARP]:
            del d[c]
        if len(d) < seuil:
            return
        n = len(d)
        d.clear()   # on repart de zéro : un balayage qui continue redonne un signal tous les « seuil » adresses
        if maintenant - self.arp_signale.get(ip, -1e9) < SIGNAL_ARP_MIN_S:
            return
        self.arp_signale[ip] = maintenant
        signaler_balayage_arp(ip, mac, port, zone, n)

    def purger_arp(self, maintenant=None):
        maintenant = time.monotonic() if maintenant is None else maintenant
        for ip in [ip for ip, d in self.arp_cibles.items() if not d or max(d.values()) < maintenant - FENETRE_ARP]:
            del self.arp_cibles[ip]
        for ip in [ip for ip, t in self.arp_signale.items() if t < maintenant - 600]:
            del self.arp_signale[ip]

    def tour(self):
        self.conf = C.lire_conf()
        self.brmacs = adresses_box(self.conf)
        self.zones_cam = zones_cameras()
        self.purger_arp()
        vider_signaux_anciens()
        self.balayer_tables()
        self.purger()
        if self.sale and time.monotonic() - self.derniere_sauvegarde >= SAUVEGARDE_MIN:
            self.fusionner_et_sauver()
        reappliquer_objets(self.objets)
        for port, n in self.satures.items():
            print(f"port {port} saturé : {n} adresse(s) nouvelle(s) comptée(s) sans être enregistrée(s)", file=sys.stderr, flush=True)
        self.satures.clear()
        if self.ignores:
            print(f"{self.ignores} adresse(s) ignorée(s) : plafond de {MAX_APPAREILS} appareils atteint", file=sys.stderr, flush=True)
            self.ignores = 0


def signaler_balayage_arp(ip, mac, port, zone, n):
    """Une ligne JSON pour l'agent anti-rançon (qui seul tient le compte des indices faibles)."""
    ligne = json.dumps({"ts": round(time.time(), 3), "ip": ip, "mac": mac, "port": port, "zone": zone,
                        "n": n, "fenetre": FENETRE_ARP}, ensure_ascii=False)
    try:
        if os.path.exists(BALAYAGE_ARP) and os.path.getsize(BALAYAGE_ARP) > TAILLE_MAX_SIGNAUX:
            open(BALAYAGE_ARP, "w").close()   # l'agent voit la troncature et relit depuis le début
        fd = os.open(BALAYAGE_ARP, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(ligne + "\n")
    except OSError as e:
        print("balayage interne non signalé :", e, file=sys.stderr, flush=True)
        return
    print(f"balayage interne : {ip} ({port}) a demandé {n} adresses en {FENETRE_ARP} s", file=sys.stderr, flush=True)


def vider_signaux_anciens():
    """RGPD : le fichier de signaux ne sert qu'à l'agent ; rien n'y reste plus de 24 h."""
    try:
        st = os.stat(BALAYAGE_ARP)
        if st.st_size and time.time() - st.st_mtime > GARDE_SIGNAUX_S:
            open(BALAYAGE_ARP, "w").close()
    except OSError:
        pass


def ouvrir_socket():
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    global _FILTRE_GARDE
    _FILTRE_GARDE = attacher_filtre(s)   # le tampon BPF doit rester en vie
    # tampon de 2 Mo (le noyau double la valeur) : une rafale de trames ne doit pas faire perdre
    # la trame suivante ; SO_RCVBUFFORCE (CAP_NET_ADMIN) passe outre net.core.rmem_max
    for opt in (getattr(socket, "SO_RCVBUFFORCE", 33), socket.SO_RCVBUF):
        try:
            s.setsockopt(socket.SOL_SOCKET, opt, 1 << 20)
            break
        except OSError:
            continue
    s.settimeout(1.0)
    return s


SOL_PACKET, PACKET_AUXDATA, TP_STATUS_VLAN_VALID = 263, 8, 0x10


def etiquette_vlan(anc):
    """Vrai si la donnée annexe (tpacket_auxdata) indique une étiquette VLAN sur cette copie de la trame."""
    for niveau, genre, d in anc:
        if niveau == SOL_PACKET and genre == PACKET_AUXDATA and len(d) >= 20:
            statut, tci = struct.unpack_from("I", d, 0)[0], struct.unpack_from("H", d, 16)[0]
            return bool(statut & TP_STATUS_VLAN_VALID or tci)
    return False


def pertes_noyau(s):
    """Trames perdues par le noyau depuis la dernière lecture (tampon plein), ou -1."""
    try:
        paquets, perdues = struct.unpack("II", s.getsockopt(263, 6, 8))   # SOL_PACKET, PACKET_STATISTICS
        return perdues
    except (OSError, struct.error):
        return -1


def demon():
    entrer_netns()
    os.makedirs(os.path.dirname(INVENTAIRE), exist_ok=True)
    charger_textes()
    inv = Inventaire()
    s = ouvrir_socket()
    vlan_aux = False
    if R.vue_routeur():
        # mode routeur avec VLAN : une trame étiquetée est vue deux fois (port parent puis sous-interface) ;
        # la donnée annexe du noyau dit si une étiquette était présente -> seule la copie de la zone compte
        try:
            s.setsockopt(SOL_PACKET, PACKET_AUXDATA, 1)
            vlan_aux = True
        except OSError:
            pass
    if inv.premier:   # première mise en route : ce qui est déjà branché est « connu », pas « nouveau »
        inv.balayer_tables(initial=True)
        inv.fusionner_et_sauver()
        C.evenement("info", "inventaire-etat", "box", "inv.msg.initial", n=len(inv.app))
    n = reappliquer_objets(inv.objets)
    print(f"Inventaire démarré : {len(inv.app)} appareil(s), zone objets : "
          f"{'ensemble absent du pare-feu' if n < 0 else n}", file=sys.stderr, flush=True)
    prochain = time.monotonic() + INTERVALLE
    erreurs = 0
    while True:
        try:
            if vlan_aux:
                t, anc, _f, adr = s.recvmsg(2048, socket.CMSG_SPACE(32))
                if not etiquette_vlan(anc):   # la même trame revient, sans étiquette, sur l'interface du VLAN
                    inv.trame(t, adr[0], adr[2])
            else:
                t, adr = s.recvfrom(2048)
                inv.trame(t, adr[0], adr[2])
        except socket.timeout:
            pass
        except OSError as e:
            erreurs += 1
            if erreurs % 100 == 1:
                print("lecture réseau :", e, file=sys.stderr, flush=True)
            time.sleep(0.5)
        except Exception as e:   # une trame hostile ne doit jamais arrêter le démon
            erreurs += 1
            if erreurs % 100 == 1:
                print("trame ignorée :", type(e).__name__, file=sys.stderr, flush=True)
        maintenant = time.monotonic()
        try:
            if maintenant >= prochain:
                prochain = maintenant + INTERVALLE
                inv.tour()
                perdues = pertes_noyau(s)
                if perdues > 0:
                    print(f"{perdues} trame(s) perdue(s) par le noyau (rafale plus rapide que la lecture)", file=sys.stderr, flush=True)
            elif inv.urgent and maintenant - inv.derniere_sauvegarde > 2:
                inv.fusionner_et_sauver()   # vrai nouvel appareil : écrit vite (au plus toutes les 2 s)
            elif inv.sale and maintenant - inv.derniere_sauvegarde >= SAUVEGARDE_MIN:
                inv.fusionner_et_sauver()
        except Exception as e:
            print("tour d'inventaire :", type(e).__name__, e, file=sys.stderr, flush=True)

# --------------------------------------------------------------------- mot de passe d'usine (opt-in)
COUPLES = (("admin", "admin"), ("admin", "12345"), ("admin", ""), ("root", "pass"))
# chemins sondés SANS identifiant (ne compte pas comme un essai) pour trouver une page protégée
CHEMINS = ("/ISAPI/System/deviceInfo", "/cgi-bin/magicBox.cgi?action=getSystemInfo",
           "/axis-cgi/param.cgi?action=list&group=Brand", "/")


def requete(ip, chemin, auth=None):
    conn = http.client.HTTPConnection(ip, 80, timeout=3)
    try:
        h = {"User-Agent": "IA-N-Pare-feu", "Connection": "close", "Accept": "*/*"}
        if auth:
            h["Authorization"] = auth
        conn.request("GET", chemin, headers=h)
        r = conn.getresponse()
        r.read(4096)
        return r.status, (r.getheader("WWW-Authenticate") or "")[:2000]
    finally:
        conn.close()


def defi(www):
    """En-tête WWW-Authenticate -> ("digest", paramètres) | ("basic", {}) | (None, {})."""
    m = re.search(r"\bDigest\s+(.*)", www or "", re.I)
    if m:
        p = {}
        for k, v1, v2 in re.findall(r'([A-Za-z0-9_-]{1,32})\s*=\s*(?:"([^"\r\n]{0,512})"|([^\s,"]{0,512}))', m.group(1)):
            p.setdefault(k.lower(), v1 or v2)
        if p.get("nonce"):
            return "digest", p
    if re.search(r"(^|,)\s*Basic\b", www or "", re.I):
        return "basic", {}
    return None, {}


def entete_digest(p, user, mdp, uri):
    algo = p.get("algorithm", "MD5").upper()
    h = {"MD5": hashlib.md5, "MD5-SESS": hashlib.md5, "SHA-256": hashlib.sha256, "SHA-256-SESS": hashlib.sha256}.get(algo)
    if h is None:
        return None
    H = lambda s: h(s.encode("utf-8")).hexdigest()
    realm, nonce, cnonce = p.get("realm", ""), p["nonce"], secrets.token_hex(8)
    ha1 = H(f"{user}:{realm}:{mdp}")
    if algo.endswith("-SESS"):
        ha1 = H(f"{ha1}:{nonce}:{cnonce}")
    ha2 = H(f"GET:{uri}")
    qop = "auth" if "auth" in [q.strip() for q in p.get("qop", "").split(",")] else ""
    if qop:
        rep = H(f"{ha1}:{nonce}:00000001:{cnonce}:auth:{ha2}")
        suite = f', qop=auth, nc=00000001, cnonce="{cnonce}"'
    else:
        rep, suite = H(f"{ha1}:{nonce}:{ha2}"), ""
    opaque = f', opaque="{p["opaque"]}"' if p.get("opaque") else ""
    return (f'Digest username="{user}", realm="{realm}", nonce="{nonce}", uri="{uri}", '
            f'algorithm={algo}, response="{rep}"{suite}{opaque}')


def essayer_couples(ip, attente=2.0):
    """Renvoie (résultat, compte). Un seul essai par couple, 2 s entre deux essais, 3 s d'attente max."""
    cible = None
    for i, chemin in enumerate(CHEMINS):
        try:
            st, www = requete(ip, chemin)
        except (OSError, http.client.HTTPException, ValueError):
            if i == 0:
                return "injoignable", ""
            continue
        if st == 401:
            sorte, p = defi(www)
            if sorte:
                cible = (chemin, sorte, p)
                break
    if not cible:
        return "non_verifiable", ""
    chemin, sorte, p = cible
    for i, (user, mdp) in enumerate(COUPLES):
        if i:
            time.sleep(attente)
        if sorte == "basic":
            auth = "Basic " + base64.b64encode(f"{user}:{mdp}".encode()).decode()
        else:
            auth = entete_digest(p, user, mdp, chemin)
            if auth is None:
                return "non_verifiable", ""
        try:
            st, www = requete(ip, chemin, auth)
        except (OSError, http.client.HTTPException, ValueError):
            return "interrompu", ""
        if 200 <= st < 300:
            return "trouve", user
        if st != 401:
            return "interrompu", ""   # 403, 423, 503… : l'appareil se protège, on arrête là
        if sorte == "digest":
            s2, p2 = defi(www)
            if s2 == "digest":
                p = p2   # nouveau « nonce » donné par l'appareil
    return "aucun", ""


def adresse_verifiable(ip):
    """Seulement une adresse du réseau de la box : jamais le VPN, jamais la box ni la passerelle."""
    if not C.ipv4(ip) or ip in C.protegees():
        return False
    a = ipaddress.ip_address(ip)
    try:
        dans = a in C.reseau()
    except ValueError:
        return False
    return dans and a not in C.RESEAU_VPN


def verifier_mdp(ip, mac):
    """Vérification demandée par l'administrateur, pour UN appareil caméra ou objet connecté."""
    import signal
    if not adresse_verifiable(ip) or not mac_valide(mac):
        return "adresse"
    a = lire_inventaire().get(mac)
    if not a or a.get("ip") != ip or a.get("categorie") not in ("camera", "objet"):
        return "adresse"
    # audit SYS-10 : jamais d'essai de mots de passe vers un équipement déclaré (serveur critique, DHCP, mail,
    # enregistreur, poste administrateur, passerelle, DNS, pare-feu), même si sa fiche se dit « caméra »
    try:
        protege = ip in C.protegees_ia()
    except Exception:
        protege = True
    if protege:
        maj_appareil(mac, mdp={"resultat": "refuse", "quand": time.time(), "compte": ""})
        C.evenement("important", "mot-de-passe-verif", ip, "inv.msg.mdp_protege", auteur="administrateur", mac=mac)
        return "protege"
    try:
        import fcntl
        verrou = open(VERROU_MDP, "a")
        fcntl.flock(verrou, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except (OSError, ImportError):
        return "occupe"
    signal.alarm(60)   # garde-fou absolu
    charger_textes()
    # l'adresse IP désigne-t-elle toujours CET appareil ? (sinon on testerait une autre machine)
    try:
        subprocess.run(["ping", "-c1", "-W1", ip], capture_output=True, timeout=5)
        r = subprocess.run(["ip", "neigh", "show", ip], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        r = ""
    m = re.search(r"lladdr ([0-9a-f]{2}(?::[0-9a-f]{2}){5})\b", r)
    if not m or m.group(1) != mac or "FAILED" in r or "INCOMPLETE" in r:
        resultat, compte = "refuse", ""   # la table des voisins ne confirme pas le couple IP / adresse matérielle
    else:
        resultat, compte = essayer_couples(ip)
    maj_appareil(mac, mdp={"resultat": resultat, "quand": time.time(), "compte": compte})
    # journal : JAMAIS le mot de passe, seulement le compte concerné
    if resultat == "trouve":
        C.evenement("critique", "mot-de-passe", ip, "inv.msg.mdp_trouve", auteur="administrateur", mac=mac, compte=compte)
    elif resultat == "aucun":
        C.evenement("info", "mot-de-passe-verif", ip, "inv.msg.mdp_aucun", auteur="administrateur", mac=mac)
    else:
        C.evenement("info", "mot-de-passe-verif", ip, "inv.msg.mdp_impossible", auteur="administrateur", mac=mac)
    return resultat


if __name__ == "__main__":
    # P32F / AA-M1 (vérification de 9646e3b) : appel égaré hors root = sortie propre AVANT toute écriture
    sys.modules["ianpf_variables"].exiger_root("ianpf_inventaire.py")
    arg = sys.argv[1:]
    if not arg:
        demon()
    elif arg[0] == "--reappliquer":
        n = reappliquer_objets()
        print("zone objets : ensemble absent du pare-feu" if n < 0 else f"zone objets : {n} appareil(s)")
    elif arg[0] == "--objets" and len(arg) == 3 and arg[2] in ("oui", "non"):
        charger_textes()
        e = mettre_en_zone_objets(arg[1].lower(), arg[2] == "oui", auteur="administrateur")
        print(e or "ok")
        sys.exit(1 if e else 0)
    elif arg[0] == "--verifier-mdp" and len(arg) == 3:
        entrer_netns()
        print(verifier_mdp(arg[1], arg[2].lower()))
    else:
        sys.exit(__doc__ or "usage : ianpf_inventaire.py [--reappliquer | --objets MAC oui|non | --verifier-mdp IP MAC]")
