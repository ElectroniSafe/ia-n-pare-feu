#!/usr/bin/env python3
# IA-N Pare-feu — QoS : anti-engorgement (« bufferbloat ») et priorités de bande passante.
#
# Moteur : tc + CAKE (noyau Linux, sch_cake ; iproute2) sur l'accès Internet, dans les deux sens :
#   - montant     : CAKE en file racine du port WAN (sortie vers la box opérateur) ;
#   - descendant  : le trafic qui ENTRE par le port WAN est renvoyé (tc mirred) vers une interface
#                   ifb « ifbqN », qui porte un second CAKE (mode « ingress »).
# Débits réglés à POURCENTAGE % (90 par défaut) du débit déclaré ou mesuré : la file d'attente se
# forme ainsi dans la box, où CAKE la garde courte, et plus dans le modem de l'opérateur.
#
# Priorités (diffserv4 de CAKE, 4 classes ; valeur de marque -> classe CAKE) :
#   4 visio       (Voice)        visio, téléphonie : Teams, Zoom, Meet, Webex, SIP…
#   3 interactif  (Video)        DNS, heure, SSH, bureau à distance, prise en main, ping
#   2 normal      (Best Effort)  tout le reste
#   1 gros        (Bulk)         sauvegardes en ligne, mises à jour pair à pair, transferts de fichiers
# Le classement est fait UNE fois par connexion, dans une table nftables SÉPARÉE « inet ianpf_qos »
# (crochet forward, priorité 50 : après le filtrage du pare-feu, priorités 0 et 10). Cette table ne
# contient QUE des marques (« ct mark set », « ip dscp set ») et des sauts (jump/return) : jamais
# d'accept ni de drop, elle ne peut rien laisser passer ni rien bloquer.
# La marque de connexion (bits 16-19, masque 0x000f0000, distincts des bits 0-8 du pare-feu) est
# recopiée sur chaque paquet par tc (action ctinfo cpmark) juste avant CAKE, dans les deux sens ;
# CAKE la lit (option fwmark) pour choisir la classe.
# Ordre de décision : machine > zone > marquage DSCP posé par le poste > application connue > normal.
#
# Modes réseau (docs/SCHEMA-RESEAU.md) : PONT (port PORT_WAN de ianpf.conf, zones = ports du pont,
# reconnues par les marques du pare-feu) et ROUTEUR (interfaces wan de reseau.json, zones = réseaux
# des zones ; option « nat » de CAKE pour l'équité par machine derrière la traduction d'adresses).
#
# Sûreté :
#   - appliquer = remplacements atomiques (tc qdisc replace, table nft remplacée d'un bloc) : jamais de
#     coupure ; l'ifb est prête (CAKE posé, interface montée) AVANT que le trafic y soit renvoyé ;
#   - idempotent : relancer « appliquer » avec la même configuration ne change rien ;
#   - retour arrière : en cas d'erreur, ou si la box ne joint plus sa passerelle alors qu'elle la
#     joignait avant, tout est retiré puis la dernière configuration qui marchait est reposée ;
#   - retirer : filtre de renvoi enlevé d'abord, puis ifb, puis CAKE, puis la table : jamais de coupure.
#
# RGPD : aucune donnée envoyée hors de la box. Le test de débit ne part que sur action de
# l'administrateur, vers la cible qu'il a lui-même réglée (aucune par défaut). qos.json garde les
# adresses des machines prioritaires choisies par l'administrateur (jusqu'à ce qu'il les retire) ;
# les compteurs sont par classe, jamais par machine. La dernière mesure remplace la précédente.
#
# Usage :
#   ianpf_qos.py appliquer      applique qos.json (ou retire si « actif » est faux) ; code 0 = fait
#   ianpf_qos.py retirer        retire tout (tc, ifb, table nft)
#   ianpf_qos.py etat           état + statistiques (JSON)
#   ianpf_qos.py verifier       valide qos.json et affiche le jeu de règles nft généré (aucun effet)
#   ianpf_qos.py mesurer        latence au repos et sous charge (+ débit si une cible est réglée)
# Licence : GPL-3.0-or-later
import ipaddress, json, os, re, subprocess, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ianpf_commun as C

CONF = os.environ.get("IANPF_QOS", "/etc/ianpf/qos.json")
MODELES = ("/opt/ianpf/etc-modeles/qos.json",
           os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "etc", "qos.json"))
RESEAU = os.environ.get("IANPF_RESEAU", "/etc/ianpf/reseau.json")
VARLIB = os.environ.get("IANPF_VARLIB", "/var/lib/ianpf")
ETAT = os.path.join(VARLIB, "qos-etat.json")
APPLIQUE = os.path.join(VARLIB, "qos-applique.json")     # dernière configuration posée avec succès
MESURE = os.path.join(VARLIB, "qos-mesure.json")
UNITE = "ianpf-qos"
UNITE_MESURE = "ianpf-qos-mesure"

TABLE = "ianpf_qos"
MASQUE = 0x000F0000
CLASSES = {"gros": 1, "normal": 2, "interactif": 3, "visio": 4}   # marque -> classe CAKE (diffserv4)
NOMS_CLASSES = ["gros", "normal", "interactif", "visio"]           # ordre des classes dans « tc -s » (tin_order)
PRIO_FILTRE = "7"                                                  # priorité de NOS filtres tc (clsact)
RE_IFACE = re.compile(r"[A-Za-z0-9_.-]{1,15}")
RE_IFB = re.compile(r"ifbq[0-9]")
RE_ID = re.compile(r"[a-z][a-z0-9_]{0,15}")
RE_HOTE = re.compile(r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
RE_HTTPS = re.compile(r"https://[A-Za-z0-9.-]{1,253}(?::\d{1,5})?(?:/[A-Za-z0-9._~%-]{0,64}){0,8}")
RE_NOM = re.compile(r"[^\x00-\x1f\x7f<>\"'`\\]{0,40}")

# type de lien -> mots-clés « overhead » de CAKE (compensation de l'encapsulation du lien)
LIENS = {
    "fibre": ["ethernet"],              # fibre FTTH ou Ethernet : 38 octets, minimum 84
    "cable": ["docsis"],                # câble coaxial DOCSIS
    "vdsl": ["bridged-ptm"],            # VDSL2 (PTM), IP directe
    "vdsl_pppoe": ["pppoe-ptm"],        # VDSL2 avec PPPoE
    "adsl": ["conservative"],           # ADSL (ATM) : réglage prudent
    "brut": [],                         # aucune compensation (banc, lien inconnu mesuré)
}

# Applications reconnues par port de DESTINATION de la connexion (sens d'ouverture).
# (classe, [(protocole, ports)], actif par défaut). « icmp » : ping et messages ICMP.
CATALOGUE = {
    "teams":            ("visio", [("udp", "3478-3481")], True),
    "zoom":             ("visio", [("udp", "8801-8810"), ("tcp", "8801-8802")], True),
    "meet":             ("visio", [("udp", "19302-19309")], True),
    "webex":            ("visio", [("udp", "9000"), ("udp", "5004")], True),
    "sip":              ("visio", [("udp", "5060-5061"), ("tcp", "5060-5061")], True),
    "rtp":              ("visio", [("udp", "10000-20000")], False),
    "dns_heure":        ("interactif", [("udp", "53"), ("tcp", "53"), ("tcp", "853"), ("udp", "123")], True),
    "ssh":              ("interactif", [("tcp", "22")], True),
    "bureau_distant":   ("interactif", [("tcp", "3389"), ("udp", "3389")], True),
    "prise_en_main":    ("interactif", [("tcp", "5938"), ("tcp", "7070"), ("udp", "7070"), ("tcp", "5900"),
                                        ("tcp", "1494"), ("tcp", "2598")], True),
    "icmp":             ("interactif", "icmp", True),
    "maj_pair_a_pair":  ("gros", [("tcp", "7680")], True),
    "sauvegardes":      ("gros", [("tcp", "6180"), ("tcp", "6281"), ("tcp", "44445")], True),
    "transferts":       ("gros", [("tcp", "20-21"), ("tcp", "873")], True),
    "pair_a_pair":      ("gros", [("tcp", "6881-6889"), ("udp", "6881-6889"), ("tcp", "51413"), ("udp", "51413")], True),
}
# DSCP posé par les postes (ex. Teams par stratégie de groupe : EF ; Zoom : CS7 audio, AF41 vidéo)
DSCP = {"visio": "{ ef, cs5, cs6, cs7, 44 }", "interactif": "{ af41, af42, af43, cs4, cs3, af31, af32, af33 }",
        "gros": "{ cs1, 1 }"}
DSCP_POSE = {"visio": "ef", "interactif": "af41", "gros": "cs1"}

MAX_MACHINES, MAX_PORTS, MAX_DEST = 256, 64, 128


class Refus(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def journal(*a):
    print(*a, file=sys.stderr, flush=True)

# ------------------------------------------------------------------ fichiers
def lire_json(chemin, defaut):
    try:
        with open(chemin, encoding="utf-8") as f:
            v = json.load(f)
        return v if isinstance(v, type(defaut)) else defaut
    except (OSError, ValueError):
        return defaut


def ecrire_json(chemin, v, mode=0o600):
    os.makedirs(os.path.dirname(chemin), exist_ok=True)
    tmp = f"{chemin}.tmp{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(v, f, ensure_ascii=False, indent=1)
    os.replace(tmp, chemin)


def modele():
    for p in MODELES:
        v = lire_json(p, {})
        if v:
            return v
    return {"version": 1, "actif": False}


def lire_conf_qos():
    v = lire_json(CONF, {})
    return v if v else modele()


def lire_reseau():
    r = lire_json(RESEAU, {})
    return r if r.get("mode") in ("pont", "routeur") else {"version": 1, "mode": "pont", "zones": [], "wan": []}

# ------------------------------------------------------------------ commandes (jamais de shell)
def cmd(args, delai=20, verifier=True, netns=True):
    a = C.dans_netns(args) if netns else args
    try:
        r = subprocess.run(a, capture_output=True, text=True, timeout=delai)
    except (OSError, subprocess.TimeoutExpired) as e:
        if verifier:
            raise Refus(f"commande:{args[0]}") from e
        return subprocess.CompletedProcess(a, 99, "", str(e))
    if verifier and r.returncode != 0:
        journal("échec :", " ".join(args), "->", r.stderr.strip()[:300])
        raise Refus(f"commande:{args[0]}")
    return r


def tc_json(*args):
    r = cmd(["tc", "-j", *args], verifier=False)
    try:
        v = json.loads(r.stdout or "[]")
    except ValueError:
        return []
    return v if isinstance(v, list) else []


def iface_existe(nom):
    return cmd(["ip", "link", "show", "dev", nom], verifier=False).returncode == 0


def iface_up(nom):
    out = cmd(["ip", "-j", "link", "show", "dev", nom], verifier=False).stdout
    try:
        l = json.loads(out or "[]")
    except ValueError:
        return False
    return bool(l) and "UP" in l[0].get("flags", [])

# ------------------------------------------------------------------ validation (côté root, toujours)
def _entier(v, mini, maxi, defaut):
    if isinstance(v, bool) or not isinstance(v, int):
        return defaut
    return v if mini <= v <= maxi else defaut


def _classe(v, nul_ok=False):
    if nul_ok and v in (None, "", "auto"):
        return None
    if v not in CLASSES:
        raise Refus("classe")
    return v


def _nom(v):
    v = v if isinstance(v, str) else ""
    if not RE_NOM.fullmatch(v):
        raise Refus("nom")
    return v.strip()


def _ports(texte):
    """« 5000 », « 5000-5100 », « 80,443 » -> « 80, 443, 5000-5100 » (au plus 16 éléments)."""
    if not isinstance(texte, str):
        raise Refus("ports")
    morceaux = [m for m in re.split(r"[\s,;]+", texte.strip()) if m]
    if not 1 <= len(morceaux) <= 16:
        raise Refus("ports")
    out = []
    for m in morceaux:
        g = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", m)
        if not g:
            raise Refus("ports")
        a, b = int(g.group(1)), int(g.group(2) or g.group(1))
        if not 1 <= a <= b <= 65535:
            raise Refus("ports")
        out.append(f"{a}" if a == b else f"{a}-{b}")
    return ", ".join(out)


def _adresse(v):
    try:
        a = ipaddress.ip_address(str(v).strip())
    except ValueError:
        raise Refus("adresse")
    if a.is_unspecified or a.is_multicast or a.is_loopback:
        raise Refus("adresse")
    return str(a)


def _reseau(v):
    try:
        n = ipaddress.ip_network(str(v).strip(), strict=False)
    except ValueError:
        raise Refus("adresse")
    if n.prefixlen == 0 or n.is_multicast or n.is_loopback:
        raise Refus("adresse")
    return str(n)


def _cible_debit(v):
    v = (v or "").strip() if isinstance(v, str) else ""
    if not v:
        return ""
    if RE_HTTPS.fullmatch(v):
        return v
    m = re.fullmatch(r"iperf3:([^:\s]+|\[[0-9A-Fa-f:.]+\])(?::(\d{1,5}))?", v)
    if m:
        hote = m.group(1).strip("[]")
        port = int(m.group(2) or 5201)
        if (RE_HOTE.fullmatch(hote) or _est_ip(hote)) and 1 <= port <= 65535:
            return f"iperf3:{hote}:{port}"
    raise Refus("cible")


def _est_ip(h):
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def _cible_latence(v):
    v = (v or "").strip() if isinstance(v, str) else ""
    if not v:
        return ""
    if _est_ip(v) or RE_HOTE.fullmatch(v):
        return v
    raise Refus("cible")


def valider(brut):
    """Configuration brute (formulaire ou fichier) -> configuration propre ; lève Refus(code)."""
    if not isinstance(brut, dict):
        raise Refus("parametre")
    c = {"version": 1, "actif": brut.get("actif") is True,
         "pourcentage": _entier(brut.get("pourcentage"), 50, 100, 90),
         "filtre_ack": brut.get("filtre_ack") is True,
         "priorites_dscp": brut.get("priorites_dscp", True) is True,
         "marquer_dscp": brut.get("marquer_dscp") is True,
         "nettoyer_dscp_entrant": brut.get("nettoyer_dscp_entrant", True) is True,
         "gros_transfert_mo": _entier(brut.get("gros_transfert_mo"), 0, 100000, 0)}
    liens = []
    for l in (brut.get("liens") or [])[:4]:
        if not isinstance(l, dict) or not RE_ID.fullmatch(str(l.get("id", ""))):
            raise Refus("lien")
        itf = str(l.get("interface", "") or "")
        if itf and not RE_IFACE.fullmatch(itf):
            raise Refus("interface")
        lien = str(l.get("type_lien", "fibre"))
        if lien not in LIENS:
            raise Refus("lien")
        liens.append({"id": l["id"], "montant_kbit": _entier(l.get("montant_kbit"), 0, 10_000_000, -1),
                      "descendant_kbit": _entier(l.get("descendant_kbit"), 0, 10_000_000, -1),
                      "type_lien": lien, "interface": itf})
        for k in ("montant_kbit", "descendant_kbit"):
            if liens[-1][k] < 0 or 0 < liens[-1][k] < 128:
                raise Refus("debit")
    c["liens"] = liens
    apps = brut.get("applications")
    if apps is None:
        apps = [k for k, v in CATALOGUE.items() if v[2]]
    if not isinstance(apps, list) or any(a not in CATALOGUE for a in apps):
        raise Refus("application")
    c["applications"] = sorted(set(apps))
    zones = brut.get("zones") or {}
    if not isinstance(zones, dict) or len(zones) > 32:
        raise Refus("zone")
    c["zones"] = {}
    for z, cl in zones.items():
        if not RE_ID.fullmatch(str(z)):
            raise Refus("zone")
        cl = _classe(cl, nul_ok=True)
        if cl:
            c["zones"][z] = cl
    m = brut.get("machines") or []
    if not isinstance(m, list) or len(m) > MAX_MACHINES:
        raise Refus("machine")
    c["machines"] = [{"adresse": _adresse(x.get("adresse")), "classe": _classe(x.get("classe")), "nom": _nom(x.get("nom", ""))}
                     for x in m if isinstance(x, dict)]
    p = brut.get("ports_perso") or []
    if not isinstance(p, list) or len(p) > MAX_PORTS:
        raise Refus("ports")
    c["ports_perso"] = []
    for x in p:
        if not isinstance(x, dict) or x.get("proto") not in ("tcp", "udp", "tcp_udp"):
            raise Refus("ports")
        c["ports_perso"].append({"classe": _classe(x.get("classe")), "proto": x["proto"], "ports": _ports(x.get("ports")),
                                 "nom": _nom(x.get("nom", ""))})
    d = brut.get("destinations") or []
    if not isinstance(d, list) or len(d) > MAX_DEST:
        raise Refus("adresse")
    c["destinations"] = [{"classe": _classe(x.get("classe")), "reseau": _reseau(x.get("reseau")), "nom": _nom(x.get("nom", ""))}
                         for x in d if isinstance(x, dict)]
    me = brut.get("mesure") if isinstance(brut.get("mesure"), dict) else {}
    c["mesure"] = {"cible_debit": _cible_debit(me.get("cible_debit", "")),
                   "cible_latence": _cible_latence(me.get("cible_latence", ""))}
    return c

# ------------------------------------------------------------------ topologie (pont / routeur)
def topologie():
    """{mode, liens: [{id, iface, passerelle}], zones: [{id, nom, regles: [...]}]} d'après ianpf.conf / reseau.json."""
    conf = C.lire_conf()
    r = lire_reseau()
    if r.get("mode") == "routeur":
        liens = []
        for w in r.get("wan", []) if isinstance(r.get("wan"), list) else []:
            if not isinstance(w, dict) or not RE_ID.fullmatch(str(w.get("id", ""))):
                continue
            port = str(w.get("port", ""))
            liens.append({"id": w["id"], "iface": port if RE_IFACE.fullmatch(port) else "",
                          "type": str(w.get("type", "dhcp")), "passerelle": str(w.get("passerelle", "") or "")})
        zones = []
        for z in r.get("zones", []) if isinstance(r.get("zones"), list) else []:
            if not isinstance(z, dict) or not RE_ID.fullmatch(str(z.get("id", ""))):
                continue
            try:
                net = ipaddress.ip_interface(str(z.get("adresse", ""))).network
            except ValueError:
                continue
            fam = "ip" if net.version == 4 else "ip6"
            zones.append({"id": z["id"], "nom": str(z.get("nom", z["id"]))[:32],
                          "regles": [f"ct original {fam} saddr {net}", f"ct original {fam} daddr {net}"]})
        return {"mode": "routeur", "nat": True, "liens": liens, "zones": zones}
    # pont : zones = ports du pont, reconnues par les marques du pare-feu (bin/ianpf-pare-feu) :
    #   bits 4-7 = port d'ENTRÉE (0x20 PC, 0x30 caméras, 0x40 serveurs), bits 0-3 = port de SORTIE (0x2, 0x3, 0x4)
    zones = []
    for zid, cle, entree, sortie in (("pc", "PORT_LAN", "0x20", "0x2"), ("cam", "PORT_CAM", "0x30", "0x3"),
                                     ("srv", "PORT_SRV", "0x40", "0x4")):
        if conf.get(cle):
            zones.append({"id": zid, "nom": zid, "regles": [f"meta mark and 0xf0 == {entree}", f"meta mark and 0x0f == {sortie}"]})
    port = conf.get("PORT_WAN", "")
    return {"mode": "pont", "nat": False,
            "liens": [{"id": "wan", "iface": port if RE_IFACE.fullmatch(port) else "", "type": "pont",
                       "passerelle": conf.get("PASSERELLE", "")}],
            "zones": zones}

# ------------------------------------------------------------------ génération (nft + tc)
def _marque(classe):
    return f"ct mark set ct mark and 0x{0xFFFFFFFF ^ MASQUE:08x} or 0x{CLASSES[classe] << 16:08x}"


def _regle(cond, classe, etiquette):
    # étiquette = identifiant validé (zone, application, adresse) : jamais un texte libre
    return f"    {cond} counter {_marque(classe)} return comment \"{etiquette}\""


def regles_nft(c, topo):
    nouveau = []
    for m in c["machines"]:
        fam = "ip" if ":" not in m["adresse"] else "ip6"
        nouveau.append(_regle(f"ct original {fam} saddr {m['adresse']}", m["classe"], f"machine:{m['adresse']}"))
        nouveau.append(_regle(f"ct original {fam} daddr {m['adresse']}", m["classe"], f"machine:{m['adresse']}"))
    for z in topo["zones"]:
        cl = c["zones"].get(z["id"])
        if cl:
            for cond in z["regles"]:
                nouveau.append(_regle(cond, cl, f"zone:{z['id']}"))
    if c["priorites_dscp"]:
        for cl in ("visio", "interactif", "gros"):
            nouveau.append(_regle(f"ip dscp {DSCP[cl]}", cl, f"dscp:{cl}"))
            nouveau.append(_regle(f"ip6 dscp {DSCP[cl]}", cl, f"dscp:{cl}"))
    for d in c["destinations"]:
        fam = "ip" if ":" not in d["reseau"] else "ip6"
        nouveau.append(_regle(f"ct original {fam} daddr {d['reseau']}", d["classe"], f"destination:{d['reseau']}"))
    for i, p in enumerate(c["ports_perso"]):
        proto = "{ tcp, udp }" if p["proto"] == "tcp_udp" else p["proto"]
        nouveau.append(_regle(f"meta l4proto {proto} ct original proto-dst {{ {p['ports']} }}", p["classe"], f"ports:{i}"))
    for app in sorted(c["applications"], key=lambda a: -CLASSES[CATALOGUE[a][0]]):
        cl, ports, _defaut = CATALOGUE[app]
        if ports == "icmp":
            nouveau.append(_regle("meta l4proto { icmp, ipv6-icmp }", cl, f"app:{app}"))
            continue
        par_proto = {}
        for proto, pp in ports:
            par_proto.setdefault(proto, []).append(pp)
        for proto, pp in sorted(par_proto.items()):
            nouveau.append(_regle(f"meta l4proto {proto} ct original proto-dst {{ {', '.join(pp)} }}", cl, f"app:{app}"))
    nouveau.append(f"    counter {_marque('normal')} comment \"defaut\"")
    classer = ["    type filter hook forward priority 50;",
               "    # une seule décision par connexion : les paquets suivants gardent la marque de connexion",
               f"    ct mark and 0x{MASQUE:08x} == 0x00000000 jump nouveau"]
    if c["gros_transfert_mo"]:
        octets = c["gros_transfert_mo"] * 1_000_000
        classer.append(f"    ct mark and 0x{MASQUE:08x} == 0x{CLASSES['normal'] << 16:08x} ct bytes > {octets} "
                       f"counter {_marque('gros')} comment \"gros_transfert\"")
    if c["marquer_dscp"]:
        for cl, d in DSCP_POSE.items():
            v = f"0x{CLASSES[cl] << 16:08x}"
            classer.append(f"    ct mark and 0x{MASQUE:08x} == {v} ip dscp set {d}")
            classer.append(f"    ct mark and 0x{MASQUE:08x} == {v} ip6 dscp set {d}")
    return ("table inet " + TABLE + "\ndelete table inet " + TABLE + "\n"
            "# IA-N Pare-feu — QoS : marques seulement (aucun accept, aucun drop). Généré par ianpf_qos.py.\n"
            "table inet " + TABLE + " {\n  chain classer {\n" + "\n".join(classer) + "\n  }\n"
            "  chain nouveau {\n" + "\n".join(nouveau) + "\n  }\n}\n")


def plan(c, topo=None):
    """Liste des liens à mettre en forme : [{id, iface, ifb, montant, descendant, egress, ingress}]."""
    topo = topo or topologie()
    par_id = {l["id"]: l for l in c["liens"]}
    out = []
    for i, t in enumerate(topo["liens"]):
        l = par_id.get(t["id"])
        if not l:
            continue
        iface = l["interface"] or t["iface"]
        if t.get("type") == "pppoe" and not l["interface"]:
            raise Refus("interface_pppoe")       # CAKE se pose sur l'interface PPP (ex. ppp0), à indiquer
        if not iface or not RE_IFACE.fullmatch(iface):
            raise Refus("interface")
        up = l["montant_kbit"] * c["pourcentage"] // 100
        down = l["descendant_kbit"] * c["pourcentage"] // 100
        if not up and not down:
            continue
        commun = ["diffserv4", *LIENS[l["type_lien"]], *(["nat"] if topo["nat"] else []), "fwmark", f"0x{MASQUE:08x}"]
        out.append({"id": t["id"], "iface": iface, "ifb": f"ifbq{i}", "montant": up, "descendant": down,
                    "passerelle": t.get("passerelle", ""),
                    "egress": ["cake", "bandwidth", f"{up}kbit", "dual-srchost", *commun,
                               *(["ack-filter"] if c["filtre_ack"] else [])] if up else None,
                    "ingress": ["cake", "bandwidth", f"{down}kbit", "dual-dsthost", "ingress", *commun,
                                *(["wash"] if c["nettoyer_dscp_entrant"] else [])] if down else None})
    if c["actif"] and not out:
        raise Refus("debits_manquants")
    return out

# ------------------------------------------------------------------ pose / retrait
def _qdiscs(iface, *quoi):
    return tc_json("qdisc", "show", "dev", iface, *quoi)


def _a_clsact(iface):
    return any(q.get("kind") == "clsact" for q in _qdiscs(iface))


def _racine_cake(iface):
    return any(q.get("kind") == "cake" and q.get("root") for q in _qdiscs(iface))


def _filtres(iface, sens):
    return [f for f in tc_json("filter", "show", "dev", iface, sens) if str(f.get("pref", "")) != PRIO_FILTRE]


def poser_lien(p):
    iface = p["iface"]
    if not iface_existe(iface):
        raise Refus("interface")
    if p["egress"]:
        cmd(["tc", "qdisc", "replace", "dev", iface, "root", *p["egress"]])
    elif _racine_cake(iface):
        cmd(["tc", "qdisc", "del", "dev", iface, "root"], verifier=False)
    if not _a_clsact(iface):
        cmd(["tc", "qdisc", "add", "dev", iface, "clsact"])
    cmd(["tc", "filter", "del", "dev", iface, "egress", "prio", PRIO_FILTRE], verifier=False)
    if p["egress"]:
        cmd(["tc", "filter", "add", "dev", iface, "egress", "prio", PRIO_FILTRE, "matchall",
             "action", "ctinfo", "cpmark", f"0x{MASQUE:08x}"])
    _echec_essai("apres_montant")
    if p["ingress"]:
        # l'ifb est PRÊTE (CAKE posé, interface montée) avant que le moindre paquet y soit renvoyé
        if not iface_existe(p["ifb"]):
            cmd(["ip", "link", "add", p["ifb"], "type", "ifb"])
        cmd(["ip", "link", "set", "dev", p["ifb"], "up"])
        cmd(["tc", "qdisc", "replace", "dev", p["ifb"], "root", *p["ingress"]])
        cmd(["tc", "filter", "del", "dev", iface, "ingress", "prio", PRIO_FILTRE], verifier=False)
        cmd(["tc", "filter", "add", "dev", iface, "ingress", "prio", PRIO_FILTRE, "matchall",
             "action", "ctinfo", "cpmark", f"0x{MASQUE:08x}",
             "action", "mirred", "egress", "redirect", "dev", p["ifb"]])
    else:
        cmd(["tc", "filter", "del", "dev", iface, "ingress", "prio", PRIO_FILTRE], verifier=False)
        if iface_existe(p["ifb"]):
            cmd(["ip", "link", "del", p["ifb"]], verifier=False)


def retirer_lien(iface, ifb=None):
    """Ordre sûr : plus de renvoi vers l'ifb, puis ifb, puis CAKE ; clsact seulement s'il ne sert qu'à nous."""
    if iface and iface_existe(iface):
        cmd(["tc", "filter", "del", "dev", iface, "ingress", "prio", PRIO_FILTRE], verifier=False)
        cmd(["tc", "filter", "del", "dev", iface, "egress", "prio", PRIO_FILTRE], verifier=False)
        if _a_clsact(iface) and not _filtres(iface, "ingress") and not _filtres(iface, "egress"):
            cmd(["tc", "qdisc", "del", "dev", iface, "clsact"], verifier=False)
        if _racine_cake(iface):
            cmd(["tc", "qdisc", "del", "dev", iface, "root"], verifier=False)
    if ifb and RE_IFB.fullmatch(ifb) and iface_existe(ifb):
        cmd(["ip", "link", "del", ifb], verifier=False)


def ifb_existantes():
    out = cmd(["ip", "-j", "link", "show", "type", "ifb"], verifier=False).stdout
    try:
        return [l["ifname"] for l in json.loads(out or "[]") if RE_IFB.fullmatch(l.get("ifname", ""))]
    except (ValueError, KeyError, TypeError):
        return []


def table_presente():
    return cmd(["nft", "list", "table", "inet", TABLE], verifier=False).returncode == 0


def retirer_tout(liens_connus=()):
    ifaces = {l.get("iface") for l in liens_connus if isinstance(l, dict)}
    ifaces |= {l["iface"] for l in lire_json(APPLIQUE, {}).get("plan", []) if isinstance(l, dict) and l.get("iface")}
    try:
        ifaces |= {l["iface"] for l in topologie()["liens"] if l["iface"]}
    except Exception:
        pass
    for iface in sorted(i for i in ifaces if i and RE_IFACE.fullmatch(i)):
        retirer_lien(iface)
    for ifb in ifb_existantes():
        retirer_lien(None, ifb)
    if table_presente():
        cmd(["nft", "delete", "table", "inet", TABLE], verifier=False)


def _echec_essai(etape):
    """Panne simulée pour la preuve du retour arrière : banc seulement (MODE=banc)."""
    if os.environ.get("IANPF_QOS_ECHEC") == etape and C.lire_conf().get("MODE") == "banc":
        raise Refus("essai_panne")


def joint(cible, essais=3):
    if not cible:
        return None
    for _ in range(essais):
        if cmd(["ping", "-n", "-c", "1", "-W", "1", cible], verifier=False, delai=5).returncode == 0:
            return True
        time.sleep(0.5)
    return False


def poser(c, topo=None):
    topo = topo or topologie()
    p = plan(c, topo)
    regles = regles_nft(c, topo)
    # syntaxe vérifiée AVANT tout changement
    r = subprocess.run(C.dans_netns(["nft", "-c", "-f", "-"]), input=regles, capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        journal("nft -c :", r.stderr.strip()[:500])
        raise Refus("nft")
    if c["gros_transfert_mo"]:
        cmd(["sysctl", "-qw", "net.netfilter.nf_conntrack_acct=1"], verifier=False)
    r = subprocess.run(C.dans_netns(["nft", "-f", "-"]), input=regles, capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        raise Refus("nft")
    for lien in p:
        poser_lien(lien)
    # liens qui ne sont plus mis en forme (lien retiré, débit remis à 0)
    gardes = {l["iface"] for l in p}
    for ancien in lire_json(APPLIQUE, {}).get("plan", []):
        if isinstance(ancien, dict) and ancien.get("iface") not in gardes:
            retirer_lien(ancien.get("iface"), ancien.get("ifb"))
    for ifb in ifb_existantes():
        if ifb not in {l["ifb"] for l in p if l["ingress"]}:
            retirer_lien(None, ifb)
    # contrôle : CAKE présent là où il doit l'être
    for lien in p:
        if lien["egress"] and not _racine_cake(lien["iface"]):
            raise Refus("controle")
        if lien["ingress"] and not (_racine_cake(lien["ifb"]) and iface_up(lien["ifb"])):
            raise Refus("controle")
    return p


def appliquer():
    """Applique qos.json ; en cas d'échec, retour à la dernière configuration qui marchait (ou à rien)."""
    try:
        c = valider(lire_conf_qos())
    except Refus as e:
        # configuration refusée : rien n'est touché, l'état reste celui qui est réellement posé
        e_ = lire_json(ETAT, {"actif": False, "liens": []})
        e_.update(erreur=e.code, retour_arriere=False, quand=int(time.time()))
        ecrire_json(ETAT, e_)
        return 2
    topo = topologie()
    if not c["actif"]:
        retirer_tout()
        try:
            os.remove(APPLIQUE)
        except OSError:
            pass
        ecrire_etat(False)
        return 0
    passerelles = [l.get("passerelle", "") for l in topo["liens"] if l.get("passerelle")]
    avant = {g: joint(g, 2) for g in passerelles}
    precedent = lire_json(APPLIQUE, {})
    try:
        p = poser(c, topo)
        perdues = [g for g in passerelles if avant.get(g) and not joint(g, 4)]
        if perdues:
            raise Refus("passerelle_injoignable")
    except Exception as e:
        code = e.code if isinstance(e, Refus) else "interne"
        journal("QoS : échec, retour arrière :", code)
        # panne SIMULÉE (banc) : une seule panne ; sinon elle frappait aussi la remise de l'ancienne
        # configuration, et l'essai ne prouvait jamais le retour arrière
        os.environ.pop("IANPF_QOS_ECHEC", None)
        retirer_tout()
        revenu, pp = False, None
        if precedent.get("conf"):
            try:
                pp = poser(precedent["conf"], topo)
                ecrire_json(APPLIQUE, {"conf": precedent["conf"], "plan": pp, "quand": precedent.get("quand")})
                revenu = True
            except Exception:
                retirer_tout()
        ecrire_etat(revenu, erreur=code, retour_arriere=True, plan_=pp if revenu else None)
        _evenement("important", "msg.qos_retour_arriere", raison=code)
        return 1
    ecrire_json(APPLIQUE, {"conf": c, "plan": p, "quand": int(time.time())})
    deja = precedent.get("conf") == c
    ecrire_etat(True, plan_=p)
    if not deja:
        _evenement("info", "msg.qos_active", montant=_debits(p, "montant"), descendant=_debits(p, "descendant"))
    return 0


def _debits(p, k):
    return " + ".join(f"{l[k] / 1000:.1f}" for l in p) or "0"


def retirer():
    etait = bool(lire_json(APPLIQUE, {}).get("plan")) or table_presente()
    retirer_tout()
    try:
        os.remove(APPLIQUE)
    except OSError:
        pass
    ecrire_etat(False)
    if etait:
        _evenement("info", "msg.qos_retiree")
    return 0


def _evenement(gravite, cle, **params):
    try:
        C.evenement(gravite, "qos", "box", cle, auteur="box", **params)
    except Exception:
        pass


def ecrire_etat(actif, erreur="", retour_arriere=False, plan_=None):
    ecrire_json(ETAT, {"actif": actif, "quand": int(time.time()), "erreur": erreur, "retour_arriere": retour_arriere,
                       "liens": [{k: l[k] for k in ("id", "iface", "ifb", "montant", "descendant")} for l in (plan_ or [])]})

# ------------------------------------------------------------------ statistiques
def _tins(iface):
    r = tc_json("-s", "qdisc", "show", "dev", iface) if iface else []
    for q in r:
        if q.get("kind") == "cake" and q.get("root"):
            opt = q.get("options", {})
            tins = []
            for i, t in enumerate(q.get("tins", [])[:4]):
                tins.append({"classe": NOMS_CLASSES[i] if i < 4 else str(i),
                             "paquets": t.get("sent_packets", 0), "octets": t.get("sent_bytes", 0),
                             "pertes": t.get("drops", 0), "ecn": t.get("ecn_mark", 0),
                             "delai_moyen_us": t.get("avg_delay_us", 0), "delai_pic_us": t.get("peak_delay_us", 0),
                             "seuil_octets_s": t.get("threshold_rate", 0)})
            return {"debit_octets_s": opt.get("bandwidth", 0), "classes": tins,
                    "pertes": q.get("drops", 0), "file_octets": q.get("backlog", 0)}
    return None


def compteurs_nft():
    out = cmd(["nft", "-j", "list", "table", "inet", TABLE], verifier=False).stdout
    res = {}
    try:
        items = json.loads(out or "{}").get("nftables", [])
    except ValueError:
        return res
    for it in items:
        r = it.get("rule")
        if not r or not r.get("comment"):
            continue
        for e in r.get("expr", []):
            if isinstance(e, dict) and "counter" in e:
                res[r["comment"]] = res.get(r["comment"], 0) + int(e["counter"].get("packets", 0))
    return res


def etat():
    e = lire_json(ETAT, {"actif": False})
    try:
        topo = topologie()
    except Exception:
        topo = {"mode": "?", "liens": [], "zones": []}
    stats = []
    for l in e.get("liens", []):
        stats.append({"id": l.get("id"), "iface": l.get("iface"), "montant": _tins(l.get("iface")),
                      "descendant": _tins(l.get("ifb")) if l.get("descendant") else None})
    m = lire_json(MESURE, {})
    return {"etat": e, "conf": lire_conf_qos(), "mode": topo["mode"],
            "liens": [{"id": l["id"], "iface": l["iface"], "type": l.get("type", "")} for l in topo["liens"]],
            "zones": [{"id": z["id"], "nom": z["nom"]} for z in topo["zones"]],
            "catalogue": {k: {"classe": v[0], "ports": "icmp" if v[1] == "icmp" else
                              ", ".join(f"{pr} {pp}" for pr, pp in v[1]), "defaut": v[2]} for k, v in CATALOGUE.items()},
            "stats": stats, "compteurs": compteurs_nft() if e.get("actif") else {},
            "mesure": m, "mesure_en_cours": _unite_active(UNITE_MESURE)}

# ------------------------------------------------------------------ mesure (sur action de l'administrateur)
def _unite_active(u):
    try:
        r = subprocess.run(["systemctl", "is-active", u], capture_output=True, text=True, timeout=10)
        return r.stdout.strip() in ("active", "activating")
    except (OSError, subprocess.TimeoutExpired):
        return False


class Ping(threading.Thread):
    """ping -D toutes les 0,2 s ; échantillons [(instant, rtt ms | None)]."""
    def __init__(self, cible, duree):
        super().__init__(daemon=True)
        self.cible, self.n, self.res = cible, int(duree / 0.2), []

    def run(self):
        try:
            r = subprocess.run(C.dans_netns(["ping", "-n", "-D", "-i", "0.2", "-W", "1", "-c", str(self.n), self.cible]),
                               capture_output=True, text=True, timeout=self.n * 0.2 + 15)
        except (OSError, subprocess.TimeoutExpired):
            return
        vus = {}
        for ligne in r.stdout.splitlines():
            m = re.match(r"\[(\d+\.\d+)\].*icmp_seq=(\d+).*time=([\d.]+) ms", ligne)
            if m:
                vus[int(m.group(2))] = (float(m.group(1)), float(m.group(3)))
        t0 = min((v[0] for v in vus.values()), default=time.time())
        for s in range(1, self.n + 1):
            self.res.append((round(vus[s][0] - t0, 2), vus[s][1]) if s in vus else (round((s - 1) * 0.2, 2), None))


def _iperf(hote, port, inverse, duree):
    args = ["iperf3", "-c", hote, "-p", str(port), "-t", str(duree), "-J", "-P", "4"] + (["-R"] if inverse else [])
    r = cmd(args, verifier=False, delai=duree + 20)
    try:
        j = json.loads(r.stdout)
        return int(j["end"]["sum_received"]["bits_per_second"] / 1000)
    except (ValueError, KeyError, TypeError):
        return None


def _curl(url, duree):
    r = cmd(["curl", "-s", "-o", "/dev/null", "--max-time", str(duree), "-w", "%{speed_download}", "--proto", "=https", url],
            verifier=False, delai=duree + 10)
    try:
        return int(float(r.stdout.strip()) * 8 / 1000) or None
    except ValueError:
        return None


def _mediane(v):
    v = sorted(x for x in v if x is not None)
    return round(v[len(v) // 2], 1) if v else None


def mesurer():
    c = valider(lire_conf_qos())
    topo = topologie()
    cd = c["mesure"]["cible_debit"]
    cible = c["mesure"]["cible_latence"]
    if not cible and cd.startswith("iperf3:"):
        cible = cd.split(":")[1]
    locale = False
    if not cible:
        cible = next((l["passerelle"] for l in topo["liens"] if l.get("passerelle")), "")
        locale = True
    if not cible:
        raise Refus("cible")
    phases, echantillons = [], []
    res = {"quand": int(time.time()), "cible_latence": cible, "latence_locale": locale, "cible_debit": cd,
           "qos_active": bool(lire_json(ETAT, {}).get("actif")), "montant_kbit": None, "descendant_kbit": None}

    def phase(nom, duree, charge=None):
        p = Ping(cible, duree)
        debut = len(echantillons)
        p.start()
        val = charge() if charge else time.sleep(duree)
        p.join(duree + 20)
        base = echantillons[-1][0] + 0.2 if echantillons else 0.0
        echantillons.extend((round(base + t, 2), rtt) for t, rtt in p.res)
        phases.append({"nom": nom, "debut": debut, "fin": len(echantillons), "mediane_ms": _mediane(r for _t, r in p.res),
                       "perdus": sum(1 for _t, r in p.res if r is None)})
        return val

    phase("repos", 5)
    if cd.startswith("iperf3:"):
        _x, hote, port = cd.split(":")
        res["montant_kbit"] = phase("montant", 10, lambda: _iperf(hote, port, False, 9))
        res["descendant_kbit"] = phase("descendant", 10, lambda: _iperf(hote, port, True, 9))
    elif cd:
        res["descendant_kbit"] = phase("descendant", 10, lambda: _curl(cd, 9))
    res["phases"], res["echantillons"] = phases, echantillons
    ecrire_json(MESURE, res)
    return 0

# ------------------------------------------------------------------ service d'actions (agent/ianpf_action.py)
def _systemctl(op, unite, delai=180):
    try:
        return subprocess.run(["systemctl", op, unite], capture_output=True, text=True, timeout=delai).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _ecrire_texte(chemin, texte):
    tmp = f"{chemin}.tmp{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(texte)
    os.replace(tmp, chemin)


def action(p):
    """Liste fermée : etat | enregistrer {conf} | activer {oui} | mesurer. Retourne un dict ; lève Refus(code)."""
    op = p.get("op")
    if op == "etat":
        return etat()
    if op in ("enregistrer", "activer"):
        if op == "enregistrer":
            c = valider(p.get("conf"))
        else:
            if not isinstance(p.get("oui"), bool):
                raise Refus("parametre")
            c = valider(lire_conf_qos())
            c["actif"] = p["oui"]
        if c["actif"]:
            plan(c)    # refus immédiat si aucun débit ou interface manquante (rien n'est écrit)
        ancien = None
        try:
            with open(CONF, encoding="utf-8") as f:
                ancien = f.read()
        except OSError:
            pass
        if ancien is not None:
            _ecrire_texte(CONF + ".precedent", ancien)
        ecrire_json(CONF, c)
        # l'unité ianpf-qos applique (ExecReload / ExecStart = « ianpf-qos appliquer », retour arrière compris)
        ok = _systemctl("reload" if _unite_active(UNITE) else "start", UNITE)
        e = lire_json(ETAT, {})
        if not ok or e.get("erreur"):
            # le fichier redit ce qui est réellement posé (configuration précédente, ou rien)
            if ancien is not None:
                _ecrire_texte(CONF, ancien)
            raise Refus(e.get("erreur") or "echec")
        return {"actif": e.get("actif", False)}
    if op == "mesurer":
        if _unite_active(UNITE_MESURE):
            raise Refus("occupe")
        valider(lire_conf_qos())
        try:
            r = subprocess.run(["systemd-run", "--quiet", "--collect", f"--unit={UNITE_MESURE}",
                                "--description=IA-N Pare-feu - mesure de latence et de debit (QoS)",
                                "/usr/bin/python3", "-I", "-B", os.path.abspath(__file__), "mesurer"],
                               capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            raise Refus("echec")
        if r.returncode != 0:
            raise Refus("echec")
        return {}
    raise Refus("parametre")

# ------------------------------------------------------------------ ligne de commande
def main(argv):
    op = argv[1] if len(argv) > 1 else ""
    try:
        if op == "appliquer":
            return appliquer()
        if op == "retirer":
            return retirer()
        if op == "etat":
            print(json.dumps(etat(), ensure_ascii=False, indent=1))
            return 0
        if op == "verifier":
            c = valider(lire_conf_qos())
            topo = topologie()
            print(regles_nft(c, topo))
            for l in plan(c, topo) if c["actif"] else []:
                print(f"# {l['iface']} montant :", " ".join(l["egress"] or ["(aucun)"]))
                print(f"# {l['ifb']} descendant :", " ".join(l["ingress"] or ["(aucun)"]))
            return 0
        if op == "mesurer":
            return mesurer()
    except Refus as e:
        print(f"refus : {e.code}", file=sys.stderr)
        return 2
    print("usage : ianpf_qos.py appliquer|retirer|etat|verifier|mesurer", file=sys.stderr)
    return 64


if __name__ == "__main__":
    # P32F / AA-M1 (vérification de 9646e3b) : appel égaré hors root = sortie propre AVANT toute écriture
    sys.modules["ianpf_variables"].exiger_root("ianpf_qos.py")
    sys.exit(main(sys.argv))
