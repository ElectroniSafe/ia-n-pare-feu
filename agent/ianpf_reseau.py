# IA-N Pare-feu — lecture et validation du schéma commun /etc/ianpf/reseau.json (docs/SCHEMA-RESEAU.md).
# Module SANS effet de bord (aucune commande, aucune écriture) : il est importé par bin/ianpf-reseau,
# bin/ianpf-pare-feu (via ianpf-reseau), l'agent anti-rançon et l'inventaire.
#
# Conventions du mode routeur (un seul endroit à changer, les autres briques importent ces fonctions) :
#  - chaque zone a SON pont Linux « br-<id> » (adresse de la box dans la zone, DHCP, DNS, passerelle) ;
#    le port de la zone (port physique, ou sous-interface VLAN « <port>.<vlan> ») est le seul membre
#    de ce pont. Le pont n'est pas là pour relier des ports entre eux : il permet de garder, en mode
#    routeur, TOUTES les protections de niveau 2 éprouvées du mode pont (table nftables « bridge ianpf » :
#    isolement par adresse matérielle, anti-usurpation ARP et IP, gardes DHCP/RA, zone objets),
#    sans changer ianpf_commun (isoler / libérer écrivent toujours dans « bridge ianpf »).
#  - accès Internet : l'interface IP est le port lui-même (dhcp, statique) ou « ppp-<id> » (PPPoE).
#  - identifiants : zone 12 caractères au plus (nom du pont ≤ 15), accès Internet 11 au plus.
# Licence : GPL-3.0-or-later
import ipaddress, json, os, re
import sys
# Z-B4 (vérification de c287570) : variables IANPF_* d'essai retirées AVANT toute lecture (unité du produit)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ianpf_variables  # noqa: E402,F401
sys.path.pop(0)

CHEMIN = os.environ.get("IANPF_RESEAU", "/etc/ianpf/reseau.json")
SERVICES = os.environ.get("IANPF_SERVICES", "/etc/ianpf/services.json")
SERVICES_MODELE = "/opt/ianpf/etc-modeles/services.json"
RE_ID = re.compile(r"^[a-z][a-z0-9_]{0,15}$")
RE_PORT = re.compile(r"^[A-Za-z0-9_-]{1,15}$")          # port physique (jamais de point : réservé aux VLAN)
RE_SERVICE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
RE_ELEMENT = re.compile(r"^(?:(tcp|udp)/(\d{1,5})(?:-(\d{1,5}))?|(icmp))$")
RE_UTILISATEUR = re.compile(r"^[A-Za-z0-9@._+-]{1,128}$")
RE_SECRET = re.compile(r"^/etc/ianpf/secrets/[A-Za-z0-9_.-]{1,64}$")
TYPES = ("lan", "cameras", "serveurs", "invites", "dmz")
# repère du port d'entrée (bits 4-7), mêmes valeurs que le mode pont : 1=Internet 2=PC 3=caméras 4=serveurs 5=autre
MARQUES = {"lan": 0x20, "cameras": 0x30, "serveurs": 0x40, "invites": 0x50, "dmz": 0x50}
RESEAU_VPN = ipaddress.ip_network("10.98.0.0/24")
INTERFACE_VPN = "wg-ianpf"                     # accès distants (brique VPN, agent/ianpf_vpn.py)
INTERFACES_VPN = ("wg-ianpf", "xfrm-ianpf")    # + IPsec IKEv2
PREFIXE_VPN_SITE = "wg-s-"                     # sites à site WireGuard (wg-s-<id>)
# marques de connexion posées par la brique VPN (table inet ianpf_vpn_acces, forward priorité -5)
CT_VPN_PERMIS, CT_SORTANT_PERMIS = 0x10000000, 0x20000000
CT_BOX_VPN = 0x40000000                        # connexion vers la box acceptée par box_vpn (fermé sans elle)
MAX_ZONES = 32

# mots-clés de PORTS_SERVEURS (ianpf-pare-feu), TCP et UDP comme en mode pont ; repli si services.json manque
SERVICES_DEFAUT = {
    "base": "53 67 123", "fichiers": "137-139 445", "web": "80 443 8080 8443", "impression": "515 631 9100",
    "messagerie": "25 110 143 465 587 993 995", "logiciels_metier": "1433 1434 3050 3306 5432",
    "domaine": "88 135 389 464 636 3268 3269 9389 49152-65535", "bureau_distant": "3389",
    "administration": "22 3389 5985 5986 5900",
}
SERVICES_DEFAUT = {k: [f"{p}/{x}" for x in v.split() for p in ("tcp", "udp")] for k, v in SERVICES_DEFAUT.items()}
SERVICES_DEFAUT.update({"ping": ["icmp"], "enregistreur": ["tcp/21", "tcp/80", "tcp/443", "tcp/554", "tcp/8000", "tcp/8080"],
                        "cameras": ["tcp/80", "tcp/443", "tcp/554", "tcp/8000", "tcp/8080", "udp/554"]})


class Invalide(ValueError):
    """reseau.json ou services.json refusé : la liste des erreurs est dans .erreurs"""
    def __init__(self, erreurs):
        super().__init__("; ".join(erreurs))
        self.erreurs = erreurs


def lire_json(chemin):
    with open(chemin, encoding="utf-8") as f:
        return json.load(f)


def mode(chemin=None):
    """« pont » (fichier absent = défaut historique) ou « routeur ». Fichier illisible : ValueError
    (jamais de repli silencieux vers le pont sur une box qui route)."""
    chemin = chemin or CHEMIN
    if not os.path.exists(chemin):
        return "pont"
    try:
        r = lire_json(chemin)
    except (OSError, ValueError) as e:
        raise ValueError(f"{chemin} illisible : {e}")
    m = r.get("mode", "pont") if isinstance(r, dict) else None
    if m not in ("pont", "routeur"):
        raise ValueError(f"{chemin} : mode « {m} » inconnu")
    return m


# ------------------------------------------------------------------ services nommés
def charger_services(chemin=None):
    """{nom: {"tcp": [(a, b)], "udp": [(a, b)], "icmp": bool}} ; fichier absent : modèle, puis défaut intégré."""
    brut = None
    for c in ([chemin] if chemin else [SERVICES, SERVICES_MODELE]):
        if c and os.path.exists(c):
            brut = lire_json(c)
            break
    if brut is None:
        brut = SERVICES_DEFAUT
    if not isinstance(brut, dict):
        raise Invalide(["services.json : un objet {nom: [proto/port, …]} est attendu"])
    erreurs, out = [], {}
    for nom, liste in brut.items():
        if nom.startswith("_"):
            continue   # « _lisez_moi » : documentation dans le fichier
        if not RE_SERVICE.match(nom) or not isinstance(liste, list) or not liste:
            erreurs.append(f"service « {nom} » invalide")
            continue
        s = {"tcp": [], "udp": [], "icmp": False}
        for e in liste:
            m = RE_ELEMENT.match(e) if isinstance(e, str) else None
            if not m:
                erreurs.append(f"service {nom} : élément « {e} » invalide (tcp/80, udp/53, tcp/137-139, icmp)")
                continue
            if m.group(4):
                s["icmp"] = True
                continue
            a = int(m.group(2)); b = int(m.group(3) or a)
            if not 1 <= a <= b <= 65535:
                erreurs.append(f"service {nom} : plage « {e} » invalide")
                continue
            s[m.group(1)].append((a, b))
        out[nom] = s
    if erreurs:
        raise Invalide(erreurs)
    return out


def fusionner(plages):
    """Plages de ports fusionnées (nftables refuse des intervalles qui se chevauchent)."""
    m = []
    for a, b in sorted(plages):
        if m and a <= m[-1][1] + 1:
            m[-1] = (m[-1][0], max(b, m[-1][1]))
        else:
            m.append((a, b))
    return m


# ------------------------------------------------------------------ validation + plan normalisé
def nom_pont(zid):
    return "br-" + zid


def nom_vlan(port, vlan):
    return f"{port}.{vlan}"


def nom_ppp(wid):
    return "ppp-" + wid


def _ipv4(x):
    try:
        return ipaddress.IPv4Address(str(x))
    except ValueError:
        return None


def _reseau_ou_none(x):
    try:
        return ipaddress.IPv4Interface(str(x)).network
    except ValueError:
        return None


def plan(r=None, services=None, chemin=None):
    """reseau.json (mode routeur) -> plan normalisé, ou Invalide(erreurs). Validation PURE (aucune
    commande) : l'existence des cartes et des fichiers de secret est vérifiée par ianpf-reseau."""
    if r is None:
        r = lire_json(chemin or CHEMIN)
    services = charger_services() if services is None else services
    err = []
    if not isinstance(r, dict):
        raise Invalide(["reseau.json : objet attendu"])
    if r.get("version", 1) != 1:
        err.append("version : seule la version 1 est connue")
    if r.get("mode") != "routeur":
        err.append("mode : « routeur » attendu pour ce plan")
    wans_b = r.get("wan") if isinstance(r.get("wan"), list) else []
    zones_b = r.get("zones") if isinstance(r.get("zones"), list) else []
    if not 1 <= len(wans_b) <= 2:
        err.append("wan : 1 ou 2 accès Internet")
    if not 1 <= len(zones_b) <= MAX_ZONES:
        err.append(f"zones : de 1 à {MAX_ZONES} zones")

    wans, ids_w, prios, ports_wan, reseaux_wan = [], set(), set(), set(), []
    for i, w in enumerate(wans_b):
        if not isinstance(w, dict):
            err.append(f"wan[{i}] : objet attendu"); continue
        wid = str(w.get("id", ""))
        if not RE_ID.match(wid) or len(wid) > 11 or wid in ids_w:
            err.append(f"wan[{i}] : identifiant « {wid} » invalide ou en double (11 caractères au plus)"); continue
        ids_w.add(wid)
        port, typ = str(w.get("port", "")), w.get("type", "dhcp")
        if not RE_PORT.match(port) or port in ports_wan:
            err.append(f"wan {wid} : port « {port} » invalide ou déjà pris"); continue
        ports_wan.add(port)
        if typ not in ("dhcp", "statique", "pppoe"):
            err.append(f"wan {wid} : type « {typ} » inconnu (dhcp, statique, pppoe)"); continue
        prio = w.get("priorite", i + 1)
        if not isinstance(prio, int) or isinstance(prio, bool) or not 1 <= prio <= 9 or prio in prios:
            err.append(f"wan {wid} : priorité invalide ou en double (1 à 9)"); continue
        prios.add(prio)
        sonde = _ipv4(w.get("sonde") or "9.9.9.9")
        if not sonde or sonde.is_loopback or sonde.is_multicast or sonde.is_unspecified or sonde.is_link_local \
                or any(n and sonde in n for n in (_reseau_ou_none(x.get("adresse")) for x in zones_b if isinstance(x, dict))):
            err.append(f"wan {wid} : sonde « {w.get('sonde')} » : adresse IPv4 sur Internet attendue (ex. 9.9.9.9)"); continue
        dns = [str(d) for d in (w.get("dns") or []) if isinstance(d, str)]
        if any(not _ipv4(d) for d in dns):
            err.append(f"wan {wid} : dns invalide"); continue
        e = {"id": wid, "port": port, "type": typ, "priorite": prio, "sonde": str(sonde), "dns": dns,
             "ifname": nom_ppp(wid) if typ == "pppoe" else port, "adresse": "", "passerelle": "",
             "pppoe_utilisateur": "", "pppoe_secret": ""}
        if typ == "statique":
            try:
                itf = ipaddress.IPv4Interface(str(w.get("adresse", "")))
            except ValueError:
                itf = None
            gw = _ipv4(w.get("passerelle", ""))
            if not itf or itf.network.prefixlen > 30 or itf.ip in (itf.network.network_address, itf.network.broadcast_address):
                err.append(f"wan {wid} : adresse « {w.get('adresse')} » invalide (ex. 203.0.113.2/29)"); continue
            if not gw or gw not in itf.network or gw == itf.ip:
                err.append(f"wan {wid} : passerelle hors du réseau de l'adresse"); continue
            e.update(adresse=str(itf), passerelle=str(gw))
            reseaux_wan.append((wid, itf.network))
        elif typ == "pppoe":
            u, s = str(w.get("pppoe_utilisateur", "")), str(w.get("pppoe_secret", ""))
            if not RE_UTILISATEUR.match(u):
                err.append(f"wan {wid} : identifiant PPPoE invalide"); continue
            if not RE_SECRET.match(s):
                err.append(f"wan {wid} : pppoe_secret doit être un fichier de /etc/ianpf/secrets/"); continue
            e.update(pppoe_utilisateur=u, pppoe_secret=s)
        wans.append(e)
    wans.sort(key=lambda x: x["priorite"])
    for n, x in enumerate(wans):
        x["metrique"] = 100 * (n + 1)

    zones, ids_z, l2_vus, non_etiquetes, reseaux = [], set(), set(), set(), []
    for i, z in enumerate(zones_b):
        if not isinstance(z, dict):
            err.append(f"zones[{i}] : objet attendu"); continue
        zid = str(z.get("id", ""))
        if not RE_ID.match(zid) or len(zid) > 12 or zid in ids_z:
            err.append(f"zones[{i}] : identifiant « {zid} » invalide ou en double (12 caractères au plus en mode routeur)"); continue
        ids_z.add(zid)
        port, vlan, typ = str(z.get("port", "")), z.get("vlan"), z.get("type", "lan")
        if not RE_PORT.match(port):
            err.append(f"zone {zid} : port « {port} » invalide"); continue
        if port in ports_wan:
            err.append(f"zone {zid} : le port {port} est déjà un accès Internet"); continue
        if vlan is not None and (not isinstance(vlan, int) or isinstance(vlan, bool) or not 1 <= vlan <= 4094):
            err.append(f"zone {zid} : vlan invalide (1 à 4094 ou null)"); continue
        if typ not in TYPES:
            err.append(f"zone {zid} : type « {typ} » inconnu ({', '.join(TYPES)})"); continue
        l2 = nom_vlan(port, vlan) if vlan is not None else port
        if len(l2) > 15:
            err.append(f"zone {zid} : nom d'interface VLAN « {l2} » trop long (15 caractères au plus)"); continue
        if l2 in l2_vus:
            err.append(f"zone {zid} : port {port} / vlan {vlan} déjà utilisé par une autre zone"); continue
        l2_vus.add(l2)
        if vlan is None:
            non_etiquetes.add(port)
        try:
            itf = ipaddress.IPv4Interface(str(z.get("adresse", "")))
        except ValueError:
            itf = None
        if (not itf or not 8 <= itf.network.prefixlen <= 30 or not itf.network.is_private or itf.network.is_link_local
                or itf.network.is_loopback or itf.ip in (itf.network.network_address, itf.network.broadcast_address)):
            err.append(f"zone {zid} : adresse « {z.get('adresse')} » invalide (réseau privé, ex. 192.168.2.1/24)"); continue
        if itf.network.overlaps(RESEAU_VPN):
            err.append(f"zone {zid} : le réseau {itf.network} chevauche celui du VPN ({RESEAU_VPN})"); continue
        conflit = [o for o, n in reseaux if n.overlaps(itf.network)] + [o for o, n in reseaux_wan if n.overlaps(itf.network)]
        if conflit:
            err.append(f"zone {zid} : le réseau {itf.network} chevauche {conflit[0]}"); continue
        reseaux.append((zid, itf.network))
        internet = z.get("internet", False)
        if not isinstance(internet, bool):
            err.append(f"zone {zid} : internet doit valoir true ou false"); continue
        zones.append({"id": zid, "nom": str(z.get("nom", zid))[:40], "type": typ, "port": port, "vlan": vlan,
                      "l2": l2, "pont": nom_pont(zid), "adresse": str(itf.ip), "reseau": str(itf.network),
                      "cidr": str(itf), "internet": internet, "marque": MARQUES[typ]})

    idx = {z["id"]: n for n, z in enumerate(zones)}
    matrice = []
    m = r.get("matrice", {})
    if not isinstance(m, dict):
        err.append("matrice : objet {\"a>b\": …} attendu"); m = {}
    for cle, val in m.items():
        a, _, b = str(cle).partition(">")
        if a not in idx or b not in idx or a == b:
            if a in ids_z and b in ids_z and a != b:
                continue   # zone écartée plus haut : son erreur est déjà signalée
            err.append(f"matrice : « {cle} » ne désigne pas deux zones différentes connues"); continue
        if val in ("autorise", "bloque"):
            matrice.append({"de": a, "vers": b, "verdict": val})
            continue
        if not isinstance(val, list) or not val or not all(isinstance(s, str) for s in val):
            err.append(f"matrice {cle} : « autorise », « bloque » ou liste de services attendus"); continue
        inconnus = [s for s in val if s not in services]
        if inconnus:
            err.append(f"matrice {cle} : service(s) inconnu(s) {', '.join(inconnus)} (voir /etc/ianpf/services.json)"); continue
        tcp = fusionner([p for s in val for p in services[s]["tcp"]])
        udp = fusionner([p for s in val for p in services[s]["udp"]])
        matrice.append({"de": a, "vers": b, "verdict": "services", "services": list(val), "tcp": tcp, "udp": udp,
                        "icmp": any(services[s]["icmp"] for s in val)})
    noms = [z["pont"] for z in zones] + [z["l2"] for z in zones] + [w["ifname"] for w in wans]
    if len(noms) != len(set(noms)):
        err.append("noms d'interfaces en double (pont, VLAN, PPPoE) : changer un identifiant")
    if err:
        raise Invalide(err)
    return {"mode": "routeur", "wans": wans, "zones": zones, "matrice": matrice,
            "index": idx, "ports_non_etiquetes": sorted(non_etiquetes)}


# ------------------------------------------------------------------ lecture rapide (agent, inventaire)
_cache = {"cle": None, "vue": None}


def vue_routeur():
    """Résumé du mode routeur, ou None en mode pont / fichier absent ou invalide.
    {"ponts": [br-…], "ports": {interface de niveau 2: id de zone}, "wans": [interfaces],
     "reseaux": [IPv4Network], "box": [adresses de la box], "cameras": {ids de zones caméras}}
    Relu seulement si le fichier change (date + taille)."""
    try:
        st = os.stat(CHEMIN)
        cle = (st.st_mtime_ns, st.st_size)
    except OSError:
        return None
    if cle == _cache["cle"]:
        return _cache["vue"]
    vue = None
    try:
        if mode() == "routeur":
            p = plan()
            vue = {"ponts": [z["pont"] for z in p["zones"]], "ports": {z["l2"]: z["id"] for z in p["zones"]},
                   "wans": sorted({w["ifname"] for w in p["wans"]} | {w["port"] for w in p["wans"]}),
                   "reseaux": [ipaddress.ip_network(z["reseau"]) for z in p["zones"]],
                   "box": [z["adresse"] for z in p["zones"]],
                   "cameras": {z["id"] for z in p["zones"] if z["type"] == "cameras"},
                   "zones": {z["id"]: z for z in p["zones"]}}
    except (OSError, ValueError):
        vue = None
    _cache.update(cle=cle, vue=vue)
    return vue


def dans_zones(ip):
    """Vrai si l'adresse appartient au réseau d'une zone du mode routeur."""
    v = vue_routeur()
    if not v:
        return False
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in v["reseaux"])
