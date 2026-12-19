#!/usr/bin/env python3
# IA-N Pare-feu — règles de pare-feu lisibles (« comme Sophos ») : objets, règles ordonnées, NAT.
#
# Fichier source : /etc/ianpf/regles.json (root:ianpf-ui 640), écrit UNIQUEMENT ici, après validation,
# à la demande du service d'actions (agent/ianpf_action.py, action « regles »). Format : voir
# docs/REGLES.md et etc/regles.json (modèle vide).
#
# Compilation : un fichier nft chargé d'UN SEUL coup (transaction nft, tout ou rien) :
#   - chaîne d'accroche « regles_admin » de la table inet ianpf (vidée puis remplie). Le pare-feu
#     (bin/ianpf-pare-feu) la crée vide et l'appelle (« jump regles_admin ») dans sa chaîne de
#     transit, APRÈS « ct state established,related accept » ; pas de correspondance = retour au
#     pare-feu, donc règle implicite de fin = matrice des zones ;
#   - compteurs nommés « rg_<id> » (une règle = un compteur, même si elle donne plusieurs lignes nft) ;
#   - journalisation limitée (5/s) : préfixe « ianpf-regle <id> <A|B|R> » (lu par journal()) ;
#   - table inet ianpf_regles : chaîne prerouting dnat des redirections de ports (mode routeur seul).
# Sécurité : AUCUN texte saisi n'arrive dans nft ; seules des valeurs validées ici le peuvent :
# identifiants [a-z][a-z0-9_], adresses IPv4 / réseaux / adresses matérielles reformatés par ipaddress,
# ports entiers, interfaces au motif strict, noms de jours et heures générés. Les libellés et
# commentaires restent dans le JSON (jamais dans nft, pas même en commentaire nft).
# Horaires : convertis ICI de l'heure locale en heure UTC (décalage courant), et nft est lancé avec
# TZ=UTC : nft ne convertit plus rien et « meta day » (calculé en UTC par le noyau) reste cohérent
# avec « meta hour ». Au changement d'heure, un rechargement (ianpf-regles recharger, minuteur
# quotidien) recale les plages.
# Retour arrière : après chaque changement, l'ancien jeu (règles + JSON) est gardé ; sans confirmation
# venue de l'interface (navigateur de l'administrateur qui la joint encore) en 90 s, il est remis seul.
#
# Usage (root) :
#   ianpf_regles.py verifier [fichier]        valide (code 0 = bon), affiche les erreurs
#   ianpf_regles.py compiler [fichier]        affiche le fichier nft (rien n'est chargé)
#   ianpf_regles.py recharger                 recompile /etc/ianpf/regles.json et charge (sans retour arrière)
#   ianpf_regles.py simuler k=v ...           « quelle règle s'appliquerait ? » (src_zone, src_ip, dst_zone,
#                                             dst_ip, proto, port, jour, heure)
#   ianpf_regles.py utilise <zone|vpn> <id>   code 1 si une règle utilise cette zone / cet utilisateur VPN
#   ianpf_regles.py confirmer <jeton> | retour | --surveiller <jeton>
#   ianpf_regles.py compteurs | journal [n]
# Licence : GPL-3.0-or-later
import copy, hashlib, hmac, ipaddress, json, os, re, secrets, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    import fcntl
except ImportError:      # essais hors Linux
    fcntl = None
try:
    import ianpf_commun as C
except Exception:        # essais unitaires sans le reste de la box
    C = None

REGLES = os.environ.get("IANPF_REGLES", "/etc/ianpf/regles.json")
RESEAU = os.environ.get("IANPF_RESEAU", "/etc/ianpf/reseau.json")
SERVICES = os.environ.get("IANPF_SERVICES", "/etc/ianpf/services.json")
VPN = os.environ.get("IANPF_VPN_UTILISATEURS", "/var/lib/ianpf/vpn-utilisateurs.json")
NOMS = os.environ.get("IANPF_NOMS", "/var/lib/ianpf/noms.json")
DOSSIER = os.environ.get("IANPF_REGLES_DIR", "/var/lib/ianpf/regles")
ACTIF_NFT = os.path.join(DOSSIER, "actif.nft")
PRECEDENT_NFT = os.path.join(DOSSIER, "precedent.nft")
PRECEDENT_JSON = os.path.join(DOSSIER, "precedent.json")
ATTENTE = os.path.join(DOSSIER, "attente.json")
GROUPE_UI = "ianpf-ui"
DELAI_RETOUR = 90

TABLE = "inet ianpf"            # table du pare-feu (pont ET routeur) : contrat avec bin/ianpf-pare-feu
CHAINE = "regles_admin"         # chaîne d'accroche, appelée depuis la chaîne de transit
TABLE_NAT = "inet ianpf_regles" # table propre à cette brique (redirections de ports)
PREFIXE_LOG = "ianpf-regle"
VPN_INTERFACE_DEFAUT = "wg-ianpf"
RESEAU_VPN_DEFAUT = "10.98.0.0/24"

RE_ID = re.compile(r"[a-z][a-z0-9_]{0,15}")
RE_SVC = re.compile(r"[a-z][a-z0-9_]{0,23}")
RE_VPN = re.compile(r"[a-z0-9][a-z0-9_.-]{0,31}")
RE_IFACE = re.compile(r"[A-Za-z0-9_.-]{1,15}")
RE_MAC = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")
RE_HEURE = re.compile(r"([01]\d|2[0-3]):[0-5]\d")
RE_PORTS = re.compile(r"(\d{1,5})(?:-(\d{1,5}))?")
RE_JETON = re.compile(r"[0-9a-f]{16}")
JOURS = ["lun", "mar", "mer", "jeu", "ven", "sam", "dim"]
JOURS_NFT = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
ACTIONS = ("autoriser", "bloquer", "refuser")
LETTRE = {"autoriser": "A", "bloquer": "B", "refuser": "R"}
RESERVES = {"tout", "internet", "vpn"}
TYPES_OBJETS = ("machines", "groupes", "reseaux", "services", "horaires")
PORTS_BOX = {22, 25, 53, 8443, 51820}   # services de la box côté Internet : jamais redirigés
MAX = {"regles": 200, "nat": 100, "machines": 500, "groupes": 100, "membres": 200, "reseaux": 200,
       "services": 200, "ports": 64, "horaires": 50, "refs": 48, "lignes_regle": 256, "lignes": 6000}

# Services communs (mêmes mots-clés que PORTS_SERVEURS de bin/ianpf-pare-feu ; TCP et UDP) + quelques usuels.
# /etc/ianpf/services.json les complète ou les remplace (nom identique).
def _tu(*ports):
    return [f"tcpudp/{p}" for p in ports]


SERVICES_COMMUNS = {
    "base": _tu(53, 67, 123), "fichiers": _tu("137-139", 445), "web": _tu(80, 443, 8080, 8443),
    "impression": _tu(515, 631, 9100), "messagerie": _tu(25, 110, 143, 465, 587, 993, 995),
    "domaine": _tu(88, 135, 389, 464, 636, 3268, 3269, 9389, "49152-65535"),
    "logiciels_metier": _tu(1433, 1434, 3050, 3306, 5432), "bureau_distant": _tu(3389),
    "administration": _tu(22, 3389, 5985, 5986, 5900),
    "ping": ["icmp"], "dns": _tu(53), "http": ["tcp/80"], "https": ["tcp/443", "udp/443"],
    "ssh": ["tcp/22"], "rdp": ["tcp/3389", "udp/3389"], "ntp": ["udp/123"], "rtsp": ["tcp/554", "udp/554"],
    "smtp": ["tcp/25"], "vnc": ["tcp/5900"],
}


class ErreurRegles(Exception):
    """Refus propre : code court (traduit par l'interface) + détail sûr (identifiant validé ou n° de champ)."""
    def __init__(self, code, detail=""):
        super().__init__(f"{code} {detail}".strip())
        self.code = code
        self.detail = detail if isinstance(detail, str) and re.fullmatch(r"[A-Za-z0-9_:./ -]{0,80}", detail) else ""


def defaut():
    return {"version": 1, "prochain": 1, "objets": {t: {} for t in TYPES_OBJETS}, "regles": [], "nat": []}

# ------------------------------------------------------------------ lectures tolérantes
def _json(chemin, defaut_):
    try:
        with open(chemin, encoding="utf-8") as f:
            v = json.load(f)
    except (OSError, ValueError):
        return defaut_
    return v if isinstance(v, type(defaut_)) else defaut_


def _conf_box():
    if C is not None:
        try:
            return C.lire_conf()
        except Exception:
            return {}
    return {}


def _texte_libre(v, maxi, champ):
    if v is None:
        return ""
    if not isinstance(v, str) or len(v) > maxi or re.search(r"[\x00-\x1f\x7f]", v):
        raise ErreurRegles("texte", champ)
    return v.strip()


def _ipv4(v, champ):
    try:
        if not isinstance(v, str) or not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", v):
            raise ValueError
        a = ipaddress.IPv4Address(v)
    except ValueError:
        raise ErreurRegles("ip", champ)
    if a.is_multicast or a.is_unspecified or a.is_loopback or a == ipaddress.IPv4Address("255.255.255.255"):
        raise ErreurRegles("ip", champ)
    return str(a)


def _reseau4(v, champ):
    try:
        if not isinstance(v, str) or not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?", v):
            raise ValueError
        n = ipaddress.IPv4Network(v, strict=False)
    except ValueError:
        raise ErreurRegles("reseau", champ)
    if n.prefixlen < 8 or n.is_multicast or n.is_loopback:
        raise ErreurRegles("reseau", champ)
    return str(n)


def _mac(v, champ):
    v = (v or "").strip().lower().replace("-", ":")
    if not RE_MAC.fullmatch(v) or int(v[:2], 16) & 1 or v == "00:00:00:00:00:00":
        raise ErreurRegles("mac", champ)
    return v


def ports_spec(s, champ):
    """« tcp/80 », « udp/1000-2000 », « tcpudp/53 », « icmp » -> [(proto, a, b)]."""
    if not isinstance(s, str):
        raise ErreurRegles("port", champ)
    s = s.strip().lower()
    if s == "icmp":
        return [("icmp", 0, 0)]
    proto, _, p = s.partition("/")
    m = RE_PORTS.fullmatch(p)
    if proto not in ("tcp", "udp", "tcpudp") or not m:
        raise ErreurRegles("port", champ)
    a, b = int(m.group(1)), int(m.group(2) or m.group(1))
    if not 1 <= a <= b <= 65535:
        raise ErreurRegles("port", champ)
    return [(x, a, b) for x in (("tcp", "udp") if proto == "tcpudp" else (proto,))]


def _iface(v):
    return v if isinstance(v, str) and RE_IFACE.fullmatch(v) else ""

# ------------------------------------------------------------------ contexte (zones, services, VPN)
def contexte(reseau=None, services=None, vpn=None, conf_box=None, decalage_min=None):
    """Tout ce que les autres briques fournissent, validé et réduit à des valeurs sûres.
    Fichiers d'autres briques : une entrée invalide est IGNORÉE (jamais d'élargissement)."""
    c = conf_box if conf_box is not None else _conf_box()
    r = reseau if reseau is not None else _json(RESEAU, {})
    mode = r.get("mode") if r.get("mode") in ("pont", "routeur") else "pont"
    ctx = {"mode": mode, "zones": {}, "wans": {}, "ignores": [], "matrice": {}}
    vpn_if = _iface(c.get("VPN_INTERFACE", "")) or VPN_INTERFACE_DEFAUT
    try:
        res_vpn = ipaddress.IPv4Network(c.get("RESEAU_VPN", "") or RESEAU_VPN_DEFAUT, strict=False)
    except ValueError:
        res_vpn = ipaddress.IPv4Network(RESEAU_VPN_DEFAUT)
    ctx["vpn_if"], ctx["reseau_vpn"] = vpn_if, res_vpn
    if mode == "routeur":
        for w in r.get("wan", []) if isinstance(r.get("wan"), list) else []:
            if not isinstance(w, dict) or not isinstance(w.get("id"), str) or not RE_ID.fullmatch(w["id"]):
                continue
            # interface réelle : « interface » (posée par la brique routeur : ppp*, VLAN…), sinon le port
            i = _iface(w.get("interface", "")) or _iface(w.get("port", ""))
            if i:
                ctx["wans"][w["id"]] = i
        for z in r.get("zones", []) if isinstance(r.get("zones"), list) else []:
            if not isinstance(z, dict) or not isinstance(z.get("id"), str) or not RE_ID.fullmatch(z["id"]) or z["id"] in RESERVES:
                ctx["ignores"].append("zone")
                continue
            i = _iface(z.get("interface", ""))
            if not i:
                port, vlan = _iface(z.get("port", "")), z.get("vlan")
                if port and vlan is None:
                    i = port
                elif port and isinstance(vlan, int) and not isinstance(vlan, bool) and 1 <= vlan <= 4094:
                    i = _iface(f"{port}.{vlan}")
            try:
                net = ipaddress.IPv4Interface(z.get("adresse", "")).network
            except ValueError:
                net = None
            if not i:
                ctx["ignores"].append(z["id"])
                continue
            ctx["zones"][z["id"]] = {"nom": str(z.get("nom", z["id"]))[:40], "src": f'iifname "{i}"', "dst": f'oifname "{i}"',
                                     "reseau": net, "internet": z.get("internet") is True, "interface": i,
                                     "adresse": str(ipaddress.IPv4Interface(z["adresse"]).ip) if net else ""}
        wans = sorted(set(ctx["wans"].values()))
        lst = ", ".join(f'"{w}"' for w in wans)
        ctx["internet"] = {"src": f"iifname {{ {lst} }}", "dst": f"oifname {{ {lst} }}"} if wans else None
    else:
        # pont : repères du pare-feu (meta mark) ; entrée = bits 4-7, sortie = bits 0-3
        ports = {"PORT_LAN": 2, "PORT_CAM": 3, "PORT_SRV": 4}
        par_port = {c.get(k): v for k, v in ports.items() if c.get(k)}
        zones = r.get("zones") if isinstance(r.get("zones"), list) else None
        if not zones:
            zones = [{"id": i, "nom": n, "port": c.get(k)} for i, n, k in
                     (("pc", "PC", "PORT_LAN"), ("cam", "Caméras", "PORT_CAM"), ("srv", "Serveurs", "PORT_SRV")) if c.get(k)]
        try:
            net = ipaddress.IPv4Network(c.get("BOX_RESEAU", ""), strict=False)
        except ValueError:
            net = None
        for z in zones:
            if not isinstance(z, dict) or not isinstance(z.get("id"), str) or not RE_ID.fullmatch(z["id"]) or z["id"] in RESERVES:
                ctx["ignores"].append("zone")
                continue
            n = par_port.get(z.get("port"))
            if not n:
                ctx["ignores"].append(z["id"])
                continue
            ctx["zones"][z["id"]] = {"nom": str(z.get("nom", z["id"]))[:40], "src": f"meta mark & 0xf0 == 0x{n}0",
                                     "dst": f"meta mark & 0x0f == 0x{n}", "reseau": net, "internet": True,
                                     "interface": z.get("port"), "adresse": ""}
        ctx["internet"] = {"src": "meta mark & 0xf0 == 0x10", "dst": "meta mark & 0x0f == 0x1"}
    # pseudo-zone VPN (trafic routé par la box, dans les deux modes)
    ctx["zones"]["vpn"] = {"nom": "VPN", "src": f'iifname "{vpn_if}"', "dst": f'oifname "{vpn_if}"', "reseau": res_vpn,
                           "internet": True, "interface": vpn_if, "adresse": ""}
    m = r.get("matrice")
    if isinstance(m, dict):
        for k, v in m.items():
            if isinstance(k, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,15}>[a-z][a-z0-9_]{0,15}", k):
                if v in ("autorise", "bloque") or (isinstance(v, list) and all(isinstance(x, str) and RE_SVC.fullmatch(x) for x in v)):
                    ctx["matrice"][k] = v
    # services nommés : communs, puis /etc/ianpf/services.json
    svc = {k: [t for s in v for t in ports_spec(s, k)] for k, v in SERVICES_COMMUNS.items()}
    sj = services if services is not None else _json(SERVICES, {})
    for k, v in sj.items():
        if not isinstance(k, str) or not RE_SVC.fullmatch(k) or not isinstance(v, list) or not v or len(v) > MAX["ports"]:
            ctx["ignores"].append("service")
            continue
        try:
            svc[k] = [t for s in v for t in ports_spec(s, k)]
        except ErreurRegles:
            ctx["ignores"].append("service")
    ctx["services"] = svc
    # utilisateurs VPN (brique VPN, docs/INTEGRATION-vpn.md § 3) :
    #   {utilisateur: {"ip": ["10.98.0.2", "10.98.0.3"], "groupes": ["compta"]}}   (une adresse par appareil)
    # « ip » en chaîne (ancien contrat, docs/REGLES.md § 3) reste accepté. Liste vide = compte sans appareil :
    # gardé (nommable dans une règle) mais ne vise personne. Une seule adresse invalide = compte ignoré.
    vj = vpn if vpn is not None else _json(VPN, {})
    ctx["vpn"] = {}
    for u, d in vj.items():
        try:
            if not isinstance(u, str) or not RE_VPN.fullmatch(u) or not isinstance(d, dict):
                raise ErreurRegles("vpn")
            ips = d.get("ip", [])
            ips = [ips] if isinstance(ips, str) else ips
            if not isinstance(ips, list) or len(ips) > 256 or not all(isinstance(x, str) for x in ips):
                raise ErreurRegles("vpn")
            ips = sorted({_ipv4(x, u) for x in ips}, key=lambda x: ipaddress.IPv4Address(x))
            if any(ipaddress.IPv4Address(x) not in res_vpn for x in ips):
                raise ErreurRegles("vpn")
            g = [x for x in d.get("groupes", []) if isinstance(x, str) and RE_VPN.fullmatch(x)] if isinstance(d.get("groupes"), list) else []
            ctx["vpn"][u] = {"ip": ips, "groupes": sorted(set(g))[:32]}
        except ErreurRegles:
            ctx["ignores"].append("vpn")
    if decalage_min is None:
        decalage_min = int(getattr(time.localtime(), "tm_gmtoff", 0) or 0) // 60
    ctx["decalage_min"] = decalage_min
    return ctx

# ------------------------------------------------------------------ validation (stricte)
def _id(v, champ):
    if not isinstance(v, str) or not RE_ID.fullmatch(v) or v in RESERVES:
        raise ErreurRegles("identifiant", champ)
    return v


def _booleen(v, champ):
    if not isinstance(v, bool):
        raise ErreurRegles("parametre", champ)
    return v


def _refs(liste, ctx, objets, champ, permis):
    """Références source/destination : « tout », « internet », « zone:<id> », « machine:<id> », « groupe:<id> »,
    « reseau:<id> », « vpn:<utilisateur> », « vpngroupe:<groupe> ». Un utilisateur VPN absent du fichier VPN
    est accepté (il ne correspond alors à rien : jamais d'élargissement)."""
    if not isinstance(liste, list) or not liste or len(liste) > MAX["refs"]:
        raise ErreurRegles("vide", champ)
    out = []
    for ref in liste:
        if not isinstance(ref, str) or len(ref) > 48:
            raise ErreurRegles("inconnu", champ)
        if ref in ("tout", "internet"):
            if ref not in permis:
                raise ErreurRegles("inconnu", champ)
            if ref == "internet" and not ctx.get("internet"):
                raise ErreurRegles("inconnu", f"{champ} internet")
        else:
            genre, _, nom = ref.partition(":")
            if genre not in permis:
                raise ErreurRegles("inconnu", champ)
            if genre == "zone":
                if nom not in ctx["zones"]:
                    raise ErreurRegles("inconnu", f"{champ} zone:{nom}" if RE_ID.fullmatch(nom) else champ)
            elif genre in ("machine", "groupe", "reseau"):
                if not RE_ID.fullmatch(nom) or nom not in objets[genre + ("s" if genre != "reseau" else "x")]:
                    raise ErreurRegles("inconnu", f"{champ} {ref}" if RE_ID.fullmatch(nom) else champ)
            elif genre in ("vpn", "vpngroupe"):
                if not RE_VPN.fullmatch(nom):
                    raise ErreurRegles("inconnu", champ)
            else:
                raise ErreurRegles("inconnu", champ)
        if ref not in out:
            out.append(ref)
    if "tout" in out and len(out) > 1:
        raise ErreurRegles("tout_seul", champ)
    return out


def valider(conf, ctx):
    """Renvoie une copie NORMALISÉE (seulement les champs connus). Lève ErreurRegles au premier défaut."""
    if not isinstance(conf, dict):
        raise ErreurRegles("parametre", "racine")
    out = defaut()
    p = conf.get("prochain", 1)
    if not isinstance(p, int) or isinstance(p, bool) or not 1 <= p <= 10**9:
        raise ErreurRegles("parametre", "prochain")
    out["prochain"] = p
    ob = conf.get("objets", {})
    if not isinstance(ob, dict) or set(ob) - set(TYPES_OBJETS):
        raise ErreurRegles("parametre", "objets")
    o = out["objets"]
    # machines
    ms = ob.get("machines", {})
    if not isinstance(ms, dict) or len(ms) > MAX["machines"]:
        raise ErreurRegles("trop", "machines")
    for k, v in ms.items():
        _id(k, f"machine {k}" if isinstance(k, str) and RE_ID.fullmatch(k) else "machine")
        if not isinstance(v, dict):
            raise ErreurRegles("parametre", f"machine {k}")
        ip = _ipv4(v["ip"], f"machine {k}") if v.get("ip") else ""
        mac = _mac(v["mac"], f"machine {k}") if v.get("mac") else ""
        if not ip and not mac:
            raise ErreurRegles("vide", f"machine {k}")
        o["machines"][k] = {"ip": ip, "mac": mac, "libelle": _texte_libre(v.get("libelle"), 60, f"machine {k}")}
    # réseaux
    rs = ob.get("reseaux", {})
    if not isinstance(rs, dict) or len(rs) > MAX["reseaux"]:
        raise ErreurRegles("trop", "reseaux")
    for k, v in rs.items():
        _id(k, "reseau")
        if not isinstance(v, dict):
            raise ErreurRegles("parametre", f"reseau {k}")
        o["reseaux"][k] = {"cidr": _reseau4(v.get("cidr", ""), f"reseau {k}"), "libelle": _texte_libre(v.get("libelle"), 60, f"reseau {k}")}
    # groupes de machines
    gs = ob.get("groupes", {})
    if not isinstance(gs, dict) or len(gs) > MAX["groupes"]:
        raise ErreurRegles("trop", "groupes")
    for k, v in gs.items():
        _id(k, "groupe")
        if not isinstance(v, dict) or not isinstance(v.get("membres"), list) or not v["membres"] or len(v["membres"]) > MAX["membres"]:
            raise ErreurRegles("vide", f"groupe {k}")
        mb = []
        for x in v["membres"]:
            if not isinstance(x, str) or x not in o["machines"]:
                raise ErreurRegles("inconnu", f"groupe {k}")
            if x not in mb:
                mb.append(x)
        o["groupes"][k] = {"membres": mb, "libelle": _texte_libre(v.get("libelle"), 60, f"groupe {k}")}
    # services
    ss = ob.get("services", {})
    if not isinstance(ss, dict) or len(ss) > MAX["services"]:
        raise ErreurRegles("trop", "services")
    for k, v in ss.items():
        if not isinstance(k, str) or not RE_SVC.fullmatch(k) or k == "tout":
            raise ErreurRegles("identifiant", "service")
        if k in ctx["services"]:
            raise ErreurRegles("double", f"service {k}")
        if not isinstance(v, dict) or not isinstance(v.get("ports"), list) or not v["ports"] or len(v["ports"]) > MAX["ports"]:
            raise ErreurRegles("vide", f"service {k}")
        lst = []
        for s in v["ports"]:
            ports_spec(s, f"service {k}")
            s = s.strip().lower()
            if s not in lst:
                lst.append(s)
        o["services"][k] = {"ports": lst, "libelle": _texte_libre(v.get("libelle"), 60, f"service {k}")}
    # plages horaires
    hs = ob.get("horaires", {})
    if not isinstance(hs, dict) or len(hs) > MAX["horaires"]:
        raise ErreurRegles("trop", "horaires")
    for k, v in hs.items():
        _id(k, "horaire")
        if not isinstance(v, dict):
            raise ErreurRegles("parametre", f"horaire {k}")
        j = v.get("jours")
        if not isinstance(j, list) or not j or any(x not in JOURS for x in j):
            raise ErreurRegles("jours", f"horaire {k}")
        d, f = v.get("debut"), v.get("fin")
        if not isinstance(d, str) or not isinstance(f, str) or not RE_HEURE.fullmatch(d) or not RE_HEURE.fullmatch(f) or d == f:
            raise ErreurRegles("heure", f"horaire {k}")
        o["horaires"][k] = {"jours": [x for x in JOURS if x in j], "debut": d, "fin": f,
                            "libelle": _texte_libre(v.get("libelle"), 60, f"horaire {k}")}
    # un même identifiant ne désigne qu'un seul objet (lisibilité des références)
    vus = {}
    for t in ("machines", "groupes", "reseaux"):
        for k in o[t]:
            if k in vus:
                raise ErreurRegles("double", k)
            vus[k] = t
    objets = {"machines": o["machines"], "groupes": o["groupes"], "reseaux": o["reseaux"]}
    noms_services = set(ctx["services"]) | set(o["services"])
    # règles
    rg = conf.get("regles", [])
    if not isinstance(rg, list) or len(rg) > MAX["regles"]:
        raise ErreurRegles("trop", "regles")
    ids = set()
    for i, r in enumerate(rg, 1):
        if not isinstance(r, dict):
            raise ErreurRegles("parametre", f"regle {i}")
        rid = _id(r.get("id"), f"regle {i}")
        if rid in ids:
            raise ErreurRegles("double", rid)
        ids.add(rid)
        n = {"id": rid, "nom": _texte_libre(r.get("nom"), 80, rid), "actif": _booleen(r.get("actif", True), rid),
             "source": _refs(r.get("source"), ctx, objets, f"{rid} source",
                             ("tout", "internet", "zone", "machine", "groupe", "reseau", "vpn", "vpngroupe")),
             "destination": _refs(r.get("destination"), ctx, objets, f"{rid} destination",
                                  ("tout", "internet", "zone", "machine", "groupe", "reseau", "vpn", "vpngroupe"))}
        sv = r.get("service")
        if not isinstance(sv, list) or not sv or len(sv) > MAX["refs"]:
            raise ErreurRegles("vide", f"{rid} service")
        lst = []
        for s in sv:
            if not isinstance(s, str) or (s != "tout" and s not in noms_services):
                raise ErreurRegles("inconnu", f"{rid} service")
            if s not in lst:
                lst.append(s)
        if "tout" in lst and len(lst) > 1:
            raise ErreurRegles("tout_seul", f"{rid} service")
        n["service"] = lst
        h = r.get("horaire")
        if h is not None and (not isinstance(h, str) or h not in o["horaires"]):
            raise ErreurRegles("inconnu", f"{rid} horaire")
        n["horaire"] = h
        if r.get("action") not in ACTIONS:
            raise ErreurRegles("action", rid)
        n["action"] = r["action"]
        n["journaliser"] = _booleen(r.get("journaliser", False), rid)
        n["commentaire"] = _texte_libre(r.get("commentaire"), 300, rid)
        # adresse matérielle seule : seulement en source (le paquet sortant n'a pas encore la sienne)
        for ref in n["destination"]:
            g, _, nom = ref.partition(":")
            membres = [nom] if g == "machine" else (o["groupes"][nom]["membres"] if g == "groupe" else [])
            if any(not o["machines"][m]["ip"] for m in membres):
                raise ErreurRegles("mac_destination", rid)
        out["regles"].append(n)
    # redirections de ports (NAT)
    nt = conf.get("nat", [])
    if not isinstance(nt, list) or len(nt) > MAX["nat"]:
        raise ErreurRegles("trop", "nat")
    for i, r in enumerate(nt, 1):
        if not isinstance(r, dict):
            raise ErreurRegles("parametre", f"nat {i}")
        rid = _id(r.get("id"), f"nat {i}")
        if rid in ids:
            raise ErreurRegles("double", rid)
        ids.add(rid)
        actif = _booleen(r.get("actif", True), rid)
        if actif and ctx["mode"] != "routeur":
            raise ErreurRegles("nat_pont", rid)
        wan = r.get("wan")
        if not isinstance(wan, str) or not RE_ID.fullmatch(wan) or (actif and wan not in ctx["wans"]):
            raise ErreurRegles("wan", rid)
        if r.get("proto") not in ("tcp", "udp", "tcpudp"):
            raise ErreurRegles("proto", rid)
        m = RE_PORTS.fullmatch(str(r.get("port_ext", "")))
        if not m:
            raise ErreurRegles("port", rid)
        a, b = int(m.group(1)), int(m.group(2) or m.group(1))
        if not 1 <= a <= b <= 65535 or b - a > 1000:
            raise ErreurRegles("port", rid)
        if any(a <= x <= b for x in PORTS_BOX):
            raise ErreurRegles("port_box", rid)
        pi = str(r.get("port_int", "") or "")
        if pi:
            if a != b or not re.fullmatch(r"\d{1,5}", pi) or not 1 <= int(pi) <= 65535:
                raise ErreurRegles("port", rid)
        ip = _ipv4(r.get("ip_int", ""), rid)
        if actif:
            zs = [z for z in ctx["zones"].values() if z["reseau"] and ipaddress.IPv4Address(ip) in z["reseau"]]
            if not zs or any(z["adresse"] == ip for z in zs) or zs[0]["reseau"].network_address == ipaddress.IPv4Address(ip) \
                    or zs[0]["reseau"].broadcast_address == ipaddress.IPv4Address(ip):
                raise ErreurRegles("nat_ip", rid)
        src = _refs(r.get("source_autorisee", ["tout"]), ctx, objets, f"{rid} source", ("tout", "machine", "groupe", "reseau"))
        for ref in src:   # une redirection filtre par adresse IP seulement
            g, _, nom = ref.partition(":")
            membres = [nom] if g == "machine" else (o["groupes"][nom]["membres"] if g == "groupe" else [])
            if any(not o["machines"][x]["ip"] for x in membres):
                raise ErreurRegles("mac_destination", rid)
        out["nat"].append({"id": rid, "nom": _texte_libre(r.get("nom"), 80, rid), "actif": actif, "wan": wan,
                           "proto": r["proto"], "port_ext": f"{a}" if a == b else f"{a}-{b}", "ip_int": ip,
                           "port_int": pi, "source_autorisee": src, "commentaire": _texte_libre(r.get("commentaire"), 300, rid)})
    numeros = [int(x[1:]) for x in ids if re.fullmatch(r"[rn]\d{1,9}", x)]
    out["prochain"] = max([out["prochain"]] + [x + 1 for x in numeros])
    return out


def references(conf):
    """Ensemble des références utilisées (pour refuser la suppression d'un objet utilisé)."""
    u = set()
    for r in conf.get("regles", []):
        u.update(r["source"]); u.update(r["destination"])
        u.update("service:" + s for s in r["service"])
        if r.get("horaire"):
            u.add("horaire:" + r["horaire"])
    for r in conf.get("nat", []):
        u.update(r["source_autorisee"])
    for g in conf["objets"]["groupes"].values():
        u.update("machine:" + m for m in g["membres"])
    return u

# ------------------------------------------------------------------ compilation
def _ens(valeurs):
    return "{ " + ", ".join(valeurs) + " }"


def _ips(nets):
    return [str(n.network_address) if n.prefixlen == 32 else str(n) for n in ipaddress.collapse_addresses(nets)]


def termes(refs, sens, conf, ctx, bloquer=False):
    """Alternatives (OU) d'une source ou d'une destination : liste de fragments nft.
    [""] = tout ; [] = ne correspond à rien (ex. groupe VPN vide) -> la règle ne produit aucune ligne."""
    if refs == ["tout"]:
        return [""]
    o = conf["objets"]
    a = "saddr" if sens == "src" else "daddr"
    ips, macs, vpn_ips, frags = [], set(), [], []
    for ref in refs:
        if ref == "internet":
            frags.append(ctx["internet"][sens])
            continue
        g, _, nom = ref.partition(":")
        if g == "zone":
            frags.append(ctx["zones"][nom][sens])
        elif g in ("machine", "groupe"):
            for m in ([nom] if g == "machine" else o["groupes"][nom]["membres"]):
                mm = o["machines"][m]
                if mm["ip"] and mm["mac"] and bloquer:
                    # audit filtrage M2 : pour BLOQUER, l'adresse OU la carte (IPv6, autre IPv4 : toujours bloquée)
                    e = "saddr" if sens == "src" else "daddr"
                    frags.append(f"ip {e} {mm['ip']}")
                    frags.append(f"ether {e} {mm['mac']}")
                elif mm["ip"] and mm["mac"] and sens == "src":
                    frags.append(f"ip saddr {mm['ip']} ether saddr {mm['mac']}")   # adresse ET carte : anti-usurpation
                elif mm["ip"]:
                    ips.append(ipaddress.IPv4Network(mm["ip"]))
                elif sens == "src" or bloquer:
                    macs.add(mm["mac"])
        elif g == "reseau":
            ips.append(ipaddress.IPv4Network(o["reseaux"][nom]["cidr"]))
        elif g == "vpn":
            u = ctx["vpn"].get(nom)
            if u:
                vpn_ips.extend(ipaddress.IPv4Network(x) for x in u["ip"])
        elif g == "vpngroupe":
            vpn_ips.extend(ipaddress.IPv4Network(x) for u in ctx["vpn"].values() if nom in u["groupes"] for x in u["ip"])
    if ips:
        frags.append(f"ip {a} {_ens(_ips(ips))}")
    if macs:
        frags.append(f"ether {'saddr' if sens == 'src' else 'daddr'} {_ens(sorted(macs))}")
    if vpn_ips:
        frags.append(f"{ctx['zones']['vpn'][sens]} ip {a} {_ens(_ips(vpn_ips))}")
    return frags


def _fusion(iv):
    m = []
    for a, b in sorted(iv):
        if m and a <= m[-1][1] + 1:
            m[-1] = (m[-1][0], max(b, m[-1][1]))
        else:
            m.append((a, b))
    return [str(a) if a == b else f"{a}-{b}" for a, b in m]


def specs_service(noms, conf, ctx):
    out = []
    for n in noms:
        if n in conf["objets"]["services"]:
            out.extend(t for s in conf["objets"]["services"][n]["ports"] for t in ports_spec(s, n))
        else:
            out.extend(ctx["services"][n])
    return out


def termes_service(noms, conf, ctx):
    """[(proto, fragment)] ; [(None, "")] = tout service."""
    if noms == ["tout"]:
        return [(None, "")]
    tcp, udp, icmp = [], [], False
    for proto, a, b in specs_service(noms, conf, ctx):
        if proto == "tcp":
            tcp.append((a, b))
        elif proto == "udp":
            udp.append((a, b))
        else:
            icmp = True
    out = []
    if tcp:
        out.append(("tcp", f"tcp dport {_ens(_fusion(tcp))}"))
    if udp:
        out.append(("udp", f"udp dport {_ens(_fusion(udp))}"))
    if icmp:
        out.append(("icmp", "meta l4proto { icmp, ipv6-icmp }"))
    return out


def _hms(s):
    return f"{s // 3600:02d}:{s // 60 % 60:02d}:{s % 60:02d}"


def segments_utc(h, decalage_min):
    """Plage locale -> [(jours UTC (indices lun=0), début s, fin s incluse)], déjà fusionnés par heures."""
    d = int(h["debut"][:2]) * 60 + int(h["debut"][3:])
    f = int(h["fin"][:2]) * 60 + int(h["fin"][3:])
    # chaque morceau (jour local, début, fin exclue, en minutes) passe en UTC puis est découpé à minuit UTC
    seg = []
    for j in (JOURS.index(x) for x in h["jours"]):
        morceaux = [(j, d, f)] if d < f else [(j, d, 1440)] + ([((j + 1) % 7, 0, f)] if f > 0 else [])
        for jj, a, b in morceaux:
            a_abs, b_abs = jj * 1440 + a - decalage_min, jj * 1440 + b - decalage_min
            while a_abs < b_abs:
                jour, debut = a_abs // 1440, a_abs % 1440
                fin = min(b_abs - jour * 1440, 1440)
                seg.append((jour % 7, debut, fin))
                a_abs = jour * 1440 + fin
    fusion = {}   # morceaux contigus d'un même jour UTC réunis (ex. sam 21-23 h + sam 23-24 h)
    for jour, a, b in sorted(seg):
        l = fusion.setdefault(jour, [])
        if l and a <= l[-1][1]:
            l[-1] = (l[-1][0], max(b, l[-1][1]))
        else:
            l.append((a, b))
    par_heures = {}
    for jour, l in fusion.items():
        for a, b in l:
            par_heures.setdefault((a, b), set()).add(jour)
    return [(sorted(js), a * 60, b * 60 - 1) for (a, b), js in sorted(par_heures.items())]


def termes_horaire(nom, conf, ctx):
    if not nom:
        return [""]
    out = []
    for jours, a, b in segments_utc(conf["objets"]["horaires"][nom], ctx["decalage_min"]):
        t = ""
        if len(jours) < 7:
            t = "meta day " + _ens(f'"{JOURS_NFT[j]}"' for j in jours) + " "
        if not (a == 0 and b == 86399):
            t += f'meta hour "{_hms(a)}"-"{_hms(b)}"'
        out.append(t.strip())
    return out


def lignes_regle(r, conf, ctx):
    if not r["actif"]:
        return []
    bl = r["action"] in ("bloquer", "refuser")
    src, dst = termes(r["source"], "src", conf, ctx, bl), termes(r["destination"], "dst", conf, ctx, bl)
    svc, hor = termes_service(r["service"], conf, ctx), termes_horaire(r["horaire"], conf, ctx)
    out = []
    lettre = LETTRE[r["action"]]
    for s in src:
        for d in dst:
            for proto, sv in svc:
                # « refuser » sans service précis : TCP remis à zéro, le reste refusé par ICMP
                variantes = [(proto, sv)] if not (r["action"] == "refuser" and proto is None) else [("tcp", "meta l4proto tcp"), (None, "")]
                for pr, svv in variantes:
                    for h in hor:
                        m = " ".join(x for x in (s, d, svv, h, "ct state new") if x)
                        if r["action"] == "autoriser":
                            verdict = "accept"
                        elif r["action"] == "bloquer":
                            verdict = "drop"
                        else:
                            verdict = "reject with tcp reset" if pr == "tcp" else "reject with icmpx type admin-prohibited"
                        if r["journaliser"]:
                            out.append(f'{m} limit rate 5/second log prefix "{PREFIXE_LOG} {r["id"]} {lettre} " group 46')
                        out.append(f'{m} counter name "rg_{r["id"]}" {verdict}')
    if len(out) > MAX["lignes_regle"]:
        raise ErreurRegles("trop_complexe", r["id"])
    return out


def compiler(conf, ctx):
    """conf DÉJÀ validée par valider(). Renvoie le texte nft complet (une transaction)."""
    L = ["# IA-N Pare-feu — règles de l'administrateur : fichier GÉNÉRÉ par ianpf_regles.py (ne pas modifier)",
         f"# mode {ctx['mode']}, décalage horaire {ctx['decalage_min']} min (plages converties en UTC ; charger avec TZ=UTC)",
         f"add table {TABLE}", f"add chain {TABLE} {CHAINE}", f"flush chain {TABLE} {CHAINE}"]
    for r in conf["regles"]:
        L.append(f"add counter {TABLE} rg_{r['id']}")
    corps = []
    nat_lignes = []
    nats = [n for n in conf["nat"] if n["actif"] and ctx["mode"] == "routeur"]
    for n in nats:
        wan = ctx["wans"][n["wan"]]
        src = termes(n["source_autorisee"], "src", conf, ctx)
        a, _, b = n["port_ext"].partition("-")
        pext = n["port_ext"]
        pint = n["port_int"] or (a if not b else "")
        vers = f"{n['ip_int']}:{pint}" if pint else n["ip_int"]
        for proto in (("tcp", "udp") if n["proto"] == "tcpudp" else (n["proto"],)):
            for s in src:
                m = " ".join(x for x in (f'iifname "{wan}"', s) if x)
                nat_lignes.append(f'{m} {proto} dport {pext} counter name "nat_{n["id"]}" dnat ip to {vers}')
                # transit vers la machine : permis seulement pour un flux réellement redirigé
                pdst = pint or pext
                corps.append(f"{m} ip daddr {n['ip_int']} {proto} dport {pdst} ct status dnat ct state new counter accept")
    for r in conf["regles"]:
        corps.extend(lignes_regle(r, conf, ctx))
    if len(corps) > MAX["lignes"]:
        raise ErreurRegles("trop_complexe", "total")
    L.extend(f"add rule {TABLE} {CHAINE} {x}" for x in corps)
    # table NAT propre à cette brique : remplacée d'un bloc (supprimée s'il n'y a rien)
    L += [f"table {TABLE_NAT}", f"delete table {TABLE_NAT}"]
    if nat_lignes:
        L.append(f"table {TABLE_NAT} {{")
        for n in nats:
            L.append(f"  counter nat_{n['id']} {{ }}")
        L.append("  chain redirections {")   # « dnat » est un mot réservé de nft : refusé à la lecture
        L.append("    type nat hook prerouting priority dstnat - 5; policy accept;")
        L.extend("    " + x for x in nat_lignes)
        L += ["  }", "}"]
    return "\n".join(L) + "\n"

# ------------------------------------------------------------------ simulation
def _dans_horaire(h, jour, minute):
    d = int(h["debut"][:2]) * 60 + int(h["debut"][3:])
    f = int(h["fin"][:2]) * 60 + int(h["fin"][3:])
    j = JOURS[jour]
    veille = JOURS[(jour - 1) % 7]
    if d < f:
        return j in h["jours"] and d <= minute < f
    return (j in h["jours"] and minute >= d) or (veille in h["jours"] and minute < f)


def _zone_de_ip(ip, ctx):
    if ip is None:
        return None
    if ip in ctx["zones"]["vpn"]["reseau"]:
        return "vpn"
    if ctx["mode"] != "routeur":
        return None   # pont : toutes les zones partagent le même réseau, la zone doit être choisie
    for zid, z in ctx["zones"].items():
        if zid != "vpn" and z["reseau"] and ip in z["reseau"]:
            return zid
    return "internet" if ctx["mode"] == "routeur" else None


def _correspond(refs, sens, flux, conf, ctx):
    if refs == ["tout"]:
        return True
    o = conf["objets"]
    ip, zone, mac = flux[sens + "_ip"], flux[sens + "_zone"], flux.get(sens + "_mac")
    for ref in refs:
        if ref == "internet":
            if zone == "internet":
                return True
            continue
        g, _, nom = ref.partition(":")
        if g == "zone" and zone == nom:
            return True
        if g in ("machine", "groupe"):
            for m in ([nom] if g == "machine" else o["groupes"][nom]["membres"]):
                mm = o["machines"][m]
                ok_ip = not mm["ip"] or (ip is not None and ip == ipaddress.IPv4Address(mm["ip"]))
                # adresse matérielle non saisie : on suppose la vraie machine (sauf machine sans IP)
                ok_mac = not mm["mac"] or sens != "src" or (mac == mm["mac"]) or (mac is None and bool(mm["ip"]))
                if mm["ip"] and mm["mac"] and sens == "src" and ok_ip and ok_mac:
                    return True
                if mm["ip"] and not (mm["mac"] and sens == "src") and ok_ip:
                    return True
                if not mm["ip"] and sens == "src" and ok_mac:
                    return True
        if g == "reseau" and ip is not None and ip in ipaddress.IPv4Network(o["reseaux"][nom]["cidr"]):
            return True
        if g in ("vpn", "vpngroupe") and zone == "vpn" and ip is not None:
            us = [ctx["vpn"].get(nom)] if g == "vpn" else [u for u in ctx["vpn"].values() if nom in u["groupes"]]
            if any(u and ip in [ipaddress.IPv4Address(x) for x in u["ip"]] for u in us):
                return True
    return False


def _service_ok(specs, proto, port):
    for p, a, b in specs:
        if p == "icmp" and proto == "icmp":
            return True
        if p == proto and port is not None and a <= port <= b:
            return True
    return False


def lire_flux(f, ctx):
    """Flux saisi dans l'interface -> valeurs validées. Champs : src_zone, src_ip, src_mac, dst_zone, dst_ip,
    proto (tcp|udp|icmp), port, jour (lun..dim), heure (HH:MM). Zone vide = déduite de l'adresse (mode routeur)."""
    if not isinstance(f, dict):
        raise ErreurRegles("parametre", "flux")
    out = {}
    for s in ("src", "dst"):
        ip = f.get(s + "_ip") or ""
        out[s + "_ip"] = ipaddress.IPv4Address(_ipv4(ip, s)) if ip else None
        z = f.get(s + "_zone") or ""
        if z and z != "internet" and z not in ctx["zones"]:
            raise ErreurRegles("inconnu", f"{s} zone")
        if z == "internet" and not ctx.get("internet"):
            raise ErreurRegles("inconnu", f"{s} zone")
        out[s + "_zone"] = z or _zone_de_ip(out[s + "_ip"], ctx)
        if not out[s + "_zone"] and s == "dst" and out["dst_ip"] is None and ctx["mode"] == "routeur":
            out["dst_zone"] = "internet"   # adresse publique de la box (redirection de port)
        if not out[s + "_zone"]:
            raise ErreurRegles("zone_requise", s)
        out[s + "_mac"] = _mac(f[s + "_mac"], s) if f.get(s + "_mac") else None
    if f.get("proto") not in ("tcp", "udp", "icmp"):
        raise ErreurRegles("proto", "flux")
    out["proto"] = f["proto"]
    port = f.get("port")
    if out["proto"] != "icmp":
        try:
            port = int(port)
        except (TypeError, ValueError):
            raise ErreurRegles("port", "flux")
        if not 1 <= port <= 65535:
            raise ErreurRegles("port", "flux")
    out["port"] = port if out["proto"] != "icmp" else None
    lt = time.localtime()
    j = f.get("jour") or JOURS[lt.tm_wday]
    h = f.get("heure") or f"{lt.tm_hour:02d}:{lt.tm_min:02d}"
    if j not in JOURS or not isinstance(h, str) or not RE_HEURE.fullmatch(h):
        raise ErreurRegles("heure", "flux")
    out["jour"], out["minute"] = JOURS.index(j), int(h[:2]) * 60 + int(h[3:])
    return out


def ipv4_seulement(r, conf, ctx):
    """audit FIL-5 : en mode pont, une règle qui BLOQUE (ou refuse) par objet « réseau » ou par machine connue par sa
    seule adresse IP ne produit qu'un terme IPv4 : le même trafic passe en IPv6. Vrai = l'interface et le simulateur
    préviennent (« préférer une zone, ou saisir la carte réseau de la machine »)."""
    if ctx.get("mode") == "routeur" or r.get("action") not in ("bloquer", "refuser"):
        return False
    o = conf["objets"]
    for ref in list(r.get("source", [])) + list(r.get("destination", [])):
        g, _, nom = ref.partition(":")
        if g == "reseau":
            return True
        membres = [nom] if g == "machine" else (o["groupes"].get(nom, {}).get("membres", []) if g == "groupe" else [])
        if any(o["machines"].get(m, {}).get("ip") and not o["machines"].get(m, {}).get("mac") for m in membres):
            return True
    return False


def simuler(conf, ctx, flux_brut):
    """Première règle active qui correspond (même ordre que nft), sinon la matrice des zones."""
    fl = lire_flux(flux_brut, ctx)
    etapes = []
    # redirection de port (avant les règles, comme le prerouting)
    if ctx["mode"] == "routeur" and fl["src_zone"] == "internet" and fl["proto"] in ("tcp", "udp"):
        for n in conf["nat"]:
            a, _, b = n["port_ext"].partition("-")
            protos = ("tcp", "udp") if n["proto"] == "tcpudp" else (n["proto"],)
            if n["actif"] and fl["proto"] in protos and int(a) <= fl["port"] <= int(b or a) \
                    and (fl["dst_ip"] is None or fl["dst_zone"] == "internet") \
                    and _correspond(n["source_autorisee"], "src", fl, conf, ctx):
                # la ligne de transit « ct status dnat » est en tête de regles_admin : acceptée avant les règles
                nouveau_port = int(n["port_int"]) if n["port_int"] else fl["port"]
                return {"decision": "autoriser", "par": "nat", "id": n["id"], "nom": n["nom"],
                        "vers": f"{n['ip_int']}:{nouveau_port}", "etapes": etapes}
    for i, r in enumerate(conf["regles"], 1):
        if not r["actif"]:
            continue
        if not _correspond(r["source"], "src", fl, conf, ctx):
            continue
        if not _correspond(r["destination"], "dst", fl, conf, ctx):
            continue
        if r["service"] != ["tout"] and not _service_ok(specs_service(r["service"], conf, ctx), fl["proto"], fl["port"]):
            continue
        if r["horaire"] and not _dans_horaire(conf["objets"]["horaires"][r["horaire"]], fl["jour"], fl["minute"]):
            etapes.append({"id": r["id"], "hors_horaire": True})
            continue
        res = {"decision": r["action"], "par": "regle", "id": r["id"], "rang": i, "nom": r["nom"],
               "journalise": r["journaliser"], "etapes": etapes}
        if ipv4_seulement(r, conf, ctx):
            res["avertissement"] = "ipv4_seulement"
        return res
    # règle implicite de fin : matrice des zones
    zs, zd = fl["src_zone"], fl["dst_zone"]
    cle = f"{zs}>{zd}"
    v = ctx["matrice"].get(cle)
    if v == "autorise":
        dec = "autoriser"
    elif v == "bloque":
        dec = "bloquer"
    elif isinstance(v, list):
        specs = [t for n in v if n in ctx["services"] for t in ctx["services"][n]]
        dec = "autoriser" if _service_ok(specs, fl["proto"], fl["port"]) else "bloquer"
    elif ctx["mode"] != "routeur":
        dec = "pont"          # pont : décidé par les zones strictes du pare-feu (non décrites ici)
    elif zs == zd:
        dec = "autoriser"     # même zone : la box n'est pas traversée
    elif zd == "internet":
        dec = "autoriser" if ctx["zones"].get(zs, {}).get("internet") else "bloquer"
    else:
        dec = "bloquer"       # contrat avec la brique routeur : inter-zones non décrit = bloqué
    return {"decision": dec, "par": "matrice", "cle": cle, "valeur": v, "etapes": etapes}

# ------------------------------------------------------------------ modifications (une à la fois)
def _deplacer(lst, i, position):
    x = lst.pop(i)
    position = max(0, min(len(lst), position))
    lst.insert(position, x)


def changer(conf, ch, ctx):
    """Applique UNE modification demandée par l'interface, puis valide tout. ch = {
    "objet": regle|nat|machines|groupes|reseaux|services|horaires, "op": enregistrer|supprimer|deplacer|basculer,
    "id": <id ou "" pour une nouvelle règle>, "valeur": {...}, "position": n (0 = en haut)}"""
    if not isinstance(ch, dict):
        raise ErreurRegles("parametre", "changement")
    c = copy.deepcopy(conf)
    obj, op, ident = ch.get("objet"), ch.get("op"), ch.get("id", "")
    if not isinstance(ident, str) or (ident and not (RE_ID.fullmatch(ident) or RE_SVC.fullmatch(ident))):
        raise ErreurRegles("identifiant", "id")
    pos = ch.get("position")
    if pos is not None and (not isinstance(pos, int) or isinstance(pos, bool) or not 0 <= pos <= 10000):
        raise ErreurRegles("position", "position")
    if obj in ("regle", "nat"):
        lst = c["regles"] if obj == "regle" else c["nat"]
        idx = next((i for i, r in enumerate(lst) if r["id"] == ident), None) if ident else None
        if ident and idx is None:
            raise ErreurRegles("introuvable", ident)
        if op == "enregistrer":
            v = ch.get("valeur")
            if not isinstance(v, dict):
                raise ErreurRegles("parametre", "valeur")
            v = dict(v)
            if idx is None:
                v["id"] = f"{'r' if obj == 'regle' else 'n'}{c['prochain']}"
                c["prochain"] += 1
                lst.insert(len(lst) if pos is None else min(pos, len(lst)), v)
            else:
                v["id"] = ident
                lst[idx] = v
                if pos is not None:
                    _deplacer(lst, idx, pos)
        elif op == "supprimer" and idx is not None:
            lst.pop(idx)
        elif op == "deplacer" and idx is not None and pos is not None:
            _deplacer(lst, idx, pos)
        elif op == "basculer" and idx is not None:
            lst[idx]["actif"] = not lst[idx]["actif"]
        else:
            raise ErreurRegles("parametre", "op")
    elif obj in TYPES_OBJETS:
        d = c["objets"][obj]
        genre = {"machines": "machine", "groupes": "groupe", "reseaux": "reseau", "services": "service", "horaires": "horaire"}[obj]
        if not ident:
            raise ErreurRegles("identifiant", genre)
        if op == "enregistrer":
            v = ch.get("valeur")
            if not isinstance(v, dict):
                raise ErreurRegles("parametre", "valeur")
            ancien = ch.get("ancien_id", "")
            if ancien and ancien != ident:   # renommage : refusé si l'ancien nom est utilisé
                if ancien not in d:
                    raise ErreurRegles("introuvable", ancien if RE_SVC.fullmatch(str(ancien)) else "")
                if f"{genre}:{ancien}" in references(c):
                    raise ErreurRegles("utilise", ancien)
                d.pop(ancien)
            elif not ancien and ident in d:
                raise ErreurRegles("double", ident)
            d[ident] = v
        elif op == "supprimer":
            if ident not in d:
                raise ErreurRegles("introuvable", ident)
            if f"{genre}:{ident}" in references(c):
                raise ErreurRegles("utilise", ident)
            d.pop(ident)
        else:
            raise ErreurRegles("parametre", "op")
    else:
        raise ErreurRegles("parametre", "objet")
    return valider(c, ctx)


def empreinte(conf):
    return hashlib.sha256(json.dumps(conf, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()

# ------------------------------------------------------------------ chargement, retour arrière (root)
class Verrou:
    def __enter__(self):
        os.makedirs(DOSSIER, mode=0o700, exist_ok=True)
        self.f = open(os.path.join(DOSSIER, ".verrou"), "a")
        if fcntl:
            fin = time.monotonic() + 20
            while True:
                try:
                    fcntl.flock(self.f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError:
                    if time.monotonic() > fin:
                        self.f.close()
                        raise ErreurRegles("occupe")
                    time.sleep(0.2)
        return self

    def __exit__(self, *a):
        if fcntl:
            fcntl.flock(self.f, fcntl.LOCK_UN)
        self.f.close()


def _ecrire(chemin, texte, mode=0o600, groupe=None):
    tmp = chemin + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        if hasattr(os, "fchown") and hasattr(os, "geteuid") and os.geteuid() == 0:
            gid = 0
            if groupe:
                try:
                    import grp
                    gid = grp.getgrnam(groupe).gr_gid
                except (ImportError, KeyError):
                    gid = 0
            os.fchown(f.fileno(), 0, gid)
        if hasattr(os, "fchmod"):
            os.fchmod(f.fileno(), mode)
        f.write(texte)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, chemin)


def _lire(chemin):
    try:
        with open(chemin, encoding="utf-8") as f:
            return f.read()
    except OSError:
        return None


def _evenement(gravite, cle, **p):
    if C is not None:
        try:
            C.evenement(gravite, "regles", "box", cle, auteur=p.pop("auteur", "box"), **p)
        except Exception:
            pass


def _nft(args, delai=30):
    cmd = ["nft", *args]
    if C is not None:
        cmd = C.dans_netns(cmd)
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "TZ": "UTC", "LANG": "C"}
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=delai, env=env)
    except (OSError, subprocess.TimeoutExpired) as e:
        return subprocess.CompletedProcess(cmd, 1, "", str(e))


def charger_nft(texte, verifier_seulement=False):
    """Vérifie (nft -c) puis charge le fichier d'un bloc. Renvoie (ok, message d'erreur court)."""
    os.makedirs(DOSSIER, mode=0o700, exist_ok=True)
    p = os.path.join(DOSSIER, "en-cours.nft")
    _ecrire(p, texte)
    r = _nft(["-c", "-f", p])
    if r.returncode != 0:
        return False, (r.stderr or r.stdout).strip().replace("\n", " ")[:300]
    if verifier_seulement:
        return True, ""
    r = _nft(["-f", p])
    return r.returncode == 0, (r.stderr or r.stdout).strip().replace("\n", " ")[:300]


def lire_conf():
    """regles.json validé (défaut si absent). Lève ErreurRegles s'il est invalide."""
    t = _lire(REGLES)
    if t is None:
        return defaut()
    try:
        v = json.loads(t)
    except ValueError:
        raise ErreurRegles("parametre", "regles.json")
    return valider(v, contexte())


def lire_attente():
    a = _json(ATTENTE, {})
    return a if isinstance(a.get("jeton"), str) and RE_JETON.fullmatch(a["jeton"]) and isinstance(a.get("echeance"), (int, float)) else None


def _lancer_surveillance(jeton):
    moi = os.path.abspath(__file__)
    # chemins surchargés (banc) transmis au surveillant ; valeurs au motif strict
    env = [f"--setenv={k}={v}" for k, v in os.environ.items()
           if k in ("IANPF_REGLES", "IANPF_REGLES_DIR", "IANPF_RESEAU", "IANPF_SERVICES", "IANPF_VPN_UTILISATEURS", "IANPF_NOMS", "IANPF_CONF")
           and re.fullmatch(r"/[A-Za-z0-9_./-]{1,200}", v)]
    try:
        r = subprocess.run(["systemd-run", "--quiet", "--collect", f"--unit=ianpf-regles-retour-{jeton[:8]}", *env,
                            "--description=IA-N : retour arrière des règles sans confirmation",
                            "/usr/bin/python3", "-I", moi, "--surveiller", jeton], capture_output=True, timeout=20)
        if r.returncode == 0:
            return
    except (OSError, subprocess.TimeoutExpired):
        pass
    subprocess.Popen([sys.executable, "-I", moi, "--surveiller", jeton], stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)


def appliquer(nouvelle, auteur="administrateur", delai=DELAI_RETOUR, ctx=None):
    """Valide, compile, charge, garde l'ancien jeu et arme le retour arrière automatique."""
    with Verrou():
        ctx = ctx or contexte()
        conf = valider(nouvelle, ctx)
        texte = compiler(conf, ctx)
        ok, err = charger_nft(texte, verifier_seulement=True)
        if not ok:
            raise ErreurRegles("nft", re.sub(r"[^A-Za-z0-9_:./ -]", " ", err)[:80])
        if lire_attente():   # cette demande vient de l'interface : elle est joignable, le jeu en attente est gardé
            os.remove(ATTENTE)
        ancien_json = _lire(REGLES)
        ancien_nft = _lire(ACTIF_NFT) or compiler(defaut(), ctx)
        _ecrire(PRECEDENT_NFT, ancien_nft)
        _ecrire(PRECEDENT_JSON, json.dumps({"existe": ancien_json is not None, "texte": ancien_json or ""}, ensure_ascii=False))
        ok, err = charger_nft(texte)
        if not ok:
            raise ErreurRegles("nft", re.sub(r"[^A-Za-z0-9_:./ -]", " ", err)[:80])
        _ecrire(REGLES, json.dumps(conf, ensure_ascii=False, indent=1) + "\n", 0o640, GROUPE_UI)
        _ecrire(ACTIF_NFT, texte)
        jeton = secrets.token_hex(8)
        echeance = time.time() + delai
        _ecrire(ATTENTE, json.dumps({"jeton": jeton, "echeance": echeance, "auteur": auteur}))
    _lancer_surveillance(jeton)
    _evenement("info", "rg.msg.applique", auteur=auteur, n=str(len(conf["regles"])), nat=str(len(conf["nat"])))
    return {"jeton": jeton, "echeance": echeance, "conf": conf}


def confirmer(jeton):
    if not isinstance(jeton, str) or not RE_JETON.fullmatch(jeton):
        return False
    with Verrou():
        a = lire_attente()
        if not a or not hmac.compare_digest(a["jeton"], jeton):
            return False
        os.remove(ATTENTE)
    _evenement("info", "rg.msg.garde", auteur="administrateur")
    return True


def retour_arriere(motif="delai"):
    with Verrou():
        t = _lire(PRECEDENT_NFT)
        if t is None:
            return False
        ok, err = charger_nft(t)
        if not ok:
            _evenement("critique", "rg.msg.retour_echec", detail=err[:200])
            return False
        p = _json(PRECEDENT_JSON, {})
        if p.get("existe") and isinstance(p.get("texte"), str):
            _ecrire(REGLES, p["texte"], 0o640, GROUPE_UI)
        elif p.get("existe") is False and os.path.exists(REGLES):
            os.remove(REGLES)
        _ecrire(ACTIF_NFT, t)
        for f in (ATTENTE, PRECEDENT_NFT, PRECEDENT_JSON):
            try:
                os.remove(f)
            except OSError:
                pass
    _evenement("important", "rg.msg.retour", motif=motif)
    return True


def surveiller(jeton):
    """Attend l'échéance ; sans confirmation (fichier d'attente toujours là, même jeton) : retour arrière."""
    while True:
        a = lire_attente()
        if not a or not hmac.compare_digest(a["jeton"], jeton):
            return 0
        if time.time() >= a["echeance"]:
            return 0 if retour_arriere("delai") else 1
        time.sleep(min(2.0, max(0.1, a["echeance"] - time.time())))


def recharger():
    """Démarrage, rechargement du pare-feu, changement d'heure ou du fichier VPN : recompile et charge
    (sans armer de retour arrière). Un jeu en attente dont l'échéance est passée est d'abord annulé."""
    a = lire_attente()
    if a and time.time() >= a["echeance"]:
        retour_arriere("redemarrage")
    try:
        with Verrou():
            conf = lire_conf()
            texte = compiler(conf, contexte())
            ok, err = charger_nft(texte)
            if not ok:
                raise ErreurRegles("nft", err[:80])
            _ecrire(ACTIF_NFT, texte)
    except ErreurRegles as e:
        _evenement("critique", "rg.msg.recharge_echec", detail=f"{e.code} {e.detail}"[:200])
        return 1
    a = lire_attente()
    if a:   # redémarrage pendant l'attente : le surveillant a pu disparaître
        _lancer_surveillance(a["jeton"])
    return 0


def changer_et_appliquer(ch, base, auteur="administrateur"):
    ctx = contexte()
    conf = lire_conf()
    if not isinstance(base, str) or not hmac.compare_digest(base, empreinte(conf)):
        raise ErreurRegles("conflit")
    nouvelle = changer(conf, ch, ctx)
    r = appliquer(nouvelle, auteur=auteur, ctx=ctx)
    return {"jeton": r["jeton"], "echeance": r["echeance"], "base": empreinte(r["conf"])}

# ------------------------------------------------------------------ lectures pour l'interface
def compteurs():
    out = {}
    for table in (TABLE, TABLE_NAT):
        r = _nft(["-j", "list", "counters", "table", *table.split()])
        if r.returncode != 0:
            continue
        try:
            for x in json.loads(r.stdout).get("nftables", []):
                c = x.get("counter") if isinstance(x, dict) else None
                if isinstance(c, dict) and isinstance(c.get("name"), str):
                    n = c["name"]
                    if n.startswith(("rg_", "nat_")) and isinstance(c.get("packets"), int):
                        out[n] = c["packets"]
        except (ValueError, AttributeError):
            continue
    return out


def accroche_presente():
    """Vrai si le pare-feu appelle bien la chaîne d'accroche (sinon les règles sont chargées mais inertes)."""
    r = _nft(["list", "table", *TABLE.split()])
    return r.returncode == 0 and re.search(rf"\bjump {CHAINE}\b", r.stdout) is not None


RE_LOG = re.compile(rf"^(\S+) .*?{PREFIXE_LOG} ([a-z][a-z0-9_]{{0,15}}) ([ABR]) .*?SRC=(\S+) DST=(\S+)(?: .*?PROTO=(\w+))?(?: .*?DPT=(\d+))?")


JOURNAL_PF = os.environ.get("IANPF_NFLOG_JOURNAL", "/var/log/ianpf/pare-feu.log")


def _fin_journal(chemin, taille=2 * 1024 * 1024):
    """Dernières lignes d'un journal (2 Mio au plus lus depuis la fin) ; absent ou illisible -> []."""
    try:
        with open(chemin, "rb") as f:
            f.seek(0, os.SEEK_END)
            t = f.tell()
            f.seek(max(0, t - taille))
            brut = f.read()
    except OSError:
        return []
    lignes = brut.decode("utf-8", "replace").splitlines()
    return lignes[1:] if t > taille else lignes   # première ligne peut-être coupée


def journal(n=50):
    # D16-NFLOG (DUR-5) : les règles journalisées passent par NFLOG (groupe 46) ; l'agent écrit des lignes SANS
    # adresse matérielle dans pare-feu.log (même forme : date, préfixe, SRC/DST/PROTO/DPT). Plus de journalctl -k.
    out = []
    for l in _fin_journal(JOURNAL_PF + ".1") + _fin_journal(JOURNAL_PF):
        if PREFIXE_LOG not in l:
            continue
        m = RE_LOG.search(l)
        if m:
            out.append({"quand": m.group(1)[:25], "id": m.group(2), "action": m.group(3), "src": m.group(4)[:45],
                        "dst": m.group(5)[:45], "proto": (m.group(6) or "")[:8], "port": m.group(7) or ""})
    return out[-n:]


def etat_pour_interface():
    ctx = contexte()
    erreur = ""
    try:
        conf = lire_conf()
    except ErreurRegles as e:
        conf, erreur = defaut(), f"{e.code} {e.detail}".strip()
    a = lire_attente()
    noms = {k: str(v)[:60] for k, v in _json(NOMS, {}).items() if isinstance(k, str) and RE_MAC.fullmatch(k)}
    return {
        "conf": conf, "base": empreinte(conf), "erreur_fichier": erreur,
        "contexte": {"mode": ctx["mode"], "zones": [{"id": k, "nom": v["nom"]} for k, v in ctx["zones"].items()],
                     "wans": sorted(ctx["wans"]), "internet": bool(ctx.get("internet")),
                     "services": {k: [f"{p}/{a}" + (f"-{b}" if b != a else "") if p != "icmp" else "icmp" for p, a, b in v]
                                  for k, v in ctx["services"].items()},
                     "vpn_utilisateurs": sorted(ctx["vpn"]), "vpn_groupes": sorted({g for u in ctx["vpn"].values() for g in u["groupes"]}),
                     "matrice": ctx["matrice"], "ignores": len(ctx["ignores"])},
        "noms": dict(list(noms.items())[:1000]),
        "compteurs": compteurs(), "accroche": accroche_presente(),
        "attente": {"jeton": a["jeton"], "reste": max(0, int(a["echeance"] - time.time()))} if a else None,
    }


def simuler_depuis(flux):
    ctx = contexte()
    return simuler(lire_conf(), ctx, flux)


def utilise(genre, nom):
    try:
        conf = lire_conf()
    except ErreurRegles:
        return True   # prudence : fichier illisible = on ne retire rien dessous
    u = references(conf)
    if genre == "zone":
        return f"zone:{nom}" in u
    if genre == "vpn":
        return f"vpn:{nom}" in u
    if genre == "vpngroupe":
        return f"vpngroupe:{nom}" in u
    if genre == "wan":
        return any(n["wan"] == nom for n in conf["nat"])
    return True

# ------------------------------------------------------------------ ligne de commande
def _principal(a):
    if not a:
        print(__doc__ or "", end="")
        print("usage : verifier|compiler [fichier] | recharger | simuler k=v… | utilise zone|vpn|vpngroupe|wan <id> | "
              "confirmer <jeton> | retour | compteurs | journal [n]", file=sys.stderr)
        return 2
    cmd = a[0]
    try:
        if cmd in ("verifier", "compiler"):
            ctx = contexte()
            src = a[1] if len(a) > 1 else REGLES
            conf = valider(_json(src, {}) or defaut(), ctx)
            texte = compiler(conf, ctx)
            if cmd == "compiler":
                print(texte, end="")
            else:
                print(f"bon : {len(conf['regles'])} règle(s), {len(conf['nat'])} redirection(s), {texte.count(chr(10))} lignes nft")
            return 0
        if cmd == "recharger":
            return recharger()
        if cmd == "simuler":
            f = dict(x.split("=", 1) for x in a[1:] if "=" in x)
            print(json.dumps(simuler_depuis(f), ensure_ascii=False))
            return 0
        if cmd == "utilise" and len(a) == 3:
            return 1 if utilise(a[1], a[2]) else 0
        if cmd == "confirmer" and len(a) == 2:
            return 0 if confirmer(a[1]) else 1
        if cmd == "retour":
            return 0 if retour_arriere("manuel") else 1
        if cmd == "--surveiller" and len(a) == 2 and RE_JETON.fullmatch(a[1]):
            return surveiller(a[1])
        if cmd == "compteurs":
            print(json.dumps(compteurs()))
            return 0
        if cmd == "journal":
            for l in journal(int(a[1]) if len(a) > 1 and a[1].isdigit() else 50):
                print(json.dumps(l, ensure_ascii=False))
            return 0
    except ErreurRegles as e:
        print(f"refusé : {e.code} {e.detail}", file=sys.stderr)
        return 1
    print("commande inconnue", file=sys.stderr)
    return 2


if __name__ == "__main__":
    # P32F / AA-M1 (vérification de 9646e3b) : appel égaré hors root = sortie propre AVANT toute écriture
    __import__("ianpf_variables").exiger_root("ianpf_regles.py")
    sys.exit(_principal(sys.argv[1:]))
