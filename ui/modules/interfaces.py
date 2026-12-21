# IA-N Pare-feu — module « Interfaces et ports » (page /interfaces, mode avancé, groupe Réseau).
# Remplace l'écriture à la main de /etc/ianpf/reseau.json (docs/SCHEMA-RESEAU.md) :
#   mode (pont transparent / routeur), ports physiques détectés, accès Internet (DHCP, IP fixe, PPPoE,
#   second accès avec priorité et sonde), zones (port ou VLAN 802.1Q, type, adresse de la box, DHCP,
#   accès Internet), matrice de routage entre zones (autorisé / bloqué / services de services.json).
# Les changements s'accumulent dans un BROUILLON (en mémoire, par session) ; « Vérifier » le fait valider
# par le service root (action « reseau », op « valider » = bin/ianpf-reseau valider), l'aperçu montre les
# différences, « Appliquer » (action SENSIBLE : code à 6 chiffres) lance « ianpf-reseau appliquer
# --confirmation » : la box revient SEULE à l'ancienne configuration en 90 s sans confirmation.
# Le mot de passe PPPoE est écrit tout de suite par le service root dans /etc/ianpf/secrets/<id>.pppoe
# (op « pppoe_secret », sensible) ; il n'est jamais gardé dans le brouillon ni réaffiché.
# RGPD : aucune donnée personnelle (ports, adresses de réseau, identifiant de ligne PPPoE de l'entreprise).
# Licence : GPL-3.0-or-later
import copy, hashlib, ipaddress, json, re, threading, time, unicodedata
from fastapi import Request

MENU = [("/interfaces", "itf.nav", "avance")]
GROUPE = "reseau"        # groupe du menu latéral (repris dans GROUPES_MENU de ui/ianpf_ui.py)
ICONE = "reseau"

RE_ID = re.compile(r"^[a-z][a-z0-9_]{0,11}$")
RE_PORT = re.compile(r"^[A-Za-z0-9_-]{1,15}$")
RE_COULEUR = re.compile(r"^#[0-9a-fA-F]{6}$")
RE_UTILISATEUR = re.compile(r"^[A-Za-z0-9@._+-]{1,128}$")
RE_SERVICE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
TYPES = ("lan", "cameras", "serveurs", "invites", "dmz")
TYPES_WAN = ("dhcp", "statique", "pppoe")
COULEURS = {"lan": "#2563eb", "cameras": "#d97706", "serveurs": "#7c3aed", "invites": "#0891b2", "dmz": "#dc2626"}
# réseaux proposés pour une nouvelle zone (le premier libre est pris) : 2e octet / 3e octet variables
PROPOSITIONS = {"lan": ("192.168.{n}.1/24", range(2, 250)), "cameras": ("10.10.{n}.1/24", range(0, 250)),
                "serveurs": ("10.20.{n}.1/24", range(0, 250)), "invites": ("172.20.{n}.1/24", range(0, 250)),
                "dmz": ("10.30.{n}.1/24", range(0, 250))}
PREFIXES_ID = {"lan": "pc", "cameras": "cam", "serveurs": "srv", "invites": "inv", "dmz": "dmz"}
BAIL_H = (1, 168, 12)            # mêmes bornes que agent/ianpf_adresses.py
MAX_ZONES = 32                   # agent/ianpf_reseau.py
SONDE = "9.9.9.9"
NOM_MAX = 40
RESEAU_VPN = ipaddress.ip_network("10.98.0.0/24")
OK = ("mode", "wan", "zone_ajout", "zone_modif", "zone_retrait", "matrice", "abandon", "confirme", "lance")
ERREURS = ("parametre", "service", "port", "type", "adresse", "passerelle", "dns", "sonde", "utilisateur", "mdp_requis",
           "mdp", "nom", "vlan", "couleur", "plage", "plage_reseau", "plage_box", "bail", "zones_max", "zone",
           "services_vides", "compris", "occupe", "refuse", "utilise", "confirmer", "brouillon", "wan2_port", "trop")
CHAMPS_WAN = ("port", "type", "adresse", "passerelle", "dns", "pppoe_utilisateur", "priorite", "sonde")
CHAMPS_ZONE = ("nom", "type", "couleur", "port", "vlan", "adresse", "internet", "dhcp.actif", "dhcp.debut", "dhcp.fin",
               "dhcp.bail_h")
BROUILLONS, VERROU = {}, threading.Lock()
VIE = 3 * 3600                   # un brouillon oublié disparaît au bout de 3 h
ESSAI = {}                       # dernier essai lancé : {"t", "empreinte", "adresse", "port"} (toutes sessions)

# Messages du validateur (agent/ianpf_reseau.py plan() et bin/ianpf-reseau verifier_materiel) -> clé traduite.
# Un message inconnu est affiché tel quel (en français) : rien n'est jamais masqué.
_X = r"(?P<{}>.+?)"
MOTIFS_VALIDATEUR = [(re.compile("^" + m + "$"), cle) for m, cle in (
    (r"version : seule la version 1 est connue", "itf.v.version"),
    (r"mode : « routeur » attendu pour ce plan", "itf.v.mode"),
    (r"wan : 1 ou 2 accès Internet", "itf.v.wan_nombre"),
    (r"zones : de 1 à (?P<n>\d+) zones", "itf.v.zones_nombre"),
    (r"wan\[(?P<i>\d+)\] : objet attendu", "itf.v.objet"),
    (r"zones\[(?P<i>\d+)\] : objet attendu", "itf.v.objet"),
    (r"wan\[(?P<i>\d+)\] : identifiant « (?P<id>.*?) » invalide ou en double.*", "itf.v.wan_id"),
    (r"wan (?P<id>\S+) : port « (?P<port>.*?) » invalide ou déjà pris", "itf.v.wan_port"),
    (r"wan (?P<id>\S+) : type « (?P<type>.*?) » inconnu.*", "itf.v.wan_type"),
    (r"wan (?P<id>\S+) : priorité invalide ou en double.*", "itf.v.wan_priorite"),
    (r"wan (?P<id>\S+) : sonde « (?P<sonde>.*?) » : .*", "itf.v.wan_sonde"),
    (r"wan (?P<id>\S+) : dns invalide", "itf.v.wan_dns"),
    (r"wan (?P<id>\S+) : adresse « (?P<adresse>.*?) » invalide.*", "itf.v.wan_adresse"),
    (r"wan (?P<id>\S+) : passerelle hors du réseau de l'adresse", "itf.v.wan_passerelle"),
    (r"wan (?P<id>\S+) : identifiant PPPoE invalide", "itf.v.wan_pppoe"),
    (r"wan (?P<id>\S+) : pppoe_secret doit être .*", "itf.v.wan_secret"),
    (r"zones\[(?P<i>\d+)\] : identifiant « (?P<id>.*?) » invalide ou en double.*", "itf.v.zone_id"),
    (r"zone (?P<id>\S+) : port « (?P<port>.*?) » invalide", "itf.v.zone_port"),
    (r"zone (?P<id>\S+) : le port (?P<port>\S+) est déjà un accès Internet", "itf.v.zone_port_wan"),
    (r"zone (?P<id>\S+) : vlan invalide.*", "itf.v.zone_vlan"),
    (r"zone (?P<id>\S+) : type « (?P<type>.*?) » inconnu.*", "itf.v.zone_type"),
    (r"zone (?P<id>\S+) : nom d'interface VLAN « (?P<nom>.*?) » trop long.*", "itf.v.zone_vlan_long"),
    (r"zone (?P<id>\S+) : port (?P<port>\S+) / vlan (?P<vlan>\S+) déjà utilisé par une autre zone", "itf.v.zone_double"),
    (r"zone (?P<id>\S+) : adresse « (?P<adresse>.*?) » invalide.*", "itf.v.zone_adresse"),
    (r"zone (?P<id>\S+) : le réseau (?P<reseau>\S+) chevauche celui du VPN \((?P<vpn>\S+)\)", "itf.v.zone_vpn"),
    (r"zone (?P<id>\S+) : le réseau (?P<reseau>\S+) chevauche (?P<autre>\S+)", "itf.v.zone_chevauche"),
    (r"zone (?P<id>\S+) : internet doit valoir true ou false", "itf.v.zone_internet"),
    (r"matrice : objet .* attendu", "itf.v.matrice"),
    (r"matrice : « (?P<paire>.*?) » ne désigne pas deux zones différentes connues", "itf.v.matrice_paire"),
    (r"matrice (?P<paire>\S+) : « autorise », « bloque » ou liste de services attendus", "itf.v.matrice_valeur"),
    (r"matrice (?P<paire>\S+) : service\(s\) inconnu\(s\) (?P<services>.*?) \(voir .*\)", "itf.v.matrice_service"),
    (r"noms d'interfaces en double .*", "itf.v.noms_double"),
    (r"service « (?P<nom>.*?) » invalide", "itf.v.service"),
    (r"service (?P<nom>\S+) : (?:élément|plage) « (?P<element>.*?) » invalide.*", "itf.v.service_element"),
    (r"accès Internet (?P<id>\S+) : carte (?P<port>\S+) introuvable", "itf.v.carte_wan"),
    (r"zone (?P<id>\S+) : carte (?P<port>\S+) introuvable", "itf.v.carte_zone"),
    (r"accès Internet (?P<id>\S+) : fichier de mot de passe PPPoE absent", "itf.v.secret_absent"),
    (r"PPPoE : pppd absent.*", "itf.v.pppd"),
)]


def traduire_erreur(msg, _, noms=None):
    """Message du validateur (français, fixe) -> phrase dans la langue de l'interface ; noms : {id: nom lisible}."""
    msg = str(msg)[:300]
    for motif, cle in MOTIFS_VALIDATEUR:
        m = motif.match(msg)
        if m:
            p = {k: ("—" if v in (None, "None") else v) for k, v in m.groupdict().items()}
            if "id" in p and noms:
                p["id"] = noms.get(p["id"], p["id"])
            if "paire" in p:
                a, _s, b = p["paire"].partition(">")
                p["paire"] = f"{(noms or {}).get(a, a)} → {(noms or {}).get(b, b)}"
            if "autre" in p and noms:
                p["autre"] = noms.get(p["autre"], p["autre"])
            return _(cle, **p)
    return msg


# ------------------------------------------------------------------ outils
def _ipv4(x):
    try:
        return ipaddress.IPv4Address(str(x).strip())
    except ValueError:
        return None


def _interface(x):
    try:
        return ipaddress.IPv4Interface(str(x).strip())
    except ValueError:
        return None


def empreinte(r):
    return hashlib.sha256(json.dumps(r, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()[:24]


def sans_interfaces(r):
    """Copie sans les champs « interface » que bin/ianpf-reseau ajoute à l'écriture (comparaisons seulement)."""
    r = copy.deepcopy(r) if isinstance(r, dict) else {}
    for cle in ("wan", "zones"):
        for x in r.get(cle, []) if isinstance(r.get(cle), list) else []:
            if isinstance(x, dict):
                x.pop("interface", None)
    return r


def rien_a_faire(cand, actuel):
    return cand is None or empreinte(cand) == empreinte(sans_interfaces(actuel))


def plage_auto(itf):
    """Plage DHCP proposée dans le réseau de la zone : .100 à .199 sur un /24, sans l'adresse de la box."""
    n = itf.network
    taille = n.num_addresses
    if taille < 8:
        return "", ""
    if taille >= 256:
        premier, dernier = 100, 199
    else:
        premier, dernier = max(2, taille // 4), taille - 2
    a, b = n.network_address + premier, n.network_address + dernier
    if a <= itf.ip <= b:   # box au milieu : plage au-dessus d'elle
        a = itf.ip + 1
    return (str(a), str(b)) if a <= b else ("", "")


def _ports_conf(c):
    return {c.get(k, ""): k for k in ("PORT_WAN", "PORT_LAN", "PORT_CAM", "PORT_SRV") if c.get(k)}


def squelette(c, ports_detectes, noms=None):
    """Brouillon de départ quand la box est en pont : un routeur prêt à régler, construit sur les ports du pont
    (Internet = PORT_WAN, PC = PORT_LAN, caméras / serveurs s'ils existent). Rien n'est appliqué tant que le
    mode reste « pont »."""
    libres = [p["nom"] for p in ports_detectes]
    wan = c.get("PORT_WAN") or (libres[0] if libres else "")   # aucune carte : à choisir (jamais de nom en dur)
    r = {"version": 1, "mode": "pont",
         "wan": [{"id": "wan1", "port": wan, "type": "dhcp", "adresse": "", "passerelle": "", "dns": [],
                  "pppoe_utilisateur": "", "pppoe_secret": "", "priorite": 1, "sonde": SONDE}],
         "zones": [], "matrice": {}}
    noms = noms or {"lan": "PC", "cameras": "Caméras", "serveurs": "Serveurs"}   # langue de l'administrateur
    roles = (("pc", noms["lan"], "lan", c.get("PORT_LAN"), "192.168.2.1/24", True),
             ("cam", noms["cameras"], "cameras", c.get("PORT_CAM"), "10.10.0.1/24", False),
             ("srv", noms["serveurs"], "serveurs", c.get("PORT_SRV"), "10.20.0.1/24", True))
    for zid, nom, typ, port, adr, internet in roles:
        if not port and zid != "pc":
            continue
        port = port or next((p for p in libres if p != wan), "")
        d, f = plage_auto(ipaddress.IPv4Interface(adr))
        r["zones"].append({"id": zid, "nom": nom, "couleur": COULEURS[typ], "port": port, "vlan": None, "adresse": adr,
                           "dhcp": {"actif": True, "debut": d, "fin": f, "bail_h": 24, "dns_local": True},
                           "internet": internet, "type": typ})
    ids = [z["id"] for z in r["zones"]]
    if "cam" in ids:
        r["matrice"]["pc>cam"] = ["cameras"]
    if "srv" in ids:
        r["matrice"]["pc>srv"] = ["fichiers", "web", "impression"]
        if "cam" in ids:
            r["matrice"]["cam>srv"] = ["enregistreur"]
    return r


def doc_pont(c, base):
    """reseau.json du mode pont : zones = ports du pont (contrat des règles lisibles : pc, cam, srv)."""
    zones = []
    for zid, cle, typ in (("pc", "PORT_LAN", "lan"), ("cam", "PORT_CAM", "cameras"), ("srv", "PORT_SRV", "serveurs")):
        if c.get(cle):
            nom = next((z.get("nom") for z in base.get("zones", []) if isinstance(z, dict) and z.get("id") == zid), "") or zid
            zones.append({"id": zid, "nom": nom, "port": c[cle], "vlan": None, "type": typ})
    return {"version": 1, "mode": "pont", "zones": zones}


def candidat(b, c, actuel):
    """Document à envoyer au service root, tel qu'il serait écrit."""
    r = b["r"]
    if r.get("mode") != "routeur":
        if actuel.get("mode", "pont") != "routeur" and not actuel.get("zones"):
            return None   # pont -> pont : rien à appliquer
        return doc_pont(c, actuel if actuel.get("mode") == "routeur" else r)
    out = copy.deepcopy(r)
    for w in out.get("wan", []):
        if w.get("type") != "statique":
            w["adresse"], w["passerelle"] = "", ""
        if w.get("type") != "pppoe":
            w["pppoe_utilisateur"], w["pppoe_secret"] = "", ""
        w.pop("interface", None)
    for z in out.get("zones", []):
        z.pop("interface", None)
    ids = {z["id"] for z in out.get("zones", [])}
    out["matrice"] = {k: v for k, v in out.get("matrice", {}).items()
                      if k.partition(">")[0] in ids and k.partition(">")[2] in ids}
    return out


def verdict(m, a, b):
    v = m.get(f"{a}>{b}", "bloque") if isinstance(m, dict) else "bloque"
    return v if v in ("autorise", "bloque") or isinstance(v, list) else "bloque"


def zone_admin(r, c):
    """Zone où l'administrateur retrouvera l'interface (même règle que zone_admin de bin/ianpf-reseau)."""
    zones = [z for z in r.get("zones", []) if isinstance(z, dict) and _interface(z.get("adresse"))]
    for cle in ("UI_ECOUTE", "BOX_IP"):
        a = _ipv4(c.get(cle, ""))
        for z in zones if a else []:
            if a in _interface(z["adresse"]).network:
                return z
    lan = [z for z in zones if z.get("type") == "lan"]
    return (lan or zones or [None])[0]


def brancher(app, o):

    # -------------------------------------------------------------- lecture
    def lire():
        r = o.action("reseau", {"op": "lire"}, delai=20)
        if not r.get("ok"):
            return None
        res = r.get("reseau") if isinstance(r.get("reseau"), dict) else {}
        r["actuel"] = res if res else {"version": 1, "mode": "pont"}
        sv = r.get("services") if isinstance(r.get("services"), dict) else {}
        r["noms_services"] = sorted(k for k in sv if RE_SERVICE.match(k)) or \
            ["base", "fichiers", "web", "impression", "messagerie", "logiciels_metier", "domaine", "bureau_distant",
             "administration", "ping", "enregistreur", "cameras"]
        return r

    def ports():
        r = o.action("reseau", {"op": "ports"}, delai=20)
        return [p for p in r.get("ports", []) if isinstance(p, dict) and RE_PORT.match(str(p.get("nom", "")))] \
            if r.get("ok") else []

    def brouillon(s, etat, c, liste_ports, creer=True, _=None):
        with VERROU:
            for k in [k for k, b in BROUILLONS.items() if time.time() - b["t"] > VIE]:
                BROUILLONS.pop(k, None)
            b = BROUILLONS.get(s["csrf"])
            actuel = etat["actuel"]
            e_actuel = empreinte(actuel)
            # brouillon sans changement mais configuration changée ailleurs (page Adresses IP, autre onglet ou autre connexion) : repris
            if b and b["base"] != e_actuel and empreinte(b["r"]) == b["depart"]:
                b = None
            if not b and creer:
                noms = {t: _("itf.type." + t) for t in TYPES} if _ else None
                r = copy.deepcopy(actuel) if actuel.get("mode") == "routeur" else squelette(c, liste_ports, noms)
                r.setdefault("wan", []); r.setdefault("zones", []); r.setdefault("matrice", {})
                if len(BROUILLONS) >= 64:
                    BROUILLONS.pop(min(BROUILLONS, key=lambda k: BROUILLONS[k]["t"]), None)
                b = BROUILLONS[s["csrf"]] = {"t": time.time(), "r": r, "base": e_actuel, "depart": empreinte(r)}
            if b:
                b["t"] = time.time()
            return b

    def retour(ok="", e="", ancre="", page="/interfaces"):
        q = f"?ok={ok}" if ok in OK else (f"?e={e}" if e in ERREURS else "")
        return o.RedirectResponse(page + q + (("#" + ancre) if ancre else ""), 303)

    async def entree(req):
        s, redir = o.exiger(req)
        if redir:
            return None, None, None, redir
        f = await o.formulaire(req)
        if not f:
            return None, None, None, retour(e="trop")
        if not o.csrf_ok(req, f, s):
            return None, None, None, o.RedirectResponse("/interfaces", 303)
        etat = lire()
        if etat is None:
            return None, None, None, retour(e="service")
        b = brouillon(s, etat, o.C.lire_conf(), ports(), _=o.traducteur(o.langue_de(req)))
        return s, f, (b, etat), None

    def noms_zones(r):
        return {z["id"]: z.get("nom") or z["id"] for z in r.get("zones", []) if isinstance(z, dict) and "id" in z}

    # -------------------------------------------------------------- différences (aperçu)
    def valeur(v, _, champ=""):
        if v is None or v == "" or v == []:
            return "—"
        if isinstance(v, bool):
            return _("itf.oui") if v else _("itf.non")
        if champ == "type" and v in TYPES:
            return _("itf.type." + v)
        if champ == "type" and v in TYPES_WAN:
            return _("itf.wan.type." + v)
        if isinstance(v, list):
            return ", ".join(str(x) for x in v)
        return str(v)

    def texte_verdict(v, _):
        if v == "autorise":
            return _("itf.m.autorise")
        if v == "bloque":
            return _("itf.m.bloque")
        return _("itf.m.services_liste", services=", ".join(_svc(x, _) for x in v))

    def differences(avant, apres, _):
        """[(gravité, phrase)] : ce qui change entre la configuration en service et le brouillon."""
        out = []
        ma, mb = avant.get("mode", "pont"), apres.get("mode", "pont")
        if ma != mb:
            out.append(("g-critique", _("itf.d.mode", avant=_("itf.mode." + ma), apres=_("itf.mode." + mb))))
        if mb != "routeur":
            return out
        wa = {w["id"]: w for w in avant.get("wan", []) if isinstance(w, dict) and "id" in w} if ma == "routeur" else {}
        wb = {w["id"]: w for w in apres.get("wan", []) if isinstance(w, dict) and "id" in w}
        for i, w in wb.items():
            if i not in wa:
                out.append(("g-important", _("itf.d.wan_ajout", id=i, port=w.get("port", ""), type=valeur(w.get("type"), _, "type"))))
                continue
            for ch in CHAMPS_WAN:
                x, y = wa[i].get(ch), w.get(ch)
                if (x or None) != (y or None):
                    out.append(("g-important", _("itf.d.wan_champ", id=i, champ=_("itf.champ." + ch),
                                                  avant=valeur(x, _, ch), apres=valeur(y, _, ch))))
            if (wa[i].get("pppoe_secret") or "") != (w.get("pppoe_secret") or "") and w.get("type") == "pppoe":
                out.append(("g-important", _("itf.d.wan_mdp", id=i)))
        for i in wa:
            if i not in wb:
                out.append(("g-critique", _("itf.d.wan_retrait", id=i)))
        za = {z["id"]: z for z in avant.get("zones", []) if isinstance(z, dict) and "id" in z} if ma == "routeur" else {}
        zb = {z["id"]: z for z in apres.get("zones", []) if isinstance(z, dict) and "id" in z}
        for i, z in zb.items():
            if i not in za:
                out.append(("g-important", _("itf.d.zone_ajout", nom=z.get("nom") or i, port=port_texte(z, _),
                                              adresse=z.get("adresse", ""))))
                continue
            for ch in CHAMPS_ZONE:
                x, y = za[i], z
                for morceau in ch.split("."):
                    x = x.get(morceau) if isinstance(x, dict) else None
                    y = y.get(morceau) if isinstance(y, dict) else None
                if x != y and not (x in (None, "") and y in (None, "")):
                    out.append(("g-important" if ch in ("port", "vlan", "adresse", "internet") else "",
                                _("itf.d.zone_champ", nom=z.get("nom") or i, champ=_("itf.champ." + ch),
                                  avant=valeur(x, _, ch), apres=valeur(y, _, ch))))
        for i, z in za.items():
            if i not in zb:
                out.append(("g-critique", _("itf.d.zone_retrait", nom=z.get("nom") or i)))
        noms = {**noms_zones(avant), **noms_zones(apres)}
        for a in zb:
            for c in zb:
                if a == c:
                    continue
                x = verdict(avant.get("matrice", {}), a, c) if (a in za and c in za) else None
                y = verdict(apres.get("matrice", {}), a, c)
                if x is None and y == "bloque":
                    continue
                if x != y:
                    out.append(("", _("itf.d.matrice", de=noms.get(a, a), vers=noms.get(c, c),
                                      avant=texte_verdict(x, _) if x is not None else "—", apres=texte_verdict(y, _))))
        return out

    def _svc(nom, _):
        t = _("itf.svc." + nom)
        return nom if t == "itf.svc." + nom else t

    def port_texte(z, _):
        return z.get("port", "") + (f" · VLAN {z['vlan']}" if z.get("vlan") else "")

    # -------------------------------------------------------------- page
    @app.get("/interfaces", response_class=o.HTMLResponse)
    def interfaces(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        _ = o.traducteur(o.langue_de(req))
        c = o.C.lire_conf()
        etat = lire()
        liste = ports()
        ok, err = req.query_params.get("ok", ""), req.query_params.get("e", "")
        if etat is None:
            return o.rendu(req, "interfaces.html", s, integre=False, message_erreur="itf.e.service", message_ok="")
        b = brouillon(s, etat, c, liste, _=_)
        r, actuel = b["r"], etat["actuel"]
        # usage de chaque port (configuration EN SERVICE) et ports connus du brouillon
        usage = {}
        if actuel.get("mode") == "routeur":
            for w in actuel.get("wan", []):
                if isinstance(w, dict):
                    usage.setdefault(w.get("port", ""), []).append(_("itf.ports.usage_wan", id=w.get("id", "")))
            for z in actuel.get("zones", []):
                if isinstance(z, dict):
                    usage.setdefault(z.get("port", ""), []).append(
                        (z.get("nom") or z.get("id", "")) + (f" (VLAN {z['vlan']})" if z.get("vlan") else ""))
        else:
            for p, cle in _ports_conf(c).items():
                usage.setdefault(p, []).append(_("itf.ports.role." + cle))
        noms_ports = [p["nom"] for p in liste]
        for x in [w.get("port", "") for w in r.get("wan", [])] + [z.get("port", "") for z in r.get("zones", [])]:
            if x and x not in noms_ports:
                noms_ports.append(x)
        wans = r.get("wan", [])
        wan1 = wans[0] if wans else {}
        wan2 = wans[1] if len(wans) > 1 else {}
        en_cours = etat.get("en_cours") or None
        reste = 0
        if en_cours and isinstance(en_cours.get("limite"), (int, float)):
            reste = max(0, int(en_cours["limite"] - time.time()))
        cand = candidat(b, c, actuel)
        diff = [] if rien_a_faire(cand, actuel) else differences(actuel, cand, _)
        zones = [z for z in r.get("zones", []) if isinstance(z, dict) and "id" in z]
        message_erreur = ("itf.e." + err) if err in ERREURS else ""
        return o.rendu(req, "interfaces.html", s, integre=True, r=r, actuel=actuel, ports=liste, usage=usage,
                       noms_ports=noms_ports, detectes={p["nom"] for p in liste}, wan1=wan1, wan2=wan2,
                       zones=zones, types=TYPES, types_wan=TYPES_WAN, couleurs=COULEURS,
                       services=etat["noms_services"], verdict=lambda a, z: verdict(r.get("matrice", {}), a, z),
                       svc=lambda n: _svc(n, _), port_texte=lambda z: port_texte(z, _),
                       nb_changements=len(diff), en_cours=en_cours, reste=reste, delai=90, bail=BAIL_H,
                       acces_wan=(etat.get("wan") or {}).get("acces") if isinstance(etat.get("wan"), dict) else None,
                       wan_actif=(etat.get("wan") or {}).get("actif", "") if isinstance(etat.get("wan"), dict) else "",
                       max_zones=MAX_ZONES, nouvelle_adresse=adresse_admin(r, c),
                       message_ok=("itf.ok." + ok) if ok in OK else "", message_erreur=message_erreur)

    def adresse_admin(r, c):
        z = zone_admin(r, c) if r.get("mode") == "routeur" else None
        ip = str(_interface(z["adresse"]).ip) if z else c.get("BOX_IP", "")
        port = c.get("UI_PORT", "8443")
        return f"https://{ip}:{port}/interfaces" if ip else ""

    # -------------------------------------------------------------- mode
    @app.post("/interfaces/mode")
    async def changer_mode(req: Request):
        s, f, x, redir = await entree(req)
        if redir:
            return redir
        b, _etat = x
        m = f.get("mode", "")
        if m not in ("pont", "routeur"):
            return retour(e="parametre", ancre="mode")
        if m == "routeur" and b["r"].get("mode") != "routeur" and f.get("compris") != "oui":
            return retour(e="compris", ancre="mode")
        b["r"]["mode"] = m
        return retour(ok="mode", ancre="mode")

    # -------------------------------------------------------------- accès Internet
    def lire_wan(f, n, ancien):
        """Champs « w<n>_… » -> objet accès Internet (validation de forme ; le reste : validateur root)."""
        port, typ = f.get(f"w{n}_port", "").strip(), f.get(f"w{n}_type", "dhcp")
        if not RE_PORT.match(port):
            return None, "port"
        if typ not in TYPES_WAN:
            return None, "type"
        w = {"id": f"wan{n}", "port": port, "type": typ, "adresse": "", "passerelle": "", "dns": [],
             "pppoe_utilisateur": "", "pppoe_secret": ancien.get("pppoe_secret", "") if ancien.get("id") == f"wan{n}" else "",
             "priorite": n, "sonde": f.get(f"w{n}_sonde", "").strip() or SONDE}
        if not _ipv4(w["sonde"]):
            return None, "sonde"
        dns = [d for d in re.split(r"[\s,;]+", f.get(f"w{n}_dns", "").strip()) if d][:4]
        if any(not _ipv4(d) for d in dns):
            return None, "dns"
        w["dns"] = dns
        if typ == "statique":
            itf, gw = _interface(f.get(f"w{n}_adresse", "")), _ipv4(f.get(f"w{n}_passerelle", ""))
            if not itf or "/" not in f.get(f"w{n}_adresse", "") or itf.network.prefixlen > 30:
                return None, "adresse"
            if not gw or gw not in itf.network or gw == itf.ip:
                return None, "passerelle"
            w["adresse"], w["passerelle"] = str(itf), str(gw)
        elif typ == "pppoe":
            u = f.get(f"w{n}_utilisateur", "").strip()
            if not RE_UTILISATEUR.match(u):
                return None, "utilisateur"
            w["pppoe_utilisateur"] = u
        return w, ""

    @app.post("/interfaces/wan")
    async def wan(req: Request):
        s, f, x, redir = await entree(req)
        if redir:
            return redir
        b, _etat = x
        anciens = {w.get("id"): w for w in b["r"].get("wan", []) if isinstance(w, dict)}
        nouveaux = []
        for n in (1, 2) if f.get("w2_actif") == "oui" else (1,):
            w, e = lire_wan(f, n, anciens.get(f"wan{n}", {}))
            if e:
                return retour(e=e, ancre="wan")
            nouveaux.append(w)
        if len(nouveaux) == 2 and nouveaux[0]["port"] == nouveaux[1]["port"]:
            return retour(e="wan2_port", ancre="wan")
        if len(nouveaux) == 2 and f.get("principal") == "wan2":
            nouveaux[0]["priorite"], nouveaux[1]["priorite"] = 2, 1
        # mots de passe PPPoE : écrits TOUT DE SUITE par le service root (fichier 600), jamais gardés ici
        for w in nouveaux:
            n = w["id"][-1]
            mdp = f.get(f"w{n}_mdp", "")
            if w["type"] != "pppoe":
                continue
            if mdp:
                if len(mdp) > 128 or any(ord(ch) < 32 or ord(ch) == 127 for ch in mdp):
                    return retour(e="mdp", ancre="wan")
                r = await o.action_sensible(req, s, f, "reseau", {"op": "pppoe_secret", "wan": w["id"], "mdp": mdp})
                if not r.get("ok") or not str(r.get("secret", "")).startswith("/etc/ianpf/secrets/"):
                    return retour(e="mdp", ancre="wan")
                w["pppoe_secret"] = r["secret"]
            elif not w["pppoe_secret"]:
                return retour(e="mdp_requis", ancre="wan")
        b["r"]["wan"] = nouveaux
        return retour(ok="wan", ancre="wan")

    # -------------------------------------------------------------- zones
    def nouvel_id(r, nom, typ):
        ascii_ = unicodedata.normalize("NFKD", nom.lower()).encode("ascii", "ignore").decode()
        base = re.sub(r"[^a-z0-9]+", "_", ascii_).strip("_")[:10].strip("_")
        base = base if base[:1].isalpha() else PREFIXES_ID[typ]
        pris = {z.get("id") for z in r.get("zones", [])} | {w.get("id") for w in r.get("wan", [])}
        if base not in pris:
            return base
        for i in range(2, 100):
            if f"{base}{i}" not in pris:
                return f"{base}{i}"
        return ""

    def proposition(r, typ):
        pris = [i.network for i in (_interface(z.get("adresse")) for z in r.get("zones", [])) if i]
        modele, plage = PROPOSITIONS[typ]
        for n in plage:
            itf = ipaddress.IPv4Interface(modele.format(n=n))
            if not any(itf.network.overlaps(p) for p in pris) and not itf.network.overlaps(RESEAU_VPN):
                return itf
        return None

    @app.post("/interfaces/zone")
    async def zone(req: Request):
        s, f, x, redir = await entree(req)
        if redir:
            return redir
        b, _etat = x
        r = b["r"]
        op, zid = f.get("op", ""), f.get("id", "")
        zones = r.setdefault("zones", [])
        z_av = next((z for z in zones if isinstance(z, dict) and z.get("id") == zid), None)
        if op == "supprimer":
            if not z_av:
                return retour(e="zone", ancre="zones")
            if f.get("confirmer") != "oui":
                return retour(e="confirmer", ancre="zones")
            r["zones"] = [z for z in zones if z is not z_av]
            r["matrice"] = {k: v for k, v in r.get("matrice", {}).items() if zid not in k.split(">")}
            return retour(ok="zone_retrait", ancre="zones")
        if op not in ("ajouter", "modifier") or (op == "modifier" and not z_av):
            return retour(e="zone", ancre="zones")
        if op == "ajouter" and len(zones) >= MAX_ZONES:
            return retour(e="zones_max", ancre="zones")
        nom = " ".join(f.get("nom", "").split())
        typ = f.get("type", "lan")
        if not nom or len(nom) > NOM_MAX or any(ord(ch) < 32 for ch in nom):
            return retour(e="nom", ancre="zones")
        if typ not in TYPES:
            return retour(e="type", ancre="zones")
        couleur = f.get("couleur", "").strip() or COULEURS[typ]
        if not RE_COULEUR.match(couleur):
            return retour(e="couleur", ancre="zones")
        port = f.get("port", "").strip()
        if not RE_PORT.match(port):
            return retour(e="port", ancre="zones")
        vlan = f.get("vlan", "").strip()
        if vlan and (not vlan.isdigit() or not 1 <= int(vlan) <= 4094):
            return retour(e="vlan", ancre="zones")
        adr = f.get("adresse", "").strip()
        itf = _interface(adr) if adr else proposition(r, typ)
        if not itf or (adr and "/" not in adr) or not 8 <= itf.network.prefixlen <= 30 or not itf.network.is_private \
                or itf.ip in (itf.network.network_address, itf.network.broadcast_address):
            return retour(e="adresse", ancre="zones")
        dhcp_actif = f.get("dhcp") == "oui"
        debut, fin = f.get("debut", "").strip(), f.get("fin", "").strip()
        try:
            bail = int(f.get("bail_h", "") or (z_av or {}).get("dhcp", {}).get("bail_h") or BAIL_H[2])
        except (TypeError, ValueError):
            return retour(e="bail", ancre="zones")
        if not BAIL_H[0] <= bail <= BAIL_H[1]:
            return retour(e="bail", ancre="zones")
        if not debut and not fin:
            debut, fin = plage_auto(itf)
        if dhcp_actif or debut or fin:
            a, z_ = _ipv4(debut), _ipv4(fin)
            if not a or not z_ or a > z_:
                return retour(e="plage", ancre="zones")
            if a not in itf.network or z_ not in itf.network or a == itf.network.network_address \
                    or z_ == itf.network.broadcast_address:
                return retour(e="plage_reseau", ancre="zones")
            if a <= itf.ip <= z_:
                return retour(e="plage_box", ancre="zones")
        if op == "ajouter":
            nz = {"id": nouvel_id(r, nom, typ)}
            if not RE_ID.match(nz["id"]):
                return retour(e="nom", ancre="zones")
            zones.append(nz)
            ok = "zone_ajout"
        else:
            nz, ok = z_av, "zone_modif"
        dhcp = dict(nz.get("dhcp") or {}) if isinstance(nz.get("dhcp"), dict) else {}
        dhcp.update(actif=dhcp_actif, debut=debut, fin=fin, bail_h=bail)
        dhcp.setdefault("dns_local", True)
        nz.update(nom=nom, couleur=couleur, type=typ, port=port, vlan=int(vlan) if vlan else None, adresse=str(itf),
                  dhcp=dhcp, internet=f.get("internet") == "oui")
        return retour(ok=ok, ancre="zones")

    # -------------------------------------------------------------- matrice
    @app.post("/interfaces/matrice")
    async def matrice(req: Request):
        s, f, x, redir = await entree(req)
        if redir:
            return redir
        b, etat = x
        r = b["r"]
        ids = [z["id"] for z in r.get("zones", []) if isinstance(z, dict) and RE_ID.match(str(z.get("id", "")))]
        services = etat["noms_services"]
        m = {}
        for a in ids:
            for c in ids:
                if a == c:
                    continue
                cle = f"{a}>{c}"
                v = f.get(f"m-{a}-{c}", "")
                if v not in ("bloque", "autorise", "services"):   # paire absente du formulaire : inchangée
                    if cle in r.get("matrice", {}):
                        m[cle] = r["matrice"][cle]
                    continue
                if v == "services":
                    choisis = [sv for sv in services if f.get(f"s-{a}-{c}-{sv}") == "1"]
                    if not choisis:
                        return retour(e="services_vides", ancre="matrice")
                    m[cle] = choisis
                elif v == "autorise":
                    m[cle] = "autorise"
                elif cle in r.get("matrice", {}):
                    m[cle] = "bloque"   # « bloque » écrit explicitement : gardé tel quel
        r["matrice"] = m
        return retour(ok="matrice", ancre="matrice")

    # -------------------------------------------------------------- brouillon : abandon, vérification, aperçu
    @app.post("/interfaces/abandonner")
    async def abandonner(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return o.RedirectResponse("/interfaces", 303)
        with VERROU:
            BROUILLONS.pop(s["csrf"], None)
        return retour(ok="abandon")

    def materiel(cand, liste_ports):
        """Ports inconnus de la box : refus clair AVANT d'envoyer (l'application échouerait sans rien changer)."""
        if not cand or cand.get("mode") != "routeur" or not liste_ports:
            return []
        connus = {p["nom"] for p in liste_ports}
        out = [f"accès Internet {w.get('id')} : carte {w.get('port')} introuvable" for w in cand.get("wan", [])
               if w.get("port") not in connus]
        out += [f"zone {z.get('id')} : carte {z.get('port')} introuvable" for z in cand.get("zones", [])
                if z.get("port") not in connus]
        return out

    @app.post("/interfaces/verifier")
    async def verifier(req: Request):
        s, f, x, redir = await entree(req)
        if redir:
            return redir
        b, etat = x
        c = o.C.lire_conf()
        cand = candidat(b, c, etat["actuel"])
        rien = rien_a_faire(cand, etat["actuel"])
        b["verif"] = {"t": time.time(), "empreinte": empreinte(b["r"]), "ok": False, "erreurs": [], "rien": rien}
        if not rien:
            err = materiel(cand, ports())
            if not err:
                r = await o.action_async("reseau", {"op": "valider", "reseau": cand}, delai=60)
                if not r.get("ok"):
                    return retour(e="service", page="/interfaces/apercu")
                err = [str(e)[:300] for e in r.get("erreurs", [])][:50] if r.get("refuse") else []
                if r.get("refuse") and not err:
                    err = ["?"]
            b["verif"].update(ok=not err, erreurs=err)
        return o.RedirectResponse("/interfaces/apercu", 303)

    @app.get("/interfaces/apercu", response_class=o.HTMLResponse)
    def apercu(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        _ = o.traducteur(o.langue_de(req))
        etat = lire()
        if etat is None:
            return retour(e="service")
        c = o.C.lire_conf()
        b = brouillon(s, etat, c, [], creer=False)
        if not b:
            return retour(e="brouillon")
        v = b.get("verif") or {}
        a_jour = v.get("empreinte") == empreinte(b["r"])
        cand = candidat(b, c, etat["actuel"])
        noms = {**noms_zones(etat["actuel"]), **noms_zones(b["r"])}
        err = req.query_params.get("e", "")
        return o.rendu(req, "interfaces_apercu.html", s, diff=differences(etat["actuel"], cand or etat["actuel"], _),
                       verifie=a_jour, valide=a_jour and v.get("ok"), rien=rien_a_faire(cand, etat["actuel"]),
                       erreurs=[traduire_erreur(e, _, noms) for e in v.get("erreurs", [])] if a_jour else [],
                       utilise=[_("itf.e.utilise_" + g, nom=noms.get(i, i)) for g, _s, i in
                                (u.partition(":") for u in b.get("utilise", [])) if g in ("zone", "wan")],
                       mode_apres=b["r"].get("mode", "pont"), nouvelle_adresse=adresse_admin(b["r"], c), delai=90,
                       en_cours=bool(etat.get("en_cours")),
                       message_erreur=("itf.e." + err) if err in ERREURS else "")

    # -------------------------------------------------------------- appliquer, essai, confirmation
    @app.post("/interfaces/appliquer")
    async def appliquer(req: Request):
        s, f, x, redir = await entree(req)
        if redir:
            return redir
        b, etat = x
        c = o.C.lire_conf()
        v = b.get("verif") or {}
        if v.get("empreinte") != empreinte(b["r"]) or not v.get("ok"):
            return retour(e="brouillon", page="/interfaces/apercu")
        if f.get("compris") != "oui":
            return retour(e="compris", page="/interfaces/apercu")
        cand = candidat(b, c, etat["actuel"])
        if rien_a_faire(cand, etat["actuel"]):
            return retour(e="brouillon", page="/interfaces/apercu")
        r = await o.action_sensible(req, s, f, "reseau", {"op": "appliquer", "reseau": cand}, delai=90)
        b.pop("utilise", None)
        if not r.get("ok"):
            return retour(e="occupe" if r.get("erreur") == "occupe" else "service", page="/interfaces/apercu")
        if r.get("refuse"):
            if r.get("utilise"):
                b["utilise"] = [str(u)[:64] for u in r["utilise"]][:20]
                return retour(e="utilise", page="/interfaces/apercu")
            b["verif"].update(ok=False, erreurs=[str(e)[:300] for e in r.get("erreurs", [])][:50] or ["?"])
            return retour(e="refuse", page="/interfaces/apercu")
        ESSAI.clear()
        ESSAI.update(t=time.time(), empreinte=empreinte(cand), adresse=adresse_admin(cand, c), mode=cand.get("mode"))
        with VERROU:
            BROUILLONS.pop(s["csrf"], None)
        return o.RedirectResponse("/interfaces/essai", 303)

    @app.get("/interfaces/essai", response_class=o.HTMLResponse)
    def essai(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        etat = lire()
        if etat is None:
            return retour(e="service")
        en_cours = etat.get("en_cours") or None
        reste = 0
        if en_cours and isinstance(en_cours.get("limite"), (int, float)):
            reste = max(0, int(en_cours["limite"] - time.time()))
        if en_cours:
            fin = "en_cours"
        elif ESSAI and time.time() - ESSAI.get("t", 0) < 3600:
            fin = "reussi" if empreinte(sans_interfaces(etat["actuel"])) == ESSAI.get("empreinte") else "annule"
        else:
            fin = "aucun"
        return o.rendu(req, "interfaces_essai.html", s, fin=fin, reste=reste, delai=90,
                       nouvelle_adresse=ESSAI.get("adresse", ""), err=req.query_params.get("e", "") == "confirmer")

    @app.post("/interfaces/confirmer")
    async def confirmer(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return o.RedirectResponse("/interfaces/essai", 303)
        r = await o.action_async("reseau", {"op": "confirmer"}, delai=20)
        if r.get("ok") and r.get("fait"):
            return retour(ok="confirme")
        return o.RedirectResponse("/interfaces/essai?e=confirmer", 303)
