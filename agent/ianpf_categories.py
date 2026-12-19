#!/usr/bin/env python3
# IA-N Pare-feu — filtrage web PAR CATÉGORIES, par le DNS (sans inspection TLS).
#
# Principe (détails et limites : docs/FILTRAGE-WEB.md) :
#   - listes de catégories libres : Université Toulouse Capitole (« listes noires UT1 »,
#     Fabrice Prigent, licence CC BY-SA 4.0), téléchargées en HTTPS sur la box, jamais livrées dans le paquet ;
#   - chaque liste est VALIDÉE (domaines seulement, taille plafonnée, variation contrôlée) puis compilée
#     en zone RPZ pour Unbound ; une liste refusée laisse la précédente en place ;
#   - une « politique » s'applique à des réseaux sources (zones de reseau.json, adresses, accès VPN) :
#     catégories bloquées toujours ou selon des plages horaires, liste blanche, liste noire ;
#   - Unbound : « access-control-tag » donne des étiquettes à chaque réseau source, chaque zone RPZ
#     ne s'applique qu'aux clients porteurs de son étiquette (« tags: ») ; les catégories à horaires ont leur
#     zone propre par politique, allumée / éteinte à la minute par « unbound-control rpz_enable/rpz_disable »
#     (aucun rechargement de configuration aux changements d'horaire) ;
#   - ordre des zones RPZ : menaces (toujours en premier : une liste blanche ne débloque jamais une menace),
#     listes blanches, listes noires, catégories à horaires, catégories permanentes ;
#   - réponse par défaut : NXDOMAIN (« ce site n'existe pas »). Option « page » : le domaine bloqué pointe
#     vers la box qui sert une page « Site bloqué » en HTTP ; en HTTPS le navigateur affiche une erreur de
#     certificat (la box ne peut pas présenter le certificat du site sans inspection TLS) ;
#   - statistiques AGRÉGÉES par jour, politique et catégorie (aucune adresse, aucun domaine) ; journal
#     nominatif (adresse + domaine) DÉSACTIVÉ par défaut, durée courte (7 jours, 30 au plus), purgé seul.
#
# Usage (root) :
#   ianpf_categories.py maj [--source-locale DOSSIER]  télécharge les listes utilisées, valide, compile, applique
#   ianpf_categories.py appliquer                       compile depuis les listes déjà validées, applique
#   ianpf_categories.py horaires                        allume / éteint les zones à horaires (chaque minute)
#   ianpf_categories.py suivre                          statistiques agrégées + journal nominatif (root) ; transmet
#                                                       l'état de la page et les blocages récents au service « pages »
#   ianpf_categories.py pages                           SANS ROOT (unité ianpf-blocage, utilisateur ianpf-blocage,
#                                                       CAP_NET_BIND_SERVICE seule) : page de blocage HTTP 80 et page
#                                                       d'information des machines isolées (PAGE_ISOLEE_PORT) ;
#                                                       sert aussi /.well-known/acme-challenge/ (D-SYS-1b, --webroot)
#   ianpf_categories.py tester <politique> <domaine>    « ce domaine est-il bloqué pour cette politique ? »
#   ianpf_categories.py stats                           statistiques agrégées (JSON)
# Interface : uniquement par le service root (agent/ianpf_action.py, action « web » -> action(p) ci-dessous).
# Licence : GPL-3.0-or-later
import collections, hashlib, html, ipaddress, json, os, re, shutil, socket, stat, struct, subprocess, sys, tarfile, tempfile, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    import fcntl
except ImportError:      # aperçu hors Linux
    fcntl = None
import ianpf_commun as C

CONF = os.environ.get("IANPF_CATEGORIES_CONF", "/etc/ianpf/categories.json")
DOSSIER = os.environ.get("IANPF_CATEGORIES_DOSSIER", "/var/lib/ianpf/categories")
LISTES = os.path.join(DOSSIER, "listes")
ZONES = os.path.join(DOSSIER, "zones")
INCLUDE = os.path.join(DOSSIER, "unbound-categories.conf")
ETAT = os.path.join(DOSSIER, "etat.json")
STATS = os.path.join(DOSSIER, "stats.json")
JOURNAL = os.path.join(DOSSIER, "journal-nominatif.jsonl")
VERROU = os.path.join(DOSSIER, ".verrou")
RESEAU_JSON = os.environ.get("IANPF_RESEAU", "/etc/ianpf/reseau.json")
UNBOUND_CONF = os.environ.get("IANPF_UNBOUND", "/etc/ianpf/unbound.conf")
UNBOUND_LOG = os.environ.get("IANPF_UNBOUND_LOG", "/var/log/ianpf/unbound.log")
MENACES_ZONE = "/var/lib/ianpf/rpz-menaces.zone"
LANGUES_WEB = os.environ.get("IANPF_LANGUES_WEB", "/opt/ianpf/ui/langues/web")
CHECKCONF = "/usr/sbin/unbound-checkconf"
CONTROLE = "/usr/sbin/unbound-control"

# ------------------------------------------------------------------ sources
URL_UT1 = "https://dsi.ut-capitole.fr/blacklists/download/{nom}.tar.gz"          # officielle
URL_UT1_MIROIR = "https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/{nom}/domains"  # miroir quotidien
UA = "IA-N Pare-feu-categories/1.0"
ATTRIBUTION = {"source": "Listes noires UT1 (Université Toulouse Capitole)", "auteur": "Fabrice Prigent",
               "licence": "CC BY-SA 4.0", "licence_url": "https://creativecommons.org/licenses/by-sa/4.0/",
               "url": "https://dsi.ut-capitole.fr/blacklists/", "modifications": "domaines seuls, normalisés, sous-domaines couverts retirés, convertis en zone RPZ"}

# Catégories proposées -> listes UT1. « taille » : ordre de grandeur relevé le 07/12/2026 (affichage avant le
# premier téléchargement ; la valeur réelle vient ensuite des listes validées).
# UT1 « malware » est la MÊME archive que « phishing » (vérifié le 07/12/2026) : une seule catégorie.
CATALOGUE = collections.OrderedDict([
    ("adulte", {"ut1": ["adult"], "taille": 4_600_000, "lourde": True}),
    ("jeux_argent", {"ut1": ["gambling"], "taille": 95_000}),
    ("reseaux_sociaux", {"ut1": ["social_networks"], "taille": 700}),
    ("streaming", {"ut1": ["audio-video"], "taille": 3_700}),
    ("jeux", {"ut1": ["games"], "taille": 34_000}),
    ("telechargement", {"ut1": ["warez", "download"], "taille": 5_600}),
    ("hebergement_fichiers", {"ut1": ["filehosting"], "taille": 950}),
    ("proxy", {"ut1": ["redirector", "vpn", "residential-proxies"], "taille": 138_000}),
    ("dns_chiffre", {"ut1": ["doh"], "taille": 3_000}),
    ("cryptominage", {"ut1": ["cryptojacking"], "taille": 11_500}),
    ("hameconnage", {"ut1": ["phishing"], "taille": 280_000}),
    ("rencontres", {"ut1": ["dating"], "taille": 10_500}),
    ("discussion", {"ut1": ["chat"], "taille": 270}),
    ("drogue", {"ut1": ["drogue"], "taille": 600}),
    ("piratage", {"ut1": ["hacking"], "taille": 270}),
    ("violence", {"ut1": ["agressif"], "taille": 400}),
])
LISTES_UT1 = sorted({n for c in CATALOGUE.values() for n in c["ut1"]})

# ------------------------------------------------------------------ garde-fous
TAILLE_ARCHIVE_MAX = 64 * 1024 * 1024           # archive téléchargée (adult.tar.gz ≈ 18 Mo)
TAILLE_MEMBRE_MAX = 256 * 1024 * 1024           # fichier « domains » décompressé (adult ≈ 125 Mo)
LIGNES_MAX = 6_000_000                          # par liste
LONGUEUR_LIGNE_MAX = 1024
PART_INVALIDES_MAX = 0.02                       # plus de 2 % de lignes illisibles : liste suspecte, refusée
VARIATION = (0.5, 2.0)                          # au-delà de 1000 domaines : ni moitié moins, ni deux fois plus
SEUIL_VARIATION = 1000
OCTETS_PAR_DOMAINE = 1300                       # MESURÉ (banc, Unbound 1.24, preuve-web.sh W19) : ~1270 o/domaine
PART_MEMOIRE = 0.10                             # au plus 10 % de la mémoire de la box pour les catégories
POLITIQUES_MAX = 32
LISTE_MANUELLE_MAX = 1000
PLAGES_MAX = 14
JOURS_JOURNAL = (1, 30)
JOURS_STATS = 90
RE_ID = re.compile(r"[a-z][a-z0-9_]{0,15}")
RE_NOM = re.compile(r"[^\x00-\x1f<>\"'`\\]{1,40}")
RE_HEURE = re.compile(r"([01]\d|2[0-3]):[0-5]\d|24:00")
# audit FIL-1 (même défaut que la zone des menaces) : dans une zone de catégorie, Unbound charge « *.<nom>.<catégorie>.
# <politique>.h.web.ianpf. » (255 octets au plus) : 200 caractères au plus pour le nom, sinon toute la compilation est refusée
RE_DOMAINE = re.compile(r"(?=.{4,200}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?")
RE_IP = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?|[0-9a-f]{0,4}:[0-9a-f:]{1,38}(?:/\d{1,3})?")
RE_MEMBRE = re.compile(r"(?:\./)?[a-z0-9_-]{1,40}/domains")
# domaines qu'une liste empoisonnée ne doit jamais pouvoir couper (mêmes que bin/ianpf-listes)
PROTEGES = ("microsoft.com", "windows.com", "windowsupdate.com", "office.com", "office365.com", "live.com",
            "google.com", "gstatic.com", "googleapis.com", "apple.com", "icloud.com", "ubuntu.com", "debian.org",
            "cloudflare.com", "akamai.net", "amazonaws.com", "free.fr", "freebox.fr", "orange.fr", "sfr.fr",
            "bouyguestelecom.fr", "gouv.fr", "github.com", "ut-capitole.fr", "githubusercontent.com",
            "ollama.ai", "ollama.com")   # IA locale : registre officiel des modèles (empreintes épinglées)
# suffixes publics à deux étiquettes : une entrée égale à l'un d'eux couperait des milliers de sites
SUFFIXES_PUBLICS = {"co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "ltd.uk", "plc.uk", "com.au", "net.au", "org.au",
                    "co.jp", "ne.jp", "or.jp", "com.br", "com.cn", "com.tw", "co.za", "co.nz", "co.in", "co.kr",
                    "com.mx", "com.ar", "com.tr", "com.pl", "com.es", "com.pt", "com.gr", "co.il", "com.ua",
                    "asso.fr", "nom.fr", "com.fr", "tm.fr", "gouv.fr", "co.at", "or.at", "co.it", "com.ro",
                    "eu.org", "github.io", "blogspot.com", "appspot.com", "herokuapp.com", "azurewebsites.net",
                    "cloudfront.net", "duckdns.org", "no-ip.org", "dyndns.org"}
SEP = "!"     # séparateur interne des étiquettes inversées (« com!exemple!www ») : trie AVANT tout caractère permis
# Réseaux IPv6 servis par Unbound (durcissement 07/12 : plus de « 2000::/3 » ni « fc00::/7 » en bloc) : lien local +
# préfixes relevés sur le pont + RESEAUX_INTERNES6, écrits par bin/ianpf-unbound-conf à chaque démarrage d'Unbound.
DNS_IPV6 = os.environ.get("IANPF_DNS_IPV6", "/var/lib/ianpf/dns-ipv6.txt")


def reseaux_dns6():
    out = []
    try:
        lignes = open(DNS_IPV6, encoding="ascii", errors="replace").read().split()[:64]
    except OSError:
        lignes = []
    for x in lignes:
        try:
            n = ipaddress.IPv6Network(x, strict=False)
        except ValueError:
            continue
        # comme bin/ianpf-unbound-conf : lien local, sinon jamais plus large que /32
        if (str(n) == "fe80::/10" or (n.prefixlen >= 32 and not n.is_link_local)) and not n.is_multicast and str(n) not in out:
            out.append(str(n))
    return out or ["fe80::/10"]


def reseaux_generiques():
    return ["10.98.0.0/24"] + reseaux_dns6()    # + BOX_RESEAU : réseaux de unbound-ianpf.conf


GENERIQUES = reseaux_generiques()   # valeur à l'import (les fonctions relisent le fichier)
CHEMIN_INCLUDE = INCLUDE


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
    except (OSError, ValueError):
        return defaut
    return v if isinstance(v, type(defaut)) else defaut


def ecrire(chemin, contenu, mode=0o644):
    """Écriture atomique (fichier temporaire du même dossier, puis renommage)."""
    os.makedirs(os.path.dirname(chemin), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(chemin), prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(contenu)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, chemin)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def ecrire_json(chemin, v, mode=0o600):
    ecrire(chemin, json.dumps(v, ensure_ascii=False, indent=1), mode)


class Verrou:
    """Une seule compilation à la fois (maj, appliquer, horaires)."""
    def __enter__(self):
        os.makedirs(DOSSIER, exist_ok=True)
        self.f = open(VERROU, "a")
        if not C.flock_borne(self.f, C.VERROU_SECONDAIRE_S):   # Y-M1 : attente bornée
            self.f.close()
            raise C.verrou_secondaire_tenu("filtrage web")
        return self

    def __exit__(self, *a):
        if fcntl:
            fcntl.flock(self.f, fcntl.LOCK_UN)
        self.f.close()

# ------------------------------------------------------------------ domaines
def inverser(domaine):
    return SEP.join(reversed(domaine.split(".")))


def remettre(inv):
    return ".".join(reversed(inv.split(SEP)))


def protege(d):
    return any(d == p or d.endswith("." + p) for p in PROTEGES)


def normaliser(brut):
    """Ligne d'une liste -> domaine valide en minuscules, « ip » (adresse ignorée), « vide », ou None (illisible)."""
    l = brut.strip().lower()
    if not l or l.startswith("#"):
        return "vide"
    if l.endswith("."):
        l = l[:-1]
    if RE_DOMAINE.fullmatch(l):
        return l
    if RE_IP.fullmatch(l):
        return "ip"
    return None


def domaine_admin(v):
    """Domaine saisi par l'administrateur (listes manuelles, test) : refus net si invalide."""
    if not isinstance(v, str):
        return None
    l = v.strip().lower()
    for pre in ("https://", "http://"):
        if l.startswith(pre):
            l = l[len(pre):]
    l = l.split("/", 1)[0].rstrip(".")
    if l.startswith("*."):
        l = l[2:]
    try:
        l = l.encode("idna").decode("ascii") if any(ord(c) > 127 for c in l) else l
    except UnicodeError:
        return None
    return l if RE_DOMAINE.fullmatch(l) and l.count(".") >= 1 else None


def suffixes(domaine):
    """a.b.c -> [a.b.c, b.c] (jamais une étiquette seule)."""
    e = domaine.split(".")
    return [".".join(e[i:]) for i in range(len(e) - 1)]

# ------------------------------------------------------------------ recherche dans une liste triée (sur disque)
def _ligne_a(f, pos, taille):
    """(début, ligne) de la première ligne commençant à la position pos ou après."""
    if pos <= 0:
        f.seek(0)
    elif pos >= taille:
        return taille, None
    else:
        f.seek(pos - 1)
        f.readline()
    debut = f.tell()
    if debut >= taille:
        return taille, None
    return debut, f.readline().rstrip(b"\n")


def contient(chemin, cible):
    """Recherche dichotomique d'une ligne exacte dans un fichier trié (octet par octet) : mémoire constante."""
    c = cible.encode("ascii")
    try:
        f = open(chemin, "rb")
    except OSError:
        return False
    with f:
        f.seek(0, 2)
        taille = f.tell()
        lo, hi = 0, taille + 1
        while lo < hi:
            mid = (lo + hi) // 2
            _d, l = _ligne_a(f, mid, taille)
            if l is not None and l < c:
                lo = mid + 1
            else:
                hi = mid
        _d, l = _ligne_a(f, lo, taille)
        return l == c


def dans_liste(chemin, domaine):
    """Domaine couvert par la liste (lui-même ou un domaine parent) -> domaine de la liste, sinon None."""
    for s in suffixes(domaine):
        if contient(chemin, inverser(s)):
            return s
    return None

# ------------------------------------------------------------------ configuration (politiques)
CONF_DEFAUT = {"version": 1, "reponse": "nxdomain", "journal_nominatif": {"actif": False, "jours": 7},
               "politiques": [{"id": "defaut", "nom": "Par défaut", "zones": [], "reseaux": [],
                               "categories": {"hameconnage": "toujours", "cryptominage": "toujours"},
                               "horaires": [], "blanche": [], "noire": []}]}


def lire_conf_web():
    c = lire_json(CONF, {})
    try:
        return valider_conf(c, strict=False) if c else valider_conf(CONF_DEFAUT)
    except Refus:
        journal("categories.json invalide : politique par défaut appliquée")
        return valider_conf(CONF_DEFAUT)


def lire_reseau():
    return lire_json(RESEAU_JSON, {})


def zones_reseau():
    """{id: {"nom", "reseau" (ou None en mode pont)}} depuis reseau.json."""
    r = lire_reseau()
    out = {}
    for z in r.get("zones", []) if isinstance(r.get("zones"), list) else []:
        if not isinstance(z, dict) or not RE_ID.fullmatch(str(z.get("id", ""))):
            continue
        net = None
        if z.get("adresse"):
            try:
                net = ipaddress.ip_interface(str(z["adresse"])).network
            except ValueError:
                net = None
        out[z["id"]] = {"nom": str(z.get("nom", z["id"]))[:40], "reseau": net, "type": str(z.get("type", ""))[:16]}
    return out


def reseaux_permis():
    """Réseaux sous lesquels une politique peut nommer des adresses : jamais plus large que ce que
    unbound-ianpf.conf sert déjà (sinon une politique ouvrirait le résolveur à d'autres)."""
    out = []
    br = C.lire_conf().get("BOX_RESEAU", "")
    try:
        out.append(ipaddress.ip_network(br, strict=False))
    except ValueError:
        pass
    out += [ipaddress.ip_network(n) for n in ["10.98.0.0/24"] + [x for x in reseaux_dns6() if x != "fe80::/10"]]
    out += [z["reseau"] for z in zones_reseau().values() if z["reseau"] is not None]
    return out


def _plage(p):
    if not isinstance(p, dict):
        raise Refus("horaires")
    jours = p.get("jours")
    if not isinstance(jours, list) or not jours or any(not isinstance(j, int) or isinstance(j, bool) or not 1 <= j <= 7 for j in jours):
        raise Refus("horaires")
    d, f = p.get("debut"), p.get("fin")
    if not isinstance(d, str) or not isinstance(f, str) or not RE_HEURE.fullmatch(d) or not RE_HEURE.fullmatch(f) or d >= f:
        raise Refus("horaires")
    return {"jours": sorted(set(jours)), "debut": d, "fin": f}


def _liste_manuelle(v):
    if not isinstance(v, list) or len(v) > LISTE_MANUELLE_MAX:
        raise Refus("liste")
    out = []
    for x in v:
        d = domaine_admin(x)
        if d is None:
            raise Refus("domaine")
        out.append(d)
    return sorted(set(out))


def valider_conf(c, permis=None, zones=None, strict=True):
    """Validation COMPLÈTE (côté root) ; renvoie la configuration normalisée ou lève Refus(code).
    strict=False (lecture du fichier déjà enregistré) : une zone disparue de reseau.json ou une adresse
    devenue hors réseau est IGNORÉE (journalisée) au lieu de faire tomber toutes les politiques."""
    if not isinstance(c, dict):
        raise Refus("parametre")
    rep = c.get("reponse", "nxdomain")
    if rep not in ("nxdomain", "page"):
        raise Refus("parametre")
    jn = c.get("journal_nominatif", {})
    if not isinstance(jn, dict) or not isinstance(jn.get("actif", False), bool):
        raise Refus("parametre")
    jours = jn.get("jours", 7)
    if not isinstance(jours, int) or isinstance(jours, bool) or not JOURS_JOURNAL[0] <= jours <= JOURS_JOURNAL[1]:
        raise Refus("parametre")
    budget = c.get("budget_domaines")
    if budget is not None and (not isinstance(budget, int) or isinstance(budget, bool) or not 10_000 <= budget <= 50_000_000):
        raise Refus("parametre")
    pols = c.get("politiques", [])
    if not isinstance(pols, list) or len(pols) > POLITIQUES_MAX:
        raise Refus("parametre")
    permis = reseaux_permis() if permis is None else permis
    zones = zones_reseau() if zones is None else zones
    generiques = {ipaddress.ip_network(n) for n in reseaux_generiques()} | set(permis[:1])
    vus, nets_vus, zones_vues, out = set(), {}, set(), []
    for p in pols:
        if not isinstance(p, dict):
            raise Refus("parametre")
        pid = p.get("id", "")
        if not isinstance(pid, str) or not RE_ID.fullmatch(pid) or pid in vus:
            raise Refus("identifiant")
        vus.add(pid)
        nom = p.get("nom", pid)
        if not isinstance(nom, str) or not RE_NOM.fullmatch(nom):
            raise Refus("nom")
        zl = p.get("zones", [])
        if not isinstance(zl, list) or any(not isinstance(z, str) for z in zl):
            raise Refus("zone")
        if not strict:
            zl = [z for z in zl if z in zones and z not in zones_vues]
        if any(z not in zones for z in zl):
            raise Refus("zone")
        if pid == "defaut" and zl:
            raise Refus("zone")
        for z in zl:
            if z in zones_vues:
                raise Refus("conflit")
            zones_vues.add(z)
        rl = p.get("reseaux", [])
        if not isinstance(rl, list) or len(rl) > 256 or (pid == "defaut" and rl):
            raise Refus("reseau")
        nets = []
        for r in rl:
            try:
                n = ipaddress.ip_network(str(r), strict=False)
            except ValueError:
                if strict:
                    raise Refus("reseau")
                continue
            if n in generiques or not any(n.version == q.version and n.subnet_of(q) for q in permis) \
                    or (n.version == 6 and n.prefixlen < 48) or n in nets_vus:
                if strict:
                    raise Refus("conflit" if n in nets_vus else "reseau")
                journal(f"politique {pid} : réseau {n} ignoré (hors des réseaux servis ou en double)")
                continue
            nets_vus[n] = pid
            nets.append(str(n))
        cats = p.get("categories", {})
        if not isinstance(cats, dict) or any(k not in CATALOGUE or v not in ("toujours", "horaire") for k, v in cats.items()):
            raise Refus("categorie")
        pl = p.get("horaires", [])
        if not isinstance(pl, list) or len(pl) > PLAGES_MAX:
            raise Refus("horaires")
        plages = [_plage(x) for x in pl]
        if "horaire" in cats.values() and not plages:
            raise Refus("horaires")
        blanche, noire = _liste_manuelle(p.get("blanche", [])), _liste_manuelle(p.get("noire", []))
        if set(blanche) & set(noire):
            raise Refus("liste")
        out.append({"id": pid, "nom": nom, "zones": sorted(set(zl)), "reseaux": nets,
                    "categories": {k: cats[k] for k in CATALOGUE if k in cats}, "horaires": plages,
                    "blanche": blanche, "noire": noire})
    if "defaut" not in vus:
        out.insert(0, {"id": "defaut", "nom": "Par défaut", "zones": [], "reseaux": [], "categories": {},
                       "horaires": [], "blanche": [], "noire": []})
    r = {"version": 1, "reponse": rep, "journal_nominatif": {"actif": jn.get("actif", False), "jours": jours},
         "politiques": out}
    if budget is not None:
        r["budget_domaines"] = budget
    return r

# ------------------------------------------------------------------ horaires
def plage_active(plages, maintenant=None):
    t = time.localtime(maintenant if maintenant is not None else time.time())
    j, hm = t.tm_wday + 1, f"{t.tm_hour:02d}:{t.tm_min:02d}"
    return any(j in p["jours"] and p["debut"] <= hm < p["fin"] for p in plages)

# ------------------------------------------------------------------ téléchargement et validation d'une liste
def telecharger(url, dest):
    try:
        r = subprocess.run(["curl", "-fsSL", "--proto", "=https", "--proto-redir", "=https", "--max-redirs", "3",
                            "-m", "300", "--max-filesize", str(TAILLE_ARCHIVE_MAX), "-A", UA, "-o", dest, url],
                           capture_output=True, timeout=330)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0 and os.path.isfile(dest) and 0 < os.path.getsize(dest) <= TAILLE_ARCHIVE_MAX


def lignes_archive(chemin):
    """Lignes du SEUL fichier « <liste>/domains » d'une archive tar.gz, lues en flux (rien n'est extrait sur
    disque : pas de chemin piégé), bornées en taille totale et en longueur de ligne."""
    with tarfile.open(chemin, mode="r|gz") as t:
        for m in t:
            if not m.isreg() or not RE_MEMBRE.fullmatch(m.name) or m.size > TAILLE_MEMBRE_MAX:
                continue
            f = t.extractfile(m)
            lu = 0
            while True:
                l = f.readline(LONGUEUR_LIGNE_MAX + 1)
                if not l:
                    return
                lu += len(l)
                if lu > TAILLE_MEMBRE_MAX:
                    raise ValueError("trop gros")
                yield l
    return


def lignes_fichier(chemin):
    with open(chemin, "rb") as f:
        if os.fstat(f.fileno()).st_size > TAILLE_MEMBRE_MAX:
            raise ValueError("trop gros")
        while True:
            l = f.readline(LONGUEUR_LIGNE_MAX + 1)
            if not l:
                return
            yield l


def trier_unique(entree, sortie, tmpdir):
    env = dict(os.environ, LC_ALL="C")
    r = subprocess.run(["sort", "-u", "-S", "64M", "-T", tmpdir, "-o", sortie, entree], env=env,
                       capture_output=True, timeout=1800)
    if r.returncode != 0:
        raise ValueError("tri")


def elaguer(entree, sortie):
    """Fichier inversé trié -> sans les sous-domaines déjà couverts par un parent présent. Renvoie le nombre."""
    n, garde = 0, None
    with open(entree, encoding="ascii") as f, open(sortie, "w", encoding="ascii", newline="\n") as o:
        for l in f:
            l = l.rstrip("\n")
            if not l or (garde is not None and l.startswith(garde + SEP)):
                continue
            o.write(l + "\n")
            garde = l
            n += 1
    return n


def valider_liste(lignes, tmpdir):
    """Itérable de lignes brutes -> (fichier inversé trié élagué, nombre, rapport) ; lève ValueError si refusée."""
    brut = os.path.join(tmpdir, "brut")
    total = invalides = ip = proteges = 0
    with open(brut, "w", encoding="ascii", newline="\n") as o:
        for b in lignes:
            total += 1
            if total > LIGNES_MAX:
                raise ValueError("trop de lignes")
            if len(b) > LONGUEUR_LIGNE_MAX:
                invalides += 1
                continue
            try:
                s = b.decode("ascii")
            except UnicodeDecodeError:
                invalides += 1
                continue
            d = normaliser(s)
            if d is None:
                invalides += 1
            elif d == "ip":
                ip += 1
            elif d != "vide":
                if d.count(".") < 1 or d in SUFFIXES_PUBLICS or protege(d):
                    proteges += 1
                    continue
                o.write(inverser(d) + "\n")
    utiles = total - ip
    if total == 0 or (utiles and invalides / max(utiles, 1) > PART_INVALIDES_MAX):
        raise ValueError(f"lignes illisibles : {invalides} sur {total}")
    trie = os.path.join(tmpdir, "trie")
    trier_unique(brut, trie, tmpdir)
    final = os.path.join(tmpdir, "final")
    n = elaguer(trie, final)
    if n == 0:
        raise ValueError("liste vide")
    return final, n, {"lignes": total, "invalides": invalides, "adresses_ip": ip, "ecartes": proteges}


def empreinte_fichier(chemin):
    h = hashlib.sha256()
    with open(chemin, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def maj_liste_ut1(nom, source_locale=None):
    """Télécharge (ou lit en local), valide, contrôle la variation, installe listes/ut1-<nom>.txt.
    Renvoie (ok, message). Échec = liste précédente gardée."""
    os.makedirs(LISTES, exist_ok=True)
    final_chemin = os.path.join(LISTES, f"ut1-{nom}.txt")
    meta_chemin = os.path.join(LISTES, f"ut1-{nom}.json")
    ancien = lire_json(meta_chemin, {})
    with tempfile.TemporaryDirectory(dir=DOSSIER, prefix=".maj-") as tmp:
        try:
            if source_locale:
                src = os.path.join(source_locale, nom, "domains")
                lignes, origine = lignes_fichier(src), "locale:" + src
                empreinte = empreinte_fichier(src)
            else:
                arch = os.path.join(tmp, "a.tar.gz")
                if telecharger(URL_UT1.format(nom=nom), arch):
                    lignes, origine = lignes_archive(arch), URL_UT1.format(nom=nom)
                else:
                    arch = os.path.join(tmp, "domains")
                    if not telecharger(URL_UT1_MIROIR.format(nom=nom), arch):
                        return False, "telechargement"
                    lignes, origine = lignes_fichier(arch), URL_UT1_MIROIR.format(nom=nom)
                empreinte = empreinte_fichier(arch)
            fichier, n, rapport = valider_liste(lignes, tmp)
        except (OSError, ValueError, tarfile.TarError, EOFError) as e:
            return False, f"refusee : {str(e)[:120]}"
        a = int(ancien.get("n", 0) or 0)
        if a >= SEUIL_VARIATION and not VARIATION[0] * a <= n <= VARIATION[1] * a:
            return False, f"variation : {n} contre {a}"
        shutil.copyfile(fichier, final_chemin + ".tmp")
        os.chmod(final_chemin + ".tmp", 0o644)
        os.replace(final_chemin + ".tmp", final_chemin)
        ecrire_json(meta_chemin, {"n": n, "quand": int(time.time()), "origine": origine, "sha256": empreinte, **rapport}, 0o644)
    return True, f"{n} domaines"


def construire_categorie(cat):
    """Union des listes UT1 de la catégorie -> listes/<cat>.txt (inversé, trié, élagué). Renvoie le nombre ou None."""
    fichiers = [os.path.join(LISTES, f"ut1-{n}.txt") for n in CATALOGUE[cat]["ut1"]]
    fichiers = [f for f in fichiers if os.path.isfile(f)]
    if not fichiers:
        return None
    dest = os.path.join(LISTES, f"{cat}.txt")
    meta = os.path.join(LISTES, f"{cat}.json")
    if os.path.isfile(dest) and lire_json(meta, {}).get("n") and             all(os.path.getmtime(f) <= os.path.getmtime(dest) for f in fichiers):
        return lire_json(meta, {})["n"]          # rien de nouveau : pas de nouveau tri
    with tempfile.TemporaryDirectory(dir=DOSSIER, prefix=".cat-") as tmp:
        fus = os.path.join(tmp, "fusion")
        r = subprocess.run(["sort", "-m", "-u", "-T", tmp, "-o", fus, *fichiers], env=dict(os.environ, LC_ALL="C"),
                           capture_output=True, timeout=1800)
        if r.returncode != 0:
            return None
        n = elaguer(fus, dest + ".tmp")
    os.chmod(dest + ".tmp", 0o644)
    os.replace(dest + ".tmp", dest)
    return n

# ------------------------------------------------------------------ compilation des zones RPZ et du fichier Unbound
def etiquette(x):
    return x.replace("_", "-")


def nom_zone(genre, cat=None, pol=None):
    if genre == "c":
        return f"{etiquette(cat)}.c.web.ianpf"
    if genre == "h":
        return f"{etiquette(cat)}.{etiquette(pol)}.h.web.ianpf"
    return f"{etiquette(pol)}.{genre}.web.ianpf"        # « b » liste blanche, « n » liste noire


def entete_zone():
    serie = int(time.time()) % 4294967295
    return f"$TTL 300\n@ SOA localhost. root.localhost. {serie} 3600 600 86400 300\n  NS localhost.\n"


def ecrire_zone(chemin, domaines_inverses, action):
    """action : « nx » (NXDOMAIN), « passe » (liste blanche), ou une adresse IPv4 (page de blocage)."""
    cible = {"nx": "CNAME .", "passe": "CNAME rpz-passthru."}.get(action, f"A {action}")
    os.makedirs(os.path.dirname(chemin), exist_ok=True)
    tmp = chemin + ".tmp"
    with open(tmp, "w", encoding="ascii", newline="\n") as o:
        o.write(entete_zone())
        for inv in domaines_inverses:
            d = remettre(inv)
            o.write(f"{d} {cible}\n*.{d} {cible}\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, chemin)


def lignes_liste(chemin):
    with open(chemin, encoding="ascii") as f:
        for l in f:
            l = l.rstrip("\n")
            if l:
                yield l


def memoire_totale():
    try:
        for l in open("/proc/meminfo"):
            if l.startswith("MemTotal:"):
                return int(l.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return 8 * 1024 ** 3


def budget_domaines(conf):
    return conf.get("budget_domaines") or int(memoire_totale() * PART_MEMOIRE / OCTETS_PAR_DOMAINE)


def reseaux_politique(p, zones):
    nets = list(p["reseaux"])
    for z in p["zones"]:
        if zones.get(z, {}).get("reseau") is not None:
            nets.append(str(zones[z]["reseau"]))
    return sorted(set(nets))


def effectives(conf, zones=None):
    """Politiques qui s'appliquent à au moins un réseau (« defaut » toujours) : une politique sans réseau
    (zone « invites » pas encore créée…) ne fait ni télécharger ni charger de liste."""
    zones = zones_reseau() if zones is None else zones
    return [p for p in conf["politiques"] if p["id"] == "defaut" or reseaux_politique(p, zones)]


# ------------------------------------------------------------------ IPv6 -> machine (audit FIL-3)
# Les politiques nomment des réseaux IPv4 (zones, adresses) : une machine stricte qui interroge le DNS par son adresse
# IPv6 globale, ULA ou de lien local ne se rattachait à rien. Chaque minute (commande « horaires »), les tables de
# voisinage de la box relient chaque adresse IPv6 voisine à l'adresse matérielle, donc à l'adresse IPv4, donc à la
# politique de la machine ; une nouvelle adresse déclenche une recompilation (au plus une toutes les 2 min).
# RGPD : seul le couple « adresse IPv6 -> politique » est gardé (pas d'adresse matérielle), 24 h après la dernière vue.
# DNS-IPV6-POSTES (10/12/2026) : filtrage par poste en IPv6 SANS jamais recharger Unbound.
# Avant : chaque adresse IPv6 vue d'un poste devenait une ligne « access-control-tag: <adresse>/128 » ; une adresse
# nouvelle (les extensions de confidentialité RFC 4941 en créent plusieurs par jour et par poste) = recompilation et
# rechargement COMPLET d'Unbound, ~5 s sans DNS pour tout le réseau (constaté au banc, passage 14 bis, W3).
# Maintenant : Unbound ne connaît qu'UN bloc fixe (/96) par politique (dans POSTES6_PREFIXE, routé en local sur la
# box, jamais sur le réseau) ; nft reconnaît le poste à son adresse MATÉRIELLE (« ether saddr ») et remplace la source
# de sa question DNS IPv6 par une adresse du bloc de sa politique (une par poste : débit DNS par poste gardé) (table inet ianpf_dns6, ensemble mis à jour à chaud). Une
# nouvelle adresse IPv6 ne change RIEN ; un changement de politique ne change qu'un élément nft. Poste non reconnu
# (adresse matérielle inconnue, poste derrière un autre routeur) : source inchangée -> union des catégories (fermé).
# Réseaux IPv6 nommés par une politique : jamais réécrits (leur politique s'applique). Mesuré en labo (Unbound
# 1.24.2, espaces réseau isolés) : 0 question sans réponse à 50 ms pendant 5 nouvelles adresses et un changement de
# politique, même processus Unbound. RGPD : aucune adresse matérielle ni IPv6 sur le disque (empreinte seulement) ;
# le journal nominatif (désactivé par défaut) voit l'adresse de la politique pour ces postes, pas celle du poste.
POSTES6_PREFIXE = os.environ.get("IANPF_POSTES6_PREFIXE", "fd1a:4e5f:ca7e::/64")
POSTES6 = os.path.join(DOSSIER, "postes6.json")
POSTES6_TABLE = "ianpf_dns6"
POSTES6_MAX = 4096
VOISINS6_ANCIEN = os.path.join(DOSSIER, "voisins6.json")   # ancien format (adresses IPv6 -> politique) : effacé


def reseau_politique6(pid):
    """Bloc IPv6 FIXE (/96) d'une politique dans POSTES6_PREFIXE : même politique -> même bloc. Seuls ces blocs sont
    dans la configuration d'Unbound (access-control-tag), jamais l'adresse d'un poste."""
    net = ipaddress.IPv6Network(POSTES6_PREFIXE)
    bits = 96 - net.prefixlen
    h = int(hashlib.sha256(("ianpf-politique:" + pid).encode()).hexdigest()[:16], 16) & ((1 << bits) - 1)
    return ipaddress.IPv6Network((int(net.network_address) + (h << 32), 96))


def adresse_poste6(pid, mac):
    """Adresse vue par Unbound pour un poste : bloc de sa politique + empreinte de son adresse matérielle. Une adresse
    DISTINCTE par poste : le débit DNS par adresse (ip-ratelimit, RES-13) reste par poste, pas par politique."""
    h = int(hashlib.sha256(("ianpf-poste:" + mac).encode()).hexdigest()[:8], 16) | 1
    return str(reseau_politique6(pid).network_address + h)


def postes_politiques(conf, zones=None):
    """{adresse matérielle: politique} des machines de la box (adresse matérielle -> adresse IPv4 -> politique),
    et réseaux IPv6 nommés par une politique (jamais réécrits). Rien si une seule politique."""
    zones = zones_reseau() if zones is None else zones
    pols = effectives(conf, zones)
    if len(pols) <= 1:
        return {}, []
    nets4, nets6 = [], []
    for p in pols:
        for n in reseaux_politique(p, zones):
            try:
                net = ipaddress.ip_network(n, strict=False)
            except ValueError:
                continue
            (nets4 if net.version == 4 else nets6).append((net, p["id"]))
    nets4.sort(key=lambda x: -x[0].prefixlen)
    t = C.tables_l2()
    # adresses IPv4 d'une machine : source la plus fraîche qui la connaît (table ARP > pont > inventaire passif) ;
    # plusieurs adresses IPv4 de politiques DIFFÉRENTES (renumérotation en cours, usurpation) -> pas de rattachement :
    # le poste reste sous l'union des catégories (fermé), jamais sous la politique la plus ouverte
    mac_ip4 = {}
    for source in (list(t.get("voisins", {}).items()), [(i, m) for i, m, _ in t.get("liens", [])],
                   [(i, m) for m, i in t.get("inventaire", {}).items()]):
        vus = {}
        for ip4, mac in source:
            if isinstance(mac, str) and re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", mac.lower()):
                vus.setdefault(mac.lower(), set()).add(ip4)
        for mac, ips in vus.items():
            mac_ip4.setdefault(mac, ips)
    out = {}
    for mac, ips in sorted(mac_ip4.items()):
        pids = set()
        for ip4 in ips:
            try:
                a4 = ipaddress.IPv4Address(ip4)
            except ValueError:
                continue
            pids.add(next((pid for n, pid in nets4 if a4 in n), "defaut"))
        if len(pids) == 1:
            out[mac] = pids.pop()
        if len(out) >= POSTES6_MAX:
            break
    return out, sorted(str(n) for n, _p in nets6)


def directs6():
    """Préfixes IPv6 RACCORDÉS DIRECTEMENT à la box (routes « proto kernel » de son espace réseau) + lien local. Seuls
    les postes de ces préfixes sont reconnus par leur adresse matérielle : derrière un autre routeur, l'adresse
    matérielle vue est celle du routeur, jamais celle du poste -> source gardée (réseaux IPv6 des politiques, sinon
    union, fermé)."""
    out = ["fe80::/10"]
    for l in C._sortie(["ip", "-6", "-o", "route", "show", "proto", "kernel"]).splitlines()[:256]:
        try:
            n = ipaddress.IPv6Network(l.split()[0], strict=False)
        except (ValueError, IndexError):
            continue
        if 32 <= n.prefixlen <= 128 and not (n.is_multicast or n.is_link_local or n.is_loopback) \
                and not n.subnet_of(ipaddress.IPv6Network(POSTES6_PREFIXE)) and str(n) not in out:
            out.append(str(n))
    return out


def texte_nft_postes6(macs, nets6, directs=("fe80::/10",)):
    """Table nft complète (remplacée d'un bloc : jamais d'état intermédiaire)."""
    l = [f"table inet {POSTES6_TABLE} {{}}", f"delete table inet {POSTES6_TABLE}", f"table inet {POSTES6_TABLE} {{"]
    l.append("  set explicites6 { type ipv6_addr; flags interval;" + (" elements = { " + ", ".join(nets6) + " };" if nets6 else "") + " }")
    l.append("  set directs6 { type ipv6_addr; flags interval; elements = { " + ", ".join(directs) + " }; }")
    el = ", ".join(f"{m} : {adresse_poste6(p, m)}" for m, p in sorted(macs.items()))
    l.append("  map pol6 { type ether_addr : ipv6_addr;" + (f" elements = {{ {el} }};" if el else "") + " }")
    l.append("  chain snat_dns { type nat hook input priority 100; policy accept;")
    # P16S-R8 (10/12/2026) : question adressée au LIEN LOCAL de la box (fe80::/10) jamais re-sourcée : la réponse (de
    # fe80::box vers le bloc fd1a:… routé sur lo) ne pouvait plus repartir après la traduction inverse (R8 / M10 :
    # aucune réponse). Ces questions gardent leur source fe80 -> union de toutes les politiques (fermé, audit M10).
    l.append("    meta nfproto ipv6 meta l4proto { tcp, udp } th dport 53 ip6 daddr != fe80::/10 ip6 saddr @directs6 ip6 saddr != @explicites6 snat ip6 to ether saddr map @pol6")
    l.append("  }")
    l.append("}")
    return "\n".join(l) + "\n"


def nft_postes6(texte):
    try:
        r = subprocess.run(C.dans_netns(["nft", "-f", "-"]), input=texte, capture_output=True, text=True, timeout=30)
        return r.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def table_postes6_presente():
    try:
        return subprocess.run(C.dans_netns(["nft", "list", "table", "inet", POSTES6_TABLE]), capture_output=True, timeout=15).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def route_postes6():
    """Route LOCALE des adresses de politique (les réponses d'Unbound y reviennent avant que nft rende l'adresse du
    poste) : idempotente, sur « lo » de l'espace réseau de la box."""
    try:
        subprocess.run(C.dans_netns(["ip", "-6", "route", "replace", "local", POSTES6_PREFIXE, "dev", "lo"]), capture_output=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        pass


def voisins_maj(maintenant=None):
    """Appelée chaque minute (espace réseau de la box) : met à jour la table nft des postes. JAMAIS de recompilation
    ni de rechargement d'Unbound. Renvoie True si la table a été (ré)écrite."""
    maintenant = time.time() if maintenant is None else maintenant
    if os.path.exists(VOISINS6_ANCIEN):          # ancien format : adresses IPv6 des postes sur le disque -> effacé
        try:
            os.unlink(VOISINS6_ANCIEN)
        except OSError:
            pass
    conf = lire_conf_web()
    try:
        macs, nets6 = postes_politiques(conf)
    except Exception as e:      # jamais d'arrêt du minuteur pour un relevé raté
        journal("postes IPv6 non relevés :", type(e).__name__)
        return False
    if not macs and not nets6:
        if table_postes6_presente():
            nft_postes6(f"table inet {POSTES6_TABLE} {{}}\ndelete table inet {POSTES6_TABLE}\n")
            ecrire_json(POSTES6, {"empreinte": "", "n": 0, "t": int(maintenant)}, 0o600)
            return True
        return False
    texte = texte_nft_postes6(macs, nets6, directs6())
    emp_ = hashlib.sha256(texte.encode()).hexdigest()
    route_postes6()
    if lire_json(POSTES6, {}).get("empreinte") == emp_ and table_postes6_presente():
        return False
    if not nft_postes6(texte):
        journal("table nft des postes IPv6 refusée")
        return False
    ecrire_json(POSTES6, {"empreinte": emp_, "n": len(macs), "t": int(maintenant)}, 0o600)
    return True


def compiler(conf, banc=False):
    """Écrit les zones RPZ et le texte du fichier Unbound. Renvoie (texte, etat)."""
    zones = zones_reseau()
    conf = {**conf, "politiques": effectives(conf, zones)}
    cfg = C.lire_conf()
    box_ip = cfg.get("BOX_IP", "")
    page = conf["reponse"] == "page" and C.ipv4(box_ip)
    action = box_ip if page else "nx"
    tailles = {c: lire_json(os.path.join(LISTES, f"{c}.json"), {}).get("n") for c in CATALOGUE}
    for c in CATALOGUE:
        if tailles[c] is None and os.path.isfile(os.path.join(LISTES, f"{c}.txt")):
            tailles[c] = sum(1 for _ in open(os.path.join(LISTES, f"{c}.txt"), "rb"))
    toujours = {c for p in conf["politiques"] for c, m in p["categories"].items() if m == "toujours"}
    horaires = [(p["id"], c) for p in conf["politiques"] for c, m in p["categories"].items() if m == "horaire"]
    # budget mémoire : chaque zone chargée compte (une catégorie à horaires est chargée une fois par politique)
    besoin = {c: tailles[c] or 0 for c in toujours}
    for _pid, c in horaires:
        besoin[c] = besoin.get(c, 0) + (tailles[c] or 0)
    budget, refusees = budget_domaines(conf), []
    for c in sorted(besoin, key=lambda x: -besoin[x]):
        if sum(besoin.values()) <= budget:
            break
        refusees.append(c)
        besoin.pop(c)
    absentes = sorted(c for c in set(toujours) | {c for _p, c in horaires} if not tailles.get(c))
    utilisables = {c for c in besoin if tailles.get(c)}
    os.makedirs(ZONES, exist_ok=True)
    attendues = set()
    for c in sorted(utilisables):
        chemin, source = os.path.join(ZONES, f"c-{c}.zone"), os.path.join(LISTES, f"{c}.txt")
        signature = f"{os.path.getmtime(source)}:{os.path.getsize(source)}:{action}"
        sig = chemin[:-5] + ".sig"
        if not (os.path.isfile(chemin) and _lire(sig) == signature):     # grosse liste inchangée : pas réécrite
            ecrire_zone(chemin, lignes_liste(source), action)
            ecrire(sig, signature, 0o644)
        attendues.update((chemin, sig))

    serveur, clauses, tags, h_zones, table = [], [], [], [], []
    def_tags = []

    def tag_pol(pid):
        return f"ianpf_p_{pid}"

    pol_tags = {}
    for p in conf["politiques"]:
        t = []
        if p["blanche"] or p["noire"] or any(m == "horaire" and c in utilisables for c, m in p["categories"].items()):
            t.append(tag_pol(p["id"]))
        t += [f"ianpf_c_{c}" for c, m in p["categories"].items() if m == "toujours" and c in utilisables]
        pol_tags[p["id"]] = t
        tags += t
    for p in conf["politiques"]:
        pid = p["id"]
        if p["blanche"]:
            chemin = os.path.join(ZONES, f"b-{pid}.zone")
            ecrire_zone(chemin, sorted(inverser(d) for d in p["blanche"]), "passe")
            attendues.add(chemin)
            clauses.append(("b", pid, None, chemin))
        if p["noire"]:
            chemin = os.path.join(ZONES, f"n-{pid}.zone")
            ecrire_zone(chemin, sorted(inverser(d) for d in p["noire"]), action)
            attendues.add(chemin)
            clauses.append(("n", pid, None, chemin))
    for pid, c in horaires:
        if c in utilisables:
            clauses.append(("h", pid, c, os.path.join(ZONES, f"c-{c}.zone")))
    for c in sorted(utilisables & toujours):
        clauses.append(("c", None, c, os.path.join(ZONES, f"c-{c}.zone")))
    ordre = {"b": 0, "n": 1, "h": 2, "c": 3}
    clauses.sort(key=lambda x: ordre[x[0]])

    t = ["# Généré par ianpf_categories.py — NE PAS MODIFIER À LA MAIN (régénéré à chaque changement).",
         "# Filtrage web par catégories. Listes : UT1, Université Toulouse Capitole (F. Prigent), CC BY-SA 4.0.",
         "server:"]
    tous_tags = sorted(set(tags))
    if tous_tags:
        t.append(f'  define-tag: "{" ".join(tous_tags)}"')
    for p in conf["politiques"]:
        if p["id"] == "defaut":
            nets = [cfg.get("BOX_RESEAU", "")] + reseaux_generiques()
            nets = [n for n in nets if n]
            # audit filtrage M10 : le lien local IPv6 (fe80::/10) ne se rattache à aucune machine ; une machine soumise à
            # une politique plus stricte l'utilisait pour retomber sur « defaut ». Il porte l'UNION des étiquettes de
            # toutes les politiques (le plus restrictif s'applique à tous, par ce seul chemin)
            # (catégories bloquées « toujours » de toutes les politiques ; jamais les étiquettes ianpf_p_* d'une autre
            # politique, qui portent aussi sa liste BLANCHE et débloqueraient au lieu de bloquer)
            union = sorted(set(pol_tags.get("defaut", [])) | {x for v in pol_tags.values() for x in v if x.startswith("ianpf_c_")})
            # audit FIL-3 (M10 incomplet) : même chose pour TOUS les réseaux IPv6 servis (préfixes globaux et ULA du pont,
            # RESEAUX_INTERNES6), pas seulement fe80::/10 : une adresse IPv6 globale ne rattachait la machine à rien et
            # la faisait retomber sur « defaut ». Chaque adresse IPv6 RATTACHÉE à sa machine (même adresse matérielle
            # que son adresse IPv4) reçoit exactement la politique de cette machine : DNS-IPV6-POSTES, nft remplace sa source
            # par l'adresse fixe de sa politique ; une machine non reconnue reçoit l'union (fermé).
            for n in nets:
                et = union if ":" in n else pol_tags["defaut"]
                if et:
                    t.append(f'  access-control-tag: {n} "{" ".join(et)}"')
            table += [[n, "defaut"] for n in nets]
            if len(conf["politiques"]) > 1:
                # DNS-IPV6-POSTES : UN bloc fixe par politique (nft y ramène la source des postes reconnus par
                # leur adresse matérielle) ; jamais l'adresse d'un poste : rien à recompiler quand elle change
                for p2 in conf["politiques"]:
                    b6 = str(reseau_politique6(p2["id"]))
                    t.append(f"  access-control: {b6} allow")
                    if pol_tags[p2["id"]]:
                        t.append(f'  access-control-tag: {b6} "{" ".join(pol_tags[p2["id"]])}"')
                    table.append([b6, p2["id"]])
            continue
        for n in reseaux_politique(p, zones):
            t.append(f"  access-control: {n} allow")
            if pol_tags[p["id"]]:
                t.append(f'  access-control-tag: {n} "{" ".join(pol_tags[p["id"]])}"')
            table.append([n, p["id"]])
    banc_zone = os.path.join(ZONES, "banc-web.zone")
    if banc:
        # Noms de test servis par une zone faisant autorité « pour l'amont » (comme un vrai site sur Internet) :
        # des local-data passeraient AVANT les zones RPZ dans Unbound et masqueraient le blocage par catégorie.
        # « transparent » lève la zone spéciale « test. » (NXDOMAIN par défaut) sans répondre à la place de l'amont.
        t += ['  # --- banc : noms de test (MODE=banc seulement), servis par la zone « auth-zone » plus bas',
              '  local-zone: "web-banc.test." transparent',
              '  domain-insecure: "web-banc.test."']
        tmp = banc_zone + ".tmp"
        with open(tmp, "w", encoding="ascii", newline="\n") as o:
            o.write("$ORIGIN web-banc.test.\n" + entete_zone())
            for n in ("adulte", "social", "jeu", "autorise", "lourd"):
                o.write(f"{n} A 198.51.100.80\n*.{n} A 198.51.100.80\n")   # sous-domaines (www…) comme un vrai site
        os.chmod(tmp, 0o644)
        os.replace(tmp, banc_zone)
        attendues.add(banc_zone)
    for genre, pid, c, chemin in clauses:
        nom = nom_zone(genre, c, pid)
        t += ["rpz:", f'  name: "{nom}"', f'  zonefile: "{chemin}"',
              f'  tags: "{tag_pol(pid) if genre != "c" else "ianpf_c_" + c}"']
        if genre == "b":
            t.append("  rpz-log: no")
        else:
            log = {"n": f"web:n:{pid}", "h": f"web:h:{pid}:{c}", "c": f"web:c:{c}"}[genre]
            t += ["  rpz-log: yes", f'  rpz-log-name: "{log}"']
        if genre == "h":
            h_zones.append({"zone": nom, "politique": pid, "categorie": c})
    if banc:
        t += ["auth-zone:", '  name: "web-banc.test."', f'  zonefile: "{banc_zone}"',
              "  for-downstream: no", "  for-upstream: yes", "  fallback-enabled: no"]
    texte = "\n".join(t) + "\n"
    # zones devenues inutiles : retirées (fichiers seulement ; Unbound ne les lit plus après rechargement)
    for f in os.listdir(ZONES):
        chemin = os.path.join(ZONES, f)
        if f.endswith((".zone", ".sig")) and chemin not in attendues:
            try:
                os.unlink(chemin)
            except OSError:
                pass
    etat = {"compile": int(time.time()), "reponse": "page" if page else "nxdomain", "horaires": h_zones,
            "table": table, "categories": sorted(utilisables), "refusees_memoire": sorted(refusees),
            "absentes": absentes, "budget": budget, "charge": sum(besoin.values())}
    return texte, etat


def _lire(chemin):
    try:
        return open(chemin, encoding="utf-8").read()
    except OSError:
        return None


def integre():
    try:
        return CHEMIN_INCLUDE in open(UNBOUND_CONF, encoding="utf-8").read()
    except OSError:
        return False


def verifier_conf(texte):
    """unbound-checkconf sur la configuration COMPLÈTE dans laquelle le nouveau fichier remplace l'actuel."""
    if not integre():
        return True      # pas encore intégré à unbound-ianpf.conf : rien à casser
    with tempfile.TemporaryDirectory(dir=DOSSIER, prefix=".verif-") as tmp:
        inc = os.path.join(tmp, "categories.conf")
        with open(inc, "w", encoding="utf-8") as f:
            f.write(texte)
        complet = open(UNBOUND_CONF, encoding="utf-8").read().replace(CHEMIN_INCLUDE, inc)
        cc = os.path.join(tmp, "unbound.conf")
        with open(cc, "w", encoding="utf-8") as f:
            f.write(complet)
        os.chmod(tmp, 0o755)
        for x in (inc, cc):
            os.chmod(x, 0o644)
        try:
            r = subprocess.run([CHECKCONF, cc], capture_output=True, text=True, timeout=120)
        except (OSError, subprocess.TimeoutExpired):
            return False
        if r.returncode != 0:
            journal("unbound-checkconf :", (r.stdout + r.stderr)[-400:])
        return r.returncode == 0


def controle(*args, delai=60):
    try:
        r = subprocess.run([CONTROLE, "-c", UNBOUND_CONF, *args], capture_output=True, text=True, timeout=delai)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0 and "error" not in r.stdout.lower()


def noms_rpz(texte):
    return re.findall(r'(?m)^rpz:\s*\n\s*name:\s*"([^"]+)"', texte or "")


def zones_rpz(texte):
    """{nom: fichier} des blocs « rpz: » d'une configuration Unbound."""
    z = {}
    for bloc in re.split(r"(?m)^(?=\S)", texte or ""):
        if bloc.startswith("rpz:"):
            n = re.search(r'(?m)^\s*name:\s*"([^"]+)"', bloc)
            f = re.search(r'(?m)^\s*zonefile:\s*"([^"]+)"', bloc)
            if n and f:
                z[n.group(1)] = f.group(1)
    return z


def empreintes_zones(zones):
    """{nom: SHA-256 du fichier de zone, ou None s'il est absent ou illisible}."""
    e = {}
    for nom, f in zones.items():
        try:
            with open(f, "rb") as x:
                e[nom] = hashlib.sha256(x.read()).hexdigest()
        except OSError:
            e[nom] = None
    return e


def recharger_unbound(ancien=None, nouveau=None, avant=None):
    """Prise en compte des étiquettes et des zones : sans couper le service si possible.
    P8 suite (10/12/2026) : configuration INCHANGÉE (seul le contenu de listes a changé) -> chaque zone modifiée est
    rechargée À CHAUD (« auth_zone_reload ») : ni rechargement complet (DNS muet le temps de relire TOUTES les zones,
    menaces comprises), ni redémarrage. Échec à chaud -> évènement « important », puis rechargement complet (comme
    avant) : jamais une coupure silencieuse. « avant » = empreintes des zones AVANT compilation.
    Mesuré sur le banc (Unbound 1.24) : au « reload », une zone RPZ NOUVELLE est placée AVANT les zones déjà
    chargées — une liste blanche passait alors devant la zone des menaces (« menaces avant liste blanche »
    violé). Quand la liste des zones RPZ change, Unbound est donc redémarré (ordre du fichier garanti) ;
    sinon (contenu des listes seulement), simple rechargement."""
    if ancien is not None and nouveau is not None and noms_rpz(ancien) != noms_rpz(nouveau):
        subprocess.run(["systemctl", "try-restart", "ianpf-unbound"], capture_output=True, timeout=300)
        return "restart"
    if avant is not None and ancien is not None and ancien == nouveau:
        apres = empreintes_zones(zones_rpz(nouveau))
        changees = [n for n in apres if apres[n] != avant.get(n)]
        if not changees:
            return "inchange"
        ko = [n for n in changees if not controle("auth_zone_reload", n, delai=300)]
        if not ko:
            return "chaud"
        C.evenement("important", "dns", "box", "msg.dns_zone_rechargement_echec", auteur="agent",
                    zones=", ".join(ko)[:200])
    if controle("reload_keep_cache", delai=300) or controle("reload", delai=300):
        return "reload"
    subprocess.run(["systemctl", "try-restart", "ianpf-unbound"], capture_output=True, timeout=300)
    return "restart"


def appliquer(banc=None):
    """Compile depuis les listes validées, vérifie, installe, recharge, puis remet les horaires."""
    banc = (C.lire_conf().get("MODE") == "banc") if banc is None else banc
    with Verrou():
        conf = lire_conf_web()
        try:   # P8 suite : empreintes des zones AVANT compilation (rechargement à chaud des seules zones modifiées)
            avant = empreintes_zones(zones_rpz(open(INCLUDE, encoding="utf-8").read()))
        except OSError:
            avant = None
        for c in CATALOGUE:
            if any(c in p["categories"] for p in effectives(conf)):
                n = construire_categorie(c)
                if n is not None:
                    ecrire_json(os.path.join(LISTES, f"{c}.json"), {"n": n, "quand": int(time.time())}, 0o644)
        texte, etat = compiler(conf, banc=banc)
        ancien = ""
        try:
            ancien = open(INCLUDE, encoding="utf-8").read()
        except OSError:
            pass
        if not verifier_conf(texte):
            etat["erreur"] = "checkconf"
            ecrire_json(ETAT, {**lire_json(ETAT, {}), "erreur": "checkconf", "essai": int(time.time())}, 0o600)
            C.evenement("important", "web", "box", "web.msg.refus_unbound", auteur="agent")
            return False
        ecrire(INCLUDE, texte, 0o644)
        etat["integre"] = integre()
        etat["rechargement"] = recharger_unbound(ancien, texte, avant) if etat["integre"] else "non_integre"
        precedent = lire_json(ETAT, {})
        etat["maj"] = precedent.get("maj", {})
        ecrire_json(ETAT, etat, 0o600)
        if etat["refusees_memoire"]:
            C.evenement("important", "web", "box", "web.msg.memoire", auteur="agent",
                        categories=", ".join(etat["refusees_memoire"]), budget=str(etat["budget"]))
    horaires_maj(force=True)
    return True


def horaires_maj(force=False, maintenant=None):
    """Allume ou éteint chaque zone à horaires selon l'heure de la box (appelé chaque minute)."""
    etat = lire_json(ETAT, {})
    conf = lire_conf_web()
    plages = {p["id"]: p["horaires"] for p in conf["politiques"]}
    actifs, erreurs = {}, 0
    for h in etat.get("horaires", []):
        on = plage_active(plages.get(h["politique"], []), maintenant)
        actifs[h["zone"]] = on
        if not controle("rpz_enable" if on else "rpz_disable", h["zone"], delai=15):
            erreurs += 1
    precedent = lire_json(os.path.join(DOSSIER, "horaires.json"), {})
    if force or precedent.get("actifs") != actifs or erreurs:
        ecrire_json(os.path.join(DOSSIER, "horaires.json"), {"actifs": actifs, "quand": int(time.time()), "erreurs": erreurs}, 0o644)
    return actifs, erreurs


def maj(source_locale=None):
    """Téléchargement quotidien des listes UTILISÉES (aucune liste inutile n'est téléchargée)."""
    conf = lire_conf_web()
    utiles = sorted({n for p in effectives(conf) for c in p["categories"] for n in CATALOGUE[c]["ut1"]})
    rapport = {}
    for nom in utiles:
        ok, msg = maj_liste_ut1(nom, source_locale)
        rapport[nom] = {"ok": ok, "message": msg, "quand": int(time.time())}
        if not ok:
            C.evenement("important", "web", "box", "web.msg.liste_refusee", auteur="agent", liste=nom, motif=msg)
    with Verrou():
        e = lire_json(ETAT, {})
        e["maj"] = rapport
        ecrire_json(ETAT, e, 0o600)
    appliquer()
    return rapport

# ------------------------------------------------------------------ « ce domaine est-il bloqué ? »
def lire_menaces():
    out = set()
    try:
        for l in open(MENACES_ZONE, encoding="utf-8", errors="replace"):
            m = l.split()
            if len(m) >= 2 and m[1] == "CNAME" and not m[0].startswith(("*", "@", "$")):
                out.add(m[0].rstrip(".").lower())
    except OSError:
        pass
    return out


def tester(pid, domaine, maintenant=None):
    d = domaine_admin(domaine)
    if d is None:
        raise Refus("domaine")
    conf = lire_conf_web()
    pol = next((p for p in conf["politiques"] if p["id"] == pid), None)
    if pol is None:
        raise Refus("politique")
    etat = lire_json(ETAT, {})
    contient_cat = [c for c in CATALOGUE if os.path.isfile(os.path.join(LISTES, f"{c}.txt"))
                    and dans_liste(os.path.join(LISTES, f"{c}.txt"), d)]
    base = {"domaine": d, "politique": pid, "categories_du_domaine": contient_cat}
    men = lire_menaces()
    if any(s in men for s in suffixes(d)):
        return {**base, "verdict": "bloque", "raison": "menaces"}
    if any(s in pol["blanche"] for s in suffixes(d)):
        return {**base, "verdict": "autorise", "raison": "blanche"}
    if any(s in pol["noire"] for s in suffixes(d)):
        return {**base, "verdict": "bloque", "raison": "noire"}
    actives = set(etat.get("categories", []))
    for c in contient_cat:
        m = pol["categories"].get(c)
        if m == "toujours" and c in actives:
            return {**base, "verdict": "bloque", "raison": "categorie", "categorie": c}
        if m == "horaire" and c in actives:
            if plage_active(pol["horaires"], maintenant):
                return {**base, "verdict": "bloque", "raison": "horaire", "categorie": c}
            return {**base, "verdict": "autorise", "raison": "hors_horaire", "categorie": c}
    return {**base, "verdict": "autorise", "raison": "aucune"}

# ------------------------------------------------------------------ statistiques agrégées, journal nominatif
RE_RPZ_WEB = re.compile(r"rpz: applied \[web:(?P<g>[chn]):(?P<a>[a-z0-9_]+)(?::(?P<b>[a-z0-9_]+))?\] (?P<trig>\S+) (?P<act>\S+) "
                        r"(?P<ip>[0-9A-Fa-f:.]+)@\d+(?: (?P<q>\S+))?")


class Table:
    """Réseau source -> politique (plus long préfixe), d'après l'état compilé."""
    def __init__(self, lignes):
        self.l = []
        for n, p in lignes or []:
            try:
                self.l.append((ipaddress.ip_network(n, strict=False), p))
            except ValueError:
                pass
        self.l.sort(key=lambda x: -x[0].prefixlen)

    def politique(self, ip):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return "?"
        for n, p in self.l:
            if a.version == n.version and a in n:
                return p
        return "?"


def analyser(ligne, table):
    """Ligne du journal Unbound -> (politique, catégorie, ip, nom demandé) ou None."""
    m = RE_RPZ_WEB.search(ligne)
    if not m:
        return None
    g, a, b, ip = m.group("g"), m.group("a"), m.group("b"), m.group("ip")
    q = (m.group("q") or m.group("trig")).rstrip(".").lower()[:253]
    if g == "c":
        return table.politique(ip), a, ip, q
    if g == "h":
        return a, b or "?", ip, q
    return a, "liste_noire", ip, q


def ajouter_stat(stats, jour, pol, cat, n=1):
    j = stats.setdefault("jours", {}).setdefault(jour, {})
    j.setdefault(pol, {})
    j[pol][cat] = j[pol].get(cat, 0) + n


def purger_stats(stats, maintenant=None):
    limite = time.strftime("%Y-%m-%d", time.localtime((maintenant or time.time()) - JOURS_STATS * 86400))
    stats["jours"] = {k: v for k, v in stats.get("jours", {}).items() if k >= limite}
    return stats


def purger_journal(jours, maintenant=None):
    """Journal nominatif : lignes plus anciennes que « jours » retirées ; fichier supprimé si désactivé (jours=0)."""
    if jours <= 0:
        try:
            os.unlink(JOURNAL)
        except FileNotFoundError:
            pass
        return
    limite = (maintenant or time.time()) - jours * 86400
    try:
        lignes = open(JOURNAL, encoding="utf-8").read().splitlines()
    except OSError:
        return
    garde = []
    for l in lignes:
        try:
            if json.loads(l).get("ts", 0) >= limite:
                garde.append(l)
        except ValueError:
            continue
    ecrire(JOURNAL, "".join(x + "\n" for x in garde), 0o600)


RECENTS = collections.OrderedDict()      # (ip, nom) -> (catégorie, instant) : pour la page de blocage


def bonjour_page(conf):
    c = C.lire_conf()
    lang = c.get("LANGUE", "fr")
    return {"page": conf.get("reponse") == "page", "box_ip": c.get("BOX_IP", ""),
            "lang": lang if re.fullmatch(r"[a-z]{2}", lang or "") else "fr"}


def suivre():
    """Suit /var/log/ianpf/unbound.log (comme l'agent) : compteurs agrégés, journal nominatif s'il est activé ;
    état de la page et blocages récents transmis au service SANS ROOT ianpf-blocage (pages())."""
    stats = purger_stats(lire_json(STATS, {"jours": {}}))
    etat_t, table, conf, conf_t = 0.0, Table([]), lire_conf_web(), 0.0
    sale, ecrit, purge = False, time.time(), 0.0
    canal = CanalPage()
    # box mise à jour sans réinstallation (pas encore d'utilisateur ianpf-blocage ni d'unité) : ancien comportement
    # (pages servies par ce processus), signalé ; « sudo ./install.sh » crée le service sans droits
    ancien_mode = {"blocage": None, "isolee": None} if canal.uid is None else None
    if ancien_mode is not None:
        journal("ianpf-blocage absent : pages servies par le suivi (root) jusqu'à la réinstallation")
        ancien_mode["isolee"] = demarrer_page("0.0.0.0", _port_env("PAGE_ISOLEE_PORT", 8090), isolee=True)
    pos, ino = None, None
    while True:
        try:
            maintenant = time.time()
            canal.accepter(lambda: bonjour_page(conf))   # bonjour calculé seulement à une connexion
            if maintenant - conf_t > 5:
                conf, conf_t = lire_conf_web(), maintenant
                try:
                    m = os.path.getmtime(ETAT)
                except OSError:
                    m = 0
                if m != etat_t:
                    etat_t, table = m, Table(lire_json(ETAT, {}).get("table", []))
                jn = conf["journal_nominatif"]
                if not jn["actif"] and os.path.exists(JOURNAL):
                    purger_journal(0)
                b = bonjour_page(conf)              # page oui/non, adresse, langue : renvoyés s'ils changent
                if b != canal.dernier:
                    canal.dernier = b
                    canal.envoyer(b)
                if ancien_mode is not None:
                    if b["page"] and ancien_mode["blocage"] is None:
                        ancien_mode["blocage"] = demarrer_page()
                    elif not b["page"] and ancien_mode["blocage"] is not None:
                        ancien_mode["blocage"].shutdown()
                        ancien_mode["blocage"].server_close()
                        ancien_mode["blocage"] = None
            if maintenant - purge > 3600:
                purge = maintenant
                purger_stats(stats)
                jn = conf["journal_nominatif"]
                purger_journal(jn["jours"] if jn["actif"] else 0)
            try:
                st = os.stat(UNBOUND_LOG)
            except OSError:
                time.sleep(2)
                continue
            if ino != st.st_ino or pos is None or st.st_size < pos:
                # premier passage : on part de la fin ; rotation ou troncature : on repart du début
                pos = st.st_size if pos is None else 0
                ino = st.st_ino
            if st.st_size > pos:
                with open(UNBOUND_LOG, "rb") as f:
                    f.seek(pos)
                    bloc = f.read(min(st.st_size - pos, 4 * 1024 * 1024))
                coupe = bloc.rfind(b"\n")
                if coupe >= 0:
                    pos += coupe + 1
                    lignes = bloc[:coupe].decode("utf-8", "replace").splitlines()
                    nominatif = []
                    for l in lignes:
                        r = analyser(l, table)
                        if not r:
                            continue
                        pol, cat, ip, q = r
                        ajouter_stat(stats, time.strftime("%Y-%m-%d"), pol, cat)
                        sale = True
                        if conf["reponse"] == "page":      # minimisation : seulement si la page est servie
                            if ancien_mode is not None:
                                RECENTS[(ip, q)] = (cat, maintenant)
                                if len(RECENTS) > 5000:
                                    RECENTS.popitem(last=False)
                            else:
                                canal.envoyer({"r": [ip, q, cat]})
                        if conf["journal_nominatif"]["actif"]:
                            nominatif.append(json.dumps({"ts": int(maintenant), "ip": ip, "nom": q, "categorie": cat,
                                                         "politique": pol}, ensure_ascii=False))
                    if nominatif:
                        fd = os.open(JOURNAL, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o600)
                        with os.fdopen(fd, "a", encoding="utf-8") as f:
                            f.write("".join(x + "\n" for x in nominatif))
            if sale and time.time() - ecrit > 5:
                ecrire_json(STATS, stats, 0o600)
                sale, ecrit = False, time.time()
            time.sleep(0.5)
        except Exception as e:      # le suivi ne doit jamais s'arrêter sur une ligne inattendue
            journal("suivre :", type(e).__name__, str(e)[:200])
            time.sleep(2)


def resume_stats(jours=30):
    stats = lire_json(STATS, {"jours": {}})
    limite = time.strftime("%Y-%m-%d", time.localtime(time.time() - jours * 86400))
    tot = {}
    for j, pols in stats.get("jours", {}).items():
        if j < limite:
            continue
        for p, cats in pols.items():
            for c, n in cats.items():
                tot.setdefault(p, {})
                tot[p][c] = tot[p].get(c, 0) + int(n)
    return tot

# ------------------------------------------------------------------ pages HTTP SANS ROOT (durcissement 07/12)
# Le serveur HTTP (requêtes venues de n'importe quel poste du réseau) ne tourne plus en root : unité
# ianpf-blocage, utilisateur ianpf-blocage, seule capacité CAP_NET_BIND_SERVICE (port 80), aucun accès à
# /etc/ianpf ni à /var/lib/ianpf. Le suivi root (suivre) lui transmet, par une socket Unix qu'IL écoute
# (/run/ianpf-categories/page.sock, appelant vérifié par SO_PEERCRED), l'état de la page (« page » ou non),
# l'adresse de la box, la langue et les blocages récents (adresse, nom, catégorie : en mémoire seulement,
# 5 minutes, comme avant ; rien sur disque ; seulement si la réponse « page » est choisie). Le service sans
# droits ne peut rien demander au root : il ne fait que lire. Page des machines isolées : PAGE_ISOLEE_PORT
# (le pare-feu y redirige http://BOX_IP/ des SEULES machines isolées), texte générique sans motif ni adresse.
PAGE_SOCK = os.environ.get("IANPF_PAGE_SOCK", "/run/ianpf-categories/page.sock")
# audit SYS-1 / D-SYS-1b : jetons ACME HTTP-01 (certbot --webroot -w ACME_WEBROOT), lus en lecture seule par le
# service sans droits. Le dossier n'existe que tant que la méthode HTTP-01 est choisie (créé par le service root) ;
# tant qu'il existe, BOX_IP:80 écoute même sans page de blocage. Ouverture depuis Internet : « --acme on » (nft).
ACME_WEBROOT = os.environ.get("IANPF_ACME_WEBROOT", "/run/ianpf-acme")
ACME_PREFIXE = "/.well-known/acme-challenge/"
RE_JETON_ACME = re.compile(r"[A-Za-z0-9_-]{1,128}")
TAILLE_JETON_MAX = 1024


def acme_actif():
    return os.path.isdir(os.path.join(ACME_WEBROOT, ".well-known", "acme-challenge"))


def jeton_acme(chemin):
    """Contenu du jeton demandé (octets) ou None. Chemin EXACT « /.well-known/acme-challenge/<jeton> », jeton
    [A-Za-z0-9_-] seulement (ni « / », ni « . », ni « % », ni requête) : aucun parcours de dossier possible. Ouverture
    sans suivre de lien (dossier et fichier), fichier ordinaire de taille bornée, lecture seule."""
    if not chemin.startswith(ACME_PREFIXE):
        return None
    jeton = chemin[len(ACME_PREFIXE):]
    if not RE_JETON_ACME.fullmatch(jeton):
        return None
    dfd = fd = None
    try:
        dfd = os.open(os.path.join(ACME_WEBROOT, ".well-known", "acme-challenge"),
                      os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
        fd = os.open(jeton, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0), dir_fd=dfd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > TAILLE_JETON_MAX:
            return None
        return os.read(fd, TAILLE_JETON_MAX)
    except (OSError, NotImplementedError, TypeError):
        return None
    finally:
        for x in (fd, dfd):
            if x is not None:
                os.close(x)
UTILISATEUR_PAGE = "ianpf-blocage"
RECENTS_DUREE = 300


def textes_page(lang=None):
    lang = lang or C.lire_conf().get("LANGUE", "fr")
    t = {}
    for code in ("fr", "en", lang):
        if re.fullmatch(r"[a-z]{2}", code or ""):
            t.update(lire_json(os.path.join(LANGUES_WEB, f"{code}.json"), {}))
    return (lang if re.fullmatch(r"[a-z]{2}", lang or "") else "fr"), t


def _gabarit(lang, titre, corps):
    e = html.escape
    return (f'<!doctype html><html lang="{e(lang)}"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1"><title>{e(titre)}</title>'
            '<style>body{font-family:system-ui,sans-serif;max-width:40rem;margin:3rem auto;padding:0 1rem;color:#1f2937;background:#fff}'
            'h1{font-size:1.4rem}code{background:#f3f4f6;padding:.1rem .3rem}small{color:#6b7280}</style></head><body>'
            f'<h1>{e(titre)}</h1>{corps}</body></html>').encode("utf-8")


def page_html(hote, ip, lang=None):
    lang, t = textes_page(lang)
    cat = None
    for s_ in [hote] + suffixes(hote):
        r = RECENTS.get((ip, s_))
        if r and time.time() - r[1] < RECENTS_DUREE:
            cat = r[0]
            break
    libelle = t.get(f"web.cat.{cat}", cat) if cat else t.get("web.page.inconnue", "?")
    e = html.escape
    return _gabarit(lang, t.get("web.page.titre", "Site bloqué"),
                    f'<p>{e(t.get("web.page.texte", "")).replace("{categorie}", "<b>" + e(libelle) + "</b>")}</p>'
                    f'<p><code>{e(hote)}</code></p><p><small>{e(t.get("web.page.aide", ""))}</small></p>')


LANGUES_UE = ("bg", "cs", "da", "de", "el", "en", "es", "et", "fi", "fr", "ga", "hr", "hu", "it", "lt", "lv", "mt",
              "nl", "pl", "pt", "ro", "sk", "sl", "sv")


def langue_isolee(accept_language, lang_interface=None):
    """Langue de la page des machines isolées : celle du navigateur (Accept-Language, poids q respectés) si elle
    fait partie des 24 langues de l'UE et que son fichier existe, sinon celle de l'interface (LANGUE), sinon
    l'anglais. Rien n'est conservé (ni l'en-tête, ni l'adresse de la machine)."""
    def dispo(code):
        return code in LANGUES_UE and os.path.isfile(os.path.join(LANGUES_WEB, f"{code}.json"))
    choix = []
    for i, morceau in enumerate(str(accept_language or "")[:400].split(",")[:20]):
        code, _s, params = morceau.strip().partition(";")
        code = code.strip().lower().split("-")[0]
        q = 1.0
        m = re.search(r"q\s*=\s*([01](?:\.[0-9]{0,3})?)", params)
        if m:
            q = float(m.group(1))
        if re.fullmatch(r"[a-z]{2}", code) and q > 0:
            choix.append((-q, i, code))
    for _q, _i, code in sorted(choix):
        if dispo(code):
            return code
    if re.fullmatch(r"[a-z]{2}", lang_interface or "") and dispo(lang_interface):
        return lang_interface
    return "en"


def page_isolee_html(lang=None):
    """Page d'information d'une machine isolée : aucun motif, aucune adresse, aucun lien vers l'administration."""
    lang, t = textes_page(lang)
    e = html.escape
    return _gabarit(lang, t.get("web.isolee.titre", "Cet appareil est isolé du réseau"),
                    "<p>" + e(t.get("web.isolee.texte", "Par précaution, le pare-feu a coupé l'accès de cet appareil "
                                                         "au réseau et à Internet après un comportement suspect.")) + "</p>"
                    "<p><b>" + e(t.get("web.isolee.consigne", "Ne l'éteignez pas, ne le débranchez pas et prévenez votre "
                                                              "responsable informatique : lui seul peut le libérer après "
                                                              "vérification.")) + "</b></p>"
                    "<p><small>" + e(t.get("web.isolee.aide", "Cette page est la seule chose que cet appareil peut encore "
                                                              "joindre.")) + "</small></p>")


def demarrer_page(box_ip=None, port=80, isolee=False, lang=None, page=True):
    """Serveur HTTP minimal (GET/HEAD) : page de blocage (BOX_IP:80) ou page des machines isolées. Sur BOX_IP:80,
    sert aussi les jetons ACME (D-SYS-1b) ; page=False : jetons ACME seulement, 404 pour le reste."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    box_ip = box_ip if box_ip is not None else C.lire_conf().get("BOX_IP", "")
    if not (C.ipv4(box_ip) or (isolee and box_ip == "0.0.0.0")):
        return None
    langue = {"v": lang}
    mode = {"page": page}

    class Page(BaseHTTPRequestHandler):
        timeout = 5
        server_version = "IA-N"
        sys_version = ""

        def log_message(self, *a):     # pas de journal nominatif ici
            pass

        def _texte(self, code, corps):
            self.send_response(code)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(corps)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(corps)

        def do_GET(self):
            if not isolee and (self.path.startswith(ACME_PREFIXE) or not mode["page"]):
                j = jeton_acme(self.path) if self.path.startswith(ACME_PREFIXE) else None
                return self._texte(200, j) if j is not None else self._texte(404, b"")
            if isolee:   # langue du navigateur de la machine isolée, sinon celle de l'interface, sinon anglais
                corps, code = page_isolee_html(langue_isolee(self.headers.get("Accept-Language"), langue["v"])), 200
            else:
                hote = (self.headers.get("Host") or "").split(":")[0].strip().lower()[:253]
                hote = hote if RE_DOMAINE.fullmatch(hote or "-") else "?"
                corps, code = page_html(hote, self.client_address[0], langue["v"]), 403
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(corps)))
            self.send_header("Cache-Control", "no-store")
            if isolee:
                self.send_header("Vary", "Accept-Language")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(corps)

        do_HEAD = do_GET

    class Serveur(ThreadingHTTPServer):
        daemon_threads = True
        request_queue_size = 32

    try:
        s = Serveur((box_ip, port), Page)
    except OSError as e:
        journal(f"page {'des machines isolées' if isolee else 'de blocage'} : port {port} indisponible :", e)
        return None
    s.langue = langue
    s.mode = mode
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


class CanalPage:
    """Côté root (suivre) : socket Unix écoutée ; seul l'utilisateur ianpf-blocage est servi (SO_PEERCRED).
    Envois non bloquants : un client lent ou plein est déconnecté (il se reconnecte), jamais d'attente."""

    def __init__(self, chemin=None, uid=None):
        self.chemin, self.clients, self.srv, self.uid, self.dernier = chemin or PAGE_SOCK, [], None, uid, None
        if self.uid is None:
            try:
                import pwd
                self.uid = pwd.getpwnam(UTILISATEUR_PAGE).pw_uid
            except (ImportError, KeyError):
                self.uid = None
        try:
            os.makedirs(os.path.dirname(self.chemin), mode=0o755, exist_ok=True)
            if os.path.lexists(self.chemin):
                os.unlink(self.chemin)
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.bind(self.chemin)
            os.chmod(self.chemin, 0o666)        # tout le monde peut se connecter, seul ianpf-blocage est servi
            s.listen(4)
            s.setblocking(False)
            self.srv = s
        except OSError as e:
            journal("page : socket", self.chemin, "indisponible :", e)

    def accepter(self, bonjour):
        while self.srv is not None:
            try:
                c, _a = self.srv.accept()
            except OSError:
                return
            try:
                uid = struct.unpack("3i", c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))[1]
            except OSError:
                uid = -1
            if self.uid is None or uid != self.uid or len(self.clients) >= 4:
                c.close()
                continue
            c.setblocking(False)
            self.clients.append(c)
            self.envoyer(bonjour() if callable(bonjour) else bonjour, [c])

    def envoyer(self, msg, cibles=None):
        b = (json.dumps(msg, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        for c in list(cibles if cibles is not None else self.clients):
            try:
                ok = c.send(b) == len(b)
            except OSError:
                ok = False
            if not ok:
                try:
                    c.close()
                except OSError:
                    pass
                if c in self.clients:
                    self.clients.remove(c)


def _port_env(cle, defaut, mini=1024):
    try:
        v = int(os.environ.get(cle, str(defaut)).strip().strip('"') or defaut)
    except ValueError:
        return defaut
    return v if mini <= v <= 65535 else defaut


def _ajuster_blocage(blocage, etat, port):
    """BOX_IP:80 écoute si la page de blocage est choisie OU si un renouvellement ACME HTTP-01 est préparé (dossier
    des jetons présent) ; la page ne s'affiche que si elle est choisie."""
    voulu = etat["page"] or acme_actif()
    if voulu and blocage is None:
        blocage = demarrer_page(etat["box_ip"], port, lang=etat["lang"], page=etat["page"])
    elif not voulu and blocage is not None:
        blocage.shutdown()
        blocage.server_close()
        blocage = None
    if blocage is not None:
        blocage.mode["page"] = etat["page"]
    return blocage


def pages():
    """Service SANS ROOT : page des machines isolées (toujours) + page de blocage (BOX_IP:80, seulement si la
    réponse « page » est choisie ; état reçu du suivi root)."""
    if hasattr(os, "geteuid") and os.geteuid() == 0 and not os.environ.get("IANPF_PAGE_ROOT_PERMIS"):
        raise SystemExit("ianpf-blocage : refus de servir le réseau en root (unité ianpf-blocage)")
    port_iso = _port_env("PAGE_ISOLEE_PORT", 8090)
    port_blocage = _port_env("IANPF_PAGE_PORT_BLOCAGE", 80, mini=1)   # essais hors banc : port non privilégié
    lang = os.environ.get("LANGUE", "fr").strip().strip('"')
    etat = {"page": False, "box_ip": os.environ.get("BOX_IP", "").strip().strip('"'),
            "lang": lang if re.fullmatch(r"[a-z]{2}", lang) else "fr"}
    iso = demarrer_page(os.environ.get("IANPF_PAGE_ISOLEE_ECOUTE", "0.0.0.0"), port_iso, isolee=True, lang=etat["lang"])
    if iso is None:
        raise SystemExit(f"ianpf-blocage : port {port_iso} indisponible")
    print(f"ianpf-blocage : page des machines isolées sur le port {port_iso}", file=sys.stderr, flush=True)
    blocage = None
    while True:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.settimeout(10)
            s.connect(PAGE_SOCK)
            tampon = b""
            while True:
                blocage = _ajuster_blocage(blocage, etat, port_blocage)
                try:
                    b = s.recv(65536)
                except socket.timeout:
                    continue
                if not b:
                    break
                tampon += b
                if len(tampon) > 1_000_000:          # flux anormal : on repart de zéro
                    break
                while b"\n" in tampon:
                    ligne, tampon = tampon.split(b"\n", 1)
                    try:
                        m = json.loads(ligne[:65536].decode("utf-8"))
                    except (ValueError, UnicodeDecodeError):
                        continue
                    if not isinstance(m, dict):
                        continue
                    r = m.get("r")
                    if isinstance(r, list) and len(r) == 3 and all(isinstance(x, str) for x in r):
                        RECENTS[(r[0][:64], r[1][:253])] = (r[2][:40], time.time())
                        if len(RECENTS) > 5000:
                            RECENTS.popitem(last=False)
                    if isinstance(m.get("lang"), str) and re.fullmatch(r"[a-z]{2}", m["lang"]):
                        etat["lang"] = m["lang"]
                        iso.langue["v"] = m["lang"]
                        if blocage is not None:
                            blocage.langue["v"] = m["lang"]
                    if isinstance(m.get("box_ip"), str) and C.ipv4(m["box_ip"]):
                        etat["box_ip"] = m["box_ip"]
                    if isinstance(m.get("page"), bool):
                        etat["page"] = m["page"]
                        blocage = _ajuster_blocage(blocage, etat, port_blocage)
        except OSError as e:
            journal("ianpf-blocage : suivi root injoignable :", type(e).__name__)
        finally:
            s.close()
        time.sleep(3)

# ------------------------------------------------------------------ service root : action « web »
DERNIERE_MAJ = {"t": 0.0}


def _ecrire_conf(conf, auteur, quoi):
    ecrire_json(CONF, conf, 0o640)
    C.evenement("info", "admin", "box", "web.msg.politique", auteur=auteur, quoi=quoi)


def etat_pour_interface():
    conf = lire_conf_web()
    etat = lire_json(ETAT, {})
    h = lire_json(os.path.join(DOSSIER, "horaires.json"), {}).get("actifs", {})
    cat = []
    for c, d in CATALOGUE.items():
        m = lire_json(os.path.join(LISTES, f"{c}.json"), {})
        cat.append({"id": c, "taille": m.get("n") or d["taille"], "mesuree": bool(m.get("n")), "lourde": bool(d.get("lourde")),
                    "ut1": d["ut1"], "quand": m.get("quand", 0)})
    pols = []
    for p in conf["politiques"]:
        pols.append({**p, "horaire_actif": plage_active(p["horaires"]),
                     "zones_horaires": {x["categorie"]: h.get(x["zone"]) for x in etat.get("horaires", []) if x["politique"] == p["id"]}})
    zones = [{"id": k, "nom": v["nom"], "reseau": str(v["reseau"]) if v["reseau"] else "", "type": v["type"]}
             for k, v in zones_reseau().items()]
    return {"politiques": pols, "catalogue": cat, "zones": zones, "reponse": conf["reponse"],
            "journal_nominatif": conf["journal_nominatif"], "stats7": resume_stats(7), "stats30": resume_stats(30),
            "etat": {k: etat.get(k) for k in ("compile", "refusees_memoire", "absentes", "budget", "charge", "integre",
                                               "rechargement", "erreur", "maj")},
            "attribution": ATTRIBUTION, "mode_pont": lire_reseau().get("mode", "pont") != "routeur",
            "journal_lignes": _compter(JOURNAL)}


def _compter(chemin):
    try:
        return sum(1 for _ in open(chemin, "rb"))
    except OSError:
        return 0


def action(p):
    """Liste fermée d'opérations (appelée par agent/ianpf_action.py, action « web »). Chaque paramètre est
    revalidé ici. Retourne un dict ; « lancer » : opération longue à exécuter en unité passagère."""
    if not isinstance(p, dict):
        raise Refus("parametre")
    op = p.get("op")
    if op == "etat":
        return etat_pour_interface()
    if op == "tester":
        pid, dom = p.get("politique"), p.get("domaine")
        if not isinstance(pid, str) or not RE_ID.fullmatch(pid) or not isinstance(dom, str) or len(dom) > 300:
            raise Refus("parametre")
        return {"resultat": tester(pid, dom)}
    if op == "politique":
        nouvelle = p.get("politique")
        if not isinstance(nouvelle, dict):
            raise Refus("parametre")
        conf = lire_conf_web()
        pols = [x for x in conf["politiques"] if x["id"] != nouvelle.get("id")]
        pols.append(nouvelle)
        conf = valider_conf({**conf, "politiques": pols})
        _ecrire_conf(conf, "administrateur", str(nouvelle.get("id"))[:16])
        return {"lancer": "appliquer"}
    if op == "supprimer":
        pid = p.get("id")
        if not isinstance(pid, str) or not RE_ID.fullmatch(pid) or pid == "defaut":
            raise Refus("parametre")
        conf = lire_conf_web()
        if not any(x["id"] == pid for x in conf["politiques"]):
            raise Refus("politique")
        conf = valider_conf({**conf, "politiques": [x for x in conf["politiques"] if x["id"] != pid]})
        _ecrire_conf(conf, "administrateur", "suppression " + pid)
        return {"lancer": "appliquer"}
    if op == "reglages":
        conf = lire_conf_web()
        rep, actif, jours = p.get("reponse"), p.get("journal_actif"), p.get("journal_jours")
        if rep not in ("nxdomain", "page") or not isinstance(actif, bool) or not isinstance(jours, int) \
                or isinstance(jours, bool) or not JOURS_JOURNAL[0] <= jours <= JOURS_JOURNAL[1]:
            raise Refus("parametre")
        avant = conf["journal_nominatif"]["actif"]
        conf = valider_conf({**conf, "reponse": rep, "journal_nominatif": {"actif": actif, "jours": jours}})
        _ecrire_conf(conf, "administrateur", "reglages")
        if actif != avant:      # trace : qui a activé ou coupé le journal nominatif, et pour combien de jours
            C.evenement("important" if actif else "info", "admin", "box",
                        "web.msg.journal_on" if actif else "web.msg.journal_off", auteur="administrateur", jours=str(jours))
        if not actif:
            purger_journal(0)
        return {"lancer": "appliquer" if rep != lire_json(ETAT, {}).get("reponse") else None}
    if op == "maj":
        if time.time() - DERNIERE_MAJ["t"] < 600:
            raise Refus("trop_tot")
        DERNIERE_MAJ["t"] = time.time()
        return {"lancer": "maj"}
    raise Refus("parametre")

# ------------------------------------------------------------------ ligne de commande
def main(argv):
    if len(argv) < 2:
        print(__doc__ or "usage : maj | appliquer | horaires | suivre | tester <politique> <domaine> | stats")
        return 2
    cmd = argv[1]
    if cmd == "maj":
        src = None
        if "--source-locale" in argv:
            i = argv.index("--source-locale")
            src = argv[i + 1] if i + 1 < len(argv) else None
            if not src or not os.path.isdir(src):
                print("dossier source introuvable")
                return 2
        print(json.dumps(maj(src), ensure_ascii=False, indent=1))
        return 0
    if cmd == "appliquer":
        return 0 if appliquer() else 1
    if cmd == "horaires":
        # audit FIL-3 : adresses IPv6 rattachées à leur machine (minuteur de la minute seulement, pas au démarrage)
        if "--attendre" not in argv:
            try:
                voisins_maj()
            except Exception as e:
                journal("voisins IPv6 :", type(e).__name__)
        # --attendre : juste après le démarrage d'Unbound (ExecStartPost), sa prise de commande n'est pas
        # encore ouverte : on réessaie 30 s au plus (sinon le minuteur de la minute suivante rattrape)
        for _i in range(30 if "--attendre" in argv else 1):
            _a, err = horaires_maj(force=True)
            if not err:
                return 0
            if "--attendre" in argv:
                time.sleep(1)
        return 1
    if cmd == "suivre":
        suivre()
        return 0
    if cmd == "pages":
        pages()
        return 0
    if cmd == "tester" and len(argv) >= 4:
        try:
            print(json.dumps(tester(argv[2], argv[3]), ensure_ascii=False))
        except Refus as e:
            print(json.dumps({"erreur": e.code}))
            return 1
        return 0
    if cmd == "stats":
        print(json.dumps(lire_json(STATS, {"jours": {}}), ensure_ascii=False, indent=1))
        return 0
    print("commande inconnue")
    return 2


if __name__ == "__main__":
    # P32F / AA-M1 (vérification de 9646e3b) : appel égaré hors root = sortie propre AVANT toute écriture
    if sys.argv[1:2] != ["pages"]:
        sys.modules["ianpf_variables"].exiger_root("ianpf_categories.py")
    sys.exit(main(sys.argv))
