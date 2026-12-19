#!/usr/bin/env python3
# IA-N Pare-feu — BLOCAGE PAR PAYS (géo-filtrage) : base, politique, compilation nftables.
#
# Base des pays : DB-IP « IP to Country Lite » (https://db-ip.com), licence Creative Commons
# Attribution 4.0 (CC BY 4.0). Attribution exigée, affichée dans l'interface et la documentation :
#     <a href="https://db-ip.com">IP Geolocation by DB-IP</a>
# (PAS MaxMind GeoLite2 : licence d'utilisation propriétaire.)
# Fichier mensuel https://download.db-ip.com/free/dbip-country-lite-AAAA-MM.csv.gz, sans en-tête,
# une plage par ligne « début,fin,code pays ISO 3166-1 alpha-2 », IPv4 et IPv6 mêlées.
#
# Téléchargement SÛR : HTTPS imposé (aussi après redirection), taille plafonnée (compressé et
# décompressé), contrôle de format ligne par ligne (plages valides, non chevauchantes), contrôle de
# volume (lignes, pays, couverture IPv4) et de VARIATION par rapport à la base en place : à la moindre
# anomalie, la nouvelle base est refusée et l'ancienne GARDÉE. Rien n'est jamais exécuté du fichier.
#
# Mise en œuvre : table nftables SÉPARÉE « inet ianpf_pays », rechargée en UNE transaction (tout ou rien),
# sans jamais toucher à la table « ianpf » du pare-feu :
#   - chaîne « entrant », crochet prerouting, priorité -150 (après le suivi de connexions -200, avant la
#     traduction d'adresses -100 et avant le pare-feu, priorité 0) : connexions NOUVELLES venant d'Internet ;
#     couvre à la fois ce qui traverse la box (redirection de ports) et ce qui vise la box (VPN) ;
#   - chaîne « sortant », crochet forward, priorité -10 (avant le filtre 0 et l'inspection Suricata 10) :
#     connexions NOUVELLES des zones vers Internet.
#   Seuls drop / reject et des compteurs y figurent : un « accept » dans une autre table ne court-circuite
#   jamais les autres tables (chaque chaîne de base est parcourue) ; un drop, lui, est définitif.
#   Aucun crochet « output » : le trafic de la box elle-même (mises à jour, portail, DNS amont, listes)
#   n'est JAMAIS filtré, et ses réponses (ct established) non plus.
#   Jamais concernés (ensemble « proteges ») : réseau local et réseaux internes, VPN de la box, passerelle,
#   adresse de la box, DNS internes et amont, serveur mail, adresses du portail ElectroniSafe, des mises à
#   jour et des alertes, plages privées et réservées.
# Mode pont : l'origine et la destination viennent des repères posés par la table « bridge ianpf »
# (bits 4-7 = port d'entrée, 0x10 Internet ; bits 0-3 = port de sortie, 0x1 Internet). Si cette table
# est absente, rien ne correspond : RIEN n'est bloqué (jamais de blocage aveugle) et une alerte est levée.
# Mode routeur (/etc/ianpf/reseau.json, « mode »: « routeur ») : interfaces WAN et zones du fichier.
#
# Usage : ianpf_pays.py appliquer | retirer | maj [--force] | importer <csv[.gz]> [--essai] | etat
#                       | compiler (affiche les règles sans les charger) | compteurs
#         ianpf_action.py appelle action(p) (liste fermée d'opérations, paramètres revalidés ici).
# RGPD : aucune donnée personnelle ; la base ne contient que des plages d'adresses et des codes pays.
#        Les compteurs sont des totaux par pays, sans adresse. Le journal du noyau (option) contient les
#        adresses des connexions refusées, avec la même rotation que les autres journaux du pare-feu.
# Licence : GPL-3.0-or-later
import gzip, hashlib, ipaddress, json, os, re, shutil, socket, subprocess, sys, tempfile, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ianpf_commun as C

try:
    import fcntl
except ImportError:          # relecture hors Linux
    fcntl = None

POLITIQUE = os.environ.get("IANPF_PAYS_CONF", "/etc/ianpf/pays.json")
DOSSIER = os.environ.get("IANPF_PAYS_DIR", "/var/lib/ianpf/pays")
ACTUELLE = os.path.join(DOSSIER, "actuelle")
PRECEDENTE = os.path.join(DOSSIER, "precedente")
CUMUL = os.path.join(DOSSIER, "compteurs.json")
ETAT = os.path.join(DOSSIER, "etat.json")
VERROU = "/run/ianpf-pays.verrou"
RESEAU_JSON = os.environ.get("IANPF_RESEAU", "/etc/ianpf/reseau.json")
PORTAIL_JSON = "/etc/ianpf/portail.json"
TABLE = "ianpf_pays"
URL_MODELE = "https://download.db-ip.com/free/dbip-country-lite-{mois}.csv.gz"
URL_ATTRIBUTION = "https://db-ip.com"
ATTRIBUTION = "IP Geolocation by DB-IP"
LICENCE_BASE = "CC BY 4.0"
UA = "IA-N Pare-feu-pays/1.0"
TAILLE_GZ_MAX = 64 * 1024 * 1024          # fichier compressé (≈ 8 Mo en 2026)
TAILLE_CSV_MAX = 400 * 1024 * 1024        # décompressé (≈ 30 Mo en 2026) : bombe de décompression refusée
LIGNES_MIN = 100_000                      # base réelle : ≈ 600 000 lignes
LIGNES_MAX = 3_000_000                    # au-delà : refus (fichier piégé de lignes vides)
PAYS_MIN = 200                            # base réelle : ≈ 250 codes
COUV4_MIN = 2_500_000_000                 # adresses IPv4 couvertes (≈ 3,7 milliards attribuées)
VARIATION = (0.5, 2.0)                    # lignes et pays : ni divisés par 2, ni doublés d'un mois à l'autre
ERREURS_MAX = 0.001                       # au plus 0,1 % de lignes illisibles (0 pour une petite base)
ELEMENTS_MAX = 400_000                    # plages chargées dans nftables (mémoire d'une petite box)
PAQUET = 2000                             # éléments par commande « add element »
PRIO_ENTRANT, PRIO_SORTANT = -150, -10
RE_CC = re.compile(r"[A-Z]{2}")
RE_SERVICE = re.compile(r"(tcp|udp)/(\d{1,5})(?:-(\d{1,5}))?")
RE_ID = re.compile(r"[a-z][a-z0-9_]{0,15}")
RE_IFACE = re.compile(r"[A-Za-z0-9_.-]{1,15}")
ZONES_PONT = {"pc": 0x20, "cameras": 0x30, "serveurs": 0x40, "autre": 0x50}
VPN_BOX = "10.98.0.0/24"
# plages jamais géolocalisées ni bloquées (privées, bouclage, lien local, partagées, multidiffusion, réservées)
SPECIALES = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
             "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"]
# + MAJ_URL, ALERTE_NTFY, portail.json. (Pas download.db-ip.com : servi par un CDN partagé avec d'autres sites ;
# inutile de toute façon, le trafic de la box elle-même n'est jamais filtré.)
# 09/12/2026 : plus AUCUN nom ElectroniSafe par défaut. Avant, chaque recompilation des règles demandait
# portail.electronisafe.cloud au DNS, même sur une box jamais reliée (promesse : rien ne part avant la liaison).
# Le portail n'est résolu que si la box est RELIÉE (portail.json complet) : voir hotes_portail().
HOTES_BOX = []
RE_JETON_PORTAIL = re.compile(r"[A-Za-z0-9_-]{32,128}")
RE_SITE_PORTAIL = re.compile(r"[a-z0-9_-]{4,40}")

# Continents (repris des régions de l'ONU M.49, Amériques coupées en Nord / Sud ; Russie en Europe).
# Noms traduits dans ui/langues/pays/<langue>.json (clés pays.continent.<code>, noms CLDR).
CONTINENTS = {
    "EU": "AD AL AT AX BA BE BG BY CH CZ DE DK EE ES FI FO FR GB GG GI GR HR HU IE IM IS IT JE LI LT LU LV MC MD "
          "ME MK MT NL NO PL PT RO RS RU SE SI SJ SK SM UA VA XK",
    "AF": "AO BF BI BJ BW CD CF CG CI CM CV DJ DZ EG EH ER ET GA GH GM GN GQ GW IO KE KM LR LS LY MA MG ML MR MU "
          "MW MZ NA NE NG RE RW SC SD SH SL SN SO SS ST SZ TD TG TN TZ UG YT ZA ZM ZW",
    "AS": "AE AF AM AZ BD BH BN BT CN CY GE HK ID IL IN IQ IR JO JP KG KH KP KR KW KZ LA LB LK MM MN MO MV MY NP "
          "OM PH PK PS QA SA SG SY TH TJ TL TM TR TW UZ VN YE",
    "NA": "AG AI AW BB BL BM BQ BS BZ CA CR CU CW DM DO GD GL GP GT HN HT JM KN KY LC MF MQ MS MX NI PA PM PR SV "
          "SX TC TT US VC VG VI",
    "SA": "AR BO BR CL CO EC FK GF GS GY PE PY SR UY VE",
    "OC": "AS AU CC CK CX FJ FM GU HM KI MH MP NC NF NR NU NZ PF PG PN PW SB TK TO TV UM VU WF WS",
    "AN": "AQ BV TF",
}
CONTINENT_DE = {cc: k for k, v in CONTINENTS.items() for cc in v.split()}
UE27 = "AT BE BG CY CZ DE DK EE ES FI FR GR HR HU IE IT LT LU LV MT NL PL PT RO SE SI SK".split()

# Préréglages : ils cochent des cases dans l'interface, rien n'est enregistré sans l'administrateur.
#  - ue_vpn : le VPN de la box (WireGuard, UDP 51820) n'accepte que les 27 pays de l'Union européenne.
#  - pays_risque : proposition MODESTE et NEUTRE, entrant seulement (rien de bloqué en sortie) : pays
#    d'origine des personnes et entités inscrites au régime de sanctions cyber de l'UE (décision PESC
#    2019/797, règlement (UE) 2019/796). Critère public, à revoir à chaque mise à jour de ce régime.
PREREGLAGES = {
    "ue_vpn": {"entrant": {"seulement": UE27, "services": ["udp/51820"]}},
    "pays_risque": {"entrant": {"bloques": ["CN", "KP", "RU"]}},
}
POLITIQUE_VIDE = {"version": 1, "actif": False,
                  "entrant": {"bloques": [], "seulement": [], "services": []},
                  "sortant": {"bloques": [], "zones": [], "journal": True},
                  "liste_blanche": []}


class Refus(Exception):
    """Refus propre : seul ce code court remonte à l'interface."""
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class Verrou:
    """Un seul chargement / téléchargement à la fois (verrou non bloquant au-delà de 120 s)."""
    def __enter__(self):
        self.f = open(VERROU, "a")
        if fcntl:
            fin = time.monotonic() + 120
            while True:
                try:
                    fcntl.flock(self.f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError:
                    if time.monotonic() > fin:
                        self.f.close()
                        raise Refus("occupe")
                    time.sleep(0.5)
        return self

    def __exit__(self, *a):
        if fcntl:
            fcntl.flock(self.f, fcntl.LOCK_UN)
        self.f.close()

# ------------------------------------------------------------------ fichiers
def lire_json(chemin, defaut, maxi=4 * 1024 * 1024):
    try:
        if os.path.islink(chemin) or os.path.getsize(chemin) > maxi:
            return defaut
        with open(chemin, encoding="utf-8") as f:
            v = json.load(f)
    except (OSError, ValueError):
        return defaut
    return v if isinstance(v, type(defaut)) else defaut


def ecrire_json(chemin, v, mode=0o640):
    os.makedirs(os.path.dirname(chemin), exist_ok=True)
    tmp = chemin + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(v, f, ensure_ascii=False, indent=1)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, chemin)


def journal(gravite, cle, **params):
    """Journal de la box (clé de traduction pays.msg.*) ; ne fait jamais échouer l'opération."""
    try:
        C.evenement(gravite, "pays", "box", cle, auteur="box", **params)
    except Exception as e:   # journal indisponible : on continue (message sur la sortie d'erreur)
        print(f"journal impossible : {e}", file=sys.stderr)
    if gravite == "critique":
        try:
            C.prevenir("blocage par pays", C.texte_fr(cle, params))
        except Exception:
            pass


def banc():
    return C.lire_conf().get("MODE") == "banc"

# ------------------------------------------------------------------ politique
def _codes(v, maxi=260):
    if not isinstance(v, list) or len(v) > maxi:
        raise Refus("parametre")
    out = []
    for c in v:
        if not isinstance(c, str) or not RE_CC.fullmatch(c) or c == "ZZ":
            raise Refus("parametre")
        if c not in out:
            out.append(c)
    return sorted(out)


def _services(v):
    if not isinstance(v, list) or len(v) > 32:
        raise Refus("parametre")
    out = []
    for s in v:
        m = RE_SERVICE.fullmatch(s) if isinstance(s, str) else None
        if not m:
            raise Refus("service")
        a, b = int(m.group(2)), int(m.group(3) or m.group(2))
        if not 1 <= a <= b <= 65535:
            raise Refus("service")
        n = f"{m.group(1)}/{a}" + (f"-{b}" if b != a else "")
        if n not in out:
            out.append(n)
    return out


def _reseaux(v, maxi=1024):
    if not isinstance(v, list) or len(v) > maxi:
        raise Refus("parametre")
    out = []
    for x in v:
        try:
            n = ipaddress.ip_network(str(x).strip(), strict=False)
        except ValueError:
            raise Refus("adresse")
        if (n.version == 4 and n.prefixlen < 8) or (n.version == 6 and n.prefixlen < 16):
            raise Refus("adresse")
        s = str(n.network_address) if n.prefixlen == n.max_prefixlen else str(n)
        if s not in out:
            out.append(s)
    return out


def valider_politique(p):
    """Politique normalisée (dict) ou Refus. Champs inconnus ignorés, valeurs revalidées une à une."""
    if not isinstance(p, dict):
        raise Refus("parametre")
    e, s = p.get("entrant", {}), p.get("sortant", {})
    if not isinstance(e, dict) or not isinstance(s, dict):
        raise Refus("parametre")
    zones = s.get("zones", [])
    if not isinstance(zones, list) or len(zones) > 32 or not all(isinstance(z, str) and RE_ID.fullmatch(z) for z in zones):
        raise Refus("parametre")
    actif, journal_ = p.get("actif", False), s.get("journal", True)
    if not isinstance(actif, bool) or not isinstance(journal_, bool):
        raise Refus("parametre")
    return {"version": 1, "actif": actif,
            "entrant": {"bloques": _codes(e.get("bloques", [])), "seulement": _codes(e.get("seulement", [])),
                        "services": _services(e.get("services", []))},
            "sortant": {"bloques": _codes(s.get("bloques", [])), "zones": sorted(set(zones)), "journal": journal_},
            "liste_blanche": _reseaux(p.get("liste_blanche", []))}


def lire_politique():
    p = lire_json(POLITIQUE, {})
    try:
        return valider_politique(p) if p else json.loads(json.dumps(POLITIQUE_VIDE))
    except Refus:
        journal("critique", "pays.msg.politique_illisible", fichier=POLITIQUE)
        return json.loads(json.dumps(POLITIQUE_VIDE))


def rien_a_faire(pol):
    e, s = pol["entrant"], pol["sortant"]
    return not pol["actif"] or not (e["bloques"] or e["seulement"] or s["bloques"])

# ------------------------------------------------------------------ base des pays
def _plage(a, b, version):
    """Texte nftables d'une plage (entiers inclus)."""
    f = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
    return str(f(a)) if a == b else f"{f(a)}-{f(b)}"


class _TropLongue(bytes):
    pass


LIGNE_TROP_LONGUE = _TropLongue(b"")


def _lignes_bornees(flux, maxi=256):
    """Lignes d'au plus « maxi » octets : une ligne géante (fichier piégé) n'est jamais gardée en mémoire ;
    au-delà de TAILLE_CSV_MAX octets lus (décompressés) : refus (bombe de décompression)."""
    octets = nb = 0
    while True:
        l = flux.readline(maxi)
        if not l:
            return
        octets += len(l)
        nb += 1
        if nb > LIGNES_MAX:                   # millions de lignes vides : refus rapide, pas de calcul sans fin
            raise Refus("trop_gros")
        if len(l) == maxi and not l.endswith(b"\n"):
            while True:                       # reste de la ligne jeté morceau par morceau
                r = flux.readline(65536)
                octets += len(r)
                if octets > TAILLE_CSV_MAX:
                    raise Refus("trop_gros")
                if not r or r.endswith(b"\n"):
                    break
            yield LIGNE_TROP_LONGUE
            continue
        if octets > TAILLE_CSV_MAX:
            raise Refus("trop_gros")
        yield l


def lire_csv(flux, essai=False):
    """Analyse « début,fin,CC » ligne par ligne. Retourne (plages {(version, cc): [(a, b)]}, stats).
    Refus si format, taille, chevauchement ou proportion d'erreurs anormaux."""
    plages, lignes, erreurs = {}, 0, 0
    for brut in _lignes_bornees(flux):
        if brut is LIGNE_TROP_LONGUE:
            lignes += 1
            erreurs += 1
            continue
        l = brut.decode("utf-8", "replace").strip()
        if not l or l.startswith("#"):
            continue
        lignes += 1
        mots = [m.strip().strip('"') for m in l.split(",")]
        try:
            if len(mots) != 3 or not RE_CC.fullmatch(mots[2]):
                raise ValueError
            a, b = ipaddress.ip_address(mots[0]), ipaddress.ip_address(mots[1])
            if a.version != b.version or int(a) > int(b):
                raise ValueError
        except ValueError:
            erreurs += 1
            continue
        if mots[2] == "ZZ":          # adresses non attribuées / réservées : jamais un « pays »
            continue
        plages.setdefault((a.version, mots[2]), []).append((int(a), int(b)))
    if lignes == 0 or erreurs > ERREURS_MAX * lignes:
        raise Refus("format")
    # chevauchements entre plages (tous pays confondus) : base incohérente, refusée
    for version in (4, 6):
        toutes = sorted(x for (v, _cc), l in plages.items() if v == version for x in l)
        for (a1, b1), (a2, _b2) in zip(toutes, toutes[1:]):
            if a2 <= b1:
                raise Refus("chevauchement")
    # fusion des plages contiguës d'un même pays
    fusion, couv4 = {}, 0
    for k, l in plages.items():
        l.sort()
        m = []
        for a, b in l:
            if m and a <= m[-1][1] + 1:
                m[-1] = (m[-1][0], max(b, m[-1][1]))
            else:
                m.append((a, b))
        fusion[k] = m
        if k[0] == 4:
            couv4 += sum(b - a + 1 for a, b in m)
    pays = sorted({cc for _v, cc in fusion})
    stats = {"lignes": lignes, "erreurs": erreurs, "pays": len(pays), "couverture_ipv4": couv4,
             "plages": sum(len(l) for l in fusion.values())}
    if not essai and (lignes < LIGNES_MIN or len(pays) < PAYS_MIN or couv4 < COUV4_MIN):
        raise Refus("volume")
    return fusion, stats


def meta_base(dossier=None):
    for d in ([dossier] if dossier else [ACTUELLE, PRECEDENTE]):
        m = lire_json(os.path.join(d, "meta.json"), {})
        if m.get("version") == 1:
            return d, m
    return None, {}


def ecrire_base(fusion, stats, source, empreinte, essai):
    """Écrit une NOUVELLE base à côté de l'actuelle ; ne remplace rien. Retourne son dossier."""
    os.makedirs(DOSSIER, exist_ok=True)
    nouvelle = tempfile.mkdtemp(prefix="nouvelle-", dir=DOSSIER)
    os.makedirs(os.path.join(nouvelle, "4"))
    os.makedirs(os.path.join(nouvelle, "6"))
    pays = {}
    for (version, cc), l in sorted(fusion.items()):
        with open(os.path.join(nouvelle, str(version), cc), "w", encoding="ascii") as f:
            f.write("".join(_plage(a, b, version) + "\n" for a, b in l))
        pays.setdefault(cc, [0, 0])[0 if version == 4 else 1] = len(l)
    ecrire_json(os.path.join(nouvelle, "meta.json"),
                {"version": 1, "source": source, "sha256": empreinte, "quand": int(time.time()), "essai": essai,
                 "licence": LICENCE_BASE, "attribution": ATTRIBUTION, "pays": pays, **stats}, 0o644)
    os.chmod(nouvelle, 0o755)
    return nouvelle


def controle_variation(stats, essai):
    _d, ancienne = meta_base(ACTUELLE)
    if essai or not ancienne or ancienne.get("essai"):
        return
    for cle in ("lignes", "pays"):
        a, n = ancienne.get(cle, 0), stats[cle]
        if a and not VARIATION[0] * a <= n <= VARIATION[1] * a:
            raise Refus("variation")


def installer(nouvelle):
    """actuelle -> precedente, nouvelle -> actuelle (deux renommages ; meta_base retombe sur precedente)."""
    if os.path.isdir(PRECEDENTE):
        shutil.rmtree(PRECEDENTE)
    if os.path.isdir(ACTUELLE):
        os.rename(ACTUELLE, PRECEDENTE)
    os.rename(nouvelle, ACTUELLE)


def revenir():
    """Annule installer() : la base précédente redevient l'actuelle."""
    if not os.path.isdir(PRECEDENTE):
        return
    if os.path.isdir(ACTUELLE):
        shutil.rmtree(ACTUELLE)
    os.rename(PRECEDENTE, ACTUELLE)


def prendre_base(chemin, source, essai=False):
    """Fichier local (CSV ou CSV gzip) -> base vérifiée et installée ; ancienne gardée en cas d'échec."""
    if essai and not banc():
        raise Refus("banc_seulement")
    h = hashlib.sha256()
    with open(chemin, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    with open(chemin, "rb") as f:
        gz = f.read(2) == b"\x1f\x8b"
    nouvelle = None
    try:
        with (gzip.open(chemin, "rb") if gz else open(chemin, "rb")) as flux:
            fusion, stats = lire_csv(flux, essai)
        controle_variation(stats, essai)
        nouvelle = ecrire_base(fusion, stats, source, h.hexdigest(), essai)
        installer(nouvelle)
        nouvelle = None
    except (OSError, EOFError, gzip.BadGzipFile) as e:
        journal("important", "pays.msg.base_refusee", motif="lecture", detail=str(e)[:120])
        raise Refus("format")
    except Refus as r:
        journal("important", "pays.msg.base_refusee", motif=r.code, detail=source[:120])
        raise
    finally:
        if nouvelle and os.path.isdir(nouvelle):
            shutil.rmtree(nouvelle, ignore_errors=True)
    journal("info", "pays.msg.base_installee", pays=stats["pays"], plages=stats["plages"], source=source[:120])
    return stats


def mois_a_essayer():
    t = time.gmtime()
    a, m = t.tm_year, t.tm_mon
    pa, pm = (a, m - 1) if m > 1 else (a - 1, 12)
    return [f"{a:04d}-{m:02d}", f"{pa:04d}-{pm:02d}"]   # le mois en cours paraît dans ses premiers jours


def telecharger(dest):
    for mois in mois_a_essayer():
        url = URL_MODELE.format(mois=mois)
        try:
            r = subprocess.run(["curl", "-fsSL", "--proto", "=https", "--proto-redir", "=https", "--max-redirs", "3",
                                "--connect-timeout", "30", "-m", "900", "--max-filesize", str(TAILLE_GZ_MAX),
                                "-A", UA, "-o", dest, url], capture_output=True, text=True, timeout=960)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if r.returncode == 0 and 0 < os.path.getsize(dest) <= TAILLE_GZ_MAX:
            return url
    return None


def maj(force=False):
    """Téléchargement mensuel. Sans politique active (et sans --force), ne télécharge rien."""
    if not force and rien_a_faire(lire_politique()):
        return {"fait": False, "raison": "inactif"}
    with Verrou():
        d = tempfile.mkdtemp(prefix="dl-", dir="/var/tmp")
        try:
            f = os.path.join(d, "base.csv.gz")
            url = telecharger(f)
            if not url:
                journal("important", "pays.msg.telechargement", detail="download.db-ip.com")
                raise Refus("telechargement")
            with open(f, "rb") as x:
                if x.read(2) != b"\x1f\x8b":
                    raise Refus("format")
            stats = prendre_base(f, url)
        finally:
            shutil.rmtree(d, ignore_errors=True)
        ecrire_json(os.path.join(DOSSIER, "derniere-maj.json"), {"quand": int(time.time()), "url": url}, 0o644)
        try:
            _appliquer()
        except Refus as r:   # base neuve inutilisable (règles refusées) : retour à l'ancienne, règles inchangées
            revenir()
            journal("critique", "pays.msg.base_annulee", motif=r.code)
            raise
    return {"fait": True, **stats}

# ------------------------------------------------------------------ réseau : mode, zones, adresses protégées
def lire_reseau():
    r = lire_json(RESEAU_JSON, {})
    return r if r.get("mode") in ("pont", "routeur") else {"mode": "pont"}


def selecteurs(reseau):
    """(condition « vient d'Internet », {zone: condition « de cette zone vers Internet »}) en syntaxe nft."""
    if reseau.get("mode") == "routeur":
        wans = []
        for w in reseau.get("wan", []) if isinstance(reseau.get("wan"), list) else []:
            for k in ("interface", "port"):   # « interface » (ex. ppp0 en PPPoE) prime sur le port
                i = w.get(k) if isinstance(w, dict) else None
                if isinstance(i, str) and RE_IFACE.fullmatch(i):
                    wans.append(i)
                    break
        if not wans:
            raise Refus("reseau")
        ens = "{ " + ", ".join(f'"{i}"' for i in sorted(set(wans))) + " }"
        zones = {}
        for z in reseau.get("zones", []) if isinstance(reseau.get("zones"), list) else []:
            if not isinstance(z, dict) or not RE_ID.fullmatch(str(z.get("id", ""))):
                continue
            # audit filtrage M1 : en mode routeur, le trafic d'une zone ENTRE dans la box par le PONT de la zone
            # (br-<id>, ianpf_reseau.nom_pont), jamais par le port physique ni le VLAN qui en sont membres
            i = z.get("interface") if isinstance(z.get("interface"), str) else "br-" + z["id"]
            if RE_IFACE.fullmatch(i) and i not in wans:
                zones[z["id"]] = f'iifname "{i}" oifname {ens}'
        return f"iifname {ens}", zones, f"iifname != {ens} oifname {ens}"
    zones = {z: f"meta mark & 0xf0 == 0x{m:x} meta mark & 0x0f == 0x1" for z, m in ZONES_PONT.items()}
    return "meta mark & 0xf0 == 0x10", zones, "meta mark & 0xf0 != 0x10 meta mark & 0xf0 != 0x0 meta mark & 0x0f == 0x1"


RE_NOM_RESERVE = re.compile(r"(?:.*\.)?(?:test|example|invalid|localhost)\.?", re.I)


def _resoudre(hote, delai=5):
    # Passage 8 (09/12/2026) : sur le banc, chaque « appliquer » de la preuve pays demandait portail.electronisafe.cloud
    # au VRAI DNS de l'hôte (relevé direct, NOMS-DNS-HORS-LISTE). En MODE=banc, aucun nom réel n'est jamais résolu :
    # seulement les adresses et les noms réservés (RFC 2606/6761). Le faux portail du banc est joint par ADRESSE.
    if C.lire_conf().get("MODE") == "banc":
        try:
            return [str(ipaddress.ip_address(str(hote).strip("[]")))]
        except ValueError:
            if not RE_NOM_RESERVE.fullmatch(str(hote)):
                return []
    out = []

    def r():
        try:
            out.extend(i[4][0] for i in socket.getaddrinfo(hote, 443, proto=socket.IPPROTO_TCP))
        except OSError:
            pass
    t = threading.Thread(target=r, daemon=True)
    t.start()
    t.join(delai)
    return list(out)


def _hote_url(url):
    m = re.match(r"https://([A-Za-z0-9.-]{1,253})(?::\d{1,5})?(?:/|$)", str(url or ""))
    return m.group(1) if m else None


def hotes_portail(c=None):
    """Nom(s) du portail à protéger : SEULEMENT si la box est reliée (portail.json avec site et jeton valides) ET si
    PORTAIL_URL est renseigné ; sinon aucun (aucune requête DNS vers le portail d'une box non reliée)."""
    c = C.lire_conf() if c is None else c
    pj = lire_json(PORTAIL_JSON, {})
    if not isinstance(pj, dict) or not (RE_SITE_PORTAIL.fullmatch(str(pj.get("site", "")))
                                        and RE_JETON_PORTAIL.fullmatch(str(pj.get("jeton", "")))):
        return set()
    if not c.get("PORTAIL_URL", ""):
        return set()
    return {h for h in (_hote_url(c.get("PORTAIL_URL")), _hote_url(pj.get("url"))) if h}


def proteges(reseau):
    """Réseaux et adresses JAMAIS bloqués (ni en entrée ni en sortie), IPv4 et IPv6 fusionnés."""
    c = C.lire_conf()
    brut = list(SPECIALES) + [VPN_BOX]
    for k in ("BOX_RESEAU", "BOX_IP", "PASSERELLE", "RESEAUX_INTERNES", "DNS_INTERNES", "SERVEUR_MAIL", "LISTE_BLANCHE"):
        brut += c.get(k, "").replace(",", " ").split()
    brut += sorted(C.resolveurs_amont())
    for z in reseau.get("zones", []) if isinstance(reseau.get("zones"), list) else []:
        if isinstance(z, dict) and isinstance(z.get("adresse"), str):
            brut.append(z["adresse"])
    for w in reseau.get("wan", []) if isinstance(reseau.get("wan"), list) else []:
        if isinstance(w, dict):
            brut += [w.get("adresse") or "", w.get("passerelle") or ""] + [d for d in w.get("dns", []) if isinstance(d, str)]
    hotes = set(HOTES_BOX) | hotes_portail(c)
    for url in (c.get("MAJ_URL"), c.get("ALERTE_NTFY")):   # adresses écrites par l'administrateur, jamais par défaut
        h = _hote_url(url)
        if h:
            hotes.add(h)
    for h in sorted(hotes):
        brut += _resoudre(h)
    v4, v6 = [], []
    for x in brut:
        try:
            n = ipaddress.ip_network(str(x).split("%")[0].strip(), strict=False)
        except ValueError:
            continue
        (v4 if n.version == 4 else v6).append(n)
    return list(ipaddress.collapse_addresses(v4)), list(ipaddress.collapse_addresses(v6))

# ------------------------------------------------------------------ compilation nftables
def _txt(n):
    return str(n.network_address) if n.prefixlen == n.max_prefixlen else str(n)


def _plages_pays(base, version, cc):
    try:
        with open(os.path.join(base, str(version), cc), encoding="ascii") as f:
            return [l.strip() for l in f if l.strip()]
    except OSError:
        return []


def _union(base, version, codes):
    """Plages de plusieurs pays fusionnées (ensemble « seulement »)."""
    iv = []
    for cc in codes:
        for p in _plages_pays(base, version, cc):
            a, _, b = p.partition("-")
            iv.append((int(ipaddress.ip_address(a)), int(ipaddress.ip_address(b or a))))
    iv.sort()
    m = []
    for a, b in iv:
        if m and a <= m[-1][1] + 1:
            m[-1] = (m[-1][0], max(b, m[-1][1]))
        else:
            m.append((a, b))
    return [_plage(a, b, version) for a, b in m]


def compiler(pol, base, reseau=None):
    """Texte complet du fichier nft (une transaction) et résumé. Ne charge rien."""
    reseau = reseau or lire_reseau()
    wan_in, zones_sel, toutes_zones = selecteurs(reseau)
    p4, p6 = proteges(reseau)
    blanche = [ipaddress.ip_network(x, strict=False) for x in pol["liste_blanche"]]
    b4 = list(ipaddress.collapse_addresses(n for n in blanche if n.version == 4))
    b6 = list(ipaddress.collapse_addresses(n for n in blanche if n.version == 6))
    e, s = pol["entrant"], pol["sortant"]
    elements = {}                       # nom d'ensemble -> liste de textes
    sans_donnees = []
    for cc in sorted(set(e["bloques"]) | set(s["bloques"])):
        vide = True
        for v in (4, 6):
            l = _plages_pays(base, v, cc)
            if l:
                elements[f"p{v}_{cc}"] = l
                vide = False
        if vide:
            sans_donnees.append(cc)
    if e["seulement"]:
        for v in (4, 6):
            elements[f"seul{v}"] = _union(base, v, e["seulement"])
        if not elements["seul4"] and not elements["seul6"]:
            raise Refus("seul_vide")   # sinon tout serait refusé : jamais
    total = sum(len(l) for l in elements.values())
    if total > ELEMENTS_MAX:
        raise Refus("trop")
    elements.update({"proteges4": [_txt(n) for n in p4], "proteges6": [_txt(n) for n in p6],
                     "blanche4": [_txt(n) for n in b4], "blanche6": [_txt(n) for n in b6]})

    def ipx(v):
        return "ip" if v == 4 else "ip6"

    L = [f"table inet {TABLE}", f"delete table inet {TABLE}", f"table inet {TABLE} {{"]
    compteurs = {"blanche_entrant", "blanche_sortant"}
    compteurs |= {f"e_{cc}" for cc in e["bloques"]} | {f"s_{cc}" for cc in s["bloques"]}
    if e["seulement"]:
        compteurs.add("seul")
    for nom in sorted(compteurs):
        L.append(f"  counter {nom} {{ }}")
    for nom in sorted(elements):
        typ = "ipv4_addr" if nom[-1] == "4" or nom.startswith("p4_") else "ipv6_addr"
        L.append(f"  set {nom} {{ type {typ}; flags interval; auto-merge; }}")
    # refus d'une connexion sortante : TCP remis à zéro aussitôt (le poste n'attend pas), le reste jeté
    L += ["  chain refus {", "    meta l4proto tcp reject with tcp reset", "    drop", "  }"]
    base_entrant, base_sortant = [], []
    for v in (4, 6):
        x = ipx(v)
        # --- entrant (crochet prerouting)
        corps = [f"    {x} saddr @p{v}_{cc} counter name \"e_{cc}\" drop" for cc in e["bloques"] if f"p{v}_{cc}" in elements]
        if e["seulement"]:
            seul = f"{x} saddr != @seul{v} counter name \"seul\" drop"
            if e["services"]:
                for sv in e["services"]:
                    proto, port = sv.split("/")
                    corps.append(f"    {proto} dport {port} {seul}")
            else:
                corps.append(f"    {seul}")
        if corps:
            L += [f"  chain entrant{v} {{"] + corps + ["  }"]
            pre = f"ct state new {wan_in} meta nfproto ipv{v}"
            if elements[f"blanche{v}"]:
                base_entrant.append(f"    {pre} {x} saddr @blanche{v} counter name \"blanche_entrant\"")
            base_entrant.append(f"    {pre} {x} saddr != @proteges{v} {x} saddr != @blanche{v} jump entrant{v}")
        # --- sortant (crochet forward)
        corps = []
        for cc in s["bloques"]:
            if f"p{v}_{cc}" not in elements:
                continue
            if s["journal"]:
                corps.append(f"    {x} daddr @p{v}_{cc} limit rate 5/second log prefix \"ianpf-pays {cc} \" group 46")
            corps.append(f"    {x} daddr @p{v}_{cc} counter name \"s_{cc}\" jump refus")
        if corps:
            L += [f"  chain sortant{v} {{"] + corps + ["  }"]
            choisies = [zones_sel[z] for z in s["zones"] if z in zones_sel] if s["zones"] else [toutes_zones]
            if not choisies:
                raise Refus("zones")
            for sel in choisies:
                pre = f"ct state new {sel} meta nfproto ipv{v}"
                if elements[f"blanche{v}"]:
                    base_sortant.append(f"    {pre} {x} daddr @blanche{v} counter name \"blanche_sortant\"")
                base_sortant.append(f"    {pre} {x} daddr != @proteges{v} {x} daddr != @blanche{v} jump sortant{v}")
    if base_entrant:
        L += ["  chain entrant {", f"    type filter hook prerouting priority {PRIO_ENTRANT}; policy accept;"] + base_entrant + ["  }"]
    if base_sortant:
        L += ["  chain sortant {", f"    type filter hook forward priority {PRIO_SORTANT}; policy accept;"] + base_sortant + ["  }"]
    L.append("}")
    for nom in sorted(elements):
        l = elements[nom]
        for i in range(0, len(l), PAQUET):
            L.append(f"add element inet {TABLE} {nom} {{ " + ", ".join(l[i:i + PAQUET]) + " }")
    resume = {"elements": total, "sans_donnees": sans_donnees, "mode": reseau.get("mode", "pont"),
              "entrant": bool(base_entrant), "sortant": bool(base_sortant)}
    return "\n".join(L) + "\n", resume

# ------------------------------------------------------------------ chargement, retrait, compteurs
def compteurs_vivants():
    r = C.nft("-j", "list", "counters", "table", "inet", TABLE)
    out = {}
    if r.returncode != 0:
        return out
    try:
        for o in json.loads(r.stdout).get("nftables", []):
            c = o.get("counter")
            if isinstance(c, dict) and re.fullmatch(r"[a-z0-9_A-Z]{1,24}", str(c.get("name", ""))):
                out[c["name"]] = int(c.get("packets", 0))
    except (ValueError, TypeError):
        return {}
    return out


def sauver_compteurs():
    """Ajoute les compteurs de la table en place au cumul (les compteurs repartent de zéro au rechargement)."""
    vif = compteurs_vivants()
    if not vif:
        return
    cumul = lire_json(CUMUL, {})
    tot = cumul.get("totaux", {}) if isinstance(cumul.get("totaux"), dict) else {}
    for k, n in vif.items():
        tot[k] = int(tot.get(k, 0)) + n
    ecrire_json(CUMUL, {"depuis": cumul.get("depuis", int(time.time())), "totaux": tot}, 0o644)


def table_presente(famille, table):
    return C.nft("list", "table", famille, table).returncode == 0


def retirer(raison="politique"):
    present = table_presente("inet", TABLE)
    if present:
        sauver_compteurs()
        r = C.nft("delete", "table", "inet", TABLE)
        if r.returncode != 0:
            journal("critique", "pays.msg.retrait_impossible", detail=r.stderr.strip()[:200])
            raise Refus("nft")
        journal("info", "pays.msg.retire", raison=raison)
    ecrire_json(ETAT, {"applique": False, "quand": int(time.time())}, 0o644)
    return {"applique": False, "retire": present}


def _appliquer():
    """Sans verrou (l'appelant le tient). Politique vide ou inactive = table retirée : aucune règle."""
    pol = lire_politique()
    if rien_a_faire(pol):
        return retirer()
    base, meta = meta_base()
    if not base:
        raise Refus("base")
    reseau = lire_reseau()
    texte, resume = compiler(pol, base, reseau)
    fd, chemin = tempfile.mkstemp(prefix="ianpf-pays.", suffix=".nft", dir="/run")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(texte)
        verif = C.nft("-c", "-f", chemin)
        if verif.returncode != 0:
            journal("critique", "pays.msg.regles_refusees", detail=verif.stderr.strip().replace("\n", " ")[:200])
            raise Refus("nft")
        sauver_compteurs()
        r = C.nft("-f", chemin)
        if r.returncode != 0:   # transaction : les règles précédentes restent en place telles quelles
            journal("critique", "pays.msg.regles_refusees", detail=r.stderr.strip().replace("\n", " ")[:200])
            raise Refus("nft")
    finally:
        os.unlink(chemin)
    if resume["mode"] == "pont" and not table_presente("bridge", "ianpf"):
        journal("critique", "pays.msg.reperes_absents")
    if resume["sans_donnees"]:
        journal("important", "pays.msg.sans_donnees", pays=" ".join(resume["sans_donnees"]))
    etat = {"applique": True, "quand": int(time.time()), "base": meta.get("source", ""), **resume}
    ecrire_json(ETAT, etat, 0o644)
    journal("info", "pays.msg.applique", elements=resume["elements"])
    return etat


def appliquer():
    with Verrou():
        return _appliquer()

# ------------------------------------------------------------------ état pour l'interface
def liste_pays(meta):
    """[[code, continent, a_des_donnees]] : pays connus + codes présents dans la base (ex. banc)."""
    dans_base = meta.get("pays", {}) if isinstance(meta.get("pays"), dict) else {}
    codes = set(CONTINENT_DE) | {c for c in dans_base if RE_CC.fullmatch(c)}
    return [[c, CONTINENT_DE.get(c, "ZZ"), bool(sum(dans_base.get(c, [0, 0])))] for c in sorted(codes)]


def etat_interface():
    pol = lire_politique()
    _base, meta = meta_base()
    cumul = lire_json(CUMUL, {})
    tot = dict(cumul.get("totaux", {})) if isinstance(cumul.get("totaux"), dict) else {}
    for k, n in compteurs_vivants().items():
        tot[k] = int(tot.get(k, 0)) + n
    compteurs = {}
    for k, n in tot.items():
        m = re.fullmatch(r"([es])_([A-Z]{2})", k)
        if m:
            compteurs.setdefault(m.group(2), {"entrant": 0, "sortant": 0})["entrant" if m.group(1) == "e" else "sortant"] += n
    reseau = lire_reseau()
    if reseau.get("mode") == "routeur":
        zones = [z["id"] for z in reseau.get("zones", []) if isinstance(z, dict) and RE_ID.fullmatch(str(z.get("id", "")))]
    else:
        zones = list(ZONES_PONT)
    etat = lire_json(ETAT, {})
    return {"politique": pol, "pays": liste_pays(meta), "compteurs": compteurs,
            "seul": int(tot.get("seul", 0)), "blanche": int(tot.get("blanche_entrant", 0)) + int(tot.get("blanche_sortant", 0)),
            "depuis": int(cumul.get("depuis", 0) or 0),
            "base": {k: meta.get(k) for k in ("source", "quand", "pays", "plages", "lignes", "essai", "sha256")} if meta else {},
            "nb_pays_base": len(meta.get("pays", {})) if meta else 0,
            "applique": bool(etat.get("applique")) and table_presente("inet", TABLE),
            "sans_donnees": etat.get("sans_donnees", []), "mode": reseau.get("mode", "pont"), "zones": zones,
            "prereglages": PREREGLAGES, "maj_en_cours": maj_en_cours(),
            "attribution": {"texte": ATTRIBUTION, "url": URL_ATTRIBUTION, "licence": LICENCE_BASE}}


def maj_en_cours():
    try:
        for u in ("ianpf-pays-maj", "ianpf-pays-maj-manuelle"):   # minuterie mensuelle, bouton de l'interface
            r = subprocess.run(["systemctl", "is-active", u], capture_output=True, text=True, timeout=10)
            if r.stdout.strip() in ("active", "activating"):
                return True
        return False
    except (OSError, subprocess.TimeoutExpired):
        return False

# ------------------------------------------------------------------ actions (appelées par ianpf_action.py, root)
def action(p):
    """Liste fermée : etat | politique | retirer | maj. Retourne un dict ; lève Refus(code)."""
    op = p.get("op")
    if op == "etat":
        return etat_interface()
    if op == "politique":
        pol = valider_politique(p.get("politique"))
        with Verrou():
            ancienne = lire_json(POLITIQUE, {})
            ecrire_json(POLITIQUE, pol, 0o640)
            try:
                etat = _appliquer()
            except Refus as r:
                if r.code == "base":
                    # base pas encore téléchargée : la politique est gardée, elle s'appliquera seule à la fin
                    # du téléchargement (lancé ici) ; aucune règle n'est chargée d'ici là
                    journal("info", "pays.msg.politique", qui="administrateur")
                    try:
                        action({"op": "maj"})
                    except Refus:
                        pass
                    return {"applique": False, "base": "absente"}
                # règles refusées : l'ancienne politique est remise (les règles en place n'ont pas changé)
                if ancienne:
                    ecrire_json(POLITIQUE, ancienne, 0o640)
                elif os.path.exists(POLITIQUE):
                    os.unlink(POLITIQUE)
                raise
        journal("info", "pays.msg.politique", qui="administrateur")
        return {"applique": etat.get("applique", False), "sans_donnees": etat.get("sans_donnees", [])}
    if op == "retirer":
        with Verrou():
            pol = lire_politique()
            pol["actif"] = False
            ecrire_json(POLITIQUE, pol, 0o640)
            return retirer("administrateur")
    if op == "maj":
        if maj_en_cours():
            raise Refus("occupe")
        # LISTES (10/12/2026) : téléchargement dans le MÊME espace réseau que l'unité ianpf-pays-maj (au banc : rp-box,
        # sous la garde ; chez un client : aucun, comme avant)
        ns = []
        try:
            p = subprocess.run(["systemctl", "show", "-p", "NetworkNamespacePath", "--value", "ianpf-pays-maj.service"],
                               capture_output=True, text=True, timeout=10).stdout.strip()
            if p.startswith("/run/netns/") and "/" not in p[len("/run/netns/"):]:
                ns = ["-p", "NetworkNamespacePath=" + p]
        except (OSError, subprocess.TimeoutExpired):
            pass
        try:
            r = subprocess.run(["systemd-run", "--quiet", "--collect", "--unit=ianpf-pays-maj-manuelle",
                                "--description=IA-N Pare-feu : base des pays (DB-IP)", *ns,
                                "/opt/ianpf/bin/ianpf-pays", "maj", "--force"], capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            raise Refus("echec")
        if r.returncode != 0:
            raise Refus("echec")
        return {"lance": True}
    raise Refus("parametre")

# ------------------------------------------------------------------ ligne de commande
def main(argv):
    if not argv:
        print(__doc__ or "usage : ianpf_pays.py appliquer|retirer|maj [--force]|importer <csv> [--essai]|etat|compiler|compteurs")
        return 2
    cmd = argv[0]
    try:
        if cmd == "appliquer":
            r = appliquer()
        elif cmd == "retirer":
            with Verrou():
                r = retirer("commande")
        elif cmd == "maj":
            r = maj(force="--force" in argv)
        elif cmd == "importer" and len(argv) >= 2:
            with Verrou():
                r = prendre_base(argv[1], "fichier:" + os.path.basename(argv[1])[:80], essai="--essai" in argv)
                try:
                    _appliquer()
                except Refus as x:
                    revenir()
                    raise x
        elif cmd == "etat":
            r = etat_interface()
        elif cmd == "compteurs":
            r = compteurs_vivants()
        elif cmd == "compiler":
            base, _m = meta_base()
            pol = lire_politique()
            if rien_a_faire(pol):
                print("# rien de choisi : aucune règle")
                return 0
            if not base:
                raise Refus("base")
            print(compiler(pol, base)[0], end="")
            return 0
        else:
            print("commande inconnue", file=sys.stderr)
            return 2
    except Refus as e:
        print(json.dumps({"erreur": e.code}), file=sys.stderr)
        return 1
    print(json.dumps(r, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    # P32F / AA-M1 (vérification de 9646e3b) : appel égaré hors root = sortie propre AVANT toute écriture
    sys.modules["ianpf_variables"].exiger_root("ianpf_pays.py")
    sys.exit(main(sys.argv[1:]))
