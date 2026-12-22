#!/usr/bin/env python3
# IA-N Pare-feu — agent anti-rançon.
# Surveille Suricata (réseau), le pare-feu (journal noyau), le DNS filtrant
# (Unbound) et, si présent, le journal d'audit des partages Samba.
#
# Deux sortes d'indices :
#  - FORTS (exigent une vraie session TCP, donc non falsifiables par un tiers) :
#    renommages en masse vers une extension inconnue sur un partage, fichier appât
#    touché, contact applicatif avec un serveur de commande (flux à double sens).
#    => isolement immédiat, jusqu'à libération par un humain.
#  - FAIBLES (un paquet à adresse source falsifiée suffit à les produire) :
#    tentative vers une adresse de commande, domaines malveillants, rafales de SYN,
#    ports fermés, note de rançon isolée, balayage INTERNE (un PC qui demande l'ARP de
#    SEUIL_BALAYAGE_ARP adresses différentes en 60 s : signalé par ianpf_inventaire.py, il
#    voit aussi un balayage dirigé vers les voisins du même commutateur).
#    => alerte ; isolement de 4 h seulement si au moins DEUX indices faibles
#       DIFFÉRENTS visent la même machine en 10 minutes.
#  - Une SIGNATURE « malware / commande » sur un flux à double sens n'isole que 4 h :
#    une page web piégée peut faire produire à un poste sain un URI ou un User-Agent
#    « ET MALWARE » ; seul un serveur de commande CONFIRMÉ (liste Feodo) isole sans limite.
#  - Les règles proposées par l'IA (sid 9901000-9901999, « IA-N IA ») ne font qu'informer.
# Des plafonds (ianpf_commun) empêchent qu'une avalanche de faux paquets isole
# toute l'entreprise.
# Licence : GPL-3.0-or-later
import collections, json, os, re, subprocess, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ianpf_commun import lire_conf, interne as interne_commun, isoler as isoler_commun, bannir, evenement, reappliquer, dans_netns, charger_etat, RESEAU_VPN, texte_fr, protegees
import ipaddress
import ianpf_commun as C
import ianpf_reseau
import ianpf_resilience as R
import ianpf_nflog


def interne(ip):
    """Adresse du réseau local : BOX_RESEAU et VPN (ianpf_commun) et, en MODE ROUTEUR, réseaux des zones
    de /etc/ianpf/reseau.json (mode pont : strictement inchangé). Aussi l'IPv6 du réseau local
    (fe80::/10, fc00::/7, préfixes de /var/lib/ianpf/dns-ipv6.txt) — une machine en IPv6 seule n'est plus « externe »
    (elle ne peut plus être bannie comme un serveur d'Internet, et ses indices sont comptés)."""
    if ":" in str(ip):
        return C.interne6(ip)
    return interne_commun(ip) or ianpf_reseau.dans_zones(ip)


def vers_ipv4(ip):
    """Adresse IPv6 du RÉSEAU LOCAL ramenée à l'IPv4 de la même machine (même adresse matérielle) ;
    sinon inchangée. Jamais de recherche pour une IPv6 d'Internet (rien à trouver, coût inutile)."""
    if ":" in str(ip) and C.interne6(ip):
        return ipv4_de_ipv6(str(ip)) or ip
    return ip


def isoler(ip, cle_motif, type_, **params):
    """Filet de sécurité : depuis l'intégration du 07/12/2026, ianpf_commun.interne() connaît les zones du mode
    routeur, donc ce cas ne se présente plus. S'il revenait (ianpf_commun plus ancien), jamais en silence :
    alerte critique (au plus 1/h par machine)."""
    if ":" in str(ip):
        # l'isolement se fait par IPv4 / adresse matérielle ; une IPv6 sans IPv4 connue n'est PAS isolée
        # en silence : alerte critique (au plus 1/h par machine)
        if une_fois(("isolement-ipv6", ip), 3600):
            evenement("critique", type_, ip, "msg.alerte",
                      sig="IPv6 sans adresse IPv4 connue : isolement IMPOSSIBLE de cette machine — elle N'EST PAS "
                          "isolée : débranchez-la.")
        return False
    if not interne_commun(ip) and ianpf_reseau.dans_zones(ip):
        if une_fois(("isolement-zone", ip), 3600):
            evenement("critique", type_, ip, "msg.alerte",
                      sig="mode routeur : isolement IMPOSSIBLE de cette machine (zone hors BOX_RESEAU, ianpf_commun "
                          "à mettre à jour) — elle N'EST PAS isolée : débranchez-la.")
        return False
    return isoler_commun(ip, cle_motif, type_, **params)

# logiciels de prise en main à distance (exigence client : jamais bloqués) : une signature qui les nomme
# (ET POLICY / ET INFO « policy-violation », ou ET MALWARE sur l'abus d'un outil RMM) ne bannit jamais le relais
# de l'éditeur ni n'isole le poste : alerte seulement (même liste que la liste blanche CrowdSec posée par install.sh)
PRISE_EN_MAIN = re.compile(r"(teamviewer|anydesk|rustdesk|splashtop|screenconnect|connectwise|logmein|chrome remote|"
                           r"remote desktop|quick ?assist|ninja|datto|kaseya|atera|n-able|manageengine|vnc|supremo|dwservice)", re.I)

EVE = "/var/log/ianpf/suricata/eve.json"
FEODO = "/var/lib/ianpf/menaces-feodo.txt"   # serveurs de commande confirmés (abuse.ch Feodo), écrit par ianpf-listes
SID_IA = range(9901000, 9902000)              # règles proposées par l'IA et validées : information seulement
UNBOUND_LOG = "/var/log/ianpf/unbound.log"
BALAYAGE_ARP = os.environ.get("IANPF_BALAYAGE_ARP", "/var/lib/ianpf/balayage-arp.jsonl")   # écrit par ianpf_inventaire
CONF = lire_conf()
SEUIL_FICHIERS = int(CONF.get("SEUIL_FICHIERS_MINUTE", "40"))

EXT_RANCON = re.compile(r"\.(locked|lock|encrypted|enc|crypt|crypted|cry|lockbit|conti|ryuk|akira|"
                        r"blackcat|alphv|royal|play|medusa|clop|wannacry|wncry|locky|cerber|djvu|"
                        r"phobos|makop|8base|rhysida|blacksuit|qilin|hunters)$", re.I)
# extensions courantes : un renommage vers elles est normal (enregistrement Office, téléchargement…)
EXT_COURANTES = {"doc", "docx", "xls", "xlsx", "xlsm", "ppt", "pptx", "odt", "ods", "odp", "pdf", "txt", "csv",
                 "rtf", "jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "heic", "mp4", "mov", "avi", "mkv",
                 "mp3", "wav", "zip", "7z", "rar", "tar", "gz", "xml", "json", "html", "htm", "msg", "eml", "pst",
                 "ost", "dwg", "dxf", "psd", "ai", "indd", "sql", "bak", "tmp", "old", "log", "ini", "lnk",
                 "exe", "dll", "msi", "iso", "vhd", "vhdx", "db", "sqlite", "accdb", "mdb", "one", "vsdx", "py",
                 "js", "css", "php", "c", "h", "cpp", "java", "md", "yml", "yaml", "part", "crdownload", "swp"}
# nom des appâts : préfixe TIRÉ AU HASARD à l'installation (un rançongiciel ne peut pas l'exclure d'avance)
_pref = re.sub(r"[^A-Za-z0-9_-]", "", CONF.get("APPAT_PREFIXE", "")) or "ianpf-appat"
APPAT = re.compile(re.escape(_pref), re.I)


def extension(nom):
    base = (nom or "").replace("\\", "/").rsplit("/", 1)[-1]
    return base.rsplit(".", 1)[-1].lower() if "." in base else ""


class Fenetre:
    """Compte des événements par machine sur une fenêtre glissante.
    Mémoire BORNÉE (une inondation ne fait plus grossir l'agent sans fin) — au plus
    PAR_CLE entrées par machine (les seuils sont bien plus bas : le compte sature, la décision est la même) et au plus
    CLES machines suivies (les plus anciennes inactives sont oubliées)."""
    PAR_CLE = 2000
    CLES = 20000

    def __init__(self, secondes):
        self.s = secondes
        self.d = collections.OrderedDict()
        self.v = threading.Lock()

    def ajouter(self, cle, valeur=1, poids=1):
        with self.v:
            q = self.d.get(cle)
            if q is None:
                q = self.d[cle] = collections.deque(maxlen=self.PAR_CLE)
                while len(self.d) > self.CLES:
                    self.d.popitem(last=False)
            self.d.move_to_end(cle)
            now = time.time()
            for _ in range(min(poids, self.PAR_CLE)):
                q.append((now, valeur))
            while q and q[0][0] < now - self.s:
                q.popleft()
            return len(q)


renommages = Fenetre(60)
notes = Fenetre(600)          # notes de rançon : compteur À PART (ne gonfle pas celui des renommages)
rafales = Fenetre(60)
dns_menaces = Fenetre(300)
indices_faibles = collections.defaultdict(dict)   # ip -> {type d'indice: horodatage}
verrou_faibles = threading.Lock()


# FAMILLE = la mesure dont vient l'indice. Deux sortes tirées d'une même mesure (même évènement,
# même règle sur une même fenêtre, ou les mêmes connexions vues sous deux angles) ne comptent que pour UN indice : une
# page web qui fait ouvrir ~240 connexions à un poste donne « balayage » (SYN, 9900010), « balayage_soutenu » (3e alerte)
# et « refus » (les RST des ports fermés qui RÉPONDENT à ces SYN, 9900011) : c'est UNE seule preuve, pas deux.
# Le balayage ARP (ianpf_inventaire : demandes ARP de nombreuses adresses du réseau local) reste une mesure à part : une
# page servie depuis Internet ne le produit pas (ses connexions passent par la passerelle, une seule adresse ARP).
FAMILLES = {
    "balayage": "balayage", "balayage_soutenu": "balayage", "refus": "balayage", "balayage_arp": "balayage_arp",
    "note": "note", "notes_multiples": "note",
    "appat": "appat", "dns": "dns", "commande_ip": "commande_ip", "commande_sig": "commande_sig",
}


def famille_indice(sorte):
    """Famille (mesure) d'une sorte d'indice faible ; une sorte inconnue forme sa propre famille."""
    return FAMILLES.get(sorte, sorte)


def indice_faible(ip, sorte, cle_motif, type_, **params):
    """Un indice falsifiable seul ne fait qu'alerter ; deux FAMILLES différentes en 10 min isolent 4 h (deux sortes
    de la même famille — même mesure — ne comptent qu'une fois)."""
    if not interne(ip):
        return
    maintenant = time.time()
    with verrou_faibles:
        d = indices_faibles[ip]
        for k in [k for k, t in d.items() if t < maintenant - 600]:
            d.pop(k)
        d[famille_indice(sorte)] = maintenant
        nb = len(d)
    if nb >= 2:
        isoler(ip, cle_motif, type_, force="faible", **params)
    else:
        # clé traduite propre au motif (msg.indice_<motif>) ; repli générique si le motif est nouveau
        cle_indice = "msg.indice_" + cle_motif.split('.')[-1]
        if texte_fr(cle_indice, params) != cle_indice:
            evenement("important", type_, ip, cle_indice, **params)
        else:
            evenement("important", type_, ip, "msg.indice", motif=cle_motif.split('.')[-1])


def renommage(src, de, vers):
    """Renommage sur un partage : ne compte que s'il CHANGE l'extension vers une extension inhabituelle."""
    if APPAT.search(de or ""):
        # un appât EXISTANT renommé : aucune copie ni sauvegarde ne fait ça -> indice fort
        isoler(src, "motif.appat", "rancon", fichier=(vers or de or "")[-80:]); return
    if APPAT.search(vers or ""):
        return
    e1, e2 = extension(de), extension(vers)
    if not e2 or e1 == e2:
        return
    if EXT_RANCON.search(vers or ""):
        poids = 3
    elif e2 in EXT_COURANTES:
        return
    else:
        poids = 1
    n = renommages.ajouter(src, vers, poids)
    if n >= SEUIL_FICHIERS:
        isoler(src, "motif.rancon_masse", "rancon", n=n, fichier=(vers or "")[-80:])


def flux_double_sens(ev):
    f = ev.get("flow") or {}
    return ev.get("proto") == "TCP" and f.get("pkts_toclient", 0) > 0 and f.get("pkts_toserver", 0) > 0


_feodo = {"mtime": None, "ips": frozenset()}


def commande_confirmee(ip):
    """Adresse présente dans la liste Feodo (serveurs de commande confirmés) ?"""
    try:
        mt = os.stat(FEODO).st_mtime
    except OSError:
        return False
    if mt != _feodo["mtime"]:
        try:
            with open(FEODO, encoding="utf-8", errors="replace") as f:
                _feodo["ips"] = frozenset(l.split("#", 1)[0].strip() for l in f if l.strip() and not l.startswith("#"))
            _feodo["mtime"] = mt
        except OSError:
            return False
    return ip in _feodo["ips"]


def traiter_eve(ev):
    t = ev.get("event_type")
    # une machine locale vue en IPv6 est ramenée à son IPv4 AVANT interne() / isoler / indice_faible
    src, dst = vers_ipv4(ev.get("src_ip", "")), vers_ipv4(ev.get("dest_ip", ""))
    if t == "smb":
        s = ev.get("smb", {})
        client = src if ev.get("dest_port") == 445 else dst
        if "rename" in s:
            renommage(client, s["rename"].get("from", ""), s["rename"].get("to", ""))
        elif s.get("command") == "SMB2_COMMAND_CREATE" and APPAT.search(s.get("filename", "")) and \
                s.get("disposition") in ("FILE_OVERWRITE", "FILE_SUPERSEDE"):
            # écrasement d'un appât : une copie ou une sauvegarde peut aussi le faire -> indice faible seulement
            indice_faible(client, "appat", "motif.appat", "rancon", fichier=s.get("filename", "")[-80:])
    elif t == "alert":
        a = ev.get("alert", {})
        sid, sig, cls = a.get("signature_id", 0), a.get("signature", ""), a.get("category", "")
        if sid in SID_IA or sig.startswith("IA-N IA "):
            # règle écrite par une IA : elle ne peut ni isoler ni bannir, seulement informer
            evenement("info", "alerte", src, "msg.alerte", sig=sig, ds="1" if flux_double_sens(ev) else "0")
        elif sid == 9900020:
            client = src if interne(src) else dst
            # compteur séparé : une note seule (ou un nom de fichier piégé) ne pèse plus sur les renommages
            n = notes.ajouter(client, "note")
            indice_faible(client, "note", "motif.note_rancon", "rancon")
            if n >= 3:   # notes dans plusieurs dossiers : même famille « note » (pas un 2e indice)
                indice_faible(client, "notes_multiples", "motif.note_rancon", "rancon")
        elif sid in (9900010, 9900012) or (sig.startswith("ET SCAN") and interne(src)):
            if interne(src):
                indice_faible(src, "balayage", "motif.balayage", "balayage", sig=sig)
                if rafales.ajouter(src) >= 3:   # balayage qui dure : même famille « balayage » (pas un 2e indice)
                    indice_faible(src, "balayage_soutenu", "motif.balayage", "balayage", sig=sig)
            elif flux_double_sens(ev):
                bannir(src, "msg.alerte", sig=sig)
        elif sid == 9900011:
            balayeur = dst if interne(dst) else src
            indice_faible(balayeur, "refus", "motif.balayage_refus", "balayage")
        elif re.search(r"(command and control|trojan|malware|\bCnC\b|\bC2\b)", f"{sig} {cls}", re.I) or \
                sig.startswith(("ET MALWARE", "ET CNC", "ET TROJAN")):
            if PRISE_EN_MAIN.search(sig):
                # abus possible d'un outil de prise en main : l'humain décide (jamais d'isolement automatique)
                evenement("important", "alerte", src, "msg.alerte", sig=sig, ds="1" if flux_double_sens(ev) else "0")
                return
            if interne(src) and not interne(dst):
                if flux_double_sens(ev):
                    # une signature seule (URI, User-Agent…) peut être provoquée par une page piégée :
                    # 4 h ; sans limite seulement si la destination est un serveur de commande confirmé
                    isoler(src, "motif.commande_sig", "commande",
                           force="forte" if commande_confirmee(dst) else "faible", sig=sig)
                else:
                    indice_faible(src, "commande_sig", "motif.commande_sig", "commande", sig=sig)
            else:
                evenement("important", "alerte", src, "msg.alerte", sig=sig, ds="1" if flux_double_sens(ev) else "0")
        else:
            if a.get("severity", 3) == 1 and not interne(src) and flux_double_sens(ev) and not PRISE_EN_MAIN.search(sig):
                bannir(src, "msg.alerte", sig=sig)
            else:
                evenement("info" if a.get("severity", 3) > 1 else "important", "alerte", src, "msg.alerte", sig=sig,
                          ds="1" if flux_double_sens(ev) else "0")


RE_NFT = re.compile(r"ianpf-(menace|zone|quarantaine|usurpation|admin-refus) .*?SRC=(\S+) DST=(\S+)")
RE_L2 = re.compile(r"ianpf-l2 .*?IN=(\S+)")
derniere = collections.OrderedDict()
_derniere_verrou = threading.Lock()
UNE_FOIS_MAX = 50000          # table bornée (clés choisies par le réseau : noms DNS…)


def une_fois(cle, secondes=600):
    maintenant = time.time()
    with _derniere_verrou:
        if maintenant - derniere.get(cle, 0) > secondes:
            derniere[cle] = maintenant
            derniere.move_to_end(cle)
            while len(derniere) > UNE_FOIS_MAX:
                derniere.popitem(last=False)
            return True
        return False


def domaine_enregistre(nom):
    """« x7f3.c2.exemple.co.uk » -> « exemple.co.uk » (des sous-domaines aléatoires d'une entrée joker
    ne créent plus une clé ni un évènement chacun)."""
    p = [x for x in nom.lower().strip(".").split(".") if x]
    if len(p) >= 3 and p[-2] in C.SUFFIXES_PUBLICS and len(p[-1]) == 2:
        return ".".join(p[-3:])
    return ".".join(p[-2:])


def traiter_noyau(ligne):
    m = RE_NFT.search(ligne)
    if not m:
        m2 = RE_L2.search(ligne)
        if m2 and une_fois(("l2", m2.group(1)), 600):
            evenement("important", "alerte", "box", "msg.trame_l2_bloquee", port=m2.group(1)[:15])
        return
    quoi, src, dst = m.groups()
    if quoi == "menace" and interne(src):
        indice_faible(src, "commande_ip", "motif.commande_ip", "commande", dst=dst)
    elif quoi == "menace" and une_fois((quoi, src)):
        evenement("info", "menace-bloquee", src, "msg.menace_bloquee", dst=dst)
    elif quoi == "zone" and une_fois((quoi, src, dst)):
        evenement("info", "zone", src, "msg.zone_bloquee", src=src, dst=dst)
    elif quoi == "usurpation" and une_fois((quoi, src)):
        evenement("important", "alerte", src, "msg.usurpation", src=src)
    elif quoi == "admin-refus" and une_fois((quoi, src)):
        # une machine d'une zone non autorisée cherche l'administration (SSH ou interface)
        evenement("important", "alerte", src, "msg.admin_refus", src=src)


# zone « menaces » SEULEMENT : les blocages du filtrage web par catégories (réseaux sociaux, jeux…) ne sont
# jamais des indices de serveur de commande (ils sont comptés, agrégés, par ianpf_categories.py)
# IPv4 ET IPv6 (une requête AAAA par le lien local était bloquée mais jamais signalée)
RE_RPZ = re.compile(r"rpz: applied \[menaces\] (?P<nom>\S+) .*? (?P<ip>\d+\.\d+\.\d+\.\d+|[0-9a-fA-F:]*:[0-9a-fA-F:.]+)(?:%[A-Za-z0-9_.-]{1,15})?@")


_v6_cache = collections.OrderedDict()   # ip6 -> (horodatage, ipv4) ; 2 sous-processus par ligne sinon


def ipv4_de_ipv6(ip6):
    """Adresse IPv4 de la MÊME machine (même adresse matérielle, tables de voisinage de la box), ou "".
    Mémorisée 5 min (4 096 adresses au plus)."""
    c = _v6_cache.get(ip6)
    if c and time.time() - c[0] < 300:
        return c[1]
    v4 = _ipv4_de_ipv6(ip6)
    _v6_cache[ip6] = (time.time(), v4)
    _v6_cache.move_to_end(ip6)
    while len(_v6_cache) > 4096:
        _v6_cache.popitem(last=False)
    return v4


def _ipv4_de_ipv6(ip6):
    try:
        ipaddress.IPv6Address(ip6.split("%")[0])
    except ValueError:
        return ""
    m = re.search(r"lladdr ([0-9a-f:]{17})", C._sortie(["ip", "-6", "neigh", "show", ip6.split("%")[0]]))
    if not m:
        return ""
    for l in C._sortie(["ip", "-4", "neigh", "show"]).splitlines():
        if f"lladdr {m.group(1)}" in l and C.ipv4(l.split()[0]):
            return l.split()[0]
    return ""


NOM_ESSAI_DNS = "c2-test.banc-ianpf.example"   # nom d'essai posé dans la zone (bin/ianpf-listes, install.sh)


def traiter_unbound(ligne):
    m = RE_RPZ.search(ligne)
    if not m:
        return
    ip, nom = m.group("ip"), m.group("nom").rstrip(".")
    # Autotest de la box (preuve que la zone de blocage DNS répond, nom d'essai de la zone) : information seulement,
    # jamais compté comme menace ; le même nom demandé par une machine du réseau reste un événement « important ».
    if ip in ("127.0.0.1", "::1") and (nom == NOM_ESSAI_DNS or nom.endswith("." + NOM_ESSAI_DNS)):
        if une_fois(("dns-autotest", nom), 3600):
            evenement("info", "dns", ip, "msg.dns_autotest", nom=nom[-120:])
        return
    if ":" in ip:   # IPv6 : rattachée à la machine par son adresse matérielle (isolement par IPv4 / adresse matérielle)
        ip = ipv4_de_ipv6(ip) or ip
    n = dns_menaces.ajouter(ip, nom)
    if une_fois(("dns", ip, domaine_enregistre(nom)), 300):
        evenement("important", "dns", ip, "msg.dns_bloque", nom=nom[-120:])
    if n >= 3:
        indice_faible(ip, "dns", "motif.dns_repete", "commande", nom=nom[-120:])


def _reseaux(valeur):
    out = []
    for e in (valeur or "").replace(",", " ").split():
        try:
            out.append(ipaddress.ip_network(e, strict=False))
        except ValueError:
            pass
    return out


def exclu_balayage_arp(ip):
    """Machines qui découvrent légitimement le réseau : box, passerelle, DNS internes, LISTE_BLANCHE
    (scanner d'administration, imprimante), enregistreurs (un NVR cherche ses caméras), serveurs DHCP."""
    if ip in protegees():
        return True
    c = lire_conf()
    a = ipaddress.ip_address(ip)
    return any(a in n for n in _reseaux(c.get("ENREGISTREURS", "") + " " + c.get("SERVEURS_DHCP", "")
                                        + " " + c.get("LISTE_BLANCHE", "")))


def traiter_balayage_arp(ev):
    """Balayage interne vu par l'inventaire (diffusions ARP) : indice FAIBLE, car l'adresse IP
    annoncée dans une trame ARP peut être usurpée. Seul, il alerte ; avec un autre indice faible
    différent en 10 min, il isole 4 h (comme tous les indices faibles)."""
    if not isinstance(ev, dict):
        return
    ip = str(ev.get("ip", ""))[:15]
    if not interne(ip) or exclu_balayage_arp(ip):
        return
    try:
        n, ts = int(ev.get("n", 0)), float(ev.get("ts", 0))
    except (TypeError, ValueError):
        return
    if time.time() - ts > 120 or not une_fois(("balayage_arp", ip), 60):
        return   # ligne ancienne (relecture après troncature) ou déjà comptée il y a moins d'une minute
    indice_faible(ip, "balayage_arp", "motif.balayage_interne", "balayage", n=n)


RE_AUDIT = re.compile(r"^(?:smbd_audit: )?(\d+\.\d+\.\d+\.\d+)\|(renameat|pwrite|unlinkat)\|ok\|([^|\n]*)\|?([^|\n]*)$")


_vpn_smb = {"t": 0.0, "pairs": []}


def pairs_vpn_smb():
    """Accès VPN ayant une session SMB ouverte vers le réseau local. Le VPN est traduit (NAT) vers
    l'adresse de la box : sans cela, le journal d'audit d'un serveur ne verrait que la box.
    Lu dans la table conntrack de la box (cache 5 s : un rançongiciel produit des milliers de lignes)."""
    if time.time() - _vpn_smb["t"] < 5:
        return _vpn_smb["pairs"]
    box = CONF.get("BOX_IP", "")
    pairs = set()
    try:
        sortie = subprocess.run(dans_netns(["conntrack", "-L", "-p", "tcp", "--dport", "445"]),
                                capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        sortie = ""
    for l in sortie.splitlines()[:20000]:
        srcs, dsts = re.findall(r"\bsrc=(\S+)", l), re.findall(r"\bdst=(\S+)", l)
        # session établie ou en fermeture (smbclient referme aussitôt) ; pas une simple tentative
        if " SYN_" not in l and len(srcs) >= 2 and len(dsts) >= 2 and dsts[1] == box:
            try:
                if ipaddress.ip_address(srcs[0]) in RESEAU_VPN:
                    pairs.add(srcs[0])
            except ValueError:
                pass
    _vpn_smb.update(t=time.time(), pairs=sorted(pairs))
    return _vpn_smb["pairs"]


def traiter_audit(ligne):
    """Journal d'audit du serveur Samba : voit aussi le chiffrement SANS renommage (sur les appâts)."""
    m = RE_AUDIT.search(ligne)
    if not m:
        return
    ip, op, de, vers = m.groups()
    if ip == CONF.get("BOX_IP"):
        # session venue du VPN (traduite vers l'adresse de la box) : attribuée au seul accès VPN
        # qui a une session SMB ouverte ; s'il y en a plusieurs, l'humain décide
        pairs = pairs_vpn_smb()
        if len(pairs) == 1:
            ip = pairs[0]
        else:
            if len(pairs) > 1 and (op == "renameat" or APPAT.search(de or "")) and une_fois(("vpn-smb",), 300):
                evenement("critique", "rancon", "box", "msg.vpn_smb_ambigu")
            return
    if op == "renameat":
        renommage(ip, de, vers)
    elif APPAT.search(de or ""):
        # écriture ou effacement d'un appât : peut venir d'une sauvegarde miroir -> indice faible
        indice_faible(ip, "appat", "motif.appat", "rancon", fichier=(de or "")[-80:])


# --- erreurs des capteurs comptées et signalées, jamais avalées ---------------------------
_erreurs = {"n": 0, "par_capteur": collections.defaultdict(lambda: [0, 0.0, ""])}   # nom -> [n, début, dernière]
_erreurs_verrou = threading.Lock()
etat_capteurs = {}            # nom -> dernière activité (horodatage)


def erreur_capteur(capteur, e):
    """Une erreur dans un capteur (écriture impossible, disque plein, état illisible…) : journalisée tout de suite sur
    la sortie d'erreur (journal systemd), comptée, et alerte critique au plus une fois par heure et par capteur."""
    # vers journald, sans adresse IP ni MAC (le détail reste dans le journal de la box, purgé à 30 jours)
    print(f"erreur dans le capteur {capteur} : {type(e).__name__}: {C.sans_donnees_perso(e)}", file=sys.stderr, flush=True)
    maintenant = time.time()
    with _erreurs_verrou:
        _erreurs["n"] += 1
        c = _erreurs["par_capteur"][capteur]
        if not c[0]:
            c[1] = maintenant
        c[0] += 1
        c[2] = f"{type(e).__name__}: {e}"[:200]
        n, debut, detail = c
    if une_fois(("erreur-capteur", capteur), 3600):
        try:
            evenement("critique", "pare-feu", "box", "msg.agent_erreur", auteur="box", n=n, capteur=capteur,
                      minutes=max(1, round((maintenant - debut) / 60)), erreur=detail)
            C.prevenir("agent anti-rançon : erreurs", C.texte_fr("msg.agent_erreur", {
                "n": n, "capteur": capteur, "minutes": max(1, round((maintenant - debut) / 60)), "erreur": detail}))
        except Exception as x:   # disque plein : le journal systemd garde la trace
            print("alerte d'erreur non journalisée :", x, file=sys.stderr, flush=True)
        with _erreurs_verrou:
            _erreurs["par_capteur"][capteur] = [0, 0.0, ""]


def suivre_fichier(chemin, fonction, json_=False, nom=None):
    nom = nom or os.path.basename(chemin)
    while not os.path.exists(chemin):
        etat_capteurs[nom] = time.time()
        time.sleep(2)
    f = open(chemin, encoding="utf-8", errors="replace")
    f.seek(0, 2)
    ino = os.fstat(f.fileno()).st_ino
    while True:
        ligne = f.readline()
        etat_capteurs[nom] = time.time()
        if not ligne:
            time.sleep(0.1)
            try:
                st = os.stat(chemin)
                if st.st_ino != ino or st.st_size < f.tell():  # rotation ou troncature
                    f.close()
                    f = open(chemin, encoding="utf-8", errors="replace"); ino = os.fstat(f.fileno()).st_ino
            except OSError:
                pass
            continue
        if json_:
            try:
                ligne = json.loads(ligne)
            except ValueError:
                continue         # ligne JSON coupée (troncature, rotation) : sans conséquence
        try:
            fonction(ligne)
        except Exception as e:
            erreur_capteur(nom, e)


def suivre_commande(cmd, fonction, nom=None):
    nom = nom or cmd[0]
    while True:
        etat_capteurs[nom] = time.time()
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, errors="replace")
        for ligne in p.stdout:
            etat_capteurs[nom] = time.time()
            try:
                fonction(ligne)
            except Exception as e:
                erreur_capteur(nom, e)
        time.sleep(2)


STATS = "/var/log/ianpf/suricata/stats.json"   # compteurs de Suricata, une ligne par minute
suivi_stats = R.SuiviStats()


def _etape(nom, f, *a, **kw):
    """Étape de la boucle principale : une erreur (disque plein, état illisible…) n'arrête plus l'agent ;
    elle est signalée, la détection continue. Renvoie (résultat, message d'erreur).
    Les arguments nommés (n=, auteur=, detail=…) sont transmis à f (TypeError au démarrage)."""
    try:
        return f(*a, **kw), ""
    except Exception as e:
        print(f"étape « {nom} » impossible : {type(e).__name__}: {C.sans_donnees_perso(e)}", file=sys.stderr, flush=True)
        if une_fois(("etape", nom), 3600):
            try:
                evenement("critique", "pare-feu", "box", "msg.agent_degrade", auteur="box", etape=nom,
                          erreur=f"{type(e).__name__}: {e}"[:200])
                C.prevenir("agent anti-rançon en mode dégradé", C.texte_fr("msg.agent_degrade", {
                    "etape": nom, "erreur": f"{type(e).__name__}: {e}"[:200]}))
            except Exception:
                pass
        return None, f"{nom} : {type(e).__name__}"


def _purge():
    n = C.purger_evenements(int(lire_conf().get("JOURNAL_JOURS", "30") or 30))
    C.purge_faite(n)
    return n


def main():
    os.makedirs(os.path.dirname(BALAYAGE_ARP) or ".", exist_ok=True)   # /var/lib/ianpf en production (suit l'essai)
    try:   # le fichier doit exister AVANT d'être suivi (lecture depuis la fin) : sinon le 1er signal serait perdu
        os.close(os.open(BALAYAGE_ARP, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640))
    except OSError:
        pass
    # un état illisible ou un disque plein au démarrage ne doit plus empêcher le lancement des capteurs
    n, degrade = _etape("remise des isolements", reappliquer)
    _etape("journal", evenement, "info", "demarrage", "box", "msg.demarrage", n=n if n is not None else "?")
    fils = {
        "eve.json": threading.Thread(target=suivre_fichier, args=(EVE, traiter_eve, True, "eve.json"), daemon=True),
        "noyau": threading.Thread(target=suivre_commande, args=(["journalctl", "-k", "-f", "-n", "0", "-o", "cat"], traiter_noyau, "noyau"), daemon=True),
        "unbound.log": threading.Thread(target=suivre_fichier, args=(UNBOUND_LOG, traiter_unbound, False, "unbound.log"), daemon=True),
        "balayage-arp": threading.Thread(target=suivre_fichier, args=(BALAYAGE_ARP, traiter_balayage_arp, True, "balayage-arp"), daemon=True),
        "smb-audit": threading.Thread(target=suivre_commande, args=(["journalctl", "-f", "-n", "0", "-o", "cat", "SYSLOG_FACILITY=21", "SYSLOG_IDENTIFIER=smbd_audit", "_EXE=/usr/sbin/smbd"], traiter_audit, "smb-audit"), daemon=True),
        "stats.json": threading.Thread(target=suivre_fichier, args=(STATS, suivi_stats.traiter, True, "stats.json"), daemon=True),
        # paquets journalisés par « log group 46 » (NFLOG), sans adresse matérielle ; mêmes traitements que
        # les lignes du noyau (le fil « noyau » reste pour les règles encore en « log prefix »)
        "nflog": threading.Thread(target=ianpf_nflog.suivre, kwargs={
            "fonction": traiter_noyau, "netns": CONF.get("NETNS", ""),
            "erreur": lambda e: erreur_capteur("nflog", e),
            "actif": lambda: etat_capteurs.__setitem__("nflog", time.time())}, daemon=True),
    }
    for t in fils.values():
        t.start()
    tour = 0
    while True:
        time.sleep(60)
        tour += 1
        erreurs = []
        if tour % 5 == 0:
            _r, e = _etape("remise des isolements", reappliquer)   # purge des isolements de 4 h arrivés à échéance
            erreurs.append(e)
            # levées de bannissement interrompues (« en_cours ») reprises
            _etape("levées de bannissement interrompues", C.reprendre_debannir_en_cours)
            try:
                rates = [ip for ip, v in charger_etat()["isolees"].items() if not v.get("applique", True)]
            except Exception:
                rates = []
            if rates and une_fois(("non-applique",), 3600):
                _etape("journal", evenement, "critique", "pare-feu", "box", "msg.isolements_non_appliques", n=len(rates))
        # place disque (la garde le fait aussi, indépendamment de l'agent)
        erreurs.append(_etape("contrôle du disque", R.controle_disque)[1])
        # purge une fois par jour, date gardée sur disque (plus 5 min après chaque démarrage)
        if C.purge_due():
            erreurs.append(_etape("purge du journal", _purge)[1])
            # le contrôle quotidien des droits n'est plus lancé d'ici (systemd masqué
            # dans le bac à sable de l'agent : l'appel échouait en silence) ; minuteur ianpf-verif-droits.timer
        # résumés des évènements regroupés et des alertes plafonnées
        _etape("résumés", C.vider_regroupes)
        # 17/12/2026 : évènements du service du portail (son fichier à lui) versés au journal, après contrôle
        _etape("évènements du portail", C.importer_evenements_portail)
        _etape("résumé des alertes", C.prevenir_resume)
        vivants = {k: t.is_alive() for k, t in fils.items()}
        R.battement(vivants, _erreurs["n"], "; ".join(e for e in erreurs if e) or (degrade or ""))
        degrade = ""
        if not all(vivants.values()):
            morts = [k for k, v in vivants.items() if not v]
            _etape("journal", evenement, "critique", "pare-feu", "box", "msg.agent_arrete", auteur="box",
                   detail="capteur(s) arrêté(s) : " + ", ".join(morts))
            sys.exit("capteur(s) arrêté(s) : " + ", ".join(morts))  # systemd relance l'agent


if __name__ == "__main__":
    # Appel égaré hors root = sortie propre AVANT toute écriture
    sys.modules["ianpf_variables"].exiger_root("ianpf_agent.py")
    main()
