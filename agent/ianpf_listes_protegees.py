#!/usr/bin/env python3
# IA-N Pare-feu — LISTES-PROTÉGÉES (10/12/2026) : une liste de menaces ne coupe JAMAIS la box de son propre réseau.
# Équivalent produit du contrôle « 203.0.113 » du banc : aucune entrée d'une liste de menaces (adresse ou réseau des
# ensembles nft « menaces »/« menaces6 », nom de la zone RPZ qui porte une adresse) qui CHEVAUCHE :
#   - les réseaux local et invités, VLAN compris (BOX_RESEAU, RESEAUX_INTERNES, zones du mode routeur, IPv6 relevé) ;
#   - le réseau du VPN et les réseaux des sites reliés (WireGuard et IPsec) ;
#   - les adresses de la box, de sa passerelle et de son accès Internet (IPv4 et IPv6, relevées en direct) ;
#   - les DNS amont (forward-addr d'Unbound) et DNS internes ;
#   - le portail et les serveurs de mise à jour (adresses résolues, mises en cache par « actualiser-noms ») ;
#   - RFC 1918, 100.64.0.0/10, lien local v4/v6, fc00::/7, bouclage, multidiffusion, 0.0.0.0/8.
# Une telle entrée est ÉCARTÉE ENTIÈRE (un /8 qui contient le réseau local n'est jamais découpé : on ne bloque pas
# « le reste du /8 » à la place d'une liste qui s'est trompée). Les entrées écartées sont comptées et écrites dans
# /var/lib/ianpf/listes-ecartees.json (source, entrée, raison) ; affichées au tableau de bord ; alerte ORANGE
# « msg.listes_ecartees » au-delà du seuil (10 entrées d'une source, ou 1 % de ses entrées), une fois par changement.
# L'ensemble protégé est recalculé à chaque chargement (ianpf-pare-feu, rechargé par tout changement du réseau, des
# zones, du VPN, des sites, du basculement d'accès Internet) ; « verifier » (garde de la minute) recharge les listes de
# menaces si une adresse de la box ou de sa passerelle a changé (bail DHCP de l'accès Internet, préfixe IPv6).
# Données : adresses de serveurs malveillants (publiques) et réseaux de l'entreprise ; aucune donnée personnelle.
#   ianpf_listes_protegees.py generer <sortie.nft> <locaux supplémentaires> <fichier>…   (appelé par ianpf-pare-feu)
#   ianpf_listes_protegees.py filtrer-rpz <source>     (noms sur l'entrée standard -> noms gardés ; ianpf-listes)
#   ianpf_listes_protegees.py verifier                  (garde de la minute : recharge si l'ensemble a changé)
#   ianpf_listes_protegees.py actualiser-noms           (ianpf-listes : adresses du portail et des mises à jour)
#   ianpf_listes_protegees.py protegees                 (affiche l'ensemble protégé, pour l'aide et les essais)
#   ianpf_listes_protegees.py crowdsec                  (CROWDSEC-PROTÉGÉ, garde de la minute : liste blanche, videur)
#   ianpf_listes_protegees.py elements 4|6              (ensemble protégé fusionné, pour les tables du videur)
# Licence : GPL-3.0-or-later
import hashlib, ipaddress, json, os, re, subprocess, sys, tempfile, time
# Z-B4 (vérification de c287570) : variables IANPF_* d'essai retirées AVANT toute lecture (unité du produit)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ianpf_variables  # noqa: E402,F401
sys.path.pop(0)

sys.path.insert(0, os.environ.get("IANPF_AGENT_DIR", os.path.dirname(os.path.abspath(__file__))))
import ianpf_commun as C   # noqa: E402

SORTIE = os.environ.get("IANPF_LISTES_ECARTEES", "/var/lib/ianpf/listes-ecartees.json")
NOMS_CACHE = os.environ.get("IANPF_NOMS_PROTEGES", "/var/lib/ianpf/adresses-protegees-noms.json")
EMPREINTE = os.environ.get("IANPF_PROTEGEES_EMPREINTE", "/run/ianpf/listes-protegees.empreinte")
VPN_JSON = os.environ.get("IANPF_VPN_JSON", "/etc/ianpf/vpn/vpn.json")
IP_CMD = os.environ.get("IANPF_IP", "ip")
NFT_CMD = os.environ.get("IANPF_NFT", "nft")
PF_CMD = os.environ.get("IANPF_PF_CMD", "/opt/ianpf/bin/ianpf-pare-feu")
FICHIERS = [x for x in os.environ.get("IANPF_LISTES_FICHIERS", "/etc/ianpf/menaces-locales.txt:/var/lib/ianpf/menaces-publiques.txt:"
                                     "/var/lib/ianpf/menaces-publiques6.txt").split(":") if x]
# Seuil de l'alerte : une liste publique saine ne contient AUCUNE adresse privée ni aucun réseau de la box (Spamhaus
# DROP et Feodo n'en publient pas) ; quelques entrées peuvent toucher une adresse résolue du portail ou d'un CDN
# partagé. 10 entrées d'une même source, ou 1 % de ses entrées, ne sont plus un accident : liste empoisonnée,
# erreur de saisie dans la liste locale, ou réseau de l'entreprise publié comme malveillant.
SEUIL_N = int(os.environ.get("IANPF_ECARTEES_SEUIL", "10"))
SEUIL_PART = 0.01
MAX_DETAIL = 500
# Portail et mises à jour de la box (mêmes domaines que PROTEGES de ianpf-listes, audit M8) : jamais bloqués par une
# liste d'ADRESSES non plus. Adresses résolues hors du chargement du pare-feu (aucune résolution au démarrage).
# P15B-SORTIE : AUCUN nom ElectroniSafe ici (promesse « box non reliée : rien ne part vers ElectroniSafe ») ; le portail
# n'est ajouté que si la box est RELIÉE (ianpf_pays.hotes_portail : portail.json complet + PORTAIL_URL).
NOMS = ("codeberg.org", "github.com",
        "objects.githubusercontent.com", "raw.githubusercontent.com", "cdn.jsdelivr.net", "ppa.launchpadcontent.net",
        "archive.ubuntu.com", "security.ubuntu.com", "deb.debian.org", "security.debian.org", "database.clamav.net",
        "hub-data.crowdsec.net", "api.crowdsec.net", "rules.emergingthreats.net", "www.openinfosecfoundation.org",
        "feodotracker.abuse.ch", "www.spamhaus.org", "acme-v02.api.letsencrypt.org")
FIXES = [("0.0.0.0/8", "reserve"), ("10.0.0.0/8", "prive"), ("100.64.0.0/10", "prive"), ("127.0.0.0/8", "bouclage"),
         ("169.254.0.0/16", "lien_local"), ("172.16.0.0/12", "prive"), ("192.168.0.0/16", "prive"),
         ("224.0.0.0/4", "multidiffusion"), ("255.255.255.255/32", "reserve"), ("::/128", "reserve"),
         ("::1/128", "bouclage"), ("fe80::/10", "lien_local"), ("fc00::/7", "prive"), ("ff00::/8", "multidiffusion")]


def _net(x):
    try:
        return ipaddress.ip_network(str(x).strip().split("%")[0], strict=False)
    except ValueError:
        return None


def _ip_json(*args):
    try:
        r = subprocess.run(C.dans_netns([IP_CMD, "-j"] + list(args)), capture_output=True, text=True, timeout=10)
        return json.loads(r.stdout or "[]") if r.returncode == 0 else []
    except (OSError, ValueError, subprocess.SubprocessError):
        return []


def adresses_vives():
    """Adresses de la box et de ses passerelles, relevées maintenant (IPv4 et IPv6) : [(réseau, raison)]."""
    out = []
    for i in _ip_json("addr", "show"):
        for a in i.get("addr_info", []) if isinstance(i, dict) else []:
            n = _net(a.get("local", ""))
            if n and not n.is_loopback:
                out.append((n, "box"))
    for fam in ("-4", "-6"):
        for r in _ip_json(fam, "route", "show", "default"):
            n = _net(r.get("gateway", "")) if isinstance(r, dict) else None
            if n:
                out.append((n, "passerelle"))
    return out


def _vpn():
    out = []
    try:
        v = json.load(open(VPN_JSON, encoding="utf-8"))
    except (OSError, ValueError):
        return out
    n = _net((v.get("reglages") or {}).get("reseau", ""))
    if n:
        out.append((n, "vpn"))
    for s in (v.get("sites") or {}).values() if isinstance(v.get("sites"), dict) else []:
        for x in (s.get("reseaux_distants") or []) if isinstance(s, dict) else []:
            n = _net(x)
            if n:
                out.append((n, "site"))
    ips = v.get("ipsec") if isinstance(v.get("ipsec"), dict) else {}
    for p in (ips.get("pairs") or {}).values() if isinstance(ips.get("pairs"), dict) else []:
        for x in (p.get("reseaux_distants") or []) if isinstance(p, dict) else []:
            n = _net(x)
            if n:
                out.append((n, "site"))
    return out


def _noms():
    try:
        v = json.load(open(NOMS_CACHE, encoding="utf-8"))
    except (OSError, ValueError):
        return []
    out = []
    for nom, ips in (v.get("noms") or {}).items() if isinstance(v, dict) else []:
        for x in ips if isinstance(ips, list) else []:
            n = _net(x)
            if n and n.prefixlen == n.max_prefixlen:
                out.append((n, "mises_a_jour" if nom in NOMS else "portail"))   # portail : nom hors NOMS (box reliée)
    return out


def protegees(c=None, locaux="", vives=True):
    """Ensemble protégé : [(réseau, raison)], sans doublon."""
    c = c or C.lire_conf()
    out = []
    for cle, r in (("BOX_RESEAU", "reseau_local"), ("RESEAUX_INTERNES", "reseau_local"), ("RESEAU_VPN", "vpn"),
                   ("BOX_IP", "box"), ("PASSERELLE", "passerelle"), ("DNS_INTERNES", "dns")):
        for x in str(c.get(cle, "")).replace(",", " ").split():
            n = _net(x)
            if n:
                out.append((n, r))
    for x in str(locaux or "").replace(",", " ").split():
        n = _net(x)
        if n:
            out.append((n, "reseau_local"))
    v = C.routeur() or {}
    out += [(n, "reseau_local") for n in (v.get("reseaux") or [])]
    out += [(_net(a), "box") for a in (v.get("box") or []) if _net(a)]
    try:
        out += [(n, "reseau_local") for n in C.reseaux_internes6()]
    except Exception:
        pass
    out += [(_net(a), "dns") for a in C.resolveurs_amont() if _net(a)]
    out += _vpn() + _noms()
    if vives:
        out += adresses_vives()
    out += [(ipaddress.ip_network(n), r) for n, r in FIXES]   # en dernier : la raison précise d'abord
    vus, uniq = set(), []
    for n, r in out:
        if n is not None and (n, r) not in vus:
            vus.add((n, r)); uniq.append((n, r))
    return uniq


def empreinte(prot):
    return hashlib.sha256("\n".join(sorted(f"{n} {r}" for n, r in prot)).encode()).hexdigest()[:16]


def raison(n, prot):
    """Raison de l'écart (premier réseau protégé chevauché, même famille), "" si l'entrée est permise."""
    for p, r in prot:
        if p.version == n.version and n.overlaps(p):
            return r
    return ""


def _lire_json(chemin):
    try:
        v = json.load(open(chemin, encoding="utf-8"))
        return v if isinstance(v, dict) else {}
    except (OSError, ValueError):
        return {}


def consigner(par_source, prot, garder=(), alerter=True):
    """Écrit listes-ecartees.json (sources traitées remplacées ; celles de « garder » reprises de l'ancien fichier) et
    lève l'alerte orange si une source dépasse le seuil, une seule fois par ensemble d'entrées écartées."""
    ancien = _lire_json(SORTIE)
    sources = {k: v for k, v in (ancien.get("sources") or {}).items() if k in garder and isinstance(v, dict)}
    entrees = [e for e in (ancien.get("entrees") or []) if isinstance(e, dict) and e.get("source") in garder]
    for src, (lues, ecartees) in par_source.items():
        sources[src] = {"lues": lues, "ecartees": len(ecartees)}
        entrees += [{"source": src, "entree": e, "raison": r} for e, r in ecartees]
    total = sum(v["ecartees"] for v in sources.values())
    depasse = sorted(s for s, v in sources.items()
                     if v["ecartees"] >= SEUIL_N or (v["ecartees"] and v["ecartees"] >= SEUIL_PART * max(v["lues"], 1)))
    sig = hashlib.sha256(json.dumps(sorted((e["source"], e["entree"]) for e in entrees)).encode()).hexdigest()[:16]
    d = {"ts": int(time.time()), "empreinte": empreinte(prot), "protegees": len(prot), "total": total,
         "seuil": {"entrees": SEUIL_N, "part": SEUIL_PART}, "alerte": bool(depasse), "depasse": depasse,
         "signature": sig, "sources": sources, "entrees": entrees[:MAX_DETAIL]}
    try:
        os.makedirs(os.path.dirname(SORTIE) or ".", exist_ok=True)
        C.ecrire_atomique(SORTIE, json.dumps(d, ensure_ascii=False, indent=1) + "\n", mode=0o644)
    except OSError:
        pass
    if alerter and depasse and sig != ancien.get("signature"):
        for s in depasse:
            try:
                C.evenement("important", "systeme", "box", "msg.listes_ecartees", auteur="listes",
                            _cle_regroupement="listes_ecartees:" + s, source=s, n=str(sources[s]["ecartees"]),
                            lues=str(sources[s]["lues"]))
            except Exception:
                pass
    return d


def nom_source(chemin):
    b = os.path.basename(chemin)
    return {"menaces-locales.txt": "locale", "menaces-publiques.txt": "publiques",
            "menaces-publiques6.txt": "publiques6"}.get(b, re.sub(r"[^a-z0-9_-]", "", b.lower())[:30] or "?")


def generer(sortie, locaux, fichiers, prot=None):
    """Transaction nft des ensembles menaces/menaces6, entrées protégées écartées entières (règles d'avant gardées :
    IPv4 plus large que /8 et IPv6 plus large que /20 refusés)."""
    prot = prot if prot is not None else protegees(locaux=locaux)
    v4, v6, par_source = set(), set(), {}
    for chemin in fichiers:
        try:
            lignes = open(chemin, encoding="utf-8", errors="replace").read().splitlines()
        except OSError:
            continue
        lues, ecartees = 0, []
        for l in lignes:
            mots = l.split("#", 1)[0].replace(";", " ").split()
            if not mots:
                continue
            n = _net(mots[0])
            if n is None:
                continue
            lues += 1
            if (n.version == 4 and n.prefixlen < 8) or (n.version == 6 and n.prefixlen < 20):
                continue
            r = raison(n, prot)
            if r:
                ecartees.append((str(n), r))
            else:
                (v4 if n.version == 4 else v6).add(n)
        par_source[nom_source(chemin)] = (lues, ecartees)
    out = []
    for ens, nom in ((v4, "menaces"), (v6, "menaces6")):
        out.append(f"flush set inet ianpf {nom}")
        l = [str(n) if n.prefixlen < n.max_prefixlen else str(n.network_address)
             for n in sorted(ens, key=lambda x: (int(x.network_address), x.prefixlen))]
        for i in range(0, len(l), 2000):
            out.append(f"add element inet ianpf {nom} {{ " + ", ".join(l[i:i + 2000]) + " }")
    open(sortie, "w").write("\n".join(out) + "\n")
    if os.environ.get("IANPF_LISTES_A_BLANC"):
        return par_source   # vérification à blanc de ianpf-pare-feu : rien d'écrit, aucune alerte
    garder = tuple(s for s in (_lire_json(SORTIE).get("sources") or {}) if s not in par_source and s not in
                   ("locale", "publiques", "publiques6"))
    consigner(par_source, prot, garder=garder)
    try:
        os.makedirs(os.path.dirname(EMPREINTE), exist_ok=True)
        open(EMPREINTE, "w").write(empreinte(prot) + "\n")
    except OSError:
        pass
    return par_source


RE_RPZ_IP = re.compile(r"^(\d{1,3})\.((?:\d{1,3}\.){3}\d{1,3})\.rpz-(?:client-)?(?:ns)?ip$")


def ip_du_nom(nom):
    """Réseau porté par un nom de la zone RPZ : nom qui EST une adresse (192.168.1.1, [::1]) ou déclencheur
    « 24.0.1.168.192.rpz-ip » ; None sinon."""
    nom = nom.strip().strip(".").lower().strip("[]")
    n = _net(nom) if re.fullmatch(r"[0-9.]+|[0-9a-f:]+", nom) and (nom.count(".") == 3 or ":" in nom) else None
    if n:
        return n
    m = RE_RPZ_IP.match(nom)
    if m:
        octets = m.group(2).split(".")[::-1]
        return _net(".".join(octets) + "/" + m.group(1))
    return None


def filtrer_rpz(source, entree=sys.stdin, sortie=sys.stdout):
    prot = protegees()
    lues, ecartees = 0, []
    for l in entree:
        nom = l.strip()
        if not nom:
            continue
        lues += 1
        n = ip_du_nom(nom)
        r = raison(n, prot) if n else ""
        if r:
            ecartees.append((nom, r))
        else:
            sortie.write(nom + "\n")
    garder = tuple(s for s in (_lire_json(SORTIE).get("sources") or {}) if s != source)
    consigner({source: (lues, ecartees)}, prot, garder=garder)


def verifier():
    """Garde de la minute : l'ensemble protégé a changé depuis le dernier chargement (adresse de l'accès Internet,
    passerelle, préfixe IPv6) -> listes de menaces rechargées (transaction séparée, liste précédente gardée en échec)."""
    prot = protegees()
    try:
        avant = open(EMPREINTE).read().strip()
    except OSError:
        avant = ""
    if avant == empreinte(prot):
        return 0
    os.makedirs(os.path.dirname(EMPREINTE) or ".", exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix="menaces-protegees.", suffix=".nft", dir=os.path.dirname(EMPREINTE) or ".")
    os.close(fd)
    try:
        generer(tmp, "", FICHIERS, prot=prot)
        r = subprocess.run(C.dans_netns([NFT_CMD, "-f", tmp]), capture_output=True, text=True, timeout=120)
        # CROWDSEC-PROTÉGÉ : ensembles « ianpf_proteges » des tables du videur reposés avec le nouvel ensemble
        if any(isinstance(o, dict) and isinstance(o.get("table"), dict)
               and RE_TABLE_CS.match(str(o["table"].get("name", ""))) for o in _nft_json("list", "tables")):
            try:
                subprocess.run([PF_CMD, "--crowdsec"], capture_output=True, text=True, timeout=20)
            except (OSError, subprocess.SubprocessError):
                pass
        return 0 if r.returncode == 0 else 1
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def actualiser_noms():
    """Adresses du portail et des serveurs de mise à jour (getent, 5 s par nom), gardées 0644. Un nom qui ne se résout
    pas garde ses anciennes adresses (jamais d'ensemble vidé par une panne DNS)."""
    # P15B-SORTIE (10/12/2026) : au passage 15 bis, la porte lancée sur le banc (construction de la version d'essai)
    # exécutait bin/ianpf-listes avec une configuration d'essai : 21 noms RÉELS résolus par le résolveur de l'HÔTE
    # (systemd-resolved -> routeur du bureau), dont le portail. Résolution désormais sur DEMANDE EXPLICITE seulement :
    # IANPF_NOMS_RESOUDRE=1, posée par la seule unité ianpf-listes.service (espace réseau de la box). Sans elle :
    # aucune requête, cache inchangé.
    if os.environ.get("IANPF_NOMS_RESOUDRE") != "1":
        return 0
    if C.lire_conf().get("MODE") == "banc" and not os.environ.get("IANPF_NOMS_FORCER"):
        return 0   # banc : faux DNS (NXDOMAIN) et noms surveillés par série ; aucune requête ajoutée
    ancien = (_lire_json(NOMS_CACHE).get("noms") or {})
    noms = {}
    try:
        import ianpf_pays
        portail = sorted(ianpf_pays.hotes_portail())
    except Exception:
        portail = []
    for nom in list(NOMS) + portail:
        ips = set()
        try:
            r = subprocess.run(["timeout", "5", "getent", "ahosts", nom], capture_output=True, text=True, timeout=8)
            for l in r.stdout.splitlines():
                n = _net(l.split()[0]) if l.split() else None
                if n and n.prefixlen == n.max_prefixlen and not n.is_private:
                    ips.add(str(n.network_address))
        except (OSError, subprocess.SubprocessError):
            pass
        noms[nom] = sorted(ips)[:32] or [x for x in ancien.get(nom, []) if isinstance(x, str)][:32]
    try:
        C.ecrire_atomique(NOMS_CACHE, json.dumps({"ts": int(time.time()), "noms": noms}, indent=1) + "\n", mode=0o644)
    except OSError:
        return 1
    return 0


# ------------------------------------------------------------------ CROWDSEC-PROTÉGÉ (10/12/2026)
# La liste communautaire (CAPI), une liste du hub ou un scénario pouvait bannir la passerelle, le DNS amont, le portail
# ou un serveur de mise à jour : la liste blanche de CrowdSec ne couvrait que les plages privées. MÊME ensemble protégé
# que les listes de menaces (protegees() ci-dessus, une seule source de vérité), appliqué à trois endroits :
#   1. liste blanche CENTRALISÉE de CrowdSec « ianpf-protegees » (cscli allowlists, CrowdSec 1.6.8 et plus ; 1.8.3 au
#      banc) : la LAPI refuse alors toute décision qui la touche (alerte d'un scénario, liste CAPI ou du hub,
#      « cscli decisions add » sans -B). Seule la partie PUBLIQUE y va : les plages privées (10/8, 172.16/12,
#      192.168/16, 100.64/10, fc00::/7, fe80::/10) ne sont déjà jamais bannies (parser ianpf/reseau-local, profil
#      ianpf_ssh_reseau_local -> décision « ssh-local » que le videur ignore) et doivent rester suivies pour SSH
#      (D12-bis) : une liste blanche les ferait disparaître de la LAPI ;
#   2. POINT D'APPLICATION : dans chaque table du videur (ip crowdsec*, ip6 crowdsec*), ensemble « ianpf_proteges »
#      (ensemble protégé COMPLET) ; la chaîne d'entrée du videur commence par « saddr @ianpf_proteges accept » et les
#      règles de transit ne jettent qu'une adresse hors de cet ensemble (bin/ianpf-pare-feu, crowdsec_transit) : une
#      décision déjà en base (CAPI, -B, liste blanche pas encore posée) ne devient JAMAIS une règle qui jette ;
#   3. garde de la minute (« crowdsec ») : une adresse protégée trouvée dans un ensemble du videur est retirée de
#      l'ensemble, sa décision supprimée de la LAPI, et l'écart est compté (listes-ecartees.json, source « crowdsec »)
#      et inscrit au journal (évènement important msg.listes_ecartees, une fois par ÉPISODE : P21, voir CS_VUES).
CSCLI = os.environ.get("IANPF_CSCLI", "/usr/bin/cscli")
# P21 (11/12/2026) : avant, une adresse n'était journalisée qu'UNE fois pour toujours (tant qu'elle restait dans
# l'historique de listes-ecartees.json, qui survit aux mises à jour) : une NOUVELLE décision contre la passerelle,
# des heures plus tard, était retirée sans trace au journal (passage 21, preuve-crowdsec-protege P5). Désormais une
# adresse est journalisée quand la garde la trouve ET ne l'avait pas vue depuis CS_EPISODE_S (1 h) ; une décision
# rejouée dans l'heure (videur qui la repose avant que la LAPI l'ait oubliée) reste un seul évènement. Ce fichier ne
# garde que « adresse -> dernière vue » des adresses vues dans l'heure (purgé au-delà, supprimé vide) ; root seul.
CS_VUES = os.environ.get("IANPF_CS_VUES") or os.path.join(os.path.dirname(SORTIE), "crowdsec-ecartees-vues.json")
CS_EPISODE_S = 3600
LISTE_CS = "ianpf-protegees"
CS_EMPREINTE = os.environ.get("IANPF_CS_EMPREINTE", "/var/lib/ianpf/crowdsec-protegees.empreinte")
PRIVES_SSH = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
                                                "fc00::/7", "fe80::/10")]   # = profil ianpf_ssh_reseau_local
RE_TABLE_CS = re.compile(r"^crowdsec[A-Za-z0-9_-]{0,30}$")
CS_MAX_HIST = 200


def elements(prot, version):
    """Réseaux protégés d'une famille, fusionnés (aucun chevauchement : ensemble nft « interval » accepté)."""
    return [str(n) if n.prefixlen < n.max_prefixlen else str(n.network_address)
            for n in ipaddress.collapse_addresses(sorted({n for n, _r in prot if n.version == version}))]


def pour_crowdsec(prot):
    """Partie de l'ensemble protégé posée dans la liste blanche de CrowdSec : hors plages privées (voir plus haut)."""
    out = set()
    for n, _r in prot:
        if not any(p.version == n.version and n.subnet_of(p) for p in PRIVES_SSH):
            out.add(n)
    return sorted((str(n) if n.prefixlen < n.max_prefixlen else str(n.network_address)) for n in out)


def _cscli(*args, timeout=30):
    try:
        return subprocess.run(C.dans_netns([CSCLI, *args]), capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None


def _nft_json(*args):
    try:
        r = subprocess.run(C.dans_netns([NFT_CMD, "-j", *args]), capture_output=True, text=True, timeout=60)
        return json.loads(r.stdout or "{}").get("nftables", []) if r.returncode == 0 else []
    except (OSError, subprocess.SubprocessError, ValueError):
        return []


def synchroniser_liste_blanche(prot):
    """Liste blanche centralisée « ianpf-protegees » = pour_crowdsec(prot). Rien si inchangée depuis la dernière pose
    réussie (empreinte). Renvoie "inchangee" | "posee" | "absent" (pas de cscli) | "echec"."""
    if not os.path.exists(CSCLI):
        return "absent"
    voulu = pour_crowdsec(prot)
    emp = hashlib.sha256("\n".join(voulu).encode()).hexdigest()[:16]
    try:
        if open(CS_EMPREINTE).read().strip() == emp:
            return "inchangee"
    except OSError:
        pass
    r = _cscli("allowlists", "inspect", LISTE_CS, "-o", "json")
    if r is None or r.returncode != 0:
        r = _cscli("allowlists", "create", LISTE_CS, "-d", "IA-N : reseau de la box, passerelle, DNS amont, portail, "
                   "mises a jour (jamais bannis)")
        if r is None or r.returncode != 0:
            return "echec"
        present = set()
    else:
        try:
            d = json.loads(r.stdout or "{}")
            present = {str(i.get("value")) for i in (d.get("items") or []) if isinstance(i, dict) and i.get("value")}
        except ValueError:
            present = set()
    ajout = [v for v in voulu if v not in present]
    retrait = sorted(present - set(voulu))
    ok = True
    for i in range(0, len(ajout), 50):
        r = _cscli("allowlists", "add", LISTE_CS, *ajout[i:i + 50], "-d", "IA-N : adresse protegee")
        ok = ok and r is not None and r.returncode == 0
    for i in range(0, len(retrait), 50):
        r = _cscli("allowlists", "remove", LISTE_CS, *retrait[i:i + 50])
        ok = ok and r is not None and r.returncode == 0
    if not ok:
        return "echec"
    try:
        os.makedirs(os.path.dirname(CS_EMPREINTE) or ".", exist_ok=True)
        open(CS_EMPREINTE, "w").write(emp + "\n")
    except OSError:
        pass
    return "posee"


def _valeurs(el):
    """Valeur d'un élément d'ensemble nft (JSON) : "1.2.3.4", "1.2.3.0/24" ou None."""
    if isinstance(el, dict) and "elem" in el:
        el = el["elem"].get("val") if isinstance(el["elem"], dict) else el["elem"]
    if isinstance(el, str):
        return el
    if isinstance(el, dict) and isinstance(el.get("prefix"), dict):
        return f'{el["prefix"].get("addr")}/{el["prefix"].get("len")}'
    if isinstance(el, dict) and isinstance(el.get("range"), list) and len(el["range"]) == 2:
        return el["range"][0]   # intervalle : son début suffit à le désigner pour le contrôle
    return None


def ensembles_videur():
    """[(famille, table, ensemble, type)] des ensembles d'adresses du videur (hors ianpf_proteges)."""
    out = []
    for o in _nft_json("list", "tables"):
        t = o.get("table") if isinstance(o, dict) else None
        if not isinstance(t, dict) or t.get("family") not in ("ip", "ip6") or not RE_TABLE_CS.match(str(t.get("name", ""))):
            continue
        for x in _nft_json("list", "table", t["family"], t["name"]):
            s = x.get("set") if isinstance(x, dict) else None
            if isinstance(s, dict) and s.get("type") in ("ipv4_addr", "ipv6_addr") and s.get("name") != "ianpf_proteges":
                out.append((t["family"], t["name"], str(s["name"]), s["type"]))
    return out


def crowdsec(prot=None):
    """Garde de la minute : liste blanche à jour, puis aucune adresse protégée dans un ensemble du videur."""
    prot = prot if prot is not None else protegees()
    etat_liste = synchroniser_liste_blanche(prot)
    trouvees = []
    # pré-filtre rapide (CAPI : des dizaines de milliers d'adresses) : intervalles fusionnés + recherche dichotomique ;
    # la raison exacte (raison()) n'est calculée que pour les adresses touchées
    import bisect
    bornes = {4: [], 6: []}
    for ver in (4, 6):
        for n in ipaddress.collapse_addresses(sorted({p for p, _r in prot if p.version == ver})):
            bornes[ver].append((int(n.network_address), int(n.broadcast_address)))
    debuts = {ver: [d for d, _f in bornes[ver]] for ver in bornes}

    def touche(n):
        b, d = bornes[n.version], debuts[n.version]
        i = bisect.bisect_right(d, int(n.broadcast_address)) - 1
        return i >= 0 and b[i][1] >= int(n.network_address)
    for fam, tab, ens, _ty in ensembles_videur():
        for x in _nft_json("list", "set", fam, tab, ens):
            s = x.get("set") if isinstance(x, dict) else None
            for el in ((s or {}).get("elem") or []):
                v = _valeurs(el)
                n = _net(v) if v else None
                r = raison(n, prot) if n and touche(n) else ""
                if r:
                    trouvees.append((fam, tab, ens, v, n, r))
    maintenant = time.time()
    lu = _lire_json(CS_VUES).get("adresses")
    lu = lu if isinstance(lu, dict) else {}
    precedentes = {str(a): float(t) for a, t in lu.items()
                   if isinstance(t, (int, float)) and 0 <= maintenant - float(t) <= CS_EPISODE_S}
    vues = dict(precedentes)
    vues.update({v: maintenant for _f, _t, _e, v, _n, _r in trouvees})
    if vues != lu:
        try:
            if vues:
                C.ecrire_atomique(CS_VUES, json.dumps({"adresses": vues}, sort_keys=True) + "\n", mode=0o600)
            else:
                os.unlink(CS_VUES)
        except OSError:
            pass
    if not trouvees:
        return {"liste_blanche": etat_liste, "ecartees": 0}
    ancien = _lire_json(SORTIE)
    hist = [e for e in (ancien.get("entrees") or []) if isinstance(e, dict) and e.get("source") == "crowdsec"]
    connues = {e.get("entree") for e in hist}
    nouvelles, a_journaliser, dejas = [], [], set()
    for fam, tab, ens, v, n, r in trouvees:
        subprocess.run(C.dans_netns([NFT_CMD, "delete", "element", fam, tab, ens, "{", v, "}"]),
                       capture_output=True, text=True, timeout=30)
        if n.prefixlen == n.max_prefixlen:
            _cscli("decisions", "delete", "--ip", str(n.network_address))
        else:
            _cscli("decisions", "delete", "--range", str(n))
        if v not in connues:
            connues.add(v)
            nouvelles.append((v, r))
        if v not in precedentes and v not in dejas:   # nouvel épisode (pas vue par la garde depuis 1 h)
            dejas.add(v)
            a_journaliser.append((v, r))
    if nouvelles:
        ecartees = [(e["entree"], e.get("raison", "")) for e in hist] + nouvelles
        ecartees = ecartees[-CS_MAX_HIST:]
        garder = tuple(s for s in (ancien.get("sources") or {}) if s != "crowdsec")
        consigner({"crowdsec": (len(ecartees), ecartees)}, prot, garder=garder, alerter=False)   # 1 évènement par décision, ci-dessous
    if a_journaliser:
        for v, r in a_journaliser:   # chaque décision écartée inscrite au journal (une fois par épisode)
            try:
                C.evenement("important", "systeme", "box", "msg.listes_ecartees", auteur="crowdsec",
                            _cle_regroupement="crowdsec_ecartee:" + v, source="crowdsec", n="1", lues="1",
                            entree=v, raison=r)
            except Exception:
                pass
    return {"liste_blanche": etat_liste, "ecartees": len(trouvees), "nouvelles": len(nouvelles)}


def main(a):
    if not a:
        print(__doc__ or "usage : generer | filtrer-rpz | verifier | actualiser-noms | protegees", file=sys.stderr)
        return 2
    if a[0] == "generer" and len(a) >= 3:
        generer(a[1], a[2], a[3:])
        return 0
    if a[0] == "filtrer-rpz":
        filtrer_rpz(re.sub(r"[^a-z0-9_-]", "", (a[1] if len(a) > 1 else "rpz").lower())[:30] or "rpz")
        return 0
    if a[0] == "verifier":
        return verifier()
    if a[0] == "actualiser-noms":
        return actualiser_noms()
    if a[0] == "crowdsec":
        print(json.dumps(crowdsec()))
        return 0
    if a[0] == "elements" and len(a) > 1 and a[1] in ("4", "6"):
        print(", ".join(elements(protegees(), int(a[1]))))
        return 0
    if a[0] == "protegees":
        for n, r in protegees(locaux=a[1] if len(a) > 1 else ""):
            print(n, r)
        return 0
    return 2


if __name__ == "__main__":
    # P32F / AA-M1 (vérification de 9646e3b) : appel égaré hors root = sortie propre AVANT toute écriture
    sys.modules["ianpf_variables"].exiger_root("ianpf_listes_protegees.py")
    sys.exit(main(sys.argv[1:]))
