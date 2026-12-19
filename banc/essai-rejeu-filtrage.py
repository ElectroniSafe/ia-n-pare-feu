#!/usr/bin/env python3
# IA-N Pare-feu — essais de REJEU HORS LIGNE des constats du domaine « filtrage » (audit interne du 09/12, FIL-1 à FIL-5)
# Chaque essai rejoue l'attaque EXACTE du constat contre le code des sources et doit ÉCHOUER (attaque) après correctif.
# Aucune installation, aucun service, aucun réseau : tourne sous Windows, WSL ou Linux, sans droits.
#   python3 banc/essai-rejeu-filtrage.py            (code 0 = tous les essais réussis)
# Partie réseau réelle (Unbound, Suricata, CrowdSec, SSH précoce) : banc/preuve-rejeu-filtrage.sh (banc rp-*).
# Licence : GPL-3.0-or-later
import importlib, ipaddress, json, os, re, subprocess, sys, tempfile, time, types

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OK = KO = 0


def verifier(nom, cond, detail=""):
    global OK, KO
    if cond:
        OK += 1
        print(f"OK    {nom}")
    else:
        KO += 1
        print(f"ECHEC {nom} {detail}")


def nom_long(n):
    """Nom bien formé de n caractères (étiquettes de 60 au plus), finissant par « .example »."""
    reste, parts = n - len(".example"), []
    while reste > 0:
        k = min(60, reste)
        if reste - k == 1:      # jamais une étiquette vide ni un point final
            k -= 1
        parts.append("a" * k)
        reste -= k + (1 if reste - k > 0 else 0)
    x = ".".join(parts) + ".example"
    assert len(x) == n, (n, len(x))
    return x


# ------------------------------------------------------------------ FIL-1 (H3 incomplet) : nom de 238 à 253 caractères
VAL = os.path.join(RACINE, "bin", "ianpf-rpz-valider")
for n, attendu in ((230, True), (237, True), (238, False), (240, False), (253, False)):
    r = subprocess.run([sys.executable, VAL, "--filtrer"], input=nom_long(n) + "\n", capture_output=True, text=True)
    verifier(f"FIL-1 --filtrer : nom de {n} caractères {'accepté' if attendu else 'refusé'} (limite Unbound 237)",
             bool(r.stdout.strip()) == attendu, r.stderr[-200:])
with tempfile.TemporaryDirectory() as d:
    entete = "$TTL 300\n@ SOA localhost. root.localhost. 1 3600 600 86400 300\n  NS localhost.\n"
    for n, attendu in ((237, 0), (238, 1), (253, 1)):
        z = os.path.join(d, f"z{n}")
        with open(z, "w", encoding="ascii", newline="\n") as f:
            f.write(entete + f"{nom_long(n)} CNAME .\n*.{nom_long(n)} CNAME .\n")
        r = subprocess.run([sys.executable, VAL, z], capture_output=True, text=True)
        verifier(f"FIL-1 zone piégée avec un nom de {n} caractères : {'valide' if attendu == 0 else 'refusée'}",
                 r.returncode == attendu, r.stderr[-200:])
        r = subprocess.run([sys.executable, VAL, "--unbound", z], capture_output=True, text=True,
                           env={**os.environ, "IANPF_CHECKCONF": "/inexistant"})
        verifier(f"FIL-1 --unbound (sans unbound-checkconf : contrôle ligne seul), {n} caractères",
                 r.returncode == attendu, r.stderr[-200:])
src = open(os.path.join(RACINE, "bin", "ianpf-unbound-conf"), encoding="utf-8").read()
verifier("FIL-1 ianpf-unbound-conf n'écrit plus jamais la copie .ok au démarrage d'Unbound",
         not re.search(r'install -m 644 "\$Z" "\$Z\.ok"', src) and "zone_de_secours" in src)


def _fil1_recharger(listes):
    # P8 (10/12/2026) : la réponse d'essai est faite par ianpf-rpz-recharger (rechargement à chaud). Même exigence :
    # ianpf-listes valide (--unbound) AVANT de lui confier la zone, et la zone ne devient .ok qu'APRÈS un NXDOMAIN
    # du nom d'essai reçu de l'Unbound de la box.
    try:
        r = open(os.path.join(RACINE, "bin", "ianpf-rpz-recharger"), encoding="utf-8").read()
    except OSError:
        return False
    i_val, i_rec = listes.find("ianpf-rpz-valider --unbound"), listes.find("ianpf-rpz-recharger")
    i_essai = (r.find("essai_nom essai-maj.c2-test") if "essai_nom essai-maj.c2-test" in r else
               r.find('en_service "$(nom_preuve "$Z")"') if "echo essai-maj.c2-test.banc-ianpf.example" in r else -1)   # RPZ-À-CHAUD : nom de preuve tiré de la zone
    i_ok = max(r.find('install -m 644 "$Z" "$Z.ok"'), r.find('copier "$Z" "$Z.ok"'))   # LISTES-MÉMOIRE : copie à côté puis renommage
    return 0 <= i_val < i_rec and 0 <= i_essai < i_ok and "NXDOMAIN" in r


src = open(os.path.join(RACINE, "bin", "ianpf-listes"), encoding="utf-8").read()
verifier("FIL-1 ianpf-listes : chargement d'essai (--unbound) AVANT de poser la zone, .ok après réponse d'essai",
         "ianpf-rpz-valider --unbound" in src and ("essai_dns" in src or _fil1_recharger(src)))

# ------------------------------------------------------------------ FIL-2 : HOME_NET de Suricata en IPv6
with tempfile.TemporaryDirectory() as d:
    conf, d6 = os.path.join(d, "ianpf.conf"), os.path.join(d, "dns-ipv6.txt")
    open(conf, "w").write('BOX_RESEAU=10.99.0.0/24\nRESEAUX_INTERNES6="2001:db8:77::/48 ff02::/16"\n')
    open(d6, "w").write("fe80::/10\n2001:db8:1:2::/64\n::/0\n")
    code = open(os.path.join(RACINE, "bin", "ianpf-suricata-conf"), encoding="utf-8").read()
    code = code[:code.index("txt = open(SRC")]
    os.environ.update(IANPF_CONF=conf, IANPF_DNS_IPV6=d6)
    # 9646e3b : le programme trouve ../agent (ianpf_variables) par __file__ : donné comme s'il était lancé de bin/
    g = {"__name__": "essai", "__file__": os.path.join(RACINE, "bin", "ianpf-suricata-conf")}
    exec(compile(code, "ianpf-suricata-conf", "exec"), g)
    hn = g["home_net"]()
    nets = [ipaddress.ip_network(x) for x in hn.strip("[]").split(",")]
    def interne(a):
        a = ipaddress.ip_address(a)
        return any(a.version == n.version and a in n for n in nets)
    verifier("FIL-2 HOME_NET : PC en IPv4 (10.99.0.10) interne", interne("10.99.0.10"), hn)
    for a in ("fe80::10", "2001:db8:1:2::10", "fd00:1::10", "2001:db8:77:5::1"):
        verifier(f"FIL-2 HOME_NET : PC en IPv6 {a} interne (règles $HOME_NET / $EXTERNAL_NET applicables)", interne(a), hn)
    verifier("FIL-2 HOME_NET : Internet IPv6 (2606:4700::1) reste externe, ::/0 et multidiffusion refusés",
             not interne("2606:4700::1") and "::/0" not in hn and "ff02" not in hn, hn)

# ------------------------------------------------------------------ FIL-3 (M10 incomplet) : politique web en IPv6
with tempfile.TemporaryDirectory() as d:
    os.environ.update(IANPF_CATEGORIES_DOSSIER=os.path.join(d, "cat"), IANPF_CATEGORIES_CONF=os.path.join(d, "categories.json"),
                      IANPF_DNS_IPV6=os.path.join(d, "dns-ipv6.txt"), IANPF_RESEAU=os.path.join(d, "absent.json"),
                      IANPF_UNBOUND=os.path.join(d, "absent.conf"))
    open(os.environ["IANPF_DNS_IPV6"], "w").write("fe80::/10\n2001:db8:1:2::/64\nfd00:1::/64\n")
    sys.path.insert(0, os.path.join(RACINE, "agent"))
    C = importlib.import_module("ianpf_commun")
    K = importlib.import_module("ianpf_categories")
    C.lire_conf = lambda *a, **k: {"BOX_RESEAU": "10.99.0.0/24", "BOX_IP": "10.99.0.1", "MODE": "production"}
    C.evenement = lambda *a, **k: None
    MAC_S, MAC_D = "02:00:00:00:00:10", "02:00:00:00:00:11"     # machine stricte, machine « defaut »
    C.tables_l2 = lambda *a, **k: {"voisins": {"10.99.0.10": MAC_S, "10.99.0.11": MAC_D}, "liens": [], "inventaire": {}}
    voisins = [f"2001:db8:1:2::10 dev br-rp lladdr {MAC_S} REACHABLE", f"fd00:1::10 dev br-rp lladdr {MAC_S} STALE",
               f"fe80::10 dev br-rp lladdr {MAC_S} REACHABLE", f"2001:db8:1:2::11 dev br-rp lladdr {MAC_D} REACHABLE",
               "2001:db8:1:2::66 dev br-rp FAILED", f"2606:4700::1 dev br-rp lladdr {MAC_S} REACHABLE"]
    ROUTES6 = ["2001:db8:1:2::/64 dev br-rp proto kernel metric 256 pref medium", "fd00:1::/64 dev br-rp proto kernel metric 256",
               "fe80::/64 dev br-rp proto kernel metric 256", "ff00::/8 dev br-rp proto kernel metric 256"]
    C._sortie = lambda cmd: "\n".join(voisins) if cmd[:3] == ["ip", "-6", "neigh"] else \
        ("\n".join(ROUTES6) if cmd[:4] == ["ip", "-6", "-o", "route"] else "")
    os.makedirs(K.LISTES, exist_ok=True)
    with open(os.path.join(K.LISTES, "adulte.txt"), "w", encoding="ascii", newline="\n") as f:
        f.write(K.inverser("site-adulte.example") + "\n")
    json.dump({"version": 1, "reponse": "nxdomain", "journal_nominatif": {"actif": False, "jours": 7}, "politiques": [
        {"id": "defaut", "nom": "Par défaut", "zones": [], "reseaux": [], "categories": {}, "horaires": [], "blanche": [], "noire": []},
        {"id": "stricte", "nom": "Stricte", "zones": [], "reseaux": ["10.99.0.10/32"], "categories": {"adulte": "toujours"},
         "horaires": [], "blanche": [], "noire": []}]}, open(K.CONF, "w", encoding="utf-8"))
    K.controle = lambda *a, **k: True
    # DNS-IPV6-POSTES (10/12/2026) : le minuteur ne recompile ni ne recharge JAMAIS Unbound pour une adresse de poste ;
    # il tient à jour une table nft (adresse matérielle -> adresse fixe de la politique). Mêmes attaques qu'avant.
    NFT, APPLIQUE = [], []
    VRAIS = (K.nft_postes6, K.table_postes6_presente, K.route_postes6)
    K.nft_postes6 = lambda texte: NFT.append(texte) or True
    K.table_postes6_presente = lambda: bool(NFT)
    K.route_postes6 = lambda: None
    vrai_appliquer = K.appliquer
    K.appliquer = lambda *a, **k: APPLIQUE.append(1) or True
    open(K.VOISINS6_ANCIEN, "w").write('{"adresses": {"2001:db8:1:2::10": ["stricte", 1]}}')
    T0 = int(time.time())
    fait = K.voisins_maj(maintenant=T0)
    verifier("DNS-IPV6-POSTES minuteur : table nft des postes écrite, AUCUNE recompilation / aucun rechargement d'Unbound",
             fait is True and len(NFT) == 1 and not APPLIQUE, (fait, len(NFT), APPLIQUE))
    nft = NFT[-1] if NFT else ""
    A_S, A_D = K.adresse_poste6("stricte", MAC_S), K.adresse_poste6("defaut", MAC_D)
    verifier("DNS-IPV6-POSTES une adresse PAR POSTE dans le bloc de sa politique (débit DNS par poste, RES-13)",
             ipaddress.ip_address(A_S) in K.reseau_politique6("stricte") and ipaddress.ip_address(A_D) in K.reseau_politique6("defaut")
             and K.adresse_poste6("stricte", MAC_D) != A_S and ipaddress.ip_address(K.adresse_poste6("stricte", MAC_D)) in K.reseau_politique6("stricte")
             and K.reseau_politique6("stricte") != K.reseau_politique6("defaut"), (A_S, A_D))
    verifier("DNS-IPV6-POSTES nft : machine stricte (adresse matérielle) -> adresse de « stricte », machine « defaut » -> « defaut »",
             f"{MAC_S} : {A_S}" in nft and f"{MAC_D} : {A_D}" in nft and A_S != A_D, nft[:400])
    # P16S-R8 : question adressée au lien local de la box jamais réécrite (sa réponse ne repartait plus : R8 / M10)
    verifier("DNS-IPV6-POSTES nft : seul le DNS IPv6 (53) est réécrit, réseaux IPv6 nommés par une politique et lien local de la box exclus",
             "th dport 53 ip6 daddr != fe80::/10 ip6 saddr @directs6 ip6 saddr != @explicites6 snat ip6 to ether saddr map @pol6" in nft and "meta nfproto ipv6" in nft
             and "type nat hook input" in nft and nft.startswith(f"table inet {K.POSTES6_TABLE} {{}}\ndelete table"), nft[-300:])
    verifier("DNS-IPV6-POSTES seuls les postes RACCORDÉS (préfixes « proto kernel » + lien local) sont réécrits ; derrière un routeur, source gardée",
             "set directs6 { type ipv6_addr; flags interval; elements = { fe80::/10, 2001:db8:1:2::/64, fd00:1::/64 }; }" in nft
             and "2001:db8:99" not in nft, nft[:500])
    # 5 nouvelles adresses IPv6 du même poste (extensions de confidentialité) : rien à faire
    voisins += [f"2001:db8:1:2::{k:x}:beef dev br-rp lladdr {MAC_S} REACHABLE" for k in range(1, 6)]
    verifier("DNS-IPV6-POSTES 5 nouvelles adresses IPv6 d'un poste : rien réécrit, rien recompilé",
             K.voisins_maj(maintenant=T0 + 60) is False and len(NFT) == 1 and not APPLIQUE, (len(NFT), APPLIQUE))
    verifier("DNS-IPV6-POSTES table nft perdue (pare-feu rechargé) : réécrite à la minute suivante",
             (NFT.clear() or True) and K.voisins_maj(maintenant=T0 + 120) is True and len(NFT) == 1)
    # changement de politique d'une machine : un élément nft, toujours sans recompiler
    json.dump({"version": 1, "reponse": "nxdomain", "journal_nominatif": {"actif": False, "jours": 7}, "politiques": [
        {"id": "defaut", "nom": "Par défaut", "zones": [], "reseaux": [], "categories": {}, "horaires": [], "blanche": [], "noire": []},
        {"id": "stricte", "nom": "Stricte", "zones": [], "reseaux": ["10.99.0.10/32", "10.99.0.11/32"], "categories": {"adulte": "toujours"},
         "horaires": [], "blanche": [], "noire": []}]}, open(K.CONF, "w", encoding="utf-8"))
    verifier("DNS-IPV6-POSTES changement de politique d'une machine : table nft réécrite, AUCUN rechargement d'Unbound",
             K.voisins_maj(maintenant=T0 + 180) is True and f"{MAC_D} : {K.adresse_poste6('stricte', MAC_D)}" in NFT[-1] and not APPLIQUE, NFT[-1][:300])
    json.dump({"version": 1, "reponse": "nxdomain", "journal_nominatif": {"actif": False, "jours": 7}, "politiques": [
        {"id": "defaut", "nom": "Par défaut", "zones": [], "reseaux": [], "categories": {}, "horaires": [], "blanche": [], "noire": []},
        {"id": "stricte", "nom": "Stricte", "zones": [], "reseaux": ["10.99.0.10/32"], "categories": {"adulte": "toujours"},
         "horaires": [], "blanche": [], "noire": []}]}, open(K.CONF, "w", encoding="utf-8"))
    K.voisins_maj(maintenant=T0 + 240)      # machine « defaut » revenue à sa politique
    # renumérotation : la machine stricte a AUSSI une adresse IPv4 de « defaut » dans la table ARP -> pas rattachée
    # (union, fermé), jamais la politique la plus ouverte ; l'inventaire passif (plus ancien) ne départage pas
    vrai_l2 = C.tables_l2
    C.tables_l2 = lambda *a, **k: {"voisins": {"10.99.0.10": MAC_S, "10.99.0.12": MAC_S, "10.99.0.11": MAC_D}, "liens": [],
                                   "inventaire": {MAC_S: "10.99.0.10"}}
    K.voisins_maj(maintenant=T0 + 250)
    verifier("DNS-IPV6-POSTES machine aux adresses IPv4 de deux politiques (renumérotation) : pas rattachée (union, fermé)",
             MAC_S not in NFT[-1] and f"{MAC_D} : {A_D}" in NFT[-1], NFT[-1][:300])
    C.tables_l2 = lambda *a, **k: {"voisins": {"10.99.0.12": MAC_S}, "liens": [], "inventaire": {MAC_S: "10.99.0.10"}}
    K.voisins_maj(maintenant=T0 + 260)
    verifier("DNS-IPV6-POSTES machine renumérotée hors « stricte » (table ARP, plus fraîche que l'inventaire) -> « defaut »",
             f"{MAC_S} : {K.adresse_poste6('defaut', MAC_S)}" in NFT[-1], NFT[-1][:300])
    C.tables_l2 = vrai_l2
    K.voisins_maj(maintenant=T0 + 270)
    K.appliquer = vrai_appliquer
    K.appliquer()
    texte = open(K.INCLUDE, encoding="utf-8").read()

    def etiquettes(adresse):
        """Comme Unbound : bloc le plus précis parmi access-control / access-control-tag -> ses étiquettes."""
        a, blocs = ipaddress.ip_address(adresse), {}
        for m in re.finditer(r'(?m)^\s*access-control(-tag)?: (\S+)(?: "([^"]*)"| allow)', texte):
            n = ipaddress.ip_network(m.group(2), strict=False)
            blocs.setdefault(n, set())
            if m.group(1):
                blocs[n] |= set(m.group(3).split())
        bons = [n for n in blocs if n.version == a.version and a in n]
        return blocs[max(bons, key=lambda n: n.prefixlen)] if bons else None

    def source_vue(adresse6, mac):
        """Adresse que voit Unbound : nft la remplace par celle de la politique si l'adresse matérielle est connue."""
        m = re.search(re.escape(mac) + r" : ([0-9a-f:]+)", NFT[-1] if NFT else "")
        return m.group(1) if m else adresse6
    verifier("FIL-3 témoin IPv4 : machine stricte (10.99.0.10) filtrée « adulte »", "ianpf_c_adulte" in (etiquettes("10.99.0.10") or set()))
    for a in ("2001:db8:1:2::10", "fd00:1::10", "fe80::10", "2001:db8:1:2::3:beef"):
        verifier(f"FIL-3 ATTAQUE : machine stricte par son adresse IPv6 {a} -> toujours filtrée « adulte »",
                 "ianpf_c_adulte" in (etiquettes(source_vue(a, MAC_S)) or set()), str(etiquettes(source_vue(a, MAC_S))))
    verifier("FIL-3 ATTAQUE : machine INCONNUE par une adresse IPv6 globale -> union des catégories (fermé)",
             "ianpf_c_adulte" in (etiquettes(source_vue("2001:db8:1:2::abcd", "02:00:00:00:00:99")) or set()))
    verifier("FIL-3 machine « defaut » (2001:db8:1:2::11) : pas sur-filtrée", etiquettes(source_vue("2001:db8:1:2::11", MAC_D)) == set(),
             str(etiquettes(source_vue("2001:db8:1:2::11", MAC_D))))
    verifier("DNS-IPV6-POSTES configuration d'Unbound : aucune adresse de poste (blocs /96 des politiques seulement)",
             not re.findall(r"(?m)^\s*access-control(?:-tag)?: \S+/128", texte)
             and f"access-control: {K.reseau_politique6('stricte')} allow" in texte
             and "2001:db8:1:2::10" not in texte and "2606:4700::1" not in texte, texte[-500:])
    # nft et la route locale s'exécutent DANS l'espace réseau de la box (comme « ip -6 neigh »), jamais dans celui du service
    CMDS, vrai_run, vrai_ns = [], K.subprocess.run, C.dans_netns
    C.dans_netns = lambda cmd: ["ip", "netns", "exec", "rp-box"] + cmd
    K.subprocess.run = lambda cmd, **k: CMDS.append(cmd) or types.SimpleNamespace(returncode=0, stdout="", stderr="")
    try:
        VRAIS[0]("table inet ianpf_dns6 {}"); VRAIS[1](); VRAIS[2]()
    finally:
        K.subprocess.run, C.dans_netns = vrai_run, vrai_ns
    verifier("DNS-IPV6-POSTES nft (écriture, lecture) et route locale lancés dans l'espace réseau de la box",
             len(CMDS) == 3 and all(c[:4] == ["ip", "netns", "exec", "rp-box"] for c in CMDS)
             and CMDS[2][4:] == ["ip", "-6", "route", "replace", "local", K.POSTES6_PREFIXE, "dev", "lo"], CMDS)
    d6 = open(K.POSTES6, encoding="utf-8").read()
    verifier("FIL-3 RGPD : ni adresse matérielle ni adresse IPv6 de poste sur le disque (empreinte seulement), ancien fichier effacé",
             MAC_S not in d6 and "2001:db8" not in d6 and not os.path.exists(K.VOISINS6_ANCIEN)
             and oct(os.stat(K.POSTES6).st_mode & 0o777) in ("0o600", "0o666"), d6)

# ------------------------------------------------------------------ FIL-5 : règle « bloquer » en IPv4 seul (avertissement)
R = importlib.import_module("ianpf_regles")
conf = {"objets": {"machines": {"pc": {"ip": "10.99.0.10", "mac": ""}, "pc2": {"ip": "10.99.0.11", "mac": "02:00:00:00:00:11"}},
                   "groupes": {}, "reseaux": {"bureau": {"cidr": "10.99.0.0/25"}}}}
verifier("FIL-5 pont : blocage d'une machine sans carte -> avertissement IPv4 seulement",
         R.ipv4_seulement({"action": "bloquer", "source": ["machine:pc"], "destination": ["internet"]}, conf, {"mode": "pont"}))
verifier("FIL-5 pont : blocage d'un réseau -> avertissement", R.ipv4_seulement({"action": "refuser", "source": ["reseau:bureau"], "destination": ["tout"]}, conf, {"mode": "pont"}))
verifier("FIL-5 machine avec carte, ou mode routeur, ou autorisation : pas d'avertissement",
         not R.ipv4_seulement({"action": "bloquer", "source": ["machine:pc2"], "destination": ["internet"]}, conf, {"mode": "pont"})
         and not R.ipv4_seulement({"action": "bloquer", "source": ["machine:pc"], "destination": ["internet"]}, conf, {"mode": "routeur"})
         and not R.ipv4_seulement({"action": "autoriser", "source": ["reseau:bureau"], "destination": ["tout"]}, conf, {"mode": "pont"}))

# ------------------------------------------------------------------ FIL-6 / FIL-7 : règles de zones du pont (texte)
pf = open(os.path.join(RACINE, "bin", "ianpf-pare-feu"), encoding="utf-8").read()
zones = pf[pf.index("regles_zones() {"):pf.index("PROTOS=")]
verifier("FIL-6 zones du pont : plus aucune règle « ct state new » (paquets « invalid » refusés aussi)", "ct state new" not in zones)
verifier("FIL-7 serveur -> PC : 53 et 123 retirés de l'exception UDP par port source ; couples port source . destination",
         "sport != { 67, 137, 138, 1900, 5353, 5355 }" in zones and "67 . 68, 137 . 137, 138 . 138" in zones and "udp dport < 32768" in zones)
verifier("FIL-4 ianpf-pare-feu : chaînes forward dans les tables CrowdSec (ip et ip6), source et destination",
         "crowdsec_transit" in pf and "hook forward priority -2" in pf and "saddr @$s" in pf and "daddr @$s" in pf)

# ------------------------------------------------------------------ D7 / D9 / D13 (demandes entre agents, texte)
rs = open(os.path.join(RACINE, "bin", "ianpf-reseau"), encoding="utf-8").read()
pc = open(os.path.join(RACINE, "bin", "ianpf-pare-feu-precoce"), encoding="utf-8").read()
sc = open(os.path.join(RACINE, "bin", "ianpf-suricata-conf"), encoding="utf-8").read()
uc = open(os.path.join(RACINE, "bin", "ianpf-unbound-conf"), encoding="utf-8").read()
verifier("D7 suricata-conf : plafonds par ianpf_resilience ; anciens blocs mémoire / M5 / stats coupées retirés",
         "RS.appliquer_limites_suricata(c, mem_go)" in sc and 'c["stats"] = {"enabled": False}' not in sc
         and "if mem_go >= 7.5:" not in sc and 'st["depth"]' not in sc)
verifier("D9 code 3 : arrêt fermé (jeu du démarrage gardé, sortie 3)", 'REAPP_CODE" = 3' in pf and "exit 3" in pf and "FERME=1" in pf)
verifier("D9 RES-10 : plus de repli PSRV=tous", "PSRV=tous" not in pf and "msg.pf_ports_serveurs" in pf)
verifier("D9 RES-8 : alerter dédoublonné (une fois par heure par clé)", "-lt 3600" in pf and "md5sum" in pf)
verifier("D9 bannis6 : ensemble + entrée + transit, pont et routeur",
         all(x in t for t in (pf, rs) for x in ("set bannis6", "ip6 saddr @bannis6 counter drop", "ip6 daddr @bannis6 counter drop", "ip6 saddr @bannis6 drop")))
verifier("D9 RES-13 : débit de connexions nouvelles par source interne, IPv4 et IPv6, pont et routeur",
         all("add @conn_debit4" in t and "add @conn_debit6" in t for t in (pf, rs)))
verifier("D9 RES-13 : ip-ratelimit d'Unbound", "ip-ratelimit: %s" in uc and "ip-ratelimit-factor: 10" in uc)
regle = 'tcp dport 22 ct state new meta nfproto ipv4 add @ssh_debit { ip saddr limit rate over 6/minute burst 10 packets }'
verifier("D13 une seule logique SSH : même débit dans le pont, le routeur et le jeu précoce", all(regle in t for t in (pf, rs, pc)))
verifier("D13 ssh_bloque4/6 (15 min) + exemption des postes d'administration avant le blocage, pont et routeur",
         all("set ssh_bloque4 { type ipv4_addr; size 4096; flags timeout; timeout 15m; }" in t and "ssh_bloque6" in t for t in (pf, rs))
         and "ip saddr != { $SSH_EXEMPTS4 }" in pf and "--ssh-exempts" in pf and 'ip saddr != { " + ex4' in rs)
mail = pf[pf.index("MAIL=non"):pf.index("MAIL=non") + 300]
verifier("D13 MAIL=oui seulement si passerelle complète", 'DOMAINE_MAIL' in mail and 'SERVEUR_MAIL' in mail and "MAIL=${MAIL_PASSERELLE" not in pf)

# ------------------------------------------------------------------ versions du dégel (docs/SOURCES-PAQUETS.md § 2.6)
import glob
regles = "".join(open(f, encoding="utf-8").read() for f in glob.glob(os.path.join(RACINE, "regles", "*.rules")))
verifier("Suricata 8.0.8 : aucune règle avec ssh.protoversion / ssh.softwareversion (mots-clés retirés)",
         "ssh.protoversion" not in regles and "ssh.softwareversion" not in regles)
verifier("Suricata 8.0.8 : ja3.hash seulement en hexadécimal",
         all(re.fullmatch(r"[0-9a-fA-F]{32}", h) for h in re.findall(r'ja3\.hash;\s*content:"([^"]*)"', regles)))
lecteurs = [open(f, encoding="utf-8").read() for f in glob.glob(os.path.join(RACINE, "agent", "*.py")) + glob.glob(os.path.join(RACINE, "bin", "ianpf-*"))
            if ".bak_" not in f and os.path.isfile(f)]
verifier("Suricata 8.0.8 : tout lecteur de stats.whitelist lit aussi stats.score",
         all("score" in t for t in lecteurs if re.search(r"""stats[.\]\["']+whitelist|["']whitelist["']""", t) and "stats.json" in t))
verifier("CrowdSec 1.8.3 : transit FIL-4 sur crowdsec (IPv4) ET crowdsec6 (IPv6), table manquante signalée",
         "table IPv6 (crowdsec6) absente" in pf and "table IPv4 (crowdsec) absente" in pf and "^crowdsec[A-Za-z0-9_-]{0,30}$" in pf)

uc = open(os.path.join(RACINE, "bin", "ianpf-unbound-conf"), encoding="utf-8").read()
verifier("D15-ter : zones en ligne de Rspamd coupées pour la box seule, jamais rspamd.com en entier",
         all(z in uc for z in ("maps.rspamd.com", "_fuzzy._tcp.rspamd.com", "asn6.rspamd.com", "uribl.rspamd.com"))
         and "access-control-view: 127.0.0.0/8 ianpf_box" in uc
         and "rspamd.com" not in re.search(r"for z in ([^;]*);", uc[uc.index("D15-ter"):]).group(1).split())
verifier("RES-13 : chaîne printf d'awk sur une seule ligne (pas de saut de ligne littéral)", "ip-ratelimit: %s\\n" in uc)

pf = open(os.path.join(RACINE, "bin", "ianpf-pare-feu"), encoding="utf-8").read()
rs = open(os.path.join(RACINE, "bin", "ianpf-reseau"), encoding="utf-8").read()
verifier("D-VPN-1b : quarantaine6 et quarantaine_port (noms de D-VPN-1), entrée et sortie, pont et routeur",
         all(x in t for t in (pf, rs) for x in ("set quarantaine6     { type ipv6_addr; flags timeout; }",
                                                 "set quarantaine_port { type ifname; flags timeout; }",
                                                 "ip6 saddr @quarantaine6 ip6 daddr != fe80::/10 counter drop",
                                                 "ip6 daddr @quarantaine6", "iifname @quarantaine_port", "oifname @quarantaine_port")))
verifier("VPN-13 : battements et portail VPN depuis les zones PC et serveurs seulement",
         "meta mark & 0xf0 { 0x20, 0x40 } tcp dport $POSTES_PORT accept" in pf and "iifname {{ {ADM} }} tcp dport {PP} accept" in rs
         and "iifname {{ {BR} }} tcp dport {PP} accept" not in rs)
verifier("VPN-19 : « autre port » -> serveurs comme les PC ; serveurs -> « autre port » comme vers les PC",
         "meta mark { 0x24, 0x54 }" in pf and "meta mark { 0x42, 0x45 }" in pf and "meta mark 0x24 " not in pf)
verifier("VPN-21 : plus d'ouverture fixe 51820 / 51821-51839 / IKE ; chaîne box_vpn_ports (pont et routeur, --vpn-ports)",
         "udp dport 51821-51839 accept" not in pf + rs and "jump box_vpn_ports" in pf and "jump box_vpn_ports" in rs
         and "--vpn-ports" in pf and "add chain inet ianpf box_vpn_ports" in pf + rs)

# D16-NFLOG (DUR-5) : plus aucune règle « log » vers le journal du noyau (qui ajoute MAC=) ; journal() lit pare-feu.log
sans_groupe = [(f, l) for f in ("bin/ianpf-pare-feu", "bin/ianpf-reseau", "agent/ianpf_regles.py", "agent/ianpf_pays.py")
               for l in open(os.path.join(RACINE, f), encoding="utf-8").read().splitlines()
               if "log prefix" in l and "group 46" not in l and not l.lstrip().startswith("#")]
verifier("D16-NFLOG : toutes les règles « log » en NFLOG groupe 46 (pont, routeur, règles lisibles, pays)", not sans_groupe, str(sans_groupe[:2]))
with tempfile.TemporaryDirectory() as d:
    j = os.path.join(d, "pare-feu.log")
    open(j + ".1", "w").write("2026-12-09T10:00:00+0100 ianpf-regle r1 B IN=br0 OUT=eno1 SRC=10.99.0.10 DST=1.1.1.1 LEN=60 PROTO=TCP SPT=5 DPT=22\n")
    open(j, "w").write("2026-12-09T11:00:00+0100 ianpf-zone IN=br0 OUT= SRC=10.99.0.20 DST=10.99.0.10 PROTO=UDP SPT=1 DPT=2\n"
                       "2026-12-09T11:00:01+0100 ianpf-regle r2 R IN=br0 OUT=br0 SRC=fd00::1 DST=fd00::2 PROTO=UDP SPT=1 DPT=53\n")
    R.JOURNAL_PF = j
    jr = R.journal()
    verifier("D16-NFLOG : ianpf_regles.journal() lit pare-feu.log (+ .1), plus journalctl -k",
             [(x["id"], x["action"], x["port"]) for x in jr] == [("r1", "B", "22"), ("r2", "R", "53")]
             and '"journalctl"' not in open(os.path.join(RACINE, "agent", "ianpf_regles.py"), encoding="utf-8").read().split("def journal(")[1].split("\ndef ")[0], str(jr))

# SYS-1 : port 80 depuis Internet seulement par l'ensemble à durée limitée acme_ouvert, après menaces / bannis / quarantaine
def _ordre(txt, *motifs):
    pos = [txt.find(m) for m in motifs]
    return all(p >= 0 for p in pos) and pos == sorted(pos)
verifier("SYS-1 : ensemble acme_ouvert (timeout) + règle zone Internet APRÈS bannis6, AVANT « rien d'autre » (pont)",
         "set acme_ouvert { type inet_service; flags timeout; }" in pf
         and _ordre(pf, "ip saddr @quarantaine_vpn", "ip saddr @bannis drop", "ip6 saddr @bannis6 drop",
                    "meta mark & 0xf0 == 0x10 tcp dport @acme_ouvert counter accept", "rien d'autre depuis Internet\""))
verifier("SYS-1 : idem en routeur (iifname WAN), après bannis6, avant « rien d'autre »",
         "set acme_ouvert { type inet_service; flags timeout; }" in rs
         and _ordre(rs, "ip6 saddr @bannis6 drop", "tcp dport @acme_ouvert counter accept", "rien d\\'autre depuis Internet"))
verifier("SYS-1 : commande --acme on [1-30 min]|off|etat (élément « 80 timeout Nm »), aucun port 80 Internet sans l'ensemble",
         '"{ 80 timeout ${m}m }"' in pf and "--acme on [minutes]|off|etat" in pf
         and "== 0x10 tcp dport 80" not in pf and "WAN} }} tcp dport 80" not in rs)

# D-SYS-SW-3 : garde ARP des switchs (pont et routeur), ensembles remplis par switchs_arp / --switchs-arp
GARDE_SW = "arp saddr ip @switchs_ip arp saddr ip . arp saddr ether != @switchs_arp counter drop"
verifier("D-SYS-SW-3 : garde ARP des switchs (ensembles + règle) en pont et en routeur ; --switchs-arp ; appel au chargement",
         all("set switchs_arp { type ipv4_addr . ether_addr; }" in t and GARDE_SW in t for t in (pf, rs))
         and "--switchs-arp" in pf and '\nswitchs_arp 2>"$ERR"' in pf)
# D-SYS-1b : jetons ACME servis par la page de blocage (contrôle détaillé : banc/essai-acme-webroot.py)
kat = open(os.path.join(RACINE, "agent", "ianpf_categories.py"), encoding="utf-8").read()
verifier("D-SYS-1b : jeton [A-Za-z0-9_-], ouverture O_NOFOLLOW par dir_fd, text/plain",
         'RE_JETON_ACME = re.compile(r"[A-Za-z0-9_-]{1,128}")' in kat and "dir_fd=dfd" in kat
         and '"Content-Type", "text/plain"' in kat)

# D-INSTALL-3 : ianpf-listes sans réseau -> code 0, listes intactes, rien redémarré, évènement par source
if sys.platform.startswith("linux"):
    import subprocess
    r = subprocess.run(["bash", os.path.join(RACINE, "banc", "essai-listes-hors-ligne.sh")], capture_output=True, text=True, timeout=300)
    verifier("D-INSTALL-3 : ianpf-listes hors ligne (essai-listes-hors-ligne.sh)", r.returncode == 0,
             (r.stdout + r.stderr).strip().splitlines()[-3:])
else:
    print("(D-INSTALL-3 : essai-listes-hors-ligne.sh joué sous Linux seulement)")
verifier("D-INSTALL-3 : ianpf-listes finit par « exit 0 » et ne recharge que ce qui a changé",
         open(os.path.join(RACINE, "bin", "ianpf-listes"), encoding="utf-8").read().rstrip().endswith("exit 0")
         and "Aucune liste changée : DNS et pare-feu non rechargés." in open(os.path.join(RACINE, "bin", "ianpf-listes"), encoding="utf-8").read())

print(f"== essai-rejeu-filtrage : {OK} OK, {KO} échec(s)")
sys.exit(1 if KO else 0)
