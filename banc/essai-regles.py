#!/usr/bin/env python3
# IA-N Pare-feu — essais unitaires du compilateur de règles (agent/ianpf_regles.py), SANS nft ni root :
# validation stricte, refus des injections, sortie nft relue ligne par ligne (pont et routeur),
# horaires convertis en UTC, NAT, simulation « quelle règle s'appliquerait ? », modifications.
# Usage : python3 banc/essai-regles.py   (code 0 = tout bon)
# Licence : GPL-3.0-or-later
import copy, os, re, sys, tempfile
ICI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ICI, "..", "agent"))
os.environ.setdefault("IANPF_REGLES_DIR", tempfile.mkdtemp(prefix="ianpf-regles-essai-"))
import ianpf_regles as R

OK = KO = 0


def verif(nom, cond, detail=""):
    global OK, KO
    if cond:
        OK += 1
        print(f"ok   {nom}")
    else:
        KO += 1
        print(f"ÉCHEC {nom} {detail}")


def refuse(nom, conf, ctx, code):
    try:
        R.valider(conf, ctx)
    except R.ErreurRegles as e:
        verif(nom, e.code == code, f"(code {e.code} {e.detail}, attendu {code})")
        return
    verif(nom, False, "(accepté, attendu refus " + code + ")")


CONF_BOX = {"PORT_WAN": "rp-wan", "PORT_LAN": "rp-lan", "PORT_CAM": "rp-cam", "PORT_SRV": "rp-srv", "BOX_RESEAU": "10.99.0.0/24"}
VPN = {"alice": {"ip": "10.98.0.2", "groupes": ["compta"]}, "bob": {"ip": "10.98.0.3", "groupes": ["compta", "it"]},
       "pirate;drop": {"ip": "10.98.0.9"}, "hors": {"ip": "192.168.1.5"}}
PONT = R.contexte(reseau={}, services={"erp": ["tcp/8000-8010", "udp/5000"], "x y": ["tcp/1"], "mauvais": ["tcp/99999"]},
                  vpn=VPN, conf_box=CONF_BOX, decalage_min=60)
RESEAU_RT = {"version": 1, "mode": "routeur",
             "wan": [{"id": "wan1", "port": "eno1", "type": "dhcp"}, {"id": "wan2", "port": "eno4", "type": "pppoe", "interface": "ppp0"}],
             "zones": [{"id": "pc", "nom": "PC", "port": "eno2", "vlan": None, "adresse": "192.168.2.1/24", "internet": True},
                       {"id": "cam", "nom": "Caméras", "port": "eno3", "vlan": 20, "adresse": "10.10.0.1/24", "internet": False},
                       {"id": "bad", "port": "eno3; flush ruleset", "adresse": "10.11.0.1/24"}],
             "matrice": {"pc>cam": ["rtsp"], "cam>pc": "bloque"}}
RT = R.contexte(reseau=RESEAU_RT, services={}, vpn=VPN, conf_box={}, decalage_min=60)

# ---------------------------------------------------------------- contexte
verif("pont : zones pc/cam/srv/vpn", sorted(PONT["zones"]) == ["cam", "pc", "srv", "vpn"])
verif("pont : repère d'entrée PC", PONT["zones"]["pc"]["src"] == "meta mark & 0xf0 == 0x20")
verif("pont : repère de sortie caméras", PONT["zones"]["cam"]["dst"] == "meta mark & 0x0f == 0x3")
verif("services.json : service valide gardé", "erp" in PONT["services"])
verif("services.json : nom et port invalides ignorés", "x y" not in PONT["services"] and "mauvais" not in PONT["services"])
verif("VPN : nom à injection et IP hors VPN ignorés", sorted(PONT["vpn"]) == ["alice", "bob"])
verif("routeur : zone VLAN = eno3.20", RT["zones"]["cam"]["dst"] == 'oifname "eno3.20"')
verif("routeur : zone à interface invalide ignorée", "bad" not in RT["zones"])
verif("routeur : Internet = eno1 + ppp0", RT["internet"]["dst"] == 'oifname { "eno1", "ppp0" }')

# ---------------------------------------------------------------- configuration type
BASE = {
    "version": 1, "prochain": 1,
    "objets": {
        "machines": {"nas": {"ip": "10.99.0.30", "libelle": "NAS"}, "compta1": {"ip": "10.99.0.10", "mac": "02:00:00:00:00:10"},
                     "tel": {"mac": "02:00:00:00:00:99"}},
        "groupes": {"serveurs": {"membres": ["nas"]}, "postes": {"membres": ["compta1", "tel"]}},
        "reseaux": {"bureau": {"cidr": "10.99.0.0/25"}},
        "services": {"metier": {"ports": ["tcp/9000", "tcp/9001-9002", "udp/9000"]}},
        "horaires": {"bureau": {"jours": ["lun", "mar", "mer", "jeu", "ven"], "debut": "08:00", "fin": "18:00"},
                     "nuit": {"jours": ["sam"], "debut": "22:00", "fin": "06:00"}},
    },
    "regles": [
        {"id": "r1", "nom": "Bloquer SSH vers NAS", "actif": True, "source": ["zone:pc"], "destination": ["machine:nas"],
         "service": ["ssh"], "horaire": None, "action": "bloquer", "journaliser": True, "commentaire": "test ; \"x\" { }"},
        {"id": "r2", "nom": "Web au bureau", "actif": True, "source": ["groupe:postes"], "destination": ["internet"],
         "service": ["web", "metier"], "horaire": "bureau", "action": "autoriser", "journaliser": False, "commentaire": ""},
        {"id": "r3", "nom": "Compta VPN", "actif": True, "source": ["vpngroupe:compta", "vpn:inconnu"], "destination": ["groupe:serveurs"],
         "service": ["tout"], "horaire": None, "action": "refuser", "journaliser": False, "commentaire": ""},
        {"id": "r4", "nom": "Inactive", "actif": False, "source": ["tout"], "destination": ["tout"],
         "service": ["tout"], "horaire": None, "action": "bloquer", "journaliser": False, "commentaire": ""},
        {"id": "r5", "nom": "VPN vide", "actif": True, "source": ["vpngroupe:personne"], "destination": ["tout"],
         "service": ["tout"], "horaire": None, "action": "autoriser", "journaliser": False, "commentaire": ""},
    ],
    "nat": [],
}
conf = R.valider(copy.deepcopy(BASE), PONT)
texte = R.compiler(conf, PONT)
L = texte.splitlines()
print("----- sortie nft (pont) -----")
print(texte)
print("-----------------------------")
add = [l[len("add rule inet ianpf regles_admin "):] for l in L if l.startswith("add rule inet ianpf regles_admin ")]
verif("en-tête : chaîne créée puis vidée", L[2:5] == ["add table inet ianpf", "add chain inet ianpf regles_admin", "flush chain inet ianpf regles_admin"])
verif("un compteur par règle", all(f"add counter inet ianpf rg_r{i}" in L for i in range(1, 6)))
verif("r1 : journal limité AVANT la ligne de verdict", add[0] == 'meta mark & 0xf0 == 0x20 ip daddr { 10.99.0.30 } tcp dport { 22 } ct state new limit rate 5/second log prefix "ianpf-regle r1 B " group 46'
      and add[1] == 'meta mark & 0xf0 == 0x20 ip daddr { 10.99.0.30 } tcp dport { 22 } ct state new counter name "rg_r1" drop', add[:2])
verif("aucun libellé ni commentaire dans nft", "Bloquer" not in texte and "test ;" not in texte and "NAS" not in texte)
r2 = [l for l in add if '"rg_r2"' in l]
verif("r2 : machine IP+MAC en source = IP ET carte", any(l.startswith("ip saddr 10.99.0.10 ether saddr 02:00:00:00:00:10 ") for l in r2))
verif("r2 : machine MAC seule en source", any(l.startswith("ether saddr { 02:00:00:00:00:99 } ") for l in r2))
# audit filtrage M2 : « bloquer » une machine IP+MAC = l'adresse OU la carte (IPv6, autre IPv4 : bloquée quand même)
cm2 = copy.deepcopy(BASE)
cm2["regles"] = [{"id": "r9", "nom": "x", "actif": True, "source": ["machine:compta1"], "destination": ["machine:compta1"],
                  "service": ["tout"], "horaire": None, "action": "bloquer", "journaliser": False, "commentaire": ""}]
a9 = [l for l in R.compiler(R.valider(cm2, PONT), PONT).splitlines() if '"rg_r9"' in l]
verif("M2 : bloquer une machine IP+MAC = adresse OU carte (source et destination)",
      any(l.startswith("add rule inet ianpf regles_admin ip saddr 10.99.0.10 ") and "ether" not in l for l in a9)
      and any("ether saddr 02:00:00:00:00:10 " in l and "ip saddr" not in l for l in a9)
      and any("ether daddr 02:00:00:00:00:10" in l for l in a9), a9)
verif("r2 : services fusionnés par protocole", any("tcp dport { 80, 443, 8080, 8443, 9000-9002 }" in l for l in r2)
      and any("udp dport { 80, 443, 8080, 8443, 9000 }" in l for l in r2))
verif("r2 : horaire bureau converti en UTC (08:00-18:00 locale, UTC+1 -> 07:00:00-16:59:59)",
      all('meta day { "Monday", "Tuesday", "Wednesday", "Thursday", "Friday" } meta hour "07:00:00"-"16:59:59"' in l for l in r2), r2[:1])
verif("r2 : destination Internet (pont)", all("meta mark & 0x0f == 0x1" in l for l in r2))
verif("r2 : 2 sources x 2 protocoles = 4 lignes", len(r2) == 4, len(r2))
r3 = [l for l in add if '"rg_r3"' in l]
verif("r3 : groupe VPN -> adresses des membres sur l'interface VPN", all(l.startswith('iifname "wg-ianpf" ip saddr { 10.98.0.2/31 }') for l in r3), r3)
verif("r3 : refuser sans service = TCP reset puis ICMP", len(r3) == 2 and r3[0].endswith("reject with tcp reset") and "meta l4proto tcp" in r3[0]
      and r3[1].endswith("reject with icmpx type admin-prohibited"), r3)
verif("r4 inactive : aucune ligne", not any('"rg_r4"' in l for l in add))
verif("r5 groupe VPN vide : AUCUNE ligne (jamais « tout »)", not any('"rg_r5"' in l for l in add))
verif("pas de NAT en pont : table NAT supprimée", L[-2:] == ["table inet ianpf_regles", "delete table inet ianpf_regles"], L[-2:])
verif("toutes les lignes en « ct state new »", all("ct state new" in l for l in add))
# chaque ligne nft ne contient que des caractères sûrs
verif("alphabet nft restreint", all(re.fullmatch(r'[A-Za-z0-9 _.:/,{}"&=<>!@#\-;()\[\]\']+', l) for l in L if not l.startswith("#")))

# ---------------------------------------------------------------- horaires
seg = R.segments_utc({"jours": ["sam"], "debut": "22:00", "fin": "06:00"}, 60)
verif("plage de nuit samedi 22h-6h (UTC+1) = sam 21:00-23:59:59 + dim 00:00-04:59:59",
      seg == [([6], 0, 5 * 3600 - 1), ([5], 21 * 3600, 86399)], seg)
seg = R.segments_utc({"jours": ["lun"], "debut": "00:30", "fin": "02:00"}, 60)
verif("lundi 00:30-02:00 (UTC+1) = dimanche 23:30 UTC + lundi 00:00-00:59:59",
      seg == [([0], 0, 3599), ([6], 23 * 3600 + 1800, 86399)], seg)
seg = R.segments_utc({"jours": R.JOURS, "debut": "00:00", "fin": "23:59"}, 0)
verif("tous les jours : pas de « meta day »", R.termes_horaire("x", {"objets": {"horaires": {"x": {"jours": R.JOURS, "debut": "08:00", "fin": "09:00"}}}},
      {"decalage_min": 0}) == ['meta hour "08:00:00"-"08:59:59"'])
verif("horaire dans la plage (simulation)", R._dans_horaire(BASE["objets"]["horaires"]["nuit"], 6, 3 * 60))
verif("horaire hors plage (simulation)", not R._dans_horaire(BASE["objets"]["horaires"]["nuit"], 6, 23 * 60))

# ---------------------------------------------------------------- refus (validation stricte, injections)
def avec(modif):
    c = copy.deepcopy(BASE)
    modif(c)
    return c


refuse("injection dans l'identifiant de règle", avec(lambda c: c["regles"][0].update(id="r1; flush ruleset")), PONT, "identifiant")
refuse("injection dans une IP", avec(lambda c: c["objets"]["machines"]["nas"].update(ip="10.0.0.1 } accept #")), PONT, "ip")
refuse("injection dans un port", avec(lambda c: c["objets"]["services"]["metier"].update(ports=["tcp/80 accept"])), PONT, "port")
refuse("injection dans une heure", avec(lambda c: c["objets"]["horaires"]["bureau"].update(debut='08:00" accept')), PONT, "heure")
refuse("jour inconnu", avec(lambda c: c["objets"]["horaires"]["bureau"].update(jours=["Monday"])), PONT, "jours")
refuse("adresse matérielle invalide", avec(lambda c: c["objets"]["machines"]["nas"].update(mac="zz:00:00:00:00:00")), PONT, "mac")
refuse("adresse matérielle de diffusion", avec(lambda c: c["objets"]["machines"]["nas"].update(mac="ff:ff:ff:ff:ff:ff")), PONT, "mac")
refuse("port hors bornes", avec(lambda c: c["objets"]["services"]["metier"].update(ports=["tcp/0"])), PONT, "port")
refuse("plage de ports à l'envers", avec(lambda c: c["objets"]["services"]["metier"].update(ports=["tcp/90-80"])), PONT, "port")
refuse("référence inconnue", avec(lambda c: c["regles"][0].update(destination=["machine:absente"])), PONT, "inconnu")
refuse("zone inconnue", avec(lambda c: c["regles"][0].update(source=["zone:dmz"])), PONT, "inconnu")
refuse("« tout » mélangé", avec(lambda c: c["regles"][0].update(source=["tout", "zone:pc"])), PONT, "tout_seul")
refuse("source vide", avec(lambda c: c["regles"][0].update(source=[])), PONT, "vide")
refuse("action inconnue", avec(lambda c: c["regles"][0].update(action="accept")), PONT, "action")
refuse("service inconnu", avec(lambda c: c["regles"][0].update(service=["ssh; drop"])), PONT, "inconnu")
refuse("machine MAC seule en destination", avec(lambda c: c["regles"][0].update(destination=["machine:tel"])), PONT, "mac_destination")
refuse("identifiant en double", avec(lambda c: c["regles"].append(dict(c["regles"][0]))), PONT, "double")
refuse("service qui masque un service commun", avec(lambda c: c["objets"]["services"].update(web={"ports": ["tcp/1"]})), PONT, "double")
refuse("caractère de contrôle dans un libellé", avec(lambda c: c["regles"][0].update(nom="a\nb")), PONT, "texte")
refuse("booléen non booléen", avec(lambda c: c["regles"][0].update(actif="oui")), PONT, "parametre")
refuse("réseau trop large", avec(lambda c: c["objets"]["reseaux"]["bureau"].update(cidr="0.0.0.0/0")), PONT, "reseau")
refuse("groupe vers machine absente", avec(lambda c: c["objets"]["groupes"]["serveurs"].update(membres=["xx"])), PONT, "inconnu")
refuse("NAT actif en mode pont", avec(lambda c: c["nat"].append({"id": "n1", "actif": True, "wan": "wan1", "proto": "tcp",
                                                                 "port_ext": "8080", "ip_int": "10.99.0.30", "port_int": "80"})), PONT, "nat_pont")
refuse("plage horaire vide (début = fin)", avec(lambda c: c["objets"]["horaires"]["bureau"].update(fin="08:00")), PONT, "heure")

# ---------------------------------------------------------------- routeur + NAT
BASE_RT = copy.deepcopy(BASE)
BASE_RT["objets"]["machines"] = {"nas": {"ip": "192.168.2.30"}, "cam1": {"ip": "10.10.0.20"}}
BASE_RT["objets"]["groupes"] = {"serveurs": {"membres": ["nas"]}}
BASE_RT["objets"]["reseaux"] = {"partenaire": {"cidr": "203.0.113.0/24"}}
BASE_RT["regles"] = [
    {"id": "r1", "nom": "cam -> nas rtsp", "actif": True, "source": ["zone:cam"], "destination": ["machine:nas"],
     "service": ["rtsp"], "horaire": None, "action": "autoriser", "journaliser": False, "commentaire": ""},
    {"id": "r2", "nom": "PC -> Internet bloqué la nuit", "actif": True, "source": ["zone:pc"], "destination": ["internet"],
     "service": ["tout"], "horaire": "nuit", "action": "bloquer", "journaliser": True, "commentaire": ""},
]
BASE_RT["nat"] = [{"id": "n3", "nom": "NAS web", "actif": True, "wan": "wan1", "proto": "tcpudp", "port_ext": "8080",
                   "ip_int": "192.168.2.30", "port_int": "80", "source_autorisee": ["reseau:partenaire"], "commentaire": ""}]
crt = R.valider(copy.deepcopy(BASE_RT), RT)
trt = R.compiler(crt, RT)
print("----- sortie nft (routeur) -----")
print(trt)
print("--------------------------------")
Lr = trt.splitlines()
verif("routeur : zone source par interface", any(l.startswith('add rule inet ianpf regles_admin iifname "eno3.20" ip daddr { 192.168.2.30 } tcp dport { 554 }') for l in Lr))
verif("routeur : NAT dnat tcp+udp avec source autorisée", 'iifname "eno1" ip saddr { 203.0.113.0/24 } tcp dport 8080 counter name "nat_n3" dnat ip to 192.168.2.30:80' in trt
      and 'iifname "eno1" ip saddr { 203.0.113.0/24 } udp dport 8080 counter name "nat_n3" dnat ip to 192.168.2.30:80' in trt)
verif("routeur : transit du flux redirigé en tête de regles_admin",
      Lr[Lr.index(next(l for l in Lr if l.startswith("add rule")))].endswith("ip daddr 192.168.2.30 tcp dport 80 ct status dnat ct state new counter accept"))
verif("routeur : chaîne dnat en prerouting", "    type nat hook prerouting priority dstnat - 5; policy accept;" in Lr)
verif("routeur : nuit + Internet", any('oifname { "eno1", "ppp0" }' in l and '"rg_r2" drop' in l for l in Lr))
refuse("NAT vers une adresse hors zones", avec(lambda c: (c.update(objets=BASE_RT["objets"], regles=[]),
       c["nat"].append(dict(BASE_RT["nat"][0], ip_int="8.8.8.8")))), RT, "nat_ip")
refuse("NAT vers la box elle-même", avec(lambda c: (c.update(objets=BASE_RT["objets"], regles=[]),
       c["nat"].append(dict(BASE_RT["nat"][0], ip_int="192.168.2.1")))), RT, "nat_ip")
refuse("NAT sur un port de la box (8443)", avec(lambda c: (c.update(objets=BASE_RT["objets"], regles=[]),
       c["nat"].append(dict(BASE_RT["nat"][0], port_ext="8400-8500", port_int="")))), RT, "port_box")
refuse("NAT WAN inconnu", avec(lambda c: (c.update(objets=BASE_RT["objets"], regles=[]),
       c["nat"].append(dict(BASE_RT["nat"][0], wan="wan9")))), RT, "wan")
refuse("NAT plage + port interne", avec(lambda c: (c.update(objets=BASE_RT["objets"], regles=[]),
       c["nat"].append(dict(BASE_RT["nat"][0], port_ext="9000-9010", port_int="80")))), RT, "port")

# ---------------------------------------------------------------- simulation
def sim(ctx, c, **f):
    return R.simuler(c, ctx, f)


s = sim(PONT, conf, src_zone="pc", src_ip="10.99.0.10", dst_zone="srv", dst_ip="10.99.0.30", proto="tcp", port="22")
verif("simulation : r1 bloque SSH PC -> NAS", s["par"] == "regle" and s["id"] == "r1" and s["decision"] == "bloquer", s)
s = sim(PONT, conf, src_zone="pc", src_ip="10.99.0.10", dst_zone="internet", dst_ip="198.51.100.80", proto="tcp", port="443", jour="mar", heure="10:00")
verif("simulation : r2 autorise le web au bureau (mardi 10h)", s["id"] == "r2" and s["decision"] == "autoriser", s)
s = sim(PONT, conf, src_zone="pc", src_ip="10.99.0.10", dst_zone="internet", dst_ip="198.51.100.80", proto="tcp", port="443", jour="mar", heure="20:00")
verif("simulation : hors horaire -> règle suivante / matrice (pont)", s["par"] == "matrice" and s["decision"] == "pont"
      and s["etapes"] == [{"id": "r2", "hors_horaire": True}], s)
s = sim(PONT, conf, src_zone="vpn", src_ip="10.98.0.3", dst_zone="srv", dst_ip="10.99.0.30", proto="udp", port="53")
verif("simulation : utilisateur VPN du groupe compta -> r3 refuser", s["id"] == "r3" and s["decision"] == "refuser", s)
s = sim(PONT, conf, src_zone="vpn", src_ip="10.98.0.7", dst_zone="srv", dst_ip="10.99.0.30", proto="udp", port="53")
verif("simulation : IP VPN inconnue -> pas r3", s.get("id") != "r3", s)
c2 = copy.deepcopy(BASE)
c2["regles"].insert(0, {"id": "r9", "nom": "tout permis PC->NAS", "actif": True, "source": ["zone:pc"], "destination": ["machine:nas"],
                        "service": ["tout"], "horaire": None, "action": "autoriser", "journaliser": False, "commentaire": ""})
c2 = R.valider(c2, PONT)
s = sim(PONT, c2, src_zone="pc", src_ip="10.99.0.10", dst_zone="srv", dst_ip="10.99.0.30", proto="tcp", port="22")
verif("ordre : une règle plus haute gagne (simulation)", s["id"] == "r9" and s["decision"] == "autoriser", s)
a2 = [l for l in R.compiler(c2, PONT).splitlines() if l.startswith("add rule") and "counter name" in l]
verif("ordre : la même règle est plus haute dans nft", '"rg_r9"' in a2[0] and '"rg_r1"' in a2[1], a2[:2])
s = sim(RT, crt, src_ip="10.10.0.20", dst_ip="192.168.2.30", proto="tcp", port="554")
verif("simulation routeur : zones déduites des adresses -> r1", s["id"] == "r1", s)
s = sim(RT, crt, src_ip="10.10.0.20", dst_ip="192.168.2.30", proto="tcp", port="80")
verif("simulation routeur : matrice cam>pc = bloque", s["par"] == "matrice" and s["decision"] == "bloquer" and s["cle"] == "cam>pc", s)
s = sim(RT, crt, src_ip="192.168.2.10", dst_ip="10.10.0.20", proto="tcp", port="554")
verif("simulation routeur : matrice pc>cam = [rtsp] -> autoriser", s["decision"] == "autoriser" and s["par"] == "matrice", s)
s = sim(RT, crt, src_ip="203.0.113.7", proto="tcp", port="8080")
verif("simulation routeur : redirection de port", s["par"] == "nat" and s["vers"] == "192.168.2.30:80", s)
s = sim(RT, crt, src_ip="198.18.0.7", proto="tcp", port="8080")
verif("simulation routeur : redirection refusée hors source autorisée", s["par"] != "nat", s)
try:
    R.simuler(conf, PONT, {"src_ip": "10.99.0.10", "dst_zone": "srv", "proto": "tcp", "port": "22"})
    verif("simulation pont : zone requise", False)
except R.ErreurRegles as e:
    verif("simulation pont : zone requise", e.code == "zone_requise")

# ---------------------------------------------------------------- modifications (interface)
n = R.changer(conf, {"objet": "regle", "op": "enregistrer", "id": "", "position": 0,
                     "valeur": {"nom": "nouvelle", "actif": True, "source": ["zone:cam"], "destination": ["internet"], "service": ["tout"],
                                "horaire": None, "action": "bloquer", "journaliser": False, "commentaire": ""}}, PONT)
verif("ajout en tête : identifiant r6 généré", n["regles"][0]["id"] == "r6" and n["prochain"] == 7, (n["regles"][0]["id"], n["prochain"]))
n2 = R.changer(n, {"objet": "regle", "op": "deplacer", "id": "r6", "position": 3}, PONT)
verif("déplacement", [r["id"] for r in n2["regles"]] == ["r1", "r2", "r3", "r6", "r4", "r5"], [r["id"] for r in n2["regles"]])
n3 = R.changer(n2, {"objet": "regle", "op": "basculer", "id": "r6"}, PONT)
verif("basculer actif", n3["regles"][3]["actif"] is False)
try:
    R.changer(conf, {"objet": "machines", "op": "supprimer", "id": "nas"}, PONT)
    verif("suppression d'un objet utilisé refusée", False)
except R.ErreurRegles as e:
    verif("suppression d'un objet utilisé refusée", e.code == "utilise", e.code)
n4 = R.changer(conf, {"objet": "machines", "op": "enregistrer", "id": "imprimante", "valeur": {"ip": "10.99.0.40"}}, PONT)
verif("ajout d'une machine", n4["objets"]["machines"]["imprimante"]["ip"] == "10.99.0.40")
try:
    R.changer(conf, {"objet": "machines", "op": "enregistrer", "id": "nas", "valeur": {"ip": "10.99.0.41"}}, PONT)
    verif("création d'un objet existant refusée", False)
except R.ErreurRegles as e:
    verif("création d'un objet existant refusée", e.code == "double")
verif("empreinte stable", R.empreinte(conf) == R.empreinte(R.valider(copy.deepcopy(conf), PONT)))
verif("références utilisées", "machine:nas" in R.references(conf) and "horaire:bureau" in R.references(conf))

print(f"\n{OK} ok, {KO} échec(s)")
sys.exit(1 if KO else 0)
