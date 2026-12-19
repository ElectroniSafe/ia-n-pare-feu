#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE (porte) : LISTES-PROTÉGÉES (10/12/2026). Une liste de menaces ne coupe jamais la box
# de son propre réseau : entrées qui chevauchent le réseau local (VLAN compris), le VPN, un site relié, la box, sa
# passerelle, son accès Internet (IPv4/IPv6), les DNS amont, le portail, les mises à jour, ou une plage privée ou
# réservée -> écartées ENTIÈRES (un /8 qui contient le réseau local n'est jamais découpé), comptées dans
# listes-ecartees.json, alerte orange au-delà du seuil (10 entrées, ou 1 % d'une source), une fois par changement ;
# ensemble recalculé quand l'accès Internet change (« verifier »). Noms de la zone RPZ portant une adresse : idem.
# Faux « ip » (adresses et passerelles), faux nft, faux vpn.json, faux unbound.conf, faux cache des noms.
# Licence : GPL-3.0-or-later
import json, os, subprocess, sys, tempfile

ICI = os.path.dirname(os.path.abspath(__file__)); RACINE = os.path.dirname(ICI)
OK = KO = 0


def v(nom, cond, detail=""):
    global OK, KO
    if cond:
        OK += 1; print("OK    " + nom)
    else:
        KO += 1; print("ECHEC " + nom + (" — " + str(detail)[:400] if detail else ""))


def lire(rel):
    return open(os.path.join(RACINE, rel), encoding="utf-8").read().replace("\r\n", "\n")


T = tempfile.mkdtemp()
J = lambda *p: os.path.join(T, *p)
open(J("conf"), "w").write('MODE="pont"\nBOX_RESEAU="192.168.10.0/24"\nBOX_IP="192.168.10.2"\nPASSERELLE="192.168.10.1"\n'
                          'DNS_INTERNES="192.168.10.53"\nRESEAUX_INTERNES="192.168.20.0/24"\n')
open(J("unbound.conf"), "w").write("forward-zone:\n  name: \".\"\n  forward-addr: 9.9.9.9@853\n  forward-addr: 2620:fe::fe\n")
json.dump({"reglages": {"reseau": "10.98.0.0/24"}, "sites": {"s1": {"etat": "actif", "reseaux_distants": ["198.18.5.0/24"]}},
           "ipsec": {"actif": True, "pairs": {"p1": {"reseaux_distants": ["198.18.6.0/24"]}}}}, open(J("vpn.json"), "w"))
json.dump({"ts": 1, "noms": {"portail.electronisafe.cloud": ["51.15.1.2"], "codeberg.org": ["217.197.91.145"]}}, open(J("noms.json"), "w"))
WAN = J("wan")   # adresse de l'accès Internet (changée en cours d'essai)
open(WAN, "w").write("203.0.113.10")
open(J("ip"), "w").write(f"""#!/bin/sh
W=$(cat {WAN})
case "$*" in
  *"addr show"*) echo '[{{"ifname":"lo","addr_info":[{{"local":"127.0.0.1"}},{{"local":"::1"}}]}},{{"ifname":"wan0","addr_info":[{{"local":"'$W'"}},{{"local":"2001:db8:5::10"}}]}}]' ;;
  *"-4 route show default"*) echo '[{{"dst":"default","gateway":"203.0.113.1"}}]' ;;
  *"-6 route show default"*) echo '[{{"dst":"default","gateway":"fe80::1"}}]' ;;
  *) echo '[]' ;;
esac
""")
open(J("nft"), "w").write(f"#!/bin/sh\necho \"nft $*\" >> {J('nft.log')}\ncat \"$2\" >> {J('nft.log')}\nexit 0\n")
for x in ("ip", "nft"):
    os.chmod(J(x), 0o755)
os.makedirs(J("agent")); os.makedirs(J("run"))
for f in ("ianpf_listes_protegees.py", "ianpf_commun.py", "ianpf_variables.py", "ianpf_reseau.py"):
    if os.path.exists(os.path.join(RACINE, "agent", f)):
        open(J("agent", f), "w", encoding="utf-8").write(lire("agent/" + f))
ENV = dict(os.environ, IANPF_CONF=J("conf"), IANPF_UNBOUND=J("unbound.conf"), IANPF_VPN_JSON=J("vpn.json"),
           IANPF_NOMS_PROTEGES=J("noms.json"), IANPF_LISTES_ECARTEES=J("ecartees.json"), IANPF_IP=J("ip"),
           IANPF_NFT=J("nft"), IANPF_PROTEGEES_EMPREINTE=J("run", "empreinte"), IANPF_EVTS=J("evts.jsonl"),
           IANPF_ETAT=J("etat.json"), IANPF_VERROU=J("verrou"), IANPF_RESEAU=J("reseau-absent.json"),
           IANPF_DNS_IPV6=J("dns6-absent"), IANPF_AGENT_DIR=J("agent"), IANPF_LANGUES=os.path.join(RACINE, "ui", "langues"))
MOD = J("agent", "ianpf_listes_protegees.py")
LOC = J("menaces-locales.txt")
open(LOC, "w").write("""# liste locale d'essai : réseau local, passerelle, DNS amont, /8 englobant, VLAN, VPN, site, WAN, portail…
192.168.10.77
192.168.10.1
192.168.0.0/16
192.0.0.0/8
9.9.9.9
192.168.20.0/25
10.98.0.5
198.18.5.7
198.18.6.0/24
203.0.113.10
203.0.113.1
203.0.113.0/24
51.15.1.2
100.64.1.1
169.254.1.1
224.0.0.251
2001:db8:5::/48
fd12::1
2620:fe::fe
198.51.100.66
2001:db8:dead::/48
45.9.148.0/24
8.0.0.0/7
""")
PUB = J("menaces-publiques.txt")
open(PUB, "w").write("".join(f"185.{i // 250}.{i % 250}.1\n" for i in range(500)))


def lancer(*a, entree=None):
    return subprocess.run([sys.executable, "-I", MOD] + list(a), env=ENV, capture_output=True, text=True, input=entree, timeout=60)


r = lancer("generer", J("out.nft"), "", LOC, PUB, J("absent.txt"))
nft = open(J("out.nft")).read() if os.path.exists(J("out.nft")) else ""
el = set()
for l in nft.splitlines():
    if l.startswith("add element"):
        el |= {x.strip() for x in l.split("{", 1)[1].rsplit("}", 1)[0].split(",")}
d = json.load(open(J("ecartees.json"))) if os.path.exists(J("ecartees.json")) else {}
ec = {e["entree"]: e["raison"] for e in d.get("entrees", [])}
v("P0 « generer » sans erreur", r.returncode == 0 and nft.startswith("flush set inet ianpf menaces"), (r.returncode, r.stderr[-400:]))
attendus = {"192.168.10.77/32": "reseau_local", "192.168.10.1/32": None, "192.168.0.0/16": None, "192.0.0.0/8": None,
            "9.9.9.9/32": "dns", "192.168.20.0/25": None, "10.98.0.5/32": None, "198.18.5.7/32": "site", "198.18.6.0/24": "site",
            "203.0.113.10/32": "box", "203.0.113.1/32": "passerelle", "203.0.113.0/24": None, "51.15.1.2/32": "portail",
            "100.64.1.1/32": "prive", "169.254.1.1/32": "lien_local", "224.0.0.251/32": "multidiffusion",
            "2001:db8:5::/48": "box", "fd12::1/128": None, "2620:fe::fe/128": "dns"}
manque = [k for k in attendus if k not in ec]
v("P1 écartées : réseau local, passerelle, DNS amont, /8 et /16 englobants, VLAN, VPN, site WireGuard et IPsec, "
  "adresse et réseau de l'accès Internet, passerelle Internet, portail, 100.64/10, lien local, multidiffusion, IPv6 WAN, "
  "fc00::/7, DNS amont IPv6", not manque, manque)
mauvaise = {k: ec.get(k) for k, x in attendus.items() if x and ec.get(k) != x}
v("P2 raison exacte de chaque écart", not mauvaise, mauvaise)
fuite = [k for k in ("192.168.10.77", "192.168.0.0/16", "192.0.0.0/8", "9.9.9.9", "203.0.113.10", "203.0.113.1",
                     "203.0.113.0/24", "51.15.1.2", "2001:db8:5::/48", "2620:fe::fe", "198.18.5.7", "8.0.0.0/7") if k in el]
coupe = [x for x in el if x.startswith("192.") and x != "192.0.0.0/8"]
v("P3 jamais appliquées, et un réseau englobant écarté ENTIER (aucun morceau du /8 ni du /16 appliqué)",
  not fuite and not coupe, (fuite, coupe))
garde = [k for k in ("198.51.100.66", "2001:db8:dead::/48", "45.9.148.0/24", "185.0.0.1", "185.1.249.1") if k not in el]
v("P4 entrées légitimes gardées (serveur de commande, réseaux publics, IPv6 hors box, liste publique)", not garde, garde)
s = d.get("sources", {})
v("P5 comptes par source dans listes-ecartees.json (source, entrée, raison)",
  s.get("locale", {}).get("ecartees") == len(attendus) and s.get("locale", {}).get("lues") == 23
  and s.get("publiques", {}) == {"lues": 500, "ecartees": 0} and all({"source", "entree", "raison"} <= set(e) for e in d.get("entrees", [])),
  s)
ev = [json.loads(l) for l in open(J("evts.jsonl"))] if os.path.exists(J("evts.jsonl")) else []
al = [e for e in ev if e.get("cle") == "msg.listes_ecartees"]
v("P6 alerte ORANGE (important) « msg.listes_ecartees » pour la liste locale, aucune pour la liste publique saine",
  len(al) == 1 and al[0].get("gravite") == "important" and al[0].get("params", {}).get("source") == "locale", al or ev[-2:])
lancer("generer", J("out.nft"), "", LOC, PUB)
ev2 = [json.loads(l) for l in open(J("evts.jsonl"))] if os.path.exists(J("evts.jsonl")) else []
v("P7 même écart au rechargement suivant : pas de nouvelle alerte (une fois par changement)",
  len([e for e in ev2 if e.get("cle") == "msg.listes_ecartees"]) == 1)
# seuil : 9 entrées sur 2000 (< 10 et < 1 %) -> pas d'alerte ; 10 -> alerte ; 1 sur 50 (2 %) -> alerte
os.unlink(J("ecartees.json")); open(J("evts.jsonl"), "w").close()
grand = J("grande.txt"); open(grand, "w").write("".join(f"192.168.10.{i}\n" for i in range(9)) + "".join(f"185.7.{i // 250}.{i % 250}\n" for i in range(1991)))
lancer("generer", J("out.nft"), "", grand)
n9 = len([l for l in open(J("evts.jsonl"))])
open(grand, "w").write("".join(f"192.168.10.{i}\n" for i in range(10)) + "".join(f"185.7.{i // 250}.{i % 250}\n" for i in range(1990)))
lancer("generer", J("out.nft"), "", grand)
n10 = len([l for l in open(J("evts.jsonl"))])
v("P8 seuil : 9 entrées sur 2000 -> pas d'alerte ; 10 -> alerte", n9 == 0 and n10 == 1, (n9, n10))
# P9 : « verifier » : l'accès Internet change d'adresse (bail DHCP) -> listes rechargées sans la nouvelle adresse
open(LOC, "a").write("203.0.113.77\n")
ENV["IANPF_LISTES_FICHIERS"] = LOC
lancer("generer", J("out.nft"), "", LOC)
open(J("nft.log"), "w").close()
r0 = lancer("verifier")
sans = open(J("nft.log")).read()
open(WAN, "w").write("203.0.113.77")
r1 = lancer("verifier")
avec = open(J("nft.log")).read()
v("P9 adresse de l'accès Internet changée -> « verifier » recharge les menaces SANS la nouvelle adresse ; inchangée -> rien",
  r0.returncode == 0 and sans == "" and "nft -f" in avec and "203.0.113.77" not in avec and "198.51.100.66" in avec,
  (r0.stderr[-200:], r1.stderr[-200:], sans[:100], avec[:300]))
# P10 : RPZ — noms qui portent une adresse
rz = lancer("filtrer-rpz", "rpz", entree="exemple-malveillant.com\n192.168.10.5\n24.0.10.168.192.rpz-ip\n32.66.100.51.198.rpz-ip\n198.51.100.66\n9.9.9.9\n")
gardes = rz.stdout.split()
d = json.load(open(J("ecartees.json")))
v("P10 zone RPZ : nom-adresse du réseau local, déclencheur rpz-ip du réseau local, DNS amont écartés ; reste gardé ; "
  "comptés sous « rpz » avec les sources d'adresses conservées",
  gardes == ["exemple-malveillant.com", "32.66.100.51.198.rpz-ip", "198.51.100.66"]
  and d["sources"].get("rpz") == {"lues": 6, "ecartees": 3} and "locale" in d["sources"], (gardes, d.get("sources")))
# P11 : vérification à blanc de ianpf-pare-feu : rien d'écrit
os.unlink(J("ecartees.json"))
ENV["IANPF_LISTES_A_BLANC"] = "1"; lancer("generer", J("out.nft"), "", LOC); del ENV["IANPF_LISTES_A_BLANC"]
v("P11 vérification à blanc (IANPF_PF_SEC) : transaction produite, aucun fichier ni alerte", not os.path.exists(J("ecartees.json")))
# câblage
pf, li, ga = lire("bin/ianpf-pare-feu"), lire("bin/ianpf-listes"), lire("bin/ianpf-inspection-garde")
v("C1 ianpf-pare-feu : les ensembles menaces/menaces6 passent par ianpf_listes_protegees « generer » (plus d'ancien filtre)",
  "ianpf_listes_protegees.py generer \"$MEN\" \"$LOCAUX\"" in pf and "IANPF_LISTES_A_BLANC=${SEC:+1}" in pf
  and "n.prefixlen >= 8 and not any(n.overlaps(l) for l in local)" not in pf)
v("C2 ianpf-listes : noms RPZ filtrés + adresses du portail et des mises à jour actualisées",
  "ianpf_listes_protegees.py filtrer-rpz rpz | sort -u" in li and "ianpf_listes_protegees.py actualiser-noms" in li)
v("C3 garde de la minute : « verifier » (changement de l'accès Internet)", "ianpf_listes_protegees.py verifier" in ga)
ui, tb = lire("ui/ianpf_ui.py"), lire("ui/gabarits/tableau.html")
v("C4 interface : entrées écartées affichées au tableau de bord", "ecartees=listes_ecartees(_)" in ui and 'id="listes-ecartees"' in tb)
manque = []
for code in "bg cs da de el en es et fi fr ga hr hu it lt lv mt nl pl pt ro sk sl sv".split():
    dd = json.loads(lire(f"ui/langues/{code}.json"))
    for k in ("msg.listes_ecartees", "ecartees.titre", "ecartees.ligne", "ecartees.plus", "ecartees.source.locale",
              "ecartees.source.publiques", "ecartees.source.rpz", "ecartees.raison.reseau", "ecartees.raison.box",
              "ecartees.raison.dns", "ecartees.raison.services", "ecartees.raison.reserve"):
        if not dd.get(k):
            manque.append(code + ":" + k)
v("C5 textes dans les 24 langues", not manque, manque[:6])
print(f"Bilan : {OK} réussis, {KO} échoués.")
sys.exit(1 if KO else 0)
