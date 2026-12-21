#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE (porte) : CROWDSEC-PROTÉGÉ (10/12/2026). La liste communautaire, une liste du hub ou
# un scénario de CrowdSec ne bannit jamais la passerelle, le DNS amont, le portail, une mise à jour ni le réseau de la
# box : MÊME ensemble protégé que les listes de menaces (agent/ianpf_listes_protegees.py), posé
#   K1-K4  en liste blanche centralisée CrowdSec « ianpf-protegees » (partie publique ; plages privées laissées au
#          profil ssh-local), une seule pose tant que rien ne change, mise à jour quand l'accès Internet change ;
#   K5-K9  au POINT D'APPLICATION (garde « crowdsec ») : une adresse protégée déjà dans un ensemble du videur (décision
#          CAPI, -B) en est retirée, sa décision supprimée, l'écart compté (listes-ecartees.json, source crowdsec) et
#          journalisé une fois par épisode (P21 : de nouveau après 1 h sans la voir) ; une adresse témoin (documentation) reste appliquée ;
#   K10-K13 dans les tables du videur (bin/ianpf-pare-feu, crowdsec_transit) : ensemble ianpf_proteges, règle de tête
#          « accept » dans la chaîne d'entrée, transit « @liste ET hors @ianpf_proteges » ; contrôle par nft -c si
#          l'essai peut ouvrir un espace réseau à lui ; la garde de la minute repose tout si la table est recréée ;
#   K14    textes (24 langues) et interface.
# Faux cscli (liste blanche et décisions dans un fichier), faux nft (tables du videur dans un fichier), faux « ip ».
# Licence : GPL-3.0-or-later
import json, os, shutil, subprocess, sys, tempfile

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
open(J("conf"), "w").write('MODE="pont"\nBOX_RESEAU="192.168.10.0/24"\nBOX_IP="192.168.10.2"\nPASSERELLE="192.168.10.1"\n')
open(J("unbound.conf"), "w").write("forward-zone:\n  name: \".\"\n  forward-addr: 9.9.9.9@853\n  forward-addr: 2620:fe::fe\n")
json.dump({"ts": 1, "noms": {"portail.electronisafe.cloud": ["51.15.1.2"]}}, open(J("noms.json"), "w"))
WAN = J("wan"); open(WAN, "w").write("203.0.113.10")
open(J("ip"), "w").write(f"""#!/bin/sh
W=$(cat {WAN})
case "$*" in
  *"addr show"*) echo '[{{"ifname":"wan0","addr_info":[{{"local":"'$W'"}}]}}]' ;;
  *"-4 route show default"*) echo '[{{"dst":"default","gateway":"203.0.113.1"}}]' ;;
  *) echo '[]' ;;
esac
""")
# faux cscli : état {"allow": {liste: [valeurs]}, "decisions": [valeurs]}, journal des appels
CS = J("cs.json"); json.dump({"allow": {}, "decisions": ["9.9.9.9", "203.0.113.1", "198.51.100.66"]}, open(CS, "w"))
open(J("cscli"), "w").write(f"""#!/usr/bin/env python3
import json, sys
a = sys.argv[1:]; e = json.load(open({CS!r}))
open({J('cscli.log')!r}, "a").write(" ".join(a) + "\\n")
def fin(c=0):
    json.dump(e, open({CS!r}, "w")); sys.exit(c)
if a[:2] == ["allowlists", "inspect"]:
    if a[2] not in e["allow"]: print("allowlist not found", file=sys.stderr); fin(1)
    print(json.dumps({{"name": a[2], "items": [{{"value": x}} for x in e["allow"][a[2]]]}})); fin()
if a[:2] == ["allowlists", "create"]: e["allow"].setdefault(a[2], []); fin()
if a[:2] == ["allowlists", "add"]:
    if a[2] not in e["allow"]: fin(1)
    vals = []
    for x in a[3:]:
        if x.startswith("-"): break
        vals.append(x)
    e["allow"][a[2]] += [x for x in vals if x not in e["allow"][a[2]]]; fin()
if a[:2] == ["allowlists", "remove"]: e["allow"][a[2]] = [x for x in e["allow"][a[2]] if x not in a[3:]]; fin()
if a[:2] == ["decisions", "delete"]:
    e["decisions"] = [x for x in e["decisions"] if x != a[3]]; print("1 decision(s) deleted"); fin()
fin(2)
""")
# faux nft : tables du videur (crowdsec, ensemble CAPI garni) ; « -j list », « delete element » ; le reste journalisé
NF = J("nft.json")
json.dump({"crowdsec": {"crowdsec-blacklists-CAPI": ["9.9.9.9", "203.0.113.1", "198.51.100.66", "51.15.1.2"]}}, open(NF, "w"))
open(J("nft"), "w").write(f"""#!/usr/bin/env python3
import json, sys
a = sys.argv[1:]; e = json.load(open({NF!r}))
open({J('nft.log')!r}, "a").write(" ".join(a) + "\\n")
if a[:1] == ["-j"]:
    a = a[1:]
    if a == ["list", "tables"]:
        print(json.dumps({{"nftables": [{{"table": {{"family": "ip", "name": t}}}} for t in e]}}))
    elif a[:2] == ["list", "table"]:
        print(json.dumps({{"nftables": [{{"set": {{"family": "ip", "table": a[3], "name": s, "type": "ipv4_addr"}}}} for s in e.get(a[3], {{}})]}}))
    elif a[:2] == ["list", "set"]:
        print(json.dumps({{"nftables": [{{"set": {{"name": a[4], "elem": [{{"elem": {{"val": x, "timeout": 3600}}}} for x in e[a[3]][a[4]]]}}}}]}}))
    sys.exit(0)
if a[:2] == ["delete", "element"]:
    e[a[3]][a[4]] = [x for x in e[a[3]][a[4]] if x != a[6]]
    json.dump(e, open({NF!r}, "w"))
sys.exit(0)
""")
for x in ("ip", "nft", "cscli"):
    os.chmod(J(x), 0o755)
os.makedirs(J("agent")); os.makedirs(J("run"))
for f in ("ianpf_listes_protegees.py", "ianpf_commun.py", "ianpf_variables.py", "ianpf_reseau.py"):
    if os.path.exists(os.path.join(RACINE, "agent", f)):
        open(J("agent", f), "w", encoding="utf-8").write(lire("agent/" + f))
ENV = dict(os.environ, IANPF_CONF=J("conf"), IANPF_UNBOUND=J("unbound.conf"), IANPF_VPN_JSON=J("vpn-absent.json"),
           IANPF_NOMS_PROTEGES=J("noms.json"), IANPF_LISTES_ECARTEES=J("ecartees.json"), IANPF_IP=J("ip"),
           IANPF_NFT=J("nft"), IANPF_CSCLI=J("cscli"), IANPF_CS_EMPREINTE=J("cs.empreinte"),
           IANPF_PROTEGEES_EMPREINTE=J("run", "empreinte"), IANPF_EVTS=J("evts.jsonl"), IANPF_ETAT=J("etat.json"),
           IANPF_VERROU=J("verrou"), IANPF_RESEAU=J("reseau-absent.json"), IANPF_DNS_IPV6=J("dns6-absent"),
           IANPF_AGENT_DIR=J("agent"), IANPF_LANGUES=os.path.join(RACINE, "ui", "langues"))
MOD = J("agent", "ianpf_listes_protegees.py")


def lance(*a):
    r = subprocess.run([sys.executable, "-B", MOD, *a], capture_output=True, text=True, env=ENV, timeout=120)
    return r.returncode, r.stdout, r.stderr


def etat():
    return json.load(open(CS))


def journal(nom):
    try:
        return open(J(nom)).read()
    except OSError:
        return ""


rc, out, err = lance("crowdsec")
allow = etat()["allow"].get("ianpf-protegees", [])
v("K1 liste blanche « ianpf-protegees » créée : passerelle, accès Internet, DNS amont v4/v6, portail",
  rc == 0 and {"203.0.113.1", "203.0.113.10", "9.9.9.9", "2620:fe::fe", "51.15.1.2"} <= set(allow), (rc, err[-300:], allow))
v("K2 plages privées et réseau local HORS de la liste blanche (suivi SSH ssh-local gardé, D12-bis)",
  not [x for x in allow if x.startswith(("192.168.", "10.", "172.16.", "100.64.", "fc00", "fe80"))], allow)
n_add = journal("cscli.log").count("allowlists add")
lance("crowdsec")
v("K3 seconde garde sans changement : aucune nouvelle écriture de la liste blanche",
  journal("cscli.log").count("allowlists add") == n_add and journal("cscli.log").count("allowlists remove") == 0)
open(WAN, "w").write("203.0.113.20")
lance("crowdsec")
allow = etat()["allow"].get("ianpf-protegees", [])
v("K4 accès Internet changé (bail DHCP) : nouvelle adresse ajoutée, ancienne retirée",
  "203.0.113.20" in allow and "203.0.113.10" not in allow, allow)
nf = json.load(open(NF))["crowdsec"]["crowdsec-blacklists-CAPI"]
v("K5 décisions CAPI visant le DNS amont, la passerelle et le portail retirées de l'ensemble du videur",
  not {"9.9.9.9", "203.0.113.1", "51.15.1.2"} & set(nf), nf)
v("K6 décision témoin (198.51.100.66, adresse de documentation) gardée : appliquée", "198.51.100.66" in nf, nf)
d = etat()["decisions"]
v("K7 décisions protégées supprimées de la LAPI (cscli decisions delete), témoin gardé",
  "9.9.9.9" not in d and "203.0.113.1" not in d and "198.51.100.66" in d, d)
try:
    ec = json.load(open(J("ecartees.json")))
except (OSError, ValueError):
    ec = {}
ents = {(e.get("source"), e.get("entree"), e.get("raison")) for e in ec.get("entrees") or []}
v("K8 écarts comptés dans listes-ecartees.json, source « crowdsec », avec la raison",
  {("crowdsec", "9.9.9.9", "dns"), ("crowdsec", "203.0.113.1", "passerelle"), ("crowdsec", "51.15.1.2", "portail")} <= ents
  and (ec.get("sources") or {}).get("crowdsec", {}).get("ecartees") == 3, ec)
ev = [json.loads(l) for l in journal("evts.jsonl").splitlines() if l.strip()]
evc = [e for e in ev if "listes_ecartees" in json.dumps(e) and "crowdsec" in json.dumps(e)]
# une décision rejouée (le videur la repose avant que la LAPI l'ait oubliée) : retirée de nouveau, sans nouvel évènement
x = json.load(open(NF)); x["crowdsec"]["crowdsec-blacklists-CAPI"].append("9.9.9.9"); json.dump(x, open(NF, "w"))
lance("crowdsec")
ev2 = [json.loads(l) for l in journal("evts.jsonl").splitlines() if l.strip()]
evc2 = [e for e in ev2 if "listes_ecartees" in json.dumps(e) and "crowdsec" in json.dumps(e)]
v("K9 chaque décision écartée journalisée UNE fois (3 évènements) ; rejouée : retirée encore, pas de doublon",
  len(evc) == 3 and len(evc2) == 3 and "9.9.9.9" not in json.load(open(NF))["crowdsec"]["crowdsec-blacklists-CAPI"],
  (len(evc), len(evc2), ev[-1:] if ev else None))
# P21 : une NOUVELLE décision contre la même adresse, plus d'une heure après (déjà dans l'historique de
# listes-ecartees.json), est journalisée de nouveau (11/12/2026 : P5 sans évènement). « 2 h plus tard » : l'état des
# adresses vues est vieilli ; un passage sans écart le purge (fichier supprimé : rien n'est gardé au-delà d'une heure)
VU = J("crowdsec-ecartees-vues.json")
try:
    vu = json.load(open(VU))["adresses"]
    vu = vu if isinstance(vu, dict) else {}
except (OSError, ValueError, KeyError, TypeError):
    vu = {}   # code d'avant P21 : aucun état -> K9b en échec ci-dessous (pas de plantage)
json.dump({"adresses": {a: t - 7200 for a, t in vu.items() if isinstance(t, (int, float))}}, open(VU, "w"))
lance("crowdsec")
vues_vide = not os.path.exists(VU)
x = json.load(open(NF)); x["crowdsec"]["crowdsec-blacklists-CAPI"].append("9.9.9.9"); json.dump(x, open(NF, "w"))
lance("crowdsec")
ev3 = [json.loads(l) for l in journal("evts.jsonl").splitlines() if l.strip()]
evc3 = [e for e in ev3 if "listes_ecartees" in json.dumps(e) and "crowdsec" in json.dumps(e)]
ec3 = json.load(open(J("ecartees.json")))
v("K9b nouvel épisode (nouvelle décision 9.9.9.9 plus d’1 h après) : journalisé de nouveau, historique inchangé",
  vues_vide and len(evc3) == 4 and (evc3[-1].get("params") or {}).get("entree") == "9.9.9.9"
  and (ec3.get("sources") or {}).get("crowdsec", {}).get("ecartees") == 3
  and "9.9.9.9" not in json.load(open(NF))["crowdsec"]["crowdsec-blacklists-CAPI"],
  (vues_vide, len(evc3), evc3[-1:] if evc3 else None))

# ---- K10-K13 : tables du videur (crowdsec_transit extrait de bin/ianpf-pare-feu)
pf = lire("bin/ianpf-pare-feu")
i = pf.find("crowdsec_transit() {"); f = pf.find("\n}\n", i)
fonction = pf[i:f + 3].replace("/opt/ianpf/agent/", J("agent") + "/")
open(J("tables.txt"), "w").write("""table ip crowdsec {
\tset crowdsec-blacklists-CAPI {
\t\ttype ipv4_addr
\t\tflags timeout
\t}
\tchain crowdsec-chain-input {
\t\ttype filter hook input priority filter; policy accept;
\t\tip saddr @crowdsec-blacklists-CAPI drop
\t}
}
table ip6 crowdsec6 {
\tset crowdsec6-blacklists-CAPI {
\t\ttype ipv6_addr
\t\tflags timeout
\t}
\tchain crowdsec6-chain-input {
\t\ttype filter hook input priority filter; policy accept;
\t\tip6 saddr @crowdsec6-blacklists-CAPI drop
\t}
}
""")
open(J("fnft"), "w").write(f"""#!/bin/sh
case "$*" in
  "list tables") echo "table ip crowdsec"; echo "table ip6 crowdsec6" ;;
  "list table ip crowdsec") sed -n '/^table ip crowdsec/,/^}}/p' {J('tables.txt')} ;;
  "list table ip6 crowdsec6") sed -n '/^table ip6 crowdsec6/,/^}}/p' {J('tables.txt')} ;;
  "list chain"*) sed -n "/chain $4 /,/}}/p" {J('tables.txt')} ;;
  "-f -") cat > {J('pose.nft')} ;;
esac
""")
os.chmod(J("fnft"), 0o755)
script = f"""set -u
X() {{ if [ "$1" = nft ]; then shift; {J('fnft')} "$@"; else "$@"; fi; }}
python3() {{ IANPF_CONF={J('conf')} IANPF_UNBOUND={J('unbound.conf')} IANPF_VPN_JSON={J('vpn-absent.json')} \\
  IANPF_NOMS_PROTEGES={J('noms.json')} IANPF_IP={J('ip')} IANPF_RESEAU={J('reseau-absent.json')} \\
  IANPF_DNS_IPV6={J('dns6-absent')} IANPF_AGENT_DIR={J('agent')} command {sys.executable} "$@"; }}
{fonction}
crowdsec_transit; echo "rc=$?"
"""
r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=120)
pose = journal("pose.nft")
v("K10 ensemble « ianpf_proteges » (v4 et v6) posé dans chaque table du videur, garni de l'ensemble protégé",
  "add set ip crowdsec ianpf_proteges { type ipv4_addr; flags interval; }" in pose
  and "add set ip6 crowdsec6 ianpf_proteges { type ipv6_addr; flags interval; }" in pose
  and "9.9.9.9" in pose and "203.0.113.1" in pose and "192.168.0.0/16" in pose and "2620:fe::fe" in pose, (r.stdout, r.stderr[-300:], pose))
v("K11 règle de TÊTE « saddr @ianpf_proteges accept » dans la chaîne d'entrée du videur (v4 et v6)",
  "insert rule ip crowdsec crowdsec-chain-input ip saddr @ianpf_proteges accept" in pose
  and "insert rule ip6 crowdsec6 crowdsec6-chain-input ip6 saddr @ianpf_proteges accept" in pose, pose[:800])
v("K12 transit : une liste ne jette que HORS de l'ensemble protégé (source ET destination)",
  "ip saddr @crowdsec-blacklists-CAPI ip saddr != @ianpf_proteges counter drop" in pose
  and "ip daddr @crowdsec-blacklists-CAPI ip daddr != @ianpf_proteges counter drop" in pose
  and "ip saddr @crowdsec-blacklists-CAPI counter drop" not in pose, pose)
# contrôle de syntaxe réel (nft -c) dans un espace réseau à l'essai, si possible (sinon : signalé, non compté)
nftb = shutil.which("nft"); unsh = shutil.which("unshare")
if nftb and unsh:
    base = open(J("tables.txt")).read()
    chk = subprocess.run([unsh, "-rn", "sh", "-c", f"{nftb} -f {J('tables.txt')} && {nftb} -c -f {J('pose.nft')}"],
                         capture_output=True, text=True, timeout=60)
    if "Operation not permitted" in chk.stderr or "unshare:" in chk.stderr:
        print("INFO  K12b nft -c non joué (espace réseau refusé à ce compte)")
    else:
        v("K12b les commandes posées passent « nft -c » (sur les tables du videur)", chk.returncode == 0, chk.stderr[-400:])
else:
    print("INFO  K12b nft -c non joué (nft ou unshare absent)")
ga = lire("bin/ianpf-inspection-garde")
i = ga.find("proteges_incomplet() {"); f = ga.find("\n}\n", i)
fn = ga[i:f + 3]
def incomplet(texte):
    r = subprocess.run(["bash", "-c", fn + '\nproteges_incomplet "$(cat)" && echo OUI || echo NON'], input=texte,
                       capture_output=True, text=True, timeout=30)
    return r.stdout.strip()
complet = base_ok = open(J("tables.txt")).read().replace("\tchain crowdsec-chain-input {\n\t\ttype filter hook input priority filter; policy accept;\n",
                                                          "\tset ianpf_proteges {\n\t\ttype ipv4_addr\n\t}\n\tchain crowdsec-chain-input {\n\t\ttype filter hook input priority filter; policy accept;\n\t\tip saddr @ianpf_proteges accept comment \"ianpf : adresses protégées (jamais bannies)\"\n") \
    .replace("\tchain crowdsec6-chain-input {\n\t\ttype filter hook input priority filter; policy accept;\n",
             "\tset ianpf_proteges {\n\t\ttype ipv6_addr\n\t}\n\tchain crowdsec6-chain-input {\n\t\ttype filter hook input priority filter; policy accept;\n\t\tip6 saddr @ianpf_proteges accept comment \"ianpf : adresses protégées (jamais bannies)\"\n")
v("K13 garde : table du videur recréée (sans ensemble ni règle) -> reposée ; table complète -> rien",
  incomplet(open(J("tables.txt")).read()) == "OUI" and incomplet(complet) == "NON"
  and 'elif transit_incomplet "$regles" || proteges_incomplet "$regles"; then' in ga
  and "ianpf_listes_protegees.py crowdsec" in ga, (incomplet(open(J("tables.txt")).read()), incomplet(complet)))
manque = [c for c in "bg cs da de el en es et fi fr ga hr hu it lt lv mt nl pl pt ro sk sl sv".split()
          if not json.load(open(os.path.join(RACINE, "ui", "langues", c + ".json"), encoding="utf-8")).get("ecartees.source.crowdsec")]
ui = lire("ui/ianpf_ui.py")
v("K14 source « décisions CrowdSec » traduite (24 langues) et affichée (tableau, journal)",
  not manque and ui.count('("rpz", "locale", "crowdsec")') + ui.count('("locale", "rpz", "crowdsec")') == 2, manque)
print(f"Bilan : {OK} réussis, {KO} échoués.")
sys.exit(1 if KO else 0)
