#!/usr/bin/env python3
"""Essai P26-ADMIN (15/12/2026) : choix des cartes à l'installation et dans l'assistant, sans jamais prendre la carte
de l'administration en cours (session SSH, réseau du bureau) comme côté PC ni dans le pont.
Faux /sys/class/net (dossier temporaire) + cartes d'administration et route par défaut imposées par variables :
aucune carte réelle n'est lue ni touchée. Couvre aussi le refus de ianpf-activer-pont (texte du script) et le gabarit
de l'assistant (rendu jinja de l'étape Réseau).
Licence : GPL-3.0-or-later
"""
import importlib, json, os, re, shutil, sys, tempfile

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RACINE, "agent"))
OK = KO = 0


def verifier(nom, cond, detail=""):
    global OK, KO
    if cond:
        OK += 1; print("OK   ", nom)
    else:
        KO += 1; print("ECHEC", nom, detail)


def faux_sys(cartes):
    """cartes : [(nom, lien)] -> faux /sys/class/net (+ une wifi et une virtuelle à ignorer)."""
    d = tempfile.mkdtemp(prefix="ianpf-ports-admin-")
    for nom, lien in cartes + [("wlan0", True), ("docker0", True)]:
        c = os.path.join(d, nom); os.makedirs(c)
        open(os.path.join(c, "type"), "w").write("1\n")
        open(os.path.join(c, "carrier"), "w").write("1\n" if lien else "0\n")
        open(os.path.join(c, "address"), "w").write("02:00:00:00:00:%02x\n" % (len(os.listdir(d))))
        open(os.path.join(c, "speed"), "w").write("1000\n" if lien else "-1\n")
        if nom == "wlan0":
            os.makedirs(os.path.join(c, "wireless"))
        if nom not in ("docker0",):
            os.makedirs(os.path.join(c, "device"))
    return d


def cas(nom, cartes, admin, route, attendu_wan, attendu_lan, interdit=(), admin_wan=False):
    d = faux_sys(cartes)
    try:
        os.environ["IANPF_SYSNET"] = d
        os.environ["IANPF_PORTS_ADMIN"] = " ".join(admin)
        os.environ["IANPF_PORTS_ROUTE"] = route
        import ianpf_ports
        P = importlib.reload(ianpf_ports)
        inv = P.inventaire()
        ch = P.proposer(inv)
        noms = [p["nom"] for p in inv]
        verifier(f"{nom} : wifi et virtuelle ignorées", "wlan0" not in noms and "docker0" not in noms, noms)
        verifier(f"{nom} : Internet = {attendu_wan}", ch["PORT_WAN"] == attendu_wan, ch)
        verifier(f"{nom} : PC = {attendu_lan}", ch["PORT_LAN"] == attendu_lan, ch)
        pris = {v for v in ch.values() if v}
        # P29-2PORTS : seule exception, la carte d'administration de la route par défaut comme port INTERNET d'une box
        # à 2 cartes (son adresse passe au pont) ; jamais côté PC, caméras ou serveurs
        hors_wan = pris - ({ch["PORT_WAN"]} if admin_wan else set())
        verifier(f"{nom} : aucune carte d'administration choisie" + (" (hors port Internet)" if admin_wan else ""),
                 not (hors_wan & set(admin)), (ch, admin))
        for x in interdit:
            verifier(f"{nom} : {x} jamais choisie", x not in pris, ch)
        verifier(f"{nom} : carte d'administration signalée",
                 all(p["admin"] == (p["nom"] in admin) for p in inv), inv)
        return P, inv, ch
    finally:
        shutil.rmtree(d, ignore_errors=True)


# 1. Cas du serveur-1 : eno2 = bureau + SSH (route par défaut), eno3 = Internet, eno4 = PC ; eno1 sans câble
cas("serveur-1", [("eno1", False), ("eno2", True), ("eno3", True), ("eno4", True)], ["eno2"], "eno2", "eno3", "eno4",
    interdit=("eno2",))
# 2. Box neuve à 2 cartes sans session : route par défaut sur la 1re -> Internet ; PC = la 2e
cas("box 2 ports", [("enp1s0", True), ("enp2s0", True)], [], "enp1s0", "enp1s0", "enp2s0")
# 3. Route par défaut sur la 2e carte (câble Internet branché « à l'envers ») : suivie, pas l'ordre du système
cas("route sur la 2e", [("eth0", True), ("eth1", True)], [], "eth1", "eth1", "eth0")
# 4. Administration par la carte de la route par défaut (bureau = Internet) : elle n'est JAMAIS prise
cas("admin = route", [("eth0", True), ("eth1", True), ("eth2", True)], ["eth0"], "eth0", "eth1", "eth2",
    interdit=("eth0",))
# 5. Cartes sans câble : les branchées passent d'abord
cas("câbles", [("eno1", False), ("eno2", True), ("eno3", False), ("eno4", True)], [], "", "eno2", "eno4")
# 6. Ordre naturel : eno10 après eno2 ; 6 ports, caméras/serveurs = suivantes hors administration
P, inv, ch = cas("6 ports", [("eno1", True), ("eno2", True), ("eno3", True), ("eno10", True), ("eno4", True),
                             ("eno5", True)], ["eno1"], "", "eno2", "eno3")
verifier("6 ports : caméras = eno4, serveurs = eno5 (ordre naturel, eno10 en dernier)",
         ch["PORT_CAM"] == "eno4" and ch["PORT_SRV"] == "eno5", ch)
# 7. Seule carte = administration : aucun choix (l'installation refuse au lieu de couper)
cas("1 carte admin", [("eth0", True)], ["eth0"], "eth0", "", "")
# 8. P29-2PORTS (15/12, cas (a)) : 2 cartes, l'administrateur arrive par la carte de la route par défaut
#    (réseau de la box opérateur) : elle devient le port INTERNET (son adresse passe au pont), PC = l'autre
cas("2 cartes, 1 admin", [("eth0", True), ("eth1", True)], ["eth0"], "eth0", "eth0", "eth1", admin_wan=True)
# 8b. 2 cartes, administration par une carte SANS la route par défaut : refus (aucun port Internet sûr)
cas("2 cartes, admin hors route", [("eth0", True), ("eth1", True)], ["eth0"], "eth1", "eth1", "")   # pas de PC : install.sh refuse

# 9. Le service root refuse une carte d'administration sans « je confirme »
d = faux_sys([("eno2", True), ("eno3", True), ("eno4", True)])
try:
    os.environ.update(IANPF_SYSNET=d, IANPF_PORTS_ADMIN="eno2", IANPF_PORTS_ROUTE="eno2")
    importlib.reload(sys.modules["ianpf_ports"])
    src = open(os.path.join(RACINE, "agent", "ianpf_action.py"), encoding="utf-8").read()
    m = re.search(r"\ndef _ports_choisis\(p, ip\):.*?\n(?=\n\ndef )", src, re.S)
    verifier("service root : fonction _ports_choisis présente", bool(m))

    class Refus(Exception):
        pass

    class FC:
        @staticmethod
        def lire_conf():
            return {"MODE": "production"}

        @staticmethod
        def ipv4(x):
            return False
    g = {"Refus": Refus, "C": FC, "_ports_module": lambda: sys.modules["ianpf_ports"],
         "texte": lambda p, k, n, d="": str(p.get(k, d))[:n]}
    exec(m.group(0), g)
    f = g["_ports_choisis"]

    def refus(p):
        try:
            f(p, "")
        except Refus as e:
            return str(e)
        return ""
    verifier("service root : eno3/eno4 acceptés", f({"port_wan": "eno3", "port_lan": "eno4"}, "")
             == {"PORT_WAN": "eno3", "PORT_LAN": "eno4", "PORT_CAM": "", "PORT_SRV": ""})
    verifier("service root : eno2 (administration) refusé sans confirmation",
             refus({"port_wan": "eno3", "port_lan": "eno2"}) == "carte_admin")
    verifier("service root : eno2 accepté AVEC « je confirme »",
             refus({"port_wan": "eno3", "port_lan": "eno2", "admin_ok": "oui"}) == "")
    verifier("service root : même carte deux fois refusée", refus({"port_wan": "eno3", "port_lan": "eno3"}) == "ports")
    verifier("service root : carte inconnue refusée", refus({"port_wan": "eno3", "port_lan": "x; rm"}) == "ports")
    verifier("service root : ancien formulaire (sans cartes) = choix de l'installation gardé", f({}, "") == {})
finally:
    shutil.rmtree(d, ignore_errors=True)

# 9 bis. P31-ASSISTANT (16/12, vu au film de production) : chez un client, l'assistant tourne APRÈS la mise en pont ;
# eno3/eno4 sont alors dans br0 et marquées « administration » (le navigateur passe par br0). Le service root ne doit
# plus exiger « je confirme » ni réécrire les cartes : pont actif = rien à choisir.
d = faux_sys([("eno2", True), ("eno3", True), ("eno4", True)])
try:
    os.makedirs(os.path.join(d, "br0", "bridge"))
    for c in ("eno3", "eno4"):
        os.symlink(os.path.join(d, "br0"), os.path.join(d, c, "master"))
    os.environ.update(IANPF_SYSNET=d, IANPF_PORTS_ADMIN="eno3 eno4", IANPF_PORTS_ROUTE="eno2")
    P = importlib.reload(sys.modules["ianpf_ports"])
    pa = P.pont_actif("br0")
    verifier("pont actif : br0 trouvé avec ses cartes eno3, eno4", bool(pa) and pa["pont"] == "br0"
             and pa["membres"] == ["eno3", "eno4"], pa)
    verifier("pont actif : nom de pont invalide ou absent = aucun pont", P.pont_actif("br0;x") is None
             and P.pont_actif("br9") is None and P.pont_actif("") is None)
    inv = P.inventaire()
    verifier("pont actif : cartes du pont rattachées à br0 dans l'inventaire",
             {x["nom"]: x["pont"] for x in inv} == {"eno2": "", "eno3": "br0", "eno4": "br0"}, inv)
    g2 = dict(g); g2["_ports_module"] = lambda: P
    exec(m.group(0), g2)
    f2 = g2["_ports_choisis"]
    try:
        r2 = f2({"port_wan": "eno3", "port_lan": "eno4"}, "")
    except Refus as e:
        r2 = "refus " + str(e)
    verifier("pont actif : aucun « je confirme » exigé, cartes non réécrites", r2 == {}, r2)
    shutil.rmtree(os.path.join(d, "br0"))
    os.unlink(os.path.join(d, "eno3", "master")); os.unlink(os.path.join(d, "eno4", "master"))
    P = importlib.reload(sys.modules["ianpf_ports"])
    try:
        r3 = f2({"port_wan": "eno3", "port_lan": "eno4"}, "")
    except Refus as e:
        r3 = str(e)
    verifier("pont absent : la carte d'administration reste refusée sans « je confirme »", r3 == "carte_admin", r3)
finally:
    shutil.rmtree(d, ignore_errors=True)

# 10. ianpf-activer-pont : refus sur carte d'administration sauf --forcer-carte-admin
pont = open(os.path.join(RACINE, "bin", "ianpf-activer-pont"), encoding="utf-8").read()
verifier("activer-pont : contrôle de la carte d'administration avant tout changement",
         pont.find("ianpf_ports.py admin") != -1 and pont.find("ianpf_ports.py admin") < pont.find("python3 -I - <<"), "")
verifier("activer-pont : refus sans --forcer-carte-admin", "--forcer-carte-admin" in pont and "exit 1" in pont)
# 11. install.sh : plus de choix « 2 premières cartes »
inst = open(os.path.join(RACINE, "install.sh"), encoding="utf-8").read()
# 11 bis. P31-SERVICES : tout service HORS « ianpf-* » de la liste d'install.sh (activé sans démarrage en production)
# est démarré par ianpf-activer-pont (avant : CrowdSec, rspamd, postfix arrêtés jusqu'au redémarrage suivant)
liste = " ".join(re.findall(r'^LISTE="([^"]*)"', inst, re.M)).replace("$LISTE", " ").split()
tiers = [x for x in liste if not x.startswith("ianpf-")]
m_pont = re.search(r"\n  for s in ([a-z0-9 -]+); do\n    systemctl -q is-enabled", pont)
demarres = m_pont.group(1).split() if m_pont else []
verifier("activer-pont : chaque service hors ianpf-* de la liste d'install.sh est démarré au pont (" + " ".join(tiers) + ")",
         tiers and set(tiers) <= set(demarres), (tiers, demarres))
verifier("activer-pont : redis démarré avant rspamd", "redis-server" in demarres and "rspamd" in demarres
         and demarres.index("redis-server") < demarres.index("rspamd"), demarres)
verifier("install.sh : choix proposé par ianpf_ports (jamais les 2 premières cartes d'office)",
         "ianpf_ports.py proposer" in inst and "PORT_WAN=${CARTES[0]}" not in inst)

# 12. Gabarit de l'assistant : étape Réseau rendue, carte d'administration signalée, case « je confirme »
try:
    from jinja2 import Environment, FileSystemLoader
    env = Environment(loader=FileSystemLoader(os.path.join(RACINE, "ui", "gabarits")), autoescape=True)
    fr = json.load(open(os.path.join(RACINE, "ui", "langues", "fr.json"), encoding="utf-8"))
    env.globals["_"] = lambda k, **kw: fr.get(k, k).format(**kw) if kw else fr.get(k, k)
    for f_ in ("nombre", "majuscule", "chapeau", "sans_derniere_parenthese", "sans_jargon", "date", "taille"):
        env.filters[f_] = lambda v, *a, **k: v                     # filtres de l'UI : sans effet sur ce contrôle
    env.globals.update(machines_connues=lambda: [], mode="simple", banc=False)
    t = env.get_template("installation.html")
    try:
        html = t.render(etape=4, total=4, lang="fr", langues=[], erreur="", reseau={
            "banc": False, "cartes": [
                {"nom": "eno2", "lien": True, "vitesse": 1000, "adresses": ["192.168.2.233"], "admin": True},
                {"nom": "eno3", "lien": True, "vitesse": 1000, "adresses": [], "admin": False},
                {"nom": "eno4", "lien": True, "vitesse": 1000, "adresses": [], "admin": False}],
            "proposition": {"PORT_WAN": "eno3", "PORT_LAN": "eno4"}})
        verifier("assistant : choix Internet / PC pré-sélectionnés (eno3 / eno4)",
                 re.search(r'name="port_wan">.*?<option value="eno3" selected', html, re.S) is not None
                 and re.search(r'name="port_lan">.*?<option value="eno4" selected', html, re.S) is not None)
        verifier("assistant : carte d'administration signalée", fr["assistant.reseau_admin"] in html)
        verifier("assistant : case « je confirme » présente (carte d'administration)", 'name="admin_ok"' in html)
        # P31-ASSISTANT : pont actif = état en lecture seule (adresse du pont, Internet, PC), ni menus ni case
        html = t.render(etape=4, total=4, lang="fr", langues=[], erreur="", reseau={
            "banc": False, "cartes": [
                {"nom": "eno2", "lien": True, "vitesse": 1000, "adresses": ["192.168.2.233"], "admin": True, "pont": ""},
                {"nom": "eno3", "lien": True, "vitesse": 1000, "adresses": [], "admin": True, "pont": "br0"},
                {"nom": "eno4", "lien": True, "vitesse": 1000, "adresses": [], "admin": True, "pont": "br0"}],
            "proposition": {"PORT_WAN": "eno3", "PORT_LAN": "eno4"}, "actuel": {"PORT_WAN": "eno3", "PORT_LAN": "eno4"},
            "pont_actif": {"pont": "br0", "membres": ["eno3", "eno4"], "adresses": ["192.168.2.71"]}})
        verifier("assistant, pont actif : état affiché (br0, 192.168.2.71, Internet eno3, PC eno4)",
                 fr["assistant.reseau_pont_actif"].format(pont="br0", adresse="192.168.2.71", wan="eno3", lan="eno4") in html)
        verifier("assistant, pont actif : ni menus de cartes ni case « je confirme »",
                 'name="port_wan"' not in html and 'name="port_lan"' not in html and 'name="admin_ok"' not in html)
        verifier("assistant, pont actif : cartes du pont « dans le pont br0 »",
                 html.count(fr["assistant.reseau_dans_pont"].format(pont="br0")) == 2)
        verifier("assistant, pont actif : « administration en cours » seulement sur eno2 (hors pont)",
                 html.count(fr["assistant.reseau_admin"]) == 1)
    except Exception as e:   # gabarit qui étend une base absente de l'essai : rendu partiel impossible
        verifier("assistant : gabarit rendu", False, repr(e))
except ImportError:
    print("jinja2 absent : rendu du gabarit non vérifié ici (vérifié par l'essai navigateur)")
    KO += 1

print(f"{OK} OK, {KO} échec(s)")
sys.exit(1 if KO else 0)
