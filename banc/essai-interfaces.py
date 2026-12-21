#!/usr/bin/env python3
# IA-N Pare-feu — essai de la page « Interfaces et ports » (ui/modules/interfaces.py), SANS box ni root :
# interface FastAPI (TestClient), service d'actions remplacé par un faux en mémoire qui valide avec la VRAIE
# fonction agent/ianpf_reseau.plan (pure) et simule l'essai de 90 s ; aucun fichier hors d'un dossier temporaire.
#   python banc/essai-interfaces.py        (fastapi + httpx requis ; Windows, Linux)
# Code de sortie 0 = tous les essais passent.
# Licence : GPL-3.0-or-later
import json, os, re, shutil, sys, tempfile, time

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.dirname(ICI)
TMP = tempfile.mkdtemp(prefix="ianpf-itf-")
CONF = os.path.join(TMP, "ianpf.conf")
with open(CONF, "w", encoding="utf-8") as f:
    f.write('MODE="essai"\nBOX_IP="192.168.10.1"\nBOX_RESEAU="192.168.10.0/24"\nPASSERELLE="192.168.10.254"\nLANGUE="fr"\n'
            'PONT="br-ianpf"\nPORT_WAN="eno1"\nPORT_LAN="eno2"\nPORT_CAM="eno3"\nUI_PORT="8443"\n')
os.environ["IANPF_CONF"] = CONF
os.environ["IANPF_LANGUES"] = os.path.join(RACINE, "ui", "langues")
os.environ["IANPF_ACTION_SOCK"] = os.path.join(TMP, "aucun.sock")
os.environ["IANPF_RESEAU"] = os.path.join(TMP, "reseau.json")        # jamais /etc/ianpf
os.environ["IANPF_SERVICES"] = os.path.join(RACINE, "etc", "services.json")
sys.path.insert(0, os.path.join(RACINE, "agent"))
sys.path.insert(0, os.path.join(RACINE, "ui"))
import ianpf_reseau as R

OK = [0, 0]


def verifier(nom, cond):
    OK[0 if cond else 1] += 1
    print(("OK   " if cond else "ECHEC"), nom, flush=True)


# ------------------------------------------------------------------ faux service d'actions
ETAT = {"reseau": {}, "essai": {}, "eleve": False, "appels": [], "mdp_vus": []}
PORTS = [{"nom": n, "lien": "up", "vitesse": 1000, "mac": f"02:00:00:00:00:0{i}", "pont": "br-ianpf"}
         for i, n in enumerate(("eno1", "eno2", "eno3", "eno4"), 1)]


def faux(action, p=None, delai=30):
    p = p or {}
    ETAT["appels"].append((action, p.get("op")))
    if action == "elever":
        ETAT["eleve"] = p.get("code") == "123456"
        return {"ok": ETAT["eleve"], **({} if ETAT["eleve"] else {"erreur": "code"})}
    if action != "reseau":
        return {"ok": True}
    op = p.get("op")
    if op in ("appliquer", "pppoe_secret") and not ETAT["eleve"]:
        return {"ok": False, "erreur": "elevation_requise"}
    if op == "lire":
        return {"ok": True, "reseau": json.loads(json.dumps(ETAT["reseau"])), "services": R.lire_json(os.environ["IANPF_SERVICES"]),
                "en_cours": {"limite": ETAT["essai"]["limite"]} if ETAT["essai"] else None, "wan": {}}
    if op == "ports":
        return {"ok": True, "ports": PORTS}
    if op == "pppoe_secret":
        ETAT["mdp_vus"].append(p.get("mdp"))
        return {"ok": True, "secret": f"/etc/ianpf/secrets/{p['wan']}.pppoe"}
    if op in ("valider", "appliquer"):
        r = p["reseau"]
        if r.get("mode") == "routeur":
            try:
                R.plan(r)
            except R.Invalide as e:
                return {"ok": True, "refuse": True, "erreurs": e.erreurs}
        if op == "valider":
            return {"ok": True, "valide": True}
        ETAT["essai"] = {"limite": time.time() + 90}
        ETAT["reseau"] = dict(json.loads(json.dumps(r)))
        for z in ETAT["reseau"].get("zones", []):          # comme bin/ianpf-reseau : interfaces réelles ajoutées
            z["interface"] = "br-" + z["id"]
        return {"ok": True, "lance": True, "delai": 90}
    if op == "confirmer":
        fait = bool(ETAT["essai"]); ETAT["essai"] = {}
        return {"ok": True, "fait": fait}
    return {"ok": False, "erreur": "parametre"}


import ianpf_action_client as K
K.appeler = faux
async def _faux_async(action, p=None, delai=30):
    return faux(action, p, delai)
K.appeler_async = _faux_async
import ianpf_ui as U
try:
    from fastapi.testclient import TestClient
except (ImportError, RuntimeError):   # 16/12/2026 : httpx absent (starlette lève RuntimeError) (serveur de construction) -> client ASGI direct, même usage
    sys.path.insert(0, os.path.join(RACINE, "banc"))
    from client_asgi import ClientASGI as TestClient

U.admin_existe = lambda: True
JETON = "essai-interfaces-" + os.urandom(8).hex()
U.SESSIONS[JETON] = {"csrf": "jeton-csrf-essai", "exp": time.time() + 3600, "vu": time.time()}
cl = TestClient(U.app, base_url="https://testserver", follow_redirects=False)
cl.cookies.set("ianpf_s", JETON); cl.cookies.set("ianpf_m", "avance"); cl.cookies.set("ianpf_l", "fr")
CS = {"csrf": "jeton-csrf-essai"}


def post(ch, **d):
    return cl.post(ch, data={**CS, **d})


def lieu(r):
    return r.headers.get("location", "")


def texte(html):
    import html as H
    return H.unescape(re.sub(r"<[^>]+>", " ", html))


# ------------------------------------------------------------------ 1. messages du validateur traduits
import importlib.util
spec = importlib.util.spec_from_file_location("itf", os.path.join(RACINE, "ui", "modules", "interfaces.py"))
M = importlib.util.module_from_spec(spec); spec.loader.exec_module(M)
Z = lambda **k: {"id": "pc", "nom": "PC", "port": "eno2", "vlan": None, "adresse": "192.168.2.1/24", "internet": True, "type": "lan", **k}
W = lambda **k: {"id": "wan1", "port": "eno1", "type": "dhcp", "priorite": 1, "sonde": "9.9.9.9", **k}
mauvais = [
    {"version": 2, "mode": "routeur", "wan": [W()], "zones": [Z()]},
    {"mode": "routeur", "wan": [], "zones": []},
    {"mode": "routeur", "wan": [W(id="Mauvais")], "zones": [Z()]},
    {"mode": "routeur", "wan": [W(port="a.b")], "zones": [Z()]},
    {"mode": "routeur", "wan": [W(type="adsl")], "zones": [Z()]},
    {"mode": "routeur", "wan": [W(), W(id="wan2", port="eno4")], "zones": [Z()]},
    {"mode": "routeur", "wan": [W(sonde="10.0.0.1")], "zones": [Z(adresse="10.0.0.254/24")]},
    {"mode": "routeur", "wan": [W(dns=["x"])], "zones": [Z()]},
    {"mode": "routeur", "wan": [W(type="statique", adresse="203.0.113.2/16")], "zones": [Z()]},
    {"mode": "routeur", "wan": [W(type="statique", adresse="203.0.113.2/29", passerelle="198.51.100.1")], "zones": [Z()]},
    {"mode": "routeur", "wan": [W(type="pppoe", pppoe_utilisateur="a b")], "zones": [Z()]},
    {"mode": "routeur", "wan": [W(type="pppoe", pppoe_utilisateur="ab", pppoe_secret="/tmp/x")], "zones": [Z()]},
    {"mode": "routeur", "wan": [W()], "zones": [Z(id="PC")]},
    {"mode": "routeur", "wan": [W()], "zones": [Z(port="a.b")]},
    {"mode": "routeur", "wan": [W()], "zones": [Z(port="eno1")]},
    {"mode": "routeur", "wan": [W()], "zones": [Z(vlan=5000)]},
    {"mode": "routeur", "wan": [W()], "zones": [Z(type="usine")]},
    {"mode": "routeur", "wan": [W()], "zones": [Z(port="enp0s31f6abcd", vlan=100)]},
    {"mode": "routeur", "wan": [W()], "zones": [Z(), Z(id="cam", adresse="10.10.0.1/24")]},
    {"mode": "routeur", "wan": [W()], "zones": [Z(adresse="8.8.8.1/24")]},
    {"mode": "routeur", "wan": [W()], "zones": [Z(adresse="10.98.0.1/24")]},
    {"mode": "routeur", "wan": [W()], "zones": [Z(), Z(id="cam", port="eno3", adresse="192.168.2.129/25")]},
    {"mode": "routeur", "wan": [W()], "zones": [Z(internet="oui")]},
    {"mode": "routeur", "wan": [W()], "zones": [Z()], "matrice": []},
    {"mode": "routeur", "wan": [W()], "zones": [Z()], "matrice": {"pc>xx": "autorise"}},
    {"mode": "routeur", "wan": [W()], "zones": [Z(), Z(id="cam", port="eno3", adresse="10.10.0.1/24")], "matrice": {"pc>cam": 3}},
    {"mode": "routeur", "wan": [W()], "zones": [Z(), Z(id="cam", port="eno3", adresse="10.10.0.1/24")], "matrice": {"pc>cam": ["tout"]}},
]
messages = []
for r in mauvais:
    try:
        R.plan(r)
    except R.Invalide as e:
        messages += e.erreurs
messages += [f"accès Internet wan1 : carte eno9 introuvable", "zone pc : carte eno9 introuvable",
             "accès Internet wan1 : fichier de mot de passe PPPoE absent", "PPPoE : pppd absent (paquet ppp)"]
for code in ("fr", "en", "de"):
    _ = U.traducteur(code)
    brut = [m for m in messages if M.traduire_erreur(m, _) == m or M.traduire_erreur(m, _).startswith("itf.")]
    verifier(f"validateur : {len(messages)} messages traduits ({code})" + (f" — non traduits : {brut[:3]}" if brut else ""), not brut)

# ------------------------------------------------------------------ 2. page, mode pont
r = cl.get("/interfaces")
h = r.text
verifier("GET /interfaces : 200, ports détectés listés", r.status_code == 200 and all(p["nom"] in h for p in PORTS))
verifier("mode pont : explication + lien vers Adresses IP, pas de formulaire d'accès Internet",
         'href="/adresses#zones"' in h and 'action="/interfaces/wan"' not in h)
verifier("menu (mode avancé) : entrée Interfaces et ports", 'href="/interfaces"' in h)
cl.cookies.set("ianpf_m", "simple")
verifier("menu (mode simple) : entrée masquée", 'href="/interfaces"' not in cl.get("/").text)
cl.cookies.set("ianpf_m", "avance")
verifier("aucun changement : bouton Vérifier désactivé", re.search(r'Vérifier et voir les changements', h) and " disabled>" in h)

# ------------------------------------------------------------------ 3. passage en routeur (brouillon)
verifier("routeur sans case « compris » : refusé", "e=compris" in lieu(post("/interfaces/mode", mode="routeur")))
verifier("routeur avec la case : gardé dans le brouillon", "ok=mode" in lieu(post("/interfaces/mode", mode="routeur", compris="oui")))
h = cl.get("/interfaces").text
verifier("brouillon routeur : accès Internet, zones et matrice proposés (ports du pont)",
         'action="/interfaces/wan"' in h and 'name="m-pc-cam"' in h and "192.168.2.1/24" in h and "10.10.0.1/24" in h)
verifier("rien n'est appliqué avant « Appliquer »", ETAT["reseau"] == {} and not any(o == "appliquer" for _a, o in ETAT["appels"]))

# accès Internet : PPPoE
d = dict(w1_port="eno1", w1_type="pppoe", w1_utilisateur="client@fai.example", w1_sonde="9.9.9.9")
verifier("PPPoE sans mot de passe : refusé", "e=mdp_requis" in lieu(post("/interfaces/wan", **d)))
r = post("/interfaces/wan", **d, w1_mdp="S3cret-PPPoE!")
verifier("PPPoE avec mot de passe, sans code : demande du code (/confirmer)", lieu(r) == "/confirmer" and not ETAT["mdp_vus"])
r = post("/interfaces/wan", **d, w1_mdp="S3cret-PPPoE!", code_elevation="123456")
verifier("avec le code : mot de passe confié au service root, chemin du fichier gardé",
         "ok=wan" in lieu(r) and ETAT["mdp_vus"] == ["S3cret-PPPoE!"])
h = cl.get("/interfaces").text
verifier("mot de passe PPPoE jamais réaffiché", "S3cret-PPPoE!" not in h and "laisser vide pour le garder" in h)
verifier("deux accès sur le même port : refusé",
         "e=wan2_port" in lieu(post("/interfaces/wan", **d, w2_actif="oui", w2_port="eno1", w2_type="dhcp")))
verifier("IP fixe : passerelle hors réseau refusée", "e=passerelle" in lieu(post(
    "/interfaces/wan", w1_port="eno1", w1_type="statique", w1_adresse="203.0.113.2/29", w1_passerelle="198.51.100.1")))
verifier("second accès DHCP (priorité au 1er) : gardé", "ok=wan" in lieu(post(
    "/interfaces/wan", **d, w2_actif="oui", w2_port="eno4", w2_type="dhcp", w2_sonde="1.1.1.1", principal="wan1")))

# zones
verifier("zone : adresse publique refusée", "e=adresse" in lieu(post(
    "/interfaces/zone", op="ajouter", nom="Invités", type="invites", port="eno2", vlan="30", adresse="8.8.8.1/24")))
verifier("zone : plage DHCP contenant la box refusée", "e=plage_box" in lieu(post(
    "/interfaces/zone", op="ajouter", nom="Invités", type="invites", port="eno2", vlan="30", adresse="172.20.0.1/24",
    dhcp="oui", debut="172.20.0.1", fin="172.20.0.50")))
verifier("zone : VLAN 5000 refusé", "e=vlan" in lieu(post(
    "/interfaces/zone", op="ajouter", nom="Invités", type="invites", port="eno2", vlan="5000")))
r = post("/interfaces/zone", op="ajouter", nom="Invités Wi-Fi", type="invites", port="eno2", vlan="30", dhcp="oui")
h = cl.get("/interfaces").text
verifier("zone VLAN ajoutée : adresse et plage DHCP proposées, sans Internet par défaut si décoché",
         "ok=zone_ajout" in lieu(r) and "eno2 · VLAN 30" in h and "172.20.0.1/24" in h and "172.20.0.100" in h)
verifier("matrice : « services » sans service coché refusé", "e=services_vides" in lieu(post("/interfaces/matrice", **{"m-pc-cam": "services"})))
r = post("/interfaces/matrice", **{"m-pc-cam": "services", "s-pc-cam-cameras": "1", "s-pc-cam-ping": "1",
                                   "m-invites_wi-pc": "bloque", "m-pc-invites_wi": "autorise"})
verifier("matrice gardée", "ok=matrice" in lieu(r))

# ------------------------------------------------------------------ 4. vérifier, aperçu, appliquer, confirmer
r = post("/interfaces/verifier")
a = cl.get("/interfaces/apercu").text
verifier("vérifier -> aperçu : changements listés (mode, zone VLAN, matrice), configuration valide",
         lieu(r) == "/interfaces/apercu" and "Pont transparent → Routeur" in texte(a) and "Invités Wi-Fi" in a
         and "Configuration valide" in a and 'action="/interfaces/appliquer"' in a)
verifier("aperçu : nouvelle adresse de l'interface donnée", "https://192.168.2.1:8443/interfaces" in a)
verifier("appliquer sans la case : refusé", "e=compris" in lieu(post("/interfaces/appliquer")))
ETAT["eleve"] = False   # élévation expirée
verifier("appliquer sans code : demande du code", lieu(post("/interfaces/appliquer", compris="oui")) == "/confirmer")
r = post("/interfaces/appliquer", compris="oui", code_elevation="123456")
verifier("appliquer avec le code : essai lancé", lieu(r) == "/interfaces/essai" and ETAT["reseau"].get("mode") == "routeur")
e = cl.get("/interfaces/essai").text
verifier("page d'essai : compte à rebours, consigne, bouton Confirmer",
         re.search(r'data-reste="(8\d|90)"', e) and "Reconnectez-vous" in e and 'action="/interfaces/confirmer"' in e)
verifier("page principale pendant l'essai : bandeau de confirmation", "data-reste=" in cl.get("/interfaces").text)
pp = [w for w in ETAT["reseau"]["wan"] if w["type"] == "pppoe"][0]
verifier("reseau.json : secret PPPoE par chemin seulement", pp["pppoe_secret"] == "/etc/ianpf/secrets/wan1.pppoe"
         and "S3cret" not in json.dumps(ETAT["reseau"]))
verifier("reseau.json : matrice pc>cam = services cameras + ping", ETAT["reseau"]["matrice"].get("pc>cam") == ["cameras", "ping"])
r = post("/interfaces/confirmer")
verifier("confirmer : essai terminé", "ok=confirme" in lieu(r) and not ETAT["essai"])
verifier("page d'essai après confirmation : « appliquée et confirmée »", "appliquée et confirmée" in cl.get("/interfaces/essai").text)
h = cl.get("/interfaces").text
verifier("après application : plus de changement en attente (champs « interface » ignorés)", "Changements pas encore appliqués" not in h)

# ------------------------------------------------------------------ 5. refus clairs
post("/interfaces/zone", op="ajouter", nom="Atelier", type="lan", port="eno9")
post("/interfaces/verifier")
ha = cl.get("/interfaces/apercu").text
verifier("port inexistant : refus clair, traduit, sans bouton Appliquer", "le port eno9 n'existe pas sur ce pare-feu" in texte(ha)
         and 'action="/interfaces/appliquer"' not in ha)
post("/interfaces/abandonner")
post("/interfaces/zone", op="ajouter", nom="Labo", type="lan", port="eno3", vlan="40", adresse="192.168.2.129/25")
post("/interfaces/verifier")
cl.cookies.set("ianpf_l", "en")
a = texte(cl.get("/interfaces/apercu").text)
verifier("chevauchement de réseaux : refus traduit en anglais avec le nom de la zone", "overlaps the network of" in a and "PC" in a)
cl.cookies.set("ianpf_l", "fr")
post("/interfaces/abandonner")

# ------------------------------------------------------------------ 6. retour au pont
post("/interfaces/mode", mode="pont")
post("/interfaces/verifier")
a = cl.get("/interfaces/apercu").text
verifier("retour au pont : changement de mode montré, configuration valide", "Routeur → Pont transparent" in texte(a) and "Configuration valide" in a)
post("/interfaces/appliquer", compris="oui")
verifier("retour au pont appliqué : zones du pont gardées (pc, cam) pour les règles",
         ETAT["reseau"].get("mode") == "pont" and [z["id"] for z in ETAT["reseau"]["zones"]] == ["pc", "cam"])
post("/interfaces/confirmer")

# ------------------------------------------------------------------ 7. 24 langues
codes = [c for c in U.CODES if c in U.langues()]
mauvaises = []
for c in codes:
    cl.cookies.set("ianpf_l", c)
    for ch in ("/interfaces", "/interfaces/apercu", "/interfaces/essai"):
        x = cl.get(ch)
        if x.status_code not in (200, 303) or re.search(r"\bitf\.[a-z_]+\.", texte(x.text)):
            mauvaises.append((c, ch))
verifier(f"{len(codes)} langues : pages rendues sans clé brute", len(codes) == 24 and not mauvaises)

shutil.rmtree(TMP, ignore_errors=True)
print(f"\n{OK[0]}/{OK[0] + OK[1]} essais réussis")
sys.exit(1 if OK[1] else 0)
