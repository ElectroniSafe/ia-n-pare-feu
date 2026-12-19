#!/usr/bin/env python3
# IA-N Pare-feu — essai d'interface : NOMS LISIBLES des machines.
# Preuve que chaque écran montre un nom (jamais une adresse IP du réseau local seule), que le renommage
# fonctionne (action privilégiée « renommer » + reconfirmation par code), que la fiche machine s'ouvre,
# et que la mention « banc d'essai » apparaît quand MODE=banc.
# Sans box : l'interface réelle (ui/ianpf_ui.py) est chargée avec les données de démonstration et le faux
# service d'actions de outils/apercu-interface.py (aucune commande système, aucun fichier hors dossier temporaire).
#   python banc/essai-noms.py          (fastapi, jinja2, httpx requis)     Code de sortie 0 = tous les essais passent.
# Licence : GPL-3.0-or-later
import html, importlib.util, os, re, sys

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.dirname(ICI)
OK = [0, 0]


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK   " if cond else "ECHEC"), nom, ("— " + detail) if detail and not cond else "", flush=True)


spec = importlib.util.spec_from_file_location("apercu", os.path.join(RACINE, "outils", "apercu-interface.py"))
AP = importlib.util.module_from_spec(spec)
spec.loader.exec_module(AP)
U = AP.U
try:
    from fastapi.testclient import TestClient
except (ImportError, RuntimeError):   # P31-ORPHELINS : httpx absent (serveur de construction) -> client ASGI direct, même usage
    sys.path.insert(0, os.path.join(RACINE, "banc"))
    from client_asgi import ClientASGI as TestClient
cl = TestClient(AP.Apercu(U.app), base_url="http://127.0.0.1", follow_redirects=False)

BOX_IP = U.C.lire_conf().get("BOX_IP", "")
RE_IP = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
RE_MACHINE = re.compile(r'<span class="machine">.*?</small></span>', re.S)
RE_IDENTITE = re.compile(r'<table class="cle-valeur fiche-identite">.*?</table>', re.S)


def texte_visible(h):
    """Texte affiché, sans les blocs « machine » (nom + adresse en petit) ni la table d'identité de la fiche."""
    h = re.sub(r"<(script|style|title|svg)\b.*?</\1>", " ", h, flags=re.S)
    h = RE_IDENTITE.sub(" ", RE_MACHINE.sub(" NOM ", h))
    return html.unescape(re.sub(r"<[^>]+>", " ", h))


def ip_seules(h):
    """Adresses du réseau local affichées sans nom : ni dans un bloc « machine », ni sous la forme « NOM (…, IP) »."""
    t = texte_visible(h)
    fautes = []
    for m in RE_IP.finditer(t):
        ip = m.group(0)
        if ip == BOX_IP or not U._prive(ip):
            continue
        if re.match(r"=[0-9a-f]{2}(:[0-9a-f]{2}){5}", t[m.end():m.end() + 18], re.I):
            continue   # exemple de SYNTAXE d'un champ (« adresse=adresse matérielle »), pas une machine affichée
        avant = t[max(0, m.start() - 80):m.start()]
        if not re.search(r"[^\s()]+ \((?:[^()]*, )?$", avant):
            fautes.append(ip)
    return fautes


PAGES = ["/", "/recit", "/recit?p=7", "/alertes", "/alertes?page=2", "/alertes?p=1&a=1", "/appareils",
         "/appareils?mode=avance", "/ia", "/sauvegardes", "/transparence", "/portail", "/reglages",
         "/machine/192.168.10.23", "/machine/a4:14:37:8c:22:d0", "/machine/192.168.10.42"]
for page in PAGES:
    r = cl.get(page)
    f = ip_seules(r.text) if r.status_code == 200 else ["(statut %d)" % r.status_code]
    verifier(f"{page} : aucune adresse IP locale affichée seule", not f, ", ".join(sorted(set(f))))

h = cl.get("/?lang=fr").text
verifier("tableau de bord : machine isolée nommée par l'agent du poste (PC-COMPTA-02)",
         'href="/machine/192.168.10.23">PC-COMPTA-02</a>' in h)
verifier("pastille de l'en-tête : « 1 machine isolée »", "1 machine isolée" in h)
h = cl.get("/alertes").text
verifier("journal : colonne « Source », adresse externe nommée « Adresse Internet »", ">Source<" in h and "Adresse Internet" in h)
verifier("journal : nom donné par l'administrateur prioritaire (CAM-ENTREPOT)", "CAM-ENTREPOT" in h)
verifier("journal : sans nom, fabricant + type (Ordinateur Lenovo)", "Ordinateur Lenovo" in h)
h = cl.get("/recit").text
verifier("récit : phrase avec nom, fabricant et adresse", "PC-COMPTA-02 (Dell, 192.168.10.23)" in h)

# fiche machine
r = cl.get("/machine/192.168.10.23")
verifier("fiche machine : s'ouvre (200), nom en titre, historique, bouton Libérer",
         r.status_code == 200 and '<h1 class="fiche-nom">PC-COMPTA-02</h1>' in r.text and "Historique des événements" in r.text
         and 'action="/liberer"' in r.text and 'value="/machine/192.168.10.23"' in r.text)
verifier("fiche machine : détails en petit (adresse matérielle, port du switch, utilisateur)",
         "00:1b:21:3a:4f:23" in r.text and "Gi1/0/12" in r.text and "s.bernard" in r.text)
verifier("fiche machine : adresse invalide renvoyée vers Appareils",
         cl.get("/machine/x;rm").status_code in (303, 404) or cl.get("/machine/x").headers.get("location") == "/appareils")

# renommage : action privilégiée + reconfirmation par code, puis le nom apparaît partout
MAC = "00:1b:21:3a:4f:42"
r = cl.post("/machine/renommer", data={"csrf": "apercu-csrf", "mac": MAC, "nom": "POSTE-STAGIAIRE", "retour": "/machine/192.168.10.42"})
verifier("renommer : demande de code (redirection vers /confirmer)", r.headers.get("location") == "/confirmer")
hc = cl.get("/confirmer").text
verifier("renommer : page de confirmation rejoue vers /machine/renommer", 'action="/machine/renommer"' in hc)
r = cl.post("/machine/renommer", data={"csrf": "apercu-csrf", "reprise": "1", "code_elevation": "123456"})
verifier("renommer : bon code, nom enregistré", r.headers.get("location") == "/machine/192.168.10.42?r=ok")
verifier("renommer : le nouveau nom est sur la fiche", '<h1 class="fiche-nom">POSTE-STAGIAIRE</h1>' in cl.get("/machine/192.168.10.42").text)
verifier("renommer : le nouveau nom est dans Appareils et le journal",
         "POSTE-STAGIAIRE" in cl.get("/appareils").text and "POSTE-STAGIAIRE" in cl.get("/alertes?p=30").text)
r = cl.post("/machine/renommer", data={"csrf": "apercu-csrf", "mac": MAC, "nom": "<script>x</script>", "retour": "/appareils"})
verifier("renommer : nom invalide refusé", r.headers.get("location") == "/appareils?r=invalide")
r = cl.post("/machine/renommer", data={"csrf": "faux", "mac": MAC, "nom": "AUTRE", "retour": "/appareils"})
verifier("renommer : jeton anti-CSRF faux, sans effet", AP.NOMS.get(MAC) == "POSTE-STAGIAIRE")
cl.post("/machine/renommer", data={"csrf": "apercu-csrf", "mac": MAC, "nom": "", "retour": "/appareils"})
verifier("renommer : nom vide = retour au nom détecté", MAC not in AP.NOMS and "Ordinateur Lenovo" in cl.get("/machine/192.168.10.42").text)

# mention « banc d'essai »
conf = open(AP.CONF, encoding="utf-8").read()
verifier("hors banc : pas de mention", "Banc d'essai" not in cl.get("/").text)
open(AP.CONF, "w", encoding="utf-8").write(conf.replace('MODE="apercu"', 'MODE="banc"'))
verifier("MODE=banc : mention « Banc d'essai : machines simulées »", "Banc d&#39;essai : machines simulées" in cl.get("/?lang=fr").text
         or "Banc d'essai" in html.unescape(cl.get("/?lang=fr").text))
verifier("MODE=banc : mention traduite (de)", "simulierte Rechner" in cl.get("/?lang=de").text)
open(AP.CONF, "w", encoding="utf-8").write(conf)

print(f"\n{OK[0]}/{OK[0] + OK[1]} essais réussis")
sys.exit(1 if OK[1] else 0)
