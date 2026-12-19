#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE de l'interface (pilote ASGI, sans réseau ni httpx) : revue de sécurité n° 8 et n° 29.
#   n° 8  : la reprise d'une demande mise de côté (/confirmer -> code) vérifie le jeton anti-CSRF AVANT de consommer
#           la demande ; reprise invalide (jeton faux, double clic, demande périmée) = RIEN n'est écrit ; un formulaire
#           /reglages tronqué n'est jamais lu comme « non » (isolement, zones) ni « courriel vide ».
#   n° 29 : /deconnexion exige le jeton anti-CSRF (sinon la session et son élévation restent).
# Usage : python3 -I banc/essai-ui-reprise.py      (code 0 = tout passe ; 77 = fastapi/jinja2 absents = SAUTÉ)
# Licence : GPL-3.0-or-later
import asyncio, os, sys, tempfile, time, urllib.parse

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.dirname(ICI)
T = tempfile.mkdtemp(prefix="ianpf-ui-reprise-")
OK = [0, 0]


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK    " if cond else "ECHEC ") + nom + ("" if cond else f"  {detail}"))


CONF = os.path.join(T, "ianpf.conf")
open(CONF, "w", encoding="utf-8").write('MODE="banc"\nISOLEMENT_AUTO=oui\nZONES_STRICTES=oui\nALERTE_COURRIEL=alerte@exemple.fr\n')
os.environ.update(IANPF_CONF=CONF, IANPF_LANGUES=os.path.join(RACINE, "ui", "langues"),
                  IANPF_ACTION_SOCK=os.path.join(T, "aucun.sock"), IANPF_INVENTAIRE=os.path.join(T, "inventaire.json"))
sys.path.insert(0, os.path.join(RACINE, "ui"))
try:
    import fastapi, jinja2   # noqa: F401
except ImportError:
    print("SAUTÉ (fastapi ou jinja2 absent)")
    sys.exit(77)
import ianpf_action_client as K

APPELS, ETAT = [], {"eleve": False}


def faux_service(nom, p=None, delai=30):
    p = dict(p or {})
    APPELS.append((nom, p))
    if nom == "elever":
        if p.get("abandon"):
            return {"ok": True}
        ETAT["eleve"] = p.get("code") == "123456"
        return {"ok": True} if ETAT["eleve"] else {"ok": False, "erreur": "code"}
    if nom == "conf":
        if not ETAT["eleve"]:
            return {"ok": False, "erreur": "elevation_requise"}
        ETAT["eleve"] = False   # un code = une action (le service root, lui, garde 10 min : ici on exige un code à chaque fois)
        return {"ok": True}
    return {"ok": True}


async def faux_async(nom, p=None, delai=30):
    return faux_service(nom, p, delai)


K.appeler = faux_service
K.appeler_async = faux_async
K.evenement = lambda *a, **k: None
import ianpf_ui as U
U.A.appeler, U.A.appeler_async, U.A.evenement = faux_service, faux_async, (lambda *a, **k: None)
U.admin_existe = lambda: True
JETON, CSRF = "essai-reprise-" + "x" * 20, "csrf-essai-reprise"
U.SESSIONS[JETON] = {"exp": time.time() + 3600, "vu": time.time(), "csrf": CSRF}


def http(methode, chemin, champs=None):
    corps = urllib.parse.urlencode(champs or {}).encode()
    chemin, _, qs = chemin.partition("?")
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": methode, "scheme": "https",
             "path": chemin, "raw_path": chemin.encode(), "query_string": qs.encode(), "root_path": "",
             "headers": [(b"host", b"127.0.0.1:8443"), (b"cookie", f"ianpf_l=fr; ianpf_s={JETON}".encode()),
                         (b"origin", b"https://127.0.0.1:8443"),
                         (b"content-type", b"application/x-www-form-urlencoded"), (b"content-length", str(len(corps)).encode())],
             "client": ("127.0.0.1", 50000), "server": ("127.0.0.1", 8443)}
    msgs, lu = [], [False]

    async def recevoir():
        if not lu[0]:
            lu[0] = True
            return {"type": "http.request", "body": corps, "more_body": False}
        await asyncio.sleep(30)
        return {"type": "http.disconnect"}

    async def envoyer(m):
        msgs.append(m)

    asyncio.run(U.app(scope, recevoir, envoyer))
    debut = next(m for m in msgs if m["type"] == "http.response.start")
    return debut["status"], {k.decode().lower(): v.decode() for k, v in debut.get("headers", [])}


def confs():
    return [p for n, p in APPELS if n == "conf"]


S = U.SESSIONS[JETON]
COMPLET = {"csrf": CSRF, "isolement": "non", "zones": "oui", "courriel": "alerte@exemple.fr", "complet": "1"}
# 1. demande sensible (isolement -> non) : mise de côté, code demandé
st, h = http("POST", "/reglages", COMPLET)
verifier("demande sensible : renvoyée vers /confirmer, demande mise de côté", h.get("location") == "/confirmer"
         and S.get("attente", {}).get("chemin") == "/reglages", (st, h.get("location")))
# 2. reprise avec un jeton FAUX : rien d'écrit, demande GARDÉE (revue de sécurité 8)
n = len(confs())
http("POST", "/reglages", {"reprise": "1", "csrf": "faux", "code_elevation": "123456"})
verifier("n° 8 : reprise avec jeton faux : rien d'écrit, demande gardée", len(confs()) == n and "attente" in S, S.get("attente"))
# 3. reprise valable : écrit EXACTEMENT la demande (isolement non ; zones et courriel inchangés)
st, h = http("POST", "/reglages", {"reprise": "1", "csrf": CSRF, "code_elevation": "123456"})
c = confs()
verifier("reprise valable : la demande est rejouée telle quelle (ISOLEMENT_AUTO=non seul)",
         len(c) == n + 1 and c[-1].get("reglages") == {"ISOLEMENT_AUTO": "non"} and "attente" not in S, (c[-1:], h))
# 4. double clic sur « Valider » : la demande est consommée -> rien d'écrit (avant : zones/isolement/courriel coupés)
n = len(confs())
st, h = http("POST", "/reglages", {"reprise": "1", "csrf": CSRF, "code_elevation": "123456"})
verifier("n° 8 : double clic (demande déjà consommée) : RIEN d'écrit", len(confs()) == n, (confs()[n:], h))
# 5. demande périmée (> 5 min) : rien d'écrit
http("POST", "/reglages", {**COMPLET, "zones": "non"})
S["attente"]["t"] -= 400
n = len(confs())
http("POST", "/reglages", {"reprise": "1", "csrf": CSRF, "code_elevation": "123456"})
verifier("n° 8 : demande périmée : RIEN d'écrit", len(confs()) == n, confs()[n:])
# 6. formulaire tronqué (jeton valable, champs absents) : jamais lu comme « non » ni « courriel vide »
ETAT["eleve"] = True
for nom, champs in (("sans isolement ni zones", {"csrf": CSRF, "courriel": "alerte@exemple.fr"}),
                    ("sans courriel", {"csrf": CSRF, "isolement": "oui", "zones": "oui"}),
                    ("jeton seul", {"csrf": CSRF}),
                    ("sans la marque de fin", {"csrf": CSRF, "isolement": "oui", "zones": "oui", "courriel": "alerte@exemple.fr"})):
    n = len(confs())
    st, h = http("POST", "/reglages", champs)
    verifier(f"n° 8 : formulaire tronqué ({nom}) : refusé, rien d'écrit", len(confs()) == n and "ok=1" not in h.get("location", ""),
             (confs()[n:], h.get("location")))
# 6 ter. passage 30 (vrai navigateur) : courriel d'alerte VIDE (box neuve) = formulaire complet, le réglage s'enregistre
n = len(confs())
st, h = http("POST", "/reglages", {"csrf": CSRF, "isolement": "oui", "zones": "oui", "courriel": "", "alerte_detail": "oui",
                                   "complet": "1"})
verifier("courriel vide (aucun courriel d'alerte) : réglage enregistré, pas pris pour un formulaire tronqué",
         len(confs()) == n + 1 and confs()[-1].get("reglages", {}).get("ALERTE_DETAIL") == "oui" and "ok=1" in h.get("location", ""),
         (confs()[n:], h.get("location")))
ETAT["eleve"] = False
# 6 bis. revue de sécurité n° 30 : rechargement automatique (?auto=1) : l'inactivité n'est pas repoussée
for page in ("/abonnement", "/ia"):
    S["vu"] = time.time() - 100
    try:
        http("GET", page + "?auto=1")
    except Exception:
        pass   # le faux service ne remplit pas toutes les pages : seule la session compte ici
    verifier(f"n° 30 : {page}?auto=1 (rechargement automatique) : inactivité NON repoussée", time.time() - S["vu"] > 99, S["vu"])
S["vu"] = time.time() - 100
http("GET", "/abonnement")
verifier("n° 30 : visite ordinaire : inactivité repoussée", time.time() - S["vu"] < 5, S["vu"])
S["vu"] = time.time() - 100
http("POST", "/deconnexion?auto=1", {})   # sans jeton : session gardée (n° 29) mais lue
verifier("n° 30 : un envoi (POST) compte toujours comme une activité, même avec auto=1", time.time() - S["vu"] < 5, S["vu"])
racine = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
js = open(os.path.join(racine, "ui", "statique", "interface.js"), encoding="utf-8").read()
abo = open(os.path.join(racine, "ui", "gabarits", "abonnement.html"), encoding="utf-8").read()
verifier("n° 30 : les deux rechargements automatiques demandent « auto=1 » (interface.js, abonnement.html)",
         'u.searchParams.set("auto", "1")' in js and "location.reload()" not in js and 'content="10;url=?auto=1"' in abo)
# 7. déconnexion sans jeton : session ET élévation gardées (revue de sécurité 29) ; avec jeton : détruites
n = len(APPELS)
http("POST", "/deconnexion", {})
verifier("n° 29 : /deconnexion sans jeton anti-CSRF : session gardée, aucun abandon d'élévation",
         JETON in U.SESSIONS and not [a for a in APPELS[n:] if a[0] == "elever"])
st, h = http("POST", "/deconnexion", {"csrf": CSRF})
verifier("/deconnexion avec le jeton : session détruite, élévation abandonnée, renvoi vers /connexion",
         JETON not in U.SESSIONS and ("elever", {"session": JETON, "abandon": True}) in APPELS[n:]
         and h.get("location") == "/connexion", h)
print(f"== essai-ui-reprise : {OK[0]} OK, {OK[1]} échec(s)")
sys.exit(1 if OK[1] else 0)
