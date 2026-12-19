#!/usr/bin/env python3
# IA-N Pare-feu — serveur d'ESSAI pour banc/essai-navigateur.py : la VRAIE interface (ui/ianpf_ui.py et ses
# modules) servie par l'outil d'aperçu (outils/apercu-interface.py : faux service d'actions en mémoire, session
# d'aperçu), PLUS le vrai portail VPN utilisateur (ui/portail_vpn/portail_vpn.py) branché sur un faux service VPN,
# avec un JOURNAL d'essai : pour chaque requête, l'en-tête Origin reçu, le résultat de chaque csrf_ok() et chaque
# appel au (faux) service. C'est ce journal qui prouve qu'un envoi « arrive au service » ou qu'il est rejeté.
# Le journal se lit sur /__essai/journal?depuis=N (ce serveur d'essai seulement, jamais dans l'interface livrée).
#
# L'outil d'aperçu d'origine n'est PAS modifié : son code est chargé et exécuté tel quel, sauf, avec --banc,
# son garde-fou « /etc/ianpf existe » (pour tester le code INSTALLÉ sur le banc, copié sous /tmp) ; les autres
# garde-fous restent (refus en root, refus sous /opt ou /etc, écoute 127.0.0.1 seulement).
#
# Usage : python banc/apercu-essai.py [--racine DOSSIER] [--port 8765] [--port-vpn 8766] [--cert C --cle K] [--banc]
#   --racine : dossier qui contient ui/, agent/, etc/ et outils/apercu-interface.py (défaut : ce dépôt)
# Licence : GPL-3.0-or-later
import argparse, asyncio, contextvars, importlib.util, json, os, re, secrets, sys, tempfile, threading, time, types

ap = argparse.ArgumentParser(description="Serveur d'essai (aperçu + portail VPN + journal) pour essai-navigateur.py")
ap.add_argument("--racine", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ap.add_argument("--port", type=int, default=8765)
ap.add_argument("--port-vpn", type=int, default=8766)
ap.add_argument("--cert")
ap.add_argument("--cle")
ap.add_argument("--banc", action="store_true", help="autorise /etc/ianpf présent (copie du code installé, sous /tmp)")
A_ = ap.parse_args()
RACINE = os.path.realpath(A_.racine)
if hasattr(os, "geteuid") and os.geteuid() == 0:
    raise SystemExit("apercu-essai : refus de tourner en root.")
if RACINE.startswith(("/opt", "/etc", "/usr", "/var")):
    raise SystemExit("apercu-essai : la racine doit être une COPIE (ex. /tmp/…), jamais " + RACINE)
SOURCE = os.path.join(RACINE, "outils", "apercu-interface.py")
if not os.path.exists(SOURCE):
    raise SystemExit("apercu-essai : outil d'aperçu absent : " + SOURCE)

# ------------------------------------------------------------------ journal d'essai
ENTREES, VERROU = [], threading.Lock()
COURANTE = contextvars.ContextVar("requete", default=None)


def noter(cle, valeur):
    e = COURANTE.get()
    if e is not None:
        e[cle].append(valeur)


def espion_service(f, nom_app):
    def appeler(action, p=None, *a, **k):
        r = f(action, p, *a, **k)
        p = p or {}
        noter("appels", {"action": action, "op": p.get("op") if isinstance(p, dict) else None,
                         "ok": bool(r.get("ok")) if isinstance(r, dict) else None,
                         "erreur": r.get("erreur") if isinstance(r, dict) else None})
        return r
    appeler.espion = True
    return appeler


def espion_csrf(f):
    def csrf_ok(*a):
        r = f(*a)
        noter("csrf", bool(r))
        return r
    return csrf_ok


EVTS_SANS_PANNE = None


def poser_panne(oui):
    """Faux /var/lib/ianpf/{disque,agent-battement,suricata-compteurs,resilience-garde}.json (lus par « lire ») et
    dernier évènement « état illisible » ; oui=False les retire. Le cache de 30 s de l'interface est vidé."""
    global EVTS_SANS_PANNE
    F, t = apercu.FICHIERS, time.time()
    if EVTS_SANS_PANNE is None:
        EVTS_SANS_PANNE = F["evenements"]
    for k in ("disque", "agent-battement", "suricata-compteurs", "resilience-garde", "ssh-etat"):
        F.pop(k, None)
    F["evenements"] = EVTS_SANS_PANNE
    if oui:
        F["ssh-etat"] = json.dumps({"mot_de_passe": "actif", "durcissement": "actif", "comptes_avec_cle": 0, "comptes_sans_cle": 1})
        F["disque"] = json.dumps({"ts": t, "niveau": 95, "pct": 96.4, "chemin": "/var"})
        F["agent-battement"] = json.dumps({"ts": t - 600, "pid": 1, "capteurs": {"smb": True}, "erreurs": 0, "degrade": ""})
        F["suricata-compteurs"] = json.dumps({"ts": t, "dernier_depassement": t - 120, "depassements_24h": 3})
        F["resilience-garde"] = json.dumps({"dernier": {"ts": t, "disque": "95", "agent": "", "regles": "absentes : inet ianpf",
                                                        "horloge": "non synchronisée"}})
        ev = {"ts": t, "t": time.strftime("%Y-%m-%dT%H:%M:%S"), "gravite": "critique", "type": "pare-feu", "machine": "box",
              "cle": "msg.etat_illisible", "params": {"motif": "JSON tronqué"}, "auteur": "box", "texte": ""}
        F["evenements"] = EVTS_SANS_PANNE + chr(10) + json.dumps(ev, ensure_ascii=False)
    if oui == 2:   # D-PAGES-PANNE : règles refusées par nftables (anciennes gardées) + service en boucle, alertes critiques
        F["resilience-garde"] = json.dumps({"dernier": {"ts": t, "regles": "refusees", "horloge": "ok",
                                                        "services": "en boucle : ianpf-agent, suricata"}})
        evs = [{"ts": t, "t": time.strftime("%Y-%m-%dT%H:%M:%S"), "gravite": "critique", "type": "pare-feu", "machine": "box",
                "cle": k, "params": p, "auteur": "box", "texte": ""}
               for k, p in (("msg.pf_regles_anciennes", {}),
                            ("msg.service_en_boucle", {"service": "suricata", "n": "6", "etat": "failed"}))]
        F["evenements"] = EVTS_SANS_PANNE + "".join(chr(10) + json.dumps(e, ensure_ascii=False) for e in evs)
    F.pop("videur-etat", None)
    F.pop("antivirus-garde", None)
    if oui in (6, 7, 8):   # D-ANTIVIRUS-1 : antivirus du courrier en panne (6, compteur), rétabli (7), non choisi (8)
        for k in ("disque", "agent-battement", "suricata-compteurs", "resilience-garde", "ssh-etat"):
            F.pop(k, None)
        F["evenements"] = EVTS_SANS_PANNE
        F["antivirus-garde"] = json.dumps({"etat": {6: "panne", 7: "ok", 8: "non_choisi"}[oui], "cause": "arrete" if oui == 6 else "",
                                           "non_analyses": 7 if oui == 6 else 0, "depuis": t - 1800 if oui == 6 else 0})
        if oui == 6:
            ev = {"ts": t, "t": time.strftime("%Y-%m-%dT%H:%M:%S"), "gravite": "critique", "type": "inspection", "machine": "box",
                  "cle": "msg.inspection_antivirus_inactif", "params": {"cause": "arrete", "n": "7"}, "auteur": "box", "texte": ""}
            F["evenements"] = EVTS_SANS_PANNE + chr(10) + json.dumps(ev, ensure_ascii=False)
    if oui in (4, 5):   # D-VIDEUR-1 : réglage du videur refusé (4) puis refus levé (5) ; aucune autre panne
        for k in ("disque", "agent-battement", "suricata-compteurs", "resilience-garde", "ssh-etat"):
            F.pop(k, None)
        F["evenements"] = EVTS_SANS_PANNE
        F["videur-etat"] = json.dumps({"refus": oui == 4, "quand": time.strftime("%Y-%m-%dT%H:%M:%S"), "origine": "maj-paquet",
                                       "raison": "api_client: invalid value for 'update_frequency'" if oui == 4 else ""})
        if oui == 4:
            ev = {"ts": t, "t": time.strftime("%Y-%m-%dT%H:%M:%S"), "gravite": "important", "type": "systeme", "machine": "box",
                  "cle": "msg.videur_refuse", "params": {"origine": "maj-paquet", "raison": "api_client: invalid value for 'update_frequency'"},
                  "auteur": "box", "texte": ""}
            F["evenements"] = EVTS_SANS_PANNE + chr(10) + json.dumps(ev, ensure_ascii=False)
    if oui == 3:   # D-DETECTION-1 : seulement l'alerte « détection d'intrusion inactive » (règles et paquets)
        for k in ("disque", "agent-battement", "suricata-compteurs", "resilience-garde", "ssh-etat"):
            F.pop(k, None)
        ev = {"ts": t, "t": time.strftime("%Y-%m-%dT%H:%M:%S"), "gravite": "critique", "type": "inspection", "machine": "box",
              "cle": "msg.inspection_detection_inactive", "params": {"cause": "regles,paquets", "regles": "0"},
              "auteur": "box", "texte": ""}
        F["evenements"] = EVTS_SANS_PANNE + chr(10) + json.dumps(ev, ensure_ascii=False)
    U._CACHE.pop("pannes", None)


class Journal:
    """Couche ASGI extérieure : une entrée de journal par requête (+ /__essai/journal)."""

    def __init__(self, app, nom, http):
        self.app, self.nom, self.http = app, nom, http

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        if scope["path"] == "/__essai/panne":   # D10 / RES-14 : faux fichiers d'état « protection en panne » (1 = posés)
            q = dict(x.split("=", 1) for x in scope.get("query_string", b"").decode().split("&") if "=" in x)
            poser_panne({"1": True, "2": 2, "3": 3, "4": 4, "5": 5, "6": 6, "7": 7, "8": 8}.get(q.get("etat"), False))
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
            return await send({"type": "http.response.body", "body": b'{"ok": true}'})
        if scope["path"] == "/__essai/journal":
            q = dict(x.split("=", 1) for x in scope.get("query_string", b"").decode().split("&") if "=" in x)
            n = int(q.get("depuis", "0") or 0)
            if q.get("abandon") == "1":   # fin de toutes les élévations (code à 6 chiffres) : /confirmer redemandé
                getattr(apercu, "ELEVEES", {}).clear()
            with VERROU:
                corps = json.dumps({"n": len(ENTREES), "entrees": ENTREES[n:]}).encode()
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
            return await send({"type": "http.response.body", "body": corps})
        h = {k.decode("latin-1"): v.decode("latin-1") for k, v in scope["headers"]}
        e = {"app": self.nom, "methode": scope["method"], "chemin": scope["path"], "origin": h.get("origin", "(absent)"),
             "type": h.get("content-type", ""), "taille": h.get("content-length", ""), "csrf": [], "appels": [],
             "statut": None, "redirection": None, "cookies": [], "t": time.time()}
        if scope["method"] == "POST":
            with VERROU:
                ENTREES.append(e)
        jeton = COURANTE.set(e)

        async def envoyer(msg):
            if msg["type"] == "http.response.start":
                e["statut"] = msg["status"]
                hd = []
                for k, v in msg.get("headers", []):
                    if k == b"set-cookie":
                        e["cookies"].append(v.split(b"=", 1)[0].decode("latin-1"))
                    if k == b"location":
                        e["redirection"] = v.decode("latin-1")
                    if self.http and k == b"set-cookie":   # http (essai local) : cookies « Secure » refusés sinon
                        v = re.sub(rb";\s*[Ss]ecure", b"", v)
                    if self.http and k == b"strict-transport-security":
                        continue
                    hd.append((k, v))
                msg = {**msg, "headers": hd}
            await send(msg)
        try:
            await self.app(scope, receive, envoyer)
        finally:
            COURANTE.reset(jeton)


# ------------------------------------------------------------------ interface : outil d'aperçu chargé tel quel
code = open(SOURCE, encoding="utf-8").read()
if A_.banc:
    garde = 'if os.path.exists("/etc/ianpf"):\n    raise SystemExit('
    if garde not in code:
        raise SystemExit("apercu-essai : garde-fou /etc/ianpf introuvable dans l'aperçu (outil modifié ?)")
    code = code.replace(garde, 'if False:  # --banc : copie du code installé, sous /tmp\n    raise SystemExit(', 1)
sys.argv = [SOURCE]
apercu = types.ModuleType("apercu_interface")
apercu.__file__ = SOURCE
sys.modules["apercu_interface"] = apercu
exec(compile(code, SOURCE, "exec"), apercu.__dict__)
U = sys.modules["ianpf_ui"]
K = sys.modules["ianpf_action_client"]
assert os.path.realpath(U.__file__).startswith(RACINE), "ianpf_ui chargé hors de la racine : " + U.__file__
faux = espion_service(K.appeler, "ui")
K.appeler = faux
U.OUTILS.action = faux
U.OUTILS.csrf_ok = U.csrf_ok = espion_csrf(U.csrf_ok)
# dépôt des mises à jour (/var/lib/ianpf/maj) redirigé vers le dossier temporaire de l'aperçu
for r in U.app.routes:
    g = getattr(getattr(r, "endpoint", None), "__globals__", {})
    if g.get("MAJ") == "/var/lib/ianpf/maj":
        g["MAJ"] = os.path.join(apercu.TMP, "maj")
        g.update(ETAT=os.path.join(g["MAJ"], "etat.json"), DEPOT=os.path.join(g["MAJ"], "depot"),
                 RECU=os.path.join(g["MAJ"], "recu"))

# ------------------------------------------------------------------ portail VPN utilisateur : faux service VPN
spec = importlib.util.spec_from_file_location("portail_vpn", os.path.join(RACINE, "ui", "portail_vpn", "portail_vpn.py"))
PV = importlib.util.module_from_spec(spec)
os.environ["IANPF_VPN_SOCK"] = os.path.join(apercu.TMP, "aucun-vpn.sock")
spec.loader.exec_module(PV)
APPAREILS = {}


def faux_vpn(action, p=None, delai=30):
    """Faux service VPN. Utilisateur « essai-totp » -> session à l'étape 2FA, « essai-mdp » -> étape mot de passe,
    autre -> session complète. L'étape est gardée dans le jeton (aucun état à faire avancer entre deux onglets)."""
    p = p or {}
    j = str(p.get("jeton", ""))
    etat = {"T": "totp", "M": "mdp"}.get(j[:1], "ok")
    if action == "reglages":
        return {"ok": True, "actif": True, "ecoute": "127.0.0.1", "port": A_.port_vpn, "journal_jours": 180, "langue": "fr"}
    if action == "connexion":
        u = str(p.get("utilisateur", ""))
        if not u:
            return {"ok": False, "erreur": "identifiants"}
        pre = {"essai-totp": "T", "essai-mdp": "M"}.get(u, "O")
        return {"ok": True, "jeton": pre + secrets.token_urlsafe(40)[:47], "etat": {"T": "totp", "M": "mdp"}.get(pre, "ok")}
    if action == "session":
        return {"ok": True, "etat": etat, "utilisateur": "essai"} if len(j) >= 40 else {"ok": False}
    if action == "totp_debut":
        return {"ok": True, "secret": "JBSWY3DPEHPK3PXP", "qr": "<svg xmlns='http://www.w3.org/2000/svg'/>"}
    if action == "totp_valider":
        return {"ok": True, "etat": "ok"} if re.fullmatch(r"[0-9]{6}", str(p.get("code", ""))) else {"ok": False}
    if action == "changer_mdp":
        return {"ok": True}
    if action == "appareils":
        return {"ok": True, "appareils": list(APPAREILS.values()), "max": 50, "tunnel_complet": False}
    if action == "ajouter":
        i = secrets.token_hex(4)
        APPAREILS[i] = {"id": i, "nom": p.get("nom", ""), "ip": "10.99.0.%d" % (len(APPAREILS) + 2), "cree": time.time(),
                        "dernier": 0, "actif": False, "attente": True, "origine": "box"}
        return {"ok": True, "id": i}
    if action == "configuration":
        return {"ok": True, "conf": "[Interface]\nPrivateKey = (essai)\n", "qr": "", "nom_fichier": "essai.conf"} \
            if p.get("id") in APPAREILS else {"ok": False, "erreur": "inconnu"}
    if action == "supprimer":
        return {"ok": True} if APPAREILS.pop(p.get("id"), None) else {"ok": False, "erreur": "deja_retiree"}
    if action == "deconnexion":
        return {"ok": True}
    return {"ok": False, "erreur": "inconnue"}


PV.appeler = espion_service(faux_vpn, "vpn")
PV.csrf_ok = espion_csrf(PV.csrf_ok)


async def principal():
    import uvicorn
    http = not (A_.cert and A_.cle)
    tls = {} if http else {"ssl_certfile": A_.cert, "ssl_keyfile": A_.cle}
    s1 = uvicorn.Server(uvicorn.Config(Journal(apercu.Apercu(U.app), "ui", http), host="127.0.0.1", port=A_.port,
                                       log_level="warning", **tls))
    s2 = uvicorn.Server(uvicorn.Config(Journal(PV.app, "vpn", http), host="127.0.0.1", port=A_.port_vpn,
                                       log_level="warning", **tls))
    sch = "http" if http else "https"
    print(f"apercu-essai : interface {sch}://127.0.0.1:{A_.port}/  portail VPN {sch}://127.0.0.1:{A_.port_vpn}/  "
          f"code : {U.__file__}", flush=True)
    await asyncio.gather(s1.serve(), s2.serve())


import atexit, shutil
atexit.register(shutil.rmtree, apercu.TMP, True)   # dossier temporaire de l'aperçu supprimé à l'arrêt
try:
    asyncio.run(principal())
except KeyboardInterrupt:
    pass
