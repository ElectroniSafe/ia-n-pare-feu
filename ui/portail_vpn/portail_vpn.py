#!/usr/bin/env python3
# IA-N Pare-feu — PORTAIL VPN des utilisateurs (séparé de l'interface d'administration).
#
# Un utilisateur du VPN s'y connecte (identifiant + mot de passe + code TOTP à 6 chiffres, obligatoire),
# enrôle son 2e facteur à la première connexion, choisit son mot de passe, voit ses appareils, en ajoute
# (clé créée par l'appareil, ou par la box et rendue UNE seule fois), télécharge sa configuration et son
# QR code, supprime un appareil perdu, lit le guide de son système.
#
# Sécurité (même durcissement que l'interface d'administration) :
#   - HTTPS seulement ; tourne sous l'utilisateur système « ianpf-vpnp » (aucun droit root, aucun accès à
#     /etc/ianpf/vpn, ni à la socket d'actions de l'administration) ;
#   - TOUT passe par la socket /run/ianpf-vpn/portail.sock du service root ianpf-vpn (liste fermée,
#     paramètres revérifiés côté root) : mots de passe, secrets TOTP et clés ne sont jamais lus ici ;
#   - la session est un jeton délivré par root après mot de passe + code ; le cookie est Secure, HttpOnly,
#     SameSite=Strict ; chaque formulaire porte un jeton anti-CSRF (HMAC du jeton de session) et l'origine
#     est contrôlée ;
#   - CSP stricte : aucun script, aucun style en ligne, images « data: » seulement pour les QR codes ;
#   - essais de connexion limités par adresse ici, par compte et globalement côté root.
# Licence : GPL-3.0-or-later
import asyncio, base64, collections, hashlib, hmac, json, os, re, secrets, socket, sys, time
from urllib.parse import parse_qs
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response, FileResponse
from jinja2 import Environment, FileSystemLoader, select_autoescape

ICI = os.path.dirname(os.path.abspath(__file__))
UI = os.path.dirname(ICI)
SOCKET = os.environ.get("IANPF_VPN_SOCK", "/run/ianpf-vpn/portail.sock")
CODES = ["bg", "cs", "da", "de", "el", "en", "es", "et", "fi", "fr", "ga", "hr", "hu", "it",
         "lt", "lv", "mt", "nl", "pl", "pt", "ro", "sk", "sl", "sv"]
COOKIE = "ianpf_vpn"
COOKIE_LANGUE = "ianpf_vl"
SECRET_CSRF = secrets.token_bytes(32)       # renouvelé à chaque démarrage (formulaires ouverts : à refaire)
ECHECS = collections.defaultdict(collections.deque)
TAILLE_FORM = 20000
SYSTEMES = ("windows", "macos", "linux", "android", "ios")
REGLAGES = {"journal_jours": 180, "langue": "fr", "banc": False}

# ------------------------------------------------------------------ socket du service root
def appeler(action, p=None, delai=30):
    msg = json.dumps({"action": action, "p": p or {}}, ensure_ascii=False).encode("utf-8")
    if len(msg) > 30000 or not hasattr(socket, "AF_UNIX"):
        return {"ok": False, "erreur": "injoignable"}
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    brut = bytearray()
    try:
        s.settimeout(5)
        s.connect(SOCKET)
        s.sendall(msg)
        s.shutdown(socket.SHUT_WR)
        s.settimeout(delai)
        while True:
            b = s.recv(65536)
            if not b:
                break
            brut += b
            if len(brut) > 2_000_000:
                return {"ok": False, "erreur": "reponse"}
    except OSError:
        return {"ok": False, "erreur": "injoignable"}
    finally:
        s.close()
    try:
        r = json.loads(brut.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return {"ok": False, "erreur": "reponse"}
    return r if isinstance(r, dict) else {"ok": False, "erreur": "reponse"}


async def appeler_async(action, p=None, delai=30):
    return await asyncio.to_thread(appeler, action, p, delai)

# ------------------------------------------------------------------ langues (ui/langues/vpn/<code>.json)
_trad = {}


def langues():
    if not _trad:
        for c in CODES:
            p = os.path.join(UI, "langues", "vpn", f"{c}.json")
            if os.path.exists(p):
                _trad[c] = json.load(open(p, encoding="utf-8"))
    return _trad


def langue_de(req):
    l = req.cookies.get(COOKIE_LANGUE, "")
    if l in langues():
        return l
    for morceau in req.headers.get("accept-language", "").split(","):
        code = morceau.split(";")[0].strip()[:2].lower()
        if code in langues():
            return code
    return REGLAGES["langue"] if REGLAGES["langue"] in langues() else "en"


RE_TYPO = re.compile(r" ([:;!?%»])")


def traducteur(lang):
    t, en, fr = langues().get(lang, {}), langues().get("en", {}), langues().get("fr", {})

    def _(cle, **p):
        modele = t.get(cle) or en.get(cle) or fr.get(cle) or cle
        try:
            texte_ = modele.format(**p)
        except (KeyError, IndexError, ValueError):
            texte_ = modele
        if lang == "fr":
            texte_ = RE_TYPO.sub(lambda m: " " + m.group(1), texte_).replace("« ", "« ")
        return texte_
    _.lang = lang
    return _


env = Environment(loader=FileSystemLoader(os.path.join(ICI, "gabarits")), autoescape=select_autoescape(["html"]),
                  trim_blocks=True, lstrip_blocks=True)


def date_locale(ts):
    return time.strftime("%d/%m/%Y %H:%M", time.localtime(ts)) if ts else ""


def octets(n):
    for u in ("o", "ko", "Mo", "Go", "To"):
        if n < 1024:
            return f"{n:.0f} {u}" if u == "o" else f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.1f} Po"


env.filters["date"] = date_locale
env.filters["octets"] = octets

# ------------------------------------------------------------------ outils de requête
def ip_client(req):
    return req.client.host if req.client else "?"


def jeton(req):
    j = req.cookies.get(COOKIE, "")
    return j if re.fullmatch(r"[A-Za-z0-9_-]{40,64}", j) else ""


def csrf_de(j):
    return hmac.new(SECRET_CSRF, ("csrf:" + (j or "aucune")).encode(), hashlib.sha256).hexdigest()[:40]


def csrf_ok(req, f):
    o = req.headers.get("origin")
    if o and o != "null" and o.split("://", 1)[-1] != req.headers.get("host", ""):
        return False
    # jeton lié à la session OU au cookie de pré-session : un formulaire ouvert AVANT la connexion (2e onglet de la
    # page de connexion, page restée ouverte) reste valable après la connexion faite dans un autre onglet
    donne = str(f.get("csrf", ""))
    pre = req.cookies.get("ianpf_vpn_pre", "")
    return (bool(jeton(req)) and hmac.compare_digest(donne, csrf_de(jeton(req)))) or         (bool(re.fullmatch(r"[A-Za-z0-9_-]{32,64}", pre)) and hmac.compare_digest(donne, csrf_de(pre)))


async def formulaire(req):
    try:
        if int(req.headers.get("content-length", "0")) > TAILLE_FORM:
            return {}
    except ValueError:
        return {}
    corps = b""
    async for morceau in req.stream():
        corps += morceau
        if len(corps) > TAILLE_FORM:
            return {}
    return {k: v[0] for k, v in parse_qs(corps.decode("utf-8", "replace"), keep_blank_values=True).items()}


def bloque(ip):
    q = ECHECS[ip]
    maintenant = time.time()
    while q and q[0] < maintenant - 900:
        q.popleft()
    if len(ECHECS) > 10000:   # mémoire bornée sous attaque
        for k in [k for k, v in ECHECS.items() if not v][:5000]:
            ECHECS.pop(k, None)
    return len(q) >= 10


def rendu(req, gabarit, session=None, **ctx):
    lang = langue_de(req)
    j = jeton(req)
    pre = ""
    # page de connexion : jeton anti-CSRF TOUJOURS lié au cookie de pré-session (jamais à une session qui peut être
    # remplacée par une connexion faite dans un autre onglet)
    connexion = gabarit == "connexion.html"
    if not j or connexion:
        pre = req.cookies.get("ianpf_vpn_pre", "")
        if not re.fullmatch(r"[A-Za-z0-9_-]{32,64}", pre):
            pre = secrets.token_urlsafe(32)
    ctx.update(_=traducteur(lang), lang=lang, session=session, csrf=csrf_de(pre if connexion else (j or pre)),
               langues=[(c, langues()[c].get("_langue", c)) for c in CODES if c in langues()],
               chemin=req.url.path, systemes=SYSTEMES, reglages=REGLAGES)
    rep = HTMLResponse(env.get_template(gabarit).render(**ctx))
    if pre:
        # 24 h (était 1 h : une page de connexion restée ouverte plus d'une heure était refusée « formulaire expiré »)
        rep.set_cookie("ianpf_vpn_pre", pre, secure=True, httponly=True, samesite="strict", path="/", max_age=86400)
    return rep


def redirection(chemin):
    return RedirectResponse(chemin, 303)


async def session_ou_redir(req, etats=("ok",)):
    """(session, None) si le jeton est valable et à la bonne étape ; sinon (None, redirection)."""
    j = jeton(req)
    if not j:
        return None, redirection("/connexion")
    r = await appeler_async("session", {"jeton": j})
    if not r.get("ok"):
        rep = redirection("/connexion?e=session")
        rep.delete_cookie(COOKIE, path="/")
        return None, rep
    if r["etat"] not in etats:
        return None, redirection({"totp": "/2fa", "mdp": "/mot-de-passe"}.get(r["etat"], "/appareils"))
    return r, None

# ------------------------------------------------------------------ application
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def entetes(req: Request, suite):
    rep = await suite(req)
    rep.headers["Content-Security-Policy"] = ("default-src 'none'; img-src 'self' data:; style-src 'self'; "
                                              "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
    rep.headers["X-Content-Type-Options"] = "nosniff"
    rep.headers["Referrer-Policy"] = "same-origin"   # « no-referrer » faisait envoyer « Origin: null » par Chrome
    rep.headers["X-Frame-Options"] = "DENY"
    rep.headers["Strict-Transport-Security"] = "max-age=31536000"
    rep.headers["Cache-Control"] = "no-store"
    rep.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    rep.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return rep


@app.get("/statique/{nom}")
def statique(nom: str):
    """Feuille de style et icônes de l'interface (lecture seule, mêmes fichiers) + portail.css."""
    if not re.fullmatch(r"[a-z0-9_-]+\.(css|svg)", nom):
        return Response(status_code=404)
    for d in (os.path.join(ICI, "statique"), os.path.join(UI, "statique")):
        p = os.path.join(d, nom)
        if os.path.isfile(p):
            return FileResponse(p, headers={"Cache-Control": "max-age=3600"})
    return Response(status_code=404)


@app.get("/")
async def accueil(req: Request):
    return redirection("/appareils" if jeton(req) else "/connexion")


ERREURS_CONNEXION = ("identifiants", "bloque", "occupe", "desactive", "invitation_expiree", "session", "injoignable", "csrf")


@app.get("/connexion", response_class=HTMLResponse)
async def connexion(req: Request):
    e = req.query_params.get("e", "")
    return rendu(req, "connexion.html", erreur=e if e in ERREURS_CONNEXION else "")


@app.post("/connexion")
async def connexion_post(req: Request):
    f = await formulaire(req)
    ip = ip_client(req)
    if not csrf_ok(req, f):
        return redirection("/connexion?e=csrf")
    if bloque(ip):
        return redirection("/connexion?e=bloque")
    r = await appeler_async("connexion", {"utilisateur": f.get("utilisateur", "")[:64], "mdp": f.get("mdp", "")[:256],
                                          "code": f.get("code", "").replace(" ", "")[:16], "ip": ip[:64]}, delai=60)
    if not r.get("ok"):
        if r.get("erreur") in ("identifiants", "bloque"):
            ECHECS[ip].append(time.time())
        e = r.get("erreur", "")
        return redirection("/connexion?e=" + (e if e in ERREURS_CONNEXION else "identifiants"))
    rep = redirection({"totp": "/2fa", "mdp": "/mot-de-passe"}.get(r["etat"], "/appareils"))
    rep.set_cookie(COOKIE, r["jeton"], secure=True, httponly=True, samesite="strict", path="/")
    # cookie de pré-session GARDÉ (24 h au plus) : les autres onglets ouverts sur la connexion restent valables
    return rep


@app.get("/2fa", response_class=HTMLResponse)
async def deuxfa(req: Request):
    s, redir = await session_ou_redir(req, ("totp",))
    if redir:
        return redir
    r = await appeler_async("totp_debut", {"jeton": jeton(req)})
    if not r.get("ok"):
        return redirection("/connexion?e=session")
    qr = base64.b64encode(r["qr"].encode()).decode() if r.get("qr") else ""
    return rendu(req, "deuxfa.html", s, secret=r["secret"], qr=qr, erreur=req.query_params.get("e", "") == "code")


@app.post("/2fa")
async def deuxfa_post(req: Request):
    s, redir = await session_ou_redir(req, ("totp",))
    if redir:
        return redir
    f = await formulaire(req)
    if not csrf_ok(req, f):
        return redirection("/2fa")
    r = await appeler_async("totp_valider", {"jeton": jeton(req), "code": f.get("code", "").replace(" ", "")[:16]})
    if not r.get("ok"):
        # le secret change à chaque affichage : un code faux fait recommencer l'enrôlement
        return redirection("/2fa?e=code")
    return redirection("/mot-de-passe" if r["etat"] == "mdp" else "/appareils")


ERREURS_MDP = ("mdp_court", "mdp_long", "mdp_identifiant", "mdp_faible", "ancien", "mdp_identique", "confirmation", "occupe")


@app.get("/mot-de-passe", response_class=HTMLResponse)
async def mdp(req: Request):
    s, redir = await session_ou_redir(req, ("ok", "mdp"))
    if redir:
        return redir
    e = req.query_params.get("e", "")
    return rendu(req, "mdp.html", s, erreur=e if e in ERREURS_MDP else "", premier=s["etat"] == "mdp",
                 ok=req.query_params.get("ok") == "1")


@app.post("/mot-de-passe")
async def mdp_post(req: Request):
    s, redir = await session_ou_redir(req, ("ok", "mdp"))
    if redir:
        return redir
    f = await formulaire(req)
    if not csrf_ok(req, f):
        return redirection("/mot-de-passe")
    if f.get("nouveau", "") != f.get("confirmation", ""):
        return redirection("/mot-de-passe?e=confirmation")
    r = await appeler_async("changer_mdp", {"jeton": jeton(req), "ancien": f.get("ancien", "")[:256],
                                            "nouveau": f.get("nouveau", "")[:300]}, delai=60)
    if not r.get("ok"):
        e = r.get("erreur", "")
        return redirection("/mot-de-passe?e=" + (e if e in ERREURS_MDP else "occupe"))
    return redirection("/appareils?ok=mdp" if s["etat"] == "mdp" else "/mot-de-passe?ok=1")


ERREURS_APP = ("cle", "cle_deja", "trop_d_appareils", "plus_d_adresse", "deja_retiree", "inconnu", "occupe", "confirmer")


@app.get("/appareils", response_class=HTMLResponse)
async def appareils(req: Request):
    s, redir = await session_ou_redir(req)
    if redir:
        return redir
    r = await appeler_async("appareils", {"jeton": jeton(req)})
    if not r.get("ok"):
        return redirection("/connexion?e=session")
    e, ok = req.query_params.get("e", ""), req.query_params.get("ok", "")
    return rendu(req, "appareils.html", s, appareils=r["appareils"], maxi=r["max"], tunnel_complet=r.get("tunnel_complet"),
                 maintenant=time.time(), erreur=e if e in ERREURS_APP else "", ok=ok if ok in ("supprime", "mdp") else "")


def page_configuration(req, s, r, nom):
    data = base64.b64encode(r["conf"].encode("utf-8")).decode()
    qr = base64.b64encode(r["qr"].encode()).decode() if r.get("qr") else ""
    return rendu(req, "configuration.html", s, conf=r["conf"], data=data, qr=qr, nom=nom,
                 nom_fichier=re.sub(r"[^A-Za-z0-9._-]", "", r.get("nom_fichier", "ianpf.conf"))[:60] or "ianpf.conf",
                 cle_appareil=r.get("cle_appareil", False))


@app.post("/appareils/ajouter")
async def ajouter(req: Request):
    s, redir = await session_ou_redir(req)
    if redir:
        return redir
    f = await formulaire(req)
    if not csrf_ok(req, f):
        return redirection("/appareils")
    pub = f.get("pub", "").strip() if f.get("mode") == "appareil" else ""
    if f.get("mode") == "appareil" and not pub:
        return redirection("/appareils?e=cle")
    r = await appeler_async("ajouter", {"jeton": jeton(req), "nom": f.get("nom", "")[:80], "pub": pub[:64]}, delai=60)
    if not r.get("ok"):
        e = r.get("erreur", "")
        return redirection("/appareils?e=" + (e if e in ERREURS_APP else "occupe"))
    # configuration rendue dans la MÊME réponse : la clé créée par la box n'est montrée qu'ici
    c = await appeler_async("configuration", {"jeton": jeton(req), "id": r["id"]})
    if not c.get("ok"):
        return redirection("/appareils?e=" + (c.get("erreur") if c.get("erreur") in ERREURS_APP else "occupe"))
    return page_configuration(req, s, c, f.get("nom", "")[:80])


@app.post("/appareils/configuration")
async def configuration(req: Request):
    """Formulaire POST (jamais GET : un préchargement du navigateur ne doit pas consommer la clé)."""
    s, redir = await session_ou_redir(req)
    if redir:
        return redir
    f = await formulaire(req)
    if not csrf_ok(req, f):
        return redirection("/appareils")
    c = await appeler_async("configuration", {"jeton": jeton(req), "id": f.get("id", "")[:8]})
    if not c.get("ok"):
        return redirection("/appareils?e=" + (c.get("erreur") if c.get("erreur") in ERREURS_APP else "occupe"))
    return page_configuration(req, s, c, f.get("nom", "")[:80])


@app.post("/appareils/supprimer")
async def supprimer(req: Request):
    s, redir = await session_ou_redir(req)
    if redir:
        return redir
    f = await formulaire(req)
    if not csrf_ok(req, f):
        return redirection("/appareils")
    if f.get("confirmer") != "oui":
        return redirection("/appareils?e=confirmer")
    r = await appeler_async("supprimer", {"jeton": jeton(req), "id": f.get("id", "")[:8]}, delai=60)
    if not r.get("ok"):
        return redirection("/appareils?e=" + (r.get("erreur") if r.get("erreur") in ERREURS_APP else "occupe"))
    return redirection("/appareils?ok=supprime")


@app.get("/guide", response_class=HTMLResponse)
async def guide(req: Request):
    s = None
    if jeton(req):
        r = await appeler_async("session", {"jeton": jeton(req)})
        s = r if r.get("ok") and r.get("etat") == "ok" else None
    return rendu(req, "guide.html", s)


@app.post("/deconnexion")
async def deconnexion(req: Request):
    f = await formulaire(req)
    if csrf_ok(req, f) and jeton(req):
        await appeler_async("deconnexion", {"jeton": jeton(req)})
    rep = redirection("/connexion")
    rep.delete_cookie(COOKIE, path="/")
    return rep


@app.post("/langue")
async def changer_langue(req: Request):
    f = await formulaire(req)
    retour = f.get("retour", "/")
    rep = redirection(retour if re.fullmatch(r"/[a-z0-9/-]{0,40}", retour) else "/")
    if f.get("lang") in langues():
        rep.set_cookie(COOKIE_LANGUE, f["lang"], secure=True, samesite="strict", httponly=True, max_age=31536000, path="/")
    return rep


def certificats():
    """Certificat de la box : transmis par systemd (LoadCredential, lisible par ce service seulement)."""
    d = os.environ.get("CREDENTIALS_DIRECTORY", "")
    if d and os.path.exists(os.path.join(d, "cle.pem")):
        return os.path.join(d, "cle.pem"), os.path.join(d, "cert.pem")
    return "/etc/ianpf/tls-vpn/cle.pem", "/etc/ianpf/tls-vpn/cert.pem"   # paire propre au portail (jamais tls/)


def demarrer():
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        raise SystemExit("portail VPN : refus de tourner en root (utilisateur ianpf-vpnp)")
    for _i in range(30):
        r = appeler("reglages", delai=5)
        if r.get("ok"):
            break
        time.sleep(1)
    else:
        raise SystemExit("portail VPN : service ianpf-vpn injoignable (" + SOCKET + ")")
    if not r.get("actif"):
        print("portail VPN désactivé dans les réglages : arrêt.", flush=True)
        sys.exit(0)
    REGLAGES.update(journal_jours=r.get("journal_jours", 180), langue=r.get("langue", "fr"), banc=r.get("banc", False))
    import uvicorn
    cle, cert = certificats()
    uvicorn.run(app, host=r["ecoute"], port=int(r["port"]), ssl_keyfile=cle, ssl_certfile=cert,
                log_level="warning", server_header=False, proxy_headers=False)


if __name__ == "__main__":
    demarrer()
