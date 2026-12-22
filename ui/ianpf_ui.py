#!/usr/bin/env python3
# IA-N Pare-feu — interface d'administration (HTTPS, double authentification,
# assistant de premier démarrage, 24 langues de l'UE).
# Sécurité : aucun mot de passe par défaut ; mise en service protégée par un code
# d'installation à usage unique ; double authentification obligatoire ; verrouillage
# après échecs ; cookie de session Secure/HttpOnly/SameSite=Strict ; jeton anti-CSRF
# sur chaque formulaire ; en-têtes stricts (CSP sans script ni style en ligne).
# Séparation des privilèges : l'interface tourne sous l'utilisateur « ianpf-ui », sans aucun droit root.
# Tout ce qui exige root (réglages, journal, unités systemd, nftables, sauvegardes, mises à jour, portail,
# assistant IA, compte administrateur) passe par le service d'actions (agent/ianpf_action.py, liste fermée),
# via ianpf_action_client. admin.json, ia.json et le code d'installation ne sont jamais lisibles ici.
# Licence : GPL-3.0-or-later
import asyncio, base64, collections, hashlib, hmac, ipaddress, json, os, re, secrets, struct, subprocess, sys, threading, time
from urllib.parse import parse_qs, quote
sys.path.insert(0, "/opt/ianpf/agent")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "agent"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ianpf_commun as C
import ianpf_action_client as A
from ianpf_action import FOURNISSEURS
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response, FileResponse
from jinja2 import Environment, FileSystemLoader, select_autoescape

ICI = os.path.dirname(os.path.abspath(__file__))
ADMIN = "/etc/ianpf/admin.json"
CODE_INSTALL = "/etc/ianpf/code-installation"
IA_CONF = "/etc/ianpf/ia.json"
IA_PROP = "/var/lib/ianpf/ia/ia-propositions.json"
IA_ETAT = "/var/lib/ianpf/ia/ia-etat.json"
CODES = ["bg", "cs", "da", "de", "el", "en", "es", "et", "fi", "fr", "ga", "hr", "hu", "it",
         "lt", "lv", "mt", "nl", "pl", "pt", "ro", "sk", "sl", "sv"]
SERVICES = [("ianpf-pare-feu", "svc.pare_feu"), ("ianpf-suricata", "svc.ids"), ("ianpf-unbound", "svc.dns"),
            ("ianpf-agent", "svc.agent"), ("crowdsec", "svc.crowdsec"), ("rspamd", "svc.mail_filtre"),
            ("clamav-daemon", "svc.antivirus"), ("postfix", "svc.mail")]
DUREE_SESSION = 8 * 3600
INACTIVITE = 30 * 60

# ------------------------------------------------------------------ langues
_trad = {}


class _ParamManquant(dict):
    def __missing__(self, cle):
        return "?"


def langues():
    """Traductions : ui/langues/<code>.json, complétées par ui/langues/<module>/<code>.json."""
    if not _trad:
        base = os.path.join(ICI, "langues")
        for c in CODES:
            p = os.path.join(base, f"{c}.json")
            if os.path.exists(p):
                _trad[c] = json.load(open(p, encoding="utf-8"))
        for mod in sorted(os.listdir(base)):
            d = os.path.join(base, mod)
            if not os.path.isdir(d):
                continue
            for c in list(_trad):
                p = os.path.join(d, f"{c}.json")
                if os.path.exists(p):
                    for k, v in json.load(open(p, encoding="utf-8")).items():
                        _trad[c].setdefault(k, v)
    return _trad


def langue_de(req):
    l = req.cookies.get("ianpf_l", "")
    if l in langues():
        return l
    l = C.lire_conf().get("LANGUE", "")
    if l in langues():
        return l
    for morceau in req.headers.get("accept-language", "").split(","):
        code = morceau.split(";")[0].strip()[:2].lower()
        if code in langues():
            return code
    return "en" if "en" in langues() else "fr"


def forme_plurielle(lang, n):
    """Indice de la forme à prendre dans « forme1|forme2|… » (règles de pluriel CLDR, nombres entiers).
    L'ordre des formes de chaque langue est documenté dans ui/langues/interface/fr.json (clé _pluriels)."""
    d, c = n % 10, n % 100
    if lang == "fr":
        return 0 if n in (0, 1) else 1
    if lang in ("cs", "sk"):
        return 0 if n == 1 else 1 if 2 <= n <= 4 else 2
    if lang == "pl":
        return 0 if n == 1 else 1 if 2 <= d <= 4 and not 12 <= c <= 14 else 2
    if lang == "hr":
        return 0 if d == 1 and c != 11 else 1 if 2 <= d <= 4 and not 12 <= c <= 14 else 2
    if lang == "sl":
        return 0 if c == 1 else 1 if c == 2 else 2 if c in (3, 4) else 3
    if lang == "lt":
        return 0 if d == 1 and not 11 <= c <= 19 else 1 if d >= 2 and not 11 <= c <= 19 else 2
    if lang == "lv":
        return 0 if d == 0 or 11 <= c <= 19 else 1 if d == 1 and c != 11 else 2
    if lang == "ro":
        return 0 if n == 1 else 1 if n == 0 or 2 <= c <= 19 else 2
    if lang == "ga":
        return 0 if n == 1 else 1 if n == 2 else 2 if 3 <= n <= 6 else 3 if 7 <= n <= 10 else 4
    if lang == "mt":
        return 0 if n == 1 else 1 if n == 2 else 2 if n == 0 or 3 <= c <= 10 else 3 if 11 <= c <= 19 else 4
    return 0 if n == 1 else 1


RE_TYPO = re.compile(r" ([:;!?%»])")
# nombre + unité courte : jamais coupés (« 24 h », « 412,3 Go »)
RE_UNITE = re.compile(r"(\d) (h|min|s|ms|Go|Mo|ko|To|GB|MB|€|ч|óra|val\.|t|u|tim|timer|ώρες|siegħa|godz\.|hod\.)(?=[\s).,;:]|$)")


def typo(texte):
    """Espaces insécables avant « : ; ! ? % » » et après « « » : plus de coupure « 41 / % » ni « bloqué / : »."""
    texte = RE_UNITE.sub(lambda m: m.group(1) + "\u00a0" + m.group(2), texte)
    return RE_TYPO.sub(lambda m: "\u00a0" + m.group(1), texte).replace("\u00ab ", "\u00ab\u00a0")


def traducteur(lang):
    t, en, fr = langues().get(lang, {}), langues().get("en", {}), langues().get("fr", {})

    def _(cle, **p):
        modele = t.get(cle) or en.get(cle) or fr.get(cle) or cle
        if "|" in modele:   # pluriel : une forme par catégorie de la langue (voir forme_plurielle)
            formes = modele.split("|")
            try:
                n = abs(int(str(p.get("n", p.get("jours", 2))).replace(" ", "").replace(" ", "")))
            except ValueError:
                n = 2
            src = lang if cle in t else ("en" if cle in en else "fr")
            modele = formes[min(forme_plurielle(src, n), len(formes) - 1)]
        try:
            # P14B-GARDE-IDS : paramètre absent d'un ancien évènement (« {paquets} ») -> « ? », jamais le gabarit brut
            return typo(modele.format_map(_ParamManquant(p)))
        except (KeyError, IndexError, ValueError):
            return typo(modele)
    _.lang = lang
    return _


# ---------- dates selon la langue (un seul format partout : jour, mois, année, heure sur 24 h)
FORMATS_DATE = {"de": "%d.%m.%Y", "da": "%d.%m.%Y", "et": "%d.%m.%Y", "fi": "%d.%m.%Y", "pl": "%d.%m.%Y",
                "ro": "%d.%m.%Y", "bg": "%d.%m.%Y", "lv": "%d.%m.%Y", "cs": "%d.%m.%Y", "sk": "%d.%m.%Y",
                "sl": "%d.%m.%Y", "hr": "%d.%m.%Y.", "hu": "%Y.%m.%d.", "lt": "%Y-%m-%d", "sv": "%Y-%m-%d",
                "nl": "%d-%m-%Y"}
FORMATS_COURT = {"de": "%d.%m.", "da": "%d.%m.", "et": "%d.%m", "fi": "%d.%m.", "pl": "%d.%m", "ro": "%d.%m",
                 "bg": "%d.%m", "lv": "%d.%m.", "cs": "%d.%m.", "sk": "%d.%m.", "sl": "%d.%m.", "hr": "%d.%m.",
                 "hu": "%m.%d.", "lt": "%m-%d", "sv": "%d/%m", "nl": "%d-%m"}
RE_DATE_ISO = re.compile(r"(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2}))?)?")


def date_locale(lang, v, heure=True, court=False):
    """Date au format de la langue. v : horodatage (secondes) ou texte ISO « AAAA-MM-JJ[ HH:MM[:SS]] »."""
    if v in (None, ""):
        return ""
    try:
        if isinstance(v, (int, float)):
            t = time.localtime(v)
            avec_heure = heure
        else:
            m = RE_DATE_ISO.match(str(v).strip())
            if not m:
                return str(v)
            y, mo, d, h, mi = (int(x) if x else 0 for x in m.groups()[:5])
            t = time.struct_time((y, mo, d, h, mi, 0, 0, 1, -1))
            avec_heure = heure and m.group(4) is not None
    except (ValueError, OverflowError, OSError):
        return str(v)
    fmt = (FORMATS_COURT.get(lang, "%d/%m") if court else FORMATS_DATE.get(lang, "%d/%m/%Y"))
    return time.strftime(fmt + (" %H:%M" if avec_heure else ""), t)


# ---------- nombres selon la langue (séparateurs décimal et de milliers)
SEP = {"en": (".", ","), "ga": (".", ","), "mt": (".", ","),
       "de": (",", "."), "da": (",", "."), "nl": (",", "."), "it": (",", "."), "es": (",", "."), "el": (",", "."),
       "ro": (",", "."), "hr": (",", "."), "sl": (",", ".")}


def nombre(lang, v, decimales=0):
    try:
        v = float(v)
    except (TypeError, ValueError):
        return "?"
    dec, mil = SEP.get(lang, (",", " "))
    entier, _p, frac = f"{v:,.{decimales}f}".partition(".")
    entier = entier.replace(",", mil)
    return entier + (dec + frac if decimales else "")


env = Environment(loader=FileSystemLoader(os.path.join(ICI, "gabarits")), autoescape=select_autoescape(["html"]))


def _filtre_nombre(ctx, v, decimales=0):
    return nombre(ctx.get("lang", "fr"), v, decimales)


def _filtre_majuscule(v):
    v = str(v)
    return v[:1].upper() + v[1:]


RE_PHRASE = re.compile(r"(?<=[.!?])\s+(?=[^\s])")


def _filtre_chapeau(v):
    """Première phrase (chapeau d'une ligne) et le reste (info-bulle « ? »)."""
    morceaux = RE_PHRASE.split(str(v), maxsplit=1)
    return (morceaux[0], morceaux[1] if len(morceaux) > 1 else "")


from jinja2 import pass_context
env.filters["nombre"] = pass_context(_filtre_nombre)
env.filters["majuscule"] = _filtre_majuscule
env.filters["chapeau"] = _filtre_chapeau
# mode simple : retire d'une phrase les parenthèses purement techniques (« (SPF, DKIM, DMARC) », « (WireGuard,
# UDP 51820) ») ; identiques dans les 24 langues, elles restent affichées en mode avancé
RE_JARGON_PAR = re.compile(r"\s*\([^()]*\b(?:UDP|TCP)\b[^()]*\)|\s*\((?:(?:SPF|DKIM|DMARC|WireGuard|IPsec|UDP|TCP|DNS|DHCP|VLAN|IPv4|IPv6|nftables|RPZ)"
                           r"(?: \d{1,5})?(?:,\s*)?)+\)")
# mode simple : retire la dernière parenthèse d'une aide (« (séparées par des espaces) » quand on coche au lieu de taper)
env.filters["sans_derniere_parenthese"] = lambda v: re.sub(r"\s*\([^()]*\)(?=[^()]*$)", "", str(v))
env.filters["sans_jargon"] = pass_context(lambda ctx, v: v if ctx.get("mode") == "avance" else RE_JARGON_PAR.sub("", str(v)))
env.filters["date"] = pass_context(lambda ctx, v, heure=True: date_locale(ctx.get("lang", "fr"), v, heure))


def taille_locale(lang, octets, decimales=1):
    """Volume lisible dans la langue : « 12,4 Mo » (fr), « 12.4 MB » (en), « 12,4 МБ » (bg)…
    Unités en base 1024, symboles traduits (clés unite.* de ui/langues/unites/<code>.json)."""
    try:
        v = float(octets or 0)
    except (TypeError, ValueError):
        return "?"
    _t = traducteur(lang)
    for cle in ("o", "ko", "mo", "go"):
        if abs(v) < 1024:
            break
        v /= 1024
    else:
        cle = "to"
    return nombre(lang, v, 0 if cle == "o" else decimales) + " " + _t("unite." + cle)


env.filters["taille"] = pass_context(lambda ctx, v, decimales=1: taille_locale(ctx.get("lang", "fr"), v, decimales))

# ------------------------------------------------------------------ comptes, TOTP
def hacher(mdp, sel=None):
    sel = sel or secrets.token_bytes(16)
    return sel.hex() + "$" + hashlib.scrypt(mdp.encode(), salt=sel, n=2 ** 15, r=8, p=1, maxmem=2 ** 26).hex()


def verifier(mdp, h):
    try:
        sel, val = h.split("$")
    except ValueError:
        return False
    calc = hashlib.scrypt(mdp.encode(), salt=bytes.fromhex(sel), n=2 ** 15, r=8, p=1, maxmem=2 ** 26).hex()
    return hmac.compare_digest(calc, val)


def totp(secret_b32, pas):
    cle = base64.b32decode(secret_b32)
    h = hmac.new(cle, struct.pack(">Q", pas), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"


def totp_valide(secret, code, dernier=-1):
    """Renvoie le pas accepté (±30 s), ou None. Un code déjà utilisé est refusé."""
    if not isinstance(code, str) or not re.fullmatch(r"[0-9]{6}", code, re.ASCII):
        return None
    maintenant = int(time.time() // 30)
    for d in (0, -1, 1):
        p = maintenant + d
        if p > dernier and hmac.compare_digest(totp(secret, p).encode(), code.encode()):
            return p
    return None


def admin_existe():
    """admin.json est root seul (0600) : l'interface ne voit que son existence.
    La vérification du mot de passe et du 2e facteur se fait dans le service d'actions."""
    return os.path.exists(ADMIN)


def qr_svg(texte):
    # le secret passe par l'entrée standard, jamais en argument (lisible dans /proc/*/cmdline)
    r = subprocess.run(["qrencode", "-t", "SVG", "-m", "2", "-s", "6", "-o", "-"], input=texte, capture_output=True, text=True,
                       timeout=15)
    svg = r.stdout
    return svg[svg.find("<svg"):] if "<svg" in svg else ""

# ------------------------------------------------------------------ sessions, anti-force brute
SESSIONS = {}
VERROU_CONNEXION = threading.Lock()
ECHECS = collections.defaultdict(collections.deque)
ECHECS_GLOBAL = collections.deque()
ASSISTANT = {}  # jeton -> état de l'assistant (code vérifié, secret TOTP provisoire, mot de passe)
ASSISTANT_MAX, ASSISTANT_VIE = 20, 1800
CALCUL = None                        # sémaphore créé dans la boucle (2 calculs scrypt à la fois au plus)


def _calcul():
    global CALCUL
    if CALCUL is None:
        CALCUL = asyncio.Semaphore(2)
    return CALCUL


def ip_client(req):
    return req.client.host if req.client else "?"


def inter_sites(req):
    """Vrai pour un envoi de formulaire venu d'un AUTRE site : connexion et assistant ne comptent pas
    l'essai (une page piégée ne peut pas bloquer l'administrateur). Sec-Fetch-Site si le navigateur l'envoie,
    sinon Origin (absent ou « null » : accepté, comme csrf_ok)."""
    sfs = req.headers.get("sec-fetch-site", "")
    if sfs and sfs not in ("same-origin", "none"):
        return True
    o = req.headers.get("origin")
    return bool(o and o != "null" and o.split("://", 1)[-1] != req.headers.get("host", ""))


MDP_MAX = 1024   # longueur maximale d'un mot de passe : la même à la mise en service et à la connexion


def bloque(ip):
    now = time.time()
    for q in (ECHECS[ip], ECHECS_GLOBAL):
        while q and q[0] < now - 900:
            q.popleft()
    if len(ECHECS[ip]) >= 5:
        return int((ECHECS[ip][0] + 900 - now) // 60) + 1
    return 0   # pas de blocage global : un poste infecté ne doit pas pouvoir bloquer l'administrateur


def reserver(ip):
    """Compte la tentative AVANT de la vérifier (pas d'await entre le test et l'ajout) :
    des requêtes envoyées en parallèle ne peuvent pas dépasser 5 essais par adresse."""
    if bloque(ip):
        return False
    if len(ECHECS) > 5000:   # mémoire bornée : on oublie les adresses sans essai récent
        for k in [k for k, q in ECHECS.items() if not q][:2500]:
            ECHECS.pop(k, None)
    ECHECS[ip].append(time.time()); ECHECS_GLOBAL.append(time.time())
    return True


def reussite(ip):
    ECHECS.pop(ip, None)


def journaliser(gravite, type_, machine, cle, auteur="interface", **params):
    """Ligne du journal par le service d'actions, sans bloquer la boucle d'événements (appel en arrière-plan)."""
    try:
        boucle = asyncio.get_running_loop()
    except RuntimeError:
        A.evenement(gravite, type_, machine, cle, auteur, **params); return
    boucle.run_in_executor(None, lambda: A.evenement(gravite, type_, machine, cle, auteur, **params))


def echec(ip, quoi, deja_compte=False):
    if not deja_compte:
        ECHECS[ip].append(time.time()); ECHECS_GLOBAL.append(time.time())
    journaliser("important", "admin", ip, "msg.echec_installation" if quoi == "installation" else "msg.echec_connexion", auteur="interface")


def session(req):
    s = SESSIONS.get(req.cookies.get("ianpf_s", ""))
    now = time.time()
    if not s or now > s["exp"] or now - s["vu"] > INACTIVITE:
        return None
    # 16/12/2026 : une page qui se recharge seule (« ?auto=1 » : suivi d'abonnement, installation
    # de l'IA locale) n'est pas une activité : l'inactivité n'est plus repoussée sans personne devant l'écran
    if not (req.method == "GET" and req.query_params.get("auto") == "1"):
        s["vu"] = now
    # PF-B3 (revue du 17/12, restauration) : un formulaire mis de côté (code de récupération compris) ne survit pas à
    # sa durée de reprise, ni à l'affichage d'une autre page que la saisie du code
    a = s.get("attente")
    if a and (now - a.get("t", 0) > ATTENTE_VIE
              or (req.method == "GET" and req.url.path != "/confirmer" and not req.url.path.startswith("/statique")
                  and req.query_params.get("auto") != "1")):
        s.pop("attente", None)
    return s


def nouvelle_session(rep):
    jeton = secrets.token_urlsafe(32)
    now = time.time()
    for j in [j for j, v in SESSIONS.items() if v["exp"] < now or now - v["vu"] > INACTIVITE]:
        SESSIONS.pop(j, None)
    SESSIONS[jeton] = {"exp": time.time() + DUREE_SESSION, "vu": time.time(), "csrf": secrets.token_urlsafe(24)}
    rep.set_cookie("ianpf_s", jeton, httponly=True, secure=True, samesite="strict", path="/")
    return rep


# 128 Kio : un formulaire légitime peut dépasser 20 ko une fois encodé (import CSV de 18 000 caractères = ~26 ko,
# listes QoS jusqu'à 40 000 caractères ; « ; », « : », retours à la ligne triplent en %3B, %3A, %0A). Au-delà de
# l'ancienne limite de 20 ko, le formulaire était lu VIDE et refusé comme « page ouverte trop longtemps ».
TAILLE_FORMULAIRE = 128 * 1024


class Formulaire(dict):
    """Champs d'un formulaire : f[k] = première valeur (comme avant) ; f.getlist(k) = TOUTES les valeurs (cases à
    cocher de même nom : postes, jours…). Un dict simple tronquait ces listes à la première case."""

    def __init__(self, champs=(), listes=None):
        super().__init__(champs)
        self.listes = {k: list(v) for k, v in (listes or {}).items()}

    def getlist(self, k):
        return list(self.listes.get(k, [self[k]] if k in self else []))


async def formulaire(req):
    """Lit un formulaire (application/x-www-form-urlencoded), sans jamais charger plus de 128 Kio en mémoire."""
    try:
        if int(req.headers.get("content-length", "0")) > TAILLE_FORMULAIRE:
            return {}
    except ValueError:
        return {}
    corps = b""
    async for morceau in req.stream():
        corps += morceau
        if len(corps) > TAILLE_FORMULAIRE:
            return {}
    if len(ECHECS_GLOBAL) >= 30:
        await asyncio.sleep(2)   # ralentissement global sous attaque, sans bloquer personne
    brut = parse_qs(corps.decode("utf-8", "replace"))
    f = Formulaire({k: v[0] for k, v in brut.items()}, {k: v[:512] for k, v in brut.items() if len(v) > 1})
    if f.get("reprise") == "1":   # retour de la page /confirmer : on rejoue la demande mise de côté
        return reprendre(req, f)
    return f


def csrf_ok(req, f, s):
    o = req.headers.get("origin")
    # « null » = origine masquée par le navigateur (anciennes pages, politique de référent) : on s'en remet au
    # jeton secret de la session (cookie SameSite=Strict, jamais envoyé depuis un autre site)
    if o and o != "null" and o.split("://", 1)[-1] != req.headers.get("host", ""):
        return False
    return s is not None and hmac.compare_digest(f.get("csrf", ""), s["csrf"])

# ------------------------------------------------------------------ reconfirmation par code (« mode sudo »)
# Les actions sensibles sont refusées par le service root ({"erreur": "elevation_requise"}) tant que la
# session n'a pas été confirmée par un code à 6 chiffres (vérifié côté root, valable 10 min). Ici :
#   1. la route appelle action_sensible() ; sur « elevation_requise », la demande (champs du formulaire,
#      sans le jeton anti-CSRF) est mise de côté dans la session, en mémoire, 5 min au plus ;
#   2. /confirmer affiche « tapez le code » ; ce formulaire (jeton anti-CSRF de la session) est envoyé à
#      l'adresse d'origine avec reprise=1 et le code ;
#   3. formulaire() rend la demande mise de côté, action_sensible() demande l'élévation (action « elever »)
#      puis rejoue l'action. Un seul code, une seule fois : l'administrateur ne retape rien d'autre.
ATTENTE_VIE = 300
ERREURS_ELEVATION = {"code": "elev.faux", "code_utilise": "elev.utilise", "elevation_bloquee": "elev.bloque"}
# jusqu'à 5 segments : /vpn/utilisateur/<id>/appareil/ajouter (4 au plus avant : code demandé, rejeu impossible)
# un point est permis DANS un segment (compte VPN « jean.dupont »), jamais en tête (ni « . » ni « .. »)
RE_CHEMIN_ACTION = re.compile(r"/[a-z0-9_-][a-z0-9_.-]{0,39}(/[a-z0-9_-][a-z0-9_.-]{0,39}){0,4}")


class ElevationRequise(Exception):
    """Levée par action_sensible : la réponse devient une redirection vers /confirmer."""


def jeton_session(req):
    return req.cookies.get("ianpf_s", "")


def reprendre(req, f):
    s = session(req)
    # 15/12/2026 : jeton vérifié AVANT de consommer la demande ; reprise invalide (demande absente,
    # périmée, autre adresse : double clic sur « Valider », page laissée ouverte) = formulaire SANS jeton, donc
    # REFUSÉ par csrf_ok. Avant, le jeton était rendu seul et /reglages lisait les champs absents comme « non » :
    # isolement automatique, zones strictes et courriel d'alerte coupés sans l'avoir voulu.
    if not s or not hmac.compare_digest(str(f.get("csrf", "")), s["csrf"]):
        return Formulaire({}, {})
    a = s.pop("attente", None)
    if not a or a.get("chemin") != req.url.path or time.time() - a.get("t", 0) > ATTENTE_VIE:
        return Formulaire({}, {})
    return Formulaire({**a["f"], "csrf": f.get("csrf", ""), "code_elevation": str(f.get("code_elevation", ""))[:32]},
                      a.get("l"))


def mettre_de_cote(req, s, f, erreur=""):
    s["attente"] = {"chemin": req.url.path, "t": time.time(), "erreur": erreur,
                    "f": {k: v for k, v in f.items() if k not in ("csrf", "code_elevation", "reprise")},
                    "l": dict(getattr(f, "listes", {}))}   # valeurs multiples (cases à cocher), rejouées aussi


def action_sensible_sync(req, s, f, nom, p=None, delai=30):
    """Action sensible (liste SENSIBLES du service root). Lève ElevationRequise si un code est nécessaire."""
    jet = jeton_session(req)
    code = str(f.get("code_elevation", "")).strip()
    forcer = f.get("forcer") == "oui"
    if forcer and not code:   # D6 : « Agir quand même » sur une machine protégée = code frais, tapé pour CETTE action
        mettre_de_cote(req, s, f)
        raise ElevationRequise()
    if code:
        r = A.appeler("elever", {"session": jet, "code": code[:32], "ip": ip_client(req)}, delai=15)
        if not r.get("ok"):
            mettre_de_cote(req, s, f, r.get("erreur", "code"))
            raise ElevationRequise()
    r = A.appeler(nom, {**(p or {}), **({"forcer": True} if forcer else {}), "session": jet}, delai=delai)
    if r.get("erreur") == "elevation_requise":   # D6 : même session déjà élevée, le service root décide (code frais)
        mettre_de_cote(req, s, f)
        raise ElevationRequise()
    if r.get("erreur") == "cible_protegee" and not forcer:
        noter_protegee(req, s, f)
    return r


def noter_protegee(req, s, f):
    """D6 : machine protégée (administration, serveur…) : la page suivante l'affiche et propose « Agir quand même »
    (même demande + forcer=oui, code exigé). En mémoire de session, 5 min au plus."""
    if s is not None and RE_CHEMIN_ACTION.fullmatch(req.url.path):
        s["protegee"] = {"chemin": req.url.path, "t": time.time(),
                         "cible": str(f.get("ip") or f.get("cible") or "")[:64],
                         "f": {k: str(v)[:256] for k, v in list(f.items())[:40]
                               if k not in ("csrf", "code_elevation", "reprise", "forcer") and re.fullmatch(r"[a-z_]{1,40}", k)}}


async def action_sensible(req, s, f, nom, p=None, delai=30):
    return await asyncio.to_thread(action_sensible_sync, req, s, f, nom, p, delai)

# ------------------------------------------------------------------ application
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def entetes(req: Request, suite):
    rep = await suite(req)
    rep.headers["Content-Security-Policy"] = ("default-src 'self'; img-src 'self' data:; style-src 'self'; "
                                              "script-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
    rep.headers["X-Content-Type-Options"] = "nosniff"
    # « same-origin » : aucun référent vers l'extérieur, et le navigateur envoie la vraie origine sur nos propres
    # formulaires (avec « no-referrer », Chrome envoie « Origin: null » et tous les envois étaient refusés)
    rep.headers["Referrer-Policy"] = "same-origin"
    rep.headers["X-Frame-Options"] = "DENY"
    rep.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    rep.headers["Strict-Transport-Security"] = "max-age=31536000"
    rep.headers["Cache-Control"] = "no-store"
    rep.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return rep


MENU_MODULES = []   # (chemin, clé de traduction, avancé ?) ajoutés par les modules
# Menu : (chemin, clé de traduction, avancé ?). Une entrée « avancée » n'apparaît qu'en mode avancé ;
# la page reste joignable par son adresse dans les deux modes (affichage, pas sécurité).
MENU_DEBUT = [("/", "nav.tableau", False), ("/alertes", "nav.alertes", True), ("/reglages", "nav.reglages", True),
              ("/ia", "nav.ia", True)]
MENU_FIN = [("/guide", "nav.guide", True)]
MODES = ("simple", "avance")


def entree_menu(t):
    """Un module déclare MENU = [("/chemin", "cle")] ou [("/chemin", "cle", "avance")] (True accepté)."""
    return (t[0], t[1], len(t) > 2 and t[2] in (True, "avance"))


def mode_de(req):
    m = req.cookies.get("ianpf_m", "")
    return m if m in MODES else "simple"


# Thème d'affichage : « auto » suit le système (prefers-color-scheme), sinon clair ou sombre forcé.
# Simple préférence d'affichage (cookie), comme le mode simple / avancé.
THEMES = ("auto", "clair", "sombre")


def theme_de(req):
    t = req.cookies.get("ianpf_t", "")
    return t if t in THEMES else "auto"


# Menu latéral : groupes et icônes (sprite statique/icones.svg). Un chemin inconnu (nouveau module)
# tombe dans « Système » avec une icône neutre ; l'ordre suit ORDRE_MENU puis l'ordre de déclaration.
GROUPES_MENU = [("surveillance", ("/", "/recit", "/alertes")),
                ("protection", ("/reglages", "/sauvegardes", "/regles", "/objets", "/nat", "/web", "/pays", "/courrier", "/ia")),
                ("reseau", ("/appareils", "/interfaces", "/adresses", "/postes", "/qos", "/vpn")),
                ("systeme", ("/systeme", "/mises-a-jour", "/portail", "/transparence", "/politique-securite", "/a-propos", "/guide"))]
ICONES_MENU = {"/": "tableau", "/recit": "historique", "/alertes": "alerte", "/reglages": "reglages",
               "/sauvegardes": "sauvegarde", "/ia": "assistant", "/appareils": "reseau", "/postes": "ecran", "/vpn": "cadenas",
               "/regles": "bouclier-ok", "/objets": "points", "/nat": "fleche-droite", "/web": "filtre",
               "/adresses": "reseau", "/qos": "reseau", "/interfaces": "reseau",
               "/pays": "globe", "/courrier": "bouclier-alerte", "/systeme": "reglages",
               "/mises-a-jour": "maj", "/portail": "nuage", "/transparence": "envoi", "/politique-securite": "document",
               "/a-propos": "info", "/guide": "livre"}
# libellés courts dans le menu latéral (le titre complet reste en info-bulle et sur la page)
LIBELLES_COURTS = {"/politique-securite": "nav.court.securite", "/guide": "nav.court.guide"}


def menu_groupe(menu):
    """[(clé du groupe, [(chemin, clé, icône), ...]), ...] sans groupe vide."""
    connus = {ch: (g, i) for g, chemins in GROUPES_MENU for i, ch in enumerate(chemins)}
    out = []
    for g, _chemins in GROUPES_MENU:
        entrees = sorted((e for e in menu if connus.get(e[0], ("systeme", 99))[0] == g),
                         key=lambda e: connus.get(e[0], ("systeme", 99))[1])
        if entrees:
            out.append((g, [(e[0], LIBELLES_COURTS.get(e[0], e[1]), ICONES_MENU.get(e[0], "point"), e[1]) for e in entrees]))
    return out


def page_active(chemin, lien):
    return chemin == lien or (lien != "/" and chemin.startswith(lien + "/"))


# ---------- état global (pastille de l'en-tête et tableau de bord)
TYPES_HORS_COMPTE = ("demarrage", "liberation", "admin", "inventaire-conseil", "inventaire-etat", "objets", "mot-de-passe-verif")
_CACHE = {}


def services_etat():
    """État des protections (systemctl is-active, lecture seule), gardé 30 s : 8 sous-processus par page sinon."""
    c = _CACHE.get("services")
    if c and time.time() - c[0] < 30:
        return c[1]
    v = [(nom, cle, actif(nom)) for nom, cle in SERVICES]
    _CACHE["services"] = (time.time(), v)
    return v


def etats_retablis():
    """P31-ENTETE (16/12) : alertes d'ÉTAT dont l'état courant est POSITIVEMENT rétabli (fichier d'état qui dit « ok ») :
    elles restent dans le journal mais ne colorent plus l'en-tête. Au démarrage du pont, listes des menaces pas encore
    téléchargées et NTP pas encore joint donnaient « Attention » pendant 24 h alors que tout était revenu en 2 minutes.
    État absent ou illisible : rien n'est retiré (jamais de vert par défaut)."""
    r = set()
    try:
        if lire_var("dns-menaces").get("etat") == "ok":
            r.add("msg.dns_menaces_inactif")
        g = lire_var("resilience-garde").get("dernier")
        if isinstance(g, dict) and g.get("horloge") == "ok":
            r.add("msg.horloge_non_synchronisee")
    except Exception:
        return set()
    return r


def synthese(evts=None, etat=None):
    """Couleur globale (vert / orange / rouge) et ses éléments, sur les dernières 24 heures."""
    etat = etat if etat is not None else A.charger_etat()
    evts = evts if evts is not None else A.lire_evenements(3000, time.time() - 86400)
    jour = [e for e in evts if e.get("ts", 0) > time.time() - 86400 and e.get("type") not in TYPES_HORS_COMPTE]
    rouges = [e for e in jour if e.get("cle") in ("msg.isolee", "msg.banni")]
    retablis = etats_retablis()
    oranges = [e for e in jour if e.get("gravite") in ("critique", "important") and e not in rouges
               and e.get("cle") not in retablis]
    panne = [cle for nom, cle, ok in services_etat() if not ok]
    # 09/12/2026 : une protection en panne (règles refusées, service en boucle, agent arrêté…) = feu ROUGE
    if etat["isolees"] or rouges or pannes_protection():
        couleur = "rouge"
    elif oranges or panne:
        couleur = "orange"
    else:
        couleur = "vert"
    return {"couleur": couleur, "jour": jour, "rouges": rouges, "oranges": oranges, "panne": panne, "etat": etat}


def couleur_globale():
    """(couleur, nombre de machines isolées), gardé 15 s."""
    c = _CACHE.get("couleur")
    if c and time.time() - c[0] < 15:
        return c[1]
    try:
        sy = synthese()
        v = (sy["couleur"], len(sy["etat"]["isolees"]))
    except Exception:
        v = ("orange", 0)
    _CACHE["couleur"] = (time.time(), v)
    return v


# ------------------------------------------------------------------ « Protection en panne »
# Quatre sources écrites par agent/ianpf_resilience.py (aucune donnée personnelle) : disque.json, agent-battement.json,
# suricata-compteurs.json (0644, lisibles ici), resilience-garde.json (0600 : par le service root, liste LECTURES).
VAR_IANPF = os.environ.get("IANPF_VAR", "/var/lib/ianpf")
BATTEMENT_MAX_S = 240


def lire_var(nom):
    """{} si absent ou illisible : par le service root (liste fermée LECTURES), sinon en lecture directe (fichier 0644)."""
    t, v = A.lire_texte(nom), None
    if t is not None:
        try:
            v = json.loads(t)
        except ValueError:
            v = None
    else:
        try:
            with open(os.path.join(VAR_IANPF, nom + ".json"), encoding="utf-8") as f:
                v = json.load(f)
        except (OSError, ValueError):
            v = None
    return v if isinstance(v, dict) else {}


def _nb(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def pannes_protection():
    """[(clé, paramètres)] des pannes graves de la protection, gardé 30 s. Fichier absent = rien à signaler."""
    c = _CACHE.get("pannes")
    if c and time.time() - c[0] < 30:
        return c[1]
    v, t = [], time.time()
    try:
        d = lire_var("disque")
        if _nb(d.get("niveau")) and d["niveau"] >= 90:
            v.append(("pp.disque", {"pct": round(d.get("pct", d["niveau"])) if _nb(d.get("pct")) else d["niveau"]}))
        b = lire_var("agent-battement")
        if b and (not _nb(b.get("ts")) or t - b["ts"] > BATTEMENT_MAX_S
                  or any(x is False for x in (b.get("capteurs") or {}).values() if isinstance(b.get("capteurs"), dict))):
            v.append(("pp.agent", {}))
        sc = lire_var("suricata-compteurs")
        if _nb(sc.get("dernier_depassement")) and 0 < t - sc["dernier_depassement"] < 3600:
            v.append(("pp.inspection", {}))
        g = lire_var("resilience-garde").get("dernier") or {}
        if isinstance(g, dict):
            # 09/12/2026 : jeu refusé par nftables = anciennes règles gardées, montré en rouge (jamais en silence)
            if g.get("regles") == "refusees":
                v.append(("pp.regles_refusees", {}))
            elif g.get("regles") not in (None, "", "ok"):
                v.append(("pp.regles", {}))
            s_ = str(g.get("services") or "")
            if s_.startswith("en boucle : "):
                v.append(("pp.services", {"services": s_[len("en boucle : "):][:150]}))
            if g.get("horloge") not in (None, "", "ok"):
                v.append(("pp.horloge", {}))
        # antivirus du courrier choisi mais inactif (ianpf_antivirus_garde) = ROUGE tant que la panne dure ;
        # disparaît dès que clamd répond ; antivirus non choisi : jamais de panne (la page dit « antivirus non activé »)
        av = lire_var("antivirus-garde")
        if isinstance(av, dict) and av.get("etat") == "panne":
            v.append(("pp.antivirus", {"cause": str(av.get("cause", ""))[:20], "n": str(av.get("non_analyses", 0))[:12]}))
        # LISTES-RÉFÉRENCE (10/12/2026) : zone des menaces sans AUCUN domaine (zone refusée, aucune zone valide de
        # secours) = ROUGE tant que dure l'état (bin/ianpf-dns-menaces-etat)
        dm = lire_var("dns-menaces")
        # PREMIERE-LISTES (19/12/2026) : « attente » (premier téléchargement des listes, 2 h au plus) = pas de rouge ;
        # au-delà de son échéance « jusqu » (téléchargement jamais terminé) : rouge, comme « inactif »
        if isinstance(dm, dict) and (dm.get("etat") == "inactif" or (dm.get("etat") == "attente" and isinstance(dm.get("jusqu"), (int, float))
                                                                     and time.time() > dm["jusqu"])):
            v.append(("pp.dns_menaces", {}))
        # GARDE-TOUTES-UNITÉS point 3 : files d'inspection sans lecteur depuis plus de 3 minutes (bin/ianpf-inspection-garde)
        # = ROUGE tant que dure l'état ; le trafic de ces files passe sans analyse
        fi = lire_var("inspection-files")
        if isinstance(fi, dict) and fi.get("etat") == "incomplete" and _nb(fi.get("ts")) and t - fi["ts"] < 600:
            # P14B-GARDE-IDS : ce qui est RÉELLEMENT analysé (compteurs de Suricata) ; jamais « partiel » quand c'est nul
            v.append(("pp.inspection_files", {"lues": str(fi.get("lues", "?"))[:4], "attendues": str(fi.get("attendues", "?"))[:4],
                                              "paquets": str(fi.get("paquets", "?"))[:12], "dernier": str(fi.get("dernier", "?"))[:5]}))
        # GEL-SURICATA (10/12/2026) : Suricata figé, relance échouée (agent/ianpf_inspection_gel.py) = ROUGE tant que dure
        # l'état : « suspendue » (défaut : trafic non inspecté) ou « coupee » (inspection stricte : trafic coupé)
        ge = lire_var("inspection-gel")
        if isinstance(ge, dict) and ge.get("etat") in ("suspendue", "coupee"):
            v.append(("pp.inspection_gel" if ge["etat"] == "suspendue" else "pp.inspection_gel_coupee", {}))
        # alerte « détection d'intrusion inactive » (ianpf_suricata_garde) de moins d'une heure = ROUGE
        # DEMARRAGE-DETECTION (0.4.1, 21/12/2026) : ... SAUF si la garde a constaté APRÈS elle la détection « active »
        # (detection-etat.json, bin/ianpf-inspection-garde) : panne finie, le rouge disparaît. Sans constat postérieur
        # (garde arrêtée, fichier absent, détection toujours inactive ou en cours de démarrage) : rouge, comme avant.
        de = lire_var("detection-etat")
        for e in reversed(A.lire_evenements(300, t - 3600)):
            if isinstance(e, dict) and e.get("cle") == "msg.inspection_detection_inactive":
                if de.get("etat") == "active" and _nb(de.get("ts")) and _nb(e.get("ts")) and de["ts"] > e["ts"]:
                    break
                pr = e.get("params") if isinstance(e.get("params"), dict) else {}
                v.append(("pp.detection", {"cause": str(pr.get("cause", "") or de.get("cause", ""))[:60]}))
                break
    except Exception:
        pass
    _CACHE["pannes"] = (t, v)
    return v


def demarrages_protection():
    """DEMARRAGE-DETECTION (0.4.1, 21/12/2026) : protections en cours de démarrage (ni panne ni rouge) : clés à afficher.
    Détection d'intrusion « demarrage » écrite par la garde depuis moins de 5 minutes (Suricata charge ses règles)."""
    try:
        de = lire_var("detection-etat")
        if de.get("etat") == "demarrage" and _nb(de.get("ts")) and 0 <= time.time() - de["ts"] < 300:
            return ["pd.detection"]
    except Exception:
        pass
    return []


def etat_illisible(evts):
    """Vrai si le dernier évènement sur l'état de la box dit « illisible » (ni restauré ni réinitialisé depuis)."""
    for e in reversed(evts):
        k = e.get("cle", "") if isinstance(e, dict) else ""
        if k in ("msg.etat_illisible", "msg.etat_restaure", "msg.etat_reinitialise"):
            return k == "msg.etat_illisible"
    return False


def nom_box():
    try:
        import socket
        return socket.gethostname()[:63]
    except OSError:
        return ""


def rendu(req, gabarit, s=None, **ctx):
    lang = langue_de(req)
    mode = mode_de(req)
    if s is None and gabarit not in ("connexion.html", "installation.html") and admin_existe():
        s = session(req)   # page publique (politique de sécurité) vue par l'administrateur connecté : même cadre
    menu = [e for e in MENU_DEBUT + MENU_MODULES + MENU_FIN if mode == "avance" or not e[2]]
    pr = s.pop("protegee", None) if s else None   # D6 : affichée une fois, sur la page qui suit le refus
    if pr and time.time() - pr.get("t", 0) <= ATTENTE_VIE and "protegee" not in ctx:
        ctx["protegee"] = pr
    if s and "pannes" not in ctx:
        _t = traducteur(lang)   # paramètres codés (causes de détection inactive) traduits dans la langue de la page
        ctx["pannes"] = [(k, params_lisibles(k, p, _t)) for k, p in pannes_protection()]
    if s and "demarrages" not in ctx:
        ctx["demarrages"] = [k for k in demarrages_protection() if not any(p[0] == "pp.detection" for p in ctx.get("pannes") or [])]
    ctx.update(_=traducteur(lang), lang=lang, langues=[(c, langues()[c].get("_langue", c)) for c in CODES if c in langues()],
               csrf=s["csrf"] if s else "", connecte=bool(s), page=gabarit.split(".")[0], menu=menu, mode=mode,
               chemin=req.url.path, theme=theme_de(req), menu_groupes=menu_groupe(menu), page_active=page_active,
               etat_global=couleur_globale() if s else ("", 0), nom_box=nom_box(),
               retour_page=req.url.path + ("?" + req.url.query if req.url.query else ""),
               banc=C.lire_conf().get("MODE") == "banc")
    return HTMLResponse(env.get_template(gabarit).render(**ctx))


def exiger(req):
    if not admin_existe():
        return None, RedirectResponse("/installation", 303)
    s = session(req)
    if not s:
        return None, RedirectResponse("/connexion", 303)
    return s, None


@app.get("/statique/{nom}")
def statique(nom: str):
    if not re.fullmatch(r"[a-z0-9_-]+\.(css|svg|js)", nom):
        return Response(status_code=404)
    p = os.path.join(ICI, "statique", nom)
    return FileResponse(p) if os.path.exists(p) else Response(status_code=404)


# retour = chemin local seulement (pas d'hôte, de barre oblique inverse ni de caractère de contrôle) ;
# une préférence (langue, mode, thème) envoyée depuis un AUTRE site est ignorée
RE_RETOUR = re.compile(r"/(?![/\\])[A-Za-z0-9_.~/?=&#%+,:;-]{0,400}")


def retour_preference(retour):
    return retour if isinstance(retour, str) and RE_RETOUR.fullmatch(retour) else "/"


def pref_inter_sites(req):
    return req.headers.get("sec-fetch-site", "") == "cross-site"


@app.post("/langue")
async def changer_langue(req: Request):
    f = await formulaire(req)
    l = f.get("lang", "")
    retour = f.get("retour", "/")   # même contrôle que /mode et /theme
    rep = RedirectResponse(retour_preference(retour), 303)
    if l in langues() and not pref_inter_sites(req):
        rep.set_cookie("ianpf_l", l, secure=True, samesite="strict", httponly=True, max_age=31536000, path="/")
    return rep


@app.post("/mode")
async def changer_mode(req: Request):
    """Mode simple / mode avancé : simple préférence d'affichage (cookie), aucun droit en plus."""
    f = await formulaire(req)
    retour = f.get("retour", "/")
    rep = RedirectResponse(retour_preference(retour), 303)
    if f.get("mode") in MODES and not pref_inter_sites(req):
        rep.set_cookie("ianpf_m", f["mode"], secure=True, samesite="strict", httponly=True, max_age=31536000, path="/")
    return rep


@app.post("/theme")
async def changer_theme(req: Request):
    """Thème clair / sombre / système : préférence d'affichage (cookie), aucun droit en plus."""
    f = await formulaire(req)
    retour = f.get("retour", "/")
    rep = RedirectResponse(retour_preference(retour), 303)
    if f.get("theme") in THEMES and not pref_inter_sites(req):
        rep.set_cookie("ianpf_t", f["theme"], secure=True, samesite="strict", httponly=True, max_age=31536000, path="/")
    return rep

# ---------- reconfirmation par code
@app.exception_handler(ElevationRequise)
async def elevation_requise(req: Request, exc: ElevationRequise):
    return RedirectResponse("/confirmer", 303)


PAGES_RETOUR = ("reglages", "ia", "sauvegardes", "portail", "mises-a-jour", "appareils", "transparence",
                "adresses", "postes", "qos", "web", "regles", "objets", "nat",
                "vpn", "systeme", "pays", "courrier", "interfaces")


@app.get("/confirmer", response_class=HTMLResponse)
def confirmer(req: Request):
    s, redir = exiger(req)
    if redir:
        return redir
    a = s.get("attente") or {}
    chemin = a.get("chemin", "")
    if not RE_CHEMIN_ACTION.fullmatch(chemin) or time.time() - a.get("t", 0) > ATTENTE_VIE:
        s.pop("attente", None)
        return rendu(req, "confirmer.html", s, chemin_action="", retour="/", erreur="elev.expiree")
    e = a.get("erreur", "")
    seg = chemin.split("/")[1]
    seg = "appareils" if seg == "machine" else seg
    return rendu(req, "confirmer.html", s, chemin_action=chemin, retour="/" + seg if seg in PAGES_RETOUR else "/",
                 erreur=ERREURS_ELEVATION.get(e, "assistant.erreur_service") if e else "")

# ---------- assistant de premier démarrage
@app.get("/installation", response_class=HTMLResponse)
def installation(req: Request):
    if admin_existe():
        return RedirectResponse("/connexion", 303)
    jeton = req.cookies.get("ianpf_a", "")
    a = ASSISTANT.get(jeton, {"etape": 1})
    ctx = {"etape": a["etape"], "total": 4, "erreur": a.pop("erreur", "")}
    if a["etape"] == 1 and not ctx["erreur"]:   # sans état d'assistant : motif dans l'adresse
        b = req.query_params.get("b", "")
        if b.isdigit() and 0 < int(b) < 1000:
            ctx["erreur"], ctx["bloque_min"] = "connexion.bloque", int(b)
        elif req.query_params.get("e") == "code":
            ctx["erreur"] = "assistant.code_faux"
    if a["etape"] == 3:
        ctx["qr"] = qr_svg(a["uri"]); ctx["cle"] = a["secret"]
    if a["etape"] == 4:   # P26-ADMIN : cartes réseau, choix proposé, carte d'administration signalée
        r = A.appeler("ports_inventaire", {"ip": ip_client(req)}, 20)
        ctx["reseau"] = r if isinstance(r, dict) and "cartes" in r else {"banc": False, "cartes": [], "proposition": {}}
    return rendu(req, "installation.html", **ctx)


@app.post("/installation")
async def installation_post(req: Request):
    if admin_existe():
        return RedirectResponse("/connexion", 303)
    ip = ip_client(req)
    jeton = req.cookies.get("ianpf_a", "")
    a = ASSISTANT.get(jeton)
    if a is not None and time.time() - a.get("debut", 0) > ASSISTANT_VIE:
        ASSISTANT.pop(jeton, None); a = None
    if inter_sites(req):   # envoi venu d'un autre site
        return RedirectResponse("/installation", 303)
    if (a is None or a["etape"] == 1) and not reserver(ip):
        return RedirectResponse("/installation", 303)
    f = await formulaire(req)
    a = ASSISTANT.get(jeton)
    rep = RedirectResponse("/installation", 303)
    if f.get("lang") in langues():
        rep.set_cookie("ianpf_l", f["lang"], secure=True, samesite="strict", httponly=True, max_age=31536000, path="/")
    if a is None or a["etape"] == 1:
        # le code d'installation est root seul : il est comparé par le service d'actions ;
        # l'état d'assistant n'est créé qu'APRÈS un code juste (des envois faux n'évincent plus l'assistant en cours)
        code = str(f.get("code", "")).strip().upper()[:64]
        r = await A.appeler_async("verifier_code", {"code": code, "ip": ip}, delai=10)
        if not r.get("valide"):
            echec(ip, "installation", deja_compte=True)
            m = r.get("bloque_min") if isinstance(r.get("bloque_min"), int) else 0
            if a is not None:
                a["erreur"] = "assistant.code_faux"
            rep.headers["location"] = f"/installation?b={min(m, 999)}" if m > 0 else "/installation?e=code"
            return rep
        reussite(ip)
        if a is None:
            maintenant = time.time()
            for k in [k for k, v in ASSISTANT.items() if maintenant - v.get("debut", 0) > ASSISTANT_VIE]:
                ASSISTANT.pop(k, None)
            while len(ASSISTANT) >= ASSISTANT_MAX:
                ASSISTANT.pop(min(ASSISTANT, key=lambda k: ASSISTANT[k].get("debut", 0)))
            jeton = secrets.token_urlsafe(24); a = {"etape": 1, "debut": maintenant}; ASSISTANT[jeton] = a
            rep.set_cookie("ianpf_a", jeton, httponly=True, secure=True, samesite="strict", path="/")
        a["code"] = code; a["etape"] = 2
    elif a["etape"] == 2:
        m1, m2 = f.get("mdp", ""), f.get("mdp2", "")
        if len(m1) < 12:
            a["erreur"] = "assistant.mdp_court"; return rep
        if len(m1) > MDP_MAX:   # jamais un mot de passe que la connexion ne pourrait pas vérifier
            a["erreur"] = "assistant.mdp_long"; return rep
        if m1 != m2:
            a["erreur"] = "assistant.mdp_different"; return rep
        a["hash"] = hacher(m1)
        a["secret"] = base64.b32encode(secrets.token_bytes(20)).decode()
        a["uri"] = f"otpauth://totp/IA-N%20Pare-feu:admin?secret={a['secret']}&issuer=IA-N%20Pare-feu"
        a["etape"] = 3
    elif a["etape"] == 3:
        p = totp_valide(a["secret"], f.get("code", "").strip())
        if p is None:
            a["erreur"] = "assistant.2fa_faux"; return rep
        a["pas"] = p; a["etape"] = 4
    elif a["etape"] == 4:
        # un seul appel root : réglages, compte (root 0600), effacement du code à usage unique,
        # redémarrage de l'agent et du pare-feu, journal. Le code est revérifié côté root.
        r = await A.appeler_async("mise_en_service", {
            "code": a.get("code", ""), "hash": a["hash"], "totp": a["secret"], "pas": a["pas"],
            "isolement": "oui" if f.get("isolement") == "oui" else "non",
            "zones": "oui" if f.get("zones") == "oui" else "non",
            "stats": "oui" if f.get("stats") == "oui" else "non",   # opt-in, case non cochée par défaut
            "port_wan": str(f.get("port_wan", ""))[:15], "port_lan": str(f.get("port_lan", ""))[:15],   # P26-ADMIN
            "admin_ok": "oui" if f.get("admin_ok") == "oui" else "non",
            "langue": f["lang"] if f.get("lang") in langues() else "", "ip": ip}, delai=300)
        if not r.get("ok"):
            if r.get("erreur") == "code":
                a.clear(); a.update(etape=1, debut=time.time(), erreur="assistant.code_faux")
            elif r.get("erreur") in ("carte_admin", "ports"):
                a["erreur"] = "assistant.reseau_" + r["erreur"]
            else:
                a["erreur"] = "assistant.erreur_service"
            return rep
        ASSISTANT.clear()
        SESSIONS.clear()   # aucune session d'un ancien compte ne survit à une nouvelle mise en service
        # partage CrowdSec coché dans l'assistant -> confirmé tout de suite dans Réglages avec le code
        # (action root « crowdsec_capi », code exigé) ; non coché (défaut) : rien n'est envoyé à CrowdSec
        suite = "/reglages?capi=confirmer#crowdsec-capi" if f.get("capi") == "oui" else "/"
        rep = nouvelle_session(RedirectResponse(suite, 303))
        rep.delete_cookie("ianpf_a", path="/", secure=True, httponly=True, samesite="strict")
        return rep
    return rep

# ---------- connexion
@app.get("/connexion", response_class=HTMLResponse)
def connexion(req: Request):
    if not admin_existe():
        return RedirectResponse("/installation", 303)
    m = bloque(ip_client(req))
    b = req.query_params.get("b", "")
    if not m and b.isdigit() and 0 < int(b) < 1000:   # motif renvoyé par le verrou root
        m = int(b)
    return rendu(req, "connexion.html", bloque_min=m, erreur=req.query_params.get("e") == "1")


@app.post("/connexion")
async def connexion_post(req: Request):
    if not admin_existe():
        return RedirectResponse("/installation", 303)
    ip = ip_client(req)
    if inter_sites(req):   # page piégée d'un autre site : refusée AVANT tout compteur
        return RedirectResponse("/connexion", 303)
    if not reserver(ip):
        return RedirectResponse("/connexion", 303)
    try:
        f = await formulaire(req)
    except Exception:
        echec(ip, "connexion", deja_compte=True)
        return RedirectResponse("/connexion?e=1", 303)

    if len(str(f.get("mdp", ""))) > MDP_MAX:   # refusé, jamais tronqué
        echec(ip, "connexion", deja_compte=True)
        return RedirectResponse("/connexion?e=1", 303)

    def verifier_tout():
        # vérifié par le service d'actions (admin.json root seul, verrou d'échecs PERSISTANT côté root) ;
        # la réponse ne dit jamais lequel du mot de passe ou du code est faux
        with VERROU_CONNEXION:
            r = A.appeler("connexion", {"utilisateur": str(f.get("utilisateur", ""))[:200], "mdp": str(f.get("mdp", "")),
                                        "code": str(f.get("code", "")).strip()[:32], "ip": ip}, delai=60)
            p = r.get("pas") if r.get("ok") else None
            b = r.get("bloque_min") if r.get("ok") and isinstance(r.get("bloque_min"), int) else 0
            return bool(r.get("ok") and r.get("valide") is True), (p if isinstance(p, int) and not isinstance(p, bool) else None), b
    try:
        async with _calcul():
            ok, p, b = await asyncio.to_thread(verifier_tout)
    except Exception:
        ok, p, b = False, None, 0
    if not ok or p is None:
        echec(ip, "connexion", deja_compte=True)
        # l'administrateur voit « bloqué, X min » (verrou root), plus « identifiants faux »
        return RedirectResponse(f"/connexion?b={min(b, 999)}" if b > 0 else "/connexion?e=1", 303)
    reussite(ip)
    journaliser("info", "admin", ip, "msg.connexion", auteur="interface")
    return nouvelle_session(RedirectResponse("/", 303))


@app.post("/deconnexion")
async def deconnexion(req: Request):
    # jeton anti-CSRF exigé (SameSite=Strict protégeait déjà ; défense en profondeur)
    f = await formulaire(req)
    if not csrf_ok(req, f, session(req)):
        return RedirectResponse("/", 303)
    jet = jeton_session(req)
    if SESSIONS.pop(jet, None) is not None:   # toujours : la session désignée est détruite (et son élévation)
        await A.appeler_async("elever", {"session": jet, "abandon": True}, delai=10)
    rep = RedirectResponse("/connexion", 303)
    rep.delete_cookie("ianpf_s", path="/", secure=True, httponly=True, samesite="strict")
    return rep

# ---------- tableau de bord
def compteur(motif="@menaces"):
    """Paquets bloqués par l'ensemble « menaces » (nftables exige root : service d'actions)."""
    r = A.appeler("compteur_menaces", delai=10)
    v = r.get("paquets", 0)
    return v if isinstance(v, int) else 0


def actif(s):
    # lecture seule, permise à un utilisateur ordinaire (aucun droit systemd en écriture)
    try:
        return subprocess.run(["systemctl", "is-active", s], capture_output=True, text=True, timeout=10).stdout.strip() == "active"
    except (OSError, subprocess.TimeoutExpired):
        return False


# Le motif d'isolement / de bannissement est rangé par l'agent en français dans le paramètre « raison »
# (texte_fr(cle_motif, params)). On retrouve la clé « motif.* » et ses paramètres en confrontant ce texte aux
# modèles français, puis on le traduit dans la langue de l'interface. Texte inconnu : affiché tel quel.
_MOTIFS = []


def motifs_fr():
    if not _MOTIFS:
        for cle, modele in langues().get("fr", {}).items():
            if cle.startswith("motif.") and isinstance(modele, str):
                morceaux = re.split(r"\{([a-z_]+)\}", modele)
                rx = "".join(re.escape(m) if i % 2 == 0 else f"(?P<{m}>.+?)" for i, m in enumerate(morceaux))
                try:
                    _MOTIFS.append((cle, re.compile(rx + r"(?P<_suite> — .+)?\Z", re.S)))
                except re.error:
                    pass
        _MOTIFS.sort(key=lambda x: -len(x[1].pattern))
    return _MOTIFS


def motif_traduit(raison, _):
    raison = str(raison or "")
    for cle, rx in motifs_fr():
        m = rx.match(raison)
        if m:
            p = {k: v for k, v in m.groupdict().items() if k != "_suite"}
            if p.get("raison"):   # motif.ia : décision de l'assistant (texte libre de l'IA, non traduit)
                p["raison"] = p["raison"]
            return _(cle, **p) + (m.group("_suite") or "")
    return raison


# détail court : le type est déjà affiché en gras, le détail ne donne que la cible
CIBLES = {"msg.dns_bloque": "{nom}", "msg.menace_bloquee": "{dst}", "msg.zone_bloquee": "{src} \u2192 {dst}",
          "inv.msg.nouveau": "{mac}"}


def evt_detail(e, _, court=False):
    """Texte court d'un événement pour les tableaux (type en gras à côté). Les IP internes et adresses
    matérielles des paramètres sont remplacées par le nom lisible (calculé à l'affichage, journal inchangé)."""
    cle, p = e.get("cle", ""), dict(e.get("params", {}) or {})
    p = {k: (_nommer_param(v, _) if k in ("src", "dst", "ip", "mac", "machine", "cible") else v) for k, v in p.items()}
    if cle == "msg.alerte":
        return signature_lisible(e.get("params", {}).get("sig", ""), _)
    if cle == "msg.isolee" and court:
        return _("detail.isolee_court")
    if cle in CIBLES:
        try:
            return CIBLES[cle].format(**p)
        except (KeyError, IndexError, ValueError):
            pass
    if cle in ("msg.isolee", "msg.banni"):
        m = motif_traduit(p.get("raison", ""), _)
        return _("detail.isolee", motif=m) if cle == "msg.isolee" else m
    if cle == "msg.isolement_recommande":
        return _("detail.recommande", motif=motif_traduit(p.get("raison", ""), _))
    if "raison" in p:
        p["raison"] = motif_traduit(p["raison"], _)
    p = params_lisibles(cle, p, _)   # paramètres codés en clair (causes de détection ; listes ; options du portail)
    if not cle:
        return e.get("texte", "")
    t = langues().get(_.lang, {}) if hasattr(_, "lang") else {}
    if "pl." + cle in t or "pl." + cle in langues().get("fr", {}):
        return _("pl." + cle, **p)
    return _(cle, **p)


# ---------- noms lisibles des machines : UNE seule fonction (identite), utilisée par tous les écrans.
# Même convention que agent/ianpf_commun.nom_machine (courriels, notifications), dans cet ordre :
#   1. nom donné par l'administrateur (noms.json : adresse matérielle -> nom ; écrit par l'action « renommer ») ;
#   2. nom du poste remonté par l'agent Windows (postes.json, facultatif) ;
#   3. nom annoncé sur le réseau (DHCP, mDNS, NetBIOS : inventaire) ;
#   4. fabricant (base IEEE de l'inventaire) et type deviné.
# Les fichiers root sont lus par le service d'actions (lectures « noms », « postes », « switch-ports » : à ajouter à
# LECTURES dans agent/ianpf_action.py) ; absents ou refusés, ils sont simplement ignorés. Le journal n'est jamais modifié.
RE_MAC = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")
RE_NOM_SAISI = re.compile(r"[\w .()'&+,/@-]{1,40}", re.U)
FABRICANTS_IMPRIMANTE = ("brother", "epson", "canon", "kyocera", "lexmark", "xerox", "ricoh", "konica", "sharp", "oki")
FABRICANTS_TELEPHONE = ("apple", "samsung", "xiaomi", "huawei", "oneplus", "oppo", "google", "motorola", "honor")


def _json_box(nom, defaut):
    v = A.lire_json(nom, defaut)
    return v if isinstance(v, type(defaut)) else defaut


def annuaire():
    """Inventaire, noms donnés, postes et ports du switch, indexés par IP et par adresse matérielle (15 s)."""
    c = _CACHE.get("annuaire")
    if c and time.time() - c[0] < 15:
        return c[1]
    inv = _json_box("inventaire", {}).get("appareils", {})
    par_ip, par_mac = {}, {}
    for mac, a in (inv.items() if isinstance(inv, dict) else []):
        if isinstance(a, dict) and RE_MAC.fullmatch(str(mac)):
            a = dict(a, mac=mac)
            par_mac[mac] = a
            if C.ipv4(a.get("ip", "")):
                par_ip[a["ip"]] = a
    noms = {k.lower(): str(v) for k, v in _json_box("noms", {}).items() if isinstance(v, str) and RE_MAC.fullmatch(k.lower())}
    postes = _json_box("postes", {}).get("postes", {})
    postes_ip = {v["ip"]: v for v in (postes.values() if isinstance(postes, dict) else [])
                 if isinstance(v, dict) and C.ipv4(str(v.get("ip", "")))}
    ports = _json_box("switch-ports", {})
    v = {"ip": par_ip, "mac": par_mac, "noms": noms, "postes": postes_ip, "ports": ports if isinstance(ports, dict) else {}}
    _CACHE["annuaire"] = (time.time(), v)
    return v


def _propre_nom(v, n=40):
    return re.sub(r"[^\w .()'&+,/@-]", "", str(v or ""), flags=re.U)[:n].strip()


RE_SUFFIXE_SOCIETE = re.compile(r"\s+(inc|ltd|co|corp|corporation|gmbh|ag|s\.?a|llc|limited|industries|technology|"
                                r"technologies|electronics|international|digital|systems)\.?$", re.I)


def fabricant_court(fab):
    """« Dell Inc. » -> « Dell », « Apple, Inc. » -> « Apple », « Brother Industries » -> « Brother »."""
    f = _propre_nom(str(fab or "").split(",")[0], 40)
    while True:
        g = RE_SUFFIXE_SOCIETE.sub("", f).strip()
        if g == f or not g:
            return f[:24]
        f = g


def type_devine(a, poste):
    """Clé de traduction du type : ordinateur, caméra, imprimante, téléphone, objet, inconnu."""
    if poste:
        return "inv.cat.pc"
    cat = a.get("categorie", "inconnu")
    fab, indices = str(a.get("fabricant", "")).lower(), (str(a.get("classe", "")) + " " + str(a.get("nom", ""))).lower()
    if cat == "camera":
        return "inv.cat.camera"
    if any(x in indices for x in ("android", "iphone", "ipad")) or (cat != "pc" and fab.startswith(FABRICANTS_TELEPHONE)):
        return "nom.type.telephone"
    if fab.startswith(FABRICANTS_IMPRIMANTE) or any(x in indices for x in ("print", "imprim", "npi")):
        return "nom.type.imprimante"
    return "inv.cat." + (cat if cat in ("camera", "objet", "pc", "inconnu") else "inconnu")


RESEAUX_LOCAUX = [ipaddress.ip_network(r) for r in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
                                                       "169.254.0.0/16", "fc00::/7", "fe80::/10")]


def _prive(ip):
    """Adresse du réseau local (RFC 1918, CGNAT, lien local) : une machine du site, pas une adresse Internet."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in r for r in RESEAUX_LOCAUX if r.version == a.version)


def _port_switch(an, mac):
    v = an["ports"].get(mac) or (an["ports"].get("ports", {}) or {}).get(mac) if mac else None
    if isinstance(v, dict):
        return _propre_nom(" ".join(str(v.get(k, "")) for k in ("switch", "port") if v.get(k)), 40)
    return _propre_nom(v, 40) if v else ""


def identite(cle, _):
    """Fiche d'identité d'une machine désignée par son IP ou son adresse matérielle."""
    cle = str(cle or "").strip()
    an = annuaire()
    conf = C.lire_conf()
    est_mac = bool(RE_MAC.fullmatch(cle.lower()))
    a = (an["mac"].get(cle.lower()) if est_mac else an["ip"].get(cle)) or {}
    ip = a.get("ip") or ("" if est_mac else cle if C.ipv4(cle) else "")
    mac = a.get("mac") or (cle.lower() if est_mac else "")
    poste = an["postes"].get(ip, {}) if ip else {}
    fab = fabricant_court(a.get("fabricant", ""))
    cle_type = type_devine(a, poste)
    nom, source = "", ""
    if mac and _propre_nom(an["noms"].get(mac)):
        nom, source = _propre_nom(an["noms"][mac]), "admin"
    elif _propre_nom(poste.get("nom_poste")):
        nom, source = _propre_nom(poste["nom_poste"]), "poste"
    elif _propre_nom(a.get("nom")):
        nom, source = _propre_nom(a["nom"]), "reseau"
    elif ip and ip == conf.get("BOX_IP"):
        nom, source = _("nom.box"), "box"
    elif fab:
        nom, source = _("nom.type_fabricant", type=_(cle_type), fabricant=fab), "fabricant"
    elif ip and not _prive(ip):
        nom, source = _("nom.internet"), "internet"
    elif ip or mac:
        nom, source = _("nom.inconnue"), "inconnue"
    return {"nom": nom, "source": source, "ip": ip, "mac": mac, "fabricant": fab, "type": _(cle_type),
            "port": _port_switch(an, mac), "zone": _("inv.zone." + a["zone"]) if a.get("zone") else "",
            "premiere": a.get("premiere") or 0, "derniere": a.get("derniere") or 0,
            "utilisateur": _propre_nom(poste.get("utilisateur"), 64), "connue": bool(a),
            "interne": bool(ip and _prive(ip)) or (est_mac and bool(a)),
            "lien": "/machine/" + (ip or mac) if (ip and _prive(ip)) or (mac and a) else ""}


def nom_texte(cle, _):
    """Nom en une ligne pour les phrases : « PC-COMPTA-02 (Dell, 192.168.10.23) »."""
    i = identite(cle, _)
    if not i["nom"]:
        return str(cle or "")
    adr = i["ip"] or i["mac"]
    if i["source"] in ("admin", "poste", "reseau") and i["fabricant"]:
        return f"{i['nom']} ({i['fabricant']}, {adr})"
    return f"{i['nom']} ({adr})" if adr else i["nom"]


RE_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")


def _nommer_param(v, _):
    """Remplace dans un paramètre d'événement une IP interne ou une adresse matérielle par le nom lisible."""
    v = str(v)
    if RE_MAC.fullmatch(v.lower()) or (C.ipv4(v) and _prive(v)):
        return nom_texte(v, _)
    return v


# Signatures Suricata (anglais) : catégorie courte traduite, tirée du préfixe de la signature
CATEGORIES_SIG = {"SCAN": "sig.scan", "EXPLOIT": "sig.exploit", "MALWARE": "sig.malware", "TROJAN": "sig.malware",
                  "MOBILE_MALWARE": "sig.malware", "CNC": "sig.cnc", "POLICY": "sig.policy", "WEB_SERVER": "sig.web",
                  "WEB_SPECIFIC_APPS": "sig.web", "WEB_CLIENT": "sig.web", "DOS": "sig.dos", "PHISHING": "sig.phishing",
                  "DNS": "sig.dns", "INFO": "sig.info", "HUNTING": "sig.info", "ATTACK_RESPONSE": "sig.exploit",
                  "USER_AGENTS": "sig.policy", "COMPROMISED": "sig.malware", "DROP": "sig.malware", "CINS": "sig.scan"}


def signature_lisible(sig, _):
    """« ET EXPLOIT Possible RDP brute force » -> « Tentative d'exploitation — Possible RDP brute force »."""
    sig = str(sig or "")
    m = re.match(r"(?:ET|GPL|ETPRO|SURICATA)\s+([A-Z_]+)\s+(.*)", sig)
    if not m:
        return _("sig.autre") + " \u2014 " + sig if sig else _("sig.autre")
    return _(CATEGORIES_SIG.get(m.group(1), "sig.autre")) + " \u2014 " + m.group(2)


def libelle_type(x, _):
    v = _("type." + x)
    return x if v == "type." + x else v


ORIGINES_VIDEUR = ("installation", "maj-paquet", "manuel")


def videur_refuse(_):
    """Réglage du videur CrowdSec refusé (videur-etat.json, lecture root « lire ») -> {raison, quand,
    origine} lisibles tant que « refus » vaut vrai ; {} sinon (fichier absent, illisible ou refus levé)."""
    v = lire_var("videur-etat")
    if v.get("refus") is not True:
        return {}
    o = str(v.get("origine", ""))
    return {"raison": " ".join(str(v.get("raison", "")).split())[:200] or _("ban.cause.inconnue"),
            "quand": v.get("quand", ""), "origine": _("videur.origine." + o) if o in ORIGINES_VIDEUR else o[:40]}


def listes_non_a_jour(_):
    """Sources dont la dernière mise à jour a échoué -> [(nom lisible, depuis)] (signatures-etat.json)."""
    out = []
    for src, v in sorted(lire_var("signatures-etat").items()):
        if isinstance(v, dict) and v.get("dernier_echec"):
            p = params_lisibles("msg.listes_non_a_jour", {"source": src, "depuis": v.get("dernier_succes") or "jamais"}, _)
            out.append((p["source"], p["depuis"]))
    return out


GROUPES_ECART = {"reseau_local": "reseau", "vpn": "reseau", "site": "reseau", "box": "box", "passerelle": "box",
                 "dns": "dns", "portail": "services", "mises_a_jour": "services"}


def listes_ecartees(_):
    """LISTES-PROTÉGÉES (10/12/2026) : entrées de listes de menaces écartées parce qu'elles chevauchent le réseau de la
    box (agent/ianpf_listes_protegees.py, listes-ecartees.json) -> {"total", "alerte", "lignes": [(entrée, source,
    raison)] (20 au plus)} ; {} si aucune."""
    v = lire_var("listes-ecartees")
    if not _nb(v.get("total")) or not v.get("total"):
        return {}
    lignes = []
    for e in (v.get("entrees") or [])[:20]:
        if not isinstance(e, dict):
            continue
        src = str(e.get("source", ""))
        src = src if src in ("rpz", "locale", "crowdsec") else "publiques"   # CROWDSEC-PROTÉGÉ : décisions CrowdSec
        grp = GROUPES_ECART.get(str(e.get("raison", "")), "reserve")
        lignes.append((str(e.get("entree", ""))[:64], _("ecartees.source." + src), _("ecartees.raison." + grp)))
    return {"total": int(v["total"]), "alerte": bool(v.get("alerte")), "lignes": lignes}


def params_lisibles(cle, p, _):
    """Paramètres codés traduits avant l'affichage (source / date des listes ; option)."""
    if cle == "msg.listes_non_a_jour":
        src, dep = str(p.get("source", "")), str(p.get("depuis", ""))
        p = dict(p, source=_("listes.src." + src) if _("listes.src." + src) != "listes.src." + src else src,
                 depuis=_("listes.jamais") if dep in ("", "jamais") else date_locale(_.lang, dep))
    elif cle == "msg.listes_ecartees":   # LISTES-PROTÉGÉES : source en clair
        s = str(p.get("source", ""))
        p = dict(p, source=_("ecartees.source." + (s if s in ("locale", "rpz", "crowdsec") else "publiques")))
    elif cle == "msg.videur_refuse" and p.get("origine") in ORIGINES_VIDEUR:
        p = dict(p, origine=_("videur.origine." + p["origine"]))   # origine en clair
    elif cle in ("msg.inspection_detection_inactive", "pp.detection"):
        # causes « regles », « paquets », « stats » (une ou plusieurs, séparées par des virgules) en clair
        cs = [c.strip() for c in str(p.get("cause", "")).split(",") if c.strip()]
        p = dict(p, cause=", ".join(_("detection.cause." + c) if c in ("regles", "paquets", "stats", "reference") else c for c in cs))
        if "regles" in p and str(p["regles"]) in ("", "inconnu"):
            p["regles"] = _("detection.inconnu")
    elif cle in ("msg.inspection_antivirus_inactif", "msg.antivirus_relance", "pp.antivirus"):
        c = str(p.get("cause", ""))   # cause en clair
        p = dict(p, cause=_("antivirus.cause." + c) if c in ("arrete", "muet", "signatures") else c)
    elif cle == "msg.listes_echec":   # LISTES-MÉMOIRE (10/12/2026) : cause de l'interruption en clair
        c = str(p.get("cause", ""))
        p = dict(p, cause=_("listes.cause." + c) if c in ("memoire", "arret", "delai", "erreur") else c)
    elif cle in ("msg.portail_accord", "msg.portail_accord_retire") and p.get("option") in ("maj_auto", "sauvegarde", "alertes"):
        p = dict(p, option=_("portail.opt_" + p["option"]))
    return p


def evt_lisible(e, _):
    p = params_lisibles(e.get("cle"), e.get("params", {}) if isinstance(e.get("params"), dict) else {}, _)
    if "raison" in p and e.get("cle") in ("msg.isolee", "msg.isolement_recommande", "msg.banni"):
        pass
    if e.get("cle") in ("msg.isolee", "msg.isolement_recommande", "msg.banni") or "raison" in p:
        return evt_detail(e, _)
    return _(e["cle"], **p) if e.get("cle") else e.get("texte", "")


def ligne_correctifs(_):
    """Ligne « correctifs de sécurité » du tableau de bord (22/12/2026) : (texte, vert?)."""
    e = A.lire_json("maj-securite", {}) or {}
    e = e if isinstance(e, dict) else {}
    mode = str(C.lire_conf().get("MAJ_SECURITE", "auto") or "auto").strip().lower()
    mode = mode if mode in ("auto", "avertir", "non") else "auto"
    if mode == "non":
        return _("tab.secu_non"), False
    if e.get("en_alerte"):
        return _("tab.secu_echec", date=date_locale(_.lang, e.get("dernier_succes") or e.get("cree") or "")), False
    att = str(e.get("attente", "") or "")
    jusqu = float(e.get("report_jusqu", 0) or 0)
    if mode == "avertir":
        return (_("tab.secu_attente", version=att), False) if att else (_("tab.secu_avertir"), True)
    if jusqu > time.time():
        return _("tab.secu_report", date=date_locale(_.lang, jusqu)), False
    if not e.get("dernier_succes"):
        return _("tab.secu_auto_jamais"), True
    return _("tab.secu_auto", date=date_locale(_.lang, e.get("dernier_succes"))), True


@app.get("/", response_class=HTMLResponse)
def tableau(req: Request):
    s, redir = exiger(req)
    if redir:
        return redir
    _ = traducteur(langue_de(req))
    etat = A.charger_etat()
    evts = A.lire_evenements(5000)
    # trois états : vert = protégé ; orange = à examiner ; rouge = actions automatiques (isolement, bannissement)
    sy = synthese(evts, etat)
    _CACHE["couleur"] = (time.time(), (sy["couleur"], len(etat["isolees"])))
    jour, rouges, oranges, couleur = sy["jour"], sy["rouges"], sy["oranges"], sy["couleur"]
    services = [(_(cle), ok) for nom, cle, ok in services_etat()]
    nb_actives = sum(1 for _n, ok in services if ok)
    panne = [_(cle) for cle in sy["panne"]]
    maj = (A.lire_texte("listes-maj") or "").strip()[:16].replace("T", " ")
    isolees = [{"ip": ip, "machine": identite(ip, _), "depuis": v["depuis"],
                "motif": _(v["cle"], **v.get("params", {})) if v.get("cle") else motif_traduit(v.get("raison", ""), _)}
               for ip, v in etat["isolees"].items()]
    evts_tab = [e for e in evts if e["type"] != "admin"]
    recents = [{"heure": e["t"][11:16], "jour": e["t"][:10], "type": libelle_type(e["type"], _),
                "machine": identite(e["machine"], _) if e.get("machine") else None,
                "texte": evt_detail(e, _, court=e.get("machine") in etat["isolees"]), "gravite": e["gravite"],
                "gravite_txt": _("gravite." + e["gravite"])}
               for e in evts_tab[-8:][::-1]]
    semaine = [e for e in evts if e.get("ts", 0) > time.time() - 7 * 86400 and e.get("type") not in TYPES_HORS_COMPTE]
    secu_texte, secu_ok = ligne_correctifs(_)
    return rendu(req, "tableau.html", s, isolees=isolees, services=services, tout_ok=not panne, panne=panne,
                 nb_actives=nb_actives, secu_texte=secu_texte, secu_ok=secu_ok,
                 nb_jour=len(jour), nb_rouges=len(rouges), nb_oranges=len(oranges) + len(panne),
                 nb_verts=len(jour) - len(rouges) - len(oranges), couleur=couleur,
                 paquets=compteur("@menaces"), maj=maj, recents=recents,
                 graph_24=graphique(jour, _, 1, _.lang), graph_7=graphique(semaine, _, 7, _.lang),
                 auto=C.lire_conf().get("ISOLEMENT_AUTO", "oui") == "oui",
                 sans_canal=not any((C.lire_conf().get(k, "") or "").strip() for k in ("ALERTE_COURRIEL", "ALERTE_NTFY")),
                 etat_illisible=etat_illisible(evts), etat_retour=req.query_params.get("etat", ""),
                 bannies_ex=bannies_lisibles(_, evts),
                 debannir_r=req.query_params.get("r") if req.query_params.get("r") in
                 ("ok", "incomplet", "refus", "exception_ok", "exception_refus") else "",
                 ssh=lire_var("ssh-etat"),   # D14 : nombres seulement (aucun nom de compte ni adresse)
                 listes_vieilles=listes_non_a_jour(_), videur=videur_refuse(_), ecartees=listes_ecartees(_))


# ---------- graphiques (SVG calculé ici : aucune bibliothèque, aucun script, aucun style en ligne)
GRAVITES = ("info", "important", "critique")


def graduation(m):
    """Pas « rond » (1, 2, 5 × 10^k) donnant au plus 5 intervalles, et le maximum de l'axe (multiple du pas)."""
    m = max(int(m), 1)
    p = 1
    while True:
        for f in (1, 2, 5):
            pas = f * p
            if -(-m // pas) <= 5:
                return pas, pas * max(-(-m // pas), 1 if m > 0 else 1)
        p *= 10


def graphique(evts, _, jours, lang="fr"):
    """Barres empilées par gravité : 24 tranches d'une heure (jours=1) ou 7 jours (jours=7).
    Les barres sont un SVG étiré à la largeur de la carte (preserveAspectRatio="none") ; les graduations et
    les heures sont du texte HTML : rien n'est jamais rogné ni rapetissé sur un téléphone."""
    import datetime
    from markupsafe import Markup, escape
    now = time.time()
    if jours == 1:
        n = 24
        debut = (int(now) // 3600) * 3600 - 23 * 3600
        idx = lambda ts: int((ts - debut) // 3600)
        etiquette = lambda i: time.strftime("%H:00", time.localtime(debut + i * 3600))
        axe = lambda i: time.strftime("%H", time.localtime(debut + i * 3600)) if i % 3 == 0 else ""
    else:
        n = 7
        d0 = datetime.date.today() - datetime.timedelta(days=6)
        idx = lambda ts: (datetime.date.fromtimestamp(ts) - d0).days
        etiquette = lambda i: date_locale(lang, (d0 + datetime.timedelta(days=i)).isoformat(), heure=False)
        axe = lambda i: date_locale(lang, (d0 + datetime.timedelta(days=i)).isoformat(), heure=False, court=True)
    compte = [{g: 0 for g in GRAVITES} for _i in range(n)]
    for e in evts:
        i = idx(e.get("ts", 0))
        if 0 <= i < n:
            g = e.get("gravite") if e.get("gravite") in GRAVITES else "info"
            compte[i][g] += 1
    totaux = [sum(c.values()) for c in compte]
    pas, vmax = graduation(max(totaux) if totaux else 0)
    W, H = n * 10, 100
    titre = _("graph.titre_24") if jours == 1 else _("graph.titre_7")
    larg_barre = 6.4 if jours == 1 else 5.0
    o = [f'<div class="graphe graphe-{jours}" role="img" aria-label="{escape(titre)} : {escape(_("tab.total", n=sum(totaux)))}">',
         '<div class="g-y" aria-hidden="true">' + "".join(f"<span>{v}</span>" for v in range(vmax, -1, -pas)) + "</div>",
         f'<svg class="g-barres" viewBox="0 0 {W} {H}" preserveAspectRatio="none" xmlns="http://www.w3.org/2000/svg">']
    for v in range(0, vmax + 1, pas):
        y = H - H * v / vmax
        o.append(f'<line class="g-grille" x1="0" x2="{W}" y1="{y:.2f}" y2="{y:.2f}" vector-effect="non-scaling-stroke"/>')
    for i, c in enumerate(compte):
        x = i * 10 + (10 - larg_barre) / 2
        y = float(H)
        o.append(f'<g><title>{escape(_("graph.barre", quand=etiquette(i), n=totaux[i]))}</title>'
                 f'<rect class="g-zone" x="{i * 10}" y="0" width="10" height="{H}"/>')
        for g in GRAVITES:
            if c[g]:
                h = max(1.0, H * c[g] / vmax)
                y -= h
                o.append(f'<rect class="g-{g}" x="{x:.2f}" y="{y:.2f}" width="{larg_barre}" height="{h:.2f}"/>')
        o.append("</g>")
    o.append("</svg>")
    o.append(f'<div class="g-x g-x-{n}" aria-hidden="true">' + "".join(f"<span>{escape(axe(i))}</span>" for i in range(n)) + "</div>")
    o.append("</div>")
    return {"svg": Markup("".join(o)), "total": sum(totaux), "titre": titre, "total_txt": _("tab.total", n=sum(totaux))}


PERIODES = {"1": 1, "7": 7, "30": 30, "0": 0}
CLES_AUTO = ("msg.isolee", "msg.banni")   # actions automatiques : isolement d'une machine, bannissement d'une adresse
PAR_PAGE = 50


@app.get("/alertes", response_class=HTMLResponse)
def alertes(req: Request):
    s, redir = exiger(req)
    if redir:
        return redir
    _ = traducteur(langue_de(req))
    q = req.query_params
    g = q.get("g", "") if q.get("g", "") in GRAVITES else ""
    p = q.get("p", "7") if q.get("p", "7") in PERIODES else "7"
    t = q.get("t", "") if re.fullmatch(r"[a-z-]{1,40}", q.get("t", "")) else ""
    auto = "1" if q.get("a") == "1" else ""
    jours = PERIODES[p]
    evts = A.lire_evenements(5000, time.time() - jours * 86400 if jours else 0.0)
    types = sorted({e.get("type", "") for e in evts if e.get("type")} | ({t} if t else set()),
                   key=lambda x: libelle_type(x, _).lower())
    garder = [e for e in evts if (not g or e.get("gravite") == g) and (not t or e.get("type") == t)
              and (not auto or e.get("cle") in CLES_AUTO)]
    import datetime
    garder = garder[::-1]
    nb_pages = max(1, -(-len(garder) // PAR_PAGE))
    try:
        page = min(max(1, int(q.get("page", "1"))), nb_pages)
    except ValueError:
        page = 1
    auj = datetime.date.today()
    noms_jour = {auj.isoformat(): _("jour.aujourdhui"), (auj - datetime.timedelta(days=1)).isoformat(): _("jour.hier")}
    groupes = []
    for e in garder[(page - 1) * PAR_PAGE: page * PAR_PAGE]:
        j = e["t"][:10]
        if not groupes or groupes[-1]["jour"] != j:
            d = date_locale(_.lang, j, heure=False)
            groupes.append({"jour": j, "titre": noms_jour.get(j, d), "date": d, "lignes": []})
        groupes[-1]["lignes"].append({"heure": e["t"][11:16], "gravite": e["gravite"], "gravite_txt": _("gravite." + e["gravite"]),
                                      "type": libelle_type(e["type"], _),
                                      "machine": identite(e["machine"], _) if e.get("machine") else None,
                                      "texte": evt_detail(e, _)})
    base = "&".join(f"{k}={v}" for k, v in (("g", g), ("t", t), ("a", auto), ("p", p)) if v)
    return rendu(req, "alertes.html", s, groupes=groupes, total=len(garder), f_g=g, f_p=p, f_t=t,
                 num_page=page, nb_pages=nb_pages, base_pages="/alertes?" + base + ("&" if base else ""),
                 types=[(x, libelle_type(x, _)) for x in types], gravites=GRAVITES, f_a=auto,
                 filtre=bool(g or t or auto or p != "7"))


# ---------- fiche d'une machine : identité, historique, actions (isoler, libérer, renommer)
RE_RETOUR_FICHE = re.compile(r"/machine/(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9a-f]{2}(?::[0-9a-f]{2}){5})")


def retour_sur(f, defaut="/"):
    r = str(f.get("retour", ""))
    return r if RE_RETOUR_FICHE.fullmatch(r) or r in ("/", "/appareils") else defaut


@app.get("/machine/{cle}", response_class=HTMLResponse)
def fiche(req: Request, cle: str):
    s, redir = exiger(req)
    if redir:
        return redir
    cle = cle.lower()
    if not (C.ipv4(cle) or RE_MAC.fullmatch(cle)):
        return RedirectResponse("/appareils", 303)
    _ = traducteur(langue_de(req))
    m = identite(cle, _)
    etat = A.charger_etat()
    iso = etat["isolees"].get(m["ip"]) if m["ip"] else None
    cles = {x for x in (m["ip"], m["mac"]) if x}
    hist = [e for e in A.lire_evenements(5000)
            if e.get("machine") in cles or any(str(v) in cles for v in (e.get("params") or {}).values())][::-1][:100]
    lignes = [{"quand": e["t"], "gravite": e["gravite"], "gravite_txt": _("gravite." + e["gravite"]),
               "type": libelle_type(e["type"], _), "texte": evt_detail(e, _)} for e in hist]
    r = req.query_params.get("r", "")
    return rendu(req, "machine.html", s, m=m, isolee=iso, lignes=lignes,
                 message={"ok": "renommer.ok", "invalide": "renommer.invalide",
                          "indisponible": "renommer.indisponible"}.get(r, ""), message_ok=r == "ok")


@app.post("/machine/renommer")
async def renommer(req: Request):
    """Nom affiché d'une machine (noms.json, adresse matérielle -> nom), écrit par l'action privilégiée « renommer »
    (agent/ianpf_action.py, liste SENSIBLES : reconfirmation par code). Nom vide = retour au nom détecté."""
    s, redir = exiger(req)
    if redir:
        return redir
    f = await formulaire(req)
    retour = retour_sur(f, "/appareils")
    mac = str(f.get("mac", "")).strip().lower()[:17]
    if not csrf_ok(req, f, s) or not RE_MAC.fullmatch(mac):
        return RedirectResponse(retour, 303)
    nom = " ".join(str(f.get("nom", "")).split())
    if nom and not RE_NOM_SAISI.fullmatch(nom):
        return RedirectResponse(retour + "?r=invalide", 303)
    r = await action_sensible(req, s, f, "renommer", {"mac": mac, "nom": nom}, delai=20)
    _CACHE.pop("annuaire", None)
    if not r.get("ok"):
        return RedirectResponse(retour + ("?r=indisponible" if r.get("erreur") in ("inconnue", "injoignable") else "?r=invalide"), 303)
    await asyncio.to_thread(A.evenement, "info", "admin", ip_client(req), "msg.config", "administrateur", quoi="nom " + mac)
    return RedirectResponse(retour + "?r=ok", 303)


@app.post("/liberer")
async def liberer(req: Request):
    s, redir = exiger(req)
    if redir:
        return redir
    f = await formulaire(req)
    ip = f.get("ip", "").strip()[:64]
    if csrf_ok(req, f, s) and C.ipv4(ip):
        await action_sensible(req, s, f, "liberer", {"ip_cible": ip}, delai=60)
    return RedirectResponse(retour_sur(f), 303)


@app.post("/debannir")
async def debannir(req: Request):
    """Bouton « Débannir » (09/12/2026) : lève le bannissement d'une adresse Internet partout (box + videur
    CrowdSec) ; code exigé ; le service root inscrit qui, quand, quelle adresse et d'où au journal."""
    s, redir = exiger(req)
    if redir:
        return redir
    f = await formulaire(req)
    ip = str(f.get("ip", "")).strip()[:64]
    retour = retour_sur(f)
    if not csrf_ok(req, f, s):
        return RedirectResponse(retour, 303)
    if not (C.ipv4(ip) or (":" in ip and C.ip_bannissable(ip))):
        return RedirectResponse(retour + "?r=refus#bannies", 303)
    r = await action_sensible(req, s, f, "debannir", {"ip_cible": ip, "ip": ip_client(req)}, delai=90) or {}
    # levée complète = ok ; action passée mais adresse encore bloquée quelque part = INCOMPLET ; refus
    m = "ok" if r.get("fait") else "incomplet" if r.get("ok") else "refus"
    return RedirectResponse(retour + "?r=" + m + "#bannies", 303)


@app.post("/debannir/annuler-exception")
async def debannir_annuler_exception(req: Request):
    """Retire l'exception temporaire (liste blanche CrowdSec posée par « Débannir ») avant son
    échéance ; code exigé (action root « debannir_annuler_exception », {"ip_cible", "ip"})."""
    s, redir = exiger(req)
    if redir:
        return redir
    f = await formulaire(req)
    ip = str(f.get("ip", "")).strip()[:64]
    retour = retour_sur(f)
    if not csrf_ok(req, f, s):
        return RedirectResponse(retour, 303)
    if not (C.ipv4(ip) or (":" in ip and C.ip_bannissable(ip))):
        return RedirectResponse(retour + "?r=exception_refus#bannies", 303)
    r = await action_sensible(req, s, f, "debannir_annuler_exception", {"ip_cible": ip, "ip": ip_client(req)}, delai=60) or {}
    return RedirectResponse(retour + ("?r=exception_ok" if r.get("ok") else "?r=exception_refus") + "#bannies", 303)


def bannies_lisibles(_, evts):
    """Adresses bannies (action root « bannissements », lecture sans code) avec leur cause (dernier
    « msg.banni » du journal pour cette adresse), leur origine et leur échéance ; plus les exceptions en cours."""
    r = A.appeler("bannissements", {}, delai=30) or {}
    raisons = {}
    for e in evts:
        if isinstance(e, dict) and e.get("cle") == "msg.banni" and isinstance(e.get("params"), dict):
            raisons[e.get("machine")] = e["params"].get("raison", "")
    bannies, exceptions = [], []
    for b in (r.get("bannies") or [])[:500]:
        if not isinstance(b, dict):
            continue
        ip, src = str(b.get("ip", ""))[:64], b.get("source") if b.get("source") in ("box", "crowdsec") else "box"
        cause = (motif_traduit(raisons[ip], _) if raisons.get(ip) else
                 _("ban.cause.crowdsec") if src == "crowdsec" else _("ban.cause.inconnue"))
        j = b.get("jusqu")
        bannies.append({"ip": ip, "source": src, "cause": cause, "jusqu": j if _nb(j) and j > 0 else 0})
    for x in (r.get("exceptions") or [])[:200]:
        if isinstance(x, dict) and x.get("adresse"):
            j = x.get("jusqu_a")
            exceptions.append({"ip": str(x["adresse"])[:64], "jusqu": j if (_nb(j) and j > 0) or isinstance(j, str) else 0})
    return bannies, exceptions


@app.get("/bannissements.json")
async def bannissements_json(req: Request):
    """Liste (lecture, session exigée) des adresses bannies par la box et par le videur, pour la page des pages."""
    s, redir = exiger(req)
    if redir:
        return redir
    r = await A.appeler_async("bannissements", {}, delai=30)
    return Response(json.dumps({"bannies": (r or {}).get("bannies", []), "exceptions": (r or {}).get("exceptions", [])}),
                    media_type="application/json")


@app.post("/etat/reinitialiser")
async def etat_reinitialiser(req: Request):
    """Sortir de l'arrêt fermé quand l'état de la box est illisible (code exigé)."""
    s, redir = exiger(req)
    if redir:
        return redir
    f = await formulaire(req)
    ok = False
    if csrf_ok(req, f, s):
        ok = bool((await action_sensible(req, s, f, "etat_reinitialiser", {}, delai=60)).get("ok"))
    return RedirectResponse("/?etat=" + ("reinitialise" if ok else "erreur"), 303)


@app.post("/isoler")
async def isoler(req: Request):
    s, redir = exiger(req)
    if redir:
        return redir
    f = await formulaire(req)
    if csrf_ok(req, f, s):
        # sans code jusqu'au plafond du service root (ISOLER_SANS_CODE), puis code exigé : /confirmer
        await action_sensible(req, s, f, "isoler", {"ip_cible": f.get("ip", "").strip()[:64]}, delai=60)
    return RedirectResponse(retour_sur(f), 303)

# ---------- réglages
# refus du service root sur « conf » / « ntfy_jeton » montrés en clair ; autre refus = « echec »
ERREURS_REGLAGES = ("ntfy_hote", "ntfy_sujet", "jeton", "echec")


@app.get("/reglages", response_class=HTMLResponse)
def reglages(req: Request):
    s, redir = exiger(req)
    if redir:
        return redir
    c = C.lire_conf()
    ntfy = str(c.get("ALERTE_NTFY", "") or "")
    capi = A.appeler("crowdsec_capi", {"choix": "etat"}, delai=20)   # lecture libre
    stats = A.appeler("stats_anonymes", {"choix": "etat"}, delai=20)   # lecture libre
    q = req.query_params
    # sujet ntfy court = devinable, et le détail des alertes n'y part jamais
    return rendu(req, "reglages.html", s, c=c, ok=req.query_params.get("ok") == "1",
                 erreur_mail=req.query_params.get("e") == "mail", ntfy_court=bool(ntfy) and not C.ntfy_sujet_sur(ntfy),
                 erreur_conf=req.query_params.get("e") if req.query_params.get("e") in ERREURS_REGLAGES else "",
                 capi_choix=capi.get("choix") if capi.get("ok") else "", capi_confirmer=q.get("capi") == "confirmer",
                 stats_choix=stats.get("choix") if stats.get("ok") else "",
                 erreur_stats=q.get("es") if q.get("es") in ("parametre", "echec") else "",
                 erreur_capi=q.get("ec") if q.get("ec") in ("enregistrement", "parametre", "echec") else "")


@app.post("/reglages")
async def reglages_post(req: Request):
    s, redir = exiger(req)
    if redir:
        return redir
    f = await formulaire(req)
    if not csrf_ok(req, f, s):
        return RedirectResponse("/reglages", 303)
    # 15/12/2026 : formulaire complet exigé ; un formulaire tronqué ne vaut JAMAIS « non » ni « courriel vide ».
    # Essai en vrai navigateur : « courriel » ne peut pas servir de marque, un champ VIDE est écarté par
    # parse_qs -> sans courriel d'alerte, plus aucun réglage ne s'enregistrait. Marque = « complet », DERNIER champ.
    if f.get("isolement") not in ("oui", "non") or f.get("zones") not in ("oui", "non") or f.get("complet") != "1":
        return RedirectResponse("/reglages", 303)
    changes, nouveaux = [], {}
    conf = C.lire_conf()
    # STATS_ANONYMES n'est plus ici (formulaire à part, /reglages/stats, action « stats_anonymes »)
    for cle, champ in (("ISOLEMENT_AUTO", "isolement"), ("ZONES_STRICTES", "zones")):
        v = "oui" if f.get(champ) == "oui" else "non"
        if conf.get(cle) != v:
            nouveaux[cle] = v; changes.append(f"{cle}={v}")
    mail = f.get("courriel", "").strip()
    if mail == "" or re.fullmatch(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,180}\.[A-Za-z]{2,24}", mail):
        if conf.get("ALERTE_COURRIEL", "") != mail:
            nouveaux["ALERTE_COURRIEL"] = mail; changes.append("ALERTE_COURRIEL")
    # détail des alertes (machine, adresse, motif) envoyé au service tiers seulement sur choix (défaut : vide)
    detail = "oui" if f.get("alerte_detail") == "oui" else ""
    if str(conf.get("ALERTE_DETAIL", "") or "") != detail:
        nouveaux["ALERTE_DETAIL"] = detail; changes.append(f"ALERTE_DETAIL={detail or 'non'}")
    if "avance" in f:
        for cle, champ, mini, maxi in (("SEUIL_FICHIERS_MINUTE", "seuil_fichiers", 5, 1000),
                                        ("SEUIL_BALAYAGE_CIBLES", "seuil_balayage", 5, 1000)):
            try:
                v = max(mini, min(maxi, int(f.get(champ, ""))))
                if str(v) != conf.get(cle):
                    nouveaux[cle] = str(v); changes.append(f"{cle}={v}")
            except ValueError:
                pass
        lb = " ".join(ip for ip in f.get("liste_blanche", "").split() if C.ipv4(ip))
        if lb != conf.get("LISTE_BLANCHE", ""):
            nouveaux["LISTE_BLANCHE"] = lb; changes.append("LISTE_BLANCHE")
        ntfy = f.get("ntfy", "").strip()
        if f.get("ntfy_generer") == "oui" and re.fullmatch(r"https://[A-Za-z0-9.-]+(:\d+)?/[A-Za-z0-9._/-]*", ntfy):
            # sujet aléatoire (≥ 22 caractères, imprévisible) à la place du dernier élément de l'adresse
            base = ntfy.rstrip("/").rsplit("/", 1)[0] if ntfy.rstrip("/").count("/") > 2 else ntfy.rstrip("/")
            sujet = "ianpf-" + secrets.token_hex(12)
            while not C.ntfy_sujet_sur(base + "/" + sujet):
                sujet = "ianpf-" + secrets.token_hex(12)
            ntfy = base + "/" + sujet
        if ntfy == "" or re.fullmatch(r"https://[A-Za-z0-9.-]+(:\d+)?/[A-Za-z0-9._/-]*", ntfy):
            if ntfy != conf.get("ALERTE_NTFY", ""):
                nouveaux["ALERTE_NTFY"] = ntfy; changes.append("ALERTE_NTFY")
    if changes:
        # écriture root (liste blanche de clés et de valeurs revérifiée par le service d'actions)
        r = await action_sensible(req, s, f, "conf", {"reglages": nouveaux}, delai=30)
        if not r.get("ok"):
            e = r.get("erreur", "")
            return RedirectResponse("/reglages?e=" + (e if e in ERREURS_REGLAGES else "echec"), 303)
        await asyncio.to_thread(A.evenement, "info", "admin", ip_client(req), "msg.config", "administrateur",
                                quoi=", ".join(changes))
        await A.appeler_async("unite", {"op": "restart", "nom": "ianpf-pare-feu"}, delai=150)
        await A.appeler_async("unite", {"op": "restart", "nom": "ianpf-agent"}, delai=150)
    return RedirectResponse("/reglages?ok=1", 303)

# ---------- partage avec la communauté CrowdSec : désactivé par défaut, code exigé pour changer
@app.post("/reglages/crowdsec")
async def reglages_crowdsec(req: Request):
    s, redir = exiger(req)
    if redir:
        return redir
    f = await formulaire(req)
    if not csrf_ok(req, f, s):
        return RedirectResponse("/reglages", 303)
    choix = "oui" if f.get("capi") == "oui" else "non"
    actuel = await A.appeler_async("crowdsec_capi", {"choix": "etat"}, delai=20)
    if actuel.get("ok") and actuel.get("choix") == choix:
        return RedirectResponse("/reglages?ok=1", 303)
    r = await action_sensible(req, s, f, "crowdsec_capi", {"choix": choix}, delai=150)
    if not r.get("ok"):
        e = r.get("erreur", "")
        return RedirectResponse("/reglages?ec=" + (e if e in ("enregistrement", "parametre") else "echec") + "#crowdsec-capi", 303)
    return RedirectResponse("/reglages?ok=1", 303)

# ---------- compteurs anonymes : opt-in ; « oui » et « non » exigent le code (action root « stats_anonymes »)
@app.post("/reglages/stats")
async def reglages_stats(req: Request):
    s, redir = exiger(req)
    if redir:
        return redir
    f = await formulaire(req)
    if not csrf_ok(req, f, s):
        return RedirectResponse("/reglages", 303)
    choix = "oui" if f.get("stats") == "oui" else "non"
    actuel = await A.appeler_async("stats_anonymes", {"choix": "etat"}, delai=20)
    if actuel.get("ok") and actuel.get("choix") == choix:
        return RedirectResponse("/reglages?ok=1", 303)
    r = await action_sensible(req, s, f, "stats_anonymes", {"choix": choix}, delai=30)
    if not r.get("ok"):
        return RedirectResponse("/reglages?es=" + ("parametre" if r.get("erreur") == "parametre" else "echec") + "#stats-anonymes", 303)
    return RedirectResponse("/reglages?ok=1", 303)


# ---------- jeton du serveur ntfy : jamais relu ni réaffiché ; vide = retirer ; code exigé côté root
@app.post("/reglages/ntfy-jeton")
async def reglages_ntfy_jeton(req: Request):
    s, redir = exiger(req)
    if redir:
        return redir
    f = await formulaire(req)
    if not csrf_ok(req, f, s):
        return RedirectResponse("/reglages", 303)
    jeton = str(f.get("jeton", "")).strip()
    if jeton and not re.fullmatch(r"[A-Za-z0-9_-]{8,128}", jeton):
        return RedirectResponse("/reglages?e=jeton#ntfy-jeton", 303)
    r = await action_sensible(req, s, f, "ntfy_jeton", {"jeton": jeton}, delai=30)
    if not r.get("ok"):
        e = r.get("erreur", "")
        return RedirectResponse("/reglages?e=" + (e if e in ERREURS_REGLAGES else "echec") + "#ntfy-jeton", 303)
    return RedirectResponse("/reglages?ok=1", 303)

# ---------- passerelle mail : mode avancé, formulaire à part (un refus ne bloque rien d'autre)
RE_DOMAINE = re.compile(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}")


@app.post("/reglages/passerelle-mail")
async def reglages_passerelle_mail(req: Request):
    s, redir = exiger(req)
    if redir:
        return redir
    f = await formulaire(req)
    if not csrf_ok(req, f, s):
        return RedirectResponse("/reglages", 303)
    actif = "oui" if f.get("passerelle") == "oui" else "non"
    dom = f.get("domaine", "").strip().lower().rstrip(".")
    srv = f.get("serveur", "").strip()
    if (dom and not RE_DOMAINE.fullmatch(dom)) or (srv and not (C.ipv4(srv) and C.interne(srv)))             or (actif == "oui" and not (dom and srv)):   # ouverte = domaine ET serveur interne valides (sinon rien relayé)
        return RedirectResponse("/reglages?e=mail#passerelle-mail", 303)
    conf = C.lire_conf()
    nouveaux = {k: v for k, v in (("MAIL_PASSERELLE", actif), ("DOMAINE_MAIL", dom), ("SERVEUR_MAIL", srv))
                if conf.get(k, "") != v}
    if nouveaux:
        # le service root revérifie clés et valeurs (liste REGLAGES) puis applique (pare-feu, Postfix) ; code exigé
        r = await action_sensible(req, s, f, "conf", {"reglages": nouveaux}, delai=30)
        if not r.get("ok"):
            return RedirectResponse("/reglages?e=mail#passerelle-mail", 303)
        await asyncio.to_thread(A.evenement, "info", "admin", ip_client(req), "msg.config", "administrateur",
                                quoi=", ".join(sorted(nouveaux)))
        await A.appeler_async("unite", {"op": "restart", "nom": "ianpf-pare-feu"}, delai=150)
    return RedirectResponse("/reglages?ok=1#passerelle-mail", 303)

# ---------- assistant IA
# FOURNISSEURS vient de agent/ianpf_action.py (une seule liste) ; ia.json (clé d'API) est root seul :
# l'interface en reçoit une copie SANS la clé, et l'écriture (avec le contrôle anti-SSRF) se fait côté root.
def ia_conf():
    r = A.appeler("ia_lire", delai=10)
    c = r.get("conf") if r.get("ok") and isinstance(r.get("conf"), dict) else {"fournisseur": "aucune", "droits": "lecture"}
    return c, bool(r.get("cle_presente"))


# Liens OFFICIELS « Obtenir ma clé » (ouverts dans un nouvel onglet) ; fournisseurs en ligne = mode avancé seulement
LIENS_CLES = {"mistral": "https://console.mistral.ai/api-keys", "claude": "https://platform.claude.com/settings/keys",
              "chatgpt": "https://platform.openai.com/api-keys", "autre": ""}
RESULTATS_TEST = ("ok", "cle_refusee", "quota", "adresse", "service", "reseau", "cle_absente", "occupe")


def machines_choix(_, exclure=()):
    """Machines connues de l'inventaire (adresse IPv4 du réseau local), pour les listes à choisir (zéro saisie)."""
    out = []
    for ip in sorted(annuaire()["ip"], key=lambda x: tuple(int(n) for n in x.split("."))):
        if _prive(ip) and ip not in exclure:
            i = identite(ip, _)
            out.append({"ip": ip, "nom": i["nom"] or ip})
    return out[:500]


# liste à choisir pour les champs d'adresse (règles, redirections, objets) : machines de l'inventaire, nom + adresse ;
# la saisie libre reste possible (machine pas encore vue), validée comme avant par le service
env.globals["machines_connues"] = pass_context(lambda ctx: machines_choix(ctx.get("_") or (lambda k, **kw: k)))


def ip_poste_valable(ip):
    """L'adresse du navigateur peut-elle être enregistrée comme poste administrateur ? IPv4 du réseau local, pas 127.x."""
    return C.ipv4(ip) and _prive(ip)


@app.get("/ia", response_class=HTMLResponse)
def ia(req: Request):
    s, redir = exiger(req)
    if redir:
        return redir
    r = A.appeler("ia_lire", delai=10)
    c = r.get("conf") if r.get("ok") and isinstance(r.get("conf"), dict) else {"fournisseur": "aucune", "droits": "lecture"}
    cle_presente, cles_presentes = bool(r.get("cle_presente")), [x for x in r.get("cles_presentes", []) if x in FOURNISSEURS]
    branchee = (c.get("fournisseur") or "aucune") != "aucune"
    _ = traducteur(langue_de(req))
    props = [dict(p, machine=identite(p["cible"], _) if C.ipv4(str(p.get("cible", ""))) else None)
             for p in A.lire_json("ia-propositions", []) if isinstance(p, dict) and p.get("statut") == "attente"] if branchee else []
    etat_ia = A.lire_json("ia-etat", {}) if branchee else {}
    rl = A.appeler("ia_locale", {"op": "etat"}, delai=30)
    locale = rl.get("etat") if rl.get("ok") and isinstance(rl.get("etat"), dict) else None
    ad = autodefense_vue(_)
    mon_ip = ip_client(req)
    postes, serveurs = [], []
    if ad:
        reg = ad.get("reglages") or {}
        postes = [identite(x, _) for x in str(reg.get("POSTES_ADMIN", "")).split() if C.ipv4(x)]
        serveurs = [identite(x, _) for x in str(reg.get("SERVEURS_CRITIQUES", "")).split() if C.ipv4(x)]
    test = req.query_params.get("test", "")
    return rendu(req, "ia.html", s, c=c, cle_presente=cle_presente, cles_presentes=cles_presentes, fournisseurs=FOURNISSEURS,
                 props=props, etat_ia=etat_ia, branchee=branchee, erreur=req.query_params.get("e", ""), ok=req.query_params.get("ok") == "1",
                 ad=ad, mon_ip=mon_ip, mon_ip_valable=ip_poste_valable(mon_ip), locale=locale,
                 mon_poste=nom_texte(mon_ip, _) if ip_poste_valable(mon_ip) else "",
                 postes=postes, serveurs=serveurs, liens_cles=LIENS_CLES,
                 choix_serveurs=machines_choix(_, exclure={m["ip"] for m in serveurs}) if ad else [],
                 test=test if test in RESULTATS_TEST else "", test_four=req.query_params.get("f", "") if req.query_params.get("f", "") in FOURNISSEURS else "")


@app.post("/ia")
async def ia_post(req: Request):
    s, redir = exiger(req)
    if redir:
        return redir
    f = await formulaire(req)
    if not csrf_ok(req, f, s):
        return RedirectResponse("/ia", 303)
    four = f.get("fournisseur", "aucune")
    if four not in FOURNISSEURS:
        return RedirectResponse("/ia", 303)
    # tout le contrôle est fait côté root (agent/ianpf_action.py, a_ia_conf) :
    # - « locale » : bouclage ou réseau privé seulement (jamais le lien local 169.254.x.x) ;
    # - tout autre fournisseur : https vers un hôte PUBLIC ; refus des adresses de bouclage, lien local,
    #   privées, partagées, réservées, et des noms qui s'y résolvent (anti-SSRF) ;
    # - consentement explicite si le service est hors UE (gardé s'il a déjà été donné pour ce même service) ;
    #   la clé d'API est chiffrée côté root et ne revient jamais à l'interface.
    r = await action_sensible(req, s, f, "ia_conf", {
        "fournisseur": four, "droits": "agir" if f.get("droits") == "agir" else "lecture",
        "adresse": str(f.get("adresse", "")).strip()[:300], "modele": str(f.get("modele", "")).strip()[:100],
        "cle": str(f.get("cle", "")).strip()[:300], "consentement": "oui" if f.get("consentement") == "oui" else "non",
        "ip": ip_client(req)}, delai=120)
    if not r.get("ok"):
        e = r.get("erreur", "")
        return RedirectResponse("/ia?e=" + (e if e in ("adresse", "consentement", "cle") else "adresse"), 303)
    return RedirectResponse("/ia?ok=1", 303)


@app.post("/ia/locale")
async def ia_locale(req: Request):
    """IA locale en un clic. Aucun paramètre n'est transmis au service root hormis l'opération : adresses, empreintes
    et modèle viennent du fichier épinglé de la version et du matériel (agent/ianpf_ia_locale.py)."""
    s, redir = exiger(req)
    if redir:
        return redir
    f = await formulaire(req)
    if not csrf_ok(req, f, s):
        return RedirectResponse("/ia", 303)
    op = str(f.get("op", ""))
    if op not in ("installer", "annuler", "desinstaller"):
        return RedirectResponse("/ia", 303)
    if op in ("installer", "desinstaller"):   # téléchargement de plusieurs Go / libérer le port du moteur : code redemandé
        r = await action_sensible(req, s, f, "ia_locale", {"op": op, "ip": ip_client(req)}, delai=120)
    else:                      # annuler : arrêter un téléchargement, jamais de code
        r = await A.appeler_async("ia_locale", {"op": op, "ip": ip_client(req)}, delai=300)
    if not r.get("ok"):
        e = str(r.get("erreur", ""))
        return RedirectResponse("/ia?e=il_" + (e if re.fullmatch(r"[a-z_]{1,20}", e) else "interne") + "#ia-locale", 303)
    return RedirectResponse("/ia#ia-locale", 303)


@app.post("/ia/service")
async def ia_service(req: Request):
    """Service en ligne (mode avancé) : « Tester » (vrai appel minimal, sans code) ou « Utiliser ce service »
    (enregistrement : code redemandé ; clé chiffrée côté root, jamais réaffichée)."""
    s, redir = exiger(req)
    if redir:
        return redir
    f = await formulaire(req)
    if not csrf_ok(req, f, s):
        return RedirectResponse("/ia", 303)
    four, op = str(f.get("fournisseur", "")), str(f.get("op", ""))
    if four not in ("mistral", "claude", "chatgpt", "autre") or op not in ("tester", "utiliser"):
        return RedirectResponse("/ia", 303)
    cle = str(f.get("cle", "")).strip()[:300]
    adresse = str(f.get("adresse", "")).strip()[:300] if four == "autre" else ""
    if op == "tester":
        r = await A.appeler_async("ia_tester", {"fournisseur": four, "cle": cle, "adresse": adresse, "ip": ip_client(req)}, delai=40)
        res = r.get("resultat") if r.get("ok") else r.get("erreur", "service")
        res = res if res in RESULTATS_TEST else "service"
        return RedirectResponse(f"/ia?test={res}&f={four}#service-{four}", 303)
    actuel = A.appeler("ia_lire", delai=10).get("conf") or {}
    r = await action_sensible(req, s, f, "ia_conf", {
        "fournisseur": four, "droits": "agir" if actuel.get("droits") == "agir" else "lecture",
        "adresse": adresse, "modele": str(f.get("modele", "")).strip()[:100], "cle": cle,
        "consentement": "oui" if f.get("consentement") == "oui" else "non", "ip": ip_client(req)}, delai=120)
    if not r.get("ok"):
        e = r.get("erreur", "")
        return RedirectResponse("/ia?e=" + (e if e in ("adresse", "consentement", "cle") else "adresse") + f"&f={four}#service-{four}", 303)
    return RedirectResponse("/ia?ok=1", 303)


# ---------- autodéfense autonome (docs/IA-AUTONOME.md) : tout est revalidé côté root (action « autodefense »)
OPS_AD_UI = {"activer", "desactiver", "suspendre", "reprendre", "annuler", "annuler_un", "confirmer", "reglages",
             "poste_ajouter", "poste_retirer", "serveur_ajouter", "serveur_retirer"}


def autodefense_vue(_):
    r = A.appeler("autodefense", {"op": "etat"}, delai=30)
    if not r.get("ok"):
        return None
    for a in r.get("en_cours", []):
        a["machine"] = identite(a["cible"], _) if C.ipv4(str(a.get("cible", ""))) else None
    journal = []
    for l in reversed(A.dernieres_lignes("ia-autodefense", 40)):
        try:
            d = json.loads(l)
        except ValueError:
            continue
        if isinstance(d, dict):
            journal.append({k: str(d.get(k, ""))[:300] for k in ("t", "action", "cible", "resultat", "motif", "raison", "echeance")})
    r["journal"] = journal[:30]
    return r


@app.post("/ia/autodefense")
async def ia_autodefense(req: Request):
    s, redir = exiger(req)
    if redir:
        return redir
    f = await formulaire(req)
    if not csrf_ok(req, f, s):
        return RedirectResponse("/ia", 303)
    op = str(f.get("op", ""))
    if op not in OPS_AD_UI:
        return RedirectResponse("/ia", 303)
    p = {"op": op, "ip": ip_client(req)}
    if op in ("annuler_un", "confirmer"):
        p["cible"] = str(f.get("cible", "")).strip()[:253]
    if op == "reglages":
        p["reglages"] = {k: " ".join(str(f.get(k, "")).replace(",", " ").split())[:1100]
                         for k in ("POSTES_ADMIN", "SERVEURS_CRITIQUES")}
        if "POSTES_ADMIN_MAC" in f:   # « ip=mac ip=mac », minuscules (format revérifié côté root)
            couples = " ".join(str(f.get("POSTES_ADMIN_MAC", "")).lower().replace(",", " ").split())[:1500]
            if couples and not re.fullmatch(r"(\d{1,3}(\.\d{1,3}){3}=([0-9a-f]{2}:){5}[0-9a-f]{2})( \d{1,3}(\.\d{1,3}){3}=([0-9a-f]{2}:){5}[0-9a-f]{2})*", couples):
                return RedirectResponse("/ia?e=reglage#autodefense", 303)
            p["reglages"]["POSTES_ADMIN_MAC"] = couples
    if op in ("poste_ajouter", "poste_retirer", "serveur_ajouter", "serveur_retirer"):
        # boutons « Ajouter mon poste » (adresse du navigateur qui affiche la page), « Retirer », liste des machines
        # connues : la liste complète est recalculée ici puis envoyée en « reglages » (revalidée côté root, code exigé)
        actuel = await A.appeler_async("autodefense", {"op": "etat"}, delai=30)
        reg = actuel.get("reglages") or {} if actuel.get("ok") else {}
        cle = "POSTES_ADMIN" if op.startswith("poste") else "SERVEURS_CRITIQUES"
        liste = [x for x in str(reg.get(cle, "")).split() if C.ipv4(x)]
        cible = ip_client(req) if op == "poste_ajouter" else str(f.get("cible", "")).strip()[:45]
        if not C.ipv4(cible) or (op == "poste_ajouter" and not ip_poste_valable(cible)):
            return RedirectResponse("/ia?e=reglage#autodefense", 303)
        liste = [x for x in liste if x != cible] + ([cible] if op.endswith("ajouter") else [])
        p = {"op": "reglages", "ip": ip_client(req), "reglages": {cle: " ".join(liste[:64])}}
        if cle == "POSTES_ADMIN" and "POSTES_ADMIN_MAC" in reg:
            # adresse matérielle relevée avec l'IP (« ip=mac »), l'exemption IA n'est accordée que si les deux
            # concordent (contrôle côté root). Envoyé seulement si le service root connaît déjà ce réglage.
            couples = dict(x.split("=", 1) for x in str(reg.get("POSTES_ADMIN_MAC", "")).split() if "=" in x)
            mac = str((annuaire()["ip"].get(cible) or {}).get("mac", "")).lower() if op.endswith("ajouter") else ""
            couples = {ip: m for ip, m in couples.items() if ip in liste and ip != cible}
            if mac:
                couples[cible] = mac
            p["reglages"]["POSTES_ADMIN_MAC"] = " ".join(f"{ip}={m}" for ip, m in list(couples.items())[:64])
    if op in ("suspendre", "desactiver", "confirmer"):   # retirer du pouvoir à l'IA : jamais de code, effet immédiat
        r = await A.appeler_async("autodefense", p, delai=60)
    else:                                                # donner du pouvoir à l'IA ou libérer : code redemandé
        r = await action_sensible(req, s, f, "autodefense", p, delai=60)
    if not r.get("ok"):
        e = r.get("erreur", "")
        return RedirectResponse("/ia?e=" + (e if e in ("ia_absente", "reglage") else "ad") + "#autodefense", 303)
    return RedirectResponse("/ia?ok=1#autodefense", 303)


@app.post("/ia/proposition")
async def ia_proposition(req: Request):
    s, redir = exiger(req)
    if redir:
        return redir
    f = await formulaire(req)
    if not csrf_ok(req, f, s):
        return RedirectResponse("/ia", 303)
    # exécuté par le service d'actions (écriture des règles, « suricata -T » jusqu'à 120 s, rechargement) ;
    # l'attente se fait hors de la boucle d'événements : l'interface ne gèle plus
    ident = str(f.get("id", ""))[:32]
    if re.fullmatch(r"[0-9a-f]{12}", ident):
        # accepter (isoler, bloquer une adresse, ajouter une règle) = action SENSIBLE : code exigé ;
        # refuser une proposition : sans code
        await action_sensible(req, s, f, "ia_decision", {"id": ident, "accepter": f.get("decision") == "accepter"}, delai=200)
    return RedirectResponse("/ia", 303)


@app.get("/guide", response_class=HTMLResponse)
def guide(req: Request):
    s, redir = exiger(req)
    if redir:
        return redir
    lang = langue_de(req)
    p = os.path.join(ICI, "guides", f"{lang}.html")
    if not os.path.exists(p):
        p = os.path.join(ICI, "guides", "en.html")
    if not os.path.exists(p):
        p = os.path.join(ICI, "guide.html")
    from markupsafe import Markup
    return rendu(req, "guide.html", s, contenu=Markup(open(p, encoding="utf-8").read()))


# ------------------------------------------------------------------ modules
# Chaque fichier ui/modules/<nom>.py définit :
#   MENU = [("/chemin", "cle.de.traduction")]      (facultatif)
#   def brancher(app, o): ...                       (déclare ses routes)
# « o » donne les outils communs ; un module n'importe jamais ce fichier.
import importlib.util, types
# Un module n'appelle jamais systemctl (écriture), systemd-run, nft ni C.ecrire_conf / C.evenement :
# il passe par o.action / o.action_async / o.evenement (service d'actions, liste fermée).
OUTILS = types.SimpleNamespace(motif=motif_traduit, nombre=nombre, date=date_locale, identite=identite,
                               nom_texte=nom_texte, services=services_etat, rendu=rendu, exiger=exiger, formulaire=formulaire, csrf_ok=csrf_ok,
                               action_sensible=action_sensible, action_sensible_sync=action_sensible_sync,
                               ip_client=ip_client, traducteur=traducteur, langue_de=langue_de, C=C,
                               HTMLResponse=HTMLResponse, RedirectResponse=RedirectResponse, Response=Response,
                               Request=Request, action=A.appeler, action_async=A.appeler_async, evenement=A.evenement,
                               lire_json=A.lire_json, lire_texte=A.lire_texte, derniers=A.dernieres_lignes,
                               lire_evenements=A.lire_evenements, charger_etat=A.charger_etat)
_dossier_modules = os.path.join(ICI, "modules")
if os.path.isdir(_dossier_modules):
    for _f in sorted(os.listdir(_dossier_modules)):
        if re.fullmatch(r"[a-z0-9_]+\.py", _f):
            _spec = importlib.util.spec_from_file_location("ianpf_module_" + _f[:-3], os.path.join(_dossier_modules, _f))
            _m = importlib.util.module_from_spec(_spec)
            _spec.loader.exec_module(_m)
            _m.brancher(app, OUTILS)
            MENU_MODULES.extend(entree_menu(t) for t in getattr(_m, "MENU", []))


def verifier_separation():
    """Refus de démarrer en root, ou sans le service d'actions : après une mise à jour posée sans les
    nouvelles unités (utilisateur ianpf-ui, ianpf-action), l'interface redémarre en boucle et
    « ianpf-maj » revient seul à la version précédente au lieu de laisser une interface inutilisable."""
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        raise SystemExit("ianpf-ui : refus de tourner en root (relancer install.sh : utilisateur ianpf-ui, unité ianpf-action)")
    for _i in range(20):
        if A.appeler("ping", delai=5).get("ok"):
            return
        time.sleep(1)
    raise SystemExit("ianpf-ui : service d'actions injoignable (" + A.SOCKET + ")")


if __name__ == "__main__":
    import uvicorn
    verifier_separation()
    c = C.lire_conf()
    uvicorn.run(app, host=c.get("UI_ECOUTE", "127.0.0.1"), port=int(c.get("UI_PORT", "8443")),
                ssl_keyfile="/etc/ianpf/tls/cle.pem", ssl_certfile="/etc/ianpf/tls/cert.pem",
                log_level="warning", server_header=False, proxy_headers=False,
                limit_concurrency=128, timeout_keep_alive=5)   # connexions muettes bornées
