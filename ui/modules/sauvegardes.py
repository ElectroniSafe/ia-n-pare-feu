# IA-N Pare-feu — module « Sauvegardes intouchables » (page /sauvegardes).
# L'interface n'appelle JAMAIS btrfs ni Samba : tout passe par /opt/ianpf/bin/ianpf-sauvegardes,
# avec une liste d'arguments validés (aucun shell, aucune chaîne de commande construite).
# Séparation des privilèges : l'interface (utilisateur ianpf-ui) ne lance pas le script elle-même ;
# c'est le service d'actions root (agent/ianpf_action.py, action « sauvegardes ») qui le fait,
# après avoir revalidé l'opération, le nom d'instantané et le mot de passe.
# Les journaux (restauration, instantané raté, disque plein, gel, horloge, dégel) sont écrits par le script.
# Licence : GPL-3.0-or-later
import asyncio, re, threading, time
from fastapi import Request

MENU = [("/sauvegardes", "nav.sauvegardes")]
OUTILS = {}                 # « o » (outils de l'interface), donné par brancher()
UTILISATEUR = "ianpf-sauvegarde"
RE_NOM = re.compile(r"@GMT-\d{4}\.\d{2}\.\d{2}-\d{2}\.\d{2}\.\d{2}")
OCCUPE = threading.Lock()   # une seule opération lourde à la fois (le script a aussi son verrou)
# « instantané maintenant » : au plus 1 par minute (le script le vérifie aussi) ; -inf = jamais (0.0 = démarrage)
INSTANTANE = {"t": float("-inf")}


def _lancer(args, entree=None, delai=60, ctx=None):
    """args[0] = opération (etat, liste, restaurer NOM, instantane --manuel, degeler, mdp) ; entree = mot de passe.
    ctx = (req, session, formulaire) : opération sensible (restaurer, degeler, mdp), le service root exige le
    code à 6 chiffres ; ElevationRequise renvoie vers /confirmer, qui rejoue la demande."""
    p = {"op": args[0]}
    if args[0] == "restaurer":
        p["nom"] = args[1]
    if entree is not None:
        p["mdp"] = entree.rstrip("\n")
    o = OUTILS["o"]
    r = (o.action_sensible_sync(*ctx, "sauvegardes", p, delai=delai + 30) if ctx
         else o.action("sauvegardes", p, delai=delai + 30))
    if not r.get("ok"):
        return (3 if r.get("erreur") == "occupe" and args[0] == "instantane" else 99), ""
    rc = r.get("rc", 99)
    return (rc if isinstance(rc, int) else 99), str(r.get("sortie", ""))


def _etat():
    _rc, out = _lancer(["etat"], delai=20)
    e = {}
    for ligne in out.splitlines():
        m = re.fullmatch(r"([a-z_]{1,20})=([0-9a-z]{0,20})", ligne.strip())
        if m:
            e[m.group(1)] = m.group(2)
    return e


def _liste():
    _rc, out = _lancer(["liste"], delai=30)
    res = []
    for ligne in out.splitlines():
        p = ligne.split("\t")
        if len(p) == 3 and RE_NOM.fullmatch(p[0]) and p[1].isdigit() and p[2] in ("", "avant-restauration"):
            res.append({"nom": p[0], "quand": time.strftime("%Y-%m-%d %H:%M", time.localtime(int(p[1]))),
                        "avant": p[2] == "avant-restauration"})
    return res[::-1]   # plus récent d'abord


def _go(octets):
    """Gigaoctets (nombre) ; la mise en forme selon la langue se fait dans le gabarit (filtre « nombre »)."""
    try:
        return int(octets) / 1e9
    except ValueError:
        return None


def brancher(app, o):
    OUTILS["o"] = o

    @app.get("/sauvegardes")
    def sauvegardes(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        e = _etat()
        liste = _liste() if e.get("monte") == "oui" else []
        q = req.query_params
        avant = q.get("avant", "")
        pct = int(e["pct"]) if e.get("pct", "").isdigit() else 0
        seuil = int(e["seuil"]) if e.get("seuil", "").isdigit() else 85
        gel = e.get("gel", "") if e.get("gel", "") in ("rancon", "recul", "saut") else ""
        gel_quand = (time.strftime("%Y-%m-%d %H:%M", time.localtime(int(e["gel_t"])))
                     if e.get("gel_t", "").isdigit() else "?")
        nombre = lambda k: e.get(k, "") if e.get(k, "").isdigit() else "?"
        return o.rendu(req, "sauvegardes.html", s, e=e, liste=liste, pret=e.get("monte") == "oui",
                       total=_go(e.get("total", "")), utilise=_go(e.get("utilise", "")), pct=pct, plein=pct > seuil,
                       partage="\\\\" + o.C.lire_conf().get("BOX_IP", "?") + "\\sauvegardes", utilisateur=UTILISATEUR,
                       gel=gel, gel_quand=gel_quand, gel_n=nombre("gel_n"), gel_total=nombre("gel_total"),
                       gel_minutes=nombre("gel_minutes"), mois=int(e["mois"]) if e.get("mois", "").isdigit() else 0,
                       min_jours=nombre("min_jours"), reserve_go=nombre("reserve_go"),
                       ok=q.get("ok", "") if q.get("ok", "") in ("restaure", "instantane", "mdp", "degel") else "",
                       erreur=q.get("e", "") if q.get("e", "") in ("echec", "confirmer", "mdp", "trop_tot") else "",
                       avant=avant if RE_NOM.fullmatch(avant) else "")

    @app.post("/sauvegardes/restaurer")
    async def sauvegardes_restaurer(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return o.RedirectResponse("/sauvegardes", 303)
        nom = f.get("nom", "")
        if not RE_NOM.fullmatch(nom):
            return o.RedirectResponse("/sauvegardes?e=echec", 303)
        if f.get("confirmer") != "oui":
            return o.RedirectResponse("/sauvegardes?e=confirmer", 303)
        if not OCCUPE.acquire(blocking=False):
            return o.RedirectResponse("/sauvegardes?e=echec", 303)
        try:
            rc, out = await asyncio.to_thread(_lancer, ["restaurer", nom], None, 900, (req, s, f))
        finally:
            OCCUPE.release()
        m = re.search(r"(?m)^avant=(@GMT-[0-9.\-]{19})$", out)
        if rc != 0 or not m:
            return o.RedirectResponse("/sauvegardes?e=echec", 303)
        return o.RedirectResponse("/sauvegardes?ok=restaure&avant=" + m.group(1), 303)

    @app.post("/sauvegardes/instantane")
    async def sauvegardes_instantane(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return o.RedirectResponse("/sauvegardes", 303)
        if not OCCUPE.acquire(blocking=False):
            return o.RedirectResponse("/sauvegardes?e=trop_tot", 303)
        try:
            if time.monotonic() - INSTANTANE["t"] < 60:
                return o.RedirectResponse("/sauvegardes?e=trop_tot", 303)
            INSTANTANE["t"] = time.monotonic()
            rc, _out = await asyncio.to_thread(_lancer, ["instantane", "--manuel"], None, 300)
        finally:
            OCCUPE.release()
        if rc == 3:
            return o.RedirectResponse("/sauvegardes?e=trop_tot", 303)
        return o.RedirectResponse("/sauvegardes?ok=instantane" if rc == 0 else "/sauvegardes?e=echec", 303)

    @app.post("/sauvegardes/degeler")
    async def sauvegardes_degeler(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return o.RedirectResponse("/sauvegardes", 303)
        if f.get("confirmer") != "oui":
            return o.RedirectResponse("/sauvegardes?e=confirmer", 303)
        rc, _out = await asyncio.to_thread(_lancer, ["degeler"], None, 120, (req, s, f))   # journalisé par le script
        return o.RedirectResponse("/sauvegardes?ok=degel" if rc == 0 else "/sauvegardes?e=echec", 303)

    @app.post("/sauvegardes/mdp")
    async def sauvegardes_mdp(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return o.RedirectResponse("/sauvegardes", 303)
        m1, m2 = f.get("mdp", ""), f.get("mdp2", "")
        if m1 != m2 or not 12 <= len(m1) <= 128 or any(ord(c) < 32 or ord(c) == 127 for c in m1):
            return o.RedirectResponse("/sauvegardes?e=mdp", 303)
        rc, _out = await asyncio.to_thread(_lancer, ["mdp"], m1 + "\n", 60, (req, s, f))   # journalisé par le script
        return o.RedirectResponse("/sauvegardes?ok=mdp" if rc == 0 else "/sauvegardes?e=mdp", 303)
