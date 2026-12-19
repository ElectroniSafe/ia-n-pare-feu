# IA-N Pare-feu — module « Filtrage web » (page /web) : filtrage par catégories via le DNS de la box.
# Politiques par zone (catégories bloquées toujours ou selon des horaires, listes blanche et noire),
# test « ce domaine est-il bloqué pour cette politique ? », statistiques AGRÉGÉES, réglages de réponse
# (NXDOMAIN ou page HTTP) et du journal nominatif (désactivé par défaut), attribution des listes UT1.
# Séparation des privilèges : l'interface (ianpf-ui) ne lit ni n'écrit aucun fichier du filtrage ; tout passe
# par le service root (agent/ianpf_action.py, action « web », revalidée dans agent/ianpf_categories.py:action).
# Opérations qui changent la politique = SENSIBLES (code à 6 chiffres).
# Licence : GPL-3.0-or-later
import asyncio, ipaddress, re

MENU = [("/web", "web.menu", "avance")]
OKS = ("enregistre", "supprime", "reglages", "maj", "attente")
ERREURS = ("echec", "reseau", "domaine", "horaires", "conflit", "liste", "zone", "nom", "identifiant", "confirmer",
           "trop_tot", "categorie", "politique", "parametre")
RE_ID = re.compile(r"[a-z][a-z0-9_]{0,15}")
RE_NOM = re.compile(r"[^\x00-\x1f<>\"'`\\]{1,40}")
RE_PLAGE = re.compile(r"\s*([1-7](?:\s*[-,]\s*[1-7])*)\s+((?:\d{2}:\d{2}-\d{2}:\d{2}\s*)+)")
# modèles d'horaires : l'installateur choisit, il ne tape rien (« perso » pour les cas particuliers)
MODELES = {
    "bureau": [{"jours": [1, 2, 3, 4, 5], "debut": "09:00", "fin": "12:00"},
               {"jours": [1, 2, 3, 4, 5], "debut": "14:00", "fin": "18:00"}],
    "journee": [{"jours": [1, 2, 3, 4, 5], "debut": "08:00", "fin": "18:00"}],
    "ecole": [{"jours": [1, 2, 4, 5], "debut": "08:00", "fin": "17:00"}, {"jours": [3], "debut": "08:00", "fin": "12:00"}],
}


def jours_texte(jours):
    """[1, 2, 3, 4, 5] -> « 1-5 » ; [1, 3] -> « 1,3 »."""
    j, out, i = sorted(jours), [], 0
    while i < len(j):
        k = i
        while k + 1 < len(j) and j[k + 1] == j[k] + 1:
            k += 1
        out.append(f"{j[i]}-{j[k]}" if k > i + 1 else ",".join(str(x) for x in j[i:k + 1]))
        i = k + 1
    return ",".join(out)


def plages_texte(plages):
    return "\n".join(f"{jours_texte(p['jours'])} {p['debut']}-{p['fin']}" for p in plages)


def lire_plages(texte):
    """« 1-5 09:00-12:00 14:00-18:00 » (une ligne par groupe de jours) -> liste de plages ; None si illisible."""
    out = []
    for ligne in str(texte or "").splitlines()[:14]:
        if not ligne.strip():
            continue
        m = RE_PLAGE.fullmatch(ligne)
        if not m:
            return None
        jours = set()
        for morceau in re.split(r"\s*,\s*", m.group(1)):
            a, _, b = morceau.partition("-")
            a, b = int(a), int(b or a)
            if a > b:
                return None
            jours.update(range(a, b + 1))
        for h in m.group(2).split():
            d, f = h.split("-")
            out.append({"jours": sorted(jours), "debut": d, "fin": f})
    return out


def modele_de(plages):
    for k, v in MODELES.items():
        if plages == v:
            return k
    return "perso" if plages else "bureau"


def liste(texte, maxi=1000):
    return [x for x in re.split(r"[\s,;]+", str(texte or "")) if x][:maxi]


def reseaux(texte):
    out = []
    for x in liste(texte, 256):
        try:
            out.append(str(ipaddress.ip_network(x, strict=False)))
        except ValueError:
            return None
    return out


def brancher(app, o):

    def page(req, s, test=None, erreur_test=""):
        r = o.action("web", {"op": "etat"}, delai=20)
        q = req.query_params
        base = dict(ok=q.get("ok", "") if q.get("ok", "") in OKS else "",
                    erreur=q.get("e", "") if q.get("e", "") in ERREURS else "", test=test, erreur_test=erreur_test,
                    modeles=MODELES, plages_texte=plages_texte, modele_de=modele_de)
        if not r.get("ok"):
            return o.rendu(req, "web.html", s, indisponible=True, politiques=[], catalogue=[], zones=[], stats7={},
                           stats30={}, etat={}, attribution={}, reponse="nxdomain", journal={"actif": False, "jours": 7},
                           mode_pont=True, maxi=1, journal_lignes=0, **base)
        stats30 = r.get("stats30", {})
        maxi = max([n for cats in stats30.values() for n in cats.values()] or [1])
        return o.rendu(req, "web.html", s, indisponible=False, politiques=r.get("politiques", []),
                       catalogue=r.get("catalogue", []), zones=r.get("zones", []), stats7=r.get("stats7", {}),
                       stats30=stats30, etat=r.get("etat", {}), attribution=r.get("attribution", {}),
                       reponse=r.get("reponse", "nxdomain"), journal=r.get("journal_nominatif", {"actif": False, "jours": 7}),
                       mode_pont=r.get("mode_pont", True), maxi=maxi, journal_lignes=r.get("journal_lignes", 0), **base)

    async def entree(req):
        s, redir = o.exiger(req)
        if redir:
            return None, None, redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return None, None, o.RedirectResponse("/web", 303)
        return s, f, None

    def suite(r, ok):
        if r.get("ok"):
            return o.RedirectResponse(f"/web?ok={'attente' if r.get('occupe') else ok}", 303)
        e = r.get("erreur", "echec")
        return o.RedirectResponse("/web?e=" + (e if e in ERREURS else "echec"), 303)

    @app.get("/web")
    def web(req: o.Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        return page(req, s)

    @app.post("/web/politique")
    async def web_politique(req: o.Request):
        s, f, redir = await entree(req)
        if redir:
            return redir
        pid = f.get("id", "").strip()
        if not RE_ID.fullmatch(pid):
            return o.RedirectResponse("/web?e=identifiant", 303)
        nom = f.get("nom", "").strip() or pid
        if not RE_NOM.fullmatch(nom):
            return o.RedirectResponse("/web?e=nom", 303)
        nets = reseaux(f.get("reseaux", ""))
        if nets is None:
            return o.RedirectResponse("/web?e=reseau", 303)
        cats = {k[4:]: v for k, v in f.items() if k.startswith("cat_") and v in ("toujours", "horaire")}
        modele = f.get("modele", "bureau")
        plages = MODELES.get(modele) if modele != "perso" else lire_plages(f.get("horaires", ""))
        if plages is None:
            return o.RedirectResponse("/web?e=horaires", 303)
        if "horaire" not in cats.values():
            plages = []
        pol = {"id": pid, "nom": nom, "zones": [k[5:] for k, v in f.items() if k.startswith("zone_") and v == "1"][:32],
               "reseaux": [] if pid == "defaut" else nets, "categories": cats, "horaires": plages,
               "blanche": liste(f.get("blanche", "")), "noire": liste(f.get("noire", ""))}
        if pid == "defaut":
            pol["zones"] = []
        r = await o.action_sensible(req, s, f, "web", {"op": "politique", "politique": pol}, delai=30)
        return suite(r, "enregistre")

    @app.post("/web/supprimer")
    async def web_supprimer(req: o.Request):
        s, f, redir = await entree(req)
        if redir:
            return redir
        pid = f.get("id", "")
        if not RE_ID.fullmatch(pid) or pid == "defaut":
            return o.RedirectResponse("/web?e=identifiant", 303)
        if f.get("confirmer") != "oui":
            return o.RedirectResponse("/web?e=confirmer", 303)
        r = await o.action_sensible(req, s, f, "web", {"op": "supprimer", "id": pid}, delai=30)
        return suite(r, "supprime")

    @app.post("/web/reglages")
    async def web_reglages(req: o.Request):
        s, f, redir = await entree(req)
        if redir:
            return redir
        try:
            jours = min(30, max(1, int(f.get("journal_jours", "7"))))
        except ValueError:
            jours = 7
        p = {"op": "reglages", "reponse": "page" if f.get("reponse") == "page" else "nxdomain",
             "journal_actif": f.get("journal_actif") == "1", "journal_jours": jours}
        if p["journal_actif"] and f.get("journal_base") != "oui":
            return o.RedirectResponse("/web?e=confirmer", 303)
        r = await o.action_sensible(req, s, f, "web", p, delai=30)
        return suite(r, "reglages")

    @app.post("/web/tester")
    async def web_tester(req: o.Request):
        s, f, redir = await entree(req)
        if redir:
            return redir
        pid, dom = f.get("politique", ""), f.get("domaine", "").strip()[:300]
        if not RE_ID.fullmatch(pid) or not dom:
            return page(req, s, erreur_test="domaine")
        r = await o.action_async("web", {"op": "tester", "politique": pid, "domaine": dom}, delai=60)
        if not r.get("ok"):
            return page(req, s, erreur_test=r.get("erreur", "echec") if r.get("erreur") in ERREURS else "echec")
        return page(req, s, test=r.get("resultat"))

    @app.post("/web/maj")
    async def web_maj(req: o.Request):
        s, f, redir = await entree(req)
        if redir:
            return redir
        r = await o.action_async("web", {"op": "maj"}, delai=20)
        if r.get("ok"):
            await asyncio.to_thread(o.evenement, "info", "admin", o.ip_client(req), "msg.config", "administrateur",
                                    quoi="web")
        return suite(r, "maj")
