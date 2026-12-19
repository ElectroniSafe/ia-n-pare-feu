# IA-N Pare-feu — module « Abonnement » (page /abonnement) : service FACULTATIF d'ElectroniSafe, sans espace client.
# Tout se fait ici (contrat du portail du 11/12/2026) : voir les offres, payer sur la page Stripe Checkout (ouverte
# dans un NOUVEL ONGLET du navigateur de l'administrateur, jamais par la box), licence récupérée seule, arrêter ou
# reprendre le renouvellement mensuel, saisir une clé déjà obtenue (« J'ai déjà une clé »).
# L'interface ne parle JAMAIS au portail : elle demande au service d'actions root (action « abonnement ») qui lance
# agent/ianpf_abonnement.py dans une unité passagère placée dans l'espace réseau de la box.
# AUCUN prix ni aucune offre ici : tout vient de la réponse « offres » du portail, à la demande de l'administrateur.
# AUCUNE requête à l'affichage de la page : l'état montré est le dernier état local ; le portail n'est contacté que
# par un bouton. Payer, résilier, reprendre, saisir une clé : code à 6 chiffres (SENSIBLES côté root).
# Licence : GPL-3.0-or-later
import asyncio, re, time
from fastapi import Request

MENU = [("/abonnement", "abo.menu", "avance")]
OFFRES = ("mois", "an", "2ans")
RE_LICENCE = re.compile(r"[A-Z0-9]{4,8}(-[A-Z0-9]{4,8}){2,6}")
RE_CHECKOUT = re.compile(r"https://checkout\.stripe\.com/[A-Za-z0-9/#%._~=?&-]{1,900}")
OFFRES_VALIDITE_S = 3600          # au-delà, les prix affichés sont redemandés (bouton)
ATTENTE_S = 20                    # l'interface attend la fin d'une opération courte avant de réafficher
MESSAGES = {"lancee": "ok", "erreur": "erreur", "licence": "erreur", "occupe": "attention", "ok": "ok"}


def _d(v):
    return v if isinstance(v, dict) else {}


def brancher(app, o):
    def aller(m=""):
        return o.RedirectResponse("/abonnement" + (f"?m={m}" if m else ""), 303)

    async def formulaire_ok(req):
        s, redir = o.exiger(req)
        if redir:
            return None, None, redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return None, None, aller("erreur")
        return s, f, None

    async def lancer(req, s, f, op, sensible=False, **p):
        avant = _d((await o.action_async("abonnement", {"op": "lire"}, delai=15)).get("etat")).get("operation")
        if sensible:
            r = await o.action_sensible(req, s, f, "abonnement", {"op": op, **p}, delai=60)
        else:
            r = await o.action_async("abonnement", {"op": op, **p}, delai=60)
        if not r.get("ok"):
            e = r.get("erreur", "")
            return e if e in ("licence", "occupe") else "erreur"
        # opération courte : on attend son résultat pour l'afficher tout de suite ; paiement : l'adresse Stripe
        # arrive en quelques secondes (nouveau résultat noté), le suivi continue ensuite dans son unité
        fin = time.monotonic() + ATTENTE_S
        while time.monotonic() < fin:
            await asyncio.sleep(0.5)
            r = await o.action_async("abonnement", {"op": "lire"}, delai=15)
            if _d(r.get("etat")).get("operation") != avant and (op == "paiement" or not r.get("en_cours")):
                break
        return ""

    @app.get("/abonnement")
    def page(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        r = o.action("abonnement", {"op": "lire"}, delai=15)   # fichier local : AUCUNE requête au portail
        e = _d(r.get("etat"))
        maintenant = time.time()
        of = _d(e.get("offres"))
        offres_fraiches = bool(of) and maintenant - float(of.get("quand", 0) or 0) < OFFRES_VALIDITE_S
        ab = _d(e.get("abonnement"))
        pa = _d(e.get("paiement"))
        suivi = bool(r.get("suivi")) and float(e.get("suivi_jusqu", 0) or 0) > maintenant
        url_paiement = str(pa.get("url", "")) if suivi and RE_CHECKOUT.fullmatch(str(pa.get("url", ""))) else ""
        # code de récupération : montré UNE fois après la liaison ; demandé explicitement (revue du 17/12, B7)
        pe = o.action("portail_etat", {"montrer_code": True}, delai=15)
        code = str(pe.get("code", ""))
        op = _d(e.get("operation"))
        m = req.query_params.get("m", "")
        # dernier résultat en échec : message clair (clé abo.e_<code>), sinon code brut (abo.e_autre)
        code_err = re.sub(r"[^a-z0-9_-]", "", str(op.get("detail") or op.get("resultat") or ""))[:40]
        cle_err = ""
        if code_err and code_err != "ok":
            t = o.traducteur(o.langue_de(req))
            cle_err = "abo.e_" + code_err if t("abo.e_" + code_err) != "abo.e_" + code_err else "abo.e_autre"
        return o.rendu(req, "abonnement.html", s, erreur_cle=cle_err, erreur_code=code_err,
                       vente=str(of.get("vente", "")) if offres_fraiches else "",
                       offres=[x for x in of.get("offres", []) if isinstance(x, dict) and x.get("code") in OFFRES] if offres_fraiches else [],
                       tva=str(of.get("tva", "")) if offres_fraiches else "",
                       offres_quand=time.strftime("%H:%M", time.localtime(float(of.get("quand", 0) or 0))) if offres_fraiches else "",
                       ab=ab, mensuel=ab.get("offre") == "mois",
                       renouveler=isinstance(ab.get("jours_restants"), int) and ab.get("jours_restants") <= 60,
                       relie=bool(pe.get("relie")), liaison=str(e.get("liaison", "")),
                       code=code if re.fullmatch(r"[A-Z0-9-]{20,40}", code) else "",
                       url_paiement=url_paiement, suivi=suivi, en_cours=bool(r.get("en_cours")),
                       operation={k: re.sub(r"[^a-z0-9_ :-]", "", str(op.get(k, "")))[:40] for k in ("quoi", "resultat", "detail", "quand")},
                       maj=time.strftime("%Y-%m-%d %H:%M", time.localtime(float(e["maj"]))) if isinstance(e.get("maj"), (int, float)) else "",
                                              message=m if m in MESSAGES else "", message_classe=MESSAGES.get(m, ""))

    @app.post("/abonnement/offres")
    async def offres(req: Request):
        s, f, redir = await formulaire_ok(req)
        if redir:
            return redir
        return aller(await lancer(req, s, f, "offres") or "ok")

    @app.post("/abonnement/actualiser")
    async def actualiser(req: Request):
        s, f, redir = await formulaire_ok(req)
        if redir:
            return redir
        return aller(await lancer(req, s, f, "etat") or "ok")

    @app.post("/abonnement/payer")
    async def payer(req: Request):
        s, f, redir = await formulaire_ok(req)
        if redir:
            return redir
        offre = f.get("offre", "")
        if offre not in OFFRES:
            return aller("erreur")
        langue = "fr" if o.langue_de(req) == "fr" else "en"   # pages en français et en anglais seulement
        err = await lancer(req, s, f, "paiement", True, offre=offre, langue=langue)
        return aller(err or "lancee")

    @app.post("/abonnement/resilier")
    async def resilier(req: Request):
        s, f, redir = await formulaire_ok(req)
        if redir:
            return redir
        if f.get("confirmer") != "oui":
            return aller("erreur")
        return aller(await lancer(req, s, f, "resiliation", True) or "ok")

    @app.post("/abonnement/reprendre")
    async def reprendre(req: Request):
        s, f, redir = await formulaire_ok(req)
        if redir:
            return redir
        return aller(await lancer(req, s, f, "reprise", True) or "ok")

    @app.post("/abonnement/cle")
    async def cle(req: Request):
        s, f, redir = await formulaire_ok(req)
        if redir:
            return redir
        licence = re.sub(r"\s", "", f.get("licence", "")).upper()   # contrat § 3 bis : majuscules, sans espaces
        if not RE_LICENCE.fullmatch(licence):
            return aller("licence")
        return aller(await lancer(req, s, f, "activation", True, licence=licence) or "ok")
