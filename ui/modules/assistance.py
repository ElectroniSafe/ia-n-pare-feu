# IA-N Pare-feu — module « Assistance ElectroniSafe » (page /assistance), service payant facultatif.
# L'interface ne parle JAMAIS au serveur d'assistance : tout passe par le service d'actions root (action
# « assistance », agent/ianpf_assistance.py). Autoriser et accepter une demande importante exigent le code à
# 6 chiffres (actions SENSIBLES) ; refuser et arrêter l'assistance sont immédiats et sans code.
# Avant d'autoriser, le client voit le paquet EXACT qui partira en premier, et son empreinte : l'autorisation
# porte sur ce paquet-là (un paquet plus vieux de 30 min, ou différent, est refusé côté root).
# Phase 2 (docs/ASSISTANCE-PAYANTE.md) : ticket payant (abonné : paiement par le portail ; non abonné : code à usage
# unique), intégrité de la version affichée AVANT le paiement, conversation avec l'assistant IA (messages échappés,
# jamais interprétés), « Parler à un humain », prolongation par bloc avec l'accord du client.
# Licence : GPL-3.0-or-later
import json, re, time
from fastapi import Request

MENU = [("/assistance", "nav.assistance", "avance")]
MESSAGES = {"lancee": "ok", "revoquee": "ok", "erreur": "erreur", "deja": "attention", "non_configure": "erreur",
            "portail": "attention", "apercu": "attention", "occupe": "attention", "lu": "attention", "code": "erreur",
            "cgv": "attention", "reponse_portail": "erreur", "inactive": "attention",
            "ia": "attention", "minimisation": "erreur"}
GITHUB = "https://github.com/ElectroniSafe/ia-n-pare-feu/issues"
RE_CODE = re.compile(r"[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}")
RE_DEMANDE = re.compile(r"d-[a-z2-7]{16}")


def brancher(app, o):
    def aller(m=""):
        return o.RedirectResponse("/assistance" + (f"?m={m}" if m in MESSAGES else ""), 303)

    async def formulaire_ok(req):
        s, redir = o.exiger(req)
        if redir:
            return None, None, redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return None, None, aller("erreur")
        return s, f, None

    def code_erreur(r):
        e = str(r.get("erreur", ""))
        return e if e in MESSAGES else "erreur"

    @app.get("/assistance")
    def page(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        e = o.action("assistance", {"op": "etat"}, delai=20)
        sess = e.get("session") if isinstance(e.get("session"), dict) else {}
        apercu = {}
        if e.get("ok") and e.get("configure") and sess.get("etat") not in ("paiement", "inscription", "active", "cloture"):
            apercu = o.action("assistance", {"op": "apercu"}, delai=120)   # paquet exact, recalculé à l'affichage
        demandes = [d for d in e.get("demandes", []) if isinstance(d, dict)] if isinstance(e.get("demandes"), list) else []
        heure = lambda t: time.strftime("%Y-%m-%d %H:%M", time.localtime(t)) if isinstance(t, (int, float)) else ""
        envoyes = []
        for l in reversed(e.get("envoyes", []) if isinstance(e.get("envoyes"), list) else []):
            try:
                envoyes.append(json.dumps(json.loads(l), ensure_ascii=False, indent=1))
            except (ValueError, TypeError):
                pass
        m = req.query_params.get("m", "")
        integ = o.action("assistance", {"op": "integrite"}, delai=60)
        c = o.C.lire_conf()
        portail_public = (c.get("ASSISTANCE_PORTAIL_URL", "") or "").rstrip("/")
        return o.rendu(req, "assistance.html", s, integrite=integ if integ.get("ok") else {},
                       mention=c.get("ASSISTANCE_MENTION", "HT") if c.get("ASSISTANCE_MENTION", "HT") in ("HT", "TTC") else "HT",
                       github=GITHUB, page_publique=portail_public + "/assistance" if portail_public.startswith(("https://", "http://198.51.100.")) else "",
                       conversation=[x for x in e.get("conversation", []) if isinstance(x, dict)][-200:], ok=bool(e.get("ok")), configure=bool(e.get("configure")),
                       portail=bool(e.get("portail")), session=sess, active=bool(e.get("active")),
                       fin=heure(sess.get("fin")), demandes=demandes,
                       attente=[d for d in demandes if d.get("statut") == "attente_accord"],
                       heure=heure, apercu=apercu.get("paquet") if apercu.get("ok") else None,
                       apercu_json=json.dumps(apercu.get("paquet", {}), ensure_ascii=False, indent=1) if apercu.get("ok") else "",
                       empreinte=str(apercu.get("empreinte", ""))[:64], controle=apercu.get("controle", []),
                       journal=e.get("journal", {}) if isinstance(e.get("journal"), dict) else {},
                       fournisseur=e.get("fournisseur_ia", {}) if isinstance(e.get("fournisseur_ia"), dict) else {},   # audit IA-4
                       envoyes=envoyes, rapports=e.get("rapports", [])[:10] if isinstance(e.get("rapports"), list) else [],
                       message=m if m in MESSAGES else "", message_classe=MESSAGES.get(m, ""))

    @app.post("/assistance/autoriser")
    async def autoriser(req: Request):
        s, f, redir = await formulaire_ok(req)
        if redir:
            return redir
        if f.get("lu") != "oui":
            return aller("lu")
        try:
            niveau, duree = int(f.get("niveau", "1")), int(f.get("duree", "3600"))
        except ValueError:
            return aller("erreur")
        accord = f.get("accord", "chaque")
        if niveau not in (1, 2) or duree not in (3600, 14400, 86400) or accord not in ("chaque", "auto") \
                or not re.fullmatch(r"[0-9a-f]{64}", f.get("empreinte", "")):
            return aller("erreur")
        r = await o.action_sensible(req, s, f, "assistance", {"op": "autoriser", "niveau": niveau, "duree": duree,
                                                              "accord": accord, "empreinte": f["empreinte"]}, delai=60)
        return aller("lancee" if r.get("ok") else code_erreur(r))

    @app.post("/assistance/decision")
    async def decision(req: Request):
        s, f, redir = await formulaire_ok(req)
        if redir:
            return redir
        ident, choix = f.get("id", ""), f.get("choix", "")
        if not RE_DEMANDE.fullmatch(ident) or choix not in ("accorder", "refuser"):
            return aller("erreur")
        if choix == "accorder":
            r = await o.action_sensible(req, s, f, "assistance", {"op": "accorder", "id": ident}, delai=180)
        else:
            r = await o.action_async("assistance", {"op": "refuser", "id": ident}, delai=30)
        return aller("lancee" if r.get("ok") else code_erreur(r))

    @app.post("/assistance/ticket")
    async def ticket(req: Request):
        s, f, redir = await formulaire_ok(req)
        if redir:
            return redir
        if f.get("cgv") != "oui":
            return aller("cgv")
        if f.get("ia") not in ("oui", "non"):   # audit IA-4 : choix avec / sans IA obligatoire, rien par défaut
            return aller("ia")
        code = f.get("code", "").strip().upper()
        texte = f.get("texte", "").strip()
        joindre = f.get("joindre") == "oui"
        if (code and not RE_CODE.fullmatch(code)) or not 10 <= len(texte) <= 4000 \
                or (joindre and not re.fullmatch(r"[0-9a-f]{64}", f.get("empreinte", ""))):
            return aller("erreur")
        r = await o.action_sensible(req, s, f, "assistance", {"op": "ticket", "texte": texte, "joindre": joindre,
                                                              "empreinte": f.get("empreinte", "") if joindre else "", "code": code, "ia": f.get("ia") == "oui"}, delai=120)
        return aller("lancee" if r.get("ok") else code_erreur(r))

    @app.post("/assistance/message")
    async def message(req: Request):
        s, f, redir = await formulaire_ok(req)
        if redir:
            return redir
        humain = f.get("humain") == "oui"
        texte = f.get("texte", "").strip()[:2000]
        if not texte and not humain:
            return aller("erreur")
        r = await o.action_async("assistance", {"op": "message", "texte": texte, "humain": humain}, delai=30)
        return aller("" if r.get("ok") else code_erreur(r))

    @app.post("/assistance/prolonger")
    async def prolonger(req: Request):
        s, f, redir = await formulaire_ok(req)
        if redir:
            return redir
        r = await o.action_sensible(req, s, f, "assistance", {"op": "prolonger"}, delai=60)
        return aller("lancee" if r.get("ok") else code_erreur(r))

    @app.post("/assistance/revoquer")
    async def revoquer(req: Request):
        s, f, redir = await formulaire_ok(req)
        if redir:
            return redir
        r = await o.action_async("assistance", {"op": "revoquer"}, delai=30)   # sans code : retirer un accès
        return aller("revoquee" if r.get("ok") else code_erreur(r))
