# IA-N Pare-feu — module « Système » (pages /systeme, groupe « Système » du menu) :
# journaux distants (syslog), agent SNMP en lecture seule, DNS dynamique, certificat Let's Encrypt
# de l'interface, rapports hebdomadaires et mensuels.
# Chaque fonction est COUPÉE par défaut. L'interface (ianpf-ui, sans droits) ne fait que montrer et
# transmettre : tout passe par le service d'actions root (agent/ianpf_action.py, actions « systeme »
# et « systeme_lire »), qui revalide chaque paramètre (agent/ianpf_systeme.py). Activer, couper,
# changer un réglage ou voir les secrets SNMP exige le code à 6 chiffres (page /confirmer).
# Les secrets (jeton DNS dynamique, secrets SNMP) ne sont jamais renvoyés dans une page sauf la page
# « secrets SNMP », demandée exprès, après le code ; jamais dans une adresse ni un journal.
# Licence : GPL-3.0-or-later
import asyncio, base64, os, re
from fastapi import Request

MENU = [("/systeme", "sys.menu", "avance")]
ONGLETS = [("", "sys.onglet.vue"), ("journaux", "sys.onglet.journaux"), ("snmp", "sys.onglet.snmp"),
           ("ddns", "sys.onglet.ddns"), ("certificat", "sys.onglet.certificat"), ("rapports", "sys.onglet.rapports"),
           ("securite", "sys.onglet.securite")]   # travail CS : Console CrowdSec (routes propres, plus bas)
BRIQUE = {"journaux": "syslog", "snmp": "snmp", "ddns": "ddns", "certificat": "certificat", "rapports": "rapports"}
CATEGORIES = ("securite", "admin", "systeme", "appareils")
FOURNISSEURS = ("duckdns", "dynu", "noip", "ovh", "cloudflare")
DETECTIONS = ("interface", "ipify", "cloudflare", "perso")
HORS_UE = {"duckdns", "dynu", "noip", "cloudflare", "ipify"}
RE_CLE_CONSOLE = re.compile(r"[A-Za-z0-9]{10,64}")   # clé d'enrôlement de la Console CrowdSec (travail CS)
RE_CODE = re.compile(r"[0-9]{6}")
ERREURS_CONSOLE = {"cle", "consentement", "code", "code_utilise", "elevation_bloquee", "capi", "enregistrement", "absent",
                   "echec", "elevation_requise"}
RE_ID = re.compile(r"(hebdo-\d{4}-S\d{2}|mensuel-\d{4}-\d{2}|maintenant-\d{8}-\d{4})")
CODES = ("bg", "cs", "da", "de", "el", "en", "es", "et", "fi", "fr", "ga", "hr", "hu", "it",
         "lt", "lv", "mt", "nl", "pl", "pt", "ro", "sk", "sl", "sv")
ERREURS = {"parametre", "adresse", "clair_internet", "nom", "nom_tls", "port", "transport", "ca", "categories",
           "reseau", "texte", "courriel", "utilisateur", "fournisseur", "zone", "detection", "secret", "methode",
           "conditions", "dns01", "hors_ue", "unites_absentes", "echec", "inactif", "injoignable", "absent", "occupe",
           "refuse", "fichier", "accord"}   # accord : journaux en clair sans la case d'accord (D-SYS-2)
DEFAUT = {   # affichage seulement (service d'actions injoignable, aperçu) : la vraie configuration vient de root
    "syslog": {"actif": False, "hote": "", "port": 6514, "transport": "tls", "nom_tls": "", "categories": ["securite"],
               "suricata": False, "pseudonymiser": True, "ca_perso": False, "pseudo_rotation": "jour", "clair_accord": None},
    "snmp": {"actif": False, "adresse": "", "reseau_admin": "", "utilisateur": "ianpf-supervision", "lieu": "", "contact": ""},
    "ddns": {"actif": False, "fournisseur": "duckdns", "nom": "", "utilisateur": "", "zone": "", "detection": "interface",
             "url_detection": "", "hors_ue": ""},
    "certificat": {"actif": False, "nom": "", "methode": "dns", "courriel": "", "conditions": "", "serveur": "production"},
    "rapports": {"hebdo": False, "mensuel": False, "envoyer": False, "courriel": ""},
    "secrets": {"ddns": False, "snmp": False, "ca_syslog": False},
}


def _jinja():
    """Environnement Jinja propre au rapport (gabarit autonome, sans le cadre de l'interface)."""
    from jinja2 import Environment, FileSystemLoader, select_autoescape
    ici = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return Environment(loader=FileSystemLoader(os.path.join(ici, "gabarits")), autoescape=select_autoescape(["html"]))


def lire_etat(o):
    r = o.action("systeme_lire", {"op": "etat"}, delai=20)
    if not r.get("ok"):
        return {"conf": DEFAUT, "etats": {}, "cert_actuel": {}, "syslog_envoi": [], "envois": [], "adresses": [],
                "box_ip": o.C.lire_conf().get("BOX_IP", ""), "pdf_possible": False, "certbot": False,
                "indisponible": True}
    c = r.get("conf") if isinstance(r.get("conf"), dict) else {}
    for b, d in DEFAUT.items():   # complète ce qui manquerait (affichage seulement)
        c[b] = {**d, **(c.get(b) if isinstance(c.get(b), dict) else {})}
    r["conf"] = c
    return r


def cfg_depuis_formulaire(onglet, f):
    """Formulaire -> paramètres de l'action (le service root revalide TOUT ; ici, seulement la forme)."""
    oui = lambda k: f.get(k) == "oui"
    t = lambda k, n=300: str(f.get(k, ""))[:n].strip()
    if onglet == "journaux":
        return {"actif": oui("actif"), "hote": t("hote", 253), "port": t("port", 5), "transport": t("transport", 8),
                "nom_tls": t("nom_tls", 253), "categories": [c for c in CATEGORIES if oui("cat_" + c)],
                "suricata": oui("suricata"), "pseudonymiser": oui("pseudonymiser"),
                # D-SYS-2 : pseudonymes renouvelés chaque jour (défaut) ou stables ; en clair = accord explicite tracé
                "pseudo_rotation": "aucune" if f.get("pseudo_rotation") == "aucune" else "jour",
                # le service root date et trace lui-même l'accord (auteur, date, évènement sys.msg.syslog_clair_accord)
                "clair_accord": not oui("pseudonymiser") and oui("clair_accord"),
                "ca": str(f.get("ca", ""))[:16000], "ca_systeme": oui("ca_systeme")}
    if onglet == "snmp":
        return {"actif": oui("actif"), "adresse": t("adresse", 15), "reseau_admin": t("reseau_admin", 18),
                "utilisateur": t("utilisateur", 32), "lieu": t("lieu", 64), "contact": t("contact", 64)}
    if onglet == "ddns":
        return {"actif": oui("actif"), "fournisseur": t("fournisseur", 16), "nom": t("nom", 253),
                "utilisateur": t("utilisateur", 128), "zone": t("zone", 253), "detection": t("detection", 16),
                "url_detection": t("url_detection", 300), "secret": str(f.get("secret", ""))[:200].strip(),
                "hors_ue": "oui" if oui("hors_ue") else ""}
    if onglet == "certificat":
        return {"actif": oui("actif"), "nom": t("nom", 253), "methode": t("methode", 8), "courriel": t("courriel", 254),
                "serveur": t("serveur", 16), "conditions": "oui" if oui("conditions") else ""}
    if onglet == "rapports":
        return {"hebdo": oui("hebdo"), "mensuel": oui("mensuel"), "envoyer": oui("envoyer"), "courriel": t("courriel", 254)}
    return {}


def brancher(app, o):

    def page(req, s, onglet, **ctx):
        e = lire_etat(o)
        gabarit = "systeme.html" if not onglet else f"systeme_{onglet}.html"
        q = req.query_params
        return o.rendu(req, gabarit, s, onglets=ONGLETS, onglet=onglet, e=e, c=e["conf"], et=e.get("etats", {}),
                       categories=CATEGORIES, fournisseurs=FOURNISSEURS, detections=DETECTIONS, hors_ue=HORS_UE,
                       ok=q.get("ok", "") if q.get("ok", "") in ("1", "test", "maintenant", "secrets") else "",
                       erreur=ctx.pop("erreur", "") or (q.get("e", "") if q.get("e", "") in ERREURS else ""), **ctx)

    async def strict_etat():
        """GEL-SURICATA : option « inspection stricte » (lecture libre) ; {} si l'état est illisible."""
        t = await o.action_async("inspection_strict", {"choix": "etat"}, delai=20)
        return t if isinstance(t, dict) and t.get("strict") in ("oui", "non") else {}

    @app.get("/systeme")
    async def systeme(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        st = req.query_params.get("strict", "")
        return page(req, s, "", inspection_strict=await strict_etat(),
                    strict_msg=st if st in ("ok", "echec") else "")

    @app.post("/systeme/inspection-strict")
    async def systeme_inspection_strict(req: Request):
        """GEL-SURICATA (10/12/2026) : inspection stricte, DÉSACTIVÉE par défaut ; activer OU couper = code exigé
        (action root « inspection_strict », qui écrit le choix dans le journal)."""
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return o.RedirectResponse("/systeme#systeme-inspection-strict", 303)
        choix = "oui" if f.get("inspection_strict") == "oui" else "non"
        if (await strict_etat()).get("strict") == choix:
            return o.RedirectResponse("/systeme?strict=ok#systeme-inspection-strict", 303)
        r = await o.action_sensible(req, s, f, "inspection_strict", {"choix": choix}, delai=240)
        return o.RedirectResponse(f"/systeme?strict={'ok' if r.get('ok') else 'echec'}#systeme-inspection-strict", 303)

    def route_onglet(onglet):
        async def lire(req: Request):
            s, redir = o.exiger(req)
            if redir:
                return redir
            extra = {}
            if onglet == "rapports":
                r = await o.action_async("systeme_lire", {"op": "rapports"}, delai=20)
                extra["rapports"] = r.get("rapports", []) if r.get("ok") else []
            return page(req, s, onglet, **extra)

        async def ecrire(req: Request):
            s, redir = o.exiger(req)
            if redir:
                return redir
            f = await o.formulaire(req)
            if not o.csrf_ok(req, f, s):
                return o.RedirectResponse("/systeme/" + onglet, 303)
            cfg = cfg_depuis_formulaire(onglet, f)
            if onglet == "journaux" and not cfg["pseudonymiser"] and not cfg["clair_accord"]:
                # D-SYS-2 : décocher « Pseudonymiser » sans cocher l'accord = refus, rien n'est envoyé au service root
                r = {"ok": False, "erreur": "accord"}
            else:
                r = await o.action_sensible(req, s, f, "systeme", {"op": "enregistrer", "brique": BRIQUE[onglet], "cfg": cfg},
                                            delai=60)
            if r.get("ok"):
                return o.RedirectResponse(f"/systeme/{onglet}?ok=1", 303)
            # erreur : la page est rendue avec ce qui a été saisi (jamais les secrets) pour corriger sans tout retaper
            saisie = {k: v for k, v in cfg.items() if k not in ("secret", "ca")}
            err = r.get("erreur", "echec")
            extra = {}
            if onglet == "rapports":
                rr = await o.action_async("systeme_lire", {"op": "rapports"}, delai=20)
                extra["rapports"] = rr.get("rapports", []) if rr.get("ok") else []
            rep = page(req, s, onglet, erreur=err if err in ERREURS else "echec", saisie=saisie, **extra)
            rep.status_code = 400
            return rep
        lire.__name__, ecrire.__name__ = f"systeme_{onglet}", f"systeme_{onglet}_enregistrer"
        app.get(f"/systeme/{onglet}")(lire)
        app.post(f"/systeme/{onglet}")(ecrire)

    async def operation(req, onglet, op, ok="maintenant"):
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return o.RedirectResponse("/systeme/" + onglet, 303)
        r = await o.action_async("systeme", {"op": op}, delai=30)
        if r.get("ok"):
            return o.RedirectResponse(f"/systeme/{onglet}?ok={ok}", 303)
        err = r.get("erreur", "echec")
        return o.RedirectResponse(f"/systeme/{onglet}?e={err if err in ERREURS else 'echec'}", 303)

    @app.post("/systeme/journaux/test")
    async def syslog_test(req: Request):
        return await operation(req, "journaux", "syslog_test", "test")

    @app.post("/systeme/ddns/maintenant")
    async def ddns_maintenant(req: Request):
        return await operation(req, "ddns", "ddns_maintenant")

    @app.post("/systeme/certificat/maintenant")
    async def cert_maintenant(req: Request):
        return await operation(req, "certificat", "certificat_maintenant")

    @app.post("/systeme/rapports/generer")
    async def rapport_generer(req: Request):
        return await operation(req, "rapports", "rapport_generer")

    @app.post("/systeme/snmp/secrets")
    async def snmp_secrets(req: Request):
        """Montre les secrets SNMP (code à 6 chiffres exigé par le service root). La page est rendue en réponse
        à la demande : les secrets ne sont gardés nulle part (ni session, ni adresse, ni cache : no-store)."""
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return o.RedirectResponse("/systeme/snmp", 303)
        op = "snmp_nouveaux_secrets" if f.get("nouveaux") == "oui" else "snmp_secrets"
        if op == "snmp_nouveaux_secrets" and f.get("confirmer") != "oui":
            return o.RedirectResponse("/systeme/snmp?e=parametre", 303)
        r = await o.action_sensible(req, s, f, "systeme", {"op": op}, delai=30)
        if op == "snmp_nouveaux_secrets":
            return o.RedirectResponse("/systeme/snmp?ok=secrets" if r.get("ok") else "/systeme/snmp?e=echec", 303)
        if not r.get("ok"):
            return o.RedirectResponse("/systeme/snmp?e=" + (r.get("erreur") if r.get("erreur") in ERREURS else "echec"), 303)
        sec = {k: str(r.get(k, ""))[:64] for k in ("utilisateur", "auth", "priv", "adresse")}
        return page(req, s, "snmp", secrets=sec)

    for _o, _cle in ONGLETS:
        if _o and _o != "securite":
            route_onglet(_o)

    # ---------------------------------------------------------------- Système > Sécurité : Console CrowdSec (travail CS)
    # Ouverture de la page : état LOCAL seulement (action « crowdsec_console etat » : fichiers ; aucune commande cscli,
    # rien vers CrowdSec). « Vérifier l'état » : bouton. Lier / délier : code à 6 chiffres DANS le formulaire ; la clé
    # d'enrôlement ne passe JAMAIS par la mise de côté de /confirmer (elle resterait en mémoire de session) : code
    # faux ou absent = refus et clé à retaper. Rien de la clé dans une adresse, un journal ou la page renvoyée.
    async def console_etat():
        r = await o.action_async("crowdsec_console", {"op": "etat"}, delai=20)
        return r if r.get("ok") else {}

    def page_securite(req, s, cs, **ctx):
        q = req.query_params
        ok = q.get("ok", "")
        return page(req, s, "securite", cs=cs, cs_verifie=ctx.pop("cs_verifie", None),
                    cs_ok=ok if ok in ("lie", "delie") else "",
                    cs_erreur=ctx.pop("cs_erreur", "") or (q.get("e", "") if q.get("e", "") in ERREURS_CONSOLE else ""),
                    **ctx)

    @app.get("/systeme/securite")
    async def systeme_securite(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        return page_securite(req, s, await console_etat())

    @app.post("/systeme/securite/verifier")
    async def systeme_securite_verifier(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return o.RedirectResponse("/systeme/securite", 303)
        r = await o.action_async("crowdsec_console", {"op": "verifier"}, delai=160)
        if not r.get("ok"):
            return page_securite(req, s, await console_etat(),
                                 cs_erreur=r.get("erreur") if r.get("erreur") in ERREURS_CONSOLE else "echec")
        return page_securite(req, s, r, cs_verifie=r)

    def jeton(req):
        return req.cookies.get("ianpf_s", "")   # identifiant de session (comme jeton_session de l'interface)

    def elever(req, code):
        """Code à 6 chiffres tapé dans le formulaire : élévation demandée au service root (jamais de mise de côté)."""
        if not RE_CODE.fullmatch(code):
            return "code"
        r = o.action("elever", {"session": jeton(req), "code": code, "ip": o.ip_client(req)}, delai=15)
        return "" if r.get("ok") else (r.get("erreur") if r.get("erreur") in ("code", "code_utilise", "elevation_bloquee") else "code")

    @app.post("/systeme/securite/lier")
    async def systeme_securite_lier(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return o.RedirectResponse("/systeme/securite", 303)
        cle = str(f.get("cle_console", "")).strip()
        if not RE_CLE_CONSOLE.fullmatch(cle):   # format refusé sans aucun appel
            return o.RedirectResponse("/systeme/securite?e=cle#console-crowdsec", 303)
        cs = await console_etat()
        capi_ok = cs.get("capi") == "oui" and cs.get("identifiants") is True
        accord = f.get("capi_accord") == "oui"
        if not capi_ok and not accord:   # CAPI coupée : consentement exigé (case non cochée par défaut)
            return o.RedirectResponse("/systeme/securite?e=consentement#console-crowdsec", 303)
        e = await asyncio.to_thread(elever, req, str(f.get("code_elevation", "")).strip())
        if e:
            return o.RedirectResponse(f"/systeme/securite?e={e}#console-crowdsec", 303)
        r = await o.action_async("crowdsec_console", {"op": "lier", "cle": cle, "capi_accord": accord and not capi_ok,
                                                       "session": jeton(req)}, delai=240)
        if r.get("ok"):
            return o.RedirectResponse("/systeme/securite?ok=lie#console-crowdsec", 303)
        err = r.get("erreur", "echec")
        return o.RedirectResponse(f"/systeme/securite?e={err if err in ERREURS_CONSOLE else 'echec'}#console-crowdsec", 303)

    @app.post("/systeme/securite/delier")
    async def systeme_securite_delier(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return o.RedirectResponse("/systeme/securite", 303)
        e = await asyncio.to_thread(elever, req, str(f.get("code_elevation", "")).strip())
        if e:
            return o.RedirectResponse(f"/systeme/securite?e={e}#console-crowdsec", 303)
        r = await o.action_async("crowdsec_console", {"op": "delier", "session": jeton(req)}, delai=120)
        if r.get("ok"):
            return o.RedirectResponse("/systeme/securite?ok=delie#console-crowdsec", 303)
        err = r.get("erreur", "echec")
        return o.RedirectResponse(f"/systeme/securite?e={err if err in ERREURS_CONSOLE else 'echec'}#console-crowdsec", 303)

    def rapport_lu(ident):
        if not RE_ID.fullmatch(ident or ""):
            return None
        r = o.action("systeme_lire", {"op": "rapport", "id": ident}, delai=20)
        return r.get("rapport") if r.get("ok") and isinstance(r.get("rapport"), dict) else None

    @app.get("/systeme/rapports/voir/{ident}")
    def rapport_voir(req: Request, ident: str):
        """Rapport imprimable (gabarit autonome, feuille /statique/rapport.css : aucun style en ligne, CSP).
        ?lang=fr : version française ; sinon la langue de l'interface."""
        s, redir = o.exiger(req)
        if redir:
            return redir
        d = rapport_lu(ident)
        if d is None:
            return o.RedirectResponse("/systeme/rapports?e=absent", 303)
        lang = req.query_params.get("lang", "")
        lang = lang if lang in CODES else o.langue_de(req)
        html = _jinja().get_template("rapport.html").render(r=d, _=o.traducteur(lang), lang=lang, css="", en_ligne=False,
                                                            autre_lang="fr" if lang != "fr" else o.langue_de(req))
        return o.HTMLResponse(html)

    @app.get("/systeme/rapports/pdf/{ident}/{lang}")
    def rapport_pdf(req: Request, ident: str, lang: str):
        s, redir = o.exiger(req)
        if redir:
            return redir
        if not RE_ID.fullmatch(ident) or lang not in CODES:
            return o.Response(status_code=404)
        r = o.action("systeme_lire", {"op": "rapport_pdf", "id": ident, "lang": lang}, delai=30)
        try:
            b = base64.b64decode(r.get("pdf", ""), validate=True) if r.get("ok") else b""
        except ValueError:
            b = b""
        if not b.startswith(b"%PDF"):
            return o.RedirectResponse("/systeme/rapports?e=absent", 303)
        return o.Response(content=b, media_type="application/pdf",
                          headers={"Content-Disposition": f'attachment; filename="ianpf-{ident}-{lang}.pdf"'})
