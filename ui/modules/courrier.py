# IA-N Pare-feu — module « Nettoyeur de boîtes mail » (pages /courrier, /courrier/ajouter, /courrier/envoye).
# L'interface ne parle JAMAIS aux boîtes mail ni à Google / Microsoft : elle transmet chaque demande au
# service d'actions root (action « courrier »), qui la revalide (ianpf_courrier.valider_requete), exige le
# code à 6 chiffres pour les actions sensibles (ajouter une boîte, finir une autorisation, réglages) et la
# relaie au service ianpf-courrier (utilisateur dédié, socket réservée à root). Aucun secret ne revient
# jamais vers l'interface : ni mot de passe, ni jeton, ni secret client.
# Révocation d'une boîte : un clic, sans code (retirer un accès ne doit jamais être difficile).
# Licence : GPL-3.0-or-later
import asyncio, json, re
import ianpf_courrier_serveurs as SV   # serveurs IMAP connus + normalisation (même module que le service)

MENU = [("/courrier", "co.menu")]
# Formulaire IMAP : en cas d'erreur, les valeurs saisies (JAMAIS le mot de passe) et l'erreur de chaque champ
# sont gardées en mémoire dans la session, pas dans l'adresse de la page (aucune donnée personnelle dans une URL).
CHAMPS_GARDES = ("adresse", "hote", "port", "tls", "identifiant")
CHAMPS_IMAP = ("adresse", "hote", "port", "tls", "identifiant", "mot_de_passe")
# erreur du service -> champ sous lequel l'afficher
ERREUR_CHAMP = {"imap_dns": "hote", "imap_connexion_refusee": "hote", "imap_delai": "hote", "imap_injoignable": "hote",
                "certificat": "hote", "imap_tls": "tls", "hote_refuse": "hote", "imap_identifiants": "mot_de_passe",
                "gmail_identifiants": "mot_de_passe", "gmail_mdp_application": "mot_de_passe",
                "gmail_navigateur": "mot_de_passe", "microsoft_imap": "adresse", "imap_desactive": "adresse"}
RE_CODE = re.compile(r"[a-z_]{1,40}")
RE_MESSAGE = re.compile(r"[a-z_]{1,40}")
MESSAGES_OK = {"tiers", "antivirus_maj", "ajoute", "relie", "revoque", "revoque_local", "remis", "confirme", "reglages", "resume",
               "defi_reglages", "defi_liberer", "defi_accepter", "defi_refuser", "defi_liste", "defi_smtp"}
# mode « défi humain » (agent/ianpf_courrier_defi.py) : valeurs par défaut du formulaire, bornes revérifiées par le service
DEFI_ENTIERS = {"par_heure": (1, 60, 10), "par_jour": (1, 500, 30), "par_expediteur_h": (1, 720, 24), "liberation_jours": (0, 60, 0)}
CATEGORIES = ("arnaque", "usurpation", "hameconnage", "spam", "virus", "suspect_arnaque", "suspect_usurpation",
              "suspect_hameconnage", "suspect_spam", "sain", "non_analyse", "illisible")   # D-COU-2 : illisible


def raison_lisible(_, code):
    """« marque_sans_rapport:doctolib:image » -> texte traduit avec le nom de la marque et l'endroit."""
    morceaux = str(code).split(":")
    if morceaux[0] == "non_analyse" and len(morceaux) > 1:   # D-COU-2 : « non_analyse:taille » -> raison précise
        t = _("co.raison.non_analyse." + morceaux[1])
        return t if t != "co.raison.non_analyse." + morceaux[1] else code
    cle = "co.raison." + morceaux[0]
    p = {"marque": morceaux[1] if len(morceaux) > 1 else "", "ou": morceaux[2].replace("+", ", ") if len(morceaux) > 2 else ""}
    t = _(cle, **p)
    return t if t != cle else code


def brancher(app, o):

    async def appeler(req, s, f, op, p=None, sensible=False, delai=60):
        corps = {"op": op, "p": p or {}}
        if sensible:
            return await o.action_sensible(req, s, f, "courrier", corps, delai=delai)
        return await o.action_async("courrier", corps, delai=delai)

    def message(req):
        m = req.query_params.get("m", "")
        return m if RE_MESSAGE.fullmatch(m) else ""

    @app.get("/courrier")
    async def page(req: o.Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        r = await o.action_async("courrier", {"op": "etat", "p": {}}, delai=20)
        _ = o.traducteur(o.langue_de(req))
        entrees = r.get("entrees", []) if r.get("ok") else []
        defi = r.get("defi") if r.get("ok") and isinstance(r.get("defi"), dict) else {}
        for x in defi.get("attente", []) + defi.get("observation", []):     # « pas de défi : <raison> » traduit
            d = str(x.get("defi", ""))
            cle = "co.d.raison." + (d[4:] if d.startswith("non:") else "")
            x["defi_texte"] = (_("co.d.defi.non", raison=_(cle) if _(cle) != cle else d[4:]) if d.startswith("non:")
                               else _("co.d.defi." + d) if d else "")
        for e in entrees:
            e["raisons_texte"] = [raison_lisible(_, x) for x in (e.get("raisons") or [])[:6]]
        m = message(req)
        return o.rendu(req, "courrier.html", s, ok=bool(r.get("ok")), erreur=r.get("erreur", ""), antivirus=antivirus_garde(_),
                       branche=r.get("erreur") not in ("inconnue", "injoignable"),
                       comptes=r.get("comptes", []), reglages=r.get("reglages", {}), entrees=entrees,
                       aujourdhui=r.get("aujourdhui", {}), resumes=r.get("resumes", []),
                       liste_blanche=r.get("liste_blanche", 0), message=m, message_ok=m in MESSAGES_OK,
                       microsoft=req.query_params.get("t") == "microsoft", categories=CATEGORIES, defi=defi,
                       sante=r.get("sante") if r.get("ok") and isinstance(r.get("sante"), dict) else {},
                       tiers=await tiers_etat(), antivirus_maj=await antivirus_maj_etat())

    def antivirus_garde(_):
        """D-ANTIVIRUS-1 : état de la garde (antivirus-garde.json, lecture root « lire ») -> {etat, cause lisible, n}."""
        try:
            v = json.loads(o.lire_texte("antivirus-garde") or "{}")
        except (ValueError, TypeError):
            v = {}
        if not isinstance(v, dict) or v.get("etat") not in ("ok", "panne", "non_choisi"):
            return {}
        c = str(v.get("cause", ""))
        return {"etat": v["etat"], "n": str(v.get("non_analyses", 0))[:12],
                "cause": _("antivirus.cause." + c) if c in ("arrete", "muet", "signatures") else c[:40]}

    async def tiers_etat():
        """D-RSPAMD-TIERS : listes anti-spam de tiers, lecture libre (sans code) ; "" si l'état est illisible."""
        t = await o.action_async("courrier_tiers", {"choix": "etat"}, delai=20)
        return t.get("choix", "") if t.get("ok") and t.get("choix") in ("oui", "non") else ""

    async def antivirus_maj_etat():
        """FRESHCLAM : mises à jour de l'antivirus, lecture libre ; {} si l'état est illisible."""
        t = await o.action_async("antivirus_maj", {"choix": "etat"}, delai=20)
        if not t.get("ok") or t.get("choix") not in ("oui", "non"):
            return {}
        a = t.get("age_jours")
        return {"choix": t["choix"], "age_jours": a if isinstance(a, int) else None,
                "limite_jours": t.get("limite_jours") if isinstance(t.get("limite_jours"), int) else 7}

    @app.post("/courrier/antivirus-maj")
    async def courrier_antivirus_maj(req: o.Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return o.RedirectResponse("/courrier", 303)
        choix = "oui" if f.get("antivirus_maj") == "oui" else "non"
        if (await antivirus_maj_etat()).get("choix") == choix:
            return o.RedirectResponse("/courrier?m=antivirus_maj#courrier-antivirus-maj", 303)
        # activées par défaut ; couper OU réactiver = code exigé (action root « antivirus_maj »)
        r = await o.action_sensible(req, s, f, "antivirus_maj", {"choix": choix}, delai=150)
        m = "antivirus_maj" if r.get("ok") else "antivirus_maj_echec"
        return o.RedirectResponse(f"/courrier?m={m}#courrier-antivirus-maj", 303)

    @app.post("/courrier/tiers")
    async def courrier_tiers(req: o.Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return o.RedirectResponse("/courrier", 303)
        choix = "oui" if f.get("tiers") == "oui" else "non"
        if await tiers_etat() == choix:
            return o.RedirectResponse("/courrier?m=tiers#courrier-tiers", 303)
        # coupées par défaut ; activer OU couper = code exigé (action root « courrier_tiers »)
        r = await o.action_sensible(req, s, f, "courrier_tiers", {"choix": choix}, delai=150)
        e = r.get("erreur", "")
        m = "tiers" if r.get("ok") else ("tiers_parametre" if e == "parametre" else "tiers_echec")
        return o.RedirectResponse(f"/courrier?m={m}#courrier-tiers", 303)

    def table_serveurs():
        """Pour le petit script facultatif (statique/courrier.js) : domaine -> serveur, port, chiffrement."""
        return json.dumps({"serveurs": {d: list(v[:3]) for d, v in SV.SERVEURS.items()},
                           "microsoft": SV.RE_MICROSOFT.pattern}, separators=(",", ":"))

    @app.get("/courrier/ajouter")
    def ajouter(req: o.Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        retour = s.pop("courrier_imap", None) or {}
        return o.rendu(req, "courrier_compte.html", s, message=message(req), attente=None,
                       saisie=retour.get("saisie", {}), erreurs=retour.get("erreurs", {}), resultat=retour.get("resultat", ""),
                       serveurs_json=table_serveurs())

    def garder(s, n, erreurs=None, resultat=""):
        s["courrier_imap"] = {"saisie": {k: str(n.get(k, "")) for k in CHAMPS_GARDES if n.get(k) not in (None, -1)},
                              "erreurs": erreurs or {}, "resultat": resultat}
        return o.RedirectResponse("/courrier/ajouter#imap", 303)

    def erreur_service(code):
        """Code d'erreur du service -> {champ: code} (champ « general » si aucun champ précis)."""
        code = code if RE_CODE.fullmatch(code or "") else "erreur"
        if code.startswith("ch_"):
            for champ in sorted(CHAMPS_IMAP + ("langue",), key=len, reverse=True):
                if code.startswith(f"ch_{champ}_"):
                    return {champ: code[len(champ) + 4:]}
        return {ERREUR_CHAMP.get(code, "general"): "m." + code}

    @app.post("/courrier/imap")
    async def imap(req: o.Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):   # page restée ouverte trop longtemps, ou ouverte depuis une autre adresse
            return garder(s, SV.normaliser({k: f.get(k, "") for k in CHAMPS_GARDES}), {"general": "m.session"})
        tester = f.get("action") == "tester"
        # espaces du mot de passe d'application retirés, serveur rempli d'après le domaine, « :993 » compris…
        n = SV.normaliser({k: f.get(k, "") for k in CHAMPS_IMAP})
        erreurs = SV.erreurs(n)
        if erreurs:
            return garder(s, n, erreurs)
        p = {k: n[k] for k in CHAMPS_IMAP} | {"langue": o.langue_de(req)}   # nom du dossier créé dans cette langue
        r = await appeler(req, s, f, "tester_imap" if tester else "ajouter_imap", p, sensible=True, delai=90)
        if r.get("ok") and tester:
            return garder(s, n, resultat="test_ok")
        if r.get("ok"):
            await asyncio.to_thread(o.evenement, "info", "admin", o.ip_client(req), "msg.config", "administrateur",
                                    quoi="courrier: imap +1")
            return o.RedirectResponse("/courrier?m=ajoute", 303)
        return garder(s, n, erreur_service(str(r.get("erreur", "erreur"))[:40]))

    @app.post("/courrier/oauth")
    async def oauth(req: o.Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return o.RedirectResponse("/courrier/ajouter?m=parametre", 303)
        p = {"fournisseur": f.get("fournisseur", ""), "adresse": f.get("adresse", "").strip(),
             "client_id": f.get("client_id", "").strip(), "client_secret": f.get("client_secret", "").strip(),
             "tenant": f.get("tenant", "").strip(), "langue": o.langue_de(req),
             "envoi": "oui" if f.get("envoi") == "oui" and f.get("fournisseur") == "microsoft" else ""}
        r = await appeler(req, s, f, "ajouter_oauth", p, sensible=True)
        if not r.get("ok"):
            return o.RedirectResponse("/courrier/ajouter?m=" + str(r.get("erreur", "erreur"))[:40], 303)
        attente = {"compte": r.get("compte", ""), "fournisseur": p["fournisseur"], "url": r.get("url", ""),
                   "code_utilisateur": r.get("code_utilisateur", ""), "adresse_verification": r.get("adresse_verification", "")}
        return o.rendu(req, "courrier_compte.html", s, message="", attente=attente)

    @app.post("/courrier/oauth-code")
    async def oauth_code(req: o.Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return o.RedirectResponse("/courrier?m=parametre", 303)
        r = await appeler(req, s, f, "oauth_code", {"compte": f.get("compte", ""), "url": f.get("url", "").strip()},
                          sensible=True)
        return o.RedirectResponse("/courrier?m=" + ("relie" if r.get("ok") else str(r.get("erreur", "erreur"))[:40]), 303)

    @app.post("/courrier/revoquer")
    async def revoquer(req: o.Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return o.RedirectResponse("/courrier?m=parametre", 303)
        r = await appeler(req, s, f, "revoquer", {"compte": f.get("compte", "")})
        if r.get("ok"):
            await asyncio.to_thread(o.evenement, "info", "admin", o.ip_client(req), "msg.config", "administrateur",
                                    quoi="courrier: -1")
            return o.RedirectResponse("/courrier?m=" + ("revoque" if r.get("revocation") == "revoque" else "revoque_local")
                                      + "&t=" + ("microsoft" if r.get("type") == "microsoft" else "x"), 303)
        return o.RedirectResponse("/courrier?m=" + str(r.get("erreur", "erreur"))[:40], 303)

    @app.post("/courrier/decision")
    async def decision(req: o.Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return o.RedirectResponse("/courrier?m=parametre", 303)
        verdict = f.get("verdict", "")
        r = await appeler(req, s, f, "decision", {"entree": f.get("entree", ""), "verdict": verdict,
                                                  "portee": f.get("portee", "adresse")}, delai=90,
                          sensible=verdict == "ham" and f.get("portee") == "domaine")   # audit RTE-6 : code
        if r.get("ok"):
            return o.RedirectResponse("/courrier?m=" + ("remis" if verdict == "ham" else "confirme"), 303)
        return o.RedirectResponse("/courrier?m=" + str(r.get("erreur", "erreur"))[:40], 303)

    @app.post("/courrier/reglages")
    async def reglages(req: o.Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return o.RedirectResponse("/courrier?m=parametre", 303)
        try:
            seuil = max(6, min(30, int(f.get("seuil_arnaque", "10"))))
        except ValueError:
            seuil = 10
        p = {"observation": f.get("observation", "auto"), "seuil_arnaque": seuil,
             "resume_courriel": f.get("resume_courriel", "").strip(), "ocr": "oui" if f.get("ocr") == "oui" else "non"}
        r = await appeler(req, s, f, "reglages", p, sensible=True)
        if r.get("ok"):
            await asyncio.to_thread(o.evenement, "info", "admin", o.ip_client(req), "msg.config", "administrateur",
                                    quoi=f"courrier: observation={p['observation']} seuil={seuil} ocr={p['ocr']}")
        return o.RedirectResponse("/courrier?m=" + ("reglages" if r.get("ok") else str(r.get("erreur", "erreur"))[:40]), 303)

    @app.post("/courrier/resume")
    async def resume(req: o.Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if o.csrf_ok(req, f, s):
            await appeler(req, s, f, "resume")
        return o.RedirectResponse("/courrier?m=resume", 303)

    # ------------------------------------------------------------------ défi humain (expéditeurs inconnus)
    async def defi_suite(r, m_ok):
        return o.RedirectResponse("/courrier?m=" + (m_ok if r.get("ok") else str(r.get("erreur", "erreur"))[:40]) + "#defi", 303)

    @app.post("/courrier/defi/reglages")
    async def defi_reglages(req: o.Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return o.RedirectResponse("/courrier?m=parametre", 303)
        p = {"mode": f.get("mode", "non"), "signature": f.get("signature", "").strip()[:80],
             "automatiques": f.get("automatiques", "laisser"), "resume_courriel": "oui" if f.get("resume_courriel") == "oui" else "non",
             "lien": "portail" if f.get("lien") == "portail" else "non"}
        for k, (lo, hi, d) in DEFI_ENTIERS.items():
            try:
                p[k] = max(lo, min(hi, int(f.get(k, d))))
            except ValueError:
                p[k] = d
        p["par_heure"] = min(p["par_heure"], p["par_jour"])
        r = await appeler(req, s, f, "defi_reglages", p, sensible=True)
        if r.get("ok"):
            await asyncio.to_thread(o.evenement, "info", "admin", o.ip_client(req), "msg.config", "administrateur",
                                    quoi=f"courrier: defi mode={p['mode']} heure={p['par_heure']} jour={p['par_jour']}")
        return await defi_suite(r, "defi_reglages")

    @app.post("/courrier/defi/decision")
    async def defi_decision(req: o.Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return o.RedirectResponse("/courrier?m=parametre", 303)
        choix = f.get("choix", "")
        if choix not in ("liberer", "accepter", "refuser"):   # refus par défaut : un choix inconnu ne libère RIEN
            return o.RedirectResponse("/courrier?m=parametre", 303)
        r = await appeler(req, s, f, "defi_decision", {"entree": f.get("entree", ""), "choix": choix}, delai=90,
                          sensible=choix == "accepter")   # audit RTE-6 : liste blanche = code à 6 chiffres
        return await defi_suite(r, "defi_" + choix)

    @app.post("/courrier/defi/liste")
    async def defi_liste(req: o.Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return o.RedirectResponse("/courrier?m=parametre", 303)
        op = f.get("operation", "")
        p = {"operation": op, "adresse": "".join(f.get("adresse", "").split()).lower()[:254],
             "source": f.get("source", ""), "compte": f.get("compte", "")}
        # affaiblir le filtre (ajouter, reconstruire) : code à 6 chiffres ; retirer / refuser / vider : un clic
        r = await appeler(req, s, f, "defi_liste", p, sensible=op in ("ajouter", "reconstruire"), delai=120)
        return await defi_suite(r, "defi_liste")

    @app.post("/courrier/defi/smtp")
    async def defi_smtp(req: o.Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return o.RedirectResponse("/courrier?m=parametre", 303)
        n = SV.normaliser({"adresse": "x@x.invalid", "hote": f.get("hote", ""), "port": f.get("port", ""), "tls": f.get("tls", ""),
                           "identifiant": "-", "mot_de_passe": "-"})
        if n["port"] == -1:
            return o.RedirectResponse("/courrier?m=parametre#defi", 303)
        p = {"compte": f.get("compte", ""), "hote": n["hote"], "port": n["port"], "tls": n["tls"],
             "identifiant": f.get("identifiant", "").strip()[:254],
             # audit RTE-3 : retapé si ce serveur n'est ni celui de la messagerie ni celui de réception
             "mot_de_passe": "".join(f.get("mot_de_passe", "").split())[:300]}
        r = await appeler(req, s, f, "defi_smtp", p, sensible=True)
        return await defi_suite(r, "defi_smtp")

    @app.get("/courrier/envoye")
    async def envoye(req: o.Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        r = await o.action_async("courrier", {"op": "envois", "p": {}}, delai=20)
        return o.rendu(req, "courrier_envoye.html", s, envois=r.get("envois", []) if r.get("ok") else [],
                       branche=r.get("erreur") not in ("inconnue", "injoignable"))
