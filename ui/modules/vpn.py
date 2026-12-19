# IA-N Pare-feu — module « VPN » de l'interface d'administration : utilisateurs (identifiant, mot de passe,
# code à 6 chiffres), groupes, droits (zones, objets, réseaux, sites ; services), appareils, journal des
# connexions, site à site (jeton d'appairage + empreinte lue à voix haute), IPsec IKEv2, réglages.
# Tout passe par le service d'actions root (actions vpn_*, agent/ianpf_vpn.py) : l'interface ne lit jamais
# /etc/ianpf/vpn (comptes, clés, secrets TOTP). Ce qui OUVRE un accès demande la reconfirmation par code
# (o.action_sensible) ; ce qui le RETIRE (révoquer, désactiver, supprimer un site) se fait en un clic.
# Licence : GPL-3.0-or-later
import base64, re, time
from fastapi import Request

MENU = [("/vpn", "vpn.nav")]
RE_UTILISATEUR = re.compile(r"[a-z][a-z0-9._-]{1,31}")
RE_ID = re.compile(r"[a-z][a-z0-9_]{0,15}")
RE_ID_SITE = re.compile(r"[a-z][a-z0-9]{0,9}")
RE_APPAREIL = re.compile(r"[0-9a-f]{8}")
ONGLETS = [("/vpn", "vpn.onglet.utilisateurs"), ("/vpn/groupes", "vpn.onglet.groupes"), ("/vpn/sites", "vpn.onglet.sites"),
           ("/vpn/ipsec", "vpn.onglet.ipsec"), ("/vpn/journal", "vpn.onglet.journal"), ("/vpn/reglages", "vpn.onglet.reglages")]
ERREURS = {"parametre", "identifiant", "deja", "inconnu", "groupe", "droit", "services", "reseau", "cle", "cle_deja",
           "trop_d_appareils", "plus_d_adresse", "jeton", "jeton_autre", "empreinte", "chevauchement", "point_acces", "pem",
           "psk_faible", "propositions", "adresse", "identite", "reseau_utilise", "plus_de_port", "plus_de_transit",
           "trop_de_droits", "nft", "wg", "occupe", "injoignable", "interne", "trop", "confirmer", "elevation_bloquee",
           "reseau_public", "port_pris"}   # D-VPN-2 : plages privées seulement ; port déjà utilisé par la box


def _err(r):
    e = r.get("erreur", "")
    return e if e in ERREURS else "interne"


def _liste(v):
    return [x for x in re.split(r"[\s,;]+", v or "") if x][:32]


# noms par défaut des zones (agent/ianpf_vpn.py, mode pont) : traduits à l'affichage (clés vpn.zone.*)
NOMS_ZONE_DEFAUT = {"lan": "PC", "cam": "Caméras", "srv": "Serveurs", "internet": "Internet"}


def brancher(app, o):

    def onglets(_):
        return [(ch, _(cle)) for ch, cle in ONGLETS]

    def nom_zone(_, z):
        """Zone au nom par défaut (« PC », « Caméras », « Serveurs », « Internet ») : affichée dans la langue
        de l'utilisateur ; un nom donné par l'administrateur reste tel quel."""
        zid, nom = z.get("id", ""), z.get("nom", "")
        if zid in NOMS_ZONE_DEFAUT and (z.get("defaut") or ("defaut" not in z and nom == NOMS_ZONE_DEFAUT[zid])):
            return _("vpn.zone." + zid)
        return nom

    def libelle_vers(_, etat, v):
        genre, _s, val = (v or "").partition(":")
        noms = {"zone": {z["id"]: nom_zone(_, z) for z in etat.get("zones", [])},
                "objet": {x["id"]: x["nom"] for x in etat.get("objets", [])},
                "site": {x["id"]: x["nom"] for x in etat.get("sites", [])},
                "ipsec": {x["id"]: x.get("nom", x["id"]) for x in etat.get("ipsec", {}).get("pairs", [])}}
        if genre == "reseau":
            return _("vpn.vers.reseau", reseau=val)
        return _("vpn.vers." + genre, nom=noms.get(genre, {}).get(val, val)) if genre in noms else v

    def libelle_services(_, svc):
        return ", ".join(_("vpn.svc." + s) if _("vpn.svc." + s) != "vpn.svc." + s else s for s in svc)

    def choix_vers(_, etat, sens="entrant"):
        """Destinations proposées dans les listes (aucune saisie libre, sauf « réseau »)."""
        out = [("zone:" + z["id"], _("vpn.vers.zone", nom=nom_zone(_, z))) for z in etat.get("zones", [])
               if sens == "entrant" or z["id"] != "internet"]
        if sens == "entrant":
            out += [("objet:" + x["id"], _("vpn.vers.objet", nom=x["nom"])) for x in etat.get("objets", [])]
            out += [("site:" + x["id"], _("vpn.vers.site", nom=x["nom"])) for x in etat.get("sites", []) if x["etat"] == "actif"]
            out += [("ipsec:" + x["id"], _("vpn.vers.ipsec", nom=x.get("nom", x["id"]))) for x in etat.get("ipsec", {}).get("pairs", [])]
        return out

    async def etat_vpn():
        r = await o.action_async("vpn_etat", {}, delai=30)
        return r if r.get("ok") else None

    def page(req, s, gabarit, etat, _, **ctx):
        ok, e = req.query_params.get("ok", ""), req.query_params.get("e", "")
        return o.rendu(req, gabarit, s, etat=etat, onglets=onglets(_), lv=lambda v: libelle_vers(_, etat, v),
                       ls=lambda svc: libelle_services(_, svc), choix_vers=lambda sens="entrant": choix_vers(_, etat, sens),
                       date=lambda ts: o.date(_.lang, ts) if ts else "", message_ok=ok if re.fullmatch(r"[a-z_]{1,20}", ok) else "",
                       message_erreur=e if e in ERREURS else "", **ctx)

    async def debut(req):
        s, redir = o.exiger(req)
        if redir:
            return None, None, None, redir
        _ = o.traducteur(o.langue_de(req))
        etat = await etat_vpn()
        if etat is None:
            return s, _, None, o.rendu(req, "vpn_indisponible.html", s, onglets=onglets(_))
        return s, _, etat, None

    async def poster(req, chemin_erreur):
        s, redir = o.exiger(req)
        if redir:
            return None, None, redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return None, None, o.RedirectResponse(chemin_erreur, 303)
        return s, f, None

    def droit_du_formulaire(f, sens="entrant"):
        cle = "de" if sens == "sortant" else "vers"
        v = f.get(cle, "")
        if v == "reseau":
            v = "reseau:" + f.get("reseau", "").strip()
        svc = [k[4:] for k in f if k.startswith("svc_")] or ["tout"]
        return {cle: v[:64], "services": svc[:16]}

    # ------------------------------------------------------------ utilisateurs
    @app.get("/vpn", response_class=o.HTMLResponse)
    async def vpn(req: Request):
        s, _, etat, redir = await debut(req)
        if redir:
            return redir
        return page(req, s, "vpn.html", etat, _)

    @app.post("/vpn/utilisateur/creer")
    async def vpn_creer(req: Request):
        s, f, redir = await poster(req, "/vpn")
        if redir:
            return redir
        uid = f.get("id", "").strip().lower()
        if not RE_UTILISATEUR.fullmatch(uid):
            return o.RedirectResponse("/vpn?e=identifiant", 303)
        r = await o.action_sensible(req, s, f, "vpn_utilisateur", {
            "op": "creer", "id": uid, "nom": f.get("nom", "")[:120], "groupes": [k[2:] for k in f if k.startswith("g_") and RE_ID.fullmatch(k[2:])][:16],
            "admin_box": f.get("admin_box") == "oui", "tunnel_complet": f.get("tunnel_complet") == "oui"}, delai=60)
        if not r.get("ok"):
            return o.RedirectResponse("/vpn?e=" + _err(r), 303)
        _ = o.traducteur(o.langue_de(req))
        etat = await etat_vpn() or {}
        return page(req, s, "vpn_mdp_initial.html", etat, _, utilisateur=uid, mdp=r["mdp_initial"], jours=r.get("jours", 7))

    @app.get("/vpn/utilisateur/{uid}", response_class=o.HTMLResponse)
    async def vpn_fiche(req: Request, uid: str):
        s, _, etat, redir = await debut(req)
        if redir:
            return redir
        u = next((x for x in etat["utilisateurs"] if x["id"] == uid), None)
        if not u:
            return o.RedirectResponse("/vpn?e=inconnu", 303)
        herites = [(g["nom"], d) for g in etat["groupes"] if g["id"] in u["groupes"] for d in g["droits"]]
        return page(req, s, "vpn_utilisateur.html", etat, _, u=u, herites=herites)

    @app.post("/vpn/utilisateur/{uid}/{op}")
    async def vpn_utilisateur_op(req: Request, uid: str, op: str):
        if not RE_UTILISATEUR.fullmatch(uid) or op not in ("modifier", "activer", "desactiver", "supprimer", "reinit_mdp",
                                                            "reinit_totp", "debloquer", "droit_ajouter", "droit_retirer"):
            return o.RedirectResponse("/vpn", 303)
        fiche = f"/vpn/utilisateur/{uid}"
        s, f, redir = await poster(req, fiche)
        if redir:
            return redir
        p = {"op": op, "id": uid}
        if op == "modifier":
            p.update(nom=f.get("nom", "")[:120], groupes=[k[2:] for k in f if k.startswith("g_") and RE_ID.fullmatch(k[2:])][:16],
                     admin_box=f.get("admin_box") == "oui", tunnel_complet=f.get("tunnel_complet") == "oui")
        elif op in ("activer", "desactiver"):
            p.update(op="activer", oui=op == "activer")
        elif op == "supprimer" and f.get("confirmer") != "oui":
            return o.RedirectResponse(fiche + "?e=confirmer", 303)
        elif op in ("reinit_mdp", "reinit_totp"):   # D-VPN-2 : révoquer aussi ses appareils (case à cocher)
            p["revoquer_appareils"] = f.get("revoquer_appareils") == "oui"
        elif op == "droit_ajouter":
            p["droit"] = droit_du_formulaire(f)
        elif op == "droit_retirer":
            try:
                p["index"] = int(f.get("index", "-1"))
            except ValueError:
                return o.RedirectResponse(fiche + "?e=parametre", 303)
        if op == "desactiver":   # retirer un accès : sans code
            r = await o.action_async("vpn_utilisateur", p, delai=60)
        else:
            r = await o.action_sensible(req, s, f, "vpn_utilisateur", p, delai=60)
        if not r.get("ok"):
            return o.RedirectResponse(fiche + "?e=" + _err(r), 303)
        if op in ("reinit_mdp", "reinit_totp"):
            _ = o.traducteur(o.langue_de(req))
            etat = await etat_vpn() or {}
            return page(req, s, "vpn_mdp_initial.html", etat, _, utilisateur=uid, mdp=r["mdp_initial"], jours=r.get("jours", 7))
        if op == "supprimer":
            return o.RedirectResponse("/vpn?ok=supprime", 303)
        suite = "&a=" + ",".join(r.get("erreurs", []))[:200] if r.get("erreurs") else ""
        return o.RedirectResponse(fiche + "?ok=enregistre" + suite, 303)

    # ------------------------------------------------------------ appareils (côté administration)
    @app.post("/vpn/utilisateur/{uid}/appareil/ajouter")
    async def vpn_appareil_ajouter(req: Request, uid: str):
        if not RE_UTILISATEUR.fullmatch(uid):
            return o.RedirectResponse("/vpn", 303)
        fiche = f"/vpn/utilisateur/{uid}"
        s, f, redir = await poster(req, fiche)
        if redir:
            return redir
        r = await o.action_sensible(req, s, f, "vpn_appareil", {"op": "ajouter", "utilisateur": uid, "nom": f.get("nom", "")[:80],
                                                                 "pub": f.get("pub", "").strip()[:64]}, delai=60)
        if not r.get("ok"):
            return o.RedirectResponse(fiche + "?e=" + _err(r), 303)
        _ = o.traducteur(o.langue_de(req))
        etat = await etat_vpn() or {}
        return page(req, s, "vpn_configuration.html", etat, _, utilisateur=uid, conf=r["conf"],
                    data=base64.b64encode(r["conf"].encode()).decode(),
                    qr=base64.b64encode(r["qr"].encode()).decode() if r.get("qr") else "",
                    nom_fichier=re.sub(r"[^A-Za-z0-9._-]", "", r.get("nom_fichier", "ianpf.conf"))[:60],
                    cle_appareil=r.get("cle_appareil", False))

    @app.post("/vpn/utilisateur/{uid}/appareil/revoquer")
    async def vpn_appareil_revoquer(req: Request, uid: str):
        if not RE_UTILISATEUR.fullmatch(uid):
            return o.RedirectResponse("/vpn", 303)
        fiche = f"/vpn/utilisateur/{uid}"
        s, f, redir = await poster(req, fiche)
        if redir:
            return redir
        aid = f.get("appareil", "")
        if not RE_APPAREIL.fullmatch(aid):
            return o.RedirectResponse(fiche + "?e=parametre", 303)
        # révocation en un clic : pas de code (retirer un accès ne doit jamais attendre)
        r = await o.action_async("vpn_appareil", {"op": "revoquer", "utilisateur": uid, "appareil": aid}, delai=60)
        if not r.get("ok"):
            return o.RedirectResponse(fiche + "?e=" + _err(r), 303)
        return o.RedirectResponse(fiche + "?ok=revoque", 303)

    # ------------------------------------------------------------ groupes et objets
    @app.get("/vpn/groupes", response_class=o.HTMLResponse)
    async def vpn_groupes(req: Request):
        s, _, etat, redir = await debut(req)
        if redir:
            return redir
        membres = {g["id"]: [u["id"] for u in etat["utilisateurs"] if g["id"] in u["groupes"]] for g in etat["groupes"]}
        return page(req, s, "vpn_groupes.html", etat, _, membres=membres)

    @app.post("/vpn/groupe/{op}")
    async def vpn_groupe_op(req: Request, op: str):
        if op not in ("creer", "supprimer", "droit_ajouter", "droit_retirer"):
            return o.RedirectResponse("/vpn/groupes", 303)
        s, f, redir = await poster(req, "/vpn/groupes")
        if redir:
            return redir
        gid = f.get("id", "").strip().lower()
        if not RE_ID.fullmatch(gid):
            return o.RedirectResponse("/vpn/groupes?e=identifiant", 303)
        p = {"op": op, "id": gid}
        if op == "creer":
            p["nom"] = f.get("nom", "")[:120]
        elif op == "droit_ajouter":
            p["droit"] = droit_du_formulaire(f)
        elif op == "droit_retirer":
            try:
                p["index"] = int(f.get("index", "-1"))
            except ValueError:
                return o.RedirectResponse("/vpn/groupes?e=parametre", 303)
        r = await o.action_sensible(req, s, f, "vpn_groupe", p, delai=60)
        return o.RedirectResponse("/vpn/groupes?" + ("ok=enregistre" if r.get("ok") else "e=" + _err(r)), 303)

    @app.post("/vpn/objet/{op}")
    async def vpn_objet_op(req: Request, op: str):
        if op not in ("enregistrer", "supprimer"):
            return o.RedirectResponse("/vpn/groupes", 303)
        s, f, redir = await poster(req, "/vpn/groupes")
        if redir:
            return redir
        oid = f.get("id", "").strip().lower()
        if not RE_ID.fullmatch(oid):
            return o.RedirectResponse("/vpn/groupes?e=identifiant", 303)
        p = {"op": op, "id": oid}
        if op == "enregistrer":
            p.update(nom=f.get("nom", "")[:120], adresses=_liste(f.get("adresses", "")))
        r = await o.action_sensible(req, s, f, "vpn_objet", p, delai=60)
        return o.RedirectResponse("/vpn/groupes?" + ("ok=enregistre" if r.get("ok") else "e=" + _err(r)), 303)

    # ------------------------------------------------------------ site à site
    @app.get("/vpn/sites", response_class=o.HTMLResponse)
    async def vpn_sites(req: Request):
        s, _, etat, redir = await debut(req)
        if redir:
            return redir
        return page(req, s, "vpn_sites.html", etat, _)

    @app.post("/vpn/site/{op}")
    async def vpn_site_op(req: Request, op: str):
        if op not in ("offre", "lire", "accepter", "finaliser", "droit_ajouter", "droit_retirer", "supprimer"):
            return o.RedirectResponse("/vpn/sites", 303)
        s, f, redir = await poster(req, "/vpn/sites")
        if redir:
            return redir
        _ = o.traducteur(o.langue_de(req))
        sid = f.get("id", "").strip().lower()
        if op != "lire" and not RE_ID_SITE.fullmatch(sid):
            return o.RedirectResponse("/vpn/sites?e=identifiant", 303)
        p = {"op": op, "id": sid}
        if op == "offre":
            p.update(nom=f.get("nom", "")[:120], point=f.get("point", "").strip()[:260],
                     reseaux_locaux=_liste(f.get("reseaux_locaux", "")), nom_box=f.get("nom_box", "")[:60])
        elif op in ("lire", "accepter", "finaliser"):
            p["jeton"] = re.sub(r"\s+", "", f.get("jeton", ""))[:6000]
            if op != "lire":
                p["empreinte_confirmee"] = f.get("empreinte_confirmee") == "oui"
                if not p["empreinte_confirmee"]:
                    return o.RedirectResponse("/vpn/sites?e=empreinte", 303)
            if op == "accepter":
                p.update(nom=f.get("nom", "")[:120], point=f.get("point", "").strip()[:260],
                         reseaux_locaux=_liste(f.get("reseaux_locaux", "")), nom_box=f.get("nom_box", "")[:60])
        elif op in ("droit_ajouter", "droit_retirer"):
            sens = f.get("sens", "")
            if sens not in ("entrant", "sortant"):
                return o.RedirectResponse("/vpn/sites?e=parametre", 303)
            p["sens"] = sens
            if op == "droit_ajouter":
                p["droit"] = droit_du_formulaire(f, sens)
            else:
                try:
                    p["index"] = int(f.get("index", "-1"))
                except ValueError:
                    return o.RedirectResponse("/vpn/sites?e=parametre", 303)
        if op in ("lire", "supprimer"):
            r = await o.action_async("vpn_site", p, delai=60)
        else:
            r = await o.action_sensible(req, s, f, "vpn_site", p, delai=90)
        if not r.get("ok"):
            return o.RedirectResponse("/vpn/sites?e=" + _err(r), 303)
        if op in ("offre", "accepter", "lire"):
            etat = await etat_vpn() or {}
            return page(req, s, "vpn_sites.html", etat, _, resultat={"op": op, **r}, jeton_recu=p.get("jeton", ""))
        return o.RedirectResponse("/vpn/sites?ok=" + ("supprime" if op == "supprimer" else "enregistre"), 303)

    # ------------------------------------------------------------ IPsec
    @app.get("/vpn/ipsec", response_class=o.HTMLResponse)
    async def vpn_ipsec(req: Request):
        s, _, etat, redir = await debut(req)
        if redir:
            return redir
        sas = await o.action_async("vpn_ipsec", {"op": "etat"}, delai=20)
        return page(req, s, "vpn_ipsec.html", etat, _, sas=sas.get("sas", "") if sas.get("ok") else "")

    @app.post("/vpn/ipsec/{op}")
    async def vpn_ipsec_op(req: Request, op: str):
        if op not in ("activer", "desactiver", "enregistrer", "supprimer", "droit_ajouter", "droit_retirer"):
            return o.RedirectResponse("/vpn/ipsec", 303)
        s, f, redir = await poster(req, "/vpn/ipsec")
        if redir:
            return redir
        p = {"op": op}
        if op in ("activer", "desactiver"):
            p = {"op": "activer", "oui": op == "activer"}
        else:
            pid = f.get("id", "").strip().lower()
            if not RE_ID.fullmatch(pid):
                return o.RedirectResponse("/vpn/ipsec?e=identifiant", 303)
            p["id"] = pid
            if op == "enregistrer":
                p.update(nom=f.get("nom", "")[:120], adresse=f.get("adresse", "").strip()[:253], auth=f.get("auth", "psk"),
                         psk=f.get("psk", "").strip()[:256], cert=f.get("cert", "")[:12000], ca=f.get("ca", "")[:12000],
                         cle=f.get("cle", "")[:12000], id_local=f.get("id_local", "").strip()[:128],
                         id_distant=f.get("id_distant", "").strip()[:128], ike=f.get("ike", ""), esp=f.get("esp", ""),
                         reseaux_locaux=_liste(f.get("reseaux_locaux", "")), reseaux_distants=_liste(f.get("reseaux_distants", "")),
                         actif=True)
            elif op in ("droit_ajouter", "droit_retirer"):
                sens = f.get("sens", "")
                if sens not in ("entrant", "sortant"):
                    return o.RedirectResponse("/vpn/ipsec?e=parametre", 303)
                p["sens"] = sens
                if op == "droit_ajouter":
                    p["droit"] = droit_du_formulaire(f, sens)
                else:
                    try:
                        p["index"] = int(f.get("index", "-1"))
                    except ValueError:
                        return o.RedirectResponse("/vpn/ipsec?e=parametre", 303)
        r = await o.action_sensible(req, s, f, "vpn_ipsec", p, delai=90)
        if not r.get("ok"):
            return o.RedirectResponse("/vpn/ipsec?e=" + _err(r), 303)
        if r.get("psk_generee"):
            _ = o.traducteur(o.langue_de(req))
            etat = await etat_vpn() or {}
            return page(req, s, "vpn_ipsec.html", etat, _, sas="", psk_generee=r["psk_generee"])
        return o.RedirectResponse("/vpn/ipsec?ok=enregistre", 303)

    # ------------------------------------------------------------ journal et réglages
    @app.get("/vpn/journal", response_class=o.HTMLResponse)
    async def vpn_journal(req: Request):
        s, _, etat, redir = await debut(req)
        if redir:
            return redir
        qui = req.query_params.get("u", "")
        qui = qui if RE_UTILISATEUR.fullmatch(qui) or RE_ID_SITE.fullmatch(qui) else ""
        r = await o.action_async("vpn_journal", {"n": 1000, "utilisateur": qui}, delai=30)
        lignes = list(reversed(r.get("lignes", []))) if r.get("ok") else []
        return page(req, s, "vpn_journal.html", etat, _, lignes=lignes, jours=r.get("jours", 180), qui=qui)

    @app.get("/vpn/reglages", response_class=o.HTMLResponse)
    async def vpn_reglages(req: Request):
        s, _, etat, redir = await debut(req)
        if redir:
            return redir
        c = o.C.lire_conf()
        return page(req, s, "vpn_reglages.html", etat, _, box_ip=c.get("BOX_IP", ""))

    @app.post("/vpn/reglages")
    async def vpn_reglages_post(req: Request):
        s, f, redir = await poster(req, "/vpn/reglages")
        if redir:
            return redir
        p = {"point_acces": f.get("point_acces", "").strip()[:260], "portail": f.get("portail") == "oui",
             "reseau": f.get("reseau", "").strip()[:20]}
        for k, mini, maxi in (("port", 1024, 65535), ("journal_jours", 30, 365), ("portail_port", 1024, 65535),
                              ("invitation_jours", 1, 30), ("mtu", 1280, 1500)):
            try:
                p[k] = max(mini, min(maxi, int(f.get(k, ""))))
            except ValueError:
                return o.RedirectResponse("/vpn/reglages?e=parametre", 303)
        r = await o.action_sensible(req, s, f, "vpn_reglages", p, delai=90)
        return o.RedirectResponse("/vpn/reglages?" + ("ok=enregistre" if r.get("ok") else "e=" + _err(r)), 303)
