# IA-N Pare-feu — module « Règles » : règles de pare-feu lisibles (comme Sophos), objets réutilisables
# (machines, groupes, réseaux, services, plages horaires) et redirections de ports (NAT, mode routeur).
# L'interface (utilisateur ianpf-ui, sans droit root) ne fait que présenter et transmettre UNE modification
# à la fois au service d'actions (action « regles », liste fermée) ; tout est revalidé côté root par
# agent/ianpf_regles.py, compilé en nft et chargé d'un bloc, avec retour arrière automatique en 90 s
# si la page n'est plus jointe (la page de retour confirme seule ; sans script, bouton « Garder »).
# Chaque modification est une action SENSIBLE (reconfirmation par code à 6 chiffres).
# Licence : GPL-3.0-or-later
import re
from fastapi import Request

MENU = [("/regles", "rg.nav", "avance"), ("/objets", "rg.nav_objets", "avance"), ("/nat", "rg.nav_nat", "avance")]
RE_REF = re.compile(r"(tout|internet|(zone|machine|groupe|reseau|vpn|vpngroupe):[A-Za-z0-9_.-]{1,32})")
RE_ID = re.compile(r"[a-z][a-z0-9_]{0,23}")
RE_DETAIL = re.compile(r"[A-Za-z0-9_:./ -]{0,80}")
RE_JETON = re.compile(r"[0-9a-f]{16}")
TYPES = ("machines", "groupes", "reseaux", "services", "horaires")
JOURS = ["lun", "mar", "mer", "jeu", "ven", "sam", "dim"]
ACTIONS = ("autoriser", "bloquer", "refuser")
CODES = {"parametre", "identifiant", "double", "inconnu", "ip", "reseau", "mac", "port", "proto", "heure", "jours",
         "action", "texte", "vide", "tout_seul", "mac_destination", "utilise", "trop", "trop_complexe", "nat_pont",
         "nat_ip", "port_box", "wan", "conflit", "nft", "occupe", "position", "introuvable", "zone_requise", "service"}
OK = {"applique", "garde", "rien"}


def _refs(f, prefixe):
    return [k[len(prefixe):] for k, v in f.items() if k.startswith(prefixe) and v == "1" and RE_REF.fullmatch(k[len(prefixe):])]


def _detail(v):
    v = str(v or "")
    return v if RE_DETAIL.fullmatch(v) else ""


def brancher(app, o):

    async def lire():
        r = await o.action_async("regles", {"op": "lire"}, delai=30)
        return r if r.get("ok") else None

    def libelles(etat, _):
        """Textes lisibles des références (zone, objet, utilisateur VPN…)."""
        ctx, ob = etat["contexte"], etat["conf"]["objets"]
        zones = {z["id"]: z["nom"] for z in ctx["zones"]}

        def ref(x):
            if x == "tout":
                return _("rg.ref.tout")
            if x == "internet":
                return _("rg.ref.internet")
            g, _s, n = x.partition(":")
            if g == "zone":
                return _("rg.ref.vpn_zone") if n == "vpn" else _("rg.ref.zone", nom=zones.get(n, n))
            if g in ("machine", "groupe", "reseau"):
                lib = ob.get(g + ("x" if g == "reseau" else "s"), {}).get(n, {}).get("libelle", "")
                return f"{lib} ({n})" if lib else n
            if g == "vpn":
                return _("rg.ref.vpn", nom=n)
            if g == "vpngroupe":
                return _("rg.ref.vpngroupe", nom=n)
            return x
        return ref

    def choix(etat, _, nat=False):
        """Groupes de cases à cocher : [(titre, [(référence, libellé), …]), …]."""
        ctx, ob = etat["contexte"], etat["conf"]["objets"]
        ref = libelles(etat, _)
        g = [(_("rg.choix.general"), [("tout", ref("tout"))] + ([("internet", ref("internet"))] if ctx["internet"] and not nat else []))]
        if not nat:
            g.append((_("rg.choix.zones"), [(f"zone:{z['id']}", ref(f"zone:{z['id']}")) for z in ctx["zones"]]))
        g.append((_("rg.choix.machines"), [(f"machine:{k}", ref(f"machine:{k}")) for k in sorted(ob["machines"])]))
        g.append((_("rg.choix.groupes"), [(f"groupe:{k}", ref(f"groupe:{k}")) for k in sorted(ob["groupes"])]))
        g.append((_("rg.choix.reseaux"), [(f"reseau:{k}", ref(f"reseau:{k}")) for k in sorted(ob["reseaux"])]))
        if not nat:
            g.append((_("rg.choix.vpn"), [(f"vpn:{u}", ref(f"vpn:{u}")) for u in ctx["vpn_utilisateurs"]]
                      + [(f"vpngroupe:{x}", ref(f"vpngroupe:{x}")) for x in ctx["vpn_groupes"]]))
        return [x for x in g if x[1]]

    def messages(req):
        ok, e = req.query_params.get("ok", ""), req.query_params.get("e", "")
        return (ok if ok in OK else ""), (e if e in CODES or e in ("service_injoignable", "fichier") else ""), _detail(req.query_params.get("d", ""))

    async def changer(req, s, f, ch, retour):
        r = await o.action_sensible(req, s, f, "regles", {"op": "changer", "base": str(f.get("base", ""))[:64], "changement": ch}, delai=60)
        if not r.get("ok"):
            return o.RedirectResponse(f"{retour}?e=service_injoignable", 303)
        if r.get("refuse"):
            code = r["refuse"] if r["refuse"] in CODES else "parametre"
            return o.RedirectResponse(f"{retour}?e={code}&d={_detail(r.get('detail', '')).replace(' ', '+')}", 303)
        return o.RedirectResponse(f"{retour}?ok=applique", 303)

    async def debut(req):
        s, redir = o.exiger(req)
        if redir:
            return None, None, redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return None, None, o.RedirectResponse(req.url.path.rsplit("/", 1)[0] or "/", 303)
        return s, f, None

    # ------------------------------------------------------------ page des règles
    def lignes_regles(etat, _):
        ref = libelles(etat, _)
        ob, cp = etat["conf"]["objets"], etat.get("compteurs", {})
        out = []
        for i, r in enumerate(etat["conf"]["regles"]):
            h = ob["horaires"].get(r["horaire"] or "", {})
            out.append({"rang": i + 1, "pos": i, "id": r["id"], "nom": r["nom"] or r["id"], "actif": r["actif"],
                        "source": [ref(x) for x in r["source"]], "destination": [ref(x) for x in r["destination"]],
                        "service": [_("rg.ref.tout") if x == "tout" else x for x in r["service"]],
                        "horaire": (h.get("libelle") or r["horaire"]) if r["horaire"] else "",
                        "action": r["action"], "journaliser": r["journaliser"], "commentaire": r["commentaire"],
                        "touchee": cp.get("rg_" + r["id"])})
        return out

    async def page_regles(req, s, simulation=None, flux=None):
        _ = o.traducteur(o.langue_de(req))
        etat = await lire()
        ok, e, d = messages(req)
        if etat is None:
            return o.rendu(req, "regles.html", s, etat=None, message_erreur="service_injoignable")
        noms = {r["id"]: r["nom"] or r["id"] for r in etat["conf"]["regles"]}
        j = await o.action_async("regles", {"op": "journal", "n": 30}, delai=30)
        journal = [dict(l, nom=noms.get(l.get("id"), l.get("id", ""))) for l in reversed(j.get("lignes", []))] if j.get("ok") else []
        return o.rendu(req, "regles.html", s, etat=etat, lignes=lignes_regles(etat, _), base=etat["base"], journal=journal,
                       message_ok=ok, message_erreur=e, detail=d, attente=etat.get("attente"), accroche=etat.get("accroche"),
                       zones=etat["contexte"]["zones"], mode_reseau=etat["contexte"]["mode"], internet=etat["contexte"]["internet"],
                       simulation=simulation, flux=flux or {}, jours=JOURS, edition=None)

    @app.get("/regles", response_class=o.HTMLResponse)
    async def regles(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        return await page_regles(req, s)

    @app.get("/regles/edition", response_class=o.HTMLResponse)
    async def regles_edition(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        _ = o.traducteur(o.langue_de(req))
        etat = await lire()
        if etat is None:
            return o.RedirectResponse("/regles?e=service_injoignable", 303)
        ident = req.query_params.get("id", "")
        r = next((x for x in etat["conf"]["regles"] if x["id"] == ident), None)
        if ident and r is None:
            return o.RedirectResponse("/regles?e=introuvable", 303)
        r = r or {"id": "", "nom": "", "actif": True, "source": [], "destination": [], "service": [], "horaire": None,
                  "action": "bloquer", "journaliser": True, "commentaire": ""}
        ob = etat["conf"]["objets"]
        services = [(k, ", ".join(v["ports"]), v.get("libelle", "")) for k, v in sorted(ob["services"].items())]
        communs = [(k, ", ".join(v), "") for k, v in sorted(etat["contexte"]["services"].items())]
        horaires = [(k, v.get("libelle") or k, f"{', '.join(_('rg.jour.' + j) for j in v['jours'])} {v['debut']}–{v['fin']}")
                    for k, v in sorted(ob["horaires"].items())]
        ok, e, d = messages(req)
        return o.rendu(req, "regles.html", s, etat=etat, edition=r, base=etat["base"], choix=choix(etat, _),
                       services=services, communs=communs, horaires=horaires, actions=ACTIONS,
                       message_ok=ok, message_erreur=e, detail=d, attente=etat.get("attente"), accroche=True,
                       lignes=[], journal=[], simulation=None, flux={}, jours=JOURS, zones=[], mode_reseau=etat["contexte"]["mode"])

    @app.post("/regles/enregistrer")
    async def regles_enregistrer(req: Request):
        s, f, redir = await debut(req)
        if redir:
            return redir
        pos = {"haut": 0, "bas": 10000}.get(f.get("position", ""))
        valeur = {"nom": f.get("nom", "")[:80], "actif": f.get("actif") == "oui",
                  "source": _refs(f, "s:"), "destination": _refs(f, "d:"),
                  "service": [k[2:] for k, v in f.items() if k.startswith("v:") and v == "1" and (k[2:] == "tout" or RE_ID.fullmatch(k[2:]))],
                  "horaire": f.get("horaire") or None, "action": f.get("action", ""), "journaliser": f.get("journaliser") == "oui",
                  "commentaire": f.get("commentaire", "")[:300]}
        ident = f.get("id", "")
        if ident and not RE_ID.fullmatch(ident):
            return o.RedirectResponse("/regles?e=identifiant", 303)
        ch = {"objet": "regle", "op": "enregistrer", "id": ident, "valeur": valeur}
        if pos is not None:
            ch["position"] = pos
        return await changer(req, s, f, ch, "/regles")

    async def op_simple(req, objet, op, retour):
        s, f, redir = await debut(req)
        if redir:
            return redir
        ident = f.get("id", "")
        if not RE_ID.fullmatch(ident):
            return o.RedirectResponse(f"{retour}?e=identifiant", 303)
        ch = {"objet": objet, "op": op, "id": ident}
        if op == "deplacer":
            try:
                ch["position"] = max(0, min(10000, int(f.get("position", ""))))
            except ValueError:
                return o.RedirectResponse(f"{retour}?e=position", 303)
        return await changer(req, s, f, ch, retour)

    @app.post("/regles/supprimer")
    async def regles_supprimer(req: Request):
        return await op_simple(req, "regle", "supprimer", "/regles")

    @app.post("/regles/basculer")
    async def regles_basculer(req: Request):
        return await op_simple(req, "regle", "basculer", "/regles")

    @app.post("/regles/deplacer")
    async def regles_deplacer(req: Request):
        return await op_simple(req, "regle", "deplacer", "/regles")

    @app.post("/regles/confirmer")
    async def regles_confirmer(req: Request):
        s, f, redir = await debut(req)
        if redir:
            return redir
        jeton = f.get("jeton", "")
        if not RE_JETON.fullmatch(jeton):
            return o.RedirectResponse("/regles?ok=rien", 303)
        r = await o.action_async("regles", {"op": "confirmer", "jeton": jeton}, delai=30)
        retour = f.get("retour", "/regles")
        retour = retour if retour in ("/regles", "/objets", "/nat") else "/regles"
        return o.RedirectResponse(f"{retour}?ok={'garde' if r.get('fait') else 'rien'}", 303)

    @app.post("/regles/simuler", response_class=o.HTMLResponse)
    async def regles_simuler(req: Request):
        s, f, redir = await debut(req)
        if redir:
            return redir
        champs = ("src_zone", "src_ip", "dst_zone", "dst_ip", "proto", "port", "jour", "heure")
        flux = {k: str(f.get(k, ""))[:45].strip() for k in champs}
        r = await o.action_async("regles", {"op": "simuler", "flux": flux}, delai=30)
        if not r.get("ok"):
            res = {"erreur": "service_injoignable", "detail": ""}
        elif r.get("refuse"):
            res = {"erreur": r["refuse"] if r["refuse"] in CODES else "parametre", "detail": _detail(r.get("detail"))}
        else:
            res = r.get("resultat") or {}
        return await page_regles(req, s, simulation=res, flux=flux)

    # ------------------------------------------------------------ objets
    @app.get("/objets", response_class=o.HTMLResponse)
    async def objets(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        _ = o.traducteur(o.langue_de(req))
        etat = await lire()
        ok, e, d = messages(req)
        if etat is None:
            return o.rendu(req, "objets.html", s, etat=None, message_erreur="service_injoignable")
        ob = etat["conf"]["objets"]
        try:
            utilises = {x for r in etat["conf"]["regles"] for x in r["source"] + r["destination"]}
            utilises |= {"service:" + x for r in etat["conf"]["regles"] for x in r["service"]}
            utilises |= {"horaire:" + r["horaire"] for r in etat["conf"]["regles"] if r["horaire"]}
            utilises |= {x for n in etat["conf"]["nat"] for x in n["source_autorisee"]}
            utilises |= {"machine:" + m for g in ob["groupes"].values() for m in g["membres"]}
        except (KeyError, TypeError):
            utilises = set()
        connus = sorted(etat.get("noms", {}).items(), key=lambda x: x[1].lower())
        return o.rendu(req, "objets.html", s, etat=etat, ob=ob, base=etat["base"], utilises=utilises, connus=connus,
                       communs=sorted(etat["contexte"]["services"].items()), jours=JOURS,
                       message_ok=ok, message_erreur=e, detail=d, attente=etat.get("attente"))

    @app.post("/objets/enregistrer")
    async def objets_enregistrer(req: Request):
        s, f, redir = await debut(req)
        if redir:
            return redir
        t, ident, ancien = f.get("type", ""), f.get("id", "").strip(), f.get("ancien_id", "")
        if t not in TYPES:
            return o.RedirectResponse("/objets?e=parametre", 303)
        if not RE_ID.fullmatch(ident) or (ancien and not RE_ID.fullmatch(ancien)):
            return o.RedirectResponse("/objets?e=identifiant", 303)
        lib = f.get("libelle", "")[:60]
        if t == "machines":
            v = {"ip": f.get("ip", "").strip(), "mac": f.get("mac", "").strip(), "libelle": lib}
        elif t == "groupes":
            v = {"membres": [k[2:] for k, x in f.items() if k.startswith("m:") and x == "1" and RE_ID.fullmatch(k[2:])], "libelle": lib}
        elif t == "reseaux":
            v = {"cidr": f.get("cidr", "").strip(), "libelle": lib}
        elif t == "services":
            v = {"ports": [x for x in re.split(r"[\s,;]+", f.get("ports", "").strip().lower()) if x][:64], "libelle": lib}
        else:
            v = {"jours": [j for j in JOURS if f.get("j:" + j) == "1"], "debut": f.get("debut", "")[:5], "fin": f.get("fin", "")[:5], "libelle": lib}
        ch = {"objet": t, "op": "enregistrer", "id": ident, "valeur": v}
        if ancien:
            ch["ancien_id"] = ancien
        return await changer(req, s, f, ch, "/objets")

    @app.post("/objets/supprimer")
    async def objets_supprimer(req: Request):
        s, f, redir = await debut(req)
        if redir:
            return redir
        t, ident = f.get("type", ""), f.get("id", "")
        if t not in TYPES or not RE_ID.fullmatch(ident):
            return o.RedirectResponse("/objets?e=parametre", 303)
        return await changer(req, s, f, {"objet": t, "op": "supprimer", "id": ident}, "/objets")

    # ------------------------------------------------------------ NAT
    @app.get("/nat", response_class=o.HTMLResponse)
    async def nat(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        _ = o.traducteur(o.langue_de(req))
        etat = await lire()
        ok, e, d = messages(req)
        if etat is None:
            return o.rendu(req, "nat.html", s, etat=None, message_erreur="service_injoignable")
        ref = libelles(etat, _)
        cp = etat.get("compteurs", {})
        lignes = [dict(n, sources=[ref(x) for x in n["source_autorisee"]], touchee=cp.get("nat_" + n["id"])) for n in etat["conf"]["nat"]]
        modif = next((n for n in etat["conf"]["nat"] if n["id"] == req.query_params.get("id", "")), None)
        return o.rendu(req, "nat.html", s, etat=etat, lignes=lignes, base=etat["base"], choix=choix(etat, _, nat=True),
                       wans=etat["contexte"]["wans"], mode_reseau=etat["contexte"]["mode"], modif=modif,
                       message_ok=ok, message_erreur=e, detail=d, attente=etat.get("attente"))

    @app.post("/nat/enregistrer")
    async def nat_enregistrer(req: Request):
        s, f, redir = await debut(req)
        if redir:
            return redir
        ident = f.get("id", "")
        if ident and not RE_ID.fullmatch(ident):
            return o.RedirectResponse("/nat?e=identifiant", 303)
        v = {"nom": f.get("nom", "")[:80], "actif": f.get("actif") == "oui", "wan": f.get("wan", ""), "proto": f.get("proto", ""),
             "port_ext": f.get("port_ext", "").strip()[:11], "ip_int": f.get("ip_int", "").strip()[:15],
             "port_int": f.get("port_int", "").strip()[:5], "source_autorisee": _refs(f, "s:") or ["tout"],
             "commentaire": f.get("commentaire", "")[:300]}
        return await changer(req, s, f, {"objet": "nat", "op": "enregistrer", "id": ident, "valeur": v}, "/nat")

    @app.post("/nat/supprimer")
    async def nat_supprimer(req: Request):
        return await op_simple(req, "nat", "supprimer", "/nat")

    @app.post("/nat/basculer")
    async def nat_basculer(req: Request):
        return await op_simple(req, "nat", "basculer", "/nat")
