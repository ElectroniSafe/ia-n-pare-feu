# IA-N Pare-feu — module « Blocage par pays » (page /pays) : géo-filtrage entrant / sortant.
# Liste des pays par continent (cases à cocher, recherche, compteurs de refus par pays), liste blanche
# prioritaire, préréglages (« VPN seulement depuis l'UE », « pays à risque »), mise à jour de la base.
# Base : DB-IP « IP to Country Lite », CC BY 4.0 — attribution « IP Geolocation by DB-IP » avec lien,
# affichée sur la page (obligation de la licence).
# Séparation des privilèges : l'interface (ianpf-ui) ne lit ni n'écrit /etc/ianpf/pays.json ni la base ;
# tout passe par le service root (agent/ianpf_action.py, action « pays », opérations revalidées dans
# agent/ianpf_pays.py:action). Opérations qui changent quelque chose = SENSIBLES (code à 6 chiffres).
# Licence : GPL-3.0-or-later
import asyncio, ipaddress, re, unicodedata

MENU = [("/pays", "pays.menu", "avance")]
OK_PERMIS = ("enregistre", "retire", "maj", "base")
ERREURS = ("echec", "base", "adresse", "service", "trop", "seul_vide", "nft", "occupe", "zones", "reseau")
ORDRE_CONTINENTS = ("EU", "AF", "AS", "NA", "SA", "OC", "AN", "ZZ")
RE_CC = re.compile(r"[A-Z]{2}")
RE_SERVICE = re.compile(r"(tcp|udp)/\d{1,5}(-\d{1,5})?")
RE_ID = re.compile(r"[a-z][a-z0-9_]{0,15}")
BLANCHE_MAX = 512
# articles en tête des noms irlandais et maltais (CLDR) : ignorés pour le tri alphabétique
RE_ARTICLE = re.compile(r"^(an |na |(?:i?[lcdnrstxz]|ic|iz)-)")


def sans_accents(t):
    return "".join(c for c in unicodedata.normalize("NFD", t) if unicodedata.category(c) != "Mn").casefold()


def reseaux(texte):
    """Liste blanche saisie (une adresse ou un réseau par ligne, espaces ou virgules) ; None si refus."""
    l = [x for x in re.split(r"[\s,;]+", str(texte or "")) if x]
    if len(l) > BLANCHE_MAX:
        return None
    out = []
    for x in l:
        try:
            n = ipaddress.ip_network(x, strict=False)
        except ValueError:
            return None
        out.append(str(n.network_address) if n.prefixlen == n.max_prefixlen else str(n))
    return out


def services(texte):
    l = [x.lower() for x in re.split(r"[\s,;]+", str(texte or "")) if x]
    if len(l) > 32 or not all(RE_SERVICE.fullmatch(x) for x in l):
        return None
    return l


def fusionner(pol, pre):
    """Politique affichée = politique enregistrée + cases du préréglage (rien n'est enregistré)."""
    e, s = dict(pol.get("entrant", {})), dict(pol.get("sortant", {}))
    pe = pre.get("entrant", {})
    for k in ("bloques", "seulement", "services"):
        e[k] = sorted(set(e.get(k, [])) | set(pe.get(k, [])))
    ps = pre.get("sortant", {})
    s["bloques"] = sorted(set(s.get("bloques", [])) | set(ps.get("bloques", [])))
    return {**pol, "actif": True, "entrant": e, "sortant": s}


def brancher(app, o):

    def page(req, s):
        q = req.query_params
        _ = o.traducteur(o.langue_de(req))
        r = o.action("pays", {"op": "etat"}, delai=30)
        if not r.get("ok"):
            return o.rendu(req, "pays.html", s, indisponible=True, groupes=[], pol={}, base={}, recherche="",
                           ok="", erreur="", pre="", prereglages={}, zones=[], compteurs_total=(0, 0), r={})
        pol = r.get("politique", {})
        pre = q.get("pre", "")
        if pre in r.get("prereglages", {}):
            pol = fusionner(pol, r["prereglages"][pre])
        else:
            pre = ""
        e, so = pol.get("entrant", {}), pol.get("sortant", {})
        bloques_e, bloques_s, seul = set(e.get("bloques", [])), set(so.get("bloques", [])), set(e.get("seulement", []))
        cpt = r.get("compteurs", {})
        recherche = q.get("q", "")[:40]
        rq = sans_accents(recherche.strip())
        groupes = {}
        for cc, cont, donnees in r.get("pays", []):
            if not (isinstance(cc, str) and RE_CC.fullmatch(cc)):
                continue
            nom = _("pays.nom." + cc)
            nom = cc if nom == "pays.nom." + cc else nom
            cle = sans_accents(nom) + " " + cc.casefold()
            tri = RE_ARTICLE.sub("", sans_accents(nom))   # « an Ghearmáin », « il-Ġermanja » : rangés à G
            c = cpt.get(cc, {})
            groupes.setdefault(cont if cont in ORDRE_CONTINENTS else "ZZ", []).append({
                "cc": cc, "nom": nom, "cle": cle, "tri": tri, "donnees": bool(donnees),
                "e": cc in bloques_e, "s": cc in bloques_s, "o": cc in seul,
                "ne": int(c.get("entrant", 0)), "ns": int(c.get("sortant", 0)),
                "visible": not rq or rq in cle})
        liste = []
        for cont in ORDRE_CONTINENTS:
            l = sorted(groupes.get(cont, []), key=lambda x: x["tri"])
            if l:
                liste.append({"code": cont, "pays": l, "choisis": sum(1 for x in l if x["e"] or x["s"] or x["o"]),
                              "visibles": sum(1 for x in l if x["visible"])})
        total = (sum(int(v.get("entrant", 0)) for v in cpt.values()), sum(int(v.get("sortant", 0)) for v in cpt.values()))
        return o.rendu(req, "pays.html", s, indisponible=False, groupes=liste, pol=pol, r=r, base=r.get("base", {}),
                       recherche=recherche, pre=pre, prereglages=r.get("prereglages", {}), zones=r.get("zones", []),
                       compteurs_total=total,
                       ok=q.get("ok", "") if q.get("ok", "") in OK_PERMIS else "",
                       erreur=q.get("e", "") if q.get("e", "") in ERREURS else "")

    async def entree(req):
        s, redir = o.exiger(req)
        if redir:
            return None, None, redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return None, None, o.RedirectResponse("/pays", 303)
        return s, f, None

    def retour(r, ok):
        if r.get("ok"):
            return o.RedirectResponse(f"/pays?ok={ok}", 303)
        e = r.get("erreur", "")
        return o.RedirectResponse("/pays?e=" + (e if e in ERREURS else "echec"), 303)

    @app.get("/pays")
    def pays(req: o.Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        return page(req, s)

    @app.post("/pays/politique")
    async def pays_politique(req: o.Request):
        s, f, redir = await entree(req)
        if redir:
            return redir
        choix = {"e": [], "s": [], "o": []}
        for k, v in f.items():
            m = re.fullmatch(r"([eso])_([A-Z]{2})", k)
            if m and v == "1":
                choix[m.group(1)].append(m.group(2))
        sv, bl = services(f.get("services", "")), reseaux(f.get("blanche", ""))
        if sv is None:
            return o.RedirectResponse("/pays?e=service", 303)
        if bl is None:
            return o.RedirectResponse("/pays?e=adresse", 303)
        zones = sorted(k[2:] for k, v in f.items() if k.startswith("z_") and v == "1" and RE_ID.fullmatch(k[2:]))
        pol = {"version": 1, "actif": f.get("actif") == "1",
               "entrant": {"bloques": sorted(set(choix["e"])), "seulement": sorted(set(choix["o"])), "services": sv},
               "sortant": {"bloques": sorted(set(choix["s"])), "zones": zones, "journal": f.get("journal") == "1"},
               "liste_blanche": bl}
        r = await o.action_sensible(req, s, f, "pays", {"op": "politique", "politique": pol}, delai=180)
        if r.get("ok"):
            await asyncio.to_thread(o.evenement, "info", "admin", o.ip_client(req), "msg.config", "administrateur",
                                    quoi="pays")
        return retour(r, "base" if r.get("base") == "absente" else "enregistre")

    @app.post("/pays/retirer")
    async def pays_retirer(req: o.Request):
        s, f, redir = await entree(req)
        if redir:
            return redir
        r = await o.action_sensible(req, s, f, "pays", {"op": "retirer"}, delai=60)
        return retour(r, "retire")

    @app.post("/pays/maj")
    async def pays_maj(req: o.Request):
        s, f, redir = await entree(req)
        if redir:
            return redir
        r = await o.action_sensible(req, s, f, "pays", {"op": "maj"}, delai=40)
        return retour(r, "maj")
