# IA-N Pare-feu — module « Adresses IP » (page /adresses) : machines vues, noms, réservations,
# serveur DHCP de la box (assistant de reprise en 3 étapes), zones et ports, noms DNS locaux,
# détections (conflits d'adresse, serveur DHCP pirate, adresses fixes), import / export CSV.
# Tout ce qui exige root passe par le service d'actions (action « adresses », liste fermée d'opérations,
# revalidées par agent/ianpf_adresses.py) ; les opérations sensibles demandent le code à 6 chiffres.
# Isoler / libérer réutilisent les actions existantes « isoler » et « liberer ».
# Licence : GPL-3.0-or-later
import re, threading, time
from fastapi import Request

MENU = [("/adresses", "adr.nav")]
GROUPE = "reseau"        # groupe du menu latéral (à reprendre dans GROUPES_MENU de ui/ianpf_ui.py)
ICONE = "reseau"
RE_MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
RE_IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
RE_ID = re.compile(r"^[a-z][a-z0-9_]{0,15}$")
RE_IFACE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
NOM_MAX = 40             # même limite que l'action « renommer » (RE_NOM_RENOM) et nom_ok() de agent/ianpf_adresses.py
OK = ("renomme", "reserve", "reserve_conseil", "supprime", "isole", "libere", "dhcp_regle", "dhcp_oui", "dhcp_arme",
      "dhcp_coupe", "sonde", "zone_nom", "zone_ports", "zone_ports_rien", "import")
ERREURS = ("mac", "nom", "ip", "ip_reseau", "ip_zone", "ip_box", "ip_reservee", "ip_utilisee", "plein", "absente",
           "plage", "plage_reseau", "plage_box", "bail", "zone", "mode", "port", "port_lan", "port_double", "pare_feu",
           "sonde", "autre_serveur", "dhcp_echec", "confirmer", "csv", "parametre", "service", "isoler")
# résultats à montrer une fois (sonde, refus, erreurs d'import) : par session, en mémoire, 5 min au plus
RESULTATS, VERROU = {}, threading.Lock()
VIE_RESULTAT = 300


def _garder(s, cle, v):
    with VERROU:
        for k in [k for k, (t, _v) in RESULTATS.items() if time.time() - t > VIE_RESULTAT]:
            RESULTATS.pop(k, None)
        if len(RESULTATS) < 256:
            RESULTATS[(s["csrf"], cle)] = (time.time(), v)


def _reprendre(s, cle):
    with VERROU:
        t, v = RESULTATS.pop((s["csrf"], cle), (0, None))
    return v if time.time() - t <= VIE_RESULTAT else None


def _vu(ts):
    try:
        return time.strftime("%d/%m/%Y %H:%M", time.localtime(float(ts))) if ts else ""
    except (TypeError, ValueError, OverflowError):
        return ""


def brancher(app, o):

    def adr(op, p=None, delai=30):
        return o.action("adresses", {"op": op, **(p or {})}, delai=delai)

    def retour(ok="", e="", ancre=""):
        q = f"?ok={ok}" if ok in OK else (f"?e={e}" if e in ERREURS else "")
        return o.RedirectResponse("/adresses" + q + (("#" + ancre) if ancre else ""), 303)

    def erreur(r, defaut="parametre"):
        e = r.get("erreur", "")
        return e if e in ERREURS else ("service" if e in ("inconnue", "injoignable") else defaut)

    async def entree(req):
        s, redir = o.exiger(req)
        if redir:
            return None, None, redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return None, None, o.RedirectResponse("/adresses", 303)
        return s, f, None

    def lignes(e, _, q):
        out = []
        zones_noms = e.get("zones_noms") or {}
        for m in e.get("machines", []):
            mac = m.get("mac", "")
            if not RE_MAC.match(mac):
                continue
            fab = str(m.get("fabricant") or "").split(",")[0].strip()[:40]
            if m.get("nom"):
                titre, sous = m["nom"], " · ".join(x for x in (m.get("nom_reseau"), fab) if x)
            elif m.get("nom_reseau"):
                titre, sous = m["nom_reseau"], fab
            elif fab:
                titre, sous = fab, ""
            else:
                titre, sous = _("adr.fab.aleatoire") if m.get("aleatoire") else _("adr.fab.inconnu"), ""
            z = m.get("zone") or ""
            r = m.get("reservation") or {}
            etats = []
            if m.get("conflit"):
                etats.append(("g-critique", _("adr.etat.conflit")))
            if m.get("isolee"):
                etats.append(("g-critique", _("adr.etat.isolee")))
            if r:
                etats.append(("", _("adr.etat.reservee")))
            elif m.get("bail"):
                etats.append(("", _("adr.etat.bail")))
            texte = " ".join((titre, sous, m.get("ip", ""), mac, m.get("dns", ""))).lower()
            if q and q not in texte:
                continue
            out.append({"mac": mac, "ip": m.get("ip", ""), "titre": titre, "sous": sous,
                        "zone": zones_noms.get(z) or (_("adr.zone." + z) if z in ("internet", "pc", "cameras", "serveurs", "autre")
                                                     else z or _("adr.zone.inconnue")),
                        "port": m.get("port", ""), "port_switch": m.get("port_switch", ""), "vu": _vu(m.get("derniere")),
                        "tri": (0 if m.get("conflit") or m.get("isolee") else 1, -(m.get("derniere") or 0)),
                        "etats": etats, "reservation": r.get("ip", ""), "nom": m.get("nom", ""), "dns": m.get("dns", ""),
                        "isolee": bool(m.get("isolee")), "internet": z == "internet"})
        out.sort(key=lambda l: l["tri"])
        return out

    @app.get("/adresses", response_class=o.HTMLResponse)
    def adresses(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        _ = o.traducteur(o.langue_de(req))
        r = adr("etat")
        integre = bool(r.get("ok"))
        e = r if integre else {}
        q = req.query_params.get("q", "").strip().lower()[:64]
        ok, err = req.query_params.get("ok", ""), req.query_params.get("e", "")
        d = e.get("dhcp") or {}
        det = e.get("detections") or {}
        machines = lignes(e, _, q)
        reservations = sorted(
            ({"mac": m["mac"], "ip": m["reservation"], "titre": m["titre"], "dns": m["dns"]} for m in machines if m["reservation"]),
            key=lambda x: tuple(int(p) for p in x["ip"].split(".")) if RE_IP.match(x["ip"]) else (999,))
        return o.rendu(req, "adresses.html", s, integre=integre, e=e, d=d, det=det, machines=machines,
                       reservations=reservations, q=q, mode_reseau=e.get("mode", "pont"),
                       sonde=_reprendre(s, "sonde"), import_erreurs=_reprendre(s, "import"),
                       message_ok=("adr.ok." + ok) if ok in OK else "",
                       message_erreur=("adr.e." + err) if err in ERREURS else ("" if integre else "adr.e.service"))

    @app.post("/adresses/renommer")
    async def renommer(req: Request):
        s, f, redir = await entree(req)
        if redir:
            return redir
        mac = f.get("mac", "").strip().lower()
        if not RE_MAC.match(mac):
            return retour(e="mac", ancre="machines")
        # même action privilégiée que /machine/renommer de l'interface (« renommer », sensible) : un seul chemin
        # d'écriture de noms.json, implanté par agent/ianpf_adresses.py (validation + noms DNS régénérés)
        nom = " ".join(f.get("nom", "").split())
        if len(nom) > NOM_MAX:       # jamais tronqué en silence : le nom serait enregistré autrement que saisi
            return retour(e="nom", ancre="machines")
        r = await o.action_sensible(req, s, f, "renommer", {"mac": mac, "nom": nom})
        return retour(ok="renomme", ancre="machines") if r.get("ok") else retour(e=erreur(r, "nom"), ancre="machines")

    @app.post("/adresses/reserver")
    async def reserver(req: Request):
        s, f, redir = await entree(req)
        if redir:
            return redir
        mac, ip = f.get("mac", "").strip().lower(), f.get("ip", "").strip()
        if not RE_MAC.match(mac) or not RE_IP.match(ip):
            return retour(e="ip", ancre="machines")
        if len(f.get("nom", "").strip()) > NOM_MAX:
            return retour(e="nom", ancre="machines")
        p = {"op": "reserver", "mac": mac, "ip": ip, "nom": f.get("nom", "").strip()}
        if RE_ID.match(f.get("zone", "")):
            p["zone"] = f["zone"]
        r = await o.action_sensible(req, s, f, "adresses", p)
        if not r.get("ok"):
            return retour(e=erreur(r), ancre="machines")
        return retour(ok="reserve_conseil" if r.get("conseil") else "reserve", ancre="reservations")

    @app.post("/adresses/supprimer")
    async def supprimer(req: Request):
        s, f, redir = await entree(req)
        if redir:
            return redir
        mac = f.get("mac", "").strip().lower()
        if not RE_MAC.match(mac):
            return retour(e="mac", ancre="reservations")
        r = await o.action_sensible(req, s, f, "adresses", {"op": "supprimer", "mac": mac})
        return retour(ok="supprime", ancre="reservations") if r.get("ok") else retour(e=erreur(r), ancre="reservations")

    @app.post("/adresses/isoler")
    async def isoler(req: Request):
        s, f, redir = await entree(req)
        if redir:
            return redir
        ip = f.get("ip", "").strip()
        if not RE_IP.match(ip):
            return retour(e="ip", ancre="machines")
        if f.get("confirmer") != "oui":
            return retour(e="confirmer", ancre="machines")
        if f.get("action") == "liberer":
            r = await o.action_sensible(req, s, f, "liberer", {"ip_cible": ip})
            return retour(ok="libere", ancre="machines") if r.get("ok") else retour(e=erreur(r, "isoler"), ancre="machines")
        r = await o.action_sensible(req, s, f, "isoler", {"ip_cible": ip})   # code exigé au-delà du plafond
        if not r.get("ok") or not r.get("fait"):
            return retour(e="isoler", ancre="machines")
        return retour(ok="isole", ancre="machines")

    @app.post("/adresses/dhcp")
    async def dhcp(req: Request):
        s, f, redir = await entree(req)
        if redir:
            return redir
        op = f.get("op", "")
        zone = f.get("zone", "") if RE_ID.match(f.get("zone", "")) else ""
        if op == "sonder":
            r = await o.action_async("adresses", {"op": "sonder"}, delai=40)
            if not r.get("ok"):
                return retour(e=erreur(r, "sonde"), ancre="dhcp")
            _garder(s, "sonde", {"serveurs": r.get("serveurs", []), "quand": time.strftime("%H:%M:%S")})
            return retour(ok="sonde", ancre="dhcp")
        if op == "regler" or op == "activer":
            if op == "regler" or f.get("debut"):
                try:
                    bail = int(f.get("bail_h", "12"))
                except ValueError:
                    return retour(e="bail", ancre="dhcp")
                p = {"op": "dhcp_regler", "debut": f.get("debut", "").strip(), "fin": f.get("fin", "").strip(),
                     "bail_h": bail, "dns_local": f.get("dns_local", "oui") != "non"}
                if zone:
                    p["zone"] = zone
                r = await o.action_sensible(req, s, f, "adresses", p)
                if not r.get("ok"):
                    return retour(e=erreur(r, "plage"), ancre="dhcp")
                if op == "regler":
                    return retour(ok="dhcp_regle", ancre="dhcp")
            p = {"op": "dhcp_activer", "attendre": f.get("attendre") == "oui", "reprendre": f.get("reprendre") == "oui"}
            if zone:
                p["zone"] = zone
            r = await o.action_sensible(req, s, f, "adresses", p, delai=120)
            if not r.get("ok"):
                return retour(e=erreur(r, "sonde"), ancre="dhcp")
            etat = r.get("etat")
            if etat == "refuse":
                _garder(s, "sonde", {"serveurs": r.get("serveurs", []), "quand": time.strftime("%H:%M:%S"), "refus": True})
                return retour(e="autre_serveur", ancre="dhcp")
            if etat == "arme":
                _garder(s, "sonde", {"serveurs": r.get("serveurs", []), "quand": time.strftime("%H:%M:%S")})
                return retour(ok="dhcp_arme", ancre="dhcp")
            return retour(ok="dhcp_oui", ancre="dhcp") if etat == "oui" else retour(e="dhcp_echec", ancre="dhcp")
        if op == "desactiver":
            if f.get("confirmer") != "oui":
                return retour(e="confirmer", ancre="dhcp")
            p = {"op": "dhcp_desactiver", **({"zone": zone} if zone else {})}
            r = await o.action_sensible(req, s, f, "adresses", p, delai=60)
            return retour(ok="dhcp_coupe", ancre="dhcp") if r.get("ok") else retour(e=erreur(r), ancre="dhcp")
        return retour(e="parametre", ancre="dhcp")

    @app.post("/adresses/zones")
    async def zones(req: Request):
        s, f, redir = await entree(req)
        if redir:
            return redir
        if f.get("op") == "nom":
            zone = f.get("zone", "")
            if not RE_ID.match(zone):
                return retour(e="zone", ancre="zones")
            if len(f.get("nom", "").strip()) > NOM_MAX:
                return retour(e="nom", ancre="zones")
            r = await o.action_async("adresses", {"op": "zone_nom", "zone": zone, "nom": f.get("nom", "").strip()})
            return retour(ok="zone_nom", ancre="zones") if r.get("ok") else retour(e=erreur(r), ancre="zones")
        if f.get("op") == "ports":
            p = {"op": "zone_ports"}
            for role in ("lan", "cam", "srv"):
                v = f.get(role, "")
                if v and not RE_IFACE.match(v):
                    return retour(e="port", ancre="zones")
                p[role] = v
            if f.get("confirmer") != "oui":
                return retour(e="confirmer", ancre="zones")
            r = await o.action_sensible(req, s, f, "adresses", p, delai=150)
            if not r.get("ok"):
                return retour(e=erreur(r, "port"), ancre="zones")
            return retour(ok="zone_ports" if r.get("change") else "zone_ports_rien", ancre="zones")
        return retour(e="parametre", ancre="zones")

    @app.get("/adresses/export.csv")
    def exporter(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        r = adr("exporter")
        if not r.get("ok") or not isinstance(r.get("csv"), str):
            return retour(e=erreur(r, "csv"), ancre="csv")
        nom = "ianpf-adresses-" + time.strftime("%Y%m%d") + ".csv"
        return o.Response(r["csv"].encode("utf-8"), media_type="text/csv; charset=utf-8",
                          headers={"Content-Disposition": f'attachment; filename="{nom}"',
                                   "X-Content-Type-Options": "nosniff"})

    @app.post("/adresses/importer")
    async def importer(req: Request):
        s, f, redir = await entree(req)
        if redir:
            return redir
        texte = f.get("csv", "")
        if not texte.strip():
            return retour(e="csv", ancre="csv")
        r = await o.action_sensible(req, s, f, "adresses",
                                    {"op": "importer", "csv": texte[:60000], "remplacer": f.get("remplacer") == "oui"}, delai=60)
        if not r.get("ok"):
            return retour(e=erreur(r, "csv"), ancre="csv")
        if not r.get("applique"):
            _garder(s, "import", [e for e in r.get("erreurs", []) if isinstance(e, dict)][:50])
            return retour(e="csv", ancre="csv")
        return retour(ok="import", ancre="reservations")
