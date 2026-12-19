# IA-N Pare-feu — module « Appareils » : inventaire du réseau, zone objets,
# vérification (sur demande) du mot de passe d'usine des caméras et objets connectés.
# Les actions (zone objets, vérification du mot de passe) sont faites par le service d'actions root
# (agent/ianpf_action.py), qui revérifie tout avec agent/ianpf_inventaire.py ; l'interface (utilisateur
# ianpf-ui) lit l'inventaire par ce même service (fichier root) et n'utilise ici que les fonctions de lecture.
# Licence : GPL-3.0-or-later
import importlib.util, os, re, time
from fastapi import Request

MENU = [("/appareils", "inv.nav")]
RE_MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
OK = {"objets": "inv.ok.objets", "retire": "inv.ok.retire", "mdp": "inv.mdp.en_cours", "renommer": "renommer.ok"}
ERREURS = {"adresse": "inv.e.adresse", "nft": "inv.e.nft", "protegee": "inv.e.protegee",
           "categorie": "inv.e.categorie", "occupe": "inv.e.occupe", "confirmer": "inv.e.confirmer",
           "renommer_invalide": "renommer.invalide", "renommer_indisponible": "renommer.indisponible"}
ORDRE = {"isolee": 0, "mdp": 0, "nouveau": 1, "regarder": 1, "normal": 2}
EN_COURS_MAX = 120   # au-delà, une vérification « en cours » est considérée comme perdue


def _chemin_agent():
    for p in ("/opt/ianpf/agent/ianpf_inventaire.py",
              os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "agent", "ianpf_inventaire.py")):
        if os.path.exists(p):
            return os.path.abspath(p)
    return ""


def _charger_inventaire():
    p = _chemin_agent()
    spec = importlib.util.spec_from_file_location("ianpf_inventaire", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def etat(a, maintenant, nouveau_s):
    if (a.get("mdp") or {}).get("resultat") == "trouve":
        return "mdp"
    if not a.get("initial") and maintenant - a.get("premiere", 0) < nouveau_s:
        return "nouveau"
    if a.get("categorie") == "camera" and a.get("zone") not in ("cameras", "inconnue"):
        return "regarder"
    return "normal"


def brancher(app, o):
    C = o.C
    inv = _charger_inventaire()
    inv.charger_textes()
    # inventaire.json est root seul : lu par le service d'actions (copie propre à ce module, rien d'autre ne change)
    inv._lire_brut = lambda: o.lire_json("inventaire", {})

    def lignes(_):
        maintenant = time.time()
        out = []
        app_, objets = inv.lire_tout()
        isolees = o.charger_etat()["isolees"]   # même état que le tableau de bord et la fiche machine
        for mac in objets:   # objet dont les données ont été purgées : il reste dans la zone
            if mac not in app_:
                out.append({"mac": mac, "ip": "", "titre": _("inv.objets.absent"), "sous": "", "zone": "",
                            "categorie": "", "vu": "", "tri": 0, "etat": "normal", "etat_txt": _("inv.etat.normal"),
                            "objets": True, "conseil": False, "verifiable": False, "mdp_txt": "", "mdp_quand": ""})
        for mac, a in app_.items():
            e = "isolee" if a.get("ip") in isolees else etat(a, maintenant, inv.NOUVEAU_S)
            m = a.get("mdp") or {}
            res = m.get("resultat", "")
            if res == "en_cours" and maintenant - m.get("quand", 0) > EN_COURS_MAX:
                res = "injoignable"
            # nom lisible : même résolveur que tous les écrans (nom donné, poste, réseau, fabricant)
            ident = o.identite(mac, _)
            titre = ident["nom"]
            if ident["source"] in ("inconnue", ""):
                titre = _("inv.fab.aleatoire") if int(mac[:2], 16) & 2 else _("inv.fab.inconnu")
            sous = ident["fabricant"] if ident["source"] in ("admin", "poste", "reseau") else ""
            lang = getattr(_, "lang", "fr")
            out.append({
                "mac": mac, "ip": a.get("ip", ""), "titre": titre, "sous": sous, "lien": ident["lien"],
                "nom_donne": ident["source"] == "admin", "type": ident["type"], "port": ident["port"],
                "zone": _("inv.zone." + a.get("zone", "inconnue")), "categorie": ident["type"],
                "vu": o.date(lang, a.get("derniere", 0)), "tri": a.get("derniere", 0),
                "etat": e, "etat_txt": _("detail.isolee_court") if e == "isolee" else _("inv.etat." + e), "objets": a.get("objets", False),
                "conseil": e == "regarder",
                "verifiable": a.get("categorie") in ("camera", "objet") and inv.adresse_verifiable(a.get("ip", "")),
                "mdp_txt": _("inv.mdp." + res, compte=m.get("compte", "")) if res else "",
                "mdp_quand": o.date(lang, m["quand"]) if res and m.get("quand") else "",
                # D-SYS-SW-1 (SYS-10) : type deviné d'après le nom seulement ; cible montrée avant la vérification
                "par_nom": a.get("categorie_par_nom") is True, "fabricant": ident["fabricant"],
                "premiere": o.date(lang, a["premiere"]) if a.get("premiere") else "",
            })
        out.sort(key=lambda l: (ORDRE[l["etat"]], -l["tri"]))
        return out

    @app.get("/appareils", response_class=o.HTMLResponse)
    def appareils(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        _ = o.traducteur(o.langue_de(req))
        try:
            jours = max(1, min(365, int(C.lire_conf().get("INVENTAIRE_JOURS", inv.JOURS_DEFAUT))))
        except ValueError:
            jours = inv.JOURS_DEFAUT
        ok, e = req.query_params.get("ok", ""), req.query_params.get("e", "")
        r = req.query_params.get("r", "")
        if r in ("ok", "invalide", "indisponible"):   # retour du renommage (/machine/renommer)
            ok, e = ("renommer", "") if r == "ok" else ("", "renommer_" + r)
        return o.rendu(req, "appareils.html", s, appareils=lignes(_), jours=jours,
                       message_ok=OK.get(ok, ""), message_erreur=ERREURS.get(e, ""))

    def _mac(f):
        mac = f.get("mac", "").strip().lower()
        return mac if RE_MAC.fullmatch(mac) and inv.mac_valide(mac) else ""

    @app.post("/appareils/objets")
    async def appareils_objets(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return o.RedirectResponse("/appareils", 303)
        mac, action = _mac(f), f.get("action", "")
        if not mac or action not in ("mettre", "retirer"):
            return o.RedirectResponse("/appareils?e=adresse", 303)
        r = await o.action_sensible(req, s, f, "objets", {"mac": mac, "oui": action == "mettre"}, delai=60)
        if not r.get("ok"):
            err = r.get("erreur", "")
            return o.RedirectResponse(f"/appareils?e={err if err in ERREURS else 'nft'}", 303)
        return o.RedirectResponse("/appareils?ok=" + ("objets" if action == "mettre" else "retire"), 303)

    @app.post("/appareils/mdp")
    async def appareils_mdp(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return o.RedirectResponse("/appareils", 303)
        if f.get("comprends") != "oui":
            return o.RedirectResponse("/appareils?e=confirmer", 303)
        mac = _mac(f)
        if not mac:
            return o.RedirectResponse("/appareils?e=adresse", 303)
        # contrôles (catégorie, adresse vérifiable, une seule vérification à la fois), marque « en cours »,
        # journal et lancement dans l'espace réseau de la box : tout côté root, dans le service d'actions
        # SYS-10 : le service root peut exiger le code (élévation redemandée puis requête rejouée)
        r = await o.action_sensible(req, s, f, "verifier_mdp", {"mac": mac}, delai=30)
        if not r.get("ok"):
            err = r.get("erreur", "")
            return o.RedirectResponse(f"/appareils?e={err if err in ERREURS else 'adresse'}", 303)
        return o.RedirectResponse("/appareils?ok=mdp", 303)
