# IA-N Pare-feu — module « Priorité de bande passante » (page /qos) : anti-engorgement (CAKE) et
# priorités (visio, interactif, normal, gros transferts) par application, zone et machine ; mesure de
# la latence sous charge (graphique) et test de débit facultatif.
# Séparation des privilèges : l'interface (ianpf-ui) ne lance ni tc ni nft. Tout passe par le service
# root (agent/ianpf_action.py, action « qos », opérations revalidées dans agent/ianpf_qos.py:action) :
#   etat (lecture), enregistrer / activer (SENSIBLES : code à 6 chiffres), mesurer.
# Le test de débit ne part que sur clic de l'administrateur, vers la cible qu'il a réglée (aucune par défaut).
# Licence : GPL-3.0-or-later
import re
from markupsafe import Markup, escape

MENU = [("/qos", "qos.menu")]
CLASSES = ("visio", "interactif", "normal", "gros")
LIENS = ("fibre", "cable", "vdsl", "vdsl_pppoe", "adsl", "brut")
OPTIONS = ("filtre_ack", "priorites_dscp", "marquer_dscp", "nettoyer_dscp_entrant")
OK = ("enregistre", "active", "desactive", "mesure")
ERREURS = ("parametre", "classe", "nom", "ports", "adresse", "cible", "lien", "interface", "debit", "application",
           "zone", "machine", "debits_manquants", "interface_pppoe", "occupe", "nft", "controle",
           "passerelle_injoignable", "ligne", "echec")
RE_ID = re.compile(r"[a-z][a-z0-9_]{0,15}")


def _mbit(v):
    """« 18,5 » (Mbit/s, saisie) -> 18500 (kbit/s) ; None si illisible."""
    v = str(v or "").strip().replace(",", ".").replace(" ", "")
    if not v:
        return 0
    if not re.fullmatch(r"\d{1,5}(\.\d{1,3})?", v):
        return None
    return int(round(float(v) * 1000))


def _entier(f, cle, mini, maxi, defaut):
    try:
        v = int(str(f.get(cle, "")).strip())
    except ValueError:
        return defaut
    return v if mini <= v <= maxi else defaut


def _lignes(texte, n_champs, maxi=256):
    """Lignes non vides découpées en n_champs mots au plus (le dernier, le nom, garde ses espaces) ;
    le nom est facultatif. None si une ligne a trop peu de mots."""
    out = []
    for l in str(texte or "").splitlines()[:maxi]:
        l = l.strip()
        if not l or l.startswith("#"):
            continue
        m = l.split(None, n_champs - 1)
        if len(m) < n_champs - 1:
            return None
        out.append(m)
    return out


def conf_du_formulaire(f):
    """Formulaire -> configuration brute (le service root la revalide entièrement). (conf, erreur)."""
    c = {"version": 1, "actif": f.get("actif") == "1", "pourcentage": _entier(f, "pourcentage", 50, 100, 90),
         "gros_transfert_mo": _entier(f, "gros_transfert_mo", 0, 100000, 0),
         "applications": sorted(k[4:] for k, v in f.items() if k.startswith("app_") and v == "1")[:64],
         "mesure": {"cible_debit": str(f.get("cible_debit", "")).strip()[:300],
                    "cible_latence": str(f.get("cible_latence", "")).strip()[:253]}}
    for o in OPTIONS:
        c[o] = f.get(o) == "1"
    liens = []
    for lid in str(f.get("lien_ids", "")).split()[:4]:
        if not RE_ID.fullmatch(lid):
            return None, "lien"
        up, down = _mbit(f.get(f"montant_{lid}")), _mbit(f.get(f"descendant_{lid}"))
        if up is None or down is None:
            return None, "debit"
        liens.append({"id": lid, "montant_kbit": up, "descendant_kbit": down,
                      "type_lien": f.get(f"type_{lid}") if f.get(f"type_{lid}") in LIENS else "fibre",
                      "interface": str(f.get(f"interface_{lid}", "")).strip()[:15]})
    c["liens"] = liens
    c["zones"] = {k[5:]: v for k, v in f.items() if k.startswith("zone_") and RE_ID.fullmatch(k[5:]) and v in CLASSES}
    m = _lignes(f.get("machines"), 3)
    p = _lignes(f.get("ports_perso"), 4)
    d = _lignes(f.get("destinations"), 3)
    if m is None or p is None or d is None:
        return None, "ligne"
    c["machines"] = [{"adresse": x[0], "classe": x[1] if len(x) > 1 else "", "nom": x[2] if len(x) > 2 else ""} for x in m]
    c["ports_perso"] = [{"classe": x[0], "proto": x[1] if len(x) > 1 else "", "ports": x[2] if len(x) > 2 else "",
                         "nom": x[3] if len(x) > 3 else ""} for x in p]
    c["destinations"] = [{"classe": x[0], "reseau": x[1] if len(x) > 1 else "", "nom": x[2] if len(x) > 2 else ""} for x in d]
    return c, ""


def texte_lignes(liste, champs):
    return "\n".join(" ".join(str(x.get(k, "")) for k in champs).strip() for x in liste if isinstance(x, dict))


def _pas(vmax):
    for p in (1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000):
        if vmax / p <= 5:
            return p, p * max(1, -(-int(vmax) // p))
    return 5000, 5000 * max(1, -(-int(vmax) // 5000))


def graphe_latence(m, _):
    """Barres de latence (une par ping) : bleu au repos, orange sous charge, rouge = réponse perdue.
    Même rendu que les graphiques du tableau de bord (SVG étiré, graduations en HTML, aucun style en ligne)."""
    ech = m.get("echantillons") if isinstance(m, dict) else None
    if not ech:
        return None
    phases = m.get("phases") or []
    phase_de = {}
    for ph in phases:
        for i in range(int(ph.get("debut", 0)), int(ph.get("fin", 0))):
            phase_de[i] = ph.get("nom", "")
    vals = [r for _t, r in ech if isinstance(r, (int, float))]
    pas, vmax = _pas(max(vals) if vals else 10)
    n = len(ech)
    W, H = n * 4, 100
    titre = _("qos.mesure.graphe")
    o = [f'<div class="graphe" role="img" aria-label="{escape(titre)}">',
         '<div class="g-y" aria-hidden="true">' + "".join(f"<span>{v}</span>" for v in range(vmax, -1, -pas)) + "</div>",
         f'<svg class="g-barres" viewBox="0 0 {W} {H}" preserveAspectRatio="none" xmlns="http://www.w3.org/2000/svg">']
    for v in range(0, vmax + 1, pas):
        y = H - H * v / vmax
        o.append(f'<line class="g-grille" x1="0" x2="{W}" y1="{y:.2f}" y2="{y:.2f}" vector-effect="non-scaling-stroke"/>')
    for i, (t, r) in enumerate(ech):
        ph = phase_de.get(i, "repos")
        if isinstance(r, (int, float)):
            h, cl = max(0.8, H * min(r, vmax) / vmax), "g-info" if ph == "repos" else "g-important"
            info = _("qos.mesure.point", t=t, ms=round(r, 1), phase=_("qos.phase." + ph))
        else:
            h, cl = float(H), "g-critique"
            info = _("qos.mesure.perdu", t=t, phase=_("qos.phase." + ph))
        o.append(f'<g><title>{escape(info)}</title><rect class="g-zone" x="{i * 4}" y="0" width="4" height="{H}"/>'
                 f'<rect class="{cl}" x="{i * 4 + 0.6:.1f}" y="{H - h:.2f}" width="2.8" height="{h:.2f}"/></g>')
    o.append("</svg></div>")
    return Markup("".join(o))


def brancher(app, o):

    def page(req, s):
        r = o.action("qos", {"op": "etat"}, delai=25)
        q = req.query_params
        ok = q.get("ok", "") if q.get("ok", "") in OK else ""
        err = q.get("e", "") if q.get("e", "") in ERREURS else ""
        if not r.get("ok"):
            return o.rendu(req, "qos.html", s, indisponible=True, ok=ok, erreur=err)
        _ = o.traducteur(o.langue_de(req))
        conf = r.get("conf") if isinstance(r.get("conf"), dict) else {}
        liens_conf = {l.get("id"): l for l in conf.get("liens", []) if isinstance(l, dict)}
        liens = []
        for l in r.get("liens", []):
            lc = liens_conf.get(l.get("id"), {})
            liens.append({**l, "montant": (lc.get("montant_kbit") or 0) / 1000, "descendant": (lc.get("descendant_kbit") or 0) / 1000,
                          "type_lien": lc.get("type_lien", "fibre"), "interface": lc.get("interface", "")})
        apps = conf.get("applications")
        catalogue = r.get("catalogue", {})
        if not isinstance(apps, list):
            apps = [k for k, v in catalogue.items() if v.get("defaut")]
        par_classe = {c: sorted((k, v) for k, v in catalogue.items() if v.get("classe") == c) for c in CLASSES}
        m = r.get("mesure") if isinstance(r.get("mesure"), dict) else {}
        etat = r.get("etat") if isinstance(r.get("etat"), dict) else {}
        raison = str(etat.get("erreur", "")).split(":")[0]
        return o.rendu(req, "qos.html", s, indisponible=False, ok=ok, erreur=err, conf=conf, etat=etat, raison_retour=raison if raison in ERREURS else "echec",
                       mode_reseau=r.get("mode", "pont"), liens=liens, zones=r.get("zones", []), apps=apps,
                       par_classe=par_classe, classes=CLASSES, types_lien=LIENS, stats=r.get("stats", []),
                       compteurs=r.get("compteurs", {}), mesure=m, graphe=graphe_latence(m, _),
                       mesure_en_cours=bool(r.get("mesure_en_cours")),
                       machines=texte_lignes(conf.get("machines", []), ("adresse", "classe", "nom")),
                       ports_perso=texte_lignes(conf.get("ports_perso", []), ("classe", "proto", "ports", "nom")),
                       destinations=texte_lignes(conf.get("destinations", []), ("classe", "reseau", "nom")))

    async def entree(req):
        s, redir = o.exiger(req)
        if redir:
            return None, None, redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return None, None, o.RedirectResponse("/qos", 303)
        return s, f, None

    def erreur(r):
        code = str(r.get("erreur", "echec")).split(":")[0]
        return o.RedirectResponse("/qos?e=" + (code if code in ERREURS else "echec"), 303)

    @app.get("/qos")
    def qos(req: o.Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        return page(req, s)

    @app.post("/qos/enregistrer")
    async def qos_enregistrer(req: o.Request):
        s, f, redir = await entree(req)
        if redir:
            return redir
        c, err = conf_du_formulaire(f)
        if err:
            return o.RedirectResponse("/qos?e=" + err, 303)
        # application jusqu'à ~1 min (vérification de la passerelle, retour arrière éventuel)
        r = await o.action_sensible(req, s, f, "qos", {"op": "enregistrer", "conf": c}, delai=200)
        if not r.get("ok"):
            return erreur(r)
        return o.RedirectResponse("/qos?ok=enregistre", 303)

    @app.post("/qos/activer")
    async def qos_activer(req: o.Request):
        s, f, redir = await entree(req)
        if redir:
            return redir
        oui = f.get("oui") == "1"
        r = await o.action_sensible(req, s, f, "qos", {"op": "activer", "oui": oui}, delai=200)
        if not r.get("ok"):
            return erreur(r)
        return o.RedirectResponse("/qos?ok=" + ("active" if oui else "desactive"), 303)

    @app.post("/qos/mesurer")
    async def qos_mesurer(req: o.Request):
        s, f, redir = await entree(req)
        if redir:
            return redir
        r = await o.action_async("qos", {"op": "mesurer"}, delai=40)
        if not r.get("ok"):
            return erreur(r)
        return o.RedirectResponse("/qos?ok=mesure", 303)
