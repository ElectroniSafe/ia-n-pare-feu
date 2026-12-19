# IA-N Pare-feu — page « Que s'est-il passé ? » : un récit en phrases simples des
# dernières 24 heures (ou 7 jours), écrit par la box elle-même (aucune donnée ne sort),
# complété par l'analyse de l'assistant IA s'il est branché (local par défaut).
# Licence : GPL-3.0-or-later
import collections, json, os, re, time

MENU = [("/recit", "recit.menu")]
RSPAMD_LOG = "/var/log/rspamd/rspamd.log"
IA_ETAT = "/var/lib/ianpf/ia/ia-etat.json"


def courriels_refuses(o, depuis):
    """Nombre de courriels refusés par le filtre. Le journal de rspamd (adresses de courriel) n'est pas
    lisible par l'interface : le service d'actions compte et ne renvoie que le nombre."""
    r = o.action("courriels_refuses", {"depuis": float(depuis)}, delai=20)
    n = r.get("n", 0)
    return n if isinstance(n, int) else 0


def brancher(app, o):
    C = o.C

    @app.get("/recit")
    def recit(req: o.Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        _ = o.traducteur(o.langue_de(req))
        jours = 7 if req.query_params.get("p") == "7" else 1
        depuis = time.time() - jours * 86400
        evts = [e for e in o.lire_evenements(5000, depuis) if e["type"] not in ("admin", "demarrage")]
        isolements = [e for e in evts if e.get("cle") == "msg.isolee"]
        bannis = [e for e in evts if e.get("cle") == "msg.banni"]
        dns = [e for e in evts if e["type"] == "dns"]
        zones = [e for e in evts if e["type"] == "zone"]
        alertes = [e for e in evts if e["type"] == "alerte" and e["gravite"] in ("critique", "important")]
        appareils = [e for e in evts if e["type"] == "inventaire" and e["gravite"] == "important"]
        mdp = [e for e in evts if e["type"] == "mot-de-passe" and e["gravite"] == "critique"]
        recommandes = [e for e in evts if e.get("cle") == "msg.isolement_recommande"]
        graves = [e for e in evts if e["gravite"] == "critique"]
        racines = collections.Counter()
        for e in dns:
            nom = str(e.get("params", {}).get("nom", "")).lstrip("*.")
            morceaux = [m for m in nom.split(".") if m]
            if len(morceaux) >= 2:
                racines[".".join(morceaux[-2:])] += 1
        etat = o.charger_etat()
        auteurs = {"agent": _("recit.auteur_box"), "ia": _("recit.auteur_ia"), "ia-mcp": _("recit.auteur_ia"),
                   "administrateur": _("recit.auteur_admin")}
        lang = getattr(_, "lang", "fr")
        quand = (lambda e: o.date(lang, e["t"])) if jours == 7 else (lambda e: e["t"][11:16])
        nom = lambda e: o.nom_texte(e.get("machine", ""), _)
        # actions automatiques : isolements ET bannissements (même compte que le tableau de bord)
        faits = []
        for e in isolements:
            faits.append(_("recit.fait_isolement", heure=quand(e), machine=nom(e),
                           raison=o.motif(e.get("params", {}).get("raison", ""), _), auteur=auteurs.get(e.get("auteur", "agent"), e.get("auteur", "")),
                           etat=_("recit.toujours_isolee") if e.get("machine") in etat["isolees"] else _("recit.liberee")))
        for e in bannis:
            faits.append(_("recit.fait_banni", heure=quand(e), machine=e.get("machine", ""),   # adresse Internet
                           raison=o.motif(e.get("params", {}).get("raison", ""), _)))
        resume = []
        if alertes:
            resume.append(_("recit.n_alertes", n=len(alertes)))
        if dns:
            resume.append(_("recit.n_dns", n=len(dns), exemples=", ".join(d for d, _x in racines.most_common(3))))
        if zones:
            resume.append(_("recit.n_zones", n=len(zones)))
        nm = courriels_refuses(o, depuis)
        if nm:
            resume.append(_("recit.n_courriels", n=nm))
        if appareils:
            resume.append(_("recit.n_appareils", n=len(appareils)))
        if mdp:
            resume.append(_("recit.n_mdp", n=len(mdp)))
        for e in recommandes:
            faits.append(_("recit.fait_recommande", heure=quand(e), machine=nom(e),
                           raison=o.motif(e.get("params", {}).get("raison", ""), _)))
        a_faire = []
        if etat["isolees"]:
            a_faire.append(_("recit.faire_isolee"))
        if recommandes:
            a_faire.append(_("recit.faire_recommande"))
        if mdp:
            a_faire.append(_("recit.faire_mdp"))
        # même source que le tableau de bord (état des protections, gardé 30 s)
        arretes = [nom_u for nom_u, _cle, ok in o.services() if not ok]
        if arretes:
            a_faire.append(_("recit.faire_panne"))
        branchee = (o.action("ia_lire", delai=10).get("conf") or {}).get("fournisseur", "aucune") not in ("", "aucune")
        ia = o.lire_json("ia-etat", {}) if branchee else {}
        return o.rendu(req, "recit.html", s, jours=jours, faits=faits, resume=resume, a_faire=a_faire,
                       calme=not (faits or resume or graves), ia_analyse=str(ia.get("analyse", ""))[:1200],
                       ia_date=o.date(lang, ia.get("derniere", "")))
