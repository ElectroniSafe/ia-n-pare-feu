# IA-N Pare-feu — page « Ce qui est envoyé » : transparence totale.
# Montre, pour chaque envoi possible vers l'extérieur (statistiques anonymes, portail,
# assistant IA en ligne), ce qui part réellement : liste des champs, exemple calculé à
# l'instant, et les derniers envois TELS QU'ILS SONT PARTIS. Coupure des statistiques en un clic.
# Fonctions facultatives (Système, nettoyeur mail, pays, filtrage web) : une carte par fonction qui renvoie
# vers sa propre page « Ce qui est envoyé » (gabarit transparence.html, clés tr.* de ui/langues/transparence).
# Licence : GPL-3.0-or-later
import asyncio, json, os

MENU = [("/transparence", "tr.menu", "avance")]
JOURNAUX = {"stats": "/var/lib/ianpf/stats/stats-envoyes.jsonl", "portail": "/var/lib/ianpf/portail/envoyes.jsonl",
            "ia": "/var/lib/ianpf/ia/ia-envoyes.jsonl"}
CHAMPS_STATS = ["id", "evenement", "jour", "version", "langue", "offre", "alertes_traitees", "menaces_bloquees"]


def derniers(o, nom, n=20):
    """Journaux d'envoi (root) lus par le service d'actions, liste fermée de noms."""
    lignes = o.derniers(nom, n)
    out = []
    for l in reversed(lignes):
        try:
            e = json.loads(l)
            out.append({"t": str(e.get("t", "")), "adresse": str(e.get("adresse", "")),
                        "resultat": str(e.get("resultat", "")),
                        "corps": json.dumps(e.get("corps", {}), ensure_ascii=False, indent=1)[:6000]})
        except ValueError:
            continue
    return out


def brancher(app, o):
    C = o.C

    @app.get("/transparence")
    def transparence(req: o.Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        # stats.json (identifiant aléatoire) est root seul : l'exemple est calculé par le service d'actions
        exemple = str(o.action("exemple_stats", delai=15).get("exemple", ""))
        # D-STATS-2 : état lu par le service root (« oui » seulement si choisi ET daté), jamais STATS_ANONYMES seul
        st = o.action("stats_anonymes", {"choix": "etat"}, delai=15)
        es = req.query_params.get("es", "")
        return o.rendu(req, "transparence.html", s, stats_actif=bool(st.get("ok")) and st.get("choix") == "oui",
                       erreur_stats=es if es in ("parametre", "echec") else "",
                       champs=CHAMPS_STATS, exemple=exemple,
                       envois_stats=derniers(o, "stats-envoyes"), envois_portail=derniers(o, "portail-envoyes"),
                       envois_ia=derniers(o, "ia-envoyes", 5),
                       portail_actif=bool(o.action("portail_etat", delai=15).get("relie")))

    @app.post("/transparence/stats")
    async def basculer(req: o.Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return o.RedirectResponse("/transparence", 303)
        # D-STATS-2 : case cochée = « oui », sinon « non » ; sans effet si inchangé ; code exigé (évènement posé par root)
        choix = "oui" if f.get("stats") == "oui" else "non"
        st = await o.action_async("stats_anonymes", {"choix": "etat"}, delai=15)
        if st.get("ok") and st.get("choix") == choix:
            return o.RedirectResponse("/transparence", 303)
        r = await o.action_sensible(req, s, f, "stats_anonymes", {"choix": choix}, delai=30)
        if not r.get("ok"):
            return o.RedirectResponse("/transparence?es=" + ("parametre" if r.get("erreur") == "parametre" else "echec"), 303)
        return o.RedirectResponse("/transparence", 303)
