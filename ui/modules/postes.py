# IA-N Pare-feu — module « Postes Windows » (page /postes) : agent IA-N pour postes Windows.
# Liste des postes et de leur état, codes d'appairage, liste blanche des logiciels de prise en main,
# adresses qui gardent l'accès aux postes, propositions du mode apprentissage et refus expliqués avec
# un bouton « autoriser », bouton « libérer » (action existante « liberer »), page « ce qui est envoyé ».
# Séparation des privilèges : l'interface (ianpf-ui) ne lit ni n'écrit les fichiers du module ; tout
# passe par le service root (agent/ianpf_action.py, action « postes », opérations revalidées dans
# agent/ianpf_postes.py:action). Opérations qui changent quelque chose = SENSIBLES (code à 6 chiffres).
# Licence : GPL-3.0-or-later
import asyncio, ipaddress, os, re, time

MENU = [("/postes", "postes.menu")]
OPS_OK = ("code", "enregistre", "libere", "retire")
ERREURS = ("adresse", "confirmer", "echec")
RE_POSTE = re.compile(r"p[0-9a-f]{10}")
RE_H = re.compile(r"[0-9a-f]{16}")
RE_ID = re.compile(r"[A-HJ-NP-Z2-9]{4}")
RE_NOM = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}")
SERVICES = ("smb", "netbios", "rdp", "winrm", "rpc", "vnc", "autre")
CHAMPS_ENVOYES = [
    ("v", "1 (version du protocole)"), ("poste", "identifiant tiré au hasard à l'appairage (p + 10 chiffres hexadécimaux)"),
    ("seq", "compteur de messages"), ("etat", "sain | compromis"), ("agent", "version de l'agent"),
    ("systeme", "version de Windows (ex. 10.0.22631)"),
    ("defender", "temps_reel, cloud, cfa, asr {bloque, audit, arret}, falsification, mode, signatures_jours, strategie"),
    ("pare_feu", "regles (apprentissage | appliquees | erreur), profils_actifs, doublon_script"),
    ("appats", "poses, surveilles (nombres)"),
    ("incidents", "id, type, lieu (documents | bureau | amovible), processus (nom du programme fautif), arret, heure"),
    ("prises_en_main", "outil (catalogue fixe), evt (premiere_fois | hors_heures | hors_liste), heure"),
    ("apprentissage", "entrants [ip locale, service, n], asr_audit [regle, exe, h], outils_vus [catalogue]"),
    ("blocages", "ip locale, service, n"),
]


def ip_lan(v):
    try:
        a = ipaddress.IPv4Address(v)
    except ValueError:
        return False
    return a.is_private and not a.is_loopback and not a.is_link_local


def adresses(texte):
    """« 192.168.1.10 192.168.1.11 » -> liste ; None si une adresse est refusée."""
    l = [x for x in re.split(r"[\s,;]+", str(texte or "")) if x][:256]
    return l if all(ip_lan(x) for x in l) else None


def entier(f, cle, mini, maxi, defaut):
    try:
        v = int(str(f.get(cle, "")).strip())
    except ValueError:
        return defaut
    return v if mini <= v <= maxi else defaut


def sha_agent():
    """revue de sécurité n° 2 : SHA-256 de IA-N-Agent.exe livré avec CETTE version (etc/agent-windows.sha256, couvert par la
    signature de l'étiquette et du paquet) ; affiché dans la commande d'installation (-Sha256Agent). "" si absent."""
    ici = os.path.dirname(os.path.abspath(__file__))
    for d in ("etc-modeles", "etc"):
        try:
            v = open(os.path.join(ici, "..", "..", d, "agent-windows.sha256"), encoding="ascii").read(80).strip().lower()
        except (OSError, UnicodeDecodeError):
            continue
        if re.fullmatch(r"[0-9a-f]{64}", v):
            return v
    return ""


def brancher(app, o):

    def page(req, s, nouveau=None):
        r = o.action("postes", {"op": "etat"}, delai=20)
        if not r.get("ok"):
            return o.rendu(req, "postes.html", s, indisponible=True, postes=[], reglages={}, codes=[], outils=[], recus=[],
                           champs=CHAMPS_ENVOYES, empreinte="", box_ip="", port=8444, ok="", erreur="", nouveau=None,
                           delai_min=5)
        q = req.query_params
        isolees = o.charger_etat().get("isolees", {})
        for p in r.get("postes", []):
            p["isolee"] = p.get("ip", "") in isolees
            for i in p.get("incidents", []):
                h = i.get("heure", 0)
                i["quand"] = time.strftime("%Y-%m-%d %H:%M", time.localtime(h)) if isinstance(h, int) and h > 0 else "?"
        reg = r.get("reglages", {})
        return o.rendu(req, "postes.html", s, indisponible=False, postes=r.get("postes", []), reglages=reg,
                       codes=r.get("codes", []), outils=r.get("outils", []), recus=r.get("recus", []),
                       champs=CHAMPS_ENVOYES, empreinte=r.get("empreinte", ""), box_ip=r.get("box_ip", ""),
                       sha_agent=sha_agent(), port=r.get("port", 8444), delai_min=int(reg.get("delai_muet_s", 300)) // 60,
                       ok=q.get("ok", "") if q.get("ok", "") in OPS_OK else "",
                       erreur=q.get("e", "") if q.get("e", "") in ERREURS else "",
                       nouveau=nouveau)

    async def entree(req):
        s, redir = o.exiger(req)
        if redir:
            return None, None, redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return None, None, o.RedirectResponse("/postes", 303)
        return s, f, None

    @app.get("/postes")
    def postes(req: o.Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        return page(req, s)

    @app.post("/postes/code")
    async def postes_code(req: o.Request):
        s, f, redir = await entree(req)
        if redir:
            return redir
        typ = f.get("type") if f.get("type") in ("unique", "deploiement") else "unique"
        r = await o.action_sensible(req, s, f, "postes", {"op": "code", "type": typ, "max": entier(f, "max", 1, 500, 1),
                                                          "heures": entier(f, "heures", 1, 72, 24)}, delai=20)
        if not r.get("ok"):
            return o.RedirectResponse("/postes?e=echec", 303)
        # le code n'est montré qu'une fois, dans la page (jamais dans une adresse)
        return page(req, s, nouveau={"code": str(r.get("code", ""))[:19], "max": r.get("max", 1),
                                     "expire": time.strftime("%Y-%m-%d %H:%M", time.localtime(int(r.get("expire", 0))))})

    @app.post("/postes/code/annuler")
    async def postes_code_annuler(req: o.Request):
        s, f, redir = await entree(req)
        if redir:
            return redir
        cid = f.get("id", "")
        if not RE_ID.fullmatch(cid):
            return o.RedirectResponse("/postes?e=echec", 303)
        r = await o.action_sensible(req, s, f, "postes", {"op": "code_revoquer", "id": cid}, delai=20)
        return o.RedirectResponse("/postes?ok=enregistre" if r.get("ok") else "/postes?e=echec", 303)

    @app.post("/postes/reglages")
    async def postes_reglages(req: o.Request):
        s, f, redir = await entree(req)
        if redir:
            return redir
        reg = {"outils": [k[6:] for k, v in f.items() if k.startswith("outil_") and v == "1"][:64]}
        for k in ("admins", "serveurs", "exceptions"):
            # mode simple : une case cochée par machine (plusieurs valeurs) ; mode avancé : saisie libre
            l = adresses(" ".join(f.getlist(k)) if hasattr(f, "getlist") else f.get(k, ""))
            if l is None:
                return o.RedirectResponse("/postes?e=adresse", 303)
            reg[k] = l
        reg["delai_muet_s"] = entier(f, "delai", 2, 1440, 5) * 60
        debut, fin = entier(f, "heure_debut", 0, 23, 7), entier(f, "heure_fin", 1, 24, 20)
        if debut < fin:
            reg["heures"] = [debut, fin]
        # cases à cocher (une valeur « jours » par jour coché) ; l'ancienne saisie « 1 2 3 4 5 » reste acceptée
        brut = " ".join(f.getlist("jours")) if hasattr(f, "getlist") else str(f.get("jours", ""))
        jours = sorted({int(j) for j in re.findall(r"[1-7]", brut[:64])})
        if jours:
            reg["jours"] = jours
        reg["apprentissage_jours"] = entier(f, "apprentissage", 0, 60, 7)
        reg["isoler_compromis"] = f.get("isoler_compromis") == "1"
        reg["isoler_muet"] = f.get("isoler_muet") == "1"
        r = await o.action_sensible(req, s, f, "postes", {"op": "reglages", "reglages": reg}, delai=20)
        if r.get("ok"):
            await asyncio.to_thread(o.evenement, "info", "admin", o.ip_client(req), "msg.config", "administrateur",
                                    quoi="postes")
        return o.RedirectResponse("/postes?ok=enregistre" if r.get("ok") else
                                  "/postes?e=" + ("adresse" if r.get("erreur") == "adresse" else "echec"), 303)

    @app.post("/postes/poste")
    async def postes_poste(req: o.Request):
        s, f, redir = await entree(req)
        if redir:
            return redir
        pid, quoi = f.get("poste", ""), f.get("quoi", "")
        p = {"op": "poste", "poste": pid, "quoi": quoi}
        if not RE_POSTE.fullmatch(pid):
            return o.RedirectResponse("/postes?e=echec", 303)
        if quoi == "renommer":
            if not RE_NOM.fullmatch(f.get("nom", "")):
                return o.RedirectResponse("/postes?e=echec", 303)
            p["nom"] = f["nom"]
        elif quoi in ("autoriser_ip", "retirer_ip"):
            if not ip_lan(f.get("ip", "")):
                return o.RedirectResponse("/postes?e=adresse", 303)
            p["ip"] = f["ip"]
        elif quoi == "autoriser_asr":
            if not RE_H.fullmatch(f.get("h", "")):
                return o.RedirectResponse("/postes?e=echec", 303)
            p["h"] = f["h"]
        elif quoi == "prolonger_apprentissage":
            p["jours"] = 7
        elif quoi == "retirer":
            if f.get("confirmer") != "oui":
                return o.RedirectResponse("/postes?e=confirmer", 303)
        elif quoi not in ("terminer_apprentissage", "approuver"):   # approuver : poste appairé par code de déploiement (D-VPN-2)
            return o.RedirectResponse("/postes?e=echec", 303)
        r = await o.action_sensible(req, s, f, "postes", p, delai=20)
        ok = "retire" if quoi == "retirer" else "enregistre"
        return o.RedirectResponse(f"/postes?ok={ok}" if r.get("ok") else "/postes?e=echec", 303)

    @app.post("/postes/liberer")
    async def postes_liberer(req: o.Request):
        s, f, redir = await entree(req)
        if redir:
            return redir
        ip = f.get("ip", "")
        if not ip_lan(ip):
            return o.RedirectResponse("/postes?e=adresse", 303)
        # action existante « liberer » (sensible) : le surveillant des postes voit la libération et acquitte l'incident
        r = await o.action_sensible(req, s, f, "liberer", {"ip_cible": ip}, delai=30)
        return o.RedirectResponse("/postes?ok=libere" if r.get("ok") else "/postes?e=echec", 303)
