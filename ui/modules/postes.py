# IA-N Pare-feu — module « Postes Windows » (page /postes) : agent IA-N pour postes Windows.
# Liste des postes et de leur état, codes d'appairage, liste blanche des logiciels de prise en main,
# adresses qui gardent l'accès aux postes, propositions du mode apprentissage et refus expliqués avec
# un bouton « autoriser », bouton « libérer » (action existante « liberer »), page « ce qui est envoyé ».
# Séparation des privilèges : l'interface (ianpf-ui) ne lit ni n'écrit les fichiers du module ; tout
# passe par le service root (agent/ianpf_action.py, action « postes », opérations revalidées dans
# agent/ianpf_postes.py:action). Opérations qui changent quelque chose = SENSIBLES (code à 6 chiffres).
# Licence : GPL-3.0-or-later
import asyncio, hashlib, ipaddress, json, os, re, time

MENU = [("/postes", "postes.menu")]
OPS_OK = ("code", "enregistre", "libere", "retire")
ERREURS = ("adresse", "confirmer", "echec")
RE_POSTE = re.compile(r"p[0-9a-f]{10}")
RE_ID = re.compile(r"[A-HJ-NP-Z2-9]{4}")
RE_NOM = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}")
SERVICES = ("smb", "netbios", "rdp", "winrm", "rpc", "vnc", "autre")
CHAMPS_ENVOYES = [
    ("v", "1 (version du protocole)"), ("poste", "identifiant tiré au hasard à l'appairage (p + 10 chiffres hexadécimaux)"),
    ("seq", "compteur de messages"), ("etat", "sain | compromis"), ("agent", "version de l'agent"),
    ("systeme", "version de Windows (ex. 10.0.22631)"),
    ("defender", "temps_reel, cloud, cfa, asr {bloque, audit, arret}, falsification, mode, signatures_jours, strategie"),
    ("pare_feu", "regles (apprentissage | appliquees | erreur | serveur), profils_actifs, doublon_script"),
    ("appats", "poses, surveilles (nombres)"),
    ("incidents", "id, type (appat_modifie | appat_renomme | appat_supprime | renommages_masse), lieu (documents | bureau | amovible), "
                  "processus (nom du programme fautif), arret, heure"),
    ("prises_en_main", "outil (catalogue fixe), evt (premiere_fois | hors_heures | hors_liste), heure"),
    ("apprentissage", "entrants [ip locale, service, n], asr_audit [regle, exe], outils_vus [catalogue]"),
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


def liste_paquet():
    """Liste du paquet de l'agent livrée avec CETTE version signée du pare-feu (etc/agent-windows-paquet.sha256,
    couverte par la signature Ed25519 des versions), jamais lue sur le poste ni sur le partage.
    Renvoie (SHA-256 de la liste, SHA-256 de installer-agent.ps1) ou ("", "") si absente ou mal formée."""
    racine = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    dossier = "etc-modeles" if os.path.isdir(os.path.join(racine, "etc-modeles")) else "etc"
    try:
        with open(os.path.join(racine, dossier, "agent-windows-paquet.sha256"), "rb") as f:
            octets = f.read(65537)
        texte = octets.decode("ascii")
    except (OSError, ValueError):
        return "", ""
    if len(octets) > 65536 or not texte.endswith("\n") or "\r" in texte:
        return "", ""
    inst = ""
    for ligne in texte[:-1].split("\n"):
        m = re.fullmatch(r"([0-9a-f]{64})  (\S+)", ligne)
        if not m:
            return "", ""
        if m.group(2) == "installer-agent.ps1":
            inst = m.group(1)
    return (hashlib.sha256(octets).hexdigest(), inst) if inst else ("", "")


def commande_agent(etat):
    """Commande unique, à coller dans PowerShell administrateur depuis le dossier du paquet. Elle copie le script dans
    Program Files (écriture réservée aux administrateurs), vérifie le SHA-256 de CETTE copie, puis la lance avec
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File : la dérogation ne vaut que pour ce processus, la
    stratégie d'exécution de la machine n'est jamais changée. Le script vérifie ensuite chaque fichier contre la liste."""
    h_liste, h_inst = liste_paquet()
    adresse, port = etat.get("box_ip"), etat.get("port", 8444)
    empreinte = etat.get("empreinte")
    if not h_liste or not isinstance(adresse, str) or not ip_lan(adresse):
        return ""
    if not re.match(r"^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)", adresse):
        return ""
    if not isinstance(port, int) or not 1024 <= port <= 65535:
        return ""
    if not isinstance(empreinte, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", empreinte):
        return ""
    # Le code est demandé masqué par l'installateur, jamais copié dans la commande ni dans l'historique.
    return ("& { $ErrorActionPreference='Stop'; $d=$PWD.ProviderPath; "
            "$p=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) ([guid]::NewGuid().ToString()+'.ps1'); "
            "[IO.File]::Copy((Join-Path $d 'installer-agent.ps1'),$p); try { "
            f"if ((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash -ne '{h_inst}') {{ throw 'IA-N : installer-agent.ps1 modifie (SHA-256)' }}; "
            "& (Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\\v1.0\\powershell.exe') -NoProfile -ExecutionPolicy Bypass "
            f"-File $p -Source $d -Box '{adresse}' -Port {port} -Empreinte '{empreinte}' -Sha256Liste '{h_liste}'; "
            "if ($LASTEXITCODE -ne 0) { throw 'IA-N : installation interrompue' } "
            "} finally { [IO.File]::Delete($p) } }")


def brancher(app, o):

    def page(req, s, nouveau=None):
        r = o.action("postes", {"op": "etat"}, delai=20)
        if not r.get("ok"):
            return o.rendu(req, "postes.html", s, indisponible=True, postes=[], reglages={}, codes=[], outils=[], recus=[],
                           champs=CHAMPS_ENVOYES, empreinte="", box_ip="", port=8444, ok="", erreur="", nouveau=None,
                           delai_min=5)
        q = req.query_params
        isolees = o.charger_etat().get("isolees", {})
        t = time.time()
        for p in r.get("postes", []):
            iso = isolees.get(p.get("ip", ""))
            fin = iso.get("jusqu", 0) if isinstance(iso, dict) else 0
            # isolement limité dans le temps (renommages en série) : échéance affichée, rien après échéance
            p["isolee"] = isinstance(iso, dict) and (not fin or fin > t)
            p["isole_jusqu"] = time.strftime("%Y-%m-%d %H:%M", time.localtime(fin)) if p["isolee"] and fin else ""
            ids = [i.get("id") for i in p.get("incidents", []) if isinstance(i.get("id"), int)]
            p["incident_ouvert"] = max(ids) if ids and max(ids) > max(p.get("vu_admin", 0) or 0, 0) and not p["isolee"] \
                and p.get("etat") == "compromis" else 0
            for i in p.get("incidents", []):
                h = i.get("heure", 0)
                i["quand"] = time.strftime("%Y-%m-%d %H:%M", time.localtime(h)) if isinstance(h, int) and h > 0 else "?"
        reg = r.get("reglages", {})
        return o.rendu(req, "postes.html", s, indisponible=False, postes=r.get("postes", []), reglages=reg,
                       codes=r.get("codes", []), outils=r.get("outils", []), recus=r.get("recus", []),
                       champs=CHAMPS_ENVOYES, empreinte=r.get("empreinte", ""), box_ip=r.get("box_ip", ""),
                       commande_agent=commande_agent(r) if nouveau else "", port=r.get("port", 8444),
                       delai_min=int(reg.get("delai_muet_s", 300)) // 60,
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
        reg["isoler_rafale"] = f.get("isoler_rafale") == "1"
        # mêmes bornes que la box (agent/ianpf_postes.py) ; hors bornes : valeur par défaut
        reg["rafale_seuil"] = entier(f, "rafale_seuil", 4, 64, 8)
        reg["rafale_fenetre_s"] = entier(f, "rafale_fenetre_s", 2, 60, 5)
        reg["rafale_signaux"] = entier(f, "rafale_signaux", 2, 10, 2)
        reg["rafale_convergence_min"] = entier(f, "rafale_convergence_min", 1, 120, 10)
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
        elif quoi == "acquitter":
            # « Incident vu » : alerte seule acquittée (numéro revalidé par la box)
            n = entier(f, "incident", 1, 2 ** 31 - 1, 0)
            if not n:
                return o.RedirectResponse("/postes?e=echec", 303)
            p["incident"] = n
        elif quoi == "prolonger_apprentissage":
            p["jours"] = 7
        elif quoi == "retirer":
            if f.get("confirmer") != "oui":
                return o.RedirectResponse("/postes?e=confirmer", 303)
        elif quoi not in ("terminer_apprentissage", "approuver"):   # approuver : poste appairé par un code de déploiement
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
