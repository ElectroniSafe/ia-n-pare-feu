# IA-N Pare-feu — module « Portail ElectroniSafe » (page /portail) : offre confort FACULTATIVE.
# L'interface ne parle JAMAIS au portail elle-même : elle tourne sous l'utilisateur « ianpf-ui », dans un
# bac à sable, hors de l'espace réseau de la box. Elle transmet la demande au service d'actions root
# (agent/ianpf_action.py, action « portail ») qui revalide licence / adresse / code, refuse une adresse
# de portail interne (bouclage, lien local, réseau privé, ou nom qui s'y résout : anti-SSRF), dépose la
# demande (fichier root 600, effacé à la lecture : la licence et le code ne passent jamais en argument
# ni dans le journal) et lance agent/ianpf_portail.py dans une unité systemd passagère placée dans
# l'espace réseau de la box (NETNS). portail.json (jeton) et le dossier du connecteur restent root seul :
# leur état utile arrive par l'action « portail_etat ».
# Mise à jour GRATUITE à la main : « Vérifier » lance « ianpf-maj telecharger » (signature vérifiée),
# puis « Installer » lance « ianpf-maj installer » (même unité que la page /mises-a-jour : une seule
# opération de mise à jour à la fois).
# Licence : GPL-3.0-or-later
import json, os, re, subprocess, time
import urllib.parse
from fastapi import Request
import asyncio

MENU = [("/portail", "nav.portail", "avance")]
AGENT = "/opt/ianpf/agent/ianpf_portail.py"
MAJ_BIN = "/opt/ianpf/bin/ianpf-maj"
CONF_PORTAIL = "/etc/ianpf/portail.json"
DOSSIER = "/var/lib/ianpf/portail"
ETAT = os.path.join(DOSSIER, "etat.json")
# PF-M1 (revue du 17/12, restauration) : demande et code à montrer dans le dossier root de la restauration (lus et
# écrits par le service d'actions seulement ; jamais par l'interface)
DEMANDE = "/var/lib/ianpf-restauration/demande.json"
# Y-B3 : raisons possibles d'un fichier local gardé à la restauration (ianpf_portail.raison_non_restaurable)
RAISONS_LOCALES = ("regle_refusee", "contenu_refuse", "json_invalide", "trop_grand", "illisible", "non_restaurable",
                   "reseau_invisible")   # Z-M2
CODE_A_MONTRER = "/var/lib/ianpf-restauration/code-a-montrer"
VERIFICATION = os.path.join(DOSSIER, "verification.json")
DEPOT = "/var/lib/ianpf/maj/depot"
JOURNAL_ENVOIS = "/var/lib/ianpf/portail/envoyes.jsonl"   # écrit par le connecteur, format fixe (V-H1 : son dossier)
UNITE = "ianpf-portail-operation"
UNITE_SANS_RESEAU = "ianpf-portail-sans-reseau"   # appliquer / abandonner une restauration (sans réseau)
UNITE_MAJ = "ianpf-maj-operation"
RE_LICENCE = re.compile(r"[A-Z0-9]{4,8}(-[A-Z0-9]{4,8}){2,6}")
RE_ARCHIVE = re.compile(r"ianpf-(\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[a-z0-9]{1,16})?)\.tar\.gz")
RE_HTTPS = re.compile(r"https://[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(?::\d{1,5})?(?:/[A-Za-z0-9._-]{1,64}){0,6}")
URL_BANC = "http://198.51.100.90:8090"
MESSAGES = {"lancee": "ok", "erreur": "erreur", "licence": "erreur", "occupe": "attention", "confirmer": "erreur",
            "accord": "ok", "option": "attention"}
# résultats d'opération qui ont un message clair (clé portail.res_<code>) ; les autres restent affichés tels quels
RESULTATS_CLAIRS = ("licence_deja_activee", "echec_retabli", "echec_non_retabli", "restauration_expiree",
                    "confirmation_renforcee", "sauvegarde_ancienne", "sauvegarde_ancienne_repli",
                    "restauration_changee")   # PF-M3 : la sauvegarde ouverte n'est plus celle qui était affichée
RE_FICHIER = re.compile(r"[A-Za-z0-9._@+/-]{1,300}")


def _quand(v):
    """V-B6 : horodatage de l'état du service du portail ; hors bornes ou illisible = vide (jamais d'erreur 500)."""
    if not isinstance(v, (int, float)) or isinstance(v, bool) or not 0 <= v <= 4102444800:
        return ""
    try:
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(v))
    except (OverflowError, OSError, ValueError):
        return ""


def restauration(e):
    """Sauvegarde ouverte et en attente de confirmation (revue du 17/12, H2/M5) : date authentifiée, fichiers."""
    r = e.get("restauration")
    if not isinstance(r, dict) or not isinstance(r.get("expire"), (int, float)) or r["expire"] < time.time():
        return {}
    liste = lambda k: [x for x in r.get(k, []) if isinstance(x, str) and RE_FICHIER.fullmatch(x)][:200] \
        if isinstance(r.get(k), list) else []
    cles = lambda k, n=200: [x for x in r.get(k, []) if isinstance(x, str) and re.fullmatch(r"[A-Z0-9_?]{1,40}", x)][:n] \
        if isinstance(r.get(k), list) else []
    n = r.get("nombres") if isinstance(r.get("nombres"), list) and len(r["nombres"]) == 3 else [0, 0, 0]
    return {"date": re.sub(r"[^0-9: -]", "", str(r.get("date", "")))[:19],
            "jours": r["jours"] if isinstance(r.get("jours"), int) else 0,
            "ancienne": r.get("ancienne") is True, "autre": r.get("autre_empreinte") is True,
            "ajoutes": liste("ajoutes"), "changes": liste("changes"), "supprimes": liste("supprimes"),
            "nombres": [x if isinstance(x, int) else 0 for x in n],
            "refusees": cles("refusees", 40), "inconnues": cles("inconnues", 40),
            # B6 (vérification du 17/12) : NOMS des réglages de ianpf.conf ajoutés, changés, retirés (sans valeur)
            "conf_ajoutees": cles("conf_ajoutees"), "conf_changees": cles("conf_changees"),
            "conf_retirees": cles("conf_retirees"),
            # B8 : sauvegarde de repli servie par le portail (la dernière y est abîmée)
            "repli": r.get("repli") is True,
            # PF-M2 / PF-B4 : seconde case exigée (ancienne, repli, autre empreinte), décidée à l'ouverture
            "renforcee": r.get("renforcee") is True or r.get("ancienne") is True,
            # PF-H1 : fichiers ignorés ; PF-M3 : empreinte montrée, renvoyée par le formulaire « Appliquer »
            "ignores": liste("ignores"),
            # Z-M2 (vérification de c287570) : raison de chaque fichier de la sauvegarde écarté (code fermé)
            "ignores_raisons": [(n, (r.get("ignores_raisons") or {}).get(n)) for n in liste("ignores")
                                if isinstance(r.get("ignores_raisons"), dict)
                                and (r.get("ignores_raisons") or {}).get(n) in RAISONS_LOCALES],
            # V-M3 : réglages propres à ce pare-feu gardés (la sauvegarde en portait une autre valeur)
            "gardees": cles("gardees", 60),
            # X-M1 (vérification de 1c4adb8) : fichiers de CE pare-feu écartés de la sauvegarde : gardés, jamais supprimés
            "locaux_gardes": liste("locaux_gardes"),
            # Y-B3 (vérification de 30a9359) : raison de chacun (code fermé, texte traduit dans la page)
            "locaux_raisons": [(n, (r.get("locaux_raisons") or {}).get(n) if (r.get("locaux_raisons") or {}).get(n) in
                                RAISONS_LOCALES else "non_restaurable") for n in liste("locaux_gardes")]
            if isinstance(r.get("locaux_raisons"), dict) else [(n, "non_restaurable") for n in liste("locaux_gardes")],
            # V-B1 : règles d'inspection locales avant / après ; V-B3 : à refaire à la main
            "regles": [x for x in r["regles"]] if isinstance(r.get("regles"), list) and len(r["regles"]) == 2
            and all(isinstance(x, int) and not isinstance(x, bool) for x in r["regles"]) else [],
            "a_refaire": [x for x in r.get("a_refaire", []) if x in ("ia", "autodefense", "postes", "adresses")]
            if isinstance(r.get("a_refaire"), list) else [],
            "empreinte": r["empreinte"] if isinstance(r.get("empreinte"), str)
            and re.fullmatch(r"[0-9a-f]{16}", r["empreinte"]) else ""}


def espace_client(url):
    """Option 2 (16/12/2026) : adresse de l'espace client, tirée de l'adresse du portail relié (https seulement)."""
    try:
        u = urllib.parse.urlsplit(str(url or ""))
    except ValueError:
        return ""
    if u.scheme != "https" or not u.hostname or u.username or u.password:
        return ""
    return "https://%s/pare-feu/espace/" % u.netloc


def sauvegarde_proposee(o):
    """La sauvegarde (et sa restauration) n'existe que si la licence l'inclut : le portail la propose."""
    e = o.action("portail_etat", delai=15).get("etat")
    p = e.get("propositions") if isinstance(e, dict) else None
    return isinstance(p, dict) and p.get("sauvegarde") is True
OPTIONS = ("maj_auto", "sauvegarde", "alertes")


def actif(unite):
    try:   # lecture seule : permise à l'utilisateur ianpf-ui
        r = subprocess.run(["systemctl", "is-active", unite], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return True
    return r.stdout.strip() in ("active", "activating", "reloading")


async def lancer(o, op, ctx=None, **p):
    """Opération portail (relier, delier, sauvegarder, restaurer, verifier-maj, installer) par le service
    d'actions root. Renvoie "" ou un code d'erreur de MESSAGES. ctx = (req, session, formulaire) pour les
    opérations sensibles (relier, delier, restaurer, installer) : code à 6 chiffres exigé côté root."""
    if ctx:
        r = await o.action_sensible(*ctx, "portail", {"op": op, **p}, delai=120)
    else:
        r = await o.action_async("portail", {"op": op, **p}, delai=120)
    if r.get("ok"):
        return ""
    e = r.get("erreur", "")
    return e if e in ("licence", "occupe", "confirmer") else "erreur"


def url_ok(o, url):
    """Contrôle de forme seulement (retour rapide) ; le contrôle complet, anti-SSRF compris, est côté root."""
    url = url.strip().rstrip("/")
    if url == URL_BANC and o.C.lire_conf().get("MODE") == "banc":
        return url
    return url if RE_HTTPS.fullmatch(url) and ".." not in url else ""


def envois(o, n=10):
    """Les derniers messages réellement envoyés, tels qu'ils sont partis (secrets masqués)."""
    lignes = o.derniers("portail-envoyes", n)
    out = []
    for l in reversed(lignes):
        try:
            out.append(json.dumps(json.loads(l), ensure_ascii=False, indent=1))
        except ValueError:
            pass
    return out


def depot():
    out = []
    try:
        noms = sorted(os.listdir(DEPOT))
    except OSError:
        return out
    for n in noms:
        m = RE_ARCHIVE.fullmatch(n)
        p = os.path.join(DEPOT, n)
        if m and os.path.isfile(p) and not os.path.islink(p) and os.path.isfile(p + ".sig"):
            out.append({"nom": n, "version": m.group(1)})
    return out


def brancher(app, o):
    def aller(m=""):
        return o.RedirectResponse("/portail" + (f"?m={m}" if m else ""), 303)

    async def formulaire_ok(req):
        s, redir = o.exiger(req)
        if redir:
            return None, None, redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return None, None, aller("erreur")
        return s, f, None

    @app.get("/portail")
    def page(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        pe = o.action("portail_etat", {"montrer_code": True}, delai=15)   # B7 : SEULE page qui affiche le code
        e = pe.get("etat") if isinstance(pe.get("etat"), dict) else {}
        relie = bool(pe.get("relie"))
        statut = ("expire" if e.get("statut") == "expire" else "relie") if relie else "non_relie"
        code = str(pe.get("code", ""))   # le code de récupération est montré UNE fois (effacé par le service)
        lic = str(pe.get("licence_fin", ""))
        quand = lambda k: _quand(e.get(k))
        c = o.C.lire_conf()
        m = req.query_params.get("m", "")
        op = e.get("operation", {}) if isinstance(e.get("operation"), dict) else {}
        return o.rendu(req, "portail.html", s, restauration=restauration(e) if relie else {},
                       resultat_clair=op.get("resultat") if op.get("resultat") in RESULTATS_CLAIRS else "", statut=statut, site=str(pe.get("site", "")),
                       espace=espace_client(pe.get("url", "")) if relie else "",
                       licence=("…" + lic[-4:]) if lic else "", adresse=str(pe.get("url", "")) or c.get("PORTAIL_URL", ""),
                       options=e.get("options", {}) if relie and isinstance(e.get("options"), dict) else {},
                       expire=e.get("expire", ""),
                       # D-SYS-6 (SYS-11) : le portail propose, l'administrateur accepte ici (code) ou retire (sans code)
                       propositions=e.get("propositions", {}) if relie and isinstance(e.get("propositions"), dict) else {},
                       accords=[k for k in (pe.get("accords") or []) if k in OPTIONS] if isinstance(pe.get("accords"), list) else [],
                       dernier_rapport=quand("dernier_rapport"), derniere_sauvegarde=quand("derniere_sauvegarde"),
                       erreur=re.sub(r"[^a-z0-9_]", "", str(e.get("erreur", "")))[:40] if relie else "",
                       envois=envois(o),
                       operation=e.get("operation", {}) if isinstance(e.get("operation"), dict) else {},
                       ignorees=e.get("ignorees", {}) if relie else {},
                       non_sauvegardes=e.get("non_sauvegardes", []) if relie else [],   # W-B9
                       code=code if re.fullmatch(r"[A-Z0-9-]{20,40}", code) else "",
                       en_cours=actif(UNITE) or actif(UNITE_SANS_RESEAU), maj_en_cours=actif(UNITE_MAJ),
                       maj_url=c.get("MAJ_URL", "").startswith("https://"), verification=pe.get("verification") if isinstance(pe.get("verification"), dict) else {},
                       fichiers=depot(), message=m if m in MESSAGES else "", message_classe=MESSAGES.get(m, ""))

    @app.post("/portail/relier")
    async def relier(req: Request):
        s, f, redir = await formulaire_ok(req)
        if redir:
            return redir
        licence = re.sub(r"\s", "", f.get("licence", "")).upper()
        url = url_ok(o, f.get("adresse", ""))
        if not RE_LICENCE.fullmatch(licence) or not url or os.path.exists(CONF_PORTAIL):
            return aller("licence")
        err = await lancer(o, "relier", (req, s, f), licence=licence, url=url)
        if err:
            return aller(err)
        await asyncio.to_thread(o.evenement, "info", "portail", o.ip_client(req), "msg.portail_demande", "administrateur", quoi="relier")
        return aller("lancee")

    @app.post("/portail/accord")
    async def accord(req: Request):
        s, f, redir = await formulaire_ok(req)
        if redir:
            return redir
        option, accepter = f.get("option", ""), f.get("accepter") == "oui"
        if option not in OPTIONS:
            return aller("erreur")
        err = await lancer(o, "accord", (req, s, f) if accepter else None, option=option, accepter=accepter)
        return aller(err or "accord")

    @app.post("/portail/delier")
    async def delier(req: Request):
        s, f, redir = await formulaire_ok(req)
        if redir:
            return redir
        if f.get("confirmer") != "oui":
            return aller("confirmer")
        err = await lancer(o, "delier", (req, s, f))
        return aller(err or "lancee")

    @app.post("/portail/sauvegarder")
    async def sauvegarder(req: Request):
        s, f, redir = await formulaire_ok(req)
        if redir:
            return redir
        if not await asyncio.to_thread(sauvegarde_proposee, o):
            return aller("option")
        err = await lancer(o, "sauvegarder")
        return aller(err or "lancee")

    @app.post("/portail/restaurer")
    async def restaurer(req: Request):
        s, f, redir = await formulaire_ok(req)
        if redir:
            return redir
        code = re.sub(r"[\s-]", "", f.get("code", "")).upper()
        if f.get("confirmer") != "oui" or not re.fullmatch(r"[A-Z2-9]{30}", code):
            return aller("confirmer")
        if not await asyncio.to_thread(sauvegarde_proposee, o):
            return aller("option")
        err = await lancer(o, "restaurer", (req, s, f), code=code)   # 1er temps : ouvrir et montrer, rien n'est appliqué
        if err:
            return aller(err)
        await asyncio.to_thread(o.evenement, "important", "portail", o.ip_client(req), "msg.portail_demande", "administrateur", quoi="restaurer")
        return aller("lancee")

    @app.post("/portail/restauration/appliquer")
    async def appliquer_restauration(req: Request):
        """2e temps (revue du 17/12, H2/M5) : appliquer la sauvegarde montrée, après confirmation ; plus de 30 jours :
        confirmation renforcée (seconde case)."""
        s, f, redir = await formulaire_ok(req)
        if redir:
            return redir
        if f.get("confirmer") != "oui":
            return aller("confirmer")
        empreinte = str(f.get("empreinte", ""))
        if not re.fullmatch(r"[0-9a-f]{16}", empreinte):   # PF-M3 : jamais d'application sans le résumé montré
            return aller("confirmer")
        err = await lancer(o, "appliquer_restauration", (req, s, f), ancienne=f.get("ancienne") == "oui",
                           empreinte=empreinte)
        if err:
            return aller(err)
        await asyncio.to_thread(o.evenement, "important", "portail", o.ip_client(req), "msg.portail_demande", "administrateur", quoi="appliquer_restauration")
        return aller("lancee")

    @app.post("/portail/restauration/abandonner")
    async def abandonner_restauration(req: Request):
        s, f, redir = await formulaire_ok(req)
        if redir:
            return redir
        err = await lancer(o, "abandonner_restauration")
        return aller(err or "lancee")

    # ---------- mise à jour gratuite, à la main (ne dépend d'aucune licence)
    @app.post("/portail/verifier-maj")
    async def verifier_maj(req: Request):
        s, f, redir = await formulaire_ok(req)
        if redir:
            return redir
        if not o.C.lire_conf().get("MAJ_URL", "").startswith("https://"):
            return aller("erreur")
        err = await lancer(o, "verifier-maj")
        return aller(err or "lancee")

    @app.post("/portail/installer")
    async def installer(req: Request):
        s, f, redir = await formulaire_ok(req)
        if redir:
            return redir
        nom = f.get("fichier", "")
        if not RE_ARCHIVE.fullmatch(nom) or nom not in [x["nom"] for x in depot()]:
            return aller("erreur")
        err = await lancer(o, "installer", (req, s, f), fichier=nom)   # copie root de l'archive, puis ianpf-maj installer
        if err:
            return aller(err)
        await asyncio.to_thread(o.evenement, "important", "maj", o.ip_client(req), "msg.maj_lancee", "administrateur", quoi=nom)
        return aller("lancee")
