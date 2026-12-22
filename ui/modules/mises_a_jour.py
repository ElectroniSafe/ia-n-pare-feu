# IA-N Pare-feu — module « Mises à jour » (page /mises-a-jour) et page « À propos » (/a-propos).
# L'interface tourne sous l'utilisateur « ianpf-ui », dans un bac à sable systemd (système en lecture
# seule) : elle ne modifie jamais /opt elle-même et n'a aucun droit sur systemd. Elle dépose les fichiers
# dans /var/lib/ianpf/maj/depot (son seul dossier en écriture, avec « recu »), puis demande l'opération au
# service d'actions root (action « maj ») : celui-ci COPIE l'archive et sa signature dans un dossier root
# (l'interface ne peut plus les changer entre la vérification de signature et l'installation) et lance
# « ianpf-maj » dans une unité systemd passagère, qui survit au redémarrage de l'interface.
# Les clés publiques de signature ne sont pas lisibles par l'interface : leurs empreintes viennent du service.
# Envoi de fichier : lecteur multipart maison, borné à 50 Mo, écrit sur disque au fil de l'eau
# (le paquet python-multipart n'est pas nécessaire). Dépôt par SSH également possible.
# Garde-fous : un seul envoi à la fois, au plus 3 archives dans le dépôt, espace libre contrôlé
# (statvfs) avant d'accepter, découpage et copie hors de la boucle d'événements (asyncio.to_thread).
# Licence : GPL-3.0-or-later
import asyncio, base64, hashlib, json, mmap, os, re, secrets, subprocess, time
from fastapi import Request

MENU = [("/mises-a-jour", "nav.maj", "avance"), ("/a-propos", "nav.a_propos", "avance")]

LIEN = "/opt/ianpf"
VERSIONS = "/opt/ianpf-versions"
MAJ = "/var/lib/ianpf/maj"
ETAT = os.path.join(MAJ, "etat.json")
DEPOT = os.path.join(MAJ, "depot")
RECU = os.path.join(MAJ, "recu")
CLE = "/etc/ianpf/cle-versions.pem"
CLE_SECOURS = "/etc/ianpf/cle-versions-secours.pem"
DEPOT_MAX = 3                          # archives au plus dans le dépôt
MARGE_DISQUE = 100 * 1024 * 1024       # espace laissé libre après dépôt
VERROU_ENVOI = asyncio.Lock()
OUTIL = os.path.join(LIEN, "bin", "ianpf-maj")
UNITE = "ianpf-maj-operation"
TAILLE_MAX = 50 * 1024 * 1024
MARGE = 64 * 1024                      # en-têtes multipart et champ csrf
RE_VERSION = r"\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[a-z0-9]{1,16})?"
RE_ARCHIVE = re.compile(rf"ianpf-({RE_VERSION})\.tar\.gz")
MESSAGES = {"lancee": "ok", "deposee": "ok", "supprimee": "ok", "erreur_fichier": "erreur", "erreur_suppression": "erreur",
            "erreur_csrf": "erreur", "occupee": "attention", "depot_plein": "attention", "espace": "erreur",
            "secu_enregistre": "ok", "secu_erreur": "erreur"}
SECU_MODES = ("auto", "avertir", "non")
SECU_REPORTS = ("0", "24", "72", "168")


def _heure(t):
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(t))) if t else ""
    except (TypeError, ValueError, OverflowError):
        return ""


def etat_securite():
    """Canal des correctifs de sécurité (22/12/2026) : réglage + dernier état écrit par ianpf_maj_securite.py."""
    o = OUTILS["o"]
    e = o.lire_json("maj-securite", {}) or {}
    e = e if isinstance(e, dict) else {}
    mode = str(o.C.lire_conf().get("MAJ_SECURITE", "auto") or "auto").strip().lower()
    mode = mode if mode in SECU_MODES else ("auto" if mode in ("", "oui") else "auto")
    jusqu = float(e.get("report_jusqu", 0) or 0)
    return {"mode": mode, "resultat": str(e.get("resultat", "") or ""), "cause": str(e.get("cause", "") or ""),
            "essai": _heure(e.get("dernier_essai")), "succes": _heure(e.get("dernier_succes")),
            "attente": str(e.get("attente", "") or ""), "version_sure": str(e.get("version_sure", "") or ""),
            "report": _heure(jusqu) if jusqu > time.time() else "",
            "installee": str(e.get("installee", "") or ""), "installee_avant": str(e.get("installee_avant", "") or ""),
            "install_resultat": str(e.get("dernier_install_resultat", "") or ""), "install_quand": _heure(e.get("dernier_install")),
            "sources": ", ".join(str(x) for x in (e.get("sources") or []) if isinstance(x, str))[:80],
            "en_alerte": bool(e.get("en_alerte"))}


# ------------------------------------------------------------------ lecture d'état
OUTILS = {}   # « o » (outils de l'interface), donné par brancher()


def lire_etat():
    return OUTILS["o"].lire_json("maj-etat", {}) if "o" in OUTILS else {}


def version_courante():
    try:
        cible = os.readlink(LIEN).rstrip("/")
    except OSError:
        return ""
    v = os.path.basename(cible)
    return v if os.path.dirname(cible) == VERSIONS and re.fullmatch(RE_VERSION, v) else ""


def empreintes():
    """SHA-256 des clés publiques (DER), même calcul que « ianpf-maj etat » et creer-cle-signature.sh,
    fait par le service d'actions (les clés de signature ne sont jamais lisibles par l'interface)."""
    r = OUTILS["o"].action("empreintes", delai=10) if "o" in OUTILS else {}
    return str(r.get("cle", "")), str(r.get("cle_secours", ""))


def empreinte_cle(chemin=None):
    return empreintes()[1 if chemin == CLE_SECOURS else 0]


def depot():
    """Fichiers prêts à installer : archive + signature, déposés via l'interface ou par SSH."""
    out = []
    try:
        noms = sorted(os.listdir(DEPOT))
    except OSError:
        return out
    for n in noms:
        m = RE_ARCHIVE.fullmatch(n)
        p = os.path.join(DEPOT, n)
        if not m or os.path.islink(p) or not os.path.isfile(p):
            continue
        sig = p + ".sig"
        out.append({"nom": n, "version": m.group(1), "taille": os.path.getsize(p),
                    "signee": os.path.isfile(sig) and not os.path.islink(sig)})
    return out


def espace_libre(dossier):
    if hasattr(os, "statvfs"):          # la box (Linux)
        st = os.statvfs(dossier)
        return st.f_bavail * st.f_frsize
    import shutil                       # aperçu hors Linux
    return shutil.disk_usage(dossier).free


def operation_en_cours():
    try:   # lecture seule : permise à l'utilisateur ianpf-ui
        r = subprocess.run(["systemctl", "is-active", UNITE], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return True
    return r.stdout.strip() in ("active", "activating", "reloading")


def lancer(op, fichier="", ctx=None):
    """Confie l'opération (installer <archive du dépôt> | retour) au service d'actions root.
    ctx = (req, session, formulaire) : action sensible, le service exige le code à 6 chiffres
    (ElevationRequise renvoie alors vers la page /confirmer, qui rejoue la demande)."""
    if operation_en_cours():
        return False
    p = {"op": op, "fichier": fichier}
    r = OUTILS["o"].action_sensible_sync(*ctx, "maj", p, delai=120) if ctx else OUTILS["o"].action("maj", p, delai=120)
    return bool(r.get("ok"))


# ------------------------------------------------------------------ lecteur multipart borné
class ErreurEnvoi(Exception):
    pass


def frontiere_de(ct):
    m = re.match(r"\s*multipart/form-data\s*;(.*)$", ct or "", re.I | re.S)
    if not m:
        raise ErreurEnvoi("type")
    b = re.search(r'boundary=(?:"([^"]{1,70})"|([^\s;]{1,70}))', m.group(1))
    if not b:
        raise ErreurEnvoi("frontiere")
    f = b.group(1) or b.group(2)
    if not re.fullmatch(r"[0-9A-Za-z'()+_,\-./:=? ]{1,70}", f):
        raise ErreurEnvoi("frontiere")
    return f.encode("ascii")


def decouper(chemin, frontiere, max_parties=4):
    """Repère les parties sans les copier en mémoire : {nom: (nom_de_fichier, début, fin)}."""
    delim = b"--" + frontiere
    parties = {}
    with open(chemin, "rb") as fh:
        if os.fstat(fh.fileno()).st_size == 0:
            raise ErreurEnvoi("vide")
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            pos = mm.find(delim)
            if pos < 0:
                raise ErreurEnvoi("format")
            while True:
                pos += len(delim)
                if mm[pos:pos + 2] == b"--":
                    break
                if mm[pos:pos + 2] != b"\r\n":
                    raise ErreurEnvoi("format")
                debut_ent = pos + 2
                fin_ent = mm.find(b"\r\n\r\n", debut_ent, debut_ent + 4096)
                if fin_ent < 0:
                    raise ErreurEnvoi("entetes")
                entetes = mm[debut_ent:fin_ent].decode("utf-8", "replace")
                debut = fin_ent + 4
                suivant = mm.find(b"\r\n" + delim, debut)
                if suivant < 0:
                    raise ErreurEnvoi("format")
                cd = re.search(r"(?im)^content-disposition:\s*form-data\s*;(.*)$", entetes)
                nom = re.search(r'(?:^|;)\s*name="([a-z_]{1,20})"', cd.group(1)) if cd else None
                if not nom or nom.group(1) in parties or len(parties) >= max_parties:
                    raise ErreurEnvoi("partie")
                fichier = re.search(r'filename="([^"\r\n]{0,255})"', cd.group(1))
                parties[nom.group(1)] = (fichier.group(1) if fichier else None, debut, suivant)
                pos = suivant + 2
    return parties


def lire_partie(chemin, debut, fin, maxi):
    if fin - debut > maxi:
        raise ErreurEnvoi("taille")
    with open(chemin, "rb") as fh:
        fh.seek(debut)
        return fh.read(fin - debut)


def enregistrer(brut, parties, dest):
    """Copie signature puis archive dans le dépôt (exécuté hors de la boucle d'événements)."""
    _n, ds, fs = parties["signature"]
    _n, da, fa = parties["archive"]
    copier_partie(brut, ds, fs, dest + ".sig")
    copier_partie(brut, da, fa, dest)


def copier_partie(chemin, debut, fin, dest):
    tmp = dest + ".partiel"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as out, open(chemin, "rb") as fh:
        fh.seek(debut)
        reste = fin - debut
        while reste > 0:
            b = fh.read(min(reste, 1 << 20))
            if not b:
                raise ErreurEnvoi("format")
            out.write(b)
            reste -= len(b)
    os.replace(tmp, dest)


# ------------------------------------------------------------------ routes
def brancher(app, o):
    OUTILS["o"] = o

    def aller(m=""):
        return o.RedirectResponse("/mises-a-jour" + (f"?m={m}" if m else ""), 303)

    @app.get("/mises-a-jour")
    def page(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        e = lire_etat()
        m = req.query_params.get("m", "")
        en_cours = operation_en_cours()
        cle, cle_secours = empreintes()
        return o.rendu(req, "mises_a_jour.html", s, courante=version_courante() or e.get("courante", ""),
                       precedente=e.get("precedente", ""), plancher=e.get("version_max_installee", ""), date=e.get("date", "").replace("T", " "),
                       op={k[3:]: str(v) for k, v in e.items() if k.startswith("op_")}, en_cours=en_cours,
                       retour_possible=bool(e.get("precedente")) and os.path.isdir(os.path.join(VERSIONS, e.get("precedente", "-"))),
                       fichiers=depot(), dossier_depot=DEPOT, cle=cle, chemin_cle=CLE,
                       cle_secours=cle_secours, depot_max=DEPOT_MAX, secu=etat_securite(),
                       message=m if m in MESSAGES else "", message_classe=MESSAGES.get(m, ""), taille_max=TAILLE_MAX // 1048576)

    @app.get("/mises_a_jour")
    def page_alias(req: Request):   # retour du sélecteur de langue (nom du gabarit)
        return o.RedirectResponse("/mises-a-jour", 303)

    @app.post("/mises-a-jour/envoyer")
    async def envoyer(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        try:
            frontiere = frontiere_de(req.headers.get("content-type", ""))
            longueur = int(req.headers.get("content-length", "0"))
        except (ErreurEnvoi, ValueError):
            return aller("erreur_fichier")
        if longueur <= 0 or longueur > TAILLE_MAX + MARGE:
            return aller("erreur_fichier")
        if VERROU_ENVOI.locked():
            return aller("occupee")
        async with VERROU_ENVOI:
            return await recevoir(req, s, frontiere, longueur)

    async def recevoir(req, s, frontiere, longueur):
        os.makedirs(RECU, mode=0o700, exist_ok=True)
        os.makedirs(DEPOT, mode=0o700, exist_ok=True)
        if len(depot()) >= DEPOT_MAX:
            return aller("depot_plein")
        # brut reçu + copie dans le dépôt + marge : refus AVANT d'écrire quoi que ce soit
        if espace_libre(RECU) < 2 * longueur + MARGE_DISQUE:
            return aller("espace")
        brut = os.path.join(RECU, secrets.token_hex(12))
        try:
            total = 0
            fd = os.open(brut, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                async for morceau in req.stream():
                    total += len(morceau)
                    if total > TAILLE_MAX + MARGE:
                        raise ErreurEnvoi("taille")
                    f.write(morceau)
            parties = await asyncio.to_thread(decouper, brut, frontiere)
            if "csrf" not in parties or "archive" not in parties or "signature" not in parties:
                raise ErreurEnvoi("partie")
            jeton = (await asyncio.to_thread(lire_partie, brut, *parties["csrf"][1:], 200)).decode("ascii", "replace")
            if not o.csrf_ok(req, {"csrf": jeton}, s):
                return aller("erreur_csrf")
            nom_a, da, fa = parties["archive"]
            _nom_s, ds, fs = parties["signature"]
            # (les copies se font dans enregistrer(), hors de la boucle d'événements)
            nom_a = re.split(r"[\\/]", nom_a or "")[-1]
            if not RE_ARCHIVE.fullmatch(nom_a) or not 0 < fa - da <= TAILLE_MAX or fs - ds != 64:
                raise ErreurEnvoi("fichier")
            dest = os.path.join(DEPOT, nom_a)
            if not os.path.exists(dest) and len(depot()) >= DEPOT_MAX:
                return aller("depot_plein")
            await asyncio.to_thread(enregistrer, brut, parties, dest)
        except (ErreurEnvoi, OSError, ValueError):
            for p in (dest + ".partiel", dest + ".sig.partiel") if "dest" in locals() else ():
                try:
                    os.remove(p)
                except OSError:
                    pass
            return aller("erreur_fichier")
        finally:
            try:
                os.remove(brut)
            except OSError:
                pass
        await asyncio.to_thread(o.evenement, "info", "maj", o.ip_client(req), "msg.maj_deposee", "administrateur", fichier=nom_a)
        return aller("deposee")

    @app.post("/mises-a-jour/installer")
    async def installer(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return aller("erreur_csrf")
        nom = f.get("fichier", "")
        if not RE_ARCHIVE.fullmatch(nom) or nom not in [x["nom"] for x in depot() if x["signee"]]:
            return aller("erreur_fichier")
        if not await asyncio.to_thread(lancer, "installer", nom, (req, s, f)):
            return aller("occupee")
        await asyncio.to_thread(o.evenement, "important", "maj", o.ip_client(req), "msg.maj_lancee", "administrateur", quoi=nom)
        return aller("lancee")

    @app.post("/mises-a-jour/supprimer")
    async def supprimer(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return aller("erreur_csrf")
        nom = f.get("fichier", "")
        if not RE_ARCHIVE.fullmatch(nom):
            return aller("erreur_fichier")
        # AA-H1 (vérification de 9646e3b) : un échec est DIT (l'archive reste dans le dépôt), jamais « supprimée »
        rate = False
        for p in (os.path.join(DEPOT, nom), os.path.join(DEPOT, nom + ".sig")):
            try:
                os.remove(p)
            except FileNotFoundError:
                pass
            except OSError:
                rate = True
        return aller("erreur_suppression" if rate else "supprimee")

    @app.post("/mises-a-jour/retour")
    async def retour(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return aller("erreur_csrf")
        if not await asyncio.to_thread(lancer, "retour", "", (req, s, f)):
            return aller("occupee")
        await asyncio.to_thread(o.evenement, "important", "maj", o.ip_client(req), "msg.maj_lancee", "administrateur", quoi="retour")
        return aller("lancee")

    # ---------------------------------------------------------- correctifs de sécurité (22/12/2026)
    @app.post("/mises-a-jour/securite/mode")
    async def secu_mode(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return aller("erreur_csrf")
        mode = f.get("mode", "")
        if mode not in SECU_MODES:
            return aller("secu_erreur")
        r = await asyncio.to_thread(o.action_sensible_sync, req, s, f, "conf", {"reglages": {"MAJ_SECURITE": mode}})
        return aller("secu_enregistre" if r.get("ok") else "secu_erreur")

    @app.post("/mises-a-jour/securite/reporter")
    async def secu_reporter(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return aller("erreur_csrf")
        h = f.get("heures", "")
        if h not in SECU_REPORTS:
            return aller("secu_erreur")
        r = await asyncio.to_thread(o.action_sensible_sync, req, s, f, "maj", {"op": "secu_reporter", "heures": int(h)})
        return aller("secu_enregistre" if r.get("ok") else "secu_erreur")

    # ---------------------------------------------------------- à propos
    @app.get("/a-propos")
    def a_propos(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        return o.rendu(req, "a_propos.html", s, version=version_courante() or lire_etat().get("courante", ""),
                       sbom=os.path.isfile(os.path.join(LIEN, "sbom.cdx.json")),
                       licence=os.path.isfile(os.path.join(LIEN, "LICENCE")), cle=empreinte_cle())

    @app.get("/a_propos")
    def a_propos_alias(req: Request):
        return o.RedirectResponse("/a-propos", 303)

    @app.get("/a-propos/sbom.cdx.json")
    def sbom(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        p = os.path.join(LIEN, "sbom.cdx.json")
        try:
            corps = open(p, "rb").read(20 * 1024 * 1024)
        except OSError:
            return o.Response(status_code=404)
        v = version_courante() or "inconnue"
        return o.Response(corps, media_type="application/vnd.cyclonedx+json",
                          headers={"Content-Disposition": f'attachment; filename="ianpf-{v}.cdx.json"'})

    @app.get("/a-propos/licence")
    def licence(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        try:
            corps = open(os.path.join(LIEN, "LICENCE"), "rb").read(2 * 1024 * 1024)
        except OSError:
            return o.Response(status_code=404)
        return o.Response(corps, media_type="text/plain; charset=utf-8")
