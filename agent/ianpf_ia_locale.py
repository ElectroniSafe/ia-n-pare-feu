#!/usr/bin/env python3
# IA-N Pare-feu — IA LOCALE EN UN CLIC : le pare-feu télécharge, VÉRIFIE, installe et met en place lui-même le
# moteur d'IA locale (Ollama, version FIXE) et le modèle conseillé pour son matériel (Qwen3, étiquette FIXE).
#
# RÈGLES (docs/IA-AUTONOME.md §6, docs/audit/SURFACES.md) :
#   1. RIEN SANS CLIC : ce module ne télécharge rien à l'import ni pour afficher l'état. Le téléchargement ne part que
#      de l'action root FERMÉE « ia_locale » op « installer » (agent/ianpf_action.py), sensible (reconfirmation par
#      code), qui lance l'unité systemd passagère « ianpf-ia-locale-operation » (commande « installer » ci-dessous).
#   2. AUCUN PARAMÈTRE LIBRE : adresses, tailles et empreintes viennent du fichier ÉPINGLÉ livré avec la version signée
#      (/opt/ianpf/etc-modeles/ia-locale.json, source : etc/ia-locale.json). Le modèle est choisi ICI d'après le
#      matériel (ianpf_ia.modele_conseille) ; il doit figurer dans le fichier épinglé, sinon refus.
#   3. EMPREINTES TOUJOURS VÉRIFIÉES (SHA-256), y compris sur le banc : un fichier dont l'empreinte diffère est
#      supprimé et refusé ; le manifeste du modèle est recopié octet pour octet dans le fichier épinglé (aucun
#      manifeste n'est lu sur le réseau) et chaque couche est vérifiée contre sa propre empreinte.
#   4. RÉSEAU : HTTPS seulement, certificat vérifié, noms d'hôtes de la liste fermée « hotes_permis » (redirections
#      comprises), jamais une adresse privée / de bouclage / de lien local (anti-SSRF) ; un nom résolu vers une
#      adresse interne ou introuvable = « bloqué par un filtre du pare-feu » (message clair, rien n'est forcé).
#      Mode banc SEULEMENT (MODE=banc dans ianpf.conf, root) : fichier /etc/ianpf/ia-locale-banc.json, source de
#      test http://127.0.0.1:<port> ; la vérification d'empreinte reste identique.
#   5. MOINDRE PRIVILÈGE : les téléchargements (TLS, HTTP : la partie exposée) tournent dans un processus enfant
#      sous l'utilisateur dédié « ianpf-ollama » (sans root) ; root ne fait que revérifier l'empreinte du moteur
#      sur SA copie, l'extraire (noms de membres contrôlés), écrire l'unité durcie, la démarrer, tester, configurer.
#   6. Le moteur tourne sous « ianpf-ollama », écoute 127.0.0.1:11434 SEULEMENT, sans aucun accès réseau sortant
#      (IPAddressDeny=any, IPAddressAllow=localhost), sans capacité, mémoire plafonnée, priorité basse : le pare-feu
#      reste prioritaire sur un petit matériel.
#   7. REPRISE : un téléchargement interrompu reprend où il s'était arrêté (en-tête Range) ; « Réessayer » relance.
#      ANNULATION : arrêt de l'unité (SIGTERM) -> état « annule », fichiers partiels gardés pour la reprise.
#   8. DÉSINSTALLATION en un clic : unité arrêtée et retirée, moteur et modèles effacés, assistant remis sur
#      « aucune » s'il utilisait l'IA locale.
# Commandes (root) : installer | desinstaller | etat ; « telecharger » = enfant interne (utilisateur ianpf-ollama).
# Licence : GPL-3.0-or-later
import base64, hashlib, http.client, ipaddress, json, os, platform, re, shutil, signal, socket, ssl, stat, subprocess
import sys, time, urllib.parse, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ianpf_commun as C

_E = os.environ.get
EPINGLE = _E("IANPF_IA_LOCALE_EPINGLE", "/opt/ianpf/etc-modeles/ia-locale.json")
EPINGLE_BANC = _E("IANPF_IA_LOCALE_EPINGLE_BANC", "/etc/ianpf/ia-locale-banc.json")
ETAT = _E("IANPF_IA_LOCALE_ETAT", "/var/lib/ianpf/ia-locale-etat.json")       # root (phases)
VAR = _E("IANPF_IA_LOCALE_VAR", "/var/lib/ianpf-ia-locale")                   # modèles, téléchargements
OPT = _E("IANPF_IA_LOCALE_OPT", "/opt/ianpf-ia-locale")                       # moteur (root, lecture seule)
FICHIER_UNITE = _E("IANPF_IA_LOCALE_UNITE", "/etc/systemd/system/ianpf-ollama.service")
TELE = os.path.join(VAR, "telechargements")
MODELES = os.path.join(VAR, "modeles")
MAISON = os.path.join(VAR, "maison")
PROGRES = os.path.join(TELE, "progres.json")         # écrit par l'enfant (ianpf-ollama) : affichage seulement
CHOIX = os.path.join(VAR, "choix.json")              # écrit par root : modèle, architecture, carte
UTILISATEUR = "ianpf-ollama"
UNITE_OLLAMA = "ianpf-ollama"
UNITE_OP = "ianpf-ia-locale-operation"
ADRESSE = "http://127.0.0.1:11434"
BLOC = 1 << 20
RE_SHA = re.compile(r"[0-9a-f]{64}")
RE_TAG = re.compile(r"[a-z0-9][a-z0-9._-]{0,40}:[a-z0-9][a-z0-9._-]{0,20}")
RE_HOTE = re.compile(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")
RE_CHEMIN_MANIFESTE = re.compile(r"manifests/[a-z0-9._-]{1,64}/[a-z0-9._-]{1,64}/[a-z0-9._-]{1,64}/[a-z0-9._-]{1,32}")
ETAPES = ("materiel", "telechargement", "verification", "installation", "demarrage", "test", "pret", "echec", "annule")
# codes d'erreur : chacun a UNE phrase claire dans la page (clé « il.err_<code> »)
ERREURS = ("architecture", "memoire", "disque", "epingle", "non_epingle", "reseau", "filtre", "introuvable",
           "empreinte", "extraction", "utilisateur", "service", "test", "occupe", "interne")


class Erreur(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code if code in ERREURS else "interne"


class Annule(Exception):
    pass


ARRET = {"demande": False}


def _sur_sigterm(*_a):
    ARRET["demande"] = True


def arret():
    return ARRET["demande"]

# ------------------------------------------------------------------ fichier épinglé
def mode_banc():
    # l'enfant de téléchargement (ianpf-ollama) ne peut pas lire ianpf.conf (root:ianpf-ui 0640) : il recevait
    # « pas banc », lisait le fichier épinglé RÉEL pendant que le parent lisait celui du banc (banc 09/12/2026 :
    # vrai téléchargement depuis Internet, puis fichier introuvable). Le parent root lui transmet le mode.
    if hasattr(os, "geteuid") and os.geteuid() != 0 and os.environ.get("IANPF_IA_LOCALE_MODE") == "banc":
        return True
    return C.lire_conf().get("MODE") == "banc"


def _url_permise(url, hotes, banc):
    """HTTPS vers un hôte de la liste fermée (port 443), sans identifiants. Banc : aussi http://127.0.0.1:<port>."""
    try:
        u = urllib.parse.urlsplit(url)
        port = u.port
    except ValueError:
        return False
    if u.username or u.password or u.fragment or not u.hostname:
        return False
    h = u.hostname.lower()
    if banc and u.scheme == "http" and h == "127.0.0.1" and "127.0.0.1" in hotes:
        return True
    return u.scheme == "https" and h in hotes and port in (None, 443)


def charger_epingle():
    """Le fichier ÉPINGLÉ, validé champ par champ (toute entorse = refus « epingle »)."""
    banc = mode_banc()
    chemin = EPINGLE_BANC if banc and os.path.isfile(EPINGLE_BANC) else EPINGLE
    try:
        with open(chemin, encoding="utf-8") as f:
            d = json.load(f)
        hotes = [h for h in d["hotes_permis"] if isinstance(h, str) and RE_HOTE.fullmatch(h)]
        if not hotes or len(hotes) != len(d["hotes_permis"]):
            raise Erreur("epingle")
        if "127.0.0.1" in hotes and not (banc and chemin == EPINGLE_BANC):
            raise Erreur("epingle")      # la source de test n'est jamais permise hors banc
        m = d["moteur"]
        if not re.fullmatch(r"\d{1,3}\.\d{1,3}\.\d{1,3}", str(m["version"])):
            raise Erreur("epingle")
        for cle, f in m["fichiers"].items():
            if cle not in ("amd64", "amd64-rocm", "arm64") or not RE_SHA.fullmatch(str(f["sha256"])) \
                    or not isinstance(f["taille"], int) or not 0 < f["taille"] < 8 << 30 \
                    or not _url_permise(f["url"], hotes, banc):
                raise Erreur("epingle")
        for tag, mo in d["modeles"].items():
            if not RE_TAG.fullmatch(tag) or not _url_permise(mo["registre"] + "/blobs/x", hotes, banc) \
                    or not RE_CHEMIN_MANIFESTE.fullmatch(mo["chemin_manifeste"]):
                raise Erreur("epingle")
            brut = base64.b64decode(mo["manifeste_b64"], validate=True)
            if hashlib.sha256(brut).hexdigest() != mo["manifeste_sha256"]:
                raise Erreur("epingle")
            man = json.loads(brut)
            dans_manifeste = [(man["config"]["digest"], man["config"]["size"])] + \
                             [(l["digest"], l["size"]) for l in man["layers"]]
            epinglees = [(c["digest"], c["taille"]) for c in mo["couches"]]
            if dans_manifeste != epinglees or not all(re.fullmatch(r"sha256:[0-9a-f]{64}", x) and isinstance(t, int)
                                                      and 0 <= t < 64 << 30 for x, t in epinglees):
                raise Erreur("epingle")
        int(d.get("marge_disque_mo", 2048))
    except Erreur:
        raise
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        raise Erreur("epingle")
    d["_banc"] = banc and chemin == EPINGLE_BANC
    return d

# ------------------------------------------------------------------ matériel, disque, verdict (aucun réseau)
def architecture():
    m = platform.machine().lower()
    return {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(m, "")


def carte(mat):
    """« nvidia » (CUDA), « amd » (ROCm) ou "" : seules ces cartes sont accélérées par le moteur."""
    gpus = [g for g in mat.get("gpus", []) if g.get("vram_mo", 0) >= 2048]
    if any(g.get("accel") == "cuda" for g in gpus):
        return "nvidia"
    if any(g.get("accel") == "rocm" for g in gpus):
        return "amd"
    return ""


def moteur_installe(ep):
    return os.path.isfile(os.path.join(OPT, ep["moteur"]["version"], "bin", "ollama"))


def modele_installe(tag, ep):
    mo = ep["modeles"].get(tag)
    return bool(mo) and os.path.isfile(os.path.join(MODELES, mo["chemin_manifeste"]))


def fichiers_moteur(ep, arch, gpu):
    f = ep["moteur"]["fichiers"]
    out = [dict(f[arch], cle=arch)] if arch in f else []
    if arch == "amd64" and gpu == "amd" and "amd64-rocm" in f:
        out.append(dict(f["amd64-rocm"], cle="amd64-rocm"))
    return out


def _taille(p):
    try:
        return os.path.getsize(p)
    except OSError:
        return 0


def deja_telecharge(ep, arch, gpu, tag):
    """Octets déjà présents (fichiers complets ou partiels) : la reprise ne recompte pas ce qui est là."""
    n = 0
    if not moteur_installe(ep):
        for f in fichiers_moteur(ep, arch, gpu):
            n += max(_taille(os.path.join(TELE, f["sha256"] + ".ok")), _taille(os.path.join(TELE, f["sha256"] + ".partiel")))
    mo = ep["modeles"].get(tag) or {"couches": []}
    for c in mo["couches"]:
        h = c["digest"].split(":", 1)[1]
        n += max(_taille(os.path.join(MODELES, "blobs", "sha256-" + h)),
                 _taille(os.path.join(MODELES, "blobs", ".partiel", h + ".partiel")))
    return n


def _libre_mo(chemin):
    """Place libre (Mo) du système de fichiers qui contiendra « chemin » (dossier parent existant le plus proche)."""
    p = os.path.abspath(chemin)
    while p and not os.path.exists(p):
        parent = os.path.dirname(p)
        if parent == p:
            break
        p = parent
    try:
        return shutil.disk_usage(p).free // (1 << 20), os.stat(p).st_dev
    except OSError:
        return 0, None


def besoin(ep, arch, gpu, tag):
    """(Mo à télécharger, Mo nécessaires sur /var, Mo nécessaires sur /opt), marge comprise."""
    mo = ep["modeles"][tag]
    moteur = 0 if moteur_installe(ep) else sum(f["taille"] for f in fichiers_moteur(ep, arch, gpu))
    installe = 0 if moteur_installe(ep) else sum(int(ep["moteur"].get("installe_mo_estime", {}).get(f["cle"], 5000))
                                                   for f in fichiers_moteur(ep, arch, gpu))
    a_telecharger = max(0, moteur + mo["taille_totale"] - deja_telecharge(ep, arch, gpu, tag)) // (1 << 20)
    # /var : archives du moteur (le temps de l'installation) + modèle ; /opt : moteur extrait ; marge pour le pare-feu
    var_mo = (moteur + mo["taille_totale"]) // (1 << 20) - deja_telecharge(ep, arch, gpu, tag) // (1 << 20)
    return a_telecharger, max(0, var_mo) + int(ep.get("marge_disque_mo", 2048)), installe


def verdict(ep=None, mat=None, conseil=None):
    """Ce pare-feu peut-il recevoir l'IA locale ? Lecture seule : matériel, place libre, fichier épinglé.
    Renvoie {"possible", "raison", "modele", "nom", "a_telecharger_mo", "libre_mo", "necessaire_mo", "lent", …}."""
    import ianpf_ia
    v = {"possible": False, "raison": "", "modele": "", "nom": "", "a_telecharger_mo": 0, "libre_mo": 0,
         "necessaire_mo": 0, "lent": False, "carte": "", "ram_mo": 0, "version": ""}
    try:
        ep = ep or charger_epingle()
    except Erreur as e:
        v["raison"] = e.code
        return v
    v["version"] = ep["moteur"]["version"]
    if mat is None:
        mat = ianpf_ia.etat_materiel().get("materiel") or ianpf_ia.materiel()
    conseil = conseil or ianpf_ia.modele_conseille(mat)
    v["ram_mo"], v["carte"] = int(mat.get("ram_mo", 0)), carte(mat)
    arch = architecture()
    if not arch or arch not in ep["moteur"]["fichiers"]:
        v["raison"] = "architecture"
        return v
    tag = conseil.get("modele", "")
    if not tag:
        v["raison"] = "memoire"
        return v
    if tag not in ep["modeles"]:
        v["raison"] = "non_epingle"
        return v
    v["modele"], v["nom"] = tag, ep["modeles"][tag].get("nom_affiche", tag)
    v["lent"] = not v["carte"] and not mat.get("avx2", False)
    a_tel, var_mo, opt_mo = besoin(ep, arch, v["carte"], tag)
    libre_var, dev_var = _libre_mo(VAR)
    libre_opt, dev_opt = _libre_mo(OPT)
    v["a_telecharger_mo"] = a_tel
    if dev_var is not None and dev_var == dev_opt:
        v["libre_mo"], v["necessaire_mo"] = libre_var, var_mo + opt_mo
        assez = libre_var >= var_mo + opt_mo
    else:
        v["libre_mo"], v["necessaire_mo"] = min(libre_var, libre_opt), var_mo + opt_mo
        assez = libre_var >= var_mo and libre_opt >= opt_mo
    if not assez:
        v["raison"] = "disque"
        return v
    v["possible"] = True
    return v

# ------------------------------------------------------------------ état (lu par la page, jamais d'effet)
def _lire_json(p, defaut):
    try:   # jamais à travers un lien ni un tube (PROGRES est écrit par l'utilisateur ianpf-ollama, lu par root ;
        # audit interne MAJ-5 : O_NONBLOCK + fichier ordinaire, comme lire_sur de ianpf_action)
        fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, encoding="utf-8") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                return defaut
            d = json.loads(f.read(1_000_000))
        return d if isinstance(d, type(defaut)) else defaut
    except (OSError, ValueError):
        return defaut


def _ecrire_json(p, v, mode=0o644):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    tmp = p + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(v, f, ensure_ascii=False)
    os.replace(tmp, p)


def ecrire_etat(**champs):
    e = _lire_json(ETAT, {})
    e.update(champs, t=time.time())
    _ecrire_json(ETAT, e)


def etat(en_cours=False, avec_verdict=True):
    """État pour la page IA : phase (root), progression (enfant, bornée), verdict matériel. Aucun téléchargement."""
    e = _lire_json(ETAT, {})
    etape = e.get("etape") if e.get("etape") in ETAPES else ""
    if etape in ("materiel", "telechargement", "verification", "installation", "demarrage", "test") and not en_cours:
        etape, e["erreur"] = "echec", e.get("erreur") or "interne"   # opération morte sans écrire sa fin
    p = _lire_json(PROGRES, {}) if etape in ("telechargement", "verification") else {}
    fait = min(max(int(p.get("fait", 0) or 0), 0), 1 << 50) if isinstance(p.get("fait", 0), (int, float)) else 0
    total = min(max(int(p.get("total", 0) or 0), 0), 1 << 50) if isinstance(p.get("total", 0), (int, float)) else 0
    out = {"etape": etape, "en_cours": bool(en_cours),
           "erreur": e.get("erreur") if e.get("erreur") in ERREURS else ("" if etape != "echec" else "interne"),
           "modele": str(e.get("modele", ""))[:40], "nom": str(e.get("nom", ""))[:40],
           "version": str(e.get("version", ""))[:16],
           "fait_mo": fait // (1 << 20), "total_mo": total // (1 << 20),
           "pourcent": int(min(100, fait * 100 // total)) if total else (100 if etape == "pret" else 0)}
    try:
        ep = charger_epingle()
        tag = out["modele"] or ""
        out["installee"] = moteur_installe(ep) and bool(tag) and modele_installe(tag, ep) and os.path.isfile(FICHIER_UNITE)
    except Erreur:
        ep, out["installee"] = None, False
    if out["installee"] and etape not in ("pret", "echec", "annule") and not en_cours:
        out["etape"] = "pret"
    if avec_verdict:
        out["verdict"] = verdict(ep) if ep else verdict()
    return out

# ------------------------------------------------------------------ réseau (enfant, utilisateur ianpf-ollama)
def _resolution_sure(hote, ep):
    """Le nom doit se résoudre vers des adresses PUBLIQUES. Introuvable ou interne = filtré (RPZ, catégories…)
    ou piégé : refus clair « filtre » (le pare-feu ne contourne jamais son propre filtre)."""
    if ep.get("_banc") and hote == "127.0.0.1":
        return
    try:
        infos = socket.getaddrinfo(hote, 443, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise Erreur("filtre")
    except OSError:
        raise Erreur("reseau")
    for i in infos:
        a = ipaddress.ip_address(i[4][0].split("%", 1)[0])
        if not a.is_global or a.is_multicast:
            raise Erreur("filtre")


def _ouvrir(url, ep, debut=0):
    """GET avec redirections SUIVIES À LA MAIN : chaque saut est revérifié (liste fermée, HTTPS, résolution)."""
    hotes = ep["hotes_permis"]
    for _saut in range(6):
        if not _url_permise(url, hotes, ep.get("_banc")):
            raise Erreur("reseau")
        u = urllib.parse.urlsplit(url)
        _resolution_sure(u.hostname, ep)
        if u.scheme == "https":
            conn = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=60, context=ssl.create_default_context())
        else:
            conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=60)
        entetes = {"User-Agent": "IA-N-Pare-feu", "Accept-Encoding": "identity"}
        if debut:
            entetes["Range"] = f"bytes={debut}-"
        try:
            conn.request("GET", (u.path or "/") + ("?" + u.query if u.query else ""), headers=entetes)
            r = conn.getresponse()
        except (OSError, http.client.HTTPException):
            conn.close()
            raise Erreur("reseau")
        if r.status in (301, 302, 303, 307, 308):
            loc = r.getheader("Location", "")
            conn.close()
            if not loc:
                raise Erreur("reseau")
            url = urllib.parse.urljoin(url, loc)
            continue
        return conn, r
    raise Erreur("reseau")


class Progres:
    """Progression écrite au plus 2 fois par seconde (fichier de l'enfant, lu par root pour l'affichage)."""

    def __init__(self, total, etape="telechargement", chemin=PROGRES):
        self.total, self.fait, self.etape, self.chemin, self.dernier = total, 0, etape, chemin, float("-inf")

    def ajouter(self, n, forcer=False):
        self.fait += n
        if forcer or time.monotonic() - self.dernier > 0.5:
            self.dernier = time.monotonic()
            try:
                _ecrire_json(self.chemin, {"etape": self.etape, "fait": self.fait, "total": self.total, "t": time.time()})
            except OSError:
                pass


def telecharger(url, sha, taille, final, ep, progres, partiel_dir=None):
    """Télécharge vers « final » avec REPRISE (Range) et VÉRIFICATION SHA-256. Fichier existant : revérifié.
    Empreinte fausse = fichier supprimé, Erreur("empreinte"). Interruption = partiel gardé, Erreur("reseau")."""
    if not RE_SHA.fullmatch(sha):
        raise Erreur("epingle")
    if os.path.isfile(final) and not os.path.islink(final):
        if _taille(final) == taille and _empreinte(final) == sha:
            progres.ajouter(taille)
            return
        os.remove(final)
    partiel_dir = partiel_dir or os.path.dirname(final)
    os.makedirs(partiel_dir, exist_ok=True)
    part = os.path.join(partiel_dir, sha + ".partiel")
    h, deja = hashlib.sha256(), 0
    if os.path.islink(part):
        os.remove(part)
    if os.path.isfile(part):
        deja = _taille(part)
        if deja > taille:
            os.remove(part)
            deja = 0
        else:
            with open(part, "rb") as f:
                while True:
                    b = f.read(BLOC)
                    if not b:
                        break
                    h.update(b)
            progres.ajouter(deja)
    if deja == taille and taille:
        conn = None
    else:
        conn, r = _ouvrir(url, ep, deja)
        if r.status == 404:
            conn.close()
            raise Erreur("introuvable")
        if r.status == 200 and deja:          # le serveur ignore la reprise : on repart de zéro
            progres.ajouter(-deja)
            h, deja = hashlib.sha256(), 0
            open(part, "wb").close()
        elif r.status == 206:
            plage = r.getheader("Content-Range", "")
            if not plage.startswith(f"bytes {deja}-"):
                conn.close()
                raise Erreur("reseau")
        elif r.status != 200:
            conn.close()
            raise Erreur("reseau")
    try:
        if conn is not None:
            fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o640)
            with os.fdopen(fd, "ab") as out:
                while True:
                    if arret():
                        raise Annule()
                    try:
                        b = r.read(BLOC)
                    except (OSError, http.client.HTTPException):
                        raise Erreur("reseau")
                    if not b:
                        break
                    deja += len(b)
                    if deja > taille:            # plus gros qu'annoncé dans le fichier épinglé : refus
                        out.close()
                        os.remove(part)
                        raise Erreur("empreinte")
                    h.update(b)
                    out.write(b)
                    progres.ajouter(len(b))
    finally:
        if conn is not None:
            conn.close()
    if deja != taille:
        raise Erreur("reseau")                 # coupé en route : le partiel reste, « Réessayer » reprend
    if h.hexdigest() != sha:
        os.remove(part)
        raise Erreur("empreinte")
    os.replace(part, final)


def _empreinte(chemin):
    h = hashlib.sha256()
    with open(chemin, "rb") as f:
        while True:
            if arret():
                raise Annule()
            b = f.read(BLOC)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def plan(ep, choix):
    """Ce qu'il faut télécharger, recalculé depuis le fichier ÉPINGLÉ (le fichier de choix ne porte que le modèle,
    l'architecture et la carte : il ne peut désigner ni une adresse ni une empreinte)."""
    tag, arch, gpu = choix.get("modele"), choix.get("arch"), choix.get("carte", "")
    if tag not in ep["modeles"] or arch not in ep["moteur"]["fichiers"] or gpu not in ("", "nvidia", "amd"):
        raise Erreur("epingle")
    mo = ep["modeles"][tag]
    couches = [{"url": mo["registre"] + "/blobs/" + c["digest"], "sha256": c["digest"].split(":", 1)[1],
                "taille": c["taille"]} for c in mo["couches"]]
    return {"moteur": [] if moteur_installe(ep) else fichiers_moteur(ep, arch, gpu), "couches": couches, "modele": mo}


def enfant_telecharger():
    """Processus ENFANT, utilisateur ianpf-ollama : télécharge et vérifie le moteur (dans TELE) et les couches du
    modèle (dans le dossier des modèles), puis écrit le manifeste épinglé. Code de sortie 0 = tout est vérifié."""
    signal.signal(signal.SIGTERM, _sur_sigterm)
    try:
        ep = charger_epingle()
        p = plan(ep, _lire_json(CHOIX, {}))
        total = sum(f["taille"] for f in p["moteur"]) + sum(c["taille"] for c in p["couches"])
        pr = Progres(total)
        pr.ajouter(0, forcer=True)
        for f in p["moteur"]:
            telecharger(f["url"], f["sha256"], f["taille"], os.path.join(TELE, f["sha256"] + ".ok"), ep, pr)
        blobs = os.path.join(MODELES, "blobs")
        for c in p["couches"]:
            telecharger(c["url"], c["sha256"], c["taille"], os.path.join(blobs, "sha256-" + c["sha256"]), ep, pr,
                        partiel_dir=os.path.join(blobs, ".partiel"))
        ecrire_manifeste(p["modele"])
        pr.ajouter(0, forcer=True)
        return 0
    except Annule:
        _ecrire_json(PROGRES, {"erreur": "annule", "t": time.time()})
        return 3
    except Erreur as e:
        _ecrire_json(PROGRES, {"erreur": e.code, "t": time.time()})
        return 2


def ecrire_manifeste(mo):
    brut = base64.b64decode(mo["manifeste_b64"], validate=True)
    if hashlib.sha256(brut).hexdigest() != mo["manifeste_sha256"]:
        raise Erreur("empreinte")
    chemin = os.path.join(MODELES, mo["chemin_manifeste"])
    os.makedirs(os.path.dirname(chemin), exist_ok=True)
    with open(chemin + ".tmp", "wb") as f:
        f.write(brut)
    os.replace(chemin + ".tmp", chemin)

# ------------------------------------------------------------------ root : moteur, unité, test, configuration
def _copie_verifiee(src, dst, sha, taille):
    """Copie ROOT du fichier déposé par l'enfant (jamais suivi d'un lien ni d'un tube), bornée à la taille ÉPINGLÉE,
    empreinte recalculée sur la copie (audit interne MAJ-5 : un fichier sans fin ne remplit plus /opt)."""
    try:
        fd = os.open(src, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        raise Erreur("empreinte")
    h = hashlib.sha256()
    lu = 0
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size != taille:
            raise Erreur("empreinte")
        with open(dst, "wb") as out:
            while True:
                if arret():
                    raise Annule()
                b = f.read(min(BLOC, taille + 1 - lu))
                if not b:
                    break
                lu += len(b)
                if lu > taille:
                    break
                h.update(b)
                out.write(b)
    if lu != taille or h.hexdigest() != sha:
        os.remove(dst)
        raise Erreur("empreinte")


def membres_surs(noms):
    """Noms de membres d'archive acceptables : relatifs, sans « .. », sans caractère de contrôle."""
    for n in noms:
        n2 = n[2:] if n.startswith("./") else n
        if not n2 or n2.startswith("/") or len(n2) > 1024 or re.search(r"[\x00-\x1f\x7f\\]", n2) \
                or ".." in n2.split("/"):
            return False
    return True


def _tar(args, delai=1800):
    r = subprocess.run(["tar", *args], capture_output=True, text=True, timeout=delai)
    if r.returncode != 0:
        print("tar :", r.stderr.strip()[-500:], file=sys.stderr, flush=True)   # journal de l'unité (root) seulement
        raise Erreur("extraction")
    return r.stdout


def installer_moteur(ep, choix):
    version = ep["moteur"]["version"]
    dest = os.path.join(OPT, version)
    if moteur_installe(ep):
        _lien_actuel(version)
        return
    os.makedirs(OPT, mode=0o755, exist_ok=True)
    recu = os.path.join(OPT, ".recu")
    shutil.rmtree(recu, ignore_errors=True)
    os.makedirs(recu, mode=0o700)
    neuf = os.path.join(OPT, ".nouveau-" + version)
    shutil.rmtree(neuf, ignore_errors=True)
    os.makedirs(neuf, mode=0o755)
    exclure = [] if choix.get("carte") else list(ep["moteur"].get("exclure_sans_carte", []))
    try:
        for f in fichiers_moteur(ep, choix["arch"], choix.get("carte", "")):
            copie = os.path.join(recu, f["sha256"])
            _copie_verifiee(os.path.join(TELE, f["sha256"] + ".ok"), copie, f["sha256"], f["taille"])
            if not membres_surs(_tar(["--zstd", "-tf", copie]).splitlines()):
                raise Erreur("extraction")
            _tar(["--zstd", "-xf", copie, "-C", neuf, "--no-same-owner", "--no-same-permissions",
                  "--no-overwrite-dir", *[f"--exclude={x}" for x in exclure if re.fullmatch(r"[A-Za-z0-9_*.-]{1,40}", x)]])
        binaire = os.path.join(neuf, "bin", "ollama")
        if not os.path.isfile(binaire) or os.path.islink(binaire):
            raise Erreur("extraction")
        racine = os.path.realpath(neuf)
        for d, dossiers, fichiers in os.walk(neuf):
            for n in dossiers + fichiers:
                p = os.path.join(d, n)
                if os.path.islink(p) and not os.path.realpath(p).startswith(racine + os.sep):
                    raise Erreur("extraction")       # aucun lien ne sort du dossier du moteur
                if not os.path.islink(p):
                    os.chown(p, 0, 0)
                    os.chmod(p, os.stat(p).st_mode & 0o755)
        os.chown(neuf, 0, 0)
        os.replace(neuf, dest)
        _lien_actuel(version)
    finally:
        shutil.rmtree(recu, ignore_errors=True)
        shutil.rmtree(neuf, ignore_errors=True)
    for f in fichiers_moteur(ep, choix["arch"], choix.get("carte", "")):
        try:
            os.remove(os.path.join(TELE, f["sha256"] + ".ok"))
        except OSError:
            pass


def _lien_actuel(version):
    tmp = os.path.join(OPT, ".actuel.tmp")
    try:
        os.remove(tmp)
    except OSError:
        pass
    os.symlink(version, tmp)
    os.replace(tmp, os.path.join(OPT, "actuel"))


def _groupes_existants(noms):
    import grp
    out = []
    for n in noms:
        try:
            grp.getgrnam(n)
            out.append(n)
        except KeyError:
            pass
    return out


def texte_unite(mat, choix):
    """Unité DURCIE du moteur : utilisateur dédié, 127.0.0.1 seulement, AUCUN réseau sortant, mémoire plafonnée,
    priorité basse (le pare-feu passe avant). Accès aux périphériques graphiques seulement si une carte est utilisée."""
    ram = max(int(mat.get("ram_mo", 0)), 2048)
    haut, maxi = int(ram * 0.5), int(ram * 0.65)
    if choix.get("carte"):
        peripheriques = "PrivateDevices=no\n"
        grp = _groupes_existants(["video", "render"])
        if grp:
            peripheriques += "SupplementaryGroups=" + " ".join(grp) + "\n"
    else:
        peripheriques = "PrivateDevices=yes\n"
    return f"""# Généré par IA-N Pare-feu (agent/ianpf_ia_locale.py) : ne pas modifier à la main.
[Unit]
Description=IA-N Pare-feu - IA locale (127.0.0.1 seulement, aucun acces reseau sortant)
After=network.target
[Service]
User={UTILISATEUR}
Group={UTILISATEUR}
ExecStart={OPT}/actuel/bin/ollama serve
Environment=OLLAMA_HOST=127.0.0.1:11434
Environment=OLLAMA_MODELS={MODELES}
Environment=HOME={MAISON}
Environment=OLLAMA_NUM_PARALLEL=1
Environment=OLLAMA_MAX_LOADED_MODELS=1
Environment=OLLAMA_KEEP_ALIVE=10m
Restart=on-failure
RestartSec=10
Nice=10
CPUWeight=20
IOWeight=20
MemoryHigh={haut}M
MemoryMax={maxi}M
OOMScoreAdjust=800
IPAddressDeny=any
IPAddressAllow=localhost
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ReadWritePaths={MODELES} {MAISON}
ProtectHome=yes
PrivateTmp=yes
{peripheriques}ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictNamespaces=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
SystemCallArchitectures=native
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
UMask=0077
InaccessiblePaths=-/etc/ianpf -/var/lib/ianpf -/srv/ianpf-sauvegardes -/run/ianpf -/run/ianpf-ia -/opt/ianpf-versions
[Install]
WantedBy=multi-user.target
"""


def _systemctl(*args, delai=120):
    try:
        return subprocess.run(["systemctl", *args], capture_output=True, text=True, timeout=delai).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _http_local(chemin, corps=None, delai=10):
    req = urllib.request.Request(ADRESSE + chemin, data=json.dumps(corps).encode() if corps is not None else None,
                                 headers={"Content-Type": "application/json"}, method="POST" if corps is not None else "GET")
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=delai) as r:
        return json.loads(r.read(2_000_000).decode("utf-8"))


def ecouteur_legitime(tables=("/proc/net/tcp", "/proc/net/tcp6")):
    """audit interne MAJ-2 : le port du moteur n'est cru que s'il est tenu par le compte dédié « ianpf-ollama ».
    Chaque socket en écoute sur ce port (127.0.0.1, 0.0.0.0 ou IPv6) doit appartenir à ce compte ; sinon un autre
    compte local occupe le port (avant l'installation, après une désinstallation, pendant un redémarrage)."""
    try:
        uid = _ids_utilisateur()[0]
    except Erreur:
        return False
    port = "%04X" % int(ADRESSE.rsplit(":", 1)[1])
    vus = 0
    for t in tables:
        try:
            with open(t, encoding="ascii", errors="replace") as f:
                lignes = f.read(4_000_000).splitlines()[1:]
        except OSError:
            continue
        for l in lignes:
            c = l.split()
            if len(c) > 7 and c[3] == "0A" and c[1].rsplit(":", 1)[-1] == port:
                vus += 1
                if c[7] != str(uid):
                    return False
    return vus > 0


def tester_local(tag, attente=90, delai_reponse=900):
    """Une petite requête au moteur (127.0.0.1) : le modèle doit être listé puis répondre quelques mots."""
    fin = time.monotonic() + attente
    while True:
        if arret():
            raise Annule()
        try:
            noms = {str(m.get("name", "")) for m in _http_local("/api/tags").get("models", []) if isinstance(m, dict)}
            if tag in noms or tag + ":latest" in noms:
                break
        except (OSError, ValueError, AttributeError):
            pass
        if time.monotonic() > fin:
            raise Erreur("service")
        time.sleep(2)
    if not ecouteur_legitime():
        raise Erreur("service")
    try:
        r = _http_local("/api/chat", {"model": tag, "stream": False, "think": False, "options": {"num_predict": 8},
                                      "messages": [{"role": "user", "content": "Réponds seulement : OK"}]}, delai_reponse)
        texte = str((r.get("message") or {}).get("content", "")).strip()
    except (OSError, ValueError, AttributeError):
        raise Erreur("test")
    if not texte:
        raise Erreur("test")


def configurer_assistant(tag):
    """L'assistant passe sur l'IA locale (droits conservés ; clés des services en ligne gardées, chiffrées)."""
    if not ecouteur_legitime():   # audit interne MAJ-2 : jamais enregistrer comme « IA locale » un port occupé par un autre
        raise Erreur("service")
    ancien = _lire_json(C.IA_JSON, {})
    nouv = {"fournisseur": "locale", "droits": "agir" if ancien.get("droits") == "agir" else "lecture",
            "adresse": ADRESSE, "modele": tag, "api": "ollama", "hors_ue": False, "consentement": ""}
    if isinstance(ancien.get("cles"), dict):
        nouv["cles"] = ancien["cles"]
    _ecrire_json(C.IA_JSON, nouv, 0o600)
    _systemctl("restart", "ianpf-ia")


def _ids_utilisateur():
    import pwd
    try:
        u = pwd.getpwnam(UTILISATEUR)
    except KeyError:
        raise Erreur("utilisateur")
    return u.pw_uid, u.pw_gid


def _dossier(chemin, uid, gid, mode):
    os.makedirs(chemin, exist_ok=True)
    if os.path.islink(chemin):
        raise Erreur("interne")
    os.chown(chemin, uid, gid)
    os.chmod(chemin, mode)


def operation_installer():
    """Unité passagère « ianpf-ia-locale-operation » (root, durcie) : tout le parcours, état écrit à chaque phase."""
    signal.signal(signal.SIGTERM, _sur_sigterm)
    enfant = None
    try:
        ecrire_etat(etape="materiel", erreur="", modele="", nom="")
        import ianpf_ia
        ep = charger_epingle()
        mat = ianpf_ia.etat_materiel(rafraichir=True).get("materiel") or {}
        v = verdict(ep, mat)
        ecrire_etat(modele=v["modele"], nom=v["nom"], version=ep["moteur"]["version"])
        if not v["possible"]:
            raise Erreur(v["raison"])
        choix = {"modele": v["modele"], "arch": architecture(), "carte": v["carte"]}
        uid, gid = _ids_utilisateur()
        _dossier(VAR, 0, gid, 0o750)
        for d in (TELE, MODELES, MAISON):
            _dossier(d, uid, gid, 0o750)
        _ecrire_json(CHOIX, choix)
        try:
            os.remove(PROGRES)
        except OSError:
            pass
        ecrire_etat(etape="telechargement")
        # téléchargements : enfant SANS root (utilisateur dédié), environnement minimal, mêmes règles d'empreinte
        # SORTIE JSON : sortie de l'enfant renvoyée sur la sortie d'erreur (jamais mêlée à une réponse JSON)
        enfant = subprocess.Popen([sys.executable, "-I", os.path.abspath(__file__), "telecharger"], user=uid, group=gid,
                                  stdout=sys.stderr,
                                  extra_groups=[], cwd=VAR, env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
                                                                 "IANPF_IA_LOCALE_MODE": "banc" if mode_banc() else ""})
        while enfant.poll() is None:
            if arret():
                enfant.terminate()
            time.sleep(0.5)
        if arret() or enfant.returncode == 3:
            raise Annule()
        if enfant.returncode != 0:
            raise Erreur(_lire_json(PROGRES, {}).get("erreur", "reseau"))
        ecrire_etat(etape="installation")
        installer_moteur(ep, choix)
        with open(FICHIER_UNITE + ".tmp", "w", encoding="utf-8") as f:
            f.write(texte_unite(mat, choix))
        os.chmod(FICHIER_UNITE + ".tmp", 0o644)
        os.replace(FICHIER_UNITE + ".tmp", FICHIER_UNITE)
        ecrire_etat(etape="demarrage")
        if not (_systemctl("daemon-reload") and _systemctl("enable", UNITE_OLLAMA) and _systemctl("restart", UNITE_OLLAMA)):
            raise Erreur("service")
        ecrire_etat(etape="test")
        tester_local(choix["modele"])
        configurer_assistant(choix["modele"])
        ecrire_etat(etape="pret", erreur="")
        C.evenement("info", "ia", "box", "msg.ia_locale_prete", auteur="administrateur", modele=choix["modele"],
                    version=ep["moteur"]["version"])
        return 0
    except Annule:
        if enfant and enfant.poll() is None:
            enfant.terminate()
        ecrire_etat(etape="annule", erreur="")
        C.evenement("info", "ia", "box", "msg.ia_locale_annulee", auteur="administrateur")
        return 3
    except Erreur as e:
        ecrire_etat(etape="echec", erreur=e.code)
        C.evenement("important", "ia", "box", "msg.ia_locale_echec", auteur="box", code=e.code)
        return 2
    except Exception as e:   # jamais de trace interne vers la page : un code court
        import traceback
        traceback.print_exc()   # pile au journal système de l'unité seulement (root), pour le diagnostic
        ecrire_etat(etape="echec", erreur="interne")
        C.evenement("important", "ia", "box", "msg.ia_locale_echec", auteur="box", code="interne:" + type(e).__name__)
        return 2


def desinstaller():
    """Un clic : moteur arrêté et retiré, moteur et modèles effacés, assistant remis sur « aucune » s'il utilisait
    l'IA locale. Les réglages de l'assistant et les clés des services en ligne sont gardés."""
    _systemctl("disable", "--now", UNITE_OLLAMA)
    try:
        os.remove(FICHIER_UNITE)
    except OSError:
        pass
    _systemctl("daemon-reload")
    # le CONTENU seulement : les dossiers eux-mêmes (posés par install.sh) restent, car l'unité durcie de la
    # prochaine installation les exige au démarrage (ReadWritePaths) ; VAR revient à root:ianpf-ollama 0750
    for d in (OPT, VAR):
        if os.path.isdir(d) and not os.path.islink(d):
            for n in os.listdir(d):
                p = os.path.join(d, n)
                if os.path.isdir(p) and not os.path.islink(p):
                    shutil.rmtree(p, ignore_errors=True)
                else:
                    try:
                        os.remove(p)
                    except OSError:
                        pass
    conf = _lire_json(C.IA_JSON, {})
    if conf.get("fournisseur") == "locale" and conf.get("adresse", ADRESSE).rstrip("/") == ADRESSE:
        nouv = {"fournisseur": "aucune", "droits": conf.get("droits", "lecture")}
        if isinstance(conf.get("cles"), dict):
            nouv["cles"] = conf["cles"]
        _ecrire_json(C.IA_JSON, nouv, 0o600)
        _systemctl("stop", "ianpf-ia")
    _ecrire_json(ETAT, {"etape": "", "erreur": "", "t": time.time()})
    C.evenement("info", "ia", "box", "msg.ia_locale_desinstallee", auteur="administrateur")


def marquer_annule():
    e = _lire_json(ETAT, {})
    if e.get("etape") not in ("pret", "echec", "annule", ""):
        ecrire_etat(etape="annule", erreur="")


def principal(args):
    if args == ["telecharger"]:
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            print("refus : les téléchargements ne tournent jamais en root (utilisateur ianpf-ollama)")
            return 1
        return enfant_telecharger()
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print("root seulement")
        return 1
    if args == ["installer"]:
        return operation_installer()
    if args == ["desinstaller"]:
        desinstaller()
        return 0
    if args == ["etat"]:
        print(json.dumps(etat(en_cours=_systemctl("is-active", "--quiet", UNITE_OP, delai=15)), ensure_ascii=False, indent=1))
        return 0
    print("usage : ianpf_ia_locale.py installer | desinstaller | etat")
    return 2


if __name__ == "__main__":
    # P32F / AA-M1 (vérification de 9646e3b) : appel égaré hors root = sortie propre AVANT toute écriture
    sys.modules["ianpf_variables"].exiger_root("ianpf_ia_locale.py")
    sys.exit(principal(sys.argv[1:]))
