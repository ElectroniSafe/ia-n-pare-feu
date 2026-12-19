#!/usr/bin/env python3
# IA-N Pare-feu — statistiques ANONYMES d'utilisation (désactivables à tout moment).
#
# Ce qui part, et RIEN d'autre (voir README) :
#   {"id": "<uuid4 aléatoire, renouvelé tous les 13 mois>",
#    "evenement": "installation" | "actif" | "maj" | "desinstallation",
#    "jour": "AAAA-MM-JJ", "version": "x.y.z", "langue": "fr", "offre": "gratuit" | "payant",
#    "alertes_traitees": <total depuis l'installation>, "menaces_bloquees": <total depuis l'installation>}
# Jamais : adresse IP interne, adresse matérielle, nom de machine, domaine, fichier, licence.
# L'identifiant n'est lié ni à la machine, ni au client, ni à l'adresse : il sert seulement à
# compter les installations actives. Le serveur ne garde pas l'adresse IP de l'envoi.
# Réglage : STATS_ANONYMES=oui|non, NON par défaut (D-STATS-1) ; STATS_CHOIX = date du choix de l'administrateur
# (interface : assistant de mise en service, Réglages, Transparence ; action root « stats_anonymes », avec code).
# Jamais bloquant : 20 s au plus par envoi ; si le serveur est injoignable, lent ou saturé (5xx, 429),
# 2 nouvelles tentatives seulement, après 10-30 min puis 1-2 h tirées au hasard, puis abandon jusqu'au
# lendemain. Aucune fonction de protection n'attend ce programme.
#
# Usage : ianpf_stats.py quotidien | installation | maj | desinstallation | apercu | migrer | effacer
# Licence : GPL-3.0-or-later
import ipaddress, json, os, random, re, signal, sys, threading, time, uuid, urllib.request, urllib.error
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ianpf_commun as C

# AA-B4 (vérifications de 9646e3b et c7475cb, 17/12/2026) : état et journal des envois dans LEUR dossier
# /var/lib/ianpf/stats (root 0700) : l'unité ianpf-stats n'a plus l'écriture que sur lui (ReadWritePaths réduit).
# AC-B1 à AC-B3 (vérification de a68fa54) : anciens emplacements (version d'avant) lus en repli tant que le NOUVEAU
# FICHIER manque (plus : tant que le dossier manque) ; « migrer » (root, install.sh et ianpf-adapter) les DÉPLACE par
# renommage atomique (plus de lien dur ni de copie figée de l'identifiant) ; l'ancien n'est repris que s'il est plus
# récent que le nouveau (retour arrière puis nouvelle mise à jour), sinon retiré. Retour arrière : ianpf-adapter note
# chaque renommage et « defaire » remet les anciens noms. Arrêt des statistiques (« non ») : tout est effacé (effacer).
DOSSIER = "/var/lib/ianpf/stats"
ETAT = os.path.join(DOSSIER, "stats.json")
ANCIEN_ETAT = "/var/lib/ianpf/stats.json"
# À basculer vers stats.electronisafe.cloud quand ce sous-domaine existera côté portail (pas encore le cas au
# 07/12/2026 : NE PAS changer avant ; voir docs/integration/INTEGRATION-2.md).
URL_DEFAUT = "https://portail.electronisafe.cloud/api/ianpf/stats/v1"
DUREE_ID = 395 * 86400          # 13 mois : durée de vie maximale de l'identifiant (CNIL)
LANGUES = {"bg", "cs", "da", "de", "el", "en", "es", "et", "fi", "fr", "ga", "hr", "hu", "it",
           "lt", "lv", "mt", "nl", "pl", "pt", "ro", "sk", "sl", "sv"}
TYPES_BLOQUES = {"dns", "menace-bloquee", "bannissement", "zone", "rancon", "balayage", "commande"}


def _lire_ou_ancien(chemin, ancien):
    """Chemin à lire : le nouveau, ou l'ancien TANT QUE LE NOUVEAU FICHIER MANQUE (lecture seule). Seulement pour les
    chemins de production : un essai qui détourne ETAT/JOURNAL ne lit jamais le fichier de la machine."""
    if os.path.dirname(chemin) != DOSSIER or os.path.lexists(chemin):
        return chemin
    return ancien if os.path.isfile(ancien) and not os.path.islink(ancien) else chemin


def lire_etat():
    try:
        e = json.load(open(_lire_ou_ancien(ETAT, ANCIEN_ETAT), encoding="utf-8"))
        return e if isinstance(e, dict) else {}
    except (OSError, ValueError):
        return {}


def _dossier(chemin=None):
    d = os.path.dirname(chemin or ETAT) or "."
    if not os.path.isdir(d):
        os.makedirs(d, 0o700, exist_ok=True)


def migrer(anciens=None, noter=None):
    """AA-B4 / AC-B2 : anciens fichiers -> dossier stats/ par RENOMMAGE atomique ; l'ancien n'écrase le nouveau que s'il
    est plus récent (retour arrière puis mise à jour), sinon il est retiré (aucune copie figée). Rend les couples
    (ancien, nouveau) déplacés (ianpf-adapter les note pour un retour arrière)."""
    _dossier(ETAT)
    _dossier(JOURNAL)
    faits = []
    for ancien, neuf in anciens or ((ANCIEN_ETAT, ETAT), (ANCIEN_JOURNAL, JOURNAL)):
        try:
            sa = os.lstat(ancien)
        except FileNotFoundError:
            continue
        if not os.path.isfile(ancien) or os.path.islink(ancien):
            continue
        try:
            sn = os.lstat(neuf)
        except FileNotFoundError:
            sn = None
        if sn is None or sa.st_mtime > sn.st_mtime:
            os.replace(ancien, neuf)
            faits.append((ancien, neuf))
            if noter:          # AD-B8 (vérification de 5f42abc) : dit AUSSITÔT (noté même si la suite échoue)
                noter(ancien, neuf)
        else:
            os.remove(ancien)          # copie périmée du nouveau : jamais gardée
        try:
            os.remove(ancien + ".tmp")
        except FileNotFoundError:
            pass
    return faits


def effacer(fichiers=None):
    """AC-B1 (RGPD) : statistiques arrêtées = identifiant et journal des envois effacés, anciens ET nouveaux noms
    (restes d'écriture compris). Un « oui » plus tard tire un nouvel identifiant."""
    faits = []
    for f in fichiers or (ETAT, JOURNAL, ANCIEN_ETAT, ANCIEN_JOURNAL):
        for x in (f, f + ".tmp"):
            try:
                os.remove(x)
                faits.append(x)
            except FileNotFoundError:
                pass
    return faits


def ecrire_etat(e):
    _dossier(ETAT)
    tmp = ETAT + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(e, f)
    os.replace(tmp, ETAT)


def identifiant(e):
    """Identifiant aléatoire, renouvelé tous les 13 mois (aucun lien avec la machine)."""
    if not e.get("id") or time.time() - e.get("id_cree", 0) > DUREE_ID:
        e["id"] = str(uuid.uuid4()); e["id_cree"] = time.time()
    return e["id"]


def version():
    try:
        v = open("/opt/ianpf/VERSION").read().strip()
    except OSError:
        v = "0.0.0"
    return v if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(-[a-z0-9]{1,16})?", v) else "0.0.0"


def offre():
    try:
        p = json.load(open("/etc/ianpf/portail.json", encoding="utf-8"))
        return "payant" if p.get("statut") == "relie" else "gratuit"
    except (OSError, ValueError, AttributeError):
        return "gratuit"


def totaux_veille():
    debut = time.mktime(time.strptime(time.strftime("%Y-%m-%d", time.localtime(time.time() - 86400)), "%Y-%m-%d"))
    fin = debut + 86400
    alertes = bloquees = 0
    for e in C.lire_evenements(20000, debut):
        if e.get("ts", 0) >= fin:
            continue
        if e.get("gravite") in ("critique", "important"):
            alertes += 1
        if e.get("type") in TYPES_BLOQUES:
            bloquees += 1
    return min(alertes, 1_000_000), min(bloquees, 1_000_000)


def jour_utc():
    return time.strftime("%Y-%m-%d", time.gmtime())


def cumuler(e):
    """Totaux DEPUIS L'INSTALLATION (le serveur ne compte que la différence : un renvoi ou une
    perte n'a aucun effet). La veille est ajoutée une seule fois par jour."""
    if e.get("cumul_jour") != jour_utc():
        a, m = totaux_veille()
        e["cumul_alertes"] = min(int(e.get("cumul_alertes", 0)) + a, 1_000_000)
        e["cumul_menaces"] = min(int(e.get("cumul_menaces", 0)) + m, 1_000_000)
        e["cumul_jour"] = jour_utc()


def message(evenement, e):
    langue = C.lire_conf().get("LANGUE", "fr")
    return {"id": identifiant(e), "evenement": evenement, "jour": jour_utc(),
            "version": version(), "langue": langue if langue in LANGUES else "en", "offre": offre(),
            "alertes_traitees": int(e.get("cumul_alertes", 0)), "menaces_bloquees": int(e.get("cumul_menaces", 0))}


# ---- jamais bloquant : délais courts, nouvelle tentative espacée avec du hasard, puis abandon jusqu'au
# lendemain. Le serveur de statistiques peut être en panne, lent ou saturé : la box n'en dépend en rien
# (aucun service n'attend ce programme ; il tourne seul, une fois par jour, à une heure tirée au hasard).
DELAI = 10                       # secondes par opération réseau
DELAI_TOTAL = 20                 # secondes pour un envoi complet (résolution, connexion, réponse au goutte-à-goutte)
# pauses entre les 3 essais du jour (secondes, bornes du tirage au hasard) : 10-30 min, puis 1-2 h
PAUSES = [(600, 1800), (3600, 7200)]
DERNIER_ECHEC = {"code": 0, "attente": 0}


class TropLong(Exception):
    pass


class DelaiTotal:
    """Borne l'envoi entier par une minuterie (fil principal seulement)."""
    def __init__(self, s):
        self.s = s
        self.actif = hasattr(signal, "setitimer") and threading.current_thread() is threading.main_thread()

    def _sonne(self, *a):
        raise TropLong()

    def __enter__(self):
        if self.actif:
            self.ancien = signal.signal(signal.SIGALRM, self._sonne)
            signal.setitimer(signal.ITIMER_REAL, self.s)

    def __exit__(self, *a):
        if self.actif:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, self.ancien)


def retry_after(entetes):
    try:
        s = int(str((entetes or {}).get("Retry-After", "")).strip())
    except (TypeError, ValueError):
        return 0
    return min(max(s, 60), 7200) if s > 0 else 0


def pauses():
    """Pauses entre essais ; IANPF_STATS_PAUSES="a-b,c-d" (secondes) raccourcit sur le banc seulement."""
    p = os.environ.get("IANPF_STATS_PAUSES", "")
    if p and C.lire_conf().get("MODE") == "banc":
        try:
            return [tuple(int(x) for x in morceau.split("-", 1)) for morceau in p.split(",")]
        except ValueError:
            pass
    return PAUSES


def envoyer_avec_reprise(evenement):
    """Envoi puis, en cas d'échec passager, 2 nouvelles tentatives espacées au hasard. Une erreur 4xx
    (sauf 408/429) n'est pas retentée : le serveur refuse le message, insister ne servirait à rien."""
    res = envoyer(evenement)
    for bas, haut in pauses():
        if not res.startswith("non envoyé"):
            break
        code = DERNIER_ECHEC["code"]
        if 400 <= code < 500 and code not in (408, 429):
            break
        time.sleep(max(random.uniform(bas, haut), min(DERNIER_ECHEC["attente"], haut)))
        res = envoyer(evenement)
    return res


class SansRedirection(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def adresse():
    c = C.lire_conf()
    # 09/12/2026 : le banc (MODE=banc, STATS_URL vide) envoyait au VRAI portail par la tâche quotidienne (4 messages
    # d'une box d'essai, dont une version « 0.0.1-preuvesaine », comptés dans les chiffres publics). Sur le banc :
    # jamais l'adresse par défaut ; seulement une STATS_URL écrite exprès (faux portail, essai voulu).
    if c.get("MODE") == "banc" and not c.get("STATS_URL", ""):
        return ""
    url = c.get("STATS_URL", "") or URL_DEFAUT
    hote = url.split("://", 1)[-1].split("/")[0].rsplit(":", 1)[0]
    if url.startswith("https://"):
        return url
    try:   # en clair : seulement vers la machine elle-même (banc d'essai)
        if url.startswith("http://") and ipaddress.ip_address(hote).is_loopback:
            return url
    except ValueError:
        pass
    return ""


JOURNAL = os.path.join(DOSSIER, "stats-envoyes.jsonl")
ANCIEN_JOURNAL = "/var/lib/ianpf/stats-envoyes.jsonl"


def tracer(url, corps, resultat):
    """Transparence : chaque message est gardé TEL QU'IL EST PARTI (50 derniers), lisible dans l'interface."""
    try:
        lignes = open(_lire_ou_ancien(JOURNAL, ANCIEN_JOURNAL), encoding="utf-8").readlines()[-49:]
    except OSError:
        lignes = []
    lignes.append(json.dumps({"t": time.strftime("%Y-%m-%d %H:%M:%S"), "adresse": url, "corps": corps,
                              "resultat": resultat}, ensure_ascii=False) + "\n")
    _dossier(JOURNAL)
    tmp = JOURNAL + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.writelines(lignes)
    os.replace(tmp, JOURNAL)


def _accord():
    """AD-B1 (vérification de 5f42abc, RGPD) : accord TOUJOURS en vigueur ? Relu après la requête : un « non » donné
    pendant l'envoi (état et journal effacés) n'est jamais suivi d'une réécriture avec l'ancien identifiant."""
    c = C.lire_conf()
    return c.get("STATS_ANONYMES", "non") == "oui" and bool(c.get("STATS_CHOIX", ""))


def envoyer(evenement):
    c = C.lire_conf()
    # D-STATS-1 (09/12/2026) : participation VOLONTAIRE. Rien ne part sans un « oui » ET un choix explicite de
    # l'administrateur (STATS_CHOIX, daté par le service d'actions) : un « oui » hérité d'un ancien défaut ne vaut rien.
    if c.get("STATS_ANONYMES", "non") != "oui" or not c.get("STATS_CHOIX", ""):
        return "désactivé"
    # la question est posée à la mise en service : avant elle, aucun envoi (même pas « installation »)
    if not os.path.exists("/etc/ianpf/admin.json") and not os.environ.get("IANPF_STATS_ESSAI"):
        return "en attente de la mise en service"
    url = adresse()
    if not url:
        return "adresse refusée"
    e = lire_etat()
    if evenement == "actif":
        cumuler(e)
    m = message(evenement, e)
    ecrire_etat(e)
    req = urllib.request.Request(url, data=json.dumps(m).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": "IA-N-Pare-feu/" + version()})
    try:
        with DelaiTotal(DELAI_TOTAL):
            with urllib.request.build_opener(urllib.request.ProxyHandler({}), SansRedirection).open(req, timeout=DELAI) as r:
                r.read(4096)
        if not _accord():
            return "arrêté pendant l'envoi : rien écrit"
        e[f"dernier_{evenement}"] = m["jour"]
        if evenement in ("installation", "maj"):
            e["version_envoyee"] = m["version"]
        ecrire_etat(e)
        tracer(url, m, "envoyé")
        return "envoyé"
    except urllib.error.HTTPError as x:
        DERNIER_ECHEC.update(code=x.code, attente=retry_after(x.headers))
        x.close()
        if not _accord():
            return "arrêté pendant l'envoi : rien écrit"
        tracer(url, m, f"non envoyé : HTTP {x.code}")
        return f"non envoyé : HTTP {x.code}"
    except (urllib.error.URLError, OSError, ValueError, TropLong) as x:
        DERNIER_ECHEC.update(code=0, attente=0)
        if not _accord():
            return "arrêté pendant l'envoi : rien écrit"
        tracer(url, m, "non envoyé : " + type(x).__name__)
        return "non envoyé : " + type(x).__name__


def quotidien():
    """Appelé une fois par jour : installation (première fois), mise à jour, battement « actif »."""
    # AE-B1 (vérification de a1168d0, RGPD) : accord retiré autrement que par l'interface (refus écrit à la main dans
    # ianpf.conf, marque restée) : identifiant et journal effacés au passage (l'unité écrit dans stats/ ; un ancien nom
    # hors de ce dossier, non effaçable ici, l'est à la prochaine mise à jour)
    if not _accord():
        try:
            effacer((ETAT, JOURNAL))
        except OSError:
            pass
        return "désactivé (identifiant et journal effacés)"
    e = lire_etat()
    res = []
    if not e.get("dernier_installation"):
        res.append("installation : " + envoyer_avec_reprise("installation"))
    elif e.get("version_envoyee") and e.get("version_envoyee") != version():
        res.append("maj : " + envoyer_avec_reprise("maj"))
    if res and res[-1].split(" : ", 1)[-1].startswith("non envoyé"):
        return "; ".join(res) + " ; « actif » reporté à demain (serveur indisponible)"
    if lire_etat().get("dernier_actif") != jour_utc():
        res.append("actif : " + envoyer_avec_reprise("actif"))
    return "; ".join(res) or "rien à envoyer aujourd'hui"


if __name__ == "__main__":
    # P32F / AA-M1 (vérification de 9646e3b) : appel égaré hors root = sortie propre AVANT toute écriture
    sys.modules["ianpf_variables"].exiger_root("ianpf_stats.py")
    cmd = sys.argv[1] if len(sys.argv) > 1 else "quotidien"
    if cmd == "apercu":   # montre exactement ce qui partirait, sans rien envoyer
        print(json.dumps(message("actif", lire_etat()), ensure_ascii=False, indent=1))
    elif cmd == "quotidien":
        print(quotidien())
    elif cmd in ("installation", "maj", "desinstallation"):
        print(envoyer(cmd))
    elif cmd == "migrer":   # AA-B4 : install.sh et ianpf-adapter (root) ; une ligne « ancien nouveau » par déplacement
        migrer(noter=lambda a, n: print(a, n, flush=True))   # AD-B8 : écrite dès le déplacement
    elif cmd == "effacer":  # AC-B1 / AD-B1 : statistiques non acceptées (install.sh, ianpf-adapter)
        print(json.dumps({"ok": True, "effaces": effacer()}))
    else:
        sys.exit("usage : ianpf_stats.py quotidien | installation | maj | desinstallation | apercu | migrer | effacer")
