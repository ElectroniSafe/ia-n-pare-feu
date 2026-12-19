#!/usr/bin/env python3
# IA-N Pare-feu — NETTOYEUR DE BOÎTES MAIL (Gmail, Outlook / Microsoft 365, tout IMAP), service « ianpf-courrier ».
#
# Ce qu'il fait : il surveille les boîtes que l'utilisateur a reliées (avec SON consentement), analyse
# chaque NOUVEAU message SUR LA BOX (Rspamd local, ClamAV local, règles anti-arnaque + OCR Tesseract
# local : agent/ianpf_courrier_regles.py), et range les arnaques dans un dossier / libellé
# nommé dans la langue de l'interface à sa création (« IA-N - Arnaques », « IA-N - Scams »…), jamais renommé (JAMAIS de suppression). Les 7 premiers jours : mode « observation » (signale
# sans rien déplacer). Bouton « ce n'était pas une arnaque » : remise en boîte de réception, liste
# blanche (empreinte de l'adresse), Rspamd learn_ham. « C'en était une » : Rspamd learn_spam.
#
# Ce qui sort de la box : RIEN du contenu des messages. Seules connexions : celles du fournisseur de la
# boîte choisi par l'utilisateur (IMAP du fournisseur, API Gmail, Microsoft Graph, jetons OAuth), en
# HTTPS / TLS vérifié, hôtes en liste fermée, chaque appel HTTP noté (méthode, hôte, chemin anonymisé,
# statut, taille ; jamais le corps) dans envois.jsonl, montré par la page « Ce qui est envoyé ».
# Rspamd est appelé avec ses modules réseau coupés (RBL, SURBL, DKIM/SPF/DMARC en ligne, fuzzy, ASN…) :
# l'authentification est lue dans l'en-tête Authentication-Results ajouté par le fournisseur.
#
# Secrets : mots de passe d'application, jetons de rafraîchissement OAuth et secrets clients sont
# chiffrés (AES-256-GCM, python3-cryptography) avec une clé locale de 32 octets, fichier root 0600
# /etc/ianpf/courrier/cle, remis au service par systemd (LoadCredential=) : le service tourne sous
# l'utilisateur dédié « ianpf-courrier », sans droits root, et ne lit jamais le fichier lui-même.
# Jamais de secret dans un journal ni dans une réponse à l'interface.
#
# Journal (RGPD, minimal) : date, compte, score, catégorie, codes des raisons, domaine expéditeur
# TRONQUÉ (« ej….cl ») + empreinte salée ; jamais l'objet, le corps, l'adresse ni le nom de l'expéditeur.
# Conservation : 30 jours (journal, résumés, compteurs), purge chaque jour.
#
# Échanges avec l'interface : socket Unix /run/ianpf-courrier/courrier.sock, appelant ROOT SEUL
# (SO_PEERCRED) : c'est le service d'actions (agent/ianpf_action.py, action « courrier ») qui relaie,
# après validation (valider_requete ci-dessous) et reconfirmation par code pour les actions sensibles.
#
#   ianpf_courrier.py                    service (unité ianpf-courrier)
#   ianpf_courrier.py analyser <eml>     analyse locale d'un fichier (aucune boîte, aucun déplacement)
#   ianpf_courrier.py resume [jour]      produit le résumé du jour (AAAA-MM-JJ, défaut : hier)
#   ianpf_courrier.py purger             purge 30 jours
#   ianpf_courrier.py client <op> [json] appelle le service (root, essais)
# Licence : GPL-3.0-or-later
import base64, collections, hashlib, imaplib, ipaddress, json, os, re, secrets, select, socket, ssl, struct
import sys, threading, time, urllib.error, urllib.parse, urllib.request
# Z-B4 (vérification de c287570) : variables IANPF_* d'essai retirées AVANT toute lecture (unité du produit)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ianpf_variables  # noqa: E402,F401
sys.path.pop(0)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ianpf_courrier_regles as R
import ianpf_courrier_serveurs as SV   # serveurs connus + normalisation (partagé avec l'interface)
import ianpf_courrier_defi as DEFI     # mode « défi humain » (désactivé par défaut), docs/NETTOYEUR-MAIL.md § 11
DEFI.S = sys.modules[__name__]         # le module défi utilise les fonctions de ce service (pas d'import circulaire)

ICI = os.path.dirname(os.path.abspath(__file__))
DOSSIER = os.environ.get("IANPF_COURRIER_DIR", "/var/lib/ianpf-courrier")
SOCKET = os.environ.get("IANPF_COURRIER_SOCK", "/run/ianpf-courrier/courrier.sock")
CONF_BOX = os.environ.get("IANPF_CONF", "/run/ianpf-courrier/conf")
MARQUES = os.environ.get("IANPF_COURRIER_MARQUES", "/opt/ianpf/etc-modeles/courrier-marques.json")
MARQUES_LOCAL = os.environ.get("IANPF_COURRIER_MARQUES_LOCAL", "/run/ianpf-courrier-listes/marques-local.json")
LISTES_MENACES = [p for p in os.environ.get("IANPF_COURRIER_LISTES",
                  "/run/ianpf-courrier-listes/rpz-menaces.zone:/run/ianpf-courrier-listes/menaces-locales.txt").split(":") if p]
LANGUES = os.environ.get("IANPF_LANGUES", "/opt/ianpf/ui/langues")
CLAMD = os.environ.get("IANPF_CLAMD", "/run/clamav/clamd.ctl")
RSPAMD = os.environ.get("IANPF_RSPAMD", "http://127.0.0.1:11333")
RSPAMD_CTRL = os.environ.get("IANPF_RSPAMD_CTRL", "http://127.0.0.1:11334")
NOM_DOSSIER = "IA-N : arnaques"      # ancien nom unique : gardé tel quel dans les boîtes où il existe déjà
NOM_DOSSIER_DEFAUT = "IA-N - Arnaques"
# Nom du dossier / libellé : FIXE, choisi dans la langue de l'interface au moment de la création (clé
# co.dossier_nom de ui/langues/courrier/<code>.json), mémorisé par compte (dossier_nom), JAMAIS renommé.
# Interdits : « : / . » (séparateurs de hiérarchie IMAP / Gmail), jokers IMAP « % * », guillemets, « & ».
RE_NOM_DOSSIER = re.compile(r"[^\x00-\x1f\x7f\"\\:/.%*&']{1,60}")
OBSERVATION_JOURS = 7
CONSERVATION_JOURS = 30
TAILLE_MESSAGE_MAX = 15 * 1024 * 1024
# audit COU-7 : au plus LOT_MAX messages analysés par relève ; les suivants attendent dans une FILE gardée sur disque
# (jamais oubliés), alerte si le retard dépasse RETARD_ALERTE ; FILE_MAX borne l'état (au-delà : alerte « retard_critique »)
LOT_MAX = 200
RETARD_ALERTE = 1000
FILE_MAX = 20_000
# audit COU-1 : pannes consécutives d'une boîte au-delà desquelles l'état affiché passe en alerte (la boucle continue)
PANNES_ALERTE = 5
JOURNAL_MAX_OCTETS = 8 * 1024 * 1024   # audit COU-18 : journal.jsonl réécrit (dernières lignes) au-delà
JOURNAL_LIGNES_GARDEES = 20_000
LISTE_BLANCHE_JOURS = 395              # audit COU-23 : empreintes de liste blanche gardées 13 mois au plus
TROP_GROS, DISPARU, INDISPONIBLE = "trop_gros", "disparu", "indisponible"   # brut non récupéré (audit COU-6)
SONDAGE_S = 60                      # Gmail / Graph : un tour par minute ; IMAP sans IDLE : idem
IDLE_S = 9 * 60                     # IMAP IDLE : renouvelé toutes les 9 min (RFC 2177 : < 29 min)
ENVOIS_MAX = 200
COMPTES_MAX = 20
REDIRECTION_LOCALE = "http://127.0.0.1:47321/"   # Gmail : application « de bureau », adresse de retour en boucle locale
SCOPE_GMAIL = "https://www.googleapis.com/auth/gmail.modify"
SCOPE_GRAPH = "offline_access https://graph.microsoft.com/Mail.ReadWrite"
SCOPE_GRAPH_ENVOI = SCOPE_GRAPH + " https://graph.microsoft.com/Mail.Send"   # défi humain : case « envoi » cochée seulement
# people.googleapis.com : carnet d'adresses (liste blanche du défi) SEULEMENT si la portée contacts.readonly a été accordée
HOTES_PERMIS = {"accounts.google.com", "oauth2.googleapis.com", "gmail.googleapis.com",
                "login.microsoftonline.com", "graph.microsoft.com", "people.googleapis.com"}
SERVEURS_CONFIANCE = {"gmail": ["mx.google.com"], "microsoft": ["*"], "imap": []}
# Rspamd SANS réseau : groupes de modules qui feraient des requêtes DNS ou contacteraient un service
# extérieur (listes RBL/SURBL, DKIM/SPF/DMARC en ligne, empreintes « fuzzy » envoyées à rspamd.com, ASN…)
RSPAMD_SANS_RESEAU = {"groups_disabled": ["rbl", "surbl", "url", "dkim", "spf", "dmarc", "arc", "fuzzy", "asn",
                                          "hfilter", "dcc", "razor", "pyzor", "mx_check", "emails", "rbl_emails"],
                      # PHISHED_* : le module « phishing » interroge phishtank.rspamd.com par DNS pour chaque lien
                      # (mesuré sur le banc, essai M12) ; l'heuristique locale PHISHING reste active
                      "symbols_disabled": ["FUZZY_DENIED", "FUZZY_PROB", "FUZZY_WHITE", "FUZZY_UNKNOWN",
                                           "PHISHED_PHISHTANK", "PHISHED_OPENPHISH",
                                           # audit COU-14 : règle de la PASSERELLE (From du domaine relayé venu
                                           # d'Internet) ; sans objet ici, et DKIM/SPF y sont coupés
                                           "IANPF_FROM_INTERNE", "IANPF_USURPATION_INTERNE"]}
VERROU = threading.RLock()
ANALYSE = threading.BoundedSemaphore(1)     # une analyse à la fois : petite machine d'abord
RE_COMPTE = re.compile(r"c-[0-9a-f]{12}")
RE_ENTREE = re.compile(r"[0-9a-f]{16}")
RE_COURRIEL = re.compile(r"[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}")
RE_HOTE = re.compile(r"(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*")
RE_CLIENT_ID = re.compile(r"[A-Za-z0-9._-]{8,200}")
RE_TENANT = re.compile(r"common|consumers|organizations|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[A-Za-z0-9.-]{3,200}")
RE_IMPRIMABLE = re.compile(r"[\x20-\x7e -￿]{1,256}")


def journal(*a):
    # SORTIE JSON (10/12/2026, règle produit) : le journal ne va JAMAIS sur la sortie standard, qui ne porte que les
    # réponses JSON (cause du défaut de la liaison VPN du passage 12) ; journald garde la sortie d'erreur de même.
    print(*a, file=sys.stderr, flush=True)


def conf_box():
    c = {}
    try:
        for l in open(CONF_BOX, encoding="utf-8"):
            l = l.split("#", 1)[0].strip()
            if "=" in l:
                k, v = l.split("=", 1)
                c[k.strip()] = v.strip().strip('"')
    except OSError:
        pass
    return c


def banc():
    return conf_box().get("MODE") == "banc"
# Le service ne lit pas /etc/ianpf/ianpf.conf (lisible par root et ianpf-ui seulement) : au démarrage, systemd
# (ExecStartPre, en root) recopie dans /run/ianpf-courrier/conf les SEULES clés MODE, LANGUE et COURRIER_*.

# ------------------------------------------------------------------ fichiers
def chemin(nom):
    return os.path.join(DOSSIER, nom)


_ILLISIBLES = set()


def lire_json(nom, defaut):
    try:
        with open(chemin(nom), encoding="utf-8") as f:
            v = json.load(f)
        return v if isinstance(v, type(defaut)) else defaut
    except PermissionError:
        # audit I9 : un fichier illisible (propriétaire root après une restauration…) n'est plus ignoré en silence
        if nom not in _ILLISIBLES:
            _ILLISIBLES.add(nom)
            print(f"courrier : {nom} illisible (droits) : valeurs par défaut appliquées", file=sys.stderr, flush=True)
        return defaut
    except (OSError, ValueError):
        return defaut


def ecrire_json(nom, v):
    os.makedirs(DOSSIER, mode=0o700, exist_ok=True)
    p = chemin(nom)
    tmp = p + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(v, f, ensure_ascii=False, indent=1)
    os.replace(tmp, p)


def ajouter_ligne(nom, obj, maxi=None):
    os.makedirs(DOSSIER, mode=0o700, exist_ok=True)
    p = chemin(nom)
    with VERROU:
        if maxi:
            try:
                with open(p, encoding="utf-8") as f:
                    lignes = f.read().splitlines()[-(maxi - 1):]
            except OSError:
                lignes = []
            fd = os.open(p + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write("\n".join(lignes + [json.dumps(obj, ensure_ascii=False)]) + "\n")
            os.replace(p + ".tmp", p)
        else:
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as f:
                f.write(json.dumps(obj, ensure_ascii=False) + "\n")
            # audit COU-18 : un flot de messages ne fait plus grossir le journal sans borne entre deux purges
            try:
                if os.path.getsize(p) > JOURNAL_MAX_OCTETS:
                    garder = lire_lignes(nom, JOURNAL_LIGNES_GARDEES)
                    fd = os.open(p + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
                    with os.fdopen(fd, "w", encoding="utf-8") as f:
                        f.writelines(json.dumps(e, ensure_ascii=False) + "\n" for e in garder)
                    os.replace(p + ".tmp", p)
                    print(f"courrier : {nom} plafonné à {JOURNAL_LIGNES_GARDEES} lignes", file=sys.stderr, flush=True)
            except OSError:
                pass


def lire_lignes(nom, n=5000):
    """Les n dernières lignes JSON. audit COU-18 : seule la fin du fichier est lue (jamais tout le fichier en mémoire)."""
    try:
        with open(chemin(nom), "rb") as f:
            f.seek(0, os.SEEK_END)
            taille = f.tell()
            lire = min(taille, max(65536, n * 2048))
            f.seek(taille - lire)
            lignes = f.read().decode("utf-8", "replace").splitlines()
            if lire < taille:
                lignes = lignes[1:]             # première ligne coupée
            lignes = lignes[-n:]
    except OSError:
        return []
    out = []
    for l in lignes:
        try:
            out.append(json.loads(l))
        except ValueError:
            pass
    return out

# ------------------------------------------------------------------ coffre (AES-256-GCM)
class Coffre:
    """Clé : $CREDENTIALS_DIRECTORY/courrier-cle (systemd LoadCredential, fichier root 0600 sur le disque),
    ou IANPF_COURRIER_CLE (essais). 32 octets bruts ou 64 caractères hexadécimaux."""
    def __init__(self):
        p = os.environ.get("IANPF_COURRIER_CLE") or os.path.join(os.environ.get("CREDENTIALS_DIRECTORY", "/nonexistent"), "courrier-cle")
        with open(p, "rb") as f:
            b = f.read(128).strip()
        cle = bytes.fromhex(b.decode()) if len(b) == 64 else b
        if len(cle) != 32:
            raise SystemExit("clé du coffre invalide (32 octets attendus)")
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        self._a = AESGCM(cle)

    def chiffrer(self, obj, compte):
        n = secrets.token_bytes(12)
        return base64.b64encode(n + self._a.encrypt(n, json.dumps(obj).encode(), b"ianpf-courrier:" + compte.encode())).decode()

    def dechiffrer(self, b64, compte):
        b = base64.b64decode(b64)
        return json.loads(self._a.decrypt(b[:12], b[12:], b"ianpf-courrier:" + compte.encode()))


COFFRE = None


def coffre():
    global COFFRE
    if COFFRE is None:
        COFFRE = Coffre()
    return COFFRE

# ------------------------------------------------------------------ sorties HTTPS (fournisseurs seulement)
class SansRedirection(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _ctx_tls():
    c = ssl.create_default_context()
    c.minimum_version = ssl.TLSVersion.TLSv1_2
    return c


OUVREUR = urllib.request.build_opener(urllib.request.ProxyHandler({}), SansRedirection,
                                      urllib.request.HTTPSHandler(context=_ctx_tls()))
RE_ANONYME = re.compile(r"/[A-Za-z0-9_=-]{16,}|/\d{3,}|/[^/]*@[^/]*")


class ErreurFournisseur(Exception):
    def __init__(self, code, statut=0):
        super().__init__(code)
        self.code, self.statut = code, statut


def https(methode, url, corps=None, entetes=None, maxi=TAILLE_MESSAGE_MAX * 2, delai=30):
    """Seule sortie Internet du service : hôtes en liste fermée, HTTPS vérifié, aucune redirection,
    aucun mandataire, réponse bornée. Chaque appel est noté SANS son contenu."""
    s = urllib.parse.urlsplit(url)
    if s.scheme != "https" or s.hostname not in HOTES_PERMIS or s.port not in (None, 443) or s.username:
        raise ErreurFournisseur("hote_refuse")
    req = urllib.request.Request(url, data=corps, method=methode,
                                 headers={"User-Agent": "IA-N-Pare-feu-courrier/1", **(entetes or {})})
    statut, contenu = 0, b""
    try:
        with OUVREUR.open(req, timeout=delai) as r:
            statut = r.status
            morceaux, total = [], 0
            while True:
                b = r.read(262144)
                if not b:
                    break
                total += len(b)
                if total > maxi:
                    raise ErreurFournisseur("trop_grand", statut)
                morceaux.append(b)
            contenu = b"".join(morceaux)
    except urllib.error.HTTPError as e:
        statut = e.code
        try:
            contenu = e.read(65536)
        except OSError:
            contenu = b""
        e.close()
    except ErreurFournisseur:
        raise
    except (urllib.error.URLError, OSError, ValueError):
        statut = -1
    finally:
        chemin_vu = RE_ANONYME.sub("/…", s.path)[:120]
        ajouter_ligne("envois.jsonl", {"t": time.strftime("%Y-%m-%dT%H:%M:%S"), "methode": methode, "hote": s.hostname,
                                       "chemin": chemin_vu, "statut": statut, "octets_envoyes": len(corps or b"")},
                      maxi=ENVOIS_MAX)
    if statut == -1:
        raise ErreurFournisseur("injoignable")
    return statut, contenu


def https_json(methode, url, donnees=None, jeton=None, formulaire=None, entetes=None, delai=30):
    h = dict(entetes or {})
    corps = None
    if formulaire is not None:
        corps = urllib.parse.urlencode(formulaire).encode()
        h["Content-Type"] = "application/x-www-form-urlencoded"
    elif donnees is not None:
        corps = json.dumps(donnees).encode()
        h["Content-Type"] = "application/json"
    if jeton:
        h["Authorization"] = "Bearer " + jeton
    h.setdefault("Accept", "application/json")
    statut, c = https(methode, url, corps, h, delai=delai)
    try:
        v = json.loads(c.decode("utf-8")) if c else {}
    except (ValueError, UnicodeDecodeError):
        v = {}
    return statut, v if isinstance(v, dict) else {}

# ------------------------------------------------------------------ OAuth
EN_ATTENTE = {}       # compte -> {"verifier", "state", "fin"} (Gmail) ou {"device_code", "intervalle", "fin"} (Microsoft)


def url_token(compte):
    if compte["type"] == "gmail":
        return "https://oauth2.googleapis.com/token"
    return f"https://login.microsoftonline.com/{compte['oauth']['tenant']}/oauth2/v2.0/token"


def gmail_debut(compte, secrets_c):
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(48)).rstrip(b"=").decode()
    defi = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state = secrets.token_urlsafe(24)
    EN_ATTENTE[compte["id"]] = {"verifier": verifier, "state": state, "fin": time.time() + 900}
    q = {"client_id": compte["oauth"]["client_id"], "redirect_uri": REDIRECTION_LOCALE, "response_type": "code",
         "scope": SCOPE_GMAIL, "access_type": "offline", "prompt": "consent", "code_challenge": defi,
         "code_challenge_method": "S256", "state": state, "login_hint": compte["adresse"]}
    return "https://accounts.google.com/o/oauth2/v2/auth?" + urllib.parse.urlencode(q)


def gmail_code(compte, url_retour):
    a = EN_ATTENTE.get(compte["id"])
    if not a or time.time() > a["fin"]:
        raise ErreurFournisseur("autorisation_expiree")
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(url_retour.strip()).query)
    if q.get("state", [""])[0] != a["state"] or not q.get("code"):
        raise ErreurFournisseur("retour_invalide")
    sec = lire_secret(compte)
    st, v = https_json("POST", url_token(compte), formulaire={
        "code": q["code"][0], "client_id": compte["oauth"]["client_id"], "client_secret": sec.get("client_secret", ""),
        "redirect_uri": REDIRECTION_LOCALE, "grant_type": "authorization_code", "code_verifier": a["verifier"]})
    if st != 200 or not v.get("refresh_token"):
        raise ErreurFournisseur("jeton_refuse", st)
    EN_ATTENTE.pop(compte["id"], None)
    ecrire_secret(compte, {**sec, "refresh_token": v["refresh_token"]})


def microsoft_debut(compte):
    st, v = https_json("POST", f"https://login.microsoftonline.com/{compte['oauth']['tenant']}/oauth2/v2.0/devicecode",
                       formulaire={"client_id": compte["oauth"]["client_id"], "scope": portee_graph(compte)})
    if st != 200 or not v.get("device_code"):
        raise ErreurFournisseur("code_appareil_refuse", st)
    EN_ATTENTE[compte["id"]] = {"device_code": v["device_code"], "intervalle": max(5, int(v.get("interval", 5))),
                                "fin": time.time() + min(900, int(v.get("expires_in", 900)))}
    threading.Thread(target=microsoft_attendre, args=(compte["id"],), daemon=True).start()
    return {"code_utilisateur": str(v.get("user_code", ""))[:32],
            "adresse_verification": str(v.get("verification_uri", "https://microsoft.com/devicelogin"))[:200]}


def microsoft_attendre(cid):
    a = EN_ATTENTE.get(cid)
    while a and time.time() < a["fin"]:
        time.sleep(a["intervalle"])
        compte = comptes().get(cid)
        if not compte:
            return
        try:
            st, v = https_json("POST", url_token(compte), formulaire={
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code", "client_id": compte["oauth"]["client_id"],
                "device_code": a["device_code"]})
        except ErreurFournisseur:
            continue
        if st == 200 and v.get("refresh_token"):
            ecrire_secret(compte, {"refresh_token": v["refresh_token"]})
            maj_compte(cid, etat="actif")
            EN_ATTENTE.pop(cid, None)
            demarrer_compte(cid)
            return
        err = v.get("error", "")
        if err == "slow_down":
            a["intervalle"] += 5
        elif err != "authorization_pending":
            maj_compte(cid, etat="erreur:" + re.sub(r"[^a-z_]", "", str(err))[:32])
            EN_ATTENTE.pop(cid, None)
            return
    if EN_ATTENTE.pop(cid, None):
        maj_compte(cid, etat="erreur:autorisation_expiree")


def portee_graph(compte):
    return SCOPE_GRAPH_ENVOI if (compte.get("oauth") or {}).get("envoi") else SCOPE_GRAPH


JETONS = {}                 # compte -> (jeton d'accès, fin) : mémoire seulement, vidé à la révocation (audit COU-23)


def jeton_acces(compte, cache=JETONS):
    """Jeton d'accès frais (mis en cache en mémoire seulement, jamais écrit)."""
    j = cache.get(compte["id"])
    if j and j[1] > time.time() + 60:
        return j[0]
    sec = lire_secret(compte)
    form = {"grant_type": "refresh_token", "client_id": compte["oauth"]["client_id"], "refresh_token": sec.get("refresh_token", "")}
    if compte["type"] == "gmail":
        form["client_secret"] = sec.get("client_secret", "")
    else:
        form["scope"] = portee_graph(compte)
    st, v = https_json("POST", url_token(compte), formulaire=form)
    if st != 200 or not v.get("access_token"):
        raise ErreurFournisseur("jeton_refuse", st)
    if v.get("refresh_token") and v["refresh_token"] != sec.get("refresh_token"):   # Microsoft fait tourner le jeton
        ecrire_secret(compte, {**sec, "refresh_token": v["refresh_token"]})
    if isinstance(v.get("scope"), str) and v["scope"][:1000] != compte.get("portees"):   # portées accordées (pas un secret)
        maj_compte(compte["id"], portees=v["scope"][:1000])
    cache[compte["id"]] = (v["access_token"], time.time() + int(v.get("expires_in", 3000)))
    return v["access_token"]


def revoquer_chez_fournisseur(compte):
    """Google : révocation du jeton chez Google. Microsoft : pas de révocation d'un seul jeton par l'API
    (il faut retirer le consentement sur la page du compte, indiquée à l'utilisateur). IMAP : rien à révoquer
    (le mot de passe d'application se supprime chez le fournisseur)."""
    if compte["type"] != "gmail":
        return "local"
    try:
        sec = lire_secret(compte)
        if sec.get("refresh_token"):
            st, _v = https("POST", "https://oauth2.googleapis.com/revoke",
                           urllib.parse.urlencode({"token": sec["refresh_token"]}).encode(),
                           {"Content-Type": "application/x-www-form-urlencoded"})
            return "revoque" if st == 200 else "local"
    except (ErreurFournisseur, ValueError, KeyError):
        pass
    return "local"

# ------------------------------------------------------------------ comptes
def comptes():
    c = lire_json("comptes.json", {}).get("comptes", {})
    return c if isinstance(c, dict) else {}


def sauver_comptes(c):
    ecrire_json("comptes.json", {"version": 1, "comptes": c})


def maj_compte(cid, **champs):
    with VERROU:
        c = comptes()
        if cid in c:
            c[cid].update(champs)
            sauver_comptes(c)


def lire_secret(compte):
    c = comptes().get(compte["id"], {})
    if not c.get("secret"):
        return {}
    return coffre().dechiffrer(c["secret"], compte["id"])


def ecrire_secret(compte, valeur):
    maj_compte(compte["id"], secret=coffre().chiffrer(valeur, compte["id"]))


def serveurs_confiance(type_):
    """Identifiants authserv-id dont on croit l'en-tête Authentication-Results. Gmail et Microsoft : fixes.
    IMAP : réglage COURRIER_AUTHSERV (ex. « mx.orange.fr,mx.free.fr »), vide par défaut = aucune protection
    « vraie marque » mais aucune confiance aveugle non plus."""
    if type_ != "imap":
        return SERVEURS_CONFIANCE[type_]
    v = os.environ.get("IANPF_COURRIER_AUTHSERV") or conf_box().get("COURRIER_AUTHSERV", "")
    return [x.strip().lower() for x in v.split(",") if re.fullmatch(r"[a-z0-9.-]{3,253}", x.strip().lower())][:10]


def nouveau_compte(type_, adresse, **champs):
    with VERROU:
        c = comptes()
        if len(c) >= COMPTES_MAX:
            raise ErreurFournisseur("trop_de_comptes")
        cid = "c-" + secrets.token_hex(6)
        c[cid] = {"id": cid, "type": type_, "adresse": adresse, "cree": time.time(),
                  "observation_jusqu": time.time() + OBSERVATION_JOURS * 86400, "etat": "attente_autorisation",
                  "curseur": {}, "serveurs_confiance": serveurs_confiance(type_), **champs}
        sauver_comptes(c)
        return c[cid]


def reglages():
    r = lire_json("reglages.json", {})
    return {"observation": r.get("observation", "auto"), "seuil_arnaque": float(r.get("seuil_arnaque", R.SEUIL_ARNAQUE)),
            "seuil_suspect": float(r.get("seuil_suspect", R.SEUIL_SUSPECT)), "resume_courriel": r.get("resume_courriel", ""),
            "ocr": r.get("ocr", "oui")}


def en_observation(compte):
    o = reglages()["observation"]
    return o == "oui" or (o == "auto" and time.time() < compte.get("observation_jusqu", 0))


def nom_dossier_langue(lang):
    """Nom du dossier dans une langue (« IA-N - Scams », « IA-N - Arnaques »…) ; repli sûr si absent ou invalide."""
    lang = lang if re.fullmatch(r"[a-z]{2}", str(lang or "")) else "fr"
    v = textes(lang).get("co.dossier_nom", "")
    return v if isinstance(v, str) and RE_NOM_DOSSIER.fullmatch(v) and v.strip() == v else NOM_DOSSIER_DEFAUT


def nom_nouveau_dossier(compte):
    """Langue transmise par l'interface à l'ajout de la boîte, sinon LANGUE de ianpf.conf."""
    return nom_dossier_langue(compte.get("langue") or conf_box().get("LANGUE", "fr"))


def retenir_dossier(compte, nom):
    """Mémorise le nom retenu pour ce compte : il ne changera plus, même si la langue de l'interface change."""
    if compte.get("dossier_nom") != nom:
        compte["dossier_nom"] = nom
        maj_compte(compte["id"], dossier_nom=nom)


def imap_utf7(s):
    """Nom de boîte IMAP en UTF-7 modifié (RFC 3501 § 5.1.3) : « Csalások » -> « Csal&AOE-sok »."""
    out, tampon = [], []

    def vider():
        if tampon:
            b = "".join(tampon).encode("utf-16-be")
            out.append("&" + base64.b64encode(b).decode().rstrip("=").replace("/", ",") + "-")
            tampon.clear()
    for ch in s:
        if 0x20 <= ord(ch) <= 0x7e:
            vider()
            out.append("&-" if ch == "&" else ch)
        else:
            tampon.append(ch)
    vider()
    return "".join(out)

# ------------------------------------------------------------------ apprentissage (liste blanche par empreintes)
def apprentissage():
    a = lire_json("apprentissage.json", {})
    if not a.get("sel"):
        a = {"sel": secrets.token_hex(16), "liste_blanche": {}}
        ecrire_json("apprentissage.json", a)
    return a


def ajouter_liste_blanche(empreinte_, type_):
    with VERROU:
        a = apprentissage()
        a["liste_blanche"][empreinte_] = {"t": time.time(), "type": type_}
        ecrire_json("apprentissage.json", a)

# ------------------------------------------------------------------ analyse locale (ClamAV, Rspamd, règles)
def clamav(brut):
    """Protocole INSTREAM de clamd sur sa socket Unix locale ; None si ClamAV est absent."""
    if not hasattr(socket, "AF_UNIX"):
        return None
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(60)
        s.connect(CLAMD)
        s.sendall(b"zINSTREAM\0")
        for i in range(0, len(brut), 65536):
            m = brut[i:i + 65536]
            s.sendall(struct.pack(">I", len(m)) + m)
        s.sendall(struct.pack(">I", 0))
        rep = b""
        while not rep.endswith(b"\0"):
            b = s.recv(4096)
            if not b:
                break
            rep += b
        s.close()
    except OSError:
        return None
    t = rep.rstrip(b"\0").decode("utf-8", "replace").strip()
    return lire_reponse_clamd(t)


# audit COU-8 : signatures « heuristiques » de clamd qui veulent dire « je n'ai PAS pu tout lire » (fichier, archive ou
# analyse au-delà des limites : AlertExceedsMax ; archive ou document chiffré : AlertEncrypted*) -> non analysé, pas virus
RE_CLAM_LIMITE = re.compile(r"^Heuristics\.(Limits\.Exceeded|Encrypted)", re.I)


def lire_reponse_clamd(t):
    """Réponse INSTREAM -> {"virus", "nom", "limite"}. « stream: OK » seul est propre ; « … ERROR » (dont « INSTREAM size
    limit exceeded ») ou toute réponse inattendue = NON analysé (avant : compté propre, audit COU-8)."""
    t = str(t).strip()
    if t.endswith("FOUND"):
        nom = t.rsplit(":", 1)[-1].replace("FOUND", "").strip()[:80]
        if RE_CLAM_LIMITE.match(nom):
            return {"virus": False, "nom": nom, "limite": True}
        return {"virus": True, "nom": nom, "limite": False}
    if re.fullmatch(r"(stream: )?OK", t):
        return {"virus": False, "nom": "", "limite": False}
    return {"virus": False, "nom": "", "limite": True}


def antivirus_attendu():
    """ClamAV est installé avec le pare-feu : s'il ne répond pas, c'est une panne, pas un choix (audit COU-12)."""
    v = os.environ.get("IANPF_COURRIER_ANTIVIRUS", "auto")
    return v == "oui" or (v == "auto" and os.path.exists("/usr/sbin/clamd"))


# audit COU-12 : santé de l'antivirus et de Rspamd, visible dans l'état (page Courrier) et notée au journal du service
# à chaque changement (jamais une ligne par message)
SANTE = {"antivirus": "", "rspamd": "", "depuis": {}}


def noter_sante(service, etat):
    with VERROU:
        if SANTE.get(service) != etat:
            ancien = SANTE.get(service)
            SANTE[service] = etat
            SANTE["depuis"][service] = time.time()
            if ancien or etat != "ok":
                journal(f"courrier : {service} -> {etat}")


def _local(methode, url, corps, entetes, delai=60):
    s = urllib.parse.urlsplit(url)
    if s.hostname not in ("127.0.0.1", "::1", "localhost"):
        raise ErreurFournisseur("rspamd_non_local")
    req = urllib.request.Request(url, data=corps, method=methode, headers=entetes)
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=delai) as r:
        return r.read(2_000_000)


def rspamd(brut):
    try:
        c = _local("POST", RSPAMD + "/checkv2", brut, {"Settings": json.dumps(RSPAMD_SANS_RESEAU), "IP": "127.0.0.1",
                                                        "Content-Type": "message/rfc822"})
        v = json.loads(c.decode("utf-8"))
        return {"score": float(v.get("score", 0)), "action": str(v.get("action", ""))[:32],
                "symboles": sorted(list(v.get("symbols", {}))[:40])}
    except (OSError, ValueError, urllib.error.URLError, ErreurFournisseur):
        return None


# Rspamd 3.8 (universe) ET 4.x (dépôt de l'éditeur, DUR-6) : refus du contrôleur rendus LISIBLES, sans le mot de passe.
#   401 / 403 : mot de passe refusé. Depuis la 4.1.4, une empreinte mal formée dans worker-controller.inc refuse TOUT
#               (à reposer par install.sh, forme contrôlée avant écriture).
#   429       : depuis la 4.1.5, 10 échecs en 60 s par source = mise en attente ; on n'insiste pas (APPRENTISSAGE_PAUSE_S).
APPRENTISSAGE_PAUSE_S = 120
_APPRENTISSAGE = {"pause_jusqu_a": 0.0, "dernier_refus": ""}


def _refus_apprentissage(code):
    motif = {401: "mot_de_passe_refuse", 403: "mot_de_passe_refuse", 429: "trop_de_refus"}.get(code, f"http_{code}")
    if code in (401, 403, 429):
        _APPRENTISSAGE["pause_jusqu_a"] = time.time() + APPRENTISSAGE_PAUSE_S
    if _APPRENTISSAGE["dernier_refus"] != motif:       # une ligne par changement d'état, jamais le mot de passe
        _APPRENTISSAGE["dernier_refus"] = motif
        journal("apprentissage Rspamd refusé :", motif,
                "(empreinte du contrôleur à reposer par install.sh)" if code in (401, 403) else "")
    return False


def rspamd_apprendre(brut, spam):
    if time.time() < _APPRENTISSAGE["pause_jusqu_a"]:
        return False
    try:
        mdp = os.environ.get("IANPF_RSPAMD_MDP", "")
        if not mdp and os.environ.get("CREDENTIALS_DIRECTORY"):
            try:
                mdp = open(os.path.join(os.environ["CREDENTIALS_DIRECTORY"], "rspamd-controleur"), encoding="utf-8").read().strip()
            except OSError:
                mdp = ""
        h = {"Content-Type": "message/rfc822"}
        if mdp:
            h["Password"] = mdp
        _local("POST", RSPAMD_CTRL + ("/learnspam" if spam else "/learnham"), brut, h)
        _APPRENTISSAGE["dernier_refus"] = ""
        return True
    except urllib.error.HTTPError as e:      # avant URLError (sous-classe) : code du contrôleur
        return _refus_apprentissage(e.code)
    except (OSError, urllib.error.URLError, ErreurFournisseur):
        return False


_MARQUES = {"t": 0, "v": None}
_MENACES = {"t": 0, "v": set()}


def contexte(compte):
    now = time.time()
    if _MARQUES["v"] is None or now - _MARQUES["t"] > 300:
        _MARQUES.update(t=now, v=R.charger_marques(MARQUES, MARQUES_LOCAL))
    if now - _MENACES["t"] > 3600:
        _MENACES.update(t=now, v=R.charger_domaines_menaces(LISTES_MENACES))
    rg, a = reglages(), apprentissage()
    return {"marques": _MARQUES["v"], "menaces": _MENACES["v"], "liste_blanche": set(a["liste_blanche"]),
            # mêmes serveurs de confiance que le défi (audit H2) : ceux du compte + ceux connus pour son serveur IMAP
            "sel": a["sel"], "serveurs_confiance": DEFI.confiance(compte),
            "ocr": R.ocr_tesseract if rg["ocr"] == "oui" else None,
            "seuil_arnaque": rg["seuil_arnaque"], "seuil_suspect": rg["seuil_suspect"]}


def noter_antivirus(ok, attendu):
    """ANTIVIRUS INACTIF (10/12/2026) : courriers NON analysés par l'antivirus (choisi mais muet), comptés depuis le
    début de la panne dans antivirus.json (lu par ianpf_antivirus_garde pour l'alerte) ; remis à zéro dès qu'il répond.
    Un compteur, jamais d'adresse ni d'objet."""
    if not attendu:
        return
    try:
        with VERROU:
            a = lire_json("antivirus.json", {})
            if ok:
                if a.get("non_analyses"):
                    ecrire_json("antivirus.json", {"non_analyses": 0, "depuis": 0, "t": time.time()})
                return
            if not a.get("depuis"):
                a = {"non_analyses": 0, "depuis": time.time()}
            a["non_analyses"] = int(a.get("non_analyses", 0)) + 1
            a["t"] = time.time()
            ecrire_json("antivirus.json", a)
    except (OSError, ValueError, TypeError):
        pass


def analyser(brut, compte):
    debut, cpu = time.monotonic(), time.process_time()
    with ANALYSE:
        ctx = contexte(compte)
        ctx["clamav"] = clamav(brut)
        ctx["rspamd"] = rspamd(brut)
        ctx["antivirus_attendu"] = antivirus_attendu()
        noter_sante("antivirus", "ok" if ctx["clamav"] is not None else ("indisponible" if ctx["antivirus_attendu"] else "absent"))
        noter_sante("rspamd", "ok" if ctx["rspamd"] is not None else "indisponible")
        noter_antivirus(ctx["clamav"] is not None, ctx["antivirus_attendu"])
        v = R.analyser(brut, ctx)
    v["ms"] = int((time.monotonic() - debut) * 1000)
    v["cpu_ms"] = int((time.process_time() - cpu) * 1000)
    v["rspamd_score"] = (ctx["rspamd"] or {}).get("score")
    return v

# ------------------------------------------------------------------ boîtes : IMAP
def ctx_tls_imap(compte):
    c = _ctx_tls()
    ca = os.environ.get("IANPF_COURRIER_CA_BANC", "")
    if ca and banc():
        c.load_verify_locations(ca)   # banc seulement : autorité du serveur IMAP de test (en plus des autorités du système)
    return c


class BoiteImap:
    def __init__(self, compte):
        self.compte = compte
        self.M = None

    def connecter(self):
        i = self.compte["imap"]
        ctx = ctx_tls_imap(self.compte)
        if i.get("tls", "ssl") == "ssl":
            M = imaplib.IMAP4_SSL(i["hote"], int(i["port"]), ssl_context=ctx, timeout=60)
        else:
            M = imaplib.IMAP4(i["hote"], int(i["port"]), timeout=60)
            M.starttls(ssl_context=ctx)        # jamais d'identifiants en clair
        # audit COU-17 : un serveur hostile ne peut plus envoyer un littéral sans borne (mémoire du service épuisée,
        # redémarrages en boucle pour toutes les boîtes) : au-delà de la taille permise, la connexion est coupée
        lire_orig = M.read

        def lire_borne(taille, _lire=lire_orig):
            if taille > TAILLE_MESSAGE_MAX + 1024 * 1024:
                raise imaplib.IMAP4.abort("litteral_trop_grand")
            return _lire(taille)
        M.read = lire_borne
        sec = lire_secret(self.compte)
        M.login(i["identifiant"], sec.get("mot_de_passe", ""))
        # capacités relues APRÈS l'authentification : avant, le serveur n'annonce souvent ni MOVE ni UIDPLUS
        # (Dovecot, Gmail…) ; imaplib gardait celles de l'accueil -> « déplacer » devenait COPY + \Deleted sans
        # EXPUNGE, et le message restait aussi en boîte de réception (essai M14 du banc)
        try:
            typ, d = M.capability()
            if typ == "OK" and d and d[-1]:
                M.capabilities = tuple(d[-1].decode("ascii", "replace").upper().split())
        except imaplib.IMAP4.error:
            pass
        self.M = M
        self.dossier = self.creer_dossier()

    def fermer(self):
        try:
            self.M.logout()
        except Exception:
            pass
        self.M = None

    def existe(self, nom):
        typ, d = self.M.list('""', nom)
        return typ == "OK" and bool(d) and d != [None]

    def creer_dossier(self):
        """Dossier déjà retenu pour ce compte, sinon l'ancien « IA-N : arnaques » s'il existe, sinon celui de
        la langue (créé). Jamais de renommage."""
        retenu = self.compte.get("dossier_nom")
        for n in ([retenu] if retenu else [NOM_DOSSIER, nom_nouveau_dossier(self.compte)]):
            nom = '"' + imap_utf7(n) + '"'
            if self.existe(nom):
                retenir_dossier(self.compte, n)
                return nom
        n = retenu or nom_nouveau_dossier(self.compte)
        nom = '"' + imap_utf7(n) + '"'
        self.M.create(nom)
        self.M.subscribe(nom)
        retenir_dossier(self.compte, n)
        return nom

    def selectionner(self, dossier="INBOX"):
        typ, d = self.M.select(dossier)
        if typ != "OK":
            raise ErreurFournisseur("dossier")
        uv = self.M.response("UIDVALIDITY")[1]
        return int(uv[0]) if uv and uv[0] else 0

    def nouveaux(self):
        """Générateur : (réf, brut) un message à la fois ; le curseur n'avance qu'APRÈS le traitement du message
        (audit COU-1 : un message qui fait tomber l'analyse ne fait plus sauter le reste du lot). Recherche à partir
        du curseur seulement (audit COU-17 : plus de « UID SEARCH ALL » à chaque relève)."""
        cur = self.compte.get("curseur", {})
        uv = self.selectionner("INBOX")
        if cur.get("uidvalidity") != uv or "dernier" not in cur:
            typ, d = self.M.uid("SEARCH", None, "UID *")                 # plus grand UID seulement
            uids = [int(x) for x in (d[0] or b"").split()] if typ == "OK" and d else []
            cur = {"uidvalidity": uv, "dernier": max(uids) if uids else 0}   # premier passage : seulement les suivants
            maj_compte(self.compte["id"], curseur=cur)
            self.compte["curseur"] = cur
            return
        typ, d = self.M.uid("SEARCH", None, f"UID {int(cur['dernier']) + 1}:*")
        uids = sorted(u for u in (int(x) for x in ((d[0] or b"").split() if typ == "OK" and d else [])) if u > cur["dernier"])
        for uid in uids[:LOT_MAX]:
            if self.selectionner("INBOX") != uv:            # le traitement précédent a pu changer de dossier
                return
            typ, d = self.M.uid("FETCH", str(uid), "(RFC822.SIZE)")
            t = re.search(rb"RFC822\.SIZE (\d+)", d[0]) if typ == "OK" and d and isinstance(d[0], bytes) else None
            taille = int(t.group(1)) if t else 0
            if not t:
                brut = DISPARU
            elif taille > TAILLE_MESSAGE_MAX:
                brut = TROP_GROS
            else:
                typ, d = self.M.uid("FETCH", str(uid), "(BODY.PEEK[])")   # PEEK : le message reste « non lu »
                brut = next((x[1] for x in d if isinstance(x, tuple)), None) if typ == "OK" else None
                brut = brut if brut is not None else DISPARU
            yield ({"dossier": "INBOX", "uidvalidity": uv, "uid": uid}, brut)
            cur["dernier"] = uid
            maj_compte(self.compte["id"], curseur=cur)
            self.compte["curseur"] = cur
        retard(self.compte["id"], max(0, len(uids) - LOT_MAX))

    def recuperer(self, ref):
        self.selectionner(ref["dossier"] if ref["dossier"] == "INBOX" else self.dossier)
        typ, d = self.M.uid("FETCH", str(ref["uid"]), "(BODY.PEEK[])")
        return next((x[1] for x in d if isinstance(x, tuple)), None) if typ == "OK" else None

    def deplacer(self, ref, vers_arnaques):
        src = "INBOX" if ref["dossier"] == "INBOX" else self.dossier
        dst = self.dossier if vers_arnaques else "INBOX"
        self.selectionner(src)
        caps = self.M.capabilities
        if "MOVE" in caps:
            typ, d = self.M.uid("MOVE", str(ref["uid"]), dst)
        else:
            typ, d = self.M.uid("COPY", str(ref["uid"]), dst)
            if typ == "OK":
                self.M.uid("STORE", str(ref["uid"]), "+FLAGS.SILENT", r"(\Deleted)")
                if "UIDPLUS" in caps:
                    self.M.uid("EXPUNGE", str(ref["uid"]))
        if typ != "OK":
            raise ErreurFournisseur("deplacement")
        nouveau = 0
        for code in ("COPYUID",):
            r = self.M.response(code)[1]
            if r and r[0]:
                try:
                    nouveau = int(r[0].split()[-1])
                except (ValueError, IndexError):
                    nouveau = 0
        m = re.search(rb"COPYUID \d+ \d+ (\d+)", b" ".join(x if isinstance(x, bytes) else b"" for x in (d or [])))
        if m:
            nouveau = int(m.group(1))
        return {"dossier": "ARNAQUES" if vers_arnaques else "INBOX", "uidvalidity": ref.get("uidvalidity"), "uid": nouveau}

    def attendre(self, arret):
        """IMAP IDLE (RFC 2177) si le serveur le permet, sinon sondage chaque minute."""
        self.selectionner("INBOX")
        # message arrivé PENDANT l'analyse des précédents : le serveur l'a annoncé hors IDLE, l'attente ne le
        # verrait jamais (essai M6 du banc : 1 message sur 11 analysé 4 min plus tard). Vérifié avant d'attendre.
        dernier = int(self.compte.get("curseur", {}).get("dernier", 0) or 0)
        if dernier:
            typ, d = self.M.uid("SEARCH", None, f"UID {dernier + 1}:*")
            if typ == "OK" and any(int(x) > dernier for x in (d[0] or b"").split()):
                return
        if "IDLE" not in self.M.capabilities:
            arret.wait(SONDAGE_S); return
        if hasattr(self.M, "idle"):       # Python >= 3.14
            with self.M.idle(duration=IDLE_S) as attente:
                for typ, _d in attente:
                    if typ == "EXISTS" or arret.is_set():
                        break
            return
        tag = self.M._new_tag()
        self.M.send(tag + b" IDLE\r\n")
        if not self.M.readline().startswith(b"+"):
            arret.wait(SONDAGE_S); return
        fin = time.monotonic() + IDLE_S
        sock = self.M.sock
        while time.monotonic() < fin and not arret.is_set():
            pret = getattr(sock, "pending", lambda: 0)() or select.select([sock], [], [], min(30, fin - time.monotonic()))[0]
            if not pret:
                continue
            l = self.M.readline()
            if not l:
                raise ErreurFournisseur("coupe")
            if b"EXISTS" in l:
                break
        self.M.send(b"DONE\r\n")
        for _i in range(50):
            l = self.M.readline()
            if not l or l.startswith(tag):
                break

# ------------------------------------------------------------------ boîtes : Gmail (API, libellé)
class BoiteGmail:
    BASE = "https://gmail.googleapis.com/gmail/v1/users/me"

    def __init__(self, compte):
        self.compte = compte

    def api(self, methode, chemin_, donnees=None):
        st, v = https_json(methode, self.BASE + chemin_, donnees, jeton=jeton_acces(self.compte))
        if st == 401:
            raise ErreurFournisseur("jeton_refuse", st)
        if st >= 400:
            raise ErreurFournisseur("api", st)
        return v

    def connecter(self):
        if not self.compte.get("adresse_verifiee"):
            # audit COU-23 : le compte autorisé chez Google doit être l'adresse saisie (login_hint n'est qu'une suggestion)
            vue = str(self.api("GET", "/profile").get("emailAddress", "")).strip().lower()
            if vue != str(self.compte.get("adresse", "")).strip().lower():
                maj_compte(self.compte["id"], etat="erreur:compte_different")
                raise ErreurFournisseur("compte_different")
            maj_compte(self.compte["id"], adresse_verifiee=True)
            self.compte["adresse_verifiee"] = True
        lab = self.api("GET", "/labels").get("labels", [])
        retenu = self.compte.get("dossier_nom")
        trouve = None
        for n in ([retenu] if retenu else [NOM_DOSSIER, nom_nouveau_dossier(self.compte)]):
            trouve = next((l for l in lab if l.get("name") == n), None)
            if trouve:
                retenir_dossier(self.compte, n)
                break
        if not trouve:
            n = retenu or nom_nouveau_dossier(self.compte)
            trouve = self.api("POST", "/labels", {"name": n, "labelListVisibility": "labelShow",
                                                   "messageListVisibility": "show"})
            retenir_dossier(self.compte, n)
        self.libelle = trouve["id"]

    def fermer(self):
        pass

    def nouveaux(self):
        cur = self.compte.get("curseur", {})
        if not cur.get("historyId"):
            cur = {"historyId": self.api("GET", "/profile").get("historyId")}
            maj_compte(self.compte["id"], curseur=cur); self.compte["curseur"] = cur
            yield from vider_file(self)
            return
        # audit COU-7 : tout ce qui est listé entre dans la FILE (disque) AVANT d'avancer le curseur ; plus de 10 pages
        # d'historique : la page suivante est gardée dans le curseur (avant : historyId COURANT -> messages sautés)
        ids, page, dernier = [], cur.get("page", ""), cur["historyId"]
        for _p in range(10):
            q = {"startHistoryId": cur["historyId"], "historyTypes": "messageAdded", "labelId": "INBOX"}
            if page:
                q["pageToken"] = page
            try:
                v = self.api("GET", "/history?" + urllib.parse.urlencode(q))
            except ErreurFournisseur as e:
                if e.statut == 400 and page:     # jeton de page périmé : on reprend depuis historyId
                    page = ""
                    continue
                if e.statut == 404:      # historique trop ancien : on repart d'aujourd'hui (la file est gardée)
                    maj_compte(self.compte["id"], curseur={}); self.compte["curseur"] = {}
                    yield from vider_file(self)
                    return
                raise
            for h in v.get("history", []):
                for a in h.get("messagesAdded", []):
                    m = a.get("message", {})
                    if "INBOX" in m.get("labelIds", []) and m.get("id") not in ids:
                        ids.append(m["id"])
            dernier = v.get("historyId", dernier)
            page = v.get("nextPageToken", "")
            if not page:
                break
        ajouter_file(self.compte["id"], ids)
        cur = {"historyId": cur["historyId"], "page": page} if page else {"historyId": dernier}
        maj_compte(self.compte["id"], curseur=cur); self.compte["curseur"] = cur
        yield from vider_file(self)

    def recuperer(self, ref):
        if not re.fullmatch(r"[A-Za-z0-9]{1,64}", str(ref.get("id", ""))):
            return None
        try:
            v = self.api("GET", f"/messages/{ref['id']}?format=raw")
        except ErreurFournisseur as e:      # audit COU-6 : trop gros / disparu / autre, distingués
            return TROP_GROS if e.code == "trop_grand" else DISPARU if e.statut == 404 else INDISPONIBLE
        raw = v.get("raw", "")
        return base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)) if raw else INDISPONIBLE

    def deplacer(self, ref, vers_arnaques):
        corps = {"addLabelIds": [self.libelle], "removeLabelIds": ["INBOX"]} if vers_arnaques else \
                {"addLabelIds": ["INBOX"], "removeLabelIds": [self.libelle]}
        self.api("POST", f"/messages/{ref['id']}/modify", corps)
        return dict(ref)

    def attendre(self, arret):
        arret.wait(SONDAGE_S)

# ------------------------------------------------------------------ boîtes : Microsoft Graph (dossier)
class BoiteGraph:
    BASE = "https://graph.microsoft.com/v1.0/me"

    def __init__(self, compte):
        self.compte = compte

    def api(self, methode, url, donnees=None, brut=False):
        url = url if url.startswith("https://") else self.BASE + url
        if brut:
            st, c = https(methode, url, None, {"Authorization": "Bearer " + jeton_acces(self.compte)})
            if st >= 400:
                raise ErreurFournisseur("api", st)
            return c
        st, v = https_json(methode, url, donnees, jeton=jeton_acces(self.compte),
                           entetes={"Prefer": "odata.maxpagesize=100"})
        if st >= 400:
            raise ErreurFournisseur("api", st)
        return v

    def connecter(self):
        retenu = self.compte.get("dossier_nom")
        self.dossier = None
        for n in ([retenu] if retenu else [NOM_DOSSIER, nom_nouveau_dossier(self.compte)]):
            f = urllib.parse.quote(f"displayName eq '{n}'")
            v = self.api("GET", f"/mailFolders?$filter={f}").get("value", [])
            if v:
                self.dossier = v[0]["id"]
                retenir_dossier(self.compte, n)
                break
        if not self.dossier:
            n = retenu or nom_nouveau_dossier(self.compte)
            self.dossier = self.api("POST", "/mailFolders", {"displayName": n})["id"]
            retenir_dossier(self.compte, n)

    def fermer(self):
        pass

    def nouveaux(self):
        cur = self.compte.get("curseur", {})
        lien = cur.get("delta")
        premier = not lien
        if premier:
            depuis = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            lien = self.BASE + "/mailFolders/inbox/messages/delta?" + urllib.parse.urlencode(
                {"$select": "id", "$filter": f"receivedDateTime ge {depuis}"})
        ids = []
        for _p in range(50):
            v = self.api("GET", lien)
            for m in v.get("value", []):
                if "@removed" not in m and m.get("id"):
                    ids.append(m["id"])
            if v.get("@odata.nextLink"):
                lien = v["@odata.nextLink"]
            else:
                lien = v.get("@odata.deltaLink", lien)
                break
        # audit COU-7 : la file (disque) reçoit tout ce qui est listé AVANT que le lien delta soit enregistré
        if not premier:
            ajouter_file(self.compte["id"], ids)
        maj_compte(self.compte["id"], curseur={"delta": lien}); self.compte["curseur"] = {"delta": lien}
        yield from vider_file(self)

    def recuperer(self, ref):
        if not re.fullmatch(r"[A-Za-z0-9=_-]{1,512}", str(ref.get("id", ""))):
            return None
        try:
            return self.api("GET", f"/messages/{ref['id']}/$value", brut=True)
        except ErreurFournisseur as e:      # audit COU-6 : trop gros / disparu / autre, distingués
            return TROP_GROS if e.code == "trop_grand" else DISPARU if e.statut == 404 else INDISPONIBLE

    def deplacer(self, ref, vers_arnaques):
        v = self.api("POST", f"/messages/{ref['id']}/move", {"destinationId": self.dossier if vers_arnaques else "inbox"})
        return {"id": v.get("id", ref["id"])}

    def attendre(self, arret):
        arret.wait(SONDAGE_S)


def boite(compte):
    return {"imap": BoiteImap, "gmail": BoiteGmail, "microsoft": BoiteGraph}[compte["type"]](compte)

# ------------------------------------------------------------------ file des messages en retard (audit COU-7)
def _nom_file(cid):
    return "file-" + cid + ".json" if RE_COMPTE.fullmatch(cid) else "file-invalide.json"


def lire_file(cid):
    f = lire_json(_nom_file(cid), {}).get("ids", [])
    return [str(x) for x in f if isinstance(x, str) and re.fullmatch(r"[A-Za-z0-9=_-]{1,512}", x)]


def ajouter_file(cid, ids):
    with VERROU:
        f = lire_file(cid)
        vus = set(f)
        for i in ids:
            if i not in vus:
                vus.add(i)
                f.append(i)
        if len(f) > FILE_MAX:
            journal(f"courrier {cid} : ALERTE retard_critique, {len(f) - FILE_MAX} identifiant(s) au-delà de la file")
            maj_compte(cid, retard=len(f), erreur="retard_critique")
            f = f[:FILE_MAX]        # les plus ANCIENS restent prioritaires
        ecrire_json(_nom_file(cid), {"ids": f})


def retirer_file(cid, i):
    with VERROU:
        f = lire_file(cid)
        if i in f:
            f.remove(i)
            ecrire_json(_nom_file(cid), {"ids": f})


def retard(cid, n):
    """Messages qui attendent la relève suivante ; alerte (journal + état affiché) si le retard grandit."""
    c = comptes().get(cid, {})
    if n >= RETARD_ALERTE and c.get("retard", 0) < RETARD_ALERTE:
        journal(f"courrier {cid} : ALERTE retard de {n} message(s) à analyser")
    if c.get("retard", 0) != n:
        maj_compte(cid, retard=n)


def vider_file(b):
    """Générateur : au plus LOT_MAX messages de la file ; chacun n'en sort qu'APRÈS son traitement."""
    cid = b.compte["id"]
    for i in lire_file(cid)[:LOT_MAX]:
        yield ({"id": i}, b.recuperer({"id": i}))
        retirer_file(cid, i)
    retard(cid, len(lire_file(cid)))

# ------------------------------------------------------------------ traitement d'un message
def jour(t=None):
    return time.strftime("%Y-%m-%d", time.localtime(t or time.time()))


def compter(v, action):
    with VERROU:
        c = lire_json("compteurs.json", {})
        j = c.setdefault(jour(), {"analyses": 0, "deplaces": 0, "signales": 0, "categories": {}, "ms_total": 0,
                                  "cpu_ms_total": 0, "ms_max": 0})
        j["analyses"] += 1
        j["deplaces"] += action == "deplace"
        j["signales"] += action == "signale"
        j["en_attente"] = j.get("en_attente", 0) + (action == "attente")
        j["categories"][v["categorie"]] = j["categories"].get(v["categorie"], 0) + 1
        j["ms_total"] += v.get("ms", 0)
        j["cpu_ms_total"] += v.get("cpu_ms", 0)
        j["ms_max"] = max(j["ms_max"], v.get("ms", 0))
        ecrire_json("compteurs.json", c)


def evenement(compte, ref, categorie, raisons, action):
    """Ligne du journal (sans contenu) pour un message NON analysé ou illisible : visible sur la page Courrier."""
    ajouter_ligne("journal.jsonl", {
        "id": secrets.token_hex(8), "t": time.strftime("%Y-%m-%dT%H:%M:%S"), "ts": time.time(), "compte": compte["id"],
        "score": 0.0, "categorie": categorie, "raisons": raisons[:20], "domaine": "?", "domaine_empreinte": "",
        "expediteur_empreinte": "", "domaine_public": False, "action": action, "observation": en_observation(compte),
        "ms": 0, "ocr": {}, "ref": ref})
    journal(f"courrier {compte['id']} : {categorie} ({','.join(raisons)}) -> {action}")


def traiter_sur(b, compte, ref, brut):
    """audit COU-1 : TOUTE erreur pendant le traitement d'un message (en-tête mal formé, MIME pathologique…) met ce
    message en quarantaine « illisible » (dossier des arnaques ; simple signalement en observation), écrit un
    évènement, et la surveillance passe au message suivant. Jamais d'arrêt du fil de la boîte."""
    try:
        traiter(b, compte, ref, brut)
    except Exception as e:
        code = type(e).__name__[:40]
        action = "signale"
        if not en_observation(compte):
            try:
                ref = b.deplacer(ref, True)
                action = "deplace"
            except Exception:
                action = "echec_deplacement"
        try:
            compter({"categorie": "illisible"}, action)
            evenement(compte, ref, "illisible", ["erreur_analyse:" + code], action)
        except Exception:
            journal(f"courrier {compte['id']} : message illisible ({code}), évènement non écrit")


def traiter(b, compte, ref, brut):
    if brut == DISPARU:              # supprimé ou déplacé entre la liste et la lecture : rien à faire
        return
    if not isinstance(brut, (bytes, bytearray)):
        # audit COU-6 : trop gros pour être récupéré (ou fournisseur en panne) = NON analysé, jamais « propre » :
        # signalé sur la page Courrier, évènement au journal
        raison = "non_analyse:taille" if brut in (TROP_GROS, None) else "non_analyse:recuperation"
        compter({"categorie": "non_analyse"}, "signale")
        evenement(compte, ref, "non_analyse", [raison], "signale")
        return
    v = analyser(brut, compte)
    d = R.decision(v, reglages()["seuil_arnaque"])
    action = "aucune"
    if d == "deplacer" and not en_observation(compte):
        try:
            ref = b.deplacer(ref, True)
            action = "deplace"
        except (ErreurFournisseur, imaplib.IMAP4.error, OSError):
            action = "echec_deplacement"
    elif d in ("deplacer", "signaler"):
        action = "signale"
    try:                       # mode « défi humain » (désactivé par défaut) : expéditeur inconnu -> « En attente »
        action, ref = DEFI.apres_analyse(b, compte, ref, brut, v, action)
    except (ErreurFournisseur, imaplib.IMAP4.error, OSError, KeyError, ValueError) as e:
        journal(f"courrier {compte['id']} : défi humain : {getattr(e, 'code', type(e).__name__)}")
    compter(v, action)
    if action in ("attente", "refuse_defi", "defi_reponse"):   # suivi dans le registre du défi (defi_attente.json)
        journal(f"courrier {compte['id']} : défi humain -> {action}")
        return
    if action != "aucune" or v["score"] >= reglages()["seuil_suspect"]:
        ajouter_ligne("journal.jsonl", {
            "id": secrets.token_hex(8), "t": time.strftime("%Y-%m-%dT%H:%M:%S"), "ts": time.time(), "compte": compte["id"],
            "score": v["score"], "categorie": v["categorie"], "raisons": v["raisons"][:20], "domaine": v["domaine"],
            "domaine_empreinte": v["domaine_empreinte"], "expediteur_empreinte": v["expediteur_empreinte"],
            "domaine_public": bool(v.get("domaine_public")),
            "action": action, "observation": en_observation(compte), "ms": v.get("ms"), "ocr": v.get("ocr", {}), "ref": ref})
    journal(f"courrier {compte['id']} : score {v['score']} {v['categorie']} -> {action} ({v.get('ms')} ms)")


ARRETS = {}


FILS = {}


def boucle_compte(cid, arret):
    """audit COU-1 : la boucle d'une boîte ne meurt JAMAIS sur une erreur. Chaque message est isolé (traiter_sur) ;
    toute autre panne -> nouvel essai avec attente croissante (5 s -> 15 min) ; à partir de PANNES_ALERTE pannes de
    suite, l'état affiché passe en « alerte:… » et une ligne d'alerte est écrite au journal du service."""
    pause, pannes = 5, 0
    while not arret.is_set():
        b = None
        try:
            compte = comptes().get(cid)
            if not compte or compte.get("etat") not in ("actif",):
                return
            b = boite(compte)
            b.connecter()
            maj_compte(cid, derniere_connexion=time.time(), erreur="")
            pause, pannes = 5, 0
            while not arret.is_set():
                for ref, brut in b.nouveaux():
                    traiter_sur(b, compte, ref, brut)
                    if arret.is_set():
                        break
                DEFI.entretien(b, compte)          # défi humain : liste blanche, libération auto, résumé (si activé)
                b.attendre(arret)
        except Exception as e:
            code = str(getattr(e, "code", type(e).__name__))[:40]
            pannes += 1
            try:
                if pannes >= PANNES_ALERTE:
                    maj_compte(cid, erreur="alerte:" + code[:33])
                    if pannes == PANNES_ALERTE:
                        journal(f"courrier {cid} : ALERTE {pannes} pannes de suite ({code}), la surveillance continue")
                else:
                    maj_compte(cid, erreur=code)
                journal(f"courrier {cid} : {code}, nouvel essai dans {pause} s")
            except Exception:
                pass
        finally:
            if b is not None:
                try:
                    b.fermer()
                except Exception:
                    pass
        arret.wait(pause)
        pause = min(pause * 2, 900)


def demarrer_compte(cid):
    """Démarre le fil d'une boîte ; le RELANCE s'il s'est arrêté (audit COU-1 : avant, un fil mort restait mort)."""
    with VERROU:
        f = FILS.get(cid)
        vivant = cid in ARRETS and not ARRETS[cid].is_set()
        if vivant and (f is None or f.is_alive()):
            return
        if vivant and f is not None:
            journal(f"courrier {cid} : surveillance relancée (fil arrêté)")
        ARRETS[cid] = threading.Event()
        FILS[cid] = threading.Thread(target=boucle_compte, args=(cid, ARRETS[cid]), daemon=True, name="courrier-" + cid)
        FILS[cid].start()


def surveillant(arret):
    """Toutes les minutes : relance le fil de toute boîte active dont la surveillance s'est arrêtée."""
    while not arret.is_set():
        try:
            for cid, c in comptes().items():
                if c.get("etat") == "actif":
                    demarrer_compte(cid)
        except Exception as e:
            journal("surveillant :", type(e).__name__)
        arret.wait(60)


def notifier_systemd(message):
    """sd_notify minimal (socket Unix $NOTIFY_SOCKET) ; rien si le service n'est pas lancé par systemd."""
    adr = os.environ.get("NOTIFY_SOCKET", "")
    if not adr or not hasattr(socket, "AF_UNIX"):
        return
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        try:
            s.connect("\0" + adr[1:] if adr.startswith("@") else adr)
            s.sendall(message.encode())
        finally:
            s.close()
    except OSError:
        pass


def signal_de_vie(arret):
    """audit COU-3, filet derrière le délai par message : signal de vie à systemd (WATCHDOG=1) toutes les 20 s, si
    l'unité le demande (WatchdogSec). Une expression régulière qui retient l'interpréteur bloque aussi ce fil : au-delà
    de WatchdogSec, systemd redémarre le service au lieu de le laisser figé."""
    while not arret.is_set():
        notifier_systemd("WATCHDOG=1")
        arret.wait(20)


def arreter_compte(cid):
    e = ARRETS.pop(cid, None)
    if e:
        e.set()

# ------------------------------------------------------------------ décisions de l'utilisateur
def trouver_entree(eid):
    for e in reversed(lire_lignes("journal.jsonl")):
        if e.get("id") == eid:
            return e
    return None


def decision_utilisateur(eid, verdict, portee):
    e = trouver_entree(eid)
    if not e:
        raise ErreurFournisseur("entree_inconnue")
    compte = comptes().get(e["compte"])
    if not compte:
        raise ErreurFournisseur("compte_inconnu")
    b = boite(compte)
    appris = False
    try:
        b.connecter()
        brut = b.recuperer(e["ref"])
        if verdict == "ham":
            ref = b.deplacer(e["ref"], False) if e["action"] == "deplace" else e["ref"]
            # audit M9 : « tout le domaine » refusé pour une messagerie grand public -> adresse seule
            if portee == "domaine" and e.get("domaine_empreinte") and not e.get("domaine_public"):
                ajouter_liste_blanche("d:" + e["domaine_empreinte"], "domaine")
            elif e.get("expediteur_empreinte"):
                ajouter_liste_blanche(e["expediteur_empreinte"], "adresse")
            action = "remis"
        else:
            ref = b.deplacer(e["ref"], True) if e["action"] != "deplace" else e["ref"]
            action = "confirme"
        if isinstance(brut, (bytes, bytearray)) and brut:     # pas « trop_gros » / « disparu » (audit COU-6)
            appris = rspamd_apprendre(brut, verdict == "spam")
    finally:
        b.fermer()
    ajouter_ligne("journal.jsonl", {**{k: v for k, v in e.items() if k != "id"}, "id": secrets.token_hex(8),
                                    "t": time.strftime("%Y-%m-%dT%H:%M:%S"), "ts": time.time(), "action": action,
                                    "suite_de": eid, "ref": ref, "appris": appris})
    return {"action": action, "appris": appris}

# ------------------------------------------------------------------ résumé quotidien, purge
def textes(lang):
    t = {}
    for c in (lang, "fr"):
        try:
            with open(os.path.join(LANGUES, "courrier", f"{c}.json"), encoding="utf-8") as f:
                for k, v in json.load(f).items():
                    t.setdefault(k, v)
        except (OSError, ValueError):
            pass
    return t


def resume(j=None):
    j = j or jour(time.time() - 86400)
    c = lire_json("compteurs.json", {}).get(j, {})
    entrees = [e for e in lire_lignes("journal.jsonl") if str(e.get("t", "")).startswith(j)]
    dom = collections.Counter(e["domaine"] for e in entrees if e.get("action") in ("deplace", "signale"))
    r = {"jour": j, "analyses": c.get("analyses", 0), "deplaces": c.get("deplaces", 0), "signales": c.get("signales", 0),
         "categories": c.get("categories", {}), "domaines": dom.most_common(10),
         "ms_moyen": int(c.get("ms_total", 0) / c["analyses"]) if c.get("analyses") else 0, "ms_max": c.get("ms_max", 0),
         "observation": any(en_observation(x) for x in comptes().values())}
    os.makedirs(chemin("resumes"), mode=0o700, exist_ok=True)
    ecrire_json(os.path.join("resumes", j + ".json"), r)
    dest = reglages()["resume_courriel"]
    if dest and RE_COURRIEL.fullmatch(dest):
        envoyer_resume(dest, r)
    return r


def envoyer_resume(dest, r):
    """Courriel FACULTATIF (désactivé par défaut) : chiffres seulement, par le relais local de la box
    (Postfix sur 127.0.0.1:25). Jamais d'objet, d'expéditeur ni de contenu de message."""
    import smtplib
    from email.message import EmailMessage
    t = textes(conf_box().get("LANGUE", "fr"))
    m = EmailMessage()
    m["From"] = "ianpf-courrier@" + (socket.gethostname() or "ianpf.local")
    m["To"] = dest
    m["Subject"] = t.get("co.resume.objet", "IA-N Pare-feu : résumé du nettoyeur de boîtes mail ({jour})").format(jour=r["jour"])
    lignes = [t.get("co.resume.ligne", "{analyses} messages analysés, {deplaces} rangés dans « IA-N - Arnaques », {signales} signalés.").format(**r)]
    lignes += [f"  {k} : {n}" for k, n in sorted(r["categories"].items())]
    lignes += [t.get("co.resume.domaines", "Domaines (tronqués) :")] + [f"  {d} : {n}" for d, n in r["domaines"]]
    m.set_content("\n".join(lignes) + "\n")
    try:
        with smtplib.SMTP("127.0.0.1", 25, timeout=30) as s:
            s.send_message(m)
        ajouter_ligne("envois.jsonl", {"t": time.strftime("%Y-%m-%dT%H:%M:%S"), "methode": "SMTP", "hote": "127.0.0.1 (relais du pare-feu)",
                                       "chemin": "résumé quotidien", "statut": "ok", "octets_envoyes": len(m.as_bytes())}, maxi=ENVOIS_MAX)
    except (OSError, smtplib.SMTPException) as e:
        journal("résumé : courriel impossible :", type(e).__name__)


def purger(jours=CONSERVATION_JOURS):
    """RGPD : journal, résumés et compteurs gardés 30 jours au plus."""
    limite = time.time() - jours * 86400
    with VERROU:
        gardees = [e for e in lire_lignes("journal.jsonl", 10 ** 7) if e.get("ts", 0) >= limite]
        # audit interne DUR-9/DUR-14 (partie courrier) : jamais de lien suivi, même règle que ecrire_json
        fd = os.open(chemin("journal.jsonl.tmp"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.writelines(json.dumps(e, ensure_ascii=False) + "\n" for e in gardees)
        os.replace(chemin("journal.jsonl.tmp"), chemin("journal.jsonl"))
        c = lire_json("compteurs.json", {})
        ecrire_json("compteurs.json", {k: v for k, v in c.items() if k >= jour(limite)})
        d = chemin("resumes")
        if os.path.isdir(d):
            for f in os.listdir(d):
                if f.endswith(".json") and f[:10] < jour(limite):
                    os.remove(os.path.join(d, f))
        # audit COU-23 : empreintes de liste blanche gardées LISTE_BLANCHE_JOURS au plus ; files des comptes retirés
        a = apprentissage()
        lb = {k: v for k, v in a["liste_blanche"].items()
              if not isinstance(v, dict) or v.get("t", time.time()) >= time.time() - LISTE_BLANCHE_JOURS * 86400}
        if len(lb) != len(a["liste_blanche"]):
            a["liste_blanche"] = lb
            ecrire_json("apprentissage.json", a)
        actifs = set(comptes())
        for f in os.listdir(DOSSIER) if os.path.isdir(DOSSIER) else []:
            if f.startswith("file-c-") and f.endswith(".json") and f[5:-5] not in actifs:
                os.remove(chemin(f))
    DEFI.purger(jours)          # défi humain : entrées en attente et adresses chiffrées, 30 jours au plus


def purger_compte(cid):
    """audit COU-23 : à la révocation d'une boîte, ses lignes du journal, sa file et ses entrées « en attente »
    (adresses chiffrées) sont effacées TOUT DE SUITE (avant : à la purge quotidienne suivante)."""
    with VERROU:
        gardees = [e for e in lire_lignes("journal.jsonl", 10 ** 7) if e.get("compte") != cid]
        fd = os.open(chemin("journal.jsonl.tmp"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.writelines(json.dumps(e, ensure_ascii=False) + "\n" for e in gardees)
        os.replace(chemin("journal.jsonl.tmp"), chemin("journal.jsonl"))
        try:
            os.remove(chemin(_nom_file(cid)))
        except OSError:
            pass
    DEFI.purger()


def tache_quotidienne(arret):
    """audit COU-18 : la purge RGPD passe AVANT le résumé, dans son propre bloc : une erreur du résumé (envoi,
    fournisseur) ne l'empêche plus ; tout échec de purge est signalé."""
    while not arret.is_set():
        hier = jour(time.time() - 86400)
        if not os.path.exists(chemin(os.path.join("resumes", hier + ".json"))):
            try:
                purger()
            except Exception as e:
                journal("ALERTE purge RGPD impossible :", type(e).__name__)
            try:
                resume(hier)
            except Exception as e:
                journal("tâche quotidienne : résumé :", type(e).__name__)
        arret.wait(3600)

# ------------------------------------------------------------------ requêtes (validation partagée avec ianpf_action)
CHAMPS_IMAP = ["adresse", "hote", "port", "tls", "identifiant", "mot_de_passe", "langue"]
OPS = {"etat": [], "envois": [], "resume": [], "ajouter_imap": CHAMPS_IMAP, "tester_imap": CHAMPS_IMAP,
       "ajouter_oauth": ["fournisseur", "adresse", "client_id", "client_secret", "tenant", "langue"], "oauth_code": ["compte", "url"],
       "revoquer": ["compte"], "decision": ["entree", "verdict", "portee"],
       "reglages": ["observation", "seuil_arnaque", "resume_courriel", "ocr"]}
OPS["ajouter_oauth"].append("envoi")      # Microsoft : « oui » = portée Mail.Send en plus (défi humain)
OPS.update(DEFI.OPS)                      # defi_etat, defi_reglages, defi_decision, defi_liste, defi_smtp
OPS_SENSIBLES = {"ajouter_imap", "tester_imap", "ajouter_oauth", "oauth_code", "reglages"} | DEFI.OPS_SENSIBLES
RE_ERREUR_CHAMP = re.compile(r"ch_[a-z_]{1,36}")   # « ch_<champ>_<raison> » : erreur précise d'un champ IMAP


def valider_requete(op, p):
    """Validation stricte (appelée par le service d'actions root ET par ce service). Lève ValueError."""
    if op not in OPS or not isinstance(p, dict):
        raise ValueError("parametre")
    if op in DEFI.OPS:
        return DEFI.valider(op, p)
    out = {}
    if op in ("ajouter_imap", "tester_imap"):
        # même normalisation que l'interface (espaces du mot de passe d'application, serveur d'après le domaine…),
        # puis erreur PRÉCISE du premier champ fautif (« ch_<champ>_<raison> », jamais la valeur)
        if any(not isinstance(p.get(k, ""), (str, int)) or isinstance(p.get(k, ""), bool) for k in CHAMPS_IMAP):
            raise ValueError("parametre")
        if any(isinstance(p.get(k, ""), str) and len(p.get(k, "")) > 2000 for k in CHAMPS_IMAP):
            raise ValueError("parametre")
        n = SV.normaliser(p)
        e = SV.erreurs(n)
        if e:
            champ = next(k for k in CHAMPS_IMAP if k in e)
            raise ValueError(f"ch_{champ}_{e[champ]}")
        langue = p.get("langue", "")
        if not (langue == "" or (isinstance(langue, str) and re.fullmatch(r"[a-z]{2}", langue))):
            raise ValueError("ch_langue_langue")
        return {k: n[k] for k in CHAMPS_IMAP if k != "langue"} | {"langue": langue}
    for k in OPS[op]:
        v = p.get(k, "")
        if k == "port":
            if not isinstance(v, int) or isinstance(v, bool) or not 1 <= v <= 65535:
                raise ValueError("parametre")
        elif k == "seuil_arnaque":
            if not isinstance(v, (int, float)) or isinstance(v, bool) or not 6 <= v <= 30:
                raise ValueError("parametre")
        elif not isinstance(v, str) or len(v) > 2000:
            raise ValueError("parametre")
        out[k] = v
    regles = {"adresse": lambda v: RE_COURRIEL.fullmatch(v), "hote": lambda v: _ip_ok(v) if _est_ip(v) else RE_HOTE.fullmatch(v),
              "tls": lambda v: v in ("ssl", "starttls"), "identifiant": lambda v: RE_IMPRIMABLE.fullmatch(v),
              "mot_de_passe": lambda v: RE_IMPRIMABLE.fullmatch(v), "fournisseur": lambda v: v in ("gmail", "microsoft"),
              "client_id": lambda v: RE_CLIENT_ID.fullmatch(v), "client_secret": lambda v: v == "" or RE_IMPRIMABLE.fullmatch(v),
              "tenant": lambda v: v == "" or RE_TENANT.fullmatch(v), "compte": lambda v: RE_COMPTE.fullmatch(v),
              "url": lambda v: v.startswith(REDIRECTION_LOCALE) and len(v) < 2000 and "\n" not in v,
              "entree": lambda v: RE_ENTREE.fullmatch(v), "verdict": lambda v: v in ("ham", "spam"),
              "portee": lambda v: v in ("", "adresse", "domaine"), "observation": lambda v: v in ("auto", "oui", "non"),
              "resume_courriel": lambda v: v == "" or RE_COURRIEL.fullmatch(v), "ocr": lambda v: v in ("oui", "non"),
              "langue": lambda v: v == "" or re.fullmatch(r"[a-z]{2}", v), "envoi": lambda v: v in ("", "oui")}
    for k, v in out.items():
        if k in regles and not regles[k](v):
            raise ValueError("parametre")
    if op == "ajouter_oauth" and out["fournisseur"] == "gmail" and not out["client_secret"]:
        raise ValueError("parametre")
    return out


def _est_ip(v):
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def _ip_ok(v):
    try:
        a = ipaddress.ip_address(v)
    except ValueError:
        return False
    return not (a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified or a.is_reserved)


def hote_permis(h):
    """Serveur IMAP : jamais le pare-feu lui-même, ni le lien local (169.254.169.254…). Réseau privé permis
    (serveur de messagerie de l'entreprise). Nom introuvable : ErreurFournisseur("imap_dns")."""
    try:
        infos = socket.getaddrinfo(h, None, proto=socket.IPPROTO_TCP)
    except OSError:
        raise ErreurFournisseur("imap_dns")
    return all(_ip_ok(i[4][0]) for i in infos)


RE_IMAP_DESACTIVE = re.compile(r"not enabled for imap|imap (access )?(is )?(disabled|not enabled|turned off)|imap\W.{0,30}(d[ée]sactiv|disabled)", re.I)


def classer_erreur_imap(e, hote, adresse):
    """Exception d'une connexion IMAP -> code d'erreur précis pour l'interface (jamais le texte du serveur,
    qui pourrait contenir l'identifiant). Codes traduits : co.m.<code>."""
    if isinstance(e, ErreurFournisseur):
        return e.code
    if isinstance(e, ssl.SSLCertVerificationError):
        return "certificat"
    if isinstance(e, ssl.SSLError):
        return "imap_tls"
    if isinstance(e, socket.gaierror):
        return "imap_dns"
    if isinstance(e, ConnectionRefusedError):
        return "imap_connexion_refusee"
    if isinstance(e, (TimeoutError, socket.timeout)):
        return "imap_delai"
    if isinstance(e, imaplib.IMAP4.error):
        texte = str(e)
        if RE_IMAP_DESACTIVE.search(texte):
            return "imap_desactive"
        if "starttls" in texte.lower():
            return "imap_tls"
        gmail = hote == "imap.gmail.com"
        if gmail and re.search(r"application-specific password required", texte, re.I):
            return "gmail_mdp_application"
        if gmail and re.search(r"web login required|log ?in via your web browser", texte, re.I):
            return "gmail_navigateur"
        if hote in SV.SERVEURS_MICROSOFT or SV.est_microsoft(adresse):
            return "microsoft_imap"
        return "gmail_identifiants" if gmail else "imap_identifiants"
    if isinstance(e, OSError):
        return "imap_injoignable"
    return "connexion_imap"


def essai_imap(p, delai=20):
    """« Tester la connexion » : TLS vérifié, LOGIN, lecture seule de la boîte de réception, LOGOUT.
    Rien n'est enregistré ; le mot de passe ne vit que le temps de l'appel (jamais journalisé)."""
    if not hote_permis(p["hote"]):
        raise ErreurFournisseur("hote_refuse")
    ctx = ctx_tls_imap({})
    M = None
    try:
        if p["tls"] == "ssl":
            M = imaplib.IMAP4_SSL(p["hote"], int(p["port"]), ssl_context=ctx, timeout=delai)
        else:
            M = imaplib.IMAP4(p["hote"], int(p["port"]), timeout=delai)
            M.starttls(ssl_context=ctx)        # jamais d'identifiants en clair
        M.login(p["identifiant"], p["mot_de_passe"])
        typ, _d = M.select("INBOX", readonly=True)
        if typ != "OK":
            raise ErreurFournisseur("imap_boite")
        return {"teste": True}
    except Exception as e:   # noqa: BLE001 (toute erreur devient un code précis, jamais le texte du serveur)
        raise ErreurFournisseur(classer_erreur_imap(e, p["hote"], p["adresse"])) from None
    finally:
        if M is not None:
            try:
                M.logout()
            except Exception:
                pass


def compte_visible(c):
    return {"id": c["id"], "type": c["type"], "adresse": c.get("adresse", ""), "etat": c.get("etat", ""),
            "erreur": c.get("erreur", ""), "cree": c.get("cree", 0), "derniere_connexion": c.get("derniere_connexion", 0),
            "observation": en_observation(c), "observation_jusqu": c.get("observation_jusqu", 0),
            "dossier": c.get("dossier_nom", ""),
            "attente": {k: v for k, v in c.get("attente", {}).items() if k in ("code_utilisateur", "adresse_verification", "url")}}


def entree_visible(e):
    return {k: e.get(k) for k in ("id", "t", "compte", "score", "categorie", "raisons", "domaine", "action", "observation", "ms", "suite_de",
                                "domaine_public")}


def executer(op, p):
    p = valider_requete(op, p)
    if op in DEFI.OPS:
        return DEFI.executer(op, p)
    if op == "etat":
        entrees = [entree_visible(e) for e in lire_lignes("journal.jsonl", 2000)][-200:]
        traitees = {e.get("suite_de") for e in entrees if e.get("suite_de")}
        cpt = lire_json("compteurs.json", {})
        resumes = sorted(os.listdir(chemin("resumes")))[-7:] if os.path.isdir(chemin("resumes")) else []
        return {"comptes": [compte_visible(c) for c in comptes().values()], "reglages": reglages(),
                "entrees": [dict(e, traitee=e["id"] in traitees) for e in reversed(entrees)],
                "aujourdhui": cpt.get(jour(), {}), "resumes": [lire_json(os.path.join("resumes", f), {}) for f in reversed(resumes)],
                "liste_blanche": len(apprentissage()["liste_blanche"]), "defi": DEFI.etat_interface(),
                # audit COU-12 : antivirus / Rspamd injoignables = visibles (« ok », « indisponible », « absent »)
                "sante": {"antivirus": SANTE.get("antivirus") or "inconnu", "rspamd": SANTE.get("rspamd") or "inconnu"}}
    if op == "envois":
        return {"envois": list(reversed(lire_lignes("envois.jsonl", ENVOIS_MAX)))}
    if op == "resume":
        return {"resume": resume(jour())}
    if op == "tester_imap":
        return essai_imap(p)
    if op == "ajouter_imap":
        if not hote_permis(p["hote"]):
            raise ErreurFournisseur("hote_refuse")
        c = nouveau_compte("imap", p["adresse"], imap={"hote": p["hote"], "port": p["port"], "tls": p["tls"],
                                                       "identifiant": p["identifiant"]}, langue=p["langue"])
        ecrire_secret(c, {"mot_de_passe": p["mot_de_passe"]})
        b = BoiteImap(comptes()[c["id"]])
        try:
            b.connecter()               # essai immédiat : l'utilisateur sait tout de suite si c'est bon
        except (imaplib.IMAP4.error, OSError, ssl.SSLError, ErreurFournisseur) as e:
            supprimer_compte(c["id"])
            raise ErreurFournisseur(classer_erreur_imap(e, p["hote"], p["adresse"])) from None
        finally:
            b.fermer()
        maj_compte(c["id"], etat="actif")
        demarrer_compte(c["id"])
        return {"compte": c["id"]}
    if op == "ajouter_oauth":
        tenant = p["tenant"] or "common"
        c = nouveau_compte(p["fournisseur"], p["adresse"], oauth={"client_id": p["client_id"], "tenant": tenant,
                                                                 "envoi": p.get("envoi") == "oui"},
                           langue=p["langue"])
        ecrire_secret(c, {"client_secret": p["client_secret"]} if p["client_secret"] else {})
        c = comptes()[c["id"]]
        if p["fournisseur"] == "gmail":
            att = {"url": gmail_debut(c, {})}
        else:
            att = microsoft_debut(c)
        maj_compte(c["id"], attente=att)
        return {"compte": c["id"], **att}
    if op == "oauth_code":
        c = comptes().get(p["compte"])
        if not c or c["type"] != "gmail":
            raise ErreurFournisseur("compte_inconnu")
        gmail_code(c, p["url"])
        maj_compte(c["id"], etat="actif", attente={})
        demarrer_compte(c["id"])
        return {"compte": c["id"]}
    if op == "revoquer":
        c = comptes().get(p["compte"])
        if not c:
            raise ErreurFournisseur("compte_inconnu")
        arreter_compte(c["id"])
        r = revoquer_chez_fournisseur(c)
        supprimer_compte(c["id"])
        JETONS.pop(c["id"], None)          # audit COU-23 : jeton d'accès oublié tout de suite
        try:
            purger_compte(c["id"])
        except OSError as e:
            journal("révocation : purge du compte :", type(e).__name__)
        return {"revocation": r, "type": c["type"]}
    if op == "decision":
        return decision_utilisateur(p["entree"], p["verdict"], p["portee"] or "adresse")
    if op == "reglages":
        r = reglages()
        r.update({"observation": p["observation"], "seuil_arnaque": float(p["seuil_arnaque"]),
                  "resume_courriel": p["resume_courriel"], "ocr": p["ocr"]})
        r["seuil_suspect"] = min(r["seuil_suspect"], r["seuil_arnaque"] - 1)
        ecrire_json("reglages.json", r)
        return {"reglages": r}
    raise ValueError("parametre")


def supprimer_compte(cid):
    """Effacement : le secret chiffré et le compte disparaissent ; les entrées du journal (sans contenu)
    suivent la purge des 30 jours."""
    with VERROU:
        c = comptes()
        c.pop(cid, None)
        sauver_comptes(c)
        EN_ATTENTE.pop(cid, None)

# ------------------------------------------------------------------ socket (appelant root seul)
def servir_client(s, uids_permis):
    try:
        cred = s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", cred)
        if uid not in uids_permis:
            rep = {"ok": False, "erreur": "refuse"}
        else:
            s.settimeout(10)
            brut = b""
            while len(brut) <= 65536:
                b = s.recv(16384)
                if not b:
                    break
                brut += b
            req = json.loads(brut.decode("utf-8"))
            try:
                rep = {"ok": True, **executer(str(req.get("op", "")), req.get("p", {}))}
            except ValueError as e:
                rep = {"ok": False, "erreur": str(e) if RE_ERREUR_CHAMP.fullmatch(str(e)) else "parametre"}
            except ErreurFournisseur as e:
                rep = {"ok": False, "erreur": e.code}
            except (imaplib.IMAP4.error, OSError) as e:
                rep = {"ok": False, "erreur": "fournisseur"}
    except Exception as e:
        journal("courrier : erreur interne", type(e).__name__)
        rep = {"ok": False, "erreur": "interne"}
    try:
        s.settimeout(30)
        s.sendall(json.dumps(rep, ensure_ascii=False).encode())
    except OSError:
        pass
    finally:
        s.close()


def appeler(op, p=None, delai=60):
    """Client (service d'actions root, essais). Ne lève jamais d'exception."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    brut = b""
    try:
        s.settimeout(delai)
        s.connect(SOCKET)
        s.sendall(json.dumps({"op": op, "p": p or {}}).encode())
        s.shutdown(socket.SHUT_WR)
        while len(brut) < 8_000_000:
            b = s.recv(65536)
            if not b:
                break
            brut += b
        r = json.loads(brut.decode("utf-8"))
        return r if isinstance(r, dict) else {"ok": False, "erreur": "reponse"}
    except (OSError, ValueError):
        return {"ok": False, "erreur": "injoignable"}
    finally:
        s.close()


def servir():
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        raise SystemExit("ianpf-courrier : refus de tourner en root (utilisateur ianpf-courrier)")
    os.umask(0o077)
    coffre()
    apprentissage()
    d = os.path.dirname(SOCKET)
    os.makedirs(d, mode=0o700, exist_ok=True)
    try:
        os.unlink(SOCKET)
    except FileNotFoundError:
        pass
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(SOCKET)
    os.chmod(SOCKET, 0o600)
    srv.listen(16)
    uids = {0, os.getuid()}
    arret = threading.Event()
    threading.Thread(target=tache_quotidienne, args=(arret,), daemon=True).start()
    for cid, c in comptes().items():
        if c.get("etat") == "actif":
            demarrer_compte(cid)
    threading.Thread(target=surveillant, args=(arret,), daemon=True, name="surveillant").start()
    threading.Thread(target=signal_de_vie, args=(arret,), daemon=True, name="signal-de-vie").start()
    notifier_systemd("READY=1")
    journal(f"ianpf-courrier : à l'écoute sur {SOCKET} ({len(comptes())} boîte(s))")
    places = threading.BoundedSemaphore(8)
    while True:
        s, _a = srv.accept()
        if not places.acquire(blocking=False):
            s.close(); continue

        def fil(s=s):
            try:
                servir_client(s, uids)
            finally:
                places.release()
        threading.Thread(target=fil, daemon=True).start()


if __name__ == "__main__":
    a = sys.argv[1:]
    if not a:
        servir()
    elif a[0] == "analyser" and len(a) == 2:
        with open(a[1], "rb") as f:
            brut = f.read()
        faux = {"id": "c-essai", "serveurs_confiance": ["*"]}
        import tempfile
        DOSSIER = tempfile.mkdtemp(prefix="ianpf-courrier-analyse-")   # rien n'est écrit dans le vrai dossier
        print(json.dumps(analyser(brut, faux), ensure_ascii=False, indent=1))
    elif a[0] == "resume":
        print(json.dumps(resume(a[1] if len(a) > 1 else None), ensure_ascii=False, indent=1))
    elif a[0] == "purger":
        purger()
    elif a[0] == "client" and len(a) in (2, 3):
        print(json.dumps(appeler(a[1], json.loads(a[2]) if len(a) == 3 else {}), ensure_ascii=False, indent=1))
    else:
        raise SystemExit("usage : ianpf_courrier.py [analyser <eml> | resume [jour] | purger | client <op> [json]]")
