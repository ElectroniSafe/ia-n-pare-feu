#!/usr/bin/env python3
# IA-N Pare-feu — nettoyeur de boîtes mail : MODE « DÉFI HUMAIN » (type « challenge / réponse »), DÉSACTIVÉ par défaut.
#
# Principe (docs/NETTOYEUR-MAIL.md § 11) : un expéditeur INCONNU est mis de côté dans le dossier « IA-N - En attente »
# (nom dans la langue de l'interface à la création, jamais renommé, JAMAIS de suppression) ; s'il est AUTHENTIFIÉ
# (SPF / DKIM / DMARC alignés, lus dans l'en-tête Authentication-Results du FOURNISSEUR, même logique que pour les
# marques), il reçoit UN courriel de défi lui demandant de RÉPONDRE en gardant le code dans l'objet (« [IA-N 7F3K9Q] »).
# Sa réponse (même expéditeur authentifié, code valable, délai borné) libère le message et l'ajoute à la liste blanche.
#
# AUCUN changement de DNS ni de MX : tout passe par la boîte déjà reliée (IMAP + SMTP du compte, même mot de passe
# d'application ; API Gmail ; Microsoft Graph sendMail si relié en OAuth avec l'envoi autorisé). Aucun port ouvert,
# aucune page publique dans la version gratuite. Variante « lien Je confirme » (service facultatif) : client écrit ici,
# INACTIF tant que le portail n'expose pas la route (ROUTE_PORTAIL_PUBLIEE).
#
# Garde-fous (anti-rétrodiffusion, anti-boucle) : jamais de défi vers un expéditeur non authentifié ou usurpé, une liste
# de diffusion (List-Id, Precedence bulk/list/junk), un message automatique (Auto-Submitted, réponse automatique,
# expéditeur d'enveloppe vide), une adresse « noreply », une réponse à un défi, le domaine du destinataire lui-même,
# ni un message que le filtre anti-arnaque a rangé ou signalé (le faux Doctolib part dans « Arnaques », sans défi).
# Plafonds : un défi par expéditeur et par période, par heure, par jour.
#
# RGPD : liste blanche et liste noire en EMPREINTES SALÉES seulement ; l'adresse d'un expéditeur en attente est gardée
# CHIFFRÉE (coffre AES-256-GCM du service) le temps de la décision (30 jours au plus), pour lui envoyer le défi et
# l'afficher à l'utilisateur ; jamais l'objet ni le contenu ; le code du défi n'est gardé qu'en empreinte. Tout reste
# sur le pare-feu. Mode « observation » 7 jours avant toute action : montre ce qui AURAIT été fait.
#
# Ce module est chargé par ianpf_courrier.py, qui lui donne accès à ses fonctions (variable S).
# Licence : GPL-3.0-or-later
import base64, email, email.policy, hashlib, hmac, imaplib, json, os, re, secrets, smtplib, socket, ssl, time
import urllib.error, urllib.parse, urllib.request
from email.message import EmailMessage
from email.utils import getaddresses, parseaddr, formatdate, make_msgid
import ianpf_courrier_regles as R
import ianpf_courrier_serveurs as SV

S = None                      # module ianpf_courrier (posé par lui au chargement : pas d'import circulaire)

OBSERVATION_JOURS = 7
VALIDITE_DEFI_S = 7 * 86400   # une réponse au défi est acceptée 7 jours
CONSERVATION_JOURS = 30       # entrées « en attente » / « observation » et adresses chiffrées : 30 jours au plus
LISTE_REFAITE_S = 7 * 86400   # liste blanche automatique (Envoyés, lus, contacts) refaite chaque semaine
ENTRETIEN_S = 600
ENVOYES_MAX = 3000            # messages « Envoyés » lus au plus (12 derniers mois), en-têtes seulement
LUS_MAX = 3000
ALPHABET_CODE = "ACDEFGHJKLMNPQRTUVWXY3479"   # sans 0/O, 1/I, 2/Z, 5/S, 8/B, 6/G : lisible à l'œil
RE_TAG = re.compile(r"\[IA-N ([A-Z0-9]{6})\]")
RE_NOREPLY = re.compile(r"^(no[-_.]?reply|do[-_.]?not[-_.]?reply|donotreply|ne[-_.]?pas[-_.]?repondre|nepasrepondre|"
                        r"mailer[-_.]?daemon|postmaster|bounces?|bounce[-+._].*|notifications?|notify|automated|"
                        r"auto[-_.]?reply|listserv|majordomo|.*[-+.]bounces?)(\+.*)?$", re.I)
MODES = ("non", "auto", "observation")
DEFAUTS = {"mode": "non", "par_heure": 10, "par_jour": 30, "par_expediteur_h": 24, "liberation_jours": 0,
           "signature": "", "automatiques": "laisser", "resume_courriel": "non", "lien": "non"}
SOURCES = ("envoyes", "contacts", "lus", "defi", "manuel")
# Variante « lien Je confirme » (service facultatif) : spécification de l'API portail dans docs/NETTOYEUR-MAIL.md § 11.8.
# Passe à True quand le portail publie la route /api/ianpf/courrier/defi/v1 (rien n'est posé en production).
ROUTE_PORTAIL_PUBLIEE = False
CHEMIN_API_PORTAIL = "/api/ianpf/courrier/defi/v1"

# ------------------------------------------------------------------ état (fichiers 600 du service)
def reglages():
    r = S.lire_json("defi_reglages.json", {})
    out = dict(DEFAUTS)
    out.update({k: r[k] for k in DEFAUTS if k in r and type(r[k]) is type(DEFAUTS[k])})
    return out


def etat_defi():
    e = S.lire_json("defi.json", {})
    for k in ("liste", "noire", "construite", "debit_expediteur", "liberes"):
        e.setdefault(k, {})
    e.setdefault("debit", [])
    return e


def sauver_etat(e):
    S.ecrire_json("defi.json", e)


def attente():
    return S.lire_json("defi_attente.json", {})


ATTENTE_MAX = 5000            # audit I10 : registre « en attente » borné
PAR_EXPEDITEUR_MAX = 20       # audit COU-18 : entrées gardées par expéditeur (empreinte) au plus
# audit COU-18 : quand il faut évincer, partent D'ABORD les entrées sans valeur pour un vrai correspondant (non
# authentifié, usurpé, douteux, sans adresse, automatique), les plus anciennes en premier ; un flot d'expéditeurs
# fabriqués ne chasse plus les attentes légitimes (défi envoyé, authentifié)
RAISONS_EVINCEES_D_ABORD = ("non_authentifie", "usurpe", "suspect", "sans_adresse", "liste", "automatique", "noreply",
                            "reponse_defi", "liste_noire", "meme_domaine")


def sauver_attente(a):
    par_emp = {}
    for k in sorted(a, key=lambda k: (a[k].get("ts", 0) if isinstance(a[k], dict) else 0), reverse=True):
        x = a[k] if isinstance(a[k], dict) else {}
        par_emp.setdefault((x.get("compte"), x.get("emp")), []).append(k)
    for cle, ks in par_emp.items():
        if cle[1] and len(ks) > PAR_EXPEDITEUR_MAX:
            for k in ks[PAR_EXPEDITEUR_MAX:]:
                a.pop(k, None)
    if len(a) > ATTENTE_MAX:
        def rang(k):
            x = a[k] if isinstance(a[k], dict) else {}
            faible = x.get("raison", "") in RAISONS_EVINCEES_D_ABORD or x.get("refus")
            return (0 if faible else 1, x.get("ts", 0))
        garder = sorted(a, key=rang, reverse=True)[:ATTENTE_MAX]
        a = {k: a[k] for k in garder}
    S.ecrire_json("defi_attente.json", a)


def cle_ref(ref):
    return ("u%s" % ref["uid"]) if ref.get("uid") else ("i%s" % ref.get("id", "")) if ref.get("id") else ""


def noter_libere(compte, ref):
    """Message remis en boîte de réception par le défi : il y réapparaît comme « nouveau » (IMAP : nouvel UID,
    Graph : nouvel identifiant) ; on le reconnaît pour ne pas le remettre en attente."""
    k = cle_ref(ref or {})
    if not k:
        return
    with S.VERROU:
        e = etat_defi()
        e["liberes"][compte["id"]] = (e["liberes"].get(compte["id"], []) + [k])[-500:]
        sauver_etat(e)


def deja_libere(compte, ref):
    k = cle_ref(ref or {})
    with S.VERROU:
        e = etat_defi()
        l = e["liberes"].get(compte["id"], [])
        if k and k in l:
            l.remove(k)
            sauver_etat(e)
            return True
    return False


def sel():
    return S.apprentissage()["sel"]


def emp(adresse):
    return R.empreinte(sel(), adresse.strip().lower())


def emp_domaine(dom):
    org = R.domaine_org(dom)
    return "d:" + R.empreinte(sel(), org) if org else ""


def code_h(code):
    return hmac.new(sel().encode(), b"defi:" + code.encode(), hashlib.sha256).hexdigest()[:32]


def nouveau_code():
    return "".join(secrets.choice(ALPHABET_CODE) for _ in range(6))


def en_observation(compte, r=None):
    r = r or reglages()
    if r["mode"] == "observation":
        return True
    return time.time() < compte.get("defi_obs_jusqu", 0)


def demarrer_observation(compte):
    """Premier passage en mode « auto » : 7 jours d'observation pour CETTE boîte, puis action."""
    if "defi_obs_jusqu" not in compte:
        compte["defi_obs_jusqu"] = time.time() + OBSERVATION_JOURS * 86400
        S.maj_compte(compte["id"], defi_obs_jusqu=compte["defi_obs_jusqu"])

# ------------------------------------------------------------------ langue de l'expéditeur
MOTS = {
    "fr": "le la les et est pour vous une des que dans pas bonjour merci votre nous",
    "en": "the and you for with this that are have please thanks hello your will",
    "de": "und der die das ist nicht sie ich mit für bitte danke hallo ihr wir",
    "es": "el los las que por para con una está gracias hola usted su muy",
    "it": "il che non per una sono con della grazie ciao buongiorno questo gli",
    "pt": "que não uma para com os obrigado olá você está são muito seu",
    "nl": "de het een en van niet dat voor met zijn bedankt hallo u ik",
    "pl": "nie jest się na że to dla dziękuję jak czy pan proszę jestem",
    "cs": "je se na že to pro není děkuji jak jsem prosím také dobrý",
    "sk": "je sa na že to pre nie ďakujem ako som prosím tiež dobrý",
    "sl": "je in se na da za ni hvala kot sem prosim tudi lep",
    "hr": "je i se na da za nije hvala kao sam molim također lijep",
    "hu": "és a az hogy nem egy van köszönöm kérem szia vagy is",
    "ro": "și este în pentru nu cu că mulțumesc vă bună sunt sau",
    "bg": "и на е за не да се с благодаря моля това от",
    "el": "και το να η είναι για δεν με ευχαριστώ παρακαλώ που της",
    "da": "og er det at ikke til med jeg for tak hej du venlig",
    "sv": "och är det att inte till med jag för tack hej du vänliga",
    "fi": "ja on ei se että kiitos hei olen tämä mutta myös voit",
    "et": "ja on ei see et aitäh tere olen ka kas palun mis",
    "lv": "un ir ar ka par nav paldies lūdzu es jūs to kas",
    "lt": "ir yra kad su ne į ačiū prašau aš jūs tai bet",
    "ga": "agus an is ar le go na níl raibh maith agat dia duit",
    "mt": "u li ta il huwa ma grazzi f għal jien hija din",
}
MOTS = {k: set(v.split()) for k, v in MOTS.items()}
TLD_LANGUE = {"fr": "fr", "de": "de", "at": "de", "es": "es", "it": "it", "pt": "pt", "nl": "nl", "pl": "pl", "cz": "cs",
              "sk": "sk", "si": "sl", "hr": "hr", "hu": "hu", "ro": "ro", "bg": "bg", "gr": "el", "dk": "da", "se": "sv",
              "fi": "fi", "ee": "et", "lv": "lv", "lt": "lt", "ie": "en", "uk": "en", "lu": "fr", "mt": "en"}
LANGUES_UE = tuple(sorted(MOTS))


def langue_texte(texte):
    mots = re.findall(r"[^\W\d_]+", texte.lower())[:600]
    if not mots:
        return ""
    scores = {l: sum(1 for m in mots if m in s) for l, s in MOTS.items()}
    tri = sorted(scores.items(), key=lambda x: -x[1])
    (l1, s1), (_l2, s2) = tri[0], tri[1]
    return l1 if s1 >= 3 and s1 >= 1.5 * max(1, s2) else ""


def langue_expediteur(msg, texte, domaine):
    """Content-Language, puis langue du texte, puis domaine national ; "" = inconnue (défi en français ET anglais)."""
    cl = str(msg.get("Content-Language", "") or "").strip().lower()[:2]
    if cl in MOTS:
        return cl
    l = langue_texte(texte)
    if l:
        return l
    return TLD_LANGUE.get(domaine.rpartition(".")[2].lower(), "")

# ------------------------------------------------------------------ classement d'un message
def entete(msg, nom):
    return R.entete(msg, nom).strip()        # audit COU-1 : tolérant (en-tête mal formé -> valeur brute)


def automatique(msg, adresse, objet):
    """Raison pour laquelle aucun défi ne doit JAMAIS partir (liste, automatique, noreply…), sinon ""."""
    if RE_TAG.search(objet):
        return "reponse_defi"
    if entete(msg, "List-Id") or entete(msg, "List-Post"):
        return "liste"
    if entete(msg, "Precedence").lower() in ("bulk", "list", "junk", "auto_reply"):
        return "liste"
    a_s = entete(msg, "Auto-Submitted").lower()
    if a_s and a_s != "no":
        return "automatique"
    if entete(msg, "X-Autoreply") or entete(msg, "X-Autorespond") or entete(msg, "X-IANPF-Defi"):
        return "automatique"
    rp = entete(msg, "Return-Path")
    if rp.replace(" ", "") in ("<>",):
        return "automatique"
    if RE_NOREPLY.match(adresse.partition("@")[0]):
        return "noreply"
    return ""


def confiance(compte):
    """authserv-id crus : ceux du compte + ceux connus pour son serveur IMAP (Gmail en IMAP : mx.google.com)."""
    c = list(compte.get("serveurs_confiance") or [])
    hote = (compte.get("imap") or {}).get("hote", "")
    return c + [x for x in SV.AUTHSERV_IMAP.get(hote, []) if x not in c]


def classer(msg, v, action, compte, ctx_marques):
    """("passe", raison) | ("attente", defi_permis, raison) | ("refuse", raison)."""
    _nom, adr, dom = R.adresse_from(msg)
    objet = entete(msg, "Subject")
    e, a = etat_defi(), S.apprentissage()
    if not adr or "@" not in adr:
        return ("attente", False, "sans_adresse")
    ea, ed = emp(adr), emp_domaine(dom)
    auth = R.lire_authentification(msg, confiance(compte))
    al = R.alignement(auth, dom)
    if ea in e["noire"] or (ed and ed in e["noire"]):
        return ("refuse", "liste_noire")
    if action == "signale" or (v.get("categorie", "sain") != "sain" and v.get("score", 0) >= S.reglages()["seuil_suspect"]):
        return ("attente", False, "suspect")       # douteux pour le filtre anti-arnaque : jamais de défi
    # liste du défi + liste blanche apprise du nettoyeur (« ce n'était pas une arnaque » : adresse ou « d:<domaine> »)
    # audit H2 : un contact connu ne passe que si son authentification est vérifiée ET alignée (« inconnu » = en
    # attente, sans défi : un From forgé ne profite plus de la liste) ; audit M9 : jamais par le seul domaine
    # d'une messagerie grand public
    # audit COU-2 : « domaine partagé » = messagerie grand public OU hébergeur multi-locataire (onmicrosoft.com…)
    partage = R.domaine_partage(dom)
    adresse_connue = any(ea in x for x in (e["liste"], a["liste_blanche"]))
    domaine_connu = bool(ed) and not partage and any(ed in x for x in (e["liste"], a["liste_blanche"]))
    if adresse_connue or domaine_connu:
        # adresse exacte : authentification alignée ; domaine entier : alignée ET DMARC pass (confiance forte)
        if (adresse_connue and al == "aligne") or (domaine_connu and R.confiance_forte(auth, dom)):
            return ("passe", "liste_blanche")
        return ("attente", False, "non_authentifie" if al == "inconnu" else "usurpe")
    # audit COU-2 : « service connu » (domaine d'une marque) = confiance forte, jamais un domaine partagé
    if R.confiance_forte(auth, dom) and any(R.domaine_de_marque(dom, m) for m in ctx_marques):
        return ("passe", "service_connu")
    propre = R.domaine_org(SV.domaine(compte.get("adresse", "")))
    if propre and R.domaine_org(dom) == propre and not R.domaine_partage(propre):
        return ("passe", "meme_domaine") if R.confiance_forte(auth, dom) else ("attente", False, "meme_domaine")
    auto = automatique(msg, adr, objet)
    if auto == "reponse_defi":
        return ("attente", False, auto)
    authentifie = al == "aligne" and auth.get("dmarc") != "fail"
    if auto:
        # audit COU-5 : le passe-droit « message automatique » (List-Id, Precedence bulk, noreply… : en-têtes que
        # l'expéditeur écrit librement) n'est accordé qu'APRÈS l'authentification ; sinon en attente, SANS défi
        if authentifie and reglages()["automatiques"] == "laisser":
            return ("passe", "automatique")
        return ("attente", False, auto if authentifie else "non_authentifie" if al == "inconnu" else "usurpe")
    if not authentifie:
        return ("attente", False, "non_authentifie" if al == "inconnu" else "usurpe")
    return ("attente", True, "")

# ------------------------------------------------------------------ boîtes : opérations du défi (IMAP, Gmail, Graph)
MOIS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
RE_LIST = re.compile(rb'^\((?P<f>[^)]*)\) (?P<d>"(?:[^"\\]|\\.)*"|NIL) (?P<n>.+)$')


def date_imap(t):
    g = time.gmtime(t)
    return f"{g.tm_mday:02d}-{MOIS[g.tm_mon - 1]}-{g.tm_year}"


def adresses(valeurs):
    return [a.strip().lower() for _n, a in getaddresses([str(x) for x in valeurs if x]) if "@" in a][:200]


def est_defi_envoye(h):
    return bool(RE_TAG.search(str(h.get("Subject", "") or ""))) or bool(h.get("X-IANPF-Defi")) \
        or str(h.get("Auto-Submitted", "") or "").lower() not in ("", "no")


class AdImap:
    def __init__(self, b, compte):
        self.b, self.compte, self.M = b, compte, b.M
        self._attente = None

    def dossiers(self):
        typ, d = self.M.list('""', "*")
        out = []
        for l in d or []:
            if not isinstance(l, bytes):
                continue
            m = RE_LIST.match(l)
            if m:
                n = m.group("n").strip()
                out.append(({x.lower() for x in m.group("f").decode("ascii", "replace").split()},
                            n.decode("utf-8", "replace") if n.startswith(b'"') else '"' + n.decode("utf-8", "replace") + '"'))
        return out

    def special(self, drapeau):
        return next((n for f, n in self.dossiers() if drapeau.lower() in f), None)

    def attente(self):
        if self._attente:
            return self._attente
        retenu = self.compte.get("attente_nom")
        n = retenu or nom_attente(self.compte)
        q = '"' + S.imap_utf7(n) + '"'
        if not self.b.existe(q):
            self.M.create(q)
            self.M.subscribe(q)
        if retenu != n:
            self.compte["attente_nom"] = n
            S.maj_compte(self.compte["id"], attente_nom=n)
        self._attente = q
        return q

    def nom(self, logique):
        return {"INBOX": "INBOX", "ATTENTE": self.attente(), "ARNAQUES": self.b.dossier,
                "CORBEILLE": self.special("\\Trash")}.get(logique)

    def deplacer(self, ref, vers):
        src, dst = self.nom(ref["dossier"]), self.nom(vers)
        if not src or not dst:
            raise S.ErreurFournisseur("dossier")
        self.b.selectionner(src)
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
            raise S.ErreurFournisseur("deplacement")
        nouveau = 0
        r = self.M.response("COPYUID")[1]
        if r and r[0]:
            try:
                nouveau = int(r[0].split()[-1])
            except (ValueError, IndexError):
                pass
        return {"dossier": vers, "uidvalidity": ref.get("uidvalidity"), "uid": nouveau}

    def marquer_lu(self, ref):
        try:
            self.b.selectionner(self.nom(ref["dossier"]))
            self.M.uid("STORE", str(ref["uid"]), "+FLAGS.SILENT", r"(\Seen)")
        except (imaplib.IMAP4.error, S.ErreurFournisseur, OSError):
            pass

    def _entetes(self, dossier, critere, champs, maxi):
        typ, _d = self.M.select(dossier, readonly=True)
        if typ != "OK":
            return []
        typ, d = self.M.uid("SEARCH", None, *critere)
        uids = (d[0] or b"").split()[-maxi:] if typ == "OK" and d else []
        out = []
        for i in range(0, len(uids), 200):
            lot = b",".join(uids[i:i + 200]).decode()
            typ, d = self.M.uid("FETCH", lot, f"(BODY.PEEK[HEADER.FIELDS ({' '.join(champs)})])")
            for x in d or []:
                if isinstance(x, tuple) and len(x) > 1:
                    out.append(email.message_from_bytes(x[1], policy=email.policy.compat32))
        return out

    def envoyes(self, depuis):
        n = self.special("\\Sent")
        if not n:
            return []
        out = []
        for h in self._entetes(n, ["SINCE", date_imap(depuis)], ["TO", "CC", "BCC", "SUBJECT", "AUTO-SUBMITTED", "X-IANPF-DEFI"], ENVOYES_MAX):
            if not est_defi_envoye(h):     # jamais nos propres défis (Gmail garde une copie des envois SMTP)
                out += adresses(h.get_all("To", []) + h.get_all("Cc", []) + h.get_all("Bcc", []))
        return out

    def lus(self, depuis):
        return [a for h in self._entetes("INBOX", ["SEEN", "SINCE", date_imap(depuis)], ["FROM"], LUS_MAX)
                for a in adresses(h.get_all("From", []))]

    def contacts(self):
        return []                         # IMAP : pas de carnet d'adresses

    def envoyer(self, brut, destinataire):
        envoyer_smtp(self.compte, brut, destinataire)

    def fin(self):
        try:
            self.b.selectionner("INBOX")
        except Exception:
            pass


class AdGmail:
    def __init__(self, b, compte):
        self.b, self.compte = b, compte
        self._attente = None

    def attente(self):
        if self._attente:
            return self._attente
        n = self.compte.get("attente_nom") or nom_attente(self.compte)
        lab = self.b.api("GET", "/labels").get("labels", [])
        t = next((l for l in lab if l.get("name") == n), None) or self.b.api(
            "POST", "/labels", {"name": n, "labelListVisibility": "labelShow", "messageListVisibility": "show"})
        if self.compte.get("attente_nom") != n:
            S.maj_compte(self.compte["id"], attente_nom=n)
        self._attente = t["id"]
        return self._attente

    def libelle(self, logique):
        return {"INBOX": "INBOX", "ATTENTE": self.attente(), "ARNAQUES": self.b.libelle}[logique]

    def deplacer(self, ref, vers):
        if vers == "CORBEILLE":
            self.b.api("POST", f"/messages/{ref['id']}/trash")          # corbeille : récupérable 30 jours
        else:
            de = ref.get("dossier", "INBOX")
            self.b.api("POST", f"/messages/{ref['id']}/modify", {"addLabelIds": [self.libelle(vers)],
                                                                  "removeLabelIds": [self.libelle(de)]})
        return {"id": ref["id"], "dossier": vers}

    def marquer_lu(self, ref):
        try:
            self.b.api("POST", f"/messages/{ref['id']}/modify", {"removeLabelIds": ["UNREAD"]})
        except S.ErreurFournisseur:
            pass

    def _entetes(self, q, champs, maxi):
        ids, page = [], ""
        while len(ids) < maxi:
            v = self.b.api("GET", "/messages?" + urllib.parse.urlencode({"q": q, "maxResults": 500, **({"pageToken": page} if page else {})}))
            ids += [m["id"] for m in v.get("messages", []) if re.fullmatch(r"[A-Za-z0-9]{1,64}", str(m.get("id", "")))]
            page = v.get("nextPageToken", "")
            if not page:
                break
        out = []
        for i in ids[:maxi]:
            q2 = urllib.parse.urlencode([("format", "metadata")] + [("metadataHeaders", c) for c in champs])
            h = self.b.api("GET", f"/messages/{i}?{q2}").get("payload", {}).get("headers", [])
            m = email.message.Message()
            for x in h:
                m[str(x.get("name", ""))[:60]] = str(x.get("value", ""))[:4000]
            out.append(m)
        return out

    def envoyes(self, depuis):
        jours = max(1, int((time.time() - depuis) / 86400))
        return [a for h in self._entetes(f"in:sent newer_than:{jours}d", ["To", "Cc", "Bcc", "Subject", "Auto-Submitted", "X-IANPF-Defi"], 500)
                if not est_defi_envoye(h) for a in adresses(h.get_all("To", []) + h.get_all("Cc", []) + h.get_all("Bcc", []))]

    def lus(self, depuis):
        jours = max(1, int((time.time() - depuis) / 86400))
        return [a for h in self._entetes(f"in:inbox is:read newer_than:{jours}d", ["From"], 500) for a in adresses(h.get_all("From", []))]

    def contacts(self):
        """Google People : SEULEMENT si la portée contacts.readonly a été accordée (pas demandée par défaut)."""
        if "contacts.readonly" not in self.compte.get("portees", ""):
            return []
        st, v = S.https_json("GET", "https://people.googleapis.com/v1/people/me/connections?personFields=emailAddresses&pageSize=1000",
                             jeton=S.jeton_acces(self.compte))
        if st != 200:
            return []
        return [str(e.get("value", "")).lower() for p in v.get("connections", []) for e in p.get("emailAddresses", []) if "@" in str(e.get("value", ""))]

    def envoyer(self, brut, destinataire):
        self.b.api("POST", "/messages/send", {"raw": base64.urlsafe_b64encode(brut).decode()})
        noter_envoi("gmail.googleapis.com", len(brut))

    def fin(self):
        pass


class AdGraph:
    def __init__(self, b, compte):
        self.b, self.compte = b, compte
        self._attente = None

    def attente(self):
        if self._attente:
            return self._attente
        n = self.compte.get("attente_nom") or nom_attente(self.compte)
        f = urllib.parse.quote(f"displayName eq '{n}'")
        v = self.b.api("GET", f"/mailFolders?$filter={f}").get("value", [])
        self._attente = v[0]["id"] if v else self.b.api("POST", "/mailFolders", {"displayName": n})["id"]
        if self.compte.get("attente_nom") != n:
            S.maj_compte(self.compte["id"], attente_nom=n)
        return self._attente

    def deplacer(self, ref, vers):
        dest = {"INBOX": "inbox", "ATTENTE": self.attente(), "ARNAQUES": self.b.dossier, "CORBEILLE": "deleteditems"}[vers]
        v = self.b.api("POST", f"/messages/{ref['id']}/move", {"destinationId": dest})
        return {"id": v.get("id", ref["id"]), "dossier": vers}

    def marquer_lu(self, ref):
        try:
            self.b.api("PATCH", f"/messages/{ref['id']}", {"isRead": True})
        except S.ErreurFournisseur:
            pass

    def _lister(self, url, maxi):
        out = []
        for _p in range(30):
            v = self.b.api("GET", url)
            out += v.get("value", [])
            url = v.get("@odata.nextLink", "")
            if not url or len(out) >= maxi:
                break
        return out[:maxi]

    def envoyes(self, depuis):
        d = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(depuis))
        q = urllib.parse.urlencode({"$select": "toRecipients,ccRecipients,bccRecipients,subject", "$filter": f"sentDateTime ge {d}", "$top": "100"})
        out = []
        for m in self._lister(f"/mailFolders/sentitems/messages?{q}", ENVOYES_MAX):
            if RE_TAG.search(str(m.get("subject", ""))):
                continue
            for r in m.get("toRecipients", []) + m.get("ccRecipients", []) + m.get("bccRecipients", []):
                a = str(r.get("emailAddress", {}).get("address", "")).lower()
                if "@" in a:
                    out.append(a)
        return out

    def lus(self, depuis):
        d = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(depuis))
        q = urllib.parse.urlencode({"$select": "from", "$filter": f"isRead eq true and receivedDateTime ge {d}", "$top": "100"})
        return [str(m.get("from", {}).get("emailAddress", {}).get("address", "")).lower()
                for m in self._lister(f"/mailFolders/inbox/messages?{q}", LUS_MAX) if "@" in str(m.get("from", {}))]

    def contacts(self):
        """Graph : SEULEMENT si Contacts.Read a été accordée (pas demandée par défaut)."""
        if "contacts.read" not in self.compte.get("portees", "").lower():
            return []
        return [str(e.get("address", "")).lower() for c in self._lister("/contacts?$select=emailAddresses&$top=100", 3000)
                for e in c.get("emailAddresses", []) if "@" in str(e.get("address", ""))]

    def envoyer(self, brut, destinataire):
        if "mail.send" not in self.compte.get("portees", "").lower() and not (self.compte.get("oauth") or {}).get("envoi"):
            raise S.ErreurFournisseur("envoi_non_autorise")
        st, _c = S.https("POST", self.b.BASE + "/sendMail", base64.b64encode(brut),
                         {"Authorization": "Bearer " + S.jeton_acces(self.compte), "Content-Type": "text/plain"})
        if st not in (200, 202):
            raise S.ErreurFournisseur("envoi", st)

    def fin(self):
        pass


def adaptateur(b, compte):
    return {"imap": AdImap, "gmail": AdGmail, "microsoft": AdGraph}[compte["type"]](b, compte)


def nom_attente(compte):
    lang = compte.get("langue") or S.conf_box().get("LANGUE", "fr")
    lang = lang if re.fullmatch(r"[a-z]{2}", str(lang)) else "fr"
    v = S.textes(lang).get("co.attente_nom", "")
    return v if isinstance(v, str) and S.RE_NOM_DOSSIER.fullmatch(v) and v.strip() == v else "IA-N - En attente"

# ------------------------------------------------------------------ envoi SMTP (compte de l'utilisateur)
def smtp_compte(compte):
    s = compte.get("smtp") or SV.serveur_smtp(compte.get("adresse", ""))
    return s if s and s.get("hote") and s.get("port") else None


def hote_de_confiance(compte, hote):
    """Serveur d'envoi auquel le mot de passe de la BOÎTE peut être présenté sans avoir été retapé : celui de la
    table officielle pour ce domaine, ou le serveur de réception (IMAP) du compte lui-même."""
    hote = str(hote or "").lower()
    off = SV.serveur_smtp(compte.get("adresse", ""))
    return bool(hote) and (hote == str((off or {}).get("hote", "")).lower()
                           or hote == str((compte.get("imap") or {}).get("hote", "")).lower())


def mdp_smtp(compte, s):
    """Audit RTE-3 : le mot de passe n'est présenté qu'au serveur pour lequel il a été donné. Serveur d'envoi
    choisi à la main (ni officiel, ni celui de réception) : mot de passe retapé pour CE serveur (« mdp_hote »)."""
    sec = S.lire_secret(compte)
    hote = str(s.get("hote", "")).lower()
    if s.get("mdp_hote"):
        if s["mdp_hote"] != hote or not sec.get("mot_de_passe_smtp"):
            raise S.ErreurFournisseur("mdp_requis")
        return sec["mot_de_passe_smtp"]
    if not hote_de_confiance(compte, hote):
        raise S.ErreurFournisseur("mdp_requis")
    return sec.get("mot_de_passe", "")


def noter_envoi(hote, octets, statut="ok"):
    """« Ce qui est envoyé » : serveur, nature, taille. JAMAIS le destinataire, l'objet ni le contenu."""
    S.ajouter_ligne("envois.jsonl", {"t": time.strftime("%Y-%m-%dT%H:%M:%S"), "methode": "SMTP" if "googleapis" not in hote else "POST",
                                     "hote": hote, "chemin": "défi humain (envoi par votre compte)", "statut": statut,
                                     "octets_envoyes": octets}, maxi=S.ENVOIS_MAX)


def envoyer_smtp(compte, brut, destinataire, delai=30):
    s = smtp_compte(compte)
    if not s:
        raise S.ErreurFournisseur("smtp_inconnu")
    if not S.hote_permis(s["hote"]):
        raise S.ErreurFournisseur("hote_refuse")
    ctx = S.ctx_tls_imap(compte)
    mdp = mdp_smtp(compte, s)
    ident = s.get("identifiant") or compte["adresse"]
    try:
        if s.get("tls", "ssl") == "ssl":
            c = smtplib.SMTP_SSL(s["hote"], int(s["port"]), context=ctx, timeout=delai)
        else:
            c = smtplib.SMTP(s["hote"], int(s["port"]), timeout=delai)
            c.ehlo()
            c.starttls(context=ctx)          # jamais d'identifiants en clair
            c.ehlo()
        with c:
            c.login(ident, mdp)
            refus = c.sendmail(compte["adresse"], [destinataire], brut)
        if refus:
            raise S.ErreurFournisseur("smtp_refuse")
    except smtplib.SMTPAuthenticationError:
        noter_envoi(s["hote"], len(brut), "refus_identifiants")
        raise S.ErreurFournisseur("smtp_identifiants") from None
    except (smtplib.SMTPException, OSError, ssl.SSLError) as e:
        noter_envoi(s["hote"], len(brut), "echec")
        raise S.ErreurFournisseur("smtp_" + ("certificat" if isinstance(e, ssl.SSLCertVerificationError) else "echec")) from None
    noter_envoi(s["hote"], len(brut))

# ------------------------------------------------------------------ courriel de défi
def textes_defi(lang):
    t = S.textes(lang)
    return t.get("co.defi.mail.objet", "Confirmez votre message"), t.get("co.defi.mail.corps", "{code}")


def composer_defi(compte, destinataire, code, langue, msg_origine, lien=None):
    """Texte sobre, sans lien (version gratuite), signé du nom du destinataire (réglable). Langue de l'expéditeur,
    sinon français ET anglais."""
    r = reglages()
    signature = (r["signature"] or compte.get("adresse", "")).strip()[:80]
    quand = time.strftime("%Y-%m-%d")
    langues = [langue] if langue in LANGUES_UE else ["fr", "en"]
    objets, corps = [], []
    for l in langues:
        o, c = textes_defi(l)
        objets.append(o)
        texte = c.format(code=code, signature=signature, date=quand)
        if lien:
            texte += "\n\n" + S.textes(l).get("co.defi.mail.lien", "{lien}").format(lien=lien)
        corps.append(texte)
    m = EmailMessage()
    m["From"] = compte["adresse"]
    m["To"] = destinataire
    m["Subject"] = f"[IA-N {code}] " + " / ".join(objets)
    m["Date"] = formatdate(localtime=True)
    m["Message-ID"] = make_msgid(domain=SV.domaine(compte["adresse"]) or "ianpf.local")
    mid = entete(msg_origine, "Message-ID")
    if re.fullmatch(r"<[^<>\s]{1,250}>", mid):
        m["In-Reply-To"] = mid
        m["References"] = mid
    m["Auto-Submitted"] = "auto-replied"            # RFC 3834 : un répondeur automatique ne répond pas à ceci
    m["X-Auto-Response-Suppress"] = "All"           # Exchange / Outlook : pas de réponse d'absence
    m["X-IANPF-Defi"] = "1"
    m.set_content(("\n\n— — —\n\n").join(corps) + "\n")
    if len(langues) == 1:                           # après set_content, qui efface les en-têtes Content-*
        m["Content-Language"] = langues[0]
    return m.as_bytes()

# ------------------------------------------------------------------ plafonds
# audit COU-20 : plafond par DOMAINE expéditeur (un domaine authentifié qui fait varier la partie locale épuisait le
# plafond quotidien global et privait de défi les vrais correspondants) et par BOÎTE, en plus du plafond global
PAR_DOMAINE_JOUR = 5
CODES_FAUX_MAX = 5            # audit COU-20 : défi invalidé après 5 réponses au code faux


def debit_permis(e, ea, r, maintenant=None, ed="", cid=""):
    t = maintenant or time.time()
    envois = [x for x in e["debit"] if t - x < 86400]
    if sum(1 for x in envois if t - x < 3600) >= r["par_heure"] or len(envois) >= r["par_jour"]:
        return False, "plafond"
    if t - e["debit_expediteur"].get(ea, 0) < r["par_expediteur_h"] * 3600:
        return False, "plafond_expediteur"
    if ed and sum(1 for x in e.get("debit_domaine", {}).get(ed, []) if t - x < 86400) >= PAR_DOMAINE_JOUR:
        return False, "plafond_domaine"
    if cid and sum(1 for x in e.get("debit_boite", {}).get(cid, []) if t - x < 86400) >= max(1, (r["par_jour"] * 2) // 3):
        return False, "plafond_boite"
    return True, ""


def noter_debit(e, ea, ed="", cid=""):
    t = time.time()
    e["debit"] = [x for x in e["debit"] if t - x < 86400] + [t]
    e["debit_expediteur"] = {k: v for k, v in e["debit_expediteur"].items() if t - v < 7 * 86400}
    e["debit_expediteur"][ea] = t
    for cle, val in (("debit_domaine", ed), ("debit_boite", cid)):
        d = {k: [x for x in v if t - x < 86400] for k, v in e.get(cle, {}).items()}
        if val:
            d[val] = d.get(val, []) + [t]
        e[cle] = {k: v for k, v in d.items() if v}

# ------------------------------------------------------------------ traitement d'un nouveau message (appelé par traiter)
def apres_analyse(b, compte, ref, brut, v, action):
    """Après le filtre anti-arnaque. Retourne (action, ref). Mode « non » : rien ne change."""
    r = reglages()
    if r["mode"] == "non" or brut is None or action in ("deplace", "echec_deplacement"):
        return action, ref
    if deja_libere(compte, ref):                       # remis en boîte par le défi lui-même : on n'y touche plus
        return action, ref
    if r["mode"] == "auto":
        demarrer_observation(compte)
    msg = email.message_from_bytes(brut[:512_000], policy=email.policy.default)
    objet = entete(msg, "Subject")
    if RE_TAG.search(objet) and reponse_defi(b, compte, ref, msg):
        return "defi_reponse", ref
    ctx_marques = S.contexte(compte)["marques"]
    c = classer(msg, v, action, compte, ctx_marques)
    if c[0] == "passe":
        return action, ref
    _n, adr, dom = R.adresse_from(msg)
    obs = en_observation(compte, r)
    defi_permis = c[0] == "attente" and c[1]
    raison = c[-1]
    e = etat_defi()
    ea = emp(adr) if adr else ""
    entree = {"id": secrets.token_hex(8), "compte": compte["id"], "t": time.strftime("%Y-%m-%dT%H:%M:%S"), "ts": time.time(),
              "emp": ea, "domaine": R.domaine_tronque(dom), "raison": raison, "refus": c[0] == "refuse",
              "prive": S.coffre().chiffrer({"adresse": adr, "message_id": entete(msg, "Message-ID")[:250]}, compte["id"])}
    texte = "\n".join(R.lire_message(brut[:2_000_000])["textes"])[:5000] if defi_permis else ""
    langue = langue_expediteur(msg, texte, dom) if defi_permis else ""
    if obs:                                          # rien n'est fait : on note ce qui AURAIT été fait
        permis, pr = debit_permis(e, ea, r, ed=emp_domaine(dom), cid=compte["id"]) if defi_permis else (False, raison)
        deja = defi_permis and any(x.get("emp") == ea and x["compte"] == compte["id"] and x.get("defi", {}).get("etat") == "aurait"
                                   for x in attente().values())
        entree.update(etat="observation", defi={"etat": "aurait" if (permis and not deja) else ("deja" if deja else "non:" + (pr or raison)),
                                                 "langue": langue})
        with S.VERROU:
            a = attente(); a[entree["id"]] = entree; sauver_attente(a)
        return action, ref
    ad = adaptateur(b, compte)
    try:
        ref = ad.deplacer(dict(ref, dossier=ref.get("dossier", "INBOX")), "ARNAQUES" if c[0] == "refuse" else "ATTENTE")
    finally:
        ad.fin()
    entree.update(ref=ref, etat="refuse" if c[0] == "refuse" else "attente", defi={"etat": "non:" + raison, "langue": langue})
    if defi_permis:
        entree["defi"] = envoyer_defi(ad, compte, adr, ea, langue, msg, e, r)
        sauver_etat(e)
    with S.VERROU:
        a = attente(); a[entree["id"]] = entree; sauver_attente(a)
    return ("refuse_defi" if c[0] == "refuse" else "attente"), ref


def envoyer_defi(ad, compte, adr, ea, langue, msg, e, r):
    """Un seul défi actif par expéditeur : un 2e message du même expéditeur rejoint le défi en cours."""
    for x in attente().values():
        d = x.get("defi", {})
        if x["compte"] == compte["id"] and x.get("emp") == ea and d.get("etat") == "envoye" and d.get("fin", 0) > time.time():
            return {"etat": "rattache", "code_h": d["code_h"], "fin": d["fin"], "langue": langue}
    ed = emp_domaine(R.adresse_from(msg)[2])
    permis, pourquoi = debit_permis(e, ea, r, ed=ed, cid=compte["id"])
    if not permis:
        return {"etat": "non:" + pourquoi, "langue": langue}
    code = nouveau_code()
    lien = jeton = None
    if r["lien"] == "portail":
        jeton = portail_jeton(compte, langue)
        lien = jeton["lien"] if jeton else None
    brut = composer_defi(compte, adr, code, langue, msg, lien)
    try:
        ad.envoyer(brut, adr)
    except S.ErreurFournisseur as x:
        return {"etat": "non:" + x.code, "langue": langue}
    noter_debit(e, ea, ed, compte["id"])
    d = {"etat": "envoye", "code_h": code_h(code), "fin": time.time() + VALIDITE_DEFI_S, "langue": langue, "envoye": time.time()}
    if jeton:
        d["jeton_h"] = jeton["jeton_h"]
    return d


def reponse_defi(b, compte, ref, msg):
    """Réponse au défi : même expéditeur, AUTHENTIFIÉ (aligné), code valable, délai non dépassé. Vrai = traitée."""
    _n, adr, dom = R.adresse_from(msg)
    m = RE_TAG.search(entete(msg, "Subject"))
    if not adr or not m:
        return False
    auth = R.lire_authentification(msg, confiance(compte))
    if R.alignement(auth, dom) != "aligne" or auth.get("dmarc") == "fail":
        return False
    # audit COU-20 : une réponse AUTOMATIQUE (absence du bureau qui recopie l'objet, accusé de réception…) ne vaut
    # jamais réponse au défi : il faut un humain
    if automatique(msg, adr, "") not in ("", "reponse_defi"):
        return False
    ea, ch = emp(adr), code_h(m.group(1))
    with S.VERROU:
        a = attente()
        en_cours = [(i, x) for i, x in a.items() if x["compte"] == compte["id"] and x.get("emp") == ea
                    and x.get("defi", {}).get("etat") in ("envoye", "rattache") and x.get("defi", {}).get("fin", 0) > time.time()
                    and x.get("etat") == "attente"]
        bon = any(x.get("defi", {}).get("code_h") == ch for _i, x in en_cours)
        if not bon:
            # audit COU-20 : réponses au code faux comptées ; au-delà de CODES_FAUX_MAX le défi ne vaut plus rien
            for i, x in en_cours:
                d = x["defi"]
                d["faux"] = d.get("faux", 0) + 1
                if d["faux"] >= CODES_FAUX_MAX:
                    d["etat"] = "invalide"
                    S.journal(f"défi : {compte['id']} défi invalidé après {d['faux']} codes faux")
            if en_cours:
                sauver_attente(a)
            return False
    liberer_expediteur(b, compte, ea, "defi")
    ad = adaptateur(b, compte)
    try:
        try:
            ad.deplacer(dict(ref, dossier=ref.get("dossier", "INBOX")), "CORBEILLE")   # suppression DOUCE de la réponse
        except (S.ErreurFournisseur, KeyError, imaplib.IMAP4.error):
            ad.marquer_lu(ref)                                                        # pas de corbeille : laissée, lue
    finally:
        ad.fin()
    return True


# un défi réussi ne libère PAS ce qui a été mis de côté pour une raison grave (usurpation de cette adresse, message
# douteux, réponse de défi non valable) : seule une décision de l'utilisateur le fait
RAISONS_GARDEES = ("usurpe", "suspect", "reponse_defi", "liste_noire")


def liberer_expediteur(b, compte, ea, source):
    """Tous les messages en attente de cet expéditeur reviennent en boîte de réception ; il entre en liste blanche."""
    ajouter_liste(ea, source)
    ad = adaptateur(b, compte)
    n = 0
    try:
        with S.VERROU:
            a = attente()
        for i, x in list(a.items()):
            if x["compte"] == compte["id"] and x.get("emp") == ea and x.get("etat") in ("attente", "refuse") and x.get("ref")                     and not (source == "defi" and x.get("raison") in RAISONS_GARDEES):
                noter_libere(compte, ad.deplacer(x["ref"], "INBOX"))
                n += 1
                with S.VERROU:
                    a2 = attente()
                    a2.pop(i, None)      # libéré : l'adresse chiffrée est effacée tout de suite
                    sauver_attente(a2)
    finally:
        ad.fin()
    return n

# ------------------------------------------------------------------ liste blanche / noire (empreintes seulement)
def ajouter_liste(empreinte_, source, noire=False):
    with S.VERROU:
        e = etat_defi()
        e["noire" if noire else "liste"][empreinte_] = {"t": time.time(), "source": source}
        (e["liste"] if noire else e["noire"]).pop(empreinte_, None)
        sauver_etat(e)


def construire_liste(b, compte, forcer=False):
    """Envoyés (12 mois, SPECIAL-USE \\Sent), contacts (si la portée le permet), expéditeurs déjà LUS et jamais
    signalés comme douteux. Empreintes salées seulement ; adresses oubliées aussitôt."""
    e = etat_defi()
    if not forcer and time.time() - e["construite"].get(compte["id"], 0) < LISTE_REFAITE_S:
        return None
    ad = adaptateur(b, compte)
    depuis = time.time() - 365 * 86400
    douteux = {x.get("expediteur_empreinte") for x in S.lire_lignes("journal.jsonl", 20000) if x.get("action") in ("deplace", "signale", "confirme")}
    propre = SV.domaine(compte.get("adresse", ""))
    n = {}
    try:
        for source, liste in (("envoyes", ad.envoyes(depuis)), ("contacts", ad.contacts()), ("lus", ad.lus(depuis))):
            for adr in set(liste):
                if adr == compte.get("adresse", "").lower() or (source == "lus" and RE_NOREPLY.match(adr.partition("@")[0])):
                    continue
                k = emp(adr)
                if source == "lus" and (k in douteux or k in e["noire"]):
                    continue
                if k not in e["liste"] or e["liste"][k].get("source") in ("envoyes", "contacts", "lus"):
                    e["liste"].setdefault(k, {"t": time.time(), "source": source})
                n[source] = n.get(source, 0) + 1
    finally:
        ad.fin()
    e["construite"][compte["id"]] = time.time()
    sauver_etat(e)
    return n

# ------------------------------------------------------------------ entretien (libération auto, résumé, purge)
def entretien(b, compte, maintenant=None):
    t = maintenant or time.time()
    r = reglages()
    if r["mode"] == "non":
        return
    dernier = compte.get("defi_entretien", 0)
    if t - dernier < ENTRETIEN_S and maintenant is None:
        return
    S.maj_compte(compte["id"], defi_entretien=t)
    compte["defi_entretien"] = t
    try:
        construire_liste(b, compte)
    except (S.ErreurFournisseur, imaplib.IMAP4.error, OSError, KeyError, ValueError) as x:
        S.journal("défi : liste blanche non construite :", getattr(x, "code", type(x).__name__))
    ad = adaptateur(b, compte)
    try:
        a = attente()
        for i, x in list(a.items()):
            if x["compte"] != compte["id"]:
                continue
            age = t - x.get("ts", t)
            if x.get("etat") == "attente" and r["liberation_jours"] and age > r["liberation_jours"] * 86400 and x.get("ref"):
                try:
                    noter_libere(compte, ad.deplacer(x["ref"], "INBOX"))
                    a.pop(i)
                except (S.ErreurFournisseur, imaplib.IMAP4.error, OSError):
                    pass
            elif age > CONSERVATION_JOURS * 86400:
                a.pop(i)                       # message laissé dans « En attente » ; l'adresse chiffrée est effacée
        with S.VERROU:
            frais = attente()
            sauver_attente({k: v for k, v in frais.items() if k in a or v["compte"] != compte["id"]})
    finally:
        ad.fin()
    if r["resume_courriel"] == "oui" and compte.get("defi_resume_jour") != S.jour(t):
        try:
            if envoyer_resume(b, compte):
                S.maj_compte(compte["id"], defi_resume_jour=S.jour(t))
        except S.ErreurFournisseur as x:
            S.journal("défi : résumé non envoyé :", x.code)


def purger(jours=CONSERVATION_JOURS):
    """RGPD, chaque jour, MÊME défi désactivé : entrées « en attente » / « observation » et adresses chiffrées de plus
    de 30 jours effacées (les messages restent dans le dossier de la boîte) ; entrées des comptes retirés effacées."""
    limite, comptes_ = time.time() - jours * 86400, set(S.comptes())
    with S.VERROU:
        a = attente()
        sauver_attente({k: v for k, v in a.items() if v.get("ts", 0) >= limite and v.get("compte") in comptes_})
        e = etat_defi()
        e["liberes"] = {c: l for c, l in e["liberes"].items() if c in comptes_}
        e["construite"] = {c: t for c, t in e["construite"].items() if c in comptes_}
        e["debit_expediteur"] = {k: t for k, t in e["debit_expediteur"].items() if t >= time.time() - 7 * 86400}
        sauver_etat(e)


def envoyer_resume(b, compte):
    """Résumé quotidien (facultatif) envoyé à la boîte ELLE-MÊME par son propre compte (jamais à une autre adresse)."""
    en = [x for x in attente().values() if x["compte"] == compte["id"] and x.get("etat") == "attente"]
    if not en:
        return False
    lang = compte.get("langue") or S.conf_box().get("LANGUE", "fr")
    t = S.textes(lang)
    lignes = [t.get("co.defi.resume.intro", "{n}").format(n=len(en), dossier=compte.get("attente_nom") or nom_attente(compte)), ""]
    for x in sorted(en, key=lambda x: x["ts"])[:100]:
        try:
            adr = S.coffre().dechiffrer(x["prive"], compte["id"]).get("adresse", "?")
        except Exception:
            adr = "?"
        lignes.append(f"  {x['t'][:16].replace('T', ' ')}  {adr}")
    lignes += ["", t.get("co.defi.resume.fin", "")]
    m = EmailMessage()
    m["From"] = m["To"] = compte["adresse"]
    m["Subject"] = t.get("co.defi.resume.objet", "IA-N : {n}").format(n=len(en))
    m["Date"] = formatdate(localtime=True)
    m["Auto-Submitted"] = "auto-generated"
    m["X-IANPF-Defi"] = "resume"
    m.set_content("\n".join(lignes) + "\n")
    adaptateur(b, compte).envoyer(m.as_bytes(), compte["adresse"])
    return True

# ------------------------------------------------------------------ variante « lien Je confirme » (portail, service facultatif)
def portail_conf():
    """URL du portail et clé du site : remises au service SEULEMENT quand le service facultatif est relié et que la
    route existe (COURRIER_DEFI_PORTAIL_URL dans /run/ianpf-courrier/conf, credential « courrier-defi-portail »)."""
    if not ROUTE_PORTAIL_PUBLIEE:
        return None
    url = S.conf_box().get("COURRIER_DEFI_PORTAIL_URL", "")
    if not re.fullmatch(r"https://[A-Za-z0-9.-]{3,253}", url):
        return None
    try:
        cle = open(os.path.join(os.environ.get("CREDENTIALS_DIRECTORY", "/nonexistent"), "courrier-defi-portail"), encoding="utf-8").read().strip()
    except OSError:
        return None
    return (url, cle) if re.fullmatch(r"[A-Za-z0-9_-]{20,200}", cle) else None


def https_portail(methode, chemin, donnees, conf):
    """HTTPS vers le SEUL portail configuré : TLS vérifié, aucune redirection, réponse bornée, appel noté."""
    url, cle = conf
    corps = json.dumps(donnees).encode() if donnees is not None else None
    req = urllib.request.Request(url + chemin, data=corps, method=methode,
                                 headers={"Authorization": "Bearer " + cle, "Content-Type": "application/json",
                                          "User-Agent": "IA-N-Pare-feu-courrier/1"})
    statut, v = -1, {}
    try:
        with S.OUVREUR.open(req, timeout=20) as rep:
            statut = rep.status
            v = json.loads(rep.read(200_000).decode("utf-8") or "{}")
    except urllib.error.HTTPError as x:
        statut = x.code
    except (urllib.error.URLError, OSError, ValueError):
        pass
    finally:
        S.ajouter_ligne("envois.jsonl", {"t": time.strftime("%Y-%m-%dT%H:%M:%S"), "methode": methode, "hote": urllib.parse.urlsplit(url).hostname,
                                         "chemin": CHEMIN_API_PORTAIL + "/…", "statut": statut, "octets_envoyes": len(corps or b"")}, maxi=S.ENVOIS_MAX)
    return statut, v if isinstance(v, dict) else {}


def portail_jeton(compte, langue):
    """Jeton aléatoire ; le portail ne reçoit que son EMPREINTE, une échéance et une langue d'affichage : aucune
    adresse, aucun objet, aucun contenu. Le lien contient le jeton en clair (seul le destinataire du défi le voit)."""
    conf = portail_conf()
    if not conf:
        return None
    jeton = secrets.token_urlsafe(24)
    jh = hashlib.sha256(jeton.encode()).hexdigest()
    st, v = https_portail("POST", CHEMIN_API_PORTAIL + "/jetons",
                          {"v": 1, "jeton_h": jh, "expire": int(time.time() + VALIDITE_DEFI_S), "langue": langue or "fr"}, conf)
    if st != 201:
        return None
    return {"lien": conf[0] + "/confirmer/" + jeton, "jeton_h": jh}


def portail_confirmes(b, compte):
    """Libère les expéditeurs dont le jeton a été confirmé sur le portail (sondage, au plus une fois par entretien)."""
    conf = portail_conf()
    if not conf:
        return 0
    en = {x["defi"]["jeton_h"]: x for x in attente().values() if x["compte"] == compte["id"] and x.get("defi", {}).get("jeton_h")}
    if not en:
        return 0
    st, v = https_portail("POST", CHEMIN_API_PORTAIL + "/confirmes", {"v": 1, "jetons_h": sorted(en)[:500]}, conf)
    n = 0
    for jh in (v.get("confirmes") or []) if st == 200 else []:
        if jh in en:
            liberer_expediteur(b, compte, en[jh]["emp"], "defi")
            n += 1
    return n

# ------------------------------------------------------------------ requêtes de l'interface (validées, via le service root)
OPS = {"defi_etat": [], "defi_reglages": list(DEFAUTS), "defi_decision": ["entree", "choix"],
       "defi_liste": ["operation", "adresse", "source", "compte"], "defi_smtp": ["compte", "hote", "port", "tls", "identifiant", "mot_de_passe"]}
# sensibles (code à 6 chiffres) : tout ce qui change un réglage ou AFFAIBLIT le filtre (ajouter à la liste blanche,
# donner un serveur d'envoi) ; « libérer / accepter / refuser » un message précis et « retirer » restent en un clic
OPS_SENSIBLES = {"defi_reglages", "defi_smtp"}


def sensible(op, p):
    return op in OPS_SENSIBLES or (op == "defi_liste" and isinstance(p, dict) and p.get("operation") in ("ajouter", "reconstruire"))         or (op == "defi_decision" and isinstance(p, dict) and p.get("choix") == "accepter")   # audit RTE-6 : liste blanche


def valider(op, p):
    if op not in OPS or not isinstance(p, dict):
        raise ValueError("parametre")
    if op == "defi_reglages":
        out = {}
        for k, d in DEFAUTS.items():
            v = p.get(k, d)
            if isinstance(d, int):
                if not isinstance(v, int) or isinstance(v, bool):
                    raise ValueError("parametre")
            elif not isinstance(v, str):
                raise ValueError("parametre")
            out[k] = v
        bornes = {"par_heure": (1, 60), "par_jour": (1, 500), "par_expediteur_h": (1, 720), "liberation_jours": (0, 60)}
        if any(not lo <= out[k] <= hi for k, (lo, hi) in bornes.items()) or out["par_heure"] > out["par_jour"]:
            raise ValueError("parametre")
        if out["mode"] not in MODES or out["automatiques"] not in ("laisser", "attente") or out["resume_courriel"] not in ("oui", "non") \
                or out["lien"] not in ("non", "portail"):
            raise ValueError("parametre")
        if len(out["signature"]) > 80 or (out["signature"] and not re.fullmatch(r"[^\x00-\x1f\x7f]{1,80}", out["signature"])):
            raise ValueError("parametre")
        return out
    out = {}
    for k in OPS[op]:
        v = p.get(k, "")
        if k == "port":
            if not isinstance(v, int) or isinstance(v, bool) or not 1 <= v <= 65535:
                raise ValueError("parametre")
        elif not isinstance(v, str) or len(v) > 300:
            raise ValueError("parametre")
        out[k] = v
    regles = {"entree": lambda v: re.fullmatch(r"[0-9a-f]{16}", v), "choix": lambda v: v in ("liberer", "accepter", "refuser"),
              "operation": lambda v: v in ("ajouter", "retirer", "refuser", "reconstruire", "vider_source"),
              "adresse": lambda v: v == "" or S.RE_COURRIEL.fullmatch(v) or re.fullmatch(r"@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}", v),
              "source": lambda v: v == "" or v in SOURCES, "compte": lambda v: v == "" or S.RE_COMPTE.fullmatch(v),
              "hote": lambda v: SV.hote_valable(v), "tls": lambda v: v in ("ssl", "starttls"),
              "identifiant": lambda v: v == "" or S.RE_IMPRIMABLE.fullmatch(v)}
    for k, v in out.items():
        if k in regles and not regles[k](v):
            raise ValueError("parametre")
    if op == "defi_liste" and out["operation"] in ("ajouter", "retirer", "refuser") and not out["adresse"]:
        raise ValueError("parametre")
    if op in ("defi_smtp",) and not out["compte"]:
        raise ValueError("parametre")
    return out


def entree_visible(x):
    """Pour l'interface (titulaire de la boîte) : adresse déchiffrée, domaine tronqué, état du défi ; jamais le code."""
    try:
        adr = S.coffre().dechiffrer(x["prive"], x["compte"]).get("adresse", "")
    except Exception:
        adr = ""
    d = x.get("defi", {})
    return {"id": x["id"], "t": x["t"], "compte": x["compte"], "adresse": adr, "domaine": x.get("domaine", ""), "etat": x.get("etat"),
            "raison": x.get("raison", ""), "defi": d.get("etat", ""), "langue": d.get("langue", "")}


def etat_interface():
    r, e = reglages(), etat_defi()
    a = sorted(attente().values(), key=lambda x: -x.get("ts", 0))
    sources = {}
    for v in e["liste"].values():
        sources[v.get("source", "?")] = sources.get(v.get("source", "?"), 0) + 1
    t = time.time()
    return {"reglages": r, "attente": [entree_visible(x) for x in a if x.get("etat") in ("attente", "refuse")][:300],
            "observation": [entree_visible(x) for x in a if x.get("etat") == "observation"][:300],
            "liste": sources, "noire": len(e["noire"]),
            "debit": {"heure": sum(1 for x in e["debit"] if t - x < 3600), "jour": sum(1 for x in e["debit"] if t - x < 86400)},
            "comptes": {cid: {"observation_jusqu": c.get("defi_obs_jusqu", 0), "smtp": bool(smtp_compte(c)) if c["type"] == "imap" else
                              (c["type"] == "gmail" or "mail.send" in c.get("portees", "").lower() or bool((c.get("oauth") or {}).get("envoi"))),
                              "attente_nom": c.get("attente_nom", "")}
                        for cid, c in S.comptes().items()},
            "portail": bool(portail_conf())}


def avec_boite(cid, fn):
    compte = S.comptes().get(cid)
    if not compte:
        raise S.ErreurFournisseur("compte_inconnu")
    b = S.boite(compte)
    try:
        b.connecter()
        return fn(b, compte)
    finally:
        b.fermer()


def executer(op, p):
    if op == "defi_etat":
        return {"defi": etat_interface()}
    if op == "defi_reglages":
        avant = reglages()
        S.ecrire_json("defi_reglages.json", p)
        if p["mode"] == "auto" and avant["mode"] != "auto":
            for cid in S.comptes():                     # (re)passage en « auto » : 7 jours d'observation d'abord
                S.maj_compte(cid, defi_obs_jusqu=time.time() + OBSERVATION_JOURS * 86400)
        return {"reglages": reglages()}
    if op == "defi_smtp":
        c = S.comptes().get(p["compte"])
        if not c or c["type"] != "imap":
            raise S.ErreurFournisseur("compte_inconnu")
        if not S.hote_permis(p["hote"]):
            raise S.ErreurFournisseur("hote_refuse")
        hote = p["hote"].lower()
        smtp = {"hote": hote, "port": p["port"], "tls": p["tls"], "identifiant": p["identifiant"]}
        mdp = "".join(str(p.get("mot_de_passe", "")).split())
        avant = c.get("smtp") or {}
        sec = S.lire_secret(c)
        if mdp:                                  # mot de passe retapé : lié à CE serveur seulement
            S.ecrire_secret(c, {**sec, "mot_de_passe_smtp": mdp})
            smtp["mdp_hote"] = hote
        elif avant.get("mdp_hote") == hote and sec.get("mot_de_passe_smtp"):
            smtp["mdp_hote"] = hote              # même serveur qu'avant : la liaison reste
        elif not hote_de_confiance(c, hote):
            raise S.ErreurFournisseur("mdp_requis")   # audit RTE-3 : nouveau serveur = mot de passe à retaper
        S.maj_compte(c["id"], smtp=smtp)
        return {"smtp": True}
    if op == "defi_liste":
        o, adr = p["operation"], p["adresse"].strip().lower()
        k = emp_domaine(adr[1:]) if adr.startswith("@") else (emp(adr) if adr else "")
        if o == "ajouter":
            ajouter_liste(k, "manuel")
        elif o == "refuser":
            ajouter_liste(k, "manuel", noire=True)
        elif o == "retirer":
            with S.VERROU:
                e = etat_defi(); e["liste"].pop(k, None); e["noire"].pop(k, None); sauver_etat(e)
        elif o == "vider_source":
            with S.VERROU:
                e = etat_defi()
                e["liste"] = {x: v for x, v in e["liste"].items() if v.get("source") != p["source"]}
                if p["source"] in ("envoyes", "contacts", "lus"):
                    e["construite"] = {}
                sauver_etat(e)
        elif o == "reconstruire":
            n = {}
            for cid in ([p["compte"]] if p["compte"] else list(S.comptes())):
                n[cid] = avec_boite(cid, lambda b, c: construire_liste(b, c, forcer=True))
            return {"reconstruit": n}
        return {"liste": etat_interface()["liste"]}
    if op == "defi_decision":
        x = attente().get(p["entree"])
        if not x:
            raise S.ErreurFournisseur("entree_inconnue")
        if x.get("etat") == "observation":
            with S.VERROU:
                a = attente(); a.pop(p["entree"], None); sauver_attente(a)
            if p["choix"] in ("accepter", "refuser"):
                ajouter_liste(x["emp"], "manuel", noire=p["choix"] == "refuser")
            return {"fait": p["choix"]}

        def faire(b, compte):
            if p["choix"] == "accepter":
                return liberer_expediteur(b, compte, x["emp"], "manuel")
            ad = adaptateur(b, compte)
            try:
                if p["choix"] == "liberer":
                    noter_libere(compte, ad.deplacer(x["ref"], "INBOX"))
                    with S.VERROU:
                        a = attente(); a.pop(p["entree"], None); sauver_attente(a)
                    return 1
                ajouter_liste(x["emp"], "manuel", noire=True)          # « toujours refuser » : rangé, jamais supprimé
                n = 0
                with S.VERROU:
                    a = attente()
                for i, y in a.items():
                    if y["compte"] == compte["id"] and y.get("emp") == x["emp"] and y.get("etat") == "attente" and y.get("ref"):
                        y["ref"] = ad.deplacer(y["ref"], "ARNAQUES")
                        y["etat"] = "refuse"
                        n += 1
                with S.VERROU:
                    frais = attente(); frais.update({i: y for i, y in a.items() if i in frais}); sauver_attente(frais)
                return n
            finally:
                ad.fin()
        return {"fait": p["choix"], "messages": avec_boite(x["compte"], faire)}
    raise ValueError("parametre")
