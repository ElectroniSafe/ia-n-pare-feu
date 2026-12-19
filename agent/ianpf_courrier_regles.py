#!/usr/bin/env python3
# IA-N Pare-feu — nettoyeur de boîtes mail : RÈGLES ANTI-ARNAQUE (testables seules, sans réseau ni root).
#
# Entrée : un message brut (octets RFC 5322) + un contexte (marques, listes locales, liste blanche,
# serveurs d'authentification de confiance, résultats Rspamd / ClamAV déjà calculés, fonction d'OCR).
# Sortie : un verdict {score, categorie, raisons, protege, ...}. AUCUNE connexion réseau ici :
# les images distantes ne sont jamais téléchargées, les liens jamais suivis, aucune requête DNS.
#
# Score combiné (documenté dans docs/NETTOYEUR-MAIL.md, § « Score ») :
#   virus (ClamAV)                                   -> 100, catégorie « virus »
#   Rspamd                                           -> score Rspamd x 0,6, borné à [-3 ; +8]
#   marque citée, domaine d'expéditeur sans rapport  -> nom d'expéditeur +6 | image (OCR, alt, fichier) +5
#                                                       | objet +2 | corps seul +1 (on garde le plus fort)
#   + liens vers des domaines sans rapport avec la marque citée (position forte)          +3
#   marque citée, bon domaine mais authentification NON alignée (SPF/DKIM/DMARC)         +10 (usurpation)
#   lien vers un domaine des listes de menaces de la box                                  +8
#   texte du lien qui montre un autre domaine que la vraie destination                     +3
#   lien vers une adresse IP / punycode / raccourcisseur / « @ » dans l'adresse           +2 / +1 / +1 / +2
#   corps presque entièrement en images (texte visible < 150 caractères)                  +3
#   « Fw: / TR: … » sans In-Reply-To / References ni historique cité                      +3
#   nom d'expéditeur fait seulement de ponctuation (« . . . ») +3 ; vide +1
#   Reply-To vers un autre domaine que l'expéditeur                                        +1
#   motif « kit » : au moins 3 des 4 signes de structure (Fw sans historique, nom en
#   ponctuation, corps en images, gros lien externe)                                       +2
#   liste blanche (« ce n'était pas une arnaque ») -> score 0, protégé, SAUF lien des listes de menaces ou vers une
#     adresse IP (audit COU-19 : compte d'un fournisseur habituel piraté)
#   marque citée ET domaine légitime ET authentification FORTE (alignée + DMARC pass) -> score 0, protégé, SAUF si
#     les autres signes (Rspamd, liens, structure) atteignent à eux seuls le seuil « suspect » (audit COU-2). Jamais pour
#     une messagerie grand public ni un hébergeur multi-locataire (gmail.com, onmicrosoft.com… : n'importe qui y écrit)
#   message analysé seulement en partie (trop gros, MIME trop profond, partie illisible, délai) -> jamais « sain » :
#     catégorie « non_analyse », signalé (audit COU-6 / COU-8)
# Seuils (réglables) : >= 10 « arnaque » (déplacé), >= 6 « suspect » (signalé seulement).
#
# OCR : Tesseract (Apache-2.0), langues fra+eng, plafonds pour petite machine (voir PLAFONDS_OCR).
# Licence : GPL-3.0-or-later
import email, email.policy, hashlib, html, html.parser, io, ipaddress, json, os, re, subprocess, time, unicodedata
from email.utils import getaddresses, parseaddr
from urllib.parse import urlsplit

# audit COU-6 : la structure et les parties texte/HTML sont TOUJOURS analysées (bornées), quelle que soit la taille des
# pièces jointes ; au-delà de TAILLE_MAX_MESSAGE seuls les en-têtes sont lus et le message est « non analysé ».
TAILLE_MAX_MESSAGE = 25 * 1024 * 1024
TEXTE_MAX = 200_000                       # caractères de texte gardés pour l'analyse (par partie)
CORPS_MAX = 400_000                       # audit COU-3 : texte total gardé, toutes parties confondues
PARTIES_MAX = 500                         # audit COU-1 / COU-8 : parties MIME examinées au plus
PROFONDEUR_MAX = 50                       # audit COU-1 : imbrication MIME au-delà = non analysé (Postfix refuse > 100)
ENTETE_AR_MAX = 4000                      # audit COU-3 : Authentication-Results tronqué avant toute expression
HISTORIQUE_MAX = 20_000                   # audit COU-3 : historique cité cherché dans le début du corps seulement
DELAI_ANALYSE_S = 20.0                    # audit COU-3 : délai par message (vérifié entre les étapes de l'analyse)
LIENS_MAX = 200
SEUIL_ARNAQUE = 10.0
SEUIL_SUSPECT = 6.0
TEXTE_COURT = 150                         # « corps presque entièrement en images »
PLAFONDS_OCR = {"images": 3, "octets": 1_500_000, "pixels": 4_000_000, "cote_max": 1600,
                "cote_min": (120, 40), "delai_image": 6.0, "delai_total": 12.0}
RACCOURCISSEURS = {"bit.ly", "tinyurl.com", "t.co", "cutt.ly", "is.gd", "rebrand.ly", "shorturl.at", "t.ly",
                   "ow.ly", "buff.ly", "rb.gy", "s.id", "tiny.cc", "lnkd.in", "goo.gl", "bitly.com"}
# préfixes « transféré » de l'objet (24 langues de l'UE et usages courants)
RE_TRANSFERT = re.compile(r"^\s*(fw|fwd|tr|wg|rv|i|vs|enc|doorst|fs|vl|vb|pd|pr|prosl|továbbítás|továbbítva|"
                          r"πρθ|προώθηση|пр|препр|fwd?\s*\d*|transf)\s*[:：]", re.I)
# historique cité d'un vrai transfert (clients de messagerie courants, plusieurs langues)
# audit COU-3 : l'ancienne expression (« -{2,}\s*( … ) » et « (^|\n)\s*… ») se rejouait depuis chaque tiret ou chaque
# retour à la ligne : temps QUADRATIQUE (32 Ko de tirets = 114 s, service figé). Version LINÉAIRE : une ligne à la fois
# (lignes tronquées à 300 caractères, HISTORIQUE_MAX caractères au plus), début de trait ancré (pas de tiret avant),
# longueurs bornées, aucun « \s » qui franchit une ligne.
RE_HISTO_TRAIT = re.compile(
    r"(?<!-)-{2,40}[ \t]{0,10}(forwarded message|original message|message transf[ée]r[ée]|message d'origine|"
    r"weitergeleitete nachricht|urspr[üu]ngliche nachricht|messaggio inoltrato|messaggio originale|mensaje reenviado|"
    r"mensaje original|mensagem encaminhada|doorgestuurd bericht|oorspronkelijk bericht|wiadomo[śs][ćc] przekazana)"
    r"[ \t]{0,10}-{2}", re.I)
RE_HISTO_DE = re.compile(r"^[ \t>]{0,20}(de|from|von|da|van|od)[ \t]{0,10}:", re.I)
RE_HISTO_ENVOYE = re.compile(r"^[ \t>]{0,20}(envoy[ée]|sent|date|gesendet|inviato|enviado|verzonden|wys[łl]ano)[ \t]{0,10}:", re.I)


def historique_cite(corps):
    """Vrai si le corps contient l'historique d'un vrai transfert. Temps linéaire, entrée bornée (audit COU-3)."""
    lignes = [l[:300] for l in str(corps)[:HISTORIQUE_MAX].split("\n")]
    for i, l in enumerate(lignes):
        if "--" in l and RE_HISTO_TRAIT.search(l):
            return True
        if RE_HISTO_DE.match(l) and i + 1 < len(lignes) and RE_HISTO_ENVOYE.match(lignes[i + 1]):
            return True
    return False
RE_PONCTUATION = re.compile(r"^[\s\W_]+$", re.U)
RE_URL_TEXTE = re.compile(r"\bhttps?://[^\s<>\"')\]]{3,2000}", re.I)
RE_DOMAINE_TEXTE = re.compile(r"\b((?:[a-z0-9-]{1,63}\.)+[a-z]{2,24})\b", re.I)
RE_BOUTON = re.compile(r"(r[ée]pond|particip|commenc|acc[ée]d|clique|cliqu|recevoir|r[ée]cup[ée]r|valid|confirm|"
                       r"sondage|survey|start|claim|get|v[ée]rifi|mettre [àa] jour|update|payer|pay|regler|r[ée]gler)", re.I)

# ------------------------------------------------------------------ texte
def sans_accent(t):
    t = unicodedata.normalize("NFKD", str(t))
    return "".join(c for c in t if not unicodedata.combining(c)).lower()


def normaliser_espaces(t):
    return re.sub(r"\s+", " ", t).strip()


class HtmlVersTexte(html.parser.HTMLParser):
    """Texte visible, liens (destination + texte affiché), images (src, alt, taille annoncée)."""
    IGNORES = {"script", "style", "head", "title", "noscript", "template"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.morceaux, self.liens, self.images, self._ignore, self._lien = [], [], [], 0, None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag in self.IGNORES:
            self._ignore += 1
        elif tag == "a" and a.get("href") and len(self.liens) < LIENS_MAX:
            self._lien = {"href": a["href"][:2000], "texte": "", "image": False, "style": a.get("style", "")[:300]}
            self.liens.append(self._lien)
        elif tag == "img":
            self.images.append({"src": a.get("src", "")[:2000], "alt": a.get("alt", "")[:300],
                                "largeur": a.get("width", ""), "hauteur": a.get("height", "")})
            if self._lien is not None:
                self._lien["image"] = True
        elif tag in ("br", "p", "div", "tr", "li", "h1", "h2", "h3", "td", "table"):
            self.morceaux.append("\n")

    def handle_endtag(self, tag):
        if tag in self.IGNORES and self._ignore:
            self._ignore -= 1
        elif tag == "a":
            self._lien = None

    def handle_data(self, d):
        if self._ignore:
            return
        self.morceaux.append(d)
        if self._lien is not None and len(self._lien["texte"]) < 300:
            self._lien["texte"] += d

    def texte(self):
        return "".join(self.morceaux)[:TEXTE_MAX]


def entete(msg, nom):
    """Valeur d'un en-tête, TOLÉRANTE (audit COU-1) : un en-tête mal formé (« Reply-To: " », groupe vide suivi de
    @domaine…) faisait lever IndexError / AttributeError à la bibliothèque email et arrêtait la surveillance de la
    boîte. Repli sur la valeur brute, jamais d'exception."""
    try:
        return str(msg.get(nom, "") or "")
    except Exception:
        try:
            for k, v in msg.raw_items():
                if k.lower() == nom.lower():
                    return re.sub(r"\r?\n[ \t]", " ", str(v))[:4000]
        except Exception:
            pass
        return ""


def entetes_tous(msg, nom):
    """Toutes les valeurs d'un en-tête, dans l'ordre du message (le plus haut d'abord), tolérant (brut si besoin)."""
    try:
        return [str(x) for x in (msg.get_all(nom) or [])]
    except Exception:
        try:
            return [re.sub(r"\r?\n[ \t]", " ", str(v)) for k, v in msg.raw_items() if k.lower() == nom.lower()]
        except Exception:
            return []


def adresse_entete(msg, nom):
    """(nom affiché, adresse) d'un en-tête d'adresse, sans jamais lever d'exception (audit COU-1)."""
    try:
        n, a = parseaddr(entete(msg, nom))
        return str(n), str(a)
    except Exception:
        return "", ""


def _decoder(part):
    try:
        c = part.get_content()
    except Exception:          # audit COU-1 : tout défaut de décodage -> octets bruts, jamais d'arrêt
        b = part.get_payload(decode=True) or b""
        c = b.decode("utf-8", "replace") if isinstance(b, bytes) else str(b)
    return c if isinstance(c, str) else (c.decode("utf-8", "replace") if isinstance(c, bytes) else "")


def _parties(msg, incomplet):
    """Parties feuilles, parcours ITÉRATIF borné (audit COU-1 : 1000 niveaux imbriqués = RecursionError dans walk()) :
    au-delà de PROFONDEUR_MAX niveaux ou de PARTIES_MAX parties, le reste n'est pas lu et le message est « non analysé »."""
    pile, n = [(msg, 0)], 0
    while pile:
        part, prof = pile.pop()
        if prof > PROFONDEUR_MAX:
            incomplet.add("mime_profond"); continue
        try:
            multi = part.is_multipart()
            enfants = part.get_payload() if multi else None
        except Exception:
            incomplet.add("partie_illisible"); continue
        if multi:
            if isinstance(enfants, list):
                pile.extend((e, prof + 1) for e in reversed(enfants))
            continue
        n += 1
        if n > PARTIES_MAX:
            incomplet.add("parties_trop_nombreuses"); break
        yield part


def lire_message(brut, fin=None):
    """Découpe le message : en-têtes utiles, texte visible, liens, images (octets bornés). « incomplet » : ce qui n'a
    pas pu être lu (jamais compté comme « propre », audit COU-6 / COU-8). fin : échéance (time.monotonic())."""
    incomplet = set()
    if len(brut) > TAILLE_MAX_MESSAGE:
        incomplet.add("taille")
        i = brut.find(b"\r\n\r\n")
        i = brut.find(b"\n\n") if i < 0 else i
        brut = brut[:i if 0 <= i < 512_000 else 512_000] + b"\r\n\r\n"
    try:
        msg = email.message_from_bytes(brut, policy=email.policy.default)
    except RecursionError:
        # audit COU-1 : l'analyseur de la bibliothèque email est récursif (1000 niveaux MIME = RecursionError) ->
        # en-têtes seuls, message « non analysé »
        incomplet.add("mime_profond")
        i = brut.find(b"\r\n\r\n")
        i = brut.find(b"\n\n") if i < 0 else i
        msg = email.message_from_bytes(brut[:i if 0 <= i < 512_000 else 512_000] + b"\r\n\r\n", policy=email.policy.default)
    m = {"entetes": msg, "textes": [], "html_textes": [], "liens": [], "images_html": [], "images": [],
         "pieces": [], "tronque": "taille" in incomplet, "incomplet": incomplet}
    total = 0
    for part in _parties(msg, incomplet):
        if fin is not None and time.monotonic() > fin:
            incomplet.add("delai"); break
        try:                                # audit COU-1 : une partie mal formée ne fait pas tomber l'analyse
            ctype = part.get_content_type()
            nom = str(part.get_filename() or "")
            dispo = str(part.get_content_disposition() or "").lower()
            if ctype in ("text/plain", "text/html") and dispo != "attachment" and total >= CORPS_MAX:
                incomplet.add("texte_trop_long"); continue
            if ctype == "text/plain" and dispo != "attachment":
                t = _decoder(part)[:TEXTE_MAX]
                total += len(t)
                m["textes"].append(t)
            elif ctype == "text/html" and dispo != "attachment":
                p = HtmlVersTexte()
                try:
                    p.feed(_decoder(part)[:2_000_000]); p.close()
                except Exception:
                    incomplet.add("partie_illisible")
                t = p.texte()
                total += len(t)
                m["html_textes"].append(t)
                m["liens"].extend(p.liens[:LIENS_MAX])
                m["images_html"].extend(p.images[:50])
            elif ctype.startswith("image/"):
                octets = part.get_payload(decode=True) or b""
                m["images"].append({"type": ctype, "nom": nom[:200], "cid": entete(part, "Content-ID").strip("<> ")[:200],
                                    "octets": octets if len(octets) <= 8_000_000 else b"", "taille": len(octets)})
            else:
                m["pieces"].append({"type": ctype, "nom": nom[:200]})
        except Exception:
            incomplet.add("partie_illisible")
    return m

# ------------------------------------------------------------------ domaines
_SUFFIXES = None
# Messageries GRAND PUBLIC (audit M9) : n'importe qui y ouvre une adresse. Jamais de liste blanche « tout le domaine »,
# jamais de « même domaine » dans le défi pour ces domaines (seule l'adresse exacte compte).
DOMAINES_GRAND_PUBLIC = frozenset("""gmail.com googlemail.com outlook.com outlook.fr hotmail.com hotmail.fr hotmail.be
live.com live.fr msn.com yahoo.com yahoo.fr ymail.com aol.com aol.fr icloud.com me.com mac.com orange.fr wanadoo.fr
free.fr sfr.fr neuf.fr laposte.net bbox.fr numericable.fr gmx.com gmx.fr gmx.de gmx.net web.de t-online.de
mail.com protonmail.com proton.me pm.me tutanota.com tuta.io zoho.com yandex.com yandex.ru mail.ru libero.it
virgilio.it tiscali.it alice.it seznam.cz wp.pl o2.pl onet.pl interia.pl skynet.be telenet.be ziggo.nl kpnmail.nl
bluewin.ch hispeed.ch sapo.pt mail.ee abv.bg freemail.hu citromail.hu inbox.lv gmx.at aon.at""".split())


# audit COU-2 : hébergeurs MULTI-LOCATAIRES (n'importe qui y ouvre un locataire, un site ou un expéditeur) : jamais une
# preuve d'identité, jamais « domaine d'une marque », jamais de liste blanche « tout le domaine ».
DOMAINES_MULTI_LOCATAIRES = frozenset("""onmicrosoft.com sharepoint.com sharepointonline.com amazonaws.com amazonses.com
github.io blogspot.com herokuapp.com web.app firebaseapp.com netlify.app vercel.app pages.dev workers.dev
azurewebsites.net cloudfront.net appspot.com googleusercontent.com wixsite.com weebly.com 000webhostapp.com
sendgrid.net mailgun.org mcsv.net mcdlv.net rsgsv.net sparkpostmail.com mandrillapp.com""".split())


def domaine_grand_public(d):
    """Vrai si le domaine d'organisation est une messagerie grand public (adresse exacte seulement)."""
    return (domaine_org(d) or str(d or "").lower()) in DOMAINES_GRAND_PUBLIC


def domaine_partage(d):
    """Messagerie grand public OU hébergeur multi-locataire (audit COU-2) : le nom de domaine ne prouve rien."""
    d = domaine_propre(d)
    if not d:
        return False
    return domaine_grand_public(d) or any(d == x or d.endswith("." + x) for x in DOMAINES_MULTI_LOCATAIRES)
SUFFIXES_SECOURS = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "co.nz", "com.br", "com.mx", "co.jp",
                    "gouv.fr", "asso.fr", "nom.fr", "com.fr", "co.cl", "gob.cl", "gov.cl", "com.es", "nom.es",
                    "org.es", "com.pt", "com.pl", "net.pl", "org.pl", "co.at", "or.at", "com.gr", "com.cy",
                    "com.mt", "co.il", "com.tr", "com.cn", "com.ar", "com.co", "com.pe", "co.za", "co.in",
                    "github.io", "blogspot.com", "herokuapp.com", "web.app", "firebaseapp.com", "netlify.app",
                    "vercel.app", "pages.dev", "workers.dev", "azurewebsites.net", "cloudfront.net",
                    "amazonaws.com", "appspot.com", "wixsite.com", "weebly.com", "000webhostapp.com"}


def suffixes():
    """Liste publique des suffixes (paquet « publicsuffix » de la distribution), sinon liste de secours."""
    global _SUFFIXES
    if _SUFFIXES is None:
        s = set()
        for p in ("/usr/share/publicsuffix/public_suffix_list.dat", "/usr/share/publicsuffix/effective_tld_names.dat"):
            try:
                with open(p, encoding="utf-8") as f:
                    for l in f:
                        l = l.strip()
                        if l and not l.startswith("//"):
                            s.add(l.lstrip("!*.").lower())
                break
            except OSError:
                continue
        _SUFFIXES = s or SUFFIXES_SECOURS
    return _SUFFIXES


def domaine_propre(d):
    d = str(d or "").strip().strip(".").lower()
    if not d or len(d) > 253:
        return ""
    try:
        d = d.encode("idna").decode("ascii") if any(ord(c) > 127 for c in d) else d
    except UnicodeError:
        return ""
    return d if re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)*", d) else ""


def domaine_org(d):
    """Domaine d'organisation (« mail.doctolib.fr » -> « doctolib.fr », « x.gob.cl » -> « x.gob.cl »)."""
    d = domaine_propre(d)
    if not d:
        return ""
    morceaux = d.split(".")
    suf = suffixes()
    for i in range(len(morceaux)):
        if ".".join(morceaux[i:]) in suf or (i == len(morceaux) - 1):
            return ".".join(morceaux[max(0, i - 1):]) if i > 0 else d
    return d


def sous_domaine_de(d, parent):
    d, parent = domaine_propre(d), domaine_propre(parent)
    return bool(d and parent) and (d == parent or d.endswith("." + parent))


def domaine_tronque(d):
    """Pour le journal (RGPD) : « dx……cl » — jamais le domaine complet."""
    d = domaine_org(d) or str(d or "")
    if "." not in d:
        return "?"
    nom, _p, tld = d.rpartition(".")
    return nom[:2] + "…." + tld


def empreinte(sel, valeur):
    return hashlib.sha256((sel + "\0" + str(valeur).lower()).encode()).hexdigest()[:16]

# ------------------------------------------------------------------ authentification (SPF / DKIM / DMARC)
RE_AR_METHODE = re.compile(r"^\s*(spf|dkim|dmarc|arc|compauth)\s*=\s*([a-z]+)(.*)$", re.I | re.S)
RE_AR_PROP = re.compile(r"\b(header\.d|header\.i|header\.from|smtp\.mailfrom|smtp\.from)\s*=\s*\"?([^\s;\"]+)", re.I)


RE_AR_COMMENTAIRE = re.compile(r"\([^()]*\)")         # audit COU-3 : linéaire (l'ancien « \(.*?\) » était quadratique)
RE_AR_GUILLEMETS = re.compile(r'"([^"\\]*)"')
RE_AR_VALEUR_SURE = re.compile(r"[A-Za-z0-9._@=+/:;, \t!#$%&'*?^`{|}~-]*")


def _ar_nettoye(v):
    """Valeur d'Authentication-Results sans commentaires (RFC 8601), ou None si elle est mal formée : parenthèses ou
    guillemets non équilibrés, « ; » ou « = » cachés dans une chaîne entre guillemets, caractères inattendus (audit COU-4).
    Un en-tête mal formé n'est JAMAIS cru."""
    h = str(v)[:ENTETE_AR_MAX].replace("\r", " ").replace("\n", " ")
    for _i in range(5):                                   # commentaires imbriqués : 5 niveaux au plus
        h2 = RE_AR_COMMENTAIRE.sub(" ", h)
        if h2 == h:
            break
        h = h2
    if "(" in h or ")" in h:
        return None
    if any(";" in q or "=" in q for q in RE_AR_GUILLEMETS.findall(h)):
        return None
    h = RE_AR_GUILLEMETS.sub(lambda m: m.group(1), h)
    if '"' in h or not RE_AR_VALEUR_SURE.fullmatch(h):
        return None
    return h


def _microsoft_valide(msg, ar_brut):
    """Microsoft 365 / Outlook.com ne met pas d'authserv-id : on exige ses marqueurs (audit COU-4, point B18) —
    « compauth= » dans l'en-tête ET une ligne Received d'Exchange Online (protection.outlook.com / outlook.com)
    AU-DESSUS de cet en-tête. Sinon « inconnu »."""
    if "compauth=" not in ar_brut.lower():
        return False
    try:
        for k, v in msg.raw_items():
            k = k.lower()
            if k == "authentication-results":
                return False                 # atteint l'en-tête sans Received Microsoft au-dessus
            if k == "received" and re.search(r"\bby [a-z0-9.-]+\.(protection\.outlook\.com|outlook\.com)\b", str(v).lower()):
                return True
    except Exception:
        return False
    return False


def lire_authentification(msg, serveurs_confiance):
    """Lit SEULEMENT le plus HAUT en-tête Authentication-Results (le plus récent, posé par le fournisseur de la boîte),
    et seulement si son identifiant authserv-id est dans serveurs_confiance (« mx.google.com »…). Les autres en-têtes
    Authentication-Results (plus bas, écrits par l'expéditeur ou un relais) sont IGNORÉS. Liste contenant « * »
    (Microsoft, qui ne met pas d'identifiant) : marqueurs propres à Exchange Online exigés (audit COU-4).
    En-tête mal formé : ignoré (« inconnu »)."""
    ar = entetes_tous(msg, "Authentication-Results")
    res = {"source": "", "spf": "", "spf_domaine": "", "dkim": [], "dmarc": "", "dmarc_domaine": ""}
    if not ar:
        return res
    h = _ar_nettoye(ar[0])
    if h is None:
        return res
    morceaux = [x.strip() for x in h.split(";")]
    premier = morceaux[0] if morceaux else ""
    if RE_AR_METHODE.match(premier):
        ident = ""
    else:
        ident = premier.split()[0].lower() if premier.split() else ""
        morceaux = morceaux[1:]
    confiance = {str(s).lower() for s in serveurs_confiance}
    if ident not in confiance or not ident:
        if "*" not in confiance or not _microsoft_valide(msg, str(ar[0])[:ENTETE_AR_MAX]):
            return res
    res["source"] = ident or "*"
    for mo in morceaux:
        m = RE_AR_METHODE.match(mo)
        if not m:
            continue
        meth, val, reste = m.group(1).lower(), m.group(2).lower(), m.group(3)
        props = {k.lower(): v.strip(".").lower() for k, v in RE_AR_PROP.findall(reste)}
        if meth == "spf" and not res["spf"]:
            res["spf"] = val
            mf = props.get("smtp.mailfrom", "")
            res["spf_domaine"] = mf.rpartition("@")[2] if mf else ""
        elif meth == "dkim":
            d = props.get("header.d") or props.get("header.i", "").rpartition("@")[2]
            res["dkim"].append((val, d))
        elif meth == "dmarc" and not res["dmarc"]:
            res["dmarc"], res["dmarc_domaine"] = val, props.get("header.from", "")
    return res


def alignement(auth, domaine_from):
    """'aligne' | 'non_aligne' | 'inconnu' (alignement relâché DMARC : même domaine d'organisation).
    audit COU-4 : un DMARC en échec (fail, permerror) l'emporte sur un DKIM ou un SPF aligné -> 'non_aligne'."""
    if not auth["source"]:
        return "inconnu"
    if auth.get("dmarc") in ("fail", "permerror"):
        return "non_aligne"
    org = domaine_org(domaine_from)
    if auth["dmarc"] == "pass" and domaine_org(auth["dmarc_domaine"] or domaine_from) == org:
        return "aligne"
    if any(v == "pass" and domaine_org(d) == org for v, d in auth["dkim"]):
        return "aligne"
    if auth["spf"] == "pass" and auth["spf_domaine"] and domaine_org(auth["spf_domaine"]) == org:
        return "aligne"
    return "non_aligne"


def confiance_forte(auth, domaine_from):
    """audit COU-2 : confiance « par domaine » (marque, service connu, liste blanche d'un domaine entier) = authentification
    alignée ET DMARC pass, jamais le seul nom de domaine, jamais un domaine partagé (gmail.com, onmicrosoft.com…)."""
    return (alignement(auth, domaine_from) == "aligne" and auth.get("dmarc") == "pass"
            and not domaine_partage(domaine_from))

# ------------------------------------------------------------------ marques
def charger_marques(chemin, supplement=None):
    """Liste des marques (etc/courrier-marques.json) + ajouts locaux facultatifs (même format, fusionnés)."""
    def lire(p):
        try:
            with open(p, encoding="utf-8") as f:
                d = json.load(f)
            return [m for m in d.get("marques", []) if isinstance(m, dict) and isinstance(m.get("id"), str)]
        except (OSError, ValueError, AttributeError):
            return []
    marques = {m["id"]: dict(m) for m in lire(chemin)}
    if supplement:
        for m in lire(supplement):
            if m["id"] in marques:
                base = marques[m["id"]]
                for k in ("mots", "ambigu_mots", "domaines", "domaines_partages"):
                    base[k] = list(dict.fromkeys(base.get(k, []) + [x for x in m.get(k, []) if isinstance(x, str)]))
            else:
                marques[m["id"]] = m
    out = []
    for m in marques.values():
        mots = [sans_accent(x) for x in m.get("mots", []) if isinstance(x, str) and 2 <= len(x) <= 60]
        amb = [sans_accent(x) for x in m.get("ambigu_mots", []) if isinstance(x, str) and 2 <= len(x) <= 60]
        doms = [domaine_propre(x) for x in m.get("domaines", []) + m.get("domaines_partages", []) if isinstance(x, str)]
        # audit COU-2 : une messagerie grand public ne donne jamais confiance (rangée dans « partages » : neutre) ; un
        # hébergeur multi-locataire n'est jamais un domaine de marque, même ajouté par une liste locale
        out.append({"id": m["id"][:32], "nom": str(m.get("nom", m["id"]))[:80],
                    "domaines": [d for d in doms if d and not domaine_partage(d)],
                    "partages": [d for d in doms if d and domaine_grand_public(d)],
                    "re_fort": _motif(mots), "re_tous": _motif(mots + amb)})
    return out


def _motif(mots):
    if not mots:
        return None
    return re.compile(r"(?<![a-z0-9])(" + "|".join(re.escape(m) for m in sorted(set(mots), key=len, reverse=True)) + r")(?![a-z0-9])")


def domaine_de_marque(d, marque):
    """audit COU-2 : une messagerie grand public ou un hébergeur multi-locataire n'est JAMAIS le domaine d'une marque
    (même s'il figure par erreur dans une liste locale)."""
    if domaine_partage(d):
        return False
    return any(sous_domaine_de(d, x) for x in marque["domaines"] if not domaine_partage(x))


def marques_citees(textes_par_place, marques):
    """{id_marque: set(places)} ; places : nom, objet, image, corps. Les mots ambigus ne comptent jamais dans le corps."""
    trouvees = {}
    for place, t in textes_par_place.items():
        t = sans_accent(t)
        if not t:
            continue
        for m in marques:
            motif = m["re_fort"] if place == "corps" else m["re_tous"]
            if motif is not None and motif.search(t):
                trouvees.setdefault(m["id"], set()).add(place)
    return trouvees

# ------------------------------------------------------------------ réputation locale
def charger_domaines_menaces(chemins, maxi=600_000):
    """Domaines des listes déjà téléchargées par la box (zone RPZ d'Unbound, listes locales). Aucun réseau."""
    s = set()
    for p in chemins:
        try:
            with open(p, encoding="utf-8", errors="replace") as f:
                for l in f:
                    l = l.strip()
                    if not l or l[0] in ";#$@" or l.startswith("*."):
                        continue
                    d = domaine_propre(l.split()[0].rstrip("."))
                    if d and "." in d:
                        s.add(d)
                        if len(s) >= maxi:
                            return s
        except OSError:
            continue
    return s


def domaine_menace(d, menaces):
    d = domaine_propre(d)
    morceaux = d.split(".")
    return any(".".join(morceaux[i:]) in menaces for i in range(len(morceaux) - 1))

# ------------------------------------------------------------------ OCR (Tesseract)
def taille_image(octets):
    """(largeur, hauteur) sans bibliothèque : PNG, GIF, JPEG ; None si inconnu."""
    b = octets
    if b[:8] == b"\x89PNG\r\n\x1a\n" and len(b) >= 24:
        return int.from_bytes(b[16:20], "big"), int.from_bytes(b[20:24], "big")
    if b[:6] in (b"GIF87a", b"GIF89a") and len(b) >= 10:
        return int.from_bytes(b[6:8], "little"), int.from_bytes(b[8:10], "little")
    if b[:2] == b"\xff\xd8":
        i = 2
        while i + 9 < len(b):
            if b[i] != 0xFF:
                i += 1; continue
            marq = b[i + 1]
            if marq in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
                return int.from_bytes(b[i + 7:i + 9], "big"), int.from_bytes(b[i + 5:i + 7], "big")
            i += 2 + int.from_bytes(b[i + 2:i + 4], "big")
    return None


def preparer_image(octets, plafonds=PLAFONDS_OCR):
    """Image prête pour Tesseract (PNG en niveaux de gris, réduite) ou None si hors plafonds."""
    if not octets or len(octets) > plafonds["octets"]:
        return None
    dim = taille_image(octets)
    if dim:
        l, h = dim
        if l * h > 40_000_000 or l < plafonds["cote_min"][0] or h < plafonds["cote_min"][1]:
            return None
    try:
        from PIL import Image
        Image.MAX_IMAGE_PIXELS = 16_000_000      # bombe de décompression : refus (audit COU-16 : 40 M -> 16 M)
        # audit COU-16 : formats courants seulement (ni EPS -> Ghostscript, ni WMF, TIFF, PSD, JPEG 2000…) ; taille
        # annoncée lue AVANT tout décodage
        im = Image.open(io.BytesIO(octets), formats=("PNG", "JPEG", "GIF", "WEBP", "BMP"))
        if im.width * im.height > 4 * plafonds["pixels"]:
            return None
        im.draft("L", (plafonds["cote_max"], plafonds["cote_max"]))
        im = im.convert("L")
        if max(im.size) > plafonds["cote_max"] or im.width * im.height > plafonds["pixels"]:
            im.thumbnail((plafonds["cote_max"], plafonds["cote_max"]))
        if min(im.size) < 30:
            return None
        sortie = io.BytesIO()
        im.save(sortie, "PNG")
        return sortie.getvalue()
    except ImportError:   # sans Pillow : image passée telle quelle, seulement si sa taille est lisible et petite
        if dim and dim[0] * dim[1] <= plafonds["pixels"] and max(dim) <= 2 * plafonds["cote_max"]:
            return octets
        return None
    except Exception:
        return None


def _limites():
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (768 * 1024 * 1024, 768 * 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_CPU, (15, 15))
        os.nice(10)
    except Exception:
        pass


def ocr_tesseract(images, plafonds=PLAFONDS_OCR, binaire="/usr/bin/tesseract"):
    """Texte des images (fra+eng). Plafonds : nombre d'images, octets, pixels, délai par image et total.
    Tesseract lit l'image sur son entrée standard : aucun fichier, aucune connexion."""
    if not os.path.exists(binaire):
        return "", {"ocr": "absent"}
    debut, textes, n = time.monotonic(), [], 0
    env = {"OMP_THREAD_LIMIT": "1", "PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"}
    for octets in images:
        if n >= plafonds["images"] or time.monotonic() - debut > plafonds["delai_total"]:
            break
        n += 1                      # audit COU-16 : toute image examinée compte, acceptée ou refusée
        png = preparer_image(octets, plafonds)
        if png is None:
            continue
        reste = max(1.0, min(plafonds["delai_image"], plafonds["delai_total"] - (time.monotonic() - debut)))
        try:
            r = subprocess.run([binaire, "stdin", "stdout", "-l", "fra+eng", "--psm", "3"], input=png,
                               capture_output=True, timeout=reste, env=env, preexec_fn=_limites if os.name == "posix" else None)
            textes.append(r.stdout.decode("utf-8", "replace")[:20_000])
        except (subprocess.TimeoutExpired, OSError):
            continue
    return "\n".join(textes), {"ocr": "fait", "images": n, "ms": int((time.monotonic() - debut) * 1000)}

# ------------------------------------------------------------------ analyse
def adresse_from(msg):
    nom, adr = adresse_entete(msg, "From")          # audit COU-1 : jamais d'exception sur un From mal formé
    return nom.strip(), adr.strip().lower(), adr.rpartition("@")[2].strip().lower()


RE_URL_CONTROLE = re.compile(r"[\x00-\x20\x7f]")


def normaliser_url(u):
    """(url, corrigée) — audit COU-21 : les navigateurs ouvrent « https:\\\\hote\\chemin » ou « //hote/chemin » ;
    on lit le même hôte qu'eux. « corrigée » = il a fallu corriger (signe suspect)."""
    u0 = str(u)[:2000]
    v = RE_URL_CONTROLE.sub("", u0).replace("\\", "/")
    if v.startswith("//"):
        v = "https:" + v
    v = re.sub(r"^(https?):/*", lambda m: m.group(1) + "://", v, flags=re.I)
    return v, v != u0.strip()


def domaine_url(u):
    try:
        s = urlsplit(normaliser_url(u)[0])
        hote = (s.hostname or "").lower()
    except ValueError:
        return "", ""
    if s.scheme.lower() not in ("http", "https"):
        return "", ""
    return hote, s.netloc


def analyser(brut, ctx):
    """ctx : marques (charger_marques), menaces (set), liste_blanche (set d'empreintes), sel,
    serveurs_confiance (list), rspamd ({score, action, symboles} ou None), clamav ({virus} ou None),
    ocr (fonction(images) -> (texte, info) ou None), seuils (arnaque, suspect)."""
    fin = time.monotonic() + float(ctx.get("delai", DELAI_ANALYSE_S))
    m = lire_message(brut, fin)
    msg = m["entetes"]
    incomplet = m["incomplet"]
    nom, adr, dom = adresse_from(msg)
    org = domaine_org(dom)
    objet = normaliser_espaces(entete(msg, "Subject"))[:500]
    raisons, points = [], {}

    def ajoute(code, pts):
        points[code] = points.get(code, 0) + pts
        raisons.append(code)

    sel = ctx.get("sel", "")
    seuil_arnaque = float(ctx.get("seuil_arnaque", SEUIL_ARNAQUE))
    seuil_suspect = float(ctx.get("seuil_suspect", SEUIL_SUSPECT))
    base = {"domaine": domaine_tronque(dom), "domaine_empreinte": empreinte(sel, org) if org else "",
            "expediteur_empreinte": empreinte(sel, adr) if adr else "", "ocr": {}}

    # 1. virus : toujours écarté, même d'un expéditeur en liste blanche
    clam = ctx.get("clamav") or {}
    if clam.get("virus"):
        return {**base, "score": 100.0, "categorie": "virus", "raisons": ["virus"], "protege": False,
                "authentification": "?", "marques": [], "incomplet": sorted(incomplet)}
    # audit COU-8 : antivirus qui n'a pas pu tout lire (limites de clamd, archive trop profonde, chiffrée…) ou
    # injoignable alors qu'il est attendu : le message n'est PAS « propre »
    if clam.get("limite"):
        incomplet.add("antivirus_limite")
    if ctx.get("antivirus_attendu") and ctx.get("clamav") is None:
        incomplet.add("antivirus_indisponible")

    auth = lire_authentification(msg, ctx.get("serveurs_confiance", []))
    aligne = alignement(auth, dom)

    # 2. liste blanche apprise : adresse ou domaine ; l'authentification doit avoir été vérifiée par un serveur
    #    de confiance ET être alignée (sinon n'importe qui pourrait se faire passer pour un expéditeur en liste blanche)
    lb = ctx.get("liste_blanche") or set()
    # audit H2 : la liste blanche ne vaut QUE si l'authentification est vérifiée ET alignée ; « inconnu » (aucun
    # en-tête Authentication-Results de confiance : compte IMAP sans COURRIER_AUTHSERV…) = analyse normale ;
    # audit M9 : une entrée « domaine » ne couvre jamais une messagerie grand public (gmail.com, orange.fr…)
    # audit COU-2 : « domaine public » couvre aussi les hébergeurs multi-locataires ; une entrée « domaine » exige en
    # plus DMARC pass (confiance_forte), l'adresse exacte une authentification alignée
    public = domaine_partage(org) if org else False
    base["domaine_public"] = public
    en_liste_blanche = (base["expediteur_empreinte"] in lb and aligne == "aligne") or \
        (base["domaine_empreinte"] and not public and "d:" + base["domaine_empreinte"] in lb and confiance_forte(auth, dom))

    # 3. textes par place (nom, objet, corps, images : alt + nom de fichier + OCR)
    corps = "\n".join(m["textes"] + m["html_textes"])
    texte_visible = normaliser_espaces("\n".join(m["html_textes"]) if m["html_textes"] else "\n".join(m["textes"]))
    noms_images = " ".join(re.sub(r"[_\-.]+", " ", x["nom"]) for x in m["images"])
    noms_images += " " + " ".join(re.sub(r"[_\-.]+", " ", urlsplit(i["src"]).path.rsplit("/", 1)[-1])
                                  for i in m["images_html"] if i["src"] and not i["src"].startswith("cid:"))
    alts = " ".join(i["alt"] for i in m["images_html"])
    nb_images = max(len(m["images"]), len([i for i in m["images_html"] if i["src"]]))
    corps_image = nb_images >= 1 and len(texte_visible) < TEXTE_COURT

    # 4. structure (signes qui ne dépendent pas d'une marque)
    structure = 0
    transfert = bool(RE_TRANSFERT.match(objet))
    if transfert and not entete(msg, "In-Reply-To") and not entete(msg, "References") and not historique_cite(corps):
        ajoute("fw_sans_historique", 3); structure += 1
    if nom and RE_PONCTUATION.match(nom):
        ajoute("nom_ponctuation", 3); structure += 1
    elif not nom:
        ajoute("nom_vide", 1)
    if corps_image:
        ajoute("corps_image", 3); structure += 1
    _rn, rt = adresse_entete(msg, "Reply-To")        # audit COU-1 : tolérant
    if rt and "@" in rt and org and domaine_org(rt.rpartition("@")[2]) != org:
        ajoute("reply_to_autre_domaine", 1)

    # 5. liens
    liens = m["liens"] + [{"href": u, "texte": "", "image": False, "style": ""} for u in RE_URL_TEXTE.findall("\n".join(m["textes"]))[:50]]
    domaines_liens, bouton_externe = [], False
    menaces = ctx.get("menaces") or set()
    signes_liens = {}            # un même signe de lien ne compte qu'une fois par message
    for l in liens[:LIENS_MAX]:
        hote, netloc = domaine_url(l["href"])
        if not hote:
            continue
        if normaliser_url(l["href"])[1] and not l["href"].lower().startswith(("http://", "https://")):
            signes_liens["lien_deguise"] = 2           # audit COU-21 : « https:\\hote » ou « //hote » corrigé
        domaines_liens.append(hote)
        if menaces and domaine_menace(hote, menaces):
            signes_liens["lien_liste_menaces"] = 8
        try:
            ipaddress.ip_address(hote.strip("[]"))
            signes_liens["lien_ip"] = 2
        except ValueError:
            pass
        if "xn--" in hote:
            signes_liens["lien_punycode"] = 1
        if domaine_org(hote) in RACCOURCISSEURS or hote in RACCOURCISSEURS:
            signes_liens["lien_raccourci"] = 1
        if "@" in netloc:
            signes_liens["lien_arobase"] = 2
        vu = RE_DOMAINE_TEXTE.search(l.get("texte", ""))
        if vu and domaine_org(vu.group(1)) and domaine_org(vu.group(1)) != domaine_org(hote) \
                and not sous_domaine_de(hote, vu.group(1)):
            signes_liens["lien_texte_trompeur"] = 3
        if domaine_org(hote) != org and (l.get("image") or RE_BOUTON.search(l.get("texte", "")) or "padding" in l.get("style", "")):
            bouton_externe = True
    for code, pts in signes_liens.items():
        ajoute(code, pts)
    if bouton_externe:
        structure += 1

    # audit COU-19 : la liste blanche ne couvre jamais un lien des listes de menaces ni vers une adresse IP (compte
    # d'un fournisseur habituel piraté) ; le contrôle des liens passe AVANT son retour
    if en_liste_blanche and not (set(signes_liens) & {"lien_liste_menaces", "lien_ip"}):
        return {**base, "score": 0.0, "categorie": "sain" if not incomplet else "non_analyse", "raisons": ["liste_blanche"],
                "protege": not incomplet, "authentification": aligne, "marques": [], "incomplet": sorted(incomplet)}

    # 6. OCR : seulement si utile (peu de texte, ou signes de structure) et seulement les images jointes
    texte_ocr = ""
    ocr = ctx.get("ocr")
    if time.monotonic() > fin:
        incomplet.add("delai")
        ocr = None
    if ocr and m["images"] and (len(texte_visible) < 400 or structure >= 2):
        images = sorted((i["octets"] for i in m["images"] if i["octets"]), key=len, reverse=True)
        try:
            texte_ocr, info = ocr(images)
            base["ocr"] = info
        except Exception:
            base["ocr"] = {"ocr": "erreur"}

    places = {"nom": nom, "objet": objet, "corps": corps[:TEXTE_MAX], "image": " ".join((alts, noms_images, texte_ocr))}
    citees = marques_citees(places, ctx.get("marques") or [])
    marques_info, protege = [], False
    poids_place = {"nom": 6, "image": 5, "objet": 2, "corps": 1}
    for mid, ou in citees.items():
        marque = next(x for x in ctx["marques"] if x["id"] == mid)
        marques_info.append(mid)
        if any(sous_domaine_de(dom, x) for x in marque.get("partages", [])):
            continue                    # audit COU-2 : messagerie grand public de la marque (free.fr…) : neutre
        if domaine_de_marque(dom, marque):
            if confiance_forte(auth, dom):
                protege = True          # vrai mail de la marque, authentifié (aligné + DMARC pass) par le fournisseur
            elif aligne == "non_aligne":
                ajoute("usurpation_marque:" + mid, 10)
            continue
        pts = max(poids_place[p] for p in ou)
        ajoute("marque_sans_rapport:" + mid + ":" + "+".join(sorted(ou)), pts)
        if ou & {"nom", "image", "objet"}:
            sans_rapport = [h for h in domaines_liens if not domaine_de_marque(h, marque) and domaine_org(h) != org]
            if sans_rapport and len(sans_rapport) >= len(domaines_liens) / 2:
                ajoute("liens_sans_rapport:" + mid, 3)

    if structure >= 3:
        ajoute("motif_kit", 2)

    # 7. Rspamd (local)
    rs = ctx.get("rspamd") or {}
    if isinstance(rs.get("score"), (int, float)):
        contribution = max(-3.0, min(8.0, float(rs["score"]) * 0.6))
        if contribution:
            ajoute("rspamd", round(contribution, 1))

    score = round(sum(points.values()), 1)
    # audit COU-2 : « protégé » n'annule que les points liés aux marques ; si Rspamd, les liens ou la structure
    # suffisent à eux seuls à rendre le message suspect, il n'est PAS protégé
    hors_marques = round(sum(v for k, v in points.items() if not k.startswith(("marque_sans_rapport", "liens_sans_rapport"))), 1)
    if protege and hors_marques < seuil_suspect and not incomplet \
            and not any(r.startswith(("lien_liste_menaces", "usurpation_marque")) for r in raisons):
        return {**base, "score": 0.0, "categorie": "sain", "raisons": ["marque_legitime:" + ",".join(marques_info)],
                "protege": True, "authentification": aligne, "marques": marques_info, "points": points, "incomplet": []}
    if score >= seuil_suspect:
        if any(r.startswith("usurpation_marque") for r in raisons):
            cat = "usurpation"
        elif any(r.startswith(("marque_sans_rapport", "liens_sans_rapport")) for r in raisons) or "motif_kit" in raisons:
            cat = "arnaque"
        elif any(r.startswith("lien_") for r in raisons):
            cat = "hameconnage"
        else:
            cat = "spam"
        cat = cat if score >= seuil_arnaque else "suspect_" + cat
    else:
        cat = "sain"
    if cat == "sain" and incomplet:
        cat = "non_analyse"           # audit COU-6 / COU-8 : ce qui n'a pas pu être analysé n'est jamais « sain »
    return {**base, "score": score, "categorie": cat, "raisons": raisons + ["non_analyse:" + x for x in sorted(incomplet)],
            "protege": False, "authentification": aligne, "marques": marques_info, "points": points,
            "incomplet": sorted(incomplet)}


def decision(verdict, seuil_arnaque=SEUIL_ARNAQUE):
    """« deplacer » | « signaler » | « rien »."""
    if verdict.get("protege"):
        return "rien"
    if verdict["categorie"] == "virus" or verdict["score"] >= seuil_arnaque:
        return "deplacer"
    if verdict["categorie"].startswith("suspect_") or verdict["categorie"] in ("non_analyse", "illisible"):
        return "signaler"             # audit COU-6 / COU-8 / COU-1 : visible sur la page Courrier, jamais « propre »
    return "rien"


if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        raise SystemExit("usage : ianpf_courrier_regles.py <message.eml> [marques.json]  (analyse locale, sans réseau)")
    ici = os.path.dirname(os.path.abspath(__file__))
    mq = charger_marques(sys.argv[2] if len(sys.argv) > 2 else os.path.join(ici, "..", "etc", "courrier-marques.json"))
    with open(sys.argv[1], "rb") as f:
        v = analyser(f.read(), {"marques": mq, "serveurs_confiance": ["*"], "ocr": ocr_tesseract})
    print(json.dumps(v, ensure_ascii=False, indent=1))
