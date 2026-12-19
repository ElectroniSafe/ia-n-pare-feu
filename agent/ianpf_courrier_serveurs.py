# IA-N Pare-feu — nettoyeur de boîtes mail : SERVEURS IMAP CONNUS et NORMALISATION de la saisie « IMAP ».
# Module pur (aucun réseau, aucun fichier, aucun secret gardé) partagé par :
#   - l'interface (ui/modules/courrier.py) : remplissage du serveur, erreurs précises sous chaque champ ;
#   - le service ianpf-courrier (agent/ianpf_courrier.py) : même normalisation, même validation, revérifiée.
# Chaque serveur ci-dessous est celui que publie le fournisseur (voir docs/NETTOYEUR-MAIL.md § 3.3, sources).
# Un domaine absent = l'utilisateur tape son serveur (rien n'est deviné). Domaines d'hébergeurs (IONOS, OVH,
# Zoho…) volontairement absents : l'adresse est sur le domaine du client, le serveur ne se déduit pas.
# Licence : GPL-3.0-or-later
import ipaddress, re

# domaine -> (serveur, port, chiffrement, identifiant : "adresse" complète ou partie "locale" avant @)
SERVEURS = {}
for _doms, _v in (
        (("gmail.com", "googlemail.com"), ("imap.gmail.com", 993, "ssl", "adresse")),          # Google
        (("yahoo.com", "yahoo.fr", "yahoo.de", "yahoo.it", "yahoo.es", "yahoo.co.uk", "ymail.com"),
         ("imap.mail.yahoo.com", 993, "ssl", "adresse")),                                        # Yahoo SLN4075
        (("icloud.com", "me.com", "mac.com"), ("imap.mail.me.com", 993, "ssl", "locale")),       # Apple 102525
        (("orange.fr", "wanadoo.fr"), ("imap.orange.fr", 993, "ssl", "adresse")),                # Orange
        (("free.fr",), ("imap.free.fr", 993, "ssl", "adresse")),                                 # Free
        (("sfr.fr",), ("imap.sfr.fr", 993, "ssl", "adresse")),                                   # SFR
        (("laposte.net",), ("imap.laposte.net", 993, "ssl", "adresse")),                         # La Poste
        (("gmx.com",), ("imap.gmx.com", 993, "ssl", "adresse")),                                 # support.gmx.com
        (("gmx.net", "gmx.de"), ("imap.gmx.net", 993, "ssl", "adresse")),                        # hilfe.gmx.net
        (("web.de",), ("imap.web.de", 993, "ssl", "adresse")),                                   # hilfe.web.de
        (("aol.com",), ("imap.aol.com", 993, "ssl", "adresse"))):                                # AOL
    for _d in _doms:
        SERVEURS[_d] = _v

# SMTP (mode « défi humain » : envoi du défi PAR LE COMPTE DE L'UTILISATEUR, même mot de passe d'application).
# SEULEMENT les serveurs relevés sur la documentation OFFICIELLE du fournisseur (07/12/2026) :
#   Google  developers.google.com/workspace/gmail/imap/imap-smtp : smtp.gmail.com 465 SSL / 587 STARTTLS
#   Yahoo   help.yahoo.com SLN4075 : smtp.mail.yahoo.com 465 ou 587, SSL
#   Apple   support.apple.com 102525 : smtp.mail.me.com 587 (SSL, sinon STARTTLS), identifiant = ADRESSE COMPLÈTE
#           (différent de l'IMAP, où c'est la partie avant @)
#   Free    assistance.free.fr/articles/609 : smtp.free.fr 587 STARTTLS (ou 465)
#   GMX     support.gmx.com/pop-imap/imap/server.html : mail.gmx.com 587 STARTTLS
#   AOL     help.aol.com : smtp.aol.com 465 SSL
# NON confirmés sur une page officielle à cette date (forums seulement) : Orange, SFR, La Poste, web.de, gmx.net.
# Absents volontairement : l'utilisateur saisit le serveur SMTP (page courrier, mode avancé) ; rien n'est deviné.
SERVEURS_SMTP = {}
for _doms, _v in (
        (("gmail.com", "googlemail.com"), ("smtp.gmail.com", 465, "ssl", "adresse")),
        (("yahoo.com", "yahoo.fr", "yahoo.de", "yahoo.it", "yahoo.es", "yahoo.co.uk", "ymail.com"),
         ("smtp.mail.yahoo.com", 465, "ssl", "adresse")),
        (("icloud.com", "me.com", "mac.com"), ("smtp.mail.me.com", 587, "starttls", "adresse")),
        (("free.fr",), ("smtp.free.fr", 587, "starttls", "adresse")),
        (("gmx.com",), ("mail.gmx.com", 587, "starttls", "adresse")),
        (("aol.com",), ("smtp.aol.com", 465, "ssl", "adresse"))):
    for _d in _doms:
        SERVEURS_SMTP[_d] = _v
# serveur IMAP -> identifiants authserv-id dont on croit l'en-tête Authentication-Results (le premier, posé par le
# fournisseur). Gmail en IMAP pose le même en-tête « mx.google.com » que par l'API.
AUTHSERV_IMAP = {"imap.gmail.com": ["mx.google.com"]}


def serveur_smtp(adresse):
    """{"hote", "port", "tls", "identifiant"} d'après le domaine de l'adresse (table officielle), sinon None."""
    v = SERVEURS_SMTP.get(domaine(adresse))
    if not v:
        return None
    return {"hote": v[0], "port": v[1], "tls": v[2],
            "identifiant": adresse.strip() if v[3] == "adresse" else adresse.strip().rsplit("@", 1)[0]}


# Microsoft (comptes personnels) : authentification par mot de passe coupée en IMAP (Outlook.com : 16/09/2024).
RE_MICROSOFT = re.compile(r"(outlook|hotmail|live|msn|passport)\.[a-z.]{2,12}")
SERVEURS_MICROSOFT = {"outlook.office365.com", "imap-mail.outlook.com", "outlook.office.com"}

RE_COURRIEL = re.compile(r"[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}")
RE_HOTE = re.compile(r"(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*")
RE_IMPRIMABLE = re.compile(r"[\x20-\x7e\u00a0-\uffff]{1,256}")
# blancs et caractères invisibles qu'un copier-coller ajoute (Google affiche « abcd efgh ijkl mnop »)
RE_BLANCS_MDP = re.compile(r"[ \t\u00a0\u1680\u2000-\u200d\u202f\u205f\u2060\u3000\ufeff]+")
RE_BLANCS = re.compile(r"[\s\u00a0\u1680\u2000-\u200d\u202f\u205f\u2060\u3000\ufeff]+")


def domaine(adresse):
    return adresse.rsplit("@", 1)[-1].strip().lower() if "@" in adresse else ""


def est_microsoft(adresse):
    return bool(RE_MICROSOFT.fullmatch(domaine(adresse)))


def serveur_connu(adresse):
    """(serveur, port, chiffrement, identifiant conseillé) d'après le domaine de l'adresse, sinon None."""
    d = domaine(adresse)
    v = SERVEURS.get(d)
    if not v:
        return None
    ident = adresse.strip() if v[3] == "adresse" else adresse.strip().rsplit("@", 1)[0]
    return v[0], v[1], v[2], ident


def _ip_ok(v):
    try:
        a = ipaddress.ip_address(v)
    except ValueError:
        return False
    return not (a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified or a.is_reserved)


def _est_ip(v):
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def hote_valable(h):
    return _ip_ok(h) if _est_ip(h) else bool(RE_HOTE.fullmatch(h))


def normaliser(p):
    """Saisie brute du formulaire -> valeurs propres. Ne lève jamais d'exception ; ne valide pas.
    - adresse : espaces retirés, « mailto: » retiré ;
    - mot de passe d'application : TOUS les blancs et caractères invisibles retirés (un mot de passe
      d'application n'en contient jamais ; Google l'affiche par groupes de 4 séparés par des espaces) ;
    - serveur : « imaps:// », « https:// », « / » final retirés, « :993 » devient le port ; vide = table des
      serveurs connus d'après le domaine ; port et chiffrement suivent la table quand le serveur en vient ;
    - identifiant : vide = celui que conseille le fournisseur (l'adresse, ou la partie avant @ chez Apple)."""
    adresse = RE_BLANCS.sub("", str(p.get("adresse", "") or ""))
    if adresse.lower().startswith("mailto:"):
        adresse = adresse[7:]
    # blancs du copier-coller retirés ; un retour à la ligne AU MILIEU reste (refusé ensuite : injection IMAP)
    mdp = RE_BLANCS_MDP.sub("", str(p.get("mot_de_passe", "") or "").strip())
    hote = RE_BLANCS.sub("", str(p.get("hote", "") or "")).lower()
    hote = re.sub(r"^[a-z][a-z0-9+.-]{0,10}://", "", hote).rstrip("/").rstrip(".")
    port = p.get("port", "")
    m = re.fullmatch(r"([^:\[\]]+):(\d{1,5})", hote)
    if m:
        hote, port = m.group(1), m.group(2)
    tls = str(p.get("tls", "") or "")
    ident = str(p.get("identifiant", "") or "").strip()
    auto = False
    connu = serveur_connu(adresse)
    if not hote and connu:
        hote, port, tls, auto = connu[0], connu[1], connu[2], True
    try:
        port = int(str(port).strip()) if str(port).strip() else 993
    except ValueError:
        port = -1
    if tls not in ("ssl", "starttls"):
        tls = "starttls" if port == 143 else "ssl"
    if not ident:
        ident = connu[3] if connu else adresse
    return {"adresse": adresse, "hote": hote, "port": port, "tls": tls, "identifiant": ident, "mot_de_passe": mdp,
            "serveur_auto": auto}


def erreurs(p):
    """{champ: code} sur des valeurs NORMALISÉES ; vide = tout est valable. Codes traduits par l'interface
    (co.champ.<code>) ; jamais la valeur elle-même (aucun mot de passe dans un message)."""
    e = {}
    if not p.get("adresse"):
        e["adresse"] = "vide"
    elif not RE_COURRIEL.fullmatch(p["adresse"]):
        e["adresse"] = "adresse"
    if not p.get("hote"):
        e["hote"] = "microsoft" if est_microsoft(p.get("adresse", "")) else "hote_vide"
    elif not hote_valable(p["hote"]):
        e["hote"] = "hote"
    if not isinstance(p.get("port"), int) or isinstance(p.get("port"), bool) or not 1 <= p["port"] <= 65535:
        e["port"] = "port"
    if p.get("tls") not in ("ssl", "starttls"):
        e["tls"] = "tls"
    if not p.get("identifiant") or not RE_IMPRIMABLE.fullmatch(p["identifiant"]):
        e["identifiant"] = "identifiant"
    if not p.get("mot_de_passe"):
        e["mot_de_passe"] = "mdp_vide"
    elif not RE_IMPRIMABLE.fullmatch(p["mot_de_passe"]):
        e["mot_de_passe"] = "mdp"
    return e
