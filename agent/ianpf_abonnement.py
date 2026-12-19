#!/usr/bin/env python3
# IA-N Pare-feu — page « Abonnement » (service facultatif d'ElectroniSafe), côté root.
# Contrat du portail : CONTRAT_PARE_FEU.md du 11/12/2026 (routes PORTAIL_URL + /abonnement/v1/...).
# AUCUN espace client : tout se fait depuis la page /abonnement de la box (offres, paiement Stripe Checkout ouvert
# dans le navigateur de l'administrateur, licence récupérée seule, résiliation, reprise, « J'ai déjà une clé »).
#
# Règles tenues ici (et vérifiées par banc/essai-abonnement.py) :
#   - AUCUN prix, AUCUNE offre, AUCUNE clé dans ce code : les offres et les prix viennent de la route « offres »
#     à chaque demande de l'administrateur ; les clés Stripe restent au portail ;
#   - AUCUNE requête tant que l'administrateur n'a pas cliqué sur la page (aucune minuterie, aucun appel à
#     l'ouverture de la page) ; ensuite, une fois la box reliée, « etat » une fois par jour (contrat § 4) ;
#   - données envoyées : identifiant d'installation (tiré au hasard UNE fois, sans lien avec rien d'autre, secret,
#     jamais en argument ni en clair dans un journal), offre choisie, langue de la page, clé saisie (« J'ai déjà une
#     clé »). Jamais d'adresse IP, de nom de machine, de courriel ni de donnée réseau ;
#   - tout passe par ianpf_portail.appeler() : HTTPS seul, aucune redirection, délais et taille bornés, une ligne
#     dans le journal des envois avec les secrets masqués (« *** ») ;
#   - la clé de licence n'est gardée QUE dans portail.json (par le relier() existant) ; abonnement.json n'en garde
#     que les 4 derniers caractères ;
#   - signature : si la clé publique de l'éditeur est posée (/etc/ianpf/cle-licences-editeur.pem, Ed25519, livrée en
#     etc/ des sources et copiée par install.sh et bin/ianpf-adapter), la signature est OBLIGATOIRE (ABO2, 11/12) :
#     licence sans signature (« signature_absente »), signature fausse ou licence changée (« signature ») = refusée,
#     rien n'est gardé ; sans cette clé, la licence est vérifiée par le portail lui-même à la liaison (403) ;
#   - sans licence, rien ne change pour la protection : seules les options du service attendent.
#
#   ianpf_abonnement.py offres                 offres et prix du moment (GET, aucun corps)
#   ianpf_abonnement.py paiement --demande     offre + langue (fichier déposé par le service d'actions), puis suivi
#                                              de « etat » toutes les 10 s pendant 30 min au plus (contrat § 3)
#   ianpf_abonnement.py etat                   état de l'abonnement (relie la box si une licence active est arrivée)
#   ianpf_abonnement.py resiliation | reprise  mensuel : arrêter / reprendre le renouvellement
#   ianpf_abonnement.py activation --demande   « J'ai déjà une clé »
# Licence : GPL-3.0-or-later
import base64, binascii, hashlib, json, os, re, secrets, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ianpf_commun as C
import ianpf_portail as P

INSTALLATION = os.path.join(P.ETC, "abonnement-installation")
ETAT_A = os.path.join(P.DOSSIER, "abonnement.json")
# PF-M1 / PF-H3 appliqués à l'abonnement (17/12) : la demande (clé saisie, offre) est déposée par le service d'actions
# dans le dossier root 0700 masqué au service du portail ; l'ancien emplacement (dossier du portail, où ce service
# écrit) n'est plus jamais lu, seulement effacé s'il traîne d'une version précédente
DEMANDE_A = os.path.join(P.DOSSIER_RESTAURATION, "abonnement-demande.json")
DEMANDE_A_ANCIENNE = os.path.join(P.DOSSIER, "abonnement-demande.json")
CLE_PUBLIQUE = os.environ.get("IANPF_ABO_CLE", os.path.join(P.ETC, "cle-licences-editeur.pem"))
URL_DEFAUT = "https://portail.electronisafe.cloud/api/ianpf"   # jamais au banc (MODE=banc : PORTAIL_URL exigé)
CHEMIN = "/abonnement/v1/"
OFFRES = ("mois", "an", "2ans")
OFFRES_ETAT = OFFRES + ("libre",)
ETATS = ("aucune", "active", "resiliee", "expiree", "revoquee")
VENTES = ("ouverte", "test", "fermee")
STATUTS_CMD = ("en_attente", "payee", "expiree", "echec")
LANGUES = ("fr", "en")
RE_INSTALLATION = re.compile(r"[A-Za-z0-9_-]{32,64}")
RE_COMMANDE = re.compile(r"[A-Z0-9-]{4,40}")
RE_PRIX = re.compile(r"\d{1,6}\.\d{2}")
RE_TVA = re.compile(r"\d{1,2}(\.\d{1,2})?")
RE_DEVISE = re.compile(r"[A-Z]{3}")
RE_CHECKOUT = re.compile(r"https://checkout\.stripe\.com/[A-Za-z0-9/#%._~=?&-]{1,900}")
RE_CODE = re.compile(r"[a-z0-9_]{1,40}")
SUIVI_PAS = float(os.environ.get("IANPF_ABO_SUIVI_PAS", "10"))       # contrat § 3 : toutes les 10 s…
SUIVI_DUREE = float(os.environ.get("IANPF_ABO_SUIVI_DUREE", "1800"))  # … pendant 30 min au plus
ETAT_QUOTIDIEN_S = 86400
DEMANDE_VIE = 300


# ------------------------------------------------------------------ fichiers
def lire_etat():
    return P.lire_json(ETAT_A, {})


def ecrire_etat(e):
    P.ecrire_json(ETAT_A, e, 0o600)


def installation(creer=False):
    """Identifiant d'installation (contrat § 0) : tiré UNE fois (secrets.token_urlsafe(32)), root 600, propre à
    l'abonnement (aucun lien avec l'identifiant des compteurs anonymes). Vide si jamais créé et creer=False."""
    try:
        fd = os.open(INSTALLATION, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with C.fdopen_ordinaire(fd, "r", encoding="ascii", errors="replace") as f:     # W-M2
            v = f.read(200).strip()
        if RE_INSTALLATION.fullmatch(v):
            return v
    except OSError:
        pass
    if not creer:
        return ""
    v = secrets.token_urlsafe(32)
    os.makedirs(os.path.dirname(INSTALLATION), mode=0o755, exist_ok=True)
    tmp = INSTALLATION + ".tmp"
    try:
        os.unlink(tmp)
    except OSError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(v + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, INSTALLATION)
    return v


def lire_demande(action):
    d = P.lire_json(DEMANDE_A, {})
    P.effacer(DEMANDE_A)
    P.effacer(DEMANDE_A_ANCIENNE)
    if d.get("action") != action or not isinstance(d.get("t"), (int, float)) or abs(time.time() - d["t"]) > DEMANDE_VIE:
        raise P.ErreurPortail("demande_invalide")
    return d


# ------------------------------------------------------------------ réseau
def url_base():
    """PORTAIL_URL de ianpf.conf, sinon l'adresse publiée du portail (hors banc). Rien n'est résolu ici."""
    c = C.lire_conf()
    u = str(c.get("PORTAIL_URL", "") or "").strip()
    if not u:
        if c.get("MODE") == "banc":
            return ""   # banc : jamais le vrai portail par défaut
        u = URL_DEFAUT
    return P.url_permise(u)


def appeler(route, corps=None):
    base = url_base()
    if not base:
        raise P.ErreurPortail("adresse")
    st = lire_etat()
    if time.time() < float(st.get("pause_jusqu", 0) or 0):   # 429 : Retry-After respecté, rien ne part
        raise P.ErreurPortail("statut", detail="debit")
    try:
        rep = P.appeler(base, CHEMIN + route, corps, methode="GET" if corps is None else "POST")
    except P.ErreurPortail as e:
        if getattr(e, "detail", "") == "debit" or (e.attente and e.code == "statut"):
            with P.Verrou():   # X-B8 : lecture-écriture de l'état sous le verrou (réentrant)
                st = lire_etat()
                st["pause_jusqu"] = time.time() + max(int(e.attente or 60), 60)
                ecrire_etat(st)
        raise
    if rep.get("ok") is not True:
        raise P.ErreurPortail("reponse_invalide")
    return rep


# ------------------------------------------------------------------ lecture des réponses (tout le reste est ignoré)
def lire_offres(rep):
    if rep.get("protocole") != P.PROTOCOLE or rep.get("vente") not in VENTES:
        raise P.ErreurPortail("reponse_invalide")
    tva = rep.get("tva")
    offres, vus = [], set()
    for o in rep.get("offres") if isinstance(rep.get("offres"), list) else []:
        if not isinstance(o, dict) or o.get("code") not in OFFRES or o["code"] in vus:
            continue
        d = o.get("duree_mois")
        if not (isinstance(d, int) and not isinstance(d, bool) and 1 <= d <= 120):
            continue
        if not all(isinstance(o.get(k), str) and RE_PRIX.fullmatch(o[k]) for k in ("prix_ht", "prix_ttc")):
            continue
        if not (isinstance(o.get("devise"), str) and RE_DEVISE.fullmatch(o["devise"])):
            continue
        vus.add(o["code"])
        offres.append({"code": o["code"], "duree_mois": d, "prix_ht": o["prix_ht"], "prix_ttc": o["prix_ttc"],
                       "devise": o["devise"], **{k: o.get(k) is True for k in ("renouvellement_auto", "conseille", "meilleur_prix")}})
    return {"vente": rep["vente"], "tva": tva if isinstance(tva, str) and RE_TVA.fullmatch(tva) else "",
            "offres": offres[:6], "quand": time.time()}


def lire_abonnement(rep):
    """(état affichable, licence) d'une réponse « etat » / « activation ». La licence ne va jamais dans l'état."""
    e = rep.get("etat")
    if e not in ETATS:
        raise P.ErreurPortail("reponse_invalide")
    ab = {"etat": e}
    if rep.get("offre") in OFFRES_ETAT:
        ab["offre"] = rep["offre"]
    for k in ("echeance", "fin_service"):
        if isinstance(rep.get(k), str) and P.RE_DATE.fullmatch(rep[k]):
            ab[k] = rep[k]
    j = rep.get("jours_restants")
    if isinstance(j, int) and not isinstance(j, bool) and -100000 < j < 100000:
        ab["jours_restants"] = j
    for k in ("renouvellement_auto", "resiliation_programmee", "test"):
        if isinstance(rep.get(k), bool):
            ab[k] = rep[k]
    lic = rep.get("licence")
    licence = lic if isinstance(lic, str) and P.RE_LICENCE.fullmatch(lic) and e != "revoquee" else ""
    if licence:
        ab["licence_fin"] = licence[-4:]
    dc = rep.get("derniere_commande")
    if isinstance(dc, dict) and dc.get("statut") in STATUTS_CMD:
        ab["derniere_commande"] = {"commande": dc["commande"] if isinstance(dc.get("commande"), str) and RE_COMMANDE.fullmatch(dc["commande"]) else "",
                                   "offre": dc.get("offre") if dc.get("offre") in OFFRES else "", "statut": dc["statut"]}
    return ab, licence


# ------------------------------------------------------------------ signature de la licence (clé publique de l'éditeur)
def message_signe(inst, licence, rep):
    """Ce que signe l'éditeur (proposé au portail, voir docs) : la licence liée à CETTE installation (empreinte),
    à son offre, son échéance et son caractère d'essai. Une licence d'une autre box ou changée en route ne passe pas."""
    return "\n".join(("IANPF-LICENCE-1", hashlib.sha256(inst.encode()).hexdigest(), licence,
                      str(rep.get("offre", "")), str(rep.get("echeance", "")),
                      "1" if rep.get("test") is True else "0")).encode()


def verifier_signature(inst, licence, rep):
    """None : pas de clé publique sur la box (le portail vérifie la clé à la liaison) ; True : signature valable ;
    sinon ErreurPortail("signature") : la licence n'est NI gardée NI utilisée."""
    try:
        fd = os.open(CLE_PUBLIQUE, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with C.fdopen_ordinaire(fd, "rb") as f:     # W-M2
            pem = f.read(8192)
    except OSError:
        return None
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
    except ImportError:
        raise P.ErreurPortail("python3-cryptography_absent")
    try:
        cle = load_pem_public_key(pem)
    except ValueError:
        raise P.ErreurPortail("cle_publique")
    if not isinstance(cle, Ed25519PublicKey):
        raise P.ErreurPortail("cle_publique")
    sig = rep.get("signature")
    if sig is None or sig == "":   # clé posée : signature OBLIGATOIRE (ABO2)
        raise P.ErreurPortail("signature_absente")
    if not isinstance(sig, str) or len(sig) > 200:
        raise P.ErreurPortail("signature")
    try:
        cle.verify(base64.b64decode(sig, validate=True), message_signe(inst, licence, rep))
    except (InvalidSignature, ValueError, binascii.Error):
        raise P.ErreurPortail("signature")
    return True


# ------------------------------------------------------------------ opérations
def noter(st, quoi, resultat, detail=""):
    st["operation"] = {"quoi": quoi, "resultat": resultat, "detail": detail if RE_CODE.fullmatch(detail or "") else "",
                       "quand": time.strftime("%Y-%m-%d %H:%M:%S")}


def evenement(cle, **p):
    try:
        C.evenement("info", "portail", "box", cle, auteur="abonnement", **p)
    except OSError:
        pass


def relier_si_besoin(st, licence):
    """Licence active reçue : relier() existant (code de récupération montré une fois sur la page). La clé ne va
    QUE dans portail.json."""
    conf = P.conf_portail()
    if conf:
        st["liaison"] = "ok" if conf.get("licence") == licence else "autre_licence"
        return
    try:
        code = P.relier(licence, url_base())
    except P.ErreurPortail as e:
        st["liaison"] = "refusee" if e.code == "refuse" else e.code
        raise P.ErreurPortail("liaison_" + ("refusee" if e.code == "refuse" else "impossible"), detail=e.code)
    # PF-H3 / PF-M1 (revue du 17/12, restauration) : dossier root masqué au service du portail, sans suivre de lien
    P.ecrire_octets(P.CODE_A_MONTRER, code.encode("ascii"), 0o600)
    st["liaison"] = "ok"
    evenement("msg.abonnement_relie")


def traiter_etat(st, inst, rep, relier=True):
    ab, licence = lire_abonnement(rep)
    if licence:
        ab["signature"] = "verifiee" if verifier_signature(inst, licence, rep) else "sans_cle"
    ancien = (st.get("abonnement") or {}).get("etat")
    st["abonnement"], st["maj"] = ab, time.time()
    if ab["etat"] in ("expiree", "revoquee") and ancien != ab["etat"]:
        evenement("msg.abonnement_" + ab["etat"])   # options du service coupées par le connecteur (rapport 403)
    if licence and ab["etat"] == "active" and relier:
        relier_si_besoin(st, licence)
    return ab


def op_offres():
    rep = appeler("offres")
    st = lire_etat()
    st["offres"] = lire_offres(rep)
    return st


def op_paiement(offre, langue):
    if offre not in OFFRES:
        raise P.ErreurPortail("offre")
    inst = installation(creer=True)
    rep = appeler("paiement", {"protocole": P.PROTOCOLE, "installation": inst, "offre": offre,
                               "langue": langue if langue in LANGUES else "en"})
    url = rep.get("url")
    # contrat § 3.2 : Stripe Checkout seulement ; la box ne l'ouvre JAMAIS, elle la montre à l'administrateur
    if not (isinstance(url, str) and RE_CHECKOUT.fullmatch(url)):
        raise P.ErreurPortail("url_paiement")
    st = lire_etat()
    st["paiement"] = {"url": url, "offre": offre, "quand": time.time(),
                      "commande": rep["commande"] if isinstance(rep.get("commande"), str) and RE_COMMANDE.fullmatch(rep["commande"]) else ""}
    st["suivi_jusqu"] = time.time() + SUIVI_DUREE
    return st


def op_etat(relier=True):
    st = lire_etat()
    inst = installation()
    if not inst:   # jamais rien acheté ni saisi depuis cette box : rien à demander
        st["abonnement"], st["maj"] = {"etat": "aucune"}, time.time()
        return st
    rep = appeler("etat", {"protocole": P.PROTOCOLE, "installation": inst})
    with P.Verrou():   # X-B8 : appelé aussi par le cycle du connecteur, hors verrou : relu et réécrit sous le verrou
        st = lire_etat()
        try:
            traiter_etat(st, inst, rep, relier)
        finally:
            ecrire_etat(st)
    return st


def op_simple(route):
    """resiliation / reprise (mensuel). Ensuite, « etat » pour montrer l'état exact."""
    inst = installation()
    if not inst:
        raise P.ErreurPortail("statut", detail="aucune_licence")
    rep = appeler(route, {"protocole": P.PROTOCOLE, "installation": inst})
    st = lire_etat()
    st["sans_objet"] = rep.get("sans_objet") is True
    ecrire_etat(st)
    evenement("msg.abonnement_" + route)
    return op_etat(relier=False)


def op_activation(licence):
    licence = re.sub(r"\s", "", str(licence or "")).upper()
    if not P.RE_LICENCE.fullmatch(licence):
        raise P.ErreurPortail("statut", detail="licence")
    inst = installation(creer=True)
    rep = appeler("activation", {"protocole": P.PROTOCOLE, "installation": inst, "licence": licence})
    if rep.get("activee") is not True:
        raise P.ErreurPortail("reponse_invalide")
    if "licence" in rep and rep.get("licence") != licence:
        raise P.ErreurPortail("licence_differente")
    rep = {**rep, "licence": licence}
    st = lire_etat()
    try:
        traiter_etat(st, inst, rep, True)
    finally:
        ecrire_etat(st)
    return st


def suivre():
    """Après « paiement » : « etat » toutes les 10 s jusqu'à la licence active (box reliée), une commande close
    (expirée, échec) ou 30 min. Le verrou du connecteur n'est tenu que le temps d'un appel."""
    fin = float(lire_etat().get("suivi_jusqu", 0) or 0)
    while time.time() < fin:
        time.sleep(SUIVI_PAS)
        try:
            with P.Verrou():
                st = op_etat()
        except P.ErreurPortail as e:
            if e.code.startswith("liaison_") or e.code in ("signature", "signature_absente", "cle_publique"):
                with P.Verrou():
                    st = lire_etat()
                    noter(st, "suivi", e.code, getattr(e, "detail", ""))
                    st["suivi_jusqu"] = 0
                    ecrire_etat(st)
                return 1
            continue   # portail lent ou injoignable : on réessaie au pas suivant
        ab = st.get("abonnement") or {}
        dc = ab.get("derniere_commande") or {}
        if (ab.get("etat") == "active" and st.get("liaison") == "ok") or dc.get("statut") in ("expiree", "echec"):
            break
    with P.Verrou():
        st = lire_etat()
        st["suivi_jusqu"] = 0
        ecrire_etat(st)
    return 0


def etat_quotidien():
    """Appelé par le cycle du connecteur (box reliée) HORS du verrou du portail depuis W-B5 : « etat » une fois par
    jour (contrat § 4), et seulement si l'administrateur a déjà agi sur la page Abonnement (identifiant d'installation
    présent). X-B8 (vérification de 1c4adb8, 17/12) : la date est lue et réécrite SOUS le verrou du portail (une
    opération lancée par l'interface ne perd plus son écriture) ; l'appel au portail se fait hors verrou."""
    if not installation():
        return
    with P.Verrou():
        st = lire_etat()
        if time.time() - float(st.get("maj", 0) or 0) < ETAT_QUOTIDIEN_S:
            return
        st["maj"] = time.time()   # même en cas d'échec : au plus un essai par jour
        ecrire_etat(st)
    try:
        op_etat(relier=False)
    except P.ErreurPortail:
        pass


# ------------------------------------------------------------------ commande
def principal(argv):
    cmd = argv[1] if len(argv) > 1 else ""
    if cmd not in ("offres", "paiement", "etat", "resiliation", "reprise", "activation", "suivre"):
        print("usage : voir l'en-tête du fichier", file=sys.stderr)
        return 2
    if cmd == "suivre":
        return suivre()
    try:
        with P.Verrou():
            if cmd == "offres":
                st = op_offres()
            elif cmd == "paiement":
                d = lire_demande("paiement") if "--demande" in argv else {"offre": argv[2] if len(argv) > 2 else "", "langue": "fr"}
                st = op_paiement(str(d.get("offre", "")), str(d.get("langue", "")))
            elif cmd == "etat":
                st = op_etat()
            elif cmd in ("resiliation", "reprise"):
                st = op_simple(cmd)
            else:
                if "--demande" not in argv:
                    raise P.ErreurPortail("demande_invalide")   # la clé ne passe jamais en argument
                st = op_activation(lire_demande("activation").get("licence", ""))
            noter(st, cmd, "ok")
            ecrire_etat(st)
    except P.ErreurPortail as e:
        detail = getattr(e, "detail", "")
        print("REFUSÉ :", e.code, detail, file=sys.stderr)
        with P.Verrou():
            st = lire_etat()
            noter(st, cmd, e.code, detail)
            ecrire_etat(st)
        return 1
    if cmd == "paiement":
        return suivre()
    return 0


if __name__ == "__main__":
    # P32F / AA-M1 (vérification de 9646e3b) : appel égaré hors root = sortie propre AVANT toute écriture
    sys.modules["ianpf_variables"].exiger_root("ianpf_abonnement.py")
    sys.exit(principal(sys.argv))
