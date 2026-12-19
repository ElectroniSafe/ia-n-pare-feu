#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE de la page « Abonnement » (ABO, 11/12/2026) contre un FAUX portail local.
# Lancé par banc/essai-abonnement.sh (qui démarre banc/faux-portail-abonnement.py en HTTPS sur 127.0.0.1, détaché,
# dans un espace réseau jetable quand il est root, et le tue à la sortie) :
#   python3 -I banc/essai-abonnement.py <port> <dossier du faux portail> <cert.pem> <cle-publique-editeur.pem>
# Couvre : offres listées, vente fermée, paiement (adresse Checkout simulée), licence récupérée et vérifiée (signature),
# licence au contenu modifié refusée (avec et sans clé publique), résiliation puis reprise, « J'ai déjà une clé »
# (bonne, inconnue, mal formée, déjà activée ailleurs), portail injoignable, débit (429 + Retry-After), AUCUNE requête
# avant une action de l'administrateur, aucune clé ni identifiant en clair dans les journaux, aucun prix ni clé Stripe
# dans le code livré (grep), aucun nom résolu autre que 127.0.0.1. Tout vit dans un dossier temporaire.
# Code de sortie 0 = tout passe.
# Licence : GPL-3.0-or-later
import contextlib, io, json, os, re, shutil, socket, ssl, sys, tempfile, threading, time, urllib.request

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.dirname(ICI)
PORT, FAUX, CERT, PUB = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
URL = f"https://127.0.0.1:{PORT}/api/ianpf"
TMP = tempfile.mkdtemp(prefix="ianpf-abonnement-")
ETC, VAR = os.path.join(TMP, "etc"), os.path.join(TMP, "var")
os.makedirs(ETC); os.makedirs(os.path.join(VAR, "portail"))
CONF = os.path.join(ETC, "ianpf.conf")
CLE_PUB = os.path.join(ETC, "cle-licences-editeur.pem")
os.environ.update(IANPF_CONF=CONF, IANPF_VAR=VAR, IANPF_JOURNAUX=os.path.join(TMP, "log"), IANPF_ETC=ETC,
                  IANPF_PORTAIL_CONF=os.path.join(ETC, "portail.json"), IANPF_PORTAIL_DOSSIER=os.path.join(VAR, "portail"),
                  IANPF_PORTAIL_JOURNAL=os.path.join(VAR, "portail-envoyes.jsonl"), IANPF_PORTAIL_SANS_SYSTEMCTL="1",
                  IANPF_RESTAURATION_DOSSIER=os.path.join(TMP, "restauration"),   # PF-M1 : code à montrer, demande
                  IANPF_ABO_CLE=CLE_PUB, SSL_CERT_FILE=CERT, IANPF_ABO_SUIVI_PAS="0.2", IANPF_ABO_SUIVI_DUREE="30")
for _k, _v in (("IANPF_VPN_DIR", "vpn-etc"), ("IANPF_VPN_VAR", "vpn-var"), ("IANPF_VPN_CONTRAT", "vpn-utilisateurs.json"),
               ("IANPF_VPN_SOCK", "vpn-portail.sock"), ("IANPF_IA_DOSSIER", "ia")):
    os.environ[_k] = os.path.join(TMP, _v)


def ecrire_conf(url=URL):
    open(CONF, "w").write(f'MODE=banc\nPORTAIL_URL="{url}"\n')


ecrire_conf()
shutil.copy(PUB, CLE_PUB)
NOMS = []
_gai = socket.getaddrinfo


def gai(hote, *a, **k):   # tout nom demandé est noté : seul 127.0.0.1 est permis
    NOMS.append(str(hote))
    return _gai(hote, *a, **k)


socket.getaddrinfo = gai
sys.path.insert(0, os.path.join(RACINE, "agent"))
import ianpf_commun as C
C.EVTS, C.VERROU, C.ETAT = (os.path.join(VAR, n) for n in ("evenements.jsonl", ".verrou", "etat.json"))
import ianpf_portail as P
import ianpf_abonnement as AB
import ianpf_action as A
A.ETAT_ABONNEMENT, A.DEMANDE_ABONNEMENT = AB.ETAT_A, AB.DEMANDE_A
A.DOSSIER_PORTAIL = P.DOSSIER
UNITES = []
A.lancer_unite = lambda unite, cmd, desc, netns=False, proprietes=(): UNITES.append((unite, list(cmd), netns)) or True
A.unite_active = lambda unite: False
CTX = ssl.create_default_context(cafile=CERT)
OK = [0, 0]
VUS = {"licences": set(), "installations": set()}


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK   " if cond else "ECHEC"), nom, ("— " + str(detail)[:300]) if detail != "" and not cond else "", flush=True)


def piloter(chemin, corps=None):
    req = urllib.request.Request(f"https://127.0.0.1:{PORT}{chemin}", data=json.dumps(corps or {}).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, context=CTX, timeout=10) as r:
        return json.loads(r.read())


def requetes():
    try:
        return [json.loads(l) for l in open(os.path.join(FAUX, "requetes.jsonl"), encoding="utf-8").read().splitlines()]
    except OSError:
        return []


def etat():
    return AB.lire_etat()


def portail_json():
    return P.lire_json(P.CONF_PORTAIL, {})


def noter_secrets():
    i = AB.installation()
    if i:
        VUS["installations"].add(i)
    lic = portail_json().get("licence")
    if lic:
        VUS["licences"].add(lic)


def nouvelle_box():
    noter_secrets()
    for p in (AB.INSTALLATION, P.CONF_PORTAIL, AB.ETAT_A, AB.DEMANDE_A, P.CODE_A_MONTRER, P.ETAT_P):
        if os.path.exists(p):
            os.remove(p)


def cli(*args):
    # « REFUSÉ : … » de l'agent gardé hors du journal de la porte (lignes ^REFUS comparées entre versions)
    with contextlib.redirect_stderr(io.StringIO()):
        return AB.principal(["ianpf_abonnement.py", *args])


def payer_et_suivre(offre):
    """Le service d'actions dépose la demande ; l'agent demande l'adresse Checkout puis suit « etat » ; pendant ce
    temps, le « client » paie (faux webhook du faux portail)."""
    r = A.a_abonnement({"op": "paiement", "offre": offre, "langue": "fr"})
    res = {}
    t = threading.Thread(target=lambda: res.setdefault("rc", cli("paiement", "--demande")))
    t.start()
    fin = time.time() + 15
    while time.time() < fin and not (etat().get("paiement") or {}).get("commande") and t.is_alive():
        time.sleep(0.1)
    cmd = (etat().get("paiement") or {}).get("commande", "")
    if cmd:
        piloter("/_banc/payer", {"commande": cmd})
    t.join(40)
    noter_secrets()
    return r, res.get("rc"), cmd


# ------------------------------------------------------------------ A1 : rien ne part avant une action
verifier("A1 contrat : « installation » masquée dans le journal des envois (SECRETS_CORPS)", "installation" in P.SECRETS_CORPS)
verifier("A1 cycle du connecteur, box non reliée : aucune connexion", P.cycle() is None)
AB.etat_quotidien()
st = AB.op_etat()
verifier("A1 état sans identifiant d'installation : « aucune », calculé SANS requête", st.get("abonnement", {}).get("etat") == "aucune")
r = A.a_abonnement({"op": "lire"})
verifier("A1 action « lire » (affichage de la page) : fichier local, aucune opération lancée", "etat" in r and not UNITES, r)
verifier("A1 AUCUNE requête au portail avant un clic de l'administrateur", requetes() == [], requetes())
verifier("A1 aucun identifiant d'installation créé avant un achat ou une clé", not os.path.exists(AB.INSTALLATION))

# ------------------------------------------------------------------ A2 : offres listées
n0 = len(requetes())
rc = cli("offres")
of = etat().get("offres", {})
prix = {o["code"]: (o["prix_ht"], o["prix_ttc"]) for o in of.get("offres", [])}
verifier("A2 offres : 3 offres reçues du portail, prix tels quels", rc == 0 and of.get("vente") == "ouverte"
         and prix == {"mois": ("11.11", "13.33"), "an": ("77.70", "93.24"), "2ans": ("99.90", "119.88")}, of)
verifier("A2 offres : « an » conseillée, « 2ans » meilleur prix, TVA reçue",
         [o["code"] for o in of["offres"] if o["conseille"]] == ["an"] and [o["code"] for o in of["offres"] if o["meilleur_prix"]] == ["2ans"]
         and of.get("tva") == "20")
rq = requetes()[n0:]
verifier("A2 offres : une seule requête, GET sans corps", len(rq) == 1 and rq[0]["methode"] == "GET" and rq[0]["cles"] is None, rq)
dern = open(P.JOURNAL_ENVOIS, encoding="utf-8").read().splitlines()[-1]
verifier("A2 journal des envois : l'appel « offres » y figure, corps vide", '"/abonnement/v1/offres"' in dern.replace(URL, "") or "abonnement/v1/offres" in dern)

# ------------------------------------------------------------------ A3 : vente fermée
piloter("/_banc/mode", {"vente": "fermee"})
rc = cli("offres")
verifier("A3 vente fermée : offres lues sans erreur, état « fermee »", rc == 0 and etat()["offres"]["vente"] == "fermee")
A.a_abonnement({"op": "paiement", "offre": "an", "langue": "fr"})
rc = cli("paiement", "--demande")
op = etat().get("operation", {})
verifier("A3 vente fermée : paiement refusé proprement (503 vente_fermee, message dédié)", rc == 1 and op.get("detail") == "vente_fermee", op)
fr = json.load(open(os.path.join(RACINE, "ui", "langues", "abonnement", "fr.json"), encoding="utf-8"))
verifier("A3 message clair « vente fermée » en français et en anglais", "abo.e_vente_fermee" in fr and "abo.vente_fermee" in fr
         and "abo.e_vente_fermee" in json.load(open(os.path.join(RACINE, "ui", "langues", "abonnement", "en.json"), encoding="utf-8")))
piloter("/_banc/mode", {"vente": "test"})

# ------------------------------------------------------------------ A4 / A5 : paiement, licence récupérée et vérifiée
nouvelle_box()
n0 = len(requetes())
r, rc, cmd = payer_et_suivre("an")
dem = UNITES[-1]
verifier("A4 action « paiement » : unité de suivi dans l'espace réseau de la box, aucun secret en argument",
         dem[0] == A.UNITE_ABONNEMENT_SUIVI and dem[2] is True and dem[1][-2:] == ["paiement", "--demande"], dem)
st = etat()
verifier("A4 paiement : adresse Stripe Checkout (simulée) reçue, commande notée", cmd.startswith("PF-")
         and st.get("paiement", {}).get("url", "").startswith("https://checkout.stripe.com/"), st.get("paiement"))
rq = requetes()[n0:]
verifier("A4 paiement : corps envoyé = protocole, installation, offre, langue (rien d'autre)",
         rq and rq[0]["chemin"].endswith("/paiement") and rq[0]["cles"] == ["installation", "langue", "offre", "protocole"], rq[:1])
pj = portail_json()
ab = st.get("abonnement", {})
verifier("A5 licence récupérée seule : box reliée (portail.json), sans copier-coller", rc == 0 and P.RE_LICENCE.fullmatch(pj.get("licence", ""))
         and pj.get("jeton") and st.get("liaison") == "ok", (rc, st.get("operation"), st.get("liaison")))
verifier("A5 licence vérifiée par la signature de l'éditeur (clé publique sur la box)", ab.get("signature") == "verifiee"
         and ab.get("etat") == "active" and ab.get("test") is True, ab)
verifier("A5 la clé n'est gardée QUE dans portail.json (abonnement.json : 4 derniers caractères)",
         pj.get("licence", "x")[-4:] == ab.get("licence_fin") and pj.get("licence", "x") not in open(AB.ETAT_A).read())
verifier("A5 code de récupération déposé pour un seul affichage", os.path.exists(P.CODE_A_MONTRER))
verifier("A5 suivi arrêté une fois la licence reçue", float(st.get("suivi_jusqu", 1) or 0) == 0)
mauvaise = "https://checkout.stripe.com.evil.example/pay"
piloter("/_banc/mode", {"url_paiement": mauvaise})
nouvelle_box()
A.a_abonnement({"op": "paiement", "offre": "mois", "langue": "en"})
rc = cli("paiement", "--demande")
verifier("A4 adresse de paiement hors checkout.stripe.com : refusée, jamais montrée", rc == 1
         and etat().get("operation", {}).get("resultat") == "url_paiement" and mauvaise not in json.dumps(etat()))
piloter("/_banc/mode", {"url_paiement": ""})

# ------------------------------------------------------------------ A6 : licence au contenu modifié refusée
nouvelle_box()
piloter("/_banc/mode", {"falsifier": True})
r, rc, cmd = payer_et_suivre("2ans")
st = etat()
verifier("A6 licence modifiée en route, clé publique présente : refusée (signature), rien enregistré",
         rc == 1 and st.get("operation", {}).get("resultat") == "signature" and not os.path.exists(P.CONF_PORTAIL)
         and "licence_fin" not in st.get("abonnement", {}), (rc, st.get("operation")))
nouvelle_box()
os.remove(CLE_PUB)
r, rc, cmd = payer_et_suivre("2ans")
st = etat()
verifier("A6 licence modifiée en route, SANS clé publique : refusée par le portail à la liaison (403), rien enregistré",
         rc == 1 and st.get("operation", {}).get("resultat") == "liaison_refusee" and not os.path.exists(P.CONF_PORTAIL), st.get("operation"))
shutil.copy(PUB, CLE_PUB)
piloter("/_banc/mode", {"falsifier": False})

# ------------------------------------------------------------------ A6b-e (ABO2) : signature OBLIGATOIRE quand la clé est posée
nouvelle_box()
piloter("/_banc/mode", {"signature": "absente"})
r, rc, cmd = payer_et_suivre("an")
st = etat()
verifier("A6b clé publique posée + licence SANS signature : refusée (signature_absente), rien enregistré",
         rc == 1 and st.get("operation", {}).get("resultat") == "signature_absente" and not os.path.exists(P.CONF_PORTAIL)
         and "licence_fin" not in st.get("abonnement", {}), (rc, st.get("operation")))
K0 = "IANPF-MAN00-AAAAA-BBBBB-CCCCC"
piloter("/_banc/cle", {"licence": K0, "offre": "libre", "jours": 100})
nouvelle_box()
A.a_abonnement({"op": "activation", "licence": K0})
rc = cli("activation", "--demande")
st = etat()
verifier("A6b « J'ai déjà une clé » SANS signature, clé publique posée : refusée, box non reliée",
         rc == 1 and st.get("operation", {}).get("resultat") == "signature_absente" and not os.path.exists(P.CONF_PORTAIL), st.get("operation"))
nouvelle_box()
piloter("/_banc/mode", {"signature": "fausse"})
r, rc, cmd = payer_et_suivre("an")
st = etat()
verifier("A6c clé publique posée + signature FAUSSE (autre clé) : refusée (signature), rien enregistré",
         rc == 1 and st.get("operation", {}).get("resultat") == "signature" and not os.path.exists(P.CONF_PORTAIL)
         and "licence_fin" not in st.get("abonnement", {}), (rc, st.get("operation")))
nouvelle_box()
os.remove(CLE_PUB)
piloter("/_banc/mode", {"signature": "absente"})
r, rc, cmd = payer_et_suivre("an")
st = etat()
verifier("A6d SANS clé publique + licence sans signature : comportement d'avant (acceptée, vérifiée par la liaison)",
         rc == 0 and st.get("liaison") == "ok" and st.get("abonnement", {}).get("signature") == "sans_cle", (rc, st.get("operation")))
shutil.copy(PUB, CLE_PUB)
piloter("/_banc/mode", {"signature": "bonne"})
_fr = json.load(open(os.path.join(RACINE, "ui", "langues", "abonnement", "fr.json"), encoding="utf-8"))
_en = json.load(open(os.path.join(RACINE, "ui", "langues", "abonnement", "en.json"), encoding="utf-8"))
verifier("A6e message clair en français et en anglais : signature absente, signature fausse ou licence modifiée",
         all(k in d and "{" not in d[k] for d in (_fr, _en) for k in ("abo.e_signature_absente", "abo.e_signature")))

# ------------------------------------------------------------------ A7 : résiliation puis reprise
nouvelle_box()
r, rc, cmd = payer_et_suivre("mois")
verifier("A7 mensuel payé : actif, renouvellement automatique", rc == 0 and etat()["abonnement"].get("renouvellement_auto") is True)
rc = cli("resiliation")
ab = etat()["abonnement"]
verifier("A7 résiliation : « resiliee », renouvellement coupé, service jusqu'à l'échéance", rc == 0 and ab["etat"] == "resiliee"
         and ab.get("renouvellement_auto") is False and ab.get("resiliation_programmee") is True and ab.get("echeance"), ab)
rc = cli("reprise")
ab = etat()["abonnement"]
verifier("A7 reprise : de nouveau actif, renouvellement automatique", rc == 0 and ab["etat"] == "active" and ab.get("renouvellement_auto") is True, ab)
ev = open(C.EVTS, encoding="utf-8").read()
verifier("A7 résiliation et reprise tracées au journal des évènements", "msg.abonnement_resiliation" in ev and "msg.abonnement_reprise" in ev)
nouvelle_box()
payer_et_suivre("an")
rc = cli("resiliation")
verifier("A7 1 an : « paiement unique, sans renouvellement » (sans_objet)", rc == 0 and etat().get("sans_objet") is True)

# ------------------------------------------------------------------ A8 : « J'ai déjà une clé »
K1 = "IANPF-MAN11-AAAAA-BBBBB-CCCCC"
piloter("/_banc/cle", {"licence": K1, "offre": "libre", "jours": 200})
VUS["licences"].add(K1)
nouvelle_box()
r = A.a_abonnement({"op": "activation", "licence": " ianpf-man11-aaaaa- bbbbb-ccccc "})
dem = json.load(open(AB.DEMANDE_A))
verifier("A8 clé saisie : majuscules, sans espaces, déposée en fichier root (jamais en argument)",
         dem.get("licence") == K1 and K1 not in " ".join(UNITES[-1][1]) and UNITES[-1][1][-2:] == ["activation", "--demande"])
rc = cli("activation", "--demande")
st = etat()
verifier("A8 bonne clé : activée, box reliée avec CETTE clé, signature vérifiée", rc == 0 and portail_json().get("licence") == K1
         and st["abonnement"].get("offre") == "libre" and st["abonnement"].get("signature") == "verifiee", st.get("operation"))
verifier("A8 fichier de demande effacé après lecture", not os.path.exists(AB.DEMANDE_A))
nouvelle_box()
A.a_abonnement({"op": "activation", "licence": "IANPF-INCON-NUEXX-XXXXX-XXXXX"})
rc = cli("activation", "--demande")
verifier("A8 clé inconnue : refusée (licence_inconnue), rien enregistré", rc == 1 and etat()["operation"].get("detail") == "licence_inconnue"
         and not os.path.exists(P.CONF_PORTAIL), etat().get("operation"))
A.a_abonnement({"op": "activation", "licence": K1})
rc = cli("activation", "--demande")
verifier("A8 clé déjà utilisée sur un autre pare-feu : refusée (licence_deja_activee)", rc == 1
         and etat()["operation"].get("detail") == "licence_deja_activee", etat().get("operation"))
n0 = len(requetes())
try:
    A.a_abonnement({"op": "activation", "licence": "pas une clé"})
    refus = ""
except A.Refus as e:
    refus = e.code
try:
    AB.op_activation("abc")
    err = ""
except P.ErreurPortail as e:
    err = e.detail
verifier("A8 clé mal formée : refusée par le service root ET par l'agent, sans aucune requête", refus == "licence" and err == "licence"
         and len(requetes()) == n0)

# ------------------------------------------------------------------ A9 : portail injoignable ; A10 : débit
s_ = socket.socket(); s_.bind(("127.0.0.1", 0)); libre = s_.getsockname()[1]; s_.close()
ecrire_conf(f"https://127.0.0.1:{libre}/api/ianpf")
t0 = time.time()
rc = cli("offres")
verifier("A9 portail injoignable : erreur propre « injoignable », rapide, rien d'autre", rc == 1
         and etat()["operation"].get("resultat") == "injoignable" and time.time() - t0 < 15, etat().get("operation"))
ecrire_conf()
piloter("/_banc/mode", {"debit": True})
rc = cli("offres")
n1 = len(requetes())
rc2 = cli("offres")
verifier("A10 429 + Retry-After : « debit » affiché, AUCUNE nouvelle requête pendant la pause", rc == 1 and rc2 == 1
         and etat()["operation"].get("detail") == "debit" and len(requetes()) == n1 and etat().get("pause_jusqu", 0) > time.time() + 60)
piloter("/_banc/mode", {"debit": False})
st = etat(); st["pause_jusqu"] = 0; AB.ecrire_etat(st)

# ------------------------------------------------------------------ A11 : « etat » une fois par jour, box reliée
nouvelle_box()
A.a_abonnement({"op": "activation", "licence": "IANPF-MAN22-AAAAA-BBBBB-CCCCC"})
piloter("/_banc/cle", {"licence": "IANPF-MAN22-AAAAA-BBBBB-CCCCC", "jours": 30})
VUS["licences"].add("IANPF-MAN22-AAAAA-BBBBB-CCCCC")
cli("activation", "--demande")
st = etat(); st["maj"] = 0; AB.ecrire_etat(st)
n0 = len(requetes())
P.cycle(forcer=True)
etats = [x for x in requetes()[n0:] if x["chemin"].endswith("/abonnement/v1/etat")]
P.cycle(forcer=True)
etats2 = [x for x in requetes()[n0:] if x["chemin"].endswith("/abonnement/v1/etat")]
verifier("A11 box reliée : « etat » demandé par le connecteur une fois par jour, pas à chaque cycle", len(etats) == 1 and len(etats2) == 1, (etats, etats2))
noter_secrets()

# ------------------------------------------------------------------ A12 : aucune clé ni identifiant en clair dans les journaux
secrets_vus = VUS["licences"] | VUS["installations"]
fautifs = []
for d, _, fs in os.walk(TMP):
    for f in fs:
        p = os.path.join(d, f)
        if p in (P.CONF_PORTAIL, AB.INSTALLATION) or f.startswith("portail.json"):
            continue
        b = open(p, "rb").read()
        fautifs += [f"{os.path.relpath(p, TMP)} : …{s[-6:]}" for s in secrets_vus if s.encode() in b]
verifier(f"A12 aucune des {len(VUS['licences'])} clés ni des {len(VUS['installations'])} identifiants en clair hors portail.json / abonnement-installation",
         len(VUS["licences"]) >= 4 and len(VUS["installations"]) >= 6 and not fautifs, fautifs)
lignes = [json.loads(l) for l in open(P.JOURNAL_ENVOIS, encoding="utf-8")]
corps = [l["corps"] for l in lignes if "abonnement/v1/" in l["adresse"] and l["corps"]]
verifier("A12 journal des envois : identifiant et clé masqués (« *** »)", corps and all(c.get("installation") == "***" for c in corps)
         and all(c.get("licence") == "***" for c in corps if "licence" in c), corps[:2])
ok_rgpd = all(set(c) <= {"protocole", "installation", "offre", "langue", "licence"} for c in corps)
verifier("A12 RGPD : rien d'autre que protocole, installation, offre, langue, clé (aucune adresse, aucun nom)", ok_rgpd, corps)

# ------------------------------------------------------------------ A13 : aucun prix ni clé Stripe dans le code livré
LIVRES = ["agent/ianpf_abonnement.py", "ui/modules/abonnement.py", "ui/gabarits/abonnement.html",
          "ui/langues/abonnement/fr.json", "ui/langues/abonnement/en.json", "agent/ianpf_action.py", "agent/ianpf_portail.py"]
RX_PRIX = re.compile(r"\d+[.,]\d{2}\s*(€|EUR|euros?)\b|€|\bEUR\b|\"prix_(ht|ttc)\"\s*:\s*\"\d|\b(sk|rk)_(live|test)_[A-Za-z0-9]|\bwhsec_[A-Za-z0-9]|\bprice_[A-Za-z0-9]{8}")
trouves = []
for f in LIVRES:
    for i, l in enumerate(open(os.path.join(RACINE, f), encoding="utf-8"), 1):
        if RX_PRIX.search(l) or any(x in l for x in ("11.11", "77.70", "99.90", "93.24", "119.88")):
            trouves.append(f"{f}:{i}")
verifier("A13 grep : aucun prix, aucune devise, aucune clé Stripe dans le code de la page (offres et prix du portail)", not trouves, trouves)

# ------------------------------------------------------------------ A14 : aucun autre nom que 127.0.0.1
verifier("A14 aucun nom résolu hormis 127.0.0.1 (jamais portail.electronisafe.cloud ni Stripe)",
         NOMS and set(NOMS) == {"127.0.0.1"}, sorted(set(NOMS)))

shutil.rmtree(TMP, ignore_errors=True)
print(f"Bilan : {OK[0]} réussis, {OK[1]} échoués.")
sys.exit(1 if OK[1] else 0)
