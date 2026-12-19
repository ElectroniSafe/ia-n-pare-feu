#!/usr/bin/env python3
# IA-N Pare-feu — essais unitaires du nettoyeur de boîtes mail, SANS boîte réelle, SANS réseau, SANS root :
# règles anti-arnaque sur le jeu d'essai synthétique (banc/courrier-essais/fabriquer.py), lecture de
# l'authentification (en-tête forgé ignoré), liste blanche apprise, coffre AES-GCM, validation des
# requêtes, service complet sur une boîte SIMULÉE en mémoire (observation, déplacement, bouton
# « ce n'était pas une arnaque », journal sans contenu, résumé, purge 30 jours), rendu des 3 pages
# dans les 24 langues, temps d'analyse par message ; MODE « DÉFI HUMAIN » (section L) sur un faux serveur IMAP et
# un faux serveur SMTP locaux en TLS (banc/courrier-essais/faux_smtp.py).
# OCR : Tesseract réel s'il est installé ; sinon un OCR SIMULÉ (texte connu des images du jeu d'essai)
# et le résultat le dit : « OCR réel : à prouver sur le banc ».
# Usage : python3 banc/essai-courrier.py   (code 0 = tout bon)
# Licence : GPL-3.0-or-later
import hashlib, json, os, secrets, shutil, sys, tempfile, time
ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.join(ICI, "..")
ETC = os.path.join(RACINE, "etc") if os.path.isdir(os.path.join(RACINE, "etc")) else os.path.join(RACINE, "etc-modeles")  # copie installée : etc-modeles
sys.path.insert(0, os.path.join(RACINE, "agent"))
sys.path.insert(0, os.path.join(ICI, "courrier-essais"))
TMP = tempfile.mkdtemp(prefix="ianpf-courrier-essai-")
os.environ["IANPF_COURRIER_DIR"] = os.path.join(TMP, "etat")
os.environ["IANPF_COURRIER_CLE"] = os.path.join(TMP, "cle")
os.environ["IANPF_COURRIER_MARQUES"] = os.path.join(ETC, "courrier-marques.json")
os.environ["IANPF_COURRIER_MARQUES_LOCAL"] = os.path.join(ICI, "courrier-essais", "marques-banc.json")
os.environ["IANPF_COURRIER_LISTES"] = os.path.join(TMP, "menaces.zone")
os.environ["IANPF_CLAMD"] = os.path.join(TMP, "pas-de-clamd")
os.environ["IANPF_RSPAMD"] = "http://127.0.0.1:9"          # aucun Rspamd ici : l'analyse doit s'en passer
os.environ["IANPF_RSPAMD_CTRL"] = "http://127.0.0.1:9"
# REJEU COURRIER (passage 12 : 147 réussis, 17 échoués au banc, 164/0 hors banc) : l'essai n'a PAS de ClamAV
# (IANPF_CLAMD ci-dessus) ; en « auto », la présence de /usr/sbin/clamd sur la MACHINE qui joue l'essai rendait
# l'antivirus « attendu », donc chaque message « non analysé » -> signalé -> section L (défi) entière en « suspect ».
# Le résultat ne dépend plus de la machine : antivirus non attendu ici (le cas « attendu mais muet » est prouvé
# par essai-courrier-audit, contexte antivirus_attendu=True).
os.environ["IANPF_COURRIER_ANTIVIRUS"] = "non"
os.environ.pop("IANPF_COURRIER_CA_BANC", None)

# NOMS-DNS-HORS-LISTE (passage 12) : « serveur-inexistant.invalid » était demandé (A et AAAA) au résolveur de l'hôte.
# AUCUNE résolution réelle dans cet essai : adresse littérale et « localhost » (boucle locale) répondues sans
# requête ; tout autre nom = « introuvable » (gaierror), noté, et seuls les noms DÉCLARÉS ici sont admis (contrôle Z).
import socket as _socket
_VRAI_GAI = _socket.getaddrinfo
NOMS_DECLARES = {"serveur-inexistant.invalid"}
NOMS_DEMANDES = []


def _gai_sans_reseau(host, *a, **k):
    h = host.decode("ascii", "replace") if isinstance(host, bytes) else host
    if h is None:
        return _VRAI_GAI(host, *a, **k)
    for fam in (_socket.AF_INET, _socket.AF_INET6):
        try:
            _socket.inet_pton(fam, h.split("%")[0])
            return _VRAI_GAI(host, *a, **k)              # adresse littérale : aucune requête DNS
        except (OSError, ValueError):
            pass
    if h.lower().rstrip(".") in ("localhost", "localhost.localdomain"):
        return _VRAI_GAI("127.0.0.1", *a, **k)
    NOMS_DEMANDES.append(h)
    raise _socket.gaierror(_socket.EAI_NONAME, "nom introuvable (essai hors ligne : aucune résolution réelle)")


_socket.getaddrinfo = _gai_sans_reseau
os.environ["IANPF_CONF"] = os.path.join(TMP, "ianpf.conf")
os.environ["IANPF_LANGUES"] = os.path.join(RACINE, "ui", "langues")
with open(os.environ["IANPF_COURRIER_CLE"], "w") as f:
    f.write(secrets.token_hex(32))
with open(os.environ["IANPF_COURRIER_LISTES"], "w") as f:
    f.write("$TTL 300\nphishing-connu.example CNAME .\n*.phishing-connu.example CNAME .\n")
import fabriquer as F
import ianpf_courrier_regles as R
import ianpf_courrier as S

OK = KO = 0


def verif(nom, cond, detail=""):
    global OK, KO
    if cond:
        OK += 1
        print(f"ok   {nom}")
    else:
        KO += 1
        print(f"ÉCHEC {nom} {detail}")


# ------------------------------------------------------------------ jeu d'essai (fournisseur : DKIM réel si dkimpy)
CORPUS = os.path.join(TMP, "corpus")
man = F.fabriquer(CORPUS, livraison=True, cle_dkim=os.path.join(TMP, "dkim-essai.key"))
msgs = {n: open(os.path.join(CORPUS, n), "rb").read() for n in man["messages"]}
print(f"jeu d'essai : {len(msgs)} messages, DKIM {'RÉEL (dkimpy)' if man['dkim_reel'] else 'SIMULÉ (dkimpy absent)'}")
textes_images = {}
for m in man["messages"].values():
    textes_images.update(m["images"])


def ocr_simule(images):
    return "\n".join(textes_images.get(hashlib.sha256(i).hexdigest(), "") for i in images[:3]), {"ocr": "simule"}


OCR_REEL = os.path.exists("/usr/bin/tesseract")
OCR = R.ocr_tesseract if OCR_REEL else ocr_simule
MARQUES = R.charger_marques(os.environ["IANPF_COURRIER_MARQUES"], os.environ["IANPF_COURRIER_MARQUES_LOCAL"])
MENACES = R.charger_domaines_menaces([os.environ["IANPF_COURRIER_LISTES"]])


def ctx(**k):
    base = {"marques": MARQUES, "serveurs_confiance": ["mx.banc.test"], "ocr": OCR, "sel": "sel-essai", "menaces": MENACES}
    base.update(k)
    return base


# ------------------------------------------------------------------ A. le cas réel et les mails à ne jamais toucher
temps = []
for nom, meta in man["messages"].items():
    t0, c0 = time.perf_counter(), time.process_time()
    v = R.analyser(msgs[nom], ctx())
    temps.append(((time.perf_counter() - t0) * 1000, (time.process_time() - c0) * 1000, nom))
    d = R.decision(v)
    attendu = {"deplace": "deplacer", "intact": "rien", "intact_apres_apprentissage": "deplacer"}[meta["attendu"]]
    verif(f"A {nom} ({meta['famille']}) -> {attendu}", d == attendu, f"(obtenu {d}, score {v['score']}, {v['raisons']})")
    if meta["famille"] == "doctolib":
        verif(f"A {nom} protégé : vraie marque + DKIM aligné", v["protege"] and v["authentification"] == "aligne", str(v))
    if meta["famille"] == "arnaque":
        verif(f"A {nom} : marque vue dans l'image", any(r.startswith("marque_sans_rapport:doctolib") for r in v["raisons"]), str(v["raisons"]))

# sans OCR (petite machine, OCR coupé) : les 5 arnaques restent rangées par leur structure seule
for nom, meta in man["messages"].items():
    if meta["famille"] in ("arnaque", "doctolib", "perso"):
        v = R.analyser(msgs[nom], ctx(ocr=None))
        attendu = "deplacer" if meta["famille"] == "arnaque" else "rien"
        verif(f"B sans OCR {nom} -> {attendu}", R.decision(v) == attendu, f"(score {v['score']} {v['raisons']})")

# ------------------------------------------------------------------ C. authentification
def avec_ar(brut, *lignes):
    return "".join(f"Authentication-Results: {l}\r\n" for l in lignes).encode() + brut


sans_ar = msgs["06-doctolib.eml"].split(b"\r\n", 4)[-1] if msgs["06-doctolib.eml"].startswith(b"Authentication-Results") else msgs["06-doctolib.eml"]
# l'en-tête du fournisseur dit « fail », un faux « pass » plus bas (posé par l'expéditeur) est ignoré
forge = avec_ar(sans_ar.replace(b"DKIM-Signature", b"X-Ancienne-Signature"),
                "mx.banc.test; dkim=fail header.d=doctolib.test; spf=fail smtp.mailfrom=x@pirate.example; dmarc=fail header.from=notifications.doctolib.test",
                "mx.banc.test; dkim=pass header.d=doctolib.test; dmarc=pass header.from=notifications.doctolib.test")
v = R.analyser(forge, ctx())
verif("C1 faux « pass » sous l'en-tête du fournisseur : ignoré, usurpation", v["authentification"] == "non_aligne" and R.decision(v) == "deplacer", str(v))
v = R.analyser(avec_ar(sans_ar, "mx.pirate.example; dkim=pass header.d=doctolib.test; dmarc=pass header.from=notifications.doctolib.test"), ctx())
verif("C2 serveur d'authentification non reconnu : pas de protection", not v["protege"] and v["authentification"] == "inconnu", str(v))
ms = avec_ar(sans_ar, "spf=pass (sender IP is 192.0.2.1) smtp.mailfrom=notifications.doctolib.test; dkim=pass (signature was verified) header.d=doctolib.test;dmarc=pass action=none header.from=notifications.doctolib.test;compauth=pass reason=100")
# audit COU-4 : sans identifiant, l'en-tête n'est cru qu'avec les marqueurs d'Exchange Online (compauth= ET une ligne
# Received d'Exchange Online AU-DESSUS de l'en-tête)
v = R.analyser(b"Received: from AM0PR01MB1234.eurprd01.prod.exchangelabs.com by AM0PR01MB5678.eurprd01.prod.protection.outlook.com\r\n" + ms,
               ctx(serveurs_confiance=["*"]))
verif("C3 format Microsoft 365 (sans identifiant) lu", v["protege"] and v["authentification"] == "aligne", str(v))
v = R.analyser(ms, ctx(serveurs_confiance=["*"]))
verif("C3b format Microsoft 365 SANS ligne Received d'Exchange Online au-dessus : non cru (audit COU-4)",
      not v["protege"] and v["authentification"] == "inconnu", str(v))
verif("C4 domaine d'organisation", R.domaine_org("mail.doctolib.fr") == "doctolib.fr" and R.domaine_org("a.b.gob.cl") == "b.gob.cl"
      and R.domaine_org("x.co.uk") == "x.co.uk", R.domaine_org("a.b.gob.cl"))
verif("C5 domaine tronqué : jamais complet", R.domaine_tronque("contacto.ejemplo-ferreteria-sur.cl") == "ej….cl")

# ------------------------------------------------------------------ D. liste blanche, virus, liens, mots ambigus
fp1, fp2 = msgs["10-faux_positif.eml"], msgs["11-faux_positif.eml"]
v1 = R.analyser(fp1, ctx())
lb = {v1["expediteur_empreinte"]}
v2 = R.analyser(fp2, ctx(liste_blanche=lb))
verif("D1 faux positif appris : le suivant n'est plus déplacé", R.decision(v1) == "deplacer" and R.decision(v2) == "rien" and v2["protege"], str(v2))
v3 = R.analyser(avec_ar(fp2.split(b"\r\n", 4)[-1], "mx.banc.test; spf=fail smtp.mailfrom=secretariat@club-essai.test; dkim=fail; dmarc=fail header.from=club-essai.test"),
                ctx(liste_blanche=lb))
verif("D2 liste blanche refusée si l'authentification échoue (adresse usurpée)", not v3["protege"], str(v3))
v = R.analyser(msgs["09-perso.eml"], ctx(clamav={"virus": True}, liste_blanche={R.empreinte("sel-essai", "marie.exemple@courriel-perso.test")}))
verif("D3 virus : toujours rangé, même d'un expéditeur de confiance", v["categorie"] == "virus" and R.decision(v) == "deplacer")
lien = (b"From: \"Service\" <info@boutique-essai.test>\r\nSubject: Votre colis\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
        b"<p>Bonjour, votre colis La Poste est bloque.</p><a href=\"https://phishing-connu.example/x\">https://www.laposte.fr/suivi</a>"
        b"<a href=\"http://203.0.113.9/p\">ici</a>")
v = R.analyser(lien, ctx())
verif("D4 liens : liste de menaces + texte trompeur + adresse IP", {"lien_liste_menaces", "lien_texte_trompeur", "lien_ip"} <= set(v["raisons"])
      and R.decision(v) == "deplacer", str(v["raisons"]))
corps_orange = b"From: \"Paul\" <paul@ami-essai.test>\r\nSubject: jus\r\n\r\nJ'ai achete du jus d'orange et des pommes.\r\n"
nom_orange = b"From: \"Orange\" <service@ami-essai.test>\r\nSubject: facture\r\n\r\nVotre facture est disponible.\r\n"
va, vb = R.analyser(corps_orange, ctx()), R.analyser(nom_orange, ctx())
verif("D5 mot ambigu « orange » : ignoré dans le corps, compté dans le nom", "orange" not in va["marques"] and "orange" in vb["marques"], f"{va['marques']} {vb['marques']}")
gros = b"From: a@b.test\r\nSubject: x\r\n\r\n" + b"A" * (R.TAILLE_MAX_MESSAGE + 10)
v = R.analyser(gros, ctx())
verif("D6 message géant : en-têtes seuls, pas de plantage", isinstance(v["score"], float) or isinstance(v["score"], int))
bombe = R.preparer_image(b"\x89PNG\r\n\x1a\n" + b"\0" * 8 + (60000).to_bytes(4, "big") + (60000).to_bytes(4, "big") + b"\0" * 100)
verif("D7 image géante annoncée (bombe) : refusée avant décodage", bombe is None)

# ------------------------------------------------------------------ E. coffre et validation
c = S.coffre()
b = c.chiffrer({"mot_de_passe": "essai"}, "c-000000000001")
try:
    c.dechiffrer(b, "c-000000000002"); faux_ok = True
except Exception:
    faux_ok = False
verif("E1 coffre : aller-retour, et refus pour un autre compte", c.dechiffrer(b, "c-000000000001") == {"mot_de_passe": "essai"} and not faux_ok
      and "essai" not in b)


def refuse(nom, op, p):
    try:
        S.valider_requete(op, p)
    except ValueError:
        verif(nom, True); return
    verif(nom, False, "(accepté)")


refuse("E2 adresse invalide", "ajouter_imap", {"adresse": "pas-une-adresse", "hote": "imap.x.test", "port": 993, "tls": "ssl", "identifiant": "a", "mot_de_passe": "b"})
refuse("E3 port booléen", "ajouter_imap", {"adresse": "a@b.test", "hote": "imap.x.test", "port": True, "tls": "ssl", "identifiant": "a", "mot_de_passe": "b"})
refuse("E4 mot de passe avec retour à la ligne (injection IMAP)", "ajouter_imap", {"adresse": "a@b.test", "hote": "imap.x.test", "port": 993, "tls": "ssl", "identifiant": "a", "mot_de_passe": "b\r\nA1 LOGOUT"})
refuse("E5 retour OAuth vers un autre site", "oauth_code", {"compte": "c-0123456789ab", "url": "https://pirate.example/?code=x"})
refuse("E6 hôte IMAP = lien local", "ajouter_imap", {"adresse": "a@b.test", "hote": "169.254.169.254", "port": 993, "tls": "ssl", "identifiant": "a", "mot_de_passe": "b"})
refuse("E7 Gmail sans secret client", "ajouter_oauth", {"fournisseur": "gmail", "adresse": "a@b.test", "client_id": "123456789-abc.apps.googleusercontent.com", "client_secret": "", "tenant": ""})
refuse("E8 opération inconnue", "supprimer_tout", {})
verif("E9 requête correcte acceptée", S.valider_requete("decision", {"entree": "0123456789abcdef", "verdict": "ham", "portee": "domaine"})["portee"] == "domaine")
try:
    S.https("GET", "https://pirate.example/x"); hors = False
except S.ErreurFournisseur as e:
    hors = e.code == "hote_refuse"
verif("E11 https() refuse un hôte hors liste fermée, sans connexion", hors)

# ------------------------------------------------------------------ F. service complet sur une boîte SIMULÉE
class BoiteSimulee:
    """Boîte en mémoire : INBOX / ARNAQUES ; compte les déplacements."""
    def __init__(self):
        self.dossiers = {"INBOX": {}, "ARNAQUES": {}}
        self.n = 0

    def livrer(self, brut):
        self.n += 1
        self.dossiers["INBOX"][self.n] = brut
        return {"dossier": "INBOX", "uidvalidity": 1, "uid": self.n}

    def connecter(self):
        pass

    def fermer(self):
        pass

    def recuperer(self, ref):
        return self.dossiers[ref["dossier"]].get(ref["uid"])

    def deplacer(self, ref, vers_arnaques):
        dst = "ARNAQUES" if vers_arnaques else "INBOX"
        brut = self.dossiers[ref["dossier"]].pop(ref["uid"])
        self.n += 1
        self.dossiers[dst][self.n] = brut
        return {"dossier": dst, "uidvalidity": 1, "uid": self.n}


boite = BoiteSimulee()
S.boite = lambda compte: boite
compte = S.nouveau_compte("imap", "patient.essai@boite-essai.test", imap={"hote": "imap.banc.test", "port": 993, "tls": "ssl", "identifiant": "x"})
S.maj_compte(compte["id"], etat="actif", serveurs_confiance=["mx.banc.test"])
compte = S.comptes()[compte["id"]]
verif("F1 nouvelle boîte : observation 7 jours par défaut", S.en_observation(compte))
r0 = boite.livrer(msgs["01-arnaque.eml"])
S.traiter(boite, compte, r0, msgs["01-arnaque.eml"])
verif("F2 observation : arnaque signalée, PAS déplacée", r0["uid"] in boite.dossiers["INBOX"] and S.lire_lignes("journal.jsonl")[-1]["action"] == "signale")
S.maj_compte(compte["id"], observation_jusqu=0)
compte = S.comptes()[compte["id"]]
avant = time.time()
for nom in sorted(msgs):
    if nom == "11-faux_positif.eml":
        continue
    S.traiter(boite, compte, boite.livrer(msgs[nom]), msgs[nom])
dans_arnaques = {S.R.lire_message(b)["entetes"]["Subject"] for b in boite.dossiers["ARNAQUES"].values()}
dans_inbox = {S.R.lire_message(b)["entetes"]["Subject"] for b in boite.dossiers["INBOX"].values()}
verif("F3 les 5 arnaques rangées dans le dossier des arnaques", sum(1 for s in dans_arnaques if "Doctolib" not in s and s.lower().startswith(("fw", "tr", "fwd"))) >= 5, str(dans_arnaques))
verif("F4 les 3 vrais mails Doctolib restent en boîte de réception", sum(1 for s in dans_inbox if "rendez-vous" in s) == 3, str(dans_inbox))
verif("F5 le transfert personnel reste en boîte de réception", "Fw: photos du week-end" in dans_inbox)
journal = S.lire_lignes("journal.jsonl")
brut_journal = open(S.chemin("journal.jsonl"), encoding="utf-8").read()
verif("F6 journal minimal : ni objet, ni adresse, ni domaine complet", not any(x in brut_journal for x in
      ("Votre avis", "contacto@", "ejemplo-ferreteria-sur.cl", "Marie", "photos", "patient.essai")), "fuite dans le journal")
fp = next(e for e in journal if e["action"] == "deplace" and e["domaine"] == R.domaine_tronque("club-essai.test"))
res = S.decision_utilisateur(fp["id"], "ham", "adresse")
verif("F7 « ce n'était pas une arnaque » : remis en boîte de réception", res["action"] == "remis" and
      any(S.R.lire_message(b)["entetes"]["Subject"] == "TR: affiche du loto" for b in boite.dossiers["INBOX"].values()))
r11 = boite.livrer(msgs["11-faux_positif.eml"])
S.traiter(boite, compte, r11, msgs["11-faux_positif.eml"])
verif("F8 appris : le mail similaire suivant n'est plus déplacé", r11["uid"] in boite.dossiers["INBOX"])
arn = next(e for e in S.lire_lignes("journal.jsonl") if e["action"] == "signale")
S.maj_compte(compte["id"], etat="actif")
res = S.decision_utilisateur(arn["id"], "spam", "adresse")
verif("F9 « c'en était une » sur un message signalé : rangé", res["action"] == "confirme")
etat = S.executer("etat", {})
verif("F10 l'état pour l'interface ne contient aucun secret ni référence", "secret" not in json.dumps(etat) and "ref" not in json.dumps(etat["entrees"])
      and "uid" not in json.dumps(etat["entrees"]))
rs = S.resume(S.jour())
verif("F11 résumé quotidien produit", rs["analyses"] >= 12 and rs["deplaces"] >= 7 and os.path.exists(S.chemin(os.path.join("resumes", S.jour() + ".json"))), str(rs))
vieux = {"id": "0" * 16, "t": "2026-01-01T00:00:00", "ts": time.time() - 31 * 86400, "compte": compte["id"], "score": 1, "categorie": "x",
         "raisons": [], "domaine": "?", "action": "signale", "ref": {}}
S.ajouter_ligne("journal.jsonl", vieux)
S.purger()
verif("F12 purge : rien de plus de 30 jours", all(e.get("ts", 0) > time.time() - 30 * 86400 for e in S.lire_lignes("journal.jsonl")))
rv = S.executer("revoquer", {"compte": compte["id"]})
verif("F13 retrait de l'accès : compte et secret effacés", compte["id"] not in S.comptes() and rv["revocation"] == "local")

# ------------------------------------------------------------------ N. nom du dossier : langue à la création, jamais renommé
CODES_UE = ["bg", "cs", "da", "de", "el", "en", "es", "et", "fi", "fr", "ga", "hr", "hu", "it", "lt", "lv", "mt", "nl", "pl", "pt", "ro", "sk", "sl", "sv"]
noms_l = {c: S.nom_dossier_langue(c) for c in CODES_UE}
verif("N1 nom du dossier dans les 24 langues, sans « : / . » et sans repli", all(n != S.NOM_DOSSIER_DEFAUT or c == "fr" for c, n in noms_l.items())
      and not any(x in n for n in noms_l.values() for x in ":/.") and noms_l["en"] == "IA-N - Scams" and noms_l["fr"] == "IA-N - Arnaques"
      and noms_l["de"] == "IA-N - Betrug", str(noms_l))
verif("N2 UTF-7 modifié IMAP (RFC 3501)", S.imap_utf7("IA-N - Csalások") == "IA-N - Csal&AOE-sok" and S.imap_utf7("a&b") == "a&-b"
      and S.imap_utf7("IA-N - Scams") == "IA-N - Scams")
verif("N3 langue transmise : validée", S.valider_requete("ajouter_imap", {"adresse": "a@b.test", "hote": "imap.x.test", "port": 993, "tls": "ssl",
      "identifiant": "a", "mot_de_passe": "b", "langue": "en"})["langue"] == "en")
refuse("N4 langue invalide refusée", "ajouter_imap", {"adresse": "a@b.test", "hote": "imap.x.test", "port": 993, "tls": "ssl",
       "identifiant": "a", "mot_de_passe": "b", "langue": "../x"})


class FauxImap:
    def __init__(self, existants=()):
        self.boites, self.crees = set(existants), []

    def list(self, ref, motif):
        return ("OK", [b'(\\HasNoChildren) "/" ' + motif.encode()] if motif.strip('"') in self.boites else [None])

    def create(self, nom):
        self.boites.add(nom.strip('"')); self.crees.append(nom.strip('"')); return ("OK", [b""])

    def subscribe(self, nom):
        return ("OK", [b""])


def dossier_imap(existants, langue="", conf_langue="fr"):
    open(os.environ["IANPF_CONF"], "w").write(f"LANGUE={conf_langue}\n")
    c = S.nouveau_compte("imap", "dossier.essai@boite-essai.test", imap={"hote": "imap.banc.test", "port": 993, "tls": "ssl", "identifiant": "x"},
                         langue=langue)
    b = S.BoiteImap(c); b.M = FauxImap(existants)
    return c, b, b.creer_dossier()


c1, b1, n1 = dossier_imap([], langue="en")
verif("N5 boîte neuve, interface en anglais : « IA-N - Scams » créé et retenu", n1 == '"IA-N - Scams"' and b1.M.crees == ["IA-N - Scams"]
      and S.comptes()[c1["id"]]["dossier_nom"] == "IA-N - Scams", f"{n1} {b1.M.crees}")
c2, b2, n2 = dossier_imap(["IA-N : arnaques"], langue="en")
verif("N6 ancien « IA-N : arnaques » présent : gardé, rien créé ni renommé", n2 == '"IA-N : arnaques"' and not b2.M.crees
      and S.comptes()[c2["id"]]["dossier_nom"] == "IA-N : arnaques")
c3, b3, n3 = dossier_imap([], langue="", conf_langue="de")
open(os.environ["IANPF_CONF"], "w").write("LANGUE=el\n")
b3b = S.BoiteImap(S.comptes()[c3["id"]]); b3b.M = FauxImap(["IA-N - Betrug"])
verif("N7 sans langue transmise : LANGUE de ianpf.conf ; changement de langue ensuite = même dossier", n3 == '"IA-N - Betrug"'
      and b3b.creer_dossier() == '"IA-N - Betrug"' and not b3b.M.crees)
b3c = S.BoiteImap(S.comptes()[c3["id"]]); b3c.M = FauxImap([])
verif("N8 dossier retenu effacé par l'utilisateur : recréé sous le MÊME nom", b3c.creer_dossier() == '"IA-N - Betrug"' and b3c.M.crees == ["IA-N - Betrug"])
c4, b4, n4 = dossier_imap([], langue="el")
verif("N9 nom non ASCII (el) envoyé en UTF-7 modifié", n4 == '"' + S.imap_utf7("IA-N - Απάτες") + '"' and n4.isascii())
verif("N10 l'état pour l'interface donne le nom retenu", any(x.get("dossier") == "IA-N - Scams" for x in S.executer("etat", {})["comptes"]))
for c in (c1, c2, c3, c4):
    S.supprimer_compte(c["id"])
open(os.environ["IANPF_CONF"], "w").write("")

# ------------------------------------------------------------------ G. pages dans les 24 langues
try:
    from jinja2 import Environment, FileSystemLoader, select_autoescape
    CODES = ["bg", "cs", "da", "de", "el", "en", "es", "et", "fi", "fr", "ga", "hr", "hu", "it", "lt", "lv", "mt", "nl", "pl", "pt", "ro", "sk", "sl", "sv"]
    fr = json.load(open(os.path.join(RACINE, "ui", "langues", "courrier", "fr.json"), encoding="utf-8"))
    manquantes, erreurs = [], []
    for code in CODES:
        p = os.path.join(RACINE, "ui", "langues", "courrier", f"{code}.json")
        if not os.path.exists(p):
            manquantes.append(code); continue
        t = json.load(open(p, encoding="utf-8"))
        if set(t) != set(fr):
            erreurs.append(f"{code}: clés {sorted(set(fr) ^ set(t))[:3]}")
        for k, val in fr.items():
            import re as _re
            if set(_re.findall(r"\{[a-z_]+\}", val)) - set(_re.findall(r"\{[a-z_]+\}", t.get(k, ""))):
                erreurs.append(f"{code}:{k}")
    verif("G1 24 langues présentes, mêmes clés, mêmes paramètres", not manquantes and not erreurs, f"{manquantes} {erreurs[:5]}")
    env = Environment(loader=FileSystemLoader(os.path.join(RACINE, "ui", "gabarits")), autoescape=select_autoescape(["html"]))
    env.filters.update(nombre=lambda v, d=0: str(v), date=lambda v, h=True: str(v), majuscule=str, chapeau=lambda v: (str(v), ""),
                       sans_jargon=str, sans_derniere_parenthese=str)   # filtres du mode simple (ui/ianpf_ui.py)
    base = {"_": None, "lang": "fr", "langues": [], "csrf": "x", "connecte": True, "page": "courrier", "menu": [], "mode": "simple",
            "chemin": "/courrier", "theme": "auto", "menu_groupes": [], "page_active": lambda a, b: False, "etat_global": ("vert", 0),
            "nom_box": "box", "retour_page": "/courrier", "banc": True}
    absentes = set()
    for code in CODES:
        t = {**fr, **json.load(open(os.path.join(RACINE, "ui", "langues", "courrier", f"{code}.json"), encoding="utf-8"))}
        def _(cle, **p):
            if cle not in t and cle.startswith("co."):
                absentes.add(cle)
            m = t.get(cle, cle)
            try:
                return m.format(**p)
            except (KeyError, IndexError, ValueError):
                return m
        ctxp = {**base, "_": _, "lang": code}
        env.get_template("courrier.html").render(**ctxp, ok=True, erreur="", sante={"antivirus": "indisponible", "rspamd": "indisponible"}, branche=True, comptes=[S.compte_visible(compte | {"observation_jusqu": time.time() + 9})],
                                                  reglages=S.reglages(), entrees=[dict(e, traitee=False, raisons_texte=["x"]) for e in etat["entrees"]],
                                                  aujourdhui={"analyses": 3}, resumes=[rs], liste_blanche=1, message="revoque_local", message_ok=True, microsoft=True,
                                                  categories=())
        env.get_template("courrier_compte.html").render(**ctxp, message="connexion_imap", attente={"compte": "c-1", "fournisseur": "gmail", "url": "https://accounts.google.com/x"})
        env.get_template("courrier_compte.html").render(**ctxp, message="", attente={"compte": "c-1", "fournisseur": "microsoft", "code_utilisateur": "ABCD", "adresse_verification": "https://microsoft.com/devicelogin"})
        env.get_template("courrier_envoye.html").render(**ctxp, envois=[{"t": "2026-12-07T10:00:00", "methode": "GET", "hote": "gmail.googleapis.com", "chemin": "/x", "statut": 200, "octets_envoyes": 0}], branche=True)
    verif("G2 les 3 pages s'affichent dans les 24 langues, sans clé absente", not absentes, str(sorted(absentes)[:8]))
except ImportError:
    print("(jinja2 absent : rendu des pages non essayé)")

# ------------------------------------------------------------------ I. saisie IMAP : normalisation et erreurs précises
import imaplib, socket, socketserver, ssl as _ssl, threading
import ianpf_courrier_serveurs as SV
n = SV.normaliser({"adresse": " Dupont.Essai@Gmail.com ", "mot_de_passe": "abcd efgh ijkl mnop​", "hote": "", "port": "", "tls": "",
                   "identifiant": ""})
verif("I1 mot de passe d'application « abcd efgh ijkl mnop » : espaces (et insécables, invisibles) retirés", n["mot_de_passe"] == "abcdefghijklmnop")
verif("I2 gmail.com : serveur imap.gmail.com, port 993, SSL remplis d'après le domaine", (n["hote"], n["port"], n["tls"], n["serveur_auto"]) ==
      ("imap.gmail.com", 993, "ssl", True), str(n))
verif("I3 identifiant vide = l'adresse ; iCloud = partie avant @", n["identifiant"] == "Dupont.Essai@Gmail.com"
      and SV.normaliser({"adresse": "jean@icloud.com"})["identifiant"] == "jean" and SV.normaliser({"adresse": "jean@icloud.com"})["hote"] == "imap.mail.me.com")
n2 = SV.normaliser({"adresse": "a@orange.fr", "hote": " imaps://IMAP.Orange.fr:993/ ", "mot_de_passe": "x"})
verif("I4 serveur collé avec « imaps:// », « :993 », majuscules : nettoyé", (n2["hote"], n2["port"]) == ("imap.orange.fr", 993), str(n2))
verif("I5 Outlook / Hotmail / Live sans serveur : « utilisez la méthode Microsoft » sous le champ serveur",
      all(SV.erreurs(SV.normaliser({"adresse": f"x@{d}", "mot_de_passe": "m"})) == {"hote": "microsoft"} for d in ("outlook.fr", "hotmail.com", "live.fr", "msn.com")))
verif("I6 domaine inconnu sans serveur : erreur sous « serveur » (rien n'est deviné)",
      SV.erreurs(SV.normaliser({"adresse": "x@entreprise-essai.test", "mot_de_passe": "m"})) == {"hote": "hote_vide"})
e = SV.erreurs(SV.normaliser({"adresse": "pas-une-adresse", "hote": "imap_x!.test", "port": "99999", "mot_de_passe": ""}))
verif("I7 chaque champ fautif a SON erreur (adresse, serveur, port, mot de passe)",
      e == {"adresse": "adresse", "hote": "hote", "port": "port", "mot_de_passe": "mdp_vide"}, str(e))
try:
    S.valider_requete("ajouter_imap", {"adresse": "a@b.test", "hote": "https://mauvais_serveur!", "port": 993, "tls": "ssl", "identifiant": "", "mot_de_passe": "m", "langue": "fr"})
    code = ""
except ValueError as x:
    code = str(x)
verif("I8 service : erreur PRÉCISE du champ (ch_hote_hote), jamais « parametre » seul ni la valeur", code == "ch_hote_hote" and S.RE_ERREUR_CHAMP.fullmatch(code), code)
q = S.valider_requete("tester_imap", {"adresse": "a@gmail.com", "hote": "", "port": 993, "tls": "ssl", "identifiant": "", "mot_de_passe": "abcd efgh ijkl mnop", "langue": "fr"})
verif("I9 service : même normalisation que l'interface (serveur Gmail, espaces retirés)", q["hote"] == "imap.gmail.com" and q["mot_de_passe"] == "abcdefghijklmnop")
E = imaplib.IMAP4.error
verif("I10 Gmail : identifiants refusés -> « mot de passe d'application, pas le mot de passe habituel »",
      S.classer_erreur_imap(E("[AUTHENTICATIONFAILED] Invalid credentials (Failure)"), "imap.gmail.com", "a@gmail.com") == "gmail_identifiants")
verif("I11 Gmail : « Application-specific password required » reconnu",
      S.classer_erreur_imap(E("[ALERT] Application-specific password required: https://support.google.com/accounts/answer/185833 (Failure)"), "imap.gmail.com", "a@gmail.com") == "gmail_mdp_application")
verif("I12 Microsoft : refus en IMAP -> méthode Microsoft", S.classer_erreur_imap(E("LOGIN failed."), "outlook.office365.com", "a@outlook.fr") == "microsoft_imap")
verif("I13 DNS / délai / refus de connexion / certificat classés séparément",
      [S.classer_erreur_imap(x, "h", "a@b.test") for x in (socket.gaierror(11001, "x"), TimeoutError(), ConnectionRefusedError(),
       _ssl.SSLCertVerificationError(1, "x"), OSError(113, "No route to host"))]
      == ["imap_dns", "imap_delai", "imap_connexion_refusee", "certificat", "imap_injoignable"])

# ------------------------------------------------------------------ J. FAUX SERVEUR IMAP local (TLS) : « Tester la connexion » et « Relier »
try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    import datetime, ipaddress

    def certificat(nom, cle_ca=None, ca=None):
        cle = ec.generate_private_key(ec.SECP256R1())
        sujet = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, nom)])
        maintenant = datetime.datetime.now(datetime.timezone.utc)
        b = (x509.CertificateBuilder().subject_name(sujet).issuer_name(ca.subject if ca else sujet).public_key(cle.public_key())
             .serial_number(x509.random_serial_number()).not_valid_before(maintenant - datetime.timedelta(hours=1))
             .not_valid_after(maintenant + datetime.timedelta(days=2)))
        b = b.add_extension(x509.SubjectKeyIdentifier.from_public_key(cle.public_key()), critical=False)
        if ca is None:   # extensions exigées par la vérification stricte de Python 3.13+ (VERIFY_X509_STRICT)
            b = b.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).add_extension(
                x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False, key_encipherment=False,
                              data_encipherment=False, key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
        else:
            b = (b.add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
                 .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(cle_ca.public_key()), critical=False)
                 .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                 .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True))
        return cle, b.sign(cle_ca or cle, hashes.SHA256())

    cle_ca, ca = certificat("CA essai IA-N")
    cle_srv, crt_srv = certificat("localhost", cle_ca, ca)
    CA_PEM, SRV_PEM, CLE_PEM = (os.path.join(TMP, n) for n in ("ca.pem", "srv.pem", "srv.key"))
    open(CA_PEM, "wb").write(ca.public_bytes(serialization.Encoding.PEM))
    open(SRV_PEM, "wb").write(crt_srv.public_bytes(serialization.Encoding.PEM))
    open(CLE_PEM, "wb").write(cle_srv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

    RECUS = []                         # mots de passe reçus par le faux serveur (pour vérifier les espaces retirés)
    MODE_SRV = {"m": "ok"}
    BON = ("dupont.essai@gmail.test", "abcdefghijklmnop")

    class FauxImap(socketserver.StreamRequestHandler):
        def handle(self):
            if MODE_SRV["m"] == "muet":
                time.sleep(3); return
            if MODE_SRV["m"] == "desactive":
                self.wfile.write(b"* BYE [ALERT] Your account is not enabled for IMAP use.\r\n"); return
            self.wfile.write(b"* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN] faux serveur IMAP d'essai\r\n")
            for l in self.rfile:
                tag, _, reste = l.decode("utf-8", "replace").rstrip("\r\n").partition(" ")
                cmd = reste.split(" ", 1)[0].upper()
                if cmd == "CAPABILITY":
                    self.wfile.write(b"* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\n" + tag.encode() + b" OK done\r\n")
                elif cmd == "LOGIN":
                    args = reste.split(" ", 2)
                    u, m = args[1].strip('"'), args[2].strip('"') if len(args) > 2 else ""
                    RECUS.append(m)
                    if (u, m) == BON:
                        self.wfile.write(tag.encode() + b" OK LOGIN completed\r\n")
                    else:
                        self.wfile.write(tag.encode() + b" NO [AUTHENTICATIONFAILED] Invalid credentials (Failure)\r\n")
                elif cmd in ("SELECT", "EXAMINE"):
                    self.wfile.write(b"* 0 EXISTS\r\n* OK [UIDVALIDITY 1] x\r\n" + tag.encode() + b" OK [READ-ONLY] done\r\n")
                elif cmd == "LIST":
                    self.wfile.write(tag.encode() + b" OK LIST done\r\n")
                elif cmd in ("CREATE", "SUBSCRIBE", "NOOP"):
                    self.wfile.write(tag.encode() + b" OK done\r\n")
                elif cmd == "LOGOUT":
                    self.wfile.write(b"* BYE\r\n" + tag.encode() + b" OK done\r\n"); return
                else:
                    self.wfile.write(tag.encode() + b" BAD inconnu\r\n")

    class ServeurTLS(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

        def get_request(self):
            s, a = self.socket.accept()
            ctx = _ssl.create_default_context(_ssl.Purpose.CLIENT_AUTH)
            ctx.load_cert_chain(SRV_PEM, CLE_PEM)
            try:
                return ctx.wrap_socket(s, server_side=True), a
            except (_ssl.SSLError, OSError):
                s.close(); raise

    srv = ServeurTLS(("127.0.0.1", 0), FauxImap)
    PORT = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    open(os.environ["IANPF_CONF"], "w").write("MODE=banc\n")
    os.environ["IANPF_COURRIER_CA_BANC"] = CA_PEM          # banc seulement : autorité du faux serveur
    vrai_hote_permis = S.hote_permis
    S.hote_permis = lambda h: True                          # « localhost » est refusé en vrai (boucle locale) : voir J9

    def essai(op="tester_imap", **x):
        p = {"adresse": BON[0], "hote": "localhost", "port": PORT, "tls": "ssl", "identifiant": "", "mot_de_passe": "abcd efgh ijkl mnop", "langue": "fr"}
        p.update(x)
        try:
            return S.executer(op, S.valider_requete(op, p))
        except S.ErreurFournisseur as e:
            return e.code

    avant = set(S.comptes())
    r = essai()
    verif("J1 faux IMAP (TLS vérifié) : « Tester la connexion » réussit avec le mot de passe COLLÉ AVEC ESPACES", r == {"teste": True} and RECUS[-1] == BON[1], f"{r} {RECUS[-1:]}")
    verif("J2 le test n'enregistre rien (aucun compte, aucun secret)", set(S.comptes()) == avant)
    verif("J3 identifiants refusés -> imap_identifiants", essai(mot_de_passe="faux mot de passe") == "imap_identifiants")
    MODE_SRV["m"] = "desactive"
    verif("J4 IMAP désactivé chez le fournisseur -> imap_desactive", essai() == "imap_desactive")
    MODE_SRV["m"] = "ok"
    os.environ["IANPF_COURRIER_CA_BANC"] = ""
    verif("J5 certificat non reconnu -> certificat (aucune connexion en clair)", essai() == "certificat")
    os.environ["IANPF_COURRIER_CA_BANC"] = CA_PEM
    libre = socket.socket(); libre.bind(("127.0.0.1", 0)); port_ferme = libre.getsockname()[1]; libre.close()
    verif("J6 port fermé -> imap_connexion_refusee", essai(port=port_ferme) == "imap_connexion_refusee")
    MODE_SRV["m"] = "muet"
    t0 = time.time()
    try:
        S.essai_imap(S.valider_requete("tester_imap", {"adresse": BON[0], "hote": "localhost", "port": PORT, "tls": "ssl", "identifiant": "",
                                                       "mot_de_passe": "x", "langue": ""}), delai=1)
        r = ""
    except S.ErreurFournisseur as e:
        r = e.code
    verif("J7 serveur muet -> imap_delai (délai borné)", r == "imap_delai" and time.time() - t0 < 5, r)
    MODE_SRV["m"] = "ok"
    S.hote_permis = vrai_hote_permis
    verif("J8 nom de serveur introuvable -> imap_dns", essai(hote="serveur-inexistant.invalid") == "imap_dns")
    verif("J9 vrai contrôle : le pare-feu lui-même (boucle locale) refusé", essai(hote="localhost") == "hote_refuse")
    S.hote_permis = lambda h: True
    verif("J10 « Relier » avec mauvais mot de passe : erreur précise, aucun compte gardé", essai("ajouter_imap", mot_de_passe="faux") == "imap_identifiants"
          and set(S.comptes()) == avant)
    S.demarrer_compte = lambda cid: None                     # pas de boucle de surveillance pendant l'essai
    r = essai("ajouter_imap")
    cid = r.get("compte") if isinstance(r, dict) else None
    brut_comptes = open(S.chemin("comptes.json"), encoding="utf-8").read() if os.path.exists(S.chemin("comptes.json")) else ""
    verif("J11 « Relier » : compte créé, mot de passe CHIFFRÉ (jamais en clair dans comptes.json)", bool(cid) and BON[1] not in brut_comptes
          and "abcd efgh" not in brut_comptes and S.lire_secret(S.comptes()[cid]).get("mot_de_passe") == BON[1], str(r))
    verif("J12 l'état pour l'interface ne renvoie jamais le mot de passe", BON[1] not in json.dumps(S.executer("etat", {})))
    traces = "".join(open(os.path.join(dp, f), encoding="utf-8", errors="replace").read() for dp, _d, fs in os.walk(os.environ["IANPF_COURRIER_DIR"])
                     for f in fs if f.endswith((".jsonl", ".log", ".txt")))
    verif("J13 aucun mot de passe dans les journaux du service", BON[1] not in traces and "abcd efgh" not in traces)
    if cid:
        S.supprimer_compte(cid)
    S.hote_permis = vrai_hote_permis
    srv.shutdown()
    open(os.environ["IANPF_CONF"], "w").write("")
except ImportError:
    print("(cryptography absent : faux serveur IMAP TLS non essayé)")

# ------------------------------------------------------------------ K. page « Relier une boîte » : valeurs gardées, erreur sous le champ
try:
    import html as _html, importlib.util
    spec = importlib.util.spec_from_file_location("apercu", os.path.join(RACINE, "outils", "apercu-interface.py"))
    AP = importlib.util.module_from_spec(spec); spec.loader.exec_module(AP)
    from fastapi.testclient import TestClient
    cl = TestClient(AP.Apercu(AP.U.app), base_url="http://127.0.0.1", follow_redirects=False)
    cl.get("/courrier/ajouter?lang=fr&mode=simple")
    AP.ELEVEES[AP.JETON] = time.time() + 3600               # code à 6 chiffres déjà donné (session élevée)
    VUS = []
    faux = AP.K.appeler

    def espion(action, p=None, delai=30):
        if action == "courrier":
            VUS.append(json.loads(json.dumps(p)))
            q = (p or {}).get("p", {})
            if (p or {}).get("op") == "tester_imap":
                return {"ok": True, "teste": True} if q.get("mot_de_passe") == "abcdefghijklmnop" else {"ok": False, "erreur": "gmail_identifiants"}
        return faux(action, p, delai)
    AP.K.appeler = espion
    f = {"csrf": "apercu-csrf", "adresse": "dupont.essai@gmail.com", "mot_de_passe": "abcd efgh ijkl mnop", "hote": "", "port": "993", "tls": "ssl", "identifiant": ""}
    r = cl.post("/courrier/imap", data=f | {"action": "tester"})
    h = cl.get("/courrier/ajouter").text
    envoye = VUS[-1]["p"] if VUS else {}
    verif("K1 « Tester la connexion » passe par le service (tester_imap), serveur Gmail rempli, espaces retirés",
          VUS and VUS[-1]["op"] == "tester_imap" and envoye.get("hote") == "imap.gmail.com" and envoye.get("mot_de_passe") == "abcdefghijklmnop", str(VUS[-1:]))
    verif("K2 test réussi : message clair, adresse gardée, mot de passe JAMAIS renvoyé dans la page ni l'adresse",
          "Connexion réussie" in _html.unescape(h) and 'value="dupont.essai@gmail.com"' in h and "abcdefghijklmnop" not in h and "abcd efgh" not in h
          and "abcd" not in r.headers.get("location", ""))
    cl.post("/courrier/imap", data=f | {"mot_de_passe": "mon mot de passe habituel", "action": "tester"})
    h = _html.unescape(cl.get("/courrier/ajouter").text)
    verif("K3 Gmail refuse : erreur SOUS le champ mot de passe, « pas votre mot de passe habituel » + lien validation en 2 étapes",
          'id="err-mot_de_passe"' in h and "pas votre mot de passe habituel" in h and "signinoptions/twosv" in h and "monmotdepasse" not in h)
    n_avant = len(VUS)
    cl.post("/courrier/imap", data=f | {"adresse": "pas une adresse", "hote": "https://imap_x!", "port": "abc", "action": "relier"})
    h = _html.unescape(cl.get("/courrier/ajouter").text)
    hf = h[h.find('id="form-imap"'):]
    verif("K4 valeurs fausses : rien envoyé au service, une erreur précise sous CHAQUE champ fautif, valeurs gardées",
          len(VUS) == n_avant and all(f'id="err-{c}"' in h for c in ("adresse", "hote", "port")) and "Une valeur n'est pas valable" not in h
          and 'value="pasuneadresse"' in h, hf[:1500])
    cl.post("/courrier/imap", data=f | {"adresse": "jean@outlook.fr", "action": "relier"})
    h = _html.unescape(cl.get("/courrier/ajouter").text)
    verif("K5 Outlook sans serveur : « utilisez la méthode Microsoft » sous le champ serveur", 'id="err-hote"' in h and "méthode Microsoft" in h)
    cl.post("/courrier/imap", data=f | {"csrf": "perime", "action": "relier"})
    h = _html.unescape(cl.get("/courrier/ajouter").text)
    verif("K6 page restée ouverte trop longtemps (jeton anti-CSRF) : message clair, adresse gardée", "trop longtemps" in h and 'value="dupont.essai@gmail.com"' in h)
    h = cl.get("/courrier/ajouter?mode=simple").text
    verif("K7 mode simple : une seule méthode mise en avant, méthodes API masquées", "form-imap" in h and 'id="avancees"' not in h and "client_id" not in h)
    h = cl.get("/courrier/ajouter?mode=avance").text
    verif("K8 mode avancé : méthodes API dans un volet replié FERMÉ par défaut, guides en liste numérotée",
          '<details class="carte volet-avance" id="avancees">' in h and h.count('<ol class="etapes">') == 3)
    AP.K.appeler = faux
except (ImportError, FileNotFoundError, SystemExit) as x:
    # SystemExit : l'aperçu refuse de tourner en root ou si /etc/ianpf existe (copie installée sur une vraie box) ;
    # FileNotFoundError : outils/ n'est pas installé. La page reste prouvée hors box (WSL, sans root).
    print("(page « Relier une boîte » non essayée ici :", x, ")")

# ------------------------------------------------------------------ L. MODE « DÉFI HUMAIN » : faux IMAP + faux SMTP (TLS), boîte réelle simulée
# Faux IMAP local (TLS, autorité d'essai) avec dossiers SPECIAL-USE (\Sent, \Trash), MOVE / COPYUID ; faux SMTP local
# (TLS implicite, AUTH PLAIN) qui GARDE les messages sans jamais les relayer (banc/courrier-essais/faux_smtp.py).
try:
    import email as _email, email.policy as _pol, re as _re
    import faux_smtp as FS
    import ianpf_courrier_defi as DEFI
    from cryptography import x509 as _x509   # noqa: F401 (certificat() de la section J)

    class Boites:
        """État partagé du faux serveur IMAP : dossiers, messages (uid -> [brut, drapeaux])."""
        def __init__(self):
            self.v = threading.Lock()
            self.d = {"INBOX": {"spec": "", "m": {}, "n": 1}, "Sent": {"spec": "\\Sent", "m": {}, "n": 1},
                      "Trash": {"spec": "\\Trash", "m": {}, "n": 1}}

        def livrer(self, dossier, brut, drapeaux=()):
            with self.v:
                b = self.d[dossier]
                uid = b["n"]; b["n"] += 1
                b["m"][uid] = [brut, set(drapeaux)]
                return uid

        def sujets(self, dossier):
            with self.v:
                return [str(_email.message_from_bytes(m[0], policy=_pol.default).get("Subject", "")) for m in self.d[dossier]["m"].values()]

        def de(self, dossier):
            with self.v:
                return [_email.utils.parseaddr(str(_email.message_from_bytes(m[0]).get("From", "")))[1] for m in self.d[dossier]["m"].values()]

    BX = Boites()
    BON_IMAP = ("patient.essai@boite-essai.test", "mdp-appli-essai")

    def jetons(l):
        return [a or b for a, b in _re.findall(r'"((?:[^"\\]|\\.)*)"|(\S+)', l)]

    class FauxImapDefi(socketserver.StreamRequestHandler):
        def w(self, s):
            self.wfile.write(s if isinstance(s, bytes) else s.encode()); self.wfile.flush()

        def handle(self):
            self.w("* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN MOVE UIDPLUS SPECIAL-USE] faux IMAP defi\r\n")
            sel = None
            for l in self.rfile:
                l = l.decode("utf-8", "replace").rstrip("\r\n")
                t = jetons(l)
                if len(t) < 2:
                    continue
                tag, cmd = t[0], t[1].upper()
                arg = t[2:]
                ok = lambda x="done": self.w(f"{tag} OK {x}\r\n")
                if cmd == "CAPABILITY":
                    self.w("* CAPABILITY IMAP4rev1 AUTH=PLAIN MOVE UIDPLUS SPECIAL-USE\r\n"); ok()
                elif cmd == "LOGIN":
                    if (arg[0], arg[1]) == BON_IMAP:
                        ok("LOGIN")
                    else:
                        self.w(f"{tag} NO [AUTHENTICATIONFAILED] Invalid credentials\r\n")
                elif cmd == "LIST":
                    motif = arg[1] if len(arg) > 1 else "*"
                    with BX.v:
                        for n, b in BX.d.items():
                            if motif in ("*", "%") or motif == n:
                                self.w(f'* LIST (\\HasNoChildren{(" " + b["spec"]) if b["spec"] else ""}) "/" "{n}"\r\n')
                    ok()
                elif cmd in ("CREATE",):
                    with BX.v:
                        BX.d.setdefault(arg[0], {"spec": "", "m": {}, "n": 1})
                    ok()
                elif cmd in ("SUBSCRIBE", "NOOP"):
                    ok()
                elif cmd in ("SELECT", "EXAMINE"):
                    if arg[0] not in BX.d:
                        self.w(f"{tag} NO inconnu\r\n"); continue
                    sel = arg[0]
                    self.w(f"* {len(BX.d[sel]['m'])} EXISTS\r\n* OK [UIDVALIDITY 7] x\r\n"); ok("[READ-WRITE] done")
                elif cmd == "UID" and sel:
                    sous = arg[0].upper()
                    with BX.v:
                        b = BX.d[sel]
                        if sous == "SEARCH":
                            crit = [x.upper() for x in arg[1:]]
                            uids = [u for u, m in b["m"].items() if "SEEN" not in crit or "\\Seen" in m[1]]
                            self.w("* SEARCH " + " ".join(map(str, uids)) + "\r\n"); ok()
                        elif sous == "FETCH":
                            uids = [int(x) for x in arg[1].split(",") if x.isdigit()]
                            quoi = " ".join(arg[2:]).upper()
                            for i, u in enumerate(uids):
                                if u not in b["m"]:
                                    continue
                                brut = b["m"][u][0]
                                if "RFC822.SIZE" in quoi:
                                    self.w(f"* {i + 1} FETCH (UID {u} RFC822.SIZE {len(brut)})\r\n")
                                elif "HEADER.FIELDS" in quoi:
                                    champs = _re.search(r"\(([^()]*)\)\]", quoi).group(1).split()
                                    h = _email.message_from_bytes(brut)
                                    part = "".join(f"{k}: {v}\r\n" for k, v in h.items() if k.upper() in champs).encode() + b"\r\n"
                                    self.w(f"* {i + 1} FETCH (UID {u} BODY[HEADER.FIELDS ({' '.join(champs)})] {{{len(part)}}}\r\n".encode() + part + b")\r\n")
                                else:
                                    self.w(f"* {i + 1} FETCH (UID {u} BODY[] {{{len(brut)}}}\r\n".encode() + brut + b")\r\n")
                            ok()
                        elif sous == "MOVE":
                            u, dst = int(arg[1]), arg[2]
                            if u not in b["m"] or dst not in BX.d:
                                self.w(f"{tag} NO absent\r\n"); continue
                            m = b["m"].pop(u)
                            nu = BX.d[dst]["n"]; BX.d[dst]["n"] += 1
                            BX.d[dst]["m"][nu] = m
                            self.w(f"* OK [COPYUID 7 {u} {nu}] deplace\r\n"); ok()
                        elif sous == "STORE":
                            u = int(arg[1])
                            if u in b["m"] and "\\SEEN" in " ".join(arg[3:]).upper():
                                b["m"][u][1].add("\\Seen")
                            ok()
                        else:
                            self.w(f"{tag} BAD {sous}\r\n")
                elif cmd == "LOGOUT":
                    self.w("* BYE\r\n"); ok(); return
                else:
                    self.w(f"{tag} BAD inconnu\r\n")

    srv_i = ServeurTLS(("127.0.0.1", 0), FauxImapDefi)
    threading.Thread(target=srv_i.serve_forever, daemon=True).start()
    ESMTP = FS.Etat(BON_IMAP[0], BON_IMAP[1])
    srv_s = FS.demarrer(ESMTP, SRV_PEM, CLE_PEM)
    open(S.CONF_BOX, "w").write("MODE=banc\nLANGUE=fr\n")
    os.environ["IANPF_COURRIER_CA_BANC"] = CA_PEM
    S.hote_permis = lambda h: True                          # boucle locale (refusée en vrai, voir J9)
    S.boite = lambda compte: {"imap": S.BoiteImap, "gmail": S.BoiteGmail, "microsoft": S.BoiteGraph}[compte["type"]](compte)
    S.demarrer_compte = lambda cid: None
    with open(S.chemin("apprentissage.json"), "w", encoding="utf-8") as f:   # nouvelle liste blanche (la section F a appris)
        json.dump({"sel": "sel-defi-essai", "liste_blanche": {}}, f)
    # Envoyés : un vrai envoi à un contact + la COPIE d'un ancien défi (Gmail garde les envois SMTP) qu'il faut ignorer
    BX.livrer("Sent", b"From: patient.essai@boite-essai.test\r\nTo: \"Ami\" <ami@contact-essai.test>\r\nSubject: coucou\r\n\r\nx\r\n", ["\\Seen"])
    BX.livrer("Sent", b"From: patient.essai@boite-essai.test\r\nTo: piege@defi-ancien.test\r\nSubject: [IA-N ACDEFG] Confirmez\r\n"
                      b"Auto-Submitted: auto-replied\r\n\r\nx\r\n", ["\\Seen"])
    BX.livrer("INBOX", b"From: \"Lu\" <lu@lecteur-essai.test>\r\nTo: patient.essai@boite-essai.test\r\nSubject: deja lu\r\n\r\nx\r\n", ["\\Seen"])
    cd = S.nouveau_compte("imap", BON_IMAP[0], imap={"hote": "localhost", "port": srv_i.server_address[1], "tls": "ssl", "identifiant": BON_IMAP[0]},
                          langue="fr")
    S.ecrire_secret(cd, {"mot_de_passe": BON_IMAP[1]})
    S.maj_compte(cd["id"], etat="actif", serveurs_confiance=["mx.banc.test"], observation_jusqu=0,   # filtre anti-arnaque actif
                 smtp={"hote": "localhost", "port": srv_s.server_address[1], "tls": "ssl", "identifiant": ""})
    CORPUS_D = os.path.join(TMP, "corpus-defi")
    ND = F.fabriquer_defi(CORPUS_D)
    md = {k: open(os.path.join(CORPUS_D, v), "rb").read() for k, v in ND.items()}

    def compte_d():
        return S.comptes()[cd["id"]]

    BD = S.BoiteImap(compte_d()); BD.connecter()

    def tour(*cles, brut=None):
        """Livre puis fait un tour du service (nouveaux messages -> traiter), comme la boucle réelle."""
        for k in cles:
            BX.livrer("INBOX", md[k])
        if brut:
            BX.livrer("INBOX", brut)
        c = compte_d()
        BD.compte = c
        for ref, b in BD.nouveaux():
            S.traiter(BD, c, ref, b)

    def reglages_defi(**k):
        p = dict(DEFI.DEFAUTS, mode="auto"); p.update(k)
        return S.executer("defi_reglages", p)

    ATT = "IA-N - En attente"
    tour()                                                  # premier passage : curseur posé, rien d'ancien n'est lu
    n0 = len(ESMTP.recus)
    tour("inconnu")
    verif("L1 défi DÉSACTIVÉ par défaut : expéditeur inconnu laissé en boîte de réception, aucun envoi",
          DEFI.reglages()["mode"] == "non" and "Devis cuisine" in BX.sujets("INBOX") and len(ESMTP.recus) == n0 and ATT not in BX.d)
    reglages_defi()
    verif("L2 activation : 7 jours d'OBSERVATION d'abord pour chaque boîte", compte_d().get("defi_obs_jusqu", 0) > time.time() + 6 * 86400)
    avant_inbox = len(BX.d["INBOX"]["m"])
    tour("inconnu_2", "usurpe")
    et = S.executer("defi_etat", {})["defi"]
    obs = {x["adresse"]: x["defi"] for x in et["observation"]}
    verif("L3 observation : RIEN déplacé, AUCUN défi envoyé", len(BX.d["INBOX"]["m"]) == avant_inbox + 2 and len(ESMTP.recus) == n0
          and not BX.d.get(ATT, {}).get("m"))
    verif("L4 observation : montre à qui un défi AURAIT été envoyé, et pourquoi pas à l'usurpateur",
          obs.get("jean.inconnu@expediteur-essai.test") == "aurait" and obs.get("service@banque-essai.test") == "non:usurpe", str(obs))
    S.maj_compte(cd["id"], defi_obs_jusqu=0)                # fin des 7 jours (simulée)
    nl = DEFI.construire_liste(BD, compte_d(), forcer=True)
    e = DEFI.etat_defi()
    verif("L5 liste blanche auto : destinataire du dossier « Envoyés » (SPECIAL-USE \\Sent) + expéditeur déjà lu, en EMPREINTES",
          DEFI.emp("ami@contact-essai.test") in e["liste"] and DEFI.emp("lu@lecteur-essai.test") in e["liste"]
          and e["liste"][DEFI.emp("ami@contact-essai.test")]["source"] == "envoyes", str(nl))
    verif("L6 la copie d'un ancien DÉFI dans « Envoyés » n'entre jamais en liste blanche", DEFI.emp("piege@defi-ancien.test") not in e["liste"])
    brut_etat = open(S.chemin("defi.json"), encoding="utf-8").read()
    verif("L7 liste blanche : aucune adresse en clair sur le disque", "contact-essai" not in brut_etat and "lecteur-essai" not in brut_etat)
    arn = open(os.path.join(CORPUS, "01-arnaque.eml"), "rb").read()      # faux Doctolib (.cl piraté, DMARC « pass » !)
    n0 = len(ESMTP.recus)
    tour("inconnu", "usurpe", "sans_auth", "contact", "liste", "noreply", "auto", brut=arn)
    envoyes = ESMTP.recus[n0:]
    dests = [r["a"][0] for r in envoyes]
    verif("L8 inconnu AUTHENTIFIÉ : mis dans « IA-N - En attente » + UN défi envoyé, à lui seul",
          "Devis cuisine" in BX.sujets(ATT) and dests == ["jean.inconnu@expediteur-essai.test"], str(dests))
    dm = _email.message_from_bytes(envoyes[0]["brut"], policy=_pol.default) if envoyes else {}
    corps = dm.get_content() if envoyes else ""
    code = (_re.search(r"\[IA-N ([A-Z0-9]{6})\]", str(dm.get("Subject", ""))) or [None, ""])[1] if envoyes else ""
    verif("L9 défi : envoyé PAR le compte (expéditeur = la boîte), code dans l'objet, Auto-Submitted, aucun lien, en français",
          envoyes and envoyes[0]["de"] == BON_IMAP[0] and dm["From"] == BON_IMAP[0] and len(code) == 6 and dm["Auto-Submitted"] == "auto-replied"
          and "http" not in corps and dm["Content-Language"] == "fr" and code in corps and dm["In-Reply-To"],
          str([envoyes[0]["de"], dm["From"], dm["Auto-Submitted"], dm["Content-Language"], dm["In-Reply-To"], corps[:300]]) if envoyes else "")
    verif("L10 expéditeur USURPÉ (DMARC en échec) et NON authentifié : en attente, AUCUN défi (pas de rétrodiffusion)",
          "Votre compte" in BX.sujets(ATT) and "Bonjour" in BX.sujets(ATT) and not {"service@banque-essai.test", "pierre@sans-auth-essai.test"} & set(dests))
    verif("L11 contact du dossier « Envoyés » : passe directement en boîte de réception", "Ce soir" in BX.sujets("INBOX"))
    verif("L12 liste de diffusion / noreply / réponse automatique : AUCUN défi (laissés en boîte de réception par défaut)",
          {"Lettre de décembre", "Votre commande 1234", "Absence du bureau"} <= set(BX.sujets("INBOX"))
          and not {"lettre@lettre-essai.test", "noreply@boutique-essai.test", "absent@bureau-essai.test"} & set(dests))
    verif("L13 faux Doctolib : rangé dans « Arnaques » par le filtre, AUCUN défi vers la boîte .cl piratée",
          "Fw: Votre avis compte" in BX.sujets("IA-N - Arnaques") and not any(d.endswith(".cl") for d in dests), str([BX.sujets(n) for n in BX.d]))
    n0 = len(ESMTP.recus)
    tour("inconnu_2")
    verif("L14 2e message du même expéditeur : en attente, rattaché au défi en cours, pas de 2e défi",
          "Devis cuisine (suite)" in BX.sujets(ATT) and len(ESMTP.recus) == n0)
    tour(brut=F.reponse_defi("ACDEFG" if code != "ACDEFG" else "ACDEFH"))
    verif("L15 réponse avec un MAUVAIS code : rien n'est libéré, aucun nouveau défi en retour", "Devis cuisine" in BX.sujets(ATT) and len(ESMTP.recus) == n0)
    tour(brut=F.reponse_defi(code, auth="fail"))
    verif("L16 réponse avec le BON code mais expéditeur NON authentifié : rien n'est libéré", "Devis cuisine" in BX.sujets(ATT) and len(ESMTP.recus) == n0)
    tour(brut=F.reponse_defi(code))
    verif("L17 bonne réponse (même expéditeur authentifié, code valable) : les 2 messages LIBÉRÉS en boîte de réception",
          {"Devis cuisine", "Devis cuisine (suite)"} <= set(BX.sujets("INBOX")) and not {"Devis cuisine", "Devis cuisine (suite)"} & set(BX.sujets(ATT)))
    verif("L18 réponse au défi rangée dans la corbeille (suppression DOUCE), message d'origine jamais perdu",
          any(s.startswith("Re: [IA-N " + code) for s in BX.sujets("Trash")) and "Devis cuisine" in BX.sujets("INBOX"), str([BX.sujets(n) for n in BX.d]))
    verif("L18b fausse réponse (bon code, authentification en échec) et réponse au mauvais code : RESTENT en attente malgré le défi réussi",
          sum(1 for s in BX.sujets(ATT) if s.startswith("Re: [IA-N ")) == 2 and not any(s.startswith("Re: [IA-N ") for s in BX.sujets("INBOX")),
          str([BX.sujets(n) for n in BX.d]))
    verif("L19 expéditeur ajouté à la liste blanche (source « défi »), adresse chiffrée effacée",
          DEFI.etat_defi()["liste"].get(DEFI.emp("jean.inconnu@expediteur-essai.test"), {}).get("source") == "defi"
          and not any(x.get("emp") == DEFI.emp("jean.inconnu@expediteur-essai.test") and x.get("etat") == "attente"
                  and x.get("raison") not in DEFI.RAISONS_GARDEES for x in DEFI.attente().values()))
    nb_inbox = BX.sujets("INBOX").count("Devis cuisine")
    tour()                                                  # les messages libérés réapparaissent « nouveaux » : jamais remis en attente
    verif("L20 messages libérés : pas remis en attente au tour suivant", BX.sujets("INBOX").count("Devis cuisine") == nb_inbox and "Devis cuisine" not in BX.sujets(ATT))
    tour("inconnu")
    verif("L21 message suivant du même expéditeur : passe directement", BX.sujets("INBOX").count("Devis cuisine") == nb_inbox + 1)
    # plafonds : 3 défis par heure, 6 inconnus authentifiés différents
    with S.VERROU:
        e = DEFI.etat_defi(); e["debit"] = []; DEFI.sauver_etat(e)
    reglages_defi(par_heure=3, par_jour=30); S.maj_compte(cd["id"], defi_obs_jusqu=0)
    n0 = len(ESMTP.recus)
    tour(*[f"rafale_{i}" for i in range(6)])
    et = S.executer("defi_etat", {})["defi"]
    verif("L22 plafond par heure respecté : 3 défis sur 6 inconnus, les 3 autres en attente « plafond atteint »",
          len(ESMTP.recus) - n0 == 3 and sum(1 for x in et["attente"] if x["defi"] == "non:plafond") == 3 and et["debit"]["heure"] == 3,
          f"{len(ESMTP.recus) - n0} {[x['defi'] for x in et['attente']]}")
    with S.VERROU:
        e = DEFI.etat_defi(); e["debit"] = [time.time() - 7200] * 30; DEFI.sauver_etat(e)
    reglages_defi(par_heure=30, par_jour=30); S.maj_compte(cd["id"], defi_obs_jusqu=0)
    n0 = len(ESMTP.recus)
    tour("allemand")
    verif("L23 plafond par JOUR respecté (30 déjà envoyés aujourd'hui) : aucun défi", len(ESMTP.recus) == n0)
    with S.VERROU:
        e = DEFI.etat_defi(); e["debit"] = []; e["debit_expediteur"][DEFI.emp("hans@firma-essai.test")] = time.time() - 3600; DEFI.sauver_etat(e)
    tour(brut=md["allemand"].replace(b"Subject: Angebot", b"Subject: Angebot 2"))
    verif("L24 plafond PAR EXPÉDITEUR (24 h) : pas de nouveau défi au même expéditeur", len(ESMTP.recus) == n0)
    with S.VERROU:
        e = DEFI.etat_defi(); e["debit_expediteur"] = {}; DEFI.sauver_etat(e)
    for x in list(DEFI.attente().values()):                 # hans : défi refusé par le plafond -> retiré pour l'essai de langue
        if x.get("emp") == DEFI.emp("hans@firma-essai.test"):
            a = DEFI.attente(); a.pop(x["id"]); DEFI.sauver_attente(a)
    n0 = len(ESMTP.recus)
    tour(brut=md["allemand"].replace(b"Subject: Angebot", b"Subject: Angebot 3"))
    tour("espagnol", "inconnu_langue")
    par = {r["a"][0]: _email.message_from_bytes(r["brut"], policy=_pol.default) for r in ESMTP.recus[n0:]}
    de_ = par.get("hans@firma-essai.test"); es_ = par.get("lucia@empresa-essai.test"); xx_ = par.get("x@inconnu-essai.test")
    tde = S.textes("de").get("co.defi.mail.objet"); tes = S.textes("es").get("co.defi.mail.objet")
    verif("L25 langue de l'expéditeur : Content-Language « de » -> défi en allemand", de_ is not None and de_["Content-Language"] == "de" and tde in str(de_["Subject"]))
    verif("L26 langue du message (espagnol, sans en-tête) -> défi en espagnol", es_ is not None and es_["Content-Language"] == "es" and tes in str(es_["Subject"]))
    verif("L27 langue inconnue -> défi en français ET en anglais", xx_ is not None and S.textes("fr")["co.defi.mail.objet"] in str(xx_["Subject"])
          and S.textes("en")["co.defi.mail.objet"] in str(xx_["Subject"]))
    n0 = len(ESMTP.recus)
    tour("meme_domaine")
    verif("L28 domaine du destinataire lui-même (non authentifié) : en attente, JAMAIS de défi (boucle)", "Réunion" in BX.sujets(ATT) and len(ESMTP.recus) == n0)
    # boutons Libérer / Toujours accepter / Toujours refuser
    et = S.executer("defi_etat", {})["defi"]
    par_adr = {x["adresse"]: x["id"] for x in et["attente"]}
    r1 = S.executer("defi_decision", {"entree": par_adr["service@banque-essai.test"], "choix": "liberer"})
    r2 = S.executer("defi_decision", {"entree": par_adr["pierre@sans-auth-essai.test"], "choix": "accepter"})
    r3 = S.executer("defi_decision", {"entree": par_adr["r5@rafale-essai.test"], "choix": "refuser"})
    verif("L29 « Libérer » : remis en boîte de réception, expéditeur PAS ajouté à la liste blanche",
          "Votre compte" in BX.sujets("INBOX") and DEFI.emp("service@banque-essai.test") not in DEFI.etat_defi()["liste"], str(r1))
    verif("L30 « Toujours accepter » : remis + liste blanche (source « manuel »)", "Bonjour" in BX.sujets("INBOX")
          and DEFI.etat_defi()["liste"].get(DEFI.emp("pierre@sans-auth-essai.test"), {}).get("source") == "manuel", str(r2))
    verif("L31 « Toujours refuser » : rangé dans « Arnaques » (jamais supprimé), liste noire", "Message 5" in BX.sujets("IA-N - Arnaques")
          and DEFI.emp("r5@rafale-essai.test") in DEFI.etat_defi()["noire"], str(r3))
    n0 = len(ESMTP.recus)
    tour(brut=md["rafale_5"].replace(b"Subject: Message 5", b"Subject: Message 5 bis"))
    verif("L32 expéditeur toujours refusé : le suivant part dans « Arnaques », sans défi", "Message 5 bis" in BX.sujets("IA-N - Arnaques") and len(ESMTP.recus) == n0)
    tour()
    verif("L33 libérés par les boutons : pas remis en attente au tour suivant", "Votre compte" in BX.sujets("INBOX") and "Votre compte" not in BX.sujets(ATT))
    # libération automatique après N jours
    reglages_defi(liberation_jours=1); S.maj_compte(cd["id"], defi_obs_jusqu=0)
    with S.VERROU:
        a = DEFI.attente()
        for x in a.values():
            if x.get("emp") == DEFI.emp("collegue@boite-essai.test"):
                x["ts"] = time.time() - 2 * 86400
        DEFI.sauver_attente(a)
    DEFI.entretien(BD, compte_d(), maintenant=time.time())
    verif("L34 libération automatique après N jours (réglable) : remis en boîte de réception", "Réunion" in BX.sujets("INBOX") and "Réunion" not in BX.sujets(ATT))
    # résumé quotidien par courriel : à la boîte ELLE-MÊME seulement
    reglages_defi(resume_courriel="oui"); S.maj_compte(cd["id"], defi_obs_jusqu=0, defi_resume_jour="")
    n0 = len(ESMTP.recus)
    DEFI.entretien(BD, compte_d(), maintenant=time.time())
    rs_ = ESMTP.recus[n0:]
    verif("L35 résumé quotidien par courriel : envoyé à la boîte elle-même (jamais ailleurs), liste les adresses en attente",
          len(rs_) == 1 and rs_[0]["a"] == [BON_IMAP[0]] and b"rafale-essai.test" in rs_[0]["brut"], str([r["a"] for r in rs_]))
    # RGPD : rien en clair
    fichiers = {f: open(S.chemin(f), encoding="utf-8").read() for f in ("defi.json", "defi_attente.json", "journal.jsonl", "envois.jsonl") if os.path.exists(S.chemin(f))}
    # P14B-COURRIER : un code VIDE (aucun défi parti) faisait « "" in t » = vrai partout ; il est maintenant exigé
    fuite = [f for f, t in fichiers.items() if any(x in t for x in ("jean.inconnu", "expediteur-essai", "banque-essai", "Devis cuisine") + ((code,) if code else ()))]
    if not code:
        fuite.append("code du défi introuvable (aucun défi envoyé) : contrôle du code impossible")
    verif("L36 RGPD : ni adresse, ni objet, ni code en clair dans les fichiers du service (adresses en attente chiffrées)", not fuite, str(fuite))
    smtp_l = [x for x in S.lire_lignes("envois.jsonl") if x.get("methode") == "SMTP" and "défi" in x.get("chemin", "")]
    verif("L37 « Ce qui est envoyé » : chaque envoi SMTP noté (serveur, taille), JAMAIS le destinataire",
          len(smtp_l) >= 6 and all(set(x) == {"t", "methode", "hote", "chemin", "statut", "octets_envoyes"} for x in smtp_l))
    # P14B-COURRIER (10/12/2026) : ENVOI DU DÉFI EN ÉCHEC (serveur d'envoi injoignable) : le message reste en attente, le défi
    # est noté « non:smtp_… », « Ce qui est envoyé » garde la tentative (statut échec) SANS destinataire, et RIEN en clair
    # (adresse, objet, domaine complet) dans AUCUN fichier du service, chemin d'erreur compris.
    import socket as _sk
    _s = _sk.socket(); _s.bind(("127.0.0.1", 0)); port_ferme = _s.getsockname()[1]; _s.close()
    smtp_vrai = compte_d().get("smtp")
    with S.VERROU:
        e = DEFI.etat_defi(); e["debit"] = []; e["debit_expediteur"] = {}; DEFI.sauver_etat(e)
    reglages_defi()
    S.maj_compte(cd["id"], defi_obs_jusqu=0, smtp={"hote": "localhost", "port": port_ferme, "tls": "ssl", "identifiant": ""})
    n0, nenv0 = len(ESMTP.recus), len(S.lire_lignes("envois.jsonl"))
    ADR_E = "paul.echec@echec-envoi-essai.test"
    tour(brut=F.courriel_defi(f'"Paul Echec" <{ADR_E}>', "Commande echec-objet-unique",
                              "Bonjour, je vous envoie la commande pour la cuisine comme convenu au téléphone. Cordialement, Paul."))
    ent_e = [x for x in DEFI.attente().values() if x.get("emp") == DEFI.emp(ADR_E)]
    verif("L37b envoi du défi EN ÉCHEC : message en attente, défi noté « non:smtp_… », aucun envoi réel",
          len(ent_e) == 1 and ent_e[0].get("etat") == "attente" and str(ent_e[0].get("defi", {}).get("etat", "")).startswith("non:smtp_")
          and "Commande echec-objet-unique" in BX.sujets(ATT) and len(ESMTP.recus) == n0, str(ent_e))
    nouv = S.lire_lignes("envois.jsonl")[nenv0:]
    verif("L37c échec noté dans « Ce qui est envoyé » (statut échec), JAMAIS le destinataire",
          len(nouv) == 1 and nouv[0].get("statut") == "echec" and set(nouv[0]) == {"t", "methode", "hote", "chemin", "statut", "octets_envoyes"}, str(nouv))
    dossier_etat = os.path.dirname(S.chemin("defi.json"))
    fuite_e = []
    for racine, _ds, fs in os.walk(dossier_etat):
        for f in fs:
            try:
                brut_f = open(os.path.join(racine, f), "rb").read()
            except OSError:
                continue
            if any(x in brut_f for x in (b"paul.echec", b"echec-envoi-essai", b"echec-objet-unique")):
                fuite_e.append(os.path.relpath(os.path.join(racine, f), dossier_etat))
    verif("L37d RGPD, chemin d'ERREUR d'envoi : ni adresse, ni domaine complet, ni objet en clair dans AUCUN fichier du service",
          not fuite_e, str(fuite_e))
    S.maj_compte(cd["id"], smtp=smtp_vrai)
    # variante « lien Je confirme » (portail) : désactivée tant que le portail n'expose pas la route
    verif("L38 portail : route non publiée -> aucun lien, aucune connexion", DEFI.portail_jeton(compte_d(), "fr") is None and DEFI.etat_interface()["portail"] is False)
    VU = []
    vrai_conf, vrai_https = DEFI.portail_conf, DEFI.https_portail
    DEFI.portail_conf = lambda: ("https://portail.example", "x" * 32)
    DEFI.https_portail = lambda m, c, d, conf: (VU.append((m, c, json.dumps(d))) or (201, {}))
    j = DEFI.portail_jeton(compte_d(), "fr")
    DEFI.portail_conf, DEFI.https_portail = vrai_conf, vrai_https
    verif("L39 portail (simulé) : seul un HACHÉ du jeton part (ni adresse, ni objet, ni contenu) ; le lien porte le jeton",
          j and VU and "@" not in VU[0][2] and j["jeton_h"] in VU[0][2] and j["lien"].rsplit("/", 1)[1] not in VU[0][2], str(VU))
    # validation des requêtes, opérations sensibles
    for nom, p in (("mode inconnu", {"mode": "tout"}), ("plafond 0", {"par_heure": 0}), ("heure > jour", {"par_heure": 50, "par_jour": 10}),
                   ("signature avec retour à la ligne", {"signature": "a\nBcc: x@y"}), ("booléen", {"par_jour": True})):
        refuse(f"L40 réglages du défi refusés : {nom}", "defi_reglages", dict(DEFI.DEFAUTS, **p))
    refuse("L41 liste : ajouter sans adresse", "defi_liste", {"operation": "ajouter", "adresse": "", "source": "", "compte": ""})
    refuse("L42 décision inconnue", "defi_decision", {"entree": "0123456789abcdef", "choix": "supprimer"})
    verif("L43 sensibles (code à 6 chiffres) : réglages, serveur d'envoi, ajouter / reconstruire la liste ; pas : libérer, retirer",
          DEFI.sensible("defi_reglages", {}) and DEFI.sensible("defi_smtp", {}) and DEFI.sensible("defi_liste", {"operation": "ajouter"})
          and not DEFI.sensible("defi_decision", {}) and not DEFI.sensible("defi_liste", {"operation": "retirer"}) and "defi_reglages" in S.OPS_SENSIBLES)
    verif("L44 Microsoft : portée Mail.Send SEULEMENT si l'envoi est coché", "Mail.Send" in S.portee_graph({"oauth": {"envoi": True}})
          and "Mail.Send" not in S.portee_graph({"oauth": {}}) and S.valider_requete("ajouter_oauth", {"fournisseur": "microsoft", "adresse": "a@b.test",
          "client_id": "0123456789-abcdef", "client_secret": "", "tenant": "", "langue": "fr", "envoi": "oui"})["envoi"] == "oui")
    refuse("L45 Microsoft : valeur « envoi » inconnue refusée", "ajouter_oauth", {"fournisseur": "microsoft", "adresse": "a@b.test",
           "client_id": "0123456789-abcdef", "client_secret": "", "tenant": "", "langue": "fr", "envoi": "tout"})
    verif("L46 serveurs SMTP officiels : Gmail 465 SSL, iCloud 587 STARTTLS identifiant = adresse complète, Orange non deviné",
          SV.serveur_smtp("a@gmail.com") == {"hote": "smtp.gmail.com", "port": 465, "tls": "ssl", "identifiant": "a@gmail.com"}
          and SV.serveur_smtp("jean@icloud.com")["identifiant"] == "jean@icloud.com" and SV.serveur_smtp("a@orange.fr") is None)
    # audit RTE-3 : le mot de passe de la boîte ne suit JAMAIS un serveur d'envoi choisi sans l'avoir retapé
    hp = S.hote_permis
    S.hote_permis = lambda h: True                       # aucune résolution réseau ici
    cg = S.nouveau_compte("imap", "rte3@gmail.com", imap={"hote": "imap.gmail.com", "port": 993, "tls": "ssl", "identifiant": "rte3@gmail.com"})
    S.ecrire_secret(cg, {"mot_de_passe": "mdp-de-la-boite"})
    base = {"compte": cg["id"], "port": 465, "tls": "ssl", "identifiant": "", "mot_de_passe": ""}
    try:
        DEFI.executer("defi_smtp", dict(base, hote="smtp.attaquant.test")); r3 = "accepte"
    except S.ErreurFournisseur as e:
        r3 = str(e)
    verif("L47 serveur d'envoi inconnu SANS mot de passe retapé : refusé « mdp_requis »", r3 == "mdp_requis", r3)
    DEFI.executer("defi_smtp", dict(base, hote="smtp.gmail.com"))
    cgl = S.comptes()[cg["id"]]
    verif("L48 serveur officiel du domaine : accepté sans retaper, mot de passe de la boîte utilisé",
          DEFI.mdp_smtp(cgl, cgl["smtp"]) == "mdp-de-la-boite")
    DEFI.executer("defi_smtp", dict(base, hote="smtp.autre.test", mot_de_passe="mdp retape"))
    cgl = S.comptes()[cg["id"]]
    verif("L49 serveur choisi + mot de passe retapé : lié à CE serveur (espaces retirés), jamais celui de la boîte",
          cgl["smtp"].get("mdp_hote") == "smtp.autre.test" and DEFI.mdp_smtp(cgl, cgl["smtp"]) == "mdpretape")
    try:
        DEFI.mdp_smtp(cgl, dict(cgl["smtp"], hote="smtp.ailleurs.test")); r3 = "donne"
    except S.ErreurFournisseur as e:
        r3 = str(e)
    try:
        DEFI.mdp_smtp(cgl, {"hote": "smtp.ailleurs.test", "port": 465}); r4 = "donne"
    except S.ErreurFournisseur as e:
        r4 = str(e)
    verif("L50 mot de passe présenté à un AUTRE serveur (liaison changée ou ancien réglage) : refusé", r3 == r4 == "mdp_requis", (r3, r4))
    verif("L51 RTE-6 : accepter (liste blanche) exige le code, libérer non",
          DEFI.sensible("defi_decision", {"choix": "accepter"}) and not DEFI.sensible("defi_decision", {"choix": "liberer"}))
    S.supprimer_compte(cg["id"])
    S.hote_permis = hp

    class FauxApi:                                          # adaptateurs Gmail / Graph : sans réseau
        def __init__(self):
            self.appels = []
            self.libelle, self.dossier, self.BASE = "Label_1", "f1", "https://graph.microsoft.com/v1.0/me"

        def api(self, m, c, d=None, brut=False):
            self.appels.append((m, c, d))
            if c.startswith("/messages?"):
                return {"messages": [{"id": "m1"}, {"id": "m2"}]}
            if c.startswith("/messages/m1?"):
                return {"payload": {"headers": [{"name": "To", "value": "vrai@contact.test"}, {"name": "Subject", "value": "x"}]}}
            if c.startswith("/messages/m2?"):
                return {"payload": {"headers": [{"name": "To", "value": "defi@ancien.test"}, {"name": "Subject", "value": "[IA-N ACDEFG] x"}]}}
            return {}
    fa = FauxApi()
    g = DEFI.AdGmail(fa, {"id": "c-000000000009", "type": "gmail", "adresse": "a@gmail.com"})
    verif("L47 Gmail (API, simulé) : « Envoyés » lus en en-têtes seulement, copies de défis ignorées", g.envoyes(time.time() - 86400) == ["vrai@contact.test"])
    try:
        DEFI.AdGraph(fa, {"id": "c-000000000008", "type": "microsoft", "oauth": {}, "portees": "Mail.ReadWrite"}).envoyer(b"x", "a@b.test")
        refus_ms = False
    except S.ErreurFournisseur as x:
        refus_ms = x.code == "envoi_non_autorise"
    verif("L48 Microsoft relié SANS l'envoi : aucun défi (envoi_non_autorise), rien n'est tenté", refus_ms)
    # pages : section défi (mode avancé) dans les 24 langues
    try:
        from jinja2 import Environment, FileSystemLoader, select_autoescape
        env = Environment(loader=FileSystemLoader(os.path.join(RACINE, "ui", "gabarits")), autoescape=select_autoescape(["html"]))
        env.filters.update(nombre=lambda v, d=0: str(v), date=lambda v, h=True: str(v), majuscule=str, chapeau=lambda v: (str(v), ""),
                       sans_jargon=str, sans_derniere_parenthese=str)   # filtres du mode simple (ui/ianpf_ui.py)
        fr_ = json.load(open(os.path.join(RACINE, "ui", "langues", "courrier", "fr.json"), encoding="utf-8"))
        absentes_d, html_ = set(), ""
        etat_ui = S.executer("etat", {})
        for x in etat_ui["defi"]["attente"] + etat_ui["defi"]["observation"]:
            x["defi_texte"] = x["defi"]
        for code_l in CODES_UE:
            t = {**fr_, **json.load(open(os.path.join(RACINE, "ui", "langues", "courrier", f"{code_l}.json"), encoding="utf-8"))}

            def _(cle, **p):
                if cle not in t and cle.startswith("co."):
                    absentes_d.add(cle)
                m = t.get(cle, cle)
                try:
                    return m.format(**p)
                except (KeyError, IndexError, ValueError):
                    return m
            html_ = env.get_template("courrier.html").render(sante={"antivirus": "ok", "rspamd": "ok"}, _=_, lang=code_l, langues=[], csrf="x", connecte=True, page="courrier", menu=[], mode="avance",
                chemin="/courrier", theme="auto", menu_groupes=[], page_active=lambda a, b: False, etat_global=("vert", 0), nom_box="box",
                retour_page="/courrier", banc=True, ok=True, erreur="", branche=True, comptes=etat_ui["comptes"], reglages=etat_ui["reglages"],
                entrees=[], aujourdhui={}, resumes=[], liste_blanche=0, message="defi_accepter", message_ok=True, microsoft=False, categories=(),
                defi=etat_ui["defi"])
        verif("L49 page « Boîtes mail » : section défi (en attente, boutons, liste blanche, réglages) dans les 24 langues, sans clé absente",
              not absentes_d and 'action="/courrier/defi/decision"' in html_ and 'action="/courrier/defi/reglages"' in html_
              and 'action="/courrier/defi/liste"' in html_ and 'action="/courrier/defi/smtp"' in html_, str(sorted(absentes_d)[:6]))
        verif("L50 nom du dossier « En attente » dans les 24 langues, valable en IMAP", all(
            S.RE_NOM_DOSSIER.fullmatch(json.load(open(os.path.join(RACINE, "ui", "langues", "courrier", f"{c}.json"), encoding="utf-8"))["co.attente_nom"])
            for c in CODES_UE))
    except ImportError:
        print("(jinja2 absent : rendu de la section défi non essayé)")
    reglages_defi(mode="non")
    with S.VERROU:
        a = DEFI.attente()
        for x in a.values():
            x["ts"] = time.time() - 31 * 86400
        DEFI.sauver_attente(a)
    n_av = len(DEFI.attente())
    S.purger()
    verif("L51 purge quotidienne (même défi désactivé) : entrées et adresses chiffrées de plus de 30 jours effacées",
          n_av > 0 and not DEFI.attente(), f"{n_av} -> {len(DEFI.attente())}")
    BD.fermer()
    srv_i.shutdown(); srv_s.shutdown()
    S.hote_permis = vrai_hote_permis
    open(S.CONF_BOX, "w").write("")
except ImportError as x:
    print("(cryptography absent : essais du défi humain non faits)", x)

# ------------------------------------------------------------------ H. temps par message
temps.sort()
moy = sum(t[0] for t in temps) / len(temps)
print(f"\ntemps d'analyse des règles (Rspamd et ClamAV absents ici, OCR {'RÉEL' if OCR_REEL else 'SIMULÉ'}) : "
      f"moyenne {moy:.1f} ms, max {temps[-1][0]:.1f} ms ({temps[-1][2]}), CPU max {max(t[1] for t in temps):.1f} ms")
verif("Z aucune résolution DNS réelle ; seuls les noms déclarés ont été demandés (au faux résolveur de l'essai)",
      set(NOMS_DEMANDES) <= NOMS_DECLARES, sorted(set(NOMS_DEMANDES) - NOMS_DECLARES))
print(f"\n{OK} réussis, {KO} échoués — OCR réel : {'oui' if OCR_REEL else 'NON (à prouver sur le banc)'} ; "
      f"DKIM réel : {'oui' if man['dkim_reel'] else 'NON (simulé)'}")
shutil.rmtree(TMP, ignore_errors=True)
sys.exit(1 if KO else 0)
