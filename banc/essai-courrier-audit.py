#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE des correctifs de l'audit « courrier » (COU-1 à COU-23), sans boîte réelle, sans
# réseau, sans root, sur des messages PIÉGÉS synthétiques (domaines d'essai) :
#   mal formés (Reply-To « " », From « groupe vide @domaine », 1000 niveaux MIME), motifs quadratiques (tirets,
#   retours à la ligne, parenthèses) en moins de 1 s, faux Authentication-Results, gmail.com / locataire onmicrosoft.com
#   qui citent une marque, trop gros, « bombe » ClamAV (limites, ERROR), 250 messages d'un coup (file, rien d'oublié),
#   liens à barres inverses, liste blanche + lien de menace, défi : automatique non authentifié, réponse automatique,
#   codes faux, plafond par domaine, registre « en attente » (éviction), journal plafonné, purge d'un compte révoqué,
#   santé antivirus / Rspamd, modèles Rspamd (délai, refus temporaire, motifs ClamAV, objet marqué).
#   python3 banc/essai-courrier-audit.py        -> code 0 si tout passe
# Licence : GPL-3.0-or-later
import json, os, re, secrets, sys, tempfile, threading, time
ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.join(ICI, "..")
ETC = os.path.join(RACINE, "etc") if os.path.isdir(os.path.join(RACINE, "etc")) else os.path.join(RACINE, "etc-modeles")  # copie installée : etc-modeles
sys.path.insert(0, os.path.join(RACINE, "agent"))
TMP = tempfile.mkdtemp(prefix="ianpf-courrier-audit-")
os.environ["IANPF_COURRIER_DIR"] = os.path.join(TMP, "etat")
os.environ["IANPF_COURRIER_CLE"] = os.path.join(TMP, "cle")
os.environ["IANPF_COURRIER_MARQUES"] = os.path.join(ETC, "courrier-marques.json")
os.environ["IANPF_COURRIER_MARQUES_LOCAL"] = os.path.join(TMP, "pas-de-liste-locale.json")
os.environ["IANPF_COURRIER_LISTES"] = os.path.join(TMP, "menaces.zone")
os.environ["IANPF_CLAMD"] = os.path.join(TMP, "pas-de-clamd")
os.environ["IANPF_RSPAMD"] = "http://127.0.0.1:9"
os.environ["IANPF_RSPAMD_CTRL"] = "http://127.0.0.1:9"
os.environ["IANPF_CONF"] = os.path.join(TMP, "ianpf.conf")
os.environ["IANPF_COURRIER_ANTIVIRUS"] = "non"
os.environ.pop("NOTIFY_SOCKET", None)
with open(os.environ["IANPF_COURRIER_CLE"], "w") as f:
    f.write(secrets.token_hex(32))
with open(os.environ["IANPF_COURRIER_LISTES"], "w") as f:
    f.write("$TTL 300\nmenace-essai.test CNAME .\n")
import ianpf_courrier_regles as R
import ianpf_courrier as S
import ianpf_courrier_defi as DEFI
S.journal = lambda *a: JOURNAL.append(" ".join(str(x) for x in a))
JOURNAL = []

OK = KO = 0


def verif(nom, cond, detail=""):
    global OK, KO
    if cond:
        OK += 1
        print(f"ok   {nom}")
    else:
        KO += 1
        print(f"ÉCHEC {nom} {str(detail)[:600]}")


MARQUES = R.charger_marques(os.environ["IANPF_COURRIER_MARQUES"])
MENACES = R.charger_domaines_menaces([os.environ["IANPF_COURRIER_LISTES"]])


def ctx(**k):
    c = {"marques": MARQUES, "serveurs_confiance": ["mx.google.com", "mx.essai.test"], "ocr": None, "sel": "sel",
         "menaces": MENACES}
    c.update(k)
    return c


def msg(entetes, corps="Bonjour,\r\nvoici le document.\r\n", ctype="text/plain; charset=utf-8"):
    h = "".join(f"{k}: {v}\r\n" for k, v in entetes)
    return (h + f"MIME-Version: 1.0\r\nContent-Type: {ctype}\r\n\r\n" + corps).encode("utf-8")


def chrono(fn, *a):
    """17/12/2026 : temps PROCESSEUR du fil (le travail fait par l'analyse), pas le temps écoulé : un motif
    quadratique coûte du calcul ; d'autres processus qui chargent la machine n'allongent que le temps écoulé."""
    t = time.thread_time()
    r = fn(*a)
    return r, time.thread_time() - t


AR_GMAIL = ("Authentication-Results", "mx.google.com; dkim=pass header.i=@gmail.com header.s=20230601; "
            "spf=pass (google.com: domain of x@gmail.com designates 192.0.2.1 as permitted sender) "
            "smtp.mailfrom=escroc.paypal@gmail.com; dmarc=pass (p=NONE sp=QUARANTINE dis=NONE) header.from=gmail.com")

# =============================================================== COU-1 : messages mal formés
mal_formes = {
    "Reply-To réduit à un guillemet": msg([("From", "Jean <jean@expediteur-essai.test>"), ("Reply-To", '"'), ("Subject", "Devis")]),
    "From « groupe vide » suivi de @domaine": msg([("From", "undisclosed-recipients:;@pirate-essai.test"), ("Subject", "x")]),
    "From vide et Subject binaire": msg([("From", ""), ("Subject", "=?utf-8?b?////?=")]),
}
prof = 1000
corps = "".join(f"--b{i}\r\nContent-Type: multipart/mixed; boundary=b{i + 1}\r\n\r\n" for i in range(prof)) + "--b%d\r\nContent-Type: text/plain\r\n\r\nfin\r\n" % prof
mal_formes["1000 niveaux MIME imbriqués"] = msg([("From", "a@expediteur-essai.test"), ("Subject", "x")], corps,
                                              "multipart/mixed; boundary=b0")
for nom, brut in mal_formes.items():
    try:
        v = R.analyser(brut, ctx())
        verif(f"COU-1 analyse sans exception : {nom}", True)
        if "MIME" in nom:
            verif("COU-1 MIME trop profond : « non analysé », signalé (jamais « sain »)",
                  v["categorie"] == "non_analyse" and R.decision(v) == "signaler" and "mime_profond" in v["incomplet"], v)
    except Exception as e:
        verif(f"COU-1 analyse sans exception : {nom}", False, repr(e))

# service : un message qui fait tomber l'analyse -> quarantaine « illisible », évènement, message suivant traité
S.ecrire_json("reglages.json", {"observation": "non"})
cid = "c-" + "a" * 12
S.sauver_comptes({cid: {"id": cid, "type": "imap", "adresse": "moi@boite-essai.test", "etat": "actif", "curseur": {},
                        "observation_jusqu": 0, "serveurs_confiance": []}})


class BoiteFausse:
    def __init__(self, lots):
        self.lots, self.deplaces, self.compte = lots, [], S.comptes()[cid]

    def connecter(self):
        pass

    def fermer(self):
        pass

    def nouveaux(self):
        if self.lots:
            for x in self.lots.pop(0):
                yield x

    def deplacer(self, ref, vers):
        self.deplaces.append(ref["uid"])
        return dict(ref, dossier="ARNAQUES")

    def attendre(self, arret):
        arret.wait(0.05)


vrai_analyser = R.analyser
vus = []


def analyser_piege(brut, c):
    if b"PIEGE" in brut:
        raise AttributeError("'Group' object has no attribute 'local_part'")
    vus.append(brut)
    return vrai_analyser(brut, c)


R.analyser = analyser_piege
BF = BoiteFausse([[({"uid": 1}, msg([("From", "a@x-essai.test"), ("Subject", "PIEGE")], "PIEGE")),
                   ({"uid": 2}, msg([("From", "b@x-essai.test"), ("Subject", "normal")]))]])
S.boite = lambda compte: BF
arret = threading.Event()
th = threading.Thread(target=S.boucle_compte, args=(cid, arret), daemon=True)
th.start()
time.sleep(1.0)
j = S.lire_lignes("journal.jsonl")
verif("COU-1 message piégé : quarantaine « illisible » (déplacé) + évènement au journal",
      1 in BF.deplaces and any(e.get("categorie") == "illisible" and e.get("action") == "deplace" for e in j), (BF.deplaces, j))
verif("COU-1 le message SUIVANT du même lot est analysé", len(vus) == 1, len(vus))
verif("COU-1 le fil de la boîte est toujours vivant", th.is_alive())
R.analyser = vrai_analyser


class BoitePanne(BoiteFausse):
    def connecter(self):
        raise IndexError("panne qui se répète")


S.boite = lambda compte: BoitePanne([])
_attente = threading.Event.wait
arret.set(); th.join(3)
arret2 = threading.Event()
pauses = []
orig_wait = arret2.wait
arret2.wait = lambda t=None: (pauses.append(t), orig_wait(0.01))[1] if len(pauses) < 7 else arret2.set()
th2 = threading.Thread(target=S.boucle_compte, args=(cid, arret2), daemon=True)
th2.start(); th2.join(5)
c = S.comptes()[cid]
verif("COU-1 panne qui se répète (exception quelconque) : la boucle ne meurt pas, attente croissante, ALERTE",
      len(pauses) >= 6 and pauses[:3] == [5, 10, 20] and str(c.get("erreur", "")).startswith("alerte:")
      and any("ALERTE" in l for l in JOURNAL), (pauses, c.get("erreur")))
# relance d'un fil mort
S.ARRETS[cid] = threading.Event()
mort = threading.Thread(target=lambda: None); mort.start(); mort.join()
S.FILS[cid] = mort
lances = []
S.boucle_compte, vrai_boucle = (lambda c_, a_: lances.append(c_)), S.boucle_compte
S.demarrer_compte(cid)
time.sleep(0.2)
verif("COU-1 demarrer_compte relance un fil arrêté (surveillant)", lances == [cid], lances)
S.boucle_compte = vrai_boucle
S.arreter_compte(cid)

# =============================================================== COU-3 : motifs quadratiques, réponse < 1 s
for nom, brut in {
    "objet « TR: » + 200 000 tirets": msg([("From", "a@x-essai.test"), ("Subject", "TR: facture")], "-" * 200_000),
    "objet « Fw: » + 50 000 retours à la ligne": msg([("From", "a@x-essai.test"), ("Subject", "Fw: x")], "\n" * 50_000),
    "objet « TR: » + tirets et espaces mêlés": msg([("From", "a@x-essai.test"), ("Subject", "TR: x")], ("-- " * 60_000)),
    "Authentication-Results de 40 000 « ( »": msg([("Authentication-Results", "mx.google.com; " + "(" * 40_000),
                                                    ("From", "a@x-essai.test"), ("Subject", "x")]),
    "Authentication-Results de 40 000 « ( » repliés": msg([("Authentication-Results", "mx.google.com; " +
                                                            "\r\n ".join(["(" * 900] * 44)),
                                                           ("From", "a@x-essai.test"), ("Subject", "x")]),
}.items():
    v, d = chrono(R.analyser, brut, ctx())
    verif(f"COU-3 {nom} : réponse en {d:.3f} s de processeur (< 1 s)", d < 1.0, d)
verif("COU-3 l'historique d'un vrai transfert est toujours reconnu (trait et « De : / Envoyé : »)",
      R.historique_cite("bla\n---------- Forwarded message ---------\nDe : x") and R.historique_cite("> De : a@b.test\n> Envoyé : lundi")
      and not R.historique_cite("rien de cité ici\n" + "-" * 5000))
v = R.analyser(msg([("From", "a@x-essai.test"), ("Subject", "TR: x")], "x"), ctx(delai=-1))
verif("COU-3 délai par message dépassé : « non analysé » (raison delai), jamais « sain »",
      v["categorie"] == "non_analyse" and "delai" in v["incomplet"], v)

# =============================================================== COU-4 : faux Authentication-Results
base_banque = [("From", "Banque <service@banque-essai.test>"), ("Subject", "Votre compte")]
def auth_de(entetes, serveurs=("mx.essai.test",)):
    m_ = R.email.message_from_bytes(msg(entetes), policy=R.email.policy.default)
    a = R.lire_authentification(m_, list(serveurs))
    return a, R.alignement(a, "banque-essai.test")


a, al = auth_de([("Authentication-Results", "mx.essai.test; dkim=fail header.d=banque-essai.test; dmarc=fail header.from=banque-essai.test"),
                 ("Authentication-Results", "mx.essai.test; dkim=pass header.d=banque-essai.test; dmarc=pass header.from=banque-essai.test")] + base_banque)
verif("COU-4 seul le PLUS HAUT en-tête est cru (le « pass » écrit plus bas par l'expéditeur est ignoré)", al == "non_aligne", (a, al))
a, al = auth_de([("Authentication-Results", "mx.essai.test; dkim=pass header.i=@banque-essai.test (non fermé; dmarc=fail header.from=banque-essai.test")] + base_banque)
verif("COU-4 parenthèse non fermée : en-tête ignoré (« inconnu »)", al == "inconnu", (a, al))
a, al = auth_de([("Authentication-Results", 'mx.essai.test; dkim=pass header.i="x; dmarc=pass header.from=banque-essai.test" header.d=pirate-essai.test')] + base_banque)
verif("COU-4 « ; dmarc=pass » caché entre guillemets : en-tête ignoré", al == "inconnu", (a, al))
a, al = auth_de([("Authentication-Results", "mx.essai.test; dkim=pass header.d=banque-essai.test; dmarc=fail header.from=banque-essai.test")] + base_banque)
verif("COU-4 DKIM aligné mais DMARC en échec : « non aligné »", al == "non_aligne", (a, al))
ms = "spf=pass smtp.mailfrom=banque-essai.test; dkim=pass header.d=banque-essai.test; dmarc=pass action=none header.from=banque-essai.test; compauth=pass reason=100"
a, al = auth_de([("Authentication-Results", ms)] + base_banque, ["*"])
verif("COU-4 Microsoft (« * ») sans ligne Received d'Exchange Online au-dessus : non cru", al == "inconnu", (a, al))
a, al = auth_de([("Received", "from x.eurprd01.prod.exchangelabs.com by AM0PR01MB1.eurprd01.prod.protection.outlook.com"),
                 ("Authentication-Results", ms)] + base_banque, ["*"])
verif("COU-4 Microsoft avec compauth= et Received d'Exchange Online au-dessus : cru", al == "aligne", (a, al))
a, al = auth_de([("Authentication-Results", ms.replace("; compauth=pass reason=100", "")),
                 ("Received", "by AM0.prod.protection.outlook.com")] + base_banque, ["*"])
verif("COU-4 Microsoft sans compauth= : non cru", al == "inconnu", (a, al))
a, al = auth_de([("Authentication-Results", "mx.pirate-essai.test; dkim=pass header.d=banque-essai.test; dmarc=pass header.from=banque-essai.test")] + base_banque)
verif("COU-4 identifiant authserv-id inconnu : non cru", al == "inconnu", (a, al))

# =============================================================== COU-2 : gmail usurpé, locataire onmicrosoft
pp = msg([AR_GMAIL, ("From", '"Service PayPal - Compte Google" <escroc.paypal@gmail.com>'), ("Subject", "Facture PayPal")],
         '<p>Votre facture <a href="https://paiement-essai.test/f">payer</a></p>', "text/html; charset=utf-8")
v = R.analyser(pp, ctx(rspamd={"score": 12.0}))
verif("COU-2 adresse gmail.com authentifiée citant « Compte Google » et PayPal : PAS protégée, arnaque déplacée",
      not v["protege"] and R.decision(v) == "deplacer", v)
ar_ms = ("Authentication-Results", "spf=pass smtp.mailfrom=quelconque.onmicrosoft.com; dkim=pass header.d=quelconque.onmicrosoft.com; "
         "dmarc=pass action=none header.from=quelconque.onmicrosoft.com; compauth=pass reason=100")
m365 = msg([("Received", "by AM0.prod.protection.outlook.com"), ar_ms,
            ("From", '"Microsoft 365" <facturation@quelconque.onmicrosoft.com>'), ("Subject", "Microsoft 365 : paiement refusé")])
v = R.analyser(m365, ctx(serveurs_confiance=["*"]))
verif("COU-2 locataire quelconque.onmicrosoft.com citant « Microsoft 365 » : pas protégé, marque sans rapport",
      not v["protege"] and any(r.startswith("marque_sans_rapport:microsoft") for r in v["raisons"]), v)
verif("COU-2 aucune messagerie grand public ni hébergeur multi-locataire dans les domaines de confiance des marques",
      not [(m["id"], d) for m in MARQUES for d in m["domaines"] if R.domaine_partage(d)])
verif("COU-2 domaine_de_marque refuse gmail.com, onmicrosoft.com même ajoutés par une liste locale",
      not R.domaine_de_marque("gmail.com", {"domaines": ["gmail.com"]}) and not R.domaine_de_marque("x.onmicrosoft.com", {"domaines": ["onmicrosoft.com"]}))
vraie = msg([("Authentication-Results", "mx.essai.test; dkim=pass header.d=paypal.fr; spf=pass smtp.mailfrom=service@paypal.fr; dmarc=pass header.from=paypal.fr"),
             ("From", "PayPal <service@paypal.fr>"), ("Subject", "Votre reçu PayPal")])
v = R.analyser(vraie, ctx())
verif("COU-2 vraie marque (domaine propre, aligné + DMARC pass) : toujours protégée", v["protege"] and v["score"] == 0, v)
v = R.analyser(vraie, ctx(rspamd={"score": 20.0}, menaces=MENACES))
verif("COU-2 « protégé » n'annule plus Rspamd : vraie marque mais Rspamd très haut -> pas protégée", not v["protege"], v)
# défi : gmail authentifié n'est pas un « service connu »
DEFI.reglages = lambda: dict(DEFI.DEFAUTS, mode="auto")
compte_d = {"id": cid, "adresse": "moi@boite-essai.test", "serveurs_confiance": ["mx.google.com", "mx.essai.test"]}
m_ = R.email.message_from_bytes(pp, policy=R.email.policy.default)
cl = DEFI.classer(m_, {"categorie": "sain", "score": 0}, "aucune", compte_d, MARQUES)
verif("COU-2 défi : expéditeur gmail.com authentifié = inconnu (défi), jamais « service_connu »", cl == ("attente", True, ""), cl)

# =============================================================== COU-5 : automatique avant authentification
for nom, h in (("List-Id", ("List-Id", "<lettre.x-essai.test>")), ("Precedence: bulk", ("Precedence", "bulk")),
               ("Auto-Submitted", ("Auto-Submitted", "auto-generated"))):
    m_ = R.email.message_from_bytes(msg([("From", "promo@sans-auth-essai.test"), ("Subject", "Promo"), h]), policy=R.email.policy.default)
    cl = DEFI.classer(m_, {"categorie": "sain", "score": 0}, "aucune", compte_d, MARQUES)
    verif(f"COU-5 {nom} NON authentifié : en attente, sans défi (plus de passe-droit)", cl[0] == "attente" and cl[1] is False, cl)
m_ = R.email.message_from_bytes(msg([("Authentication-Results", "mx.essai.test; dkim=pass header.d=lettre-essai.test; dmarc=pass header.from=lettre-essai.test"),
                                     ("From", "info@lettre-essai.test"), ("Subject", "Lettre"), ("List-Id", "<l.lettre-essai.test>")]), policy=R.email.policy.default)
verif("COU-5 liste de diffusion AUTHENTIFIÉE : passe (réglage « laisser »)",
      DEFI.classer(m_, {"categorie": "sain", "score": 0}, "aucune", compte_d, MARQUES) == ("passe", "automatique"))

# =============================================================== COU-6 / COU-8 : trop gros, bombe ClamAV
arnaque = ('<p>Votre colis <a href="http://192.0.2.10/suivi">www.laposte.fr/suivi</a></p>')
gros = msg([("From", '"La Poste" <x@colis-essai.test>'), ("Subject", "Colis bloqué")],
           arnaque + "<!--" + "A" * (11 * 1024 * 1024) + "-->", "text/html; charset=utf-8")
v = R.analyser(gros, ctx())
verif("COU-6 message de 11 Mo : le texte et les liens sont TOUJOURS analysés (suspect, pas « sain »)",
      v["score"] >= R.SEUIL_SUSPECT and any(r.startswith("lien_") for r in v["raisons"]), v)
v = R.analyser(b"From: a@x-essai.test\r\nSubject: x\r\n\r\n" + b"A" * (R.TAILLE_MAX_MESSAGE + 10), ctx())
verif("COU-6 au-delà de TAILLE_MAX_MESSAGE : « non analysé » (taille), signalé", v["categorie"] == "non_analyse"
      and "taille" in v["incomplet"] and R.decision(v) == "signaler", v)
BF2 = BoiteFausse([])
compte = S.comptes()[cid]
avant = len(S.lire_lignes("journal.jsonl"))
S.traiter_sur(BF2, compte, {"uid": 9}, S.TROP_GROS)
j = S.lire_lignes("journal.jsonl")
verif("COU-6 message trop gros pour être récupéré : évènement « non_analyse:taille », signalé (avant : compteur muet)",
      len(j) == avant + 1 and j[-1]["categorie"] == "non_analyse" and j[-1]["action"] == "signale"
      and j[-1]["raisons"] == ["non_analyse:taille"], j[-1:])
S.traiter_sur(BF2, compte, {"uid": 10}, S.DISPARU)
verif("COU-6 message disparu entre la liste et la lecture : rien (pas de faux signalement)", len(S.lire_lignes("journal.jsonl")) == avant + 1)
for rep_, attendu in (("stream: OK", {"virus": False, "limite": False}),
                      ("stream: Eicar-Signature FOUND", {"virus": True, "limite": False}),
                      ("stream: Heuristics.Limits.Exceeded.MaxFileSize FOUND", {"virus": False, "limite": True}),
                      ("stream: Heuristics.Encrypted.Zip FOUND", {"virus": False, "limite": True}),
                      ("INSTREAM size limit exceeded. ERROR", {"virus": False, "limite": True}),
                      ("réponse inattendue", {"virus": False, "limite": True})):
    r = S.lire_reponse_clamd(rep_)
    verif(f"COU-8 réponse clamd « {rep_} » -> virus={attendu['virus']} non_analysé={attendu['limite']}",
          r["virus"] == attendu["virus"] and r["limite"] == attendu["limite"], r)
v = R.analyser(msg([("From", "a@x-essai.test"), ("Subject", "archive")]), ctx(clamav={"virus": False, "limite": True}))
verif("COU-8 « bombe » (limites ClamAV dépassées) : jamais « sain » -> non analysé, signalé",
      v["categorie"] == "non_analyse" and "antivirus_limite" in v["incomplet"] and R.decision(v) == "signaler", v)
v = R.analyser(msg([("From", "a@x-essai.test"), ("Subject", "x")]), ctx(clamav=None, antivirus_attendu=True))
verif("COU-12 antivirus attendu mais injoignable : message « non analysé » (antivirus_indisponible)",
      "antivirus_indisponible" in v["incomplet"] and v["categorie"] == "non_analyse", v)
S.SANTE.update(antivirus="", rspamd="")
S.noter_sante("antivirus", "indisponible")
verif("COU-12 santé antivirus visible dans l'état et notée au journal du service",
      S.executer("etat", {})["sante"]["antivirus"] == "indisponible" and any("antivirus -> indisponible" in l for l in JOURNAL))

# =============================================================== COU-7 : 250 messages d'un coup
cidg = "c-" + "b" * 12
S.sauver_comptes({**S.comptes(), cidg: {"id": cidg, "type": "gmail", "adresse": "moi@gmail-essai.test", "etat": "actif",
                                        "curseur": {"historyId": "100"}, "adresse_verifiee": True}})


class GmailFaux(S.BoiteGmail):
    def __init__(self, compte, n):
        super().__init__(compte)
        self.n, self.lus = n, []

    def api(self, methode, chemin_, donnees=None):
        if chemin_.startswith("/history"):
            if self.n:
                ids, self.n = [f"m{i:04d}" for i in range(self.n)], 0
                return {"history": [{"messagesAdded": [{"message": {"id": i, "labelIds": ["INBOX"]}} for i in ids]}], "historyId": "200"}
            return {"history": [], "historyId": "200"}
        raise AssertionError(chemin_)

    def recuperer(self, ref):
        self.lus.append(ref["id"])
        return b"From: a@x-essai.test\r\nSubject: x\r\n\r\nx"


g = GmailFaux(S.comptes()[cidg], 250)
traites = [r["id"] for r, _b in g.nouveaux()]
verif("COU-7 relève 1 : 200 messages traités, 50 gardés en file (pas d'oubli), retard affiché",
      len(traites) == 200 and len(S.lire_file(cidg)) == 50 and S.comptes()[cidg].get("retard") == 50, (len(traites), len(S.lire_file(cidg))))
traites += [r["id"] for r, _b in g.nouveaux()]
verif("COU-7 relève 2 : les 50 restants traités ; les 250 vus une fois chacun, file vide",
      sorted(traites) == [f"m{i:04d}" for i in range(250)] and S.lire_file(cidg) == [] and S.comptes()[cidg].get("retard") == 0,
      (len(traites), len(set(traites))))
g3 = GmailFaux(S.comptes()[cidg], 3)
it = g3.nouveaux()
next(it)                     # message lu, traitement interrompu avant la fin (panne)
verif("COU-7 un message n'avance le curseur / ne sort de la file qu'APRÈS son traitement", S.lire_file(cidg)[0] == "m0000", S.lire_file(cidg))
it.close()
S.RETARD_ALERTE = 5
JOURNAL.clear()
S.ajouter_file(cidg, [f"r{i}" for i in range(10)])
S.retard(cidg, len(S.lire_file(cidg)))
verif("COU-7 retard au-delà du seuil : ALERTE au journal du service", any("ALERTE retard" in l for l in JOURNAL), JOURNAL)

# =============================================================== COU-19 / COU-21 : liens
lien_inv = msg([("From", "a@x-essai.test"), ("Subject", "x")], '<a href="https:\\\\menace-essai.test\\page">ici</a>', "text/html")
v = R.analyser(lien_inv, ctx())
verif("COU-21 lien à barres inverses : hôte lu comme le navigateur (liste de menaces) + signe « lien_deguise »",
      "lien_liste_menaces" in v["raisons"] and "lien_deguise" in v["raisons"], v)
v = R.analyser(msg([("From", "a@x-essai.test"), ("Subject", "x")], '<a href="//menace-essai.test/p">ici</a>', "text/html"), ctx())
verif("COU-21 lien « //hôte/chemin » : hôte lu", "lien_liste_menaces" in v["raisons"], v)
ar_f = ("Authentication-Results", "mx.essai.test; dkim=pass header.d=fournisseur-essai.test; dmarc=pass header.from=fournisseur-essai.test")
fourn = msg([ar_f, ("From", "compta@fournisseur-essai.test"), ("Subject", "Facture")], '<a href="https://menace-essai.test/f">facture</a>', "text/html")
lb = {R.empreinte("sel", "compta@fournisseur-essai.test")}
v = R.analyser(fourn, ctx(liste_blanche=lb))
verif("COU-19 expéditeur en liste blanche + lien des listes de menaces : PAS protégé", not v["protege"] and "lien_liste_menaces" in v["raisons"], v)
v = R.analyser(msg([ar_f, ("From", "compta@fournisseur-essai.test"), ("Subject", "Facture")]), ctx(liste_blanche=lb))
verif("COU-19 liste blanche sans lien dangereux : toujours protégé", v["protege"] and v["raisons"] == ["liste_blanche"], v)

# =============================================================== COU-20 : réponse au défi
S.ecrire_json("defi_attente.json", {})
ea = DEFI.emp("jean@expediteur-essai.test")
bon = "ACDEFG"
S.ecrire_json("defi_attente.json", {"e1": {"id": "e1", "compte": cid, "emp": ea, "etat": "attente", "ts": time.time(),
                                           "raison": "", "defi": {"etat": "envoye", "code_h": DEFI.code_h(bon), "fin": time.time() + 3600}}})
ar_j = ("Authentication-Results", "mx.essai.test; dkim=pass header.d=expediteur-essai.test; dmarc=pass header.from=expediteur-essai.test")
auto = R.email.message_from_bytes(msg([ar_j, ("From", "jean@expediteur-essai.test"), ("Subject", f"Absent : [IA-N {bon}]"),
                                       ("Auto-Submitted", "auto-replied")]), policy=R.email.policy.default)
verif("COU-20 réponse AUTOMATIQUE (absence du bureau qui recopie le code) : refusée", DEFI.reponse_defi(None, compte_d, {"uid": 1}, auto) is False)
for i in range(DEFI.CODES_FAUX_MAX):
    faux = R.email.message_from_bytes(msg([ar_j, ("From", "jean@expediteur-essai.test"), ("Subject", "Re: [IA-N HJKLMN]")]), policy=R.email.policy.default)
    DEFI.reponse_defi(None, compte_d, {"uid": 1}, faux)
verif("COU-20 cinq codes faux : le défi est invalidé", S.lire_json("defi_attente.json", {})["e1"]["defi"]["etat"] == "invalide",
      S.lire_json("defi_attente.json", {})["e1"])
e = {"debit": [], "debit_expediteur": {}}
r = dict(DEFI.DEFAUTS)
for i in range(DEFI.PAR_DOMAINE_JOUR):
    DEFI.noter_debit(e, f"emp{i}", "d:dom", "c-x")
verif("COU-20 plafond par DOMAINE expéditeur : le 6e défi du même domaine est refusé, un autre domaine passe",
      DEFI.debit_permis(e, "emp-nouveau", r, ed="d:dom", cid="c-y") == (False, "plafond_domaine")
      and DEFI.debit_permis(e, "emp-nouveau", r, ed="d:autre", cid="c-y")[0], DEFI.debit_permis(e, "emp-nouveau", r, ed="d:dom"))

# =============================================================== COU-18 : registre, journal
DEFI.ATTENTE_MAX = 10
a = {f"leg{i}": {"compte": cid, "emp": f"l{i}", "ts": 1000 + i, "raison": "", "etat": "attente"} for i in range(5)}
a.update({f"flot{i}": {"compte": cid, "emp": f"f{i}", "ts": 5000 + i, "raison": "non_authentifie", "etat": "attente"} for i in range(30)})
DEFI.sauver_attente(a)
g_ = S.lire_json("defi_attente.json", {})
verif("COU-18 registre plein : un flot d'expéditeurs non authentifiés n'évince pas les 5 attentes légitimes (plus anciennes)",
      len(g_) == 10 and all(f"leg{i}" in g_ for i in range(5)), sorted(g_))
S.JOURNAL_MAX_OCTETS, S.JOURNAL_LIGNES_GARDEES = 20_000, 50
for i in range(400):
    S.ajouter_ligne("journal.jsonl", {"id": f"{i:016x}", "compte": cid, "ts": time.time(), "n": i})
verif("COU-18 journal plafonné : taille bornée, dernières lignes gardées",
      os.path.getsize(S.chemin("journal.jsonl")) < 40_000 and S.lire_lignes("journal.jsonl")[-1]["n"] == 399)
verif("COU-18 lecture de la FIN du journal seulement (n dernières lignes)", [x["n"] for x in S.lire_lignes("journal.jsonl", 3)] == [397, 398, 399])

# =============================================================== COU-23 : révocation, liste blanche
S.JETONS[cid] = ("jeton", time.time() + 3000)
S.ajouter_ligne("journal.jsonl", {"id": "f" * 16, "compte": cidg, "ts": time.time()})
S.revoquer_chez_fournisseur = lambda c: "local"
S.executer("revoquer", {"compte": cid})
verif("COU-23 révocation : jeton oublié, lignes du journal et attentes de la boîte effacées tout de suite",
      cid not in S.JETONS and not any(x.get("compte") == cid for x in S.lire_lignes("journal.jsonl", 10 ** 6))
      and any(x.get("compte") == cidg for x in S.lire_lignes("journal.jsonl", 10 ** 6))
      and not any(x.get("compte") == cid for x in S.lire_json("defi_attente.json", {}).values()))
ap = S.apprentissage()
ap["liste_blanche"] = {"vieux": {"t": time.time() - 400 * 86400, "type": "adresse"}, "recent": {"t": time.time(), "type": "adresse"}}
S.ecrire_json("apprentissage.json", ap)
S.purger()
verif("COU-23 liste blanche : empreintes de plus de 13 mois purgées", set(S.apprentissage()["liste_blanche"]) == {"recent"})

# =============================================================== modèles Rspamd (COU-8, COU-9, COU-13)
LD = os.path.join(ETC, "rspamd", "local.d")
def lire_m(n):
    with open(os.path.join(LD, n), encoding="utf-8") as f:
        return re.sub(r"#[^\n]*", "", f.read())
op = lire_m("options.inc")
tt = re.search(r"task_timeout\s*=\s*(\d+)s?\s*;", op)
av = re.search(r"timeout\s*=\s*(\d+)\s*;", lire_m("antivirus.conf"))
verif("COU-9 task_timeout > délai de l'antivirus (le verdict ClamAV n'est plus coupé)", tt and av and int(tt.group(1)) > int(av.group(1)) + 5, (tt, av))
verif("COU-9 soft_reject_on_timeout = true (dépassement = refus temporaire, jamais accepté sans analyse)",
      re.search(r"soft_reject_on_timeout\s*=\s*true\s*;", op) is not None)
an = lire_m("antivirus.conf")
verif("COU-8 antivirus : motifs « non analysé » (limites, chiffré) dans la règle clamav qui refuse",
      "Heuristics\\.Limits\\.Exceeded" in an and "Heuristics\\.Encrypted" in an and 'action = "reject"' in an)
act = lire_m("actions.conf")
verif("COU-13 messages douteux (6 à 15) : objet marqué, refus à 15", re.search(r"rewrite_subject\s*=\s*6\s*;", act)
      and re.search(r"reject\s*=\s*15\s*;", act) and re.search(r'subject\s*=\s*"[^"]*%s[^"]*"', act))

verif("COU-23 journal Rspamd au niveau warning (plus de ligne par message avec l'expéditeur)",
      re.search(r'^level\s*=\s*"warning"\s*;', lire_m("logging.inc"), re.M) is not None)
co, fa, mm = lire_m("composites.conf"), lire_m("force_actions.conf"), lire_m("multimap.conf")
verif("COU-14 From du domaine relayé venu d'Internet sans DKIM ni SPF : composite + refus (passerelle)",
      "IANPF_FROM_INTERNE & !R_DKIM_ALLOW & !R_SPF_ALLOW" in co and re.search(r'expression\s*=\s*"IANPF_USURPATION_INTERNE"', fa)
      and 'header = "From"' in mm and "/etc/ianpf/mail-domaine-interne.map" in mm)
verif("COU-14 règle de passerelle coupée pour le nettoyeur (en-tête Settings)",
      {"IANPF_FROM_INTERNE", "IANPF_USURPATION_INTERNE"} <= set(S.RSPAMD_SANS_RESEAU["symbols_disabled"]))

print(f"\n{OK} réussi(s), {KO} échec(s)")
sys.exit(1 if KO else 0)
