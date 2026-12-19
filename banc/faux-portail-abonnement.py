#!/usr/bin/env python3
# IA-N Pare-feu — FAUX portail ElectroniSafe pour la page « Abonnement » (banc / essais HORS LIGNE uniquement).
# Imite le contrat CONTRAT_PARE_FEU.md du 11/12/2026 : PORTAIL_URL + /abonnement/v1/{offres,paiement,etat,resiliation,
# reprise,activation} et /api/v1/{liaison,rapport,deliaison}. HTTPS sur 127.0.0.1 seulement (certificat d'essai),
# aucun appel sortant, aucun vrai Stripe : l'adresse « Checkout » rendue est SIMULÉE et n'est jamais ouverte.
# Les prix ci-dessous sont des DONNÉES D'ESSAI du faux portail (valeurs arbitraires, jamais livrées comme prix) : la
# page doit les afficher telles quelles, preuve qu'ils viennent bien du portail.
#   python3 -I banc/faux-portail-abonnement.py <dossier> <cert.pem> <cle.pem> [<cle-signature-ed25519.pem> | --generer]
#     écrit <dossier>/port quand il écoute ; <dossier>/requetes.jsonl : une ligne par requête reçue (chemin, clés du corps)
#     --generer (ABO2) : clé de signature d'ESSAI tirée à la volée, jamais écrite ; seule sa clé PUBLIQUE est posée en
#     <dossier>/signature.pub (avant <dossier>/port). Une 2e clé, « fausse », sert au mode signature=fausse.
# Pilotage (essai seulement) : POST /_banc/mode {vente, url_paiement, falsifier, debit, signer,
# signature: bonne | absente | fausse (signée par une AUTRE clé que celle posée sur la box)}, POST /_banc/payer
# {commande}, POST /_banc/cle {licence, offre, jours} (clé « manuelle »), GET /_banc/requetes.
# Licence : GPL-3.0-or-later
import base64, datetime, hashlib, http.server, json, os, secrets, ssl, sys, threading

DOSSIER, CERT, CLE = sys.argv[1], sys.argv[2], sys.argv[3]
SIGNATURE = FAUSSE = None
if len(sys.argv) > 4:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_private_key
    if sys.argv[4] == "--generer":   # clé d'essai à la volée : seule la clé PUBLIQUE quitte ce processus
        SIGNATURE = Ed25519PrivateKey.generate()
        with open(os.path.join(DOSSIER, "signature.pub.tmp"), "wb") as f:
            f.write(SIGNATURE.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
        os.replace(os.path.join(DOSSIER, "signature.pub.tmp"), os.path.join(DOSSIER, "signature.pub"))
    else:
        SIGNATURE = load_pem_private_key(open(sys.argv[4], "rb").read(), None)
    FAUSSE = Ed25519PrivateKey.generate()   # signature « fausse » : bonne forme, mauvaise clé
BASE = "/api/ianpf"
OFFRES = [  # données d'essai du FAUX portail
    {"code": "mois", "duree_mois": 1, "prix_ht": "11.11", "prix_ttc": "13.33", "devise": "EUR", "renouvellement_auto": True, "conseille": False, "meilleur_prix": False},
    {"code": "an", "duree_mois": 12, "prix_ht": "77.70", "prix_ttc": "93.24", "devise": "EUR", "renouvellement_auto": False, "conseille": True, "meilleur_prix": False},
    {"code": "2ans", "duree_mois": 24, "prix_ht": "99.90", "prix_ttc": "119.88", "devise": "EUR", "renouvellement_auto": False, "conseille": False, "meilleur_prix": True},
]
VERROU = threading.Lock()
MODE = {"vente": "ouverte", "url_paiement": "", "falsifier": False, "debit": False, "signer": SIGNATURE is not None,
        "signature": "bonne"}
COMMANDES = {}     # commande -> {h, offre, statut}
LICENCES = {}      # empreinte d'installation -> {licence, offre, echeance, renouvellement_auto, resiliation_programmee, test, etat}
MANUELLES = {}     # licence -> {offre, echeance, h}
SITES = {}         # jeton -> licence


def h(inst):
    return hashlib.sha256(inst.encode()).hexdigest()


def nouvelle_cle():
    a = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "IANPF-" + "-".join("".join(secrets.choice(a) for _ in range(5)) for _ in range(4))


def jours(echeance):
    return (datetime.date.fromisoformat(echeance) - datetime.date.today()).days


def plus_mois(n):
    return (datetime.date.today() + datetime.timedelta(days=30 * n)).isoformat()


def signer(inst_h, lic, offre, echeance, test, cle=None):
    m = "\n".join(("IANPF-LICENCE-1", inst_h, lic, offre, echeance, "1" if test else "0")).encode()
    return base64.b64encode((cle or SIGNATURE).sign(m)).decode()


def reponse_etat(inst_h):
    L = LICENCES.get(inst_h)
    rep = {"ok": True, "etat": "aucune"}
    if L:
        rep.update(etat=L["etat"], offre=L["offre"], echeance=L["echeance"], fin_service=L["echeance"],
                   jours_restants=jours(L["echeance"]), renouvellement_auto=L["renouvellement_auto"],
                   resiliation_programmee=L["resiliation_programmee"], test=L["test"])
        if L["etat"] != "revoquee":
            rep["licence"] = L["licence"]
            if MODE["signer"] and SIGNATURE and MODE["signature"] != "absente":
                rep["signature"] = signer(inst_h, L["licence"], L["offre"], L["echeance"], L["test"],
                                          FAUSSE if MODE["signature"] == "fausse" else None)
            if MODE["falsifier"]:   # contenu changé EN ROUTE (après signature) : la box doit refuser
                c = rep["licence"]
                rep["licence"] = c[:-1] + ("A" if c[-1] != "A" else "B")
    cmds = [dict(commande=k, offre=v["offre"], statut=v["statut"]) for k, v in COMMANDES.items() if v["h"] == inst_h]
    if cmds:
        rep["derniere_commande"] = cmds[-1]
    return rep


class Gestion(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def envoyer(self, code, obj, entetes=()):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        for k, v in entetes:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def erreur(self, code, e, entetes=()):
        self.envoyer(code, {"ok": False, "erreur": e}, entetes)

    def noter(self, corps):
        ligne = {"methode": self.command, "chemin": self.path, "cles": sorted(corps) if isinstance(corps, dict) else None,
                 "installation_h": h(corps["installation"]) if isinstance(corps, dict) and isinstance(corps.get("installation"), str) else ""}
        with open(os.path.join(DOSSIER, "requetes.jsonl"), "a", encoding="utf-8") as f:
            f.write(json.dumps(ligne) + "\n")

    def do_GET(self):
        with VERROU:
            if self.path == "/_banc/requetes":
                try:
                    lignes = open(os.path.join(DOSSIER, "requetes.jsonl"), encoding="utf-8").read().splitlines()
                except OSError:
                    lignes = []
                return self.envoyer(200, {"requetes": [json.loads(l) for l in lignes]})
            self.noter(None)
            if self.path == BASE + "/abonnement/v1/offres":
                if MODE["debit"]:
                    return self.erreur(429, "debit", [("Retry-After", "120")])
                return self.envoyer(200, {"ok": True, "protocole": 1, "vente": MODE["vente"], "tva": "20", "offres": OFFRES})
            return self.erreur(404, "absent")

    def do_POST(self):
        with VERROU:
            n = int(self.headers.get("Content-Length", "0") or 0)
            if n > 65536:
                return self.erreur(413, "trop_grand")
            try:
                c = json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                return self.erreur(400, "json")
            if self.path.startswith("/_banc/"):
                return self.pilotage(c)
            self.noter(c)
            if self.path.startswith(BASE + "/abonnement/v1/"):
                return self.abonnement(self.path[len(BASE + "/abonnement/v1/"):], c)
            if self.path == BASE + "/api/v1/liaison":
                lic = c.get("licence")
                L = next((v for v in LICENCES.values() if v["licence"] == lic), None)
                if not L or L["etat"] not in ("active", "resiliee"):
                    return self.erreur(403, "licence")
                jeton = secrets.token_urlsafe(32)
                SITES[jeton] = lic
                return self.envoyer(200, {"ok": True, "site": "pf-" + hashlib.sha256(lic.encode()).hexdigest()[:12], "jeton": jeton,
                                          "region": "ue", "expire": L["echeance"], "options": {"maj_auto": True, "sauvegarde": False, "alertes": False},
                                          "annonce": None})
            if self.path in (BASE + "/api/v1/rapport", BASE + "/api/v1/deliaison"):
                return self.envoyer(200, {"ok": True, "options": {"maj_auto": True, "sauvegarde": False, "alertes": False},
                                          "expire": "2099-01-01", "annonce": None})
            return self.erreur(404, "absent")

    def pilotage(self, c):
        if self.path == "/_banc/mode":
            MODE.update({k: v for k, v in c.items() if k in MODE})
            return self.envoyer(200, {"ok": True, "mode": MODE})
        if self.path == "/_banc/payer":   # le « webhook Stripe signé » du vrai portail : la licence est créée
            cmd = COMMANDES.get(c.get("commande"))
            if not cmd:
                return self.erreur(404, "commande")
            cmd["statut"] = "payee"
            L = LICENCES.get(cmd["h"])
            mois = {"mois": 1, "an": 12, "2ans": 24}[cmd["offre"]]
            if L:
                L.update(echeance=(datetime.date.fromisoformat(L["echeance"]) + datetime.timedelta(days=30 * mois)).isoformat(), etat="active")
            else:
                LICENCES[cmd["h"]] = {"licence": nouvelle_cle(), "offre": cmd["offre"], "echeance": plus_mois(mois),
                                      "renouvellement_auto": cmd["offre"] == "mois", "resiliation_programmee": False,
                                      "test": MODE["vente"] == "test", "etat": "active"}
            return self.envoyer(200, {"ok": True})
        if self.path == "/_banc/cle":
            MANUELLES[c["licence"]] = {"offre": c.get("offre", "libre"), "echeance": (datetime.date.today() + datetime.timedelta(days=int(c.get("jours", 365)))).isoformat(), "h": ""}
            return self.envoyer(200, {"ok": True})
        return self.erreur(404, "absent")

    def abonnement(self, route, c):
        if c.get("protocole") != 1:
            return self.erreur(422, "protocole")
        inst = c.get("installation")
        if not (isinstance(inst, str) and 32 <= len(inst) <= 64):
            return self.erreur(422, "installation")
        ih = h(inst)
        if route == "paiement":
            if MODE["vente"] == "fermee":
                return self.erreur(503, "vente_fermee")
            if c.get("offre") not in ("mois", "an", "2ans"):
                return self.erreur(422, "offre")
            L = LICENCES.get(ih)
            if L and L["etat"] == "active" and L["offre"] in ("an", "2ans") and jours(L["echeance"]) > 60:
                return self.erreur(409, "deja_couvert")
            cmd = "PF-" + secrets.token_hex(5).upper()
            COMMANDES[cmd] = {"h": ih, "offre": c["offre"], "statut": "en_attente"}
            url = MODE["url_paiement"] or "https://checkout.stripe.com/c/pay/cs_test_FAUX" + secrets.token_hex(8)
            return self.envoyer(200, {"ok": True, "url": url, "commande": cmd, "offre": c["offre"]})
        if route == "etat":
            return self.envoyer(200, reponse_etat(ih))
        if route in ("resiliation", "reprise"):
            L = LICENCES.get(ih)
            if not L:
                return self.erreur(404, "aucune_licence")
            if L["offre"] != "mois":
                return self.envoyer(200, {"ok": True, "sans_objet": True})
            if route == "resiliation":
                L.update(etat="resiliee", renouvellement_auto=False, resiliation_programmee=True)
                return self.envoyer(200, {"ok": True, "etat": "resiliee", "echeance": L["echeance"], "renouvellement_auto": False})
            L.update(etat="active", renouvellement_auto=True, resiliation_programmee=False)
            return self.envoyer(200, {"ok": True, "etat": "active", "renouvellement_auto": True})
        if route == "activation":
            lic = c.get("licence")
            if not isinstance(lic, str) or not lic.startswith("IANPF-"):
                return self.erreur(422, "licence")
            M = MANUELLES.get(lic)
            if not M:
                return self.erreur(404, "licence_inconnue")
            if M["h"] and M["h"] != ih:
                return self.erreur(409, "licence_deja_activee")
            M["h"] = ih
            LICENCES.setdefault(ih, {"licence": lic, "offre": M["offre"], "echeance": M["echeance"], "renouvellement_auto": False,
                                     "resiliation_programmee": False, "test": False, "etat": "active"})
            return self.envoyer(200, {**reponse_etat(ih), "activee": True})
        return self.erreur(404, "absent")


class Serveur(http.server.ThreadingHTTPServer):
    daemon_threads = True


srv = Serveur(("127.0.0.1", 0), Gestion)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(CERT, CLE)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
with open(os.path.join(DOSSIER, "port.tmp"), "w") as f:
    f.write(str(srv.server_address[1]))
os.replace(os.path.join(DOSSIER, "port.tmp"), os.path.join(DOSSIER, "port"))
srv.serve_forever()
