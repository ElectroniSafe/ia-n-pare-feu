#!/usr/bin/env python3
# Serveur d'assistance ElectroniSafe (« bastion ») — implémentation MINIMALE DE RÉFÉRENCE, pour les preuves
# du banc et la relecture. Python 3 (bibliothèque standard) + cryptography. NE PAS déployer tel quel :
# la mise en production (VPS dédié, durcissement, sauvegardes) est décrite dans README.md et docs/ASSISTANCE.md.
#
# Deux écoutes SÉPARÉES :
#   - « clients » (pare-feu) : HTTPS TLS 1.3, certificat client (mTLS) vérifié par l'AC clients ;
#       POST /v1/inscription   ticket signé par le portail (service payant) + demande de certificat
#                              -> certificat court (fin = fin de l'autorisation donnée par le client)
#       GET  /v1/demandes      interrogation longue (25 s) : demandes de LA session du certificat, et d'elle seule
#       POST /v1/resultat      résultat d'une demande de cette session (taille bornée, schéma strict)
#       POST /v1/fin           fin de session (révocation du certificat) -> partie serveur du rapport
#     Tout autre chemin : 404. La chaîne de requête est ignorée : la session vient du certificat, jamais
#     d'un paramètre. Aucune route n'existe entre deux clients : chacun ne voit que sa file.
#   - « techniciens » (par défaut 127.0.0.1 seulement : accès par le VPN d'administration d'ElectroniSafe) :
#       mot de passe + code à 6 chiffres (TOTP), jeton de session 8 h au plus, verrouillage après échecs ;
#       réponses JSON seulement (Content-Type json, nosniff, CSP « default-src 'none' ; sandbox », pièce jointe,
#       « < > & » échappés) : aucune donnée venue d'un client n'est jamais interprétée comme HTML.
# Ce serveur ne contient AUCUN secret du portail : il ne connaît que la clé PUBLIQUE qui signe les tickets.
# Journal chaîné (SHA-256), ancrage des têtes de journal des pare-feu, purge à 30 jours des données reçues.
#
#   bastion.py init --dossier D --nom <nom DNS ou IP> --portail-pub <cle-ed25519-publique.pem>
#   bastion.py technicien-ajouter --dossier D --id t-01        (mot de passe sur l'entrée standard)
#   bastion.py serveur --dossier D [--ecoute IP] [--port 8443] [--admin-ecoute 127.0.0.1] [--admin-port 9443]
#   bastion.py verifier-journal --dossier D [--fichier F]
#   bastion.py purger --dossier D
#   bastion.py emettre-test --dossier D --session s-... --sortie DOSSIER --expire --je-sais-que-cest-un-essai
# PHASE 2 (docs/ASSISTANCE-PAYANTE.md) : tickets payés (champs facultatifs du ticket signé), agent IA (agent_ia.py,
# --modele), conversation (POST /v1/message, demande « message »), prolongation payée (POST /v1/prolongation),
# intégrité : l'empreinte du manifeste déclarée par le pare-feu est comparée à <dossier>/manifestes/<version>.json
# (versions OFFICIELLES) ; une version modifiée n'a droit qu'au diagnostic, au retour à la version officielle et aux messages.
# Licence : GPL-3.0-or-later
import argparse, base64, collections, datetime, hashlib, hmac, http.server, ipaddress, json, os, re, secrets, socket, \
    ssl, struct, sys, threading, time
from urllib.parse import urlsplit
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.exceptions import InvalidSignature
try:
    import fcntl
except ImportError:   # essais hors Linux
    fcntl = None

# ---- même liste fermée que le pare-feu (agent/ianpf_assistance.py) : double contrôle
SERVICES_REDEMARRABLES = ("ianpf-pare-feu", "ianpf-agent", "ianpf-suricata", "ianpf-unbound", "ianpf-inventaire",
                          "ianpf-adresses", "ianpf-categories", "ianpf-ui", "ianpf-portail", "crowdsec", "rspamd",
                          "clamav-daemon", "postfix")
CATALOGUE = {
    "diagnostic": {"niveau": 1, "params": {}},
    "autotests": {"niveau": 2, "params": {}},
    "redemarrer_service": {"niveau": 2, "params": {"service": SERVICES_REDEMARRABLES}},
    "retour_version": {"niveau": 2, "params": {}},
    "reappliquer_configuration": {"niveau": 2, "params": {}},
    "message": {"niveau": 1, "params": {"texte": ("texte", 2000),
                                        "genre": ("info", "question", "action", "fin", "hors_perimetre", "escalade", "prolongation")}},
}
ACTIONS_VERSION_MODIFIEE = ("diagnostic", "retour_version", "message")
OPTIONNELS_TICKET = {"ticket_id", "minutes", "offre", "agent", "prolongation"}
RE_TICKET = re.compile(r"t[kn]-[a-z2-7]{16}")
RE_VERSION = re.compile(r"\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[a-z0-9]{1,16})?")


def params_ok(action, p):
    schema = CATALOGUE[action]["params"]

    def ok(k):
        regle = schema[k]
        if regle and regle[0] == "texte":
            return isinstance(p[k], str) and 0 < len(p[k]) <= regle[1]
        return isinstance(p[k], str) and p[k] in regle
    return isinstance(p, dict) and set(p) == set(schema) and all(ok(k) for k in schema)
STATUTS = ("fait", "lancee", "echec", "refusee", "attente_accord", "refusee_client", "annulee")
RE_SESSION = re.compile(r"s-[a-z2-7]{20}")
RE_DEMANDE = re.compile(r"d-[a-z2-7]{16}")
RE_SITE = re.compile(r"[a-z0-9_-]{4,40}")
RE_TECH = re.compile(r"t-[a-z0-9]{1,16}")
RE_HEX64 = re.compile(r"[0-9a-f]{64}")
TAILLES = {"/v1/inscription": 32 * 1024, "/v1/resultat": 512 * 1024, "/v1/fin": 4 * 1024, "/v1/message": 8 * 1024,
          "/v1/prolongation": 4 * 1024}
TAILLE_ADMIN = 16 * 1024
OCTETS_SESSION = 20 * 1024 * 1024
DUREE_MAX = 86400
ATTENTE = 25
RETENTION = 30 * 86400
FILE_MAX = 20
FILS_MAX = 128
PAR_IP = 8
INSCRIPTIONS_IP = (10, 60)
JETON_VIE = 8 * 3600
JETON_INACTIF = 1800
ECHECS = (5, 900)


# ------------------------------------------------------------------ outils
def canon(v):
    return json.dumps(v, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def ecrire(p, donnees, mode=0o600):
    tmp = p + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(donnees if isinstance(donnees, bytes) else donnees.encode("utf-8"))
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, p)


def profondeur_ok(v, maxi=8, n=0):
    if n > maxi:
        return False
    if isinstance(v, dict):
        return len(v) <= 2000 and all(isinstance(k, str) and len(k) <= 64 and profondeur_ok(x, maxi, n + 1) for k, x in v.items())
    if isinstance(v, list):
        return len(v) <= 5000 and all(profondeur_ok(x, maxi, n + 1) for x in v)
    return v is None or isinstance(v, (bool, int, float)) or (isinstance(v, str) and len(v) <= 4096)


def json_sur(v):
    """JSON que AUCUN navigateur ne peut interpréter comme du HTML."""
    return (json.dumps(v, ensure_ascii=True, indent=1).replace("<", "\\u003c").replace(">", "\\u003e")
            .replace("&", "\\u0026")).encode("ascii")


def totp(secret, pas):
    h = hmac.new(base64.b32decode(secret), struct.pack(">Q", pas), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"


def nouvel_id(prefixe, n, longueur):
    return prefixe + base64.b32encode(secrets.token_bytes(n)).decode().lower().rstrip("=")[:longueur]


# ------------------------------------------------------------------ journal chaîné
class Journal:
    ZERO = "0" * 64

    def __init__(self, chemin):
        self.chemin = chemin
        self.verrou = threading.Lock()
        self.prec, self.n = self.ZERO, 0
        try:
            for l in open(chemin, encoding="utf-8"):
                if l.strip():
                    e = json.loads(l)
                    self.prec, self.n = e["h"], e["n"]
        except (OSError, ValueError, KeyError):
            pass

    @staticmethod
    def hachage(prec, e):
        return hashlib.sha256((prec + canon({k: e[k] for k in ("n", "t", "quoi", "d")})).encode("utf-8")).hexdigest()

    def tete(self):
        """Dernière entrée relue SUR LE DISQUE : les outils locaux (init, technicien-ajouter, emettre-test)
        écrivent aussi ce journal pendant que le serveur tourne ; la chaîne ne doit jamais bifurquer."""
        try:
            with open(self.chemin, "rb") as f:
                f.seek(0, 2)
                f.seek(max(0, f.tell() - 65536))
                l = [x for x in f.read().decode("utf-8", "replace").splitlines() if x.strip()][-1]
            e = json.loads(l)
            return e["h"], e["n"]
        except (OSError, ValueError, KeyError, IndexError):
            return self.ZERO, 0

    def ecrire(self, quoi, **d):
        with self.verrou, open(self.chemin, "a", encoding="utf-8") as f:
            if fcntl:
                fcntl.flock(f, fcntl.LOCK_EX)   # verrou entre processus (serveur + outils locaux)
            self.prec, self.n = self.tete()
            e = {"n": self.n + 1, "t": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "quoi": quoi,
                 "d": {k: (v if isinstance(v, (int, float, bool)) else str(v)[:200]) for k, v in d.items()}}
            e["prec"] = self.prec
            e["h"] = self.hachage(self.prec, e)
            f.write(json.dumps(e, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())
            self.prec, self.n = e["h"], e["n"]
            return e["h"]

    @classmethod
    def verifier(cls, chemin):
        prec, n = cls.ZERO, 0
        try:
            f = open(chemin, encoding="utf-8")
        except OSError:
            return {"ok": True, "n": 0, "erreur": 0}
        with f:
            for i, l in enumerate(f, 1):
                if not l.strip():
                    continue
                try:
                    e = json.loads(l)
                    ok = e["prec"] == prec and e["n"] == n + 1 and cls.hachage(prec, e) == e["h"]
                except (ValueError, KeyError, TypeError):
                    ok = False
                if not ok:
                    return {"ok": False, "n": n, "erreur": i}
                prec, n = e["h"], n + 1
        return {"ok": True, "n": n, "erreur": 0}


# ------------------------------------------------------------------ état du bastion
class Bastion:
    def __init__(self, dossier, horloge_fichier=None):
        self.d = dossier
        self.horloge_fichier = horloge_fichier
        self.verrou = threading.RLock()
        self.cond = threading.Condition(self.verrou)
        self.journal = Journal(os.path.join(dossier, "journal.jsonl"))
        self.sessions = {}
        os.makedirs(os.path.join(dossier, "sessions"), mode=0o700, exist_ok=True)
        for n in os.listdir(os.path.join(dossier, "sessions")):
            if n.endswith(".json") and RE_SESSION.fullmatch(n[:-5]):
                try:
                    self.sessions[n[:-5]] = json.load(open(os.path.join(dossier, "sessions", n), encoding="utf-8"))
                except (OSError, ValueError):
                    pass
        self.portail = serialization.load_pem_public_key(open(os.path.join(dossier, "portail-pub.pem"), "rb").read())
        self.ac_cert = x509.load_pem_x509_certificate(open(os.path.join(dossier, "ac-clients.crt"), "rb").read())
        self.ac_cle = serialization.load_pem_private_key(open(os.path.join(dossier, "ac-clients.key"), "rb").read(), None)
        self.techs = self.lire_techs()
        self.jetons = {}
        self.echecs = collections.defaultdict(collections.deque)
        self.inscriptions = collections.defaultdict(collections.deque)
        self.par_ip = collections.Counter()
        self.bruit = {}
        self.sans_integrite = False     # ESSAIS (banc, phase 1) seulement : constat d'intégrité noté, non appliqué
        self.agent_fabrique = None      # agent_ia.demarrer (serveur --modele) ; None = pas d'agent IA
        self.agent_fournisseur = ""     # « claude », « mistral »… : doit être celui annoncé au client (audit IA-4)
        self.agents = {}

    def maintenant(self):
        t = time.time()
        if self.horloge_fichier:
            try:
                t += float(open(self.horloge_fichier).read(32).strip() or 0)
            except (OSError, ValueError):
                pass
        return t

    def lire_techs(self):
        try:
            return json.load(open(os.path.join(self.d, "techniciens.json"), encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def sauver(self, s):
        ecrire(os.path.join(self.d, "sessions", s["id"] + ".json"), json.dumps(s, ensure_ascii=False))

    def noter(self, quoi, **d):
        """Journal sans inondation : un même refus d'une même adresse au plus une fois par minute."""
        cle = (quoi, d.get("ip"))
        if quoi.startswith("refus") and time.monotonic() - self.bruit.get(cle, -99) < 60:
            return
        self.bruit[cle] = time.monotonic()
        if len(self.bruit) > 10000:
            self.bruit.clear()
        self.journal.ecrire(quoi, **d)

    # ---------- inscription
    def inscrire(self, corps, ip):
        if not isinstance(corps, dict) or not {"ticket", "sig", "csr"} <= set(corps) <= {"ticket", "sig", "csr", "integrite", "probleme", "diagnostic_joint",
                                                                                   "modele_ia", "fournisseur_ia"}:
            raise Erreur(400, "format")
        tk, sig, csr_pem = corps["ticket"], corps["sig"], corps["csr"]
        if not isinstance(tk, dict) or not isinstance(sig, str) or not isinstance(csr_pem, str) or len(csr_pem) > 4096:
            raise Erreur(400, "format")
        try:
            self.portail.verify(base64.b64decode(sig, validate=True), canon(tk).encode("utf-8"))
        except (InvalidSignature, ValueError):
            raise Erreur(403, "ticket_signature")
        base = {"v", "site", "session", "csr_sha256", "niveau", "fin", "emis"}
        if not base <= set(tk) <= base | OPTIONNELS_TICKET or tk["v"] != 1 or tk.get("prolongation"):
            raise Erreur(403, "ticket_format")
        paye = "ticket_id" in tk
        if paye and not (isinstance(tk.get("ticket_id"), str) and RE_TICKET.fullmatch(tk["ticket_id"]) and tk.get("agent") in ("ia", "humain")
                         and tk.get("offre") in ("abonne", "non_abonne") and isinstance(tk.get("minutes"), int)
                         and tk["fin"] - tk["emis"] == tk["minutes"] * 60):
            raise Erreur(403, "ticket_format")
        probleme = corps.get("probleme", "")
        if not isinstance(probleme, str) or len(probleme) > 4000:
            raise Erreur(400, "format")
        # audit IA-4 (RGPD) : l'agent IA ne traite le dossier QUE si le client a dit OUI (modele_ia is True) au
        # fournisseur qui lui a été annoncé, et si c'est bien celui de ce bastion. Sinon : technicien humain seulement.
        fournisseur = corps.get("fournisseur_ia", "")
        if not isinstance(fournisseur, str) or len(fournisseur) > 20:
            raise Erreur(400, "format")
        consent_ia = corps.get("modele_ia") is True and bool(fournisseur) and fournisseur == self.agent_fournisseur
        modifiee, integ = self.verifier_integrite(corps.get("integrite"))
        if not (isinstance(tk["session"], str) and RE_SESSION.fullmatch(tk["session"]) and isinstance(tk["site"], str)
                and RE_SITE.fullmatch(tk["site"]) and tk["niveau"] in (1, 2) and isinstance(tk["fin"], int)
                and isinstance(tk["emis"], int) and isinstance(tk["csr_sha256"], str) and RE_HEX64.fullmatch(tk["csr_sha256"])):
            raise Erreur(403, "ticket_format")
        t = self.maintenant()
        if abs(tk["emis"] - t) > 600 or not t < tk["fin"] <= t + DUREE_MAX + 300:
            raise Erreur(403, "ticket_date")
        try:
            csr = x509.load_pem_x509_csr(csr_pem.encode("ascii"))
        except ValueError:
            raise Erreur(400, "csr")
        if (hashlib.sha256(csr.public_bytes(serialization.Encoding.DER)).hexdigest() != tk["csr_sha256"]
                or not csr.is_signature_valid or not isinstance(csr.public_key(), ec.EllipticCurvePublicKey)
                or csr.public_key().curve.name != "secp256r1"):
            raise Erreur(403, "csr")
        with self.verrou:
            if tk["session"] in self.sessions:
                raise Erreur(409, "ticket_rejoue")
            serie = x509.random_serial_number()
            debut = datetime.datetime.fromtimestamp(t - 60, datetime.timezone.utc)
            ia = paye and tk.get("agent") == "ia"
            # session payée : le certificat couvre 2 h de prolongation au plus ; la fin RÉELLE est contrôlée des deux côtés
            fin = datetime.datetime.fromtimestamp(tk["fin"] + (7200 if ia else 0), datetime.timezone.utc)
            cert = (x509.CertificateBuilder()
                    .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, tk["session"])]))
                    .issuer_name(self.ac_cert.subject).public_key(csr.public_key()).serial_number(serie)
                    .not_valid_before(debut).not_valid_after(fin)
                    .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                    .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=True)
                    .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.ac_cle.public_key()), critical=False)
                    .add_extension(x509.SubjectKeyIdentifier.from_public_key(csr.public_key()), critical=False)
                    .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
                    .sign(self.ac_cle, hashes.SHA256()))
            s = {"id": tk["session"], "site": tk["site"], "niveau": tk["niveau"], "debut": t, "fin": tk["fin"],
                 "serie": format(serie, "x"), "etat": "active", "demandes": [], "resultats": [], "octets": 0,
                 "initial": False, "tetes": [], "ia": ia, "ticket_id": tk.get("ticket_id", ""), "offre": tk.get("offre", ""),
                 "minutes_payees": tk.get("minutes", 0), "modifiee": modifiee, "integrite": integ, "probleme": probleme,
                 "conversation": [], "diagnostic_joint": corps.get("diagnostic_joint") is True,
                 "modele_ia": ia and consent_ia, "fournisseur_ia": fournisseur if ia and consent_ia else "", "facturation": {"blocs": 1 if paye else 0, "non_facture_s": 0, "escalade": False}}
            self.sessions[s["id"]] = s
            self.sauver(s)
        self.journal.ecrire("inscription", session=s["id"], site=s["site"], niveau=s["niveau"], fin=s["fin"],
                            serie=s["serie"], ip=ip, ticket=s["ticket_id"], ia=ia, modele_ia=s["modele_ia"],
                            fournisseur_ia=s["fournisseur_ia"], version_modifiee=modifiee,
                            manifeste=integ.get("manifeste_sha256", ""))
        if ia and s["modele_ia"] and self.agent_fabrique:
            self.agents[s["id"]] = self.agent_fabrique(self, s["id"])
        return {"certificat": cert.public_bytes(serialization.Encoding.PEM).decode("ascii")}

    def verifier_integrite(self, integ):
        """Constat d'intégrité déclaré par le pare-feu (non fiable : il peut mentir s'il est trafiqué) comparé
        aux manifestes des versions OFFICIELLES. Renvoie (modifiee, constat nettoyé)."""
        if not isinstance(integ, dict):
            return not self.sans_integrite, {"raison": "absent"}
        v, h = str(integ.get("version", "")), str(integ.get("manifeste_sha256", ""))
        propre = {"version": v if RE_VERSION.fullmatch(v) else "?", "manifeste_sha256": h if RE_HEX64.fullmatch(h) else "",
                  "officielle": integ.get("officielle") is True,
                  "modifies": integ.get("modifies") if isinstance(integ.get("modifies"), int) else -1}
        try:
            officiel = json.load(open(os.path.join(self.d, "manifestes", propre["version"] + ".json"), encoding="utf-8"))
        except (OSError, ValueError):
            officiel = {}
        connu = bool(propre["manifeste_sha256"]) and officiel.get("manifeste_sha256") == propre["manifeste_sha256"]
        if self.sans_integrite:
            return False, {**propre, "essai_sans_integrite": True}
        return not (connu and propre["officielle"]), propre

    def conversation(self, s, de, genre, texte):
        with self.cond:
            s["conversation"] = (s["conversation"] + [{"t": self.maintenant(), "de": de, "genre": genre, "texte": texte[:4000]}])[-400:]
            self.sauver(s)
            self.cond.notify_all()

    def attendre_resultat(self, sid, ident, delai):
        """Pour l'agent IA : attend le résultat FINAL d'une demande (pas « attente_accord »)."""
        fin = time.monotonic() + delai
        with self.cond:
            while time.monotonic() < fin:
                s = self.sessions.get(sid)
                if not s or s["etat"] != "active":
                    return None
                r = [x for x in s["resultats"] if x["id"] == ident and x["statut"] != "attente_accord"]
                if r:
                    return r[-1]
                self.cond.wait(min(5, max(0.1, fin - time.monotonic())))
        return None

    def attendre_client(self, sid, depuis, delai):
        """Pour l'agent IA : prochain message du client après l'instant « depuis »."""
        fin = time.monotonic() + delai
        with self.cond:
            while time.monotonic() < fin:
                s = self.sessions.get(sid)
                if not s or s["etat"] != "active":
                    return None
                m = [x for x in s["conversation"] if x["de"] == "client" and x["t"] > depuis]
                if m:
                    return m[0]
                self.cond.wait(min(5, max(0.1, fin - time.monotonic())))
        return None

    def prolonger(self, s, corps):
        if not isinstance(corps, dict) or set(corps) != {"ticket", "sig"}:
            raise Erreur(400, "format")
        tk, sig = corps["ticket"], corps["sig"]
        try:
            self.portail.verify(base64.b64decode(str(sig), validate=True), canon(tk).encode("utf-8"))
        except (InvalidSignature, ValueError, TypeError):
            raise Erreur(403, "ticket_signature")
        if not (isinstance(tk, dict) and tk.get("prolongation") is True and tk.get("session") == s["id"]
                and tk.get("ticket_id") == s["ticket_id"] and isinstance(tk.get("fin"), int) and s["fin"] < tk["fin"] <= s["fin"] + 3600
                and tk["fin"] <= s["debut"] + s["minutes_payees"] * 60 + 7200 + 60):
            raise Erreur(403, "ticket_format")
        with self.cond:
            s["fin"] = tk["fin"]
            s["facturation"]["blocs"] += 1
            self.sauver(s)
        self.journal.ecrire("prolongation", session=s["id"], fin=tk["fin"])
        return {"ok": True}

    # ---------- session du certificat présenté
    def session_du_cert(self, cert, ip):
        if not cert:
            raise Erreur(401, "certificat_absent")
        cn = [v for rdn in cert.get("subject", ()) for k, v in rdn if k == "commonName"]
        try:
            serie = int(cert.get("serialNumber", "x"), 16)
        except ValueError:
            raise Erreur(401, "certificat")
        with self.verrou:
            s = self.sessions.get(cn[0]) if len(cn) == 1 else None
            if s is None or int(s["serie"], 16) != serie:
                raise Erreur(403, "session_inconnue")
            if s["etat"] != "active":
                raise Erreur(403, "session_terminee")
            if self.maintenant() >= s["fin"]:
                s.update(etat="expiree", fin_reelle=self.maintenant())
                self.sauver(s)
                self.journal.ecrire("expiration", session=s["id"])
                raise Erreur(403, "session_expiree")
            return s

    def demandes(self, s):
        fin = time.monotonic() + ATTENTE
        with self.cond:
            while True:
                if s["etat"] != "active":
                    raise Erreur(403, "session_terminee")
                prets = [x for x in s["demandes"] if x["statut"] == "en_file"]
                if prets or time.monotonic() >= fin:
                    break
                self.cond.wait(max(0.1, min(5, fin - time.monotonic())))
            for x in prets:
                x["statut"] = "remise"
            if prets:
                self.sauver(s)
        return {"demandes": [{k: x[k] for k in ("id", "action", "p", "technicien")} for x in prets[:10]]}

    def resultat(self, s, corps, taille):
        if not isinstance(corps, dict) or not set(corps) <= {"id", "statut", "raison", "donnees", "tete"} or "id" not in corps:
            raise Erreur(400, "format")
        ident, statut = corps["id"], corps.get("statut")
        raison, tete, donnees = corps.get("raison", ""), corps.get("tete", ""), corps.get("donnees", {})
        if (statut not in STATUTS or not isinstance(raison, str) or not re.fullmatch(r"[a-z_]{0,32}", raison)
                or not isinstance(tete, str) or not (tete == "" or RE_HEX64.fullmatch(tete)) or not profondeur_ok(donnees)):
            raise Erreur(400, "format")
        with self.cond:
            if s["octets"] + taille > OCTETS_SESSION:
                raise Erreur(413, "quota_session")
            if ident == "initial":
                if s["initial"]:
                    raise Erreur(409, "deja_recu")
                s["initial"] = True
            else:
                x = next((x for x in s["demandes"] if x["id"] == ident), None)   # demandes de CETTE session seulement
                if x is None or not isinstance(ident, str):
                    raise Erreur(404, "demande_inconnue")
                if x["statut"] not in ("remise", "attente_accord"):
                    raise Erreur(409, "deja_recu")
                x["statut"] = "attente_accord" if statut == "attente_accord" else "repondue"
            brut = canon(donnees)
            s["resultats"].append({"id": ident, "recu": self.maintenant(), "statut": statut, "raison": raison,
                                   "taille": len(brut), "sha256": hashlib.sha256(brut.encode()).hexdigest(),
                                   "donnees": donnees})
            s["octets"] += taille
            if tete:
                s["tetes"] = (s["tetes"] + [tete])[-20:]
            self.sauver(s)
            self.cond.notify_all()
        self.journal.ecrire("resultat", session=s["id"], id=ident, statut=statut, taille=len(brut),
                            sha256=hashlib.sha256(brut.encode()).hexdigest(), tete_client=tete)
        return {"ok": True}

    def finir(self, s, raison, par):
        with self.cond:
            if s["etat"] == "active":
                s.update(etat="terminee", fin_reelle=self.maintenant(), raison=raison[:32], par=par)
                self.sauver(s)
                self.cond.notify_all()
        h = self.journal.ecrire("fin", session=s["id"], raison=raison[:32], par=par, serie_revoquee=s["serie"],
                                facturation=canon(s.get("facturation", {})))
        return {"facturation": s.get("facturation", {}), "ticket_id": s.get("ticket_id", ""),"session": s["id"], "site": s["site"], "niveau": s["niveau"], "debut": s["debut"], "fin_prevue": s["fin"],
                "fin_reelle": s.get("fin_reelle"), "raison": s.get("raison"),
                "demandes": [{k: x[k] for k in ("id", "action", "technicien", "cree")} for x in s["demandes"]],
                "resultats_recus": len(s["resultats"]), "journal_tete": h}

    # ---------- techniciens
    def connexion(self, corps, ip):
        if not isinstance(corps, dict) or set(corps) != {"utilisateur", "mdp", "code"}:
            raise Erreur(400, "format")
        u, mdp, code = (str(corps[k])[:200] for k in ("utilisateur", "mdp", "code"))
        t = time.monotonic()
        with self.verrou:
            for cle in (u, "*"):
                q = self.echecs[cle]
                while q and q[0] < t - ECHECS[1]:
                    q.popleft()
                if len(q) >= (ECHECS[0] if cle != "*" else 4 * ECHECS[0]):
                    self.noter("refus_connexion_verrouillee", technicien=u if RE_TECH.fullmatch(u) else "?", ip=ip)
                    raise Erreur(429, "verrouille")
            tech = self.lire_techs().get(u)
            ok = False
            if tech and RE_TECH.fullmatch(u):
                sel, val = tech["mdp"].split("$")
                calc = hashlib.scrypt(mdp.encode(), salt=bytes.fromhex(sel), n=2 ** 15, r=8, p=1, maxmem=2 ** 26).hex()
                pas = int(time.time() // 30)
                bon = next((p for p in (pas, pas - 1, pas + 1) if p > tech.get("dernier_pas", -1)
                            and re.fullmatch(r"\d{6}", code) and hmac.compare_digest(totp(tech["totp"], p), code)), None)
                ok = hmac.compare_digest(calc, val) and bon is not None
            if not ok:
                self.echecs[u].append(t)
                self.echecs["*"].append(t)
                self.noter("refus_connexion", technicien=u if RE_TECH.fullmatch(u) else "?", ip=ip)
                raise Erreur(403, "refuse")
            techs = self.lire_techs()
            techs[u]["dernier_pas"] = bon
            ecrire(os.path.join(self.d, "techniciens.json"), json.dumps(techs))
            jeton = secrets.token_urlsafe(32)
            self.jetons[hashlib.sha256(jeton.encode()).hexdigest()] = {"tech": u, "cree": t, "vu": t}
        self.journal.ecrire("connexion_technicien", technicien=u, ip=ip)
        return {"jeton": jeton, "duree": JETON_VIE}

    def technicien(self, entete):
        if not entete.startswith("Bearer "):
            raise Erreur(401, "jeton")
        h = hashlib.sha256(entete[7:].strip().encode()).hexdigest()
        t = time.monotonic()
        with self.verrou:
            j = self.jetons.get(h)
            if not j or t - j["cree"] > JETON_VIE or t - j["vu"] > JETON_INACTIF:
                self.jetons.pop(h, None)
                raise Erreur(401, "jeton")
            j["vu"] = t
            return j["tech"], h

    def demander(self, tech, corps):
        if not isinstance(corps, dict) or set(corps) - {"session", "action", "p"} or not {"session", "action"} <= set(corps):
            raise Erreur(400, "format")
        sid, a, p = corps["session"], corps["action"], corps.get("p", {})
        if a not in CATALOGUE:
            self.journal.ecrire("refus_demande_hors_liste", technicien=tech, action=str(a)[:40])
            raise Erreur(400, "hors_liste")
        if not params_ok(a, p):
            raise Erreur(400, "parametre")
        with self.cond:
            s = self.sessions.get(sid) if isinstance(sid, str) else None
            if not s or s["etat"] != "active" or self.maintenant() >= s["fin"]:
                raise Erreur(404, "session")
            if CATALOGUE[a]["niveau"] > s["niveau"]:
                raise Erreur(403, "niveau")
            if s.get("modifiee") and a not in ACTIONS_VERSION_MODIFIEE:
                raise Erreur(403, "version_modifiee")
            if sum(1 for x in s["demandes"] if x["statut"] == "en_file") >= FILE_MAX:
                raise Erreur(429, "file_pleine")
            x = {"id": nouvel_id("d-", 10, 16), "action": a, "p": p, "technicien": tech, "cree": self.maintenant(),
                 "statut": "en_file"}
            s["demandes"].append(x)
            self.sauver(s)
            self.cond.notify_all()
        if a == "message":
            self.conversation(s, tech, p["genre"], p["texte"])
        self.journal.ecrire("demande", session=sid, id=x["id"], action=a, p=canon(p)[:200], technicien=tech)
        return {"id": x["id"]}

    def purger(self):
        """RGPD : données reçues des clients gardées 30 jours au plus après la fin de la session."""
        limite = self.maintenant() - RETENTION
        n = 0
        with self.verrou:
            for sid, s in list(self.sessions.items()):
                if max(s.get("fin_reelle") or 0, s["fin"]) < limite:
                    try:
                        os.remove(os.path.join(self.d, "sessions", sid + ".json"))
                    except OSError:
                        pass
                    del self.sessions[sid]
                    n += 1
        if n:
            self.journal.ecrire("purge", sessions=n)
        return n


class Erreur(Exception):
    def __init__(self, code, raison):
        super().__init__(raison)
        self.code, self.raison = code, raison


# ------------------------------------------------------------------ HTTP
class Base(http.server.BaseHTTPRequestHandler):
    server_version = "bastion"
    sys_version = ""
    timeout = 30                                   # lecture lente (goutte-à-goutte) : coupée

    def log_message(self, *a):
        pass

    def setup(self):
        super().setup()
        self.ip = self.client_address[0]
        try:
            self.request.settimeout(10)
            self.request.do_handshake()              # poignée de main TLS dans le fil, jamais dans l'accept
            self.request.settimeout(self.timeout)
            self.tls_ok = True
        except (ssl.SSLError, OSError) as e:
            self.tls_ok = False
            self.server.bastion.noter("refus_tls", ip=self.ip, raison=type(e).__name__ + ":" + str(getattr(e, "reason", ""))[:60])

    def handle(self):
        if self.tls_ok:
            try:
                super().handle()
            except (OSError, ssl.SSLError):
                pass

    def repondre(self, code, v):
        corps = json_sur(v)
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(corps)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; sandbox")
        self.send_header("Content-Disposition", 'attachment; filename="reponse.json"')
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(corps)

    def corps(self, maxi):
        if self.headers.get("Transfer-Encoding"):
            raise Erreur(411, "longueur_exigee")
        try:
            n = int(self.headers.get("Content-Length", ""))
        except ValueError:
            raise Erreur(411, "longueur_exigee")
        if n < 0 or n > maxi:
            raise Erreur(413, "trop_gros")             # refusé AVANT de lire le moindre octet du corps
        brut = self.rfile.read(n)
        if len(brut) != n:
            raise Erreur(400, "incomplet")
        try:
            v = json.loads(brut.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, RecursionError):
            raise Erreur(400, "json")
        return v, n

    def traiter(self, methode):
        b = self.server.bastion
        chemin = urlsplit(self.path).path               # chaîne de requête IGNORÉE
        try:
            self.route(b, methode, chemin)
        except Erreur as e:
            if e.code in (404, 405, 413, 411, 400) or e.code >= 403:
                b.noter("refus_" + e.raison, ip=self.ip, chemin=chemin[:80], methode=methode)
            self.repondre(e.code, {"erreur": e.raison})
        except Exception as e:
            b.noter("erreur_interne", ip=self.ip, type=type(e).__name__)
            self.repondre(500, {"erreur": "interne"})

    def do_GET(self):
        self.traiter("GET")

    def do_POST(self):
        self.traiter("POST")

    def do_PUT(self):
        self.traiter("PUT")

    def do_DELETE(self):
        self.traiter("DELETE")


class Clients(Base):
    def route(self, b, methode, chemin):
        if (methode, chemin) == ("POST", "/v1/inscription"):
            with b.verrou:
                q = b.inscriptions[self.ip]
                while q and q[0] < time.monotonic() - INSCRIPTIONS_IP[1]:
                    q.popleft()
                if len(q) >= INSCRIPTIONS_IP[0]:
                    raise Erreur(429, "trop_de_demandes")
                q.append(time.monotonic())
            v, _n = self.corps(TAILLES[chemin])
            return self.repondre(200, b.inscrire(v, self.ip))
        if (methode, chemin) not in (("GET", "/v1/demandes"), ("POST", "/v1/resultat"), ("POST", "/v1/fin"),
                                     ("POST", "/v1/message"), ("POST", "/v1/prolongation")):
            raise Erreur(404, "absent")
        s = b.session_du_cert(self.request.getpeercert(), self.ip)
        if chemin == "/v1/demandes":
            return self.repondre(200, b.demandes(s))
        v, n = self.corps(TAILLES[chemin])
        if chemin == "/v1/resultat":
            return self.repondre(200, b.resultat(s, v, n))
        if chemin == "/v1/prolongation":
            return self.repondre(200, b.prolonger(s, v))
        if chemin == "/v1/message":   # texte du client = donnée NON FIABLE (l'agent l'encadre ; le technicien la voit échappée)
            if not s.get("ia") or not isinstance(v, dict) or set(v) != {"texte", "genre"} or v["genre"] not in ("reponse", "humain") \
                    or not isinstance(v["texte"], str) or not 0 < len(v["texte"]) <= 2000:
                raise Erreur(400, "format")
            b.conversation(s, "client", v["genre"], v["texte"])
            b.journal.ecrire("message_client", session=s["id"], genre=v["genre"], taille=len(v["texte"]))
            return self.repondre(200, {"ok": True})
        if not isinstance(v, dict) or set(v) - {"raison", "tete"}:
            raise Erreur(400, "format")
        if isinstance(v.get("tete"), str) and RE_HEX64.fullmatch(v["tete"]):
            with b.verrou:
                s["tetes"] = (s["tetes"] + [v["tete"]])[-20:]
        return self.repondre(200, {"rapport": b.finir(s, re.sub(r"[^a-z_]", "", str(v.get("raison", "")))[:32] or "client", "client")})


class Techniciens(Base):
    def route(self, b, methode, chemin):
        if (methode, chemin) == ("POST", "/admin/connexion"):
            v, _n = self.corps(TAILLE_ADMIN)
            return self.repondre(200, b.connexion(v, self.ip))
        routes = {("GET", "/admin/sessions"), ("POST", "/admin/demande"), ("POST", "/admin/resultats"),
                  ("POST", "/admin/terminer"), ("POST", "/admin/deconnexion"), ("GET", "/admin/compteur-ia")}
        if (methode, chemin) not in routes:
            raise Erreur(404, "absent")
        tech, h = b.technicien(self.headers.get("Authorization", ""))
        if chemin == "/admin/compteur-ia":   # appels et coût ESTIMÉ par mois (aucun plafond de dépense)
            sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
            import agent_ia
            with b.verrou:
                return self.repondre(200, {"compteur": agent_ia.lire_compteur(b.d)})
        if chemin == "/admin/sessions":
            with b.verrou:
                return self.repondre(200, {"sessions": [{k: s.get(k) for k in ("id", "site", "niveau", "debut", "fin", "etat")}
                                                        for s in b.sessions.values()]})
        v, _n = self.corps(TAILLE_ADMIN)
        if chemin == "/admin/deconnexion":
            with b.verrou:
                b.jetons.pop(h, None)
            return self.repondre(200, {"ok": True})
        if chemin == "/admin/demande":
            return self.repondre(200, b.demander(tech, v))
        sid = v.get("session") if isinstance(v, dict) else None
        with b.verrou:
            s = b.sessions.get(sid) if isinstance(sid, str) else None
        if not s:
            raise Erreur(404, "session")
        if chemin == "/admin/resultats":
            b.journal.ecrire("lecture_resultats", session=s["id"], technicien=tech)
            with b.verrou:
                return self.repondre(200, {"session": s["id"], "demandes": s["demandes"], "resultats": s["resultats"]})
        return self.repondre(200, {"rapport": b.finir(s, "technicien", tech)})


class Serveur(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, adresse, gestion, ctx, bastion):
        self.ctx, self.bastion = ctx, bastion
        self.places = threading.BoundedSemaphore(FILS_MAX)
        fam = socket.AF_INET6 if ":" in adresse[0] else socket.AF_INET
        self.address_family = fam
        super().__init__(adresse, gestion)

    def get_request(self):
        s, a = self.socket.accept()
        return self.ctx.wrap_socket(s, server_side=True, do_handshake_on_connect=False), a

    def process_request(self, request, adresse):
        ip = adresse[0]
        with self.bastion.verrou:
            trop = self.bastion.par_ip[ip] >= PAR_IP
            if not trop:
                self.bastion.par_ip[ip] += 1
        if trop or not self.places.acquire(blocking=False):
            if not trop:
                with self.bastion.verrou:
                    self.bastion.par_ip[ip] -= 1
            self.bastion.noter("refus_trop_de_connexions", ip=ip)
            self.shutdown_request(request)
            return
        super().process_request(request, adresse)

    def process_request_thread(self, request, adresse):
        try:
            super().process_request_thread(request, adresse)
        finally:
            with self.bastion.verrou:
                self.bastion.par_ip[adresse[0]] -= 1
                if self.bastion.par_ip[adresse[0]] <= 0:
                    del self.bastion.par_ip[adresse[0]]
            self.places.release()


def contexte_serveur(d, clients):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(os.path.join(d, "serveur.crt"), os.path.join(d, "serveur.key"))
    if clients:
        ctx.verify_mode = ssl.CERT_OPTIONAL              # exigé par route ; un certificat présenté est TOUJOURS vérifié
        ctx.load_verify_locations(os.path.join(d, "ac-clients.crt"))   # SEULE autorité acceptée pour les clients
    return ctx


# ------------------------------------------------------------------ outils d'administration (locaux)
def _ac(nom, cle):
    sujet = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ElectroniSafe assistance"),
                       x509.NameAttribute(NameOID.COMMON_NAME, nom)])
    t = datetime.datetime.now(datetime.timezone.utc)
    return (x509.CertificateBuilder().subject_name(sujet).issuer_name(sujet).public_key(cle.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(t - datetime.timedelta(minutes=5))
            .not_valid_after(t + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(cle.public_key()), critical=False)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
            .sign(cle, hashes.SHA256()))


def _pem_cle(cle):
    return cle.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def cmd_init(a):
    d = a.dossier
    os.makedirs(d, mode=0o700, exist_ok=True)
    if os.path.exists(os.path.join(d, "ac-clients.key")):
        sys.exit("déjà initialisé")
    for nom in ("clients", "serveur"):
        cle = ec.generate_private_key(ec.SECP256R1())
        ecrire(os.path.join(d, f"ac-{nom}.key"), _pem_cle(cle))
        ecrire(os.path.join(d, f"ac-{nom}.crt"), _ac(f"AC assistance {nom}", cle).public_bytes(serialization.Encoding.PEM), 0o644)
    ac = x509.load_pem_x509_certificate(open(os.path.join(d, "ac-serveur.crt"), "rb").read())
    ac_cle = serialization.load_pem_private_key(open(os.path.join(d, "ac-serveur.key"), "rb").read(), None)
    cle = ec.generate_private_key(ec.SECP256R1())
    try:
        noms = [x509.IPAddress(ipaddress.ip_address(a.nom))]
    except ValueError:
        noms = [x509.DNSName(a.nom)]
    noms.append(x509.IPAddress(ipaddress.ip_address("127.0.0.1")))
    t = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, a.nom)]))
            .issuer_name(ac.subject).public_key(cle.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(t - datetime.timedelta(minutes=5)).not_valid_after(t + datetime.timedelta(days=397))
            .add_extension(x509.SubjectAlternativeName(noms), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ac_cle.public_key()), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(cle.public_key()), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(ac_cle, hashes.SHA256()))
    ecrire(os.path.join(d, "serveur.key"), _pem_cle(cle))
    ecrire(os.path.join(d, "serveur.crt"), cert.public_bytes(serialization.Encoding.PEM), 0o644)
    pub = serialization.load_pem_public_key(open(a.portail_pub, "rb").read())
    if not isinstance(pub, ed25519.Ed25519PublicKey):
        sys.exit("clé publique du portail : Ed25519 attendue")
    ecrire(os.path.join(d, "portail-pub.pem"), pub.public_bytes(serialization.Encoding.PEM,
                                                                 serialization.PublicFormat.SubjectPublicKeyInfo), 0o644)
    Journal(os.path.join(d, "journal.jsonl")).ecrire("init", nom=a.nom)
    print("AC serveur (à livrer aux pare-feu : /etc/ianpf/assistance/ac-serveur.crt) :", os.path.join(d, "ac-serveur.crt"))
    print("empreinte SHA-256 :", hashlib.sha256(ac.public_bytes(serialization.Encoding.DER)).hexdigest())
    print("PRODUCTION : déplacer ac-serveur.key HORS de ce serveur après l'émission du certificat serveur.")


def cmd_technicien(a):
    if not RE_TECH.fullmatch(a.id):
        sys.exit("identifiant : t-<lettres/chiffres>")
    mdp = os.environ.get("IANPF_TECH_MDP_NOUVEAU") or sys.stdin.readline().rstrip("\n")
    if len(mdp) < 14:
        sys.exit("mot de passe : 14 caractères au moins")
    p = os.path.join(a.dossier, "techniciens.json")
    try:
        t = json.load(open(p))
    except (OSError, ValueError):
        t = {}
    sel = secrets.token_bytes(16)
    secret = base64.b32encode(secrets.token_bytes(20)).decode()
    t[a.id] = {"mdp": sel.hex() + "$" + hashlib.scrypt(mdp.encode(), salt=sel, n=2 ** 15, r=8, p=1, maxmem=2 ** 26).hex(),
               "totp": secret, "dernier_pas": -1}
    ecrire(p, json.dumps(t))
    Journal(os.path.join(a.dossier, "journal.jsonl")).ecrire("technicien_ajoute", technicien=a.id)
    print(f"otpauth://totp/ElectroniSafe-assistance:{a.id}?secret={secret}&issuer=ElectroniSafe-assistance")
    print("SECRET=" + secret)


def cmd_serveur(a):
    b = Bastion(a.dossier, a.horloge_fichier)
    if a.essai_sans_integrite:
        if not a.horloge_fichier:
            sys.exit("--essai-sans-integrite : banc seulement (avec --horloge-fichier)")
        b.sans_integrite = True
        b.journal.ecrire("essai_sans_integrite")
    if a.modele:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))   # python3 -I n'ajoute pas le dossier du script
        import agent_ia
        if a.url_banc_mistral and not a.horloge_fichier:
            sys.exit("--url-banc-mistral : banc seulement (avec --horloge-fichier)")
        if a.modele == "mistral" and not a.url_banc_mistral and not agent_ia.lire_cle_mistral(a.dossier):
            print("agent IA Mistral : aucune clé enregistrée (bastion.py cle-mistral) ; les tickets IA iront à un humain",
                  file=sys.stderr, flush=True)
        b.agent_fabrique = agent_ia.fabrique(a.modele, a.scenario, a.url_banc_mistral)
        b.agent_fournisseur = a.fournisseur_annonce or a.modele
    b.journal.ecrire("demarrage", ecoute=f"{a.ecoute}:{a.port}", admin=f"{a.admin_ecoute}:{a.admin_port}")
    cl = Serveur((a.ecoute, a.port), Clients, contexte_serveur(a.dossier, True), b)
    ad = Serveur((a.admin_ecoute, a.admin_port), Techniciens, contexte_serveur(a.dossier, False), b)
    threading.Thread(target=ad.serve_forever, daemon=True).start()

    def purge():
        while True:
            try:
                b.purger()
            except Exception as e:
                print("purge :", type(e).__name__, file=sys.stderr, flush=True)
            time.sleep(3600)
    threading.Thread(target=purge, daemon=True).start()
    print(f"bastion : clients https://{a.ecoute}:{a.port}  techniciens https://{a.admin_ecoute}:{a.admin_port}", flush=True)
    cl.serve_forever()


def cmd_emettre_test(a):
    """PREUVES SEULEMENT : certificat client signé par l'AC, éventuellement déjà expiré (rejeu d'un vieux certificat)."""
    if not a.je_sais_que_cest_un_essai:
        sys.exit("outil de preuve : ajouter --je-sais-que-cest-un-essai")
    ac = x509.load_pem_x509_certificate(open(os.path.join(a.dossier, "ac-clients.crt"), "rb").read())
    ac_cle = serialization.load_pem_private_key(open(os.path.join(a.dossier, "ac-clients.key"), "rb").read(), None)
    cle = ec.generate_private_key(ec.SECP256R1())
    t = datetime.datetime.now(datetime.timezone.utc)
    debut, fin = (t - datetime.timedelta(hours=3), t - datetime.timedelta(hours=2)) if a.expire else (t, t + datetime.timedelta(hours=1))
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, a.session)]))
            .issuer_name(ac.subject).public_key(cle.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(debut).not_valid_after(fin)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=True)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ac_cle.public_key()), critical=False)
            .sign(ac_cle, hashes.SHA256()))
    os.makedirs(a.sortie, mode=0o700, exist_ok=True)
    ecrire(os.path.join(a.sortie, "cle.pem"), _pem_cle(cle))
    ecrire(os.path.join(a.sortie, "cert.pem"), cert.public_bytes(serialization.Encoding.PEM))
    Journal(os.path.join(a.dossier, "journal.jsonl")).ecrire("essai_certificat_emis", session=a.session, expire=a.expire)


def cmd_cle_mistral(a):
    """Clé API Mistral : collée par l'administrateur dans une saisie MASQUÉE (rien ne s'affiche), chiffrée sur disque,
    jamais réaffichée, jamais journalisée (seul le fait qu'elle a été changée est noté). Jamais en argument ni en
    variable d'environnement (elle resterait dans l'historique du terminal ou /proc)."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import agent_ia, getpass
    j = Journal(os.path.join(a.dossier, "journal.jsonl"))
    if a.retirer:
        fait = agent_ia.retirer_cle_mistral(a.dossier)
        j.ecrire("cle_mistral_retiree")
        print("clé Mistral retirée" if fait else "aucune clé Mistral enregistrée")
        return 0
    if sys.stdin.isatty():
        clair = getpass.getpass("Clé API Mistral (collez-la puis Entrée ; rien ne s'affiche) : ")
    else:   # entrée redirigée (gestionnaire de mots de passe, banc) : lue sans écho, jamais affichée
        clair = sys.stdin.readline(400)
    if not agent_ia.enregistrer_cle_mistral(a.dossier, clair):
        print("clé refusée : forme inattendue (rien n'a été enregistré)")
        return 1
    del clair
    j.ecrire("cle_mistral_enregistree")
    print("clé Mistral enregistrée, chiffrée (elle ne sera plus jamais affichée)")
    return 0


def principal():
    p = argparse.ArgumentParser(description="Bastion d'assistance ElectroniSafe (référence)")
    sp = p.add_subparsers(dest="cmd", required=True)
    x = sp.add_parser("init"); x.add_argument("--dossier", required=True); x.add_argument("--nom", required=True)
    x.add_argument("--portail-pub", required=True)
    x = sp.add_parser("technicien-ajouter"); x.add_argument("--dossier", required=True); x.add_argument("--id", required=True)
    x = sp.add_parser("serveur"); x.add_argument("--dossier", required=True)
    x.add_argument("--ecoute", default="0.0.0.0"); x.add_argument("--port", type=int, default=8443)
    x.add_argument("--admin-ecoute", default="127.0.0.1"); x.add_argument("--admin-port", type=int, default=9443)
    x.add_argument("--horloge-fichier", default=None, help="ESSAIS SEULEMENT : décalage d'horloge en secondes")
    x.add_argument("--essai-sans-integrite", action="store_true", help="BANC (phase 1) : versions non officielles acceptées")
    x.add_argument("--modele", default=None, choices=("claude", "mistral", "scripte"), help="agent IA des tickets payés")
    x.add_argument("--fournisseur-annonce", default="", choices=("", "claude", "mistral", "bastion"),
                   help="fournisseur annoncé aux clients (ASSISTANCE_IA_FOURNISSEUR) ; défaut = --modele (banc : scripte)")
    x.add_argument("--scenario", default=None, help="modèle « scripte » (banc) : fichier JSON du scénario")
    x.add_argument("--url-banc-mistral", default=None, help="BANC SEULEMENT : faux service Mistral local (http://127.0.0.1:…)")
    x = sp.add_parser("cle-mistral", help="saisie MASQUÉE de la clé API Mistral (chiffrée, jamais réaffichée)")
    x.add_argument("--dossier", required=True); x.add_argument("--retirer", action="store_true")
    x = sp.add_parser("compteur-ia", help="appels et coût estimé de l'agent IA, par mois")
    x.add_argument("--dossier", required=True)
    x = sp.add_parser("verifier-journal"); x.add_argument("--dossier", required=True); x.add_argument("--fichier", default=None)
    x = sp.add_parser("purger"); x.add_argument("--dossier", required=True); x.add_argument("--horloge-fichier", default=None)
    x = sp.add_parser("emettre-test"); x.add_argument("--dossier", required=True); x.add_argument("--session", required=True)
    x.add_argument("--sortie", required=True); x.add_argument("--expire", action="store_true")
    x.add_argument("--je-sais-que-cest-un-essai", action="store_true")
    a = p.parse_args()
    if a.cmd == "init":
        return cmd_init(a)
    if a.cmd == "technicien-ajouter":
        return cmd_technicien(a)
    if a.cmd == "serveur":
        return cmd_serveur(a)
    if a.cmd == "verifier-journal":
        v = Journal.verifier(a.fichier or os.path.join(a.dossier, "journal.jsonl"))
        print(json.dumps(v))
        return 0 if v["ok"] else 1
    if a.cmd == "purger":
        print(json.dumps({"purgees": Bastion(a.dossier, a.horloge_fichier).purger()}))
        return 0
    if a.cmd == "emettre-test":
        return cmd_emettre_test(a)
    if a.cmd == "cle-mistral":
        return cmd_cle_mistral(a)
    if a.cmd == "compteur-ia":
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import agent_ia
        print(json.dumps(agent_ia.lire_compteur(a.dossier), ensure_ascii=False, indent=1))
        return 0


if __name__ == "__main__":
    sys.exit(principal() or 0)
