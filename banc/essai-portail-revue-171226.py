#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE des correctifs « côté pare-feu » de la revue de sécurité du 17/12/2026
# (connecteur portail : H1, H2, M2, M5, M6, B6, B7, B8) et de la vérification des correctifs (N4, B4, B6, B7, B8 de
# verification-correctifs.md, section 2). Aucun réseau : faux portail HTTP sur 127.0.0.1 (port tiré au
# hasard), dossiers temporaires, aucun droit root, aucun systemctl (IANPF_PORTAIL_SANS_SYSTEMCTL).
#   python3 -I banc/essai-portail-revue-171226.py [dossier-agent]
#   (dossier-agent : par défaut agent/ du dépôt ; sert à rejouer l'essai sur l'ANCIEN code, qui doit échouer)
# Code de sortie 0 = tout passe.
# Licence : GPL-3.0-or-later
import base64, hashlib, io, json, os, shutil, sys, tarfile, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    import cryptography  # noqa: F401  (chiffrement des sauvegardes)
except ImportError:
    print("SAUTÉ (python3-cryptography absent) : essai non joué")
    sys.exit(77)
ICI = os.path.dirname(os.path.abspath(__file__))
AGENT = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(os.path.dirname(ICI), "agent")
TMP = tempfile.mkdtemp(prefix="ianpf-revue-171226-")
ETC = os.path.join(TMP, "etc")
VAR = os.path.join(TMP, "var")
REST = os.path.join(TMP, "restauration")   # N4 : dossier root de la sauvegarde ouverte (hors du dossier du portail)
DEPOT = os.path.dirname(ICI)
os.makedirs(os.path.join(VAR, "portail"))
os.makedirs(ETC)
os.environ.update(IANPF_CONF=os.path.join(ETC, "ianpf.conf"), IANPF_ETC=ETC, IANPF_VAR=VAR,
                  IANPF_JOURNAUX=os.path.join(TMP, "log"), IANPF_PORTAIL_CONF=os.path.join(ETC, "portail.json"),
                  IANPF_PORTAIL_DOSSIER=os.path.join(VAR, "portail"), IANPF_PORTAIL_SANS_SYSTEMCTL="1",
                  IANPF_PORTAIL_JOURNAL=os.path.join(VAR, "portail-envoyes.jsonl"),
                  IANPF_EVTS=os.path.join(VAR, "evenements.jsonl"), IANPF_ETAT=os.path.join(VAR, "etat.json"),
                  IANPF_VERROU=os.path.join(VAR, ".verrou"), IANPF_INVENTAIRE=os.path.join(VAR, "inventaire.json"),
                  IANPF_RESTAURATION_DOSSIER=REST)
CONF_INITIALE = ('# réglages de l\'essai\nMODE="banc"\nNETNS=rp-box\nADMIN_DEPUIS=pc\nLISTE_BLANCHE=\n'
                 'PORTAIL_URL=\nMAJ_URL=https://miroir.exemple.test\n')
sys.path.insert(0, AGENT)
import ianpf_commun as C          # noqa: E402
import ianpf_portail as P         # noqa: E402

OK = [0, 0]
try:   # console Windows : jamais d'erreur d'affichage
    sys.stdout.reconfigure(errors="replace")
except (AttributeError, ValueError):
    pass


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK    " if cond else "ECHEC ") + nom + ("" if cond else " — " + str(detail)[:400]), flush=True)


def essai(nom, f):
    """Une exception (fonction absente de l'ancien code, exception non rattrapée…) = échec, jamais un plantage."""
    try:
        f()
    except Exception as e:
        verifier(nom, False, "exception %s : %s" % (type(e).__name__, e))


# ------------------------------------------------------------------ faux portail (127.0.0.1)
MODE = {}
RECU = []
SAUVEGARDE = {"blob": b""}


class Faux(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def brut(self, octets):
        self.wfile.write(octets)
        self.wfile.flush()
        self.close_connection = True

    def json(self, code, v):
        b = json.dumps(v).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def lire(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def do_GET(self):
        RECU.append(("GET", self.path, None))
        if self.path == "/api/v1/sauvegarde":
            b = SAUVEGARDE["blob"]
            self.send_response(200)
            if MODE.get("repli"):   # B8 : le portail sert la sauvegarde de repli (la dernière est abîmée)
                self.send_header("X-Ianpf-Repli", "1")
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
            return
        self.json(404, {"ok": False, "erreur": "absent"})

    def do_PUT(self):
        b = self.lire()
        RECU.append(("PUT", self.path, len(b)))
        SAUVEGARDE["blob"] = b
        self.json(200, {"ok": True})

    def do_POST(self):
        brut = self.lire()
        try:
            corps = json.loads(brut.decode() or "{}")
        except ValueError:
            corps = {}
        RECU.append(("POST", self.path, corps))
        m = MODE.get(self.path, "")
        if m == "409":
            return self.json(409, {"ok": False, "erreur": "licence_deja_activee"})
        if m == "403":
            return self.json(403, {"ok": False, "erreur": "refuse"})
        if m == "coupe":      # corps découpé (chunked) coupé en route
            return self.brut(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n"
                             b"40\r\n{\"ok\": true, \"opt")
        if m == "illisible":  # ligne d'état illisible
            return self.brut(b"N'IMPORTE QUOI\r\n\r\n")
        if m == "profond":    # JSON imbriqué à l'extrême (moins de 1 Mo)
            b = b"[" * 200000 + b"]" * 200000
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            return self.wfile.write(b)
        if self.path == "/api/v1/liaison":
            return self.json(200, {"ok": True, "site": "site-essai-0001", "jeton": "J" * 43, "region": "ue",
                                   "options": {"maj_auto": False, "sauvegarde": True, "alertes": True}})
        return self.json(200, {"ok": True, "options": {"maj_auto": False, "sauvegarde": True, "alertes": True}})


SRV = ThreadingHTTPServer(("127.0.0.1", 0), Faux)
threading.Thread(target=SRV.serve_forever, daemon=True).start()
URL = "http://127.0.0.1:%d" % SRV.server_address[1]
P.URL_BANC = URL   # adresse en clair permise seulement en MODE=banc (exception du banc), ici le faux portail local
LICENCE = "ESSAI-BANC-2026-0001"


def remettre_a_zero(etc_fichiers=None):
    for d in (ETC, os.path.join(VAR, "portail"), REST):
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)
    for f in ("evenements.jsonl", "portail-envoyes.jsonl"):
        try:
            os.remove(os.path.join(VAR, f))
        except OSError:
            pass
    open(os.path.join(ETC, "ianpf.conf"), "w", encoding="utf-8", newline="\n").write(CONF_INITIALE)
    for rel, contenu in (etc_fichiers or {}).items():
        p = os.path.join(ETC, *rel.split("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "wb").write(contenu)
    MODE.clear()
    del RECU[:]


def relie(code=None, etat=None):
    """portail.json et état d'une box reliée au faux portail (sauvegarde proposée et acceptée)."""
    code = code or P.nouveau_code()
    sel = os.urandom(16)
    cle = P.deriver(code, sel)
    P.ecrire_json(P.CONF_PORTAIL, {"url": URL, "licence": LICENCE, "site": "site-essai-0001", "jeton": "J" * 43,
                                   "sel": base64.b64encode(sel).decode(), "cle_sauvegarde": base64.b64encode(cle).decode()})
    P.ecrire_json(P.ACCORDS, {"sauvegarde": {"date": "2026-12-17"}, "alertes": {"date": "2026-12-17"}})
    e = {"statut": "relie", "propositions": {"maj_auto": False, "sauvegarde": True, "alertes": True},
         "alertes_depuis": time.time() - 10}
    e.update(etat or {})
    P.ecrire_etat(e)
    return code, sel, cle


def archive(fichiers):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for rel, d in fichiers.items():
            ti = tarfile.TarInfo(rel)
            ti.size, ti.mode = len(d), 0o640
            t.addfile(ti, io.BytesIO(d))
    return buf.getvalue()


def deposer(cle, sel, fichiers, age_s=0):
    clair = archive(fichiers)
    SAUVEGARDE["blob"] = P.chiffrer(cle, sel, clair, time.time() - age_s)
    return clair


def empreinte_etc():
    h = hashlib.sha256()
    for racine, dossiers, fichiers in sorted(os.walk(ETC)):
        dossiers.sort()
        for f in sorted(fichiers):
            p = os.path.join(racine, f)
            h.update(os.path.relpath(p, ETC).encode() + b"\0" + open(p, "rb").read())
    return h.hexdigest()


def restaurer_complet(code, ancienne=False):
    """Restauration jusqu'au bout : nouveau code = 2 temps (ouvrir, puis appliquer) ; ancien code = 1 seul temps."""
    P.restaurer(code)
    if hasattr(P, "appliquer_restauration"):
        P.appliquer_restauration(ancienne)


def lire_conf_brut():
    return open(os.path.join(ETC, "ianpf.conf"), encoding="utf-8").read()


def resume_montre():
    """Résumé de la sauvegarde ouverte : dossier de la restauration (N4) ; ancien code : dans l'état du portail."""
    return P.lire_resume() if hasattr(P, "lire_resume") else P.lire_etat().get("restauration", {})


def texte_depot(*rel):
    return open(os.path.join(DEPOT, *rel), encoding="utf-8").read()


def langues(dossier):
    d = os.path.join(DEPOT, "ui", "langues", dossier)
    return {f[:-5]: json.load(open(os.path.join(d, f), encoding="utf-8"))
            for f in sorted(os.listdir(d)) if f.endswith(".json") and len(f) == 7}


def erreur_de(f, *a):
    try:
        f(*a)
        return "aucune erreur"
    except Exception as e:
        return getattr(e, "code", type(e).__name__)


try:
    # ---------------------------------------------------------------- H1 : identifiant d'installation à la liaison
    def h1():
        remettre_a_zero()
        P.relier(LICENCE, URL)
        corps = [c for m, p, c in RECU if p == "/api/v1/liaison"][-1]
        import ianpf_abonnement as A
        inst = A.installation()
        verifier("H1 liaison : le corps porte l'identifiant d'installation (même valeur que l'abonnement)",
                 bool(inst) and corps.get("installation") == inst, corps)
        ligne = open(P.JOURNAL_ENVOIS, encoding="utf-8").read().splitlines()[-1]
        verifier("H1 journal des envois : identifiant d'installation masqué (« *** »)",
                 inst not in ligne and '"installation": "***"' in ligne, ligne)
        remettre_a_zero()
        MODE["/api/v1/liaison"] = "409"
        try:
            P.relier(LICENCE, URL)
            code = "aucune erreur"
        except P.ErreurPortail as e:
            code = e.code
        verifier("H1 409 licence_deja_activee : erreur claire (code licence_deja_activee), rien d'enregistré",
                 code == "licence_deja_activee" and not os.path.exists(P.CONF_PORTAIL), code)
    essai("H1", h1)

    # ---------------------------------------------------------------- M2 : réponses du portail qui faisaient tout traverser
    def m2_rapport(mode, erreur):
        remettre_a_zero()
        relie()
        MODE["/api/v1/rapport"] = mode
        try:
            P.cycle(forcer=True)
            leve = ""
        except Exception as e:
            leve = type(e).__name__
        e = P.lire_etat()
        verifier("M2 rapport « %s » : aucune exception, état écrit, prochain essai temporisé (≥ 10 min)" % mode,
                 not leve and e.get("echecs") == 1 and e.get("prochain_rapport", 0) > time.time() + 600
                 and e.get("erreur") == erreur, "exception=%s état=%s" % (leve, {k: e.get(k) for k in ("echecs", "erreur", "prochain_rapport")}))
    essai("M2 coupe", lambda: m2_rapport("coupe", "injoignable"))
    essai("M2 profond", lambda: m2_rapport("profond", "illisible"))
    essai("M2 statut illisible", lambda: m2_rapport("illisible", "injoignable"))

    def m2_delier():
        remettre_a_zero()
        relie()
        C.ecrire_conf("PORTAIL_URL", URL)
        MODE["/api/v1/deliaison"] = "illisible"
        try:
            P.delier()
            leve = ""
        except Exception as e:
            leve = type(e).__name__
        verifier("M2 « Délier » face à un portail qui répond n'importe quoi : secrets locaux effacés quand même",
                 not leve and not os.path.exists(P.CONF_PORTAIL), "exception=%s portail.json=%s" % (leve, os.path.exists(P.CONF_PORTAIL)))
        verifier("B8 « Délier » : PORTAIL_URL remis à vide", C.lire_conf().get("PORTAIL_URL", "") == "",
                 C.lire_conf().get("PORTAIL_URL"))
    essai("M2 delier", m2_delier)

    def m2_alerte():
        remettre_a_zero()
        relie()
        P.ecrire_etat(dict(P.lire_etat(), prochain_rapport=time.time() + 3600))   # le rapport ne parle pas ici
        C.evenement("critique", "rancon", "machine-essai", "msg.preuve_portail", auteur="essai")
        for _ in range(3):
            try:
                P.cycle()
            except Exception:
                pass
        MODE["/api/v1/alerte"] = "403"
        remettre = [x for x in RECU if x[1] == "/api/v1/alerte"]
        del RECU[:]
        C.evenement("critique", "rancon", "machine-essai-2", "msg.preuve_portail", auteur="essai", n="2")
        for _ in range(3):
            try:
                P.cycle()
            except Exception:
                pass
        n = len([x for x in RECU if x[1] == "/api/v1/alerte"])
        verifier("M2 alerte refusée (403) : envoyée une fois, pas renvoyée à chaque cycle (3 cycles)",
                 len(remettre) == 1 and n == 1, "avant 403=%d, après 403=%d envois" % (len(remettre), n))
    essai("M2 alerte", m2_alerte)

    # ---------------------------------------------------------------- H2 / M5 : restauration en deux temps
    def h2():
        remettre_a_zero({"regles.json": b'{"avant": 1}', "services.json": b"{}"})
        code, sel, cle = relie()
        deposer(cle, sel, {"ianpf.conf": CONF_INITIALE.encode(), "regles.json": b'{"apres": 2}', "qos.json": b"{}"})
        avant = empreinte_etc()
        P.restaurer(code)
        verifier("H2 « Restaurer » : rien n'est appliqué avant la confirmation", empreinte_etc() == avant)
        r = resume_montre()
        verifier("H2 résumé montré : date authentifiée, ajoutés / changés / supprimés",
                 r.get("date", "")[:4] == time.strftime("%Y") and r.get("ajoutes") == ["qos.json"]
                 and r.get("changes") == ["regles.json"] and r.get("supprimes") == ["services.json"]
                 and r.get("ancienne") is False, r)
        P.appliquer_restauration(False)
        verifier("H2 après confirmation : sauvegarde appliquée",
                 open(os.path.join(ETC, "regles.json"), "rb").read() == b'{"apres": 2}'
                 and not os.path.exists(os.path.join(ETC, "services.json"))
                 and not os.path.exists(P.PROPOSITION) and "restauration" not in P.lire_etat())
    essai("H2 deux temps", h2)

    def m5():
        remettre_a_zero()
        code, sel, cle = relie()
        deposer(cle, sel, {"ianpf.conf": CONF_INITIALE.encode(), "regles.json": b"{}"}, age_s=40 * 86400)
        P.restaurer(code)
        r = resume_montre()
        verifier("M5 sauvegarde de 40 jours : signalée « ancienne », âge en jours montré",
                 r.get("ancienne") is True and r.get("jours") == 40, r)
        avant = empreinte_etc()
        try:
            P.appliquer_restauration(False)
            code_e = "appliquée"
        except P.ErreurPortail as e:
            code_e = e.code
        verifier("M5 sans la confirmation renforcée : refusée, rien changé",
                 code_e == "confirmation_renforcee" and empreinte_etc() == avant, code_e)
        P.appliquer_restauration(True)
        verifier("M5 avec la confirmation renforcée : appliquée", os.path.exists(os.path.join(ETC, "regles.json")))
        # même pare-feu : la sauvegarde servie n'est pas la dernière envoyée par lui
        remettre_a_zero()
        code, sel, cle = relie(etat={"sauvegarde_empreinte": "0123456789abcdef"})
        deposer(cle, sel, {"ianpf.conf": CONF_INITIALE.encode()})
        P.restaurer(code)
        verifier("M5 sauvegarde différente de la dernière envoyée par CE pare-feu : signalée",
                 resume_montre().get("autre_empreinte") is True)
        remettre_a_zero()
        code, sel, cle = relie()
        clair = deposer(cle, sel, {"ianpf.conf": CONF_INITIALE.encode()})
        P.ecrire_etat(dict(P.lire_etat(), sauvegarde_empreinte=hashlib.sha256(clair).hexdigest()[:16]))
        P.restaurer(code)
        verifier("M5 même empreinte que la dernière envoyée : aucun avertissement",
                 resume_montre().get("autre_empreinte") is False)
    essai("M5", m5)

    def h2_conf():
        # W-M3 (vérification de 732d921) : SEUIL_* et JOURNAL_MAX_MO sont désormais GARDÉS ; réglages ordinaires
        # essayés : SWITCH_MAX_PORTS, SWITCH_MAX_MAC_PORT (X-B10, vérification de 1c4adb8 : INVENTAIRE_JOURS et
        # IA_BUDGET_JOUR sont désormais GARDÉS)
        remettre_a_zero()
        code, sel, cle = relie()
        piege = ('MODE="production"\nNETNS=\nPORTAIL_URL=https://portail-pirate.exemple.test\nLD_PRELOAD=/etc/ianpf/x.so\n'
                 'ADMIN_DEPUIS="$(touch /tmp/pirate)"\nLISTE_BLANCHE=10.0.0.9\nIANPF_ETC=/tmp\n'
                 '# commentaire qui finit par \\\nUI_ECOUTE=0.0.0.0\nSWITCH_MAX_PORTS=50\n').encode()
        deposer(cle, sel, {"ianpf.conf": piege})
        restaurer_complet(code)
        c = lire_conf_brut()
        lu = C.lire_conf()
        verifier("H2 ianpf.conf restauré filtré : ni LD_PRELOAD, ni IANPF_*, ni « $( », ni ligne en « \\ »",
                 "LD_PRELOAD" not in c and "IANPF_ETC" not in c and "$(" not in c and "\\" not in c, c)
        # V-M3 (vérification de 937cc39) : LISTE_BLANCHE et UI_ECOUTE touchent la sécurité : valeur LOCALE gardée
        verifier("H2 les réglages ordinaires valables sont repris (sécurité : valeur locale, V-M3)",
                 lu.get("SWITCH_MAX_PORTS") == "50" and lu.get("LISTE_BLANCHE") == ""
                 and lu.get("UI_ECOUTE") is None, lu)
        verifier("M6 MODE, NETNS, PORTAIL_URL, MAJ_URL gardés de CETTE installation",
                 lu.get("MODE") == "banc" and lu.get("NETNS") == "rp-box" and lu.get("PORTAIL_URL") == ""
                 and lu.get("MAJ_URL") == "https://miroir.exemple.test", lu)
    essai("H2 filtre ianpf.conf", h2_conf)

    # ---------------------------------------------------------------- M6 : fichiers de confiance
    def m6():
        verifier("M6 exclu : clé des licences, toute cle-*.pem, tls-mail/, assistance/, maj-plancher",
                 all(P.exclu(x) for x in ("cle-licences-editeur.pem", "cle-autre.pem", "tls-mail/cle.pem",
                                          "assistance/ac-serveur.crt", "maj-plancher"))
                 and not P.exclu("regles.json"))
        remettre_a_zero({"cle-licences-editeur.pem": b"PUBLIQUE", "maj-plancher": b"2.0.0",
                         "tls-mail/cle.pem": b"PRIVEE", "assistance/ac-serveur.crt": b"AC",
                         "module-recent.json": b"{}", "regles.json": b"{}"})
        code, sel, cle = relie()
        deposer(cle, sel, {"ianpf.conf": CONF_INITIALE.encode(), "cle-licences-editeur.pem": b"ANCIENNE",
                           "maj-plancher": b"0.1.0", "assistance/ac-serveur.crt": b"PIRATE"})
        restaurer_complet(code)
        lire = lambda r: open(os.path.join(ETC, *r.split("/")), "rb").read() if os.path.exists(os.path.join(ETC, *r.split("/"))) else None
        verifier("M6 restauration : clé des licences, plancher, clé TLS du courrier et AC de l'assistance intacts",
                 lire("cle-licences-editeur.pem") == b"PUBLIQUE" and lire("maj-plancher") == b"2.0.0"
                 and lire("tls-mail/cle.pem") == b"PRIVEE" and lire("assistance/ac-serveur.crt") == b"AC",
                 {r: lire(r) for r in ("cle-licences-editeur.pem", "maj-plancher", "tls-mail/cle.pem", "assistance/ac-serveur.crt")})
        verifier("M6 suppression limitée à la liste fermée : regles.json supprimé, module-recent.json gardé",
                 lire("regles.json") is None and lire("module-recent.json") == b"{}")
    essai("M6", m6)

    # ---------------------------------------------------------------- B6 : restauration atomique
    def b6():
        # PF-H1 (revue restauration du 17/12) : contenus JSON valides (un JSON invalide est désormais ignoré)
        remettre_a_zero({"regles.json": b'{"a": 1}', "services.json": b'{"b": 1}', "qos.json": b'{"c": 1}'})
        code, sel, cle = relie()
        deposer(cle, sel, {"ianpf.conf": CONF_INITIALE.encode(), "regles.json": b'{"a": 2}', "services.json": b'{"b": 2}',
                           "qos.json": b'{"c": 2}'})
        avant = empreinte_etc()
        vrai = os.replace
        compte = [0]

        def replace_en_panne(a, b, **k):
            # GARDE-RESTAURATION (17/12) : sous Linux, P.ecrire_octets renomme RELATIVEMENT à un dossier ouvert
            # (src_dir_fd/dst_dir_fd, PF-H3) ; l'ancienne doublure n'acceptait que (a, b) : TypeError sous root.
            # Le nom relatif est résolu par le dossier ouvert, pour compter les mêmes renommages que sous Windows.
            cible = b
            if k.get("dst_dir_fd") is not None and os.path.isdir("/proc/self/fd"):
                cible = os.path.join(os.readlink(f"/proc/self/fd/{k['dst_dir_fd']}"), b)
            dossier = os.path.dirname(os.path.abspath(cible))
            if (dossier.startswith(os.path.abspath(ETC)) or dossier.startswith(os.path.realpath(ETC))) and not str(b).endswith(".tmp"):
                compte[0] += 1
                if compte[0] == 3:
                    raise OSError(28, "disque plein (simulé)")
            return vrai(a, b, **k)
        os.replace = replace_en_panne
        try:
            try:
                restaurer_complet(code)
                code_e = "aucune erreur"
            except Exception as e:
                code_e = getattr(e, "code", type(e).__name__)
        finally:
            os.replace = vrai
        verifier("B6 panne au 3e fichier : configuration d'avant remise à l'identique",
                 empreinte_etc() == avant, code_e)
        verifier("B6 panne : erreur claire « echec_retabli »", code_e == "echec_retabli", code_e)
        # fichier nommé comme un dossier existant : refusé avant d'écrire quoi que ce soit
        remettre_a_zero({"regles.json": b"A", "secrets/ia-cle": b"S"})
        code, sel, cle = relie()
        deposer(cle, sel, {"ianpf.conf": CONF_INITIALE.encode(), "regles.json": b"A2", "secrets": b"X"})
        avant = empreinte_etc()
        try:
            restaurer_complet(code)
            code_e = "aucune erreur"
        except Exception as e:
            code_e = getattr(e, "code", type(e).__name__)
        verifier("B6 fichier « secrets » face au dossier secrets/ : refusé, rien changé",
                 empreinte_etc() == avant and code_e != "aucune erreur", code_e)
        # résultat écrit pour l'interface même sur une erreur système
        remettre_a_zero()
        code, sel, cle = relie()
        P.ecrire_json(P.DEMANDE, {"action": "appliquer-restauration", "ancienne": False, "t": time.time()})
        P.ecrire_json(P.PROPOSITION, {"t": time.time(), "quand": int(time.time()), "empreinte": "x", "clair": "AAAA"})
        rc = P.principal(["ianpf_portail.py", "appliquer-restauration", "--demande"])
        op = P.lire_etat().get("operation", {})
        verifier("B6 interface : résultat écrit (« restauration_expiree » pour une sauvegarde ouverte altérée)",
                 rc == 1 and op.get("quoi") == "restaurer" and op.get("resultat") == "restauration_expiree", op)
    essai("B6", b6)

    # ---------------------------------------------------------------- B7 : code de récupération jamais détruit en douce
    def b7():
        import ianpf_action as A
        remettre_a_zero()
        relie()
        A.CONF_PORTAIL, A.ETAT_PORTAIL, A.CODE_A_MONTRER = P.CONF_PORTAIL, P.ETAT_P, P.CODE_A_MONTRER
        A.VERIFICATION, A.ACCORDS_PORTAIL = P.VERIFICATION, P.ACCORDS
        code = P.nouveau_code()
        open(P.CODE_A_MONTRER, "w").write(code)
        r = A.a_portail_etat({})
        verifier("B7 portail_etat sans demande explicite : code ni rendu ni effacé",
                 r.get("code") == "" and os.path.exists(P.CODE_A_MONTRER), r.get("code"))
        r = A.a_portail_etat({"montrer_code": True})
        verifier("B7 portail_etat avec montrer_code : code rendu une fois puis effacé",
                 r.get("code") == code and not os.path.exists(P.CODE_A_MONTRER), r.get("code"))
        appels = []
        A.unite_active = lambda u: False
        A.deposer_demande = lambda d, chemin=None: None
        A.lancer_unite = lambda unite, cmd, desc, netns=False, proprietes=(): appels.append((cmd, proprietes)) or True
        A.a_portail({"op": "restaurer", "code": "A" * 30})
        verifier("H2 unité de restauration durcie : ProtectSystem=strict, écriture dans /var/lib/ianpf seulement",
                 appels and "ProtectSystem=strict" in appels[-1][1] and "ReadWritePaths=/var/lib/ianpf" in appels[-1][1],
                 appels[-1:] if appels else "aucun lancement")
        A.a_portail({"op": "appliquer_restauration", "ancienne": False})
        verifier("H2 unité d'application durcie : ProtectSystem=strict, ReadWritePaths=/etc/ianpf /var/lib/ianpf",
                 len(appels) == 2 and "ReadWritePaths=/etc/ianpf /var/lib/ianpf" in appels[-1][1]
                 and "appliquer-restauration" in appels[-1][0], appels[-1:])
        verifier("H2 appliquer la restauration = action sensible (code à 6 chiffres)",
                 A.SENSIBLES["portail"]({"op": "appliquer_restauration"}) is True)
    essai("B7", b7)

    # ================================================================ vérification des correctifs (section 2)
    # ---------------------------------------------------------------- N4 : proposition hors de portée du portail
    def n4():
        dossier_portail = os.path.abspath(P.DOSSIER)
        dans = lambda f: os.path.abspath(f).startswith(dossier_portail + os.sep)
        verifier("N4 proposition, résumé et copie d'avant restauration HORS du dossier du service du portail",
                 not dans(P.PROPOSITION) and not dans(P.AVANT_RESTAURATION)
                 and not dans(getattr(P, "RESUME_RESTAURATION", P.ETAT_P)),
                 (P.PROPOSITION, P.AVANT_RESTAURATION, getattr(P, "RESUME_RESTAURATION", "absent")))
        remettre_a_zero({"regles.json": b"{}"})
        code, sel, cle = relie()
        deposer(cle, sel, {"ianpf.conf": CONF_INITIALE.encode(), "regles.json": b'{"x": 1}'})
        P.restaurer(code)
        verifier("N4 résumé de la sauvegarde ouverte absent de l'état écrit par le service du portail",
                 "restauration" not in P.lire_etat() and bool(resume_montre()), list(P.lire_etat()))
        # l'interface lit le résumé par le service d'actions, depuis le dossier de la restauration seulement
        import ianpf_action as A
        A.CONF_PORTAIL, A.ETAT_PORTAIL, A.CODE_A_MONTRER = P.CONF_PORTAIL, P.ETAT_P, P.CODE_A_MONTRER
        A.VERIFICATION, A.ACCORDS_PORTAIL = P.VERIFICATION, P.ACCORDS
        A.RESUME_RESTAURATION = getattr(P, "RESUME_RESTAURATION", "")
        A.PROPOSITION_RESTAURATION = P.PROPOSITION
        vrai = A.a_portail_etat({})["etat"].get("restauration", {})
        P.ecrire_etat(dict(P.lire_etat(), restauration={"date": "2020-01-01 00:00:00", "jours": 0, "ancienne": False,
                                                        "ajoutes": ["piege.json"], "changes": [], "supprimes": [],
                                                        "nombres": [1, 0, 0], "expire": time.time() + 3600}))
        lu = A.a_portail_etat({})["etat"].get("restauration", {})
        verifier("N4 un résumé planté dans l'état du portail est ignoré ; seul celui du dossier root est rendu",
                 "piege.json" not in json.dumps(lu) and lu.get("changes") == ["regles.json"] and lu == vrai, lu)
        P.abandonner_restauration()
        P.ecrire_etat(dict(P.lire_etat(), restauration={"date": "2020-01-01 00:00:00", "ajoutes": ["piege.json"],
                                                        "nombres": [1, 0, 0], "expire": time.time() + 3600}))
        lu = A.a_portail_etat({})["etat"].get("restauration", {})
        verifier("N4 sans sauvegarde ouverte, aucun bandeau « restauration prête » (même si l'état en contient un)",
                 not lu, lu)
        appels = []
        A.unite_active = lambda u: False
        A.deposer_demande = lambda d, chemin=None: None
        A.lancer_unite = lambda unite, cmd, desc, netns=False, proprietes=(): appels.append(proprietes) or True
        A.a_portail({"op": "restaurer", "code": "A" * 30})
        A.a_portail({"op": "appliquer_restauration", "ancienne": False})
        verifier("N4 unités de restauration (ouvrir, appliquer) : écriture dans /var/lib/ianpf-restauration",
                 len(appels) == 2 and all("ReadWritePaths=-/var/lib/ianpf-restauration" in a for a in appels), appels)
        ins = texte_depot("install.sh")
        bloc = ins.split("cat > $UNITS/ianpf-portail.service <<EOF", 1)[-1].split("\nEOF", 1)[0]
        verifier("N4 install.sh : service du portail avec InaccessiblePaths=-/var/lib/ianpf-restauration, jamais en écriture",
                 "InaccessiblePaths=-/var/lib/ianpf-restauration" in bloc
                 and not any(l.startswith("ReadWritePaths=") and "ianpf-restauration" in l for l in bloc.splitlines()))
        action = ins.split("cat > $UNITS/ianpf-action.service <<EOF", 1)[-1].split("\nEOF", 1)[0]
        verifier("N4 install.sh : dossier root 0700 posé ; service d'actions autorisé à le lire et le purger",
                 "install -d -m 700 -o root -g root /var/lib/ianpf-restauration" in ins
                 and "ReadWritePaths=-/var/lib/ianpf-restauration" in action)
        des = texte_depot("bin", "ianpf-desinstaller")
        verifier("N4 désinstallation : sauvegarde ouverte effacée, dossier retiré avec --tout",
                 "/var/lib/ianpf-restauration/restauration-proposee.json" in des
                 and "rm -rf /var/lib/ianpf-restauration" in des)
    essai("N4", n4)

    # ---------------------------------------------------------------- B4 : texte de la licence déjà activée
    def b4():
        po, ab = langues("portail"), langues("abonnement")
        mauvais = sorted(l for l in ab if po.get(l, {}).get("portail.res_licence_deja_activee")
                         != ab[l].get("abo.e_licence_deja_activee"))
        verifier("B4 portail.res_licence_deja_activee = abo.e_licence_deja_activee (libérer, puis saisir la nouvelle "
                 "clé) dans les %d langues" % len(ab), len(ab) == 24 and not mauvais, mauvais)
    essai("B4", b4)

    # ---------------------------------------------------------------- B6 : réglages de ianpf.conf dans le résumé
    def b6_conf():
        # V-M3 (vérification de 937cc39) : ADMIN_DEPUIS, LISTE_BLANCHE, UI_ECOUTE sont désormais GARDÉS (jamais
        # repris de l'archive, donc jamais « changés ») : le résumé est essayé sur des réglages ordinaires
        locale = CONF_INITIALE + "LANGUE=fr\nSWITCH_MAX_MAC_PORT=50\n"
        remettre_a_zero({"ianpf.conf": locale.encode()})
        code, sel, cle = relie()
        nouvelle = locale.replace("ADMIN_DEPUIS=pc", "ADMIN_DEPUIS=10.9.9.9").replace("LISTE_BLANCHE=\n", "")
        nouvelle = nouvelle.replace("LANGUE=fr", "LANGUE=de").replace("SWITCH_MAX_MAC_PORT=50\n", "")
        nouvelle += "UI_ECOUTE=0.0.0.0\nNOMS_JOURS=30\n"
        deposer(cle, sel, {"ianpf.conf": nouvelle.encode()})
        P.restaurer(code)
        r = resume_montre()
        verifier("B6 résumé : clés de ianpf.conf ajoutées / changées / retirées",
                 r.get("conf_ajoutees") == ["NOMS_JOURS"] and r.get("conf_changees") == ["LANGUE"]
                 and r.get("conf_retirees") == ["SWITCH_MAX_MAC_PORT"],
                 {k: r.get(k) for k in ("conf_ajoutees", "conf_changees", "conf_retirees")})
        verifier("B6 résumé : noms seulement, jamais les valeurs",
                 "10.9.9.9" not in json.dumps(r) and "0.0.0.0" not in json.dumps(r))
        g = texte_depot("ui", "gabarits", "portail.html")
        m = texte_depot("ui", "modules", "portail.py")
        verifier("B6 interface : les trois listes sont affichées (gabarit et module)",
                 all(k in g and k in m for k in ("conf_ajoutees", "conf_changees", "conf_retirees")))
        cles = ("portail.rest_conf_ajoutees", "portail.rest_conf_changees", "portail.rest_conf_retirees",
                "portail.rest_inconnues", "portail.rest_repli", "portail.res_sauvegarde_ancienne",
                "portail.res_sauvegarde_ancienne_repli")
        po = langues("portail")
        manque = sorted("%s:%s" % (l, k) for l in po for k in cles if not po[l].get(k))
        verifier("B6/B7/B8 nouveaux textes présents dans les 24 langues", len(po) == 24 and not manque, manque[:10])
        diff = sorted("%s:%s" % (l, k) for l in po if l != "fr" for k in cles if po[l].get(k) == po["fr"].get(k))
        verifier("B6/B7/B8 nouveaux textes traduits (différents du français)", not diff, diff[:10])
    essai("B6 conf", b6_conf)

    # ---------------------------------------------------------------- B7 : ianpf.conf réécrit, liste blanche
    def b7_conf():
        import re as _re
        remettre_a_zero()
        code, sel, cle = relie()
        piege = (CONF_INITIALE + 'NOMS_JOURS=30 #$(id) `id`\nTZDIR=/tmp/pirate\nCLE_INCONNUE=oui\n'
                 'LANGUE="de"   # commentaire\n  SWITCH_MAX_PORTS=50\n')
        deposer(cle, sel, {"ianpf.conf": piege.encode()})
        P.restaurer(code)
        r = resume_montre()
        P.appliquer_restauration(False)
        c = lire_conf_brut()
        # V-B7 (vérification de 937cc39) : les réglages GARDÉS sont la ligne d'origine de CE pare-feu (jamais de
        # l'archive) ; tous les autres sont réécrits en ligne normalisée
        locales = [l for l in CONF_INITIALE.split("\n") if l and not l.startswith("#")]
        lignes = [l for l in c.split("\n") if l and not l.startswith("#") and l not in locales]
        verifier("B7 chaque réglage réécrit en ligne normalisée K=\"v\" (ligne d'origine jamais recopiée ; réglages "
                 "gardés = ligne de ce pare-feu, V-B7)",
                 bool(lignes) and all(_re.fullmatch(r'[A-Z_][A-Z0-9_]*="[A-Za-z0-9@._:/+ =-]*"', l) for l in lignes)
                 and "$(" not in c and "`" not in c and 'NOMS_JOURS="30"' in c and 'LANGUE="de"' in c
                 and 'SWITCH_MAX_PORTS="50"' in c and all(l in c.split("\n") for l in locales), c)
        verifier("B7 liste blanche : clé inconnue (TZDIR, CLE_INCONNUE) ignorée et signalée dans le résumé",
                 "TZDIR" not in c and "CLE_INCONNUE" not in c and r.get("inconnues") == ["CLE_INCONNUE", "TZDIR"],
                 r.get("inconnues"))
        conf_sh = texte_depot("bin", "ianpf-conf.sh").split('local cles="', 1)[1].split('"', 1)[0]
        modele = [l.split("=", 1)[0] for l in texte_depot("etc", "ianpf.conf").splitlines()
                  if _re.match(r"[A-Z][A-Z0-9_]*=", l)]
        connues = getattr(P, "CONF_CONNUES", frozenset())
        import ianpf_action as A
        sauv = ("SAUVEGARDE_" + texte_depot("bin", "ianpf-sauvegardes").split('case " SAUVEGARDE_', 1)[1]
                .split('"', 1)[0]).split()
        interface = list(A.REGLAGES) + list(A.REGLAGES_AUTODEFENSE) + sauv
        manque = sorted(set(k for k in conf_sh.replace("\\", " ").split() + modele + interface if k not in connues))
        verifier("B7 liste blanche : toutes les clés de ianpf-conf.sh, ianpf-sauvegardes, etc/ianpf.conf et de "
                 "l'interface (Réglages, autodéfense)",
                 bool(connues) and not manque, manque)
    essai("B7 conf", b7_conf)

    # ---------------------------------------------------------------- B8 : sauvegarde de repli servie par le portail
    def b8():
        remettre_a_zero()
        code, sel, cle = relie(etat={"derniere_sauvegarde": int(time.time())})
        clair = deposer(cle, sel, {"ianpf.conf": CONF_INITIALE.encode()}, age_s=2 * 86400)
        # V-B4 (vérification de 937cc39) : le repli n'est servi que s'il est l'avant-dernière sauvegarde de CE pare-feu
        # (référence date + empreinte dans l'état) ; sans référence, il est refusé (essai-verification-937cc39.py)
        quand = int(time.time()) - 2 * 86400
        SAUVEGARDE["blob"] = P.chiffrer(cle, sel, clair, quand)
        P.ecrire_etat(dict(P.lire_etat(), sauvegarde_precedente={"quand": quand,
                                                                 "empreinte": hashlib.sha256(clair).hexdigest()[:16]}))
        verifier("B8 sans l'en-tête de repli : sauvegarde plus ancienne toujours refusée (« sauvegarde_ancienne »)",
                 erreur_de(P.restaurer, code) == "sauvegarde_ancienne")
        MODE["repli"] = True
        e = erreur_de(P.restaurer, code)
        r = resume_montre()
        verifier("B8 en-tête X-Ianpf-Repli: 1 : la sauvegarde de repli est ouverte, résumé marqué « repli »",
                 e == "aucune erreur" and r.get("repli") is True, (e, r.get("repli")))
        # PF-M2 (revue restauration du 17/12) : un repli exige la confirmation renforcée
        verifier("B8/PF-M2 repli appliqué sans la confirmation renforcée : refusé",
                 erreur_de(P.appliquer_restauration, False) == "confirmation_renforcee")
        erreur_de(P.appliquer_restauration, True)
        verifier("B8 après application : date de la dernière sauvegarde restaurée notée (dossier de la restauration)",
                 isinstance(getattr(P, "derniere_restauree", lambda: None)(), int))
        e = erreur_de(P.restaurer, code)
        verifier("B8 repli PAS plus récent que la dernière restaurée ici : refus avec un code clair",
                 e == "sauvegarde_ancienne_repli", e)
        m = texte_depot("ui", "modules", "portail.py")
        g = texte_depot("ui", "gabarits", "portail.html")
        verifier("B8 interface : refus et repli expliqués (RESULTATS_CLAIRS, bandeau)",
                 '"sauvegarde_ancienne_repli"' in m and '"sauvegarde_ancienne"' in m and "portail.rest_repli" in g)
        verifier("B8 agent : en-tête de réponse X-Ianpf-Repli lu",
                 "x-ianpf-repli" in texte_depot("agent", "ianpf_portail.py").lower())
    essai("B8", b8)
finally:
    SRV.shutdown()
    shutil.rmtree(TMP, ignore_errors=True)
print("Bilan : %d réussis, %d échoués." % tuple(OK))
sys.exit(1 if OK[1] else 0)
