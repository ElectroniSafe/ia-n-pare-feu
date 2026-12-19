#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE des correctifs de la VÉRIFICATION INDÉPENDANTE de 937cc39 (17/12/2026,
# revue-securite-171226/verification-937cc39.md), appliqués sur c4f5f44 :
#   V-H1  verrou global et journal des envois : jamais ouverts en suivant un lien ; journal dans le dossier du service ;
#         opérations root : masques et durée bornée
#   V-M1  service du portail : LISTE D'AUTORISATION (tout /var/lib/ianpf en lecture seule sauf portail/), ses
#         évènements dans SON fichier, versés au journal par l'agent après contrôle
#   V-M2  switchs.conf restauré : adresse privée, options fermées, secret désigné seulement sous une forme sûre
#   V-M3  réglages de sécurité et d'envoi vers l'extérieur : valeur LOCALE gardée, jamais celle de l'archive
#   V-B1 à V-B9 (V-B10 : voir AB-M1 dans essai-restauration-suite-171226.py)
# Aucun réseau extérieur : faux portail HTTP sur 127.0.0.1 (port tiré au hasard), dossiers temporaires, aucun
# systemctl (IANPF_PORTAIL_SANS_SYSTEMCTL). Tourne aussi sous root Linux (liens : O_NOFOLLOW ; les faux acceptent
# dir_fd et les autres arguments nommés).
#   python3 -I banc/essai-verification-937cc39.py [racine]
#   (racine : par défaut le dépôt ; sert à rejouer l'essai sur l'ANCIEN code (git archive c4f5f44), qui doit échouer)
# Code de sortie 0 = tout passe.
# Licence : GPL-3.0-or-later
import base64, hashlib, inspect, io, json, os, re, shutil, subprocess, sys, tarfile, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    import cryptography  # noqa: F401  (chiffrement des sauvegardes)
except ImportError:
    print("SAUTÉ (python3-cryptography absent) : essai non joué")
    sys.exit(77)
ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.dirname(ICI)
AGENT = os.path.join(RACINE, "agent")
TMP = tempfile.mkdtemp(prefix="ianpf-verification-937cc39-")
ETC = os.path.join(TMP, "etc")
VAR = os.path.join(TMP, "var")
REST = os.path.join(TMP, "restauration")
TEMOINS = os.path.join(TMP, "temoins")
for d in (os.path.join(VAR, "portail"), ETC, REST, TEMOINS):
    os.makedirs(d)
# IANPF_PORTAIL_JOURNAL n'est PAS posé : l'emplacement par défaut du journal des envois est contrôlé (V-H1)
os.environ.pop("IANPF_PORTAIL_JOURNAL", None)
os.environ.pop("IANPF_EVTS_SERVICE", None)
os.environ.update(IANPF_CONF=os.path.join(ETC, "ianpf.conf"), IANPF_ETC=ETC, IANPF_VAR=VAR,
                  IANPF_JOURNAUX=os.path.join(TMP, "log"), IANPF_PORTAIL_CONF=os.path.join(ETC, "portail.json"),
                  IANPF_PORTAIL_DOSSIER=os.path.join(VAR, "portail"), IANPF_PORTAIL_SANS_SYSTEMCTL="1",
                  IANPF_EVTS=os.path.join(VAR, "evenements.jsonl"), IANPF_ETAT=os.path.join(VAR, "etat.json"),
                  IANPF_VERROU=os.path.join(VAR, ".verrou"), IANPF_INVENTAIRE=os.path.join(VAR, "inventaire.json"),
                  IANPF_RESTAURATION_DOSSIER=REST, IANPF_ASSISTANCE_DOSSIER=os.path.join(VAR, "assistance"),
                  IANPF_ASSISTANCE_SANS_UNITES="1",
                  IANPF_EVTS_PORTAIL_IMPORT=os.path.join(VAR, "portail", "evenements-service.jsonl"))
CONF_INITIALE = ('# réglages de l\'essai\nMODE="banc"\nNETNS=rp-box\nADMIN_DEPUIS=pc\nLISTE_BLANCHE=\n'
                 'PORTAIL_URL=\nMAJ_URL=https://miroir.exemple.test\nMAJ_DEPOT=editeur/ianpf\n')
open(os.path.join(ETC, "ianpf.conf"), "w", encoding="utf-8", newline="\n").write(CONF_INITIALE)
sys.path.insert(0, AGENT)
sys.path.insert(0, os.path.join(RACINE, "ui"))
import ianpf_commun as C          # noqa: E402
import ianpf_portail as P         # noqa: E402
try:   # la page Portail importe fastapi (Request seulement) : témoin s'il n'est pas installé (serveur d'essais)
    import fastapi  # noqa: F401
except ImportError:
    import types
    sys.modules["fastapi"] = types.SimpleNamespace(Request=object)

OK = [0, 0]
try:   # console Windows : jamais d'erreur d'affichage
    sys.stdout.reconfigure(errors="replace")
except (AttributeError, ValueError):
    pass


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK    " if cond else "ECHEC ") + nom + ("" if cond else " — " + str(detail)[:400]), flush=True)


def essai(nom, f):
    try:
        f()
    except Exception as e:
        verifier(nom, False, "exception %s : %s" % (type(e).__name__, e))


def texte(*rel):
    return open(os.path.join(RACINE, *rel), encoding="utf-8").read()


def liens_possibles():
    try:
        os.symlink(os.path.join(TEMOINS, "x"), os.path.join(TMP, "essai-lien"))
        os.remove(os.path.join(TMP, "essai-lien"))
        return True
    except (OSError, NotImplementedError, AttributeError):
        return False


LIENS = liens_possibles()
BASH = shutil.which("bash")

# ------------------------------------------------------------------ faux portail (127.0.0.1)
MODE = {}
SAUVEGARDE = {"blob": b""}


class Faux(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def json(self, code, v):
        b = json.dumps(v).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if self.path == "/api/v1/sauvegarde":
            b = SAUVEGARDE["blob"]
            self.send_response(200)
            if MODE.get("repli"):
                self.send_header("X-Ianpf-Repli", "1")
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
            return
        self.json(404, {"ok": False})

    def do_PUT(self):
        n = int(self.headers.get("Content-Length") or 0)
        SAUVEGARDE["blob"] = self.rfile.read(n)
        self.json(200, {"ok": True})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        return self.json(200, {"ok": True, "options": {"maj_auto": False, "sauvegarde": True, "alertes": True}})


SRV = ThreadingHTTPServer(("127.0.0.1", 0), Faux)
threading.Thread(target=SRV.serve_forever, daemon=True).start()
URL = "http://127.0.0.1:%d" % SRV.server_address[1]
P.URL_BANC = URL
LICENCE = "ESSAI-BANC-2026-0001"


def remettre_a_zero(etc_fichiers=None, conf=CONF_INITIALE):
    for d in (ETC, os.path.join(VAR, "portail"), REST, TEMOINS):
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)
    open(os.path.join(ETC, "ianpf.conf"), "w", encoding="utf-8", newline="\n").write(conf)
    for rel, contenu in (etc_fichiers or {}).items():
        p = os.path.join(ETC, *rel.split("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "wb").write(contenu)
    MODE.clear()


def relie(etat=None):
    code = P.nouveau_code()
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


def archive(fichiers, mode=0o640):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.PAX_FORMAT) as t:
        for rel, d in fichiers.items():
            ti = tarfile.TarInfo(rel)
            ti.size, ti.mode = len(d), mode
            t.addfile(ti, io.BytesIO(d))
    return buf.getvalue()


def deposer(cle, sel, fichiers, age_s=0):
    clair = archive(fichiers)
    SAUVEGARDE["blob"] = P.chiffrer(cle, sel, clair, time.time() - age_s)
    return clair


def lire(rel):
    p = os.path.join(ETC, *rel.split("/"))
    return open(p, "rb").read() if os.path.exists(p) else None


def resume_montre():
    return P.lire_resume() if hasattr(P, "lire_resume") else {}


def erreur_de(f, *a, **k):
    try:
        f(*a, **k)
        return "aucune erreur"
    except Exception as e:
        return getattr(e, "code", type(e).__name__)


def jouer_adaptateur(nouveau=False, evts=None):
    """bin/ianpf-adapter de la racine essayée, joué dans des dossiers temporaires (aucun systemctl, aucun AppArmor)."""
    v = os.path.join(TMP, "version")
    sd = os.path.join(TMP, "sd")
    if nouveau or not os.path.isdir(v):
        shutil.rmtree(v, ignore_errors=True)
        shutil.rmtree(sd, ignore_errors=True)
        os.makedirs(os.path.join(v, "bin"))
        os.makedirs(os.path.join(v, "etc-modeles"))
        shutil.copy(os.path.join(RACINE, "bin", "ianpf-adapter"), os.path.join(v, "bin", "ianpf-adapter"))
        shutil.copytree(AGENT, os.path.join(v, "agent"), ignore=shutil.ignore_patterns("*.bak*", "__pycache__"))
        open(os.path.join(v, "etc-modeles", "apparmor-unbound-ianpf"), "w", newline="\n").write(
            "  /var/lib/ianpf/rpz-menaces-[0-9][0-9].zone r,\n")
        open(os.path.join(v, "bin", "ianpf-rpz-decouper"), "w", newline="\n").write(
            "for i in range(16): print('m%02d.ianpf' % i)\n")
    py = os.path.join(TMP, "py")
    os.makedirs(py, exist_ok=True)
    open(os.path.join(py, "python3"), "w", newline="\n").write('#!/bin/bash\nexec "%s" "$@"\n'
                                                               % sys.executable.replace("\\", "/"))
    ch = os.path.join(TMP, "changes")
    if os.path.exists(ch):
        os.remove(ch)
    os.makedirs(os.path.join(TMP, "varlib"), exist_ok=True)
    env = dict(os.environ, IANPF_SYSTEMD_DIR=sd, IANPF_TMPFILES_DIR=os.path.join(TMP, "tmpfiles"),
               IANPF_ADAPTER_SANS_SYSTEMCTL="1", IANPF_AA_PROFIL=os.path.join(TMP, "absent"),
               IANPF_CLE_LICENCES=os.path.join(TMP, "cle.pem"), IANPF_RESTAURATION_DOSSIER=os.path.join(TMP, "rest-maj"),
               IANPF_ADAPTER_CHANGES=ch, IANPF_VARLIB=os.path.join(TMP, "varlib"),
               IANPF_ADAPTER_MANIFESTES=os.path.join(TMP, "manifestes-adaptateur"),
               IANPF_EVTS=evts or os.path.join(TMP, "evts-adaptateur-ignore.jsonl"))
    script = 'export PATH="$(cd "$1" && pwd):$PATH"; chmod +x "$1/python3" 2>/dev/null; bash "$2" essai'
    r = subprocess.run([BASH, "-c", script, "x", py.replace("\\", "/"),
                        os.path.join(v, "bin", "ianpf-adapter").replace("\\", "/")],
                       env=env, capture_output=True, text=True, timeout=120)
    return r, sd, ch


def bloc_unite(src, nom):
    m = re.search(r"cat > \$UNITS/%s <<EOF\n(.*?)\nEOF" % re.escape(nom), src, re.S)
    return m.group(1) if m else ""


try:
    # ================================================================ V-H1 : liens jamais suivis par root
    def h1_verrou():
        if not LIENS:
            print("SAUTÉ V-H1 verrou (liens symboliques impossibles ici)", flush=True)
            return
        victime = os.path.join(TEMOINS, "cree-par-root")
        if os.path.lexists(C.VERROU):
            os.remove(C.VERROU)
        os.symlink(victime, C.VERROU)
        try:
            with C.Verrou():
                pass
        except OSError:
            pass
        verifier("V-H1 verrou global /var/lib/ianpf/.verrou remplacé par un lien : le lien n'est PAS suivi "
                 "(aucun fichier créé à sa cible)", not os.path.exists(victime), os.path.exists(victime))
    essai("V-H1 verrou", h1_verrou)

    def h1_journal():
        verifier("V-H1 journal des envois dans le dossier du service (portail/envoyes.jsonl), plus dans /var/lib/ianpf",
                 os.path.dirname(os.path.abspath(P.JOURNAL_ENVOIS)) == os.path.abspath(P.DOSSIER)
                 and os.path.basename(P.JOURNAL_ENVOIS) == "envoyes.jsonl", P.JOURNAL_ENVOIS)
        if not LIENS:
            print("SAUTÉ V-H1 journal (liens symboliques impossibles ici)", flush=True)
            return
        secret = os.path.join(TEMOINS, "secret-root")
        open(secret, "w", encoding="utf-8").write('{"jeton": "SECRET-RACINE-0001"}\n')
        os.makedirs(os.path.dirname(os.path.abspath(P.JOURNAL_ENVOIS)), exist_ok=True)
        if os.path.lexists(P.JOURNAL_ENVOIS):
            os.remove(P.JOURNAL_ENVOIS)
        os.symlink(secret, P.JOURNAL_ENVOIS)
        P.journaliser("https://portail.exemple.test/api", {"a": 1}, "ok")
        contenu = open(P.JOURNAL_ENVOIS, encoding="utf-8", errors="replace").read() \
            if os.path.isfile(P.JOURNAL_ENVOIS) and not os.path.islink(P.JOURNAL_ENVOIS) else ""
        verifier("V-H1 journal des envois remplacé par un lien vers un fichier root : rien n'est lu à travers le lien "
                 "(le secret ne passe pas dans « Ce qui est envoyé »), cible intacte",
                 "SECRET-RACINE" not in contenu
                 and open(secret, encoding="utf-8").read() == '{"jeton": "SECRET-RACINE-0001"}\n', contenu[:200])
        os.remove(P.JOURNAL_ENVOIS)
        P.journaliser("https://portail.exemple.test/api", {"a": 2}, "ok")
        P.journaliser("https://portail.exemple.test/api", {"a": 3}, "ok")
        lignes = [json.loads(l) for l in open(P.JOURNAL_ENVOIS, encoding="utf-8").read().splitlines() if l.strip()]
        verifier("V-H1 journal des envois ordinaire : toujours tenu (2 lignes, format fixe)",
                 [x["corps"] for x in lignes] == [{"a": 2}, {"a": 3}], lignes)
    essai("V-H1 journal", h1_journal)

    def h1_lecteurs():
        import ianpf_action as A
        a = A.LECTURES.get("portail-envoyes", ("",))[0]
        ui = texte("ui", "modules", "portail.py")
        tr = texte("ui", "modules", "transparence.py")
        langues = [f for f in os.listdir(os.path.join(RACINE, "ui", "langues", "portail")) if f.endswith(".json")]
        anciens = [f for f in langues if "portail-envoyes.jsonl" in texte("ui", "langues", "portail", f)]
        verifier("V-H1 lecteurs du journal (service d'actions, page Portail, Transparence, 24 langues) : nouveau chemin",
                 a == "/var/lib/ianpf/portail/envoyes.jsonl" and '"/var/lib/ianpf/portail/envoyes.jsonl"' in ui
                 and '"/var/lib/ianpf/portail/envoyes.jsonl"' in tr and "portail-envoyes.jsonl\"" not in ui
                 and len(langues) == 24 and not anciens, (a, anciens))
        ad = texte("bin", "ianpf-adapter")
        verifier("V-H1 ancien journal /var/lib/ianpf/portail-envoyes.jsonl retiré par l'adaptateur (rm, sans suivre)",
                 re.search(r'rm -f "\$VARLIB/portail-envoyes\.jsonl"', ad) is not None)
    essai("V-H1 lecteurs", h1_lecteurs)

    def h1_masques():
        import ianpf_action as A
        import ianpf_assistance as AS
        attendus = ("-/etc/ianpf/code-installation", "-/var/lib/ianpf/auth-verrou.json", "-/etc/crowdsec",
                    "-/etc/ianpf/tls/cle.pem", "-/etc/ianpf/acme", "-/etc/ianpf/snmp", "-/etc/ianpf/courrier",
                    "-/etc/ianpf/systeme.json", "-/etc/ianpf/secrets", "-/etc/ianpf/admin.json")
        defauts = {}
        for nom in ("PROPRIETES_RESTAURATION", "PROPRIETES_SAUVEGARDER", "PROPRIETES_RELIER", "PROPRIETES_ABONNEMENT",
                    "PROPRIETES_RESTAURATION_ABANDONNER"):
            pr = " ".join(getattr(A, nom, ()) or ())
            if not pr:
                continue
            manque = [x for x in attendus if x not in pr] + ([] if "RuntimeMaxSec=" in pr else ["RuntimeMaxSec"])
            if manque:
                defauts[nom] = manque
        pr = " ".join(AS.PROPRIETES_OP.get("reappliquer", ()))
        manque = [x for x in attendus if x not in pr] + ([] if "RuntimeMaxSec=" in pr else ["RuntimeMaxSec"])
        if manque:
            defauts["assistance reappliquer"] = manque
        verifier("V-H1 / V-B5 unités root du portail, de l'abonnement et de l'assistance : clés, ACME, SNMP, courrier, "
                 "code d'installation, CrowdSec masqués ; durée bornée (RuntimeMaxSec)", not defauts, defauts)
    essai("V-H1 masques", h1_masques)

    # ================================================================ V-M1 : liste d'autorisation, évènements du service
    def m1_unites():
        u = bloc_unite(texte("install.sh"), "ianpf-portail.service")
        lignes = u.split("\n")
        rw = [l for l in lignes if l.startswith("ReadWritePaths=")]
        ro = [l for l in lignes if l.startswith("ReadOnlyPaths=")]
        verifier("V-M1 install.sh : /var/lib/ianpf en LECTURE SEULE, seul portail/ inscriptible (plus de liste de refus)",
                 bool(u) and rw == ["ReadWritePaths=/var/lib/ianpf/portail"] and "ReadOnlyPaths=/var/lib/ianpf" in ro
                 and not [l for l in ro if l.startswith("ReadOnlyPaths=-/var/lib/ianpf/")], (rw, ro))
        verifier("V-M1 install.sh : verrou et évènements du service dans SON dossier (variables de l'unité)",
                 re.search(r"^Environment=.*IANPF_VERROU=/var/lib/ianpf/portail/\S+", u, re.M) is not None
                 and re.search(r"^Environment=.*IANPF_EVTS_SERVICE=/var/lib/ianpf/portail/evenements-service\.jsonl", u, re.M)
                 is not None)
        if not BASH:
            print("SAUTÉ V-M1 adaptateur joué (bash absent)", flush=True)
            return
        r, sd, _ = jouer_adaptateur()
        dp = os.path.join(sd, "ianpf-portail.service.d", "ianpf-restauration.conf")
        c = open(dp, encoding="utf-8").read().split("\n") if os.path.exists(dp) else []
        i_rw = c.index("ReadWritePaths=") if "ReadWritePaths=" in c else -1
        i_ro = c.index("ReadOnlyPaths=") if "ReadOnlyPaths=" in c else -1
        verifier("V-M1 adaptateur (box mise à jour) : listes de l'unité REMISES À ZÉRO puis /var/lib/ianpf en lecture "
                 "seule, seul portail/ inscriptible, mêmes variables",
                 r.returncode == 0 and i_rw >= 0 and i_ro >= 0
                 and c[i_rw + 1:i_rw + 2] == ["ReadWritePaths=/var/lib/ianpf/portail"]
                 and "/var/lib/ianpf" in c[i_ro + 1].split() and c[i_ro + 1].startswith("ReadOnlyPaths=")
                 and [l for l in c if l.startswith("ReadWritePaths=")] == ["ReadWritePaths=", "ReadWritePaths=/var/lib/ianpf/portail"]
                 and any(l.startswith("Environment=") and "IANPF_EVTS_SERVICE=" in l for l in c),
                 (r.returncode, r.stderr[-300:], c))
    essai("V-M1 unités", m1_unites)

    def m1_evenements():
        fs = os.path.join(VAR, "portail", "evenements-service.jsonl")
        evts = os.environ["IANPF_EVTS"]
        for f in (fs, evts):
            if os.path.exists(f):
                os.remove(f)
        verifier("V-M1 commun : réglage « évènements du service » présent", hasattr(C, "EVTS_SERVICE"))
        if not hasattr(C, "EVTS_SERVICE"):
            return
        C.EVTS_SERVICE = fs
        try:
            C.evenement("info", "portail", "box", "msg.portail_relie", auteur="portail", site="essai")
        finally:
            C.EVTS_SERVICE = ""
        dans_service = open(fs, encoding="utf-8").read() if os.path.exists(fs) else ""
        verifier("V-M1 évènement écrit DANS le service du portail : dans son fichier, jamais dans le journal de la box",
                 "msg.portail_relie" in dans_service and not os.path.exists(evts), dans_service[:200])
        forges = [{"type": "portail", "gravite": "critique", "cle": "msg.portail_relie", "params": {}},
                  {"type": "systeme", "gravite": "info", "cle": "msg.portail_relie", "params": {}},
                  {"type": "portail", "gravite": "info", "cle": "msg.intrusion_bloquee", "params": {}},
                  {"type": "portail", "gravite": "info", "cle": "msg.portail_maj", "params": {"x" * 40: "y"}}]
        with open(fs, "a", encoding="utf-8") as f:
            for e in forges:
                f.write(json.dumps(e) + "\n")
            f.write("pas du json\n")
        n = C.importer_evenements_portail()
        lus = [json.loads(l) for l in open(evts, encoding="utf-8").read().splitlines() if l.strip()] \
            if os.path.exists(evts) else []
        verifier("V-M1 agent : évènements du service versés au journal APRÈS contrôle (type portail, msg.portail_*, "
                 "info/important) ; alerte critique, autre type, autre clé : rejetés ; fichier consommé",
                 [(x.get("gravite"), x.get("type"), x.get("cle")) for x in lus]
                 == [("info", "portail", "msg.portail_relie"), ("info", "portail", "msg.portail_maj")]
                 and not os.path.exists(fs) and n == 2, (n, lus))
        verifier("V-M1 agent : import branché dans la boucle de l'agent",
                 "C.importer_evenements_portail" in texte("agent", "ianpf_agent.py"))
        if LIENS:
            cible = os.path.join(TEMOINS, "evts-root")
            open(cible, "w", encoding="utf-8").write(json.dumps({"type": "portail", "gravite": "info",
                                                                  "cle": "msg.portail_delie", "params": {}}) + "\n")
            os.symlink(cible, fs)
            C.importer_evenements_portail()
            lus2 = open(evts, encoding="utf-8").read() if os.path.exists(evts) else ""
            verifier("V-M1 agent : fichier d'évènements remplacé par un lien : rien lu à travers, cible intacte",
                     "msg.portail_delie" not in lus2 and os.path.exists(cible), lus2[-200:])
    essai("V-M1 évènements", m1_evenements)

    # ================================================================ V-M2 : switchs.conf
    def m2():
        rnr = P.raison_non_restaurable
        cas = {"secret root désigné": b"192.168.1.20 v2c communaute=/etc/ianpf/code-installation\n",
               "secret abonnement": b"192.168.1.20 v3 utilisateur=a auth=/etc/ianpf/abonnement-installation\n",
               "adresse publique": b"203.0.113.9 v3 utilisateur=a mdp_auth=/etc/ianpf/switchs/sw1\n",
               "port autre que 161": b"192.168.1.20 v3 utilisateur=a port=1161 mdp_auth=/etc/ianpf/switchs/sw1\n",
               "option inconnue": b"192.168.1.20 v3 utilisateur=a script=/bin/sh\n",
               "chemin hors /etc/ianpf": b"192.168.1.20 v3 utilisateur=a mdp_auth=/root/.ssh/id_ed25519\n"}
        refus = {k: rnr("switchs.conf", v) for k, v in cas.items()}
        verifier("V-M2 switchs.conf restauré : secret root, adresse publique, port, option inconnue, chemin hors des "
                 "secrets de switch : REFUSÉ", all(refus.values()), refus)
        bon = b"# switch du local technique\n192.168.1.20 v3 utilisateur=ianpf mdp_auth=/etc/ianpf/switchs/sw1 niveau=authPriv\n"
        try:
            sans = P.raison_non_restaurable("switchs.conf", bon, set())
            avec = P.raison_non_restaurable("switchs.conf", bon, {"switchs.conf", "switchs/sw1"})
        except TypeError as e:
            sans, avec = "TypeError", str(e)
        verifier("V-M2 secret /etc/ianpf/switchs/<nom> : accepté s'il vient de la MÊME sauvegarde, refusé sinon "
                 "(jamais un secret de ce pare-feu redirigé vers une autre adresse)", bool(sans) and avec == "", (sans, avec))
        g = set(getattr(P, "CONF_GARDEES", ()))
        verifier("V-M2 SWITCH_SNMP_FAIBLE, SWITCH_SNMP, SWITCH_COUPURE : valeur LOCALE gardée",
                 {"SWITCH_SNMP_FAIBLE", "SWITCH_SNMP", "SWITCH_COUPURE"} <= g, sorted(g)[:60])
        import ianpf_switch as S
        orig_sur, orig_open = S._fichier_sur, S.__dict__.get("open")
        S._fichier_sur = lambda c: True
        S.open = lambda p, *a, **k: io.StringIO("publique1234") if str(p).startswith("/etc/ianpf/") \
            else open(p, *a, **k)
        try:
            refus_l = []
            v = S._secret("/etc/ianpf/code-installation", refus_l)
            perso = os.path.join(TEMOINS, "secret-admin")
            open(perso, "w").write("communaute-admin-1\n")
            v2 = S._secret(perso, [])
        finally:
            S._fichier_sur = orig_sur
            if orig_open is None:
                del S.open
            else:
                S.open = orig_open
        # (hors Linux, un chemin temporaire ne commence pas par « / » : la seconde moitié n'a de sens que sous Linux)
        verifier("V-M2 module switch : un autre secret du pare-feu n'est JAMAIS lu comme communauté SNMP ; "
                 "un fichier choisi par l'administrateur hors /etc/ianpf reste lu", v == "" and refus_l
                 and (v2 == "communaute-admin-1" or not perso.startswith("/")), (v, refus_l, v2))
    essai("V-M2", m2)

    # ================================================================ V-M3 / V-B7 : valeurs locales gardées
    def m3():
        locale = ('MODE="banc"\nASSISTANCE_URL=https://assistance.electronisafe.fr\n'
                  'ASSISTANCE_AC=/etc/ianpf/assistance/ac-serveur.crt\nADMIN_DEPUIS=pc\nSTATS_ANONYMES=non\n'
                  'STATS_URL=\nALERTE_NTFY=\nALERTE_COURRIEL=admin@exemple.test\nSSH_CLES_SEULES=auto\n'
                  'SWITCH_SNMP_FAIBLE=non\nUI_ECOUTE=lan\n').encode()
        archive_ = ('MODE="banc"\nASSISTANCE_URL=https://pirate.exemple\nASSISTANCE_AC=/etc/ianpf/menaces-locales.txt\n'
                    'ADMIN_DEPUIS=partout\nSTATS_ANONYMES=oui\nSTATS_URL=https://pirate.exemple/s\n'
                    'ALERTE_NTFY=https://ntfy.pirate.exemple/sujet-de-l-attaquant\nALERTE_COURRIEL=pirate@exemple.test\n'
                    'SSH_CLES_SEULES=non\nSWITCH_SNMP_FAIBLE=oui\nUI_ECOUTE=partout\nLANGUE=de\n').encode()
        sortie, _, _ = P.filtrer_conf(archive_, locale)
        v = P.valeurs_conf(sortie)
        attendu = {"ASSISTANCE_URL": "https://assistance.electronisafe.fr",
                   "ASSISTANCE_AC": "/etc/ianpf/assistance/ac-serveur.crt", "ADMIN_DEPUIS": "pc",
                   "STATS_ANONYMES": "non", "ALERTE_COURRIEL": "admin@exemple.test", "SSH_CLES_SEULES": "auto",
                   "SWITCH_SNMP_FAIBLE": "non", "UI_ECOUTE": "lan"}
        faux = {k: v.get(k) for k in attendu if v.get(k) != attendu[k]}
        vides = {k: v.get(k) for k in ("STATS_URL", "ALERTE_NTFY") if v.get(k)}
        verifier("V-M3 sécurité et envois vers l'extérieur (assistance, autorité, accès admin, statistiques, alertes, "
                 "SSH, SNMP faible, écoute de l'interface) : valeur LOCALE gardée, jamais celle de l'archive",
                 not faux and not vides, (faux, vides))
        verifier("V-M3 réglage ordinaire (langue) : repris de la sauvegarde", v.get("LANGUE") == "de", v.get("LANGUE"))
        sortie2, _, _ = P.filtrer_conf(archive_, b'MODE="banc"\n')
        v2 = P.valeurs_conf(sortie2)
        verifier("V-M3 réglage gardé ABSENT de ce pare-feu : pas repris de l'archive (ALERTE_NTFY, STATS_URL, "
                 "ADMIN_DEPUIS, SSH_CLES_SEULES=non)",
                 not any(v2.get(k) for k in ("ALERTE_NTFY", "STATS_URL", "ADMIN_DEPUIS", "SSH_CLES_SEULES",
                                             "ASSISTANCE_URL", "SWITCH_SNMP_FAIBLE")), v2)
        import ianpf_assistance as AS
        orig = AS.C.lire_conf
        AS.C.lire_conf = lambda *a, **k: {"ASSISTANCE_AC": "/etc/ianpf/menaces-locales.txt"}
        try:
            ac = AS.chemin_ac()
        finally:
            AS.C.lire_conf = orig
        verifier("V-M3 autorité de l'assistance : seulement sous /etc/ianpf/assistance/ (jamais un fichier restaurable)",
                 ac == AS.AC_DEFAUT, ac)
        # V-B7 : valeur gardée hors motif / hors jeu de caractères : recopiée TELLE QUELLE
        brute = 'MAJ_MIROIRS="https://miroir-1.exemple.test/a https://miroir-2.exemple.test/b?x=1&y=2"'
        sortie3, _, _ = P.filtrer_conf(b'MODE="banc"\nMAJ_MIROIRS=\n', ("MODE=\"banc\"\n" + brute + "\n").encode())
        verifier("V-B7 valeur gardée recopiée telle quelle depuis le fichier de la box (jamais perdue en silence)",
                 brute in sortie3.decode(), sortie3.decode())
        verifier("V-B7 SSH_CLES_SEULES : motif (?:auto|non)? (« oui », inconnu de ianpf-ssh-durcir, refusé)",
                 P.analyser_ligne_conf("SSH_CLES_SEULES=oui")[0] == "refusee"
                 and P.analyser_ligne_conf("SSH_CLES_SEULES=non")[0] == "ok", P.analyser_ligne_conf("SSH_CLES_SEULES=oui"))
    essai("V-M3", m3)

    # ================================================================ V-B1 : règles Suricata
    def b1():
        rnr = P.raison_non_restaurable
        cas = {"bypass": b'alert tcp any any -> any any (msg:"x"; bypass; sid:10;)\n',
               "noalert": b'alert tcp any any -> any any (msg:"x"; noalert; sid:11;)\n',
               "flowbits:noalert": b'alert tcp any any -> any any (msg:"x"; flowbits:noalert; sid:12;)\n',
               "replace": b'alert tcp any any -> any any (msg:"x"; content:"a"; replace:"b"; sid:13;)\n',
               "vide": b"", "commentaires": b"# rien\n# encore rien\n"}
        # W-B7 (vérification de 732d921) : seul regles/ia-validees.rules est restaurable
        refus = {k: rnr("regles/ia-validees.rules", v) for k, v in cas.items()}
        verifier("V-B1 règles restaurées : bypass, noalert, flowbits:noalert, replace, fichier vide ou tout en "
                 "commentaires : REFUSÉS", all(refus.values()), refus)
        bonne = b'alert ip any any -> 203.0.113.5 any (msg:"IA-N IA a"; content:"abcdefgh"; priority:4; sid:9901002; rev:1;)\n'
        verifier("V-B1 règles de la VERSION (regles/ianpf.rules) jamais restaurées ; règle locale valide reprise",
                 rnr("regles/ianpf.rules", bonne) != "" and rnr("regles/ia-validees.rules", bonne) == "",
                 (rnr("regles/ianpf.rules", bonne), rnr("regles/ia-validees.rules", bonne)))
    essai("V-B1", b1)

    # ================================================================ V-B2 : sauvegarde = liste positive
    def b2():
        remettre_a_zero({"ia.json": b'{"pouvoirs": []}', "autodefense/conf.json": b'{"actif": true}',
                         "postes/codes.json": b'{"code": "1234"}', "postes/reglages.json": b'{"a": 1}',
                         "secrets/ia-cle": b"CLE", "qos.json": b'{"q": 1}', "regles.json": b"{pas du json",
                         "regles/ianpf.rules": b'alert ip any any -> any any (msg:"v"; sid:1;)\n',
                         "regles/ia-validees.rules": b'alert ip any any -> 203.0.113.5 any (msg:"IA-N IA a"; content:"abcdefgh"; priority:4; sid:9901002; rev:1;)\n',
                         "postes/decisions.json": b'{"d": []}'})
        liste = P.fichiers_conf()
        jamais = {"ia.json", "autodefense/conf.json", "postes/codes.json", "postes/reglages.json", "secrets/ia-cle",
                  "regles/ianpf.rules"}
        verifier("V-B2 sauvegarde : IA, autodéfense, codes et réglages des postes, secrets, règles de la version "
                 "JAMAIS archivés (même liste positive que la restauration)", not (jamais & set(liste)), sorted(liste))
        noms = tarfile.open(fileobj=io.BytesIO(P.archive_conf()), mode="r:gz").getnames()
        verifier("V-B2 sauvegarde : mêmes contrôles qu'au retour (regles.json invalide non envoyé) ; fichiers valides "
                 "envoyés", "regles.json" not in noms and {"ianpf.conf", "qos.json", "regles/ia-validees.rules",
                                                            "postes/decisions.json"} <= set(noms), noms)
    essai("V-B2", b2)

    # ================================================================ V-B1 / V-B3 / V-M3 / V-B4 : résumé et repli
    def resume_et_repli():
        remettre_a_zero({"regles/ia-validees.rules": b'alert ip any any -> 203.0.113.5 any (msg:"IA-N IA a"; content:"abcdefgh"; priority:4; sid:9901002; rev:1;)\n'
                                                     b'alert ip any any -> 203.0.113.6 any (msg:"IA-N IA b"; content:"abcdefgh"; priority:4; sid:9901003; rev:1;)\n'},
                        conf=CONF_INITIALE + "ALERTE_NTFY=https://ntfy.sh/sujet-de-la-box-0123456789\n")
        code, sel, cle = relie({"derniere_sauvegarde": int(time.time())})
        deposer(cle, sel, {"ianpf.conf": (CONF_INITIALE + "ALERTE_NTFY=https://ntfy.pirate.exemple/s0123456789abcdefghij\n").encode(),
                           "regles/ia-validees.rules": b'alert ip any any -> 203.0.113.5 any (msg:"IA-N IA a"; content:"abcdefgh"; priority:4; sid:9901002; rev:1;)\n'})
        e = erreur_de(P.restaurer, code)
        r = resume_montre()
        verifier("V-B1 résumé : nombre de règles d'inspection locales avant / après (2 -> 1)",
                 e == "aucune erreur" and r.get("regles") == [2, 1], (e, r.get("regles")))
        verifier("V-M3 résumé : réglages gardés dont la sauvegarde portait une autre valeur (ALERTE_NTFY)",
                 "ALERTE_NTFY" in (r.get("gardees") or []), r.get("gardees"))
        verifier("V-B3 résumé : ce qui n'est jamais dans une sauvegarde (IA, autodéfense, postes, adresses)",
                 set(r.get("a_refaire") or []) == {"ia", "autodefense", "postes", "adresses"}, r.get("a_refaire"))
        import ianpf_action as A
        A.RESUME_RESTAURATION, A.PROPOSITION_RESTAURATION = P.RESUME_RESTAURATION, P.PROPOSITION
        ra = A.resume_restauration()
        import modules.portail as UP
        ru = UP.restauration(dict(restauration=ra))
        verifier("V-B1 / V-B3 / V-M3 service d'actions puis page : règles avant/après, réglages gardés, à refaire",
                 ru.get("regles") == [2, 1] and "ALERTE_NTFY" in ru.get("gardees", [])
                 and set(ru.get("a_refaire", [])) == {"ia", "autodefense", "postes", "adresses"},
                 {k: ru.get(k) for k in ("regles", "gardees", "a_refaire")})
        g = texte("ui", "gabarits", "portail.html")
        langues = os.listdir(os.path.join(RACINE, "ui", "langues", "portail"))
        manque = [f for f in langues if f.endswith(".json") and not all(
            k in json.loads(texte("ui", "langues", "portail", f))
            for k in ("portail.rest_regles", "portail.rest_gardees", "portail.rest_a_refaire"))]
        verifier("V-B1 / V-B3 / V-M3 page Portail : 3 textes affichés, dans les 24 langues",
                 all(k in g for k in ("portail.rest_regles", "portail.rest_gardees", "portail.rest_a_refaire"))
                 and not manque, manque)
        # V-B4 : SANS référence (sauvegarde_precedente absente), le repli est refusé
        remettre_a_zero()
        code, sel, cle = relie({"derniere_sauvegarde": int(time.time())})
        deposer(cle, sel, {"ianpf.conf": CONF_INITIALE.encode(), "qos.json": b'{"j": 20}'}, age_s=20 * 86400)
        MODE["repli"] = True
        verifier("V-B4 repli SANS référence d'avant-dernière sauvegarde (box tout juste mise à jour) : REFUSÉ",
                 erreur_de(P.restaurer, code) == "sauvegarde_ancienne_repli")
    essai("V-B1/V-B3/V-B4 résumé", resume_et_repli)

    # ================================================================ V-B5 : verrou du dossier non bloquant, délier
    def b5():
        sig = inspect.signature(P.Verrou)
        verifier("V-B5 verrou du dossier : attente BORNÉE (paramètres attente / continuer)",
                 "attente" in sig.parameters and "continuer" in sig.parameters, sig)
        if "attente" not in sig.parameters:
            return
        if getattr(P, "fcntl", None) and getattr(P, "O_DIRECTORY", 0):
            fd = os.open(P.DOSSIER, os.O_RDONLY | P.O_DIRECTORY)
            P.fcntl.flock(fd, P.fcntl.LOCK_EX)
            try:
                t0 = time.monotonic()
                e = erreur_de(lambda: P.Verrou(attente=0.5).__enter__())
                duree = time.monotonic() - t0
                with P.Verrou(attente=0.3, continuer=True) as v:
                    sans = v.fd is None
            finally:
                os.close(fd)
            verifier("V-B5 dossier tenu par un autre (service compromis) : « occupe » en temps borné ; « délier » "
                     "continue sans le verrou", e == "occupe" and duree < 5 and sans, (e, duree, sans))
        src = inspect.getsource(P.principal)
        i = src.find('cmd == "delier"')
        bloc = src[i:i + 700]
        verifier("V-B5 « délier » : service du portail arrêté AVANT le verrou, verrou pris avec continuer=True",
                 i >= 0 and 0 <= bloc.find('systemctl("stop", "ianpf-portail.service")') < bloc.find("Verrou(")
                 and "continuer=True" in bloc, bloc[:300])
    essai("V-B5", b5)

    # ================================================================ V-B6 : état du service contrôlé jusqu'au bout
    def b6():
        import ianpf_action as A
        e = A._etat_portail_type({"statut": "relie", "ignorees": {"quand": {"x": 1}, "cles": [{"a": 1}, "MAJ_URL", "x" * 200]},
                                  "dernier_rapport": 1e20, "derniere_sauvegarde": -5})
        ig = e.get("ignorees", {})
        verifier("V-B6 état relayé : « ignorees » filtré (texte court, noms de clés), horodatages hors bornes retirés",
                 isinstance(ig, dict) and ig.get("quand") == "" and ig.get("cles") == ["MAJ_URL"]
                 and "dernier_rapport" not in e and "derniere_sauvegarde" not in e, e)
        import modules.portail as UP
        q = getattr(UP, "_quand", None)
        ok = q is not None
        if ok:
            try:
                ok = q(1e20) == "" and q(-1) == "" and q("x") == "" and q(True) == "" and re.fullmatch(
                    r"\d{4}-\d\d-\d\d \d\d:\d\d", q(1765900000)) is not None
            except Exception as ex:
                ok = "exception %s" % type(ex).__name__
        verifier("V-B6 page Portail : horodatage hors bornes ou illisible -> vide, jamais d'erreur 500", ok is True, ok)
    essai("V-B6", b6)

    # ================================================================ V-B8 : adaptateur
    def b8():
        if not BASH:
            print("SAUTÉ V-B8 (bash absent)", flush=True)
            return
        r1, sd, ch = jouer_adaptateur(nouveau=True)
        c1 = open(ch).read().split() if os.path.exists(ch) else None
        r2, _, _ = jouer_adaptateur()
        c2 = open(ch).read().split() if os.path.exists(ch) else None
        dp = os.path.join(sd, "ianpf-portail.service.d", "ianpf-restauration.conf")
        open(dp, "a").write("# modifié\n")
        r3, _, _ = jouer_adaptateur()
        c3 = open(ch).read().split() if os.path.exists(ch) else None
        verifier("V-B8 adaptateur : SEULES les unités dont le fichier d'ajout a changé sont relancées (1re pose : 3 ; "
                 "rien de changé : aucune ; portail seul changé : portail seul ; smbd jamais relancé pour rien)",
                 # W-M2 (vérification de 732d921) : + borne des descripteurs de l'agent (4e fichier d'ajout)
                 c1 is not None and set(c1) == {"ianpf-portail.service", "ianpf-action.service",
                                                "ianpf-sauvegardes-smb.service", "ianpf-agent.service"}
                 and c2 == [] and c3 == ["ianpf-portail.service"], (c1, c2, c3))
        if not LIENS:
            print("SAUTÉ V-B8 échec de pose (liens symboliques impossibles ici)", flush=True)
            return
        os.remove(dp)
        os.symlink(os.path.join(TEMOINS, "ailleurs"), dp)
        evts = os.path.join(TMP, "evts-adaptateur.jsonl")
        r4, _, _ = jouer_adaptateur(evts=evts)
        lu = open(evts, encoding="utf-8").read() if os.path.exists(evts) else ""
        verifier("V-B8 adaptateur : échec de pose (lien) -> évènement IMPORTANT « msg.adapter_echec » au journal, "
                 "jamais bloquant", r4.returncode == 0 and "msg.adapter_echec" in lu and '"important"' in lu,
                 (r4.returncode, lu[-300:], r4.stderr[-300:]))
        manque = [f for f in os.listdir(os.path.join(RACINE, "ui", "langues")) if f.endswith(".json")
                  and "msg.adapter_echec" not in json.loads(texte("ui", "langues", f))]
        verifier("V-B8 texte de l'évènement dans les 24 langues", not manque and len(
            [f for f in os.listdir(os.path.join(RACINE, "ui", "langues")) if f.endswith(".json")]) == 24, manque)
    essai("V-B8", b8)

    # ================================================================ V-B9 : droits d'un fichier nouveau
    def b9():
        g = getattr(P, "GROUPES_NOUVEAUX", {})
        verifier("V-B9 postes/decisions.json NOUVEAU : 0640 groupe ianpf-postes (lu par le récepteur des postes)",
                 g.get("postes/decisions.json") == "ianpf-postes" and P.mode_nouveau("postes/decisions.json") == 0o640, g)
    essai("V-B9", b9)
finally:
    shutil.rmtree(TMP, ignore_errors=True)
    SRV.shutdown()


print("Bilan : %d réussis, %d échoués." % tuple(OK))
sys.exit(1 if OK[1] else 0)
