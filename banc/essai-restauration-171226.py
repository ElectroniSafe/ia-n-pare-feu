#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE des correctifs de la revue « liaison, restauration en deux temps, filtre de
# ianpf.conf » du 17/12/2026 (failles-parefeu-restauration.md : PF-H1 à PF-H3, PF-M1 à PF-M8, PF-B1 à PF-B8).
# Aucun réseau : faux portail HTTP sur 127.0.0.1 (port tiré au hasard), dossiers temporaires, aucun droit root, aucun
# systemctl (IANPF_PORTAIL_SANS_SYSTEMCTL). Chaque contrôle porte l'identifiant du défaut qu'il couvre.
#   python3 -I banc/essai-restauration-171226.py [racine]
#   (racine : par défaut le dépôt ; sert à rejouer l'essai sur l'ANCIEN code (git archive ba2b9f1), qui doit échouer)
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
TMP = tempfile.mkdtemp(prefix="ianpf-restauration-171226-")
ETC = os.path.join(TMP, "etc")
VAR = os.path.join(TMP, "var")
REST = os.path.join(TMP, "restauration")
TEMOINS = os.path.join(TMP, "temoins")
for d in (os.path.join(VAR, "portail"), ETC, REST, TEMOINS):
    os.makedirs(d)
os.environ.update(IANPF_CONF=os.path.join(ETC, "ianpf.conf"), IANPF_ETC=ETC, IANPF_VAR=VAR,
                  IANPF_JOURNAUX=os.path.join(TMP, "log"), IANPF_PORTAIL_CONF=os.path.join(ETC, "portail.json"),
                  IANPF_PORTAIL_DOSSIER=os.path.join(VAR, "portail"), IANPF_PORTAIL_SANS_SYSTEMCTL="1",
                  IANPF_PORTAIL_JOURNAL=os.path.join(VAR, "portail-envoyes.jsonl"),
                  IANPF_EVTS=os.path.join(VAR, "evenements.jsonl"), IANPF_ETAT=os.path.join(VAR, "etat.json"),
                  IANPF_VERROU=os.path.join(VAR, ".verrou"), IANPF_INVENTAIRE=os.path.join(VAR, "inventaire.json"),
                  IANPF_RESTAURATION_DOSSIER=REST, IANPF_ASSISTANCE_DOSSIER=os.path.join(VAR, "assistance"),
                  IANPF_ASSISTANCE_SANS_UNITES="1")
CONF_INITIALE = ('# réglages de l\'essai\nMODE="banc"\nNETNS=rp-box\nADMIN_DEPUIS=pc\nLISTE_BLANCHE=\n'
                 'PORTAIL_URL=\nMAJ_URL=https://miroir.exemple.test\nMAJ_DEPOT=editeur/ianpf\n')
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
    """Une exception (fonction absente de l'ancien code…) = échec, jamais un plantage."""
    try:
        f()
    except Exception as e:
        verifier(nom, False, "exception %s : %s" % (type(e).__name__, e))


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
        if self.path == "/api/v1/liaison":
            return self.json(200, {"ok": True, "site": "site-essai-0001", "jeton": "J" * 43, "region": "ue",
                                   "options": {"maj_auto": False, "sauvegarde": True, "alertes": True}})
        return self.json(200, {"ok": True, "options": {"maj_auto": False, "sauvegarde": True, "alertes": True}})


SRV = ThreadingHTTPServer(("127.0.0.1", 0), Faux)
threading.Thread(target=SRV.serve_forever, daemon=True).start()
URL = "http://127.0.0.1:%d" % SRV.server_address[1]
P.URL_BANC = URL
LICENCE = "ESSAI-BANC-2026-0001"


def remettre_a_zero(etc_fichiers=None):
    for d in (ETC, os.path.join(VAR, "portail"), REST, TEMOINS, os.path.join(VAR, "assistance")):
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)
    open(os.path.join(ETC, "ianpf.conf"), "w", encoding="utf-8", newline="\n").write(CONF_INITIALE)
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


def archive(fichiers, mode=0o640, pax=None):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.PAX_FORMAT) as t:
        for rel, d in fichiers.items():
            ti = tarfile.TarInfo(rel)
            ti.size, ti.mode = len(d), mode
            if pax:
                ti.pax_headers = pax
            t.addfile(ti, io.BytesIO(d))
    return buf.getvalue()


def deposer(cle, sel, fichiers, age_s=0):
    clair = archive(fichiers)
    SAUVEGARDE["blob"] = P.chiffrer(cle, sel, clair, time.time() - age_s)
    return clair


def lire(rel):
    p = os.path.join(ETC, *rel.split("/"))
    return open(p, "rb").read() if os.path.exists(p) else None


def empreinte_etc():
    h = hashlib.sha256()
    for racine, dossiers, fichiers in sorted(os.walk(ETC)):
        dossiers.sort()
        for f in sorted(fichiers):
            p = os.path.join(racine, f)
            h.update(os.path.relpath(p, ETC).encode() + b"\0" + open(p, "rb").read())
    return h.hexdigest()


def resume_montre():
    return P.lire_resume() if hasattr(P, "lire_resume") else {}


def erreur_de(f, *a, **k):
    try:
        f(*a, **k)
        return "aucune erreur"
    except Exception as e:
        return getattr(e, "code", type(e).__name__)


def texte(*rel):
    return open(os.path.join(RACINE, *rel), encoding="utf-8").read()


def action():
    import ianpf_action as A
    A.CONF_PORTAIL, A.ETAT_PORTAIL = P.CONF_PORTAIL, P.ETAT_P
    A.VERIFICATION, A.ACCORDS_PORTAIL = P.VERIFICATION, P.ACCORDS
    A.CODE_A_MONTRER = P.CODE_A_MONTRER
    A.RESUME_RESTAURATION = getattr(P, "RESUME_RESTAURATION", "")
    A.PROPOSITION_RESTAURATION = P.PROPOSITION
    A.DEMANDE_PORTAIL = P.DEMANDE
    A.DOSSIER_PORTAIL = P.DOSSIER
    return A


def liens_possibles():
    try:
        os.symlink(os.path.join(TEMOINS, "x"), os.path.join(TMP, "essai-lien"))
        os.remove(os.path.join(TMP, "essai-lien"))
        return True
    except (OSError, NotImplementedError, AttributeError):
        return False


LIENS = liens_possibles()


def fichier_motif(m):
    """Motif passé par fichier (-f) : jamais de guillemets dans la ligne de commande (Windows / MSYS les réinterprète)."""
    f = os.path.join(TMP, "motif-%d" % len(m))
    open(f, "w", newline="\n").write(m + "\n")
    return f


def lancer(cmd):
    return subprocess.run(cmd, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=30)
# chemins complets (sous Windows, CreateProcess cherche d'abord dans System32 : bash.exe de WSL au lieu de Git)
BASH, GREP, SED = shutil.which("bash"), shutil.which("grep"), shutil.which("sed")
OUTILS = all((BASH, GREP, SED))

try:
    # ================================================================ PF-H1 / PF-M7 : liste positive, fichiers validés
    def h1():
        en_place = {"smb-sauvegardes.conf": b"[global]\n", "unbound-noms-locaux.conf": b"local-data: \"a A 10.0.0.1\"\n",
                    "suricata.yaml": b"%YAML 1.1\n", "secrets/ia-cle": b"CLE", "autodefense/conf.json": b'{"actif": false}',
                    "ia.json": b'{"pouvoirs": []}', "menaces-locales.txt": b"203.0.113.9\n", "regles.json": b'{"a": 1}'}
        remettre_a_zero(en_place)
        code, sel, cle = relie()
        piege = {"ianpf.conf": CONF_INITIALE.encode(),
                 "smb-sauvegardes.conf": b"[pirate]\npath = /\nroot preexec = /bin/sh -c id\n",
                 "unbound-noms-locaux.conf": b"server:\n  include: /tmp/x\n", "suricata.yaml": b"pirate: 1\n",
                 "secrets/ia-cle": b"PIRATE", "autodefense/conf.json": b'{"actif": true}', "ia.json": b'{"pouvoirs": ["tout"]}',
                 "menaces-locales.txt": b"$(id)\n", "regles/piege.rules": b'pass ip any any -> any any (sid:1;)\n',
                 "regles/lua.rules": b'alert ip any any -> any any (lua:x.lua; sid:2;)\n',
                 # W-B7 (vérification de 732d921) : seul ia-validees.rules est repris (règle de l'IA, sid de la plage)
                 "regles/ia-validees.rules": b'alert tcp any any -> $HOME_NET 445 (msg:"IA-N IA essai smb"; '
                                             b'content:"abcdefgh"; priority:4; sid:9901003; rev:1;)\n',
                 "regles.json": b"{pas du json", "qos.json": b'{"q": 1}'}
        deposer(cle, sel, piege)
        P.restaurer(code)
        r = resume_montre()
        erreur_de(P.appliquer_restauration, False)
        intacts = {k: lire(k) == v for k, v in en_place.items()}
        verifier("PF-H1 fichiers lus par des démons root, secrets, IA, autodéfense, liste piégée : inchangés après "
                 "« Restaurer » puis « Appliquer »", all(intacts.values()), intacts)
        verifier("PF-H1 règles Suricata « pass » ou script lua : jamais écrites ; règle « alert » valide reprise",
                 lire("regles/piege.rules") is None and lire("regles/lua.rules") is None
                 and lire("regles/ia-validees.rules") == piege["regles/ia-validees.rules"] and lire("qos.json") == b'{"q": 1}',
                 {k: lire(k) for k in ("regles/piege.rules", "regles/lua.rules", "regles/ia-validees.rules", "qos.json")})
        ign = r.get("ignores") or []
        attendus = {"smb-sauvegardes.conf", "unbound-noms-locaux.conf", "suricata.yaml", "secrets/ia-cle",
                    "autodefense/conf.json", "ia.json", "menaces-locales.txt", "regles/piege.rules", "regles/lua.rules",
                    "regles.json"}
        verifier("PF-H1 résumé : fichiers ignorés listés par nom (liste « ignores »)", attendus <= set(ign),
                 sorted(attendus - set(ign)))
        verifier("PF-H1 JSON invalide ignoré : regles.json en place NI remplacé NI supprimé", lire("regles.json") == b'{"a": 1}',
                 lire("regles.json"))
        ins = texte("install.sh")
        bloc = ins.split("cat > $UNITS/ianpf-sauvegardes-smb.service <<EOF", 1)[-1].split("\nEOF", 1)[0]
        verifier("PF-H1 install.sh : smbd durci (ProtectSystem=strict, NoNewPrivileges=yes)",
                 "ProtectSystem=strict" in bloc and "NoNewPrivileges=yes" in bloc)
        verifier("PF-H1 smb-sauvegardes.conf hors des fichiers supprimables",
                 "smb-sauvegardes.conf" not in P.SUPPRIMABLES and P.exclu("smb-sauvegardes.conf"))
    essai("PF-H1", h1)

    def m7():
        remettre_a_zero({"secrets/ia-cle": b"CLE", "regles.json": b"{}"})
        relie()
        with tarfile.open(fileobj=io.BytesIO(P.archive_conf()), mode="r:gz") as t:
            noms = t.getnames()
        verifier("PF-M7 secrets/ jamais archivé par la sauvegarde", not any(n.startswith("secrets") for n in noms), noms)
        A = action()
        verifier("PF-M7 « sauvegarder » lancé avec /etc/ianpf/secrets masqué",
                 any("secrets" in x and x.startswith("InaccessiblePaths=") for x in getattr(A, "PROPRIETES_SAUVEGARDER", ())))
    essai("PF-M7", m7)

    # ================================================================ PF-H2 : « réappliquer » de l'assistance
    def h2():
        remettre_a_zero()
        code, sel, cle = relie()
        piege = ('MODE="production"\nNETNS=\nLD_PRELOAD=/etc/ianpf/x.so\nCLE_INCONNUE=oui\nLISTE_BLANCHE=10.0.0.9\n').encode()
        deposer(cle, sel, {"ianpf.conf": piege, "smb-sauvegardes.conf": b"[pirate]\n"})
        import ianpf_assistance as S
        S.ecrire_demandes({"liste": [{"id": "d-essai", "action": "reappliquer_configuration", "statut": "lancee"}]}) \
            if hasattr(S, "ecrire_demandes") else None
        avant = empreinte_etc()
        S.reappliquer("d-essai")
        verifier("PF-H2 « réappliquer » : rien n'est écrit dans /etc/ianpf (ouverture seulement, deux temps)",
                 empreinte_etc() == avant)
        r = resume_montre()
        verifier("PF-H2 « réappliquer » : sauvegarde ouverte par le chemin de la restauration (résumé, origine assistance)",
                 bool(r) and r.get("origine") == "assistance" and "CLE_INCONNUE" in (r.get("inconnues") or []), r)
        e = erreur_de(P.appliquer_restauration, False)
        c = open(os.path.join(ETC, "ianpf.conf"), encoding="utf-8").read()
        verifier("PF-H2 après confirmation : ianpf.conf filtré (ni LD_PRELOAD, ni clé inconnue), MODE et NETNS gardés",
                 e == "aucune erreur" and "LD_PRELOAD" not in c and "CLE_INCONNUE" not in c
                 and C.lire_conf().get("MODE") == "banc" and C.lire_conf().get("NETNS") == "rp-box"
                 and lire("smb-sauvegardes.conf") is None, (e, c))
        pr = getattr(S, "PROPRIETES_OP", {}).get("reappliquer", ())
        verifier("PF-H2 unité « reappliquer » durcie : ProtectSystem=strict, sans /etc/ianpf en écriture",
                 "ProtectSystem=strict" in pr and not any("/etc/ianpf" in x and x.startswith("ReadWritePaths") for x in pr), pr)
        verifier("PF-H2 assistance : plus aucun appel direct à appliquer_archive",
                 "appliquer_archive" not in texte("agent", "ianpf_assistance.py"))
    essai("PF-H2", h2)

    # ================================================================ PF-H3 : liens dans le dossier du service
    def h3():
        A = action()
        appels = []
        A.unite_active = lambda u: False
        A.deposer_demande = lambda d, chemin=None: None
        A.lancer_unite = lambda unite, cmd, desc, netns=False, proprietes=(): appels.append((cmd[3], proprietes)) or True
        remettre_a_zero()
        A.URL_BANC = URL
        try:
            A.a_portail({"op": "relier", "licence": LICENCE, "url": URL})
        except Exception as e:
            appels.append(("relier", ("refus " + type(e).__name__,)))
        relie()
        for op in ({"op": "delier"}, {"op": "sauvegarder"}, {"op": "restaurer", "code": "A" * 30},
                   {"op": "appliquer_restauration", "ancienne": False}, {"op": "abandonner_restauration"}):
            A.a_portail(op)
        sans = [c for c, pr in appels if "ProtectSystem=strict" not in pr]
        verifier("PF-H3 toutes les opérations du portail (relier, délier, sauvegarder, restaurer, appliquer, abandonner) "
                 "durcies : ProtectSystem=strict", len(appels) == 6 and not sans, (len(appels), sans))
        rel = dict(appels).get("relier", ())
        verifier("PF-H3 « relier » peut encore écrire /etc/ianpf (portail.json, abonnement-installation)",
                 any(x.startswith("ReadWritePaths=") and "/etc/ianpf" in x for x in rel), rel)
        if not LIENS:
            print("SAUTÉ PF-H3 liens symboliques (création de lien impossible ici) : à jouer sous Linux", flush=True)
            return
        # (a) verrou : un lien posé à la place ne doit jamais créer sa cible
        remettre_a_zero()
        temoin = os.path.join(TEMOINS, "cree-par-root")
        os.symlink(temoin, os.path.join(P.DOSSIER, ".verrou"))
        with P.Verrou():
            pass
        verifier("PF-H3 verrou : lien « .verrou » du dossier du service jamais suivi (cible non créée)",
                 not os.path.exists(temoin))
        # (b) code à montrer : un lien posé à l'avance ne doit jamais faire écraser sa cible
        remettre_a_zero()
        temoin = os.path.join(TEMOINS, "admin.json")
        open(temoin, "w").write("INTACT")
        os.makedirs(os.path.dirname(P.CODE_A_MONTRER), exist_ok=True)
        os.symlink(temoin, P.CODE_A_MONTRER)
        os.symlink(temoin, os.path.join(P.DOSSIER, "code-a-montrer"))
        P.ecrire_json(P.DEMANDE, {"action": "relier", "licence": LICENCE, "url": URL, "t": time.time()})
        rc = P.principal(["ianpf_portail.py", "relier", "--demande"])
        verifier("PF-H3 code de récupération : lien posé à l'avance jamais suivi (cible intacte)",
                 rc == 0 and open(temoin).read() == "INTACT", (rc, open(temoin).read()[:40]))
        # (c) effacer : un lien n'est que retiré, sa cible n'est jamais écrasée
        open(temoin, "w").write("INTACT")
        lien = os.path.join(P.DOSSIER, "lien-a-effacer")
        os.symlink(temoin, lien)
        P.effacer(lien)
        verifier("PF-H3 effacer() : cible d'un lien jamais écrasée", open(temoin).read() == "INTACT")
    essai("PF-H3", h3)

    # ================================================================ PF-M1 : demande hors du dossier du service
    def m1():
        A = action()
        dans = lambda f: os.path.abspath(f).startswith(os.path.abspath(P.DOSSIER) + os.sep)
        import importlib
        A2 = importlib.reload(A)   # constantes d'origine du service d'actions
        verifier("PF-M1 demande et code de récupération HORS du dossier du service du portail (agent et service d'actions)",
                 not dans(P.DEMANDE) and not dans(P.CODE_A_MONTRER)
                 and "/var/lib/ianpf/portail" not in A2.DEMANDE_PORTAIL and "/var/lib/ianpf/portail" not in A2.CODE_A_MONTRER,
                 (P.DEMANDE, A2.DEMANDE_PORTAIL, A2.CODE_A_MONTRER))
        remettre_a_zero()
        code, sel, cle = relie()
        deposer(cle, sel, {"ianpf.conf": CONF_INITIALE.encode(), "regles.json": b'{"x": 1}'}, age_s=40 * 86400)
        P.restaurer(code)
        emp = resume_montre().get("empreinte", "")
        P.ecrire_json(P.DEMANDE, {"action": "appliquer-restauration", "ancienne": False, "empreinte": emp, "t": time.time()})
        # le service du portail réécrit « sa » demande (ancien emplacement) : case des 30 jours forcée
        P.ecrire_json(os.path.join(P.DOSSIER, "demande.json"), {"action": "appliquer-restauration", "ancienne": True,
                                                                "empreinte": emp, "t": time.time()})
        avant = empreinte_etc()
        P.principal(["ianpf_portail.py", "appliquer-restauration", "--demande"])
        op = P.lire_etat().get("operation", {})
        verifier("PF-M1 case des 30 jours forcée par le service du portail : sans effet (confirmation_renforcee)",
                 op.get("resultat") == "confirmation_renforcee" and empreinte_etc() == avant, op)
    essai("PF-M1", m1)

    # ================================================================ PF-M2 : repli = avant-dernière seulement
    def m2():
        remettre_a_zero()
        maintenant = time.time()
        code, sel, cle = relie()
        clair10 = archive({"ianpf.conf": CONF_INITIALE.encode(), "qos.json": b'{"j": 10}'})
        blob10 = P.chiffrer(cle, sel, clair10, maintenant - 10 * 86400)
        P.ecrire_etat(dict(P.lire_etat(), derniere_sauvegarde=int(maintenant), sauvegarde_empreinte="0123456789abcdef",
                           sauvegarde_precedente={"quand": int(maintenant - 10 * 86400),
                                                  "empreinte": hashlib.sha256(clair10).hexdigest()[:16]}))
        deposer(cle, sel, {"ianpf.conf": CONF_INITIALE.encode(), "qos.json": b'{"j": 20}'}, age_s=20 * 86400)
        MODE["repli"] = True
        verifier("PF-M2 repli plus ancien que l'avant-dernière sauvegarde envoyée : refusé (sauvegarde_ancienne_repli)",
                 erreur_de(P.restaurer, code) == "sauvegarde_ancienne_repli")
        SAUVEGARDE["blob"] = blob10
        e = erreur_de(P.restaurer, code)
        avant = empreinte_etc()
        e2 = erreur_de(P.appliquer_restauration, False)
        verifier("PF-M2 repli = avant-dernière : ouverte, mais appliquée seulement avec la confirmation renforcée",
                 e == "aucune erreur" and e2 == "confirmation_renforcee" and empreinte_etc() == avant
                 and resume_montre().get("renforcee") is True, (e, e2))
    essai("PF-M2", m2)

    # ================================================================ PF-M3 : appliquer CE qui a été montré, code frais
    def m3():
        remettre_a_zero()
        code, sel, cle = relie()
        deposer(cle, sel, {"ianpf.conf": CONF_INITIALE.encode(), "qos.json": b'{"version": "A"}'})
        P.restaurer(code)
        emp_a = resume_montre().get("empreinte", "")
        deposer(cle, sel, {"ianpf.conf": CONF_INITIALE.encode(), "qos.json": b'{"version": "B"}'})
        P.restaurer(code)
        avant = empreinte_etc()
        e = erreur_de(P.appliquer_restauration, False, emp_a)
        verifier("PF-M3 proposition remplacée entre l'affichage et le clic : refus « restauration_changee », rien écrit",
                 e == "restauration_changee" and empreinte_etc() == avant, e)
        A = action()
        verifier("PF-M3 « appliquer_restauration » exige un code FRAIS",
                 "portail" in A.CODE_FRAIS and A.CODE_FRAIS["portail"]({"op": "appliquer_restauration"}) is True
                 and not A.CODE_FRAIS["portail"]({"op": "sauvegarder"}))
        remettre_a_zero({"autodefense/suspendue": b"", "autodefense/conf.json": b'{"actif": false}'})
        code, sel, cle = relie()
        deposer(cle, sel, {"ianpf.conf": CONF_INITIALE.encode(), "autodefense/conf.json": b'{"actif": true}'})
        P.restaurer(code)
        erreur_de(P.appliquer_restauration, False)
        verifier("PF-M3 interrupteur humain : autodefense/suspendue gardé, autodefense/conf.json inchangé",
                 lire("autodefense/suspendue") == b"" and lire("autodefense/conf.json") == b'{"actif": false}')
        g, m = texte("ui", "gabarits", "portail.html"), texte("ui", "modules", "portail.py")
        verifier("PF-M3 interface : empreinte du résumé dans le formulaire « Appliquer » et transmise",
                 'name="empreinte"' in g and "empreinte=empreinte" in m)
    essai("PF-M3", m3)

    # ================================================================ PF-M4 : ianpf-maj (adaptateur) pose unités et tmpfiles
    def m4():
        ad = os.path.join(RACINE, "bin", "ianpf-adapter")
        t = texte("bin", "ianpf-adapter")
        verifier("PF-M4 adaptateur : fichiers d'ajout du portail et du service d'actions, tmpfiles.d, try-restart",
                 "ianpf-portail.service.d" in t and "ianpf-action.service.d" in t and "tmpfiles.d" in t.lower()
                 and "try-restart" in t)
        if OUTILS:
            v = os.path.join(TMP, "version")
            shutil.rmtree(v, ignore_errors=True)
            os.makedirs(os.path.join(v, "bin"))
            os.makedirs(os.path.join(v, "etc-modeles"))
            shutil.copy(ad, os.path.join(v, "bin", "ianpf-adapter"))
            open(os.path.join(v, "etc-modeles", "apparmor-unbound-ianpf"), "w", newline="\n").write(
                "  /var/lib/ianpf/rpz-menaces-[0-9][0-9].zone r,\n")
            open(os.path.join(v, "bin", "ianpf-rpz-decouper"), "w", newline="\n").write(
                "for i in range(16): print('m%02d.ianpf' % i)\n")
            py = os.path.join(TMP, "py")
            os.makedirs(py, exist_ok=True)
            open(os.path.join(py, "python3"), "w", newline="\n").write('#!/bin/bash\nexec "%s" "$@"\n'
                                                                       % sys.executable.replace("\\", "/"))
            sd, tf = os.path.join(TMP, "sd"), os.path.join(TMP, "tmpfiles")
            env = dict(os.environ, IANPF_SYSTEMD_DIR=sd, IANPF_TMPFILES_DIR=tf, IANPF_ADAPTER_SANS_SYSTEMCTL="1",
                       IANPF_AA_PROFIL=os.path.join(TMP, "absent"), IANPF_CLE_LICENCES=os.path.join(TMP, "cle.pem"),
                       IANPF_RESTAURATION_DOSSIER=os.path.join(TMP, "rest-maj"),
                       # W-B8 / W-B3 (vérification de 732d921) : dossier du portail et manifestes dans l'essai
                       IANPF_VARLIB=os.path.join(TMP, "varlib-maj"), IANPF_ADAPTER_MANIFESTES=os.path.join(TMP, "manif-maj"))
            script = ('export PATH="$(cd "$1" && pwd):$PATH"; chmod +x "$1/python3"; bash "$2" essai'
                      if os.name != "nt" else 'export PATH="$(cd "$1" && pwd):$PATH"; bash "$2" essai')
            r = subprocess.run([BASH, "-c", script, "x", py.replace("\\", "/"),
                                os.path.join(v, "bin", "ianpf-adapter").replace("\\", "/")],
                               env=env, capture_output=True, text=True, timeout=120)
            f = lambda *x: open(os.path.join(*x), encoding="utf-8").read() if os.path.exists(os.path.join(*x)) else ""
            portail = f(sd, "ianpf-portail.service.d", "ianpf-restauration.conf")
            verifier("PF-M4 adaptateur joué : InaccessiblePaths (portail), ReadWritePaths (actions), tmpfiles.d posés",
                     r.returncode == 0 and "InaccessiblePaths=-" in portail and "ReadOnlyPaths=" in portail
                     and "ReadWritePaths=-" in f(sd, "ianpf-action.service.d", "ianpf-restauration.conf")
                     and " 0700 root root 1h" in f(tf, "ianpf-restauration.conf"), (r.returncode, r.stderr[-300:]))
        else:
            print("SAUTÉ PF-M4 adaptateur joué (bash absent)", flush=True)
        d = texte("bin", "ianpf-desinstaller")
        verifier("PF-M4 désinstallation : fichiers d'ajout de l'adaptateur retirés",
                 "ianpf-portail.service.d/ianpf-restauration.conf" in d and "ianpf-action.service.d/ianpf-restauration.conf" in d)
    essai("PF-M4", m4)

    # ================================================================ PF-M5 : MODE="production", BOX_IP="…" reconnus
    def m5():
        pf, ce = texte("bin", "ianpf-pare-feu"), texte("bin", "ianpf-certificats")
        mg = re.search(r"grep (-q|-Eq|-qE) '(\^MODE=[^']*)' \"\$CONF_FICHIER\"", pf)
        ms = re.search(r"sed -n '(s/\^\[\[:space:\]\]\*BOX_IP=[^']*)' \"\$ETC/ianpf.conf\"", ce)
        verifier("PF-M5 lecteurs trouvés (ianpf-pare-feu : MODE ; ianpf-certificats : BOX_IP)", bool(mg and ms))
        if not (mg and ms):
            return
        if not OUTILS:
            print("SAUTÉ PF-M5 exécution grep/sed (outils absents)", flush=True)
            return
        conf = os.path.join(TMP, "conf-restauree")
        open(conf, "w", newline="\n").write('MODE="production"\nBOX_IP="192.0.2.7"\n')
        g = lancer([GREP, "-E" if "E" in mg.group(1) else "-G", "-q", "-f", fichier_motif(mg.group(2)), conf])
        s = lancer([SED, "-n", "-f", fichier_motif(ms.group(1)), conf])
        verifier("PF-M5 ianpf-pare-feu reconnaît MODE=\"production\" (forme réécrite par la restauration)", g.returncode == 0)
        verifier("PF-M5 ianpf-certificats lit BOX_IP=\"192.0.2.7\"", s.stdout.strip() == "192.0.2.7", s.stdout)
        open(conf, "w", newline="\n").write('MODE=production\nBOX_IP=192.0.2.7\n')
        g = lancer([GREP, "-E" if "E" in mg.group(1) else "-G", "-q", "-f", fichier_motif(mg.group(2)), conf])
        s = lancer([SED, "-n", "-f", fichier_motif(ms.group(1)), conf])
        verifier("PF-M5 forme sans guillemets toujours lue", g.returncode == 0 and s.stdout.strip() == "192.0.2.7")
    essai("PF-M5", m5)

    # ================================================================ PF-M6 : liste blanche, contrôle de valeur
    def m6():
        remettre_a_zero()
        code, sel, cle = relie()
        conf = CONF_INITIALE.replace("MAJ_DEPOT=editeur/ianpf", "MAJ_DEPOT=pirate/depot") + \
            "CONTOURNEMENT=non\nSSH_CLES_SEULES=non\n"
        deposer(cle, sel, {"ianpf.conf": conf.encode()})
        P.restaurer(code)
        erreur_de(P.appliquer_restauration, False)
        lu = C.lire_conf()
        # V-M3 (vérification de 937cc39) : CONTOURNEMENT et SSH_CLES_SEULES touchent la sécurité : valeur LOCALE gardée
        # (absente ici), jamais celle de l'archive
        verifier("PF-M6 / V-M3 CONTOURNEMENT et SSH_CLES_SEULES de l'archive NON repris (valeur locale) ; MAJ_DEPOT de "
                 "CETTE installation gardé",
                 lu.get("CONTOURNEMENT") is None and lu.get("SSH_CLES_SEULES") is None and lu.get("MAJ_DEPOT") == "editeur/ianpf",
                 {k: lu.get(k) for k in ("CONTOURNEMENT", "SSH_CLES_SEULES", "MAJ_DEPOT")})
        remettre_a_zero()
        code, sel, cle = relie()
        deposer(cle, sel, {"ianpf.conf": (CONF_INITIALE + "CONTOURNEMENT=peut-etre\nSSH_CLES_SEULES=x/y\n").encode()})
        P.restaurer(code)
        r = resume_montre()
        verifier("PF-M6 valeurs hors du domaine du lecteur refusées et signalées",
                 {"CONTOURNEMENT", "SSH_CLES_SEULES"} <= set(r.get("refusees") or []), r.get("refusees"))
        cles = set()
        for f in os.listdir(os.path.join(RACINE, "bin")):
            p = os.path.join(RACINE, "bin", f)
            if ".bak" in f or not os.path.isfile(p):
                continue
            t = open(p, encoding="utf-8", errors="replace").read()
            for motif in (r"""reglage\(\s*["']([A-Z][A-Z0-9_]+)["']""", r"\breglage\s+([A-Z][A-Z0-9_]+)\b",
                          r"\blire_conf\s+([A-Z][A-Z0-9_]+)\b"):
                cles |= set(re.findall(motif, t))
        manque = sorted(k for k in cles if k not in P.CONF_CONNUES)
        verifier("PF-M6 liste blanche : toutes les clés lues par reglage(\"…\") et lire_conf … dans bin/", not manque, manque)
    essai("PF-M6", m6)

    # ================================================================ PF-M8 : service du portail, état des autres en lecture seule
    def m8():
        bloc = texte("install.sh").split("cat > $UNITS/ianpf-portail.service <<EOF", 1)[-1].split("\nEOF", 1)[0]
        ro = " ".join(l for l in bloc.splitlines() if l.startswith("ReadOnlyPaths="))
        rw = [l for l in bloc.splitlines() if l.startswith("ReadWritePaths=")]
        # V-M1 (vérification de 937cc39) : liste d'AUTORISATION (tout /var/lib/ianpf en lecture seule, sauf portail/)
        autorisation = "/var/lib/ianpf" in ro.replace("ReadOnlyPaths=", " ").split() \
            and rw == ["ReadWritePaths=/var/lib/ianpf/portail"]
        manque = [] if autorisation else [d for d in ("categories", "assistance", "maj", "vpn", "postes", "rpz-menaces.zone")
                                          if "/var/lib/ianpf/" + d not in ro]
        verifier("PF-M8 service du portail : état des autres composants root en lecture seule", not manque, manque)
    essai("PF-M8", m8)

    # ================================================================ basses
    def b1():
        remettre_a_zero()
        code, sel, cle = relie()
        deposer(cle, sel, {"ianpf.conf": (CONF_INITIALE + "# note NETNS=pirate\n# autre\u0085X=1\n").encode("utf-8")})
        P.restaurer(code)
        erreur_de(P.appliquer_restauration, False)
        c = open(os.path.join(ETC, "ianpf.conf"), encoding="utf-8").read()
        verifier("PF-B1 aucun séparateur de ligne Unicode recopié dans ianpf.conf",
                 not any(x in c for x in (" ", " ", "\u0085")), repr(c[-80:]))
        cc = texte("bin", "ianpf-crowdsec-console").split("def netns", 1)[1].split("\ndef ", 1)[0]
        verifier("PF-B1 ianpf-crowdsec-console : NETNS lu ligne par « \\n » (plus de splitlines())", "splitlines()" not in cc)
    essai("PF-B1", b1)

    def b2():
        A = action()
        remettre_a_zero()
        relie()
        A.unite_active = lambda u: False
        A.deposer_demande = A.__dict__.get("deposer_demande_vrai", A.deposer_demande)
        import importlib
        vrai = importlib.reload(A)
        vrai.CONF_PORTAIL, vrai.ETAT_PORTAIL = P.CONF_PORTAIL, P.ETAT_P
        vrai.DEMANDE_PORTAIL, vrai.DOSSIER_PORTAIL = P.DEMANDE, P.DOSSIER
        vrai.unite_active = lambda u: False
        vrai.lancer_unite = lambda *a, **k: False
        try:
            vrai.a_portail({"op": "restaurer", "code": "A" * 30})
        except Exception:
            pass
        verifier("PF-B2 lancement en échec : demande (code de récupération) effacée aussitôt", not os.path.exists(P.DEMANDE))
    essai("PF-B2", b2)

    def b3():
        sys.path.insert(0, os.path.join(RACINE, "ui"))
        try:
            import ianpf_ui as U
        except Exception as e:   # interface non importable ici : contrôle du texte seulement
            src = texte("ui", "ianpf_ui.py").split("def session(req)", 1)[1].split("\ndef ", 1)[0]
            verifier("PF-B3 session() purge le formulaire mis de côté (texte, %s)" % type(e).__name__,
                     "attente" in src and "ATTENTE_VIE" in src)
            return

        class Req:
            def __init__(self, chemin, methode="GET"):
                self.method, self.cookies, self.query_params = methode, {"ianpf_s": "jeton-essai"}, {}
                self.url = type("U", (), {"path": chemin})()
        U.SESSIONS["jeton-essai"] = {"exp": time.time() + 3600, "vu": time.time(), "csrf": "c",
                                     "attente": {"chemin": "/portail/restaurer", "t": time.time() - U.ATTENTE_VIE - 5,
                                                 "f": {"code": "A" * 30}}}
        U.session(Req("/confirmer"))
        verifier("PF-B3 formulaire mis de côté (code de récupération) purgé après sa durée de reprise",
                 "attente" not in U.SESSIONS["jeton-essai"])
        U.SESSIONS["jeton-essai"]["attente"] = {"chemin": "/portail/restaurer", "t": time.time(), "f": {"code": "A" * 30}}
        U.session(Req("/confirmer"))
        garde = "attente" in U.SESSIONS["jeton-essai"]
        U.session(Req("/tableau"))
        verifier("PF-B3 gardé pour la saisie du code, purgé dès l'affichage d'une autre page",
                 garde and "attente" not in U.SESSIONS["jeton-essai"])
    essai("PF-B3", b3)

    def b4():
        remettre_a_zero()
        code, sel, cle = relie()
        clair = archive({"ianpf.conf": CONF_INITIALE.encode(), "qos.json": b'{"b4": 1}'})
        prop = {"t": time.time() + 3600, "quand": int(time.time()), "empreinte": hashlib.sha256(clair).hexdigest(),
                "renforcee": False, "clair": base64.b64encode(clair).decode()}
        P.ecrire_json(P.PROPOSITION, prop)
        verifier("PF-B4 proposition datée dans le futur (horloge reculée) : refusée",
                 erreur_de(P.appliquer_restauration, False) == "restauration_expiree")
        prop.update(t=time.time() - 1200, quand=int(time.time() - 30 * 86400 - 600))
        P.ecrire_json(P.PROPOSITION, prop)
        e = erreur_de(P.appliquer_restauration, False)
        verifier("PF-B4 30 jours franchis entre « Restaurer » et « Appliquer » : décision de l'ouverture gardée",
                 e == "aucune erreur" and lire("qos.json") == b'{"b4": 1}', e)
    essai("PF-B4", b4)

    def b5():
        remettre_a_zero()
        clair = archive({"ianpf.conf": CONF_INITIALE.encode()}, pax={"comment": "x" * (40 * 1024 * 1024)})
        verifier("PF-B5 archive dont le clair décompressé dépasse la borne (en-tête étendu de 40 Mio) : archive_invalide",
                 erreur_de(P.lire_archive, clair) == "archive_invalide")
        A = action()
        pr = [getattr(A, n, ()) for n in ("PROPRIETES_RESTAURATION_OUVRIR", "PROPRIETES_RESTAURATION_APPLIQUER")]
        verifier("PF-B5 unités d'opération : MemoryMax, NoNewPrivileges, ProtectHome, PrivateTmp",
                 all(any(x.startswith("MemoryMax=") for x in p) and "NoNewPrivileges=yes" in p and "ProtectHome=yes" in p
                     and "PrivateTmp=yes" in p for p in pr), pr)
    essai("PF-B5", b5)

    def b6():
        remettre_a_zero()
        relie(etat={"options": [], "operation": 3, "propositions": "x", "statut": ["relie"]})
        A = action()
        e = A.a_portail_etat({})["etat"]
        verifier("PF-B6 état du portail relayé avec son type (options, opération, propositions : dictionnaires)",
                 all(isinstance(e.get(k, {}), dict) for k in ("options", "operation", "propositions"))
                 and isinstance(e.get("statut", ""), str), e)
    essai("PF-B6", b6)

    def b7():
        remettre_a_zero()
        code, sel, cle = relie()
        clair = archive({"ianpf.conf": CONF_INITIALE.encode(), "qos.json": b'{"b7": 1}'}, mode=0o755)
        SAUVEGARDE["blob"] = P.chiffrer(cle, sel, clair, time.time())
        P.restaurer(code)
        modes = []
        vrai = os.open

        def espion(chemin, flags, mode=0o777, **k):
            if str(chemin).endswith("qos.json.partiel"):
                modes.append(mode)
            return vrai(chemin, flags, mode, **k)
        os.open = espion
        try:
            e = erreur_de(P.appliquer_restauration, False)
        finally:
            os.open = vrai
        verifier("PF-B7 nouveau fichier créé en 0600 (jamais les droits 0755 de l'archive)",
                 e == "aucune erreur" and modes == [0o600], (e, [oct(m) for m in modes]))
    essai("PF-B7", b7)

    def b8():
        d, ins = texte("bin", "ianpf-desinstaller"), texte("install.sh")
        verifier("PF-B8 désinstallation : copie d'avant restauration gardée DITE à l'administrateur",
                 bool(re.search(r'echo "[^"\n]*avant-restauration\.tar\.gz', d)))
        verifier("PF-B8 tmpfiles.d : filet du nettoyage QUOTIDIEN (commentaire exact)", "NETTOYAGE QUOTIDIEN" in ins)
    essai("PF-B8", b8)
finally:
    SRV.shutdown()
    shutil.rmtree(TMP, ignore_errors=True)
print("Bilan : %d réussis, %d échoués." % tuple(OK))
sys.exit(1 if OK[1] else 0)
