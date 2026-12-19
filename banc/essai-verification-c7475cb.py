#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE des correctifs de la VÉRIFICATION INDÉPENDANTE de c7475cb (17/12/2026,
# revue-securite-171226/verification-c7475cb.md). Chaque contrôle ÉCHOUE sur c7475cb et PASSE après ; les contrôles
# marqués [root] ne se jouent que sous root Linux (setpriv, unshare : compte « nobody », espace de montage privé :
# rien du système touché).
#   AB-M1  ianpf-verif-droits : prises de Samba (msg.sock) élaguées, partages du banc hors de /var/lib/ianpf ;
#          toute autre prise ou dossier ouvert à tous reste une dérive
#   AB-B1  file des isolements en attente : reste de purge jugé aussi par son âge, libération appliquée aux fiches
#          lues, mémoire gardée si la lecture n'est pas sûre, réécriture en une écriture, historique en attente (AA-B3)
#   AB-B2  propriétaires (liste fermée des dossiers des comptes), fichier de root ouvert au groupe, contrôle quotidien
#   AB-B3  « root exigé » : ianpf_assistance, ianpf-crowdsec-console, ianpf-rpz-decouper (+ masquer-verrous,
#          rpz-valider en écriture) ; programmes Python de bin/ énumérés par leur première ligne
#   AB-B4  garde : témoins du produit « passager », « domaines » dans le sens de etat.json
#   AB-B5/AB-B6  preuves : R1 cartes allumées, R8 jamais vert sans capture lue, veille arrêtée avant le DHCP ;
#          C des postes comparé après la remise, règle 8444 retrouvée par son commentaire ; remise limitée aux
#          objets de la preuve (noms relevés avant/après), jamais ce qu'un vrai service a écrit
#   AA-B4  ianpf-stats : écriture réduite à /var/lib/ianpf/stats (migration par lien dur, retour arrière sûr)
#   python3 -I banc/essai-verification-c7475cb.py [racine]
#   (racine : par défaut le dépôt ; rejouer sur l'ANCIEN code (git archive c7475cb) : doit échouer)
# Code de sortie 0 = tout passe.
# Licence : GPL-3.0-or-later
import asyncio, copy, importlib.util, json, os, re, shutil, subprocess, sys, tempfile, time, types

try:
    import cryptography  # noqa: F401
except ImportError:
    print("SAUTÉ (python3-cryptography absent) : essai non joué")
    sys.exit(77)
ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.dirname(ICI)
AGENT = os.path.join(RACINE, "agent")
BASH = shutil.which("bash")
TMP = tempfile.mkdtemp(prefix="ianpf-verification-c7475cb-")
ETC = os.path.join(TMP, "etc")
VAR = os.path.join(TMP, "var")
for d in (os.path.join(VAR, "portail"), ETC, os.path.join(TMP, "dhcp")):
    os.makedirs(d)
for k in [k for k in os.environ if k.startswith("IANPF_")]:
    os.environ.pop(k, None)
os.environ.update(IANPF_CONF=os.path.join(ETC, "ianpf.conf"), IANPF_ETC=ETC, IANPF_VAR=VAR,
                  IANPF_JOURNAUX=os.path.join(TMP, "log"), IANPF_PORTAIL_CONF=os.path.join(ETC, "portail.json"),
                  IANPF_PORTAIL_DOSSIER=os.path.join(VAR, "portail"), IANPF_PORTAIL_SANS_SYSTEMCTL="1",
                  IANPF_EVTS=os.path.join(VAR, "evenements.jsonl"), IANPF_ETAT=os.path.join(VAR, "etat.json"),
                  IANPF_VERROU=os.path.join(VAR, ".verrou"), IANPF_INVENTAIRE=os.path.join(VAR, "inventaire.json"),
                  IANPF_RESTAURATION_DOSSIER=os.path.join(TMP, "restauration"),
                  IANPF_ASSISTANCE_DOSSIER=os.path.join(VAR, "assistance"), IANPF_ASSISTANCE_SANS_UNITES="1",
                  IANPF_EVTS_PORTAIL_IMPORT=os.path.join(VAR, "portail", "evenements-service.jsonl"),
                  IANPF_ADRESSES=os.path.join(VAR, "adresses.json"), IANPF_NOMS=os.path.join(VAR, "noms.json"),
                  IANPF_RESEAU=os.path.join(ETC, "reseau-absent.json"),
                  IANPF_DETECTIONS=os.path.join(VAR, "adresses-detections.json"),
                  IANPF_SWITCH_ETAT=os.path.join(VAR, "switch-ports.json"), IANPF_DHCP_DIR=os.path.join(TMP, "dhcp"),
                  IANPF_CONF_DNSMASQ=os.path.join(ETC, "dnsmasq-ianpf.conf"),
                  IANPF_NOMS_LOCAUX=os.path.join(ETC, "unbound-noms-locaux.conf"))
CONF_LOCALE = 'MODE="banc"\nNETNS=rp-box\nBOX_RESEAU="192.168.1.0/24"\nBOX_IP="192.168.1.2"\nPASSERELLE="192.168.1.1"\n'
open(os.path.join(ETC, "ianpf.conf"), "w", encoding="utf-8", newline="\n").write(CONF_LOCALE)
sys.path.insert(0, AGENT)
sys.path.insert(0, os.path.join(RACINE, "ui"))
import ianpf_variables as VV      # noqa: E402
import ianpf_commun as C          # noqa: E402
import ianpf_portail as P         # noqa: E402

ROOT_LINUX = os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0 \
    and all(shutil.which(x) for x in ("setpriv", "unshare", "mount", "timeout"))
OK = [0, 0]
try:
    sys.stdout.reconfigure(errors="replace")
except (AttributeError, ValueError):
    pass


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK    " if cond else "ECHEC ") + nom + ("" if cond else " — " + str(detail)[:600]), flush=True)


def essai(nom, f):
    try:
        f()
    except Exception as e:
        verifier(nom, False, "exception %s : %s" % (type(e).__name__, e))


def texte(*rel):
    try:
        return open(os.path.join(RACINE, *rel), encoding="utf-8").read()
    except OSError:
        return ""


class Remplacer:
    def __init__(self, mod, **v):
        self.mod, self.v, self.avant = mod, v, {}

    def __enter__(self):
        for k, x in self.v.items():
            self.avant[k] = getattr(self.mod, k, None) if hasattr(self.mod, k) else Remplacer
            setattr(self.mod, k, x)
        return self

    def __exit__(self, *a):
        for k, x in self.avant.items():
            if x is Remplacer:
                delattr(self.mod, k)
            else:
                setattr(self.mod, k, x)


class EuidFaux:
    """os.geteuid simulé (compte non root), sur Windows aussi (l'attribut est ajouté puis retiré)."""
    def __init__(self, euid=65534):
        self.euid = euid

    def __enter__(self):
        self.avant = getattr(os, "geteuid", None)
        os.geteuid = lambda: self.euid
        return self

    def __exit__(self, *a):
        if self.avant is None:
            del os.geteuid
        else:
            os.geteuid = self.avant


def charger_garde():
    spec = importlib.util.spec_from_file_location("garde_hd_essai10", os.path.join(RACINE, "banc", "garde-hors-dossier.py"))
    g = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(g)
    return g


# copie du code lisible par « nobody » (contrôles [root])
COPIE = None


def copie_lisible():
    global COPIE
    if COPIE is None:
        COPIE = tempfile.mkdtemp(prefix="ianpf-c7475cb-code-")
        for d in ("agent", "bin", "ui"):
            shutil.copytree(os.path.join(RACINE, d), os.path.join(COPIE, d),
                            ignore=shutil.ignore_patterns("*.bak*", "__pycache__", "*.tmp*"))
        for r, ds, fs in os.walk(COPIE):
            os.chmod(r, 0o755)
            for f in fs:
                os.chmod(os.path.join(r, f), 0o755)
        os.chmod(COPIE, 0o755)
    return COPIE


def espace_prive(script, delai=900):
    """[root] script sh joué dans un espace de montage PRIVÉ : /etc/ianpf, /var/lib/ianpf, /run/ianpf (s'ils
    existent) en mémoire (root, 0755), /opt/ianpf = la copie du code essayé. Rien du système n'est touché."""
    c = copie_lisible()
    pre = ('set -u; for d in /etc/ianpf /var/lib/ianpf /run/ianpf; do [ -d "$d" ] && mount -t tmpfs -o mode=755 none "$d"; '
           'done; [ -d /opt/ianpf ] || { mount -t tmpfs -o mode=755 none /opt && mkdir /opt/ianpf; }; '
           'mount --bind "%s" /opt/ianpf; ' % c)
    # 19/12 (construction sur un serveur SANS produit installé) : dossier absent = « [ -d ] » faux = pas de tmpfs, et
    # le script écrivait dans le VRAI /var/lib/ianpf (garde hors dossier : REFUS). Dossier absent : créé VIDE le temps
    # de l'essai (point de montage), en mémoire dans l'espace privé, puis retiré s'il est resté vide.
    crees = []
    for d in ("/etc/ianpf", "/var/lib/ianpf", "/run/ianpf"):
        if not os.path.isdir(d):
            os.mkdir(d, 0o755)
            crees.append(d)
    try:
        r = subprocess.run(["unshare", "-m", "--propagation", "private", "sh", "-c", pre + script], capture_output=True,
                           text=True, timeout=delai, encoding="utf-8", errors="replace")
    finally:
        for d in reversed(crees):
            try:
                os.rmdir(d)
            except OSError:
                pass
    return r.returncode, r.stdout, r.stderr


NOBODY = "setpriv --reuid=65534 --regid=65534 --clear-groups env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/tmp"


# ================================================================ AB-M1 : fausses dérives (banc, Samba)
def verif_droits(R, env=None):
    e = dict(os.environ, IANPF_DROITS_RACINE=R, IANPF_DROITS_UID_ROOT="0",
             IANPF_DROITS_UTILISATEURS="ianpf-ui=65534 ianpf-ia=65533 ianpf-postes=65532",
             # AC-B5 (vérification de a68fa54) : groupe des dossiers de service jugé aussi
             IANPF_DROITS_GROUPES="root=0 ianpf-ui=65534 ianpf-ia=65533 ianpf-postes=65532")
    e.update(env or {})
    r = subprocess.run([BASH, os.path.join(RACINE, "bin", "ianpf-verif-droits")] + (["--evenement"] if env and env.get("_EV") else []),
                       capture_output=True, text=True, timeout=120, env=e)
    return r.returncode, [l for l in r.stdout.splitlines() if l.startswith("DERIVE") and ("/var/lib/ianpf" in l or "/run/ianpf" in l)]


def arbre():
    R = tempfile.mkdtemp(prefix="ianpf-droits-c7-")
    os.makedirs(os.path.join(R, "etc", "ianpf"))
    for d in ("var/lib/ianpf", "run/ianpf"):
        os.makedirs(os.path.join(R, d))
        os.chmod(os.path.join(R, d), 0o751 if "var" in d else 0o750)
    return R


def ab_m1():
    banc = {f: texte("banc", f) for f in ("machines.sh", "smb-banc.conf", "preuves.sh", "preuve-ia-autonome.sh", "simu-rancon.sh")}
    restes = [f for f, t in banc.items() if re.search(r"/var/lib/ianpf/banc-(partage|smb)", t)]
    verifier("AB-M1 banc : partages simulés (777/666) et état privé des Samba du banc HORS de /var/lib/ianpf",
             not restes and "/var/lib/ianpf-banc/banc-partage" in banc["machines.sh"], restes)
    vd = texte("bin", "ianpf-verif-droits")
    verifier("AB-M1 ianpf-verif-droits : SEUL le dossier des prises de smbd (smb-sauvegardes/private/msg.sock) est élagué",
             '/var/lib/ianpf/smb-sauvegardes/private/msg.sock"' in vd and vd.count("-prune") >= 3)
    if not ROOT_LINUX:
        print("SAUTÉ [root] ianpf-verif-droits sur arborescences d'essai (prises, 777) : hors root Linux", flush=True)
        return
    import socket
    res = {}
    for cas in ("samba", "prise-ailleurs", "dossier-777"):
        R = arbre()
        v = os.path.join(R, "var", "lib", "ianpf")
        if cas == "samba":
            p = os.path.join(v, "smb-sauvegardes", "private", "msg.sock")
            os.makedirs(p)
            os.chmod(os.path.dirname(p), 0o700)
            os.chmod(p, 0o700)
            s = socket.socket(socket.AF_UNIX)
            s.bind(os.path.join(p, "4242"))
            os.chmod(os.path.join(p, "4242"), 0o777)
        elif cas == "prise-ailleurs":
            s = socket.socket(socket.AF_UNIX)
            s.bind(os.path.join(R, "run", "ianpf", "action.sock"))
            os.chmod(os.path.join(R, "run", "ianpf", "action.sock"), 0o777)
        else:
            os.makedirs(os.path.join(v, "banc-partage"))
            os.chmod(os.path.join(v, "banc-partage"), 0o777)
        res[cas] = verif_droits(R)[1]
        shutil.rmtree(R, ignore_errors=True)
    verifier("[root] AB-M1 prise de smbd ouverte à tous dans private/msg.sock (dossier 0700) : AUCUNE dérive",
             res["samba"] == [], res["samba"])
    verifier("[root] AB-M1 prise ouverte à tous AILLEURS (/run/ianpf/action.sock 0777) et dossier 777 : DÉRIVE (rien d'autre élagué)",
             any("action.sock" in l for l in res["prise-ailleurs"]) and any("banc-partage" in l for l in res["dossier-777"]), res)


essai("AB-M1", ab_m1)


# ================================================================ AB-B2 : propriétaires, fichiers de root, contrôle quotidien
def ab_b2():
    vd = texte("bin", "ianpf-verif-droits")
    verifier("AB-B2 dernière ligne : les TROIS racines jugées (/etc/ianpf, /var/lib/ianpf, /run/ianpf)",
             "== droits de /etc/ianpf, /var/lib/ianpf, /run/ianpf :" in vd and "droits de /etc/ianpf, /var/lib/ianpf, /run/ianpf en fin" in texte("banc", "batterie.sh"))
    unite = texte("etc", "ianpf-verif-droits.service")
    ag = texte("agent", "ianpf_agent.py")
    i = ag.find("if C.purge_due():")
    verifier("AB-B2 contrôle QUOTIDIEN : unité ianpf-verif-droits.service (--evenement), lancée par son minuteur, "
             "posée par install.sh ET ianpf-adapter (box mise à jour)",
             "ianpf-verif-droits --evenement" in unite
             # AC-M1 (vérification de a68fa54) : lancé par un MINUTEUR (l'agent, systemd masqué, ne le pouvait pas)
             and "ianpf-verif-droits.timer" in texte("install.sh") and "ianpf-verif-droits" not in re.sub(r"(?m)^\s*#.*$", "", ag)
             and "ianpf-verif-droits.service" in texte("install.sh") and "ianpf-verif-droits.service" in texte("bin", "ianpf-adapter")
             and "msg.droits_derive" in vd)
    manque = []
    for f in sorted(os.listdir(os.path.join(RACINE, "ui", "langues"))):
        if f.endswith(".json") and ".bak" not in f:
            if not json.loads(texte("ui", "langues", f)).get("msg.droits_derive"):
                manque.append(f)
    verifier("AB-B2 évènement « msg.droits_derive » dans les 24 langues", not manque and len(
        [f for f in os.listdir(os.path.join(RACINE, "ui", "langues")) if f.endswith(".json") and ".bak" not in f]) == 24, manque)
    if not ROOT_LINUX:
        print("SAUTÉ [root] AB-B2 propriétaires et fichiers de root ouverts au groupe : hors root Linux", flush=True)
        return
    R = arbre()
    v = os.path.join(R, "var", "lib", "ianpf")
    for d, u in (("ia", 65533), ("postes", 65532), ("maj/depot", 65534), ("maj/recu", 65534)):
        os.makedirs(os.path.join(v, d))
        os.chown(os.path.join(v, d), u, u)
        open(os.path.join(v, d, "x"), "w").close()
        os.chown(os.path.join(v, d, "x"), u, u)
        os.chmod(os.path.join(v, d), 0o750 if d == "postes" else 0o700)   # AC-B5 : modes du produit, jugés
    os.chmod(os.path.join(v, "maj"), 0o750)
    bon = verif_droits(R)[1]
    open(os.path.join(v, "etat.json"), "w").close()
    os.chmod(os.path.join(v, "etat.json"), 0o660)
    os.makedirs(os.path.join(v, "autre"))
    os.chown(os.path.join(v, "autre"), 65534, 65534)
    os.chown(os.path.join(v, "ia", "x"), 65534, 65534)      # contenu de ia/ à un AUTRE compte que ianpf-ia
    evts = os.path.join(TMP, "evts-droits.jsonl")
    rc, mauvais = verif_droits(R)
    rc2, _ = verif_droits(R, {"_EV": "1", "IANPF_EVTS": evts, "IANPF_ETAT": os.path.join(TMP, "e-droits.json"),
                              "IANPF_VERROU": os.path.join(TMP, ".verrou-droits")})
    shutil.rmtree(R, ignore_errors=True)
    verifier("[root] AB-B2 dossiers des comptes de service à leur compte (ia, postes, maj/depot, maj/recu) : conformes",
             bon == [], bon)
    attendu = ("etat.json : fichier de root inscriptible par son groupe", "/autre : propriétaire uid=65534", "/ia/x : propriétaire uid=65534")
    verifier("[root] AB-B2 fichier de root en 0660, dossier à un compte hors liste, contenu de ia/ à un autre compte : DÉRIVES",
             rc == 1 and all(any(a in l for l in mauvais) for a in attendu), (rc, mauvais))
    ev = open(evts, encoding="utf-8").read() if os.path.exists(evts) else ""
    verifier("[root] AB-B2 --evenement : une dérive est versée au journal (« important », msg.droits_derive, chemins)",
             rc2 == 1 and "msg.droits_derive" in ev and re.search(r'"n": "?([3-9]|[1-9][0-9])\b', ev) is not None, (rc2, ev[-300:]))


essai("AB-B2", ab_b2)


# ================================================================ AB-B1 (+ AA-M3 variantes, AA-B3 historique)
ETAT_VIDE = {"isolees": {}, "bannies": {}, "historique": [], "domaines": {}, "bans_ia": []}


def remettre_etat():
    C._EN_ATTENTE.clear()
    C._HORS_FICHIER.clear()
    for f in os.listdir(VAR):
        p = os.path.join(VAR, f)
        if f.startswith("isolements-attente.jsonl"):
            if os.path.isdir(p):
                os.rmdir(p)
            else:
                os.remove(p)
    C.sauver_etat(copy.deepcopy(ETAT_VIDE))


def ab_b1():
    f = C._attente_fichier()
    maintenant = time.time()
    fiche = {"ts": maintenant - 100, "jusqu": 0, "raison": "essai", "auteur": "ia", "mac": ""}
    # a) reste d'une purge dont le NUMÉRO est repris par un processus vivant (ici : le parent), vieux de 2 min
    remettre_etat()
    vivant = os.getppid()
    reste = f + ".purge-%d" % vivant
    open(reste, "w", encoding="utf-8").write(json.dumps({"ip": "192.168.1.71", "fiche": fiche}) + "\n")
    os.utime(reste, (maintenant - 120, maintenant - 120))
    C.sauver_etat(copy.deepcopy(ETAT_VIDE))
    verifier("AB-B1 reste « .purge-<pid> » d'un numéro REPRIS par un processus vivant, vieux de 2 min : absorbé puis retiré "
             "(jugé par son âge)", not os.path.exists(reste) and "192.168.1.71" in C._attente_lire(),
             (os.path.exists(reste), C._attente_lire()))
    # b) deux restes : la libération dans l'un, la fiche (plus ancienne) dans l'autre, lus dans l'ordre des noms
    remettre_etat()
    open(f + ".purge-1000", "w", encoding="utf-8").write(json.dumps({"ip": "192.168.1.72", "libere": True, "t": maintenant - 10}) + "\n")
    open(f + ".purge-200", "w", encoding="utf-8").write(json.dumps({"ip": "192.168.1.72", "fiche": fiche}) + "\n")
    e = C.charger_etat()
    verifier("AB-B1 libération dans un reste, fiche plus ANCIENNE dans un autre (lu après) : jamais réinjectée",
             "192.168.1.72" not in e["isolees"], e["isolees"].get("192.168.1.72"))
    for x in (".purge-1000", ".purge-200"):
        os.remove(f + x)
    # c) mémoire gardée quand la lecture du fichier n'est PAS sûre (fichier illisible : ici un dossier à sa place)
    remettre_etat()
    C._EN_ATTENTE["192.168.1.73"] = dict(fiche)
    os.mkdir(f)
    e = C.charger_etat()
    os.rmdir(f)
    verifier("AB-B1 fichier d'attente ILLISIBLE : la fiche en mémoire est gardée (dernier recours), réinjectée",
             "192.168.1.73" in e["isolees"] and "192.168.1.73" in C._EN_ATTENTE, (e["isolees"].keys(), C._EN_ATTENTE.keys()))
    # d) réécriture de la purge : UNE ouverture et UN fsync
    remettre_etat()
    for k in range(5):
        C._attente_noter("192.168.1.%d" % (80 + k), dict(fiche))
    appels = [0]
    vrai = os.fsync

    def compte(fd):
        appels[0] += 1
        return vrai(fd)
    os.fsync = compte
    try:
        C._attente_purger({})
    finally:
        os.fsync = vrai
    verifier("AB-B1 purge : 5 isolements restants réécrits en UNE écriture durable (1 fsync, avant : 1 par ligne)",
             appels[0] == 1 and len(C._attente_lire()) == 5, (appels[0], len(C._attente_lire())))
    # e) AA-B3 : l'entrée d'historique (plafond des isolements automatiques) suit la fiche en attente
    remettre_etat()
    h = {"ts": maintenant - 50, "auteur": "ia", "ip": "192.168.1.90", "force": "forte", "mac": "", "non_approuve": False}
    C._attente_noter("192.168.1.90", dict(fiche, ts=maintenant - 50, _hist=h))
    e = C.charger_etat()
    verifier("AA-B3 historique : l'entrée d'un isolement en attente revient dans « historique » (plafond juste), "
             "jamais dans la fiche", any(x.get("ip") == "192.168.1.90" and x.get("ts") == h["ts"] for x in e["historique"])
             and "_hist" not in e["isolees"].get("192.168.1.90", {"_hist": 1}), (e["historique"], e["isolees"].get("192.168.1.90")))
    s = texte("agent", "ianpf_commun.py")
    verifier("AA-B3 isoler() : la fiche mise en attente porte son entrée d'historique",
             '_hist=etat["historique"][-1]' in s)
    verifier("vu en passant : cache des réseaux internes jamais « vide » au démarrage (t = -inf)",
             C._INTERNES_CACHE.get("t") == float("-inf"), C._INTERNES_CACHE)
    remettre_etat()


essai("AB-B1", ab_b1)


# ================================================================ AB-B3 : root exigé (oublis, énumération Python)
BIN_PY_EXCLUS = {"ianpf-maj-fenetre": "masque des unités pour la durée, verrous de dpkg : rien sous les trois racines"}


def ab_b3():
    s = texte("agent", "ianpf_assistance.py")
    i = s.find("def principal(")
    k = s.find('if cmd == "inscrire"', i)
    verifier("AB-B3 ianpf_assistance : « root exigé » avant les sous-commandes de root (demon, verifier-journal, "
             "controler : sans root)", i > 0 and "exiger_root(" in s[i:k] and s.find('cmd == "demon"', i) < s.find("exiger_root(", i))
    manque = []
    for n in sorted(os.listdir(os.path.join(RACINE, "bin"))):
        p = os.path.join(RACINE, "bin", n)
        if ".bak" in n or ".tmp" in n or not os.path.isfile(p) or n in BIN_PY_EXCLUS:
            continue
        if "python" in open(p, encoding="utf-8", errors="replace").readline() and not re.search(
                r"^(?!\s*def )[^#\n]*\bexiger_root\(", texte("bin", n), re.M):   # AC-B9 : un APPEL, pas la définition seule
            manque.append(n)
    verifier("AB-B3 programmes PYTHON de bin/ énumérés par leur première ligne : tous gardés (« root exigé »), "
             "sauf exclusions motivées", not manque, manque)
    if not ROOT_LINUX:
        print("SAUTÉ [root] AB-B3 programmes lancés sous « nobody » : hors root Linux", flush=True)
        return
    z = "/tmp/ianpf-c7-zone.txt"
    lignes = ["printf '$TTL 60\\n@ SOA a. b. 1 1 1 1 1\\n@ NS localhost.\\nx.example CNAME .\\n' > %s; chmod 644 %s" % (z, z)]
    for nom, cmd in (("decouper", "python3 -I -B /opt/ianpf/bin/ianpf-rpz-decouper %s /var/lib/ianpf" % z),
                     ("console", "python3 -I -B /opt/ianpf/bin/ianpf-crowdsec-console delier"),
                     ("assistance", "python3 -I -B /opt/ianpf/agent/ianpf_assistance.py inscrire"),
                     ("valider", "python3 -I -B /opt/ianpf/bin/ianpf-rpz-valider --nettoyer %s" % z),
                     ("verrous", "python3 -I -B /opt/ianpf/bin/ianpf-masquer-verrous --creer")):
        # stabilité (après 033cca9) : limite anti-blocage, pas un chrono (le contrôle juge le code 77) : 120 s
        lignes.append('%s timeout 120 %s </dev/null >/dev/null 2>&1; echo "%s $?"' % (NOBODY, cmd, nom))
    lignes.append('echo "fichiers $(find /var/lib/ianpf /run/ianpf -mindepth 1 2>/dev/null | wc -l)"')
    rc, out, err = espace_prive("cd /tmp; " + "; ".join(lignes))
    codes = dict(l.rsplit(" ", 1) for l in out.splitlines() if " " in l)
    verifier("[root] AB-B3 sous « nobody » sans variable d'essai : rpz-decouper, crowdsec-console delier, "
             "ianpf_assistance inscrire, rpz-valider --nettoyer, masquer-verrous --creer -> code 77, rien écrit",
             all(codes.get(n) == "77" for n in ("decouper", "console", "assistance", "valider", "verrous"))
             and codes.get("fichiers") == "0", (codes, err[-300:]))


essai("AB-B3", ab_b3)


# ================================================================ AB-B4 : garde hors dossier
def ab_b4():
    g = charger_garde()
    a, b = os.path.join(TMP, "sens-a.json"), os.path.join(TMP, "sens-b.json")
    e = dict(copy.deepcopy(ETAT_VIDE), exceptions={})
    json.dump(e, open(a, "w", encoding="utf-8"))
    e["domaines"] = {"malveillant.example": {"jusqu": time.time() + 3600, "ts": time.time()}}
    json.dump(e, open(b, "w", encoding="utf-8"))
    verifier("AB-B4 garde : un domaine bloqué laissé dans etat.json CHANGE le sens (« domaines » comparé)",
             g.sens_etat(a) != g.sens_etat(b))
    exc = texte("banc", "garde-hors-dossier-exceptions.txt")
    temoins = ("dns-redemarrage.json", "sauvegardes-rate", "sauvegardes-plein", "sauvegardes-gel", "sauvegardes-gel-rappel",
               "reseau-en-cours.json", "switch-garde.demande")
    pas = [t for t in temoins if not re.search(r"^passager /var/lib/ianpf/%s " % re.escape(t), exc, re.M)]
    verifier("AB-B4 témoins que le produit pose ET retire seul : « passager » (création/suppression libres, jamais un "
             "refus à tort)", not pas, pas)
    try:
        g.lire_exceptions(os.path.join(RACINE, "banc", "garde-hors-dossier-exceptions.txt")) if hasattr(g, "lire_exceptions") else None
        valide = subprocess.run([sys.executable, "-I", os.path.join(RACINE, "banc", "garde-hors-dossier.py"), "exceptions",
                                 os.path.join(RACINE, "banc", "garde-hors-dossier-exceptions.txt")],
                                capture_output=True, text=True, timeout=60).returncode == 0
    except Exception as x:
        valide = "%s" % x
    verifier("AB-B4 fichier d'exceptions valide pour la garde", valide is True, valide)


essai("AB-B4", ab_b4)


# ================================================================ AB-B5 / AB-B6 : les deux preuves
def ab_b5_b6():
    dr = texte("banc", "preuve-dhcp-relais.sh")
    verifier("AB-B5 R1 : seules les cartes ALLUMÉES sont capturées, les éteintes dites",
             '$c/flags' in dr and "ETEINTES" in dr and "éteintes :" in dr)
    i = dr.find("# --- R8")
    verifier("AB-B5 R8 : jamais vert sans capture vivante jusqu'au bout ET relue sans erreur (fichier présent)",
             i > 0 and 'kill -0 "$p"' in dr[i:] and '[ "$vivantes" = "$nb_cap" ]' in dr[i:] and "relues=$((relues+1))" in dr[i:]
             and '"$TMPD/cap-$i.pcap" 2>/dev/null) && [ -s' in dr[i:])
    n = dr[dr.find("nettoyer() {"):dr.find("essai_pieger nettoyer")]
    verifier("AB-B5 remise : veille (ianpf-adresses) arrêtée AVANT le DHCP, relancée APRÈS la remise des fichiers ; "
             "rapport hors de /var/lib/ianpf",
             0 < n.find("systemctl stop ianpf-adresses") < n.find("systemctl stop ianpf-dhcp") < n.find('systemctl start ianpf-adresses')
             and "/var/lib/ianpf-banc/preuve-dhcp-relais.md" in dr)
    sr = texte("banc", "preuve-services-sans-root.sh")
    n = sr[sr.find("nettoyer() {"):sr.find("essai_pieger nettoyer")]
    verifier("AB-B6 C des services des postes : comparé APRÈS la remise (état « actif »), échec rendu ; plus d'égalité "
             "avec soi-même", "maintenant=${ETAT_AVANT[$u]}" not in sr and '"C.$u"' in n and "essai_rc=1" in n)
    verifier("AB-B6 règle d'essai du port 8444 retrouvée par son COMMENTAIRE si la poignée manque",
             'comment "preuve-services-sans-root"' in n and "nft -a list chain inet ianpf box" in n)
    # remise sur un FAUX dossier : la preuve ajoute un objet et en modifie un ; un « vrai service » écrit ensuite un
    # fichier neuf, réécrit un fichier que la preuve n'a pas touché et un que la preuve avait modifié
    i, j = sr.find("\n# releve DOSSIER"), sr.find("\nnettoyer() {")
    i = sr.find("\n# AB-B6 : la remise ne retire") if i < 0 else i
    bloc = sr[i:j] if 0 <= i < j else ""
    d = tempfile.mkdtemp(prefix="remise-", dir=TMP)
    scen = bloc + """
type apres >/dev/null 2>&1 || apres() { :; }
cd "$1" || exit 1; TMPD=$PWD/tmpd; D=dossier; mkdir -p "$TMPD" "$D/sous"; RESTAURER=""
echo origine > "$D/a"; echo origine > "$D/b"; echo origine > "$D/c"; echo origine > "$D/sous/d"
releve "$D"
echo preuve > "$D/preuve.json"; echo preuve > "$D/a"; echo preuve > "$D/c"; rm -f "$D/sous/d"   # la preuve
apres "$D"
echo service > "$D/service.json"; echo service > "$D/b"; echo service > "$D/c"                # un vrai service
rendre "$D" >/dev/null
for f in preuve.json service.json a b c sous/d; do printf '%s=%s;' "$f" "$(cat "$D/$f" 2>/dev/null || echo ABSENT)"; done
"""
    o = subprocess.run([BASH, "-c", scen, "remise", d], capture_output=True, text=True, timeout=60) if BASH and bloc else None
    sortie = (o.stdout.strip() if o else "bash ou bloc absent")
    verifier("AB-B6 remise : seuls les objets de la PREUVE (relevés avant/après, noms précis) sont retirés ou remis ; "
             "ce qu'un vrai service a écrit pendant la preuve survit (fichier neuf, fichier réécrit)",
             sortie == "preuve.json=ABSENT;service.json=service;a=origine;b=service;c=service;sous/d=origine;",
             sortie + " " + (o.stderr[-300:] if o else ""))
    verifier("AB-B6 remise : plus aucune recopie de dossier entier ; relevé APRÈS posé à la fin de B1, B2 et B3",
             'cp -a "$TMPD/releve$n/." "$1/"' not in sr and "apres $MAJ/depot; apres $MAJ/recu" in sr
             and 'apres "$IAD"' in sr and 'apres "$PD"; apres "$PE"' in sr)


essai("AB-B5/B6", ab_b5_b6)


# ================================================================ AA-B4 : statistiques dans leur dossier
def aa_b4():
    ins = texte("install.sh")
    u = ins[ins.find("cat > $UNITS/ianpf-stats.service"):]
    u = u[:u.find("\nEOF")]
    ad = texte("bin", "ianpf-adapter")
    verifier("AA-B4 unité ianpf-stats : écriture réduite à /var/lib/ianpf/stats (install.sh) ; box mise à jour : fichier "
             "d'ajout qui REMET À ZÉRO la liste (ianpf-adapter, défait au retour arrière)",
             "ReadWritePaths=/var/lib/ianpf/stats" in u and "ReadWritePaths=/var/lib/ianpf\n" not in u + "\n"
             and "ianpf-stats.service.d/ianpf-stats-dossier.conf" in ad and "ReadWritePaths=\nReadWritePaths=/var/lib/ianpf/stats" in ad)
    import importlib
    S = importlib.import_module("ianpf_stats")
    d = os.path.join(TMP, "statsmig")
    os.makedirs(d)
    av = {k: getattr(S, k, None) for k in ("DOSSIER", "ETAT", "JOURNAL", "ANCIEN_ETAT", "ANCIEN_JOURNAL")}
    ok_mig = False
    try:
        if not hasattr(S, "migrer"):
            raise AttributeError("migrer absent")
        S.DOSSIER = os.path.join(d, "stats")
        S.ETAT, S.ANCIEN_ETAT = os.path.join(S.DOSSIER, "stats.json"), os.path.join(d, "stats.json")
        S.JOURNAL, S.ANCIEN_JOURNAL = os.path.join(S.DOSSIER, "stats-envoyes.jsonl"), os.path.join(d, "stats-envoyes.jsonl")
        open(S.ANCIEN_ETAT, "w").write('{"id": "ancien"}')
        open(S.ANCIEN_JOURNAL, "w").write('{"t": "x"}\n')
        avant = S.lire_etat()                     # pas encore migré : l'ancien est lu
        faits = S.migrer()
        apres = S.lire_etat()
        S.ecrire_etat({"id": "neuf"})
        # AC-B1/AC-B2 (vérification de a68fa54) : DÉPLACÉS par renommage (plus de lien dur ni de copie figée de
        # l'identifiant) ; le retour arrière passe par le manifeste de ianpf-adapter (« renomme »)
        ancien_garde = os.path.exists(S.ANCIEN_ETAT) or os.path.exists(S.ANCIEN_JOURNAL)
        ok_mig = (avant.get("id") == "ancien" and sorted(os.path.basename(a) for a, _n in faits) == ["stats-envoyes.jsonl", "stats.json"]
                  and apres.get("id") == "ancien" and os.stat(S.ETAT).st_nlink == 1
                  and json.load(open(S.ETAT)).get("id") == "neuf" and not ancien_garde
                  and S.migrer() == [])
        detail = (avant, faits, apres, ancien_garde)
    except Exception as x:
        detail = "%s: %s" % (type(x).__name__, x)
    finally:
        for k, x in av.items():
            setattr(S, k, x)
    verifier("AA-B4 migration : anciens fichiers DÉPLACÉS (renommage, AC-B1/B3), aucune copie de l'identifiant laissée, "
             "nouvel état écrit dans stats/ seulement, migration idempotente", ok_mig, detail)


essai("AA-B4", aa_b4)


# ================================================================ porte p32h : essais root hors du vrai /var/lib/ianpf
def p32h():
    el = texte("banc", "essai-elevation.py")
    verifier("p32h essai-elevation : marque « stats-oui » redirigée dans le dossier de l'essai",
             'A.MARQUE_STATS = os.path.join(TMP' in el)
    rr = texte("banc", "essai-rpz-recharger.sh")
    verifier("p32h essai-rpz-recharger : rechargeur joué depuis $T/bin, à côté d'un FAUX ianpf-dns-menaces-etat "
             "(le vrai ignore les chemins d'essai sous root et écrivait /var/lib/ianpf/dns-menaces.json)",
             'bash "$R" "$@"' not in rr and rr.count('bash "$RX" "$@"') == 2 and '"$T/bin/ianpf-dns-menaces-etat"' in rr)
    cb = texte("banc", "essai-revue-bas.sh")
    verifier("p32h essai-revue-bas : sonde sans « $(cat …) » (Broken pipe à son arrêt, SIGPIPE ignoré)",
             '$(cat "$T/mdp")' not in cb and 'grep -lsaFf "$T/mdp"' in cb)


essai("p32h", p32h)


# ================================================================ AA-M2 étendu (porte du 17/12 : essai-inspection-gel)
def _imports_module(nom):
    import ast
    try:
        arbre = ast.parse(texte("agent", nom + ".py"))
    except SyntaxError:
        return set()
    out = set()
    for n in arbre.body:
        if isinstance(n, ast.Import):
            out |= {a.name for a in n.names if a.name.startswith("ianpf_")}
        elif isinstance(n, ast.ImportFrom) and (n.module or "").startswith("ianpf_"):
            out.add(n.module)
    return out


def _fermeture(mods):
    vus, pile = set(), list(mods)
    while pile:
        m = pile.pop()
        if m not in vus:
            vus.add(m)
            pile.extend(_imports_module(m) - vus)
    return vus


SRC_MODULE = r"""(?<!/opt/ianpf/)agent(?:/|["']\s*,\s*["'])(ianpf_\w+)\.py"""
COPIES_TEXTE_SEUL = {"essai-crowdsec-capi.sh"}   # ianpf_action.py copié pour grep, jamais exécuté


def modules_copies(t):
    out = set()
    for l in t.splitlines():
        if l.lstrip().startswith("#"):
            continue
        if re.search(r"\b(cp|install)\s|shutil\.copy", l) or re.search(r"tr -d '\\r' <[^>]*" + SRC_MODULE + r"[^>]*>", l):
            out |= set(re.findall(SRC_MODULE, l))
    for v, m in re.findall(r"(\w+)\s*=\s*[^\n=]*?" + SRC_MODULE, t):   # source lue puis ÉCRITE ailleurs (Python)
        if re.search(r"\.write\(\s*" + re.escape(v) + r"\b", t):
            out.add(m)
    return out


def aa_m2_etendu():
    fautes, vues = [], 0
    for f in sorted(os.listdir(os.path.join(RACINE, "banc"))):
        if not f.endswith((".py", ".sh")) or ".bak" in f or f.startswith("essai-verification-") or f in COPIES_TEXTE_SEUL:
            continue
        t = texte("banc", f).replace("\r\n", "\n")
        mods = modules_copies(t)
        if not mods:
            continue
        vues += 1
        manque = sorted(d for d in _fermeture(mods) - mods if d + ".py" not in t)
        if manque:
            fautes.append("%s (%s) manque %s" % (f, ",".join(sorted(mods)), ",".join(manque)))
    verifier("AA-M2 étendu : TOUT essai ou preuve qui copie un module (cp, install, tr > fichier, shutil, source "
             "relue puis écrite) copie aussi ses dépendances d'import (essai-inspection-gel : ianpf_variables)",
             vues >= 8 and not fautes, (vues, fautes))
    # un programme de bin/ joué par exec(compile(...)) qui se situe par __file__ reçoit __file__
    rf = texte("banc", "essai-rejeu-filtrage.py")
    verifier("essai-rejeu-filtrage : ianpf-suricata-conf (se situe par __file__ depuis 9646e3b) joué avec __file__",
             "__file__" not in texte("bin", "ianpf-suricata-conf") or '"__file__": os.path.join(RACINE, "bin", "ianpf-suricata-conf")' in rf)
    for nom, cmd in (("essai-rejeu-filtrage", ["-B", "banc/essai-rejeu-filtrage.py"]), ("essai-inspection-gel", ["banc/essai-inspection-gel.py"])):
        o = subprocess.run([sys.executable] + cmd, cwd=RACINE, capture_output=True, text=True, timeout=600,
                           env=dict(os.environ, PYTHONIOENCODING="utf-8"))
        tout = o.stdout + o.stderr
        verifier("%s : joué par la porte, va au bout (ni NameError ni ModuleNotFoundError)" % nom,
                 "Traceback" not in tout and ("Bilan" in tout or "== essai-" in tout), tout[-400:])


essai("AA-M2 étendu", aa_m2_etendu)

shutil.rmtree(TMP, ignore_errors=True)
if COPIE:
    shutil.rmtree(COPIE, ignore_errors=True)
print("Bilan : %d réussis, %d échoués." % tuple(OK))
sys.exit(0 if OK[1] == 0 else 1)
