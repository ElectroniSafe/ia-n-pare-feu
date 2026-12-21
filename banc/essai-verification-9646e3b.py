#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE des correctifs de la VÉRIFICATION INDÉPENDANTE de 9646e3b (17/12/2026,
# revue-securite-171226/verification-9646e3b.md, y compris la section sur bc403a8). Chaque contrôle ÉCHOUE sur bc403a8
# et PASSE après ; les contrôles marqués [root] ne se jouent que sous root Linux (setpriv, unshare : compte « nobody »,
# espace de montage privé avec /etc/ianpf, /var/lib/ianpf, /run/ianpf en mémoire : rien du système touché).
#   AA-M1/AA-H1  plus AUCUNE barrière globale en production (os.open d'origine, durcissement par descripteur rendu) ;
#                « root exigé » en tête des programmes root ; refus ciblé des aides d'écriture root ; droits Unix
#                contrôlés (ianpf-verif-droits) ; l'interface supprime une archive déposée par root et le DIT vrai
#   AA-M2  toute preuve qui copie des modules copie leurs dépendances d'import
#   AA-M3  une libération par l'administrateur n'est jamais annulée par la mémoire d'un autre processus
#   AA-B2..AA-B8 (AA-B1 sans objet : barrière retirée)
#   python3 -I banc/essai-verification-9646e3b.py [racine]
#   (racine : par défaut le dépôt ; rejouer sur l'ANCIEN code (git archive bc403a8) : doit échouer)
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
TMP = tempfile.mkdtemp(prefix="ianpf-verification-9646e3b-")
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
    spec = importlib.util.spec_from_file_location("garde_hd_essai9", os.path.join(RACINE, "banc", "garde-hors-dossier.py"))
    g = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(g)
    return g


# copie du code lisible par « nobody » (contrôles [root])
COPIE = None


def copie_lisible():
    global COPIE
    if COPIE is None:
        COPIE = tempfile.mkdtemp(prefix="ianpf-9646e3b-code-")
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


# ================================================================ AA-M1 / section 6 : barrière retirée, os.open rendu
def barriere():
    src = texte("agent", "ianpf_variables.py")
    verifier("AA-M1 ianpf_variables : aucune barrière globale (ni crochet d'audit, ni os.open/open remplacé)",
             "addaudithook" not in src and "_envelopper_os_open" not in src
             and not re.search(r"^\s*os\.open\s*=", src, re.M) and getattr(os.open, "__wrapped__", None) is None,
             "crochet ou enveloppe présents")
    if ROOT_LINUX:
        c = copie_lisible()
        code = ("import os, sys; sys.path.insert(0, %r); import ianpf_commun; "
                "print(os.open in os.supports_dir_fd, getattr(os.open, '__wrapped__', None) is None)" % (c + "/agent"))
        r = subprocess.run(NOBODY.split() + ["python3", "-I", "-B", "-c", code], capture_output=True, text=True,
                           timeout=60, cwd="/tmp")
        verifier("[root] section 6 : processus NON root avec le code du produit : os.open d'origine, "
                 "« os.open in os.supports_dir_fd » vrai (O_NOFOLLOW + dir_fd rendus)",
                 r.stdout.strip() == "True True", (r.stdout, r.stderr[-300:]))
    else:
        print("SAUTÉ [root] section 6 (os.open d'un processus non root) : hors root Linux", flush=True)


essai("BARRIERE", barriere)


# ================================================================ P32F (b) : root exigé
PY_ROOT = ("abonnement action adresses agent antivirus_garde inspection_gel inventaire listes_protegees nflog pays "
           "portail ports qos regles resilience stats suricata_garde switch systeme vpn ia_locale").split()
PY_COND = {"categories": [], "postes": [], "ia": ["essai"]}
BIN_PY = ("ianpf-reseau", "ianpf-ssh-local", "ianpf-videur-conf", "ianpf-suricata-conf")
# bash root qui écrivent : tout bin/ bash sauf ces exclusions motivées
BIN_EXCLUS = {"ianpf-conf.sh": "bibliothèque", "ianpf-verif-droits": "lecture seule",
              "ianpf-maj": "« sante » lancé sans root par ianpf-assistance ; exiger_root par commande",
              "ianpf-ssh-bloquer": "commande forcée SSH, sans écriture produit",
              "ianpf-regles": "contrôle root déjà en tête (« Lancer avec sudo », code 1)"}


def bins_bash():
    out = []
    for n in sorted(os.listdir(os.path.join(RACINE, "bin"))):
        p = os.path.join(RACINE, "bin", n)
        if n in BIN_EXCLUS or ".bak" in n or ".tmp" in n or not os.path.isfile(p):
            continue
        if open(p, encoding="utf-8", errors="replace").readline().startswith("#!/bin/bash"):
            out.append(n)
    return out


APPEL_ROOT = re.compile(r"^(?!\s*def )[^#\n]*\bexiger_root\(", re.M)   # AC-B9 : un APPEL, pas la définition seule


def root_exige():
    manque = []
    for m in PY_ROOT + list(PY_COND):
        s = texte("agent", "ianpf_%s.py" % m)
        i = s.find('if __name__ == "__main__"')
        if i < 0 or not APPEL_ROOT.search(s[i:i + 600]):
            manque.append("ianpf_%s.py" % m)
    for n in BIN_PY:
        if not APPEL_ROOT.search(texte("bin", n)):
            manque.append(n)
    for n in bins_bash():
        s = texte("bin", n)
        if "ianpf_exiger_root" not in s and "à lancer en root (aucune écriture faite)" not in s:
            manque.append(n)
    verifier("P32F « root exigé » en tête de chaque programme root qui écrit (Python et bash)", not manque, manque)
    # comportement de l'aide
    ex = getattr(VV, "exiger_root", None)
    res = {}
    if callable(ex):
        for cas, euid, env in (("nobody", 65534, {}), ("root", 0, {}), ("essai", 65534, {"IANPF_ETAT": "/tmp/x"})):
            with EuidFaux(euid):
                try:
                    import io as _io
                    vrai = sys.stdout
                    sys.stdout = _io.StringIO()
                    try:
                        ex("essai.py", env=env)
                    finally:
                        sortie, sys.stdout = sys.stdout.getvalue(), vrai
                    res[cas] = ("rien", sortie)
                except SystemExit as e:
                    res[cas] = (e.code, sortie if "sortie" in dir() else "")
    verifier("P32F exiger_root : hors root = sortie 77 + {\"erreur\": \"root_exige\"} ; root ou essai (IANPF_*) = rien",
             res.get("nobody", (0,))[0] == 77 and "root_exige" in str(res.get("nobody")) and res.get("root", (0,))[0] == "rien"
             and res.get("essai", (0,))[0] == "rien", res)
    # refus ciblé : aides d'écriture root (chemins INEXISTANTS : l'ancien code n'écrit rien non plus)
    refus = {}
    with EuidFaux(65534):
        for nom, fn in (("ecrire_atomique /var/lib", lambda: C.ecrire_atomique("/var/lib/ianpf/.essai-9646e3b-inexistant/x", "a")),
                        ("ecrire_atomique /run", lambda: C.ecrire_atomique("/run/ianpf/.essai-9646e3b-inexistant/x", "a"))):
            try:
                fn()
                refus[nom] = "écrit"
            except PermissionError:
                refus[nom] = "refus"
            except OSError as e:
                refus[nom] = "autre:%s" % type(e).__name__
        try:
            import ianpf_action as A
            try:
                A._exiger_root_etc("/var/lib/ianpf/auth-verrou.json")
                refus["_exiger_root_etc /var/lib"] = "accepté"
            except PermissionError:
                refus["_exiger_root_etc /var/lib"] = "refus"
        except ImportError as e:
            refus["ianpf_action"] = "import:%s" % e
    ici = os.path.join(TMP, "ecrit-ici.json")
    with EuidFaux(65534):
        try:
            C.ecrire_atomique(ici, "{}")
            refus["hors produit"] = "écrit"
        except OSError as e:
            refus["hors produit"] = "refus:%s" % e
    verifier("P32F refus ciblé hors root : ecrire_atomique et _exiger_root_etc refusent /var/lib/ianpf et /run/ianpf "
             "(auth-verrou.json, disque.json, resilience-garde.json), écrivent ailleurs",
             all(v == "refus" for k, v in refus.items() if k != "hors produit") and refus.get("hors produit") == "écrit",
             refus)
    if not ROOT_LINUX:
        print("SAUTÉ [root] programmes lancés sous « nobody » (code 77) : hors root Linux", flush=True)
        return
    lignes = []
    for m in PY_ROOT + list(PY_COND):
        lignes.append('%s timeout $LIM python3 -I -B /opt/ianpf/agent/ianpf_%s.py %s </dev/null >/dev/null 2>&1; echo "ianpf_%s.py $?"'
                      % (NOBODY, m, " ".join(PY_COND.get(m, [])), m))
    for n in list(BIN_PY) + bins_bash():
        interp = "python3 -I -B" if n in BIN_PY else "bash"
        lignes.append('%s timeout $LIM %s /opt/ianpf/bin/%s </dev/null >/dev/null 2>&1; echo "%s $?"' % (NOBODY, interp, n, n))
    lignes.append('echo "fichiers $(find /etc/ianpf /var/lib/ianpf /run/ianpf -mindepth 1 2>/dev/null | wc -l)"')
    # Stabilité (après 033cca9) : 8 s par programme était un CHRONO (ianpf_postes.py coupé, code 124, une fois sur une
    # machine chargée) ; le contrôle juge le CODE (77) et l'absence d'écriture, la limite ne sert qu'à ne jamais pendre :
    # 120 s par programme (un programme qui attend vraiment reste vu : code 124 ≠ 77).
    rc, out, err = espace_prive("cd /tmp; LIM=120; " + "; ".join(lignes), delai=3600)
    codes = dict(l.rsplit(" ", 1) for l in out.splitlines() if " " in l)
    # contrôle root déjà en tête AVANT ce correctif (« Lancer avec sudo » / « root requis », code 1) : accepté tel quel
    deja = {n for n in bins_bash() if re.search(r'^\[ "\$\(id -u\)" = 0 \] \|\| \{ echo "[^"]*(sudo|root requis)[^"]*"[^}]*exit 1; \}',
                                              texte("bin", n), re.M)}
    faux = {k: v for k, v in codes.items() if k != "fichiers" and v != "77" and not (k in deja and v == "1")}
    verifier("[root] chaque programme root lancé par « nobody » (sans variable d'essai) : code 77, avant toute écriture",
             codes and not faux and codes.get("fichiers") == "0", (faux, codes.get("fichiers"), err[-300:]))


essai("P32F-ROOT", root_exige)


# ================================================================ P32F (a) : droits Unix contrôlés
def droits_unix():
    s = texte("bin", "ianpf-verif-droits")
    verifier("P32F ianpf-verif-droits contrôle /var/lib/ianpf et /run/ianpf (root, ni groupe ni autres en écriture)",
             '"$R/var/lib/ianpf" "$R/run/ianpf"' in s and "8#022" in s and "-perm -0020" in s)
    if not ROOT_LINUX:
        print("SAUTÉ [root] ianpf-verif-droits sur une arborescence d'essai : hors root Linux", flush=True)
        return
    res = {}
    for cas, mode, prop in (("conforme", 0o751, 0), ("groupe-w", 0o771, 0), ("autres-w", 0o757, 0), ("a-nobody", 0o755, 65534)):
        R = tempfile.mkdtemp(prefix="ianpf-droits-")
        os.makedirs(os.path.join(R, "etc", "ianpf"))
        v = os.path.join(R, "var", "lib", "ianpf")
        os.makedirs(os.path.join(v, "maj", "depot"))
        os.chown(os.path.join(v, "maj", "depot"), 65534, 65534)   # dossier À un compte : permis
        os.chmod(os.path.join(v, "maj", "depot"), 0o700)          # AC-B5 (a68fa54) : mode du produit (install.sh), jugé
        os.chmod(v, mode)
        os.chown(v, prop, 0)
        r = subprocess.run([BASH, os.path.join(RACINE, "bin", "ianpf-verif-droits")], capture_output=True, text=True,
                           env=dict(os.environ, IANPF_DROITS_RACINE=R,
                                    # AB-B2 (c7475cb) : maj/depot est au compte de l'interface (simulé)
                                    IANPF_DROITS_UTILISATEURS="ianpf-ui=65534",
                                    IANPF_DROITS_GROUPES="root=0 ianpf-ui=65534"), timeout=60)
        res[cas] = [l for l in r.stdout.splitlines() if "/var/lib/ianpf" in l and not l.startswith("OK      %s/var/lib/ianpf/" % R)]
        shutil.rmtree(R, ignore_errors=True)
    bon = all(not any(l.startswith("DERIVE") for l in res["conforme"]) for _ in [0]) \
        and all(any(l.startswith("DERIVE") and l.split()[1].endswith("/var/lib/ianpf") for l in res[c])
                for c in ("groupe-w", "autres-w", "a-nobody"))
    verifier("[root] ianpf-verif-droits : /var/lib/ianpf 0751 root conforme ; groupe ou autres en écriture, ou à un "
             "autre que root = DÉRIVE (la porte la voit)", bon, res)


essai("P32F-DROITS", droits_unix)


# ================================================================ AA-H1 : suppression d'une archive de root
class FausseRequete:
    def __init__(self):
        self.headers, self.query_params = {}, {}


def module_maj():
    fa = types.ModuleType("fastapi")
    fa.Request = FausseRequete
    sys.modules.setdefault("fastapi", fa)
    spec = importlib.util.spec_from_file_location("maj_essai9", os.path.join(RACINE, "ui", "modules", "mises_a_jour.py"))
    M = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(M)
    routes = {}

    class App:
        def _d(self, ch):
            def f(fn):
                routes[ch] = fn
                return fn
            return f
        get = post = _d
    o = types.SimpleNamespace(exiger=lambda req: ({"u": "admin"}, None), csrf_ok=lambda req, f, s: True,
                              RedirectResponse=lambda url, code: url, evenement=lambda *a, **k: None,
                              lire_json=lambda *a: {})
    M.brancher(App(), o)
    return M, routes, o


def supprimer_par_la_page(M, routes, o, nom):
    async def formulaire(req):
        return {"csrf": "x", "fichier": nom}
    o.formulaire = formulaire
    return asyncio.run(routes["/mises-a-jour/supprimer"](FausseRequete()))


def aa_h1():
    M, routes, o = module_maj()
    dep = os.path.join(TMP, "depot")
    os.makedirs(dep)
    M.DEPOT = dep
    nom = "ianpf-9.9.1-essai.tar.gz"
    for f in (nom, nom + ".sig"):
        open(os.path.join(dep, f), "wb").write(b"x")
    u = supprimer_par_la_page(M, routes, o, nom)
    verifier("AA-H1 suppression réussie : « supprimee », fichiers retirés", u.endswith("m=supprimee")
             and not os.listdir(dep), (u, os.listdir(dep)))
    for f in (nom, nom + ".sig"):
        open(os.path.join(dep, f), "wb").write(b"x")
    vrai = M.os

    def refuse(p):
        raise PermissionError(13, "refusé", p)
    M.os = types.SimpleNamespace(**{k: getattr(os, k) for k in dir(os) if not k.startswith("__")})
    M.os.remove = refuse
    try:
        u = supprimer_par_la_page(M, routes, o, nom)
    finally:
        M.os = vrai
    verifier("AA-H1 suppression refusée par le système : message d'ÉCHEC (« erreur_suppression »), jamais « supprimée »",
             u.endswith("m=erreur_suppression") and len(os.listdir(dep)) == 2, u)
    fr = json.load(open(os.path.join(RACINE, "ui", "langues", "maj", "fr.json"), encoding="utf-8"))
    langues = [f for f in os.listdir(os.path.join(RACINE, "ui", "langues", "maj")) if f.endswith(".json")]
    manque = [f for f in langues if "maj.m.erreur_suppression" not in json.load(
        open(os.path.join(RACINE, "ui", "langues", "maj", f), encoding="utf-8"))]
    verifier("AA-H1 message « erreur_suppression » dans les 24 langues", len(langues) == 24 and not manque
             and "erreur_suppression" in getattr(M, "MESSAGES", {}), (len(langues), manque))
    if not ROOT_LINUX:
        print("SAUTÉ [root] archive de root supprimée par l'interface (compte non root, code du produit) : hors root Linux",
              flush=True)
        return
    # [root] vrai cas : dépôt à l'interface (nobody), 3 archives déposées par root, code du produit importé
    code = r'''
import asyncio, os, sys, types
sys.path.insert(0, "/opt/ianpf/agent"); sys.path.insert(0, "/opt/ianpf/ui")
import ianpf_commun   # comme l'interface (barrière de bc403a8 posée à cet import)
fa = types.ModuleType("fastapi"); fa.Request = object; sys.modules["fastapi"] = fa
import importlib.util
spec = importlib.util.spec_from_file_location("m", "/opt/ianpf/ui/modules/mises_a_jour.py")
M = importlib.util.module_from_spec(spec); spec.loader.exec_module(M)
R = {}
class App:
    def _d(self, ch):
        def f(fn):
            R[ch] = fn; return fn
        return f
    get = post = _d
async def formulaire(req):
    return {"csrf": "x", "fichier": sys.argv[1]}
o = types.SimpleNamespace(exiger=lambda r: ({}, None), csrf_ok=lambda *a: True, RedirectResponse=lambda u, c: u,
                          evenement=lambda *a, **k: None, lire_json=lambda *a: {}, formulaire=formulaire)
M.brancher(App(), o)
print(asyncio.run(R["/mises-a-jour/supprimer"](None)), len(M.depot()))
'''
    open(os.path.join(copie_lisible(), "supprimer.py"), "w", encoding="utf-8").write(code)
    os.chmod(os.path.join(COPIE, "supprimer.py"), 0o644)
    script = ('D=/var/lib/ianpf/maj/depot; mkdir -p $D; chown 65534:65534 $D; chmod 750 $D; '
              'for k in 1 2 3; do head -c 100 /dev/urandom > $D/ianpf-9.9.$k-root.tar.gz; head -c 64 /dev/urandom > $D/ianpf-9.9.$k-root.tar.gz.sig; done; '
              'chown root:root $D/*; chmod 644 $D/*; '
              'echo "avant $(ls $D | grep -c "tar.gz$")"; '
              'echo "page $(%s python3 -I -B /opt/ianpf/supprimer.py ianpf-9.9.1-root.tar.gz 2>&1 | tail -n 1)"; '
              'echo "reste $(ls $D | grep -c "^ianpf-9.9.1-root")"' % NOBODY)
    rc, out, err = espace_prive(script, 120)
    vu = dict(l.split(" ", 1) for l in out.splitlines() if " " in l)
    page = vu.get("page", "").split()
    verifier("[root] AA-H1 dépôt à 3 archives de ROOT : l'interface (compte non root, code du produit importé) en "
             "SUPPRIME une, le dit (« supprimee »), et le dépôt redescend à 2 (envoi de nouveau possible)",
             vu.get("avant") == "3" and len(page) == 2 and page[0].endswith("m=supprimee") and page[1] == "2"
             and vu.get("reste") == "0", (out, err[-300:]))


essai("AA-H1", aa_h1)


# ================================================================ AA-M2 : dépendances d'import des modules copiés
def imports_module(nom):
    import ast
    try:
        arbre = ast.parse(texte("agent", nom + ".py"))
    except SyntaxError:
        return set()
    out = set()
    for n in arbre.body:   # imports du niveau du module seulement (les imports dans une fonction sont paresseux)
        if isinstance(n, ast.Import):
            out |= {a.name for a in n.names if a.name.startswith("ianpf_")}
        elif isinstance(n, ast.ImportFrom) and (n.module or "").startswith("ianpf_"):
            out.add(n.module)
    return out


def fermeture(mods):
    vus, pile = set(), list(mods)
    while pile:
        m = pile.pop()
        if m in vus:
            continue
        vus.add(m)
        pile.extend(imports_module(m) - vus)
    return vus


# copies qui ne font que LIRE le texte (grep) : aucune exécution, rien à importer
COPIES_TEXTE = {"essai-crowdsec-capi.sh": "ianpf_action.py copié pour être lu par grep, jamais exécuté"}


def aa_m2():
    fautes, vues = [], 0
    # une commande de copie (install, cp) dont un ARGUMENT est un module (même segment : ni ; ni | ni &), ou une
    # boucle Python de copie de modules
    motif_copie = re.compile(r"\b(install|cp)\s[^#;|&\n]*?ianpf_\w+\.py|for f in \(\s*\"ianpf_|shutil\.copy[^\n]*ianpf_")
    for f in sorted(os.listdir(os.path.join(RACINE, "banc"))):
        if not (f.endswith(".sh") or f.endswith(".py")) or ".bak" in f or f in COPIES_TEXTE or f == os.path.basename(__file__):
            continue
        for n, l in enumerate(texte("banc", f).splitlines(), 1):
            if not motif_copie.search(l):
                continue
            mods = set(re.findall(r"(ianpf_\w+)\.py", l))
            if not mods:
                continue
            vues += 1
            manque = fermeture(mods) - mods
            if manque:
                fautes.append("%s:%d manque %s" % (f, n, ",".join(sorted(manque))))
    verifier("AA-M2 chaque preuve ou essai qui copie des modules copie leurs dépendances d'import (preuve-postes, "
             "preuve-recepteur-sature : ianpf_variables)", vues >= 2 and not fautes, (vues, fautes))
    # p32g (porte du 17/12) : même règle pour les PROGRAMMES de bin/ qui importent ianpf_variables (../agent) : une
    # copie d'un tel programme dans un dossier d'essai emporte agent/ianpf_variables.py (sinon ImportError, rien
    # validé : videur, listes, zone des menaces)
    avec_vv = {n for n in os.listdir(os.path.join(RACINE, "bin")) if ".bak" not in n
               and os.path.isfile(os.path.join(RACINE, "bin", n)) and re.search(r"^import ianpf_variables", texte("bin", n), re.M)}
    fautes, vues = [], 0
    for f in sorted(os.listdir(os.path.join(RACINE, "banc"))):
        if not f.endswith(".sh") or ".bak" in f:
            continue
        t = texte("banc", f)
        for n, l in enumerate(t.splitlines(), 1):
            if l.lstrip().startswith("#") or "bin/" not in l:
                continue
            copie = re.search(r"\b(cp|install)\s", l) or re.search(r"tr -d '\\r' < \S*bin/\S+ > ", l)
            if not copie:
                continue
            noms = set(re.findall(r"bin/(ianpf-[\w-]+)", l))
            m = re.search(r"for f in ([^;]+);", l)
            if m and "bin/$f" in l:
                noms |= set(m.group(1).split())
            if noms & avec_vv:
                vues += 1
                if "agent/ianpf_variables.py" not in t:
                    fautes.append("%s:%d %s" % (f, n, ",".join(sorted(noms & avec_vv))))
    verifier("AA-M2/p32g chaque essai qui copie un programme de bin/ important ianpf_variables copie aussi "
             "agent/ianpf_variables.py (validateur de zone, videur, Suricata…)", vues >= 5 and not fautes, (vues, fautes))


essai("AA-M2", aa_m2)


# ================================================================ AA-M3 : libération entre processus
ETAT_VIDE = {"isolees": {}, "bannies": {}, "historique": [], "domaines": {}, "bans_ia": []}


def remettre_etat():
    C._EN_ATTENTE.clear()
    if hasattr(C, "_HORS_FICHIER"):
        C._HORS_FICHIER.clear()
    for f in os.listdir(VAR):
        if f.startswith("isolements-attente.jsonl"):
            os.remove(os.path.join(VAR, f))
    C.sauver_etat(copy.deepcopy(ETAT_VIDE))


LIBERER_AILLEURS = r'''
import sys
sys.path.insert(0, sys.argv[1])
import ianpf_commun as C
ip = sys.argv[2]
with C.Verrou():
    e = C.charger_etat()
    e["isolees"].pop(ip, None)
    C._attente_liberer(ip)
    C.sauver_etat(e)
print("libere", ip)
'''


def liberer_ailleurs(ip):
    r = subprocess.run([sys.executable, "-c", LIBERER_AILLEURS, AGENT, ip], capture_output=True, text=True, timeout=60)
    return r.stdout.strip(), r.stderr[-300:]


def aa_m3():
    remettre_etat()
    ip = "192.168.1.51"
    fiche = {"ts": time.time() - 5, "jusqu": 0, "raison": "essai", "auteur": "ia", "mac": ""}
    # agent : isolement posé, état non écrit (verrou indisponible) : mémoire + fichier d'attente
    C._EN_ATTENTE[ip] = dict(fiche)
    C._attente_noter(ip, dict(fiche))
    out = liberer_ailleurs(ip)
    e = C.charger_etat()
    verifier("AA-M3 isolé dans un processus, LIBÉRÉ dans un autre, rechargé dans le premier : reste libéré",
             ip not in e["isolees"] and ip not in C._EN_ATTENTE, (out, e["isolees"].get(ip), C._EN_ATTENTE))
    # fiche en mémoire SEULE (le fichier d'attente n'a pas pu la recevoir) : la libération notée l'emporte aussi
    remettre_etat()
    ip2 = "192.168.1.52"
    C._EN_ATTENTE[ip2] = dict(fiche)
    if hasattr(C, "_HORS_FICHIER"):
        C._HORS_FICHIER.add(ip2)
    out = liberer_ailleurs(ip2)
    e = C.charger_etat()
    verifier("AA-M3 isolement en mémoire seule (fichier d'attente impossible) puis libéré ailleurs : jamais réinjecté",
             ip2 not in e["isolees"], (out, e["isolees"].get(ip2)))
    # un isolement posé APRÈS la libération reste en attente (aucune perte)
    remettre_etat()
    liberer_ailleurs(ip2)
    f3 = dict(fiche, ts=time.time() + 1)
    C._EN_ATTENTE[ip2] = f3
    C._attente_noter(ip2, f3)
    e = C.charger_etat()
    verifier("AA-M3 isolement posé APRÈS une libération : gardé (réinjecté)", ip2 in e["isolees"], e["isolees"])
    remettre_etat()


essai("AA-M3", aa_m3)


# ================================================================ AA-B3 : fichier des isolements en attente
def aa_b3():
    remettre_etat()
    f = C._attente_fichier()
    fiche = {"ts": time.time(), "jusqu": 0, "raison": "essai"}
    # reste d'une purge interrompue (processus mort)
    open(f + ".purge-999999", "w", encoding="utf-8").write(json.dumps({"ip": "192.168.1.61", "fiche": fiche}) + "\n")
    lu = C._attente_lire()
    verifier("AA-B3 reste « .purge-<pid> » d'une purge interrompue relu par charger_etat (jamais perdu)",
             "192.168.1.61" in lu, lu)
    C.sauver_etat(copy.deepcopy(ETAT_VIDE))
    restes = [x for x in os.listdir(VAR) if ".purge-" in x]
    if os.name == "nt":   # processus mort non sondable sous Windows (os.kill le tuerait) : reste gardé, relu
        restes = []
    verifier("AA-B3 purge suivante : le reste est repris dans le fichier puis retiré",
             not restes and "192.168.1.61" in C._attente_lire(), (restes, C._attente_lire()))
    remettre_etat()
    # au-delà de 1 Mio : les DERNIÈRES lignes comptent
    with open(f, "w", encoding="utf-8") as h:
        bourre = json.dumps({"ip": "192.168.1.62", "libere": True}) + "\n"
        h.write(bourre * ((1 << 20) // len(bourre) + 10))
        h.write(json.dumps({"ip": "192.168.1.63", "fiche": fiche}) + "\n")
    verifier("AA-B3 fichier de plus de 1 Mio : la fiche la plus récente (fin du fichier) est lue",
             "192.168.1.63" in C._attente_lire())
    remettre_etat()
    # fiche mal typée : validée comme une entrée de « isolees »
    mauvaise = {"ts": "hier", "jusqu": "jamais", "ips_liees": "10.0.0.1", "mac": 5, "params": []}
    open(f, "w", encoding="utf-8").write(json.dumps({"ip": "192.168.1.64", "fiche": mauvaise}) + "\n")
    v = C.charger_etat()["isolees"].get("192.168.1.64", {})
    verifier("AA-B3 fiche en attente mal typée : types sûrs (jusqu 0, ts nombre, ips_liees liste, mac retirée)",
             v.get("jusqu") == 0 and isinstance(v.get("ts"), (int, float)) and v.get("ips_liees") == []
             and "mac" not in v and v.get("params") == {}, v)
    remettre_etat()
    src = texte("agent", "ianpf_commun.py")
    i = src.find("def _attente_noter")
    verifier("AA-B3 ajout au fichier d'attente durable (fsync)", i >= 0 and "os.fsync" in src[i:i + 900])
    verifier("AA-B3 fichier d'attente dans les exceptions de la garde (créé et vidé par le produit : « passager »)",
             "passager /var/lib/ianpf/isolements-attente.jsonl " in texte("banc", "garde-hors-dossier-exceptions.txt"))


essai("AA-B3", aa_b3)


# ================================================================ AA-B2 : DHCP du pont, marque « en_cours »
def aa_b2():
    import ianpf_adresses as A
    unite = {"actif": False, "pendant": None}

    def sc(op, u, delai=60):
        if u != A.UNITE_DHCP:
            return True
        if op in ("restart", "start"):
            rc = A.avant_demarrage()
            if unite["pendant"]:
                unite["pendant"]()
            unite["actif"] = rc == 0
            return unite["actif"]
        if op == "stop":
            unite["actif"] = False
        return True

    def disque():
        return A.lire_json(A.CONFIG).get("dhcp", {})

    def poser(etat, **x):
        cfg = A.lire_config()
        cfg["dhcp"].update(etat=etat, debut="192.168.1.100", fin="192.168.1.199", **x)
        A.ecrire_config(cfg)

    def echecs():
        try:
            return sum(1 for l in open(C.EVTS, encoding="utf-8") if '"adr.msg.dhcp_echec"' in l)
        except OSError:
            return 0
    with Remplacer(A, systemctl=sc, actif=lambda u: unite["actif"] if u == A.UNITE_DHCP else False,
                   sonder=lambda c=None, sorties=None, duree=None: {"ok": True, "serveurs": []},
                   sonder_netns=lambda delai=30: {"ok": True, "serveurs": []}, appliquer=lambda *a, **k: None,
                   prereprendre_baux=lambda c, x: 0, charger_textes=lambda: None), \
            Remplacer(A.INV, entrer_netns=lambda: None), Remplacer(C, prevenir=lambda *a, **k: None):
        # 1. marque restée sur un relais ARMÉ : jamais remis à « non », aucune fausse alerte
        poser("arme", arme_depuis=time.time(), en_cours=time.time() - 3600)
        n0 = echecs()
        A.nettoyer_en_cours()
        d = disque()
        verifier("AA-B2 marque « en_cours » restée sur un relais armé : « armé » gardé, marque effacée, aucune alerte",
                 d.get("etat") == "arme" and not d.get("en_cours") and echecs() == n0, (d, echecs() - n0))
        # 2. toute écriture de l'état remet la marque à zéro (désactivation)
        poser("oui", en_cours=time.time())
        A.op_dhcp_desactiver({})
        d = disque()
        verifier("AA-B2 désactivation : « non » ET marque remise à zéro", d.get("etat") == "non" and not d.get("en_cours"), d)
        # 3. « non » écrit pendant le démarrage (veille après un saut d'heure) : la seconde prise vérifie l'unité
        poser("non", en_cours=0.0)

        def veille_pendant():
            x = A.lire_config()
            x["dhcp"].update(etat="non", en_cours=0.0)
            A.ecrire_config(x)
        unite.update(actif=False, pendant=veille_pendant)
        try:
            A.op_dhcp_activer({"attendre": False, "reprendre": False})
        finally:
            unite["pendant"] = None
        d = disque()
        verifier("AA-B2 « non » remis pendant le démarrage : la seconde prise ARRÊTE le DHCP (jamais en marche sur « non »)",
                 d.get("etat") == "non" and not unite["actif"], (d, unite["actif"]))
        verifier("AA-B2 borne de la marque portée à 300 s au moins (enable + restart + appliquer)",
                 getattr(A, "EN_COURS_MAX_S", 0) >= 300, getattr(A, "EN_COURS_MAX_S", None))
        # 4. échec de démarrage, remise abandonnée, puis veille : UNE seule alerte
        poser("oui", en_cours=time.time() - 3600)
        unite["actif"] = False
        n0 = echecs()
        C.evenement("critique", "dhcp", "box", "adr.msg.dhcp_echec", auteur="administrateur", zone="pont")
        if isinstance(getattr(C, "_groupes", None), dict):
            C._groupes.clear()   # la veille est un AUTRE processus (agent) : pas de regroupement en mémoire partagé
        A.nettoyer_en_cours()
        d = disque()
        verifier("AA-B2 échec signalé puis marque nettoyée par la veille : « non », une SEULE alerte « échec du DHCP »",
                 d.get("etat") == "non" and echecs() - n0 == 1, (d, echecs() - n0))


essai("AA-B2", aa_b2)


# ================================================================ AA-B4 : relevé des réseaux internes
def aa_b4():
    import ipaddress

    def releve(t, reseaux):
        open(C._reseaux_internes_fichier(), "w", encoding="utf-8").write(json.dumps({"t": t, "reseaux": reseaux}))

    def vue(propre):
        C._INTERNES_CACHE.update(t=-1e9, v=None)
        with Remplacer(C, RESEAUX_INTERNES_ESSAI=None, _ip_internes=lambda: propre):
            return C.reseaux_interfaces_internes()
    releve(time.time(), ["169.254.0.0/16"])
    v = vue([ipaddress.ip_network("192.168.1.0/24")])
    verifier("AA-B4 vue propre (« ip ») d'abord : le relevé ne l'emporte pas", v == (ipaddress.ip_network("192.168.1.0/24"),), v)
    v = vue(None)
    verifier("AA-B4 sans vue du réseau : relevé récent lu (repli)", v == (ipaddress.ip_network("169.254.0.0/16"),), v)
    releve(time.time() - 3600, ["169.254.0.0/16"])
    v = vue(None)
    verifier("AA-B4 relevé de plus de 15 minutes : refusé (vue indisponible, dite)", v is None, v)
    for mauvais in (["0.0.0.0/0"], ["169.254.1.1/32"], ["100.64.0.0/7"]):
        releve(time.time(), mauvais)
        v = vue(None)
        verifier("AA-B4 relevé hors bornes (%s) : refusé (préfixes 8 à 30 seulement)" % mauvais[0], v is None, v)
    C._INTERNES_CACHE.update(t=-1e9, v=None)


essai("AA-B4", aa_b4)


# ================================================================ AA-B5 / AA-B6 / AA-B7 : garde hors dossier
def ligne(chemin, contenu="-", trace="1:1:1", typ="f", mode="640", exc=True):
    return "\t".join((chemin, typ, mode, "0:0", contenu, trace) + (("exc",) if exc else ()))


def comparer(g, exc, av, ap):
    fa, fb = os.path.join(TMP, "g-av"), os.path.join(TMP, "g-ap")
    open(fa, "w", encoding="utf-8").write("".join(l + "\n" for l in av))
    open(fb, "w", encoding="utf-8").write("".join(l + "\n" for l in ap))
    return g.comparer("e", fa, fb, exc, "contenu")


def garde():
    g = charger_garde()
    exc = g.lire_exceptions(os.path.join(RACINE, "banc", "garde-hors-dossier-exceptions.txt"), actif=True)
    f = "/var/lib/ianpf/purge.json"
    m = comparer(g, exc, [], [ligne(f)])
    verifier("AA-B5 fichier excepté (contenu seulement) CRÉÉ par un essai : vu", bool(m), m)
    m = comparer(g, exc, [ligne(f)], [])
    verifier("AA-B5 fichier excepté SUPPRIMÉ par un essai : vu", bool(m), m)
    m = comparer(g, exc, [ligne("/var/lib/ianpf/etat.json", "sens:1")], [])
    verifier("AA-B5 etat.json supprimé : vu (refus)", bool(m), m)
    m = comparer(g, exc, [ligne(f, trace="5:1:1")], [ligne(f, trace="5:2:9")])
    verifier("AA-B5 fichier excepté : lien dur ajouté (nombre de liens) vu", bool(m), m)
    m = comparer(g, exc, [ligne(f, trace="5:1:1")], [ligne(f, trace="6:1:9")])
    verifier("AA-B5 fichier excepté réécrit par renommage (contenu seulement) : excepté", not m, m)
    p = "/var/lib/ianpf/portail/evenements-service.jsonl"
    m = comparer(g, exc, [], [ligne(p)]) + comparer(g, exc, [ligne(p)], [])
    verifier("AA-B5 « passager » (évènements du portail, créés et retirés par le produit) : présence libre", not m, m)
    # sens de etat.json : vrai relevé sur une copie temporaire
    e = os.path.join(TMP, "etat-garde.json").replace("\\", "/")
    g.ETAT_SENS = (e,)
    excl = {e: {"chemin": "essai"}}

    def ecrire_etat(**x):
        d = dict(ETAT_VIDE, horloge_max=time.time(), **x)
        open(e, "w", encoding="utf-8").write(json.dumps(d))
    ecrire_etat()
    a = g.instantane([e], excl)
    ecrire_etat()
    b_ = g.instantane([e], excl)
    ecrire_etat(isolees={"192.168.1.9": {"ts": 1}})
    c = g.instantane([e], excl)
    fa, fb, fc = (os.path.join(TMP, x) for x in ("s-a", "s-b", "s-c"))
    for fx, l in ((fa, a), (fb, b_), (fc, c)):
        open(fx, "w", encoding="utf-8").write("".join(x + "\n" for x in l))
    m1, m2 = g.comparer("e", fa, fb, excl, "contenu"), g.comparer("e", fa, fc, excl, "contenu")
    verifier("AA-B5 etat.json : horloge réécrite = excepté ; machine ISOLÉE par l'essai = vu", not m1 and bool(m2), (m1, m2))
    # portail/ : liste fermée
    fx = os.path.join(TMP, "exc-portail.txt")
    open(fx, "w", encoding="utf-8").write("chemin /var/lib/ianpf/portail/maj-auto.json écrit par ianpf_portail.py (essai)\n")
    try:
        g.lire_exceptions(fx, actif=True)
        refus = False
    except ValueError:
        refus = True
    verifier("AA-B5 portail/ : un autre nom que les 3 prévus est refusé en exception", refus)
    # AA-B6 : octet nul
    if BASH:
        s = os.path.join(TMP, "sortie-nul")
        open(s, "wb").write(b"binaire\x00\x01\nbash: line 1: echo: write error: Broken pipe\n")
        r = subprocess.run([BASH, "-c", '. "$1"; garde_hd_tubes essai "$2"; echo "rc=$?"', "x",
                            os.path.join(RACINE, "banc", "garde-hors-dossier.sh"), s],
                           capture_output=True, text=True, timeout=60, env=dict(os.environ, GARDE_HD_SIGPIPE="non"))
        verifier("AA-B6 sortie avec un octet nul et un vrai tube fermé : REFUS (grep -a)", "rc=1" in r.stdout,
                 (r.stdout[-300:], r.stderr[-300:]))
    # AA-B7 : unités passagères ignorées, « en marche » des services permanents relevé
    vrai = subprocess.run

    def faux_run(cmd, *a, **k):
        if cmd[:2] == ["systemctl", "list-unit-files"]:
            return subprocess.CompletedProcess(cmd, 0, "ianpf-agent.service enabled enabled\n"
                                                        "ianpf-unbound-releve.service transient -\n"
                                                        "ianpf-listes.service static -\nianpf-listes.timer enabled enabled\n"
                                                        "ianpf-stats.service enabled enabled\nianpf-stats.timer enabled enabled\n", "")
        if cmd[:2] == ["systemctl", "is-active"]:
            return subprocess.CompletedProcess(cmd, 0 if cmd[2] == "ianpf-agent.service" else 3,
                                               "active\n" if cmd[2] == "ianpf-agent.service" else "inactive\n", "")
        return vrai(cmd, *a, **k)
    subprocess.run = faux_run
    try:
        u = g.etat_unites()
    finally:
        subprocess.run = vrai
    texte_u = "\n".join(u)
    verifier("AA-B7 unités passagères (« transient ») jamais relevées ; « en marche » de ianpf-agent relevé ; "
             "services à minuteur non relevés en marche",
             "unbound-releve" not in texte_u and re.search(r"ianpf-agent\.service:marche\tmarche\tactive", texte_u)
             and "ianpf-stats.service:marche" not in texte_u, u)


essai("GARDE", garde)


# ================================================================ AA-B8 : restauration et levée de bannissement
def aa_b8():
    import ianpf_ia
    bonne = ianpf_ia.regle_sure('alert tcp any any -> $HOME_NET 445 (msg:"smb"; content:"abcdefgh";)')
    mauvaise = ianpf_ia.regle_sure('alert tcp any any -> $HOME_NET 139 (msg:"nb"; content:"abcdefgh";)')
    bonne = bonne[:-1] + " sid:9901051; rev:1;)"
    mauvaise = mauvaise[:-1].replace("priority:4;", "priority:1;") + " sid:9901052; rev:1;)"
    rel = "regles/ia-validees.rules"
    p = os.path.join(ETC, "regles", "ia-validees.rules")
    os.makedirs(os.path.dirname(p), exist_ok=True)
    contenu = (bonne + "\n" + mauvaise + "\n").encode()
    open(p, "wb").write(contenu)
    bloque = os.path.join(TMP, "pas-un-dossier")
    open(bloque, "w").write("fichier")
    with Remplacer(P, DOSSIER=bloque):
        n = P.neutraliser_regles_locales(rel)
    verifier("AA-B8 copie de garde des règles retirées impossible : RIEN retiré (« jamais perdues » tenu)",
             n == 0 and open(p, "rb").read() == contenu, (n, open(p, "rb").read()[:200]))
    d = os.path.join(TMP, "portail-regles")
    os.makedirs(d)
    for i in range(12):
        open(os.path.join(d, "regles-retirees-202612%02d-000000.txt" % (i + 1)), "w").write("x")
    with Remplacer(P, DOSSIER=d):
        purger = getattr(P, "purger_regles_retirees", None)
        if callable(purger):
            purger()
        else:
            open(p, "wb").write(contenu)
            P.neutraliser_regles_locales(rel)
    restes = sorted(x for x in os.listdir(d) if x.startswith("regles-retirees-"))
    verifier("AA-B8 copies des règles retirées : les 10 plus récentes gardées",
             len(restes) == 10 and "regles-retirees-20261201-000000.txt" not in restes, restes)
    # débannir : l'exception d'avant gardée dans la fiche « en_cours », remise par la reprise si CrowdSec refuse
    ip = "203.0.113.21"
    loin = int(time.time()) + 7200
    avant = {"jusqu_a": loin, "auteur": "administrateur", "cree": "2026-12-17T08:00:00", "depuis": "essai"}
    etat = {"isolees": {}, "historique": [], "bannies": {ip: {}}, "exceptions": {ip: dict(avant)}}
    vu = {}

    def blanche(x):
        vu["en_cours"] = copy.deepcopy(etat["exceptions"].get(x))
        raise OSError(11, "verrou perdu ensuite")   # la levée s'interrompt après la pose
    with Remplacer(C, charger_etat=lambda: copy.deepcopy(etat), sauver_etat=lambda e: etat.update(copy.deepcopy(e)),
                   nft=lambda *a: subprocess.CompletedProcess(a, 0, "", ""),
                   _cscli=lambda *a, **k: subprocess.CompletedProcess(a, 0, "1 decision(s) deleted", ""),
                   _liste_blanche_crowdsec=blanche, ensembles_ban=lambda ip: [], ou_est_bannie=lambda ip, e: [],
                   evenement=lambda *a, **k: None, prevenir=lambda *a, **k: None):
        try:
            C.debannir(ip, "administrateur", "essai")
        except OSError:
            pass
    verifier("AA-B8 levée en cours : l'exception d'AVANT est gardée dans la fiche « en_cours »",
             isinstance(vu.get("en_cours"), dict) and vu["en_cours"].get("avant") == avant, vu)
    etat["exceptions"][ip] = dict(vu.get("en_cours") or {}, cree="2026-01-01T00:00:00")
    with Remplacer(C, charger_etat=lambda: copy.deepcopy(etat), sauver_etat=lambda e: etat.update(copy.deepcopy(e)),
                   _liste_blanche_crowdsec=lambda x: False):
        C.reprendre_debannir_en_cours()
    verifier("AA-B8 reprise, CrowdSec refuse : l'exception d'avant (encore valide) est REMISE, jamais perdue",
             etat["exceptions"].get(ip) == avant, etat["exceptions"].get(ip))


essai("AA-B8", aa_b8)


# ================================================================ preuve réelle mise à jour (point 8)
def preuve_sans_root():
    s = texte("banc", "preuve-services-sans-root.sh")
    verifier("PREUVE services sans root : A2 = refus PAR LE SYSTÈME (Python nu, 13 ou 30, hors et dans le bac à "
             "sable), plus de dossier 1777 ni de barrière",
             "BARRIERE" not in s and "1777" not in s and '"$o_" sans "$f"' in s and "^refuse (13|30) " in s)
    verifier("PREUVE B1c (AA-H1) : 3 archives de root, dépôt plein, suppression par la page vraie, nouvel envoi passe",
             "B1c" in s and "m=depot_plein" in s and "install -o root -g root" in s and "m=deposee' <<<\"$l5\"" in s)
    verifier("PREUVE B1c : noms d'archive acceptés par l'interface (RE_ARCHIVE)",
             re.fullmatch(r"ianpf-(\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[a-z0-9]{1,16})?)\.tar\.gz", "ianpf-9.9.1-preuveroot.tar.gz")
             is not None and "preuveroot" in s)
    r = subprocess.run([BASH, "-n", os.path.join(RACINE, "banc", "preuve-services-sans-root.sh")], capture_output=True,
                       text=True) if BASH else None
    verifier("PREUVE preuve-services-sans-root.sh : syntaxe bash", r is None or r.returncode == 0, r and r.stderr)


essai("PREUVE", preuve_sans_root)

shutil.rmtree(TMP, ignore_errors=True)
if COPIE:
    shutil.rmtree(COPIE, ignore_errors=True)
print("Bilan : %d réussis, %d échoués." % tuple(OK))
sys.exit(1 if OK[1] else 0)
