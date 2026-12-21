#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE des correctifs de la VÉRIFICATION INDÉPENDANTE de 3e93750 + 5f42abc (17/12/2026,
# revue-securite-171226/verification-5f42abc.md). Chaque contrôle ÉCHOUE sur 5f42abc et PASSE après ; les cas joués
# qui demandent Linux (liens, noms à saut de ligne, retour arrière de l'adaptateur) sont sautés ailleurs.
#   AD-M1  la batterie ne se refuse plus elle-même (produit absent, copie installée ancienne)
#   AD-B1  statistiques : effacées aussi pour un refus d'avant, l'arrêt forcé par l'installation et un envoi en cours
#   AD-B2  minuteur des droits : OnActiveSec          AD-B3  minuteur arrêté au retour arrière, démarré s'il ne tourne pas
#   AD-B4  réparation = contrôle (groupe root)        AD-B5  ACL : parcours incomplet dit ; noms cités ; commentaire
#   AD-B6  comparaison liste / code élargie           AD-B7  ianpf_mcp.py appelle exiger_root ; porte par l'arbre
#   AD-B8  migration : chaque déplacement dit aussitôt AD-B9  remise : jamais à travers un lien ; écarts nommés
#   python3 -I banc/essai-verification-5f42abc.py [racine]
# Code de sortie 0 = tout passe.
# Licence : GPL-3.0-or-later
import copy, importlib.util, json, os, re, shutil, stat, subprocess, sys, tempfile, time, types
try:
    import cryptography  # noqa: F401
except ImportError:
    print("SAUTÉ (python3-cryptography absent) : essai non joué")
    sys.exit(77)
ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.dirname(ICI)
AGENT = os.path.join(RACINE, "agent")
BASH = shutil.which("bash")
TMP = tempfile.mkdtemp(prefix="ianpf-verification-5f42abc-")
ETC = os.path.join(TMP, "etc")
VAR = os.path.join(TMP, "var")
for d in (os.path.join(VAR, "portail"), ETC):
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
                  IANPF_ADRESSES=os.path.join(VAR, "adresses.json"), IANPF_NOMS=os.path.join(VAR, "noms.json"))
open(os.path.join(ETC, "ianpf.conf"), "w", encoding="utf-8", newline="\n").write(
    'MODE="banc"\nNETNS=rp-box\nBOX_RESEAU="192.168.1.0/24"\nBOX_IP="192.168.1.2"\nPASSERELLE="192.168.1.1"\n')
sys.path.insert(0, AGENT)
import ianpf_commun as C          # noqa: E402

LINUX = os.name == "posix"
ROOT_LINUX = LINUX and hasattr(os, "geteuid") and os.geteuid() == 0 and all(shutil.which(x) for x in ("setpriv", "unshare"))
OK = [0, 0]
try:
    sys.stdout.reconfigure(errors="replace")
except (AttributeError, ValueError):
    pass


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK    " if cond else "ECHEC ") + nom + ("" if cond else " — " + str(detail)[:700]), flush=True)


def essai(nom, f):
    try:
        f()
    except Exception as e:
        verifier(nom, False, "exception %s : %s" % (type(e).__name__, e))


def texte(*rel):
    try:
        return open(os.path.join(RACINE, *rel), encoding="utf-8").read().replace("\r\n", "\n")
    except (OSError, UnicodeDecodeError):
        return ""


def b(p):
    return p.replace("\\", "/")


def bash(script, *args, env=None, timeout=120):
    r = subprocess.run([BASH, "-c", script, "essai"] + list(args), capture_output=True, text=True, timeout=timeout,
                       env=env, encoding="utf-8", errors="replace")
    return r.returncode, r.stdout, r.stderr


PYDIR = os.path.join(TMP, "py")
os.makedirs(PYDIR)
open(os.path.join(PYDIR, "python3"), "w", newline="\n").write('#!/bin/bash\nexec "%s" "$@"\n' % b(sys.executable))
os.chmod(os.path.join(PYDIR, "python3"), 0o755)
VD = os.path.join(RACINE, "bin", "ianpf-verif-droits")


def verif_droits(R, env=None, args=()):
    """ianpf-verif-droits sur une arborescence d'essai ; comptes et groupes simulés."""
    e = dict(os.environ, IANPF_DROITS_RACINE=b(R), PATH=b(PYDIR) + os.pathsep + os.environ.get("PATH", ""))
    e.update(env or {})
    r = subprocess.run([BASH, b(VD)] + list(args), capture_output=True, text=True, timeout=180, env=e,
                       encoding="utf-8", errors="replace")
    return r.returncode, [l for l in r.stdout.splitlines() if l.startswith("DERIVE")], r.stdout, r.stderr


def arbre():
    R = tempfile.mkdtemp(prefix="droits-", dir=TMP)
    os.makedirs(os.path.join(R, "etc", "ianpf"))
    for d in ("var/lib/ianpf", "run/ianpf"):
        os.makedirs(os.path.join(R, d))
        if LINUX:
            os.chmod(os.path.join(R, d), 0o751 if "var" in d else 0o750)
    return R


def ids():
    if not LINUX:
        return 0, 0
    return os.getuid(), os.getgid()



# ================================================================ AD-M1 : la batterie ne se refuse plus elle-même
def ad_m1():
    bt = texte("banc", "batterie.sh")
    i, j = bt.find("# AD-M1 (vérification de 5f42abc)"), bt.find("x bash banc/ianpf-banc.sh switch")
    bloc = bt[i:j] if 0 <= i < j else ""
    verifier("AD-M1 batterie.sh : « migrer » (dépôt) seulement si le produit est installé au banc ET sa copie installée "
             "connaît « migrer » ; sinon laissé à la série installation (jamais un ARRÊT)",
             "grep -q 'migrer)' /opt/ianpf/banc/machines.sh" in bloc and "laissé à la série installation" in bloc
             and bloc.count("arret_sortir") == 1)
    if not BASH or not bloc:
        return
    res = {}
    for cas in ("sans-produit", "copie-ancienne", "copie-neuve-echec"):
        T = tempfile.mkdtemp(prefix="adm1-", dir=TMP)
        conf, mach = os.path.join(T, "ianpf.conf"), os.path.join(T, "machines.sh")
        if cas != "sans-produit":
            open(conf, "w", newline="\n").write('MODE="banc"\n')
            open(mach, "w", newline="\n").write("case $1 in\n  start) ;;\nesac\n" if cas == "copie-ancienne"
                                                else "case $1 in\n  migrer) exit 1 ;;\nesac\n")
        bb = bloc.replace("/etc/ianpf/ianpf.conf", b(conf)).replace("/opt/ianpf/banc/machines.sh", b(mach))
        script = ('J=%s/j; D=%s; note() { echo "$*" >> "$J"; }; x() { "$@"; }; maj_hote_remettre() { :; }; '
                  'arret_sortir() { echo "ARRET $1"; exit 2; }; bash() { [ "$2" = migrer ] && return 1; command bash "$@"; }\n'
                  % (b(T), b(T))) + bb + "\necho SUITE\n"
        rc, out, err = globals()["bash"](script)
        res[cas] = (rc, out.strip(), open(os.path.join(T, "j"), encoding="utf-8").read().strip() if os.path.exists(os.path.join(T, "j")) else "")
    ok = res["sans-produit"][1] == "SUITE" and "laissé à la série installation" in res["sans-produit"][2] \
        and res["copie-ancienne"][1] == "SUITE" and "laissé à la série installation" in res["copie-ancienne"][2] \
        and "ARRET machines-migrer" in res["copie-neuve-echec"][1]
    verifier("AD-M1 joué : sans produit et copie installée ancienne -> la batterie continue (noté) ; copie neuve qui "
             "échoue -> ARRÊT gardé", ok, res)


essai("AD-M1", ad_m1)


# ================================================================ AD-B1 : statistiques, effacement complet
def ad_b1():
    ins = texte("install.sh")
    k = ins.find("python3 -I /opt/ianpf/agent/ianpf_stats.py migrer")
    verifier("AD-B1 install.sh : sans marque stats-oui (refus d'avant, arrêt forcé des compteurs) : identifiant et journal "
             "EFFACÉS, jamais migrés", "if [ -f /var/lib/ianpf/stats-oui ]; then" in ins[max(0, k - 300):k]
             and "python3 -I /opt/ianpf/agent/ianpf_stats.py effacer" in ins[k:k + 500])
    ad = texte("bin", "ianpf-adapter")
    verifier("AD-B1 ianpf-adapter (box mise à jour) : même règle (effacer sans marque, migrer avec)",
             # AE-B1 (a1168d0) : décidé aussi sur l'accord ; l'effacement suit (service arrêté avant)
             re.search(r'if \[ ! -f "\$VARLIB/stats-oui" \] (?:.|\n){0,400}?then\n(?:.*\n){0,2}?.*python3 -I "\$R/agent/ianpf_stats.py" effacer', ad) is not None)
    verifier("AD-B1 preuve-stats garde et remet AUSSI le journal des envois (son « non » l'efface)",
             "journal.avant /var/lib/ianpf/stats/stats-envoyes.jsonl" in texte("banc", "preuve-stats.sh"))
    # « non » : envoi en cours ARRÊTÉ avant l'effacement
    sys.path.insert(0, os.path.join(RACINE, "ui"))
    import ianpf_action as A
    ordre = []
    av = (A.systemctl, A.effacer_stats, A.MARQUE_STATS)
    try:
        A.systemctl = lambda op, u, d=120: ordre.append(("systemctl", op, u)) or True
        A.effacer_stats = lambda: ordre.append(("effacer",))
        A.MARQUE_STATS = os.path.join(TMP, "stats-oui")
        C.ecrire_conf("STATS_ANONYMES", "non")
        A._marque_stats()
    finally:
        A.systemctl, A.effacer_stats, A.MARQUE_STATS = av
    verifier("AD-B1 « non » : ianpf-stats.service ARRÊTÉ avant l'effacement (un envoi en cours ne réécrit plus rien)",
             ordre[:1] == [("systemctl", "stop", "ianpf-stats.service")] and ("effacer",) in ordre, ordre)   # AE-B3 : reset-failed entre les deux
    # envoi dont l'accord tombe pendant la requête : rien réécrit
    spec = importlib.util.spec_from_file_location("ianpf_stats_ad", os.path.join(AGENT, "ianpf_stats.py"))
    S = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(S)
    d = os.path.join(TMP, "stats-ad")
    os.makedirs(d)
    S.DOSSIER = d
    S.ETAT, S.JOURNAL = os.path.join(d, "stats.json"), os.path.join(d, "stats-envoyes.jsonl")
    S.ANCIEN_ETAT, S.ANCIEN_JOURNAL = os.path.join(TMP, "a-stats.json"), os.path.join(TMP, "a-stats-envoyes.jsonl")
    conf = {"STATS_ANONYMES": "oui", "STATS_CHOIX": "2026-12-17T10:00:00"}
    S.C = types.SimpleNamespace(lire_conf=lambda: dict(conf), **{k: getattr(C, k) for k in dir(C) if not k.startswith("__") and k != "lire_conf"})
    S.adresse = lambda: "https://stats.invalid/api"
    import urllib.request, urllib.error

    class Ouvreur:
        def open(self, req, timeout=None):
            conf["STATS_ANONYMES"] = "non"          # « non » donné pendant la requête : tout est effacé
            for f in (S.ETAT, S.JOURNAL):
                try:
                    os.remove(f)
                except OSError:
                    pass
            raise urllib.error.URLError("coupé")
    av_bo = urllib.request.build_opener
    os.environ["IANPF_STATS_ESSAI"] = "1"
    try:
        urllib.request.build_opener = lambda *a: Ouvreur()
        r = S.envoyer("actif")
    finally:
        urllib.request.build_opener = av_bo
        os.environ.pop("IANPF_STATS_ESSAI", None)
    verifier("AD-B1 « non » pendant un envoi : ni état ni journal réécrits après l'effacement (identifiant parti pour de bon)",
             not os.path.exists(S.ETAT) and not os.path.exists(S.JOURNAL), (r, os.listdir(d)))


essai("AD-B1", ad_b1)


# ================================================================ AD-B2 : minuteur
def ad_b2():
    tm = texte("etc", "ianpf-verif-droits.timer")
    verifier("AD-B2 minuteur des droits : OnActiveSec (une heure après chaque activation), plus OnBootSec (parti aussitôt "
             "à chaque installation ou mise à jour)", re.search(r"^OnActiveSec=1h$", tm, re.M) is not None
             and re.search(r"^OnBootSec=", tm, re.M) is None)


essai("AD-B2", ad_b2)


# ================================================================ AD-B3 : retour arrière, activation
def ad_b3():
    ad = texte("bin", "ianpf-adapter")
    verifier("AD-B3 minuteur activé mais pas en marche : démarré à CHAQUE passage ; posé sans lien : échec DIT",
             "! systemctl is-active -q ianpf-verif-droits.timer" in ad and "ianpf-verif-droits.timer(non activé)" in ad)
    if not BASH or not LINUX:
        print("SAUTÉ AD-B3 retour arrière joué : bash Linux requis", flush=True)
        return
    T = os.path.join(TMP, "adb3")
    SD, man, fx = os.path.join(T, "sd"), os.path.join(T, "manifestes"), os.path.join(T, "fx")
    for x in (SD, man, fx):
        os.makedirs(x)
    os.chmod(man, 0o700)
    open(os.path.join(SD, "ianpf-verif-droits.timer"), "w", newline="\n").write("[Timer]\n")
    import hashlib
    h = hashlib.sha256(b"[Timer]\n").hexdigest()          # posé par cette version (empreinte de la pose)
    open(os.path.join(man, "9.9.9.manifeste"), "w", newline="\n").write("pose %s - %s\n" % (h, b(os.path.join(SD, "ianpf-verif-droits.timer"))))
    os.chmod(os.path.join(man, "9.9.9.manifeste"), 0o600)
    journal = os.path.join(T, "systemctl.log")
    open(os.path.join(fx, "systemctl"), "w", newline="\n").write('#!/bin/bash\necho "$*" >> "%s"\nexit 0\n' % b(journal))
    os.chmod(os.path.join(fx, "systemctl"), 0o755)
    env = dict(os.environ, IANPF_SYSTEMD_DIR=b(SD), IANPF_TMPFILES_DIR=b(os.path.join(T, "tf")),
               IANPF_ADAPTER_MANIFESTES=b(man), IANPF_VARLIB=b(os.path.join(T, "varlib")),
               IANPF_EVTS=b(os.path.join(T, "evts.jsonl")), IANPF_MAJ_LIEN=b(os.path.join(T, "lien")),
               IANPF_MAJ_VERSIONS=b(os.path.join(T, "versions")),
               PATH=b(fx) + os.pathsep + b(PYDIR) + os.pathsep + os.environ.get("PATH", ""))
    r = subprocess.run([BASH, b(os.path.join(RACINE, "bin", "ianpf-adapter")), "defaire", "9.9.9"], capture_output=True,
                       text=True, env=env, timeout=120, encoding="utf-8", errors="replace")
    appels = open(journal).read() if os.path.exists(journal) else ""
    verifier("AD-B3 retour arrière (« defaire ») : minuteur des droits retiré du disque ET arrêté (plus chargé sans fichier)",
             not os.path.exists(os.path.join(SD, "ianpf-verif-droits.timer")) and "stop --no-block ianpf-verif-droits.timer" in appels,
             (r.returncode, appels, r.stderr[-300:]))


essai("AD-B3", ad_b3)


# ================================================================ AD-B4 : réparation = contrôle
def ad_b4():
    a = texte("agent", "ianpf_action.py")
    verifier("AD-B4 reparer_droits remet AUSSI le groupe root d'etat.json et d'evenements.jsonl (le contrôle l'exige)",
             re.search(r"_ajuster\(os\.path\.join\(VARLIB, nom\), 0, 0, (?:ajouter=0o600, )?retirer=0o077\)", a) is not None)   # AE-B5 : + bits 0600


essai("AD-B4", ad_b4)


# ================================================================ AD-B5 : ianpf-verif-droits
def ad_b5():
    u = texte("etc", "ianpf-verif-droits.service")
    verifier("AD-B5 commentaire de l'unité : statique, NON lue par le contrôle des services du banc ; délai ou mémoire "
             "dépassés sans évènement", "ne la lit PAS" in u and "SANS évènement" in u)
    if not BASH:
        return
    R = arbre()
    faux = os.path.join(TMP, "faux-py")
    os.makedirs(faux)
    open(os.path.join(faux, "python3"), "w", newline="\n").write("#!/bin/bash\nexit 1\n")
    os.chmod(os.path.join(faux, "python3"), 0o755)
    uid, gid = ids()
    simul = {"IANPF_DROITS_UID_ROOT": str(uid), "IANPF_DROITS_GROUPES": "root=%d" % gid,
             "IANPF_DROITS_UTILISATEURS": "ianpf-ui=%d" % (61001 if uid != 61001 else 61002),   # jamais l uid qui joue l essai
             "PATH": b(faux) + os.pathsep + os.environ.get("PATH", "")}
    e = dict(os.environ, IANPF_DROITS_RACINE=b(R))
    e.update(simul)
    r = subprocess.run([BASH, b(VD)], capture_output=True, text=True, timeout=180, env=e, encoding="utf-8", errors="replace")
    verifier("AD-B5 parcours des ACL interrompu (python3 en échec) : DÉRIVE dite, plus « aucune ACL » sur un parcours "
             "incomplet", any(l.startswith("DERIVE") and "INCOMPLET" in l for l in r.stdout.splitlines()), r.stdout[-400:])
    if not LINUX:
        print("SAUTÉ AD-B5 nom à saut de ligne : Linux requis", flush=True)
        return
    R = arbre()
    p = os.path.join(R, "var", "lib", "ianpf", "x\nDERIVE  fausse-ligne")
    open(p, "w").close()
    os.chmod(p, 0o666)
    rc, d, out, err = verif_droits(R, {k: v for k, v in simul.items() if k != "PATH"})
    verifier("AD-B5 nom à saut de ligne ouvert à tous : dérive vraie, CITÉE (aucune fausse ligne DERIVE fabriquée)",
             all("ianpf/x" in l for l in out.splitlines() if "fausse-ligne" in l)
             and any("modifiable par tous" in l and "ianpf/x" in l and "fausse-ligne" in l for l in d),
             d)


essai("AD-B5", ad_b5)


# ================================================================ AD-B6 : comparaison liste / code
def ad_b6():
    e = texte("banc", "essai-verification-a68fa54.py")
    verifier("AD-B6 comparaison liste fermée / code : os.fchown, les trois racines, appels de la ligne un par un ; arbre "
             "conforme avec etat.json et evenements.jsonl",
             "os\\.fchown" in e and 'RACINES = ("/var/lib/ianpf/", "/etc/ianpf/", "/run/ianpf/")' in e and "def args_appel(" in e
             and 'for f in ("etat.json", "evenements.jsonl"):' in e)


essai("AD-B6", ad_b6)


# ================================================================ AD-B7 : root exigé
def ad_b7():
    import ast
    t = texte("agent", "ianpf_mcp.py")
    arbre_ = ast.parse(t)
    bloc = [n for n in arbre_.body if isinstance(n, ast.If) and "__main__" in ast.dump(n.test)]
    appel = bloc and any(isinstance(x, ast.Call) and getattr(x.func, "attr", "") == "exiger_root"
                         and any(k.arg == "json_sortie" and getattr(k.value, "value", True) is False for k in x.keywords)
                         for x in ast.walk(bloc[0]))
    e = texte("banc", "essai-verification-a68fa54.py")
    verifier("AD-B7 ianpf_mcp.py : exiger_root APPELÉ en tête de son bloc principal, sans ligne JSON (protocole MCP) ; "
             "plus exempté ; porte par l'arbre syntaxique", bool(appel) and '"ianpf_mcp.py":' not in e and "def appel_ast(" in e)


essai("AD-B7", ad_b7)


# ================================================================ AD-B8 : migration, chaque déplacement dit aussitôt
def ad_b8():
    spec = importlib.util.spec_from_file_location("ianpf_stats_b8", os.path.join(AGENT, "ianpf_stats.py"))
    S = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(S)
    d = os.path.join(TMP, "stats-b8")
    os.makedirs(os.path.join(d, "stats", "stats-envoyes.jsonl"))       # 2e déplacement impossible (dossier en place)
    S.DOSSIER = os.path.join(d, "stats")
    S.ETAT, S.JOURNAL = os.path.join(S.DOSSIER, "stats.json"), os.path.join(S.DOSSIER, "stats-envoyes.jsonl")
    S.ANCIEN_ETAT, S.ANCIEN_JOURNAL = os.path.join(d, "stats.json"), os.path.join(d, "stats-envoyes.jsonl")
    open(S.ANCIEN_ETAT, "w").write('{"id": "x"}')
    open(S.ANCIEN_JOURNAL, "w").write("{}\n")
    open(os.path.join(S.JOURNAL, "occupe"), "w").close()      # dossier non vide, plus ancien : remplacement refusé
    os.utime(S.JOURNAL, (1000, 1000))
    notes, err = [], None
    try:
        S.migrer(noter=lambda a, n: notes.append((a, n)))
    except Exception as x:
        err = type(x).__name__
    verifier("AD-B8 migration qui échoue au 2e fichier : le 1er déplacement est DÉJÀ dit (noté au manifeste par "
             "l'adaptateur, défait au retour arrière)", err is not None and notes == [(S.ANCIEN_ETAT, S.ETAT)], (err, notes))
    ad = texte("bin", "ianpf-adapter")
    verifier("AD-B8 ianpf-adapter note les déplacements MÊME si la migration échoue",
             'migres=$(python3 -I "$R/agent/ianpf_stats.py" migrer 2>/dev/null); rc_m=$?' in ad)


essai("AD-B8", ad_b8)


# ================================================================ AD-B9 : remise à travers un lien
def ad_b9():
    sr = texte("banc", "preuve-services-sans-root.sh")
    i, j = sr.find("\n# AB-B6 : la remise ne retire"), sr.find("\nnettoyer() {")
    bloc = sr[i:j] if 0 <= i < j else ""
    verifier("AD-B9 preuve interrompue : écarts NOMMÉS sans y toucher", "écart laissé" in bloc)
    if not BASH or not LINUX or not bloc:
        print("SAUTÉ AD-B9 lien final : bash Linux requis", flush=True)
        return
    d = tempfile.mkdtemp(prefix="remise-b9-", dir=TMP)
    scen = bloc + """
cd "$1" || exit 1; TMPD=$PWD/tmpd; mkdir -p "$TMPD" D3 ailleurs; echo intact > ailleurs/cible
echo origine > D3/c
releve D3
rm -f D3/c; ln -s ../ailleurs/cible D3/c          # objet devenu lien pendant la preuve
apres D3
rendre D3 >/dev/null
printf '%s|%s|%s' "$(cat ailleurs/cible)" "$([ -L D3/c ] && echo lien || echo fichier)" "$(cat D3/c)"
"""
    rc, out, err = bash(scen, b(d))
    verifier("AD-B9 objet devenu lien pendant la preuve : remis en fichier, la cible du lien JAMAIS écrite",
             out.strip() == "intact|fichier|origine", (out, err[-300:]))


essai("AD-B9", ad_b9)

shutil.rmtree(TMP, ignore_errors=True)
print("Bilan : %d réussis, %d échoués." % tuple(OK))
sys.exit(0 if OK[1] == 0 else 1)
