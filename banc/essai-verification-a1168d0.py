#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE des correctifs de la VÉRIFICATION INDÉPENDANTE de a1168d0 (17/12/2026,
# revue-securite-171226/verification-a1168d0.md) et de la porte p32h (essai-maj-chaine). Chaque contrôle ÉCHOUE sur
# a1168d0 et PASSE après ; les cas joués qui demandent Linux ou root sont sautés ailleurs.
#   p32h   uids simulés jamais celui de l'essai ; faux serveur d'essai-ia-locale sans « Broken pipe »
#   AE-B1  effacement des statistiques décidé sur l'accord (adaptateur, passage quotidien)
#   AE-B2  preuve-stats joue un vrai « non » et constate l'effacement     AE-B3  unité jamais laissée en échec ; trace
#   AE-B4  verif-droits : /etc/ianpf cité, attributs illisibles, cause    AE-B5  snmp/ sans compte ; bits 0600
#   AE-B6  porte : appel atteint, deux ordres, tmpfiles.d                 AE-B7  contrôle sauté pendant une batterie
#   AE-B8  remise en un geste                                             AE-B9  notice ; une seule liste
#   python3 -I banc/essai-verification-a1168d0.py [racine]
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
TMP = tempfile.mkdtemp(prefix="ianpf-verification-a1168d0-")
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



def charger_stats(nom):
    spec = importlib.util.spec_from_file_location(nom, os.path.join(AGENT, "ianpf_stats.py"))
    S = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(S)
    d = os.path.join(TMP, nom)
    os.makedirs(os.path.join(d, "stats"))
    S.DOSSIER = os.path.join(d, "stats")
    S.ETAT, S.JOURNAL = os.path.join(S.DOSSIER, "stats.json"), os.path.join(S.DOSSIER, "stats-envoyes.jsonl")
    S.ANCIEN_ETAT, S.ANCIEN_JOURNAL = os.path.join(d, "stats.json"), os.path.join(d, "stats-envoyes.jsonl")
    return S, d


# ================================================================ porte p32h : essai-maj-chaine (uid 65534)
def p32h():
    e = texte("banc", "essai-verification-a68fa54.py")
    i = e.find("AC-B5 liste dans les DEUX sens")
    bloc = e[max(0, i - 2500):i]
    verifier("p32h essai a68fa54 (AC-B5 deux sens) : uids simulés jamais celui qui joue l'essai (65534 sous "
             "essai-maj-chaine = l'ancien ianpf-ui simulé : maj/depot et maj/recu n'étaient pas vus)",
             "x != uid" in bloc and "ianpf-ui=65534 ianpf-ia=65533" not in bloc)
    il = texte("banc", "essai-ia-locale.py")
    verifier("p32h essai-ia-locale : client qui coupe exprès = aucune trace « Broken pipe » du faux serveur "
             "(TUBE-FERMÉ essai-ia-locale-sans-remise)", re.search(r"def handle_error\(self, request, client_address\):\n(?:.*\n){0,4}.*BrokenPipeError", il) is not None)


essai("p32h", p32h)


# ================================================================ AE-B1 : effacement décidé sur l'ACCORD
def ae_b1():
    ad = texte("bin", "ianpf-adapter")
    i = ad.find("# AE-B1 (vérification de a1168d0)")
    verifier("AE-B1 ianpf-adapter : effacement décidé sur l'accord (« oui » ET choix daté dans ianpf.conf) ET la marque",
             i > 0 and "grep -Eq '^STATS_ANONYMES=\"?oui' /etc/ianpf/ianpf.conf" in ad[i:i + 800]
             and "grep -Eq '^STATS_CHOIX=\"?[0-9]{4}-' /etc/ianpf/ianpf.conf" in ad[i:i + 800])
    S, d = charger_stats("stats-ae1")
    conf = {"STATS_ANONYMES": "non", "STATS_CHOIX": "2026-12-17T10:00:00"}      # refus écrit à la main, marque restée
    S.C = types.SimpleNamespace(lire_conf=lambda: dict(conf), **{k: getattr(C, k) for k in dir(C) if not k.startswith("__") and k != "lire_conf"})
    for f in (S.ETAT, S.JOURNAL):
        open(f, "w").write("{}\n")
    r = S.quotidien()
    verifier("AE-B1 passage quotidien sans accord (refus écrit à la main) : identifiant et journal EFFACÉS",
             not os.path.exists(S.ETAT) and not os.path.exists(S.JOURNAL), (r, os.listdir(S.DOSSIER)))
    if not (ROOT_LINUX and BASH and os.path.isdir("/var/lib/ianpf") and os.path.isdir("/etc/ianpf")):
        print("SAUTÉ [root] AE-B1 adaptateur joué (espace de montage privé) : root Linux et /var/lib/ianpf, /etc/ianpf requis", flush=True)
        return
    res = {}
    for cas, ligne in (("refus-main", 'STATS_ANONYMES=non\nSTATS_CHOIX="2026-12-17T10:00:00"\n'),
                       ("accord", 'STATS_ANONYMES=oui\nSTATS_CHOIX="2026-12-17T10:00:00"\n')):
        T = tempfile.mkdtemp(prefix="ae1-", dir=TMP)
        os.chmod(T, 0o755)
        script = r'''set -u
mount -t tmpfs -o mode=755 none /var/lib/ianpf && mount -t tmpfs -o mode=755 none /etc/ianpf || exit 9
printf 'MODE="banc"\n%s' "$1" > /etc/ianpf/ianpf.conf
mkdir -p /var/lib/ianpf/stats; echo '{"id":"x"}' > /var/lib/ianpf/stats/stats.json; echo 2026 > /var/lib/ianpf/stats-oui
mkdir -m 700 "$2/m"
# version jouée = disposition livrée (etc/ devient etc-modeles/, comme construire-version.sh) ; découpeur simulé
mkdir -p "$2/ver/bin" "$2/ver/etc-modeles" && cp -a "$3/agent" "$2/ver/agent" && cp "$3/bin/ianpf-adapter" "$2/ver/bin/" || exit 9
printf '  /var/lib/ianpf/rpz-menaces-[0-9][0-9].zone r,\n' > "$2/ver/etc-modeles/apparmor-unbound-ianpf"
printf 'for i in range(16): print("m%%02d.ianpf" %% i)\n' > "$2/ver/bin/ianpf-rpz-decouper"
IANPF_SYSTEMD_DIR="$2/sd" IANPF_TMPFILES_DIR="$2/tf" IANPF_ADAPTER_MANIFESTES="$2/m" IANPF_ADAPTER_SANS_SYSTEMCTL=1 \
  IANPF_AA_PROFIL="$2/absent" IANPF_CLE_LICENCES="$2/cle.pem" IANPF_RESTAURATION_DOSSIER="$2/rest" \
  IANPF_MAJ_LIEN="$2/lien" IANPF_MAJ_VERSIONS="$2/v" IANPF_EVTS="$2/evts" bash "$2/ver/bin/ianpf-adapter" 9.9.9 > "$2/sortie" 2>&1
echo "rc=$?" >> "$2/sortie"
[ -e /var/lib/ianpf/stats/stats.json ] && echo GARDE || echo EFFACE
'''
        r = subprocess.run(["unshare", "-m", "--propagation", "private", "bash", "-c", script, "x", ligne, T, RACINE],
                           capture_output=True, text=True, timeout=300)
        res[cas] = (r.stdout.strip().splitlines() or ["?"])[-1]
        try:
            trace = open(os.path.join(T, "sortie"), encoding="utf-8", errors="replace").read()
        except OSError:
            trace = r.stderr
        if "rc=0" not in trace:
            res[cas + "-trace"] = trace[-400:]
    verifier("[root] AE-B1 adaptateur joué : refus écrit à la main (marque restée) -> EFFACÉ ; accord daté + marque -> GARDÉ",
             res == {"refus-main": "EFFACE", "accord": "GARDE"}, res)


essai("AE-B1", ae_b1)


# ================================================================ AE-B2 : preuve-stats joue un vrai « non »
def ae_b2():
    ps = texte("banc", "preuve-stats.sh")
    i = ps.find("r S7 ")
    fin = ps[i:]
    verifier("AE-B2 preuve-stats : « non » réel en fin, effacement CONSTATÉ (4 fichiers, restes, marque) ; état d'avant "
             "remis par le service d'actions, fichiers d'avant seulement si l'accord d'avant était donné",
             i > 0 and "choix non; sleep 1" in ps[max(0, i - 600):i] and "stats-oui" in ps[max(0, i - 600):i]
             and re.search(r'if \[ "\$\{AVANT_S:-non\}" = oui \] && \[ -n "\$\{AVANT_C:-\}" \]; then\n  choix oui', fin) is not None
             and "\n[ -f $T/stats.avant ] && cp" not in ps)


essai("AE-B2", ae_b2)


# ================================================================ AE-B3 : unité jamais laissée en échec ; trace
def ae_b3():
    sys.path.insert(0, os.path.join(RACINE, "ui"))
    import ianpf_action as A
    ordre = []
    av = (A.systemctl, A.effacer_stats, A.MARQUE_STATS)
    try:
        A.systemctl = lambda op, u, d=120: ordre.append((op, u)) or True
        A.effacer_stats = lambda: ordre.append(("effacer",))
        A.MARQUE_STATS = os.path.join(TMP, "stats-oui-b3")
        C.ecrire_conf("STATS_ANONYMES", "non")
        A._marque_stats()
    finally:
        A.systemctl, A.effacer_stats, A.MARQUE_STATS = av
    verifier("AE-B3 « non » : arrêt PUIS remise à zéro de l'échec (unité jamais laissée rouge) PUIS effacement",
             ordre[:3] == [("stop", "ianpf-stats.service"), ("reset-failed", "ianpf-stats.service"), ("effacer",)], ordre)
    ad = texte("bin", "ianpf-adapter")
    i = ad.find("# AE-B1 (vérification de a1168d0)")
    manque = [f for f in sorted(os.listdir(os.path.join(RACINE, "ui", "langues")))
              if f.endswith(".json") and ".bak" not in f and not json.loads(texte("ui", "langues", f)).get("msg.stats_effacees")]
    verifier("AE-B3 adaptateur : service arrêté AVANT l'effacement ; effacement réel = évènement « msg.stats_effacees » "
             "(24 langues)", i > 0 and ad.find("systemctl stop ianpf-stats.service", i) < ad.find("ianpf_stats.py\" effacer", i)
             and "msg.stats_effacees" in ad[i:i + 1500] and not manque, manque)


essai("AE-B3", ae_b3)


# ================================================================ AE-B4 : ianpf-verif-droits
def ae_b4():
    if not BASH:
        return
    uid, gid = ids()
    res = {}
    for cas, prog in (("err", "#!/bin/bash\ncat >/dev/null\nprintf 'ERR\\t/x/illisible (Operation not permitted)\\n__FIN_ACL__\\n'\n"),
                      ("cause", "#!/bin/bash\ncat >/dev/null\necho 'OSError: boum-de-l-essai' >&2\nexit 1\n")):
        R = arbre()
        faux = os.path.join(TMP, "py-" + cas)
        os.makedirs(faux)
        open(os.path.join(faux, "python3"), "w", newline="\n").write(prog)
        os.chmod(os.path.join(faux, "python3"), 0o755)
        e = dict(os.environ, IANPF_DROITS_RACINE=b(R), IANPF_DROITS_UID_ROOT=str(uid), IANPF_DROITS_GROUPES="root=%d" % gid,
                 IANPF_DROITS_UTILISATEURS="ianpf-ui=61001", PATH=b(faux) + os.pathsep + os.environ.get("PATH", ""))
        r = subprocess.run([BASH, b(VD)], capture_output=True, text=True, timeout=180, env=e, encoding="utf-8", errors="replace")
        res[cas] = [l for l in r.stdout.splitlines() if l.startswith("DERIVE")]
    verifier("AE-B4 lecture d'attributs refusée : dérive « attributs illisibles » (plus prise pour une ACL ni sautée)",
             any("/x/illisible" in l and "attributs illisibles" in l for l in res["err"]), res["err"])
    verifier("AE-B4 parcours INCOMPLET : la cause (sortie d'erreur de python3) est dans le message",
             any("INCOMPLET" in l and "boum-de-l-essai" in l for l in res["cause"]), res["cause"])
    if not LINUX:
        print("SAUTÉ AE-B4 nom à saut de ligne sous /etc/ianpf : Linux requis", flush=True)
        return
    R = arbre()
    p = os.path.join(R, "etc", "ianpf", "y\nDERIVE  fausse-etc")
    open(p, "w").close()
    os.chmod(p, 0o666)
    rc, d, out, _e = verif_droits(R, {"IANPF_DROITS_UID_ROOT": str(uid), "IANPF_DROITS_GROUPES": "root=%d" % gid,
                                      "IANPF_DROITS_UTILISATEURS": "ianpf-ui=61001"})
    verifier("AE-B4 /etc/ianpf : nom à saut de ligne ouvert à tous = dérive CITÉE (aucune fausse ligne)",
             all("ianpf/y" in l for l in out.splitlines() if "fausse-etc" in l) and any("ianpf/y" in l and "fausse-etc" in l for l in d), d)


essai("AE-B4", ae_b4)


# ================================================================ AE-B5 / AD-B4 : snmp/ sans compte ; bits 0600
def ae_b5():
    verifier("AE-B5 réparation : bits 0600 AJOUTÉS à etat.json et au journal (le contrôle les exige)",
             "_ajuster(os.path.join(VARLIB, nom), 0, 0, ajouter=0o600, retirer=0o077)" in texte("agent", "ianpf_action.py"))
    if not BASH or not LINUX:
        print("SAUTÉ AE-B5 dossier snmp sans compte : bash Linux requis", flush=True)
        return
    uid, gid = ids()
    simul = {"IANPF_DROITS_UID_ROOT": str(uid), "IANPF_DROITS_GROUPES": "root=%d" % gid,
             "IANPF_DROITS_UTILISATEURS": "ianpf-ui=61001 ianpf-ia=61002 ianpf-postes=61003"}   # Debian-snmp ABSENT
    res = {}
    for cas in ("vide", "plein"):
        R = arbre()
        sn = os.path.join(R, "var", "lib", "ianpf", "snmp")
        os.makedirs(sn)
        os.chmod(sn, 0o700)
        if cas == "plein":
            open(os.path.join(sn, "snmpd.conf"), "w").close()
        res[cas] = [l for l in verif_droits(R, simul)[1] if "/snmp" in l]
    verifier("AD-B4 / AE-B5 compte Debian-snmp retiré : dossier snmp/ VIDE et fermé = aucune dérive ; non vide = dérive",
             res["vide"] == [] and any("compte Debian-snmp absent" in l for l in res["plein"]), res)


essai("AE-B5", ae_b5)


# ================================================================ AE-B6 : porte « root exigé » et liste / code
def ae_b6():
    import ast
    e = texte("banc", "essai-verification-a68fa54.py")
    arbre_ = ast.parse(e)
    src = {n.name: ast.get_source_segment(e, n) for n in arbre_.body if isinstance(n, ast.FunctionDef)}
    ns = {}
    ok = all(k in src for k in ("appel_ast", "principal_ast"))
    if ok:
        for k in ("_est_principal", "appel_ast", "principal_ast"):
            if k in src:
                exec(src[k], ns)
    jamais = 'import sys\ndef inutile():\n    V.exiger_root("x")\nif __name__ == "__main__":\n    print(1)\n'
    atteint = 'import sys\ndef principal():\n    V.exiger_root("x")\nif "__main__" == __name__:\n    principal()\n'
    r = ok and (ns["appel_ast"](jamais), ns["appel_ast"](atteint), ns["principal_ast"](atteint))
    verifier("AE-B6 porte : appel dans une fonction JAMAIS appelée refusé ; appel atteint accepté ; bloc principal "
             "« \"__main__\" == __name__ » reconnu", r == (False, True, True), r)
    verifier("AE-B6 comparaison liste / code : lignes tmpfiles.d (« d /run/ianpf/… compte ») vues",
             r"[dDvqQ]\s+(/(?:var/lib|run|etc)/ianpf/" in e)


essai("AE-B6", ae_b6)


# ================================================================ AE-B7 : pas de contrôle au milieu d'une batterie
def ae_b7():
    u = texte("etc", "ianpf-verif-droits.service")
    bt = texte("banc", "batterie.sh")
    unit = u[u.find("[Unit]"):u.find("[Service]")]
    verifier("AE-B7 contrôle quotidien SAUTÉ nommément pendant une batterie (condition sur /run/ianpf-banc-batterie, "
             "posée par batterie.sh et retirée à sa sortie)", "ConditionPathExists=!/run/ianpf-banc-batterie" in unit
             and ": > /run/ianpf-banc-batterie; trap 'rm -f /run/ianpf-banc-batterie' EXIT" in bt)


essai("AE-B7", ae_b7)


# ================================================================ AE-B8 : remise en un geste
def ae_b8():
    sr = texte("banc", "preuve-services-sans-root.sh")
    i, j = sr.find("\n# AB-B6 : la remise ne retire"), sr.find("\nnettoyer() {")
    bloc = sr[i:j] if 0 <= i < j else ""
    if not BASH or not LINUX or not bloc:
        verifier("AE-B8 remise : copie voisine puis UN renommage", "mv -T -f -- \"$1/$f.ianpf-remise\" \"$1/$f\"" in sr)
        return
    d = tempfile.mkdtemp(prefix="remise-b8-", dir=TMP)
    scen = bloc + """
cd "$1" || exit 1; TMPD=$PWD/tmpd; mkdir -p "$TMPD" D4
echo origine > D4/e
releve D4
rm -f D4/e; mkdir D4/e; echo x > D4/e/dedans     # objet devenu un DOSSIER pendant la preuve
apres D4
rendre D4
"""
    rc, out, err = bash(scen, b(d))
    verifier("AE-B8 objet devenu dossier : « NON remis » dit (plus de « remis » après un geste refusé)",
             "e NON remis" in out and "remis e" not in out.replace("NON remis", ""), (out, err[-300:]))


essai("AE-B8", ae_b8)


# ================================================================ AE-B9 : notice ; une seule liste
def ae_b9():
    fr = json.loads(texte("ui", "langues", "fr.json")).get("choix.stats_aide", "")
    en = json.loads(texte("ui", "langues", "en.json")).get("choix.stats_aide", "")
    verifier("AE-B9 aide de la case (24 langues, ici fr/en) et README : décocher EFFACE identifiant et journal ; nouvel "
             "accord = nouvel identifiant", "efface aussi l'identifiant" in fr and "also erases the identifier" in en
             and "Décocher **efface**" in texte("README.md"))
    a = texte("agent", "ianpf_action.py")
    i = a.find("def effacer_stats():")
    verifier("AE-B9 une seule liste d'effacement (celle d'ianpf_stats) ; usage d'ianpf_stats complet",
             "import ianpf_stats as S" in a[i:i + 900] and "apercu | migrer | effacer" in texte("agent", "ianpf_stats.py"))


essai("AE-B9", ae_b9)

shutil.rmtree(TMP, ignore_errors=True)
print("Bilan : %d réussis, %d échoués." % tuple(OK))
sys.exit(0 if OK[1] == 0 else 1)
