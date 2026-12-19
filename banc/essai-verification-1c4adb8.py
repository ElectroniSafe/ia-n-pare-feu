#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE des correctifs de la VÉRIFICATION INDÉPENDANTE de 1c4adb8 (17/12/2026,
# revue-securite-171226/verification-1c4adb8.md), appliqués sur 4f2ef62, et des trois retours de la porte (serveur-1) :
#   X-M1  restauration : un fichier LOCAL écarté de la sauvegarde (contrôle refusé) n'est jamais supprimé ; « threshold »
#         n'est plus refusé en bloc (règle de l'IA valide gardée)
#   X-M2  verrou global : masqué au service du portail (install.sh + adaptateur) ; attente BORNÉE dans C.Verrou
#   X-B1  règle de l'IA restaurée = sa reconstruction exacte (priority, classtype, metadata, msg, un seul rev)
#   X-B2  cohérence : services des fichiers défaits relancés, minuteur retiré arrêté
#   X-B3  installation interrompue (piège d'arrêt, reprise au démarrage, version sur disque non courante) : défaite
#   X-B4  même ordre des versions qu'ianpf-maj (0.4.1-rc1 < 0.4.1), jamais « sort -V » ; manifeste avant le dossier ;
#         contenu de la version en service jamais défait
#   X-B5  verrouiller ne perd plus la sortie d'erreur
#   X-B6  verrou dans le dossier des manifestes, masqué au portail ; « défaire » borné à 150 s
#   X-B7  unité de cohérence confinée, adaptateur en service préféré ; variables du banc refusées en production
#   X-B8  verrou du portail réentrant, archive et états sous verrou, « abandonner-restauration » écrit son résultat
#   X-B9  import des évènements : dossier NON vide retiré (Linux) ou import bloqué SIGNALÉ
#   X-B10 APPAT_PREFIXE, SWITCH_PORTS_PROTEGES, INVENTAIRE_JOURS, IA_BUDGET_JOUR gardés
#   X-B11 copie d'avant ratée = fichier non posé ; ligne du manifeste avant le renommage ; échecs = évènements
#   X-B12 garde hors dossier : /etc/apparmor.d et /var/lib/ianpf, trace (inode, ctime, mtime du dossier), empreintes
#         affichées non réversibles, exceptions précises de l'état du produit
#   X-B13 séries « puis les remet » gardées (niveau contenu) ; une raison par série au plus 3 fois
#   SWITCH adresses de gestion légitimes hors RFC 1918 (lien local 169.254/16 ; 100.64/10 déclaré interne) acceptées,
#         adresses publiques toujours refusées, même règle partout
#   PORTE-1 essai-sortie-json : ia.json et la clé des clés d'API dans son dossier ; produit : jamais d'écriture dans
#         /etc/ianpf hors root (propriétaire faux)
#   PORTE-2 « Broken pipe » dans la sortie d'un essai = échec nommé ; SIGPIPE par défaut ; lignes signalées corrigées
#   PORTE-3 essai-p29-modes-git hors dépôt git = droits du disque ; essai-maj-chaine copie assistance/ (essais du
#         bastion), essai-assistance-minimisation sans assistance/ = échec NOMMÉ (pas une trace Python)
#   TEXTES nouveaux textes dans les 24 langues
# Aucun réseau, dossiers temporaires, aucun systemctl. Tourne sous Windows et sous root Linux (contrôles du verrou par
# flock et du retrait de dossier joués là où le système les permet).
#   python3 -I banc/essai-verification-1c4adb8.py [racine]
#   (racine : par défaut le dépôt ; sert à rejouer l'essai sur l'ANCIEN code (git archive 4f2ef62), qui doit échouer)
# Code de sortie 0 = tout passe.
# Licence : GPL-3.0-or-later
import io, json, os, re, shutil, subprocess, sys, tarfile, tempfile, threading, time

try:
    import cryptography  # noqa: F401
except ImportError:
    print("SAUTÉ (python3-cryptography absent) : essai non joué")
    sys.exit(77)
ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.dirname(ICI)
AGENT = os.path.join(RACINE, "agent")
BASH = shutil.which("bash")
TMP = tempfile.mkdtemp(prefix="ianpf-verification-1c4adb8-")
ETC = os.path.join(TMP, "etc")
VAR = os.path.join(TMP, "var")
REST = os.path.join(TMP, "restauration")
for d in (os.path.join(VAR, "portail"), ETC, REST):
    os.makedirs(d)
for k in ("IANPF_PORTAIL_JOURNAL", "IANPF_EVTS_SERVICE", "IANPF_IA_JSON", "IANPF_IA_CLE_FICHIER"):
    os.environ.pop(k, None)
EVTS_SERVICE = os.path.join(VAR, "portail", "evenements-service.jsonl")
os.environ.update(IANPF_CONF=os.path.join(ETC, "ianpf.conf"), IANPF_ETC=ETC, IANPF_VAR=VAR,
                  IANPF_JOURNAUX=os.path.join(TMP, "log"), IANPF_PORTAIL_CONF=os.path.join(ETC, "portail.json"),
                  IANPF_PORTAIL_DOSSIER=os.path.join(VAR, "portail"), IANPF_PORTAIL_SANS_SYSTEMCTL="1",
                  IANPF_EVTS=os.path.join(VAR, "evenements.jsonl"), IANPF_ETAT=os.path.join(VAR, "etat.json"),
                  IANPF_VERROU=os.path.join(VAR, ".verrou"), IANPF_INVENTAIRE=os.path.join(VAR, "inventaire.json"),
                  IANPF_RESTAURATION_DOSSIER=REST, IANPF_ASSISTANCE_DOSSIER=os.path.join(VAR, "assistance"),
                  IANPF_ASSISTANCE_SANS_UNITES="1", IANPF_EVTS_PORTAIL_IMPORT=EVTS_SERVICE)
CONF_LOCALE = 'MODE="banc"\nNETNS=rp-box\nBOX_RESEAU="192.168.1.0/24"\nRESEAUX_INTERNES="100.64.10.0/24"\n'
open(os.path.join(ETC, "ianpf.conf"), "w", encoding="utf-8", newline="\n").write(CONF_LOCALE)
sys.path.insert(0, AGENT)
sys.path.insert(0, os.path.join(RACINE, "ui"))
import ianpf_commun as C          # noqa: E402
import ianpf_portail as P         # noqa: E402

OK = [0, 0]
try:
    sys.stdout.reconfigure(errors="replace")
except (AttributeError, ValueError):
    pass
LINUX_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK    " if cond else "ECHEC ") + nom + ("" if cond else " — " + str(detail)[:500]), flush=True)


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


def b(p):
    return p.replace("\\", "/")


def archive(fichiers, mode=0o640):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.PAX_FORMAT) as t:
        for rel, d in fichiers.items():
            ti = tarfile.TarInfo(rel)
            ti.size, ti.mode = len(d), mode
            t.addfile(ti, io.BytesIO(d))
    return buf.getvalue()


def ecrire(rel, d):
    p = os.path.join(ETC, *rel.split("/"))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "wb").write(d)


def existe(rel):
    return os.path.exists(os.path.join(ETC, *rel.split("/")))


def lignes_evts():
    try:
        return [json.loads(l) for l in open(os.environ["IANPF_EVTS"], encoding="utf-8") if l.strip()]
    except OSError:
        return []


def bash(script, env=None, entree=None, delai=60):
    r = subprocess.run([BASH, "-c", script], capture_output=True, text=True, env=dict(os.environ, **(env or {})),
                       input=entree, timeout=delai, encoding="utf-8", errors="replace")
    return r.returncode, r.stdout, r.stderr


def regle_ia(corps, sid, rev=1):
    import ianpf_ia
    r = ianpf_ia.regle_sure(corps)
    return (r[:-1] + " sid:%d; rev:%d;)" % (sid, rev)) if r else ""


# ================================================================ X-M1 : fichiers locaux écartés jamais supprimés
def x_m1():
    import ianpf_ia
    rnr = P.raison_non_restaurable
    thr = regle_ia('alert tcp any any -> $HOME_NET 445 (msg:"smb rafale"; content:"abcdefgh"; '
                   'threshold:type limit, track by_src, count 1, seconds 60;)', 9901020)
    verifier("X-M1 « threshold » d'une règle de l'IA bien formée : plus refusé à la sauvegarde ni à la restauration",
             bool(thr) and rnr("regles/ia-validees.rules", (thr + "\n").encode()) == "", (thr, rnr("regles/ia-validees.rules", (thr + "\n").encode())))
    # deux fichiers locaux NON sauvegardables (règle hors reconstruction ; switch à adresse publique) + un fichier
    # supprimable ordinaire absent de la sauvegarde (qui, lui, doit encore être retiré)
    mauvaise = regle_ia('alert tcp any any -> $HOME_NET 445 (msg:"smb"; content:"abcdefgh";)', 9901021)
    mauvaise = mauvaise.replace("priority:4;", "priority:1;")
    ecrire("regles/ia-validees.rules", (mauvaise + "\n").encode())
    ecrire("switchs.conf", b"8.8.8.8 v3 utilisateur=adm\n")
    ecrire("qos.json", b'{"actif": false}\n')
    omis = []
    P.archive_conf(omis)
    verifier("X-M1 préalable : règle locale hors reconstruction et switch public NON sauvegardés",
             sorted(omis) == ["regles/ia-validees.rules", "switchs.conf"], omis)
    clair = archive({"ianpf.conf": CONF_LOCALE.encode()})
    entrees, infos = P.preparer_entrees(clair)
    aj, ch, sup = P.resume(entrees, infos["ignores"])
    verifier("X-M1 résumé : les fichiers écartés de la sauvegarde ne sont PAS annoncés supprimés (qos.json l'est)",
             "switchs.conf" not in sup and "regles/ia-validees.rules" not in sup and "qos.json" in sup, sup)
    P.appliquer_archive(entrees, infos["ignores"])
    verifier("X-M1 application : règle de l'IA et switchs.conf locaux GARDÉS tels quels ; qos.json retiré",
             existe("switchs.conf") and existe("regles/ia-validees.rules") and not existe("qos.json"),
             (existe("switchs.conf"), existe("regles/ia-validees.rules"), existe("qos.json")))
    src = texte("agent", "ianpf_portail.py")
    verifier("X-M1 résumé de restauration : clé « locaux_gardes » (montrée par la page, 24 langues)",
             '"locaux_gardes"' in src and "locaux_gardes" in texte("ui", "modules", "portail.py")
             and "portail.rest_locaux_gardes" in texte("ui", "gabarits", "portail.html"))


essai("X-M1", x_m1)


# ================================================================ X-B1 : règle restaurée = reconstruction exacte
def x_b1():
    rnr = P.raison_non_restaurable
    f = "regles/ia-validees.rules"
    bonne = regle_ia('alert tcp any any -> $HOME_NET 445 (msg:"essai smb"; content:"abcdefgh";)', 9901030)
    cas = {"priority:1": bonne.replace("priority:4;", "priority:1;"),
           "classtype": bonne.replace("priority:4;", "classtype:trojan-activity; priority:4;"),
           "metadata": bonne.replace("priority:4;", "priority:4; metadata:policy max;"),
           "msg sans préfixe": bonne.replace('msg:"IA-N IA essai smb"', 'msg:"essai smb"'),
           "deux rev": bonne.replace("rev:1;)", "rev:1; rev:2;)")}
    refus = {k: rnr(f, (v + "\n").encode()) for k, v in cas.items()}
    verifier("X-B1 règle de l'IA restaurée : priority, classtype, metadata, msg ou rev de l'ARCHIVE refusés",
             all(refus.values()), refus)
    verifier("X-B1 règle identique à sa reconstruction : reprise", rnr(f, (bonne + "\n").encode()) == "", bonne)


essai("X-B1", x_b1)


# ================================================================ X-M2 / X-B6 : verrou global
def x_m2():
    inst = texte("install.sh")
    ad = texte("bin", "ianpf-adapter")
    m = re.search(r"cat > /etc/systemd/system/ianpf-portail.service <<[^\n]*\n(.*?)\n[A-Z_]*EOF", inst, re.S)
    unite = m.group(1) if m else inst
    verifier("X-M2 unité du portail (install.sh) : /var/lib/ianpf/.verrou et /var/lib/ianpf-adapter inaccessibles",
             re.search(r"InaccessiblePaths=.*-/var/lib/ianpf/\.verrou", unite) is not None
             and re.search(r"InaccessiblePaths=.*-/var/lib/ianpf-adapter\b", unite) is not None)
    verifier("X-M2 fichier d'ajout du portail (adaptateur) : mêmes masques",
             "InaccessiblePaths=-/var/lib/ianpf/.verrou -/var/lib/ianpf-adapter" in ad)
    verifier("X-M2 C.Verrou : attente bornée (VERROU_ATTENTE_S, essais non bloquants) puis alerte et erreur",
             hasattr(C, "VERROU_ATTENTE_S") and "LOCK_NB" in texte("agent", "ianpf_commun.py")
             and "msg.verrou_global_bloque" in texte("agent", "ianpf_commun.py"))
    try:
        import fcntl
    except ImportError:
        fcntl = None
    if fcntl is None or not hasattr(C, "VERROU_ATTENTE_S"):
        verifier("X-M2 verrou tenu par un autre : jouée là où flock existe (Linux)", fcntl is None)
        return
    v = os.environ["IANPF_VERROU"]
    open(v, "a").close()
    tiers = subprocess.Popen([sys.executable, "-c", "import fcntl, sys, time\nf = open(sys.argv[1], 'r')\n"
                              "fcntl.flock(f, fcntl.LOCK_EX)\nprint('pris', flush=True)\ntime.sleep(30)", v],
                             stdout=subprocess.PIPE, text=True)
    tiers.stdout.readline()
    C.VERROU_ATTENTE_S = 1
    t0 = time.time()
    err = None
    try:
        with C.Verrou():
            pass
    except OSError as e:
        err = e
    tiers.kill()
    tiers.wait()
    alerte = [e for e in lignes_evts() if e.get("cle") == "msg.verrou_global_bloque" and e.get("gravite") == "critique"]
    verifier("X-M2 verrou global tenu (fichier ouvert en LECTURE) : abandon après l'attente, alerte critique écrite",
             err is not None and time.time() - t0 < 10 and alerte, (err, alerte))
    C.VERROU_ATTENTE_S = 120


def x_b6():
    ad = texte("bin", "ianpf-adapter")
    maj = texte("bin", "ianpf-maj")
    verifier("X-B6 verrou de l'adaptateur dans le dossier des manifestes (masqué au portail), plus « $MANIF_DIR/.verrou » "
             "ouvert en ajout dans une redirection globale",
             "VERROU_AD=${IANPF_ADAPTER_VERROU:-$MANIF_DIR/.verrou}" in ad and '{ exec 9>>"$VERROU_AD"; } 2>/dev/null' in ad)
    verifier("X-B6 « défaire » appelé par ianpf-maj borné à 150 s (l'adaptateur attend 60 s son verrou)",
             'timeout 150 bash "$x" defaire' in maj and 'timeout 60 bash "$x" defaire' not in maj)


essai("X-M2", x_m2)
essai("X-B6", x_b6)


# ================================================================ adaptateur : fonctions extraites et jouées
PYDIR = os.path.join(TMP, "py")
os.makedirs(PYDIR)
open(os.path.join(PYDIR, "python3"), "w", newline="\n").write('#!/bin/bash\nexec "%s" "$@"\n' % b(sys.executable))
os.chmod(os.path.join(PYDIR, "python3"), 0o755)


def fonction(source, nom):
    m = re.search(r"(?ms)^%s\(\) \{.*?^\}" % re.escape(nom), source)
    return m.group(0) if m else ""


def x_b4():
    ad = texte("bin", "ianpf-adapter")
    co = ad[ad.find('if [ "$V" = defaire ] || [ "$V" = coherence ]'):ad.find("manif_preparer() {")]
    verifier("X-B4 cohérence : plus aucun « sort -V » (ordre divergent d'ianpf-maj)", "sort -V" not in co, "sort -V présent")
    f = fonction(ad, "version_apres")
    if not f or not BASH:
        verifier("X-B4 version_apres (ordre d'ianpf-maj) présente", False, "fonction absente")
        return
    res = {}
    for a, bb in (("0.4.1-rc1", "0.4.1"), ("0.4.1", "0.4.1-rc1"), ("0.4.10", "0.4.9"), ("1.0.0-rc2", "1.0.0-rc10"),
                  ("1.0.0-rc10", "1.0.0-rc2"), ("0.4.1", "0.4.1")):
        rc = subprocess.run([BASH, "-c", f + '\nversion_apres "$1" "$2"', "x", a, bb], capture_output=True,
                            env=dict(os.environ, PATH=b(PYDIR) + os.pathsep + os.environ.get("PATH", ""))).returncode
        res[(a, bb)] = rc == 0
    # même verdict que « ianpf-maj comparer » (fonction py cle_version)
    maj = texte("bin", "ianpf-maj")
    m = re.search(r"(?ms)^def cle_version\(v\):.*?return base \+ \(0, morceaux\)", maj)
    ns = {}
    exec("import re\n" + m.group(0), ns)
    attendu = {k: ns["cle_version"](k[0]) > ns["cle_version"](k[1]) for k in res}
    verifier("X-B4 ordre des versions de l'adaptateur = celui d'ianpf-maj (0.4.1-rc1 < 0.4.1, rc2 < rc10)",
             res == attendu and res[("0.4.1", "0.4.1-rc1")] and not res[("0.4.1-rc1", "0.4.1")], (res, attendu))
    maj = texte("bin", "ianpf-maj")
    me = fonction(maj, "menage")
    verifier("X-B4 ménage : manifeste retiré AVANT le dossier de la version",
             me.find('rm -f -- "$ADAPTER_MANIF/$b.manifeste"') != -1
             and me.find('rm -f -- "$ADAPTER_MANIF/$b.manifeste"') < me.find('rm -rf -- "${d%/}"; }'))
    verifier("X-B4 « défaire » ne retire jamais un contenu posé aussi par la version en service",
             "EMPREINTES_ACTIVES" in fonction(ad, "defaire_version"))


def x_b5():
    ad = texte("bin", "ianpf-adapter")
    f = fonction(ad, "verrouiller")
    if not f or not BASH:
        verifier("X-B5 verrouiller présente", False)
        return
    d = os.path.join(TMP, "verrou-b5")
    os.makedirs(d, exist_ok=True)
    script = ("flock() { return 0; }\nMANIF_DIR=%s\nVERROU_AD=%s/.verrou\n%s\nverrouiller\necho TEMOIN-ERREUR >&2\n"
              % (b(d), b(d), f))
    r = subprocess.run([BASH, "-c", script], capture_output=True, text=True)
    verifier("X-B5 après verrouiller, la sortie d'erreur de l'adaptateur reste visible", "TEMOIN-ERREUR" in r.stderr,
             r.stderr)


def x_b2_b3_b7_b11():
    ad = texte("bin", "ianpf-adapter")
    maj = texte("bin", "ianpf-maj")
    verifier("X-B2 cohérence : unités des fichiers défaits relancées (try-restart --no-block), minuteur retiré arrêté",
             'DEFAITS="$DEFAITS ${u%%.d/*}"' in ad and "systemctl try-restart --no-block $(printf" in ad
             and "systemctl stop --no-block ianpf-adapter-coherence.timer" in ad)
    inst = fonction(maj, "cmd_installer")
    rep = fonction(maj, "cmd_reprise")
    verifier("X-B3 arrêt propre pendant le contrôle : le piège défait les fichiers d'ajout de la version annulée",
             re.search(r"trap '[^']*defaire_adapter \"\$V_ANNULEE\"[^']*' INT TERM HUP", inst) is not None)
    verifier("X-B3 reprise au démarrage d'une installation interrompue : fichiers d'ajout défaits",
             re.search(r'"\$v" != "\$valide".*\n\s*defaire_adapter "\$v"', rep) is not None)
    verifier("X-B3 cohérence : version restée sur le disque, ni courante ni précédente = défaite ; jamais pendant "
             "une opération d'ianpf-maj", "ni en service ni précédente" in ad and 'flock -n 8' in ad)
    verifier("X-B7 unité de cohérence confinée (ProtectSystem=strict, PrivateNetwork, NoNewPrivileges, "
             "ConditionPathExists) et adaptateur de la version en service préféré",
             all(x in ad for x in ("ProtectSystem=strict", "PrivateNetwork=yes", "NoNewPrivileges=yes",
                                   "ConditionPathExists=|", "IANPF-ADAPTER-COHERENCE-V2", "ProtectHome=yes")))
    verifier("X-B7 variables du banc refusées sur une box en production (root, ianpf.conf root sans MODE=banc)",
             "variables du banc refusées hors banc" in ad)
    verifier("X-B7 minuteur désactivé quand la version en service sait défaire elle-même",
             "systemctl disable --now ianpf-adapter-coherence.timer" in ad)
    po = fonction(ad, "poser")
    verifier("X-B11 ligne du manifeste écrite AVANT le renommage final (empreinte du fichier temporaire)",
             re.search(r'inscrire "\$f" "\$f\.ianpf-tmp" && mv -f', po) is not None)
    verifier("X-B11 échec d'adaptation au retour et refus de « défaire » : évènements importants",
             "msg.adapter_retour_echec" in maj and "msg.adapter_defaire_echec" in ad)


def x_b11_fonctionnel():
    """Copie d'avant impossible : le fichier existant n'est PAS remplacé (avant : posé avec « avant = - », et
    « défaire » l'aurait SUPPRIMÉ). Joué sur l'adaptateur entier, dossiers temporaires."""
    if not BASH:
        verifier("X-B11 bash requis", False)
        return
    T = os.path.join(TMP, "b11")
    SD, MANIF = os.path.join(T, "sd"), os.path.join(T, "manifestes")
    VERS = os.path.join(T, "versions", "9.9.9")
    os.makedirs(os.path.join(VERS, "bin"))
    os.makedirs(os.path.join(VERS, "etc-modeles"))
    shutil.copy(os.path.join(RACINE, "bin", "ianpf-adapter"), os.path.join(VERS, "bin", "ianpf-adapter"))
    open(os.path.join(VERS, "bin", "ianpf-rpz-decouper"), "w").write("for i in range(16): print('m%02d.ianpf' % i)\n")
    open(os.path.join(VERS, "etc-modeles", "apparmor-unbound-ianpf"), "w", newline="\n").write(
        "  /var/lib/ianpf/rpz-menaces-[0-9][0-9].zone r,\n")
    cible = os.path.join(SD, "ianpf-agent.service.d", "ianpf-descripteurs.conf")
    os.makedirs(os.path.dirname(cible))
    open(cible, "w", newline="\n").write("# fichier de l'administrateur\n[Service]\nLimitNOFILE=9999\n")
    os.makedirs(os.path.join(MANIF, "9.9.9.avant", "1"))      # la copie d'avant tomberait dans un DOSSIER : refusée
    # porte p32e (17/12/2026) : sous root, l'adaptateur n'accepte que un dossier des manifestes root 0700 (W-B3) ;
    # créé par makedirs il était 0755 et le cas X-B11 n'était jamais atteint. Posé comme le produit l'exige.
    os.chmod(MANIF, 0o700)
    env = dict(os.environ, IANPF_SYSTEMD_DIR=b(SD), IANPF_TMPFILES_DIR=b(os.path.join(T, "tf")),
               IANPF_ADAPTER_SANS_SYSTEMCTL="1", IANPF_AA_PROFIL=b(os.path.join(T, "absent")),
               IANPF_CLE_LICENCES=b(os.path.join(T, "cle.pem")), IANPF_RESTAURATION_DOSSIER=b(os.path.join(T, "rest")),
               IANPF_ADAPTER_MANIFESTES=b(MANIF), IANPF_VARLIB=b(os.path.join(T, "varlib")),
               IANPF_EVTS=b(os.path.join(T, "evts.jsonl")), IANPF_MAJ_LIEN=b(os.path.join(T, "lien")),
               IANPF_MAJ_VERSIONS=b(os.path.join(T, "versions")),
               PATH=b(PYDIR) + os.pathsep + os.environ.get("PATH", ""))
    r = subprocess.run([BASH, b(os.path.join(VERS, "bin", "ianpf-adapter")), "9.9.9"], capture_output=True, text=True,
                       env=env, timeout=120, encoding="utf-8", errors="replace")
    contenu = open(cible, encoding="utf-8").read()
    verifier("X-B11 copie d'avant impossible : fichier de l'administrateur NON remplacé, échec signalé",
             "LimitNOFILE=9999" in contenu and "non posé" in r.stderr and "manifestes refusé" not in r.stderr,
             (contenu, r.stderr[-400:]))


essai("X-B4", x_b4)
essai("X-B5", x_b5)
essai("X-B2/B3/B7/B11", x_b2_b3_b7_b11)
essai("X-B11 fonctionnel", x_b11_fonctionnel)


# ================================================================ X-B8 : verrou du portail, états
def x_b8():
    src = texte("agent", "ianpf_portail.py")
    ab = texte("agent", "ianpf_abonnement.py")
    pris = []
    try:
        with P.Verrou(attente=1):
            with P.Verrou(attente=1):
                pris.append(1)
    except P.ErreurPortail as e:
        pris.append(e.code)
    verifier("X-B8 verrou du portail RÉENTRANT dans un même fil (sauvegarde lancée verrou tenu)", pris == [1], pris)
    sv = src[src.find("def sauvegarder(conf, etat):"):src.find("def sauvegarder(conf, etat):") + 1500]
    verifier("X-B8 archive de la sauvegarde construite SOUS le verrou",
             re.search(r"with Verrou\(\):\s*\n\s*clair = archive_conf\(omis\)", sv) is not None)
    rs = src[src.find("def resultat(quoi, res):"):src.find("def resultat(quoi, res):") + 400]
    verifier("X-B8 resultat() lit et réécrit l'état sous le verrou", "with Verrou():" in rs)
    verifier("X-B8 « abandonner-restauration » écrit son résultat en cas d'échec",
             re.search(r'"abandonner-restauration"\):\s*\n\s*quoi = "restaurer" if cmd', src) is not None)
    eq = ab[ab.find("def etat_quotidien():"):ab.find("def etat_quotidien():") + 1200]
    verifier("X-B8 abonnement : date quotidienne lue et réécrite sous le verrou, commentaire juste",
             "with P.Verrou():" in eq and "verrou tenu)" not in eq)


essai("X-B8", x_b8)


# ================================================================ X-B9 : import bloqué
def x_b9():
    os.makedirs(os.path.dirname(EVTS_SERVICE), exist_ok=True)
    imp = EVTS_SERVICE + ".import"
    os.makedirs(os.path.join(imp, "sous"), exist_ok=True)
    open(os.path.join(imp, "sous", "f"), "w").write("x")
    open(EVTS_SERVICE, "w", encoding="utf-8").write(json.dumps(
        {"gravite": "info", "type": "portail", "cle": "msg.portail_essai_b9", "params": {}}) + "\n")
    avant = len(lignes_evts())
    try:
        C._import_bloque_t["t"] = 0
    except AttributeError:
        pass
    n = C.importer_evenements_portail(EVTS_SERVICE)
    ev = lignes_evts()[avant:]
    bloque = [e for e in ev if e.get("cle") == "msg.portail_import_bloque" and e.get("auteur") == "box"]
    retire = not os.path.isdir(imp)
    verifier("X-B9 dossier NON vide à la place de « .import » : retiré (Linux, sans suivre de lien) ou import bloqué "
             "SIGNALÉ (évènement important, auteur box)", retire or bloque, (n, retire, ev))


essai("X-B9", x_b9)


# ================================================================ X-B10 : clés gardées
def x_b10():
    cles = ("APPAT_PREFIXE", "SWITCH_PORTS_PROTEGES", "INVENTAIRE_JOURS", "IA_BUDGET_JOUR")
    garde = getattr(P, "est_gardee", None) or (lambda k: k in P.CONF_GARDEES)
    pas = [k for k in cles if not garde(k)]
    verifier("X-B10 APPAT_PREFIXE, SWITCH_PORTS_PROTEGES, INVENTAIRE_JOURS, IA_BUDGET_JOUR : valeur LOCALE gardée",
             not pas, pas)


essai("X-B10", x_b10)


# ================================================================ SWITCH : adresses légitimes hors RFC 1918
def switch():
    import ianpf_switch as S
    ok = ("192.168.1.10", "10.1.2.3", "172.16.0.9", "169.254.1.5", "100.64.10.7")
    ko = ("8.8.8.8", "100.64.99.1", "127.0.0.1", "192.0.2.1", "198.18.0.1", "224.0.0.1", "0.0.0.0", "169.254.0.0",
          "169.254.255.255", "255.255.255.255", "fd00::1", "fe80::1", "2001:db8::1")
    # Y-B4 (vérification de 30a9359) : 169.254 et 100.64 acceptés seulement si la box porte une adresse du même
    # sous-réseau sur une interface interne (état réel du système) ; simulé ici
    import ipaddress as _ip
    C.RESEAUX_INTERNES_ESSAI = (_ip.ip_network("169.254.0.0/16"), _ip.ip_network("100.64.10.0/24"))
    try:
        res = {a: (P.adresse_switch_ok(a), S._adresse_ok(a)) for a in ok + ko}
    finally:
        C.RESEAUX_INTERNES_ESSAI = None
    mauvais = {a: v for a, v in res.items() if v != ((True, True) if a in ok else (False, False))}
    verifier("SWITCH lien local 169.254/16 et 100.64/10 PORTÉS par la box acceptés ; public, 100.64 non porté, "
             "bouclage, documentation, multidiffusion, diffusion refusés ; même règle portail et service des switchs",
             not mauvais, mauvais)


essai("SWITCH", switch)


# ================================================================ X-B12 / X-B13 : garde hors dossier
def garde():
    import importlib.util as u
    sp = u.spec_from_file_location("garde_hd", os.path.join(RACINE, "banc", "garde-hors-dossier.py"))
    G = u.module_from_spec(sp)
    sp.loader.exec_module(G)
    verifier("X-B12 dossiers relevés : + /etc/apparmor.d et /var/lib/ianpf",
             "/etc/apparmor.d" in G.RACINES and "/var/lib/ianpf" in G.RACINES, G.RACINES)
    R = os.path.join(TMP, "garde")
    os.makedirs(os.path.join(R, "etc", "x"))
    open(os.path.join(R, "etc", "x", "temoin"), "w").write("a")
    av, ap = os.path.join(TMP, "g-av"), os.path.join(TMP, "g-ap")

    def releve(f):
        open(f, "w", encoding="utf-8").write("".join(l + "\n" for l in G.instantane([b(R)])))
    releve(av)
    p = os.path.join(R, "etc", "x", "passe")
    open(p, "w").write("posé puis retiré")
    time.sleep(0.05)
    os.remove(p)
    releve(ap)
    trace = G.comparer("essai-trace", av, ap, {}, "trace") if "niveau" in G.comparer.__code__.co_varnames else \
        G.comparer("essai-trace", av, ap, {})
    verifier("X-B12 fichier posé PUIS retiré par un essai : vu (trace du dossier)", bool(trace), trace)
    releve(av)
    t = os.path.join(R, "etc", "x", "temoin")
    open(t, "w").write("b")
    open(t, "w").write("a")
    releve(ap)
    cont = G.comparer("essai-remis", av, ap, {}, "contenu") if "niveau" in G.comparer.__code__.co_varnames else ["x"]
    verifier("X-B13 niveau « contenu » (séries qui remettent) : remise EXACTE du contenu acceptée", cont == [], cont)
    open(t, "w").write("secret-court")
    releve(ap)
    m = G.comparer("essai-secret", av, ap, {}, "trace") if "niveau" in G.comparer.__code__.co_varnames else \
        G.comparer("essai-secret", av, ap, {})
    verifier("X-B12 empreintes affichées : jamais le SHA-256 brut d'un fichier (HMAC à clé jetée, 12 caractères)",
             m and not re.search(r"\b[0-9a-f]{64}\b", " ".join(m)), m)
    ex = os.path.join(TMP, "g-exc")
    open(ex, "w", encoding="utf-8").write("".join("serie s%d raison commune à tout le monde\n" % i for i in range(4)))
    try:
        G.lire_exceptions(ex)
        refuse = False
    except ValueError:
        refuse = True
    verifier("X-B13 une même raison pour plus de 3 séries : REFUSÉE", refuse)
    reel = os.path.join(RACINE, "banc", "garde-hors-dossier-exceptions.txt")
    series = {}
    for l in open(reel, encoding="utf-8"):
        m2 = l.split(None, 2)
        if len(m2) == 3 and m2[0] == "serie":
            series[m2[1]] = m2[2]
    verifier("X-B13 séries non gardées : seulement celles qui changent DURABLEMENT le produit (5)",
             sorted(series) == ["installation", "preuve-maj", "preuve-maj-ppa", "rejeu-passerelle-rspamd4",
                                "rejeu-passerelle-rspamd4-v6"], sorted(series))
    try:
        try:   # Y-B7 (vérification de 30a9359) : exceptions de /var/lib/ianpf seulement produit en marche
            exc = G.lire_exceptions(reel, actif=True)
        except TypeError:
            exc = G.lire_exceptions(reel)
    except ValueError as e:
        exc = {}
        verifier("X-B12 fichier d'exceptions valide", False, e)
    hors = [k for k in exc if not (k == "/var/lib/ianpf" or k.startswith("/var/lib/ianpf/"))]
    verifier("X-B12 exceptions précises : état du produit installé (/var/lib/ianpf) seulement ; portail/ lui-même et "
             "portail-envoyes.jsonl (écrits par l'adaptateur) NON exceptés",
             exc and not hors and "chemin" not in exc.get("/var/lib/ianpf/portail", {})
             and "/var/lib/ianpf/portail-envoyes.jsonl" not in exc, (hors, exc.get("/var/lib/ianpf/portail")))
    verifier("X-B12 limites documentées (changement défait avant relevé, effets sans fichier, course)",
             "effets sans fichier" in texte("banc", "garde-hors-dossier.py") and "course" in texte("banc", "garde-hors-dossier.py"))
    # p32n1 (18/12) : niveau « hors-produit » = « contenu » sans l'état du produit installé ni ses unités ianpf-*
    verifier("X-B13 batterie : séries gardées comparées au niveau « contenu » (hors produit depuis p32n1)",
             'garde_hd_apres "$p" "$GHD" hors-produit' in texte("banc", "batterie.sh")
             and 'niveau = "contenu"' in texte("banc", "garde-hors-dossier.py"))


essai("X-B12/X-B13", garde)


# ================================================================ PORTE-1 : ia.json / secrets hors root
def porte1():
    sj = texte("banc", "essai-sortie-json.py")
    verifier("PORTE-1 essai-sortie-json : ia.json et la clé des clés d'API redirigés dans son dossier temporaire",
             'IANPF_IA_JSON=os.path.join(T, "etc", "ia.json")' in sj
             and 'IANPF_IA_CLE_FICHIER=os.path.join(T, "etc", "secrets", "ia-cle")' in sj)
    os.environ["IANPF_IA_JSON"] = os.path.join(TMP, "ia-essai.json")
    import importlib
    import ianpf_action as A
    A = importlib.reload(A)
    verifier("PORTE-1 ianpf_action.IA_CONF suit IANPF_IA_JSON (comme ianpf_commun)", A.IA_CONF == os.environ["IANPF_IA_JSON"],
             A.IA_CONF)
    os.environ.pop("IANPF_IA_JSON")
    vrai = os.geteuid if hasattr(os, "geteuid") else None
    os.geteuid = lambda: 65534        # appelant non root simulé ; chemin dans un dossier qui n'existe pas (jamais écrit)
    try:
        err = None
        try:
            A.ecrire_json_root("/etc/ianpf/dossier-absent-essai-1c4adb8/x.json", {"a": 1})
        except Exception as e:
            err = e
    finally:
        if vrai:
            os.geteuid = vrai
        else:
            del os.geteuid
    verifier("PORTE-1 produit : hors root, écriture dans /etc/ianpf REFUSÉE avant toute ouverture (jamais un fichier "
             "au nom de l'appelant)", isinstance(err, PermissionError), repr(err))


essai("PORTE-1", porte1)


# ================================================================ PORTE-2 : tubes fermés
def porte2():
    if not BASH:
        verifier("PORTE-2 bash requis", False)
        return
    sortie = os.path.join(TMP, "sortie-porte.txt")
    open(sortie, "w").close()
    journal = os.path.join(TMP, "journal-garde.txt")
    s = ('. "%s"\nGARDE_HD_SORTIE="%s"; GARDE_HD_JOURNAL="%s"\n'
         'garde_hd essai-bavard bash -c "echo \'bash: echo: write error: Broken pipe\' >&2" 2>>"$GARDE_HD_SORTIE"\n'
         'echo "rc=$?"\n') % (b(os.path.join(RACINE, "banc", "garde-hors-dossier.sh")), b(sortie), b(journal))
    r = subprocess.run([BASH, "-c", s], capture_output=True, text=True, encoding="utf-8", errors="replace")
    j = open(journal, encoding="utf-8").read() if os.path.exists(journal) else ""
    verifier("PORTE-2 « Broken pipe » dans la sortie d'un essai : ÉCHEC (code 86), essai nommé dans le journal",
             "rc=86" in r.stdout and "essai-bavard" in j, (r.stdout, r.stderr[-300:], j))
    cv = texte("outils", "construire-version.sh")
    verifier("PORTE-2 porte : sortie des essais surveillée (GARDE_HD_SORTIE) et refus « tube fermé » nommé",
             "GARDE_HD_SORTIE=$sortie" in cv and "sortie d'essai perdue (tube fermé)" in cv)
    verifier("PORTE-2 essais lancés avec SIGPIPE remis par défaut (env --default-signal=PIPE) quand c'est possible",
             "env --default-signal=PIPE" in texte("banc", "garde-hors-dossier.sh"))
    mauvais = []
    for f in ("essai-restes-mesures.sh", "essai-noms-attendus.sh"):
        for n, l in enumerate(texte("banc", f).split("\n"), 1):
            if re.search(r"""(echo|printf '%s\\n') "\$[A-Za-z_]+" \| *(grep -q|head|awk '[^']*exit)""", l) or \
                    re.search(r"""sed 's/\\r\$//' "\$B" \| *(grep -q|awk '[^']*exit)""", l):
                mauvais.append("%s:%d" % (f, n))
    verifier("PORTE-2 essai-restes-mesures et essai-noms-attendus : plus de producteur dans un tube fermé tôt",
             not mauvais, mauvais)
    reste = []
    for f in sorted(os.listdir(os.path.join(RACINE, "banc"))):
        if f.endswith(".sh") and ".bak" not in f and ".tmp" not in f:
            for n, l in enumerate(texte("banc", f).split("\n"), 1):
                if l.lstrip().startswith("#"):
                    continue
                # Y-B9 (vérification de 30a9359) : expression élargie : chiffres dans le nom, « "$1" », « ${var} »,
                # espaces multiples avant « | », lecteurs qui ferment tôt (grep -q, head, awk … exit, sed -n …q)
                if re.search(r"""(?<![\w$-])(echo|printf\s+'%s\\n')\s+"(\$\{?[A-Za-z_0-9]+\}?|\$[0-9@*])"\s*\|\s*"""
                             r"""(grep\s+-[a-zA-Z]*q|head\b|awk\s+'[^']*exit|sed\s+-n\s+'[^']*q)""", l):
                    reste.append("%s:%d" % (f, n))
    verifier("PORTE-2 banc/ : aucun « echo \"$variable\" | grep -q » restant (lecture par <<< à la place)",
             not reste, reste[:15])


essai("PORTE-2", porte2)


# ================================================================ PORTE-3 : copies hors dépôt
def porte3():
    if not BASH:
        verifier("PORTE-3 bash requis", False)
        return
    copie = os.path.join(TMP, "copie-src")
    for d in ("bin", "banc", "outils", "agent"):
        shutil.copytree(os.path.join(RACINE, d), os.path.join(copie, d),
                        ignore=shutil.ignore_patterns("*.bak*", "__pycache__", "*.tmp*"))
    shutil.copy(os.path.join(RACINE, "install.sh"), os.path.join(copie, "install.sh"))
    for r_, ds, fs in os.walk(copie):
        for f in fs:
            p = os.path.join(r_, f)
            with open(p, "rb") as fh:
                if fh.read(2) == b"#!":
                    os.chmod(p, 0o755)
    r = subprocess.run([BASH, b(os.path.join(copie, "banc", "essai-p29-modes-git.sh")), b(copie)], capture_output=True,
                       text=True, encoding="utf-8", errors="replace", timeout=600)   # borne anti-blocage (charge)
    verifier("PORTE-3a essai-p29-modes-git sur une COPIE hors dépôt git : droits du disque contrôlés, pas d'échec",
             r.returncode == 0 and "n'est pas un dépôt git" not in r.stdout, r.stdout[-400:])
    mc = texte("banc", "essai-maj-chaine.sh")
    verifier("PORTE-3b essai-maj-chaine : copie des sources avec assistance/ (essais du bastion joués par la porte)",
             re.search(r"for d in [^;]*\bassistance\b[^;]*; do cp -r \"\$SRC/\$d\"", mc) is not None)
    dp = texte("outils", "construire-version.sh")
    verifier("PORTE-3b assistance/ (serveur de l'éditeur) reste HORS de l'archive de la box (DOSSIERS)",
             re.search(r'^DOSSIERS="[^"]*"', dp, re.M) is not None
             and "assistance" not in re.search(r'^DOSSIERS="([^"]*)"', dp, re.M).group(1))
    sans = os.path.join(TMP, "sans-assistance")
    for d in ("agent", "banc", "ui"):
        shutil.copytree(os.path.join(RACINE, d), os.path.join(sans, d),
                        ignore=shutil.ignore_patterns("*.bak*", "__pycache__", "*.tmp*"))
    r = subprocess.run([sys.executable, "-X", "utf8", "-I", os.path.join(sans, "banc", "essai-assistance-minimisation.py")],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300,
                       env=dict(os.environ, IANPF_ESSAI_RACINE=sans))
    verifier("PORTE-3b essai-assistance-minimisation sans assistance/ : échec NOMMÉ (pas de trace Python)",
             r.returncode != 0 and "Traceback" not in r.stdout + r.stderr and "bastion.py lisible" in r.stdout,
             (r.returncode, (r.stdout + r.stderr)[-400:]))


essai("PORTE-3", porte3)


# ================================================================ PORTE-4 : reparer_droits hors root (porte p32e)
def porte4():
    """/var/lib/ianpf/maj créé au nom de nobody par essai-sortie-json (action « droits ») : reparer_droits ne doit
    RIEN faire hors root. Contrôle sans root : comptes du système simulés, chaque création/ajustement relevé."""
    import importlib, types
    import ianpf_action as A
    A = importlib.reload(A)
    faits = []
    vrais = (A._dossier, A._ajuster, A.journal)
    sauves = {m: sys.modules.get(m) for m in ("grp", "pwd")}
    faux = types.SimpleNamespace(gr_gid=4242, pw_uid=4242)
    sys.modules["grp"] = types.SimpleNamespace(getgrnam=lambda n: faux)
    sys.modules["pwd"] = types.SimpleNamespace(getpwnam=lambda n: faux)
    A._dossier = lambda c, m: faits.append(("dossier", c))
    A._ajuster = lambda c, *a, **k: faits.append(("ajuster", c))
    A.journal = lambda *a, **k: None
    vrai_uid = os.geteuid if hasattr(os, "geteuid") else None
    os.geteuid = lambda: 65534
    try:
        try:
            r = A.reparer_droits()
        except Exception as e:
            r = repr(e)
    finally:
        A._dossier, A._ajuster, A.journal = vrais
        for m, v in sauves.items():
            if v is None:
                sys.modules.pop(m, None)
            else:
                sys.modules[m] = v
        if vrai_uid:
            os.geteuid = vrai_uid
        else:
            del os.geteuid
    verifier("PORTE-4 produit : reparer_droits hors root ne crée ni n'ajuste RIEN (jamais /var/lib/ianpf/maj au nom "
             "de l'appelant)", r is False and not faits, (r, faits[:4]))


essai("PORTE-4", porte4)


# ================================================================ TEXTES : 24 langues
def textes():
    langues = os.path.join(RACINE, "ui", "langues")
    noms = sorted(f[:-5] for f in os.listdir(langues) if f.endswith(".json") and len(f) == 7)
    manque = []
    for l in noms:
        g = json.load(open(os.path.join(langues, l + ".json"), encoding="utf-8"))
        po = json.load(open(os.path.join(langues, "portail", l + ".json"), encoding="utf-8"))
        for k in ("msg.verrou_global_bloque", "msg.portail_import_bloque", "msg.adapter_defaire_echec",
                  "msg.adapter_retour_echec"):
            if not g.get(k):
                manque.append(l + ":" + k)
        if not po.get("portail.rest_locaux_gardes") or "{fichiers}" not in po.get("portail.rest_locaux_gardes", ""):
            manque.append(l + ":portail.rest_locaux_gardes")
    verifier("TEXTES nouveaux messages et texte de la page dans les 24 langues", len(noms) == 24 and not manque,
             manque[:10])


essai("TEXTES", textes)

shutil.rmtree(TMP, ignore_errors=True)
print("Bilan : %d réussis, %d échoués." % (OK[0], OK[1]))
sys.exit(1 if OK[1] else 0)
