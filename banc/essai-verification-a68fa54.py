#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE des correctifs de la VÉRIFICATION INDÉPENDANTE de cc26925 + a68fa54 (17/12/2026,
# revue-securite-171226/verification-a68fa54.md). Chaque contrôle ÉCHOUE sur 3e93750 et PASSE après (sauf les
# contrôles de couverture, dits tels) ; les contrôles marqués [root] ne se jouent que sous root Linux.
#   AC-M1  contrôle quotidien des droits par un MINUTEUR (plus par l'agent, dont systemd est masqué) ; évènement
#          impossible à écrire = code 2 (jamais avalé)
#   AC-M2  /var/lib/ianpf/snmp (Debian-snmp) dans la liste fermée ; liste COMPARÉE AU CODE (install -d -o, chown,
#          dossier()/_ajuster() à un compte, dossiers d'essai des preuves) dans les deux sens
#   AC-M3  partages d'un banc déjà monté déplacés (install.sh --banc, début de batterie ; jamais sous un smbd en marche)
#   AC-B1..B4  statistiques : effacées à l'arrêt (nouveaux ET anciens noms), déplacées par renommage (aucune copie
#          figée, aucun lien dur), l'ancien repris seulement s'il est plus récent, repli par fichier, retour arrière
#          (ianpf-adapter « renomme »), désinstallation complète
#   AC-B5/B6  ianpf-verif-droits : dossiers de service rendus à root, /etc/ianpf, groupe étranger, ACL, setuid,
#          msg.sock, noms à saut de ligne, comptes résolus une fois ; unité confinée, compte réel des dérives
#   AC-B7  file d'attente : reste de la purge précédente du même processus repris, ordre du fichier courant
#   AC-B8  preuve-services-sans-root : repli sans relevé d'après = rien touché, parents changés en lien, noms
#   AC-B9  « root exigé » : appel (pas seulement définition), programmes d'agent/ énumérés ; essai-zone-tolerante
#   python3 -I banc/essai-verification-a68fa54.py [racine]
# Code de sortie 0 = tout passe.
# Licence : GPL-3.0-or-later
import copy, importlib.util, json, os, re, shutil, stat, subprocess, sys, tempfile, time

try:
    import cryptography  # noqa: F401
except ImportError:
    print("SAUTÉ (python3-cryptography absent) : essai non joué")
    sys.exit(77)
ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.dirname(ICI)
AGENT = os.path.join(RACINE, "agent")
BASH = shutil.which("bash")
TMP = tempfile.mkdtemp(prefix="ianpf-verification-a68fa54-")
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


# ================================================================ AC-M1 / AC-B6 : contrôle quotidien
def ac_m1():
    ag = texte("agent", "ianpf_agent.py")
    verifier("AC-M1 l'agent (systemd masqué dans son bac à sable) ne lance plus le contrôle des droits",
             "ianpf-verif-droits" not in re.sub(r"(?m)^\s*#.*$", "", ag))
    tm = texte("etc", "ianpf-verif-droits.timer")
    verifier("AC-M1 minuteur ianpf-verif-droits.timer : quotidien, délai tiré au hasard, sans rattrapage, activable",
             "OnUnitActiveSec=24h" in tm and "RandomizedDelaySec=" in tm and "Persistent=true" not in tm
             and "WantedBy=timers.target" in tm)
    ins = texte("install.sh")
    verifier("AC-M1 install.sh pose le minuteur ET l'active (liste des unités démarrées)",
             "etc-modeles/ianpf-verif-droits.timer $UNITS/ianpf-verif-droits.timer" in ins
             and re.search(r'^LISTE="\$LISTE[^"]*ianpf-verif-droits\.timer', ins, re.M) is not None)
    ad = texte("bin", "ianpf-adapter")
    verifier("AC-M1 ianpf-adapter (box mise à jour) : minuteur dans la liste fermée, activé par un lien noté au "
             "manifeste (défait au retour arrière), démarré",
             "ianpf-verif-droits.timer" in (ad.split('FICHIERS_POSES="', 1) + [""])[1].split('"', 1)[0].split() and "LIEN_DROITS_REL=timers.target.wants/ianpf-verif-droits.timer" in ad
             and '[ "$p" = "$SD/$LIEN_DROITS_REL" ]' in ad and "systemctl start --no-block ianpf-verif-droits.timer" in ad)
    u = texte("etc", "ianpf-verif-droits.service")
    verifier("AC-B6 unité confinée : capacités de lecture seules, systemd et bus masqués, mémoire bornée, appels filtrés",
             "CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE" in u and "-/run/systemd/private" in u
             and "-/run/dbus/system_bus_socket" in u and "MemoryMax=" in u and "SystemCallFilter=@system-service" in u)
    vd = texte("bin", "ianpf-verif-droits")
    verifier("AC-B6 nombre RÉEL de dérives dans l'évènement (plus « 20 au plus ») ; rotation laissée à l'agent",
             'n=int(os.environ["DROITS_N"])' in vd and "_taille_max_journal = lambda" in vd)
    if not BASH or not LINUX:
        print("SAUTÉ AC-M1/AC-B6 évènement impossible à écrire : bash Linux requis", flush=True)
        return
    R = arbre()
    os.chmod(os.path.join(R, "var", "lib", "ianpf"), 0o777)        # une dérive certaine
    evts = os.path.join(TMP, "evts-dossier")
    os.makedirs(evts)                                               # journal = un DOSSIER : écriture impossible
    rc, _d, _o, err = verif_droits(R, {"IANPF_EVTS": b(evts), "IANPF_ETAT": b(os.path.join(TMP, "e.json")),
                                       "IANPF_VERROU": b(os.path.join(TMP, ".v-ev"))}, ["--evenement"])
    verifier("AC-M1 --evenement : dérive constatée mais évènement impossible à écrire = code 2, dit (jamais avalé)",
             rc == 2 and "NON écrit" in err, (rc, err[-300:]))
    evts2 = os.path.join(TMP, "evts-ok.jsonl")
    rc2, d2, _o, err2 = verif_droits(R, {"IANPF_EVTS": b(evts2), "IANPF_ETAT": b(os.path.join(TMP, "e.json")),
                                         "IANPF_VERROU": b(os.path.join(TMP, ".v-ev"))}, ["--evenement"])
    ev = open(evts2, encoding="utf-8").read() if os.path.exists(evts2) else ""
    m = re.search(r'"n": "(\d+)"', ev)
    verifier("AC-B6 --evenement : évènement écrit, nombre = nombre réel de lignes DERIVE",
             rc2 == 1 and m is not None and int(m.group(1)) == len(d2), (rc2, len(d2), ev[-200:], err2[-200:]))


essai("AC-M1", ac_m1)


# ================================================================ AC-M2 : liste fermée comparée au code
V = "/var/lib/ianpf/"
RACINES = ("/var/lib/ianpf/", "/etc/ianpf/", "/run/ianpf/")   # AD-B6 (vérification de 5f42abc) : les TROIS racines
RE_CH = r"/(?:var/lib|etc|run)/ianpf/[\w./-]+"


def cle(p):
    """dossier relatif à /var/lib/ianpf ; sous /etc/ianpf ou /run/ianpf : chemin entier (jamais dans la liste fermée :
    un dossier de compte là = oubli signalé)."""
    return p[len(V):].rstrip("/") if p.startswith(V) else p.rstrip("/")


def comptes_dans_le_code():
    """{dossier relatif : {(compte, fichier)}} : dossiers sous /var/lib/ianpf qu'un programme du produit (ou une preuve
    du banc) donne à un compte autre que root."""
    trouve = {}
    fichiers = ["install.sh"] + ["bin/" + f for f in sorted(os.listdir(os.path.join(RACINE, "bin")))] + \
               ["agent/" + f for f in sorted(os.listdir(os.path.join(RACINE, "agent"))) if f.endswith(".py")] + \
               ["banc/" + f for f in sorted(os.listdir(os.path.join(RACINE, "banc")))
                if (f.startswith("preuve") or f in ("machines.sh", "batterie.sh")) and f.endswith(".sh")]
    for rel in fichiers:
        if ".bak" in rel or not os.path.isfile(os.path.join(RACINE, rel)):
            continue
        t = texte(rel)
        lignes = t.splitlines()
        cst = {"VARLIB": "/var/lib/ianpf"}
        for _ in range(3):
            for n, v in re.findall(r'^(\w+)\s*=\s*"(/(?:var/lib|etc|run)/ianpf[^"]*)"', t, re.M):
                cst[n] = v
            for n, base, s in re.findall(r'^(\w+)\s*=\s*os\.path\.join\((\w+),\s*"([^"]+)"\)', t, re.M):
                if base in cst:
                    cst[n] = cst[base] + "/" + s
        cst_u = dict(re.findall(r'^(\w+)\s*=\s*"((?:ianpf-[\w-]+)|Debian-snmp|_rspamd)"', t, re.M))
        # dossier d'essai d'une preuve sous /var/lib/ianpf (mktemp) dont une partie est donnée à un compte
        if rel.startswith("banc/") and re.search(r"mktemp -d /var/lib/ianpf/", t) and re.search(r'chown "?\$(RU|\w+)', t):
            for p in re.findall(r"mktemp -d (/var/lib/ianpf/[\w.-]+)", t):
                trouve.setdefault(p[len(V):].split(".")[0] + ".*", set()).add(("compte de service", rel))
        for i, l in enumerate(lignes):
            if l.lstrip().startswith("#"):
                continue
            m = re.search(r"\binstall\s+-[^\n;|&]*?-o\s+(\S+)[^\n;|&]*", l)
            if m and m.group(1) not in ("root", "0"):
                for p in re.findall(RE_CH, m.group(0)):
                    trouve.setdefault(cle(p), set()).add((m.group(1), rel))
            m = re.search(r"\bchown\s+(?:-\w+\s+)*([\w-]+)(?::\S*)?\s+([^\n;|&]*)", l)
            if m and m.group(1) not in ("root", "0"):
                for p in re.findall(RE_CH, m.group(2)):
                    trouve.setdefault(cle(p), set()).add((m.group(1), rel))
            # AE-B6 : ligne tmpfiles.d (« d /run/ianpf/x 0700 compte groupe ») qui donne un dossier à un compte
            m = re.search(r"^\s*[dDvqQ]\s+(/(?:var/lib|run|etc)/ianpf/\S+)\s+\S+\s+([\w-]+)", l)
            if m and m.group(2) not in ("root", "-", "0"):
                trouve.setdefault(cle(m.group(1)), set()).add((m.group(2), rel))
            m = re.search(r"^\s*(State|Runtime|Configuration)Directory=(ianpf/\S+)", l)
            if m:
                trouve.setdefault(m.group(2)[len("ianpf/"):] if m.group(1) == "State" else "/%s/%s" % (
                    "run" if m.group(1) == "Runtime" else "etc", m.group(2)), set()).add((m.group(1) + "Directory", rel))
            for mf in re.finditer(r"\b(dossier|_dossier|_ajuster|os\.chown|os\.fchown|os\.lchown)\(", l):
                f, a = mf.group(1), args_appel(l, mf.end())   # AD-B6 : chaque appel de la ligne, parenthèses équilibrées
                args = [x.strip() for x in a.split(",")]
                if len(args) < 3:
                    continue
                chemin, uid = args[0], (args[2] if f in ("dossier", "_dossier") else args[1])
                if re.fullmatch(r"0|None|-1|os\.geteuid\(\)|st\.st_uid|avant\.st_uid", uid):
                    continue
                if re.search(r"\b" + re.escape(uid) + r"\s*=\s*(os\.geteuid\(\)|0)\s*(#|$)",
                             "\n".join(lignes[max(0, i - 30):i]), re.M):
                    continue
                chemins = [cst[chemin]] if chemin in cst else []
                if not chemins:
                    for k in range(max(0, i - 3), i):
                        mm = re.match(r"\s*for\s+" + re.escape(chemin) + r"\b[^\n]*\bin\s+(.*)", lignes[k])
                        if mm:
                            chemins = [cst[c] for c in re.findall(r"\b([A-Z_]+)\b", mm.group(1)) if c in cst]
                chemins = [c for c in chemins if c.startswith(RACINES)]
                if not chemins:
                    continue
                ctx = "\n".join(lignes[max(0, i - 30):i + 1])
                noms = re.findall(r'(?:getpwnam|uid_de)\(\s*"([^"]+)"', ctx) + \
                    [cst_u[c] for c in re.findall(r"getpwnam\((\w+)\)", ctx) if c in cst_u]
                for c in chemins:
                    trouve.setdefault(cle(c), set()).add(((noms or ["?"])[-1], rel))
    return trouve


def args_appel(l, i):
    """texte des arguments d'un appel ouvert en l[i-1] (parenthèses équilibrées, virgules internes remplacées)."""
    prof, out = 0, []
    for ch in l[i:]:
        if ch == "(":
            prof += 1
        elif ch == ")":
            if prof == 0:
                break
            prof -= 1
        out.append(";" if ch == "," and prof else ch)
    return "".join(out)


def liste_fermee():
    m = re.search(r'^DOSSIERS_COMPTES="([^"]*)"', texte("bin", "ianpf-verif-droits"), re.M)
    out = {}
    for x in (m.group(1).split() if m else []):
        k, _, v = x.partition("=")
        out[k] = v.split(":")[0]
    return out


def ac_m2():
    code, liste = comptes_dans_le_code(), liste_fermee()
    oublies = {k: sorted(v) for k, v in code.items() if k not in liste}
    en_trop = sorted(k for k in liste if k not in code)
    faux = {k: sorted(v) for k, v in code.items() if k in liste and any(c not in (liste[k], "?") for c, _f in v)}
    verifier("AC-M2 liste fermée des dossiers de comptes = CODE (install -d -o, chown, StateDirectory, dossier()/"
             "_ajuster() à un compte, dossiers d'essai des preuves) : rien d'oublié (snmp), rien en trop, mêmes comptes",
             not oublies and not en_trop and not faux and liste.get("snmp") == "Debian-snmp" and len(code) >= 5,
             (oublies, en_trop, faux))
    if not BASH or not LINUX:
        print("SAUTÉ AC-M2 ianpf-verif-droits sur arborescence d'essai : bash Linux requis", flush=True)
        return
    uid, gid = ids()
    # tout au compte de l'essai (= root simulé) : les dossiers de service rendus « à root » doivent être des DÉRIVES
    R = arbre()
    v = os.path.join(R, "var", "lib", "ianpf")
    for d in ("ia", "postes", "maj/depot", "maj/recu", "snmp"):
        os.makedirs(os.path.join(v, d))
        os.chmod(os.path.join(v, d), 0o700)
    os.chmod(os.path.join(v, "maj"), 0o750)
    simul = {"IANPF_DROITS_UID_ROOT": str(uid), "IANPF_DROITS_GROUPES": "root=%d" % gid,
             # uids simulés JAMAIS celui qui joue l'essai (essai-maj-chaine le joue sous 65534 = l'ancien ianpf-ui simulé :
             # maj/depot et maj/recu, à lui, passaient pour « au compte » et la dérive n'était pas vue)
             "IANPF_DROITS_UTILISATEURS": " ".join("%s=%d" % (c, u) for c, u in zip(
                 ("ianpf-ui", "ianpf-ia", "ianpf-postes", "Debian-snmp"), [x for x in range(61000, 61010) if x != uid][:4]))}
    rc, d, _o, _e = verif_droits(R, simul)
    rendus = [x for x in ("/ia :", "/postes :", "/maj/depot :", "/maj/recu :", "/snmp :") if not any(x in l and "propriétaire" in l for l in d)]
    verifier("AC-B5 liste dans les DEUX sens : dossiers de service (ia, postes, maj/depot, maj/recu, snmp) rendus à root "
             "(chown -R, restauration) = DÉRIVES", rc == 1 and not rendus, (rendus, d))
    if not ROOT_LINUX:
        print("SAUTÉ [root] AC-M2 dossier snmp à Debian-snmp : hors root Linux", flush=True)
        return
    R = arbre()
    v = os.path.join(R, "var", "lib", "ianpf")
    comptes = {"ia": 65533, "postes": 65532, "maj/depot": 65534, "maj/recu": 65534, "snmp": 65531}
    modes = {"ia": 0o700, "postes": 0o750, "maj/depot": 0o750, "maj/recu": 0o700, "snmp": 0o700}
    for dd, u in comptes.items():
        os.makedirs(os.path.join(v, dd))
        os.chown(os.path.join(v, dd), u, u)
        os.chmod(os.path.join(v, dd), modes[dd])
        open(os.path.join(v, dd, "x"), "w").close()
        os.chown(os.path.join(v, dd, "x"), u, u)
    os.chmod(os.path.join(v, "maj"), 0o750)
    for f in ("etat.json", "evenements.jsonl"):     # AD-B6 : les deux fichiers jugés, au mode du produit
        open(os.path.join(v, f), "w").close()
        os.chmod(os.path.join(v, f), 0o600)
    # AC-B5 : nom à saut de ligne créé par un compte dans SON dossier : jamais une dérive à tort
    p = os.path.join(v, "postes", "a\nb")
    open(p, "w").close()
    os.chown(p, 65532, 65532)
    env = {"IANPF_DROITS_UID_ROOT": "0",
           "IANPF_DROITS_GROUPES": "root=0 ianpf-ui=65534 ianpf-ia=65533 ianpf-postes=65532 Debian-snmp=65531",
           "IANPF_DROITS_UTILISATEURS": "ianpf-ui=65534 ianpf-ia=65533 ianpf-postes=65532 Debian-snmp=65531"}
    rc, d, out, err = verif_droits(R, env)
    d = [l for l in d if "/var/lib/ianpf" in l or "/run/ianpf" in l]      # /etc d'essai incomplet : hors sujet
    verifier("[root] AC-M2 dossier /var/lib/ianpf/snmp à Debian-snmp (supervision activée une fois) et dossiers des "
             "comptes conformes : AUCUNE dérive (installation plus en code 3) ; nom à saut de ligne : aucune dérive",
             d == [], (rc, d, err[-200:]))
    shutil.rmtree(R, ignore_errors=True)


essai("AC-M2", ac_m2)


# ================================================================ AC-B5 : dérives que la liste ne voyait pas
def ac_b5():
    vd = texte("bin", "ianpf-verif-droits")
    boucle = vd[vd.find("# AB-B2 : PROPRIÉTAIRES"):]
    verifier("AC-B5 comptes résolus UNE fois (plus de getent par fichier) ; noms lus séparés par un octet nul",
             "declare -A UID_DE" in vd and "utilisateur_uid" not in boucle.split("done < <(find")[0]
             and "-printf '%U %p\\0'" in vd and "read -r -d ''" in boucle)
    verifier("AC-B5 dossier des prises de Samba élagué mais lui-même jugé (root, 0700)",
             'attendu "$ELAGUE" d 0 root 0700:0077' in vd)
    pr = texte("banc", "preuve-postes.sh") + texte("banc", "preuve-recepteur-sature.sh")
    verifier("AC-B5 preuve-postes et preuve-recepteur-sature : dossier d'essai à ianpf-postes HORS de /var/lib/ianpf",
             "mktemp -d /var/lib/ianpf/" not in pr and pr.count("mktemp -d /var/lib/ianpf-banc/") == 2)
    if not BASH or not LINUX:
        print("SAUTÉ AC-B5 cas fonctionnels : bash Linux requis", flush=True)
        return
    uid, gid = ids()
    R = arbre()
    v = os.path.join(R, "var", "lib", "ianpf")
    f = os.path.join(v, "outil")
    open(f, "w").close()
    os.chmod(f, 0o4755)                                    # setuid sous /var/lib/ianpf
    simul = {"IANPF_DROITS_UID_ROOT": str(uid), "IANPF_DROITS_GROUPES": "root=%d" % gid,
             "IANPF_DROITS_UTILISATEURS": "ianpf-ui=65534"}
    rc, d, _o, _e = verif_droits(R, simul)
    verifier("AC-B5 fichier setuid sous /var/lib/ianpf : DÉRIVE", rc == 1 and any("outil" in l and "setuid" in l for l in d), d)
    if not ROOT_LINUX:
        print("SAUTÉ [root] AC-B5 /etc/ianpf à un compte, groupe étranger, ACL : hors root Linux", flush=True)
        return
    R = arbre()
    v = os.path.join(R, "var", "lib", "ianpf")
    e = os.path.join(R, "etc", "ianpf")
    open(os.path.join(e, "regle.conf"), "w").close()
    os.chown(os.path.join(e, "regle.conf"), 65534, 0)                     # fichier de /etc/ianpf à un compte
    open(os.path.join(v, "etat.json"), "w").close()
    os.chmod(os.path.join(v, "etat.json"), 0o640)
    os.chown(os.path.join(v, "etat.json"), 0, 65000)                      # root:autre 0640
    acl = os.path.join(v, "journal-acl")
    open(acl, "w").close()
    a_acl = shutil.which("setfacl") is not None and subprocess.run(["setfacl", "-m", "u:65534:rw", acl]).returncode == 0
    env = {"IANPF_DROITS_UID_ROOT": "0", "IANPF_DROITS_GROUPES": "root=0", "IANPF_DROITS_UTILISATEURS": "ianpf-ui=65534"}
    rc, d, _o, _e = verif_droits(R, env)
    verifier("[root] AC-B5 fichier de /etc/ianpf à un compte de service : DÉRIVE", any("regle.conf" in l and "propriétaire" in l for l in d), d)
    verifier("[root] AC-B5 etat.json root:autre 0640 (groupe étranger au produit) : DÉRIVE",
             any("etat.json" in l and ("groupe" in l) for l in d), d)
    if a_acl:
        verifier("[root] AC-B5 liste de contrôle d'accès (ACL) sous /var/lib/ianpf : DÉRIVE", any("journal-acl" in l and "ACL" in l for l in d), d)
    else:
        print("SAUTÉ [root] AC-B5 ACL : setfacl absent", flush=True)
    shutil.rmtree(R, ignore_errors=True)


essai("AC-B5", ac_b5)


# ================================================================ AC-M3 : partages d'un banc déjà monté
def ac_m3():
    m = texte("banc", "machines.sh")
    hp = m[m.find("banc_hors_produit() {"):m.find("pc2_actif() {")]
    verifier("AC-M3 jamais de déplacement sous un smbd du banc en marche ; « machines.sh migrer » relance une fois "
             "(stop qui attend la fin des smbd, puis start), REFUS si les anciens dossiers restent ; jamais d'effacement",
             "banc_smbd_actif; then" in hp and "migrer)" in m and "systemctl restart ianpf-banc-machines" in m
             and "for _ in $(seq 1 20); do banc_smbd_actif || break" in m and "rm -" not in hp)
    verifier("AC-M3 install.sh --banc ET début de batterie : « machines.sh migrer » (idempotent)",
             "machines.sh migrer" in texte("install.sh") and re.search(r"machines\.sh migrer[^\n]*\|\| \{ maj_hote_remettre; arret_sortir machines-migrer", texte("banc", "batterie.sh")) is not None)


essai("AC-M3", ac_m3)


# ================================================================ statistiques (AC-B1 à AC-B4)
def stats():
    spec = importlib.util.spec_from_file_location("ianpf_stats_ac", os.path.join(AGENT, "ianpf_stats.py"))
    S = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(S)
    d = os.path.join(TMP, "stats-var")
    os.makedirs(os.path.join(d, "stats"))
    av = {k: getattr(S, k) for k in ("DOSSIER", "ETAT", "JOURNAL", "ANCIEN_ETAT", "ANCIEN_JOURNAL")}
    try:
        S.DOSSIER = os.path.join(d, "stats")
        S.ETAT, S.JOURNAL = os.path.join(S.DOSSIER, "stats.json"), os.path.join(S.DOSSIER, "stats-envoyes.jsonl")
        S.ANCIEN_ETAT, S.ANCIEN_JOURNAL = os.path.join(d, "stats.json"), os.path.join(d, "stats-envoyes.jsonl")
        paires = ((S.ANCIEN_ETAT, S.ETAT), (S.ANCIEN_JOURNAL, S.JOURNAL))
        # 1. migration : DÉPLACÉ (aucun lien dur, aucune copie figée)
        open(S.ANCIEN_ETAT, "w").write('{"id": "ancien-id", "id_cree": 1}')
        open(S.ANCIEN_JOURNAL, "w").write('{"t": "1"}\n')
        r1 = S.migrer(paires) if "anciens" in S.migrer.__code__.co_varnames else S.migrer()
        ok1 = (not os.path.exists(S.ANCIEN_ETAT) and not os.path.exists(S.ANCIEN_JOURNAL)
               and os.stat(S.ETAT).st_nlink == 1 and json.load(open(S.ETAT))["id"] == "ancien-id")
        verifier("AC-B1/AC-B3 migration par RENOMMAGE : anciens noms retirés, un seul lien (plus de refus de la garde "
                 "pour preuve-stats), identifiant gardé", ok1, (r1, os.listdir(d)))
        # 2. retour arrière puis nouvelle mise à jour : l'ancien PLUS RÉCENT est repris ; plus ancien : retiré
        open(S.ANCIEN_ETAT, "w").write('{"id": "id-retour-arriere", "id_cree": 2}')
        os.utime(S.ANCIEN_ETAT, (time.time() + 60, time.time() + 60))
        open(S.ANCIEN_JOURNAL, "w").write('{"t": "vieux"}\n')
        os.utime(S.ANCIEN_JOURNAL, (1000, 1000))
        S.migrer(paires) if "anciens" in S.migrer.__code__.co_varnames else S.migrer()
        verifier("AC-B2 ancien plus récent (retour arrière) repris, ancien périmé retiré (aucune copie laissée)",
                 json.load(open(S.ETAT))["id"] == "id-retour-arriere" and "vieux" not in open(S.JOURNAL).read()
                 and not os.path.exists(S.ANCIEN_ETAT) and not os.path.exists(S.ANCIEN_JOURNAL))
        # 3. repli PAR FICHIER : dossier présent, nouveau fichier absent -> l'ancien est lu (identifiant gardé)
        os.remove(S.ETAT)
        open(S.ANCIEN_ETAT, "w").write('{"id": "id-garde", "id_cree": 3}')
        verifier("AC-B2 repli sur l'ancien nom tant que le NOUVEAU FICHIER manque (dossier présent) : identifiant gardé",
                 S.lire_etat().get("id") == "id-garde", S.lire_etat())
        # 4. effacement complet (RGPD) : anciens et nouveaux noms, restes d'écriture
        for p in (S.ETAT, S.JOURNAL, S.ETAT + ".tmp", S.ANCIEN_JOURNAL + ".tmp"):
            open(p, "w").write("x")
        eff = getattr(S, "effacer", None)
        if eff:
            eff((S.ETAT, S.JOURNAL, S.ANCIEN_ETAT, S.ANCIEN_JOURNAL))
        reste = sorted(os.listdir(d)) + sorted(os.listdir(S.DOSSIER))
        verifier("AC-B1 « effacer » : identifiant et journal effacés, nouveaux ET anciens noms, restes .tmp compris",
                 eff is not None and reste == ["stats"], reste)
    finally:
        for k, x in av.items():
            setattr(S, k, x)
    # 5. arrêt des statistiques par l'administrateur (« non ») : effacement par le service d'actions
    sys.path.insert(0, os.path.join(RACINE, "ui"))
    import ianpf_action as A
    lib = os.path.join(TMP, "action-lib")
    os.makedirs(os.path.join(lib, "stats"))
    av_m = A.MARQUE_STATS
    try:
        A.MARQUE_STATS = os.path.join(lib, "stats-oui")
        for p in ("stats-oui", "stats/stats.json", "stats/stats-envoyes.jsonl", "stats.json", "stats-envoyes.jsonl"):
            open(os.path.join(lib, p), "w").write("x")
        C.ecrire_conf("STATS_ANONYMES", "non")
        A._marque_stats()
        reste = sorted(os.listdir(lib)) + sorted(os.listdir(os.path.join(lib, "stats")))
    finally:
        A.MARQUE_STATS = av_m
    verifier("AC-B1 statistiques arrêtées (« non ») : marque, identifiant et journal effacés (nouveaux ET anciens noms)",
             reste == ["stats"], reste)
    # 6. retour arrière : « defaire » de l'adaptateur remet les fichiers à leur ancien nom
    ad = texte("bin", "ianpf-adapter")
    verifier("AC-B2 ianpf-adapter note chaque déplacement (« renomme ») et « defaire » le remet (liste fermée)",
             'echo "renomme $a - $n"' in ad and "      renomme)" in ad)
    if BASH and LINUX:
        T = os.path.join(TMP, "adapt")
        vl, man = os.path.join(T, "varlib"), os.path.join(T, "manifestes")
        os.makedirs(os.path.join(vl, "stats"))
        os.makedirs(man)
        os.chmod(man, 0o700)
        open(os.path.join(vl, "stats", "stats.json"), "w").write('{"id": "x"}')
        open(os.path.join(man, "9.9.9.manifeste"), "w", newline="\n").write(
            "renomme %s - %s\nrenomme /etc/passwd - %s\n" % (b(os.path.join(vl, "stats.json")), b(os.path.join(vl, "stats", "stats.json")),
                                                           b(os.path.join(vl, "stats", "stats-envoyes.jsonl"))))
        os.chmod(os.path.join(man, "9.9.9.manifeste"), 0o600)
        env = dict(os.environ, IANPF_SYSTEMD_DIR=b(os.path.join(T, "sd")), IANPF_TMPFILES_DIR=b(os.path.join(T, "tf")),
                   IANPF_ADAPTER_SANS_SYSTEMCTL="1", IANPF_ADAPTER_MANIFESTES=b(man), IANPF_VARLIB=b(vl),
                   IANPF_EVTS=b(os.path.join(T, "evts.jsonl")), IANPF_MAJ_LIEN=b(os.path.join(T, "lien")),
                   IANPF_MAJ_VERSIONS=b(os.path.join(T, "versions")),
                   PATH=b(PYDIR) + os.pathsep + os.environ.get("PATH", ""))
        r = subprocess.run([BASH, b(os.path.join(RACINE, "bin", "ianpf-adapter")), "defaire", "9.9.9"], capture_output=True,
                           text=True, env=env, timeout=120, encoding="utf-8", errors="replace")
        verifier("AC-B2 retour arrière (« defaire ») : stats/stats.json remis à son ancien nom ; couple hors liste refusé",
                 os.path.exists(os.path.join(vl, "stats.json")) and not os.path.exists(os.path.join(vl, "stats", "stats.json"))
                 and "hors de la liste fermée" in r.stderr, (r.returncode, r.stderr[-300:], os.listdir(vl)))
    ds = texte("bin", "ianpf-desinstaller")
    verifier("AC-B4 désinstallation : restes .tmp et dossier stats/ retirés, fichier d'ajout et minuteur des droits retirés",
             "-mindepth 1 -maxdepth 1 \\( -type f -o -type l \\) -exec rm -f" in ds and "ianpf-stats.service.d/ianpf-stats-dossier.conf" in ds
             and "ianpf-verif-droits.timer" in ds)


essai("statistiques", stats)


# ================================================================ AC-B7 : file d'attente des isolements
ETAT_VIDE = {"isolees": {}, "bannies": {}, "historique": [], "domaines": {}, "bans_ia": []}


def remettre():
    C._EN_ATTENTE.clear()
    C._HORS_FICHIER.clear()
    for f in os.listdir(VAR):
        if f.startswith("isolements-attente.jsonl"):
            os.remove(os.path.join(VAR, f))
    C.sauver_etat(copy.deepcopy(ETAT_VIDE))


def ac_b7():
    f = C._attente_fichier()
    fiche = {"ts": 1000.0, "cle": "k", "type": "rancon", "auteur": "agent", "applique": True}
    # 1. reste de la purge PRÉCÉDENTE de ce processus : repris, jamais écrasé
    remettre()
    open(f + ".purge-%d" % os.getpid(), "w").write(json.dumps({"ip": "192.168.1.71", "fiche": fiche}) + "\n")
    open(f, "w").write(json.dumps({"ip": "192.168.1.72", "fiche": fiche}) + "\n")
    C._attente_purger(set())
    lu = C._attente_lire()
    verifier("AC-B7 reste d'une purge abandonnée de CE processus : repris à la purge suivante (avant : écrasé, fiche perdue)",
             "192.168.1.71" in lu and "192.168.1.72" in lu, (lu, os.listdir(VAR)))
    # 2. horloge reculée : libération dans un reste (heure 2000), pose dans le fichier COURANT (heure 1000, plus récente
    # par l'ordre) : la pose reste
    remettre()
    open(f + ".purge-999999", "w").write(json.dumps({"ip": "192.168.1.73", "libere": True, "t": 2000.0}) + "\n")
    os.utime(f + ".purge-999999", (time.time() - 3600, time.time() - 3600))
    open(f, "w").write(json.dumps({"ip": "192.168.1.73", "fiche": fiche}) + "\n")
    C._attente_purger(set())
    lu = C._attente_lire()
    verifier("AC-B7 pose du FICHIER COURANT après une libération d'un reste (horloge reculée) : gardée (ordre, pas l'heure)",
             "192.168.1.73" in lu, (lu, os.listdir(VAR)))
    remettre()


essai("AC-B7", ac_b7)


# ================================================================ AC-B8 : remise de preuve-services-sans-root
def ac_b8():
    sr = texte("banc", "preuve-services-sans-root.sh")
    n = sr[sr.find("nettoyer() {"):]
    verifier("AC-B8 ETAT_AVANT déclaré AVANT le piège de remise (set -u) ; relevé de B3 après le démarrage du service",
             sr.find("declare -A ETAT_AVANT=()") < sr.find("essai_pieger nettoyer") and sr.find("declare -A ETAT_AVANT=()") > 0
             and re.search(r"systemctl start ianpf-postes-recepteur[^\n]*\n[^\n]*\n\s*sleep 2; releve \"\$PD\"", sr) is not None, "")
    i, j = sr.find("\n# AB-B6 : la remise ne retire"), sr.find("\nnettoyer() {")
    bloc = sr[i:j] if 0 <= i < j else ""
    if not BASH or not LINUX or not bloc:
        print("SAUTÉ AC-B8 faux dossier : bash Linux requis", flush=True)
        return
    d = tempfile.mkdtemp(prefix="remise-", dir=TMP)
    scen = bloc + """
cd "$1" || exit 1; TMPD=$PWD/tmpd; mkdir -p "$TMPD" D1/sous D2 ailleurs; RESTAURER=""
echo origine > D1/a; echo origine > D2/b
releve D1; releve D2
echo preuve > D1/preuve.json; echo preuve > D2/preuve.json; echo preuve > D2/sous-preuve 2>/dev/null
apres D2                                   # D1 : preuve interrompue avant son relevé d'après
echo service > D1/service.json
rendre D1 >/dev/null; rendre D2 >/dev/null
printf 'D1:%s;' "$(ls D1 | tr '\\n' ',')"; printf 'D2:%s;' "$(ls D2 | tr '\\n' ',')"
"""
    rc, out, err = bash(scen, b(d))
    verifier("AC-B8 preuve interrompue avant son relevé d'après : RIEN retiré ni remis (avant : tout ce que les services "
             "avaient écrit partait) ; relevé d'après présent : objets de la preuve retirés",
             out.strip() == "D1:a,preuve.json,service.json,sous,;D2:b,;", (out, err[-300:]))


essai("AC-B8", ac_b8)


# ================================================================ AC-B9 : « root exigé »
EXEMPTS_AGENT = {
    "ianpf_commun.py": "lancé par ianpf-pare-feu (root) avec IANPF_REAPPLIQUER : variable d'essai = exemption de toute façon",
    "ianpf_courrier.py": "service ianpf-courrier, compte dédié (jamais root)",
    "ianpf_courrier_regles.py": "analyse locale d'un message, lecture seule",
}


def _est_principal(n):
    import ast
    if not (isinstance(n, ast.If) and isinstance(n.test, ast.Compare) and len(n.test.comparators) == 1):
        return False
    g, d = n.test.left, n.test.comparators[0]
    # AE-B6 (vérification de a1168d0) : les deux ordres (« __name__ == "__main__" » et « "__main__" == __name__ »)
    return any(isinstance(x, ast.Name) and x.id == "__name__" and isinstance(y, ast.Constant) and y.value == "__main__"
               for x, y in ((g, d), (d, g)))


def appel_ast(t):
    """AD-B7 / AE-B6 (vérifications de 5f42abc et a1168d0) : un VRAI appel de exiger_root, ATTEINT au lancement :
    instruction du module ou du bloc principal, ou dans une fonction appelée de là (un niveau). Une chaîne de
    documentation, un commentaire ou une fonction jamais appelée ne suffisent plus."""
    import ast
    try:
        arbre = ast.parse(t)
    except SyntaxError:
        return False

    def appelle_root(n):
        for x in ast.walk(n):
            if isinstance(x, ast.Call):
                f = x.func
                if (isinstance(f, ast.Name) and f.id == "exiger_root") or (isinstance(f, ast.Attribute) and f.attr == "exiger_root"):
                    return True
        return False
    fonctions = {n.name: n for n in arbre.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    haut = [n for n in arbre.body if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
    if any(appelle_root(n) for n in haut):
        return True
    appelees = {x.func.id for n in haut for x in ast.walk(n) if isinstance(x, ast.Call) and isinstance(x.func, ast.Name)}
    return any(nom in fonctions and nom != "exiger_root" and appelle_root(fonctions[nom]) for nom in appelees)


def principal_ast(t):
    """AD-B7 / AE-B6 : bloc principal reconnu par l'arbre (guillemets simples ou doubles, les deux ordres)."""
    import ast
    try:
        arbre = ast.parse(t)
    except SyntaxError:
        return '__name__ == "__main__"' in t
    return any(_est_principal(n) for n in arbre.body)


class _Appel:
    def search(self, t):
        return appel_ast(t)


def ac_b9():
    appel = _Appel()
    sans, def_seule = [], []
    for d, filtre in (("bin", lambda t: t.startswith("#!/usr/bin/env python3") or t.startswith("#!/usr/bin/python3")),
                      ("agent", principal_ast)):
        for f in sorted(os.listdir(os.path.join(RACINE, d))):
            if ".bak" in f or (d == "agent" and not f.endswith(".py")) or f in EXEMPTS_AGENT or f == "ianpf-maj-fenetre":
                continue
            t = texte(d, f)
            if not filtre(t):
                continue
            if "exiger_root(" in t and not appel.search(t):
                def_seule.append(d + "/" + f)
            elif not appel.search(t) and d == "agent":
                sans.append(d + "/" + f)
    verifier("AC-B9 « root exigé » : un APPEL (pas une définition seule) dans chaque programme Python de bin/ et "
             "d'agent/ lancé en commande (exemptions écrites, avec leur raison ; ianpf_mcp.py n'en est plus) ; appel "
             "reconnu par l'arbre syntaxique, pas par le texte", not sans and not def_seule and "ianpf_mcp.py" not in EXEMPTS_AGENT,
             (sans, def_seule))
    portes = [f for f, motif in (("essai-verification-9646e3b.py", "APPEL_ROOT.search("),
                                 ("essai-verification-c7475cb.py", r"(?!\s*def )[^#\n]*\bexiger_root\("))
              if motif not in texte("banc", f)]
    verifier("AC-B9 porte (P32F, AB-B3) : exige un APPEL de exiger_root (la définition seule ne suffit plus)", not portes, portes)
    zt = texte("banc", "essai-zone-tolerante.sh")
    verifier("AC-B9 essai-zone-tolerante : variable d'essai exportée en tête (« --nettoyer » lancé à la main par un "
             "compte ordinaire ne sort plus en 77)", re.search(r"^export IANPF_ESSAI_ZONE_TOLERANTE=1$", zt, re.M) is not None)


essai("AC-B9", ac_b9)

shutil.rmtree(TMP, ignore_errors=True)
print("Bilan : %d réussis, %d échoués." % tuple(OK))
sys.exit(0 if OK[1] == 0 else 1)
