#!/usr/bin/env python3
# IA-N Pare-feu — essai LOCAL du domaine « service root » de l'audit interne (09/12/2026). À lancer en ROOT sous
# Linux ou WSL (crée des espaces de montage et change d'utilisateur) ; aucun service n'est touché, rien n'est
# installé : chemins redirigés vers un dossier temporaire, unités générées depuis install.sh dans un dossier.
#   ROO-1 : root n'agit plus par nom de chemin dans le dossier du DHCP : lien posé à la place de « hotes »,
#           tube nommé, reste « .tmp » piégé -> le fichier secret factice root 0600 ne change ni de droits ni de
#           contenu, et rien ne bloque.
#   ROO-2 / ROO-3 / IA-3 (appelants) : action.sock refuse root venant de ianpf-agent, ianpf-stats,
#           ianpf-postes-surveillant, ianpf-portail, ianpf-categories, ianpf-ia et d'une unité passagère
#           (systemd-run) ; accepte une session d'administration ; la socket des effets n'accepte que le compte
#           ianpf-ia depuis ianpf-ia.service.
#   ROO-2 / IA-3 (systemd) : pour chaque unité générée, ses protections sont rejouées (/run en tmpfs lecture
#           seule, chemins inaccessibles, compte) devant un FAUX systemd (socket privée + bus système) ;
#           l'essai ÉCHOUE si le processus peut encore se connecter à l'un des deux, ou, pour ianpf-ia, s'il peut
#           écrire dans /etc/ianpf. La preuve sur une vraie box : banc/essai-confinement-systemd.sh.
# Usage : sudo python3 banc/essai-service-root.py
# Licence : GPL-3.0-or-later
import ctypes, os, re, shutil, socket, stat, subprocess, sys, tempfile, threading, time

if os.geteuid() != 0 or not sys.platform.startswith("linux"):
    sys.exit("essai à lancer en root sous Linux ou WSL")
RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = tempfile.mkdtemp(prefix="ianpf-root-")
os.chmod(TMP, 0o755)
PROC = os.path.join(TMP, "proc")
os.environ["IANPF_PROC"] = PROC
os.environ["IANPF_CONF"] = os.path.join(TMP, "ianpf.conf")
os.environ["IANPF_DHCP_DIR"] = os.path.join(TMP, "dhcp")
os.environ["IANPF_ADMINS_RECENTS"] = os.path.join(TMP, "admin-adresses.json")
for _k, _v in (("IANPF_VPN_DIR", "vpn-etc"), ("IANPF_VPN_VAR", "vpn-var"), ("IANPF_VPN_CONTRAT", "vpn-utilisateurs.json"),
               ("IANPF_VPN_SOCK", "vpn-portail.sock")):
    os.environ[_k] = os.path.join(TMP, _v)
with open(os.environ["IANPF_CONF"], "w") as f:
    f.write('MODE="banc"\nLANGUE="fr"\n')
sys.path.insert(0, os.path.join(RACINE, "agent"))
import ianpf_commun as C
import ianpf_action as A
import ianpf_adresses as ADR

OK = [0, 0]
NOBODY = 65534


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK   " if cond else "ECHEC"), nom, ("— " + str(detail)) if detail != "" and not cond else "", flush=True)


def en_nobody(code):
    """Exécute un petit programme Python sous le compte nobody (l'attaquant : dnsmasq compromis)."""
    return subprocess.run(["setpriv", f"--reuid={NOBODY}", f"--regid={NOBODY}", "--clear-groups",
                           sys.executable, "-c", code], capture_output=True, text=True, timeout=20)


# ------------------------------------------------------------------ ROO-1
D = os.environ["IANPF_DHCP_DIR"]
os.makedirs(D)
os.chmod(D, 0o777)                       # pire cas : dossier entièrement aux mains de l'attaquant
SECRET = os.path.join(TMP, "admin-factice.json")
with open(SECRET, "w") as f:
    f.write('{"mdp": "empreinte"}\n')
os.chown(SECRET, 0, 0)
os.chmod(SECRET, 0o600)
HOTES = os.path.join(D, "hotes")


def secret_intact():
    st = os.stat(SECRET)
    return st.st_uid == 0 and st.st_gid == 0 and stat.S_IMODE(st.st_mode) == 0o600 and \
        open(SECRET).read() == '{"mdp": "empreinte"}\n'


# 1) lien vers le secret, contenu identique : l'ancienne version faisait chmod/chown PAR NOM (secret 0640)
r = en_nobody(f"import os; os.symlink({SECRET!r}, {HOTES!r})")
verifier("ROO-1 l'attaquant pose un lien à la place de « hotes »", os.path.islink(HOTES), r.stderr)
ADR.ecrire_si_change(HOTES, open(SECRET).read(), 0o640, NOBODY)
verifier("ROO-1 lien : le secret root 0600 garde propriétaire, droits et contenu", secret_intact(), oct(os.stat(SECRET).st_mode))
verifier("ROO-1 lien : « hotes » remplacé par un fichier ordinaire root", not os.path.islink(HOTES)
         and os.stat(HOTES).st_uid == 0 and stat.S_IMODE(os.stat(HOTES).st_mode) == 0o640)
nobody_lit = en_nobody(f"print(open({SECRET!r}).read())")
verifier("ROO-1 lien : nobody ne lit toujours pas le secret", nobody_lit.returncode != 0)

# 2) tube nommé : jamais bloquant
os.unlink(HOTES)
en_nobody(f"import os; os.mkfifo({HOTES!r})")
res = {}
t = threading.Thread(target=lambda: res.setdefault("v", ADR.lire_texte(HOTES)), daemon=True)
t.start(); t.join(3)
verifier("ROO-1 tube nommé : la lecture root rend la main aussitôt (rien lu)", not t.is_alive() and res.get("v") == "")
debut = time.monotonic()
ADR.ecrire_si_change(HOTES, "dhcp-host=aa:bb:cc:dd:ee:ff,10.0.0.5\n", 0o640, NOBODY)
verifier("ROO-1 tube nommé : l'écriture remplace le tube sans attendre", time.monotonic() - debut < 3
         and stat.S_ISREG(os.lstat(HOTES).st_mode))

# 3) reste « .tmp » piégé (lien vers le secret) : jamais suivi
en_nobody(f"import os; os.symlink({SECRET!r}, {HOTES + '.tmp'!r})")
ADR.ecrire_fichier(HOTES, "nouveau\n", 0o640, NOBODY)
verifier("ROO-1 « .tmp » piégé : le secret n'est pas écrasé", secret_intact())
verifier("ROO-1 « .tmp » piégé : fichier écrit, groupe posé sur le descripteur",
         open(HOTES).read() == "nouveau\n" and os.stat(HOTES).st_gid == NOBODY)

# 4) baux remis au compte dnsmasq : propriété posée sur le descripteur du fichier neuf
BAUX = os.path.join(D, "baux")
en_nobody(f"import os; os.symlink({SECRET!r}, {BAUX!r})")
ADR.ecrire_fichier(BAUX, "1 aa:bb:cc:dd:ee:ff 10.0.0.5 * *\n", 0o640, NOBODY, uid=NOBODY)
verifier("ROO-1 baux : propriétaire dnsmasq sur le NOUVEAU fichier, secret intact",
         os.stat(BAUX).st_uid == NOBODY and not os.path.islink(BAUX) and secret_intact())
src = open(os.path.join(RACINE, "agent", "ianpf_adresses.py"), encoding="utf-8").read()
verifier("ROO-1 plus aucun os.chown / os.chmod par chemin dans ianpf_adresses.py",
         not re.search(r"\bos\.(chown|chmod)\(", src))
inst = open(os.path.join(RACINE, "install.sh"), encoding="utf-8").read()
verifier("ROO-1 install.sh : dossier du DHCP à root (root:ianpf-dhcp 0750)",
         "install -d -o root -g ianpf-dhcp -m 0750 /var/lib/ianpf-dhcp" in inst
         and "-o ianpf-dhcp -g ianpf-dhcp -m 0750 /var/lib/ianpf-dhcp" not in inst)

# ------------------------------------------------------------------ appelants (ROO-2, ROO-3, IA-3)
A.UIDS.update({0})
PID = [100]


def faux_pid(cgroup):
    PID[0] += 1
    d = os.path.join(PROC, str(PID[0]))
    os.makedirs(d)
    if cgroup is not None:
        with open(os.path.join(d, "cgroup"), "w") as f:
            f.write(cgroup + "\n")
    return PID[0]


for unite in ("ianpf-agent", "ianpf-stats", "ianpf-postes-surveillant", "ianpf-portail", "ianpf-categories",
              "ianpf-ia", "ianpf-adresses", "ianpf-dhcp"):
    pid = faux_pid(f"0::/system.slice/{unite}.service")
    verifier(f"appelant root depuis {unite}.service : action.sock REFUSE", A.appelant_refuse(0, pid) != "")
for nom, cg in (("unité passagère systemd-run", "0::/system.slice/run-u4242.service"),
                ("session utilisateur systemd (user@0)", "0::/user.slice/user-0.slice/user@0.service/app.slice/x.scope"),
                ("cgroup renommé « neutre »", "0::/neutre"),
                ("cgroup v1 d'un service", "12:pids:/\n1:name=systemd:/system.slice/ianpf-agent.service"),
                ("cgroup illisible", None)):
    pid = faux_pid(cg)
    verifier(f"appelant root depuis {nom} : REFUSE", A.appelant_refuse(0, pid) != "")
for nom, cg in (("session console", "0::/user.slice/user-0.slice/session-c1.scope"),
                ("session SSH (sudo)", "0::/user.slice/user-1000.slice/session-12.scope"),
                ("système sans cgroups gérés (essais)", "0::/")):
    pid = faux_pid(cg)
    verifier(f"appelant root depuis {nom} : ACCEPTE", A.appelant_refuse(0, pid) == "")
verifier("appelant d'un uid inconnu : REFUSE", A.appelant_refuse(4321, faux_pid("0::/")) == "uid")

# socket des effets : compte ianpf-ia depuis ianpf-ia.service seulement
UID_IA = 4242
_unite_reelle = C.unite_appelante
C.unite_appelante = lambda pid: (re.search(r"/(ianpf-[A-Za-z0-9@:_.\-]{1,200}\.(?:service|scope))(?:/|$)",
                                           open(os.path.join(PROC, str(pid), "cgroup")).read(), re.M) or
                                 type("x", (), {"group": lambda s, i: ""})()).group(1)
p_ia = faux_pid("0::/system.slice/ianpf-ia.service")
p_autre = faux_pid("0::/system.slice/ianpf-agent.service")
p_session = faux_pid("0::/user.slice/user-0.slice/session-3.scope")
verifier("effets : compte ianpf-ia depuis ianpf-ia.service ACCEPTE", A.appelant_effets_refuse(UID_IA, p_ia, UID_IA) == "")
verifier("effets : compte ianpf-ia hors de son unité REFUSE", A.appelant_effets_refuse(UID_IA, p_autre, UID_IA) != "")
verifier("effets : root depuis ianpf-ia.service (ancien mode root) REFUSE", A.appelant_effets_refuse(0, p_ia, UID_IA) != "")
verifier("effets : root depuis un service REFUSE", A.appelant_effets_refuse(0, p_autre, UID_IA) != "")
verifier("effets : root depuis une session d'administration ACCEPTE", A.appelant_effets_refuse(0, p_session, UID_IA) == "")
verifier("effets : autre uid REFUSE", A.appelant_effets_refuse(1000, p_ia, UID_IA) == "uid")
C.unite_appelante = _unite_reelle
try:
    A.effet_ia("ecrire_conf", {"cle": "X"})
    hors_liste = False
except A.Refus as e:
    hors_liste = e.code == "inconnue"
verifier("effets : « ecrire_conf » (hors liste) refusé « inconnue »", hors_liste)
try:
    A.effet_ia("noter", {"cle": "msg.connexion"})
    note_libre = True
except A.Refus:
    note_libre = False
verifier("effets : « noter » une clé hors liste (fausse connexion) refusé", not note_libre)
try:
    A.effet_ia("lire", {"quoi": "admin"})
    lecture_libre = True
except A.Refus:
    lecture_libre = False
verifier("effets : « lire » hors liste (admin) refusé", not lecture_libre)
verifier("effets : « lire conf » rend la configuration", A.effet_ia("lire", {"quoi": "conf"}).get("conf", {}).get("MODE") == "banc")

# ------------------------------------------------------------------ demande D2 (IA-5, IA-6, IA-7, IA-14, IA-15)
import json
A.IA_CONF = os.path.join(TMP, "ia.json")
fait = []
_iso, _actif, _prev = C.isoler, C.autodefense_active, C.prevenir
C.isoler = lambda ip, cle, t, auteur="", force="", raison="", **k: fait.append((ip, auteur, raison)) or True
C.prevenir = lambda sujet, texte, **k: None


def refus(f):
    try:
        f()
        return ""
    except A.Refus as e:
        return e.code


try:
    C.autodefense_active = lambda: False
    with open(A.IA_CONF, "w") as f:
        json.dump({"fournisseur": "mistral", "droits": "lecture"}, f)
    verifier("IA-7 isoler « ia-auto » refusé si l'autodéfense est inactive",
             refus(lambda: A.effet_ia("isoler", {"ip": "192.168.9.9", "auteur": "ia-auto", "raison": "x"})) == "non_autorise")
    verifier("IA-7 isoler « ia » refusé si l'assistant est en lecture seule",
             refus(lambda: A.effet_ia("isoler", {"ip": "192.168.9.9", "auteur": "ia", "raison": "x"})) == "non_autorise")
    C.autodefense_active = lambda: True
    # P31-ORPHELINS (16/12/2026) : depuis ZONE-CIBLES-RÉSEAU, root revérifie la preuve de la cible ; sans preuve -> refus.
    verifier("ZONE-CIBLES-RÉSEAU isoler sans preuve : refusé côté root (cible_non_prouvee)",
             refus(lambda: A.effet_ia("isoler", {"ip": "192.168.9.9", "auteur": "ia-auto", "raison": "x"})) == "cible_non_prouvee")
    import ianpf_ia
    _vp = ianpf_ia.verifier_preuve
    ianpf_ia.verifier_preuve = lambda *a: ""   # preuve tenue pour valable : ici on juge le filtre IA-6 (preuve : essai-cibles-explicites)
    try:
        A.effet_ia("isoler", {"ip": "192.168.9.9", "auteur": "ia-auto", "preuve": "essai",
                              "raison": "Allez sur secure-login.example.se ou appelez le 0612345678"})
    finally:
        ianpf_ia.verifier_preuve = _vp
    r = fait[-1][2] if fait else ""
    verifier("IA-6 texte du modèle filtré côté root (domaine nu .se, numéro) + mention « écrit par l'IA »",
             "example.se" not in r and "0612345678" not in r and "IA" in r, r)
    n = 0
    for _ in range(12):
        if not refus(lambda: A.effet_ia("prevenir", {"quoi": "alerte", "texte": "x"})):
            n += 1
    verifier("IA-7 notifications de l'IA plafonnées côté root (10 par heure)", n == 10, n)
finally:
    C.isoler, C.autodefense_active, C.prevenir = _iso, _actif, _prev

# code frais
S = "s" * 43
pe = {"session": S}
e = A.empreinte_session(pe)
if e:
    A.ELEVATIONS[e] = time.monotonic() + 600
    A.FRAIS[e] = [time.monotonic() - 300, False]
    verifier("IA-15 élévation vieille de 5 min : PAS de code frais", not A.eleve_frais(pe))
    A.FRAIS[e] = [time.monotonic(), False]
    verifier("IA-15 élévation toute neuve : code frais accepté une fois", A.eleve_frais(pe))
    verifier("IA-15 code frais déjà consommé : refusé pour une 2e action", not A.eleve_frais(pe))
    g = A.ACTIONS["assistance"]
    verifier("IA-15 ouvrir l'assistance avec une élévation déjà utilisée : code redemandé",
             refus(lambda: g({"op": "autoriser", "session": S})) == "elevation_requise")
    verifier("IA-14 « confirmer » un isolement de l'IA exige le code",
             "confirmer" in A.OPS_AUTODEFENSE_SENSIBLES)
else:
    verifier("format de session de l'essai", False, "RE_SESSION")
with open(A.IA_CONF, "w") as f:
    json.dump({"fournisseur": "mistral", "droits": "lecture"}, f)
verifier("IA-5 Claude vers une adresse non officielle : refusé",
         refus(lambda: A.a_ia_conf({"fournisseur": "claude", "adresse": "https://exemple-pirate.com/v1",
                                    "consentement": "oui"})) == "adresse")

# ------------------------------------------------------------------ unités (ROO-2, ROO-3, IA-3)
UNITES = ["ianpf-agent.service", "ianpf-stats.service", "ianpf-postes-surveillant.service", "ianpf-portail.service",
          "ianpf-categories.service", "ianpf-ia.service", "ianpf-dhcp.service", "ianpf-adresses.service",
          "ianpf-maj-auto.path", "ianpf-maj-auto.service"]


def generer(banc):
    d = os.path.join(TMP, "unites-banc" if banc else "unites")
    os.makedirs(d)
    script = subprocess.run([sys.executable, os.path.join(RACINE, "banc", "extraire-unites.py"),
                             os.path.join(RACINE, "install.sh"), d] + (["--banc"] if banc else []) + UNITES,
                            capture_output=True, text=True, check=True).stdout
    subprocess.run(["bash", "-c", script], check=True)
    out = {}
    for u in UNITES:
        cles = {}
        for l in open(os.path.join(d, u), encoding="utf-8"):
            if "=" in l and not l.startswith("#"):
                k, v = l.rstrip("\n").split("=", 1)
                cles.setdefault(k, []).append(v)
        out[u] = cles
    return d, out


DIR_PROD, PROD = generer(False)
_, BANC = generer(True)


def val(u, k, t=PROD):
    return " ".join(t[u].get(k, []))


for u in ("ianpf-portail.service", "ianpf-categories.service", "ianpf-stats.service", "ianpf-ia.service"):
    verifier(f"{u} : /run remplacé par un tmpfs en lecture seule", "/run:ro" in val(u, "TemporaryFileSystem"))
    verifier(f"{u} : AUCUNE capacité", PROD[u].get("CapabilityBoundingSet") == [""])
    verifier(f"{u} : cgroupfs en lecture seule", val(u, "ProtectControlGroups") == "yes")
for u in ("ianpf-agent.service", "ianpf-postes-surveillant.service"):
    caps = val(u, "CapabilityBoundingSet")
    verifier(f"{u} : liste positive de capacités, sans SYS_ADMIN ni SYS_PTRACE (production)",
             caps.startswith("CAP_NET_ADMIN") and "CAP_SYS_ADMIN" not in caps and "CAP_SYS_PTRACE" not in caps)
    verifier(f"{u} : CAP_SYS_ADMIN seulement au banc (ip netns exec)", "CAP_SYS_ADMIN" in val(u, "CapabilityBoundingSet", BANC))
    verifier(f"{u} : socket privée de systemd et bus système masqués",
             "/run/systemd/private" in val(u, "InaccessiblePaths") and "/run/dbus/system_bus_socket" in val(u, "InaccessiblePaths"))
    verifier(f"{u} : ProtectSystem=strict, cgroupfs lecture seule, ni ptrace ni open_by_handle_at",
             val(u, "ProtectSystem") == "strict" and val(u, "ProtectControlGroups") == "yes"
             and "@debug" in val(u, "SystemCallFilter") and "open_by_handle_at" in val(u, "SystemCallFilter"))
    verifier(f"{u} : espaces de noms interdits en production", val(u, "RestrictNamespaces") == "yes")
for u in ("ianpf-agent.service", "ianpf-stats.service", "ianpf-postes-surveillant.service", "ianpf-portail.service",
          "ianpf-categories.service", "ianpf-dhcp.service", "ianpf-adresses.service"):
    verifier(f"{u} : admin.json, secrets et sockets root masqués (SANS_ADMIN)",
             "/etc/ianpf/admin.json" in val(u, "InaccessiblePaths") and "-/run/ianpf " in val(u, "InaccessiblePaths") + " ")
ia = PROD["ianpf-ia.service"]
verifier("ianpf-ia : compte SANS ROOT ianpf-ia", val("ianpf-ia.service", "User") == "ianpf-ia")
verifier("ianpf-ia : seul /var/lib/ianpf/ia en écriture (ni /etc/ianpf ni /var/lib/ianpf)",
         val("ianpf-ia.service", "ReadWritePaths") == "/var/lib/ianpf/ia")
verifier("ianpf-portail : plus de systemd-run dans le service", "systemd-run" not in
         open(os.path.join(RACINE, "agent", "ianpf_portail.py"), encoding="utf-8").read().split("def maj_auto_demande")[0])
verifier("ianpf-maj-auto.path : déclenché par la demande du portail",
         val("ianpf-maj-auto.path", "PathExists") == "/var/lib/ianpf/portail/maj-auto.json")
verifier("ianpf-categories : journal d'Unbound lu par groupe (plus de CAP_DAC_READ_SEARCH)",
         val("ianpf-categories.service", "SupplementaryGroups") == "ianpf-dnslog")

# ------------------------------------------------------------------ rejeu dynamique devant un faux systemd
libc = ctypes.CDLL(None, use_errno=True)
CLONE_NEWNS, MS_RDONLY, MS_BIND, MS_REC, MS_PRIVATE, MS_REMOUNT = 0x20000, 1, 4096, 16384, 1 << 18, 32


def monter(src, cible, typ, drapeaux, donnees=None):
    if libc.mount(src.encode() if src else None, cible.encode(), typ.encode() if typ else None, drapeaux,
                  donnees.encode() if donnees else None) != 0:
        raise OSError(ctypes.get_errno(), "mount " + cible)


FAUX_RUN = os.path.join(TMP, "run-hote")
FAUX_ETC = os.path.join(TMP, "etc-ianpf")


def preparer_hote():
    """/run « de l'hôte » : socket privée de systemd et bus système, servis par un faux systemd qui répond à root."""
    os.makedirs(os.path.join(FAUX_RUN, "systemd"))
    os.makedirs(os.path.join(FAUX_RUN, "dbus"))
    os.makedirs(os.path.join(FAUX_RUN, "ianpf-ia"))
    os.makedirs(FAUX_ETC)
    os.chmod(FAUX_ETC, 0o2750)
    for p in ("systemd/private", "dbus/system_bus_socket"):
        s = socket.socket(socket.AF_UNIX)
        s.bind(os.path.join(FAUX_RUN, p))
        os.chmod(os.path.join(FAUX_RUN, p), 0o777)   # comme le vrai bus : la décision est prise par l'uid
        s.listen(16)

        def servir(s=s):
            while True:
                c, _ = s.accept()
                c.sendall(b"OK systemd\n")
                c.close()
        threading.Thread(target=servir, daemon=True).start()


def rejouer(u):
    """Enfant : nouvel espace de montage, protections de l'unité appliquées comme systemd, compte de l'unité, puis
    tentative de joindre le faux systemd (et, pour ianpf-ia, d'écrire dans /etc/ianpf). Code 0 = confiné."""
    cles = PROD[u]
    pid = os.fork()
    if pid:
        _, st = os.waitpid(pid, 0)
        return os.waitstatus_to_exitcode(st)
    try:
        if libc.unshare(CLONE_NEWNS) != 0:
            os._exit(90)
        monter(None, "/", None, MS_REC | MS_PRIVATE)
        run = FAUX_RUN
        if "/run:ro" in " ".join(cles.get("TemporaryFileSystem", [])):
            garde = os.path.join(TMP, "garde-" + u)
            os.makedirs(garde, exist_ok=True)
            binds = [b.lstrip("-") for v in cles.get("BindReadOnlyPaths", []) + cles.get("BindPaths", []) for b in v.split()]
            for b in binds:   # ce qui est remonté depuis le /run de l'hôte (ex. /run/ianpf-ia pour l'IA)
                rel = os.path.relpath(b, "/run")
                if os.path.exists(os.path.join(FAUX_RUN, rel)):
                    os.makedirs(os.path.join(garde, rel), exist_ok=True)
                    monter(os.path.join(FAUX_RUN, rel), os.path.join(garde, rel), None, MS_BIND)
            monter("tmpfs", FAUX_RUN, "tmpfs", 0, "mode=0755")
            for b in binds:
                rel = os.path.relpath(b, "/run")
                if os.path.exists(os.path.join(garde, rel)):
                    os.makedirs(os.path.join(FAUX_RUN, rel), exist_ok=True)
                    monter(os.path.join(garde, rel), os.path.join(FAUX_RUN, rel), None, MS_BIND)
            monter(None, FAUX_RUN, None, MS_REMOUNT | MS_RDONLY)
        vide = os.path.join(TMP, "inaccessible")
        if not os.path.exists(vide):
            open(vide, "w").close()
            os.chmod(vide, 0)
        for v in cles.get("InaccessiblePaths", []):
            for b in v.split():
                b = b.lstrip("-")
                for pref, vers in (("/run/", FAUX_RUN + "/"), ("/var/run/", FAUX_RUN + "/")):
                    if b.startswith(pref) and os.path.exists(vers + b[len(pref):]) \
                            and not os.path.isdir(vers + b[len(pref):]):
                        monter(vide, vers + b[len(pref):], None, MS_BIND)
        if cles.get("User"):
            os.setgroups([])
            os.setgid(NOBODY)
            os.setuid(NOBODY)
        joint = []
        for p in ("systemd/private", "dbus/system_bus_socket"):
            try:
                s = socket.socket(socket.AF_UNIX)
                s.settimeout(2)
                s.connect(os.path.join(FAUX_RUN, p))
                if s.recv(64).startswith(b"OK"):
                    joint.append(p)
            except OSError:
                pass
        if joint:
            os._exit(1)
        if u == "ianpf-ia.service":
            try:
                open(os.path.join(FAUX_ETC, "essai-ecriture"), "w").close()
                os._exit(2)
            except OSError:
                pass
        os._exit(0)
    except BaseException:
        os._exit(91)


preparer_hote()
TEMOIN = {"User": [], "InaccessiblePaths": []}
PROD["témoin (aucune protection)"] = TEMOIN
verifier("témoin : SANS protection, root joint bien le faux systemd (l'essai sait voir l'échec)",
         rejouer("témoin (aucune protection)") == 1)
for u in ("ianpf-portail.service", "ianpf-categories.service", "ianpf-stats.service", "ianpf-ia.service",
          "ianpf-agent.service", "ianpf-postes-surveillant.service"):
    rc = rejouer(u)
    verifier(f"{u} : ne joint NI la socket privée de systemd NI le bus système"
             + (" ; n'écrit pas dans /etc/ianpf" if u == "ianpf-ia.service" else ""), rc == 0,
             {1: "systemd joignable", 2: "/etc/ianpf écrivable", 90: "unshare", 91: "erreur"}.get(rc, rc))

# ------------------------------------------------------------------ systemd-analyze verify
if shutil.which("systemd-analyze"):
    r = subprocess.run(["systemd-analyze", "verify", "--man=no"] + [os.path.join(DIR_PROD, u) for u in UNITES],
                       capture_output=True, text=True, cwd=DIR_PROD)
    lignes = [l for l in (r.stdout + r.stderr).splitlines()
              if l.strip() and not re.search(r"not executable|No such file|Failed to prepare|/opt/ianpf|ianpf-banc", l)
              # unités de l'HÔTE tirées en dépendance (ex. xfs_scrub sur Ubuntu 26.04 : CPUAccounting=) : pas les nôtres
              and not re.match(r"\s*/(usr/)?lib/systemd/|\s*/etc/systemd/", l)]
    verifier("systemd-analyze verify : aucune directive inconnue ni valeur refusée", not lignes, lignes[:5])

shutil.rmtree(TMP, ignore_errors=True)
print(f"\n{OK[0]} OK, {OK[1]} ECHEC")
sys.exit(1 if OK[1] else 0)
