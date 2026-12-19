#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE de la liaison à la Console CrowdSec (travail CS, 12/12/2026), avec un FAUX cscli
# (imite « console enroll / status / disable » et « decisions list -o json » ; n'ouvre aucune connexion).
# Lancé par banc/essai-crowdsec-console.sh (piège de nettoyage banc/nettoyage-essai.sh) :
#   python3 -I banc/essai-crowdsec-console.py <dossier temporaire> [--sans-root]
# Couvre : A. bin/ianpf-crowdsec-console (état sans cscli, clé mal formée refusée sans appel, CAPI coupée = refus,
# clé valide = liée, sorties de cscli clé masquée, compteurs de décisions, délier = « console disable --all ») ;
# B. action root « crowdsec_console » (format refusé avant tout appel, consentement CAPI, évènements sans clé, code
# exigé pour lier / délier) ; C. clé absente de la ligne de commande de tout processus sauf cscli lui-même, et
# INVISIBLE pour un autre compte quand /proc est monté comme ProtectProc=invisible le monte (root : hidepid) ;
# D. interface : aucune exécution à l'ouverture de la page, clé jamais mise de côté ni renvoyée, consentement et code.
# Sous root : les parties A, B, D tournent sous un compte sans droits (65534) sur une copie des sources ; seule la
# sonde /proc (montage hidepid dans un espace de montage jetable) reste root. Sans root : C2 non joué -> code 77.
# Code de sortie 0 = tout passe.
# Licence : GPL-3.0-or-later
import asyncio, glob, json, os, re, shutil, stat, subprocess, sys, time

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.dirname(ICI)
TMP = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else __import__("tempfile").mkdtemp(prefix="ianpf-console-")
SANS_ROOT = "--sans-root" in sys.argv
INTERFACE_SEULE = "--interface-seule" in sys.argv   # partie D seule (poste de développement, Windows)
ROOT = hasattr(os, "geteuid") and os.geteuid() == 0
CLE = "k7qf2m9xhw4rpz8ct3nbab1cd"        # clé d'essai (forme d'une vraie clé : 25 caractères alphanumériques)
CLE_REFUS = "refus0123456789abcdefghij"   # le faux cscli la refuse en la RÉPÉTANT dans son message d'erreur
OK = [0, 0]


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK   " if cond else "ECHEC"), nom, ("— " + str(detail)[:300]) if detail != "" and not cond else "", flush=True)


FAUX_CSCLI = r'''#!/bin/bash
J=${FAUX_JOURNAL:?}
case "$1 $2" in
  "console enroll") echo "enroll ${#3}" >> "$J"; [ -n "${FAUX_PID:-}" ] && echo $$ > "$FAUX_PID"
                    sleep "${FAUX_DUREE:-0}"
                    case "$3" in refus*) echo "level=error msg=\"enroll key $3 is invalid\"" >&2; exit 1;; esac
                    echo "enrolled"; exit 0;;
  "console status") echo "status $*" >> "$J"; echo '{"custom":true,"manual":false,"tainted":true,"context":false,"console_management":false}';;
  "console disable") echo "disable $3" >> "$J";;
  "decisions list") echo "decisions $*" >> "$J"; cat "$FAUX_DECISIONS";;
  *) echo "autre $*" >> "$J"; exit 1;;
esac
'''
FAUX_CAPI_OUI = r'''#!/bin/bash
echo "capi $*" >> "$FAUX_JOURNAL"
[ "$1" = oui ] || exit 2
printf 'oui\n' > "$IANPF_CAPI_CHOIX"; printf 'url: x\nlogin: essai\npassword: y\n' > "$IANPF_CROWDSEC_DIR/online_api_credentials.yaml"
'''
DECISIONS = [{"decisions": [{"origin": "crowdsec", "value": "203.0.113.5"}, {"origin": "cscli", "value": "203.0.113.6"}]},
             {"decisions": [{"origin": "CAPI", "value": f"198.51.100.{i}"} for i in range(3)]},
             {"decisions": [{"origin": "lists", "scenario": "lists:essai", "value": f"192.0.2.{i}"} for i in range(2)]}]


def ecrire(p, t, mode=0o644):
    with open(p, "w", encoding="utf-8", newline="\n") as f:
        f.write(t)
    os.chmod(p, mode)


def copier_sources(dest):
    ign = shutil.ignore_patterns("*.bak*", "__pycache__")
    for d in ("agent", "ui"):
        shutil.copytree(os.path.join(RACINE, d), os.path.join(dest, d), ignore=ign)
    os.makedirs(os.path.join(dest, "bin")); os.makedirs(os.path.join(dest, "banc"))
    for f in ("bin/ianpf-crowdsec-console", "bin/ianpf-crowdsec-capi", "banc/essai-crowdsec-console.py", "install.sh"):
        shutil.copy(os.path.join(RACINE, f), os.path.join(dest, f))
    for r, ds, fs in os.walk(dest):
        for x in ds + fs:
            p = os.path.join(r, x)
            os.chmod(p, os.stat(p).st_mode | stat.S_IROTH | (stat.S_IXOTH if os.path.isdir(p) else 0))
    os.chmod(dest, 0o755)


# ====================================================================== préparation commune
S = os.path.join(TMP, "s")
for d in ("etc", "cs", "fb"):
    os.makedirs(os.path.join(S, d), exist_ok=True)
FB = os.path.join(S, "fb")
ecrire(os.path.join(FB, "faux-cscli"), FAUX_CSCLI, 0o755)
ecrire(os.path.join(FB, "faux-capi"), FAUX_CAPI_OUI, 0o755)
ecrire(os.path.join(S, "decisions.json"), json.dumps(DECISIONS))
ecrire(os.path.join(S, "etc", "ianpf.conf"), 'MODE=banc\n')
ecrire(os.path.join(S, "cs", "config.yaml"), "api:\n  server:\n    online_client:\n      credentials_path: x\n")
JOURNAL = os.path.join(S, "journal")
BIN = os.path.join(RACINE, "bin", "ianpf-crowdsec-console")
ENV = dict(os.environ, IANPF_CSCLI=os.path.join(FB, "faux-cscli"), IANPF_CONSOLE_ETAT=os.path.join(S, "etc", "crowdsec-console"),
           IANPF_CAPI_BIN=os.path.join(RACINE, "bin", "ianpf-crowdsec-capi"), IANPF_CONF=os.path.join(S, "etc", "ianpf.conf"),
           IANPF_SANS_RELANCE="1", IANPF_CROWDSEC_DIR=os.path.join(S, "cs"), IANPF_CAPI_CHOIX=os.path.join(S, "etc", "crowdsec-capi"),
           FAUX_JOURNAL=JOURNAL, FAUX_DECISIONS=os.path.join(S, "decisions.json"), PATH=FB + ":" + os.environ.get("PATH", ""))
os.environ.update({k: v for k, v in ENV.items() if k.startswith(("IANPF_", "FAUX_"))})


def journal():
    try:
        return open(JOURNAL, encoding="utf-8").read().splitlines()
    except OSError:
        return []


def vider():
    open(JOURNAL, "w").close()


def capi(choix):
    if choix == "oui":
        ecrire(os.path.join(S, "etc", "crowdsec-capi"), "oui\n")
        ecrire(os.path.join(S, "cs", "online_api_credentials.yaml"), "url: x\nlogin: essai\npassword: y\n")
    else:
        ecrire(os.path.join(S, "etc", "crowdsec-capi"), "non\n")
        for f in ("online_api_credentials.yaml",):
            if os.path.exists(os.path.join(S, "cs", f)):
                os.remove(os.path.join(S, "cs", f))


def console(op, entree="", env=None, prefixe=()):
    r = subprocess.run(list(prefixe) + [sys.executable, "-I", BIN, op], input=entree, capture_output=True, text=True,
                       timeout=60, env=env or ENV)
    try:
        d = json.loads(r.stdout) if r.stdout.strip() else {}
    except ValueError:
        d = {}
    return r.returncode, d, r.stderr


def sonde_proc(hidepid, uid_cible, uid_vue):
    """Lance « lier » (faux cscli qui dure 3 s) sous uid_cible, puis lit /proc/*/cmdline sous uid_vue (montage hidepid
    dans un espace de montage jetable si demandé, comme ProtectProc=invisible). Renvoie (lignes avec la clé, nb lu)."""
    pidf = os.path.join(S, "cscli.pid")
    if os.path.exists(pidf):
        os.remove(pidf)
    capi("oui")
    env = dict(ENV, FAUX_DUREE="3", FAUX_PID=pidf)
    pref = ["setpriv", f"--reuid={uid_cible}", f"--regid={uid_cible}", "--clear-groups"]
    p = subprocess.Popen(pref + [sys.executable, "-I", BIN, "lier"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, env=env, text=True)
    p.stdin.write(CLE + "\n"); p.stdin.close()
    for _ in range(100):
        if os.path.exists(pidf) and open(pidf).read().strip():
            break
        time.sleep(0.05)
    lire = f"setpriv --reuid={uid_vue} --regid={uid_vue} --clear-groups sh -c 'for f in /proc/[0-9]*/cmdline; do tr \"\\0\" \" \" < $f 2>/dev/null; echo; done'"
    cmd = ["unshare", "-m", "sh", "-c", "mount -t proc -o hidepid=invisible proc /proc && " + lire] if hidepid else ["sh", "-c", lire]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    p.wait(timeout=30)
    lignes = [l for l in r.stdout.splitlines() if l.strip()]
    return [l for l in lignes if CLE in l], len(lignes), r.returncode


# ====================================================================== root : copie, parties sans droits, sonde /proc
if ROOT and not SANS_ROOT and not INTERFACE_SEULE:
    SRC = os.path.join(TMP, "src")
    copier_sources(SRC)
    BIN = os.path.join(SRC, "bin", "ianpf-crowdsec-console")          # lisibles par le compte sans droits
    ENV["IANPF_CAPI_BIN"] = os.path.join(SRC, "bin", "ianpf-crowdsec-capi")
    T2 = os.path.join(TMP, "sans-root")
    os.makedirs(T2); os.chown(T2, 65534, 65534)
    for r_, ds, fs in os.walk(S):
        for x in ds + fs + [""]:
            os.chown(os.path.join(r_, x), 65534, 65534)
    r = subprocess.run(["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "env", "HOME=/tmp",
                        sys.executable, "-I", os.path.join(SRC, "banc", "essai-crowdsec-console.py"), T2, "--sans-root"],
                       capture_output=True, text=True, timeout=600)
    print(r.stdout, end="")
    if r.stderr.strip():
        print(r.stderr[-1500:], file=sys.stderr)
    m = re.search(r"== essai-crowdsec-console : (\d+) OK, (\d+) échec", r.stdout)
    if m:
        OK[0] += int(m.group(1)); OK[1] += int(m.group(2))
    else:
        verifier("parties A, B, C1, D sous un compte sans droits", False, f"rc={r.returncode}")
    # C2 : la clé est dans la ligne de commande de cscli (1 à 2 s) : un AUTRE compte la voit si /proc est monté sans
    # hidepid (constat, risque résiduel documenté) ; avec hidepid=invisible (ProtectProc=invisible d'ianpf-ui) : jamais
    vues, n, rc = sonde_proc(False, 65534, 65533)
    verifier("C2a sonde sans hidepid : la clé n'apparaît QUE dans la ligne de cscli (constat du risque résiduel)",
             n > 3 and vues and all("faux-cscli console enroll" in l for l in vues), vues or f"lignes={n} rc={rc}")
    vues, n, rc = sonde_proc(True, 65534, 65533)
    verifier("C2b /proc comme ProtectProc=invisible (hidepid) : clé INVISIBLE pour un autre compte", rc == 0 and n >= 1 and not vues,
             vues or f"lignes={n} rc={rc}")
    print(f"== essai-crowdsec-console : {OK[0]} OK, {OK[1]} échec(s)")
    if OK[1] == 0 and "SAUTÉ" in r.stdout:
        print("SAUTÉ (partie non jouée, voir ci-dessus) : essai INCOMPLET, jamais vert")
        sys.exit(77)
    sys.exit(0 if OK[1] == 0 else 1)

if not INTERFACE_SEULE:
    # ====================================================================== A. bin/ianpf-crowdsec-console (faux cscli)
    capi("non"); vider()
    rc, d, err = console("etat")
    verifier("A1 état : lu sans aucune commande cscli (fichiers seulement)", rc == 0 and d.get("lie") is False and d.get("capi") == "non"
             and journal() == [], (rc, d, journal()))
    for mauvaise in ("abc", "abcd-efgh-ijkl-mnop", "a" * 65, "clé0123456789", ""):
        rc, d, err = console("lier", mauvaise + "\n")
        verifier(f"A2 clé mal formée « {mauvaise[:12]} » : refusée (code 2) sans appeler cscli", rc == 2 and journal() == [], (rc, journal()))
    rc, d, err = console("lier", CLE + "\n")
    verifier("A3 CAPI coupée : refus (code 4), consentement exigé, aucun enrôlement", rc == 4 and journal() == [], (rc, journal()))
    capi("oui")
    rc, d, err = console("lier", CLE + "\n")
    verifier("A4 CAPI active + clé valide : liée (cscli console enroll reçoit la clé)", rc == 0 and d.get("lie") is True
             and journal() == [f"enroll {len(CLE)}"], (rc, d, err, journal()))
    etat_f = open(ENV["IANPF_CONSOLE_ETAT"], encoding="ascii").read()
    verifier("A4b fichier d'état : « lie <horodatage> », sans la clé", etat_f.startswith("lie ") and CLE not in etat_f, etat_f)
    rc, d, err = console("etat")
    verifier("A4c état après liaison : liée", d.get("lie") is True and d.get("capi") == "oui", d)
    vider()
    rc, d, err = console("lier", CLE_REFUS + "\n")
    verifier("A5 cscli refuse en répétant la clé : échec (code 3), message recopié clé MASQUÉE",
             rc == 3 and CLE_REFUS not in err and "***" in err, (rc, err))
    vider()
    rc, d, err = console("verifier")
    verifier("A6 vérifier : décisions comptées (locales 2, listes CAPI/lists 5, total 7)",
             rc == 0 and d.get("decisions") == {"locales": 2, "listes": 5, "total": 7}, (rc, d, err))
    verifier("A6b vérifier : options de la Console lues, commandes exactes (status -o json ; decisions list -a -l 0 -o json)",
             d.get("options", {}).get("custom") is True and "status console status -o json" in journal()
             and "decisions decisions list -a -l 0 -o json" in journal(), journal())
    vider()
    rc, d, err = console("delier")
    verifier("A7 délier : « cscli console disable --all », état « non liée »", rc == 0 and journal() == ["disable --all"]
             and not os.path.exists(ENV["IANPF_CONSOLE_ETAT"]) and d.get("lie") is False, (rc, journal(), err))

    # ====================================================================== B. action root « crowdsec_console »
    os.environ.update(IANPF_VAR=os.path.join(S, "var"), IANPF_ETC=os.path.join(S, "etc"), IANPF_JOURNAUX=os.path.join(S, "log"),
                      IANPF_EVTS=os.path.join(S, "evenements.jsonl"))
    os.makedirs(os.path.join(S, "var"), exist_ok=True)
    sys.path.insert(0, os.path.join(RACINE, "agent"))
    import ianpf_commun as C
    import ianpf_action as A
    EVTS, APPELS = [], []
    C.evenement = lambda *a, **k: EVTS.append(repr((a, k)))
    A.C.evenement = C.evenement
    A.CONSOLE_CMD = [sys.executable, "-I", BIN]
    A.CAPI_BIN = os.path.join(FB, "faux-capi")
    _console = A._console
    A._console = lambda op, *a, **k: (APPELS.append(op), _console(op, *a, **k))[1]


    def action(p, garde=False):
        try:
            return (A.ACTIONS["crowdsec_console"] if garde else A.a_crowdsec_console)(p)
        except A.Refus as e:
            return {"refus": e.code}


    capi("non"); vider(); APPELS.clear()
    verifier("B1 clé mal formée : refus « cle » AVANT tout appel", action({"op": "lier", "cle": "ab-cd"}) == {"refus": "cle"} and APPELS == [])
    verifier("B2 CAPI coupée, case non cochée : refus « capi », aucun enrôlement",
             action({"op": "lier", "cle": CLE}) == {"refus": "capi"} and journal() == [], journal())
    vider(); EVTS.clear()
    r = action({"op": "lier", "cle": CLE, "capi_accord": True})
    verifier("B3 case cochée : CAPI activée (ianpf-crowdsec-capi oui) PUIS enrôlement, évènements tracés",
             r == {"lie": True} and journal() == ["capi oui", f"enroll {len(CLE)}"]
             and any("msg.crowdsec_capi_active" in e for e in EVTS) and any("msg.crowdsec_console_liee" in e for e in EVTS), (r, journal(), EVTS))
    r = action({"op": "verifier"})
    verifier("B4 vérifier : compteurs remontés", r.get("decisions", {}).get("total") == 7, r)
    r = action({"op": "delier"})
    verifier("B5 délier : évènement « déliée »", r == {"lie": False} and any("msg.crowdsec_console_deliee" in e for e in EVTS), r)
    action({"op": "lier", "cle": CLE_REFUS})
    verifier("B6 échec de cscli : évènement d'échec, AUCUN évènement ne contient la clé",
             any("msg.crowdsec_console_echec" in e for e in EVTS) and not any(CLE in e or CLE_REFUS in e for e in EVTS), EVTS)
    verifier("B7 code exigé : lier et délier refusés sans élévation ; état lisible sans code",
             action({"op": "lier", "cle": CLE}, garde=True) == {"refus": "elevation_requise"}
             and action({"op": "delier"}, garde=True) == {"refus": "elevation_requise"}
             and "refus" not in action({"op": "etat"}, garde=True))
    journal_service = open(A.__file__, encoding="utf-8").read()
    verifier("B8 journal du service d'actions : nom de l'action et résultat seulement (jamais les paramètres)",
             'journal(f"action {nom} uid={uid} : {\'ok\' if rep.get(\'ok\') else rep.get(\'erreur\')}")' in journal_service)

    # ====================================================================== C1. ps (même compte) : clé seulement chez cscli
    if shutil.which("setpriv") and os.path.isdir("/proc/self"):
        capi("oui")
        pidf = os.path.join(S, "cscli.pid")
        if os.path.exists(pidf):
            os.remove(pidf)
        p = subprocess.Popen([sys.executable, "-I", BIN, "lier"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             env=dict(ENV, FAUX_DUREE="2", FAUX_PID=pidf), text=True)
        p.stdin.write(CLE + "\n"); p.stdin.close()
        for _ in range(100):
            if os.path.exists(pidf) and open(pidf).read().strip():
                break
            time.sleep(0.05)
        avec = []
        for f in glob.glob("/proc/[0-9]*/cmdline"):
            try:
                l = open(f, "rb").read().replace(b"\0", b" ").decode("utf-8", "replace")
            except OSError:
                continue
            if CLE in l:
                avec.append(l.strip())
        p.wait(timeout=30)
        verifier("C1 ps : la clé n'est dans la ligne de commande d'AUCUN processus sauf cscli (ni le script, ni le service)",
                 avec and all("faux-cscli console enroll" in l for l in avec), avec)
    else:
        verifier("C1 ps : setpriv et /proc présents (Linux)", False, "non Linux")
    inst = open(os.path.join(RACINE, "install.sh"), encoding="utf-8").read()
    m = re.search(r"\[Service\]\nUser=ianpf-ui\n(.*?)\nEOF", inst, re.S)
    verifier("C3 service de l'interface (ianpf-ui) : ProtectProc=invisible (ne voit aucun processus root)",
             m is not None and "ProtectProc=invisible" in m.group(1))

# ====================================================================== D. interface (pilote ASGI, sans réseau)
os.environ.update(IANPF_LANGUES=os.path.join(RACINE, "ui", "langues"), IANPF_ACTION_SOCK=os.path.join(S, "aucun.sock"),
                  IANPF_INVENTAIRE=os.path.join(S, "inventaire.json"))
sys.path.insert(0, os.path.join(RACINE, "ui"))
try:
    import fastapi, jinja2   # noqa: F401  (présents sur la box et au banc ; absents de WSL)
except ImportError:
    print(f"== essai-crowdsec-console : {OK[0]} OK, {OK[1]} échec(s)")
    print("SAUTÉ (fastapi ou jinja2 absent) partie D : interface non jouée")
    sys.exit(1 if OK[1] else 77)
import ianpf_action_client as K
UI_APPELS, ETAT_UI = [], {"lie": False, "capi": "non"}


def faux_service(nom, p=None, delai=30):
    p = dict(p or {})
    UI_APPELS.append((nom, p))
    if nom == "elever":
        return {"ok": p.get("code") == "123456", **({} if p.get("code") == "123456" else {"erreur": "code"})}
    if nom == "crowdsec_console":
        op = p.get("op")
        base = {"ok": True, "lie": ETAT_UI["lie"], "capi": ETAT_UI["capi"], "identifiants": ETAT_UI["capi"] == "oui", "cscli": True}
        if op == "etat":
            return base
        if op == "verifier":
            return {**base, "options": {"custom": True}, "options_lues": True, "decisions": {"locales": 2, "listes": 5, "total": 7}}
        if op == "lier":
            if p.get("capi_accord"):
                ETAT_UI["capi"] = "oui"
            ETAT_UI["lie"] = True
            return {"ok": True, "lie": True}
        if op == "delier":
            ETAT_UI["lie"] = False
            return {"ok": True, "lie": False}
    return {"ok": False, "erreur": "inconnue"}


K.appeler = faux_service
import ianpf_ui as U
U.admin_existe = lambda: True
U.actif = lambda nom: True
JETON = "essai-console-" + "x" * 20
U.SESSIONS[JETON] = {"exp": time.time() + 3600, "vu": time.time(), "csrf": "csrf-essai-console"}


def http(methode, chemin, champs=None, session=True, lang="fr"):
    corps = "&".join(f"{k}={v}" for k, v in (champs or {}).items()).encode()
    q = chemin.split("?", 1)
    cookies = f"ianpf_l={lang}" + (f"; ianpf_s={JETON}; ianpf_m=avance" if session else "")
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": methode, "scheme": "https",
             "path": q[0], "raw_path": q[0].encode(), "query_string": (q[1] if len(q) > 1 else "").encode(), "root_path": "",
             "headers": [(b"host", b"127.0.0.1:8443"), (b"cookie", cookies.encode()), (b"origin", b"https://127.0.0.1:8443"),
                         (b"content-type", b"application/x-www-form-urlencoded"), (b"content-length", str(len(corps)).encode())],
             "client": ("127.0.0.1", 50000), "server": ("127.0.0.1", 8443)}
    msgs, lu = [], [False]

    async def recevoir():
        if not lu[0]:
            lu[0] = True
            return {"type": "http.request", "body": corps, "more_body": False}
        await asyncio.sleep(30)
        return {"type": "http.disconnect"}

    async def envoyer(m):
        msgs.append(m)

    asyncio.run(U.app(scope, recevoir, envoyer))
    debut = next(m for m in msgs if m["type"] == "http.response.start")
    entetes = {k.decode().lower(): v.decode() for k, v in debut.get("headers", [])}
    return debut["status"], entetes, b"".join(m.get("body", b"") for m in msgs if m["type"] == "http.response.body").decode("utf-8", "replace")


def appels(nom=None, op=None):
    return [p for n, p in UI_APPELS if (nom is None or n == nom) and (op is None or p.get("op") == op)]


UI_APPELS.clear(); vider()
st, h, page = http("GET", "/systeme/securite")
verifier("D1 ouverture de la page : 200, état local seul (crowdsec_console etat), AUCUNE vérification ni enrôlement",
         st == 200 and appels("crowdsec_console") == [{"op": "etat"}] and not appels("elever") and journal() == [],
         (st, UI_APPELS, page[:300]))
verifier("D1b lien vers app.crowdsec.net : nouvel onglet, rel=noopener",
         re.search(r'<a href="https://app\.crowdsec\.net" target="_blank" rel="noopener[^"]*">', page) is not None)
verifier("D1c CAPI coupée : explication, case de consentement NON cochée, champs clé + code",
         'name="capi_accord" value="oui">' in page and 'name="cle_console"' in page and 'name="code_elevation"' in page
         and "CrowdSec SAS (France)" in page)
st, h, _ = http("GET", "/systeme/securite", session=False)
verifier("D2 sans session : renvoyé à la connexion", st == 303 and h.get("location", "").endswith("/connexion"), (st, h))
UI_APPELS.clear()
st, h, _ = http("POST", "/systeme/securite/lier", {"cle_console": CLE, "code_elevation": "123456", "capi_accord": "oui"})
verifier("D3 sans jeton anti-CSRF : rien n'est appelé", st == 303 and not appels("elever") and not appels("crowdsec_console", "lier"), UI_APPELS)
C_ = {"csrf": "csrf-essai-console"}
UI_APPELS.clear()
st, h, _ = http("POST", "/systeme/securite/lier", {**C_, "cle_console": "abc-def", "code_elevation": "123456", "capi_accord": "oui"})
verifier("D4 clé mal formée : refus « cle », aucun appel", "e=cle" in h.get("location", "") and not appels("elever")
         and not appels("crowdsec_console", "lier"), (h, UI_APPELS))
UI_APPELS.clear()
st, h, _ = http("POST", "/systeme/securite/lier", {**C_, "cle_console": CLE, "code_elevation": "123456"})
verifier("D5 CAPI coupée, case non cochée : refus « consentement », aucun code demandé, aucun enrôlement",
         "e=consentement" in h.get("location", "") and not appels("elever") and not appels("crowdsec_console", "lier"), (h, UI_APPELS))
UI_APPELS.clear()
st, h, _ = http("POST", "/systeme/securite/lier", {**C_, "cle_console": CLE, "code_elevation": "000000", "capi_accord": "oui"})
verifier("D6 mauvais code : refus « code », aucun enrôlement, clé NON mise de côté dans la session",
         "e=code" in h.get("location", "") and not appels("crowdsec_console", "lier") and CLE not in repr(U.SESSIONS[JETON]),
         (h, UI_APPELS, U.SESSIONS[JETON]))
UI_APPELS.clear()
st, h, _ = http("POST", "/systeme/securite/lier", {**C_, "cle_console": CLE, "code_elevation": "123456", "capi_accord": "oui"})
li = appels("crowdsec_console", "lier")
verifier("D7 case cochée + bon code : élévation PUIS enrôlement (capi_accord transmis), retour « liée »",
         appels("elever") and len(li) == 1 and li[0].get("cle") == CLE and li[0].get("capi_accord") is True
         and "ok=lie" in h.get("location", ""), (h, UI_APPELS))
verifier("D7b clé absente de l'adresse de retour et de la session", CLE not in h.get("location", "") and CLE not in repr(U.SESSIONS[JETON]))
st, h, page = http("GET", "/systeme/securite?ok=lie")
verifier("D7c page après liaison : « Liée », clé jamais réaffichée, bouton Délier", st == 200 and CLE not in page
         and "/systeme/securite/delier" in page, page[:200])
UI_APPELS.clear()
st, h, page = http("POST", "/systeme/securite/verifier", C_)
verifier("D8 « Vérifier l'état » (clic) : compteurs affichés (2 / 5 / 7)", st == 200 and appels("crowdsec_console", "verifier")
         and re.search(r"<b>7</b>", page) is not None, (st, UI_APPELS))
UI_APPELS.clear()
st, h, _ = http("POST", "/systeme/securite/delier", {**C_, "code_elevation": ""})
verifier("D9 délier sans code : refus, rien appelé", "e=code" in h.get("location", "") and not appels("crowdsec_console", "delier"), h)
st, h, _ = http("POST", "/systeme/securite/delier", {**C_, "code_elevation": "123456"})
verifier("D9b délier avec le code : « cscli console disable --all » demandé au service root",
         appels("crowdsec_console", "delier") and "ok=delie" in h.get("location", ""), (h, UI_APPELS))
for lang in ("fr", "en"):
    st, h, page = http("GET", "/transparence", lang=lang)
    verifier(f"D10 Transparence ({lang}) : entrée « Console CrowdSec » et lien vers Système > Sécurité",
             st == 200 and "/systeme/securite#console-crowdsec" in page and "CrowdSec SAS" in page and not re.search(r"\bbox in Settings", page))
verifier("D11 aucun fichier de l'essai ne contient la clé en clair (état, journaux, évènements)",
         not [f for f in glob.glob(os.path.join(S, "**"), recursive=True) if os.path.isfile(f) and CLE.encode() in open(f, "rb").read()])

print(f"== essai-crowdsec-console : {OK[0]} OK, {OK[1]} échec(s)")
if not SANS_ROOT and not ROOT and not INTERFACE_SEULE:
    print("SAUTÉ (root requis) C2 : sonde /proc avec hidepid (montage dans un espace jetable)")
    sys.exit(1 if OK[1] else 77)
sys.exit(0 if OK[1] == 0 else 1)
