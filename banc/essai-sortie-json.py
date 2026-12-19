#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE (sans root, sans réseau) : règle produit SORTIE JSON (10/12/2026).
# Un programme qui RÉPOND en JSON ne met RIEN d'autre sur ce canal : ni journal, ni print de débogage, ni sortie
# d'une sous-commande héritée. Cause : passage 12, preuve-vpn S2 — ianpf_vpn.journal() écrivait « vpn : application :
# ports:… » sur la sortie standard avant la réponse de « --cli » ; jq ne lisait plus rien, la liaison n'était jamais
# finalisée. Même risque partout où journal() = print() sur stdout (ianpf_action, ianpf_adresses, ianpf_courrier,
# ianpf_systeme, ianpf-reseau).
#   A. CHAQUE action de la liste fermée d'ianpf-action, appelée par servir_client() (le vrai chemin de la socket),
#      dans un processus à part : la réponse est UN objet JSON (avec « ok ») et la sortie standard du processus reste
#      VIDE (journal sur la sortie d'erreur). Outils simulés (nft, ip, cscli, systemctl, curl, sendmail…) qui ÉCHOUENT
#      et écrivent du bruit sur LEUR sortie standard : une sortie héritée se voit tout de suite.
#   B. « --cli » et modes JSON des agents (vpn, ia, stats, regles, portail, assistance, qos, courrier, signatures…) :
#      sortie standard = UN JSON valide, rien d'autre (lecture STRICTE, comme jq).
# Lecture stricte partout : aucune ligne parasite n'est « tolérée ».
#   python3 banc/essai-sortie-json.py        (Linux ou WSL ; en root, relancé sous « nobody » sur une copie)
# Licence : GPL-3.0-or-later
import json, os, shutil, subprocess, sys, tempfile

RACINE = os.environ.get("IANPF_ESSAI_RACINE") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

if sys.argv[1:] == ["--root"]:
    # ÉTAPE ROOT (10/12/2026, jouée par la batterie : série essai-sortie-json-root) : les 2 modes JSON qui exigent root,
    # sur la version INSTALLÉE. Lecture seule : « assistance etat » lit l'état ; « courrier resume » est joué sur un
    # dossier d'état VIDE et temporaire (jamais le vrai : il écrirait un résumé et pourrait l'envoyer par courriel).
    # Sortie standard = UN JSON valide, rien d'autre (lecture stricte).
    if os.geteuid() != 0:
        print("ECHEC étape root : à lancer en root (batterie)"); sys.exit(1)
    AGI = os.environ.get("IANPF_AGENT_INSTALLE", "/opt/ianpf/agent")
    vide = tempfile.mkdtemp(prefix="ianpf-sortie-json-courrier.")
    nok = nko = 0
    for lib, argv, env in (("assistance etat (root)", [AGI + "/ianpf_assistance.py", "etat"], {}),
                           ("courrier resume (root, dossier vide)", [AGI + "/ianpf_courrier.py", "resume"],
                            {"IANPF_COURRIER_DIR": vide})):
        try:
            r = subprocess.run([sys.executable, "-I", "-B", *argv], env=dict(os.environ, **env), capture_output=True,
                               text=True, timeout=120, cwd=vide)
            sortie, erreur = r.stdout, r.stderr
            json.loads(sortie)
            bon = sortie.strip() != "" and r.returncode == 0
        except (ValueError, subprocess.TimeoutExpired, OSError) as e:
            bon, sortie, erreur = False, locals().get("sortie", ""), repr(e)
        if bon:
            nok += 1; print(f"OK    R {lib} : sortie standard = un JSON seul")
        else:
            nko += 1; print(f"ECHEC R {lib} : sortie standard = un JSON seul — {sortie[:300]!r} {erreur[-300:]!r}")
    shutil.rmtree(vide, ignore_errors=True)
    print(f"Bilan : {nok} réussis, {nko} échoués.")
    sys.exit(1 if nko else 0)

if os.geteuid() == 0:
    # jamais en root : les actions écriraient dans /etc/ianpf ou piloteraient de vrais services
    c = tempfile.mkdtemp(prefix="ianpf-sortie-json-src.")
    for d in ("agent", "bin", "ui", "etc", "regles", "banc"):
        shutil.copytree(os.path.join(RACINE, d), os.path.join(c, d), ignore=shutil.ignore_patterns("*.bak*", "__pycache__"))
    for r, ds, fs in os.walk(c):
        os.chown(r, 65534, 65534); os.chmod(r, 0o755)
        for f in fs:
            os.chown(os.path.join(r, f), 65534, 65534)
    if not shutil.which("setpriv"):
        print("ECHEC lancer sans droits (setpriv absent)"); sys.exit(1)
    # P32F (porte p32f) : AUCUN fichier ne doit apparaître (ni changer de main) sous les dossiers du produit pendant que
    # chaque point d'entrée tourne sous « nobody » (avant : auth-verrou.json créé en 65534:65534 dans /var/lib/ianpf)
    def releve():
        vu = {}
        for d in ("/etc/ianpf", "/var/lib/ianpf", "/run/ianpf"):
            for r_, ds, fs in os.walk(d):
                for n in ds + fs:
                    q = os.path.join(r_, n)
                    try:
                        st = os.lstat(q)
                    except OSError:
                        continue
                    vu[q] = (st.st_uid, st.st_gid)
        return vu
    avant = releve()
    r = subprocess.run(["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "env", "HOME=/tmp",
                        f"IANPF_ESSAI_RACINE={c}", sys.executable, "-I", "-B", os.path.join(c, "banc", "essai-sortie-json.py")])
    shutil.rmtree(c, ignore_errors=True)
    apres = releve()
    nobody = sorted(q for q, (u, g) in apres.items() if 65534 in (u, g) and avant.get(q) != (u, g))
    if nobody:
        print("ECHEC P32F écritures du produit sous « nobody » dans /etc/ianpf, /var/lib/ianpf ou /run/ianpf : "
              + ", ".join(nobody[:20]))
    else:
        print("OK    P32F aucun fichier écrit au nom de « nobody » sous /etc/ianpf, /var/lib/ianpf, /run/ianpf "
              "(chaque point d'entrée joué)")
    sys.exit(r.returncode or (1 if nobody else 0))

ok = ko = 0


def verifier(nom, cond, detail=""):
    global ok, ko
    if cond:
        ok += 1; print("OK    " + nom)
    else:
        ko += 1; print("ECHEC " + nom + (" — " + str(detail)[:400] if detail else ""))


T = tempfile.mkdtemp(prefix="ianpf-sortie-json.")
FB = os.path.join(T, "faux-bin")
os.makedirs(FB)
# outils simulés : du bruit sur LEUR sortie standard et d'erreur, puis échec (code 1)
for outil in ("nft", "ip", "bridge", "tc", "ss", "conntrack", "cscli", "systemctl", "journalctl", "curl", "wget",
              "sendmail", "wg", "swanctl", "ipsec", "unbound-control", "unbound-checkconf", "ping", "arping", "snmpget",
              "snmpwalk", "snmpset", "logger", "sudo", "pro", "apt-get", "dpkg", "suricata", "suricatasc",
              "rspamc", "postqueue", "postconf", "postmap", "ollama", "qrencode", "nmap", "smbclient", "mount", "umount",
              "crowdsec-firewall-bouncer", "openssl", "chronyc", "timedatectl", "hostnamectl", "lsblk", "smartctl",
              "sysctl", "ethtool", "lspci", "nvidia-smi", "dig", "host", "nslookup", "ssh", "ssh-keygen", "certbot"):
    p = os.path.join(FB, outil)
    with open(p, "w") as f:
        f.write("#!/bin/sh\necho 'BRUIT-STDOUT %s' \necho 'bruit stderr %s' >&2\nexit 1\n" % (outil, outil))
    os.chmod(p, 0o755)
for d in ("etc", "var", "run", "log", "vpn", "vpnvar"):
    os.makedirs(os.path.join(T, d), exist_ok=True)
CONF = os.path.join(T, "etc", "ianpf.conf")
with open(CONF, "w") as f:
    f.write('MODE="banc"\nBOX_IP="10.99.0.1"\nBOX_RESEAU="10.99.0.0/24"\nPASSERELLE="10.99.0.254"\nPONT="br0"\n'
            'LANGUE="fr"\nDNS_INTERNES=""\nLISTE_BLANCHE=""\nSTATS_ANONYMES=non\nSTATS_URL=\nALERTE_NTFY="https://ntfy.example/t"\n'
            'ALERTE_COURRIEL="admin@example.org"\n')
ENV = dict(os.environ, PATH=FB + ":/usr/bin:/bin", HOME=T, LANG="C.UTF-8", PYTHONDONTWRITEBYTECODE="1",
           IANPF_CONF=CONF, IANPF_EVTS=os.path.join(T, "var", "evenements.jsonl"),
           IANPF_VPN_DIR=os.path.join(T, "vpn"), IANPF_VPN_VAR=os.path.join(T, "vpnvar"),
           IANPF_VPN_CONTRAT=os.path.join(T, "var", "contrat.json"), IANPF_RESEAU=os.path.join(T, "etc", "reseau.json"),
           IANPF_SERVICES=os.path.join(T, "aucun"), IANPF_OBJETS=os.path.join(T, "aucun"), IANPF_VPN_SANS_IPSEC="1",
           IANPF_PARE_FEU=os.path.join(FB, "nft"), IANPF_UNBOUND=os.path.join(T, "aucun"),
           IANPF_LANGUES=os.path.join(RACINE, "ui", "langues"), IANPF_VPN_ESSAI_SANS_ROOT="1",
           IANPF_PROC=os.path.join(T, "proc"), IANPF_STATS_ESSAI="1",
           # porte du 17/12 (garde hors dossier) : ia.json et la clé des clés d'API dans le dossier de l'essai, jamais
           # dans /etc/ianpf (avant : créés sous « nobody » dans le /etc/ianpf de la porte)
           IANPF_IA_JSON=os.path.join(T, "etc", "ia.json"),
           IANPF_IA_CLE_FICHIER=os.path.join(T, "etc", "secrets", "ia-cle"))

# réseau coupé dans les processus d'essai : toute connexion (TCP, UDP, UNIX) refusée ; seule la paire de sockets de
# l'essai sert (socketpair : aucune connexion)
COUPE = r'''
import socket as _s
def _refus(*a, **k):
    raise OSError(101, "réseau coupé (essai-sortie-json)")
_s.socket.connect = _refus
_s.socket.connect_ex = lambda *a, **k: 101
_s.getaddrinfo = _refus
_s.create_connection = _refus
'''

TRAVAILLEUR = COUPE + r'''
import json, os, socket, sys
sys.path.insert(0, sys.argv[1])
sortie_reponse = sys.argv[4]
import ianpf_action as A
A.appelant_refuse = lambda uid, pid: ""          # appelant admis (le contrôle d'appelant a ses propres essais)
A.eleve = lambda p: True                          # code d'élévation « juste » : on va jusqu'au fond de l'action
A.eleve_frais = lambda p: True
a, b = socket.socketpair()
a.sendall(json.dumps({"action": sys.argv[2], "p": json.loads(sys.argv[3])}).encode())
a.shutdown(socket.SHUT_WR)
A.servir_client(b)
b.close()
a.settimeout(5)
rep = b""
while True:
    x = a.recv(65536)
    if not x:
        break
    rep += x
open(sortie_reponse, "wb").write(rep)
'''
TRAV = os.path.join(T, "travailleur.py")
open(TRAV, "w").write(TRAVAILLEUR)

# entrées VALIDES (forme attendue par l'action) ; {} pour les actions sans paramètre
P = {
    "adresses": {"op": "lire"}, "assistance": {"op": "etat"}, "autodefense": {"op": "etat"},
    "bannissements": {}, "compteur_menaces": {}, "conf": {"cle": "LANGUE", "valeur": "fr"},
    "connexion": {"utilisateur": "admin", "mdp": "x" * 12}, "courriels_refuses": {}, "courrier": {"op": "etat"},
    "courrier_tiers": {"choix": "etat"}, "crowdsec_capi": {"choix": "etat"}, "debannir": {"ip": "192.0.2.7"},
    "debannir_annuler_exception": {"ip": "192.0.2.7"}, "droits": {}, "elever": {"code": "123456"},
    "empreintes": {}, "etat_reinitialiser": {"ip": "10.99.0.50"}, "evenement": {"n": 5}, "exemple_stats": {},
    "ia_conf": {"fournisseur": "aucune"}, "ia_decision": {"id": "x", "accepte": False}, "ia_lire": {},
    "ia_locale": {"op": "etat"}, "ia_tester": {}, "isoler": {"ip": "10.99.0.50", "duree": 60},
    "liberer": {"ip": "10.99.0.50"}, "lire": {"quoi": "etat"}, "maj": {"op": "etat"},
    "mise_en_service": {"code": "123456", "utilisateur": "admin", "mdp": "x" * 12, "reglages": {}},
    "ntfy_jeton": {"jeton": ""}, "objets": {"op": "lire"}, "pays": {"op": "etat"}, "ping": {},
    "portail": {"op": "etat"}, "portail_etat": {}, "postes": {"op": "lire"}, "qos": {"op": "etat"},
    "regles": {"op": "lire"}, "renommer": {"ip": "10.99.0.50", "nom": "poste-essai"}, "reseau": {"op": "lire"},
    "sauvegardes": {"op": "etat"}, "stats_anonymes": {"choix": "etat"}, "switch_couper_accord": {"oui": False},
    "switchs": {"op": "lire"}, "systeme": {"op": "lire"}, "systeme_lire": {}, "unite": {"op": "restart", "unite": "ianpf-agent"},
    "verifier_code": {"code": "123456"}, "verifier_mdp": {"mdp": "x" * 12}, "vpn_appareil": {"op": "lire"},
    "vpn_appliquer": {}, "vpn_etat": {}, "vpn_groupe": {"op": "creer", "id": "essai_json", "nom": "Essai"},
    "vpn_ipsec": {"op": "lire"}, "vpn_journal": {}, "vpn_objet": {"op": "enregistrer", "id": "essai_json", "nom": "Essai", "adresses": ["10.99.0.20"]},
    "vpn_reglages": {}, "vpn_site": {"op": "offre", "id": "site9", "nom": "Site essai", "point": "10.99.0.1"},
    "vpn_utilisateur": {"op": "creer", "id": "essai.json", "nom": "Essai"}, "web": {"op": "etat"},
}

# ------------------------------------------------------------------ A. actions de la liste fermée
liste = subprocess.run([sys.executable, "-I", "-B", "-c", COUPE + "import sys; sys.path.insert(0, sys.argv[1]); import ianpf_action as A; "
                        "print(json.dumps(sorted(A.ACTIONS)))".replace("json.dumps", "__import__('json').dumps"),
                        os.path.join(RACINE, "agent")], env=ENV, capture_output=True, text=True, timeout=60)
try:
    ACTIONS = json.loads(liste.stdout)
except ValueError:
    ACTIONS = []
verifier("A0 liste fermée d'ianpf-action lue (sortie standard = un JSON, import sans bruit)", len(ACTIONS) >= 50,
         (liste.stdout[-300:], liste.stderr[-300:]))
bons, fautes = 0, []
for nom in ACTIONS:
    rep_f = os.path.join(T, "rep-" + nom)
    try:
        r = subprocess.run([sys.executable, "-I", "-B", TRAV, os.path.join(RACINE, "agent"), nom, json.dumps(P.get(nom, {})), rep_f],
                           env=ENV, capture_output=True, text=True, timeout=90, cwd=T)
        sortie, erreur = r.stdout, r.stderr
    except subprocess.TimeoutExpired as e:
        fautes.append(f"{nom} : délai dépassé"); continue
    try:
        rep = json.loads(open(rep_f, encoding="utf-8").read())
        rep_ok = isinstance(rep, dict) and isinstance(rep.get("ok"), bool)
    except (OSError, ValueError):
        rep, rep_ok = None, False
    if sortie == "" and rep_ok:
        bons += 1
    else:
        fautes.append(f"{nom} : sortie standard {sortie[:160]!r} ; réponse {'JSON' if rep_ok else 'ILLISIBLE'} ; {erreur[-160:]!r}")
verifier(f"A1 actions de la liste fermée : réponse = UN objet JSON et sortie standard VIDE ({bons}/{len(ACTIONS)})",
         ACTIONS and bons == len(ACTIONS), " | ".join(fautes[:6]))

# ------------------------------------------------------------------ B. « --cli » et modes JSON des agents
AG = os.path.join(RACINE, "agent")
CAS = [
    ("vpn --cli vpn_etat", [AG + "/ianpf_vpn.py", "--cli", "vpn_etat", "{}"]),
    ("vpn --cli vpn_groupe creer", [AG + "/ianpf_vpn.py", "--cli", "vpn_groupe", json.dumps({"op": "creer", "id": "g_json", "nom": "G"})]),
    ("vpn --cli vpn_site offre (application en échec : ports, nft)",
     [AG + "/ianpf_vpn.py", "--cli", "vpn_site", json.dumps({"op": "offre", "id": "site8", "nom": "S", "point": "10.99.0.1"})]),
    ("vpn --cli refus (paramètre)", [AG + "/ianpf_vpn.py", "--cli", "vpn_groupe", json.dumps({"op": "inconnue"})]),
    ("ia --etat", [AG + "/ianpf_ia.py", "--etat"]),
    ("stats apercu", [AG + "/ianpf_stats.py", "apercu"]),
    ("regles compteurs", [AG + "/ianpf_regles.py", "compteurs"]),
    ("resilience --garde", [AG + "/ianpf_resilience.py", "--garde"]),
    ("portail rapport", [AG + "/ianpf_portail.py", "rapport"]),
    # (assistance etat, courrier resume : root seulement -> étape « --root », jouée par la batterie en root
    #  (série essai-sortie-json-root) sur la version installée)
    ("qos etat", [AG + "/ianpf_qos.py", "etat"]),
    ("categories stats", [AG + "/ianpf_categories.py", "stats"]),
    ("postes action", [AG + "/ianpf_postes.py", "action", json.dumps({"op": "lire"})]),
]
for lib, argv in CAS:
    try:
        r = subprocess.run([sys.executable, "-I", "-B", "-c", COUPE + "import runpy, sys; sys.argv = sys.argv[1:]; "
                            "runpy.run_path(sys.argv[0], run_name='__main__')", *argv],
                           env=ENV, capture_output=True, text=True, timeout=90, cwd=T)
        sortie, erreur = r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        verifier(f"B {lib} : sortie standard = un JSON seul", False, "délai dépassé"); continue
    try:
        json.loads(sortie)
        bon = sortie.strip() != ""
    except ValueError:
        bon = False
    verifier(f"B {lib} : sortie standard = un JSON seul", bon, (sortie[:200], erreur[-200:]))

# ------------------------------------------------------------------ C. règle écrite dans le code
import re
fautifs = []
for base in ("agent", "bin"):
    for f in sorted(os.listdir(os.path.join(RACINE, base))):
        p = os.path.join(RACINE, base, f)
        if ".bak" in f or not os.path.isfile(p):
            continue
        t = open(p, encoding="utf-8", errors="replace").read()
        if not (f.endswith(".py") or t.startswith("#!/usr/bin/env python3")):
            continue
        for m in re.finditer(r"\ndef (journal|log)\(([^)]*)\):\n((?:    .*\n|\s*\n)+)", t):
            corps = m.group(3)
            if "print(" in corps and "sys.stderr" not in corps:
                fautifs.append(f"{base}/{f}:{m.group(1)}")
verifier("C journal()/log() des agents : jamais sur la sortie standard", not fautifs, fautifs)

shutil.rmtree(T, ignore_errors=True)
print(f"Bilan : {ok} réussis, {ko} échoués.")
sys.exit(1 if ko else 0)
