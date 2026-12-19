#!/usr/bin/env python3
# Essai hors ligne de bin/ianpf-videur-conf (passage 6, 09/12/2026 : videur 0.0.38 refusé, « [51:16] mapping value is
# not allowed in this context », clé collée à « listen_port: 60601 » par un « printf >> » sur un fichier sans saut de
# ligne final). Cas : fichier 0.0.38 de l'éditeur (clé au milieu, pas de saut final), fichier collé du passage 6
# (réparation), ancien fichier gardé (confold), idempotence, refus de « -t » (fichier d'avant remis). Si python3-yaml
# est là : chaque résultat relu en yaml ; si crowdsec-firewall-bouncer est là (banc, box) : « -t » réel sur chaque cas.
#   python3 banc/essai-videur-conf.py     -> code 0 si tout passe
# Licence : GPL-3.0-or-later
import os, shutil, stat, subprocess, sys, tempfile

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUTIL = os.path.join(RACINE, "bin", "ianpf-videur-conf")
ok = ko = 0


def v(nom, cond, detail=""):
    global ok, ko
    ok, ko = (ok + 1, ko) if cond else (ok, ko + 1)
    print("OK   " if cond else "ECHEC", nom, "" if cond else str(detail)[:400])


QUEUE = """
# packet filter
pf:
  # an empty string disables the anchor
  anchor_name: ""

prometheus:
  enabled: false
  listen_addr: 127.0.0.1
  listen_port: 60601"""
EDITEUR_0038 = """mode: nftables
update_frequency: 10s
api_url: http://127.0.0.1:8080/
api_key: ${API_KEY}
deny_action: DROP
deny_log: false
supported_decisions_types:
  - ban
#to change log prefix
#deny_log_prefix: "crowdsec: "
iptables_chains:
  - INPUT
#  - FORWARD
nftables:
  ipv4:
    enabled: true
    table: crowdsec
  ipv6:
    enabled: true
    table: crowdsec6

nftables_hooks:
  - input
  - forward
""" + QUEUE   # sans saut de ligne final, comme le paquet
ANCIEN = """mode: iptables
pid_dir: /var/run/
api_url: http://127.0.0.1:8080/
api_key: ${API_KEY}
iptables_chains:
  - INPUT
nftables:
  ipv4:
    enabled: true
    table: crowdsec
""" + QUEUE
COLLE = ANCIEN.replace("mode: iptables", "mode: nftables").replace("listen_port: 60601", "listen_port: 60601supported_decisions_types:\n  - ban\n")

try:
    import yaml
except ImportError:
    yaml = None
VIDEUR = shutil.which("crowdsec-firewall-bouncer")
T = tempfile.mkdtemp()
# VIDEUR -t (10/12) : journal, état et agent du produit dans le dossier temporaire, JAMAIS ceux de la box (l'essai tourne
# en root au banc, comme le produit)
ENV_ESSAI = {"IANPF_VIDEUR_ETAT": os.path.join(T, "videur-etat.json"), "IANPF_AGENT": os.path.join(RACINE, "agent"),
             "IANPF_EVTS": os.path.join(T, "evenements.jsonl"), "IANPF_ETAT": os.path.join(T, "etat.json"),
             "IANPF_VERROU": os.path.join(T, ".verrou"), "IANPF_CONF": os.path.join(T, "ianpf.conf"),
             "IANPF_LANGUES": os.path.join(RACINE, "ui", "langues")}
with open(ENV_ESSAI["IANPF_CONF"], "w") as _h:
    _h.write('LANGUE="fr"\nMODE="banc"\n')


def lancer(contenu, *args, env=None):
    f = os.path.join(T, "b.yaml")
    with open(f, "w", encoding="utf-8") as h:
        h.write(contenu)
    e = dict(os.environ, **ENV_ESSAI, **(env or {}))
    r = subprocess.run([sys.executable, "-I", OUTIL, f, *args], capture_output=True, text=True, env=e, timeout=90)
    with open(f, encoding="utf-8") as h:
        return r.returncode, h.read(), r.stderr


def lire(t):
    if yaml is None:
        return None
    try:
        return yaml.safe_load(t)
    except yaml.YAMLError as e:
        return e


for nom, src in (("fichier 0.0.38 de l'éditeur (sans saut final)", EDITEUR_0038), ("ancien fichier gardé (confold)", ANCIEN),
                 ("fichier collé du passage 6 (réparation)", COLLE)):
    rc, t, err = lancer(src, "--sans-test")
    v(f"{nom} : code 0", rc == 0, err)
    v(f"{nom} : aucune clé collée à une autre ligne", all(not (l.strip() != "supported_decisions_types:" and "supported_decisions_types" in l)
                                                         for l in t.splitlines()), t[-200:])
    v(f"{nom} : « listen_port: 60601 » intact, clé UNE fois, « - ban » seul", "  listen_port: 60601\n" in t
      and t.count("supported_decisions_types:") == 1 and t.endswith("supported_decisions_types:\n  - ban\n")
      and t.count("  - ban") == 1, t[-200:])
    v(f"{nom} : « mode: nftables » une fois", [l for l in t.splitlines() if l.startswith("mode:")] == ["mode: nftables"], t[:80])
    v(f"{nom} : reste du fichier gardé (crochets, chaînes, tables)", all(x in t for x in ("table: crowdsec", "iptables_chains:", "  - INPUT"))
      and (src is not EDITEUR_0038 or "  - forward" in t), t)
    d = lire(t)
    if d is not None:
        v(f"{nom} : yaml lisible, mode nftables, décisions [ban]", isinstance(d, dict) and d.get("mode") == "nftables"
          and d.get("supported_decisions_types") == ["ban"] and d.get("prometheus", {}).get("listen_port") == 60601, d)
    rc2, t2, _ = lancer(t, "--sans-test")
    v(f"{nom} : idempotent (2e passage identique)", rc2 == 0 and t2 == t)
    if VIDEUR and os.geteuid() == 0:
        rc3, _, err3 = lancer(src)
        v(f"{nom} : « crowdsec-firewall-bouncer -t » réel accepte (root, espace de l'hôte : contexte du produit)", rc3 == 0, err3)
if VIDEUR and os.geteuid() != 0:
    # VIDEUR -t (10/12) : « -t » ouvre netlink et exige root ; le produit l'appelle en root (install.sh étape 6,
    # ianpf-apres-paquets via dpkg). Lancé sans droits (passages 8 et 10 : sudo -u serveur-1), il échouait TOUJOURS
    # (« netlink receive: operation not permitted ») : 3 faux refus. Jamais sauté en silence : l'essai le dit.
    v("« -t » réel : essai lancé dans le contexte du produit (root)", False, "lancé sans droits : relancer en root")
if VIDEUR:
    f = os.path.join(T, "brut.yaml")
    with open(f, "w", encoding="utf-8") as h:
        h.write(COLLE)
    r = subprocess.run([VIDEUR, "-c", f, "-t"], capture_output=True, text=True, timeout=60)
    v("contre-épreuve : le videur réel refuse le fichier collé du passage 6 (l'essai l'aurait vu)", r.returncode != 0, r.stderr)
else:
    print("(-t réel sauté : crowdsec-firewall-bouncer absent ; joué au banc par la batterie)")
# refus de « -t » : fichier d'avant remis à l'identique
faux = os.path.join(T, "faux-videur")
with open(faux, "w") as h:
    h.write("#!/bin/sh\necho 'level=fatal msg=refus' >&2\nexit 1\n")
os.chmod(faux, stat.S_IRWXU)
rc, t, err = lancer(ANCIEN, env={"IANPF_VIDEUR_BIN": faux})
v("« -t » refuse : code 1, fichier d'avant remis à l'identique", rc == 1 and t == ANCIEN and "refuse" in err, (rc, err))
# règle produit (10/12) : un refus ne revient JAMAIS à l'ancien réglage en silence
import json as _json
with open(faux, "w") as h:
    h.write('#!/bin/sh\necho \'time="x" level=info msg="backend type: nftables"\' >&2\n'
            'echo \'time="x" level=fatal msg="nftables: failed to flush conn: netlink receive: operation not permitted"\' >&2\nexit 1\n')


def evts():
    try:
        return [_json.loads(l) for l in open(ENV_ESSAI["IANPF_EVTS"], encoding="utf-8") if l.strip()]
    except OSError:
        return []


def etat():
    try:
        return _json.load(open(ENV_ESSAI["IANPF_VIDEUR_ETAT"], encoding="utf-8"))
    except (OSError, ValueError):
        return {}


n0 = len(evts())
rc, t, err = lancer(ANCIEN, "--origine", "maj-paquet", env={"IANPF_VIDEUR_BIN": faux})
ev = [e for e in evts()[n0:] if e.get("cle") == "msg.videur_refuse"]
v("refus : ancien fichier remis, message « Réglage refusé, ancien réglage conservé » sur la sortie d'erreur",
  rc == 1 and t == ANCIEN and "ancien réglage conservé" in err, (rc, err))
v("refus : évènement IMPORTANT au journal (qui/quoi : origine maj-paquet, quand, raison exacte nettoyée)",
  len(ev) == 1 and ev[0]["gravite"] == "important" and ev[0]["auteur"] == "maj-paquet" and ev[0]["t"]
  and ev[0]["params"].get("raison") == "nftables: failed to flush conn: netlink receive: operation not permitted"
  and ev[0]["params"].get("origine") == "maj-paquet" and "{" not in ev[0]["texte"], ev)
e = etat()
v("refus : état lisible par l'interface (videur-etat.json : refus, quand, origine, raison)",
  e.get("refus") is True and e.get("origine") == "maj-paquet" and e.get("quand") and "netlink receive" in e.get("raison", ""), e)
n0 = len(evts())
fauxok = os.path.join(T, "videur-ok")
with open(fauxok, "w") as h:
    h.write("#!/bin/sh\n[ \"$1\" = -c ] && [ -f \"$2\" ] && [ \"$3\" = -t ]\n")
os.chmod(fauxok, stat.S_IRWXU)
rc, t, err = lancer(COLLE, "--origine", "installation", env={"IANPF_VIDEUR_BIN": fauxok})
v("« -t » accepte : code 0, appelé avec « -c <fichier> -t »", rc == 0 and t.endswith("  - ban\n"), err)
v("acceptée : AUCUN message de refus (sortie, journal) et état remis à « refus: false »",
  "refus" not in err.lower() and not [x for x in evts()[n0:] if x.get("cle") == "msg.videur_refuse"]
  and etat().get("refus") is False and etat().get("origine") == "installation", (err, etat()))
if os.geteuid() != 0:   # contexte du produit : sans droits, « -t » n'est pas lancé, et le refus le dit (jamais silencieux)
    pb = os.path.join(T, "pathbin"); os.makedirs(pb, exist_ok=True)
    with open(os.path.join(pb, "crowdsec-firewall-bouncer"), "w") as h:
        h.write("#!/bin/sh\nexit 0\n")
    os.chmod(os.path.join(pb, "crowdsec-firewall-bouncer"), stat.S_IRWXU)
    rc, t, err = lancer(COLLE, env={"PATH": pb + os.pathsep + os.environ.get("PATH", ""), "IANPF_VIDEUR_BIN": ""})
    v("sans droits : « -t » non lancé, refus DIT (exige root), ancien fichier remis", rc == 1 and t == COLLE
      and "exige root" in etat().get("raison", ""), (rc, etat()))
# install.sh : plus aucun « >> » vers le fichier du videur, outil appelé
with open(os.path.join(RACINE, "install.sh"), encoding="utf-8") as h:
    inst = h.read()
v("install.sh : aucun ajout « >> » au fichier du videur", ">> /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml" not in inst)
v("install.sh : configuration posée par ianpf-videur-conf", "/opt/ianpf/bin/ianpf-videur-conf /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml" in inst)
# passage 7 : le bloc FIL-4 écrasait « ianpf.conf », l'unité qui place le videur dans l'espace réseau de la box
import re as _re
ecr = [l for l in inst.splitlines() if _re.search(r">\s*\S*crowdsec-firewall-bouncer\.service\.d/ianpf\.conf\b", l)]
v("install.sh : « crowdsec-firewall-bouncer.service.d/ianpf.conf » jamais écrit à part (seulement par la boucle d'espace réseau)",
  not ecr, ecr)
v("install.sh : boucle d'espace réseau couvre le videur (NetworkNamespacePath via ianpf.conf)",
  _re.search(r"for s in [^;\n]*\bcrowdsec-firewall-bouncer\b[^;\n]*; do\n\s*mkdir -p \$UNITS/\$s\.service\.d\n(?:.*\n){0,2}.*\$NSOPT.*> \$UNITS/\$s\.service\.d/ianpf\.conf", inst) is not None)
v("install.sh : chaîne de transit (FIL-4) dans un fichier à part (ianpf-transit.conf)",
  "crowdsec-firewall-bouncer.service.d/ianpf-transit.conf" in inst)
shutil.rmtree(T, ignore_errors=True)
print(f"== essai-videur-conf : {ok} OK, {ko} échec(s)")
sys.exit(1 if ko else 0)
