#!/usr/bin/env python3
# IA-N Pare-feu — essai hors box de bin/ianpf-ssh-local (D12-bis) : cscli et nft simulés, rien d'installé.
#   python3 banc/essai-ssh-local.py
# Vérifie : poste interne -> ssh_bloque4/6 avec le temps restant, évènement une seule fois ; adresse d'Internet,
# décision expirée, zone d'administration -> jamais bloquées ; décision visant l'administration supprimée ; liste
# blanche CrowdSec de l'administration écrite (et retirée quand la zone est vide).
import json
import os
import subprocess
import sys
import tempfile

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ok = ko = 0


def verifier(nom, cond, detail=""):
    global ok, ko
    if cond:
        ok += 1
        print("OK    ", nom)
    else:
        ko += 1
        print("ECHEC ", nom, detail)


t = tempfile.mkdtemp()
fbin = os.path.join(t, "bin")
os.makedirs(fbin)
os.makedirs(os.path.join(t, "parsers"))
journal = os.path.join(t, "appels.log")
decisions = os.path.join(t, "decisions.json")


def outil(nom, corps):
    p = os.path.join(fbin, nom)
    with open(p, "w") as f:
        f.write("#!/bin/sh\n" + corps)
    os.chmod(p, 0o755)


outil("nft", 'echo "nft $*" >> "%s"\n' % journal)
outil("systemctl", 'echo "systemctl $*" >> "%s"\n' % journal)
outil("cscli", '''echo "cscli $*" >> "%s"
case "$*" in
  "decisions list --type ssh-local -o json") python3 -c "import json,sys;d=json.load(open('%s'));print(json.dumps(d.get('ssh-local')))";;
  "decisions list --type ban -o json") python3 -c "import json,sys;d=json.load(open('%s'));print(json.dumps(d.get('ban')))";;
esac
''' % (journal, decisions, decisions))


def alerte(*decs):
    return [{"id": 1, "decisions": [{"id": i, "scope": "Ip", "type": ty, "value": v, "duration": du} for i, ty, v, du in decs]}]


conf = os.path.join(t, "ianpf.conf")
with open(conf, "w") as f:
    f.write("NETNS=\nPOSTES_ADMIN=192.168.1.10 fd00::10\nADMIN_DEPUIS=pc 10.20.0.0/24\n")
with open(decisions, "w") as f:
    json.dump({"ssh-local": alerte((11, "ssh-local", "192.168.1.50", "14m30.5s"),
                                   (12, "ssh-local", "fd00::50", "5m0s"),
                                   (13, "ssh-local", "192.168.1.10", "15m"),     # poste d'administration
                                   (14, "ssh-local", "203.0.113.7", "15m"),      # Internet : jamais ici
                                   (15, "ssh-local", "10.1.1.1", "-2s")),        # expirée
               "ban": alerte((21, "ban", "10.20.0.7", "3h"), (22, "ban", "198.51.100.9", "4h"))}, f)
env = dict(os.environ, PATH=fbin + ":" + os.environ["PATH"], IANPF_CONF=conf, IANPF_CSCLI=os.path.join(fbin, "cscli"),
           IANPF_SSH_LOCAL_ETAT=os.path.join(t, "etat.json"),
           IANPF_SSH_LOCAL_LB=os.path.join(t, "parsers", "ianpf-admin.yaml"))
script = os.path.join(RACINE, "bin", "ianpf-ssh-local")


def lancer(*a):
    open(journal, "w").close()
    p = subprocess.run([sys.executable, "-I", script, *a], env=env, capture_output=True, text=True, timeout=60)
    return p, open(journal).read()


# P31-ORPHELINS : le verrou suit l'état (IANPF_SSH_LOCAL_ETAT) : essai complet sans root.
p, j = lancer()
verifier("passage sans erreur", p.returncode == 0, p.stderr[-400:])
verifier("poste interne IPv4 : ssh_bloque4 avec le temps restant (870 s)",
         "nft add element inet ianpf ssh_bloque4 { 192.168.1.50 timeout 870s }" in j, j)
verifier("poste interne IPv6 : ssh_bloque6 (300 s)", "nft add element inet ianpf ssh_bloque6 { fd00::50 timeout 300s }" in j, j)
verifier("poste d'administration : jamais bloqué", "192.168.1.10 timeout" not in j, j)
verifier("adresse d'Internet : rien ici (bannissement complet par CrowdSec)", "203.0.113.7" not in j.replace("cscli", ""), j)
verifier("décision expirée : ignorée", "10.1.1.1" not in j, j)
verifier("décisions visant l'administration supprimées (ssh-local et ban)",
         "cscli decisions delete --id 13" in j and "cscli decisions delete --id 21" in j and "--id 22" not in j, j)
lb = open(env["IANPF_SSH_LOCAL_LB"]).read() if os.path.exists(env["IANPF_SSH_LOCAL_LB"]) else ""
verifier("liste blanche CrowdSec de l'administration écrite (adresses + réseau, pas la zone « pc »)",
         '"192.168.1.10/32"' in lb and '"10.20.0.0/24"' in lb and '"fd00::10/128"' in lb and "pc" not in lb.split("cidr:")[1], lb)
verifier("CrowdSec rechargé car la liste blanche a changé, mis en file sans l'attendre (--no-block, passage 11b)",
         "systemctl --no-block try-reload-or-restart crowdsec" in j, j)
etat = json.load(open(env["IANPF_SSH_LOCAL_ETAT"]))
verifier("état : décisions bloquées notées (évènement une seule fois)", set(etat) == {"11", "12"}, etat)
p, j = lancer()
verifier("2e passage : liste blanche inchangée -> pas de rechargement", "systemctl" not in j, j)
verifier("2e passage : blocage reposé (ensembles vidés par un rechargement du pare-feu rattrapés)",
         "ssh_bloque4 { 192.168.1.50 timeout" in j, j)
p, _ = lancer("--ajouter", "192.168.1.10")
verifier("--ajouter refuse un poste d'administration", p.returncode != 0 and "administration" in p.stderr, p.stderr)
p, _ = lancer("--ajouter", "8.8.8.8")
verifier("--ajouter refuse une adresse d'Internet", p.returncode != 0, p.stderr)
p, j = lancer("--ajouter", "172.16.5.5", "60")
verifier("--ajouter pose un poste interne", p.returncode == 0 and "ssh_bloque4 { 172.16.5.5 timeout 60s }" in j, j)
p, j = lancer("--bloquer", "192.168.1.10")
verifier("ianpf-ssh-bloquer : administration refusée (code 3), rien posé", p.returncode == 3 and "nft" not in j, (p.returncode, j))
p, j = lancer("--bloquer", "10.5.5.5")
verifier("ianpf-ssh-bloquer : poste interne -> ssh_bloque4 15 min", p.returncode == 0 and "ssh_bloque4 { 10.5.5.5 timeout 900s }" in j, j)
p, j = lancer("--bloquer", "fe80::5")
verifier("ianpf-ssh-bloquer : lien local IPv6 -> ssh_bloque6", p.returncode == 0 and "ssh_bloque6 { fe80::5 timeout 900s }" in j, j)
p, j = lancer("--bloquer", "198.51.100.67")
verifier("ianpf-ssh-bloquer : adresse d'Internet -> bannie EN ENTIER (cscli decisions add), pas ssh_bloque",
         p.returncode == 0 and "cscli decisions add --ip 198.51.100.67 --duration 4h --type ban" in j and "nft" not in j, j)
with open(conf, "w") as f:
    f.write("NETNS=\nPOSTES_ADMIN=\nADMIN_DEPUIS=pc\n")
p, j = lancer()
verifier("zone d'administration vide : liste blanche retirée", not os.path.exists(env["IANPF_SSH_LOCAL_LB"]), j)

# passage 11b (10/12/2026) : CrowdSec lent (relancé par l'installation) -> le passage durait plus de 90 s
# (TimeoutStartSec) et était tué en boucle. Budget de 6 s ici : le passage finit proprement bien avant, et ne retire
# jamais un blocage sans le reposer.
with open(conf, "w") as f:
    f.write("NETNS=\nPOSTES_ADMIN=192.168.1.10\nADMIN_DEPUIS=\n")
outil("cscli", 'echo "cscli $*" >> "%s"\nsleep 4\ncase "$*" in "decisions list --type ssh-local -o json") '
      'python3 -c "import json;d=json.load(open(\'%s\'));print(json.dumps(d.get(\'ssh-local\')))";; esac\n'
      % (journal, decisions))
import time as _t
env["IANPF_SSH_LOCAL_BUDGET"] = "6"
t0 = _t.monotonic()
p, j = lancer()
duree = _t.monotonic() - t0
verifier("CrowdSec lent : passage borné par son budget (6 s), fini proprement (code 0), bien avant 90 s",
         p.returncode == 0 and duree < 12, (p.returncode, round(duree, 1), p.stderr[-300:]))
lignes = j.splitlines()
verifier("CrowdSec lent : aucun blocage retiré sans être reposé",
         sum(l.startswith("nft delete") for l in lignes) == sum(l.startswith("nft add") for l in lignes), j)
del env["IANPF_SSH_LOCAL_BUDGET"]

print(f"\n{ok} réussi(s), {ko} échec(s)")
sys.exit(1 if ko else 0)
