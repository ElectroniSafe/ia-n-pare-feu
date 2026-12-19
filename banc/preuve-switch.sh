#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — preuves de l'option « coupure du port du switch » (agent/ianpf_switch.py) sur le banc :
#  - un « switch » simulé : pont Linux br-sw dans l'espace de noms rp-sw, administré par un vrai
#    snmpd (net-snmp) en SNMPv3 (et SNMPv2c), vue en écriture limitée à IF-MIB::ifAdminStatus ;
#    la BRIDGE-MIB (table des adresses apprises, port -> ifIndex) est fournie par un petit
#    programme « pass_persist » qui lit la table du pont Linux : net-snmp ne la fournit pas
#    pour un pont Linux. C'est donc une SIMULATION de switch, documentée comme telle ;
#  - le « port du PC » sw-p1 : une paire veth dont l'autre bout porte l'adresse matérielle du PC
#    du banc (10.99.0.10) ; le port montant sw-up porte 4 autres adresses ;
#  - la box joint le switch par une liaison d'administration dédiée 172.31.254.0/30.
# Essais : (a) recherche du port par adresse matérielle (v3 et v2c), (b) isolement -> port DOWN,
# (c) libération -> port UP, (d) refus sur un port montant, (e) switch injoignable -> isolement
# côté box posé quand même en moins de 2 s ; plus le refus d'un fichier de secret mal protégé.
# Audit complet SYS-4/5/6 (09/12/2026) : (f) v2c refusé sans SWITCH_SNMP_FAIBLE=oui ; (g) serveur déclaré isolé :
# port jamais coupé ; (h) autre adresse matérielle derrière l'adresse du switch (usurpation ARP) : aucun envoi ;
# (i) adresse du PC vue sur un autre port dans l'heure : aucune coupure, alerte.
# Rien ne touche la configuration de la box : réglages d'essai dans /run/ianpf-banc-snmp.
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : ces essais ne tournent que sur le banc (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
[ -n "${NETNS:-}" ] && ip netns list | grep -q "^$NETNS\b" || { echo "Banc non monté (ianpf-banc.sh up)."; exit 1; }
ip netns list | grep -q "^rp-pc\b" || { echo "Banc incomplet (rp-pc absent)."; exit 1; }
OUT=${1:-/var/lib/ianpf/preuve-switch.md}
SW=/opt/ianpf/agent/ianpf_switch.py
R=/run/ianpf-banc-snmp
IPPC=10.99.0.10
MGBOX=172.31.254.1; MGSW=172.31.254.2
OK=0; KO=0
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"
echo "|---|---|---|---|---|" >> "$OUT"
r() { if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $4 | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }

# --- net-snmp : installé seulement ici, en mode banc (le paquet de production est « snmp » seul)
if ! command -v snmpd >/dev/null || ! command -v snmpset >/dev/null; then
  echo "Installation de snmpd + snmp (banc seulement)…"
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends snmpd snmp >/dev/null || { echo "apt-get a échoué"; exit 1; }
  systemctl disable --now snmpd >/dev/null 2>&1 || true   # aucun snmpd permanent sur le serveur du banc
fi

nettoyer() {
  [ -f "$R/ianpf.conf" ] && liberer_pc >/dev/null 2>&1
  sleep 1
  [ -s "$R/snmpd.pid" ] && kill "$(cat "$R/snmpd.pid")" 2>/dev/null
  for n in rp-sw rp-swpc rp-swup; do ip netns del "$n" 2>/dev/null; done
  ip -n "$NETNS" link del rp-swmg 2>/dev/null
  garder_journaux "$R"; rm -rf "$R"
  return 0
}
trap nettoyer EXIT

# --- outils
port_haut() { ip -n rp-sw -o link show "$1" 2>/dev/null | grep -o '<[^>]*>' | grep -Eq '[<,]UP[,>]'; }
etat_port() { ip -n rp-sw -o link show "$1" 2>/dev/null | grep -Eo '<[^>]*>|state [A-Z]+' | tr '\n' ' '; }
attendre_port() {   # PORT haut|bas SECONDES
  for _i in $(seq 1 $(( $3 * 2 ))); do
    if [ "$2" = haut ]; then port_haut "$1" && return 0; else port_haut "$1" || return 0; fi
    sleep 0.5
  done; return 1; }
# evt CLE T0 -> nombre d'événements de cette clé, pour le PC du banc, depuis T0
evt() { python3 - "$1" "$2" "$IPPC" <<'EOF'
import json, sys
n = 0
try:
    for l in open("/var/lib/ianpf/evenements.jsonl", encoding="utf-8", errors="replace"):
        try:
            e = json.loads(l)
        except ValueError:
            continue
        if e.get("cle") == sys.argv[1] and e.get("ts", 0) >= float(sys.argv[2]) and e.get("machine") == sys.argv[3]:
            n += 1
except OSError:
    pass
print(n)
EOF
}
attendre_evt() { for _i in $(seq 1 $(( $3 * 2 ))); do [ "$(evt "$1" "$2")" -ge 1 ] && return 0; sleep 0.5; done; return 1; }
# isoler_pc -> « retour posé durée mac refus » ; même fonction que le bouton « Isoler »
isoler_pc() { python3 -I -B - "$IPPC" <<'EOF'
import sys, time
sys.path.insert(0, "/opt/ianpf/agent")
import ianpf_commun as C
ip = sys.argv[1]
t0 = time.time()
r = C.isoler(ip, "msg.isolee_main", "isolement-manuel", auteur="administrateur")
dt = time.time() - t0
pose = C.nft("get", "element", "bridge", "ianpf", "quarantaine", "{", ip, "}").returncode == 0
v = C.charger_etat()["isolees"].get(ip, {})
print(int(bool(r)), int(pose), f"{dt:.2f}", v.get("mac") or "-", (v.get("mac_refusee") or "-").replace(" ", "_"))
EOF
}
liberer_pc() { python3 -I -B - "$IPPC" <<'EOF'
import sys
sys.path.insert(0, "/opt/ianpf/agent")
import ianpf_commun as C
print(C.liberer(sys.argv[1], auteur="administrateur"))
EOF
}
# chercher MAC -> « etat port ifindex » (1er switch)
chercher() { python3 -I -B "$SW" --chercher "$1" 2>/dev/null | python3 -c '
import json, sys
try:
    r = json.load(sys.stdin)[0]
except Exception:
    r = {}
print(r.get("etat", "erreur"), r.get("port", "-"), r.get("ifindex", "-"))'; }

# --- réglages d'essai (jamais ceux de la box)
nettoyer; trap nettoyer EXIT
mkdir -p "$R/persist"; chmod 700 "$R"
alea() { head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c "$1"; }
AUTHPW=$(alea 20); PRIVPW=$(alea 20); COMMU=$(alea 16)
umask 077
printf '%s\n' "$AUTHPW" > "$R/sw.auth"; printf '%s\n' "$PRIVPW" > "$R/sw.priv"; printf '%s\n' "$COMMU" > "$R/sw.commu"
cp /etc/ianpf/ianpf.conf "$R/ianpf.conf"
printf '\nSWITCH_COUPURE=oui\nSWITCH_MAX_MAC_PORT=3\nSWITCH_SNMP=\n' >> "$R/ianpf.conf"
echo "$MGSW v3 utilisateur=ianpfbanc auth=SHA mdp_auth=$R/sw.auth priv=AES mdp_priv=$R/sw.priv" > "$R/switchs.conf"
chmod 600 "$R"/sw.* "$R/switchs.conf"
export IANPF_CONF="$R/ianpf.conf" IANPF_SWITCHS="$R/switchs.conf" IANPF_SWITCH_ETAT="$R/switch-ports.json"

# --- le « switch » : pont br-sw, port PC sw-p1, port montant sw-up, liaison d'administration
for n in rp-sw rp-swpc rp-swup; do ip netns add "$n"; ip -n "$n" link set lo up; done
ip -n rp-sw link add br-sw type bridge; ip -n rp-sw link set br-sw up
ip link add sw-p1 netns rp-sw type veth peer name eth0 netns rp-swpc
ip link add sw-up netns rp-sw type veth peer name eth0 netns rp-swup
for p in sw-p1 sw-up; do ip -n rp-sw link set "$p" master br-sw; ip -n rp-sw link set "$p" up; done
ip link add rp-swmg netns "$NETNS" type veth peer name mg0 netns rp-sw
ip -n "$NETNS" addr add $MGBOX/30 dev rp-swmg; ip -n "$NETNS" link set rp-swmg up
ip -n rp-sw addr add $MGSW/30 dev mg0; ip -n rp-sw link set mg0 up
MACPC=$(ip -n rp-pc -o link show eth0 | grep -o 'link/ether [0-9a-f:]*' | cut -d' ' -f2)
ip -n rp-swpc link set eth0 address "$MACPC"; ip -n rp-swpc addr add 169.254.10.10/16 dev eth0; ip -n rp-swpc link set eth0 up
ip -n rp-swup link set eth0 up
for i in 1 2 3 4; do bridge -n rp-sw fdb add "02:5a:00:00:00:0$i" dev sw-up master static; done
sleep 1
ip netns exec rp-swpc ping -c1 -W1 169.254.10.1 >/dev/null 2>&1   # le switch apprend l'adresse du PC sur sw-p1
PNUM=$(( $(ip netns exec rp-sw cat /sys/class/net/sw-p1/brport/port_no) ))
IFX=$(ip netns exec rp-sw cat /sys/class/net/sw-p1/ifindex)

# --- BRIDGE-MIB simulée (pass_persist) : dot1dBasePortIfIndex, dot1dTpFdbPort, dot1dTpFdbStatus
cat > "$R/bridge-mib.py" <<'EOF'
import os, re, subprocess, sys
BR, BASE = "br-sw", (1, 3, 6, 1, 2, 1, 17)
def donnees():
    d, num = {}, {}
    try:
        ports = os.listdir(f"/sys/class/net/{BR}/brif")
    except OSError:
        ports = []
    for p in ports:
        try:
            n = int(open(f"/sys/class/net/{BR}/brif/{p}/port_no").read().strip(), 16)
            i = int(open(f"/sys/class/net/{p}/ifindex").read().strip())
        except (OSError, ValueError):
            continue
        num[p] = n
        d[BASE + (1, 4, 1, 1, n)] = ("integer", n)
        d[BASE + (1, 4, 1, 2, n)] = ("integer", i)
    outil = "/usr/sbin/bridge" if os.path.exists("/usr/sbin/bridge") else "/sbin/bridge"
    sortie = subprocess.run([outil, "fdb", "show", "br", BR], capture_output=True, text=True).stdout
    for l in sortie.splitlines():
        m = re.match(r"^([0-9a-f]{2}(?::[0-9a-f]{2}){5}) dev (\S+)", l)
        if not m or "permanent" in l or m.group(2) not in num:
            continue
        mac = tuple(int(x, 16) for x in m.group(1).split(":"))
        d[BASE + (4, 3, 1, 2) + mac] = ("integer", num[m.group(2)])
        d[BASE + (4, 3, 1, 3) + mac] = ("integer", 5 if "static" in l else 3)
    return d
def oid(s):
    return tuple(int(x) for x in s.strip().strip(".").split(".") if x.isdigit())
while True:
    l = sys.stdin.readline()
    if not l:
        break
    l = l.strip()
    if l == "PING":
        print("PONG", flush=True)
    elif l in ("get", "getnext"):
        o, d = oid(sys.stdin.readline()), donnees()
        k = (o if o in d else None) if l == "get" else next((x for x in sorted(d) if x > o), None)
        if k is None:
            print("NONE", flush=True)
        else:
            print("." + ".".join(map(str, k))); print(d[k][0]); print(d[k][1], flush=True)
    elif l == "set":
        sys.stdin.readline(); sys.stdin.readline(); print("not-writable", flush=True)
EOF
cat > "$R/snmpd.conf" <<EOF
agentAddress udp:$MGSW:161
view lecture included .1.3.6.1.2.1.1
view lecture included .1.3.6.1.2.1.2
view lecture included .1.3.6.1.2.1.17
view lecture included .1.3.6.1.2.1.31
view ecriture included .1.3.6.1.2.1.2.2.1.7
createUser ianpfbanc SHA "$AUTHPW" AES "$PRIVPW"
group gv3 usm ianpfbanc
access gv3 "" usm priv exact lecture ecriture none
com2sec c2 $MGBOX/32 $COMMU
group gv2 v2c c2
access gv2 "" v2c noauth exact lecture ecriture none
pass_persist .1.3.6.1.2.1.17 /usr/bin/python3 $R/bridge-mib.py
EOF
lancer_snmpd() {
  AAX=""; command -v aa-exec >/dev/null && AAX="aa-exec -p unconfined --"
  for essai in avec sans; do
    rm -f "$R/snmpd.pid"
    ip netns exec rp-sw env SNMP_PERSISTENT_DIR="$R/persist" $AAX snmpd -C -c "$R/snmpd.conf" -Lf "$R/snmpd.log" -p "$R/snmpd.pid" 2>>"$R/snmpd.log"
    sleep 2
    [ -s "$R/snmpd.pid" ] && kill -0 "$(cat "$R/snmpd.pid")" 2>/dev/null && return 0
    AAX=""
  done; return 1; }
lancer_snmpd; r S0 "snmpd du switch simulé démarré" "en marche" "$([ -s "$R/snmpd.pid" ] && echo "PID $(cat "$R/snmpd.pid")" || echo "absent : $(tail -2 "$R/snmpd.log" | tr '\n' ' ')")" $([ -s "$R/snmpd.pid" ]; echo $?)

v=$(python3 -I -B "$SW" --verifier 2>&1 | tail -1)
r S1 "Accès SNMPv3 (authPriv) depuis la box" "joignable" "$v" $(grep -q ' joignable' <<<"$v"; echo $?)

# --- (a) recherche du port par adresse matérielle
set -- $(chercher "$MACPC") - - -
r S2 "(a) port du PC par son adresse matérielle, SNMPv3 (BRIDGE-MIB simulée)" "ok, port $PNUM, ifIndex $IFX" "$1, port $2, ifIndex $3" \
  $([ "$1" = ok ] && [ "$2" = "$PNUM" ] && [ "$3" = "$IFX" ]; echo $?)
v2c() { IANPF_SWITCHS=/nonexistent python3 -I -B - "$R/ianpf.conf" "$MGSW:$R/sw.commu" "$MACPC" "$SW" "$1" <<'EOF'
import json, subprocess, sys, os
conf, sw, mac, prog, faible = sys.argv[1:6]
txt = open(conf, encoding="utf-8").read() + f"\nSWITCH_SNMP={sw}\nSWITCH_SNMP_FAIBLE={faible}\n"
open(conf + ".v2c", "w", encoding="utf-8").write(txt); os.chmod(conf + ".v2c", 0o600)
env = dict(os.environ, IANPF_CONF=conf + ".v2c")
out = subprocess.run([sys.executable, "-I", "-B", prog, "--chercher", mac], capture_output=True, text=True, env=env).stdout
try:
    r = json.loads(out)[0]
except Exception:
    r = {}
print(r.get("etat", "erreur"), r.get("port", "-"), r.get("ifindex", "-"))
EOF
}
set -- $(v2c non) - - -
r S3f "(f) SNMPv2c sans SWITCH_SNMP_FAIBLE=oui (audit SYS-4)" "refusé : aucun switch utilisé" "$1" $([ "$1" = erreur ]; echo $?)
set -- $(v2c oui) - - -
r S3 "(a) même recherche en SNMPv2c, mode faible déclaré (communauté dans un fichier 600)" "ok, port $PNUM, ifIndex $IFX" "$1, port $2, ifIndex $3" \
  $([ "$1" = ok ] && [ "$2" = "$PNUM" ] && [ "$3" = "$IFX" ]; echo $?)

# --- (b) isolement -> port coupé
liberer_pc >/dev/null 2>&1; sleep 2
port_haut sw-p1; rc=$?; r S4 "Avant : port du PC sur le switch" "UP" "$(etat_port sw-p1)" $rc
T0=$(date +%s.%N)
set -- $(isoler_pc 2>/dev/null | tail -1) - - - - -
r S5 "Isolement du PC $IPPC (même fonction que le bouton)" "posé, adresse matérielle confirmée" "retour $1, posé $2, ${3} s, mac $4, refus $5" \
  $([ "$2" = 1 ] && [ "$4" = "$MACPC" ]; echo $?)
attendre_port sw-p1 bas 45; rc=$?   # deux relevés espacés de 10 s (audit SYS-5)
r S6 "(b) port du PC après l'isolement" "DOWN (ifAdminStatus = down)" "$(etat_port sw-p1)" $rc
attendre_evt switch.port_coupe "$T0" 5
r S7 "(b) coupure journalisée" "événement switch.port_coupe" "$(evt switch.port_coupe "$T0") événement(s)" $([ "$(evt switch.port_coupe "$T0")" -ge 1 ]; echo $?)

# --- (c) libération -> port rouvert
T0=$(date +%s.%N)
liberer_pc >/dev/null
attendre_port sw-p1 haut 25; rc=$?
r S8 "(c) port du PC après la libération" "UP" "$(etat_port sw-p1)" $rc
attendre_evt switch.port_rouvert "$T0" 5
r S9 "(c) réouverture journalisée, plus rien en mémoire" "événement switch.port_rouvert, 0 port coupé" \
  "$(evt switch.port_rouvert "$T0") événement(s), $(python3 -c "import json;print(sum(map(len,json.load(open('$R/switch-ports.json'))['ports'].values())))" 2>/dev/null || echo 0) port(s) coupé(s)" \
  $([ "$(evt switch.port_rouvert "$T0")" -ge 1 ] && [ "$(python3 -c "import json;print(sum(map(len,json.load(open('$R/switch-ports.json'))['ports'].values())))" 2>/dev/null || echo 0)" = 0 ]; echo $?)

# --- (d) la machine n'est vue que sur le port montant (5 adresses > 3) : refus
ip -n rp-swpc link set eth0 down; sleep 1
bridge -n rp-sw fdb del "$MACPC" dev sw-p1 master 2>/dev/null
bridge -n rp-sw fdb add "$MACPC" dev sw-up master static
set -- $(chercher "$MACPC") - - -
r S10 "(d) machine vue sur le port montant (5 adresses apprises, seuil 3)" "classé « montant »" "$1, port $2" $([ "$1" = montant ]; echo $?)
sleep 1; T0=$(date +%s.%N)
isoler_pc >/dev/null
attendre_evt switch.refus_montant "$T0" 20; rc=$?
r S11 "(d) isolement : coupure refusée sur le port montant" "événement switch.refus_montant" "$(evt switch.refus_montant "$T0") événement(s)" $rc
port_haut sw-up; rc=$?; r S12 "(d) port montant toujours ouvert" "UP" "$(etat_port sw-up)" $rc
liberer_pc >/dev/null; sleep 2
bridge -n rp-sw fdb del "$MACPC" dev sw-up master 2>/dev/null
ip -n rp-swpc link set eth0 up; sleep 1; ip netns exec rp-swpc ping -c1 -W1 169.254.10.1 >/dev/null 2>&1

# --- (e) switch injoignable : l'isolement côté box ne l'attend pas
kill "$(cat "$R/snmpd.pid")" 2>/dev/null; sleep 1
T0=$(date +%s.%N)
set -- $(isoler_pc 2>/dev/null | tail -1) - - - - -
r S13 "(e) switch injoignable : isolement côté box" "posé en moins de 2 s" "posé $2 en $3 s" \
  $([ "$2" = 1 ] && python3 -c "import sys; sys.exit(0 if float('$3') < 2 else 1)"; echo $?)
attendre_evt switch.injoignable "$T0" 30; rc=$?
r S14 "(e) switch injoignable signalé" "événement switch.injoignable" "$(evt switch.injoignable "$T0") événement(s)" $rc
liberer_pc >/dev/null

# --- secret mal protégé : refusé
chmod 644 "$R/sw.auth"
v=$(python3 -I -B "$SW" --verifier 2>&1 | grep -c "REFUSÉ")
r S15 "Fichier de secret lisible par tous (644)" "refusé" "$v refus" $([ "$v" -ge 1 ]; echo $?)
chmod 600 "$R/sw.auth"

# --- audit SYS-5 / SYS-4 / SYS-6 : (g) serveur déclaré, (h) usurpation de l'adresse du switch, (i) adresse déplacée
evt_tous() { python3 - "$1" "$2" <<'EOF'
import json, sys
n = 0
try:
    for l in open("/var/lib/ianpf/evenements.jsonl", encoding="utf-8", errors="replace"):
        try:
            e = json.loads(l)
        except ValueError:
            continue
        n += e.get("cle") == sys.argv[1] and e.get("ts", 0) >= float(sys.argv[2])
except OSError:
    pass
print(n)
EOF
}
kill "$(cat "$R/snmpd.pid")" 2>/dev/null; sleep 1; lancer_snmpd
ip netns exec rp-swpc ping -c1 -W1 169.254.10.1 >/dev/null 2>&1
cp "$R/ianpf.conf" "$R/ianpf.conf.base"
printf 'SERVEURS_CRITIQUES="%s"\n' "$IPPC" >> "$R/ianpf.conf"
T0=$(date +%s.%N)
isoler_pc >/dev/null 2>&1
attendre_evt switch.refus_serveur "$T0" 20; rc=$?
r S16 "(g) machine déclarée serveur critique isolée (usurpation possible)" "événement switch.refus_serveur" "$(evt switch.refus_serveur "$T0") événement(s)" $rc
sleep 3; port_haut sw-p1; rc=$?; r S17 "(g) port du serveur jamais coupé" "UP" "$(etat_port sw-p1)" $rc
liberer_pc >/dev/null; sleep 2
cp "$R/ianpf.conf.base" "$R/ianpf.conf"

MACSW=$(ip -n rp-sw -o link show mg0 | grep -o 'link/ether [0-9a-f:]*' | cut -d' ' -f2)
ip -n rp-sw link set mg0 address 02:66:66:66:66:66; ip -n "$NETNS" neigh flush dev rp-swmg 2>/dev/null
T0=$(date +%s.%N)
v=$(python3 -I -B "$SW" --verifier 2>&1 | tail -1)
r S18 "(h) autre adresse matérielle derrière l'adresse du switch (épinglée au 1er contact)" "INJOIGNABLE, alerte switch.usurpation_switch, rien envoyé" \
  "$v ; $(evt_tous switch.usurpation_switch "$T0") alerte(s)" $(grep -q INJOIGNABLE <<<"$v" && [ "$(evt_tous switch.usurpation_switch "$T0")" -ge 1 ]; echo $?)
ip -n rp-sw link set mg0 address "$MACSW"; ip -n "$NETNS" neigh flush dev rp-swmg 2>/dev/null; sleep 1
v=$(python3 -I -B "$SW" --verifier 2>&1 | tail -1)
r S19 "(h) adresse matérielle du switch rétablie" "joignable" "$v" $(grep -q ' joignable' <<<"$v"; echo $?)

ip link add sw-p2 netns rp-sw type veth peer name sw-p2b netns rp-sw
ip -n rp-sw link set sw-p2 master br-sw; ip -n rp-sw link set sw-p2 up; ip -n rp-sw link set sw-p2b up
bridge -n rp-sw fdb del "$MACPC" dev sw-p1 master 2>/dev/null
bridge -n rp-sw fdb add "$MACPC" dev sw-p2 master static
python3 -I -B - "$R/switch-ports.json" <<'EOF'
import json, sys
e = json.load(open(sys.argv[1])); e["releve_ts"] = 0; json.dump(e, open(sys.argv[1], "w"))
EOF
python3 -I -B "$SW" --entretien >/dev/null 2>&1    # relevé : le PC est vu sur sw-p2
bridge -n rp-sw fdb del "$MACPC" dev sw-p2 master 2>/dev/null
ip netns exec rp-swpc ping -c1 -W1 169.254.10.1 >/dev/null 2>&1   # de retour sur sw-p1
T0=$(date +%s.%N)
isoler_pc >/dev/null 2>&1
attendre_evt switch.refus_deplacee "$T0" 40; rc=$?
r S20 "(i) adresse du PC vue sur un autre port il y a moins d'une heure" "événement switch.refus_deplacee" "$(evt switch.refus_deplacee "$T0") événement(s)" $rc
port_haut sw-p1; rc=$?; r S21 "(i) aucun port coupé" "UP" "$(etat_port sw-p1)" $rc
liberer_pc >/dev/null; sleep 2
ip -n rp-sw link del sw-p2 2>/dev/null

echo >> "$OUT"
echo "Recherche par adresse matérielle : prouvée sur un pont Linux administré par net-snmp, BRIDGE-MIB fournie par un programme pass_persist du banc (simulation de switch) ; à confirmer sur un switch réel (BRIDGE-MIB ou Q-BRIDGE-MIB du fabricant)." >> "$OUT"
echo "**$OK réussis, $KO échoués** — $(date '+%Y-%m-%d %H:%M:%S')" >> "$OUT"
echo; echo "$OK réussis, $KO échoués. Tableau : $OUT"
[ "$KO" = 0 ]
