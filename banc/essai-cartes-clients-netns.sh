#!/bin/bash
# IA-N Pare-feu — essai P29-CARTES (15/12/2026) : les correctifs du 15/12 prouvés HORS du serveur-1, sur les cartes
# qu'auront les clients (noms eth*, eno*, enp*s*, ens*, de 1 à 6 ports), dans des espaces réseau JETABLES (veth).
#   (a) 2 ports, pas de carte d'administration séparée : l'administrateur arrive par la future carte Internet ;
#       proposition Internet = cette carte, PC = l'autre ; installation refusée nulle part ; mise en pont permise ;
#       session SSH ouverte AVANT le pare-feu toujours vivante APRÈS ; ensuite admin côté PC oui, côté Internet non
#   (b) 3 ports dont 1 d'administration (comme le serveur-1) : jamais dans le pont ; SSH et interface par elle après
#       le pare-feu complet ; PC oui ; Internet non
#   (c) 6 ports aux noms mélangés, administration sur une carte « ens* » : idem, caméras refusées
#   (d) carte Internet en DHCP puis en adresse FIXE : le pont reprend le même réglage ; SANS réglage : DHCP par défaut
#       (P31-DHCP) ; carte d'administration hors pont en DHCP puis en adresse fixe : gardée telle quelle
#   (e) 1 seul port : installation refusée AVANT tout changement, message clair
#   (f)(g)(h) 8 à 11 ports, numérotation à 0 (eth0) et à 1 (eno1), numéros à 2 chiffres : aucune carte ignorée
# Le jeu de règles est celui que produit bin/ianpf-pare-feu (génération à blanc), CHARGÉ dans l'espace de la box, et
# éprouvé par de vraies connexions TCP depuis des espaces « clients ». Rien de l'hôte n'est touché : espaces de montage
# et réseau privés (/opt, /etc en surcouche, /run/netns privés), liste et état des cartes de l'hôte vérifiés avant/après.
# Retour arrière du pont et remise du netplan à la désinstallation : indépendants des noms de cartes, prouvés par
# banc/essai-pont-retour.sh ; tri netplan : banc/essai-pont-netplan.sh.
#   sudo bash banc/essai-cartes-clients-netns.sh      (0 = tout passe ; sans root = échec)
# Licence : GPL-3.0-or-later
set -u
[ "$(id -u)" = 0 ] || { echo "essai-cartes-clients-netns : root requis (SAUTÉ = échec)"; exit 1; }
R=$(cd "$(dirname "$0")/.." && pwd)
if [ "${1:-}" != --dedans ]; then
  hote() { ip -br link show | awk '{print $1, $2}' | sort; }
  AVANT=$(hote)
  unshare -m bash "$0" --dedans; rc=$?
  [ "$(hote)" = "$AVANT" ] && echo "OK    cartes de l'hôte inchangées (liste et état)" || { echo "ÉCHEC cartes de l'hôte modifiées"; rc=1; }
  exit $rc
fi
mount --make-rprivate /
mkdir -p /run/netns; mount -t tmpfs essai-netns /run/netns
T=$(mktemp -d /tmp/ianpf-essai-cartes.XXXXXX)
mount -t tmpfs essai-opt /opt && mkdir -p /opt/ianpf/bin /opt/ianpf/agent
mount --bind "$R/bin" /opt/ianpf/bin && mount --bind "$R/agent" /opt/ianpf/agent || { echo "ÉCHEC montage /opt"; exit 1; }
mkdir -p "$T/etc-haut" "$T/etc-travail"
mount -t overlay essai-etc -o lowerdir=/etc,upperdir="$T/etc-haut",workdir="$T/etc-travail" /etc || { echo "ÉCHEC surcouche /etc"; exit 1; }
mkdir -p /etc/ianpf && mount -t tmpfs essai-etc-ianpf /etc/ianpf
printf '1.1.1.1\n9.9.9.9\n' > /etc/ianpf/doh-ip.txt
OK=0; KO=0
v() { if [ "$2" = 0 ]; then OK=$((OK+1)); echo "OK    $1"; else KO=$((KO+1)); echo "ÉCHEC $1${3:+ — $3}"; fi; }
ESP=()   # espaces créés (nettoyage)
nettoyer() { for n in "${ESP[@]+"${ESP[@]}"}"; do ip netns pids "$n" 2>/dev/null | xargs -r kill 2>/dev/null; ip netns del "$n" 2>/dev/null; done; ESP=(); }
. "$R/banc/nettoyage-essai.sh"; essai_pieger 'nettoyer; rm -rf "$T"'   # EXIT, INT, TERM ; descendants tués
B=ianpf-cc-box
bx() { ip netns exec "$B" "$@"; }
# monter <cartes…> : la box et un espace client par carte (veth : « NOM » dans la box, « c0 » chez le client)
monter() {
  nettoyer; ip netns add "$B"; ESP+=("$B"); bx ip link set lo up
  local i=0 c
  for c in "$@"; do
    i=$((i+1)); ip netns add "cli$i"; ESP+=("cli$i"); ip -n "cli$i" link set lo up
    ip link add "$c" netns "$B" address "02:00:00:00:00:$(printf %02x $i)" type veth peer name c0 netns "cli$i"
    bx ip link set "$c" up; ip -n "cli$i" link set c0 up
    eval "CLI_$(tr -c 'A-Za-z0-9\n' _ <<<"$c")=cli$i"
  done
}
cli() { local n; n=$(eval echo "\${CLI_$(echo "$1" | tr -c 'A-Za-z0-9\n' _)}"); echo "$n"; }
proposer() { bx env IANPF_PORTS_ESSAI_VIRTUEL=1 SSH_CONNECTION="$1" python3 -I /opt/ianpf/agent/ianpf_ports.py proposer; }
val() { sed -n "s/^$1=//p" <<<"$2"; }
# refus de mise en pont (bloc réel d'ianpf-activer-pont) : 0 = permis, 1 = refusé
refus_pont() {   # refus_pont <SSH_CONNECTION> <PORT_WAN> <cartes du pont…>
  local sc=$1 w=$2; shift 2
  sed 's/\r$//' "$R/bin/ianpf-activer-pont" | sed -n '/^ADMIN=\$(python3/,/^done$/p' > "$T/refus.sh"
  bx env IANPF_PORTS_ESSAI_VIRTUEL=1 SSH_CONNECTION="$sc" CARTES="$*" PORT_WAN="$w" bash -c 'set -u; . '"$T"'/refus.sh' >"$T/refus.out" 2>&1
}
BASE='MODE="banc"
PONT="br0"
BOX_IP="10.77.0.1"
BOX_RESEAU="10.77.0.0/24"
PASSERELLE="10.77.0.254"
UI_PORT="8443"
POSTES_PORT="8444"
ZONES_STRICTES="oui"'
pare_feu() {   # pare_feu <WAN> <LAN> [CAM] [SRV] [ADMIN_CARTE] : génère le jeu complet ET le charge dans la box
  printf '%s\nPORT_WAN="%s"\nPORT_LAN="%s"\nPORT_CAM="%s"\nPORT_SRV="%s"\nADMIN_CARTE="%s"\n' "$BASE" "$1" "$2" "${3:-}" "${4:-}" "${5:-}" > "$T/conf"
  rm -f "$T/regles.nft"; mkdir -p "$T/etat"
  bx env IANPF_CONF="$T/conf" IANPF_RESEAU="$T/absent.json" IANPF_ETAT_DIR="$T/etat" IANPF_VPN_JSON="$T/vpn.json" \
    IANPF_DRAPEAU_IPSEC="$T/absent" IANPF_SWITCHS="$T/absent" IANPF_SWITCH_ETAT="$T/absent" IANPF_UNITE_DNS=essai-absente \
    IANPF_PF_SEC="$T/regles.nft" bash /opt/ianpf/bin/ianpf-pare-feu >"$T/pf.out" 2>&1
  [ -s "$T/regles.nft" ] && bx nft -f "$T/regles.nft" 2>"$T/nft.err"
}
ecoute() { bx python3 -I -c '
import socket, threading, sys
def srv(p):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", p)); s.listen(16)
    while True:
        c, _ = s.accept()
        def echo(c):
            while True:
                d = c.recv(64)
                if not d: break
                c.sendall(d)
        threading.Thread(target=echo, args=(c,), daemon=True).start()
for p in (22, 8443): threading.Thread(target=srv, args=(p,), daemon=True).start()
threading.Event().wait()' </dev/null >/dev/null 2>&1 & sleep 0.5; }
joint() { ip netns exec "$1" timeout 3 bash -c "exec 3<>/dev/tcp/$2/$3 && printf x >&3 && head -c1 <&3 | grep -q x" 2>/dev/null; }
pont() {   # pont <cartes du pont…> : br0 dans la box
  bx ip link add br0 type bridge; bx ip link set br0 up
  for c in "$@"; do bx ip link set "$c" master br0; done
  bx ip addr add 10.77.0.1/24 dev br0
}

# ================================================================ (a) 2 ports, administration par la carte Internet
echo "== (a) 2 ports (eth0, eth1), l'administrateur arrive par le réseau de la box opérateur"
monter eth0 eth1
bx ip addr add 10.77.0.1/24 dev eth0; bx ip route add default via 10.77.0.254 dev eth0
ip -n "$(cli eth0)" addr add 10.77.0.20/24 dev c0
P=$(proposer "10.77.0.20 50000 10.77.0.1 22")
v "(a) proposition : Internet = eth0 (carte de l'administration et de la route), PC = eth1" \
  "$([ "$(val PORT_WAN "$P")" = eth0 ] && [ "$(val PORT_LAN "$P")" = eth1 ]; echo $?)" "$(tr '\n' ' ' <<<"$P")"
refus_pont "10.77.0.20 50000 10.77.0.1 22" eth0 eth0 eth1
v "(a) mise en pont PERMISE (la carte d'administration est le port Internet : son adresse passe au pont)" $? "$(tr '\n' ' ' < "$T/refus.out")"
grep -q "Note : la carte d'administration eth0 est le port Internet" "$T/refus.out"; v "(a) message : administrer ensuite côté PC" $?
# session ouverte AVANT tout pare-feu (box neuve), toujours vivante après le pare-feu de démarrage (installation) PUIS
# après la mise en pont et le pare-feu complet (P29-SESSION)
ecoute
ip netns exec "$(cli eth0)" python3 -I -c '
import socket, time, os, sys
s = socket.create_connection(("10.77.0.1", 22), timeout=3); s.sendall(b"a"); assert s.recv(1) == b"a"
open(sys.argv[1] + ".0", "w").close()
for k in (1, 2):
    while not os.path.exists(sys.argv[1] + ".go" + str(k)): time.sleep(0.1)
    try:
        s.settimeout(3); s.sendall(b"b"); r = s.recv(1) == b"b"
    except Exception:
        r = False
    print("vivante" if r else "morte", flush=True)
    open(sys.argv[1] + "." + str(k), "w").close()' "$T/sess" </dev/null > "$T/session.out" 2>&1 &
CP=$!
attendre() { for _ in $(seq 1 80); do [ -e "$1" ] && return 0; sleep 0.1; done; return 1; }
attendre "$T/sess.0"
printf '%s\nPORT_WAN="eth0"\nPORT_LAN="eth1"\nPORT_CAM=""\nPORT_SRV=""\n' "$BASE" > "$T/conf"
bx env IANPF_CONF="$T/conf" bash /opt/ianpf/bin/ianpf-pare-feu-precoce > "$T/precoce.out" 2>&1
v "(a) pare-feu de démarrage (installation) chargé" "$(bx nft list table inet ianpf_precoce >/dev/null 2>&1; echo $?)" "$(tail -3 "$T/precoce.out" | tr '\n' ' ')"
touch "$T/sess.go1"; attendre "$T/sess.1"
v "(a) session SSH ouverte avant l'installation : vivante après le pare-feu de démarrage" "$(sed -n 1p "$T/session.out" | grep -qx vivante; echo $?)" "$(tr '\n' ' ' < "$T/session.out")"
bx nft delete table inet ianpf_precoce 2>/dev/null; bx nft delete table bridge ianpf_precoce 2>/dev/null
bx ip addr del 10.77.0.1/24 dev eth0; pont eth0 eth1; bx ip route add default via 10.77.0.254 dev br0 2>/dev/null
ip -n "$(cli eth1)" addr add 10.77.0.30/24 dev c0
pare_feu eth0 eth1; rcpf=$?
v "(a) jeu de règles complet généré et CHARGÉ (pont eth0+eth1)" "$rcpf" "$(head -c 300 "$T/nft.err" 2>/dev/null; tail -2 "$T/pf.out" | tr '\n' ' ')"
grep -q 'ip saddr { 10.77.0.20 } tcp dport 22 ct state new tcp flags & (syn | rst | fin) == 0 accept' "$T/regles.nft"
v "(a) reprise limitée à la session ouverte (son adresse, port 22, segments sans SYN)" $?
touch "$T/sess.go2"; attendre "$T/sess.2"; wait $CP 2>/dev/null
v "(a) même session : vivante après la mise en pont et le pare-feu complet" "$(sed -n 2p "$T/session.out" | grep -qx vivante; echo $?)" "$(tr '\n' ' ' < "$T/session.out")"
joint "$(cli eth1)" 10.77.0.1 22; v "(a) après : SSH depuis un PC (eth1) ouvert" $?
joint "$(cli eth1)" 10.77.0.1 8443; v "(a) après : interface depuis un PC (eth1) ouverte" $?
joint "$(cli eth0)" 10.77.0.1 22; [ $? != 0 ]; v "(a) après : NOUVELLE connexion SSH depuis le côté Internet (eth0) refusée" $?
# (e) dans la même box : le refus d'installation tient à l'avance (texte), joué plus bas sur 1 carte

# ================================================================ (b) 3 ports dont 1 d'administration
cas_admin() {   # cas_admin <lettre> <carte admin> <cartes du pont dans l'ordre attendu…>
  local L=$1 A=$2; shift 2
  monter "$A" "$@"
  bx ip addr add 192.168.60.1/24 dev "$A"; bx ip route add default via 192.168.60.254 dev "$A"
  ip -n "$(cli "$A")" addr add 192.168.60.2/24 dev c0
  local P W Ln C S x ok=0
  P=$(proposer "192.168.60.2 50000 192.168.60.1 22")
  W=$(val PORT_WAN "$P"); Ln=$(val PORT_LAN "$P"); C=$(val PORT_CAM "$P"); S=$(val PORT_SRV "$P")
  for x in "$W" "$Ln" "$C" "$S"; do [ "$x" = "$A" ] && ok=1; done
  [ -n "$W" ] && [ -n "$Ln" ] && [ "$W" != "$Ln" ] || ok=1
  v "($L) proposition : carte d'administration $A jamais choisie ; Internet=$W PC=$Ln caméras=${C:-—} serveurs=${S:-—}" $ok "$(tr '\n' ' ' <<<"$P")"
  refus_pont "192.168.60.2 50000 192.168.60.1 22" "$W" "$A" "$W" "$Ln"
  [ $? != 0 ]; v "($L) mise en pont avec la carte d'administration $A : REFUSÉE (sans confirmation)" $?
  refus_pont "192.168.60.2 50000 192.168.60.1 22" "$W" $W $Ln $C $S
  v "($L) mise en pont des cartes proposées : permise" $? "$(tr '\n' ' ' < "$T/refus.out")"
  pont $W $Ln $C $S
  ip -n "$(cli "$W")" addr add 10.77.0.20/24 dev c0; ip -n "$(cli "$Ln")" addr add 10.77.0.30/24 dev c0
  [ -n "$C" ] && ip -n "$(cli "$C")" addr add 10.77.0.40/24 dev c0
  ecoute
  # revue de sécurité n° 5 : une AUTRE carte hors pont avec adresse privée (type docker0) ne doit rien ouvrir
  ip netns add "cli-dk$L"; ESP+=("cli-dk$L"); bx ip link del docker0 2>/dev/null
  bx ip link add docker0 type veth peer name c0 netns "cli-dk$L"; bx ip addr add 172.17.0.1/16 dev docker0; bx ip link set docker0 up
  ip -n "cli-dk$L" addr add 172.17.0.2/16 dev c0; ip -n "cli-dk$L" link set c0 up
  pare_feu "$W" "$Ln" "$C" "$S" "$A"; v "($L) jeu de règles complet généré et CHARGÉ (ADMIN_CARTE=$A)" $? "$(head -c 300 "$T/nft.err" 2>/dev/null)"
  joint "cli-dk$L" 172.17.0.1 22; [ $? != 0 ]; v "($L) revue de sécurité 5 : SSH par une autre carte hors pont (docker0, 172.17.0.0/16) : refusé" $?
  joint "$(cli "$A")" 192.168.60.1 22; v "($L) SSH par la carte d'administration $A (hors pont) : ouvert" $?
  joint "$(cli "$A")" 192.168.60.1 8443; v "($L) interface par la carte d'administration $A : ouverte" $?
  joint "$(cli "$Ln")" 10.77.0.1 22; v "($L) SSH depuis un PC ($Ln) : ouvert" $?
  joint "$(cli "$W")" 10.77.0.1 22; [ $? != 0 ]; v "($L) SSH depuis le côté Internet ($W) : refusé" $?
  if [ -n "$C" ]; then joint "$(cli "$C")" 10.77.0.1 22; [ $? != 0 ]; v "($L) SSH depuis les caméras ($C) : refusé" $?; fi
}
echo "== (b) 3 ports : eno1 = administration, eno2 et eno3"
cas_admin b eno1 eno2 eno3
echo "== (c) 6 ports aux noms mélangés, administration sur ens3"
cas_admin c ens3 enp1s0 eth0 eno1 enp2s0f1 eth5

# ================================================================ (f)(g) plus de 6 ports, numérotation à 0 ou à 1
inv_ok() {   # inv_ok <lettre> <cartes attendues dans l'ordre…> : TOUTES vues par l'inventaire, dans l'ordre naturel
  local L=$1; shift
  # br0 retiré : en mode virtuel (veth) l'inventaire ne peut pas exiger /sys/class/net/<carte>/device, qui écarte le pont sur une vraie box
  local vu; vu=$(bx env IANPF_PORTS_ESSAI_VIRTUEL=1 python3 -I /opt/ianpf/agent/ianpf_ports.py inventaire | awk '$1 != "br0" && $1 != "docker0" {print $1}' | paste -sd' ')
  [ "$vu" = "$*" ]; v "($L) inventaire : les $# cartes vues, aucune ignorée pour son numéro, ordre naturel" $? "vu : $vu"
}
echo "== (f) 10 ports numérotés à partir de 0 (eth0…eth9), administration sur eth0"
cas_admin f eth0 eth1 eth2 eth3 eth4 eth5 eth6 eth7 eth8 eth9
inv_ok f eth0 eth1 eth2 eth3 eth4 eth5 eth6 eth7 eth8 eth9
echo "== (g) 11 ports numérotés à partir de 1, numéros à 2 chiffres (eno1…eno10, enp10s0), administration sur eno10"
cas_admin g eno10 eno1 eno2 eno3 eno4 eno5 eno6 eno7 eno8 eno9 enp10s0
inv_ok g eno1 eno2 eno3 eno4 eno5 eno6 eno7 eno8 eno9 eno10 enp10s0
echo "== (h) 8 ports, cartes à numéro 0 et à 2 chiffres dans le pont (eno0 Internet, enp10s0 PC), administration sur eno1"
monter eno1 eno0 enp10s0 eth0 ens10 enp0s31f6 eth10 eno12
bx ip addr add 192.168.60.1/24 dev eno1; bx ip route add default via 192.168.60.254 dev eno1
P=$(proposer "192.168.60.2 50000 192.168.60.1 22")
v "(h) proposition : cartes à numéro 0 / 2 chiffres choisies comme les autres (Internet=$(val PORT_WAN "$P") PC=$(val PORT_LAN "$P"))" \
  "$([ "$(val PORT_WAN "$P")" = eno0 ] && [ "$(val PORT_LAN "$P")" = eno12 ]; echo $?)" "$(tr '\n' ' ' <<<"$P")"
inv_ok h eno0 eno1 eno12 enp0s31f6 enp10s0 ens10 eth0 eth10
pont eno0 enp10s0 eth10
ip -n "$(cli eno0)" addr add 10.77.0.20/24 dev c0; ip -n "$(cli enp10s0)" addr add 10.77.0.30/24 dev c0; ip -n "$(cli eth10)" addr add 10.77.0.40/24 dev c0
ip -n "$(cli eno1)" addr add 192.168.60.2/24 dev c0
ecoute; pare_feu eno0 enp10s0 eth10 "" eno1; v "(h) pare-feu complet chargé (Internet eno0, PC enp10s0, caméras eth10)" $? "$(head -c 300 "$T/nft.err" 2>/dev/null)"
joint "$(cli eno1)" 192.168.60.1 22; v "(h) SSH par l'administration eno1 : ouvert" $?
joint "$(cli enp10s0)" 10.77.0.1 22; v "(h) SSH depuis un PC (enp10s0) : ouvert" $?
joint "$(cli eno0)" 10.77.0.1 22; [ $? != 0 ]; v "(h) SSH depuis Internet (eno0) : refusé" $?
joint "$(cli eth10)" 10.77.0.1 22; [ $? != 0 ]; v "(h) SSH depuis les caméras (eth10) : refusé" $?

# ================================================================ (d) adresse DHCP puis FIXE
echo "== (d) réglage d'adresse de la carte Internet repris par le pont ; carte d'administration gardée"
sed 's/\r$//' "$R/bin/ianpf-activer-pont" | sed -n "/IANPF_SAUV=.*python3 -I - <<'PY'\$/,/^PY\$/p" | sed '1d;$d' > "$T/adresse.py"
sed 's/\r$//' "$R/bin/ianpf-activer-pont" | sed -n "/IANPF_CARTES=.*python3 -I - <<'PY'\$/,/^PY\$/p" | sed '1d;$d' > "$T/trier.py"
pont_yaml() { printf 'network:\n  version: 2\n  ethernets:\n    %s: { dhcp4: false }\n    %s: { dhcp4: false }\n  bridges:\n    br0:\n      interfaces: [%s, %s]\n      dhcp4: true\n      dhcp6: true\n' "$1" "$2" "$1" "$2" > "$T/99.yaml"; }
for mode in dhcp fixe; do
  rm -rf "$T/sauv"; mkdir -p "$T/sauv"
  if [ $mode = dhcp ]; then
    printf 'network:\n  version: 2\n  ethernets:\n    enp3s0:\n      dhcp4: true\n    enp4s0: {}\n' > "$T/sauv/00.yaml"
  else
    printf 'network:\n  version: 2\n  ethernets:\n    enp3s0:\n      addresses: [192.0.2.10/24]\n      routes: [{to: default, via: 192.0.2.1}]\n      nameservers: {addresses: [192.0.2.53]}\n    enp4s0: {}\n' > "$T/sauv/00.yaml"
  fi
  pont_yaml enp3s0 enp4s0
  IANPF_SAUV="$T/sauv" IANPF_WAN=enp3s0 IANPF_PONT_YAML="$T/99.yaml" python3 -I "$T/adresse.py" > "$T/adr.out" 2>&1; rc=$?
  if [ $mode = dhcp ]; then
    v "(d) carte Internet en DHCP : pont en DHCP" "$([ $rc = 0 ] && python3 -I -c 'import yaml,sys; b=yaml.safe_load(open(sys.argv[1]))["network"]["bridges"]["br0"]; sys.exit(0 if b.get("dhcp4") is True and not b.get("addresses") else 1)' "$T/99.yaml"; echo $?)" "$(cat "$T/adr.out")"
  else
    v "(d) carte Internet en adresse FIXE : le pont garde 192.0.2.10/24, sa passerelle et son DNS, sans DHCP" \
      "$([ $rc = 0 ] && python3 -I -c 'import yaml,sys; b=yaml.safe_load(open(sys.argv[1]))["network"]["bridges"]["br0"]; sys.exit(0 if b.get("addresses")==["192.0.2.10/24"] and b.get("routes")==[{"to":"default","via":"192.0.2.1"}] and b.get("nameservers")=={"addresses":["192.0.2.53"]} and b.get("dhcp4") is False else 1)' "$T/99.yaml"; echo $?)" "$(cat "$T/adr.out")"
  fi
  # carte d'administration hors pont (eno9) en DHCP puis en adresse fixe : gardée telle quelle par le tri
  mkdir -p "$T/np-$mode"
  if [ $mode = dhcp ]; then a='      dhcp4: true'; else a='      addresses: [198.51.100.7/24]'; fi
  printf 'network:\n  version: 2\n  ethernets:\n    eno9:\n%s\n    enp3s0:\n      dhcp4: true\n    enp4s0: {}\n' "$a" > "$T/np-$mode/00.yaml"
  IANPF_NETPLAN_DIR="$T/np-$mode" IANPF_CARTES="enp3s0 enp4s0" python3 -I "$T/trier.py" > /dev/null 2>&1; rc=$?
  v "(d) carte d'administration hors pont en $mode : gardée telle quelle, cartes du pont retirées" \
    "$([ $rc = 0 ] && python3 -I -c 'import yaml,sys; e=yaml.safe_load(open(sys.argv[1]))["network"]["ethernets"]; sys.exit(0 if set(e)=={"eno9"} and (e["eno9"].get("dhcp4") is True if sys.argv[2]=="dhcp" else e["eno9"].get("addresses")==["198.51.100.7/24"]) else 1)' "$T/np-$mode/00.yaml" $mode; echo $?)"
done
# P31-DHCP (16/12) : carte Internet déclarée SANS réglage d'adresse (« dhcp4: false, dhcp6: false », 2e carte d'une
# installation Ubuntu neuve, cas vu au film de production sur le serveur-1) : pont en DHCP par défaut, message clair
# (avant : refus « réglage à faire à la main ») ; variante « dhcp4: false » seul (dhcp6 non dit) : idem
for vide in "dhcp4: false, dhcp6: false, accept-ra: false" "dhcp4: false"; do
  rm -rf "$T/sauv"; mkdir -p "$T/sauv"
  printf 'network:\n  version: 2\n  ethernets:\n    enp3s0: { %s }\n    enp4s0: {}\n' "$vide" > "$T/sauv/00.yaml"
  pont_yaml enp3s0 enp4s0
  IANPF_SAUV="$T/sauv" IANPF_WAN=enp3s0 IANPF_PONT_YAML="$T/99.yaml" python3 -I "$T/adresse.py" > "$T/adr.out" 2>&1; rc=$?
  [ $rc = 0 ] && grep -q "aucun réglage d'adresse" "$T/adr.out" && grep -q "par DHCP (par défaut)" "$T/adr.out" \
    && python3 -I -c 'import yaml,sys; b=yaml.safe_load(open(sys.argv[1]))["network"]["bridges"]["br0"]; sys.exit(0 if b.get("dhcp4") is True and b.get("dhcp6") is True and "accept-ra" not in b and not b.get("addresses") else 1)' "$T/99.yaml"
  v "(d) carte Internet SANS réglage d'adresse ({ $vide }) : pont en DHCP par défaut, message clair" $? "rc=$rc $(tr '\n' ' ' < "$T/adr.out" | cut -c1-220)"
done

# ================================================================ (e) un seul port
echo "== (e) 1 seul port : refus clair, AVANT tout changement"
ld=$(sed 's/\r$//' "$R/install.sh" | grep -an '^# P29-CARTES' | sed -n 1p | cut -d: -f1)
l1=$(sed 's/\r$//' "$R/install.sh" | grep -an '^echo "== 1/7' | sed -n 1p | cut -d: -f1)
[ -n "$ld" ] && [ -n "$l1" ] && [ "$ld" -lt "$l1" ]; v "(e) contrôle des cartes AVANT l'étape 1/7 (paquets) d'install.sh (contrôle=$ld paquets=$l1)" $?
sed 's/\r$//' "$R/install.sh" | awk '/^# P29-CARTES/&&!d{f=1} f&&/^echo "== 1\/7/{f=0;d=1} f' > "$T/cartes.sh"
for cas in "eth0:sans-admin" "enp1s0:admin"; do
  c=${cas%%:*}; monter "$c"
  if [ "${cas#*:}" = admin ]; then bx ip addr add 10.77.0.1/24 dev "$c"; bx ip route add default via 10.77.0.254 dev "$c"; sc="10.77.0.20 50000 10.77.0.1 22"; else sc=""; fi
  bx env IANPF_PORTS_ESSAI_VIRTUEL=1 SSH_CONNECTION="$sc" MODE=production SRC="$R" bash -c '. '"$T"'/cartes.sh' > "$T/e.out" 2>&1; rc=$?
  [ "$rc" = 1 ] && grep -q "REFUS : il faut au moins 2 cartes Ethernet" "$T/e.out" && grep -q "Rien n'a été changé" "$T/e.out" && [ ! -e /etc/ianpf/ianpf.conf ]
  v "(e) 1 port ($c, ${cas#*:}) : refus clair, code 1, rien posé" $? "rc=$rc $(tr '\n' ' ' < "$T/e.out" | cut -c1-200)"
done
nettoyer
echo "$OK OK, $KO échec(s)"
[ "$KO" = 0 ]
