#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (P16S-ENO2, 10/12/2026) : rien vers le faux Internet du banc ne sort par eno2.
# Passage 16 sexies : 3 ICMP « host unreachable » émis par le NOYAU de l'hôte (192.168.2.233 -> 10.71.1.10 et
# 192.0.2.2) sont sortis par eno2 au démontage du banc routeur ; la garde (table inet batterie_garde) ne les voyait pas.
# Reproduction dans un espace réseau JETABLE (unshare -n) : fausse « eno2 » (dummy, route par défaut), paquet du banc
# (10.71.1.10 -> 203.0.113.80) reçu par l'hôte, réponse ICMP générée par le noyau de cet espace.
#   1. garde de banc/batterie.sh chargée : l'ICMP doit être JETÉ et compté (compteurs banc_eno2 et interdit), 0 sur eno2
#   2. routes temporaires routes_banc (sans garde) : l'ICMP n'est même pas émis (0 sur eno2)
#   3. témoin : sans garde ni route, l'ICMP sort bien par eno2 (sinon l'essai ne prouverait rien)
#   bash banc/essai-garde-eno2.sh [batterie.sh]     (root ou unshare -rn ; aucun réseau réel, rien de persistant)
# Code 0 = tout passe ; 77 = espace réseau impossible (essai NON joué). Échoue sur batterie.sh d'avant P16S.
# P17S (11/12/2026) : + liste PERMISE sur eno2 (passage 17 : ping de l'hôte vers 192.168.5.2 sorti pendant
# essai-elevation). eno2 devient une paire veth vers un « bureau » jetable (espace enfant) : ping de l'hôte vers
# 192.168.5.2 (témoin : sort ; garde : jeté, compté), produit mac_de (aucun ping depuis l'hôte si l'espace de la box
# est réglé mais absent), réponses SSH permises, autre port jeté, NTP de chrony seul, transit jeté, dépôts le temps
# de l'installation, garde retirée avec sa table. Échoue sur 3b2a1e7 (batterie.sh et agent d'avant P17S).
# Licence : GPL-3.0-or-later
set -u
B=${1:-$(cd "$(dirname "$0")" && pwd)/batterie.sh}
if [ "${ESSAI_ENO2_DEDANS:-0}" != 1 ]; then
  export ESSAI_ENO2_DEDANS=1
  if [ "$(id -u)" = 0 ]; then exec unshare -n bash "$0" "$B"; fi
  # P17R : sans root (unshare -rn), nft et le dummy « eno2 » échouaient en ECHEC muet : essai SAUTÉ, dit, jamais vert
  echo "SAUTÉ (root requis) : nft, dummy eno2 et ICMP du noyau dans un espace jetable (sudo bash $0)"; exit 77
fi
command -v nft >/dev/null && command -v ip >/dev/null && command -v python3 >/dev/null \
  || { echo "NON JOUÉ : nft, ip ou python3 absent"; exit 77; }
ip link set lo up || { echo "NON JOUÉ : pas d'espace réseau"; exit 77; }
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK   $1"; else ko=$((ko+1)); echo "ECHEC $1${3:+ — $3}"; fi; }
. "$(dirname "$0")/nettoyage-essai.sh"; essai_pieger   # P19 : EXIT, INT, TERM ; serveurs et « bureau » jetable tués à la sortie

# --- espace « hôte » : fausse eno2 (dummy : rien ne sort réellement), route par défaut comme sur serveur-1
ip link add eno2 type dummy && ip addr add 192.168.2.233/24 dev eno2 && ip link set eno2 up \
  && ip route add default via 192.168.2.254 dev eno2 || { echo "NON JOUÉ : dummy eno2 impossible"; exit 77; }
# lien vers « rt-box » : paire veth dans le même espace ; ves-h reçoit les paquets du banc (comme l'hôte au démontage)
ip link add ves-b type veth peer name ves-h && ip link set ves-b up && ip link set ves-h up
for f in all/rp_filter default/rp_filter ves-h/rp_filter; do echo 0 > "/proc/sys/net/ipv4/conf/$f" 2>/dev/null; done
echo 1 > /proc/sys/net/ipv4/conf/ves-h/forwarding 2>/dev/null
echo 0 > /proc/sys/net/ipv4/icmp_ratelimit 2>/dev/null
# 203.0.113.0/24 « injoignable » pour l'hôte : sa pile répond ICMP host unreachable à la source (10.71.1.10),
# qu'il ne sait joindre que par la route par défaut -> eno2 (même chemin qu'au passage 16 sexies)
ip route add unreachable 203.0.113.0/24
MAC_H=$(ip -o link show ves-h | grep -o 'link/ether [0-9a-f:]*' | awk '{print $2}')
envoyer() {   # un SYN 10.71.1.10 -> 203.0.113.80 posé sur ves-b, reçu par ves-h
  python3 -I - "$MAC_H" <<'PY'
import socket, struct, sys
def cs(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b)); s = (s >> 16) + (s & 0xffff); s += s >> 16
    return (~s) & 0xffff
src, dst = socket.inet_aton("10.71.1.10"), socket.inet_aton("203.0.113.80")
tcp = struct.pack("!HHLLBBHHH", 39280, 80, 1, 0, 5 << 4, 0x02, 64240, 0, 0)
tcp = tcp[:16] + struct.pack("!H", cs(src + dst + struct.pack("!BBH", 0, 6, len(tcp)) + tcp)) + tcp[18:]
ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 44733, 0x4000, 64, 6, 0, src, dst)
ip = ip[:10] + struct.pack("!H", cs(ip)) + ip[12:]
mac = bytes.fromhex(sys.argv[1].replace(":", ""))
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind(("ves-b", 0))
s.send(mac + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00" + ip + tcp)
PY
  sleep 0.3
}
# paquets émis par eno2 : /proc/net/dev est celui de CET espace (/sys/class/net serait celui de l'espace d'origine)
tx() { awk -F'[: ]+' '{sub(/^ +/, "")} $1 == "eno2" {print $11; f=1} END {if (!f) print "absente"}' /proc/net/dev; }
cpt() { nft list counter inet batterie_garde "$1" 2>/dev/null | awk '/packets/{print $2; exit}'; }

# fonctions de la batterie (texte même de batterie.sh, rien d'autre n'est exécuté)
x() { "$@"; }
BLANC=0
eval "$(sed -n '/^ROUTES_BANC4=/p; /^routes_banc() {/,/^}/p; /^GARDE_IF=/p' "$B")"
# garde_charger contient un document « NFT » dont la table se ferme aussi par « } » en colonne 1 : jusqu'à « NFT »
eval "$(sed -n '/^garde_charger() {/,/^NFT$/p' "$B"; echo '}')"
declare -F garde_charger >/dev/null || { echo "ECHEC garde_charger introuvable dans $B"; exit 1; }

# 3. témoin d'abord : sans garde ni route, la réponse du noyau sort par eno2
t0=$(tx); envoyer; t1=$(tx)
v "témoin : sans garde, l'ICMP du noyau vers 10.71.1.10 SORT par eno2 (reproduction du passage 16 sexies)" \
  $([ $((t1 - t0)) -ge 1 ]; echo $?) "eno2 : $((t1 - t0)) paquet(s)"

# 1. garde de la batterie
NTP_SORTIE=""
E=$(mktemp); garde_charger "" > "$E" 2>&1; rcg=$?
v "garde chargée (nft)" "$rcg" "$(head -3 "$E" | tr '\n' ' ')"; rm -f "$E"
t0=$(tx); envoyer; t1=$(tx)
v "garde : 0 paquet vers le faux Internet sur eno2 (ICMP du noyau compris)" $([ $((t1 - t0)) = 0 ]; echo $?) "eno2 : $((t1 - t0)) paquet(s)"
be=$(cpt banc_eno2); ni=$(cpt interdit)
v "garde : paquet JETÉ et compté (banc_eno2, interdit -> jete>0 -> ARRÊT 97)" \
  $([ "${be:-0}" -ge 1 ] && [ "${ni:-0}" -ge 1 ]; echo $?) "banc_eno2=${be:-absent} interdit=${ni:-absent}"
# IPv6 et transit : règles présentes dans les deux crochets (output ET forward)
for c in sortie transit; do
  r=$(nft list chain inet batterie_garde "$c" 2>/dev/null)
  printf '%s' "$r" | grep -q 'oifname "eno2" ip daddr @banc_faux4 jump banc_eno2' \
    && printf '%s' "$r" | grep -q 'oifname "eno2" ip6 daddr @banc_faux6 jump banc_eno2'
  rc=$?; h=forward; [ "$c" = sortie ] && h=output
  v "garde : chaîne $c (hook $h) couvre IPv4 et IPv6 vers eno2" "$rc"
done
nft delete table inet batterie_garde 2>/dev/null

# 2. routes temporaires de la batterie (sans garde)
if declare -F routes_banc >/dev/null; then
  routes_banc poser; rcp=$?
  t0=$(tx); envoyer; t1=$(tx)
  v "routes temporaires : l'ICMP du noyau n'a plus de chemin (0 sur eno2)" $([ "$rcp" = 0 ] && [ $((t1 - t0)) = 0 ]; echo $?) "pose=$rcp eno2 : $((t1 - t0)) paquet(s)"
  routes_banc retirer
  n=$(ip route show proto 186 | wc -l); n6=$(ip -6 route show proto 186 | wc -l)
  d=$(ip route show default)
  v "routes temporaires retirées, route par défaut et eno2 intactes" \
    $([ "$n$n6" = 00 ] && grep -q '^default via 192.168.2.254 dev eno2' <<<"$d"; echo $?) "restes=$n/$n6 défaut=$d"
else
  v "routes temporaires (routes_banc) présentes dans batterie.sh" 1 "absentes"
fi
grep -q 'routes_banc poser' "$B" && awk '/^    preuve-routeur\)/,/;;/' "$B" | grep -q 'routes_banc retirer'
v "câblage : routes posées et retirées autour du banc routeur (preuve-routeur)" $?

# ---------------------------------------------------------------- P17S-ENO2 (11/12/2026) : liste PERMISE sur eno2
# Passage 17 : 3 ping de l'HÔTE (192.168.2.233 -> 192.168.5.2, id 627-629) sortis par eno2 pendant essai-elevation
# (192.168.5.2 n'est pas dans le faux Internet : la garde P16S ne le couvrait pas). Ici, eno2 devient une paire veth
# dont l'autre bout est un « bureau » JETABLE (espace enfant de CET espace : 192.168.2.254 passerelle, 192.168.2.50 PC,
# 192.168.5.2 sur une interface factice) : un paquet qui sort par eno2 y arrive vraiment, sinon il est jeté.
ip link del eno2 2>/dev/null
unshare -n sleep 600 </dev/null >/dev/null 2>&1 & BUR=$!
sleep 0.3
B_() { nsenter -t "$BUR" -n "$@"; }
if ip link add eno2 type veth peer name bur0 && ip link set bur0 netns "$BUR" \
   && ip addr add 192.168.2.233/24 dev eno2 && ip link set eno2 up && ip route replace default via 192.168.2.254 dev eno2 \
   && B_ ip link set lo up && B_ ip addr add 192.168.2.254/24 dev bur0 && B_ ip addr add 192.168.2.50/24 dev bur0 \
   && B_ ip link set bur0 up && B_ ip link add d5 type dummy && B_ ip addr add 192.168.5.2/24 dev d5 && B_ ip link set d5 up \
   && B_ ip route add default via 192.168.2.233 dev bur0; then
  sleep 1
  png() { ping -n -c1 -W1 192.168.5.2 >/dev/null 2>&1; }
  ecoute_bur() {   # <port udp> <fichier> : le « bureau » note le premier datagramme reçu sur 192.168.5.2
    B_ python3 -I -c 'import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("192.168.5.2",int(sys.argv[1]))); s.settimeout(3)
try: s.recv(64); open(sys.argv[2],"w").write("recu")
except OSError: pass' "$1" "$2" </dev/null >/dev/null 2>&1 & EC=$!; sleep 0.3; }
  envoi_ntp() { python3 -I -c 'import socket; socket.socket(socket.AF_INET,socket.SOCK_DGRAM).sendto(b"ntp",("192.168.5.2",123))' 2>/dev/null; }
  R=$(cd "$(dirname "$B")/.." && pwd); CF=$(mktemp -d)
  mac_de() {   # <NETNS> : appelle le PRODUIT (agent/ianpf_commun.py : mac_de, sonde par ping) depuis l'« hôte »
    printf 'NETNS=%s\nMODE=banc\n' "$1" > "$CF/ianpf.conf"
    IANPF_CONF=$CF/ianpf.conf IANPF_NS_HOTE=/proc/self/ns/net PYTHONDONTWRITEBYTECODE=1 \
      python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import ianpf_commun as C; C.mac_de("192.168.5.2")' "$R/agent" >/dev/null 2>&1
  }
  # P1. témoin : sans garde, le ping de l'hôte vers 192.168.5.2 SORT par eno2 (le bureau répond)
  png; v "P17S témoin : sans garde, ping de l'hôte vers 192.168.5.2 sort par eno2 et le bureau répond (passage 17)" $?
  echos() { B_ awk '/^Icmp:/ {n++} /^Icmp:/ && n == 2 {print $10}' /proc/net/snmp; }   # InEchos du « bureau »
  # P3. PRODUIT (avant la garde : on compte les échos REÇUS par le bureau) : mac_de ne sonde jamais depuis l'hôte quand
  #     l'espace de la box est réglé mais injoignable ; sans NETNS (production, box = hôte) il sonde comme avant
  e0=$(echos); mac_de rp-absent-p17s; e1=$(echos)
  v "P17S produit : NETNS réglé mais espace absent -> mac_de n'émet AUCUN ping depuis l'hôte"     $([ -n "$e0" ] && [ "$e1" = "$e0" ]; echo $?) "échos reçus par le bureau ${e0:-?}->${e1:-?}"
  e0=$(echos); mac_de ""; e1=$(echos)
  v "P17S produit témoin : sans NETNS (box = hôte), mac_de sonde bien (écho reçu par le bureau)"     $([ -n "$e0" ] && [ "${e1:-0}" -gt "$e0" ]; echo $?) "échos reçus par le bureau ${e0:-?}->${e1:-?}"
  # P2. garde chargée : ping JETÉ, compté, destination notée
  NTP_SORTIE=""; export GARDE_CHRONY_UID=65534 GARDE_RESEAU_UID=65533
  E=$(mktemp); garde_charger "" > "$E" 2>&1; rcg=$?
  v "P17S garde chargée (nft, liste permise sur eno2)" "$rcg" "$(head -3 "$E" | tr '\n' ' ')"; rm -f "$E"
  b0=$(cpt banc_eno2); png; rp=$?; b1=$(cpt banc_eno2)
  vus=$(nft list set inet batterie_garde eno2_vus4 2>/dev/null | tr -d '\n')
  v "P17S garde : ping de l'hôte vers 192.168.5.2 JETÉ (pas de réponse), compté (banc_eno2 -> ARRÊT 97), noté" \
    $([ "$rp" != 0 ] && [ "${b1:-0}" -gt "${b0:-0}" ] && printf '%s' "$vus" | grep -q '192.168.5.2 . icmp'; echo $?) \
    "ping rc=$rp banc_eno2 ${b0:-?}->${b1:-?} ; ${vus:-ensemble absent}"
  # P4. réponses SSH vers le bureau : permises ; autre port de l'hôte : réponse JETÉE et comptée
  python3 -I -c 'import socket,sys
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("192.168.2.233",22)); s.listen(2)
t=socket.socket(); t.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); t.bind(("192.168.2.233",2222)); t.listen(2)
s.settimeout(8); c,_=s.accept(); c.sendall(b"SSH-2.0-essai\r\n"); c.close()' 2>/dev/null </dev/null >/dev/null & SRV=$!
  sleep 0.5
  s0=$(cpt eno2_ssh); b0=$(cpt banc_eno2)
  r22=$(B_ python3 -I -c 'import socket; s=socket.create_connection(("192.168.2.233",22),3,("192.168.2.50",0)); print(s.recv(64).decode().strip())' 2>/dev/null)
  s1=$(cpt eno2_ssh); b1=$(cpt banc_eno2)
  v "P17S réponses SSH (port 22) vers le bureau 192.168.2.0/24 : permises (eno2_ssh), rien de jeté" \
    $([ "$r22" = SSH-2.0-essai ] && [ "${s1:-0}" -gt "${s0:-0}" ] && [ "${b1:-0}" = "${b0:-0}" ]; echo $?) "reçu=${r22:-rien} eno2_ssh ${s0:-?}->${s1:-?} banc_eno2 ${b0:-?}->${b1:-?}"
  b0=$(cpt banc_eno2)
  B_ python3 -I -c 'import socket; socket.create_connection(("192.168.2.233",2222),2,("192.168.2.50",0))' >/dev/null 2>&1; r2=$?
  b1=$(cpt banc_eno2)
  v "P17S autre service de l'hôte (2222) vers le bureau : réponse JETÉE et comptée (seuls 22 et 9443 répondent)" \
    $([ "$r2" != 0 ] && [ "${b1:-0}" -gt "${b0:-0}" ]; echo $?) "connexion rc=$r2 banc_eno2 ${b0:-?}->${b1:-?}"
  kill "$SRV" 2>/dev/null; wait "$SRV" 2>/dev/null
  # P5. NTP : chrony (skuid) passe ; root vers le port 123 : JETÉ
  ecoute_bur 123 "$CF/ntp-chrony"; setpriv --reuid=65534 --regid=65534 --clear-groups python3 -I -c 'import socket; socket.socket(socket.AF_INET,socket.SOCK_DGRAM).sendto(b"ntp",("192.168.5.2",123))' 2>/dev/null; wait "$EC"
  b0=$(cpt banc_eno2); ecoute_bur 123 "$CF/ntp-root"; envoi_ntp; wait "$EC"; b1=$(cpt banc_eno2)
  v "P17S NTP : compte de chrony (skuid) permis ; tout autre UDP 123 sur eno2 JETÉ et compté" \
    $([ -f "$CF/ntp-chrony" ] && [ ! -f "$CF/ntp-root" ] && [ "${b1:-0}" -gt "${b0:-0}" ]; echo $?) \
    "chrony=$([ -f "$CF/ntp-chrony" ] && echo reçu || echo perdu) root=$([ -f "$CF/ntp-root" ] && echo SORTI || echo jeté)"
  # P6. routé par l'hôte vers 192.168.5.2 (hook forward) : JETÉ et compté
  b0=$(cpt banc_eno2); t0=$(tx)
  python3 -I - "$MAC_H" <<'PY'
import socket, struct, sys
def cs(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b)); s = (s >> 16) + (s & 0xffff); s += s >> 16
    return (~s) & 0xffff
src, dst = socket.inet_aton("10.71.1.10"), socket.inet_aton("192.168.5.2")
tcp = struct.pack("!HHLLBBHHH", 39281, 80, 1, 0, 5 << 4, 0x02, 64240, 0, 0)
tcp = tcp[:16] + struct.pack("!H", cs(src + dst + struct.pack("!BBH", 0, 6, len(tcp)) + tcp)) + tcp[18:]
ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 44734, 0x4000, 64, 6, 0, src, dst)
ip = ip[:10] + struct.pack("!H", cs(ip)) + ip[12:]
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind(("ves-b", 0))
s.send(bytes.fromhex(sys.argv[1].replace(":", "")) + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00" + ip + tcp)
PY
  sleep 0.3; b1=$(cpt banc_eno2); t1=$(tx)
  v "P17S routé par l'hôte (forward) vers 192.168.5.2 : JETÉ et compté, rien sur eno2" \
    $([ "${b1:-0}" -gt "${b0:-0}" ] && [ $((t1 - t0)) = 0 ]; echo $?) "banc_eno2 ${b0:-?}->${b1:-?} eno2 : $((t1 - t0)) paquet(s)"
  # P7. fenêtre de l'installation : une adresse des dépôts passe le temps de la série, plus après
  nft add element inet batterie_garde depots4 "{ 192.168.5.2 }"; png; ra=$?
  nft flush set inet batterie_garde depots4; png; rb=$?
  v "P17S dépôts permis le temps de l'installation seulement (depots4 rempli puis vidé)" \
    $([ "$ra" = 0 ] && [ "$rb" != 0 ]; echo $?) "pendant rc=$ra après rc=$rb"
  # P8. lien local IPv6 / NDP / DHCP de l'hôte, et câblage dans le hook forward
  rs=$(nft list chain inet batterie_garde eno2_sortie 2>/dev/null); rt=$(nft list chain inet batterie_garde transit 2>/dev/null)
  printf '%s' "$rs" | grep -q 'nd-neighbor-solicit' && printf '%s' "$rs" | grep -q 'nd-neighbor-advert' \
    && printf '%s' "$rs" | grep -q 'udp sport 68 udp dport 67' && printf '%s' "$rs" | grep -q 'meta skuid 65533' \
    && printf '%s' "$rt" | grep -q 'oifname "eno2" jump eno2_transit'
  v "P17S NDP/MLD, DHCP de systemd-network permis (eno2_lien) ; chaîne forward branchée sur eno2" $?
  nft delete table inet batterie_garde 2>/dev/null
  png; v "P17S garde retirée avec la table batterie_garde : eno2 et le bureau intacts (le ping repasse)" $?
  unset GARDE_CHRONY_UID GARDE_RESEAU_UID; rm -rf "$CF"
else
  v "P17S bureau jetable (veth + espace enfant) mis en place" 1 "veth, nsenter ou dummy impossible"
fi
kill "$BUR" 2>/dev/null; wait "$BUR" 2>/dev/null
# P9. câblage : essai-elevation tourne dans un espace réseau vide (unshare -n), jamais sur le réseau de l'hôte
awk '/^    essai-elevation\)/,/;;/' "$B" | grep -q 'x unshare -n sudo -u serveur-1 python3 banc/essai-elevation.py service'
v "P17S câblage : essai-elevation joué dans un espace réseau vide (unshare -n)" $?

echo "Bilan : $ok réussis, $ko échoués."
[ "$ko" = 0 ]
