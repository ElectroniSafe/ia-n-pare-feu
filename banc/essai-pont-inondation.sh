#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (P17R, 10/12/2026) : preuve-pays P3b, « première connexion perdue ».
# Passages 20261210-1150 et -1707 : la PREMIÈRE connexion Internet (.50) -> serveur 10.99.0.30:80, sans aucune règle
# pays, reste sans réponse 3 s ; la suivante passe. diag-P3.txt (1707) : le serveur n'avait rien émis depuis 8 min
# (src_vue : « expires 1m57s » sur 10 min), conntrack VIDE pour .50, 3 SYN de 60 octets comptés par la règle
# « Internet -> port caméras » (le SYN a été INONDÉ sur tous les ports du pont), 16 paquets mis en file (Suricata).
# Cause : la table d'adresses du pont oublie le serveur après 300 s de silence (ageing_time par défaut) ; le SYN
# suivant est inondé : le pont en fait des COPIES (skb_clone) qui partagent la même connexion suivie NON confirmée ;
# la file NFQUEUE (chaîne inspection -> Suricata) JETTE ces copies (noyau >= 6.11, « nf_queue: drop packets with
# cloned unconfirmed conntracks »). Rien n'arrive au serveur jusqu'à ce que la « Freebox » revérifie son voisin
# (ARP, ~5 s) et que le pont réapprenne le port du serveur.
# Reproduction : pont + br_netfilter + chaîne « inspection » du produit (queue ... bypass) + écouteur NFQUEUE minimal
# (Python, netlink brut, accepte tout). Correctif produit : bin/ianpf-pare-feu porte le vieillissement du pont à
# PONT_VIEILLISSEMENT (24 h) à chaque chargement ; la garde le remet s'il est retombé.
#   sudo bash banc/essai-pont-inondation.sh [dossier_des_sources]     (root requis ; 77 = SAUTÉ / non joué)
# Licence : GPL-3.0-or-later
set -u
ICI=${1:-$(cd "$(dirname "$0")/.." && pwd)}
[ "$(id -u)" = 0 ] || { echo "SAUTÉ (root requis) : pont, br_netfilter et NFQUEUE dans des espaces réseau jetables"; exit 77; }
for c in ip bridge nft python3; do command -v $c >/dev/null || { echo "NON JOUÉ : $c absent"; exit 77; }; done
modprobe br_netfilter 2>/dev/null; modprobe nfnetlink_queue 2>/dev/null
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK   $1"; else ko=$((ko+1)); echo "ECHEC $1${3:+ — $3}"; fi; }
P=ipi$$; B=$P-box; C=$P-fai; S=$P-srv; K=$P-cam; L=$P-pc
T=$(mktemp -d); FQ=""
fin() { [ -n "$FQ" ] && kill "$FQ" 2>/dev/null; for n in $B $C $S $K $L; do ip netns del "$n" 2>/dev/null; done; rm -rf "$T"; }
. "$(dirname "$0")/nettoyage-essai.sh"; essai_pieger fin   # P19 : EXIT, INT, TERM ; descendants tués
# IPv6 coupé : les annonces d'un lien neuf (DAD, sollicitations) feraient réapprendre le serveur au pont pendant
# l'essai (le serveur du banc, lui, était silencieux depuis 8 min)
for n in $B $C $S $K $L; do ip netns add "$n" || { echo "NON JOUÉ : ip netns impossible"; exit 77; }; ip -n "$n" link set lo up
  ip netns exec "$n" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1 2>/dev/null; done
ip -n $B link add br-rp type bridge
# ordre d'asservissement du banc (wan, cam, srv, puis rp-lan recréé en dernier) -> liste des ports du pont : lan,
# srv, cam (le noyau ajoute en tête) ; un paquet inondé part en CLONE vers lan et srv, l'ORIGINAL vers cam
for p in ${ESSAI_ORDRE:-wan cam srv lan}; do
  case $p in wan) n=$C ;; cam) n=$K ;; srv) n=$S ;; lan) n=$L ;; *) echo "NON JOUÉ : port $p inconnu"; exit 77 ;; esac
  ip link add rp-$p netns $B type veth peer name eth0 netns $n || { echo "NON JOUÉ : veth impossible"; exit 77; }
  ip -n $B link set rp-$p master br-rp; ip -n $B link set rp-$p up; ip -n $n link set eth0 up
done
ip -n $B link set br-rp up
ip -n $C addr add 10.99.0.254/24 dev eth0; ip -n $S addr add 10.99.0.30/24 dev eth0
ip -n $K addr add 10.99.0.20/24 dev eth0; ip -n $L addr add 10.99.0.10/24 dev eth0
ip netns exec $B sysctl -qw net.bridge.bridge-nf-call-iptables=1 2>/dev/null
[ "$(ip netns exec $B cat /proc/sys/net/bridge/bridge-nf-call-iptables 2>/dev/null)" = 1 ] || { echo "NON JOUÉ : br_netfilter absent"; exit 77; }
# la « Freebox » connaît déjà le serveur (entrée de voisin gardée, comme un routeur réel après 5 min de silence)
MSRV=$(ip -n $S -br link show eth0 | awk '{print $3}')
ip -n $C neigh replace 10.99.0.30 lladdr "$MSRV" dev eth0 nud permanent
ip -n $S neigh replace 10.99.0.254 lladdr "$(ip -n $C -br link show eth0 | awk '{print $3}')" dev eth0 nud permanent
# chaînes du produit (bin/ianpf-pare-feu) réduites à ce qui compte : suivi de connexion + inspection en file, bypass
ip netns exec $B nft -f - <<'NFT' || { echo "NON JOUÉ : nft refusé"; exit 77; }
table inet essai {
  chain filtre { type filter hook forward priority filter; policy accept; ct state established,related accept;
                 oifname "rp-cam" ip saddr != 10.99.0.254 counter drop; }
  chain inspection { type filter hook forward priority 10; policy accept; meta l4proto { tcp, udp, icmp } counter queue num 0 bypass; }
}
NFT
cat > "$T/fq.py" <<'PY'
# écouteur NFQUEUE minimal (netlink brut) : se lie à la file 0 et ACCEPTE tout paquet reçu (comme Suricata sans alerte)
import os, socket, struct, sys
s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12)          # NETLINK_NETFILTER
s.bind((0, 0))
def attr(t, d):
    a = struct.pack("=HH", 4 + len(d), t) + d
    return a + b"\0" * ((4 - len(a) % 4) % 4)
def msg(typ, payload, flags=1):
    corps = struct.pack("=BBH", 0, 0, socket.htons(0)) + payload      # nfgenmsg : AF_UNSPEC, v0, file 0
    return struct.pack("=IHHII", 16 + len(corps), (3 << 8) | typ, flags, 0, 0) + corps
s.send(msg(2, attr(1, struct.pack("!BxH", 1, socket.AF_INET))))      # CONFIG, CMD_BIND, AF_INET
s.send(msg(2, attr(2, struct.pack("!IB", 0xffff, 1))))               # CONFIG, PARAMS : copie des métadonnées
open(sys.argv[1], "w").write("pret\n")
while True:
    d = s.recv(65536)
    while len(d) >= 16:
        ln, typ = struct.unpack("=IH", d[:6])
        if typ == (3 << 8) | 0:                                       # NFQNL_MSG_PACKET
            i, pid, port = 20, 0, 0
            while i + 4 <= ln:
                al, at = struct.unpack("=HH", d[i:i + 4])
                if at & 0x7fff == 1:                                  # NFQA_PACKET_HDR -> id
                    pid = struct.unpack("!I", d[i + 4:i + 8])[0]
                elif at & 0x7fff == 8:                                # NFQA_IFINDEX_PHYSOUTDEV : port de sortie
                    port = struct.unpack("!I", d[i + 4:i + 8])[0]
                i += (al + 3) & ~3
            s.send(msg(1, attr(2, struct.pack("!II", 1, pid))))      # VERDICT : NF_ACCEPT
            with open(sys.argv[2], "a") as f: f.write("%d\n" % port)
        d = d[(ln + 3) & ~3:]
PY
ip netns exec $B python3 -I "$T/fq.py" "$T/pret" "$T/vus" </dev/null >/dev/null 2>&1 & FQ=$!
for _ in $(seq 1 30); do [ -s "$T/pret" ] && break; sleep 0.1; done
[ -s "$T/pret" ] || { echo "NON JOUÉ : écouteur NFQUEUE impossible"; exit 77; }
tcp() { ip netns exec $C python3 -c 'import socket
s=socket.socket(); s.settimeout(0.8)   # 0,8 s : le PREMIER SYN seul (renvoi à 1 s)
try: s.connect(("10.99.0.30",80)); print(0)
except ConnectionRefusedError: print(0)
except OSError: print(1)'; }
appris() { ip netns exec $B bridge fdb show br br-rp 2>/dev/null | grep -qi "^$MSRV dev rp-srv"; }
oublier() { ip netns exec $B bridge fdb del "$MSRV" dev rp-srv master 2>/dev/null; ! appris; }

# 1. serveur CONNU du pont (il vient de parler) : la première connexion passe
ip netns exec $S ping -c1 -W1 10.99.0.254 >/dev/null 2>&1
appris; a=$?; r=$(tcp)
v "témoin : serveur connu du pont (port appris) -> première connexion joignable" $([ $a = 0 ] && [ "$r" = 0 ]; echo $?) "appris=$a, connexion=$r"
# 2. serveur OUBLIÉ (vieillissement de 300 s écoulé) : le SYN est inondé, ses copies sont jetées par la file
oublier; a=$?; : > "$T/vus"; r=$(tcp); n=$(wc -l < "$T/vus")
ISRV=$(ip -n $B -o link show rp-srv | cut -d: -f1); ICAM=$(ip -n $B -o link show rp-cam | cut -d: -f1)
s=$(grep -cx "$ISRV" "$T/vus"); c=$(grep -cx "$ICAM" "$T/vus")
[ "${ESSAI_TRACE:-0}" = 1 ] && echo "TRACE ports: $(ip netns exec $B bridge link | awk '{print $2}' | tr '\n' ' ') file: $(while read -r i; do ip -n $B -o link | awk -F': ' -v i="$i" '$1==i{printf "%s ", $2}'; done < "$T/vus")"
# sur le banc, l'ORIGINAL (vers rp-cam) est en plus jeté par la règle « Internet -> port caméras » (compteur 3 x 60 o)
v "cause : serveur oublié par le pont + file NFQUEUE -> première connexion PERDUE (SYN inondé, clones jetés par la file)" \
  $([ $a = 0 ] && [ "$r" = 1 ] && [ "$s" = 0 ] && [ "$c" -ge 1 ]; echo $?) \
  "oublié=$a, connexion=$r (1 attendu), copies vers rp-srv remises à la file=$s (0 attendu), vers rp-cam (original)=$c (>= 1)"
# 2b. le serveur parle, le pont le réapprend : la connexion suivante passe (« joignable à l'essai 2 » du banc)
ip netns exec $S ping -c1 -W1 10.99.0.254 >/dev/null 2>&1; appris; a=$?; r=$(tcp)
v "réapprentissage : le serveur a parlé -> connexion suivante joignable" $([ $a = 0 ] && [ "$r" = 0 ]; echo $?) "appris=$a, connexion=$r"
# 3. même oubli, file SANS écouteur (bypass) : le SYN inondé passe -> c'est bien la mise en file des copies qui jette
kill $FQ 2>/dev/null; wait $FQ 2>/dev/null; FQ=""
oublier; a=$?; r=$(tcp)
v "contre-essai : même oubli, file sans écouteur (bypass) -> joignable (la perte vient de la file NFQUEUE)" \
  $([ $a = 0 ] && [ "$r" = 0 ]; echo $?) "oublié=$a, connexion=$r"

# 4. correctif produit : ianpf-pare-feu porte le vieillissement du pont à 24 h (et la garde le remet)
F=$ICI/bin/ianpf-pare-feu; G=$ICI/bin/ianpf-inspection-garde
grep -q '^PONT_VIEILLISSEMENT=86400' "$F" && grep -q 'type bridge ageing_time' "$F" && grep -q 'type bridge ageing_time' "$G"
v "produit : vieillissement du pont posé au chargement (ianpf-pare-feu) et remis par la garde" $?
# la commande EXACTE du produit, appliquée au pont de l'essai, puis relue (unité : centièmes de seconde)
# (16/12 : la ligne commence par une garde « pont présent ? && » : on prend la commande à partir de « X ip link set »)
CMD=$(grep -m1 'type bridge ageing_time' "$F" | grep -o 'X ip link set dev .*' | sed -e 's/ *||.*$//' -e 's/ 2>.*$//')
( X() { ip netns exec $B "$@"; }; PONT=br-rp; PONT_VIEILLISSEMENT=86400; eval "$CMD" )
lu=$(ip -n $B -d link show br-rp | grep -o 'ageing_time [0-9]*' | awk '{print $2}')
v "produit : commande appliquée au pont d'essai -> ageing_time = 8640000 (24 h ; 30000 avant)" $([ "$lu" = 8640000 ]; echo $?) "lu=$lu, commande=$CMD"
echo "Bilan : $ok réussis, $ko échoués."
[ "$ko" = 0 ]
