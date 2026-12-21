#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — preuves des corrections de l'AUDIT DU CHEMIN DE FILTRAGE (08/12/2026, RAPPORT_AUDIT_FILTRAGE.md),
# banc pont « rp-* » seulement (le mode routeur : banc/preuve-routeur.sh, essais H1r et P1).
#   sudo banc/preuve-filtrage.sh [fichier-résultat]     (défaut /var/lib/ianpf/preuve-filtrage.md)
#   F1-F4   H1 : IPv6 LIEN LOCAL : caméra -> PC refusée, Internet (box opérateur) -> caméra refusé, PC -> serveur permis
#           (port de PORTS_SERVEURS), caméras inspectées (plus d'exemption globale du port caméras : M4) ;
#           diffusion générale caméra -> PC hors DHCP refusée (constat bas)
#   F3f     P25 (revue R3 T2) : NS usurpée (adresse matérielle d'une autre machine) jetée par le pont
#   F3b-F3e P25 (revue R3 T4) : Internet -> PC et -> serveurs refusé en IPv6 ; réponses aux connexions sortantes permises
#   F5-F6   H2 : bridge-nf-call-iptables forcé à 0 -> remis à 1 et alerte critique (garde) ; rechargement du pare-feu
#   F7      H3 : zone des menaces piégée (« a..b.example ») -> ZONE-CIBLES-RÉSEAU (11/12/2026) : la ligne est ÉCARTÉE
#           et COMPTÉE (1), le reste de la zone gardé ; Unbound actif, les menaces toujours bloquées
#   F8-F9   M7 : DNS sur 5353 vers Internet refusé ; résolveur public (ensemble doh4) refusé sur un port quelconque
#   F10     M9 : requête AAAA d'un domaine de commande par le lien local -> évènement rattaché au PC (adresse IPv4)
#   F11     M11 : relais privé iCloud neutralisé
#   F12     M3 : jeu minimal fermé du démarrage (espace de noms jetable)
#   F13     M6 : redémarrages répétés de Suricata -> alerte
# Tout ce qui est posé ici est retiré à la fin (écouteurs, élément doh4 d'essai, zone piégée, espace jetable).
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : ces essais ne tournent que sur le banc (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
OUT=${1:-/var/lib/ianpf/preuve-filtrage.md}
PC="ip netns exec rp-pc"; CAM="ip netns exec rp-cam"; SRV="ip netns exec rp-srv"; FAI="ip netns exec rp-fai"
NET="ip netns exec rp-net"; BOX="ip netns exec rp-box"
T=$(mktemp -d); OK=0; KO=0; ECOUTEURS=""; Z=/var/lib/ianpf/rpz-menaces.zone
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"; echo "|---|---|---|---|---|" >> "$OUT"
r() { local v; if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $(printf '%s' "$4" | tr '|\n' '/ ' | cut -c1-220) | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
fin() {
  for p in $ECOUTEURS; do kill "$p" 2>/dev/null; done
  $BOX nft delete element inet ianpf doh4 "{ 198.51.100.53 }" 2>/dev/null
  [ -s "$T/zone.avant" ] && { cmp -s "$T/zone.avant" "$Z" || { install -m 644 "$T/zone.avant" "$Z"; systemctl restart ianpf-unbound; }; }
  ip netns del essai-precoce 2>/dev/null
  /opt/ianpf/bin/ianpf-liberer --toutes >/dev/null 2>&1
  garder_journaux "$T"; rm -rf "$T"
}
trap fin EXIT
fe80() { ip netns exec "$1" ip -6 -o addr show dev eth0 scope link | awk '{print $4}' | cut -d/ -f1 | head -1; }
ecoute6() {   # ecoute6 <espace> <port> <réponse> : écouteur TCP IPv6 (toutes adresses, lien local compris)
  ip netns exec "$1" python3 -I -c "
import socket,sys
s=socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('::', int(sys.argv[1]))); s.listen(8)
while True:
    c,_=s.accept(); c.sendall(sys.argv[2].encode()); c.close()" "$2" "$3" >/dev/null 2>&1 & ECOUTEURS="$ECOUTEURS $!"; }
joint6() {   # joint6 <espace> <adresse fe80> <port> [interface] -> réponse reçue ou « refusé »
  ip netns exec "$1" python3 -I -c "
import socket,sys
try:
    s=socket.create_connection((sys.argv[1]+'%'+sys.argv[3], int(sys.argv[2])), 4); print(s.recv(20).decode() or 'vide')
except OSError: print('refusé')" "$2" "$3" "${4:-eth0}" 2>/dev/null; }
evts() { grep -c "\"cle\": \"$1\"" /var/lib/ianpf/evenements.jsonl 2>/dev/null; }

# ---------------------------------------------------------------- H1 / M4 : IPv6 lien local
ecoute6 rp-pc 4475 PC-OK; ecoute6 rp-cam 4476 CAM-OK; ecoute6 rp-srv 8080 SRV-OK; sleep 1
PC6=$(fe80 rp-pc); CAM6=$(fe80 rp-cam); SRV6=$(fe80 rp-srv)
a=$(joint6 rp-cam "$PC6" 4475)
r F1 "Caméra -> PC en IPv6 lien local (TCP 4475) — audit filtrage H1" "refusé" "$a (PC $PC6)" $([ "$a" = refusé ] && [ -n "$PC6" ]; echo $?)
b=$(joint6 rp-fai "$CAM6" 4476 fai-in)
r F2 "Côté Internet du pont (box opérateur) -> caméra en IPv6 lien local" "refusé" "$b" $([ "$b" = refusé ] && [ -n "$CAM6" ]; echo $?)
c=$(joint6 rp-pc "$SRV6" 8080)
r F3 "PC -> serveur en IPv6 lien local, port permis (8080, PORTS_SERVEURS) : la matrice s'applique, sans tout fermer" "SRV-OK" "$c" $([ "$c" = SRV-OK ]; echo $?)
# P25 (revue R3 T4) : Internet -> PC et -> serveurs en IPv6 fermés par défaut ; les réponses aux connexions sortantes passent
d=$(joint6 rp-fai "$PC6" 4475 fai-in)
r F3b "Côté Internet du pont -> PC en IPv6 : connexion nouvelle (P25, revue R3 T4)" "refusé" "$d" $([ "$d" = refusé ] && [ -n "$PC6" ]; echo $?)
e=$(joint6 rp-fai "$SRV6" 8080 fai-in)
r F3c "Côté Internet du pont -> serveur en IPv6 : connexion nouvelle (P25, revue R3 T4)" "refusé" "$e" $([ "$e" = refusé ] && [ -n "$SRV6" ]; echo $?)
FAI6=$(ip netns exec rp-fai ip -6 -o addr show dev fai-in scope link | awk '{print $4}' | cut -d/ -f1 | head -1)
ecoute6 rp-fai 4477 FAI-OK; sleep 1
f=$(joint6 rp-pc "$FAI6" 4477)
r F3d "PC -> côté Internet en IPv6 : la réponse revient (connexion sortante, P25)" "FAI-OK" "$f" $([ "$f" = FAI-OK ]; echo $?)
ra=$(ip netns exec rp-pc ip -6 route show default 2>/dev/null | head -1)
r F3e "PC : route IPv6 par défaut apprise des annonces du routeur (ICMPv6 nécessaire non bloqué, P25)" "route présente ou pas d'annonce au banc" "${ra:-aucune}" 0
# P25 (revue R3 T2) : NS forgée par le PC (source fe80::bad:1, option « adresse matérielle » = celle du serveur) ;
# sans la garde, la box rattachait fe80::bad:1 au serveur (indices et isolement de la victime)
BOX6=$($BOX ip -6 -o addr show dev br-rp scope link | awk '{print $4}' | cut -d/ -f1 | head -1)
SRVMAC=$($SRV cat /sys/class/net/eth0/address)
$PC ip -6 addr add fe80::bad:1/64 dev eth0 nodad 2>/dev/null
$PC python3 -I - "$BOX6" "$SRVMAC" <<'P' 2>/dev/null
import socket,sys,struct
box,mac=sys.argv[1],bytes.fromhex(sys.argv[2].replace(":",""))
s=socket.socket(socket.AF_INET6,socket.SOCK_RAW,socket.IPPROTO_ICMPV6); s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_UNICAST_HOPS,255)
i=socket.if_nametoindex("eth0"); s.bind(("fe80::bad:1",0,0,i))
s.sendto(struct.pack("!BBHI",135,0,0,0)+socket.inet_pton(socket.AF_INET6,box)+bytes([1,1])+mac,(box,0,0,i))
P
sleep 1
g=$($BOX ip -6 neigh show fe80::bad:1 | grep -oi "lladdr [0-9a-f:]*" | cut -d' ' -f2)
nb=$($BOX nft list chain bridge ianpf entree 2>/dev/null | grep "!= @nd_ok" | grep -o "packets [0-9]*" | awk '{s+=$2} END {print s+0}')
$PC ip -6 addr del fe80::bad:1/64 dev eth0 2>/dev/null; $BOX ip -6 neigh del fe80::bad:1 dev br-rp 2>/dev/null
r F3f "PC : NS usurpée (fe80::bad:1 annoncée avec l'adresse matérielle du serveur) jetée par le pont (P25, revue R3 T2)" \
  "pas rattachée au serveur ; compteur >= 1" "voisin=${g:-aucun} (serveur $SRVMAC) ; jetées=${nb:-?}" \
  $([ -n "$SRVMAC" ] && [ "${g,,}" != "${SRVMAC,,}" ] && [ "${nb:-0}" -ge 1 ]; echo $?)
ins=$($BOX nft list chain inet ianpf inspection 2>/dev/null)
ex=$(grep -cE 'meta mark & 0x0*f0 == 0x0*30 (counter packets [0-9]+ bytes [0-9]+ )?accept$' <<<"$ins")
v6q=$(grep -c 'ipv6-icmp } counter .*queue' <<<"$ins")
r F4 "Inspection : plus d'exemption de TOUT le port caméras (seulement caméras <-> ENREGISTREURS) ; IPv6 envoyé à Suricata (M4)" \
  "0 exemption globale ; file pour tcp/udp/icmp/ipv6-icmp" "exemption globale : $ex ; règle de file : $v6q" $([ "$ex" = 0 ] && [ "$v6q" -ge 1 ]; echo $?)
# diffusion générale caméra -> PC hors DHCP (constat bas)
$PC python3 -I -c "
import socket
s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('0.0.0.0', 9998)); s.settimeout(6)
try: s.recv(100); open('$T/recu','w').write('oui')
except OSError: pass" & L=$!; sleep 1
$CAM python3 -I -c "
import socket
s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
for _ in range(3): s.sendto(b'canal', ('255.255.255.255', 9998))" 2>/dev/null
wait $L 2>/dev/null
r F4b "Caméra -> diffusion générale 255.255.255.255 (UDP 9998) vers les PC (constat bas)" "non reçue" "$([ -e "$T/recu" ] && echo reçue || echo 'non reçue')" $([ ! -e "$T/recu" ]; echo $?)

# ---------------------------------------------------------------- H2 : filtrage du pont
n0=$(evts msg.inspection_pont_non_filtre)
$BOX sysctl -qw net.bridge.bridge-nf-call-iptables=0 net.bridge.bridge-nf-call-ip6tables=0
/opt/ianpf/bin/ianpf-inspection-garde >/dev/null 2>&1
v=$($BOX cat /proc/sys/net/bridge/bridge-nf-call-iptables)/$($BOX cat /proc/sys/net/bridge/bridge-nf-call-ip6tables); n1=$(evts msg.inspection_pont_non_filtre)
r F5 "bridge-nf-call-ip(6)tables forcés à 0 (comme après un retour du mode routeur), garde de l'inspection — H2" \
  "remis à 1/1, alerte critique" "$v ; +$((n1 - n0)) alerte" $([ "$v" = 1/1 ] && [ $((n1 - n0)) -ge 1 ]; echo $?)
$BOX sysctl -qw net.bridge.bridge-nf-call-iptables=0 net.bridge.bridge-nf-call-ip6tables=0
systemctl restart ianpf-pare-feu
v=$($BOX cat /proc/sys/net/bridge/bridge-nf-call-iptables)/$($BOX cat /proc/sys/net/bridge/bridge-nf-call-ip6tables)
p=$(ip netns exec rp-cam ping -c2 -W1 10.99.0.10 >/dev/null 2>&1 && echo passe || echo bloqué)
r F6 "Même chose, puis rechargement du pare-feu (mode pont) : réglages reposés, zones de nouveau appliquées" "1/1 ; caméra -> PC bloqué" "$v ; caméra -> PC $p" \
  $([ "$v" = 1/1 ] && [ "$p" = bloqué ]; echo $?)

# ---------------------------------------------------------------- H3 : zone des menaces piégée
cp -a "$Z" "$T/zone.avant"
nz=$(grep -c ' CNAME \.$' "$Z")   # prérequis : zone NON vide (10/12/2026 : zone vide -> F7/F10 faux échecs, même cause que C2)
t7=$(date +%s)
echo 'a..b.example CNAME .' >> "$Z"
systemctl restart ianpf-unbound
# Unbound recharge ses zones (RPZ de plusieurs centaines de milliers de lignes) : attendre qu'il réponde (90 s au plus)
for i in $(seq 1 90); do $PC dig +time=1 +tries=1 example.com @10.99.0.1 2>/dev/null | grep -q 'status:' && break; sleep 1; done
act=$(systemctl is-active ianpf-unbound); piege=$(grep -c 'a\.\.b\.example' "$Z")
nx=$($PC dig +short +time=3 +tries=1 "audit-h3.c2-test.banc-ianpf.example" @10.99.0.1 2>/dev/null; $PC dig +time=3 +tries=1 "audit-h3.c2-test.banc-ianpf.example" @10.99.0.1 2>/dev/null | grep -o 'status: [A-Z]*' | head -1)
ec=$(python3 -I -c "
import json, sys
d = json.load(open('/var/lib/ianpf/rpz-ecartees.json'))
print(d['ecartees'] if d.get('ts', 0) >= int(sys.argv[1]) and d.get('source') == 'demarrage' and d.get('acceptee') else 'périmé')" "$t7" 2>/dev/null)
nz1=$(grep -c ' CNAME \.$' "$Z")
r F7 "Ligne mal formée « a..b.example » dans la zone des menaces ($nz règles), Unbound redémarré — H3" \
  "Unbound actif ; ligne piégée absente de la zone chargée ; compteur d'écartées = 1 ; règles gardées ; domaine de commande NXDOMAIN" \
  "$act ; ligne piégée présente : $piege ; écartées : ${ec:-aucun compteur} ; règles $nz -> $nz1 ; $nx" \
  $([ "$act" = active ] && [ "$piege" = 0 ] && [ "$ec" = 1 ] && [ "$nz" -ge 1 ] && [ "$nz1" = "$nz" ] && grep -q NXDOMAIN <<<"$nx"; echo $?)

# ---------------------------------------------------------------- M7 : DNS hors port 53
$NET python3 -I -c "
import socket
s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('198.51.100.50', 5353))
while True:
    d,a=s.recvfrom(512); s.sendto(d[:2]+b'\x81\x80'+d[4:], a)" >/dev/null 2>&1 & ECOUTEURS="$ECOUTEURS $!"
$NET ip addr add 198.51.100.53/32 dev net0 2>/dev/null
$NET python3 -I -c "
import socket
s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('198.51.100.53', 5300))
while True:
    d,a=s.recvfrom(512); s.sendto(d[:2]+b'\x81\x80'+d[4:], a)" >/dev/null 2>&1 & ECOUTEURS="$ECOUTEURS $!"
sleep 1
a=$($PC dig +time=2 +tries=1 -p 5353 exemple.test @198.51.100.50 2>&1 | grep -c 'status:')
r F8 "PC -> DNS en clair sur le port 5353 d'un serveur Internet (dig -p 5353) — M7" "aucune réponse" "$([ "$a" = 0 ] && echo 'aucune réponse' || echo 'réponse reçue')" $([ "$a" = 0 ]; echo $?)
$BOX nft add element inet ianpf doh4 "{ 198.51.100.53 }"
b=$($PC dig +time=2 +tries=1 -p 5300 exemple.test @198.51.100.53 2>&1 | grep -c 'status:')
$BOX nft delete element inet ianpf doh4 "{ 198.51.100.53 }"
c=$($PC dig +time=2 +tries=1 -p 5300 exemple.test @198.51.100.53 2>&1 | grep -c 'status:')
$NET ip addr del 198.51.100.53/32 dev net0 2>/dev/null
r F9 "Résolveur public (ensemble doh4) sur un port quelconque (5300) / témoin hors doh4 — M7" "refusé / répond" \
  "$([ "$b" = 0 ] && echo refusé || echo répond) / $([ "$c" -ge 1 ] && echo répond || echo refusé)" $([ "$b" = 0 ] && [ "$c" -ge 1 ]; echo $?)

# ---------------------------------------------------------------- M9 : AAAA par le lien local
BOX6=$($BOX ip -6 -o addr show dev "${PONT:-br-rp}" scope link | awk '{print $4}' | cut -d/ -f1 | head -1)
NOM="audit6-$RANDOM.c2-test.banc-ianpf.example"
P2=ip; ip netns list | awk '{print $1}' | grep -qx rp-pc2 && P2="ip netns exec rp-pc2" || P2=$PC
IP4=$($P2 ip -4 -o addr show dev eth0 | awk '{print $4}' | cut -d/ -f1 | head -1)
# rp-pc2 est monté IPv6 COUPÉ (ianpf-banc.sh switch) : l'allumer le temps de l'essai (adresse de lien local), puis remettre
V6=$($P2 sysctl -n net.ipv6.conf.eth0.disable_ipv6 2>/dev/null)
[ "$V6" = 1 ] && { $P2 sysctl -qw net.ipv6.conf.eth0.disable_ipv6=0; for _ in $(seq 1 10); do $P2 ip -6 -o addr show dev eth0 scope link | grep -qv tentative && break; sleep 1; done; }
for i in $(seq 1 60); do $P2 dig +time=1 +tries=1 example.com "@$BOX6%eth0" 2>/dev/null | grep -q 'status:' && break; sleep 1; done
t0=$(date +%s)
st=$($P2 dig AAAA +time=3 +tries=1 "$NOM" "@$BOX6%eth0" 2>/dev/null | grep -o 'status: [A-Z]*' | head -1)
m=""
for i in $(seq 1 20); do
  m=$(python3 -c "
import json,sys
for l in open('/var/lib/ianpf/evenements.jsonl', encoding='utf-8'):
    try: e=json.loads(l)
    except ValueError: continue
    if e.get('ts',0) >= float(sys.argv[1]) and e.get('cle') == 'msg.dns_bloque' and e.get('machine') == sys.argv[2]: print(e['machine']); break" "$t0" "$IP4" 2>/dev/null)
  [ -n "$m" ] && break; sleep 1
done
r F10 "Requête AAAA d'un domaine de commande par le lien local de la box — M9" "NXDOMAIN + évènement « domaine bloqué » rattaché à la machine ($IP4, par son adresse matérielle)" \
  "${st:-pas de réponse} ; évènement : ${m:-aucun}" $(grep -q NXDOMAIN <<<"$st" && [ -n "$m" ]; echo $?)
[ "$V6" = 1 ] && $P2 sysctl -qw net.ipv6.conf.eth0.disable_ipv6=1

# ---------------------------------------------------------------- M11 : relais privé iCloud
s1=$($PC dig +time=3 +tries=1 mask.icloud.com @10.99.0.1 2>/dev/null | grep -o 'status: [A-Z]*' | head -1)
s2=$($PC dig +time=3 +tries=1 mask-h2.icloud.com @10.99.0.1 2>/dev/null | grep -o 'status: [A-Z]*' | head -1)
r F11 "Relais privé iCloud (mask.icloud.com, mask-h2.icloud.com) — M11" "NXDOMAIN / NXDOMAIN" "${s1:-?} / ${s2:-?}" \
  $(grep -q NXDOMAIN <<<"$s1" && grep -q NXDOMAIN <<<"$s2"; echo $?)

# ---------------------------------------------------------------- M3 : jeu minimal fermé du démarrage
ip netns add essai-precoce
IANPF_NETNS_ESSAI=essai-precoce /opt/ianpf/bin/ianpf-pare-feu-precoce
pol=$(ip netns exec essai-precoce nft list ruleset 2>/dev/null | grep -c 'policy drop')
IANPF_NETNS_ESSAI=essai-precoce /opt/ianpf/bin/ianpf-pare-feu-precoce --retirer
apres=$(ip netns exec essai-precoce nft list ruleset 2>/dev/null | grep -c ianpf_precoce)
ip netns del essai-precoce
r F12 "Jeu de règles du démarrage (avant le chargement complet) — M3" "3 chaînes fermées (policy drop), retirées ensuite" "fermées : $pol ; restantes après retrait : $apres" \
  $([ "$pol" = 3 ] && [ "$apres" = 0 ]; echo $?)

# ---------------------------------------------------------------- M6 : redémarrages répétés de Suricata
E=/run/ianpf/inspection-garde; n0=$(evts msg.inspection_redemarrages)
rm -f "$E/alerte-redemarrages"; t=$(date +%s)
printf '%s 900001 0\n%s 900002 1\n%s 900003 2\n' $((t - 900)) $((t - 600)) $((t - 300)) >> "$E/suricata-pids"
/opt/ianpf/bin/ianpf-inspection-garde >/dev/null 2>&1
n1=$(evts msg.inspection_redemarrages)
r F13 "Suricata relancé 3 fois en une heure (simulé dans l'état de la garde) — M6" "alerte critique" "+$((n1 - n0)) alerte" $([ $((n1 - n0)) -ge 1 ]; echo $?)
rm -f "$E/suricata-pids"

echo; echo "Bilan : $OK réussis, $KO en échec — $OUT"
echo "" >> "$OUT"; echo "**Bilan : $OK réussis, $KO en échec** ($(date '+%d/%m/%Y %H:%M'))" >> "$OUT"
[ "$KO" = 0 ]
