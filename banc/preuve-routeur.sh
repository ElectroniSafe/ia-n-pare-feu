#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — preuves du MODE ROUTEUR sur le banc séparé « rt-* » (banc/banc-routeur.sh up).
# Adresses par zone, Internet par zone (NAT), matrice (autorisé / bloqué / seulement des services),
# VLAN, anti-usurpation (zone, Internet, ARP, DHCP), DNS forcé, Suricata sur le trafic routé, isolement,
# bascule double accès Internet, retour automatique d'une configuration cassée, banc « pont » intact.
# Ne touche jamais au banc pont : ses propres preuves restent banc/preuves.sh (à relancer à part).
#   banc/preuve-routeur.sh [fichier.md]      (défaut /var/lib/ianpf/banc-routeur/preuves-routeur.md)
# Licence : GPL-3.0-or-later
set -u
grep -Eq '^MODE="?banc"?$' /etc/ianpf/ianpf.conf 2>/dev/null || { echo "Refusé : banc seulement (MODE=banc)." >&2; exit 1; }
D=/etc/ianpf/banc-routeur
V=/var/lib/ianpf/banc-routeur
export IANPF_CONF=$D/ianpf.conf IANPF_RESEAU=$D/reseau.json IANPF_SERVICES=/opt/ianpf/etc-modeles/services.json \
       IANPF_ETAT_DIR=$V IANPF_INVENTAIRE=$V/inventaire.json IANPF_LOG_PREFIXE=rtbanc- \
       IANPF_UNITE_DNS=ianpf-banc-routeur-dns-essai
ip netns list 2>/dev/null | awk '{print $1}' | grep -qx rt-box || { echo "Banc routeur non monté : banc/banc-routeur.sh up" >&2; exit 1; }
OUT=${1:-$V/preuves-routeur.md}
BOX="ip netns exec rt-box"; Z1="ip netns exec rt-z1"; Z2="ip netns exec rt-z2"; Z3="ip netns exec rt-z3"
Z4="ip netns exec rt-z4"; FAI1="ip netns exec rt-fai1"
OK=0; KO=0
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"
echo "|---|---|---|---|---|" >> "$OUT"
r() { if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $4 | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
info() { echo "| $1 | $2 | $3 | $4 | ℹ️ |" >> "$OUT"; echo "ℹ️  $1 $2 → $4"; }
# paquets comptés par les règles d'une chaîne de rt-box contenant un texte (somme des lignes)
cpt() { $BOX nft list chain "$1" ianpf "$2" 2>/dev/null | grep -F -- "$3" | grep -o 'packets [0-9]*' | awk '{s+=$2} END {print s+0}'; }
site() { ip netns exec "$1" curl -s -m "${2:-4}" http://203.0.113.80/ 2>/dev/null; }
http() { local c; c=$(ip netns exec "$1" curl -s -m 3 -o /dev/null -w '%{http_code}' "http://$2/" 2>/dev/null); echo "${c:-000}"; }
usurper() {   # usurper <espace> <source falsifiée> <destination> : 3 paquets UDP à adresse source falsifiée
  ip netns exec "$1" python3 - "$2" "$3" <<'PY' 2>/dev/null
import socket, struct, sys
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
src, dst = socket.inet_aton(sys.argv[1]), socket.inet_aton(sys.argv[2])
for i in range(3):
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28, 4000 + i, 0, 64, 17, 0, src, dst)
    s.sendto(ip + struct.pack("!HHHH", 40000 + i, 9, 8, 0), (sys.argv[2], 0))
PY
}
etat_rt() { python3 -c "import json,sys;e=json.load(open('$V/etat.json'))['isolees'].get(sys.argv[1]);print('non' if not e else 'oui')" "$1" 2>/dev/null || echo non; }
commun_rt() {   # commun_rt isoler|liberer <ip> : vraie fonction de ianpf_commun, état et journal du banc routeur
  python3 - "$1" "$2" <<'PY'
import contextlib, os, sys
sys.path.insert(0, "/opt/ianpf/agent")
import ianpf_commun as C
d = os.environ["IANPF_ETAT_DIR"]
C.ETAT, C.EVTS, C.VERROU = d + "/etat.json", d + "/evenements.jsonl", d + "/.verrou"
with contextlib.redirect_stdout(sys.stderr):   # C.evenement imprime la ligne du journal : pas dans le résultat
    if sys.argv[1] == "isoler":   # même appel que le bouton « Isoler » de l'interface (ianpf_action.a_isoler)
        r = C.isoler(sys.argv[2], "msg.isolee_main", "isolement-manuel", auteur="administrateur")
    else:
        r = C.liberer(sys.argv[2], auteur="administrateur")
print("oui" if r else "non")
PY
}
attendre_site() {   # attendre_site <attendu> <secondes> -> délai en secondes, ou vide
  local t0=$SECONDS c
  while [ $((SECONDS - t0)) -lt "$2" ]; do
    c=$(site rt-z1 2)
    [ "$c" = "$1" ] && { echo $((SECONDS - t0)); return 0; }
    sleep 1
  done
  return 1
}
$BOX conntrack -F >/dev/null 2>&1

# --- R. préalables
n=$($BOX nft list chain inet ianpf nat_sortie 2>/dev/null | grep -c masquerade)
v=$($BOX nft list chain inet ianpf filtre 2>/dev/null | grep -c 'vmap')
r R1 "Pare-feu du mode routeur chargé (rt-box)" "NAT + matrice en place" "$n traduction(s), $v matrice" $([ "$n" -ge 1 ] && [ "$v" -ge 1 ]; echo $?)
f1=$($BOX cat /proc/sys/net/ipv4/conf/br-pc/forwarding 2>/dev/null); f2=$($BOX cat /proc/sys/net/ipv4/conf/lo/forwarding 2>/dev/null)
f3=$($BOX cat /proc/sys/net/ipv4/conf/rt-p3/forwarding 2>/dev/null)
r R2 "Routage limité aux zones et aux accès Internet" "br-pc=1 ; lo=0 ; port brut rt-p3=0" "br-pc=$f1 ; lo=$f2 ; rt-p3=$f3" $([ "$f1" = 1 ] && [ "$f2" = 0 ] && [ "$f3" = 0 ]; echo $?)

# --- A. adresses (fixes côté clients : le DHCP est une autre brique)
ok=0
for s in rt-z1:10.71.1.1 rt-z2:10.71.2.1 rt-z3:10.71.3.1 rt-z4:10.71.4.1; do
  ip netns exec "${s%%:*}" ping -c1 -W1 "${s#*:}" >/dev/null 2>&1 && ok=$((ok+1))
done
r A1 "Chaque zone joint la box (sa passerelle), VLAN compris" "4/4" "$ok/4" $([ "$ok" = 4 ]; echo $?)

# --- B. interrupteur « Accès Internet » par zone + traduction d'adresse
c=$(site rt-z1); r B1 "PC (Internet oui) → site" "page reçue, vue depuis l'adresse de wan1" "${c:-rien}" $([ "$c" = client=192.0.2.2 ]; echo $?)
c=$(site rt-z2); r B2 "Caméra (Internet NON) → site" "bloqué" "${c:-bloqué}" $([ -z "$c" ]; echo $?)
c=$(site rt-z3); r B3 "Serveur (VLAN 30, Internet oui) → site" "page reçue" "${c:-rien}" $([ "$c" = client=192.0.2.2 ]; echo $?)
c=$(site rt-z4); r B4 "Invité (VLAN 40, Internet oui) → site" "page reçue" "${c:-rien}" $([ "$c" = client=192.0.2.2 ]; echo $?)

# --- C. matrice entre zones
c=$(http rt-z1 10.71.2.20:8080); r C1 "PC → caméra (« autorise »)" "permis" "HTTP $c" $([ "$c" = 200 ]; echo $?)
c=$(http rt-z1 10.71.3.30:80);   r C2 "PC → serveur port 80 (service « web »)" "permis" "HTTP $c" $([ "$c" = 200 ]; echo $?)
c=$(http rt-z1 10.71.3.30:5000); r C3 "PC → serveur port 5000 (hors services)" "bloqué" "HTTP $c" $([ "$c" = 000 ]; echo $?)
p=$($Z1 ping -c2 -W1 10.71.3.30 >/dev/null 2>&1; echo $?)
r C4 "PC → serveur, ping (liste de services : ping permis)" "permis" "$([ $p = 0 ] && echo répond || echo bloqué)" $p
c=$(http rt-z3 10.71.1.10:8080); r C5 "Serveur → PC (« bloque »)" "bloqué" "HTTP $c" $([ "$c" = 000 ]; echo $?)
c=$(http rt-z2 10.71.3.30:554);  r C6 "Caméra → serveur port 554 (service « enregistreur »)" "permis" "HTTP $c" $([ "$c" = 200 ]; echo $?)
c=$(http rt-z2 10.71.1.10:8080); r C7 "Caméra → PC (paire absente de la matrice)" "bloqué" "HTTP $c" $([ "$c" = 000 ]; echo $?)

# --- D. VLAN
c=$(http rt-z4 10.71.3.30:80); r D1 "Invité (VLAN 40) → serveur (VLAN 30)" "bloqué" "HTTP $c" $([ "$c" = 000 ]; echo $?)
a=$(cpt bridge entree 'ether type { 8021q, 8021ad }'); [ "$a" = 0 ] && a=$(cpt bridge entree 'ether type { 0x8100, 0x88a8 }')
ip netns exec rt-sw3 python3 - <<'PY' 2>/dev/null
import socket, struct
def cs(b):
    if len(b) % 2:
        b += b"\0"
    t = sum(struct.unpack("!%dH" % (len(b) // 2), b)); t = (t >> 16) + (t & 0xffff); t += t >> 16
    return (~t) & 0xffff
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind(("s3-box", 0))
icmp = struct.pack("!BBHHH", 8, 0, 0, 1, 1) + b"ianpf"
icmp = icmp[:2] + struct.pack("!H", cs(icmp)) + icmp[4:]
ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp), 1, 0, 64, 1, 0, socket.inet_aton("10.71.4.40"), socket.inet_aton("10.71.3.30"))
ip = ip[:10] + struct.pack("!H", cs(ip)) + ip[12:]
# saut de VLAN : étiquette extérieure 40 (invités), intérieure 30 (serveurs)
trame = b"\xff" * 6 + b"\x02\x00\x00\x00\x00\x44" + struct.pack("!HHHHH", 0x8100, 40, 0x8100, 30, 0x0800) + ip + icmp
for _ in range(3):
    s.send(trame)
PY
sleep 1
b=$(cpt bridge entree 'ether type { 8021q, 8021ad }'); [ "$b" = 0 ] && b=$(cpt bridge entree 'ether type { 0x8100, 0x88a8 }')
r D2 "Saut de VLAN (double étiquette 40 puis 30) sur le lien du commutateur" "trames jetées par la box" "$((b - a)) trame(s) jetée(s)" $([ $((b - a)) -ge 3 ]; echo $?)
a=$(cpt bridge entree 'iifname "rt-p3.40" ip saddr !=')
usurper rt-z4 10.71.3.99 203.0.113.80; sleep 1
b=$(cpt bridge entree 'iifname "rt-p3.40" ip saddr !=')
r D3 "Invité se fait passer pour une adresse du VLAN serveurs" "jeté (adresse hors de sa zone)" "$((b - a)) paquet(s) jeté(s)" $([ $((b - a)) -ge 3 ]; echo $?)

# --- E. anti-usurpation et gardes
a=$(cpt bridge entree 'iifname "rt-p1" ip saddr !=')
usurper rt-z1 10.71.2.20 203.0.113.80; sleep 1
b=$(cpt bridge entree 'iifname "rt-p1" ip saddr !=')
r E1 "PC envoie des paquets « venant de la caméra »" "jetés (adresse hors de la zone PC)" "$((b - a)) paquet(s) jeté(s)" $([ $((b - a)) -ge 3 ]; echo $?)
$FAI1 ip route replace 10.71.0.0/16 via 192.0.2.2
a=$(cpt inet filtre 'usurpation : adresse intérieure venue')   # ligne journalisée (jette sous le débit) + ligne au-delà
usurper rt-fai1 10.71.1.10 10.71.3.30; sleep 1
b=$(cpt inet filtre 'usurpation : adresse intérieure venue')
$FAI1 ip route del 10.71.0.0/16 via 192.0.2.2 2>/dev/null
r E2 "Depuis Internet, paquets à adresse source d'une zone" "jetés à l'entrée" "$((b - a)) paquet(s) jeté(s)" $([ $((b - a)) -ge 3 ]; echo $?)
a=$(cpt bridge entree 'arp saddr ip {')
$Z1 python3 - <<'PY' 2>/dev/null
import socket, struct
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind(("eth0", 0))
mac = s.getsockname()[4]
ip = socket.inet_aton("10.71.1.1")
arp = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 2, mac, ip, b"\xff" * 6, ip)
for _ in range(3):
    s.send(b"\xff" * 6 + mac + struct.pack("!H", 0x0806) + arp)
PY
sleep 1
b=$(cpt bridge entree 'arp saddr ip {')
r E3 "PC annonce en ARP l'adresse de la box (usurpation de passerelle)" "jeté" "$((b - a)) trame(s) jetée(s)" $([ $((b - a)) -ge 3 ]; echo $?)
a=$(cpt bridge entree 'udp sport 67 ')   # ligne journalisée + ligne « faux serveur DHCP »
$Z1 python3 - <<'PY' 2>/dev/null
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
s.bind(("10.71.1.10", 67))
for _ in range(3):
    s.sendto(b"\x02" + b"\0" * 299, ("255.255.255.255", 68))
PY
sleep 1
b=$(cpt bridge entree 'udp sport 67 ')
r E4 "PC joue au serveur DHCP (garde DHCP)" "jeté" "$((b - a)) paquet(s) jeté(s)" $([ $((b - a)) -ge 3 ]; echo $?)

# --- F. DNS des zones forcé vers la box
a=$($Z1 dig +short +time=2 +tries=1 sain.ianpf.test @203.0.113.53 2>/dev/null | head -1)
r F1 "PC interroge un autre DNS (203.0.113.53)" "réponse servie par la box" "${a:-rien}" $([ "$a" = 203.0.113.80 ]; echo $?)
a=$($Z2 dig +short +time=2 +tries=1 sain.ianpf.test @9.9.9.9 2>/dev/null | head -1)
r F2 "Caméra (sans Internet) interroge 9.9.9.9" "réponse servie par la box" "${a:-rien}" $([ "$a" = 203.0.113.80 ]; echo $?)

# --- G. Suricata voit le trafic ROUTÉ (avant la traduction d'adresse)
for i in $(seq 1 90); do grep -qi "engine started" "$V/suricata/suricata.log" 2>/dev/null && break; sleep 1; done
a=$(grep -c '"signature_id":9990101' "$V/suricata/eve.json" 2>/dev/null); a=${a:-0}
$Z1 curl -s -m 4 -o /dev/null http://203.0.113.80/ianpf-routeur-essai
sleep 3
b=$(grep -c '"signature_id":9990101' "$V/suricata/eve.json" 2>/dev/null); b=${b:-0}
src=$(grep '"signature_id":9990101' "$V/suricata/eve.json" 2>/dev/null | tail -1 | python3 -c 'import json, sys
try:
    print(json.loads(sys.stdin.read()).get("src_ip", ""))   # src_ip de l alerte, pas celui de l objet « flow »
except ValueError:
    pass')
r G1 "Suricata sur le trafic routé (alerte d'essai)" "alerte, adresse réelle du PC" "$((b - a)) alerte(s), source ${src:-?}" $([ $((b - a)) -ge 1 ] && [ "$src" = 10.71.1.10 ]; echo $?)

# --- H. isolement d'une machine (vraie fonction ianpf_commun.isoler)
i=$(commun_rt isoler 10.71.1.10)
m=$(tail -1 "$V/evenements.jsonl" 2>/dev/null | python3 -c 'import json, sys
try:
    e = json.loads(sys.stdin.read()); print(e["cle"] + " : " + e["texte"])
except (ValueError, KeyError):
    pass')
c=$(site rt-z1 3)
p=$($Z1 ping -c2 -W1 10.71.1.1 >/dev/null 2>&1; echo $?)
$Z1 curl -sk -m 3 -o /dev/null https://10.71.1.1:8443/ 2>/dev/null; k=$?   # 7 = refusé par la box (donc joint), 28 = coupé
# depuis le durcissement du 07/12 : une machine isolée n'atteint JAMAIS l'administration (8443),
# seulement la page d'information (PAGE_ISOLEE_PORT, 8090 par défaut ; 7 = refusé par le pare-feu, donc joint)
$Z1 curl -s -m 3 -o /dev/null http://10.71.1.1:8090/ 2>/dev/null; pi=$?
s=$(http rt-z1 10.71.3.30:80)
r H1 "PC isolé (ianpf_commun.isoler)" "journal « MACHINE ISOLÉE » ; Internet et serveur coupés ; pare-feu : ping et page d'information 8090 joignables, administration 8443 COUPÉE" \
  "isolé : $i ($m) ; site : ${c:-coupé} ; serveur : HTTP $s ; ping : $([ $p = 0 ] && echo oui || echo non) ; 8443 : $([ $k = 7 ] || [ $k = 0 ] && echo JOINT || echo coupé) ; 8090 : $([ $pi = 7 ] || [ $pi = 0 ] && echo joint || echo coupé)" \
  $([ "$i" = oui ] && [ "$m" = "msg.isolee : MACHINE ISOLÉE — Machine isolée à la main depuis l'interface" ] && [ -z "$c" ] && [ "$s" = 000 ] && [ $p = 0 ] && [ $k != 7 ] && [ $k != 0 ] && { [ $pi = 7 ] || [ $pi = 0 ]; }; echo $?)
l=$(commun_rt liberer 10.71.1.10)
c=$(site rt-z1)
r H2 "Libération" "PC de nouveau en ligne" "libéré : $l ; ${c:-coupé}" $([ "$l" = oui ] && [ "$c" = client=192.0.2.2 ]; echo $?)
# zone hors BOX_RESEAU : côté pare-feu, l'isolement marche dans toute zone…
$BOX nft add element bridge ianpf quarantaine '{ 10.71.2.20 timeout 120s }'
c=$(http rt-z2 10.71.3.30:554)
$BOX nft delete element bridge ianpf quarantaine '{ 10.71.2.20 }' 2>/dev/null
c2=$(http rt-z2 10.71.3.30:554)
r H3 "Isolement d'une machine d'une autre zone (ensemble de quarantaine)" "coupée, puis rétablie" "isolée : HTTP $c ; libérée : HTTP $c2" $([ "$c" = 000 ] && [ "$c2" = 200 ]; echo $?)
# … mais ianpf_commun ne connaît encore que BOX_RESEAU : signalé, non compté
i=$(commun_rt isoler 10.71.2.20); [ "$i" = oui ] && commun_rt liberer 10.71.2.20 >/dev/null
info H4 "ianpf_commun.isoler sur une zone hors BOX_RESEAU" "selon ianpf_commun.interne() (toutes les zones si adapté)" "isolé : $i"

# --- I. double accès Internet : bascule et retour
$FAI1 sysctl -qw net.ipv4.ip_forward=0          # panne côté opérateur : le lien reste monté
t=$(attendre_site client=192.0.2.10 45)
r I1 "Panne de wan1 (opérateur) : bascule sur wan2" "trafic par wan2 en moins de 30 s" "${t:-pas de bascule en 45} s" $([ -n "$t" ] && [ "$t" -lt 30 ]; echo $?)
$FAI1 sysctl -qw net.ipv4.ip_forward=1
t=$(attendre_site client=192.0.2.2 60)
r I2 "wan1 rétabli : retour sur l'accès prioritaire" "trafic par wan1" "${t:-pas de retour en 60} s" $([ -n "$t" ]; echo $?)

# --- audit du chemin de filtrage
# H1 (mode routeur) : IPv6 lien local d'une zone vers une autre (caméra -> PC) : jamais (zones sur des ponts distincts,
# IPv6 non routé)
PC6=$($Z1 ip -6 -o addr show scope link | awk '$2 != "lo" {print $4; exit}' | cut -d/ -f1)
$Z1 python3 -I -c "
import socket
s=socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('::', 4477)); s.listen(4); s.settimeout(20)
try:
    c,_=s.accept(); c.sendall(b'PC-OK'); c.close()
except OSError: pass" >/dev/null 2>&1 & EC=$!
sleep 1
IFZ2=$($Z2 ip -o link show | awk -F': ' '$2 != "lo" {print $2; exit}' | cut -d@ -f1)
h1=$($Z2 python3 -I -c "
import socket,sys
try:
    s=socket.create_connection((sys.argv[1]+'%'+sys.argv[2], 4477), 4); print(s.recv(10).decode() or 'vide')
except OSError: print('refusé')" "$PC6" "$IFZ2" 2>/dev/null)
kill $EC 2>/dev/null
r H1r "Caméra -> PC en IPv6 lien local (mode routeur) — audit filtrage H1" "refusé" "${h1:-refusé} (PC ${PC6:-sans fe80})" $([ "$h1" = refusé ]; echo $?)
# M1 : blocage par pays SORTANT limité à une zone (pc) en mode routeur : la règle vise le PONT de la zone (br-pc)
BASE=$(mktemp -d); mkdir -p "$BASE/4" "$BASE/6"; echo "45.45.45.0/24" > "$BASE/4/ZZ"
python3 -I - "$BASE" <<'PY' > "$BASE/pays.nft" 2>"$BASE/err"
import json, os, sys
sys.path.insert(0, "/opt/ianpf/agent")
import ianpf_pays as P
pol = {"version": 1, "actif": True, "entrant": {"bloques": [], "seulement": [], "services": []},
       "sortant": {"bloques": ["ZZ"], "zones": ["pc"], "journal": False}, "liste_blanche": []}
texte, _r = P.compiler(pol, sys.argv[1], json.load(open(os.environ["IANPF_RESEAU"])))
print(texte)
PY
$BOX nft -f "$BASE/pays.nft" 2>>"$BASE/err"; chg=$?
$BOX ip route add 45.45.45.0/24 via 192.0.2.1 2>/dev/null
$Z1 ping -c2 -W1 45.45.45.9 >/dev/null 2>&1
cpt_pays=$($BOX nft list counter inet ianpf_pays s_ZZ 2>/dev/null | grep -o 'packets [0-9]*' | awk '{print $2}')
sel=$(grep -o 'iifname "[^"]*" oifname' "$BASE/pays.nft" | head -1)
$BOX nft delete table inet ianpf_pays 2>/dev/null; $BOX ip route del 45.45.45.0/24 via 192.0.2.1 2>/dev/null
r P1 "Pays bloqué en SORTIE pour la seule zone « pc » (mode routeur) — audit filtrage M1" "refus compté (règle sur le pont de la zone)" \
  "chargement : code $chg ; sélecteur : ${sel:-?} ; paquets refusés : ${cpt_pays:-0}" $([ "$chg" = 0 ] && [ "${cpt_pays:-0}" -ge 1 ]; echo $?)
garder_journaux "$BASE"; rm -rf "$BASE"

# --- J. configuration cassée : retour automatique
sed -e 's/"passerelle": "192.0.2.1"/"passerelle": "192.0.2.6"/' -e 's/"passerelle": "192.0.2.9"/"passerelle": "192.0.2.14"/' \
  "$V/reseau-reference.json" > "$V/casse.json"
t0=$SECONDS
/opt/ianpf/bin/ianpf-reseau appliquer --nouveau "$V/casse.json" >/dev/null 2>&1; rc=$?
dt=$((SECONDS - t0))
cmp -s "$IANPF_RESEAU" "$V/reseau-reference.json"; rest=$?
t=$(attendre_site client=192.0.2.2 30)
r J1 "Passerelles injoignables (configuration cassée)" "retour seul en ~90 s, ancien fichier remis, Internet rétabli" \
  "code $rc après ${dt} s ; fichier $([ $rest = 0 ] && echo remis || echo DIFFÉRENT) ; Internet ${t:+rétabli en $t s}" \
  $([ $rc = 1 ] && [ $rest = 0 ] && [ -n "$t" ] && [ $dt -ge 85 ] && [ $dt -le 150 ]; echo $?)

# --- K. le banc pont n'est pas touché
if ip netns list 2>/dev/null | awk '{print $1}' | grep -qx rp-box; then
  n=$(ip netns exec rp-box nft list chain inet ianpf nat_sortie 2>/dev/null | grep -c masquerade)
  g=$(ip netns exec rp-box nft list chain inet ianpf filtre 2>/dev/null | grep -c 'garde-routage')
  r K1 "Banc pont (rp-box) inchangé" "règles du pont (aucune traduction d'adresse)" "NAT : $n ; garde-routage du pont : $g" $([ "$n" = 0 ] && [ "$g" -ge 1 ]; echo $?)
fi

echo
echo "Résultat : $OK réussi(s), $KO échec(s) — détail dans $OUT"
echo "Banc pont : relancer banc/preuves.sh (et les autres preuves) pour confirmer qu'il est intact."
[ "$KO" = 0 ]
