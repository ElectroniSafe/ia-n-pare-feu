#!/bin/bash
# IA-N Pare-feu — rejeu de l'audit VPN-1 sur le banc isolé UNIQUEMENT : une machine à PLUSIEURS adresses (2 IPv4 + 1 IPv6)
# isolée ne passe plus par AUCUNE d'elles, et le contrôle des isolements (ianpf_postes.verifier_isolements) ne signale
# aucune fuite ; à l'inverse, un isolement volontairement incomplet est signalé (alerte « isolement PARTIEL »).
#   sudo banc/preuve-isolement-multi-ip.sh [fichier-resultat.md]
# Machine : rp-pc3 (10.99.0.12, ports du commutateur des PC) ; on lui AJOUTE 10.99.0.77/24 et fd99:0:0:1::77/64 le temps
# de l'essai (retirés à la fin). Cible : le serveur rp-srv (10.99.0.30 ; adresse IPv6 fd99:0:0:1::30 ajoutée puis retirée).
# Isolement réel par C.isoler (vrais ensembles nftables de la box du banc), libération par C.liberer.
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : ces essais ne tournent que sur le banc (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
for n in rp-box rp-pc3 rp-srv; do ip netns list | grep -qw "$n" || { echo "Refusé : espace réseau $n absent (banc non monté)."; exit 1; }; done
SRC=$(cd "$(dirname "$0")/.." && pwd -P)
OUT=${1:-/var/lib/ianpf/preuve-isolement-multi-ip.md}
IP1=10.99.0.12; IP2=10.99.0.77; IP6=fd99:0:0:1::77; SRV=10.99.0.30; SRV6=fd99:0:0:1::30
IF=$(ip -n rp-pc3 -o link show | awk -F': ' '$2 !~ /^lo/{sub(/@.*/,"",$2); print $2; exit}')
IFS_SRV=$(ip -n rp-srv -o link show | awk -F': ' '$2 !~ /^lo/{sub(/@.*/,"",$2); print $2; exit}')
MAC=$(ip -n rp-pc3 link show "$IF" | awk '/link\/ether/{print $2; exit}')
OK=0; KO=0
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"; echo "|---|---|---|---|---|" >> "$OUT"
r() { local v; if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $(printf '%s' "$4" | tr '|\n' '/ ' | cut -c1-200) | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
py() { python3 -I -c "import sys; sys.path.insert(0, '$SRC/agent'); import ianpf_commun as C; $1"; }
# 10/12/2026 (passage 10, n°1 « 000 » AVANT tout isolement) : 1 = réponse, 0 = AUCUNE réponse (ping rend 1), E = la
# mesure n'a pas eu lieu (ping rend 2 : adresse absente, IPv6 coupée… ; 126+ : commande tuée). Avant, toute erreur
# valait « 0 » : n°3 (« 000 » attendu) pouvait passer sans qu'aucun paquet soit parti.
mesure() { "$@" >/dev/null 2>&1; case $? in 0) echo 1 ;; 1) echo 0 ;; *) echo E ;; esac; }
passe4() { mesure ip netns exec rp-pc3 ping -c 2 -W 1 -I "$1" "$SRV"; }
passe6() { mesure ip netns exec rp-pc3 ping -6 -c 2 -W 1 -I "$IP6" "$SRV6"; }
diagnostic() {   # état du banc et de la box quand une mesure ne donne pas l'attendu (relu pour classer : produit / essai / banc)
  echo "--- diagnostic ($1) $(date '+%F %T')"
  for s in "bridge ianpf quarantaine" "bridge ianpf quarantaine_mac" "bridge ianpf quarantaine_lien" "bridge ianpf quarantaine6" \
           "bridge ianpf quarantaine_port" "inet ianpf quarantaine_vpn" "inet ianpf bannis"; do
    echo "nft $s : $(ip netns exec rp-box nft list set $s 2>&1 | tr -s ' \n' ' ' | grep -o 'elements = {[^}]*}' || echo vide)"
  done
  echo "isolees/bannies (état) : $(py "e = C.charger_etat(); print(sorted(e.get('isolees', {})), sorted(e.get('bannies', {})))" 2>&1)"
  echo "compteur de la règle quarantaine (drop) : $(ip netns exec rp-box nft list table bridge ianpf 2>/dev/null | grep -m1 'ianpf-quarantaine' | grep -o 'packets [0-9]* bytes [0-9]*')"
  echo "rp-pc3 : $(ip -n rp-pc3 -o addr show dev "$IF" 2>&1 | awk '{print $4}' | tr '\n' ' ')"
  echo "rp-pc3 -> box 10.99.0.1 : $(mesure ip netns exec rp-pc3 ping -c 1 -W 1 10.99.0.1)   rp-srv -> rp-pc3 : $(mesure ip netns exec rp-srv ping -c 1 -W 1 "$IP1")"
  echo "voisins de rp-pc3 : $(ip -n rp-pc3 neigh show dev "$IF" 2>&1 | tr '\n' ';')"
  echo "ip netns exec rp-pc3 true : rc=$(ip netns exec rp-pc3 true >/dev/null 2>&1; echo $?)"
}
controle() {   # verifier_isolements sur l'état réel de la box ; affiche les clés d'événement émises
  py "
import json, time, ianpf_postes as P
evts = []
C.evenement = lambda g, t, m, cle, **k: evts.append(cle) or {}
C.prevenir = lambda *a, **k: evts.append('prevenir')
s = {}
P.verifier_isolements(s, C.charger_etat().get('isolees', {}), time.time())
print(' '.join(evts) or 'aucun')"
}
fin() {
  py "C.liberer('$IP1', auteur='preuve-isolement-multi-ip')" >/dev/null 2>&1
  py "
for f, n, v in (('bridge', 'quarantaine', '$IP2'), ('bridge', 'quarantaine_mac', '$MAC')):
    C.nft('delete', 'element', f, 'ianpf', n, '{', v, '}')" >/dev/null 2>&1
  ip -n rp-pc3 addr del $IP2/24 dev "$IF" 2>/dev/null
  ip -n rp-pc3 addr del $IP6/64 dev "$IF" 2>/dev/null
  ip -n rp-srv addr del $SRV6/64 dev "$IFS_SRV" 2>/dev/null
  # IPv6 de rp-pc3 remise comme le banc la pose (banc/ianpf-banc.sh : coupée sur rp-pc2 / rp-pc3)
  [ -n "${V6_ALL:-}" ] && ip netns exec rp-pc3 sysctl -qw net.ipv6.conf.all.disable_ipv6="$V6_ALL" 2>/dev/null
  [ -n "${V6_IF:-}" ] && ip netns exec rp-pc3 sysctl -qw "net.ipv6.conf.$IF.disable_ipv6=$V6_IF" 2>/dev/null
}
trap fin EXIT

# ------------------------------------------------------------------ préparation : 2e IPv4 + IPv6 sur la même carte
# 10/12/2026 (passage 10) : banc/ianpf-banc.sh COUPE l'IPv6 dans rp-pc2 / rp-pc3 (« IPv6 is disabled on this device » :
# l'adresse IPv6 n'était jamais posée, 3e chiffre toujours 0, n°1 et n°6 en échec). L'essai l'ouvre LUI-MÊME sur rp-pc3
# le temps de la preuve, et la recoupe à la fin (même attaque, même attendu : seule la préparation change).
V6_ALL=$(ip netns exec rp-pc3 sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null)
V6_IF=$(ip netns exec rp-pc3 sysctl -n "net.ipv6.conf.$IF.disable_ipv6" 2>/dev/null)
ip netns exec rp-pc3 sysctl -qw net.ipv6.conf.all.disable_ipv6=0 "net.ipv6.conf.$IF.disable_ipv6=0"
prep=""
ip -n rp-pc3 addr add $IP2/24 dev "$IF" || prep="$prep 2e-IPv4"
ip -n rp-pc3 addr add $IP6/64 dev "$IF" nodad || prep="$prep IPv6-PC"
ip -n rp-srv addr add $SRV6/64 dev "$IFS_SRV" nodad || prep="$prep IPv6-serveur"
r 0 "Préparation : 2e IPv4 et IPv6 posées sur rp-pc3, IPv6 sur le serveur (sinon rien n'est mesuré)" "posées" \
  "${prep:-posées}" "$([ -z "$prep" ]; echo $?)"
# ISOLEMENT (passage 12, 10/12/2026 : n°1 à « 001 ») : rp-pc3 tenait 10.99.0.30 -> MAC de rp-pc2 (9a:e5…, état PROBE),
# posée par les ARP forgés de preuve-rejeu-filtrage R25 (même commutateur rp-sw1, hors de portée de la box) ; le
# serveur, lui, n'avait pas changé d'adresse matérielle. Contrôle AVANT la mesure, dit dans le tableau (jamais caché) :
# entrée ARP du serveur différente de sa vraie adresse matérielle -> retirée, puis mesure.
MSRV=$(ip -n rp-srv link show "$IFS_SRV" | awk '/link\/ether/{print $2; exit}')
VU=$(ip -n rp-pc3 neigh show "$SRV" dev "$IF" 2>/dev/null | grep -o 'lladdr [0-9a-f:]*' | cut -d' ' -f2)
if [ -n "$VU" ] && [ "$VU" != "$MSRV" ]; then
  ip -n rp-pc3 neigh del "$SRV" dev "$IF" 2>/dev/null
  r 0b "Banc : entrée ARP du serveur sur rp-pc3 empoisonnée par une série précédente (retirée avant la mesure)" \
    "$MSRV" "$VU (retirée)" 0
fi
sleep 1
a=$(passe4 $IP1)$(passe4 $IP2)$(passe6)
r 1 "Avant isolement : les 3 adresses joignent le serveur" "111" "$a" "$([ "$a" = 111 ]; echo $?)"
[ "$a" = 111 ] || diagnostic "n°1 avant isolement : $a"

# ------------------------------------------------------------------ isolement par l'adresse principale
py "C.isoler('$IP1', 'preuve-isolement-multi-ip', 'machine à deux adresses', auteur='preuve')" >/dev/null 2>&1
sleep 2
e=$(controle); sleep 1
q=$(ip netns exec rp-box nft list set bridge ianpf quarantaine_mac 2>/dev/null | grep -ci "$MAC")
r 2 "Isolement : adresse matérielle en quarantaine (posée par C.isoler ou complétée par le contrôle)" "présente" \
  "quarantaine_mac=$q ; contrôle : $e" "$([ "${q:-0}" -ge 1 ]; echo $?)"
a=$(passe4 $IP1)$(passe4 $IP2)$(passe6)
r 3 "Isolée : AUCUNE des 3 adresses (IPv4 principale, 2e IPv4, IPv6) ne joint plus le serveur" "000" "$a" "$([ "$a" = 000 ]; echo $?)"
[ "$a" = 000 ] || diagnostic "n°3 isolée : $a"
e=$(controle)
r 4 "Contrôle des isolements : aucune fuite signalée" "pas de msg.isolement_partiel" "$e" \
  "$(grep -q isolement_partiel <<<"$e"; [ $? = 1 ]; echo $?)"

# ------------------------------------------------------------------ isolement volontairement INCOMPLET : signalé
dmac=$(py "r = C.nft('delete', 'element', 'bridge', 'ianpf', 'quarantaine_mac', '{', '$MAC', '}'); print(r.returncode, r.stderr.strip()[:120])" 2>&1)
qa=$(ip netns exec rp-box nft list set bridge ianpf quarantaine_mac 2>/dev/null | grep -ci "$MAC")
ip netns exec rp-pc3 ping -c 2 -W 1 -I $IP2 $SRV >/dev/null 2>&1   # du trafic APRÈS l'isolement par la 2e adresse
e=$(py "
import time, ianpf_postes as P
evts = []
C.evenement = lambda g, t, m, cle, **k: evts.append(cle) or {}
C.prevenir = lambda *a, **k: evts.append('prevenir')
P.mac_completable = lambda *a, **k: False      # complément interdit : on veut voir l'alerte
P.verifier_isolements({}, C.charger_etat().get('isolees', {}), time.time())
print(' '.join(evts) or 'aucun')")
r 5 "Adresse matérielle retirée à la main (isolement partiel) : alerte + notification" "msg.isolement_partiel prevenir" "$e" \
  "$(grep -q 'isolement_partiel.*prevenir\|prevenir.*isolement_partiel' <<<"$e"; echo $?)"
# ISOLEMENT (passage 12 : n°5 « aucun ») : hors ligne, le même code signale bien la fuite (banc/essai-isolement-partiel.py) ;
# il faut donc savoir ce que le contrôle a VU : retrait réellement fait, adresse matérielle encore présente, état.
if ! grep -q isolement_partiel <<<"$e"; then
  echo "--- diagnostic (n°5 : $e)"
  echo "retrait de $MAC (code, erreur) : $dmac ; présente juste après le retrait : $qa ; présente maintenant : $(ip netns exec rp-box nft list set bridge ianpf quarantaine_mac 2>/dev/null | grep -ci "$MAC")"
  echo "état : $(py "import json; v = C.charger_etat().get('isolees', {}).get('$IP1'); print(json.dumps({k: v.get(k) for k in ('mac', 'applique', 'jusqu', 'ts', 'ips_liees')}) if v else 'absent')" 2>&1)"
fi

# ------------------------------------------------------------------ libération : tout repasse, compléments retirés
py "C.liberer('$IP1', auteur='preuve-isolement-multi-ip')" >/dev/null 2>&1
controle >/dev/null; sleep 2
a=$(passe4 $IP1)$(passe4 $IP2)$(passe6)
r 6 "Libérée : les 3 adresses joignent de nouveau le serveur (aucun complément oublié)" "111" "$a" "$([ "$a" = 111 ]; echo $?)"
[ "$a" = 111 ] || diagnostic "n°6 après libération : $a"

echo; echo "Résultat : $OK réussis, $KO ratés. Tableau : $OUT"
echo >> "$OUT"; echo "**Résultat : $OK réussis, $KO ratés** ($(date '+%Y-%m-%d %H:%M'))" >> "$OUT"
[ "$KO" = 0 ]
