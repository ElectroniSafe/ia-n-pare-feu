#!/bin/bash
# IA-N Pare-feu — BANC SEULEMENT : garde CONTINUE, côté SERVEUR, des unités du produit (LISTES, passage 13, 10/12/2026).
# La garde de la batterie ne voit que rp-box ; une unité du produit qui tourne dans l'espace du serveur (exclue de la
# garde préventive par construction, ou partie avant elle) sortait sans être vue (ianpf-listes, 03:36 : ET Open,
# HaGeZi, abuse.ch, Spamhaus). Ici, pendant TOUTE la batterie, installation comprise :
#   1. nftables de l'hôte, table « inet batterie_hote_produit » (crochet output) : pour chaque cgroup d'unité du produit
#      (ianpf-*.service, crowdsec-hubupdate, clamav-freshclam), tout paquet vers l'interface du serveur (HOTE_IF, défaut
#      eno2), connexion NOUVELLE vers une adresse PUBLIQUE, est COMPTÉ, journalisé (NFLOG 9) et JETÉ. Les règles sont posées pour les cgroups présents, puis pour
#      chaque NOUVEAU cgroup dès sa création (inotifywait sur /sys/fs/cgroup/system.slice : la règle est en place
#      avant que le service n'ouvre une connexion ; ExecStartPre et le démarrage de l'interpréteur passent avant) ;
#   2. relevé par SOCKET toutes les secondes (ss -tunap dans l'espace du serveur) : toute connexion non locale d'un
#      processus d'une unité du produit est notée (unité, pair, heure).
#   3. P18-DNS-HOTE (11/12/2026) : le RÉSOLVEUR DE L'HÔTE (systemd-resolved, 127.0.0.53 / 127.0.0.54) est interdit
#      aux unités du produit ET de sa pile (ianpf-*, crowdsec*, clamav-*, suricata, rspamd, redis-server, postfix,
#      unbound) qui tournent dans l'espace du serveur : requête COMPTÉE, journalisée (NFLOG 9) et JETÉE (le bilan
#      l'arrête comme une sortie). C'est ce qui permet à la batterie de dire « hôte, hors produit » des requêtes amont
#      de systemd-resolved qu'elle jette sur eno2 (D-DNS-HOTE = b) : ni la slice, ni le produit ne peuvent les causer.
# « bilan » : 0 = rien ; sinon la liste (fichier $D/produit-hors-rp-box.txt) et code 1 : la batterie s'arrête.
#   banc/garde-hote-produit.sh demarrer <dossier> | arreter <dossier> | bilan <dossier>
# Licence : GPL-3.0-or-later
set -u
HOTE_IF=${BANC_HOTE_IF:-eno2}
CGR=${BANC_CGROUP_RACINE:-/sys/fs/cgroup/system.slice}
TBL="inet batterie_hote_produit"
MOTIF='^(ianpf-[a-z0-9@-]+|crowdsec-hubupdate|clamav-freshclam)\.service$'
EXCLUS='^ianpf-banc(-machines)?\.service$'   # créent les réseaux du banc ; rien vers Internet (vérifié par le relevé ss)
# P18 : pile du produit (et du banc) privée du résolveur de l'hôte ; ianpf-banc* compris (aucune exception)
MOTIF_STUB='^(ianpf-[a-z0-9@-]+|crowdsec[a-z0-9-]*|clamav-[a-z0-9-]+|suricata|rspamd|redis-server|postfix(@[a-z0-9-]*)?|unbound)\.service$'
STUB4='{ 127.0.0.53, 127.0.0.54 }'
D=${2:-/tmp}
regle() {   # <nom du cgroup>
  local n=$1
  if [[ $n =~ $MOTIF_STUB ]]; then
    nft add rule $TBL sortie oifname "lo" socket cgroupv2 level 2 "system.slice/$n" ip daddr "$STUB4" \
      meta l4proto { tcp, udp } th dport 53 counter log group 9 prefix "\"PRODUIT-RESOLVEUR-HOTE $n \"" drop 2>/dev/null \
      && echo "$(date '+%F %T') règle posée (résolveur de l'hôte) : $n" >> "$D/garde-hote-produit.log"
  fi
  [[ $n =~ $MOTIF ]] && ! [[ $n =~ $EXCLUS ]] || return 0
  # connexions NOUVELLES vers une adresse PUBLIQUE seulement : les réponses de l'interface d'administration (ou du
  # banc) aux postes du réseau local du serveur ne sont ni jetées ni comptées
  nft add rule $TBL sortie oifname "$HOTE_IF" ct state new socket cgroupv2 level 2 "system.slice/$n" \
    ip daddr != @prive4 counter log group 9 prefix "\"PRODUIT-HORS-RP-BOX $n \"" drop 2>/dev/null \
    && nft add rule $TBL sortie oifname "$HOTE_IF" ct state new socket cgroupv2 level 2 "system.slice/$n" \
    ip6 daddr != @prive6 counter log group 9 prefix "\"PRODUIT-HORS-RP-BOX $n \"" drop 2>/dev/null \
    && echo "$(date '+%F %T') règle posée : $n" >> "$D/garde-hote-produit.log"
}
case "${1:-}" in
  demarrer)
    mkdir -p "$D"; : > "$D/produit-hors-rp-box.txt"
    nft delete table $TBL 2>/dev/null
    nft -f - <<EOF || { echo "REFUS : table $TBL non posée"; exit 1; }
table $TBL {
  set prive4 { type ipv4_addr; flags interval; elements = { 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 } }
  set prive6 { type ipv6_addr; flags interval; elements = { ::1/128, fc00::/7, fe80::/10 } }
  chain sortie { type filter hook output priority -5; policy accept; }
}
EOF
    for c in "$CGR"/*.service; do [ -d "$c" ] && regle "$(basename "$c")"; done
    command -v inotifywait >/dev/null || { echo "REFUS : inotifywait absent (inotify-tools)"; exit 1; }
    ( inotifywait -m -q -e create --format '%f' "$CGR" 2>/dev/null | while read -r n; do regle "$n"; done ) &
    echo $! > "$D/garde-hote-produit.pid-inotify"
    ( tcpdump -i nflog:9 -n -l -tttt 2>/dev/null >> "$D/garde-hote-produit-paquets.txt" ) &
    echo $! > "$D/garde-hote-produit.pid-nflog"
    ( while :; do
        ss -Htunap state all 2>/dev/null | awk '$0 ~ /pid=/ { print }' | while read -r l; do
          pair=$(awk '{print $(NF-1)}' <<<"$l")
          # adresses publiques seulement (même règle que nftables : le réseau local du serveur n'est pas une sortie)
          case $pair in 127.*|10.*|192.168.*|169.254.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|\[::1\]*|::1*|\*:*|0.0.0.0:*|\[::\]:*|\[::ffff:*|\[f[cd]*|\[fe[89ab]*) continue ;; esac
          for pid in $(grep -o 'pid=[0-9]*' <<<"$l" | cut -d= -f2 | sort -u); do
            u=$(sed -n 's#^0::##p' "/proc/$pid/cgroup" 2>/dev/null | tr '/' '\n' | grep -m1 '\.service$')
            [[ $u =~ $MOTIF ]] && ! [[ $u =~ $EXCLUS ]] || continue
            echo "$(date '+%F %T') $u pid=$pid pair=$pair" >> "$D/produit-hors-rp-box.txt"
          done
        done
        sleep 1
      done ) &
    echo $! > "$D/garde-hote-produit.pid-ss"
    echo "garde côté serveur posée (sortie par $HOTE_IF des unités du produit : jetée et comptée ; relevé par socket chaque seconde)" ;;
  arreter)
    for f in "$D"/garde-hote-produit.pid-*; do [ -s "$f" ] && pkill -P "$(cat "$f")" 2>/dev/null; kill "$(cat "$f")" 2>/dev/null; done
    rm -f "$D"/garde-hote-produit.pid-*
    nft list table $TBL > "$D/garde-hote-produit-final.nft" 2>/dev/null
    nft delete table $TBL 2>/dev/null; echo "garde côté serveur retirée" ;;
  bilan)
    n=$(nft list table $TBL 2>/dev/null | awk '/counter packets/ { for (i = 1; i <= NF; i++) if ($i == "packets") s += $(i + 1) } END { print s + 0 }')
    s=$(sort -u "$D/produit-hors-rp-box.txt" 2>/dev/null | grep -c .)
    if [ "${n:-0}" = 0 ] && [ "${s:-0}" = 0 ]; then echo 0; exit 0; fi
    echo "paquets jetés=$n connexions relevées=$s"; exit 1 ;;
  *) echo "usage : banc/garde-hote-produit.sh demarrer|arreter|bilan <dossier>" >&2; exit 2 ;;
esac
