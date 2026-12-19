#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (porte, sans droits) de la revue de sécurité n° 22 (16/12/2026) : la garde ARP des
# switchs (fonction switchs_arp de bin/ianpf-pare-feu, jouée telle quelle, nft remplacé par un témoin) ne VIDE
# jamais ses ensembles quand switchs.conf ou switch-ports.json est illisible : code ≠ 0 (l'appelant alerte), rien
# appliqué. Fichiers lisibles : ensembles remplacés ; aucun switch : ensembles vidés (normal).
# Usage : bash banc/essai-arp-switchs.sh        Licence : GPL-3.0-or-later
set -u
ICI=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK    $1"; else ko=$((ko+1)); echo "ECHEC $1 ${3:-}"; fi; }
awk '/^switchs_arp\(\) \{/{f=1} f{print} f && /^}$/{exit}' "$ICI/bin/ianpf-pare-feu" | tr -d '\r' > "$T/f.sh"
grep -q '^switchs_arp() {' "$T/f.sh" && grep -q '^}$' "$T/f.sh"; v "fonction switchs_arp extraite de ianpf-pare-feu" $?
jouer() {   # jouer <switchs.conf> <switch-ports.json> -> $T/nft (texte appliqué), code dans $T/rc
  rm -f "$T/nft"
  ( nft_f() { cat > "$T/nft"; }; X() { "$@"; }; SWITCHS_CONF=$1; SWITCH_ETAT=$2; SWITCH_SNMP=""
    . "$T/f.sh"; switchs_arp 2>"$T/err"; echo $? > "$T/rc" )
}
printf '192.168.1.250 public mac=aa:bb:cc:dd:ee:01\n192.168.1.251 public\n' > "$T/conf"
printf '{"macs_switch": {"192.168.1.251": "aa:bb:cc:dd:ee:02"}}' > "$T/etat"
jouer "$T/conf" "$T/etat"
v "fichiers lisibles : ensembles remplacés (2 switchs, adresse de conf + adresse épinglée)" \
  "$([ "$(cat "$T/rc")" = 0 ] && grep -q '^flush set bridge ianpf switchs_arp$' "$T/nft" && grep -q '192.168.1.250 . aa:bb:cc:dd:ee:01, 192.168.1.251 . aa:bb:cc:dd:ee:02' "$T/nft"; echo $?)"
printf '{illisible' > "$T/etat-casse"
jouer "$T/conf" "$T/etat-casse"
v "n° 22 : switch-ports.json illisible : code 3, RIEN appliqué (aucun vidage)" "$([ "$(cat "$T/rc")" = 3 ] && [ ! -e "$T/nft" ] && grep -q 'illisible' "$T/err"; echo $?)" "rc=$(cat "$T/rc")"
mkdir "$T/conf-dossier"
jouer "$T/conf-dossier" "$T/etat"
v "n° 22 : switchs.conf illisible : code 3, RIEN appliqué (avant : vidage appliqué PUIS code 3)" "$([ "$(cat "$T/rc")" = 3 ] && [ ! -e "$T/nft" ]; echo $?)" "rc=$(cat "$T/rc")"
jouer "$T/absent" "$T/absent2"
v "aucun switch déclaré : ensembles vidés, code 0" "$([ "$(cat "$T/rc")" = 0 ] && grep -q 'flush set bridge ianpf switchs_ip' "$T/nft" && ! grep -q 'add element' "$T/nft"; echo $?)"
grep -q 'switchs_arp 2>"$ERR" || alerter' "$ICI/bin/ianpf-pare-feu"; v "chargement complet : code ≠ 0 de la garde ARP = alerte" $?
echo "== essai-arp-switchs : $ok OK, $ko échec(s)"
[ $ko = 0 ]
