#!/bin/bash
# Essai local (sans réseau, sans root) de bin/ianpf-courrier-tiers (D-RSPAMD-SURBL, 09/12/2026) : défaut = listes de
# tiers coupées ; « oui » = override.d/rbl.conf « enabled = true » + choix enregistré ; « non » = retour exact à
# l'état d'avant (surcouche étrangère rendue) ; « appliquer » suit le choix. Usage : bash banc/essai-courrier-tiers.sh
# Licence : GPL-3.0-or-later
set -u
B=$(cd "$(dirname "$0")/.." && pwd)/bin/ianpf-courrier-tiers
if [ "$(id -u)" = 0 ]; then   # compte sans droits (sous root hors banc, les chemins d'essai sont ignorés : voulu)
  C=$(mktemp -d); chmod 755 "$C"; cp "$0" "$C/e.sh"; cp "$B" "$C/t"; chmod -R a+rX "$C"
  setpriv --reuid=65534 --regid=65534 --clear-groups env HOME=/tmp ESSAI_BIN="$C/t" bash "$C/e.sh" "$@"; rc=$?; rm -rf "$C"; exit $rc
fi
B=${ESSAI_BIN:-$B}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
export IANPF_RSPAMD_OVERRIDE=$T/override.d IANPF_COURRIER_TIERS=$T/ianpf/courrier-tiers
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK   $1"; else ko=$((ko+1)); echo "ECHEC $1"; fi; }
t() { bash "$B" "$@" --sans-relance; }
[ "$(bash "$B" etat)" = '{"choix": "non", "surcouche": false}' ]; v "défaut : choix non, aucune surcouche" $?
t appliquer; [ ! -e "$T/override.d/rbl.conf" ]; v "appliquer sans choix : rien écrit (listes coupées par local.d)" $?
t oui; grep -qx 'enabled = true;' "$T/override.d/rbl.conf" && [ "$(cat "$IANPF_COURRIER_TIERS")" = oui ]
v "oui : override.d/rbl.conf « enabled = true », choix oui" $?
! grep -qE 'rbls|rbl =|\{' "$T/override.d/rbl.conf"; v "oui : aucune liste ajoutée (seulement le module réactivé)" $?
rm -f "$T/override.d/rbl.conf"; t appliquer; grep -qx 'enabled = true;' "$T/override.d/rbl.conf"; v "appliquer (choix oui) : surcouche remise" $?
t non; [ ! -e "$T/override.d/rbl.conf" ] && [ "$(cat "$IANPF_COURRIER_TIERS")" = non ]; v "non : surcouche retirée, choix non" $?
printf 'rbls { X { enabled = false; } }\n' > "$T/override.d/rbl.conf"
t oui; t non; [ "$(cat "$T/override.d/rbl.conf")" = 'rbls { X { enabled = false; } }' ]
v "surcouche étrangère : gardée de côté puis rendue à l'identique" $?
bash "$B" peut-etre >/dev/null 2>&1; [ $? = 2 ]; v "commande inconnue : refus (code 2)" $?
echo "== essai-courrier-tiers : $ok OK, $ko échec(s)"; [ $ko = 0 ]
