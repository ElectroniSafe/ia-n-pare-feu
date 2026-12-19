#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (porte) de P30-MODE (revue de sécurité n° 16, 16/12/2026) : install.sh refuse, AVANT
# toute modification, de réinstaller une machine dans l'AUTRE mode (banc <-> production), et la configuration
# rechargée ne peut jamais changer le mode demandé. Le bloc P30-MODE d'install.sh est joué tel quel sur des
# configurations jetables (rien hors de $T).
# Usage : bash banc/essai-mode-install.sh        Licence : GPL-3.0-or-later
set -u
ICI=$(cd "$(dirname "$0")/.." && pwd); I=$ICI/install.sh
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK    $1"; else ko=$((ko+1)); echo "ECHEC $1 ${3:-}"; fi; }
sed -n '/^# --- debut P30-MODE/,/^# --- fin P30-MODE/p' "$I" | sed "s#^CONF_EXISTANTE=.*#CONF_EXISTANTE=$T/conf#" > "$T/bloc.sh"
[ "$(grep -c 'readonly MODE_DEMANDE' "$T/bloc.sh")" = 1 ]; v "bloc P30-MODE présent dans install.sh" $?
jouer() {   # jouer <mode demandé> <contenu de conf ou ABSENT>
  rm -f "$T/conf"; [ "$2" = ABSENT ] || printf '%s\n' "$2" > "$T/conf"
  bash -c "set -euo pipefail; MODE=$1; . '$T/bloc.sh'; echo SUITE" > "$T/sortie" 2>&1
}
jouer production ABSENT;                      v "machine neuve, production : accepté" "$(grep -qx SUITE "$T/sortie"; echo $?)"
jouer banc ABSENT;                            v "machine neuve, banc : accepté" "$(grep -qx SUITE "$T/sortie"; echo $?)"
jouer production 'MODE=production';           v "production sur production : accepté (mise à jour)" "$(grep -qx SUITE "$T/sortie"; echo $?)"
jouer production 'MODE="production"';         v "production sur MODE=\"production\" (guillemets) : accepté" "$(grep -qx SUITE "$T/sortie"; echo $?)"
jouer banc 'MODE=banc';                       v "banc sur banc : accepté" "$(grep -qx SUITE "$T/sortie"; echo $?)"
for c in 'MODE=banc' 'MODE="banc"'; do
  jouer production "$c"; rc=$?
  v "production sur une machine $c : REFUSÉ, code 1, avant la suite" "$([ $rc = 1 ] && ! grep -qx SUITE "$T/sortie" && grep -q 'déjà installée en mode « banc »' "$T/sortie"; echo $?)"
done
jouer banc 'MODE=production'; rc=$?
v "banc sur une machine en production : REFUSÉ, code 1" "$([ $rc = 1 ] && ! grep -qx SUITE "$T/sortie"; echo $?)"
jouer production '# sans MODE'; rc=$?
v "configuration existante sans MODE lisible : REFUSÉ" "$([ $rc = 1 ] && grep -q 'illisible' "$T/sortie"; echo $?)"
# le mode demandé ne peut plus être changé ensuite (readonly), même par une conf rechargée
bash -c "set -u; MODE=banc; rm -f '$T/conf'; . '$T/bloc.sh'; MODE_DEMANDE=production" > /dev/null 2>&1
[ $? != 0 ]; v "MODE_DEMANDE en lecture seule (aucune réaffectation possible)" $?
# ordre dans install.sh : le contrôle précède toute écriture et toute étape
l_bloc=$(grep -n '^# --- debut P30-MODE' "$I" | cut -d: -f1)
l_ecr=$(grep -nE '^(install|cp|mkdir|ln|rm|sed -i|systemctl|apt)' "$I" | head -1 | cut -d: -f1)
l_e1=$(grep -n '== 1/7' "$I" | head -1 | cut -d: -f1)
[ -n "$l_bloc" ] && [ "$l_bloc" -lt "$l_ecr" ] && [ "$l_bloc" -lt "$l_e1" ]; v "contrôle (l.$l_bloc) avant toute écriture (l.$l_ecr) et avant l'étape 1/7 (l.$l_e1)" $?
l_ch=$(grep -n '^\. "\$SRC"/bin/ianpf-conf.sh; ianpf_charger_conf' "$I" | head -1 | cut -d: -f1)
sed -n "$((l_ch+1)),$((l_ch+3))p" "$I" | grep -q '\[ "\$MODE" = "\$MODE_DEMANDE" \] || {'
v "après rechargement de la configuration : MODE comparé au mode demandé" $?
echo "== essai-mode-install : $ok OK, $ko échec(s)"
[ $ko = 0 ]
