#!/bin/bash
# Essai P29-LOGROTATE (15/12/2026) : aucune copie de sauvegarde dans /etc/logrotate.d (logrotate les lit comme des
# configurations : « duplicate log entry », échec toutes les heures, une copie de plus à chaque mise à jour).
# Fonction sauve_hors extraite d'install.sh et jouée dans un dossier temporaire ; aucun fichier du système touché.
# Licence : GPL-3.0-or-later
set -u
RACINE=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ok=0; ko=0
v() { if eval "$2"; then ok=$((ok + 1)); echo "OK    $1"; else ko=$((ko + 1)); echo "ECHEC $1"; fi; }

# 1. install.sh : plus aucun « sauve » (copie à côté) sur un fichier de /etc/logrotate.d
v "install.sh : aucune copie posée dans /etc/logrotate.d" \
  '! grep -qE "^[[:space:]]*sauve[[:space:]]+/etc/logrotate\.d/" "$RACINE/install.sh"'
v "install.sh : rspamd et rsyslog gardés hors du dossier (sauve_hors)" \
  '[ "$(grep -cE "^[[:space:]]*sauve_hors[[:space:]]+/etc/logrotate\.d/(rspamd|rsyslog)$" "$RACINE/install.sh")" = 2 ]'
v "désinstalleur : reprend l'original gardé hors du dossier" \
  'grep -q "/var/lib/ianpf-origine\$1" "$RACINE/bin/ianpf-desinstaller"'

# 2. sauve_hors jouée pour de vrai (dossier temporaire)
eval "$(sed -n '/^sauve_hors() {/,/^}/p' "$RACINE/install.sh")"
D="$T/etc/logrotate.d"; mkdir -p "$D"
printf '/var/log/x.log {\n  weekly\n  rotate 4\n}\n' > "$D/x"
cp "$D/x" "$D/x.bak_20261209_165909"; echo "# original" >> "$D/x.bak_20261209_165909"
cp "$D/x" "$D/x.bak_20261210_004137"; cp "$D/x" "$D/x.bak_20261215_110904_2422532"
ORIGINE="$T/origine"
sauve_hors "$D/x"
v "anciennes copies retirées du dossier lu par logrotate" '[ -z "$(ls "$D" | grep -v "^x$")" ]'
v "original gardé = la plus ancienne copie (celle d'avant IA-N)" 'grep -q "# original" "$ORIGINE$D/x"'
v "anciennes copies conservées hors du dossier" '[ "$(ls "$ORIGINE/anciennes-copies" | wc -l)" = 3 ]'
echo "# modifié par IA-N" >> "$D/x"
sauve_hors "$D/x"; sauve_hors "$D/x"
v "réinstallations : aucune nouvelle copie, original inchangé" \
  '[ -z "$(ls "$D" | grep -v "^x$")" ] && grep -q "# original" "$ORIGINE$D/x" && ! grep -q "modifié" "$ORIGINE$D/x"'
rm -rf "$ORIGINE"; rm -f "$D"/*
printf '/var/log/y.log {\n  daily\n}\n' > "$D/y"
sauve_hors "$D/y"
v "première installation sans copie : l'original est gardé hors du dossier" \
  'cmp -s "$D/y" "$ORIGINE$D/y" && [ "$(ls "$D")" = y ]'
if command -v logrotate >/dev/null; then
  printf 'include %s\n' "$D" > "$T/lr.conf"
  v "logrotate lit le dossier sans entrée en double" '! logrotate -d -s "$T/etat" "$T/lr.conf" 2>&1 | grep -qiE "duplicate|found error in file"'
fi
echo "$ok OK, $ko échec(s)"
[ $ko = 0 ]
