#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE de banc/preuve-antivirus.sh, déroulé À BLANC (ESSAI_A_BLANC=1) : aucune commande
# système (systemctl, runuser, journalctl, python3 sont des fonctions qui notent l'appel). Vérifie :
#   1. l'ordre : relevé de l'état d'avant -> arrêt (socket + service) -> masque --runtime -> courriels -> garde ->
#      remise (unmask, start) -> RESTAURATION (unmask --runtime, chaque unité comme avant, freshclam laissé arrêté) ;
#   2. jamais de démarrage de freshclam, jamais de « mask » sans « --runtime », jamais d'enable/disable ;
#   3. la restauration est jouée même si la preuve s'arrête en plein milieu (trap) : déroulé coupé après le masque.
#   bash banc/essai-preuve-antivirus-a-blanc.sh
# Licence : GPL-3.0-or-later
set -u
ICI=$(cd "$(dirname "$0")/.." && pwd)
P=$ICI/banc/preuve-antivirus.sh
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
OK=0; KO=0
v() { if [ "$2" = 0 ]; then OK=$((OK+1)); echo "OK    $1"; else KO=$((KO+1)); echo "ECHEC $1${3:+ — $3}"; fi; }
J=$T/journal.txt; : > "$J"
ESSAI_A_BLANC=1 ESSAI_A_BLANC_JOURNAL="$J" timeout 120 bash "$P" "$T/r.md" > "$T/sortie.txt" 2>&1 < /dev/null; rc=$?
v "déroulé à blanc terminé (rc=$rc, pas de blocage)" $([ "$rc" != 124 ] && [ -s "$J" ]; echo $?) "$(tail -3 "$T/sortie.txt")"
# position (n° de ligne) de la PREMIÈRE ligne du journal qui correspond
pos() { grep -nE -m1 -- "$1" "$J" | cut -d: -f1; }
p_av=$(pos '^systemctl is-active clamav-daemon.socket$'); p_fr=$(pos '^systemctl is-active clamav-freshclam.service$')
p_ar=$(pos '^ARRET$'); p_stop=$(pos '^systemctl stop clamav-daemon.socket clamav-daemon.service$')
p_m=$(pos '^MASQUE$'); p_mask=$(pos '^systemctl mask --runtime clamav-daemon.socket clamav-daemon.service$')
p_c=$(pos '^runuser -u ianpf-courrier'); p_g=$(pos '^GARDE$')
p_re=$(pos '^REMISE$'); p_um=$(pos '^systemctl unmask --runtime clamav-daemon.socket clamav-daemon.service$')
p_rest=$(pos '^RESTAURATION$')
ordre=0
for x in "$p_av" "$p_fr" "$p_ar" "$p_stop" "$p_m" "$p_mask" "$p_c" "$p_g" "$p_re" "$p_um" "$p_rest"; do [ -n "$x" ] || ordre=1; done
[ "$ordre" = 0 ] && [ "$p_av" -lt "$p_ar" ] && [ "$p_fr" -lt "$p_ar" ] && [ "$p_ar" -lt "$p_stop" ] && [ "$p_stop" -lt "$p_mask" ] \
  && [ "$p_mask" -lt "$p_c" ] && [ "$p_c" -lt "$p_g" ] && [ "$p_g" -lt "$p_re" ] && [ "$p_re" -lt "$p_um" ] && [ "$p_um" -lt "$p_rest" ] || ordre=1
v "ordre : état d'avant -> arrêt -> masque --runtime -> 2 courriels -> garde -> remise -> restauration" $ordre "$(tr '\n' '|' < "$J" | cut -c1-600)"
nc=$(grep -c '^runuser -u ianpf-courrier' "$J"); ng=$(grep -c '^GARDE$' "$J")
v "2 courriels analysés sous ianpf-courrier, garde jouée 3 fois (relance, panne qui dure, remise)" $([ "$nc" = 2 ] && [ "$ng" = 3 ]; echo $?) "courriels=$nc garde=$ng"
apres=$(sed -n "${p_rest:-99999},\$p" "$J")
grep -qx 'systemctl start clamav-daemon.socket' <<<"$apres" && grep -qx 'systemctl start clamav-daemon.service' <<<"$apres" \
  && grep -qx 'systemctl stop clamav-freshclam.service' <<<"$apres" && ! grep -q 'ianpf-antivirus-garde.timer' <<<"$apres"
v "restauration : unités clamav actives comme avant, freshclam laissé arrêté, minuterie inactive avant = non relancée" $? "$(tr '\n' '|' <<<"$apres")"
v "jamais : démarrage de freshclam, masque permanent, enable/disable" \
  $(! grep -qE '^systemctl (start|restart|enable|disable)[^|]*freshclam|^systemctl mask [^-]|^systemctl (enable|disable) ' "$J"; echo $?)
# 3. coupure en plein milieu : la restauration est jouée (trap), masque retiré
: > "$J"
sed 's/^  runuser -u ianpf-courrier/  kill -TERM $$; runuser -u ianpf-courrier/' "$P" > "$T/coupe.sh"
sed -i 's/^trap fin EXIT$/trap fin EXIT; trap "exit 143" TERM/' "$T/coupe.sh"
cp "$ICI/banc/sortie-serie.sh" "$T/" 2>/dev/null
ESSAI_A_BLANC=1 ESSAI_A_BLANC_JOURNAL="$J" timeout 60 bash "$T/coupe.sh" "$T/r2.md" > /dev/null 2>&1 < /dev/null
p_mask=$(pos '^systemctl mask --runtime'); p_rest=$(pos '^RESTAURATION$'); p_um=$(grep -nE '^systemctl unmask --runtime' "$J" | tail -1 | cut -d: -f1)
v "preuve coupée après le masque : restauration jouée (trap), masque --runtime retiré" \
  $([ -n "$p_mask" ] && [ -n "$p_rest" ] && [ -n "$p_um" ] && [ "$p_rest" -gt "$p_mask" ] && [ "$p_um" -gt "$p_rest" ] && ! grep -q '^GARDE$' "$J"; echo $?) \
  "$(tr '\n' '|' < "$J" | cut -c1-400)"
echo "== essai-preuve-antivirus-a-blanc : $OK OK, $KO échec(s)"
[ "$KO" = 0 ]
