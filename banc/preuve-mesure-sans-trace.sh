#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { :; }; garder_journaux() { :; }; }
# IA-N Pare-feu — BANC : MESURE-SANS-TRACE (10/12/2026). Une mesure de débit TUÉE (SIGKILL) en pleine mesure ne laisse
# rien : l'unité de garde liée à son unité remet tout, SANS intervention, en moins de 30 s.
#   sudo banc/preuve-mesure-sans-trace.sh [fichier-résultat]
#   T1  la mesure (COEURS=2) a posé ses surcharges : Suricata sur 2 files, AllowedCPUs restreint, garde active
#   T2  SIGKILL du processus principal de l'unité de mesure -> en < 30 s : toutes les files de la règle lues,
#       aucun AllowedCPUs sur ianpf-suricata, aucune surcharge restante, garde et mesure inactives
#   T3  règle nft d'inspection revenue à la plage livrée ; adresses temporaires du banc retirées
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : banc seulement (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
ICI=$(cd "$(dirname "$0")" && pwd -P)
OUT=${1:-/var/lib/ianpf/preuve-mesure-sans-trace.md}
T=$(mktemp -d /run/ianpf-preuve-mst.XXXXXX); trap 'garder_journaux "$T"; rm -rf "$T"' EXIT
OK=0; KO=0
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"; echo "|---|---|---|---|---|" >> "$OUT"
r() { local v; if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $(printf '%s' "$4" | tr '|\n' '/ ' | cut -c1-240) | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
B() { ip netns exec rp-box "$@"; }
cpus() { systemctl show -p AllowedCPUs --value ianpf-suricata.service 2>/dev/null; }
unite() { systemctl list-units --plain --no-legend "ianpf-banc-$1-*" 2>/dev/null | awk '{print $1}' | head -1; }
bash "$ICI/restes-mesures.sh" assurer > "$T/avant.txt" 2>&1 || { r T0 "état de départ" "inspection complète" "$(tail -1 "$T/avant.txt")" 1; echo "Bilan : $OK réussis, $KO en échec"; exit 1; }
# mesure à 2 cœurs, longue : on la tue pendant son premier essai
COEURS=2 DUREE=120 timeout 900 bash "$ICI/mesure-debit.sh" "$T/debit" > "$T/mesure.log" 2>&1 & CL=$!
for _ in $(seq 1 300); do
  [ -e /run/systemd/system/ianpf-suricata.service.d/zz-mesure-debit.conf ] && grep -q "CONFIG coeurs=2" "$T/debit/debit.txt" 2>/dev/null && break; sleep 1
done
UM=$(unite mesure); UG=$(unite surcharge); c1=$(cpus)
r T1 "Mesure à 2 cœurs en cours : surcharges posées, garde active" "zz-mesure-debit, AllowedCPUs restreint, garde active" \
  "mesure=${UM:-?} garde=${UG:-?} AllowedCPUs=${c1:-vide}" \
  $([ -n "$UM" ] && [ -n "$UG" ] && [ -e /run/systemd/system/ianpf-suricata.service.d/zz-mesure-debit.conf ] && [ -n "$c1" ]; echo $?)
PID=$(systemctl show -p MainPID --value "$UM" 2>/dev/null)
t0=$(date +%s); [ -n "$PID" ] && [ "$PID" != 0 ] && kill -9 "$PID"
ok=1; for _ in $(seq 1 60); do
  if bash "$ICI/restes-mesures.sh" verifier > "$T/apres.txt" 2>&1 && [ -z "$(cpus)" ] && [ -z "$(unite surcharge)" ] && [ -z "$(unite mesure)" ]; then ok=0; break; fi
  sleep 0.5; done
t1=$(date +%s)
r T2 "SIGKILL en pleine mesure : état remis SANS intervention" "< 30 s : toutes les files lues, aucun AllowedCPUs, aucune surcharge" \
  "$((t1 - t0)) s ; $(tail -1 "$T/apres.txt") ; AllowedCPUs=$(cpus) ; garde=$(unite surcharge) mesure=$(unite mesure)" \
  $([ "$ok" = 0 ] && [ $((t1 - t0)) -lt 30 ]; echo $?)
att=$(/opt/ianpf/bin/ianpf-suricata-files --plage); regle=$(B nft list chain inet ianpf inspection 2>/dev/null | grep -o 'queue flags bypass to [0-9-]*' | awk '{print $NF}')
adr=0; for a in 198.51.100.{101..124}; do ip netns exec rp-net ip -o addr show dev net0 2>/dev/null | grep -q " $a/" && adr=$((adr + 1)); done
r T3 "Règle d'inspection et banc remis" "règle = plage livrée ($att), 0 adresse temporaire" "règle=${regle:-?} adresses=$adr" \
  $([ "$regle" = "$att" ] && [ "$adr" = 0 ]; echo $?)
wait "$CL" 2>/dev/null
echo; echo "Bilan : $OK réussis, $KO en échec — $OUT"
echo "" >> "$OUT"; echo "**Bilan : $OK réussis, $KO en échec** ($(date '+%d/%m/%Y %H:%M'))" >> "$OUT"
[ "$KO" = 0 ]
