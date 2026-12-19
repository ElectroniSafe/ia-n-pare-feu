#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (porte) : MESURE-SANS-TRACE (10/12/2026). Une mesure tuée sans passer par sa fin()
# laissait Suricata sur 2 files sur 24 (surcharges /run de banc/mesure-debit.sh) : AU3, AU4, AU6, F1-F3, G1 en échec.
# Faux systemd-run / systemctl (aucun root, aucun réseau) :
#   S1  hors unité : la mesure se relance dans SA propre unité passagère (--wait --pipe), réglages et client transmis
#   S2  dans l'unité : garde « ianpf-banc-surcharge-… » liée (BindsTo= ET PartOf=) à l'unité de la mesure, avec
#       ExecStopPost = restes-mesures.sh apres-mesure (+ nettoyage du banc) ; garde impossible -> refus (non nul)
#   S3  l'appelant disparaît (timeout, batterie tuée) -> TERM à la mesure
#   S4  restes-mesures.sh apres-mesure : restes retirés, AllowedCPUs remis à vide, Suricata ET pare-feu relancés
#   S5  banc/mesure-debit.sh : se relance dans son unité, pose la garde AVANT toute surcharge, et sa fin() lève la garde
#   S6  fin normale : lever_garde arrête la garde (la remise se fait une fois)
# Sur l'ancienne mesure-debit.sh : S5 échoue ; sur l'ancien restes-mesures.sh : S4 échoue.
# Licence : GPL-3.0-or-later
set -euo pipefail
ICI=$(cd "$(dirname "$0")" && pwd)
MD=${MST_MESURE:-$ICI/mesure-debit.sh}
RM=${MST_RESTES:-$ICI/restes-mesures.sh}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
case "$T" in ""|/|/tmp) echo "dossier temporaire refusé : $T"; exit 2 ;; esac
OK=0; KO=0
v() { if [ "$2" = 0 ]; then OK=$((OK+1)); echo "OK    $1"; else KO=$((KO+1)); echo "ECHEC $1 ${3:+— $3}"; fi; }
a() { "$@" >/dev/null 2>&1 && echo 0 || echo 1; }
cat > "$T/systemd-run" <<'EOF'
#!/bin/bash
printf '%s\n' "$@" > "$FAUX_DIR/run.$(date +%s%N)"
[ "${FAUX_RUN_ECHEC:-0}" = 1 ] && exit 1
exit 0
EOF
cat > "$T/systemctl" <<'EOF'
#!/bin/bash
echo "$*" >> "$FAUX_DIR/systemctl.log"
case "$*" in *is-active*) [ "${FAUX_INACTIF:-0}" = 1 ] && exit 3; exit 0 ;; esac
exit 0
EOF
chmod +x "$T/systemd-run" "$T/systemctl"
export FAUX_DIR=$T GM_SYSTEMD_RUN=$T/systemd-run GM_SYSTEMCTL=$T/systemctl GM_RESTES=$RM
GM="$ICI/garde-mesure.sh"

# S1
( unset IANPF_MESURE_UNITE; COEURS=2; export COEURS; . "$GM"; mesure_dans_unite "$ICI/mesure-debit.sh" /tmp/res ) || true
f=$(ls "$T"/run.* 2>/dev/null | head -1); args=$(cat "$f" 2>/dev/null || true)
c=0; for x in "--unit=ianpf-banc-mesure-" "--wait" "--pipe" "IANPF_MESURE_UNITE=ianpf-banc-mesure-" "IANPF_MESURE_CLIENT=" "COEURS=2" "/bin/bash" "/tmp/res"; do
  grep -qF -- "$x" <<<"$args" || c=1; done
v "S1 hors unité : relance dans l'unité passagère ianpf-banc-mesure-… (--wait --pipe, réglages, client)" $c "$(tr '\n' ' ' <<<"$args")"
rm -f "$T"/run.*

# S2
r=0; ( export IANPF_MESURE_UNITE=ianpf-banc-mesure-42; GM_NETTOYAGE="/bin/bash /x/mesure-debit.sh --nettoyer-banc"; . "$GM"; garde_surcharge ) >/dev/null || r=$?
args=$(cat "$T"/run.* 2>/dev/null || true)
c=0; [ "$r" = 0 ] || c=1
for x in "--unit=ianpf-banc-surcharge-42" "BindsTo=ianpf-banc-mesure-42.service" "PartOf=ianpf-banc-mesure-42.service" \
         "ExecStopPost=/bin/bash $RM apres-mesure" "ExecStopPost=/bin/bash /x/mesure-debit.sh --nettoyer-banc" "/bin/sleep"; do
  grep -qxF -- "$x" <<<"$args" || grep -qF -- "$x" <<<"$args" || c=1; done
v "S2 garde liée à la mesure (BindsTo + PartOf), ExecStopPost = remise complète + nettoyage du banc" $c "rc=$r $(tr '\n' ' ' <<<"$args")"
rm -f "$T"/run.*
r=0; ( export IANPF_MESURE_UNITE=ianpf-banc-mesure-43 FAUX_RUN_ECHEC=1; . "$GM"; garde_surcharge ) >/dev/null || r=$?
r2=0; ( unset IANPF_MESURE_UNITE; . "$GM"; garde_surcharge ) >/dev/null || r2=$?
r3=0; ( export IANPF_MESURE_UNITE=ianpf-banc-mesure-44 FAUX_INACTIF=1; . "$GM"; garde_surcharge ) >/dev/null || r3=$?
v "S2 garde impossible (création, hors unité, garde inactive) -> refus non nul" $([ "$r" != 0 ] && [ "$r2" != 0 ] && [ "$r3" != 0 ]; echo $?) "$r/$r2/$r3"

# S3
sleep 30 & CLIENT=$!
IANPF_MESURE_CLIENT=$CLIENT GM="$GM" T="$T" bash -c '. "$GM"; trap "echo TERME > \"$T/terme\"; exit 0" TERM
  surveiller_client; for _ in $(seq 1 50); do sleep 0.2; done' &
M=$!; sleep 1; kill "$CLIENT" 2>/dev/null || true
for _ in $(seq 1 30); do [ -f "$T/terme" ] && break; sleep 0.3; done; wait "$M" 2>/dev/null || true
v "S3 appelant disparu -> TERM à la mesure (sa fin, puis la garde)" $([ -f "$T/terme" ]; echo $?)

# S4
R=$T/run-sd; mkdir -p "$R/system/ianpf-suricata.service.d" "$R/system.control/ianpf-suricata.service.d"
echo x > "$R/system/ianpf-suricata.service.d/zz-mesure-debit.conf"; echo x > "$R/system.control/ianpf-suricata.service.d/50-AllowedCPUs.conf"
: > "$T/systemctl.log"
r=0; RM_RUN=$R RM_SYSTEMCTL=$T/systemctl bash "$RM" apres-mesure >/dev/null 2>&1 || r=$?
L=$(cat "$T/systemctl.log")
c=0; [ "$r" = 0 ] || c=1
[ ! -e "$R/system/ianpf-suricata.service.d/zz-mesure-debit.conf" ] && [ ! -e "$R/system.control/ianpf-suricata.service.d/50-AllowedCPUs.conf" ] || c=1
for x in "set-property --runtime ianpf-suricata.service AllowedCPUs=" "daemon-reload" "restart ianpf-suricata.service" "restart ianpf-pare-feu.service"; do
  grep -qF -- "$x" <<<"$L" || c=1; done
v "S4 apres-mesure : restes retirés, AllowedCPUs vide, Suricata ET pare-feu relancés" $c "rc=$r $(tr '\n' ';' <<<"$L")"

# S5 (lecture du script : ordre des opérations)
src=$(tr -d '\r' < "$MD")
n_unite=$(grep -n 'mesure_dans_unite "\$0"' <<<"$src" | head -1 | cut -d: -f1 || true)
n_garde=$(grep -n '^garde_surcharge || exit 1' <<<"$src" | head -1 | cut -d: -f1 || true)
n_surch=$(grep -n 'zz-mesure-debit.conf"$' <<<"$src" | grep printf | head -1 | cut -d: -f1 || true)
n_cpu=$(grep -n 'set-property --runtime ianpf-suricata.service AllowedCPUs="\$cpus"' <<<"$src" | head -1 | cut -d: -f1 || true)
n_conf=$(grep -n '^  config "\$c"' <<<"$src" | head -1 | cut -d: -f1 || true)
c=0; for n in "$n_unite" "$n_garde" "$n_conf"; do [ -n "$n" ] || c=1; done
[ "$c" = 0 ] && { [ "$n_unite" -lt "$n_garde" ] && [ "$n_garde" -lt "$n_conf" ] || c=1; }
grep -q 'lever_garde' <<<"$(sed -n '/^fin() {/,/^}/p' <<<"$src")" || c=1
grep -q 'GM_NETTOYAGE=.*--nettoyer-banc' <<<"$src" || c=1
v "S5 mesure-debit : unité propre, garde AVANT la 1re surcharge (config), fin() lève la garde" $c "unité=$n_unite garde=$n_garde config=$n_conf surcharge=$n_surch cpus=$n_cpu"

# S6
: > "$T/systemctl.log"
( GM_GARDE=ianpf-banc-surcharge-42; . "$GM"; GM_GARDE=ianpf-banc-surcharge-42; lever_garde )
v "S6 fin normale : la garde est arrêtée (remise jouée une fois)" $(grep -qx "stop ianpf-banc-surcharge-42.service" "$T/systemctl.log"; echo $?)
echo "Bilan : $OK réussis, $KO échoués."
[ "$KO" = 0 ]
