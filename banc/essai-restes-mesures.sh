#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (porte) : banc/restes-mesures.sh et son appel par banc/batterie.sh (P14B-PREUVES,
# passage 14 bis, 10/12/2026 : surcharge /run de mesure-debit restée après une reprise de batterie -> Suricata sur
# 2 files sur 24, trafic des autres files NON inspecté, preuves F1-F3 et G1 en échec).
#   M1  2 files lues sur 24 (cas du passage 14 bis) -> « verifier » en échec, avec le compte
#   M2  24/24 et aucun reste -> « verifier » réussit ; files HORS de la plage non comptées
#   M3  « retirer » : les 3 restes connus retirés, AllowedCPUs remis à vide (Suricata et system.slice), systemd
#       rechargé, Suricata relancé (il tournait) ; une autre surcharge du même dossier est laissée telle quelle
#   M4  « assurer » : restes + 2/24 -> retirés, Suricata relancé, 24/24 -> réussite
#   M5  « assurer » : inspection toujours incomplète -> échec borné (pas d'attente infinie)
#   M6  racine des surcharges vide, « / » ou /etc -> refus
#   M7  batterie.sh : restes retirés AVANT toute série (ARRÊT compté sinon) ; avant chaque série après l'installation,
#       « assurer » ; échec = série NON jouée, rc=91, ko=1
# Licence : GPL-3.0-or-later
set -u
ICI=$(cd "$(dirname "$0")" && pwd); S=$(dirname "$ICI")
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok + 1)); echo "OK    $1"; else ko=$((ko + 1)); echo "ECHEC $1"; fi; }
RM="$ICI/restes-mesures.sh"
nfq() {   # nfq <fichier> <nombre de files lues> <nombre de files total>  (format /proc/net/netfilter/nfnetlink_queue)
  : > "$1"; local i
  for ((i = 0; i < $3; i++)); do
    if [ "$i" -lt "$2" ]; then echo "    $i  $((2404455 + i))     0 2 65531  0     0        0  1" >> "$1"
    else echo "    $i      0     0 2 65531  0     0        0  1" >> "$1"; fi
  done
}
# faux systemctl : comme le vrai, « set-property --runtime <unité> AllowedCPUs= » RÉÉCRIT un drop-in d'annulation
# VIDE dans system.control (P15-RESTES) ; « show -p AllowedCPUs --value <unité> » rend la restriction effective
# (fichier FAUX_EFF.<unité>, absent = aucune) ; la levée vide cette restriction
cat > "$T/systemctl" <<'EOF'
#!/bin/bash
echo "$*" >> "$FAUX_LOG"
case "$*" in
  *is-active*) exit 0 ;;
  restart\ ianpf-suricata.service) [ "${FAUX_REPARE:-0}" = 1 ] && cp "$FAUX_NFQ_OK" "$FAUX_NFQ" ;;
  "set-property --runtime "*" AllowedCPUs=")
    u=$3; [ -n "${RM_RUN:-}" ] || exit 0
    mkdir -p "$RM_RUN/system.control/$u.d"
    k=Service; [ "$u" = system.slice ] && k=Slice
    printf '# This is a drop-in unit file extension, created via "systemctl set-property"\n# or an equivalent operation. Do not edit.\n[%s]\nAllowedCPUs=\nAllowedCPUs=\n' "$k" > "$RM_RUN/system.control/$u.d/50-AllowedCPUs.conf"
    rm -f "${FAUX_EFF:-/nonexistent}.$u" ;;
  "show -p AllowedCPUs --value "*) cat "${FAUX_EFF:-/nonexistent}.$5" 2>/dev/null; echo ;;
esac
exit 0
EOF
chmod +x "$T/systemctl"
poser_restes() {
  mkdir -p "$1/system/ianpf-suricata.service.d" "$1/system.control/ianpf-suricata.service.d" "$1/system.control/system.slice.d"
  printf '[Service]\nExecStart=\nExecStart=/bin/sh -c %s\n' "'exec /usr/bin/suricata -q 0 -q 1'" > "$1/system/ianpf-suricata.service.d/zz-mesure-debit.conf"
  printf '[Service]\nAllowedCPUs=\nAllowedCPUs=0 2\n' > "$1/system.control/ianpf-suricata.service.d/50-AllowedCPUs.conf"
  printf '[Slice]\nAllowedCPUs=0\n' > "$1/system.control/system.slice.d/50-AllowedCPUs.conf"
  printf '[Service]\nNice=0\n' > "$1/system/ianpf-suricata.service.d/10-autre.conf"
}
E="env RM_SYSTEMCTL=$T/systemctl FAUX_LOG=$T/log RM_PLAGE=0-23 RM_PAS=1 RM_ATTENTE=3"

# M1 / M2
R=$T/r1; mkdir -p "$R"; nfq "$T/nfq" 2 24
s=$($E RM_RUN="$R" RM_NFQ="$T/nfq" bash "$RM" verifier 2>&1); rc=$?
[ "$rc" = 1 ] && grep -q "2 file(s) écoutée(s) sur 24" <<<"$s"; v "M1 2 files lues sur 24 -> verifier en échec ($s)" $?
nfq "$T/nfq" 24 24; echo "   30  99     0 2 65531  0     0        0  1" >> "$T/nfq"
s=$($E RM_RUN="$R" RM_NFQ="$T/nfq" bash "$RM" verifier 2>&1); rc=$?
[ "$rc" = 0 ] && grep -q "24 file(s) écoutée(s) sur 24" <<<"$s"; v "M2 24/24 sans reste -> réussite, file 30 hors plage non comptée ($s)" $?
nfq "$T/nfq" 23 24; echo "   30  99     0 2 65531  0     0        0  1" >> "$T/nfq"
$E RM_RUN="$R" RM_NFQ="$T/nfq" bash "$RM" verifier >/dev/null 2>&1; [ $? = 1 ]; v "M2b 23/24 (+ une file hors plage lue) -> échec" $?

# M3
R=$T/r3; poser_restes "$R"; : > "$T/log"; nfq "$T/nfq" 24 24
s=$($E RM_RUN="$R" RM_NFQ="$T/nfq" bash "$RM" retirer 2>&1); rc=$?
# (P15-RESTES : comme le vrai systemd, l'annulation réécrit les drop-ins AllowedCPUs VIDES : ils restent, neutres)
[ "$rc" = 0 ] && [ ! -e "$R/system/ianpf-suricata.service.d/zz-mesure-debit.conf" ] \
  && ! grep -q '^AllowedCPUs=.' "$R/system.control/ianpf-suricata.service.d/50-AllowedCPUs.conf" "$R/system.control/system.slice.d/50-AllowedCPUs.conf" 2>/dev/null \
  && [ -e "$R/system/ianpf-suricata.service.d/10-autre.conf" ] && grep -q "restes retirés : 3" <<<"$s"
v "M3 retirer : 3 restes retirés (aucune restriction non vide ne reste), autre surcharge gardée" $?
grep -qx "set-property --runtime ianpf-suricata.service AllowedCPUs=" "$T/log" && grep -qx "set-property --runtime system.slice AllowedCPUs=" "$T/log" \
  && grep -qx "daemon-reload" "$T/log" && grep -qx "restart ianpf-suricata.service" "$T/log" \
  && [ "$(grep -n daemon-reload "$T/log" | cut -d: -f1)" -lt "$(grep -n "restart ianpf-suricata" "$T/log" | cut -d: -f1)" ]
v "M3b AllowedCPUs remis à vide, systemd rechargé PUIS Suricata relancé" $?

# M4
R=$T/r4; poser_restes "$R"; : > "$T/log"; nfq "$T/nfq" 2 24; nfq "$T/nfq-ok" 24 24
s=$($E RM_RUN="$R" RM_NFQ="$T/nfq" FAUX_REPARE=1 FAUX_NFQ="$T/nfq" FAUX_NFQ_OK="$T/nfq-ok" bash "$RM" assurer 2>&1); rc=$?
[ "$rc" = 0 ] && tail -1 <<<"$s" | grep -q "24 file(s) écoutée(s) sur 24 (règle nft 0-23)$"; v "M4 assurer : restes retirés, Suricata relancé, 24/24" $?

# M5
R=$T/r5; poser_restes "$R"; : > "$T/log"; nfq "$T/nfq" 2 24
t0=$(date +%s); s=$($E RM_RUN="$R" RM_NFQ="$T/nfq" bash "$RM" assurer 2>&1); rc=$?; dt=$(( $(date +%s) - t0 ))
[ "$rc" = 1 ] && grep -q "ÉCHEC : inspection toujours incomplète" <<<"$s" && [ "$dt" -le 20 ]
v "M5 assurer : toujours 2/24 -> échec borné (${dt}s)" $?

# M8 (P15-RESTES, cas exact du passage 15) : drop-ins d'annulation VIDES présents, 24/24 -> réussite immédiate,
# rien retiré, aucune relance de Suricata ni set-property
R=$T/r8; mkdir -p "$R/system.control/ianpf-suricata.service.d" "$R/system.control/system.slice.d"; : > "$T/log"; nfq "$T/nfq" 24 24
printf '# created via "systemctl set-property"\n[Service]\nAllowedCPUs=\nAllowedCPUs=\n' > "$R/system.control/ianpf-suricata.service.d/50-AllowedCPUs.conf"
printf '# created via "systemctl set-property"\n[Slice]\nAllowedCPUs=\nAllowedCPUs=\n' > "$R/system.control/system.slice.d/50-AllowedCPUs.conf"
s=$($E RM_RUN="$R" RM_NFQ="$T/nfq" bash "$RM" assurer 2>&1); rc=$?
[ "$rc" = 0 ] && ! grep -qE "restart|set-property|daemon-reload" "$T/log" && [ -e "$R/system.control/system.slice.d/50-AllowedCPUs.conf" ] \
  && ! grep -q "restes de mesure" <<<"$s"
v "M8 drop-ins AllowedCPUs VIDES + 24/24 -> réussite, rien retiré, Suricata NON relancé ($s)" $?
# M8b : reste réel (AllowedCPUs=0 2) -> retiré ; le faux systemd RECRÉE un drop-in vide -> réussite (plus de boucle)
R=$T/r8b; poser_restes "$R"; rm -f "$R/system/ianpf-suricata.service.d/zz-mesure-debit.conf"; : > "$T/log"; nfq "$T/nfq" 24 24
t0=$(date +%s); s=$($E RM_RUN="$R" RM_NFQ="$T/nfq" RM_ATTENTE=30 bash "$RM" assurer 2>&1); rc=$?; dt=$(( $(date +%s) - t0 ))
[ "$rc" = 0 ] && [ -e "$R/system.control/ianpf-suricata.service.d/50-AllowedCPUs.conf" ] && [ "$dt" -le 10 ] \
  && [ "$(grep -c '^restart ianpf-suricata' "$T/log")" = 1 ]
v "M8b reste non vide retiré, drop-in vide recréé par systemd -> réussite en ${dt}s, UNE relance" $?
# M9 : restriction EFFECTIVE sans aucun fichier (propriété en mémoire) -> verifier en échec, assurer la lève
R=$T/r9; mkdir -p "$R"; : > "$T/log"; nfq "$T/nfq" 24 24; echo "0-1" > "$T/eff.ianpf-suricata.service"
s=$($E RM_RUN="$R" RM_NFQ="$T/nfq" FAUX_EFF="$T/eff" bash "$RM" verifier 2>&1); rc=$?
[ "$rc" = 1 ] && grep -q "restriction de processeurs effective : ianpf-suricata.service=0-1" <<<"$s"
v "M9 restriction effective (systemctl show) sans fichier -> échec ($s)" $?
s=$($E RM_RUN="$R" RM_NFQ="$T/nfq" FAUX_EFF="$T/eff" bash "$RM" assurer 2>&1); rc=$?
[ "$rc" = 0 ] && grep -qx "set-property --runtime ianpf-suricata.service AllowedCPUs=" "$T/log" && grep -qx "restart ianpf-suricata.service" "$T/log"
v "M9b assurer : restriction effective levée, Suricata relancé, réussite" $?

# M6
r=0; for x in "" / /etc /run; do $E RM_RUN="$x" RM_NFQ="$T/nfq" bash "$RM" retirer >/dev/null 2>&1; [ $? = 2 ] || r=1; done
v "M6 racine vide, /, /etc ou /run -> refus" $r

# M7 batterie
B=$(tr -d '\r' < "$S/banc/batterie.sh")
l_ret=$(grep -n 'banc/restes-mesures.sh retirer' <<<"$B" | head -1 | cut -d: -f1)
l_lst=$(grep -n 'banc/listes-reference.sh remettre' <<<"$B" | head -1 | cut -d: -f1)
l_bcl=$(grep -n '^for p in \$LISTE; do' <<<"$B" | head -1 | cut -d: -f1)
[ -n "$l_ret" ] && [ -n "$l_lst" ] && [ "$l_ret" -lt "$l_lst" ] && [ "$l_ret" -lt "$l_bcl" ] \
  && grep -q 'arret_sortir restes-mesures ' <<<"$B"
v "M7 restes retirés avant toute série, ARRÊT compté sinon (arret_sortir)" $?
grep -q 'banc/restes-mesures.sh assurer' <<<"$B" && grep -q 'p_joue=__inspection_incomplete__' <<<"$B" \
  && grep -q '__inspection_incomplete__) rc=91; tot_force="ok=0 ko=1"' <<<"$B"
v "M7b avant chaque série : inspection complète exigée, sinon série non jouée rc=91 ko=1" $?
# la fonction de compte du BILAN voit bien cette ligne comme un échec
. "$ICI/batterie-fonctions.sh" 2>/dev/null
printf 'preuves rc=91 0s ok=0 ko=1 inspection Suricata incomplète\n' > "$T/j"
if declare -F serie_verte >/dev/null; then ! serie_verte preuves "$T/j"; v "M7c une série rc=91 ko=1 n'est jamais verte" $?; fi
echo "ok=$ok ko=$ko"
[ "$ko" = 0 ]
