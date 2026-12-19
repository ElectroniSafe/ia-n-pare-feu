#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE de banc/pause-maj-hote.sh (PAUSE-MAJ-HÔTE, 10/12/2026).
# Faux systemctl, pgrep, systemd-run et sleep placés en tête du PATH : aucun service, aucune minuterie, aucun apt touché.
#   P1 apt occupé : on attend sa fin (jamais interrompu), puis pause posée
#   P2 état noté (masque, actif) puis remis et vérifié ; filet posé (6 h, copie hors sources) puis annulé
#   P3 minuterie masquée à l'origine (masque permanent ou runtime) : elle reste masquée
#   P4 état resté noté d'un passage interrompu : remis AVANT la nouvelle pause
#   P5 filet impossible à poser : remise immédiate, échec
#   P6 apt toujours occupé : échec borné, rien de masqué ni noté
# Licence : GPL-3.0-or-later
set -euo pipefail
ICI=$(cd "$(dirname "$0")" && pwd)
PM=$ICI/pause-maj-hote.sh
T=$(mktemp -d /tmp/essai-pmh.XXXXXX)
case "$T" in /tmp/essai-pmh.*) ;; *) echo "REFUS : dossier temporaire inattendu '$T'" >&2; exit 2 ;; esac
trap 'case "$T" in /tmp/essai-pmh.*) rm -rf -- "$T" ;; esac' EXIT
F=$T/faux; S=$T/sys; mkdir -p "$F" "$S"
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK    $1"; else ko=$((ko+1)); echo "ECHEC $1${3:+ — $3}"; fi; }

cat > "$F/systemctl" <<'EOF'
#!/bin/bash
# faux systemctl : état par unité dans $PMH_SYS/<unité>.{en,ac,sous}
S=$PMH_SYS; echo "systemctl $*" >> "$S/appels"
q=0; [ "${1:-}" = is-active ] && [ "${2:-}" = --quiet ] && { q=1; set -- is-active "${@:3}"; }
c=$1; shift; [ "${1:-}" = --runtime ] && shift
case $c in
  is-enabled) e=$(cat "$S/$1.en" 2>/dev/null || echo enabled); echo "$e"; case $e in masked*) exit 1 ;; esac; exit 0 ;;
  is-active) r=1; for u in "$@"; do a=$(cat "$S/$u.ac" 2>/dev/null || echo inactive); [ $q = 1 ] || echo "$a"; [ "$a" = active ] && r=0; done; exit $r ;;
  stop) for u in "$@"; do echo inactive > "$S/$u.ac"; done ;;
  start) for u in "$@"; do case $(cat "$S/$u.en" 2>/dev/null) in masked*) exit 1 ;; esac; echo active > "$S/$u.ac"; done ;;
  mask) for u in "$@"; do e=$(cat "$S/$u.en" 2>/dev/null || echo enabled); echo "$e" > "$S/$u.sous"; echo masked-runtime > "$S/$u.en"; done ;;
  unmask) for u in "$@"; do [ "$(cat "$S/$u.en" 2>/dev/null)" = masked-runtime ] && mv "$S/$u.sous" "$S/$u.en"; done; exit 0 ;;
  reset-failed) exit 0 ;;
  *) exit 0 ;;
esac
EOF
cat > "$F/pgrep" <<'EOF'
#!/bin/bash
# faux pgrep : apt « occupé » tant que le compteur $PMH_SYS/occupe est > 0 (décrémenté à chaque « pgrep -x apt-get »)
n=$(cat "$PMH_SYS/occupe" 2>/dev/null || echo 0)
[ "$*" = "-x apt-get" ] && [ "$n" -gt 0 ] && [ "$n" != toujours ] && echo $((n-1)) > "$PMH_SYS/occupe"
[ "$n" = toujours ] && exit 0
[ "$n" -gt 0 ] && exit 0; exit 1
EOF
cat > "$F/systemd-run" <<'EOF'
#!/bin/bash
echo "systemd-run $*" >> "$PMH_SYS/appels"
[ -e "$PMH_SYS/run-echec" ] && exit 1
echo "$*" > "$PMH_SYS/filet"; echo active > "$PMH_SYS/ianpf-banc-filet-maj-hote.timer.ac"
EOF
printf '#!/bin/bash\necho "sleep $*" >> "$PMH_SYS/appels"\n' > "$F/sleep"
chmod +x "$F"/*

U1=apt-daily.timer; U2=apt-daily-upgrade.timer; FT=ianpf-banc-filet-maj-hote.timer
init() { rm -rf "${S:?}"/* "$T/etat" "$T/d"; mkdir -p "$T/etat" "$T/d"
         echo "$1" > "$S/$U1.en"; echo "$2" > "$S/$U1.ac"; echo "$3" > "$S/$U2.en"; echo "$4" > "$S/$U2.ac"; echo 0 > "$S/occupe"; }
pm() { PATH="$F:$PATH" PMH_SYS=$S PMH_DOSSIER=$T/etat PMH_ID=0 PMH_PAS=1 PMH_ATTENTE_MAX=${MAXA:-60} bash "$PM" "$@" >> "$T/sortie" 2>&1; }
en() { cat "$S/$1.en"; }; ac() { cat "$S/$1.ac"; }
filet_actif() { [ "$(cat "$S/$FT.ac" 2>/dev/null)" = active ]; }

set +e   # chaque cas lit son code de retour lui-même
# P1 + P2 : apt occupé 3 tours, puis pause ; puis remise
init enabled active enabled active; echo 3 > "$S/occupe"
pm poser "$T/d"; rc=$?
[ "$rc" = 0 ] && grep -q "attente de sa fin" "$T/d/journal.txt" && grep -q "terminé après 3 s" "$T/d/journal.txt" \
  && [ "$(grep -c '^sleep' "$S/appels")" = 3 ] && ! grep -qE "kill|stop (apt-daily(-upgrade)?\.service|unattended|dpkg)" "$S/appels"
v "P1 apt/dpkg occupé : attente (3 tours), jamais interrompu, puis pause posée" $? "rc=$rc"
grep -qx "$U1 non active" "$T/etat/pause-maj-hote.etat" && grep -qx "$U2 non active" "$T/etat/pause-maj-hote.etat"
v "P2 état d'origine noté (masque, actif) pour les deux minuteries" $? "$(cat "$T/etat/pause-maj-hote.etat" 2>/dev/null)"
[ "$(en $U1)" = masked-runtime ] && [ "$(ac $U1)" = inactive ] && [ "$(en $U2)" = masked-runtime ] && [ "$(ac $U2)" = inactive ]
v "P2 pause : minuteries arrêtées et masquées (runtime)" $? "$(en $U1)/$(ac $U1) $(en $U2)/$(ac $U2)"
filet_actif && grep -q -- "--on-active=6h" "$S/filet" && grep -q -- "$T/etat/pause-maj-hote.sh filet" "$S/filet" && [ -x "$T/etat/pause-maj-hote.sh" ]
v "P2 filet posé : 6 h, copie du script HORS des sources" $? "$(cat "$S/filet" 2>/dev/null)"
pm remettre "$T/d"; rc=$?
[ "$rc" = 0 ] && [ "$(en $U1)" = enabled ] && [ "$(ac $U1)" = active ] && [ "$(en $U2)" = enabled ] && [ "$(ac $U2)" = active ] \
  && [ ! -e "$T/etat/pause-maj-hote.etat" ] && ls "$T/etat"/pause-maj-hote.etat.remis-* >/dev/null 2>&1
v "P2 remise : état d'origine remis et vérifié, état archivé" $? "rc=$rc $(en $U1)/$(ac $U1) $(en $U2)/$(ac $U2)"
! filet_actif && grep -q "filet annulé" "$T/d/journal.txt"
v "P2 filet annulé à la remise" $?

# P3 : minuterie masquée à l'origine (permanent) et masque runtime d'origine
init enabled active masked inactive
pm poser "$T/d" && pm remettre "$T/d"; rc=$?
[ "$rc" = 0 ] && [ "$(en $U2)" = masked ] && [ "$(ac $U2)" = inactive ] && [ "$(en $U1)" = enabled ] && [ "$(ac $U1)" = active ]
v "P3 minuterie masquée à l'origine : reste masquée (l'autre remise)" $? "rc=$rc $(en $U2)/$(ac $U2)"
init masked-runtime inactive enabled inactive
pm poser "$T/d" && pm remettre "$T/d"; rc=$?
[ "$rc" = 0 ] && [ "$(en $U1)" = masked-runtime ] && [ "$(en $U2)" = enabled ] && [ "$(ac $U2)" = inactive ]
v "P3 masque runtime d'origine : gardé ; minuterie inactive d'origine : reste inactive" $? "rc=$rc $(en $U1) $(en $U2)/$(ac $U2)"

# P4 : passage interrompu (poser sans remettre), nouveau poser : remise d'abord
init enabled active enabled inactive
pm poser "$T/d"; : > "$T/d/journal.txt"
pm poser "$T/d"; rc=$?
l1=$(grep -n "remise d'abord" "$T/d/journal.txt" | head -1 | cut -d: -f1); l2=$(grep -n "état d'origine remis et vérifié" "$T/d/journal.txt" | head -1 | cut -d: -f1)
l3=$(grep -n "en pause" "$T/d/journal.txt" | tail -1 | cut -d: -f1)
[ "$rc" = 0 ] && [ -n "$l1" ] && [ -n "$l2" ] && [ -n "$l3" ] && [ "$l1" -lt "$l2" ] && [ "$l2" -lt "$l3" ] \
  && grep -qx "$U1 non active" "$T/etat/pause-maj-hote.etat" && grep -qx "$U2 non inactive" "$T/etat/pause-maj-hote.etat"
v "P4 état resté noté (passage interrompu) : remis d'abord, puis état d'ORIGINE noté de nouveau (jamais l'état masqué)" $? "rc=$rc $(tr '\n' ';' < "$T/etat/pause-maj-hote.etat")"
pm remettre "$T/d"
[ "$(en $U1)" = enabled ] && [ "$(ac $U1)" = active ] && [ "$(en $U2)" = enabled ] && [ "$(ac $U2)" = inactive ]
v "P4 remise finale : état d'origine du premier passage" $?

# P5 : filet impossible -> remise immédiate, échec
init enabled active enabled active; touch "$S/run-echec"
set +e; pm poser "$T/d"; rc=$?; set -e
[ "$rc" != 0 ] && [ "$(en $U1)" = enabled ] && [ "$(ac $U1)" = active ] && [ "$(en $U2)" = enabled ] && [ "$(ac $U2)" = active ] \
  && grep -q "filet de 6 h non posé" "$T/d/journal.txt"
v "P5 filet non posé : remise immédiate et échec (jamais de minuterie masquée sans filet)" $? "rc=$rc $(en $U1)/$(ac $U1)"

# P6 : apt toujours occupé -> échec borné, rien de touché
init enabled active enabled active; echo toujours > "$S/occupe"
set +e; MAXA=4 pm poser "$T/d"; rc=$?; set -e
[ "$rc" != 0 ] && [ "$(en $U1)" = enabled ] && [ "$(ac $U1)" = active ] && [ ! -e "$T/etat/pause-maj-hote.etat" ] \
  && ! filet_actif && grep -q "encore en cours" "$T/d/journal.txt"
v "P6 apt/dpkg toujours en cours : échec borné, rien masqué ni noté, apt jamais interrompu" $? "rc=$rc"

# P7 : remettre sans état noté : rien à faire, code 0
init enabled active enabled active
pm remettre "$T/d"; rc=$?
[ "$rc" = 0 ] && grep -q "aucun état noté" "$T/d/journal.txt"
v "P7 remise sans état noté : rien à remettre, code 0" $?
echo "Bilan : $ok réussis, $ko échoués."
[ "$ko" = 0 ]
