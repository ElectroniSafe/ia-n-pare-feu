#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (porte) : ARRÊT-PROPRE (10/12/2026). Un TERM / INT tuait la batterie au milieu
# d'une série : ni remise en état de fin, ni BILAN. Aucun droit, aucun réseau : les VRAIES fonctions de
# banc/batterie-fonctions.sh et de banc/batterie.sh (x, arret) jouées sur des séries simulées (sleep).
#   P1  sans arrêt : x rend le code de la commande ; l'entrée en ligne (<<) arrive à la commande
#   P2  TERM pendant une série longue : la commande est tuée au bout du délai (ARRET_DELAI), aucune nouvelle commande
#       ne part ensuite dans la série, séries suivantes non jouées, remise de fin JOUÉE, « ARRÊT demandé » compté
#       comme un échec par le BILAN, code non nul
#   P3  INT pendant une série courte : la série FINIT normalement (rien de tué), puis arrêt propre
#   P4  batterie.sh --arreter <dossier> : TERM au processus principal SEUL de l'unité notée ; aucune batterie -> refus
#   P5  câblage de batterie.sh : pièges TERM/INT, x passe par x_lancer, arrêt vérifié avant et après chaque série,
#       remise de fin hors délai (FIN_SERIES=1), KillMode=mixed en --detacher, restes vérifiés en fin de batterie
# Sur l'ancien code (pas de x_lancer, pas de piège) : P1 (entrée) passe, P2 à P5 échouent.
# Licence : GPL-3.0-or-later
set -euo pipefail
ICI=$(cd "$(dirname "$0")/.." && pwd)
B=${AP_BATTERIE:-$ICI/banc/batterie.sh}
F=${AP_FONCTIONS:-$ICI/banc/batterie-fonctions.sh}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
case "$T" in ""|/|/tmp) echo "dossier temporaire refusé : $T"; exit 2 ;; esac
OK=0; KO=0
v() { if [ "$2" = 0 ]; then OK=$((OK+1)); echo "OK    $1"; else KO=$((KO+1)); echo "ECHEC $1${3:+ — $3}"; fi; }
tr -d '\r' < "$B" > "$T/batterie.sh"; tr -d '\r' < "$F" > "$T/fonctions.sh"

# pilote : mêmes fonctions que la batterie, boucle des séries réduite à son squelette (arrêt avant/après, FIN_SERIES)
cat > "$T/pilote.sh" <<'EOF'
#!/bin/bash
set -u
D=$1; J=$D/journal.txt; BLANC=0; SORTIES_EN_COURS=""; mkdir -p "$D"
note() { echo "$*" >> "$J"; }
. "$PILOTE_FONCTIONS"
eval "$(awk '/^x\(\) \{/,/\}$/' "$PILOTE_BATTERIE" | head -1)"
eval "$(awk '/^arret\(\) \{/,/^\}/' "$PILOTE_BATTERIE")"
ARRET_CAUSE=""
trap 'arret_demande TERM' TERM; trap 'arret_demande INT' INT
echo prêt > "$D/pret"
for p in $LISTE; do
  if grep -q 'arret_sortie && break' "$PILOTE_BATTERIE"; then arret_sortie && break; fi
  t0=$(date +%s)
  cv=CMD_$p; x bash -c "${!cv}" > "$D/$p.log" 2>&1; rc=$?
  x touch "$D/$p.suite"; true
  note "$p rc=$rc $(( $(date +%s) - t0 ))s ok=$([ $rc = 0 ] && echo 1 || echo 0) ko=$([ $rc = 0 ] && echo 0 || echo 1)"
  if grep -q 'arret_sortie && break' "$PILOTE_BATTERIE"; then arret_sortie && break; fi
done
FIN_SERIES=1
x touch "$D/remise-fin"
bilan_journal "$J" > "$D/bilan.txt"; BILAN_RC=$?
[ "${ARRET_DEMANDE:-0}" = 1 ] && { echo "ARRÊT demandé ($ARRET_SIGNAL)" >> "$D/bilan.txt"; BILAN_RC=1; }
note FINI
exit "$BILAN_RC"
EOF
export PILOTE_BATTERIE=$T/batterie.sh PILOTE_FONCTIONS=$T/fonctions.sh

# P1
r=$(D=$T/p1; J=$T/p1/j; BLANC=0; mkdir -p "$D"; note() { :; }; . "$T/fonctions.sh"
    eval "$(awk '/^x\(\) \{/,/\}$/' "$T/batterie.sh" | head -1)"
    x bash -c 'exit 7'; a=$?; b=$(x cat <<EOF2
entree-en-ligne
EOF2
); echo "$a $b")
v "P1 sans arrêt : code de la commande rendu, entrée en ligne transmise" $([ "$r" = "7 entree-en-ligne" ]; echo $?) "$r"

# P2 : TERM pendant une série de 30 s, délai d'arrêt 2 s
D=$T/p2; t0=$(date +%s)
LISTE="s1 s2" CMD_s1="sleep 30" CMD_s2="true" ARRET_DELAI=2 bash "$T/pilote.sh" "$D" & P=$!
for _ in $(seq 1 50); do [ -f "$D/pret" ] && break; sleep 0.1; done; sleep 0.5
kill -TERM "$P"; rc=0; wait "$P" || rc=$?; dt=$(( $(date +%s) - t0 ))
c=0; [ "$rc" != 0 ] || c=1; [ "$dt" -lt 15 ] || c=1
[ ! -e "$D/s1.suite" ] || c=1; [ ! -e "$D/s2.log" ] || c=1; [ -e "$D/remise-fin" ] || c=1
grep -q '^ARRÊT demandé (TERM' "$D/journal.txt" 2>/dev/null || c=1
grep -q '^arret-demande rc=90 .*ko=1' "$D/journal.txt" 2>/dev/null || c=1
grep -q 'en échec' "$D/bilan.txt" 2>/dev/null && ! grep -q ', 0 en échec' "$D/bilan.txt" || c=1
grep -q 'commande NON lancée' "$D/arret.txt" 2>/dev/null || c=1
v "P2 TERM en pleine série : commande tuée après le délai, rien d'autre lancé, séries suivantes non jouées, remise jouée, ARRÊT compté, code non nul" $c \
  "rc=$rc ${dt}s journal=[$(tr '\n' '/' < "$D/journal.txt" 2>/dev/null | cut -c1-300)] bilan=[$(head -1 "$D/bilan.txt" 2>/dev/null)]"

# P3 : INT pendant une série de 2 s, délai 20 s : la série finit d'elle-même
D=$T/p3
# (une commande lancée en arrière-plan par un script IGNORE SIGINT dès son départ : SIGINT remis par défaut avant exec)
LISTE="s1 s2" CMD_s1="sleep 2; echo fini" CMD_s2="true" ARRET_DELAI=20 python3 -I -c 'import os, signal, sys
signal.signal(signal.SIGINT, signal.SIG_DFL); os.execvp(sys.argv[1], sys.argv[1:])' bash "$T/pilote.sh" "$D" </dev/null >/dev/null 2>&1 & P=$!
for _ in $(seq 1 50); do [ -f "$D/pret" ] && break; sleep 0.1; done; sleep 0.3
kill -INT "$P"; rc=0; wait "$P" || rc=$?
c=0; [ "$rc" != 0 ] || c=1; grep -q '^s1 rc=0 ' "$D/journal.txt" 2>/dev/null || c=1; grep -qx fini "$D/s1.log" 2>/dev/null || c=1
[ -e "$D/s1.suite" ] || c=1; [ ! -e "$D/s2.log" ] || c=1; [ -e "$D/remise-fin" ] || c=1
grep -q '^ARRÊT demandé (INT' "$D/journal.txt" 2>/dev/null || c=1
v "P3 INT en série courte : la série finit normalement (rc=0), puis arrêt propre et remise" $c \
  "rc=$rc journal=[$(tr '\n' '/' < "$D/journal.txt" 2>/dev/null | cut -c1-300)]"

# P4 : --arreter
mkdir -p "$T/p4"; echo batterie-20261210.service > "$T/p4/unite.txt"
cat > "$T/systemctl" <<EOF
#!/bin/bash
echo "\$*" >> "$T/systemctl.log"
case "\$*" in *is-active*) exit 0 ;; esac
exit 0
EOF
chmod +x "$T/systemctl"
r=0; BATTERIE_SYSTEMCTL=$T/systemctl bash "$T/batterie.sh" --arreter "$T/p4" > "$T/p4.out" 2>&1 || r=$?
mkdir -p "$T/p4b"; r2=0; BATTERIE_SYSTEMCTL=/bin/false bash "$T/batterie.sh" --arreter "$T/p4b" > "$T/p4b.out" 2>&1 || r2=$?
v "P4 --arreter : TERM au processus principal seul de l'unité ; aucune batterie -> refus" \
  $([ "$r" = 0 ] && grep -qx "kill --kill-whom=main -s TERM batterie-20261210.service" "$T/systemctl.log" 2>/dev/null && [ "$r2" != 0 ]; echo $?) \
  "rc=$r/$r2 $(cat "$T/systemctl.log" 2>/dev/null | tr '\n' ';')"

# P5 : câblage
s=$(cat "$T/batterie.sh"); c=0
for m in "trap 'arret_demande TERM' TERM" "trap 'arret_demande INT' INT" 'x_lancer "$@"; }' 'KillMode=mixed' 'restes-mesures.sh verifier' '[ "$ARRET_DEMANDE" = 1 ] && { echo "ARRÊT demandé ($ARRET_SIGNAL)'; do
  grep -qF -- "$m" <<<"$s" || { c=1; echo "  absent : $m"; }; done
boucle=$(awk '/^for p in \$LISTE; do/,/^done/' <<<"$s")
[ "$(grep -c 'arret_sortie && break' <<<"$boucle")" = 2 ] || c=1
awk '/^done$/{d=1; next} d && /^FIN_SERIES=1/{print "ok"; exit}' <<<"$s" | grep -q ok || c=1
n_trap=$(grep -n "trap 'arret_demande TERM'" <<<"$s" | cut -d: -f1 | head -1); n_for=$(grep -n '^for p in \$LISTE' <<<"$s" | cut -d: -f1 | head -1)
[ -n "$n_trap" ] && [ "$n_trap" -lt "$n_for" ] || c=1
v "P5 câblage de batterie.sh (pièges avant les séries, arrêt avant/après chaque série, remise hors délai, KillMode=mixed, restes vérifiés)" $c
echo "Bilan : $OK réussis, $KO échoués."
[ "$KO" = 0 ]
