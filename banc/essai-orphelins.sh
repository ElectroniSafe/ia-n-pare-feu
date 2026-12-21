#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (P19, 11/12/2026) : aucun essai du banc ne laisse de processus orphelin.
# 11/12/2026 : après banc/essai-depots-dns-hote.sh, « python3 -I /tmp/tmp.X/dns.py bureau … » restait vivant (parent 1,
# dans l'espace réseau jetable du « bureau ») ; il tenait le tube de sortie et le « | tail -1 » de l'appelant a attendu
# de 01:51 à 08:15. Contrôles :
#   1. texte : tout essai-*.sh / preuve-*.sh qui lance un serveur en arrière-plan pose un nettoyage EXIT + INT + TERM et
#      détache ce serveur des descripteurs hérités (banc/verif-arriere-plan.py) ;
#   2. nettoyage-essai.sh : un serveur lancé par une FONCTION en arrière-plan (cas du 11/12/2026) est tué à la sortie,
#      à la fin normale comme sur TERM ; témoin : l'ancien schéma (trap EXIT qui ne tue que $!) le laisse orphelin ;
#   3. (root) essai-depots-dns-hote.sh joué derrière « | tail -1 » : il rend la main, et AUCUN processus ne tient
#      encore son répertoire temporaire.
#   bash banc/essai-orphelins.sh [dossier banc]     (sans root : parties 1 et 2, code 77 : essai incomplet, jamais vert)
# Licence : GPL-3.0-or-later
set -u
ICI=$(cd "$(dirname "$0")" && pwd)
BANC=$(cd "${1:-$ICI}" && pwd)
. "$ICI/nettoyage-essai.sh"
ok=0; ko=0; saut=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK   $1"; else ko=$((ko+1)); echo "ECHEC $1${3:+ — $3}"; fi; }
R=$(mktemp -d); ESSAI_TMP=$R; essai_pieger 'rm -rf "$R"'
PY=python3; command -v python3 >/dev/null || PY=python

# 1. texte de tous les essais et preuves
"$PY" -I "$ICI/verif-arriere-plan.py" $(ls "$BANC"/essai-*.sh "$BANC"/preuve-*.sh | grep -v '\.bak_') > "$R/texte.txt" 2>&1
v "texte : serveurs d'arrière-plan détachés (</dev/null >journal 2>&1) et nettoyage EXIT/INT/TERM partout" $? \
  "$(grep -c ' : ' "$R/texte.txt") défaut(s) : $(grep ' : ' "$R/texte.txt" | head -3 | sed "s#$BANC/##" | tr '\n' ';')"

# 2. schéma du 11/12/2026 : serveur lancé par une fonction en arrière-plan, sortie héritée, appelant derrière un tube
cat > "$R/serveur.py" <<'PY'
import sys, time
time.sleep(float(sys.argv[1]))
PY
schema() {   # $1 = ancien | nouveau ; $2 = fin | term ; écrit le script d'essai dans $R/$1-$2/e.sh
  local d=$R/$1-$2; mkdir -p "$d"
  {
    echo 'B_() { "$@"; }'
    echo "PIDS=\"\"; D=$d"
    if [ "$1" = ancien ]; then
      echo 'trap '\''for p in $PIDS; do kill "$p" 2>/dev/null; done'\'' EXIT'
      echo 'B_ '"$PY"' -I "$D/../serveur.py" 40 "$D" & PIDS="$PIDS $!"'
    else
      echo ". \"$ICI/nettoyage-essai.sh\"; ESSAI_TMP=\$D"
      echo 'essai_pieger '\''for p in $PIDS; do kill "$p" 2>/dev/null; done'\'''
      echo 'B_ '"$PY"' -I "$D/../serveur.py" 40 "$D" </dev/null >"$D/srv.log" 2>&1 & PIDS="$PIDS $!"'
    fi
    echo 'sleep 0.5; echo pret > "$D/pret"'
    if [ "$2" = term ]; then echo 'sleep 30 & wait $!'; fi
    echo 'echo dernier'
  } > "$d/e.sh"
}
jouer() {   # $1 = ancien | nouveau ; $2 = fin | term -> « durée reste » ; le tube rend la main ?
  local d=$R/$1-$2 t0 p
  schema "$1" "$2"; t0=$(date +%s)
  ( bash "$d/e.sh" | tail -1 > "$d/tail.txt" ) & p=$!
  if [ "$2" = term ]; then
    for _ in $(seq 1 50); do [ -e "$d/pret" ] && break; sleep 0.1; done
    pkill -TERM -f "^bash $d/e.sh\$" 2>/dev/null
  fi
  for _ in $(seq 1 60); do kill -0 "$p" 2>/dev/null || break; sleep 0.1; done
  local reste; reste=$(essai_tenants "$d" | wc -l)
  essai_tuer $(essai_tenants "$d"); wait "$p" 2>/dev/null
  echo "$(( $(date +%s) - t0 )) $reste"
}
set -- $(jouer ancien fin 2>/dev/null)
v "témoin (ancien schéma, fin normale) : le serveur lancé par une fonction survit et tient le tube" $([ "$2" -ge 1 ]; echo $?) "reste=$2 durée=$1 s"
set -- $(jouer nouveau fin 2>/dev/null)
v "essai_pieger, fin normale : tube rendu, aucun processus ne tient le répertoire de l'essai" $([ "$2" = 0 ] && [ "$1" -le 4 ]; echo $?) "reste=$2 durée=$1 s"
set -- $(jouer nouveau term 2>/dev/null)
v "essai_pieger, TERM reçu : tube rendu, serveur tué (descendants)" $([ "$2" = 0 ] && [ "$1" -le 5 ]; echo $?) "reste=$2 durée=$1 s"

# 3. essai réel du 11/12/2026 (root : espaces réseau jetables)
E=$BANC/essai-depots-dns-hote.sh
if [ "$(id -u)" != 0 ]; then
  echo "SAUTÉ (root requis) essai-depots-dns-hote.sh derrière « | tail -1 » sans orphelin"; saut=1
elif [ ! -f "$E" ]; then
  v "essai-depots-dns-hote.sh présent" 1 "$E"
else
  mkdir -p "$R/tmp-p18"; t0=$(date +%s)
  ( TMPDIR=$R/tmp-p18 timeout 300 bash "$E" "$BANC/batterie.sh" 2>&1 | tail -1 > "$R/p18.txt" ) & p=$!
  for _ in $(seq 1 900); do kill -0 "$p" 2>/dev/null || break; sleep 0.2; done
  kill -0 "$p" 2>/dev/null && { essai_tuer $(essai_descendants "$p") "$p"; echo "(tube toujours tenu après 180 s)" > "$R/p18.txt"; }
  wait "$p" 2>/dev/null; d=$(( $(date +%s) - t0 ))
  orph=$(essai_orphelins "$R/tmp-p18"); o=$?
  v "essai-depots-dns-hote.sh | tail -1 : rend la main, aucun orphelin dans son répertoire temporaire (11/12/2026 : dns.py, 6 h 24)" \
    "$o" "durée ${d} s ; dernière ligne : $(cat "$R/p18.txt") ; orphelins : $(tr '\n' ';' <<<"$orph")"
fi
if [ "$saut" = 0 ]; then echo "Bilan : $ok réussis, $ko échoués."; else echo "Bilan : $ok réussis, $ko échoués, $saut SAUTÉ (root requis) : essai INCOMPLET"; fi
[ "$ko" = 0 ] || exit 1
[ "$saut" = 0 ] || exit 77
exit 0
