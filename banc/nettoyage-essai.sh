# shellcheck shell=bash
# IA-N Pare-feu — nettoyage commun des essais et preuves du banc (P19, 11/12/2026). À sourcer.
# Passage 19 : essai-depots-dns-hote.sh laissait « python3 -I /tmp/tmp.X/dns.py bureau … » vivant (parent 1, dans son
# espace réseau jetable) : lancé par une FONCTION en arrière-plan (B_ … &), seul le sous-shell était tué ; le serveur
# avait hérité de la sortie de l'appelant et le « | tail -1 » de celui-ci a attendu de 01:51 à 08:15.
#   essai_pieger [commande] : EXIT -> tous les descendants tués, puis <commande>, puis les processus qui tiennent
#                             encore ESSAI_TMP (si posé) ; INT -> exit 130, TERM -> exit 143 (donc par EXIT aussi).
#   essai_descendants <pid> : descendants de <pid>, feuilles d'abord (espaces réseau compris : même espace de PID).
#   essai_tenants <rép.>    : processus dont la ligne de commande, le répertoire courant ou un descripteur est dans <rép.>.
#   essai_tuer <pid…>       : TERM, 1 s au plus, puis KILL.
# Les serveurs d'essai se lancent détachés : « cmd </dev/null >journal 2>&1 & » (banc/essai-orphelins.sh le vérifie).
# Licence : GPL-3.0-or-later

# awk résolu UNE fois, au chargement (P31-ORPHELINS, 16/12/2026) : essai-depots-dns-hote.sh monte un /etc privé, où le
# lien /usr/bin/awk -> /etc/alternatives/awk est cassé ; le nettoyage final ne trouvait plus awk et ne tuait rien.
ESSAI_AWK=$(readlink -f "$(command -v awk 2>/dev/null)" 2>/dev/null); [ -x "${ESSAI_AWK:-}" ] || ESSAI_AWK=awk
essai_descendants() {
  ps -e -o pid=,ppid= 2>/dev/null | "$ESSAI_AWK" -v r="$1" '
    { e[$2] = e[$2] " " $1 }
    function d(p,   n, i, f) { n = split(e[p], f, " "); for (i = 1; i <= n; i++) { d(f[i]); print f[i] } }
    END { d(r) }'
  return 0
}
essai_ancetres() {   # pid courant et ses ancêtres (jamais tués ni comptés)
  local p=${1:-$BASHPID}
  while [ -n "$p" ] && [ "$p" != 0 ]; do echo "$p"; p=$(ps -o ppid= -p "$p" 2>/dev/null | tr -d ' '); done
  return 0
}
essai_tenants() {   # $1 = répertoire
  local dir=${1%/} d p c anc
  case $dir in ""|/|/tmp|/run|/var/tmp) return 0 ;; esac
  anc=" $(essai_ancetres "$BASHPID" | tr '\n' ' ') $$ "
  # passage 20 : la boucle shell sur /proc prenait 14 s sur le banc (centaines de processus) -> grep/find (outils en C)
  { grep -lsaF -- "$dir" /proc/[0-9]*/cmdline 2>/dev/null
    find /proc/[0-9]*/cwd -maxdepth 0 \( -lname "$dir" -o -lname "$dir/*" \) 2>/dev/null
    find /proc/[0-9]*/fd -mindepth 1 -maxdepth 1 \( -lname "$dir" -o -lname "$dir/*" \) 2>/dev/null
  } | cut -d/ -f3 | sort -un | while read -r p; do
    case $anc in *" $p "*) continue ;; esac
    # (« -s » ne vaut rien sous /proc : taille toujours 0) ; ligne de commande vide = fil noyau, jamais compté
    if [ -n "$( { tr -d '\0' < "/proc/$p/cmdline"; } 2>/dev/null | head -c 1)" ]; then echo "$p"; fi
  done || true
  return 0
}
essai_tuer() {
  local p i reste
  [ $# -gt 0 ] || return 0
  kill -TERM "$@" 2>/dev/null
  for i in 1 2 3 4 5 6 7 8 9 10; do
    reste=""
    for p in "$@"; do case $(ps -o stat= -p "$p" 2>/dev/null) in ""|Z*) ;; *) reste="$reste $p" ;; esac; done
    [ -n "$reste" ] || return 0
    sleep 0.1
  done
  # shellcheck disable=SC2086
  kill -KILL $reste 2>/dev/null
  return 0
}
essai_nettoyer() {
  local l
  l=$(essai_descendants "$$"); [ -z "$l" ] || essai_tuer $l
  if [ -n "${ESSAI_TMP:-}" ]; then l=$(essai_tenants "$ESSAI_TMP"); [ -z "$l" ] || essai_tuer $l; fi
  return 0
}
essai_pieger() {   # $1 = commande de nettoyage propre à l'essai (facultative)
  ESSAI_PIEGE=${1:-:}
  trap 'essai_rc=$?; trap "" INT TERM; essai_nettoyer; eval "$ESSAI_PIEGE"; essai_nettoyer; exit $essai_rc' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
}
essai_orphelins() {   # $1 = racine TMPDIR donnée à un essai terminé : processus qui la tiennent encore (tués) ; 1 s'il y en a
  local l
  l=$(essai_tenants "$1")
  [ -n "$l" ] || return 0
  ps -o pid=,ppid=,args= -p "$(echo $l | tr ' ' ',')" 2>/dev/null | cut -c1-160
  essai_tuer $l
  return 1
}
