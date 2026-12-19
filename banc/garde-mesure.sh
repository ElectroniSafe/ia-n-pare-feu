# IA-N Pare-feu — BANC SEULEMENT : MESURE-SANS-TRACE (10/12/2026). Fonctions SOURCÉES par les mesures qui posent des
# surcharges temporaires (banc/mesure-debit.sh : ExecStart de Suricata dans /run, AllowedCPUs « --runtime »).
# Passage 14 bis : une mesure tuée sans passer par sa fonction fin() a laissé Suricata sur 2 files sur 24 pendant des
# heures (preuves F1-F3, G1, AU3, AU4, AU6 en échec). Désormais :
#   mesure_dans_unite "$0" "$@"   relance la mesure dans SA PROPRE unité passagère « ianpf-banc-mesure-<id> »
#                                 (systemd-run --wait --pipe : la sortie reste celle de l'appelant) ;
#   garde_surcharge               dans cette unité, AVANT toute surcharge : unité de garde « ianpf-banc-surcharge-<id> »
#                                 liée à la mesure (BindsTo= + PartOf=) ; son ExecStopPost remet TOUT
#                                 (banc/restes-mesures.sh apres-mesure) : quand la mesure s'arrête, de quelque façon que
#                                 ce soit (fin normale, TERM, SIGKILL, « timeout » de l'appelant), systemd arrête la garde
#                                 et la remise se fait SANS intervention ;
#   surveiller_client             l'appelant (client systemd-run, « timeout », batterie) disparu -> TERM à la mesure ;
#   lever_garde                   fin normale : arrête la garde tout de suite (remise faite une seule fois, attendue).
# banc/restes-mesures.sh reste le second filet (avant chaque série de la batterie).
# Variables (essai hors ligne) : GM_SYSTEMD_RUN, GM_SYSTEMCTL, GM_RESTES (chemin de restes-mesures.sh).
# Licence : GPL-3.0-or-later
GM_RUN=${GM_SYSTEMD_RUN:-systemd-run}
GM_SC=${GM_SYSTEMCTL:-systemctl}
GM_ICI=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
GM_RESTES=${GM_RESTES:-$GM_ICI/restes-mesures.sh}
GM_ENV="COEURS DUREE GEN_CPUS SURICATA_EXTRA"   # réglages de la mesure transmis à l'unité

mesure_dans_unite() {   # <script> [arguments…] : ne revient pas (exec) hors unité ; revient tout de suite dans l'unité
  [ -n "${IANPF_MESURE_UNITE:-}" ] && return 0
  local script id u v envs=()
  script=$(readlink -f "$1"); shift
  case "$script" in ""|/) echo "REFUS : script de mesure introuvable"; return 2 ;; esac
  id=$(date +%Y%m%d%H%M%S)-$$
  u=ianpf-banc-mesure-$id
  for v in $GM_ENV; do [ -n "${!v+x}" ] && envs+=(-E "$v=${!v}"); done
  exec $GM_RUN --unit="$u" --collect --wait --pipe --quiet -p KillMode=control-group -p TimeoutStopSec=180 \
    -E IANPF_MESURE_UNITE="$u" -E IANPF_MESURE_CLIENT="$$" "${envs[@]}" /bin/bash "$script" "$@"
}

garde_surcharge() {     # 0 si la garde est en place ; sinon NON nul (la mesure ne doit rien surcharger)
  [ -n "${IANPF_MESURE_UNITE:-}" ] || { echo "REFUS : mesure hors de son unité (garde impossible)"; return 2; }
  [ -f "$GM_RESTES" ] || { echo "REFUS : $GM_RESTES absent"; return 2; }
  local nett=()
  [ -n "${GM_NETTOYAGE:-}" ] && nett=(-p "ExecStopPost=$GM_NETTOYAGE")   # remise propre à la mesure (banc)
  GM_GARDE=ianpf-banc-surcharge-${IANPF_MESURE_UNITE#ianpf-banc-mesure-}
  $GM_RUN --unit="$GM_GARDE" --collect --quiet \
    -p BindsTo="$IANPF_MESURE_UNITE.service" -p PartOf="$IANPF_MESURE_UNITE.service" \
    -p "ExecStopPost=/bin/bash $GM_RESTES apres-mesure" "${nett[@]}" \
    /bin/sleep infinity || { echo "REFUS : unité de garde $GM_GARDE non créée"; return 1; }
  $GM_SC -q is-active "$GM_GARDE.service" || { echo "REFUS : unité de garde $GM_GARDE inactive"; return 1; }
  return 0
}

surveiller_client() {   # en tâche de fond : l'appelant disparu -> TERM à la mesure (sa fin(), puis la garde)
  local c=${IANPF_MESURE_CLIENT:-} m=$$
  [ -n "$c" ] || return 0
  ( while kill -0 "$c" 2>/dev/null; do sleep 2; done; kill -TERM "$m" 2>/dev/null ) &
  GM_SURVEILLANT=$!
}

lever_garde() {         # arrêt de la garde = remise (ExecStopPost) jouée et attendue
  [ -n "${GM_GARDE:-}" ] || return 0
  [ -n "${GM_SURVEILLANT:-}" ] && kill "$GM_SURVEILLANT" 2>/dev/null
  $GM_SC stop "$GM_GARDE.service" 2>/dev/null || true
  GM_GARDE=""
}
