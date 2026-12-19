#!/bin/bash
# IA-N Pare-feu - banc : met en pause les mises à jour automatiques d'Ubuntu DU SERVEUR DE BANC
# (pas du produit) pendant une batterie, avec un filet qui remet tout en place au bout de 6 h maximum.
# décision de l'éditeur du 10/12/2026 (incident du passage 13 bis : unattended-upgrades a relancé la batterie).
#   pause-maj-hote.sh poser   <dossier>   -> remet d'abord un état resté noté (passage interrompu), attend la fin
#                                            d'apt/dpkg, note l'état, arrête et masque (runtime), pose le filet
#   pause-maj-hote.sh remettre <dossier>  -> remet l'état noté, vérifie, annule le filet
#   pause-maj-hote.sh filet               -> (lancé par le filet seul) remet l'état noté sans dossier de batterie
# Ne déclenche JAMAIS de mise à jour, n'interrompt JAMAIS apt/dpkg, ne touche ni au réseau ni au netplan.
# Relecture (service root, 10/12) :
#   - « systemctl is-enabled » rend « masked-runtime » pour un masque runtime : l'ancienne vérification (= masked)
#     ne voyait jamais un masque resté en place, et un masque runtime d'ORIGINE était noté « non » puis retiré ;
#   - filet non posé (systemd-run en échec) : les minuteries restaient masquées sans filet -> remise immédiate + échec ;
#   - apt relancé entre l'attente et le masque : nouvelle attente après le masque ;
#   - attente bornée (PMH_ATTENTE_MAX, 2 h par défaut) : au-delà, échec (batterie ARRÊTÉE), apt jamais interrompu.
# Essai hors ligne : banc/essai-pause-maj-hote.sh (faux systemctl, pgrep, systemd-run ; variables PMH_*).
# Licence : GPL-3.0-or-later
set -euo pipefail
MINUTERIES="apt-daily.timer apt-daily-upgrade.timer"
DOSSIER_ETAT=${PMH_DOSSIER:-/var/lib/ianpf-banc}
case "$DOSSIER_ETAT" in ""|/) echo "pause-maj-hote : REFUS, dossier d'état vide ou /" >&2; exit 2 ;; esac
ETAT=$DOSSIER_ETAT/pause-maj-hote.etat
COPIE=$DOSSIER_ETAT/pause-maj-hote.sh
FILET=ianpf-banc-filet-maj-hote
PAS=${PMH_PAS:-10}
ATTENTE_MAX=${PMH_ATTENTE_MAX:-7200}
ICI=$(readlink -f "$0")
[ "${PMH_ID:-$(id -u)}" = 0 ] || { echo "pause-maj-hote : root requis" >&2; exit 2; }

journal() { local d="${1:-}"; shift; echo "pause-maj-hote $(date '+%F %T') : $*"; if [ -n "$d" ] && [ -d "$d" ]; then echo "pause-maj-hote : $*" >> "$d/journal.txt"; fi; }

apt_occupe() {
  pgrep -x apt-get >/dev/null || pgrep -x apt >/dev/null || pgrep -x dpkg >/dev/null || pgrep -f "/usr/bin/unattended-upgrade( |$)" >/dev/null \
    || systemctl is-active --quiet apt-daily.service apt-daily-upgrade.service 2>/dev/null
}

attendre_apt() {   # attendre_apt <dossier> : 0 = libre, 1 = encore occupé après ATTENTE_MAX (jamais interrompu)
  local d="$1" n=0
  while apt_occupe; do
    [ "$n" = 0 ] && journal "$d" "apt/dpkg en cours : attente de sa fin (jamais interrompu)"
    n=$((n+1))
    if [ $((n*PAS)) -ge "$ATTENTE_MAX" ]; then journal "$d" "ÉCHEC : apt/dpkg encore en cours après $((n*PAS)) s"; return 1; fi
    sleep "$PAS"
  done
  if [ "$n" -gt 0 ]; then journal "$d" "apt/dpkg terminé après $((n*PAS)) s"; fi
  return 0
}

masque_de() { case "$(systemctl is-enabled "$1" 2>/dev/null || true)" in masked) echo oui ;; masked-runtime) echo runtime ;; *) echo non ;; esac; }

remettre_etat() {
  local d="${1:-}"
  [ -s "$ETAT" ] || { journal "$d" "aucun état noté : rien à remettre"; return 0; }
  local ko=0 u masque actif m2 a2
  while read -r u masque actif; do
    [ -n "$u" ] || continue
    # masque runtime posé par nous retiré seulement si la minuterie n'était PAS masquée à l'origine
    if [ "$masque" = non ]; then systemctl unmask --runtime "$u" >/dev/null 2>&1 < /dev/null || ko=1; fi
    if [ "$actif" = active ]; then systemctl start "$u" >/dev/null 2>&1 < /dev/null || ko=1; fi
    m2=$(masque_de "$u"); a2=$(systemctl is-active "$u" 2>/dev/null < /dev/null || true)
    [ "$m2" = "$masque" ] || ko=1
    if [ "$actif" = active ] && [ "$a2" != active ]; then ko=1; fi
    journal "$d" "$u remis : masqué=$m2 actif=$a2 (avant : masqué=$masque actif=$actif)"
  done < "$ETAT"
  if [ "$ko" = 0 ]; then mv -f "$ETAT" "$ETAT.remis-$(date +%Y%m%d_%H%M%S)"; journal "$d" "état d'origine remis et vérifié"
  else journal "$d" "ÉCHEC : état d'origine NON remis entièrement (état gardé : $ETAT)"; return 1; fi
}

filet_annuler() {
  systemctl stop "$FILET.timer" >/dev/null 2>&1 || true
  systemctl reset-failed "$FILET.timer" "$FILET.service" >/dev/null 2>&1 || true
}

case "${1:-}" in
  poser)
    D="${2:?dossier de batterie}"
    mkdir -p "$DOSSIER_ETAT"
    if [ -s "$ETAT" ]; then
      journal "$D" "un état noté existe déjà (passage précédent interrompu) : remise d'abord"
      remettre_etat "$D" || { journal "$D" "ÉCHEC : l'état resté noté n'a pas pu être remis"; exit 1; }
    fi
    filet_annuler
    attendre_apt "$D" || exit 1
    : > "$ETAT.tmp"
    for u in $MINUTERIES; do
      m=$(masque_de "$u")
      a=$(systemctl is-active "$u" 2>/dev/null || true); [ "$a" = active ] || a=inactive
      echo "$u $m $a" >> "$ETAT.tmp"
    done
    mv -f "$ETAT.tmp" "$ETAT"
    for u in $MINUTERIES; do
      systemctl stop "$u" >/dev/null 2>&1 || true
      [ "$(masque_de "$u")" = non ] && { systemctl mask --runtime "$u" >/dev/null 2>&1 || true; }
    done
    # filet AVANT toute attente supplémentaire : la remise est garantie même si la batterie meurt ici
    install -m 700 "$ICI" "$COPIE"   # copie hors des sources : la copie du banc est remplacée à chaque passage
    if ! systemd-run --quiet --unit "$FILET" --on-active=6h --timer-property=AccuracySec=1min /bin/bash "$COPIE" filet; then
      journal "$D" "ÉCHEC : filet de 6 h non posé, remise immédiate"
      remettre_etat "$D" || true; exit 1
    fi
    ko=0
    for u in $MINUTERIES; do
      [ "$(masque_de "$u")" != non ] && [ "$(systemctl is-active "$u" 2>/dev/null || true)" != active ] || ko=1
    done
    if [ "$ko" != 0 ]; then journal "$D" "ÉCHEC : minuteries non masquées ou encore actives, remise immédiate"; remettre_etat "$D" || true; filet_annuler; exit 1; fi
    # une tâche apt partie entre l'attente et le masque : on attend aussi sa fin (jamais interrompue)
    if ! attendre_apt "$D"; then remettre_etat "$D" || true; filet_annuler; exit 1; fi
    journal "$D" "mises à jour de l'hôte en pause ($(tr '\n' ';' < "$ETAT")) ; filet posé : remise automatique dans 6 h au plus"
    ;;
  remettre)
    D="${2:-}"
    rc=0; remettre_etat "$D" || rc=$?
    filet_annuler
    journal "$D" "filet annulé"
    exit $rc
    ;;
  filet)
    journal "" "filet de 6 h déclenché : remise de l'état d'origine"
    remettre_etat ""
    ;;
  *) echo "usage : $0 poser|remettre <dossier> | filet" >&2; exit 2 ;;
esac
