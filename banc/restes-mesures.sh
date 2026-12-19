#!/bin/bash
# IA-N Pare-feu — BANC SEULEMENT : restes des mesures de débit / matériel, et inspection COMPLÈTE avant les séries.
# P14B-PREUVES (passage 14 bis, 10/12/2026) : preuves 67/5 (F1, F2, F3, G1, K4) alors que le passage 12 donnait 72/0.
# Cause de F1-F3 et G1 : le 10/12 à 06:27:36, banc/mesure-debit.sh (série mesure-debit-m5 du passage 13 bis) avait
# posé, pour son essai à 2 cœurs, une surcharge TEMPORAIRE de l'unité Suricata dans /run :
#   /run/systemd/system/ianpf-suricata.service.d/zz-mesure-debit.conf   (ExecStart … -q 0 -q 1 : 2 files)
#   /run/systemd/system.control/ianpf-suricata.service.d/50-AllowedCPUs.conf   (AllowedCPUs=0 2)
# La batterie a été relancée 34 s plus tard (reprise 06:28:10) : mesure-debit tué sans passer par sa fonction fin(),
# ces deux fichiers sont restés (ils ne disparaissent qu'au redémarrage du serveur). Tous les démarrages suivants de
# Suricata n'écoutaient que 2 files sur les 24 de la règle nft « queue flags bypass to 0-23 » : le trafic des 22
# autres files passait SANS inspection (07:28:10 -> 07:35:07 : « Treated: Pkts 0 »). Plus d'alerte Suricata pour
# l'attaque web (F1, donc ni bannissement ni F2, ni décision CrowdSec F3) ni pour le balayage nmap (G1). La garde du
# produit l'avait vu (07:02:29 « Inspection Suricata incomplète : 2 file(s) écoutée(s) sur 24 »), la batterie non.
#   banc/restes-mesures.sh retirer   retire ces restes (et l'AllowedCPUs de system.slice des autres mesures),
#                                    recharge systemd, relance Suricata s'il tournait
#   banc/restes-mesures.sh verifier  0 si Suricata écoute TOUTES les files de la règle nft (et aucun reste), sinon 1
#   banc/restes-mesures.sh assurer   verifier ; sinon retirer puis verifier de nouveau (attente bornée)
#   banc/restes-mesures.sh apres-mesure   MESURE-SANS-TRACE (10/12) : appelé par l'ExecStopPost de l'unité de garde
#                                    « ianpf-banc-surcharge-… » (banc/mesure-debit.sh) : retirer, puis relancer TOUJOURS
#                                    Suricata (nombre de files livré, plus d'AllowedCPUs) et le pare-feu (règle nft
#                                    d'inspection remise) s'ils tournaient ; jamais d'arrêt sur une erreur
# Variables (essai hors ligne) : RM_RUN (défaut /run/systemd), RM_SYSTEMCTL, RM_NFQ (fichier nfnetlink_queue lu),
# RM_PLAGE (plage attendue), RM_ATTENTE (secondes), RM_PAS.
# Licence : GPL-3.0-or-later
set -euo pipefail
RUN=${RM_RUN-/run/systemd}   # vide = refusé (seule l'absence de la variable donne la valeur par défaut)
SC=${RM_SYSTEMCTL:-systemctl}
ATTENTE=${RM_ATTENTE:-120}; PAS=${RM_PAS:-2}
case "$RUN" in ""|/|/run|/etc|/etc/systemd) echo "REFUS : racine des surcharges invalide ($RUN)"; exit 2 ;; esac
RESTE_DEBIT="$RUN/system/ianpf-suricata.service.d/zz-mesure-debit.conf"
RESTE_CPU="$RUN/system.control/ianpf-suricata.service.d/50-AllowedCPUs.conf"
RESTE_SLICE="$RUN/system.control/system.slice.d/50-AllowedCPUs.conf"

plage() {   # « 0-23 » ou « 0 »
  if [ -n "${RM_PLAGE:-}" ]; then echo "$RM_PLAGE"; return; fi
  /opt/ianpf/bin/ianpf-suricata-files --plage
}
nfq() {     # contenu de /proc/net/netfilter/nfnetlink_queue dans l'espace de la box
  if [ -n "${RM_NFQ:-}" ]; then cat "$RM_NFQ" 2>/dev/null || true; return; fi
  local ns; ns=$(sed -n 's/^NETNS=//p' /etc/ianpf/ianpf.conf 2>/dev/null | tr -d '"' || true)
  if [ -n "$ns" ]; then ip netns exec "$ns" cat /proc/net/netfilter/nfnetlink_queue 2>/dev/null || true
  else cat /proc/net/netfilter/nfnetlink_queue 2>/dev/null || true; fi
}
# P15-RESTES (passage 15, 10/12/2026) : « retirer » supprimait les drop-ins 50-AllowedCPUs.conf puis lançait
# « set-property --runtime … AllowedCPUs= », qui les RÉÉCRIT aussitôt avec « AllowedCPUs= » VIDE (annulation, sans
# effet). « verifier » jugeait sur la seule PRÉSENCE des fichiers : échec perpétuel alors que 24 files sur 24 étaient
# écoutées, Suricata relancé pour rien, chaque série sautée (rc=91). Désormais un reste = une surcharge zz-mesure-*.conf
# de Suricata, ou un drop-in AllowedCPUs NON vide ; le jugement final porte sur la restriction EFFECTIVE
# (systemctl show -p AllowedCPUs, Suricata et system.slice ; vide = aucune). Un drop-in d'annulation vide est neutre :
# laissé, jamais compté.
cpus_fichier() {   # valeur d'un drop-in : la DERNIÈRE ligne « AllowedCPUs= » (vide = annulation)
  sed -n 's/^[[:space:]]*AllowedCPUs[[:space:]]*=//p' "$1" 2>/dev/null | tail -1 | tr -d '[:space:]'
}
restes() {  # restes présents : surcharges zz-mesure-* de Suricata, drop-ins AllowedCPUs NON vides
  local f
  for f in "$RUN"/system/ianpf-suricata.service.d/zz-mesure-*.conf; do [ -e "$f" ] && echo "$f"; done
  # neutre = au moins une ligne « AllowedCPUs= » et la dernière est VIDE ; tout autre contenu (illisible) = reste
  for f in "$RESTE_CPU" "$RESTE_SLICE"; do
    [ -e "$f" ] || continue
    if ! grep -qE '^[[:space:]]*AllowedCPUs[[:space:]]*=' "$f" 2>/dev/null || [ -n "$(cpus_fichier "$f")" ]; then echo "$f"; fi
  done
  return 0
}
effectif() {   # restrictions de processeurs EFFECTIVES selon systemd (« » si aucune)
  local u v o=""
  for u in ianpf-suricata.service system.slice; do
    v=$($SC show -p AllowedCPUs --value "$u" 2>/dev/null | tr -d '[:space:]' || true)
    [ -n "$v" ] && o="$o$u=$v "
  done
  echo "${o% }"
}
verifier() {
  local p a b attendues lues r e
  p=$(plage); a=${p%-*}; b=${p#*-}
  [[ $a =~ ^[0-9]+$ && $b =~ ^[0-9]+$ ]] || { echo "plage de files illisible : « $p »"; return 1; }
  attendues=$((b - a + 1))
  # colonne 1 = numéro de file, colonne 2 = lecteur (0 = aucun) ; seules les files de la plage comptent
  lues=$(nfq | awk -v a="$a" -v b="$b" '$1>=a && $1<=b && $2!=0 {n++} END{print n+0}')
  r=$(restes | tr '\n' ' ')
  e=$(effectif)
  echo "inspection : $lues file(s) écoutée(s) sur $attendues (règle nft $p)${r:+ ; restes de mesure : $r}${e:+ ; restriction de processeurs effective : $e}"
  [ "$lues" -ge "$attendues" ] && [ -z "$r" ] && [ -z "$e" ]
}
retirer() {
  local f n=0 actif=non e
  $SC -q is-active ianpf-suricata.service 2>/dev/null && actif=oui
  e=$(effectif)
  for f in $(restes); do
    case $f in "$RUN"/system/ianpf-suricata.service.d/zz-mesure-*.conf|"$RUN"/system.control/*/50-AllowedCPUs.conf) ;;
      *) echo "REFUS : $f hors des restes connus"; return 2 ;; esac
    echo "reste retiré : $f ($(tr '\n' ' ' < "$f" | cut -c1-160))"
    rm -f -- "$f"; n=$((n + 1))
  done
  # propriété « runtime » remise à vide SEULEMENT s'il y avait une restriction (reste retiré ou valeur effective) :
  # la commande réécrit un drop-in d'annulation VIDE, neutre (P15-RESTES : jamais compté comme reste)
  if [ "$n" -gt 0 ] || [ -n "$e" ]; then
    $SC set-property --runtime ianpf-suricata.service AllowedCPUs= >/dev/null 2>&1 || true
    $SC set-property --runtime system.slice AllowedCPUs= >/dev/null 2>&1 || true
    $SC daemon-reload
  fi
  if { [ "$n" -gt 0 ] || [ -n "$e" ]; } && [ "$actif" = oui ]; then
    $SC restart ianpf-suricata.service; echo "Suricata relancé sans les restes"
  fi
  echo "restes retirés : $n${e:+ (restriction effective levée : $e)}"
}
apres_mesure() {
  local u
  retirer || true
  for u in ianpf-suricata.service ianpf-pare-feu.service; do
    if $SC -q is-active "$u" 2>/dev/null; then $SC restart "$u" || echo "relance de $u échouée"; fi
  done
  echo "état d'avant la mesure remis (garde de surcharge)"
}
case "${1:-}" in
  verifier) verifier ;;
  retirer) retirer ;;
  apres-mesure) apres_mesure ;;
  assurer)
    if verifier; then exit 0; fi
    retirer
    t=0
    while [ "$t" -lt "$ATTENTE" ]; do verifier >/dev/null && { verifier; exit 0; }; sleep "$PAS"; t=$((t + PAS)); done
    verifier || { echo "ÉCHEC : inspection toujours incomplète après $ATTENTE s"; exit 1; } ;;
  *) echo "usage : $0 verifier|retirer|assurer|apres-mesure"; exit 2 ;;
esac
