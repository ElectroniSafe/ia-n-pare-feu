#!/bin/bash
# IA-N Pare-feu — BANC : P15B-SORTIE (10/12/2026). Preuve finale « aucune sortie » par CAPTURE de la sortie de eno2
# pendant TOUTE la batterie (en-têtes seulement, -s 96). Au passage 15 bis, 21 noms réels (dont le portail) étaient
# partis par le résolveur de l'HÔTE (systemd-resolved -> 192.168.2.254, routeur du bureau) : la garde par cgroup n'en
# voyait rien (127.0.0.53 = privé, résolveur hors des unités surveillées).
#   capture-sortie.sh poser <dossier> [unité-batterie]  tcpdump -Q out lancé en unité « batterie-capture-… » liée
#        (BindsTo) à l'unité de la batterie : arrêtée avec elle, même tuée (filet). Seul trafic NON capturé : SSH
#        (port 22, dans les deux sens) et interface du banc (port source 9443) vers le réseau LOCAL.
#   capture-sortie.sh analyser <dossier> <depuis-epoch> [permis…]
#        lit la capture (banc/capture-sortie-analyse.py, sans tcpdump) : paquets SORTIS depuis <depuis> qui ne sont
#        pas du trafic voulu -> liste + « sortie=N » en dernière ligne ; code 0 si 0, 1 sinon (capture absente ou
#        illisible = 1, jamais « 0 » par défaut). Sortie = destination hors des réseaux locaux de eno2 (lien local et
#        multidiffusion exclus), OU toute requête DNS (53/853), même vers le routeur du bureau. Voulu (liste fixe) :
#        adresses passées en « permis » (dépôts pendant l'installation, portail si PORTAIL_REEL_IPS) et NTP de
#        l'hôte (udp 123, chrony : D-CAPTURE-NTP, compté à part, jamais comme sortie du produit).
#   capture-sortie.sh retirer <dossier>                 arrêt, empreinte sha256 rangée avec la capture
# Variables (essai hors ligne) : CS_IF (eno2), CS_TCPDUMP, CS_SYSTEMCTL, CS_SYSTEMD_RUN, CS_RESEAUX (réseaux locaux).
# Licence : GPL-3.0-or-later
set -euo pipefail
ICI=$(cd "$(dirname "$0")" && pwd)
IF=${CS_IF:-${BANC_HOTE_IF:-eno2}}
TCPDUMP=${CS_TCPDUMP:-tcpdump}; SC=${CS_SYSTEMCTL:-systemctl}; SR=${CS_SYSTEMD_RUN:-systemd-run}
dossier() {
  local d=${1:-}
  case "$d" in ""|/|/root|/home|/etc|/run|/tmp|/var|/usr|/opt|/mnt/?|/mnt/?/) echo "REFUS : dossier invalide (${d:-vide})" >&2; exit 2 ;; esac
  [ -d "$d" ] || { echo "REFUS : $d absent" >&2; exit 2; }
  [ "$(cd "$d" && pwd -P)" != "$(cd "$ICI/.." && pwd -P)" ] || { echo "REFUS : racine des sources" >&2; exit 2; }
}
unite() { echo "batterie-capture-$(printf '%s' "$(basename "$1")" | tr -c 'A-Za-z0-9_-' '_' | cut -c1-40)"; }
reseaux() {   # réseaux locaux de l'interface (IPv4 et IPv6 globaux), séparés par des espaces ; jamais vide
  if [ -n "${CS_RESEAUX:-}" ]; then echo "$CS_RESEAUX"; return; fi
  local r; r=$(ip -o addr show dev "$IF" 2>/dev/null | awk '$3 ~ /^inet6?$/ && $0 !~ / scope link/ {print $4}' | python3 -I -c '
import ipaddress, sys
print(" ".join(sorted({str(ipaddress.ip_interface(x).network) for x in sys.stdin.read().split()})))')
  [ -n "$r" ] || { echo "REFUS : aucun réseau local sur $IF" >&2; exit 2; }
  echo "$r"
}
filtre_capture() {   # tout ce qui sort, sauf les réponses SSH (22) et interface du banc (9443) vers le réseau local
  local r n4=""
  for r in $(reseaux); do case $r in *:*) ;; *) n4="${n4:+$n4 or }dst net $r" ;; esac; done
  if [ -n "$n4" ]; then echo "not ((tcp port 22 or tcp src port 9443) and ($n4))"; else echo "greater 0"; fi
}
case "${1:-}" in
  poser)
    D=${2:-}; dossier "$D"; U=$(unite "$D"); F=$(filtre_capture)
    $SC stop "$U" >/dev/null 2>&1 || true
    lie=(); [ -n "${3:-}" ] && lie=(-p "BindsTo=$3" -p "After=$3")
    $SR --unit="$U" --collect "${lie[@]}" -p KillSignal=SIGINT \
      "$TCPDUMP" -i "$IF" -Q out -s 96 -n -U -w "$D/capture-$IF.pcap" "$F" >/dev/null
    for _ in 1 2 3 4 5 6; do [ -e "$D/capture-$IF.pcap" ] && break; sleep 0.5; done
    $SC -q is-active "$U" && [ -e "$D/capture-$IF.pcap" ] || { echo "capture NON posée ($U)"; exit 1; }
    echo "capture posée : $U, $D/capture-$IF.pcap (en-têtes 96 octets, sortie de $IF ; filtre : $F)" ;;
  analyser)
    D=${2:-}; dossier "$D"; depuis=${3:-0}; if [ $# -ge 3 ]; then shift 3; else shift $#; fi
    python3 -I -B "$ICI/capture-sortie-analyse.py" "$D/capture-$IF.pcap" "$depuis" "$(reseaux)" "$@" ;;
  retirer)
    D=${2:-}; dossier "$D"; U=$(unite "$D")
    $SC stop "$U" >/dev/null 2>&1 || true
    f="$D/capture-$IF.pcap"
    if [ -e "$f" ]; then (cd "$D" && sha256sum "capture-$IF.pcap" > "capture-$IF.pcap.sha256"); echo "capture retirée : $(cat "$f.sha256")"
    else echo "capture absente"; exit 1; fi ;;
  *) echo "usage : $0 poser|analyser|retirer <dossier> …"; exit 2 ;;
esac
