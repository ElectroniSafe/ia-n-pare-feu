#!/bin/bash
# IA-N Pare-feu — preuve SUR UNE BOX (audit interne ROO-2 / ROO-3 / IA-3) : chaque service confiné, pris tel qu'il
# tourne (son espace de montage, son espace réseau, son compte, ses capacités, sans nouveaux privilèges), ne doit
# PLUS pouvoir parler à systemd. L'essai ÉCHOUE si un appel D-Bus à org.freedesktop.systemd1 réussit, si
# « systemd-run » réussit, ou, pour ianpf-ia, si /etc/ianpf est écrivable. Aucun effet : l'appel D-Bus est une
# lecture (propriété Version) et systemd-run n'est lancé que si le bus répond (il serait alors refusé ou, en cas
# d'échec de l'essai, lancerait /bin/true).
# Usage : sudo banc/essai-confinement-systemd.sh        (à lancer APRÈS l'installation, banc dégelé)
# Licence : GPL-3.0-or-later
set -u
[ "$(id -u)" = 0 ] || { echo "à lancer en root"; exit 2; }
OK=0; KO=0
ok() { echo "OK    $*"; OK=$((OK+1)); }
ko() { echo "ECHEC $*"; KO=$((KO+1)); }

dans_service() {   # <pid> <commande…> : exécutée comme le service (espaces, uid/gid, capacités, no_new_privs)
  local pid=$1; shift
  local uid gid bnd
  uid=$(awk '/^Uid:/{print $2}' /proc/$pid/status); gid=$(awk '/^Gid:/{print $2}' /proc/$pid/status)
  bnd=$(awk '/^CapBnd:/{print $2}' /proc/$pid/status)
  # liste des capacités de l'ensemble limite du service, au format de setpriv (-all,+cap_x…)
  local caps="-all" i=0 v=$((16#$bnd))
  while [ $i -lt 64 ]; do
    if [ $(( (v >> i) & 1 )) = 1 ]; then n=$(capsh --decode=$(printf '%x' $((1 << i))) 2>/dev/null | sed 's/.*=//'); [ -n "$n" ] && caps="$caps,+$n"; fi
    i=$((i+1))
  done
  nsenter -t "$pid" -m -n -- setpriv --reuid="$uid" --regid="$gid" --clear-groups --inh-caps=-all \
    --bounding-set="$caps" --no-new-privs -- "$@"
}

essayer() {   # <unité>
  local u=$1 pid
  pid=$(systemctl show -p MainPID --value "$u" 2>/dev/null)
  if [ -z "$pid" ] || [ "$pid" = 0 ]; then echo "--    $u : inactif, non essayé"; return; fi
  if dans_service "$pid" busctl --system get-property org.freedesktop.systemd1 /org/freedesktop/systemd1 \
       org.freedesktop.systemd1.Manager Version >/dev/null 2>&1; then
    ko "$u : le bus système répond (systemd joignable)"
  else ok "$u : D-Bus org.freedesktop.systemd1 injoignable"; fi
  if dans_service "$pid" systemd-run --quiet --wait --collect /bin/true >/dev/null 2>&1; then
    ko "$u : systemd-run a lancé une unité passagère"
  else ok "$u : systemd-run refusé"; fi
  if [ "$u" = ianpf-ia.service ]; then
    if dans_service "$pid" /bin/sh -c 'touch /etc/ianpf/.essai-ia 2>/dev/null'; then
      rm -f /etc/ianpf/.essai-ia; ko "$u : /etc/ianpf écrivable"
    else ok "$u : /etc/ianpf en lecture seule"; fi
  fi
}

for u in ianpf-portail.service ianpf-categories.service ianpf-ia.service ianpf-agent.service \
         ianpf-postes-surveillant.service; do   # (ianpf-adresses pilote ianpf-dhcp et Unbound : hors liste)
  essayer "$u"
done
echo; echo "$OK OK, $KO ECHEC"
# COMPTE OBLIGATOIRE (10/12/2026) : total normalisé, lu par la batterie
echo "== essai-confinement-systemd : $OK OK, $KO échec(s)"; echo "ok=$OK ko=$KO"
[ "$KO" = 0 ]
