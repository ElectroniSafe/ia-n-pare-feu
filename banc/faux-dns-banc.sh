#!/bin/bash
# IA-N Pare-feu — branche l'Unbound de la box sur le FAUX DNS du banc (banc/faux-dns.py) pour la batterie.
#   faux-dns-banc.sh on   : faux DNS lancé dans rp-net (faux Internet, adresse de documentation), fichier
#                           /run/ianpf-banc/faux-dns posé, Unbound redémarré (ianpf-unbound-conf le lit : seul
#                           résolveur amont = faux DNS, validation DNSSEC levée) ; vérifié par une requête.
#                           Déjà en place et vérifié : rien n'est redémarré.
#   faux-dns-banc.sh off  : fichier retiré, Unbound redémarré (DNS4EU / Quad9, validation), faux DNS arrêté.
#                           Vérification par un nom LOCAL (sain.ianpf.test) : aucune requête vers Internet.
#   faux-dns-banc.sh etat : « en place » / « retiré ».
# Variables : FAUX_DNS_IP (défaut 198.51.100.35, dans rp-net), FAUX_DNS_JOURNAL (requêtes reçues : heure, client,
# nom, type, code ; noms d'essai seulement). Codes : 0 réussi ; 1 échec (détail sur la sortie d'erreur) ; 2 usage.
# Licence : GPL-3.0-or-later
set -u
ICI=$(cd "$(dirname "$0")" && pwd -P)
IP=${FAUX_DNS_IP:-198.51.100.35}
DRAPEAU=/run/ianpf-banc/faux-dns
UNITE=ianpf-banc-faux-dns
OVR=/run/systemd/system/ianpf-unbound.service.d/zz-banc-faux-dns.conf
SCRIPT_RUN=/run/ianpf-banc/faux-dns-unbound.sh
JOURNAL=${FAUX_DNS_JOURNAL:-/var/lib/ianpf/faux-dns-requetes.txt}
BOX="ip netns exec rp-box"
. /opt/ianpf/bin/ianpf-conf.sh 2>/dev/null && ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : banc seulement (MODE=banc)." >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo." >&2; exit 1; }
case $IP in 198.51.100.*|203.0.113.*|192.0.2.*) ;; *) echo "FAUX_DNS_IP « $IP » : adresse de documentation attendue" >&2; exit 2;; esac

repond() {   # repond <nom> <adresse attendue> : la box (127.0.0.1 dans rp-box) donne cette réponse
  local i
  for i in $(seq 1 60); do
    [ "$($BOX dig +short +time=1 +tries=1 "$1" @127.0.0.1 2>/dev/null | head -1)" = "$2" ] && return 0
    sleep 1
  done
  return 1
}
local_ok() {   # nom local du banc (local-data) : prouve qu'Unbound répond, sans rien demander au-dehors
  repond sain.ianpf.test 198.51.100.80
}

case ${1:-} in
  on)
    if [ "$(cat "$DRAPEAU" 2>/dev/null)" = "$IP" ] && systemctl -q is-active "$UNITE" && [ -s "$OVR" ] \
       && repond example.com 198.51.100.80; then
      echo "faux DNS déjà en place ($IP)"; exit 0
    fi
    ip -n rp-net addr add "$IP/24" dev net0 2>/dev/null
    if ! systemctl -q is-active "$UNITE"; then
      systemctl reset-failed "$UNITE" 2>/dev/null
      systemd-run --quiet --collect --unit="$UNITE" -p MemoryMax=64M -p CPUQuota=20% \
        /usr/sbin/ip netns exec rp-net /usr/bin/python3 -I "$ICI/faux-dns.py" --ecoute "$IP" --journal "$JOURNAL" \
        || { echo "faux DNS : lancement refusé" >&2; exit 1; }
    fi
    ok=0; for i in $(seq 1 20); do ip netns exec rp-net dig +short +time=1 +tries=1 example.com "@$IP" 2>/dev/null | grep -qx 198.51.100.80 && { ok=1; break; }; sleep 0.5; done
    [ $ok = 1 ] || { echo "faux DNS : aucune réponse sur $IP" >&2; exit 1; }
    mkdir -p "$(dirname "$DRAPEAU")"; echo "$IP" > "$DRAPEAU"
    # passage 6 (09/12/2026) : ne dépend plus de la version installée (ancienne : drapeau ignoré ; nouvelle : modèle
    # refusé par unbound-checkconf) -> après ianpf-unbound-conf, banc/faux-dns-unbound.sh (copie root dans /run) force
    # le faux DNS dans la configuration ; unité d'exécution dans /run (disparaît au redémarrage, retirée par « off »)
    install -m 700 -o root -g root "$ICI/faux-dns-unbound.sh" "$SCRIPT_RUN"
    mkdir -p "$(dirname "$OVR")"
    printf '[Service]\n# BANC (banc/faux-dns-banc.sh) : faux DNS forcé après ianpf-unbound-conf, quelle que soit la version\nExecStartPre=+/bin/sh %s\n' \
      "$SCRIPT_RUN" > "$OVR"
    systemctl daemon-reload
    systemctl restart ianpf-unbound || { echo "Unbound de la box : démarrage refusé avec le faux DNS (journalctl -u ianpf-unbound)" >&2; exit 1; }
    repond example.com 198.51.100.80 || { echo "Unbound de la box : pas de réponse du faux DNS (example.com)" >&2; exit 1; }
    grep -q "forward-addr: $IP" /etc/ianpf/unbound.conf || { echo "Unbound : forward-addr $IP absent de la configuration" >&2; exit 1; }
    echo "faux DNS en place : $IP (Unbound de la box : seul résolveur amont)" ;;
  off)
    rm -f "$DRAPEAU" "$OVR" "$SCRIPT_RUN"; rmdir "$(dirname "$OVR")" 2>/dev/null
    systemctl daemon-reload
    systemctl restart ianpf-unbound
    local_ok || echo "Unbound de la box : pas de réponse locale après retrait" >&2
    systemctl stop "$UNITE" 2>/dev/null
    ip -n rp-net addr del "$IP/24" dev net0 2>/dev/null
    grep -q "forward-addr: $IP" /etc/ianpf/unbound.conf 2>/dev/null && { echo "Unbound : faux DNS encore configuré" >&2; exit 1; }
    echo "faux DNS retiré" ;;
  etat)
    if [ -s "$DRAPEAU" ] && systemctl -q is-active "$UNITE"; then echo "en place ($(cat "$DRAPEAU"))"; else echo "retiré"; fi ;;
  *) echo "usage : faux-dns-banc.sh on|off|etat" >&2; exit 2 ;;
esac
