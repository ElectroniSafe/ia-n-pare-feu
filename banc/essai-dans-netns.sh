#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (root, espaces de montage et réseau privés, rien ne sort) : ianpf_commun.dans_netns.
# Passage 10 (09/12) : ianpf-inventaire, déjà dans l'espace de la box (NetworkNamespacePath=), lançait quand même
# « ip netns exec rp-box … » ; sous SystemCallFilter=@system-service (pas de @mount) cela échouait : ports du pont
# inconnus, ensemble « objets » vu absent, aucun nouvel appareil inventorié (preuve-inventaire I5-I22).
#   1. hors de l'espace : la commande est enveloppée par « ip netns exec <NETNS> »
#   2. DANS l'espace (setns, comme le service) : la commande part telle quelle
#   3. dans l'espace : « ip link show » lancé par dans_netns voit bien le pont de l'espace (aucun montage requis)
#   4. sans NETNS (production) : jamais d'enveloppe
# Licence : GPL-3.0-or-later
set -u
ICI=$(cd "$(dirname "$0")/.." && pwd)
[ "$(id -u)" = 0 ] || { echo "root requis"; exit 2; }
if [ "${1:-}" != --dedans ]; then
  unshare -m bash "$0" --dedans; exit
fi
mount --make-rprivate /; mkdir -p /run/netns; mount -t tmpfs essai /run/netns
T=$(mktemp -d); trap 'ip netns del essai-ns 2>/dev/null; rm -rf "$T"' EXIT
ip netns add essai-ns; ip -n essai-ns link add br-essai type bridge
printf 'NETNS="essai-ns"\n' > "$T/avec.conf"; printf 'MODE="pont"\n' > "$T/sans.conf"
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK    $1"; else ko=$((ko+1)); echo "ECHEC $1${3:+ — $3}"; fi; }
PY='import sys; sys.path.insert(0, sys.argv[1]); import ianpf_commun as C; print(" ".join(C.dans_netns(["ip", "-o", "link", "show"])))'
r=$(IANPF_CONF="$T/avec.conf" python3 -I -c "$PY" "$ICI/agent")
v "hors de l'espace : enveloppe « ip netns exec essai-ns »" "$([ "$r" = "ip netns exec essai-ns ip -o link show" ]; echo $?)" "$r"
r=$(IANPF_CONF="$T/avec.conf" python3 -I -c "
import os, sys; fd = os.open('/run/netns/essai-ns', os.O_RDONLY); os.setns(fd, os.CLONE_NEWNET)
sys.argv = ['x', sys.argv[1]]; exec(sys.argv and '''$PY''')" "$ICI/agent")
v "dans l'espace (setns) : commande telle quelle" "$([ "$r" = "ip -o link show" ]; echo $?)" "$r"
r=$(IANPF_CONF="$T/avec.conf" python3 -I -c "
import os, subprocess, sys; fd = os.open('/run/netns/essai-ns', os.O_RDONLY); os.setns(fd, os.CLONE_NEWNET)
sys.path.insert(0, sys.argv[1]); import ianpf_commun as C
print(subprocess.run(C.dans_netns(['ip', '-o', 'link', 'show']), capture_output=True, text=True).stdout)" "$ICI/agent")
v "dans l'espace : « ip link » par dans_netns voit le pont de l'espace" "$(grep -q br-essai <<<"$r"; echo $?)" "$r"
r=$(IANPF_CONF="$T/sans.conf" python3 -I -c "$PY" "$ICI/agent")
v "sans NETNS (production) : jamais d'enveloppe" "$([ "$r" = "ip -o link show" ]; echo $?)" "$r"
echo "== essai-dans-netns : $ok OK, $ko échec(s)"
[ "$ko" = 0 ]
