#!/bin/bash
# IA-N Pare-feu — banc d'essai isolé (espaces de noms réseau Linux).
# Ne touche à AUCUNE carte physique : tout vit dans des réseaux virtuels.
#
#   rp-net  « Internet » simulé : attaquant 198.51.100.50, serveur de commande
#           de TEST 198.51.100.66, expéditeur mail 198.51.100.25, site sain .80
#   rp-fai  la « Freebox » simulée : 10.99.0.254 côté maison, 198.51.100.1 côté Internet
#   rp-box  LA BOX IANPF : pont transparent br-rp + 4 ports (wan, lan, cam, srv)
#   rp-sw1  le commutateur des PC (pont br-sw1) branché sur le port PC de la box (rp-lan)
#   rp-pc   un PC du bureau 10.99.0.10 (derrière rp-sw1)
#   rp-pc2  un 2e PC 10.99.0.11 avec un partage SMB (propagation PC -> PC, essais Z)
#   rp-pc3  un 3e PC 10.99.0.12
#   rp-cam  une caméra 10.99.0.20
#   rp-srv  un serveur de fichiers 10.99.0.30 (partage SMB)
#
# Les PC d'un même commutateur se parlent SANS passer par la box (comme au bureau) :
# c'est ce que les essais Z montrent. rp-pc2 et rp-pc3 n'ont pas d'IPv6 (l'essai D4 compte
# les réponses IPv6 reçues par le PC isolé : seules celles qui traversent la box comptent).
#
# SÛRETÉ : la box du banc tourne en service (ianpf-* sous systemd, dans rp-box).
#  - « down » REFUSE de démonter tant qu'un service ianpf-* est actif ;
#  - « up » sur un banc déjà monté ne recrée RIEN : il complète seulement ce qui manque
#    (commutateur et PC), sans toucher à rp-box ni aux services ;
#  - « switch » fait ce complément (idempotent) : il peut être relancé autant de fois que voulu.
#    Au premier passage, le port rp-lan de la box est rebranché du PC vers le commutateur :
#    l'adresse matérielle du PC et celle du pont de la box sont GARDÉES (sinon l'anti-usurpation
#    de la box, qui a appris « IP + adresse matérielle + port », couperait le PC 10 minutes).
#
# Adresses 198.51.100.0/24 = plage réservée à la documentation (RFC 5737) :
# aucune machine réelle n'est jamais visée.
# Licence : GPL-3.0-or-later
set -u
NS="rp-net rp-fai rp-box rp-pc rp-cam rp-srv rp-sw1 rp-pc2 rp-pc3"
NS_BASE="rp-net rp-fai rp-box rp-cam rp-srv"
PCS="rp-pc:sw-pc1:10.99.0.10 rp-pc2:sw-pc2:10.99.0.11 rp-pc3:sw-pc3:10.99.0.12"

ns_present() { ip netns list 2>/dev/null | awk '{print $1}' | grep -qx "$1"; }
services_actifs() {
  systemctl list-units 'ianpf-*' --state=active --no-legend --plain 2>/dev/null | awk '{print $1}' | tr '\n' ' '
}
mac_de() { ip -n "$1" link show "$2" 2>/dev/null | awk '/link\/ether/{print $2; exit}'; }

down() {
  local a; a=$(services_actifs)
  if [ -n "$a" ]; then
    echo "Refusé : la box du banc est en service ($a)." >&2
    echo "Arrêter d'abord ces services ; le banc ne se démonte jamais sous une box active." >&2
    return 1
  fi
  for n in $NS; do ip netns del "$n" 2>/dev/null; done
  nft delete table ip ianpf_banc_sortie 2>/dev/null
  return 0
}

# Commutateur des PC (idempotent ; sans effet sur rp-box hormis, la première fois, le
# rebranchement du port rp-lan du PC vers le commutateur).
switch() {
  ns_present rp-box || { echo "Banc non monté (rp-box absent) : $0 up" >&2; return 1; }
  local n spec ns port ip mac_pc mac_br
  for n in rp-sw1 rp-pc rp-pc2 rp-pc3; do
    ns_present "$n" || { ip netns add "$n"; ip -n "$n" link set lo up; }
  done
  for n in rp-pc2 rp-pc3; do
    ip netns exec "$n" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
  done
  ip -n rp-sw1 link show br-sw1 >/dev/null 2>&1 || ip -n rp-sw1 link add br-sw1 type bridge
  # un commutateur non administrable n'a pas d'adresse : aucune IPv6 de lien local dans rp-sw1
  ip netns exec rp-sw1 sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
  ip -n rp-sw1 link set br-sw1 up

  # adresse matérielle du PC à garder (s'il est encore branché à l'ancienne, directement sur la box)
  mac_pc=""
  ip -n rp-sw1 link show sw-pc1 >/dev/null 2>&1 || mac_pc=$(mac_de rp-pc eth0)

  if ! ip -n rp-sw1 link show sw-box >/dev/null 2>&1; then
    # le pont de la box garde son adresse (elle suivrait sinon le plus petit port : changement d'adresse
    # matérielle de 10.99.0.1 pour toutes les machines du banc)
    mac_br=$(mac_de rp-box br-rp)
    [ -n "$mac_br" ] && ip -n rp-box link set br-rp address "$mac_br"
    ip -n rp-box link del rp-lan 2>/dev/null   # emporte l'ancien eth0 de rp-pc
    ip link add rp-lan netns rp-box type veth peer name sw-box netns rp-sw1
    ip -n rp-box link set rp-lan master br-rp
    ip -n rp-box link set rp-lan up
    echo "Port PC de la box (rp-lan) rebranché sur le commutateur rp-sw1."
  fi
  ip -n rp-sw1 link set sw-box master br-sw1
  ip -n rp-sw1 link set sw-box up

  for spec in $PCS; do
    IFS=: read -r ns port ip <<<"$spec"
    if ! ip -n rp-sw1 link show "$port" >/dev/null 2>&1; then
      ip -n "$ns" link del eth0 2>/dev/null
      ip link add "$port" netns rp-sw1 type veth peer name eth0 netns "$ns"
      [ "$ns" = rp-pc ] && [ -n "$mac_pc" ] && ip -n rp-pc link set eth0 address "$mac_pc"
    fi
    ip -n rp-sw1 link set "$port" master br-sw1
    ip -n rp-sw1 link set "$port" up
    ip -n "$ns" addr replace "$ip/24" dev eth0
    ip -n "$ns" link set eth0 up
    ip -n "$ns" route replace default via 10.99.0.254
    mkdir -p "/etc/netns/$ns"
    echo "nameserver 10.99.0.254" > "/etc/netns/$ns/resolv.conf"
  done
  echo "Commutateur des PC prêt : rp-pc 10.99.0.10, rp-pc2 10.99.0.11, rp-pc3 10.99.0.12 (rp-sw1 -> rp-lan)."
}

# IPv6 du banc (09/12/2026 : rejeu-passerelle-rspamd4-v6 SAUTÉE, « aucune adresse IPv6 globale pour la box »). Adresses de
# DOCUMENTATION seulement (RFC 3849, 2001:db8::/32, jamais routées sur Internet et classées « privées » par la garde) :
#   réseau de la box  2001:db8:99::/64   box 2001:db8:99::1 (br-rp), Freebox simulée 2001:db8:99::fe (rp-fai fai-in)
#   faux Internet     2001:db8:100::/64  Freebox 2001:db8:100::1 (fai-out), rp-net 2001:db8:100::50/66/25/80 (net0)
# Mécanisme du BANC (comme 10.99.0.1/24) : le produit n'en pose aucune. Idempotent (« replace »), refait à chaque
# « up » et « switch ». La sortie Internet réelle de la box reste IPv4 seule (aucune route IPv6 par défaut vers le serveur).
BOX6=2001:db8:99::1
ipv6() {
  ns_present rp-box && ns_present rp-fai && ns_present rp-net || return 1
  local a
  for n in rp-box rp-fai rp-net; do ip netns exec "$n" sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0; done
  ip netns exec rp-box sysctl -qw net.ipv6.conf.br-rp.disable_ipv6=0 net.ipv6.conf.br-rp.accept_dad=0 2>/dev/null
  ip -n rp-box -6 addr replace $BOX6/64 dev br-rp nodad
  ip -n rp-fai -6 addr replace 2001:db8:99::fe/64 dev fai-in nodad
  ip -n rp-fai -6 addr replace 2001:db8:100::1/64 dev fai-out nodad
  for a in 50 66 25 80; do ip -n rp-net -6 addr replace 2001:db8:100::$a/64 dev net0 nodad; done
  ip netns exec rp-fai sysctl -qw net.ipv6.conf.all.forwarding=1
  ip -n rp-box -6 route replace 2001:db8:100::/64 via 2001:db8:99::fe dev br-rp
  ip -n rp-net -6 route replace 2001:db8:99::/64 via 2001:db8:100::1 dev net0
  # contrôle : la box joint le faux Internet en IPv6 (sinon « aucune IPv6 », les séries -v6 échoueront)
  for a in 1 2 3 4 5 6 7 8 9 10; do   # découverte des voisins et pont : quelques secondes au premier montage
    ip netns exec rp-box ping -6 -c1 -W1 2001:db8:100::50 >/dev/null 2>&1 && break
    [ "$a" = 10 ] && { echo "IPv6 du banc : $BOX6 ne joint pas 2001:db8:100::50 (10 s)" >&2; return 1; }
    sleep 1
  done
  echo "IPv6 du banc : box $BOX6 (br-rp), faux Internet 2001:db8:100::/64 joint."
}

up() {
  local n present=0 absent=0
  for n in $NS_BASE; do if ns_present "$n"; then present=$((present+1)); else absent=$((absent+1)); fi; done
  if [ "$absent" = 0 ]; then
    echo "Banc déjà monté : rien n'est recréé, seul ce qui manque est complété."
    switch && ipv6; return
  fi
  if [ "$present" != 0 ]; then
    echo "Banc partiellement monté : démontage avant reconstruction."
    down || return 1
  fi
  for n in $NS; do ip netns add "$n"; ip -n "$n" link set lo up; done

  # Internet <-> Freebox
  ip link add fai-out netns rp-fai type veth peer name net0 netns rp-net
  ip -n rp-fai addr add 198.51.100.1/24 dev fai-out; ip -n rp-fai link set fai-out up
  ip -n rp-net link set net0 up
  for a in 50 66 25 80; do ip -n rp-net addr add 198.51.100.$a/24 dev net0; done
  ip -n rp-net route add default via 198.51.100.1 src 198.51.100.50

  # Box : pont transparent + 4 ports (le port PC va au commutateur rp-sw1)
  ip -n rp-box link add br-rp type bridge
  ip -n rp-box link set br-rp up
  ip link add rp-wan netns rp-box type veth peer name fai-in  netns rp-fai
  ip link add rp-lan netns rp-box type veth peer name sw-box  netns rp-sw1
  ip link add rp-cam netns rp-box type veth peer name eth0    netns rp-cam
  ip link add rp-srv netns rp-box type veth peer name eth0    netns rp-srv
  for p in rp-wan rp-lan rp-cam rp-srv; do
    ip -n rp-box link set "$p" master br-rp
    ip -n rp-box link set "$p" up
  done
  ip -n rp-box addr add 10.99.0.1/24 dev br-rp

  # Sortie Internet de la BOX SEULE (mises à jour, listes, CrowdSec, DNS amont),
  # par une liaison privée vers le serveur puis traduction d'adresse sur eno1.
  # Les machines simulées, elles, restent enfermées dans l'Internet simulé.
  ip link add rp-up type veth peer name up0 netns rp-box
  ip addr add 172.31.255.1/30 dev rp-up; ip link set rp-up up
  ip -n rp-box addr add 172.31.255.2/30 dev up0; ip -n rp-box link set up0 up
  ip -n rp-box route add default via 172.31.255.1
  # l'« Internet » simulé est joint par la Freebox simulée (et non par la vraie sortie)
  ip -n rp-box route add 198.51.100.0/24 via 10.99.0.254
  ip netns exec rp-box sysctl -qw net.ipv4.ip_forward=0
  SORTIE=$(ip route show default | awk '{print $5; exit}')
  sysctl -qw net.ipv4.conf.rp-up.forwarding=1 net.ipv4.conf.$SORTIE.forwarding=1
  nft -f - <<NFT
table ip ianpf_banc_sortie {
  chain transit {   # pas « fwd » : mot réservé de nft récent (la table entière était refusée, box sans Internet)
    type filter hook forward priority 0; policy accept;
    iifname "rp-up" ip saddr != 172.31.255.2 drop
    iifname "rp-up" oifname != "$SORTIE" drop
    iifname "rp-up" ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } drop
    oifname "rp-up" ct state != { established, related } drop
    iifname "$SORTIE" oifname != "rp-up" drop
  }
  chain nat { type nat hook postrouting priority srcnat; ip saddr 172.31.255.2 oifname "$SORTIE" masquerade; }
  # la box du banc ne peut ouvrir aucune connexion vers le serveur lui-même
  chain hote { type filter hook input priority 0; policy accept; iifname "rp-up" ct state new drop; }
}
NFT

  ip -n rp-fai addr add 10.99.0.254/24 dev fai-in; ip -n rp-fai link set fai-in up
  ip netns exec rp-fai sysctl -qw net.ipv4.ip_forward=1

  ip -n rp-cam addr add 10.99.0.20/24 dev eth0
  ip -n rp-srv addr add 10.99.0.30/24 dev eth0
  for n in rp-cam rp-srv; do
    ip -n "$n" link set eth0 up
    ip -n "$n" route add default via 10.99.0.254
  done

  # DNS des machines du banc : la Freebox (comme au bureau). La box intercepte.
  for n in rp-cam rp-srv rp-net; do
    mkdir -p /etc/netns/$n
    echo "nameserver 10.99.0.254" > /etc/netns/$n/resolv.conf
  done
  mkdir -p /etc/netns/rp-box
  echo "nameserver 127.0.0.1" > /etc/netns/rp-box/resolv.conf

  # Le pont fait passer le trafic dans netfilter (indispensable au filtrage de pont)
  modprobe br_netfilter nfnetlink_queue 2>/dev/null
  ip netns exec rp-box sysctl -qw net.bridge.bridge-nf-call-iptables=1
  ip netns exec rp-box sysctl -qw net.bridge.bridge-nf-call-ip6tables=1

  # commutateur des PC + les 3 PC (adresses, routes, DNS)
  switch
  ipv6 || echo "!! IPv6 du banc non posée : les séries -v6 échoueront" >&2
  echo "Banc IA-N Pare-feu monté."
}

status() {
  for n in $NS; do
    printf '%-7s ' "$n"; ip -n "$n" -br addr 2>/dev/null | grep -v '^lo' | tr '\n' ' '; echo
  done
  printf 'services ianpf actifs : %s\n' "$(services_actifs)"
}

case "${1:-}" in
  up) up ;; switch) switch ;; status) status ;; ipv6) ipv6 ;;
  down) down && echo "Banc démonté." ;;
  *) echo "usage: $0 up|switch|ipv6|down|status"; exit 1 ;;
esac
