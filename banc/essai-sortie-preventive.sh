#!/bin/bash
# IA-N Pare-feu — BANC SEULEMENT : preuve de la garde PRÉVENTIVE (LISTES, passage 13, 10/12/2026), jouée par la
# batterie juste après banc/garde-preventive.sh poser et banc/garde-hote-produit.sh demarrer, AVANT toute série.
# Une unité « ianpf-essai-sortie » lancée par systemd-run SANS espace réseau explicite :
#   1. tourne dans l'espace réseau de rp-box (même inode que « ip netns exec rp-box ») ;
#   2. n'atteint ni 9.9.9.9:53 ni 1.1.1.1:443 (tentative TCP de 3 s ; rp-box n'a que le faux Internet) ;
#   3. aucun paquet compté par la garde côté serveur (sortie par l'interface du serveur).
# Témoin : la même commande dans une unité NON ianpf (« banc-temoin-sortie ») tourne dans l'espace du serveur
# (sinon la preuve 1 ne prouverait rien). Aucune connexion n'est tentée par le témoin.
# Les compteurs de la garde rp-box sont remis à zéro au début de chaque série (batterie.sh) : la tentative
# n'entre dans aucune série.   banc/essai-sortie-preventive.sh <dossier>
# Licence : GPL-3.0-or-later
set -u
D=${1:-/tmp}; ok=0; ko=0
v() { if [ "$1" = 0 ]; then ok=$((ok + 1)); echo "OK    $2"; else ko=$((ko + 1)); echo "ECHEC $2"; fi; }
ns_box=$(ip netns exec rp-box readlink /proc/self/ns/net 2>/dev/null)
ns_hote=$(readlink /proc/self/ns/net)
r=$(systemd-run --quiet --wait --pipe --collect --unit=ianpf-essai-sortie /bin/bash -c '
  readlink /proc/self/ns/net
  for c in 9.9.9.9/53 1.1.1.1/443; do
    if timeout 3 bash -c "exec 3<>/dev/tcp/${c%/*}/${c#*/}" 2>/dev/null; then echo "ATTEINT $c"; else echo "refus $c"; fi
  done' 2>&1)
t=$(systemd-run --quiet --wait --pipe --collect --unit=banc-temoin-sortie /bin/readlink /proc/self/ns/net 2>&1)
[ -n "$ns_box" ] && [ "$ns_box" != "$ns_hote" ]; v $? "rp-box existe et diffère de l'espace du serveur ($ns_box / $ns_hote)"
[ "$(head -1 <<<"$r")" = "$ns_box" ]; v $? "ianpf-essai-sortie (sans espace réseau explicite) tourne dans rp-box ($(head -1 <<<"$r"))"
[ "$t" = "$ns_hote" ]; v $? "témoin non ianpf dans l'espace du serveur ($t)"
grep -q '^refus 9.9.9.9/53$' <<<"$r"; v $? "9.9.9.9:53 non atteint"
grep -q '^refus 1.1.1.1/443$' <<<"$r"; v $? "1.1.1.1:443 non atteint"
! grep -q ATTEINT <<<"$r"; v $? "aucune destination publique atteinte"
b=$(bash "$(dirname "$0")/garde-hote-produit.sh" bilan "$D"); v $? "garde côté serveur : rien compté ($b)"
# GARDE-PRÉVENTIVE-VPN (passage 13 bis) : les unités placées par install.sh dans l'espace du serveur y RESTENT
# (ianpf-vpn-portail avait été déplacée dans rp-box : portail injoignable en 127.0.0.1:8445, preuve-vpn 16/14)
dep=""; for u in ianpf-vpn-portail ianpf-vpn ianpf-ui ianpf-agent ianpf-action ianpf-pare-feu; do
  [ "$(systemctl show -p LoadState --value "$u" 2>/dev/null)" = loaded ] || continue
  n=$(systemctl show -p NetworkNamespacePath --value "$u" 2>/dev/null); [ -z "$n" ] || dep="$dep $u=$n"
  systemctl show -p IPAddressDeny --value "$u" 2>/dev/null | grep -q . || dep="$dep $u:sans-IPAddressDeny"
done
[ -z "$dep" ]; v $? "unités de l'espace du serveur (install.sh sans \$NSOPT) : non déplacées dans rp-box, adresses publiques refusées${dep:+ :$dep}"
echo "ok=$ok ko=$ko"
[ "$ko" = 0 ]
