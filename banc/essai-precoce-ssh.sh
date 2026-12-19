#!/bin/bash
# Essai local (WSL ou Linux, root) du jeu précoce après les audits audit interne AUT-4 et DUR-4 : SSH de secours seulement
# depuis la zone d'administration (ADMIN_DEPUIS) ou une interface hors zones ; réglage absent ou piégé = fermé ;
# la table inet passe « nft -c ». (Rejeu réel avec trafic : banc/preuve-rejeu-filtrage.sh, essai D4.)
# (La famille bridge n'existe pas sous WSL : seule la table inet est contrôlée ici ; preuve complète au banc.)
# Licence : GPL-3.0-or-later
set -u
ICI=$(cd "$(dirname "$0")/.." && pwd)
D=$(mktemp -d); trap 'rm -rf "$D"; ip netns del essai-precoce 2>/dev/null' EXIT
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK   $1"; else ko=$((ko+1)); echo "ECHEC $1"; fi; }
printf '#!/bin/sh\ncat > "%s/regles.nft"\n' "$D" > "$D/ip"; chmod +x "$D/ip"   # « ip netns exec … nft -f - » capturé
lancer() { PATH="$D:$PATH" IANPF_CONF="$D/conf" IANPF_RESEAU="$D/absent.json" IANPF_NETNS_ESSAI=capture bash "$ICI/bin/ianpf-pare-feu-precoce"; }
ssh22() { grep -E 'tcp dport 22 accept' "$D/regles.nft"; }
# DUR-4 : pont, zone d'administration par défaut (PC, repère 0x20)
printf 'PONT=br0\nPORT_WAN="eth9"\nPORT_LAN=eth1   # PC\nPORT_CAM=eth2\nADMIN_DEPUIS=\n' > "$D/conf"; lancer
grep -q 'iifname "eth9" meta mark set 0x10' "$D/regles.nft" && grep -q 'iifname "eth1" meta mark set 0x20' "$D/regles.nft"; v "pont : repères des ports posés dans la table bridge précoce" $?
grep -qF 'iifname "br0" meta mark & 0xf0 == { 0x20 } ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } tcp dport 22 accept' "$D/regles.nft"; v "SSH par le pont : zone des PC seulement (ADMIN_DEPUIS vide)" $?
! ssh22 | grep -qE '0x10 |0x30'; v "SSH : jamais depuis le port Internet (0x10) ni les caméras (0x30)" $?
! grep -q 'iifname != {' "$D/regles.nft"; v "revue de sécurité 5 : sans ADMIN_CARTE, aucune exception « toute carte hors zones »" $?
printf 'PONT=br0\nPORT_WAN="eth9"\nPORT_LAN=eth1\nPORT_CAM=eth2\nADMIN_DEPUIS=\nADMIN_CARTE=eno2\n' > "$D/conf"; lancer
grep -qF 'iifname "eno2" ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } tcp dport 22 accept' "$D/regles.nft"; v "ADMIN_CARTE=eno2 : SSH de secours par eno2 (liste positive)" $?
printf 'PONT=br0\nPORT_WAN="eth9"\nPORT_LAN=eth1\nADMIN_CARTE=eth1\n' > "$D/conf"; lancer
! grep -q 'ADMIN_CARTE' "$D/regles.nft"; v "ADMIN_CARTE = carte du pont : refusée" $?
! grep -qE '^[[:space:]]*tcp dport 22 accept' "$D/regles.nft"; v "plus aucune règle SSH sans condition" $?
grep -q 'counter drop comment "fermé par défaut' "$D/regles.nft"; v "entrée fermée par défaut" $?
# ADMIN_DEPUIS = serveurs + réseau
printf 'PONT=br0\nPORT_WAN=eth9\nPORT_LAN=eth1\nPORT_SRV=eth3\nADMIN_DEPUIS="serveurs 192.168.5.0/24"\n' > "$D/conf"; lancer
ssh22 | grep -qF 'meta mark & 0xf0 == { 0x40 }' && ssh22 | grep -qF 'mark & 0xf0 != { 0x0, 0x10 } ip saddr { 192.168.5.0/24 }' && ! ssh22 | grep -qF '== { 0x20 }'
v "ADMIN_DEPUIS=serveurs + réseau : seulement ces sources" $?
cp "$D/regles.nft" "$D/regles-pont.nft"
# réglage piégé ou absent : aucune règle SSH (fermé)
printf 'PONT=br0\nPORT_WAN="eth0; rm -rf /"\nPORT_LAN=eth1\n' > "$D/conf"; lancer
[ -z "$(ssh22)" ] && ! grep -q 'rm -rf' "$D/regles.nft"; v "PORT_WAN piégé : aucune règle SSH, rien d'injecté" $?
rm -f "$D/conf"; lancer
[ -z "$(ssh22)" ]; v "sans réglage : aucune règle SSH (fermé)" $?
cp "$D/regles-pont.nft" "$D/regles.nft"
awk '/^table bridge ianpf_precoce \{/{exit} {print}' "$D/regles.nft" | grep -v '^table bridge\|^delete table bridge' > "$D/inet.nft"
if ip netns add essai-precoce 2>/dev/null; then
  ip netns exec essai-precoce nft -c -f "$D/inet.nft"; v "table inet acceptée par nft -c" $?
else echo "(espace de noms impossible : nft -c sauté)"; fi
echo "== essai-precoce-ssh : $ok OK, $ko échec(s)"; [ $ko = 0 ]
