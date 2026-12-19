#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE : le jeu de règles COMPLET produit par bin/ianpf-pare-feu est accepté par nftables,
# dans plusieurs configurations (passage 8 du 09/12 : « ${SSH_EXEMPTS4:+… { … } …} » coupait l'expansion à la 1re
# accolade, nftables refusait TOUT le jeu, la box gardait les règles de la version précédente, et aucun essai ne
# le voyait).
#
#   sudo bash banc/essai-pare-feu-nft.sh                 (Linux, root : génération dans des espaces de montage et
#                                                        réseau PRIVÉS ; rien n'est chargé, /opt et /etc intacts)
#   IANPF_NFT_C_SSH="ssh -i … hote" sudo -E bash banc/essai-pare-feu-nft.sh
#                                                        (noyau local sans famille « bridge » — cas de WSL : la
#                                                        vérification « nft -c » est faite sur cette machine, dans un
#                                                        espace réseau VIDE et éphémère, « unshare -n » : lecture
#                                                        seule, rien n'est chargé)
#   IANPF_ESSAI_GARDER=1 …                               (garde les jeux produits pour lecture)
#
# Génération : IANPF_PF_SEC=<fichier> (vérification à blanc de ianpf-pare-feu) : règles, suppressions, menaces, ports
# VPN, garde ARP, résolveurs DoH écrits dans un fichier, puis « nft -c -f » sur ce fichier.
# Configurations : pont sans exemption SSH ; exemptions SSH IPv4 ET IPv6 (ADMIN_DEPUIS, POSTES_ADMIN) ; enregistreurs ;
# SERVEURS_VERS_PC ; DoH étendu ; zones ouvertes ; tout ensemble ; mode routeur si une configuration d'exemple existe.
# Code de sortie 0 = toutes les configurations passent. Utilisé par outils/construire-version.sh.
# Licence : GPL-3.0-or-later
set -u
ICI=$(cd "$(dirname "$0")/.." && pwd)
[ "$(id -u)" = 0 ] || { echo "root requis (espaces de montage et réseau privés)"; exit 2; }
command -v nft >/dev/null || { echo "nft absent"; exit 2; }

ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK   $1"; else ko=$((ko+1)); echo "ECHEC $1${3:+ — $3}"; fi; }

if [ "${1:-}" != --dedans ]; then
  # 1. GÉNÉRATION dans des espaces de montage ET réseau privés ; 2. VÉRIFICATION « nft -c » ici, HORS de ces espaces
  #    (sous WSL, un ssh lancé dans l'espace privé ne fonctionne pas)
  D=$(mktemp -d)
  if [ -n "${IANPF_ESSAI_GARDER:-}" ]; then echo "fichiers gardés : $D"; else trap 'rm -rf "$D"' EXIT; fi
  unshare -m -n bash "$0" --dedans "$D"
  read -r ok ko < "$D/compte" 2>/dev/null || { ok=0; ko=1; echo "ECHEC génération : aucun compte rendu"; }
  BRIDGE_LOCAL=0
  printf 'table bridge essai_c {\n chain c {\n  type filter hook forward priority 0;\n }\n}\n' | nft -c -f - >/dev/null 2>&1 && BRIDGE_LOCAL=1
  verifier_nft() {   # verifier_nft <fichier> : 0 = accepté
    if [ "$BRIDGE_LOCAL" = 1 ]; then nft -c -f "$1"
    elif [ -n "${IANPF_NFT_C_SSH:-}" ]; then $IANPF_NFT_C_SSH 'sudo -n unshare -n nft -c -f -' < "$1"
    else echo "famille bridge absente du noyau local et IANPF_NFT_C_SSH vide : vérification impossible" >&2; return 2; fi
  }
  while read -r nom; do
    f="$D/$nom.nft"
    # code lu AVANT toute substitution « $(…) » des arguments (sinon $? serait celui de la substitution : faux OK)
    nl=$(wc -l < "$f"); verifier_nft "$f" >"$D/$nom.nftc" 2>&1; rc=$?
    v "$nom : nft -c accepte le jeu complet ($nl lignes)" "$rc" "$(grep -v UtilGetPpid "$D/$nom.nftc" | head -c 400 | tr '\n' ' ')"
  done < <(cat "$D/liste" 2>/dev/null)
  echo "Bilan : $ok réussis, $ko échoués."
  [ "$ko" = 0 ]; exit
fi

# ---------------------------------------------------------------- dans les espaces privés : génération seulement
D=$2
mount --make-rprivate / 2>/dev/null
mount -t tmpfs essai-opt /opt && mkdir -p /opt/ianpf/bin /opt/ianpf/agent || { echo "0 1" > "$D/compte"; exit 2; }
mount --bind "$ICI/bin" /opt/ianpf/bin && mount --bind "$ICI/agent" /opt/ianpf/agent || { echo "0 1" > "$D/compte"; exit 2; }
# /etc en surcouche (écritures dans le dossier temporaire seulement), /etc/ianpf vide et privé
mkdir -p "$D/etc-haut" "$D/etc-travail" "$D/etat"
mount -t overlay essai-etc -o lowerdir=/etc,upperdir="$D/etc-haut",workdir="$D/etc-travail" /etc \
  || { echo "surcouche /etc impossible"; echo "0 1" > "$D/compte"; exit 2; }
mkdir -p /etc/ianpf && mount -t tmpfs essai-etc-ianpf /etc/ianpf
mount -t tmpfs essai-run /run 2>/dev/null || true
printf '1.1.1.1\n8.8.8.8\n9.9.9.9\n2606:4700:4700::1111\n' > /etc/ianpf/doh-ip.txt

BASE='MODE="banc"
PONT="br0"
PORT_WAN="eth0"
PORT_LAN="eth1"
PORT_CAM="eth2"
PORT_SRV="eth3"
BOX_IP="10.99.0.1"
BOX_RESEAU="10.99.0.0/24"
PASSERELLE="10.99.0.254"
MAIL_PASSERELLE="oui"
SERVEUR_MAIL="10.99.0.30"
UI_PORT="8443"
POSTES_PORT="8444"
ZONES_STRICTES="oui"
DOH_IP_BLOQUE="oui"'

essai() {   # essai <nom> <lignes de conf en plus> [reseau.json] [motif attendu]
  local nom=$1 plus=$2 res=${3:-} f="$D/$1.nft" err="$D/$1.err" rc
  [ -n "$res" ] || res="$D/absent.json"
  printf '%s\n%s\n' "$BASE" "$plus" > "$D/conf"
  IANPF_CONF="$D/conf" IANPF_RESEAU="$res" IANPF_ETAT_DIR="$D/etat" IANPF_VPN_JSON="$D/vpn.json" \
    IANPF_DRAPEAU_IPSEC="$D/absent" IANPF_SWITCHS="$D/absent" IANPF_SWITCH_ETAT="$D/absent" IANPF_UNITE_DNS=essai-absente \
    IANPF_PF_SEC="$f" bash /opt/ianpf/bin/ianpf-pare-feu >"$D/$nom.out" 2>"$err"
  rc=$?
  v "$nom : génération à blanc (code 0)" "$rc" "$(tr '\n' ' ' < "$err" | cut -c1-300)"
  [ -s "$f" ] || { v "$nom : jeu de règles non vide" 1; return; }
  grep -q '}counter' "$f"; [ $? != 0 ]; rc=$?
  v "$nom : aucune accolade orpheline collée à « counter »" "$rc" "$(grep -n '}counter' "$f" | head -2)"
  if [ -n "${4:-}" ]; then grep -qE -- "$4" "$f"; rc=$?; v "$nom : règle attendue présente ($4)" "$rc"; fi
  echo "$nom" >> "$D/liste"   # « nft -c » ensuite, hors des espaces privés
}

essai pont-sans-exemption ''
# preuve-vpn S5 (passage 10) : la garde de routage du mode pont doit rester générée après le correctif d'accolade
# (« ${ex4}counter ») : ianpf_vpn.py la cherche par son nom avant d'activer le routage vers un site
# (docs/INTEGRATION-vpn.md : DEUX lignes, toutes deux avec l'exception « ct mark & 0x20000000 == 0 »)
ng=$(grep -c 'meta mark & 0xf0 != 0 meta mark & 0x0f == 0 ct state != { established, related } ct mark & 0x20000000 == 0 counter drop comment "garde-routage"' "$D/pont-sans-exemption.nft")
nl=$(grep -c 'meta mark & 0xf0 != 0 meta mark & 0x0f == 0 ct state != { established, related } ct mark & 0x20000000 == 0 counter limit rate 5/second log prefix "ianpf-zone "' "$D/pont-sans-exemption.nft")
v "pont-sans-exemption : garde-routage présente (1 ligne « drop » nommée + 1 ligne journalisée)" "$([ "$ng" = 1 ] && [ "$nl" = 1 ]; echo $?)" "drop=$ng journal=$nl"
# revue de sécurité n° 5 (15/12) : carte d'administration HORS pont en LISTE POSITIVE (ADMIN_CARTE) : ouverte en SSH et
# interface AVANT le refus « zone non autorisée » ; sans ADMIN_CARTE, AUCUNE exception hors pont (docker0, virbr0…)
F="$D/pont-sans-exemption.nft"
! grep -q 'administration : carte' "$F"; v "pont sans ADMIN_CARTE : aucune exception d'administration hors pont" $?
! grep -q 'iifname != { "[^"]*", "[^"]*" } iifname != { "ppp' "$F"; v "plus aucune exception « toute carte hors pont » (revue de sécurité 5)" $?
essai pont-carte-admin 'ADMIN_CARTE=eno2'
F="$D/pont-carte-admin.nft"
la=$(grep -n 'comment "administration : carte d.administration eno2 (ADMIN_CARTE)"' "$F" | head -1 | cut -d: -f1)
lr=$(grep -n 'comment "administration : zone non autorisée' "$F" | head -1 | cut -d: -f1)
grep -q 'meta mark & 0xf0 == 0x0 iifname "eno2" ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } tcp dport { 22, [0-9]* } accept' "$F"; rc=$?
v "ADMIN_CARTE=eno2 : SSH + interface par eno2 seulement (adresses privées), avant le refus" \
  "$([ "$rc" = 0 ] && [ -n "$la" ] && [ -n "$lr" ] && [ "$la" -lt "$lr" ]; echo $?)" "règle=$la refus=$lr"
essai pont-carte-admin-piege "ADMIN_CARTE=$(sed -n 's/^PORT_WAN=//p' <<<"$BASE" | tr -d '"')"
! grep -q 'administration : carte' "$D/pont-carte-admin-piege.nft"; v "ADMIN_CARTE = port Internet : refusée (aucune exception)" $?
essai pont-exemptions-ssh 'ADMIN_DEPUIS="192.168.5.0/24"
POSTES_ADMIN="10.99.0.50 2001:db8:5::50"' '' 'ip saddr != \{ 10\.99\.0\.50, 192\.168\.5\.0/24 \} counter drop'
grep -qE 'ip6 saddr != \{ 2001:db8:5::50 \} counter drop' "$D/pont-exemptions-ssh.nft"; rc=$?
v "pont-exemptions-ssh : exemption IPv6 posée" "$rc"
essai enregistreurs 'ENREGISTREURS="10.99.0.30 10.99.0.128/25"' '' '10\.99\.0\.30'
essai serveurs-vers-pc 'SERVEURS_VERS_PC="10.99.0.30"' '' 'ip saddr != \{ 10\.99\.0\.30 \}'
essai doh-etendu 'DOH_IP_BLOQUE="etendu"' '' 'doh4'
essai zones-ouvertes 'ZONES_STRICTES="non"
DOH_IP_BLOQUE="non"'
essai tout-ensemble 'ADMIN_DEPUIS="serveurs 192.168.5.0/24"
POSTES_ADMIN="10.99.0.50 2001:db8:5::50"
ENREGISTREURS="10.99.0.30"
SERVEURS_VERS_PC="10.99.0.31 10.99.0.32"
DOH_IP_BLOQUE="oui"'
# mode routeur (règles produites par ianpf-reseau) : configuration d'exemple du dépôt si elle existe
EX=$(ls "$ICI"/docs/exemples/reseau-routeur*.json "$ICI"/banc/reseau-routeur*.json 2>/dev/null | head -1)
if [ -n "$EX" ]; then
  essai routeur-exemptions-ssh 'ADMIN_DEPUIS="192.168.5.0/24"
POSTES_ADMIN="10.99.0.50 2001:db8:5::50"' "$EX"
else
  echo "(mode routeur : aucune configuration d'exemple dans le dépôt ; couvert par banc/banc-routeur.sh)"
fi
echo "$ok $ko" > "$D/compte"
