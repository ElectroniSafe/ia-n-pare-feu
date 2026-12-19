#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (sans root, sans réseau) du tri netplan de bin/ianpf-activer-pont (P26-PONT, 15/12/2026) :
# seules les cartes du pont perdent leur ancienne déclaration ; une carte d'administration hors pont (ex. eno2, SSH de
# secours) garde la sienne ; l'original est mis de côté (.ianpf-desactive) et le retour arrière le remet tel quel ;
# carte du pont déjà prise par un vlan / bond / autre pont, ou fichier illisible = refus sans rien changer.
# Le bloc Python est extrait du script livré (aucune copie à maintenir). Lancement : bash banc/essai-pont-netplan.sh
# Licence : GPL-3.0-or-later
set -u
R=$(cd "$(dirname "$0")/.." && pwd); T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
sed -n "/IANPF_CARTES=.*python3 -I - <<'PY'$/,/^PY$/p" "$R/bin/ianpf-activer-pont" | sed '1d;$d' > "$T/trier.py"
ok=0; ko=0
verif() { if eval "$2"; then ok=$((ok+1)); echo "  OK  $1"; else ko=$((ko+1)); echo "  ÉCHEC  $1"; fi; }
trier() { IANPF_CARTES="$1" IANPF_NETPLAN_DIR="$2" python3 -I "$T/trier.py"; }
retour() { for f in "$1"/*.yaml.ianpf-desactive; do mv "$f" "${f%.ianpf-desactive}"; done; }   # même boucle que le script
# 1. cas du serveur-1 : un seul fichier, eno2 en DHCP (bureau), eno3 + eno4 au pont
D="$T/1"; mkdir -p "$D"; cat > "$D/00-installer-config.yaml" <<'Y'
network:
  version: 2
  ethernets:
    eno1: {dhcp4: false}
    eno2: {dhcp4: true, accept-ra: true}
    eno3: {dhcp4: false}
    eno4: {dhcp4: false}
Y
cp "$D/00-installer-config.yaml" "$T/orig1"
trier "eno3 eno4" "$D" >/dev/null; rc=$?
verif "carte d'administration hors pont : rc 0, eno2 garde son DHCP, eno3/eno4 retirées" \
  "[ $rc = 0 ] && python3 -c 'import yaml,sys; e=yaml.safe_load(open(sys.argv[1]))[\"network\"][\"ethernets\"]; sys.exit(0 if e[\"eno2\"][\"dhcp4\"] is True and \"eno3\" not in e and \"eno4\" not in e and \"eno1\" in e else 1)' '$D/00-installer-config.yaml'"
verif "original mis de côté à l'identique" "cmp -s '$D/00-installer-config.yaml.ianpf-desactive' '$T/orig1'"
verif "copie en 600" "[ \"\$(stat -c %a '$D/00-installer-config.yaml')\" = 600 ]"
retour "$D"
verif "retour arrière : fichier d'origine remis tel quel" "cmp -s '$D/00-installer-config.yaml' '$T/orig1' && ! ls '$D'/*.ianpf-desactive >/dev/null 2>&1"
# 2. box classique : fichier qui ne parle que des cartes du pont -> mis de côté
D="$T/2"; mkdir -p "$D"; printf 'network:\n  version: 2\n  ethernets:\n    enp1s0: {dhcp4: true}\n    enp2s0: {dhcp4: false}\n' > "$D/50-cloud-init.yaml"
trier "enp1s0 enp2s0" "$D" >/dev/null; rc=$?
verif "box à 2 cartes : fichier mis de côté, aucun fichier actif restant" "[ $rc = 0 ] && [ -f '$D/50-cloud-init.yaml.ianpf-desactive' ] && ! [ -f '$D/50-cloud-init.yaml' ]"
# 3. fichier sans carte du pont : intact
D="$T/3"; mkdir -p "$D"; printf 'network:\n  version: 2\n  wifis:\n    wlp2s0: {dhcp4: true}\n' > "$D/60-wifi.yaml"; cp "$D/60-wifi.yaml" "$T/o3"
trier "enp1s0 enp2s0" "$D" >/dev/null; rc=$?
verif "fichier sans carte du pont : intact" "[ $rc = 0 ] && cmp -s '$D/60-wifi.yaml' '$T/o3'"
# 4. carte du pont prise par un vlan : refus, rien changé
D="$T/4"; mkdir -p "$D"; printf 'network:\n  version: 2\n  ethernets:\n    enp1s0: {}\n  vlans:\n    v10: {id: 10, link: enp1s0}\n' > "$D/01.yaml"; cp "$D/01.yaml" "$T/o4"
trier "enp1s0 enp2s0" "$D" >/dev/null 2>&1; rc=$?
verif "carte du pont utilisée par un vlan : refus, rien changé" "[ $rc != 0 ] && cmp -s '$D/01.yaml' '$T/o4' && ! ls '$D'/*.ianpf-desactive >/dev/null 2>&1"
# 5. fichier illisible : refus, rien changé (y compris les autres fichiers)
D="$T/5"; mkdir -p "$D"; printf 'network: [\n' > "$D/01.yaml"; printf 'network:\n  ethernets:\n    enp1s0: {dhcp4: true}\n' > "$D/02.yaml"
trier "enp1s0 enp2s0" "$D" >/dev/null 2>&1; rc=$?
verif "fichier illisible : refus, aucun fichier déplacé" "[ $rc != 0 ] && [ -f '$D/02.yaml' ] && ! ls '$D'/*.ianpf-desactive >/dev/null 2>&1"
# 6. le fichier du pont lui-même n'est jamais touché
D="$T/6"; mkdir -p "$D"; printf 'network:\n  ethernets:\n    enp1s0: {dhcp4: false}\n' > "$D/99-ianpf-pont.yaml"; cp "$D/99-ianpf-pont.yaml" "$T/o6"
trier "enp1s0 enp2s0" "$D" >/dev/null; rc=$?
verif "99-ianpf-pont.yaml jamais touché" "[ $rc = 0 ] && cmp -s '$D/99-ianpf-pont.yaml' '$T/o6'"
echo "essai-pont-netplan : $ok réussis, $ko échecs"
[ $ko = 0 ]
