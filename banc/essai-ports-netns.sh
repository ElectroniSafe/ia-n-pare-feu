#!/bin/bash
# IA-N Pare-feu — essai de bin/ianpf-ports sur de VRAIES interfaces du noyau (P26-PORTS, 13/12/2026), root requis.
# Un espace de noms jetable « ianpf-ep-<pid> » reçoit des veth nommées comme de vraies cartes (eth*, eno*, enp*s*),
# de 2 à 6 ports (l'autre bout de chaque veth est dans un second espace jetable, pour ne pas compter comme carte).
# ianpf-ports y est lancé (ip netns exec : /sys/class/net est celui de l'espace) : détection, puis renommage réel d'une
# carte (ip link set name, même adresse matérielle) et remplacement réel (carte supprimée, nouvelle carte, nouvelle MAC).
# SÛRETÉ : tout passe par « ip -n <espace> » ou « ip netns exec » ; AUCUNE commande sur les interfaces de l'hôte
# (eno1 à eno4 du serveur-1 jamais touchées : vérifié avant/après par leur liste et leur état). Espaces supprimés à la fin.
# Seul écart avec une vraie box : une veth n'a pas de lien « device » ; IANPF_PORTS_ESSAI_VIRTUEL=1 la fait compter comme
# carte (le filtre « device » est prouvé à part par banc/essai-ports.sh). Ni journal de la box, ni courriel.
# Lancement : sudo bash banc/essai-ports-netns.sh   (0 = tout passe)
# Licence : GPL-3.0-or-later
set -u
[ "$(id -u)" = 0 ] || { echo "essai-ports-netns : root requis (SAUTÉ = échec)"; exit 1; }
R=$(cd "$(dirname "$0")/.." && pwd); P="$R/bin/ianpf-ports"
NS=ianpf-ep-$$; NSB=ianpf-epb-$$; T=$(mktemp -d)
nettoyer() { ip netns del "$NS" 2>/dev/null; ip netns del "$NSB" 2>/dev/null; rm -rf "$T"; }
trap nettoyer EXIT
hote() { ip -br link show | awk '{print $1, $2}' | grep -vE '^(veth|ianpf-ep)' | sort; }
AVANT=$(hote)
ok=0; ko=0
verif() { if eval "$2"; then ok=$((ok+1)); echo "  OK  $1"; else ko=$((ko+1)); echo "  ÉCHEC  $1"; fi; }
lire() { sed -n "s/^$2=//p" "$1"; }
run() { ip netns exec "$NS" env IANPF_CONF="$C" IANPF_SYSNET=/sys/class/net IANPF_PORTS_MAC="$M" IANPF_NETPLAN="$N" \
          IANPF_PORTS_SANS_APPLY=1 IANPF_PORTS_ESSAI_VIRTUEL=1 bash "$P" "$@"; }
carte() {  # carte <nom> <mac>
  ip link add "$1" netns "$NS" address "$2" type veth peer name "p$((++NP))" netns "$NSB" && ip -n "$NS" link set "$1" up
}
NP=0; k=0
for famille in eth eno enp; do
  for nb in 2 3 4 5 6; do
    k=$((k+1)); ip netns del "$NS" 2>/dev/null; ip netns del "$NSB" 2>/dev/null
    ip netns add "$NS"; ip netns add "$NSB"
    D="$T/c$k"; mkdir -p "$D"; C="$D/ianpf.conf"; M="$D/mac"; N="$D/pont.yaml"
    noms=()
    for i in $(seq 1 $nb); do
      case $famille in eth) nm="eth$((i-1))";; eno) nm="eno$i";; enp) nm="enp$((i+1))s0";; esac
      noms+=("$nm"); carte "$nm" "02:1a:00:00:$(printf %02x $k):$(printf %02x $i)"
    done
    det=$(run detecter | tr '\n' ' ')
    verif "$famille × $nb vraies interfaces : détection ($det)" "[ \"$det\" = \"${noms[*]} \" ]"
    printf 'MODE=production\nPONT=br0\nPORT_WAN=%s\nPORT_LAN=%s\nPORT_CAM=%s\nPORT_SRV=%s\n' "${noms[0]}" "${noms[1]}" "${noms[2]:-}" "${noms[3]:-}" > "$C"
    lst=("${noms[@]:0:4}"); printf 'network:\n  version: 2\n  ethernets:\n' > "$N"
    for c in "${lst[@]}"; do echo "    $c: { dhcp4: false }" >> "$N"; done
    printf '  bridges:\n    br0:\n      interfaces: [%s]\n' "$(echo "${lst[*]}" | sed 's/ /, /g')" >> "$N"
    run verifier --reparer >/dev/null 2>&1; rc=$?; run enregistrer
    m_lan=$(ip -n "$NS" -br link show "${noms[1]}" | awk '{print $3}')
    verif "$famille × $nb : tout présent -> rc 0, MAC réelle du port PC notée" "[ $rc = 0 ] && grep -qi \"PORT_LAN=$m_lan\" \"$M\""
    # renommage RÉEL (le système renomme la carte, même MAC)
    ip -n "$NS" link set "${noms[1]}" down; ip -n "$NS" link set "${noms[1]}" name "enx$k"; ip -n "$NS" link set "enx$k" up
    run verifier --reparer >/dev/null 2>"$D/err"; rc=$?
    verif "$famille × $nb : carte PC renommée pour de vrai -> rc 3, PORT_LAN=enx$k, pont corrigé, alerte" \
      "[ $rc = 3 ] && [ \"\$(lire \"$C\" PORT_LAN)\" = enx$k ] && grep -q 'enx$k' \"$N\" && grep -q 're-détectées' \"$D/err\""
    # remplacement RÉEL de la carte Internet (supprimée, nouvelle carte, nouvelle MAC)
    ip -n "$NS" link del "${noms[0]}"; carte "ens9$k" "02:1b:00:00:00:$(printf %02x $k)"
    attendu=$(run detecter | while read -r c; do case " $(lire "$C" PORT_LAN) $(lire "$C" PORT_CAM) $(lire "$C" PORT_SRV) " in *" $c "*) ;; *) echo "$c";; esac; done | head -1)
    run verifier --reparer >/dev/null 2>&1; rc=$?
    verif "$famille × $nb : carte Internet remplacée pour de vrai -> rc 3, PORT_WAN=$attendu" "[ $rc = 3 ] && [ \"\$(lire \"$C\" PORT_WAN)\" = \"$attendu\" ]"
    # réinstallation par-dessus : rien ne bouge
    cp "$C" "$D/avant"; run verifier --reparer >/dev/null 2>&1; rc=$?
    verif "$famille × $nb : nouvelle vérification -> rc 0, réglages inchangés" "[ $rc = 0 ] && cmp -s \"$C\" \"$D/avant\""
  done
done
ip netns del "$NS" 2>/dev/null; ip netns del "$NSB" 2>/dev/null
APRES=$(hote)
verif "interfaces de l'hôte (eno1 à eno4…) inchangées, nom et état" "[ \"\$AVANT\" = \"\$APRES\" ]"
verif "aucun espace d'essai laissé" "! ip netns list | grep -q 'ianpf-ep'"
echo "essai-ports-netns : $ok réussis, $ko échecs"
[ $ko = 0 ]
