#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (sans root, sans réseau) de bin/ianpf-ports (P26-PORTS, 13/12/2026) :
# aucun nom de carte codé en dur ; re-détection quand un port configuré disparaît (carte renommée par le système ou
# remplacée), avec réparation de ianpf.conf et du pont netplan, et alerte ; port Internet / PC introuvable = échec.
# Les cartes sont simulées par une arborescence /sys/class/net factice (device, type, address, wireless) : noms
# eth*, eno*, enp*s*, ens*, de 2 à 6 ports, plus des interfaces à ignorer (wifi, pont, veth, boucle locale).
# Lancement : bash banc/essai-ports.sh   (0 = tout passe)
# Licence : GPL-3.0-or-later
set -u
R=$(cd "$(dirname "$0")/.." && pwd); P="$R/bin/ianpf-ports"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ok=0; ko=0
verif() { if eval "$2"; then ok=$((ok+1)); echo "  OK  $1"; else ko=$((ko+1)); echo "  ÉCHEC  $1"; fi; }
carte() {   # carte <sys> <nom> <mac> [wifi|virtuel|pont]
  mkdir -p "$1/$2"; echo 1 > "$1/$2/type"; echo "$3" > "$1/$2/address"
  case "${4:-}" in
    wifi) mkdir -p "$1/$2/device" "$1/$2/wireless" ;;
    virtuel|pont) : ;;
    *) mkdir -p "$1/$2/device" ;;
  esac
}
retirer() { rm -rf "${1:?}/$2"; }
conf() {    # conf <fichier> <wan> <lan> [cam] [srv]
  printf 'MODE=production\nNETNS=\nPONT=br0\nPORT_WAN=%s\nPORT_LAN=%s\nPORT_CAM=%s\nPORT_SRV=%s\nBOX_IP=\n' "$2" "$3" "${4:-}" "${5:-}" > "$1"
}
lire() { sed -n "s/^$2=//p" "$1"; }
run() { IANPF_CONF="$C" IANPF_SYSNET="$S" IANPF_PORTS_MAC="$M" IANPF_NETPLAN="$N" IANPF_PORTS_SANS_APPLY=1 bash "$P" "$@"; }
netplan() {  # netplan <fichier> <cartes...>
  local f=$1; shift
  { echo "network:"; echo "  version: 2"; echo "  ethernets:"; for c in "$@"; do echo "    $c: { dhcp4: false, dhcp6: false, accept-ra: false }"; done
    echo "  bridges:"; echo "    br0:"; echo "      interfaces: [$(echo "$@" | sed 's/ /, /g')]"; } > "$f"
}

n=0
for famille in eth eno enp ens; do
  for nb in 2 3 4 5 6; do
    n=$((n+1)); D="$T/c$n"; S="$D/sys"; C="$D/ianpf.conf"; M="$D/ports-mac.conf"; N="$D/99-ianpf-pont.yaml"; mkdir -p "$S"
    noms=()
    for i in $(seq 1 $nb); do
      case $famille in eth) nm="eth$((i-1))";; eno) nm="eno$i";; enp) nm="enp$((i+1))s0";; ens) nm="ens$((i+17))";; esac
      noms+=("$nm"); carte "$S" "$nm" "00:e0:4c:00:$(printf %02x $n):$(printf %02x $i)"
    done
    carte "$S" wlp0s20f3 "aa:bb:cc:00:00:01" wifi; carte "$S" br0 "aa:bb:cc:00:00:02" pont
    carte "$S" veth1a2b "aa:bb:cc:00:00:03" virtuel; mkdir -p "$S/lo"; echo 772 > "$S/lo/type"; echo 00:00:00:00:00:00 > "$S/lo/address"
    det=$(run detecter | tr '\n' ' ')
    verif "$famille × $nb ports : détection = cartes physiques seules, ordre du système ($det)" "[ \"$det\" = \"${noms[*]} \" ]"
    # installation : 1re = Internet, 2e = PC, 3e = caméras, 4e = serveurs (même règle que install.sh)
    conf "$C" "${noms[0]}" "${noms[1]}" "${noms[2]:-}" "${noms[3]:-}"
    if [ $nb -ge 4 ]; then netplan "$N" "${noms[@]:0:4}"; else netplan "$N" "${noms[@]}"; fi
    run verifier --reparer >/dev/null 2>&1; rc=$?; run enregistrer
    verif "$famille × $nb : tout présent -> rc 0, MAC notées" "[ $rc = 0 ] && [ \$(wc -l < \"$M\") -eq $([ $nb -ge 4 ] && echo 4 || echo $nb) ]"
    # réinstallation par-dessus : idempotent
    cp "$C" "$D/avant"; run verifier --reparer >/dev/null 2>&1; rc=$?
    verif "$famille × $nb : réinstallation par-dessus -> rc 0, ianpf.conf inchangé" "[ $rc = 0 ] && cmp -s \"$C\" \"$D/avant\""
    # carte renommée par le système (même MAC, nouveau nom) : le port PC suit sa carte
    lan=${noms[1]}; mac=$(cat "$S/$lan/address"); retirer "$S" "$lan"; carte "$S" "renomme$n" "$mac"
    run verifier --reparer >/dev/null 2>"$D/err"; rc=$?
    verif "$famille × $nb : carte PC renommée -> rc 3, PORT_LAN=renomme$n, alerte, pont corrigé" \
      "[ $rc = 3 ] && [ \"\$(lire \"$C\" PORT_LAN)\" = renomme$n ] && grep -q 'Cartes réseau re-détectées' \"$D/err\" && grep -q 'renomme$n:' \"$N\" && ! grep -q \"[[ ]$lan[],]\" \"$N\" && ls \"$C\".ports-* >/dev/null 2>&1"
    # carte Internet remplacée (nouvelle MAC, nouveau nom) : première carte libre
    wan=${noms[0]}; retirer "$S" "$wan"; carte "$S" "eth9$n" "02:00:00:00:00:$(printf %02x $n)"
    if [ $nb -le 4 ]; then attendu="eth9$n"; else attendu="${noms[4]}"; fi
    # (avec 5 ou 6 ports, la 5e carte, jusque-là libre, passe avant la nouvelle dans l'ordre du système ? on vérifie l'ordre réel)
    # (sans tube fermé tôt : « | head -1 » faisait échouer echo en « Broken pipe » par moments ; sortie au 1er trouvé)
    attendu=""; for c in $(run detecter); do case " $(lire "$C" PORT_LAN) $(lire "$C" PORT_CAM) $(lire "$C" PORT_SRV) " in *" $c "*) ;; *) attendu=$c; break;; esac; done
    run verifier --reparer >/dev/null 2>&1; rc=$?
    verif "$famille × $nb : carte Internet remplacée -> rc 3, PORT_WAN=$attendu (1re carte libre)" "[ $rc = 3 ] && [ \"\$(lire \"$C\" PORT_WAN)\" = \"$attendu\" ]"
    # plus aucune carte libre et le port PC disparaît : introuvable -> rc 1, conf PORT_LAN vidé, alerte
    for c in $(run detecter); do case " $(lire "$C" PORT_WAN) $(lire "$C" PORT_CAM) $(lire "$C" PORT_SRV) " in *" $c "*) ;; *) retirer "$S" "$c";; esac; done
    run verifier --reparer >/dev/null 2>"$D/err"; rc=$?
    verif "$famille × $nb : port PC introuvable -> rc 1 et alerte claire" "[ $rc = 1 ] && grep -q 'Carte Internet ou PC introuvable' \"$D/err\""
  done
done
# vérification sans réparation : signale, ne touche à rien
D="$T/v"; S="$D/sys"; C="$D/ianpf.conf"; M="$D/m"; N="$D/n"; mkdir -p "$S"
carte "$S" enp1s0 02:00:00:00:01:01; carte "$S" enp2s0 02:00:00:00:01:02; carte "$S" enp7s0 02:00:00:00:01:07
conf "$C" enp1s0 enp3s0; cp "$C" "$D/avant"
run verifier >/dev/null 2>&1; rc=$?
verif "verifier sans --reparer : rc 1, ianpf.conf intact" "[ $rc = 1 ] && cmp -s \"$C\" \"$D/avant\""
# banc : jamais de réparation
printf 'MODE=banc\nNETNS=essai-inexistant\nPORT_WAN=rp-wan\nPORT_LAN=rp-lan\n' > "$C"; cp "$C" "$D/avant"
run verifier --reparer >/dev/null 2>&1; rc=$?
verif "banc : ports virtuels absents -> rc 0, rien réparé" "[ $rc = 0 ] && cmp -s \"$C\" \"$D/avant\""
# aucun nom de carte codé en dur dans le produit (hors exemples de l'aperçu et commentaires)
dur=$(cd "$R" && grep -rnIE '"(eth[0-9]|eno[0-9]|enp[0-9]+s[0-9]+|ens[0-9]+|wlan0)"' bin agent ui install.sh etc 2>/dev/null | grep -v '\.bak_' | grep -v '^\S*:[0-9]*:\s*#' || true)
verif "aucun nom de carte codé en dur (bin, agent, ui, install.sh, etc)" "[ -z \"\$dur\" ]"
[ -n "$dur" ] && echo "$dur"
echo "essai-ports : $ok réussis, $ko échecs"
[ $ko = 0 ]
