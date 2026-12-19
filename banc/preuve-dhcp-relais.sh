#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — preuve RÉELLE du DHCP de la box en mode pont, chemin « relais armé » (Z-H1, vérification de c287570),
# sur le banc isolé (espaces de noms réseau) : HORS BATTERIE par défaut (jouable par LISTE=preuve-dhcp-relais).
#  - la « box Internet » simulée (rp-fai) sert un DHCP : activation « attendre » = relais ARMÉ (jamais « oui ») ;
#  - la box Internet se tait : la veille (ianpf-adresses) démarre le DHCP de la box SEULE (« oui », unité active) ;
#  - un PC simulé (espace de noms jetable rp-drN, relié par veth au commutateur des PC rp-sw1, JAMAIS une carte
#    physique) demande une adresse avec un VRAI client DHCP (udhcpc, busybox udhcpc ou dhclient) et l'OBTIENT, de la
#    box, dans la plage, avec la passerelle ;
#  - échec de démarrage PROVOQUÉ (fichier d'ajout passager ExecStartPre=/bin/false) : par le relais armé puis par
#    l'activation manuelle : jamais « oui » laissé, unité arrêtée, alerte ; le PC n'obtient RIEN ;
#  - ANTI-FUITE : capture passive (tcpdump -p) sur CHAQUE carte physique pendant toute la preuve : 0 paquet DHCP émis
#    par le banc (adresses matérielles des espaces rp-*, 10.99.0.0/24, 172.31.255.0/30).
# Tout est remis en état à la fin (fichiers d'origine, DHCP dans son état d'avant, espaces jetables supprimés).
# Usage : sudo bash banc/preuve-dhcp-relais.sh [rapport.md]
# Paquets : udhcpc (ou busybox avec l'applet udhcpc, ou isc-dhcp-client), tcpdump, dnsmasq-base.
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : ces essais ne tournent que sur le banc (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
ESPACES=$(ip netns list 2>/dev/null | awk '{print $1}')   # lu en entier (aucun tube fermé tôt)
[ -n "${NETNS:-}" ] && grep -qx "$NETNS" <<<"$ESPACES" || { echo "Banc non monté (ianpf-banc.sh up)."; exit 1; }
grep -qx rp-sw1 <<<"$ESPACES" || { echo "Commutateur des PC absent (ianpf-banc.sh switch)."; exit 1; }
grep -qx rp-fai <<<"$ESPACES" || { echo "Box Internet simulée absente (rp-fai)."; exit 1; }
# AB-B5 (vérification de c7475cb) : rapport HORS de /var/lib/ianpf (dossier du banc, hors de la garde du produit)
install -d -m 755 /var/lib/ianpf-banc
OUT=${1:-/var/lib/ianpf-banc/preuve-dhcp-relais.md}
AG=/opt/ianpf/agent/ianpf_adresses.py
BOX="ip netns exec $NETNS"
TMPD=$(mktemp -d /run/ianpf-preuve-relais.XXXXXX)
SAUV=$TMPD/sauvegarde
DHCPD=/var/lib/ianpf-dhcp
UNITE=/run/systemd/system/ianpf-dhcp.service
AJOUT_D=/run/systemd/system/ianpf-dhcp.service.d
AJOUT=$AJOUT_D/zz-preuve-dhcp-relais-echec.conf
FICHIERS="/var/lib/ianpf/adresses.json /var/lib/ianpf/noms.json /var/lib/ianpf/adresses-detections.json /etc/ianpf/dnsmasq-ianpf.conf /etc/ianpf/unbound-noms-locaux.conf $DHCPD/baux $DHCPD/hotes $DHCPD/actif"
OK=0; KO=0; PID_VEILLE=""; PID_FAI=""; CREE_UNITE=""; CREE_AJOUT_D=""; CAPTURES=""
MAC1=02:a0:00:00:01:01; MAC2=02:a0:00:00:01:02
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"
echo "|---|---|---|---|---|" >> "$OUT"
r() { if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $(printf '%s' "$4" | tr '|\n' '/ ') | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }

mkdir -p "$SAUV"
for f in $FICHIERS; do [ -e "$f" ] && cp -a "$f" "$SAUV/$(tr / _ <<<"$f")"; done
DHCP_AVANT=$(systemctl is-active ianpf-dhcp 2>/dev/null)
VEILLE_AVANT=$(systemctl is-active ianpf-adresses 2>/dev/null)

fai_dhcp() {   # serveur DHCP de la « box Internet » simulée (rp-fai, côté Internet du pont), hors de la plage de la box
  ip netns exec rp-fai dnsmasq --keep-in-foreground --conf-file=/dev/null --port=0 --interface=fai-in --bind-interfaces \
    --dhcp-range=10.99.0.200,10.99.0.210,5m --dhcp-leasefile="$TMPD/fai.baux" --pid-file="$TMPD/fai.pid" --user=root \
    </dev/null >"$TMPD/fai-dhcp.log" 2>&1 & PID_FAI=$!
  sleep 1
}
fai_taire() { [ -n "$PID_FAI" ] && { kill "$PID_FAI" 2>/dev/null; wait "$PID_FAI" 2>/dev/null; }; PID_FAI=""; }

nettoyer() {
  echo "Remise en état…"
  fai_taire
  [ -n "$PID_VEILLE" ] && kill "$PID_VEILLE" 2>/dev/null
  # AB-B5 : la veille (ianpf-adresses) est arrêtée AVANT le DHCP et relancée APRÈS la remise des fichiers : sinon,
  # interrompue pendant « oui », elle pouvait relancer le DHCP entre l'arrêt et la remise
  systemctl stop ianpf-adresses 2>/dev/null
  for n in 1 2; do ip netns del rp-dr$n 2>/dev/null; ip -n rp-sw1 link del sw-dr$n 2>/dev/null; done
  rm -f "$AJOUT"; [ -n "$CREE_AJOUT_D" ] && rmdir "$AJOUT_D" 2>/dev/null
  systemctl stop ianpf-dhcp 2>/dev/null
  for f in $FICHIERS; do
    s="$SAUV/$(tr / _ <<<"$f")"
    if [ -e "$s" ]; then cp -a "$s" "$f"; else rm -f "$f"; fi
  done
  [ -n "$CREE_UNITE" ] && rm -f "$UNITE"
  systemctl daemon-reload
  [ "$DHCP_AVANT" = active ] && systemctl start ianpf-dhcp 2>/dev/null
  # 18/12 : les démarrages d'essai (R3, R5, R6) laissaient ianpf-dhcp « inactive » avec ConditionResult=yes PÉRIMÉ
  # (marqueur « actif » retiré par la remise) : le contrôle de santé (ianpf-maj) le prenait pour un service en panne
  # et les séries suivantes trouvaient la box « pas saine ». Sans marqueur, un start réévalue la condition (sautée,
  # rien ne démarre) : l'unité redevient « sans objet » comme après un démarrage de la box.
  if [ "$DHCP_AVANT" != active ] && [ ! -e "$DHCPD/actif" ]; then
    systemctl reset-failed ianpf-dhcp 2>/dev/null; systemctl start ianpf-dhcp 2>/dev/null
  fi
  [ "$VEILLE_AVANT" = active ] && systemctl start ianpf-adresses 2>/dev/null
  for p in $CAPTURES; do kill "$p" 2>/dev/null; done
  garder_journaux "$TMPD"; rm -rf "$TMPD"
  echo "Résultat : $OK réussi(s), $KO échec(s) — $OUT"
}
. "$(dirname "$0")/nettoyage-essai.sh"; essai_pieger nettoyer   # P19 : EXIT, INT, TERM ; descendants tués

op() { { python3 -I - "$1" "$2" <<'PY'
import json, sys
sys.path.insert(0, "/opt/ianpf/agent")
import ianpf_adresses as A
A.charger_textes()
try:
    print(json.dumps(A.action(sys.argv[1], json.loads(sys.argv[2])), ensure_ascii=False))
except A.Refus as e:
    print(json.dumps({"refus": e.code}))
PY
} | tail -n 1; }
jq_() { python3 -c 'import json,sys; v=json.loads(sys.argv[1] or "{}")
for k in sys.argv[2].split("."):
    v = v.get(k, "") if isinstance(v, dict) else ""
print(v if not isinstance(v, (list, dict)) else json.dumps(v, ensure_ascii=False))' "$1" "$2" 2>/dev/null; }
etat_dhcp() { python3 -c 'import json; d=json.load(open("/var/lib/ianpf/adresses.json")).get("dhcp",{}); print(d.get("etat",""), "en_cours" if d.get("en_cours") else "-")' 2>/dev/null; }
DEBUT=$(date +%s)
evt() { python3 - "$1" "$DEBUT" <<'PY'
import json, sys
n = 0
for l in open("/var/lib/ianpf/evenements.jsonl", encoding="utf-8", errors="replace"):
    try:
        e = json.loads(l)
    except ValueError:
        continue
    if e.get("cle") == sys.argv[1] and e.get("ts", 0) >= float(sys.argv[2]):
        n += 1
print(n)
PY
}
nouveau_pc() {   # nouveau_pc N MAC : espace jetable rp-drN relié par veth au commutateur des PC (rp-sw1), jamais une carte physique
  ip netns add "rp-dr$1"; ip -n "rp-dr$1" link set lo up
  ip link add "sw-dr$1" netns rp-sw1 type veth peer name eth0 netns "rp-dr$1"
  ip -n "rp-dr$1" link set eth0 address "$2"
  ip -n rp-sw1 link set "sw-dr$1" master br-sw1; ip -n rp-sw1 link set "sw-dr$1" up
  ip -n "rp-dr$1" link set eth0 up
}

# --- vrai client DHCP : udhcpc, busybox udhcpc ou dhclient (jamais configuré dans l'hôte : espace jetable, script
#     d'essai qui NOTE le bail sans rien changer, ni resolv.conf ni route)
CLIENT=""; CLIENT_NOM=""
if command -v udhcpc >/dev/null; then CLIENT="udhcpc"; CLIENT_NOM="udhcpc"
elif command -v busybox >/dev/null && busybox --list 2>/dev/null | grep -x udhcpc >/dev/null; then CLIENT="busybox udhcpc"; CLIENT_NOM="busybox udhcpc"
elif command -v dhclient >/dev/null; then CLIENT="dhclient"; CLIENT_NOM="dhclient (isc-dhcp-client)"
fi
cat > "$TMPD/note-bail.sh" <<EOF
#!/bin/sh
# udhcpc : \$1 = bound/renew, variables ip serverid router ; dhclient : reason = BOUND/REBOOT/RENEW, new_*
case "\${1:-}:\${reason:-}" in
  bound:*|renew:*) echo "ip=\${ip:-} serveur=\${serverid:-} routeur=\${router:-}" > "\$NOTE_BAIL" ;;
  *:BOUND|*:REBOOT|*:RENEW) echo "ip=\${new_ip_address:-} serveur=\${new_dhcp_server_identifier:-} routeur=\${new_routers:-}" > "\$NOTE_BAIL" ;;
esac
exit 0
EOF
chmod 755 "$TMPD/note-bail.sh"
printf 'timeout 12;\nretry 1;\n' > "$TMPD/dhclient.conf"
vrai_client() {   # vrai_client N -> « ip=… serveur=… routeur=… » (bail obtenu) ou rien
  local note=$TMPD/bail-$1-$(date +%s%N) aa=""
  case $CLIENT in
    udhcpc|"busybox udhcpc")
      ip netns exec "rp-dr$1" env NOTE_BAIL="$note" timeout 30 $CLIENT -i eth0 -f -q -n -t 4 -T 3 -A 1 \
        -s "$TMPD/note-bail.sh" >>"$TMPD/client.log" 2>&1 </dev/null ;;
    dhclient)
      command -v aa-exec >/dev/null && aa="aa-exec -p unconfined --"
      ip netns exec "rp-dr$1" env NOTE_BAIL="$note" timeout 20 $aa dhclient -d -1 -v -cf "$TMPD/dhclient.conf" \
        -sf "$TMPD/note-bail.sh" -lf "$TMPD/dhclient-$1.baux" -pf "$TMPD/dhclient-$1.pid" eth0 >>"$TMPD/client.log" 2>&1 </dev/null ;;
  esac
  cat "$note" 2>/dev/null
}
champ() { sed -n "s/.*$2=\([^ ]*\).*/\1/p" <<<"$1"; }
dans_plage() { python3 -c 'import ipaddress,sys; a=sys.argv[1]; print(1 if a and ipaddress.ip_address("10.99.0.100")<=ipaddress.ip_address(a)<=ipaddress.ip_address("10.99.0.199") else 0)' "$1" 2>/dev/null; }

# --- R0 : prérequis
command -v dnsmasq >/dev/null; d=$?
command -v tcpdump >/dev/null; t=$?
r R0 "Prérequis : vrai client DHCP, tcpdump, dnsmasq" "présents" \
  "client : ${CLIENT_NOM:-AUCUN (apt-get install udhcpc)} ; tcpdump : $([ $t = 0 ] && echo oui || echo NON) ; dnsmasq : $([ $d = 0 ] && echo oui || echo NON)" \
  $([ -n "$CLIENT" ] && [ $t = 0 ] && [ $d = 0 ]; echo $?)
[ -n "$CLIENT" ] && [ $t = 0 ] && [ $d = 0 ] || exit 1

# --- R1 : capture ANTI-FUITE sur chaque carte physique (passive : -p, aucune configuration touchée)
PHYS=""; ETEINTES=""
# AB-B5 : seules les cartes ALLUMÉES sont capturées (tcpdump refuse une carte éteinte) ; les autres sont dites
for c in /sys/class/net/*; do [ -e "$c/device" ] || continue
  if (( $(cat "$c/flags" 2>/dev/null || echo 0) & 1 )); then PHYS="$PHYS $(basename "$c")"; else ETEINTES="$ETEINTES $(basename "$c")"; fi
done
for i in $PHYS; do
  tcpdump -p -n -Z root -i "$i" -U -w "$TMPD/cap-$i.pcap" 'udp and (port 67 or port 68 or port 546 or port 547)' >"$TMPD/cap-$i.log" 2>&1 </dev/null &
  CAPTURES="$CAPTURES $!"
done
sleep 2
n_cap=0; for p in $CAPTURES; do kill -0 "$p" 2>/dev/null && n_cap=$((n_cap+1)); done
r R1 "Capture passive des paquets DHCP sur les cartes physiques allumées" "une capture par carte allumée" "cartes :${PHYS:- aucune} ; éteintes :${ETEINTES:- aucune} ; captures actives : $n_cap" \
  $([ -n "$PHYS" ] && [ "$n_cap" = "$(wc -w <<<"$PHYS")" ]; echo $?)

# unité d'essai si le produit n'en a pas (même forme que preuve-adresses)
if ! systemctl cat ianpf-dhcp >/dev/null 2>&1; then
  id ianpf-dhcp >/dev/null 2>&1 && [ -d $DHCPD ] || { r R1b "Unité ianpf-dhcp" "présente (preuve-adresses jouée avant)" "absente" 1; exit 1; }
  CREE_UNITE=1
  cat > "$UNITE" <<EOF
[Unit]
Description=IA-N Pare-feu - serveur DHCP de la box (unité d'essai du banc)
ConditionPathExists=$DHCPD/actif
[Service]
NetworkNamespacePath=/run/netns/$NETNS
ExecStartPre=/usr/bin/python3 -I -B $AG --avant-demarrage
ExecStartPre=/usr/sbin/dnsmasq --test --conf-file=/etc/ianpf/dnsmasq-ianpf.conf
ExecStart=/usr/sbin/dnsmasq --keep-in-foreground --conf-file=/etc/ianpf/dnsmasq-ianpf.conf
ExecReload=/bin/kill -HUP \$MAINPID
RuntimeDirectory=ianpf-dhcp
EOF
  systemctl daemon-reload
fi
# veille (relais armé) : celle de systemd si elle tourne, sinon lancée pour la preuve
if systemctl is-active -q ianpf-adresses 2>/dev/null; then
  systemctl restart ianpf-adresses
else
  $BOX python3 -I "$AG" --veille > "$TMPD/veille.log" 2>&1 </dev/null & PID_VEILLE=$!
fi
sleep 3
op dhcp_desactiver '{}' >/dev/null
op dhcp_regler '{"debut":"10.99.0.100","fin":"10.99.0.199","bail_h":1}' >/dev/null

# attendre_etat ÉTAT ACTIF(oui/non) SECONDES : l'état écrit et l'unité
attendre_etat() {
  local i
  for i in $(seq 1 "$3"); do
    e=$(etat_dhcp); a=$(systemctl is-active ianpf-dhcp 2>/dev/null)
    if [ "${e%% *}" = "$1" ]; then
      if [ "$2" = oui ]; then [ "$a" = active ] && return 0; else [ "$a" != active ] && return 0; fi
    fi
    sleep 1
  done
  return 1
}

# --- R2-R3 : la box Internet répond : activation « attendre » = relais ARMÉ, jamais « oui »
fai_dhcp
a=$(op dhcp_activer '{"attendre":true,"reprendre":false}')
st=$(systemctl is-active ianpf-dhcp 2>/dev/null)
r R2 "Box Internet (rp-fai) sert un DHCP : activation « attendre »" "relais armé, DHCP de la box arrêté" \
  "réponse $(jq_ "$a" etat), état écrit « $(etat_dhcp) », unité $st" $([ "$(jq_ "$a" etat)" = arme ] && [ "$(etat_dhcp | cut -d' ' -f1)" = arme ] && [ "$st" != active ]; echo $?)

# --- R3 : la box Internet se tait : la veille démarre le DHCP de la box seule
fai_taire
attendre_etat oui oui 150; w=$?
sleep 2
r R3 "Box Internet coupée : la veille démarre le DHCP (relais armé)" "« oui » sans marque « en cours », unité active, alerte « actif »" \
  "état « $(etat_dhcp) », unité $(systemctl is-active ianpf-dhcp 2>/dev/null), alertes actif : $(evt adr.msg.dhcp_actif_pont)" \
  $([ $w = 0 ] && [ "$(etat_dhcp)" = "oui -" ] && [ "$(evt adr.msg.dhcp_actif_pont)" -ge 1 ]; echo $?)

# --- R4 : un PC simulé OBTIENT une adresse de la box avec un vrai client DHCP
nouveau_pc 1 $MAC1; sleep 1
b=$(vrai_client 1); ip1=$(champ "$b" ip)
r R4 "PC simulé (rp-dr1, veth sur rp-sw1) : vrai client $CLIENT_NOM" "bail de la box ($BOX_IP) dans 10.99.0.100-199, passerelle $PASSERELLE" \
  "${b:-aucun bail}" $([ "$(dans_plage "$ip1")" = 1 ] && [ "$(champ "$b" serveur)" = "$BOX_IP" ] && [ "$(champ "$b" routeur)" = "$PASSERELLE" ]; echo $?)

# --- R5 : échec de démarrage PROVOQUÉ pendant le relais armé : jamais « oui » laissé
op dhcp_desactiver '{}' >/dev/null; sleep 1
fai_dhcp
a=$(op dhcp_activer '{"attendre":true,"reprendre":false}')
[ -d "$AJOUT_D" ] || { mkdir -p "$AJOUT_D"; CREE_AJOUT_D=1; }
printf '[Service]\nExecStartPre=/bin/false\n' > "$AJOUT"; systemctl daemon-reload
n_echec0=$(evt adr.msg.dhcp_echec)
fai_taire
for _i in $(seq 1 150); do [ "$(evt adr.msg.dhcp_echec)" -gt "$n_echec0" ] && break; sleep 1; done
sleep 2
e=$(etat_dhcp); st=$(systemctl is-active ianpf-dhcp 2>/dev/null)
r R5 "Relais armé puis démarrage RATÉ (ExecStartPre=/bin/false)" "jamais « oui » : « non » (relais désarmé, pas de nouvel essai toutes les 20 s), unité arrêtée, alerte « échec »" \
  "armé : $(jq_ "$a" etat) ; état « $e », unité $st, alertes échec : $(( $(evt adr.msg.dhcp_echec) - n_echec0 ))" \
  $([ "$(jq_ "$a" etat)" = arme ] && [ "$e" = "non -" ] && [ "$st" != active ] && [ "$(evt adr.msg.dhcp_echec)" -gt "$n_echec0" ]; echo $?)

# --- R6 : même échec par l'activation MANUELLE : ancien état (« non ») remis
a=$(op dhcp_activer '{"attendre":false,"reprendre":false}')
e=$(etat_dhcp); st=$(systemctl is-active ianpf-dhcp 2>/dev/null)
r R6 "Activation manuelle, démarrage RATÉ" "réponse « echec », ancien état « non » remis, unité arrêtée" \
  "réponse $(jq_ "$a" etat), état « $e », unité $st" $([ "$(jq_ "$a" etat)" = echec ] && [ "$e" = "non -" ] && [ "$st" != active ]; echo $?)

# --- R7 : le PC n'obtient RIEN (aucun faux bail)
nouveau_pc 2 $MAC2; sleep 1
b=$(vrai_client 2)
r R7 "PC simulé après l'échec : vrai client $CLIENT_NOM" "aucun bail" "${b:-aucun bail}" $([ -z "$b" ]; echo $?)
rm -f "$AJOUT"; systemctl daemon-reload

# --- R8 : ANTI-FUITE : 0 paquet DHCP du banc sur les cartes physiques
sleep 2
# AB-B5 : R8 n'est vert que si CHAQUE capture a vécu jusqu'au bout (vérifiée vivante avant l'arrêt), a laissé son
# fichier, et a été relue sans erreur (code 0) : capture absente, morte en route ou tronquée = rouge, jamais « 0 fuite »
vivantes=0; for p in $CAPTURES; do kill -0 "$p" 2>/dev/null && vivantes=$((vivantes+1)); done
nb_cap=$(wc -w <<<"$CAPTURES")
for p in $CAPTURES; do kill -INT "$p" 2>/dev/null; done; sleep 1; CAPTURES=""
MACS=$(for n in $(ip netns list | awk '{print $1}' | grep '^rp-'); do ip -n "$n" -o link 2>/dev/null; done; ip -o link show rp-up 2>/dev/null)
MACS=$(grep -o 'link/ether [0-9a-f:]*' <<<"$MACS" | awk '{print $2}' | sort -u)
fuite=0; total=0; detail=""; relues=0
for i in $PHYS; do
  l=$(tcpdump -n -e -r "$TMPD/cap-$i.pcap" 2>/dev/null) && [ -s "$TMPD/cap-$i.pcap" ] && relues=$((relues+1))
  n=$(grep -c . <<<"$l"); [ -z "$l" ] && n=0
  f=$( { grep -E '(10\.99\.0\.[0-9]+|172\.31\.255\.[0-9]+)\.(67|68|546|547) >' <<<"$l"; [ -n "$MACS" ] && grep -iF "$MACS" <<<"$l"; } | sort -u | grep -c .)
  total=$((total + n)); fuite=$((fuite + f)); detail="$detail $i:$n/$f"
done
r R8 "Anti-fuite : paquets DHCP émis par le banc sur les cartes physiques" "0" \
  "$fuite paquet(s) du banc (DHCP vus par carte, total/banc :$detail ; $(wc -l <<<"$MACS") adresse(s) matérielle(s) du banc comparées ; captures vivantes jusqu'au bout $vivantes/$nb_cap, relues $relues/$(wc -w <<<"$PHYS"))" \
  $([ "$fuite" = 0 ] && [ -n "$PHYS" ] && [ "$vivantes" = "$nb_cap" ] && [ "$relues" = "$(wc -w <<<"$PHYS")" ]; echo $?)
[ "${KO:-1}" = 0 ]
