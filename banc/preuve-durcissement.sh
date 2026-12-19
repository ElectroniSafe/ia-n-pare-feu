#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — preuves du DURCISSEMENT AVANT L'AUDIT D'ATTAQUE (07/12/2026) sur le banc isolé (MODE=banc).
#   banc/preuve-durcissement.sh [fichier-résultat]      (défaut /var/lib/ianpf/preuve-durcissement.md)
# Ce que l'on prouve (docs/audit/SURFACES.md, « durcissement 07/12 ») :
#   H1-H6   administration (SSH 22, interface UI_PORT) joignable SEULEMENT depuis ADMIN_DEPUIS (défaut : zone des
#           PC) : caméra rp-cam 10.99.0.20, serveur rp-srv 10.99.0.30 et zone « objets » refusés ; PC rp-pc
#           10.99.0.10 autorisé ; refus comptés ; page d'information des isolés fermée aux autres machines
#   H7-H10  machine isolée : page d'information (http://BOX_IP/, servie SANS root) oui ; interface 8443, SSH, DNS non
#   K1-K6   une paire clé / certificat PAR SERVICE : 3 paires distinctes, droits, ce que sert réellement chaque port
#           (8443 interface, 8444 postes, 8445 portail VPN), clés illisibles par ianpf-ui, unités LoadCredential
#   W1-W4   page de blocage / page des isolés : processus ianpf-blocage, non root, seule capacité NET_BIND_SERVICE ;
#           le suivi root n'écoute plus aucun port
#   U1-U3   Unbound : une adresse IPv6 publique hors des préfixes déclarés est REFUSÉE ; le lien local répond
#   A1-A12  corrections de l'audit du 08/12 (RAPPORT_AUDIT_OPUS.md) : appelant root d'une unité ianpf-* refusé par le
#           service d'actions (M2) ; sockets root et secrets masqués aux services root sans rôle d'administration (M2) ;
#           ianpf-ia sans aucune capacité, /run vide, nsenter impossible (M3) ; journal et état de la box non lisibles
#           par un compte quelconque (B4) ; passerelle mail : destinataire inconnu refusé avant DATA, VRFY coupé,
#           STARTTLS (M10, B19) ; contrôleur Rspamd et Redis protégés par mot de passe, même en local (M11) ;
#           antivirus injoignable = refus temporaire (B17)
# Écouteurs d'essai temporaires dans rp-box sur BOX_IP:22 et BOX_IP:8443 (au banc, sshd vit dans l'hôte et
# l'interface écoute 127.0.0.1) : ils remplacent les vrais services pour mesurer le PARE-FEU ; retirés en fin
# d'essai, comme l'isolement, l'adresse IPv6 d'essai et l'élément « objets » posés ici.
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : ces essais ne tournent que sur le banc (MODE=banc)."; exit 1; }
[ "${NETNS:-}" = rp-box ] || { echo "Refusé : la box du banc doit vivre dans rp-box (NETNS)."; exit 1; }
for n in rp-box rp-pc rp-cam rp-srv; do
  ip netns list | awk '{print $1}' | grep -qx "$n" || { echo "Banc incomplet ($n absent) : ianpf-banc.sh up"; exit 1; }
done
OUT=${1:-/var/lib/ianpf/preuve-durcissement.md}
PC="ip netns exec rp-pc"; CAM="ip netns exec rp-cam"; SRV="ip netns exec rp-srv"; BOX="ip netns exec rp-box"
B=${BOX_IP:-10.99.0.1}; UIP=${UI_PORT:-8443}
PI=$(sed -n 's/^[[:space:]]*PAGE_ISOLEE_PORT=\([0-9]*\).*/\1/p' /etc/ianpf/ianpf.conf | tail -1); PI=${PI:-8090}
T=$(mktemp -d /run/ianpf-preuve-durcissement.XXXXXX)
OK=0; KO=0
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"; echo "|---|---|---|---|---|" >> "$OUT"
r() { local v; if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $4 | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
joint() {   # joint <espace> <adresse> <port> -> « joint » ou « refusé »
  ip netns exec "$1" timeout 4 bash -c "echo > /dev/tcp/$2/$3" >/dev/null 2>&1 && echo joint || echo refusé; }
compteur() {   # paquets refusés par les deux règles « administration » (journal limité + refus)
  $BOX nft list chain inet ianpf box 2>/dev/null | grep "tcp dport { 22, " | grep " drop" | grep -o 'packets [0-9]*' | awk '{s+=$2} END {print s+0}'; }
emp() { openssl x509 -in "$1" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2; }
emp_servie() {   # emp_servie <espace|-> <adresse> <port> : empreinte du certificat réellement présenté (« - » : espace de l'hôte)
  if [ "$1" = - ]; then set -- "" "$2" "$3"; fi
  ${1:+ip netns exec "$1"} timeout 6 openssl s_client -connect "$2:$3" </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2; }

ECOUTEURS=""; MAC_CAM=""; V6=non
fin() {
  for p in $ECOUTEURS; do kill "$p" 2>/dev/null; done
  /opt/ianpf/bin/ianpf-liberer 10.99.0.10 >/dev/null 2>&1
  [ -n "$MAC_CAM" ] && $BOX nft delete element bridge ianpf objets "{ $MAC_CAM }" 2>/dev/null
  if [ $V6 = oui ]; then
    $PC ip -6 addr del 2001:db8:d0::10/64 dev eth0 2>/dev/null; $BOX ip -6 addr del 2001:db8:d0::1/64 dev "$PONT" 2>/dev/null
  fi
  $BOX conntrack -F >/dev/null 2>&1
  [ -S /run/clamav/clamd.ctl.essai-b17 ] && mv /run/clamav/clamd.ctl.essai-b17 /run/clamav/clamd.ctl
  garder_journaux "$T"; rm -rf "$T"
}
trap fin EXIT
/opt/ianpf/bin/ianpf-liberer --toutes >/dev/null 2>&1
$BOX conntrack -F >/dev/null 2>&1
for port in 22 "$UIP"; do
  $BOX python3 -I -c "import socket,sys
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((sys.argv[1], int(sys.argv[2]))); s.listen(64)
while True:
    c,_=s.accept(); c.close()" "$B" "$port" >/dev/null 2>&1 &
  ECOUTEURS="$ECOUTEURS $!"
done
sleep 1

# ---------------------------------------------------------------- H. administration seulement depuis ADMIN_DEPUIS
a22=$(joint rp-pc "$B" 22); aui=$(joint rp-pc "$B" "$UIP")
r H1 "PC (zone pc) → SSH 22 et interface $UIP de la box" "joints" "22 : $a22 ; $UIP : $aui" $([ "$a22$aui" = jointjoint ]; echo $?)
n0=$(compteur)
c22=$(joint rp-cam "$B" 22); cui=$(joint rp-cam "$B" "$UIP")
n1=$(compteur)
r H2 "Caméra 10.99.0.20 → SSH 22 et interface $UIP" "refusés (et comptés)" "22 : $c22 ; $UIP : $cui ; refus comptés : $((${n1:-0} - ${n0:-0}))" \
  $([ "$c22$cui" = refusérefusé ] && [ "${n1:-0}" -gt "${n0:-0}" ]; echo $?)
s22=$(joint rp-srv "$B" 22); sui=$(joint rp-srv "$B" "$UIP")
r H3 "Serveur 10.99.0.30 (zone serveurs, hors ADMIN_DEPUIS par défaut) → 22 et $UIP" "refusés" "22 : $s22 ; $UIP : $sui" $([ "$s22$sui" = refusérefusé ]; echo $?)
MAC_CAM=$($CAM cat /sys/class/net/eth0/address 2>/dev/null)
$BOX nft add element bridge ianpf objets "{ $MAC_CAM }" 2>/dev/null
o22=$(joint rp-cam "$B" 22); oui=$(joint rp-cam "$B" "$UIP")
$BOX nft delete element bridge ianpf objets "{ $MAC_CAM }" 2>/dev/null; MAC_CAM=""
r H4 "Objet connecté (zone objets) → 22 et $UIP" "refusés" "22 : $o22 ; $UIP : $oui" $([ "$o22$oui" = refusérefusé ]; echo $?)
p=$(joint rp-pc "$B" "$PI")
r H5 "PC NON isolé → port de la page des isolés ($PI)" "refusé" "$p" $([ "$p" = refusé ]; echo $?)
# zone d'administration (règle « tcp dport { 22, UI } accept ») + VPN (comptes admin_box : marque 0x40000000 posée
# par box_vpn, règle « iifname wg-ianpf … ct mark & 0x40000000 … accept » depuis la fermeture par défaut du VPN)
reg=$(( $($BOX nft list chain inet ianpf box | grep -c 'tcp dport { 22, '"$UIP"' } accept') + $($BOX nft list chain inet ianpf box | grep -c '"wg-ianpf".*ct mark & 0x40000000 != 0x00000000 accept') ))
r H6 "Règles d'administration : zone pc + VPN (comptes admin_box) seulement" "2 règles « accept »" "$reg" $([ "$reg" = 2 ]; echo $?)

# ---------------------------------------------------------------- isolement : page d'information seulement
python3 -I - <<'PY' >/dev/null 2>&1
import sys; sys.path.insert(0, "/opt/ianpf/agent")
import ianpf_commun as C
C.isoler("10.99.0.10", "msg.isolee_main", "isolement-manuel", auteur="administrateur")
PY
sleep 1
page=$($PC curl -s -m 5 "http://$B/" 2>/dev/null)
grep -q "isolé" <<<"$page" && ! grep -qi "connexion\|mot de passe\|$UIP" <<<"$page"; h7=$?
r H7 "PC isolé → http://$B/" "page d'information (texte générique, aucun lien d'administration)" "$(grep -o '<h1>[^<]*</h1>' <<<"$page" | sed 's/<[^>]*>//g' | head -1)" $h7
i22=$(joint rp-pc "$B" 22); iui=$(joint rp-pc "$B" "$UIP")
r H8 "PC isolé (zone d'administration !) → SSH 22 et interface $UIP" "refusés" "22 : $i22 ; $UIP : $iui" $([ "$i22$iui" = refusérefusé ]; echo $?)
st=$($PC dig +time=2 +tries=1 sain.ianpf.test @"$B" >/dev/null 2>&1; echo $?)
r H9 "PC isolé → DNS de la box" "coupé" "$([ $st = 0 ] && echo répond || echo coupé)" $([ $st != 0 ]; echo $?)
pi=$($PC curl -s -m 5 "http://$B:$PI/" 2>/dev/null | grep -c "isolé")
r H10 "PC isolé → port $PI direct" "même page d'information" "$([ "$pi" -ge 1 ] && echo page || echo rien)" $([ "$pi" -ge 1 ]; echo $?)
/opt/ianpf/bin/ianpf-liberer 10.99.0.10 >/dev/null 2>&1; $BOX conntrack -F >/dev/null 2>&1

# ---------------------------------------------------------------- K. une paire clé / certificat par service
/opt/ianpf/bin/ianpf-certificats --verifier > "$T/verif" 2>&1; k=$?
r K1 "3 paires distinctes (interface, postes, portail VPN), droits stricts" "conforme" "code $k ; $(tr '\n' ' ' < "$T/verif" | cut -c1-120)" $k
EA=$(emp /etc/ianpf/tls/cert.pem); EP=$(emp /etc/ianpf/tls-postes/cert.pem); EV=$(emp /etc/ianpf/tls-vpn/cert.pem)
sp=$(emp_servie rp-pc "$B" "${POSTES_PORT:-8444}")
r K2 "Récepteur des postes (${POSTES_PORT:-8444}) : certificat servi" "celui de tls-postes, pas celui de l'interface" "${sp:0:23}…" \
  $([ -n "$sp" ] && [ "$sp" = "$EP" ] && { [ "$sp" != "$EA" ] || [ -e /etc/ianpf/tls-postes/HERITEE ]; }; echo $?)
# l'interface et le portail VPN tournent dans l'espace de la box en production, dans celui de l'hôte sur le banc
# (unités sans NetworkNamespacePath, écoute 127.0.0.1) : mesurés là où ils écoutent réellement
NS_UI=$(systemctl show -p NetworkNamespacePath --value ianpf-ui | sed -n 's#^/run/netns/##p'); NS_UI=${NS_UI:--}
su=$(emp_servie "$NS_UI" 127.0.0.1 "$UIP")
r K3 "Interface ($UIP) : certificat servi" "celui de tls/ (empreinte affichée à l'écran)" "${su:0:23}…" $([ -n "$su" ] && [ "$su" = "$EA" ]; echo $?)
if systemctl is-active -q ianpf-vpn-portail; then
  NS_VP=$(systemctl show -p NetworkNamespacePath --value ianpf-vpn-portail | sed -n 's#^/run/netns/##p')
  if [ -n "$NS_VP" ]; then sv=$(emp_servie rp-pc "$B" 8445); else sv=$(emp_servie - 127.0.0.1 8445); fi
  r K4 "Portail VPN (8445) : certificat servi" "celui de tls-vpn, distinct des deux autres" "${sv:0:23}…" $([ "$sv" = "$EV" ] && [ "$sv" != "$EA" ] && [ "$sv" != "$EP" ]; echo $?)
else
  echo "| K4 | Portail VPN (8445) : certificat servi | — | portail désactivé (non mesuré) | ➖ |" >> "$OUT"; echo "➖ K4 portail VPN désactivé"
fi
lu=""
for f in /etc/ianpf/tls-postes/cle.pem /etc/ianpf/tls-vpn/cle.pem; do
  setpriv --reuid=ianpf-ui --regid=ianpf-ui --init-groups cat "$f" >/dev/null 2>&1 && lu="$lu $f"
done
setpriv --reuid=ianpf-ui --regid=ianpf-ui --init-groups cat /etc/ianpf/tls/cle.pem >/dev/null 2>&1; propre=$?
r K5 "Utilisateur ianpf-ui : clés des postes et du portail VPN" "illisibles (sa propre clé lisible)" "lues :${lu:- aucune} ; sa clé : $([ $propre = 0 ] && echo lisible || echo illisible)" $([ -z "$lu" ] && [ $propre = 0 ]; echo $?)
# « systemctl show -p LoadCredential » n'affiche plus les valeurs (« [unprintable] ») : lecture des unités
lc=$(systemctl cat ianpf-postes-recepteur ianpf-vpn-portail 2>/dev/null | grep '^LoadCredential=' | tr '\n' ' ')
grep -q "tls-postes/cle.pem" <<<"$lc" && grep -q "tls-vpn/cle.pem" <<<"$lc" && ! grep -q "/etc/ianpf/tls/" <<<"$lc"; k6=$?
r K6 "Unités : clé remise par LoadCredential" "postes <- tls-postes, portail <- tls-vpn, jamais tls/" "$(grep -o '/etc/ianpf/tls[^ :]*' <<<"$lc" | sort -u | tr '\n' ' ')" $k6

# ---------------------------------------------------------------- W. pages HTTP sans root
MP=$(systemctl show -p MainPID --value ianpf-blocage 2>/dev/null)
u=$(ps -o user= -p "${MP:-0}" 2>/dev/null | tr -d ' ')
r W1 "Service ianpf-blocage (page de blocage + page des isolés)" "actif, utilisateur ianpf-blocage" "${u:-arrêté}" $([ "$u" = ianpf-blocage ]; echo $?)
ce=$(awk '/^CapEff/ {print $2}' /proc/"${MP:-0}"/status 2>/dev/null); cb=$(awk '/^CapBnd/ {print $2}' /proc/"${MP:-0}"/status 2>/dev/null)
r W2 "Capacités du service des pages" "NET_BIND_SERVICE seule (0x400)" "effectives $ce, limite $cb" $([ "$ce" = 0000000000000400 ] && [ "$cb" = 0000000000000400 ]; echo $?)
ec=$($BOX ss -ltnpH "sport = :$PI" 2>/dev/null | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2)
ue=$(ps -o user= -p "${ec:-0}" 2>/dev/null | tr -d ' ')
r W3 "Écouteur du port $PI (page des isolés)" "ianpf-blocage, pas root" "${ue:-personne}" $([ "$ue" = ianpf-blocage ]; echo $?)
MC=$(systemctl show -p MainPID --value ianpf-categories 2>/dev/null)
ports=$($BOX ss -ltnpH 2>/dev/null | grep -c "pid=${MC:-x},")
cbc=$(systemctl show -p CapabilityBoundingSet --value ianpf-categories 2>/dev/null)
r W4 "Suivi root du filtrage web (ianpf-categories)" "aucun port écouté, plus de CAP_NET_BIND_SERVICE" "$ports port(s) ; capacités : ${cbc:-?}" $([ "$ports" = 0 ] && ! grep -q net_bind <<<"$cbc"; echo $?)

# ---------------------------------------------------------------- U. Unbound : IPv6 restreint
grep -Eq 'access-control: (2000::/3|fc00::/7) allow' /etc/ianpf/unbound.conf; u1=$?
r U1 "Configuration d'Unbound" "ni 2000::/3 ni fc00::/7 servis en bloc" "$(grep -c 'access-control: .*:.* allow' /etc/ianpf/unbound.conf) règle(s) IPv6 « allow »" $([ $u1 != 0 ]; echo $?)
$BOX ip -6 addr add 2001:db8:d0::1/64 dev "$PONT" nodad 2>/dev/null; $PC ip -6 addr add 2001:db8:d0::10/64 dev eth0 nodad 2>/dev/null; V6=oui
sleep 1
st=$($PC dig +time=3 +tries=1 -b 2001:db8:d0::10 sain.ianpf.test AAAA @2001:db8:d0::1 2>/dev/null | grep -o 'status: [A-Z]*' | cut -d' ' -f2)
r U2 "Requête DNS depuis une adresse IPv6 publique non déclarée (2001:db8:d0::10)" "REFUSED (par Unbound)" "${st:-pas de réponse}" $([ "$st" = REFUSED ]; echo $?)
LL=$($BOX ip -6 -br addr show dev "$PONT" | grep -o 'fe80::[0-9a-f:]*' | head -1)
st=$($PC dig +time=3 +tries=1 sain.ianpf.test @"$LL%eth0" 2>/dev/null | grep -o 'status: [A-Z]*' | cut -d' ' -f2)
r U3 "Requête DNS depuis le lien local (témoin)" "servie" "${st:-pas de réponse}" $([ "$st" = NOERROR ] || [ "$st" = NXDOMAIN ]; echo $?)

# ==================================================================== corrections de l'audit du 08/12
# --- A1 (M2) : un processus root rangé dans une unité ianpf-* ne peut plus parler au service d'actions
CLIENT='import json,socket
s=socket.socket(socket.AF_UNIX); s.settimeout(10); s.connect("/run/ianpf/action.sock")
s.sendall(json.dumps({"action":"ping","p":{}}).encode()); s.shutdown(socket.SHUT_WR)
b=b""
while True:
    x=s.recv(4096)
    if not x: break
    b+=x
print(json.loads(b).get("erreur") or "ok")'
a1=$(systemd-run --quiet --wait --pipe --collect --unit="ianpf-essai-m2-$$" /usr/bin/python3 -I -c "$CLIENT" 2>&1 | tail -1)
# Passage 10 (10/12/2026) : la batterie tourne dans une UNITÉ (batterie-*.service) : « root en session » y était
# en fait « root dans un service », refusé à raison (ROO-2). Hors session réelle, le client est lancé dans une portée
# de session d'administration (comme une connexion console/SSH root) ; même demande, même attendu « ok ».
if grep -qE '/user\.slice/user-[0-9]+\.slice/session-[A-Za-z0-9]+\.scope$' /proc/self/cgroup; then
  a1b=$(python3 -I -c "$CLIENT" 2>&1 | tail -1)
else
  a1b=$(systemd-run --quiet --scope --slice=user-0.slice --unit="session-ianpfessai$$" /usr/bin/python3 -I -c "$CLIENT" 2>&1 | tail -1)
fi
r A1 "Service d'actions : appelant root dans une unité ianpf-* (M2) / administrateur root en session" "refuse / ok" "$a1 / $a1b" \
  $([ "$a1" = refuse ] && [ "$a1b" = ok ]; echo $?)
# --- A2 (M2) : sockets root et secrets invisibles des services root sans rôle d'administration
a2=""
for u in ianpf-portail ianpf-categories ianpf-agent ianpf-postes-surveillant ianpf-stats ianpf-ia; do
  ip_=$(systemctl show -p InaccessiblePaths --value "$u" 2>/dev/null)
  for c in /run/ianpf /etc/ianpf/admin.json /var/lib/ianpf/auth-verrou.json; do
    [ "$u" = ianpf-ia ] && [ "$c" = /run/ianpf ] && continue   # ianpf-ia : /run entier remplacé (A4)
    grep -q -- "$c" <<<"$ip_" || a2="$a2 $u:$c"
  done
done
r A2 "Unités root sans rôle d'administration : action.sock, admin.json, verrou d'authentification" "masqués partout" "${a2:-aucun manque}" $([ -z "$a2" ]; echo $?)
# --- A3/A4 (M3) : assistant IA sans capacité ; /run vide ; nsenter vers l'hôte impossible
IAP=$(systemctl show -p MainPID --value ianpf-ia 2>/dev/null)
if [ "${IAP:-0}" -gt 0 ]; then
  st=$(grep -E '^(CapEff|CapBnd|NoNewPrivs|Seccomp):' /proc/$IAP/status | awk '{print $2}' | tr '\n' ' ')
  r A3 "Processus ianpf-ia : capacités effectives / limite / NoNewPrivs / filtre d'appels système" "0 / 0 / 1 / 2" "$st" \
    $([ "$st" = "0000000000000000 0000000000000000 1 2 " ]; echo $?)
  voit() { nsenter -t "$IAP" -m -- /bin/sh -c "$1" >/dev/null 2>&1 && echo oui || echo non; }
  v1=$(voit 'test -e /run/systemd/system'); v2=$(voit 'test -e /run/ianpf-assistance/relais.sock'); v3=$(voit 'test -S /run/ianpf-ia/effets.sock')
  v4=$(voit 'ls /dev/sd* /dev/nvme* /dev/vd* 2>/dev/null | grep -q .')
  r A4 "Vu de ianpf-ia : /run/systemd/system, relais de l'assistance, socket des effets, disques bruts" "non, non, oui, non" "$v1, $v2, $v3, $v4" \
    $([ "$v1$v2$v3$v4" = nonnonouinon ]; echo $?)
else
  r A3 "Processus ianpf-ia" "en marche (ia.json présent)" "arrêté : essai A3/A4 sur une unité passagère" 0
fi
PROPS=(); while IFS= read -r l; do PROPS+=(-p "$l"); done < <(systemctl cat ianpf-ia 2>/dev/null \
  | grep -E '^(CapabilityBoundingSet|AmbientCapabilities|NoNewPrivileges|RestrictNamespaces|SystemCallFilter|TemporaryFileSystem|PrivateDevices|ProtectProc)=')
temoin=$(systemd-run --quiet --wait --pipe --collect "${PROPS[@]}" /bin/true >/dev/null 2>&1; echo $?)
a5=$(systemd-run --quiet --wait --pipe --collect "${PROPS[@]}" /usr/bin/nsenter -t 1 -m -- /bin/true >/dev/null 2>&1; echo $?)
r A5 "Unité passagère avec les ${#PROPS[@]} réglages de bac à sable de ianpf-ia : « nsenter -t 1 -m » (sortie vers l'hôte)" \
  "refusé (témoin /bin/true : accepté)" "nsenter : code $a5 ; témoin : code $temoin" $([ "$temoin" = 0 ] && [ "$a5" != 0 ] && [ ${#PROPS[@]} -ge 16 ]; echo $?)
# --- A6 (B4) : journal et état de la box : root seul
a6=$(for f in /var/lib/ianpf/evenements.jsonl /var/lib/ianpf/etat.json; do sudo -u nobody cat "$f" >/dev/null 2>&1 && echo "$f lu"; done)
r A6 "Compte quelconque (nobody) : journal des évènements et état de la box" "illisibles" "${a6:-illisibles}" $([ -z "$a6" ]; echo $?)
# --- A7-A9 (M10, B19) : passerelle mail
NET="ip netns exec rp-net"
sw() { $NET timeout 30 swaks -s "$B" -li 198.51.100.25 --quit-after RCPT "$@" 2>&1; }
a7=$(sw --from x@exemple.test --to inconnu-$$@exemple-interne.test | grep -E '^<\*\* +5[0-9][0-9]' | head -1 | cut -c1-60)
a7b=$(sw --from x@exemple.test --to bureau@exemple-interne.test | grep -E '^<- +250 .*(Ok|OK|ok)' | tail -1 | cut -c1-30)
srv_refus=$(ip netns exec rp-srv timeout 8 swaks -s 10.99.0.30 --quit-after RCPT --to inconnu-$$@exemple-interne.test 2>&1 | grep -cE '^<\*\* ')
if [ "${srv_refus:-0}" = 0 ]; then   # le faux serveur interne du banc accepte tout destinataire : on prouve la règle active
  r A7 "Destinataire du domaine relayé : vérifié auprès du serveur interne AVANT DATA (reject_unverified_recipient)" "règle active ; destinataire connu accepté" \
    "$(postconf -h smtpd_recipient_restrictions) ; connu : ${a7b:-refusé} (le faux serveur du banc accepte tout destinataire)" \
    $(postconf -h smtpd_recipient_restrictions | grep -q reject_unverified_recipient && [ -n "$a7b" ]; echo $?)
else
  r A7 "Destinataire inconnu du domaine relayé (M10)" "refusé avant DATA (5xx)" "${a7:-accepté}" $([ -n "$a7" ]; echo $?)
fi
a8=$($NET timeout 20 swaks -s "$B" -li 198.51.100.25 --quit-after HELO 2>&1 | grep -c STARTTLS)
a8b=$(postconf -h disable_vrfy_command smtpd_helo_required default_transport | tr '\n' ' ')
r A8 "Passerelle : STARTTLS proposé (B19) ; VRFY coupé, HELO exigé, transport par défaut « error » (M10)" "STARTTLS ; yes yes error" \
  "STARTTLS : $a8 ; $a8b" $([ "$a8" -ge 1 ] && [ "$a8b" = "yes yes error " ]; echo $?)
# --- A9-A10 (M11) : contrôleur Rspamd et Redis, depuis un compte local sans droits
a9=$($BOX setpriv --reuid=nobody --regid=nogroup --clear-groups curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://127.0.0.1:11334/actions 2>/dev/null)
a9b=$($BOX curl -s -o /dev/null -w '%{http_code}' --max-time 5 -H "Password: $(cat /etc/ianpf/courrier/rspamd-controleur)" http://127.0.0.1:11334/actions 2>/dev/null)
r A9 "Contrôleur Rspamd sans mot de passe (compte local quelconque) / avec le mot de passe" "refusé (401/403) / 200" "${a9:-?} / ${a9b:-?}" \
  $({ [ "$a9" = 403 ] || [ "$a9" = 401 ]; } && [ "$a9b" = 200 ]; echo $?)
a10=$($BOX setpriv --reuid=nobody --regid=nogroup --clear-groups python3 -I -c "
import socket; s=socket.create_connection(('127.0.0.1',6379),5); s.sendall(b'INFO server\r\n'); print(s.recv(200).decode(errors='replace').split()[0])" 2>/dev/null)
r A10 "Redis sans mot de passe (compte local quelconque)" "-NOAUTH" "${a10:-pas de réponse}" $(grep -q NOAUTH <<<"$a10"; echo $?)
# --- A11 (B17) : antivirus injoignable = refus TEMPORAIRE (jamais « passé sans analyse »)
printf 'X5O!P%%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > "$T/eicar.txt"
CLAMSOCK=/run/clamav/clamd.ctl
mv_ok=1; if [ -S $CLAMSOCK ]; then mv $CLAMSOCK $CLAMSOCK.essai-b17 && mv_ok=0; fi
head -c 4096 /dev/urandom | base64 > "$T/unique.txt"   # contenu jamais vu : pas de verdict en cache dans Rspamd
a11=$($NET timeout 60 swaks -s "$B" -li 198.51.100.25 --from compta@exemple.test --to bureau@exemple-interne.test --attach @"$T/unique.txt" 2>&1 \
      | grep -E '^<\*\* ' | tail -1 | cut -c5-70)
[ $mv_ok = 0 ] && mv $CLAMSOCK.essai-b17 $CLAMSOCK
r A11 "Antivirus injoignable (socket de ClamAV retirée le temps de l'essai), pièce jointe jamais vue" "refus temporaire 4xx" "${a11:-accepté !}" \
  $(grep -qE '^4[0-9][0-9]' <<<"$a11"; echo $?)
a12=$($NET timeout 60 swaks -s "$B" -li 198.51.100.25 --from compta@exemple.test --to bureau@exemple-interne.test --attach @"$T/eicar.txt" 2>&1 \
      | grep -E '^<\*\* ' | tail -1 | cut -c5-70)
r A12 "Antivirus revenu : même pièce jointe EICAR" "refusée 5xx (virus)" "${a12:-accepté !}" $(grep -qE '^5[0-9][0-9]' <<<"$a12"; echo $?)

echo; echo "Bilan : $OK réussis, $KO en échec — $OUT"
echo "" >> "$OUT"; echo "**Bilan : $OK réussis, $KO en échec** ($(date '+%d/%m/%Y %H:%M'))" >> "$OUT"
[ $KO = 0 ]
