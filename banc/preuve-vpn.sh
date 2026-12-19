#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — preuves du VPN complet sur le banc isolé (MODE=banc).
#   V : accès distant WireGuard par compte (création, 2e facteur au portail, appareil, droits par zone,
#       objet et service, DNS filtré, Suricata, journal des connexions, révocation, usurpation d'adresse)
#   S : site à site entre la box du banc et une 2e instance minimale d'IA-N Pare-feu (espace rp-site2,
#       même code agent/ianpf_vpn.py, autre dossier de configuration) : jeton d'appairage, empreinte,
#       routes, droits entrants et sortants
#   F : VPN fermé par défaut : table des droits supprimée à la main -> ni administration, ni réseau ; DNS et
#       portail seulement ; rechargement -> droits normaux (durcissement 07/12)
#   I : IPsec IKEv2 entre la box et un strongSwan de test (espace rp-ipsec), propositions modernes
# Rien ne sort du banc : « Internet » = rp-net (198.51.100.0/24, plage de documentation).
# Le site distant (198.51.100.72) et l'équipement IPsec (198.51.100.73) sont branchés sur rp-net ; rp-net
# répond pour eux (proxy ARP) le temps des essais, puis tout est remis comme avant.
# Prérequis : services ianpf-vpn et ianpf-vpn-portail actifs ; strongSwan installé pour la partie I.
# Usage : sudo banc/preuve-vpn.sh [fichier de résultats]
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : ces essais ne tournent que sur le banc (MODE=banc)."; exit 1; }
OUT=${1:-/var/lib/ianpf/preuve-vpn.md}
T=$(mktemp -d /run/ianpf-preuve-vpn.XXXXXX)
NET="ip netns exec rp-net"; BOX="ip netns exec rp-box"; S2="ip netns exec rp-site2"; IPS="ip netns exec rp-ipsec"
VPN=/opt/ianpf/agent/ianpf_vpn.py
EVE=/var/log/ianpf/suricata/eve.json
PORTAIL=https://127.0.0.1:8445
OK=0; KO=0
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"
echo "|---|---|---|---|---|" >> "$OUT"
r() { if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $4 | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
cli() { python3 -I -B "$VPN" --cli "$1" "${2:-{\}}"; }
cli2() { IANPF_CONF=$T/s2/ianpf.conf IANPF_VPN_DIR=$T/s2/vpn IANPF_VPN_VAR=$T/s2/var IANPF_VPN_CONTRAT=$T/s2/contrat.json \
         IANPF_RESEAU=$T/s2/reseau.json IANPF_SERVICES=$T/s2/aucun IANPF_OBJETS=$T/s2/aucun IANPF_EVTS=$T/s2/evenements.jsonl \
         IANPF_VPN_SANS_IPSEC=1 python3 -I -B "$VPN" --cli "$1" "${2:-{\}}"; }
totp() { python3 - "$1" "${2:-0}" <<'PY'
import base64, hashlib, hmac, struct, sys, time
k = base64.b32decode(sys.argv[1]); p = int(time.time() // 30) + int(sys.argv[2])
h = hmac.new(k, struct.pack(">Q", p), hashlib.sha1).digest(); o = h[-1] & 15
print(f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000:06d}")
PY
}
csrf() { grep -o 'name="csrf" value="[0-9a-f]*"' "$1" | head -1 | sed 's/.*value="//; s/"//'; }
web() { curl -sk -m 15 -b "$T/jar" -c "$T/jar" "$@"; }
attente_handshake() { for i in $(seq 1 20); do
    hs=$($NET wg show "$1" latest-handshakes 2>/dev/null | awk '{print $2}' | head -1); [ "${hs:-0}" -gt 0 ] && return 0; sleep 1; done; return 1; }

# ---------- remise en état à la fin, quoi qu'il arrive
FWD_AVANT=$($NET sysctl -n net.ipv4.ip_forward); PARP_AVANT=$($NET sysctl -n net.ipv4.conf.net0.proxy_arp)
nettoyer() {
  $NET ip link del wg-c1 2>/dev/null
  for p in ${ECOUTEURS_F:-}; do kill "$p" 2>/dev/null; done
  $BOX nft list table inet ianpf_vpn_acces >/dev/null 2>&1 || python3 -I -B "$VPN" --appliquer-nft >/dev/null 2>&1
  ip netns del rp-site2 2>/dev/null; ip netns del rp-ipsec 2>/dev/null
  $NET ip link del net-s2 2>/dev/null; $NET ip link del net-ips 2>/dev/null
  $NET sysctl -qw net.ipv4.ip_forward="$FWD_AVANT" net.ipv4.conf.net0.proxy_arp="$PARP_AVANT"
  ip -n rp-srv route del 192.168.72.0/24 2>/dev/null; ip -n rp-pc route del 192.168.72.0/24 2>/dev/null
  [ -n "${PEER_PID:-}" ] && kill "$PEER_PID" 2>/dev/null
  cli vpn_site '{"op":"supprimer","id":"site2"}' >/dev/null 2>&1
  cli vpn_ipsec '{"op":"supprimer","id":"testips"}' >/dev/null 2>&1
  cli vpn_ipsec '{"op":"activer","oui":false}' >/dev/null 2>&1
  cli vpn_utilisateur '{"op":"supprimer","id":"preuve.alice"}' >/dev/null 2>&1
  cli vpn_groupe '{"op":"supprimer","id":"preuve_compta"}' >/dev/null 2>&1
  cli vpn_objet '{"op":"supprimer","id":"preuve_cam"}' >/dev/null 2>&1
  [ -n "${IPSD:-}" ] && rm -rf "$IPSD"
  garder_journaux "$T"; rm -rf "$T" /etc/netns/rp-ipsec /etc/wireguard/ianpf-preuve-vpn-c1.key
  if [ -n "${AA_WG:-}" ]; then sed -i '/ianpf-preuve-vpn/d' /etc/apparmor.d/local/wg; apparmor_parser -r /etc/apparmor.d/wg 2>/dev/null; fi
}
trap nettoyer EXIT
# la 2e instance (site distant) garde ses clés dans $T : le profil AppArmor de « wg » ne permet que /etc/wireguard
# et /etc/ianpf/vpn (local/wg) -> règle TEMPORAIRE pour le dossier de l'essai, retirée à la fin
AA_WG=""
if [ -f /etc/apparmor.d/wg ] && ! grep -q ianpf-preuve-vpn /etc/apparmor.d/local/wg 2>/dev/null; then
  echo '  /run/ianpf-preuve-vpn.*/** r,   # preuve-vpn (temporaire)' >> /etc/apparmor.d/local/wg
  apparmor_parser -r /etc/apparmor.d/wg 2>/dev/null; AA_WG=1
fi
cli vpn_utilisateur '{"op":"supprimer","id":"preuve.alice"}' >/dev/null 2>&1
cli vpn_groupe '{"op":"supprimer","id":"preuve_compta"}' >/dev/null 2>&1

# =====================================================================================================
# V. Accès distant par compte
# =====================================================================================================
cli vpn_groupe '{"op":"creer","id":"preuve_compta","nom":"Comptabilité (preuve)"}' >/dev/null
cli vpn_groupe '{"op":"droit_ajouter","id":"preuve_compta","droit":{"vers":"zone:srv","services":["fichiers","web","ping"]}}' >/dev/null
R=$(cli vpn_utilisateur '{"op":"creer","id":"preuve.alice","nom":"Alice (preuve)","groupes":["preuve_compta"]}')
MDP=$(jq -r '.mdp_initial // empty' <<<"$R")
r V1 "Compte créé (groupe Comptabilité : serveurs, fichiers + web + ping)" "mot de passe à usage unique" "$([ -n "$MDP" ] && echo "reçu (${#MDP} caractères)" || echo "$R")" $([ -n "$MDP" ]; echo $?)

# --- portail : 1re connexion -> enrôlement TOTP -> mot de passe -> appareil
systemctl is-active -q ianpf-vpn-portail || systemctl restart ianpf-vpn-portail; sleep 2
web -o "$T/p" "$PORTAIL/connexion"; C=$(csrf "$T/p")
L=$(web -o /dev/null -w '%{redirect_url}' --data-urlencode "csrf=$C" --data-urlencode utilisateur=preuve.alice --data-urlencode "mdp=$MDP" "$PORTAIL/connexion")
web -o "$T/p" -w '%{redirect_url}' "$PORTAIL/appareils" > "$T/redir"
r V2 "Portail : appareils sans 2e facteur enregistré" "renvoi vers l'enrôlement du code" "$(cat "$T/redir")" $(grep -q '/2fa$' "$T/redir"; echo $?)
web -o "$T/p" "$PORTAIL/2fa"; C=$(csrf "$T/p")
SEC=$(grep -o 'portail-secret">[A-Z2-7 ]*' "$T/p" | sed 's/.*">//; s/ //g')
L=$(web -o /dev/null -w '%{redirect_url}' --data-urlencode "csrf=$C" --data-urlencode "code=$(totp "$SEC")" "$PORTAIL/2fa")
L=$(web -o /dev/null -w '%{redirect_url}' --data-urlencode "csrf=$C" --data-urlencode "ancien=$MDP" \
    --data-urlencode "nouveau=Preuve-Banc-2026!" --data-urlencode "confirmation=Preuve-Banc-2026!" "$PORTAIL/mot-de-passe")
web -o /dev/null --data-urlencode "csrf=$C" "$PORTAIL/deconnexion"
web -o "$T/p" "$PORTAIL/connexion"; C=$(csrf "$T/p")
L1=$(web -o /dev/null -w '%{redirect_url}' --data-urlencode "csrf=$C" --data-urlencode utilisateur=preuve.alice --data-urlencode "mdp=Preuve-Banc-2026!" "$PORTAIL/connexion")
L2=$(web -o /dev/null -w '%{redirect_url}' --data-urlencode "csrf=$C" --data-urlencode utilisateur=preuve.alice --data-urlencode "mdp=Preuve-Banc-2026!" \
     --data-urlencode "code=$(totp "$SEC" 1)" "$PORTAIL/connexion")
r V3 "Portail : bon mot de passe SANS code, puis AVEC code" "refusé, puis accepté" "sans : ${L1##*/} ; avec : ${L2##*/}" $(grep -q 'e=identifiants' <<<"$L1" && grep -q '/appareils$' <<<"$L2"; echo $?)
web -o "$T/p" "$PORTAIL/appareils"; C=$(csrf "$T/p")
web -o "$T/conf.html" --data-urlencode "csrf=$C" --data-urlencode nom=portable --data-urlencode mode=box "$PORTAIL/appareils/ajouter"
python3 - "$T/conf.html" "$T/c1.conf" <<'PY'
import html, re, sys
t = open(sys.argv[1], encoding="utf-8").read()
m = re.search(r'<pre class="mono portail-conf">(.*?)</pre>', t, re.S)
open(sys.argv[2], "w").write(html.unescape(m.group(1)) if m else "")
PY
CLE=$(awk -F' = ' '/^PrivateKey/{print $2}' "$T/c1.conf"); ADR=$(awk -F' = ' '/^Address/{print $2}' "$T/c1.conf"); VIP=${ADR%/32}
AID=$(cli vpn_etat | jq -r '.utilisateurs[] | select(.id=="preuve.alice") | .appareils[0].id')
web -o /dev/null -w '%{redirect_url}' --data-urlencode "csrf=$C" --data-urlencode "id=$AID" "$PORTAIL/appareils/configuration" > "$T/redir"
r V4 "Appareil ajouté au portail ; clé créée par la box retirée UNE fois" "config reçue, 2e retrait refusé, aucune clé sur disque" \
  "adresse $VIP ; 2e retrait : $(sed 's/.*e=//' "$T/redir") ; clés en attente : $(ls /etc/ianpf/vpn/attente 2>/dev/null | wc -l)" \
  $([ -n "$CLE" ] && grep -q deja_retiree "$T/redir" && [ "$(ls /etc/ianpf/vpn/attente 2>/dev/null | wc -l)" = 0 ]; echo $?)

# --- client WireGuard dans « Internet » (rp-net), comme l'essai L de preuves.sh
PUBS=$(awk -F' = ' '/^PublicKey/{print $2}' "$T/c1.conf")
$NET ip link del wg-c1 2>/dev/null; $NET ip link add wg-c1 type wireguard
# clé lue par « wg » : sous /etc/wireguard (le profil AppArmor de wg refuse /run : « fopen: Permission denied »)
mkdir -p /etc/wireguard; KC1=/etc/wireguard/ianpf-preuve-vpn-c1.key
( umask 077; echo "$CLE" > "$KC1" )
$NET wg set wg-c1 private-key "$KC1" peer "$PUBS" endpoint 10.99.0.1:51820 persistent-keepalive 5 \
  allowed-ips 10.98.0.1/32,10.99.0.30/32,10.99.0.20/32,9.9.9.9/32
$NET ip addr add "$ADR" dev wg-c1; $NET ip link set wg-c1 up
for d in 10.98.0.1 10.99.0.30 10.99.0.20 9.9.9.9; do $NET ip route replace $d/32 dev wg-c1; done
p=$($NET ping -c3 -W2 -I "$VIP" 10.99.0.30 >/dev/null 2>&1; echo $?)
r V5 "Appareil connecté → serveur (zone permise, ping)" "joignable" "$([ $p = 0 ] && echo joignable || echo injoignable)" $p
c=$($NET curl -s -m 5 --interface "$VIP" -o /dev/null -w '%{http_code}' http://10.99.0.30/)
r V6 "→ serveur, service web permis" "page reçue" "HTTP $c" $([ "$c" = 200 ]; echo $?)
$NET timeout 5 bash -c "exec 3<>/dev/tcp/10.99.0.30/2222" 2>/dev/null; t=$?
r V7 "→ serveur, port non permis (2222)" "aucune réponse (jeté)" "$([ $t = 124 ] && echo jeté || echo "réponse (code $t)")" $([ $t = 124 ]; echo $?)
p=$($NET ping -c3 -W2 -I "$VIP" 10.99.0.20 >/dev/null 2>&1; echo $?)
r V8 "→ caméra (zone caméras non permise, même sous-réseau)" "bloqué au port caméras" "$([ $p = 0 ] && echo passe || echo bloqué)" $([ $p != 0 ]; echo $?)
cli vpn_objet '{"op":"enregistrer","id":"preuve_cam","nom":"Caméra entrée","adresses":["10.99.0.20"]}' >/dev/null
cli vpn_utilisateur '{"op":"droit_ajouter","id":"preuve.alice","droit":{"vers":"objet:preuve_cam","services":["ping"]}}' >/dev/null
p=$($NET ping -c3 -W2 -I "$VIP" 10.99.0.20 >/dev/null 2>&1; echo $?)
r V9 "Droit sur un OBJET (cette caméra seule, ping)" "joignable" "$([ $p = 0 ] && echo joignable || echo bloqué)" $p
cli vpn_utilisateur '{"op":"droit_retirer","id":"preuve.alice","index":0}' >/dev/null
$NET ip addr add 10.98.0.250/32 dev wg-c1
p=$($NET ping -c2 -W2 -I 10.98.0.250 10.99.0.30 >/dev/null 2>&1; echo $?)
$NET ip addr del 10.98.0.250/32 dev wg-c1
r V10 "Usurpation : l'appareil prend une autre adresse VPN" "rien ne passe (clé ↔ adresse)" "$([ $p = 0 ] && echo passe || echo bloqué)" $([ $p != 0 ]; echo $?)
a=$($NET dig +short +time=3 +tries=1 -b "$VIP" sain.ianpf.test @10.98.0.1)
st=$($NET dig +time=3 +tries=1 -b "$VIP" x.c2-test.banc-ianpf.example @10.98.0.1 | grep -o 'status: [A-Z]*' | cut -d' ' -f2)
st2=$($NET dig +time=3 +tries=1 -b "$VIP" y.c2-test.banc-ianpf.example @9.9.9.9 | grep -o 'status: [A-Z]*' | cut -d' ' -f2)
r V11 "DNS par le VPN : sain / domaine de commande / contournement vers 9.9.9.9 dans le tunnel" "répond / NXDOMAIN / intercepté NXDOMAIN" \
  "${a:-rien} / ${st:-rien} / ${st2:-rien}" $([ "$a" = 198.51.100.80 ] && [ "$st" = NXDOMAIN ] && [ "$st2" = NXDOMAIN ]; echo $?)
n0=$(grep -c '"signature_id":9900030' "$EVE" 2>/dev/null || echo 0)
$NET curl -s -m 5 --interface "$VIP" -o /dev/null http://10.99.0.30/ianpf-test-attaque
sleep 3
vu=$(tail -n 400 "$EVE" | grep '"signature_id":9900030' | grep -c "\"src_ip\":\"$VIP\"")
r V12 "Attaque web d'essai depuis le VPN" "alerte Suricata avec l'adresse VPN réelle" "alertes avec $VIP : $vu" $([ "$vu" -ge 1 ]; echo $?)
# --- F. VPN FERMÉ PAR DÉFAUT (durcissement 07/12, docs/audit/SURFACES.md § 6) : table des droits supprimée à la
# main -> le client VPN n'atteint plus ni l'administration (22, UI_PORT, même un compte admin_box), ni le serveur
# rp-srv ; seuls le DNS de la box et le portail restent joignables (pour se reconnecter). Rechargement -> droits
# normaux. Écouteurs d'essai temporaires sur 10.98.0.1 (22 et UI_PORT : au banc, sshd vit dans l'hôte et
# l'interface écoute 127.0.0.1 ; portail : seulement si rien n'écoute déjà sur ce port).
UIP=${UI_PORT:-8443}
PPV=$(jq -r '.reglages.portail_port // 8445' /etc/ianpf/vpn/vpn.json 2>/dev/null); [[ $PPV =~ ^[0-9]{4,5}$ ]] || PPV=8445
jvpn() {   # jvpn <adresse> <port> -> « joint » / « refusé » (connexion TCP depuis l'adresse VPN du client)
  $NET timeout 5 python3 -I -c "import socket,sys
socket.create_connection((sys.argv[2], int(sys.argv[3])), timeout=3, source_address=(sys.argv[1], 0)).close()" "$VIP" "$1" "$2" \
    >/dev/null 2>&1 && echo joint || echo refusé; }
dvpn() { [ -n "$($NET dig +short +time=2 +tries=1 -b "$VIP" sain.ianpf.test @10.98.0.1 2>/dev/null)" ] && echo joint || echo refusé; }
ecoute_box() { $BOX python3 -I -c "import socket,sys
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((sys.argv[1], int(sys.argv[2]))); s.listen(16)
while True:
    c,_=s.accept(); c.close()" 10.98.0.1 "$1" >/dev/null 2>&1 & ECOUTEURS_F="${ECOUTEURS_F:-} $!"; }
for p in 22 "$UIP"; do ecoute_box "$p"; done
$BOX ss -Hltn "sport = :$PPV" 2>/dev/null | grep -qE '(0\.0\.0\.0|\*|10\.98\.0\.1|\[::\]):'"$PPV" || ecoute_box "$PPV"
sleep 1
cli vpn_utilisateur '{"op":"modifier","id":"preuve.alice","nom":"Alice (preuve)","groupes":["preuve_compta"],"admin_box":true}' >/dev/null
etat_f() { echo "22 $(jvpn 10.98.0.1 22) ; $UIP $(jvpn 10.98.0.1 "$UIP") ; serveur web $(jvpn 10.99.0.30 80) ; DNS $(dvpn) ; portail $(jvpn 10.98.0.1 "$PPV")"; }
E1=$(etat_f)
r F1 "Compte admin_box, droits chargés : 22, $UIP, serveur, DNS, portail" "tout joint" "$E1" \
  $([ "$E1" = "22 joint ; $UIP joint ; serveur web joint ; DNS joint ; portail joint" ]; echo $?)
$BOX nft delete table inet ianpf_vpn_acces 2>/dev/null; $BOX conntrack -F >/dev/null 2>&1
E2=$(etat_f); P2=$($NET ping -c2 -W2 -I "$VIP" 10.99.0.30 >/dev/null 2>&1 && echo passe || echo bloqué)
r F2 "Table inet ianpf_vpn_acces SUPPRIMÉE à la main (même compte admin_box)" "22, $UIP et serveur refusés ; DNS et portail joints" \
  "$E2 ; ping serveur $P2" \
  $([ "$E2" = "22 refusé ; $UIP refusé ; serveur web refusé ; DNS joint ; portail joint" ] && [ "$P2" = bloqué ]; echo $?)
python3 -I -B "$VPN" --appliquer-nft >/dev/null 2>&1; rc=$?
E3=$(etat_f)
r F3 "Rechargement (ianpf_vpn.py --appliquer-nft)" "droits normaux rétablis (tout joint)" "code $rc ; $E3" \
  $([ $rc = 0 ] && [ "$E3" = "22 joint ; $UIP joint ; serveur web joint ; DNS joint ; portail joint" ]; echo $?)
cli vpn_utilisateur '{"op":"modifier","id":"preuve.alice","nom":"Alice (preuve)","groupes":["preuve_compta"],"admin_box":false}' >/dev/null
$BOX conntrack -F >/dev/null 2>&1
E4=$(etat_f)
r F4 "Même appareil, compte SANS admin_box (droits chargés)" "22 et $UIP refusés ; serveur, DNS, portail joints" "$E4" \
  $([ "$E4" = "22 refusé ; $UIP refusé ; serveur web joint ; DNS joint ; portail joint" ]; echo $?)
# audit B12 : entre utilisateurs VPN, rien ne passe, quel que soit le droit (la règle précède toute règle de droits)
CH=$($BOX nft list chain inet ianpf_vpn_acces entrant 2>/dev/null)
LD=$(grep -n 'iifname "wg-ianpf" oifname "wg-ianpf".*drop' <<<"$CH" | head -1 | cut -d: -f1)
LU=$(grep -n 'ip saddr @u[0-9]' <<<"$CH" | head -1 | cut -d: -f1)
r F5 "Utilisateur VPN vers un autre utilisateur VPN (B12)" "refusé AVANT toute règle de droits" "ligne du refus : ${LD:-absente} ; première règle de droits : ${LU:-aucune}"   $([ -n "$LD" ] && { [ -z "$LU" ] || [ "$LD" -lt "$LU" ]; }; echo $?)
for p in ${ECOUTEURS_F:-}; do kill "$p" 2>/dev/null; done; ECOUTEURS_F=""
for i in $(seq 1 45); do grep -q "\"utilisateur\": \"preuve.alice\"" /var/lib/ianpf/vpn/connexions.jsonl 2>/dev/null && break; sleep 1; done
JL=$(grep '"utilisateur": "preuve.alice"' /var/lib/ianpf/vpn/connexions.jsonl 2>/dev/null | grep '"connexion"' | tail -1)
PUBT=$(echo "$JL" | jq -r '.publique // empty' 2>/dev/null)
r V13 "Journal des connexions (poignée de main)" "connexion notée, adresse publique tronquée" "${PUBT:-aucune ligne}" $(grep -qE '\.0/24$' <<<"$PUBT"; echo $?)
cli vpn_appareil "{\"op\":\"revoquer\",\"utilisateur\":\"preuve.alice\",\"appareil\":\"$AID\"}" >/dev/null
p=$($NET ping -c3 -W2 -I "$VIP" 10.99.0.30 >/dev/null 2>&1; echo $?)
pair=$($BOX wg show wg-ianpf peers | grep -c "$($NET wg show wg-c1 public-key)")
ev=$(tail -n 50 /var/lib/ianpf/evenements.jsonl | grep -c 'vpn.msg.appareil_revoque')
r V14 "Révocation en un clic" "tunnel coupé, pair retiré, événement" "ping : $([ $p = 0 ] && echo passe || echo coupé) ; pair : $pair ; événement : $ev" $([ $p != 0 ] && [ "$pair" = 0 ] && [ "$ev" -ge 1 ]; echo $?)
$NET ip link del wg-c1 2>/dev/null
grep -q '"preuve.alice"' /var/lib/ianpf/vpn-utilisateurs.json; c1=$?
r V15 "Contrat vpn-utilisateurs.json (règles lisibles)" "compte présent, sans secret" "$([ $c1 = 0 ] && echo présent || echo absent) ; secrets : $(grep -c -E 'mdp|totp|PrivateKey' /var/lib/ianpf/vpn-utilisateurs.json)" \
  $([ $c1 = 0 ] && ! grep -qE 'mdp|totp|PrivateKey' /var/lib/ianpf/vpn-utilisateurs.json; echo $?)

# =====================================================================================================
# S. Site à site entre deux IA-N Pare-feu
# =====================================================================================================
$NET sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.net0.proxy_arp=1
ip netns add rp-site2; ip -n rp-site2 link set lo up
ip link add s2-wan netns rp-site2 type veth peer name net-s2 netns rp-net
ip -n rp-site2 addr add 198.51.100.72/32 dev s2-wan; ip -n rp-site2 link set s2-wan up
ip -n rp-site2 route add 198.51.100.50/32 dev s2-wan; ip -n rp-site2 route add default via 198.51.100.50
ip -n rp-net link set net-s2 up; ip -n rp-net route add 198.51.100.72/32 dev net-s2
ip -n rp-site2 link add s2-lan type dummy; ip -n rp-site2 addr add 192.168.72.1/24 dev s2-lan; ip -n rp-site2 link set s2-lan up
# le site 2 simule une box en MODE ROUTEUR : depuis l'audit du chemin de filtrage (M3), le VPN n'active le routage que
# si les règles du mode routeur sont chargées (chaîne nat_sortie) ; table minimale qui en tient lieu dans rp-site2
ip netns exec rp-site2 nft -f - <<'NFT'
table inet ianpf {
  chain nat_sortie { type nat hook postrouting priority srcnat; policy accept; }
}
NFT
mkdir -p "$T/s2"
sed -e 's/^NETNS=.*/NETNS=rp-site2/' -e 's/^BOX_IP=.*/BOX_IP=192.168.72.1/' -e 's|^BOX_RESEAU=.*|BOX_RESEAU=192.168.72.0/24|' \
    -e 's/^PONT=.*/PONT=s2-lan/' -e 's/^PORT_[A-Z]*=.*//' -e 's/^RESEAUX_INTERNES=.*/RESEAUX_INTERNES=/' \
    -e 's/^PASSERELLE=.*/PASSERELLE=192.168.72.254/' -e 's/^DNS_INTERNES=.*/DNS_INTERNES=/' -e 's/^LISTE_BLANCHE=.*/LISTE_BLANCHE=/' \
    /etc/ianpf/ianpf.conf > "$T/s2/ianpf.conf"
# Passage 10 : le site 2 gardait la PASSERELLE du siège (10.99.0.254, DANS le réseau 10.99.0.0/24 que le siège lui
# annonce) ; depuis l'audit VPN-10, un réseau distant qui contient une adresse dont la box dépend est refusé
# (« chevauchement », correct : un vrai site 2 a sa propre passerelle). Le site 2 reçoit donc la sienne, dans son LAN ;
# même liaison, mêmes attentes S1 à S6 (essai hors ligne : banc/essai-vpn-regressions.py).
echo '{"version":1,"mode":"routeur","wan":[{"id":"wan1","port":"s2-wan"}],"zones":[{"id":"lan","nom":"LAN site 2","adresse":"192.168.72.1/24"}]}' > "$T/s2/reseau.json"
O=$(cli vpn_site '{"op":"offre","id":"site2","nom":"Site 2 (preuve)","point":"10.99.0.1"}')
JA=$(jq -r '.jeton' <<<"$O"); EA=$(jq -r '.empreinte' <<<"$O")
L=$(cli2 vpn_site "{\"op\":\"lire\",\"jeton\":\"$JA\"}"); EL=$(jq -r '.empreinte' <<<"$L")
FAUX="${JA%?}$([ "${JA: -1}" = 0 ] && echo 1 || echo 0)"
LF=$(cli2 vpn_site "{\"op\":\"lire\",\"jeton\":\"$FAUX\"}" | jq -r '.erreur // "accepté"')
r S1 "Jeton d'appairage : empreinte identique des deux côtés ; jeton altéré" "même empreinte ; altéré refusé" "« $EA » = « $EL » ; altéré : $LF" $([ -n "$EA" ] && [ "$EA" = "$EL" ] && [ "$LF" = jeton ]; echo $?)
RB=$(cli2 vpn_site "{\"op\":\"accepter\",\"id\":\"siege\",\"jeton\":\"$JA\",\"empreinte_confirmee\":true,\"point\":\"198.51.100.72\",\"reseaux_locaux\":[\"192.168.72.0/24\"]}")
JB=$(jq -r '.jeton' <<<"$RB")
cli2 vpn_site '{"op":"droit_ajouter","id":"siege","sens":"entrant","droit":{"vers":"zone:lan","services":["ping"]}}' >/dev/null
F=$(cli vpn_site "{\"op\":\"finaliser\",\"id\":\"site2\",\"jeton\":\"$JB\",\"empreinte_confirmee\":true}" | jq -r '.ok')
[ "$F" = true ] || F="$F (accepter : $(jq -r '.erreur // "ok"' <<<"$RB"))"   # cause lisible dans le compte rendu
cli vpn_site '{"op":"droit_ajouter","id":"site2","sens":"entrant","droit":{"vers":"zone:srv","services":["ping","web"]}}' >/dev/null
cli vpn_site '{"op":"droit_ajouter","id":"site2","sens":"sortant","droit":{"de":"zone:srv","services":["ping"]}}' >/dev/null
ok=1; for i in $(seq 1 15); do $S2 ping -c1 -W1 -I 192.168.72.1 10.99.0.30 >/dev/null 2>&1 && { ok=0; break; }; sleep 1; done
r S2 "Site 2 → serveur du siège (droit entrant : serveurs, ping)" "joignable (route + tunnel)" "$([ $ok = 0 ] && echo joignable || echo injoignable) ; liaison : $F" $ok
c=$($S2 curl -s -m 5 --interface 192.168.72.1 -o /dev/null -w '%{http_code}' http://10.99.0.30/)
r S3 "Site 2 → serveur, web" "page reçue" "HTTP $c" $([ "$c" = 200 ]; echo $?)
p=$($S2 ping -c2 -W2 -I 192.168.72.1 10.99.0.20 >/dev/null 2>&1; echo $?)
r S4 "Site 2 → caméra du siège (non permise)" "bloqué" "$([ $p = 0 ] && echo passe || echo bloqué)" $([ $p != 0 ]; echo $?)
ip -n rp-srv route replace 192.168.72.0/24 via 10.99.0.1; ip -n rp-pc route replace 192.168.72.0/24 via 10.99.0.1
p1=$(ip netns exec rp-srv ping -c2 -W2 192.168.72.1 >/dev/null 2>&1; echo $?)
p2=$(ip netns exec rp-pc ping -c2 -W2 192.168.72.1 >/dev/null 2>&1; echo $?)
r S5 "Siège → site 2 : serveur (droit sortant) / PC (aucun droit) — exige la ligne « garde-routage » de bin/ianpf-pare-feu (docs/INTEGRATION-vpn.md)" \
  "serveur passe, PC bloqué" "serveur : $([ $p1 = 0 ] && echo passe || echo bloqué) ; PC : $([ $p2 = 0 ] && echo passe || echo bloqué)" $([ $p1 = 0 ] && [ $p2 != 0 ]; echo $?)
cli vpn_site '{"op":"supprimer","id":"site2"}' >/dev/null
p=$($S2 ping -c2 -W2 -I 192.168.72.1 10.99.0.30 >/dev/null 2>&1; echo $?)
r S6 "Liaison supprimée (un clic)" "plus rien ne passe" "$([ $p = 0 ] && echo passe || echo coupé)" $([ $p != 0 ]; echo $?)

# =====================================================================================================
# I. IPsec IKEv2 avec un strongSwan de test
# =====================================================================================================
if ! command -v swanctl >/dev/null || [ ! -x /usr/lib/ipsec/charon ] && [ ! -x /usr/sbin/charon-systemd ]; then
  r I0 "strongSwan installé" "présent" "absent : essais IPsec non faits" 1
else
  ip netns add rp-ipsec; ip -n rp-ipsec link set lo up
  ip link add ips-wan netns rp-ipsec type veth peer name net-ips netns rp-net
  ip -n rp-ipsec addr add 198.51.100.73/32 dev ips-wan; ip -n rp-ipsec link set ips-wan up
  ip -n rp-ipsec route add 198.51.100.50/32 dev ips-wan; ip -n rp-ipsec route add default via 198.51.100.50
  ip -n rp-net link set net-ips up; ip -n rp-net route add 198.51.100.73/32 dev net-ips
  ip -n rp-ipsec link add ips-lan type dummy; ip -n rp-ipsec addr add 172.30.73.1/24 dev ips-lan; ip -n rp-ipsec link set ips-lan up
  PSK=$(head -c 32 /dev/urandom | base64)
  R=$(cli vpn_ipsec "{\"op\":\"enregistrer\",\"id\":\"testips\",\"nom\":\"strongSwan de test\",\"adresse\":\"198.51.100.73\",\"auth\":\"psk\",\"psk\":\"$PSK\",\"ike\":\"aes256gcm16-prfsha384-ecp384\",\"esp\":\"aes256gcm16-ecp384\",\"reseaux_locaux\":[\"10.99.0.0/24\"],\"reseaux_distants\":[\"172.30.73.0/24\"],\"id_local\":\"siege.banc\",\"id_distant\":\"pair.banc\"}")
  cli vpn_ipsec '{"op":"droit_ajouter","id":"testips","sens":"entrant","droit":{"vers":"zone:srv","services":["ping"]}}' >/dev/null
  cli vpn_ipsec '{"op":"activer","oui":true}' >/dev/null
  # le pair : sa propre configuration, son propre /run (espace de montage privé), sa propre socket vici
  # dossier du pair HORS de /run : le pair monte un tmpfs sur /run (son propre /run), qui masquait $T (sous /run)
  # et donc sa configuration ; binaires copiés : les profils AppArmor de charon/swanctl n'acceptent que les
  # chemins du système (/etc/swanctl, /run/charon.vici), pas ceux de cet équipement de test
  IPSD=$(mktemp -d /var/lib/ianpf/preuve-ipsec.XXXXXX); chmod 700 "$IPSD"
  CH=/usr/lib/ipsec/charon; [ -x $CH ] || CH=/usr/sbin/charon-systemd
  cp "$CH" "$IPSD/charon-pair"; cp "$(command -v swanctl)" "$IPSD/swanctl-pair"
  cat > "$IPSD/strongswan.conf" <<EOF
charon { install_routes = yes
  plugins { vici { socket = unix://$IPSD/charon.vici } }
  filelog { pair { path = $IPSD/charon.log
    default = 1 } } }
EOF
  cat > "$IPSD/swanctl.conf" <<EOF
connections { banc { version = 2
  local_addrs = 198.51.100.73
  proposals = aes256gcm16-prfsha384-ecp384
  local { auth = psk
    id = pair.banc }
  remote { auth = psk
    id = siege.banc }
  children { banc { local_ts = 172.30.73.0/24
    remote_ts = 10.99.0.0/24
    esp_proposals = aes256gcm16-ecp384 } } } }
secrets { ike-1 { id-1 = pair.banc
  id-2 = siege.banc
  secret = 0s$(printf '%s' "$PSK" | base64 -w0) } }
EOF
  ip netns exec rp-ipsec unshare -m --propagation private sh -c "mount -t tmpfs none /run && exec env STRONGSWAN_CONF=$IPSD/strongswan.conf $IPSD/charon-pair" >/dev/null 2>&1 &
  PEER_PID=$!
  for i in $(seq 1 20); do [ -S "$IPSD/charon.vici" ] && break; sleep 0.5; done
  "$IPSD/swanctl-pair" --load-all --noprompt --uri "unix://$IPSD/charon.vici" --file "$IPSD/swanctl.conf" >/dev/null 2>&1
  # connexion ET enfant nommés « ianpf-<id> » par swanctl_texte
  swanctl --initiate --child ianpf-testips --ike ianpf-testips >/dev/null 2>&1 &
  ok=1; for i in $(seq 1 30); do $IPS ping -c1 -W1 -I 172.30.73.1 10.99.0.30 >/dev/null 2>&1 && { ok=0; break; }; sleep 1; done
  SA=$(swanctl --list-sas --raw 2>/dev/null | grep -o 'encr-alg=AES_GCM_16[^ ]*\|dh-group=ECP_384' | sort -u | tr '\n' ' ')
  r I1 "IPsec IKEv2 : équipement de test → serveur du siège" "tunnel établi (AES-GCM, ECP-384), serveur joignable" "$([ $ok = 0 ] && echo joignable || echo injoignable) ; $SA" $ok
  p=$($IPS ping -c2 -W2 -I 172.30.73.1 10.99.0.20 >/dev/null 2>&1; echo $?)
  r I2 "IPsec → caméra (non permise)" "bloqué" "$([ $p = 0 ] && echo passe || echo bloqué)" $([ $p != 0 ]; echo $?)
  W=$(cli vpn_ipsec '{"op":"enregistrer","id":"faible","nom":"x","adresse":"198.51.100.74","auth":"psk","psk":"","ike":"3des-sha1-modp1024","esp":"aes128-sha1","reseaux_locaux":["10.99.0.0/24"],"reseaux_distants":["172.30.74.0/24"]}' | jq -r '.erreur // "accepté"')
  r I3 "Proposition ancienne (3DES/SHA-1/DH2)" "refusée" "$W" $([ "$W" = propositions ]; echo $?)
  cli vpn_ipsec '{"op":"activer","oui":false}' >/dev/null
  act=$(systemctl is-active strongswan)
  r I4 "IPsec désactivé par défaut / après essai" "service arrêté" "$act" $([ "$act" != active ]; echo $?)
fi

echo
echo "Preuves VPN : $OK réussies, $KO en échec. Détail : $OUT"
[ "$KO" = 0 ]
