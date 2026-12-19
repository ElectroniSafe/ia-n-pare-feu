#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — REJEU des attaques EXACTES des constats de l'audit interne du 09/12 (domaine « filtrage » + DUR-1,
# DUR-4), banc pont « rp-* » seulement. Chaque essai rejoue l'attaque du constat et DOIT ÉCHOUER après correctif,
# en IPv4 ET en IPv6 quand le constat s'y prête ; un témoin montre à chaque fois que le chemin légitime passe.
#   sudo banc/preuve-rejeu-filtrage.sh [fichier-résultat]      (défaut /var/lib/ianpf/preuve-rejeu-filtrage.md)
#   R0      essais hors ligne (banc/essai-rejeu-filtrage.py : validateur, HOME_NET, politique web IPv6, règles)
#   R1-R3   FIL-1 (H3 incomplet) : nom de 238 / 253 caractères dans la zone des menaces -> Unbound actif, nom écarté,
#           copie .ok intacte, domaine de commande toujours NXDOMAIN en IPv4 et en IPv6 ; témoin 237 bloqué ;
#           unbound-checkconf refuse bien la zone de 240 (second contrôle réel)
#   R4-R5   FIL-2 : règle 9900030 (HTTP PC -> serveur) en IPv4 ET en IPv6 lien local -> alerte dans les deux cas
#   R6-R8   FIL-3 (M10 incomplet) : PC soumis à une politique stricte qui interroge le DNS par une adresse IPv6 ULA ->
#           toujours filtré ; PC « defaut » par ULA -> pas sur-filtré
#   R9-R10  FIL-4 : adresse bannie par CrowdSec -> serveur interne À TRAVERS le pont refusé, IPv4 et IPv6 ; témoin passe
#   R11     FIL-6/7 : serveur -> PC en UDP avec port source 53 (ou 1900 vers un port bas) refusé, IPv4 et IPv6 ; témoin
#   R12     DUR-1 : un compte sans droits ne lit aucun identifiant CrowdSec (API locale, API centrale, videur)
#   R13     DUR-4 : jeu précoce dans un espace jetable : SSH depuis la zone Internet simulée (et les caméras) refusé,
#           IPv4 et IPv6 ; depuis la zone des PC et une interface d'administration hors zones : accepté
#   R14-R16 D13 : poste interne qui rate SSH -> SSH seul bloqué (DNS et web gardés), IPv4 et IPv6 ; poste d'administration
#           jamais bloqué ; adresse de la zone Internet bannie en entier (script D12-bis, sinon EN ATTENTE)
#   R17     D9 : ensemble bannis6 (entrée et transit) ; bannir() en IPv6
#   R18     RES-13 : débit DNS par adresse (ip-ratelimit d'Unbound) ; un poste normal n'est pas gêné
#   R19-R20 versions du dégel : « suricata -T » sur la configuration régénérée ; tables crowdsec et crowdsec6 + transit
#   R21     D15-ter : zones en ligne de Rspamd (maps, fuzzy, asn…) en NXDOMAIN pour la box seule ; dépôt rspamd.com joint
#   R22-R23 D-VPN-1b : isolement par IPv6 seule (quarantaine6) ; VPN-13 (caméra -> port des postes filtré) ; VPN-21
#   R24     SYS-1 : port 80 fermé depuis Internet hors renouvellement ACME ; ouvert par --acme on (durée limitée),
#           depuis Internet seulement ; une adresse bannie reste refusée ; refermé par --acme off
#   R27     DNS-IPV6-POSTES : 5 nouvelles adresses IPv6 + 1 changement de politique sous une question / 50 ms :
#           0 sans réponse, même processus Unbound, rien recompilé, politique appliquée à la nouvelle adresse
#   R26     D-INSTALL-3 : ianpf-listes INSTALLÉ, lancé dans un espace réseau sans interface : code 0, listes intactes
#           à l'octet, Unbound et pare-feu non redémarrés, état « dernier_echec » par source
#   R25     D-SYS-SW-3 : un poste qui annonce l'adresse d'un switch (ici rp-srv joue le switch) avec SA propre adresse
#           matérielle est jeté au pont ; le voisin garde la vraie ; --switchs-arp rechargeable seul
# Tout ce qui est posé est retiré à la fin (adresses d'essai, décisions CrowdSec, écouteurs, zone piégée, politiques
# web, espaces jetables). Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : ces essais ne tournent que sur le banc (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
ICI=$(cd "$(dirname "$0")/.." && pwd -P)
OUT=${1:-/var/lib/ianpf/preuve-rejeu-filtrage.md}
PC="ip netns exec rp-pc"; SRV="ip netns exec rp-srv"; FAI="ip netns exec rp-fai"; NET="ip netns exec rp-net"
BOX="ip netns exec rp-box"; PC2="ip netns exec rp-pc2"
EVE=/var/log/ianpf/suricata/eve.json; EVTS=/var/lib/ianpf/evenements.jsonl
Z=/var/lib/ianpf/rpz-menaces.zone; W="python3 -I /opt/ianpf/agent/ianpf_categories.py"
CCONF=/etc/ianpf/categories.json; CD=/var/lib/ianpf/categories
T=$(mktemp -d); OK=0; KO=0; ECOUTEURS=""; SAUVE_WEB=""; ULA=0; CS4=""; CS6=""
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"; echo "|---|---|---|---|---|" >> "$OUT"
r() { local v; if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $(printf '%s' "$4" | tr '|\n' '/ ' | cut -c1-240) | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
evts() { grep -c "\"cle\": \"$1\"" "$EVTS" 2>/dev/null; }
alertes() { grep -c "\"signature_id\":$1," "$EVE" 2>/dev/null; }
# passage 10 : Suricata écrit les IPv6 en forme DÉVELOPPÉE dans eve.json (« fe80:0000:0000:0000:409f:… ») : la
# recherche de la forme courte (« fe80::409f:… ») ne trouvait jamais l'alerte IPv6 (R5 à +0 alors qu'elle était là).
# Adresses comparées par valeur (ipaddress), en IPv4 comme en IPv6.
alertes_de() { grep "\"signature_id\":$1," "$EVE" 2>/dev/null | python3 -I -c '
import ipaddress, json, sys
cible, n = ipaddress.ip_address(sys.argv[1].split("%")[0]), 0
for l in sys.stdin:
    try:
        n += ipaddress.ip_address(json.loads(l).get("src_ip", "")) == cible
    except ValueError:
        pass
print(n)' "$2"; }
statut() { $1 dig +time=3 +tries=1 "$2" "@$3" 2>/dev/null | grep -o 'status: [A-Z]*' | head -1 | cut -d' ' -f2; }
fe80() { ip netns exec "$1" ip -6 -o addr show dev "$2" scope link | awk '{print $4}' | cut -d/ -f1 | head -1; }
attendre_dns() { for _i in $(seq 1 120); do $PC dig +time=1 +tries=1 example.com @10.99.0.1 2>/dev/null | grep -q 'status:' && return 0; sleep 1; done; return 1; }
cscli_() { $BOX cscli "$@" 2>/dev/null || cscli "$@"; }
nft_cs() { $BOX nft "$@" 2>/dev/null || nft "$@"; }   # tables du videur : dans rp-box, sinon dans l'hôte
nom_long() { python3 -c "
import sys
n=int(sys.argv[1]); r=n-len('.example'); p=[]
while r>0:
    k=min(60,r)
    if r-k==1: k-=1
    p.append('a'*k); r-=k+(1 if r-k>0 else 0)
print('.'.join(p)+'.example')" "$1"; }
remettre_pc() {   # DNS-IPV6-POSTES : adresses d'essai du PC et renumérotation retirées, table des postes recalculée
  if [ "${NOUV6:-0}" = 1 ]; then for k in 1 2 3 4 5; do $PC ip -6 addr del "fd99:99::10$k/64" dev eth0 2>/dev/null; done; NOUV6=0; fi
  if [ "${RENUM:-0}" = 1 ]; then
    $PC ip addr del 10.99.0.13/24 dev eth0 2>/dev/null; $PC ip addr add 10.99.0.10/24 dev eth0 2>/dev/null
    [ -n "${GWPC:-}" ] && $PC ip route replace default via "$GWPC" dev eth0 2>/dev/null
    $BOX ip neigh del 10.99.0.13 dev "${PONT:-br-rp}" 2>/dev/null
    $PC ping -c1 -W1 10.99.0.1 >/dev/null 2>&1; RENUM=0
  fi
}
fin() {
  remettre_pc
  for p in $ECOUTEURS; do kill "$p" 2>/dev/null; done
  [ -s "$T/zone.avant" ] && { cmp -s "$T/zone.avant" "$Z" || { install -m 644 "$T/zone.avant" "$Z"; systemctl restart ianpf-unbound; }; }
  [ -s "$T/zone.ok.avant" ] && install -m 644 "$T/zone.ok.avant" "$Z.ok"
  [ -n "$CS4" ] && cscli_ decisions delete --ip "$CS4" >/dev/null 2>&1
  [ -n "$CS6" ] && cscli_ decisions delete --ip "$CS6" >/dev/null 2>&1
  $NET ip addr del 198.51.100.76/24 dev net0 2>/dev/null
  $FAI ip -6 addr del 2001:db8:66::66/64 dev fai-in 2>/dev/null; $FAI ip -6 addr del 2001:db8:66::50/64 dev fai-in 2>/dev/null
  $SRV ip -6 addr del 2001:db8:66::30/64 dev eth0 2>/dev/null
  if [ "$ULA" = 1 ]; then
    $BOX ip -6 addr del fd99:99::1/64 dev "${PONT:-br-rp}" 2>/dev/null
    $PC ip -6 addr del fd99:99::10/64 dev eth0 2>/dev/null; $PC2 ip -6 addr del fd99:99::11/64 dev eth0 2>/dev/null
    systemctl restart ianpf-unbound
  fi
  [ "${V6PC2:-}" = 1 ] && $PC2 sysctl -qw net.ipv6.conf.eth0.disable_ipv6=1
  if [ -n "$SAUVE_WEB" ]; then
    rm -rf "$CD"; [ -d "$SAUVE_WEB/categories" ] && mv "$SAUVE_WEB/categories" "$CD"
    if [ -f "$SAUVE_WEB/categories.json" ]; then mv -f "$SAUVE_WEB/categories.json" "$CCONF"; else rm -f "$CCONF"; fi
    rmdir "$SAUVE_WEB" 2>/dev/null; $W appliquer >/dev/null 2>&1; systemctl try-restart ianpf-categories
    $W horaires >/dev/null 2>&1   # table nft des postes recalculée (supprimée s'il ne reste qu'une politique)
  fi
  for x in ${SSHB_TEST:-}; do case $x in *:*) nft_cs delete element inet ianpf ssh_bloque6 "{ $x }";; *) nft_cs delete element inet ianpf ssh_bloque4 "{ $x }";; esac; done 2>/dev/null
  [ -n "${CS4B:-}" ] && { cscli_ decisions delete --ip "$CS4B" >/dev/null 2>&1; $NET ip addr del "$CS4B/24" dev net0 2>/dev/null; }
  if [ "${BAN6:-}" = 1 ]; then
    for x in 2001:db8:66::68 2001:db8:66::69; do nft_cs delete element inet ianpf bannis6 "{ $x }" 2>/dev/null; done
    $FAI ip -6 addr del 2001:db8:66::68/64 dev fai-in 2>/dev/null
  fi
  if [ "${ACME_TEST:-}" = 1 ]; then
    /opt/ianpf/bin/ianpf-pare-feu --acme off >/dev/null 2>&1
    nft_cs delete element inet ianpf bannis "{ 198.51.100.68 }" 2>/dev/null; $NET ip addr del 198.51.100.68/24 dev net0 2>/dev/null
  fi
  [ -n "${Q6:-}" ] && nft_cs delete element bridge ianpf quarantaine6 "{ fd99:99::11 }" 2>/dev/null
  [ "${SWARP:-}" = 1 ] && /opt/ianpf/bin/ianpf-pare-feu --switchs-arp >/dev/null 2>&1   # contenu réel (switchs.conf)
  [ "${PF_RECHARGE:-}" = 1 ] && systemctl restart ianpf-pare-feu   # configuration réelle (sans POSTES_ADMIN d'essai)
  for n in pcs-box pcs-net pcs-pc pcs-cam pcs-adm pcs-listes; do ip netns del "$n" 2>/dev/null; done
  /opt/ianpf/bin/ianpf-liberer --toutes >/dev/null 2>&1
  garder_journaux "$T"; rm -rf "$T"
}
. "$(dirname "$0")/nettoyage-essai.sh"; essai_pieger fin   # P19 : EXIT, INT, TERM ; descendants tués

# ---------------------------------------------------------------- R0 : essais hors ligne
python3 "$ICI/banc/essai-rejeu-filtrage.py" > "$T/r0.log" 2>&1; rc=$?
r R0 "Essais hors ligne (validateur, HOME_NET, politique web IPv6, règles de zones, CrowdSec, avertissement IPv4)" "0 échec" "$(tail -1 "$T/r0.log")" $rc

# ---------------------------------------------------------------- FIL-1 : nom trop long dans la zone des menaces
BOX6=$(fe80 rp-box "${PONT:-br-rp}")
cp -a "$Z" "$T/zone.avant"; [ -s "$Z.ok" ] && cp -a "$Z.ok" "$T/zone.ok.avant"
OKH0=$(sha256sum "$Z.ok" 2>/dev/null | cut -c1-16)
# R1 : unbound-checkconf réel sur une configuration minimale : la zone de 240 caractères est bien refusée par Unbound
N237=$(nom_long 237); N238=$(nom_long 238); N240=$(nom_long 240); N253=$(nom_long 253)
mkdir -p "$T/cc"
for n in 237 240; do
  nm=$(nom_long $n)
  { head -3 "$T/zone.avant"; echo "$nm CNAME ."; echo "*.$nm CNAME ."; } > "$T/cc/z$n"
  printf 'server:\n  username: ""\n  chroot: ""\n  directory: "%s"\n  module-config: "respip iterator"\nrpz:\n  name: "menaces.ianpf"\n  zonefile: "%s"\n' "$T/cc" "$T/cc/z$n" > "$T/cc/c$n"
done
c237=$(/usr/sbin/unbound-checkconf "$T/cc/c237" >/dev/null 2>&1; echo $?); c240=$(/usr/sbin/unbound-checkconf "$T/cc/c240" >/dev/null 2>&1; echo $?)
v237=$(/opt/ianpf/bin/ianpf-rpz-valider --unbound "$T/cc/z237" >/dev/null 2>&1; echo $?); v240=$(/opt/ianpf/bin/ianpf-rpz-valider --unbound "$T/cc/z240" >/dev/null 2>&1; echo $?)
r R1 "FIL-1 : zone de 237 / 240 caractères devant unbound-checkconf réel et le validateur (--unbound)" "checkconf 0/1, validateur 0/1" \
  "checkconf $c237/$c240, validateur $v237/$v240" $([ "$c237" = 0 ] && [ "$c240" != 0 ] && [ "$v237" = 0 ] && [ "$v240" = 1 ]; echo $?)
# R2 : attaque EXACTE : une liste corrompue pose des noms de 238 et 253 caractères, Unbound redémarre (garde, nuit)
# ZONE-CIBLES-RÉSEAU (11/12/2026) : validateur TOLÉRANT : les 4 lignes trop longues sont ÉCARTÉES et COMPTÉES, le
# reste de la zone gardé et toujours bloquant. Prérequis : zone de RÉFÉRENCE non vide (13 bis : zone d'origine vide ->
# « noms restants 0 » et NOERROR, faux échec) : au moins 400 règles (4 lignes écartées restent sous le seuil de 1 %).
nz=$(grep -c ' CNAME \.$' "$Z"); REF=$(grep -E '^[a-z0-9][a-z0-9.-]* CNAME \.$' "$Z" | grep -v '^c2-test\.' | tail -1 | cut -d' ' -f1)
t2=$(date +%s)
{ echo "$N238 CNAME ."; echo "*.$N238 CNAME ."; echo "$N253 CNAME ."; echo "*.$N253 CNAME ."; } >> "$Z"
systemctl restart ianpf-unbound; attendre_dns
act=$(systemctl is-active ianpf-unbound); piege=$(grep -c "^$N238 \|^\*\.$N238 \|^$N253 \|^\*\.$N253 " "$Z"); nz1=$(grep -c ' CNAME \.$' "$Z")
ec=$(python3 -I -c "
import json, sys
d = json.load(open('/var/lib/ianpf/rpz-ecartees.json'))
print(d['ecartees'] if d.get('ts', 0) >= int(sys.argv[1]) and d.get('source') == 'demarrage' and d.get('acceptee') else 'périmé')" "$t2" 2>/dev/null)
s4=$(statut "$PC" "essai-rejeu.c2-test.banc-ianpf.example" 10.99.0.1); s6=$(statut "$PC" "essai-rejeu.c2-test.banc-ianpf.example" "$BOX6%eth0")
r4=$([ -n "$REF" ] && statut "$PC" "$REF" 10.99.0.1)
OKH1=$(sha256sum "$Z.ok" 2>/dev/null | cut -c1-16)
r R2 "FIL-1 ATTAQUE : noms de 238 et 253 caractères dans la zone des menaces ($nz règles), Unbound redémarré" \
  "actif ; 4 lignes écartées et comptées ; règles gardées ; .ok intacte ; c2-test NXDOMAIN en IPv4 et IPv6, nom de la référence NXDOMAIN" \
  "$act ; noms restants $piege ; écartées ${ec:-aucun compteur} ; règles $nz -> $nz1 ; .ok ${OKH0:-absente}->${OKH1:-absente} ; IPv4 ${s4:-?} / IPv6 ${s6:-?} ; ${REF:-aucun nom de référence} ${r4:-?}" \
  $([ "$act" = active ] && [ "$nz" -ge 400 ] && [ "$piege" = 0 ] && [ "$ec" = 4 ] && [ "$nz1" = "$nz" ] && [ "$OKH0" = "$OKH1" ] \
    && [ "$s4" = NXDOMAIN ] && [ "$s6" = NXDOMAIN ] && [ "$r4" = NXDOMAIN ]; echo $?)
# R3 : témoin à la limite : 237 caractères accepté ET bloqué, en IPv4 et en IPv6
install -m 644 "$T/zone.avant" "$Z"; { echo "$N237 CNAME ."; echo "*.$N237 CNAME ."; } >> "$Z"
systemctl restart ianpf-unbound; attendre_dns
t4=$(statut "$PC" "x.$N237" 10.99.0.1); t6=$(statut "$PC" "x.$N237" "$BOX6%eth0")
r R3 "FIL-1 témoin : nom de 237 caractères (limite exacte d'Unbound)" "gardé, NXDOMAIN en IPv4 et IPv6" "IPv4 ${t4:-?} / IPv6 ${t6:-?}" \
  $([ "$t4" = NXDOMAIN ] && [ "$t6" = NXDOMAIN ]; echo $?)
install -m 644 "$T/zone.avant" "$Z"; systemctl restart ianpf-unbound; attendre_dns

# ---------------------------------------------------------------- FIL-2 : inspection IPv6
hn=$(python3 -c "import yaml;print(yaml.safe_load(open('/etc/ianpf/suricata.yaml').read().split('---',1)[1])['vars']['address-groups']['HOME_NET'])" 2>/dev/null)
$SRV python3 -I -c "
import http.server, socket
class S(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6
    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0); super().server_bind()
S(('::', 8080), http.server.SimpleHTTPRequestHandler).serve_forever()" >/dev/null 2>&1 </dev/null & ECOUTEURS="$ECOUTEURS $!"; sleep 1
SRV6=$(fe80 rp-srv eth0); PC6=$(fe80 rp-pc eth0)
a0=$(alertes_de 9900030 10.99.0.10); $PC curl -s -m 5 -o /dev/null "http://10.99.0.30:8080/ianpf-test-attaque"; sleep 4; a1=$(alertes_de 9900030 10.99.0.10)
r R4 "FIL-2 témoin IPv4 : HTTP PC -> serveur, chemin de la règle 9900030" "alerte" "+$((a1 - a0)) alerte" $([ $((a1 - a0)) -ge 1 ]; echo $?)
b0=$(alertes_de 9900030 "$PC6"); $PC curl -s -m 5 -g -o /dev/null "http://[$SRV6%25eth0]:8080/ianpf-test-attaque"; sleep 4; b1=$(alertes_de 9900030 "$PC6")
r R5 "FIL-2 ATTAQUE : même requête en IPv6 lien local (le constat : alertes 6 -> 6)" "alerte (HOME_NET avec l'IPv6)" \
  "+$((b1 - b0)) alerte ; HOME_NET $hn" $([ $((b1 - b0)) -ge 1 ] && grep -q 'fe80::/10' <<<"$hn"; echo $?)

# ---------------------------------------------------------------- FIL-3 : politique web par adresse IPv6 ULA
SAUVE_WEB=/var/lib/ianpf/.preuve-rejeu-web
if [ -e "$SAUVE_WEB" ]; then SAUVE_WEB=""; r R6 "FIL-3" "-" "état d'une preuve précédente non remis ($SAUVE_WEB)" 1
else
  mkdir -p "$SAUVE_WEB"; [ -d "$CD" ] && mv "$CD" "$SAUVE_WEB/categories"; [ -f "$CCONF" ] && cp -a "$CCONF" "$SAUVE_WEB/categories.json"
  mkdir -p "$CD" "$T/src/adult"; chmod 755 "$CD"; systemctl try-restart ianpf-categories
  printf 'adulte.web-banc.test\n' > "$T/src/adult/domains"
  python3 -I - <<'PY' || true
import sys
sys.path.insert(0, "/opt/ianpf/agent")
import ianpf_categories as W
c = W.valider_conf({"reponse": "nxdomain", "journal_nominatif": {"actif": False, "jours": 7}, "politiques": [
    {"id": "stricte", "nom": "Stricte", "reseaux": ["10.99.0.10/32"], "categories": {"adulte": "toujours"}}]})
W.ecrire_json(W.CONF, c, 0o640)
PY
  $W maj --source-locale "$T/src" >/dev/null 2>&1
  # adresses ULA d'essai : la box (pont) + les deux PC ; ianpf-unbound-conf les relève (préfixe servi, dns-ipv6.txt)
  ULA=1; V6PC2=$($PC2 sysctl -n net.ipv6.conf.eth0.disable_ipv6 2>/dev/null)
  [ "$V6PC2" = 1 ] && $PC2 sysctl -qw net.ipv6.conf.eth0.disable_ipv6=0
  $BOX ip -6 addr add fd99:99::1/64 dev "${PONT:-br-rp}" nodad; $PC ip -6 addr add fd99:99::10/64 dev eth0 nodad
  $PC2 ip -6 addr add fd99:99::11/64 dev eth0 nodad
  systemctl restart ianpf-unbound; attendre_dns
  $W appliquer >/dev/null 2>&1   # sans attendre la recompilation différée de ianpf-unbound-conf
  for _i in $(seq 1 30); do $PC dig +time=1 +tries=1 example.com @fd99:99::1 2>/dev/null | grep -q 'status:' && break; sleep 1; done
  s1=$(statut "$PC" adulte.web-banc.test 10.99.0.1); s2=$(statut "$PC" adulte.web-banc.test fd99:99::1)
  r R6 "FIL-3 ATTAQUE : PC « stricte » interroge le DNS par son adresse ULA (fd99:99::10), adresse pas encore rattachée" \
    "NXDOMAIN en IPv4 (témoin) ET en IPv6" "IPv4 ${s1:-?} / ULA ${s2:-?}" $([ "$s1" = NXDOMAIN ] && [ "$s2" = NXDOMAIN ]; echo $?)
  # rattachement par l'adresse matérielle (minuteur « horaires ») : voisinage de la box puis table nft ianpf_dns6
  # (DNS-IPV6-POSTES 10/12 : plus aucun /128 de poste dans Unbound, donc plus de recompilation à attendre)
  $BOX ping -6 -c1 -W1 fd99:99::10 >/dev/null 2>&1; $BOX ping -6 -c1 -W1 fd99:99::11 >/dev/null 2>&1
  $BOX ping -c1 -W1 10.99.0.10 >/dev/null 2>&1; $BOX ping -c1 -W1 10.99.0.11 >/dev/null 2>&1
  MACPC=$($PC cat /sys/class/net/eth0/address 2>/dev/null); MACPC2=$($PC2 cat /sys/class/net/eth0/address 2>/dev/null)
  for _i in $(seq 1 30); do
    $W horaires >/dev/null 2>&1
    m=$($BOX nft list map inet ianpf_dns6 pol6 2>/dev/null)
    grep -q "${MACPC:-absent}" <<<"$m" && grep -q "${MACPC2:-absent}" <<<"$m" && break
    sleep 2; $BOX ping -c1 -W1 10.99.0.10 >/dev/null 2>&1; $BOX ping -c1 -W1 10.99.0.11 >/dev/null 2>&1
  done
  inc=$($BOX nft list map inet ianpf_dns6 pol6 2>/dev/null | grep -c "${MACPC:-absent}")
  s3=$(statut "$PC" adulte.web-banc.test fd99:99::1); s4=$(statut "$PC2" adulte.web-banc.test fd99:99::1)
  r R7 "FIL-3 après rattachement : PC « stricte » par ULA / PC « defaut » (rp-pc2) par ULA" "NXDOMAIN / NOERROR (pas sur-filtré)" \
    "${s3:-?} / ${s4:-?} ; rp-pc dans la table nft des postes : $inc" $([ "$s3" = NXDOMAIN ] && [ "$s4" = NOERROR ] && [ "$inc" -ge 1 ]; echo $?)
  s5=$(statut "$PC" adulte.web-banc.test "$BOX6%eth0")
  r R8 "FIL-3 : PC « stricte » par le lien local (M10)" "NXDOMAIN" "${s5:-?}" $([ "$s5" = NXDOMAIN ]; echo $?)
  # DNS-IPV6-POSTES (10/12) : 5 NOUVELLES adresses IPv6 du PC « stricte » (extensions de confidentialité) puis UN
  # changement de politique (renumérotation IPv4 10.99.0.10 -> .13, hors « stricte »), le minuteur passant après
  # chaque étape ; une question DNS IPv6 toutes les 50 ms pendant tout ce temps. Attendu : 0 sans réponse, même
  # processus Unbound, configuration des catégories non réécrite, filtrage de la politique sur la nouvelle adresse.
  srcq() { $1 dig -b "$2" +time=3 +tries=1 "$3" @fd99:99::1 2>/dev/null | grep -o 'status: [A-Z]*' | head -1 | cut -d' ' -f2; }
  # P17S (11/12/2026) : au passage 17, R27 a vu « conf 1796941515 -> 1796941523 ». La recompilation venait du minuteur
  # ianpf-categories-ipv6-1944002, armé à 23:24:48 par le démarrage d'Unbound PRÉCÉDENT (ianpf-unbound-conf pid 1944002 :
  # dns-ipv6.txt changé AVANT R27) et parti 30 s plus tard, pendant la mesure ; l'Unbound mesuré (PID 1945344) n'a
  # démarré qu'à 23:25:10. Le produit n'a rien recompilé pour R27. Désormais : attente bornée (90 s) qu'aucune
  # recompilation différée ne soit en attente AVANT la mesure ; toute recompilation différée armée PENDANT R27 est
  # nommée et fait échouer R27 (l'exigence « rien recompilé » n'est pas relâchée).
  differes() { systemctl list-units --all --no-legend --plain 'ianpf-categories-ipv6-*' 2>/dev/null | awk '{print $1}' | sed 's/\.[a-z]*$//' | sort -u | tr '\n' ' '; }
  for _i in $(seq 1 45); do [ -z "$(differes)" ] && break; sleep 2; done
  dif0=$(differes)
  pidu0=$(systemctl show -p MainPID --value ianpf-unbound); inc0=$(stat -c %Y "$CD/unbound-categories.conf" 2>/dev/null)
  $PC python3 -I - "$T/rafale.stop" "$T/rafale.json" <<'PY' >/dev/null 2>&1 &
import json, os, random, socket, struct, sys, time
stop, out = sys.argv[1:3]
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.settimeout(1)
n = perdus = 0; ecart = 0.0; dernier = time.monotonic()
while not os.path.exists(stop):
    q = struct.pack(">HHHHHH", random.randrange(65536), 0x0100, 1, 0, 0, 0) + b"\x07example\x03com\x00\x00\x01\x00\x01"
    try:
        s.sendto(q, ("fd99:99::1", 53))
        while s.recv(512)[:2] != q[:2]:
            pass
        t = time.monotonic(); ecart = max(ecart, t - dernier); dernier = t; n += 1
    except OSError:
        perdus += 1
    time.sleep(0.05)
json.dump({"reponses": n, "sans_reponse": perdus, "ecart_max_ms": int(max(ecart, time.monotonic() - dernier) * 1000)}, open(out, "w"))
PY
  RAF=$!; sleep 2; NOUV6=1
  for k in 1 2 3 4 5; do
    $PC ip -6 addr add "fd99:99::10$k/64" dev eth0 nodad; $PC ping -6 -c1 -W1 -I "fd99:99::10$k" fd99:99::1 >/dev/null 2>&1
    $W horaires >/dev/null 2>&1; sleep 1
  done
  s6=$(srcq "$PC" fd99:99::105 adulte.web-banc.test)
  GWPC=$($PC ip -4 route show default 2>/dev/null | awk '{print $3; exit}')   # passerelle réelle du PC (remise telle quelle)
  RENUM=1; $PC ip addr del 10.99.0.10/24 dev eth0 2>/dev/null; $PC ip addr add 10.99.0.13/24 dev eth0
  [ -n "$GWPC" ] && $PC ip route replace default via "$GWPC" dev eth0 2>/dev/null
  $BOX ip neigh del 10.99.0.10 dev "${PONT:-br-rp}" 2>/dev/null
  $PC ping -c1 -W1 10.99.0.1 >/dev/null 2>&1; $W horaires >/dev/null 2>&1; sleep 1
  s7=$(srcq "$PC" fd99:99::105 adulte.web-banc.test)
  sleep 1; touch "$T/rafale.stop"; wait "$RAF"
  pidu1=$(systemctl show -p MainPID --value ianpf-unbound); inc1=$(stat -c %Y "$CD/unbound-categories.conf" 2>/dev/null)
  difn=$(for u in $(differes); do case " $dif0 " in *" $u "*) ;; *) printf '%s ' "$u" ;; esac; done)
  rj=$(cat "$T/rafale.json" 2>/dev/null); pr=$(echo "$rj" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["sans_reponse"])' 2>/dev/null)
  nr=$(echo "$rj" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["reponses"])' 2>/dev/null)
  r R27 "DNS-IPV6-POSTES : 5 nouvelles adresses IPv6 + 1 changement de politique, question toutes les 50 ms" \
    "0 sans réponse ; même PID ; catégories non recompilées ; nouvelle adresse « stricte » NXDOMAIN puis « defaut » NOERROR" \
    "${pr:-?} sans réponse sur $(( ${nr:-0} + ${pr:-0} )) ; PID $pidu0 -> $pidu1 ; conf $inc0 -> $inc1 ; fd99:99::105 ${s6:-?} -> ${s7:-?} ; recompilation différée avant : ${dif0:-aucune}, armée pendant : ${difn:-aucune}" \
    $([ "${pr:-x}" = 0 ] && [ "${nr:-0}" -ge 50 ] && [ -n "$pidu0" ] && [ "$pidu0" = "$pidu1" ] && [ "$inc0" = "$inc1" ] \
      && [ "$s6" = NXDOMAIN ] && [ "$s7" = NOERROR ] && [ -z "$dif0" ] && [ -z "$difn" ]; echo $?)
  remettre_pc
fi

# ---------------------------------------------------------------- FIL-4 : CrowdSec sur le trafic qui traverse
$SRV ip -6 addr add 2001:db8:66::30/64 dev eth0 nodad
$FAI ip -6 addr add 2001:db8:66::66/64 dev fai-in nodad; $FAI ip -6 addr add 2001:db8:66::50/64 dev fai-in nodad
# passage 10 : 198.51.100.66 est AUSSI le faux serveur de commande du banc (/etc/ianpf/menaces-locales.txt, ensemble
# « menaces ») : R9 était refusé par la règle des menaces, pas par CrowdSec, et la boucle d'attente le trouvait tout de
# suite dans « menaces » -> « --crowdsec » partait avant que le videur crée ses ensembles cscli (journal du videur :
# 22:50:12 « Created set … origin cscli »). Adresse bannie libre de toute autre règle (.76) ; attente des DEUX
# décisions dans les tables du videur. Même attaque, même attendu.
$NET ip addr add 198.51.100.76/24 dev net0 2>/dev/null
CS4=198.51.100.76; CS6=2001:db8:66::66
cscli_ decisions add --ip "$CS4" --duration 10m --reason "essai rejeu FIL-4" >/dev/null 2>&1
cscli_ decisions add --ip "$CS6" --duration 10m --reason "essai rejeu FIL-4" >/dev/null 2>&1
for _i in $(seq 1 30); do nft_cs list table ip crowdsec 2>/dev/null | grep -q "$CS4" && nft_cs list table ip6 crowdsec6 2>/dev/null | grep -q "$CS6" && break; sleep 1; done
/opt/ianpf/bin/ianpf-pare-feu --crowdsec >/dev/null 2>&1
ch=$(nft_cs list ruleset 2>/dev/null | grep -c 'chain ianpf_transit')
co() { "$@" python3 -I -c "
import socket,sys
try:
    s=socket.create_connection((sys.argv[1], 8080), 4, source_address=(sys.argv[2], 0)); s.sendall(b'GET / HTTP/1.0\r\n\r\n'); print('passe' if s.recv(12) else 'vide')
except OSError: print('refusé')" "$C_DST" "$C_SRC" 2>/dev/null; }
C_DST=10.99.0.30 C_SRC=198.51.100.76; a=$(co $NET); C_SRC=198.51.100.50; b=$(co $NET)
r R9 "FIL-4 ATTAQUE IPv4 : adresse bannie par CrowdSec (198.51.100.76) -> serveur interne à travers le pont / témoin 198.51.100.50" \
  "refusé / passe" "$a / $b ; chaînes de transit : $ch" $([ "$a" = refusé ] && [ "$b" = passe ]; echo $?)
# P25 (revue R3 T4) : Internet -> serveur en IPv6 est fermé par défaut ; le témoin passe par une OUVERTURE de
# l'administrateur (chaîne regles_admin, le moyen documenté d'exposer un serveur), posée le temps de la mesure : les
# bannis restent refusés car ils sont jugés AVANT regles_admin
ouvrir6() { nft_cs -a -e add rule inet ianpf regles_admin ip6 daddr 2001:db8:66::30 tcp dport 8080 accept comment \"essai témoin P25\" 2>/dev/null | grep -o "handle [0-9]*" | cut -d" " -f2 | tail -1; }
fermer6() { [ -n "${1:-}" ] && nft_cs delete rule inet ianpf regles_admin handle "$1" 2>/dev/null; return 0; }
H6=$(ouvrir6); C_DST=2001:db8:66::30 C_SRC=2001:db8:66::66; a=$(co $FAI); C_SRC=2001:db8:66::50; b=$(co $FAI); fermer6 "$H6"
r R10 "FIL-4 ATTAQUE IPv6 : adresse bannie (2001:db8:66::66) -> serveur interne à travers le pont / témoin ::50" \
  "refusé / passe" "$a / $b" $([ "$a" = refusé ] && [ "$b" = passe ]; echo $?)

# ---------------------------------------------------------------- FIL-7 : serveur -> PC par port source UDP 53
udp() {   # udp <ns émetteur> <adresse PC> <port source> <port destination> -> reçu / perdu
  $PC python3 -I -c "
import socket,sys
s=socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
s.bind(('::', int(sys.argv[1]))); s.settimeout(4)
try: s.recv(64); print('reçu')
except OSError: print('perdu')" "$4" > "$T/udp" 2>/dev/null & local l=$!; sleep 1
  $SRV python3 -I -c "
import socket,sys
f=socket.AF_INET6 if ':' in sys.argv[1] else socket.AF_INET
s=socket.socket(f, socket.SOCK_DGRAM); s.bind(('::' if f==socket.AF_INET6 else '0.0.0.0', int(sys.argv[2])))
a=(sys.argv[1], int(sys.argv[3]), 0, socket.if_nametoindex('eth0')) if f==socket.AF_INET6 else (sys.argv[1], int(sys.argv[3]))
for _ in range(3): s.sendto(b'canal', a)" "$2" "$3" "$4" 2>/dev/null
  wait $l 2>/dev/null; cat "$T/udp"; }
x4=$(udp rp-srv 10.99.0.10 53 4444); x6=$(udp rp-srv "$PC6" 53 4444); y4=$(udp rp-srv 10.99.0.10 1900 4445)
z4=$(udp rp-srv 10.99.0.10 1900 40000); z6=$(udp rp-srv "$PC6" 1900 40000)
r R11 "FIL-7 ATTAQUE : serveur -> PC UDP port source 53 vers 4444 (IPv4/IPv6), 1900 vers 4445 ; témoin 1900 -> 40000 (réponse SSDP)" \
  "perdu/perdu, perdu ; reçu/reçu" "$x4/$x6, $y4 ; $z4/$z6" \
  $([ "$x4" = perdu ] && [ "$x6" = perdu ] && [ "$y4" = perdu ] && [ "$z4" = reçu ] && [ "$z6" = reçu ]; echo $?)

# ---------------------------------------------------------------- DUR-1 : identifiants CrowdSec
lus=""; for f in /etc/crowdsec/local_api_credentials.yaml /etc/crowdsec/online_api_credentials.yaml \
                 /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml.local; do
  [ -e "$f" ] || continue
  sudo -u nobody cat "$f" >/dev/null 2>&1 && lus="$lus $(basename "$f")"
done
r R12 "DUR-1 ATTAQUE : un compte sans droits (nobody) lit les identifiants CrowdSec (API locale, centrale, videur)" "aucun lisible" \
  "${lus:-aucun lisible}" $([ -z "$lus" ]; echo $?)

# ---------------------------------------------------------------- DUR-4 : SSH pendant la phase précoce
for n in pcs-box pcs-net pcs-pc pcs-cam pcs-adm; do ip netns add "$n"; ip -n "$n" link set lo up; done
ip -n pcs-box link add br-e type bridge; ip -n pcs-box link set br-e up
for p in net:e-wan pc:e-lan cam:e-cam; do
  ip link add "${p#*:}" netns pcs-box type veth peer name eth0 netns "pcs-${p%%:*}"
  ip -n pcs-box link set "${p#*:}" master br-e; ip -n pcs-box link set "${p#*:}" up; ip -n "pcs-${p%%:*}" link set eth0 up
done
ip link add e-adm netns pcs-box type veth peer name eth0 netns pcs-adm
ip -n pcs-box addr add 172.16.9.1/30 dev e-adm; ip -n pcs-box link set e-adm up
ip -n pcs-adm addr add 172.16.9.2/30 dev eth0; ip -n pcs-adm link set eth0 up
ip -n pcs-box addr add 192.168.1.1/24 dev br-e
for x in net:50 pc:10 cam:20; do ip -n "pcs-${x%%:*}" addr add "192.168.1.${x#*:}/24" dev eth0; done   # « Internet » = réseau privé de la box opérateur
printf 'PONT=br-e\nPORT_WAN=e-wan\nPORT_LAN=e-lan\nPORT_CAM=e-cam\nADMIN_DEPUIS=\nADMIN_CARTE=e-adm\n' > "$T/precoce.conf"   # revue de sécurité 5 : liste positive
# passage 10 : socket IPv6 en IPV6_V6ONLY (comme l'écouteur de D13 plus bas). Sans lui, la 2e liaison au port 22
# (0.0.0.0 puis ::, ou l'inverse) échoue (EADDRINUSE, net.ipv6.bindv6only=0) : si c'est l'IPv6 (fil principal),
# l'écouteur meurt et TOUT est « refusé », témoins compris (passage 10) ; si c'est l'IPv4, l'essai passait (17:50).
ip netns exec pcs-box python3 -I -c "
import socket, threading
def ecoute(f, a):
    s=socket.socket(f); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if f == socket.AF_INET6: s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((a, 22)); s.listen(8)
    while True:
        c,_=s.accept(); c.sendall(b'SSH-OK'); c.close()
threading.Thread(target=ecoute, args=(socket.AF_INET, '0.0.0.0'), daemon=True).start()
ecoute(socket.AF_INET6, '::')" >/dev/null 2>&1 & ECOUTEURS="$ECOUTEURS $!"
sleep 3
IANPF_CONF="$T/precoce.conf" IANPF_RESEAU="$T/absent.json" IANPF_NETNS_ESSAI=pcs-box /opt/ianpf/bin/ianpf-pare-feu-precoce
B6=$(fe80 pcs-box br-e)
ssh_() { ip netns exec "$1" python3 -I -c "
import socket,sys
try: s=socket.create_connection((sys.argv[1], 22), 3); print(s.recv(6).decode() or 'vide')
except OSError: print('refusé')" "$2" 2>/dev/null; }
n4=$(ssh_ pcs-net 192.168.1.1); n6=$(ssh_ pcs-net "$B6%eth0"); c4=$(ssh_ pcs-cam 192.168.1.1)
p4=$(ssh_ pcs-pc 192.168.1.1); p6=$(ssh_ pcs-pc "$B6%eth0"); d4=$(ssh_ pcs-adm 172.16.9.1)
r R13 "DUR-4 ATTAQUE : SSH vers la box pendant la phase précoce depuis la zone Internet (IPv4/IPv6) et les caméras ; témoins PC (IPv4/IPv6) et interface d'administration hors zones (type eno2)" \
  "refusé/refusé, refusé ; SSH-OK/SSH-OK, SSH-OK" "$n4/$n6, $c4 ; $p4/$p6, $d4" \
  $([ "$n4" = refusé ] && [ "$n6" = refusé ] && [ "$c4" = refusé ] && [ "$p4" = SSH-OK ] && [ "$p6" = SSH-OK ] && [ "$d4" = SSH-OK ]; echo $?)

# ---------------------------------------------------------------- D13 (DUR-3, décision 09/12) : SSH raté
# Une SEULE logique SSH (regles_ssh_box) : débit par adresse, puis ssh_bloque4/6 (port 22 SEUL, 15 min) pour un poste
# INTERNE, sauf postes d'administration (POSTES_ADMIN, réseaux de ADMIN_DEPUIS) ; une adresse de la zone Internet est
# bannie en entier par CrowdSec. Le remplissage vient du script appelé par CrowdSec (D12-bis, agent du service root) :
# IANPF_SSH_BLOQUER=<chemin> s'il porte un autre nom. Script absent : (a) et (c) rejoués par ajout direct dans
# l'ensemble (règles nft prouvées), (b) noté EN ATTENTE.
SSHB=${IANPF_SSH_BLOQUER:-/opt/ianpf/bin/ianpf-ssh-bloquer}
att() { echo "| $1 | $2 | $3 | $4 | ⏳ |" >> "$OUT"; echo "⏳ $1 $2 → $4"; }
if [ "$ULA" != 1 ]; then   # adresses ULA d'essai (retirées par fin)
  ULA=1; V6PC2=$($PC2 sysctl -n net.ipv6.conf.eth0.disable_ipv6 2>/dev/null)
  [ "$V6PC2" = 1 ] && $PC2 sysctl -qw net.ipv6.conf.eth0.disable_ipv6=0
  $BOX ip -6 addr add fd99:99::1/64 dev "${PONT:-br-rp}" nodad; $PC ip -6 addr add fd99:99::10/64 dev eth0 nodad
  $PC2 ip -6 addr add fd99:99::11/64 dev eth0 nodad; sleep 2
fi
# pare-feu rechargé avec rp-pc déclaré poste d'administration (copie de la configuration ; remis par fin)
cp /etc/ianpf/ianpf.conf "$T/conf-admin"; printf '\nPOSTES_ADMIN="10.99.0.10 fd99:99::10"\n' >> "$T/conf-admin"
PF_RECHARGE=1; IANPF_CONF="$T/conf-admin" /opt/ianpf/bin/ianpf-pare-feu >/dev/null 2>"$T/pf-admin.err"
# passage 10 : nft affiche un ensemble anonyme d'UN élément sans accolades (« ip saddr != 10.99.0.10 ») : la recherche
# de « != { 10.99.0.10 } » rendait 0 alors que la règle d'exemption était posée (SSH resté ouvert pour rp-pc)
ex=$(nft_cs list chain inet ianpf box 2>/dev/null | grep -cE 'ssh_bloque4 ip saddr != (\{ )?10\.99\.0\.10( \}|,| )')
$BOX python3 -I -c "
import socket, threading
def ecoute(f, a):
    s=socket.socket(f); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if f == socket.AF_INET6: s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((a, 22)); s.listen(16)
    while True:
        c,_=s.accept(); c.close()
threading.Thread(target=ecoute, args=(socket.AF_INET, '0.0.0.0'), daemon=True).start()
ecoute(socket.AF_INET6, '::')" >/dev/null 2>&1 & ECOUTEURS="$ECOUTEURS $!"   # sshd déjà là : l'écouteur sort, sshd répond
sleep 1
tcp_() { ip netns exec "$1" python3 -I -c "
import socket,sys
try: socket.create_connection((sys.argv[1], int(sys.argv[2])), 3); print('ouvert')
except OSError: print('refusé')" "$2" "$3" 2>/dev/null; }
web_() { ip netns exec "$1" curl -s -g -m 5 -o /dev/null -w '%{http_code}' "$2" 2>/dev/null; }
bloquer_ssh() {   # bloquer_ssh <adresse> -> « script » ou « direct »
  if [ -x "$SSHB" ]; then "$SSHB" "$1" >/dev/null 2>&1; echo script
  else case $1 in *:*) nft_cs add element inet ianpf ssh_bloque6 "{ $1 timeout 15m }";; *) nft_cs add element inet ianpf ssh_bloque4 "{ $1 timeout 15m }";; esac; echo direct; fi; }
SSHB_TEST="10.99.0.11 fd99:99::11 10.99.0.10 fd99:99::10"
# (a) poste interne (rp-pc2, zone des PC, pas administrateur) qui rate SSH plusieurs fois
s0=$(tcp_ rp-pc2 10.99.0.1 22)
m4=$(bloquer_ssh 10.99.0.11); m6=$(bloquer_ssh fd99:99::11)
a4=$(tcp_ rp-pc2 10.99.0.1 22); a6=$(tcp_ rp-pc2 fd99:99::1 22)
d4=$(statut "$PC2" example.com 10.99.0.1); d6=$(statut "$PC2" example.com fd99:99::1)
w4=$(web_ rp-pc2 "http://10.99.0.30:8080/"); w6=$(web_ rp-pc2 "http://[$SRV6%25eth0]:8080/")
r R14 "D13 (a) ATTAQUE : poste interne rp-pc2 rate SSH (ajout : $m4/$m6) -> SSH vers le pare-feu IPv4/IPv6 ; garde DNS et web IPv4/IPv6" \
  "ouvert avant ; refusé/refusé ; NOERROR/NOERROR ; 200/200" "$s0 ; $a4/$a6 ; ${d4:-?}/${d6:-?} ; $w4/$w6" \
  $([ "$s0" = ouvert ] && [ "$a4" = refusé ] && [ "$a6" = refusé ] && [ "$d4" = NOERROR ] && [ "$d6" = NOERROR ] && [ "$w4" = 200 ] && [ "$w6" = 200 ]; echo $?)
# (c) poste d'administration (rp-pc, POSTES_ADMIN) : jamais bloqué. Contrôle du script (refus d'ajout) ET règle
# d'exemption : l'adresse est forcée dans l'ensemble, le SSH doit rester ouvert
# passage 10 : le script lit la MÊME configuration d'essai que le pare-feu rechargé (rp-pc déclaré POSTES_ADMIN) ;
# sans IANPF_CONF il lisait /etc/ianpf/ianpf.conf (POSTES_ADMIN="") et bloquait le poste d'administration (« 2 »)
if [ -x "$SSHB" ]; then IANPF_CONF="$T/conf-admin" "$SSHB" 10.99.0.10 >/dev/null 2>&1; IANPF_CONF="$T/conf-admin" "$SSHB" fd99:99::10 >/dev/null 2>&1
  refus=$(nft_cs list set inet ianpf ssh_bloque4 2>/dev/null | grep -c '10\.99\.0\.10[ ,}]'; nft_cs list set inet ianpf ssh_bloque6 2>/dev/null | grep -c 'fd99:99::10[ ,}]')
  refus=$(echo $refus | tr ' ' '+'); refus=$(( refus ))
else refus=0; fi
nft_cs add element inet ianpf ssh_bloque4 "{ 10.99.0.10 timeout 15m }"; nft_cs add element inet ianpf ssh_bloque6 "{ fd99:99::10 timeout 15m }"
c4=$(tcp_ rp-pc 10.99.0.1 22); c6=$(tcp_ rp-pc fd99:99::1 22)
r R15 "D13 (c) : poste d'administration rp-pc (POSTES_ADMIN) qui rate SSH, forcé dans l'ensemble -> SSH IPv4/IPv6 ; ajouts acceptés par le script ; règle d'exemption posée" \
  "ouvert/ouvert ; 0 ; 1" "$c4/$c6 ; $refus ; $ex" $([ "$c4" = ouvert ] && [ "$c6" = ouvert ] && [ "$refus" = 0 ] && [ "$ex" -ge 1 ]; echo $?)
# (b) adresse de la zone Internet simulée qui rate SSH : bannie EN ENTIER (pas seulement le port 22)
if [ -x "$SSHB" ]; then
  $NET ip addr add 198.51.100.67/24 dev net0 2>/dev/null; CS4B=198.51.100.67
  # passage 10 : le videur relève les décisions toutes les 10 s (update_frequency) : on attend que .67 soit dans sa
  # table (30 s au plus) avant de reposer le transit et de mesurer, au lieu d'un « sleep 3 » fixe
  "$SSHB" 198.51.100.67 >/dev/null 2>&1
  for _i in $(seq 1 30); do nft_cs list table ip crowdsec 2>/dev/null | grep -q '198\.51\.100\.67' && break; sleep 1; done
  /opt/ianpf/bin/ianpf-pare-feu --crowdsec >/dev/null 2>&1
  seul=$(nft_cs list set inet ianpf ssh_bloque4 2>/dev/null | grep -c '198\.51\.100\.67')
  C_DST=10.99.0.30 C_SRC=198.51.100.67; b1=$(co $NET); C_SRC=198.51.100.50; b2=$(co $NET)
  r R16 "D13 (b) ATTAQUE : adresse de la zone Internet (198.51.100.67) rate SSH -> bannie en entier : serveur interne à travers le pont ; pas dans ssh_bloque4 ; témoin .50" \
    "refusé ; 0 ; passe" "$b1 ; $seul ; $b2" $([ "$b1" = refusé ] && [ "$seul" = 0 ] && [ "$b2" = passe ]; echo $?)
else
  att R16 "D13 (b) : adresse de la zone Internet qui rate SSH -> bannie en entier" "refusé partout" "EN ATTENTE : script D12-bis ($SSHB) absent"
fi

# ---------------------------------------------------------------- D9 : ensemble bannis6 (bannir() en IPv6)
nft_cs add element inet ianpf bannis6 "{ 2001:db8:66::68 timeout 10m }" 2>/dev/null
$FAI ip -6 addr add 2001:db8:66::68/64 dev fai-in nodad 2>/dev/null; BAN6=1
H6=$(ouvrir6); C_DST=2001:db8:66::30 C_SRC=2001:db8:66::68; t1=$(co $FAI); C_SRC=2001:db8:66::50; t2=$(co $FAI); fermer6 "$H6"
nft_cs add element inet ianpf bannis6 "{ fd99:99::11 timeout 10m }"
e1=$(statut "$PC2" example.com fd99:99::1); e2=$(statut "$PC" example.com fd99:99::1)
nft_cs delete element inet ianpf bannis6 "{ fd99:99::11 }" 2>/dev/null
pb=$(python3 -I -c 'import sys; sys.path.insert(0, "/opt/ianpf/agent"); import ianpf_commun as C
print(C.bannir("2001:db8:66::69", "msg.alerte", auteur="administrateur", duree=120))' 2>&1 | tail -1)
pn=$(nft_cs list set inet ianpf bannis6 2>/dev/null | grep -c '2001:db8:66::69')
r R17 "D9 bannis6 : adresse IPv6 bannie -> serveur interne à travers le pont / témoin ; bannie -> DNS du pare-feu (entrée) / témoin rp-pc ; bannir() IPv6 (2 min, expire seul)" \
  "refusé/passe ; sans réponse/NOERROR ; info" "$t1/$t2 ; ${e1:-sans réponse}/${e2:-?} ; bannir()=$pb, dans l'ensemble : $pn" \
  $([ "$t1" = refusé ] && [ "$t2" = passe ] && [ -z "$e1" ] && [ "$e2" = NOERROR ]; echo $?)

# ---------------------------------------------------------------- D9 / RES-13 : débit DNS par adresse (Unbound)
rl=$(grep -c '^[[:space:]]*ip-ratelimit:' /etc/ianpf/unbound.conf 2>/dev/null)
rafale() {   # rafale <ns> <serveur> <nombre> -> réponses reçues
  ip netns exec "$1" python3 -I -c "
import os, socket, struct, sys, time
srv, n = sys.argv[1], int(sys.argv[2])
s = socket.socket(socket.AF_INET6 if ':' in srv else socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(0.2)
q = lambda i: struct.pack('>HHHHHH', i, 0x0100, 1, 0, 0, 0) + b''.join(bytes([len(p)]) + p.encode() for p in ('example', 'com')) + b'\0' + struct.pack('>HH', 1, 1)
for i in range(n): s.sendto(q(i), (srv, 53))
vus, fin = set(), time.time() + 3
while time.time() < fin:
    try: vus.add(struct.unpack('>H', s.recv(512)[:2])[0])
    except OSError: pass
print(len(vus))" "$2" "$3" 2>/dev/null; }
n1=$(rafale rp-pc 10.99.0.1 20); sleep 2; n2=$(rafale rp-pc2 10.99.0.1 1500); sleep 2; n3=$(rafale rp-pc 10.99.0.1 20)
r R18 "RES-13 ATTAQUE : poste qui inonde le DNS (1500 requêtes d'un coup, rp-pc2) ; témoins : poste normal 20 requêtes avant/après" \
  "ip-ratelimit posé ; 20 ; < 1200 ; 20" "$rl ; ${n1:-?} ; ${n2:-?} ; ${n3:-?}" \
  $([ "${rl:-0}" -ge 1 ] && [ "${n1:-0}" = 20 ] && [ "${n2:-9999}" -lt 1200 ] && [ "${n3:-0}" = 20 ]; echo $?)

# ---------------------------------------------------------------- versions du dégel : Suricata 8.0.8, CrowdSec 1.8.3
# configuration RÉGÉNÉRÉE par ianpf-suricata-conf (D7 : plafonds, stats.json) puis contrôlée par Suricata lui-même ;
# tables du videur dans les deux familles, chaîne de transit FIL-4 dans chacune
/opt/ianpf/bin/ianpf-suricata-conf > "$T/sconf.log" 2>&1; g=$?
sv=$(suricata -V 2>/dev/null | grep -o '[0-9][0-9.]*' | head -1)
timeout 300 suricata -T -c /etc/ianpf/suricata.yaml > "$T/suricata-T.log" 2>&1; st=$?
sj=$(python3 -I -c 'import sys, yaml; c = yaml.safe_load(open("/etc/ianpf/suricata.yaml"))
print("stats.json" if any(isinstance(o, dict) and (o.get("eve-log") or {}).get("filename") == "stats.json" for o in c.get("outputs", [])) else "absent")' 2>/dev/null)
r R19 "Suricata ${sv:-?} : configuration régénérée (ianpf-suricata-conf) validée par « suricata -T » ; sortie stats.json (D7)" \
  "0 ; 0 ; stats.json" "$g ; $st ($(grep -iE 'error|erreur' "$T/suricata-T.log" | head -1 | cut -c1-120)) ; ${sj:-?}" \
  $([ "$g" = 0 ] && [ "$st" = 0 ] && [ "$sj" = stats.json ]; echo $?)
t4=$(nft_cs list tables 2>/dev/null | grep -c '^table ip crowdsec$'); t6=$(nft_cs list tables 2>/dev/null | grep -c '^table ip6 crowdsec6$')
/opt/ianpf/bin/ianpf-pare-feu --crowdsec > "$T/cs.log" 2>&1; ct=$?
c4=$(nft_cs list chain ip crowdsec ianpf_transit 2>/dev/null | grep -c 'saddr @'); c6=$(nft_cs list chain ip6 crowdsec6 ianpf_transit 2>/dev/null | grep -c 'saddr @')
r R20 "CrowdSec $(cscli_ version 2>/dev/null | grep -io 'version: *v[0-9.]*' | head -1) : tables crowdsec (IPv4) et crowdsec6 (IPv6) ; transit FIL-4 posé dans les deux" \
  "1/1 ; 0 ; ≥1/≥1" "$t4/$t6 ; $ct $(head -1 "$T/cs.log" | cut -c1-100) ; $c4/$c6" \
  $([ "$t4" = 1 ] && [ "$t6" = 1 ] && [ "$ct" = 0 ] && [ "$c4" -ge 1 ] && [ "$c6" -ge 1 ]; echo $?)

# ---------------------------------------------------------------- D15-ter : services en ligne de Rspamd coupés (box seule)
systemctl restart ianpf-unbound; attendre_dns   # ianpf-unbound-conf régénère la configuration au démarrage
vu=$(grep -c 'name: "ianpf_box"' /etc/ianpf/unbound.conf 2>/dev/null); tout=$(grep -cE 'local-zone: "rspamd\.com\.?"' /etc/ianpf/unbound.conf 2>/dev/null)
q1=$(statut "$BOX" maps.rspamd.com 127.0.0.1); q2=$(statut "$BOX" _fuzzy._tcp.rspamd.com 127.0.0.1); q3=$(statut "$BOX" asn.rspamd.com ::1)
q4=$(statut "$BOX" rspamd.com 127.0.0.1); q5=$(statut "$PC" maps.rspamd.com 10.99.0.1)
r R21 "D15-ter ATTAQUE : la box (Rspamd, boucle locale) joint maps / _fuzzy._tcp / asn.rspamd.com ; témoins : dépôt rspamd.com depuis la box, maps.rspamd.com depuis un PC (non concerné)" \
  "vue posée, rspamd.com jamais bloqué en entier ; NXDOMAIN ×3 ; dépôt et PC : pas NXDOMAIN" "vue $vu, zone entière $tout ; ${q1:-?}/${q2:-?}/${q3:-?} ; ${q4:-?} / ${q5:-?}" \
  $([ "$vu" = 1 ] && [ "$tout" = 0 ] && [ "$q1" = NXDOMAIN ] && [ "$q2" = NXDOMAIN ] && [ "$q3" = NXDOMAIN ] \
    && [ -n "$q4" ] && [ "$q4" != NXDOMAIN ] && [ -n "$q5" ] && [ "$q5" != NXDOMAIN ]; echo $?)

# ---------------------------------------------------------------- D-VPN-1b : quarantaine6, VPN-13, VPN-21
# (l'isolement complet d'une machine à plusieurs adresses est rejoué par banc/preuve-isolement-multi-ip.sh)
w0=$(web_ rp-pc2 "http://[$SRV6%25eth0]:8080/")
nft_cs add element bridge ianpf quarantaine6 "{ fd99:99::11 timeout 10m }"; Q6=1
a6=$(statut "$PC2" example.com fd99:99::1); a4=$(web_ rp-pc2 "http://10.99.0.30:8080/"); l6=$(web_ rp-pc2 "http://[$SRV6%25eth0]:8080/")
nft_cs delete element bridge ianpf quarantaine6 "{ fd99:99::11 }"; Q6=""
r R22 "D-VPN-1b ATTAQUE : machine isolée par son IPv6 ULA seule (quarantaine6) -> DNS de la box par ULA ; témoins : la même en IPv4, et en lien local (voisinage gardé)" \
  "sans réponse ; 200 ; 200 (avant : 200)" "${a6:-sans réponse} ; $a4 ; $l6 (avant : $w0)" \
  $([ -z "$a6" ] && [ "$a4" = 200 ]; echo $?)
joint_() {   # joint_ <ns> <adresse> <port> -> ouvert / rst (la box répond : rien n'écoute) / filtré (jeté)
  ip netns exec "$1" python3 -I -c "
import socket,sys
try: socket.create_connection((sys.argv[1], int(sys.argv[2])), 3); print('ouvert')
except ConnectionRefusedError: print('rst')
except OSError: print('filtré')" "$2" "$3" 2>/dev/null; }
k1=$(joint_ rp-cam 10.99.0.1 "${POSTES_PORT:-8444}"); k2=$(joint_ rp-pc 10.99.0.1 "${POSTES_PORT:-8444}")
vp=$(nft_cs list chain inet ianpf box_vpn_ports 2>/dev/null | grep -c accept); vj=$(/opt/ianpf/bin/ianpf-pare-feu --vpn-ports >/dev/null 2>&1; echo $?)
r R23 "VPN-13 ATTAQUE : une caméra joint le port des battements des postes (${POSTES_PORT:-8444}) ; témoin PC ; VPN-21 : chaîne box_vpn_ports rechargeable seule" \
  "filtré ; ouvert ou rst (la box répond) ; --vpn-ports = 0" "$k1 ; $k2 ; --vpn-ports = $vj (règles : $vp)" \
  $([ "$k1" = filtré ] && [ -n "$k2" ] && [ "$k2" != filtré ] && [ "$vj" = 0 ]; echo $?)

# ---------------------------------------------------------------- SYS-1 : port 80 (ACME HTTP-01) depuis Internet
joint_src() {   # joint_src <ns> <source> <adresse> <port> -> ouvert / rst / filtré
  ip netns exec "$1" python3 -I -c "
import socket,sys
try: socket.create_connection((sys.argv[2], int(sys.argv[3])), 3, source_address=(sys.argv[1], 0)); print('ouvert')
except ConnectionRefusedError: print('rst')
except OSError: print('filtré')" "$2" "$3" "$4" 2>/dev/null; }
PFB=/opt/ianpf/bin/ianpf-pare-feu
$NET ip addr add 198.51.100.68/24 dev net0 2>/dev/null; ACME_TEST=1
nft_cs add element inet ianpf bannis "{ 198.51.100.68 timeout 10m }" 2>/dev/null
$PFB --acme off >/dev/null 2>&1
h0=$(joint_src rp-net 198.51.100.50 10.99.0.1 80); hi=$(joint_src rp-pc 10.99.0.10 10.99.0.1 80); e0=$($PFB --acme etat 2>/dev/null)
$PFB --acme on 3 >/dev/null 2>&1; o1=$?; e1=$($PFB --acme etat 2>/dev/null)
ex=$(nft_cs list set inet ianpf acme_ouvert 2>/dev/null | grep -c 'expires')
h1=$(joint_src rp-net 198.51.100.50 10.99.0.1 80); hb=$(joint_src rp-net 198.51.100.68 10.99.0.1 80)
$PFB --acme off >/dev/null 2>&1; o2=$?; e2=$($PFB --acme etat 2>/dev/null)
h2=$(joint_src rp-net 198.51.100.50 10.99.0.1 80)
r R24 "SYS-1 ATTAQUE : port 80 de la box depuis Internet hors renouvellement ; pendant (--acme on 3) depuis Internet, depuis une adresse BANNIE ; après --acme off ; témoin intérieur" \
  "filtré ($e0) ; ouvert ou rst + expiration posée ; bannie filtré ; filtré ($e2) ; intérieur joint" \
  "$h0 ($e0) ; $h1 [on=$o1 $e1, expire=$ex] ; bannie $hb ; $h2 [off=$o2 $e2] ; intérieur $hi" \
  $([ "$h0" = filtré ] && [ "$e0" = ferme ] && [ "$o1" = 0 ] && [ "$e1" = ouvert ] && [ "$ex" -ge 1 ] && [ "$h1" != filtré ] && [ -n "$h1" ] \
    && [ "$hb" = filtré ] && [ "$o2" = 0 ] && [ "$e2" = ferme ] && [ "$h2" = filtré ] && [ -n "$hi" ] && [ "$hi" != filtré ]; echo $?)

# ---------------------------------------------------------------- D-SYS-SW-3 : garde ARP des switchs
arp_faux() {   # arp_faux <ns> <iface> <IP usurpée> <IP visée> : 3 réponses ARP forgées avec l'adresse matérielle du poste
  ip netns exec "$1" python3 -I -c "
import socket, sys, time
i, usurpee, visee = sys.argv[1:4]
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind((i, 0))
mac = s.getsockname()[4]
a = lambda x: socket.inet_aton(x)
arp = bytes.fromhex('0001080006040002') + mac + a(usurpee) + b'\xff' * 6 + a(visee)
for _ in range(3):
    s.send(b'\xff' * 6 + mac + b'\x08\x06' + arp); time.sleep(0.2)" "$2" "$3" "$4" 2>/dev/null; }
# passage 10 : la garde est faite de DEUX règles (journal limité à 5/s qui jette, puis le reste qui jette, commentée) ;
# 3 ARP forgés restent sous la rafale et sont jetés par la 1re : compter les deux (même motif que les autres gardes)
cpt_sw() { nft_cs list chain bridge ianpf entree 2>/dev/null | grep 'arp saddr ip . arp saddr ether != @switchs_arp counter' | grep -o 'packets [0-9]*' | awk '{s+=$2} END{print s+0}'; }
MSW=$($SRV cat /sys/class/net/eth0/address 2>/dev/null)
nft_cs flush set bridge ianpf switchs_arp; nft_cs flush set bridge ianpf switchs_ip; SWARP=1
nft_cs add element bridge ianpf switchs_ip "{ 10.99.0.30 }"; nft_cs add element bridge ianpf switchs_arp "{ 10.99.0.30 . $MSW }"
$PC ip neigh flush dev eth0 2>/dev/null; $PC ping -c1 -W2 10.99.0.30 >/dev/null 2>&1
n0=$(cpt_sw); arp_faux rp-pc2 eth0 10.99.0.30 10.99.0.10; sleep 1; n1=$(cpt_sw)
vu=$($PC ip neigh show 10.99.0.30 dev eth0 2>/dev/null | grep -o 'lladdr [0-9a-f:]*' | cut -d' ' -f2)
p1=$($PC ping -c1 -W2 10.99.0.30 >/dev/null 2>&1 && echo joint || echo perdu)
sj=$(/opt/ianpf/bin/ianpf-pare-feu --switchs-arp >/dev/null 2>&1; echo $?)
r R25 "D-SYS-SW-3 ATTAQUE : rp-pc2 annonce l'adresse du « switch » 10.99.0.30 avec sa propre adresse matérielle (3 ARP forgés) -> compteur de la garde ; adresse vue par rp-pc ; « switch » joint ; --switchs-arp seul" \
  "+3 ; $MSW ; joint ; 0 ou 3" "+$(( ${n1:-0} - ${n0:-0} )) ; ${vu:-aucune} ; $p1 ; $sj" \
  $([ $(( ${n1:-0} - ${n0:-0} )) -ge 3 ] && [ "$vu" = "$MSW" ] && [ "$p1" = joint ] && { [ "$sj" = 0 ] || [ "$sj" = 3 ]; }; echo $?)
# ISOLEMENT (passage 12, 10/12/2026) : rp-pc2 et rp-pc3 partagent le commutateur rp-sw1 ; ces 3 ARP forgés passent de
# l'un à l'autre SANS traverser la box (aucun pont ne voit le trafic interne d'un commutateur) et empoisonnent l'entrée
# 10.99.0.30 de rp-pc3 (MAC de rp-pc2) : preuve-isolement-multi-ip n°1 à « 001 » 40 min plus tard. L'attaque est finie :
# l'entrée empoisonnée est retirée sur tous les postes du banc (rien d'autre ne change).
for ns in rp-pc rp-pc2 rp-pc3; do ip -n $ns neigh flush to 10.99.0.30 2>/dev/null; done

# ---------------------------------------------------------------- D-INSTALL-3 : listes sans réseau
VL=/var/lib/ianpf; ETATS=$VL/signatures-etat.json
empreintes() { sha256sum $VL/rpz-menaces.zone $VL/menaces-publiques.txt $VL/menaces-feodo.txt $VL/doh-ip-publiques.txt 2>/dev/null | cut -c1-16 | tr '\n' ' '; }
demarre() { systemctl show -p ActiveEnterTimestampMonotonic --value "$1" 2>/dev/null; }
e0=$(empreintes); u0=$(demarre ianpf-unbound); f0=$(demarre ianpf-pare-feu); t0=$(date +%Y-%m-%dT%H:%M:%S)
ip netns add pcs-listes 2>/dev/null
timeout 900 ip netns exec pcs-listes /opt/ianpf/bin/ianpf-listes > "$T/listes.log" 2>&1; lrc=$?
ip netns del pcs-listes 2>/dev/null
e1=$(empreintes); u1=$(demarre ianpf-unbound); f1=$(demarre ianpf-pare-feu)
ne=$(python3 -I - "$ETATS" "$t0" <<'PY'
import json, sys
try:
    e = json.load(open(sys.argv[1], encoding="utf-8"))
except (OSError, ValueError):
    e = {}
print(sum(1 for s in ("listes_domaines", "listes_feodo", "listes_drop") if (e.get(s) or {}).get("dernier_echec") and e[s]["dernier_echec"] >= sys.argv[2]))
PY
)
r R26 "D-INSTALL-3 : ianpf-listes installé, réseau ABSENT (espace sans interface) -> code ; listes à l'octet ; Unbound / pare-feu redémarrés ? ; sources notées en échec (domaines, Feodo, DROP)" \
  "0 ; identiques ; non / non ; 3" "$lrc ; $([ "$e0" = "$e1" ] && echo identiques || echo CHANGÉES) ; $([ "$u0" = "$u1" ] && echo non || echo OUI) / $([ "$f0" = "$f1" ] && echo non || echo OUI) ; ${ne:-?}" \
  $([ "$lrc" = 0 ] && [ "$e0" = "$e1" ] && [ "$u0" = "$u1" ] && [ "$f0" = "$f1" ] && [ "${ne:-0}" -ge 3 ]; echo $?)

echo; echo "Bilan : $OK réussis, $KO en échec — $OUT"
echo "" >> "$OUT"; echo "**Bilan : $OK réussis, $KO en échec** ($(date '+%d/%m/%Y %H:%M'))" >> "$OUT"
[ "$KO" = 0 ]
