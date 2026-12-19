#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — preuves du CONTOURNEMENT de l'inspection (banc pont, MODE=banc) : il ne doit jamais devenir une faille.
#   sudo banc/preuve-contournement.sh [fichier.md]
# Ce qui est prouvé (docs/MATERIEL.md § 4.3) :
#   - seuls les flux de la liste blanche sont contournés (TLS et SSH chiffrés, APRÈS la poignée de main inspectée) ;
#     HTTP en clair et TCP inconnu restent inspectés de bout en bout ;
#   - une attaque au DÉBUT d'un flux est toujours vue (HTTP, et TLS : nom de serveur malveillant dans la poignée de main) ;
#   - le blocage par réputation (ensemble « menaces »), par pays (table ianpf_pays) et par DNS (RPZ) reste appliqué
#     par nftables / Unbound AVANT toute inspection, y compris à un flux déjà contourné ;
#   - « fail-open » actif par défaut (coupé en inspection stricte, GEL-SURICATA), autant de files lues que de files visées, et la garde alerte si une file n'a pas de lecteur.
# Serveurs d'essai TEMPORAIRES sur rp-net (198.51.100.101-104 ajoutées puis retirées), réglages remis à la fin.
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : ces essais ne tournent que sur le banc (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
OUT=${1:-/var/lib/ianpf/preuves-contournement.md}
T=$(mktemp -d /run/ianpf-preuve-contournement.XXXXXX); chmod 755 "$T"
PC2="ip netns exec rp-pc2"; PC3="ip netns exec rp-pc3"; NET="ip netns exec rp-net"; BOX="ip netns exec rp-box"
EVE=/var/log/ianpf/suricata/eve.json; EVTS=/var/lib/ianpf/evenements.jsonl; GARDE=/run/ianpf/inspection-garde
AGENT_PAYS="python3 -I /opt/ianpf/agent/ianpf_pays.py"
IPS="198.51.100.101 198.51.100.102 198.51.100.103 198.51.100.104"
PAYS_REEL=non; $BOX nft list table inet ianpf_pays >/dev/null 2>&1 && PAYS_REEL=oui
SERV=""
fin() {
  local p
  for p in $SERV $(pgrep -f "^python3 -I $T/"); do kill "$p" 2>/dev/null; done
  $BOX nft delete element inet ianpf menaces '{ 198.51.100.103 }' 2>/dev/null
  IANPF_PAYS_CONF=$T/pays.json IANPF_PAYS_DIR=$T/base $AGENT_PAYS retirer >/dev/null 2>&1
  [ $PAYS_REEL = oui ] && /opt/ianpf/bin/ianpf-pays appliquer >/dev/null 2>&1
  for a in $IPS; do $NET ip addr del "$a/24" dev net0 2>/dev/null; done
  systemctl is-active -q ianpf-suricata || systemctl start ianpf-suricata
  /opt/ianpf/bin/ianpf-liberer --toutes >/dev/null 2>&1
  declare -F jetable_libre >/dev/null && jetable_libre 198.51.100.120
  garder_journaux "$T"; rm -rf "$T"
}
. "$(dirname "$0")/nettoyage-essai.sh"; essai_pieger fin   # P19 : EXIT, INT, TERM ; descendants tués
OK=0; KO=0
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"
echo "|---|---|---|---|---|" >> "$OUT"
r() { if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $4 | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }

cat > "$T/serveur.py" <<'PY'
# HTTP 8080 et HTTPS 8443 : envoient des données aléatoires sans fin ; chemin /attaque : signature connue au DÉBUT ;
# /tardive : la même signature APRÈS 2 Mio. TCP 5202 : reçoit et compte (protocole inconnu).
import os, socket, ssl, sys, signal
signal.signal(signal.SIGCHLD, signal.SIG_IGN)
BLOC = os.urandom(1 << 20); SIG = b"uid=0(root) gid=0(root) groups=0(root)\n"
def http(c):
    req = b""
    while b"\r\n\r\n" not in req:
        k = c.recv(4096)
        if not k: return
        req += k
    chemin = req.split(b" ")[1]
    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 100000000000\r\n\r\n")
    if b"tardive" in chemin: c.sendall(BLOC); c.sendall(BLOC); c.sendall(SIG)
    elif b"attaque" in chemin: c.sendall(SIG)
    while True: c.sendall(BLOC)
def tcp(c):
    while c.recv(1 << 20): pass
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(sys.argv[1], sys.argv[2])
for port in (8080, 8443, 5202):
    if os.fork() == 0:
        s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", port)); s.listen(64)
        while True:
            c, _ = s.accept()
            if os.fork() == 0:
                try:
                    if port == 8443: c = ctx.wrap_socket(c, server_side=True)
                    (tcp if port == 5202 else http)(c)
                except OSError: pass
                os._exit(0)
            c.close()
signal.pause()
PY
cat > "$T/client.py" <<'PY'
# client.py http|https|tcp IP DUREE [chemin] [nom_tls] -> octets reçus (http/https) ou envoyés (tcp) ; écrit la
# progression dans le fichier $PROGRES (si donné) pour suivre un flux en cours
import os, socket, ssl, sys, time
mode, ip, duree = sys.argv[1], sys.argv[2], float(sys.argv[3])
chemin = sys.argv[4] if len(sys.argv) > 4 else "/gros"; nom = sys.argv[5] if len(sys.argv) > 5 else "banc-preuve.example"
prog = os.environ.get("PROGRES"); n = 0; fin = time.monotonic() + duree; t = 0
try:
    c = socket.create_connection((ip, {"tcp": 5202, "http": 8080, "https": 8443}[mode]), 5)
    if mode == "tcp":
        b = os.urandom(1 << 20)
        while time.monotonic() < fin: c.sendall(b); n += len(b)
    else:
        if mode == "https":
            k = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); k.check_hostname = False; k.verify_mode = ssl.CERT_NONE
            c = k.wrap_socket(c, server_hostname=nom)
        c.sendall(f"GET {chemin} HTTP/1.1\r\nHost: {nom}\r\n\r\n".encode()); c.settimeout(2)
        v = memoryview(bytearray(1 << 20))
        while time.monotonic() < fin:
            k = c.recv_into(v)
            if not k: break
            n += k
            if prog: open(prog, "w").write(str(n))   # à chaque réception : un arrêt du flux se lit à l octet près
except OSError: pass
if prog: open(prog, "w").write(str(n))
print(n)
PY
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$T/cle.pem" -out "$T/cert.pem" -days 2 -subj "/CN=banc-preuve.example" 2>/dev/null
for a in $IPS; do $NET ip addr add "$a/24" dev net0 2>/dev/null; done
# la « box opérateur » simulée (rp-fai) garde parfois une entrée ARP « FAILED » d une adresse d essai retirée au passage
# précédent : sans cet oubli, les premières réponses vers cette adresse se perdent plusieurs secondes (artefact du banc)
for a in $IPS 198.51.100.120; do ip -n rp-fai neigh del "$a" dev fai-out 2>/dev/null; done
$NET python3 -I "$T/serveur.py" "$T/cert.pem" "$T/cle.pem" </dev/null >/dev/null 2>&1 & SERV=$!
for _ in $(seq 50); do $NET ss -ltn | grep -q ":8443 " && break; sleep 0.1; done
/opt/ianpf/bin/ianpf-liberer --toutes >/dev/null 2>&1
# Suricata doit écouter toutes ses files avant de commencer (il peut sortir d un redémarrage : ≈ 25 s)
NF=$(/opt/ianpf/bin/ianpf-suricata-files)
for _ in $(seq 1 480); do [ "$($BOX awk '$2!=0{n++} END{print n+0}' /proc/net/netfilter/nfnetlink_queue)" -ge "$NF" ] && break; sleep 0.25; done; sleep 2
# chauffe : une petite page HTTP et HTTPS depuis chaque PC d'essai, recommencée au besoin (30 s au plus) ; le délai
# est ÉCRIT dans le rapport (essai K3) : une inspection qui bloquerait les premières connexions se verrait ici
chauffe() {
  local t0 i ok; t0=$(date +%s)
  for i in $(seq 1 30); do
    ok=0
    for pc in rp-pc2 rp-pc3; do for m in http https; do
      v=$(ip netns exec $pc python3 -I "$T/client.py" $m 198.51.100.104 0.3); [ "${v:-0}" -gt 0 ] && ok=$((ok+1))
    done; done
    [ $ok = 4 ] && break; sleep 1
  done
  echo "$ok $(( $(date +%s) - t0 ))"
}

octets() { $BOX nft list chain inet ianpf inspection | awk -v m="$1" '$0 ~ m {for(i=1;i<=NF;i++) if($i=="bytes"){print $(i+1); exit}}'; }
marque() { $BOX conntrack -L -d "$1" -p tcp --dport "$2" 2>/dev/null | grep -o 'mark=[0-9]*' | tail -1 | cut -d= -f2; }
compte() { local n; n=$(grep -c -- "$1" "$2" 2>/dev/null); echo "${n:-0}"; }
alertes() { compte "\"signature_id\":$1," "$EVE"; }
# un flux de DUREE s : renvoie « reçus_Mio vus_par_suricata_Kio marque_de_connexion »
flux() {
  local q0 b0 o m; q0=$(octets " queue "); b0=$(octets "ct mark")
  PROGRES=$T/progres $PC2 python3 -I "$T/client.py" "$1" "$2" "$3" "${4:-/gros}" > "$T/o" 2>/dev/null & local p=$!
  sleep "$(awk "BEGIN{print $3 - 0.6}")"; m=$(marque "$2" "$5"); wait $p; o=$(cat "$T/o")
  echo "$(( ${o:-0} / 1048576 )) $(( ($(octets " queue ") - q0) / 1024 )) ${m:-0}"
}

# --- 0. réglages livrés
# K0 (passage 10, 09/12) : Suricata tournait avec 5 règles (règles ET illisibles, « No rule files match » en simple
# avertissement) et D1-D4 étaient à 0 alerte sans qu'aucune erreur ne le dise. On exige maintenant, AVANT les attaques :
# plus de 1000 règles chargées au dernier chargement (règles en échec notées ; D1, D3, D4 prouvent les sids utiles) (jeu ET Open ou jeu de RÉFÉRENCE embarqué,
# regles/reference-et-open.rules, licence BSD d'ET), et les sids attendus par D1/D3 et D4 présents dans les fichiers lus.
SLOG=/var/log/ianpf/suricata/suricata.log
# passage 30 (16/12) : logrotate tourne vraiment depuis P29-LOGROTATE ; le dernier chargement peut être dans
# suricata.log.N.gz (K0 lisait « ? règles » à 08:xx). Lus du plus ancien au plus récent, comme batterie-fonctions.sh.
chg=$( { for f in $(ls -1 "$SLOG".*.gz 2>/dev/null | sort -t. -k3,3nr); do zcat -f "$f"; done; cat "$SLOG"; } 2>/dev/null \
  | grep "rules successfully loaded" | tail -1)
nreg=$(sed -n 's/.* \([0-9]*\) rules successfully loaded.*/\1/p' <<<"$chg"); nko=$(sed -n 's/.* \([0-9]*\) rules failed.*/\1/p' <<<"$chg")
fichiers=$(python3 -I -c 'import sys,yaml; print(" ".join(yaml.safe_load(open("/etc/ianpf/suricata.yaml")).get("rule-files") or []))' 2>/dev/null)
sids=""; for sid in 2100498 2060842 9900030; do cat $fichiers 2>/dev/null | grep -v '^[[:space:]]*#' | grep -q "sid:$sid;" && sids="$sids $sid"; done
r K0 "Règles réellement chargées par Suricata (sans réseau : jeu ET Open ou jeu de référence embarqué)" \
  "> 1000 règles chargées (échecs notés), sids 2100498 2060842 9900030 lus" "${nreg:-?} règles, ${nko:-?} en échec ; sids lus :${sids:- aucun}" \
  $([ "${nreg:-0}" -gt 1000 ] && [ "$sids" = " 2100498 2060842 9900030" ]; echo $?)
d=$(suricata -c /etc/ianpf/suricata.yaml --dump-config 2>/dev/null)
fo=$(sed -n 's/^nfq.fail-open = //p' <<<"$d"); bm=$(sed -n 's/^nfq.bypass-mark = //p' <<<"$d")
th=$(sed -n 's/^app-layer.protocols.tls.encryption-handling = //p' <<<"$d"); rm_=$(sed -n 's/^runmode = //p' <<<"$d")
# GEL-SURICATA (10/12/2026, décision de l'éditeur) : fail-open ACTIF par défaut (Internet jamais coupé par
# une panne de l'inspection), COUPÉ seulement en inspection stricte (/etc/ianpf/inspection-strict = oui)
fo_att=true; [ "$(head -c 8 /etc/ianpf/inspection-strict 2>/dev/null | tr -cd a-z)" = oui ] && fo_att=false
r K1 "Réglages Suricata livrés" "workers, fail-open $fo_att (défaut true, false en inspection stricte), repère 32768, TLS chiffré contourné" "runmode=$rm_ fail-open=$fo repère=$bm tls=$th" \
  $([ "$rm_" = workers ] && [ "$fo" = "$fo_att" ] && [ "$bm" = 32768 ] && [ "$th" = bypass ]; echo $?)
n=$(/opt/ianpf/bin/ianpf-suricata-files); pl=$(/opt/ianpf/bin/ianpf-suricata-files --plage)
lues=$($BOX awk '$2!=0{n++} END{print n+0}' /proc/net/netfilter/nfnetlink_queue)
$BOX nft list chain inet ianpf inspection | grep -q "queue flags bypass to $pl\$"; q=$?
r K2 "Files visées par nft = files lues par Suricata" "$n et $n" "règle 0-… : $pl ; lues : $lues" $([ $q = 0 ] && [ "$lues" = "$n" ]; echo $?)
read -r ok s < <(chauffe)
r K3 "Premières connexions HTTP et HTTPS à travers l'inspection (2 PC)" "4 sur 4 (délai noté)" "$ok sur 4, en $s s" $([ "$ok" = 4 ]; echo $?)

# --- 1. liste blanche : TLS contourné après la poignée de main ; HTTP et TCP inconnu inspectés de bout en bout
read -r mo ko m < <(flux https 198.51.100.101 4 /gros 8443)
r W1 "HTTPS (TLS) 4 s" "contourné après la poignée de main (< 64 Kio vus)" "$mo Mio reçus, $ko Kio vus par Suricata, marque $m" \
  $([ "$m" = 32768 ] && [ "$ko" -lt 64 ] && [ "$mo" -gt 20 ]; echo $?)
read -r mo ko m < <(flux http 198.51.100.102 3 /gros 8080)
r W2 "HTTP en clair 3 s" "inspecté en entier (pas de repère)" "$mo Mio reçus, $ko Kio vus par Suricata, marque ${m}" \
  $([ "$m" = 0 ] && [ "$mo" -ge 5 ] && [ "$ko" -ge $(( mo * 1024 * 9 / 10 )) ]; echo $?)
read -r mo ko m < <(flux tcp 198.51.100.102 3 - 5202)
r W3 "TCP de protocole inconnu 3 s" "inspecté en entier (pas de repère)" "$mo Mio envoyés, $ko Kio vus par Suricata, marque ${m}" \
  $([ "$m" = 0 ] && [ "$mo" -ge 5 ] && [ "$ko" -ge $(( mo * 1024 * 9 / 10 )) ]; echo $?)

# Adresse jetable 198.51.100.120 (D4, R1) : passage 10, elle était encore dans l'ensemble « crowdsec-blacklists-crowdsec »
# du videur (bannissement de 4 h posé à 19:09 par la série PRÉCÉDENTE, « cscli decisions delete » ne l'avait pas retirée de
# l'ensemble) : D4 et R1 n'atteignaient jamais le serveur (« HTTP 000 », 0 alerte). Avant chaque usage : décision
# CrowdSec supprimée, élément retiré de TOUS les ensembles des tables crowdsec et de « bannis », puis TÉMOIN : l'adresse
# ne doit plus figurer nulle part dans les règles de la box. Même attaque, même attente ; seul l'état laissé est remis.
jetable_libre() {   # jetable_libre <ip> : 0 = absente de toutes les règles de la box
  local t s
  # passage 10 : « cscli » lancé dans l'espace de l'HÔTE ne joint pas l'API locale de CrowdSec (127.0.0.1:8080 dans
  # rp-box) : la décision n'était pas supprimée ; lancé dans rp-box, comme le fait le produit (ianpf_commun.debannir)
  $BOX cscli decisions delete --ip "$1" >/dev/null 2>&1
  $BOX nft delete element inet ianpf bannis "{ $1 }" 2>/dev/null
  for t in $($BOX nft list tables 2>/dev/null | awk '$2 == "ip" && $3 ~ /^crowdsec/ {print $3}'); do
    for s in $($BOX nft list table ip "$t" 2>/dev/null | awk '$1 == "set" {print $2}'); do
      $BOX nft delete element ip "$t" "$s" "{ $1 }" 2>/dev/null
    done
  done
  ! $BOX nft list ruleset 2>/dev/null | grep -qw -- "${1//./\\.}"
}
# --- 2. une attaque au début d'un flux est toujours vue
a0=$(alertes 2100498); $PC3 python3 -I "$T/client.py" http 198.51.100.104 2 /attaque >/dev/null 2>&1; sleep 2; a1=$(alertes 2100498)
r D1 "HTTP : signature connue au début de la réponse" "alerte 2100498" "+$((a1 - a0)) alerte(s)" $([ $((a1 - a0)) -ge 1 ]; echo $?)
a0=$(alertes 2100498); $PC3 python3 -I "$T/client.py" http 198.51.100.104 3 /tardive >/dev/null 2>&1; sleep 2; a1=$(alertes 2100498)
r D2 "HTTP : même signature après 2 Mio (HTTP n'est pas contourné)" "alerte 2100498" "+$((a1 - a0)) alerte(s)" $([ $((a1 - a0)) -ge 1 ]; echo $?)
# audit filtrage M5 : règle APPLICATIVE (http.uri, 9900030) au-delà de 1 Mio dans la même connexion HTTP persistante
jetable_libre 198.51.100.120; J4=$?
r D4t "Témoin : adresse jetable 198.51.100.120 absente de tout bannissement avant D4" "absente" "$([ $J4 = 0 ] && echo absente || echo "ENCORE BANNIE")" $J4
a0=$(alertes 9900030)
# adresse jetable (bannie après l'alerte, comme en R1) : posée ici, retirée juste après l'essai
$NET ip addr add 198.51.100.120/24 dev net0 2>/dev/null; ip -n rp-fai neigh del 198.51.100.120 dev fai-out 2>/dev/null
ip netns exec rp-srv python3 -I -c "
import socket
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('10.99.0.30', 8099)); s.listen(2); s.settimeout(40)
c,_=s.accept(); c.settimeout(20)
try:
    while c.recv(65536): pass
except OSError: pass
c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n' * 2); c.close()" >/dev/null 2>&1 & SRV_D4=$!
sleep 1
$NET python3 -I - <<'PY' >/dev/null 2>&1
import socket
s = socket.socket(); s.settimeout(20); s.bind(("198.51.100.120", 0)); s.connect(("10.99.0.30", 8099))
corps = b"x" * (3 * 1024 * 1024)
s.sendall(b"POST /depot HTTP/1.1\r\nHost: 10.99.0.30\r\nContent-Length: %d\r\n\r\n" % len(corps) + corps
          + b"GET /ianpf-test-attaque HTTP/1.1\r\nHost: 10.99.0.30\r\nConnection: close\r\n\r\n")
s.shutdown(socket.SHUT_WR)
try:
    while s.recv(65536):
        pass
except OSError:
    pass
PY
wait $SRV_D4 2>/dev/null; sleep 3; a1=$(alertes 9900030)
jetable_libre 198.51.100.120
$NET ip addr del 198.51.100.120/24 dev net0 2>/dev/null
r D4 "HTTP : attaque APPLICATIVE (règle 9900030) après un envoi de 3 Mio dans la même connexion (audit filtrage M5)" \
  "alerte 9900030 (profondeur de réassemblage : $(grep -A15 '^  reassembly:' /etc/ianpf/suricata.yaml 2>/dev/null | grep -o 'depth: [^ ]*' | head -1))" \
  "+$((a1 - a0)) alerte(s)" $([ $((a1 - a0)) -ge 1 ]; echo $?)
# en dernier : cette signature (trojan-activity) fait isoler rp-pc3 par l'agent, ce qui est voulu ; libéré ensuite
a0=$(alertes 2060842); PROGRES=$T/pd3 $PC3 python3 -I "$T/client.py" https 198.51.100.104 3 /gros www.noritter.com >/dev/null 2>&1 </dev/null & p=$!
sleep 2; m=$(marque 198.51.100.104 8443); wait $p; sleep 1; a1=$(alertes 2060842)
r D3 "TLS : nom de serveur malveillant dans la poignée de main" "alerte 2060842 (ET ClickFix SNI), puis contourné" "+$((a1 - a0)) alerte(s), repère ${m:-0}" $([ $((a1 - a0)) -ge 1 ]; echo $?)
sleep 3; /opt/ianpf/bin/ianpf-liberer --toutes >/dev/null 2>&1   # l'agent isole rp-pc3 (voulu) : on le libère
# (sections 3 et 5 depuis rp-pc3 : joindre une « menace » ou un domaine malveillant fait isoler le PC par l'agent,
#  c'est voulu ; rp-pc2 reste libre pour les flux de référence, la garde et le rechargement)

# --- 3. réputation : un flux DÉJÀ contourné vers une adresse qui devient « menace » est coupé
PROGRES=$T/p3 $PC3 python3 -I "$T/client.py" https 198.51.100.103 12 >/dev/null 2>&1 </dev/null & p=$!
sleep 3; m=$(marque 198.51.100.103 8443); x0=$(cat "$T/p3" 2>/dev/null || echo 0)
$BOX nft add element inet ianpf menaces '{ 198.51.100.103 }'
sleep 1.5; x1=$(cat "$T/p3" 2>/dev/null || echo 0); sleep 2; x2=$(cat "$T/p3" 2>/dev/null || echo 0)
r M1 "Flux HTTPS contourné, puis son serveur ajouté aux menaces" "coupé (plus aucun octet)" \
  "repère $m ; avant : $((x0/1048576)) Mio ; +$(( (x2-x1)/1024 )) Kio dans les 2 s suivantes" $([ "${m:-0}" = 32768 ] && [ $((x2 - x1)) -eq 0 ]; echo $?)
o=$($PC3 python3 -I "$T/client.py" https 198.51.100.103 2); kill $p 2>/dev/null; wait $p 2>/dev/null
r M2 "Nouvelle connexion HTTPS vers cette menace" "refusée" "${o:-0} octet(s)" $([ "${o:-0}" = 0 ]; echo $?)
$BOX nft delete element inet ianpf menaces '{ 198.51.100.103 }'
sleep 3; /opt/ianpf/bin/ianpf-liberer --toutes >/dev/null 2>&1

# --- 4. pays : la table ianpf_pays (avant l'inspection) refuse la connexion ; un flux contourné ailleurs n'y change rien
cat > "$T/essai.csv" <<'CSV'
198.51.100.101,198.51.100.101,XA
198.51.100.102,198.51.100.102,XB
CSV
export IANPF_PAYS_CONF=$T/pays.json IANPF_PAYS_DIR=$T/base
echo '{"actif": false}' > "$T/pays.json"; $AGENT_PAYS importer "$T/essai.csv" --essai >/dev/null 2>&1
PROGRES=$T/p4 $PC2 python3 -I "$T/client.py" https 198.51.100.102 8 >/dev/null 2>&1 </dev/null & p=$!
sleep 2; m=$(marque 198.51.100.102 8443)
echo '{"actif": true, "sortant": {"bloques": ["XA"]}}' > "$T/pays.json"; $AGENT_PAYS appliquer >/dev/null 2>&1; e=$?
o=$($PC2 python3 -I "$T/client.py" https 198.51.100.101 2)
r P1 "HTTPS vers le pays bloqué XA pendant qu'un flux contourné (XB) tourne" "refusé" "flux XB : repère ${m:-0} ; vers XA : ${o:-0} octet(s) (table chargée : $e)" \
  $([ "$e" = 0 ] && [ "${m:-0}" = 32768 ] && [ "${o:-0}" = 0 ]; echo $?)
o=$($PC2 python3 -I "$T/client.py" http 198.51.100.101 2)
r P2 "HTTP vers le pays bloqué XA" "refusé" "${o:-0} octet(s)" $([ "${o:-0}" = 0 ]; echo $?)
wait $p 2>/dev/null
$AGENT_PAYS retirer >/dev/null 2>&1; unset IANPF_PAYS_CONF IANPF_PAYS_DIR
[ $PAYS_REEL = oui ] && /opt/ianpf/bin/ianpf-pays appliquer >/dev/null 2>&1

# --- 5. DNS : pendant des flux contournés, un domaine malveillant reste refusé par le DNS filtrant
PROGRES=$T/p5 $PC3 python3 -I "$T/client.py" https 198.51.100.101 5 >/dev/null 2>&1 </dev/null & p=$!
sleep 1.5
dn=$(awk '$2=="CNAME" && $1 !~ /^\*/ && $1 !~ /ianpf/ {print $1}' /var/lib/ianpf/rpz-menaces.zone 2>/dev/null | shuf -n1)
st=$($PC3 dig +time=3 "$dn" @10.99.0.254 | grep -o 'status: [A-Z]*' | cut -d' ' -f2)
st2=$($PC3 dig +time=3 "$dn" @9.9.9.9 | grep -o 'status: [A-Z]*' | cut -d' ' -f2)
wait $p 2>/dev/null
r N1 "DNS : domaine malveillant de la liste ($dn) pendant un flux contourné" "NXDOMAIN (box et 9.9.9.9 intercepté)" "$st / $st2" \
  $([ "$st" = NXDOMAIN ] && [ "$st2" = NXDOMAIN ]; echo $?)
sleep 3; /opt/ianpf/bin/ianpf-liberer --toutes >/dev/null 2>&1

# --- 6. la garde : une file sans lecteur ne passe jamais en silence
n0=$(compte '"msg.inspection_files_manquantes"' "$EVTS")
rm -f "$GARDE/alerte-manque" "$GARDE/manque-depuis"
/opt/ianpf/bin/ianpf-inspection-garde; n1=$(compte '"msg.inspection_files_manquantes"' "$EVTS")
r G1 "Garde, toutes les files lues" "aucune alerte" "+$((n1 - n0))" $([ $((n1 - n0)) = 0 ]; echo $?)
systemctl stop ianpf-suricata; sleep 1
mkdir -p "$GARDE"; echo $(( $(date +%s) - 200 )) > "$GARDE/manque-depuis"   # « absent depuis 200 s » (sans attendre 3 min)
o=$($PC2 python3 -I "$T/client.py" http 198.51.100.102 1)
/opt/ianpf/bin/ianpf-inspection-garde; n2=$(compte '"msg.inspection_files_manquantes"' "$EVTS")
r G2 "Suricata arrêté : le trafic passe (bypass) et la garde alerte" "trafic passe + alerte critique" "$((o / 1048576)) Mio passés ; +$((n2 - n1)) alerte" \
  $([ "${o:-0}" -gt 0 ] && [ $((n2 - n1)) = 1 ]; echo $?)
systemctl start ianpf-suricata
for _ in $(seq 1 600); do [ "$($BOX awk '$2!=0{n++} END{print n+0}' /proc/net/netfilter/nfnetlink_queue)" -ge "$n" ] && break; sleep 0.25; done
lues=$($BOX awk '$2!=0{n++} END{print n+0}' /proc/net/netfilter/nfnetlink_queue)
rm -f "$GARDE/alerte-manque" "$GARDE/manque-depuis"
r G3 "Suricata relancé" "$n files lues" "$lues" $([ "$lues" = "$n" ]; echo $?)

# --- 7. rechargement à chaud (règles de la nuit, règle de l'IA) : les règles MAISON restent chargées
sleep 2
L0=$(grep -c "rule reload complete" /var/log/ianpf/suricata/suricata.log)
systemctl reload ianpf-suricata; rc=$?
for _ in $(seq 1 240); do [ "$(grep -c "rule reload complete" /var/log/ianpf/suricata/suricata.log)" -gt "$L0" ] && break; sleep 0.5; done
nf=$(grep "rule files processed" /var/log/ianpf/suricata/suricata.log | tail -1 | grep -o '[0-9]* rule files' | cut -d' ' -f1)
jetable_libre 198.51.100.120; JR=$?
r R1t "Témoin : adresse jetable 198.51.100.120 absente de tout bannissement avant R1" "absente" "$([ $JR = 0 ] && echo absente || echo "ENCORE BANNIE")" $JR
$NET ip addr add 198.51.100.120/24 dev net0 2>/dev/null
ip -n rp-fai neigh del 198.51.100.120 dev fai-out 2>/dev/null
a0=$(alertes 9900030); hc=$($NET curl -s -m 5 --interface 198.51.100.120 -o /dev/null -w '%{http_code}' http://10.99.0.30/ianpf-test-attaque); sleep 3; a1=$(alertes 9900030)
jetable_libre 198.51.100.120; $NET ip addr del 198.51.100.120/24 dev net0 2>/dev/null
r R1 "Rechargement à chaud des règles (systemctl reload)" "réussi, 3 fichiers de règles, règle maison 9900030 active" "code $rc ; $nf fichier(s) ; requête HTTP $hc ; +$((a1 - a0)) alerte" \
  $([ "$rc" = 0 ] && [ "${nf:-0}" = 3 ] && [ $((a1 - a0)) -ge 1 ]; echo $?)

echo; echo "Résultat : $OK réussis, $KO échoués — détail : $OUT"
[ "$KO" = 0 ]
