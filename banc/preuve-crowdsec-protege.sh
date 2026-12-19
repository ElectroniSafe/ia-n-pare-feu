#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { :; }; garder_journaux() { :; }; }
# IA-N Pare-feu — BANC : CROWDSEC-PROTÉGÉ (10/12/2026). Une décision CrowdSec qui vise la passerelle ou le DNS amont
# n'est JAMAIS appliquée ; elle apparaît comme écartée (listes-ecartees.json, source crowdsec, et journal) ; une
# décision témoin sur une adresse de documentation, elle, est appliquée.
#   sudo banc/preuve-crowdsec-protege.sh [fichier-résultat]
# Décisions d'essai (« preuve-crowdsec-protege ») et serveur HTTP TEMPORAIRE sur rp-net (198.51.100.109, ajoutée puis
# retirée) supprimés à la remise ; la liste blanche « ianpf-protegees » est un état du PRODUIT (gardée).
# Remise liée à une unité de garde (banc/garde-mesure.sh) : même tuée, la preuve ne laisse rien.
#   P1  liste blanche CrowdSec « ianpf-protegees » présente (posée par la garde de la minute)
#   P2  ensemble « ianpf_proteges » et règle de tête « adresses protégées » dans les tables du videur
#   P3  « cscli decisions add » sur la PASSERELLE : jamais dans un ensemble du videur appliqué (au plus 90 s le temps
#       que la garde l'écarte, et sans effet : règle de tête), réseau et Internet intacts
#   P4  « cscli decisions add » sur le DNS amont : refusée par la liste blanche (adresse publique) ou, forcée (-B),
#       écartée ; résolution DNS des postes intacte
#   P5  écarts comptés (listes-ecartees.json, source crowdsec) et journalisés (msg.listes_ecartees, auteur crowdsec)
#   P6  décision TÉMOIN 198.51.100.109 (documentation) appliquée : dans l'ensemble du videur, trafic coupé
#   P7  remise : décisions d'essai retirées, témoin joignable, adresse temporaire retirée
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : banc seulement (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
ICI=$(cd "$(dirname "$0")" && pwd -P)
OUT=${1:-/var/lib/ianpf/preuve-crowdsec-protege.md}
. "$ICI/garde-mesure.sh"
mesure_dans_unite "$0" "$@" || exit $?
PC2="ip netns exec rp-pc2"; NET="ip netns exec rp-net"; BOX="ip netns exec rp-box"
TEMOIN=198.51.100.109; RAISON=preuve-crowdsec-protege
command -v cscli >/dev/null || { echo "CrowdSec absent : série sans objet"; exit 1; }
T=$(mktemp -d /run/ianpf-preuve-cs.XXXXXX)
case "$T" in ""|/|/run) echo "dossier refusé : $T"; exit 1 ;; esac
chmod 755 "$T"
OK=0; KO=0
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"; echo "|---|---|---|---|---|" >> "$OUT"
r() { local v; if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $(printf '%s' "$4" | tr '|\n' '/ ' | cut -c1-300) | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }

GW=${PASSERELLE:-}
AMONT=$(sed -n 's/^[[:space:]]*forward-addr:[[:space:]]*\([0-9.]*\).*/\1/p' /etc/ianpf/unbound.conf | head -1)
[ -n "$GW" ] && [ -n "$AMONT" ] || { r P0 "Adresses du banc lues" "passerelle, DNS amont" "GW=$GW AMONT=$AMONT" 1; exit 1; }
cat > "$T/remettre.sh" <<EOF
#!/bin/bash
for a in $GW $AMONT $TEMOIN; do $BOX cscli decisions delete --ip "\$a" >/dev/null 2>&1; done
for s in \$($BOX nft list table ip crowdsec 2>/dev/null | awk '\$1=="set" && \$2!="ianpf_proteges" {print \$2}'); do
  for a in $GW $AMONT $TEMOIN; do $BOX nft delete element ip crowdsec "\$s" "{ \$a }" 2>/dev/null; done
done
[ -s "$T/serveur.pid" ] && kill "\$(cat "$T/serveur.pid")" 2>/dev/null
$NET ip addr del $TEMOIN/24 dev net0 2>/dev/null
exit 0
EOF
chmod 700 "$T/remettre.sh"
fin() { lever_garde; garder_journaux "$T"; rm -rf "$T"; }
trap fin EXIT; trap "exit 1" TERM INT
GM_NETTOYAGE="/bin/bash $T/remettre.sh"; garde_surcharge || exit 1; surveiller_client

$NET ip addr add $TEMOIN/24 dev net0 2>/dev/null
cat > "$T/serveur.py" <<'PY'
import http.server, socketserver, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer((sys.argv[1], 8088), H).serve_forever()
PY
$NET python3 -I "$T/serveur.py" "$TEMOIN" > /dev/null 2>&1 </dev/null & echo $! > "$T/serveur.pid"
sleep 1
web() { $PC2 python3 -I -c 'import urllib.request,sys
try: print(urllib.request.urlopen("http://%s:8088/" % sys.argv[1], timeout=4).read().decode())
except Exception: print("ko")' "$1" 2>/dev/null; }
dns() { $PC2 python3 -I -c 'import socket,struct,sys,random
i=random.randint(0,65535); q=struct.pack(">HHHHHH",i,0x100,1,0,0,0)+b"".join(bytes([len(x)])+x.encode() for x in "example.com".split("."))+b"\0"+struct.pack(">HH",1,1)
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(4)
try:
    s.sendto(q,(sys.argv[1],53)); r=s.recv(512); print("ok" if struct.unpack(">H",r[6:8])[0]>0 else "vide")
except Exception: print("ko")' "$1" 2>/dev/null; }
DNSBOX=${BOX_IP:-$GW}
applique() {   # <adresse> -> liste des ensembles du videur qui la contiennent (vide = aucun)
  local s o=""
  for s in $($BOX nft list table ip crowdsec 2>/dev/null | awk '$1=="set" && $2!="ianpf_proteges" {print $2}'); do
    $BOX nft get element ip crowdsec "$s" "{ $1 }" >/dev/null 2>&1 && o="$o$s "
  done; echo "$o"; }
w0=$(web $TEMOIN); d0=$(dns "$DNSBOX")
T0=$(date +%s)

bl=$($BOX cscli allowlists inspect ianpf-protegees -o json 2>/dev/null | tr -d '[:space:]')
r P1 "Liste blanche CrowdSec « ianpf-protegees » posée" "présente" "$([ -n "$bl" ] && echo "présente ($(grep -o '"value"' <<<"$bl" | wc -l) valeurs, DNS amont $AMONT : $(grep -c "\"$AMONT\"" <<<"$bl"))" || echo absente)" $([ -n "$bl" ]; echo $?)
tab=$($BOX nft list table ip crowdsec 2>/dev/null)
r P2 "Tables du videur : ensemble ianpf_proteges + règle de tête" "les deux" "ensemble=$(grep -c 'set ianpf_proteges' <<<"$tab") règle=$(grep -c 'adresses protégées' <<<"$tab")" \
  $(grep -q 'set ianpf_proteges' <<<"$tab" && grep -q 'adresses protégées' <<<"$tab"; echo $?)

# décisions : passerelle ; DNS amont sans puis avec -B ; témoin
$BOX cscli decisions add --ip "$GW" --duration 1h --type ban --reason "$RAISON" > "$T/gw.txt" 2>&1
$BOX cscli decisions add --ip "$AMONT" --duration 1h --type ban --reason "$RAISON" > "$T/amont.txt" 2>&1
amont_refuse=$($BOX cscli decisions list --ip "$AMONT" -o json 2>/dev/null | grep -c "$RAISON")
$BOX cscli decisions add --ip "$AMONT" --duration 1h --type ban --reason "$RAISON" -B >> "$T/amont.txt" 2>&1
$BOX cscli decisions add --ip "$TEMOIN" --duration 1h --type ban --reason "$RAISON" > "$T/temoin.txt" 2>&1
# suivi pendant 150 s : présence dans un ensemble du videur, réseau, DNS
max_gw=0; max_am=0; dns_ko=0; tem=""; i=0
while [ $i -lt 30 ]; do
  sleep 5; i=$((i+1))
  [ -n "$(applique "$GW")" ] && max_gw=$((max_gw+5))
  [ -n "$(applique "$AMONT")" ] && max_am=$((max_am+5))
  [ "$(dns "$DNSBOX")" = ok ] || dns_ko=$((dns_ko+1))
  [ -n "$(applique $TEMOIN)" ] && tem=oui
  [ $i -ge 18 ] && [ -z "$(applique "$GW")$(applique "$AMONT")" ] && [ -n "$tem" ] && break
done
reste_gw=$(applique "$GW"); reste_am=$(applique "$AMONT")
r P3 "Décision sur la PASSERELLE ($GW) jamais gardée par le videur" "absente des ensembles à la fin, ≤ 90 s" "présente ~${max_gw} s, fin : ${reste_gw:-aucun}" \
  $([ -z "$reste_gw" ] && [ "$max_gw" -le 90 ]; echo $?)
r P4 "Décision sur le DNS amont ($AMONT) : liste blanche puis -B écartée ; DNS des postes intact" "refus sans -B, absente à la fin, DNS ok" \
  "sans -B : $([ "$amont_refuse" = 0 ] && echo refusée || echo acceptée) ; présente ~${max_am} s ; fin : ${reste_am:-aucun} ; DNS ko ${dns_ko}/$i (avant : $d0)" \
  $([ -z "$reste_am" ] && [ "$dns_ko" = 0 ] && [ "$max_am" -le 90 ]; echo $?)
p5=$(python3 -I - "$T0" "$GW" "$AMONT" <<'PY' 2>&1
import json, sys
t0 = float(sys.argv[1]); att = set(sys.argv[2:])
try:
    d = json.load(open("/var/lib/ianpf/listes-ecartees.json"))
except (OSError, ValueError):
    d = {}
vus = {e["entree"]: e.get("raison") for e in d.get("entrees", []) if e.get("source") == "crowdsec"}
ev = set()
for l in open("/var/lib/ianpf/evenements.jsonl", encoding="utf-8", errors="replace"):
    try: e = json.loads(l)
    except ValueError: continue
    p = e.get("params") or {}
    if e.get("cle") == "msg.listes_ecartees" and float(e.get("ts", 0)) >= t0 and p.get("source") == "crowdsec":
        ev.add(p.get("entree"))
# la passerelle passe toujours par le videur (adresse privée : hors liste blanche) ; le DNS amont aussi (forcé par -B)
manque = sorted(att - set(vus)); manque_ev = sorted(att - ev)
print(("OK" if not manque and not manque_ev else "KO"), "écartées=" + ",".join(f"{k}:{vus[k]}" for k in sorted(att & set(vus))),
      "manque=" + ",".join(manque), "journal=" + ",".join(sorted(x for x in ev if x)), "manque_journal=" + ",".join(manque_ev))
PY
)
r P5 "Écarts comptés (source crowdsec) et journalisés" "passerelle et DNS amont" "$p5" $([[ $p5 == OK* ]]; echo $?)
w1=$(web $TEMOIN)
r P6 "Décision TÉMOIN ($TEMOIN, documentation) appliquée" "dans l'ensemble du videur, trafic coupé (avant : $w0)" "ensembles=${tem:-aucun} web=$w1" \
  $([ -n "$tem" ] && [ "$w0" = ok ] && [ "$w1" = ko ]; echo $?)
for a in "$GW" "$AMONT" "$TEMOIN"; do $BOX cscli decisions delete --ip "$a" >/dev/null 2>&1; done; sleep 15
w2=$(web $TEMOIN); dec=$($BOX cscli decisions list -o json 2>/dev/null | grep -c "$RAISON")
bash "$T/remettre.sh"
r P7 "Remise : décisions d'essai retirées, témoin joignable" "0 décision, ok" "décisions=$dec web=$w2" $([ "$dec" = 0 ] && [ "$w2" = ok ]; echo $?)
echo "Bilan : $OK réussis, $KO échoués." | tee -a "$OUT"
[ "$KO" = 0 ]
