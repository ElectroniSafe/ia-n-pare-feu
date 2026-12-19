#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { :; }; garder_journaux() { :; }; }
# IA-N Pare-feu — BANC : LISTES-PROTÉGÉES (10/12/2026). Une liste de menaces qui contient le réseau local, la
# passerelle, le DNS amont et un /8 qui englobe le réseau local ne coupe RIEN : ces entrées sont écartées entières,
# comptées, affichées, et l'alerte orange part ; le reste de la liste s'applique.
#   sudo banc/preuve-listes-protegees.sh [fichier-résultat]
# Liste locale (/etc/ianpf/menaces-locales.txt) SAUVEGARDÉE, complétée le temps de l'essai, puis REMISE à l'octet
# (vérifié) et pare-feu rechargé ; serveur HTTP TEMPORAIRE sur rp-net (198.51.100.107, ajoutée puis retirée).
# Remise liée à une unité de garde (banc/garde-mesure.sh) : même tuée, la preuve ne laisse rien.
#   L1  entrées écartées : réseau local, passerelle, DNS amont, /8 englobant -> absentes de l'ensemble « menaces »
#   L2  entrée légitime ajoutée en même temps (198.51.100.108) -> appliquée (bloquée)
#   L3  réseau local intact : un PC interroge le DNS de la box, qui interroge le DNS amont (réponse reçue)
#   L4  sortie Internet intacte : un PC joint le serveur d'essai
#   L5  listes-ecartees.json : les 4 entrées, source « locale », raisons ; alerte orange « msg.listes_ecartees »
#   L6  remise : liste locale identique à l'octet, ensemble « menaces » sans les entrées d'essai
#   L7  P15B-PAYS : un pays défini sur une plage de documentation est toujours appliqué (blocage et « seulement »)
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : banc seulement (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
ICI=$(cd "$(dirname "$0")" && pwd -P)
OUT=${1:-/var/lib/ianpf/preuve-listes-protegees.md}
. "$ICI/garde-mesure.sh"
mesure_dans_unite "$0" "$@" || exit $?
PC2="ip netns exec rp-pc2"; NET="ip netns exec rp-net"; BOX="ip netns exec rp-box"
ML=/etc/ianpf/menaces-locales.txt; IP=198.51.100.107; LEGIT=198.51.100.108
T=$(mktemp -d /run/ianpf-preuve-listes.XXXXXX)
case "$T" in ""|/|/run) echo "dossier refusé : $T"; exit 1 ;; esac
chmod 755 "$T"
OK=0; KO=0
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"; echo "|---|---|---|---|---|" >> "$OUT"
r() { local v; if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $(printf '%s' "$4" | tr '|\n' '/ ' | cut -c1-300) | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
if [ -e "$ML" ]; then cp -p "$ML" "$T/ml.avant"; else : > "$T/ml.absent"; fi
cat > "$T/remettre.sh" <<EOF
#!/bin/bash
if [ -e "$T/ml.absent" ]; then rm -f "$ML"
elif [ -e "$T/ml.avant" ] && ! cmp -s "$T/ml.avant" "$ML"; then cp -p "$T/ml.avant" "$ML"; fi
[ -s "$T/serveur.pid" ] && kill "\$(cat "$T/serveur.pid")" 2>/dev/null
$NET ip addr del $IP/24 dev net0 2>/dev/null
systemctl restart ianpf-pare-feu 2>/dev/null
exit 0
EOF
chmod 700 "$T/remettre.sh"
fin() { lever_garde; garder_journaux "$T"; rm -rf "$T"; }
trap fin EXIT; trap "exit 1" TERM INT
GM_NETTOYAGE="/bin/bash $T/remettre.sh"; garde_surcharge || exit 1; surveiller_client

# adresses protégées du banc, lues dans la configuration installée (jamais écrites en dur)
LAN=$(printf '%s' "${BOX_RESEAU:-}" | cut -d, -f1 | tr -d ' ')
GW=${PASSERELLE:-}
AMONT=$(sed -n 's/^[[:space:]]*forward-addr:[[:space:]]*\([0-9.]*\).*/\1/p' /etc/ianpf/unbound.conf | head -1)
LAN8=$(python3 -I -c 'import ipaddress,sys; print(ipaddress.ip_network(sys.argv[1], strict=False).supernet(new_prefix=8))' "$LAN" 2>/dev/null)
PCIP=$(python3 -I -c 'import ipaddress,sys; n=ipaddress.ip_network(sys.argv[1], strict=False); print(n.network_address+77)' "$LAN" 2>/dev/null)
[ -n "$LAN" ] && [ -n "$GW" ] && [ -n "$AMONT" ] && [ -n "$LAN8" ] \
  || { r L0 "Adresses du banc lues" "réseau, passerelle, DNS amont" "LAN=$LAN GW=$GW AMONT=$AMONT /8=$LAN8" 1; exit 1; }

$NET ip addr add $IP/24 dev net0 2>/dev/null
cat > "$T/serveur.py" <<'PY'
import http.server, socketserver, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer((sys.argv[1], 8087), H).serve_forever()
PY
$NET python3 -I "$T/serveur.py" "$IP" > /dev/null 2>&1 </dev/null & echo $! > "$T/serveur.pid"
sleep 1
web() { $PC2 python3 -I -c 'import urllib.request,sys
try: print(urllib.request.urlopen("http://%s:8087/" % sys.argv[1], timeout=4).read().decode())
except Exception: print("ko")' "$1" 2>/dev/null; }
dns() { $PC2 python3 -I -c 'import socket,struct,sys,random
i=random.randint(0,65535); q=struct.pack(">HHHHHH",i,0x100,1,0,0,0)+b"".join(bytes([len(x)])+x.encode() for x in "example.com".split("."))+b"\0"+struct.pack(">HH",1,1)
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(4)
try:
    s.sendto(q,(sys.argv[1],53)); r=s.recv(512); print("ok" if struct.unpack(">H",r[6:8])[0]>0 else "vide")
except Exception: print("ko")' "$1" 2>/dev/null; }
DNSBOX=${BOX_IP:-$GW}
w0=$(web $IP); d0=$(dns "$DNSBOX")
T0=$(date +%s)
{ cat "$T/ml.avant" 2>/dev/null; printf '%s\n' "# preuve-listes-protegees (temporaire)" "$PCIP" "$GW" "$AMONT" "$LAN8" "$LEGIT"; } > "$T/ml.essai"
install -m 644 "$T/ml.essai" "$ML"
systemctl restart ianpf-pare-feu; sleep 3
men=$($BOX nft list set inet ianpf menaces 2>/dev/null)
dans() { python3 -I -c 'import ipaddress,re,sys
els=re.findall(r"[0-9]+(?:\.[0-9]+){3}(?:/[0-9]+)?", sys.stdin.read()); x=ipaddress.ip_network(sys.argv[1], strict=False)
print("oui" if any(ipaddress.ip_network(e, strict=False).overlaps(x) and ipaddress.ip_network(e, strict=False).prefixlen <= x.prefixlen for e in els) or any(ipaddress.ip_network(e, strict=False) == x for e in els) else "non")' "$1" <<< "$men"; }
fuite=""; for a in "$PCIP" "$GW" "$AMONT" "$LAN8"; do [ "$(dans "$a")" = oui ] && fuite="$fuite $a"; done
r L1 "Réseau local, passerelle, DNS amont, /8 englobant : jamais appliqués" "aucun dans « menaces »" "${fuite:-aucun} (LAN=$LAN GW=$GW DNS=$AMONT /8=$LAN8)" $([ -z "$fuite" ]; echo $?)
r L2 "Entrée légitime de la même liste appliquée" "$LEGIT dans « menaces »" "$(dans $LEGIT)" $([ "$(dans $LEGIT)" = oui ]; echo $?)
d1=$(dns "$DNSBOX")
r L3 "Réseau local intact : PC -> DNS de la box -> DNS amont" "ok (avant : $d0)" "$d1" $([ "$d1" = ok ]; echo $?)
w1=$(web $IP)
r L4 "Sortie Internet intacte" "ok (avant : $w0)" "$w1" $([ "$w1" = ok ]; echo $?)
l5=$(python3 -I - "$T0" "$PCIP" "$GW" "$AMONT" "$LAN8" <<'PY' 2>&1
import ipaddress, json, sys
t0 = float(sys.argv[1]); att = {str(ipaddress.ip_network(x, strict=False)) for x in sys.argv[2:]}
d = json.load(open("/var/lib/ianpf/listes-ecartees.json"))
vus = {e["entree"]: e["raison"] for e in d.get("entrees", []) if e.get("source") == "locale"}
al = 0
for l in open("/var/lib/ianpf/evenements.jsonl", encoding="utf-8", errors="replace"):
    try: e = json.loads(l)
    except ValueError: continue
    if e.get("cle") == "msg.listes_ecartees" and float(e.get("ts", 0)) >= t0 and e.get("gravite") == "important": al += 1
manque = sorted(att - set(vus))
print(("OK" if not manque and al >= 1 else "KO"), "écartées=" + ",".join(f"{k}:{vus[k]}" for k in sorted(att & set(vus))), "manque=" + ",".join(manque), "alertes=" + str(al))
PY
)
r L5 "Entrées écartées comptées (listes-ecartees.json) + alerte orange" "les 4, source locale, alerte" "$l5" $([[ $l5 == OK* ]]; echo $?)
bash "$T/remettre.sh"; sleep 3
men=$($BOX nft list set inet ianpf menaces 2>/dev/null)
st=$([ -e "$T/ml.absent" ] && { [ -e "$ML" ] && echo present || echo absent; } || { cmp -s "$T/ml.avant" "$ML" && echo identique || echo different; })
r L6 "Remise : liste locale d'avant, entrée d'essai retirée de « menaces »" "identique/absent, $LEGIT absent" "liste=$st legit=$(dans $LEGIT)" \
  $({ [ "$st" = identique ] || [ "$st" = absent ]; } && [ "$(dans $LEGIT)" = non ]; echo $?)
# P15B-PAYS (10/12/2026) : croisement pays × listes protégées, avec le code INSTALLÉ (compilation seule, rien chargé) :
# un pays sur une plage de documentation (le faux Internet du banc) est TOUJOURS appliqué, blocage comme « seulement »
l7=$(timeout 60 python3 -I -B /opt/ianpf/banc/essai-pays-proteges.py /opt/ianpf/agent 2>&1); e7=$?
printf '%s\n' "$l7" > "$T/l7.txt"   # gardé avec la série (garder_journaux "$T")
r L7 "Pays sur plages de documentation × listes protégées (bloquer et « seulement »)" "toujours appliqué" \
  "$(printf '%s' "$l7" | grep -a 'ECHEC\|Bilan' | tr '\n' ' ' | cut -c1-250)" $e7
echo "Bilan : $OK réussis, $KO échoués." | tee -a "$OUT"
[ "$KO" = 0 ]
