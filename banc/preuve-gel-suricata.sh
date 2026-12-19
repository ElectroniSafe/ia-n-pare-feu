#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { :; }; garder_journaux() { :; }; }
# IA-N Pare-feu — BANC : GEL-SURICATA (10/12/2026). Suricata ARRÊTÉ ou FIGÉ (SIGSTOP) sous trafic, chez un client :
# par défaut Internet continue sans inspection (règle nft « bypass » + fail-open), la garde légère (toutes les 15 s)
# voit le gel en moins d'une minute, relance Suricata UNE fois, et si la relance échoue retire la redirection vers les
# files avec l'alerte ROUGE « Inspection en panne : trafic non inspecté » ; la redirection revient seule dès que
# Suricata décode. Option « inspection stricte » : coupure, alerte, puis remise.
#   sudo banc/preuve-gel-suricata.sh [fichier-résultat]
# Trafic d'essai : rp-pc2 -> petit serveur HTTP TEMPORAIRE sur rp-net (198.51.100.106, ajoutée puis retirée).
# Échec de relance simulé par une surcharge /run TEMPORAIRE de ianpf-suricata (ExecStartPre=/bin/false).
# Toute la remise est liée à une unité de garde (banc/garde-mesure.sh) : même tuée, la preuve ne laisse rien
# (SIGCONT, surcharge retirée, inspection stricte remise à l'état d'avant, règle de suspension retirée, Suricata relancé).
#   S1  Suricata ARRÊTÉ : Internet passe (aucun lecteur, « bypass »)
#   S2  Suricata FIGÉ (SIGSTOP) sous trafic : Internet de retour en moins de 60 s, alerte « Suricata figé »
#   S3  relance réussie : Suricata décode de nouveau, état « ok », Internet intact
#   S4  relance qui ÉCHOUE : redirection retirée, alerte « Inspection en panne : trafic non inspecté », feu ROUGE, bandeau
#   S5  Suricata réparé : redirection remise seule, état « ok », alerte de remise
#   S6  inspection stricte : règle sans « bypass », fail-open coupé ; Suricata figé + relance qui échoue -> trafic COUPÉ,
#       alerte « trafic coupé » ; réparé -> trafic rétabli
#   S7  remise : inspection stricte à l'état d'avant (fail-open de retour), surcharge retirée, aucune règle de suspension
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : banc seulement (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
ICI=$(cd "$(dirname "$0")" && pwd -P)
OUT=${1:-/var/lib/ianpf/preuve-gel-suricata.md}
. "$ICI/garde-mesure.sh"
mesure_dans_unite "$0" "$@" || exit $?
PC2="ip netns exec rp-pc2"; NET="ip netns exec rp-net"; BOX="ip netns exec rp-box"
IP=198.51.100.106; STRICT=/etc/ianpf/inspection-strict; GELJ=/var/lib/ianpf/inspection-gel.json
DS=/run/systemd/system/ianpf-suricata.service.d; COM="ianpf-gel : inspection suspendue"
T=$(mktemp -d /run/ianpf-preuve-gel.XXXXXX)
case "$T" in ""|/|/run) echo "dossier refusé : $T"; exit 1 ;; esac
chmod 755 "$T"
OK=0; KO=0
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"; echo "|---|---|---|---|---|" >> "$OUT"
r() { local v; if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $(printf '%s' "$4" | tr '|\n' '/ ' | cut -c1-300) | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
if [ -e "$STRICT" ]; then cp -p "$STRICT" "$T/strict.avant"; else : > "$T/strict.absent"; fi
cat > "$T/remettre.sh" <<EOF
#!/bin/bash
for p in \$(pgrep -x Suricata-Main) \$(pgrep -x suricata); do kill -CONT "\$p" 2>/dev/null; done
rm -f "$DS/zz-banc-gel.conf"; systemctl daemon-reload
[ -s "$T/serveur.pid" ] && kill "\$(cat "$T/serveur.pid")" 2>/dev/null
$NET ip addr del $IP/24 dev net0 2>/dev/null
if [ -e "$T/strict.absent" ]; then
  [ -e "$STRICT" ] && { rm -f "$STRICT"; /opt/ianpf/bin/ianpf-inspection-strict appliquer >/dev/null 2>&1; }
elif [ -e "$T/strict.avant" ] && ! cmp -s "$T/strict.avant" "$STRICT"; then
  cp -p "$T/strict.avant" "$STRICT"; /opt/ianpf/bin/ianpf-inspection-strict appliquer >/dev/null 2>&1
fi
for h in \$($BOX nft -a list chain inet ianpf inspection 2>/dev/null | sed -n 's/.*"$COM.*# handle \([0-9]*\)\$/\1/p'); do
  $BOX nft delete rule inet ianpf inspection handle "\$h" 2>/dev/null
done
systemctl is-active -q ianpf-suricata || systemctl restart ianpf-suricata 2>/dev/null
exit 0
EOF
chmod 700 "$T/remettre.sh"
fin() { lever_garde; garder_journaux "$T"; rm -rf "$T"; }
trap fin EXIT; trap "exit 1" TERM INT
GM_NETTOYAGE="/bin/bash $T/remettre.sh"; garde_surcharge || exit 1; surveiller_client
systemctl is-enabled -q ianpf-inspection-gel.timer && systemctl is-active -q ianpf-inspection-gel.timer \
  || { r S0 "Garde légère installée" "ianpf-inspection-gel.timer actif" "absente" 1; exit 1; }

# serveur HTTP d'essai sur rp-net
$NET ip addr add $IP/24 dev net0 2>/dev/null
cat > "$T/serveur.py" <<'PY'
import http.server, socketserver
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer(("198.51.100.106", 8086), H).serve_forever()
PY
$NET python3 -I "$T/serveur.py" > /dev/null 2>&1 </dev/null & echo $! > "$T/serveur.pid"
sleep 1
web() { $PC2 python3 -I -c 'import urllib.request,sys
try: print(urllib.request.urlopen("http://198.51.100.106:8086/", timeout=3).read().decode())
except Exception: print("ko")' 2>/dev/null; }
ev() { python3 -I -c 'import json,sys
t0=float(sys.argv[1]); n=0
for l in open("/var/lib/ianpf/evenements.jsonl",encoding="utf-8",errors="replace"):
    try: e=json.loads(l)
    except ValueError: continue
    if e.get("cle")==sys.argv[2] and float(e.get("ts",0))>=t0: n+=1
print(n)' "$1" "$2" 2>/dev/null || echo 0; }
etat() { python3 -I -c 'import json; print(json.load(open("/var/lib/ianpf/inspection-gel.json")).get("etat","?"))' 2>/dev/null || echo "-"; }
regle() { $BOX nft list chain inet ianpf inspection 2>/dev/null | grep -c "$COM"; }
lie() { $BOX awk '$2 != 0' /proc/net/netfilter/nfnetlink_queue 2>/dev/null | wc -l; }
ui() { python3 -I -c 'import sys; sys.path[:0]=["/opt/ianpf/ui","/opt/ianpf/agent"]
import ianpf_ui as U
U._CACHE.clear(); p=dict(U.pannes_protection()); s=U.synthese(evts=[], etat={"isolees": {}})
print("gel" if "pp.inspection_gel" in p else ("coupee" if "pp.inspection_gel_coupee" in p else "-"), s.get("couleur"))' 2>&1 | tail -1; }
attendre_ok() {   # Suricata de nouveau sain (état ok, files liées, Internet)
  for _ in $(seq 1 60); do [ "$(etat)" = ok ] && [ "$(lie)" -ge 1 ] && [ "$(web)" = ok ] && return 0; sleep 5; done; return 1; }
pid_s() { systemctl show -p MainPID --value ianpf-suricata; }
trafic() { while :; do web > /dev/null; sleep 1; done; }

[ "$(web)" = ok ] || { r S0 "Trafic d'essai avant panne" "ok" "$(web)" 1; exit 1; }
attendre_ok || true

# S1 : ARRÊTÉ
systemctl stop ianpf-suricata; sleep 2
w=$(web); r S1 "Suricata ARRÊTÉ : Internet passe (aucun lecteur, bypass)" "ok" "$w lecteurs=$(lie)" $([ "$w" = ok ]; echo $?)
systemctl start ianpf-suricata; attendre_ok || true

# S2 + S3 : FIGÉ, relance réussie
T0=$(date +%s); trafic & TR=$!
kill -STOP "$(pid_s)"
t=-1; for i in $(seq 1 90); do sleep 1; [ "$(web)" = ok ] && [ "$(ev "$T0" msg.inspection_gel)" -ge 1 ] && { t=$i; break; }; done
r S2 "Suricata FIGÉ (SIGSTOP) sous trafic : Internet de retour + alerte « Suricata figé »" "< 60 s" "${t} s, alertes=$(ev "$T0" msg.inspection_gel)" \
  $([ "$t" -ge 0 ] && [ "$t" -lt 60 ]; echo $?)
attendre_ok; a=$?
r S3 "Relance réussie : Suricata décode, état ok, Internet" "ok, files liées" "état=$(etat) lecteurs=$(lie) web=$(web) remise=$(ev "$T0" msg.inspection_remise)" \
  $([ $a = 0 ] && [ "$(ev "$T0" msg.inspection_remise)" -ge 1 ]; echo $?)

# S4 + S5 : relance qui ÉCHOUE -> redirection retirée, alerte rouge ; réparé -> remise
mkdir -p "$DS"; printf '[Service]\nExecStartPre=/bin/false\n' > "$DS/zz-banc-gel.conf"; systemctl daemon-reload
T1=$(date +%s); kill -STOP "$(pid_s)"
for _ in $(seq 1 60); do [ "$(etat)" = suspendue ] && break; sleep 5; done
w=$(web); u=$(ui)
r S4 "Relance qui échoue : redirection retirée, alerte « trafic non inspecté », feu rouge, bandeau" "suspendue, règle, ok, gel rouge" \
  "état=$(etat) règle=$(regle) web=$w alerte=$(ev "$T1" msg.inspection_panne) ui=$u ($(( $(date +%s) - T1 )) s)" \
  $([ "$(etat)" = suspendue ] && [ "$(regle)" = 1 ] && [ "$w" = ok ] && [ "$(ev "$T1" msg.inspection_panne)" -ge 1 ] && [ "$u" = "gel rouge" ]; echo $?)
rm -f "$DS/zz-banc-gel.conf"; systemctl daemon-reload; systemctl restart ianpf-suricata
attendre_ok; a=$?
r S5 "Suricata réparé : redirection remise seule" "ok, règle retirée" "état=$(etat) règle=$(regle) web=$(web) ui=$(ui)" \
  $([ $a = 0 ] && [ "$(regle)" = 0 ] && [ "$(ev "$T1" msg.inspection_remise)" -ge 1 ]; echo $?)

# S6 : inspection stricte
echo oui > "$STRICT"; chmod 644 "$STRICT"; /opt/ianpf/bin/ianpf-inspection-strict appliquer > "$T/strict.log" 2>&1
attendre_ok || true
by=$($BOX nft list chain inet ianpf inspection | grep -c "queue.*bypass"); fo=$(python3 -I -c 'import yaml; print(int(yaml.safe_load(open("/etc/ianpf/suricata.yaml"))["nfq"]["fail-open"]))' 2>/dev/null || echo "?")
printf '[Service]\nExecStartPre=/bin/false\n' > "$DS/zz-banc-gel.conf"; systemctl daemon-reload
T2=$(date +%s); kill -STOP "$(pid_s)"
for _ in $(seq 1 60); do [ "$(etat)" = coupee ] && break; sleep 5; done
w=$(web); u=$(ui)
rm -f "$DS/zz-banc-gel.conf"; systemctl daemon-reload; systemctl restart ianpf-suricata
attendre_ok; a=$?
r S6 "Inspection stricte : sans bypass ; figé + relance qui échoue -> trafic COUPÉ, alerte ; réparé -> rétabli" \
  "bypass=0, fail-open=0, coupee, web ko, alerte, puis ok" "bypass=$by failopen=$fo coupé: web=$w ui=$u alerte=$(ev "$T2" msg.inspection_panne_coupee) règle=$(regle) ; après: web=$(web) état=$(etat)" \
  $([ "$by" = 0 ] && [ "$fo" = 0 ] && [ "$w" = ko ] && [ "$u" = "coupee rouge" ] && [ "$(ev "$T2" msg.inspection_panne_coupee)" -ge 1 ] && [ $a = 0 ]; echo $?)
kill "$TR" 2>/dev/null

# S7 : remise
bash "$T/remettre.sh"; attendre_ok || true
by=$($BOX nft list chain inet ianpf inspection | grep -c "queue.*bypass"); fo=$(python3 -I -c 'import yaml; print(int(yaml.safe_load(open("/etc/ianpf/suricata.yaml"))["nfq"]["fail-open"]))' 2>/dev/null || echo "?")
st=$([ -e "$T/strict.absent" ] && { [ -e "$STRICT" ] && echo present || echo absent; } || { cmp -s "$T/strict.avant" "$STRICT" && echo identique || echo different; })
r S7 "Remise : inspection stricte d'avant, bypass revenu, surcharge retirée, aucune règle de suspension" "bypass=1, $([ -e "$T/strict.absent" ] && echo absent || echo identique)" \
  "bypass=$by failopen=$fo strict=$st surcharge=$([ -e "$DS/zz-banc-gel.conf" ] && echo oui || echo non) règle=$(regle) état=$(etat)" \
  $({ [ "$st" = absent ] || [ "$st" = identique ]; } && [ "$(regle)" = 0 ] && [ ! -e "$DS/zz-banc-gel.conf" ] \
    && { [ "$(head -c 8 "$STRICT" 2>/dev/null | tr -cd a-z)" = oui ] || { [ "$by" = 1 ] && [ "$fo" = 1 ]; }; }; echo $?)
echo "Bilan : $OK réussis, $KO échoués." | tee -a "$OUT"
[ "$KO" = 0 ]
