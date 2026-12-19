#!/bin/bash
# IA-N Pare-feu — preuve du bouton « Débannir » (exigence produit du 09/12/2026, passage 11) sur le banc (MODE=banc).
#   sudo banc/preuve-debannir.sh [fichier.md]
# Au passage 10, 198.51.100.120 restait dans l'ensemble nft du videur (« ip crowdsec ») après « cscli decisions delete » :
# son trafic restait jeté 4 h. Ici, une adresse d'essai DÉDIÉE (198.51.100.121, jamais utilisée par une autre série) est :
#   B1  bannie comme en vrai (décision CrowdSec 4 h + ensemble « bannis » de la box) : son trafic est jeté ;
#   B2  débannie par le MÊME code que le bouton (ianpf_action.a_debannir, celui de la route /debannir) ;
#   B3  le trafic repasse en moins de 60 s ;
#   B4  pendant 60 s de plus, le videur ne la repose pas (aucun ensemble nft ne la contient, aucune décision) ;
#   B5  le journal d'activité porte la levée : qui (administrateur), quand, quelle adresse, d'où.
#   B6  (D-DEBANNIR-2) l'exception de 24 h est listée, puis annulée par le code du bouton (journal « exception_annulee ») ;
#   B7  après l'annulation, une NOUVELLE attaque (règle 9900030 -> CrowdSec) est de nouveau bannie par le videur.
# Remis à la fin : adresse retirée de rp-net, liste blanche CrowdSec de l'adresse d'essai retirée.
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : ces essais ne tournent que sur le banc (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
OUT=${1:-/var/lib/ianpf/preuves-debannir.md}
NET="ip netns exec rp-net"; BOX="ip netns exec rp-box"
IP=198.51.100.121; ADMIN=192.168.2.231; EVTS=/var/lib/ianpf/evenements.jsonl
fin() {
  $NET ip addr del "$IP/24" dev net0 2>/dev/null
  $BOX cscli decisions delete --ip "$IP" >/dev/null 2>&1
  $BOX cscli allowlists remove ianpf-debannies "$IP" >/dev/null 2>&1
  $BOX nft delete element inet ianpf bannis "{ $IP }" 2>/dev/null
}
trap fin EXIT
OK=0; KO=0
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"
echo "|---|---|---|---|---|" >> "$OUT"
r() { if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $4 | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
# ensembles nft (box et videur) qui contiennent l'adresse : « famille table ensemble » séparés par « ; »
ou() {
  local f t s o=""
  while read -r f t; do
    for s in $($BOX nft list table "$f" "$t" 2>/dev/null | awk '$1 == "set" {print $2}'); do
      $BOX nft get element "$f" "$t" "$s" "{ $IP }" >/dev/null 2>&1 && o="$o$f $t $s; "
    done
  done < <($BOX nft list tables 2>/dev/null | awk '($2 == "ip" || $2 == "inet") && ($3 ~ /^crowdsec/ || $3 == "ianpf") {print $2, $3}')
  echo "$o"
}
http() { $NET curl -s -m 3 --interface "$IP" -o /dev/null -w '%{http_code}' http://10.99.0.30/ 2>/dev/null; }

fin
$NET ip addr add "$IP/24" dev net0 2>/dev/null; ip -n rp-fai neigh del "$IP" dev fai-out 2>/dev/null
c0=$(http)
r B0 "Départ : adresse d'essai libre, son trafic passe" "aucun ensemble, HTTP ≠ 000" "ensembles : $(ou | sed 's/^$/aucun/') ; HTTP $c0" \
  $([ -z "$(ou)" ] && [ "${c0:-000}" != 000 ]; echo $?)

# --- B1 bannissement réel : décision CrowdSec (comme une alerte Suricata « major ») + ensemble de la box
$BOX cscli decisions add --ip "$IP" --duration 4h --type ban --reason "preuve-debannir" >/dev/null 2>&1
$BOX nft add element inet ianpf bannis "{ $IP timeout 1h }" 2>/dev/null
for _ in $(seq 1 30); do echo "$(ou)" | grep -q crowdsec && break; sleep 1; done
c1=$(http); e1=$(ou)
r B1 "Bannissement (décision CrowdSec 4 h + ensemble de la box)" "dans l'ensemble du videur ET dans « bannis », trafic jeté (HTTP 000)" \
  "ensembles : ${e1:-aucun} ; HTTP $c1" $(grep -q "crowdsec" <<<"$e1" && grep -q "ianpf bannis" <<<"$e1" && [ "$c1" = 000 ]; echo $?)

# --- B2 débannir par le code du bouton (route /debannir -> action root « debannir » -> ianpf_action.a_debannir)
n0=$(wc -l < "$EVTS" 2>/dev/null || echo 0)
t0=$(date +%s.%N)
res=$(python3 -I - <<PY 2>&1 | tail -1
import json, sys; sys.path.insert(0, "/opt/ianpf/agent"); import ianpf_action as A
print(json.dumps(A.a_debannir({"ip_cible": "$IP", "ip": "$ADMIN"})))
PY
)
r B2 "Débannir par le même code que le bouton (a_debannir)" "fait, aucun ensemble restant" "$res" \
  $(grep -q '"fait": true' <<<"$res" && grep -q '"reste": \[\]' <<<"$res"; echo $?)

# --- B3 le trafic repasse en moins de 60 s
c3=000; d3=""
for _ in $(seq 1 30); do
  c3=$(http); [ "${c3:-000}" != 000 ] && { d3=$(awk -v a="$t0" -v b="$(date +%s.%N)" 'BEGIN{printf "%.1f", b - a}'); break; }
  sleep 2
done
r B3 "Le trafic repasse" "HTTP ≠ 000 en moins de 60 s" "HTTP $c3 après ${d3:-plus de 60} s" $([ -n "$d3" ] && awk -v d="$d3" 'BEGIN{exit !(d < 60)}'; echo $?)

# --- B4 le videur ne la repose pas : 60 s d'observation (6 mises à jour du videur au moins)
rep=""; for i in $(seq 1 12); do sleep 5; e=$(ou); [ -n "$e" ] && rep="$rep t+$((i * 5))s:$e"; done
dec=$($BOX cscli decisions list --ip "$IP" -o json 2>/dev/null | tr -d '[:space:]')
c4=$(http)
r B4 "Le videur ne repose pas l'adresse (60 s)" "aucun ensemble, aucune décision, HTTP ≠ 000" \
  "reposée : ${rep:-jamais} ; décisions : ${dec:-aucune} ; HTTP $c4" \
  $([ -z "$rep" ] && { [ -z "$dec" ] || [ "$dec" = null ] || [ "$dec" = "[]" ]; } && [ "${c4:-000}" != 000 ]; echo $?)

# --- B5 journal d'activité : qui, quand, quelle adresse, d'où
lj=$(tail -n +"$((n0 + 1))" "$EVTS" 2>/dev/null | python3 -I -c "
import json, sys
for l in sys.stdin:
    try: e = json.loads(l)
    except ValueError: continue
    if e.get('type') == 'debannissement' and e.get('machine') == '$IP':
        p = e.get('params') or {}
        print(e.get('t'), e.get('auteur'), e.get('machine'), p.get('depuis'), e.get('cle'), p.get('decisions'), p.get('liste_blanche'))")
r B5 "Journal d'activité : levée inscrite" "1 ligne : quand, administrateur, $IP, depuis $ADMIN, msg.debannie" "${lj:-aucune ligne}" \
  $([ "$(grep -c . <<<"$lj")" = 1 ] && grep -qE "^20[0-9-]+T[0-9:]+ administrateur $IP $ADMIN msg\.debannie " <<<"$lj"; echo $?)

# --- B6 D-DEBANNIR-2 : l'exception de 24 h est visible, puis annulée par le code du bouton (code exigé dans l'interface)
n0=$(wc -l < "$EVTS" 2>/dev/null || echo 0)
res=$(python3 -I - <<PY 2>&1 | tail -1
import json, sys; sys.path.insert(0, "/opt/ianpf/agent"); import ianpf_action as A
avant = [x["adresse"] for x in A.a_bannissements({})["exceptions"]]
r = A.a_debannir_annuler_exception({"ip_cible": "$IP", "ip": "$ADMIN"})
apres = [x["adresse"] for x in A.a_bannissements({})["exceptions"]]
print(json.dumps({"listee_avant": "$IP" in avant, "fait": r.get("fait"), "listee_apres": "$IP" in apres}))
PY
)
bl=$($BOX cscli allowlists inspect ianpf-debannies -o json 2>/dev/null | grep -c "\"$IP\"")
ja=$(tail -n +"$((n0 + 1))" "$EVTS" 2>/dev/null | grep '"exception_annulee"' | grep -c "\"$IP\"")
r B6 "Exception de 24 h listée, puis annulée (a_debannir_annuler_exception)" "listée avant, plus après, hors liste blanche CrowdSec, 1 ligne « exception_annulee »" \
  "$res ; liste blanche : $bl ; journal : $ja" \
  $(grep -q '"listee_avant": true, "fait": true, "listee_apres": false' <<<"$res" && [ "${bl:-1}" = 0 ] && [ "$ja" = 1 ]; echo $?)

# --- B7 après l'annulation, une NOUVELLE attaque (règle maison 9900030 -> CrowdSec) est de nouveau bannie par le videur
$NET curl -s -m 5 --interface "$IP" -o /dev/null http://10.99.0.30/ianpf-test-attaque 2>/dev/null
e7=""; for _ in $(seq 1 45); do e7=$(ou); grep -q crowdsec <<<"$e7" && break; sleep 2; done
c7=$(http)
r B7 "Nouvelle attaque après l'annulation" "de nouveau bannie par le videur (ensemble crowdsec), trafic jeté" "ensembles : ${e7:-aucun} ; HTTP $c7" \
  $(grep -q crowdsec <<<"$e7" && [ "$c7" = 000 ]; echo $?)

echo; echo "Résultat : $OK réussis, $KO échoués — détail : $OUT"
[ "$KO" = 0 ]
