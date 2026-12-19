#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — preuve de la QoS (CAKE + priorités) sur le banc isolé.
#   banc/preuve-qos.sh [fichier-résultat]      (défaut /var/lib/ianpf/preuve-qos.md)
# Ce que l'on prouve :
#   1. sans QoS, une saturation (montante puis descendante) fait monter la latence d'un PC vers Internet ;
#   2. la QoS s'applique sans couper le réseau ; CAKE, ifb et la table « inet ianpf_qos » sont posés,
#      et cette table ne contient ni accept ni drop ;
#   3. avec la QoS, la latence sous la même charge reste basse (montant et descendant) ;
#   4. un flux « visio » (UDP 3478, Teams) garde sa priorité face à un gros transfert du MÊME poste,
#      alors qu'un flux identique non reconnu perd une grande part de ses paquets ;
#   5. classes réellement utilisées (compteurs CAKE et nft), priorité par zone et par machine ;
#   6. idempotence, refus d'une configuration invalide sans rien changer, retour arrière sur panne ;
#   7. mesure intégrée (latence ; débit si iperf3 est présent) ;
#   8. retrait sans coupure : plus de CAKE, de clsact, d'ifb ni de table.
# Lien limité SIMULÉ côté « Freebox » (rp-fai) : 10 Mbit/s montant, 30 Mbit/s descendant, 5 ms par sens,
# tampon de ~480 ms (comme un vrai modem). Cibles : Internet simulé 198.51.100.0/24 (RFC 5737).
# SÛRETÉ : banc seulement (MODE=banc) ; aucune carte physique n'est touchée (ni eno1 ni eno2) : seules les
# interfaces virtuelles de rp-fai (tc) et de rp-box (via ianpf-qos) changent ; tout est remis en fin d'essai.
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : ces essais ne tournent que sur le banc (MODE=banc)."; exit 1; }
[ "${NETNS:-}" = rp-box ] || { echo "Refusé : la box du banc doit vivre dans rp-box (NETNS)."; exit 1; }
for n in rp-box rp-fai rp-net rp-pc rp-pc2 rp-pc3 rp-cam; do
  ip netns list | awk '{print $1}' | grep -qx "$n" || { echo "Banc incomplet ($n absent) : ianpf-banc.sh up"; exit 1; }
done
OUT=${1:-/var/lib/ianpf/preuve-qos.md}
QOS=/opt/ianpf/bin/ianpf-qos
F=/opt/ianpf/banc/qos-flux.py
CONF=/etc/ianpf/qos.json
T=$(mktemp -d)
CIBLE=198.51.100.80
WAN=${PORT_WAN:-rp-wan}
PC="ip netns exec rp-pc"; PC2="ip netns exec rp-pc2"; PC3="ip netns exec rp-pc3"; NET="ip netns exec rp-net"; BOX="ip netns exec rp-box"
OK=0; KO=0
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"; echo "|---|---|---|---|---|" >> "$OUT"
r() { if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $4 | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
info() { echo "| $1 | $2 | — | $3 | ➖ |" >> "$OUT"; echo "➖ $1 $2 → $3"; }
j() { python3 -c "import json,sys; v=json.loads(sys.argv[1]); print(v.get(sys.argv[2]) if v.get(sys.argv[2]) is not None else 9999)" "$1" "$2"; }
le() { python3 -c "import sys; sys.exit(0 if float(sys.argv[1]) <= float(sys.argv[2]) else 1)" "$1" "$2"; }
plus() { python3 -c "import sys; print(round(float(sys.argv[1]) + float(sys.argv[2]), 1))" "$1" "$2"; }

# ---------------------------------------------------------------- remise en état (toujours)
[ -f "$CONF" ] && cp -a "$CONF" "$T/qos.json.avant"
PIDS=""
fin() {
  for p in $PIDS; do kill "$p" 2>/dev/null; done
  pkill -f "qos-flux.py serveur $CIBLE" 2>/dev/null
  $NET pkill -f "iperf3 -s -B $CIBLE" 2>/dev/null
  if [ -f "$T/qos.json.avant" ]; then cp -a "$T/qos.json.avant" "$CONF"; $QOS appliquer >/dev/null 2>&1
  else rm -f "$CONF"; $QOS retirer >/dev/null 2>&1; fi
  for d in fai-out fai-in; do tc -n rp-fai qdisc del dev $d root 2>/dev/null; done
  garder_journaux "$T"; rm -rf "$T"
  # isolement automatique rendu tel qu'il était, PC du banc libérés (l'essai a pu déclencher des indices)
  reglage_isolement "${ISOL_AVANT:-oui}"
  for ip in 10.99.0.10 10.99.0.11 10.99.0.12; do /opt/ianpf/bin/ianpf-liberer "$ip" >/dev/null 2>&1; done
}
. "$(dirname "$0")/nettoyage-essai.sh"; essai_pieger fin   # P19 : EXIT, INT, TERM ; descendants tués
# Les mesures envoient des rafales (ping à 20/s, flux UDP saturants) : Suricata y voit à juste titre un
# « ping en rafale » / balayage et l'agent isolerait le PC en plein essai (100 % de pertes, sans rapport
# avec la QoS). Comme banc/preuve-sauvegardes.sh : isolement automatique coupé pendant l'essai, puis rendu.
reglage_isolement() { python3 - "$1" <<'PY'
import sys; sys.path.insert(0, "/opt/ianpf/agent"); import ianpf_commun as C
C.ecrire_conf("ISOLEMENT_AUTO", sys.argv[1])
PY
}
ISOL_AVANT=$(. /etc/ianpf/ianpf.conf 2>/dev/null; echo "${ISOLEMENT_AUTO:-oui}")
[ "$ISOL_AVANT" = non ] || ISOL_AVANT=oui
reglage_isolement non
for ip in 10.99.0.10 10.99.0.11 10.99.0.12; do /opt/ianpf/bin/ianpf-liberer "$ip" >/dev/null 2>&1; done

ecrire_conf() {   # ecrire_conf <montant_kbit> [classe de la machine 10.99.0.12] [cible_debit]
  cat > "$CONF" <<EOF
{"version": 1, "actif": true, "pourcentage": 90,
 "liens": [{"id": "wan", "montant_kbit": $1, "descendant_kbit": 30000, "type_lien": "brut", "interface": ""}],
 "zones": {"cam": "gros"},
 "machines": [{"adresse": "10.99.0.12", "classe": "${2:-gros}", "nom": "PC 3 (essai)"}],
 "mesure": {"cible_debit": "${3:-}", "cible_latence": "$CIBLE"}}
EOF
  chmod 600 "$CONF"
}
etat_tc() {   # empreinte de tout ce que la QoS pose (sans compteurs)
  { $BOX tc qdisc show dev "$WAN"; $BOX tc qdisc show dev ifbq0 2>/dev/null
    $BOX tc filter show dev "$WAN" ingress; $BOX tc filter show dev "$WAN" egress
    $BOX nft -s list table inet ianpf_qos 2>/dev/null; } \
  | sed -E 's/qdisc (cake|clsact|noqueue|ingress) [0-9a-f]+:/qdisc \1/; s/index [0-9]+ ref [0-9]+ bind [0-9]+//; s/(installed|used|firstused) [0-9]+ sec//g'
}
lat_ping() { $1 ping -n -i 0.2 -c "$2" -W 3 $CIBLE 2>/dev/null | python3 $F stat-ping; }
lat_echo() { $1 python3 $F echo $CIBLE "$2" "$3" "$4" "$5"; }
mesure_sous_charge() {   # <commande d'espace de noms de la charge> <envoi|reception> <port> -> $T/pj (ping), $T/ej (flux normal)
  $1 python3 $F "$2" $CIBLE "$3" 16 4 >/dev/null </dev/null 2>&1 & local ch=$!
  sleep 4                                     # la file d'attente a le temps de se remplir
  lat_echo "$PC" 40000 9 40 64 > "$T/ej" & local ec=$!
  lat_ping "$PC" 45 > "$T/pj"
  wait $ec; wait $ch
}

# ---------------------------------------------------------------- lien limité simulé + serveurs du banc
modprobe -q sch_netem 2>/dev/null; modprobe -q sch_tbf 2>/dev/null
tc -n rp-fai qdisc replace dev fai-out root handle 1: netem delay 5ms
tc -n rp-fai qdisc replace dev fai-out parent 1:1 handle 10: tbf rate 10mbit burst 20k limit 600000
tc -n rp-fai qdisc replace dev fai-in root handle 1: netem delay 5ms
tc -n rp-fai qdisc replace dev fai-in parent 1:1 handle 10: tbf rate 30mbit burst 40k limit 1800000
$NET python3 $F serveur $CIBLE --puits 5201,7680 --source 5300 --echo 3478,40000 </dev/null >/dev/null 2>&1 & PIDS="$PIDS $!"
sleep 1

# ---------------------------------------------------------------- 1. sans QoS : l'engorgement existe
$QOS retirer >/dev/null 2>&1
P0=$(lat_ping "$PC" 25); E0=$(lat_echo "$PC" 40000 5 40 64)
IP0=$(j "$P0" mediane_ms); IE0=$(j "$E0" mediane_ms)
info Q1 "Latence au repos (PC → Internet simulé)" "ping ${IP0} ms ; flux normal UDP ${IE0} ms"

mesure_sous_charge "$PC2" envoi 5201
PS=$(j "$(cat $T/pj)" mediane_ms); ES=$(j "$(cat $T/ej)" mediane_ms)
SEUIL=$(plus "$IE0" 100)
r Q2 "SANS QoS, envoi saturé par un autre PC" "latence ≥ repos + 100 ms (engorgement)" "ping ${PS} ms ; flux normal ${ES} ms" \
  $(le "$SEUIL" "$ES" && le "$(plus "$IP0" 100)" "$PS"; echo $?)

mesure_sous_charge "$PC2" reception 5300
PSD=$(j "$(cat $T/pj)" mediane_ms); ESD=$(j "$(cat $T/ej)" mediane_ms)
r Q3 "SANS QoS, réception saturée par un autre PC" "latence ≥ repos + 100 ms (engorgement)" "ping ${PSD} ms ; flux normal ${ESD} ms" \
  $(le "$(plus "$IE0" 100)" "$ESD"; echo $?)

# ---------------------------------------------------------------- 2. application sans coupure
ecrire_conf 10000
$PC ping -n -i 0.05 -c 160 -W 1 $CIBLE > "$T/continu" 2>&1 & PG=$!
sleep 1; $QOS appliquer > "$T/app" 2>&1; rc=$?; wait $PG
perdus=$(python3 $F stat-ping < "$T/continu"); perdus=$(j "$perdus" perdus)
r Q4 "Application pendant un ping continu (20 paquets/s)" "code 0, aucune coupure (≤ 1 perdu sur 160)" "code $rc, $perdus perdu(s)" \
  $([ $rc = 0 ] && [ "$perdus" -le 1 ]; echo $?)

q=$($BOX tc qdisc show dev "$WAN"); qi=$($BOX tc qdisc show dev ifbq0 2>/dev/null)
fi_=$($BOX tc filter show dev "$WAN" ingress); fe=$($BOX tc filter show dev "$WAN" egress)
ok=0
grep -q "cake.*9Mbit.*diffserv4.*dual-srchost" <<<"$q" || ok=1
grep -q "cake.*27Mbit.*diffserv4.*dual-dsthost.*ingress" <<<"$qi" || ok=1
{ grep -q "ctinfo" <<<"$fi_" && grep -qi "redirect to device ifbq0" <<<"$fi_"; } || ok=1
grep -q "ctinfo" <<<"$fe" || ok=1
r Q5 "Pose : CAKE montant (9 Mbit/s = 90 %), ifb + CAKE descendant (27 Mbit/s), renvoi, copie de marque" "tout présent" \
  "$( [ $ok = 0 ] && echo présent || echo "manquant : $(echo "$q $qi" | tr '\n' ' ' | cut -c1-150)")" $ok
tab=$($BOX nft list table inet ianpf_qos 2>/dev/null)
# la déclaration « policy accept; » d'une chaîne de base n'est pas une règle : c'est le défaut neutre de nftables
# (un accept d'une table n'annule jamais le drop d'une autre) ; toute autre occurrence reste interdite
nv=$(grep -v 'type filter hook .* policy accept;' <<<"$tab" | grep -cEw 'accept|drop|reject|queue')
r Q6 "Table nft séparée inet ianpf_qos" "présente, aucun accept/drop/reject/queue" "$( [ -n "$tab" ] && echo présente || echo absente ), $nv verdict(s) interdit(s)" \
  $([ -n "$tab" ] && [ "$nv" = 0 ]; echo $?)

# ---------------------------------------------------------------- 3. avec QoS : la latence reste basse
mesure_sous_charge "$PC2" envoi 5201
PQ=$(j "$(cat $T/pj)" mediane_ms); EQ=$(j "$(cat $T/ej)" mediane_ms); EQ95=$(j "$(cat $T/ej)" p95_ms)
r Q7 "AVEC QoS, même envoi saturé" "médiane ≤ repos + 30 ms, p95 ≤ repos + 60 ms" "ping ${PQ} ms ; flux normal ${EQ} ms (p95 ${EQ95})" \
  $(le "$EQ" "$(plus "$IE0" 30)" && le "$PQ" "$(plus "$IP0" 30)" && le "$EQ95" "$(plus "$IE0" 60)"; echo $?)
mesure_sous_charge "$PC2" reception 5300
PQD=$(j "$(cat $T/pj)" mediane_ms); EQD=$(j "$(cat $T/ej)" mediane_ms)
r Q8 "AVEC QoS, même réception saturée" "médiane ≤ repos + 50 ms (descendant moins précis)" "ping ${PQD} ms ; flux normal ${EQD} ms" \
  $(le "$EQD" "$(plus "$IE0" 50)" && le "$PQD" "$(plus "$IP0" 50)"; echo $?)

# ---------------------------------------------------------------- 4. visio prioritaire face à un gros transfert du même poste
# gros transfert = port 7680 (mises à jour Windows pair à pair, classe « gros ») ; visio = UDP 3478 (Teams)
$PC python3 $F envoi $CIBLE 7680 16 8 >/dev/null </dev/null 2>&1 & ch=$!; sleep 4
V=$(lat_echo "$PC" 3478 10 1600 1000); wait $ch
# témoin : même transfert en classe normale (port 5201), même flux sur un port non reconnu (40000)
$PC python3 $F envoi $CIBLE 5201 16 8 >/dev/null </dev/null 2>&1 & ch=$!; sleep 4
W=$(lat_echo "$PC" 40000 10 1600 1000); wait $ch
VL=$(j "$V" perte_pct); V95=$(j "$V" p95_ms); WL=$(j "$W" perte_pct); W95=$(j "$W" p95_ms)
r Q9 "Visio UDP 1,6 Mbit/s + 8 envois du même PC (classe gros)" "pertes ≤ 2 %, p95 ≤ repos + 50 ms" "pertes ${VL} %, p95 ${V95} ms" \
  $(le "$VL" 2 && le "$V95" "$(plus "$IE0" 50)"; echo $?)
r Q10 "Témoin : même flux non reconnu, transfert en classe normale" "nettement moins bien servi (≥ 10 points de pertes en plus)" "pertes ${WL} %, p95 ${W95} ms" \
  $(le "$(plus "$VL" 10)" "$WL"; echo $?)

# ---------------------------------------------------------------- 5. classes utilisées, zone, machine
$PC ping -n -c 3 -W 1 10.99.0.20 >/dev/null 2>&1                 # PC -> caméra : zone caméras
$PC3 python3 $F envoi $CIBLE 5201 3 1 > "$T/pc3.log" 2>&1; echo "(PC 3 : $(head -c 200 "$T/pc3.log"))"            # PC 3 : machine en « gros »
E=$($QOS etat)
cls=$(python3 - "$E" <<'EOF'
import json, sys
e = json.loads(sys.argv[1]); s = e["stats"][0]["montant"]["classes"]; c = e["compteurs"]
d = {t["classe"]: t["paquets"] for t in s}
print(f"visio={d.get('visio',0)} gros={d.get('gros',0)} app:teams={c.get('app:teams',0)} app:maj_pair_a_pair={c.get('app:maj_pair_a_pair',0)} "
      f"zone:cam={c.get('zone:cam',0)} machine={c.get('machine:10.99.0.12',0)}")
ok = d.get("visio", 0) > 0 and d.get("gros", 0) > 0 and all(c.get(k, 0) > 0 for k in
     ("app:teams", "app:maj_pair_a_pair", "zone:cam", "machine:10.99.0.12"))
sys.exit(0 if ok else 1)
EOF
); rc=$?
r Q11 "Classes CAKE et règles réellement utilisées" "visio et gros > 0 ; règles Teams, MAJ pair à pair, zone caméras, machine > 0" "$cls" $rc

# ---------------------------------------------------------------- 6. idempotence, refus, retour arrière
A1=$(etat_tc); $QOS appliquer >/dev/null 2>&1; rc=$?; A2=$(etat_tc)
r Q12 "Appliquer deux fois la même configuration" "code 0, rien ne change (aucun doublon)" "code $rc, $( [ "$A1" = "$A2" ] && echo identique || echo différent )" \
  $([ $rc = 0 ] && [ "$A1" = "$A2" ]; echo $?)
ecrire_conf 10000 turbo
$QOS appliquer >/dev/null 2>&1; rc=$?; A3=$(etat_tc)
r Q13 "Configuration invalide (classe « turbo »)" "refusée (code 2), rien ne change" "code $rc, $( [ "$A1" = "$A3" ] && echo inchangé || echo modifié )" \
  $([ $rc = 2 ] && [ "$A1" = "$A3" ]; echo $?)
ecrire_conf 8000
IANPF_QOS_ECHEC=apres_montant $QOS appliquer >/dev/null 2>&1; rc=$?
A4=$(etat_tc); ra=$(python3 -c "import json;print(json.load(open('/var/lib/ianpf/qos-etat.json')).get('retour_arriere'))")
p=$($PC ping -c 3 -W 1 $CIBLE >/dev/null 2>&1; echo $?)
r Q14 "Panne simulée au milieu d'une application (8 Mbit/s)" "retour à la configuration précédente (9 Mbit/s), réseau joignable" \
  "code $rc, retour arrière : $ra, $( [ "$A1" = "$A4" ] && echo "état précédent reposé" || echo "état différent" ), ping $([ $p = 0 ] && echo ok || echo coupé)" \
  $([ $rc = 1 ] && [ "$ra" = True ] && [ "$A1" = "$A4" ] && [ $p = 0 ]; echo $?)

# ---------------------------------------------------------------- 7. mesure intégrée (sur action de l'administrateur)
CD=""
if command -v iperf3 >/dev/null 2>&1; then
  $NET iperf3 -s -B $CIBLE -p 5299 -D >/dev/null 2>&1 && CD="iperf3:$CIBLE:5299"
fi
ecrire_conf 10000 gros "$CD"; $QOS appliquer >/dev/null 2>&1
$QOS mesurer >/dev/null 2>&1; rc=$?
M=$(python3 - <<'EOF'
import json
m = json.load(open("/var/lib/ianpf/qos-mesure.json"))
ph = {p["nom"]: p for p in m.get("phases", [])}
print(json.dumps({"repos": ph.get("repos", {}).get("mediane_ms"), "montant": ph.get("montant", {}).get("mediane_ms"),
                  "debit_montant": m.get("montant_kbit"), "debit_descendant": m.get("descendant_kbit"), "n": len(m.get("echantillons", []))}))
EOF
)
r Q15 "Mesure intégrée (latence ; débit si iperf3 présent)" "résultat écrit, latence au repos mesurée" "code $rc, $M" \
  $([ $rc = 0 ] && [ "$(j "$M" repos)" != 9999 ]; echo $?)
if [ -n "$CD" ]; then
  dm=$(j "$M" debit_montant)
  r Q16 "Débit montant mesuré à travers la QoS" "≤ 9,5 Mbit/s (plafond 9) et > 5" "$dm kbit/s" $(le "$dm" 9500 && le 5000 "$dm"; echo $?)
else
  info Q16 "Débit mesuré à travers la QoS" "non testé : iperf3 absent du banc"
fi

# ---------------------------------------------------------------- 8. désactivation et retrait sans coupure
python3 - "$CONF" <<'EOF'
import json, sys; c = json.load(open(sys.argv[1])); c["actif"] = False; json.dump(c, open(sys.argv[1], "w"))
EOF
$PC ping -n -i 0.05 -c 160 -W 1 $CIBLE > "$T/continu" 2>&1 & PG=$!
sleep 1; $QOS appliquer >/dev/null 2>&1; rc=$?; wait $PG
perdus=$(j "$(python3 $F stat-ping < "$T/continu")" perdus)
n1=$($BOX tc qdisc show dev "$WAN" | grep -Ec 'cake|clsact'); n2=$($BOX ip -br link show type ifb | grep -c ifbq)
n3=$($BOX nft list table inet ianpf_qos >/dev/null 2>&1 && echo 1 || echo 0); reste=$((n1 + n2 + n3))
r Q17 "Désactivation pendant un ping continu" "aucune coupure (≤ 1 perdu), plus de CAKE, clsact, ifb ni table" "code $rc, $perdus perdu(s), $reste reste(s)" \
  $([ $rc = 0 ] && [ "$perdus" -le 1 ] && [ "$reste" = 0 ]; echo $?)
p=$($PC ping -c 3 -W 1 $CIBLE >/dev/null 2>&1; echo $?)
r Q18 "Internet après retrait" "joignable" "$([ $p = 0 ] && echo joignable || echo coupé)" $p

echo
echo "QoS : $OK réussi(s), $KO échec(s) — détail : $OUT"
[ "$KO" = 0 ]
