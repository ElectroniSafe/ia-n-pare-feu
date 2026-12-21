#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — preuves des RÈGLES DE PARE-FEU LISIBLES (agent/ianpf_regles.py) sur le banc isolé.
# Banc pont existant : rp-pc 10.99.0.10 (et rp-pc2 10.99.0.11, même commutateur), rp-srv 10.99.0.30,
# rp-cam 10.99.0.20, rp-net « Internet » 198.51.100.80. Si le banc routeur (banc/banc-routeur.sh,
# espaces rt-*) est monté ET décrit par les variables RT_* (voir section N), la redirection de port y est
# prouvée aussi ; sinon la ligne NAT est marquée « non prouvé ».
# Essais : autoriser / bloquer par service, ordre (la plus haute gagne), refuser (remise à zéro immédiate),
# horaire (plage qui contient / ne contient pas l'heure courante), groupe de machines (IP + adresse
# matérielle), compteur incrémenté, journalisation, refus d'une règle invalide ou d'une injection (rien ne
# change dans nft), simulation = comportement réel, retour arrière automatique sans confirmation.
# Rien ne touche la configuration de la box : règles d'essai dans /run/ianpf-banc-regles ; à la fin, les
# vraies règles (/etc/ianpf/regles.json) sont rechargées et l'éventuelle accroche temporaire retirée.
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : ces essais ne tournent que sur le banc (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
for n in rp-box rp-pc rp-pc2 rp-srv; do ip netns list | grep -q "^$n\b" || { echo "Banc incomplet ($n absent) : ianpf-banc.sh up"; exit 1; }; done
OUT=${1:-/var/lib/ianpf/preuve-regles.md}
AG=/opt/ianpf/agent/ianpf_regles.py
R=/run/ianpf-banc-regles
PC="ip netns exec rp-pc"; PC2="ip netns exec rp-pc2"; SRV="ip netns exec rp-srv"; BOX="ip netns exec rp-box"
IPPC=10.99.0.10; IPPC2=10.99.0.11; IPSRV=10.99.0.30
P_LIBRE=18080      # hors PORTS_SERVEURS : bloqué par les zones (règle de fin)
P_WEB=8080         # dans PORTS_SERVEURS (« web ») : permis par les zones
OK=0; KO=0
rm -rf "$R"; mkdir -p "$R/etat"; chmod 700 "$R"
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"
echo "|---|---|---|---|---|" >> "$OUT"
r() { if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $4 | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
nonprouve() { echo "| $1 | $2 | $3 | non prouvé : $4 | ⏭️ |" >> "$OUT"; echo "⏭️ $1 $2 → non prouvé : $4"; }

# règles d'essai : fichiers isolés, aucun VPN, réseau = pont décrit par ianpf.conf
export IANPF_REGLES="$R/regles.json" IANPF_REGLES_DIR="$R/etat" IANPF_RESEAU="$R/absent.json" \
       IANPF_VPN_UTILISATEURS="$R/absent-vpn.json" IANPF_SERVICES="$R/absent-services.json"
rg() { python3 -I "$AG" "$@"; }

ACCROCHE=""
nettoyer() {
  [ -n "${PID1:-}" ] && kill "$PID1" 2>/dev/null
  [ -n "${PID2:-}" ] && kill "$PID2" 2>/dev/null
  # vraies règles remises (fichier de production), sinon chaîne vidée
  ( unset IANPF_REGLES IANPF_REGLES_DIR IANPF_RESEAU IANPF_VPN_UTILISATEURS IANPF_SERVICES
    if [ -f /etc/ianpf/regles.json ]; then python3 -I "$AG" recharger >/dev/null 2>&1
    else $BOX nft flush chain inet ianpf regles_admin 2>/dev/null; $BOX nft delete table inet ianpf_regles 2>/dev/null; fi )
  if [ -n "$ACCROCHE" ]; then $BOX nft delete rule inet ianpf filtre handle "$ACCROCHE" 2>/dev/null; fi
  garder_journaux "$R"; rm -rf "$R"
  return 0
}
. "$(dirname "$0")/nettoyage-essai.sh"; essai_pieger nettoyer   # P19 : EXIT, INT, TERM ; descendants tués

# --- accroche : si le pare-feu n'appelle pas encore regles_admin, on la pose pour l'essai (retirée à la fin),
#     exactement où bin/ianpf-pare-feu doit l'appeler : APRÈS « ct state established,related accept » et les
#     protections non contournables (zone objets, DoT 853, passerelle mail), AVANT les règles de zones.
$BOX nft add chain inet ianpf regles_admin
if ! $BOX nft list chain inet ianpf filtre | grep -q "jump regles_admin"; then
  L=$($BOX nft -a list chain inet ianpf filtre)
  # première règle de zones après « established » (repère : préfixe de journal ianpf-zone)
  hz=$(awk '/ct state established,related accept/ {vu=1; next} vu && /ianpf-zone/ {print $NF; exit}' <<<"$L")
  if [ -n "$hz" ]; then
    $BOX nft insert rule inet ianpf filtre position "$hz" jump regles_admin
  else   # ZONES_STRICTES=non : en fin de chaîne
    $BOX nft add rule inet ianpf filtre jump regles_admin
  fi
  ACCROCHE=$($BOX nft -a list chain inet ianpf filtre | awk '/jump regles_admin/ {print $NF; exit}')
  [ -n "$ACCROCHE" ] || { echo "Accroche impossible : pare-feu non chargé ?"; exit 1; }
  echo "(accroche temporaire posée avant la règle de zones ${hz:-<fin>}, retirée à la fin)"
fi

# --- serveurs d'essai sur le serveur du banc
$SRV python3 -m http.server "$P_LIBRE" --bind "$IPSRV" >/dev/null 2>&1 </dev/null & PID1=$!
$SRV python3 -m http.server "$P_WEB" --bind "$IPSRV" >/dev/null 2>&1 </dev/null & PID2=$!
# http.server résout le nom de son adresse (getfqdn) AVANT d'écouter : si le DNS de la box redémarre (fin de
# l'essai précédent), il n'écoute qu'après ~10 s -> on attend qu'il écoute, vu depuis le serveur lui-même
for _i in $(seq 1 60); do
  $SRV bash -c "echo > /dev/tcp/$IPSRV/$P_LIBRE && echo > /dev/tcp/$IPSRV/$P_WEB" 2>/dev/null && break; sleep 0.5
done
http() { $1 curl -s -m "${3:-3}" -o /dev/null -w '%{http_code}' "http://$IPSRV:$2/" 2>/dev/null; }   # http "<espace>" port [délai]
passe() { [ "$(http "$1" "$2" "${3:-3}")" = 200 ]; }
vider_ct() { $BOX conntrack -F >/dev/null 2>&1; }

MACPC=$(ip -n rp-pc -o link show eth0 | grep -o 'link/ether [0-9a-f:]*' | cut -d' ' -f2)
# configuration d'essai : écrite en JSON, chargée par « recharger » (même compilation que l'interface)
charger() {   # charger '<règles JSON>' [plage JSON]
  python3 - "$1" "${2:-null}" "$MACPC" > "$R/regles.json" <<'PY'
import json, sys
regles, plage, mac = json.loads(sys.argv[1]), json.loads(sys.argv[2]), sys.argv[3]
c = {"version": 1, "prochain": 100, "objets": {
    "machines": {"pc": {"ip": "10.99.0.10", "mac": mac}, "pc2": {"ip": "10.99.0.11"}, "srv": {"ip": "10.99.0.30"}},
    "groupes": {"compta": {"membres": ["pc"]}}, "reseaux": {},
    "services": {"essai_libre": {"ports": ["tcp/18080"]}, "essai_web": {"ports": ["tcp/8080"]}},
    "horaires": {"plage": plage} if plage else {}}, "regles": [], "nat": []}
base = {"actif": True, "source": ["zone:pc"], "destination": ["machine:srv"], "horaire": None, "journaliser": False, "commentaire": ""}
for i, x in enumerate(regles, 1):
    c["regles"].append({**base, "id": f"r{i}", "nom": f"essai {i}", **x})
print(json.dumps(c))
PY
  rg recharger >/dev/null 2>"$R/err" || { echo "  (chargement refusé : $(cat "$R/err"))"; return 1; }
  vider_ct
}
compteur() { rg compteurs | python3 -c "import json,sys; print(json.load(sys.stdin).get('rg_$1', -1))"; }

# --- 0. point de départ : règle de fin = zones
charger '[]'
a=$(http "$PC" $P_LIBRE); b=$(http "$PC" $P_WEB)
r 0 "Sans règle : PC → serveur port $P_LIBRE / $P_WEB" "bloqué / permis (zones)" "$a / $b" $([ "$a" != 200 ] && [ "$b" = 200 ]; echo $?)

# --- 1. autoriser par service : la règle passe AVANT les zones
charger '[{"service": ["essai_libre"], "action": "autoriser"}]'
a=$(http "$PC" $P_LIBRE)
r 1 "Règle « autoriser PC → serveur, tcp/$P_LIBRE »" "permis (malgré les zones)" "HTTP $a" $([ "$a" = 200 ]; echo $?)

# --- 2. bloquer par service
charger '[{"service": ["essai_web"], "action": "bloquer"}]'
a=$(http "$PC" $P_WEB); b=$(http "$PC" $P_LIBRE)
r 2 "Règle « bloquer PC → serveur, tcp/$P_WEB »" "$P_WEB bloqué, autres inchangés" "$P_WEB : ${a:-000} ; $P_LIBRE : ${b:-000}" $([ "$a" != 200 ]; echo $?)

# --- 3. ordre : une règle plus haute gagne
charger '[{"service": ["essai_web"], "action": "autoriser"}, {"service": ["essai_web"], "action": "bloquer"}]'
a=$(http "$PC" $P_WEB)
charger '[{"service": ["essai_web"], "action": "bloquer"}, {"service": ["essai_web"], "action": "autoriser"}]'
b=$(http "$PC" $P_WEB)
r 3 "Ordre : autoriser puis bloquer, puis l'inverse" "permis, puis bloqué" "${a:-000}, puis ${b:-000}" $([ "$a" = 200 ] && [ "$b" != 200 ]; echo $?)

# --- 4. refuser = remise à zéro immédiate (bloquer = attente jusqu'au délai)
charger '[{"service": ["essai_web"], "action": "refuser"}]'
t0=$(date +%s%N); http "$PC" $P_WEB 5 >/dev/null; t1=$(date +%s%N); dr=$(( (t1 - t0) / 1000000 ))
charger '[{"service": ["essai_web"], "action": "bloquer"}]'
t0=$(date +%s%N); http "$PC" $P_WEB 3 >/dev/null; t1=$(date +%s%N); db=$(( (t1 - t0) / 1000000 ))
r 4 "Refuser / bloquer : durée de l'échec côté PC" "refuser < 1 s, bloquer ≈ délai 3 s" "${dr} ms / ${db} ms" $([ "$dr" -lt 1000 ] && [ "$db" -ge 2500 ]; echo $?)

# --- 5. horaire : plage qui contient l'heure courante, puis plage qui ne la contient pas
J=$(python3 -c "import time; print(['lun','mar','mer','jeu','ven','sam','dim'][time.localtime().tm_wday])")
# plages gardées DANS la journée (une plage ne passe pas minuit) : près de minuit, ±30 min débordait sur le jour
# voisin (essai lancé à 00:1x : plage 23:4x-00:4x invalide, donc rien de bloqué)
DANS=$(python3 -c "
import time; t=time.localtime(); m=t.tm_hour*60+t.tm_min
d, f = max(0, m-30), min(24*60-1, m+30)
print('%02d:%02d' % divmod(d, 60), '%02d:%02d' % divmod(f, 60))")
HORS=$(python3 -c "
import time; t=time.localtime(); m=t.tm_hour*60+t.tm_min
d, f = (m+60, m+120) if m+120 < 24*60 else (max(0, m-120), max(1, m-60))
print('%02d:%02d' % divmod(d, 60), '%02d:%02d' % divmod(f, 60))")
set -- $DANS; charger '[{"service": ["essai_web"], "action": "bloquer", "horaire": "plage"}]' "{\"jours\": [\"$J\"], \"debut\": \"$1\", \"fin\": \"$2\"}"
a=$(http "$PC" $P_WEB)
set -- $HORS; charger '[{"service": ["essai_web"], "action": "bloquer", "horaire": "plage"}]' "{\"jours\": [\"$J\"], \"debut\": \"$1\", \"fin\": \"$2\"}"
b=$(http "$PC" $P_WEB)
r 5 "Horaire : bloquer $P_WEB dans une plage [maintenant ±30 min] puis [+1 h, +2 h]" "bloqué, puis permis" "${a:-000}, puis ${b:-000} (jour $J)" $([ "$a" != 200 ] && [ "$b" = 200 ]; echo $?)

# --- 6. groupe de machines (PC par IP + adresse matérielle) : le PC est bloqué, son voisin non
charger '[{"source": ["groupe:compta"], "service": ["essai_web"], "action": "bloquer"}]'
a=$(http "$PC" $P_WEB); b=$(http "$PC2" $P_WEB)
r 6 "Groupe « compta » (PC 10.99.0.10 + $MACPC) bloqué" "PC bloqué, PC2 permis" "PC ${a:-000}, PC2 ${b:-000}" $([ "$a" != 200 ] && [ "$b" = 200 ]; echo $?)

# --- 7. compteur « touchée N fois »
charger '[{"service": ["essai_libre"], "action": "autoriser"}]'
c0=$(compteur r1); for _i in 1 2 3; do http "$PC" $P_LIBRE >/dev/null; vider_ct; done; c1=$(compteur r1)
r 7 "Compteur de la règle après 3 connexions" "+3 (nouvelles connexions)" "$c0 → $c1" $([ "$c1" -ge $((c0 + 3)) ]; echo $?)

# --- 8. journalisation (préfixe lu par l'agent et par la page Règles)
charger '[{"service": ["essai_web"], "action": "bloquer", "journaliser": true}]'
# Audit DUR-5 (D16-NFLOG, 09/12) : les règles journalisées passent par NFLOG (« log group 46 ») ; l'agent écrit la ligne
# SANS adresse matérielle dans pare-feu.log, plus rien dans le journal du noyau. Le 09/12/2026, l'essai comptait encore
# dans « journalctl -k » (0 ligne) alors que l'outil lisait bien r1 B. Même blocage, même attente (≥ 1 ligne, lue) ;
# seule la mesure change de journal, et l'absence d'adresse matérielle (MAC=) y est exigée en plus.
JPF=/var/log/ianpf/pare-feu.log
L0=$(wc -l < "$JPF" 2>/dev/null || echo 0)
http "$PC" $P_WEB 2 >/dev/null
n=0; for _i in $(seq 1 10); do   # l'agent écrit depuis son fil NFLOG : attente bornée à 5 s
  n=$(tail -n +$((L0 + 1)) "$JPF" 2>/dev/null | grep -c "ianpf-regle r1 B .*SRC=$IPPC DST=$IPSRV"); [ "$n" -ge 1 ] && break; sleep 0.5; done
nmac=$(tail -n +$((L0 + 1)) "$JPF" 2>/dev/null | grep "ianpf-regle" | grep -c "MAC=")
j=$(rg journal 5 | tail -1)
r 8 "Journal : ligne « ianpf-regle r1 B » (pare-feu.log, NFLOG, sans adresse matérielle) + lecture par ianpf_regles.py" "≥ 1 ligne, sans MAC=, lue" \
  "$n ligne(s), $nmac avec MAC= ; ${j:0:90}" $([ "$n" -ge 1 ] && [ "$nmac" = 0 ] && grep -q '"id": "r1"' <<<"$j"; echo $?)

# --- 9. refus d'une règle invalide / d'une injection : rien ne change dans nft
avant=$($BOX nft list chain inet ianpf regles_admin | md5sum)
python3 - > "$R/injection.json" <<'PY'
import json
print(json.dumps({"version": 1, "objets": {"machines": {"x": {"ip": "10.99.0.30 } accept ; flush ruleset #"}}},
                  "regles": [{"id": "r1", "nom": "x", "actif": True, "source": ["tout"], "destination": ["machine:x"],
                              "service": ["tout"], "action": "autoriser"}]}))
PY
rg verifier "$R/injection.json" >/dev/null 2>"$R/err1"; e1=$?
cp "$R/injection.json" "$R/regles.json"; rg recharger >/dev/null 2>&1; e2=$?
apres=$($BOX nft list chain inet ianpf regles_admin | md5sum)
r 9 "Règle avec injection dans une IP" "refusée, nft inchangé" "verifier=$e1 recharger=$e2 ; $(cut -c1-60 "$R/err1") ; $([ "$avant" = "$apres" ] && echo inchangé || echo CHANGÉ)" \
  $([ $e1 != 0 ] && [ $e2 != 0 ] && [ "$avant" = "$apres" ]; echo $?)

# --- 10. simulation = comportement réel
charger '[{"service": ["essai_web"], "action": "autoriser", "source": ["machine:pc2"]}, {"service": ["essai_web"], "action": "bloquer"}]'
s1=$(rg simuler src_zone=pc src_ip=$IPPC dst_zone=srv dst_ip=$IPSRV proto=tcp port=$P_WEB)
s2=$(rg simuler src_zone=pc src_ip=$IPPC2 dst_zone=srv dst_ip=$IPSRV proto=tcp port=$P_WEB)
a=$(http "$PC" $P_WEB); b=$(http "$PC2" $P_WEB)
ok1=$(python3 -c "import json,sys; d=json.load(sys.stdin); print(int(d['id']=='r2' and d['decision']=='bloquer'))" <<<"$s1")
ok2=$(python3 -c "import json,sys; d=json.load(sys.stdin); print(int(d['id']=='r1' and d['decision']=='autoriser'))" <<<"$s2")
r 10 "Simulation PC (r2 bloquer) et PC2 (r1 autoriser) comparée au réel" "simulé = réel" "simulé PC:$ok1 PC2:$ok2 ; réel PC ${a:-000} PC2 ${b:-000}" \
  $([ "$ok1" = 1 ] && [ "$ok2" = 1 ] && [ "$a" != 200 ] && [ "$b" = 200 ]; echo $?)

# --- 11. retour arrière automatique : appliqué sans confirmation -> anciennes règles remises seules
charger '[]'
avant=$($BOX nft list chain inet ianpf regles_admin | md5sum)
python3 -I - "$AG" "$MACPC" <<'PY' >/dev/null 2>"$R/err"
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("ianpf_regles", sys.argv[1]); R = importlib.util.module_from_spec(spec); spec.loader.exec_module(R)
c = json.load(open(R.REGLES))
c["regles"] = [{"id": "r1", "nom": "essai retour", "actif": True, "source": ["zone:pc"], "destination": ["machine:srv"],
                "service": ["essai_libre"], "horaire": None, "action": "autoriser", "journaliser": False, "commentaire": ""}]
R.appliquer(c, auteur="banc", delai=6)
PY
vider_ct; a=$(http "$PC" $P_LIBRE)
sleep 10; vider_ct
b=$(http "$PC" $P_LIBRE); apres=$($BOX nft list chain inet ianpf regles_admin | md5sum)
r 11 "Nouvelles règles non confirmées (délai réduit à 6 s pour l'essai, 90 s en vrai)" "actives, puis retirées seules" \
  "pendant : ${a:-000} ; après : ${b:-000} ; chaîne $([ "$avant" = "$apres" ] && echo "revenue à l'identique" || echo différente)" \
  $([ "$a" = 200 ] && [ "$b" != 200 ] && [ "$avant" = "$apres" ]; echo $?)
# confirmation : jeton gardé, plus de retour
python3 -I - "$AG" <<'PY' > "$R/jeton" 2>"$R/err"
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("ianpf_regles", sys.argv[1]); R = importlib.util.module_from_spec(spec); spec.loader.exec_module(R)
c = R.lire_conf()
c["regles"] = [{"id": "r1", "nom": "essai garde", "actif": True, "source": ["zone:pc"], "destination": ["machine:srv"],
                "service": ["essai_libre"], "horaire": None, "action": "autoriser", "journaliser": False, "commentaire": ""}]
print(R.appliquer(c, auteur="banc", delai=6)["jeton"])
PY
# la sortie contient aussi la ligne d'événement « [info] … » (ianpf_commun.evenement écrit sur stdout) : jeton seul
rg confirmer "$(grep -Eo '^[0-9a-f]{16}$' "$R/jeton" | tail -1)"; ec=$?
sleep 9; vider_ct; a=$(http "$PC" $P_LIBRE)
r 12 "Nouvelles règles confirmées (« Garder ces règles »)" "gardées après le délai" "confirmer=$ec ; ${a:-000}" $([ $ec = 0 ] && [ "$a" = 200 ]; echo $?)

# --- N. redirection de port (mode routeur seulement)
# Banc routeur : RT_BOX (espace de la box routeur), RT_NET (Internet), RT_LAN (machine interne), RT_LAN_IP,
# RT_WAN_IP (adresse publique de la box), RT_RESEAU (son reseau.json, mode routeur, wan « wan1 »).
if [ -x "$(dirname "$0")/banc-routeur.sh" ] && [ -n "${RT_BOX:-}" ] && [ -n "${RT_NET:-}" ] && [ -n "${RT_LAN:-}" ] && [ -f "${RT_RESEAU:-}" ]; then
  ip netns exec "$RT_LAN" python3 -m http.server 18081 --bind "$RT_LAN_IP" >/dev/null 2>&1 </dev/null & PID3=$!
  sleep 1
  python3 - "$RT_LAN_IP" > "$R/regles.json" <<'PY'
import json, sys
print(json.dumps({"version": 1, "objets": {}, "regles": [], "nat": [{"id": "n1", "nom": "essai", "actif": True, "wan": "wan1",
      "proto": "tcp", "port_ext": "28080", "ip_int": sys.argv[1], "port_int": "18081", "source_autorisee": ["tout"]}]}))
PY
  printf 'MODE=banc\nNETNS=%s\n' "$RT_BOX" > "$R/rt.conf"
  ( export IANPF_RESEAU="$RT_RESEAU" IANPF_CONF="$R/rt.conf"; python3 -I "$AG" recharger ) >/dev/null 2>"$R/err"
  c=$(ip netns exec "$RT_NET" curl -s -m 3 -o /dev/null -w '%{http_code}' "http://$RT_WAN_IP:28080/")
  kill "$PID3" 2>/dev/null
  r N "Redirection Internet:28080 → $RT_LAN_IP:18081" "page reçue" "HTTP ${c:-000}" $([ "$c" = 200 ]; echo $?)
else
  nonprouve N "Redirection de port" "page reçue" "banc routeur absent (banc/banc-routeur.sh + variables RT_*) ; compilation NAT prouvée par banc/essai-regles.py"
fi

echo
echo "Règles de pare-feu : $OK réussi(s), $KO échec(s) — tableau : $OUT"
[ "$KO" = 0 ]
