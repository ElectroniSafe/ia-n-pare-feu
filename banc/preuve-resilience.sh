#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — preuve d'INDÉPENDANCE vis-à-vis des serveurs d'ElectroniSafe, sur le banc isolé UNIQUEMENT.
#   sudo banc/preuve-resilience.sh [fichier-resultat.md]      (lancé depuis le dépôt)
# Le portail (faux, dans l'« Internet » simulé rp-net) est mis successivement :
#   A. en trou noir (paquets jetés)   B. lent (30 s avant de répondre)   B2. au goutte-à-goutte
#   C. en erreur 500 en boucle        D. en 429 « Retry-After: 3600 » en boucle
# et le serveur de statistiques ne répond plus (S) ; enfin les sources de mise à jour sont en panne ou
# piégées (M). Pendant chaque panne on vérifie que la box reste saine : services actifs, isolement d'une
# machine qui fonctionne, DNS filtré qui répond en moins de 200 ms, interface qui répond ; et qu'aucune file
# ne grossit sans limite, qu'aucun processus ne reste bloqué, que les journaux ne sont pas inondés.
# Le connecteur portail tourne dans rp-box (comme en production) depuis le code du DÉPÔT ($SRC/agent).
# Des événements de TEST (type « essai-resilience ») sont ajoutés au journal du banc.
# /var/lib/ianpf/stats/stats.json et stats-envoyes.jsonl sont sauvegardés puis remis tels quels.
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : ces essais ne tournent que sur le banc (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
for n in rp-box rp-net rp-pc rp-pc3; do ip netns list | grep -qw "$n" || { echo "Refusé : espace réseau $n absent (banc non monté)."; exit 1; }; done
SRC=$(cd "$(dirname "$0")/.." && pwd -P)
AGENT=$SRC/agent/ianpf_portail.py; STATS=$SRC/agent/ianpf_stats.py; FAUX=$SRC/banc/faux-portail.py
for f in "$AGENT" "$STATS" "$FAUX" "$SRC/bin/ianpf-maj" "$SRC/outils/construire-version.sh"; do
  [ -f "$f" ] || { echo "$f introuvable (lancer depuis le dépôt)."; exit 1; }
done
[ ! -e /etc/ianpf/portail.json ] || { echo "Refusé : la box est déjà reliée à un portail (délier d'abord)."; exit 1; }
OUT=${1:-/var/lib/ianpf/preuve-resilience.md}
URL=http://198.51.100.90:8090
LICENCE=ESSAI-BANC-2026-0001
T=$(mktemp -d); chmod 700 "$T"
D=$(mktemp -d /var/lib/ianpf/faux-portail.XXXXXX); chmod 700 "$D"
JOURNAL=/var/lib/ianpf/portail/envoyes.jsonl
ETATP=/var/lib/ianpf/portail/etat.json
DEPOT=/var/lib/ianpf/maj/depot
VM=9.0.0-resil
AJOUTS=""; FP=""; PP=""; DP=""; SP=""; MP=""
OK=0; KO=0
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"
echo "|---|---|---|---|---|" >> "$OUT"
r() { local v; if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $(printf '%s' "$4" | tr '|\n' '/ ' | cut -c1-260) | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
box() { ip netns exec rp-box env IANPF_PORTAIL_SANS_SYSTEMCTL=1 python3 -I "$AGENT" "$@"; }
etat() { python3 -c "import json,sys;e=json.load(open('$ETATP'));print(e.get(sys.argv[1], ''))" "$1" 2>/dev/null; }
etat_poser() {   # <clé> <valeur numérique> : remet la prochaine échéance à « maintenant » entre deux scénarios
  python3 - "$ETATP" "$@" <<'PY'
import json, sys
p = sys.argv[1]; e = json.load(open(p))
for i in range(2, len(sys.argv), 2):
    # p32n1 (18/12) : un entier reste un ENTIER (avant : echecs=0.0 posé ici ; la fusion M2 du cycle ne réécrit pas une
    # valeur égale, 0 == 0.0, et R2 lisait « 0.0 » au lieu de « 0 » -> échec sur un produit juste)
    v = sys.argv[i + 1]
    e[sys.argv[i]] = int(v) if v.lstrip("-").isdigit() else float(v)
json.dump(e, open(p, "w"))
PY
}
ajouter_ip() { ip -n rp-net -br addr show dev net0 | grep -q "$1/" || { ip -n rp-net addr add "$1/24" dev net0; AJOUTS="$AJOUTS $1"; }; }
tuer() { [ -n "$1" ] && kill "$1" 2>/dev/null; wait "$1" 2>/dev/null; }
faux_demarrer() {
  ip netns exec rp-net python3 -I "$FAUX" --ecoute 198.51.100.90 --port 8090 --dossier "$D" >/dev/null 2>&1 </dev/null &
  FP=$!
  for _ in $(seq 1 20); do ip netns exec rp-net bash -c 'echo > /dev/tcp/198.51.100.90/8090' 2>/dev/null && break; sleep 0.3; done
}
faux_arreter() { tuer "$FP"; FP=""; }
panne_demarrer() {   # <mode> : lent | goutte | 500 | 429
  ip netns exec rp-net python3 -I "$T/panne.py" 198.51.100.90 8090 "$1" >/dev/null 2>&1 </dev/null &
  PP=$!
  for _ in $(seq 1 20); do ip netns exec rp-net bash -c 'echo > /dev/tcp/198.51.100.90/8090' 2>/dev/null && break; sleep 0.3; done
}
panne_arreter() { tuer "$PP"; PP=""; }
ACC=/etc/ianpf/portail-accords.json; ACC_SAUVE=""
[ -e "$ACC" ] && { ACC_SAUVE="$T/accords.av"; cp -p "$ACC" "$ACC_SAUVE"; }
fin() {
  tuer "$DP"; tuer "$SP"; tuer "$MP"; panne_arreter
  if [ -e /etc/ianpf/portail.json ]; then
    [ -z "$FP" ] && faux_demarrer
    box delier >/dev/null 2>&1
  fi
  faux_arreter
  # accords locaux de l'administrateur remis exactement comme avant l'essai (SYS-11) ; APRÈS « delier », qui les efface
  if [ -n "$ACC_SAUVE" ]; then cp -p "$ACC_SAUVE" "$ACC"; else rm -f "$ACC"; fi
  ip netns exec rp-net nft delete table inet preuve_resilience 2>/dev/null
  for a in $AJOUTS; do ip -n rp-net addr del "$a/24" dev net0 2>/dev/null; done
  python3 -c "import sys;sys.path.insert(0,'/opt/ianpf/agent');import ianpf_commun as C;C.liberer('10.99.0.12','preuve-resilience')" >/dev/null 2>&1
  [ -f "$T/stats.json.av" ] && cp -p "$T/stats.json.av" /var/lib/ianpf/stats/stats.json
  [ -f "$T/stats-envoyes.av" ] && cp -p "$T/stats-envoyes.av" /var/lib/ianpf/stats/stats-envoyes.jsonl
  [ -f "$T/stats.absent" ] && rm -f /var/lib/ianpf/stats/stats.json
  rm -f "$DEPOT/ianpf-$VM.tar.gz" "$DEPOT/ianpf-$VM.tar.gz.sig"
  garder_journaux "$T" "$D"; rm -rf -- "$T" "$D"
}
. "$(dirname "$0")/nettoyage-essai.sh"; essai_pieger fin   # P19 : EXIT, INT, TERM ; descendants tués

# ------------------------------------------------------------------ serveur en panne (portail ou statistiques)
cat > "$T/panne.py" <<'PY'
import socket, sys, threading, time
hote, port, mode = sys.argv[1], int(sys.argv[2]), sys.argv[3]
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((hote, port))
if mode == "muet":          # écoute mais n'accepte jamais : connexion établie par le noyau, aucune réponse
    s.listen(1000)
    while True:
        time.sleep(3600)
s.listen(200)
def servir(c):
    try:
        c.settimeout(60)
        try:
            c.recv(65536)
        except OSError:
            pass
        if mode == "lent":
            time.sleep(30); c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
        elif mode == "goutte":   # un octet toutes les 3 s : jamais 10 s de silence, réponse sans fin
            for b in b"HTTP/1.1 200 OK\r\nX-Lent: " + b"a" * 100000:
                c.send(bytes([b])); time.sleep(3)
        elif mode == "500":
            c.sendall(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        elif mode == "429":
            c.sendall(b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 3600\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        elif mode == "400":
            c.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    except OSError:
        pass
    finally:
        c.close()
while True:
    c, _ = s.accept()
    threading.Thread(target=servir, args=(c,), daemon=True).start()
PY

# ------------------------------------------------------------------ contrôles de santé de la box
dns_max() {   # plus long temps de réponse (ms) sur 10 questions DNS d'un PC à travers la box
  local m=0 q
  for _ in $(seq 1 10); do
    q=$(ip netns exec rp-pc dig +tries=1 +time=1 sain.ianpf.test @10.99.0.254 2>/dev/null | sed -n 's/.*Query time: \([0-9]*\) msec.*/\1/p')
    [ -n "$q" ] || q=9999
    [ "$q" -gt "$m" ] && m=$q
  done
  echo "$m"
}
isolement_ok() {   # isole le PC3, vérifie qu'il est coupé, le libère, vérifie qu'il repasse
  local avant pendant apres
  avant=$(ip netns exec rp-pc3 ping -c3 -i0.3 -W1 10.99.0.30 >/dev/null 2>&1 && echo passe || echo coupé)
  python3 -c "import sys;sys.path.insert(0,'/opt/ianpf/agent');import ianpf_commun as C;C.isoler('10.99.0.12','msg.isolee_main','isolement-manuel',auteur='administrateur')" >/dev/null 2>&1
  sleep 1
  pendant=$(ip netns exec rp-pc3 ping -c2 -W1 10.99.0.30 >/dev/null 2>&1 && echo passe || echo coupé)
  python3 -c "import sys;sys.path.insert(0,'/opt/ianpf/agent');import ianpf_commun as C;C.liberer('10.99.0.12','preuve-resilience')" >/dev/null 2>&1
  sleep 1
  apres=$(ip netns exec rp-pc3 ping -c2 -W1 10.99.0.30 >/dev/null 2>&1 && echo passe || echo coupé)
  echo "$avant/$pendant/$apres"
}
sante_complete() {   # <nom> : santé + isolement + DNS + interface, une ligne de résultat
  local s cs dns ui iso
  s=$(/opt/ianpf/bin/ianpf-maj sante 2>&1); cs=$?
  dns=$(dns_max)
  ui=$(curl -sk -m 3 -o /dev/null -w '%{http_code} en %{time_total}s' "https://${UI_ECOUTE:-127.0.0.1}:${UI_PORT:-8443}/" 2>/dev/null)
  iso=$(isolement_ok)
  local bon=1
  [ $cs = 0 ] && [ "$dns" -lt 200 ] && [ "${ui%% *}" != 000 ] && [ -n "$ui" ] && [ "$iso" = "passe/coupé/passe" ] && bon=0
  r "$1" "$2 : box saine pendant la panne" "services actifs, isolement OK, DNS < 200 ms, interface répond" \
    "santé rc=$cs ; isolement avant/pendant/après=$iso ; DNS max=${dns} ms ; interface HTTP $ui" $bon
}
tentatives_depuis() {   # appels au portail journalisés depuis <AAAA-MM-JJTHH:MM:SS>
  python3 - "$JOURNAL" "$1" <<'PY'
import json, sys
n = 0
try:
    for l in open(sys.argv[1], encoding="utf-8"):
        try:
            if json.loads(l).get("t", "") >= sys.argv[2]:
                n += 1
        except ValueError:
            pass
except OSError:
    pass
print(n)
PY
}
bornes() {   # tailles des files et des journaux du connecteur
  local j e ev
  j=$(wc -l < "$JOURNAL" 2>/dev/null || echo 0)
  e=$(stat -c %s "$ETATP" 2>/dev/null || echo 0)
  ev=$(python3 -c "import json;print(len(json.load(open('$ETATP')).get('alertes_envoyees',[])))" 2>/dev/null)
  echo "journal envois=$j lignes, etat.json=$e o, alertes en file=$ev"
  [ "$j" -le 50 ] && [ "$e" -le 65536 ] && [ "${ev:-0}" -le 20 ]
}
scenario() {   # <id> <libellé> <durée du démon en s> : démon du connecteur pendant la panne + contrôles
  local id=$1 lib=$2 duree=$3 debut j0 tent ce cd st rss err jl
  etat_poser prochain_rapport 0 pause_jusqu 0 echecs 0
  debut=$(date +%Y-%m-%dT%H:%M:%S); j0=$(date +%s)
  # cycle forcé : doit rendre la main vite, quelle que soit la panne
  local t0=$SECONDS; timeout 120 ip netns exec rp-box env IANPF_PORTAIL_SANS_SYSTEMCTL=1 python3 -I "$AGENT" cycle >/dev/null 2>&1; ce=$?; local du=$((SECONDS - t0))
  r "${id}1" "$lib : un cycle du connecteur" "rend la main en ≤ 40 s, erreur notée, nouvelle tentative repoussée ≥ 12 min" \
    "rc=$ce durée=${du}s erreur=$(etat erreur) échecs=$(etat echecs) prochaine dans $(python3 -c "import json,time;print(int(json.load(open('$ETATP')).get('pause_jusqu',0)-time.time()))")s" \
    $([ $ce = 0 ] && [ $du -le 40 ] && [ -n "$(etat erreur)" ] && python3 -c "import json,time,sys;sys.exit(0 if json.load(open('$ETATP')).get('pause_jusqu',0)-time.time()>=720 else 1)"; echo $?)
  # démon : 3 tours de boucle au moins ; il ne doit PAS marteler le portail
  etat_poser prochain_rapport 0 pause_jusqu 0 echecs 0
  sleep 1.1; local d2; d2=$(date +%Y-%m-%dT%H:%M:%S)   # le cycle forcé ci-dessus n'est pas compté
  ip netns exec rp-box env IANPF_PORTAIL_SANS_SYSTEMCTL=1 python3 -I "$AGENT" demon >/dev/null 2>"$T/demon-$id.err" </dev/null &
  DP=$!
  sleep 5
  sante_complete "${id}2" "$lib"
  sleep $((duree - 5 > 0 ? duree - 5 : 1))
  st=$(ps -o stat= -p "$DP" 2>/dev/null | tr -d ' '); rss=$(ps -o rss= -p "$DP" 2>/dev/null | tr -d ' ')
  tuer "$DP"; DP=""
  tent=$(tentatives_depuis "$d2"); err=$(stat -c %s "$T/demon-$id.err" 2>/dev/null || echo 0)
  r "${id}3" "$lib : démon ${duree} s (≈ $((duree / 30 + 1)) tours de boucle), alertes critiques en attente" \
    "≤ 2 appels au portail, processus vivant et pas en attente disque (D), mémoire < 96 Mo, stderr < 1 ko" \
    "appels=$tent état processus=${st:-mort} mémoire=${rss:-?} ko stderr=${err} o" \
    $([ "$tent" -le 2 ] && [ -n "$st" ] && [[ $st != D* ]] && [ "${rss:-999999}" -lt 98304 ] && [ "$err" -lt 1024 ]; echo $?)
  local b; b=$(bornes); local cb=$?
  jl=$(journalctl --since "@$j0" --no-pager -q 2>/dev/null | grep -ci 'portail')
  ev=$(python3 - "$j0" <<'PY2'
import json, sys
n = 0
for l in open("/var/lib/ianpf/evenements.jsonl", "rb"):
    try:
        e = json.loads(l)
    except ValueError:
        continue
    n += e.get("ts", 0) >= float(sys.argv[1]) and e.get("type") == "portail"
print(n)
PY2
)
  r "${id}4" "$lib : files et journaux" "journal des envois ≤ 50 lignes, état ≤ 64 ko, ≤ 20 alertes en file ; < 10 lignes « portail » au journal système et au journal de la box" \
    "$b ; journal système=$jl lignes, journal de la box=${ev:-?} événements" $([ $cb = 0 ] && [ "$jl" -lt 10 ] && [ "${ev:-99}" -lt 10 ]; echo $?)
}

# ================================================================== R0 : état de départ
# juste après une installation, Unbound recharge ses zones (~15 s) : attendre qu'il réponde (90 s au plus)
for _ in $(seq 1 90); do ip netns exec rp-pc dig +tries=1 +time=1 sain.ianpf.test @10.99.0.254 2>/dev/null | grep -q 'Query time' && break; sleep 1; done
sante_complete R0 "Avant toute panne"

# ================================================================== portail : liaison avec le faux portail sain
ajouter_ip 198.51.100.90
ip netns exec rp-net nft -f - <<'NFT'
table inet preuve_resilience {
  chain entree { type filter hook input priority -10; policy accept; }
}
NFT
faux_demarrer
printf '%s' '{"options":{"maj_auto":false,"sauvegarde":true,"alertes":true}}' > "$D/mode.json"
m=$(printf '%s\n%s\n' "$LICENCE" "$URL" | box relier 2>&1); c=$?
r R1 "Liaison au faux portail (alertes + sauvegarde activées)" "relié" "rc=$c $(printf '%s' "$m" | grep -v '^CODE=' | head -1)" $c
# Audit SYS-11 : une option du portail n'agit que si l'administrateur l'a ACCEPTÉE sur la box. Passage 10 : R2 à
# « alertes reçues=0 » car l'essai ne l'acceptait jamais (preuve-portail P6a prouve le refus sans accord). Accord donné
# par le MÊME code que le bouton de l'interface, AVANT les alertes en attente ; R2 garde la même attente (1 à 20).
acc=$(python3 -I - <<PY 2>&1 | tail -1
import sys; sys.path.insert(0, "$SRC/agent"); import ianpf_action as A
A.a_portail({"op": "accord", "option": "alertes", "accepter": True}); print("ok")
PY
)
r R1b "Accord local de l'administrateur pour l'option « alertes » (même code que le bouton)" "ok" "$acc" $([ "$acc" = ok ]; echo $?)
box cycle >/dev/null 2>&1
faux_arreter
# alertes critiques de test qui vont attendre pendant les pannes (file bornée : 1 h, 20 au plus)
python3 -I - >/dev/null 2>&1 <<PY
import sys; sys.path.insert(0, "$SRC/agent"); import ianpf_commun as C
for i in range(60):
    C.evenement("critique", "essai-resilience", "10.99.0.12", "msg.preuve_portail", auteur="preuve-resilience", n=str(i))
PY

# ================================================================== A : trou noir
ip netns exec rp-net nft add rule inet preuve_resilience entree ip daddr 198.51.100.90 tcp dport 8090 drop
scenario A "Portail en trou noir" 95
ip netns exec rp-net nft flush chain inet preuve_resilience entree

# ================================================================== B : lent (30 s) puis goutte-à-goutte
panne_demarrer lent;   scenario B "Portail lent (30 s avant réponse)" 95;  panne_arreter
panne_demarrer goutte; scenario G "Portail au goutte-à-goutte (1 octet / 3 s)" 95; panne_arreter

# ================================================================== C / D : 500 et 429 en boucle
panne_demarrer 500;    scenario C "Portail en erreur 500 en boucle" 95; panne_arreter
panne_demarrer 429
etat_poser prochain_rapport 0 pause_jusqu 0 echecs 0
box cycle >/dev/null 2>&1
p=$(python3 -c "import json,time;print(int(json.load(open('$ETATP')).get('pause_jusqu',0)-time.time()))")
r D0 "Portail 429 « Retry-After: 3600 »" "consigne respectée : prochaine tentative ≥ 48 min (3600 s − 20 %)" "prochaine dans ${p}s, erreur=$(etat erreur)" $([ "$p" -ge 2880 ]; echo $?)
scenario D "Portail en 429 en boucle" 65
panne_arreter

# ================================================================== retour du portail : rattrapage borné
faux_demarrer
etat_poser prochain_rapport 0 pause_jusqu 0 echecs 0
box cycle >/dev/null 2>&1; c=$?
na=$(grep -c '"essai-resilience"' "$D/alertes.jsonl" 2>/dev/null); na=${na:-0}
r R2 "Retour du portail après les pannes (60 alertes critiques en attente)" "rapport OK, échecs remis à 0, entre 1 et 20 alertes envoyées (file bornée)" \
  "rc=$c erreur=[$(etat erreur)] échecs=$(etat echecs) alertes reçues=$na" $([ $c = 0 ] && [ -z "$(etat erreur)" ] && python3 -c "import sys;sys.exit(0 if float(sys.argv[1]) == 0 else 1)" "$(etat echecs)" 2>/dev/null && [ "$na" -ge 1 ] && [ "$na" -le 20 ]; echo $?)
box delier >/dev/null 2>&1
faux_arreter

# ================================================================== S : serveur de statistiques muet / lent / 400
[ -f /var/lib/ianpf/stats/stats.json ] && cp -p /var/lib/ianpf/stats/stats.json "$T/stats.json.av" || touch "$T/stats.absent"
[ -f /var/lib/ianpf/stats/stats-envoyes.jsonl ] && cp -p /var/lib/ianpf/stats/stats-envoyes.jsonl "$T/stats-envoyes.av"
grep -v '^STATS_\(URL\|ANONYMES\|CHOIX\)=' /etc/ianpf/ianpf.conf > "$T/stats.conf"
# D-STATS-1 : l'accord de l'administrateur est daté (STATS_CHOIX), sinon rien ne part (seule la mise en place change)
printf 'STATS_ANONYMES=oui\nSTATS_CHOIX=2026-12-09T00:00:00\nSTATS_URL=http://127.0.0.1:8092/api/ianpf/stats/v1\n' >> "$T/stats.conf"
stats_essai() {   # <mode> <id> <libellé> <attendu> <max s> <essais attendus>
  rm -f /var/lib/ianpf/stats/stats.json
  python3 -I "$T/panne.py" 127.0.0.1 8092 "$1" >/dev/null 2>&1 </dev/null & SP=$!; sleep 0.5
  local res du n debut t0
  sleep 1.1; debut=$(date '+%Y-%m-%d %H:%M:%S'); t0=$SECONDS   # l'essai précédent n'est pas compté
  res=$(timeout 300 env IANPF_CONF="$T/stats.conf" IANPF_STATS_ESSAI=1 IANPF_STATS_PAUSES="2-3,2-3" python3 -I "$STATS" quotidien 2>&1); du=$((SECONDS - t0))
  tuer "$SP"; SP=""
  n=$(python3 - "$debut" <<'PY2'
import json, sys
n = 0
for l in open("/var/lib/ianpf/stats/stats-envoyes.jsonl", encoding="utf-8"):
    try:
        e = json.loads(l)
    except ValueError:
        continue
    if e.get("t", "") >= sys.argv[1] and str(e.get("resultat", "")).startswith("non envoy"):
        n += 1
print(n)
PY2
)
  r "$2" "$3" "$4" "durée=${du}s essais=$n ; $res" $([ $du -le "$5" ] && [ "$n" = "$6" ] && [[ $res == *"non envoyé"* ]]; echo $?)
}
stats_essai muet   S1 "Statistiques : serveur muet (connexion acceptée, aucune réponse)" "3 essais espacés, ≤ 20 s chacun, puis abandon jusqu'au lendemain" 75 3
stats_essai goutte S2 "Statistiques : serveur au goutte-à-goutte" "chaque envoi coupé à 20 s, 3 essais, abandon" 75 3
stats_essai 400    S3 "Statistiques : serveur qui refuse (400)" "1 seul essai (refus définitif : pas d'insistance)" 15 1
sante_complete S4 "Après les pannes du serveur de statistiques"

# ================================================================== M : sources de mise à jour en panne ou piégées
for a in 198.51.100.92 198.51.100.93 198.51.100.94; do ajouter_ip "$a"; done
mkdir -p "$T/m/ca" "$T/m/s93" "$T/m/s94"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$T/m/ca/ca.key" -out "$T/m/ca/ca.pem" -days 1 -subj "/CN=CA banc resilience" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$T/m/srv.key" -out "$T/m/srv.csr" -subj "/CN=miroirs banc" 2>/dev/null
printf 'subjectAltName=IP:198.51.100.92,IP:198.51.100.93,IP:198.51.100.94\n' > "$T/m/ext"
openssl x509 -req -in "$T/m/srv.csr" -CA "$T/m/ca/ca.pem" -CAkey "$T/m/ca/ca.key" -CAcreateserial -out "$T/m/srv.pem" -days 1 -extfile "$T/m/ext" 2>/dev/null
# version d'essai signée par une clé d'ESSAI jetable (la vraie clé de la box n'est pas touchée)
openssl genpkey -algorithm ED25519 -out "$T/m/a.pem" 2>/dev/null; openssl pkey -in "$T/m/a.pem" -pubout -out "$T/m/a.pub"
openssl genpkey -algorithm ED25519 -out "$T/m/b.pem" 2>/dev/null
mkdir -p "$T/src"
cp -r "$SRC"/bin "$SRC"/agent "$SRC"/ui "$SRC"/banc "$SRC"/regles "$SRC"/etc "$SRC"/outils "$SRC"/docs "$SRC"/postes "$SRC"/assistance "$T/src"/   # 18/12 : + assistance/ (exigée par la porte) ; passage 30 : agent Windows lu par les contrôles (revue de sécurité 2, 27)
cp "$SRC"/LICENCE "$SRC"/COPYING "$SRC"/install.sh "$SRC"/README.md "$SRC"/README.en.md "$T/src"/; echo "$VM" > "$T/src/VERSION"   # passage 30 : README lu par essai-arbre-signe (revue de sécurité 1)
find "$T/src" -name __pycache__ -prune -exec rm -rf {} + 2>/dev/null
find "$T/src" -name '*.bak_*' -delete 2>/dev/null
find "$T/src" -type f \( -name '*.sh' -o -path '*/bin/*' \) -exec sed -i 's/\r$//' {} +
# Passage 12 M1 (10/12/2026) : refus de la porte illisible après la série ($T effacé, 3 dernières lignes seulement).
# Journal COMPLET (construction + sortie de chaque contrôle) toujours copié dans le dossier de la série ; en cas
# d'échec, l'arbre de construction y est gardé aussi, avec l'étape en échec et son code (rien n'est effacé).
M1_DOSSIER=$(dirname "$OUT")/m1-construction; mkdir -p "$M1_DOSSIER"
# P15B-SORTIE (10/12/2026) : au passage 15 bis, cette porte (essais du produit lancés en root sur l'HÔTE) a fait
# résoudre 21 noms réels, dont le portail, par le résolveur de l'hôte. La porte n'a besoin d'AUCUN réseau : elle
# tourne dans un espace réseau VIDE (boucle locale seule) ; aucun nom réel ne peut y être résolu, rien ne peut sortir.
# p32n1 (batterie du 17/12) : sur la box INSTALLÉE, la porte voyait la vraie box (écritures du produit en marche, ex.
# vpn/pairs.json toutes les 30 s, imputées à ses essais par la garde ; essais qui refusent une « vraie box »). Même
# isolement que essai-maj-chaine (3127133) : espace de montage privé, dossiers de la box masqués par des tmpfs vides ;
# MODE=banc pris d'un fichier de construction à part (comme essai-maj-chaine), jamais de /etc/ianpf.
BOITE_MASQUEE=(unshare -m --propagation private sh -c 'for d in /etc/ianpf /opt/ianpf /var/lib/ianpf /var/log/ianpf /run/ianpf /var/lib/ianpf-adapter /var/lib/ianpf-restauration; do
  [ -d "$d" ] || continue; mount -t tmpfs -o mode=755 porte-isolee "$d" || { echo "isolement de la box impossible ($d) : porte NON jouée" >&2; exit 98; }; done; exec "$@"' boite-masquee)
printf 'MODE=banc\n' > "$T/m/conf-construction"
SOURCE_DATE_EPOCH=$(date -d '2026-01-01 00:00:00 UTC' +%s) IANPF_CONSTRUCTION_JOURNAL="$T/m/controles.log" IANPF_CONF="$T/m/conf-construction" "${BOITE_MASQUEE[@]}" unshare -n sh -c 'ip link set lo up 2>/dev/null; exec "$@"' sans-reseau bash "$T/src/outils/construire-version.sh" "$VM" "$T/m/a.pem" "$T/m/bonne" --cle-essai > "$T/m/construction.log" 2>&1
M1_RC=$?
cp "$T/m/construction.log" "$M1_DOSSIER/construction.log" 2>/dev/null
cp "$T/m/controles.log" "$M1_DOSSIER/controles.log" 2>/dev/null
if [ "$M1_RC" != 0 ] || [ ! -s "$T/m/bonne/ianpf-$VM.tar.gz" ]; then
  cp -a "$T/src" "$M1_DOSSIER/arbre" 2>/dev/null
  { echo "code de retour : $M1_RC"; grep -a '^REFUS ÉTAPE' "$T/m/construction.log" || echo "étape : (aucune ligne « REFUS ÉTAPE »)"; } > "$M1_DOSSIER/echec.txt"
fi
if [ -s "$T/m/bonne/ianpf-$VM.tar.gz" ]; then
  cp "$T/m/bonne/ianpf-$VM.tar.gz" "$T/m/bonne/ianpf-$VM.tar.gz.sig" "$T/m/s94/"; echo "$VM" > "$T/m/s94/DERNIERE"
  cp "$T/m/bonne/ianpf-$VM.tar.gz" "$T/m/s93/"
  openssl pkeyutl -sign -inkey "$T/m/b.pem" -rawin -in "$T/m/s93/ianpf-$VM.tar.gz" -out "$T/m/s93/ianpf-$VM.tar.gz.sig"   # signée par un ATTAQUANT
  echo "9.9.9" > "$T/m/s93/DERNIERE"   # annonce une version qui n'existe pas
  cat > "$T/m/https.py" <<'PY'
import functools, http.server, ssl, sys, threading
cert, cle = sys.argv[1], sys.argv[2]
def lancer(ip, dossier):
    h = functools.partial(http.server.SimpleHTTPRequestHandler, directory=dossier)
    h.log_message = lambda *a: None
    s = http.server.ThreadingHTTPServer((ip, 8443), h)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert, cle)
    s.socket = ctx.wrap_socket(s.socket, server_side=True)
    threading.Thread(target=s.serve_forever, daemon=True).start()
for i in range(3, len(sys.argv), 2):
    lancer(sys.argv[i], sys.argv[i + 1])
threading.Event().wait()
PY
  ip netns exec rp-net python3 -I "$T/m/https.py" "$T/m/srv.pem" "$T/m/srv.key" 198.51.100.93 "$T/m/s93" 198.51.100.94 "$T/m/s94" >/dev/null 2>&1 </dev/null &
  MP=$!; sleep 1
  ip netns exec rp-net nft add rule inet preuve_resilience entree ip daddr 198.51.100.92 drop   # MAJ_URL en trou noir
  printf 'MAJ_URL=https://198.51.100.92:8443\nMAJ_MIROIRS=https://198.51.100.93:8443 https://198.51.100.94:8443\nMAJ_SOURCES_PUBLIQUES=non\n' > "$T/m/maj.conf"
  rm -f "$DEPOT/ianpf-$VM.tar.gz" "$DEPOT/ianpf-$VM.tar.gz.sig"
  t0=$SECONDS
  sortie=$(ip netns exec rp-box env IANPF_CONF="$T/m/maj.conf" IANPF_MAJ_CLE="$T/m/a.pub" IANPF_MAJ_CLE_SECOURS=/nonexistent CURL_CA_BUNDLE="$T/m/ca/ca.pem" \
           timeout 600 bash "$T/src/bin/ianpf-maj" telecharger 2>&1); c=$?; du=$((SECONDS - t0))
  source=$(printf '%s' "$sortie" | sed -n 's/.*(source : \([^)]*\)).*/\1/p' | head -1)
  refusee=$(printf '%s' "$sortie" | grep -c 'REFUSÉE')
  r M1 "Mises à jour : MAJ_URL en trou noir, miroir 1 piégé (annonce 9.9.9 inexistante + archive signée par un attaquant), miroir 2 sain" \
    "version $VM prise sur le miroir sain, archive piégée refusée, < 3 min" \
    "rc=$c durée=${du}s source=${source:-aucune} refus signature=$refusee déposée=$([ -s "$DEPOT/ianpf-$VM.tar.gz" ] && echo oui || echo non)" \
    $([ $c = 0 ] && [ "$source" = miroir ] && [ "$refusee" -ge 1 ] && [ -s "$DEPOT/ianpf-$VM.tar.gz" ] && [ $du -le 180 ]; echo $?)
  rm -f "$DEPOT/ianpf-$VM.tar.gz" "$DEPOT/ianpf-$VM.tar.gz.sig"
  tuer "$MP"; MP=""
  ip netns exec rp-net nft add rule inet preuve_resilience entree ip daddr 198.51.100.93 drop
  ip netns exec rp-net nft add rule inet preuve_resilience entree ip daddr 198.51.100.94 drop
  t0=$SECONDS
  sortie=$(ip netns exec rp-box env IANPF_CONF="$T/m/maj.conf" IANPF_MAJ_CLE="$T/m/a.pub" CURL_CA_BUNDLE="$T/m/ca/ca.pem" \
           timeout 600 bash "$T/src/bin/ianpf-maj" telecharger 2>&1); c=$?; du=$((SECONDS - t0))
  r M2 "Mises à jour : toutes les sources en trou noir" "abandon propre (code 4) en < 2 min, rien d'installé, box saine" \
    "rc=$c durée=${du}s ; $(printf '%s' "$sortie" | tail -1)" $([ $c = 4 ] && [ $du -le 120 ] && /opt/ianpf/bin/ianpf-maj sante >/dev/null 2>&1; echo $?)
else
  r M1 "Mises à jour : construction de la version d'essai" "construite" "code $M1_RC ; $(grep -a -m1 '^REFUS ÉTAPE' "$T/m/construction.log" || tail -1 "$T/m/construction.log") ; journal complet : m1-construction/" 1
fi
printf 'MAJ_URL=\n' > "$T/m/defaut.conf"
src=$(IANPF_CONF="$T/m/defaut.conf" bash "$T/src/bin/ianpf-maj" sources 2>&1 | cut -d'|' -f1 | tr '\n' ' ')
portail=$(IANPF_CONF="$T/m/defaut.conf" bash "$T/src/bin/ianpf-maj" sources 2>&1 | grep -ci 'electronisafe.cloud\|portail')
r M3 "Sources de mise à jour par défaut" "GitHub Releases puis Codeberg ; jamais le portail" "sources=[$src] mentions du portail=$portail" \
  $([ "$src" = "github codeberg " ] && [ "$portail" = 0 ]; echo $?)

sante_complete R9 "Fin des essais"
echo
echo "Résultat : $OK réussis, $KO ratés — tableau dans $OUT"
[ $KO = 0 ]
