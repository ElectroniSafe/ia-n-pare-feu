#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { :; }; garder_journaux() { :; }; }
# IA-N Pare-feu — MESURE (banc isolé, MODE=banc) des pistes des « MESURES DNS » du passage 12, SANS redémarrer
# Unbound (tout se fait à chaud par unbound-control, tout est remis par le piège de sortie). Aucune limite relâchée :
# SERVFAIL < 2 s, nom connu < 2 s, noms locaux sans l'amont, coupure <= 1 s pendant une mise à jour de liste.
#   banc/mesure-dns-options.sh [fichier-résultat]      (défaut /var/lib/ianpf/mesure-dns-options.md)
# A. AMONT MUET (« unbound-control forward 198.51.100.36 » : adresse du faux Internet où rien n'écoute ; rien ne
#    quitte le banc), pour chaque jeu d'options posé par « set_option » (refus noté, jamais caché) :
#      A<j>a nom neuf, 1re question            < 2000 ms, SERVFAIL admis
#      A<j>b nom neuf, amont déjà vu muet      < 2000 ms
#      A<j>c nom connu (en cache, TTL écoulé si serve-expired) < 2000 ms, réponse
#      A<j>d nom LOCAL (sain.ianpf.test, local-data) < 200 ms, sans l'amont
#    DNS-AMONT-MUET (10/12/2026) : le jeu 2 du passage 13 bis est INSTALLÉ (etc/unbound-ianpf.conf). Jugé : AI0
#    (options en service) et AIa-AId (configuration installée). Pour information seulement (ℹ️) : « ancien » (défauts
#    d'avant le 10/12) et « sonde » (installée + infra-keep-probing).
# B. LISTE À CHAUD SANS RECHARGEMENT COMPLET (« local_zones » / « local_zones_remove » en masse sur l'entrée standard),
#    poste interrogeant en continu (toutes les 50 ms) :
#      B1 ajout de 5000 noms (dont le témoin example.org) : plus longue coupure <= 1000 ms, 0 sans réponse
#      B2 témoin bloqué (NXDOMAIN) ; état réel = list_local_zones contient les 5000 noms
#      B3 retrait des 5000 : coupure <= 1000 ms ; B4 témoin de nouveau résolu ; list_local_zones ne les contient plus
#      B5 préséance : un nom de la zone des menaces (RPZ) + « local_zones <nom> transparent » -> toujours bloqué ?
#         (relevé : dit si un retrait de la RPZ peut se faire par une zone locale ; sans verdict)
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : ces mesures ne tournent que sur le banc (MODE=banc)."; exit 1; }
[ "${NETNS:-}" = rp-box ] || { echo "Refusé : la box du banc doit vivre dans rp-box (NETNS)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
OUT=${1:-/var/lib/ianpf/mesure-dns-options.md}
PC="ip netns exec rp-pc"; B=${BOX_IP:-10.99.0.1}
UC() { /usr/sbin/unbound-control -c /etc/ianpf/unbound.conf "$@"; }
T=$(mktemp -d /run/ianpf-mesure-dns-options.XXXXXX)
OK=0; KO=0
echo "| # | Mesure | Attendu | Obtenu | Verdict |" > "$OUT"; echo "|---|---|---|---|---|" >> "$OUT"
r() { local v; if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); elif [ "$5" = i ]; then v="ℹ️"; else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $4 | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
systemctl -q is-active ianpf-unbound || { r X0 "Unbound en service" "actif" "arrêté" 1; echo "ok=$OK ko=$KO"; exit 1; }
PID0=$(systemctl show -p MainPID --value ianpf-unbound)
FWD=$(UC list_forwards 2>/dev/null | awk '$1=="." {for (i=4; i<=NF; i++) printf "%s ", $i}')
[ -n "$FWD" ] || { r X0 "Amont de la zone « . » lu (list_forwards)" "adresse(s)" "aucune" 1; echo "ok=$OK ko=$KO"; exit 1; }
OPTS="serve-expired serve-expired-client-timeout serve-expired-ttl serve-expired-reply-ttl infra-cache-max-rtt outbound-msg-retry infra-keep-probing"
for o in $OPTS; do echo "$o $(UC get_option "$o" 2>/dev/null | head -1)" >> "$T/options-avant"; done
remettre() {
  UC forward $FWD >/dev/null 2>&1
  while read -r o val; do [ -n "$val" ] && UC set_option "$o:" "$val" >/dev/null 2>&1; done < "$T/options-avant"
  [ -s "$T/noms" ] && UC local_zones_remove < "$T/noms" >/dev/null 2>&1
  [ -n "${RPZNOM:-}" ] && UC local_zone_remove "$RPZNOM" >/dev/null 2>&1
  UC flush_infra all >/dev/null 2>&1; UC flush_bogus >/dev/null 2>&1
  garder_journaux "$T"; rm -rf "$T"
}
trap remettre EXIT
q() {   # q <nom> -> « ms STATUT »
  local t0 st; t0=$(date +%s%N)
  st=$($PC dig +time=10 +tries=1 "$1" "@$B" 2>/dev/null | sed -n 's/.*status: \([A-Z]*\),.*/\1/p' | head -1)
  echo "$(( ($(date +%s%N) - t0) / 1000000 )) ${st:-AUCUNE}"
}
n=0; neuf() { n=$((n + 1)); echo "o$$-$n-$(date +%s%N).mesure-dns.example"; }
ok_rep() { [ "$1" -lt "$2" ] && [[ $3 =~ ^(NOERROR|NXDOMAIN|SERVFAIL)$ ]]; }

# ---------------------------------------------------------------- A. amont muet
# DNS-AMONT-MUET (10/12/2026) : seule la configuration INSTALLÉE est jugée (série AI : options lues, puis AIa-AId).
# Les autres jeux sont joués POUR INFORMATION (ℹ️, jamais comptés en échec) : « ancien » = valeurs d'Unbound par
# défaut d'avant le 10/12 (serve-expired no, infra-cache-max-rtt 120000, outbound-msg-retry 5) ; « +sonde » = la
# configuration installée + infra-keep-probing yes (jeu 3 du passage 13 bis). Chaque jeu repart des options en service.
attendu_opt() { case $1 in serve-expired) echo yes ;; serve-expired-ttl) echo 86400 ;; serve-expired-client-timeout) echo 1800 ;;
  infra-cache-max-rtt) echo 1000 ;; outbound-msg-retry) echo 2 ;; *) echo "" ;; esac; }
lu=""; manq=""
for o in serve-expired serve-expired-ttl serve-expired-client-timeout infra-cache-max-rtt outbound-msg-retry; do
  val=$(awk -v o="$o" '$1==o {print $2}' "$T/options-avant"); lu="$lu $o=$val"; [ "$val" = "$(attendu_opt "$o")" ] || manq="$manq $o"
done
r AI0 "Configuration installée : options de l'amont muet en service (get_option)" "serve-expired yes, ttl 86400, client-timeout 1800, max-rtt 1000, retry 2" "${lu# }" $([ -z "$manq" ]; echo $?)
options_installees() { while read -r o val; do [ -n "$val" ] && UC set_option "$o:" "$val" >/dev/null 2>&1; done < "$T/options-avant"; }
q example.com >/dev/null   # nom connu mis en cache tant que l'amont répond
for j in I ancien sonde; do
  options_installees; ref=""
  case $j in
    ancien) for kv in "serve-expired: no" "infra-cache-max-rtt: 120000" "outbound-msg-retry: 5"; do UC set_option "$kv" 2>&1 | grep -qx ok || ref="$ref ${kv%%:*}"; done ;;
    sonde) UC set_option "infra-keep-probing: yes" 2>&1 | grep -qx ok || ref="$ref infra-keep-probing" ;;
  esac
  [ -z "$ref" ] || r "A${j}x" "Options du jeu $j acceptées à chaud (set_option)" "ok" "refusées :$ref" i
  jv() { if [ "$j" = I ]; then echo "$1"; else echo i; fi; }   # verdict : jugé pour l'installée seulement
  UC forward $FWD >/dev/null 2>&1; UC flush_infra all >/dev/null 2>&1; q example.com >/dev/null
  UC forward 198.51.100.36 >/dev/null 2>&1; UC flush_infra all >/dev/null 2>&1
  read -r ms st <<<"$(q "$(neuf)")"; r "A${j}a" "Jeu $j, amont muet : nom neuf, 1re question" "< 2000 ms, SERVFAIL admis" "$ms ms, $st" $(jv $(ok_rep "$ms" 2000 "$st"; echo $?))
  read -r ms st <<<"$(q "$(neuf)")"; r "A${j}b" "Jeu $j, amont muet : nom neuf, amont déjà vu muet" "< 2000 ms" "$ms ms, $st" $(jv $(ok_rep "$ms" 2000 "$st"; echo $?))
  read -r ms st <<<"$(q example.com)"; r "A${j}c" "Jeu $j, amont muet : nom connu (example.com)" "< 2000 ms, NOERROR" "$ms ms, $st" $(jv $([ "$ms" -lt 2000 ] && [ "$st" = NOERROR ]; echo $?))
  read -r ms st <<<"$(q sain.ianpf.test)"; r "A${j}d" "Jeu $j, amont muet : nom LOCAL (sain.ianpf.test)" "< 200 ms, NOERROR" "$ms ms, $st" $(jv $([ "$ms" -lt 200 ] && [ "$st" = NOERROR ]; echo $?))
done
options_installees
UC forward $FWD >/dev/null 2>&1; UC flush_infra all >/dev/null 2>&1

# ---------------------------------------------------------------- B. liste à chaud par local_zones
sonde() {   # même sonde que mesure-dns-maj-listes (question toutes les 50 ms, attente 1 s)
  $PC python3 -I - "$B" "$1" "$2" <<'PY' &
import json, os, random, socket, struct, sys, time
box, stop, out = sys.argv[1:4]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1)
dernier = time.monotonic(); ecart = 0.0; n = perdus = 0; i = 0
while not os.path.exists(stop):
    i += 1
    nom = "example.com" if i % 2 else "s%d-%d.mesure-dns.example" % (i, random.randrange(1 << 30))
    q = struct.pack(">HHHHHH", random.randrange(65536), 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(e)]) + e.encode() for e in nom.split(".")) + b"\0\0\1\0\1"
    try:
        s.sendto(q, (box, 53))
        while s.recv(512)[:2] != q[:2]:
            pass
    except OSError:
        perdus += 1
        continue
    t = time.monotonic(); ecart = max(ecart, t - dernier); dernier = t; n += 1
    time.sleep(0.05)
ecart = max(ecart, time.monotonic() - dernier)
json.dump({"reponses": n, "sans_reponse": perdus, "ecart_max_ms": int(ecart * 1000)}, open(out, "w"))
PY
}
sous_sonde() {   # sous_sonde <préfixe> <commande…> : coupure vue par le poste pendant la commande
  local p=$1; shift
  rm -f "$T/stop" "$T/s.json"; sonde "$T/stop" "$T/s.json"; local sp=$!
  sleep 2; local t0; t0=$(date +%s%N); "$@" > "$T/$p.cmd" 2>&1; local rc=$? d=$(( ($(date +%s%N) - t0) / 1000000 ))
  sleep 2; touch "$T/stop"; wait "$sp" 2>/dev/null
  read -r e s m <<<"$(python3 -c "import json; d=json.load(open('$T/s.json')); print(d['ecart_max_ms'], d['sans_reponse'], d['reponses'])" 2>/dev/null || echo "99999 99999 0")"
  r "$p" "Coupure vue par un poste pendant « $1 $2 » (5000 noms, commande ${d} ms, code $rc)" "<= 1000 ms, 0 sans réponse" \
    "$e ms, $s sans réponse, $m réponses" $([ "$e" -le 1000 ] && [ "$s" = 0 ] && [ "$m" -ge 10 ] && [ $rc = 0 ]; echo $?)
}
temoin() { $PC dig +time=2 +tries=1 example.org A "@$B" 2>/dev/null | grep -q 'status: NXDOMAIN' && echo bloqué || echo résolu; }
{ echo "example.org always_nxdomain"; for i in $(seq 1 4999); do echo "lz$i.mesure-dns.example always_nxdomain"; done; } > "$T/zones"
awk '{print $1}' "$T/zones" > "$T/noms"
e=$(temoin); r B0 "Témoin example.org résolu avant l'ajout" "résolu" "$e" $([ "$e" = résolu ]; echo $?)
sous_sonde B1 UC local_zones < "$T/zones"
nb=$(UC list_local_zones 2>/dev/null | grep -c 'mesure-dns.example\.\|^example.org\.')
e=$(temoin); r B2 "Après ajout : témoin bloqué ; état réel (list_local_zones)" "bloqué, 5000 zones" "$e, $nb zones" $([ "$e" = bloqué ] && [ "$nb" = 5000 ]; echo $?)
sous_sonde B3 UC local_zones_remove < "$T/noms"
nb=$(UC list_local_zones 2>/dev/null | grep -c 'mesure-dns.example\.\|^example.org\.')
e=$(temoin); r B4 "Après retrait : témoin résolu ; état réel (list_local_zones)" "résolu, 0 zone" "$e, $nb zones" $([ "$e" = résolu ] && [ "$nb" = 0 ]; echo $?)
: > "$T/noms"
RPZNOM=$(awk '$2=="CNAME" && $3=="." && $1 !~ /^\*/ && $1 !~ /c2-test/ {print $1; exit}' /var/lib/ianpf/rpz-menaces.zone 2>/dev/null)
if [ -n "$RPZNOM" ]; then
  a=$($PC dig +time=2 +tries=1 "$RPZNOM" "@$B" 2>/dev/null | sed -n 's/.*status: \([A-Z]*\),.*/\1/p' | head -1)
  UC local_zone "$RPZNOM" transparent >/dev/null 2>&1
  b=$($PC dig +time=2 +tries=1 "$RPZNOM" "@$B" 2>/dev/null | sed -n 's/.*status: \([A-Z]*\),.*/\1/p' | head -1)
  UC local_zone_remove "$RPZNOM" >/dev/null 2>&1; RPZNOM=""
  r B5 "Préséance : nom de la zone des menaces + zone locale « transparent »" "relevé" "avant $a, après $b ($([ "$b" = NXDOMAIN ] && echo 'la RPZ prime : retrait par zone locale impossible' || echo 'la zone locale prime'))" i
fi
PID1=$(systemctl show -p MainPID --value ianpf-unbound)
r Z1 "Unbound jamais redémarré pendant les mesures" "même processus" "PID $PID0 -> $PID1" $([ "$PID0" = "$PID1" ]; echo $?)
trap - EXIT; remettre
echo; echo "Bilan : $OK réussis, $KO en échec — $OUT"
echo "" >> "$OUT"; echo "**Bilan : $OK réussis, $KO en échec** ($(date '+%d/%m/%Y %H:%M'))" >> "$OUT"
echo "ok=$OK ko=$KO"
[ $KO = 0 ]
