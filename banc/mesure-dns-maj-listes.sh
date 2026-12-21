#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — MESURE : le DNS ne se coupe PAS pendant une mise à jour de la liste des menaces (P8 suite, 10/12/2026),
# sur le banc isolé (MODE=banc). Même chemin que bin/ianpf-listes : zone candidate validée (ianpf-rpz-valider), puis
# /opt/ianpf/bin/ianpf-rpz-recharger (rechargement À CHAUD). Pendant ce temps, un POSTE (rp-pc) interroge la box
# EN CONTINU (toutes les 50 ms, attente 1 s, nom en cache et noms neufs en alternance).
#   banc/mesure-dns-maj-listes.sh [fichier-résultat]      (défaut /var/lib/ianpf/mesure-dns-maj-listes.md)
#   L1  rechargement à chaud réussi (code 0)   L2  Unbound NON redémarré (même processus)
#   L3  plus longue coupure vue par le poste pendant la mise à jour : <= 1000 ms, aucune question sans réponse
#   L4  nom ajouté par la nouvelle zone : bloqué (NXDOMAIN)
#   L5/M5  aucun rechargement complet d'Unbound pendant la fenêtre ; sinon écrit avec sa cause (P14B-DNS-LISTES)
#   M1-M4  zone d'origine remise de la même façon : code 0, même processus, coupure <= 1000 ms, nom de nouveau résolu
# Remise de la zone d'origine TOUJOURS faite (piège de sortie).
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : ces mesures ne tournent que sur le banc (MODE=banc)."; exit 1; }
[ "${NETNS:-}" = rp-box ] || { echo "Refusé : la box du banc doit vivre dans rp-box (NETNS)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
OUT=${1:-/var/lib/ianpf/mesure-dns-maj-listes.md}
PC="ip netns exec rp-pc"; B=${BOX_IP:-10.99.0.1}
Z=/var/lib/ianpf/rpz-menaces.zone; R=/opt/ianpf/bin/ianpf-rpz-recharger
T=$(mktemp -d /run/ianpf-mesure-dns-maj.XXXXXX)
OK=0; KO=0
echo "| # | Mesure | Attendu | Obtenu | Verdict |" > "$OUT"; echo "|---|---|---|---|---|" >> "$OUT"
r() { local v; if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $4 | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
[ -x "$R" ] || { r L0 "ianpf-rpz-recharger installé" "présent" "absent (version installée antérieure au 10/12)" 1; echo "ok=$OK ko=$KO"; exit 1; }
cp -p "$Z" "$T/origine"
remettre() { [ -s "$T/origine" ] && ! cmp -s "$T/origine" "$Z" && "$R" "$T/origine" >/dev/null 2>&1; garder_journaux "$T"; rm -rf "$T"; }
trap remettre EXIT
# MESURES DNS (10/12/2026, M4 « nom ajouté de nouveau résolu -> bloqué ») : le témoin « maj-<n>.mesure-dns.example »
# n'existe pas chez le faux DNS, qui répond NXDOMAIN à tout nom inconnu (banc/faux-dns.py) : bloqué par la zone ou
# inconnu de l'amont donnaient la MÊME réponse ; M4 ne pouvait pas réussir, quel que soit l'état réel d'Unbound.
# Témoin désormais résolu par le faux DNS (example.net -> 198.51.100.80) : « bloqué » = NXDOMAIN, « résolu » = la
# vraie adresse ; état réel vérifié AVANT, après l'ajout ET après le retour arrière (drapeau AA relevé : réponse
# fabriquée par la box ou venue de l'amont).
TEMOIN=${MESURE_TEMOIN:-example.net}; TEMOIN_IP=198.51.100.80
etat_temoin() {   # « bloqué » | « résolu » | « autre:<réponse> » (+ drapeaux)
  local o; o=$($PC dig +time=2 +tries=1 "$TEMOIN" A "@$B" 2>/dev/null)
  local fl; fl=$(sed -n 's/.*flags: \([a-z ]*\);.*/\1/p' <<<"$o" | head -1)
  if grep -q 'status: NXDOMAIN' <<<"$o"; then echo "bloqué [$fl]"
  elif grep -qE "^$TEMOIN\.[[:space:]].*IN[[:space:]]+A[[:space:]]+$TEMOIN_IP\$" <<<"$o"; then echo "résolu [$fl]"
  else echo "autre:$(sed -n 's/.*status: \([A-Z]*\),.*/\1/p' <<<"$o" | head -1) [$fl]"; fi
}
e0=$(etat_temoin)
r L0 "Témoin ($TEMOIN) résolu AVANT l'ajout (faux DNS joint, pas déjà bloqué)" "résolu" "$e0" $([[ $e0 == résolu* ]]; echo $?)
{ cat "$T/origine"; echo "$TEMOIN CNAME ."; } > "$T/candidate"
/opt/ianpf/bin/ianpf-rpz-valider "$T/candidate" >/dev/null 2>&1 || { r L0 "Zone candidate (zone en place + 1 nom)" "valide" "refusée par ianpf-rpz-valider" 1; echo "ok=$OK ko=$KO"; exit 1; }

sonde() {   # sonde <fichier-arrêt> <résultat> : questions en continu depuis rp-pc, plus longue coupure
  $PC python3 -I - "$B" "$1" "$2" <<'PY' &
import json, os, random, socket, struct, sys, time
box, stop, out = sys.argv[1:4]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1)
dernier = time.monotonic(); ecart = 0.0; n = perdus = 0; i = 0
while not os.path.exists(stop):
    i += 1
    nom = "example.com" if i % 2 else "s%d-%d.mesure-dns.example" % (i, random.randrange(1 << 30))
    ident = random.randrange(65536)
    q = struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(e)]) + e.encode() for e in nom.split(".")) + b"\0\0\1\0\1"
    try:
        s.sendto(q, (box, 53))
        while True:
            r = s.recv(512)
            if r[:2] == q[:2]:
                break
    except OSError:
        perdus += 1
        continue
    t = time.monotonic(); ecart = max(ecart, t - dernier); dernier = t; n += 1
    time.sleep(0.05)
ecart = max(ecart, time.monotonic() - dernier)
json.dump({"reponses": n, "sans_reponse": perdus, "ecart_max_ms": int(ecart * 1000)}, open(out, "w"))
PY
}
# P14B-DNS-LISTES (10/12/2026) : la mesure ne juge que ce qu'elle mesure. Tout rechargement ou redémarrage complet
# d'Unbound pendant la fenêtre (journal d'Unbound : « service stopped » / « start of service ») est écrit dans le
# résultat avec sa cause : unités ianpf-* lancées dans la fenêtre (journal systemd), et L3/M3 le signalent.
UNBOUND_LOG=${MESURE_UNBOUND_LOG:-$(sed -n 's/^[[:space:]]*logfile:[[:space:]]*"\{0,1\}\([^"]*\)"\{0,1\}.*/\1/p' /etc/ianpf/unbound.conf 2>/dev/null | head -1)}
JOURNAL=${MESURE_JOURNALCTL:-journalctl}
rechargements_unbound() {   # rechargements_unbound <t0> <t1> (secondes) : « aucun » ou « <n> (… ; cause : …) »
  local n u
  n=$(awk -F'[][]' -v a="$1" -v b="$2" '$2 + 0 >= a && $2 + 0 <= b && /start of service|service stopped/' "${UNBOUND_LOG:-/dev/null}" 2>/dev/null | grep -c 'start of service')
  [ "${n:-0}" = 0 ] && { echo aucun; return; }
  u=$($JOURNAL --no-pager -o cat --since "@$1" --until "@$2" 2>/dev/null | grep -o 'Start[a-z]* ianpf-[a-z0-9-]*\.service' | awk '{print $2}' | sort -u | tr '\n' ' ')
  echo "$n (journal d'Unbound ; cause : unités lancées dans la fenêtre : ${u:-aucune trouvée})"
}
bloque() { $PC dig +time=2 +tries=1 "$1" "@$B" 2>/dev/null | grep -q 'status: NXDOMAIN'; }
mesurer() {   # mesurer <préfixe> <zone> <témoin attendu bloqué : oui|non>
  local p=$1 rc pid0 pid1 res e s n
  pid0=$(systemctl show -p MainPID --value ianpf-unbound); local t0 t1 rch; t0=$(date +%s)
  rm -f "$T/stop" "$T/sonde.json"; sonde "$T/stop" "$T/sonde.json"; local sp=$!
  sleep 2
  IANPF_RPZ_NOM_TEMOIN=$([ "$3" = oui ] && echo "$TEMOIN") "$R" "$2" > "$T/recharger.log" 2>&1; rc=$?
  sleep 2; touch "$T/stop"; wait "$sp" 2>/dev/null; t1=$(date +%s); rch=$(rechargements_unbound "$t0" "$t1")
  pid1=$(systemctl show -p MainPID --value ianpf-unbound)
  res=$(python3 -c "import json; d=json.load(open('$T/sonde.json')); print(d['ecart_max_ms'], d['sans_reponse'], d['reponses'])" 2>/dev/null)
  read -r e s n <<< "${res:-99999 99999 0}"
  r "${p}1" "Rechargement à chaud de la zone des menaces" "code 0" "code $rc ($(tail -1 "$T/recharger.log" | cut -c1-80))" $([ $rc = 0 ]; echo $?)
  r "${p}2" "Unbound non redémarré" "même processus" "PID $pid0 -> $pid1" $([ -n "$pid0" ] && [ "$pid0" != 0 ] && [ "$pid0" = "$pid1" ]; echo $?)
  r "${p}3" "Plus longue coupure vue par un poste pendant la mise à jour (question toutes les 50 ms)" "<= 1000 ms, 0 sans réponse" \
    "$e ms, $s sans réponse, $n réponses$([ "$rch" = aucun ] || echo " — rechargement complet d'Unbound dans la fenêtre : voir ${p}5")" $([ "$e" -le 1000 ] && [ "$s" = 0 ] && [ "$n" -ge 10 ]; echo $?)
  r "${p}5" "Rechargement ou redémarrage complet d'Unbound pendant la fenêtre (cause écrite)" "aucun" "$rch" $([ "$rch" = aucun ]; echo $?)
}
mesurer L "$T/candidate" oui
bt=$(etat_temoin)
r L4 "Nom ajouté par la nouvelle zone ($TEMOIN)" "bloqué (NXDOMAIN)" "$bt" $([[ $bt == bloqué* ]]; echo $?)
mesurer M "$T/origine" non
zo=$(cmp -s "$T/origine" "$Z" && echo identique || echo différente)
bt=$(etat_temoin)
r M4 "Zone d'origine remise, nom ajouté de nouveau résolu" "identique à l'octet, résolu ($TEMOIN_IP)" "$zo, $bt" $([ "$zo" = identique ] && [[ $bt == résolu* ]]; echo $?)
trap - EXIT; garder_journaux "$T"; rm -rf "$T"

echo; echo "Bilan : $OK réussis, $KO en échec — $OUT"
echo "" >> "$OUT"; echo "**Bilan : $OK réussis, $KO en échec** ($(date '+%d/%m/%Y %H:%M'))" >> "$OUT"
echo "ok=$OK ko=$KO"
[ $KO = 0 ]
