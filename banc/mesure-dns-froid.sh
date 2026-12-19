#!/bin/bash
# IA-N Pare-feu — MESURE du DNS de la box à froid et à chaud, sur le banc isolé (MODE=banc). P8, passage 10 :
# chaque démarrage d'Unbound laissait ~23 s sans DNS (chez un client : « Internet ne marche plus »).
#   banc/mesure-dns-froid.sh [fichier-résultat]      (défaut /var/lib/ianpf/mesure-dns-froid.md)
# Questions posées par un POSTE (rp-pc -> BOX_IP:53), noms uniques jamais demandés (aucune réponse en cache) :
#   F0      coupure totale : du « systemctl restart ianpf-unbound » à la 1re réponse (relevée, sans seuil : charge de la
#           zone des menaces, ~260 000 lignes)
#   F1      1re résolution APRÈS que systemd a dit Unbound démarré (à froid) : < 5 s, sinon ÉCHEC
#   F2-F3   à chaud : nom en cache, puis nom neuf : < 2 s chacun
#   S0-S3   mêmes mesures, amont INJOIGNABLE (faux DNS déplacé sur 198.51.100.36, adresse du faux Internet où rien
#           n'écoute : aucune requête ne quitte le banc) : une réponse (SERVFAIL admis) < 5 s à froid, < 2 s à chaud
#   R0      remise du faux DNS d'origine : example.com répond de nouveau 198.51.100.80
# QUATRE POINTS (10/12/2026) :
#   F0L     restart -> 1re réponse d'un nom LOCAL (sain.ianpf.test) : durée du démarrage d'Unbound seul, attendue ~14 s
#           (24,6 s au passage 12) ; F0D décomposition relevée au journal (arrêt, ianpf-unbound-conf, contrôle du
#           banc, chargement + ExecStartPost) ; F0M les DEUX contrôles mémorisés sont SAUTÉS (« contrôle non refait »
#           de ianpf-unbound-conf ET du banc), sinon ÉCHEC
#   S0L/S0D/S0M  idem, amont MUET ; S0E |S0L - F0L| <= 2000 ms (le démarrage n'attend jamais Internet), sinon ÉCHEC
# Amont MUET : depuis le 10/12, le faux DNS reste le même (configuration d'Unbound INCHANGÉE, mémo valable) et ses
# réponses sont jetées dans rp-net (table nftables « ianpf_mesure_muet », retirée par le piège de sortie). Avant, le
# faux DNS était déplacé sur 198.51.100.36 : la configuration changeait, les deux contrôles étaient refaits (~20 s),
# et S0 (72,7 s au passage 12) mêlait ce contrôle, un arrêt par la garde d'inspection (02:36:42) et l'attente de
# l'amont.
# Le faux DNS d'origine est TOUJOURS remis (piège de sortie), même en cas d'échec.
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : ces mesures ne tournent que sur le banc (MODE=banc)."; exit 1; }
[ "${NETNS:-}" = rp-box ] || { echo "Refusé : la box du banc doit vivre dans rp-box (NETNS)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
OUT=${1:-/var/lib/ianpf/mesure-dns-froid.md}
PC="ip netns exec rp-pc"; B=${BOX_IP:-10.99.0.1}
DRAPEAU=/run/ianpf-banc/faux-dns
OK=0; KO=0
echo "| # | Mesure | Attendu | Obtenu | Verdict |" > "$OUT"; echo "|---|---|---|---|---|" >> "$OUT"
r() { local v; if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); elif [ "$5" = i ]; then v="ℹ️"; else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $4 | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
FD=$(cat "$DRAPEAU" 2>/dev/null)
case $FD in 198.51.100.*|203.0.113.*|192.0.2.*) ;; *) echo "faux DNS absent ($DRAPEAU) : mesure non jouée"; echo "ok=0 ko=1"; exit 1 ;; esac
muet() { ip netns exec rp-net nft -f - <<EOF
table inet ianpf_mesure_muet {
  chain e { type filter hook input priority -10; policy accept; ip daddr $FD udp dport 53 drop; ip daddr $FD tcp dport 53 drop; }
}
EOF
}
remettre() { ip netns exec rp-net nft delete table inet ianpf_mesure_muet 2>/dev/null; echo "$FD" > "$DRAPEAU"; systemctl restart ianpf-unbound >/dev/null 2>&1; }
trap 'remettre' EXIT
n=0
q() {   # q <nom> -> « ms STATUT » (STATUT = AUCUNE si pas de réponse en 10 s)
  local t0 t1 st; t0=$(date +%s%N)
  st=$($PC dig +time=10 +tries=1 "$1" "@$B" 2>/dev/null | sed -n 's/.*status: \([A-Z]*\),.*/\1/p' | head -1)
  t1=$(date +%s%N); echo "$(( (t1 - t0) / 1000000 )) ${st:-AUCUNE}"
}
neuf() { n=$((n + 1)); echo "q$$-$n-$(date +%s%N).mesure-dns.example"; }   # *.example : nom réservé, déclaré attendu (NOMS_ATTENDUS)
premiere_reponse() {   # temps (ms) depuis $1 (ns) jusqu'à la 1re réponse, 90 s au plus
  local i st
  for i in $(seq 1 180); do
    st=$($PC dig +time=1 +tries=1 "$(neuf)" "@$B" 2>/dev/null | grep -c 'status:')
    [ "$st" != 0 ] && { echo $(( ($(date +%s%N) - $1) / 1000000 )); return; }
    sleep 0.5
  done
  echo "plus de 90000"
}
premiere_locale() {   # temps (ms) depuis $1 (ns) jusqu'à la 1re réponse NOERROR du nom local, 90 s au plus
  local i
  for i in $(seq 1 360); do
    $PC dig +time=1 +tries=1 sain.ianpf.test "@$B" 2>/dev/null | grep -q 'status: NOERROR' \
      && { echo $(( ($(date +%s%N) - $1) / 1000000 )); return; }
    sleep 0.25
  done
  echo 90000
}
decomposer() {   # decomposer <préfixe> <début (s, epoch)> : F0D / F0M depuis le journal d'Unbound
  local p=$1 j ts tst tsr tc tb tok mp mb
  j=$(journalctl -u ianpf-unbound --since "@$2" -o short-unix --no-pager 2>/dev/null)
  ts=$(awk '/Stopping ianpf-unbound/ {print $1; exit}' <<<"$j")
  tst=$(awk '/Starting ianpf-unbound/ {print $1; exit}' <<<"$j")
  tok=$(awk -v d="$tst" '/Started ianpf-unbound/ && $1 >= d {print $1; exit}' <<<"$j")
  # DNS-AMONT-MUET (10/12) : S0D rendait « chargement + ExecStartPost -1.8 s ». Les lignes écrites sur stderr par
  # ianpf-unbound-conf et le contrôle du banc sont horodatées à leur RÉCEPTION par journald (flux), « Started » à son
  # émission par systemd : une ligne de flux peut arriver après « Started ». On ne garde que les lignes ENTRE
  # « Starting » et « Started » ; une ligne du banc reçue après « Started » est signalée, jamais soustraite.
  tc=$(awk -v d="$tst" -v f="$tok" '/ianpf-unbound-conf\[/ && $1 >= d && (f == "" || $1 <= f) {t=$1} END {print t}' <<<"$j")
  tb=$(awk -v d="$tst" -v f="$tok" '/BANC : Unbound de la box -> faux DNS/ && $1 >= d && (f == "" || $1 <= f) {print $1; exit}' <<<"$j")
  tbt=$(awk -v d="$tst" '/BANC : Unbound de la box -> faux DNS/ && $1 >= d {print $1; exit}' <<<"$j")
  local nb=""; [ -n "$tbt" ] && [ -z "$tb" ] && nb=" (ligne du banc reçue $(awk -v a="$tok" -v b="$tbt" 'BEGIN{printf "%.1f", b-a}') s APRÈS « Started » : horodatage de réception, non soustrait)"
  local tp=${tb:-$tc}
  mp=$(grep -c 'ianpf-unbound-conf\[.*contrôle non refait' <<<"$j")
  mb=$(grep -c 'BANC : configuration identique.*contrôle non refait' <<<"$j")
  d() { awk -v a="$1" -v b="$2" 'BEGIN { if (a == "" || b == "") print "?"; else printf "%.1f", b - a }'; }
  r "${p}0D" "Décomposition (journal)" "relevée" "arrêt $(d "$ts" "$tst") s ; ianpf-unbound-conf $(d "$tst" "$tc") s ; contrôle du banc $(d "$tc" "$tb") s ; chargement + ExecStartPost $(d "$tp" "$tok") s$nb" 0
  r "${p}0M" "Contrôles mémorisés SAUTÉS (produit ET banc)" "« contrôle non refait » x2" "produit $mp, banc $mb" \
    $([ "$mp" -ge 1 ] && [ "$mb" -ge 1 ]; echo $?)
}
demarrage_local() {   # demarrage_local <préfixe> -> écrit <p>0L, <p>0D, <p>0M ; garde la durée dans DL_<p>
  local p=$1 t0 e c
  e=$(date +%s); t0=$(date +%s%N); systemctl restart ianpf-unbound >/dev/null 2>&1 &
  c=$(premiere_locale "$t0"); wait
  r "${p}0L" "Démarrage d'Unbound : restart -> 1re réponse d'un nom LOCAL" "~14 s attendus (24,6 s au passage 12)" "$c ms" \
    $([ "$c" -lt 90000 ]; echo $?)
  eval "DL_$p=$c"
  decomposer "$p" "$e"
}
serie() {   # serie <préfixe> <statuts admis (regex)>
  local p=$1 ok_st=$2 t0 c ms st
  # DNS-AMONT-MUET (10/12) : la coupure se juge sur un nom servi LOCALEMENT (sain.ianpf.test). Avec un NOM NEUF, S0
  # (21,4 s contre 9,0 s pour F0 au passage 13 bis) ajoutait au démarrage (~9 s, S0L) l'attente de l'amont muet pour
  # chaque nom neuf (aucune réponse en 10 s avec les anciennes options) : ce n'était pas une coupure du DNS de la box.
  # Le temps jusqu'à la 1re réponse d'un nom NEUF reste relevé, pour information (<p>0N).
  t0=$(date +%s%N); systemctl restart ianpf-unbound >/dev/null 2>&1 &
  c=$(premiere_locale "$t0"); wait
  r "${p}0" "Coupure totale au redémarrage d'Unbound (restart -> 1re réponse d'un nom LOCAL)" "relevée" "$c ms" $([ "$c" -lt 90000 ]; echo $?)
  t0=$(date +%s%N); systemctl restart ianpf-unbound >/dev/null 2>&1
  c=$(premiere_reponse "$t0")
  r "${p}0N" "Restart -> 1re réponse d'un nom NEUF (dépend de l'amont)" "relevée (information)" "$c ms" i
  t0=$(date +%s%N); systemctl restart ianpf-unbound >/dev/null 2>&1
  read -r ms st <<< "$(q "$(neuf)")"
  r "${p}1" "1re résolution dès qu'Unbound est dit démarré (à froid)" "< 5000 ms, réponse ($ok_st)" "$ms ms, $st" \
    $([ "$ms" -lt 5000 ] && [[ $st =~ ^($ok_st)$ ]]; echo $?)
  [ "$p" = F ] && q example.com >/dev/null
  read -r ms st <<< "$(q "$([ "$p" = F ] && echo example.com || neuf)")"
  r "${p}2" "À chaud : $([ "$p" = F ] && echo "nom en cache (example.com)" || echo "nom neuf, amont déjà vu muet")" \
    "< 2000 ms, réponse ($ok_st)" "$ms ms, $st" $([ "$ms" -lt 2000 ] && [[ $st =~ ^($ok_st)$ ]]; echo $?)
  read -r ms st <<< "$(q "$(neuf)")"
  r "${p}3" "À chaud : nom neuf" "< 2000 ms, réponse ($ok_st)" "$ms ms, $st" \
    $([ "$ms" -lt 2000 ] && [[ $st =~ ^($ok_st)$ ]]; echo $?)
}
demarrage_local F
serie F 'NOERROR|NXDOMAIN'
muet || { r S0X "Amont rendu muet (nftables dans rp-net)" "table posée" "refusé" 1; }
demarrage_local S
r S0E "Amont muet : démarrage aussi rapide qu'avec un amont joignable" "|S0L - F0L| <= 2000 ms" \
  "$(( DL_S - DL_F )) ms" $([ $(( DL_S - DL_F )) -le 2000 ] && [ $(( DL_F - DL_S )) -le 2000 ]; echo $?)
serie S 'NOERROR|NXDOMAIN|SERVFAIL'
remettre; trap - EXIT
a=""; for i in $(seq 1 90); do a=$($PC dig +short +time=1 +tries=1 example.com "@$B" 2>/dev/null | head -1); [ "$a" = 198.51.100.80 ] && break; sleep 1; done
r R0 "Faux DNS d'origine ($FD) remis" "example.com -> 198.51.100.80" "${a:-pas de réponse}" $([ "$a" = 198.51.100.80 ]; echo $?)
nf=$(grep -c "forward-addr: $FD" /etc/ianpf/unbound.conf 2>/dev/null)
r R1 "Configuration d'Unbound : amont = faux DNS d'origine" "forward-addr $FD" "${nf:-0} ligne(s)" $([ "${nf:-0}" -ge 1 ]; echo $?)

echo; echo "Bilan : $OK réussis, $KO en échec — $OUT"
echo "" >> "$OUT"; echo "**Bilan : $OK réussis, $KO en échec** ($(date '+%d/%m/%Y %H:%M'))" >> "$OUT"
echo "ok=$OK ko=$KO"
[ $KO = 0 ]
