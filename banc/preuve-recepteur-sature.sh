#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — rejeu de l'audit VPN-6 sur le banc isolé UNIQUEMENT : un récepteur des postes SATURÉ (toutes ses places
# prises par des connexions lentes) ne fait isoler AUCUN poste sain pour silence ; le surveillant lève à la place l'alerte
# « récepteur saturé » (msg.postes_recepteur_sature + notification). Puis, saturation levée, le comportement normal
# revient : un poste vraiment muet est isolé (audit M7 intact).
#   sudo banc/preuve-recepteur-sature.sh [fichier-resultat.md]
# Même montage que banc/preuve-postes.sh (récepteur SANS droits root dans rp-box, surveillant root, faux agent dans rp-pc,
# dossiers temporaires, règle 8444 temporaire « preuve-recepteur-sature » retirée à la fin, services de production
# arrêtés pendant l'essai puis relancés). La saturation vient de rp-pc2 et rp-pc3 (4 connexions lentes par adresse
# maximum : on ajoute des adresses secondaires à rp-pc2, retirées à la fin).
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : ces essais ne tournent que sur le banc (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
for n in rp-box rp-pc rp-pc2; do ip netns list | grep -qw "$n" || { echo "Refusé : espace réseau $n absent (banc non monté)."; exit 1; }; done
SRC=$(cd "$(dirname "$0")/.." && pwd -P)
MOD=$SRC/agent/ianpf_postes.py
TLSP=/etc/ianpf/tls-postes; [ -s $TLSP/cert.pem ] && [ -s $TLSP/cle.pem ] || TLSP=/etc/ianpf/tls
[ -s $TLSP/cert.pem ] && [ -s $TLSP/cle.pem ] || { echo "Certificat du récepteur des postes absent."; exit 1; }
command -v setpriv >/dev/null || { echo "setpriv absent (paquet util-linux)."; exit 1; }
OUT=${1:-/var/lib/ianpf-banc/preuve-recepteur-sature.md}
PC=10.99.0.10; BOX=${BOX_IP:-10.99.0.1}; PORT=8444; DELAI=20
install -d -m 755 /var/lib/ianpf-banc   # AC-B5 (vérification de a68fa54) : dossier d'essai à ianpf-postes HORS de /var/lib/ianpf
T=$(mktemp -d /var/lib/ianpf-banc/preuve-sature.XXXXXX); chmod 755 "$T"
if id ianpf-postes >/dev/null 2>&1; then RU=ianpf-postes; RG=ianpf-postes; else RU=nobody; RG=nogroup; fi
mkdir -p "$T/var" "$T/etc" "$T/agent"; chown "$RU:$RG" "$T/var"; chmod 750 "$T/var"; chmod 755 "$T/etc"
install -m 600 -o "$RU" $TLSP/cle.pem "$T/cle"
install -m 644 $TLSP/cert.pem "$T/cert.pem"
install -d -m 755 "$T/code"; install -m 644 "$SRC/agent/ianpf_postes.py" "$SRC/agent/ianpf_commun.py" "$SRC/agent/ianpf_variables.py" "$T/code/"   # AA-M2 : dépendances d'import comprises
export IANPF_POSTES_DOSSIER=$T/var IANPF_POSTES_ETC=$T/etc IANPF_POSTES_SURV=$T/surveillant.json
export IANPF_POSTES_PORT=$PORT IANPF_POSTES_CLE=$T/cle IANPF_POSTES_CERT=$T/cert.pem
IF2=$(ip -n rp-pc2 -o link show | awk -F': ' '$2 !~ /^lo/{sub(/@.*/,"",$2); print $2; exit}')
SEC="10.99.0.81 10.99.0.82 10.99.0.83 10.99.0.84 10.99.0.85 10.99.0.86 10.99.0.87 10.99.0.88"
RP=""; SP=""; LP=""; H8444=""
OK=0; KO=0
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"; echo "|---|---|---|---|---|" >> "$OUT"
r() { local v; if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $(printf '%s' "$4" | tr '|\n' '/ ' | cut -c1-200) | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
quarantaine() { ip netns exec rp-box nft list set bridge ianpf quarantaine 2>/dev/null | grep -qw "$PC"; }
liberer() { python3 -I -c "import sys; sys.path.insert(0,'$SRC/agent'); import ianpf_commun as C; C.liberer('$PC', auteur='preuve-recepteur-sature')" >/dev/null 2>&1; }
evts() { tail -n 400 /var/lib/ianpf/evenements.jsonl 2>/dev/null | grep -c "$1"; }
fin() {
  [ -n "$LP" ] && kill "$LP" 2>/dev/null; [ -n "$RP" ] && kill "$RP" 2>/dev/null; [ -n "$SP" ] && kill "$SP" 2>/dev/null; wait 2>/dev/null
  quarantaine && liberer
  [ -n "$H8444" ] && ip netns exec rp-box nft delete rule inet ianpf box handle "$H8444" 2>/dev/null
  for a in $SEC; do ip -n rp-pc2 addr del $a/24 dev "$IF2" 2>/dev/null; done
  garder_journaux "$T"; rm -rf -- "$T"
  for u in $PROD_ACTIFS; do systemctl start "$u"; done
}
PROD_ACTIFS=""
for u in ianpf-postes-recepteur ianpf-postes-surveillant; do
  systemctl is-active --quiet "$u" && { PROD_ACTIFS="$PROD_ACTIFS $u"; systemctl stop "$u"; }
done
. "$(dirname "$0")/nettoyage-essai.sh"; essai_pieger fin   # P19 : EXIT, INT, TERM ; descendants tués

# ------------------------------------------------------------------ faux agent (protocole de l'agent C#), repris de preuve-postes.sh
sed -n "/^cat > \"\$T\/agent\/faux-agent.py\" <<'PY'$/,/^PY$/p" "$SRC/banc/preuve-postes.sh" | sed '1d;$d' > "$T/agent/faux-agent.py"
[ -s "$T/agent/faux-agent.py" ] || { echo "Faux agent introuvable dans preuve-postes.sh."; exit 1; }
agent() { ip netns exec rp-pc python3 -I "$T/agent/faux-agent.py" --box "$BOX" --port $PORT --etat "$T/agent" "$@" 2>&1; }

printf '{"delai_muet_s": %d, "apprentissage_jours": 7}\n' $DELAI > "$T/etc/reglages.json"
H8444=$(ip netns exec rp-box nft --echo --handle insert rule inet ianpf box tcp dport $PORT accept comment \"preuve-recepteur-sature\" 2>/dev/null | grep -o 'handle [0-9]*' | cut -d' ' -f2)
ip netns exec rp-box env IANPF_POSTES_ECOUTE="$BOX" BOX_IP="$BOX" MODE=banc setpriv --reuid="$RU" --regid="$RG" --clear-groups --inh-caps=-all \
  --bounding-set=-all --no-new-privs python3 -I "$T/code/ianpf_postes.py" recepteur > "$T/recepteur.log" 2>&1 </dev/null &
RP=$!
python3 -I "$MOD" surveillant > "$T/surveillant.log" 2>&1 </dev/null &
SP=$!
for _ in $(seq 1 30); do ip netns exec rp-pc bash -c "echo > /dev/tcp/$BOX/$PORT" 2>/dev/null && break; sleep 0.3; done
quarantaine && liberer

CODE=$(python3 -I "$MOD" action '{"op":"code","type":"unique","max":1,"heures":1}' | python3 -c "import json,sys;print(json.load(sys.stdin)['code'])")
o=$(agent appairer "$CODE"); r 1 "Appairage du poste sain" "OK p…" "$o" "$(grep -q '^OK p' <<<"$o"; echo $?)"
o=$(agent battement sain); r 2 "Battement sain" "200" "$o" "$(grep -q '^200' <<<"$o"; echo $?)"

# ------------------------------------------------------------------ saturation : 32 places prises (8 adresses × 4 connexions lentes)
for a in $SEC; do ip -n rp-pc2 addr add $a/24 dev "$IF2"; done
ip netns exec rp-pc2 python3 -I - "$BOX" "$PORT" $SEC > "$T/lentes.log" 2>&1 <<'PY' &
import socket, sys, time
box, port, adresses = sys.argv[1], int(sys.argv[2]), sys.argv[3:]
ouvertes = []
fin = time.time() + 600
while time.time() < fin:
    ouvertes = [s for s in ouvertes if s.fileno() != -1]
    for a in adresses:
        for _ in range(4):
            try:
                s = socket.create_connection((box, port), timeout=2, source_address=(a, 0))
                ouvertes.append(s)               # TCP ouvert, aucun octet TLS : la place reste prise jusqu'au délai
            except OSError:
                pass
    time.sleep(1)
PY
LP=$!
sleep 5
o=$(agent battement sain); r 3 "Récepteur saturé : le battement du poste sain est refusé" "pas de 200" "$o" "$(grep -q '^200' <<<"$o"; [ $? = 1 ]; echo $?)"
sleep $((DELAI + 25))
q=$(quarantaine && echo 1 || echo 0)
r 4 "Silence > délai PENDANT la saturation : poste sain NON isolé (audit VPN-6)" "quarantaine=0" "quarantaine=$q" "$([ "$q" = 0 ]; echo $?)"
n=$(evts msg.postes_recepteur_sature)
r 5 "... alerte « récepteur saturé » journalisée à la place" "≥ 1" "msg.postes_recepteur_sature=$n" "$([ "${n:-0}" -ge 1 ]; echo $?)"
s=$(python3 -c "import json;d=json.load(open('$T/var/sante.json'));print(d.get('refus_places',0))" 2>/dev/null)
r 6 "Santé du récepteur : refus faute de place comptés" "> 0" "refus_places=$s" "$([ "${s:-0}" -gt 0 ]; echo $?)"

# ------------------------------------------------------------------ saturation levée : le poste muet est de nouveau isolé
kill "$LP" 2>/dev/null; wait "$LP" 2>/dev/null; LP=""
sleep 20
o=$(agent battement sain); r 7 "Saturation levée : battement accepté" "200" "$o" "$(grep -q '^200' <<<"$o"; echo $?)"
sleep $((DELAI + 5))
for _ in $(seq 1 40); do quarantaine && break; sleep 1; done
q=$(quarantaine && echo 1 || echo 0)
r 8 "Récepteur sain, poste muet (agent arrêté) : isolé (audit M7 intact)" "quarantaine=1" "quarantaine=$q" "$([ "$q" = 1 ]; echo $?)"

echo; echo "Résultat : $OK réussis, $KO ratés. Tableau : $OUT"
echo >> "$OUT"; echo "**Résultat : $OK réussis, $KO ratés** ($(date '+%Y-%m-%d %H:%M'))" >> "$OUT"
[ "$KO" = 0 ]
