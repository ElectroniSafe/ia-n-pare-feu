#!/bin/bash
# IA-N Pare-feu — preuve au banc des signatures hors ligne (09/12/2026) : ET Open (suricata-update) et ClamAV (freshclam) SANS
# réseau, sur la box installée, avec les vrais outils. Attendu : code 0, règles et bases présentes gardées à l'octet,
# évènement « listes non à jour depuis <dernier succès> » au journal, Suricata et clamd toujours actifs.
# Sans réseau = espace de noms réseau VIDE (unshare -n) : rien ne peut sortir, la garde de la batterie ne voit rien.
#   sudo banc/preuve-signatures.sh [fichier-resultat.md]
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : ces essais ne tournent que sur le banc (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
OUT=${1:-/var/lib/ianpf/preuve-signatures.md}
SIG=/opt/ianpf/bin/ianpf-signatures
EVTS=/var/lib/ianpf/evenements.jsonl
REGLES=/var/lib/ianpf/suricata-regles/suricata.rules   # 09/12/2026 : dossier des règles à nous (ianpf-suricata-conf)
OK=0; KO=0
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"
echo "|---|---|---|---|---|" >> "$OUT"
r() { local v; if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $(echo "$4" | tr '|\n' '/ ' | cut -c1-160) | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
X() { if [ -n "${NETNS:-}" ]; then ip netns exec "$NETNS" "$@"; else "$@"; fi; }
actifs() { local u; for u in ianpf-suricata clamav-daemon ianpf-unbound ianpf-agent; do systemctl is-active --quiet "$u" && printf '%s ' "$u"; done; }
empreinte() { find "$@" -maxdepth 1 -type f \( -name '*.rules' -o -name '*.cvd' -o -name '*.cld' \) -print0 2>/dev/null \
  | sort -z | xargs -0 -r sha256sum | sha256sum | cut -c1-16; }
nb_evs() { grep -c '"msg.listes_non_a_jour"' "$EVTS" 2>/dev/null || echo 0; }

[ -x "$SIG" ] || { r S0 "ianpf-signatures installé" "présent" "absent" 1; exit 1; }
a0=$(actifs); r S0 "services avant l'essai" "ianpf-suricata actif" "${a0:-aucun}" $(grep -q 'ianpf-suricata ' <<<"$a0"; echo $?)
h_s=$(empreinte "$(dirname "$REGLES")"); h_c=$(empreinte /var/lib/clamav); n0=$(nb_evs)
avant=$($SIG etat)

t0=$(date +%s); unshare -n env IANPF_SIGNATURES_DELAI=120 "$SIG" suricata >/dev/null 2>&1; rc=$?; d=$(( $(date +%s) - t0 ))
r S1 "ET Open sans réseau (vrai suricata-update)" "code 0, règles gardées" "code $rc en ${d}s, règles $([ "$(empreinte "$(dirname "$REGLES")")" = "$h_s" ] && echo identiques || echo MODIFIÉES)" \
  $([ $rc = 0 ] && [ "$(empreinte "$(dirname "$REGLES")")" = "$h_s" ] && [ -s "$REGLES" ]; echo $?)
unshare -n env IANPF_SIGNATURES_DELAI=120 "$SIG" clamav >/dev/null 2>&1; rc=$?
r S2 "ClamAV sans réseau (vrai freshclam ou contrôle d'âge)" "code 0, bases gardées" "code $rc, bases $([ "$(empreinte /var/lib/clamav)" = "$h_c" ] && echo identiques || echo MODIFIÉES)" \
  $([ $rc = 0 ] && [ "$(empreinte /var/lib/clamav)" = "$h_c" ]; echo $?)
n1=$(nb_evs)
# 09/12/2026 : « \" » dans une expression de f-string = SyntaxError (Python 3.12 à 3.14), masquée par 2>/dev/null :
# la liste sortait toujours vide (« 2 nouveau(x) : ») alors que les évènements étaient au journal
dern=$(grep '"msg.listes_non_a_jour"' "$EVTS" 2>/dev/null | tail -2 | python3 -c 'import json,sys
print(" ; ".join("%s depuis %s" % (e["params"].get("source"), e["params"].get("depuis")) for e in map(json.loads, sys.stdin)))' 2>/dev/null)
r S3 "évènements « listes non à jour depuis … »" "ET Open au moins (ClamAV aussi, sauf service freshclam actif et base récente)" "$((n1 - n0)) nouveau(x) : $dern" $([ $((n1 - n0)) -ge 1 ] && grep -q 'suricata depuis' <<<"$dern"; echo $?)
apres=$($SIG etat)
python3 - "$avant" "$apres" <<'PY'
import json, sys
a, b = (json.loads(x or "{}") for x in sys.argv[1:3])
ok = all((a.get(s) or {}).get("dernier_succes") == (b.get(s) or {}).get("dernier_succes") and (b.get(s) or {}).get("dernier_echec")
         for s in ("suricata",))
sys.exit(0 if ok else 1)
PY
r S4 "date du dernier succès conservée, échec daté" "inchangée / datée" "$apres" $?
a1=$(actifs); r S5 "services après l'essai (aucun ne tombe)" "mêmes services actifs : ${a0:-aucun}" "${a1:-aucun}" $([ "$a1" = "$a0" ] && [ -n "$a0" ]; echo $?)
X nft list tables 2>/dev/null | grep -q 'inet ianpf'; rc=$?; r S6 "pare-feu toujours chargé" "table inet ianpf" "$(X nft list tables 2>/dev/null | grep -c 'inet ianpf') table(s)" $rc
echo "== preuve-signatures : $OK ✅ / $KO ❌"
[ $KO = 0 ]
