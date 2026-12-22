#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (porte, sans droits) des bas de la revue de sécurité corrigés le 16/12/2026 :
#   n° 24 : alerte « files manquantes » : « trafic COUPÉ » en inspection stricte (clé dédiée, 24 langues)
#   n° 25 : désinstallation : nom du pont lu dans la configuration (PONT=), br0 seulement par défaut
#   n° 26 : écran de la box créé fermé (umask 077) ; mot de passe Rspamd jamais en argument de commande
#   n° 27 : agent Windows : empreinte TLS donnée mais mal formée = refus (et non « tout certificat accepté »)
# Usage : bash banc/essai-revue-bas.sh        Licence : GPL-3.0-or-later
set -u
ICI=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK    $1"; else ko=$((ko+1)); echo "ECHEC $1 ${3:-}"; fi; }
I=$(tr -d '\r' < "$ICI/install.sh"); G=$(tr -d '\r' < "$ICI/bin/ianpf-inspection-garde"); D=$(tr -d '\r' < "$ICI/bin/ianpf-desinstaller")
# ---------------------------------------------------------------- n° 24
grep -q 'CLE_MANQUE=msg.inspection_files_manquantes_coupee; EFFET="le trafic de ces files est COUPÉ' <<<"$G" \
  && grep -q 'alerter critique "$CLE_MANQUE"' <<<"$G" && grep -q 'if \[ "$(head -c 8 /etc/ianpf/inspection-strict' <<<"$G"
v "n° 24 : garde : clé « coupée » choisie en inspection stricte" $?
python3 -I - "$ICI/ui/langues" <<'PY' > "$T/l24" 2>&1; v "n° 24 : msg.inspection_files_manquantes_coupee dans les 24 langues, mêmes paramètres, texte différent" $? "$(cat "$T/l24")"
import json, re, sys
manque = []
for c in "bg cs da de el en es et fi fr ga hr hu it lt lv mt nl pl pt ro sk sl sv".split():
    d = json.load(open(f"{sys.argv[1]}/{c}.json", encoding="utf-8"))
    a, b = d.get("msg.inspection_files_manquantes", ""), d.get("msg.inspection_files_manquantes_coupee", "")
    if not b or b == a or sorted(re.findall(r"\{\w+\}", a)) != sorted(re.findall(r"\{\w+\}", b)):
        manque.append(c)
print(manque); sys.exit(1 if manque else 0)
PY
# ---------------------------------------------------------------- n° 25
awk '/^PONT_DES=/{print} /^PONT_DES=\$\{PONT_DES/{print; exit}' <<<"$D" | sed "s#/etc/ianpf/ianpf.conf#$T/conf#" > "$T/pont.sh"
pont() { printf '%s\n' "$1" > "$T/conf"; bash -c ". '$T/pont.sh'; echo \"\$PONT_DES\""; }
v "n° 25 : PONT=br-lan lu" "$([ "$(pont 'PONT=br-lan')" = br-lan ]; echo $?)"
v "n° 25 : PONT=\"brx\" (guillemets) lu" "$([ "$(pont 'PONT="brx"')" = brx ]; echo $?)"
v "n° 25 : sans PONT : br0" "$([ "$(pont 'MODE=production')" = br0 ]; echo $?)"
v "n° 25 : valeur piégée (PONT=\"\$(id)\") : br0, rien d'exécuté" "$([ "$(pont 'PONT="$(touch '"$T"'/x)"')" = br0 ] && [ ! -e "$T/x" ]; echo $?)"
! grep -qE 'ip link (show|delete) br0' <<<"$D" && grep -q 'if ip link show "$PONT_DES"' <<<"$D" && grep -q 'ip link delete "$PONT_DES" type bridge' <<<"$D"
v "n° 25 : garde de câblage et retrait du pont sur \$PONT_DES (plus de br0 en dur)" $?
# ---------------------------------------------------------------- n° 26
awk '/^  \( umask 077; \{$/{f=1} f{print} f && /ianpf.issue \)$/{exit}' <<<"$I" | grep -q '} > /etc/issue.d/ianpf.issue )'
v "n° 26 : écran de la box écrit sous umask 077" $?
! grep -qE 'rspamadm pw[^|]* -p' <<<"$I"; v "n° 26 : plus aucun « rspamadm pw … -p <mot de passe> »" $?
if command -v rspamadm >/dev/null; then
  awk '/^rspamd_empreinte\(\) \{/{f=1} f{print} f && /^}$/{exit}' <<<"$I" | sed "s#/etc/ianpf/courrier/rspamd-controleur#$T/mdp#" > "$T/r.sh"
  printf 'essai-mdp-%s' "$RANDOM$RANDOM" > "$T/mdp"
  # motif lu par grep DANS LE FICHIER (-f) : plus de « $(cat …) » tué en pleine écriture à l'arrêt de la sonde (Broken pipe
  # quand SIGPIPE est ignoré, porte du 17/12) ; le mot de passe n'est pas non plus dans la ligne de commande de la sonde
  ( while :; do grep -lsaFf "$T/mdp" /proc/[0-9]*/cmdline >> "$T/vu" 2>/dev/null; done ) & SP=$!
  h=$(bash -c ". '$T/r.sh'; rspamd_empreinte" 2>/dev/null | tr -d '\r' | grep -E '^\$[0-9]+\$[A-Za-z0-9+/=._-]{8,}\$[A-Za-z0-9+/=._-]{16,}$' | tail -1)
  kill $SP 2>/dev/null; wait $SP 2>/dev/null
  v "n° 26 : empreinte Rspamd obtenue par pseudo-terminal" "$([ -n "$h" ]; echo $?)"
  v "n° 26 : mot de passe jamais vu dans la ligne de commande d'un processus" "$([ ! -s "$T/vu" ]; echo $?)" "$(head -c 200 "$T/vu" 2>/dev/null)"
else
  v "n° 26 : rspamadm absent : essai de l'empreinte SAUTÉ (= échec)" 1
fi
# ---------------------------------------------------------------- n° 27 (agent Windows ; exécutable essayé sous Windows)
P=$(tr -d '\r' < "$ICI/postes/agent-windows/src/Programme.cs" | sed '1s/^\xEF\xBB\xBF//')
awk '/case "--appairer":/{f=1} f{print} f && /case "--etat":/{exit}' <<<"$P" > "$T/app"
grep -q 'if (empreinte.Length > 0 && Reseau.Normaliser(empreinte).Length == 0)' "$T/app" && grep -q 'return 2; }' "$T/app" \
  && grep -q 'if (!Console.IsInputRedirected || empreinte.Length == 0) return 2;' "$T/app" \
  && grep -q 'Reseau.Appairer(args\[1\], port, args\[2\], empreinte,' "$T/app"
v "n° 27 : --appairer refuse une empreinte donnée mais mal formée AVANT tout contact (plus « aucune empreinte »)" $?
echo "== essai-revue-bas : $ok OK, $ko échec(s)"
[ $ko = 0 ]
