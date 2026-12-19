#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# Rejeu courrier (audit COU-1 à COU-24) sur la version installée : essais hors ligne des modules du
# nettoyeur, joués sur la copie des sources du paquet installé (etc/ y est « etc-modeles », outils/ absent :
# les essais le savent ; la page « Relier une boîte » de essai-courrier est sautée en root ou si /etc/ianpf
# existe, elle reste prouvée hors box). Le rejeu de la passerelle (Rspamd 4, SMTP, root, banc dégelé) est une
# série à part : banc/rejeu-passerelle-rspamd4.py. Usage : preuve-rejeu-courrier.sh <rapport.md>
R=${1:-/dev/stdout}
cd "$(dirname "$0")/.." || exit 2
J=$(mktemp -d /tmp/rejeu-courrier.XXXXXX) || exit 2     # journaux : dossier privé (pas de nom prévisible en root)
trap 'rm -rf "$J"' EXIT
{
  echo "# Rejeu courrier — $(date -Is)"
  for e in essai-courrier-audit.py essai-courrier.py essai-courrier-rspamd4.py essai-rspamd-sans-tiers.py; do
    timeout 900 python3 -I -B "banc/$e" > "$J/$e.log" 2>&1; rc_e=$?
    garder "$J/$e.log" "$e"   # RÈGLE BATTERIE : sortie COMPLÈTE de l'essai (passage 12 : 17 échecs sans détail)
    if [ "$rc_e" = 0 ]; then
      echo "- ✅ $e : $(tail -1 "$J/$e.log")"
    else
      echo "- ❌ $e : $(tail -1 "$J/$e.log")"
      grep -E '^(ÉCHEC|ECHEC|Traceback)' "$J/$e.log" | head -5 | sed 's/^/    /'
    fi
  done
} > "$R"
grep -q '❌' "$R" && exit 1 || exit 0
