#!/bin/bash
# IA-N Pare-feu — RÈGLE BATTERIE (10/12/2026) : rien de ce qu'une série exécute ne disparaît.
# À sourcer par les preuves (« . banc/sortie-serie.sh ») : avant d'effacer un dossier temporaire, ses journaux
# (*.log, *.txt, *.out, *.err) sont copiés EN ENTIER dans la sortie de la série :
#   - $IANPF_SORTIE_SERIE (posé par banc/batterie.sh : <passage>/<série>/sortie.log) s'il est inscriptible ;
#   - sinon sur la sortie d'erreur, que la batterie range dans <passage>/<série>.log puis dans sortie.log.
# Jamais tronqué, jamais filtré : c'est là qu'on lit le détail d'un échec (passage 12 : « 147 réussis, 17 échoués »
# d'essai-courrier.py sans une seule ligne d'échec dans le dossier).
# Licence : GPL-3.0-or-later

_sortie_serie_cible() {
  if [ -n "${IANPF_SORTIE_SERIE:-}" ] && [ -w "$IANPF_SORTIE_SERIE" ]; then echo "$IANPF_SORTIE_SERIE"; else echo /dev/stderr; fi
}

# garder <fichier> [libellé] : copie complète d'un journal
garder() {
  local f=$1 l=${2:-$1} c
  [ -f "$f" ] || return 0
  c=$(_sortie_serie_cible)
  { echo "===== sortie complète : $l ($(wc -c < "$f" 2>/dev/null) octets) ====="; cat -- "$f"; echo "===== fin : $l ====="; } >> "$c" 2>/dev/null
  return 0
}

# garder_journaux <dossier>… : copie complète de chaque journal texte des dossiers (récursif)
garder_journaux() {
  local d f
  for d in "$@"; do
    [ -d "$d" ] || continue
    while IFS= read -r -d '' f; do
      grep -Iq . "$f" 2>/dev/null || [ ! -s "$f" ] || continue   # texte seulement (un binaire n'est pas un journal)
      garder "$f"
    done < <(find "$d" -type f \( -name '*.log' -o -name '*.txt' -o -name '*.out' -o -name '*.err' \) -print0 2>/dev/null | sort -z)
  done
  return 0
}
