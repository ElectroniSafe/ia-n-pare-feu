#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE de P29-EXEC sur les droits ENREGISTRÉS dans git (17/12/2026).
# Constat : 7 essais du banc étaient en 100644 dans le dépôt (adapter-retour, garde-hors-dossier,
# portail-revue-171226, restauration-171226, restauration-suite-171226, verification-732d921, verification-937cc39) ;
# essai-maj-chaine (porte construite depuis le dépôt, en root sous Linux) les a refusés, mais une porte jouée sur une
# copie dont les droits venaient d'ailleurs (archive faite sous Windows, où tout fichier « #! » paraît exécutable)
# était verte. P29 lisait les droits du DISQUE seulement.
#   M1  dépôt : tout fichier « #! » de bin/ agent/ banc/ outils/ install.sh est en 100755 dans git (git ls-files -s) ;
#       hors dépôt (copie extraite par essai-maj-chaine) : le même contrôle sur les droits du disque
#   M2  porte : le contrôle « P29-EXEC bis » lit git ls-files -s ; joué sur un petit dépôt jetable : un script « #! »
#       en 100644 est REFUSÉ en le nommant même quand le disque le dit exécutable ; en 100755, rien
#   bash banc/essai-p29-modes-git.sh [racine]   (racine = un dépôt git ; ex. clone local de l'ancien commit -> échec)
# Aucun réseau. Code 0 = tout passe.
# Licence : GPL-3.0-or-later
set -u
RACINE=$(cd "${1:-$(dirname "$0")/..}" && pwd)
ok=0; ko=0
bon() { ok=$((ok + 1)); echo "OK   $1"; }
mauvais() { ko=$((ko + 1)); echo "ECHEC $1"; }
T=$(mktemp -d) || exit 2
nettoyer() { [ -n "${T:-}" ] && [ -d "$T" ] && case "$T" in /tmp/*|/var/tmp/*|*/Temp/*|*/tmp/*) rm -r "$T" ;; esac; }
trap nettoyer EXIT

# M1 : droits enregistrés du dépôt
if git -C "$RACINE" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  manq=""
  while IFS= read -r -d '' l; do
    m=${l%% *}; f=${l#*$'\t'}
    case "$f" in *.bak*) continue ;; esac
    [ "$m" = 100644 ] && head -c2 "$RACINE/$f" 2>/dev/null | grep -q '^#!' && manq="$manq $f"
  done < <(cd "$RACINE" && git ls-files -s -z -- bin agent banc outils install.sh)
  [ -z "$manq" ] && bon "M1 dépôt : tout script « #! » de bin agent banc outils install.sh en 100755 dans git" \
    || mauvais "M1 scripts « #! » en 100644 dans git :$manq"
else
  # porte du 17/12 (essai-maj-chaine : porte jouée sur une COPIE extraite, hors dépôt) : pas de droits enregistrés à
  # lire ; ce sont alors les droits du DISQUE de la copie qui sont contrôlés (même règle : « #! » = exécutable)
  manq=""
  while IFS= read -r -d '' f; do
    case "$f" in *.bak*|*/__pycache__/*) continue ;; esac
    head -c2 "$RACINE/$f" 2>/dev/null | grep -q '^#!' && [ ! -x "$RACINE/$f" ] && manq="$manq $f"
  done < <(cd "$RACINE" && find bin agent banc outils install.sh -type f -print0 2>/dev/null)
  [ -z "$manq" ] && bon "M1 hors dépôt git (copie extraite) : tout script « #! » exécutable sur le disque" \
    || mauvais "M1 hors dépôt git : scripts « #! » non exécutables sur le disque :$manq"
fi

# M2 : le contrôle de la porte, extrait et joué sur un dépôt jetable
CV="$RACINE/outils/construire-version.sh"
BLOC=$(awk '/P29-EXEC bis/{f=1} f&&/^  if git -C "\$RACINE" rev-parse/{g=1} g{print} g&&/^  fi$/{exit}' "$CV")
if [ -z "$BLOC" ] || ! grep -q 'git ls-files -s -z' <<<"$BLOC"; then
  mauvais "M2 porte : aucun contrôle des droits enregistrés dans git (P29 ne lit que le disque)"
else
  D="$T/depot"; mkdir -p "$D/banc"
  git init -q "$D" && git -C "$D" config user.email essai@example.invalid && git -C "$D" config user.name essai && git -C "$D" config core.autocrlf false
  printf '#!/bin/sh\nexit 0\n' > "$D/banc/essai-x.sh"; chmod 755 "$D/banc/essai-x.sh"
  printf 'pas un script\n' > "$D/banc/donnees.txt"
  git -C "$D" add banc && git -C "$D" update-index --chmod=-x banc/essai-x.sh
  jouer() {   # -> $NX $ERR $KO (étape refusée)
    local RACINE=$D nx=0 err=0; ETAPE_KO=""
    etape_ko() { [ -n "$ETAPE_KO" ] || ETAPE_KO="$1 (code $2)"; }
    eval "$BLOC" 2>"$T/sortie"
    NX=$nx; ERR=$err; KO=$ETAPE_KO
  }
  jouer
  [ "$ERR" = 1 ] && [ "$NX" = 1 ] && grep -q 'banc/essai-x.sh' <<<"$KO" \
    && bon "M2 script « #! » en 100644 dans git (disque exécutable) : REFUS nommant banc/essai-x.sh" \
    || mauvais "M2 100644 non refusé (err=$ERR nx=$NX étape=$KO)"
  git -C "$D" update-index --chmod=+x banc/essai-x.sh
  jouer
  [ "$ERR" = 0 ] && [ "$NX" = 0 ] && bon "M2 en 100755 : rien (fichier sans « #! » ignoré)" || mauvais "M2 100755 refusé (err=$ERR nx=$NX $KO)"
fi
echo "== essai-p29-modes-git : $ok OK, $ko échec(s)"
[ "$ko" = 0 ] && [ "$ok" -gt 0 ]
