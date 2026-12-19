# IA-N Pare-feu — garde « hors dossier » des essais lancés en root (17/12/2026), à SOURCER (porte et batterie).
# Cas réel : banc/essai-maj-adapter.sh, joué en root par la porte, a posé des fichiers d'ajout dans le VRAI
# /etc/systemd/system du serveur de banc. Instantané (chemin, type, mode, propriétaire, sha256 ; liens = cible) des
# dossiers ci-dessous AVANT et APRÈS l'essai (banc/garde-hors-dossier.py) ; le moindre ajout, changement ou retrait =
# REFUS, essai et chemins nommés. JAMAIS de nettoyage : seuls les deux relevés temporaires de la garde sont retirés,
# rien n'est remis ni effacé dans /etc ou /var/lib (détecter et refuser seulement).
#   garde_hd <essai> <commande...>   : code de la commande ; 85 si l'essai a touché un dossier relevé
#                                      (hors root : la commande seule, sans relevé ; GARDE_HD_TOUJOURS=1 pour l'essai)
#   garde_hd_avant <fichier>         : relevé de début (batterie, autour d'une série)
#   garde_hd_apres <essai> <fichier> : relevé de fin, comparaison ; 1 + lignes HORS-DOSSIER si changement
#   garde_hd_serie_gardee <série>    : 0 si la série de la batterie est gardée (toute série non nommée dans les
#                                      exceptions avec sa raison)
# Variables (de la porte ou de la batterie, jamais de l'environnement pour les dossiers) : GARDE_HD_PY (python),
# GARDE_HD_JOURNAL (fichier où chaque refus est ajouté). GARDE_HD_RACINES est FIXÉE ici ; seul l'essai de la garde
# (banc/essai-garde-hors-dossier.sh) la remplace, après avoir sourcé ce fichier, par des copies temporaires.
# Licence : GPL-3.0-or-later
GARDE_HD_ICI=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
GARDE_HD_OUTIL="$GARDE_HD_ICI/garde-hors-dossier.py"
GARDE_HD_EXCEPTIONS="$GARDE_HD_ICI/garde-hors-dossier-exceptions.txt"
# X-B12 (vérification de 1c4adb8, 17/12) : + /etc/apparmor.d et /var/lib/ianpf (même liste que RACINES de l'outil)
GARDE_HD_RACINES=(/etc/systemd /etc/tmpfiles.d /etc/ianpf /etc/apparmor.d /var/lib/ianpf /var/lib/ianpf-adapter
                  /var/lib/ianpf-restauration /run/systemd/system systemd:unites)
# p32n1 (18/12) : séries de la BATTERIE = HORS PRODUIT seulement. Une preuve sur la box installée change l'état du
# produit par ses propres commandes (réglages, /var/lib/ianpf, unités ianpf-* activées ou réécrites) et les minuteries
# du produit y écrivent à toute heure : rien de cela n'est imputé à une série. Restent relevés : /etc/systemd et
# /run/systemd/system (hors unités ianpf-*, unités du banc ianpf-banc* comprises), /etc/tmpfiles.d, /etc/apparmor.d,
# état des unités (systemd:unites, filtré de même). La porte, elle, garde GARDE_HD_RACINES en entier.
GARDE_HD_RACINES_SERIE=(/etc/systemd /etc/tmpfiles.d /etc/apparmor.d /run/systemd/system systemd:unites)
GARDE_HD_PY=${GARDE_HD_PY:-$(command -v python3 || command -v python)}
# Z-M3 (vérification de c287570) : produit en marche ou non, évalué UNE fois par passage (au chargement de ce fichier) :
# une série qui arrête puis relance l'agent garde les mêmes exceptions avant et après
if [ -z "${GARDE_HD_PRODUIT_ACTIF:-}" ]; then
  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet ianpf-agent.service 2>/dev/null; then
    GARDE_HD_PRODUIT_ACTIF=1
  else
    GARDE_HD_PRODUIT_ACTIF=0
  fi
fi
export GARDE_HD_PRODUIT_ACTIF

garde_hd_avant() { "$GARDE_HD_PY" -I "$GARDE_HD_OUTIL" instantane --exceptions "$GARDE_HD_EXCEPTIONS" "$1" "${GARDE_HD_RACINES[@]}"; }
# séries de la batterie (p32n1) : relevé HORS PRODUIT, à comparer par « garde_hd_apres <série> <relevé> hors-produit »
garde_hd_avant_serie() { "$GARDE_HD_PY" -I "$GARDE_HD_OUTIL" instantane --exceptions "$GARDE_HD_EXCEPTIONS" "$1" "${GARDE_HD_RACINES_SERIE[@]}"; }

garde_hd_apres() {   # <essai> <relevé d'avant> [niveau : trace (défaut, porte) | contenu | hors-produit (séries)]
  local r rc=0 apres="$2.apres" rac=("${GARDE_HD_RACINES[@]}")
  [ "${3:-}" = hors-produit ] && rac=("${GARDE_HD_RACINES_SERIE[@]}")
  if ! "$GARDE_HD_PY" -I "$GARDE_HD_OUTIL" instantane --exceptions "$GARDE_HD_EXCEPTIONS" "$apres" "${rac[@]}"; then
    r="HORS-DOSSIER $1 : relevé d'après impossible (garde non jouée = refus)"; rc=1
  else
    r=$("$GARDE_HD_PY" -I "$GARDE_HD_OUTIL" comparer --niveau "${3:-trace}" "$1" "$2" "$apres" "$GARDE_HD_EXCEPTIONS" 2>&1) || rc=1
  fi
  rm -f "$apres"
  if [ "$rc" != 0 ]; then
    printf '%s\n' "$r"
    [ -n "${GARDE_HD_JOURNAL:-}" ] && printf '%s\n' "$r" >> "$GARDE_HD_JOURNAL"
  fi
  return "$rc"
}

# TUBE FERMÉ (porte du 17/12) : un producteur qui écrit dans un tube déjà fermé (« echo "$gros" | grep -q », « | head »)
# écrit « write error: Broken pipe » quand SIGPIPE est IGNORÉ (unité systemd : IgnoreSIGPIPE=yes par défaut, hérité).
# 1) la commande d'un essai est lancée avec SIGPIPE remis par défaut (comme dans un terminal) quand env le permet ;
# 2) GARDE_HD_SORTIE (fichier de sortie de la porte) : toute ligne « Broken pipe » écrite pendant l'essai = ÉCHEC 86,
#    essai nommé (une sortie perdue en silence est un essai qui n'a pas tout vérifié).
# Y-B10 (vérification de 30a9359) : GARDE_HD_SIGPIPE=ignore (passage de fin de la porte, garde_hd_rejouer) lance
# la commande avec SIGPIPE IGNORÉ, comme sous systemd : le contrôle « Broken pipe » y a enfin une occasion de voir.
# Y-B9 : « cannot create temp file for here-document » (<<< d'une grande variable sans dossier temporaire : la commande
# n'est PAS lancée et rend 1 ; un contrôle négatif « ! grep … <<< » passerait au vert) = même refus.
if [ "${GARDE_HD_SIGPIPE:-}" != ignore ]; then
  GARDE_HD_SIGPIPE=non
  env --default-signal=PIPE true >/dev/null 2>&1 && GARDE_HD_SIGPIPE=oui
fi
RE_TUBE_FERME='write error: Broken pipe|: Broken pipe$|BrokenPipeError|couldn.t write .*Broken pipe|cannot create temp file for here.document'
# Z-M3 (vérification de c287570) : messages de ssh (connexion coupée exprès par un essai : outillage, pas une sortie
# d'essai perdue) écartés par leur forme EXACTE ; tout autre « Broken pipe » reste un refus
RE_TUBE_SSH='^(client_loop: send disconnect: Broken pipe|packet_write_wait: Connection to .* port [0-9]+: Broken pipe|Write failed: Broken pipe|Connection to [^ ]+ closed by remote host\.)$'

garde_hd_tubes() {   # <essai|série> <fichier de sortie> : 0 si aucune ligne « tube fermé » ; sinon 1, ligne nommée
  local nt
  nt=$(grep -avE "$RE_TUBE_SSH" "$2" 2>/dev/null | grep -acE "$RE_TUBE_FERME")   # AA-B6 : -a (octet nul)
  [ "${nt:-0}" = 0 ] && return 0
  echo "TUBE-FERMÉ $1 : $nt ligne(s) « Broken pipe » ou here-document impossible (sortie perdue) — REFUS"
  [ -n "${GARDE_HD_JOURNAL:-}" ] && echo "TUBE-FERMÉ $1 : $nt ligne(s) « Broken pipe »" >> "$GARDE_HD_JOURNAL"
  return 1
}

garde_hd_lancer() {   # <essai> <commande...> : la commande (SIGPIPE par défaut), puis le contrôle des tubes fermés
  local nom=$1 n0=0 rc nt; shift
  [ -n "${GARDE_HD_SORTIE:-}" ] && [ -f "$GARDE_HD_SORTIE" ] && n0=$(wc -c < "$GARDE_HD_SORTIE" | tr -d ' ')
  # Y-B10 : essais notés pour le passage de fin SANS remise (garde_hd_rejouer)
  [ -n "${GARDE_HD_REJEU:-}" ] && [ "$GARDE_HD_SIGPIPE" != ignore ] && printf '%q %q %s\n' "$PWD" "$nom" "$(printf '%q ' "$@")" >> "$GARDE_HD_REJEU"
  if [ "$GARDE_HD_SIGPIPE" = ignore ]; then
    ( trap '' PIPE; "$@" ); rc=$?
  elif [ "$GARDE_HD_SIGPIPE" = oui ] && [ "$(type -t "$1")" = file ]; then
    env --default-signal=PIPE "$@"; rc=$?
  else
    "$@"; rc=$?
  fi
  if [ -n "${GARDE_HD_SORTIE:-}" ] && [ -f "$GARDE_HD_SORTIE" ]; then
    nt=$(tail -c +"$((n0 + 1))" "$GARDE_HD_SORTIE" | grep -avE "$RE_TUBE_SSH" | grep -acE "$RE_TUBE_FERME")   # AA-B6 : -a
    if [ "${nt:-0}" != 0 ]; then
      echo "TUBE-FERMÉ $nom : $nt ligne(s) « Broken pipe » (sortie perdue par un tube fermé tôt) — REFUS" >&2
      [ -n "${GARDE_HD_JOURNAL:-}" ] && echo "TUBE-FERMÉ $nom : $nt ligne(s) « Broken pipe »" >> "$GARDE_HD_JOURNAL"
      [ "$rc" = 0 ] && rc=86
    fi
  fi
  return "$rc"
}

garde_hd() {   # <essai> <commande...>
  local nom=$1 d rc; shift
  if [ "$(id -u)" != 0 ] && [ "${GARDE_HD_TOUJOURS:-0}" != 1 ]; then garde_hd_lancer "$nom" "$@"; return; fi
  d=$(mktemp -d) || { echo "HORS-DOSSIER $nom : dossier temporaire impossible (garde non jouée = refus)" >&2; return 85; }
  if ! garde_hd_avant "$d/avant"; then
    echo "HORS-DOSSIER $nom : relevé d'avant impossible (garde non jouée = refus)" >&2
    [ -n "${GARDE_HD_JOURNAL:-}" ] && echo "HORS-DOSSIER $nom : relevé d'avant impossible" >> "$GARDE_HD_JOURNAL"
    rm -f "$d/avant"; rmdir "$d" 2>/dev/null; return 85
  fi
  garde_hd_lancer "$nom" "$@"; rc=$?
  garde_hd_apres "$nom" "$d/avant" >&2 || rc=85
  rm -f "$d/avant"; rmdir "$d" 2>/dev/null
  return "$rc"
}

garde_hd_rejouer() {   # Y-B10 : rejoue UNE fois, en fin de porte, les essais notés, SIGPIPE ignoré (comme systemd)
  # REJEU-NOMME (après 3127133) : un essai en échec au passage de fin n'était nommé nulle part (sortie jetée, rc=1
  # seul). Désormais « REJEU-ECHEC <essai> (code N) » + les 15 dernières lignes de sa sortie : sortie d'erreur,
  # GARDE_HD_JOURNAL et GARDE_HD_SORTIE (journal complet de la porte) ; la porte reprend le nom dans REFUS ÉTAPE.
  local l dir nom cmd rc=0 r n0 f msg sv=$GARDE_HD_SIGPIPE
  [ -n "${GARDE_HD_REJEU:-}" ] && [ -s "$GARDE_HD_REJEU" ] || return 0
  GARDE_HD_SIGPIPE=ignore
  while IFS= read -r l; do
    eval "set -- $l"; dir=$1; nom=$2; shift 2
    f=$(mktemp) || { echo "REJEU-ECHEC $nom (code 2) : fichier temporaire impossible" >&2; rc=1; continue; }
    n0=0; [ -n "${GARDE_HD_SORTIE:-}" ] && [ -f "$GARDE_HD_SORTIE" ] && n0=$(wc -c < "$GARDE_HD_SORTIE" | tr -d ' ')
    # REJEU-DOSSIER (après 0860359) : les essais lancés SANS « cd "$RACINE" » (essai-maj-ppa, essai_sans_droits…) notent
    # le dossier courant de la porte. Sous nobody (essai-maj-chaine), c'est souvent celui de root (/root, 0700) :
    # « cd » y échouait, l'essai n'était PAS joué et le passage de fin le comptait en échec, sans une ligne de sortie.
    # Même dossier que la porte = aucun cd (le processus y est déjà, comme au premier passage) ; cd impossible = dit.
    if [ "$dir" != "$PWD" ] && ! ( cd "$dir" ) 2>/dev/null; then
      msg="REJEU-ECHEC $nom (code 2) : dossier de l'essai inaccessible ($dir), essai NON rejoué"
      echo "$msg" >&2; [ -n "${GARDE_HD_JOURNAL:-}" ] && echo "$msg" >> "$GARDE_HD_JOURNAL"
      [ -n "${GARDE_HD_SORTIE:-}" ] && echo "$msg" >> "$GARDE_HD_SORTIE"
      rc=1
      rm -f "$f"
      continue
    fi
    if [ -n "${GARDE_HD_SORTIE:-}" ]; then
      ( [ "$dir" = "$PWD" ] || cd "$dir"; garde_hd "$nom-sans-remise" "$@" ) >"$f" 2>>"$GARDE_HD_SORTIE"; r=$?
    else
      ( [ "$dir" = "$PWD" ] || cd "$dir"; garde_hd "$nom-sans-remise" "$@" ) >"$f" 2>&1; r=$?
    fi
    if [ "$r" != 0 ]; then
      rc=1; msg="REJEU-ECHEC $nom (code $r)"
      { cat "$f"; [ -n "${GARDE_HD_SORTIE:-}" ] && [ -f "$GARDE_HD_SORTIE" ] && tail -c +"$((n0 + 1))" "$GARDE_HD_SORTIE"; } \
        | tail -n 15 | sed 's/^/    /' > "$f.fin"
      echo "$msg" >&2
      [ -n "${GARDE_HD_JOURNAL:-}" ] && { echo "$msg"; cat "$f.fin"; } >> "$GARDE_HD_JOURNAL"
      [ -n "${GARDE_HD_SORTIE:-}" ] && { echo "$msg (passage de fin, SIGPIPE ignoré) — fin de sa sortie :"; cat "$f.fin"; } >> "$GARDE_HD_SORTIE"
      rm -f "$f.fin"
    fi
    rm -f "$f"
  done < "$GARDE_HD_REJEU"
  GARDE_HD_SIGPIPE=$sv
  return "$rc"
}

garde_hd_serie_gardee() {   # <série> : 0 = gardée ; 1 = nommée dans les exceptions (avec sa raison)
  ! grep -qE "^serie[[:space:]]+$1[[:space:]]+[^[:space:]]" "$GARDE_HD_EXCEPTIONS" 2>/dev/null
}
