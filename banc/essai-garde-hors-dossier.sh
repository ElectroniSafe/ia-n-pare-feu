#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE de la garde « hors dossier » des essais lancés en root (17/12/2026).
# Cas réel : banc/essai-maj-adapter.sh, joué en root par la porte, a posé des fichiers d'ajout dans le VRAI
# /etc/systemd/system du serveur de banc, sans qu'aucun contrôle ne le voie. Ici, sur des COPIES temporaires des
# dossiers relevés (jamais le vrai /etc) :
#   G1  un faux essai qui écrit dans <copie>/etc/systemd/system -> refus (code 85) nommant l'essai ET le chemin ; le
#       fichier posé est LAISSÉ en place (la garde ne nettoie jamais) ; refus inscrit au journal de la porte
#   G2  un essai propre (écrit seulement dans son dossier) -> rien, son code de sortie est rendu tel quel (0 ou 3)
#   G3  contenu changé, mode changé, fichier retiré, lien redirigé, ajout dans /var/lib/ianpf-adapter -> refusés
#   G4  exception = UN chemin précis + raison : prise ; joker, dossier relevé entier, parent, relatif, sans raison -> refus
#   G5  porte (outils/construire-version.sh) : garde sourcée, CHAQUE essai du banc joué par controles_avant_paquet
#       encadré par garde_hd sous SON nom, refus prioritaire dans « REFUS ÉTAPE »
#   G6  batterie (banc/batterie.sh) : relevé avant/après chaque série ; toute série non gardée nommée dans
#       banc/garde-hors-dossier-exceptions.txt avec sa raison ; aucun essai hors ligne (essai-*) excepté
#   G7  aucun nettoyage : ni l'outil ni la garde ne retirent, ne déplacent ni ne réécrivent rien dans les dossiers relevés
#   bash banc/essai-garde-hors-dossier.sh [racine]
#   (racine : par défaut le dépôt ; sert à rejouer l'essai sur l'ANCIEN code (git archive 1c4adb8), qui doit échouer)
# Aucun réseau, aucun root requis (GARDE_HD_TOUJOURS=1 force la garde hors root pour l'essai). Code 0 = tout passe.
# Licence : GPL-3.0-or-later
set -u
RACINE=$(cd "${1:-$(dirname "$0")/..}" && pwd)
ok=0; ko=0
bon() { ok=$((ok + 1)); echo "OK   $1"; }
mauvais() { ko=$((ko + 1)); echo "ECHEC $1"; }
fin() { echo "== essai-garde-hors-dossier : $ok OK, $ko échec(s)"; [ "$ko" = 0 ] && [ "$ok" -gt 0 ]; exit $?; }
T=$(mktemp -d) || exit 2
nettoyer() { [ -n "${T:-}" ] && [ -d "$T" ] && case "$T" in /tmp/*|/var/tmp/*|*/Temp/*|*/tmp/*) rm -r "$T" ;; esac; }
trap nettoyer EXIT

GHD_SH="$RACINE/banc/garde-hors-dossier.sh"
if [ ! -f "$GHD_SH" ] || [ ! -f "$RACINE/banc/garde-hors-dossier.py" ]; then
  mauvais "G0 garde hors dossier absente (banc/garde-hors-dossier.sh / .py) : un essai root peut écrire dans /etc sans refus"
  CV="$RACINE/outils/construire-version.sh"
  grep -q 'garde_hd' "$CV" 2>/dev/null && bon "G5 porte : garde citée" || mauvais "G5 porte : aucun essai root encadré par une garde"
  grep -q 'garde_hd' "$RACINE/banc/batterie.sh" 2>/dev/null && bon "G6 batterie : garde citée" || mauvais "G6 batterie : aucune série encadrée par une garde"
  fin
fi
# shellcheck source=/dev/null
. "$GHD_SH"
# X-B12 (vérification de 1c4adb8) : + /etc/apparmor.d et /var/lib/ianpf
RAC_ATT="/etc/systemd /etc/tmpfiles.d /etc/ianpf /etc/apparmor.d /var/lib/ianpf /var/lib/ianpf-adapter /var/lib/ianpf-restauration /run/systemd/system systemd:unites"
[ "${GARDE_HD_RACINES[*]}" = "$RAC_ATT" ] && "$GARDE_HD_PY" -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import importlib.util as u
s = u.spec_from_file_location("g", sys.argv[1] + "/garde-hors-dossier.py"); m = u.module_from_spec(s); s.loader.exec_module(m)
print(" ".join(m.RACINES))' "$RACINE/banc" | tr -d '\r' | grep -qxF "$RAC_ATT" \
  && bon "G0 dossiers relevés (outil et garde identiques) : $RAC_ATT" \
  || mauvais "G0 dossiers relevés inattendus : ${GARDE_HD_RACINES[*]}"

# copies temporaires des dossiers relevés (jamais le vrai /etc)
E="$T/sys"; mkdir -p "$E/etc/systemd/system/multi-user.target.wants" "$E/etc/tmpfiles.d" "$E/etc/ianpf" \
  "$E/var/lib/ianpf-adapter" "$E/propre"
printf '[Service]\nLimitNOFILE=4096\n' > "$E/etc/systemd/system/ianpf-agent.service"
printf 'd /run/ianpf 0750 root root -\n' > "$E/etc/tmpfiles.d/ianpf.conf"
printf 'MODE=production\n' > "$E/etc/ianpf/ianpf.conf"
printf 'secret de banc\n' > "$E/etc/ianpf/a-retirer"
ln -s ../ianpf-agent.service "$E/etc/systemd/system/multi-user.target.wants/ianpf-agent.service" 2>/dev/null
GARDE_HD_RACINES=("$E/etc/systemd" "$E/etc/tmpfiles.d" "$E/etc/ianpf" "$E/var/lib/ianpf-adapter" "$E/var/lib/ianpf-restauration")
GARDE_HD_TOUJOURS=1
GARDE_HD_JOURNAL="$T/journal"; : > "$GARDE_HD_JOURNAL"
GARDE_HD_EXCEPTIONS_REEL=$GARDE_HD_EXCEPTIONS
GARDE_HD_EXCEPTIONS="$T/exceptions-vides.txt"; : > "$GARDE_HD_EXCEPTIONS"

lancer() {   # <nom> <script> -> $R (code) $S (sortie d'erreur de la garde)
  local nom=$1; shift
  S=$(garde_hd "$nom" bash -c "$1" 2>&1 >/dev/null); R=$?
}

# G1 : faux essai qui écrit dans /etc/systemd/system
lancer essai-faux-dropin "mkdir -p '$E/etc/systemd/system/ianpf-portail.service.d' && printf '[Service]\nTimeoutStopSec=20\n' > '$E/etc/systemd/system/ianpf-portail.service.d/ianpf-adapter.conf'"
[ "$R" = 85 ] && bon "G1 faux essai écrivant dans etc/systemd/system : refusé (code 85)" || mauvais "G1 faux essai : code $R (85 attendu) ; $S"
grep -q 'HORS-DOSSIER essai-faux-dropin : ajouté .*etc/systemd/system/ianpf-portail.service.d/ianpf-adapter.conf' <<<"$S" \
  && bon "G1 refus nommant l'essai (essai-faux-dropin) et le chemin du fichier posé" || mauvais "G1 refus sans nom ni chemin : $S"
grep -q 'ajouté .*etc/systemd/system/ianpf-portail.service.d (' <<<"$S" \
  && bon "G1 dossier créé par l'essai nommé aussi" || mauvais "G1 dossier créé non signalé : $S"
[ -f "$E/etc/systemd/system/ianpf-portail.service.d/ianpf-adapter.conf" ] \
  && bon "G1 aucun nettoyage : le fichier posé par l'essai est LAISSÉ (à examiner à la main)" || mauvais "G1 la garde a retiré le fichier"
grep -q 'essai-faux-dropin' "$GARDE_HD_JOURNAL" && bon "G1 refus inscrit au journal de la porte" || mauvais "G1 journal de la porte vide"
# l'état pollué devient la référence de l'essai suivant (seul l'essai fautif est nommé)
: > "$GARDE_HD_JOURNAL"

# G2 : essais propres
lancer essai-propre "printf x > '$E/propre/fichier'; true"
[ "$R" = 0 ] && [ -z "$S" ] && bon "G2 essai propre (écrit dans son dossier) : rien, code 0" || mauvais "G2 essai propre : code $R ; $S"
lancer essai-propre-ko "exit 3"
[ "$R" = 3 ] && [ -z "$S" ] && bon "G2 essai propre en échec : son code (3) rendu tel quel" || mauvais "G2 code de l'essai perdu : $R ; $S"
[ ! -s "$GARDE_HD_JOURNAL" ] && bon "G2 journal de la porte vide après des essais propres" || mauvais "G2 journal non vide : $(cat "$GARDE_HD_JOURNAL")"

# G3 : changements de toute nature
lancer essai-contenu "printf 'MODE=banc\n' > '$E/etc/ianpf/ianpf.conf'"
[ "$R" = 85 ] && grep -q 'essai-contenu : modifié .*etc/ianpf/ianpf.conf' <<<"$S" && bon "G3 contenu changé dans etc/ianpf : refusé, nommé" || mauvais "G3 contenu : $R ; $S"
lancer essai-retrait "rm -f '$E/etc/ianpf/a-retirer'"
[ "$R" = 85 ] && grep -q 'essai-retrait : supprimé .*etc/ianpf/a-retirer' <<<"$S" && bon "G3 fichier retiré : refusé, nommé" || mauvais "G3 retrait : $R ; $S"
lancer essai-tmpfiles "printf 'd /run/x 0755 root root -\n' > '$E/etc/tmpfiles.d/essai.conf'"
[ "$R" = 85 ] && grep -q 'essai-tmpfiles : ajouté .*etc/tmpfiles.d/essai.conf' <<<"$S" && bon "G3 ajout dans tmpfiles.d : refusé, nommé" || mauvais "G3 tmpfiles : $R ; $S"
lancer essai-manifeste "printf 'pose x - y\n' > '$E/var/lib/ianpf-adapter/9.9.9.manifeste'"
[ "$R" = 85 ] && grep -q 'essai-manifeste : ajouté .*var/lib/ianpf-adapter/9.9.9.manifeste' <<<"$S" && bon "G3 ajout dans /var/lib/ianpf-adapter : refusé, nommé" || mauvais "G3 manifeste : $R ; $S"
lancer essai-restauration "mkdir -p '$E/var/lib/ianpf-restauration'"
[ "$R" = 85 ] && grep -q 'essai-restauration : ajouté .*var/lib/ianpf-restauration' <<<"$S" && bon "G3 dossier relevé absent puis créé : refusé, nommé" || mauvais "G3 dossier créé : $R ; $S"
if [ "$(uname -s)" = Linux ]; then
  lancer essai-mode "chmod 600 '$E/etc/tmpfiles.d/ianpf.conf'"
  [ "$R" = 85 ] && grep -q 'essai-mode : modifié .*etc/tmpfiles.d/ianpf.conf' <<<"$S" && bon "G3 mode changé : refusé, nommé" || mauvais "G3 mode : $R ; $S"
else bon "G3 changement de mode : joué sous Linux seulement (droits POSIX)"; fi
if [ -L "$E/etc/systemd/system/multi-user.target.wants/ianpf-agent.service" ]; then
  lancer essai-lien "ln -sfn /dev/null '$E/etc/systemd/system/multi-user.target.wants/ianpf-agent.service'"
  [ "$R" = 85 ] && grep -q 'essai-lien : modifié .*multi-user.target.wants/ianpf-agent.service (l .*-> l .*/dev/null' <<<"$S" \
    && bon "G3 lien redirigé (cible relevée, jamais suivie) : refusé, nommé" || mauvais "G3 lien : $R ; $S"
else bon "G3 lien redirigé : joué là où les liens symboliques existent (ici « ln -s » copie)"; fi

# G4 : exceptions précises seulement
CIBLE=$("$GARDE_HD_PY" -I -c 'import sys; print(sys.argv[1].replace("\\", "/"))' "$E/etc/ianpf/temoin")
{ printf 'chemin %s écrit par cet essai (fichier témoin réécrit volontairement)\n' "$CIBLE"
  # X-B12 : un fichier créé change la trace (mtime) de son dossier : le dossier est déclaré « vivant » (sa trace
  # seule ; chaque autre entrée reste comparée, voir le voisin ci-dessous)
  printf 'dossier-vivant %s dossier où cet essai réécrit son témoin\n' "${CIBLE%/temoin}"; } > "$T/exc-precise.txt"
GARDE_HD_EXCEPTIONS="$T/exc-precise.txt"
# AA-B5 (vérification de 9646e3b) : « chemin » = CONTENU seulement : la CRÉATION du fichier excepté est refusée ; un
# témoin déjà présent réécrit est pris
lancer essai-excepte-creation "printf t > '$E/etc/ianpf/temoin'"
[ "$R" = 85 ] && grep -q 'essai-excepte-creation : ajouté .*temoin' <<<"$S" && bon "G4 exception « contenu seulement » : CRÉATION du fichier refusée" \
  || mauvais "G4 création d'un fichier excepté non vue : $R ; $S"
lancer essai-excepte "printf u > '$E/etc/ianpf/temoin'"
[ "$R" = 0 ] && [ -z "$S" ] && bon "G4 exception = un chemin précis + raison : prise" || mauvais "G4 exception précise ignorée : $R ; $S"
lancer essai-excepte-voisin "printf t > '$E/etc/ianpf/temoin2'"
[ "$R" = 85 ] && grep -q 'temoin2' <<<"$S" && bon "G4 l'exception ne couvre QUE son chemin (voisin refusé)" || mauvais "G4 exception trop large : $R ; $S"
n=0
for e in "chemin /etc/systemd/system/* tous les fichiers d'ajout" "chemin /etc/systemd dossier relevé entier" \
         "chemin /etc fichier parent des dossiers relevés" "chemin etc/ianpf/x chemin relatif refusé" \
         "chemin /etc/ianpf/x" "chemin /etc/ianpf/../shadow chemin non normalisé" "serie essai-x" "tout /etc/ianpf/x raison quelconque"; do
  printf '%s\n' "$e" > "$T/exc-large.txt"
  "$GARDE_HD_PY" -I "$RACINE/banc/garde-hors-dossier.py" exceptions "$T/exc-large.txt" >/dev/null 2>&1; [ $? = 2 ] && n=$((n + 1)) || echo "    acceptée : $e"
done
[ "$n" = 8 ] && bon "G4 exceptions larges ou sans raison refusées (joker, dossier relevé, parent, relatif, sans raison, non normalisé) : 8/8" \
  || mauvais "G4 exceptions larges acceptées : $((8 - n))/8"
GARDE_HD_EXCEPTIONS="$T/exc-large.txt"; printf 'chemin /etc/systemd dossier relevé entier\n' > "$T/exc-large.txt"
lancer essai-exc-large "true"
[ "$R" = 85 ] && grep -q 'exceptions refusées' <<<"$S" && bon "G4 fichier d'exceptions invalide = garde en refus (jamais ignorée)" || mauvais "G4 exceptions invalides ignorées : $R ; $S"
"$GARDE_HD_PY" -I "$RACINE/banc/garde-hors-dossier.py" exceptions "$GARDE_HD_EXCEPTIONS_REEL" >/dev/null 2>&1 \
  && bon "G4 banc/garde-hors-dossier-exceptions.txt valide" || mauvais "G4 banc/garde-hors-dossier-exceptions.txt invalide"
# X-B12 : seuls des chemins de l'ÉTAT du produit installé (/var/lib/ianpf/…) sont exceptés ; jamais /etc
hors=$(grep -E '^(chemin|sous|dossier-vivant)[[:space:]]' "$GARDE_HD_EXCEPTIONS_REEL" | awk '$2 != "/var/lib/ianpf" && $2 !~ "^/var/lib/ianpf/" { print $2 }')
[ -z "$hors" ] && bon "G4 chemins exceptés : état du produit installé (/var/lib/ianpf) seulement, jamais /etc" \
  || mauvais "G4 chemin excepté hors de l'état du produit :$hors"

# G5 : porte
CV="$RACINE/outils/construire-version.sh"
grep -q '^GARDE_HD_PY=\$PY; \. "\$RACINE/banc/garde-hors-dossier.sh"' "$CV" && bon "G5 porte : garde sourcée (absente = refus)" || mauvais "G5 porte : garde non sourcée"
"$GARDE_HD_PY" -I - "$CV" <<'PY' && bon "G5 porte : chaque essai du banc encadré par garde_hd sous son nom" || mauvais "G5 porte : essai(s) joué(s) sans garde"
import re, sys
sys.stdout.reconfigure(encoding="utf-8")
L = open(sys.argv[1], encoding="utf-8").read().split("\n")
d = next(i for i, l in enumerate(L) if l.startswith("controles_avant_paquet() {"))
f = next(i for i in range(d + 1, len(L)) if L[i] == "}" and i > d + 100)
n = bad = 0
for i in range(d, f):
    l = L[i]
    if l.lstrip().startswith("#"):
        continue
    for m in re.finditer(r"banc/([A-Za-z0-9._-]+)\.(py|sh)\b", l):
        n += 1
        if not re.search(r"garde_hd %s (\"\$PY\"|python3|bash|essai_sans_droits|unshare)" % re.escape(m.group(1)), l):
            bad += 1
            print("    sans garde (ligne %d) : %s" % (i + 1, m.group(1)))
print("    %d essai(s) joué(s) par la porte" % n)
sys.exit(1 if bad or n < 100 else 0)
PY
grep -q 'ETAPE_KO="essai root hors de son dossier' "$CV" && grep -q 'GARDE_HD_JOURNAL=$(mktemp)' "$CV" \
  && bon "G5 porte : refus « essai root hors de son dossier » prioritaire dans REFUS ÉTAPE" || mauvais "G5 porte : refus de la garde non remonté"
grep -q 'garde_hd essai-garde-hors-dossier bash banc/essai-garde-hors-dossier.sh' "$CV" \
  && bon "G5 porte : cet essai y est joué" || mauvais "G5 porte : cet essai n'y est pas joué"

# G6 : batterie
B="$RACINE/banc/batterie.sh"
grep -q '\. "\$SRC/banc/garde-hors-dossier.sh" || exit 1' "$B" && grep -q 'garde_hd_avant_serie "\$GHD"' "$B" && grep -q 'garde_hd_apres "\$p" "\$GHD" hors-produit' "$B" \
  && bon "G6 batterie : relevé avant/après chaque série, refus rc=85 (hors-dossier.txt)" || mauvais "G6 batterie : séries sans garde"
LISTE=$(grep -m1 '^LISTE=' "$B" | sed 's/^LISTE=\${LISTE:-//; s/}$//')
nl=0; ng=0; manq=""; essais_exc=""
# X-B13 (vérification de 1c4adb8) : seules les séries qui changent DURABLEMENT le produit restent non gardées ;
# toutes les autres (preuves et mesures « puis les remet ») sont gardées
DURABLES=" installation preuve-maj preuve-maj-ppa rejeu-passerelle-rspamd4 rejeu-passerelle-rspamd4-v6 "
for s in $LISTE; do
  nl=$((nl + 1))
  if (GARDE_HD_EXCEPTIONS=$GARDE_HD_EXCEPTIONS_REEL; garde_hd_serie_gardee "$s"); then
    ng=$((ng + 1))
  else
    case $s in essai-*) essais_exc="$essais_exc $s" ;; esac
    case "$DURABLES" in *" $s "*) ;; *) manq="$manq $s" ;; esac
  fi
done
[ -z "$manq" ] && bon "G6 séries non gardées : seulement celles qui changent durablement le produit ($((nl - ng)) sur $nl)" \
  || mauvais "G6 séries « puis les remet » non gardées :$manq"
[ -z "$essais_exc" ] && [ "$ng" -gt 30 ] && bon "G6 essais hors ligne : tous gardés ($ng séries, essai-maj-chaine et essai-porte-m1 compris)" \
  || mauvais "G6 essai(s) hors ligne non gardé(s) :$essais_exc (gardées : $ng)"

# G8 (REJEU-NOMME, après 3127133) : passage de fin — un essai en échec est NOMMÉ (code + fin de sa sortie) dans la
# sortie d'erreur, le journal de la garde et la sortie complète de la porte ; la porte le reprend dans REFUS ÉTAPE
R8=$T/g8; mkdir -p "$R8"; : > "$R8/rejeu"; : > "$R8/journal"; : > "$R8/sortie"
( cd "$R8" && GARDE_HD_REJEU="$R8/rejeu" GARDE_HD_JOURNAL="$R8/journal" GARDE_HD_SORTIE="$R8/sortie" GARDE_HD_SIGPIPE=non
  garde_hd() { local n=$1; shift; garde_hd_lancer "$n" "$@"; }   # relevés hors sujet ici (G1-G3 les jouent)
  garde_hd_lancer essai-faux-g8 bash -c 'echo ligne-de-fin-g8; echo trace-erreur-g8 >&2; exit 3' >/dev/null 2>&1
  garde_hd_rejouer 2> "$R8/err"; echo "rc=$?" > "$R8/rc" )
grep -qx 'rc=1' "$R8/rc" && grep -qx 'REJEU-ECHEC essai-faux-g8 (code 3)' "$R8/err" \
  && grep -qx 'REJEU-ECHEC essai-faux-g8 (code 3)' "$R8/journal" && grep -q 'ligne-de-fin-g8' "$R8/journal" \
  && grep -q 'trace-erreur-g8' "$R8/journal" && grep -q '^REJEU-ECHEC essai-faux-g8 (code 3)' "$R8/sortie" \
  && bon "G8 passage de fin : essai en échec nommé (code, fin de sortie) — erreur, journal de la garde, sortie de la porte" \
  || mauvais "G8 passage de fin : essai en échec NON nommé ($(cat "$R8/rc" 2>/dev/null); $(head -c 200 "$R8/journal" 2>/dev/null))"
grep -q "etape_ko \"passage de fin SIGPIPE ignoré : \$(grep -m1 '^REJEU-ECHEC'" "$RACINE/outils/construire-version.sh" \
  && bon "G8 porte : REFUS ÉTAPE reprend « REJEU-ECHEC <essai> (code N) »" || mauvais "G8 porte : REFUS ÉTAPE ne nomme pas l'essai du passage de fin"

# G9 (REJEU-DOSSIER, après 0860359) : essai noté depuis un dossier courant que le compte ne peut plus traverser (porte
# sous nobody lancée depuis /root) : le passage de fin le rejoue quand même, dans ce même dossier (premier passage = ok)
R9=$T/g9; mkdir -p "$R9/ici"; : > "$R9/rejeu"; : > "$R9/journal"; : > "$R9/sortie"
( cd "$R9/ici" && chmod 000 "$R9/ici" && GARDE_HD_REJEU="$R9/rejeu" GARDE_HD_JOURNAL="$R9/journal" GARDE_HD_SORTIE="$R9/sortie" GARDE_HD_SIGPIPE=non
  garde_hd() { local n=$1; shift; garde_hd_lancer "$n" "$@"; }
  garde_hd_lancer essai-faux-g9 bash -c 'echo joue-g9 >> "$1"' x "$R9/trace" >/dev/null 2>&1
  garde_hd_rejouer 2> "$R9/err"; echo "rc=$?" > "$R9/rc" )
chmod 755 "$R9/ici"
[ "$(grep -c joue-g9 "$R9/trace" 2>/dev/null)" = 2 ] && grep -qx 'rc=0' "$R9/rc" \
  && bon "G9 passage de fin : essai noté depuis un dossier non traversable rejoué quand même (même dossier que la porte)" \
  || mauvais "G9 passage de fin : essai non rejoué ($(cat "$R9/rc" 2>/dev/null) ; joué $(grep -c joue-g9 "$R9/trace" 2>/dev/null) fois ; $(head -c 200 "$R9/err" 2>/dev/null))"

# G7 : aucun nettoyage
grep -nE 'os\.(remove|unlink|rmdir|removedirs|rename|replace|chmod|chown|truncate|symlink|link|mkdir|makedirs)\(|shutil|rmtree' "$RACINE/banc/garde-hors-dossier.py" | grep -v '^\s*#' \
  && mauvais "G7 l'outil de relevé contient une écriture ou un retrait" || bon "G7 outil de relevé : lecture seule (aucun retrait, déplacement ni droit changé)"
grep -nE 'rm |rmdir|mv |chmod|chown|> *"?\$\{?GARDE_HD_RACINES|sed -i' "$GHD_SH" | grep -vE '^[0-9]+:\s*#|rm -f "\$apres"|rm -f "\$d/avant"|rmdir "\$d"|rm -f "\$f(\.fin)?"$' \
  && mauvais "G7 la garde retire autre chose que ses deux relevés" || bon "G7 garde : ne retire que ses deux relevés temporaires (jamais /etc)"
fin
