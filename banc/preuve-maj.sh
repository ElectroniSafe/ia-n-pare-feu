#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — preuves des mises à jour signées, sur le banc isolé UNIQUEMENT.
#   sudo banc/preuve-maj.sh [fichier-resultat.md]      (lancé depuis le dépôt : outils/ est nécessaire)
# Prouve : construction reproductible ; archive modifiée refusée ; signature d'une autre clé refusée ;
# archive incohérente signée par la bonne clé refusée (SBOM/sommes) ; migration sans coupure ;
# installation saine qui bascule ; version cassée (service qui ne démarre pas) qui revient seule
# en arrière en moins de 90 s ; retour manuel ; au plus 2 versions sur le disque ;
# ordre des versions (1.0.0-rc1 avant 1.0.0) ; version signée sous le plancher anti-retour refusée.
# Reproductibilité prouvée au sens exact : le même arbre de fichiers donne la même archive.
# Les clés sont des clés de TEST jetables (la clé /etc/ianpf/cle-versions.pem n'est pas touchée).
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : ces essais ne tournent que sur le banc (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
SRC=$(cd "$(dirname "$0")/.." && pwd -P)
[ -f "$SRC/outils/construire-version.sh" ] && [ -f "$SRC/bin/ianpf-maj" ] \
  || { echo "Lancer depuis le dépôt (outils/construire-version.sh et bin/ianpf-maj requis)."; exit 1; }
OUT=${1:-/var/lib/ianpf/preuve-maj.md}
T=$(mktemp -d)
trap 'garder_journaux "$T"; rm -rf "$T"' EXIT
OK=0; KO=0
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"
echo "|---|---|---|---|---|" >> "$OUT"
r() { local v; if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $(echo "$4" | tr '|\n' '/ ' | cut -c1-160) | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
vrai() { "$@" >/dev/null 2>&1; echo $?; }
# MAJ-FAUX-VERTS (10/12/2026) : au passage 14 bis, la construction refusée n'a produit AUCUNE archive ; P3, P4, P10c et
# P14 ont pourtant été « réussis » (rc=1 parce que le fichier manquait). Un refus jugé sans objet à refuser ne prouve
# rien : tout contrôle qui juge un refus exige d'abord son prérequis (archive de référence valide et son empreinte,
# archive à refuser, ordre signé) ; s'il manque, le contrôle ÉCHOUE avec « prérequis absent : … », jamais réussi.
P2_OK=0
ref_ok() {   # archive de référence : présente, signature présente, empreinte = celle de la construction (P1), acceptée (P2)
  [ -n "${H1:-}" ] && [ -s "${A1:-}" ] && [ -s "$A1.sig" ] && [ "$(sha256sum < "$A1" | cut -c1-64)" = "$H1" ] && [ "$P2_OK" = 1 ]
}
rr() {   # rr <n°> <essai> <attendu> <obtenu> <code> <prérequis manquant (texte)> <commande du prérequis…>
  local n=$1 e=$2 a=$3 o=$4 c=$5 q=$6; shift 6
  if "$@"; then r "$n" "$e" "$a" "$o" "$c"; else r "$n" "$e" "$a" "prérequis absent : $q" 1; fi
}

# outils du dépôt, fins de ligne Unix (le dépôt peut venir d'un poste Windows)
copier_source() {   # <destination> [version] : copie des chemins autorisés + install.sh (liste des paquets)
  mkdir -p "$1"
  cp -r "$SRC"/bin "$SRC"/agent "$SRC"/ui "$SRC"/banc "$SRC"/regles "$SRC"/etc "$SRC"/outils "$SRC"/docs "$SRC"/postes "$SRC"/assistance "$1"/   # 18/12 : assistance/ exigée par la porte (essai-assistance-minimisation, essai-mistral-bastion)
  cp "$SRC"/LICENCE "$SRC"/COPYING "$SRC"/install.sh "$SRC"/README.md "$SRC"/README.en.md "$1"/   # passage 30 : agent Windows et README lus par les contrôles (revue de sécurité 1, 2, 27)
  [ -n "${2:-}" ] && echo "$2" > "$1/VERSION"
  find "$1" -name __pycache__ -prune -exec rm -rf {} + 2>/dev/null
  find "$1" -name "*.bak*" -type f -delete 2>/dev/null   # copies .bak_ des sources : refusées par la construction
  find "$1" -type f \( -name '*.sh' -o -path '*/bin/*' \) -exec sed -i 's/\r$//' {} +
}
copier_source "$T/src" 0.0.1-preuvesaine
MAJ="$T/src/bin/ianpf-maj"; chmod +x "$MAJ"
CONSTRUIRE="$T/src/outils/construire-version.sh"
export SOURCE_DATE_EPOCH=$(date -d '2026-01-01 00:00:00 UTC' +%s)
# p32n1 (batterie du 17/12) : sur la box INSTALLÉE, la porte voyait la vraie box (écritures du produit en marche, ex.
# vpn/pairs.json toutes les 30 s, imputées à ses essais par la garde ; essais qui refusent une « vraie box »). Même
# isolement que essai-maj-chaine (3127133) : espace de montage privé, dossiers de la box masqués par des tmpfs vides ;
# MODE=banc pris d'un fichier de construction à part (comme essai-maj-chaine), jamais de /etc/ianpf.
BOITE_MASQUEE=(unshare -m --propagation private sh -c 'for d in /etc/ianpf /opt/ianpf /var/lib/ianpf /var/log/ianpf /run/ianpf /var/lib/ianpf-adapter /var/lib/ianpf-restauration; do
  [ -d "$d" ] || continue; mount -t tmpfs -o mode=755 porte-isolee "$d" || { echo "isolement de la box impossible ($d) : porte NON jouée" >&2; exit 98; }; done; exec "$@"' boite-masquee)
construire() {   # <source> <version> <sortie> : clé d'essai non chiffrée, permise sur le banc seulement
  # PREUVE-MAJ (10/12/2026) : un journal PAR construction (le même nom était écrasé à chaque appel : seul le
  # dernier restait) + journal complet des contrôles (IANPF_CONSTRUCTION_JOURNAL) ; tous gardés par garder_journaux
  local j; j="$T/construction-$2-$(basename "$3").log"
  # P15B-SORTIE : porte dans un espace réseau VIDE quand c'est possible (root) : aucun nom réel résolu, rien ne sort
  local sn=(); unshare -n true 2>/dev/null && sn=(unshare -n sh -c 'ip link set lo up 2>/dev/null; exec "$@"' sans-reseau)
  printf 'MODE=banc\n' > "$T/conf-construction"
  IANPF_CONF="$T/conf-construction" IANPF_CONSTRUCTION_JOURNAL="${j%.log}.controles.log" "${BOITE_MASQUEE[@]}" "${sn[@]}" bash "$1/outils/construire-version.sh" "$2" "$T/a.pem" "$3" --cle-essai > "$j" 2>&1 \
    || { echo "construction $2 impossible :"; cat "$j"; }
}

# clés de test jetables : A = « éditeur », B = attaquant
openssl genpkey -algorithm ED25519 -out "$T/a.pem" 2>/dev/null
openssl genpkey -algorithm ED25519 -out "$T/b.pem" 2>/dev/null
openssl pkey -in "$T/a.pem" -pubout -out "$T/a.pub"
export IANPF_MAJ_CLE="$T/a.pub"

# --- 0. la box doit être saine avant de commencer
if ! S0=$(bash "$MAJ" sante 2>&1); then
  r P0 "Box saine avant l'essai" "sain" "$S0" 1
  echo; echo "Box pas saine au départ : essais arrêtés (voir $OUT)."; exit 1
fi
r P0 "Box saine avant l'essai" "sain" "services, table bridge ianpf et HTTPS OK" 0

# --- 1. reproductibilité
V1=0.0.1-preuvesaine
construire "$T/src" "$V1" "$T/r1"
copier_source "$T/r2src" "$V1"   # 2e construction depuis une AUTRE copie du code (autres dates de fichiers)
touch "$T/r2src/agent/"*.py
construire "$T/r2src" "$V1" "$T/r2"
# Version basse (P10c) construite ICI, avant toute installation : construite après P7-P10f, ses contrôles
# tombaient pendant le minuteur ianpf-adapter-coherence posé par ces installations (il se désactive lui-même,
# X-B7) et la garde hors dossier l'imputait à l'essai en cours (essai-cles-brutes, rejeu e3f du 18/12).
VB=0.0.0-rc1
copier_source "$T/basse" "$VB"
construire "$T/basse" "$VB" "$T/r4"
H1=$(sha256sum "$T/r1/ianpf-$V1.tar.gz" 2>/dev/null | cut -c1-64); H2=$(sha256sum "$T/r2/ianpf-$V1.tar.gz" 2>/dev/null | cut -c1-64)
r P1 "Même arbre de fichiers, 2 constructions → même archive" "même SHA-256" "${H1:0:16}… / ${H2:0:16}…" $([ -n "$H1" ] && [ "$H1" = "$H2" ]; echo $?)
A1="$T/r1/ianpf-$V1.tar.gz"
c=$(vrai bash "$MAJ" verifier "$A1" "$A1.sig")
r P2 "Archive intacte signée par l'éditeur" "acceptée" "$([ $c = 0 ] && echo acceptée || echo refusée)" $c
[ -s "$A1" ] && [ "$c" = 0 ] && P2_OK=1

# --- 2. archive au contenu modifié, signature d'origine
mkdir -p "$T/mod" && tar -xzf "$A1" -C "$T/mod"
echo "# porte dérobée" >> "$T/mod/ianpf-$V1/agent/ianpf_agent.py"
( cd "$T/mod" && tar -czf "$T/modifiee.tar.gz" "ianpf-$V1" )
m=$(bash "$MAJ" verifier "$T/modifiee.tar.gz" "$A1.sig" 2>&1); c=$?
rr P3 "Archive modifiée (un octet ajouté), signature d'origine" "refusée" "rc=$c ${m#REFUSÉ : }" $([ $c = 1 ]; echo $?) \
  "archive (référence ianpf-$V1 ou archive modifiée)" eval 'ref_ok && [ -s "$T/modifiee.tar.gz" ]'

# --- 3. signature d'une autre clé
openssl pkeyutl -sign -inkey "$T/b.pem" -rawin -in "$A1" -out "$T/autre.sig"
m=$(bash "$MAJ" verifier "$A1" "$T/autre.sig" 2>&1); c=$?
rr P4 "Archive intacte signée par une autre clé" "refusée" "rc=$c ${m#REFUSÉ : }" $([ $c = 1 ]; echo $?) \
  "archive (référence ianpf-$V1 ou signature de l'autre clé)" eval 'ref_ok && [ -s "$T/autre.sig" ]'

# --- 3 bis. archive modifiée RE-signée par la bonne clé (erreur de chaîne de fabrication) : SBOM et sommes
openssl pkeyutl -sign -inkey "$T/a.pem" -rawin -in "$T/modifiee.tar.gz" -out "$T/modifiee.sig"
m=$(bash "$MAJ" verifier "$T/modifiee.tar.gz" "$T/modifiee.sig" 2>&1); c=$?
rr P5 "Archive modifiée re-signée par la bonne clé" "refusée (SBOM/sommes)" "rc=$c ${m#REFUSÉ : }" $([ $c = 1 ]; echo $?) \
  "archive (référence ianpf-$V1 ou archive modifiée re-signée)" eval 'ref_ok && [ -s "$T/modifiee.tar.gz" ] && [ -s "$T/modifiee.sig" ]'

# --- 4. migration du dossier /opt/ianpf vers le schéma A/B
if [ -L /opt/ianpf ]; then
  r P6 "Migration /opt/ianpf -> lien" "lien" "déjà migré : $(readlink /opt/ianpf)" 0
else
  bash "$MAJ" migrer >/dev/null 2>&1; c=$?
  sleep 3
  s=$(bash "$MAJ" sante >/dev/null 2>&1; echo $?)
  r P6 "Migration /opt/ianpf -> lien, sans arrêt de service" "lien + box saine" "rc=$c, $(readlink /opt/ianpf), santé=$s" $([ $c = 0 ] && [ -L /opt/ianpf ] && [ $s = 0 ]; echo $?)
fi
AVANT=$(basename "$(readlink /opt/ianpf)")

# --- 5. installation saine
t0=$(date +%s)
m=$(bash "$MAJ" installer "$A1" "$A1.sig" --autoriser-ancienne 2>&1); c=$?
t1=$(date +%s)
r P7 "Installation saine ($V1)" "bascule + santé OK" "rc=$c, lien -> $(basename "$(readlink /opt/ianpf)"), $((t1 - t0)) s" \
  $([ $c = 0 ] && [ "$(basename "$(readlink /opt/ianpf)")" = "$V1" ]; echo $?)

# --- 6. version volontairement cassée : l'agent anti-rançon ne démarre pas
V2=0.0.2-preuvecassee
copier_source "$T/cassee" "$V2"
printf 'import sys\nsys.exit("version volontairement cassée pour la preuve")\n' > "$T/cassee/agent/ianpf_agent.py"
IANPF_CONSTRUIRE_CASSEE=1 construire "$T/cassee" "$V2" "$T/r3"   # contrôles avant paquet sautés : cassée exprès
A2="$T/r3/ianpf-$V2.tar.gz"
t0=$(date +%s)
m=$(bash "$MAJ" installer "$A2" "$A2.sig" --autoriser-ancienne 2>&1); c=$?
t1=$(date +%s)
d=$((t1 - t0))
crit=$(tail -50 /var/lib/ianpf/evenements.jsonl 2>/dev/null | grep -c '"cle": "msg.maj_retour_auto"')
r P8 "Version cassée ($V2) : retour automatique" "rc=3, lien revenu à $V1, < 90 s" \
  "rc=$c, lien -> $(basename "$(readlink /opt/ianpf)"), $d s, dossier $V2 $([ -e /opt/ianpf-versions/$V2 ] && echo présent || echo supprimé)" \
  $([ $c = 3 ] && [ "$(basename "$(readlink /opt/ianpf)")" = "$V1" ] && [ $d -lt 90 ] && [ ! -e /opt/ianpf-versions/$V2 ]; echo $?)
r P9 "Événement critique au journal" "msg.maj_retour_auto" "$crit trouvé(s)" $([ "$crit" -ge 1 ]; echo $?)
s=$(bash "$MAJ" sante >/dev/null 2>&1; echo $?)
r P10 "Box saine après le retour automatique" "sain" "santé=$s" $s

# --- 6 ter. (passage 8, 09/12) version dont le jeu de règles est REFUSÉ par nftables (même défaut que le passage 8 :
# accolade orpheline) : la table de l'ancienne version reste en place, ianpf-pare-feu redémarre en boucle -> retour
# automatique, alerte critique, puis plus aucun repère « refusé »
V3=0.0.3-preuveregles
copier_source "$T/regles" "$V3"
sed -i '/^regles_ssh_box() {/a\  echo "    }counter drop comment \\"version volontairement cassée (preuve P10e)\\""' "$T/regles/bin/ianpf-pare-feu"
grep -q 'version volontairement cassée (preuve P10e)' "$T/regles/bin/ianpf-pare-feu"; cas=$?
IANPF_CONSTRUIRE_CASSEE=1 construire "$T/regles" "$V3" "$T/r5"   # idem (nft -c la refuserait, c est le but)
A3="$T/r5/ianpf-$V3.tar.gz"
t0=$(date +%s)
m=$(bash "$MAJ" installer "$A3" "$A3.sig" --autoriser-ancienne 2>&1); c=$?
d=$(( $(date +%s) - t0 ))
crit=$(tail -80 /var/lib/ianpf/evenements.jsonl 2>/dev/null | grep -c '"cle": "msg.maj_retour_auto"')
ref=$(tail -80 /var/lib/ianpf/evenements.jsonl 2>/dev/null | grep -c '"cle": "msg.pf_regles_refusees"')
r P10e "Version aux règles refusées par nftables ($V3) : retour automatique" "rc=3, lien revenu à $V1, alerte critique" \
  "cas posé=$cas, rc=$c, lien -> $(basename "$(readlink /opt/ianpf)"), $d s, alerte règles refusées : $ref, retour auto : $crit" \
  $([ $cas = 0 ] && [ $c = 3 ] && [ "$(basename "$(readlink /opt/ianpf)")" = "$V1" ] && [ "$ref" -ge 1 ] && [ "$crit" -ge 1 ]; echo $?)
ok_ch=$(grep -c '"ok": true' /var/lib/ianpf/pare-feu-chargement.json 2>/dev/null)
s=$(bash "$MAJ" sante >/dev/null 2>&1; echo $?)
r P10f "Après le retour : règles de $V1 rechargées, box saine" "chargement ok, sain" "chargement ok=${ok_ch:-0}, santé=$s" \
  $([ "${ok_ch:-0}" = 1 ] && [ "$s" = 0 ]; echo $?)

# --- 6 bis. ordre des versions et plancher anti-retour
o1=$(bash "$MAJ" comparer 1.0.0-rc1 1.0.0 2>&1); o2=$(bash "$MAJ" comparer 1.0.0-rc2 1.0.0-rc10 2>&1); o3=$(bash "$MAJ" comparer 1.2.10 1.2.9 2>&1)
r P10b "Ordre des versions" "rc1 < 1.0.0 ; rc2 < rc10 ; 1.2.10 > 1.2.9" "$o1 ; $o2 ; $o3" $([ "$o1" = "<" ] && [ "$o2" = "<" ] && [ "$o3" = ">" ]; echo $?)
PL=$(bash "$MAJ" etat | sed -n 's/^plancher *: //p')
# VB / r4 : construits plus haut, AVANT toute installation (voir « 1. reproductibilité »)
lien_avant=$(readlink /opt/ianpf)
m=$(bash "$MAJ" installer "$T/r4/ianpf-$VB.tar.gz" "$T/r4/ianpf-$VB.tar.gz.sig" 2>&1); c=$?
rr P10c "Version signée $VB sous le plancher ($PL), sans option" "refusée, lien inchangé"   "rc=$c, lien $([ "$(readlink /opt/ianpf)" = "$lien_avant" ] && echo inchangé || echo CHANGÉ), ${m#REFUSÉ : }"   $([ $c = 1 ] && [ "$(readlink /opt/ianpf)" = "$lien_avant" ] && [ -n "$PL" ]; echo $?) \
  "archive (ianpf-$VB)" eval '[ -s "$T/r4/ianpf-$VB.tar.gz" ] && [ -s "$T/r4/ianpf-$VB.tar.gz.sig" ]'
PL2=$(bash "$MAJ" etat | sed -n 's/^plancher *: //p')
r P10d "Le plancher ne descend pas" "$PL" "$PL2" $([ "$PL" = "$PL2" ]; echo $?)

# --- 7. retour manuel
# audit B7 : sans geste explicite, le retour sous le plancher est REFUSÉ (comme une installation)
m=$(bash "$MAJ" retour 2>&1); c=$?
r P11 "Retour manuel à la version précédente" "lien -> $AVANT" "rc=$c, lien -> $(basename "$(readlink /opt/ianpf)")" \
  $([ $c = 0 ] && [ "$(basename "$(readlink /opt/ianpf)")" = "$AVANT" ]; echo $?)

# audit B7 : la version précédente est maintenant SOUS le plancher : sans geste explicite, retour REFUSÉ
lien_avant=$(readlink /opt/ianpf); PRECE=$(bash "$MAJ" etat | sed -n 's/^precedente *: //p')
m=$(bash "$MAJ" retour 2>&1); c=$?
rr P11a "Nouveau retour, vers une version SOUS le plancher, sans option (B7)" "refusé, lien inchangé" \
  "rc=$c, lien $([ "$(readlink /opt/ianpf)" = "$lien_avant" ] && echo inchangé || echo CHANGÉ) (précédente : ${PRECE:-?})" \
  $([ $c = 1 ] && [ "$(readlink /opt/ianpf)" = "$lien_avant" ]; echo $?) \
  "version précédente installée (${PRECE:-aucune})" eval '[ -n "$PRECE" ] && [ -d "/opt/ianpf-versions/$PRECE" ]'

# --- 8. au plus 2 versions sur le disque
n=$(ls -1 /opt/ianpf-versions 2>/dev/null | grep -cE '^[0-9]+\.[0-9]+\.[0-9]+')
r P12 "Versions gardées sur le disque" "≤ 2" "$n : $(ls -1 /opt/ianpf-versions | tr '\n' ' ')" $([ "$n" -le 2 ]; echo $?)

# --- 9. révocation et remplacement de la clé principale (ordres signés par la clé de SECOURS)
openssl genpkey -algorithm ED25519 -out "$T/s.pem" 2>/dev/null; openssl pkey -in "$T/s.pem" -pubout -out "$T/s.pub"
openssl genpkey -algorithm ED25519 -out "$T/c.pem" 2>/dev/null; openssl pkey -in "$T/c.pem" -pubout -out "$T/c.pub"
cp "$T/a.pub" "$T/principale.pub"
export IANPF_MAJ_CLE="$T/principale.pub" IANPF_MAJ_CLE_SECOURS="$T/s.pub" IANPF_MAJ_REVOQUEES="$T/revoquees.txt"
emp() { echo "SHA256:$(openssl pkey -pubin -in "$1" -outform DER 2>/dev/null | sha256sum | cut -c1-64)"; }
ordre() {   # <texte> <clé privée> <fichier>
  printf '%s\n' "$1" > "$3"; openssl pkeyutl -sign -inkey "$2" -rawin -in "$3" -out "$3.sig" 2>/dev/null
}
ordre "IANPF-REVOQUER $(emp "$T/a.pub")" "$T/b.pem" "$T/o1"
m=$(bash "$MAJ" cle "$T/o1" "$T/o1.sig" 2>&1); c=$?
rr P13 "Ordre de révocation signé par une clé quelconque" "refusé" "rc=$c ${m#REFUSÉ : }" $([ $c != 0 ] && [ ! -s "$T/revoquees.txt" ]; echo $?) \
  "ordre signé (o1)" eval '[ -s "$T/o1" ] && [ -s "$T/o1.sig" ]'
ordre "IANPF-REVOQUER $(emp "$T/a.pub")" "$T/s.pem" "$T/o2"
m=$(bash "$MAJ" cle "$T/o2" "$T/o2.sig" 2>&1); c=$?
m2=$(bash "$MAJ" verifier "$A1" "$A1.sig" 2>&1); c2=$?
rr P14 "Clé principale révoquée par la clé de secours, puis archive signée par elle" "ordre accepté, archive refusée" \
  "ordre rc=$c, archive rc=$c2 (${m2##*: })" $([ $c = 0 ] && [ $c2 != 0 ]; echo $?) \
  "archive (référence ianpf-$V1 ou ordre signé o2)" eval 'ref_ok && [ -s "$T/o2" ] && [ -s "$T/o2.sig" ]'
openssl pkeyutl -sign -inkey "$T/c.pem" -rawin -in "$A1" -out "$T/a1.sigc" 2>/dev/null
ordre "IANPF-NOUVELLE-CLE $(emp "$T/c.pub")" "$T/s.pem" "$T/o3"
m=$(bash "$MAJ" cle "$T/o3" "$T/o3.sig" "$T/b.pem" 2>&1); c=$?
rr P15 "Nouvelle clé : fichier joint qui ne correspond pas à l'ordre signé" "refusé" "rc=$c ${m#REFUSÉ : }" $([ $c != 0 ]; echo $?) \
  "ordre signé (o3) ou fichier joint" eval '[ -s "$T/o3" ] && [ -s "$T/o3.sig" ] && [ -s "$T/b.pem" ]'
openssl pkey -in "$T/b.pem" -pubout -out "$T/b.pub"
m=$(bash "$MAJ" cle "$T/o3" "$T/o3.sig" "$T/c.pub" 2>&1); c=$?
m2=$(bash "$MAJ" verifier "$A1" "$T/a1.sigc" 2>&1); c2=$?
r P16 "Nouvelle clé principale posée sur ordre de la clé de secours" "acceptée, archive signée par la nouvelle clé acceptée" \
  "ordre rc=$c, archive rc=$c2" $([ $c = 0 ] && [ $c2 = 0 ] && [ "$(emp "$T/principale.pub")" = "$(emp "$T/c.pub")" ]; echo $?)
unset IANPF_MAJ_CLE_SECOURS IANPF_MAJ_REVOQUEES; export IANPF_MAJ_CLE="$T/a.pub"

echo >> "$OUT"
echo "Résultat : $OK réussi(s), $KO échec(s). Version en service à la fin : $(basename "$(readlink /opt/ianpf)") ; « ianpf-maj etat » pour le détail." >> "$OUT"
echo; echo "Résultat : $OK réussi(s), $KO échec(s) — tableau : $OUT"
[ $KO = 0 ]
