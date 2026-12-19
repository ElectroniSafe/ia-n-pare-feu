#!/bin/bash
# Essai hors ligne MINUTERIES-BANC (10/12/2026) : après une batterie simulée, AUCUNE minuterie produit qui télécharge
# n'est active ni activée (ianpf-listes, -categories-maj, -pays-maj, -regles, crowdsec-hubupdate…), le nettoyeur des
# boîtes n'est pas repris, la CAPI est VÉRIFIÉE coupée (jamais reprise) ; install.sh --banc n'active aucune de ces
# minuteries ; ianpf-apres-paquets recoupe crowdsec-hubupdate au banc ; verrou NTP de la garde (D-CAPTURE-NTP (a)).
# Échoue sur l'ancien code : bash banc/essai-minuteries-banc.sh <batterie-fonctions.sh> <batterie.sh> <install.sh> anciens
# Aucun réseau, aucun vrai systemctl (fonction de remplacement), fichiers dans un dossier temporaire.
# Licence : GPL-3.0-or-later
set -euo pipefail
RACINE=$(cd "$(dirname "$0")/.." && pwd)
[ -n "$RACINE" ] && [ "$RACINE" != / ] || { echo "racine des sources introuvable : refus"; exit 2; }
FONCTIONS=${1:-$RACINE/banc/batterie-fonctions.sh}
BATTERIE=${2:-$RACINE/banc/batterie.sh}
INSTALL=${3:-$RACINE/install.sh}
APRES=$RACINE/bin/ianpf-apres-paquets
T=$(mktemp -d)
case "$T" in ""|/|/tmp|/tmp/) echo "dossier temporaire invalide : refus"; exit 2 ;; esac
trap 'rm -rf -- "$T"' EXIT
OK=0; KO=0
v() {   # <libellé> <0 = réussi> [détail]
  if [ "$2" = 0 ]; then OK=$((OK + 1)); echo "ok      $1"
  else KO=$((KO + 1)); echo "ÉCHEC   $1"; [ -n "${3:-}" ] && echo "        $3"; fi
  return 0
}
set +e +o pipefail   # grep -q ferme le tube tôt : jamais de faux échec par SIGPIPE

# ---------------------------------------------------------------- systemctl simulé : $T/u/<unité> = « actif activé »
mkdir -p "$T/u" "$T/refuse"
etat() { cat "$T/u/$1" 2>/dev/null || echo "inactive disabled"; }
poser() { echo "$2 $3" > "$T/u/$1"; }
systemctl() {
  local q=0 a e
  [ "${1:-}" = -q ] && { q=1; shift; }
  read -r a e < <(etat "${2:-}")
  case "${1:-}" in
    is-active)  [ $q = 1 ] || echo "$a"; [ "$a" = active ] ;;
    is-enabled) [ $q = 1 ] || echo "$e"; [ "$e" = enabled ] ;;
    start)      poser "$2" active "$e" ;;
    stop)       [ -e "$T/refuse/$2" ] || poser "$2" inactive "$e" ;;
    enable)     poser "$2" "$a" enabled ;;
    disable)    [ -e "$T/refuse/$2" ] || poser "$2" "$a" disabled ;;
    *)          return 0 ;;
  esac
}
sleep() { :; }
note() { echo "$*" >> "$J"; }

# ---------------------------------------------------------------- A. batterie simulée (fonctions réelles du banc)
D=$T/d; J=$T/journal.txt; BLANC=0; mkdir -p "$D"; : > "$J"
SORTIES_REELLES=$(sed -n 's/^SORTIES_REELLES="\(.*\)"$/\1/p' "$BATTERIE" | tail -1)
# shellcheck disable=SC1090
. "$FONCTIONS"
LISTE_ESSAI="ianpf-listes.timer ianpf-categories-maj.timer ianpf-pays-maj.timer ianpf-regles.timer crowdsec-hubupdate.timer ianpf-stats.timer clamav-freshclam.service"
# état d'avant la batterie : tout tourne (cas du banc du 08/12 au 10/12), nettoyeur des boîtes compris
for u in $LISTE_ESSAI ianpf-courrier.service; do poser "$u" active enabled; done
sorties_noter_initial
r=0; type telechargements_banc >/dev/null 2>&1 && { telechargements_banc debut; r=$?; }
v "A1 début de batterie : téléchargements trouvés actifs -> arrêtés, désactivés, ligne comptée (rc=98)" \
  "$([ "$r" = 1 ] && grep -q '^minuteries-banc-debut rc=98 .*trouvés ACTIFS' "$J"; echo $?)" "r=$r $(tail -1 "$J")"
# pendant la batterie : install.sh (ancien) a relancé les minuteries, le nettoyeur est suspendu par la batterie
for u in $LISTE_ESSAI; do poser "$u" active enabled; done
poser ianpf-courrier.service inactive enabled
sorties_reprendre >/dev/null 2>&1
type telechargements_banc >/dev/null 2>&1 && telechargements_banc fin
actifs=""
for u in ianpf-listes.timer ianpf-categories-maj.timer ianpf-pays-maj.timer ianpf-regles.timer crowdsec-hubupdate.timer \
         ianpf-stats.timer clamav-freshclam.service; do
  read -r a e < <(etat "$u"); [ "$a" = active ] || [ "$e" = enabled ] && actifs="$actifs $u=$a/$e"
done
v "A2 après la batterie simulée : AUCUNE minuterie produit active ni activée (listes, catégories, pays, règles, hubupdate…)" \
  "$([ -z "$actifs" ]; echo $?)" "restées :$actifs"
v "A3 fin de batterie : contrôle compté « minuteries-banc-fin rc=0 »" \
  "$(grep -q '^minuteries-banc-fin rc=0 ' "$J"; echo $?)" "$(grep minuteries-banc-fin "$J" | tail -1)"
read -r a e < <(etat ianpf-courrier.service)
v "A4 nettoyeur des boîtes NON repris au banc (joint un vrai fournisseur) ; reprise seulement avec COURRIER_REPRENDRE_BANC=1" \
  "$([ "$a" = inactive ] && grep -q 'ianpf-courrier.service=laissé-arrêté' "$J"; echo $?)" "courrier=$a"
# unité qui refuse de s'arrêter : ligne comptée, code 2 (ARRÊT au début)
poser ianpf-listes.timer active enabled; : > "$T/refuse/ianpf-listes.timer"
r=0; type telechargements_banc >/dev/null 2>&1 && { telechargements_banc fin; r=$?; }
v "A5 minuterie qui ne s'arrête pas : code 2 et ligne « NON arrêtés » comptée (rc=98)" \
  "$([ "$r" = 2 ] && grep -q '^minuteries-banc-fin rc=98 .*NON arrêtés.*ianpf-listes.timer=actif' "$J"; echo $?)" "r=$r"
rm -f "$T/refuse/ianpf-listes.timer"
L=$(type telechargements_banc >/dev/null 2>&1 && echo " $TELECHARGE_BANC ")
manque=""; for u in ianpf-listes.timer ianpf-categories-maj.timer ianpf-pays-maj.timer ianpf-regles.timer crowdsec-hubupdate.timer \
                    ianpf-signatures.timer ianpf-stats.timer clamav-freshclam.service; do
  case "$L" in *" $u "*) ;; *) manque="$manque $u" ;; esac; done
v "A6 liste des téléchargements du banc complète (dont -signatures s'il existe, -regles, crowdsec-hubupdate)" \
  "$([ -z "$manque" ]; echo $?)" "manquent :$manque"

# ---------------------------------------------------------------- B. CAPI vérifiée coupée (début, fin), jamais reprise
F=$(sed 's/\r$//' "$BATTERIE")
sed 's/\r$//' "$BATTERIE" > "$T/batterie-lf.sh"   # Y-B9 : lu en fichier par awk (jamais une grande variable dans un tube)
awk '/^capi_verifier\(\) \{/,/^}/' "$T/batterie-lf.sh" > "$T/capi.sh"
cat > "$T/capi-faux" <<'X'
#!/bin/sh
cat "$(dirname "$0")/capi-etat"
X
cat > "$T/cscli-faux" <<'X'
#!/bin/sh
cat "$(dirname "$0")/cscli-sortie"
X
chmod +x "$T/capi-faux" "$T/cscli-faux"
capi_cas() {   # <choix> <sortie cscli> -> code de capi_verifier
  echo "{\"choix\": \"$1\", \"identifiants\": true}" > "$T/capi-etat"; printf '%s\n' "$2" > "$T/cscli-sortie"
  ( ip() { :; }; CAPI=$T/capi-faux; CSCLI_BANC=$T/cscli-faux; . "$T/capi.sh"; capi_verifier essai ) >/dev/null 2>&1
}
if [ -s "$T/capi.sh" ]; then
  capi_cas non "Loaded credentials from /etc/crowdsec/online_api_credentials.yaml
credentials_path is empty : the Central API (CAPI) must be configured"; c1=$?
  capi_cas oui "You can successfully interact with Central API (CAPI)"; c2=$?
  capi_cas non "You can successfully interact with Central API (CAPI)"; c3=$?
  # banc neuf (passage 30) : outil de la box absent ; au DÉBUT seul l'avis de cscli compte, jamais ensuite
  sans() { printf '%s\n' "$2" > "$T/cscli-sortie"; ( ip() { :; }; CAPI=$T/absent; CSCLI_BANC=$T/cscli-faux; . "$T/capi.sh"; capi_verifier "$1" ) >/dev/null 2>&1; }
  sans debut "the Central API (CAPI) must be configured"; c4=$?
  sans debut "You can successfully interact with Central API (CAPI)"; c5=$?
  sans apres-installation "the Central API (CAPI) must be configured"; c6=$?
else c1=9; c2=9; c3=9; c4=9; c5=9; c6=9; fi
v "B1 capi_verifier : choix non + « must be configured » = coupée (0) ; choix oui ou CAPI joignable = ARRÊT (1)" \
  "$([ "$c1" = 0 ] && [ "$c2" = 1 ] && [ "$c3" = 1 ]; echo $?)" "c1=$c1 c2=$c2 c3=$c3"
v "B1 bis banc neuf (box absente) : début + « must be configured » = coupée ; CAPI joignable ou après installation = ARRÊT" \
  "$([ "$c4" = 0 ] && [ "$c5" = 1 ] && [ "$c6" = 1 ]; echo $?)" "c4=$c4 c5=$c5 c6=$c6"
lg() { grep -n -m1 -- "$1" <<<"$F" | cut -d: -f1; }
v "B2 début de batterie : CAPI vérifiée (ARRÊT sinon) et téléchargements arrêtés AVANT la première série" \
  "$(a=$(lg '^capi_verifier debut || { maj_hote_remettre; arret_sortir capi-banc'); b=$(lg '^telechargements_banc debut; \[ \$? = 2 \] && { maj_hote_remettre; arret_sortir minuteries-banc'); c=$(lg '^for p in \$LISTE; do')
     [ -n "$a" ] && [ -n "$b" ] && [ -n "$c" ] && [ "$a" -lt "$c" ] && [ "$b" -lt "$c" ]; echo $?)"
v "B3 fin de batterie : téléchargements contrôlés et CAPI vérifiée APRÈS la reprise ; capi_remettre plus jamais appelé" \
  "$(a=$(lg '^sorties_reprendre$'); b=$(lg '^telechargements_banc fin$'); c=$(lg '^capi_verifier fin$')
     [ -n "$a" ] && [ -n "$b" ] && [ -n "$c" ] && [ "$a" -lt "$b" ] && [ "$a" -lt "$c" ] && [ -z "$(lg '^capi_remettre$')" ]; echo $?)"
v "B4 après l'installation : téléchargements et CAPI contrôlés (install.sh peut les avoir relancés)" \
  "$(grep -q '^        telechargements_banc apres-installation' <<<"$F" && grep -q '^        capi_verifier apres-installation' <<<"$F"; echo $?)"

# ---------------------------------------------------------------- C. install.sh --banc et ianpf-apres-paquets
I=$(sed 's/\r$//' "$INSTALL")
# bloc d'install.sh qui précède la boucle des services : joué avec un systemctl simulé, MODE=banc puis production
blocm=$(printf '%s
' "$I" | awk '/^TELECHARGE_MINUTERIES=/{f=1} f{print} f && /^esac$/{exit}')
nb=$(printf '%s
' "$I" | grep -n -m1 '^TELECHARGE_MINUTERIES=' | cut -d: -f1); nf=$(printf '%s
' "$I" | grep -n -m1 '^for s in \$LISTE; do$' | cut -d: -f1)
jouer() {   # <MODE> -> « LISTE|appels »
  ( MODE=$1; LISTE="ianpf-agent ianpf-listes.timer ianpf-regles.timer ianpf-categories-maj.timer ianpf-pays-maj.timer ianpf-courrier"
    systemctl() { echo "$*" >> "$T/inst.log"; }; : > "$T/inst.log"; eval "$blocm" >/dev/null
    echo "$LISTE|$(tr '
' ',' < "$T/inst.log")" )
}
rb=$(jouer banc); rp=$(jouer production)
v "C1 install.sh --banc : ianpf-listes, -categories-maj, -pays-maj retirées de la liste AVANT la boucle « enable » et désactivées ; client : inchangé"   "$([ -n "$nb" ] && [ -n "$nf" ] && [ "$nb" -lt "$nf" ]      && [ "${rb%%|*}" = "ianpf-agent ianpf-regles.timer ianpf-courrier" ]      && [ "${rb#*|}" = "disable --now ianpf-listes.timer,disable --now ianpf-categories-maj.timer,disable --now ianpf-pays-maj.timer," ]      && [ "$rp" = "ianpf-agent ianpf-listes.timer ianpf-regles.timer ianpf-categories-maj.timer ianpf-pays-maj.timer ianpf-courrier|" ]; echo $?)" "banc=[$rb] client=[$rp]"
v "C2 install.sh --banc : crowdsec-hubupdate.timer (paquet CrowdSec) désactivé"   "$(printf '%s
' "$I" | grep -A1 '^case "\$MODE" in banc)$' | grep -q '^  systemctl disable --now crowdsec-hubupdate.timer'; echo $?)"
# ianpf-apres-paquets : au banc, le postinst a réactivé crowdsec-hubupdate.timer -> recoupé
mkdir -p "$T/bin" "$T/cs" "$T/regles"
printf '#!/bin/sh\nexit 0\n' > "$T/bin/ianpf-signatures"; chmod +x "$T/bin/ianpf-signatures"
cat > "$T/sc" <<X
#!/bin/bash
echo "\$*" >> "$T/sc.log"
case "\$*" in "is-enabled crowdsec-hubupdate.timer") echo enabled ;; "is-active -q crowdsec-hubupdate.timer") exit 0 ;; is-*) exit 1 ;; esac
exit 0
X
printf '#!/bin/sh\nexit 0\n' > "$T/dq"; chmod +x "$T/sc" "$T/dq"
apres() {   # <MODE>
  : > "$T/sc.log"; echo "MODE=$1" > "$T/ianpf.conf"
  IANPF_BIN=$T/bin IANPF_SYSTEMCTL=$T/sc IANPF_CROWDSEC_ETC=$T/cs IANPF_APRES_ETAT=$T/etat IANPF_APRES_JOURNAL=$T/j.log \
  IANPF_AGENT=$T/rien IANPF_DPKG_QUERY=$T/dq IANPF_CONF=$T/ianpf.conf IANPF_SURICATA_REGLES=$T/regles/suricata.rules \
    bash "$APRES" >/dev/null 2>&1
}
apres banc; b=$(grep -c '^disable --now crowdsec-hubupdate.timer$' "$T/sc.log")
apres production; p=$(grep -c '^disable --now crowdsec-hubupdate.timer$' "$T/sc.log")
v "C3 ianpf-apres-paquets : au banc, crowdsec-hubupdate.timer réactivé par le postinst est recoupé ; chez un client, laissé" \
  "$([ "$b" = 1 ] && [ "$p" = 0 ]; echo $?)" "banc=$b production=$p"

# ---------------------------------------------------------------- D. verrou NTP de la garde (D-CAPTURE-NTP (a))
# P20 (11/12/2026) : D1 juge la SÉMANTIQUE de la table que garde_charger écrit réellement, plus une ligne exacte du
# source : la table est rendue SANS root (nft remplacé par une capture de son entrée : rien n'est posé ni compilé),
# découpée en « chaîne <tab> instruction », puis jugée. Au passage 20, la ligne « stub_hote » ajoutée par P18 après
# « $sortie_cg » avait déplacé l'accolade fermante : l'ancien D1 (grep « ${NTP_SORTIE:-}; $sortie_cg; } ») échouait
# alors que le verrou était intact -> construction refusée (MINUTERIES-BANC) -> preuve-maj 13 échecs, preuve-resilience M1.
awk '/^garde_charger\(\) \{/{f=1} f{print} f && /^NFT$/{g=1} g && /^}$/{exit}' "$T/batterie-lf.sh" > "$T/gc.sh"   # Y-B9 : fichier, pas de tube
: > "$T/rendu.nft"
( cu=989; eval "$(grep -E '^  NTP_SORTIE=' <<<"$F" | sed 's/^  //')"
  GARDE_CHRONY_UID=989; GARDE_RESEAU_UID=990; GARDE_RESOLVE_UID=991; GARDE_G=""
  x() { "$@"; }; nft() { if [ "$1" = -f ]; then cat > "$T/rendu.nft"; fi; return 0; }
  . "$T/gc.sh"; garde_charger "" ) >/dev/null 2>&1
# une instruction par ligne (accolades comptées : un ensemble { a, b } reste entier ; « ; » sépare au niveau de la chaîne)
awk '
  function sortir() { gsub(/^[ \t]+|[ \t]+$/, "", s); if (s != "" && s !~ /^(type |policy )/) print c "\t" s; s = "" }
  { l = $0; sub(/#.*/, "", l) }
  c == "" && match(l, /^  chain [A-Za-z0-9_]+ \{/) { c = l; sub(/^  chain /, "", c); sub(/ .*/, "", c); l = substr(l, RLENGTH + 1); d = 1; s = "" }
  c == "" { next }
  { for (i = 1; i <= length(l); i++) { ch = substr(l, i, 1)
      if (ch == "{") d++
      if (ch == "}") { d--; if (d == 0) { sortir(); c = ""; break } }
      if (ch == ";" && d == 1) { sortir(); continue }
      s = s ch }
    if (c != "") sortir() }
' "$T/rendu.nft" > "$T/regles.txt"
d1_juger() {   # 0 = verrou NTP présent et non affaibli ; sinon la raison (sortie standard)
  grep -q '^  counter ntp_jete { }$' "$T/rendu.nft" && grep -q '^  counter ntp_route { }$' "$T/rendu.nft" \
    || { echo "compteurs ntp_jete / ntp_route non déclarés (table rendue : $(wc -l < "$T/rendu.nft") lignes)"; return 1; }
  awk -F'\t' '
    function sousens(st, ok,   a, n, i, e, x) {   # exceptions du « daddr != » toutes dans ok (jamais élargies)
      if (match(st, /!= \{[^}]*\}/)) x = substr(st, RSTART + 4, RLENGTH - 5)
      else if (match(st, /!= [^ {]+/)) x = substr(st, RSTART + 3, RLENGTH - 3)
      else return 0
      n = split(x, a, ","); for (i = 1; i <= n; i++) { e = a[i]; gsub(/ /, "", e); if (e != "" && !(e in ok)) return 0 }
      return n > 0 }
    BEGIN { n = split("127.0.0.0/8 192.0.2.0/24 198.51.100.0/24 203.0.113.0/24", t, " "); for (i = 1; i <= n; i++) s4[t[i]] = 1
            n = split("192.0.2.0/24 198.51.100.0/24 203.0.113.0/24", t, " "); for (i = 1; i <= n; i++) q4[t[i]] = 1
            s6["::1"] = 1; s6["2001:db8::/32"] = 1; q6["2001:db8::/32"] = 1 }
    $1 == "sortie" { ns++ }
    $1 == "sortie" && $2 ~ /dport 123/ {
      if ($2 == "udp dport 123 meta skuid 989 counter name ntp_chrony accept") { if (!chr) chr = ns; next }
      if ($2 ~ /^udp dport 123 ip daddr != .* counter name ntp_jete drop$/ && sousens($2, s4)) { if (!j4) j4 = ns; next }
      if ($2 ~ /^meta nfproto ipv6 udp dport 123 ip6 daddr != .* counter name ntp_jete drop$/ && sousens($2, s6)) { if (!j6) j6 = ns; next }
      print "règle UDP 123 inattendue dans sortie : " $2; bad = 1; next }
    $1 == "sortie" && $2 ~ /(^| )accept$/ { print "accept dans sortie : " $2; bad = 1 }
    $1 == "eno2_sortie" && $2 ~ /dport 123/ && $2 !~ /meta skuid 989 / { print "UDP 123 sans skuid _chrony dans eno2_sortie : " $2; bad = 1 }
    $1 ~ /^(eno2_sortie|transit|eno2_transit|compter|banc_eno2)$/ && $2 ~ /(^| )accept$/ { print "accept dans " $1 " : " $2; bad = 1 }
    $1 == "transit" && $2 ~ /^udp dport 123 ip daddr != .* counter name ntp_route drop$/ && sousens($2, q4) { r4 = 1 }
    $1 == "transit" && $2 ~ /^meta nfproto ipv6 udp dport 123 ip6 daddr != .* counter name ntp_route drop$/ && sousens($2, q6) { r6 = 1 }
    END { if (!chr) { print "pas de « udp dport 123 meta skuid _chrony counter name ntp_chrony accept » dans sortie"; bad = 1 }
          if (!j4 || !j6) { print "ntp_jete IPv4/IPv6 absent ou élargi dans sortie"; bad = 1 }
          else if (chr && (chr > j4 || chr > j6)) { print "ntp_chrony placé après ntp_jete"; bad = 1 }
          if (!r4 || !r6) { print "ntp_route IPv4/IPv6 absent ou élargi dans transit"; bad = 1 }
          exit bad }' "$T/regles.txt"
}
d1=$(d1_juger); rd1=$?
v "D1 garde : UDP 123 permis pour _chrony seul (skuid), tout autre émis ou routé JETÉ et compté (ntp_jete, ntp_route)" \
  "$rd1" "$(printf '%s' "$d1" | head -3 | tr '\n' ' ')"
# P17S (11/12/2026) : depuis P16S la chaîne « sortie » commence par la garde de eno2 (plusieurs lignes) ; D1 cherchait
# l'ancienne chaîne d'UNE ligne et échouait (passage 17 : construction refusée -> preuve-maj 12 échecs, preuve-resilience
# M1). Le verrou NTP est cherché DANS le bloc de la chaîne sortie. D3 : garde_charger lit GARDE_IF (P16S) que le
# fragment extrait ne définissait pas (« GARDE_IF: unbound variable ») ; garde_charger a désormais ses valeurs par défaut.
v "D2 NTP hors chrony compté en « jetés » (ARRÊT 97), aussi entre deux séries ; capture : NTP exclu sous le verrou seul" \
  "$(grep -q '\[ -n "\$n" \] && n=\$(( n + \${nj:-0} + \${nr:-0} ))' <<<"$F" \
     && grep -q 'DNS_ENTRE=\$(( DNS_ENTRE + nj ))' <<<"$F" \
     && grep -q 'then export CS_NTP_VERROU=1' <<<"$F" \
     && grep -q 'os.environ.get("CS_NTP_VERROU") == "1"' "$RACINE/banc/capture-sortie-analyse.py"; echo $?)"
# table réelle compilée par nft (-c : vérification seule, rien n'est posé), dans un espace réseau vide si possible
if command -v nft >/dev/null 2>&1 && [ "$(id -u)" = 0 ]; then
  awk '/^garde_charger\(\) \{/{f=1} f{print} f && /^NFT$/{g=1} g && /^}$/{exit}' "$T/batterie-lf.sh" > "$T/gc.sh"   # Y-B9 : fichier, pas de tube
  cu=989; FAUX_LOCAL=127.0.0.35
  eval "$(grep -E '^  NTP_SORTIE=' <<<"$F" | sed 's/\$cu/989/; s/^  //')"
  ( x() { "$@"; }; nft() { if [ "$1" = -f ]; then command nft -c -f "$2"; else command nft "$@"; fi; }; . "$T/gc.sh"; garde_charger "" ) > "$T/nft.out" 2>&1; rn=$?
  v "D3 table de la garde avec le verrou NTP acceptée par nft (nft -c, rien posé)" "$rn" "$(head -5 "$T/nft.out" | tr '\n' ' ')"
else   # porte sous « nobody » : nft -c exige root (comme essai-pare-feu-nft) ; joué par la porte root et au banc
  echo "non jugé D3 table de la garde avec le verrou NTP (nft absent ou pas root ; D1 et D2 jugent le texte)"
fi

echo "$OK réussis / $KO échoué(s)"
[ "$KO" = 0 ]
