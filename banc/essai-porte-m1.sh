#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (rien ne sort, rien n'est installé) : porte de construction lancée comme par
# preuve-resilience M1 (passage 12, 10/12/2026) : sources dans un dossier temporaire 0700, dossier courant AILLEURS.
#   P1  « bash -n » contrôle les scripts de l'ARBRE construit, pas ceux du dossier courant (ancien code : chemins
#       relatifs au dossier courant -> 76 faux échecs, ou pire, contrôle des MAUVAIS fichiers)
#   P2  refus : la dernière ligne nomme l'étape en échec et son code (« REFUS ÉTAPE : … (code N) »)
#   P3  IANPF_CONSTRUCTION_JOURNAL : sortie complète des contrôles gardée
#   P4  essai-maj-ppa ne dépend pas de la machine : un VRAI videur présent dans le PATH (cas du banc) ne change rien
#   P5  essai-maj-ppa lancé en root depuis un dossier 0700 : passe (copie lisible par « nobody », effacée ensuite)
#   bash banc/essai-porte-m1.sh        (Linux ou WSL ; P5 en root seulement ; ~2 min : la porte est jouée en entier)
# Licence : GPL-3.0-or-later
set -u
RACINE=$(cd "$(dirname "$0")/.." && pwd -P)
T=$(mktemp -d); chmod 755 "$T"; trap 'rm -rf "$T"' EXIT
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK    $1"; else ko=$((ko+1)); echo "ECHEC $1${3:+ — $3}"; fi; }
mkdir -p "$T/p" "$T/src"; chmod 700 "$T/p"
for d in bin agent ui banc regles etc outils docs; do cp -r "$RACINE/$d" "$T/src/"; done
cp "$RACINE/LICENCE" "$RACINE/install.sh" "$RACINE/VERSION" "$T/src/"
find "$T/src" -name __pycache__ -prune -exec rm -rf {} + 2>/dev/null; find "$T/src" -name '*.bak*' -delete
find "$T/src" -type f -exec grep -Il . {} + 2>/dev/null | xargs sed -i 's/\r$//' 2>/dev/null
cp -r "$T/src" "$T/p/src"; printf 'x(\n' > "$T/p/src/banc/zz-casse.sh"
printf 'MODE="banc"\n' > "$T/conf"; openssl genpkey -algorithm ed25519 -out "$T/k.pem" 2>/dev/null
( cd / && SOURCE_DATE_EPOCH=1796000000 IANPF_CONF="$T/conf" IANPF_CONSTRUCTION_JOURNAL="$T/controles.log" \
    bash "$T/p/src/outils/construire-version.sh" "$(head -1 "$T/src/VERSION")" "$T/k.pem" "$T/out" --cle-essai ) > "$T/c.log" 2>&1
rc=$?
autres=$(grep -a '  bash -n : ' "$T/c.log" | grep -v 'banc/zz-casse.sh' | head -3)
[ "$rc" != 0 ] && grep -aq '  bash -n : banc/zz-casse.sh' "$T/c.log" && [ -z "$autres" ]
v "P1 dossier courant ailleurs : seul le script CASSÉ de l'arbre est refusé par « bash -n »" $? "rc=$rc ${autres}"
[ "$(tail -1 "$T/c.log" | grep -ac '^REFUS ÉTAPE : contrôle 1 bash -n banc/zz-casse.sh (code 2)')" = 1 ]
v "P2 refus : dernière ligne = étape en échec et son code" $? "$(tail -1 "$T/c.log")"
[ -s "$T/controles.log" ] && grep -aq 'zz-casse.sh' "$T/controles.log"
v "P3 sortie complète des contrôles gardée (IANPF_CONSTRUCTION_JOURNAL)" $?
mkdir -p "$T/vraibin"; printf '#!/bin/sh\necho "refus (vrai videur sans droits)" >&2\nexit 1\n' > "$T/vraibin/crowdsec-firewall-bouncer"
chmod 755 "$T/vraibin/crowdsec-firewall-bouncer"; chmod -R a+rX "$T/src" "$T/vraibin"
if [ "$(id -u)" = 0 ]; then
  r=$(setpriv --reuid=65534 --regid=65534 --clear-groups env HOME=/tmp PATH="$T/vraibin:$PATH" bash "$T/src/banc/essai-maj-ppa.sh" 2>&1 | tail -1)
else
  r=$(PATH="$T/vraibin:$PATH" bash "$T/src/banc/essai-maj-ppa.sh" 2>&1 | tail -1)
fi
grep -q ' 0 échec' <<<"$r"; v "P4 essai-maj-ppa : un vrai videur dans le PATH (banc) ne change rien" $? "$r"
if [ "$(id -u)" = 0 ]; then
  avant=$(ls -d /tmp/ianpf-maj-ppa-src.* 2>/dev/null | wc -l)
  r=$(cd / && bash "$T/p/src/banc/essai-maj-ppa.sh" 2>&1 | tail -1)
  apres=$(ls -d /tmp/ianpf-maj-ppa-src.* 2>/dev/null | wc -l)
  grep -q ' 0 échec' <<<"$r" && [ "$apres" = "$avant" ]
  v "P5 essai-maj-ppa en root depuis un dossier 0700 : passe, copie effacée" $? "$r ($avant -> $apres)"
else
  echo "(P5 : root requis, non joué)"
fi
echo "== essai-porte-m1 : $ok OK, $ko échec(s)"
[ "$ko" = 0 ]
