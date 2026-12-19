#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (aucun droit, aucun réseau) : contrôle d'unbound-checkconf sauté SEULEMENT si la
# configuration ET tous les fichiers qu'elle lit sont identiques octet pour octet à la dernière configuration acceptée
# (P8, passage 10 : ~10 s sans DNS de moins à chaque démarrage d'Unbound). Fonctions extraites de bin/ianpf-unbound-conf.
# Sur l'ancien code (pas de mémoire) : l'extraction est vide -> ÉCHEC.
# Licence : GPL-3.0-or-later
set -u
RACINE=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ok=0; ko=0
v() { if [ "$2" = 0 ]; then echo "OK  $1"; ok=$((ok+1)); else echo "ECHEC $1${3:+ — $3}"; ko=$((ko+1)); fi; }
sed -n '/^CHECKCONF=\${IANPF_CHECKCONF/,/^OKC=0$/p' "$RACINE/bin/ianpf-unbound-conf" | sed '$d' > "$T/fonctions.sh"
grep -q '^checkconf_memo()' "$T/fonctions.sh"; v "fonctions de la mémoire présentes dans ianpf-unbound-conf" $?
# faux unbound-checkconf : compte ses appels ; refuse si $T/refuser existe ; modifie la zone si $T/modifier existe
cat > "$T/checkconf" <<EOF
#!/bin/bash
echo x >> "$T/appels"
[ -e "$T/modifier" ] && { echo "; changé pendant le contrôle" >> "$T/zone"; rm -f "$T/modifier"; }
[ ! -e "$T/refuser" ]
EOF
chmod +x "$T/checkconf"
printf 'zone 1\n' > "$T/zone"; printf 'cat 1\n' > "$T/cat-zone"
printf 'server:\nrpz:\n  zonefile: "%s/zone"\n' "$T" > "$T/cat.conf"
printf 'rpz:\n  zonefile: "%s/cat-zone"\n' "$T" >> "$T/cat.conf"
printf 'server:\n  verbosity: 0\nrpz:\n  zonefile: "%s/zone"\ninclude-toplevel: "%s/cat.conf"\n' "$T" "$T" > "$T/u.conf"
appels() { grep -c . "$T/appels" 2>/dev/null || echo 0; }
lancer() { ( set -eu; export IANPF_CHECKCONF="$T/checkconf" IANPF_UNBOUND_MEMO="$T/memo"; . "$T/fonctions.sh"; checkconf_memo "$T/u.conf" ) 2>/dev/null; }
lancer; rc=$?; [ $rc = 0 ] && [ "$(appels)" = 1 ] && [ -s "$T/memo" ]; v "1er démarrage : contrôle fait, empreinte notée" $? "rc=$rc appels=$(appels)"
lancer; rc=$?; [ $rc = 0 ] && [ "$(appels)" = 1 ]; v "2e démarrage, rien changé : contrôle NON refait, acceptée" $? "rc=$rc appels=$(appels)"
[ "$(stat -c %a "$T/memo")" = 600 ]; v "empreinte en 600" $? "$(stat -c %a "$T/memo")"
echo "nouvelle.example CNAME ." >> "$T/zone"
lancer; [ "$(appels)" = 2 ]; v "zone des menaces mise à jour -> contrôle refait" $? "appels=$(appels)"
echo "cat 2" >> "$T/cat-zone"
lancer; [ "$(appels)" = 3 ]; v "zone d'une catégorie (2e niveau d'inclusion) changée -> contrôle refait" $? "appels=$(appels)"
echo "  verbosity: 1" >> "$T/u.conf"
lancer; [ "$(appels)" = 4 ]; v "configuration changée -> contrôle refait" $? "appels=$(appels)"
echo "# autre version" >> "$T/checkconf"
lancer; [ "$(appels)" = 5 ]; v "programme de contrôle changé (mise à jour d'Unbound) -> contrôle refait" $? "appels=$(appels)"
echo "bad..name CNAME ." >> "$T/zone"; touch "$T/refuser"
lancer; rc=$?; [ $rc != 0 ] && [ ! -e "$T/memo" ]; v "configuration refusée -> refus, empreinte effacée" $? "rc=$rc"
lancer; rc=$?; [ $rc != 0 ] && [ "$(appels)" = 7 ]; v "même configuration refusée, 2e démarrage -> contrôle REFAIT, toujours refusée" $? "rc=$rc appels=$(appels)"
rm -f "$T/refuser"; touch "$T/modifier"
lancer; [ ! -e "$T/memo" ]; v "zone modifiée PENDANT le contrôle -> aucune empreinte notée" $?
lancer; [ "$(appels)" = 9 ]; v "… donc contrôle refait au démarrage suivant" $? "appels=$(appels)"
rm -f "$T/zone"; lancer; [ "$(appels)" = 10 ]; v "zone absente -> empreinte différente, contrôle refait" $? "appels=$(appels)"
echo "== essai-unbound-memo : $ok OK, $ko échec(s)"
echo "ok=$ok ko=$ko"
[ "$ko" = 0 ]
