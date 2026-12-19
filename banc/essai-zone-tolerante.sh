#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (porte) : zone des menaces TOLÉRANTE (ZONE-CIBLES-RÉSEAU, décision de la session
# principale du 10/12/2026 ; passage 13 bis : un commentaire accentué faisait refuser TOUTE la zone).
#   Z1  commentaire UTF-8 (et Latin-1) : zone acceptée, réécrite sans commentaire, tout en ASCII
#   Z2  5 noms invalides sur 10 000 : acceptée, 5 écartés ET comptés, zone propre
#   Z3  plus que le seuil (1 %) : refusée par ianpf-rpz-recharger, zone en service GARDÉE, alerte avec le compte
#   Z4  ianpf-unbound-conf : zone corrompue, .ok valide -> .ok remise (jamais la zone vide), alerte avec le compte
#   Z5  ianpf-unbound-conf : zone corrompue SANS .ok antérieure -> zone vide (en-tête) + alerte « filtrage inactif »
#   Z7  une ligne piégée dans une zone saine (F7 du banc) : écartée, compteur 1, menaces gardées
#   Z6  ianpf-listes --filtrer : nom non ASCII, commentaire UTF-8 ou Latin-1 d'une source écartés, filtre jamais coupé
# Licence : GPL-3.0-or-later
set -u
ICI=$(cd "$(dirname "$0")" && pwd); S=${IANPF_ESSAI_RACINE:-$(dirname "$ICI")}
RACINE=${RACINE:-$S}; . "$ICI/sans-droits.sh"   # P29-ESSAIS-ROOT : jamais en root (vrais chemins de la box)
# AC-B9 (vérification de a68fa54) : lancé à la main par un compte ordinaire, « ianpf-rpz-valider --nettoyer » sortait
# en 77 (root exigé) faute de variable d'essai : l'essai se déclare
export IANPF_ESSAI_ZONE_TOLERANTE=1
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok + 1)); echo "OK    $1"; else ko=$((ko + 1)); echo "ECHEC $1 ${3:+— $3}"; fi; }
mkdir -p "$T/bin" "$T/var" "$T/etc" "$T/agent"
for f in ianpf-rpz-valider ianpf-rpz-recharger ianpf-dns-menaces-etat; do tr -d '\r' < "$S/bin/$f" > "$T/bin/$f"; chmod +x "$T/bin/$f"; done
mkdir -p "$T/agent"; tr -d '\r' < "$S/agent/ianpf_variables.py" > "$T/agent/ianpf_variables.py"   # AA-M2 / p32g : le programme importe ianpf_variables (../agent)
# faux ianpf_commun : les évènements sont notés dans un fichier
cat > "$T/agent/ianpf_commun.py" <<PY
import json
def evenement(g, typ, m, cle, **p):
    open("$T/evts", "a").write(json.dumps({"cle": cle, "p": {k: v for k, v in p.items() if not k.startswith("_")}}) + "\n")
def prevenir(*a, **k): pass
PY
V="python3 -I $T/bin/ianpf-rpz-valider"
h() { printf '$TTL 300\n@ SOA localhost. root.localhost. 1 3600 600 86400 300\n  NS localhost.\n'; }
noms() { for i in $(seq 1 "$1"); do echo "m$i.menace-essai.example CNAME ."; done; }
# Z1
{ h; echo '; JEU DE RÉFÉRENCE accentué'; printf '; Latin-1 \xe9t\xe9\n'; echo 'c2-test.banc-ianpf.example CNAME .'; noms 50; } > "$T/z1"
r=$($V --nettoyer "$T/z1" 2>/dev/null); c=$?
[ $c = 0 ] && [ "$r" = 51 ] && ! grep -q ';' "$T/z1" && ! LC_ALL=C grep -q '[^ -~]' "$T/z1"
v "Z1 commentaires UTF-8 et Latin-1 : zone acceptée (51 règles), réécrite propre en ASCII" $? "rc=$c n=$r"
# Z2
{ h; noms 9995; for i in 1 2 3 4; do echo "mauvais..$i.example CNAME ."; done; printf 'caf\xc3\xa9.example CNAME .\n'; } > "$T/z2"
e=$($V --nettoyer "$T/z2" 2>&1 >/dev/null); c=$?
[ $c = 0 ] && grep -qx 'écartées : 5 sur 10000' <<<"$e" && [ "$(grep -c ' CNAME \.$' "$T/z2")" = 9995 ] && $V "$T/z2" >/dev/null 2>&1
v "Z2 5 noms invalides sur 10 000 : acceptée, 5 écartés et comptés, zone propre" $? "rc=$c $(tail -1 <<<"$e")"
# Z3 : rechargement à chaud d'une candidate au-delà du seuil
{ h; echo 'c2-test.banc-ianpf.example CNAME .'; noms 100; } > "$T/var/rpz-menaces.zone"; cp "$T/var/rpz-menaces.zone" "$T/avant"
{ h; noms 100; for i in 1 2 3; do echo "mauvais..$i.example CNAME ."; done; } > "$T/cand"
printf '#!/bin/sh\necho ok\n' > "$T/ctl"; chmod +x "$T/ctl"
IANPF_LISTES_DIR=$T/var IANPF_AGENT_DIR=$T/agent UNBOUND_CONTROLE=$T/ctl IANPF_RPZ_ESSAI=true IANPF_RPZ_DELAI=1 \
  bash "$T/bin/ianpf-rpz-recharger" "$T/cand" > /dev/null 2>&1; c=$?
[ $c = 4 ] && cmp -s "$T/avant" "$T/var/rpz-menaces.zone" && grep -q "msg.dns_zone_refusee_compte.*\"ecartees\": \"3\", \"total\": \"103\"" "$T/evts"
v "Z3 3 lignes invalides sur 103 (> 1 %) : refusée (code 4), zone en service gardée, alerte avec le compte" $? "rc=$c $(cat "$T/evts" 2>/dev/null)"
# Z4/Z5 : partie « zone » d'ianpf-unbound-conf, chemins redirigés vers le dossier d'essai
tr -d '\r' < "$S/bin/ianpf-unbound-conf" | awk '/^Z=\/var\/lib\/ianpf\/rpz-menaces.zone/{p=1} /^# filtrage web : le fichier inclus/{p=0} p' \
  | sed "s#/opt/ianpf/bin#$T/bin#g; s#/var/lib/ianpf#$T/var#g; s#/opt/ianpf/agent#$T/agent#g" > "$T/zone-conf.sh"
echo "IANPF_LISTES_DIR=$T/var IANPF_BIN=$T/bin IANPF_AGENT_DIR=$T/agent IANPF_DNS_MENACES_ALERTE='echo INACTIF' bash $T/bin/ianpf-dns-menaces-etat \"\$Z\" >> $T/etat 2>&1" >> "$T/zone-conf.sh"
: > "$T/evts"
{ h; echo 'c2-test.banc-ianpf.example CNAME .'; noms 100; } > "$T/var/rpz-menaces.zone.ok"
{ h; noms 50; for i in $(seq 1 10); do echo "mauvais..$i.example CNAME ."; done; } > "$T/var/rpz-menaces.zone"
bash "$T/zone-conf.sh" > /dev/null 2>&1
cmp -s "$T/var/rpz-menaces.zone" "$T/var/rpz-menaces.zone.ok" && grep -q '"ecartees": "10", "total": "60"' "$T/evts"   && grep -q '"ecartees": 10, "total": 60, "acceptee": false' "$T/var/rpz-ecartees.json"
v "Z4 ianpf-unbound-conf : zone corrompue (10/60), .ok valide remise, alerte avec le compte" $? "$(cat "$T/evts")"
# Z7 (F7 du banc) : UNE ligne piégée « a..b.example » dans une zone saine -> écartée, comptée (1), reste gardé
{ h; echo 'c2-test.banc-ianpf.example CNAME .'; noms 300; echo 'a..b.example CNAME .'; } > "$T/var/rpz-menaces.zone"; : > "$T/evts"
bash "$T/zone-conf.sh" > /dev/null 2>&1
! grep -q 'a\.\.b\.example' "$T/var/rpz-menaces.zone" && grep -q '^c2-test.banc-ianpf.example CNAME \.$' "$T/var/rpz-menaces.zone"   && [ "$(grep -c ' CNAME \.$' "$T/var/rpz-menaces.zone")" = 301 ] && grep -q '"ecartees": 1, "total": 302, "acceptee": true' "$T/var/rpz-ecartees.json"   && ! grep -q dns_zone_refusee "$T/evts"
v "Z7 une ligne piégée « a..b.example » : écartée, compteur 1, 301 menaces gardées, aucune zone de secours" $? "$(cat "$T/var/rpz-ecartees.json" 2>/dev/null)"
rm -f "$T/var/rpz-menaces.zone.ok" "$T/var/dns-menaces.json"; : > "$T/evts"; : > "$T/etat"
printf 'n importe quoi\n\xff\xfe\n' > "$T/var/rpz-menaces.zone"
bash "$T/zone-conf.sh" > /dev/null 2>&1
[ "$(grep -c ' CNAME \.$' "$T/var/rpz-menaces.zone")" = 0 ] && grep -q '^\$TTL' "$T/var/rpz-menaces.zone" && grep -q INACTIF "$T/etat" \
  && grep -q '"etat": "inactif"' "$T/var/dns-menaces.json"
v "Z5 zone corrompue SANS .ok antérieure : zone vide (en-tête) + alerte « filtrage DNS des menaces inactif »" $? "$(cat "$T/etat")"
# Z6
o=$(printf 'bon.example\ncaf\xc3\xa9.example\n# commentaire \xc3\xa9t\xc3\xa9 UTF-8\n# Latin-1 \xe9t\xe9\nautre.example\n' | $V --filtrer); c=$?
[ $c = 0 ] && [ "$o" = $'bon.example\nautre.example' ]
v "Z6 --filtrer (sortie d'ianpf-listes) : nom non ASCII et commentaires UTF-8 / Latin-1 écartés, filtre jamais coupé" $? "rc=$c [$o]"
echo "Bilan : $ok réussis, $ko échoués."
[ "$ko" = 0 ]
