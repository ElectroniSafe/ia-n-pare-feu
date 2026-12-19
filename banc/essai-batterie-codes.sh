#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE : une série en échec ne peut plus être notée verte (passage 8, 09/12/2026 :
# « preuves » rc=0 avec 22 échecs ; installation verte alors que ianpf-pare-feu et ianpf-agent redémarraient en boucle).
#   bash banc/essai-batterie-codes.sh        (Linux / WSL / Git Bash ; aucun réseau, aucun service touché : systemctl
#                                             est simulé, tout vit dans un dossier temporaire)
# Vérifie : banc/verif-codes-retour.py (sources réelles + cas pièges), banc/batterie-fonctions.sh (échecs comptés,
# série verte, bilan qui compte les échecs, COMPTE OBLIGATOIRE et essais en attente/sautés, services instables après installation), et le câblage dans batterie.sh.
# Code de sortie 0 = tout passe.
# Licence : GPL-3.0-or-later
set -u
ICI=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK   $1"; else ko=$((ko+1)); echo "ECHEC $1${3:+ — $3}"; fi; }
PY=$(command -v python3 || command -v python)

# 1. vérification statique : les sources du dépôt sont propres
PYTHONIOENCODING=utf-8 "$PY" "$ICI/banc/verif-codes-retour.py" "$ICI" > "$T/verif.txt" 2>&1; rc=$?
v "sources : aucun « \$? lu trop tard », toute preuve*.sh rend ses échecs" "$rc" "$(grep ECHEC "$T/verif.txt" | head -3 | tr '\n' ' ')"

# 2. le vérificateur VOIT les défauts du passage 8 (copies piégées)
mkdir -p "$T/piege/banc" "$T/piege/outils"
cat > "$T/piege/banc/preuve-muette.sh" <<'EOF'
OK=0; KO=0
r() { :; }
echo "Bilan : $OK réussis, $KO échoués."
EOF
cat > "$T/piege/banc/preuve-tard.sh" <<'EOF'
OK=0; KO=0
grep -q x /dev/null; r S6 "pare-feu chargé" "table" "$(nft list tables | grep -c ianpf) table(s)" $?
[ "$KO" = 0 ]
EOF
cat > "$T/piege/banc/preuve-bonne.sh" <<'EOF'
OK=0; KO=0
grep -q x /dev/null; rc=$?; r S6 "pare-feu chargé" "table" "$(nft list tables | grep -c ianpf) table(s)" $rc
r S7 "dans la substitution" "x" "y" $([ 1 = 1 ]; echo $?)
[ "$KO" = 0 ]
EOF
PYTHONIOENCODING=utf-8 "$PY" "$ICI/banc/verif-codes-retour.py" "$T/piege" > "$T/piege.txt" 2>&1; rc=$?
[ "$rc" != 0 ]; v "pièges : le vérificateur échoue" $?
grep -q 'preuve-muette.sh : la dernière commande' "$T/piege.txt"; v "piège « série muette » (preuves.sh du passage 8) vu" $?
grep -q 'preuve-tard.sh:2: \$? lu APRÈS' "$T/piege.txt"; v "piège « \$? lu trop tard » (preuve-signatures S6) vu" $?
! grep -q 'preuve-bonne' "$T/piege.txt"; v "aucune fausse alerte sur les formes correctes" $?

# 3. fonctions de décision de la batterie
D=$T/res; J=$D/journal.txt; BLANC=0; SORTIES_EN_COURS=""; mkdir -p "$D"
note() { echo "$*" >> "$J"; }
. "$ICI/banc/batterie-fonctions.sh"
printf '| A1 | x | y | z | ✅ |\n| A2 | x | y | z | ❌ |\n' > "$D/s1.md"; printf 'OK   a\nECHEC b\n  ECHEC c\nrien ECHEC\n' > "$D/s1.log"
[ "$(echecs_serie s1)" = 3 ]; v "échecs comptés : 1 ❌ + 2 lignes ECHEC = 3" $? "$(echecs_serie s1)"
[ "$(echecs_serie absente)" = 0 ]; v "série sans fichiers : 0 échec compté" $?
cat > "$J" <<'EOF'
reprise 2026-12-09 17:50:18
installation rc=0 1040s ok=5 ko=0 admin.json avant=a après=a
preuves rc=0 392s ok=49 ko=22
preuve-sauvegardes rc=0 90s ok=16 ko=0
essai-x rc=0 3s ok=5 ko=0 Bilan : 5 réussis, 0 échoués. ECHECS=2 (le script rendait 0 malgré ses échecs : défaut de la série)
preuve-inventaire rc=0 36s ok=23 ko=0
preuve-adresses rc=3 10s ok=1 ko=0
preuve-inventaire rc=1 30s ok=22 ko=1
EOF
! serie_verte preuves "$J"; v "« preuves rc=0 ko=22 » n'est PAS verte (plus sautée à la reprise)" $?
serie_verte preuve-sauvegardes "$J"; v "« rc=0 ko=0 » est verte" $?
! serie_verte essai-x "$J"; v "« ECHECS=2 » n'est PAS verte" $?
! serie_verte preuve-inventaire "$J"; v "la DERNIÈRE ligne d'une série compte (reprise en échec)" $?
! serie_verte jamais-jouee "$J"; v "série absente du journal : à jouer" $?
b=$(bilan_journal "$J"); rc=$?
[ "$rc" != 0 ]; v "bilan : batterie en échec" $? "$b"
grep -q '6 série(s) jouée(s), 4 en échec, 25 essai(s) en échec' <<<"$b"; v "bilan : compte les ÉCHECS (22 + 2 + 1), pas les codes" $? "$b"
grep -q 'preuves(rc=0,échecs=22)' <<<"$b"; v "bilan : « preuves rc=0 ko=22 » listée en échec" $? "$b"
printf 'installation rc=0 1s ok=5 ko=0 x\npreuves rc=0 2s ok=71 ko=0\n' > "$T/vert.txt"
bilan_journal "$T/vert.txt" >/dev/null; v "bilan tout vert : code 0" $?

# 3 bis. COMPTE OBLIGATOIRE (passage 10, 09/12/2026 : « essai-tiers-zero rc=0 2s ok= ko= » notée verte alors que son
# journal finissait par « 21 OK, 0 échec(s) » ; « 49 réussi(s), 0 échec(s), 1 en attente » notée verte)
printf '== essai-tiers-zero : 21 OK, 0 échec(s)\n' > "$D/tz.log"
[ "$(total_serie tz)" = "ok=21 ko=0" ]; v "total lu dans le JOURNAL quand la série n'a pas de tableau (essai-tiers-zero)" $? "$(total_serie tz)"
printf '| A | x | y | z | ✅ |\n| B | x | y | z | ✅ |\n| C | x | y | z | ❌ |\n' > "$D/tm.md"; echo "== tm : 9 OK, 0 échec(s)" > "$D/tm.log"
[ "$(total_serie tm)" = "ok=2 ko=1" ]; v "tableau .md prioritaire sur le journal" $? "$(total_serie tm)"
for cas in "6 OK, 0 ECHEC|ok=6 ko=0" "5 réussi(s), 1 échec(s)|ok=5 ko=1" "Bilan : 5 réussis, 0 échoués.|ok=5 ko=0" \
           "Résultat : 4 réussis, 2 ratés. Tableau : x|ok=4 ko=2" "12/14 essais réussis|ok=12 ko=2" "ok=3 ko=1|ok=3 ko=1" \
           "49 réussi(s), 0 échec(s), 1 en attente d'un autre agent|ok=49 ko=0"; do
  printf 'OK  a\n%s\n' "${cas%%|*}" > "$D/tf.log"; rm -f "$D/tf.md"
  [ "$(total_serie tf)" = "${cas#*|}" ]; v "format « ${cas%%|*} » -> ${cas#*|}" $? "$(total_serie tf)"
done
printf '51 modules analysés ; 0 redéfinition(s)\n' > "$D/tv.log"
[ -z "$(total_serie tv)" ]; v "journal sans total : AUCUN compte inventé" $? "$(total_serie tv)"
cat > "$J" <<'EOF'
essai-tiers-zero rc=0 2s ok= ko=
essai-zero rc=0 1s ok=0 ko=0
essai-vieux rc=0 2s == essai-vieux : 8 OK, 0 échec(s)
essai-vieux-ko rc=0 2s == essai-vieux-ko : 8 OK, 2 échec(s)
essai-mail rc=0 2s ok=49 ko=0 49 réussi(s), 0 échec(s), 1 en attente d'un autre agent
essai-saute rc=0 2s ok=7 ko=0 SAUTES=1 (essai en attente ou sauté = échec)
essai-bon rc=0 2s ok=21 ko=0 == essai-bon : 21 OK, 0 échec(s)
EOF
! serie_verte essai-tiers-zero "$J"; v "« rc=0 ok= ko= » (passage 10) n'est PAS verte" $?
! serie_verte essai-zero "$J"; v "« ok=0 ko=0 » : aucun essai réussi, PAS verte" $?
serie_verte essai-vieux "$J"; v "« N OK, 0 échec(s) » (ancien format) est verte" $?
! serie_verte essai-vieux-ko "$J"; v "« 8 OK, 2 échec(s) » n'est PAS verte" $?
! serie_verte essai-mail "$J"; v "« 1 en attente » n'est PAS verte" $?
! serie_verte essai-saute "$J"; v "« SAUTES=1 » n'est PAS verte" $?
serie_verte essai-bon "$J"; v "« ok=21 ko=0 » est verte" $?
b=$(bilan_journal "$J"); rc=$?
[ "$rc" != 0 ]; v "bilan : séries sans compte -> batterie en échec" $? "$b"
grep -q '7 série(s) jouée(s), 5 en échec' <<<"$b"; v "bilan : 5 séries en échec sur 7 (sans compte, zéro, échecs, attente, sauté)" $? "$b"
grep -q 'essai-tiers-zero(rc=0,échecs=0,SANS COMPTE)' <<<"$b"; v "bilan : « essai-tiers-zero » listée SANS COMPTE" $? "$b"
grep -q 'essai-mail(rc=0,échecs=0,sautés=1)' <<<"$b"; v "bilan : « 1 en attente » listée en échec" $? "$b"
printf 'ATTENTE install.sh : valeurs posées au banc\nOK      a\n49 réussi(s), 0 échec(s), 1 en attente d'"'"'un autre agent\n' > "$D/ta.log"; rm -f "$D/ta.md"
[ "$(sautes_serie ta)" = 2 ]; v "en attente : ligne ATTENTE + « 1 en attente » comptées (essai-passerelle-mail-fermee, passage 10)" $? "$(sautes_serie ta)"
printf '(partie 2 sautée : lancer sous Linux ou WSL)\nSKIP essai x\n' > "$D/ts.log"
[ "$(sautes_serie ts)" = 2 ]; v "sauté / skip comptés" $? "$(sautes_serie ts)"
printf '✅ D3 Inconnu : dans « IA-N - En attente » → 1 en attente, 1 défi\n' > "$D/tc.log"; printf '| D3 | x | 1 en attente | 1 en attente | ✅ |\n' > "$D/tc.md"
[ "$(sautes_serie tc)" = 0 ]; v "aucune fausse alerte : un RÉSULTAT qui parle d'un courriel « en attente » (preuve-courrier D3)" $? "$(sautes_serie tc)"
printf '| X1 | x | y | z | ⏳ |\n' > "$D/tq.md"
[ "$(sautes_serie tq)" = 1 ]; v "tableau : essai ⏳ compté" $?
B0=$ICI/banc/batterie.sh
grep -q 'compte() { total_serie' "$B0" && grep -q 'tot=${tot_force:-$(total_serie "$p")}' "$B0" \
  && grep -q 'a_un_total "$res"; then res="$res SÉRIE SANS COMPTE' "$B0" && grep -q '\[ "$rc" = 0 \] && rc=93; fi' "$B0"
v "batterie.sh : chaque ligne porte « ok=N ko=M », sans total -> rc=93 « série sans compte »" $?
grep -q 'nsa=$(sautes_serie "$p")' "$B0"; v "batterie.sh : essai en attente ou sauté -> échec (SAUTES=N)" $?
grep -q 'tot_force="ok=$iok ko=$iko"' "$B0" && [ "$(grep -c 'tot_force="ok=${n:-0}' "$B0")" = 2 ]
v "batterie.sh : installation et mesures de débit comptent leurs contrôles" $?
# PAUSE-MAJ-HÔTE (10/12/2026, passage 13 bis coupé par l'unattended-upgrades du serveur) : pause posée AVANT la garde
# préventive et l'installation (échec = ARRÊT), remise à la fin (ligne « maj-hote » comptée) et sur chaque ARRÊT suivant
BL=$(tr -d '\r' < "$B0")
lp=$(grep -n 'bash banc/pause-maj-hote.sh poser "\$D"' <<<"$BL" | head -1 | cut -d: -f1)
lg=$(grep -n 'bash banc/garde-preventive.sh poser' <<<"$BL" | head -1 | cut -d: -f1)
ll=$(grep -n 'bash banc/listes-reference.sh remettre' <<<"$BL" | head -1 | cut -d: -f1)
li=$(grep -n '^for p in \$LISTE\|^  installation)' <<<"$BL" | head -1 | cut -d: -f1)
[ -n "$lp" ] && [ -n "$lg" ] && [ -n "$ll" ] && [ -n "$li" ] && [ "$lp" -lt "$lg" ] && [ "$lp" -lt "$ll" ] && [ "$lp" -lt "$li" ] \
  && printf '%s\n' "$BL" | sed -n "${lp},$((lp+1))p" | grep -q 'arret_sortir maj-hote-pause "mises à jour de l.hôte NON mises en pause'
v "batterie.sh : pause des mises à jour de l'hôte posée AVANT la garde préventive et l'installation, échec = ARRÊT" $? "poser=$lp garde=$lg listes=$ll installation=$li"
lr=$(grep -n '^maj_hote_remettre' <<<"$BL" | tail -1 | cut -d: -f1)
lb=$(grep -n '^bilan_journal "\$J"' <<<"$BL" | head -1 | cut -d: -f1)
ls=$(grep -n '^sorties_reprendre$' <<<"$BL" | tail -1 | cut -d: -f1)
[ -n "$lr" ] && [ -n "$lb" ] && [ -n "$ls" ] && [ "$ls" -lt "$lr" ] && [ "$lr" -lt "$lb" ] \
  && grep -q 'x bash banc/pause-maj-hote.sh remettre "\$D"' <<<"$BL" \
  && grep -q 'note "maj-hote rc=0 \$((SECONDS-t0))s ok=1 ko=0' <<<"$BL" \
  && grep -q 'note "maj-hote rc=\$r \$((SECONDS-t0))s ok=0 ko=1' <<<"$BL"
v "batterie.sh : remise des mises à jour de l'hôte en fin de batterie (après les minuteries, avant le BILAN), ligne « maj-hote rc ok ko » comptée" $? "reprendre=$ls remettre=$lr bilan=$lb"
# ARRÊT qui QUITTE (arret_sortir) : remise juste avant, sur la même ligne ; ARRÊT de boucle (arret + break) : remise de fin
na=$(printf '%s\n' "$BL" | sed -n "$((lp+2)),\$p" | grep -c 'arret_sortir [a-z]')
nr=$(printf '%s\n' "$BL" | sed -n "$((lp+2)),\$p" | grep -c 'maj_hote_remettre; arret_sortir [a-z]')
nx=$(printf '%s\n' "$BL" | sed -n "$((lp+2)),\$p" | grep -c '; exit [0-9]\|note "ARRÊT')
[ "$na" -ge 5 ] && [ "$nr" = "$na" ] && [ "$nx" = 0 ]
v "batterie.sh : chaque ARRÊT qui quitte après la pause remet les mises à jour de l'hôte ($nr/$na ; sortie ou ARRÊT hors arret()/arret_sortir : $nx)" $?
# P14-RECHARGEMENT (passage 14) : « ARRÊT : listes de référence NON servies » finissait sur « 4 série(s) jouée(s),
# 0 en échec » et un code 0. Tout ARRÊT : ligne « <contrôle> rc=90 … ok=0 ko=1 » comptée, « ARRÊT avant les séries :
# <cause> » dans le BILAN, code non nul. Joué ici avec les VRAIES fonctions arret / arret_sortir de batterie.sh.
printf '%s\n' "$BL" | grep '^capture_retirer() {' > "$T/arret.sh"   # P15B-SORTIE : appelée par arret_sortir
printf '%s\n' "$BL" | awk '/^arret\(\) \{/,/^\}/' >> "$T/arret.sh";printf '%s\n' "$BL" | awk '/^arret_sortir\(\) \{/,/^\}/' >> "$T/arret.sh"
(
  D=$T/arret-boucle; J=$D/journal.txt; mkdir -p "$D"; ARRET_CAUSE=""
  . "$T/arret.sh"
  printf 'reprise x\ninstallation rc=0 900s ok=5 ko=0\nessai-durcissement-unites rc=0 2s ok=6 ko=0\n' > "$J"
  arret listes-reference-dns "listes de référence NON servies par la box (listes-reference-dns.txt)"
  b=$(bilan_journal "$J"); BILAN_RC=$?
  [ -n "$ARRET_CAUSE" ] && { b="$b
ARRÊT avant les séries : $ARRET_CAUSE"; BILAN_RC=1; }
  echo "$b" > "$D/bilan.txt"; exit $BILAN_RC
); rcb=$?
b=$(cat "$T/arret-boucle/bilan.txt" 2>/dev/null)
[ "$rcb" != 0 ] && grep -q '^listes-reference-dns rc=90 0s ok=0 ko=1 ARRÊT : ' "$T/arret-boucle/journal.txt" \
  && grep -q '1 en échec' <<<"$b" && grep -q '^ARRÊT avant les séries : listes de référence NON servies par la box' <<<"$b"
v "ARRÊT dans la boucle (listes de référence, passage 14) : ligne rc=90 ko=1 comptée, « ARRÊT avant les séries » dans le BILAN, code non nul" $? "rc=$rcb $(head -3 <<<"$b" | tr '\n' ' ')"
( D=$T/arret-sortie; J=$D/journal.txt; mkdir -p "$D"; ARRET_CAUSE=""; . "$T/arret.sh"
  printf 'reprise x\n' > "$J"; arret_sortir garde-preventive "garde préventive non posée (garde-preventive.txt)"; exit 0 ); rcs=$?
b=$(cat "$T/arret-sortie/bilan.txt" 2>/dev/null)
[ "$rcs" = 2 ] && grep -q '1 en échec' <<<"$b" && grep -q '^ARRÊT avant les séries : garde préventive non posée' <<<"$b" \
  && grep -q '^FINI$' "$T/arret-sortie/journal.txt"
v "ARRÊT avant les séries (5 sorties : pause, portail, listes, gardes) : BILAN écrit et compté, code 2" $? "rc=$rcs $(head -3 <<<"$b" | tr '\n' ' ')"
grep -q '^\[ -n "\$ARRET_CAUSE" \] && { echo "ARRÊT avant les séries : \$ARRET_CAUSE" >> "\$D/bilan.txt"; BILAN_RC=1; }' <<<"$BL" \
  && [ "$(grep -c 'arret [a-z-]* "[^"]*"; break' <<<"$BL")" = 4 ] \
  && grep -q 'arret sortie-internet "ARRÊT IMMÉDIAT 97 : [^"]*"; break' <<<"$BL"
v "batterie.sh : les 4 ARRÊT de la boucle (dont sortie vers Internet, P15B-SORTIE) passent par arret() ; fin de batterie : « ARRÊT avant les séries » et code non nul" $?
# P15B-SORTIE : nom hors liste ou portail réel contacté = ARRÊT 97 IMMÉDIAT, même si la série échouait déjà (rc=1 :
# au passage 15 bis, « [ "$rc" = 0 ] && rc=97 » gardait 1 et la batterie continuait). Fonction réelle jouée.
f97=$(awk '/^sortie_97\(\) \{/,/^\}/' <<<"$BL")
r97=$(bash -c "$f97"'
for cas in "1 NOMS-DNS-HORS-LISTE=21" "1 PORTAIL RÉEL CONTACTÉ=3" "0 NOMS-DNS-HORS-LISTE=1" "86 JETÉS=1 SORTIS=0"; do
  rc=${cas%% *}; res=""; ARRET_SORTIE=0; SORTIE_CAUSE=""; sortie_97 "${cas#* }"; echo "$rc $ARRET_SORTIE"; done' 2>&1 | tr '\n' ' ')
[ -n "$f97" ] && [ "$r97" = "97 1 97 1 97 1 97 1 " ] \
  && grep -q 'res="\$res NOMS-DNS-HORS-LISTE=\$nd (sortie-internet.txt)"; sortie_97 "NOMS-DNS-HORS-LISTE=\$nd"' <<<"$BL" \
  && grep -q 'res="\$res PORTAIL RÉEL CONTACTÉ=\$npr (sortie-internet.txt)"; sortie_97 "PORTAIL RÉEL CONTACTÉ=\$npr"' <<<"$BL" \
  && ! grep -q '\[ "\$rc" = 0 \] && rc=97' <<<"$BL"
v "P15B-SORTIE : nom hors liste / portail réel contacté / paquet jeté = rc 97 et ARRÊT, même après un autre échec (rc=1, 86)" $? "$r97"
grep -q 'maj-hote' <<<"$BL" && grep -q 'remettre_etat "\$D" || { journal "\$D" "ÉCHEC : l.état resté noté' "$ICI/banc/pause-maj-hote.sh"
v "pause-maj-hote.sh : un état resté noté (passage interrompu) est remis AVANT une nouvelle pause" $?
# ZONE-CIBLES-RÉSEAU point 3 : durcissement réseau vérifié sur la box INSTALLÉE, série jouée juste après l'installation
grep -q '^LISTE=\${LISTE:-installation essai-durcissement-unites ' <<<"$BL" \
  && grep -q 'x timeout 300 bash banc/essai-durcissement-unites.sh --box > "\$D/\$p.log" 2>&1; rc=\$?' <<<"$BL"
v "batterie.sh : essai-durcissement-unites --box joué juste après l'installation (propriété de chaque unité installée)" $?

# 3 ter. preuve-isolement-multi-ip (passage 10 : n°1 « 000 » avant isolement, n°6 « 110 ») : IPv6 coupée par le banc dans
# rp-pc3 (« IPv6 is disabled on this device ») -> adresse jamais posée ; une erreur de mesure valait « 0 ».
PI=$ICI/banc/preuve-isolement-multi-ip.sh
eval "$(sed -n '/^mesure() {/p' "$PI" | tr -d '\r')"
[ "$(mesure true)$(mesure false)$(mesure sh -c 'exit 2')$(mesure sh -c 'kill -SYS $$')" = 10EE ]
v "isolement multi-IP : 1 = réponse, 0 = aucune réponse, E = mesure impossible (ping rend 2, commande tuée)" $?
grep -q 'sysctl -qw net.ipv6.conf.all.disable_ipv6=0 "net.ipv6.conf.$IF.disable_ipv6=0"' "$PI" \
  && grep -q 'sysctl -qw net.ipv6.conf.all.disable_ipv6="$V6_ALL"' "$PI"
v "isolement multi-IP : IPv6 ouverte par l'essai sur rp-pc3, remise comme le banc la pose à la fin" $?
grep -q '^r 0 "Préparation' "$PI" && grep -q 'addr add $IP6/64 dev "$IF" nodad || prep=' "$PI"
v "isolement multi-IP : préparation contrôlée (adresse non posée = ÉCHEC, plus jamais « 0 » silencieux)" $?
grep -q 'r 3 "Isolée : AUCUNE des 3 adresses' "$PI" && grep -q '"000" "$a" "$(\[ "$a" = 000 \]' "$PI" \
  && grep -q '"111" "$a" "$(\[ "$a" = 111 \]' "$PI"
v "isolement multi-IP : attendus inchangés (111 avant, 000 isolée, 111 libérée)" $?
[ "$(grep -c '|| diagnostic "n°' "$PI")" = 3 ]; v "isolement multi-IP : diagnostic écrit à chaque mesure inattendue (n°1, n°3, n°6)" $?

# 3 quater. rejeu-passerelle-rspamd4 (passage 10 : 4 échecs en IPv4, 3 en IPv6) : expéditeur sans zone au banc (450 4.1.8
# avant tout contrôle de contenu) ; COU-4 envoyé depuis la box elle-même (plage privée, « locale » pour Rspamd)
RJ=$ICI/banc/rejeu-passerelle-rspamd4.py; UB=$ICI/etc/unbound-ianpf.conf
banc_ub=$(tr -d '\r' < "$UB" | sed -n '/# --- banc/,/# --- fin banc/p')
dom_ok() { grep -q "\"$1\. MX " <<<"$banc_ub" && grep -q "\"mail\.$1\. A " <<<"$banc_ub"; }
exp=$(tr -d '\r' < "$RJ" | sed -n 's/.*"--expediteur", default="[^@]*@\([^"]*\)".*/\1/p')
usu=$(tr -d '\r' < "$RJ" | sed -n 's/.*"--usurpe", default="[^@]*@\([^"]*\)".*/\1/p')
dom_ok "$exp"; v "rejeu rspamd4 : expéditeur par défaut ($exp) a MX et A dans la zone du BANC (sinon 450 avant le contenu)" $?
dom_ok "$usu" && grep -q "_dmarc\.$usu\. TXT \"v=DMARC1; p=reject\"" <<<"$banc_ub"
v "rejeu rspamd4 : COU-4 au nom d'un domaine du banc en DMARC p=reject ($usu), jamais un domaine réel" $?
grep -qF "$exp. TXT \"v=spf1 ip4:198.51.100.25 ip6:2001:db8:100::25 -all\"" <<<"$banc_ub"
v "rejeu rspamd4 : SPF de l'expéditeur couvre les deux sources du faux Internet (IPv4 et IPv6)" $?
awk '/rejeu-passerelle-rspamd4\|rejeu-passerelle-rspamd4-v6\)/,/;;/' "$B0" | tr -d '\r' | grep -q -- '--client-ns rp-net --source "$SRC_ENVOI"' \
  && grep -q 'SRC_ENVOI=198.51.100.25; \[ "$p" = rejeu-passerelle-rspamd4-v6 \] && SRC_ENVOI=2001:db8:100::25' "$B0"
v "batterie : envois du rejeu depuis le faux Internet (rp-net), jamais depuis la box (plage « locale »)" $?
# 16/12 : joué dans un espace réseau VIDE (root) : un serveur de courrier de la machine hôte sur 127.0.0.1:25 répondait
# (550) et faisait échouer l'essai sans rapport avec le produit
VIDE=(); [ "$(id -u)" = 0 ] && command -v unshare >/dev/null && VIDE=(unshare -n sh -c 'ip link set lo up; exec "$@"' sh)
o=$(printf 'From: a@exemple.test\nTo: b@x.test\nSubject: s\n\nx\n' | PYTHONIOENCODING=utf-8 "${VIDE[@]}" "$PY" -I "$RJ" --envoi-seul --hote 127.0.0.1 --rcpt b@x.test --source 127.0.0.1 2>&1 | tail -1)
case "$o" in '[0, "envoi impossible'*) r=0 ;; *) r=1 ;; esac
v "rejeu rspamd4 : envoi impossible = code 0 + cause (ÉCHEC dit), jamais un plantage sans compte" $r "$o"
! tr -d '\r' < "$RJ" | grep -q 'non vérifié : tcpdump absent'; v "rejeu rspamd4 : écoute M12 absente = ÉCHEC (plus de ligne « non vérifié » sautée)" $?

# 3 quinquies. SECCOMP (passage 10 : 2 092 « ip » tués par seccomp, ianpf-inventaire dans rp-box sous @system-service)
mkdir -p "$T/bin"; cat > "$T/bin/journalctl" <<'EOF'
#!/bin/bash
cat "$FAUX_NOYAU" 2>/dev/null; exit 0
EOF
chmod +x "$T/bin/journalctl"
printf '%s\n' "2026-12-09T23:23:14 serveur-1 kernel: audit: type=1326 audit(1796855055.082:28993): auid=4294967295 uid=0 gid=0 ses=4294967295 subj=unconfined pid=1 comm=\"ip\" exe=\"/usr/bin/ip\" sig=31 arch=c000003e syscall=165 compat=0 ip=0x0 code=0x80000000" \
  "2026-12-09T23:23:14 serveur-1 kernel: audit: type=1326 audit(1796855055.085:28994): auid=4294967295 uid=0 gid=0 ses=4294967295 subj=unconfined pid=2 comm=\"ip\" exe=\"/usr/bin/ip\" sig=31 arch=c000003e syscall=165 compat=0 ip=0x0 code=0x80000000" \
  "2026-12-09T23:23:15 serveur-1 kernel: audit: type=1400 apparmor=\"DENIED\" operation=\"open\" profile=\"dig\"" > "$T/noyau-p10.txt"
n=$(PATH="$T/bin:$PATH" FAUX_NOYAU=$T/noyau-p10.txt seccomp_tues 0 essai-seccomp)
[ "$n" = 2 ]; v "seccomp : 2 « ip » tués (journal du passage 10) comptés, AppArmor non compté" $? "$n"
grep -q 'essai-seccomp : 2 processus tué' "$D/seccomp.txt"; v "seccomp : lignes écrites dans seccomp.txt" $?
: > "$T/noyau-vide.txt"; n=$(PATH="$T/bin:$PATH" FAUX_NOYAU=$T/noyau-vide.txt seccomp_tues 0 essai-propre)
[ "$n" = 0 ]; v "seccomp : journal sans processus tué -> 0" $? "$n"
grep -q 'nsc=$(seccomp_tues "$t0" "$p")' "$B0" && grep -q 'SECCOMP-TUES=$nsc (seccomp.txt)"; \[ "$rc" = 0 \] && rc=98' "$B0"
v "batterie.sh : processus tué par seccomp pendant une série -> rc=98" $?
grep -q 'if not ns or deja_dans_netns(ns):' "$ICI/agent/ianpf_commun.py"
v "dans_netns : aucune enveloppe « ip netns exec » pour un service déjà dans l'espace (cause des kills)" $?

# 3 sexies. Rspamd local_addrs (passage 10 : COU-4 depuis 10.99.0.1 accepté, plages privées « locales » par défaut)
O=$ICI/etc/rspamd/local.d/options.inc
grep -q '^local_addrs = "/etc/rspamd/local.d/ianpf-adresses-locales.map";' "$O"
v "Rspamd : local_addrs = carte d'IA-N (jamais les plages privées par défaut)" $?
mkdir -p "$T/rspamd"
tr -d '\r' < "$ICI/install.sh" | sed -n '/^{ echo "127.0.0.0\/8"; echo "::1\/128"$/,/ianpf-adresses-locales.map$/p' \
  | sed "s#/etc/rspamd/local.d/#$T/rspamd/#" > "$T/carte.sh"
MAIL_SERVEURS_ENVOI="10.0.0.5 pas-une-ip 192.168.1.9" bash "$T/carte.sh" 2>/dev/null
[ "$(tr '\n' ' ' < "$T/rspamd/ianpf-adresses-locales.map" 2>/dev/null)" = "127.0.0.0/8 ::1/128 10.0.0.5/32 192.168.1.9/32 " ]
v "Rspamd : carte = boucle locale + serveurs d'envoi déclarés (valeur invalide ignorée, aucune plage privée)" $? \
  "$(cat "$T/rspamd/ianpf-adresses-locales.map" 2>/dev/null | tr '\n' ' ')"
MAIL_SERVEURS_ENVOI="" bash "$T/carte.sh" 2>/dev/null
[ "$(tr '\n' ' ' < "$T/rspamd/ianpf-adresses-locales.map" 2>/dev/null)" = "127.0.0.0/8 ::1/128 " ]
v "Rspamd : sans serveur d'envoi déclaré, seule la boucle locale est « locale »" $?
grep -q 'COU-4 depuis le réseau local (adresse privée) : DMARC appliqué -> refus 5xx' "$RJ" \
  && grep -q 'message banal depuis le réseau local : accepté (250)' "$RJ"
v "rejeu rspamd4 : COU-4 depuis le LAN REFUSÉ, message banal du LAN accepté" $?
grep -q 'ianpf-adresses-locales.map' "$ICI/bin/ianpf-desinstaller"; v "désinstallation : carte local_addrs retirée" $?

# 4. services après l'installation (systemctl simulé)
mkdir -p "$T/bin"
cat > "$T/bin/systemctl" <<'EOF'
#!/bin/bash
# faux systemctl : état lu dans $ETAT_SVC/<unité>.<propriété> ; NRestarts augmente à chaque lecture si .boucle existe
if [ "$1" = list-unit-files ]; then ls "$ETAT_SVC" | sed -n 's/\.Type$//p' | sed 's/$/ enabled enabled/'; exit 0; fi
if [ "$1" = cat ]; then cat "$ETAT_SVC/$2.cat" 2>/dev/null; exit 0; fi
if [ "$1" = show ]; then
  p=${3#-p}; [ "$2" = -p ] && p=$3; u=${!#}
  if [ "$p" = NRestarts ] && [ -e "$ETAT_SVC/$u.boucle" ]; then n=$(cat "$ETAT_SVC/$u.NRestarts"); echo $((n + 1)) > "$ETAT_SVC/$u.NRestarts"; echo "$n"; exit 0; fi
  cat "$ETAT_SVC/$u.$p" 2>/dev/null; exit 0
fi
exit 0
EOF
chmod +x "$T/bin/systemctl"
pose() { echo "$2" > "$ETAT_SVC/$1.Type"; echo "$3" > "$ETAT_SVC/$1.ActiveState"; echo "$4" > "$ETAT_SVC/$1.SubState"; echo 0 > "$ETAT_SVC/$1.NRestarts"; }
export ETAT_SVC=$T/svc; mkdir -p "$ETAT_SVC"
pose ianpf-ui.service simple active running; pose crowdsec.service notify active running
pose ianpf-wan.service oneshot active exited; pose ianpf-banc.service simple failed failed
( PATH="$T/bin:$PATH"; SERVICES_STABLES_S=0; services_verifier ); rc=$?
v "services tous actifs et stables : contrôle vert (unité du banc ignorée)" "$rc" "$(cat "$D/services-apres-installation.txt")"
pose ianpf-agent.service simple activating auto-restart; touch "$ETAT_SVC/ianpf-agent.service.boucle"
pose ianpf-pare-feu.service oneshot activating start; touch "$ETAT_SVC/ianpf-pare-feu.service.boucle"
( PATH="$T/bin:$PATH"; SERVICES_STABLES_S=0; services_verifier ); rc=$?
[ "$rc" != 0 ]; v "agent et pare-feu en boucle (passage 8) : contrôle en ÉCHEC" $?
grep -q '^ECHEC ianpf-agent.service' "$D/services-apres-installation.txt" && grep -q '^ECHEC ianpf-pare-feu.service' "$D/services-apres-installation.txt"
v "les deux unités nommées dans services-apres-installation.txt" $?
rm -f "$ETAT_SVC"/ianpf-agent.* "$ETAT_SVC"/ianpf-pare-feu.*
pose ianpf-unbound.service simple active running; touch "$ETAT_SVC/ianpf-unbound.service.boucle"
( PATH="$T/bin:$PATH"; SERVICES_STABLES_S=0; services_verifier ); rc=$?
[ "$rc" != 0 ]; v "service « active » mais qui a redémarré pendant l'observation : ÉCHEC" $?
rm -f "$ETAT_SVC"/ianpf-unbound.*; echo ianpf-ui.service > "$D/sorties-suspendues.txt"; pose ianpf-ui.service simple inactive dead
( PATH="$T/bin:$PATH"; SERVICES_STABLES_S=0; services_verifier ); rc=$?
v "unité suspendue exprès par la batterie : ignorée" "$rc"
# passage 11 : ianpf-ia arrêté proprement après retrait de l'IA (ia.json absent) = facultatif arrêté par choix ;
# un vrai plantage n'est jamais masqué
: > "$D/sorties-suspendues.txt"; pose ianpf-ui.service simple active running
pose ianpf-ia.service simple inactive dead; echo success > "$ETAT_SVC/ianpf-ia.service.Result"; echo yes > "$ETAT_SVC/ianpf-ia.service.ConditionResult"
printf '[Unit]\nConditionPathExists=%s\n' "$T/ia.json" > "$ETAT_SVC/ianpf-ia.service.cat"; rm -f "$T/ia.json"
( PATH="$T/bin:$PATH"; SERVICES_STABLES_S=0; services_verifier ); rc=$?
[ "$rc" = 0 ] && grep -q "^OK    ianpf-ia.service (facultatif, arrêté par choix : $T/ia.json absent" "$D/services-apres-installation.txt"
v "ianpf-ia arrêté proprement, IA retirée (ia.json absent), 0 redémarrage : facultatif arrêté par choix" $? "$(grep ianpf-ia "$D/services-apres-installation.txt")"
touch "$T/ia.json"
( PATH="$T/bin:$PATH"; SERVICES_STABLES_S=0; services_verifier ); rc=$?
[ "$rc" != 0 ]; v "ianpf-ia arrêté alors que l'IA est CHOISIE (ia.json présent) : ÉCHEC" $?
rm -f "$T/ia.json"; echo exit-code > "$ETAT_SVC/ianpf-ia.service.Result"
( PATH="$T/bin:$PATH"; SERVICES_STABLES_S=0; services_verifier ); rc=$?
[ "$rc" != 0 ]; v "ianpf-ia planté (Result=exit-code), même IA retirée : ÉCHEC (jamais masqué)" $?
echo success > "$ETAT_SVC/ianpf-ia.service.Result"; touch "$ETAT_SVC/ianpf-ia.service.boucle"
( PATH="$T/bin:$PATH"; SERVICES_STABLES_S=0; services_verifier ); rc=$?
[ "$rc" != 0 ]; v "ianpf-ia qui redémarre pendant l'observation : ÉCHEC" $?
echo failed > "$ETAT_SVC/ianpf-ia.service.ActiveState"; rm -f "$ETAT_SVC/ianpf-ia.service.boucle"
( PATH="$T/bin:$PATH"; SERVICES_STABLES_S=0; services_verifier ); rc=$?
[ "$rc" != 0 ]; v "ianpf-ia « failed » : ÉCHEC" $?
rm -f "$ETAT_SVC"/ianpf-ia.*

# 4 bis. sorties réelles (passage 10 : ianpf-stats.timer, lancé par install.sh, relancé par la fin de batterie)
mkdir -p "$T/bin2" "$T/u"
cat > "$T/bin2/systemctl" <<'EOF'
#!/bin/bash
# faux systemctl : $U/<unité>.a (active|inactive), $U/<unité>.e (enabled|disabled)
q=0; [ "$1" = -q ] && { q=1; shift; }
case "$1" in
  is-active) [ "$(cat "$U/$2.a" 2>/dev/null)" = active ] && { [ $q = 1 ] || echo active; exit 0; }; [ $q = 1 ] || echo inactive; exit 3 ;;
  is-enabled) e=$(cat "$U/$2.e" 2>/dev/null || echo disabled); echo "$e"; [ "$e" = enabled ] ;;
  start) echo active > "$U/$2.a" ;; stop) echo inactive > "$U/$2.a" ;;
  enable) echo enabled > "$U/$2.e" ;; disable) echo disabled > "$U/$2.e" ;;
esac
exit 0
EOF
chmod +x "$T/bin2/systemctl"; export U=$T/u
pu() { echo "$2" > "$U/$1.a"; echo "$3" > "$U/$1.e"; }
pu ianpf-courrier.service active enabled; pu ianpf-stats.timer inactive disabled; pu ianpf-listes.timer active enabled
( PATH="$T/bin2:$PATH"; SORTIES_REELLES="ianpf-courrier.service ianpf-stats.timer ianpf-listes.timer"; sorties_noter_initial )
# install.sh démarre et active la minuterie des statistiques ; la batterie suspend courrier et listes
pu ianpf-stats.timer active enabled; pu ianpf-courrier.service inactive enabled; pu ianpf-listes.timer inactive enabled
( PATH="$T/bin2:$PATH"; SORTIES_REELLES="ianpf-courrier.service ianpf-stats.timer ianpf-listes.timer"; sorties_noter_initial )
grep -q '^ianpf-stats.timer inactive disabled$' "$D/sorties-etat-initial.txt"
v "sorties : état noté AVANT la première série, jamais réécrit à la reprise" $?
( PATH="$T/bin2:$PATH"; sleep() { :; }; sorties_reprendre ) >/dev/null; rc=$?
[ "$(cat "$U/ianpf-stats.timer.a")$(cat "$U/ianpf-stats.timer.e")" = inactivedisabled ]
v "sorties : ianpf-stats.timer (inactif avant) laissé ARRÊTÉ et désactivé en fin de batterie" $?
# MINUTERIES-BANC (10/12/2026) : au banc, ce qui télécharge n'est JAMAIS repris (arrêté et désactivé) ; le nettoyeur
# des boîtes (boîte réelle, rp-box sort par l'hôte) non plus, sauf COURRIER_REPRENDRE_BANC=1
[ "$(cat "$U/ianpf-courrier.service.a")$(cat "$U/ianpf-listes.timer.a")$(cat "$U/ianpf-listes.timer.e")" = inactiveinactivedisabled ] && [ "$rc" = 0 ]
v "sorties : au banc, listes (tournait avant) NON reprise, arrêtée et désactivée ; nettoyeur NON repris" $? "rc=$rc"
( PATH="$T/bin2:$PATH"; sleep() { :; }; COURRIER_REPRENDRE_BANC=1 sorties_reprendre ) >/dev/null; rc=$?
[ "$(cat "$U/ianpf-courrier.service.a")$(cat "$U/ianpf-listes.timer.a")" = activeinactive ] && [ "$rc" = 0 ]
v "sorties : COURRIER_REPRENDRE_BANC=1 reprend le nettoyeur, jamais les listes" $? "rc=$rc"
mv "$D/sorties-etat-initial.txt" "$D/sorties-etat-initial.sauve"
( PATH="$T/bin2:$PATH"; sorties_reprendre ) >/dev/null; rc=$?
[ "$rc" != 0 ] && tail -1 "$J" | grep -q 'état initial inconnu'; v "sorties : état initial absent -> ÉCHEC dit, rien démarré" $?
printf 'MODE="banc"\n' > "$T/conf-banc"; printf 'MODE=production\n' > "$T/conf-prod"
pu ianpf-stats.timer active enabled
( PATH="$T/bin2:$PATH"; IANPF_CONF_BANC=$T/conf-banc stats_timer_controle ); rc=$?
[ "$rc" != 0 ] && tail -1 "$J" | grep -q '^stats-timer-banc rc=99 0s ok=0 ko=1'
v "fin de batterie : ianpf-stats.timer ACTIF au banc -> ÉCHEC rc=99 compté par le bilan" $?
pu ianpf-stats.timer inactive disabled
( PATH="$T/bin2:$PATH"; IANPF_CONF_BANC=$T/conf-banc stats_timer_controle ); rc=$?
[ "$rc" = 0 ] && tail -1 "$J" | grep -q '^stats-timer-banc rc=0 0s ok=1 ko=0'; v "fin de batterie : minuterie inactive au banc -> vert" $?
grep -q '^sorties_noter_initial ' "$B0" && grep -q '^stats_timer_controle ' "$B0" && ! grep -q '^sorties_reprendre() {' "$B0"
v "batterie.sh : état initial noté avant la boucle, contrôle de la minuterie en fin, ancienne reprise retirée" $?

# 4 ter. témoins IA (passage 10 : R2 passait sans l'IA ; la garde d'inspection relance Unbound seule)
PAY="$ICI/banc/preuve-assistance-payante.sh"
sed -n '/^r2_verdict() {/,/^}$/p' "$PAY" > "$T/r2.sh"
grep -q '^r2_verdict() {' "$T/r2.sh"; v "R2 : vérification extraite (trace de l'assistance exigée)" $?
mkdir -p "$T/ass"; DOS=$T/ass
systemctl() { echo active; }
bastion_sess() { case "$1" in *conversation*) echo "['info', 'question', 'reponse', 'action', 'fin']";; *) echo terminee;; esac; }
. "$T/r2.sh"
jl() { printf '{"quoi": "%s", "d": %s}\n' "$1" "$2" >> "$DOS/journal.jsonl"; }
: > "$DOS/journal.jsonl"
r2_verdict S1 >/dev/null; [ $? != 0 ]; v "R2 : service actif, session terminée, MAIS aucune trace de l'assistance (relancé par la garde) -> échec" $?
jl demande '{"session": "S1", "id": "a1", "action": "redemarrer_service", "p": "{\"service\": \"ianpf-unbound\"}", "statut": "attente_accord"}'
r2_verdict S1 >/dev/null; [ $? != 0 ]; v "R2 : demande de l'IA sans accord ni exécution -> échec" $?
jl decision_client '{"session": "S1", "id": "a1", "accepte": false, "statut": "refusee_client"}'
r2_verdict S1 >/dev/null; [ $? != 0 ]; v "R2 : demande refusée par le client -> échec" $?
jl decision_client '{"session": "S2", "id": "a1", "accepte": true, "statut": "fait"}'
r2_verdict S1 >/dev/null; [ $? != 0 ]; v "R2 : exécution d'une AUTRE session -> échec" $?
jl decision_client '{"session": "S1", "id": "a1", "accepte": true, "statut": "fait"}'
r2_verdict S1 >/dev/null; v "R2 : demande de l'IA, accord, exécution « fait », service actif -> réussi" $?
r2_verdict "" >/dev/null; [ $? != 0 ]; v "R2 : session inconnue (témoin sans session) -> échec" $?
systemctl() { echo inactive; }
r2_verdict S1 >/dev/null; [ $? != 0 ]; v "R2 : trace complète mais Unbound arrêté -> échec" $?
unset -f systemctl bastion_sess r2_verdict
grep -q '^r R2t ' "$PAY" && grep -q 'R2-témoin-sans-IA' "$PAY" && grep -q '\[ \$c != 0 \]' "$PAY"
v "preuve-assistance-payante : témoin R2t joué, compté réussi SEULEMENT si la vérification échoue" $?
IA_AUTO="$ICI/banc/preuve-ia-autonome.sh"
grep -q '^analyse silence' "$IA_AUTO" && grep -q '^r AU13t ' "$IA_AUTO" && grep -q 'domaines IA : $d[^"]*"; \[ "\$z" -ge 1 \] && \[ "\$d" -ge 1 \]' "$IA_AUTO"
v "preuve-ia-autonome : AU13 exige un blocage AU NOM de l'IA, témoin AU13t (IA silencieuse) joué" $?
grep -qE '^LISTE=.* preuve-filtrage mesure-dns-froid mesure-dns-maj-listes essai-unbound-memo essai-rpz-recharger mesure-dns-options essai-maj-retour-duree essai-isolement-partiel ' "$B0" && grep -q '^    essai-unbound-memo)' "$B0" && grep -q '^    essai-rpz-recharger)' "$B0" \
  && grep -q 'ecart_max_ms' "$ICI/banc/mesure-dns-maj-listes.sh" && grep -q '"<= 1000 ms' "$ICI/banc/mesure-dns-maj-listes.sh" \
  && [ -f "$ICI/banc/mesure-dns-froid.sh" ] && grep -q '"< 5000 ms' "$ICI/banc/mesure-dns-froid.sh" && grep -q '"< 2000 ms' "$ICI/banc/mesure-dns-froid.sh"
v "P8 : mesures DNS (froid 5 s / chaud 2 s ; mise à jour des listes : coupure <= 1 s) et essais hors ligne dans la batterie" $?
# PREUVE-MAJ / MESURES DNS (10/12/2026) : essai du retour automatique dans la porte et la batterie ; mesure des options
# DNS à chaud ; témoin M4 résolu par le faux DNS (un nom inconnu de l'amont ne distinguait pas « bloqué »)
grep -q '^    essai-maj-retour-duree)' "$B0" && grep -q 'banc/essai-maj-retour-duree.sh' "$ICI/outils/construire-version.sh" \
  && grep -q '"<= 1000 ms, 0 sans réponse"' "$ICI/banc/mesure-dns-options.sh" && grep -q '"< 2000 ms"' "$ICI/banc/mesure-dns-options.sh" \
  && grep -q '^TEMOIN=${MESURE_TEMOIN:-example.net}' "$ICI/banc/mesure-dns-maj-listes.sh" && grep -q '^r L0 ' "$ICI/banc/mesure-dns-maj-listes.sh"
v "PREUVE-MAJ / MESURES DNS : essai-maj-retour-duree (porte + batterie), mesure-dns-options (limites 1 s / 2 s), témoin M4 distinguable" $?
grep -q '^    essai-isolement-partiel)' "$B0" && grep -q 'banc/essai-isolement-partiel.py' "$ICI/outils/construire-version.sh" \
  && grep -q 'neigh flush to 10.99.0.30' "$ICI/banc/preuve-rejeu-filtrage.sh" && grep -q '^  r 0b ' "$ICI/banc/preuve-isolement-multi-ip.sh"
v "ISOLEMENT : essai-isolement-partiel (porte + batterie), ARP forgés de R25 retirés, entrée ARP empoisonnée dite (0b)" $?

# LISTES (passage 13, 10/12/2026) : remise vérifiée, garde préventive prouvée et garde côté serveur posées AVANT
# toute série ; sortie d'une unité du produit hors de rp-box = rc 97 et arrêt immédiat ; essai hors ligne joué
grep -q 'bash banc/listes-reference.sh remettre' "$B0" && grep -q 'bash banc/garde-preventive.sh poser' "$B0" \
  && grep -q 'bash banc/garde-hote-produit.sh demarrer' "$B0" && grep -q 'bash banc/essai-sortie-preventive.sh' "$B0" \
  && [ "$(grep -n 'bash banc/listes-reference.sh remettre' "$B0" | cut -d: -f1)" -lt "$(grep -n '^for p in \$LISTE; do' "$B0" | cut -d: -f1)" ] \
  && grep -q 'PRODUIT-HORS-RP-BOX' "$B0" && grep -q 'ARRÊT IMMÉDIAT : une unité du produit' "$B0" \
  && grep -q '^    essai-listes-garde)' "$B0" && grep -qE '^LISTE=.* essai-listes-garde ' "$B0" \
  && grep -q 'banc/essai-listes-garde.sh' "$ICI/outils/construire-version.sh" \
  && grep -q 'bash banc/garde-preventive.sh retirer' "$B0" && grep -q 'bash banc/garde-hote-produit.sh arreter' "$B0"
v "LISTES : remise vérifiée + garde préventive prouvée + garde côté serveur avant toute série, arrêt immédiat, essai hors ligne" $?

# FENÊTRE ET REDÉMARRAGES (10/12/2026) : essai de la relance après paquets (porte + batterie), série de banc de la
# relève DNS prête (passage 14, ajoutée à LISTE par l'éditeur), fenêtre de mise à jour dans la porte
grep -q '^    essai-relance-paquets)' "$B0" && grep -qE '^LISTE=.* essai-relance-paquets ' "$B0" \
  && grep -q 'banc/essai-relance-paquets.sh' "$ICI/outils/construire-version.sh" \
  && grep -q '^    mesure-dns-releve)' "$B0" && [ -f "$ICI/banc/mesure-dns-releve.sh" ] \
  && grep -q '"<= 1000 ms"' "$ICI/banc/mesure-dns-releve.sh" && grep -q 'référence serveur-1' "$ICI/banc/mesure-dns-releve.sh" && ! grep -q 'à mesurer' "$ICI/banc/mesure-dns-releve.sh"
v "FENÊTRE ET REDÉMARRAGES : essai-relance-paquets (porte + batterie), série mesure-dns-releve prête (coupure <= 1 s)" $?

# RÈGLE BATTERIE (10/12/2026) : sortie complète de chaque série dans <passage>/<série>/sortie.log ; sans sortie = rc=86
( D=$T/rb; mkdir -p "$D"
  sortie_serie_debut s1; echo "ECHEC détail caché" > "$D/s1.log"; printf '| x | ❌ |\n' > "$D/s1.md"
  bash -c '. "$1/banc/sortie-serie.sh"; d=$(mktemp -d); printf "ligne 1\nECHEC c17 : détail du 17e échec\n" > "$d/essai-courrier.py.log"; garder_journaux "$d"; rm -rf "$d"' _ "$ICI"
  sortie_serie_finir s1 || exit 1
  grep -q '^ECHEC c17 : détail du 17e échec$' "$D/s1/sortie.log" && grep -q '^ECHEC détail caché$' "$D/s1/sortie.log" \
    && grep -q '❌' "$D/s1/sortie.log" && [ -z "${IANPF_SORTIE_SERIE:-}" ] || exit 2
  sortie_serie_debut s2; sortie_serie_finir s2 && exit 3          # rien écrit : série sans sortie
  sortie_serie_debut s3; : > "$D/s3.log"; sortie_serie_finir s3 && exit 4   # journal vide : sans sortie
  SORTIE_SERIE_MAX=10; sortie_serie_debut s4; seq 1 100 > "$D/s4.log"; sortie_serie_finir s4 || exit 5
  [ -s "$D/s4/sortie.log.gz" ] && [ ! -e "$D/s4/sortie.log" ] && [ "$(gzip -dc "$D/s4/sortie.log.gz" | grep -c '^[0-9]')" = 100 ] || exit 6
  exit 0 ); r=$?
v "RÈGLE BATTERIE : sortie complète gardée (essai et journal temporaire compris), sans sortie -> échec, gros volume compressé entier (code $r)" $r
grep -q 'sortie_serie_debut "$p"' "$B0" && grep -q '} >> "$SORTIE_SERIE" 2>&1' "$B0" && grep -q 'rc=86' "$B0" \
  && grep -q 'garder "$J/$e.log"' "$ICI/banc/preuve-rejeu-courrier.sh" \
  && ! grep -nE 'essai-[a-z0-9-]+\.py"? 2>&1 \| *tail' "$ICI"/banc/preuve-*.sh | grep -v '\.bak' | grep -q . \
  && [ -z "$(for f in "$ICI"/banc/preuve*.sh "$ICI"/banc/mesure-*.sh; do case $f in *.bak*) continue;; esac; grep -qE 'rm -rf (-- )?"\$(T|TMPD|J|W)"' "$f" && ! grep -q 'garder_journaux' "$f" && echo "$f"; done)" ]
v "RÈGLE BATTERIE : câblage (batterie.sh rc=86, preuve-rejeu-courrier, aucun « essai | tail » sans copie, dossiers temporaires gardés)" $?

# REJEU COURRIER (10/12/2026) : essai-courrier indépendant de la machine (ClamAV de l'hôte) et sans résolution réelle
EC=$ICI/banc/essai-courrier.py
grep -q '^os.environ\["IANPF_COURRIER_ANTIVIRUS"\] = "non"$' "$EC" && grep -q '^_socket.getaddrinfo = _gai_sans_reseau$' "$EC" \
  && grep -q 'NOMS_DECLARES = {"serveur-inexistant.invalid"}' "$EC"
v "REJEU COURRIER : essai-courrier sans antivirus attendu de l'hôte, sans aucune résolution DNS réelle" $?

# ANTIVIRUS INACTIF (10/12/2026) : essai hors ligne (porte + batterie), preuve sur le banc, étape root de sortie JSON
grep -qE '^LISTE=.* preuve-antivirus ' "$B0" && grep -qE '^LISTE=.* essai-sortie-json-root essai-antivirus ' "$B0"   && grep -q '^    essai-sortie-json-root)' "$B0" && grep -qE '^    [a-z|-]*essai-antivirus\)' "$B0"   && grep -q 'banc/essai-antivirus.py' "$ICI/outils/construire-version.sh" && grep -q '^trap fin EXIT' "$ICI/banc/preuve-antivirus.sh"   && grep -q 'mask --runtime' "$ICI/banc/preuve-antivirus.sh" && ! grep -qE '(^|[;&|] *)(sudo +)?freshclam( |$)' "$ICI/banc/preuve-antivirus.sh"
v "ANTIVIRUS : essai-antivirus (porte, batterie), preuve-antivirus (masque temporaire, trap), essai-sortie-json-root dans la batterie" $?
grep -qE '^LISTE=.* essai-preuve-antivirus-a-blanc ' "$B0" && grep -q '^    essai-preuve-antivirus-a-blanc)' "$B0"   && grep -q 'banc/essai-preuve-antivirus-a-blanc.sh' "$ICI/outils/construire-version.sh"
v "RELECTURE ANTIVIRUS : essai-preuve-antivirus-a-blanc dans la batterie et la porte" $?

# SORTIE JSON (10/12/2026) : l'essai est dans la batterie ET dans la porte de construction
grep -qE '^LISTE=.* essai-sortie-json ' "$B0" && grep -qE '^    [a-z|-]*essai-sortie-json[|)]' "$B0"   && grep -q 'banc/essai-sortie-json.py' "$ICI/outils/construire-version.sh" && [ -f "$ICI/banc/essai-sortie-json.py" ]
v "SORTIE JSON : essai-sortie-json dans la batterie et dans la porte de construction" $?

# 4 quater. version testée (10/12/2026 : passage 11 lancé sans INSTALLER_CMD, ancienne version vérifiée en silence)
sed -n '/^NON_PROBANT=0$/,/^fi$/p' "$B0" > "$T/porte-install.sh"
grep -q 'exit 88' "$T/porte-install.sh"; v "batterie.sh : contrôle de la version testée présent avant toute commande du banc" $?
porte() {   # porte <INSTALLER_CMD> <SANS_INSTALLATION> <installation verte 0|1> <empreinte installée>
  ( J=$T/j-porte.txt; : > "$J"; BLANC=0; SRC=/src
    INSTALLER_CMD=$1; SANS_INSTALLATION=$2; VERTE=$3; EI=$4
    note() { echo "$*" >> "$J"; }
    readlink() { echo /opt/ianpf-versions/0.4.0; }
    serie_verte() { [ "$VERTE" = 1 ]; }
    empreinte_sources() { [ "$1" = sources ] && echo SRC/945 || echo "$EI"; }
    . "$T/porte-install.sh"
    echo "continue NON_PROBANT=$NON_PROBANT" >> "$J" ) 2>/dev/null
}
porte "" 0 0 SRC/945; rc=$?
[ $rc = 88 ] && grep -q 'REFUS (code 88) : INSTALLER_CMD vide' "$T/j-porte.txt" && ! grep -q '^continue' "$T/j-porte.txt"
v "sans INSTALLER_CMD : REFUS de démarrer, code 88, message explicite" $? "rc=$rc"
porte "" 1 0 ANCIEN/900; rc=$?
[ $rc = 0 ] && grep -q '^continue NON_PROBANT=1' "$T/j-porte.txt" && grep -q 'version testée = /opt/ianpf-versions/0.4.0 (empreinte ANCIEN/900)' "$T/j-porte.txt" \
  && grep -q 'DIFFÉRENTES — passage NON PROBANT' "$T/j-porte.txt"
v "SANS_INSTALLATION=1 exprès : passe, version installée + empreintes écrites en clair, NON PROBANT" $? "rc=$rc"
porte "bash install.sh" 0 0 ANCIEN/900; rc=$?
[ $rc = 0 ] && grep -q '^continue NON_PROBANT=0' "$T/j-porte.txt"; v "INSTALLER_CMD donné : passe (contrôle d'empreinte après l'installation)" $?
porte "" 0 1 SRC/945; rc=$?
[ $rc = 0 ] && grep -q 'reprise sans INSTALLER_CMD' "$T/j-porte.txt"; v "reprise : installation déjà verte ET sources installées identiques -> passe" $?
porte "" 0 1 ANCIEN/900; rc=$?
[ $rc = 88 ]; v "reprise : installation verte mais sources installées DIFFÉRENTES -> refus 88" $? "rc=$rc"
grep -q 'rc=89' "$B0" && grep -q '\[ "$rc" = 0 \] && rc=87' "$B0" && grep -q 'PASSAGE NON PROBANT' "$B0" && grep -q 'SANS_INSTALLATION SANS_GARDE' "$B0"
v "batterie.sh : installation non probante rc=89, sources installées ≠ sources rc=87, bilan « NON PROBANT », --detacher transmet SANS_INSTALLATION" $?
# empreinte des sources : mêmes règles qu'install.sh (fins de ligne des fichiers texte, copies .bak, __pycache__)
mkdir -p "$T/es/s/bin" "$T/es/s/agent/__pycache__" "$T/es/s/etc" "$T/es/i/bin" "$T/es/i/agent" "$T/es/i/etc-modeles"
printf 'a\r\nb\r\n' > "$T/es/s/bin/x"; printf 'a\nb\n' > "$T/es/i/bin/x"
printf 'p\r\n' > "$T/es/s/agent/m.py"; printf 'p\n' > "$T/es/i/agent/m.py"; echo vieux > "$T/es/s/agent/m.py.bak_1"; echo c > "$T/es/s/agent/__pycache__/m.pyc"
printf 'z\0\r\n' > "$T/es/s/etc/bin.dat"; printf 'z\0\r\n' > "$T/es/i/etc-modeles/bin.dat"
E=$ICI/banc/empreinte-sources.py
[ "$(python3 -I "$E" sources "$T/es/s")" = "$(python3 -I "$E" installee "$T/es/i")" ]
v "empreinte : sources (CRLF, .bak, __pycache__) = version installée (LF) ; binaire intact ; etc -> etc-modeles" $?
echo modifie >> "$T/es/i/agent/m.py"
[ "$(python3 -I "$E" sources "$T/es/s")" != "$(python3 -I "$E" installee "$T/es/i")" ]; v "empreinte : un fichier installé modifié -> différente" $?
C=$ICI/outils/construire-version.sh
grep -q 'exige root : « nft -c » (essai-pare-feu-nft)' "$C" && grep -q 'exige root : « nft -c » impossible ici (root, nft et unshare requis) : version NON livrable" >&2; err=1' "$C"
v "porte de construction : partie root dite « exige root » ; sans root, archive d'essai seulement, jamais une version livrable" $?

# 5. câblage dans batterie.sh
B=$ICI/banc/batterie.sh
grep -q '^\. "\$SRC/banc/batterie-fonctions.sh"' "$B"; v "batterie.sh charge batterie-fonctions.sh" $?
grep -q 'serie_verte "\$1" "\$J"' "$B"; v "reprise : une série n'est sautée que si elle est VERTE (échecs compris)" $?
grep -q 'ne=\$(echecs_serie "\$p")' "$B" && grep -q 'rc=95' "$B"; v "chaque série : échecs comptés, rc=95 si le script rendait 0" $?
grep -q 'services_verifier && iok=$((iok+1)) || { iko=$((iko+1)); rc=94' "$B"; v "après l'installation : services stables exigés (rc=94 -> ARRÊT)" $?
grep -q '^exit "\$BILAN_RC"' "$B"; v "la batterie finit en erreur si le bilan compte un échec" $?
bash -n "$B" && bash -n "$ICI/banc/batterie-fonctions.sh"; v "bash -n batterie.sh, batterie-fonctions.sh" $?
# J4 / O19 adaptés (passage 8) : témoins présents, attentes inchangées
P=$ICI/banc/preuves.sh
grep -q "grep -q '^554.*DMARC'" "$P" && grep -q 'r J4b ' "$P" && grep -q "souple.test" "$ICI/etc/unbound-ianpf.conf" \
  && grep -q '_dmarc.souple.test. TXT "v=DMARC1; p=none"' "$ICI/etc/unbound-ianpf.conf" && grep -q 'usurpe.test. MX' "$ICI/etc/unbound-ianpf.conf"
v "J4 : refus exigé PAR DMARC (554), témoin J4b p=none livré, domaines d'essai avec MX" $?
awk '/O19-reel/,/fi$/' "$B" | grep -q 'False False' && grep -q 'C.resolveurs_amont()' "$P"
v "O19 : résolveurs configurés bannis -> refus ; témoin « O19-reel » avec les vrais résolveurs en fin de batterie" $?

# P16S (10/12/2026) : essais réseau HORS LIGNE dans des espaces jetables (unshare -n) ; 77 = non joué (pas d'espace)
# P17R : ces essais exigent root. Sans root : « SAUTÉ (root requis) », compté à part, JAMAIS vert : le bilan le dit
# et le code de sortie n'est pas 0 (comme la batterie : une série sautée = échec ; dans la batterie, ils tournent en root)
saut=0
. "$ICI/banc/nettoyage-essai.sh"
p16s() {   # p16s <script> <argument> <libellé>
  # P19 : répertoire temporaire propre à l'essai ; après lui, AUCUN processus ne doit encore le tenir (orphelin)
  local tm=$T/tmp-${1%.sh} orph
  mkdir -p "$tm"
  TMPDIR=$tm bash "$ICI/banc/$1" "$2" > "$T/p16s.txt" 2>&1 </dev/null; local rc=$?
  if ! orph=$(essai_orphelins "$tm"); then
    v "$3 : aucun processus orphelin après l'essai (P19)" 1 "$(head -3 <<<"$orph" | tr '
' ';')"
  fi
  if [ "$rc" = 77 ]; then saut=$((saut+1))
    if grep -q 'SAUTÉ (root requis)' "$T/p16s.txt"; then echo "SAUTÉ (root requis) $3"
    else echo "SAUTÉ (non joué) $3 : $(tail -1 "$T/p16s.txt")"; fi
  else v "$3" "$rc" "$(grep ECHEC "$T/p16s.txt" | head -2 | tr '
' ' ')"; fi
}
p16s essai-garde-eno2.sh "$B" "garde : sur eno2, seule la liste permise sort (SSH, chrony, NDP/DHCP, dépôts) ; ping de l'hôte vers 192.168.5.2 jeté (P17S)"
p16s essai-depots-dns-hote.sh "$B" "garde : dépôts résolus AVANT la garde, aucune requête DNS de l'hôte sortie, DNS de systemd-resolved jeté et compté à part (P18)"
p16s essai-maj-adapter.sh "$ICI" "mise à jour : profil AppArmor des 16 parts posé et découpeur vérifié par ianpf-adapter (P17S)"
p16s essai-dns6-lien-local.sh "$ICI" "DNS IPv6 : poste reconnu servi par le lien local de la box (R8 / M10)"
p16s essai-pont-inondation.sh "$ICI" "pont : machine silencieuse gardée 24 h (SYN inondé = clones jetés par la file NFQUEUE, P3b)"
p16s essai-orphelins.sh "$ICI/banc" "banc : serveurs d'arrière-plan détachés et tués à la sortie, aucun orphelin (dns.py du passage 19)"
p16s essai-abonnement.sh "$ICI" "abonnement : faux portail HTTPS en espace vide, offres, vente fermée, paiement, licence signée, résiliation/reprise, clé déjà obtenue, rien avant un clic, aucun secret en clair (ABO)"
p16s essai-crowdsec-console.sh "$ICI" "Console CrowdSec : faux cscli, rien avant un clic, clé mal formée refusée sans appel, consentement CAPI, compteurs, délier, clé absente des journaux, du disque et de ps (hidepid) (CS)"
PYTHONIOENCODING=utf-8 "$PY" -I "$ICI/banc/essai-libelles-menu.py" "$ICI" > "$T/menu.txt" 2>&1; rc=$?
v "menu latéral : libellés FR/EN dans les fichiers principaux, jamais une clé brute si un sous-dossier de langue manque (postes.menu, CS)" "$rc" "$(grep ECHEC "$T/menu.txt" | head -2 | tr '
' ' ')"
# ABO2 (11/12/2026) : aucun montant en euros dans le code libre (prix du service facultatif sur le portail seulement)
PYTHONIOENCODING=utf-8 "$PY" -I "$ICI/banc/essai-aucun-prix.py" "$ICI" > "$T/prix.txt" 2>&1; rc=$?
v "prix : aucun montant en euros dans README, docs, interface, agent (tarifs affichés dans la page Abonnement, ABO2)" "$rc" "$(grep ECHEC "$T/prix.txt" | head -2 | tr '
' ' ')"
if [ "$saut" = 0 ]; then echo "Bilan : $ok réussis, $ko échoués."
else echo "Bilan : $ok réussis, $ko échoués, $saut SAUTÉ(S) (root requis) : essai INCOMPLET, jamais vert (sudo bash $0)"; fi
[ "$ko" = 0 ] || exit 1
[ "$saut" = 0 ] || exit 77
