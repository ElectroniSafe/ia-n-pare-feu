#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (porte, sans droits) de la revue de sécurité n° 14, 15 et 20 (16/12/2026) sur une COPIE
# de bin/ianpf-maj dont les chemins pointent dans un dossier jetable (lien, versions, état, verrou, seconde copie du
# plancher) ; adaptation, redémarrage et contrôle de santé sont remplacés par des témoins.
#   n° 20 : un ordre « nouvelle clé » rejoué ne révoque pas la clé qu'il vient de poser
#   n° 15 : reprise au démarrage : lien déjà basculé mais état resté « verification » -> contrôle REPRIS
#   n° 14 : plancher calculé avant la première écriture de l'état (état illisible = refus, état NON réécrit)
# Usage : bash banc/essai-maj-revue.sh        Licence : GPL-3.0-or-later
set -u
ICI=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
case "$T" in ""|/|/tmp) echo "dossier temporaire refusé"; exit 2 ;; esac
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK    $1"; else ko=$((ko+1)); echo "ECHEC $1 ${3:-}"; fi; }
M=$T/ianpf-maj
sed -e "s#^LIEN=/opt/ianpf\$#LIEN=$T/opt-ianpf#" -e "s#^VERSIONS=/opt/ianpf-versions\$#VERSIONS=$T/versions#" \
    -e "s#^MAJ=/var/lib/ianpf/maj\$#MAJ=$T/maj#" -e "s#^VERROU=/run/ianpf-maj.lock\$#VERROU=$T/verrou#" \
    -e "s#^PLANCHER2=/etc/ianpf/maj-plancher #PLANCHER2=$T/plancher2 #" \
    -e 's#^exiger_root() {.*#exiger_root() { :; }#' -e 's#^if \[ "$(id -u)" = 0 \] && \[ -n "${IANPF_MAJ_CLE#if false \&\& [ -n "${IANPF_MAJ_CLE#' -e 's#install -m 644 -o root -g root "\$w/neuve.pem"#install -m 644 "$w/neuve.pem"#' \
    "$ICI/bin/ianpf-maj" > "$M.0"
for x in "LIEN=$T/opt-ianpf" "VERSIONS=$T/versions" "MAJ=$T/maj" "VERROU=$T/verrou" "PLANCHER2=$T/plancher2" "exiger_root() { :; }" "if false && [ -n"; do
  grep -qF "$x" "$M.0" || { echo "ECHEC copie : « $x » non remplacé"; exit 1; }
done
# témoins (définis APRÈS les vrais : ils les remplacent), insérés juste avant « usage() »
awk -v T="$T" '/^usage\(\) \{/ && !f { print "adapter() { echo \"adapter $1\" >> " T "/appels; return 0; }";
  print "redemarrer() { echo redemarrer >> " T "/appels; }"; print "sante() { echo sante >> " T "/appels; return 0; }";
  print "defaire_adapter() { echo \"defaire $1\" >> " T "/appels; }";
  print "lister_unites() { :; }"; print "fenetre_fermer() { :; }"; f=1 } { print }' "$M.0" > "$M"
export IANPF_MAJ_CLE=$T/cle.pem IANPF_MAJ_CLE_SECOURS=$T/secours.pem IANPF_MAJ_REVOQUEES=$T/revoquees.txt
# ---------------------------------------------------------------- n° 20
openssl genpkey -algorithm ed25519 -out "$T/secours.key" 2>/dev/null && openssl pkey -in "$T/secours.key" -pubout -out "$T/secours.pem"
openssl genpkey -algorithm ed25519 -out "$T/a.key" 2>/dev/null && openssl pkey -in "$T/a.key" -pubout -out "$T/cle.pem"
openssl genpkey -algorithm ed25519 -out "$T/b.key" 2>/dev/null && openssl pkey -in "$T/b.key" -pubout -out "$T/b.pem"
emp() { echo "SHA256:$(openssl pkey -pubin -in "$1" -outform DER | sha256sum | cut -c1-64)"; }
EA=$(emp "$T/cle.pem"); EB=$(emp "$T/b.pem"); : > "$T/revoquees.txt"
printf 'IANPF-NOUVELLE-CLE %s' "$EB" > "$T/ordre"
openssl pkeyutl -sign -inkey "$T/secours.key" -rawin -in "$T/ordre" -out "$T/ordre.sig"
bash "$M" cle "$T/ordre" "$T/ordre.sig" "$T/b.pem" > "$T/s1" 2>&1; r1=$?
v "ordre « nouvelle clé » : clé B posée, ancienne A révoquée" "$([ $r1 = 0 ] && [ "$(emp "$T/cle.pem")" = "$EB" ] && grep -qx "$EA" "$T/revoquees.txt"; echo $?)" "rc=$r1 $(cat "$T/s1")"
bash "$M" cle "$T/ordre" "$T/ordre.sig" "$T/b.pem" > "$T/s2" 2>&1; r2=$?
v "n° 20 : même ordre REJOUÉ : clé B toujours en place et NON révoquée" \
  "$([ $r2 = 0 ] && [ "$(emp "$T/cle.pem")" = "$EB" ] && ! grep -qx "$EB" "$T/revoquees.txt" && grep -q 'déjà en place' "$T/s2"; echo $?)" "rc=$r2 $(cat "$T/s2")"
# ---------------------------------------------------------------- n° 15
mkdir -p "$T/versions/1.0.0" "$T/versions/1.1.0" "$T/maj"
ln -sfn "$T/versions/1.1.0" "$T/opt-ianpf"   # coupure APRÈS la bascule (lien sur 1.1.0)…
printf '{"courante": "1.0.0", "op_type": "installation", "op_statut": "verification", "op_version": "1.1.0", "version_max_installee": "1.0.0"}' > "$T/maj/etat.json"
: > "$T/appels"; bash "$M" reprise > "$T/s3" 2>&1; r3=$?
st=$(python3 -I -c 'import json,sys; e=json.load(open(sys.argv[1])); print(e.get("op_statut"), e.get("courante"))' "$T/maj/etat.json" 2>/dev/null)
v "n° 15 : lien basculé, état « verification » : adaptation + contrôle REPRIS, 1.1.0 validée" \
  "$([ $r3 = 0 ] && grep -qx 'adapter 1.1.0' "$T/appels" && grep -qx sante "$T/appels" && [ "$st" = "reussie 1.1.0" ]; echo $?)" "rc=$r3 état=$st appels=$(tr '\n' ' ' < "$T/appels")"
ln -sfn "$T/versions/1.0.0" "$T/opt-ianpf"   # coupure AVANT la bascule
printf '{"courante": "1.0.0", "op_type": "installation", "op_statut": "verification", "op_version": "1.1.0", "version_max_installee": "1.0.0"}' > "$T/maj/etat.json"
: > "$T/appels"; bash "$M" reprise > "$T/s4" 2>&1; r4=$?
st=$(python3 -I -c 'import json,sys; e=json.load(open(sys.argv[1])); print(e.get("op_statut"), e.get("courante"))' "$T/maj/etat.json" 2>/dev/null)
# X-B3 (vérification de 1c4adb8, voulu) : lien sur la version validée mais 1.1.0 en cours = coupure AVANT la bascule
# OU pendant un retour (basculer -> defaire_adapter -> adapter) : les fichiers d'ajout de 1.1.0 peuvent être restés.
# Attendu précis : 1.1.0 défaite, PUIS 1.0.0 reposée, rien d'autre (ni redémarrage ni contrôle) ; avant : rien adapté.
v "coupure avant la bascule : version validée 1.0.0 gardée ; fichiers de 1.1.0 défaits puis ceux de 1.0.0 reposés, rien d'autre" \
  "$([ $r4 = 0 ] && [ "$(tr '\n' ' ' < "$T/appels")" = "defaire 1.1.0 adapter 1.0.0 " ] && [ "$st" = "interrompue 1.0.0" ]; echo $?)" \
  "rc=$r4 état=$st appels=$(tr '\n' ' ' < "$T/appels")"
# ---------------------------------------------------------------- n° 14
S=$(tr -d '\r' < "$ICI/bin/ianpf-maj")
l_pl=$(awk '/^cmd_installer\(\) \{/{f=1} f && /pl=\$\(plancher\)/{print NR; exit}' <<<"$S")
l_ec=$(awk '/^cmd_installer\(\) \{/{f=1} f && /etat_ecrire "op_type=installation"/{print NR; exit}' <<<"$S")
v "n° 14 : plancher calculé (l.$l_pl) AVANT la première écriture de l'état (l.$l_ec)" "$([ -n "$l_pl" ] && [ -n "$l_ec" ] && [ "$l_pl" -lt "$l_ec" ]; echo $?)"
printf '{illisible' > "$T/maj/etat.json"; rm -f "$T/plancher2"
bash "$M" installer "$T/rien.tar.gz" "$T/rien.sig" > "$T/s5" 2>&1; r5=$?
v "n° 14 : état illisible sans seconde copie : installation REFUSÉE, état NON réécrit" \
  "$([ $r5 != 0 ] && grep -q 'illisible' "$T/s5" && [ "$(cat "$T/maj/etat.json")" = '{illisible' ]; echo $?)" "rc=$r5 $(head -c 200 "$T/s5")"
echo "== essai-maj-revue : $ok OK, $ko échec(s)"
[ $ko = 0 ]
