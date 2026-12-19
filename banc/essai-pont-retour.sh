#!/bin/bash
# IA-N Pare-feu — essai P29-PONT (15/12/2026) : la mise en pont n'utilise plus « netplan try » (netplan 1.x refuse le
# retour arrière des ponts : « reverting custom parameters for bridges and bonds is not supported », la mise en pont
# échouait chez tout client Ubuntu 26.04). Un retour arrière est armé AVANT le changement (minuterie systemd) ;
# succès = désarmé ; échec = joué tout de suite. Le script de retour est joué pour de vrai dans un espace de montage
# jetable (tmpfs sur /etc/netplan et /run, faux netplan) : rien du vrai système n'est touché.
#   sudo bash banc/essai-pont-retour.sh     (sans root : contrôles du texte seulement, la partie jouée est SAUTÉE = échec)
# Licence : GPL-3.0-or-later
set -uo pipefail
R=$(cd "$(dirname "$0")/.." && pwd); A="$R/bin/ianpf-activer-pont"
OK=0; KO=0
v() { if [ "$2" = 0 ]; then OK=$((OK+1)); echo "OK    $1"; else KO=$((KO+1)); echo "ÉCHEC $1"; fi; }
C=$(sed 's/\r$//' "$A" | grep -v '^[[:space:]]*#')
! grep -q 'netplan try' <<<"$C"; v "plus aucun « netplan try » (refusé pour les ponts par netplan 1.x)" $?
la=$(grep -n -- '--unit=ianpf-pont-retour --on-active=' <<<"$C" | head -1 | cut -d: -f1)
lp=$(grep -n '^netplan apply || {' <<<"$C" | head -1 | cut -d: -f1)
[ -n "$la" ] && [ -n "$lp" ] && [ "$la" -lt "$lp" ]; v "retour arrière armé (minuterie systemd) AVANT « netplan apply » (armer=$la appliquer=$lp)" $?
# revue de sécurité n° 9 : armement et br_netfilter AVANT la première écriture dans /etc/netplan
lm=$(grep -n '^modprobe br_netfilter ||' <<<"$C" | head -1 | cut -d: -f1)
le=$(grep -n '/etc/netplan/ianpf-sauvegarde-\$TS\|> /etc/netplan/99-ianpf-pont.yaml' <<<"$C" | head -1 | cut -d: -f1)
[ -n "$lm" ] && [ -n "$le" ] && [ "$lm" -lt "$la" ] && [ "$la" -lt "$le" ]
v "revue de sécurité 9 : br_netfilter vérifié puis retour arrière armé AVANT toute écriture dans /etc/netplan (module=$lm armer=$la écrire=$le)" $?
grep -q 'module br_netfilter absent (le pont ne serait pas filtré) ; rien n.est changé' <<<"$C"; v "revue de sécurité 9 : br_netfilter absent = refus clair (plus de sortie muette sous set -e)" $?
grep -A1 '^netplan apply || {' <<<"$C" | grep -q 'sh "\$RETOUR"'; v "revue de sécurité 9 : « netplan apply » en échec = ancienne configuration remise" $?
awk '/^if \[ -n "\$GW" \]; then$/{f=1} f&&/^else$/{exit} f' <<<"$C" > /tmp/.ianpf-gw.$$
ln=$(grep -n 'nft list table inet ianpf_precoce' /tmp/.ianpf-gw.$$ | head -1 | cut -d: -f1); ld=$(grep -n '^  desarmer' /tmp/.ianpf-gw.$$ | head -1 | cut -d: -f1)
[ -n "$ln" ] && [ -n "$ld" ] && [ "$ln" -lt "$ld" ]; v "revue de sécurité 9 : retour arrière désarmé seulement APRÈS le pare-feu complet chargé (sans jeu fermé du démarrage)" $?
grep -q 'ianpf-pare-feu-precoce.service' <(grep '^    case \$s in' /tmp/.ianpf-gw.$$); v "revue de sécurité 9 : la relance finale des services exclut le pare-feu de démarrage (son jeu fermé revenait)" $?
rm -f /tmp/.ianpf-gw.$$
grep -q 'retour arrière automatique impossible à armer ; rien n.est changé' <<<"$C"; v "minuterie impossible à armer = refus, rien n'est changé" $?
awk '/^if \[ -n "\$GW" \]; then$/{f=1} f&&/^else$/{exit} f' <<<"$C" | grep -q '^  desarmer'
v "succès (passerelle, Internet, pare-feu complet) : retour arrière désarmé" $?
awk '/^if \[ -n "\$GW" \]; then$/{f=1} f&&/^else$/{g=1} g' <<<"$C" | grep -q 'sh "\$RETOUR"'
v "échec : retour arrière joué tout de suite" $?
if [ "$(id -u)" != 0 ]; then echo "SAUTÉ (root requis) : script de retour joué dans un espace de montage jetable"; exit 1; fi
T=$(mktemp -d /tmp/ianpf-essai-pont-retour.XXXXXX); trap 'rm -rf -- "$T"' EXIT
avant=$(ls -la --time-style=+%s /etc/netplan | sha256sum)
sed 's/\r$//' "$A" | sed -n "/^cat > \"\$RETOUR\" <<'EOF_RETOUR'$/,/^EOF_RETOUR$/p" | sed '1d;$d' | sed 's#br0#ianpfessai0#g' > "$T/retour.sh"
mkdir -p "$T/bin"; printf '#!/bin/sh\necho "netplan $*" >> %s/appels\n' "$T" > "$T/bin/netplan"
printf '#!/bin/sh\necho "logger $*" >> %s/appels\n' "$T" > "$T/bin/logger"
printf '#!/bin/sh\necho "systemctl $*" >> %s/appels\n' "$T" > "$T/bin/systemctl"; chmod +x "$T/bin/"*   # jamais le vrai
unshare -m sh -c "
  mount -t tmpfs none /etc/netplan
  printf 'network: {version: 2}\n' > /etc/netplan/00-installer-config.yaml.ianpf-desactive
  printf 'pont\n' > /etc/netplan/99-ianpf-pont.yaml
  PATH=$T/bin:\$PATH sh $T/retour.sh
  ls /etc/netplan > $T/apres
" 2>"$T/err"
[ "$(cat "$T/apres" 2>/dev/null)" = "00-installer-config.yaml" ]; v "retour joué : fichier d'origine remis, fichier du pont retiré ($(tr '\n' ' ' < "$T/apres" 2>/dev/null))" $?
grep -qx 'netplan apply' "$T/appels" 2>/dev/null; v "retour joué : « netplan apply » de l'ancienne configuration" $?
[ "$(ls -la --time-style=+%s /etc/netplan | sha256sum)" = "$avant" ]; v "vrai /etc/netplan non touché" $?
# P29-PONT-RETRAIT : la désinstallation (câblage remis) retire le pont et remet la configuration d'avant, EN DERNIER
D="$R/bin/ianpf-desinstaller"
sed 's/\r$//' "$D" | awk '/^# P29-PONT-RETRAIT/{f=1} f' > "$T/retrait.sh"
[ "$(sed 's/\r$//' "$D" | grep -n . | tail -1 | cut -d: -f1)" -gt 0 ] && tail -1 "$T/retrait.sh" | grep -qx 'fi' \
  && ! sed 's/\r$//' "$D" | awk '/^# P29-PONT-RETRAIT/{f=1} f' | grep -q 'désinstallé\.'
v "désinstallation : retrait du pont = dernier bloc du script (après « est désinstallé »)" $?
printf '#!/bin/sh\necho "ip $*" >> %s/appels2\n' "$T" > "$T/bin/ip"; chmod +x "$T/bin/ip"
printf '#!/bin/sh\necho "netplan $*" >> %s/appels2\n' "$T" > "$T/bin/netplan"
unshare -m sh -c "
  mount -t tmpfs none /etc/netplan
  printf 'network: {version: 2}\n' > /etc/netplan/00-installer-config.yaml.ianpf-desactive
  printf 'copie sans les cartes du pont\n' > /etc/netplan/00-installer-config.yaml
  printf 'pont\n' > /etc/netplan/99-ianpf-pont.yaml
  PATH=$T/bin:\$PATH bash $T/retrait.sh > $T/retrait.out 2>&1
  ls /etc/netplan > $T/apres2; cat /etc/netplan/00-installer-config.yaml > $T/contenu2; ls /etc/netplan/ianpf-pont-retire-*/ > $T/copie2 2>/dev/null
"
[ "$(grep -v '^ianpf-pont-retire-' "$T/apres2" | tr '\n' ' ')" = "00-installer-config.yaml " ] && grep -q 'version: 2' "$T/contenu2"
v "désinstallation : configuration d'avant remise, pont retiré de /etc/netplan ($(tr '\n' ' ' < "$T/apres2"))" $?
grep -qx '99-ianpf-pont.yaml' "$T/copie2"; v "désinstallation : copie du pont gardée (ianpf-pont-retire-*)" $?
grep -qx 'netplan apply' "$T/appels2"; v "désinstallation : « netplan apply » de la configuration d'avant" $?
[ "$(ls -la --time-style=+%s /etc/netplan | sha256sum)" = "$avant" ]; v "vrai /etc/netplan toujours non touché" $?
echo "$OK OK, $KO échec(s)"; [ "$KO" = 0 ]
