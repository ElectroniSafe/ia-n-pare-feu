#!/bin/bash
# Essai local (sans banc) du correctif MAJ-1 de l'audit interne : install.sh --production n'accepte que
# l'arbre EXACT d'une étiquette signée v<VERSION>. Clés SSH jetables, dépôt git jetable, rien hors de $T.
# Usage : bash banc/essai-arbre-signe.sh      (Linux ou WSL ; git, ssh-keygen, unshare)
# Licence : GPL-3.0-or-later
set -u
ICI=$(cd "$(dirname "$0")/.." && pwd)
V=$ICI/outils/verifier-arbre-signe.sh
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ok=0; ko=0
cas() { local nom=$1 attendu=$2; shift 2; local rc=0; "$@" >"$T/sortie" 2>&1 || rc=$?
  if { [ "$attendu" = ok ] && [ $rc = 0 ]; } || { [ "$attendu" = refus ] && [ $rc != 0 ]; }; then
    ok=$((ok+1)); echo "OK   $nom"; else ko=$((ko+1)); echo "ECHEC $nom (rc=$rc)"; sed 's/^/     /' "$T/sortie"; fi; }
ssh-keygen -q -t ed25519 -N '' -C editeur -f "$T/editeur" && ssh-keygen -q -t ed25519 -N '' -C pirate -f "$T/pirate"
echo "editeur@essai $(cat "$T/editeur.pub")" > "$T/signataires"
cat > "$T/gitconfig" <<EOF
[user]
	name = essai
	email = essai@exemple.invalid
[gpg]
	format = ssh
[gpg "ssh"]
	allowedSignersFile = $T/signataires
[init]
	defaultBranch = principale
EOF
export GIT_CONFIG_GLOBAL=$T/gitconfig GIT_CONFIG_NOSYSTEM=1
# revue de sécurité n° 1 : le vérificateur exige la clé de l'ÉDITEUR (ici : empreinte de la clé SSH jetable « editeur »)
export IANPF_ESSAI_EMPREINTE_EDITEUR=$(ssh-keygen -lf "$T/editeur.pub" | awk '{print $2}')
unset SUDO_USER
D=$T/depot; mkdir -p "$D/outils"; cp "$V" "$D/outils/"; echo 1.2.3 > "$D/VERSION"; echo "code sain" > "$D/install.sh"
g() { git -C "$D" "$@" >/dev/null 2>&1; }
g init; g add -A; g commit -m v1.2.3
g -c user.signingkey="$T/editeur" tag -s v1.2.3 -m "version 1.2.3"
cas "arbre = étiquette signée, propre"            ok    bash "$V" "$D"
grep -qx v1.2.3 "$T/sortie" && { ok=$((ok+1)); echo "OK   sortie = v1.2.3"; } || { ko=$((ko+1)); echo "ECHEC sortie"; }
echo "piège" >> "$D/install.sh"
cas "fichier modifié après l'étiquette"           refus bash "$V" "$D"
g checkout -- install.sh; echo x > "$D/ajout.sh"
cas "fichier ajouté (non suivi)"                  refus bash "$V" "$D"
rm -f "$D/ajout.sh"; echo "*.tmp" > "$D/.gitignore"; g add .gitignore; g stash; echo x > "$D/cache.tmp"
cas "fichier ignoré présent"                       refus bash "$V" "$D"
rm -f "$D/cache.tmp" "$D/.gitignore"; g stash drop
cas "retour à l'état propre"                       ok    bash "$V" "$D"
# scénario de l'audit : commit piégé APRÈS l'étiquette signée, sur la branche par défaut
echo "code piégé" > "$D/install.sh"; g commit -am "piège"
cas "commit après l'étiquette (scénario MAJ-1)"  refus bash "$V" "$D"
bash "$V" "$D" 2>&1 | grep -q "checkout --detach" \
  && { ok=$((ok+1)); echo "OK   message conseille git checkout --detach"; } || { ko=$((ko+1)); echo "ECHEC message"; }
g checkout --detach v1.2.3
cas "après git checkout --detach v1.2.3"           ok    bash "$V" "$D"
# VERSION qui cite une AUTRE étiquette signée existante (commit piégé qui change VERSION)
g checkout principale; echo 1.2.4 > "$D/VERSION"; g commit -am "cite 1.2.4"
cas "VERSION sans étiquette correspondante"        refus bash "$V" "$D"
# étiquette non signée
g tag -a v1.2.4 -m "non signée"
cas "étiquette annotée NON signée"                 refus bash "$V" "$D"
g tag -d v1.2.4; g tag v1.2.4
cas "étiquette légère"                             refus bash "$V" "$D"
# étiquette signée par une clé hors du trousseau
g tag -d v1.2.4; g -c user.signingkey="$T/pirate" tag -s v1.2.4 -m "pirate"
cas "étiquette signée par une clé inconnue"        refus bash "$V" "$D"
# revue de sécurité n° 1 : étiquette signée par une AUTRE clé pourtant connue du trousseau (dépôt piégé qui livre aussi sa clé)
echo "pirate@essai $(cat "$T/pirate.pub")" >> "$T/signataires"
g tag -d v1.2.4; g -c user.signingkey="$T/pirate" tag -s v1.2.4 -m "pirate connu"
git -C "$D" verify-tag v1.2.4 >/dev/null 2>&1 && pv=0 || pv=1
cas "étiquette signée par une clé CONNUE du trousseau mais pas l'éditeur (revue de sécurité 1)" refus bash "$V" "$D"
grep -q "PAS par la clé de l'éditeur" "$T/sortie" && [ $pv = 0 ] \
  && { ok=$((ok+1)); echo "OK   … refus motivé (git verify-tag seul l'acceptait)"; } || { ko=$((ko+1)); echo "ECHEC motif (verify-tag=$pv)"; }
g checkout --detach v1.2.4 2>/dev/null; cas "… même extrait exactement sur cette étiquette" refus bash "$V" "$D"; g checkout principale
# .git piégé : gpg.program=/bin/true ferait passer verify-tag ; core.fsmonitor exécuterait du code
g checkout --detach v1.2.4
git -C "$D" config gpg.program /bin/true; git -C "$D" config core.fsmonitor "touch $T/fsmonitor-execute"
cas "configuration .git piégée (gpg.program, core.fsmonitor) neutralisée" refus bash "$V" "$D"
[ ! -e "$T/fsmonitor-execute" ] && { ok=$((ok+1)); echo "OK   core.fsmonitor du dépôt jamais exécuté"; } || { ko=$((ko+1)); echo "ECHEC fsmonitor exécuté"; }
git -C "$D" config --unset gpg.program; git -C "$D" config --unset core.fsmonitor; g checkout principale
# OpenPGP (format de la production) : trousseau jetable, deux clés, seule l'éditeur est acceptée
if command -v gpg >/dev/null; then
  export GNUPGHOME=$T/gnupg; mkdir -m 700 "$GNUPGHOME"
  gpg -q --batch --passphrase '' --quick-gen-key "editeur-pgp <e@exemple.invalid>" ed25519 sign never 2>/dev/null
  gpg -q --batch --passphrase '' --quick-gen-key "pirate-pgp <p@exemple.invalid>" ed25519 sign never 2>/dev/null
  FE=$(gpg --with-colons --fingerprint e@exemple.invalid | awk -F: '/^fpr/{print $10; exit}')
  FP=$(gpg --with-colons --fingerprint p@exemple.invalid | awk -F: '/^fpr/{print $10; exit}')
  D2=$T/depot2; mkdir -p "$D2/outils"; cp "$V" "$D2/outils/"; echo 2.0.0 > "$D2/VERSION"
  h() { git -C "$D2" -c gpg.format=openpgp "$@" >/dev/null 2>&1; }
  h init; h add -A; h commit -m v2.0.0; h -c user.signingkey="$FP" tag -s v2.0.0 -m pirate; h checkout --detach v2.0.0
  IANPF_ESSAI_EMPREINTE_EDITEUR=$FE cas "OpenPGP : étiquette signée par une autre clé du trousseau (revue de sécurité 1)" refus bash "$V" "$D2"
  h tag -d v2.0.0; h -c user.signingkey="$FE" tag -s v2.0.0 -m editeur; h checkout --detach v2.0.0
  IANPF_ESSAI_EMPREINTE_EDITEUR=$FE cas "OpenPGP : étiquette signée par la clé de l'éditeur" ok bash "$V" "$D2"
  # commande du README (format OpenPGP) : même contrôle VALIDSIG
  F=$FE; git -C "$D2" verify-tag --raw v2.0.0 2>&1 | grep -qE "^\[GNUPG:\] VALIDSIG .* $F$" && r1=0 || r1=1
  F=$FP; git -C "$D2" verify-tag --raw v2.0.0 2>&1 | grep -qE "^\[GNUPG:\] VALIDSIG .* $F$" && r2=0 || r2=1
  [ $r1 = 0 ] && [ $r2 = 1 ] && [ "$(grep -cF 'git verify-tag --raw "v$V" 2>&1 | grep -qE "^\[GNUPG:\] VALIDSIG .* $F$"' "$ICI/README.md")" = 2 ] \
    && { ok=$((ok+1)); echo "OK   commande du README : signataire contrôlé par VALIDSIG (éditeur oui, autre clé non), 2 occurrences"; } \
    || { ko=$((ko+1)); echo "ECHEC commande du README (r1=$r1 r2=$r2)"; }
  unset GNUPGHOME
else ko=$((ko+1)); echo "ECHEC gpg absent : cas OpenPGP SAUTÉ (= échec)"; fi
# arbre sans .git (copie à plat)
mkdir -p "$T/plat/outils"; cp "$D/VERSION" "$T/plat/"; cp "$V" "$T/plat/outils/"
cas "copie à plat sans .git"                       refus bash "$V" "$T/plat"
echo "1.2.3; rm -rf /" > "$T/plat/VERSION"
cas "VERSION malformée"                            refus bash "$V" "$T/plat"
# install.sh lui-même : le contrôle passe AVANT toute modification (« == 1/7 Paquets »)
l_ctrl=$(grep -n 'verifier-arbre-signe.sh' "$ICI/install.sh" | head -1 | cut -d: -f1)
l_pkg=$(grep -n '== 1/7' "$ICI/install.sh" | head -1 | cut -d: -f1)
[ -n "$l_ctrl" ] && [ -n "$l_pkg" ] && [ "$l_ctrl" -lt "$l_pkg" ] \
  && { ok=$((ok+1)); echo "OK   install.sh : contrôle (l.$l_ctrl) avant les paquets (l.$l_pkg)"; } \
  || { ko=$((ko+1)); echo "ECHEC ordre install.sh"; }
# install.sh --production réel sur un arbre non vérifié, en faux root (unshare) : refus, code 1, rien installé
if unshare -r true 2>/dev/null; then
  P=$T/plat2; mkdir -p "$P/outils" "$P/etc"; cp "$ICI/install.sh" "$P/"; cp "$V" "$P/outils/"; echo 1.2.3 > "$P/VERSION"
  echo "-----BEGIN PUBLIC KEY-----" > "$P/etc/cle-versions.pem"
  # passage 30 (16/12) : sur une machine où la box est installée (M1 de preuve-resilience, au banc), le contrôle
  # P30-MODE refusait AVANT (« déjà installée en mode banc ») : /etc/ianpf est masqué (tmpfs vide) dans l'espace
  # de noms de l'essai, pour éprouver ce contrôle-ci comme sur une machine neuve.
  rc=0; unshare -r -m bash -c '[ -d /etc/ianpf ] && { mount -t tmpfs none /etc/ianpf || exit 99; }; exec bash "$1" --production' \
    essai "$P/install.sh" >"$T/sortie" 2>&1 || rc=$?
  if [ $rc = 1 ] && grep -q "Production refusée" "$T/sortie" && ! grep -q "== 1/7" "$T/sortie"; then
    ok=$((ok+1)); echo "OK   install.sh --production refuse l'arbre non vérifié avant toute étape"
  else ko=$((ko+1)); echo "ECHEC install.sh --production (rc=$rc)"; sed 's/^/     /' "$T/sortie"; fi
else ko=$((ko+1)); echo "ECHEC unshare indisponible : cas install.sh réel SAUTÉ (= échec)"; fi
echo "== essai-arbre-signe : $ok OK, $ko échec(s)"
[ $ko = 0 ]
