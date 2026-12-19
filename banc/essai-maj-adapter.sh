#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (P17S, 11/12/2026) : une MISE À JOUR livre et vérifie le découpeur de la zone des
# menaces (bin/ianpf-rpz-decouper, P17R) et le profil AppArmor d'Unbound qui autorise ses 16 parts.
# Avant P17S, seul install.sh écrivait ce profil : une box mise à jour par ianpf-maj depuis une version d'avant P17R
# gardait l'ancien, Unbound ne lisait pas /var/lib/ianpf/rpz-menaces-NN.zone (refus AppArmor), DNS filtrant en panne.
# Désormais bin/ianpf-adapter (lancé par ianpf-maj après la bascule ; échec = retour automatique) pose le profil de la
# version et vérifie le découpeur. Tout se passe dans un dossier jetable (profil, parseur AppArmor factices).
#   bash banc/essai-maj-adapter.sh [racine]      (sans root ; rien de réel n'est touché)
# Code 0 = tout passe. Échoue sur 3b2a1e7 (pas de bin/ianpf-adapter).
# Licence : GPL-3.0-or-later
set -u
R=${1:-$(cd "$(dirname "$0")/.." && pwd)}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK   $1"; else ko=$((ko+1)); echo "ECHEC $1${3:+ — $3}"; fi; }
cr() { sed 's/\r$//' "$1"; }   # arbre de travail Windows (CRLF) : lu comme le livre la construction (LF)

version() {   # <dossier> : version factice (bin/ et etc-modeles/ comme dans /opt/ianpf-versions/<v>)
  mkdir -p "$1/bin" "$1/etc-modeles"
  for f in ianpf-adapter ianpf-rpz-decouper; do [ -f "$R/bin/$f" ] && cr "$R/bin/$f" > "$1/bin/$f"; done
  [ -f "$R/etc/apparmor-unbound-ianpf" ] && cr "$R/etc/apparmor-unbound-ianpf" > "$1/etc-modeles/apparmor-unbound-ianpf"
  return 0
}
printf '#!/bin/sh\necho "$*" >> "%s/parseur.log"\nexit ${PARSEUR_RC:-0}\n' "$T" > "$T/parseur"; chmod +x "$T/parseur"
lancer() {   # <version> : ianpf-adapter de cette version, profil et parseur factices
  # lot du 17/12 (vérification de 732d921) : fichiers d'ajout, manifestes, minuteur de cohérence et dossier du portail
  # dans le dossier de l'essai (jamais /etc/systemd/system ni /var/lib d'une machine d'essai jouée en root)
  IANPF_AA_PROFIL=$T/aa/usr.sbin.unbound IANPF_AA_LOCAL=$T/aa/local/usr.sbin.unbound IANPF_AA_PARSER=$T/parseur \
  IANPF_SYSTEMD_DIR=$T/sd IANPF_TMPFILES_DIR=$T/tmpfiles IANPF_ADAPTER_MANIFESTES=$T/manifestes IANPF_VARLIB=$T/varlib \
  IANPF_RESTAURATION_DOSSIER=$T/rest IANPF_ADAPTER_SANS_SYSTEMCTL=1 IANPF_EVTS=$T/evts.jsonl \
    bash "$1/bin/ianpf-adapter" 0.0.0-essai > "$T/sortie" 2>&1
}
version "$T/v"
v "A0 la version livre bin/ianpf-adapter, bin/ianpf-rpz-decouper et etc/apparmor-unbound-ianpf" \
  $([ -f "$T/v/bin/ianpf-adapter" ] && [ -f "$T/v/bin/ianpf-rpz-decouper" ] && [ -f "$T/v/etc-modeles/apparmor-unbound-ianpf" ]; echo $?)
# A1. box d'avant P17R : profil local SANS les parts
mkdir -p "$T/aa/local"; echo "#include <tunables/global>" > "$T/aa/usr.sbin.unbound"
printf '# IA-N Pare-feu\n  /etc/ianpf/unbound.conf r,\n  /var/lib/ianpf/rpz-menaces.zone r,\n' > "$T/aa/local/usr.sbin.unbound"
lancer "$T/v"; rc=$?
v "A1 profil d'avant P17R : remplacé par celui de la version (parts autorisées), profil rechargé" \
  $([ "$rc" = 0 ] && cmp -s "$T/v/etc-modeles/apparmor-unbound-ianpf" "$T/aa/local/usr.sbin.unbound" \
    && grep -q 'rpz-menaces-\[0-9\]\[0-9\]\.zone r,' "$T/aa/local/usr.sbin.unbound" && grep -q "^-r $T/aa/usr.sbin.unbound$" "$T/parseur.log" 2>/dev/null; echo $?) \
  "rc=$rc $(tail -1 "$T/sortie")"
# A2. deuxième passage : rien de réécrit
m0=$(stat -c %Y.%i "$T/aa/local/usr.sbin.unbound" 2>/dev/null); sleep 1; lancer "$T/v"; rc=$?; m1=$(stat -c %Y.%i "$T/aa/local/usr.sbin.unbound" 2>/dev/null)
v "A2 idempotent : profil déjà juste -> non réécrit" $([ "$rc" = 0 ] && [ "$m0" = "$m1" ]; echo $?) "rc=$rc $m0 -> $m1"
# A3. profil refusé par AppArmor -> adaptation refusée (retour automatique d'ianpf-maj)
PARSEUR_RC=1 lancer "$T/v"; rc=$?
v "A3 profil refusé au rechargement -> code non nul (retour automatique)" $([ "$rc" != 0 ]; echo $?) "rc=$rc"
# A4. découpeur absent ou muet -> refus
cp -r "$T/v" "$T/v2"; rm -f "$T/v2/bin/ianpf-rpz-decouper"; lancer "$T/v2"; r1=$?
printf '#!/usr/bin/python3\nprint("m00.ianpf")\n' > "$T/v2/bin/ianpf-rpz-decouper"; lancer "$T/v2"; r2=$?
v "A4 découpeur absent ou muet (moins de 16 zones) -> code non nul" $([ "$r1" != 0 ] && [ "$r2" != 0 ]; echo $?) "absent rc=$r1 muet rc=$r2"
# A5. profil livré sans les parts -> refus
cp -r "$T/v" "$T/v3"; grep -v 'rpz-menaces-\[0-9\]' "$T/v/etc-modeles/apparmor-unbound-ianpf" > "$T/v3/etc-modeles/apparmor-unbound-ianpf"
lancer "$T/v3"; rc=$?
v "A5 profil livré sans les 16 parts -> code non nul" $([ "$rc" != 0 ]; echo $?) "rc=$rc"
# A6. machine sans AppArmor : rien à écrire, pas d'échec
rm -rf "$T/aa"; : > "$T/parseur.log"; lancer "$T/v"; rc=$?
v "A6 sans AppArmor (profil d'Unbound absent) : rien écrit, code 0" $([ "$rc" = 0 ] && [ ! -e "$T/aa/local/usr.sbin.unbound" ] && [ ! -s "$T/parseur.log" ]; echo $?) "rc=$rc"
# A7. câblage : ianpf-maj relance Unbound si le découpeur ou le profil change ; install.sh pose le même modèle
cr "$R/bin/ianpf-maj" | grep -E '^DNS_FICHIERS=' | grep -ac 'bin/ianpf-rpz-decouper' | grep -qvx 0 \
  && cr "$R/bin/ianpf-maj" | grep -E '^DNS_FICHIERS=' | grep -ac 'etc-modeles/apparmor-unbound-ianpf' | grep -qvx 0 \
  && cr "$R/bin/ianpf-maj" | grep -ac 'local x="$VERSIONS/$1/bin/ianpf-adapter"' | grep -qvx 0
v "A7 ianpf-maj : découpeur et profil dans DNS_FICHIERS (Unbound relancé s'ils changent), crochet ianpf-adapter" $?
cr "$R/install.sh" | grep -ac '^install -m 644 /opt/ianpf/etc-modeles/apparmor-unbound-ianpf /etc/apparmor.d/local/usr.sbin.unbound$' | grep -qvx 0 \
  && ! cr "$R/install.sh" | grep -ac "^cat > /etc/apparmor.d/local/usr.sbin.unbound" | grep -qvx 0
v "A8 install.sh pose le MÊME modèle que la mise à jour (etc/apparmor-unbound-ianpf, un seul texte)" $?
# A9-A12 (ABO2, 11/12/2026) : clé PUBLIQUE des licences de l'éditeur posée par la mise à jour, jamais retirée
CL=$T/etc-ianpf/cle-licences-editeur.pem; mkdir -p "$T/etc-ianpf"
lancer_cle() { IANPF_CLE_LICENCES=$CL lancer "$1"; }
cp -r "$T/v" "$T/vk"
if command -v openssl >/dev/null 2>&1 && openssl genpkey -algorithm ed25519 -out "$T/lic.priv" >/dev/null 2>&1; then
  openssl pkey -in "$T/lic.priv" -pubout -out "$T/vk/etc-modeles/cle-licences-editeur.pem" 2>/dev/null
else   # sans openssl : clé publique d'exemple (format seul ; l'adaptateur ne fait que la copier)
  printf -- '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n-----END PUBLIC KEY-----\n' > "$T/vk/etc-modeles/cle-licences-editeur.pem"
fi
lancer_cle "$T/vk"; rc=$?
v "A9 version qui livre la clé des licences : posée telle quelle en /etc/ianpf (644)" \
  $([ "$rc" = 0 ] && cmp -s "$T/vk/etc-modeles/cle-licences-editeur.pem" "$CL" && [ "$(stat -c %a "$CL")" = 644 ]; echo $?) "rc=$rc $(tail -1 "$T/sortie")"
lancer_cle "$T/v"; rc=$?
v "A10 version SANS la clé : celle déjà posée est gardée (la vérification ne recule pas)" \
  $([ "$rc" = 0 ] && cmp -s "$T/vk/etc-modeles/cle-licences-editeur.pem" "$CL"; echo $?) "rc=$rc"
cp -r "$T/vk" "$T/vp"; cat "$T/lic.priv" "$T/vk/etc-modeles/cle-licences-editeur.pem" > "$T/vp/etc-modeles/cle-licences-editeur.pem" 2>/dev/null \
  || printf -- '-----BEGIN %s-----\nx\n-----END %s-----\n' 'PRIVATE KEY' 'PRIVATE KEY' > "$T/vp/etc-modeles/cle-licences-editeur.pem"
# P21 : en-tête PEM coupé dans la source (fichier produit identique) : le garde-fou « aucune clé privée dans le
# paquet » de construire-version.sh refusait la construction (porte jouée au banc sur 55b8bcd)
lancer_cle "$T/vp"; rc=$?
v "A11 fichier de clé des licences contenant une clé PRIVÉE : refusé (code non nul), clé posée inchangée" \
  $([ "$rc" != 0 ] && cmp -s "$T/vk/etc-modeles/cle-licences-editeur.pem" "$CL"; echo $?) "rc=$rc"
cr "$R/install.sh" | grep -ac '^  install -m 644 -o root -g root "$SRC/etc/cle-licences-editeur.pem" /etc/ianpf/cle-licences-editeur.pem$' | grep -qvx 0 \
  && cr "$R/install.sh" | grep -ac 'clé publique des licences absente : vérification par signature inactive' | grep -qvx 0 \
  && cr "$R/outils/construire-version.sh" | grep -ac 'AVERTISSEMENT : clé publique des licences absente : vérification par signature inactive' | grep -qvx 0 \
  && cr "$R/outils/construire-version.sh" | grep -ac "! -path 'etc/cle-licences-editeur.pem'" | grep -qvx 0
v "A12 install.sh copie etc/cle-licences-editeur.pem (root 644) ; la construction avertit si elle manque" $?
echo "Bilan : $ok réussis, $ko échoués."
[ "$ko" = 0 ]
