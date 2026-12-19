#!/bin/bash
# IA-N Pare-feu — essai P29-DNS-LOCAL (15/12/2026) : sur Ubuntu, systemd-resolved garde son DNS local sur 127.0.0.53:53
# et 127.0.0.54:53 ; Unbound (0.0.0.0:53) ne pouvait pas démarrer. L'installation (production) coupe ce seul écouteur
# (fichier /etc/systemd/resolved.conf.d/90-ianpf.conf), garde le lien d'origine de /etc/resolv.conf et fait interroger
# directement les DNS de la box (/run/systemd/resolve/resolv.conf) ; la désinstallation remet tout comme avant.
# Les blocs RÉELS d'install.sh et d'ianpf-desinstaller sont joués dans un espace de montage privé (/etc en surcouche,
# faux systemctl) : rien du vrai système n'est touché. Lien d'origine ET fichier d'origine essayés.
#   sudo bash banc/essai-dns-local.sh   (0 = tout passe ; sans root = échec)
# Licence : GPL-3.0-or-later
set -u
[ "$(id -u)" = 0 ] || { echo "essai-dns-local : root requis (SAUTÉ = échec)"; exit 1; }
R=$(cd "$(dirname "$0")/.." && pwd)
if [ "${1:-}" != --dedans ]; then
  avant=$(ls -la /etc/resolv.conf /etc/systemd/resolved.conf.d 2>&1 | sha256sum)
  unshare -m bash "$0" --dedans; rc=$?
  [ "$(ls -la /etc/resolv.conf /etc/systemd/resolved.conf.d 2>&1 | sha256sum)" = "$avant" ] \
    && echo "OK    vrai /etc/resolv.conf et resolved.conf.d inchangés" || { echo "ÉCHEC vrai système modifié"; rc=1; }
  exit $rc
fi
mount --make-rprivate /
T=$(mktemp -d /tmp/ianpf-essai-dns.XXXXXX); trap 'rm -rf "$T"' EXIT
OK=0; KO=0
v() { if [ "$2" = 0 ]; then OK=$((OK+1)); echo "OK    $1"; else KO=$((KO+1)); echo "ÉCHEC $1${3:+ — $3}"; fi; }
sed 's/\r$//' "$R/install.sh" | awk '/^# P29-DNS-LOCAL/&&!d{f=1} f&&/^UNBOUND_TYPE=/{f=0;d=1} f' > "$T/pose.sh"
sed 's/\r$//' "$R/bin/ianpf-desinstaller" | awk '/^# P29-DNS-LOCAL/&&!d{f=1} f{print} f&&/^fi$/{f=0;d=1}' > "$T/retrait.sh"
[ -s "$T/pose.sh" ] && [ -s "$T/retrait.sh" ]; v "blocs trouvés dans install.sh et ianpf-desinstaller" $?
mkdir -p "$T/bin"; printf '#!/bin/sh\necho "systemctl $*" >> %s/appels\n[ "$1" = -q ] && exit 0\nexit 0\n' "$T" > "$T/bin/systemctl"; chmod +x "$T/bin/systemctl"
for origine in lien fichier; do
  rm -rf "$T/haut" "$T/travail" "$T/origine"; mkdir -p "$T/haut" "$T/travail"; : > "$T/appels"
  (
    mount -t overlay essai -o lowerdir=/etc,upperdir="$T/haut",workdir="$T/travail" /etc || exit 9
    rm -rf /etc/systemd/resolved.conf.d; rm -f /etc/resolv.conf
    if [ $origine = lien ]; then ln -s ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
    else printf 'nameserver 192.0.2.53\n' > /etc/resolv.conf; fi
    export PATH="$T/bin:$PATH" MODE=production ORIGINE="$T/origine"
    bash -c '. '"$T"'/pose.sh' > "$T/pose.out" 2>&1
    echo "lien=$(readlink /etc/resolv.conf)" > "$T/etat1"
    cat /etc/systemd/resolved.conf.d/90-ianpf.conf > "$T/depot" 2>/dev/null
    ls "$T/origine" > "$T/origine.liste" 2>/dev/null
    bash -c '. '"$T"'/pose.sh' >> "$T/pose.out" 2>&1   # 2e installation (mise à jour) : l'origine reste celle d'avant IA-N
    cat "$T/origine/resolv.conf.lien" "$T/origine/resolv.conf.fichier" 2>/dev/null > "$T/origine.contenu"
    # désinstallation (le bloc lit /var/lib/ianpf-origine)
    mkdir -p /var/lib 2>/dev/null; mount -t tmpfs essai-vl /var/lib && cp -a "$T/origine" /var/lib/ianpf-origine
    bash -c '. '"$T"'/retrait.sh' > "$T/retrait.out" 2>&1
    { echo "lien=$(readlink /etc/resolv.conf)"; sed -n 1p /etc/resolv.conf 2>/dev/null; ls /etc/systemd/resolved.conf.d 2>/dev/null; } > "$T/etat2"
  ); rc=$?
  v "($origine) blocs joués (code $rc)" "$([ $rc = 0 ]; echo $?)" "$(cat "$T/pose.out" "$T/retrait.out" 2>/dev/null | tr '\n' ' ' | cut -c1-200)"
  grep -qx 'DNSStubListener=no' "$T/depot" && grep -qx '\[Resolve\]' "$T/depot"; v "($origine) installation : écouteur local de resolved coupé (fichier 90-ianpf.conf)" $?
  grep -qx 'lien=../run/systemd/resolve/resolv.conf' "$T/etat1"; v "($origine) installation : la box interroge directement ses DNS (resolv.conf de resolved)" $? "$(cat "$T/etat1")"
  grep -q 'systemctl restart systemd-resolved' "$T/appels"; v "($origine) installation : resolved relancé" $?
  if [ $origine = lien ]; then
    [ "$(cat "$T/origine.contenu")" = "../run/systemd/resolve/stub-resolv.conf" ]; v "(lien) origine gardée une fois (lien d'avant IA-N, même après mise à jour)" $? "$(cat "$T/origine.contenu")"
    grep -qx 'lien=../run/systemd/resolve/stub-resolv.conf' "$T/etat2"; v "(lien) désinstallation : lien d'origine remis" $? "$(tr '\n' ' ' < "$T/etat2")"
  else
    grep -qx 'nameserver 192.0.2.53' "$T/origine.contenu"; v "(fichier) origine gardée une fois (fichier d'avant IA-N, même après mise à jour)" $?
    grep -qx 'lien=' "$T/etat2" && grep -qx 'nameserver 192.0.2.53' "$T/etat2"; v "(fichier) désinstallation : fichier d'origine remis" $? "$(tr '\n' ' ' < "$T/etat2")"
  fi
  ! grep -q '90-ianpf.conf' "$T/etat2"; v "($origine) désinstallation : fichier 90-ianpf.conf retiré" $?
done
# hors production (banc) : rien n'est touché
: > "$T/appels"; rm -rf "$T/origine"
( export PATH="$T/bin:$PATH" MODE=banc ORIGINE="$T/origine"; bash -c '. '"$T"'/pose.sh' ) >/dev/null 2>&1
[ ! -s "$T/appels" ] && [ ! -e "$T/origine" ]; v "banc : rien n'est touché" $?
echo "$OK OK, $KO échec(s)"; [ "$KO" = 0 ]
