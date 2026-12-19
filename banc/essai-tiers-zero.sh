#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (TIERS ZÉRO, 09/12/2026) : install.sh coupe ce que le système d'Ubuntu envoie à des
# tiers sans choix du client (motd-news, apt news, Ubuntu Pro, apport/whoopsie, popcon, proposition de nouvelle
# version, update-notifier, fwupd, snapd sans snap) et ne touche PAS à ce qui reste nécessaire (APT et
# unattended-upgrades, chrony, Unbound, freshclam). Fonction lue dans install.sh (aucune copie), jouée dans un dossier
# temporaire avec systemctl, pro et snap simulés.   bash banc/essai-tiers-zero.sh   -> 0 si tout passe
# Licence : GPL-3.0-or-later
set -u
ICI=$(cd "$(dirname "$0")" && pwd); RACINE=$(dirname "$ICI")
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK   $1"; else ko=$((ko+1)); echo "ECHEC $1${3:+ — $3}"; fi; }
F=$(sed 's/\r$//' "$RACINE/install.sh" | sed -n '/^tiers_zero_systeme() {$/,/^}$/p')
# passage 11b : masquage des unités lancées par les crochets d'APT (fonction + liste, lues dans install.sh)
FA=$(sed 's/\r$//' "$RACINE/install.sh" | sed -n '/^TIERS_APT_MASQUES=/p; /^tiers_zero_apt() {$/,/^}$/p')
eval "$FA" 2>/dev/null
[ -n "$F" ]; v "install.sh : fonction tiers_zero_systeme présente" $?
sed 's/\r$//' "$RACINE/install.sh" | grep -acx 'tiers_zero_systeme' | grep -qvx 0; v "install.sh : fonction appelée à l'installation" $?
# BAK-REGLE : bak_nom et sauve d'install.sh lui-même (copie à l'horloge réelle, jamais écrasée)
eval "$(sed 's/\r$//' "$RACINE/install.sh" | sed -n '/^cp_n() {/,/^}$/p; /^bak_nom() {/,/^}$/p; /^sauve() {/p')"
systemctl() { echo "$*" >> "$T/systemctl.txt"; return 0; }
pro() { echo "$*" >> "$T/pro.txt"; return 0; }
SNAPS=""
snap() { [ "$1" = list ] && [ -n "$SNAPS" ] && printf 'Name Version\n%s 1.0\n' "$SNAPS"; return 0; }
jouer() {   # $1 = racine simulée
  R=$1; mkdir -p "$R/etc/default" "$R/etc/update-manager"
  printf 'ENABLED=1\nURLS="https://motd.ubuntu.com"\n' > "$R/etc/default/motd-news"
  printf 'enabled=1\n' > "$R/etc/default/apport"
  printf 'PARTICIPATE="yes"\nUSEHTTP="yes"\n' > "$R/etc/popularity-contest.conf"
  printf '[DEFAULT]\nPrompt=lts\n' > "$R/etc/update-manager/release-upgrades"
  : > "$T/systemctl.txt"; : > "$T/pro.txt"
  eval "$(sed "s#/etc/#$R/etc/#g" <<<"$F")"
  set -euo pipefail; tiers_zero_systeme; rc=$?; set +euo pipefail
  echo "$rc"
}
rc=$(jouer "$T/r1"); R=$T/r1
v "fonction sans erreur sous « set -euo pipefail » (comme install.sh)" $([ "$rc" = 0 ]; echo $?) "rc=$rc"
grep -qx 'ENABLED=0' "$R/etc/default/motd-news"; v "motd-news (motd.ubuntu.com) : ENABLED=0" $?
grep -qx 'config set apt_news=false' "$T/pro.txt"; v "Ubuntu Pro : apt_news=false" $?
grep -qx 'enabled=0' "$R/etc/default/apport"; v "apport : enabled=0 (aucun rapport de plantage envoyé)" $?
grep -qx 'PARTICIPATE="no"' "$R/etc/popularity-contest.conf"; v "popularity-contest : PARTICIPATE=no" $?
grep -qx 'Prompt=never' "$R/etc/update-manager/release-upgrades"; v "nouvelle version d'Ubuntu jamais proposée (Prompt=never)" $?
ls "$R"/etc/default/motd-news.bak_2* "$R"/etc/default/apport.bak_2* >/dev/null 2>&1; v "fichiers d'origine sauvés en .bak_ (réversible)" $?
manque=""
for u in motd-news.timer ua-timer.timer esm-cache.service apport.service apport-autoreport.timer whoopsie.service \
         update-notifier-download.timer update-notifier-motd.timer fwupd-refresh.timer snapd.service snapd.socket snapd.snap-repair.timer; do
  grep -qx "disable --now $u" "$T/systemctl.txt" || manque="$manque $u"
done
v "unités coupées (disable --now) : messages, Pro, plantages, update-notifier, fwupd, snapd sans snap" $([ -z "$manque" ]; echo $?) "$manque"
garde=""
for u in apt-daily.timer apt-daily-upgrade.timer unattended-upgrades chrony unbound ianpf-unbound clamav-freshclam systemd-timesyncd; do
  grep -q " $u" "$T/systemctl.txt" && garde="$garde $u"
done
v "nécessaires NON touchés : APT, unattended-upgrades, chrony, Unbound, freshclam" $([ -z "$garde" ]; echo $?) "$garde"
SNAPS=lxd; rc=$(jouer "$T/r2")
! grep -q 'snapd' "$T/systemctl.txt"; v "snaps installés : snapd laissé actif (signalé), rien d'autre ne change" $?
# Rspamd : modules en ligne coupés explicitement dans local.d (contre un changement de défaut du paquet)
for m in rspamd_update gpt known_senders asn fuzzy_check rbl url_redirector greylist; do
  grep -qE '^\s*enabled\s*=\s*false\s*;' "$RACINE/etc/rspamd/local.d/$m.conf" 2>/dev/null; v "Rspamd local.d/$m.conf : enabled = false" $?
done
grep -q 'TIERS ZÉRO\|§ 6' "$RACINE/docs/SOURCES-PAQUETS.md"; v "docs/SOURCES-PAQUETS.md : inventaire des appels à des tiers (§ 6)" $?
# passage 11b (10/12/2026) : apt-news, esm-cache, packagekit démarrés plusieurs fois pendant l'installation par les
# crochets d'APT (20apt-esm-hook.conf : « systemctl start apt-news.service esm-cache.service » ; 20packagekit :
# activation D-Bus). Masqués AVANT le premier apt.
[ -n "$FA" ] && declare -f tiers_zero_apt >/dev/null; v "install.sh : fonction tiers_zero_apt et liste TIERS_APT_MASQUES présentes" $?
: > "$T/systemctl.txt"; ( set -euo pipefail; tiers_zero_apt ); rc=$?
manque=""
for u in apt-news.service esm-cache.service packagekit.service; do grep -qx "mask $u" "$T/systemctl.txt" || manque="$manque $u"; done
v "apt-news, esm-cache (Ubuntu Pro), packagekit : MASQUÉS (un « disable » n'arrête ni un crochet ni D-Bus)" \
  $([ "$rc" = 0 ] && [ -z "$manque" ]; echo $?) "rc=$rc manque:$manque"
I=$(sed 's/\r$//' "$RACINE/install.sh")
l_appel=$(grep -nx 'tiers_zero_apt' <<<"$I" | head -1 | cut -d: -f1)
# 1re ligne EXÉCUTÉE (hors fonction, au niveau du script ou d'un « if » de premier niveau) qui lance apt ou dpkg
l_premier=$(awk '/^[a-z_]+\(\) \{/ {f=1} f && /^\}$/ {f=0; next} !f && /^(  ?)?[^ #]/ && /(^|[ ;])(depots_editeurs|apt_sans_ubuntu|apt_update_source|apt-get|dpkg --configure)( |$)/ {print NR; exit}' <<<"$I")
[ -n "$l_appel" ] && [ -n "$l_premier" ] && [ "$l_appel" -le "$l_premier" ]
v "tiers_zero_apt appelée AVANT le premier apt de l'installation (ligne ${l_appel:-?} ≤ ${l_premier:-?})" $?
grep -q 'apt-news.service esm-cache.service' <<<"$(sed 's/\r$//' "$RACINE/install.sh" | sed -n '/^tiers_zero_systeme() {$/,/^}$/p')" \
  || grep -q '^  tiers_zero_apt' <<<"$F"
v "tiers_zero_systeme reprend le masquage (réinstallation, mise à jour)" $?
grep -q '20apt-esm-hook.conf' "$RACINE/install.sh" && grep -q 'systemctl unmask apt-news.service esm-cache.service packagekit.service' "$RACINE/install.sh"
v "crochet 20apt-esm-hook.conf examiné et documenté ; retour arrière écrit (systemctl unmask)" $?
echo "== essai-tiers-zero : $ok OK, $ko échec(s)"
[ "$ko" = 0 ]
