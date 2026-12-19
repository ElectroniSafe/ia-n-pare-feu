#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE de LISTES (passage 13, 10/12/2026 : ianpf-listes a téléchargé ET Open et 127 450
# domaines hors de la garde pendant l'installation, minuterie Persistent=true rattrapée).
#   I1-I4  install.sh : aucun téléchargement lancé directement ; minuteries sans rattrapage ; unités qui téléchargent
#          dans l'espace réseau de la box ($NSOPT) ; NetworkNamespacePath JAMAIS écrit en clair dans une unité livrée
#          (unités générées sans --banc : NSOPT vide -> aucune ligne NetworkNamespacePath)
#   I5-I6  première mise à jour : explicite et journalisée chez un client (listes absentes ou vieilles), jamais au banc
#   I7     minuterie_sans_rattrapage : le « stamp » systemd est posé AVANT le (re)démarrage, seulement si Persistent
#   P1-P5  banc/garde-preventive.sh : compléments posés, exclusions = unités sans $NSOPT d'install.sh, complément
#          préexistant gardé, retrait de ce qui a été posé seulement
#   L1-L6  banc/listes-reference.sh : remise vérifiée (Suricata à l'octet, listes par empreinte), cache de l'incident
#          DÉPLACÉ avec ses dates (jamais supprimé), échec si une vérification ne passe pas
# Ancienne version : INSTALL=install.sh.bak_… bash banc/essai-listes-garde.sh (I1-I7 échouent).
# Licence : GPL-3.0-or-later
set -u
ICI=$(cd "$(dirname "$0")" && pwd); S=$(dirname "$ICI")
INST=$S/${INSTALL:-install.sh}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ok=0; ko=0
v() { if [ "$1" = 0 ]; then ok=$((ok + 1)); echo "OK    $2"; else ko=$((ko + 1)); echo "ECHEC $2"; fi; }
tr -d '\r' < "$INST" > "$T/i.sh"
# I1 : aucune commande de téléchargement exécutée directement par install.sh (hors des unités : lignes non indentées
# hors heredoc d'unité, ExecStart exclus)
awk '/<<EOF$/ {h=1; next} /^EOF$/ {h=0; next} !h' "$T/i.sh" | grep -v '^\s*#' \
  | grep -nE '^\s*(/opt/ianpf/bin/)?ianpf-listes( |$|;|>)|ianpf-signatures (suricata|clamav)|^\s*(freshclam|suricata-update)( |$)|systemctl (re)?start[^#]*ianpf-(listes|pays-maj|stats)\.service' \
  | grep -vF 'systemctl start --no-block ianpf-listes.service 2>/dev/null \' > "$T/dl"
[ ! -s "$T/dl" ]; v $? "I1 aucun téléchargement lancé directement par install.sh $(tr '\n' ' ' < "$T/dl" | cut -c1-120)"
# I2 : les unités qui téléchargent portent $NSOPT (espace réseau de la box)
python3 - "$T/i.sh" > "$T/ns" <<'PY'
import re, sys
s = open(sys.argv[1], encoding="utf-8").read()
for n in ("ianpf-listes", "ianpf-pays-maj", "ianpf-stats", "ianpf-categories-maj"):
    m = re.search(r"cat > \$UNITS/" + n + r"\.service <<EOF\n(.*?)\nEOF", s, re.S)
    print(n, "oui" if m and "$NSOPT" in m.group(1) and "$DEP" in m.group(1) else "NON")
PY
! grep -q NON "$T/ns"; v $? "I2 unités qui téléchargent dans l'espace réseau de la box : $(tr '\n' ' ' < "$T/ns")"
# I3 : unités livrées (sans --banc) : NSOPT et DEP vides -> aucune ligne NetworkNamespacePath, aucune dépendance au banc
python3 - "$T/i.sh" > "$T/livre" <<'PY'
import re, sys
s = open(sys.argv[1], encoding="utf-8").read()
for m in re.finditer(r"cat > \$UNITS/([a-z0-9@.-]+) <<EOF\n(.*?)\nEOF", s, re.S):
    if m.group(1).startswith("ianpf-banc"): continue   # unités du banc, écrites seulement si NETNS (banc)
    b = m.group(2).replace("$NSOPT", "").replace("$DEP", "")
    for l in b.splitlines():
        if "NetworkNamespacePath" in l or "ianpf-banc" in l:
            print(m.group(1), l.strip())
PY
[ ! -s "$T/livre" ]; v $? "I3 unités livrées sans NetworkNamespacePath ni banc $(tr '\n' ' ' < "$T/livre" | cut -c1-160)"
grep -q '^  NSOPT="NetworkNamespacePath=/run/netns/\$NETNS"' "$T/i.sh" || grep -q 'NSOPT="NetworkNamespacePath=/run/netns/\$NETNS"' "$T/i.sh"; v $? "I4 NetworkNamespacePath seulement par NSOPT (banc)"
# I5/I6 : première mise à jour — extrait exécuté avec un faux systemctl
awk '/^# LISTES \(passage 13, 10\/12\/2026\) : première mise à jour/ {f=1} f {print} f && /^fi$/ {exit}' "$T/i.sh" > "$T/premiere"
mkdir -p "$T/b" "$T/var"; printf '#!/bin/sh\necho "systemctl $*" >> "%s/appels"\n' "$T" > "$T/b/systemctl"; chmod +x "$T/b/systemctl"
premiere() { sed "s#/var/lib/ianpf/#$T/var/#g" "$T/premiere" > "$T/p.sh"; : > "$T/appels"; MODE=$1 PATH="$T/b:$PATH" bash "$T/p.sh"; }
o=$(premiere client); grep -qx 'systemctl start --no-block ianpf-listes.service' "$T/appels" && grep -q 'journalctl -u ianpf-listes' <<<"$o"
v $? "I5 client sans listes : ianpf-listes lancé explicitement, journal indiqué"
echo x > "$T/var/listes-maj"; premiere client >/dev/null; [ ! -s "$T/appels" ]; v $? "I5b client listes fraîches : rien lancé"
touch -d '-2 days' "$T/var/listes-maj"; premiere client >/dev/null; [ -s "$T/appels" ]; v $? "I5c client listes de 2 jours : lancé"
rm -f "$T/var/listes-maj"; o=$(premiere banc); [ ! -s "$T/appels" ] && grep -q 'NON téléchargées' <<<"$o"; v $? "I6 banc : rien lancé, message clair"
# I7 : minuterie sans rattrapage
awk '/^minuterie_sans_rattrapage\(\) \{/ {f=1} f {print} f && /^\}$/ {exit}' "$T/i.sh" > "$T/m"
grep -q 'case $s in \*.timer) minuterie_sans_rattrapage "$s"' "$T/i.sh" \
  && [ "$(grep -n 'minuterie_sans_rattrapage "$s"' "$T/i.sh" | cut -d: -f1)" -lt "$(awk '/^for s in \$LISTE; do/ {f=1} f && /systemctl restart \$s/ {print NR; exit}' "$T/i.sh")" ]
r1=$?
if [ -s "$T/m" ]; then
  mkdir -p "$T/u"; printf '[Timer]\nOnCalendar=daily\nPersistent=true\n' > "$T/u/a.timer"; printf '[Timer]\nOnCalendar=daily\n' > "$T/u/b.timer"
  sed "s#/var/lib/systemd/timers#$T/st#g" "$T/m" > "$T/m.sh"
  ( UNITS=$T/u; . "$T/m.sh"; minuterie_sans_rattrapage a.timer; minuterie_sans_rattrapage b.timer )
  [ -f "$T/st/stamp-a.timer" ] && [ ! -e "$T/st/stamp-b.timer" ]; r2=$?
else r2=1; fi
[ $r1 = 0 ] && [ $r2 = 0 ]; v $? "I7 stamp posé avant (re)démarrage, Persistent seulement (ordre=$r1 effet=$r2)"
# P : garde préventive
G=$T/g; mkdir -p "$G/clamav-freshclam.service.d"; echo '# admin' > "$G/clamav-freshclam.service.d/10-banc-rp-box.conf"
gp() { GP_RACINE=$G GP_NETNS=rp-box GP_SYSTEMCTL=true GP_POSEE=$T/posee bash "$ICI/garde-preventive.sh" "$@"; }
gp poser >/dev/null
grep -qx 'NetworkNamespacePath=/run/netns/rp-box' "$G/ianpf-.service.d/10-banc-rp-box.conf"; v $? "P1 complément de préfixe ianpf- : rp-box"
[ -f "$G/crowdsec-hubupdate.service.d/10-banc-rp-box.conf" ]; v $? "P2 crowdsec-hubupdate dans rp-box"
S="$S" python3 - "$T/i.sh" > "$T/sans" <<'PY'
import re, sys
s = open(sys.argv[1], encoding="utf-8").read()
for m in re.finditer(r"cat > \$UNITS/([a-z0-9@-]+)\.service <<EOF\n(.*?)\nEOF", s, re.S):
    if "$NSOPT" not in m.group(2): print(m.group(1))
# GARDE-PRÉVENTIVE-VPN : unités installées depuis etc/ (ianpf-vpn, ianpf-vpn-portail), oubliées le 10/12
import os
for m in re.finditer(r'"\$SRC"/etc/(ianpf-[\w@.-]+)\.service', s):
    f = os.path.join(os.environ["S"], "etc", m.group(1) + ".service")
    if "NetworkNamespacePath=" not in open(f, encoding="utf-8").read(): print(m.group(1))
# GARDE-TOUTES-UNITÉS : unités écrites par le code (agent/*.py, blocs u["<nom>.service"]) sans {ns}/{nsopt}/PrivateNetwork
import glob
for f in sorted(glob.glob(os.path.join(os.environ["S"], "agent", "*.py"))):
    if ".bak" in f: continue
    src = open(f, encoding="utf-8").read().replace("\r", "")
    for m in re.finditer(r'u\["(ianpf-[\w@.-]+)\.service"\]\s*=\s*f?"""(.*?)"""', src, re.S):
        if not re.search(r"\{ns\}|\{nsopt\}|^PrivateNetwork=yes|^NetworkNamespacePath=", m.group(2), re.M): print(m.group(1))
PY
manque=""; for u in $(cat "$T/sans"); do grep -qx 'NetworkNamespacePath=' "$G/$u.service.d/90-banc-hors-rp-box.conf" 2>/dev/null || manque="$manque $u"; done
# P14B-SYSLOG : les unités de PRIVE (PrivateNetwork=yes, écrites par le code) ont aussi « NetworkNamespacePath= » vide
prive=" $(grep -o '^PRIVE="[^"]*"' "$ICI/garde-preventive.sh" | cut -d'"' -f2) "
trop=""; for d in "$G"/ianpf-*.service.d; do u=$(basename "$d" .service.d); [ -f "$d/90-banc-hors-rp-box.conf" ] || continue
  case $prive in *" $u "*) continue ;; esac
  # GARDE-RESTAURATION (17/12) : passagère exclue NOMMÉMENT (pas d'install.sh) : ianpf-adapter-restauration, lancée par
  # agent/ianpf_portail.py (lancer_adapter) SANS NetworkNamespacePath = espace du serveur, avec la restriction
  # d'adresses (IPAddressDeny) de la garde ; acceptée seulement si le code la lance bien ainsi, sinon « trop »
  if [ "$u" = ianpf-adapter-restauration ] && grep -q -- '--unit=ianpf-adapter-restauration' "$S/agent/ianpf_portail.py" \
     && ! grep -A3 -- '--unit=ianpf-adapter-restauration' "$S/agent/ianpf_portail.py" | grep -q NetworkNamespacePath \
     && grep -q '^IPAddressDeny=any' "$d/90-banc-hors-rp-box.conf"; then continue; fi
  # W-B2 (vérification de 732d921, 17/12) : ianpf-adapter-coherence, posée par bin/ianpf-adapter SANS
  # NetworkNamespacePath (espace du serveur), acceptée NOMMÉMENT avec la restriction d'adresses de la garde
  if [ "$u" = ianpf-adapter-coherence ] && grep -q 'ianpf-adapter-coherence.service" "# posé par ianpf-adapter' "$S/bin/ianpf-adapter" \
     && ! sed -n '/ianpf-adapter-coherence.service" "# posé/,/^TimeoutStartSec/p' "$S/bin/ianpf-adapter" | grep -q NetworkNamespacePath \
     && grep -q '^IPAddressDeny=any' "$d/90-banc-hors-rp-box.conf"; then continue; fi
  case $u in *-operation|ianpf-switch-accord|ianpf-ollama|ianpf-relance-paquets|ianpf-pont-retour|ianpf-dns-nuit|ianpf-qos-mesure|ianpf-categories-appliquer|*-) continue ;; esac; grep -qx "$u" "$T/sans" || trop="$trop $u"; done
[ -z "$manque" ] && [ -z "$trop" ] && [ -s "$T/sans" ]; v $? "P3 exclusions = unités sans \$NSOPT d'install.sh ($(wc -l < "$T/sans") ; manque:$manque ; trop:$trop)"
grep -qx '# admin' "$G/clamav-freshclam.service.d/10-banc-rp-box.conf" && ! grep -q clamav "$T/posee"; v $? "P4 complément préexistant gardé tel quel"
gp retirer >/dev/null; [ ! -e "$G/ianpf-.service.d" ] && [ -f "$G/clamav-freshclam.service.d/10-banc-rp-box.conf" ] \
  && [ -z "$(find "$G" -name '*-banc-*' ! -path '*clamav*')" ]; v $? "P5 retrait : seulement ce qui a été posé"
# L : remise vérifiée
L=$T/l; mkdir -p "$L/var/suricata-regles" "$L/cache" "$L/preuve" "$L/src/regles"
printf 'alert tcp any any -> any any (sid:1;)\nalert udp any any -> any any (sid:2;)\n' > "$L/src/regles/reference-et-open.rules"
for i in $(seq 1 5); do echo "alert tcp any any -> any any (sid:1$i;)"; done > "$L/var/suricata-regles/suricata.rules"
echo vrai > "$L/var/rpz-menaces.zone"; echo 1.2.3.4 > "$L/var/menaces-publiques.txt"
echo tgz > "$L/cache/78e15230250473a88dad7eeb1f47b775-emerging.rules.tar.gz"; touch -d '2026-12-10 03:36:28' "$L/cache/78e15230250473a88dad7eeb1f47b775-emerging.rules.tar.gz"; d0=$(stat -c %Y "$L/cache/78e15230250473a88dad7eeb1f47b775-emerging.rules.tar.gz")
echo autre > "$L/cache/fa10d0a1-emerging.rules.tar.gz"
mkdir -p "$T/vb" "$T/agent"; tr -d '\r' < "$S/agent/ianpf_variables.py" > "$T/agent/ianpf_variables.py"   # AA-M2 / p32g : le programme importe ianpf_variables (../agent)
tr -d '\r' < "$S/bin/ianpf-rpz-valider" > "$T/vb/valider"; printf '#!/bin/sh\nexec python3 -I %s/vb/valider "$@"\n' "$T" > "$T/valider.sh"; chmod +x "$T/valider.sh"
printf '#!/bin/sh\n[ "$1" = -q ] && shift\n[ "$1" = is-active ] && exit 3\nexit 0\n' > "$T/sc.sh"; chmod +x "$T/sc.sh"
lr() { LR_N=50 LR_VAR=$L/var LR_SOURCES=$L/src LR_CACHE=$L/cache LR_PREUVE=$L/preuve LR_REFERENCE=$L/ref LR_VALIDER=$T/valider.sh \
  LR_SYSTEMCTL=$T/sc.sh LR_RECHARGER=/nonexistent IANPF_CHECKCONF=/nonexistent bash "$ICI/listes-reference.sh" "$@"; }
lr verifier > "$T/v0"; [ $? != 0 ]; v $? "L1 état de l'incident : vérification en ÉCHEC ($(grep -c ECHEC "$T/v0") échecs)"
lr remettre > "$T/v1"; r=$?; [ $r = 0 ] && ! grep -q ECHEC "$T/v1"; v $? "L2 remise vérifiée (rc=$r)"
cmp -s "$L/src/regles/reference-et-open.rules" "$L/var/suricata-regles/suricata.rules"; v $? "L3 Suricata : jeu de référence à l'octet"
[ ! -e "$L/cache/78e15230250473a88dad7eeb1f47b775-emerging.rules.tar.gz" ] && [ -f "$L/cache/fa10d0a1-emerging.rules.tar.gz" ] \
  && [ "$(stat -c %Y "$L/preuve/78e15230250473a88dad7eeb1f47b775-emerging.rules.tar.gz")" = "$d0" ]
v $? "L4 cache de l'incident DÉPLACÉ avec sa date, l'autre cache intact"
[ "$(grep -c ' CNAME \.$' "$L/var/rpz-menaces.zone")" = 100 ] && grep -q '^c2-test.banc-ianpf.example CNAME \.$' "$L/var/rpz-menaces.zone" \
  && [ "$(cat "$L/var/menaces-publiques.txt")" = 198.19.254.0/24 ] && ! grep -vqE '(banc-ianpf|menace-banc)\.example CNAME \.$|^[$@;]| NS ' "$L/var/rpz-menaces.zone"
v $? "L5 listes de référence : noms synthétiques .example seulement, plage d'essais seulement (198.19.254.0/24, hors des bancs : P14B-ROUTEUR)"
# LISTES-RÉFÉRENCE (passage 13 bis) : zone acceptée par le VALIDATEUR DU PRODUIT (ASCII strict), .ok = zone validée
"$T/valider.sh" "$L/var/rpz-menaces.zone" >/dev/null && ! LC_ALL=C grep -q '[^ -~]' "$L/var/rpz-menaces.zone" \
  && cmp -s "$L/var/rpz-menaces.zone" "$L/var/rpz-menaces.zone.ok"
v $? "L7 zone de référence acceptée par le validateur du produit (ASCII seul), .ok posée après validation"
mkdir -p "$T/mauvaise"; { printf '%s\n' '$TTL 300' '@ SOA localhost. root.localhost. 1 3600 600 86400 300' '  NS localhost.' '; RÉFÉRENCE' 'c2-test.banc-ianpf.example CNAME .'; } > "$T/mauvaise/rpz-menaces.zone"
( cd "$T/mauvaise" && : > menaces-publiques.txt && echo x > listes-maj && sha256sum rpz-menaces.zone menaces-publiques.txt listes-maj > SHA256SUMS )
rm -rf "$L/ref"; cp -r "$T/mauvaise" "$L/ref"; cp "$L/var/rpz-menaces.zone.ok" "$T/ok-avant"
lr remettre > "$T/v2"; r=$?
[ $r = 0 ] && ls -d "$L"/ref.refusee.* >/dev/null 2>&1 && "$T/valider.sh" "$L/var/rpz-menaces.zone" >/dev/null && ! LC_ALL=C grep -q '[^ -~]' "$L/var/rpz-menaces.zone.ok"
v $? "L8 référence refusée par le produit (accent, cas du 10/12 03:59) : mise de côté, régénérée, .ok jamais refusée" "$(tail -3 "$T/v2")"
echo 'alert ip any any -> any any (sid:9;)' >> "$L/var/suricata-regles/suricata.rules"; lr verifier >/dev/null; r1=$?
lr remettre >/dev/null; echo pirate >> "$L/var/rpz-menaces.zone"; lr verifier >/dev/null; r2=$?
lr remettre >/dev/null; echo tgz > "$L/cache/78e15230-autre.tar.gz"; lr verifier >/dev/null; r3=$?
[ $r1 = 1 ] && [ $r2 = 1 ] && [ $r3 = 1 ]; v $? "L6 échec si règles, liste ou cache diffèrent ($r1 $r2 $r3)"
echo "ok=$ok ko=$ko"
[ "$ko" = 0 ]
