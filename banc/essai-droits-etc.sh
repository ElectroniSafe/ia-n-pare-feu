#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (sans root, sans réseau, dossier temporaire) : droits de /etc/ianpf.
# Passage 8 (09/12) : /etc/ianpf retrouvé en 0755 sans setgid, mail-domaine-interne.map en root:root.
#   A. ianpf-verif-droits : arbre conforme = code 0 ; chaque dérive injectée (dossier 0755, setgid perdu, carte
#      mail au mauvais groupe, admin.json lisible, fichier modifiable par tous, ianpf.conf absent) = code 1.
#   B. ianpf-courrier-tiers et ianpf-crowdsec-capi : écrire un choix ne retouche JAMAIS le dossier parent
#      (avant : « install -d -m 755 » le remettait en 0755 sans setgid).
#   C. restauration du portail : un fichier existant garde son groupe et ses droits (avant : root:root, droits
#      de l'archive).
# Licence : GPL-3.0-or-later
SRC=${ESSAI_SRC:-$(cd "$(dirname "$0")/.." && pwd)}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ok=0; ko=0
r() { if [ "$2" = 0 ]; then echo "OK    $1"; ok=$((ok+1)); else echo "ECHEC $1${3:+ — $3}"; ko=$((ko+1)); fi; }
moi=$(id -u); g=$(id -g); autre=$((g + 4242))
export IANPF_DROITS_UID_ROOT=$moi IANPF_DROITS_GROUPES="root=$g ianpf-ui=$g _rspamd=$g ianpf-postes=$g"
V="$SRC/bin/ianpf-verif-droits"

arbre() {   # arbre conforme sous $1
  local E=$1/etc/ianpf
  rm -rf "$1"; mkdir -p "$E"
  mkdir -p "$E/tls" "$E/secrets" "$E/courrier" "$E/vpn" "$E/regles"
  chmod 2751 "$E" 2>/dev/null || chmod 751 "$E"
  printf 'MODE="banc"\n' > "$E/ianpf.conf"; chmod 640 "$E/ianpf.conf"
  printf '{}' > "$E/admin.json"; chmod 600 "$E/admin.json"
  printf 'x' > "$E/tls/cle.pem"; chmod 640 "$E/tls/cle.pem"; printf 'x' > "$E/tls/cert.pem"; chmod 644 "$E/tls/cert.pem"
  chmod 750 "$E/tls"; chmod 700 "$E/secrets" "$E/courrier" "$E/vpn"
  printf 'interne.test\n' > "$E/mail-domaine-interne.map"; chmod 640 "$E/mail-domaine-interne.map"
  printf 'k' > "$E/cle-versions.pem"; chmod 644 "$E/cle-versions.pem"
}
verif() { IANPF_DROITS_RACINE=$1 bash "$V" > "$T/sortie" 2>&1; }

# ---------------------------------------------------------------- A
A=$T/a; arbre "$A"; E=$A/etc/ianpf
setgid_ok=1; [ -g "$E" ] || setgid_ok=0
if [ "$setgid_ok" = 1 ]; then
  verif "$A"; r "A0 arbre conforme : code 0" $? "$(grep DERIVE "$T/sortie" | head -3 | tr '\n' ' ')"
  arbre "$A"; chmod 755 "$E"; verif "$A"; rc=$?
  r "A1 /etc/ianpf en 0755 sans setgid : DÉRIVE" $([ $rc = 1 ] && grep -q "DERIVE  $E :" "$T/sortie"; echo $?)
  arbre "$A"; chmod g-s "$E"; chmod 751 "$E"; verif "$A"; rc=$?
  r "A2 setgid perdu seul (0751) : DÉRIVE" $([ $rc = 1 ]; echo $?)
else
  echo "(système de fichiers sans setgid : A0-A2 sautés ne comptent pas comme réussis)"; ko=$((ko+1))
fi
arbre "$A"; IANPF_DROITS_GROUPES="root=$g ianpf-ui=$g _rspamd=$autre ianpf-postes=$g" IANPF_DROITS_RACINE=$A bash "$V" > "$T/sortie" 2>&1; rc=$?
r "A3 carte mail hors du groupe _rspamd : DÉRIVE" $([ $rc = 1 ] && grep -q "DERIVE.*mail-domaine-interne.map" "$T/sortie"; echo $?)
arbre "$A"; chmod 640 "$E/admin.json"; verif "$A"; rc=$?
r "A4 admin.json lisible par le groupe : DÉRIVE" $([ $rc = 1 ] && grep -q "DERIVE.*admin.json" "$T/sortie"; echo $?)
arbre "$A"; : > "$E/regles/x.rules"; chmod 666 "$E/regles/x.rules"; verif "$A"; rc=$?
r "A5 fichier modifiable par tous : DÉRIVE" $([ $rc = 1 ] && grep -q "modifiable par tous" "$T/sortie"; echo $?)
arbre "$A"; rm -f "$E/ianpf.conf"; verif "$A"; rc=$?
r "A6 ianpf.conf absent : DÉRIVE" $([ $rc = 1 ]; echo $?)
arbre "$A"; chmod 644 "$E/mail-domaine-interne.map"; verif "$A"; rc=$?
r "A7 carte mail lisible par tous : DÉRIVE" $([ $rc = 1 ]; echo $?)
arbre "$A"; chmod 777 "$E/secrets"; verif "$A"; rc=$?
r "A8 secrets/ ouvert : DÉRIVE" $([ $rc = 1 ]; echo $?)

# ---------------------------------------------------------------- B
for prog in ianpf-courrier-tiers ianpf-crowdsec-capi; do
  ligne=$(grep -n '^ecrire_choix()' "$SRC/bin/$prog" | cut -d: -f2-)
  B=$T/b-$prog; mkdir -p "$B/etc"; chmod 2750 "$B/etc" 2>/dev/null || chmod 750 "$B/etc"; avant=$(stat -c %a "$B/etc")
  ( CHOIX=$B/etc/choix; eval "$ligne"; ecrire_choix oui ) 2>/dev/null
  apres=$(stat -c %a "$B/etc"); contenu=$(cat "$B/etc/choix" 2>/dev/null)
  r "B $prog : choix écrit, dossier parent inchangé ($avant -> $apres)" $([ "$avant" = "$apres" ] && [ "$contenu" = oui ]; echo $?)
  ( CHOIX=$B/neuf/choix; eval "$ligne"; ecrire_choix non ) 2>/dev/null
  r "B $prog : dossier absent créé (750)" $([ "$(stat -c %a "$B/neuf" 2>/dev/null)" = 750 ] && [ "$(cat "$B/neuf/choix")" = non ]; echo $?)
done
grep -nE 'install -d[^#]*dirname' "$SRC"/bin/* 2>/dev/null | grep -v '\.bak' | grep -v '\[ -d "\$(dirname' > "$T/idirs"
r "B aucun « install -d » inconditionnel sur un dossier parent dans bin/" $([ ! -s "$T/idirs" ]; echo $?) "$(cat "$T/idirs")"

# ---------------------------------------------------------------- C
C=$T/c; mkdir -p "$C/etc/ianpf" "$C/lib"
printf 'MODE="banc"\n' > "$C/etc/ianpf/ianpf.conf"; chmod 640 "$C/etc/ianpf/ianpf.conf"
printf 'ancien.test\n' > "$C/etc/ianpf/mail-domaine-interne.map"; chmod 640 "$C/etc/ianpf/mail-domaine-interne.map"
python3 -I - "$SRC/agent" "$C" <<'PY' > "$T/sortie" 2>&1
import os, sys, io, stat, tarfile
sys.path.insert(0, sys.argv[1]); C = sys.argv[2]
os.environ.setdefault("IANPF_CONF", C + "/etc/ianpf/ianpf.conf")
import ianpf_portail as P
P.ETC = C + "/etc/ianpf"; P.AVANT_RESTAURATION = C + "/lib/avant.tar.gz"
P.archive_conf_sans_borne = lambda: b""
avant = os.stat(P.ETC + "/mail-domaine-interne.map")
# GARDE-RESTAURATION (17/12) : depuis PF-H1, seuls les fichiers de configuration CONNUS sont restaurés (liste fermée) ;
# « neuf.json » (nom inventé par l'essai) y était refusé, ce qui faisait échouer toute la partie C. Le fichier
# nouveau est un vrai fichier restaurable (menaces-locales.txt, posé 0644 par install.sh : lu par le nettoyeur de
# courrier), présenté en 0755 dans l'archive.
P.appliquer_archive({"ianpf.conf": (b'MODE="banc"\n', 0o644), "mail-domaine-interne.map": (b"nouveau.test\n", 0o600),
                     "menaces-locales.txt": (b"203.0.113.9\n", 0o755)})
apres = os.stat(P.ETC + "/mail-domaine-interne.map")
print("contenu", open(P.ETC + "/mail-domaine-interne.map").read().strip())
print("garde", int(stat.S_IMODE(apres.st_mode) == 0o640 and apres.st_gid == avant.st_gid and apres.st_uid == avant.st_uid))
print("conf", oct(stat.S_IMODE(os.stat(P.ETC + "/ianpf.conf").st_mode)))
print("neuf", oct(stat.S_IMODE(os.stat(P.ETC + "/menaces-locales.txt").st_mode)))
PY
r "C restauration : contenu remplacé" $(grep -qx "contenu nouveau.test" "$T/sortie"; echo $?) "$(tail -3 "$T/sortie")"
r "C restauration : carte mail garde propriétaire, groupe, 0640 (archive : 0600)" $(grep -qx "garde 1" "$T/sortie"; echo $?)
r "C restauration : ianpf.conf garde 0640 (archive : 0644)" $(grep -qx "conf 0o640" "$T/sortie"; echo $?)
r "C restauration : fichier nouveau = droits de l'installation (0644), jamais ceux de l'archive (0755)" $(grep -qx "neuf 0o644" "$T/sortie"; echo $?)

echo "== essai-droits-etc : $ok OK, $ko échec(s)"
[ "$ko" = 0 ]
