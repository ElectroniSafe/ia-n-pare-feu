#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — preuve « sauvegardes intouchables » sur le banc isolé.
# Le PC du banc (rp-pc, 10.99.0.10) écrit 50 fichiers sur le partage SMB de la box
# (rp-box, 10.99.0.1), un instantané est pris, puis un « rançongiciel » simulé écrase
# les 50 fichiers par SMB. On prouve que le PC ne peut pas toucher aux instantanés,
# que la restauration en une commande rend les 50 fichiers identiques (SHA-256) et
# que l'état chiffré est lui aussi gardé. Puis : un chiffrement massif GÈLE la purge, une
# horloge reculée (date simulée par le réglage de banc SAUVEGARDE_TEST_MAINTENANT) fait
# refuser la purge, « instantané maintenant » est limité à 1 par minute.
# Aucun vrai logiciel malveillant.
# Usage : sudo /opt/ianpf/banc/preuve-sauvegardes.sh [fichier.md]
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : ces essais ne tournent que sur le banc (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
OUT=${1:-/var/lib/ianpf/preuve-sauvegardes.md}
S=/opt/ianpf/bin/ianpf-sauvegardes
RACINE=/srv/ianpf-sauvegardes
PC="ip netns exec rp-pc"
PARTAGE=//$BOX_IP/sauvegardes
DOS=preuve-rancon
N=50
TMPD=$(mktemp -d); chmod 700 "$TMPD"
OK=0; KO=0
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"
echo "|---|---|---|---|---|" >> "$OUT"
r() { if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $(printf '%s' "$4" | tr '|\n' '/ ') | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
isolement() { python3 - "$1" <<'PY'
import sys; sys.path.insert(0, "/opt/ianpf/agent"); import ianpf_commun as C
C.ecrire_conf("ISOLEMENT_AUTO", sys.argv[1])
PY
}
reglage() { python3 - "$1" "$2" <<'PY'
import sys; sys.path.insert(0, "/opt/ianpf/agent"); import ianpf_commun as C
C.ecrire_conf(sys.argv[1], sys.argv[2])
PY
}
fin() { reglage SAUVEGARDE_TEST_MAINTENANT ""; isolement oui; garder_journaux "$TMPD"; rm -rf -- "$TMPD"; }
. "$(dirname "$0")/nettoyage-essai.sh"; essai_pieger fin   # P19 : EXIT, INT, TERM ; descendants tués
smb() { $PC smbclient "$PARTAGE" -A "$TMPD/auth" -m SMB3 --option='client smb encrypt=required' "$@" 2>&1; }
nb_instantanes() { $S liste | wc -l; }
dernier_evt() { tail -n 80 /var/lib/ianpf/evenements.jsonl 2>/dev/null | grep -c "\"cle\": \"$1\""; }
# nombre de fichiers de <dossier> conformes à la liste de sommes <fichier.sha>
conformes() { [ -d "$1" ] || { echo 0; return; }; ( cd "$1" && sha256sum -c "$2" 2>/dev/null | grep -c ': OK$' ) || true; }
attendre_smb() { local i; for i in $(seq 1 30); do smb -c ls >/dev/null 2>&1 && return 0; sleep 0.5; done; return 1; }

# --- préparation : volume, partage, compte de test (mot de passe aléatoire, jamais affiché)
# 0a (SMB-NEUF, 20/12) : init comme sur une machine NEUVE, dossiers de Samba absents (avant le correctif : testparm
# refusait la configuration et init s'arrêtait, « init ratee » à chaque première installation)
systemctl stop ianpf-sauvegardes-smb.service 2>/dev/null || $S smb arreter >/dev/null 2>&1 || true
NEUF=avant-essai-$(date +%s)
for d in /run/ianpf-smb-sauvegardes /var/lib/ianpf/smb-sauvegardes; do [ -e "$d" ] && mv "$d" "$d.$NEUF"; done
sortie0a=$($S init 2>&1); rc0a=$?
smb0a=$($S etat 2>/dev/null | sed -n 's/^smb=//p')
r 0a "Première installation : dossiers de Samba absents, puis ianpf-sauvegardes init" "init réussi, partage démarré" "code $rc0a ; smb=${smb0a:-?} ; $(printf '%s' "$sortie0a" | grep -m1 -iE 'refus|échou|ratee' || echo 'aucune erreur')" $([ "$rc0a" = 0 ] && [ "$smb0a" = actif ]; echo $?)
rm -rf "/run/ianpf-smb-sauvegardes.$NEUF" "/var/lib/ianpf/smb-sauvegardes.$NEUF"
[ "$rc0a" = 0 ] || { echo "ianpf-sauvegardes init a échoué"; exit 1; }
MDP=$(head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24)
$S mdp <<<"$MDP" || { echo "mot de passe du partage non posé"; exit 1; }
( umask 077; printf 'username = ianpf-sauvegarde\npassword = %s\ndomain = WORKGROUP\n' "$MDP" > "$TMPD/auth" )
$S smb demarrer
a=$(attendre_smb; echo $?)
r 0 "Partage SMB de la box joignable depuis le PC (port 445, intérieur)" "joignable" "$([ $a = 0 ] && echo joignable || echo injoignable — voir docs/INTEGRATION-sauvegardes.md, pare-feu)" $a
smb -c "deltree $DOS" >/dev/null
# le chiffrement se mesure sur le fil : après l'ouverture de session (toujours en clair en SMB 3),
# tout doit circuler dans des trames chiffrées (en-tête 0xFD « SMB »), même si le client ne l'a pas demandé
ip netns exec rp-box timeout 8 tcpdump -i "$PONT" -w "$TMPD/smb.pcap" -s 200 tcp port 445 >/dev/null 2>&1 </dev/null &
TD=$!; sleep 1
$PC smbclient "$PARTAGE" -A "$TMPD/auth" -m SMB3 --option='client smb encrypt=off' -c ls >/dev/null 2>&1
wait $TD 2>/dev/null
read clair chiffre < <(python3 -c "import sys;d=open(sys.argv[1],'rb').read();print(d.count(b'\xfeSMB'),d.count(b'\xfdSMB'))" "$TMPD/smb.pcap" 2>/dev/null || echo "0 0")
r 0b "Client SMB qui ne demande pas le chiffrement" "le serveur l'impose (seule l'ouverture de session en clair)" "$clair trame(s) en clair (ouverture), $chiffre chiffrée(s)" $([ "${chiffre:-0}" -gt 0 ] && [ "${clair:-99}" -le 8 ]; echo $?)
$S degeler >/dev/null 2>&1    # départ propre (aucun gel hérité d'un essai précédent)

# --- 1. le PC écrit 50 fichiers
mkdir -p "$TMPD/orig" "$TMPD/chiffre" "$TMPD/relu" "$TMPD/version"
for i in $(seq -w 1 $N); do head -c $(( (RANDOM % 60 + 4) * 1024 )) /dev/urandom > "$TMPD/orig/doc_$i.bin"; done
( cd "$TMPD/orig" && sha256sum doc_*.bin ) > "$TMPD/orig.sha"
smb -c "mkdir $DOS; cd $DOS; lcd $TMPD/orig; prompt off; mput doc_*.bin" > "$TMPD/j1"
n=$(conformes "$RACINE/donnees/$DOS" "$TMPD/orig.sha")
r 1 "Le PC écrit $N fichiers sur le partage de la box (SMB 3)" "$N fichiers identiques côté box" "$n/$N" $([ "$n" = $N ]; echo $?)

# --- 2. instantané
SNAP=$($S instantane 2>"$TMPD/j2" | tail -1)
ro=$(btrfs property get -ts "$RACINE/.instantanes/$SNAP" ro 2>/dev/null)
n=$(conformes "$RACINE/.instantanes/$SNAP/$DOS" "$TMPD/orig.sha")
r 2 "Instantané pris (ianpf-sauvegardes instantane)" "lecture seule, $N fichiers" "${SNAP:-aucun} ; ${ro:-?} ; $n/$N" $([ "$ro" = ro=true ] && [ "$n" = $N ]; echo $?)

# --- 3. « chiffrement » simulé depuis le PC, par SMB (isolement automatique coupé pour l'essai)
isolement non
for i in $(seq -w 1 $N); do head -c "$(stat -c %s "$TMPD/orig/doc_$i.bin")" /dev/urandom > "$TMPD/chiffre/doc_$i.bin"; done
( cd "$TMPD/chiffre" && sha256sum doc_*.bin ) > "$TMPD/chiffre.sha"
T0=$(date +%s)
smb -c "cd $DOS; lcd $TMPD/chiffre; prompt off; mput doc_*.bin" > "$TMPD/j3"
n=$(conformes "$RACINE/donnees/$DOS" "$TMPD/chiffre.sha"); n0=$(conformes "$RACINE/donnees/$DOS" "$TMPD/orig.sha")
r 3 "« Rançongiciel » simulé : le PC écrase les $N fichiers par des octets aléatoires (SMB)" "$N fichiers détruits" "$n/$N écrasés, $n0 intacts, en $(( $(date +%s) - T0 )) s" $([ "$n" = $N ] && [ "$n0" = 0 ]; echo $?)

# --- 4. le PC ne peut ni voir, ni modifier, ni effacer les instantanés
l=$(smb -c "ls; ls $DOS\\*; ls ..\\*; ls ..\\.instantanes\\*; ls \\.instantanes\\*; cd ..\\..\\..; ls")
printf '%s\n' "$l" > "$TMPD/j4a"
# seules les ENTRÉES de liste comptent (smbclient les indente de deux espaces) ; les messages
# d'erreur reprennent le chemin demandé et ne prouvent rien
vu=$(grep -cE '^  (\.instantanes|@GMT-)' "$TMPD/j4a")
r 4a "Le PC cherche les instantanés dans le partage (liste, « .. », chemins)" "invisibles" "$vu trouvé(s)" $([ "$vu" = 0 ]; echo $?)
G="\\$SNAP\\$DOS"
smb -c "put $TMPD/chiffre/doc_01.bin $G\\doc_01.bin; del $G\\doc_02.bin; rename $G\\doc_03.bin $G\\doc_03.locked; mkdir $G\\x; deltree $G; deltree \\$SNAP" > "$TMPD/j4"
n=$(conformes "$RACINE/.instantanes/$SNAP/$DOS" "$TMPD/orig.sha")
ro=$(btrfs property get -ts "$RACINE/.instantanes/$SNAP" ro 2>/dev/null)
fuite=$(find "$RACINE/donnees" -maxdepth 1 -name '@GMT-*' | wc -l)
codes=$(grep -o 'NT_STATUS_[A-Z_]*' "$TMPD/j4" | sort -u | head -3 | tr '\n' ' ')
r 4b "Le PC tente d'écrire, renommer, effacer dans l'instantané (chemin « Versions précédentes »)" "refusé, instantané intact" "$n/$N intacts, ${ro:-?} ; refus : ${codes:-aucun code}" $([ "$n" = $N ] && [ "$ro" = ro=true ] && [ "$fuite" = 0 ]; echo $?)
liste_avant=$($S liste | cut -f1 | tr '\n' ' ')
v=$(smb -c "allinfo $DOS\\doc_01.bin" | grep -c "$SNAP")
smb -c "get $G\\doc_01.bin $TMPD/version/doc_01.bin" >/dev/null
lu=$( [ -s "$TMPD/version/doc_01.bin" ] && [ "$(sha256sum < "$TMPD/version/doc_01.bin" | cut -d' ' -f1)" = "$(sha256sum < "$TMPD/orig/doc_01.bin" | cut -d' ' -f1)" ] && echo "lue, identique à l'origine" || echo "non lue")
r 4c "« Versions précédentes » présentées au PC" "visibles en lecture seule" "$v version(s) listée(s) ; $lu" $([ "$v" -ge 1 ]; echo $?)

# --- 5. restauration en une commande
T0=$(date +%s)
res=$($S restaurer "$SNAP" 2>&1)
AVANT=$(sed -n 's/^avant=//p' <<<"$res" | tail -1)
DUREE=$(( $(date +%s) - T0 ))
attendre_smb
n=$(conformes "$RACINE/donnees/$DOS" "$TMPD/orig.sha")
smb -c "cd $DOS; lcd $TMPD/relu; prompt off; mget doc_*.bin" >/dev/null
nb=$(conformes "$TMPD/relu" "$TMPD/orig.sha")
r 5 "Restauration en une commande (ianpf-sauvegardes restaurer $SNAP)" "$N fichiers identiques (SHA-256), relus par le PC" "box : $n/$N ; PC : $nb/$N ; ${DUREE} s" $([ "$n" = $N ] && [ "$nb" = $N ]; echo $?)

# --- 6. rien n'est perdu : l'état chiffré est gardé
marque=$($S liste | awk -F'\t' -v n="$AVANT" '$1==n{print $3}')
n=$(conformes "$RACINE/.instantanes/$AVANT/$DOS" "$TMPD/chiffre.sha")
r 6 "L'état chiffré est gardé dans un instantané (rien n'est perdu)" "instantané « avant restauration », $N fichiers chiffrés" "${AVANT:-aucun} (${marque:-sans marque}) ; $n/$N" $([ -n "$AVANT" ] && [ "$marque" = avant-restauration ] && [ "$n" = $N ]; echo $?)

# --- 7. journal : restauration tracée
j=$(tail -n 50 /var/lib/ianpf/evenements.jsonl 2>/dev/null | grep -c '"cle": "msg.sauvegarde_restauree"')
r 7 "Restauration tracée dans le journal" "événement msg.sauvegarde_restauree" "$j événement(s)" $([ "$j" -ge 1 ]; echo $?)

# --- 8. rançongiciel patient : un chiffrement massif GÈLE la purge
$S instantane >/dev/null 2>&1          # référence après la restauration (comparaison ignorée une fois)
isolement non
REN=""; for i in $(seq -w 1 10); do REN="$REN; rename doc_$i.bin doc_$i.bin.locked"; done
smb -c "cd $DOS; lcd $TMPD/chiffre; prompt off; mput doc_*.bin$REN" > "$TMPD/j8"
$S instantane >/dev/null 2>"$TMPD/j8b"
gel=$($S etat | sed -n 's/^gel=//p'); gn=$($S etat | sed -n 's/^gel_n=//p'); gt=$($S etat | sed -n 's/^gel_total=//p')
a8=$(nb_instantanes)
reglage SAUVEGARDE_TEST_MAINTENANT "$(( $(date +%s) + 400 * 86400 ))"   # même « dans un an » : rien ne doit partir
p8=$($S purger 2>&1 | head -1)
reglage SAUVEGARDE_TEST_MAINTENANT ""
b8=$(nb_instantanes); e8=$(dernier_evt msg.sauvegarde_gel)
r 8 "Chiffrement massif ($N fichiers réécrits, 10 renommés) puis purge datée à +1 an" "gel posé, alerte critique, purge n'efface rien" "gel : ${gel:-aucun} (${gn:-?}/${gt:-?} fichiers) ; instantanés $a8 → $b8 ; alerte : $e8 ; « $p8 »" $([ "$gel" = rancon ] && [ "$a8" = "$b8" ] && [ "$e8" -ge 1 ]; echo $?)
$S degeler >/dev/null; g=$($S etat | grep -c '^gel=')
r 8b "Bouton « J'ai vérifié, reprendre la purge » (ianpf-sauvegardes degeler)" "gel levé, tracé" "gel restant : $g ; événement : $(dernier_evt msg.sauvegarde_degel)" $([ "$g" = 0 ]; echo $?)

# --- 8c. rançongiciel LENT : chaque quart d'heure reste sous le seuil, le cumul sur 24 h le voit
L=$RACINE/donnees/preuve-lent; mkdir -p "$L"
for i in $(seq 1 2000); do echo "fichier $i" > "$L/f$i.txt"; done
sync; sleep 2   # écritures validées sur le disque avant l'instantané (sinon comptées deux fois)
$S instantane >/dev/null 2>&1; $S degeler >/dev/null 2>&1; $S instantane >/dev/null 2>&1   # référence propre
for i in $(seq 1 150); do head -c 64 /dev/urandom > "$L/f$i.txt"; done
sync; sleep 2
$S instantane >/dev/null 2>&1; g1=$($S etat | grep -c '^gel=')
for i in $(seq 151 300); do head -c 64 /dev/urandom > "$L/f$i.txt"; done
sync; sleep 2
$S instantane >/dev/null 2>&1; g2=$($S etat | sed -n 's/^gel=//p'); gn2=$($S etat | sed -n 's/^gel_n=//p')
r 8c "Chiffrement LENT : 150 fichiers sur 2 050 par instantané, deux fois" "1er : pas de gel ; 2e : gel (cumul 24 h)" "1er : $([ "$g1" = 0 ] && echo 'pas de gel' || echo gel) ; 2e : ${g2:-pas de gel} (${gn2:-?} fichiers)" $([ "$g1" = 0 ] && [ "$g2" = rancon ]; echo $?)
$S degeler >/dev/null 2>&1; rm -rf "$L"; $S instantane >/dev/null 2>&1; $S degeler >/dev/null 2>&1

# --- 9. horloge reculée : purge refusée
a9=$(nb_instantanes)
reglage SAUVEGARDE_TEST_MAINTENANT "$(( $(date +%s) - 3600 ))"
$S purger >/dev/null 2>&1; rc9=$?
reglage SAUVEGARDE_TEST_MAINTENANT ""
b9=$(nb_instantanes); g9=$($S etat | sed -n 's/^gel=//p'); e9=$(dernier_evt msg.sauvegarde_horloge_recul)
r 9 "Horloge reculée d'1 h (date simulée), puis purge" "purge refusée, alerte, rien effacé" "code $rc9 ; gel : ${g9:-aucun} ; instantanés $a9 → $b9 ; alerte : $e9" $([ "$rc9" = 3 ] && [ "$g9" = recul ] && [ "$a9" = "$b9" ] && [ "$e9" -ge 1 ]; echo $?)
$S degeler >/dev/null

# --- 10. « instantané maintenant » : au plus 1 par minute
sleep 61                               # le dernier instantané (essai 8) doit avoir plus d'une minute
$S instantane --manuel >/dev/null 2>&1; rc10a=$?
# l'instantané automatique du quart d'heure peut tomber juste avant : alors on réessaie une minute plus tard
if [ "$rc10a" = 3 ]; then sleep 61; $S instantane --manuel >/dev/null 2>&1; rc10a=$?; fi
$S instantane --manuel >/dev/null 2>&1; rc10=$?
r 10 "Deux « instantané maintenant » dans la même minute" "1er accepté, 2e refusé" "codes $rc10a puis $rc10" $([ "$rc10a" = 0 ] && [ "$rc10" = 3 ]; echo $?)

echo >> "$OUT"
echo "Instantanés avant l'essai 5 : $liste_avant" >> "$OUT"
echo >> "$OUT"; echo "**Bilan : $OK réussis, $KO échoués.** ($(date '+%d/%m/%Y %H:%M'))" >> "$OUT"
echo "Bilan : $OK réussis, $KO échoués. Tableau : $OUT"
# passage 8 (09/12) : code de sortie = échecs comptés (une série ne finit JAMAIS à 0 avec un essai en échec)
[ "${KO:-1}" = 0 ]
