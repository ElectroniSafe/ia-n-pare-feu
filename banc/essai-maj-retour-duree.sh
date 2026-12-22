#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (sans root, sans réseau) : durée du retour automatique d'une mise à jour
# (PREUVE-MAJ, 10/12/2026 : P8 à 103 s et P10e à 101 s pour une limite de 90 s).
# Décomposition relevée au journal du banc (P8, retour vers 0.4.0) :
#   ~6 s   vérification, bascule, adaptation (daemon-reload 1,4 s)
#   ~24 s  redémarrage des services de la version cassée (bloqué par Unbound : chargement de la zone des menaces)
#   ~13 s  contrôle de santé : l'agent cassé avait DÉJÀ planté 4 fois pendant ces 24 s, mais la base du compteur était
#          relue après le redémarrage -> 2 plantages de plus attendus                       <- défaut 1 (ianpf-maj)
#   ~38 s  redémarrage de l'ancienne version : Unbound tué au bout de 13 s par ianpf-inspection-garde (« ! is-active »
#          vrai pendant un démarrage) puis rechargé 24 s                                     <- défaut 2 (garde DNS)
#   ~22 s  contrôle de santé de l'ancienne version (20 s de stabilité exigés)
# Cas vérifiés, sur le VRAI code (fonctions extraites de bin/ianpf-maj et bloc 5 de bin/ianpf-inspection-garde),
# systemctl simulé :
#   M1. version cassée dont un service a planté 4 fois PENDANT le redémarrage : santé en échec IMMÉDIAT
#       (« redémarre en boucle »), sans attendre de nouveaux plantages ;
#   M2. version saine dont le compteur d'AVANT (anciens plantages) est remis à zéro par le redémarrage : santé OK ;
#   M3. contrôle sans redémarrage préalable (reprise au démarrage) : base relue comme avant (pas de faux échec) ;
#   M4. systemd trop ancien (< 236, compteur non remis à zéro) : base relue comme avant ;
#   D1. DNS inchangé entre les deux versions : Unbound NON redémarré (25 s sans DNS évitées) ; D2/D3 modèle ou unité
#       changés : redémarré ;
#   G1. Unbound en DÉMARRAGE (activating) : la garde ne l'arrête pas, ne le relance pas, n'alerte pas ;
#   G2. Unbound arrêté (inactive / failed) : « start » (jamais « restart ») et alerte ;
#   G3. Unbound qui retombe en boucle (auto-restart) : alerte, sans le tuer.
# L'ancien code échoue à M1 (attente jusqu'au budget) et à G1 (« restart » d'un Unbound en démarrage).
#   bash banc/essai-maj-retour-duree.sh
# Licence : GPL-3.0-or-later
set -u
ICI=$(cd "$(dirname "$0")" && pwd); RACINE=${IANPF_ESSAI_RACINE:-$(dirname "$ICI")}
T=$(mktemp -d); ESSAI_TMP=$T
. "$(dirname "$0")/nettoyage-essai.sh"; essai_pieger 'rm -rf "$T"'   # P19 : EXIT, INT, TERM ; descendants tués
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok + 1)); echo "OK    $1"; else ko=$((ko + 1)); echo "ECHEC $1 ${3:+— $3}"; fi; }

# ---------------------------------------------------------------- faux systemctl
mkdir -p "$T/bin" "$T/f"
cat > "$T/bin/systemctl" <<EOF
#!/bin/bash
F=$T/f
echo "\$*" >> \$F/appels
[ "\$1" = -q ] && shift   # « systemctl -q is-active … » : option avant la commande
case "\$1" in
  --version) echo "systemd \$(cat \$F/version 2>/dev/null || echo 255) (essai)" ;;
  restart|start) shift   # départ demandé : nouvelle exécution ; NRestarts remis à zéro (sauf systemd 235 simulé)
           [ -f \$F/restart-sans-effet ] && exit 0   # redémarrage demandé resté sans effet (unité qui ne repart pas)
           for u in "\$@"; do echo "x\$(cat "\$F/inv.\$u" 2>/dev/null)" > "\$F/inv.\$u"
             [ "\$(cat \$F/version 2>/dev/null)" = 235 ] || echo 0 > "\$F/n.\$u"; done
           [ -f \$F/plantages-pendant ] && cp \$F/plantages-pendant "\$F/n.ianpf-agent.service" ; exit 0 ;;
  show) if [ "\$2" = -p ] && [ "\$4" = --value ]; then p=\$3; shift 4
          for u in "\$@"; do case \$p in NRestarts) cat "\$F/n.\$u" 2>/dev/null || echo 0 ;;
                                            InvocationID) cat "\$F/inv.\$u" 2>/dev/null || echo i0 ;;
                                            LastTriggerUSecMonotonic) cat "\$F/trig.\$u" 2>/dev/null || echo 0 ;;
                                            Result) cat "\$F/result" 2>/dev/null || echo success ;;
                                            ExecMainStatus) cat "\$F/code" 2>/dev/null || echo 0 ;; esac; done
        else cat \$F/show 2>/dev/null; fi ;;
  is-enabled) exit 0 ;;
  cat) cat \$F/unite 2>/dev/null ;;
  is-active) grep -qx 'ActiveState=active' \$F/show 2>/dev/null ;;
  *) exit 0 ;;
esac
EOF
chmod 755 "$T/bin/systemctl"
export PATH="$T/bin:$PATH"
# FENÊTRE ET REDÉMARRAGES : gardien réel (bin/ianpf-maj-fenetre), verrous de dpkg simulés dans $T
export PY=python3 IANPF_MAJ_FENETRE=$RACINE/bin/ianpf-maj-fenetre IANPF_DPKG_VERROUS="$T/lock-frontend:$T/lock"
echo "1000.00 3000.00" > "$T/uptime"; export IANPF_UPTIME=$T/uptime   # horloge monotone simulée : 1000 s

# ---------------------------------------------------------------- fonctions de ianpf-maj (vrai code)
MAJ=$RACINE/bin/ianpf-maj
tr -d '\r' < "$MAJ" | awk '/^REDEMARRE=0$/ || /^redemarrer\(\) \{/ {f=1} /^sante\(\) \{/ {g=1} f || g {print} g && /^}$/ {exit}' > "$T/maj.sh"
grep -q '^sante() {' "$T/maj.sh" && grep -q '^plantages() {' "$T/maj.sh"; v "fonctions redemarrer / sante extraites de bin/ianpf-maj" $?
# contrôle instantané simulé : « service non actif » tant que le fichier « malade » existe
cat >> "$T/maj.sh" <<EOF
controle_unique() {   # crochet : « plante » au N-ième contrôle (fichier crochet = « N auto|demande »)
  local c; c=\$(( \$(cat $T/f/appels-controle 2>/dev/null || echo 0) + 1 )); echo \$c > $T/f/appels-controle
  if [ -f $T/f/crochet ] && [ "\$(cut -d' ' -f1 $T/f/crochet)" = "\$c" ]; then
    echo "y\$(cat $T/f/inv.ianpf-agent.service 2>/dev/null)" > $T/f/inv.ianpf-agent.service
    [ "\$(cut -d' ' -f2 $T/f/crochet)" = auto ] && echo \$(( \$(cat $T/f/n.ianpf-agent.service 2>/dev/null || echo 0) + 1 )) > $T/f/n.ianpf-agent.service
  fi
  [ -f $T/f/echoue ] && { echo "service ianpf-agent.service non actif (ActiveState=failed)"; return 0; }
  [ -f $T/f/malade ] && echo "service ianpf-agent.service non actif (ActiveState=activating)"; return 0; }
EOF
lancer_sante() {   # <redemarrer avant : 0|1> -> « rc secondes raison »
  ( DELAI_SANTE=${DELAI_ESSAI:-8} STABLE=2 UNITES="ianpf-agent.service ianpf-unbound.service"; REDEMARRE=0
    DELAI_SANTE_MAX=${MAX_ESSAI:-${DELAI_ESSAI:-8}}   # sans MAX_ESSAI : budget fixe (essais d'avant le 22/12)
    export IANPF_MAJ_MARQUES=$T/marques
    . "$T/maj.sh"
    [ "$1" = 1 ] && redemarrer
    [ "$1" = perimee ] && { photo_unites; mkdir -p $T/marques; echo $(( $(date +%s) - 200 )) > $T/marques/ianpf-agent.service
                            systemctl restart ianpf-agent.service; REDEMARRE=1; }
    d=$SECONDS; sante "$d"; rc=$?; fenetre_fermer 2>/dev/null; echo "$rc $((SECONDS - d)) ${RAISON_SANTE:-}" )
}
raz() { rm -f "$T/f/"* "$T/marques/"*; }

# M1 : version cassée, 4 plantages pendant le redémarrage, plus aucun ensuite pendant le contrôle
raz; touch "$T/f/malade"; echo 4 > "$T/f/plantages-pendant"
r=$(lancer_sante 1); set -- $r
# 17/12/2026 : « immédiat » compté en CONTRÔLES faits (au plus 1), plus en secondes écoulées (fragile sous charge :
# SECONDS franchit une seconde même pour 10 ms) ; l'ancien code attendait le budget, soit 4 contrôles ou plus.
nc=$(cat "$T/f/appels-controle" 2>/dev/null || echo 0)
[ "$1" = 1 ] && [ "$nc" -le 1 ] && [[ $r == *"planté"*"4 fois"*"ianpf-agent"* ]]; v "M1 version cassée (4 plantages pendant le redémarrage) : échec IMMÉDIAT (au 1er contrôle), 4 plantages comptés" $? "$r ; contrôles=$nc"

# M1b (Z-B9, vérification de c287570) : le cas qui motive l'échec immédiat : budget NUL (premier relevé déjà hors budget,
# machine très chargée) : les 4 plantages pendant le redémarrage sont quand même jugés et nommés
raz; touch "$T/f/malade"; echo 4 > "$T/f/plantages-pendant"
r=$(DELAI_ESSAI=0 lancer_sante 1); set -- $r
[ "$1" = 1 ] && [[ $r == *"planté"*"4 fois"*"ianpf-agent"* ]]; v "M1b budget nul : échec avec la cause exacte (4 plantages pendant le redémarrage)" $? "$r"

# M2 : version saine, 7 plantages AVANT (ancienne version), compteur remis à zéro par le redémarrage
raz; echo 7 > "$T/f/n.ianpf-agent.service"
r=$(lancer_sante 1); set -- $r
[ "$1" = 0 ]; v "M2 version saine, anciens plantages effacés par le redémarrage : santé OK" $? "$r"

# M3 : contrôle sans redémarrage préalable (reprise au démarrage) : 5 anciens plantages, service sain
raz; echo 5 > "$T/f/n.ianpf-agent.service"
r=$(lancer_sante 0); set -- $r
[ "$1" = 0 ]; v "M3 contrôle sans redémarrage : base relue, pas de faux « en boucle »" $? "$r"

# M4 : systemd 235 (compteur non remis à zéro) : 7 anciens plantages conservés, service sain
raz; echo 235 > "$T/f/version"
echo 7 > "$T/f/n.ianpf-agent.service"
r=$(lancer_sante 1); set -- $r
[ "$1" = 0 ]; v "M4 systemd < 236 (compteur gardé) : base relue après le redémarrage, pas de faux échec" $? "$r"

# A1-A3 (22/12/2026) : service qui DÉMARRE encore (activating, Suricata qui charge ses règles sur une box lente) : le
# budget suit jusqu'au plafond ; un service en ÉCHEC (failed) n'a aucune prolongation
raz; touch "$T/f/malade"; ( sleep 6; rm -f "$T/f/malade" ) &
r=$(DELAI_ESSAI=3 MAX_ESSAI=30 lancer_sante 0); set -- $r; wait
[ "$1" = 0 ] && [ "$2" -ge 6 ] && [ "$2" -lt 20 ]
v "A1 service encore en démarrage 6 s (budget 3 s, plafond 30 s) : attendu, puis sain : AUCUN retour arrière" $? "$r"
raz; touch "$T/f/malade"
r=$(DELAI_ESSAI=3 MAX_ESSAI=10 lancer_sante 0); set -- $r
[ "$1" = 1 ] && [ "$2" -ge 9 ] && [ "$2" -le 14 ] && [[ $r == *activating* ]]
v "A2 service qui ne finit jamais de démarrer : retour arrière au PLAFOND (10 s), cause nommée" $? "$r"
raz; touch "$T/f/echoue"
r=$(DELAI_ESSAI=3 MAX_ESSAI=30 lancer_sante 0); set -- $r
[ "$1" = 1 ] && [ "$2" -le 6 ] && [[ $r == *failed* ]]
v "A3 service en ÉCHEC (failed) : aucune prolongation, retour arrière au budget normal (3 s)" $? "$r"
raz

# S1-S4 (23/12/2026) : VRAI controle_unique : Suricata « active » (Type=simple) mais moteur pas encore à l'écoute de
# toutes ses files NFQUEUE = « en démarrage » (activating), jamais « sain »
tr -d '\r' < "$MAJ" | awk '/^controle_unique\(\) \{/ {f=1} f {print} f && /^}$/ {exit}' > "$T/cu.sh"
mkdir -p "$T/bin2" "$T/etat"
printf '#!/bin/sh\necho 200\n' > "$T/bin2/curl"; printf '#!/bin/sh\nexit 0\n' > "$T/bin2/nft"; printf '#!/bin/sh\necho 2\n' > "$T/bin2/files"
chmod 755 "$T/bin2/curl" "$T/bin2/nft" "$T/bin2/files"
cu() {   # <unités> -> sortie du vrai controle_unique
  ( PATH="$T/bin2:$PATH"; UNITES=$1; IANPF_NFQUEUE=$T/q IANPF_SURICATA_FILES=$T/bin2/files IANPF_ETAT_DIR=$T/etat
    reglage() { :; }; . "$T/cu.sh"; controle_unique )
}
printf 'ActiveState=active\nConditionResult=yes\n' > "$T/f/show"
printf '    0   2814     0 2 65531     0     0       18  1\n    1 3264455203     0 2 65531     0     0       16  1\n' > "$T/q"
r=$(cu "ianpf-suricata.service"); [ -s "$T/cu.sh" ] && [ -z "$r" ]
v "S1 Suricata à l'écoute de ses 2 files NFQUEUE : contrôle sain" $? "$r"
: > "$T/q"; r=$(cu "ianpf-suricata.service")
[[ $r == *activating*"0 file(s) NFQUEUE sur 2"* ]]; v "S2 Suricata « active » mais aucune file lue (règles en chargement) : « en démarrage », pas sain" $? "$r"
printf '    0   2814     0 2 65531     0     0       18  1\n' > "$T/q"; r=$(cu "ianpf-suricata.service")
[[ $r == *activating*"1 file(s) NFQUEUE sur 2"* ]]; v "S3 une seule file sur 2 lue : « en démarrage »" $? "$r"
: > "$T/q"; r=$(cu "ianpf-agent.service")
[ -z "$r" ]; v "S4 Suricata hors des unités contrôlées (détection non installée) : files non exigées" $? "$r"
rm -f "$T/f/show" "$T/q"; raz

# P1-P5 (QUATRE POINTS, 10/12/2026) : le compteur ne masque rien ; seul le redémarrage demandé ET marqué est exclu
raz; echo "2 auto" > "$T/f/crochet"
r=$(lancer_sante 1); set -- $r
[ "$1" = 1 ] && [[ $r == *"planté"*"1 fois"*"ianpf-agent"* ]]
v "P1 un service plante exprès PENDANT la mise à jour (sans marque, 1 seule fois) : compté, retour arrière" $? "$r"
raz; echo "2 demande" > "$T/f/crochet"
r=$(lancer_sante 1); set -- $r
[ "$1" = 1 ] && [[ $r == *"1 fois"* ]]
v "P2 service relancé par un « start » NON marqué (garde, plantage sans redémarrage automatique) : compté, retour arrière" $? "$r"
raz
r=$(lancer_sante 1); set -- $r
[ "$1" = 0 ] && [ -z "$(ls "$T/marques" 2>/dev/null)" ]
v "P3 redémarrage demandé ET marqué par ianpf-maj : non compté, marques consommées" $? "$r"
raz; touch "$T/f/restart-sans-effet"; echo "2 demande" > "$T/f/crochet"
r=$(lancer_sante 1); set -- $r
[ "$1" = 1 ]
v "P4 marque consommée au 1er relevé (redémarrage resté sans effet) : un départ PLUS TARD est compté" $? "$r"
raz
r=$(lancer_sante perimee); set -- $r
[ "$1" = 1 ] && [[ $r == *"ianpf-agent"* ]]
v "P5 marque PÉRIMÉE (200 s > MARQUE_VALIDITE) : le départ n'est pas excusé" $? "$r"
raz; echo 7 > "$T/f/n.ianpf-agent.service"; echo "2 auto" > "$T/f/crochet"
r=$(lancer_sante 1); set -- $r
[ "$1" = 1 ]
v "P6 marque valide : un redémarrage AUTOMATIQUE (NRestarts) compte quand même" $? "$r"

# P7 : cause exacte au journal (unité, résultat, code, heure)
raz; echo "2 auto" > "$T/f/crochet"; echo exit-code > "$T/f/result"; echo 3 > "$T/f/code"
r=$(lancer_sante 1)
[[ $r == *"ianpf-agent.service (résultat exit-code, code 3, relevé à "[0-9][0-9]:* ]]
v "P7 retour arrière : cause exacte dite (unité, résultat, code, heure)" $? "$r"

# F1-F5 (FENÊTRE ET REDÉMARRAGES, 10/12/2026) : rien ne redémarre de service pendant la fenêtre de contrôle
cat > "$T/uu.py" <<'EOF'
# unattended-upgrades simulé : prend le verrou de dpkg dès qu'il peut, note l'heure, puis relance un service
import fcntl, os, subprocess, sys, time
fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT)
while True:
    try:
        fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB); break
    except OSError:
        time.sleep(0.1)
open(sys.argv[2], "w").write(str(time.time_ns()))
subprocess.run(["systemctl", "restart", "ianpf-agent.service"])
EOF
raz; echo 1000000001 > "$T/f/trig.apt-daily-upgrade.timer"
r=$( ( DELAI_SANTE=8 STABLE=3 UNITES="ianpf-agent.service ianpf-unbound.service"; REDEMARRE=0
       export IANPF_MAJ_MARQUES=$T/marques; . "$T/maj.sh"
       redemarrer 2>/dev/null
       python3 -I "$T/uu.py" "$T/lock-frontend" "$T/f/uu" </dev/null >/dev/null 2>&1 & uu=$!
       d=$SECONDS; sante "$d"; rc=$?; echo "$(date +%s%N)" > "$T/f/ferme"; fenetre_fermer 2>/dev/null
       for _ in $(seq 1 50); do [ -s "$T/f/uu" ] && break; sleep 0.1; done; wait $uu
       echo "$rc ${RAISON_SANTE:-}" ) )
set -- $r
[ "$1" = 0 ] && [ -s "$T/f/uu" ] && [ "$(cat "$T/f/uu")" -ge "$(cat "$T/f/ferme")" ]
v "F1 unattended-upgrades (simulé) lancé pendant la fenêtre : retenu jusqu'à la fin, aucun faux retour arrière, reprend ensuite" $? "$r"
grep -q '^mask --runtime apt-daily-upgrade.service' "$T/f/appels" && grep -q '^unmask --runtime apt-daily-upgrade.service' "$T/f/appels" \
  && grep -q '^start --no-block apt-daily-upgrade.service' "$T/f/appels" && ! grep -q '^start --no-block apt-daily.service' "$T/f/appels"
v "F2 apt-daily-upgrade masqué pendant la fenêtre, démasqué après, relancé car sa minuterie a sonné pendant (apt-daily non)" $? "$(grep -E 'mask|start --no' "$T/f/appels" | tr '\n' ';')"
raz
# processus À PART (comme ianpf-maj) : le gardien surveille CE pid
IANPF_MAJ_MARQUES=$T/marques bash -c 'UNITES=""; . "$1/maj.sh"; fenetre_ouvrir 5 2>/dev/null; echo $FEN_PID > "$1/f/fen"; sleep 30' _ "$T" & p=$!
for _ in $(seq 1 50); do [ -s "$T/f/fen" ] && break; sleep 0.1; done
kill -9 $p; wait $p 2>/dev/null
libre=1; for _ in $(seq 1 40); do python3 -I -c 'import fcntl,os,sys; fcntl.lockf(os.open(sys.argv[1], os.O_RDWR), fcntl.LOCK_EX | fcntl.LOCK_NB)' "$T/lock-frontend" 2>/dev/null && { libre=0; break; }; sleep 0.1; done
[ "$libre" = 0 ] && grep -q '^unmask --runtime apt-daily.service' "$T/f/appels"
v "F3 ianpf-maj tué (kill -9) pendant la fenêtre : verrou de dpkg libéré et apt-daily démasqué quand même" $?
raz
python3 -I -c 'import fcntl,os,sys,time; fcntl.lockf(os.open(sys.argv[1], os.O_RDWR | os.O_CREAT), fcntl.LOCK_EX); open(sys.argv[2],"w").close(); time.sleep(6)' "$T/lock-frontend" "$T/f/pris" </dev/null >/dev/null 2>&1 & occ=$!
for _ in $(seq 1 50); do [ -e "$T/f/pris" ] && break; sleep 0.1; done
r=$( ( UNITES=""; . "$T/maj.sh"; if fenetre_ouvrir 1 2>/dev/null; then echo ouverte; else echo "refus $FEN_RAISON"; fi ) )
kill $occ 2>/dev/null; wait $occ 2>/dev/null
[[ $r == "refus dpkg occupé"* ]] && ! grep -q '^mask' "$T/f/appels" 2>/dev/null
v "F4 dpkg déjà au travail (verrou pris) : fenêtre refusée après l'attente bornée, rien masqué" $? "$r"
M=$(tr -d '\r' < "$MAJ")
grep -q 'fenetre_ouvrir 300 || { rm -rf -- "${VERSIONS:?}/$v"; refus "paquets du système en cours de mise à jour' <<<"$M" \
  && [ "$(grep -n 'fenetre_ouvrir 300' <<<"$M" | cut -d: -f1)" -lt "$(grep -n '^  basculer "$v"$' <<<"$M" | cut -d: -f1)" ] \
  && grep -q "^trap 'fenetre_fermer' EXIT" <<<"$M" && grep -q "trap 'fenetre_fermer; rm -rf \"\$TRAV\"' EXIT" <<<"$M" \
  && grep -q '^  fenetre_ouvrir 60 ||' <<<"$M"
v "F5 installation : fenêtre ouverte AVANT la bascule (sinon reportée) ; retour et reprise : ouverte par redemarrer ; close en sortie (trap)" $?

# D1-D3 (MESURES DNS) : Unbound relancé seulement si ce qu'il exécute change
VERSIONS=$T/versions
for x in A B; do mkdir -p $VERSIONS/$x/etc-modeles $VERSIONS/$x/bin $VERSIONS/$x/agent
  for f in etc-modeles/unbound-ianpf.conf bin/ianpf-unbound-conf bin/ianpf-rpz-valider bin/ianpf-dns-interception bin/ianpf-conf.sh agent/ianpf_reseau.py; do
    echo "contenu $f" > $VERSIONS/$x/$f; done; done
dns() {   # <A|B modifié : rien|modele|unite> -> « appels de restart ; n0 »
  ( UNITES="ianpf-agent.service ianpf-unbound.service"; REDEMARRE=0
    export IANPF_MAJ_MARQUES=$T/marques
    . "$T/maj.sh"
    echo "ExecStart=/usr/sbin/unbound" > $T/f/unite; echo "ActiveState=active" > $T/f/show
    h=$(empreinte_unite_dns)
    case $1 in modele) echo autre > $VERSIONS/B/etc-modeles/unbound-ianpf.conf ;; unite) echo "ExecStartPost=autre" >> $T/f/unite ;; esac
    SANS_DNS=0; dns_inchange A B "$h" && SANS_DNS=1
    export IANPF_MAJ_MARQUES=$T/marques
    redemarrer 2>/dev/null; fenetre_fermer 2>/dev/null; echo "$(grep '^restart' $T/f/appels | tr '\n' ' ');marques=$(ls $T/marques 2>/dev/null | tr '\n' ' ')" )
  echo "contenu etc-modeles/unbound-ianpf.conf" > $VERSIONS/B/etc-modeles/unbound-ianpf.conf
}
raz; echo 3 > "$T/f/n.ianpf-unbound.service"; r=$(dns rien)
[[ $r == "restart ianpf-agent.service ;marques=ianpf-agent.service " ]]; v "D1 DNS inchangé entre les versions : Unbound NON redémarré (ni marqué : ses plantages comptent)" $? "$r"
raz; r=$(dns modele)
[[ $r == *"ianpf-unbound.service"* ]]; v "D2 modèle de configuration Unbound différent : Unbound redémarré" $? "$r"
raz; r=$(dns unite)
[[ $r == *"ianpf-unbound.service"* ]]; v "D3 fichier d'unité d'Unbound réécrit par l'adaptation : Unbound redémarré" $? "$r"
grep -q 'SANS_DNS=0; dns_inchange "$cur" "$v" "$hdns" && SANS_DNS=1' <(tr -d '\r' < "$MAJ") \
  && grep -q 'SANS_DNS=0; dns_inchange "$v" "$cur" "$hdns" && SANS_DNS=1' <(tr -d '\r' < "$MAJ") \
  && grep -q 'SANS_DNS=0; dns_inchange "$cur" "$prev" "$hdns" && SANS_DNS=1' <(tr -d '\r' < "$MAJ")
v "D installation, retour automatique et retour manuel comparent avant de relancer Unbound" $?

# ---------------------------------------------------------------- bloc 5 de ianpf-inspection-garde (vrai code)
G=$RACINE/bin/ianpf-inspection-garde
{ echo 'une_fois() { return 0; }'
  echo "alerter() { echo \"ALERTE \$2 \$4\" >> $T/f/alertes; }"
  tr -d '\r' < "$G" | awk '/^# 5\. DNS filtrant/ {f=1} /^# 7\. / {f=0} f'
} > "$T/garde5.sh"
grep -q 'ianpf-unbound' "$T/garde5.sh"; v "bloc 5 (DNS filtrant) extrait de bin/ianpf-inspection-garde" $?
garde() { raz; printf '%s\n' "$@" > "$T/f/show"; ( set +e; . "$T/garde5.sh" ) >/dev/null 2>&1; }
appels() { cat "$T/f/appels" 2>/dev/null; }

garde "ActiveState=activating" "SubState=start" "InactiveExitTimestampMonotonic=990000000"
! appels | grep -qE '^(restart|stop|start|kill)' && [ ! -s "$T/f/alertes" ]
v "G1 Unbound en démarrage depuis 10 s (activating/start) : ni arrêt, ni relance, ni alerte" $? "$(appels | tr '\n' ';')"
# QUATRE POINTS (10/12/2026) : répit BORNÉ (DNS_DEMARRAGE_MAX = 120 s)
garde "ActiveState=activating" "SubState=start" "InactiveExitTimestampMonotonic=800000000"
! appels | grep -qE '^(restart|stop|kill)' && grep -q "ne finit pas de démarrer" "$T/f/alertes" 2>/dev/null
v "G4 Unbound toujours en démarrage au bout de 200 s (> 120 s) : alerte, sans le tuer" $? "$(appels | tr '\n' ';')"
garde "ActiveState=activating" "SubState=start" "InactiveExitTimestampMonotonic=0"
grep -q "ne finit pas de démarrer" "$T/f/alertes" 2>/dev/null
v "G5 Unbound en démarrage, heure de départ inconnue : pas de répit, alerte" $?
garde "ActiveState=failed" "SubState=failed"
appels | grep -q '^start ' && ! appels | grep -q '^restart' && grep -q msg.inspection_dns_arrete "$T/f/alertes" 2>/dev/null
v "G2 Unbound en échec (failed) : « start » (jamais « restart ») et alerte" $? "$(appels | tr '\n' ';')"
garde "ActiveState=inactive" "SubState=dead"
appels | grep -q '^start ' && ! appels | grep -q '^restart'
v "G2 Unbound arrêté (inactive) : « start »" $? "$(appels | tr '\n' ';')"
garde "ActiveState=activating" "SubState=auto-restart"
! appels | grep -qE '^(restart|stop|start )' && grep -q "en boucle" "$T/f/alertes" 2>/dev/null
v "G3 Unbound qui retombe en boucle (auto-restart) : alerte, sans le tuer" $? "$(appels | tr '\n' ';')"
garde "ActiveState=active" "SubState=running"
[ -z "$(appels | grep -E '^(restart|stop|start )')" ] && [ ! -s "$T/f/alertes" ]
v "G Unbound en service : rien" $?

echo "Bilan : $ok réussis, $ko échoués."
[ $ko = 0 ]
