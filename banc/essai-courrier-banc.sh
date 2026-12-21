#!/bin/bash
# P16-IMAP (10/12/2026) — essai HORS LIGNE (aucun réseau, aucun service : systemctl simulé).
# 10/12/2026 : série « installation » en rc=97, 1 paquet vers 142.251.168.109:993 (IMAP de la vraie boîte reliée au banc)
# jeté par la garde. Cause : le nettoyeur des boîtes (ianpf-courrier) tournait encore quand les gardes ont été posées ;
# sa session IMAP a été coupée en vol et un paquet tardif du flux a été jeté après la remise à zéro.
# Vérifie :
#   C1 install.sh --banc : ianpf-courrier jamais (re)démarré, même s'il n'était pas suspendu
#   C2 install.sh hors banc (production) : comportement inchangé (relancé s'il n'est pas suspendu)
#   C3 install.sh, nettoyeur suspendu par l'administrateur : laissé suspendu (banc et production)
#   C4 batterie.sh : le nettoyeur est arrêté AVANT toute garde (garde_poser, garde préventive, garde côté serveur)
#   C5 batterie.sh : l'arrêt attend TOUTES ses connexions (pas seulement « established »)
# Usage : bash banc/essai-courrier-banc.sh [racine des sources]   (rend 0 si tout passe, 1 sinon)
RACINE=${1:-$(cd "$(dirname "$0")/.." && pwd)}
T=$(mktemp -d); trap 'rm -f "$T"/*; rmdir "$T" 2>/dev/null' EXIT
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK      $1"; else ko=$((ko+1)); echo "ÉCHEC   $1 ${3:-}"; fi; }

# --- install.sh : boucle de démarrage des unités, extraite telle quelle
tr -d '\r' < "$RACINE/install.sh" | awk '/^for s in \$LISTE; do$/{f=1} f{print} f && /^done$/{exit}' > "$T/boucle.sh"
grep -q 'ianpf-courrier)' "$T/boucle.sh"; v "install.sh : boucle de démarrage des unités trouvée" $?
jouer() {   # $1 = MODE, $2 = COURRIER_SUSPENDU -> commandes systemctl dans $T/sc.log
  : > "$T/sc.log"
  ( systemctl() { echo "systemctl $*" >> "$T/sc.log"; return 0; }
    minuterie_sans_rattrapage() { :; }
    MODE=$1; COURRIER_SUSPENDU=$2; LISTE="ianpf-courrier"
    . "$T/boucle.sh" ) > "$T/sortie.txt" 2>&1
}
demarre() { grep -qE 'systemctl (re)?start .*ianpf-courrier' "$T/sc.log"; }
jouer banc non; demarre; [ $? = 1 ]; v "C1 install.sh --banc : ianpf-courrier ni démarré ni relancé" $? "($(tr '\n' ';' < "$T/sc.log"))"
grep -q 'enable ianpf-courrier' "$T/sc.log"; v "C1b install.sh --banc : ianpf-courrier activé (comme chez un client)" $?
jouer production non; demarre; v "C2 install.sh production : ianpf-courrier relancé (inchangé)" $? "($(tr '\n' ';' < "$T/sc.log"))"
jouer production oui; demarre; [ $? = 1 ]; v "C3 install.sh production, suspendu : laissé suspendu" $?
jouer banc oui; demarre; [ $? = 1 ]; v "C3b install.sh --banc, suspendu : laissé suspendu" $?

# --- batterie.sh : ordre arrêt du nettoyeur / gardes
B=$(tr -d '\r' < "$RACINE/banc/batterie.sh")
lc=$(grep -n '^  courrier_arreter; note' <<<"$B" | head -1 | cut -d: -f1)
lg=$(grep -n '^garde_poser$' <<<"$B" | head -1 | cut -d: -f1)
lp=$(grep -n 'bash banc/garde-preventive.sh poser' <<<"$B" | head -1 | cut -d: -f1)
lh=$(grep -n 'bash banc/garde-hote-produit.sh demarrer' <<<"$B" | head -1 | cut -d: -f1)
[ -n "$lc" ] && [ -n "$lg" ] && [ -n "$lp" ] && [ -n "$lh" ] && [ "$lc" -lt "$lg" ] && [ "$lc" -lt "$lp" ] && [ "$lc" -lt "$lh" ]
v "C4 batterie.sh : nettoyeur arrêté AVANT toute garde" $? "(arrêt=${lc:-absent} garde_poser=${lg:-?} préventive=${lp:-?} côté serveur=${lh:-?})"
awk '/^courrier_arreter\(\) \{/,/^\}/' <<<"$B" | grep -q 'ss -tnHe state connected'
v "C5 batterie.sh : arrêt du nettoyeur = attente de toutes ses connexions (state connected)" $?

echo "$ok réussi(s), $ko échec(s)"
[ "$ko" = 0 ]
