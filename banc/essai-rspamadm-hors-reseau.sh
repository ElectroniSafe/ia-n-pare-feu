#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE : P16Q (10/12/2026). « rspamadm configdump » (banc/essai-rspamd-sans-tiers.py,
# partie 2) ouvrait une connexion TCP vers le résolveur de l'hôte (127.0.0.53:53, lu dans /etc/resolv.conf avant la
# configuration) : 5 SYN jetés par la garde du banc, preuve-rejeu-courrier rc=97 au passage 16 quinquies.
# Un faux « rspamadm » placé en tête du PATH note l'espace réseau de CHAQUE appel :
#   R1  aucun appel dans l'espace réseau de l'essai (celui de l'hôte) ;
#   R2  en root (unshare possible) : la partie 2 est bien jouée (5 appels), chacun dans un espace réseau vide ;
#       hors root : partie 2 sautée, annoncée comme telle.
# Échoue sur l'ancien code (appels dans l'espace de l'hôte), réussit sur le nouveau. Rien n'est envoyé sur le réseau.
#   bash banc/essai-rspamadm-hors-reseau.sh        → code 0 si tout passe
# Licence : GPL-3.0-or-later
RACINE=$(cd "$(dirname "$0")/.." && pwd) || exit 2
T=$(mktemp -d /tmp/essai-rspamadm.XXXXXX) || exit 2
trap 'rm -rf "$T"' EXIT
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK    $1"; else ko=$((ko+1)); echo "ECHEC $1 ${3:+— $3}"; fi; }
mkdir -p "$T/bin"
cat > "$T/bin/rspamadm" <<'FAUX'
#!/bin/sh
# faux rspamadm : note l'espace réseau de l'appel, ne contacte rien
echo "$(readlink /proc/self/ns/net) $*" >> "$ESSAI_RSPAMADM_JOURNAL"
echo '{"enabled": false}'
FAUX
chmod 755 "$T/bin/rspamadm"
NS_HOTE=$(readlink /proc/self/ns/net)
: > "$T/appels"
ESSAI_RSPAMADM_JOURNAL="$T/appels" PATH="$T/bin:$PATH" python3 -B "$RACINE/banc/essai-rspamd-sans-tiers.py" > "$T/sortie" 2>&1
n=$(wc -l < "$T/appels"); hote=$(awk -v h="$NS_HOTE" '$1 == h' "$T/appels" | wc -l)   # comparaison exacte (« net:[…] » n'est pas un motif)
v "R1 aucun « rspamadm » lancé dans l'espace réseau de l'hôte (DNS 127.0.0.53 impossible)" "$([ "$hote" = 0 ]; echo $?)" "$hote appel(s) sur $n"
if [ "$(id -u)" = 0 ] && command -v unshare >/dev/null && unshare --net true 2>/dev/null; then
  v "R2 root : partie 2 jouée (5 configdump), toutes dans un espace réseau vide" "$([ "$n" = 5 ] && [ "$hote" = 0 ]; echo $?)" "appels=$n"
else
  v "R2 hors root : partie 2 sautée et annoncée" "$([ "$n" = 0 ] && grep -q 'partie 2 sautée' "$T/sortie"; echo $?)" "appels=$n"
fi
echo "$ok réussi(s), $ko échec(s)"
[ "$ko" = 0 ]
