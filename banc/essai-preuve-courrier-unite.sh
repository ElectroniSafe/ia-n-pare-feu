#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (porte) : P14B-COURRIER (10/12/2026). Au passage 14 bis, preuve-courrier passait de
# 31/0 à 24/7 : l'unité de preuve, COPIE À LA MAIN de l'unité de production, n'avait pas « SupplementaryGroups=clamav » ;
# depuis que la socket de clamd est en 660 (groupe clamav), l'antivirus était injoignable, tout message « non_analyse »
# (aucun défi, aucun contact en boîte de réception). D12 comptait en plus « 4 fichiers en clair » à tort (code vide).
#   U1  l'unité de preuve est DÉRIVÉE de l'unité installée (banc/courrier-unite-preuve.py), plus de copie à la main
#   U2  unité dérivée de l'unité de production d'install.sh : TOUTES ses lignes de durcissement et d'accès y sont
#       (dont SupplementaryGroups=clamav), seuls nom / dossiers / environnement / [Install] changent
#   U3  jamais les dossiers de la production (/var/lib/ianpf-courrier, StateDirectory=ianpf-courrier) ; refus si
#       l'unité de production manque l'essentiel (groupe clamav compris)
#   U4  D12 avec un code VIDE : aucun faux « fichiers en clair » (0), mais échec explicite « aucun code »
#   U5  D12 voit bien une adresse ou un code en clair, dans N'IMPORTE QUEL fichier du service (sous-dossiers compris)
#   U6  install.sh recrée la socket de clamd si elle n'est pas en 660 (sinon 666 jusqu'au redémarrage)
# Sur les anciennes sources : U1, U2 (groupe clamav absent), U4 échouent.
#   bash banc/essai-preuve-courrier-unite.sh      (Linux / WSL ; aucun réseau, aucun root)
# Licence : GPL-3.0-or-later
set -euo pipefail
ICI=$(cd "$(dirname "$0")" && pwd)
RAC=$(dirname "$ICI")
P=${PCU_PREUVE:-$ICI/preuve-courrier.sh}
I=${PCU_INSTALL:-$RAC/install.sh}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
case "$T" in ""|/|/tmp) echo "dossier temporaire refusé : $T"; exit 2 ;; esac
OK=0; KO=0
v() { if [ "$2" = 0 ]; then OK=$((OK+1)); echo "OK    $1"; else KO=$((KO+1)); echo "ECHEC $1${3:+ — $3}"; fi; }
src=$(tr -d '\r' < "$P")

# U1
c=0; grep -q 'courrier-unite-preuve.py /etc/systemd/system/ianpf-courrier.service' <<<"$src" || c=1
grep -q '^cat > /run/systemd/system/\$UNITE.service <<' <<<"$src" && c=1
v "U1 unité de preuve dérivée de l'unité installée (plus de copie à la main)" $c

# U2 / U3 : unité de production telle qu'install.sh l'écrit au banc
# p32n1 (18/12) : awk lit install.sh lui-même ; avant, « tr | awk » : awk sorti tôt -> tr en « Broken pipe » (TUBE-FERMÉ
# de la porte, passage où SIGPIPE est ignoré)
awk '{sub(/\r$/, "")} /^cat > \$UNITS\/ianpf-courrier.service <<EOF/{f=1;next} f&&/^EOF$/{exit} f' "$I" \
  | sed -e 's#^\$DEP$#After=ianpf-banc.service#' -e 's#^\$NSOPT$#NetworkNamespacePath=/run/netns/rp-box#' \
        -e 's#\$AV_COURRIER#auto#' -e 's#\\\$#$#g' > "$T/prod.service"
c=0; [ -s "$T/prod.service" ] && grep -q '^ExecStart=' "$T/prod.service" || c=1
v "U2a unité de production trouvée dans install.sh" $c
c=0; python3 -I "$ICI/courrier-unite-preuve.py" "$T/prod.service" ianpf-courrier-preuve /var/lib/ianpf-courrier-preuve \
  "IANPF_COURRIER_DIR=/var/lib/ianpf-courrier-preuve" > "$T/preuve.service" 2>"$T/err" || c=1
manque=$(grep -E '^(User|Group|SupplementaryGroups|Protect|Restrict|Private|NoNewPrivileges|Capability|Ambient|SystemCall|Memory|Inaccessible|ReadOnly|ReadWrite|BindReadOnly|LoadCredential|UMask|LockPersonality|RemoveIPC|Type|Watchdog|NotifyAccess|NetworkNamespacePath|IPAddress|Tasks|ExecStart=)' "$T/prod.service" \
  | while IFS= read -r l; do grep -qxF -- "$l" "$T/preuve.service" || echo "$l"; done || true)
[ -z "$manque" ] || c=1
grep -qx 'SupplementaryGroups=clamav' "$T/preuve.service" || c=1
v "U2b durcissement et accès de la production TOUS repris (dont SupplementaryGroups=clamav)" $c "$(head -3 <<<"$manque") $(cat "$T/err")"
c=0; grep -qE '^(StateDirectory|RuntimeDirectory)=ianpf-courrier$|/var/lib/ianpf-courrier/|/run/ianpf-courrier/|^\[Install\]|^WantedBy=' "$T/preuve.service" && c=1
grep -qx 'StateDirectory=ianpf-courrier-preuve' "$T/preuve.service" || c=1
grep -v '^SupplementaryGroups=' "$T/prod.service" > "$T/prod-sans-groupe.service"
python3 -I "$ICI/courrier-unite-preuve.py" "$T/prod-sans-groupe.service" ianpf-courrier-preuve /var/lib/ianpf-courrier-preuve x >/dev/null 2>&1 && c=1
python3 -I "$ICI/courrier-unite-preuve.py" "$T/prod.service" ianpf-courrier /var/lib/ianpf-courrier x >/dev/null 2>&1 && c=1
v "U3 jamais les dossiers ni le nom de la production ; refus si l'unité de production perd le groupe clamav" $c

# U4 / U5 : bloc D12 réel de preuve-courrier.sh
d=$(grep -n '^motif=' <<<"$src" | head -1 | cut -d: -f1 || true)
f=$(grep -n '^r D12 ' <<<"$src" | head -1 | cut -d: -f1 || true)
if [ -z "$d" ] || [ -z "$f" ]; then
  d=$(grep -n '^fu=\$(grep' <<<"$src" | head -1 | cut -d: -f1 || true)
fi
[ -n "$d" ] && [ -n "$f" ] && sed -n "${d},${f}p" <<<"$src" > "$T/d12.sh" || : > "$T/d12.sh"
mkdir -p "$T/etat/resumes"
echo '{"liste": {"3f1a": {"source": "envoyes"}}}' > "$T/etat/defi.json"
echo '{"t": "2026-12-10T08:20:13", "domaine": "ex….test"}' > "$T/etat/journal.jsonl"
echo '{}' > "$T/etat/defi_attente.json"; echo '{"jour": "x"}' > "$T/etat/resumes/j.json"
jouer_d12() { ETAT=$T/etat CODE=$1 bash -c 'set -u; r() { echo "VERDICT $1 $5 ($4)"; }; . "$0"' "$T/d12.sh" 2>&1; }
s=$(jouer_d12 "")
c=0; grep -q '^VERDICT D12 1 (0 ' <<<"$s" || c=1
v "U4 code vide : 0 faux fichier en clair, échec explicite « aucun code »" $c "$s"
echo '{"adr": "jean.inconnu@expediteur-essai.test"}' > "$T/etat/resumes/fuite.json"
s1=$(jouer_d12 "QWERTY"); rm -f "$T/etat/resumes/fuite.json"
echo '{"x": "QWERTY"}' > "$T/etat/defi_attente.json"
s2=$(jouer_d12 "QWERTY"); echo '{}' > "$T/etat/defi_attente.json"
s3=$(jouer_d12 "QWERTY")
c=0; grep -q '^VERDICT D12 1 (1 ' <<<"$s1" && grep -q '^VERDICT D12 1 (1 ' <<<"$s2" && grep -q '^VERDICT D12 0 (0 ' <<<"$s3" || c=1
v "U5 adresse (sous-dossier) ou code en clair : vus ; rien en clair : réussi" $c "$s1 | $s2 | $s3"

# U6
ins=$(tr -d '\r' < "$I")
c=0; grep -q 'stat -c %a /run/clamav/clamd.ctl' <<<"$ins" && grep -q 'systemctl start clamav-daemon.socket clamav-daemon.service' <<<"$ins" || c=1
v "U6 install.sh recrée la socket de clamd quand elle n'est pas en 660" $c
echo "Bilan : $OK réussis, $KO échoués."
[ "$KO" = 0 ]
