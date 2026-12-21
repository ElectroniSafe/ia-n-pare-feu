#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (porte) : P14B-ROUTEUR (10/12/2026). Ce jour-là, preuve-routeur a échoué
# (B1, B3, B4, G1, H2, I1, I2, J1) : la référence des listes du banc posait menaces-publiques.txt = 203.0.113.0/24, la
# plage du faux Internet du banc ROUTEUR (site 203.0.113.80, sonde 203.0.113.53) ; « ip daddr @menaces drop » jetait le
# trafic des zones AVANT l'inspection (Suricata d'essai de rt-box : 24 files liées, aucun paquet du site reçu).
#   M1  la plage de référence générée ne contient AUCUNE adresse écrite dans les scripts des bancs et des preuves
#       (banc-routeur.sh, preuve-routeur.sh, machines.sh, preuves.sh, faux-dns-banc.sh : site, sonde, accès wan, faux Internet du pont)
#   M2  « verifier » ÉCHOUE si les menaces en service touchent une adresse d'un banc (cas du 10/12/2026 : 203.0.113.0/24)
#   M3  « remettre » avec une référence ancienne (203.0.113.0/24) : mise de côté, régénérée, menaces hors des bancs
# Sur l'ancien listes-reference.sh : M1, M2 et M3 échouent.
# Licence : GPL-3.0-or-later
set -euo pipefail
ICI=$(cd "$(dirname "$0")" && pwd); S=$(dirname "$ICI")
LRS=${RM_LISTES_REFERENCE:-$ICI/listes-reference.sh}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
case "$T" in ""|/|/tmp) echo "dossier temporaire refusé : $T"; exit 2 ;; esac
ok=0; ko=0
v() { if [ "$1" = 0 ]; then ok=$((ok+1)); echo "OK    $2"; else ko=$((ko+1)); echo "ECHEC $2${3:+ — $3}"; fi; }
L=$T/l; mkdir -p "$L/var/suricata-regles" "$L/cache" "$L/preuve" "$L/src/regles"
printf 'alert tcp any any -> any any (sid:1;)\n' > "$L/src/regles/reference-et-open.rules"
mkdir -p "$T/vb" "$T/agent"; tr -d '\r' < "$S/agent/ianpf_variables.py" > "$T/agent/ianpf_variables.py"   # AA-M2 / p32g : le programme importe ianpf_variables (../agent)
tr -d '\r' < "$S/bin/ianpf-rpz-valider" > "$T/vb/valider"; printf '#!/bin/sh\nexec python3 -I %s/vb/valider "$@"\n' "$T" > "$T/valider.sh"; chmod +x "$T/valider.sh"
printf '#!/bin/sh\n[ "$1" = -q ] && shift\n[ "$1" = is-active ] && exit 3\nexit 0\n' > "$T/sc.sh"; chmod +x "$T/sc.sh"
tr -d '\r' < "$LRS" > "$T/lr.sh"
lr() { LR_N=5 LR_VAR=$L/var LR_SOURCES=$L/src LR_CACHE=$L/cache LR_PREUVE=$L/preuve LR_REFERENCE=$L/ref LR_VALIDER=$T/valider.sh \
  LR_SYSTEMCTL=$T/sc.sh LR_RECHARGER=/nonexistent IANPF_CHECKCONF=/nonexistent bash "$T/lr.sh" "$@"; }
# M1
set +e
lr generer > /dev/null 2>&1
adr=$(cat "$ICI"/banc-routeur.sh "$ICI"/preuve-routeur.sh "$ICI"/machines.sh "$ICI"/preuves.sh "$ICI"/faux-dns-banc.sh 2>/dev/null | tr -d '\r' \
      | grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' | sort -u)
m=$(python3 -I - "$L/ref/menaces-publiques.txt" $adr <<'PY'
import ipaddress, sys
nets = [ipaddress.ip_network(l.strip(), strict=False) for l in open(sys.argv[1]) if l.strip() and not l.startswith("#")]
def adresse(a):
    try:
        return ipaddress.ip_address(a)
    except ValueError:   # ex. 300.1.1.1 : adresse volontairement invalide d'un essai
        return None
touche = sorted({a for a in sys.argv[2:] for n in nets if adresse(a) is not None and adresse(a) in n})
print(" ".join(touche[:6]))
sys.exit(1 if touche or not nets else 0)
PY
); r=$?
v $r "M1 plage de référence ($(cat "$L/ref/menaces-publiques.txt" 2>/dev/null)) hors de toute adresse des bancs ($(wc -w <<<"$adr") adresses lues)" "touche : $m"
# M2
lr remettre > /dev/null 2>&1; echo "203.0.113.0/24" > "$L/var/menaces-publiques.txt"
( cd "$L/ref" && echo "203.0.113.0/24" > menaces-publiques.txt && sha256sum rpz-menaces.zone menaces-publiques.txt listes-maj > SHA256SUMS )
lr verifier > "$T/v2" 2>&1; r=$?
[ $r != 0 ] && grep -q 'ECHEC listes : menaces-publiques.txt touche une adresse des bancs' "$T/v2"
v $? "M2 menaces 203.0.113.0/24 (cas du 10/12/2026, même identiques à la référence) : vérification en ÉCHEC" "rc=$r $(grep ECHEC "$T/v2" | head -2 | tr '\n' ' ')"
# M3
lr remettre > "$T/v3" 2>&1; r=$?
[ $r = 0 ] && ls -d "$L"/ref.refusee.* >/dev/null 2>&1 && [ "$(cat "$L/var/menaces-publiques.txt")" = 198.19.254.0/24 ] \
  && ls "$L"/ref.refusee.*/menaces-publiques.txt >/dev/null 2>&1
v $? "M3 référence ancienne (203.0.113.0/24) : mise de côté, régénérée, menaces en service hors des bancs" "rc=$r $(grep ECHEC "$T/v3" | head -2 | tr '\n' ' ')"
echo "Bilan : $ok réussis, $ko échoués."
[ "$ko" = 0 ]
