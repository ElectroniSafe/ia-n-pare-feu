#!/bin/bash
# Essai local (sans banc, sans réseau) de la correction du passage 5 (09/12/2026) : suricata du PPA de l'OISF embarque
# /usr/bin/suricata-update ; le paquet Ubuntu suricata-update n'est plus demandé avec les dépôts des éditeurs, il est
# enlevé dans la même transaction s'il est présent, jamais --force-overwrite ; reprise d'un état partiel (dpkg --audit) ;
# mode distribution : suricata-update d'Ubuntu demandé (suricata d'Ubuntu ne fait que le recommander).
# Usage : bash banc/essai-suricata-ppa.sh
# Licence : GPL-3.0-or-later
set -u
SRC=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK   $1"; else ko=$((ko+1)); echo "ECHEC $1"; fi; }
sed 's/\r$//' "$SRC/install.sh" > "$T/install.sh"; I=$T/install.sh
code() { grep -vE '^[[:space:]]*#' "$I"; }

! code | grep -q -- '--force-overwrite'; v "install.sh : jamais --force-overwrite" $?
awk '/^Package: suricata$/{getline; if ($0 ~ /ppa.launchpadcontent.net/) f=1} END{exit !f}' "$I"
v "épinglage PPA : « Package: suricata » seul (plus de suricata-update)" $?
! grep -q '^Package: suricata suricata-update' "$I"; v "épinglage : ancienne ligne suricata suricata-update absente" $?
# aucune liste apt_sans_ubuntu ne nomme suricata-update en dur (seulement par variable)
! code | awk '/apt_sans_ubuntu (obligatoire|facultatif)/{l=1} l{print} !/\\$/{l=0}' | grep -qE '(^|[[:space:]])suricata-update([[:space:]]|$)'
v "listes de paquets : suricata-update jamais en dur (variables SURI_RETRAIT / SURI_MAJ_PAQUET)" $?
l_rep=$(grep -n '^if \[ -n "$(dpkg --audit' "$I" | cut -d: -f1); l_dep=$(grep -n '^depots_editeurs || {' "$I" | cut -d: -f1)
v "reprise (dpkg --audit -> dpkg --configure) AVANT les dépôts et toute transaction APT" $([ -n "$l_rep" ] && [ "$l_rep" -lt "$l_dep" ]; echo $?)

# --- logique, avec faux dpkg / dpkg-query
mkdir -p "$T/fb"
cat > "$T/fb/dpkg-query" <<'EOF'
#!/bin/bash
p=${!#}; v=ETAT_${p//-/_}; printf '%s' "${!v:-unknown ok not-installed}"
EOF
cat > "$T/fb/dpkg" <<'EOF'
#!/bin/bash
[ "$1" = -S ] && { [ -n "${PROPRIO:-}" ] && echo "$PROPRIO: $2"; exit 0; }
EOF
chmod +x "$T/fb/"*
retrait() {   # bloc SURI_RETRAIT d'install.sh, joué tel quel
  sed -n '/^  SURI_RETRAIT=$/,/^  fi$/p' "$I" > "$T/bloc"
  env PATH="$T/fb:$PATH" SURI_PPA=$1 ETAT_suricata_update="$2" bash -c ". '$T/bloc' >/dev/null; echo \"\$SURI_RETRAIT\""
}
r=$(retrait oui "install ok installed"); v "PPA + suricata-update d'Ubuntu installé : enlevé dans la transaction (« $r »)" $([ "$r" = suricata-update- ]; echo $?)
r=$(retrait oui "install ok unpacked"); v "PPA + suricata-update déballé (état partiel) : enlevé aussi" $([ "$r" = suricata-update- ]; echo $?)
r=$(retrait oui "unknown ok not-installed"); v "PPA sans suricata-update : rien à enlever" $([ -z "$r" ]; echo $?)
r=$(retrait non "install ok installed"); v "distribution : suricata-update d'Ubuntu jamais enlevé" $([ -z "$r" ]; echo $?)
maj() {   # calcul de SURI_MAJ_PAQUET d'install.sh
  grep -E '^SURI_MAJ_PAQUET=|^if \[ "\$SURI_PPA" = oui \] \|\| dpkg -S' "$I" > "$T/bloc2"
  env PATH="$T/fb:$PATH" SURI_PPA=$1 PROPRIO="$2" bash -c ". '$T/bloc2'; echo \"\$SURI_MAJ_PAQUET\""
}
r=$(maj non ""); v "distribution seule : suricata-update d'Ubuntu demandé" $([ "$r" = suricata-update ]; echo $?)
r=$(maj oui ""); v "PPA : suricata-update non demandé (embarqué)" $([ -z "$r" ]; echo $?)
r=$(maj non suricata); v "distribution mais suricata du PPA déjà en place : pas de conflit recréé" $([ -z "$r" ]; echo $?)
grep -q "dpkg -S /usr/bin/suricata-update 2>/dev/null | grep -q '^suricata:'; then" "$I" && grep -q "n'appartient pas au paquet suricata du PPA" "$I"
v "contrôle après installation : /usr/bin/suricata-update appartient au paquet suricata (sinon ARRÊT)" $?
grep -q 'command -v suricata-update' "$SRC/bin/ianpf-signatures"
v "ianpf-signatures : suricata-update trouvé par le PATH (/usr/bin, embarqué ou paquet à part)" $?
echo "== essai-suricata-ppa : $ok OK, $ko échec(s)"
[ $ko = 0 ]
