#!/bin/bash
# IA-N Pare-feu — OUTIL de mesure (facultatif, AUCUN statut « à mesurer » : choix ElectroniSafe du 10/12/2026 : pas de mesure sur N100/N150, ce qui va vite sur le serveur-1 (2010) passe sur N97/N150) :
# pic mémoire et durée de la mise à jour des listes et signatures (LISTES-MÉMOIRE, 10/12/2026). Au banc (serveur-1,
# Dell R610, Xeon L5639 de 2010, 10/12/2026) : 722 Mo pour
# l'unité entière ; hors ligne, les listes seules (127 450 noms, traitement en flux) : ~50 Mo. Le reste vient très
# probablement de l'essai des règles ET Open (suricata -T) et de l'essai des signatures par freshclam : chaque étape
# est donc mesurée À PART, dans sa propre unité passagère (même espace réseau que ianpf-listes, sans MemoryMax).
#   sudo bash banc/mesure-listes-memoire.sh [fichier-résultat]   (défaut /var/lib/ianpf/mesure-listes-memoire.md)
# Résultat : tableau (étape, pic MemoryPeak, durée, code) + MemoryMax PROPOSÉ = plus grand pic x 1,5 (arrondi à 50 Mo),
# à reporter dans IANPF_LISTES_MEMOIRE_MAX (install.sh) si ElectroniSafe le décide.
# TÉLÉCHARGE depuis Internet (ET Open, ClamAV, HaGeZi, abuse.ch, Spamhaus) : refusé au banc (MODE=banc, pas d'Internet,
# garde) ; sur une box de production, mêmes sorties qu'une mise à jour nocturne.
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh 2>/dev/null && ianpf_charger_conf 2>/dev/null
[ "${MODE:-}" = banc ] && { echo "Refusé au banc : cette mesure télécharge depuis Internet (à jouer sur la machine visée)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
OUT=${1:-/var/lib/ianpf/mesure-listes-memoire.md}
NS=$(systemctl show -p NetworkNamespacePath --value ianpf-listes.service 2>/dev/null)
mo() { echo $(( ${1:-0} / 1048576 )); }
{ echo "# Mesure mémoire des listes ($(date '+%F %T'), $(nproc) cœurs, $(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo) Mo, $(. /etc/os-release; echo "$PRETTY_NAME"))"
  echo "Machine : $(tr -d '\0' < /sys/devices/virtual/dmi/id/product_name 2>/dev/null) — outil facultatif (référence : pic de 722 Mo mesuré au banc, serveur-1)"
  echo; echo "| Étape | Pic (Mo) | Durée (s) | Code |"; echo "|---|---|---|---|"; } > "$OUT"
pic_max=0
for e in "signatures-suricata:/opt/ianpf/bin/ianpf-signatures suricata" "signatures-clamav:/opt/ianpf/bin/ianpf-signatures clamav" \
         "listes:/opt/ianpf/bin/ianpf-listes"; do
  nom=${e%%:*}; cmd=${e#*:}; u=ianpf-mesure-memoire-$nom
  t0=$(date +%s)
  systemctl reset-failed "$u" 2>/dev/null
  # « systemd-run --wait » (systemd >= 255) imprime le bilan de l'unité, dont « Memory peak: 412.3M »
  r=$(systemd-run --wait --collect --unit="$u" ${NS:+-p NetworkNamespacePath=$NS} $cmd 2>&1 >/dev/null); rc=$?
  t1=$(date +%s)
  pic=$(python3 -I -c 'import re,sys
m = re.search(r"Memory peak: ([0-9.]+)([BKMGT])", sys.stdin.read())
print(int(float(m.group(1)) * 1024 ** "BKMGT".index(m.group(2))) if m else 0)' <<<"$r")
  echo "$r" | sed "s/^/  [$nom] /" >> "$OUT.journal"
  echo "| $nom | $(mo "$pic") | $((t1 - t0)) | $rc |" >> "$OUT"; echo "$nom : pic $(mo "$pic") Mo, $((t1 - t0)) s, code $rc"
  [ "$pic" -gt "$pic_max" ] && pic_max=$pic
done
p=$(( ( $(mo "$pic_max") * 3 / 2 + 49 ) / 50 * 50 ))
{ echo; echo "Plus grand pic : $(mo "$pic_max") Mo. MemoryMax proposé (x 1,5, arrondi à 50 Mo) : ${p}M (actuel : 1100M, provisoire)."; } >> "$OUT"
echo "MemoryMax proposé : ${p}M — résultat : $OUT"
