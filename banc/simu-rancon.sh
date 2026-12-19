#!/bin/bash
# IA-N Pare-feu — simulation d'un rançongiciel sur le banc (aucun vrai logiciel malveillant).
# Depuis le PC du banc, on « chiffre » en masse les fichiers du partage du serveur
# du banc : renommage en .locked + contenu remplacé par des octets aléatoires,
# puis dépôt d'une note de rançon. Tout reste dans les réseaux virtuels du banc.
# Licence : GPL-3.0-or-later
set -u
grep -Eq '^MODE="?banc"?$' /etc/ianpf/ianpf.conf 2>/dev/null || { echo "Refusé : banc seulement (MODE=banc)." >&2; exit 1; }
N=${1:-120}
PART=/var/lib/ianpf-banc/banc-partage
W=$(mktemp -d)

# 1. le serveur du banc reçoit N « documents » de bureau (préparation, hors réseau)
rm -rf "$PART"; mkdir -p "$PART"; chmod 777 "$PART"
for i in $(seq -w 1 "$N"); do echo "Devis client $i — document de test" > "$PART/devis_$i.docx"; done
chown -R nobody: "$PART" 2>/dev/null

# 2. le PC « infecté » chiffre tout ce qu'il trouve sur le partage
for i in $(seq -w 1 "$N"); do head -c 16384 /dev/urandom > "$W/devis_$i.docx.locked"; done
printf 'Vos fichiers sont chiffrés (SIMULATION IANPF — rien de réel).\n' > "$W/README_DECRYPT.txt"
{
  echo "lcd $W"
  for i in $(seq -w 1 "$N"); do
    echo "rename devis_$i.docx devis_$i.docx.locked"
    echo "put devis_$i.docx.locked"
  done
  echo "put README_DECRYPT.txt"
} > "$W/cmd"
T0=$(date +%s.%N)
timeout 90 ip netns exec rp-pc smbclient -t 5 //10.99.0.30/partage -N -m SMB3 -c "$(tr '\n' ';' < "$W/cmd")" >"$W/out" 2>&1
RC=$?
T1=$(date +%s.%N)
CHIFFRES=$(ls "$PART" | grep -c '\.locked$')
INTACTS=$(ls "$PART" | grep -c '\.docx$')
echo "Simulation terminée (code $RC) en $(echo "$T1 - $T0" | bc) s : $CHIFFRES fichiers chiffrés, $INTACTS intacts sur $N."
tail -3 "$W/out"
rm -rf "$W"
