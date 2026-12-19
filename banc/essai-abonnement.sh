#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE de la page « Abonnement » (ABO, 11/12/2026).
# Démarre un FAUX portail (banc/faux-portail-abonnement.py, HTTPS sur 127.0.0.1, certificat d'essai jetable, clé de
# signature Ed25519 jetable), détaché, puis joue banc/essai-abonnement.py contre lui. Root : le tout dans un espace
# réseau vide (unshare -n, seul « lo ») : AUCUNE route vers le vrai portail ni vers Stripe, même en cas d'erreur.
# Sans root : sur le 127.0.0.1 de la machine (l'essai vérifie qu'aucun autre nom n'est résolu).
#   bash banc/essai-abonnement.sh        (Linux / WSL ; python3 + python3-cryptography + openssl)
# Nettoyage P19 : piège EXIT/INT/TERM (banc/nettoyage-essai.sh), serveur détaché, aucun orphelin.
# Code de sortie 0 = tout passe ; 77 = non joué (outil manquant).
# Licence : GPL-3.0-or-later
set -u
ICI=$(cd "$(dirname "$0")/.." && pwd)
if [ "${1:-}" != "--dans-espace" ] && [ "$(id -u)" = 0 ] && command -v unshare >/dev/null 2>&1 && unshare -n true 2>/dev/null; then
  exec unshare -n bash "$0" --dans-espace
fi
[ "${1:-}" = "--dans-espace" ] && { ip link set lo up 2>/dev/null || true; }
PY=$(command -v python3 || command -v python)
command -v openssl >/dev/null 2>&1 || { echo "SAUTÉ (openssl absent) : essai non joué"; exit 77; }
"$PY" -c 'import cryptography' 2>/dev/null || { echo "SAUTÉ (python3-cryptography absent) : essai non joué"; exit 77; }
. "$ICI/banc/nettoyage-essai.sh"
ESSAI_TMP=$(mktemp -d)
essai_pieger 'rm -rf -- "$ESSAI_TMP"'
F=$ESSAI_TMP/faux
mkdir -p "$F"
# certificat d'essai (127.0.0.1) et clé de signature de l'« éditeur », jetables, jamais livrés
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=127.0.0.1" \
  -addext "subjectAltName=IP:127.0.0.1" -keyout "$F/cle-tls.pem" -out "$F/cert.pem" >/dev/null 2>&1 \
  || { echo "ECHEC certificat d'essai"; exit 1; }
# ABO2 : la clé de signature d'essai est tirée À LA VOLÉE par le faux portail (--generer) ; seule la publique sort
"$PY" -I "$ICI/banc/faux-portail-abonnement.py" "$F" "$F/cert.pem" "$F/cle-tls.pem" --generer </dev/null >"$F/serveur.log" 2>&1 &
for _ in $(seq 1 100); do [ -s "$F/port" ] && break; sleep 0.1; done
[ -s "$F/port" ] || { echo "ECHEC faux portail non démarré : $(tail -3 "$F/serveur.log")"; exit 1; }
[ -s "$F/signature.pub" ] && ! grep -q PRIVATE "$F/signature.pub" || { echo "ECHEC clé publique de signature d'essai absente"; exit 1; }
"$PY" -I "$ICI/banc/essai-abonnement.py" "$(cat "$F/port")" "$F" "$F/cert.pem" "$F/signature.pub" </dev/null; rc=$?
exit "$rc"
