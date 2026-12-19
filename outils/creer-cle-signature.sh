#!/bin/bash
# IA-N Pare-feu — création d'une paire de clés de signature des versions (CHEZ L'ÉDITEUR).
#   outils/creer-cle-signature.sh <dossier-hors-ligne> [principale|secours]
# Crée (rôle « principale ») :
#   <dossier>/cle-privee-versions.pem          clé privée Ed25519 CHIFFRÉE (PKCS#8, AES-256-CBC,
#                                              PBKDF2-HMAC-SHA512, 1 000 000 itérations)
#   <dossier>/cle-versions.pem                 clé publique -> /etc/ianpf/cle-versions.pem sur chaque box
# (rôle « secours ») :
#   <dossier>/cle-privee-versions-secours.pem
#   <dossier>/cle-versions-secours.pem         -> /etc/ianpf/cle-versions-secours.pem sur chaque box
#
# CLÉ DE SECOURS : créée le même jour, avec une AUTRE phrase de passe, rangée dans un AUTRE lieu
# (coffre, notaire). Les box acceptent les deux. Elle ne sert que si la principale est perdue ou
# compromise : on signe alors avec la secours une version qui livre une nouvelle clé principale.
#
# RAPPEL — une clé privée reste HORS LIGNE :
#   - sur un support amovible chiffré (deux copies, rangées dans deux lieux différents),
#   - jamais dans l'arbre du projet, jamais sur une box, un serveur, un courriel ou un nuage,
#   - branchée uniquement le temps de signer une version (outils/construire-version.sh).
#   Qui a cette clé ET sa phrase peut faire installer n'importe quel code sur toutes les box.
# La phrase de passe n'est jamais exportée ni passée en argument : openssl la lit sur son entrée standard.
# Licence : GPL-3.0-or-later
set -euo pipefail
umask 077
[ $# -ge 1 ] && [ $# -le 2 ] || { echo "usage : $0 <dossier-hors-ligne> [principale|secours]" >&2; exit 2; }
D=$1; ROLE=${2:-principale}
case "$ROLE" in
  principale) PRIV=cle-privee-versions.pem; PUB=cle-versions.pem; CIBLE=/etc/ianpf/cle-versions.pem ;;
  secours) PRIV=cle-privee-versions-secours.pem; PUB=cle-versions-secours.pem; CIBLE=/etc/ianpf/cle-versions-secours.pem ;;
  *) echo "rôle inconnu : $ROLE (principale ou secours)" >&2; exit 2 ;;
esac
RACINE=$(cd "$(dirname "$0")/.." && pwd -P)
PARENT=$(dirname "$D")
[ -d "$PARENT" ] || { echo "dossier parent introuvable : $PARENT" >&2; exit 1; }
DA=$(cd "$PARENT" && pwd -P)/$(basename "$D")
case "$DA/" in "$RACINE"/*) echo "REFUS : ce dossier est dans l'arbre du projet. Choisir un support hors ligne." >&2; exit 1;; esac
if git -C "$(dirname "$DA")" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "REFUS : ce dossier est dans un dépôt git. Choisir un support hors ligne." >&2; exit 1
fi
mkdir -p "$DA"
PRIV=$DA/$PRIV; PUB=$DA/$PUB
[ -e "$PRIV" ] && { echo "REFUS : $PRIV existe déjà (on n'écrase jamais une clé)." >&2; exit 1; }

P1=""; P2=""; TMP=""
trap 'P1=""; P2=""; unset P1 P2; [ -n "$TMP" ] && rm -f "$TMP"' EXIT
echo "Clé $ROLE : choisir une phrase de passe d'au moins 16 caractères$([ "$ROLE" = secours ] && echo ', DIFFÉRENTE de celle de la clé principale')."
read -r -s -p "Phrase de passe : " P1 < /dev/tty; echo
read -r -s -p "Répéter : " P2 < /dev/tty; echo
[ "$P1" = "$P2" ] || { echo "les deux saisies diffèrent" >&2; exit 1; }
[ ${#P1} -ge 16 ] || { echo "phrase trop courte (16 caractères au moins)" >&2; exit 1; }

# 1) clé générée directement chiffrée (jamais en clair sur le disque)
TMP=$(mktemp "$DA/.cle.XXXXXX")
openssl genpkey -algorithm ED25519 -aes-256-cbc -pass stdin -out "$TMP" < <(printf '%s\n' "$P1")
# 2) re-chiffrement PKCS#8 v2 durci : AES-256-CBC, PBKDF2-HMAC-SHA512, 1 000 000 itérations
openssl pkcs8 -topk8 -in "$TMP" -passin stdin -passout stdin \
  -v2 aes-256-cbc -v2prf hmacWithSHA512 -iter 1000000 -out "$PRIV" < <(printf '%s\n%s\n' "$P1" "$P1")
rm -f "$TMP"; TMP=""
openssl pkey -in "$PRIV" -passin stdin -pubout -out "$PUB" < <(printf '%s\n' "$P1")
P1=""; P2=""; unset P1 P2
chmod 600 "$PRIV"; chmod 644 "$PUB"
openssl asn1parse -in "$PRIV" | grep -q hmacWithSHA512 || { echo "chiffrement inattendu de la clé" >&2; exit 1; }
EMP=$(openssl pkey -pubin -in "$PUB" -outform DER | sha256sum | cut -c1-64)
cat <<EOF
Clé $ROLE créée :
  privée  : $PRIV   <- HORS LIGNE, chiffrée, jamais dans l'arbre du projet ni sur une box
  publique: $PUB    <- à copier sur chaque box : $CIBLE (root, 644)
Empreinte (à publier sur le site et à comparer avec la page « Mises à jour ») :
  SHA256:$EMP
Faites une deuxième copie de la clé privée sur un autre support chiffré, puis débranchez-les.
$([ "$ROLE" = principale ] && echo "Créez maintenant la clé de secours : $0 <autre-support> secours")
EOF
