#!/usr/bin/env bash
# IA-N Pare-feu — essai NAVIGATEUR RÉEL du code INSTALLÉ sur le banc, en une commande (exécution « B »).
# Étape OBLIGATOIRE de chaque réinstallation du banc et de la passe finale.
#
# Ce que fait le script (depuis le poste qui a Chrome / Edge, ex. Windows + Git Bash, ou Linux) :
#   1. sur le banc : copie de /opt/ianpf/{ui,agent,etc-modeles} dans un dossier temporaire /tmp/ianpf-essai-nav.*,
#      + outils/apercu-interface.py et banc/apercu-essai.py de CE dépôt (jamais installés sur la box) ;
#      certificat auto-signé temporaire ; 2e instance de l'interface (code INSTALLÉ, faux services, journal d'essai)
#      sous l'utilisateur SSH (non root), sur 127.0.0.1:18443 (interface) et 127.0.0.1:18445 (portail VPN) ;
#   2. tunnel ssh -L vers ce poste ;
#   3. banc/essai-navigateur.py --url https://127.0.0.1:18443 --url-vpn https://127.0.0.1:18445 ;
#   4. arrêt de tout (instance, tunnel, dossier /tmp), même en cas d'échec ou de Ctrl+C.
# Ne touche PAS à l'interface réelle (9443), à /etc/ianpf ni aux services de la box ; aucun compte client utilisé.
#
# Usage : bash banc/essai-navigateur-banc.sh [options de essai-navigateur.py, ex. --attente 120 --rapport r.json]
# Variables : BANC=serveur-1@192.168.2.233  CLE_SSH=~/.ssh/ian_serveur1_ed25519  PORT=18443  PORT_VPN=18445
#             SURCOUCHE="ui/x.py …" (facultatif) : fichiers du dépôt posés sur la copie, pour essayer un correctif
# Code de sortie = celui de essai-navigateur.py (0 = succès).
# Licence : GPL-3.0-or-later
set -u
BANC="${BANC:-serveur-1@192.168.2.233}"
CLE_SSH="${CLE_SSH:-$HOME/.ssh/ian_serveur1_ed25519}"
PORT="${PORT:-18443}"
PORT_VPN="${PORT_VPN:-18445}"
ICI="$(cd "$(dirname "$0")" && pwd)"
RACINE="$(dirname "$ICI")"
PY="$(command -v python3 || command -v python)"
SSH=(ssh -o ConnectTimeout=10 -o BatchMode=yes -o ExitOnForwardFailure=yes -i "$CLE_SSH")
DOSSIER=""; TUNNEL=""

nettoyer() {
  [ -n "$TUNNEL" ] && kill "$TUNNEL" 2>/dev/null
  if [ -n "$DOSSIER" ]; then
    "${SSH[@]}" "$BANC" "case '$DOSSIER' in /tmp/ianpf-essai-nav.*) ;; *) exit 1;; esac
      [ -f '$DOSSIER/pid' ] && kill \$(cat '$DOSSIER/pid') 2>/dev/null; sleep 1
      pkill -u \$(id -u) -f '$DOSSIER/banc/[a]percu-essai' 2>/dev/null   # [a] : ce shell ne se tue pas lui-même
      rm -rf '$DOSSIER'
      ss -ltn | grep -E ':($PORT|$PORT_VPN) ' && echo 'ATTENTION : port encore ouvert' || echo 'banc : instance arrêtée, $DOSSIER supprimé'"
  fi
}
trap nettoyer EXIT INT TERM

echo "== banc $BANC : préparation de l'instance d'essai (code installé /opt/ianpf, version $("${SSH[@]}" "$BANC" cat /opt/ianpf/VERSION))"
DOSSIER="$("${SSH[@]}" "$BANC" 'd=$(mktemp -d /tmp/ianpf-essai-nav.XXXXXX) && mkdir -p "$d/outils" "$d/banc" "$d/tls" &&
  cp -r /opt/ianpf/ui /opt/ianpf/agent "$d/" && cp -r /opt/ianpf/etc-modeles "$d/etc" &&
  find "$d" -name __pycache__ -prune -exec rm -rf {} + ; echo "$d"')" || { echo "préparation impossible"; exit 2; }
[ -n "$DOSSIER" ] || exit 2
# SURCOUCHE="ui/ianpf_ui.py ui/portail_vpn/portail_vpn.py" : fichiers de CE dépôt posés par-dessus la copie du code
# installé (essai d'un correctif AVANT réinstallation ; le résultat ne vaut alors pas preuve « version installée »)
for f in ${SURCOUCHE:-}; do
  case "$f" in ui/*|agent/*) ;; *) echo "SURCOUCHE refusée : $f"; exit 2;; esac
  echo "   surcouche : $f"
  scp -q -o BatchMode=yes -i "$CLE_SSH" "$RACINE/$f" "$BANC:$DOSSIER/$f" || exit 2
done
scp -q -o BatchMode=yes -i "$CLE_SSH" "$RACINE/outils/apercu-interface.py" "$BANC:$DOSSIER/outils/" &&
scp -q -o BatchMode=yes -i "$CLE_SSH" "$ICI/apercu-essai.py" "$BANC:$DOSSIER/banc/" || exit 2
"${SSH[@]}" "$BANC" "cd '$DOSSIER' && [ \$(id -u) -ne 0 ] &&
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=127.0.0.1 -keyout tls/cle.pem -out tls/cert.pem 2>/dev/null &&
  mkdir -p tmp && (TMPDIR='$DOSSIER/tmp' nohup python3 -B banc/apercu-essai.py --racine '$DOSSIER' --banc --port $PORT --port-vpn $PORT_VPN \
     --cert tls/cert.pem --cle tls/cle.pem > journal.txt 2>&1 & echo \$! > pid) && sleep 6 && cat journal.txt &&
  ss -ltn | grep -q ':$PORT '" || { echo "instance d'essai non démarrée"; "${SSH[@]}" "$BANC" "cat '$DOSSIER/journal.txt'"; exit 2; }

"${SSH[@]}" -N -L "$PORT:127.0.0.1:$PORT" -L "$PORT_VPN:127.0.0.1:$PORT_VPN" "$BANC" &
TUNNEL=$!
for _ in $(seq 1 30); do
  "$PY" -c "import socket,sys; socket.create_connection(('127.0.0.1',$PORT),2)" 2>/dev/null && break; sleep 0.5
done
echo "== essai navigateur : https://127.0.0.1:$PORT (interface installée) + https://127.0.0.1:$PORT_VPN (portail VPN)"
"$PY" "$ICI/essai-navigateur.py" --url "https://127.0.0.1:$PORT" --url-vpn "https://127.0.0.1:$PORT_VPN" "$@"
CODE=$?
"${SSH[@]}" "$BANC" "grep -iE 'error|exception|traceback' '$DOSSIER/journal.txt' | head -20"
exit $CODE
