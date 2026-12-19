# shellcheck shell=bash
# IA-N Pare-feu — essais HORS LIGNE : toujours SANS DROITS (P29-ESSAIS-ROOT, 15/12/2026). À sourcer en tête d'essai,
# après le calcul de RACINE.
# Les scripts de la box (ianpf-listes, ianpf-listes-echec, ianpf-signatures, ianpf-antivirus-maj, ianpf-dns-menaces-etat…)
# n'écoutent leurs variables d'essai (IANPF_LISTES_DIR…) que hors root, ou en root AU BANC seulement (règle MAJ-9 :
# en production, root écrit toujours aux vrais chemins). La porte tourne en root : sur une machine sans banc (serveur-1
# remis à neuf le 15/12), ces essais écrivaient dans les VRAIS /var/lib/ianpf et /etc/ianpf (dns-menaces.json,
# listes-echec.json, antivirus-maj…) et essai-listes-echec échouait (alerte « déjà envoyée » lue dans le vrai état).
# En root, l'essai se relance donc sous « nobody », sur une copie de l'arbre lisible par lui ; hors root : rien ne change.
if [ "$(id -u)" = 0 ] && [ -z "${IANPF_ESSAI_SANS_DROITS:-}" ]; then
  _sd=$(mktemp -d /tmp/ianpf-essai-sans-droits.XXXXXX)
  ( cd "$RACINE" && tar --exclude=./.git --exclude='*.bak_*' -cf - . ) | tar -C "$_sd" -xf - || exit 1
  chown -R nobody:nogroup "$_sd"; chmod 755 "$_sd"
  _rel=${0#"$RACINE"/}; [ "$_rel" = "$0" ] && _rel=banc/$(basename "$0")
  ( cd "$_sd" && setpriv --reuid=nobody --regid=nogroup --clear-groups --inh-caps=-all \
      env HOME="$_sd" IANPF_ESSAI_SANS_DROITS=1 IANPF_ESSAI_RACINE="$_sd" bash "$_sd/$_rel" "$@" )
  _rc=$?; rm -rf "$_sd"; exit $_rc
fi
