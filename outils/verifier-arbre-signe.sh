#!/bin/bash
# IA-N Pare-feu — l'arbre à installer est-il EXACTEMENT une version signée ? (audit interne MAJ-1, 09/12/2026)
# Appelé par « install.sh --production » AVANT toute modification de la machine. Exige :
#   1. un dépôt git dont HEAD est exactement l'étiquette v<VERSION> (git describe --exact-match) ;
#   2. une signature valable de cette étiquette PAR LA CLÉ DE L'ÉDITEUR (empreinte primaire F_EDITEUR lue dans le
#      « VALIDSIG » de GPG : revue de sécurité n° 1, 15/12 ; avant, n'importe quelle clé du trousseau suffisait) ;
#   3. aucun fichier modifié, ajouté ou ignoré depuis l'étiquette (git status --porcelain --ignored vide).
# Sinon : refus, code 1, rien n'est touché. Le clone, la vérification et le « git checkout --detach » sont
# expliqués dans le README ; ce contrôle rattrape une commande mal collée ou une branche piégée après l'étiquette.
# Usage : verifier-arbre-signe.sh <racine de l'arbre>      (sortie : « v<VERSION> » si tout va bien)
# Licence : GPL-3.0-or-later
set -u
R=${1:?racine}
refus() { echo "REFUS (version non vérifiée) : $*" >&2; exit 1; }
[ -f "$R/VERSION" ] || refus "fichier VERSION absent"
V=$(tr -d '\r\n' < "$R/VERSION")
[[ $V =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(-[a-z0-9.]{1,20})?$ ]] || refus "numéro de version illisible"
command -v git >/dev/null || refus "git absent : installer depuis un clone vérifié (voir README)"
[ -d "$R/.git" ] || refus "cet arbre n'est pas un clone git : impossible de prouver qu'il est la version signée v$V"
# git sous l'utilisateur qui a lancé sudo (son trousseau porte la clé de l'éditeur), sinon root
# Empreinte PRIMAIRE de la clé OpenPGP de l'éditeur (celle publiée sur electronisafe.cloud et dans le README). Le
# banc peut la remplacer (IANPF_ESSAI_EMPREINTE_EDITEUR, essai-arbre-signe.sh) : qui règle l'environnement de ce
# script est déjà root ; la vraie garde contre un dépôt piégé reste la commande du README (empreinte hors dépôt).
F_EDITEUR=${IANPF_ESSAI_EMPREINTE_EDITEUR:-FB434D1330D2090F4DFC6A4F6098CD9F21B1A258}
[[ $F_EDITEUR =~ ^([0-9A-F]{40}|SHA256:[A-Za-z0-9+/]{43})$ ]] || refus "empreinte de l'éditeur illisible"
U=${SUDO_USER:-}
# revue de sécurité n° 1 : configuration git du dépôt NEUTRALISÉE (un .git piégé pouvait exécuter du code en root par
# core.fsmonitor, ou faire passer verify-tag par gpg.program=/bin/true)
GC=(-c "safe.directory=$R" -c core.fsmonitor= -c core.hooksPath=/dev/null -c gpg.program=gpg -c gpg.ssh.program=ssh-keygen)
if [ -n "$U" ] && [ "$U" != root ] && [ "$(id -u)" = 0 ]; then G=(sudo -u "$U" -H git -C "$R" "${GC[@]}")
else G=(git -C "$R" "${GC[@]}"); fi
t=$("${G[@]}" describe --exact-match --tags HEAD 2>/dev/null) || t=""
[ "$t" = "v$V" ] || refus "le code extrait n'est pas exactement l'étiquette v$V (trouvé : « ${t:-aucune étiquette} ») ; faire : git checkout --detach v$V"
sig=$("${G[@]}" verify-tag --raw "v$V" 2>&1) || refus "signature de l'étiquette v$V absente ou invalide (clé de l'éditeur dans le trousseau de ${U:-root} ?)"
# signataire RÉEL = l'éditeur : dernier champ de VALIDSIG = empreinte de la clé PRIMAIRE (sous-clés comprises) ;
# format SSH (banc seulement) : « … key SHA256:… »
grep -qE "^\[GNUPG:\] VALIDSIG ([^ ]+ ){9}$F_EDITEUR\$" <<<"$sig" || grep -qF " key $F_EDITEUR" <<<"$sig" \
  || refus "l'étiquette v$V est signée, mais PAS par la clé de l'éditeur ($F_EDITEUR)"
s=$("${G[@]}" status --porcelain --ignored --untracked-files=all 2>/dev/null) || refus "git status impossible"
[ -z "$s" ] || refus "fichiers modifiés ou ajoutés depuis l'étiquette v$V : $(printf '%s' "$s" | head -3 | tr '\n' ' ')"
echo "v$V"
