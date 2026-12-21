#!/bin/bash
# IA-N Pare-feu — fabrication d'une version signée (exécuté CHEZ L'ÉDITEUR, jamais sur la box).
#   outils/construire-version.sh <version> <cle-privee.pem> [dossier-sortie] [--cle-essai]
# Produit dans le dossier de sortie (par défaut ./versions-construites) :
#   ianpf-<version>.tar.gz          archive
#   ianpf-<version>.tar.gz.sig      signature Ed25519 brute (64 octets) de l'archive
#   ianpf-<version>.cdx.json        SBOM CycloneDX 1.5 (copie de celle rangée DANS l'archive)
#   cle-publique-signature.pem      clé publique de la clé qui a signé (principale ou secours)
#   DERNIERE                        numéro de version (à publier avec la version : GitHub Releases,
#                                   Codeberg, miroirs statiques ; voir « ianpf-maj telecharger »)
#   SHA256SUMS                      sommes des fichiers ci-dessus
#
# Reproductibilité — ce qui est garanti, honnêtement : le MÊME ARBRE DE FICHIERS (mêmes chemins,
# mêmes contenus) avec le même SOURCE_DATE_EPOCH et les mêmes outils (GNU tar, gzip) donne la
# MÊME archive, octet pour octet (dates, propriétaires, droits et ordre sont figés). Le projet n'est
# pas un dépôt git : rien ne prouve d'où vient l'arbre ; archivez l'arbre source de chaque version.
#
# Contenu : liste EXPLICITE de chemins autorisés (bin agent ui banc regles etc outils docs LICENCE
# VERSION). Tout fichier suspect (clé, .env, id_*, .pem autre que les clés publiques, sauvegarde *.bak*,
# base DB-IP dbip-* : téléchargée par la box, jamais redistribuée)
# fait REFUSER la construction : il faut le retirer de l'arbre, il n'est jamais ignoré en silence.
#
# Clé privée : hors du dépôt, chiffrée (outils/creer-cle-signature.sh). La phrase de passe est
# demandée au clavier (ou lue sur le descripteur IANPF_CLE_PASS_FD), gardée dans une variable NON exportée, passée à openssl par son entrée
# standard (jamais par l'environnement ni la ligne de commande), puis effacée.
# --cle-essai : accepte une clé NON chiffrée, uniquement sur le banc (MODE=banc dans IANPF_CONF).
# Licence : GPL-3.0-or-later
set -euo pipefail
export LC_ALL=C TZ=UTC
umask 022

usage() { echo "usage : $0 <version> <cle-privee.pem> [dossier-sortie] [--cle-essai]" >&2; exit 2; }
ESSAI=0; ARGS=()
for x in "$@"; do case "$x" in --cle-essai) ESSAI=1;; -*) usage;; *) ARGS+=("$x");; esac; done
[ ${#ARGS[@]} -ge 2 ] && [ ${#ARGS[@]} -le 3 ] || usage
V=${ARGS[0]}; CLE=${ARGS[1]}
RACINE=$(cd "$(dirname "$0")/.." && pwd -P)
SORTIE=${ARGS[2]:-$RACINE/versions-construites}
RE_VERSION='^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(-[a-z0-9]{1,16})?$'
[[ $V =~ $RE_VERSION ]] || { echo "version refusée : attendu 1.2.3 ou 1.2.3-rc1" >&2; exit 2; }
if [ -f "$RACINE/VERSION" ]; then
  VD=$(head -1 "$RACINE/VERSION" | tr -d '\r\n ')
  [ "$VD" = "$V" ] || { echo "REFUS : le fichier VERSION de l'arbre dit « $VD », pas « $V »" >&2; exit 1; }
fi

# --- outils
PY=$(command -v python3 || command -v python || true)
[ -n "$PY" ] || { echo "python3 requis" >&2; exit 1; }
# GARDE HORS DOSSIER (17/12/2026) : chaque essai joué en root est encadré par garde_hd (banc/garde-hors-dossier.sh) :
# relevé de /etc/systemd, /etc/tmpfiles.d, /etc/ianpf, /var/lib/ianpf-adapter, /var/lib/ianpf-restauration avant et
# après ; le moindre ajout, changement ou retrait = REFUS nommant l'essai et le chemin. Jamais de nettoyage de /etc.
GARDE_HD_PY=$PY; . "$RACINE/banc/garde-hors-dossier.sh" || { echo "REFUS : banc/garde-hors-dossier.sh absent" >&2; exit 1; }
tar --version 2>/dev/null | head -1 | grep -q 'GNU tar' || { echo "GNU tar requis (--sort=name)" >&2; exit 1; }
command -v openssl >/dev/null || { echo "openssl requis" >&2; exit 1; }
command -v sha256sum >/dev/null || { echo "sha256sum requis" >&2; exit 1; }

# --- ABO2 (11/12/2026) : clé PUBLIQUE des licences de l'éditeur (etc/cle-licences-editeur.pem, posée sur la box par
#     install.sh et bin/ianpf-adapter : signature des licences OBLIGATOIRE). Présente : une clé publique Ed25519 SEULE
#     (aucune clé privée, un seul bloc PEM), sinon REFUS. Absente : AVERTISSEMENT visible, ce n'est pas un échec.
CLE_LICENCES=$RACINE/etc/cle-licences-editeur.pem
if [ -e "$CLE_LICENCES" ]; then
  if [ -L "$CLE_LICENCES" ] || grep -q PRIVATE "$CLE_LICENCES" || [ "$(grep -c -- '-----BEGIN' "$CLE_LICENCES")" != 1 ] \
     || ! openssl pkey -pubin -in "$CLE_LICENCES" -noout -text 2>/dev/null | grep -q 'ED25519 Public-Key'; then
    echo "REFUS : etc/cle-licences-editeur.pem n'est pas une clé PUBLIQUE Ed25519 seule" >&2; exit 1
  fi
  echo "clé publique des licences : présente (Ed25519) — signature des licences obligatoire sur les box" >&2
else
  echo "AVERTISSEMENT : clé publique des licences absente : vérification par signature inactive" >&2
fi

# --- CONTRÔLES AVANT TOUT PAQUET (passage 8 du 09/12/2026 : une version dont nftables refusait TOUT le jeu de règles et
#     dont l'agent mourait au démarrage avait été construite et installée). Un contrôle raté = AUCUN paquet produit.
#     1. bash -n sur tous les scripts bash ; 2. compilation (sans .pyc) de tous les .py ; 3. codes de retour des
#     scripts du banc (banc/verif-codes-retour.py) ; 4. démarrage à blanc de l'agent (banc/essai-agent-demarrage.py) ;
#     5. jeu de règles complet généré dans plusieurs configurations et passé à « nft -c » (banc/essai-pare-feu-nft.sh :
#     root ; noyau sans famille bridge, ex. WSL -> IANPF_NFT_C_SSH, voir l'en-tête de l'essai).
#     Seule exception : version VOLONTAIREMENT cassée des preuves du banc (banc/preuve-maj.sh, P8 / P10e) :
#     IANPF_CONSTRUIRE_CASSEE=1 avec --cle-essai sur le banc (MODE=banc), annoncé sur la sortie d'erreur.
# Passage 12 M1 (10/12/2026) : « bash -n » recevait des chemins RELATIFS à $RACINE mais tournait dans le dossier
# COURANT : construction lancée d'ailleurs (preuve-resilience M1 : cd ailleurs que les sources) = 76 « bash -n » en
# échec, version refusée. Chemins absolus désormais. Refus : la dernière ligne nomme la PREMIÈRE étape en échec et son
# code ; IANPF_CONSTRUCTION_JOURNAL=<fichier> garde la sortie COMPLÈTE de tous les contrôles.
ETAPE_KO=""
etape_ko() { [ -n "$ETAPE_KO" ] || ETAPE_KO="$1 (code $2)"; }
controles_avant_paquet() {
  local f n=0 err=0 sortie rc
  sortie=$(mktemp)
  GARDE_HD_JOURNAL=$(mktemp)   # garde hors dossier : un refus par ligne (essai, chemin)
  GARDE_HD_SORTIE=$sortie      # porte du 17/12 : « Broken pipe » dans la sortie d'un essai = échec, essai nommé
  # Y-B8 (vérification de 30a9359) : clé d'affichage des empreintes PAR PASSAGE (deux essais du passage se comparent ;
  # jamais écrite) ; Y-B10 : essais notés pour UN passage de fin SIGPIPE ignoré (comme sous systemd)
  GARDE_HD_CLE=$(od -An -N32 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n'); export GARDE_HD_CLE
  GARDE_HD_REJEU=$(mktemp)
  while IFS= read -r -d '' f; do
    case "$f" in *.bak*) continue ;; esac
    if [[ $f == *.sh ]] || head -1 "$f" 2>/dev/null | grep -qE '^#!.*\b(bash|sh)\b'; then
      n=$((n + 1)); bash -n "$RACINE/$f" 2>>"$sortie" || { rc=$?; echo "  bash -n : $f" >&2; err=1; etape_ko "contrôle 1 bash -n $f" $rc; }
    fi
  done < <(cd "$RACINE" && find bin agent ui banc outils install.sh -type f ! -path '*/__pycache__/*' ! -name '*.py' \
             ! -name '*.json' ! -name '*.html' ! -name '*.css' ! -name '*.js' ! -name '*.md' ! -name '*.txt' -print0 2>/dev/null)
  echo "contrôle 1/5 : bash -n sur $n script(s)" >&2
  # P29-EXEC (15/12/2026) : la commande du README est « sudo ./install.sh --production » ; dans le dépôt, install.sh et
  # les scripts étaient en 100644 -> « Permission denied » chez TOUT client (trouvé par le vrai chemin client, clone
  # signé). Tout fichier qui commence par « #! » (hors copies) doit être exécutable dans l'arbre livré.
  nx=0
  while IFS= read -r -d '' f; do
    case "$f" in *.bak*) continue ;; esac
    head -c2 "$RACINE/$f" 2>/dev/null | grep -q '^#!' || continue
    [ -x "$RACINE/$f" ] || { nx=$((nx + 1)); echo "  non exécutable : $f" >&2; err=1; etape_ko "script non exécutable (P29-EXEC) : $f" 1; }
  done < <(cd "$RACINE" && find bin agent banc outils install.sh -type f ! -path '*/__pycache__/*' -print0 2>/dev/null)
  [ -x "$RACINE/install.sh" ] || { echo "  install.sh non exécutable : « sudo ./install.sh » échouerait" >&2; err=1; etape_ko "install.sh non exécutable (P29-EXEC)" 1; }
  # P29-EXEC bis (17/12/2026) : le contrôle ci-dessus lit les droits du DISQUE ; une porte jouée sur une copie dont les
  # droits viennent d'ailleurs (archive faite sous Windows, où tout fichier « #! » paraît exécutable ; copie chmod-ée)
  # était verte alors que le dépôt avait 7 essais en 100644 (essai-maj-chaine, construit depuis le dépôt, les a
  # refusés). Arbre suivi par git : les droits ENREGISTRÉS (git ls-files -s) font foi, mêmes dossiers.
  if git -C "$RACINE" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    while IFS= read -r -d '' l; do
      m=${l%% *}; f=${l#*$'\t'}
      case "$f" in *.bak*) continue ;; esac
      [ "$m" = 100644 ] && [ -f "$RACINE/$f" ] && head -c2 "$RACINE/$f" 2>/dev/null | grep -q '^#!' || continue
      nx=$((nx + 1)); echo "  non exécutable dans git (100644) : $f — git update-index --chmod=+x" >&2; err=1
      etape_ko "script non exécutable dans git (P29-EXEC) : $f" 1
    done < <(cd "$RACINE" && git ls-files -s -z -- bin agent banc outils install.sh 2>/dev/null)
  fi
  echo "contrôle 1 bis : scripts exécutables ($nx manquant(s))" >&2
  ( cd "$RACINE" && PYTHONDONTWRITEBYTECODE=1 "$PY" - <<'PY' ) 2>>"$sortie" || { rc=$?; echo "  compilation Python en échec" >&2; err=1; etape_ko "compilation Python en échec" $rc; }
import os, sys
n, ko = 0, []
for d in ("agent", "ui", "banc", "bin", "outils"):
    for r, _, fs in os.walk(d):
        if "__pycache__" in r:
            continue
        for f in fs:
            p = os.path.join(r, f)
            if ".bak" in f:
                continue
            if f.endswith(".py") or open(p, "rb").read(64).startswith(b"#!/usr/bin/env python3"):
                n += 1
                try:
                    compile(open(p, encoding="utf-8").read(), p, "exec")
                except (SyntaxError, UnicodeDecodeError) as e:
                    ko.append(f"{p} : {e}")
print(f"contrôle 2/5 : compilation de {n} fichier(s) Python", file=sys.stderr)
for k in ko:
    print("  " + k, file=sys.stderr)
sys.exit(1 if ko else 0)
PY
  ( cd "$RACINE" && garde_hd verif-codes-retour "$PY" banc/verif-codes-retour.py "$RACINE" ) >>"$sortie" 2>&1 || { rc=$?; echo "  codes de retour du banc en échec" >&2; err=1; etape_ko "codes de retour du banc en échec" $rc; }
  # passage 30 : contrôles qui EXIGENT root (unshare, espaces réseau, sonde hidepid) ; hors root, comme ceux du
# contrôle 4, ils ne sont sautés QUE pour une archive d'essai (--cle-essai), annoncés en clair ; une version
# livrable se construit en root, où ils sont joués (sinon refus au contrôle 4).
ROOT_OK=0; [ "$(id -u)" = 0 ] && command -v unshare >/dev/null && ROOT_OK=1; NON_JOUES_ROOT=""
# P31-ORPHELINS : essais d'interface qui refusent root (outils/apercu-interface.py) ; en root, joués par le compte 65534
# sur une copie lisible et jetable de l'arbre (le dossier de la porte peut être illisible pour lui).
essai_sans_droits() {
  if [ "$(id -u)" != 0 ]; then ( cd "$RACINE" && "$@" ); return; fi
  local c r; c=$(mktemp -d) || return 1; chmod 755 "$c"
  tar -C "$RACINE" --exclude=.git -cf - . | tar -C "$c" -xf - && chmod -R a+rX "$c" || { rm -rf "$c"; return 1; }
  ( cd "$c" && setpriv --reuid=65534 --regid=65534 --clear-groups env HOME="$c" "$@" ); r=$?
  rm -rf "$c"; return $r
}
echo "contrôle 3/5 : codes de retour des scripts du banc" >&2
  ( cd "$RACINE" && garde_hd essai-agent-demarrage "$PY" banc/essai-agent-demarrage.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  démarrage à blanc de l'agent en échec" >&2; err=1; etape_ko "démarrage à blanc de l'agent en échec" $rc; }
  ( cd "$RACINE" && garde_hd essai-alerte-panne "$PY" banc/essai-alerte-panne.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  alertes de panne (règles refusées, services en boucle) en échec" >&2; err=1; etape_ko "alertes de panne (règles refusées, services en boucle) en échec" $rc; }
  # P31-TEXTES (16/12) : traductions (JSON valide, mêmes clés et mêmes {variables} que fr, vue de l'interface et agent
  # Windows), expression retirée « PC pare-feu » et ses équivalents dans les 24 langues, ni secret ni lien de paiement
  ( cd "$RACINE" && garde_hd essai-textes-traductions "$PY" -I banc/essai-textes-traductions.py "$RACINE" ) >>"$sortie" 2>&1 || { rc=$?; echo "  textes et traductions en échec (clés, {variables}, « PC pare-feu », secrets)" >&2; err=1; etape_ko "textes et traductions en échec (clés, {variables}, « PC pare-feu », secrets)" $rc; }
  ( cd "$RACINE" && garde_hd essai-portail-ferme "$PY" banc/essai-portail-ferme.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  banc : vrai portail joint ou demandé au DNS" >&2; err=1; etape_ko "banc : vrai portail joint ou demandé au DNS" $rc; }
  ( cd "$RACINE" && garde_hd essai-abonnement bash banc/essai-abonnement.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  page Abonnement : requête avant un clic, licence non vérifiée, clé en clair dans un journal ou prix dans le code (ABO)" >&2; err=1; etape_ko "page Abonnement contre un faux portail (ABO)" $rc; }
  ( cd "$RACINE" && garde_hd essai-aucun-prix "$PY" -I banc/essai-aucun-prix.py "$RACINE" ) >>"$sortie" 2>&1 || { rc=$?; echo "  prix écrit dans le code libre (README, docs, interface, agent) : les prix vivent sur le portail (ABO2)" >&2; err=1; etape_ko "prix dans le code libre (ABO2)" $rc; }
  if [ "$ROOT_OK" = 1 ]; then ( cd "$RACINE" && garde_hd essai-crowdsec-console bash banc/essai-crowdsec-console.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  Console CrowdSec : requête avant un clic, clé en clair (journal, ps, disque), consentement CAPI ou code absents (CS)" >&2; err=1; etape_ko "Console CrowdSec hors ligne (CS)" $rc; }; else NON_JOUES_ROOT="$NON_JOUES_ROOT essai-crowdsec-console"; fi
  ( cd "$RACINE" && garde_hd essai-libelles-menu "$PY" -I banc/essai-libelles-menu.py "$RACINE" ) >>"$sortie" 2>&1 || { rc=$?; echo "  menu latéral : un libellé dépend d'un sous-dossier de langue (clé brute « postes.menu » si le dossier manque, CS)" >&2; err=1; etape_ko "libellés du menu (CS)" $rc; }
  ( cd "$RACINE" && garde_hd essai-tiers-zero bash banc/essai-tiers-zero.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  tiers zéro : appel à un tiers non choisi par le client" >&2; err=1; etape_ko "tiers zéro : appel à un tiers non choisi par le client" $rc; }
  ( cd "$RACINE" && garde_hd essai-rspamd-sans-tiers "$PY" banc/essai-rspamd-sans-tiers.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  Rspamd : service en ligne ou carte distante actif" >&2; err=1; etape_ko "Rspamd : service en ligne ou carte distante actif" $rc; }
  ( cd "$RACINE" && garde_hd essai-stats-optin "$PY" banc/essai-stats-optin.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  compteurs anonymes : envoi sans choix de l'administrateur" >&2; err=1; etape_ko "compteurs anonymes : envoi sans choix de l'administrateur" $rc; }
  ( cd "$RACINE" && garde_hd essai-vpn-regressions "$PY" banc/essai-vpn-regressions.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  régressions du passage 10 (groupes VPN, site à site, isolement lent, preuves) revenues" >&2; err=1; etape_ko "régressions du passage 10 (groupes VPN, site à site, isolement lent, preuves) revenues" $rc; }
  ( cd "$RACINE" && garde_hd essai-detection-inactive "$PY" banc/essai-detection-inactive.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  détection d'intrusion : jeu de référence, dossier des règles ou alerte « inactive » manquants" >&2; err=1; etape_ko "détection d'intrusion : jeu de référence, dossier des règles ou alerte « inactive » manquants" $rc; }
  ( cd "$RACINE" && garde_hd essai-detection-demarrage "$PY" banc/essai-detection-demarrage.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  détection d'intrusion : « en panne » affiché pendant un démarrage normal, ou vraie panne masquée" >&2; err=1; etape_ko "détection d'intrusion : démarrage affiché en panne, ou vraie panne masquée" $rc; }
  ( cd "$RACINE" && garde_hd essai-debannir "$PY" banc/essai-debannir.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  débannir : l'adresse resterait dans un ensemble du videur, ou levée non journalisée" >&2; err=1; etape_ko "débannir : l'adresse resterait dans un ensemble du videur, ou levée non journalisée" $rc; }
  garde_hd essai-maj-ppa bash "$RACINE/banc/essai-maj-ppa.sh" >>"$sortie" 2>&1 || { rc=$?; echo "  mise à jour d'un paquet du PPA / de CrowdSec : nos droits ou nos règles ne tiendraient pas" >&2; err=1; etape_ko "mise à jour d'un paquet du PPA / de CrowdSec : nos droits ou nos règles ne tiendraient pas" $rc; }
  ( cd "$RACINE" && garde_hd essai-courrier-rspamd4 "$PY" -I banc/essai-courrier-rspamd4.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  passerelle mail : archive non analysable non refusée (COU-8) ou modèles Rspamd hors 3.8/4.x" >&2; err=1; etape_ko "passerelle mail : archive non analysable non refusée (COU-8) ou modèles Rspamd hors 3.8/4.x" $rc; }
  ( cd "$RACINE" && garde_hd essai-isolement-partiel "$PY" -I banc/essai-isolement-partiel.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  isolement partiel (adresse matérielle absente) non signalé" >&2; err=1; etape_ko "isolement partiel (adresse matérielle absente) non signalé" $rc; }
  ( cd "$RACINE" && garde_hd essai-indices-distincts "$PY" -I banc/essai-indices-distincts.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  une même mesure (rafale de SYN et ses RST, notes de rançon) compte pour deux indices faibles : une page web isolerait un poste (P25, R3 T1)" >&2; err=1; etape_ko "une mesure = un indice faible (P25 T1)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-restauration-masques "$PY" -I banc/essai-restauration-masques.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  la restauration effacerait courrier/, acme/, snmp/ ou systeme.json, que la sauvegarde ne voit pas (P25, R2 #2)" >&2; err=1; etape_ko "restauration : fichiers masqués préservés (P25 R2 #2)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-portail-revue-171226 "$PY" -I banc/essai-portail-revue-171226.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  connecteur portail : liaison sans installation, restauration sans confirmation ni filtre, fichiers de confiance repris, erreur réseau en boucle ou code de récupération effacé en douce (revue du 17/12)" >&2; err=1; etape_ko "connecteur portail : correctifs de la revue du 17/12 (essai-portail-revue-171226)" "$rc"; }
  # revue « restauration » du 17/12 (failles-parefeu-restauration.md : PF-H1 à PF-H3, PF-M1 à PF-M8, PF-B1 à PF-B8)
  ( cd "$RACINE" && garde_hd essai-restauration-171226 "$PY" -I banc/essai-restauration-171226.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  restauration : fichier non validé repris, assistance sans filtre, lien suivi par une unité root, demande lisible par le service du portail, repli ancien, application d'autre chose que le résumé montré ou régression après mise à jour / restauration (revue restauration du 17/12)" >&2; err=1; etape_ko "restauration : correctifs de la revue du 17/12 (essai-restauration-171226)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-restauration-suite-171226 "$PY" -I banc/essai-restauration-suite-171226.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  restauration (suite) : demande d'abonnement lisible par le service du portail, unités de l'abonnement non durcies, unité du portail mixte (box et sans réseau) ou fichier restauré avec des droits autres que ceux de l'installation" >&2; err=1; etape_ko "restauration (suite) : abonnement, unité mixte, droits des fichiers nouveaux (essai-restauration-suite-171226)" "$rc"; }
  # vérification indépendante de 937cc39 (verification-937cc39.md : V-H1, V-M1 à V-M3, V-B1 à V-B9)
  ( cd "$RACINE" && garde_hd essai-adapter-retour "$PY" -I banc/essai-adapter-retour.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  retour arrière de version : fichiers d'ajout systemd ou tmpfiles.d de la version annulée laissés en place, fichier de l'administrateur retiré, manifeste à portée des services, retour par un ancien ianpf-maj non rattrapé (V-B8, A, W-B2, W-B3, W-B8)" >&2; err=1; etape_ko "retour arrière : fichiers d'ajout de la version annulée défaits (essai-adapter-retour)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-verification-937cc39 "$PY" -I banc/essai-verification-937cc39.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  vérification de 937cc39 : lien suivi par root (verrou, journal des envois), service du portail inscriptible hors de son dossier, switchs.conf ou réglages de sécurité repris de l'archive, règles Suricata aveugles, sauvegarde trop large, repli sans référence, verrou sans fin, état non contrôlé ou adaptateur muet" >&2; err=1; etape_ko "vérification de 937cc39 (essai-verification-937cc39)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-verification-732d921 "$PY" -I banc/essai-verification-732d921.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  vérification de 732d921 : restauration d'un switch à secrets impossible, import des évènements du portail qui lève ou fuit, réglages de sécurité ou règles hors plage repris de l'archive, opérations du portail lancées hors verrou, abonnement trop large" >&2; err=1; etape_ko "vérification de 732d921 (essai-verification-732d921)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-verification-1c4adb8 "$PY" -I banc/essai-verification-1c4adb8.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  vérification de 1c4adb8 : fichier local écarté supprimé par la restauration, verrou global tenable, règle restaurée non reconstruite, défaire incomplet, garde hors dossier aveugle, tube fermé, écriture hors root dans /etc/ianpf (X-M1, X-M2, X-B1 à X-B13, porte)" >&2; err=1; etape_ko "vérification de 1c4adb8 (essai-verification-1c4adb8)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-verification-30a9359 "$PY" -I banc/essai-verification-30a9359.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  vérification de 30a9359 : verrou tenable par un service confiné, état à moitié écrit, isolement abandonné, fichier douteux gardé sans le dire, switch hors réseau interne, variables d'essai en production, garde hors dossier trop large ou tube fermé non vu" >&2; err=1; etape_ko "vérification de 30a9359 (Y-M1, Y-B1 à Y-B10)" $rc; }
  ( cd "$RACINE" && garde_hd essai-verification-c287570 "$PY" -I banc/essai-verification-c287570.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  vérification de c287570 : DHCP du mode pont qui ne démarre pas, état de la box ou écrit normal refusé par la garde, isolement en attente perdu, switch jugé sans vue du réseau, attente sans borne, variable d'essai lue en production, règle locale retirée à tort" >&2; err=1; etape_ko "vérification de c287570 (Z-H1, Z-H2, Z-M1 à Z-M3, Z-B1 à Z-B10)" $rc; }
  ( cd "$RACINE" && garde_hd essai-verification-9646e3b "$PY" -I banc/essai-verification-9646e3b.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  vérification de 9646e3b : barrière globale revenue, programme root lancé sans root qui écrit, droits Unix non contrôlés, archive de root non supprimable par l'interface, libération annulée, garde qui laisse passer création ou suppression" >&2; err=1; etape_ko "vérification de 9646e3b (AA-H1, AA-M1 à AA-M3, AA-B2 à AA-B8)" $rc; }
  ( cd "$RACINE" && garde_hd essai-verification-c7475cb "$PY" -I banc/essai-verification-c7475cb.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  vérification de c7475cb : fausse dérive des droits (Samba, banc), propriétaires ou fichiers de root ouverts non vus, file d'attente des isolements, root exigé oublié, garde qui refuse à tort, preuves vertes sans preuve, statistiques hors de leur dossier" >&2; err=1; etape_ko "vérification de c7475cb (AB-M1, AB-B1 à AB-B6, AA-B3, AA-B4)" $rc; }
  ( cd "$RACINE" && garde_hd essai-verification-a68fa54 "$PY" -I banc/essai-verification-a68fa54.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  vérification de a68fa54 : contrôle des droits non quotidien ou avalé, liste des dossiers de comptes différente du code, partages du banc non déplacés, statistiques gardées à l'arrêt ou copiées, reste de purge perdu, remise des preuves fautive, root exigé non appelé" >&2; err=1; etape_ko "vérification de a68fa54 (AC-M1 à AC-M3, AC-B1 à AC-B9)" $rc; }
  ( cd "$RACINE" && garde_hd essai-verification-5f42abc "$PY" -I banc/essai-verification-5f42abc.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  vérification de 5f42abc : batterie qui se refuse, statistiques non effacées (refus d'avant, arrêt forcé, envoi en cours), minuteur des droits non arrêté ou parti à l'installation, réparation moins stricte que le contrôle, ACL muettes, root exigé non appelé (MCP), migration non notée, remise à travers un lien" >&2; err=1; etape_ko "vérification de 5f42abc (AD-M1, AD-B1 à AD-B9)" $rc; }
  ( cd "$RACINE" && garde_hd essai-verification-a1168d0 "$PY" -I banc/essai-verification-a1168d0.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  vérification de a1168d0 : statistiques non effacées sans accord, preuve sans « non » constaté, unité laissée en échec, ACL ou /etc/ianpf mal jugés, snmp/ sans compte, porte root exigé textuelle, contrôle au milieu d'une batterie, remise en deux gestes, notice" >&2; err=1; etape_ko "vérification de a1168d0 (AE-B1 à AE-B9, p32h)" $rc; }
  ( cd "$RACINE" && garde_hd essai-listes-garde bash banc/essai-listes-garde.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  LISTES : téléchargement lancé par l'installation, minuterie rattrapée, ou NetworkNamespacePath livré" >&2; err=1; etape_ko "LISTES : téléchargement hors de la box à l'installation" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-garde-preventive bash banc/essai-garde-preventive.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  garde préventive du banc : une unité changerait d'espace réseau (portail VPN injoignable, etc.)" >&2; err=1; etape_ko "garde préventive du banc : espace réseau changé" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-resilience python3 -I banc/essai-resilience.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  résilience : journal, purge, plafonds Suricata, réglages (essai-resilience)" >&2; err=1; etape_ko "résilience (essai-resilience)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-pont-netplan bash banc/essai-pont-netplan.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  activation du pont : une carte hors pont perdrait sa configuration réseau (P26-PONT)" >&2; err=1; etape_ko "activation du pont : carte hors pont touchée (P26-PONT)" "$rc"; }
  if [ "$ROOT_OK" = 1 ]; then ( cd "$RACINE" && garde_hd essai-pont-retour bash banc/essai-pont-retour.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  activation du pont : « netplan try » ou retour arrière non armé avant le changement (P29-PONT)" >&2; err=1; etape_ko "activation du pont : retour arrière (P29-PONT)" $rc; }; else NON_JOUES_ROOT="$NON_JOUES_ROOT essai-pont-retour"; fi
  if [ "$ROOT_OK" = 1 ]; then ( cd "$RACINE" && garde_hd essai-cartes-clients-netns bash banc/essai-cartes-clients-netns.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  cartes des clients (2 à 11 ports, eth*/eno*/enp*s*/ens*, numérotation à 0 ou 1) : choix, refus ou pare-feu en défaut (essai-cartes-clients-netns)" >&2; err=1; etape_ko "cartes des clients (essai-cartes-clients-netns)" "$rc"; }; else NON_JOUES_ROOT="$NON_JOUES_ROOT essai-cartes-clients-netns"; fi
  if [ "$ROOT_OK" = 1 ]; then ( cd "$RACINE" && garde_hd essai-dns-local bash banc/essai-dns-local.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  DNS local d'Ubuntu : écouteur de resolved non coupé ou non remis (Unbound ne démarrerait pas) (essai-dns-local)" >&2; err=1; etape_ko "DNS local d'Ubuntu (essai-dns-local)" "$rc"; }; else NON_JOUES_ROOT="$NON_JOUES_ROOT essai-dns-local"; fi
  ( cd "$RACINE" && garde_hd essai-ui-reprise python3 -I banc/essai-ui-reprise.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  interface : reprise après code sans jeton, double clic ou formulaire tronqué qui coupe l'isolement, déconnexion sans jeton (revue de sécurité 8, 29 ; 77 = sauté = échec)" >&2; err=1; etape_ko "reprise et déconnexion de l'interface (essai-ui-reprise)" "$rc"; }
  # passage 30 : volet INTERFACE d'essai-elevation (vrai FastAPI, vrai service d'actions, codes TOTP) ; jamais lancé
  # jusqu'ici, il aurait vu /reglages refuser tout enregistrement sans courriel d'alerte (trouvé en vrai navigateur)
  ( cd "$RACINE" && garde_hd essai-elevation python3 -I banc/essai-elevation.py interface ) >>"$sortie" 2>&1 || { rc=$?; echo "  interface : code d'élévation, reprise après code ou réglages de /reglages refusés à tort (essai-elevation interface)" >&2; err=1; etape_ko "élévation par code dans l'interface (essai-elevation interface)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-interfaces python3 -I banc/essai-interfaces.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  page Interfaces et ports : essai, confirmation, retour ou code d'élévation en défaut (essai-interfaces, jamais lancé avant le passage 30)" >&2; err=1; etape_ko "page Interfaces et ports (essai-interfaces)" "$rc"; }
  if [ "$ROOT_OK" = 1 ]; then ( cd "$RACINE" && garde_hd essai-arbre-signe bash banc/essai-arbre-signe.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  installation : étiquette signée par une autre clé que celle de l'éditeur acceptée, ou configuration .git du dépôt exécutée (revue de sécurité 1)" >&2; err=1; etape_ko "signataire de l'étiquette (essai-arbre-signe)" "$rc"; }; else NON_JOUES_ROOT="$NON_JOUES_ROOT essai-arbre-signe"; fi
  ( cd "$RACINE" && garde_hd essai-mode-install bash banc/essai-mode-install.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  installation : une machine en banc peut être réinstallée en production (ou l'inverse) sans refus (revue de sécurité 16)" >&2; err=1; etape_ko "mode d'installation figé (essai-mode-install)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-routeur-netplan python3 -I banc/essai-routeur-netplan.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  mode routeur : carte d'administration perdue, ou configuration réseau d'origine écrasée ou supprimée (revue de sécurité 11)" >&2; err=1; etape_ko "configuration réseau gardée en mode routeur (essai-routeur-netplan)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-agent-windows-integrite python3 -I banc/essai-agent-windows-integrite.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  agent Windows : programme non authentifié exécuté en administrateur, ou SHA-256 affiché par la box faux (revue de sécurité 2)" >&2; err=1; etape_ko "intégrité de l'agent Windows (essai-agent-windows-integrite)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-maj-revue bash banc/essai-maj-revue.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  mises à jour : ordre de clé rejoué qui révoque la clé active, reprise qui laisse une version sans contrôle, ou plancher désarmé (revue de sécurité 14, 15, 20)" >&2; err=1; etape_ko "mises à jour (essai-maj-revue)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-arp-switchs bash banc/essai-arp-switchs.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  garde ARP des switchs vidée en silence sur fichier illisible (revue de sécurité 22)" >&2; err=1; etape_ko "garde ARP des switchs (essai-arp-switchs)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-revue-bas bash banc/essai-revue-bas.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  alerte Suricata fausse en mode strict, pont réglable ignoré à la désinstallation, ou secret exposé à l'installation (revue de sécurité 24, 25, 26)" >&2; err=1; etape_ko "constats bas de la revue de sécurité (essai-revue-bas)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-action-concurrence "$PY" -B banc/essai-action-concurrence.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  deux opérations root simultanées se remplacent leur plan réseau ou leur archive à installer (revue de sécurité 21)" >&2; err=1; etape_ko "concurrence des opérations root (essai-action-concurrence)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-logrotate-copies bash banc/essai-logrotate-copies.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  copies de sauvegarde dans /etc/logrotate.d : logrotate en échec toutes les heures (P29-LOGROTATE)" >&2; err=1; etape_ko "copies hors de logrotate.d (essai-logrotate-copies)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-ports-admin python3 -I banc/essai-ports-admin.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  cartes réseau : la carte de l'administration en cours pourrait être prise côté PC ou mise dans le pont (P26-ADMIN)" >&2; err=1; etape_ko "cartes d'administration (essai-ports-admin)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-ports bash banc/essai-ports.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  cartes réseau : nom codé en dur, ou port disparu non re-détecté / sans alerte (P26-PORTS)" >&2; err=1; etape_ko "cartes réseau non re-détectées (P26-PORTS)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-dns-menaces bash banc/essai-dns-menaces.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  filtrage DNS des menaces vide sans feu rouge ni alerte" >&2; err=1; etape_ko "filtrage DNS des menaces vide en silence" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-rpz-recharger bash banc/essai-rpz-recharger.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  rechargement à chaud de la zone des menaces : redémarrage d'Unbound (coupure) ou zone vide prise pour dernière zone valide" >&2; err=1; etape_ko "rechargement à chaud de la zone des menaces (RPZ-À-CHAUD)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-rejeu-filtrage "$PY" -B banc/essai-rejeu-filtrage.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  chemin de filtrage : correction de l'audit défaite (rejeu)" >&2; err=1; etape_ko "rejeu des corrections du chemin de filtrage" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-installation-hors-ligne bash banc/essai-installation-hors-ligne.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  installation : téléchargement direct (suricata-update, freshclam), mise à niveau APT ou lancement non journalisé" >&2; err=1; etape_ko "installation hors ligne (D-INSTALL-1, LISTES)" "$rc"; }
  ( cd "$RACINE" && garde_hd verif-arriere-plan "$PY" -I banc/verif-arriere-plan.py $(cd "$RACINE" && ls banc/essai-*.sh banc/preuve-*.sh | grep -v '\.bak_') ) >>"$sortie" 2>&1 || { rc=$?; echo "  banc : serveur d'arrière-plan non détaché ou nettoyage EXIT/INT/TERM absent (orphelins, P19)" >&2; err=1; etape_ko "banc : serveurs d'arrière-plan d'essai non détachés (P19)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-dns-amont-muet bash banc/essai-dns-amont-muet.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  DNS amont muet : options d'Unbound (serve-expired borné, max-rtt, retry) ou mesures qui ne jugent pas la configuration installée" >&2; err=1; etape_ko "DNS amont muet (DNS-AMONT-MUET)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-pause-maj-hote bash banc/essai-pause-maj-hote.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  pause des mises à jour du serveur de banc : attente apt, état noté/remis, filet ou reprise après interruption" >&2; err=1; etape_ko "pause des mises à jour de l'hôte (banc)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-durcissement-unites bash banc/essai-durcissement-unites.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  une unité sans besoin réseau a perdu PrivateNetwork=yes / IPAddressDeny=any, ou l'unité mixte est revenue" >&2; err=1; etape_ko "durcissement réseau des unités (ZONE-CIBLES-RÉSEAU point 3)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-cibles-explicites "$PY" -B banc/essai-cibles-explicites.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  une action viserait une machine sans l'alerte qui la justifie, ou avec une cible par défaut" >&2; err=1; etape_ko "cibles explicites (ZONE-CIBLES-RÉSEAU point 2)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-sys-suite "$PY" -B banc/essai-sys-suite.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  suite SYS : relais syslog, portail, DNS dynamique, ntfy ou coupure de port avec accord" >&2; err=1; etape_ko "suite SYS (service root)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-restes-mesures bash banc/essai-restes-mesures.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  restes de mesure (Suricata sur moins de files que la règle nft) : non retirés, ou série jouée sans inspection complète" >&2; err=1; etape_ko "restes des mesures et inspection complète (P14B-PREUVES)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-inspection-files "$PY" -B banc/essai-inspection-files.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  files d'inspection sans lecteur : plus de feu rouge « Protection en panne » ou plus d'alerte" >&2; err=1; etape_ko "inspection incomplète visible en rouge (GARDE-TOUTES-UNITÉS)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-preuve-web-voisins bash banc/essai-preuve-web-voisins.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  preuve-web : W3 jugé pendant le rechargement du minuteur des catégories (voisins IPv6)" >&2; err=1; etape_ko "preuve-web W3 (P14B-W3)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-preuve-ia-au5 bash banc/essai-preuve-ia-au5.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  preuve-ia-autonome : AU5 jugerait une décision laissée par une preuve précédente" >&2; err=1; etape_ko "preuve-ia AU5 récent (P14B-IA)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-mesure-sans-trace bash banc/essai-mesure-sans-trace.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  mesure de débit : surcharges sans unité de garde liée (une mesure tuée laisserait Suricata sur moins de files)" >&2; err=1; etape_ko "mesure sans trace (MESURE-SANS-TRACE)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-arret-propre bash banc/essai-arret-propre.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  batterie : un TERM/INT ne finit pas la série, ne remet pas l'état ou n'est pas compté comme un échec" >&2; err=1; etape_ko "arrêt propre de la batterie (ARRÊT-PROPRE)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-garde-ids "$PY" -B banc/essai-garde-ids.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  inspection nulle (files manquantes + 0 paquet) : une des deux alertes, le texte réel ou le courriel traduit manque" >&2; err=1; etape_ko "inspection nulle signalée (P14B-GARDE-IDS)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-noms-attendus bash banc/essai-noms-attendus.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  batterie : noms attendus / portail réel / câblage de la garde de sortie en défaut" >&2; err=1; etape_ko "noms attendus et portail réel de la batterie (P14B-NOMS)" "$rc"; }
  # P31-ORPHELINS (16/12/2026) : essais écrits mais joués NULLE PART jusque-là (ni porte ni batterie) ; tout essai
  # banc/essai-* et banc/preuve-* doit être joué ici, par la batterie, ou figurer dans banc/essais-exceptions.txt.
  ( cd "$RACINE" && garde_hd essai-references-essais "$PY" -I banc/essai-references-essais.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  un essai ou une preuve du banc n est joué nulle part (essai-references-essais.py)" >&2; err=1; etape_ko "un essai ou une preuve du banc n est joué nulle part (essai-references-essais.py)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-acme-webroot "$PY" -I banc/essai-acme-webroot.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  jetons ACME de la page de blocage (essai-acme-webroot.py)" >&2; err=1; etape_ko "jetons ACME de la page de blocage (essai-acme-webroot.py)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-assistance-minimisation "$PY" -I banc/essai-assistance-minimisation.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  assistance : texte envoyé au tiers non minimisé (essai-assistance-minimisation.py)" >&2; err=1; etape_ko "assistance : texte envoyé au tiers non minimisé (essai-assistance-minimisation.py)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-droits-action "$PY" -I banc/essai-droits-action.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  réparation des droits sous RestrictSUIDSGID (essai-droits-action.py)" >&2; err=1; etape_ko "réparation des droits sous RestrictSUIDSGID (essai-droits-action.py)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-faux-dns "$PY" -I banc/essai-faux-dns.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  faux DNS du banc (essai-faux-dns.py)" >&2; err=1; etape_ko "faux DNS du banc (essai-faux-dns.py)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-ia-effets "$PY" -I banc/essai-ia-effets.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  IA : socket des effets, écriture sans lien suivi (essai-ia-effets.py)" >&2; err=1; etape_ko "IA : socket des effets, écriture sans lien suivi (essai-ia-effets.py)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-horloge-demarrage "$PY" -I banc/essai-horloge-demarrage.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  machine tout juste démarrée : cache ou délai à 0 sur l horloge monotone (essai-horloge-demarrage.py)" >&2; err=1; etape_ko "machine tout juste démarrée : cache ou délai à 0 sur l horloge monotone (essai-horloge-demarrage.py)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-ia-locale "$PY" -I banc/essai-ia-locale.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  IA locale en un clic (essai-ia-locale.py)" >&2; err=1; etape_ko "IA locale en un clic (essai-ia-locale.py)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-mistral-bastion "$PY" -I banc/essai-mistral-bastion.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  assistance Mistral : clé masquée, compteur, limite d appels (essai-mistral-bastion.py)" >&2; err=1; etape_ko "assistance Mistral : clé masquée, compteur, limite d appels (essai-mistral-bastion.py)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-regles-ia "$PY" -I banc/essai-regles-ia.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  règles Suricata proposées par une IA (essai-regles-ia.py)" >&2; err=1; etape_ko "règles Suricata proposées par une IA (essai-regles-ia.py)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-ssh-durcir "$PY" -I banc/essai-ssh-durcir.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  durcissement SSH (essai-ssh-durcir.py)" >&2; err=1; etape_ko "durcissement SSH (essai-ssh-durcir.py)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-ssh-local "$PY" -I banc/essai-ssh-local.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  blocage SSH des postes internes (essai-ssh-local.py)" >&2; err=1; etape_ko "blocage SSH des postes internes (essai-ssh-local.py)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-verrou-connexion "$PY" -I banc/essai-verrou-connexion.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  verrou de connexion et accès de secours (essai-verrou-connexion.py)" >&2; err=1; etape_ko "verrou de connexion et accès de secours (essai-verrou-connexion.py)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-vpn-postes "$PY" -I banc/essai-vpn-postes.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  corrections VPN et postes (essai-vpn-postes.py)" >&2; err=1; etape_ko "corrections VPN et postes (essai-vpn-postes.py)" "$rc"; }
  garde_hd essai-cles-brutes essai_sans_droits "$PY" -I banc/essai-cles-brutes.py >>"$sortie" 2>&1 || { rc=$?; echo "  clé de traduction brute ou « box » affichée dans une page (essai-cles-brutes.py)" >&2; err=1; etape_ko "clé de traduction brute ou « box » affichée dans une page (essai-cles-brutes.py)" "$rc"; }
  garde_hd essai-noms essai_sans_droits "$PY" -I banc/essai-noms.py >>"$sortie" 2>&1 || { rc=$?; echo "  noms lisibles des machines (essai-noms.py)" >&2; err=1; etape_ko "noms lisibles des machines (essai-noms.py)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-maj-adapter bash banc/essai-maj-adapter.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  mise à jour : découpeur de la zone des menaces et profil AppArmor (essai-maj-adapter.sh)" >&2; err=1; etape_ko "mise à jour : découpeur de la zone des menaces et profil AppArmor (essai-maj-adapter.sh)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-garde-hors-dossier bash banc/essai-garde-hors-dossier.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  garde hors dossier : un essai root qui écrit dans /etc/systemd ne serait pas refusé (essai-garde-hors-dossier.sh)" >&2; err=1; etape_ko "garde hors dossier des essais root (essai-garde-hors-dossier.sh)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-p29-modes-git bash banc/essai-p29-modes-git.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  P29-EXEC : droits enregistrés dans git non contrôlés ou script en 100644 (essai-p29-modes-git.sh)" >&2; err=1; etape_ko "P29-EXEC droits git (essai-p29-modes-git.sh)" "$rc"; }
  if [ "$ROOT_OK" = 1 ]; then ( cd "$RACINE" && garde_hd essai-batterie-codes unshare -n -m --propagation private sh -c 'mount -t tmpfs essai /run/netns 2>/dev/null; ip link set lo up; exec "$@"' x bash banc/essai-batterie-codes.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  série en échec notée verte par la batterie (essai-batterie-codes.sh)" >&2; err=1; etape_ko "série en échec notée verte par la batterie (essai-batterie-codes.sh)" "$rc"; }; else NON_JOUES_ROOT="$NON_JOUES_ROOT essai-batterie-codes.sh"; fi
  if [ "$ROOT_OK" = 1 ]; then ( cd "$RACINE" && garde_hd essai-orphelins unshare -n -m --propagation private sh -c 'mount -t tmpfs essai /run/netns 2>/dev/null; ip link set lo up; exec "$@"' x bash banc/essai-orphelins.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  processus orphelin laissé par un essai (essai-orphelins.sh)" >&2; err=1; etape_ko "processus orphelin laissé par un essai (essai-orphelins.sh)" "$rc"; }; else NON_JOUES_ROOT="$NON_JOUES_ROOT essai-orphelins.sh"; fi
  if [ "$ROOT_OK" = 1 ]; then ( cd "$RACINE" && garde_hd essai-precoce-ssh unshare -n -m --propagation private sh -c 'mount -t tmpfs essai /run/netns 2>/dev/null; ip link set lo up; exec "$@"' x bash banc/essai-precoce-ssh.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  jeu précoce : SSH de secours (essai-precoce-ssh.sh)" >&2; err=1; etape_ko "jeu précoce : SSH de secours (essai-precoce-ssh.sh)" "$rc"; }; else NON_JOUES_ROOT="$NON_JOUES_ROOT essai-precoce-ssh.sh"; fi
  if [ "$ROOT_OK" = 1 ]; then ( cd "$RACINE" && garde_hd essai-dns6-lien-local unshare -n -m --propagation private sh -c 'mount -t tmpfs essai /run/netns 2>/dev/null; ip link set lo up; exec "$@"' x bash banc/essai-dns6-lien-local.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  DNS d un poste par l adresse lien local (essai-dns6-lien-local.sh)" >&2; err=1; etape_ko "DNS d un poste par l adresse lien local (essai-dns6-lien-local.sh)" "$rc"; }; else NON_JOUES_ROOT="$NON_JOUES_ROOT essai-dns6-lien-local.sh"; fi
  if [ "$ROOT_OK" = 1 ]; then ( cd "$RACINE" && garde_hd essai-pont-inondation unshare -n -m --propagation private sh -c 'mount -t tmpfs essai /run/netns 2>/dev/null; ip link set lo up; exec "$@"' x bash banc/essai-pont-inondation.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  première connexion perdue (pont inondé) (essai-pont-inondation.sh)" >&2; err=1; etape_ko "première connexion perdue (pont inondé) (essai-pont-inondation.sh)" "$rc"; }; else NON_JOUES_ROOT="$NON_JOUES_ROOT essai-pont-inondation.sh"; fi
  if [ "$ROOT_OK" = 1 ]; then ( cd "$RACINE" && garde_hd essai-garde-eno2 unshare -n -m --propagation private sh -c 'mount -t tmpfs essai /run/netns 2>/dev/null; ip link set lo up; exec "$@"' x bash banc/essai-garde-eno2.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  garde eno2 du banc (essai-garde-eno2.sh)" >&2; err=1; etape_ko "garde eno2 du banc (essai-garde-eno2.sh)" "$rc"; }; else NON_JOUES_ROOT="$NON_JOUES_ROOT essai-garde-eno2.sh"; fi
  if [ "$ROOT_OK" = 1 ]; then ( cd "$RACINE" && garde_hd essai-depots-dns-hote unshare -n -m --propagation private sh -c 'mount -t tmpfs essai /run/netns 2>/dev/null; ip link set lo up; exec "$@"' x bash banc/essai-depots-dns-hote.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  DNS de l hôte pendant la batterie (essai-depots-dns-hote.sh)" >&2; err=1; etape_ko "DNS de l hôte pendant la batterie (essai-depots-dns-hote.sh)" "$rc"; }; else NON_JOUES_ROOT="$NON_JOUES_ROOT essai-depots-dns-hote.sh"; fi
  if [ "$ROOT_OK" = 1 ]; then ( cd "$RACINE" && garde_hd essai-service-root unshare -n -m --propagation private sh -c 'mount -t tmpfs essai /run/netns 2>/dev/null; ip link set lo up; exec "$@"' x "$PY" -I banc/essai-service-root.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  service root : chemins, liens, tubes (essai-service-root.py)" >&2; err=1; etape_ko "service root : chemins, liens, tubes (essai-service-root.py)" "$rc"; }; else NON_JOUES_ROOT="$NON_JOUES_ROOT essai-service-root.py"; fi
  ( cd "$RACINE" && garde_hd essai-maj-faux-verts bash banc/essai-maj-faux-verts.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  essai MAJ-FAUX-VERTS en échec (un refus jugé sans archive compterait réussi)" >&2; err=1; etape_ko "essai maj-faux-verts (MAJ-FAUX-VERTS)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-routeur-menaces bash banc/essai-routeur-menaces.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  essai P14B-ROUTEUR en échec (menaces de référence sur les adresses d'un banc)" >&2; err=1; etape_ko "essai routeur-menaces (P14B-ROUTEUR)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-inspection-gel "$PY" banc/essai-inspection-gel.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  essai GEL-SURICATA en échec (Suricata figé : Internet coupé ou panne muette)" >&2; err=1; etape_ko "essai inspection-gel (GEL-SURICATA)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-listes-protegees "$PY" banc/essai-listes-protegees.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  essai LISTES-PROTÉGÉES en échec (une liste de menaces pourrait couper le réseau de la box)" >&2; err=1; etape_ko "essai listes-protegees (LISTES-PROTÉGÉES)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-integrite-regles "$PY" banc/essai-integrite-regles.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  essai FIN-14BIS P9 en échec (jeu de règles réduit ou référence absente sans alerte)" >&2; err=1; etape_ko "essai integrite-regles (FIN-14BIS)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-crowdsec-protege "$PY" banc/essai-crowdsec-protege.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  essai CROWDSEC-PROTÉGÉ en échec (décision CrowdSec sur une adresse protégée appliquée)" >&2; err=1; etape_ko "essai crowdsec-protege" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-sortie-p15b bash banc/essai-sortie-p15b.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  essai P15B-SORTIE en échec (résolution des noms sans demande explicite, relevé de la capture de eno2, ou sortie qui ne force pas l arrêt 97)" >&2; err=1; etape_ko "aucune sortie : noms, capture, arrêt 97 (P15B-SORTIE)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-courrier-banc bash banc/essai-courrier-banc.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  essai P16-IMAP en échec (install.sh --banc relancerait le nettoyeur des boîtes, ou la batterie poserait ses gardes avant de l arrêter)" >&2; err=1; etape_ko "nettoyeur des boîtes jamais relancé au banc, arrêté avant les gardes (P16-IMAP)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-pays-proteges "$PY" -B banc/essai-pays-proteges.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  pays sur plages de documentation : ensemble écarté ou protégé à tort (P15B-PAYS)" >&2; err=1; etape_ko "pays x listes protégées (P15B-PAYS)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-rspamadm-hors-reseau bash banc/essai-rspamadm-hors-reseau.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  rspamadm lancé sur le réseau de l'hôte (DNS 127.0.0.53 hors faux DNS, P16Q)" >&2; err=1; etape_ko "rspamadm hors réseau (P16Q)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-minuteries-banc bash banc/essai-minuteries-banc.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  minuteries du banc : téléchargement repris, CAPI non vérifiée coupée, install.sh --banc qui active une minuterie, ou verrou NTP absent (MINUTERIES-BANC)" >&2; err=1; etape_ko "aucune minuterie qui télécharge après une batterie (MINUTERIES-BANC)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-capi-paquet bash banc/essai-capi-paquet.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  le paquet crowdsec s inscrirait seul à la CAPI (préréglage debconf absent ou après l apt) (CAPI-PAQUET)" >&2; err=1; etape_ko "paquet crowdsec sans inscription CAPI (CAPI-PAQUET)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-bak-regle bash banc/essai-bak-regle.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  copie de secours .bak_ qui pourrait en écraser une autre (nom fixe ou copie sans cp -n) (BAK-REGLE)" >&2; err=1; etape_ko "copies .bak_ jamais écrasées (BAK-REGLE)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-preuve-courrier-unite bash banc/essai-preuve-courrier-unite.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  preuve-courrier : unité de preuve différente de la production (groupe clamav…), D12 faux, ou socket clamd pas recréée" >&2; err=1; etape_ko "preuve-courrier (P14B-COURRIER)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-syslog-relais-sans-reseau "$PY" -B banc/essai-syslog-relais-sans-reseau.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  relais syslog : il ouvrirait le réseau, ou son unité aurait perdu PrivateNetwork=yes / AF_UNIX seul" >&2; err=1; etape_ko "relais syslog sans réseau (P14B-SYSLOG)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-switch "$PY" -B banc/essai-switch.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  switchs : coupure de port, ports protégés ou épinglage" >&2; err=1; etape_ko "switchs" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-zone-tolerante bash banc/essai-zone-tolerante.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  zone des menaces : refusée entière pour un commentaire ou une ligne, ou dernière zone valide perdue" >&2; err=1; etape_ko "zone des menaces tolérante (ZONE-CIBLES-RÉSEAU)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-ia-autonome "$PY" -B banc/essai-ia-autonome.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  IA : une action viserait une adresse sans le signalement récent qui la justifie (IA-CIBLE), ou garde-fou levé" >&2; err=1; etape_ko "IA : cible prouvée par le signalement cité (IA-CIBLE)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-listes-echec bash banc/essai-listes-echec.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  mise à jour des listes tuée : listes précédentes perdues, fichier à moitié écrit ou alerte absente" >&2; err=1; etape_ko "mise à jour des listes tuée en pleine écriture" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-antivirus-maj bash banc/essai-antivirus-maj.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  mises à jour de l'antivirus : coupure, alerte des 7 jours ou textes manquants" >&2; err=1; etape_ko "mises à jour de l'antivirus (choix de l'exploitant)" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-relance-paquets bash banc/essai-relance-paquets.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  relance après paquets : fichier supprimé non relevé, relance en bloc, santé ratée sans alerte, ou DNS coupé" >&2; err=1; etape_ko "relance des services après mise à jour des paquets" "$rc"; }
  ( cd "$RACINE" && garde_hd essai-maj-retour-duree bash banc/essai-maj-retour-duree.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  retour automatique d'une mise à jour : Unbound relancé ou tué sans raison, plantages ignorés" >&2; err=1; etape_ko "retour automatique d'une mise à jour : Unbound relancé ou tué sans raison, plantages ignorés" $rc; }
  ( cd "$RACINE" && garde_hd essai-droits-etc bash banc/essai-droits-etc.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  droits de /etc/ianpf : dérive non détectée ou dossier retouché" >&2; err=1; etape_ko "droits de /etc/ianpf : dérive non détectée ou dossier retouché" $rc; }
  ( cd "$RACINE" && garde_hd essai-preuve-antivirus-a-blanc bash banc/essai-preuve-antivirus-a-blanc.sh ) >>"$sortie" 2>&1 || { rc=$?; echo "  preuve-antivirus : ordre arrêt/masque/restauration ou trap incorrects" >&2; err=1; etape_ko "preuve-antivirus : ordre arrêt/masque/restauration ou trap incorrects" $rc; }
  ( cd "$RACINE" && garde_hd essai-antivirus "$PY" -I banc/essai-antivirus.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  antivirus du courrier : panne de clamd sans relance ou sans alerte" >&2; err=1; etape_ko "antivirus du courrier : panne de clamd sans relance ou sans alerte" $rc; }
  ( cd "$RACINE" && garde_hd essai-sortie-json "$PY" -I banc/essai-sortie-json.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  sortie JSON : une réponse JSON mêlée au journal ou à une sortie héritée" >&2; err=1; etape_ko "sortie JSON : une réponse JSON mêlée au journal ou à une sortie héritée" $rc; }
  ( cd "$RACINE" && garde_hd essai-netns-seccomp "$PY" -I banc/essai-netns-seccomp.py ) >>"$sortie" 2>&1 || { rc=$?; echo "  « ip netns exec » sous un filtre d'appels système sans mount (passage 11b)" >&2; err=1; etape_ko "« ip netns exec » sous un filtre d'appels système sans mount (passage 11b)" $rc; }
  echo "contrôle 4/5 : démarrage à blanc de l'agent et alertes de panne" >&2
  if [ "$(id -u)" = 0 ] && command -v nft >/dev/null && command -v unshare >/dev/null; then
    garde_hd essai-pare-feu-nft bash "$RACINE/banc/essai-pare-feu-nft.sh" >>"$sortie" 2>&1 || { rc=$?; echo "  jeu de règles refusé par « nft -c »" >&2; err=1; etape_ko "jeu de règles refusé par « nft -c »" $rc; }
    garde_hd essai-box-non-reliee bash "$RACINE/banc/essai-box-non-reliee.sh" >>"$sortie" 2>&1 || { rc=$?; echo "  box non reliée : nom ElectroniSafe demandé à la recompilation" >&2; err=1; etape_ko "box non reliée : nom ElectroniSafe demandé à la recompilation" $rc; }
    garde_hd essai-dans-netns bash "$RACINE/banc/essai-dans-netns.sh" >>"$sortie" 2>&1 || { rc=$?; echo "  dans_netns : enveloppe « ip netns exec » dans un service déjà placé" >&2; err=1; etape_ko "dans_netns : enveloppe « ip netns exec » dans un service déjà placé" $rc; }
  elif [ "$ESSAI" = 1 ]; then
    # porte de construction (10/12/2026) : hors root, la porte se joue en entier SAUF ces 3 essais, qui EXIGENT root
    # (nft -c dans un espace réseau neuf, unshare). Dit en clair ; archive d'ESSAI seulement (--cle-essai) : une
    # version livrable se construit en root, où ils sont joués.
    echo "  exige root : « nft -c » (essai-pare-feu-nft), essai-box-non-reliee, essai-dans-netns,${NON_JOUES_ROOT:- aucun autre} NON joués ici (root, nft et unshare requis) — archive d'essai seulement, jamais livrable" >&2
  else
    echo "  exige root : « nft -c » impossible ici (root, nft et unshare requis) : version NON livrable" >&2; err=1; etape_ko "contrôle 5 exige root (nft -c, unshare)" 1
  fi
  echo "contrôle 5/5 : jeu de règles complet passé à « nft -c »" >&2
  # Y-B10 : passage de fin, une fois, SIGPIPE IGNORÉ (production : unités systemd) ; tube fermé ou hors dossier = refus
  # REJEU-NOMME (après 3127133) : l'essai en échec est NOMMÉ (« REJEU-ECHEC <essai> (code N) ») dans REFUS ÉTAPE
  if ! garde_hd_rejouer; then
    if ! grep -q '^TUBE-FERMÉ\|^HORS-DOSSIER' "$GARDE_HD_JOURNAL" 2>/dev/null; then
      err=1; etape_ko "passage de fin SIGPIPE ignoré : $(grep -m1 '^REJEU-ECHEC' "$GARDE_HD_JOURNAL" 2>/dev/null || echo 'essai en échec NON nommé')" 1
    fi
    echo "  ESSAI(S) EN ÉCHEC AU PASSAGE DE FIN (SIGPIPE ignoré) :" >&2; grep '^REJEU-ECHEC' "$GARDE_HD_JOURNAL" 2>/dev/null | sed 's/^/    /' >&2
  fi
  echo "passage de fin : $(wc -l < "$GARDE_HD_REJEU" | tr -d ' ') essai(s) rejoué(s) SIGPIPE ignoré" >&2
  rm -f "$GARDE_HD_REJEU"; unset GARDE_HD_REJEU
  # GARDE HORS DOSSIER : refus prioritaire, il nomme l'essai et le chemin (rien n'a été remis : à examiner à la main)
  if grep -q '^HORS-DOSSIER' "$GARDE_HD_JOURNAL" 2>/dev/null; then
    err=1; ETAPE_KO="essai root hors de son dossier : $(grep -m1 '^HORS-DOSSIER.* : ' "$GARDE_HD_JOURNAL")"
    echo "  ESSAI(S) LANCÉ(S) EN ROOT HORS DE LEUR DOSSIER (rien n'a été remis ni retiré) :" >&2; grep '^HORS-DOSSIER' "$GARDE_HD_JOURNAL" | sed 's/^/    /' >&2
  elif grep -q '^TUBE-FERMÉ' "$GARDE_HD_JOURNAL" 2>/dev/null; then
    # porte du 17/12 : un essai dont une sortie s'est perdue dans un tube fermé tôt (« write error: Broken pipe »)
    err=1; ETAPE_KO="sortie d'essai perdue (tube fermé) : $(grep -m1 '^TUBE-FERMÉ' "$GARDE_HD_JOURNAL")"
    echo "  ESSAI(S) AVEC « Broken pipe » DANS LEUR SORTIE :" >&2; grep '^TUBE-FERMÉ' "$GARDE_HD_JOURNAL" | sed 's/^/    /' >&2
  fi
  rm -f "$GARDE_HD_JOURNAL"
  if [ "$err" != 0 ]; then
    echo "REFUS : contrôles avant paquet en échec — aucune archive produite. Détail :" >&2
    grep -m40 -E 'ECHEC|Error|error|erreur|:[0-9]+:' "$sortie" | sed 's/^/  /' >&2
  fi
  [ -n "${IANPF_CONSTRUCTION_JOURNAL:-}" ] && cp "$sortie" "$IANPF_CONSTRUCTION_JOURNAL" 2>/dev/null
  [ "$err" != 0 ] && echo "REFUS ÉTAPE : ${ETAPE_KO:-contrôle avant paquet} — sortie complète : ${IANPF_CONSTRUCTION_JOURNAL:-non gardée (IANPF_CONSTRUCTION_JOURNAL)}" >&2
  rm -f "$sortie"
  return "$err"
}
if [ "${IANPF_CONSTRUIRE_CASSEE:-0}" = 1 ]; then
  MB=$(sed -n 's/^MODE=//p' "${IANPF_CONF:-/etc/ianpf/ianpf.conf}" 2>/dev/null | tr -d '"' | head -1)
  [ "$ESSAI" = 1 ] && [ "$MB" = banc ] || { echo "REFUS : IANPF_CONSTRUIRE_CASSEE seulement avec --cle-essai sur le banc" >&2; exit 1; }
  echo "ATTENTION : contrôles avant paquet SAUTÉS (version volontairement cassée d'une preuve du banc)" >&2
else
  # passage 30 : MODE=banc dans un modèle = refus IMMÉDIAT (avant plusieurs minutes de contrôles) ; même contrôle
  # repris plus bas sur l'archive elle-même
  if grep -rlE '^[[:space:]]*MODE=["]?banc' --exclude='*.bak*' "$RACINE/etc" >/dev/null 2>&1; then
    echo "REFUS : MODE=banc dans un modèle livré :" >&2; grep -rlE '^[[:space:]]*MODE=["]?banc' --exclude='*.bak*' "$RACINE/etc" >&2; exit 1
  fi
  controles_avant_paquet || exit 1
fi

# --- clé privée : hors de l'arbre, Ed25519, chiffrée
[ -f "$CLE" ] || { echo "clé privée introuvable : $CLE" >&2; exit 1; }
CLE_ABS=$(cd "$(dirname "$CLE")" && pwd -P)/$(basename "$CLE")
case "$CLE_ABS" in "$RACINE"/*) echo "REFUS : la clé privée est dans l'arbre du projet ($CLE_ABS). Elle doit rester hors ligne." >&2; exit 1;; esac
PHRASE=""
trap 'PHRASE=""; unset PHRASE' EXIT
cle() {   # openssl avec la phrase sur l'entrée standard (variable non exportée)
  if [ -n "$PHRASE" ]; then openssl "$@" -passin stdin < <(printf '%s\n' "$PHRASE"); else openssl "$@" < /dev/null; fi
}
if grep -q 'ENCRYPTED PRIVATE KEY' "$CLE_ABS"; then
  if [[ ${IANPF_CLE_PASS_FD:-} =~ ^[3-9]$ ]]; then   # automatisation : phrase lue sur un descripteur (ex. 3< <(pass show …))
    IFS= read -r PHRASE <&"$IANPF_CLE_PASS_FD" || true; eval "exec ${IANPF_CLE_PASS_FD}<&-"
  else
    read -r -s -p "Phrase de passe de la clé de signature : " PHRASE < /dev/tty; echo >&2
  fi
elif [ $ESSAI = 1 ]; then
  MODE_BANC=$(sed -n 's/^[[:space:]]*MODE=["]*\([a-z]*\).*/\1/p' "${IANPF_CONF:-/etc/ianpf/ianpf.conf}" 2>/dev/null | tail -1 || true)   # P29 : fichier absent -> refus EXPLIQUÉ (pipefail sortait en silence, code 2)
  [ "$MODE_BANC" = banc ] || { echo "REFUS : --cle-essai (clé non chiffrée) n'est permis que sur le banc (MODE=banc)." >&2; exit 1; }
  echo "AVERTISSEMENT : clé d'ESSAI non chiffrée — archive bonne pour le banc seulement." >&2
else
  echo "REFUS : clé privée non chiffrée. Créer la clé avec outils/creer-cle-signature.sh." >&2; exit 1
fi
cle pkey -in "$CLE_ABS" -noout -text 2>/dev/null | grep -q 'ED25519 Private-Key' \
  || { echo "phrase de passe fausse ou clé qui n'est pas une clé privée Ed25519" >&2; exit 1; }

# --- date figée (reproductibilité)
[[ ${SOURCE_DATE_EPOCH:-} =~ ^[0-9]{9,11}$ ]] || { echo "SOURCE_DATE_EPOCH requis (date de la version en secondes, ex. \$(date -d 2026-12-01 +%s))" >&2; exit 1; }

TRAVAIL=$(mktemp -d)
# INCIDENT-SOURCES (10/12/2026) : le dossier de construction est une COPIE jetable ; jamais vide, « / », la racine des
# sources ni un dossier dessous (tout retrait s'y fait, jamais dans l'arbre)
case "$TRAVAIL" in ""|/|"$RACINE"|"$RACINE"/*|/mnt/?|/mnt/?/) echo "REFUS : dossier de construction interdit : '$TRAVAIL'" >&2; exit 1 ;; esac
[ -d "$TRAVAIL" ] && [ -z "$(ls -A "$TRAVAIL")" ] || { echo "REFUS : dossier de construction non vide ou absent : '$TRAVAIL'" >&2; exit 1; }
trap 'PHRASE=""; unset PHRASE; case "$TRAVAIL" in /tmp/*|/var/tmp/*) rm -rf -- "$TRAVAIL" ;; esac' EXIT
HAUT=ianpf-$V
STAGE=$TRAVAIL/$HAUT
mkdir -p "$STAGE"

# --- liste EXPLICITE des chemins autorisés (dossier de l'arbre -> dossier sur la box)
#     etc/ devient etc-modeles/ (même disposition que /opt/ianpf posée par install.sh)
DOSSIERS="bin:bin agent:agent ui:ui banc:banc regles:regles etc:etc-modeles outils:outils docs:docs"
LISTE=$TRAVAIL/liste-source
SUSPECTS=$TRAVAIL/suspects
: > "$LISTE"; : > "$SUSPECTS"
for paire in $DOSSIERS; do
  src=${paire%%:*}; dst=${paire##*:}
  [ -d "$RACINE/$src" ] || { echo "dossier manquant : $src" >&2; exit 1; }
  if [ -n "$(find "$RACINE/$src" -type l -print -quit)" ]; then
    echo "REFUS : lien symbolique dans $src (interdit dans une version)" >&2; exit 1
  fi
  # fichiers suspects : refus net (jamais ignorés en silence)
  ( cd "$RACINE" && find "$src" -type f \( -iname '*.key' -o -name '.env' -o -name '.env.*' -o -name 'id_*' \
      -o -iname '*.pem' -o -name '*.bak*' -o -iname '*.p12' -o -iname '*.pfx' -o -iname '*.kdbx' \
      -o -iname 'dbip-*' \) \
      ! -path 'etc/cle-versions.pem' ! -path 'etc/cle-versions-secours.pem' ! -path 'etc/cle-licences-editeur.pem' ) >> "$SUSPECTS"
  # produits de compilation : écartés (régénérés par Python)
  ( cd "$RACINE/$src" && find . -type f ! -path '*/__pycache__/*' ! -name '*.pyc' ! -name '*.pyo' \
      | sed 's#^\./##' ) | while IFS= read -r f; do printf '%s\t%s\n' "$src/$f" "$dst/$f"; done >> "$LISTE"
done
if [ -s "$SUSPECTS" ]; then
  echo "REFUS : fichiers suspects dans l'arbre (clés, secrets, sauvegardes) — à retirer :" >&2
  sed 's/^/  /' "$SUSPECTS" >&2; exit 1
fi
[ -f "$RACINE/LICENCE" ] || { echo "LICENCE manquante" >&2; exit 1; }
printf 'LICENCE\tLICENCE\n' >> "$LISTE"
[ -f "$RACINE/COPYING" ] || { echo "COPYING manquant" >&2; exit 1; }
printf 'COPYING\tCOPYING\n' >> "$LISTE"
# audit interne MAJ-1 : l'installateur lui-même est couvert par la signature et par SHA256SUMS
[ -f "$RACINE/install.sh" ] || { echo "install.sh manquant" >&2; exit 1; }
printf 'install.sh\tinstall.sh\n' >> "$LISTE"
# audit interne MAJ-12 : notes internes d'intégration et de reprise du banc (adresses, comptes d'essai) jamais livrées
sed -i '/^docs\/integration\//d' "$LISTE"
sort -t$'\t' -k2,2 -o "$LISTE" "$LISTE"

# copie : fins de ligne Unix pour tout fichier texte (l'arbre peut venir d'un poste Windows)
while IFS=$'\t' read -r src dst; do
  [[ $dst =~ ^[A-Za-z0-9._+/-]+$ ]] && [[ $dst != *..* ]] || { echo "nom de fichier refusé : $dst" >&2; exit 1; }
  mkdir -p "$STAGE/$(dirname "$dst")"
  if grep -Iq . "$RACINE/$src" 2>/dev/null; then sed 's/\r$//' "$RACINE/$src" > "$STAGE/$dst"
  else cat "$RACINE/$src" > "$STAGE/$dst"; fi
done < "$LISTE"
printf '%s\n' "$V" > "$STAGE/VERSION"

# garde-fou (mode banc dans le paquet) : le paquet livré ne s'active JAMAIS en mode banc par défaut
if grep -rlE '^[[:space:]]*MODE=["]?banc' "$STAGE/etc-modeles" >/dev/null 2>&1; then
  echo "REFUS : MODE=banc dans un modèle livré :" >&2; grep -rlE '^[[:space:]]*MODE=["]?banc' "$STAGE/etc-modeles" >&2; exit 1
fi
if grep -qE '^[[:space:]]*MODE=["]?banc' "$STAGE/install.sh" || ! grep -q -- '--banc) MODE=banc ;;' "$STAGE/install.sh"; then
  echo "REFUS : install.sh doit exiger --banc pour le mode banc (jamais par défaut)" >&2; exit 1
fi
# levée de la validation DNSSEC du banc (faux DNS) : seulement dans le bloc gardé par MODE=banc de ianpf-unbound-conf
if ! awk '/^if \[ "\$\{MODE:-\}" = banc \] && \[ -s "\$FAUX_DNS" \]; then/ { g = 1 }
          g && /^fi$/ { g = 0; next }
          !g && /domain-insecure/ && !/^[[:space:]]*#/ { print FILENAME ":" NR ": " $0; bad = 1 }
          END { exit bad }' "$STAGE/bin/ianpf-unbound-conf" >&2 \
   || ! grep -q '^if \[ "\${MODE:-}" = banc \] && \[ -s "\$FAUX_DNS" \]; then' "$STAGE/bin/ianpf-unbound-conf"; then
  echo "REFUS : ianpf-unbound-conf lève DNSSEC hors du bloc réservé au banc" >&2; exit 1
fi
# garde-fou : aucune clé privée dans le paquet, quel que soit le nom du fichier
if grep -rlE -- '-----BEGIN ([A-Z ]+ )?PRIVATE KEY-----' "$STAGE" >/dev/null 2>&1; then
  echo "REFUS : une clé privée se trouve dans les fichiers à livrer :" >&2
  grep -rlE -- '-----BEGIN ([A-Z ]+ )?PRIVATE KEY-----' "$STAGE" >&2; exit 1
fi

# --- dépendances déclarées (paquets Debian/Ubuntu), licence SPDX, portée
#     paquet | licence (expression SPDX) | requis/optionnel/facultatif/banc/telecharge | remarque
#     « donnees-* » : données (type « data », sans purl) ; « telecharge » = jamais livré (scope « excluded »)
DEPS=$TRAVAIL/dependances.tsv
cat > "$DEPS" <<'EOF'
nftables	GPL-2.0-only	requis
conntrack	GPL-2.0-or-later	requis
suricata	GPL-2.0-only	requis
suricata-update	GPL-2.0-only	requis
crowdsec	MIT	requis
crowdsec-firewall-bouncer	MIT	requis
crowdsec-firewall-bouncer-nftables	MIT	requis	dépôt signé de l'éditeur (D15), à la place du précédent
ca-certificates	MPL-2.0 AND GPL-2.0-or-later	requis	dépôts signés des éditeurs (D15)
gnupg	GPL-3.0-or-later	requis	vérification des clés des dépôts (D15), outil séparé, non lié
unbound	BSD-3-Clause	requis
unbound-anchor	BSD-3-Clause	requis
rspamd	Apache-2.0	requis
redis-server	BSD-3-Clause OR AGPL-3.0-only	requis	licence selon la version de la distribution (7.x BSD-3-Clause ; 8.x tri-licence dont AGPL-3.0) ; service séparé, non lié
clamav-daemon	GPL-2.0-only	requis
clamav-freshclam	GPL-2.0-only	requis
postfix	IPL-1.0 OR EPL-2.0	requis
python3	PSF-2.0	requis
python3-yaml	MIT	requis
python3-fastapi	MIT	requis
python3-uvicorn	BSD-3-Clause	requis
python3-jinja2	BSD-3-Clause	requis
python3-cryptography	Apache-2.0 OR BSD-3-Clause	requis	connecteur portail (chiffrement de la sauvegarde de configuration)
snmp	Net-SNMP	requis	commandes snmpget/snmpwalk/snmpset (option SWITCH_COUPURE)
jq	MIT	requis
curl	curl	requis
qrencode	LGPL-2.1-or-later	requis
openssl	Apache-2.0	requis
wireguard-tools	GPL-2.0-only	requis
inotify-tools	GPL-2.0-or-later	requis
tcpdump	BSD-3-Clause	requis
bridge-utils	GPL-2.0-or-later	requis
dnsutils	MPL-2.0	requis
tar	GPL-3.0-or-later	requis	mises à jour (ianpf-maj)
gzip	GPL-3.0-or-later	requis	mises à jour (ianpf-maj)
systemd	LGPL-2.1-or-later	requis
samba	GPL-3.0-or-later	requis	partage des sauvegardes (instance propre de la box)
samba-vfs-modules	GPL-3.0-or-later	requis	shadow_copy2 (versions précédentes)
btrfs-progs	GPL-2.0-only	requis	instantanés des sauvegardes
chrony	GPL-2.0-only	requis	heure servie au réseau local
ieee-data	LicenseRef-IEEE-public-data	requis	base des fabricants (inventaire)
ppp	BSD-3-Clause AND GPL-2.0-or-later	requis	accès Internet PPPoE du mode routeur (pppd, greffons pppoe et passwordfd) ; licence à confirmer sur /usr/share/doc/ppp/copyright
dnsmasq-base	GPL-2.0-only OR GPL-3.0-only	requis	serveur DHCP de la box (DHCP seul, port=0), désactivé par défaut
iproute2	GPL-2.0-or-later	requis	tc + CAKE (priorité de bande passante), ip (mode routeur)
iperf3	BSD-3-Clause	facultatif	mesure de débit QoS (si installé à la main ; non installé par install.sh)
strongswan-swanctl	GPL-2.0-or-later	requis	VPN IPsec IKEv2 (désactivé par défaut)
charon-systemd	GPL-2.0-or-later	requis	VPN IPsec IKEv2 : démon lancé seulement si IPsec est activé
libstrongswan-standard-plugins	GPL-2.0-or-later	requis	VPN IPsec : greffons openssl (ECP, AES-GCM)
python3-argon2	MIT	requis	VPN : empreintes argon2id des mots de passe des utilisateurs
rsyslog	GPL-3.0-or-later AND Apache-2.0 AND LGPL-3.0-or-later	requis	journaux distants (instance dédiée, option coupée par défaut)
rsyslog-gnutls	GPL-3.0-or-later	requis	TLS des journaux distants (GnuTLS LGPL-2.1-or-later)
snmpd	Net-SNMP	requis	agent SNMP lecture seule (option coupée par défaut)
certbot	Apache-2.0	requis	certificat Let's Encrypt de l'interface (option coupée par défaut)
python3-weasyprint	BSD-3-Clause	optionnel	PDF des rapports (installé seulement s'il est disponible)
pebble	MIT	banc	serveur ACME d'essai (banc d'essai uniquement, installé par banc/preuve-systeme.sh)
tesseract-ocr	Apache-2.0	requis	nettoyeur de boîtes mail : lecture du texte des images (OCR local)
tesseract-ocr-fra	Apache-2.0	requis	données de langue française (tessdata)
tesseract-ocr-eng	Apache-2.0	requis	données de langue anglaise (tessdata)
python3-pil	MIT-CMU	requis	Pillow : réduction des images avant OCR (licence HPND / MIT-CMU)
publicsuffix	MPL-2.0	requis	liste publique des suffixes (domaine d'organisation, alignement DMARC)
zstd	BSD-3-Clause OR GPL-2.0-only	requis	décompression de l'archive du moteur de l'IA locale (.tar.zst)
dovecot-imapd	LGPL-2.1-only AND MIT	banc	serveur IMAP de test, banc d'essai uniquement
python3-dkim	Zlib	banc	signature DKIM de test, banc d'essai uniquement (dkimpy)
donnees-cldr-noms-pays	Unicode-3.0	requis	noms des pays et continents (ui/langues/pays), Unicode CLDR via Babel
donnees-dbip-country-lite	CC-BY-4.0	telecharge	DB-IP IP to Country Lite : téléchargée par la box si un pays est choisi, jamais livrée ; attribution affichée sur /pays
donnees-ut1-blacklists	CC-BY-SA-4.0	telecharge	listes UT1 (Université Toulouse Capitole) du filtrage web : téléchargées par la box, jamais livrées
smbclient	GPL-3.0-or-later	banc	banc d'essai uniquement
swaks	GPL-2.0-or-later	banc	banc d'essai uniquement
nmap	LicenseRef-NPSL	banc	banc d'essai uniquement (Nmap Public Source License)
hping3	GPL-2.0-only	banc	banc d'essai uniquement
EOF

# --- SBOM CycloneDX 1.5 + SHA256SUMS internes (Python, sortie déterministe)
"$PY" -I - "$STAGE" "$V" "$SOURCE_DATE_EPOCH" "$DEPS" "$RACINE/install.sh" <<'PY'
import hashlib, json, os, re, sys, time, uuid
stage, version, epoch, deps_path, install = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5]

def h(p):
    d = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            d.update(b)
    return d.hexdigest()

fichiers = []
for racine, dirs, noms in os.walk(stage):
    for n in noms:
        rel = os.path.relpath(os.path.join(racine, n), stage).replace(os.sep, "/")
        if rel not in ("sbom.cdx.json", "SHA256SUMS"):
            fichiers.append(rel)
fichiers.sort()
empreintes = {f: h(os.path.join(stage, f)) for f in fichiers}

deps = []
for ligne in open(deps_path, encoding="utf-8"):
    ligne = ligne.rstrip("\n")
    if not ligne.strip():
        continue
    nom, lic, portee, note = (ligne.split("\t") + ["", "", "", ""])[:4]
    deps.append((nom, lic, portee, note))

# cohérence : tout paquet installé par install.sh doit être déclaré dans la SBOM.
# P21 (11/12/2026) : la lecture ignore les commentaires shell et le texte entre guillemets (messages « echo ») ;
# chaque jeton restant d'une ligne d'installation doit être une option, un descripteur de redirection, une variable
# résolue par une affectation simple de install.sh, ou un nom de paquet Debian valide — sinon REFUS (rien n'est
# ignoré en silence). Avant P21, le commentaire P19 « … vers le candidat … gnupg 2.4.8-4ubuntu3.1 » donnait
# 7 faux paquets et refusait la construction au banc (passage 21, preuve-maj §13).
NOM_DEBIAN = re.compile(r"[a-z0-9][a-z0-9.+-]+")   # Debian Policy §5.6.1 (au moins 2 caractères)

def ligne_utile(l):
    """La ligne shell sans commentaire (# en début de mot, hors guillemets) ni texte entre guillemets."""
    out, q, prec = [], None, " "
    for c in l:
        if q:
            if c == q:
                q = None
        elif c in "\"'":
            q = c
        elif c == "#" and prec in " \t;(":
            break
        else:
            out.append(c)
        prec = c
    return "".join(out)

if os.path.exists(install):
    lignes = [ligne_utile(l) for l in open(install, encoding="utf-8").read().replace("\\\n", " ").split("\n")]
    valeurs = {}   # VAR=paquet (affectations simples ; une variable peut prendre plusieurs valeurs selon les branches)
    for l in lignes:
        for m in re.finditer(r"(?:^|[\s;&|{(])([A-Z_][A-Z0-9_]*)=([^\s;&|)]*)", l):
            valeurs.setdefault(m.group(1), set()).add(m.group(2))
    installes, illisibles = set(), []
    for l in lignes:
        for m in re.finditer(r"(?:apt-get install|apt_sans_ubuntu (?:obligatoire|facultatif))([^\n>|&;]*)", l):
            jetons, i = m.group(1).split(), 0
            while i < len(jetons):
                t = jetons[i]; i += 1
                if t == "-o":
                    i += 1                     # valeur de l'option apt (-o Dpkg::Options::=…)
                elif t.startswith("-") or t.isdigit() or t in ("{", "}"):
                    continue                   # option, descripteur de redirection (2>&1)
                elif re.fullmatch(r"\$\{?[A-Z_][A-Z0-9_]*\}?", t):
                    nom = t.strip("${}")
                    if nom not in valeurs:
                        illisibles.append(t)
                    for v in valeurs.get(nom, ()):
                        if v == "" or v.endswith("-"):
                            continue           # vide, ou retrait de paquet dans la même transaction (« suricata-update- »)
                        if NOM_DEBIAN.fullmatch(v):
                            installes.add(v)
                        else:
                            illisibles.append(t + "=" + v)
                elif t.startswith("$"):
                    continue                   # "$@" et autres paramètres de fonction (déjà retirés avec les guillemets)
                elif NOM_DEBIAN.fullmatch(t):
                    installes.add(t)
                else:
                    illisibles.append(t)
    if illisibles:
        sys.exit("REFUS : jetons illisibles sur une ligne d'installation de install.sh : " + ", ".join(sorted(set(illisibles))))
    manquants = sorted(installes - {d[0] for d in deps})
    if manquants:
        sys.exit("REFUS : paquets installés par install.sh absents de la SBOM : " + ", ".join(manquants))
    if os.environ.get("IANPF_SBOM_PAQUETS"):
        open(os.environ["IANPF_SBOM_PAQUETS"], "w", encoding="utf-8").write("\n".join(sorted(installes)) + "\n")

graine = hashlib.sha256(("ianpf-" + version + "\n" + "".join(f"{empreintes[f]}  {f}\n" for f in fichiers)).encode()).hexdigest()
serial = "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, "https://electronisafe.cloud/ianpf/sbom/" + graine))
gpl = [{"license": {"id": "GPL-3.0-or-later"}}]

def licence(expr):
    if " OR " in expr or " AND " in expr:
        return [{"expression": expr}]
    if expr.startswith("LicenseRef-"):
        return [{"license": {"name": expr}}]
    return [{"license": {"id": expr}}]

composants = []
for f in fichiers:
    composants.append({"type": "file", "bom-ref": "fichier:" + f, "name": f,
                       "hashes": [{"alg": "SHA-256", "content": empreintes[f]}], "licenses": gpl})
refs_deps = []
for nom, lic, portee, note in sorted(deps):
    ref = "deb:" + nom
    portee_cdx = {"requis": "required", "telecharge": "excluded"}.get(portee, "optional")
    if nom.startswith("donnees-"):   # données (noms CLDR embarqués, bases téléchargées) : pas un paquet Debian
        ref = "donnees:" + nom[8:]
        c = {"type": "data", "bom-ref": ref, "name": nom[8:], "scope": portee_cdx, "licenses": licence(lic),
             "properties": [{"name": "ianpf:portee", "value": portee}]}
    else:
        c = {"type": "application", "bom-ref": ref, "name": nom, "purl": "pkg:deb/debian/" + nom,
             "scope": portee_cdx, "licenses": licence(lic),
             "properties": [{"name": "ianpf:portee", "value": portee}]}
    if note:
        c["properties"].append({"name": "ianpf:remarque", "value": note})
    composants.append(c)
    refs_deps.append(ref)

bom = {
    "bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": serial, "version": 1,
    "metadata": {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch)),
        "tools": {"components": [{"type": "application", "name": "construire-version.sh",
                                  "group": "ianpf", "version": version}]},
        "component": {"type": "application", "bom-ref": "ianpf", "name": "ianpf", "version": version,
                      "description": "IA-N Pare-feu - box de securite reseau libre", "licenses": gpl,
                      "supplier": {"name": "ElectroniSafe"}},
        "properties": [{"name": "ianpf:source_date_epoch", "value": str(epoch)}],
    },
    "components": composants,
    "dependencies": [{"ref": "ianpf", "dependsOn": refs_deps}],
}
with open(os.path.join(stage, "sbom.cdx.json"), "w", encoding="utf-8", newline="\n") as f:
    json.dump(bom, f, ensure_ascii=False, indent=1, sort_keys=False)
    f.write("\n")
tous = sorted(fichiers + ["sbom.cdx.json"])
with open(os.path.join(stage, "SHA256SUMS"), "w", encoding="utf-8", newline="\n") as f:
    for p in tous:
        f.write(f"{h(os.path.join(stage, p))}  {p}\n")
print(f"  {len(fichiers)} fichiers, {len(deps)} dépendances déclarées")
PY

# --- archive reproductible : ordre fixe, date fixe, propriétaire 0:0, droits fixés
( cd "$STAGE" && find . -type f | sed 's#^\./##' | sort ) > "$TRAVAIL/tous"
grep -E '^(bin/ianpf-[a-z0-9-]+|banc/[^/]+\.sh|outils/[^/]+\.sh)$' "$TRAVAIL/tous" | grep -vx 'bin/ianpf-conf.sh' | sed "s#^#$HAUT/#" > "$TRAVAIL/exec" || true
grep -vxF -f <(sed "s#^$HAUT/##" "$TRAVAIL/exec") "$TRAVAIL/tous" | sed "s#^#$HAUT/#" > "$TRAVAIL/normal"
OPTS=(--format=gnu --sort=name --mtime=@"$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner --no-recursion)
( cd "$TRAVAIL" && tar "${OPTS[@]}" --mode=0644 -cf archive.tar -T normal )
[ -s "$TRAVAIL/exec" ] && ( cd "$TRAVAIL" && tar "${OPTS[@]}" --mode=0755 -rf archive.tar -T exec )
mkdir -p "$SORTIE"
A=$SORTIE/ianpf-$V.tar.gz
gzip -n -9 -c "$TRAVAIL/archive.tar" > "$A"

# --- signature Ed25519 + vérification immédiate avec la clé publique dérivée
cle pkeyutl -sign -inkey "$CLE_ABS" -rawin -in "$A" -out "$A.sig"
cle pkey -in "$CLE_ABS" -pubout -out "$SORTIE/cle-publique-signature.pem"
PHRASE=""; unset PHRASE
openssl pkeyutl -verify -pubin -inkey "$SORTIE/cle-publique-signature.pem" -rawin -in "$A" -sigfile "$A.sig" >/dev/null
cp "$STAGE/sbom.cdx.json" "$SORTIE/ianpf-$V.cdx.json"
# DERNIERE : numéro de la version publiée, lu par « ianpf-maj telecharger » sur chaque source
# (GitHub Releases, Codeberg, miroirs statiques). Simple indice : seule la signature fait foi.
printf '%s\n' "$V" > "$SORTIE/DERNIERE"
( cd "$SORTIE" && sha256sum "ianpf-$V.tar.gz" "ianpf-$V.tar.gz.sig" "ianpf-$V.cdx.json" cle-publique-signature.pem DERNIERE > SHA256SUMS )
EMP=$(openssl pkey -pubin -in "$SORTIE/cle-publique-signature.pem" -outform DER | sha256sum | cut -c1-64)
echo "Version $V construite dans $SORTIE"
echo "  archive  : $(sha256sum "$A" | cut -c1-64)"
echo "  clé      : SHA256:$EMP (doit être la clé principale ou de secours affichée par la box)"
echo "  (reproductible : même arbre de fichiers + même SOURCE_DATE_EPOCH = même archive)"
