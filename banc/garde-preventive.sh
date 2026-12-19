#!/bin/bash
# IA-N Pare-feu — BANC SEULEMENT : garde PRÉVENTIVE des sorties (LISTES, passage 13, 10/12/2026). Le 10/12 à 03:36,
# ianpf-listes (minuterie rattrapée pendant l'installation) a téléchargé ET Open, HaGeZi, abuse.ch et Spamhaus depuis
# l'espace réseau du SERVEUR, hors de rp-box, donc hors de la garde. Avant toute installation, la batterie pose :
#   1. un complément de PRÉFIXE /etc/systemd/system/ianpf-.service.d/10-banc-rp-box.conf : TOUTE unité ianpf-*
#      (fichier, modèle ou passagère systemd-run) tourne d'office dans rp-box (NetworkNamespacePath) ;
#   2. des exclusions NOMMÉES (90-banc-hors-rp-box.conf : NetworkNamespacePath remis à vide) pour les unités qui
#      vivent par construction dans l'espace du serveur : celles qui CRÉENT rp-box (ianpf-banc, ianpf-banc-machines)
#      et celles qui pilotent le réseau depuis l'hôte (pare-feu, wan, qos, agent, interface…) : elles restent
#      surveillées EN CONTINU par banc/garde-hote-produit.sh (toute sortie par l'interface du serveur = jetée, comptée,
#      échec immédiat) ;
#   3. crowdsec-hubupdate et clamav-freshclam (unités de la distribution qui téléchargent) : dans rp-box aussi.
#      suricata-update et freshclam lancés par nous le sont par ianpf-signatures, DANS ianpf-listes (rp-box).
# GARDE-PRÉVENTIVE-VPN (passage 13 bis, 10/12/2026) : la drop-in de préfixe avait déplacé ianpf-vpn-portail (et
# ianpf-vpn) dans rp-box, alors qu'install.sh les place SANS $NSOPT (espace du serveur) : le portail n'écoutait plus
# là où la preuve l'attend (https://127.0.0.1:8445), preuve-vpn 27/3 -> 16/14. RÈGLE : la garde ne change JAMAIS
# l'espace réseau qu'install.sh (ou le code, pour une unité passagère) donne à une unité, SAUF pour les unités qui
# TÉLÉCHARGENT, nommées dans TELECHARGE. Les unités exclues (espace du serveur) reçoivent en plus
# IPAddressDeny=any + IPAddressAllow = boucle locale, lien local, multidiffusion, plages privées et plages de
# documentation du banc (dont 100.64.0.0/10 de banc-routeur.sh) : elles servent toujours leurs clients, mais aucune ne peut joindre une adresse publique
# réelle ; la garde nft côté serveur (banc/garde-hote-produit.sh, eno2) reste le filet.
# banc/essai-garde-preventive.sh vérifie, pour chaque unité d'install.sh et chaque unité passagère du code, que
# l'espace réseau effectif avec la garde = celui sans la garde (hors TELECHARGE).
# Ne retire à la fin QUE ce qu'elle a posé (liste dans /run/ianpf-banc/garde-preventive.posee) ; un complément qui
# existait avant est laissé tel quel.
#   banc/garde-preventive.sh poser|retirer|etat
# Variables (essais) : GP_RACINE (racine des unités, défaut /etc/systemd/system), GP_NETNS (défaut rp-box),
# GP_SYSTEMCTL, GP_POSEE.
# Licence : GPL-3.0-or-later
set -u
R=${GP_RACINE:-/etc/systemd/system}
NS=${GP_NETNS:-rp-box}
SC=${GP_SYSTEMCTL:-systemctl}
POSEE=${GP_POSEE:-/run/ianpf-banc/garde-preventive.posee}
# unités de l'espace du serveur PAR CONSTRUCTION (install.sh : sans $NSOPT ; code : systemd-run sans
# NetworkNamespacePath) ; banc/essai-garde-preventive.sh vérifie que cette liste couvre exactement ces unités
EXCLUS="ianpf-banc ianpf-banc-machines ianpf-pare-feu-precoce ianpf-pare-feu ianpf-wan ianpf-pppoe@ ianpf-qos ianpf-regles
ianpf-agent ianpf-action ianpf-ui ianpf-ecran ianpf-ia ianpf-maj-reprise ianpf-ssh-local ianpf-switch-garde ianpf-maj-auto
ianpf-postes-surveillant ianpf-categories-horaires ianpf-sauvegardes-montage ianpf-sauvegardes ianpf-pays
ianpf-inspection-garde ianpf-inspection-gel ianpf-antivirus-garde ianpf-vpn ianpf-vpn-portail
ianpf-maj-operation ianpf-reseau-operation ianpf-switch-accord ianpf-ollama ianpf-relance-paquets ianpf-dns-nuit
ianpf-ia-locale-operation ianpf-qos-mesure ianpf-categories-appliquer
ianpf-systeme-appliquer ianpf-rapport@ ianpf-pont-retour ianpf-adapter-restauration ianpf-adapter-coherence"
# W-B2 (vérification de 732d921, 17/12/2026) : ianpf-adapter-coherence (posée par bin/ianpf-adapter, SANS
# NetworkNamespacePath : root, espace du serveur, aucun réseau utile ; défait les fichiers d'ajout d'une version annulée)
# GARDE-RESTAURATION (17/12/2026) : ianpf-adapter-restauration (agent/ianpf_portail.py lancer_adapter, systemd-run SANS
# NetworkNamespacePath : espace du serveur, comme ianpf-adapter lancé par ianpf-maj ; recharge AppArmor, compléments
# systemd, aucun téléchargement) était déplacée dans rp-box par la drop-in de préfixe (porte G2/G3/G7b). Exclue, AVEC
# la restriction d'adresses.
# GARDE-TOUTES-UNITÉS (10/12/2026) : ianpf-systeme-appliquer et ianpf-rapport@, écrites par ianpf_systeme.py SANS
# {nsopt} (espace du serveur, comme dans le produit), étaient déplacées dans rp-box par la drop-in de préfixe. Exclues,
# avec la restriction d'adresses. banc/essai-garde-preventive.sh (G0, G1c, G5b, G7b) retrouve désormais SANS LISTE
# toutes les unités du produit (install.sh, etc/, unités écrites par le code, passagères) : une unité oubliée ici
# fait échouer la porte.
# unités passagères qui fixent ELLES-MÊMES leur espace réseau (systemd-run -p NetworkNamespacePath=…) : la garde de
# préfixe ne change rien pour elles (même valeur, ou valeur passée par l'appelant, que la drop-in ne surcharge pas
# puisqu'elle porte la même valeur rp-box ; jamais d'exclusion, qui l'effacerait)
# ABO (11/12/2026) : page Abonnement, lancées avec netns=True comme ianpf-portail-operation
NS_PROPRE="ianpf-portail-operation ianpf-assistance-operation- ianpf-pays-maj-manuelle ianpf-unbound-releve ianpf-abonnement-operation ianpf-abonnement-suivi"
# IA-13BIS (passage 13 bis) : ianpf-ia-locale-operation et ianpf-qos-mesure étaient mises ici d'office (« elles
# téléchargent ») ; le code les lance SANS NetworkNamespacePath, donc dans l'espace du serveur. Dans rp-box,
# l'installation de l'IA locale visait le faux serveur de fichiers de la preuve (127.0.0.1 de l'espace du serveur) :
# « echec reseau » (IL3-IL5, IL11), moteur jamais installé. Elles sont désormais EXCLUES (espace du serveur +
# restriction d'adresses : 127.0.0.1 et le faux Internet restent permis). ianpf-qos-mesure entre elle-même dans
# l'espace de la box (C.dans_netns) pour ses ping/curl : inchangé.
# ZONE-CIBLES-RÉSEAU point 3 : plus d'unité MIXTE. L'ancienne « ianpf-categories-operation » (même nom pour le
# téléchargement dans la box et l'application dans l'espace du serveur) est séparée en deux :
#   ianpf-categories-maj-operation  télécharge, lancée par le code dans l'espace de la box (netns=True) : rp-box voulu
#   ianpf-categories-appliquer      AUCUN réseau (PrivateNetwork=yes passé par le code) : EXCLUE, pour que le
#                                   NetworkNamespacePath de préfixe ne remplace pas son espace privé
TELECHARGE="ianpf-categories-maj-operation"
# unités exclues qui NE reçoivent PAS la restriction d'adresses : l'infrastructure du banc (ses machines simulées
# vivent dans le même groupe de contrôle et servent le faux Internet) et les unités qui ont déjà la leur, plus
# stricte (ianpf-ollama : boucle locale seule ; un IPAddressAllow ajouté l'élargirait)
# ZONE-CIBLES-RÉSEAU point 3 : ianpf-regles et ianpf-categories-horaires ont IPAddressDeny=any (install.sh) ;
# l'IPAddressAllow de la restriction l'élargirait
SANS_RESTRICTION="ianpf-banc ianpf-banc-machines ianpf-ollama ianpf-regles ianpf-categories-horaires"
# P14B-SYSLOG (passage 14 bis, 10/12/2026) : ianpf-syslog-relais a PrivateNetwork=yes (unité écrite par
# ianpf_systeme.py installer-unites, pas par install.sh : la garde ne la voyait pas) ; la drop-in de préfixe lui
# donnait NetworkNamespacePath=/run/netns/rp-box, qui L'EMPORTE sur PrivateNetwork : le relais, fait pour n'avoir
# AUCUN réseau, joignait rp-box (essai-durcissement-unites --box : « aucun espace réseau joint » en échec).
# RÈGLE : toute unité qui a PrivateNetwork=yes est laissée TELLE QUELLE : complément « NetworkNamespacePath= » vide
# (annule la drop-in de préfixe, PrivateNetwork redevient effectif), et AUCUNE restriction d'adresses (inutile sans
# réseau). banc/essai-garde-preventive.sh (G9) retrouve ces unités dans install.sh, etc/ et le code et vérifie
# qu'elles sont toutes ici ou dans EXCLUS (ianpf-ecran, ianpf-categories-appliquer : déjà exclues, espace privé
# conservé de la même façon).
# GARDE-RESTAURATION (17/12/2026) : appliquer et abandonner une restauration tournent sans réseau (PrivateNetwork=yes)
# sous leur PROPRE nom, ianpf-portail-sans-reseau (avant : sous ianpf-portail-operation, aussi lancée dans rp-box pour
# relier/sauvegarder : unité MIXTE, la garde ne pouvait la classer ni dans NS_PROPRE ni ici, porte G9/G7b)
# AB-B2 (vérification de c7475cb) : ianpf-verif-droits (contrôle quotidien des droits, lecture seule) : sans réseau
PRIVE="ianpf-syslog-relais ianpf-portail-sans-reseau ianpf-verif-droits"
RESTRICTION=$'IPAddressDeny=any\nIPAddressAllow=localhost link-local multicast 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 255.255.255.255/32 fc00::/7 192.0.2.0/24 198.51.100.0/24 203.0.113.0/24 2001:db8::/32'
dans() { case " $(echo $2) " in *" $1 "*) return 0 ;; esac; return 1; }
# préfixes des unités passagères nommées par un jeton (ianpf-regles-retour-<jeton>, ianpf-categories-ipv6-<pid>…)
EXCLUS_PREFIXES="ianpf-regles-retour- ianpf-categories-ipv6- ianpf-suricata-home6-"
DISTRIB="crowdsec-hubupdate clamav-freshclam"
ENTETE="# BANC SEULEMENT (banc/garde-preventive.sh, LISTES 10/12/2026) : jamais livré, retiré en fin de batterie"
poser_fichier() {   # <dossier> <nom> <contenu>
  local f="$R/$1/$2"
  [ -e "$f" ] && return 0            # existait déjà : laissé tel quel, jamais retiré par nous
  mkdir -p "$R/$1" && printf '%s\n%s\n' "$ENTETE" "$3" > "$f" && echo "$f" >> "$POSEE"
}
case "${1:-}" in
  poser)
    mkdir -p "$(dirname "$POSEE")"; touch "$POSEE"
    [ -e "/run/netns/$NS" ] || [ -n "${GP_RACINE:-}" ] || { echo "REFUS : espace réseau $NS absent (banc non monté)"; exit 1; }
    poser_fichier ianpf-.service.d 10-banc-rp-box.conf $'[Service]\nNetworkNamespacePath=/run/netns/'"$NS"
    for u in $EXCLUS; do
      d="$u.service.d"
      r=""; dans "$u" "$SANS_RESTRICTION" || r=$'\n# aucune adresse publique réelle (GARDE-PRÉVENTIVE-VPN)\n'"$RESTRICTION"
      poser_fichier "$d" 90-banc-hors-rp-box.conf $'[Service]\n# espace du serveur par construction (install.sh sans $NSOPT) : surveillé par banc/garde-hote-produit.sh\nNetworkNamespacePath='"$r"
    done
    for u in $PRIVE; do
      poser_fichier "$u.service.d" 90-banc-hors-rp-box.conf $'[Service]\n# PrivateNetwork=yes (aucun réseau) : laissée telle quelle (P14B-SYSLOG)\nNetworkNamespacePath='
    done
    for p in $EXCLUS_PREFIXES; do
      poser_fichier "$p.service.d" 90-banc-hors-rp-box.conf $'[Service]\nNetworkNamespacePath=\n'"$RESTRICTION"
    done
    for u in $DISTRIB; do
      poser_fichier "$u.service.d" 10-banc-rp-box.conf $'[Service]\nNetworkNamespacePath=/run/netns/'"$NS"
    done
    $SC daemon-reload >/dev/null 2>&1
    # P14B-FRESHCLAM (10/12/2026) : clamav-freshclam INACTIF pendant toute la batterie (en plus de rp-box), comme les
    # autres téléchargements ; install.sh --banc le garde désactivé (ianpf-antivirus-maj). Jamais réactivé au retrait :
    # au banc, il ne tourne jamais (seule preuve-signatures lance un freshclam, sans réseau, par ianpf-signatures).
    $SC disable --now clamav-freshclam.service >/dev/null 2>&1
    if $SC -q is-active clamav-freshclam.service 2>/dev/null; then
      echo "garde préventive : clamav-freshclam TOUJOURS ACTIF après arrêt" >&2; exit 1
    fi
    echo "garde préventive posée : $(grep -c . "$POSEE") complément(s) (unités ianpf-* et $DISTRIB dans $NS) ; clamav-freshclam arrêté et désactivé" ;;
  retirer)
    [ -s "$POSEE" ] || { echo "garde préventive : rien à retirer"; exit 0; }
    while read -r f; do
      case $f in "$R"/*.service.d/*-banc-*.conf) grep -qxF "$ENTETE" "$f" 2>/dev/null && rm -f "$f"; rmdir "$(dirname "$f")" 2>/dev/null ;; esac
    done < "$POSEE"
    : > "$POSEE"; $SC daemon-reload >/dev/null 2>&1
    echo "garde préventive retirée" ;;
  etat)
    [ -s "$POSEE" ] && { echo "posée :"; cat "$POSEE"; } || echo "non posée par la batterie"
    echo "clamav-freshclam : $($SC is-active clamav-freshclam.service 2>/dev/null || true) / $($SC is-enabled clamav-freshclam.service 2>/dev/null || true)" ;;
  *) echo "usage : banc/garde-preventive.sh poser|retirer|etat" >&2; exit 2 ;;
esac
