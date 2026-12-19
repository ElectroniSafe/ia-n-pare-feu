# IA-N Pare-feu — lecture SÛRE du fichier de réglages par les scripts bash.
# Le fichier n'est jamais exécuté (pas de « . fichier ») : seules les clés connues
# sont lues, et seules les valeurs faites de caractères sans danger sont gardées.
# Licence : GPL-3.0-or-later
ianpf_charger_conf() {
  local fichier=${1:-/etc/ianpf/ianpf.conf} k v
  local cles=" MODE NETNS PONT PORT_WAN PORT_LAN PORT_CAM PORT_SRV BOX_IP BOX_RESEAU PASSERELLE \
ZONES_STRICTES ISOLEMENT_AUTO SEUIL_FICHIERS_MINUTE SEUIL_BALAYAGE_CIBLES ALERTE_COURRIEL ALERTE_NTFY \
UI_ECOUTE UI_PORT LANGUE LISTE_BLANCHE DNS_INTERNES MAIL_PASSERELLE DOMAINE_MAIL SERVEUR_MAIL APPAT_PREFIXE \
RESEAUX_INTERNES SERVEURS_DHCP PROTOCOLES_PERMIS ETHERTYPES_PERMIS DOH_IP_BLOQUE \
ENREGISTREURS PORTS_SERVEURS SERVEURS_VERS_PC SEUIL_BALAYAGE_ARP RESEAU_VPN \
POSTES_ADMIN SERVEURS_CRITIQUES DOMAINES_PROTEGES ADMIN_DEPUIS ADMIN_CARTE RESEAUX_INTERNES6 PAGE_ISOLEE_PORT SURICATA_FILES DNS_DEBIT "
  while IFS= read -r ligne || [ -n "$ligne" ]; do
    ligne=${ligne%%#*}
    # revue de sécurité n° 23 (15/12) : chiffres permis après la 1re lettre (RESEAUX_INTERNES6 n'était JAMAIS lu)
    [[ $ligne =~ ^[[:space:]]*([A-Z_][A-Z0-9_]*)=(.*)$ ]] || continue
    k=${BASH_REMATCH[1]}; v=${BASH_REMATCH[2]}
    v=${v%"${v##*[![:space:]]}"}; v=${v#\"}; v=${v%\"}
    [[ $cles == *" $k "* ]] || continue
    [[ $v =~ ^[A-Za-z0-9@._:/+\ -]*$ ]] || { echo "réglage $k refusé (caractères interdits)" >&2; continue; }
    printf -v "$k" '%s' "$v"
  done < "$fichier"
}

# Y-B5 (vérification de 30a9359, 17/12/2026) : variables « IANPF_* » des ESSAIS refusées par PRÉFIXE dans un script
# root lancé par une unité systemd du PRODUIT (ianpf-*, hors ianpf-banc*), ianpf.conf à root et sans MODE=banc : elles
# sont RETIRÉES (valeurs de production prises), ligne sur la sortie d'erreur. Même règle et même liste que
# ianpf_commun.variables_essai_retirees (Python). Jouée dès que ce fichier est sourcé ; ianpf-adapter et ianpf-maj
# l'appellent en tête.
# Z-B4/Z-B5 (vérification de c287570) : IANPF_AUTEUR gardée (auteur d'un geste, service d'actions) ; IANPF_PF_SEC et
# IANPF_DROITS_* (essais seulement) retirées ; chemins gardés à leur valeur ou forme de production seulement (même
# liste que agent/ianpf_variables.py)
IANPF_VARIABLES_PRODUIT=" IANPF_ADAPTER_ECHECS IANPF_CARTES IANPF_CLE \
IANPF_RPZ_NOM_TEMOIN IANPF_LISTES_A_BLANC IANPF_G IANPF_WAN IANPF_NFT_CONFIES \
IANPF_REAPPLIQUER IANPF_CABLAGE_REMIS IANPF_DETAIL IANPF_SUJET IANPF_TEXTE IANPF_CHRONY_SEUL \
IANPF_DEPOTS IANPF_CURL_PROTO IANPF_DEJA_NETNS IANPF_INSTALLATION IANPF_NOMS_RESOUDRE IANPF_COURRIER_ANTIVIRUS \
IANPF_AUTEUR "
ianpf_production_unite() {   # vrai : root, dans une unité du produit, ianpf.conf root sans MODE=banc
  local u
  [ "$(id -u 2>/dev/null)" = 0 ] || return 1
  u=$(grep -m1 -oE '/ianpf-[A-Za-z0-9@:_.-]{1,200}\.(service|scope)' /proc/self/cgroup 2>/dev/null) || return 1
  case "$u" in /ianpf-banc*|"") return 1 ;; esac
  [ -f /etc/ianpf/ianpf.conf ] && [ "$(stat -c %u /etc/ianpf/ianpf.conf 2>/dev/null)" = 0 ] || return 1
  ! grep -qE "^[[:space:]]*MODE[[:space:]]*=[[:space:]]*[\"']?banc[\"']?[[:space:]]*$" /etc/ianpf/ianpf.conf 2>/dev/null
}
ianpf_retirer_variables_essai() {   # rend les noms retirés sur la sortie d'erreur ; 0 toujours
  local v n r=""
  ianpf_production_unite || return 0
  while IFS= read -r v; do
    n=${v%%=*}
    case "$n" in IANPF_*) ;; *) continue ;; esac
    [[ $IANPF_VARIABLES_PRODUIT == *" $n "* ]] && continue
    case "$n=${!n}" in
      IANPF_CONF=/etc/ianpf/ianpf.conf|IANPF_AGENT_DIR=/opt/ianpf/agent|IANPF_VERROU=/var/lib/ianpf/portail/.verrou-service) continue ;;
      IANPF_EVTS_SERVICE=/var/lib/ianpf/portail/evenements-service.jsonl|IANPF_IA_DOSSIER=/var/lib/ianpf/ia) continue ;;
      IANPF_IA_EFFETS=/run/ianpf-ia/effets.sock) continue ;;
      IANPF_LISTES_DIR=/var/lib/ianpf|IANPF_PONT_YAML=/etc/netplan/99-ianpf-pont.yaml) continue ;;
      IANPF_NFQ=/run/ianpf/inspection-garde/nfq.txt) continue ;;
    esac
    case "/${!n}/" in */../*) unset "$n"; r="$r $n"; continue ;; esac
    [[ $n == IANPF_BIN && ${!n} =~ ^/opt/ianpf(-versions/[A-Za-z0-9._+-]{1,64})?/bin$ ]] && continue
    [[ $n == IANPF_SAUV && ${!n} =~ ^/etc/netplan/ianpf-sauvegarde-[0-9A-Za-z_-]{1,40}$ ]] && continue
    [[ $n == IANPF_HUB_BASE && ${!n} =~ ^/([A-Za-z0-9._+-]{1,128}/){0,12}etc/crowdsec/ianpf-base\.yaml$ ]] && continue
    unset "$n"; r="$r $n"
  done < <(compgen -e)
  [ -n "$r" ] && echo "ianpf : variables d'essai ignorées en production :$r" >&2
  return 0
}
ianpf_retirer_variables_essai

# P32F / AA-M1 (vérification de 9646e3b, 17/12/2026) : en tête de chaque programme root du produit qui écrit sous
# /etc/ianpf, /var/lib/ianpf, /run/ianpf : appel égaré hors root = sortie propre (code 77) AVANT toute écriture.
# Mode d'essai (une variable IANPF_* présente : jamais en production root, retirées ci-dessus) : laissé passer.
ianpf_exiger_root() {
  [ "$(id -u)" = 0 ] && return 0
  case " $(compgen -e | tr '\n' ' ')" in *" IANPF_"*) return 0 ;; esac
  echo "$(basename "$0") : à lancer en root (aucune écriture faite)" >&2
  exit 77
}
