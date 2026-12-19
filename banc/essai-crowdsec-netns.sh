#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (compte sans droits, aucun réseau, aucun CrowdSec réel) des régressions du passage 10
# (09/12/2026) autour de l'API locale de CrowdSec quand elle écoute dans l'espace réseau de la box (NETNS, banc rp-box) :
#   1. bin/ianpf-ssh-local : cscli lancé dans l'espace NETNS (bannissement d'une adresse d'Internet, rejeu R16 ; passage
#      du minuteur tué à 90 s quand cscli, hors espace, réessayait sur « connection refused ») ;
#   2. bin/ianpf-crowdsec-capi : purge des décisions CAPI / lists dans l'espace NETNS quand le partage est « non »
#      (D-CAPI-1 : elles restaient appliquées au banc) ; NETNS vide (production) : cscli lancé tel quel ;
#   3. bin/ianpf-inspection-garde : transit CrowdSec INCOMPLET (ensemble créé à la volée par le videur après le
#      chargement, sans règle de transit, rejeu R10) détecté et reposé.
# Faux « ip » et faux « cscli » qui notent leurs arguments ; rien n'est exécuté dans un vrai espace de noms.
# Usage : bash banc/essai-crowdsec-netns.sh        (Linux ou WSL ; python3)        Licence : GPL-3.0-or-later
set -u
SRC=$(cd "$(dirname "$0")/.." && pwd)
if [ "$(id -u)" = 0 ]; then exec setpriv --reuid=65534 --regid=65534 --clear-groups env HOME=/tmp bash "$0" "$@"; fi
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK    $1"; else ko=$((ko+1)); echo "ECHEC $1 ${3:-}"; fi; }
mkdir -p "$T/faux" "$T/cs"
cat > "$T/faux/ip" <<EOF
#!/bin/sh
echo "ip \$*" >> "$T/ip.log"
[ "\$1 \$2" = "netns exec" ] || exit 1
shift 3; exec "\$@"
EOF
cat > "$T/faux/cscli" <<EOF
#!/bin/sh
echo "cscli \$*" >> "$T/cscli.log"
echo '[]'
EOF
printf '#!/bin/sh\nexit 0\n' > "$T/faux/systemctl"
chmod 755 "$T/faux/"*
export PATH="$T/faux:$PATH"
printf 'MODE=banc\nNETNS=rp-box\n' > "$T/conf-ns"; printf 'MODE=production\nNETNS=\n' > "$T/conf-sans"

# 1. ianpf-ssh-local --bloquer <adresse d'Internet> : « cscli decisions add » DANS l'espace de la box
: > "$T/ip.log"; : > "$T/cscli.log"
IANPF_CONF="$T/conf-ns" IANPF_CSCLI="$T/faux/cscli" timeout 60 python3 -I "$SRC/bin/ianpf-ssh-local" --bloquer 203.0.113.9 >/dev/null 2>&1; rc=$?
grep -q "^ip netns exec rp-box $T/faux/cscli decisions add --ip 203.0.113.9 " "$T/ip.log" && [ $rc = 0 ]
v "ssh-local : bannissement d'une adresse d'Internet par cscli DANS l'espace NETNS (rp-box)" $? "rc=$rc ; ip : $(tr '\n' ';' < "$T/ip.log") cscli : $(tr '\n' ';' < "$T/cscli.log")"
: > "$T/ip.log"; : > "$T/cscli.log"
IANPF_CONF="$T/conf-sans" IANPF_CSCLI="$T/faux/cscli" timeout 60 python3 -I "$SRC/bin/ianpf-ssh-local" --bloquer 203.0.113.9 >/dev/null 2>&1; rc=$?
[ ! -s "$T/ip.log" ] && grep -q '^cscli decisions add --ip 203.0.113.9 ' "$T/cscli.log" && [ $rc = 0 ]
v "ssh-local : NETNS vide (production) -> cscli lancé tel quel" $? "rc=$rc ; ip : $(tr '\n' ';' < "$T/ip.log")"

# 2. ianpf-crowdsec-capi non : purge des origines CAPI et lists DANS l'espace de la box
: > "$T/ip.log"; : > "$T/cscli.log"
IANPF_CONF="$T/conf-ns" IANPF_CSCLI="$T/faux/cscli" IANPF_CROWDSEC_DIR="$T/cs" IANPF_CAPI_CHOIX="$T/choix" \
  timeout 60 bash "$SRC/bin/ianpf-crowdsec-capi" non --sans-relance >/dev/null 2>&1; rc=$?
grep -q "^ip netns exec rp-box $T/faux/cscli decisions delete --origin CAPI$" "$T/ip.log" \
  && grep -q "^ip netns exec rp-box $T/faux/cscli decisions delete --origin lists$" "$T/ip.log" && [ $rc = 0 ]
v "crowdsec-capi non : décisions CAPI et lists purgées DANS l'espace NETNS (rp-box)" $? "rc=$rc ; ip : $(tr '\n' ';' < "$T/ip.log") cscli : $(tr '\n' ';' < "$T/cscli.log")"
: > "$T/ip.log"; : > "$T/cscli.log"
IANPF_CONF="$T/conf-sans" IANPF_CSCLI="$T/faux/cscli" IANPF_CROWDSEC_DIR="$T/cs" IANPF_CAPI_CHOIX="$T/choix" \
  timeout 60 bash "$SRC/bin/ianpf-crowdsec-capi" non --sans-relance >/dev/null 2>&1; rc=$?
[ ! -s "$T/ip.log" ] && [ "$(grep -c '^cscli decisions delete --origin ' "$T/cscli.log")" = 2 ] && [ $rc = 0 ]
v "crowdsec-capi non : NETNS vide (production) -> cscli lancé tel quel, 2 origines purgées" $? "rc=$rc ; cscli : $(tr '\n' ';' < "$T/cscli.log")"
printf 'MODE=banc\nNETNS="rp-box;touch /tmp/x"\n' > "$T/conf-piege"; : > "$T/ip.log"; : > "$T/cscli.log"
IANPF_CONF="$T/conf-piege" IANPF_CSCLI="$T/faux/cscli" IANPF_CROWDSEC_DIR="$T/cs" IANPF_CAPI_CHOIX="$T/choix" \
  timeout 60 bash "$SRC/bin/ianpf-crowdsec-capi" non --sans-relance >/dev/null 2>&1
! grep -q 'touch' "$T/ip.log" "$T/cscli.log"
v "crowdsec-capi : NETNS au motif strict (valeur piégée ignorée, rien exécuté)" $?

# 3. garde de l'inspection : transit complet / incomplet (fonction extraite, sortie de « nft list ruleset » simulée)
G=$SRC/bin/ianpf-inspection-garde
sed -n '/^transit_incomplet() {/,/^}/p' "$G" > "$T/garde.sh"
regles() {   # regles <ensembles ip6 référencés par le transit…>
  echo 'table ip crowdsec {'
  echo '	set crowdsec-blacklists-CAPI {'; echo '		type ipv4_addr'; echo '		flags timeout'; echo '	}'
  echo '	chain ianpf_transit {'
  echo '		ip saddr @crowdsec-blacklists-CAPI counter packets 0 bytes 0 drop comment "ianpf : décision CrowdSec (transit)"'
  echo '	}'; echo '}'
  echo 'table ip6 crowdsec6 {'
  echo '	set crowdsec6-blacklists-CAPI {'; echo '		type ipv6_addr'; echo '		flags timeout'; echo '	}'
  echo '	set crowdsec6-blacklists-cscli {'; echo '		type ipv6_addr'; echo '		flags timeout'; echo '	}'
  echo '	chain crowdsec6-chain-input {'
  echo '		ip6 saddr @crowdsec6-blacklists-cscli counter name "crowdsec6-blacklists-cscli" drop'; echo '	}'
  echo '	chain ianpf_transit {'
  for s in "$@"; do echo "		ip6 saddr @$s counter packets 0 bytes 0 drop comment \"ianpf : décision CrowdSec (transit)\""; done
  echo '	}'; echo '}'
  echo 'table inet ianpf {'; echo '	set menaces6 {'; echo '		type ipv6_addr'; echo '	}'; echo '}'
}
if [ -s "$T/garde.sh" ]; then
  . "$T/garde.sh"
  transit_incomplet "$(regles crowdsec6-blacklists-CAPI crowdsec6-blacklists-cscli)"; [ $? = 1 ]
  v "garde : transit complet (toutes les listes CrowdSec référencées) -> rien à reposer" $?
  transit_incomplet "$(regles crowdsec6-blacklists-CAPI)"
  v "garde : liste crowdsec6-blacklists-cscli créée après le chargement (règle de la box seule) -> transit incomplet" $?
  transit_incomplet "$(regles crowdsec6-blacklists-CAPI crowdsec6-blacklists-cscli | sed 's/^table inet ianpf {/table inet ianpf {\n\tset hors_crowdsec { type ipv6_addr; }/')"; [ $? = 1 ]
  v "garde : ensembles hors tables crowdsec* ignorés" $?
else
  v "garde : fonction transit_incomplet présente dans bin/ianpf-inspection-garde" 1 "(absente)"
fi
# P16S (10/12/2026) : depuis CROWDSEC-PROTÉGÉ (6b66155) la condition est « transit_incomplet … || proteges_incomplet … » :
# même branche, même reprise « ianpf-pare-feu --crowdsec » ; l'essai exigeait la ligne d'avant mot pour mot
E_TI='^elif transit_incomplet "\$regles"( \|\| [a-z_]+ "\$regles")*; then$'
grep -Eq "$E_TI" "$G" && grep -E -A3 "$E_TI" "$G" | grep -q 'ianpf-pare-feu --crowdsec'
v "garde : transit incomplet -> « ianpf-pare-feu --crowdsec » (chaque minute)" $?

echo "== essai-crowdsec-netns : $ok OK, $ko échec(s)"
[ "$ko" = 0 ]
