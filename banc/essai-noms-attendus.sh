#!/bin/bash
# Essai local (sans banc, sans réseau) du contrôle par NOM de batterie.sh (choix ElectroniSafe, 09/12/2026) : un nom n'est
# toléré que s'il est déclaré pour la série ET servi par le faux DNS ; demandé ailleurs = échec, même déclaré ; non
# déclaré = échec ; les 7 dépôts seulement pendant l'installation ; suspension des déclencheurs de signatures et listes.
# Fonctions lues dans banc/batterie.sh (aucune copie). Usage : bash banc/essai-noms-attendus.sh
# Licence : GPL-3.0-or-later
set -u
B=$(cd "$(dirname "$0")" && pwd)/batterie.sh
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK   $1"; else ko=$((ko+1)); echo "ECHEC $1"; sed 's/^/     /' "$T/sortie-internet.txt" 2>/dev/null | tail -6; fi; }
eval "$(sed 's/\r$//' "$B" | grep -E '^DEPOTS_ROLES=|^SORTIES_(REELLES|EN_COURS|HOTE)=' -A8 | awk '/^DEPOTS_ROLES="/{f=1} f{print} f&&/"$/{f=0} /^SORTIES_/{print}')"
DEPOTS=$(cut -d= -f1 <<<"$DEPOTS_ROLES")
eval "$(awk '{ sub(/\r$/, "") } /^DNS_PID=""$/{f=1} f{print} f&&/^dns_fin\(\) \{/{g=1} g&&/^}$/{exit}' "$B")"   # sans tube (awk sort tôt)
D=$T; BLANC=0; DNS_PID=""; NSSWITCH=$T/ns; echo "hosts: files dns" > "$T/ns"
q() { echo "16:00:00 IP 127.0.0.1.5 > 127.0.0.53.53: 7+ A? $1. (40)"; }
fj() { echo "2026-12-09 16:00:00 $2 $1 A NXDOMAIN"; }
serie() {   # $1 série ; $2 noms directs ; $3 noms servis par le faux DNS -> nombre d'échecs
  : > "$T/sortie-internet.txt"; FJ0=$(wc -l < "$T/faux-dns-requetes.txt" 2>/dev/null || echo 0)
  : > "$T/dns-$1.txt"; for n in $2; do q "$n" >> "$T/dns-$1.txt"; done
  for n in $3; do fj "$n" 127.0.0.1 >> "$T/faux-dns-requetes.txt"; done
  dns_fin "$1"
}
: > "$T/faux-dns-requetes.txt"
r=$(serie installation "packagecloud.io cdn-hub.crowdsec.net" "rules.emergingthreats.net database.clamav.net current.cvd.clamav.net raw.githubusercontent.com dsi.ut-capitole.fr example.com _https._tcp.packagecloud.io _https._tcp.ppa.launchpadcontent.net")
v "installation : 7 dépôts en direct + ET Open / ClamAV / listes / catégories / SRV APT 3 des dépôts via le faux DNS = 0 échec" $([ "$r" = 0 ] && grep -q 'attendu via faux DNS : rules.emergingthreats.net (A/NXDOMAIN)' "$T/sortie-internet.txt"; echo $?)
r=$(serie installation "" "imap.gmail.com")
v "installation : nom d'un fournisseur de courrier = échec, signalé « défaut de suspension »" $([ "$r" = 1 ] && grep -q 'DÉFAUT DE SUSPENSION du nettoyeur ianpf-courrier) imap.gmail.com' "$T/sortie-internet.txt"; echo $?)
r=$(serie preuve-maj "" "login.microsoftonline.com")
v "preuve-maj : OAuth Microsoft (courrier) = échec (plus aucune série ne l'attend)" $([ "$r" = 1 ]; echo $?)
r=$(serie installation "rules.emergingthreats.net" "")
v "installation : ET Open demandé HORS faux DNS = échec (déclaré mais pas servi)" $([ "$r" = 1 ] && grep -q 'déclaré attendu mais PAS servi par le faux DNS) rules.emergingthreats.net' "$T/sortie-internet.txt"; echo $?)
r=$(serie installation "" "hub-data.crowdsec.net")
v "installation : nom non déclaré servi par le faux DNS = échec" $([ "$r" = 1 ] && grep -q 'non déclaré pour cette série) hub-data.crowdsec.net' "$T/sortie-internet.txt"; echo $?)
r=$(serie installation "github.com" "")
v "installation : nom hors liste en direct = échec" $([ "$r" = 1 ]; echo $?)
r=$(serie preuve-filtrage "" "rules.emergingthreats.net")
v "autre série : ET Open (déclaré pour l'installation seulement) = échec" $([ "$r" = 1 ]; echo $?)
r=$(serie preuve-filtrage "packagecloud.io" "")
v "autre série : un des 7 dépôts en direct = échec (installation seulement)" $([ "$r" = 1 ]; echo $?)
r=$(serie preuve-filtrage "" "example.com c2-test.banc-ianpf.example 80.100.51.198.in-addr.arpa")
v "toutes séries : témoins, noms réservés, PTR documentation via le faux DNS = 0 échec" $([ "$r" = 0 ]; echo $?)
r=$(serie preuve-filtrage "" "maps.rspamd.com")
v "après l'installation : maps.rspamd.com (Rspamd) = échec (miroir local des cartes)" $([ "$r" = 1 ]; echo $?)
r=$(serie installation "" "maps.rspamd.com")
v "installation : maps.rspamd.com (Rspamd) = échec (plus attendu : rspamd arrêté avant les paquets)" $([ "$r" = 1 ]; echo $?)
r=$(serie installation "" "sa-update.surbl.org 1.0.0.127.ix.dnsbl.manitu.net")
v "installation : SURBL / manitu (listes de tiers de Rspamd, 09/12/2026) = échec" $([ "$r" = 2 ]; echo $?)
r=$(serie installation "" "_https._tcp.github.com")
v "installation : SRV APT d'un nom HORS des 7 dépôts = échec" $([ "$r" = 1 ]; echo $?)
r=$(serie preuve-filtrage "" "_https._tcp.packagecloud.io")
v "autre série : SRV APT des dépôts = échec (installation seulement)" $([ "$r" = 1 ]; echo $?)
r=$(serie rejeu-passerelle-rspamd4 "" "_dmarc.paypal.com paypal.com")
v "rejeu-passerelle-rspamd4 : paypal.com (DMARC) déclaré pour la série = 0 échec" $([ "$r" = 0 ]; echo $?)
r=$(serie preuve-web "" "_dmarc.paypal.com")
v "preuve-web : paypal.com non déclaré pour la série = échec" $([ "$r" = 1 ]; echo $?)
grep -q 'servis par le faux DNS=' "$T/sortie-internet.txt"; v "sortie-internet.txt : faux DNS et hors liste séparés" $?
echo "hosts: files resolve [!UNAVAIL=return] dns" > "$T/ns"; DNS_AVEUGLE=""
r=$(serie preuve-web "" ""); v "nsswitch « resolve » : contrôle aveugle = échec" $([ "$r" = 1 ]; echo $?)
echo "hosts: files dns" > "$T/ns"
for u in ianpf-listes.service ianpf-categories-maj.service ianpf-pays-maj.service ianpf-stats.service crowdsec-hubupdate.service; do
  case " $SORTIES_EN_COURS " in *" $u "*) ;; *) false ;; esac || { v "suspension : $u" 1; continue; }
done
v "suspension : tâches de signatures, listes, catégories, pays, stats, hub arrêtées pendant les séries" 0
for u in ianpf-listes.timer ianpf-categories-maj.timer ianpf-pays-maj.timer ianpf-stats.timer clamav-freshclam.service crowdsec-hubupdate.timer ianpf-courrier.service; do
  case " $SORTIES_REELLES " in *" $u "*) ;; *) v "suspension : $u" 1 ;; esac
done
v "suspension : minuteries (listes = ianpf-signatures + ianpf-listes) et courrier" 0
grep -q "unshare -m --propagation private bash -c 'mount --bind \"\$1\" /etc/resolv.conf" "$B"
v "installation : install.sh résout par le faux DNS local (espace de montage privé)" $?
grep -q '\$G ip daddr != \$FAUX_LOCAL meta l4proto { tcp, udp } th dport { 53, 853 } counter name dns_cg log group 7 drop' "$B"
v "relevé direct : requêtes vers le faux DNS local exclues (prouvées par son journal) ; toute autre JETÉE (P15B-SORTIE)" $?
# 09/12/2026 : fin de batterie, garde retirée AVANT la reprise des sorties réelles ; tout paquet jeté = échec
F=$(sed 's/\r$//' "$B")
lg() { grep -n -m1 -- "$1" <<<"$F" | cut -d: -f1; }
a=$(lg '^\[ "${SANS_GARDE:-0}" = 1 \] || x nft delete table inet batterie_garde'); b=$(lg '^sorties_reprendre$'); c=$(lg '^capi_verifier fin$')
d=$(lg '^x bash banc/faux-dns-banc.sh off')
[ -n "$a" ] && [ -n "$b" ] && [ -n "$c" ] && [ -n "$d" ] && [ "$a" -lt "$b" ] && [ "$d" -lt "$b" ] && [ "$a" -lt "$c" ] && [ -z "$(lg '^capi_remettre$')" ]
v "fin de batterie : garde et faux DNS retirés AVANT la reprise ; CAPI VÉRIFIÉE coupée, jamais reprise (MINUTERIES-BANC)" $?
grep -q 'if \[ "${ns:-1}" != 0 \] || \[ "${nj:-1}" != 0 \]; then sortie_97 "JETÉS=${nj:-?} SORTIS=${ns:-?}"; fi' <<<"$F" \
  && awk '/^sortie_97\(\) \{/,/^}/' <<<"$F" | grep -q 'rc=97; }' \
  && awk '/^sortie_97\(\) \{/,/^}/' <<<"$F" | grep -q 'ARRET_SORTIE=1' \
  && grep -q 'if \[ "$ARRET_SORTIE" = 1 \]; then arret sortie-internet' <<<"$F"
v "tout paquet jeté fait échouer la série (rc=97 même après un autre échec, P15B-SORTIE) puis ARRÊT, installation comprise" $?
grep -q 'if \[ "$u" = ianpf-courrier.service \]; then courrier_arreter' <<<"$F" && grep -q '    courrier_arreter; note "ianpf-courrier arrêté avant' <<<"$F"
v "nettoyeur arrêté par courrier_arreter (attente de la fin de ses connexions avant la remise à zéro)" $?
# ---- PORTAIL RÉEL (choix ElectroniSafe, 09/12/2026) : jamais déclaré attendu, jamais contacté (nom ou adresse, hôte compris)
eval "$(awk '/^NOMS_ATTENDUS="/{f=1} f{print} f&&/"$/&&!/^NOMS_ATTENDUS="[^"]*$/{exit} f&&/faux-dns\.py"$/{exit}' <<<"$F")"
eval "$(sed -n '/^PORTAIL_NOM=/,/^# fin portail_reel/p' <<<"$F")"
[ -n "${NOMS_ATTENDUS:-}" ] && [ -z "$(portail_declare)" ]
v "portail réel : déclaré attendu dans AUCUNE série (liste NOMS_ATTENDUS lue dans batterie.sh)" $?
SAUVE=$NOMS_ATTENDUS
for d in "*|portail.electronisafe.cloud|x" "preuve-stats|*.electronisafe.cloud|x" "installation|electronisafe.fr|x" "preuve-pays|STATS.ElectroniSafe.Cloud|x"; do
  NOMS_ATTENDUS="$SAUVE
$d"; [ -n "$(portail_declare)" ]; v "portail réel : déclaration « $d » détectée (la batterie refuse de démarrer)" $?
done
NOMS_ATTENDUS=$SAUVE
PORTAIL_IPS="203.0.113.250 2001:db8::250"
pr() {   # $1 série ; $2 noms directs (hôte, 127.0.0.53) ; $3 noms servis par le faux DNS ; $4 lignes de connexion
  : > "$T/sortie-internet.txt"; SI0=0; FJ0=$(wc -l < "$T/faux-dns-requetes.txt")
  : > "$T/dns-$1.txt"; for n in $2; do q "$n" >> "$T/dns-$1.txt"; done
  for n in $3; do fj "$n" 127.0.0.1 >> "$T/faux-dns-requetes.txt"; done
  [ -n "${4:-}" ] && printf '%s\n' "$4" >> "$T/dns-$1.txt"
  dns_fin "$1" > /dev/null
  portail_reel "$1"
}
r=$(pr preuve-pays "portail.electronisafe.cloud" "" "")
v "hôte : portail.electronisafe.cloud demandé à 127.0.0.53 = « PORTAIL RÉEL CONTACTÉ » (cas du 09/12/2026)" $([ "$r" = 1 ] && grep -q 'PORTAIL RÉEL CONTACTÉ (nom demandé) portail.electronisafe.cloud' "$T/sortie-internet.txt"; echo $?)
r=$(pr preuve-stats "" "stats.electronisafe.cloud" "")
v "box : *.electronisafe.cloud servi par le faux DNS = contacté" $([ "$r" = 1 ]; echo $?)
r=$(pr preuves "electronisafe.fr" "" "")
v "electronisafe.* (autre domaine) = contacté" $([ "$r" = 1 ]; echo $?)
r=$(pr preuves "pasdelectronisafe.cloud electronisafe-exemple.test" "" "")
v "noms voisins (pasdelectronisafe.cloud, electronisafe-exemple.test) : pas le portail" $([ "$r" = 0 ]; echo $?)
r=$(pr preuve-portail "" "" "16:00:01.1 IP 192.168.2.233.40000 > 203.0.113.250.443: Flags [S], seq 1, length 0")
v "hôte : connexion vers l'adresse IPv4 actuelle du portail = contacté" $([ "$r" = 1 ] && grep -q "connexion vers l'adresse du portail) 203.0.113.250(1)" "$T/sortie-internet.txt"; echo $?)
r=$(pr preuve-portail "" "" "16:00:01.1 IP6 2001:db8::5.40000 > 2001:db8::250.443: Flags [S], seq 1, length 0")
v "hôte : connexion vers l'adresse IPv6 actuelle du portail = contacté" $([ "$r" = 1 ]; echo $?)
r=$(pr preuve-portail "" "" "16:00:01.1 IP 192.168.2.233.40000 > 203.0.113.25.443: Flags [S], seq 1, length 0")
v "adresse voisine (203.0.113.25) : pas le portail" $([ "$r" = 0 ]; echo $?)
printf 'preuves rc=97 1s ok=1 ko=0 PORTAIL RÉEL CONTACTÉ=2 (sortie-internet.txt)\npreuve-pays rc=97 1s PORTAIL RÉEL CONTACTÉ=1\npreuve-qos rc=0 1s ok=3 ko=0\n' > "$T/j.txt"
[ "$(portail_total "$T/j.txt")" = 3 ] && [ "$(portail_total /dev/null)" = 0 ]
v "bilan : compteur « portail réel » = somme des séries (0 si aucune)" $?
grep -q 'if \[ "${npr:-1}" != 0 \]; then res="$res PORTAIL RÉEL CONTACTÉ=$npr (sortie-internet.txt)"; sortie_97 "PORTAIL RÉEL CONTACTÉ=$npr"; fi' <<<"$F" \
  && grep -q '^PR_TOTAL=$(portail_total "$J"); echo "portail réel : $PR_TOTAL" >> "$D/bilan.txt"$' <<<"$F" \
  && grep -q '^\[ "$PR_TOTAL" != 0 \] && BILAN_RC=1$' <<<"$F" \
  && grep -q '^if \[ -n "$pd" \]; then maj_hote_remettre; arret_sortir portail-declare "nom du portail réel déclaré attendu' <<<"$F" \
  && awk '/^arret\(\) \{/,/^}/' <<<"$F" | grep -q 'note "ARRÊT : $2"' \
  && awk '/^arret_sortir\(\) \{/,/^}/' <<<"$F" | grep -q 'exit 2' \
  && grep -q 'x nft delete table inet batterie_portail' <<<"$F" \
  && [ "$(lg '^PORTAIL_IPS=$(portail_adresses)$')" -lt "$(lg '^for p in $LISTE; do$')" ]
v "câblage : série en échec (rc=97), bilan « portail réel : N », arrêt au démarrage (ARRÊT compté, code 2 : P14-RECHARGEMENT), adresses relevées AVANT les séries" $?
# ---- RSPAMD (09/12/2026) : ses propres requêtes relevées dans rp-box (NFLOG 8), pendant toute la batterie
eval "$(sed -n '/^RSPAMD_PID=""$/,/^# fin rspamd_fin/p' <<<"$F")"
rq() { echo "16:00:00.1 IP 127.0.0.1.40000 > 127.0.0.1.53: 7+ A? $1. (40)"; }
rs() {   # $1 série ; $2 noms demandés par Rspamd ; $3 lignes de paquets -> nombre de défauts
  : > "$T/sortie-internet.txt"; : > "$T/dns-$1-rspamd.txt"
  for n in $2; do rq "$n" >> "$T/dns-$1-rspamd.txt"; done
  [ -n "${3:-}" ] && printf '%s\n' "$3" >> "$T/dns-$1-rspamd.txt"
  RSPAMD_PID=""; rspamd_fin "$1"
}
r=$(serie preuve-rejeu-filtrage "" "rspamd.com maps.rspamd.com")
v "preuve-rejeu-filtrage : témoins R21 (dig de la box et d'un PC, servis par le faux DNS) déclarés = 0 échec" $([ "$r" = 0 ]; echo $?)
r=$(serie preuve-filtrage "" "rspamd.com")
v "autre série : rspamd.com servi par le faux DNS = échec (témoin déclaré pour R21 seulement)" $([ "$r" = 1 ]; echo $?)
r=$(rs preuve-rejeu-filtrage "maps.rspamd.com")
v "Rspamd : maps.rspamd.com = échec MÊME dans la série où le témoin R21 est déclaré" $([ "$r" = 1 ] && grep -q 'RSPAMD TIERS (liste ou service externe : aucune exception) maps.rspamd.com' "$T/sortie-internet.txt"; echo $?)
r=$(rs preuve-courrier "rspamd.com updates.rspamd.com zen.spamhaus.org multi.surbl.org")
v "Rspamd : vérification de version / mises à jour / listes externes = 4 échecs" $([ "$r" = 4 ]; echo $?)
r=$(rs preuve-courrier "usurpe.test _dmarc.usurpe.test 9.113.0.203.in-addr.arpa")
v "Rspamd : contrôles de l'expéditeur sur noms réservés et PTR de documentation = 0 défaut" $([ "$r" = 0 ]; echo $?)
r=$(rs rejeu-passerelle-rspamd4 "paypal.com _dmarc.paypal.com")
v "Rspamd : paypal.com déclaré pour le rejeu (usurpation contrôlée) = 0 défaut" $([ "$r" = 0 ]; echo $?)
r=$(rs preuve-courrier "gmail.com")
v "Rspamd : nom réel non déclaré pour la série = échec" $([ "$r" = 1 ] && grep -q 'RSPAMD NOM HORS LISTE (non déclaré pour cette série) gmail.com' "$T/sortie-internet.txt"; echo $?)
r=$(rs preuve-courrier "" "16:00:01.1 IP 10.99.0.1.40000 > 203.0.113.9.443: Flags [S], seq 1, length 0")
v "Rspamd : paquet hors boucle locale (téléchargement de carte) = échec" $([ "$r" = 1 ]; echo $?)
r=$(rs preuve-courrier "" "16:00:01.1 IP6 2001:db8::1.40000 > 2001:db8::9.443: Flags [S], seq 1, length 0")
v "Rspamd : paquet IPv6 hors boucle locale = échec" $([ "$r" = 1 ]; echo $?)
r=$(rs preuve-contournement "localhost")
v "Rspamd : « localhost » (boucle locale, répondu par l'Unbound de la box) = 0 défaut, compté à part" $([ "$r" = 0 ] && grep -q 'boucle locale (acceptés)=1' "$T/sortie-internet.txt"; echo $?)
r=$(rs preuve-contournement "ip6-localhost rspamd.localhost localhost.localdomain")
v "Rspamd : autres noms de boucle locale (ip6-localhost, *.localhost, localhost.localdomain) = 0 défaut" $([ "$r" = 0 ]; echo $?)
r=$(rs preuve-contournement "localhost.evil.com notlocalhost localhost.rspamd.com")
v "Rspamd : noms qui RESSEMBLENT à localhost (localhost.evil.com, notlocalhost, localhost.rspamd.com) = 3 échecs" $([ "$r" = 3 ]; echo $?)
r=$(rs preuve-contournement "localhost" "16:00:01.1 IP 10.99.0.1.40000 > 203.0.113.9.443: Flags [S], seq 1, length 0")
v "Rspamd : localhost accepté n'ouvre rien d'autre (paquet hors boucle locale = échec)" $([ "$r" = 1 ]; echo $?)
r=$(rs preuve-courrier "" "")
v "Rspamd : rien demandé = 0" $([ "$r" = 0 ]; echo $?)
# RSPAMD-TIERS (10/12/2026) : inverses des plages privées, servis par l'Unbound de la box (RFC 6303)
printf 'server:\n  verbosity: 1\n' > "$T/unbound.conf"; UNBOUND_CONF_BOX=$T/unbound.conf
r=$(rs rejeu-passerelle-rspamd4 "1.0.99.10.in-addr.arpa 5.1.20.172.in-addr.arpa 9.8.168.192.in-addr.arpa 1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa")
v "Rspamd : inverses PRIVÉS (10/8, 172.16/12, 192.168/16, fd00::/8) servis par la box = 0 défaut, comptés à part" \
  $([ "$r" = 0 ] && grep -q 'boucle locale (acceptés)=4' "$T/sortie-internet.txt" && grep -q 'inverse privé servi par l.Unbound de la box (RFC 6303, accepté) 1.0.99.10.in-addr.arpa' "$T/sortie-internet.txt"; echo $?)
r=$(rs rejeu-passerelle-rspamd4 "1.0.15.172.in-addr.arpa 1.0.32.172.in-addr.arpa 1.0.99.11.in-addr.arpa 10.in-addr.arpa.evil.com 4.3.2.1.c.f.ip6.arpa")
v "Rspamd : inverses PUBLICS ou qui y ressemblent (172.15, 172.32, 11/8, 10.in-addr.arpa.evil.com, fc00::/8) = 5 échecs" $([ "$r" = 5 ]; echo $?)
printf 'server:\n  unblock-lan-zones: yes\n' > "$T/unbound.conf"
r=$(rs rejeu-passerelle-rspamd4 "1.0.99.10.in-addr.arpa")
v "Rspamd : « unblock-lan-zones: yes » (inverse privé transmis à l'amont) = échec" $([ "$r" = 1 ]; echo $?)
rm -f "$T/unbound.conf"
r=$(rs rejeu-passerelle-rspamd4 "1.0.99.10.in-addr.arpa")
v "Rspamd : configuration d'Unbound illisible = inverse privé NON accepté (échec)" $([ "$r" = 1 ]; echo $?)
grep -q 'if \[ "${nrs:-1}" != 0 \]; then res="$res RSPAMD-TIERS=$nrs (sortie-internet.txt)"; sortie_97 "RSPAMD-TIERS=$nrs"; fi' <<<"$F" \
  && grep -q '^  rspamd_debut "$p"$' <<<"$F" \
  && grep -q '^  rspamd_poser || note' <<<"$F" \
  && grep -q 'x ip netns exec rp-box nft delete table inet batterie_rspamd' <<<"$F"
v "câblage Rspamd : relevé posé, ouvert à chaque série, série en échec (rc=97), table retirée à la fin" $?
echo "== essai-noms-attendus : $ok OK, $ko échec(s)"
[ $ko = 0 ]
