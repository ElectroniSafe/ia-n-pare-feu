#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (sans root, sans réseau) : services qui gardent en mémoire un programme ou une
# bibliothèque SUPPRIMÉS après apt (FENÊTRE ET REDÉMARRAGES, 10/12/2026). Vrai bin/ianpf-relance-paquets ; /proc,
# systemctl, dpkg, dpkg-query, systemd-run, alerte et relève DNS simulés dans un dossier temporaire.
#   R1  relevé : « (deleted) » sous /usr ou /lib, unité par cgroup, paquet ET version au journal ;
#   R2  fichiers supprimés hors /usr et /lib (/tmp, mémoire anonyme) et processus sains : ignorés ;
#   R3  services sans coupure relancés UN PAR UN, dans l'ordre, chacun AVEC sa marque au moment du redémarrage ;
#   R4  marques consommées (aucune ne reste) ;
#   R5  santé ratée (redémarrage automatique après la relance) : alerte par le chemin habituel, on continue ;
#   R6  départ NON demandé pendant le contrôle (marque déjà consommée) : alerte ;
#   R7  processus hors liste (session, outil) : noté, jamais relancé ;
#   R8  DNS, relève non prouvée : minuterie 3 h + « prévu à 3 h » pour l'interface, pas de relève, pas de restart ;
#   R9  DNS, relève prouvée et réussie : relève tout de suite, pas de minuterie ;
#   R10 DNS, relève prouvée mais ratée : repli 3 h ;
#   R11 câblage : crochet ianpf-apres-paquets (unité passagère, jamais en essai), interception gardée pendant la
#       relève, « prévu à 3 h » effacé à chaque démarrage d'Unbound.
#   bash banc/essai-relance-paquets.sh
# Licence : GPL-3.0-or-later
set -u
ICI=$(cd "$(dirname "$0")" && pwd); RACINE=${IANPF_ESSAI_RACINE:-$(dirname "$ICI")}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok + 1)); echo "OK    $1"; else ko=$((ko + 1)); echo "ECHEC $1 ${3:+— $3}"; fi; }
F=$T/f; mkdir -p "$T/bin" "$F" "$T/proc"
cat > "$T/bin/systemctl" <<EOF
#!/bin/bash
F=$F
[ "\$1" = -q ] && shift
case "\$1" in
  restart) u=\$2; echo "restart \$u marque=\$([ -f $T/marques/\$u ] && echo 1 || echo 0)" >> \$F/appels
           echo "x\$(cat \$F/inv.\$u 2>/dev/null)" > \$F/inv.\$u; echo 0 > \$F/n.\$u
           [ -f \$F/casse.\$u ] && echo 1 > \$F/n.\$u ; exit 0 ;;
  show) p=\$3; u=\$5
        case \$p in
          InvocationID) if [ -f \$F/flap.\$u ] && [ -f \$F/relance-faite.\$u ]; then c=\$(( \$(cat \$F/c.\$u 2>/dev/null || echo 0) + 1 )); echo \$c > \$F/c.\$u
                          [ \$c -ge 3 ] && { echo flap; exit 0; }; fi
                        cat \$F/inv.\$u 2>/dev/null || echo i0 ;;
          NRestarts) cat \$F/n.\$u 2>/dev/null || echo 0 ;;
          ActiveState) echo active ;;
          Result) echo exit-code ;; ExecMainStatus) echo 1 ;; *) echo ;;
        esac ;;
  is-active) exit 1 ;;
  *) echo "\$*" >> \$F/appels ;;
esac
EOF
# la relance de « flap » n'est vue qu'après le restart
sed -i 's|  restart) u=\$2;|  restart) u=$2; touch $F/relance-faite.$u;|' "$T/bin/systemctl"
printf '#!/bin/sh\n[ "$1" = -S ] && echo "libssl3t64:amd64: $2"\n' > "$T/bin/dpkg"
printf '#!/bin/sh\necho 3.0.13-0ubuntu3.5\n' > "$T/bin/dpkg-query"
printf '#!/bin/sh\necho "systemd-run $*" >> %s/appels\n' "$F" > "$T/bin/systemd-run"
printf '#!/bin/sh\necho "ALERTE $1 $2" >> %s/alertes\n' "$F" > "$T/bin/alerte"
printf '#!/bin/sh\necho "RELEVE $*" >> %s/appels\n[ ! -f %s/releve-ko ]\n' "$F" "$F" > "$T/bin/releve"
chmod 755 "$T/bin/"*
proc() {   # proc <pid> <cgroup> <ligne maps>...
  mkdir -p "$T/proc/$1"; echo "0::$2" > "$T/proc/$1/cgroup"; shift 2; printf '%s\n' "$@" > "$T/proc/${pid:-x}/maps"; }
mk() { local p=$1 c=$2; shift 2; mkdir -p "$T/proc/$p"; echo "0::$c" > "$T/proc/$p/cgroup"; printf '%s\n' "$@" > "$T/proc/$p/maps"; }
L='7f00-7f10 r-xp 00000000 08:01 1234'
mk 101 /system.slice/ianpf-agent.service "$L /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)" "$L /usr/bin/python3.12"
mk 102 /system.slice/crowdsec.service "$L /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)"
mk 103 /system.slice/ianpf-unbound.service "$L /usr/sbin/unbound (deleted)"
mk 104 /user.slice/user-1000.slice/session-3.scope "$L /usr/lib/x86_64-linux-gnu/libc.so.6 (deleted)"
mk 105 /system.slice/postfix.service "$L /usr/lib/postfix/sbin/master"
mk 106 /system.slice/rspamd.service "$L /tmp/x.so (deleted)" "7f00-7f10 rw-s 00000000 00:01 9 /memfd:y (deleted)"
mk 107 /system.slice/ianpf-suricata.service "$L /usr/lib/x86_64-linux-gnu/libpcap.so.1 (deleted)"
mk 108 /system.slice/ianpf-ui.service "$L /lib/x86_64-linux-gnu/libz.so.1 (deleted)"
touch "$F/casse.ianpf-suricata.service" "$F/flap.ianpf-ui.service"
lancer() {   # <prouvée 0|1>
  rm -f "$F/appels" "$F/alertes" "$T/journal" "$T/prevu.json" "$F"/c.* "$F"/relance-faite.*
  PATH="$T/bin:$PATH" IANPF_PROC=$T/proc IANPF_SYSTEMCTL=systemctl IANPF_RELANCE_JOURNAL=$T/journal \
    IANPF_MAJ_MARQUES=$T/marques IANPF_DNS_RELEVE=$T/bin/releve IANPF_DNS_RELEVE_PROUVEE=$1 IANPF_DNS_PREVU=$T/prevu.json \
    IANPF_SANTE_MAX=2 IANPF_STABLE=3 IANPF_ALERTE=$T/bin/alerte bash "$RACINE/bin/ianpf-relance-paquets" 2>/dev/null
}
lancer 0
J=$(cat "$T/journal" 2>/dev/null)
grep -q 'unité ianpf-agent.service ; paquet(s) libssl3t64=3.0.13-0ubuntu3.5 ; fichier(s) supprimé(s) /usr/lib/x86_64-linux-gnu/libssl.so.3' <<<"$J" \
  && grep -q 'unité ianpf-unbound.service ; paquet(s) libssl3t64=3.0.13-0ubuntu3.5 ; fichier(s) supprimé(s) /usr/sbin/unbound' <<<"$J" \
  && grep -q 'unité ianpf-ui.service .*/lib/x86_64-linux-gnu/libz.so.1' <<<"$J"
v "R1 relevé /proc/*/maps « (deleted) » : unité, paquet ET version, fichier (programme et bibliothèque, /usr et /lib)" $? "$J"
! grep -qE 'postfix|rspamd' <<<"$J" && ! grep -qE 'restart (postfix|rspamd)' "$F/appels"
v "R2 /tmp, mémoire anonyme et processus sans fichier supprimé : ignorés" $?
[ "$(grep '^restart' "$F/appels" | tr '\n' ';')" = "restart crowdsec.service marque=1;restart ianpf-agent.service marque=1;restart ianpf-suricata.service marque=1;restart ianpf-ui.service marque=1;" ]
v "R3 services sans coupure relancés un par un, dans l'ordre, chacun avec sa marque" $? "$(grep '^restart' "$F/appels" | tr '\n' ';')"
[ -z "$(ls "$T/marques" 2>/dev/null)" ]
v "R4 marques consommées, aucune ne reste" $?
grep -q '^ALERTE ianpf-suricata.service redémarré automatiquement' "$F/alertes" 2>/dev/null && grep -q 'ÉCHEC après relance : ianpf-suricata.service' <<<"$J" \
  && grep -q 'relancé et sain : ianpf-agent.service' <<<"$J" && grep -q 'relancé et sain : crowdsec.service' <<<"$J"
v "R5 santé ratée après relance (redémarrage automatique) : alerte habituelle, les autres continuent" $? "$(cat "$F/alertes" 2>/dev/null)"
grep -q '^ALERTE ianpf-ui.service nouveau départ non demandé' "$F/alertes" 2>/dev/null
v "R6 départ NON demandé pendant le contrôle (marque déjà consommée) : alerte" $? "$(cat "$F/alertes" 2>/dev/null)"
grep -q 'non relancé (hors liste des services sans coupure) : hors-service:104' <<<"$J" && ! grep -q 'restart hors' "$F/appels"
v "R7 processus hors liste (session) : noté, jamais relancé" $?
grep -q "^systemd-run --unit=ianpf-dns-nuit --collect --on-calendar=\*-\*-\* 03:00:00 .*$T/bin/releve --nuit" "$F/appels" \
  && grep -q '"prevu": "03:00", "raison": "securite", "paquets": "libssl3t64=3.0.13-0ubuntu3.5' "$T/prevu.json" \
  && ! grep -q '^RELEVE' "$F/appels" && ! grep -q '^restart ianpf-unbound' "$F/appels"
v "R8 DNS, relève NON prouvée : minuterie de 3 h + « prévu à 3 h » (interface), ni relève ni coupure maintenant" $? "$(grep -E 'systemd-run|RELEVE' "$F/appels"; cat "$T/prevu.json" 2>/dev/null)"
rm -f "$F/casse.ianpf-suricata.service" "$F/flap.ianpf-ui.service"
lancer 1
grep -q '^RELEVE $' "$F/appels" && ! grep -q 'systemd-run' "$F/appels" && [ ! -e "$T/prevu.json" ] && [ ! -s "$F/alertes" ]
v "R9 DNS, relève PROUVÉE et réussie : relève tout de suite, pas de minuterie, rien de prévu" $? "$(cat "$F/appels")"
touch "$F/releve-ko"; lancer 1
grep -q '^RELEVE' "$F/appels" && grep -q 'ianpf-dns-nuit' "$F/appels" && grep -q '03:00' "$T/prevu.json" 2>/dev/null
v "R10 DNS, relève prouvée mais ratée : repli sur 3 h" $?
A=$(tr -d '\r' < "$RACINE/bin/ianpf-apres-paquets")
grep -q 'systemd-run} --unit=ianpf-relance-paquets --collect --no-block "$B/ianpf-relance-paquets"' <<<"$A" \
  && grep -q '\[ -z "${IANPF_BIN:-}" \] || \[ -n "${IANPF_SYSTEMD_RUN:-}" \]' <<<"$A" \
  && tr -d '\r' < "$RACINE/bin/ianpf-dns-interception" | grep -q 'systemctl -q is-active ianpf-unbound-releve.service' \
  && tr -d '\r' < "$RACINE/bin/ianpf-unbound-conf" | grep -q '^rm -f /var/lib/ianpf/dns-redemarrage.json'
v "R11 câblage : crochet après dpkg (unité passagère, jamais en essai), interception gardée pendant la relève, « prévu » effacé au démarrage d'Unbound" $?
echo "Bilan : $ok réussis, $ko échoués."
[ $ko = 0 ]
