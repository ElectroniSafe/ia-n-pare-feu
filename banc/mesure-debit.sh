#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — MESURE DU DÉBIT INSPECTÉ (banc pont seulement), selon le nombre de cœurs donnés à Suricata.
#   sudo banc/mesure-debit.sh [dossier-resultats]          (~25 min ; COEURS="1 2 4 6 12" par défaut)
#   SURICATA_EXTRA="--set …" : options ajoutées à Suricata pour les essais à N cœurs (comparaison de réglages)
# Représentatif d'un vrai réseau (docs/MATERIEL.md § 4) :
#   - PLUSIEURS machines et PLUSIEURS sites : 3 PC du banc (rp-pc, rp-pc2, rp-pc3) vers 24 adresses « Internet »
#     ajoutées TEMPORAIREMENT à rp-net (198.51.100.101-124) = 72 couples d'adresses ; le noyau répartit les connexions
#     entre les files par couple d'adresses (un seul PC vers un seul serveur n'utilise qu'une file) ;
#   - trames de 1 500 octets au plus : délestages TSO/GSO COUPÉS sur les générateurs pendant la mesure (sinon des
#     paquets de 64 Ko traverseraient le pont) ; une ligne « délestages actifs » est donnée pour comparaison ;
#   - flux variés : TCP inconnu (aléatoire, inspecté en entier), HTTP (inspecté en entier), HTTPS (contourné après la
#     poignée de main), UDP de 200 octets (petits paquets), et un mélange des quatre.
# Suricata est cantonné à N cœurs logiques pairs (nœud NUMA 0 ; N ≤ 6 : des cœurs physiques distincts) avec N files ;
# les générateurs tournent sur les cœurs impairs (nœud NUMA 1). TOUT est TEMPORAIRE et remis à la fin : propriété
# AllowedCPUs du SEUL service ianpf-suricata (jamais system.slice), surcharge de l'unité dans /run, règle nft remise
# par ianpf-pare-feu, adresses temporaires retirées, délestages rétablis.
# Paquets « non inspectés » : « nfq.fail-open: no » -> une file pleine retarde ou JETTE (compteur « jetés ») ; la
# seule voie sans inspection est une file sans lecteur (règle « bypass ») : vérifiée à chaque essai (« files lues »).
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : banc seulement (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
# MESURE-SANS-TRACE (10/12/2026) : la mesure tourne dans SA PROPRE unité passagère, et ses surcharges dépendent d'une
# unité de garde liée à elle (banc/garde-mesure.sh) : arrêtée de quelque façon que ce soit (SIGKILL compris), systemd
# remet tout sans intervention (files lues, AllowedCPUs, règle nft, adresses temporaires, délestages).
. "$(cd "$(dirname "$0")" && pwd -P)/garde-mesure.sh"
if [ "${1:-}" = --nettoyer-banc ]; then   # ExecStopPost de la garde : ce que la mesure pose sur le banc lui-même
  for a in 198.51.100.{101..124}; do ip netns exec rp-net ip addr del "$a/24" dev net0 2>/dev/null; done
  for ns in rp-pc rp-pc2 rp-pc3; do ip netns exec $ns ethtool -K eth0 tso on gso on >/dev/null 2>&1; done
  ip netns exec rp-net ethtool -K net0 tso on gso on >/dev/null 2>&1
  rm -f /tmp/ianpf-udp-*; exit 0
fi
mesure_dans_unite "$0" "$@" || exit $?
OUTD=${1:-/var/lib/ianpf/mesure-debit}; mkdir -p "$OUTD"; R=$OUTD/debit.txt
T=$(mktemp -d); DUREE=${DUREE:-20}; COEURS=${COEURS:-1 2 4 6 12}
GEN=${GEN_CPUS:-1,3,5,7,9,11,13,15,17,19,21,23}
SRCS="rp-pc rp-pc2 rp-pc3"; DSTS=$(echo 198.51.100.{101..124}); PAIRS_UDP=$(echo 198.51.100.{101..108})
DI=/run/systemd/system/ianpf-suricata.service.d; PIDS_SERV=""
B() { ip netns exec rp-box "$@"; }
log() { echo "$*" | tee -a "$R"; }

delestages() {   # on|off sur les interfaces des générateurs
  local ns
  for ns in rp-pc rp-pc2 rp-pc3; do ip netns exec $ns ethtool -K eth0 tso "$1" gso "$1" >/dev/null 2>&1; done
  ip netns exec rp-net ethtool -K net0 tso "$1" gso "$1" >/dev/null 2>&1
}
fin() {
  local p
  for p in $PIDS_SERV; do kill "$p" 2>/dev/null; done
  for p in $(pgrep -f "^python3 -I $T/"); do kill "$p" 2>/dev/null; done
  for a in $DSTS; do ip netns exec rp-net ip addr del "$a/24" dev net0 2>/dev/null; done
  delestages on
  if [ -n "${GM_GARDE:-}" ]; then
    lever_garde      # remise par l'ExecStopPost de la garde (banc/restes-mesures.sh apres-mesure), une seule fois
  else
    rm -f "$DI/zz-mesure-debit.conf"; rmdir "$DI" 2>/dev/null
    systemctl set-property --runtime ianpf-suricata.service AllowedCPUs= >/dev/null 2>&1
    rm -f /run/systemd/system.control/ianpf-suricata.service.d/50-AllowedCPUs.conf
    rmdir /run/systemd/system.control/ianpf-suricata.service.d 2>/dev/null
    systemctl daemon-reload; systemctl restart ianpf-suricata ianpf-pare-feu
  fi
  local att; att=$(/opt/ianpf/bin/ianpf-suricata-files --plage)
  if B nft list chain inet ianpf inspection | grep -q "queue flags bypass to $att\$\|queue flags bypass to $att "; then
    log "REMIS : files $att (auto), Suricata relancé sans restriction, adresses temporaires retirées, délestages rétablis"
  else
    log "ATTENTION : règle d'inspection à vérifier"
  fi
  rm -f /tmp/ianpf-udp-*; garder_journaux "$T"; rm -rf "$T"
}
trap fin EXIT; trap "exit 1" TERM INT
# garde AVANT toute surcharge : sans elle, aucune surcharge n'est posée
GM_NETTOYAGE="/bin/bash $(readlink -f "$0") --nettoyer-banc"
garde_surcharge || exit 1
surveiller_client

cat > "$T/serveur.py" <<'PY'
# TCP 5202 : reçoit et compte ; HTTP 8080 / HTTPS 8443 : envoie des données aléatoires ; UDP 5203 : compte (SO_REUSEPORT)
import os, socket, ssl, sys, signal, time
signal.signal(signal.SIGCHLD, signal.SIG_IGN)
BLOC = os.urandom(1 << 20)
def http(c):
    req = b""
    while b"\r\n\r\n" not in req:
        k = c.recv(4096)
        if not k: return
        req += k
    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 100000000000\r\n\r\n")
    try:
        while True: c.sendall(BLOC)
    except OSError: pass
def tcp(c):
    n = 0; v = memoryview(bytearray(1 << 20))
    while True:
        k = c.recv_into(v)
        if not k: break
        n += k
    c.sendall(str(n).encode())
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(sys.argv[1], sys.argv[2])
for port in (5202, 8080, 8443):
    if os.fork() == 0:
        s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", port)); s.listen(512)
        while True:
            c, _ = s.accept()
            if os.fork() == 0:
                try:
                    if port == 8443: c = ctx.wrap_socket(c, server_side=True)
                    (tcp if port == 5202 else http)(c)
                except OSError: pass
                os._exit(0)
            c.close()
for i in range(8):
    if os.fork() == 0:
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        u.bind(("0.0.0.0", 5203)); u.settimeout(0.5); n = 0; f = "/tmp/ianpf-udp-%d" % os.getpid()
        suivant = time.monotonic() + 0.5
        while True:
            try:
                u.recv(2048); n += 1
            except OSError: pass
            t = time.monotonic()
            if t >= suivant:
                open(f, "w").write("%d\n" % n); suivant = t + 0.5
time.sleep(10**9)
PY
cat > "$T/client.py" <<'PY'
# client.py tcp|http|https|udp IP DUREE -> octets (tcp/http/https) ou datagrammes envoyés (udp)
import os, socket, ssl, sys, time
mode, ip, duree = sys.argv[1], sys.argv[2], float(sys.argv[3]); n = 0; fin = time.monotonic() + duree
try:
    if mode == "udp":       # petits paquets au maximum de ce que le générateur peut envoyer
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); d = os.urandom(200)
        while time.monotonic() < fin:
            for _ in range(200):
                try: u.sendto(d, (ip, 5203)); n += 1
                except OSError: pass
    elif mode == "udplent":  # petits paquets à 1 000 paquets/s par client (voix, jeux, DNS : part réaliste d'un mélange)
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); d = os.urandom(200); t = time.monotonic()
        while t < fin:
            try: u.sendto(d, (ip, 5203)); n += 1
            except OSError: pass
            t += 0.001; time.sleep(max(0, t - time.monotonic()))
    elif mode == "tcp":
        c = socket.create_connection((ip, 5202), 5); b = os.urandom(1 << 20)
        while time.monotonic() < fin: c.sendall(b)
        c.shutdown(socket.SHUT_WR); c.settimeout(10); n = int(c.recv(64) or b"0")
    else:
        c = socket.create_connection((ip, 8443 if mode == "https" else 8080), 5)
        if mode == "https":
            k = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); k.check_hostname = False; k.verify_mode = ssl.CERT_NONE
            c = k.wrap_socket(c, server_hostname="banc-debit.example")
        c.sendall(b"GET /gros HTTP/1.1\r\nHost: banc-debit.example\r\n\r\n"); c.settimeout(5)
        v = memoryview(bytearray(1 << 20))
        while time.monotonic() < fin:
            k = c.recv_into(v)
            if not k: break
            n += k
except OSError: pass
print(n)
PY
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$T/cle.pem" -out "$T/cert.pem" -days 2 -subj "/CN=banc-debit.example" 2>/dev/null

for a in $DSTS; do ip netns exec rp-net ip addr add "$a/24" dev net0 2>/dev/null; done
for a in $DSTS; do ip -n rp-fai neigh del "$a" dev fai-out 2>/dev/null; done   # entrées ARP « FAILED » d un passage précédent
rm -f /tmp/ianpf-udp-*
ip netns exec rp-net taskset -c "$GEN" python3 -I "$T/serveur.py" "$T/cert.pem" "$T/cle.pem" </dev/null >/dev/null 2>&1 &
PIDS_SERV=$!
for _ in $(seq 50); do ip netns exec rp-net ss -ltn | grep -q ":8443 " && break; sleep 0.1; done

files_lues() { B awk '$2!=0{n++} END{print n+0}' /proc/net/netfilter/nfnetlink_queue; }
nfq() { B awk '{s+=$8; d+=$6} END{print s+0, d+0}' /proc/net/netfilter/nfnetlink_queue; }
cnt() { B nft list chain inet ianpf inspection | awk -v m="$1" -v c="$2" '$0 ~ m {for(i=1;i<=NF;i++) if($i==c){print $(i+1); exit}}'; }
cpu_usec() { local cg; cg=$(systemctl show -p ControlGroup --value ianpf-suricata.service); awk '/^usage_usec/{print $2}' "/sys/fs/cgroup$cg/cpu.stat"; }
udp_recus() { cat /tmp/ianpf-udp-* 2>/dev/null | awk '{s+=$1} END{print s+0}'; }

# lancer <mode> <liste d'adresses> : un client par couple (source, adresse) ; écrit dans $T/o.<mode>.*
lancer() {
  local m=$1 k=0 s d; shift
  for s in $SRCS; do for d in $*; do k=$((k+1))
    ip netns exec $s taskset -c "$GEN" python3 -I "$T/client.py" "$m" "$d" "$DUREE" > "$T/o.$m.$k" 2>/dev/null & PIDS="$PIDS $!"
  done; done
}
# essai <étiquette> <mode> [<mode> …] : lance les modes ensemble, mesure, écrit une ligne
essai() {
  local et=$1 m; shift; PIDS=""; rm -f "$T"/o.*
  local fl; fl=$(files_lues); read -r s0 j0 < <(nfq); local q0 b0 c0 u0
  q0=$(cnt " queue " bytes); b0=$(cnt "ct mark" bytes); c0=$(cpu_usec); u0=$(udp_recus); local t0; t0=$(date +%s.%N)
  for m in "$@"; do
    case $m in udp|udplent) lancer "$m" $PAIRS_UDP ;; *) lancer "$m" $DSTS ;; esac
  done
  # shellcheck disable=SC2086
  wait $PIDS
  sleep 1.5
  read -r s1 j1 < <(nfq); local q1 b1 c1 u1 fl2 ligne=""
  q1=$(cnt " queue " bytes); b1=$(cnt "ct mark" bytes); c1=$(cpu_usec); u1=$(udp_recus); fl2=$(files_lues)
  local F; F=$(awk "BEGIN{print $(date +%s.%N) - $t0}")   # fenêtre réelle des compteurs (essai + vidange des files)
  for m in "$@"; do
    if [ "$m" = udp ] || [ "$m" = udplent ]; then
      ligne="$ligne udp_recus=$(awk "BEGIN{printf \"%.0f\", ($u1-$u0)/$DUREE}")/s(envoyes=$(cat "$T"/o."$m".* | awk -v D="$DUREE" '{s+=$1} END{printf "%.0f", s/D}')/s)"
    else
      ligne="$ligne $m=$(cat "$T"/o."$m".* 2>/dev/null | awk -v D="$DUREE" '{s+=$1} END{printf "%.3f", s*8/D/1e9}')Gb/s"
    fi
  done
  log "DEBIT[$et]$ligne | paquets_inspectes=$(awk "BEGIN{printf \"%.0f\", ($s1-$s0)/$F}")/s jetes_file_pleine=$((j1-j0)) octets_contournes=$(awk "BEGIN{t=($q1-$q0)+($b1-$b0); printf \"%.1f\", (t>0 ? ($b1-$b0)*100/t : 0)}")% files_lues=$fl/$fl2 suricata=$(awk "BEGIN{printf \"%.2f\", ($c1-$c0)/1e6/$F}")coeurs"
}
latence() {
  local r; r=$(ip netns exec rp-pc ping -c 25 -i 0.4 -q 198.51.100.50 2>/dev/null | awk -F/ '/rtt/{print $5" ms (max "$6" ms)"}')
  log "LATENCE[$1] ${r:-mesure impossible}"
}
# config <cœurs> : Suricata sur N cœurs pairs, N files ; « auto » : aucune restriction, nombre de files livré
config() {
  local c=$1 cpus="" i q
  if [ "$c" = auto ]; then
    rm -f "$DI/zz-mesure-debit.conf"; systemctl set-property --runtime ianpf-suricata.service AllowedCPUs= >/dev/null
    q=$(/opt/ianpf/bin/ianpf-suricata-files)
  else
    for ((i = 0; i < c; i++)); do cpus="$cpus,$((2*i))"; done; cpus=${cpus#,}   # 0,2,…,10 = 6 cœurs physiques ; 12-22 = leurs jumeaux
    q=$c
    L=$(sed -n 's/^ExecStart=//p' /etc/systemd/system/ianpf-suricata.service | head -1)
    QQ=""; for ((i = 0; i < q; i++)); do QQ="$QQ -q $i"; done
    mkdir -p "$DI"
    L=${L/'$$(/opt/ianpf/bin/ianpf-suricata-files --q)'/$QQ}
    [ -n "${SURICATA_EXTRA:-}" ] && L="${L%\'} $SURICATA_EXTRA'"   # dans la commande « sh -c '…' » : avant la dernière apostrophe
    printf '[Service]\nExecStart=\nExecStart=%s\n' "$L" > "$DI/zz-mesure-debit.conf"
    systemctl set-property --runtime ianpf-suricata.service AllowedCPUs="$cpus" >/dev/null
  fi
  systemctl daemon-reload; systemctl restart ianpf-suricata
  for _ in $(seq 1 900); do [ "$(files_lues)" -ge "$q" ] && break; sleep 0.2; done
  local H; H=$(B nft -a list chain inet ianpf inspection | awk '/ queue /{print $NF}')
  if [ "$q" = 1 ]; then B nft replace rule inet ianpf inspection handle "$H" meta l4proto '{ tcp, udp, icmp, ipv6-icmp }' counter queue num 0 bypass
  else B nft replace rule inet ianpf inspection handle "$H" meta l4proto '{ tcp, udp, icmp, ipv6-icmp }' counter queue num 0-$((q-1)) bypass; fi
  sleep 5
  local pss; pss=$(awk '/^Pss:/{s+=$2} END{printf "%.0f", s/1024}' /proc/"$(pgrep -f '^/usr/bin/suricata' | head -1)"/smaps_rollup 2>/dev/null)
  # SURICATA_EXTRA ne s'applique qu'aux essais à N cœurs (jamais à « auto ») : on l'écrit sur la ligne CONFIG pour qu'une
  # ligne « auto » d'un passage « sans M5 » ne soit pas lue comme sans M5 (confusion du 09/12/2026, CHOIX-M5.md)
  local extra=non; [ "$c" != auto ] && [ -n "${SURICATA_EXTRA:-}" ] && extra=oui
  log "CONFIG coeurs=$c cpus=${cpus:-tous} files=$q memoire_suricata=${pss}Mo reglages_extra=$extra | $(B nft list chain inet ianpf inspection | grep ' queue ' | xargs)"
}

log "=== mesure-debit $(date -Is) — $(lscpu | sed -n 's/^Model name: *//p') — $(nproc --all) cœurs logiques — Suricata $(suricata -V 2>/dev/null | grep -o '[0-9.]*' | head -1)"
delestages off
for c in $COEURS auto; do
  config "$c"
  essai "$c-coeurs tcp" tcp
  essai "$c-coeurs http" http
  essai "$c-coeurs https" https
  essai "$c-coeurs udp200" udp
  essai "$c-coeurs melange" tcp http https udplent
  if [ "$c" = 2 ] || [ "$c" = auto ]; then
    latence "$c-coeurs hors charge"
    DUREE_S=$DUREE; DUREE=14; (sleep 2; latence "$c-coeurs inspection saturee (tcp)") & lp=$!
    essai "$c-coeurs tcp (pendant latence)" tcp; wait $lp; DUREE=$DUREE_S
  fi
done
delestages on
essai "auto delestages-actifs tcp" tcp
log "=== fin $(date -Is)"
