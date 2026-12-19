#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — ESSAI TEMPORAIRE (banc pont seulement) : Suricata sur PLUSIEURS files NFQUEUE (« fanout »).
#   sudo banc/mesure-multifile.sh [nombre-de-files=4] [dossier-resultats]
# Mesure 1 : avec UNE file (configuration livrée), le débit inspecté plafonne (≈ 0,2 Gb/s sur Xeon L5639) alors
# que les cœurs ne sont pas pleins : le fil unique qui reçoit et rend les verdicts est le goulet. Cet essai mesure le
# gain d'une répartition des flux sur N files (nft « queue … fanout », Suricata « -q 0 … -q N-1 »).
# Tout est TEMPORAIRE : surcharge systemd dans /run (effacée à la fin), règle nft remise par ianpf-pare-feu.
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : banc seulement (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
N=${1:-4}; OUTD=${2:-/var/lib/ianpf/mesure-materiel}; mkdir -p "$OUTD"; R=$OUTD/multifile.txt
T=$(mktemp -d); DUREE=${DUREE:-20}; PORT=5202; CIBLE=10.99.0.254; GEN_CPUS=${GEN_CPUS:-1,3,5,7,9,11,13,15}
DI=/run/systemd/system/ianpf-suricata.service.d; SPID=""
log() { echo "$*" | tee -a "$R"; }
fin() {
  [ -n "$SPID" ] && kill "$SPID" 2>/dev/null
  rm -f "$DI/zz-multifile.conf"; systemctl daemon-reload
  systemctl set-property --runtime system.slice AllowedCPUs= >/dev/null 2>&1
  systemctl restart ianpf-suricata ianpf-pare-feu
  ip netns exec rp-box nft list chain inet ianpf inspection | grep -q 'queue flags bypass to 0$' && log "REMIS : file unique 0, Suricata -q 0" || log "ATTENTION : règle d'inspection à vérifier"
  garder_journaux "$T"; rm -rf "$T"
}
trap fin EXIT
cat > "$T/recepteur.py" <<'PY'
import os, socket, sys, signal
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((sys.argv[1], int(sys.argv[2]))); s.listen(64)
signal.signal(signal.SIGCHLD, signal.SIG_IGN)
while True:
    c, _ = s.accept()
    if os.fork() == 0:
        n = 0; v = memoryview(bytearray(1 << 20))
        while True:
            k = c.recv_into(v)
            if not k: break
            n += k
        c.sendall(str(n).encode()); c.close(); os._exit(0)
    c.close()
PY
cat > "$T/emetteur.py" <<'PY'
import os, socket, sys, time
cible, port, duree, flux = sys.argv[1], int(sys.argv[2]), float(sys.argv[3]), int(sys.argv[4])
r, w = os.pipe(); pids = []
for i in range(flux):
    p = os.fork()
    if p == 0:
        c = socket.create_connection((cible, port), 5); b = b"\0" * (1 << 20); fin = time.monotonic() + duree
        while time.monotonic() < fin: c.sendall(b)
        c.shutdown(socket.SHUT_WR); os.write(w, (c.recv(64) or b"0") + b"\n"); os._exit(0)
    pids.append(p)
for p in pids: os.waitpid(p, 0)
os.close(w); print(sum(int(x) for x in os.read(r, 65536).split()))
PY
nfq_total() { ip netns exec rp-box awk '{s+=$8} END{print s+0}' /proc/net/netfilter/nfnetlink_queue; }
nfq_lies() { ip netns exec rp-box awk '$2!=0{n++} END{print n+0}' /proc/net/netfilter/nfnetlink_queue; }
cpu_usec() { local cg; cg=$(systemctl show -p ControlGroup --value ianpf-suricata.service); awk '/^usage_usec/{print $2}' "/sys/fs/cgroup$cg/cpu.stat"; }
debit() {
  local s0 c0 o; s0=$(nfq_total); c0=$(cpu_usec)
  o=$(ip netns exec rp-pc taskset -c "$GEN_CPUS" python3 -I "$T/emetteur.py" $CIBLE $PORT "$DUREE" "$2" 2>/dev/null)
  local gb seg insp; gb=$(awk "BEGIN{printf \"%.2f\", ${o:-0}*8/$DUREE/1e9}"); seg=$(awk "BEGIN{printf \"%.0f\", ${o:-0}/1448/$DUREE}")
  insp=$(awk "BEGIN{printf \"%.0f\", ($(nfq_total)-$s0)/$DUREE}")
  log "DEBIT[$1] files=$N flux=$2 debit=${gb}Gb/s paquets_inspectes=${insp}/s segments_donnees=${seg}/s suricata=$(awk "BEGIN{printf \"%.2f\", ($(cpu_usec)-$c0)/1e6/$DUREE}")coeurs"
}
attendre_files() { for _ in $(seq 1 900); do [ "$(nfq_lies)" -ge "$1" ] && return 0; sleep 0.2; done; return 1; }

ip netns exec rp-fai taskset -c "$GEN_CPUS" python3 -I "$T/recepteur.py" $CIBLE $PORT & SPID=$!
# surcharge TEMPORAIRE : même ligne de commande que l'unité livrée, -q 0 remplacé par -q 0 … -q N-1
L=$(systemctl show -p ExecStart --value ianpf-suricata | sed -n 's/.*argv\[\]=\([^;]*\);.*/\1/p' | head -1)
Q=""; for i in $(seq 0 $((N-1))); do Q="$Q -q $i"; done
mkdir -p "$DI"; printf '[Service]\nExecStart=\nExecStart=%s\n' "$(sed "s/ -q 0 / $Q /" <<<"$L")" > "$DI/zz-multifile.conf"
systemctl daemon-reload; systemctl restart ianpf-suricata
attendre_files "$N" || { log "ÉCHEC : $N files non liées"; exit 1; }
H=$(ip netns exec rp-box nft -a list chain inet ianpf inspection | awk '/queue/{print $NF}')
ip netns exec rp-box nft replace rule inet ianpf inspection handle "$H" meta l4proto '{ tcp, udp, icmp, ipv6-icmp }' queue flags bypass,fanout to 0-$((N-1))
log "CONFIG $(ip netns exec rp-box nft list chain inet ianpf inspection | grep queue | xargs) | suricata:$Q"
sleep 5
for f in 1 4 8; do debit "multifile-tous-coeurs" $f; done
for spec in "4:0,2,4,6" "2:0,2"; do
  n=${spec%%:*}; c=${spec#*:}
  systemctl set-property --runtime system.slice AllowedCPUs="$c" >/dev/null
  systemctl restart ianpf-suricata; attendre_files "$N"; sleep 5
  for f in 4 8; do debit "multifile-box-${n}-coeurs" $f; done
done
