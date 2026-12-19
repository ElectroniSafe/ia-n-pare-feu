#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || garder_journaux() { :; }   # RÈGLE BATTERIE : journaux gardés avant effacement
# IA-N Pare-feu — mesure HORS BOX (P17R, 10/12/2026) : coupure DNS pendant le rechargement de la zone des menaces.
# mesure-dns-maj-listes L3/M3 : 5,2 s sans réponse. Unbound prend le verrou d'ÉCRITURE de la zone RPZ pendant toute la
# relecture du fichier (auth_zone_reload, 254 903 lignes) ; chaque question consulte TOUTES les zones RPZ sous verrou
# de lecture (même une zone désactivée) : les 2 fils attendent. Piste mesurée ici : la même liste DÉCOUPÉE en N zones
# (répartition stable par nom : « x » et « *.x » ensemble), rechargées UNE PAR UNE ; chaque verrou ne dure que le
# temps d'une part. Mesure avec un Unbound privé dans un espace réseau jetable (unshare -n), jamais celui de la box.
#   sudo bash banc/mesure-rpz-decoupe.sh <zone> [N=16] [dossier_unbound]   (root requis ; 77 = SAUTÉ / non joué)
# dossier_unbound : unbound + unbound-control (+ bibliothèques et ld-linux si copiés d'une autre machine).
# Sortie : une ligne JSON par cas (coupure maximale vue par une sonde à 50 ms, sans réponse, mémoire de pointe).
# Licence : GPL-3.0-or-later
set -u
Z=${1:?zone} ; N=${2:-16}; U=${3:-}
[ "$(id -u)" = 0 ] || { echo "SAUTÉ (root requis) : Unbound privé dans un espace réseau jetable"; exit 77; }
if [ "${MESURE_RPZ_DEDANS:-0}" != 1 ]; then export MESURE_RPZ_DEDANS=1; exec unshare -n bash "$0" "$@"; fi
ip link set lo up; ip addr add 127.0.0.53/8 dev lo 2>/dev/null
T=$(mktemp -d); UB=""; AM=""; trap '[ -n "$UB" ] && kill $UB 2>/dev/null; [ -n "$AM" ] && kill $AM 2>/dev/null; garder_journaux "$T"; rm -rf "$T"' EXIT
# faux DNS amont (127.0.0.53, comme faux-dns du banc) : A 192.0.2.1 pour tout nom, réponse immédiate
python3 -I -c 'import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.53", 53))
while True:
    q, a = s.recvfrom(512)
    i = 12
    while q[i]: i += q[i] + 1
    r = q[:2] + bytes.fromhex("8180") + q[4:6] + bytes.fromhex("000100000000") + q[12:i + 5] + bytes.fromhex("c00c000100010000012c0004c0000201")
    s.sendto(r, a)' & AM=$!
run() { if [ -n "$U" ] && [ -e "$U/ld-linux-x86-64.so.2" ]; then "$U/ld-linux-x86-64.so.2" --library-path "$U/lib" "$U/$1" "${@:2}"
        elif [ -n "$U" ]; then LD_LIBRARY_PATH="$U/lib" "$U/$1" "${@:2}"; else "$1" "${@:2}"; fi; }
run unbound -V >/dev/null 2>&1 || { echo "NON JOUÉ : unbound introuvable"; exit 77; }
python3 -I - "$Z" "$N" "$T" <<'PY'      # parts : en-tête recopié, « x » et « *.x » dans la même part (crc32 stable)
import sys, zlib
z, n, t = sys.argv[1], int(sys.argv[2]), sys.argv[3]
tete, parts = [], [[] for _ in range(n)]
for l in open(z, encoding="utf-8", errors="replace"):
    if " CNAME " in l and not l.startswith(("$", "@", " ")):
        base = l.split(" ", 1)[0]; base = base[2:] if base.startswith("*.") else base
        parts[zlib.crc32(base.encode()) % n].append(l)
    else:
        tete.append(l)
for i, p in enumerate(parts):
    open("%s/part-%02d.zone" % (t, i), "w", encoding="utf-8").writelines(tete + p)
PY
conf() {   # conf <cas> <fichiers de zone…>
  { cat <<CONF
server:
  interface: 127.0.0.1
  port: 53
  num-threads: 2
  so-reuseport: no
  access-control: 127.0.0.0/8 allow
  username: ""
  chroot: ""
  directory: "$T"
  pidfile: "$T/$1.pid"
  logfile: "$T/$1.log"
  use-syslog: no
  verbosity: 0
  # comme /etc/ianpf/unbound.conf du banc : cache périmé servi, renvoi vers un DNS amont, vue de la box
  serve-expired: yes
  serve-expired-ttl: 86400
  serve-expired-client-timeout: 1800
  serve-expired-reply-ttl: 30
  infra-cache-max-rtt: 1000
  outbound-msg-retry: 2
  do-not-query-localhost: no
  qname-minimisation: yes
  module-config: "respip validator iterator"
  access-control-view: 127.0.0.2/32 ianpf_box
remote-control:
  control-enable: yes
  control-interface: "$T/$1.ctl"
CONF
  local i=0 f; shift
  for f in "$@"; do printf 'rpz:\n  name: "m%02d.ianpf"\n  zonefile: "%s"\n  rpz-log: yes\n  rpz-log-name: "menaces"\n' $i "$f"; i=$((i+1)); done
  # deux zones de catégories web (comme unbound-categories.conf), après les menaces
  printf '$TTL 300\n@ SOA localhost. root.localhost. 1 3600 600 86400 300\n  NS localhost.\ncategorie.test CNAME .\n' > "$T/cat.zone"
  for c in a b; do printf 'rpz:\n  name: "web-%s.ianpf"\n  zonefile: "%s"\n  rpz-log: yes\n  rpz-log-name: "web"\n' $c "$T/cat.zone"; done
  printf 'forward-zone:\n  name: "."\n  forward-addr: 127.0.0.53\nview:\n  name: "ianpf_box"\n  view-first: yes\n'
  } > "$T/u.conf"
}
sonde() {   # même sonde que banc/mesure-dns-maj-listes.sh (50 ms, attente 1 s, nom en cache / nom neuf)
  python3 -I - "$1" "$2" <<'PY' &
import json, os, random, socket, struct, sys, time
stop, out = sys.argv[1:3]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1)
dernier = time.monotonic(); ecart = 0.0; n = perdus = 0; i = 0
while not os.path.exists(stop):
    i += 1
    nom = "example.com" if i % 2 else "s%d-%d.mesure-dns.example" % (i, random.randrange(1 << 30))
    q = struct.pack(">HHHHHH", random.randrange(65536), 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(e)]) + e.encode() for e in nom.split(".")) + b"\0\0\1\0\1"
    try:
        s.sendto(q, ("127.0.0.1", 53))
        while True:
            r = s.recv(512)
            if r[:2] == q[:2]:
                break
    except OSError:
        perdus += 1
        continue
    t = time.monotonic(); ecart = max(ecart, t - dernier); dernier = t; n += 1
    time.sleep(0.05)
ecart = max(ecart, time.monotonic() - dernier)
json.dump({"reponses": n, "sans_reponse": perdus, "ecart_max_ms": int(ecart * 1000)}, open(out, "w"))
PY
}
nx() { python3 -I - "$1" <<'PY'          # 0 = NXDOMAIN (nom bloqué par la zone)
import random, socket, struct, sys
q = struct.pack(">HHHHHH", random.randrange(65536), 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(e)]) + e.encode() for e in sys.argv[1].split(".")) + b"\0\0\1\0\1"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3); s.sendto(q, ("127.0.0.1", 53)); r = s.recv(512)
sys.exit(0 if r[3] & 0x0f == 3 else 1)
PY
}
kb() { awk -v k="$2:" '$1==k{print $2}' /proc/$1/status; }
cas() {   # cas <nom> <fichiers…> : démarrage, rechargement de chaque zone l'une après l'autre sous la sonde
  local nom=$1 t0 t1 i=0 f debut; shift
  conf "$nom" "$@"
  run unbound -d -c "$T/u.conf" >"$T/$nom.out" 2>&1 & UB=$!
  for _ in $(seq 1 600); do run unbound-control -c "$T/u.conf" status >/dev/null 2>&1 && break; sleep 0.1; done
  kill -0 $UB 2>/dev/null || { echo "NON JOUÉ : Unbound ne démarre pas : $(tail -3 "$T/$nom.out" "$T/$nom.log" 2>/dev/null | tr '
' ' ')"; exit 77; }
  UB=$(cat "$T/$nom.pid")   # PID réel d'Unbound (mémoire), pas celui du sous-shell
  debut=$(kb $UB VmHWM)
  # témoins : un nom de chaque part bloqué AVANT, pendant (part non rechargée) et APRÈS
  local tem=() ; for f in "$@"; do tem+=("$(grep -m1 -E '^[a-z0-9][a-z0-9.-]* CNAME \.$' "$f" | cut -d' ' -f1)"); done
  local avant=0; for x in "${tem[@]}"; do nx "$x" && avant=$((avant+1)); done
  echo 5 > /proc/$UB/clear_refs 2>/dev/null   # pic de mémoire remis à la valeur courante
  rm -f "$T/stop"; sonde "$T/stop" "$T/sonde.json"; local SP=$!; sleep 1
  t0=$(date +%s%N)
  for f in "$@"; do run unbound-control -c "$T/u.conf" auth_zone_reload "$(printf 'm%02d.ianpf' $i)" >/dev/null; i=$((i+1)); done
  t1=$(date +%s%N); sleep 1; touch "$T/stop"; wait $SP
  local apres=0; for x in "${tem[@]}"; do nx "$x" && apres=$((apres+1)); done
  printf '{"cas": "%s", "zones": %d, "duree_rechargement_ms": %d, "sonde": %s, "vmhwm_demarrage_ko": %s, "vmhwm_rechargement_ko": %s, "vmrss_fin_ko": %s, "temoins_bloques_avant": "%d/%d", "apres": "%d/%d"}\n' \
    "$nom" $# $(( (t1 - t0) / 1000000 )) "$(cat "$T/sonde.json")" "$debut" "$(kb $UB VmHWM)" "$(kb $UB VmRSS)" $avant ${#tem[@]} $apres ${#tem[@]}
  kill $UB; wait $UB 2>/dev/null; UB=""
}
cas une-zone "$Z"
python3 -I "$(cd "$(dirname "$0")/.." && pwd)/bin/ianpf-rpz-decouper" "$Z" "$T" >/dev/null   # découpage du PRODUIT
cas decoupee "$T"/rpz-menaces-*.zone
cas "decoupee-$N-parts" "$T"/part-*.zone
