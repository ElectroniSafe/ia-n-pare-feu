#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — MESURE du matériel minimal, sur le banc pont (rp-*) SEULEMENT.
#   sudo banc/mesure-materiel.sh [dossier-resultats]
# Mesure : mémoire (PSS, sans double comptage des pages partagées) des services ianpf + Suricata + Unbound + ClamAV
# + Rspamd/Redis au repos ; CPU au repos (60 s) ; débit TCP inspecté par Suricata en mode IPS (NFQUEUE) sur le pont
# du banc, rp-pc -> pont -> rp-fai (10.99.0.254), 1/4/8 flux, avec le remplissage maximal de la file NFQUEUE (avec
# « fail-open », un paquet qui arrive file PLEINE passe SANS inspection : file jamais pleine = tout inspecté) ;
# % CPU par cœur ; latence ajoutée (ping, Suricata actif / arrêté) ; temps de redémarrage de la pile.
# Limitation du nombre de cœurs : « systemctl set-property --runtime system.slice AllowedCPUs=… » (TEMPORAIRE, remis
# à la fin ; aucun cœur n'est retiré au système). Les générateurs de trafic tournent HORS system.slice, sur d'autres
# cœurs (NUMA 1) : le traitement noyau du pont/veth se fait en partie sur LEURS cœurs (limite honnête, voir MATERIEL.md).
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : banc seulement (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
for n in rp-box rp-pc rp-fai; do ip netns list | grep -qw "$n" || { echo "Refusé : $n absent."; exit 1; }; done
OUTD=${1:-/var/lib/ianpf/mesure-materiel}; mkdir -p "$OUTD"; R=$OUTD/resultats.txt; : > "$R"
T=$(mktemp -d); DUREE=${DUREE:-20}; PORT=5201; CIBLE=10.99.0.254
GEN_CPUS=${GEN_CPUS:-1,3,5,7,9,11,13,15}       # cœurs des générateurs (NUMA 1)
SPID=""
log() { echo "$*" | tee -a "$R"; }
fin() {
  systemctl set-property --runtime system.slice AllowedCPUs= >/dev/null 2>&1
  systemctl set-property --runtime ianpf-suricata.service AllowedCPUs= >/dev/null 2>&1
  [ -n "$SPID" ] && kill "$SPID" 2>/dev/null
  for p in $(pgrep -f "$T/recepteur.py"); do kill "$p" 2>/dev/null; done
  systemctl is-active -q ianpf-suricata || systemctl start ianpf-suricata
  garder_journaux "$T"; rm -rf "$T"
}
trap fin EXIT

# ---------------------------------------------------------------- outils
unites() {   # services du pare-feu présents et actifs (hors unités d'essai du banc)
  systemctl list-units --type=service --state=running --no-legend --plain 'ianpf-*' clamav-daemon.service rspamd.service \
    redis-server.service postfix.service 'postfix@*' crowdsec.service crowdsec-firewall-bouncer.service strongswan.service \
    dnsmasq.service smbd.service 2>/dev/null | awk '{print $1}' \
    | grep -vE 'ianpf-(banc|assistance-preuve)'
}
procs_unite() { local cg; cg=$(systemctl show -p ControlGroup --value "$1"); [ -n "$cg" ] && cat $(find "/sys/fs/cgroup$cg" -name cgroup.procs) 2>/dev/null; }
pss_unite() { local s=0 p v; for p in $(procs_unite "$1"); do v=$(awk '/^Pss:/{print $2}' /proc/$p/smaps_rollup 2>/dev/null); s=$((s + ${v:-0})); done; echo $((s / 1024)); }
cpu_usec() { local cg; cg=$(systemctl show -p ControlGroup --value "$1"); awk '/^usage_usec/{print $2}' "/sys/fs/cgroup$cg/cpu.stat" 2>/dev/null || echo 0; }
groupe() { case "$1" in ianpf-suricata*) echo suricata ;; ianpf-unbound*) echo unbound ;; clamav*) echo clamav ;;
  rspamd*|redis*) echo rspamd+redis ;; crowdsec*) echo crowdsec ;; ianpf-*) echo services-ianpf ;; *) echo autres ;; esac; }
memoire() {   # $1 = étiquette
  local u g tot=0; declare -A G=()
  for u in $(unites); do g=$(groupe "$u"); v=$(pss_unite "$u"); G[$g]=$(( ${G[$g]:-0} + v )); tot=$((tot + v)); echo "  $u $v Mo" >> "$OUTD/memoire-detail-$1.txt"; done
  log "MEMOIRE[$1] total_pss=${tot}Mo suricata=${G[suricata]:-0} unbound=${G[unbound]:-0} clamav=${G[clamav]:-0} rspamd+redis=${G[rspamd+redis]:-0} crowdsec=${G[crowdsec]:-0} services-ianpf=${G[services-ianpf]:-0} autres=${G[autres]:-0} | systeme_utilise=$(free -m | awk '/^Mem:/{print $3}')Mo"
}
cpu_repos() {   # % d'UN cœur, sur 60 s, par groupe
  local u g; declare -A A=() B=()
  for u in $(unites); do A[$u]=$(cpu_usec "$u"); done; sleep 60
  local tot=0; declare -A G=()
  for u in "${!A[@]}"; do g=$(groupe "$u"); d=$(( $(cpu_usec "$u") - ${A[$u]} )); G[$g]=$(( ${G[$g]:-0} + d )); tot=$((tot + d)); done
  log "CPU_REPOS (% d'un cœur sur 60 s) total=$(awk "BEGIN{printf \"%.1f\", $tot/600000}") suricata=$(awk "BEGIN{printf \"%.1f\", ${G[suricata]:-0}/600000}") clamav=$(awk "BEGIN{printf \"%.1f\", ${G[clamav]:-0}/600000}") rspamd+redis=$(awk "BEGIN{printf \"%.1f\", ${G[rspamd+redis]:-0}/600000}") unbound=$(awk "BEGIN{printf \"%.1f\", ${G[unbound]:-0}/600000}") services-ianpf=$(awk "BEGIN{printf \"%.1f\", ${G[services-ianpf]:-0}/600000}")"
}
nfq_seq() { ip netns exec rp-box awk '$1==0{print $8; f=1} END{if(!f) print 0}' /proc/net/netfilter/nfnetlink_queue; }
nfq_lie() { ip netns exec rp-box awk '$1==0 && $2!=0{f=1} END{exit !f}' /proc/net/netfilter/nfnetlink_queue; }
paquets_lan() { ip netns exec rp-box cat "/sys/class/net/$PORT_LAN/statistics/rx_packets"; }
paquets_wan() { ip netns exec rp-box cat "/sys/class/net/$PORT_WAN/statistics/rx_packets"; }
stat_cpu() { awk '/^cpu[0-9]/{print $1, $2+$3+$4+$7+$8, $2+$3+$4+$5+$6+$7+$8}' /proc/stat; }   # nom occupé total(jiffies)

cat > "$T/recepteur.py" <<'PY'
import os, socket, sys, signal
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((sys.argv[1], int(sys.argv[2]))); s.listen(64)
signal.signal(signal.SIGCHLD, signal.SIG_IGN)
while True:
    c, _ = s.accept()
    if os.fork() == 0:
        n = 0; b = bytearray(1 << 20); v = memoryview(b)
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
pids = []
r, w = os.pipe()
for i in range(flux):
    p = os.fork()
    if p == 0:
        c = socket.create_connection((cible, port), 5); b = b"\0" * (1 << 20); fin = time.monotonic() + duree
        while time.monotonic() < fin:
            c.sendall(b)
        c.shutdown(socket.SHUT_WR); n = int(c.recv(64) or b"0"); os.write(w, f"{n}\n".encode()); os._exit(0)
    pids.append(p)
for p in pids: os.waitpid(p, 0)
os.close(w); print(sum(int(x) for x in os.read(r, 65536).split()))
PY

debit() {   # $1 étiquette, $2 flux ; écrit une ligne DEBIT
  local s0 l0 w0 st0 octets s1 l1 w1 gbps insp
  stat_cpu > "$T/st0"; s0=$(nfq_seq); l0=$(paquets_lan); w0=$(paquets_wan); local c0; c0=$(cpu_usec ianpf-suricata.service)
  # échantillonneur : file NFQUEUE la plus pleine pendant l'essai (« fail-open » n'agit QUE si la file est pleine, 1024)
  rm -f "$T/stop"; echo 0 > "$T/qmax"
  ( m=0; while [ ! -e "$T/stop" ]; do q=$(ip netns exec rp-box awk '$1==0{print $3}' /proc/net/netfilter/nfnetlink_queue);       [ "${q:-0}" -gt "$m" ] && m=$q; echo "$m" > "$T/qmax"; sleep 0.05; done ) & local ech=$!
  octets=$(ip netns exec rp-pc taskset -c "$GEN_CPUS" python3 -I "$T/emetteur.py" $CIBLE $PORT "$DUREE" "$2" 2>/dev/null)
  touch "$T/stop"; wait "$ech" 2>/dev/null; local qmax; qmax=$(cat "$T/qmax")
  s1=$(nfq_seq); l1=$(paquets_lan); w1=$(paquets_wan); stat_cpu > "$T/st1"; local c1; c1=$(cpu_usec ianpf-suricata.service)
  gbps=$(awk "BEGIN{printf \"%.2f\", ${octets:-0}*8/$DUREE/1e9}")
  insp=$(awk "BEGIN{printf \"%.0f\", ($s1-$s0)/$DUREE}")
  local percpu; percpu=$(join "$T/st0" "$T/st1" | awk -v l="${3:-}" 'BEGIN{n=split(l,a,","); for(i=1;i<=n;i++) w["cpu" a[i]]=1}
    { if (l=="" || ($1 in w)) printf "%s=%.0f%% ", $1, 100*($4-$2)/(($5-$3)>0?($5-$3):1) }')
  log "DEBIT[$1] flux=$2 debit=${gbps}Gb/s paquets_inspectes=${insp}/s file_max=${qmax}/1024$([ "${qmax:-0}" -ge 1000 ] && echo ' (FILE PLEINE : fail-open possible, débit NON entièrement inspecté)') suricata=$(awk "BEGIN{printf \"%.2f\", ($c1-$c0)/1e6/$DUREE}")coeurs | par_coeur: $percpu"
}

# ---------------------------------------------------------------- 0. contexte
log "CONTEXTE $(date -Is) $(lscpu | awk -F: '/Model name/{gsub(/^ +/,"",$2); print $2}') nproc=$(nproc) mem=$(free -g | awk '/^Mem:/{print $2}')Go noyau=$(uname -r)"
log "SURICATA regles=$(grep -cE '^(alert|drop|reject|pass)' /var/lib/ianpf/suricata-regles/suricata.rules 2>/dev/null) version=$(suricata -V 2>/dev/null | grep -o '[0-9][0-9.]*' | head -1) runmode=$(grep -E '^runmode' /etc/ianpf/suricata.yaml | head -1)"
log "UNITES $(unites | tr '\n' ' ')"

# ---------------------------------------------------------------- 1. mémoire et CPU au repos
memoire repos
cpu_repos

# ---------------------------------------------------------------- 2. latence (Suricata actif puis arrêté = contournement « bypass »)
# 25 pings espacés de 0,4 s : la règle « ping en rafale » (30 en 10 s) isolerait le PC d'essai (vécu au 1er essai)
ping_ms() { ip netns exec rp-pc ping -n -q -c 25 -i 0.4 $CIBLE 2>/dev/null | awk -F'[/ =]+' '/rtt|round-trip/{printf "moy=%sms p_max=%sms", $7, $8}'; }
log "LATENCE suricata_actif: $(ping_ms)"
systemctl stop ianpf-suricata; sleep 2
log "LATENCE suricata_arrete(contournement): $(ping_ms)"

# ---------------------------------------------------------------- 3. débit
ip netns exec rp-fai taskset -c "$GEN_CPUS" python3 -I "$T/recepteur.py" $CIBLE $PORT & SPID=$!
sleep 1
for f in 1 4; do debit "pont-sans-suricata" $f; done
t0=$(date +%s.%N); systemctl start ianpf-suricata
for _ in $(seq 1 600); do nfq_lie && break; sleep 0.2; done
log "DEMARRAGE suricata_jusqu_a_file_liee=$(awk "BEGIN{printf \"%.1f\", $(date +%s.%N)-$t0}")s (règles chargées, inspection effective)"
sleep 5
for f in 1 4 8; do debit "suricata-tous-coeurs" $f; done
memoire charge-apres-debit
for spec in "4:0,2,4,6" "2:0,2" "1:0"; do
  n=${spec%%:*}; c=${spec#*:}
  systemctl set-property --runtime system.slice AllowedCPUs="$c" >/dev/null
  systemctl restart ianpf-suricata; for _ in $(seq 1 600); do nfq_lie && break; sleep 0.2; done; sleep 5
  for f in 1 4 8; do debit "box-${n}-coeurs" $f "$c"; done
  # latence sous charge : 4 flux en fond
  ip netns exec rp-pc taskset -c "$GEN_CPUS" python3 -I "$T/emetteur.py" $CIBLE $PORT 15 4 >/dev/null 2>&1 & bg=$!
  sleep 3; log "LATENCE box-${n}-coeurs sous_charge_4_flux: $(ping_ms)"; wait $bg
done
systemctl set-property --runtime system.slice AllowedCPUs= >/dev/null
systemctl restart ianpf-suricata; for _ in $(seq 1 600); do nfq_lie && break; sleep 0.2; done

# ---------------------------------------------------------------- 4. redémarrage de la pile complète
PILE="ianpf-pare-feu ianpf-wan ianpf-vpn ianpf-unbound ianpf-suricata ianpf-agent ianpf-inventaire ianpf-action ianpf-ui clamav-daemon rspamd redis-server postfix crowdsec"
PILE=$(for u in $PILE; do systemctl is-enabled -q "$u" 2>/dev/null && echo "$u"; done | tr '\n' ' ')
t0=$(date +%s.%N); systemctl restart $PILE 2>/dev/null
for _ in $(seq 1 1800); do ok=1; for u in $PILE; do systemctl is-active -q "$u" || ok=0; done; [ $ok = 1 ] && nfq_lie && break; sleep 0.2; done
t1=$(date +%s.%N)
# ClamAV : base chargée = socket qui répond PING
clam_pong() { timeout 3 python3 -I -c "import socket;s=socket.socket(socket.AF_UNIX);s.settimeout(2);s.connect('/run/clamav/clamd.ctl');s.sendall(b'nPING\n');print(s.recv(16).decode())" 2>/dev/null | grep -q PONG; }
for _ in $(seq 1 1800); do clam_pong && break; sleep 0.2; done
log "DEMARRAGE pile_complete(services actifs + Suricata inspecte)=$(awk "BEGIN{printf \"%.1f\", $t1-$t0}")s clamav_repond=$(awk "BEGIN{printf \"%.1f\", $(date +%s.%N)-$t0}")s pile=[$PILE]"
sleep 20; memoire apres-redemarrage

# ---------------------------------------------------------------- 5. OCR (nettoyeur mail) : coût d'une image
python3 -I - "$T/ocr.png" <<'PY' 2>/dev/null
import sys
from PIL import Image, ImageDraw, ImageFont
im = Image.new("L", (900, 400), 255); d = ImageDraw.Draw(im)
try: f = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 28)
except OSError: f = ImageFont.load_default()
for i, t in enumerate(["Votre colis est bloqué en douane.", "Réglez 1,99 EUR sous 24 h :", "suivi-colis-paiement.example", "Service client - référence 48213"]):
    d.text((30, 40 + i * 80), t, fill=0, font=f)
im.save(sys.argv[1])
PY
if command -v tesseract >/dev/null && [ -s "$T/ocr.png" ]; then
  t0=$(date +%s.%N); OMP_THREAD_LIMIT=1 taskset -c 0 tesseract "$T/ocr.png" - -l fra >/dev/null 2>&1; t1=$(date +%s.%N)
  log "OCR image_900x400 tesseract_1_coeur=$(awk "BEGIN{printf \"%.2f\", $t1-$t0}")s (Xeon L5639 2,13 GHz)"
fi
# ---------------------------------------------------------------- 6. configuration LOURDE (LOURD=oui) : catégories web
# Politique par défaut élargie à toutes les catégories qui tiennent dans 8 Go (adulte exclue : 4,6 M domaines,
# ≈ 6 Go dans Unbound) ; Suricata ET Open complet, nettoyeur mail (ClamAV + Rspamd + OCR) et VPN sont déjà actifs
# dans la configuration du banc. Configuration d'origine remise à la fin.
if [ "${LOURD:-non}" = oui ]; then
  cp -a /etc/ianpf/categories.json "$T/categories.avant"
  # remise : PAS « cp -a » (date ancienne gardée) — vécu : « appliquer » n'avait alors rien recompilé
  trap 'cp --preserve=mode,ownership "$T/categories.avant" /etc/ianpf/categories.json; touch /etc/ianpf/categories.json; python3 -I /opt/ianpf/agent/ianpf_categories.py appliquer >/dev/null 2>&1; fin' EXIT
  python3 -I - <<'PY'
import sys; sys.path.insert(0, "/opt/ianpf/agent"); import ianpf_categories as W
c = W.lire_conf_web(); d = next(x for x in c["politiques"] if x["id"] == "defaut")
cats = ["hameconnage", "cryptominage", "jeux_argent", "reseaux_sociaux", "streaming", "jeux", "telechargement",
        "hebergement_fichiers", "proxy", "dns_chiffre", "rencontres", "discussion", "drogue"]
d = {**d, "categories": {k: "toujours" for k in cats}}
print(W.action({"op": "politique", "politique": d}))
PY
  python3 -I /opt/ianpf/agent/ianpf_categories.py maj > "$OUTD/categories-maj.json" 2>&1
  python3 -I /opt/ianpf/agent/ianpf_categories.py appliquer >/dev/null 2>&1
  sleep 30
  log "CATEGORIES_LOURDES $(python3 -c "import json;e=json.load(open('/var/lib/ianpf/categories/etat.json'));print('domaines_charges=%s budget=%s categories=%s refusees_memoire=%s' % (e.get('charge'), e.get('budget'), ','.join(e.get('categories', [])), e.get('refusees_memoire')))")"
  memoire lourd
  cpu_repos
  for f in 1 4 8; do debit "lourd-tous-coeurs" $f; done
fi
log "FIN $(date -Is)"
