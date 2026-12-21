#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (P18-DNS-HOTE, 11/12/2026) : dépôts résolus AVANT la garde, aucune requête DNS de
# l'hôte ne SORT par eno2 pendant la batterie, et celles de systemd-resolved (hôte, hors produit) ne font pas d'ARRÊT.
# 11/12/2026 (20261211-0055) : installation rc=97 en 17 s. Chaîne reproduite ici dans un espace réseau JETABLE
# (unshare -n -m : /etc/hosts, /etc/resolv.conf et /etc/nsswitch.conf de CET espace de montage seulement) :
#   - « eno2 » = paire veth vers un « bureau » jetable (espace enfant) : 192.168.2.254 y tient un DNS qui note TOUTE
#     requête reçue (= paquet réellement sorti par eno2) et répond les 7 dépôts en 192.168.5.10-16 ;
#   - « systemd-resolved » = relais sur 127.0.0.53 sous un uid dédié (GARDE_RESOLVE_UID) : comme le vrai, il garde
#     chaque requête en suspens ~12 s (UDP puis TCP) même quand le client a abandonné ;
#   - séquence de banc/batterie.sh (fonctions extraites, texte même) : depots_resoudre (s'il existe) AVANT la garde,
#     garde_charger, garde_depots oui, « installation » (/etc/hosts puis faux DNS local NXDOMAIN), requête d'un
#     processus de l'hôte hors slice vers 127.0.0.53, attente de l'expiration des requêtes en suspens, garde_depots non.
# Attendu : 7/7 dépôts avec adresse, installation résolue par /etc/hosts, AUCUNE requête reçue par le bureau garde
# posée (le « 0 sorti » réel), banc_eno2 = 0, requêtes de resolved jetées et comptées à part (dns_hote, non imputées
# sans requête de la slice, imputées sinon), DNS direct de la slice compté dans dns_cg, unité du produit privée de
# 127.0.0.53 (garde-hote-produit), câblage (dépôts + faux DNS de la box AVANT garde_poser).
# Échoue sur 74d7107 (P17S) : « aucune IPv4 », installation non résolue, 192.168.2.254:53 reçu en TCP, banc_eno2 > 0.
#   sudo bash banc/essai-depots-dns-hote.sh [batterie.sh]     (aucun réseau réel, rien de persistant)
# Code 0 = tout passe ; 77 = root requis ou espace impossible (essai NON joué, jamais vert).
# Licence : GPL-3.0-or-later
set -u
B=${1:-$(cd "$(dirname "$0")" && pwd)/batterie.sh}
B=$(cd "$(dirname "$B")" && pwd)/$(basename "$B")
GHP=$(dirname "$B")/garde-hote-produit.sh
if [ "${ESSAI_P18_DEDANS:-0}" != 1 ]; then
  export ESSAI_P18_DEDANS=1
  if [ "$(id -u)" = 0 ]; then exec unshare -n -m --propagation private bash "$0" "$B"; fi
  echo "SAUTÉ (root requis) : espace réseau et de montage jetables, nft, uid dédié (sudo bash $0)"; exit 77
fi
for c in nft ip python3 getent setpriv nsenter ping; do
  command -v "$c" >/dev/null || { echo "NON JOUÉ : $c absent"; exit 77; }
done
ip link set lo up || { echo "NON JOUÉ : pas d'espace réseau"; exit 77; }
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK   $1"; else ko=$((ko+1)); echo "ECHEC $1${3:+ — $3}"; fi; }
T=$(mktemp -d); PIDS=""; CGS=""; ESSAI_TMP=$T   # P19 : tout processus qui tient encore $T est tué à la sortie
fin() {
  for p in $PIDS; do kill "$p" 2>/dev/null; done; wait 2>/dev/null
  for c in $CGS; do rmdir "$c" 2>/dev/null; done
  rm -rf "$T"
}
. "$(dirname "$0")/nettoyage-essai.sh"; essai_pieger fin   # P19 : EXIT, INT, TERM ; descendants tués

# --- fichiers système de CET espace de montage seulement
# copie de /etc montée sur /etc (sed -i de hosts_retirer remplace le fichier : un montage de fichier seul l'empêcherait)
cp -a /etc "$T/etc" 2>/dev/null; rm -f "$T/etc/hosts" "$T/etc/resolv.conf" "$T/etc/nsswitch.conf"
printf '127.0.0.1 localhost\n' > "$T/etc/hosts"
printf 'nameserver 127.0.0.53\noptions timeout:1 attempts:1\n' > "$T/etc/resolv.conf"
printf 'hosts: files dns\n' > "$T/etc/nsswitch.conf"
mount --bind "$T/etc" /etc || { echo "NON JOUÉ : montage privé de /etc impossible"; exit 77; }
mkdir -p "$T/bin"
printf '#!/bin/sh\necho "Global:"\necho "Link 3 (eno2): 192.168.2.254"\n' > "$T/bin/resolvectl"
cat > "$T/dns.py" <<'PY'
import socket, struct, sys, threading, time, os
def qname(b, o):
    l = []
    while b[o]:
        if b[o] & 0xc0: return ".".join(l), o + 2
        l.append(b[o + 1:o + 1 + b[o]].decode()); o += 1 + b[o]
    return ".".join(l), o + 1
def question(q):
    n, o = qname(q, 12); return n.lower(), struct.unpack("!H", q[o:o + 2])[0], o + 4
def requete(nom, t):
    return struct.pack("!HHHHHH", os.getpid() & 0xffff, 0x0100, 1, 0, 0, 0) + b"".join(
        bytes([len(x)]) + x.encode() for x in nom.split(".")) + b"\0" + struct.pack("!HH", t, 1)
def reponse(q, adresses, nx):
    n, t, fin = question(q)
    an = b"".join(b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(a) for a in adresses)
    return q[:2] + struct.pack("!HHHHH", 0x8180 | (3 if nx else 0), 1, len(adresses), 0, 0) + q[12:fin] + an
def recvn(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c: raise OSError("fermé")
        b += c
    return b
def servir(ip, repondre, journal):
    """UDP + TCP sur ip:53 ; repondre(q) -> octets ; journal : « proto nom type » par requête reçue"""
    def note(p, q):
        n, t, _ = question(q)
        with open(journal, "a") as f: f.write("%s %s %d\n" % (p, n, t))
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind((ip, 53))
    tc = socket.socket(); tc.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); tc.bind((ip, 53)); tc.listen(16)
    def boucle_tcp():
        while True:
            c, _ = tc.accept()
            def un(c=c):
                try:
                    while True:
                        q = recvn(c, struct.unpack("!H", recvn(c, 2))[0]); note("tcp", q)
                        r = repondre(q); c.sendall(struct.pack("!H", len(r)) + r)
                except OSError: c.close()
            threading.Thread(target=un, daemon=True).start()
    threading.Thread(target=boucle_tcp, daemon=True).start()
    while True:
        q, a = u.recvfrom(4096); note("udp", q); u.sendto(repondre(q), a)
mode = sys.argv[1]
if mode == "bureau":      # DNS du « bureau » : 7 dépôts -> 192.168.5.10..16, le reste NXDOMAIN
    depots = sys.argv[3].split()
    def rep(q):
        n, t, _ = question(q)
        if n in depots: return reponse(q, ["192.168.5.%d" % (10 + depots.index(n))] if t == 1 else [], False)
        return reponse(q, [], True)
    servir("192.168.2.254", rep, sys.argv[2])
elif mode == "faux":      # faux DNS local de l'installation : tout NXDOMAIN
    servir(sys.argv[2], lambda q: reponse(q, [], True), sys.argv[3])
elif mode == "resolved":  # relais « systemd-resolved » : requête gardée en suspens sys.argv[2] s, UDP x3 puis TCP
    vie, uid = float(sys.argv[2]), int(sys.argv[3]); amont = ("192.168.2.254", 53)
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); srv.bind(("127.0.0.53", 53))
    os.setgroups([]); os.setgid(uid); os.setuid(uid)
    def tx(q, cli):
        t0 = time.time(); n = 0
        while time.time() - t0 < vie:
            n += 1
            try:
                if n <= 3:
                    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1); s.sendto(q, amont); r = s.recv(4096)
                else:
                    s = socket.create_connection(amont, 1); s.settimeout(1)
                    s.sendall(struct.pack("!H", len(q)) + q); r = recvn(s, struct.unpack("!H", recvn(s, 2))[0])
                srv.sendto(r, cli); return
            except OSError:
                time.sleep(0.5 if n > 3 else 0)
    while True:
        q, cli = srv.recvfrom(4096); threading.Thread(target=tx, args=(q, cli), daemon=True).start()
elif mode == "dig":       # « dig +short +time=N +tries=N TYPE nom @serveur » (WSL n'a pas dig)
    a = sys.argv[2:]; t = {"A": 1, "AAAA": 28}; to, essais, typ, nom, srv = 3.0, 1, 1, None, None
    for x in a:
        if x.startswith("+time="): to = float(x[6:])
        elif x.startswith("+tries="): essais = int(x[7:])
        elif x.startswith("@"): srv = x[1:]
        elif x in t: typ = t[x]
        elif not x.startswith("+"): nom = x
    for _ in range(essais):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(to); s.sendto(requete(nom, typ), (srv, 53)); r = s.recv(4096)
        except OSError: continue
        nq, na = struct.unpack("!HH", r[4:8]); o = 12
        for _ in range(nq): _, o = qname(r, o); o += 4
        for _ in range(na):
            _, o = qname(r, o); ty, _, _, ln = struct.unpack("!HHIH", r[o:o + 10]); o += 10
            if ty == 1: print(socket.inet_ntoa(r[o:o + 4]))
            elif ty == 28: print(socket.inet_ntop(socket.AF_INET6, r[o:o + 16]))
            o += ln
        sys.exit(0)
    sys.exit(9)
PY
printf '#!/bin/sh\nexec python3 -I "%s" dig "$@"\n' "$T/dns.py" > "$T/bin/dig"
chmod 755 "$T/bin/resolvectl" "$T/bin/dig"
export PATH="$T/bin:$PATH"

# --- « bureau » jetable derrière eno2 (veth) ; route par défaut de l'hôte vers 192.168.2.254, comme serveur-1
unshare -n sleep 900 </dev/null >/dev/null 2>&1 & BUR=$!; PIDS="$PIDS $BUR"; sleep 0.3
B_() { nsenter -t "$BUR" -n "$@"; }
ip link add eno2 type veth peer name bur0 && ip link set bur0 netns "$BUR" \
  && ip addr add 192.168.2.233/24 dev eno2 && ip link set eno2 up && ip route add default via 192.168.2.254 dev eno2 \
  && B_ ip link set lo up && B_ ip addr add 192.168.2.254/24 dev bur0 && B_ ip link set bur0 up \
  && B_ ip link add d5 type dummy && B_ ip addr add 192.168.5.1/24 dev d5 && B_ ip link set d5 up \
  && for i in 10 11 12 13 14 15 16; do B_ ip addr add "192.168.5.$i/24" dev d5 || exit 1; done \
  && B_ ip route add default via 192.168.2.233 dev bur0 || { echo "NON JOUÉ : bureau jetable (veth) impossible"; exit 77; }

# --- fonctions de la batterie (texte même de batterie.sh ; rien d'autre n'est exécuté)
x() { "$@"; }; BLANC=0; SANS_GARDE=0; D=$T/d; mkdir -p "$D"; J=$D/journal.txt; : > "$J"
fait() { return 1; }; note() { echo "$*" >> "$J"; }
LISTE=installation; GARDE_IF=eno2; GARDE_LAN=192.168.2.0/24; NTP_SORTIE=""
eval "$(sed -n '/^DEPOTS_ROLES="/,/^DEPOTS=/p' "$B")"
eval "$(sed -n '/^garde_charger() {/,/^NFT$/p' "$B"; echo '}')"
for f in hosts_retirer garde_depots depots_resoudre dns_hote_juger; do eval "$(sed -n "/^$f() {/,/^}/p" "$B")"; done
declare -F garde_charger >/dev/null && declare -F garde_depots >/dev/null || { echo "ECHEC fonctions introuvables dans $B"; exit 1; }
[ "$(printf '%s\n' $DEPOTS | grep -c .)" = 7 ] || { echo "ECHEC liste des 7 dépôts illisible"; exit 1; }
export GARDE_CHRONY_UID=65534 GARDE_RESEAU_UID=65533 GARDE_RESOLVE_UID=65532
cpt() { nft list counter inet batterie_garde "$1" 2>/dev/null | awk '/packets/{print $2; exit}'; }
recus() { awk 'END {print NR + 0}' "$T/bureau.log" 2>/dev/null || echo 0; }
# cgroup v2 dans nftables (socket cgroupv2) : absent de certains noyaux (WSL) -> parties « slice » / « produit » par texte
cg_nft() {   # <chemin relatif du cgroup> : 0 si une règle « socket cgroupv2 » s'y charge
  local r n; n=$(echo "$1" | tr -cd / | awk '{print length + 1}')
  printf 'table inet essai_cg { chain c { type filter hook output priority 0; policy accept; socket cgroupv2 level %s "%s" counter; } }\n' "$n" "$1" \
    | nft -f - >/dev/null 2>&1; r=$?
  nft delete table inet essai_cg 2>/dev/null; return $r
}

: > "$T/bureau.log"
B_ python3 -I "$T/dns.py" bureau "$T/bureau.log" "$(echo $DEPOTS)" </dev/null >/dev/null 2>&1 & PIDS="$PIDS $!"
python3 -I "$T/dns.py" faux 127.0.0.35 "$T/faux.log" </dev/null >/dev/null 2>&1 & PIDS="$PIDS $!"
python3 -I "$T/dns.py" resolved 12 "$GARDE_RESOLVE_UID" </dev/null >/dev/null 2>&1 & PIDS="$PIDS $!"
sleep 1
printf 'nameserver 127.0.0.35\noptions timeout:1 attempts:1\n' > "$T/resolv-faux.conf"
# témoin : sans garde, une requête de l'hôte par « resolved » SORT par eno2 (le bureau la reçoit et répond)
r0=$(recus); a=$(getent ahostsv4 rspamd.com | awk 'NR==1{print $1}'); r1=$(recus)
v "témoin : sans garde, « resolved » joint 192.168.2.254:53 par eno2 (requête reçue par le bureau, réponse $a)" \
  $([ "$a" = 192.168.5.14 ] && [ "$r1" -gt "$r0" ]; echo $?) "reçues ${r0}->${r1}"
sleep 1

# cgroup jetable « slice de la batterie » (DNS direct de la slice -> dns_cg) ; sans cgroup v2 inscriptible : non joué
SL=""; if mkdir /sys/fs/cgroup/essai-p18-slice-$$ 2>/dev/null; then CGS="$CGS /sys/fs/cgroup/essai-p18-slice-$$"
  cg_nft essai-p18-slice-$$ && SL=essai-p18-slice-$$; fi
[ -n "$SL" ] && GARDE_G="socket cgroupv2 level 1 \"$SL\""

# 1. séquence de la batterie : dépôts AVANT la garde (P18), garde, épinglage
t0=$(date +%s)
declare -F depots_resoudre >/dev/null && depots_resoudre
E=$(mktemp); garde_charger "" > "$E" 2>&1; rcg=$?
v "garde chargée (nft)" "$rcg" "$(head -3 "$E" | tr '\n' ' ')"; rm -f "$E"
R_GARDE=$(recus)   # tout ce que le bureau reçoit à partir d'ici est SORTI garde posée
garde_depots oui; td=$(( $(date +%s) - t0 ))
na=$(grep -c 'aucune IPv4' "$D/liste-blanche-installation.txt" 2>/dev/null)
v "liste blanche : les 7 dépôts ont une adresse (11/12/2026 : « aucune IPv4 » x7), en ${td} s" \
  $([ "${na:-7}" = 0 ] && [ "$(grep -c '192\.168\.5\.' "$D/liste-blanche-installation.txt")" = 7 ]; echo $?) "aucune IPv4=${na:-?}"
# 2. « installation » : son resolv.conf = faux DNS local ; les 7 noms par /etc/hosts
ri=0; for h in $DEPOTS; do
  a=$(unshare -m --propagation private sh -c 'mount --bind "$1" /etc/resolv.conf && getent ahostsv4 "$2"' _ "$T/resolv-faux.conf" "$h" | awk 'NR==1{print $1}')
  case $a in 192.168.5.*) ri=$((ri+1)) ;; esac
done
v "installation : 7/7 dépôts résolus par /etc/hosts (11/12/2026 : curl packagecloud.io -> faux DNS -> NXDOMAIN)" \
  $([ "$ri" = 7 ]; echo $?) "$ri/7 ; faux DNS : $(grep -c . "$T/faux.log" 2>/dev/null) requête(s)"
d0=$(sed -n 's/^packagecloud.io ; [^;]*; \([0-9.]*\).*/\1/p' "$D/liste-blanche-installation.txt" 2>/dev/null)
ping -n -c1 -W1 "${d0:-192.168.5.10}" >/dev/null 2>&1
v "installation : adresse épinglée d'un dépôt joignable le temps de la série (depots4)" $? "${d0:-aucune}"
# 3. processus de l'HÔTE hors slice -> 127.0.0.53 -> « resolved » -> 192.168.2.254 : JETÉ, compté à part
b0=$(cpt banc_eno2); getent ahostsv4 ubuntu.com >/dev/null 2>&1
# 4. DNS DIRECT de la slice vers le routeur du bureau (essai-garde-dns-hote) : dns_cg, pas banc_eno2
if [ -n "$SL" ]; then
  c0=$(cpt dns_cg); e0=$(cpt banc_eno2)
  ( echo "$BASHPID" > "/sys/fs/cgroup/$SL/cgroup.procs" && exec python3 -I -c 'import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(1); s.sendto(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06github\x03com\x00\x00\x01\x00\x01",("192.168.2.254",53))
try: s.recv(512)
except OSError: pass' ) 2>/dev/null
  c1=$(cpt dns_cg); e1=$(cpt banc_eno2)
  v "slice : DNS DIRECT vers 192.168.2.254 compté dans dns_cg (requête volontaire d'essai-garde-dns-hote déductible), pas dans banc_eno2" \
    $([ "${c1:-0}" -gt "${c0:-0}" ] && [ "${e1:-0}" = "${e0:-0}" ]; echo $?) "dns_cg ${c0:-?}->${c1:-?} banc_eno2 ${e0:-?}->${e1:-?}"
else
  echo "INFO slice : cgroup v2 non inscriptible ou « socket cgroupv2 » de nftables absent (noyau) : contrôle par le texte"
  grep -qF 'e2_cg="${GARDE_G} meta l4proto { tcp, udp } th dport { 53, 853 } counter name dns_cg log group 7 drop"' "$B" \
    && grep -q '^    \$e2_cg$' "$B" && grep -q '^  GARDE_G=\$G ' "$B"
  v "slice : DNS DIRECT vers le routeur du bureau compté dans dns_cg dans eno2_sortie (texte de garde_charger)" $?
fi
# 5. requêtes laissées en suspens par « resolved » (11/12/2026 : sorties en TCP à 01:03:41) : attente de leur fin
sleep 13
garde_depots non
R_FIN=$(recus)
v "AUCUNE requête DNS reçue par le bureau garde posée (le « 0 sorti » réel ; 11/12/2026 : 15 paquets TCP)" \
  $([ "$R_FIN" = "$R_GARDE" ]; echo $?) "reçues garde posée : $((R_FIN - R_GARDE)) ($(tail -n +$((R_GARDE + 1)) "$T/bureau.log" | sort | uniq -c | head -3 | tr '\n' ';'))"
be=$(cpt banc_eno2); dh=$(cpt dns_hote)
v "requêtes amont de « resolved » : JETÉES et comptées à part (dns_hote), banc_eno2 = 0 (pas d'ARRÊT à tort)" \
  $([ "${be:-1}" = 0 ] && [ "${dh:-0}" -ge 1 ]; echo $?) "banc_eno2=${be:-absent} dns_hote=${dh:-absent}"
if declare -F dns_hote_juger >/dev/null; then
  : > "$D/sortie-internet.txt"
  dns_hote_juger "essai" 0; i0=$DNS_HOTE_IMPUTE; dns_hote_juger "essai" 3; i3=$DNS_HOTE_IMPUTE
  v "jugement du DNS de l'hôte : non imputées sans requête de la slice, IMPUTÉES (ARRÊT 97) sinon" \
    $([ "$i0" = 0 ] && [ "$i3" = "${dh:-x}" ] && grep -q 'non imputée' "$D/sortie-internet.txt" && grep -q 'IMPUTÉE(S) à la batterie' "$D/sortie-internet.txt"; echo $?) "sans=$i0 avec=$i3"
else
  v "jugement du DNS de l'hôte (dns_hote_juger) présent dans batterie.sh" 1 "absent"
fi
nft delete table inet batterie_garde 2>/dev/null
r0=$(recus); getent ahostsv4 ubuntu.com >/dev/null 2>&1; sleep 1; r1=$(recus)
v "garde retirée avec sa table : le résolveur de l'hôte joint de nouveau le bureau, /etc/hosts rendu (rien de persistant)" \
  $([ "$r1" -gt "$r0" ] && ! grep -q 'batterie-liste-blanche' /etc/hosts; echo $?) "reçues ${r0}->${r1}"


# 6. garde-hote-produit : une unité du produit (system.slice/ianpf-*.service) ne joint plus 127.0.0.53
U=ianpf-essai-p18.service; SS=/sys/fs/cgroup/system.slice; cree=""
[ -d "$SS" ] || { mkdir "$SS" 2>/dev/null && cree=$SS; }
if [ -d "$SS" ] && mkdir "$SS/$U" 2>/dev/null && { CGS="$CGS $SS/$U $cree"; cg_nft "system.slice/$U"; }; then
  TBL="inet batterie_hote_produit"; HOTE_IF=eno2
  eval "$(sed -n "/^MOTIF=/p; /^EXCLUS=/p; /^MOTIF_STUB=/p; /^STUB4=/p; /^regle() {/,/^}/p" "$GHP")"
  nft -f - <<EOF
table $TBL {
  set prive4 { type ipv4_addr; flags interval; elements = { 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 } }
  set prive6 { type ipv6_addr; flags interval; elements = { ::1/128, fc00::/7, fe80::/10 } }
  chain sortie { type filter hook output priority -5; policy accept; }
}
EOF
  regle "$U"
  r0=$(recus)
  ( echo "$BASHPID" > "$SS/$U/cgroup.procs" && exec getent ahostsv4 ubuntu.com ) >/dev/null 2>&1; rp=$?
  sleep 3; r1=$(recus)
  n=$(nft list table $TBL 2>/dev/null | awk '/127.0.0.53/ && /counter packets/ { for (i = 1; i <= NF; i++) if ($i == "packets") s += $(i + 1) } END { print s + 0 }')
  v "garde-hote-produit : unité du produit vers 127.0.0.53 JETÉE et comptée (bilan -> ARRÊT), rien relayé au bureau" \
    $([ "$rp" != 0 ] && [ "${n:-0}" -ge 1 ] && [ "$r1" = "$r0" ]; echo $?) "getent rc=$rp compteur=$n reçues ${r0}->${r1}"
  nft delete table $TBL 2>/dev/null
else
  echo "INFO garde-hote-produit : cgroup non inscriptible ou « socket cgroupv2 » absent (noyau) : contrôle par le texte"
  sed -n '/^regle() {/,/^}/p' "$GHP" | grep -qF 'oifname "lo" socket cgroupv2 level 2 "system.slice/$n" ip daddr "$STUB4"' \
    && sed -n '/^regle() {/,/^}/p' "$GHP" | grep -qF 'PRODUIT-RESOLVEUR-HOTE $n' && grep -qF "STUB4='{ 127.0.0.53, 127.0.0.54 }'" "$GHP" \
    && grep -q "^MOTIF_STUB='^(ianpf-" "$GHP"
  v "garde-hote-produit : unités du produit privées de 127.0.0.53/54 (règle jetée et comptée, texte de regle)" $?
fi

# 7. câblage : dépôts résolus et faux DNS de la box posés AVANT garde_poser ; plus aucun résolveur permis
lg=$(grep -n '^garde_poser$' "$B" | head -1 | cut -d: -f1)
ld=$(grep -n '^  depots_resoudre$' "$B" | head -1 | cut -d: -f1)
lf=$(grep -n 'bash banc/faux-dns-banc.sh on' "$B" | head -1 | cut -d: -f1)
v "câblage : depots_resoudre et faux-dns-banc.sh on AVANT garde_poser (11/12/2026 : 9.9.9.9 / 86.54.11.1 de la box jetés)" \
  $([ -n "$lg" ] && [ -n "$ld" ] && [ -n "$lf" ] && [ "$ld" -lt "$lg" ] && [ "$lf" -lt "$lg" ]; echo $?) "garde_poser=${lg:-?} depots=${ld:-?} faux-dns=${lf:-?}"
! grep -qE 'set dns_lan4|@dns_lan4|add element inet batterie_garde dns_permis4' "$B" && ! sed -n '/^garde_depots() {/,/^}/p' "$B" | grep -qE 'getent +ahosts'
v "câblage : aucun résolveur réel permis par la garde (dns_lan4, dns_permis4), aucune résolution dans garde_depots" $?

echo "Bilan : $ok réussis, $ko échoués."
[ "$ko" = 0 ]
