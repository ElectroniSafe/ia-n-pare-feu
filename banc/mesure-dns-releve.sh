#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { :; }; garder_journaux() { :; }; }
# IA-N Pare-feu — MESURE (BANC, 10/12/2026) : relève du DNS filtrant SANS coupure (bin/ianpf-dns-releve, FENÊTRE ET
# REDÉMARRAGES, 10/12/2026). Un POSTE (rp-pc) interroge la box en continu (toutes les 50 ms, attente 1 s, nom en cache
# et noms neufs en alternance) pendant que la relève tourne. Témoins : même mesure pendant un redémarrage SIMPLE
# d'Unbound (coupure attendue de plusieurs secondes : prouve que la sonde voit une coupure).
#   R0  so-reuseport actif sur l'instance principale (unbound-checkconf -o so-reuseport = yes)
#   R1  relève réussie (dns-releve.json ok=true, code 0)          R2  Unbound principal a bien changé de processus
#   R3  plus longue coupure vue par le poste pendant la relève : <= 1000 ms, aucune question sans réponse
#   R4  RAM ajoutée par l'instance temporaire (MemoryCurrent, Mo) : relevée (valeur de référence = celle du serveur-1)
#   R5  instance temporaire arrêtée après la relève              R6  nom bloqué toujours bloqué après la relève
#   T1  témoin : redémarrage simple -> coupure > 1000 ms (la sonde voit bien une coupure)
#   banc/mesure-dns-releve.sh [dossier]    (MODE=banc, NETNS=rp-box, root)
# Ne s'appuie sur aucun Internet réel : le faux DNS du banc répond (batterie.sh le pose avant chaque série).
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : banc seulement (MODE=banc)."; exit 1; }
[ "${NETNS:-}" = rp-box ] || { echo "Refusé : la box du banc doit vivre dans rp-box (NETNS)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
D=${1:-/var/lib/ianpf/mesure-dns-releve}; mkdir -p "$D"; OUT=$D/mesure-dns-releve.md
PC="ip netns exec rp-pc"; B=${BOX_IP:-10.99.0.1}
RELEVE=/opt/ianpf/bin/ianpf-dns-releve; RES=/var/lib/ianpf/dns-releve.json
T=$(mktemp -d /run/ianpf-mesure-dns-releve.XXXXXX); trap 'garder_journaux "$T"; rm -rf "$T"' EXIT
OK=0; KO=0
echo "| # | Mesure | Attendu | Obtenu | Verdict |" > "$OUT"; echo "|---|---|---|---|---|" >> "$OUT"
r() { local v; if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $4 | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }
[ -x "$RELEVE" ] || { r R0 "ianpf-dns-releve installé" "présent" "absent" 1; echo "ok=$OK ko=$KO"; exit 1; }
sonde() {   # <fichier-arrêt> <résultat>
  $PC python3 -I - "$B" "$1" "$2" <<'PY' &
import json, os, random, socket, struct, sys, time
box, stop, out = sys.argv[1:4]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1)
dernier = time.monotonic(); ecart = 0.0; n = perdus = 0; i = 0
while not os.path.exists(stop):
    i += 1
    nom = "example.com" if i % 2 else "r%d-%d.mesure-dns.example" % (i, random.randrange(1 << 30))
    q = struct.pack(">HHHHHH", random.randrange(65536), 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(e)]) + e.encode() for e in nom.split(".")) + b"\0\0\1\0\1"
    try:
        s.sendto(q, (box, 53))
        while True:
            rr = s.recv(512)
            if rr[:2] == q[:2]:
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
champ() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get(sys.argv[2], ""))' "$1" "$2" 2>/dev/null; }
pret() { local i; for i in $(seq 1 120); do $PC dig +time=1 +tries=1 example.com "@$B" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
bloque() { $PC dig +time=2 +tries=1 c2-test.banc-ianpf.example "@$B" 2>/dev/null | grep -q 'status: NXDOMAIN'; }
pret || { r R0 "DNS de la box prêt avant la mesure" "répond" "ne répond pas en 120 s" 1; echo "ok=$OK ko=$KO"; exit 1; }
sr=$(unbound-checkconf -o so-reuseport /etc/ianpf/unbound.conf 2>/dev/null)
r R0 "so-reuseport de l'instance principale" "yes" "${sr:-?}" $([ "$sr" = yes ]; echo $?)
# --- relève
pid0=$(systemctl show -p MainPID --value ianpf-unbound)
[ -f "$RES" ] && mv -f "$RES" "$D/dns-releve-avant.json"   # résultat précédent gardé, jamais supprimé
sonde "$T/stop" "$T/releve.json"; sp=$!; sleep 2
t0=$(date +%s%N); "$RELEVE" > "$T/releve.log" 2>&1; rc=$?; t1=$(date +%s%N)
sleep 2; touch "$T/stop"; wait "$sp"; rm -f "$T/stop"
pid1=$(systemctl show -p MainPID --value ianpf-unbound)
r R1 "Relève réussie (code, dns-releve.json)" "0, ok=True" "$rc, ok=$(champ "$RES" ok) ($(( (t1 - t0) / 1000000 )) ms ; $(champ "$RES" raison))" $([ "$rc" = 0 ] && [ "$(champ "$RES" ok)" = True ]; echo $?)
r R2 "Unbound principal relancé (nouveau processus)" "PID différent" "$pid0 -> $pid1" $([ -n "$pid1" ] && [ "$pid1" != 0 ] && [ "$pid1" != "$pid0" ]; echo $?)
e=$(champ "$T/releve.json" ecart_max_ms); p=$(champ "$T/releve.json" sans_reponse); n=$(champ "$T/releve.json" reponses)
r R3 "Plus longue coupure vue par le poste pendant la relève" "<= 1000 ms" "${e:-?} ms, $p sans réponse sur $((n + p))" $([ -n "$e" ] && [ "$e" -le 1000 ] && [ "$p" = 0 ]; echo $?)
ram=$(champ "$RES" ram_octets)
r R4 "RAM ajoutée par l'instance temporaire (pendant la relève)" "relevée (référence serveur-1)" "$(( ${ram:-0} / 1048576 )) Mo ($(nproc) cœurs, $(awk '/MemTotal/ {print int($2/1048576)}' /proc/meminfo) Go)" $([ "${ram:-0}" -gt 0 ]; echo $?)
a=$(systemctl is-active ianpf-unbound-releve.service 2>/dev/null)
r R5 "Instance temporaire arrêtée après la relève" "inactive" "${a:-inactive}" $([ "$a" != active ] && [ "$a" != activating ]; echo $?)
if bloque; then b6=0; else b6=1; fi
r R6 "Nom bloqué toujours bloqué après la relève" "NXDOMAIN" "$([ $b6 = 0 ] && echo NXDOMAIN || echo autre)" $b6
# --- témoin : redémarrage simple (coupure attendue)
pret >/dev/null
sonde "$T/stop" "$T/simple.json"; sp=$!; sleep 2
timeout 300 systemctl restart ianpf-unbound; pret >/dev/null; sleep 2; touch "$T/stop"; wait "$sp"
e2=$(champ "$T/simple.json" ecart_max_ms)
r T1 "Témoin : redémarrage simple vu comme une coupure par la sonde" "> 1000 ms" "${e2:-?} ms" $([ -n "$e2" ] && [ "$e2" -gt 1000 ]; echo $?)
cp -p "$RES" "$D/" 2>/dev/null; cp -p "$T/releve.log" "$T"/*.json "$D/" 2>/dev/null
echo "ok=$OK ko=$KO"
[ "$KO" = 0 ]
