#!/bin/bash
# IA-N Pare-feu — essai des unités .path de la garde ARP des switchs (18/12/2026).
# Cas réel (serveur-1, batteries du 17/12 21:56 et du 18/12 05:24) : ianpf-switch-garde.path en
# « unit-start-limit-hit » après une rafale de changements de switchs.conf : garde ARP muette jusqu'au redémarrage,
# rien ne le signalait.
#   A (root, Linux, systemd) : un systemd PRIVÉ (espaces pid, montage, réseau et cgroup neufs ; /run en tmpfs) charge
#     les unités ianpf-switch-garde.path/.service TELLES QU'INSTALL.SH LES ÉCRIT (chemins remplacés par un dossier
#     jetable, recharge remplacée par un témoin d'une seconde). 6 changements rapprochés de switchs.conf, puis une
#     demande déposée PENDANT une recharge. Attendu : .path toujours actif, demande consommée APRÈS avoir relancé la
#     garde, et la garde réagit au changement suivant.
#   B (sans droits) : l'agent relève une unité .path du produit « failed » (reset-failed + start) et lève l'alerte
#     critique msg.service_en_boucle (24 langues, bandeau de l'interface).
#   sudo bash banc/essai-switch-garde-path.sh [racine]   (racine : arbre à essayer ; par défaut le dépôt)
# Rien n'est touché sur l'hôte : ni /etc/systemd, ni le systemd de la machine, ni /etc/ianpf. Code 0 = tout passe.
# Licence : GPL-3.0-or-later
set -u
RACINE=$(cd "${1:-$(dirname "$0")/..}" && pwd)
ok=0; ko=0
bon() { ok=$((ok + 1)); echo "OK    $1"; }
mauvais() { ko=$((ko + 1)); echo "ECHEC $1"; }
PY=$(command -v python3 || command -v python)

# ------------------------------------------------------------------ B : relève par l'agent (tout système)
"$PY" -I - "$RACINE" <<'PY' && bon "B .path du produit « failed » : relevée (reset-failed + start) et alerte critique nommée" || mauvais "B .path tombée : ni relevée ni signalée"
import os, sys, tempfile, json
R = sys.argv[1]
T = tempfile.mkdtemp(prefix="essai-path-")
os.environ.update(IANPF_VAR=T, IANPF_JOURNAUX=T, IANPF_CONF=os.path.join(T, "ianpf.conf"), IANPF_HORLOGE_FIABLE="1",
                  IANPF_LANGUES=os.path.join(R, "ui", "langues"))
open(os.environ["IANPF_CONF"], "w").write("MODE=banc\n")
sys.path.insert(0, os.path.join(R, "agent"))
import ianpf_commun as C
C.EVTS, C.VERROU, C.ETAT = (os.path.join(T, n) for n in ("evenements.jsonl", ".verrou", "etat.json"))
import ianpf_resilience as RS
alertes, appels = [], []
RS.alerter = lambda grav, cle, texte, **p: alertes.append((grav, cle, p))
def sc(*a):
    appels.append(a)
    if a[0] == "list-unit-files":
        return "ianpf-switch-garde.path enabled enabled" if "ianpf-*.path" in a else "ianpf-ui.service enabled enabled"
    if a[0] == "show":
        return "failed" if a[-1] == "ianpf-switch-garde.path" else ("0" if a[2] == "NRestarts" else "active")
    return ""
res = RS.controle_services({}, 1.8e9, systemctl=sc)
ok = (("reset-failed", "ianpf-switch-garde.path") in appels
      and any(a[0] == "start" and a[-1] == "ianpf-switch-garde.path" for a in appels)
      and any(g == "critique" and c == "msg.service_en_boucle" and p.get("service") == "ianpf-switch-garde.path"
              for g, c, p in alertes) and "ianpf-switch-garde.path" in res)
print("    résultat :", res, "; alertes :", alertes)
sys.exit(0 if ok else 1)
PY

# ------------------------------------------------------------------ A : systemd privé (root)
if [ "$(id -u)" != 0 ] || [ "$(uname -s)" != Linux ] || ! command -v unshare >/dev/null || ! command -v nsenter >/dev/null \
   || [ ! -x /lib/systemd/systemd ]; then
  mauvais "A non joué : root, Linux, unshare, nsenter et /lib/systemd/systemd requis (jamais sauté en silence)"
  echo "== essai-switch-garde-path : $ok OK, $ko échec(s)"; exit 1
fi
# hors de /tmp, /var/tmp et /home : le service a PrivateTmp=yes et ProtectHome=yes
W=$(mktemp -d /var/lib/essai-switch-garde.XXXXXX); chmod 755 "$W"
SDP=""
fin() {
  [ -n "$SDP" ] && kill -9 "$SDP" 2>/dev/null
  [ -n "${W:-}" ] && case "$W" in /var/lib/essai-switch-garde.*) rm -r -- "$W" ;; esac
}
trap fin EXIT
# unités telles qu'install.sh les écrit, chemins remplacés
for u in ianpf-switch-garde.path ianpf-switch-garde.service; do
  awk -v u="$u" '$0 == "cat > $UNITS/" u " <<EOF" {f=1; next} f && $0 == "EOF" {f=0} f' "$RACINE/install.sh" \
    | sed -e "s#/etc/ianpf/switchs.conf#$W/switchs.conf#g" -e "s#/var/lib/ianpf/switch-garde.demande#$W/demande#g" \
          -e "s#/opt/ianpf/bin/ianpf-pare-feu --switchs-arp#$W/temoin#g" -e '/^After=/d' -e '/^WantedBy=/d' > "$W/$u"
  grep -q '^\[' "$W/$u" || { mauvais "A unité $u introuvable dans install.sh"; exit 1; }
done
# box MISE À JOUR : fichiers d'ajout posés par bin/ianpf-adapter de l'arbre (s'il en pose), mêmes remplacements
for u in ianpf-switch-garde.path ianpf-switch-garde.service; do
  "$PY" -I - "$RACINE/bin/ianpf-adapter" "$u" <<'PY' | sed -e "s#/var/lib/ianpf/switch-garde.demande#$W/demande#g" > "$W/$u.ajout"
import re, sys
try:
    s = open(sys.argv[1], encoding="utf-8").read()
except OSError:
    sys.exit(0)
m = re.search(r'poser "\$SD/' + re.escape(sys.argv[2]) + r'\.d/ianpf-rafale\.conf" "(.*?)"', s, re.S)
print(m.group(1) if m else "", end="")
PY
done
cat > "$W/temoin" <<EOF
#!/bin/sh
echo "debut \$(date +%s.%N) demande=\$([ -e $W/demande ] && echo presente || echo absente)" >> $W/appels
sleep 0.5
echo "fin \$(date +%s.%N)" >> $W/appels
EOF
chmod 755 "$W/temoin"; : > "$W/switchs.conf"; : > "$W/appels"
setsid unshare -fpmnC --mount-proc --propagation private sh -c '
  mount -t tmpfs essai-systemd /run && mkdir -p /run/systemd/system || exit 98
  # 18/12 (serveur-1, systemd 259) : le cgroup2 de l hote, vu depuis le nouvel espace cgroup, ne contient pas la racine
  # de cet espace (« Failed to create /init.scope control group ») : cgroup2 remonté pour cet espace seulement
  umount -l /sys/fs/cgroup && mount -t cgroup2 none /sys/fs/cgroup || exit 97
  # 18/12 : sur une box installee, les unites de l hote (/etc/systemd/system/ianpf-switch-garde.*) masquaient celles
  # de l essai et ce systemd demarrait des services de l hote (networkd, lvm) : dossiers d unites et generateurs vides
  for d in /etc/systemd/system /usr/lib/systemd/system /lib/systemd/system /usr/local/lib/systemd/system \
           /etc/systemd/system-generators /usr/lib/systemd/system-generators /lib/systemd/system-generators \
           /usr/local/lib/systemd/system-generators /etc/systemd/system.control; do
    [ -d "$d" ] && { mount -t tmpfs essai-vide "$d" || exit 96; }
  done
  # cibles de base vides (unités vidées ci-dessus) : sans elles, « Unit sysinit.target not found » au démarrage du .path
  for t in essai sysinit basic paths sockets timers shutdown slices local-fs; do
    printf "[Unit]\nDescription=%s\n" "$t" > "/run/systemd/system/$t.target"
  done
  cp "$1/ianpf-switch-garde.path" "$1/ianpf-switch-garde.service" /run/systemd/system/
  for u in ianpf-switch-garde.path ianpf-switch-garde.service; do
    [ -s "$1/$u.ajout" ] && mkdir -p "/run/systemd/system/$u.d" && cp "$1/$u.ajout" "/run/systemd/system/$u.d/ianpf-rafale.conf"
  done
  exec /lib/systemd/systemd --system --unit=essai.target' x "$W" </dev/null >"$W/systemd.log" 2>&1 &
for _ in $(seq 1 40); do
  SDP=$(for p in $(pgrep -x systemd); do [ "$(readlink /proc/$p/ns/pid)" != "$(readlink /proc/1/ns/pid)" ] \
        && [ "$(tr '\0' ' ' < /proc/$p/cmdline)" = "/lib/systemd/systemd --system --unit=essai.target " ] && echo "$p"; done | tail -1)
  [ -n "$SDP" ] && nsenter -t "$SDP" -m -p systemctl is-system-running >/dev/null 2>&1 && break
  sleep 0.5
done
sc() { nsenter -t "$SDP" -m -p systemctl "$@"; }
if [ -z "$SDP" ]; then mauvais "A systemd privé non démarré : $(tail -3 "$W/systemd.log")"; echo "== essai-switch-garde-path : $ok OK, $ko échec(s)"; exit 1; fi
sc start ianpf-switch-garde.path
sleep 1
[ "$(sc show -p ActiveState --value ianpf-switch-garde.path)" = active ] && bon "A .path chargé et actif (unités d'install.sh$(cat "$W"/*.ajout 2>/dev/null | grep -q . && echo " + fichiers d'ajout d'ianpf-adapter"))" \
  || mauvais "A .path non actif au départ : $(sc status ianpf-switch-garde.path 2>&1 | head -5)"
# 6 changements rapprochés de switchs.conf
# (la vraie recharge dure moins d'une seconde : un changement toutes les 0,7 s = un lancement par changement)
for i in 1 2 3 4 5 6; do echo "switch$i" >> "$W/switchs.conf"; sleep 0.7; done
# une demande déposée PENDANT une recharge
for _ in $(seq 1 100); do tail -1 "$W/appels" | grep -q '^debut' && break; sleep 0.05; done
touch "$W/demande"; t_dem=$(date +%s.%N)
sleep 14
etat=$(sc show -p ActiveState --value ianpf-switch-garde.path); res=$(sc show -p Result --value ianpf-switch-garde.path)
[ "$etat" = active ] && bon "A après 6 changements rapprochés + 1 demande pendant la recharge : .path toujours actif" \
  || mauvais "A .path tombé : $etat ($res)"
apres=$(awk -v t="$t_dem" '$1 == "debut" && $2 > t' "$W/appels" | wc -l)
[ "$apres" -ge 1 ] && [ ! -e "$W/demande" ] && bon "A demande déposée pendant la recharge : garde relancée ensuite, demande consommée" \
  || mauvais "A demande pendant la recharge perdue ou restée (recharges après elle : $apres ; demande $([ -e "$W/demande" ] && echo présente || echo absente))"
n0=$(grep -c '^debut' "$W/appels")
echo "switch7" >> "$W/switchs.conf"; sleep 6
n1=$(grep -c '^debut' "$W/appels")
[ "$n1" -gt "$n0" ] && bon "A changement suivant : la garde réagit ($n0 -> $n1 recharges)" || mauvais "A changement suivant sans recharge ($n0 -> $n1)"
echo "    recharges : $n1 ; journal : $(tr '\n' ' ' < "$W/appels" | cut -c1-300)"
echo "== essai-switch-garde-path : $ok OK, $ko échec(s)"
[ "$ko" = 0 ]
