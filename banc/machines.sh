#!/bin/bash
# IA-N Pare-feu — machines simulées du banc : partage SMB + serveur web + messagerie (rp-srv)
# + partage SMB du 2e PC (rp-pc2, essais Z : propagation PC -> PC sur le même commutateur).
#   start  lance tout (rp-pc2 seulement si le commutateur des PC est monté : ianpf-banc.sh switch)
#   pc2    lance SEULEMENT le partage de rp-pc2, s'il ne tourne pas déjà (sans toucher au reste)
#   stop   arrête tout
# Le partage de rp-pc2 n'a PAS de journal d'audit : la box ne voit rien de ce qui s'y passe,
# exactement comme le partage d'un vrai PC (c'est la limite que l'essai Z1 constate).
# Licence : GPL-3.0-or-later
grep -Eq '^MODE="?banc"?$' /etc/ianpf/ianpf.conf 2>/dev/null || { echo "Refusé : banc seulement (MODE=banc)." >&2; exit 1; }
R=/run/ianpf-banc-smb
R2=$R/pc2
V2=/var/lib/ianpf-banc/banc-smb-pc2

# AB-M1 (vérification de c7475cb, 17/12/2026) : partages simulés (777, fichiers 666) et état privé des Samba du banc
# (prises msg.sock ouvertes à tous) HORS de /var/lib/ianpf : ianpf-verif-droits les y voyait comme des DÉRIVES
# (installation en code 3, batterie rouge). Dossiers d'un banc monté avant : déplacés une fois (jamais effacés).
# AC-M3 (vérification de a68fa54) : jamais sous un smbd du banc en marche (il servirait l'ancien dossier) ; un banc
# DÉJÀ monté est relancé une fois par « machines.sh migrer » (install.sh --banc et début de batterie), idempotent
ANCIENS_PARTAGES="banc-partage banc-partage-pc2 banc-smb banc-smb-pc2"
anciens_partages() { local n; for n in $ANCIENS_PARTAGES; do [ -d "/var/lib/ianpf/$n" ] && [ ! -L "/var/lib/ianpf/$n" ] && echo "$n"; done; }
banc_smbd_actif() {
  local p
  for p in $R/smbd-smb-banc.conf.pid $R/smbd.pid $R2/smbd-smb-pc2.conf.pid $R2/smbd.pid; do
    [ -s "$p" ] && kill -0 "$(cat "$p")" 2>/dev/null && return 0
  done
  pgrep -f 'smbd -s (/opt/ianpf/banc/smb-banc\.conf|/run/ianpf-banc-smb/pc2/smb-pc2\.conf)' >/dev/null 2>&1
}
banc_hors_produit() {
  local n
  install -d -m 755 -o root -g root /var/lib/ianpf-banc
  [ -n "$(anciens_partages)" ] || return 0
  if banc_smbd_actif; then echo "anciens partages du banc présents ($(anciens_partages | tr '\n' ' ')) sous un smbd du banc en marche : NON déplacés (machines.sh migrer)" >&2; return 1; fi
  for n in $ANCIENS_PARTAGES; do
    [ -d "/var/lib/ianpf/$n" ] && [ ! -L "/var/lib/ianpf/$n" ] || continue
    if [ -e "/var/lib/ianpf-banc/$n" ]; then mv -T "/var/lib/ianpf/$n" "/var/lib/ianpf-banc/$n.ancien-$(date +%Y%m%d%H%M%S)"
    else mv -T "/var/lib/ianpf/$n" "/var/lib/ianpf-banc/$n"; fi
  done
}

pc2_actif() {
  local p
  for p in $R2/smbd-smb-pc2.conf.pid $R2/smbd.pid; do
    [ -s "$p" ] && kill -0 "$(cat "$p")" 2>/dev/null && return 0
  done
  return 1
}

pc2_start() {
  ip netns list 2>/dev/null | awk '{print $1}' | grep -qx rp-pc2 || { echo "rp-pc2 absent (ianpf-banc.sh switch) : partage du PC 2 non lancé."; return 0; }
  pc2_actif && { echo "Partage de rp-pc2 déjà lancé."; return 0; }
  banc_hors_produit
  mkdir -p $R2/lock $R2/ncalrpc $V2/state $V2/cache $V2/private /var/lib/ianpf-banc/banc-partage-pc2
  chmod 777 /var/lib/ianpf-banc/banc-partage-pc2
  cat > $R2/smb-pc2.conf <<'EOF'
[global]
  workgroup = BANC
  server role = standalone server
  map to guest = Bad User
  guest account = nobody
  pid directory = /run/ianpf-banc-smb/pc2
  lock directory = /run/ianpf-banc-smb/pc2/lock
  state directory = /var/lib/ianpf-banc/banc-smb-pc2/state
  cache directory = /var/lib/ianpf-banc/banc-smb-pc2/cache
  private dir = /var/lib/ianpf-banc/banc-smb-pc2/private
  log file = /var/log/ianpf/banc-smb-pc2.log
  interfaces = 10.99.0.11
  bind interfaces only = yes
  disable netbios = yes
  ncalrpc dir = /run/ianpf-banc-smb/pc2/ncalrpc
  smb ports = 445
  server min protocol = SMB2
  smb encrypt = off

[partage]
  path = /var/lib/ianpf-banc/banc-partage-pc2
  read only = no
  guest ok = yes
  force user = nobody
  create mask = 0666
EOF
  ip netns exec rp-pc2 smbd -s $R2/smb-pc2.conf -D && echo "Partage de rp-pc2 lancé (//10.99.0.11/partage)."
}

case "${1:-}" in
start)
  banc_hors_produit
  mkdir -p $R/lock $R/ncalrpc /var/lib/ianpf-banc/banc-smb/{state,cache,private} /var/lib/ianpf-banc/banc-partage /var/lib/ianpf/banc-www
  chmod 777 /var/lib/ianpf-banc/banc-partage
  ip netns exec rp-srv smbd -s /opt/ianpf/banc/smb-banc.conf -D
  echo ok > /var/lib/ianpf/banc-www/index.html
  cd /var/lib/ianpf/banc-www
  ip netns exec rp-srv setsid python3 -m http.server 80 >/dev/null 2>&1 & echo $! > $R/web.pid
  ip netns exec rp-srv setsid python3 /opt/ianpf/banc/courrier-banc.py /var/lib/ianpf/banc-courrier >/dev/null 2>&1 & echo $! > $R/courrier.pid
  # « site Internet sain » du banc
  mkdir -p /var/lib/ianpf/banc-site; echo site-sain > /var/lib/ianpf/banc-site/index.html
  cd /var/lib/ianpf/banc-site
  ip netns exec rp-net setsid python3 -m http.server 80 --bind 198.51.100.80 >/dev/null 2>&1 & echo $! > $R/site.pid
  pc2_start
  ;;
pc2) pc2_start ;;
stop)
  for p in $R/smbd-smb-banc.conf.pid $R/smbd.pid $R/web.pid $R/courrier.pid $R/site.pid \
           $R2/smbd-smb-pc2.conf.pid $R2/smbd.pid; do
    [ -s "$p" ] && kill "$(cat "$p")" 2>/dev/null
  done
  # AC-M3 : attendre la fin des smbd du banc (au plus 10 s) : un « start » aussitôt après peut déplacer les partages
  for _ in $(seq 1 20); do banc_smbd_actif || break; sleep 0.5; done
  true ;;
migrer)
  # AC-M3 : banc monté avant le déplacement : relance UNE fois les machines (stop puis start) ; rien à faire sinon
  [ -n "$(anciens_partages)" ] || { echo "partages du banc déjà hors de /var/lib/ianpf"; exit 0; }
  if systemctl cat ianpf-banc-machines >/dev/null 2>&1; then systemctl restart ianpf-banc-machines
  else "$0" stop; "$0" start; fi
  [ -z "$(anciens_partages)" ] || { echo "REFUS : anciens partages du banc toujours sous /var/lib/ianpf ($(anciens_partages | tr '\n' ' ')) : arrêter les smbd du banc puis relancer ianpf-banc-machines" >&2; exit 1; }
  echo "partages du banc déplacés sous /var/lib/ianpf-banc" ;;
*) echo "usage: $0 start|pc2|stop|migrer" ;;
esac
