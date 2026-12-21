#!/bin/bash
# IA-N Pare-feu — essai hors ligne de bin/ianpf-listes : sources injoignables (HaGeZi, Feodo, Spamhaus
# DROP, DoH-IP) -> code 0, listes en place IDENTIQUES à l'octet, aucun redémarrage (ni Unbound ni pare-feu),
# évènement « msg.listes_non_a_jour » par source avec la date du dernier succès, état gardé (autres sources comprises).
#   (a) toujours : faux « curl » qui échoue (aucun réseau touché, sans root)
#   (b) en root : VRAI curl dans un espace réseau sans aucune interface (ip netns), sous l'utilisateur nobody
# Appelé par banc/essai-rejeu-filtrage.py. Usage : bash banc/essai-listes-hors-ligne.sh   Licence : GPL-3.0-or-later
set -u
ICI=$(cd "$(dirname "$0")/.." && pwd -P)
OK=0; KO=0
v() { if [ "$2" = 0 ]; then OK=$((OK+1)); echo "OK    $1"; else KO=$((KO+1)); echo "ÉCHEC $1 ${3:-}"; fi; }
W=$(mktemp -d); chmod 755 "$W"; trap 'ip netns del ianpf-essai-listes 2>/dev/null; rm -rf "$W"' EXIT

preparer() {   # dossier des listes, état, faux agent, faux outils
  rm -rf "$W/d" "$W/faux" "$W/agent"; mkdir -p "$W/d" "$W/faux" "$W/agent"
  printf '$TTL 300\n@ SOA localhost. root.localhost. 1 3600 600 86400 300\n  NS localhost.\nmal.example CNAME .\n' > "$W/d/rpz-menaces.zone"
  printf '203.0.113.7\n198.51.100.0/24\n' > "$W/d/menaces-publiques.txt"
  printf '203.0.113.7\n' > "$W/d/menaces-feodo.txt"
  printf '203.0.113.9/32\n' > "$W/d/doh-ip-publiques.txt"
  echo '{"suricata": {"dernier_succes": "2026-12-08T04:00:00", "dernier_echec": null}, "listes_domaines": {"dernier_succes": "2026-12-01T03:00:00", "dernier_echec": null}, "listes_feodo": {"dernier_succes": "2026-12-02T03:00:00"}}' > "$W/d/etat.json"
  echo 'DOH_IP_BLOQUE="etendu"' > "$W/d/ianpf.conf"
  cat > "$W/agent/ianpf_commun.py" <<'PY'
import json, os
def evenement(*a, **k):
    with open(os.environ["IANPF_ESSAI_EVT"], "a", encoding="utf-8") as f:
        f.write(json.dumps({"cle": a[3] if len(a) > 3 else "", **{x: k.get(x) for x in ("source", "depuis", "motif")}}) + "\n")
PY
  printf '#!/bin/sh\necho "$*" >> %s/systemctl.log\nexit 0\n' "$W" > "$W/faux/systemctl"
  printf '#!/bin/sh\necho "faux curl : réseau coupé" >&2\nexit 6\n' > "$W/faux/curl"
  chmod 755 "$W/faux/"* ; chmod -R a+rwX "$W"
  : > "$W/evt.jsonl"; : > "$W/systemctl.log"; chmod 666 "$W/evt.jsonl" "$W/systemctl.log"
  sha256sum "$W/d/rpz-menaces.zone" "$W/d/menaces-publiques.txt" "$W/d/menaces-feodo.txt" "$W/d/doh-ip-publiques.txt" > "$W/avant"
}
verifier() {   # $1 = libellé du mode, $2 = code rendu
  v "$1 : code 0" "$([ "$2" = 0 ]; echo $?)" "rc=$2"
  sha256sum -c --quiet "$W/avant" >/dev/null 2>&1; v "$1 : 4 listes identiques à l'octet (zone RPZ, adresses, Feodo, DoH)" $?
  v "$1 : aucun redémarrage (ni Unbound, ni pare-feu, ni agent)" "$([ ! -s "$W/systemctl.log" ]; echo $?)" "$(tr '\n' ';' < "$W/systemctl.log")"
  python3 -I - "$W/evt.jsonl" "$W/d/etat.json" <<'PY'; v "$1 : évènements msg.listes_non_a_jour (4 sources, date du dernier succès) + état" $?
import json, sys
ev = {e["source"]: e for e in map(json.loads, open(sys.argv[1], encoding="utf-8").read().splitlines())}
et = json.load(open(sys.argv[2], encoding="utf-8"))
attendu = {"listes_domaines": "2026-12-01T03:00:00", "listes_feodo": "2026-12-02T03:00:00", "listes_drop": "jamais", "listes_doh": "jamais"}
ok = all(ev.get(s, {}).get("cle") == "msg.listes_non_a_jour" and ev[s]["depuis"] == d and ev[s]["motif"] == "telechargement" for s, d in attendu.items())
ok = ok and et["listes_domaines"]["dernier_succes"] == "2026-12-01T03:00:00" and et["listes_domaines"]["dernier_echec"]
ok = ok and et["suricata"]["dernier_succes"] == "2026-12-08T04:00:00" and all(et[s].get("dernier_echec") for s in attendu)
if not ok:
    print(json.dumps(ev, ensure_ascii=False), json.dumps(et), file=sys.stderr)
sys.exit(0 if ok else 1)
PY
}
lancer() {   # lancer <préfixe de commande…> : ianpf-listes avec les chemins d'essai
  "$@" env PATH="$W/faux2:$W/faux:/usr/bin:/bin" IANPF_LISTES_DIR="$W/d" IANPF_SIGNATURES_ETAT="$W/d/etat.json" \
    IANPF_AGENT_DIR="$W/agent" IANPF_BIN="$W/bin-absent" IANPF_CONF="$W/d/ianpf.conf" IANPF_ESSAI_EVT="$W/evt.jsonl" \
    bash "$W/ianpf-listes" > "$W/sortie" 2>&1
}
# 09/12/2026 : le script est lancé sous nobody ; le dépôt du banc est dans le dossier personnel du compte du banc (0750), illisible pour
# nobody (bash : Permission denied, code 126) -> R0 en échec sans rapport avec ianpf-listes. Copie lisible dans $W.
install -m 755 "$ICI/bin/ianpf-listes" "$W/ianpf-listes"

# (a) faux curl, sans root
preparer
if [ "$(id -u)" = 0 ]; then lancer setpriv --reuid=nobody --regid=nogroup --clear-groups; else lancer; fi; rc=$?
verifier "(a) curl en échec" $rc

# (b) root : vrai curl, espace réseau sans interface (même pas de DNS)
if [ "$(id -u)" = 0 ] && command -v curl >/dev/null && ip netns add ianpf-essai-listes 2>/dev/null; then
  preparer; rm -f "$W/faux/curl"
  lancer ip netns exec ianpf-essai-listes setpriv --reuid=nobody --regid=nogroup --clear-groups; rc=$?
  verifier "(b) vrai curl, réseau absent" $rc
else
  echo "(b) ignoré : root et curl requis"
fi
echo "== essai-listes-hors-ligne : $OK OK, $KO échec(s)"
[ "$KO" = 0 ]
