#!/bin/bash
# Essai local (sans banc, sans réseau) du hub CrowdSec limité à ianpf/base (décision B, 09/12/2026) : install.sh pose la
# variable officielle avant le paquet et passe par ianpf-crowdsec-hub ; ianpf/base ne contient que les éléments retenus ;
# ianpf-crowdsec-hub retire tout le reste (faux cscli, index et liste synthétiques) et refuse un élément à données.
# Usage : bash banc/essai-hub-base.sh
# Licence : GPL-3.0-or-later
set -u
SRC=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok+1)); echo "OK   $1"; else ko=$((ko+1)); echo "ECHEC $1"; [ -f "$T/sortie" ] && sed 's/^/     /' "$T/sortie" | head -8; fi; }
sed 's/\r$//' "$SRC/install.sh" > "$T/install.sh"; I=$T/install.sh
sed 's/\r$//' "$SRC/bin/ianpf-crowdsec-hub" > "$T/hub"; sed 's/\r$//' "$SRC/etc/crowdsec/ianpf-base.yaml" > "$T/base.yaml"

l_var=$(grep -n '^export CROWDSEC_SETUP_UNATTENDED_DISABLE=1$' "$I" | cut -d: -f1)
l_dep=$(grep -n '^depots_editeurs || {' "$I" | cut -d: -f1); l_ins=$(grep -n '^apt_sans_ubuntu obligatoire \\$' "$I" | head -1 | cut -d: -f1)
v "install.sh : CROWDSEC_SETUP_UNATTENDED_DISABLE exportée AVANT le paquet crowdsec" $([ -n "$l_var" ] && [ "$l_var" -lt "$l_dep" ] && [ "$l_var" -lt "$l_ins" ]; echo $?)
! grep -vE '^[[:space:]]*#' "$I" | grep -qE 'cscli (hub upgrade|collections install|parsers install|setup)'
v "install.sh : aucun cscli hub upgrade / install / setup direct (tout par ianpf-crowdsec-hub)" $?
grep -q '/opt/ianpf/bin/ianpf-crowdsec-hub appliquer' "$I" && grep -q 'bin/ianpf-crowdsec-hub" nettoyer' "$I"
v "install.sh : ianpf-crowdsec-hub nettoyer (avant le paquet) puis appliquer" $?
r=$(python3 - "$T/base.yaml" <<'PY'
import re, sys
sec = None; out = []
for l in open(sys.argv[1], encoding="utf-8").read().splitlines():
    m = re.match(r"^(parsers|collections|scenarios|postoverflows|contexts):\s*$", l)
    if m: sec = m.group(1); continue
    m = re.match(r"^\s*-\s*([\w./-]+)\s*$", l)
    if m and sec: out.append(sec + ":" + m.group(1))
    elif l and not l.startswith((" ", "#")): sec = None
print(" ".join(sorted(out)))
PY
)
v "ianpf/base = syslog-logs, dateparse-enrich, sshd, suricata (rien d'autre)" \
  $([ "$r" = "collections:crowdsecurity/sshd collections:crowdsecurity/suricata parsers:crowdsecurity/dateparse-enrich parsers:crowdsecurity/syslog-logs" ]; echo $?)
grep -q '^name: ianpf/base$' "$T/base.yaml" && [ "$(grep -cE '^  # ' "$T/base.yaml")" -ge 4 ]
v "ianpf/base : nom et raison écrite pour chaque élément" $?

# faux cscli : index + liste installée synthétiques (linux, geoip, whitelists, web, sshd, suricata, local)
mkdir -p "$T/fb" "$T/cs/collections" "$T/hubd"
cat > "$T/index.json" <<'EOF'
{"collections": {"crowdsecurity/sshd": {"parsers": ["crowdsecurity/sshd-logs"], "scenarios": ["crowdsecurity/ssh-bf"], "contexts": ["crowdsecurity/bf_base"]},
                 "crowdsecurity/suricata": {"parsers": ["crowdsecurity/suricata-logs"], "scenarios": ["crowdsecurity/suricata-alerts"]},
                 "crowdsecurity/linux": {"parsers": ["crowdsecurity/syslog-logs", "crowdsecurity/geoip-enrich"], "collections": ["crowdsecurity/sshd"]},
                 "crowdsecurity/http-cve": {"scenarios": ["crowdsecurity/apache_log4j2_cve-2021-44228"]}},
 "parsers": {"crowdsecurity/syslog-logs": {}, "crowdsecurity/dateparse-enrich": {}, "crowdsecurity/sshd-logs": {}, "crowdsecurity/suricata-logs": {},
             "crowdsecurity/geoip-enrich": {}, "crowdsecurity/whitelists": {}},
 "scenarios": {"crowdsecurity/ssh-bf": {}, "crowdsecurity/suricata-alerts": {}, "crowdsecurity/apache_log4j2_cve-2021-44228": {}},
 "contexts": {"crowdsecurity/bf_base": {}}}
EOF
printf 'filter: x\n' > "$T/hubd/sans.yaml"; printf 'data:\n  - source_url: https://hub-data.crowdsec.net/x.mmdb\n' > "$T/hubd/geoip.yaml"
python3 - "$T/inst.json" "$T/hubd" <<'PY'
import json, sys
h = sys.argv[2]
def e(n, p="sans.yaml", st="enabled"): return {"name": n, "status": st, "local_path": h + "/" + p}
json.dump({"collections": [e("crowdsecurity/linux"), e("crowdsecurity/sshd"), e("crowdsecurity/suricata"), e("crowdsecurity/http-cve")],
           "parsers": [e("crowdsecurity/syslog-logs"), e("crowdsecurity/dateparse-enrich"), e("crowdsecurity/sshd-logs"),
                       e("crowdsecurity/suricata-logs"), e("crowdsecurity/geoip-enrich", "geoip.yaml"), e("crowdsecurity/whitelists"),
                       e("ianpf/prise-en-main", st="enabled,local")],
           "scenarios": [e("crowdsecurity/ssh-bf"), e("crowdsecurity/suricata-alerts"), e("crowdsecurity/apache_log4j2_cve-2021-44228")],
           "contexts": [e("crowdsecurity/bf_base")]}, open(sys.argv[1], "w"))
PY
cat > "$T/fb/cscli" <<'EOF'
#!/bin/bash
[ "$1" = -c ] && shift 2
[ "$1" = --error ] && shift
case "$1 $2" in
  "config show") case "$4" in *HubIndexFile) echo "$ESSAI/index.json" ;; *ConfigDir) echo "$ESSAI/cs" ;; *HubDir) echo "$ESSAI/hubd" ;; esac ;;
  "hub list") cat "$ESSAI/inst.json" ;;
  *) echo "$*" >> "$ESSAI/appels"
     if [ "$2" = remove ]; then n=${!#}; python3 - "$ESSAI/inst.json" "$1" "$n" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); d[sys.argv[2]] = [i for i in d.get(sys.argv[2], []) if i["name"] != sys.argv[3]]
json.dump(d, open(sys.argv[1], "w"))
PY
     fi ;;
esac
exit 0
EOF
chmod +x "$T/fb/cscli"
hub() { env PATH="$T/fb:$PATH" ESSAI="$T" IANPF_HUB_BASE="$T/base.yaml" bash "$T/hub" "$@" > "$T/sortie" 2>&1; echo $? > "$T/rc"; }
: > "$T/appels"; hub nettoyer
r=$(sed -n 's/^\([a-z]*\) remove --purge --force \(.*\)$/\1 \2/p' "$T/appels" | sort | tr '\n' ';')
v "nettoyer : linux, http-cve, geoip-enrich, whitelists, log4j retirés ; retenus et local gardés" \
  $([ "$r" = "collections crowdsecurity/http-cve;collections crowdsecurity/linux;parsers crowdsecurity/geoip-enrich;parsers crowdsecurity/whitelists;scenarios crowdsecurity/apache_log4j2_cve-2021-44228;" ]; echo $?)
grep -q 'ianpf/prise-en-main' "$T/inst.json"; v "nettoyer : élément local ianpf jamais touché" $?
cp "$T/base.yaml" "$T/cs/collections/ianpf-base.yaml"; hub verifier
v "verifier : conforme après nettoyage (code 0)" $([ "$(cat "$T/rc")" = 0 ]; echo $?)
python3 - "$T/inst.json" "$T/hubd" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); d["parsers"].append({"name": "crowdsecurity/dateparse-enrich", "status": "enabled", "local_path": sys.argv[2] + "/geoip.yaml"})
json.dump(d, open(sys.argv[1], "w"))
PY
hub verifier
v "verifier : élément retenu porteur de données (source_url) = refus" $([ "$(cat "$T/rc")" != 0 ] && grep -q 'porteurs de données' "$T/sortie"; echo $?)
ln -s /var/lib/crowdsec/hub/collections/crowdsecurity/linux.yaml "$T/cs/collections/linux.yaml"; hub nettoyer
v "nettoyer : lien de l'ancienne disposition (/var/lib/crowdsec/hub) retiré" $([ ! -L "$T/cs/collections/linux.yaml" ]; echo $?)
echo "== essai-hub-base : $ok OK, $ko échec(s)"
[ $ko = 0 ]
