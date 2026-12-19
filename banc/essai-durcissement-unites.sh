#!/bin/bash
# IA-N Pare-feu — essai de DURCISSEMENT RÉSEAU des unités (ZONE-CIBLES-RÉSEAU point 3, 10/12/2026).
# Une ligne par unité : la propriété attendue est vérifiée une par une.
#   sans argument : sur les SOURCES (install.sh, code des unités passagères) — hors ligne, dans la porte
#   --box         : sur la box INSTALLÉE (systemctl show : propriété effective, compléments compris) — lecture seule
# Attendu :
#   PrivateNetwork=yes       unités sans aucun besoin réseau (fichiers, socket Unix, D-Bus)
#   IPAddressDeny=any        unités qui ne parlent que par socket Unix / netlink ; IPAddressAllow vide (ou boucle
#                            locale seule pour ianpf-ollama, ou l'unique bastion passager pour ianpf-assistance)
#   aucune unité « mixte »   ianpf-categories-operation n'existe plus (maj et appliquer séparés)
# Licence : GPL-3.0-or-later
set -euo pipefail
ICI=$(cd "$(dirname "$0")" && pwd)
S=${IANPF_ESSAI_RACINE:-$(dirname "$ICI")}
[ -n "$S" ] && [ "$S" != / ] || { echo "REFUS : racine vide ou /" >&2; exit 2; }
MODE=${1:-sources}
ok=0; ko=0
v() { if [ "$1" = 0 ]; then ok=$((ok+1)); echo "OK    $2"; else ko=$((ko+1)); echo "ECHEC $2${3:+ — $3}"; fi; }

# unité | attendu | obligatoire sur la box (o) ou présente selon les choix du client (f)
TABLE="ianpf-ecran|prive|o
ianpf-syslog-relais|prive|f
ianpf-regles|deny|o
ianpf-categories-horaires|deny|o
ianpf-ollama|deny-local|f
ianpf-assistance|deny-bastion|f"

if [ "$MODE" = --box ]; then
  command -v systemctl >/dev/null || { echo "systemctl absent : essai à jouer sur la box" >&2; exit 2; }
  set +e   # chaque vérification lit son propre code (un échec ne doit pas arrêter les suivantes)
  while IFS='|' read -r u att obl; do
    st=$(systemctl show -p LoadState --value "$u.service" 2>/dev/null || true)
    if [ "$st" != loaded ]; then
      if [ "$obl" = o ]; then v 1 "$u : unité installée" "LoadState=$st"; else echo "INFO  $u : non installée sur cette box (selon les choix du client)"; fi
      continue
    fi
    pn=$(systemctl show -p PrivateNetwork --value "$u.service")
    ns=$(systemctl show -p NetworkNamespacePath --value "$u.service")
    de=$(systemctl show -p IPAddressDeny --value "$u.service")
    al=$(systemctl show -p IPAddressAllow --value "$u.service")
    case $att in
      prive) [ "$pn" = yes ] && [ -z "$ns" ]; v $? "$u : PrivateNetwork=yes (aucun espace réseau joint)" "PrivateNetwork=$pn NetworkNamespacePath=$ns" ;;
      deny) [[ $de == *0.0.0.0/0* && $de == *::/0* ]] && [ -z "$al" ]; v $? "$u : IPAddressDeny=any, rien de permis" "deny=[$de] allow=[$al]" ;;
      deny-local) [[ $de == *0.0.0.0/0* && $de == *::/0* ]] && [[ -n $al ]] && [ -z "$(tr ' ' '\n' <<<"$al" | grep -v '^127\.0\.0\.0/8$\|^::1/128$')" ]
                  v $? "$u : IPAddressDeny=any, boucle locale seule" "deny=[$de] allow=[$al]" ;;
      deny-bastion) [[ $de == *0.0.0.0/0* && $de == *::/0* ]] && [ "$(wc -w <<<"$al")" -le 1 ]
                    v $? "$u : IPAddressDeny=any, au plus l'adresse du bastion" "deny=[$de] allow=[$al]" ;;
    esac
  done <<< "$TABLE"
  A=/opt/ianpf/agent/ianpf_action.py
  grep -q '^PROPRIETES_WEB_APPLIQUER = ("PrivateNetwork=yes",)' "$A" && grep -q '^UNITE_WEB_APPLIQUER = "ianpf-categories-appliquer"' "$A"
  v $? "ianpf-categories-appliquer (passagère) : lancée avec PrivateNetwork=yes par le code installé"
  ! systemctl list-units --all --no-legend 'ianpf-categories-operation*' 2>/dev/null | grep -q .
  v $? "aucune unité mixte ianpf-categories-operation sur la box"
  echo "Bilan : $ok réussis, $ko échoués."
  [ "$ko" = 0 ]; exit
fi

# ------------------------------------------------------------------ sources (hors ligne)
python3 - "$S" "$TABLE" <<'PY'
import os, re, sys
S, TABLE = sys.argv[1], sys.argv[2]
ok = ko = 0
def v(c, m, d=""):
    global ok, ko
    if c: ok += 1; print("OK    " + m)
    else: ko += 1; print("ECHEC " + m + (" — " + str(d) if d else ""))
lire = lambda p: open(os.path.join(S, p), encoding="utf-8").read().replace("\r", "")
inst = lire("install.sh")
blocs = {m.group(1): m.group(3) for m in re.finditer(r"cat > \$UNITS/(ianpf-[\w@.-]+)\.service <<'?(\w+)'?\n(.*?)\n\2\n", inst, re.S)}
sysm = lire("agent/ianpf_systeme.py")
m = re.search(r'u\["ianpf-syslog-relais\.service"\] = f"""(.*?)"""', sysm, re.S)
blocs["ianpf-syslog-relais"] = m.group(1) if m else ""
loc = lire("agent/ianpf_ia_locale.py")
i = loc.find("IPAddressAllow=localhost\n")
blocs["ianpf-ollama"] = loc[max(0, i - 2500):i + 40] if i > 0 else ""
def lignes(b, k):
    return [l.split("=", 1)[1] for l in b.splitlines() if l.startswith(k + "=")]
for l in TABLE.splitlines():
    u, att, _o = l.split("|")
    b = blocs.get(u, "")
    pn, de, al, ns = lignes(b, "PrivateNetwork"), lignes(b, "IPAddressDeny"), lignes(b, "IPAddressAllow"), "$NSOPT" in b or bool(lignes(b, "NetworkNamespacePath"))
    if att == "prive":
        v(b and pn == ["yes"] and not ns, f"{u} : PrivateNetwork=yes, aucun espace réseau joint", (pn, ns))
    elif att == "deny":
        v(b and de == ["any"] and not al, f"{u} : IPAddressDeny=any, aucun IPAddressAllow", (de, al))
    elif att == "deny-local":
        v(b and de == ["any"] and al == ["localhost"], f"{u} : IPAddressDeny=any, IPAddressAllow=localhost seul", (de, al))
    elif att == "deny-bastion":
        ast = lire("agent/ianpf_assistance.py")
        v(b and de == ["any"] and not al and 'IPAddressAllow={ipaddress.ip_address(ip)}' in ast,
          f"{u} : IPAddressDeny=any, une seule adresse (bastion) permise en passager", (de, al))
act = lire("agent/ianpf_action.py")
v('UNITE_WEB_APPLIQUER = "ianpf-categories-appliquer"' in act and 'PROPRIETES_WEB_APPLIQUER = ("PrivateNetwork=yes",)' in act
  and re.search(r"lancer_unite\(UNITE_WEB_APPLIQUER, [^)]*proprietes=PROPRIETES_WEB_APPLIQUER\)", act, re.S)
  and not re.search(r"lancer_unite\(UNITE_WEB_APPLIQUER[^)]*netns=True", act, re.S),
  "ianpf-categories-appliquer (passagère) : PrivateNetwork=yes, jamais dans l'espace de la box")
v('UNITE_WEB_MAJ = "ianpf-categories-maj-operation"' in act and re.search(r"lancer_unite\(UNITE_WEB_MAJ, [^)]*netns=True\)", act, re.S),
  "ianpf-categories-maj-operation (passagère) : téléchargement dans l'espace de la box")
reste = []
for d in ("agent", "bin", "ui"):
    for r, _ds, fs in os.walk(os.path.join(S, d)):
        for f in fs:
            p = os.path.join(r, f)
            if ".bak" in f or "__pycache__" in r: continue
            try:
                if '"ianpf-categories-operation"' in open(p, encoding="utf-8").read(): reste.append(p)
            except (UnicodeDecodeError, OSError): pass
v(not reste, "aucune unité mixte ianpf-categories-operation dans le code livré", reste)
# l'application des catégories n'a besoin d'AUCUN réseau : pas de téléchargement, pas de « ip »/nft, pas d'envoi
cat = lire("agent/ianpf_categories.py")
def corps(nom):
    m = re.search(r"^def %s\(.*?(?=^def |\Z)" % nom, cat, re.S | re.M); return m.group(0) if m else ""
app = "".join(corps(n) for n in ("appliquer", "compiler", "construire_categorie", "verifier_conf", "controle", "recharger_unbound", "integre", "horaires_maj"))
interdits = [x for x in ("telecharger(", "curl", "_sortie(", "dans_netns", "prevenir(", "socket.AF_INET", "voisins_maj(") if x in app]
v(app and not interdits, "appliquer : ni téléchargement, ni ip/nft, ni envoi de notification (PrivateNetwork sans effet)", interdits)
print(f"Bilan : {ok} réussis, {ko} échoués.")
sys.exit(1 if ko else 0)
PY
