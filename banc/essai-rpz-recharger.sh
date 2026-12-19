#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (aucun droit, aucun réseau) du rechargement À CHAUD des zones DNS (P8 suite,
# 10/12/2026) : une mise à jour des listes ne redémarre plus Unbound ; échec à chaud -> ancienne zone remise, à chaud,
# évènement « important », DNS jamais coupé ; redémarrage en dernier recours seulement. Catégories : seules les zones
# modifiées sont rechargées à chaud quand la configuration est inchangée. Faux unbound-control, faux systemctl, faux
# résolveur. Sur l'ancien code (bin/ianpf-rpz-recharger absent, redémarrage à chaque liste) : ÉCHEC.
# Licence : GPL-3.0-or-later
set -u
RACINE=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ok=0; ko=0
v() { if [ "$2" = 0 ]; then echo "OK  $1"; ok=$((ok+1)); else echo "ECHEC $1${3:+ — $3}"; ko=$((ko+1)); fi; }
R=$RACINE/bin/ianpf-rpz-recharger
[ -f "$R" ]; v "bin/ianpf-rpz-recharger présent" $?
mkdir -p "$T/bin" "$T/agent" "$T/d"
# faux unbound-control : « charge » la zone en place dans $T/charge ; refuse si la zone contient piege-charge ;
# répond « ok » sans rien charger si la zone contient piege-muet
cat > "$T/bin/unbound-control" <<EOF
#!/bin/bash
echo "\$*" >> "$T/controle.log"
Z=$T/d/rpz-menaces.zone
grep -q piege-charge "\$Z" && { echo "error failed to load zone"; exit 1; }
[ -e "$T/ancienne-ko" ] && ! grep -q piege "\$Z" && { echo "error failed"; exit 1; }
grep -q piege-muet "\$Z" || cp "\$Z" "$T/charge"
echo ok
EOF
cat > "$T/bin/systemctl" <<EOF
#!/bin/bash
echo "\$*" >> "$T/systemctl.log"
[ "\$1" = -q ] && shift
case "\$1" in is-active) [ ! -e "$T/arrete" ] ;; *) exit 0 ;; esac
EOF
cat > "$T/bin/essai-dns" <<EOF
#!/bin/bash
# NXDOMAIN si le nom (ou son parent) est dans la zone CHARGÉE
n=\$1; while [ -n "\$n" ]; do grep -q "^\$n CNAME \.\$" "$T/charge" 2>/dev/null && exit 0; [ "\${n#*.}" = "\$n" ] && break; n=\${n#*.}; done
exit 1
EOF
printf 'import json\ndef evenement(*a, **k):\n    open("%s/evenements.log", "a").write(json.dumps([a, k]) + "\\n")\n' "$T" > "$T/agent/ianpf_commun.py"
# P21 : le validateur est EXÉCUTÉ par ianpf-rpz-recharger ; le dépôt git le garde en 100644 (dépôt tenu sous Windows,
# core.fileMode=false) et seule l'archive livrée le pose en 0755 (construire-version.sh, liste « exec »). Sur une copie
# fraîche du dépôt (porte au banc, passage 21), « Permission non accordée » -> code 4 -> 13 échecs. Copie exécutable ici.
tr -d '\r' < "$RACINE/bin/ianpf-rpz-valider" > "$T/bin/ianpf-rpz-valider"
mkdir -p "$T/agent"; tr -d '\r' < "$RACINE/agent/ianpf_variables.py" > "$T/agent/ianpf_variables.py"   # AA-M2 / p32g : le programme importe ianpf_variables (../agent)
export IANPF_RPZ_VALIDER=$T/bin/ianpf-rpz-valider
# porte p32h (17/12) : sous root, le rechargeur appelait SON VOISIN ianpf-dns-menaces-etat, qui ignore (voulu) les
# chemins d'essai sous root hors banc et écrivait le VRAI /var/lib/ianpf/dns-menaces.json. Le rechargeur est joué
# depuis une copie dans $T/bin, à côté d'un faux ianpf-dns-menaces-etat qui note l'appel dans $T (rien hors de $T)
for f in ianpf-rpz-recharger ianpf-rpz-decouper ianpf-conf.sh; do tr -d '\r' < "$RACINE/bin/$f" > "$T/bin/$f"; done
printf '#!/bin/bash\necho "$IANPF_LISTES_DIR $*" >> "%s/menaces-etat.appels"\n' "$T" > "$T/bin/ianpf-dns-menaces-etat"
RX=$T/bin/ianpf-rpz-recharger
chmod +x "$T/bin/"*
zone() { printf '$TTL 300\n@ SOA localhost. root.localhost. 1 3600 600 86400 300\n  NS localhost.\nc2-test.banc-ianpf.example CNAME .\n'; for x in "$@"; do echo "$x CNAME ."; done; }
lancer() { PATH="$T/bin:$PATH" IANPF_LISTES_DIR=$T/d UNBOUND_CONTROLE=$T/bin/unbound-control IANPF_RPZ_ESSAI=$T/bin/essai-dns \
  IANPF_RPZ_DELAI=2 IANPF_AGENT_DIR=$T/agent IANPF_UNBOUND_CONF=$T/u.conf bash "$RX" "$@" >/dev/null 2>&1; }
remise() { rm -f "$T"/*.log "$T/arrete" "$T/ancienne-ko" "$T/d"/rpz-menaces.zone.*; zone ancien.example > "$T/d/rpz-menaces.zone"; cp "$T/d/rpz-menaces.zone" "$T/charge"
  python3 -I "$RACINE/bin/ianpf-rpz-decouper" "$T/d/rpz-menaces.zone" "$T/d" >/dev/null; }   # P17R : parts posées au démarrage

remise; zone ancien.example nouveau.example > "$T/cand"
IANPF_RPZ_NOM_TEMOIN=nouveau.example lancer "$T/cand"; rc=$?
[ $rc = 0 ] && cmp -s "$T/cand" "$T/d/rpz-menaces.zone" && cmp -s "$T/cand" "$T/d/rpz-menaces.zone.ok" && grep -q nouveau.example "$T/charge"
v "zone valide : posée, rechargée à chaud, prise par Unbound, devient la dernière zone valide" $? "rc=$rc"
# P17R : zone en 16 parts ; un nom ajouté ne change QU'UNE part, seule rechargée (jamais la zone entière d'un coup)
[ "$(grep -cE -- "^-c $T/u.conf auth_zone_reload m[0-9]{2}\.ianpf$" "$T/controle.log")" = 1 ] && ! grep -q 'menaces\.ianpf' "$T/controle.log"
v "… par « auth_zone_reload » de la SEULE part changée (mNN.ianpf)" $? "$(cat "$T/controle.log" 2>/dev/null)"
! grep -qE '^(restart|try-restart|stop|reload)' "$T/systemctl.log" 2>/dev/null; v "… SANS redémarrage ni arrêt d'Unbound" $? "$(cat "$T/systemctl.log")"
[ ! -e "$T/evenements.log" ]; v "… sans évènement" $?

remise; zone ancien.example piege-charge.example > "$T/cand"
lancer "$T/cand"; rc=$?
[ $rc = 2 ] && grep -q ancien.example "$T/d/rpz-menaces.zone" && ! grep -q piege "$T/d/rpz-menaces.zone" && grep -q ancien.example "$T/charge"
v "nouvelle zone refusée par Unbound à chaud : ANCIENNE zone remise et rechargée à chaud (code 2)" $? "rc=$rc"
grep -q '"important", "dns", "box", "msg.dns_zone_rechargement_echec"' "$T/evenements.log" 2>/dev/null
v "… évènement « important » msg.dns_zone_rechargement_echec" $? "$(cat "$T/evenements.log" 2>/dev/null)"
! grep -qE '^(restart|try-restart|stop)' "$T/systemctl.log" 2>/dev/null; v "… DNS jamais coupé (aucun redémarrage)" $?
grep -q piege-charge "$T/d/rpz-menaces.zone.refusee" 2>/dev/null; v "… zone refusée gardée pour examen (.refusee)" $?

remise; zone ancien.example piege-muet.example > "$T/cand"
IANPF_RPZ_NOM_TEMOIN=piege-muet.example lancer "$T/cand"; rc=$?
[ $rc = 2 ] && ! grep -q piege "$T/d/rpz-menaces.zone" && [ ! -e "$T/d/rpz-menaces.zone.ok" ]
v "« ok » d'Unbound mais nom témoin non bloqué : pas cru sur parole, ancienne zone remise (code 2), .ok inchangée" $? "rc=$rc"

remise; zone ancien.example piege-charge.example > "$T/cand"; touch "$T/ancienne-ko"
lancer "$T/cand"; rc=$?
[ $rc = 3 ] && grep -q '^restart ianpf-unbound' "$T/systemctl.log"
v "l'ancienne zone ne se recharge pas non plus : redémarrage en DERNIER recours (code 3)" $? "rc=$rc"

# RPZ-À-CHAUD (passage 13 bis : code 3 et 8,8 s de coupure) : zone en place VIDE (en-tête seul, aucune règle, pas
# de c2-test) + candidate « zone en place + 1 nom » (comme mesure-dns-maj-listes) -> rechargée à chaud (code 0), SANS
# redémarrage ; puis retour à la zone vide : à chaud aussi, et la dernière zone valide (.ok) n'est JAMAIS une zone vide
vide() { printf '$TTL 300\n@ SOA localhost. root.localhost. 1 3600 600 86400 300\n  NS localhost.\n'; }
remise; vide > "$T/d/rpz-menaces.zone"; cp "$T/d/rpz-menaces.zone" "$T/charge"; { vide; echo 'example.net CNAME .'; } > "$T/cand"
IANPF_RPZ_NOM_TEMOIN=example.net lancer "$T/cand"; rc=$?
[ $rc = 0 ] && grep -q '^example.net CNAME' "$T/charge" && ! grep -qE '^(restart|try-restart|stop)' "$T/systemctl.log" 2>/dev/null \
  && cmp -s "$T/cand" "$T/d/rpz-menaces.zone.ok"
v "zone en place vide, candidate SANS c2-test (+ example.net) : rechargée à chaud (code 0), sans redémarrage" $? "rc=$rc $(cat "$T/systemctl.log" 2>/dev/null)"
vide > "$T/cand"; rm -f "$T/systemctl.log"
lancer "$T/cand"; rc=$?
[ $rc = 0 ] && ! grep -q 'example.net' "$T/charge" && ! grep -qE '^(restart|try-restart|stop)' "$T/systemctl.log" 2>/dev/null \
  && grep -q '^example.net CNAME' "$T/d/rpz-menaces.zone.ok"
v "retour à la zone vide : à chaud (code 0), .ok GARDE la dernière zone avec des règles (jamais vide)" $? "rc=$rc"

remise; touch "$T/arrete"; zone ancien.example arrete.example > "$T/cand"
lancer "$T/cand"; rc=$?
[ $rc = 0 ] && cmp -s "$T/cand" "$T/d/rpz-menaces.zone" && [ ! -e "$T/controle.log" ]
v "Unbound arrêté : zone posée pour le prochain démarrage, aucun appel à unbound-control" $? "rc=$rc"

L=$RACINE/bin/ianpf-listes
grep -q 'ianpf-rpz-recharger \$D/rpz-menaces.zone.candidate' "$L" && ! grep -q 'try-restart ianpf-unbound' "$L"
v "ianpf-listes : nouvelle zone rechargée à chaud, plus de « try-restart ianpf-unbound »" $?

# --- catégories (agent/ianpf_categories.py, recharger_unbound) : faux « controle », faux systemctl
sortie=$(python3 -I - "$RACINE/agent" "$T" <<'PY' 2>&1
import os, sys, types
ag, t = sys.argv[1], sys.argv[2]
sys.path.insert(0, ag)
ok = ko = 0
def v(nom, cond, det=""):
    global ok, ko
    if cond: ok += 1; print("OK  " + nom)
    else: ko += 1; print("ECHEC " + nom + (" — " + str(det) if det else ""))
try:
    import ianpf_categories as K
except Exception as e:
    print("ECHEC import ianpf_categories — %r" % e); print("PY ok=0 ko=1"); sys.exit(1)
if not hasattr(K, "zones_rpz"):
    v("catégories : zones_rpz / rechargement à chaud présents", False); print("PY ok=%d ko=%d" % (ok, ko)); sys.exit(1)
za, zb = os.path.join(t, "a.zone"), os.path.join(t, "b.zone")
open(za, "w").write("a1\n"); open(zb, "w").write("b1\n")
conf = 'server:\n  verbosity: 0\nrpz:\n  name: "c-a.web."\n  zonefile: "%s"\n  rpz-log: yes\nrpz:\n  name: "c-b.web."\n  zonefile: "%s"\n' % (za, zb)
v("zones_rpz lit les blocs rpz", K.zones_rpz(conf) == {"c-a.web.": za, "c-b.web.": zb}, K.zones_rpz(conf))
appels, evts, sysd = [], [], []
reponse = {"auth_zone_reload": True}
K.controle = lambda *a, delai=60: appels.append(a) or reponse.get(a[0], True)
K.C.evenement = lambda *a, **k: evts.append(a)
K.subprocess = types.SimpleNamespace(run=lambda c, **k: sysd.append(c))
avant = K.empreintes_zones(K.zones_rpz(conf))
open(zb, "w").write("b2\n")
r = K.recharger_unbound(conf, conf, avant)
v("configuration inchangée, 1 zone modifiée : rechargée À CHAUD, elle seule", r == "chaud" and appels == [("auth_zone_reload", "c-b.web.")] and not sysd, (r, appels, sysd))
appels.clear()
r = K.recharger_unbound(conf, conf, K.empreintes_zones(K.zones_rpz(conf)))
v("rien de modifié : aucun rechargement", r == "inchange" and not appels and not sysd, (r, appels))
avant = K.empreintes_zones(K.zones_rpz(conf)); open(za, "w").write("a2\n"); appels.clear(); reponse["auth_zone_reload"] = False
r = K.recharger_unbound(conf, conf, avant)
v("échec à chaud : évènement « important », puis rechargement complet (jamais de coupure silencieuse)",
  r == "reload" and evts and evts[-1][3] == "msg.dns_zone_rechargement_echec" and evts[-1][0] == "important"
  and ("reload_keep_cache",) in appels, (r, appels, evts))
appels.clear(); evts.clear(); reponse["auth_zone_reload"] = True
r = K.recharger_unbound(conf, conf.replace("verbosity: 0", "verbosity: 1"), avant)
v("configuration changée (mêmes zones) : rechargement complet, pas à chaud", r == "reload" and appels[0] == ("reload_keep_cache",), (r, appels))
appels.clear(); sysd.clear()
r = K.recharger_unbound(conf, conf.replace("c-b.web.", "c-z.web."), avant)
v("liste des zones changée : redémarrage (ordre des zones garanti, comme avant)", r == "restart" and sysd, (r, sysd))
print("PY ok=%d ko=%d" % (ok, ko))
PY
)
grep -v '^PY ok=' <<<"$sortie"
pok=$(sed -n 's/^PY ok=\([0-9]*\) ko=\([0-9]*\)$/\1/p' <<<"$sortie")
pko=$(sed -n 's/^PY ok=\([0-9]*\) ko=\([0-9]*\)$/\2/p' <<<"$sortie")
[ -n "$pok" ] || { pok=0; pko=1; echo "ECHEC partie catégories : aucun bilan"; }
ok=$((ok + pok)); ko=$((ko + pko))
# P14-RECHARGEMENT (passage 14, 10/12/2026) : rechaud de listes-reference.sh prenait sain.ianpf.test pour témoin ; c'est
# un local-data d'Unbound (local-zone « ianpf.test. » static), servi AVANT la RPZ : jamais bloqué, rechargement réussi
# jugé raté (code 2). Reproduction : faux résolveur qui sert les zones locales avant la zone chargée.
grep -E '^[[:space:]]*local-(data|zone):' "$RACINE/etc/unbound-ianpf.conf" | tr -d '\r' | sed -E 's/^[^"]*"([^" ]*)\.?[" ].*/\1/; s/\.$//' > "$T/locales"
cat > "$T/bin/essai-dns-local" <<EOF
#!/bin/bash
# comme Unbound : un nom (ou parent) en zone LOCALE répond par la zone locale (NOERROR), la RPZ n'est pas consultée
n=\$1; while [ -n "\$n" ]; do grep -qx "\$n" "$T/locales" && exit 1; [ "\${n#*.}" = "\$n" ] && break; n=\${n#*.}; done
exec "$T/bin/essai-dns" "\$1"
EOF
chmod +x "$T/bin/essai-dns-local"
lancer_local() { PATH="$T/bin:$PATH" IANPF_LISTES_DIR=$T/d UNBOUND_CONTROLE=$T/bin/unbound-control IANPF_RPZ_ESSAI=$T/bin/essai-dns-local \
  IANPF_RPZ_DELAI=2 IANPF_AGENT_DIR=$T/agent IANPF_UNBOUND_CONF=$T/u.conf bash "$RX" "$@" >/dev/null 2>&1; }
remise; zone ancien.example sain.ianpf.test > "$T/cand"
IANPF_RPZ_NOM_TEMOIN=sain.ianpf.test lancer_local "$T/cand"; rc=$?
[ $rc = 2 ]; v "reproduction passage 14 : témoin en zone locale (sain.ianpf.test) -> jamais bloqué, rechargement jugé raté (code 2)" $? "rc=$rc"
LR=$RACINE/banc/listes-reference.sh
w=$(tr -d '\r' < "$LR" | sed -n 's/^TEMOIN_RECHAUD=\${LR_TEMOIN_RECHAUD:-\([a-z0-9.-]*\)}$/\1/p')
remise; zone ancien.example "${w:-aucun}" > "$T/cand"
IANPF_RPZ_NOM_TEMOIN=${w:-aucun} lancer_local "$T/cand"; rc=$?
[ -n "$w" ] && [ $rc = 0 ] && grep -q "\"$w\"" "$RACINE/banc/faux-dns.py"
v "listes-reference : témoin du rechargement à chaud ($w) hors zones locales, servi par le faux DNS -> rechargement prouvé (code 0)" $? "témoin=${w:-absent} rc=$rc"
eval "$(tr -d '\r' < "$LR" | awk '/^temoin_local\(\)/,/^}/')"
type temoin_local >/dev/null 2>&1 && temoin_local sain.ianpf.test "$RACINE/etc/unbound-ianpf.conf" && temoin_local x.dns.google "$RACINE/etc/unbound-ianpf.conf" \
  && ! temoin_local "${w:-example.org}" "$RACINE/etc/unbound-ianpf.conf" \
  && tr -d '\r' < "$LR" | grep -q 'if temoin_local "\$w" /etc/ianpf/unbound.conf; then' \
  && tr -d '\r' < "$LR" | grep -q "sed 's/^/      rechargeur (ajout) : /' \"\$t/log1\"" \
  && ! tr -d '\r' < "$LR" | awk '/^rechaud\(\)/,/^}/' | grep -q 'sain\.ianpf\.test'
v "listes-reference : témoin refusé s'il est en zone locale (lui ou un parent), journal du rechargeur recopié dans le résultat" $?
# P14B-DNS-LISTES (10/12/2026) : 1 fil Unbound = auth_zone_reload d'une grosse zone coupe le DNS 2 à 5 s
srv=$(tr -d '\r' < "$RACINE/etc/unbound-ianpf.conf" | awk '/^server:/{s=1; next} /^[a-z-]+:/{s=0} s')
nt=$(sed -n 's/^[[:space:]]*num-threads:[[:space:]]*\([0-9]*\).*/\1/p' <<<"$srv" | tail -1)
[ "${nt:-1}" -ge 2 ] && grep -qE '^[[:space:]]*so-reuseport:[[:space:]]*no' <<<"$srv"
v "Unbound : >= 2 fils sur UNE prise partagée (so-reuseport: no) -> un rechargement de zone ne bloque pas les questions" $? "num-threads=${nt:-absent}"
MD=$RACINE/banc/mesure-dns-maj-listes.sh
eval "$(tr -d '\r' < "$MD" | awk '/^rechargements_unbound\(\)/,/^}/')"
printf '[100] unbound[1:0] info: start of service (unbound 1.24.2).\n[205] unbound[1:0] info: service stopped (unbound 1.24.2).\n[206] unbound[1:0] info: start of service (unbound 1.24.2).\n[300] unbound[1:0] info: rpz: applied [menaces] x.\n' > "$T/ub.log"
printf '#!/bin/bash\necho "Starting ianpf-categories-horaires.service - IA-N"\necho "Started ianpf-categories-horaires.service - IA-N"\n' > "$T/bin/journalctl"; chmod +x "$T/bin/journalctl"
a=$(UNBOUND_LOG=$T/ub.log JOURNAL=$T/bin/journalctl rechargements_unbound 200 260 2>/dev/null)
b=$(UNBOUND_LOG=$T/ub.log JOURNAL=$T/bin/journalctl rechargements_unbound 250 400 2>/dev/null)
type rechargements_unbound >/dev/null 2>&1 && [[ $a == 1\ * ]] && grep -q "ianpf-categories-horaires.service" <<<"$a" && [ "$b" = aucun ] \
  && tr -d '\r' < "$MD" | grep -q 'r "${p}5" "Rechargement ou redémarrage complet' \
  && tr -d '\r' < "$MD" | grep -q 'rch=$(rechargements_unbound "$t0" "$t1")'
v "mesure-dns-maj-listes : tout rechargement complet d'Unbound dans la fenêtre est écrit (L5/M5) avec sa cause" $? "dans=[$a] hors=[$b]"
# P17R (L3/M3) : zone des menaces DÉCOUPÉE en 16 parts, sans perte ; origine plus courte que menaces.ianpf
DC=$RACINE/bin/ianpf-rpz-decouper; mkdir -p "$T/dc"
python3 -I - "$T/dc/z" <<'PY'
import random, sys
r = random.Random(17); l = ["$TTL 300\n", "@ SOA localhost. root.localhost. 1 3600 600 86400 300\n", "  NS localhost.\n"]
for i in range(5000):
    n = "d%d-%x.%s" % (i, r.randrange(1 << 40), r.choice(["example", "test", "invalid"]))
    l += ["%s CNAME .\n" % n, "*.%s CNAME .\n" % n]
l.append("%s.long.example CNAME .\n" % ".".join(["a" * 60] * 3))   # nom long (limite calculée sur menaces.ianpf)
open(sys.argv[1], "w").writelines(l)
PY
n1=$(python3 -I "$DC" "$T/dc/z" "$T/dc" | wc -l); n2=$(python3 -I "$DC" "$T/dc/z" "$T/dc" | wc -l)
python3 -I - "$T/dc" <<'PY'
import glob, sys
d = sys.argv[1]
ref = sorted(l for l in open(d + "/z") if " CNAME " in l)
parts = [[l for l in open(f) if " CNAME " in l] for f in sorted(glob.glob(d + "/rpz-menaces-*.zone"))]
assert len(parts) == 16 and all(len(p) > 0 for p in parts), "16 parts non vides"
assert sorted(l for p in parts for l in p) == ref, "aucune entrée perdue ni doublée"
for p in parts:
    s = {l.split()[0] for l in p}
    assert all(x[2:] in s for x in s if x.startswith("*.")), "x et *.x dans la même part"
assert all(open(f).read().startswith("$TTL 300\n@ SOA") for f in glob.glob(d + "/rpz-menaces-*.zone")), "en-tête"
PY
v "découpage : 16 parts, union = zone d'origine (aucune perte), « x » et « *.x » ensemble, en-tête recopié" $?
[ "$n1" = 16 ] && [ "$n2" = 0 ]; v "découpage stable : 16 parts écrites, puis 0 réécrite si rien ne change" $? "n1=$n1 n2=$n2"
c=$(tr -d '\r' < "$RACINE/etc/unbound-ianpf.conf")
[ "$(grep -cE '^  name: "m[0-9]{2}\.ianpf"$' <<<"$c")" = 16 ] && ! grep -q 'name: "menaces\.ianpf"' <<<"$c" \
  && [ "$(grep -c 'zonefile: "/var/lib/ianpf/rpz-menaces-[0-9][0-9]\.zone"' <<<"$c")" = 16 ] \
  && [ "$(python3 -I "$DC" --noms | awk '{print length}' | sort -n | tail -1)" -le 13 ] \
  && grep -q 'decouper_zone' "$RACINE/bin/ianpf-unbound-conf"
v "Unbound : 16 zones mNN.ianpf (origine <= menaces.ianpf), parts refaites au démarrage" $?
echo "== essai-rpz-recharger : $ok OK, $ko échec(s)"
echo "ok=$ok ko=$ko"
[ "$ko" = 0 ]
