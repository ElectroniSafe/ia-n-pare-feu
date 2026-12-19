#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (porte) : jamais de filtrage DNS des menaces VIDE en silence (LISTES-RÉFÉRENCE,
# passage 13 bis, 10/12/2026 : zone refusée + .ok refusée -> zone minimale à 0 domaine, annoncée « dernière zone
# valide remise », plus rien de bloqué, aucun feu rouge).
#   M1-M3  bin/ianpf-dns-menaces-etat : zone minimale -> « inactif » + alerte ; deuxième passage dans l'heure : pas
#          de deuxième alerte ; zone avec des domaines -> « ok », sans alerte
#   M4     ZONE-CIBLES-RÉSEAU : commentaire accentué (cas du 10/12) -> zone ACCEPTÉE, « ok » ; zone refusée par le
#          validateur (lignes invalides au-delà du seuil de 1 %) -> « inactif »
#   M5-M6  bin/ianpf-unbound-conf : « dernière zone valide remise » et msg.dns_zone_refusee SEULEMENT si .ok a vraiment
#          été remise ; état calculé en fin de script (après le second contrôle) ; recharger le met à jour
#   M7     interface : feu ROUGE pp.dns_menaces, couleur globale rouge ; textes dans les 24 langues
#   M9-M14 PREMIERE-LISTES (19/12/2026) : premier téléchargement en cours = « attente » (2 h au plus), sans rouge ni
#          alerte ; échec, échéance ou listes déjà vues = « inactif » ; ianpf-activer-pont lance le premier téléchargement
# Licence : GPL-3.0-or-later
set -u
ICI=$(cd "$(dirname "$0")" && pwd); RACINE=${IANPF_ESSAI_RACINE:-$(dirname "$ICI")}
. "$ICI/sans-droits.sh"   # P29-ESSAIS-ROOT : jamais en root (vrais chemins de la box)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok + 1)); echo "OK    $1"; else ko=$((ko + 1)); echo "ECHEC $1 ${3:+— $3}"; fi; }
mkdir -p "$T/bin" "$T/var"
for f in ianpf-dns-menaces-etat ianpf-rpz-valider ianpf-unbound-conf ianpf-rpz-recharger; do tr -d '\r' < "$RACINE/bin/$f" > "$T/bin/$f"; done
mkdir -p "$T/agent"; tr -d '\r' < "$RACINE/agent/ianpf_variables.py" > "$T/agent/ianpf_variables.py"   # AA-M2 / p32g : le programme importe ianpf_variables (../agent)
chmod +x "$T"/bin/*
printf '#!/bin/sh\necho "ALERTE $1" >> %s/alertes\n' "$T" > "$T/alerte"; chmod +x "$T/alerte"
etat() { IANPF_LISTES_DIR=$T/var IANPF_BIN=$T/bin IANPF_AGENT_DIR=$RACINE/agent IANPF_DNS_MENACES_ALERTE=$T/alerte bash "$T/bin/ianpf-dns-menaces-etat" "$@" >/dev/null 2>&1; }
champ() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$T/var/dns-menaces.json" "$1" 2>/dev/null; }
Z=$T/var/rpz-menaces.zone
printf '$TTL 300\n@ SOA localhost. root.localhost. 1 3600 600 86400 300\n  NS localhost.\n' > "$Z"
etat; [ "$(champ etat)" = inactif ] && grep -q '^ALERTE ' "$T/alertes" 2>/dev/null
v "M1 zone minimale (0 domaine) : « inactif » + alerte" $? "$(cat "$T/var/dns-menaces.json" 2>/dev/null)"
rm -f "$T/alertes"; etat; [ "$(champ etat)" = inactif ] && [ ! -s "$T/alertes" ]; v "M2 deuxième passage dans l'heure : pas de deuxième alerte" $?
{ cat "$Z"; echo 'c2-test.banc-ianpf.example CNAME .'; echo 'mal.example CNAME .'; echo '*.mal.example CNAME .'; } > "$Z.2"; mv "$Z.2" "$Z"
rm -f "$T/alertes"; etat; [ "$(champ etat)" = ok ] && [ "$(champ domaines)" = 1 ] && [ ! -s "$T/alertes" ]
v "M3 zone avec un domaine (hors nom d'essai) : « ok », sans alerte" $? "$(cat "$T/var/dns-menaces.json")"
printf '; RÉFÉRENCE\n' >> "$Z"; rm -f "$T/alertes"; etat; [ "$(champ etat)" = ok ] && [ ! -s "$T/alertes" ]
v "M4a commentaire accentué (cas du 10/12) : zone acceptée, « ok », sans alerte" $? "$(cat "$T/var/dns-menaces.json")"
printf 'a..b.example CNAME .\nx..y.example CNAME .\n' >> "$Z"; etat; [ "$(champ etat)" = inactif ]
v "M4b zone refusée par le validateur (2 lignes invalides sur 5, > 1 %) : « inactif »" $? "$(cat "$T/var/dns-menaces.json")"
U=$(cat "$T/bin/ianpf-unbound-conf")
grep -q '\[ "\$ZONE_SECOURS" = ok \] && zone_evenement' <<<"$U" && grep -q '\[ "\$essai" = ok \] && zone_evenement; break' <<<"$U" \
  && ! grep -q '^  echo "zone des menaces refusée (ligne mal formée ou nom trop long) : dernière zone valide remise" >&2$' <<<"$U"
v "M5 ianpf-unbound-conf : « dernière zone valide remise » seulement si .ok a été remise" $?
[ "$(grep -n '^/opt/ianpf/bin/ianpf-dns-menaces-etat' <<<"$U" | cut -d: -f1)" -gt "$(grep -n 'modèle Unbound refusé par unbound-checkconf' <<<"$U" | cut -d: -f1)" ] \
  && [ "$(grep -c 'ianpf-dns-menaces-etat' "$T/bin/ianpf-rpz-recharger")" -ge 2 ]
v "M6 état calculé en fin d'ianpf-unbound-conf (après le second contrôle) et après chaque rechargement" $?
python3 - "$RACINE" "$T/var" <<'PY'
import json, os, sys, glob
r, var = sys.argv[1], sys.argv[2]
for f in glob.glob(os.path.join(r, "ui/langues/*.json")):
    if ".bak" in f: continue
    d = json.load(open(f, encoding="utf-8"))
    assert d.get("pp.dns_menaces") and "{depuis}" in d.get("msg.dns_menaces_inactif", ""), f
json.dump({"etat": "inactif", "domaines": 0}, open(os.path.join(var, "dns-menaces.json"), "w"))
src = open(os.path.join(r, "ui", "ianpf_ui.py"), encoding="utf-8").read()
try:
    sys.path.insert(0, os.path.join(r, "ui"))
    import ianpf_ui as U
except ImportError:
    assert 'lire_var("dns-menaces")' in src and '("pp.dns_menaces", {})' in src
    print("contrôle du code (interface non importable ici)"); sys.exit(0)
U.A.lire_texte = lambda nom: None
U.VAR_IANPF = var
U._CACHE.clear()
p = dict(U.pannes_protection())
assert "pp.dns_menaces" in p, p
U.services_etat = lambda: []
sy = U.synthese(evts=[], etat={"isolees": {}})
assert sy["couleur"] == "rouge", sy["couleur"]
PY
v "M7 interface : feu rouge « Filtrage DNS des menaces inactif », couleur rouge ; textes 24 langues" $?
grep -q '"dns-menaces": ("/var/lib/ianpf/dns-menaces.json"' "$RACINE/agent/ianpf_action.py"; v "M8 lecture root « dns-menaces » (liste fermée)" $?
# ---- PREMIERE-LISTES (19/12/2026) : box neuve, premier téléchargement des listes en cours = « attente » (2 h au plus),
#      ni feu rouge ni alerte ; échec, échéance dépassée ou listes déjà téléchargées une fois = « inactif » comme avant
tr -d '\r' < "$RACINE/bin/ianpf-listes-echec" > "$T/bin/ianpf-listes-echec"; chmod +x "$T/bin/ianpf-listes-echec"
printf '$TTL 300\n@ SOA localhost. root.localhost. 1 3600 600 86400 300\n  NS localhost.\nc2-test.banc-ianpf.example CNAME .\n' > "$Z"
rm -f "$T/var/dns-menaces.json" "$T/alertes" "$T/var/listes-maj"; m=$(date +%s); echo "$m" > "$T/var/listes-premiere"
etat; [ "$(champ etat)" = attente ] && [ "$(champ jusqu)" = $((m + 7200)) ] && [ ! -s "$T/alertes" ]
v "M9 box neuve, premier téléchargement demandé il y a 0 s : « attente » jusqu'à +2 h, aucune alerte" $? "$(cat "$T/var/dns-menaces.json")"
echo $((m - 7300)) > "$T/var/listes-premiere"; rm -f "$T/var/dns-menaces.json" "$T/alertes"
etat; [ "$(champ etat)" = inactif ] && grep -q '^ALERTE ' "$T/alertes" 2>/dev/null
v "M10 demandé il y a plus de 2 h, toujours aucune liste : « inactif » + alerte" $? "$(cat "$T/var/dns-menaces.json")"
echo "$m" > "$T/var/listes-premiere"; date -Is > "$T/var/listes-maj"; rm -f "$T/var/dns-menaces.json" "$T/alertes"
etat; [ "$(champ etat)" = inactif ] && grep -q '^ALERTE ' "$T/alertes" 2>/dev/null
v "M11 listes déjà téléchargées une fois (listes-maj) puis zone vide : « inactif » + alerte, jamais « attente »" $?
rm -f "$T/var/listes-maj" "$T/var/dns-menaces.json" "$T/alertes"; echo "$m" > "$T/var/listes-premiere"; etat
SERVICE_RESULT=exit-code EXIT_CODE=exited EXIT_STATUS=1 IANPF_LISTES_DIR=$T/var IANPF_BIN=$T/bin IANPF_AGENT_DIR=$RACINE/agent \
  IANPF_LISTES_ECHEC_ETAT=$T/var/listes-echec.json IANPF_LISTES_ECHEC_ALERTE=$T/alerte IANPF_DNS_MENACES_ALERTE=$T/alerte \
  bash "$T/bin/ianpf-listes-echec" >/dev/null 2>&1
[ ! -e "$T/var/listes-premiere" ] && [ "$(champ etat)" = inactif ] && [ "$(grep -c '^ALERTE ' "$T/alertes" 2>/dev/null)" -ge 2 ]
v "M12 premier téléchargement en échec : fin de l'attente, « inactif » tout de suite + alertes (DNS et listes)" $? "$(cat "$T/var/dns-menaces.json"; cat "$T/alertes" 2>/dev/null)"
python3 - "$RACINE" "$T/var" <<'PY'
import json, os, sys, time
r, var = sys.argv[1], sys.argv[2]
src = open(os.path.join(r, "ui", "ianpf_ui.py"), encoding="utf-8").read()
try:
    sys.path.insert(0, os.path.join(r, "ui"))
    import ianpf_ui as U
except ImportError:
    assert 'dm.get("etat") == "attente"' in src and 'time.time() > dm["jusqu"]' in src
    print("contrôle du code (interface non importable ici)"); sys.exit(0)
U.A.lire_texte = lambda nom: None
U.VAR_IANPF = var
f = os.path.join(var, "dns-menaces.json")
json.dump({"etat": "attente", "domaines": 0, "jusqu": int(time.time()) + 3600}, open(f, "w"))
U._CACHE.clear(); assert "pp.dns_menaces" not in dict(U.pannes_protection()), "attente en cours : rouge"
json.dump({"etat": "attente", "domaines": 0, "jusqu": int(time.time()) - 1}, open(f, "w"))
U._CACHE.clear(); assert "pp.dns_menaces" in dict(U.pannes_protection()), "attente dépassée : pas de rouge"
PY
v "M13 interface : « attente » en cours = pas de feu rouge ; échéance dépassée = feu rouge" $?
P=$(tr -d '\r' < "$RACINE/bin/ianpf-activer-pont"); I=$(tr -d '\r' < "$RACINE/install.sh")
lp=$(grep -n 'date +%s > /var/lib/ianpf/listes-premiere' <<<"$P" | head -1 | cut -d: -f1)
lb=$(grep -n "for s in \$(systemctl list-unit-files 'ianpf-\*' --state=enabled" <<<"$P" | head -1 | cut -d: -f1)
ll=$(grep -n 'systemctl start --no-block ianpf-listes.service' <<<"$P" | head -1 | cut -d: -f1)
li=$(grep -n 'date +%s > /var/lib/ianpf/listes-premiere' <<<"$I" | head -1 | cut -d: -f1)
lo=$(grep -n '^for s in \$LISTE; do' <<<"$I" | head -1 | cut -d: -f1)
[ -n "$lp" ] && [ -n "$lb" ] && [ -n "$ll" ] && [ "$lp" -lt "$lb" ] && [ "$ll" -gt "$lb" ] && [ -n "$li" ] && [ -n "$lo" ] && [ "$li" -lt "$lo" ] \
  && grep -q '\[ "\$MODE" != banc \] && \[ ! -s /var/lib/ianpf/listes-maj \]' <<<"$I"
v "M14 activer-pont : marque avant la relance d'Unbound, premier téléchargement lancé après ; install.sh : marque avant la boucle, jamais au banc" $? "lp=$lp lb=$lb ll=$ll li=$li lo=$lo"
echo "Bilan : $ok réussis, $ko échoués."
[ "$ko" = 0 ]
