#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (porte) : mise à jour des listes TUÉE en pleine écriture (LISTES-MÉMOIRE, 10/12/2026).
# Règle : si ianpf-listes est tuée (manque de mémoire / MemoryMax, SIGKILL…), la box GARDE ses listes précédentes
# (fichier de zone de même empreinte ET zone servie par Unbound = l'ancienne, nom bloqué toujours bloqué), aucun
# fichier à moitié écrit ne reste, et l'alerte msg.listes_echec part avec sa cause, au plus une fois par heure.
# Unbound est simulé : « unbound-control auth_zone_reload » copie la zone posée dans la zone SERVIE (et peut bloquer
# pour qu'on tue au bon moment) ; la question DNS d'essai répond « bloqué » si le nom est dans la zone servie.
#   E1-E4  SIGKILL pendant l'ÉCRITURE de la zone candidate (ianpf-listes complet, 127 450 noms, faux téléchargements)
#   E5-E9  SIGKILL pendant le RECHARGEMENT à chaud (nouvelle zone posée, Unbound pas encore rechargé)
#   E10-E12 dépassement de MemoryMax simulé (SERVICE_RESULT=oom-kill) : cause « memoire », mêmes garanties
#   E13    deuxième interruption dans l'heure : pas de deuxième alerte ; E14 mise à jour réussie : rien
# Licence : GPL-3.0-or-later
set -u
ICI=$(cd "$(dirname "$0")" && pwd); RACINE=${IANPF_ESSAI_RACINE:-$(dirname "$ICI")}
. "$ICI/sans-droits.sh"   # P29-ESSAIS-ROOT : jamais en root (vrais chemins de la box)
T=$(mktemp -d); trap '[ -s "$T/sid" ] && pkill -9 -s "$(cat "$T/sid")" 2>/dev/null; rm -rf "$T"' EXIT
ok=0; ko=0
v() { if [ "$2" = 0 ]; then ok=$((ok + 1)); echo "OK    $1"; else ko=$((ko + 1)); echo "ECHEC $1 ${3:+— $3}"; fi; }
S=$T/s; mkdir -p "$S" "$T/fx" "$T/fb" "$T/var"
for d in bin agent; do mkdir -p "$S/$d"; for f in "$RACINE/$d"/*; do case $f in *.bak_*) ;; *) [ -f "$f" ] && tr -d '\r' < "$f" > "$S/$d/$(basename "$f")" ;; esac; done; done
chmod +x "$S"/bin/*
V=$T/var; Z=$V/rpz-menaces.zone
entete() { printf '%s\n' '$TTL 300' '@ SOA localhost. root.localhost. 1 3600 600 86400 300' '  NS localhost.' '; essai de bout en bout (banc)' \
  'c2-test.banc-ianpf.example CNAME .' '*.c2-test.banc-ianpf.example CNAME .'; }
# ancienne zone de taille comparable (sinon ianpf-listes refuse une variation brutale et ne pose rien)
{ entete; awk 'BEGIN{for(i=1;i<=100000;i++) printf "ancien%d.menace-banc.example CNAME .\n", i}'; } > "$T/z0"
awk 'BEGIN{for(i=1;i<=127450;i++) printf "m%06d.menace-banc.example\n", i}' > "$T/fx/tif"
printf '1.2.3.%d\n' $(seq 1 200) > "$T/fx/feodo"; echo '{"cidr":"5.6.0.0/16"}' > "$T/fx/drop"
cat > "$T/fb/curl" <<X
#!/bin/bash
o=; u=; while [ \$# -gt 0 ]; do case \$1 in -o) o=\$2; shift ;; https://*) u=\$1 ;; esac; shift; done
case \$u in *tif*) cp $T/fx/tif "\$o" ;; *feodo*) cp $T/fx/feodo "\$o" ;; *drop*) cp $T/fx/drop "\$o" ;; *) exit 22 ;; esac
X
printf '#!/bin/sh\npython3 -c "import json,sys\nfor l in open(sys.argv[-1]):\n  print(json.loads(l)[\\"cidr\\"])" "$@"\n' > "$T/fb/jq"
printf '#!/bin/sh\nexit 0\n' > "$T/fb/systemctl"
# install lent (écriture « en pleine écriture ») pour la zone candidate seulement : moitié écrite, puis attente
cat > "$T/fb/install" <<X
#!/bin/bash
dst=\${@: -1}; src=\${@: -2:1}
case \$dst in *.candidate.tmp) [ -f $T/install-lent ] && { head -c 300000 "\$src" > "\$dst"; touch $T/en-ecriture; sleep 60; } ;; esac
exec /usr/bin/install "\$@"
X
# faux unbound-control : zone posée -> zone servie ; bloque si $T/reload-lent existe
cat > "$T/fb/unbound-control" <<X
#!/bin/bash
[ -f $T/reload-lent ] && { touch $T/en-rechargement; sleep 60; }
cp -f $Z $T/servie && echo ok
X
cat > "$T/fb/essai-dns" <<X
#!/bin/bash
grep -q "^\$1 CNAME \.\$\|^\*\.\${1#*.} CNAME \.\$" $T/servie
X
printf '#!/bin/sh\necho "ALERTE $1 $2" >> %s/alertes\n' "$T" > "$T/fb/alerte"
chmod +x "$T"/fb/*
avec_env() { ( export PATH="$T/fb:$PATH" IANPF_LISTES_DIR=$V IANPF_SIGNATURES_ETAT=$V/etat.json IANPF_BIN=$S/bin IANPF_AGENT_DIR=$S/agent \
  IANPF_CHECKCONF=/nonexistent IANPF_CONF=/dev/null UNBOUND_CONTROLE=$T/fb/unbound-control IANPF_RPZ_ESSAI=$T/fb/essai-dns IANPF_RPZ_DELAI=2 \
  IANPF_LISTES_ECHEC_ALERTE=$T/fb/alerte IANPF_LISTES_ECHEC_ETAT=$V/listes-echec.json; "$@" ); }
remettre() { rm -f "$V"/* "$T"/en-* "$T"/*-lent "$T/sid"; cp "$T/z0" "$Z"; cp "$T/z0" "$Z.ok"; cp "$T/z0" "$T/servie"; }
lancer_tuer() {   # <fichier-signal> : ianpf-listes lancée (session à part), tuée par SIGKILL (toute la session) au signal
  avec_env setsid bash -c 'echo $$ > "$1"; exec bash "$2"' _ "$T/sid" "$S/bin/ianpf-listes" > "$T/sortie" 2>&1 & local p=$!
  local i; for i in $(seq 1 600); do [ -f "$1" ] && break; sleep 0.1; done
  [ -f "$1" ]; local vu=$?
  [ -s "$T/sid" ] && pkill -9 -s "$(cat "$T/sid")"; wait $p 2>/dev/null; return $vu
}
echec() { SERVICE_RESULT=$1 EXIT_CODE=killed EXIT_STATUS=$2 avec_env bash "$S/bin/ianpf-listes-echec" > "$T/echec.txt" 2>&1; }
h0=$(sha256sum < "$T/z0")
garanties() {   # <préfixe> <cause attendue>
  [ "$(sha256sum < "$Z")" = "$h0" ]; v "$1 fichier de zone : MÊME empreinte qu'avant la mise à jour" $?
  [ "$(sha256sum < "$T/servie")" = "$h0" ] && "$T/fb/essai-dns" ancien7.menace-banc.example && ! "$T/fb/essai-dns" m000007.menace-banc.example
  v "$1 zone SERVIE = l'ancienne (nom bloqué avant : toujours bloqué ; nom de la mise à jour tuée : non)" $?
  [ -z "$(ls "$V" | grep -E '\.(candidate|tmp|pose|avant|restaurer|nouvelle)$')" ]; v "$1 aucun fichier à moitié écrit ou intermédiaire" $? "$(ls "$V" | tr '\n' ' ')"
  grep -q "^ALERTE $2 " "$T/alertes" 2>/dev/null; v "$1 alerte msg.listes_echec, cause « $2 »" $? "$(cat "$T/alertes" 2>/dev/null) $(cat "$T/echec.txt")"
}
# --- E1-E4 : tuée pendant l'écriture de la candidate
remettre; touch "$T/install-lent"
lancer_tuer "$T/en-ecriture"; v "E0 ianpf-listes tuée PENDANT l'écriture de la zone candidate" $?
echec signal KILL; garanties E1-E4 arret
# --- E5-E9 : tuée pendant le rechargement à chaud (nouvelle zone posée, Unbound pas rechargé)
remettre; rm -f "$T/alertes"; touch "$T/reload-lent"
lancer_tuer "$T/en-rechargement"; v "E5 ianpf-listes tuée PENDANT le rechargement à chaud" $?
[ "$(sha256sum < "$Z")" != "$h0" ] && [ -s "$Z.avant" ]; v "E6 (situation) nouvelle zone posée, ancienne gardée de côté ENTIÈRE (.avant)" $?
rm -f "$T/reload-lent"; echec signal KILL; garanties E7-E9 arret
# --- E10-E12 : dépassement de MemoryMax simulé (oom-kill)
remettre; rm -f "$T/alertes"; touch "$T/reload-lent"
lancer_tuer "$T/en-rechargement" >/dev/null; rm -f "$T/reload-lent"; echec oom-kill KILL; garanties E10-E12 memoire
# --- E13 : deuxième interruption dans l'heure : pas de deuxième alerte (état gardé)
rm -f "$T/alertes"; echec oom-kill KILL
[ ! -s "$T/alertes" ] && grep -q "moins d'une heure" "$T/echec.txt"; v "E13 deuxième interruption dans l'heure : pas de deuxième alerte" $? "$(cat "$T/echec.txt")"
# --- E14 : réussite : rien
rm -f "$T/alertes"; cp "$Z" "$T/z-avant-succes"; echec success 0
[ ! -s "$T/alertes" ] && cmp -s "$Z" "$T/z-avant-succes"; v "E14 mise à jour réussie : ni alerte ni changement" $?
# --- unité : MemoryMax, OOMPolicy=stop, ExecStopPost, priorité basse
u=$(tr -d '\r' < "$RACINE/install.sh" | awk '/cat > \$UNITS\/ianpf-listes.service/{f=1} f{print} f&&/^EOF/{exit}')
grep -q '^MemoryMax=\${IANPF_LISTES_MEMOIRE_MAX:-1100M}$' <<<"$u" && grep -qx 'OOMPolicy=stop' <<<"$u" && grep -qx 'ExecStopPost=/opt/ianpf/bin/ianpf-listes-echec' <<<"$u" \
  && grep -qx 'Nice=10' <<<"$u" && grep -qx 'IOSchedulingClass=idle' <<<"$u"
v "E15 unité ianpf-listes : MemoryMax (filet), OOMPolicy=stop, ExecStopPost=ianpf-listes-echec, priorité basse" $?
echo "Bilan : $ok réussis, $ko échoués."
[ "$ko" = 0 ]
