#!/bin/bash
# Essai local (sans banc, compte sans droits) des correctifs MAJ-3/4/6/9/11 de la revue de code (09/12/2026) sur la
# chaîne de vérification de bin/ianpf-maj : liste de révocation normalisée et fermée, copie privée par un seul
# open borné, plancher qui échoue fermé, variables d'essai ignorées par root hors banc. Clés jetables, tout dans $T.
# Usage : bash banc/essai-maj-chaine.sh      (Linux ou WSL ; openssl, python3, unshare facultatif)
# Licence : GPL-3.0-or-later
set -u
SRC=$(cd "$(dirname "$0")/.." && pwd)
# compte SANS droits exigé (sous root, les variables d'essai sont ignorées hors banc : c'est le correctif MAJ-9)
# 16/12 : MAJ-9 joué en VRAI root AVANT de quitter les droits (sur Ubuntu 26.04, « unshare -r » est refusé à
# un compte sans droits : le cas était toujours sauté). Espace de montage jetable, /etc recouvert d'une couche
# jetable (overlay) : hors banc = /etc/ianpf absent ; témoin = ianpf.conf MODE=banc posé par root. Rien n'est écrit
# dans le vrai /etc.
if [ "$(id -u)" = 0 ] && [ -z "${MAJ9_ROOT:-}" ]; then
  _m=$(mktemp -d); mkdir -p "$_m/haut" "$_m/travail"
  _maj9() {   # <banc|hors> -> sortie d'erreur de « ianpf-maj verifier » avec IANPF_MAJ_CLE posée, en root
    IANPF_MAJ_CLE=/nonexistent/cle.pem unshare -m sh -c '
      mount -t overlay overlay -o lowerdir=/etc,upperdir="$2/haut",workdir="$2/travail" /etc || exit 99
      rm -rf /etc/ianpf
      if [ "$3" = banc ]; then mkdir -p /etc/ianpf && printf "MODE=banc\n" > /etc/ianpf/ianpf.conf; fi
      exec bash "$1" verifier /dev/null /dev/null' x "$SRC/bin/ianpf-maj" "$_m" "$1" 2>&1
    rm -rf "$_m/haut" "$_m/travail"; mkdir -p "$_m/haut" "$_m/travail"; }
  _h=$(_maj9 hors); _b=$(_maj9 banc); rm -rf "$_m"
  MAJ9_ROOT="hors=$(grep -q 'ignorées hors banc' <<<"$_h" && echo ok || echo ko);banc=$(grep -q 'ignorées hors banc' <<<"$_b" && echo ko || echo ok)"
  export MAJ9_ROOT
fi
# P31-ORPHELINS (16/12/2026) : le compte sans droits (65534) ne lit pas forcément les sources (ex. dossier personnel du compte du banc en 750,
# porte de construction) : root en fait d'abord une copie lisible, jetable, et y joue l'essai.
if [ "$(id -u)" = 0 ]; then
  _c=$(mktemp -d); chmod 755 "$_c"
  tar -C "$SRC" --exclude=.git --exclude='*.bak_*' -cf - . | tar -C "$_c" -xf - && chmod -R a+rX "$_c" || { echo "copie lisible des sources impossible"; rm -rf "$_c"; exit 1; }
  # Après 7c1c364 : sur un hôte où le pare-feu est INSTALLÉ (serveur-1), la chaîne jouait les contrôles de la porte
  # contre la vraie box (/etc/ianpf, /var/lib/ianpf…) : apercu-interface refusait (garde « vraie box »), essai-cles-brutes
  # tombait. Même isolement que la porte de construction : espace de montage privé, dossiers de la box masqués par des
  # tmpfs vides (rien de l'hôte n'est lu ni écrit ; la garde du produit reste entière). Pas d'isolement = pas d'essai.
  _iso=""
  for _d in /etc/ianpf /opt/ianpf /var/lib/ianpf /var/log/ianpf /run/ianpf /var/lib/ianpf-adapter /var/lib/ianpf-restauration; do
    [ -d "$_d" ] && _iso="$_iso $_d"
  done
  # p32n1 (batterie du 17/12) : la batterie lance la chaîne sous « unshare -n » (espace réseau neuf : lo ÉTEINTE) ;
  # nobody ne peut plus l'allumer, et chaque essai à faux serveur sur 127.0.0.1 tombait (« injoignable ») : lo est
  # allumée ICI, en root, avant de quitter les droits
  ip link set lo up 2>/dev/null
  unshare -m --propagation private sh -c 'for d in $1; do mount -t tmpfs -o mode=755 essai-chaine "$d" || exit 98; done
    shift; exec "$@"' x "$_iso" \
    setpriv --reuid=65534 --regid=65534 --clear-groups env HOME=/tmp MAJ9_ROOT="${MAJ9_ROOT:-}" bash "$_c/banc/essai-maj-chaine.sh" "$@"; _r=$?
  [ $_r = 98 ] && echo "isolement des dossiers de la box impossible (unshare -m / tmpfs) : essai NON joué (= échec)"
  rm -rf "$_c"; exit $_r
fi
# compte sans droits lancé DIRECTEMENT sur une box installée : pas d'isolement possible -> refus nommé, jamais un vert
if [ -L /etc/ianpf ] || { [ -e /etc/ianpf ] && { [ ! -d /etc/ianpf ] || [ -n "$(ls -A /etc/ianpf 2>/dev/null)" ]; }; }; then
  echo "box installée sur cet hôte (/etc/ianpf non vide) : lancer en root (la chaîne s'isole) ; essai NON joué (= échec)"
  exit 1
fi
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ok=0; ko=0
bon() { ok=$((ok+1)); echo "OK   $1"; }
mauvais() { ko=$((ko+1)); echo "ECHEC $1"; [ -f "$T/sortie" ] && sed 's/^/     /' "$T/sortie" | head -5; }
attendu() {   # <nom> <ok|refus> <motif facultatif dans la sortie> -- commande…
  local nom=$1 att=$2 motif=$3; shift 4; local rc=0
  timeout 30 "$@" >"$T/sortie" 2>&1 || rc=$?
  if [ $rc = 124 ]; then mauvais "$nom (bloqué : délai dépassé)"; return; fi
  if { [ "$att" = ok ] && [ $rc = 0 ]; } || { [ "$att" = refus ] && [ $rc != 0 ]; }; then
    if [ -z "$motif" ] || grep -q -- "$motif" "$T/sortie"; then bon "$nom"; else mauvais "$nom (motif « $motif » absent)"; fi
  else mauvais "$nom (rc=$rc)"; fi; }

# copie des sources autorisées, sans sauvegardes ni caches, fins de ligne Unix
mkdir -p "$T/src"
# porte du 17/12 : + assistance/ (code du SERVEUR d'assistance : bastion, paiement). Il n'est PAS livré dans l'archive
# de la box (DOSSIERS de construire-version.sh, voulu : il tourne chez l'éditeur), mais la porte joue ses essais
# (essai-assistance-minimisation, essai-mistral-bastion) : sans lui, la porte de cette copie refusait à tort
for d in bin agent ui banc regles etc outils docs postes assistance; do cp -r "$SRC/$d" "$T/src/"; done   # 16/12/2026 : postes/ (agent Windows, revue de sécurité)
cp "$SRC/LICENCE" "$SRC/COPYING" "$SRC/install.sh" "$SRC/README.md" "$SRC/README.en.md" "$T/src/"   # 16/12/2026 : README (revue de sécurité)
find "$T/src" \( -name '*.bak*' -o -name __pycache__ -o -name '*.pyc' \) -prune -exec rm -rf {} + 2>/dev/null
find "$T/src" -type f \( -name '*.sh' -o -path '*/bin/*' \) -exec sed -i 's/\r$//' {} +
MAJ=$T/src/bin/ianpf-maj
export SOURCE_DATE_EPOCH=1767225600
openssl genpkey -algorithm ED25519 -out "$T/a.pem" 2>/dev/null; openssl pkey -in "$T/a.pem" -pubout -out "$T/a.pub"
openssl genpkey -algorithm ED25519 -out "$T/b.pem" 2>/dev/null; openssl pkey -in "$T/b.pem" -pubout -out "$T/b.pub"
mkdir -p "$T/out"
echo 9.9.9 > "$T/src/VERSION"; echo MODE=banc > "$T/conf-construction"   # clé d'essai non chiffrée : MODE=banc exigé
if ! IANPF_CONF="$T/conf-construction" bash "$T/src/outils/construire-version.sh" 9.9.9 "$T/a.pem" "$T/out" --cle-essai >"$T/construction.log" 2>&1; then
  echo "construction impossible :"; cat "$T/construction.log"; exit 1; fi
A=$(ls "$T"/out/ianpf-9.9.9.tar.gz); S=$A.sig
tar -tzf "$A" | grep -q '/docs/integration/' && mauvais "MAJ-12 : notes internes docs/integration livrées" || bon "MAJ-12 : docs/integration absent de l'archive"
tar -tzf "$A" | grep -qx 'ianpf-9.9.9/install.sh' && bon "MAJ-1 : install.sh est dans l'archive signée" || mauvais "MAJ-1 : install.sh absent de l'archive"
export IANPF_MAJ_CLE=$T/a.pub IANPF_MAJ_CLE_SECOURS=$T/absente.pub IANPF_MAJ_REVOQUEES=$T/revoquees.txt
E=$(openssl pkey -pubin -in "$T/a.pub" -outform DER | sha256sum | cut -c1-64)

# mode banc dans le paquet : modèle en production, install.sh sans argument refusé, DNSSEC levée seulement au banc
tar -xzf "$A" -C "$T" "ianpf-9.9.9/etc-modeles/ianpf.conf" "ianpf-9.9.9/install.sh" "ianpf-9.9.9/bin/ianpf-unbound-conf" 2>/dev/null
grep -q '^MODE=production$' "$T/ianpf-9.9.9/etc-modeles/ianpf.conf" && ! grep -q '^MODE=banc' "$T/ianpf-9.9.9/etc-modeles/ianpf.conf" \
  && bon "paquet : modèle ianpf.conf en MODE=production" || mauvais "paquet : MODE=banc dans le modèle livré"
attendu "paquet : install.sh sans argument refusé (jamais banc par défaut)" refus "Usage" -- bash "$T/ianpf-9.9.9/install.sh"
# ianpf-unbound-conf, bloc du faux DNS joué seul : hors banc, rien ; au banc avec faux DNS, DNSSEC levée
BLOC=$(awk '/^FAUX_DNS=/{g=1} g{print} g&&/^fi$/{n++; if(n==2) exit}' "$T/ianpf-9.9.9/bin/ianpf-unbound-conf")
mkdir -p "$T/ub"; echo 198.51.100.35 > "$T/ub/faux"
for m in production banc; do
  printf 'server:\n  verbosity: 1\n  auto-trust-anchor-file: "/var/lib/unbound/root.key"\nforward-zone:\n  name: "."\n  forward-addr: 9.9.9.9\n' > "$T/ub/unbound.conf.tmp"
  ( MODE=$m IANPF_FAUX_DNS=$T/ub/faux; eval "$(printf '%s' "$BLOC" | sed "s#/etc/ianpf/#$T/ub/#g")" ) 2>/dev/null
  cp "$T/ub/unbound.conf.tmp" "$T/ub/resultat-$m"
done
! grep -q domain-insecure "$T/ub/resultat-production" && grep -q '9.9.9.9' "$T/ub/resultat-production" \
  && grep -q '^  auto-trust-anchor-file:' "$T/ub/resultat-production" \
  && bon "ianpf-unbound-conf : MODE=production + faux DNS présent -> DNSSEC gardée, résolveurs normaux" \
  || mauvais "ianpf-unbound-conf : levée DNSSEC active hors banc"
# 09/12/2026 : « domain-insecure "." » + ancre de la racine = refus d'unbound-checkconf 1.24 -> l'ancre est retirée
! grep -qE '^[[:space:]]*(domain-insecure|auto-trust-anchor-file):' "$T/ub/resultat-banc" \
  && grep -q 'forward-addr: 198.51.100.35' "$T/ub/resultat-banc" && ! grep -q 'forward-addr: 9.9.9.9' "$T/ub/resultat-banc" \
  && bon "ianpf-unbound-conf : MODE=banc + faux DNS -> faux DNS seul (témoin)" || mauvais "ianpf-unbound-conf : bloc banc inopérant (témoin)"
# construction refusée si un modèle remet MODE=banc
cp -r "$T/src" "$T/src-banc"; sed -i 's/^MODE=production.*/MODE=banc/' "$T/src-banc/etc/ianpf.conf"; mkdir -p "$T/out-banc"
attendu "construction : MODE=banc dans un modèle -> refus" refus "MODE=banc dans un modèle" -- \
  env IANPF_CONF="$T/conf-construction" bash "$T/src-banc/outils/construire-version.sh" 9.9.9 "$T/a.pem" "$T/out-banc" --cle-essai

attendu "archive saine, pas de liste"             ok    "OK : version 9.9.9" -- bash "$MAJ" verifier "$A" "$S"
printf 'SHA256:%s\n' "$E" > "$T/revoquees.txt"
attendu "MAJ-3 clé révoquée, forme propre"         refus "signature invalide" -- bash "$MAJ" verifier "$A" "$S"
printf 'SHA256:%s\r\n' "$E" > "$T/revoquees.txt"
attendu "MAJ-3 fin de ligne CRLF"                  refus "signature invalide" -- bash "$MAJ" verifier "$A" "$S"
printf 'SHA256:%s  \n' "$E" > "$T/revoquees.txt"
attendu "MAJ-3 espaces finales"                    refus "signature invalide" -- bash "$MAJ" verifier "$A" "$S"
printf 'sha256:%s\n' "${E^^}" > "$T/revoquees.txt"
attendu "MAJ-3 majuscules / minuscules"            refus "signature invalide" -- bash "$MAJ" verifier "$A" "$S"
printf '# liste officielle\n\nSHA256:%s   # clé volée le 01/01\n' "$E" > "$T/revoquees.txt"
attendu "MAJ-3 commentaires et lignes vides"       refus "signature invalide" -- bash "$MAJ" verifier "$A" "$S"
printf 'SHA256:%s\nn importe quoi\n' "$(printf '%064d' 0)" > "$T/revoquees.txt"
attendu "MAJ-3 ligne illisible = échec FERMÉ"      refus "ligne 2 illisible" -- bash "$MAJ" verifier "$A" "$S"
printf 'SHA256:%s\n' "$(openssl pkey -pubin -in "$T/b.pub" -outform DER | sha256sum | cut -c1-64)" > "$T/revoquees.txt"
attendu "MAJ-3 autre clé révoquée : archive acceptée" ok "OK : version 9.9.9" -- bash "$MAJ" verifier "$A" "$S"
rm -f "$T/revoquees.txt"; mkfifo "$T/revoquees.txt"
attendu "MAJ-3 liste = tube nommé : refus sans blocage" refus "illisible" -- bash "$MAJ" verifier "$A" "$S"
rm -f "$T/revoquees.txt"
# MAJ-4 : copie privée par un seul open borné
mkfifo "$T/tube.tar.gz"
attendu "MAJ-4 archive = tube nommé : refus sans blocage" refus "introuvable ou lien" -- bash "$MAJ" verifier "$T/tube.tar.gz" "$S"
ln -s "$A" "$T/lien.tar.gz"
attendu "MAJ-4 archive = lien symbolique : refus"  refus "lien" -- bash "$MAJ" verifier "$T/lien.tar.gz" "$S"
attendu "MAJ-4 copier-sur sur un tube : refus immédiat" refus "" -- bash -c "sed -n '/^py() {/,/^}/p' '$MAJ' > '$T/py.sh'; PY=python3; . '$T/py.sh'; py copier-sur '$T/tube.tar.gz' '$T/copie' 100"
cp "$A" "$T/b.tar.gz"; printf 'x' >> "$T/b.tar.gz"
attendu "archive modifiée d'un octet : refus"      refus "signature invalide" -- bash "$MAJ" verifier "$T/b.tar.gz" "$S"
grep -q "grep -cE '\^ianpf-\[0-9\]" "$MAJ" && bon "MAJ-4 dépôt : seuls les noms de version valides comptent" || mauvais "MAJ-4 place_depot"
# MAJ-6 : la comparaison doit PROUVER > ou =
[ "$(bash "$MAJ" comparer 9.9.9 9.9.10)" = "<" ] && bon "MAJ-6 comparer 9.9.9 < 9.9.10" || mauvais "MAJ-6 comparer"
r=$(bash "$MAJ" comparer 9.9.9 pas-une-version 2>/dev/null) || true
[ -z "$r" ] && bon "MAJ-6 comparaison impossible : sortie vide" || mauvais "MAJ-6 comparaison invalide ($r)"
[[ $r =~ ^[\>=]$ ]] && mauvais "MAJ-6 une sortie vide serait acceptée" || bon "MAJ-6 sortie vide = refus (motif fermé ^[>=]$)"
grep -q 'comparer "$v" "$pl" 2>/dev/null || true) =~ ^\[\\>=\]\$' "$MAJ" && bon "MAJ-6 cmd_installer utilise le motif fermé" || mauvais "MAJ-6 motif fermé absent de cmd_installer"
grep -q 'refus "état des mises à jour illisible et pas de seconde copie' "$MAJ" && grep -q 'py ecrire-atomique "$PLANCHER2"' "$MAJ" \
  && bon "MAJ-6 état illisible sans seconde copie = refus ; plancher écrit aux deux endroits" || mauvais "MAJ-6 seconde copie"
# MAJ-11 : nettoyage du dossier temporaire de « cle » même après un refus
grep -q "local o=\$1 sg=\$2 neuve=\${3:-} w; TRAV=\$(mktemp -d); trap 'rm -rf \"\$TRAV\"' EXIT; w=\$TRAV" "$MAJ" && ! grep -q "trap 'rm -rf \"\$w\"' RETURN" "$MAJ" \
  && bon "MAJ-11 cmd_cle : trap EXIT (plus de RETURN) sur une variable globale" || mauvais "MAJ-11 trap"
# 09/12/2026 (preuve-maj P14/P16) : « cle » joué pour de vrai. Un ordre ACCEPTÉ doit rendre 0 (le piège EXIT sur une
# variable « local » sortie de portée échouait sous set -u : code 1, dossier temporaire laissé). Faux root (unshare -rm),
# /etc/ianpf remplacé par un dossier d'essai en MODE=banc (variables d'essai prises), /run et /opt vides : rien du
# système n'est lu ni écrit.
if [ -d /etc/ianpf ] && unshare -rm true 2>/dev/null; then
  mkdir -p "$T/k/etc" "$T/k/tmp"; printf 'MODE=banc\n' > "$T/k/etc/ianpf.conf"
  openssl genpkey -algorithm ED25519 -out "$T/k/s.pem" 2>/dev/null; openssl pkey -in "$T/k/s.pem" -pubout -out "$T/k/s.pub"
  openssl genpkey -algorithm ED25519 -out "$T/k/c.pem" 2>/dev/null; openssl pkey -in "$T/k/c.pem" -pubout -out "$T/k/c.pub"
  cp "$T/a.pub" "$T/k/principale.pub"
  emp() { echo "SHA256:$(openssl pkey -pubin -in "$1" -outform DER 2>/dev/null | sha256sum | cut -c1-64)"; }
  ordre() { printf '%s\n' "$1" > "$2"; openssl pkeyutl -sign -inkey "$T/k/s.pem" -rawin -in "$2" -out "$2.sig" 2>/dev/null; }
  cat > "$T/k/cle.sh" <<EOF
#!/bin/bash
mount --bind "$T/k/etc" /etc/ianpf && mount -t tmpfs none /run && mount -t tmpfs none /opt || exit 99
IANPF_MAJ_CLE="$T/k/principale.pub" IANPF_MAJ_CLE_SECOURS="$T/k/s.pub" IANPF_MAJ_REVOQUEES="$T/k/revoquees.txt" \\
  TMPDIR="$T/k/tmp" exec bash "$MAJ" cle "\$@"
EOF
  ordre "IANPF-REVOQUER $(emp "$T/a.pub")" "$T/k/o1"
  attendu "MAJ P14 : ordre de révocation signé par la clé de secours -> code 0" ok "clé révoquée" -- unshare -rm bash "$T/k/cle.sh" "$T/k/o1" "$T/k/o1.sig"
  grep -qxF "$(emp "$T/a.pub")" "$T/k/revoquees.txt" 2>/dev/null && bon "MAJ P14 : empreinte inscrite dans la liste de révocation" \
    || mauvais "MAJ P14 : empreinte absente de la liste"
  ordre "IANPF-NOUVELLE-CLE $(emp "$T/k/c.pub")" "$T/k/o2"
  attendu "MAJ P16 : nouvelle clé principale sur ordre de la clé de secours -> code 0" ok "nouvelle clé principale" -- unshare -rm bash "$T/k/cle.sh" "$T/k/o2" "$T/k/o2.sig" "$T/k/c.pub"
  [ "$(emp "$T/k/principale.pub")" = "$(emp "$T/k/c.pub")" ] && bon "MAJ P16 : clé principale remplacée" || mauvais "MAJ P16 : clé principale non remplacée"
  [ -z "$(ls -A "$T/k/tmp")" ] && bon "MAJ-11 : dossier temporaire de « cle » effacé après un ordre accepté" \
    || mauvais "MAJ-11 : dossier temporaire laissé ($(ls "$T/k/tmp" | head -3 | tr '\n' ' '))"
  openssl pkeyutl -sign -inkey "$T/b.pem" -rawin -in "$T/k/o1" -out "$T/k/o1.sigb" 2>/dev/null
  attendu "MAJ P13 : ordre signé par une autre clé refusé" refus "non signé par la clé de secours" -- unshare -rm bash "$T/k/cle.sh" "$T/k/o1" "$T/k/o1.sigb"
else echo "(MAJ P14/P16 : unshare -rm indisponible ici ; joués en VRAI root par preuve-maj, lignes P14 et P16 de la batterie)"; fi
# MAJ-9 : root hors banc ignore les chemins de remplacement (faux root via unshare ; pas de /etc/ianpf/ianpf.conf banc ici)
if unshare -r true 2>/dev/null && ! grep -qE '^MODE=["'\'']?banc' /etc/ianpf/ianpf.conf 2>/dev/null; then
  attendu "MAJ-9 root hors banc : IANPF_MAJ_* ignorées" refus "ignorées hors banc" -- unshare -r bash "$MAJ" verifier "$A" "$S"
elif [ -n "${MAJ9_ROOT:-}" ]; then   # 16/12/2026 : joué en vrai root avant la perte des droits (voir en tête)
  [[ $MAJ9_ROOT == *hors=ok* ]] && bon "MAJ-9 root hors banc (vrai root, /etc/ianpf absent) : IANPF_MAJ_* ignorées" \
    || mauvais "MAJ-9 root hors banc : variables d'essai PRISES par root ($MAJ9_ROOT)"
  [[ $MAJ9_ROOT == *banc=ok* ]] && bon "MAJ-9 témoin : root au banc (ianpf.conf MODE=banc de root) : variables prises" \
    || mauvais "MAJ-9 témoin : root au banc, variables refusées ($MAJ9_ROOT)"
else mauvais "MAJ-9 : cas non joué (ni unshare sans droits, ni lancement en root) — lancer en root"; fi
attendu "MAJ-9 compte sans droits : variables d'essai prises" ok "OK : version 9.9.9" -- bash "$MAJ" verifier "$A" "$S"
echo "== essai-maj-chaine : $ok OK, $ko échec(s)"
[ $ko = 0 ]
