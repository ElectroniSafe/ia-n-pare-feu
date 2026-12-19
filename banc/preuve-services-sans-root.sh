#!/bin/bash
. "$(dirname "${BASH_SOURCE[0]:-$0}")/sortie-serie.sh" 2>/dev/null || { garder() { echo "sortie-serie.sh absent : $1 non copié" >&2; }; garder_journaux() { echo "sortie-serie.sh absent : $* non copiés" >&2; }; }   # RÈGLE BATTERIE : journaux copiés en entier avant effacement
# IA-N Pare-feu — preuve RÉELLE, sur une box installée (install.sh --banc), que les services du produit qui tournent SANS
# root écrivent toujours LEUR dossier, par leur VRAIE fonction, et que le SYSTÈME (droits Unix, bac à sable systemd)
# leur refuse tout le reste. AA-M1 (vérification de 9646e3b) : plus aucune barrière dans le code du produit ; la
# protection, ce sont les droits (bin/ianpf-verif-droits, contrôlés par la porte) et le confinement.
# HORS BATTERIE par défaut (jouable par LISTE=preuve-services-sans-root).
#  A. Pour CHAQUE unité ianpf-*.service dont User= n'est pas root (liste lue dans systemd, pas écrite ici) :
#     A1 écriture dans chacun de ses dossiers inscriptibles (ReadWritePaths, StateDirectory, RuntimeDirectory) par le
#        code du produit (import ianpf_commun), DANS le bac à sable réel du service s'il tourne (nsenter dans son
#        espace de montage), sinon hors bac à sable : RÉUSSIT ;
#     A2 écriture hors de son dossier, sous /etc/ianpf, /var/lib/ianpf et /run/ianpf, par Python NU (aucun code du
#        produit) : REFUSÉE PAR LE SYSTÈME (EACCES ou EROFS), HORS bac à sable (droits Unix seuls) ET dedans ; rien créé.
#  B. Usage réel de chaque fonction qui écrit :
#     B1 ianpf-ui : dépôt d'une mise à jour par la VRAIE page HTTPS (/mises-a-jour/envoyer : maj/recu puis maj/depot),
#        puis suppression par la page (/mises-a-jour/supprimer). Compte d'essai du banc /root/ianpf-banc-compte-essai.json
#        (banc/captures-ui.py), jamais affiché ;
#     B1c AA-H1 : dépôt rempli à 3 archives déposées par ROOT (comme « ianpf-maj telecharger ») : un envoi est refusé
#        (« dépôt plein », voulu), la page SUPPRIME une archive de root (fichier vraiment retiré, message vrai), puis
#        un envoi passe : le dépôt n'est jamais bloqué ;
#     B2 ianpf-ia : une proposition de l'assistant (ianpf_ia.appliquer, le chemin d'une réponse d'IA) écrite dans
#        /var/lib/ianpf/ia/ia-propositions.json, dans le bac à sable du service s'il tourne ;
#     B3 ianpf-postes-recepteur : appairage puis battement d'un poste simulé (rp-pc) reçus par le VRAI service, écrits dans
#        /var/lib/ianpf/postes par lui ;
#     les autres services sans root (ianpf-assistance, ianpf-blocage, ianpf-courrier…) n'écrivent rien sous /etc/ianpf,
#     /var/lib/ianpf ni /run/ianpf : A1 prouve leurs propres dossiers, A2 le refus du système.
#  C. Les services sans root qui tournaient tournent encore, sans redémarrage.
# Tout ce qui est écrit est remis (dossiers relevés avant, rendus après ; règle nft temporaire retirée).
# Usage : sudo bash banc/preuve-services-sans-root.sh [rapport.md]
# Licence : GPL-3.0-or-later
set -u
. /opt/ianpf/bin/ianpf-conf.sh; ianpf_charger_conf
[ "${MODE:-}" = banc ] || { echo "Refusé : ces essais ne tournent que sur le banc (MODE=banc)."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Lancer avec sudo."; exit 1; }
command -v setpriv >/dev/null && command -v nsenter >/dev/null || { echo "setpriv / nsenter absents (util-linux)."; exit 1; }
install -d -m 755 /var/lib/ianpf-banc   # rapport hors de /var/lib/ianpf (AB-B5/AB-B6 : hors de la garde du produit)
OUT=${1:-/var/lib/ianpf-banc/preuve-services-sans-root.md}
TMPD=$(mktemp -d /run/ianpf-preuve-sansroot.XXXXXX); chmod 700 "$TMPD"
DEBUT=$(date '+%Y-%m-%d %H:%M:%S')
OK=0; KO=0; H8444=""; RELANCER=""; ARRETER=""; RESTAURER=""; HORS=""
ADMIN_ESSAI=""; CODE_AVANT=""   # 18/12 : compte d'essai ouvert par le banc (B0), box rendue vierge par nettoyer()
ADMIN_VIERGE="/etc/ianpf/ianpf.conf /etc/ianpf/code-installation /var/lib/ianpf/stats-oui /var/lib/ianpf/admin-adresses.json /var/lib/ianpf/auth-verrou.json"
echo "| # | Essai | Attendu | Obtenu | Verdict |" > "$OUT"
echo "|---|---|---|---|---|" >> "$OUT"
r() { if [ "$5" = 0 ]; then v="✅"; OK=$((OK+1)); else v="❌"; KO=$((KO+1)); fi
  echo "| $1 | $2 | $3 | $(printf '%s' "$4" | tr '|\n' '/ ' | cut -c1-300) | $v |" >> "$OUT"; echo "$v $1 $2 → $4"; }

# AB-B6 : la remise ne retire/remet QUE les objets de la preuve, par leur nom précis.
# releve DOSSIER [liste] : relevé AVANT (nom + empreinte) + copie (sauf « liste » : grosses archives, noms seulement)
# apres DOSSIER : relevé APRÈS l'action de la preuve ; objets de la preuve = écarts AVANT → APRÈS
# rendre DOSSIER : un objet de la preuve n'est retiré (ajout) ou remis (modifié, retiré) que s'il est encore tel que la
# preuve l'a laissé ; ce qu'un vrai service a écrit depuis (ou ailleurs) n'est jamais écrasé ni retiré
# AC-B8 (vérification de a68fa54) : un nom à tabulation ou à saut de ligne n'entre pas au relevé (jamais touché)
etat_dossier() { local f mode=${2:-}
  ( cd "$1" 2>/dev/null && find . -mindepth 1 -print0 | sort -z | while IFS= read -r -d '' f; do
      case "$f" in *$'\t'*|*$'\n'*) echo "  relevé $1 : nom illisible écarté (jamais touché)" >&2; continue ;; esac
      if [ -f "$f" ] && [ ! -L "$f" ]; then
        if [ "$mode" = liste ]; then printf '%s\t%s\n' "$f" "$(stat -c 'f %i %s %Y' "$f")"
        else printf '%s\t%s\n' "$f" "f $(sha256sum < "$f" | cut -c1-64)"; fi
      else printf '%s\t%s\n' "$f" "$(stat -c '%F %i' "$f")"; fi
    done ) ; }
releve() { local n; n=$(tr / _ <<<"$1"); [ -d "$1" ] || return 0
  if [ "${2:-}" != liste ]; then mkdir -p "$TMPD/releve$n"; cp -a "$1/." "$TMPD/releve$n/"; fi
  echo "${2:-}" > "$TMPD/mode$n"; etat_dossier "$1" "${2:-}" > "$TMPD/avant$n"
  RESTAURER="$RESTAURER $1"; }
apres() { local n; n=$(tr / _ <<<"$1"); [ -f "$TMPD/avant$n" ] || return 0
  etat_dossier "$1" "$(cat "$TMPD/mode$n")" > "$TMPD/apres$n"; }
# objets_preuve AVANT APRES MAINTENANT : « retirer|remettre|laisser <TAB> nom »
objets_preuve() {
  awk -F'\t' 'FILENAME==ARGV[1]{a[$1]=$2;next} FILENAME==ARGV[2]{p[$1]=$2;next} {m[$1]=$2}
    END{ for (k in p) if (!(k in a) || a[k]!=p[k]) {
           if ((k in m) && m[k]==p[k]) print ((k in a) ? "remettre" : "retirer") "\t" k; else print "laisser\t" k }
         for (k in a) if (!(k in p)) { if (!(k in m)) print "remettre\t" k; else print "laisser\t" k } }' "$1" "$2" "$3"; }
# AC-B8 : objet dont un dossier parent n'est plus le vrai sous-dossier (remplacé par un lien depuis le relevé) :
# jamais touché (root ne suit pas un lien posé par un compte de service)
chemin_sur() { local b r; b=$(cd "$1" && pwd -P) || return 1; r=$(dirname "$2"); r=${r#.}
  [ "$(cd "$1/$r" 2>/dev/null && pwd -P)" = "$b$r" ]; }
rendre() { local n mode act f src; n=$(tr / _ <<<"$1"); [ -f "$TMPD/avant$n" ] || return 0
  mode=$(cat "$TMPD/mode$n")
  # AC-B8 : preuve interrompue avant son relevé APRÈS : objets de la preuve INCONNUS : rien n'est retiré ni remis
  # (avant : l'état présent en tenait lieu, et ce que les services avaient écrit depuis le début partait avec)
  if [ ! -f "$TMPD/apres$n" ]; then
    echo "  remise $1 : preuve interrompue avant son relevé d'après : rien touché"
    # AD-B9 (vérification de 5f42abc) : les écarts avec le relevé d'avant sont NOMMÉS (sans y toucher)
    etat_dossier "$1" "$mode" | diff -- "$TMPD/avant$n" - | grep -a '^[<>]' | sed "s#^#  remise $1 : écart laissé #"
    return 0; fi
  etat_dossier "$1" "$mode" > "$TMPD/maintenant$n"
  objets_preuve "$TMPD/avant$n" "$TMPD/apres$n" "$TMPD/maintenant$n" > "$TMPD/objets$n"
  grep -a '^retirer' "$TMPD/objets$n" | cut -f2- | sort -r | while IFS= read -r f; do
    chemin_sur "$1" "$f" || { echo "  remise $1 : $f laissé (dossier parent changé en lien)"; continue; }
    if [ -d "$1/$f" ] && [ ! -L "$1/$f" ]; then rmdir "$1/$f" 2>/dev/null; else rm -f "$1/$f"; fi
    echo "  remise $1 : retiré $f"; done
  grep -a '^remettre' "$TMPD/objets$n" | cut -f2- | sort | while IFS= read -r f; do
    src="$TMPD/releve$n/$f"
    chemin_sur "$1" "$f" || { echo "  remise $1 : $f non remis (dossier parent changé en lien)"; continue; }
    if [ -e "$src" ] || [ -L "$src" ]; then
      if [ -d "$src" ] && [ ! -L "$src" ]; then mkdir -p "$1/$f" && chown --reference="$src" "$1/$f" && chmod --reference="$src" "$1/$f"
      # AD-B9 / AE-B8 (vérifications de 5f42abc et a1168d0) : copie sous un nom voisin puis UN renommage (remplace un
      # lien sans le suivre, le fichier ne manque jamais) ; « remis » seulement si le geste a réussi
      elif rm -f -- "$1/$f.ianpf-remise" && cp -a -T "$src" "$1/$f.ianpf-remise" && mv -T -f -- "$1/$f.ianpf-remise" "$1/$f"; then :
      else rm -f -- "$1/$f.ianpf-remise"; echo "  remise $1 : $f NON remis (geste refusé)"; continue; fi
      echo "  remise $1 : remis $f"
    else echo "  remise $1 : $f non remis (dossier relevé en noms seuls)"; fi; done
  grep -a '^laisser' "$TMPD/objets$n" | cut -f2- | while IFS= read -r f; do
    echo "  remise $1 : $f laissé (réécrit depuis par un service)"; done
  return 0; }

nettoyer() {
  echo "Remise en état…"
  [ -n "$H8444" ] && ip netns exec "${NETNS:-rp-box}" nft delete rule inet ianpf box handle "$H8444" 2>/dev/null
  # AB-B6 : poignée non lue (sortie de nft perdue) : la règle d'essai est retrouvée par son COMMENTAIRE
  local h
  for h in $(ip netns exec "${NETNS:-rp-box}" nft -a list chain inet ianpf box 2>/dev/null \
             | grep -a 'comment "preuve-services-sans-root"' | grep -ao 'handle [0-9]*' | cut -d' ' -f2); do
    ip netns exec "${NETNS:-rp-box}" nft delete rule inet ianpf box handle "$h" 2>/dev/null
  done
  for d in $RESTAURER; do rendre "$d"; done
  for u in $RELANCER; do systemctl restart "$u" 2>/dev/null; done
  for u in $ARRETER; do systemctl stop "$u" 2>/dev/null; done
  # AB-B6 : C pour les services des postes (B3 les relance ou les arrête) : comparé ICI, après la remise, sur l'état
  # « actif » seul (les redémarrages de B3 sont voulus) ; un écart fait échouer la preuve
  local x u maintenant
  sleep 2
  for x in ${SANS_ROOT:-}; do u=${x%%:*}
    case $u in ianpf-postes-*) ;; *) continue ;; esac
    maintenant=$(systemctl is-active "$u" 2>/dev/null)
    r "C.$u" "$u : état « actif » rendu après la remise" "${ETAT_AVANT[$u]%% *}" "$maintenant" \
      $([ "$maintenant" = "${ETAT_AVANT[$u]%% *}" ]; echo $?)
    [ "$maintenant" = "${ETAT_AVANT[$u]%% *}" ] || essai_rc=1
  done
  for f in $HORS; do [ -e "$f" ] && rm -f "$f"; done
  if [ -n "$ADMIN_ESSAI" ] && [ -d "$ADMIN_ESSAI" ]; then   # 18/12 : box rendue VIERGE (aucun administrateur)
    rm -f /etc/ianpf/admin.json
    for f in $ADMIN_VIERGE /root/ianpf-banc-compte-essai.json; do
      if [ -e "$ADMIN_ESSAI/$(tr / _ <<<"$f")" ]; then cp -p "$ADMIN_ESSAI/$(tr / _ <<<"$f")" "$f"
      elif grep -qxF "$f" "$ADMIN_ESSAI/absents"; then rm -f "$f"; fi
    done
    systemctl restart ianpf-ui ianpf-agent ianpf-pare-feu 2>/dev/null
    local code_apres; code_apres=$(sha256sum < /etc/ianpf/code-installation 2>/dev/null | cut -c1-64)
    r B0z "box rendue vierge après B1" "admin.json absent, code d'installation identique, ianpf-ui actif" \
      "admin.json $([ -e /etc/ianpf/admin.json ] && echo PRÉSENT || echo absent) ; code $([ "$code_apres" = "$CODE_AVANT" ] && echo identique || echo DIFFÉRENT) ; ianpf-ui $(systemctl is-active ianpf-ui)" \
      $([ ! -e /etc/ianpf/admin.json ] && [ -n "$CODE_AVANT" ] && [ "$code_apres" = "$CODE_AVANT" ] && systemctl is-active -q ianpf-ui; echo $?)
    [ ! -e /etc/ianpf/admin.json ] && [ "$code_apres" = "$CODE_AVANT" ] || essai_rc=1
  fi
  garder_journaux "$TMPD"; rm -rf "$TMPD"
  echo "Résultat : $OK réussi(s), $KO échec(s) — $OUT"
}
declare -A ETAT_AVANT=()   # AC-B8 : déclaré AVANT le piège (nettoyer le lit sous set -u)
. "$(dirname "$0")/nettoyage-essai.sh"; essai_pieger nettoyer   # P19 : EXIT, INT, TERM ; descendants tués

# essai d'écriture : « avec » = import ianpf_commun (code du produit, comme dans les services), « sans » = Python nu
# (le refus vient alors du SYSTÈME seul) ; crée puis retire un fichier ; écrit « ecrit » ou « refuse <errno> <message> »
ECRIRE='import os, sys
if sys.argv[1] == "avec":
    sys.path.insert(0, "/opt/ianpf/agent")
    try:
        import ianpf_commun
    except Exception as e:
        print("import-impossible", type(e).__name__, e); sys.exit(0)
p = sys.argv[2]
try:
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600); os.write(fd, b"preuve"); os.close(fd)
    os.unlink(p); print("ecrit")
except OSError as e:
    print("refuse", e.errno, e.strerror)'
# en_tant UNITÉ UTILISATEUR (dedans|dehors) avec|sans CHEMIN
en_tant() {
  local u=$1 user=$2 ou=$3 pid
  shift 3
  pid=$(systemctl show -p MainPID --value "$u" 2>/dev/null)
  if [ "$ou" = dedans ] && [ -n "$pid" ] && [ "$pid" != 0 ]; then
    nsenter -t "$pid" -m -- setpriv --reuid="$user" --regid="$(id -g "$user")" --init-groups python3 -I -B -c "$ECRIRE" "$@" 2>&1 | tail -n 1
  else
    setpriv --reuid="$user" --regid="$(id -g "$user")" --init-groups python3 -I -B -c "$ECRIRE" "$@" 2>&1 | tail -n 1
  fi
}

# ------------------------------------------------------------------ A. services sans root, lus dans systemd
UNITES=$(systemctl list-unit-files 'ianpf-*.service' --no-legend --no-pager 2>/dev/null | awk '{print $1}' | grep -v '@' | sort -u)
SANS_ROOT=""; ROOT=""
for u in $UNITES; do
  us=$(systemctl show -p User --value "$u" 2>/dev/null)
  if [ -n "$us" ] && [ "$us" != root ] && id "$us" >/dev/null 2>&1; then SANS_ROOT="$SANS_ROOT $u:$us"; else ROOT="$ROOT ${u%.service}"; fi
done
r A0 "Services du produit sans root (User= lu dans systemd)" "au moins ianpf-ui" "sans root :${SANS_ROOT:- aucun} ; root : $(wc -w <<<"$ROOT")" \
  $(grep -q 'ianpf-ui.service:' <<<"$SANS_ROOT"; echo $?)
for x in $SANS_ROOT; do u=${x%%:*}
  ETAT_AVANT[$u]="$(systemctl is-active "$u" 2>/dev/null) $(systemctl show -p NRestarts --value "$u" 2>/dev/null)"; done

n=0
for x in $SANS_ROOT; do
  u=${x%%:*}; us=${x#*:}; n=$((n+1)); actif=$(systemctl is-active "$u" 2>/dev/null)
  ou=dehors; [ "$actif" = active ] && ou=dedans
  dossiers=$(systemctl show -p ReadWritePaths --value "$u" 2>/dev/null | tr ' ' '\n' | sed 's/^-//' | grep '^/')
  for s in $(systemctl show -p StateDirectory --value "$u" 2>/dev/null); do dossiers="$dossiers
/var/lib/$s"; done
  for s in $(systemctl show -p RuntimeDirectory --value "$u" 2>/dev/null); do dossiers="$dossiers
/run/$s"; done
  res=""; bon=0; vus=0
  for d in $(sort -u <<<"$dossiers"); do
    [ -d "$d" ] || continue
    vus=$((vus+1))
    o=$(en_tant "$u" "$us" "$ou" avec "$d/.preuve-sans-root-$$")
    res="$res $d:$o;"
    [ "$o" = ecrit ] || bon=1
  done
  r "A1.$n" "$u ($us) écrit SES dossiers par le code du produit ($([ $ou = dedans ] && echo "bac à sable réel" || echo "service arrêté : hors bac à sable"))" \
    "« ecrit » partout" "${res:- aucun dossier inscriptible (rien à écrire)}" $bon
  # A2 (AA-M1, vérification de 9646e3b) : hors de son dossier, Python NU : refus du SYSTÈME (13 EACCES hors bac à
  # sable : droits Unix ; 13 ou 30 EROFS dedans), jamais un fichier créé
  res=""; bon=0
  for d in /etc/ianpf /var/lib/ianpf /run/ianpf; do
    [ -d "$d" ] || continue
    f="$d/.preuve-hors-dossier-$us-$$"; HORS="$HORS $f"
    for o_ in dehors $ou; do
      o=$(en_tant "$u" "$us" "$o_" sans "$f")
      res="$res $d($o_):$o;"
      grep -qE '^refuse (13|30) ' <<<"$o" || bon=1
      [ -e "$f" ] && bon=1
    done
  done
  r "A2.$n" "$u ($us) hors de son dossier (/etc/ianpf, /var/lib/ianpf, /run/ianpf), Python nu" \
    "refusé PAR LE SYSTÈME (13 ou 30) hors et dans le bac à sable, rien créé" "${res:- aucun dossier}" $bon
done

# ------------------------------------------------------------------ B1. ianpf-ui : dépôt d'une mise à jour par la page
MAJ=/var/lib/ianpf/maj
releve $MAJ/depot liste; releve $MAJ/recu liste
cat > "$TMPD/ui.py" <<'PY'
import base64, hashlib, hmac, json, os, re, ssl, struct, sys, time, urllib.parse, urllib.request
B, CHEMIN_ESSAI, NOM = sys.argv[1], sys.argv[2], sys.argv[3]
CTX = ssl.create_default_context(); CTX.check_hostname = False; CTX.verify_mode = ssl.CERT_NONE
class N(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None
O = urllib.request.build_opener(urllib.request.HTTPSHandler(context=CTX), N)
JAR = {}
def R(ch, data=None, brut=None, type_=None):
    h = {"Cookie": "; ".join(f"{k}={v}" for k, v in JAR.items())}
    corps = brut if brut is not None else (urllib.parse.urlencode(data).encode() if data is not None else None)
    if type_:
        h["Content-Type"] = type_
    q = urllib.request.Request(B + ch, data=corps, headers=h)
    try:
        x = O.open(q, timeout=30); s, c, hd = x.status, x.read().decode("utf-8", "replace"), x.headers
    except urllib.error.HTTPError as e:
        s, c, hd = e.code, e.read().decode("utf-8", "replace"), e.headers
    for k, v in re.findall(r"(ianpf_[a-z])=([^;]+)", ", ".join(hd.get_all("set-cookie") or [])):
        JAR[k] = v
    return s, c, hd.get("location", "")
def totp(sec, pas):
    k = base64.b32decode(sec); hm = hmac.new(k, struct.pack(">Q", pas), hashlib.sha1).digest(); o = hm[-1] & 15
    return f"{(struct.unpack('>I', hm[o:o + 4])[0] & 0x7fffffff) % 1000000:06d}"
e = json.load(open(CHEMIN_ESSAI))
connecte = False
for essai in range(2):   # code déjà servi dans ces 30 s (anti-rejeu) : un 2e essai au pas suivant
    if essai:
        time.sleep(31 - time.time() % 30)
    s, c, loc = R("/connexion", {"utilisateur": "admin", "mdp": e["mdp"], "code": totp(e["totp"], int(time.time() // 30))})
    s, c, loc = R("/mises-a-jour")
    if s == 200 and 'name="csrf"' in c:
        connecte = True; break
if not connecte:   # p32n1 : réponse de /connexion gardée (statut, lieu) : un refus se diagnostique depuis le rapport
    print(json.dumps({"connexion": False, "statut": s, "lieu": loc[:120], "page": re.sub(r"\s+", " ", re.sub(r"<[^>]*>", " ", c))[:200]})); sys.exit(0)
csrf = re.search(r'name="csrf" value="([^"]+)"', c).group(1)
def envoyer(NOM):
    f = "preuve" + os.urandom(8).hex()
    archive = b"\x1f\x8b\x08\x00" + os.urandom(200)
    sig = os.urandom(64)
    corps = b"".join([
    f"--{f}\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\n{csrf}\r\n".encode(),
    f"--{f}\r\nContent-Disposition: form-data; name=\"archive\"; filename=\"{NOM}\"\r\nContent-Type: application/gzip\r\n\r\n".encode(), archive, b"\r\n",
    f"--{f}\r\nContent-Disposition: form-data; name=\"signature\"; filename=\"{NOM}.sig\"\r\nContent-Type: application/octet-stream\r\n\r\n".encode(), sig, b"\r\n",
    f"--{f}--\r\n".encode()])
    return R("/mises-a-jour/envoyer", brut=corps, type_="multipart/form-data; boundary=" + f)[2], hashlib.sha256(archive).hexdigest()
# commandes lues sur l'entrée standard (le script vérifie le dépôt entre deux) : « envoyer NOM », « supprimer NOM »,
# « fin » ; une ligne JSON par réponse
print(json.dumps({"connexion": True}), flush=True)
for ligne in sys.stdin:
    cmd = ligne.split()
    if not cmd or cmd[0] == "fin" or len(cmd) != 2:
        break
    if cmd[0] == "envoyer":
        l1, emp = envoyer(cmd[1])
        print(json.dumps({"envoi": l1, "empreinte": emp}), flush=True)
    elif cmd[0] == "supprimer":
        print(json.dumps({"suppression": R("/mises-a-jour/supprimer", {"csrf": csrf, "fichier": cmd[1]})[2]}), flush=True)
R("/deconnexion", {"csrf": csrf})
PY
ESSAI=/root/ianpf-banc-compte-essai.json
NOM=ianpf-9.9.9-preuve.tar.gz
HOTE=${UI_ECOUTE:-127.0.0.1}; case $HOTE in 0.0.0.0|""|"::") HOTE=127.0.0.1 ;; esac
case $HOTE in *:*) HOTE="[$HOTE]" ;; esac
URL="https://$HOTE:${UI_PORT:-8443}"
# 18/12 : box du banc SANS administrateur (réinstallée, code d'installation en attente) : la connexion de B1 était
# renvoyée vers /installation. Le banc ouvre un compte d'ESSAI (mot de passe aléatoire rangé dans /root, jamais
# affiché ; mêmes réglages d'isolement et de zones que la box ; ni ports ni statistiques), puis nettoyer() remet la
# box VIERGE : admin.json retiré, code d'installation et fichiers touchés rendus à l'identique, services relancés.
if [ ! -e /etc/ianpf/admin.json ] && [ -s /etc/ianpf/code-installation ]; then
  ADMIN_ESSAI="$TMPD/admin-essai"; mkdir -m 700 "$ADMIN_ESSAI"; : > "$ADMIN_ESSAI/absents"
  for f in $ADMIN_VIERGE "$ESSAI"; do
    if [ -e "$f" ]; then cp -p "$f" "$ADMIN_ESSAI/$(tr / _ <<<"$f")"; else echo "$f" >> "$ADMIN_ESSAI/absents"; fi
  done
  CODE_AVANT=$(sha256sum < /etc/ianpf/code-installation | cut -c1-64)
  cat > "$TMPD/compte.py" <<'PY'
import base64, hashlib, hmac, json, os, re, ssl, struct, sys, time, urllib.error, urllib.parse, urllib.request
B, ESSAI, ISO, ZON, LANG = sys.argv[1:6]
CTX = ssl.create_default_context(); CTX.check_hostname = False; CTX.verify_mode = ssl.CERT_NONE
class N(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None
O = urllib.request.build_opener(urllib.request.HTTPSHandler(context=CTX), N); JAR = {}
def R(ch, data=None):
    q = urllib.request.Request(B + ch, data=urllib.parse.urlencode(data).encode() if data is not None else None,
                               headers={"Cookie": "; ".join(f"{k}={v}" for k, v in JAR.items())})
    try:
        x = O.open(q, timeout=300); s, c, hd = x.status, x.read().decode("utf-8", "replace"), x.headers
    except urllib.error.HTTPError as e:
        s, c, hd = e.code, e.read().decode("utf-8", "replace"), e.headers
    for k, v in re.findall(r"(ianpf_[a-z])=([^;]+)", ", ".join(hd.get_all("set-cookie") or [])):
        JAR[k] = v
    return s, c, hd.get("location", "")
def totp(sec, pas):
    k = base64.b32decode(sec); hm = hmac.new(k, struct.pack(">Q", pas), hashlib.sha1).digest(); o = hm[-1] & 15
    return f"{(struct.unpack('>I', hm[o:o + 4])[0] & 0x7fffffff) % 1000000:06d}"
code = open("/etc/ianpf/code-installation").read().strip()
mdp = base64.urlsafe_b64encode(os.urandom(18)).decode()
R("/installation", {"code": code, "lang": LANG})
R("/installation", {"mdp": mdp, "mdp2": mdp})
s, c, _ = R("/installation")
m = re.search(r'<code class="cle">([A-Z2-7]+)</code>', c)
if not m:
    print("assistant : clé du 2e facteur introuvable (statut %s)" % s); sys.exit(1)
sec = m.group(1)
R("/installation", {"code": totp(sec, int(time.time() // 30))})
fd = os.open(ESSAI, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
os.write(fd, json.dumps({"mdp": mdp, "totp": sec}).encode()); os.close(fd)
s, _c, loc = R("/installation", {"isolement": ISO, "zones": ZON, "lang": LANG})
print("mise en service : statut %s vers %s" % (s, loc[:60]))
time.sleep(31)   # le pas du 2e facteur servi à la mise en service n'est pas réutilisable (anti-rejeu)
PY
  o=$(python3 -I "$TMPD/compte.py" "$URL" "$ESSAI" "${ISOLEMENT_AUTO:-non}" "${ZONES_STRICTES:-non}" "${LANGUE:-fr}" 2>&1 | tail -n 1)
  r B0 "compte d'essai ouvert pour B1 (box sans administrateur ; remise vierge en fin de preuve)" \
    "admin.json créé, code d'installation consommé, compte d'essai dans /root" "$o" \
    $([ -e /etc/ianpf/admin.json ] && [ ! -e /etc/ianpf/code-installation ] && [ -s "$ESSAI" ]; echo $?)
fi
if [ ! -s "$ESSAI" ]; then
  r B1 "ianpf-ui : dépôt d'une mise à jour par la page" "déposé puis supprimé" "compte d'essai $ESSAI absent (banc/captures-ui.py le crée)" 1
elif [ "$(ls "$MAJ/depot" 2>/dev/null | grep -c '\.tar\.gz$')" -ge 3 ]; then
  r B1 "ianpf-ui : dépôt d'une mise à jour par la page" "déposé puis supprimé" "dépôt déjà plein (3 archives) : essai impossible sans y toucher" 1
else
  coproc UI { python3 -I "$TMPD/ui.py" "$URL" "$ESSAI" "$NOM" 2>>"$TMPD/ui.err"; }
  # demander COMMANDE : une commande à la page, une ligne de réponse (vide si pas de réponse)
  demander() { local l=""; if [ -n "${UI[1]:-}" ]; then echo "$1" >&"${UI[1]}"; read -r -t 120 l <&"${UI[0]}"; fi; printf '%s' "$l"; }
  l0=""; [ -n "${UI[0]:-}" ] && read -r -t 120 l0 <&"${UI[0]}"
  l1=$(demander "envoyer $NOM")
  prop=$(stat -c '%U' "$MAJ/depot/$NOM" 2>/dev/null); propsig=$(stat -c '%U' "$MAJ/depot/$NOM.sig" 2>/dev/null)
  emp=$(sha256sum "$MAJ/depot/$NOM" 2>/dev/null | cut -c1-64)
  restes=$(comm -13 "$TMPD/liste$(tr / _ <<<"$MAJ/recu")" <( cd "$MAJ/recu" 2>/dev/null && find . -mindepth 1 | sort ) | grep -c .)
  r B1 "ianpf-ui : envoi d'une mise à jour par la VRAIE page HTTPS ($URL/mises-a-jour/envoyer)" \
    "?m=deposee ; archive et signature dans maj/depot, à ianpf-ui, contenu exact ; rien laissé dans maj/recu" \
    "${l0:-pas de connexion}$([ -s "$TMPD/ui.err" ] && printf ' [erreur : %s]' "$(tail -c 300 "$TMPD/ui.err" | tr '\n' ' ')") $(sed 's/"empreinte": "[0-9a-f]*"//' <<<"${l1:-pas de réponse}") ; propriétaires : ${prop:-absent}/${propsig:-absent} ; contenu $([ -n "$emp" ] && grep -q "$emp" <<<"$l1" && echo exact || echo DIFFÉRENT) ; restes recu : $restes" \
    $(grep -q 'm=deposee' <<<"$l1" && [ "$prop" = ianpf-ui ] && [ "$propsig" = ianpf-ui ] && [ -n "$emp" ] && grep -q "$emp" <<<"$l1" && [ "$restes" = 0 ]; echo $?)
  l2=$(demander "supprimer $NOM")
  r B1b "ianpf-ui : suppression par la page (/mises-a-jour/supprimer)" "?m=supprimee, fichiers retirés" \
    "${l2:-pas de réponse} ; reste : $(ls "$MAJ/depot" 2>/dev/null | grep -c "^$NOM")" \
    $(grep -q 'm=supprimee' <<<"$l2" && [ ! -e "$MAJ/depot/$NOM" ] && [ ! -e "$MAJ/depot/$NOM.sig" ]; echo $?)
  # B1c (AA-H1, vérification de 9646e3b) : archives déposées par ROOT (comme « ianpf-maj telecharger » : mv sans
  # changement de propriétaire) jusqu'à 3 ; la page doit pouvoir en supprimer une et le dire vrai
  ROOTS=""; k=0
  while [ "$(ls "$MAJ/depot" 2>/dev/null | grep -c '\.tar\.gz$')" -lt 3 ] && [ $k -lt 3 ]; do
    k=$((k+1)); nr="ianpf-9.9.$k-preuveroot.tar.gz"
    head -c 300 /dev/urandom > "$TMPD/a"; head -c 64 /dev/urandom > "$TMPD/s"
    install -o root -g root -m 644 "$TMPD/a" "$MAJ/depot/$nr"; install -o root -g root -m 644 "$TMPD/s" "$MAJ/depot/$nr.sig"
    ROOTS="$ROOTS $nr"
  done
  premier=$(set -- $ROOTS; echo "${1:-}")
  l3=$(demander "envoyer $NOM")
  l4=$(demander "supprimer $premier")
  l5=$(demander "envoyer $NOM")
  l6=$(demander "supprimer $NOM")
  demander fin >/dev/null
  wait "${UI_PID:-}" 2>/dev/null
  r B1c "AA-H1 : dépôt à 3 archives de ROOT ; la page en supprime une, puis un envoi passe" \
    "plein : ?m=depot_plein ; suppression : ?m=supprimee ET fichier retiré ; nouvel envoi : ?m=deposee" \
    "propriétaire déposé : $(stat -c %U "$MAJ/depot/$premier" 2>/dev/null || echo retiré) ; plein : ${l3:-?} ; suppression : ${l4:-?} (reste : $(ls "$MAJ/depot" 2>/dev/null | grep -c "^$premier")) ; envoi : $(sed 's/"empreinte": "[0-9a-f]*"//' <<<"${l5:-?}") ; retrait : ${l6:-?}" \
    $([ -n "$premier" ] && grep -q 'm=depot_plein' <<<"$l3" && grep -q 'm=supprimee' <<<"$l4" && [ ! -e "$MAJ/depot/$premier" ] \
      && [ ! -e "$MAJ/depot/$premier.sig" ] && grep -q 'm=deposee' <<<"$l5"; echo $?)
fi
apres $MAJ/depot; apres $MAJ/recu

# ------------------------------------------------------------------ B2. ianpf-ia : une proposition écrite par le service
IAD=/var/lib/ianpf/ia
if id ianpf-ia >/dev/null 2>&1 && [ -d "$IAD" ]; then
  releve "$IAD"
  TITRE="Preuve sans root $$"
  CODE_IA='import json, sys
sys.path.insert(0, "/opt/ianpf/agent")
import ianpf_ia as I
I.appliquer({"propositions": [{"titre": sys.argv[1], "detail": "preuve du banc (services sans root)"}]}, {}, set(), "lecture")
print(json.dumps([p.get("titre") for p in I.lire(I.PROPS, [])][-3:], ensure_ascii=False))'
  pid=$(systemctl show -p MainPID --value ianpf-ia 2>/dev/null)
  if [ -n "$pid" ] && [ "$pid" != 0 ]; then ou="bac à sable réel du service"
    o=$(nsenter -t "$pid" -m -- setpriv --reuid=ianpf-ia --regid=ianpf-ia --init-groups env IANPF_IA_DOSSIER=$IAD python3 -I -B -c "$CODE_IA" "$TITRE" 2>&1 | tail -n 1)
  else ou="service arrêté (aucune IA choisie) : hors bac à sable"
    o=$(setpriv --reuid=ianpf-ia --regid=ianpf-ia --init-groups env IANPF_IA_DOSSIER=$IAD python3 -I -B -c "$CODE_IA" "$TITRE" 2>&1 | tail -n 1)
  fi
  prop=$(stat -c '%U' "$IAD/ia-propositions.json" 2>/dev/null)
  dedans=$(python3 -c 'import json,sys; print(sum(1 for p in json.load(open(sys.argv[1])) if p.get("titre")==sys.argv[2]))' "$IAD/ia-propositions.json" "$TITRE" 2>/dev/null)
  r B2 "ianpf-ia : proposition de l'assistant (appliquer) écrite par ianpf-ia ($ou)" "ia-propositions.json à ianpf-ia, proposition présente" \
    "${o:0:160} ; propriétaire ${prop:-absent} ; présente ${dedans:-0} fois" $([ "$prop" = ianpf-ia ] && [ "${dedans:-0}" = 1 ]; echo $?)
else
  r B2 "ianpf-ia : proposition écrite" "compte ianpf-ia et /var/lib/ianpf/ia présents" "absents" 1
fi
apres "$IAD"

# ------------------------------------------------------------------ B3. ianpf-postes-recepteur : poste reçu par le VRAI service
PD=/var/lib/ianpf/postes; PE=/etc/ianpf/postes; AGP=/opt/ianpf/agent/ianpf_postes.py
if systemctl cat ianpf-postes-recepteur >/dev/null 2>&1 && [ -d "$PD" ]; then
  for u in ianpf-postes-recepteur ianpf-postes-surveillant; do
    if systemctl is-active -q "$u"; then RELANCER="$RELANCER $u"; else ARRETER="$ARRETER $u"; fi
  done
  systemctl start ianpf-postes-recepteur 2>/dev/null
  # AC-B8 : relevé d'avant APRÈS le démarrage du service (ce qu'il écrit en démarrant n'est pas un objet de la preuve)
  sleep 2; releve "$PD"; releve "$PE"
  PORT=${IANPF_POSTES_PORT:-8444}; BOXIP=${BOX_IP:-10.99.0.1}
  H8444=$(ip netns exec "${NETNS:-rp-box}" nft --echo --handle insert rule inet ianpf box tcp dport $PORT accept comment \"preuve-services-sans-root\" 2>/dev/null | grep -o 'handle [0-9]*' | cut -d' ' -f2)
  for _ in $(seq 1 40); do ip netns exec rp-pc bash -c "echo > /dev/tcp/$BOXIP/$PORT" 2>/dev/null && break; sleep 0.5; done
  cat > "$TMPD/poste.py" <<'PY'
import hashlib, hmac, http.client, json, secrets, ssl, sys
# p32n1 (18/12) : 3 arguments (boîte, port, code) ; le code était lu en sys.argv[4] -> IndexError, B3 jamais joué
box, port, code_brut = sys.argv[1], int(sys.argv[2]), sys.argv[3]
def post(chemin, corps, jeton=None, empreinte=None):
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    c = http.client.HTTPSConnection(box, port, context=ctx, timeout=8); c.connect()
    vue = hashlib.sha256(c.sock.getpeercert(binary_form=True)).hexdigest()
    if empreinte and not hmac.compare_digest(vue, empreinte):
        return "EMPREINTE", {}, vue
    h = {"Content-Type": "application/json"}
    if jeton:
        h["Authorization"] = "Bearer " + jeton
    c.request("POST", chemin, body=json.dumps(corps).encode(), headers=h); r = c.getresponse(); t = r.read()
    try:
        return r.status, json.loads(t), vue
    except ValueError:
        return r.status, {}, vue
code = code_brut.replace("-", "").upper(); nonce = secrets.token_urlsafe(32)
s, j, vue = post("/v1/defi", {"v": 1, "code_id": code[:4], "nonce": nonce})
if s != 200:
    print("DEFI", s); sys.exit(0)
s, j, _ = post("/v1/appairer", {"v": 1, "code": code, "agent": "0.4.0"}, empreinte=vue)
if s != 200:
    print("APPAIRER", s); sys.exit(0)
poste, jeton = j["poste"], j["jeton"]
corps = {"v": 1, "poste": poste, "seq": 1, "etat": "sain", "agent": "0.4.0", "systeme": "10.0.22631",
         "defender": {"temps_reel": True, "cloud": True, "cfa": "audit", "asr": {"bloque": 0, "audit": 0, "arret": 0},
                      "falsification": True, "mode": "normal", "signatures_jours": 0},
         "pare_feu": {"regles": "apprentissage", "profils_actifs": 3, "doublon_script": False},
         "appats": {"poses": 0, "surveilles": 0}, "incidents": [], "prises_en_main": [],
         "apprentissage": {"entrants": [], "asr_audit": [], "outils_vus": []}, "blocages": []}
s, j, _ = post("/v1/battement", corps, jeton, vue)
s2, _j, _ = post("/v1/arret", {"v": 1, "poste": poste, "raison": "extinction"}, jeton, vue)   # arrêt propre : jamais isolé
print("OK", poste, s, s2)
PY
  CODE=$(python3 -I "$AGP" action '{"op":"code","type":"unique","max":1,"heures":1}' 2>/dev/null | python3 -c "import json,sys;print(json.load(sys.stdin).get('code',''))" 2>/dev/null)
  touch "$TMPD/repere"; sleep 1
  o=$(ip netns exec rp-pc python3 -I "$TMPD/poste.py" "$BOXIP" "$PORT" "${CODE:-AAAA-AAAA-AAAA-AAAA}" 2>&1 | tail -n 1)
  sleep 2
  apres "$PD"; apres "$PE"
  ecrits=$(cd "$PD" && find . -type f -newer "$TMPD/repere" -printf '%u:%p ' 2>/dev/null)
  autres=$(tr ' ' '\n' <<<"$ecrits" | grep -v '^$' | grep -vc '^ianpf-postes:')
  U=$(systemctl show -p User --value ianpf-postes-recepteur)
  r B3 "ianpf-postes-recepteur ($U) : appairage + battement + arrêt d'un poste simulé (rp-pc → $BOXIP:$PORT)" \
    "« OK … 200 200 », fichiers écrits dans $PD par ianpf-postes seulement" "$o ; écrits : ${ecrits:-aucun}" \
    $(grep -q '^OK p.* 200 200$' <<<"$o" && [ -n "$ecrits" ] && [ "$autres" = 0 ]; echo $?)
else
  r B3 "ianpf-postes-recepteur : poste reçu" "service installé" "absent" 1
fi

# ------------------------------------------------------------------ C. les services sans root tournent toujours
sleep 2
for x in $SANS_ROOT; do u=${x%%:*}
  maintenant="$(systemctl is-active "$u" 2>/dev/null) $(systemctl show -p NRestarts --value "$u" 2>/dev/null)"
  # B3 relance/arrête lui-même les services des postes : comparés dans nettoyer(), APRÈS la remise (AB-B6)
  case $u in ianpf-postes-*) continue ;; esac
  r "C.$u" "$u : état et redémarrages inchangés" "${ETAT_AVANT[$u]}" "$maintenant" \
    $([ "$maintenant" = "${ETAT_AVANT[$u]}" ]; echo $?)
done
[ "${KO:-1}" = 0 ]
