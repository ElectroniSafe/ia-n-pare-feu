#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE : passerelle mail FERMÉE par défaut en production (audit interne DUR-2, 09/12/2026 ;
# complète le correctif M10). Rien n'est installé ni démarré : copie du modèle dans un dossier temporaire.
#   1. modèle etc/ianpf.conf : MAIL_PASSERELLE=non, DOMAINE_MAIL et SERVEUR_MAIL vides ; aucune valeur du banc
#      (exemple-interne.test, 10.99.0.30, *.test) dans les modèles de la passerelle (ianpf.conf, etc/rspamd) ;
#   2. installation de PRODUCTION simulée : sed de production d'install.sh + lecture sûre (bin/ianpf-conf.sh) +
#      bloc M10 d'install.sh (postconf simulé) + calcul « MAIL » de bin/ianpf-pare-feu → aucun relais, port 25 fermé ;
#   3. parties autrefois confiées à d autres agents, TOUTES appliquées (10/12/2026 : plus d « ATTENTE », un cas non
#      rempli est un ÉCHEC ; partie 2 impossible = ÉCHEC, jamais sautée en silence).
#   python3 banc/essai-passerelle-mail-fermee.py [--complet]   → code 0 si tout passe (bash requis pour la partie 2)
# Licence : GPL-3.0-or-later
import os, re, shutil, subprocess, sys, tempfile

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMPLET = "--complet" in sys.argv
ok, ko = 0, 0


def verifier(nom, cond, detail=""):
    global ok, ko
    if cond:
        ok += 1
        print("OK     ", nom)
    else:
        ko += 1
        print("ECHEC  ", nom, detail)


def plus_tard(nom, cond):
    """Ancien « changement confié à un autre agent ». 10/12/2026 : tous appliqués ; une ATTENTE n'existe plus,
    un cas non rempli est un ÉCHEC (règle de la batterie : en attente ou sauté = échec)."""
    verifier(nom, cond)


def dans_bloc_banc(texte, motif):
    """Chaque ligne contenant `motif` est-elle À L'INTÉRIEUR d'un « if [ $MODE = banc ]; then … fi » ? (≥ 1 ligne)"""
    lignes = texte.splitlines()
    trouve = 0
    for i, l in enumerate(lignes):
        if motif not in l:
            continue
        trouve += 1
        prof, ok_banc = 0, False
        for j in range(i - 1, -1, -1):          # remonte jusqu'au « if » ouvrant qui l'englobe
            m = lignes[j].strip()
            if re.match(r"^fi\b", m):
                prof += 1
            elif re.match(r"^if\b", m) and not re.search(r";\s*fi\s*$", m):
                if prof == 0:
                    ok_banc = re.match(r'^if \[ "?\$MODE"? = banc \]; then$', m) is not None
                    break
                prof -= 1
        if not ok_banc:
            return False
    return trouve > 0


def lire(*p):
    with open(os.path.join(RACINE, *p), encoding="utf-8") as f:
        return f.read().replace("\r\n", "\n")


# ======================================================================= 1. modèles
modele = lire("etc", "ianpf.conf")
cles = {m.group(1): m.group(2).split("#")[0].strip() for m in re.finditer(r"(?m)^([A-Z_]+)=(.*)$", modele)}
verifier("modèle : MAIL_PASSERELLE=non (fermée par défaut)", cles.get("MAIL_PASSERELLE") == "non", cles.get("MAIL_PASSERELLE"))
verifier("modèle : DOMAINE_MAIL vide", cles.get("DOMAINE_MAIL") == "", cles.get("DOMAINE_MAIL"))
verifier("modèle : SERVEUR_MAIL vide", cles.get("SERVEUR_MAIL") == "", cles.get("SERVEUR_MAIL"))
BANC = re.compile(r"exemple-interne|10\.99\.0\.30|\.test\b|banc-ianpf")
textes = {"etc/ianpf.conf (lignes actives)": "\n".join(l for l in modele.splitlines() if not l.lstrip().startswith("#"))}
for n in sorted(os.listdir(os.path.join(RACINE, "etc", "rspamd", "local.d"))):
    if ".bak" not in n:
        textes["etc/rspamd/local.d/" + n] = lire("etc", "rspamd", "local.d", n)
for nom, t in textes.items():
    verifier(f"aucune valeur du banc dans {nom}", not BANC.search(t), (BANC.search(t) or [""])[0])

# ======================================================================= 2. production simulée
install = lire("install.sh")
pare_feu = lire("bin", "ianpf-pare-feu")
m10 = re.search(r'(?ms)^if \[ "\$MODE" = banc \]; then DOM=.*?^fi\n', install)
verifier("install.sh : bloc M10 (relais de la passerelle) trouvé", bool(m10))
calc_mail = "\n".join(l for l in pare_feu.splitlines() if re.match(r'^(MAIL=|\[ "\$\{MAIL_PASSERELLE)', l))
verifier("bin/ianpf-pare-feu : calcul de MAIL trouvé", "MAIL=" in calc_mail)
ligne_25 = next((l for l in pare_feu.splitlines() if "tcp dport 25 accept" in l and "$( if" in l), "")
cond_25 = re.search(r"\$\( if (.*?); then", ligne_25)
verifier("bin/ianpf-pare-feu : condition d'ouverture du port 25 trouvée", bool(cond_25), ligne_25)

bash = shutil.which("bash")
if not bash or os.name != "posix":
    verifier("partie 2 jouée (bash sous Linux ou WSL requis : jamais sautée en silence)", False)
elif m10 and cond_25:
    t = tempfile.mkdtemp(prefix="essai-mail-")
    conf = os.path.join(t, "ianpf.conf")
    with open(conf, "w", encoding="utf-8") as f:
        f.write(modele)
    # sed de production d'install.sh (MODE, NETNS, PONT) + éventuel bloc DUR-2 de migration, appliqués à la copie
    script = f"""
set -u
MODE=production
sed -i -e 's/^MODE=.*/MODE=production/' -e 's/^NETNS=.*/NETNS=/' -e 's/^PONT=.*/PONT=br0/' '{conf}'
. '{RACINE}/bin/ianpf-conf.sh'; ianpf_charger_conf '{conf}'
postconf() {{ shift; for a in "$@"; do echo "POSTCONF $a"; done; }}
{m10.group(0)}
{calc_mail}
echo "MAIL=$MAIL"
if {cond_25.group(1)}; then echo "PORT25=ouvert"; else echo "PORT25=ferme"; fi
"""
    p = subprocess.run([bash, "-c", script], capture_output=True, text=True, timeout=60)
    out = p.stdout
    verifier("production : chargement et bloc M10 sans erreur", p.returncode == 0, p.stderr[-400:])
    verifier("production : relay_domains VIDE (Postfix ne relaie rien)", "POSTCONF relay_domains =\n" in out, out)
    verifier("production : aucune route vers un serveur interne (transport_maps vide)",
             "POSTCONF transport_maps =\n" in out and "10.99" not in out, out)
    verifier("production : MAIL=non pour le pare-feu", "MAIL=non" in out, out)
    verifier("production : port 25 de la box FERMÉ", "PORT25=ferme" in out, out)
    plus_tard("production : Postfix n'écoute que sur la boucle locale (inet_interfaces = loopback-only)",
              "POSTCONF inet_interfaces = loopback-only" in out)
    # passerelle demandée mais incomplète : jamais ouverte
    with open(conf, "w", encoding="utf-8") as f:
        f.write(modele.replace("MAIL_PASSERELLE=non", "MAIL_PASSERELLE=oui"))
    p = subprocess.run([bash, "-c", script], capture_output=True, text=True, timeout=60)
    plus_tard("production : MAIL_PASSERELLE=oui SANS domaine ni serveur → port 25 toujours fermé", "PORT25=ferme" in p.stdout)
    # passerelle complète : ouverte (l'administrateur l'a voulue)
    with open(conf, "w", encoding="utf-8") as f:
        f.write(modele.replace("MAIL_PASSERELLE=non", "MAIL_PASSERELLE=oui").replace("DOMAINE_MAIL=\n", "DOMAINE_MAIL=client.fr\n")
                .replace("SERVEUR_MAIL=\n", "SERVEUR_MAIL=192.168.1.20\n"))
    p = subprocess.run([bash, "-c", script], capture_output=True, text=True, timeout=60)
    verifier("production : passerelle COMPLÈTE activée par l'administrateur → relais vers SON serveur, port 25 ouvert",
             "POSTCONF relay_domains = client.fr" in p.stdout and "[192.168.1.20]:25" in p.stdout and "PORT25=ouvert" in p.stdout,
             p.stdout + p.stderr[-300:])
    # D-COU-1 (COU-10/13/14) : bloc Postfix extrait et joué avec un postconf simulé, passerelle fermée puis ouverte
    cou = re.search(r"(?ms)^# --- D-COU-1 \(audit courrier\) : début.*?^# --- fin du bloc Postfix COU-10/13/14\n", install)
    verifier("install.sh : bloc Postfix COU-10/13/14 trouvé", bool(cou))
    if cou:
        for passerelle, dom in (("non", ""), ("oui", "client.fr")):
            d = tempfile.mkdtemp(prefix="essai-cou-")
            bloc = cou.group(0).replace("/etc/postfix/", d + "/").replace("/etc/ianpf/", d + "/")
            sc = f"""set -u
MODE=production; MAIL_PASSERELLE={passerelle}; DOM={dom}; MAIL_SERVEURS_ENVOI="192.168.1.25 pas-une-ip"
postconf() {{ shift; for a in "$@"; do echo "POSTCONF $a"; done; }}
postmap() {{ :; }}; chown() {{ :; }}; mkdir() {{ :; }}
{bloc}"""
            p = subprocess.run([bash, "-c", sc], capture_output=True, text=True, timeout=60)
            o = p.stdout
            lire_t = lambda n: open(os.path.join(d, n), encoding="utf-8").read()
            verifier(f"COU-10 ({passerelle}) : aucune boîte locale (root@[IP] -> erreur 5.1.1)",
                     p.returncode == 0 and "POSTCONF local_transport = error:5.1.1 pas de boite locale" in o
                     and "POSTCONF local_recipient_maps =\n" in o and "POSTCONF alias_maps =\n" in o, o + p.stderr[-300:])
            verifier(f"COU-13 ({passerelle}) : débits et erreurs bornés, 2 Go libres exigés",
                     all(f"POSTCONF {x}" in o for x in ("smtpd_client_connection_rate_limit = 30", "smtpd_recipient_limit = 100",
                                                        "smtpd_hard_error_limit = 5", "queue_minfree = 2147483648")))
            verifier(f"COU-14 ({passerelle}) : carte Rspamd et refus Postfix du domaine interne "
                     + ("remplis" if dom else "vides (passerelle fermée)"),
                     lire_t("mail-domaine-interne.map").strip() == dom
                     and ((dom + " REJECT") in lire_t("ianpf-expediteur-interne")) == bool(dom)
                     and "check_sender_access hash:" in o)
            verifier(f"COU-14 ({passerelle}) : exceptions = serveurs d'envoi déclarés valides seulement",
                     lire_t("ianpf-serveurs-envoi.cidr") == "192.168.1.25/32 OK\n", lire_t("ianpf-serveurs-envoi.cidr"))
            shutil.rmtree(d, ignore_errors=True)
    courrier = re.search(r"(?ms)^cat > \$UNITS/ianpf-courrier.service <<EOF\n(.*?)^EOF$", install)
    u = courrier.group(1) if courrier else ""
    verifier("COU-1/3/11/12 : unité ianpf-courrier (notify, chien de garde, groupe clamav, antivirus exigé, on-failure)",
             all(x in u for x in ("Type=notify", "NotifyAccess=main", "WatchdogSec=120", "SupplementaryGroups=clamav",
                                  "Environment=IANPF_COURRIER_ANTIVIRUS=$AV_COURRIER", "Restart=on-failure"))
             and "Restart=always" not in u)
    verifier("COU-8/11 : clamd (limites, alertes, socket 660 groupe clamav)",
             all(x in install for x in ('"MaxScanSize 200M"', '"AlertExceedsMax yes"', '"AlertEncryptedDoc yes"',
                                        '"LocalSocketMode 660"', '"LocalSocketGroup clamav"')))
    verifier("COU-15 : bannière sans logiciel, TLS interne au choix", "smtpd_banner = $myhostname ESMTP" in install
             and "smtp_tls_fingerprint_cert_match" in install)
    des = lire("bin", "ianpf-desinstaller")
    verifier("COU-22 : désinstallation des nouveaux modèles Rspamd, contrôleur, carte, paquets marqués",
             all(x in des for x in ("actions.conf composites.conf multimap.conf logging.inc", "worker-controller.inc",
                                    "mail-domaine-interne.map", "paquets-courrier-ianpf", "remettre /etc/redis/redis.conf")))

# ======================================================================= 3. changements confiés aux autres agents
# 10/12/2026 : l'ancienne forme exigeait le sed JUSTE après le « if » ; install.sh y a depuis ajouté le sed MODE/NETNS
# du banc (même bloc) → « ATTENTE » à tort au passage 10. Même exigence, mesurée sur le BLOC : toute ligne qui pose
# MAIL_PASSERELLE=oui ou les valeurs d'exemple (exemple-interne.test, 10.99.0.30) dans /etc/ianpf est dans un bloc banc.
verifier("install.sh : valeurs d'exemple de la passerelle posées au BANC seulement (bloc DUR-2 du premier dépôt)",
         dans_bloc_banc(install, "s/^MAIL_PASSERELLE=.*/MAIL_PASSERELLE=oui/")
         and dans_bloc_banc(install, "s/^DOMAINE_MAIL=.*/DOMAINE_MAIL=exemple-interne.test/")
         and dans_bloc_banc(install, "s/^SERVEUR_MAIL=.*/SERVEUR_MAIL=10.99.0.30/"))
# p32n1 (18/12) : 937cc39 a élargi la migration (valeurs entre guillemets acceptées) ; l'essai cherchait le TEXTE de
# l'ancien grep -> échec sur un produit juste. Désormais le bloc DUR-2 d'install.sh est JOUÉ (bash) sur 4 modèles de
# production : valeurs du banc nues ou entre guillemets -> passerelle refermée ; vraies valeurs -> rien ne change.
def migration_dur2():
    m = re.search(r"(?ms)^# audit interne DUR-2[^\n]*\n(if \[ \$MODE = production \].*?^fi)$", install)
    if not m:
        return False, "bloc DUR-2 introuvable dans install.sh"
    if not bash or os.name != "posix":
        return False, "bash sous Linux ou WSL requis (jamais sauté en silence)"
    cas = [('DOMAINE_MAIL=exemple-interne.test', 'SERVEUR_MAIL=10.99.0.30', True),
           ('DOMAINE_MAIL="exemple-interne.test"', 'SERVEUR_MAIL="10.99.0.30"', True),
           ('DOMAINE_MAIL=client.fr', 'SERVEUR_MAIL=10.99.0.30', False),
           ('DOMAINE_MAIL="exemple-interne.test"', 'SERVEUR_MAIL=192.168.1.25', False)]
    t = tempfile.mkdtemp(prefix="essai-dur2-")
    try:
        for dom, srv, refermer in cas:
            conf = os.path.join(t, "ianpf.conf")
            with open(conf, "w", encoding="utf-8") as f:
                f.write(f"MAIL_PASSERELLE=oui\n{dom}\n{srv}\n")
            bloc = m.group(1).replace("/etc/ianpf/ianpf.conf", conf)
            p = subprocess.run([bash, "-c", "set -u\nMODE=production\n" + bloc], capture_output=True, text=True, timeout=60)
            c = open(conf, encoding="utf-8").read()
            ferme = "MAIL_PASSERELLE=non" in c and "\nDOMAINE_MAIL=\n" in c and "\nSERVEUR_MAIL=\n" in c
            if p.returncode != 0 or ferme != refermer:
                return False, f"{dom} {srv} : rc={p.returncode} refermée={ferme} (attendu {refermer})"
        return True, ""
    finally:
        shutil.rmtree(t, ignore_errors=True)


_ok_dur2, _det_dur2 = migration_dur2()
verifier("install.sh : box de production posée avec l'ancien modèle → passerelle refermée (migration DUR-2, jouée)",
         _ok_dur2, _det_dur2)
plus_tard("install.sh : Postfix sur la boucle locale quand la passerelle est fermée",
          '"inet_interfaces = loopback-only"' in install and '"inet_interfaces = all" "mydestination ="' not in install)
plus_tard("bin/ianpf-pare-feu : port 25 seulement si MAIL_PASSERELLE=oui ET domaine ET serveur",
          '[ "${MAIL_PASSERELLE:-non}" = oui ] && [ -n "${DOMAINE_MAIL:-}" ] && [ -n "${SERVEUR_MAIL:-}" ] && MAIL=oui' in pare_feu)

print(f"\n== essai-passerelle-mail-fermee : {ok} OK, {ko} échec(s)")
print(f"ok={ok} ko={ko}")
sys.exit(1 if ko else 0)
