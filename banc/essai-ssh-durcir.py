#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE du durcissement SSH (audit interne DUR-3, 09/12/2026).
# Ne touche JAMAIS au vrai SSH : tout se passe dans un dossier temporaire, avec un faux « sshd » qui applique la
# règle « première valeur lue gagne » de sshd_config.d et sait échouer au test (« sshd -t ») sur demande.
#   1. modèles : root sans mot de passe, essais et délai bornés, algorithmes modernes, ni port ni adresse d'écoute ;
#   2. bin/ianpf-ssh-durcir : « clés seules » posé SEULEMENT si personne n'est coupé (comptes, sessions en cours),
#      retour à l'état d'avant si « sshd -t » échoue, rien au banc sans --banc, SSH_CLES_SEULES=non respecté ;
#   3. règles nft de limitation de débit SSH proposées (contrôle de syntaxe « nft -c », si nft et root).
# Lancer en root sous Linux (WSL convient) :  python3 banc/essai-ssh-durcir.py   → code 0 si tout passe
# Licence : GPL-3.0-or-later
import json, os, re, shutil, stat, subprocess, sys, tempfile

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(RACINE, "bin", "ianpf-ssh-durcir")
MODELES = os.path.join(RACINE, "etc")
ok, ko = 0, 0


def verifier(nom, cond, detail=""):
    global ok, ko
    if cond:
        ok += 1
        print("OK   ", nom)
    else:
        ko += 1
        print("ECHEC", nom, detail)


def lire(p):
    with open(p, encoding="utf-8") as f:
        return f.read()


def directives(texte):
    d = {}
    for l in texte.splitlines():
        l = l.split("#", 1)[0].strip()
        if l:
            k, _, v = l.partition(" ")
            d.setdefault(k.lower(), v.strip())
    return d


# ======================================================================= 1. modèles
base = directives(lire(os.path.join(MODELES, "sshd-ianpf.conf")))
cles = directives(lire(os.path.join(MODELES, "sshd-ianpf-cles-seules.conf")))
verifier("modèle : root sans mot de passe (clé gardée)", base.get("permitrootlogin") == "prohibit-password")
verifier("modèle : MaxAuthTries bas (≤ 4)", int(base.get("maxauthtries", "99")) <= 4)
verifier("modèle : LoginGraceTime court (≤ 30 s)", int(base.get("logingracetime", "999")) <= 30)
verifier("modèle : pas de mot de passe vide", base.get("permitemptypasswords") == "no")
verifier("modèle : ni X11, ni agent, ni tunnel, renvoi TCP local seulement",
         base.get("x11forwarding") == "no" and base.get("allowagentforwarding") == "no"
         and base.get("permittunnel") == "no" and base.get("allowtcpforwarding") == "local")
verifier("modèle de base : NE coupe PAS le mot de passe (jamais d'administrateur coupé par ce fichier)",
         "passwordauthentication" not in base and "authenticationmethods" not in base
         and "kbdinteractiveauthentication" not in base)
verifier("modèle de base : ni Port, ni ListenAddress, ni AllowUsers (accès existant inchangé)",
         not ({"port", "listenaddress", "allowusers", "allowgroups", "denyusers", "denygroups"} & set(base)))
alg = ",".join(base.get(k, "") for k in ("kexalgorithms", "ciphers", "macs"))
verifier("modèle : algorithmes modernes (ni CBC, ni SHA-1, ni DH classique, MAC « etm » seulement)",
         base.get("kexalgorithms") and not re.search(r"cbc|sha1|diffie-hellman|3des|arcfour|md5", alg)
         and all(m.endswith("-etm@openssh.com") for m in base.get("macs", "").split(",")), alg)
verifier("modèle : hybride post-quantique proposé en premier", base.get("kexalgorithms", "").startswith("mlkem768x25519-sha256"))
verifier("modèle « clés seules » : mot de passe et clavier interactif coupés, clé exigée",
         cles.get("passwordauthentication") == "no" and cles.get("kbdinteractiveauthentication") == "no"
         and cles.get("authenticationmethods") == "publickey")

# ======================================================================= 2. script (faux sshd)
if os.name != "posix" or os.geteuid() != 0 or not shutil.which("bash"):
    print("(partie 2 sautée : lancer en root sous Linux ou WSL)")
else:
    FAUX_SSHD = r'''#!/bin/bash
# faux sshd : -t échoue si un fichier contient « IANPF_ESSAI_INVALIDE », ou si FAUX_SSHD_ECHEC=oui et que le 10-ianpf.conf
# NOUVEAU (KexAlgorithms) est en place (OpenSSH trop ancien pour l'algorithme) ; -T : première valeur lue gagne (sshd_config.d trié), puis valeurs par défaut d'OpenSSH
D=${FAUX_SSHD_DIR:?}
if [ "$1" = -t ]; then
  grep -lq IANPF_ESSAI_INVALIDE "$D"/*.conf 2>/dev/null && { echo "ligne invalide" >&2; exit 255; }
  [ "${FAUX_SSHD_ECHEC:-}" = oui ] && grep -q '^KexAlgorithms' "$D/10-ianpf.conf" 2>/dev/null     && { echo "Bad SSH2 KexAlgorithms 'mlkem768x25519-sha256'" >&2; exit 255; }
  exit 0
fi
{ cat "$D"/*.conf 2>/dev/null; printf 'maxauthtries 6\npasswordauthentication yes\nport 22\nlogingracetime 120\nauthorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2\n'; } \
  | sed 's/#.*//' | awk 'NF{k=tolower($1); if(!(k in v)){v[k]=1; $1=k; print}}'
'''
    racine = tempfile.mkdtemp(prefix="essai-ssh-")

    def monter(cas, comptes, sessions="", journal="", conf="MODE=production\n", avant=None, echec=False):
        """comptes : liste (nom, statut, a_une_cle) ; renvoie (code, sortie, dossier sshd_config.d, état)."""
        t = os.path.join(racine, cas)
        d = os.path.join(t, "sshd_config.d")
        os.makedirs(d)
        for nom, contenu in (avant or {}).items():
            with open(os.path.join(d, nom), "w") as f:
                f.write(contenu)
        sshd = os.path.join(t, "sshd")
        with open(sshd, "w") as f:
            f.write(FAUX_SSHD)
        os.chmod(sshd, 0o755)
        lignes, statuts = [], []
        for i, (nom, st, cle) in enumerate(comptes):
            home = os.path.join(t, "home", nom)
            os.makedirs(os.path.join(home, ".ssh"))
            if cle:
                with open(os.path.join(home, ".ssh", "authorized_keys"), "w") as f:
                    f.write("# commentaire\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEssaiEssaiEssaiEssaiEssaiEssaiEssaiEssai essai\n")
            lignes.append(f"{nom}:x:{1000 + i}:{1000 + i}::{home}:/bin/bash")
            statuts.append(f"{nom} {st}")
        lignes.append("ianpf-ui:x:990:990::/nonexistent:/usr/sbin/nologin")
        fichiers = {"passwd": "\n".join(lignes) + "\n", "statuts": "\n".join(statuts) + "\n", "sessions": sessions,
                    "journal": journal, "ianpf.conf": conf, "sshd_config": f"Include {d}/*.conf\nPort 22\n"}
        for n, c in fichiers.items():
            with open(os.path.join(t, n), "w") as f:
                f.write(c)
        env = dict(os.environ, IANPF_SSHD=sshd, IANPF_SSHD_DIR=d, IANPF_SSHD_MAIN=os.path.join(t, "sshd_config"),
                   IANPF_CONF=os.path.join(t, "ianpf.conf"), IANPF_SSH_ETAT=os.path.join(t, "ssh-etat.json"),
                   IANPF_ESSAI_PASSWD=os.path.join(t, "passwd"), IANPF_ESSAI_STATUTS=os.path.join(t, "statuts"),
                   IANPF_ESSAI_SESSIONS=os.path.join(t, "sessions"), IANPF_ESSAI_JOURNAL=os.path.join(t, "journal"),
                   FAUX_SSHD_DIR=d, FAUX_SSHD_ECHEC="oui" if echec else "")
        args = ["bash", SCRIPT, "--modeles", MODELES] + (["--banc"] if "MODE=banc" in conf and cas.endswith("forcé") else [])
        p = subprocess.run(args, env=env, capture_output=True, text=True, timeout=60)
        etat = {}
        if os.path.exists(env["IANPF_SSH_ETAT"]):
            etat = json.load(open(env["IANPF_SSH_ETAT"]))
        return p.returncode, p.stdout + p.stderr, d, etat

    def present(d, n):
        return os.path.exists(os.path.join(d, n))

    SESS = "0 0 10.0.0.1:22 10.0.0.5:51234\n"
    J_CLE = "Accepted publickey for admin from 10.0.0.5 port 51234 ssh2: ED25519 SHA256:x\n"
    J_MDP = "Accepted password for admin from 10.0.0.5 port 51234 ssh2\n"
    J_KBD = "Accepted keyboard-interactive/pam for admin from 10.0.0.5 port 51234 ssh2\n"

    c, out, d, e = monter("A-compte-sans-cle", [("admin", "P", True), ("technicien", "P", False)])
    verifier("A : réglages de base posés", c == 0 and present(d, "10-ianpf.conf"), out)
    verifier("A : un compte entre par mot de passe sans clé → mot de passe GARDÉ (« clés seules » absent)",
             not present(d, "11-ianpf-cles-seules.conf"), out)
    verifier("A : état « mot de passe actif », nombres seulement (aucun nom de compte)",
             e.get("mot_de_passe") == "actif" and e.get("comptes_sans_cle") == 1 and "technicien" not in json.dumps(e), e)
    verifier("A : avertissement bien visible", "MOT DE PASSE SSH ENCORE ACCEPT" in out, out)

    c, out, d, e = monter("B-tous-avec-cle", [("admin", "P", True), ("secours", "L", False)], sessions=SESS, journal=J_CLE)
    verifier("B : tous les comptes à mot de passe ont une clé, session en cours par clé → « clés seules » posé",
             c == 0 and present(d, "11-ianpf-cles-seules.conf"), out)
    verifier("B : mot de passe effectivement coupé (sshd -T)", e.get("mot_de_passe") == "coupe", e)

    c, out, d, e = monter("C-session-mot-de-passe", [("admin", "P", True)], sessions=SESS, journal=J_CLE + J_MDP)
    verifier("C : session en cours entrée par MOT DE PASSE → jamais coupée (« clés seules » absent)",
             c == 0 and not present(d, "11-ianpf-cles-seules.conf"), out)
    c, out, d, e = monter("C2-session-clavier", [("admin", "P", True)], sessions=SESS.replace("10.0.0.5", "[::ffff:10.0.0.5]"), journal=J_KBD)
    verifier("C2 : session « keyboard-interactive/pam » (adresse IPv4 en notation IPv6) → mot de passe gardé",
             not present(d, "11-ianpf-cles-seules.conf"), out)
    c, out, d, e = monter("D-session-inconnue", [("admin", "P", True)], sessions=SESS, journal="")
    verifier("D : méthode de la session en cours inconnue (journal vide) → prudence, mot de passe gardé",
             not present(d, "11-ianpf-cles-seules.conf") and "inconnue" in e.get("raison", ""), e)
    c, out, d, e = monter("D2-aucune-cle", [("admin", "P", False)])
    verifier("D2 : aucun compte n'a de clé → mot de passe gardé", not present(d, "11-ianpf-cles-seules.conf"), out)

    ancien = "# ancien réglage de l'administrateur\nMaxAuthTries 5\n"
    c, out, d, e = monter("E-sshd-t-echoue", [("admin", "P", True)], avant={"10-ianpf.conf": ancien}, echec=True)
    verifier("E : « sshd -t » refuse → code 1, fichier d'avant REMIS à l'identique, « clés seules » non posé",
             c == 1 and lire(os.path.join(d, "10-ianpf.conf")) == ancien and not present(d, "11-ianpf-cles-seules.conf"), out)
    verifier("E : copie de sauvegarde .bak_ gardée", any(n.startswith("10-ianpf.conf.bak_") for n in os.listdir(d)), os.listdir(d))
    verifier("E : aucun fichier « .nouveau » laissé dans sshd_config.d", not any(n.endswith(".nouveau") for n in os.listdir(d)))
    c, out, d, e = monter("E2-config-deja-invalide", [("admin", "P", True)], avant={"50-autre.conf": "IANPF_ESSAI_INVALIDE\n"})
    verifier("E2 : configuration déjà invalide avant → rien posé, code 1", c == 1 and not present(d, "10-ianpf.conf"), out)

    c, out, d, e = monter("F-politique-non", [("admin", "P", True)], conf="MODE=production\nSSH_CLES_SEULES=non\n",
                          avant={"11-ianpf-cles-seules.conf": "PasswordAuthentication no\n"})
    verifier("F : SSH_CLES_SEULES=non → « clés seules » retiré (sauvegardé), base posée",
             c == 0 and not present(d, "11-ianpf-cles-seules.conf") and present(d, "10-ianpf.conf"), out)

    c, out, d, e = monter("G-nouveau-compte", [("admin", "P", True), ("nouveau", "P", False)],
                          avant={"11-ianpf-cles-seules.conf": lire(os.path.join(MODELES, "sshd-ianpf-cles-seules.conf"))})
    verifier("G : « clés seules » déjà posé + nouveau compte sans clé → JAMAIS rouvert en silence",
             present(d, "11-ianpf-cles-seules.conf"), out)

    c, out, d, e = monter("H-banc", [("admin", "P", True)], conf="MODE=banc\n")
    verifier("H : MODE=banc sans --banc → rien posé sur le sshd du serveur du banc",
             c == 0 and not present(d, "10-ianpf.conf"), out)
    c, out, d, e = monter("H2-banc-forcé", [("admin", "P", True)], conf="MODE=banc\n")
    verifier("H2 : MODE=banc avec --banc → posé", present(d, "10-ianpf.conf"), out)

    c, out, d, e = monter("I-idempotent", [("admin", "P", True)], avant={"10-ianpf.conf": lire(os.path.join(MODELES, "sshd-ianpf.conf"))})
    verifier("I : déjà conforme → aucune copie .bak_ ni rechargement inutile",
             c == 0 and not any(".bak_" in n for n in os.listdir(d)), os.listdir(d))
    shutil.rmtree(racine, ignore_errors=True)

# ======================================================================= 3. règles nft proposées (DUR-3)
REGLES_NFT = """
table inet essai_ianpf_ssh {
  set ssh_debit { type ipv4_addr; size 4096; flags dynamic,timeout; timeout 2m; }
  set ssh_debit6 { type ipv6_addr; size 4096; flags dynamic,timeout; timeout 2m; }
  chain box {
    type filter hook input priority 0; policy accept;
    tcp dport 22 ct state new meta nfproto ipv4 add @ssh_debit { ip saddr limit rate over 6/minute burst 10 packets } counter drop comment "SSH : nouvelles connexions bornées par adresse (DUR-3)"
    tcp dport 22 ct state new meta nfproto ipv6 add @ssh_debit6 { ip6 saddr limit rate over 6/minute burst 10 packets } counter drop comment "SSH : nouvelles connexions bornées par adresse IPv6 (DUR-3)"
  }
}
"""
if os.name == "posix" and os.geteuid() == 0 and shutil.which("nft"):
    with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as f:
        f.write(REGLES_NFT)
    p = subprocess.run(["nft", "-c", "-f", f.name], capture_output=True, text=True)
    os.unlink(f.name)
    verifier("nft : règles de limitation de débit SSH acceptées (contrôle seul, rien chargé)", p.returncode == 0, p.stderr)
else:
    print("(partie 3 sautée : nft absent ou pas root)")

# ======================================================================= 4. changements confiés aux autres agents
# (« ATTENTE » tant qu'ils ne sont pas appliqués ; échec seulement avec --complet)
attente = 0


def plus_tard(nom, cond):
    global ok, ko, attente
    if cond:
        ok += 1
        print("OK     ", nom)
    elif "--complet" in sys.argv:
        ko += 1
        print("ECHEC  ", nom)
    else:
        attente += 1
        print("ATTENTE", nom)


install = lire(os.path.join(RACINE, "install.sh"))
pf = lire(os.path.join(RACINE, "bin", "ianpf-pare-feu"))
rs = lire(os.path.join(RACINE, "bin", "ianpf-reseau"))
plus_tard("install.sh : bin/ianpf-ssh-durcir lancé en production", "/opt/ianpf/bin/ianpf-ssh-durcir" in install)
plus_tard("install.sh : CrowdSec surveille SSH depuis le réseau local (liste blanche filtrée sur service != ssh)",
          "ianpf/reseau-local" in install and "evt.Meta.service != 'ssh'" in install and "ianpf/boucle-locale" in install)
plus_tard("bin/ianpf-pare-feu (pont) : ensembles et règle de débit SSH",
          "set ssh_debit {" in pf and "add @ssh_debit { ip saddr limit rate over" in pf and "add @ssh_debit6" in pf)
plus_tard("bin/ianpf-reseau (routeur) : ensembles et règle de débit SSH",
          "set ssh_debit {" in rs and "add @ssh_debit { ip saddr limit rate over" in rs and "add @ssh_debit6" in rs)

print(f"\n{ok} réussi(s), {ko} échec(s), {attente} en attente d'un autre agent")
sys.exit(1 if ko else 0)
