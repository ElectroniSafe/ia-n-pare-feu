#!/usr/bin/env python3
# IA-N Pare-feu — essai LOCAL (sans root, sans banc) du verrou de connexion côté root après l'audit interne
# (domaine « interface, connexion et sessions », 09/12/2026). Le VRAI code de agent/ianpf_action.py (a_connexion,
# a_verifier_code, auth_*) est appelé, chemins redirigés vers un dossier temporaire. Montre :
#   AUT-1 : un poste attaquant est bloqué ; un AUTRE poste se connecte encore ; l'ACCÈS DE SECOURS (console locale,
#           poste d'administration déclaré, adresse d'une connexion réussie) fonctionne même pendant un verrou global ;
#           délai qui augmente à la récidive ; dernier recours global très haut, tracé « critique ».
#   AUT-2 : réponse bloquée aussi longue qu'un vrai essai ; 2e facteur de connexion séparé de l'élévation.
#   AUT-5 : verrou tenu en mémoire si le fichier ne peut pas être écrit.  AUT-7 : rafale parallèle bornée à 5.
#   AUT-12 : fin de blocage plafonnée au chargement.
# Usage : python3 banc/essai-verrou-connexion.py      (Linux, WSL ou Windows)
# Licence : GPL-3.0-or-later
import base64, concurrent.futures, hashlib, json, os, secrets, shutil, sys, tempfile, time

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = tempfile.mkdtemp(prefix="ianpf-verrou-")
os.environ["IANPF_CONF"] = os.path.join(TMP, "ianpf.conf")
os.environ["IANPF_ADMINS_RECENTS"] = os.path.join(TMP, "admin-adresses.json")
for _k, _v in (("IANPF_VPN_DIR", "vpn-etc"), ("IANPF_VPN_VAR", "vpn-var"), ("IANPF_VPN_CONTRAT", "vpn-utilisateurs.json"),
               ("IANPF_VPN_SOCK", "vpn-portail.sock")):
    os.environ[_k] = os.path.join(TMP, _v)
sys.path.insert(0, os.path.join(RACINE, "agent"))
import ianpf_commun as C
import ianpf_action as A

OK = [0, 0]
MDP = "mot-de-passe-essai-" + secrets.token_hex(4)
SECRET = base64.b32encode(secrets.token_bytes(20)).decode()


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK   " if cond else "ECHEC"), nom, ("— " + str(detail)) if detail != "" and not cond else "", flush=True)


def conf(postes_admin=""):
    with open(os.environ["IANPF_CONF"], "w", encoding="utf-8") as f:
        f.write(f'MODE="banc"\nLANGUE="fr"\nPOSTES_ADMIN="{postes_admin}"\n')


os.makedirs(os.path.join(TMP, "lib"), exist_ok=True)
C.EVTS = os.path.join(TMP, "lib", "evenements.jsonl")
C.VERROU = os.path.join(TMP, "lib", ".verrou")
C.ETAT = os.path.join(TMP, "lib", "etat.json")
C.ADMINS_RECENTS = os.environ["IANPF_ADMINS_RECENTS"]
A.ADMIN = os.path.join(TMP, "admin.json")
A.AUTH_ETAT = os.path.join(TMP, "lib", "auth-verrou.json")
A.CODE_INSTALL = os.path.join(TMP, "code-installation")
conf()
sel = secrets.token_bytes(16)
A.ecrire_json_root(A.ADMIN, {"utilisateur": "admin", "totp": SECRET, "dernier_pas": -1,
                             "mdp": sel.hex() + "$" + hashlib.scrypt(MDP.encode(), salt=sel, n=2 ** 15, r=8, p=1, maxmem=2 ** 26).hex()})


def pas_neuf():
    """Code à 6 chiffres jamais encore utilisé (dernier_pas remis à zéro : un code n'est jamais accepté deux fois)."""
    a = json.load(open(A.ADMIN)); a["dernier_pas"] = -1; A.ecrire_json_root(A.ADMIN, a)
    if time.time() % 30 > 25:
        time.sleep(30 - time.time() % 30 + 0.5)
    return A.totp(SECRET, int(time.time() // 30))


def cnx(ip, mdp=None, code=None, utilisateur="admin"):
    return A.a_connexion({"utilisateur": utilisateur, "mdp": MDP if mdp is None else mdp,
                          "code": pas_neuf() if code is None else code, "ip": ip})


def remise_a_zero():
    for f in (A.AUTH_ETAT, C.ADMINS_RECENTS):
        if os.path.exists(f):
            os.remove(f)
    A._AUTH_MEMOIRE.update(etat=None, ecriture_ko=False)
    conf()


def evenements():
    try:
        return [json.loads(l) for l in open(C.EVTS, encoding="utf-8")]
    except OSError:
        return []


# ------------------------------------------------------------------ AUT-1 a) un poste attaquant est bloqué
remise_a_zero()
for _ in range(A.AUTH_PAR_IP):
    cnx("192.168.10.66", mdp="faux")
r = cnx("192.168.10.66")
verifier("AUT-1 poste attaquant (5 mots de passe faux) : BLOQUÉ, même avec les bons identifiants",
         r["valide"] is False and r["bloque_min"] >= 14, r)
# b) un autre poste peut encore se connecter
r = cnx("192.168.10.20")
verifier("AUT-1 un AUTRE poste (jamais vu) se connecte normalement", r["valide"] is True, r)
# ancien défaut : 30 échecs de 6 adresses suffisaient à tout bloquer ; plus maintenant
remise_a_zero()
for i in range(6):
    for _ in range(A.AUTH_PAR_IP):
        cnx(f"192.168.11.{i + 1}", mdp="faux", utilisateur="inconnu")
r = cnx("192.168.10.21")
verifier("AUT-1 30 échecs depuis 6 adresses (ancien verrou global) : un autre poste se connecte encore", r["valide"] is True, r)
verifier("AUT-1 les 6 adresses attaquantes restent bloquées",
         all(A.auth_bloque(A._auth_charger(), f"192.168.11.{i + 1}", "mdp") >= 14 for i in range(6)))
# délai qui augmente : 2e blocage de la même adresse dans les 24 h = 30 min
e = A._auth_charger(); e["bloque_ip"]["192.168.11.1"] = time.time() - 1; A._auth_sauver(e)
for _ in range(A.AUTH_PAR_IP):
    cnx("192.168.11.1", mdp="faux", utilisateur="inconnu")
m = A.auth_bloque(A._auth_charger(), "192.168.11.1", "mdp")
verifier("AUT-1 récidive de la même adresse : blocage qui DOUBLE (30 min)", 29 <= m <= 31, m)

# ------------------------------------------------------------------ c) accès de secours pendant un verrou du COMPTE
remise_a_zero()
A.noter_adresse_admin("192.168.10.5")            # connexion réussie hier : adresse retenue
conf(postes_admin="192.168.10.7")                # poste d'administration déclaré (« Ajouter mon poste »)
for i in range(A.AUTH_COMPTE):                    # attaque répartie qui connaît l'identifiant « admin »
    cnx(f"192.168.12.{i + 1}", mdp="faux")
r = cnx("192.168.10.30")
verifier(f"AUT-1 {A.AUTH_COMPTE} mots de passe faux sur le compte (adresses différentes) : poste INCONNU refusé",
         r["valide"] is False and r["bloque_min"] >= 14, r)
verifier("AUT-1 verrou du compte tracé « critique »",
         any(x.get("cle") == "msg.verrou_connexion" and x.get("gravite") == "critique" for x in evenements()))
for ip, nom in (("127.0.0.1", "console locale de la box"), ("192.168.10.7", "poste d'administration déclaré"),
                ("192.168.10.5", "adresse d'une connexion réussie récente")):
    r = cnx(ip)
    verifier(f"AUT-1 ACCÈS DE SECOURS ({nom}) : connexion réussie pendant le verrou", r["valide"] is True, r)
# dernier recours global : très haut, épargne aussi le secours
remise_a_zero()
e = A._auth_charger(); e["global"] = [time.time()] * (A.AUTH_GLOBAL - 1); A._auth_sauver(e)
cnx("192.168.13.1", mdp="faux", utilisateur="x")
verifier(f"AUT-1 dernier recours ({A.AUTH_GLOBAL} échecs en 15 min) : poste inconnu refusé",
         cnx("192.168.13.2")["bloque_min"] >= 14)
verifier("AUT-1 dernier recours : la console locale se connecte", cnx("127.0.0.1")["valide"] is True)
verifier(f"AUT-1 plafond global « très haut » (≥ 300, était 30)", A.AUTH_GLOBAL >= 300)

# ------------------------------------------------------------------ AUT-2
# Déterministe (17/12/2026) : on ne compare plus deux durées (faux sous charge), on compte le TRAVAIL. Chaque appel
# à hashlib.scrypt fait par le code est relevé avec ses paramètres ; une réponse bloquée doit faire exactement le même
# calcul qu'un vrai essai (même nombre d'appels, mêmes n/r/p/maxmem, même sel, même longueur de mot de passe).
# C'est ce calcul qui fixe la durée ; le prouver vaut mieux qu'une mesure de temps, et ne dépend pas de la charge.
class _ScryptCompte:
    def __init__(self, vrai):
        self._vrai, self.appels = vrai, []
    def scrypt(self, mdp, **k):
        self.appels.append((len(mdp), k.get("salt"), k.get("n"), k.get("r"), k.get("p"), k.get("maxmem")))
        return self._vrai.scrypt(mdp, **k)
    def __getattr__(self, nom):
        return getattr(self._vrai, nom)
_vrai_hashlib = A.hashlib
A.hashlib = _ScryptCompte(_vrai_hashlib)
remise_a_zero()
A.hashlib.appels.clear(); cnx("192.168.14.1", mdp="faux-" + "x" * 9); vrai = list(A.hashlib.appels)
for _ in range(A.AUTH_PAR_IP - 1):
    cnx("192.168.14.1", mdp="faux")
A.hashlib.appels.clear(); r = cnx("192.168.14.1", mdp="faux-" + "y" * 9); bloque_calc = list(A.hashlib.appels)
A.hashlib = _vrai_hashlib
verifier("AUT-2 réponse bloquée : même calcul scrypt qu'un vrai essai (compté, pas chronométré)",
         r["bloque_min"] >= 14 and len(vrai) == 1 and bloque_calc == vrai and vrai[0][2] == 2 ** 15,
         f"bloque_min={r['bloque_min']} vrai={vrai} bloqué={bloque_calc}")

# ------------------------------------------------------------------ AUT-7 : rafale parallèle
remise_a_zero()
appels = [0]
vrai_totp = A.totp_valide
def compteur(*a, **k):
    appels[0] += 1
    return vrai_totp(*a, **k)
A.totp_valide = compteur
with concurrent.futures.ThreadPoolExecutor(16) as ex:
    list(ex.map(lambda i: cnx("192.168.15.1", mdp="faux", code="000000"), range(16)))
A.totp_valide = vrai_totp
verifier("AUT-7 rafale de 16 essais parallèles d'une adresse : 5 vérifications au plus", appels[0] <= A.AUTH_PAR_IP, appels[0])

# ------------------------------------------------------------------ AUT-5 : fichier non inscriptible
remise_a_zero()
vrai_etat = A.AUTH_ETAT
A.AUTH_ETAT = os.path.join(TMP, "absent", "sous", "auth-verrou.json")   # dossier inexistant : écriture impossible
# panne VOLONTAIRE (17/12/2026) : les lignes « verrou d'authentification : écriture impossible FileNotFoundError »
# sont gardées par l'essai et vérifiées ici, plus écrites dans la sortie (elles remontaient dans l'extrait « REFUS »
# de la porte, qui retient les lignes contenant « Error », et passaient pour une panne)
vrai_journal, JOURNAL_AUT5 = A.journal, []
A.journal = lambda *a: JOURNAL_AUT5.append(" ".join(str(x) for x in a))
try:
    for _ in range(A.AUTH_PAR_IP):
        cnx("192.168.16.1", mdp="faux")
    r = cnx("192.168.16.1")
finally:
    A.journal = vrai_journal
verifier("AUT-5 écriture du verrou impossible : blocage TENU en mémoire (pas d'essais illimités)", r["bloque_min"] >= 14, r)
verifier("AUT-5 panne injectée journalisée (« écriture impossible FileNotFoundError », gardé par l'essai)",
         any("écriture impossible FileNotFoundError" in l for l in JOURNAL_AUT5), JOURNAL_AUT5[:3])
A.AUTH_ETAT = vrai_etat

# ------------------------------------------------------------------ AUT-12 : horloge
remise_a_zero()
A._auth_sauver({"bloque_global": time.time() + 400 * 86400, "bloque_ip": {"192.168.17.1": time.time() + 400 * 86400}})
m = A.auth_bloque(A._auth_charger(), "192.168.17.1", "mdp")
verifier("AUT-12 fin de blocage à 400 jours (horloge fausse) : ramenée à 4 h au plus", 0 < m <= 241, m)

shutil.rmtree(TMP, ignore_errors=True)
print(f"\n{OK[0]}/{sum(OK)} essais réussis")
sys.exit(1 if OK[1] else 0)
