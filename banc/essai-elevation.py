#!/usr/bin/env python3
# IA-N Pare-feu — essai de la reconfirmation par code (« mode sudo ») et du mode simple / avancé.
# Sans root, sans toucher /etc/ianpf : tout vit dans un dossier temporaire (chemins du service d'actions
# redirigés, effets système remplacés par des témoins qui notent l'appel).
#   python3 banc/essai-elevation.py service     service d'actions sur une VRAIE socket Unix (Linux, WSL),
#                                               interrogé par ui/ianpf_action_client.py, comme l'interface
#   python  banc/essai-elevation.py interface   interface FastAPI (TestClient https), service d'actions
#                                               appelé dans le même processus (fastapi + httpx requis)
# Code de sortie 0 = tous les essais passent.
# Licence : GPL-3.0-or-later
import base64, hashlib, hmac, json, os, re, secrets, shutil, struct, sys, tempfile, threading, time

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.dirname(ICI)
TMP = tempfile.mkdtemp(prefix="ianpf-elev-")
os.environ["IANPF_CONF"] = os.path.join(TMP, "ianpf.conf")
os.environ["IANPF_LANGUES"] = os.path.join(RACINE, "ui", "langues")
os.environ["IANPF_ACTION_SOCK"] = os.path.join(TMP, "action.sock")
# IA locale en un clic : fichier épinglé du dépôt, état et dossiers dans le dossier temporaire (rien n'est téléchargé)
os.environ["IANPF_IA_LOCALE_EPINGLE"] = os.path.join(RACINE, "etc", "ia-locale.json")
os.environ["IANPF_IA_CLE_FICHIER"] = os.path.join(TMP, "ia-cle")   # clé de chiffrement des clés d'API : jamais /etc
for _k, _v in (("IANPF_IA_LOCALE_ETAT", "ia-locale-etat.json"), ("IANPF_IA_LOCALE_VAR", "ia-locale-var"),
               ("IANPF_IA_LOCALE_OPT", "ia-locale-opt"), ("IANPF_IA_LOCALE_UNITE", "ianpf-ollama.service")):
    os.environ[_k] = os.path.join(TMP, _v)
for _v in ("ia-locale-var", "ia-locale-opt"):   # posés vides par install.sh (l'action « installer » les exige)
    os.makedirs(os.path.join(TMP, _v), exist_ok=True)
# Passage 10 (10/12/2026) : 2 échecs au banc seulement, « PermissionError » (essai lancé sous serveur-1) :
#  - ia_decision accepter lisait les VRAIES propositions /var/lib/ianpf/ia (2770, compte ianpf-ia) : dossier de l'IA
#    dans le dossier temporaire, comme tous les autres chemins de l'essai ;
#  - M3 : le compte ianpf-ia EXISTE au banc (pas sur un poste de développement) -> servir_effets_ia faisait un chown
#    vers son groupe, interdit à un compte sans droits ; et l'appelant (l'essai) n'était ni ce compte ni « root en
#    session » (la batterie tourne dans une unité : root y est refusé, ROO-2). L'appelant est maintenant simulé comme
#    en PRODUCTION : le compte de l'IA = le compte qui lance l'essai, depuis l'unité ianpf-ia.service. Mêmes demandes,
#    mêmes attendus ; droits attendus = ceux du compte de l'IA (dossier 0750, socket 0660, groupe du compte).
os.environ["IANPF_IA_DOSSIER"] = os.path.join(TMP, "ia")
os.makedirs(os.environ["IANPF_IA_DOSSIER"], exist_ok=True)
if os.name == "posix":
    import pwd as _pwd
    os.environ["IANPF_UTILISATEUR_IA"] = _pwd.getpwuid(os.geteuid()).pw_name
# VPN (agent/ianpf_vpn.py, chemins lus à l'import) : tout dans le dossier temporaire, jamais /etc/ianpf/vpn
for _k, _v in (("IANPF_VPN_DIR", "vpn-etc"), ("IANPF_VPN_VAR", "vpn-var"), ("IANPF_VPN_CONTRAT", "vpn-utilisateurs.json"),
               ("IANPF_VPN_SOCK", "vpn-portail.sock")):
    os.environ[_k] = os.path.join(TMP, _v)
sys.path.insert(0, os.path.join(RACINE, "agent"))
sys.path.insert(0, os.path.join(RACINE, "ui"))
import ianpf_commun as C
import ianpf_action as A

MDP = "mot-de-passe-essai-" + secrets.token_hex(4)
SECRET = base64.b32encode(secrets.token_bytes(20)).decode()
TEMOINS = []
OK = [0, 0]


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK   " if cond else "ECHEC"), nom, ("— " + str(detail)) if detail != "" and not cond else "", flush=True)


def totp(pas):
    return A.totp(SECRET, pas)


def pas():
    return int(time.time() // 30)


def attendre_debut_de_pas():
    """Évite de commencer un essai à cheval sur deux pas de 30 s."""
    if time.time() % 30 > 24:
        time.sleep(30 - time.time() % 30 + 0.5)


def preparer():
    with open(os.environ["IANPF_CONF"], "w", encoding="utf-8") as f:
        f.write('ISOLEMENT_AUTO="oui"\nZONES_STRICTES="oui"\nSTATS_ANONYMES="oui"\nLISTE_BLANCHE=""\nLANGUE="fr"\nMODE="banc"\n')
    os.makedirs(os.path.join(TMP, "lib"), exist_ok=True)
    C.EVTS = os.path.join(TMP, "lib", "evenements.jsonl")
    C.VERROU = os.path.join(TMP, "lib", ".verrou")
    C.ETAT = os.path.join(TMP, "lib", "etat.json")
    C.AUTODEFENSE_DIR = os.path.join(TMP, "autodefense")
    A.ADMIN = os.path.join(TMP, "admin.json")
    A.AUTH_ETAT = os.path.join(TMP, "lib", "auth-verrou.json")       # verrou d'authentification root (audit H1)
    A.CODE_INSTALL = os.path.join(TMP, "code-installation")
    C.ADMINS_RECENTS = os.path.join(TMP, "lib", "admin-adresses.json")
    A.IA_CONF = os.path.join(TMP, "ia.json")
    A.CONF_PORTAIL = os.path.join(TMP, "portail.json")
    A.DOSSIER_PORTAIL = os.path.join(TMP, "portail")
    A.DEMANDE_PORTAIL = os.path.join(TMP, "portail", "demande.json")
    A.ETAT_ABONNEMENT = os.path.join(TMP, "portail", "abonnement.json")            # ABO : page Abonnement
    A.DEMANDE_ABONNEMENT = os.path.join(TMP, "portail", "abonnement-demande.json")
    A.LECTURES = {k: (os.path.join(TMP, "lib", os.path.basename(v[0])), v[1], v[2]) for k, v in A.LECTURES.items()}
    # porte p32h (17/12) : le choix « stats » de /reglages posait le VRAI /var/lib/ianpf/stats-oui sous root
    A.MARQUE_STATS = os.path.join(TMP, "lib", "stats-oui")
    sel = secrets.token_bytes(16)
    h = sel.hex() + "$" + hashlib.scrypt(MDP.encode(), salt=sel, n=2 ** 15, r=8, p=1, maxmem=2 ** 26).hex()
    A.ecrire_json_root(A.ADMIN, {"utilisateur": "admin", "mdp": h, "totp": SECRET, "dernier_pas": -1})
    # effets système -> témoins
    A.systemctl = lambda op, unite, delai=120: TEMOINS.append(("systemctl", op, unite)) or True
    A.unite_active = lambda unite: False
    # p32n1 (18/12) : la VRAIE unité lit (et efface) la demande qu'on lui dépose ; le témoin fait de même. Avant, la
    # demande de « paiement » restait sur le disque et « activation » était refusée « occupe » (verrou c4f5f44 : une
    # demande non lue de moins de 5 min n'est jamais remplacée), ce qui est le comportement voulu du produit
    def _lancer_temoin(unite, cmd, desc, netns=False, proprietes=()):
        TEMOINS.append(("unite", unite, cmd[-1]))
        if "--demande" in cmd:
            for d in (A.DEMANDE_ABONNEMENT, A.DEMANDE_PORTAIL):
                try:
                    os.remove(d)
                except OSError:
                    pass
        return True
    A.lancer_unite = _lancer_temoin
    A.lancer_installation = lambda nom: TEMOINS.append(("installer", nom))
    C.liberer = lambda ip, auteur="admin": TEMOINS.append(("liberer", ip)) or True
    C.debannir = lambda ip, auteur="administrateur", depuis="?": TEMOINS.append(("debannir", ip)) or {"fait": True}
    C.annuler_exception = lambda ip, auteur="administrateur", depuis="?": TEMOINS.append(("annuler_exception", ip)) or {"fait": True}
    C.isoler = lambda ip, cle, type_, auteur="agent", **k: TEMOINS.append(("isoler", ip)) or True

    class Inventaire:
        mac_valide = staticmethod(lambda mac: True)

        @staticmethod
        def mettre_en_zone_objets(mac, oui, auteur=""):
            TEMOINS.append(("objets", mac, oui)); return ""
    A._INV["m"] = Inventaire
    import ianpf_assistance as AS   # assistance : effet remplacé par un témoin (la logique a son propre banc)
    AS.action_interface = lambda q: TEMOINS.append(("assistance", q["op"])) or {}
    if os.name == "posix":
        sb = os.path.join(TMP, "ianpf-sauvegardes")
        with open(sb, "w") as f:
            f.write("#!/bin/sh\necho \"op=$1\"\n[ \"$1\" = restaurer ] && echo avant=@GMT-2026.01.01-00.00.00\nexit 0\n")
        os.chmod(sb, 0o755)
        A.SAUV_BIN = sb


def conf():
    return C.lire_conf()


def evenements():
    try:
        return [json.loads(l) for l in open(C.EVTS, encoding="utf-8")]
    except OSError:
        return []


# ------------------------------------------------------------------ essai 1 : service d'actions (socket Unix)
SENSIBLES = [
    ("conf ISOLEMENT_AUTO", "conf", {"reglages": {"ISOLEMENT_AUTO": "non"}}),
    ("conf ZONES_STRICTES", "conf", {"reglages": {"ZONES_STRICTES": "non"}}),
    ("conf STATS_ANONYMES", "conf", {"reglages": {"STATS_ANONYMES": "non"}}),
    ("conf LISTE_BLANCHE", "conf", {"reglages": {"LISTE_BLANCHE": "192.168.1.10"}}),
    ("conf LANGUE + ALERTE_COURRIEL", "conf", {"reglages": {"LANGUE": "de", "ALERTE_COURRIEL": "x@exemple.fr"}}),
    ("ia_conf", "ia_conf", {"fournisseur": "aucune"}),
    ("ia_locale installer", "ia_locale", {"op": "installer"}),
    ("portail relier", "portail", {"op": "relier", "licence": "ABCD-EFGH-IJKL", "url": A.URL_BANC}),
    ("portail delier", "portail", {"op": "delier"}),
    ("portail restaurer", "portail", {"op": "restaurer", "code": "A" * 30}),
    ("portail installer", "portail", {"op": "installer", "fichier": "ianpf-0.4.1.tar.gz"}),
    ("maj installer", "maj", {"op": "installer", "fichier": "ianpf-0.4.1.tar.gz"}),
    # ABO (11/12/2026) : payer, résilier, reprendre, saisir une clé = code ; lire, offres, etat : sans code
    ("abonnement paiement", "abonnement", {"op": "paiement", "offre": "an", "langue": "fr"}),
    ("abonnement resiliation", "abonnement", {"op": "resiliation"}),
    ("abonnement reprise", "abonnement", {"op": "reprise"}),
    ("abonnement activation", "abonnement", {"op": "activation", "licence": "IANPF-AAAAA-BBBBB-CCCCC-DDDDD"}),
    ("maj retour", "maj", {"op": "retour"}),
    ("sauvegardes restaurer", "sauvegardes", {"op": "restaurer", "nom": "@GMT-2026.01.01-00.00.00"}),
    ("sauvegardes degeler", "sauvegardes", {"op": "degeler"}),
    ("sauvegardes mdp", "sauvegardes", {"op": "mdp", "mdp": "un-mot-de-passe-long"}),
    ("liberer", "liberer", {"ip_cible": "192.168.1.50"}),
    ("debannir (09/12/2026 : lever un bannissement = code)", "debannir", {"ip_cible": "198.51.100.9"}),
    ("debannir_annuler_exception (D-DEBANNIR-2 = code)", "debannir_annuler_exception", {"ip_cible": "198.51.100.9"}),
    ("objets", "objets", {"mac": "02:00:00:00:00:01", "oui": True}),
    ("assistance autoriser", "assistance", {"op": "autoriser", "niveau": 2, "duree": 3600, "accord": "chaque", "empreinte": "0" * 64}),
    ("assistance accorder", "assistance", {"op": "accorder", "id": "d-aaaaaaaaaaaaaaaa"}),
    ("ia_decision accepter (audit B2)", "ia_decision", {"id": "0123456789ab", "accepter": True}),
]


def essai_service():
    import socket, ianpf_action_client as K
    A.UIDS.add(os.getuid())
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(K.SOCKET); srv.listen(16)

    def boucle():
        while True:
            s, _a = srv.accept()
            threading.Thread(target=lambda s=s: (A.servir_client(s), s.close()), daemon=True).start()
    threading.Thread(target=boucle, daemon=True).start()
    verifier("service joignable (ping)", K.appeler("ping").get("ok") is True)

    S1, S2 = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    avant = conf()
    for nom, action, p in SENSIBLES:
        r = K.appeler(action, p)
        verifier(f"sans élévation, refusé : {nom}", r.get("erreur") == "elevation_requise")
        r = K.appeler(action, {**p, "session": S1})
        verifier(f"session non confirmée, refusé : {nom}", r.get("erreur") == "elevation_requise")
    verifier("aucun effet sans élévation (réglages, témoins, ia.json)",
             conf() == avant and not TEMOINS and not os.path.exists(A.IA_CONF))

    # actions non sensibles : inchangées
    verifier("langue seule : sans code", K.appeler("conf", {"reglages": {"LANGUE": "it"}}).get("ok") is True
             and conf().get("LANGUE") == "it")
    verifier("isoler : sans code", K.appeler("isoler", {"ip_cible": "192.168.1.60"}).get("ok") is True)
    verifier("sauvegardes etat : sans code", K.appeler("sauvegardes", {"op": "etat"}).get("ok") is True)
    verifier("portail sauvegarder : sans code", K.appeler("portail", {"op": "sauvegarder"}).get("ok") is True)
    r = K.appeler("abonnement", {"op": "lire"})
    verifier("ABO : abonnement lire : sans code, AUCUNE opération lancée (aucune requête au portail)",
             r.get("ok") is True and not any(t[0] == "unite" and "abonnement" in t[1] for t in TEMOINS), r)
    for op in ("offres", "etat"):
        verifier(f"ABO : abonnement {op} : sans code", K.appeler("abonnement", {"op": op}).get("ok") is True)
    TEMOINS.clear()

    # durcissement 07/12 : isoler sans code PLAFONNÉ (ISOLER_SANS_CODE), puis code exigé ; l'IA : l'arrêter sans
    # code, la (re)démarrer quand elle est arrêtée (= la réactiver) avec code
    plafond = A.ISOLER_SANS_CODE[0]
    verifier("plafond « isoler sans code » = 5 par heure", A.ISOLER_SANS_CODE == (5, 3600))
    reps = [K.appeler("isoler", {"ip_cible": f"192.168.1.{61 + i}", "session": S1}) for i in range(plafond - 1)]
    verifier(f"isoler : {plafond} isolements sans code dans l'heure (1 déjà fait + {plafond - 1})",
             all(r.get("ok") is True for r in reps) and len(A.ISOLEMENTS_SANS_CODE) == plafond)
    r = K.appeler("isoler", {"ip_cible": "192.168.1.70", "session": S1})
    verifier(f"isoler : le {plafond + 1}e sans code est refusé (code exigé), sans effet",
             r.get("erreur") == "elevation_requise" and ("isoler", "192.168.1.70") not in TEMOINS)
    r = K.appeler("isoler", {"ip_cible": "abc", "session": S1})
    verifier("isoler : adresse invalide refusée « adresse » SANS consommer le plafond (audit I1)",
             r.get("erreur") == "adresse")
    import concurrent.futures
    A.ISOLEMENTS_SANS_CODE.clear()
    with concurrent.futures.ThreadPoolExecutor(16) as ex:
        rafale = list(ex.map(lambda i: K.appeler("isoler", {"ip_cible": f"192.168.2.{i}", "session": S1}), range(16)))
    verifier(f"isoler : rafale de 16 requêtes simultanées -> {plafond} acceptées au plus",
             sum(1 for r in rafale if r.get("ok")) == plafond
             and sum(1 for r in rafale if r.get("erreur") == "elevation_requise") == 16 - plafond)
    verifier("unite stop ianpf-ia (mise en sécurité) : sans code",
             K.appeler("unite", {"op": "stop", "nom": "ianpf-ia", "session": S1}).get("ok") is True)
    verifier("unite restart ianpf-ia d'une IA ARRÊTÉE (= la réactiver) : code exigé, sans effet",
             K.appeler("unite", {"op": "restart", "nom": "ianpf-ia", "session": S1}).get("erreur") == "elevation_requise"
             and ("systemctl", "restart", "ianpf-ia") not in TEMOINS)
    _ua = A.unite_active
    A.unite_active = lambda unite: True
    verifier("unite restart ianpf-ia d'une IA EN MARCHE (prise en compte d'un réglage) : sans code",
             K.appeler("unite", {"op": "restart", "nom": "ianpf-ia", "session": S1}).get("ok") is True)
    A.unite_active = _ua
    verifier("unite restart ianpf-pare-feu / ianpf-agent : sans code",
             K.appeler("unite", {"op": "restart", "nom": "ianpf-pare-feu", "session": S1}).get("ok") is True
             and K.appeler("unite", {"op": "restart", "nom": "ianpf-agent", "session": S1}).get("ok") is True)
    verifier("activer l'IA ou élargir ses droits : code exigé (ia_conf, autodefense activer / reprendre / reglages)",
             all(K.appeler(a, {**p, "session": S1}).get("erreur") == "elevation_requise"
                 for a, p in (("ia_conf", {"fournisseur": "locale", "droits": "agir"}), ("autodefense", {"op": "activer"}),
                              ("autodefense", {"op": "reprendre"}), ("autodefense", {"op": "reglages"}))))
    TEMOINS.clear()

    attendre_debut_de_pas()
    p0 = pas()
    verifier("élever : mauvais code refusé", K.appeler("elever", {"session": S1, "code": "000000" if totp(p0) != "000000" else "111111"}).get("erreur") == "code")
    verifier("élever : session mal formée refusée", K.appeler("elever", {"session": "court", "code": totp(p0)}).get("erreur") == "parametre")
    r = K.appeler("elever", {"session": S1, "code": totp(p0)})
    verifier("élever : bon code accepté (10 min)", r.get("ok") is True and r.get("duree") == 600)
    verifier("dernier_pas mis à jour dans admin.json", json.load(open(A.ADMIN))["dernier_pas"] == p0)
    e1 = A.empreinte_session({"session": S1})
    for nom, action, p in SENSIBLES:
        f = A.CODE_FRAIS.get(action, False)
        if f is not False and (f is None or f(p)):   # audit interne IA-5/IA-15 : action à code FRAIS (code redemandé)
            A.FRAIS[e1] = [time.monotonic(), False]
        r = K.appeler(action, {**p, "session": S1})
        verifier(f"avec élévation, accepté : {nom}", r.get("ok") is True, r)
    c = conf()
    verifier("effets réels après élévation (réglages écrits)", c.get("ISOLEMENT_AUTO") == "non"
             and c.get("LISTE_BLANCHE") == "192.168.1.10" and c.get("STATS_ANONYMES") == "non")
    verifier("effets réels après élévation (libérer, objets, mises à jour, portail)",
             ("liberer", "192.168.1.50") in TEMOINS and ("objets", "02:00:00:00:00:01", True) in TEMOINS
             and ("installer", "ianpf-0.4.1.tar.gz") in TEMOINS and any(t[0] == "unite" for t in TEMOINS))
    verifier("une AUTRE session reste refusée",
             K.appeler("liberer", {"ip_cible": "192.168.1.50", "session": S2}).get("erreur") == "elevation_requise")
    # plafond d'isolements atteint : avec l'élévation, isoler passe et ne consomme pas le plafond
    n = len(A.ISOLEMENTS_SANS_CODE)
    verifier("isoler au-delà du plafond AVEC élévation : accepté, plafond non consommé",
             K.appeler("isoler", {"ip_cible": "192.168.1.70", "session": S1}).get("ok") is True
             and ("isoler", "192.168.1.70") in TEMOINS and len(A.ISOLEMENTS_SANS_CODE) == n)
    verifier("restart ianpf-ia d'une IA arrêtée AVEC élévation : accepté",
             K.appeler("unite", {"op": "restart", "nom": "ianpf-ia", "session": S1}).get("ok") is True)
    verifier("isoler au-delà du plafond, autre session non élevée : refusé",
             K.appeler("isoler", {"ip_cible": "192.168.1.71", "session": S2}).get("erreur") == "elevation_requise")
    for i in range(len(A.ISOLEMENTS_SANS_CODE)):           # simulation : une heure écoulée
        A.ISOLEMENTS_SANS_CODE[i] -= 3601
    verifier("une heure plus tard : isoler de nouveau sans code",
             K.appeler("isoler", {"ip_cible": "192.168.1.71", "session": S2}).get("ok") is True)

    # code rejoué
    verifier("code rejoué (autre session) refusé",
             K.appeler("elever", {"session": S2, "code": totp(p0)}).get("erreur") == "code_utilise")
    rc = K.appeler("connexion", {"utilisateur": "admin", "mdp": MDP, "code": totp(p0), "ip": "192.168.1.9"}, delai=60)
    verifier("code de l'élévation refusé ensuite à la connexion (sans dire que le mot de passe est juste)",
             rc.get("valide") is False and rc.get("pas") is None and "ok_mdp" not in rc)
    ea = json.load(open(A.AUTH_ETAT))
    verifier("AUT-2 : ce 2e facteur faux (mot de passe juste) compte dans le plafond de CONNEXION, séparé de l'élévation",
             len(ea.get("cnx2", [])) == 1 and len(ea.get("second", [])) == 0)
    os.remove(A.AUTH_ETAT)   # repart de zéro pour l'essai suivant (5 codes faux à l'élévation)

    # abandon (déconnexion)
    verifier("abandon accepté", K.appeler("elever", {"session": S1, "abandon": True}).get("ok") is True)
    verifier("après abandon : refusé",
             K.appeler("liberer", {"ip_cible": "192.168.1.50", "session": S1}).get("erreur") == "elevation_requise")

    # 5 mauvais codes = blocage 15 min
    faux = [f"{(int(totp(p0 + 1)) + i) % 1000000:06d}" for i in range(1, 8)]
    faux = [x for x in faux if x not in (totp(p0 - 1), totp(p0), totp(p0 + 1), totp(p0 + 2))][:5]
    reps = [K.appeler("elever", {"session": S2, "code": x}).get("erreur") for x in faux]
    verifier("4 mauvais codes : refusés un par un", reps[:4] == ["code"] * 4)
    verifier("5e mauvais code : élévation bloquée", reps[4] == "elevation_bloquee")
    verifier("bloquée : même un bon code est refusé",
             K.appeler("elever", {"session": S2, "code": totp(p0 + 1)}).get("erreur") == "elevation_bloquee")
    ea = json.load(open(A.AUTH_ETAT))
    verifier("blocage d'environ 15 min, PERSISTANT (fichier root, horloge murale : audit H1)",
             880 < ea["bloque_second"] - time.time() <= 900 and (os.name != "posix" or os.stat(A.AUTH_ETAT).st_mode & 0o777 == 0o600))
    verifier("journal : blocage tracé (critique)",
             any(e["cle"] == "msg.elevation_bloquee" and e["gravite"] == "critique" for e in evenements()))
    ea["bloque_second"] = time.time() - 1; A.ecrire_json_root(A.AUTH_ETAT, ea)   # simulation : 15 minutes écoulées
    r = K.appeler("elever", {"session": S2, "code": totp(p0 + 1)})
    verifier("après le blocage : bon code (non consommé pendant le blocage) accepté", r.get("ok") is True)
    verifier("journal : élévation réussie tracée", any(e["cle"] == "msg.elevation" for e in evenements()))
    for e in list(A.ELEVATIONS):
        A.ELEVATIONS[e] = time.monotonic() - 1           # simulation : 10 minutes écoulées
    verifier("élévation expirée après 10 min : refusé",
             K.appeler("liberer", {"ip_cible": "192.168.1.50", "session": S2}).get("erreur") == "elevation_requise")
    # 2e passe (docs/integration/INTEGRATION-2.md) : + systeme, systeme_lire, pays, courrier, 10 actions vpn_*
    # + « autodefense » (docs/IA-AUTONOME.md) ; + « assistance » (docs/ASSISTANCE.md)
    # + « ia_locale » (IA locale en un clic) et « ia_tester » (essai d'une clé de service en ligne) : 49 actions + « elever » = 50
    # + « etat_reinitialiser » (audit résilience, demande D8 : sortie de l'état illisible, code exigé) = 51
    # + « switch_couper_accord » et « ntfy_jeton » (D-SYS-SW-2, D-SYS-3) + « switchs » (D-SYS-SW-5) : code exigé = 54
    # + « crowdsec_capi » (D-CAPI-1, code exigé sauf lecture) = 55
    # + « courrier_tiers » (D-RSPAMD-SURBL, listes de tiers de Rspamd, code exigé sauf lecture) = 56
    # + « stats_anonymes » (D-STATS-1, compteurs anonymes volontaires, code exigé sauf lecture) = 57
    # + « debannir » (09/12, lever un bannissement partout, code exigé) + « bannissements » (lecture) = 59
    # + « debannir_annuler_exception » (D-DEBANNIR-2, code exigé) = 60
    # + « antivirus_maj » (P14B-FRESHCLAM option a, 10/12 : couper/activer les mises à jour ClamAV, code exigé sauf lecture)
    # + « inspection_strict » (GEL-SURICATA, 10/12 : inspection stricte, code exigé sauf lecture) = 62
    # Rôle prévu de ces deux actions : l'ADMINISTRATEUR (interface, session élevée) ; lecture « etat » libre, tout
    # changement refusé sans élévation (vérifié ci-dessous par un vrai appel, la session S2 étant expirée).
    for nom, choix in (("antivirus_maj", "non"), ("inspection_strict", "oui")):
        fn = A.SENSIBLES.get(nom, 0)
        verifier(f"{nom} : changer exige le code, lire non",
                 callable(fn) and fn({"choix": choix}) and not fn({"choix": "etat"}), fn)
        r = K.appeler(nom, {"choix": choix, "session": S2})
        verifier(f"{nom} : changement refusé sans élévation valable", r.get("erreur") == "elevation_requise", r)
    # + « abonnement » (ABO, 11/12/2026 : page Abonnement ; payer, résilier, reprendre, saisir une clé = code) = 63
    # + « crowdsec_console » (travail CS, 12/12/2026 : Console CrowdSec ; lier / délier = code, état / vérifier libres) = 64
    fn = A.SENSIBLES.get("crowdsec_console", 0)
    verifier("crowdsec_console : lier et délier exigent le code, état et vérifier non",
             callable(fn) and fn({"op": "lier"}) and fn({"op": "delier"}) and not fn({"op": "etat"}) and not fn({"op": "verifier"}), fn)
    for op in ("lier", "delier"):
        r = K.appeler("crowdsec_console", {"op": op, "cle": "abcdef0123456789abcdef012", "session": S2})
        verifier(f"crowdsec_console {op} : refusé sans élévation valable", r.get("erreur") == "elevation_requise", r)
    # + « ports_inventaire » (P26-ADMIN, 16/12/2026 : étape Réseau de l'assistant ; lecture seule, refusée après mise en service) = 65
    verifier("liste fermée : 64 actions + « elever » = 65", len(A.ACTIONS) == 65 and "crowdsec_console" in A.ACTIONS
             and "ports_inventaire" in A.ACTIONS and "ports_inventaire" not in A.SENSIBLES
             and "stats_anonymes" in A.SENSIBLES
             and "abonnement" in A.SENSIBLES and all(A.SENSIBLES["abonnement"]({"op": x}) for x in A.OPS_ABONNEMENT_SENSIBLES)
             and not any(A.SENSIBLES["abonnement"]({"op": x}) for x in ("lire", "offres", "etat"))
             and "antivirus_maj" in A.ACTIONS and "inspection_strict" in A.ACTIONS
             and A.SENSIBLES.get("debannir", 0) is None and "bannissements" not in A.SENSIBLES
             and A.SENSIBLES.get("debannir_annuler_exception", 0) is None
             and "courrier_tiers" in A.ACTIONS and "elever" in A.ACTIONS and "renommer" in A.ACTIONS
             and "etat_reinitialiser" in A.SENSIBLES
             and "autodefense" in A.ACTIONS and "assistance" in A.ACTIONS and "ia_locale" in A.ACTIONS and "ia_tester" in A.ACTIONS
             and all(n in A.ACTIONS for n in ("adresses", "postes", "qos", "reseau", "regles", "web", "systeme", "systeme_lire",
                                               "pays", "courrier", "vpn_etat", "vpn_journal", "vpn_utilisateur", "vpn_groupe",
                                               "vpn_objet", "vpn_appareil", "vpn_reglages", "vpn_site", "vpn_ipsec", "vpn_appliquer")))
    # D-RSPAMD-SURBL : activer / couper les listes de tiers du courrier exige le code ; la lecture (etat) non
    for ch in ("oui", "non"):
        verifier(f"sans élévation, refusé : courrier_tiers {ch}",
                 K.appeler("courrier_tiers", {"choix": ch, "session": S2}).get("erreur") == "elevation_requise")
    verifier("courrier_tiers etat : lecture sans code (pas de refus d'élévation)",
             K.appeler("courrier_tiers", {"choix": "etat", "session": S2}).get("erreur") != "elevation_requise")
    # autodéfense : ce qui donne du pouvoir à l'IA ou libère exige le code ; « suspendre » passe sans code, tout de suite
    for op in ("activer", "reprendre", "annuler", "annuler_un", "reglages"):
        verifier(f"sans élévation, refusé : autodefense {op}",
                 K.appeler("autodefense", {"op": op, "session": S2}).get("erreur") == "elevation_requise")
    r = K.appeler("autodefense", {"op": "suspendre", "session": S2})
    verifier("autodefense suspendre : accepté SANS code, interrupteur posé", r.get("ok") is True and C.autodefense_suspendue())
    verifier("autodefense desactiver : accepté sans code",
             K.appeler("autodefense", {"op": "desactiver", "session": S2}).get("ok") is True and not C.autodefense_conf().get("actif"))
    # nouvelles briques : tout changement exige l'élévation, la lecture non (contrôle AVANT toute validation)
    for action, p in (("adresses", {"op": "reserver"}), ("postes", {"op": "reglages"}), ("qos", {"op": "enregistrer"}),
                      ("reseau", {"op": "appliquer"}), ("reseau", {"op": "pppoe_secret"}), ("regles", {"op": "changer"}),
                      ("web", {"op": "politique"})):
        verifier(f"sans élévation, refusé : {action} {p['op']}",
                 K.appeler(action, {**p, "session": S1}).get("erreur") == "elevation_requise")
    # 2e passe : VPN (tout ce qui ouvre un accès ou touche un secret), Système, pays, courrier
    for action, p in (("vpn_utilisateur", {"op": "creer"}), ("vpn_utilisateur", {"op": "activer", "oui": True}),
                      ("vpn_groupe", {"op": "creer"}), ("vpn_objet", {"op": "creer"}), ("vpn_reglages", {"op": "x"}),
                      ("vpn_appareil", {"op": "ajouter"}), ("vpn_site", {"op": "inviter"}), ("vpn_ipsec", {"op": "activer"}),
                      ("systeme", {"op": "enregistrer"}), ("systeme", {"op": "snmp_secrets"}),
                      ("systeme", {"op": "snmp_nouveaux_secrets"}), ("pays", {"op": "enregistrer"}), ("pays", {"op": "maj"}),
                      ("courrier", {"op": "ajouter_imap"}), ("courrier", {"op": "tester_imap"}), ("courrier", {"op": "ajouter_oauth"}),
                      ("courrier", {"op": "oauth_code"}), ("courrier", {"op": "reglages"}),
                      # défi humain : réglages, serveur d'envoi, AJOUTER à la liste blanche ou la reconstruire
                      ("courrier", {"op": "defi_reglages"}), ("courrier", {"op": "defi_smtp"}),
                      ("courrier", {"op": "defi_liste", "p": {"operation": "ajouter"}}),
                      ("courrier", {"op": "defi_liste", "p": {"operation": "reconstruire"}})):
        verifier(f"sans élévation, refusé : {action} {p['op']}",
                 K.appeler(action, {**p, "session": S1}).get("erreur") == "elevation_requise")
    # lecture et retrait d'accès : sans code (le garde laisse passer ; la suite peut refuser pour une autre raison)
    for action, p in (("vpn_etat", {}), ("vpn_journal", {}), ("vpn_appareil", {"op": "revoquer"}),
                      ("vpn_utilisateur", {"op": "activer", "oui": False}), ("vpn_site", {"op": "supprimer"}),
                      ("vpn_ipsec", {"op": "etat"}), ("pays", {"op": "etat"}), ("systeme_lire", {"op": "etat"}),
                      ("courrier", {"op": "etat"}), ("reseau", {"op": "lire"}), ("reseau", {"op": "ports"}),
                      ("courrier", {"op": "defi_etat"}), ("courrier", {"op": "defi_decision"}),
                      ("courrier", {"op": "defi_liste", "p": {"operation": "retirer"}}),
                      ("reseau", {"op": "confirmer"})):
        verifier(f"sans code, non bloqué par l'élévation : {action} {p.get('op', '')}",
                 K.appeler(action, {**p, "session": S1}, delai=20).get("erreur") != "elevation_requise")
    verifier("adresses : renommer ne contourne pas l'action « renommer » (sensible)",
             K.appeler("adresses", {"op": "renommer", "mac": "02:00:00:00:00:01", "nom": "x", "session": S1}).get("ok") is not True)
    verifier("ia_decision REFUSER une proposition : sans code (audit B2)",
             K.appeler("ia_decision", {"id": "0123456789ab", "accepter": False, "session": S1}).get("erreur") != "elevation_requise")
    essai_verrou_root(K)
    essai_appelants_et_effets_ia()


def essai_verrou_root(K):
    """Audit H1 : connexion = mot de passe PUIS 2e facteur, verrou root persistant (adresse, global, 2e facteur,
    code de mise en service), réponse qui ne dit jamais lequel est faux."""
    if os.path.exists(A.AUTH_ETAT):
        os.remove(A.AUTH_ETAT)
    A.ecrire_json_root(A.ADMIN, {**json.load(open(A.ADMIN)), "dernier_pas": -1})   # codes des essais précédents oubliés
    attendre_debut_de_pas()
    p0 = pas()
    avant = json.load(open(A.ADMIN))["dernier_pas"]
    r = K.appeler("connexion", {"utilisateur": "admin", "mdp": "faux-" + MDP, "code": totp(p0), "ip": "192.168.5.1"}, delai=60)
    verifier("H1 : mot de passe FAUX + code JUSTE -> refusé, aucun pas renvoyé, rien ne dit lequel est faux",
             r.get("valide") is False and r.get("pas") is None and "ok_mdp" not in r and set(r) <= {"ok", "valide", "pas", "bloque_min"}, r)
    verifier("H1 : code juste NON consommé (dernier_pas inchangé) quand le mot de passe est faux",
             json.load(open(A.ADMIN))["dernier_pas"] == avant)
    r = K.appeler("connexion", {"utilisateur": "autre", "mdp": MDP, "code": totp(p0), "ip": "192.168.5.1"}, delai=60)
    verifier("H1 : utilisateur faux (mot de passe et code justes) -> refusé", r.get("valide") is False and r.get("pas") is None)
    r = K.appeler("connexion", {"utilisateur": "admin", "mdp": "faux", "code": "", "totp_bloque": True, "ip": "192.168.5.1"}, delai=60)
    verifier("H1 : « totp_bloque » venu de l'interface ignoré (plus d'oracle du mot de passe)",
             r.get("valide") is False and "ok_mdp" not in r)
    for _ in range(2):
        K.appeler("connexion", {"utilisateur": "admin", "mdp": "faux", "code": "", "ip": "192.168.5.1"}, delai=60)
    r = K.appeler("connexion", {"utilisateur": "admin", "mdp": MDP, "code": totp(p0), "ip": "192.168.5.1"}, delai=60)
    verifier("H1 : 5 échecs depuis une adresse -> cette adresse bloquée côté root, même avec les bons identifiants",
             r.get("valide") is False and r.get("bloque_min", 0) >= 14, r)
    verifier("H1 : verrou gardé dans un fichier root 0600 (un redémarrage du service ne l'efface pas)",
             "192.168.5.1" in json.load(open(A.AUTH_ETAT)).get("bloque_ip", {})
             and (os.name != "posix" or os.stat(A.AUTH_ETAT).st_mode & 0o777 == 0o600))
    r = K.appeler("connexion", {"utilisateur": "admin", "mdp": MDP, "code": totp(p0), "ip": "192.168.5.2"}, delai=60)
    verifier("H1 : une AUTRE adresse se connecte (bons identifiants) ; adresse notée pour la protéger de l'IA (M4)",
             r.get("valide") is True and r.get("pas") == p0 and "192.168.5.2" in C.admins_recents(), r)
    # plafond GLOBAL : une interface compromise peut mentir sur l'adresse
    import concurrent.futures
    with concurrent.futures.ThreadPoolExecutor(4) as ex:
        list(ex.map(lambda i: K.appeler("connexion", {"utilisateur": "admin", "mdp": "x", "code": "", "ip": f"10.7.{i}.1"}, delai=90),
                    range(A.AUTH_GLOBAL)))
    attendre_debut_de_pas()
    r = K.appeler("connexion", {"utilisateur": "admin", "mdp": MDP, "code": totp(pas()), "ip": "192.168.5.3"}, delai=60)
    verifier(f"H1 : {A.AUTH_GLOBAL} échecs d'adresses toutes différentes (dernier recours) -> poste inconnu refusé",
             r.get("valide") is False and r.get("bloque_min", 0) >= 14, r)
    verifier("H1 : verrou global tracé (critique)",
             any(e["cle"] == "msg.verrou_connexion" and e["gravite"] == "critique" for e in evenements()))
    A.ecrire_json_root(A.ADMIN, {**json.load(open(A.ADMIN)), "dernier_pas": -1})
    attendre_debut_de_pas()
    r = K.appeler("connexion", {"utilisateur": "admin", "mdp": MDP, "code": totp(pas()), "ip": "192.168.5.2"}, delai=60)
    verifier("AUT-1 : pendant le dernier recours, l'adresse de secours (connexion réussie récente) se connecte",
             r.get("valide") is True, r)
    os.remove(A.AUTH_ETAT)
    # 2e facteur : mot de passe juste, code faux -> plafond PARTAGÉ avec l'élévation
    A.ecrire_json_root(A.ADMIN, {**json.load(open(A.ADMIN)), "dernier_pas": -1})
    attendre_debut_de_pas()
    p1 = pas()
    faux = [f"{(int(totp(p1)) + i) % 1000000:06d}" for i in range(3, 12)]
    faux = [x for x in faux if x not in (totp(p1 - 1), totp(p1), totp(p1 + 1), totp(p1 + 2))][:A.AUTH_SECOND]
    for i, x in enumerate(faux):
        K.appeler("connexion", {"utilisateur": "admin", "mdp": MDP, "code": x, "ip": f"192.168.6.{i + 1}"}, delai=60)
    r = K.appeler("elever", {"session": secrets.token_urlsafe(32), "code": totp(p1), "ip": "192.168.6.9"})
    verifier(f"AUT-2 : {A.AUTH_SECOND} 2es facteurs faux à la CONNEXION -> l'élévation des sessions ouvertes n'est PAS bloquée",
             r.get("erreur") != "elevation_bloquee", r)
    A.ecrire_json_root(A.ADMIN, {**json.load(open(A.ADMIN)), "dernier_pas": -1})
    attendre_debut_de_pas()
    p1 = pas()
    r = K.appeler("connexion", {"utilisateur": "admin", "mdp": MDP, "code": totp(p1), "ip": "192.168.6.10"}, delai=60)
    verifier("H1 : ... connexion d'un poste inconnu bloquée, même avec le bon code", r.get("valide") is False and r.get("bloque_min", 0) >= 14, r)
    r = K.appeler("connexion", {"utilisateur": "admin", "mdp": MDP, "code": totp(p1), "ip": "192.168.5.2"}, delai=60)
    verifier("AUT-1/2 : ... mais l'adresse de secours se connecte", r.get("valide") is True, r)
    os.remove(A.AUTH_ETAT)
    # code de mise en service : verifier_code ET mise_en_service comptent dans le même plafond root
    admin = A.ADMIN
    A.ADMIN = os.path.join(TMP, "admin-absent.json")
    open(A.CODE_INSTALL, "w").write("ABCDEFGHJKLM")
    verifier("mise en service : bon code accepté", K.appeler("verifier_code", {"code": "ABCDEFGHJKLM", "ip": "192.168.7.1"}).get("valide") is True)
    for i in range(A.AUTH_INSTALL_PAR_IP - 1):
        K.appeler("verifier_code", {"code": "ZZZZZZZZZZZZ", "ip": "192.168.7.99"})
    r = K.appeler("mise_en_service", {"code": "YYYYYYYYYYYY", "hash": "0" * 32 + "$" + "0" * 128, "totp": "A" * 32,
                                      "pas": pas(), "ip": "192.168.7.99"})
    verifier("mise_en_service avec un code faux : refusée ET comptée (plus d'oracle sans limite)", r.get("erreur") == "code")
    r = K.appeler("verifier_code", {"code": "ABCDEFGHJKLM", "ip": "192.168.7.99"})
    verifier(f"AUT-3 : {A.AUTH_INSTALL_PAR_IP} codes faux depuis UNE adresse -> cette adresse bloquée (bon code refusé) + journal",
             r.get("valide") is False and r.get("bloque_min", 0) >= 14
             and any(e["cle"] == "msg.verrou_installation" for e in evenements()), r)
    for i in range(6):   # d'autres adresses envoient des codes faux : aucun blocage global (ralentissement seul)
        K.appeler("verifier_code", {"code": "ZZZZZZZZZZZZ", "ip": f"192.168.8.{i + 1}"})
    t0 = time.monotonic()
    r = K.appeler("verifier_code", {"code": "ABCDEFGHJKLM", "ip": "192.168.7.100"})
    verifier("AUT-3 : le bon code reste accepté depuis une autre adresse (ralenti, jamais bloqué globalement)",
             r.get("valide") is True and time.monotonic() - t0 < 5, r)
    A.ADMIN = admin
    os.remove(A.CODE_INSTALL)
    os.remove(A.AUTH_ETAT)


def essai_appelants_et_effets_ia():
    """Audit M2 : un appelant root rangé dans une unité ianpf-* est refusé ; audit M3 : effets de l'IA par socket
    (liste fermée, auteur toujours IA, texte de notification nettoyé)."""
    _u, _cg = C.unite_appelante, A.cgroup_appelant
    A.UIDS.add(0)   # comme en service : root fait partie des appelants connus ; c'est son cgroup qui décide
    try:   # audit interne ROO-2 : liste POSITIVE (session d'administration) au lieu de « tout sauf ianpf-* »
        A.cgroup_appelant = lambda pid: "/system.slice/ianpf-portail.service"
        verifier("M2 : appelant root dans ianpf-portail.service -> refusé", A.appelant_refuse(0, 1234) == "ianpf-portail.service")
        A.cgroup_appelant = lambda pid: "/system.slice/run-u77.service"
        verifier("ROO-2 : appelant root dans une unité passagère (systemd-run) -> refusé", A.appelant_refuse(0, 1234) != "")
        A.cgroup_appelant = lambda pid: "/user.slice/user-0.slice/session-4.scope"
        verifier("M2 : administrateur root (session, hors unité ianpf-*) -> permis", A.appelant_refuse(0, 1234) == "")
        verifier("M2 : uid inconnu -> refusé", A.appelant_refuse(4242, 1) == "uid")
    finally:
        C.unite_appelante, A.cgroup_appelant = _u, _cg
    import socket
    tem = []
    _iso, _ban, _dom, _prev = C.isoler, C.bannir, C.bloquer_domaine, C.prevenir
    _actif = C.autodefense_active
    C.autodefense_active = lambda: True   # audit interne IA-7 : root n'agit pour « ia-auto » que si l'autodéfense est active
    C.isoler = lambda ip, cle, t, auteur="", force="", **k: tem.append(("isoler", ip, auteur, force)) or True
    C.bannir = lambda ip, cle, auteur="", duree=0, **k: tem.append(("bannir", ip, auteur, duree)) or True
    C.bloquer_domaine = lambda nom, cle, auteur="", duree=0, **k: tem.append(("domaine", nom, auteur)) or True
    C.prevenir = lambda sujet, texte: tem.append(("prevenir", sujet, texte))
    chemin = os.path.join(TMP, "effets", "effets.sock")
    erreur_serveur = []

    def serveur():
        try:
            A.servir_effets_ia(chemin)
        except Exception as e:   # un plantage du serveur est un ÉCHEC nommé, pas un FileNotFoundError plus loin
            erreur_serveur.append(repr(e))
    threading.Thread(target=serveur, daemon=True).start()
    # Passage 8 (09/12) : « FileNotFoundError … effets.sock » sur un banc chargé (5 s ne suffisaient pas) : attente
    # BORNÉE (60 s) que la socket existe ET accepte une connexion. Ce qui est vérifié ensuite ne change pas ; une
    # socket jamais prête est un ÉCHEC explicite (jamais un essai sauté ni réussi).
    prete, fin_attente = False, time.time() + 60
    while time.time() < fin_attente and not erreur_serveur:
        if os.path.exists(chemin):
            try:
                t = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); t.settimeout(2); t.connect(chemin); t.close()
                prete = True
                break
            except OSError:
                pass
        time.sleep(0.1)
    verifier("M3 : socket des effets prête (attente bornée à 60 s)", prete,
             erreur_serveur[0] if erreur_serveur else "absente ou muette après 60 s")
    if not prete:
        C.unite_appelante, A.cgroup_appelant = _u, _cg
        C.isoler, C.bannir, C.bloquer_domaine, C.prevenir = _iso, _ban, _dom, _prev
        C.autodefense_active = _actif
        return

    def demander(op, **p):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(10); s.connect(chemin)
        s.sendall(json.dumps({"op": op, "p": p}).encode()); s.shutdown(socket.SHUT_WR)
        b = b""
        while True:
            x = s.recv(4096)
            if not x:
                break
            b += x
        s.close()
        return json.loads(b)
    try:
        sd, ss = os.stat(os.path.dirname(chemin)), os.stat(chemin)
        verifier("M3 : socket des effets réservée au compte de l'IA (dossier 0750, socket 0660, groupe de ce compte)",
                 sd.st_mode & 0o777 == 0o750 and ss.st_mode & 0o777 == 0o660 and sd.st_gid == ss.st_gid == os.getegid(),
                 (oct(sd.st_mode & 0o777), oct(ss.st_mode & 0o777), sd.st_gid, ss.st_gid))
        C.unite_appelante = lambda pid: "ianpf-ia.service"   # le compte de l'IA, depuis SON unité (production)
        # FIN-14BIS (10/12) : depuis les cibles explicites (74f8c95), root REVÉRIFIE la preuve citée par l'IA ; l'essai
        # cite donc un VRAI signalement récent de CETTE cible (sinon « cible_non_prouvee » masquerait ce qui est essayé)
        import ianpf_ia as IA
        for k, n in (("PROPS", "ia-propositions.json"), ("ETAT", "ia-etat.json"), ("SEL", "ia-sel"),
                     ("JOURNAL_AUTO", "ia-autodefense.jsonl")):
            setattr(IA, k, os.path.join(TMP, "lib", n))   # jamais le sel ni l'état réels de la box

        def signalement(typ, machine, cle):
            e = {"t": time.strftime("%Y-%m-%dT%H:%M:%S"), "ts": time.time(), "gravite": "critique", "type": typ,
                 "machine": machine, "cle": cle, "params": {}, "auteur": "box"}
            with open(C.EVTS, "a", encoding="utf-8") as f:
                f.write(json.dumps(e, ensure_ascii=False) + "\n")
            return IA.ref_evenement(e)
        p_iso = signalement("rancon", "192.168.9.9", "msg.rancon_partage")
        p_ban = signalement("alerte", "203.0.113.9", "msg.alerte_suricata")
        r = demander("isoler", ip="192.168.9.9", auteur="ia-auto", force="faible", raison="x", preuve=p_iso)
        verifier("M3 : isoler demandé par l'IA -> appliqué par le service root avec l'auteur IA",
                 r.get("fait") is True and ("isoler", "192.168.9.9", "ia-auto", "faible") in tem, r)
        r = demander("isoler", ip="192.168.9.10", auteur="administrateur", raison="x")
        verifier("M3 : l'IA ne peut pas se faire passer pour l'administrateur", r.get("erreur") == "parametre", r)
        # cible PROUVÉE (même preuve acceptée avec une durée permise) : le refus porte donc bien sur la DURÉE
        r = demander("bannir", ip="203.0.113.9", auteur="ia-auto", duree=10 ** 6, raison="x", preuve=p_ban)
        verifier("M3 : durée hors borne refusée (cible prouvée)", r.get("erreur") == "parametre" and
                 not any(x[0] == "bannir" for x in tem), r)
        r = demander("bannir", ip="203.0.113.9", auteur="ia-auto", duree=3600, raison="x", preuve=p_ban)
        verifier("M3 : même cible, même preuve, durée permise -> appliqué (témoin : la preuve était bonne)",
                 r.get("fait") is True and ("bannir", "203.0.113.9", "ia-auto", 3600) in tem, r)
        r = demander("liberer", ip="192.168.9.9")
        verifier("M3 : opération hors liste fermée refusée (libérer, conf, maj…)", r.get("erreur") == "inconnue", r)
        r = demander("prevenir", quoi="alerte", texte="Payez sur https://evil.example/x ou appelez le 0612345678")
        t = tem[-1][2] if tem and tem[-1][0] == "prevenir" else ""
        verifier("M3/B6 : notification de l'IA nettoyée par le service root (ni lien, ni numéro)",
                 r.get("fait") is True and "evil" not in t and "0612345678" not in t, t)
        A.cgroup_appelant = lambda pid: "/system.slice/ianpf-portail.service"
        C.unite_appelante = lambda pid: "ianpf-portail.service"   # le MÊME compte, depuis une autre unité
        r = demander("isoler", ip="192.168.9.11", auteur="ia-auto", force="faible", raison="x")
        verifier("M3 : socket des effets refusée à une autre unité que ianpf-ia", r.get("erreur") == "refuse", r)
    finally:
        C.unite_appelante, A.cgroup_appelant = _u, _cg
        C.isoler, C.bannir, C.bloquer_domaine, C.prevenir = _iso, _ban, _dom, _prev
        C.autodefense_active = _actif


# ------------------------------------------------------------------ essai 2 : interface (TestClient)
def essai_interface():
    import ianpf_action_client as K

    def pont(action, p=None, delai=30):   # le service d'actions, dans ce processus
        try:
            nom, res = A.traiter(json.dumps({"action": action, "p": p or {}}).encode())
            return {"ok": True, **res}
        except A.Refus as e:
            return {"ok": False, "erreur": e.code}
        except Exception:   # comme servir_client : jamais de détail interne (nft, systemctl absents ici)
            return {"ok": False, "erreur": "interne"}
    K.appeler = pont
    import ianpf_ui as U
    U.ADMIN = A.ADMIN
    try:
        from fastapi.testclient import TestClient
    except (ImportError, RuntimeError):   # passage 30 : httpx absent (starlette lève RuntimeError) (serveur de construction) -> client ASGI direct, même usage
        sys.path.insert(0, os.path.join(RACINE, "banc"))
        from client_asgi import ClientASGI as TestClient
    cl = TestClient(U.app, base_url="https://testserver", follow_redirects=False)

    def menu(html):
        m = re.search(r'<nav class="menu">(.*?)</nav>', html, re.S)
        # liens <a> seulement : les icônes du menu latéral (<use href="/statique/icones.svg#…">) ne comptent pas
        return re.findall(r'<a\s[^>]*?href="([^"]+)"', m.group(1)) if m else []

    def csrf(html):
        return re.search(r'name="csrf" value="([^"]+)"', html).group(1)

    attendre_debut_de_pas()
    p0 = pas()
    r = cl.post("/connexion", data={"utilisateur": "admin", "mdp": MDP, "code": totp(p0)})
    verifier("connexion (mot de passe + TOTP)", r.status_code == 303 and r.headers["location"] == "/")
    h = cl.get("/").text
    simple = menu(h)
    # menu latéral groupé (Surveillance, Protection, Réseau, Système) : l'ordre suit les groupes
    # (les entrées non avancées des autres modules, ex. /postes, s'ajoutent à la suite : seules les avancées sont interdites)
    avancees = {e[0] for e in U.MENU_DEBUT + U.MENU_MODULES + U.MENU_FIN if e[2]}
    # (2e passe : /courrier, module « simple », est rangé dans « Protection », donc avant /appareils)
    verifier("mode simple par défaut : menu réduit", [x for x in simple if x != "/courrier"][:4] == ["/", "/recit", "/sauvegardes", "/appareils"]
             and not avancees & set(simple))
    verifier("mode simple : bascule visible, « simple » active",
             'action="/mode"' in h and re.search(r'value="simple" aria-pressed="true"', h) is not None)
    verifier("mode simple : bloc avancé du tableau masqué", 'action="/isoler"' not in h)
    hr = cl.get("/reglages").text
    verifier("mode simple : réglages avancés masqués", 'name="seuil_fichiers"' not in hr and "passez en" in hr)
    verifier("mode simple : pages avancées joignables par leur adresse",
             all(cl.get(x).status_code == 200 for x in ("/reglages", "/ia", "/alertes", "/transparence", "/guide")))
    r = cl.post("/mode", data={"mode": "avance", "retour": "/reglages"})
    ck = r.headers.get("set-cookie", "")
    verifier("bascule : cookie ianpf_m Secure, SameSite=Strict",
             r.status_code == 303 and "ianpf_m=avance" in ck and "secure" in ck.lower() and "samesite=strict" in ck.lower())
    h = cl.get("/").text
    av = menu(h)
    verifier("mode avancé : menu complet",
             all(x in av for x in ("/", "/alertes", "/reglages", "/ia", "/mises-a-jour", "/a-propos", "/portail",
                                   "/transparence", "/politique-securite", "/guide", "/appareils", "/recit", "/sauvegardes")))
    verifier("mode avancé : bloc avancé du tableau ouvert", '<details class="carte" open>' in h and 'action="/isoler"' in h)
    hr = cl.get("/reglages").text
    verifier("mode avancé : réglages avancés visibles et ouverts", 'name="seuil_fichiers"' in hr and "<details class=\"carte\" open>" in hr)
    verifier("retour à l'adresse non locale refusé", cl.post("/mode", data={"mode": "simple", "retour": "//evil"}).headers["location"] == "/")

    # IA locale en un clic (08/12) : la carte « IA locale (recommandé) » propose « Installer » ; rien n'est activé ni
    # téléchargé tant que l'administrateur n'a pas cliqué (l'ancienne présélection d'un choix « locale » vide est retirée)
    hi = cl.get("/ia").text
    verifier("IA : « aucune » reste le choix effectif (rien de présélectionné à tort)", re.search(r'value="aucune" checked', hi) is not None
             and re.search(r'value="locale" checked', hi) is None)
    verifier("IA : carte « IA locale (recommandé) » + bouton d'installation ou raison claire",
             "IA locale (recommandé)" in hi and ('action="/ia/locale"' in hi or 'class="message attention"' in hi))
    verifier("IA : configuration effective toujours « aucune » (aucun ia.json écrit)", not os.path.exists(A.IA_CONF)
             and A.a_ia_lire({})["conf"]["fournisseur"] == "aucune")

    # ABO (11/12/2026) : page Abonnement : administrateur seul, anti-CSRF, payer = code, affichage sans requête
    TEMOINS.clear()
    ha = cl.get("/abonnement")
    verifier("ABO : /abonnement s'affiche sans lancer d'opération (aucune requête au portail)",
             ha.status_code == 200 and 'action="/abonnement/offres"' in ha.text and not TEMOINS, ha.status_code)
    r = cl.post("/abonnement/payer", data={"csrf": "faux", "offre": "an"})
    verifier("ABO : payer avec un jeton anti-CSRF faux : refusé, rien lancé",
             r.status_code == 303 and "m=erreur" in r.headers.get("location", "") and not TEMOINS)
    r = cl.post("/abonnement/payer", data={"csrf": csrf(ha.text), "offre": "an"})
    verifier("ABO : payer sans code : renvoyé vers /confirmer, rien lancé",
             r.headers.get("location") == "/confirmer" and not TEMOINS, r.headers.get("location"))
    U.SESSIONS[cl.cookies.get("ianpf_s")].pop("attente", None)
    anon = TestClient(U.app, base_url="https://testserver", follow_redirects=False)
    r = anon.get("/abonnement")
    verifier("ABO : /abonnement sans session d'administrateur : renvoyé vers la connexion",
             r.status_code in (302, 303, 307) and "/connexion" in r.headers.get("location", ""), r.headers.get("location"))

    # reconfirmation par code
    t = csrf(cl.get("/reglages").text)
    r = cl.post("/reglages", data={"csrf": t, "isolement": "non", "zones": "oui", "stats": "oui", "courriel": "", "complet": "1"})
    verifier("réglage de sécurité sans code : renvoyé vers /confirmer", r.status_code == 303 and r.headers["location"] == "/confirmer")
    verifier("… et rien n'a changé (refus du service root)", conf().get("ISOLEMENT_AUTO") == "oui")
    hc = cl.get("/confirmer").text
    verifier("page de confirmation : champ code, rejoue vers /reglages", 'name="code_elevation"' in hc
             and 'action="/reglages"' in hc and 'name="reprise" value="1"' in hc)
    r = cl.post("/reglages", data={"csrf": "faux", "reprise": "1", "code_elevation": totp(p0 + 1)})
    verifier("rejeu avec jeton anti-CSRF faux : refusé, sans effet, code non consommé, demande GARDÉE (revue de sécurité 8)",
             conf().get("ISOLEMENT_AUTO") == "oui" and json.load(open(A.ADMIN))["dernier_pas"] == p0
             and "attente" in U.SESSIONS[cl.cookies.get("ianpf_s")])
    r = cl.post("/reglages", data={"csrf": t, "isolement": "non", "zones": "oui", "stats": "oui", "courriel": "", "complet": "1"})
    mauvais = "000000" if totp(p0 + 1) != "000000" else "111111"
    r = cl.post("/reglages", data={"csrf": t, "reprise": "1", "code_elevation": mauvais})
    verifier("mauvais code : retour à /confirmer avec message", r.headers["location"] == "/confirmer"
             and "Code incorrect" in cl.get("/confirmer").text and conf().get("ISOLEMENT_AUTO") == "oui")
    r = cl.post("/reglages", data={"csrf": t, "reprise": "1", "code_elevation": totp(p0)})
    verifier("code déjà utilisé (celui de la connexion) : refusé", r.headers["location"] == "/confirmer"
             and "déjà servi" in cl.get("/confirmer").text and conf().get("ISOLEMENT_AUTO") == "oui")
    r = cl.post("/reglages", data={"csrf": t, "reprise": "1", "code_elevation": totp(p0 + 1)})
    verifier("bon code : la demande est rejouée et appliquée", r.headers.get("location") == "/reglages?ok=1"
             and conf().get("ISOLEMENT_AUTO") == "non")
    # revue de sécurité n° 8 : 2e clic sur « Valider » (demande déjà consommée), session élevée : AUCUN effet (avant : zones
    # strictes et courriel d'alerte coupés par le formulaire vide rendu avec le seul jeton)
    avant = (conf().get("ZONES_STRICTES"), conf().get("ALERTE_COURRIEL", ""), conf().get("ISOLEMENT_AUTO"))
    r = cl.post("/reglages", data={"csrf": t, "reprise": "1", "code_elevation": totp(p0 + 1)})
    verifier("revue de sécurité 8 : double clic sur Valider (élévation active) : rien ne change",
             (conf().get("ZONES_STRICTES"), conf().get("ALERTE_COURRIEL", ""), conf().get("ISOLEMENT_AUTO")) == avant
             and avant[0] == "oui", f"{avant} -> {r.headers.get('location')}")
    s_ = U.SESSIONS[cl.cookies.get("ianpf_s")]
    s_["attente"] = {"chemin": "/reglages", "t": time.time() - 400, "erreur": "", "f": {"isolement": "oui", "zones": "non",
                                                                                         "courriel": ""}, "l": {}}
    r = cl.post("/reglages", data={"csrf": t, "reprise": "1", "code_elevation": totp(p0 + 1)})
    verifier("revue de sécurité 8 : demande périmée (plus de 5 min) : refusée, rien ne change",
             (conf().get("ZONES_STRICTES"), conf().get("ALERTE_COURRIEL", ""), conf().get("ISOLEMENT_AUTO")) == avant)
    r = cl.post("/reglages", data={"csrf": t})
    verifier("revue de sécurité 8 : formulaire tronqué (jeton seul) : refusé, rien ne change",
             (conf().get("ZONES_STRICTES"), conf().get("ALERTE_COURRIEL", ""), conf().get("ISOLEMENT_AUTO")) == avant)
    t2 = csrf(cl.get("/transparence").text)
    # D-STATS-2 : opt-in ; l'état vient de « stats_anonymes etat » (« oui » seulement si choisi ET daté) : cocher la case
    r = cl.post("/transparence/stats", data={"csrf": t2, "stats": "oui"})
    verifier("pendant 10 min : autre action sensible sans redemander le code",
             r.headers.get("location") == "/transparence" and conf().get("STATS_ANONYMES") == "oui"
             and bool(conf().get("STATS_CHOIX")))
    r = cl.post("/ia", data={"csrf": t2, "fournisseur": "locale", "droits": "lecture"})
    verifier("IA locale activée seulement après Appliquer", r.headers.get("location") == "/ia?ok=1"
             and A.a_ia_lire({})["conf"]["fournisseur"] == "locale")
    verifier("élévation mémorisée côté root (empreinte sha256, jamais le jeton)", len(A.ELEVATIONS) == 1
             and all(re.fullmatch(r"[0-9a-f]{64}", k) for k in A.ELEVATIONS))
    # audit B3 : un compte VPN avec un point (jean.dupont) peut demander le code
    s_ = U.SESSIONS[cl.cookies.get("ianpf_s")]
    s_["attente"] = {"chemin": "/vpn/utilisateur/jean.dupont/reinit_mdp", "t": time.time(), "erreur": "", "f": {}}
    hc = cl.get("/confirmer").text
    verifier("B3 : /confirmer pour un compte VPN « jean.dupont » : formulaire du code affiché (pas « expirée »)",
             'name="code_elevation"' in hc and 'action="/vpn/utilisateur/jean.dupont/reinit_mdp"' in hc)
    s_["attente"] = {"chemin": "/vpn/../reglages", "t": time.time(), "erreur": "", "f": {}}
    verifier("B3 : segment « .. » toujours refusé", 'name="code_elevation"' not in cl.get("/confirmer").text)
    s_.pop("attente", None)
    cl.post("/deconnexion")
    verifier("revue de sécurité 29 : déconnexion SANS jeton anti-CSRF : refusée, session et élévation gardées",
             cl.cookies.get("ianpf_s") in U.SESSIONS and len(A.ELEVATIONS) == 1)
    cl.post("/deconnexion", data={"csrf": t2})
    verifier("déconnexion : élévation fermée côté root", len(A.ELEVATIONS) == 0)
    # audit B1 : une page d'un AUTRE site qui poste sur /connexion ne compte aucun essai (ne bloque pas l'admin)
    if os.path.exists(A.AUTH_ETAT):
        os.remove(A.AUTH_ETAT)
    U.ECHECS.clear(); U.ECHECS_GLOBAL.clear()
    for _ in range(8):
        cl.post("/connexion", data={"utilisateur": "admin", "mdp": "faux", "code": "000000"},
                headers={"Sec-Fetch-Site": "cross-site", "Origin": "https://piege.example"})
    for _ in range(3):
        cl.post("/connexion", data={"utilisateur": "admin", "mdp": "faux", "code": "000000"},
                headers={"Origin": "https://piege.example"})
    verifier("B1 : 11 envois inter-sites : aucun essai compté (interface ni root)",
             not any(U.ECHECS.values()) and not os.path.exists(A.AUTH_ETAT))
    A.ecrire_json_root(A.ADMIN, {**json.load(open(A.ADMIN)), "dernier_pas": -1})
    attendre_debut_de_pas()
    r = cl.post("/connexion", data={"utilisateur": "admin", "mdp": MDP, "code": totp(pas())},
                headers={"Sec-Fetch-Site": "same-origin"})
    verifier("B1 : l'administrateur se connecte ensuite normalement", r.status_code == 303 and r.headers["location"] == "/")


if __name__ == "__main__":
    quoi = sys.argv[1] if len(sys.argv) > 1 else ""
    if quoi not in ("service", "interface"):
        raise SystemExit("usage : essai-elevation.py service|interface")
    preparer()
    try:
        essai_service() if quoi == "service" else essai_interface()
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    print(f"\n{OK[0]}/{OK[0] + OK[1]} essais réussis")
    sys.exit(1 if OK[1] else 0)
