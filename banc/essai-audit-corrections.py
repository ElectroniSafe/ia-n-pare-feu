#!/usr/bin/env python3
# IA-N Pare-feu — essais HORS LIGNE des corrections de l'audit du 08/12/2026 (RAPPORT_AUDIT_OPUS.md, section
# « Corrections ») qui ne sont pas déjà prouvées par un autre essai : nettoyeur mail (H2, M9, I10), postes Windows
# (M1, M6, M7, M8, B9, B10), portail VPN (B13, B14), service de paiement de référence (B8), security.txt (I2).
# Sans root, sans réseau, sans toucher /etc/ianpf : tout vit dans un dossier temporaire.
#   python3 banc/essai-audit-corrections.py        (Linux, WSL ; sous Windows, les essais de liens sont sautés)
# Code de sortie 0 = tous les essais passent.
# Licence : GPL-3.0-or-later
import base64, hashlib, json, os, secrets, shutil, sys, tempfile, time

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.dirname(ICI)
TMP = tempfile.mkdtemp(prefix="ianpf-audit-")
os.environ["IANPF_CONF"] = os.path.join(TMP, "ianpf.conf")
os.environ["IANPF_LANGUES"] = os.path.join(RACINE, "ui", "langues")
os.environ["IANPF_POSTES_DOSSIER"] = os.path.join(TMP, "postes-var")
os.environ["IANPF_POSTES_ETC"] = os.path.join(TMP, "postes-etc")
os.environ["IANPF_POSTES_SURV"] = os.path.join(TMP, "surveillant.json")
for _k, _v in (("IANPF_VPN_DIR", "vpn-etc"), ("IANPF_VPN_VAR", "vpn-var"), ("IANPF_VPN_CONTRAT", "vpn-utilisateurs.json"),
               ("IANPF_VPN_SOCK", "vpn-portail.sock")):
    os.environ[_k] = os.path.join(TMP, _v)
for d in ("postes-var", "postes-etc", "lib"):
    os.makedirs(os.path.join(TMP, d), exist_ok=True)
open(os.environ["IANPF_CONF"], "w").write('MODE="banc"\nBOX_IP="10.99.0.1"\nBOX_RESEAU="10.99.0.0/24"\nLANGUE="fr"\n')
sys.path.insert(0, os.path.join(RACINE, "agent"))
sys.path.insert(0, os.path.join(RACINE, "ui"))
import ianpf_commun as C
C.EVTS, C.VERROU, C.ETAT = (os.path.join(TMP, "lib", n) for n in ("evenements.jsonl", ".verrou", "etat.json"))
OK = [0, 0]


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK   " if cond else "ECHEC"), nom, ("— " + str(detail)) if detail and not cond else "", flush=True)


# ================================================================== H2 / M9 : nettoyeur mail
def essai_courrier():
    import ianpf_courrier_regles as R
    sel = "sel-essai"
    lb = {R.empreinte(sel, "compta@fournisseur-exemple.fr"), "d:" + R.empreinte(sel, "fournisseur-exemple.fr"),
          "d:" + R.empreinte(sel, "gmail.com")}
    corps = ("From: Service compta <compta@fournisseur-exemple.fr>\r\nTo: moi@exemple.fr\r\nSubject: TR: nouveau RIB\r\n"
             "Content-Type: text/html; charset=utf-8\r\n\r\n<p>Merci de payer sur notre nouveau compte :</p>"
             "<a href=\"http://198.51.100.7/paiement\">https://fournisseur-exemple.fr/facture</a>"
             "<a href=\"https://c2-test.banc-ianpf.example/x\">facture</a>\r\n")
    ctx = {"sel": sel, "liste_blanche": lb, "serveurs_confiance": [], "menaces": {"c2-test.banc-ianpf.example"},
           "marques": [], "rspamd": {"score": 12.0, "action": "add header", "symboles": []}}
    v = R.analyser(corps.encode(), ctx)
    verifier("H2 : From forgé d'un expéditeur en liste blanche, SANS authentification de confiance -> pas protégé, analysé",
             v["protege"] is False and v["categorie"] != "sain" and "liste_blanche" not in v["raisons"], v)
    ar = "Authentication-Results: mx.exemple.fr; dmarc=pass header.from=fournisseur-exemple.fr; spf=pass smtp.mailfrom=compta@fournisseur-exemple.fr\r\n"
    v2 = R.analyser((ar + corps).encode(), {**ctx, "serveurs_confiance": ["mx.exemple.fr"]})
    # audit courrier COU-19 (09/12) : un lien des listes de menaces ou vers une adresse IP annule la liste blanche,
    # même authentifiée -> ce message-ci (liens piégés) n'est plus protégé ; la liste blanche s'applique sans ces liens
    verifier("H2 : même message AUTHENTIFIÉ, mais liens IP / liste de menaces -> liste blanche refusée (COU-19)",
             v2["protege"] is False and v2["authentification"] == "aligne" and "lien_liste_menaces" in v2["raisons"], v2)
    propre = corps.split("<a href", 1)[0] + "\r\n"
    v2b = R.analyser((ar + propre).encode(), {**ctx, "serveurs_confiance": ["mx.exemple.fr"], "rspamd": None})
    verifier("H2 : message AUTHENTIFIÉ et aligné sans lien dangereux -> liste blanche appliquée",
             v2b["protege"] is True and v2b["authentification"] == "aligne", v2b)
    ar_f = "Authentication-Results: mx.exemple.fr; dmarc=fail header.from=fournisseur-exemple.fr\r\n"
    v3 = R.analyser((ar_f + corps).encode(), {**ctx, "serveurs_confiance": ["mx.exemple.fr"]})
    verifier("H2 : authentification en échec -> pas protégé", v3["protege"] is False, v3)
    gm = corps.replace("compta@fournisseur-exemple.fr", "inconnu.pirate@gmail.com")
    ar_g = "Authentication-Results: mx.google.com; dmarc=pass header.from=gmail.com; dkim=pass header.d=gmail.com\r\n"
    v4 = R.analyser((ar_g + gm).encode(), {**ctx, "serveurs_confiance": ["mx.google.com"]})
    verifier("M9 : liste blanche « domaine » gmail.com : n'importe quelle adresse gmail authentifiée n'est PAS protégée",
             v4["protege"] is False and v4.get("domaine_public") is True, v4)
    verifier("M9 : messageries grand public reconnues (gmail.com, orange.fr, outlook.com), pas un domaine d'entreprise",
             all(R.domaine_grand_public(d) for d in ("gmail.com", "orange.fr", "outlook.com", "mail.yahoo.com"))
             and not R.domaine_grand_public("fournisseur-exemple.fr"))
    # défi humain : un contact connu dont l'authentification est « inconnue » ne passe plus
    import ianpf_courrier_defi as D

    class FauxS:
        @staticmethod
        def apprentissage():
            return {"liste_blanche": list(lb), "sel": sel}

        @staticmethod
        def reglages():
            return {"seuil_suspect": 6.0}
        ecrits = {}

        @staticmethod
        def lire_json(nom, defaut):
            return FauxS.ecrits.get(nom, defaut)

        @staticmethod
        def ecrire_json(nom, v):
            FauxS.ecrits[nom] = v
    D.S = FauxS
    D.etat_defi = lambda: {"liste": [], "noire": []}
    D.emp = lambda a: R.empreinte(sel, a)
    D.emp_domaine = lambda d: "d:" + R.empreinte(sel, R.domaine_org(d))
    D.reglages = lambda: {"automatiques": "attente"}
    import email
    msg = email.message_from_bytes(corps.encode())
    r = D.classer(msg, {"categorie": "sain", "score": 0}, "aucune", {"adresse": "moi@exemple.fr"}, [])
    verifier("H2 (défi) : contact connu, authentification INCONNUE -> en attente, sans défi (plus « passe »)",
             r[0] == "attente" and r[1] is False, r)
    msg2 = email.message_from_bytes((ar + corps).encode())
    r2 = D.classer(msg2, {"categorie": "sain", "score": 0}, "aucune",
                   {"adresse": "moi@exemple.fr", "serveurs_confiance": ["mx.exemple.fr"]}, [])
    verifier("H2 (défi) : contact connu AUTHENTIFIÉ et aligné -> passe", r2 == ("passe", "liste_blanche"), r2)
    msg3 = email.message_from_bytes((ar_g + gm).replace("To: moi@exemple.fr", "To: moi@gmail.com").encode())
    r3 = D.classer(msg3, {"categorie": "sain", "score": 0}, "aucune",
                   {"adresse": "moi@gmail.com", "serveurs_confiance": ["mx.google.com"]}, [])
    verifier("M9 (défi) : « même domaine » gmail.com ne fait plus passer un inconnu", r3[0] != "passe", r3)
    a = {f"e{i}": {"ts": i, "compte": "c"} for i in range(D.ATTENTE_MAX + 50)}
    D.sauver_attente(a)
    garde = FauxS.ecrits.get("defi_attente.json", {})
    verifier("I10 : registre « en attente » borné (les plus récentes gardées)",
             len(garde) == D.ATTENTE_MAX and "e0" not in garde and f"e{D.ATTENTE_MAX + 49}" in garde)


# ================================================================== postes Windows
def essai_postes():
    import ianpf_postes as P
    P.ETAT = P.Etat()
    jeton = secrets.token_urlsafe(32)
    pid = "p" + "a1" * 5
    P.ETAT.p[pid] = {"nom": "PC-ESSAI", "jeton_h": hashlib.sha256(jeton.encode()).hexdigest(), "code": "ABCD",
                     "cree": int(time.time()), "vu": 0, "ip": "10.99.0.10", "etat": "nouveau", "vu_sain": 0}
    bat = lambda seq, ip="10.99.0.10": P.traiter("/v1/battement", ip, {"v": 1, "poste": pid, "seq": seq, "etat": "sain"},
                                                 "Bearer " + jeton)
    verifier("B9 : premier battement seq=1 accepté", bat(1)[0] == 200)
    verifier("B9 : seq rejoué refusé (409)", bat(1)[0] == 409)
    c, r = bat(0)
    verifier("B9 : seq=0 refusé et le compteur ne redescend PAS", c == 409 and P.ETAT.p[pid]["seq"] == 1, (c, r))
    c, r = bat(2 ** 41)
    verifier("B9 : seq > 2^40 refusé (plus de remise à zéro)", c == 409 and P.ETAT.p[pid]["seq"] == 1, (c, r))
    c, r = bat(1 + P.SEQ_SAUT_MAX + 1)
    verifier("B9 : saut énorme refusé, réponse = dernier seq (l'agent se recale)", c == 409 and r.get("seq") == 1, (c, r))
    c, _ = P.traiter("/v1/battement", "10.99.0.10", {"v": 1, "poste": pid, "etat": "sain"}, "Bearer " + jeton)
    verifier("B9 : seq absent refusé", c == 409)
    verifier("B9 : seq suivant accepté", bat(2)[0] == 200)
    c, _ = P.traiter("/v1/arret", "10.99.0.66", {"v": 1, "poste": pid, "raison": "extinction"}, "Bearer " + jeton)
    verifier("M6 : « arrêt propre » depuis une autre adresse que celle du poste : refusé (409), non noté",
             c == 409 and P.ETAT.p[pid].get("arret", "") == "")
    c, _ = P.traiter("/v1/arret", "10.99.0.10", {"v": 1, "poste": pid, "raison": "extinction"}, "Bearer " + jeton)
    verifier("M6 : arrêt propre depuis l'adresse du poste, avec son jeton : noté", c == 200 and P.ETAT.p[pid]["arret"] == "extinction")
    # B10 : défis par code comptés et gardés
    P.CACHE_CODES = P.Cache(P.CODES, {})
    P.ecrire_json(P.CODES, {"codes": {"WXYZ": {"k": P.cle_code("WXYZ" + "A" * 12), "expire": time.time() + 3600, "max": 1}}})
    P.DEFIS_PAR_CODE = 5
    nonce = "n" * 40
    reps = [P.traiter("/v1/defi", f"10.99.0.{20 + i}", {"code_id": "WXYZ", "nonce": nonce}, "")[0] for i in range(7)]
    verifier("B10 : au-delà du plafond de défis par code : réponse « code inconnu » (404)", reps[:5] == [200] * 5 and reps[5:] == [404, 404], reps)
    P.ETAT2 = P.Etat()
    verifier("B10 : compteur de défis PERSISTANT (relu au redémarrage du récepteur)", P.ETAT2.defis.get("WXYZ") == 7, P.ETAT2.defis)
    P.ETAT.sauver(force=True)
    # M1 : liens, tubes et propriétaires dans le dossier du récepteur
    if os.name == "posix":
        secret = os.path.join(TMP, "secret-root.json")
        open(secret, "w").write('{"mdp": "NE-DOIT-PAS-SORTIR"}')
        recus = P.RECUS
        os.replace(recus, recus + ".vrai") if os.path.exists(recus) else None
        os.symlink(secret, recus)
        e = P.etat_pour_interface()
        verifier("M1 : recus.jsonl remplacé par un LIEN vers un fichier root : rien n'est lu ni rendu",
                 "NE-DOIT-PAS-SORTIR" not in json.dumps(e) and e["recus"] == [])
        os.remove(recus)
        os.mkfifo(recus)
        t0 = time.time()
        e = P.etat_pour_interface()
        verifier("M1 : recus.jsonl remplacé par un TUBE : aucune attente (lecture non bloquante refusée)",
                 time.time() - t0 < 2 and e["recus"] == [])
        os.remove(recus)
        postes = P.POSTES
        os.replace(postes, postes + ".vrai")
        os.symlink("/dev/zero", postes)
        t0 = time.time()
        verifier("M1 : postes.json -> /dev/zero : ignoré tout de suite (le root ne lit pas sans fin)",
                 P.postes_lus() == {} and time.time() - t0 < 2)
        os.remove(postes)
        os.replace(postes + ".vrai", postes)
        verifier("M1 : fichier ordinaire du récepteur : relu normalement", pid in P.postes_lus())
    else:
        print("(essais M1 de liens et de tubes : Linux seulement)")
    # M6 / M7 / M8 : surveillant (effets remplacés par des témoins)
    iso = []
    C.isoler = lambda ip, cle, t, auteur="", force="", **k: iso.append((ip, cle)) or True
    C.charger_etat = lambda: {"isolees": {}}
    C.evenement = lambda *a, **k: None
    t = time.time()
    macs = {f"10.99.0.{10 + i}": f"02:00:00:00:00:{10 + i:02x}" for i in range(5)}
    P.mac_presente = lambda ip: macs.get(ip, "")
    P.eveille = lambda ip: ip in eveilles
    eveilles = set()
    P.ecrire_json(P.SURV, {"macs": {f"p{'b' * 9}{i}": {"ip": f"10.99.0.{10 + i}", "mac": macs[f'10.99.0.{10 + i}'], "t": int(t)}
                                    for i in range(5)}})

    def poser(postes):
        P.ecrire_json(P.POSTES, postes, 0o640)

    def poste(i, **x):
        return {"nom": f"PC{i}", "ip": f"10.99.0.{10 + i}", "etat": "sain", "vu": t - 3600, "vu_sain": t - 3600,
                "arret": "", "arret_ts": 0, "incidents": [], **x}
    P.vivant()
    trois = {f"p{'b' * 9}{i}": poste(i) for i in range(3)}
    poser(trois)
    s = P.surveillant(une_fois=True, depart=t - 7200)
    s = P.surveillant(une_fois=True, depart=t - 7200)   # 2 contrôles de présence d'affilée
    verifier("M7 : 3 agents tués d'un coup (postes présents, récepteur vivant) : les 3 sont isolés (plus de disjoncteur)",
             sorted(i for i, _ in iso) == ["10.99.0.10", "10.99.0.11", "10.99.0.12"], iso)
    iso.clear()
    os.utime(P.VIVANT, (t - 600, t - 600))
    P.ecrire_json(P.SURV, {"macs": s.get("macs", {})})
    P.surveillant(une_fois=True, depart=t - 7200); P.surveillant(une_fois=True, depart=t - 7200)
    verifier("M7 : récepteur en panne (tous muets parce que la BOX ne reçoit plus) : disjoncteur, aucun isolement", iso == [], iso)
    P.vivant()
    iso.clear()
    P.ecrire_json(P.SURV, {"macs": {f"p{'b' * 9}3": {"ip": "10.99.0.13", "mac": "02:00:00:00:00:99", "t": int(t)}}})
    poser({f"p{'b' * 9}3": poste(3)})
    P.surveillant(une_fois=True, depart=t - 7200); P.surveillant(une_fois=True, depart=t - 7200)
    verifier("M8 : l'adresse du poste est reprise par une AUTRE machine (autre adresse matérielle) : pas isolée", iso == [], iso)
    iso.clear()
    P.ecrire_json(P.SURV, {})
    poser({f"p{'b' * 9}4": poste(4, arret="veille", arret_ts=t - 3000, vu=t - 3100)})
    P.surveillant(une_fois=True, depart=t - 7200); P.surveillant(une_fois=True, depart=t - 7200)
    verifier("M6 : veille annoncée, poste qui ne répond plus (ARP seul, carte en veille) : pas isolé", iso == [], iso)
    eveilles.add("10.99.0.14")
    P.ecrire_json(P.SURV, {})
    P.surveillant(une_fois=True, depart=t - 7200); P.surveillant(une_fois=True, depart=t - 7200)
    verifier("M6 : « arrêt » annoncé mais le système répond toujours (ping / TCP) passé le délai de grâce : isolé",
             [i for i, _ in iso] == ["10.99.0.14"], iso)
    iso.clear()
    P.ecrire_json(P.SURV, {})
    poser({f"p{'b' * 9}0": poste(0, arret="extinction", arret_ts=t - 10, vu=t - 3600)})
    eveilles.add("10.99.0.10")
    P.surveillant(une_fois=True, depart=t - 7200); P.surveillant(une_fois=True, depart=t - 7200)
    verifier("M6 : arrêt annoncé il y a 10 s (dans le délai de grâce) : pas d'isolement", iso == [], iso)
    poser({f"p{'b' * 9}1": poste(1, vu=t - 2 * 86400, vu_sain=t - 2 * 86400)})
    P.ecrire_json(P.SURV, {})
    P.surveillant(une_fois=True, depart=t - 7200); P.surveillant(une_fois=True, depart=t - 7200)
    verifier("M8 : silence de plus d'un jour (au-delà d'un bail DHCP) : plus d'isolement pour silence", iso == [], iso)


# ================================================================== B13 / B14 : portail VPN
def essai_vpn():
    import ianpf_vpn as V
    secret = base64.b32encode(secrets.token_bytes(20)).decode()
    mdp = "Mot-de-passe-essai-" + secrets.token_hex(4)
    with V.Verrou():
        c = V.charger()
        c["utilisateurs"]["jean.dupont"] = {"nom": "Jean", "mdp": V.hacher_mdp(mdp), "actif": True, "totp_actif": True,
                                            "totp": secret, "dernier_pas": -1, "gen": 1, "echecs": [], "bloque_jusqu": 0,
                                            "appareils": {}, "groupes": [], "cree": int(time.time())}
        V.sauver(c)

    def con(u, m, code="", ip="10.0.1.5"):
        try:
            return V.p_connexion({"utilisateur": u, "mdp": m, "code": code, "ip": ip})
        except V.Refus as e:
            return e.code
    verifier("B13 : compte inconnu -> « identifiants »", con("personne", "x") == "identifiants")
    reps = [con("jean.dupont", "faux") for _ in range(6)]
    verifier("B13 : 6 mots de passe faux -> toujours « identifiants » (jamais « bloque » : pas d'énumération)",
             reps == ["identifiants"] * 6, reps)
    code = V.totp(secret, int(time.time() // 30))
    verifier("B13 : compte bloqué pour CE réseau : bons identifiants refusés depuis 10.0.1.6, même réponse",
             con("jean.dupont", mdp, code, "10.0.1.6") == "identifiants")
    r = con("jean.dupont", mdp, code, "10.0.2.5")
    verifier("B13 : depuis un AUTRE réseau, l'utilisateur se connecte (pas de blocage ciblé par un tiers)",
             isinstance(r, dict) and r.get("etat") == "ok", r)
    # B14 : enrôlement du 2e facteur : une session parallèle ne remplace pas un 2e facteur déjà enrôlé
    with V.Verrou():
        c = V.charger()
        u = c["utilisateurs"]["jean.dupont"]
        u.update(totp="", totp_actif=False, dernier_pas=-1, invitation_jusqu=int(time.time()) + 3600, bloque_reseaux={}, echecs=[])
        V.sauver(c)
        gen = u["gen"]
    j1, j2 = V._nouvelle_session("jean.dupont", gen, "totp"), V._nouvelle_session("jean.dupont", gen, "totp")
    s1 = V.p_totp_debut({"jeton": j1})["secret"].replace(" ", "")
    s2 = V.p_totp_debut({"jeton": j2})["secret"].replace(" ", "")
    V.p_totp_valider({"jeton": j1, "code": V.totp(s1, int(time.time() // 30))})
    try:
        V.p_totp_valider({"jeton": j2, "code": V.totp(s2, int(time.time() // 30))})
        r = "accepte"
    except V.Refus as e:
        r = e.code
    verifier("B14 : 2e session parallèle à l'étape « totp » : refusée, le 2e facteur enrôlé n'est pas écrasé",
             r in ("session", "etape") and V.charger()["utilisateurs"]["jean.dupont"]["totp"] == s1, r)


# ================================================================== B8 : service de paiement de référence
def essai_paiement():
    sys.path.insert(0, os.path.join(RACINE, "assistance", "paiement"))
    import service_paiement as SP
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519
        cle = ed25519.Ed25519PrivateKey.generate()
    except ImportError:
        print("(essai B8 sauté : module cryptography absent)"); return
    os.makedirs(os.path.join(TMP, "paiement"), exist_ok=True)
    try:
        s = SP.ServicePaiement(os.path.join(TMP, "paiement"), "https://stripe.invalid", "sk_test_x", "whsec_x", cle,
                               "https://portail.invalid")
    except Exception as e:
        verifier("B8 : service de paiement instanciable hors ligne", False, e); return
    s.checkout = lambda tid, offre, montant, prolongation=False: {"id": "cs_test_" + tid, "url": "https://checkout.invalid/" + tid}
    codes = [s.traiter("POST", "/assistance/payer", b"", {})[0] for _ in range(SP.PAYER_MAX + 5)]
    verifier(f"B8 : page publique /assistance/payer bornée ({SP.PAYER_MAX} par 10 min, puis 429)",
             codes[:SP.PAYER_MAX] == [303] * SP.PAYER_MAX and set(codes[SP.PAYER_MAX:]) == {429}, codes[-6:])
    for t_ in s.etat["tickets"].values():
        t_["cree"] -= 2 * 86400
    s.payer_recents = []
    s.traiter("POST", "/assistance/payer", b"", {})
    verifier("B8 : tickets jamais payés de plus de 24 h oubliés", len(s.etat["tickets"]) == 1, len(s.etat["tickets"]))


# ================================================================== I2 : security.txt
def essai_security_txt():
    import types, importlib
    sys.path.insert(0, os.path.join(RACINE, "ui", "modules"))
    try:
        S = importlib.import_module("securite")
    except ImportError:
        print("(essai I2 sauté : fastapi absent)"); return
    req = types.SimpleNamespace(headers={"host": "evil.example"})
    verifier("I2 : en-tête Host « evil.example » jamais recopié", "evil" not in S.adresse_box(req, C))
    req = types.SimpleNamespace(headers={"host": "10.99.0.1:8443"})
    verifier("I2 : adresse IP de la box reprise", S.adresse_box(req, C) == "https://10.99.0.1:8443")


# ================================================================== installation (contrôle statique) et I9
def essai_installation():
    src = open(os.path.join(RACINE, "install.sh"), encoding="utf-8").read()
    # P14B-FRESHCLAM (10/12/2026) : depuis FRESHCLAM (option a), install.sh pose le choix de l'exploitant par
    # ianpf-antivirus-maj (défaut oui = notice + ligne d'information de l'écran Courrier). B11 juge le COMPORTEMENT :
    # production sans choix enregistré = clamav-freshclam activé ; banc = INACTIF (arrêté, désactivé, jamais activé).
    verifier("B11 : install.sh applique le choix des mises à jour de l'antivirus (ianpf-antivirus-maj appliquer)",
             "/opt/ianpf/bin/ianpf-antivirus-maj appliquer" in src)
    import subprocess
    av = os.path.join(TMP, "b11"); os.makedirs(os.path.join(av, "b"), exist_ok=True)
    with open(os.path.join(av, "b", "systemctl"), "w") as f:
        f.write('#!/bin/sh\n[ "$1" = -q ] && shift\necho "$*" >> "%s/appels"\n[ "$1" = is-active ] && exit 3\nexit 0\n' % av)
    os.chmod(os.path.join(av, "b", "systemctl"), 0o755)
    script = open(os.path.join(RACINE, "bin", "ianpf-antivirus-maj"), encoding="utf-8").read().replace("\r\n", "\n")
    open(os.path.join(av, "avmaj"), "w", encoding="utf-8").write(script)
    with open(os.path.join(av, "banc.conf"), "w") as f:
        f.write("MODE=banc\n")
    def appels(conf):
        p = os.path.join(av, "appels"); open(p, "w").close()
        env = dict(os.environ, PATH=os.path.join(av, "b") + ":" + os.environ.get("PATH", ""), IANPF_CONF=conf,
                   IANPF_ANTIVIRUS_MAJ=os.path.join(av, "absent"), IANPF_CLAMAV_DB=av, IANPF_SYSTEMCTL="systemctl")
        subprocess.run(["bash", os.path.join(av, "avmaj"), "appliquer"], env=env, capture_output=True, timeout=30)
        return open(p).read().splitlines()
    prod, banc = appels("/dev/null"), appels(os.path.join(av, "banc.conf"))
    verifier("B11 : hors banc, sans choix enregistré, clamav-freshclam activé (mises à jour par défaut)",
             "enable --now clamav-freshclam.service" in prod)
    verifier("B11 : AU BANC, clamav-freshclam inactif (arrêté et désactivé, jamais activé)",
             "disable --now clamav-freshclam.service" in banc and not any(l.startswith("enable") for l in banc))
    verifier("M10 : valeurs d'exemple de la passerelle seulement au banc ; production sans domaine = aucun relais",
             'if [ "$MODE" = banc ]; then DOM=${DOMAINE_MAIL:-exemple-interne.test}' in src and '"relay_domains ="' in src)
    verifier("M3 : ianpf-ia sans aucune capacité, /run remplacé, effets par socket",
             "CapabilityBoundingSet=\nAmbientCapabilities=" in src.split("cat > $UNITS/ianpf-ia.service <<EOF")[1].split("\nEOF")[0]
             and "TemporaryFileSystem=/run:ro" in src and "IANPF_IA_EFFETS=/run/ianpf-ia/effets.sock" in src)
    import ianpf_courrier as CO
    CO.DOSSIER = TMP
    vrai_open = open

    def faux_open(p, *a, **k):
        if str(p).endswith("reglages.json"):
            raise PermissionError(13, "refusé")
        return vrai_open(p, *a, **k)
    import builtins, io, contextlib
    builtins.open = faux_open
    err = io.StringIO()
    try:
        with contextlib.redirect_stderr(err):
            v = CO.lire_json("reglages.json", {"x": 1})
    finally:
        builtins.open = vrai_open
    verifier("I9 : réglages du nettoyeur illisibles (droits) : signalés au journal, valeurs par défaut",
             v == {"x": 1} and "illisible" in err.getvalue(), err.getvalue())


# ================================================================== audit du CHEMIN DE FILTRAGE (contrôles hors ligne)
def essai_filtrage():
    import subprocess
    val = os.path.join(RACINE, "bin", "ianpf-rpz-valider")
    ent = "$TTL 300\n@ SOA localhost. root.localhost. 1 3600 600 86400 300\n  NS localhost.\n"
    bon = ent + "; essai\nc2-test.banc-ianpf.example CNAME .\n*.c2-test.banc-ianpf.example CNAME .\n"
    z = os.path.join(TMP, "z.zone")

    def ok(texte):
        open(z, "w", newline="\n").write(texte)
        return subprocess.run([sys.executable, val, z], capture_output=True).returncode == 0
    verifier("H3 : zone saine acceptée", ok(bon))
    pieges = ["a..b.example CNAME .", ".debut.example CNAME .", ("x" * 70) + ".example CNAME .", "tronque.exam",
              "-tiret.example CNAME .", "a.b CNAME . ; injection", "evil.example A 1.2.3.4"]
    verifier("H3 : chaque ligne piégée (étiquette vide, point initial, 70 caractères, tronquée…) refusée",
             all(not ok(bon + p + "\n") for p in pieges), [p for p in pieges if ok(bon + p + "\n")])
    verifier("H3 : zone sans en-tête refusée", not ok("c2-test.banc-ianpf.example CNAME .\n"))
    f = subprocess.run([sys.executable, val, "--filtrer"], input="Bon.Example\na..b.com\n.debut.com\nok-1.fr\n",
                       capture_output=True, text=True).stdout.split()
    verifier("H3 : filtre des listes téléchargées (noms valides seulement, en minuscules)", f == ["bon.example", "ok-1.fr"], f)
    import ianpf_pays as PA
    _w, zones, _t = PA.selecteurs({"mode": "routeur", "wan": [{"id": "w", "port": "eno1"}],
                                   "zones": [{"id": "pc", "port": "eno2"}, {"id": "cam", "port": "eno3", "vlan": 20}]})
    verifier("M1 : pays en mode routeur : la règle vise le PONT de la zone (br-pc, br-cam), pas le port",
             zones.get("pc", "").startswith('iifname "br-pc"') and zones.get("cam", "").startswith('iifname "br-cam"'), zones)
    rs = open(os.path.join(RACINE, "bin", "ianpf-reseau"), encoding="utf-8").read()
    verifier("H2 : retour au pont (netplan, banc, retour arrière) : br_netfilter + bridge-nf-call à 1",
             rs.count("filtrage_pont(True)") == 3 and 'run(["modprobe", "br_netfilter"])' in rs)
    pf = open(os.path.join(RACINE, "bin", "ianpf-pare-feu"), encoding="utf-8").read()
    verifier("H1 : règles IPv6 des caméras sans exception « lien local » (fe80) ; Internet -> caméra en IPv6 fermé",
             "ip6 saddr != fe80::/10 ip6 daddr != ff00::/8 meta mark { 0x31" not in pf
             and 'meta nfproto ipv6 meta mark 0x13 ct state != { established, related } counter drop' in pf)   # FIL-6 : invalid compris
    verifier("M7 : résolveurs publics refusés sur TOUS les ports ; 5353 / 5355 jamais vers Internet",
             "ip daddr @doh4 tcp dport { 443, 853 }" not in pf and "th dport { 5353, 5355 } counter drop" in pf)
    cat = open(os.path.join(RACINE, "agent", "ianpf_categories.py"), encoding="utf-8").read()
    verifier("M10 : le lien local IPv6 porte les catégories bloquées de TOUTES les politiques (jamais leurs listes blanches)",
             'et = union if ":" in n' in cat and 'x.startswith("ianpf_c_")' in cat)   # FIL-3 : tout l'IPv6 ; comportement : essai-rejeu-filtrage.py


if __name__ == "__main__":
    try:
        for f in (essai_courrier, essai_postes, essai_vpn, essai_paiement, essai_security_txt, essai_installation,
                  essai_filtrage):
            try:
                f()
            except Exception as e:
                import traceback; traceback.print_exc()
                verifier(f"{f.__name__} : exécution sans exception", False, f"{type(e).__name__}: {e}")
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    print(f"\n{OK[0]}/{OK[0] + OK[1]} essais réussis")
    sys.exit(1 if OK[1] else 0)
