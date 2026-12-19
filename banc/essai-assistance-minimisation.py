#!/usr/bin/env python3
# IA-N Pare-feu — essai LOCAL de l'audit IA-4 (assistance payante, IA du bastion = fournisseur tiers ; RGPD).
# Sans root ni réseau : dossier temporaire, portail et serveur d'assistance remplacés par des témoins.
#   1. minimiser_texte : aucune adresse IP (IPv4, IPv6 privée ou globale), aucun nom d'hôte ou de machine, aucune
#      adresse de courriel, aucun nom de personne, aucun lien, aucun secret ne reste EN CLAIR ; le sens technique reste.
#   2. ticket_creer (vrai code) : seule la version minimisée est gardée et partira ; sans OUI explicite
#      (ia is True), le ticket est « technicien humain seulement » (modele_ia False, aucun fournisseur).
#   3. message_client (vrai code) : la réponse du client part minimisée vers le serveur d'assistance.
#   4. inscrire / bastion (lecture du code) : consentement et fournisseur transmis ; le bastion ne démarre l'agent IA
#      que si modele_ia is True ET fournisseur annoncé == le sien ; fournisseur affiché à l'écran (etat_interface).
#   python banc/essai-assistance-minimisation.py      (Windows ou Linux, Python 3.9+, module « cryptography » inutile)
# Code de sortie 0 = tout passe.
# Licence : GPL-3.0-or-later
import ast, json, os, re, shutil, sys, tempfile, types

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.dirname(ICI)
TMP = tempfile.mkdtemp(prefix="ianpf-as-min-")
os.environ["IANPF_CONF"] = os.path.join(TMP, "ianpf.conf")
os.environ["IANPF_ASSISTANCE_DOSSIER"] = os.path.join(TMP, "assistance")
open(os.environ["IANPF_CONF"], "w", encoding="utf-8").write('LANGUE="fr"\n')
sys.path.insert(0, os.path.join(RACINE, "agent"))
import ianpf_commun as C          # noqa: E402
import ianpf_assistance as AS     # noqa: E402

OK = [0, 0]


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK   " if cond else "ECHEC"), nom, ("— " + str(detail)) if detail and not cond else "", flush=True)


# noms connus du pare-feu (inventaire, noms donnés par l'administrateur) : témoins dans le dossier temporaire
C.NOMS = os.path.join(TMP, "noms.json")
C.INVENTAIRE = os.path.join(TMP, "inventaire.json")
C.POSTES = os.path.join(TMP, "postes.json")
json.dump({"aa:bb:cc:dd:ee:01": "compta-paul"}, open(C.NOMS, "w", encoding="utf-8"))
json.dump({"machines": [{"nom_dhcp": "imprimante-rdc", "utilisateur": "lbernard"}]}, open(C.INVENTAIRE, "w", encoding="utf-8"))
json.dump({}, open(C.POSTES, "w", encoding="utf-8"))

DONNEES = {   # ce qui ne doit JAMAIS sortir en clair
    "IPv4 privée": "192.168.1.20", "IPv4 publique": "203.0.113.45", "IPv6 globale": "2a01:e0a:1:2:3:4:5:6",
    "IPv6 locale": "fd00::1", "IPv6 doc": "2001:db8:12:34::5",
    "nom d'hôte pointé": "pc-compta.entreprise.local", "nom de domaine": "intranet.dupont-sarl.fr",
    "machine Windows": "DESKTOP-AB12CD3", "serveur": "SRV-FICHIERS01", "nom de machine connu": "compta-paul",
    "nom DHCP connu": "imprimante-rdc", "compte connu": "lbernard",
    "courriel": "jean.dupont@dupont-sarl.fr", "courriel 2": "s.martin+test@exemple.com",
    "personne (civilité)": "Dupont", "personne (Prénom NOM)": "MARTIN", "personne (Prénom Nom)": "Sophie Lefèvre",
    "personne (Madame)": "Garcia", "lien": "https://intranet.dupont-sarl.fr/rh", "adresse MAC": "aa:bb:cc:dd:ee:ff",
    "mot de passe": "Tr0ub4dor&3", "chemin": "/home/jdupont/compta",
}
TEXTE = ("Bonjour, depuis ce matin le poste 192.168.1.20 (pc-compta.entreprise.local) et DESKTOP-AB12CD3 ne joignent "
         "plus SRV-FICHIERS01 ni intranet.dupont-sarl.fr. L'adresse publique 203.0.113.45 est bannie ? Le poste de "
         "compta-paul et imprimante-rdc aussi, connexion de lbernard refusée. IPv6 : 2a01:e0a:1:2:3:4:5:6, fd00::1, "
         "2001:db8:12:34::5. M. Dupont a écrit à jean.dupont@dupont-sarl.fr et à s.martin+test@exemple.com ; "
         "Pierre MARTIN dit que Sophie Lefèvre ne reçoit plus rien. Madame Garcia voit https://intranet.dupont-sarl.fr/rh "
         "en erreur. Carte réseau aa:bb:cc:dd:ee:ff, mot de passe: Tr0ub4dor&3, dossier /home/jdupont/compta.\n"
         "Le filtrage web et Windows Defender fonctionnent ; le DNS répond lentement depuis la mise à jour 0.4.0.")

cle = os.urandom(32)
sortie = AS.minimiser_texte(TEXTE, cle, AS.interdits_locaux())
print("Texte minimisé :\n" + sortie + "\n")
for nom, v in DONNEES.items():
    verifier(f"minimisation : {nom} absent en clair", v.lower() not in sortie.lower(), v)
verifier("minimisation : aucun IPv4 restant", not AS.RE_IPV4.search(sortie), sortie)
verifier("minimisation : aucun courriel restant", not AS.RE_COURRIEL.search(sortie), sortie)
verifier("minimisation : aucune adresse IPv6 valide restante",
         not any(AS._ipv6(m, cle) == m.group(0) and ":" in m.group(0) and len(m.group(0)) > 5
                 and re.fullmatch(r"[0-9a-fA-F:]+", m.group(0)) and m.group(0).count(":") >= 2
                 for m in AS.RE_IPV6_CAND.finditer(sortie)), sortie)
verifier("minimisation : contrôle automatique du paquet propre", AS.controle(sortie, AS.interdits_locaux()) == [],
         AS.controle(sortie, AS.interdits_locaux()))
verifier("minimisation : adresses PSEUDONYMISÉES (même clé = même pseudonyme)",
         AS.pseudonyme("192.168.1.20", cle) in sortie and AS.pseudonyme("203.0.113.45", cle) in sortie, sortie)
verifier("minimisation : le sens technique reste (DNS, filtrage web, Windows Defender, 0.4.0)",
         all(x in sortie for x in ("DNS", "filtrage web", "Windows Defender", "0.4.0")), sortie)
verifier("minimisation : retours à la ligne gardés", "\n" in sortie, sortie)
verifier("minimisation : bornée", len(AS.minimiser_texte("x" * 20000, cle)) <= AS.PROBLEME_MAX)
verifier("minimisation : clé privée retirée",
         "MIIB" not in AS.minimiser_texte("-----BEGIN " + "PRIVATE KEY-----\nMIIBVAIBADAN\n-----END " + "PRIVATE KEY-----", cle))  # fausse clé, coupée pour le garde-fou de construction

# ------------------------------------------------------------------ 2. ticket_creer (vrai code, portail témoin)
faux_portail = types.ModuleType("ianpf_portail")
faux_portail.conf_portail = lambda: {"url": "https://portail.invalid", "jeton": "j" * 32, "site": "site-essai"}
faux_portail.lire_etat = lambda: {"statut": "relie"}
sys.modules["ianpf_portail"] = faux_portail
AS.configure = lambda: True
AS.preparer_cle = lambda: ("s-" + "a" * 20, "0" * 64)
AS.cible = lambda: ("assistance.invalid", 443)
AS.lancer_op = lambda *a: True


def nouveau_ticket(**kw):
    AS.effacer(AS.SESSION)
    AS.ticket_creer(TEXTE, False, "", **kw)
    return AS.lire_json(AS.SESSION, {})


s = nouveau_ticket()
brut = json.dumps(s, ensure_ascii=False)
verifier("ticket : texte gardé = version minimisée", s.get("probleme") and "192.168.1.20" not in brut
         and "jean.dupont@" not in brut and "Sophie Lefèvre" not in brut, s.get("probleme"))
verifier("ticket : aucune donnée de la liste en clair dans la session (ce qui partira)",
         all(v.lower() not in brut.lower() for v in DONNEES.values()), [v for v in DONNEES.values() if v.lower() in brut.lower()])
verifier("ticket sans réponse sur l'IA : refus par défaut (technicien humain seulement)",
         s.get("modele_ia") is False and s.get("fournisseur_ia") == "", s)
for v in ("oui", 1, "true", None):
    s = nouveau_ticket(ia=v)
    verifier(f"ticket ia={v!r} : refus (seul True vaut accord)", s.get("modele_ia") is False, s.get("modele_ia"))
s = nouveau_ticket(ia=True)
verifier("ticket ia=True : accord noté avec le fournisseur annoncé", s.get("modele_ia") is True
         and s.get("fournisseur_ia") == AS.fournisseur_ia()["cle"], s)
verifier("journal de l'assistance : choix IA tracé, texte non journalisé (empreinte seule)",
         '"modele_ia": true' in open(AS.JOURNAL, encoding="utf-8").read().replace(" ", " ")
         and "192.168.1.20" not in open(AS.JOURNAL, encoding="utf-8").read())
AS.effacer(AS.SESSION)
s = AS.action_interface({"op": "ticket", "texte": TEXTE, "joindre": False, "empreinte": "", "code": ""}) and AS.lire_json(AS.SESSION, {})
verifier("action_interface sans champ ia : refus par défaut", s.get("modele_ia") is False, s)

# fournisseur affiché : défaut = Mistral AI (décision de l'éditeur, 09/12/2026 : France, API hébergée dans l'UE)
f = AS.fournisseur_ia()
verifier("fournisseur par défaut : Mistral AI, France, UE, aucun transfert hors UE", f["cle"] == "mistral" and f["pays"] == "fr"
         and f["hors_ue"] is False and f["garantie"] == "" and f["nom"] == "Mistral AI", f)
open(os.environ["IANPF_CONF"], "a", encoding="utf-8").write('ASSISTANCE_IA_FOURNISSEUR="claude"\n')
verifier("fournisseur réglable : claude = États-Unis, hors UE, clauses types", AS.fournisseur_ia()["hors_ue"] is True
         and AS.fournisseur_ia()["garantie"] == "cct")
open(os.environ["IANPF_CONF"], "w", encoding="utf-8").write('ASSISTANCE_IA_FOURNISSEUR="nimporte"\n')
verifier("fournisseur inconnu : retombe sur le fournisseur par défaut (mistral)", AS.fournisseur_ia()["cle"] == "mistral")

# ------------------------------------------------------------------ 3. message_client (vrai code)
s = AS.lire_json(AS.SESSION, {})
s.update(etat="active", fin=AS.horloge() + 3600, ia=True)
AS.ecrire_json(AS.SESSION, s)
AS.message_client("Oui, M. Dupont (jean.dupont@dupont-sarl.fr) sur 192.168.1.20 / pc-compta.entreprise.local, et Sophie Lefèvre aussi.")
d = AS.lire_demandes()
envoi = json.dumps(d.get("sortants", []), ensure_ascii=False)
verifier("message du client : part minimisé", d.get("sortants") and all(x not in envoi for x in
         ("Dupont", "jean.dupont", "192.168.1.20", "pc-compta", "Sophie", "Lefèvre")), envoi)
verifier("message du client : la conversation affichée AU CLIENT garde son texte", "Sophie Lefèvre" in
         json.dumps(d.get("conversation", []), ensure_ascii=False))

# ------------------------------------------------------------------ 4. lecture du code : inscrire, bastion, écran
src = open(os.path.join(RACINE, "agent", "ianpf_assistance.py"), encoding="utf-8").read()
verifier("inscrire : transmet modele_ia (True seulement) et fournisseur_ia",
         'corps["modele_ia"] = s.get("modele_ia") is True' in src and 'corps["fournisseur_ia"]' in src)
verifier("etat_interface : fournisseur affiché avant le ticket", '"fournisseur_ia": fournisseur_ia()' in src)
try:   # porte du 17/12 : code du serveur d'assistance absent (copie partielle des sources) = échec NOMMÉ, pas une trace
    b = open(os.path.join(RACINE, "assistance", "bastion", "bastion.py"), encoding="utf-8").read()
except OSError as e:
    verifier("bastion : assistance/bastion/bastion.py lisible (code du serveur, non livré dans l'archive de la box)",
             False, repr(e))
    b = ""
verifier("bastion : consentement exigé (is True) et fournisseur identique au sien",
         'corps.get("modele_ia") is True' in b and "fournisseur == self.agent_fournisseur" in b)
verifier("bastion : agent IA démarré seulement avec le consentement", 'if ia and s["modele_ia"] and self.agent_fabrique:' in b)
ast.parse(b)

# ------------------------------------------------------------------ 5. constats bas de l'assistance (IA-12, IA-13, IA-16)
appels = []
AS.systemctl = lambda *a, **k: appels.append(a) or True
AS._commande = lambda cmd, delai=20: (0, "active")
AS.evenement = lambda *a, **k: None


def session_niveau2(accord):
    AS.effacer(AS.SESSION)
    AS.ecrire_json(AS.SESSION, {"id": "s-" + "b" * 20, "niveau": 2, "accord": accord, "etat": "active",
                                "fin": AS.horloge() + 3600, "debut": AS.horloge()})
    AS.ecrire_demandes({"session": "s-" + "b" * 20, "liste": [], "conversation": []})


def demande(i, service="ianpf-suricata"):
    return {"id": "d-" + format(i, "016d").translate(str.maketrans("0123456789", "abcdefghij")),
            "action": "redemarrer_service", "p": {"service": service}, "technicien": "t-01"}


def statut(i):
    ident = demande(i)["id"]
    return next((x.get("statut") for x in AS.lire_demandes()["liste"] if x["id"] == ident), None)


session_niveau2("chaque")
AS.traiter_demandes([demande(1)])
verifier("IA-12 mode « chaque » : redémarrage d'un service ATTEND le clic", statut(1) == "attente_accord" and not appels, statut(1))
session_niveau2("auto")
AS.traiter_demandes([demande(2)])
AS.traiter_demandes([demande(3)])
verifier("IA-12 mode « auto » : 1er redémarrage fait, le 2e du même service sous 10 min refusé",
         statut(2) == "fait" and statut(3) == "refusee" and len(appels) == 1, (statut(2), statut(3), appels))
for i, svc in enumerate(AS.SERVICES_REDEMARRABLES[:12], start=10):
    AS.traiter_demandes([demande(i, svc)])
faits = [x for x in AS.lire_demandes()["liste"] if x.get("statut") == "fait"]
verifier(f"IA-12 au plus {AS.REDEMARRAGES_SESSION} redémarrages par session", len(faits) == AS.REDEMARRAGES_SESSION, len(faits))
verifier("IA-13 retour de version depuis l'assistance : jamais --autoriser-ancienne",
         '"--autoriser-ancienne"' not in src.split("def executer", 1)[1].split("\ndef ", 1)[0])

sys.path.insert(0, os.path.join(RACINE, "assistance", "paiement"))
try:
    import service_paiement as SP
    from cryptography.hazmat.primitives.asymmetric import ed25519
    os.makedirs(os.path.join(TMP, "paiement"), exist_ok=True)
    sp = SP.ServicePaiement(os.path.join(TMP, "paiement"), "https://stripe.invalid", "sk_test_x", "whsec_x",
                            ed25519.Ed25519PrivateKey.generate(), "https://portail.invalid")
    sp.checkout = lambda tid, offre, montant, prolongation=False: {"id": "cs_test_" + tid, "url": "https://checkout.invalid/" + tid}
    une = [sp.traiter("POST", "/assistance/payer", b"", {}, origine="198.51.100.7")[0] for _ in range(5)]
    reseau = [sp.traiter("POST", "/assistance/payer", b"", {}, origine=f"198.51.100.{20 + i}")[0] for i in range(10)]
    autre = sp.traiter("POST", "/assistance/payer", b"", {}, origine="203.0.113.9")[0]
    verifier("IA-16 une adresse : 3 tickets publics par 10 min, puis 429", une == [303, 303, 303, 429, 429], une)
    verifier("IA-16 un même /24 : 10 au plus (3 déjà pris), puis 429", reseau.count(303) == 7 and reseau[-1] == 429, reseau)
    verifier("IA-16 un vrai client d'un autre réseau paie toujours", autre == 303, autre)
except ImportError as e:
    print("(essai IA-16 sauté : module absent :", e, ")")

shutil.rmtree(TMP, ignore_errors=True)
print(f"\nBilan : {OK[0]} réussis, {OK[1]} échoués.")
sys.exit(1 if OK[1] else 0)
