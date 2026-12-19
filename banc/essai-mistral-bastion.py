#!/usr/bin/env python3
# Essai du branchement Mistral AI de l'assistance (décisions de l'éditeur du 09/12/2026) : fournisseur par défaut
# Mistral (France, UE) ; clé saisie masquée, chiffrée, jamais réaffichée ni journalisée ; appel au format Mistral
# (outils) vers un FAUX service LOCAL (aucun envoi externe, aucune vraie clé) ; compteur mensuel ; limite technique
# d'appels par session ; plus aucun plafond de dépense. Windows ou Linux (la saisie masquée réelle : Linux/WSL).
# Licence : GPL-3.0-or-later
import http.server, json, os, subprocess, sys, tempfile, threading

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASTION = os.path.join(RACINE, "assistance", "bastion")
sys.path.insert(0, BASTION)
sys.path.insert(0, os.path.join(RACINE, "agent"))
import agent_ia as A

R = {"ok": 0, "ko": 0}
CLE = "essaiFAUSSEcle0123456789abcdef"   # fausse clé, jamais une vraie


def verifier(nom, cond, detail=""):
    R["ok" if cond else "ko"] += 1
    print(("OK   " if cond else "ECHEC"), nom, ("— " + str(detail)) if detail and not cond else "", flush=True)


D = tempfile.mkdtemp(prefix="bastion-mistral-")

# ------------------------------------------------------------------ 1. clé : chiffrée, jamais en clair
verifier("clé de forme inattendue refusée, rien écrit", not A.enregistrer_cle_mistral(D, "a b")
         and not os.path.exists(os.path.join(D, A.FICHIER_CLE_MISTRAL)))
verifier("clé enregistrée", A.enregistrer_cle_mistral(D, CLE))
brut = open(os.path.join(D, A.FICHIER_CLE_MISTRAL), "rb").read()
verifier("sur disque : chiffrée (la clé n'y figure pas)", CLE.encode() not in brut and brut.startswith(b"v1:"))
if os.name == "posix":
    verifier("fichiers de clé en 0600", all(os.stat(os.path.join(D, n)).st_mode & 0o777 == 0o600
                                           for n in (A.FICHIER_CLE_MISTRAL, A.FICHIER_CHIFFREMENT)))
verifier("relue en mémoire pour l'appel", A.lire_cle_mistral(D) == CLE)
faux = bytearray(brut); faux[-3] ^= 1
open(os.path.join(D, A.FICHIER_CLE_MISTRAL), "wb").write(bytes(faux))
verifier("blob falsifié : aucune clé (jamais d'erreur bavarde)", A.lire_cle_mistral(D) == "")
A.enregistrer_cle_mistral(D, CLE)

# ------------------------------------------------------------------ 2. faux service Mistral LOCAL
RECUS = []
REPONSES = []


class Faux(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        RECUS.append({"auth": self.headers.get("Authorization", ""), "corps": json.loads(self.rfile.read(n)), "chemin": self.path})
        code, v = REPONSES.pop(0) if REPONSES else (200, {})
        if code == 302:
            self.send_response(302); self.send_header("Location", "http://127.0.0.1:9/vole"); self.end_headers(); return
        b = json.dumps(v).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Faux)
threading.Thread(target=srv.serve_forever, daemon=True).start()
URL = f"http://127.0.0.1:{srv.server_address[1]}/v1/chat/completions"

verifier("adresse réelle : hôte officiel Mistral en https", A.URL_MISTRAL == "https://api.mistral.ai/v1/chat/completions")
try:
    A.fabrique("mistral", url_banc="https://evil.example/v1")
    refuse = False
except ValueError:
    refuse = True
verifier("faux service : adresse LOCALE seulement (jamais une autre)", refuse)

m = A.ModeleMistral(D, URL)
historique = [{"role": "user", "content": "<donnees_client>ticket</donnees_client>"},
              {"role": "assistant", "content": [{"type": "text", "text": "Je regarde."},
                                                {"type": "tool_use", "id": "abc123XYZ", "name": "poser_question",
                                                 "input": {"question": "Depuis quand ?"}}]},
              {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "abc123XYZ", "content": "{\"reponse\": \"hier\"}"}]}]
REPONSES.append((200, {"choices": [{"finish_reason": "tool_calls", "message": {"content": "", "tool_calls": [
    {"id": "def456UVW", "function": {"name": "terminer", "arguments": "{\"compte_rendu\": \"ok\"}"}}]}}],
    "usage": {"prompt_tokens": 1200, "completion_tokens": 300, "total_tokens": 1500}}))
r = m.tour("CONSIGNES", historique, [{"name": "terminer", "description": "fin", "input_schema": {"type": "object"}}])
q = RECUS[-1]
verifier("clé envoyée seulement dans l'en-tête Authorization", q["auth"] == "Bearer " + CLE and CLE not in json.dumps(q["corps"]))
msgs = q["corps"]["messages"]
verifier("format Mistral : système, utilisateur, assistant.tool_calls, rôle « tool »",
         [x["role"] for x in msgs] == ["system", "user", "assistant", "tool"]
         and msgs[2]["tool_calls"][0]["function"]["name"] == "poser_question" and msgs[3]["tool_call_id"] == "abc123XYZ", msgs)
verifier("outils au format fonction", q["corps"]["tools"][0]["type"] == "function" and q["corps"]["tool_choice"] == "auto")
verifier("réponse : appel d'outil relu, jetons entrée/sortie", r["appels"] == [("def456UVW", "terminer", {"compte_rendu": "ok"})]
         and r["jetons_entree"] == 1200 and r["jetons_sortie"] == 300 and r["blocs"][-1]["type"] == "tool_use", r)
REPONSES.append((200, {"choices": [{"finish_reason": "length", "message": {"content": "…"}}], "usage": {}}))
verifier("réponse tronquée -> « max_tokens » (l'agent escalade)", m.tour("C", historique, [])["arret"] == "max_tokens")
REPONSES.append((302, None))
try:
    m.tour("C", historique, []); err = ""
except Exception as x:
    err = str(x)
verifier("redirection NON suivie (la clé ne part pas ailleurs), erreur sans la clé", err == "service Mistral : HTTP 302", err)
REPONSES.append((401, {"message": "Unauthorized " + CLE}))
try:
    m.tour("C", historique, []); err = ""
except Exception as x:
    err = str(x)
verifier("erreur HTTP : code seulement, jamais la clé ni la réponse", err == "service Mistral : HTTP 401", err)
D2 = tempfile.mkdtemp(prefix="bastion-sans-cle-")
try:
    A.ModeleMistral(D2, URL).tour("C", historique, []); err = ""
except Exception as x:
    err = str(x)
verifier("sans clé : aucun appel, message d'aide", "cle-mistral" in err)

# ------------------------------------------------------------------ 3. compteur mensuel, aucun plafond de dépense
for _ in range(3):
    c = A.compter(D, "mistral", 1_000_000, 100_000, quand=1_765_000_000)   # décembre 2025
verifier("compteur : appels et jetons du mois", c["appels"] == 3 and c["jetons_entree"] == 3_000_000)
verifier("compteur : coût estimé (prix réglables au million de jetons)", c["cout_estime_eur"] == round(3 * 0.40 + 0.3 * 2.00, 4), c)
os.environ["IANPF_IA_PRIX_ENTREE"] = "1"
c = A.compter(D, "mistral", 0, 0, quand=1_765_000_000)
verifier("compteur : prix réglable", c["cout_estime_eur"] == round(3 * 1 + 0.3 * 2.00, 4), c)
del os.environ["IANPF_IA_PRIX_ENTREE"]
verifier("compteur : lisible par l'administrateur, par mois", "2025-12" in A.lire_compteur(D))
txt = open(os.path.join(D, A.FICHIER_COMPTEUR), encoding="utf-8").read()
verifier("compteur : aucune clé ni donnée de client", CLE not in txt and "ticket" not in txt)
src = open(os.path.join(BASTION, "agent_ia.py"), encoding="utf-8").read()
verifier("aucun plafond de dépense dans le code de l'agent", "PLAFOND_DEPENSE" not in src and "plafond de dépense mensuel (console" not in src)
b_src = open(os.path.join(BASTION, "bastion.py"), encoding="utf-8").read()
verifier("compteur exposé à l'administrateur (route technicien + commande)", '("GET", "/admin/compteur-ia")' in b_src
         and 'sp.add_parser("compteur-ia"' in b_src)

# ------------------------------------------------------------------ 4. limite technique par session (anti-boucle)


class FauxJournal:
    def __init__(self):
        self.l = []

    def ecrire(self, quoi, **d):
        self.l.append((quoi, d))


class FauxBastion:
    def __init__(self, d, s):
        import threading as t
        self.d, self.verrou, self.journal, self.dits = d, t.RLock(), FauxJournal(), []
        self.sessions = {s["id"]: s}

    def demander(self, tech, corps):
        self.dits.append(corps)

    def sauver(self, s):
        pass

    def maintenant(self):
        return 0

    def attendre_resultat(self, *a):
        pass


class Bavard(A.Modele):
    nom = "mistral"

    def __init__(self):
        self.n = 0

    def tour(self, consignes, messages, outils):
        self.n += 1
        return {"blocs": [{"type": "tool_use", "id": f"x{self.n}", "name": "poser_question", "input": {"question": "?"}}],
                "appels": [(f"x{self.n}", "outil_inconnu_en_boucle", {})], "texte": "", "jetons": 10,
                "jetons_entree": 8, "jetons_sortie": 2, "arret": "tool_calls"}


def session(n):
    return {"id": "s-essai", "etat": "active", "resultats": [{"id": "initial", "donnees": {}}], "probleme": "p",
            "facturation": {"blocs": 1, "non_facture_s": 0, "escalade": False}, "appels_ia": n}


D3 = tempfile.mkdtemp(prefix="bastion-limite-")
s = session(A.APPELS_SESSION_MAX)
b = FauxBastion(D3, s)
mod = Bavard()
ag = A.Agent(b, "s-essai", mod)
ag.boucle()
verifier("limite atteinte : AUCUN appel au modèle, escalade vers un humain", mod.n == 0 and s.get("escalade")
         and "limite technique" in s["escalade"]["raison"], s.get("escalade"))
verifier("limite par session : 40 appels (anti-boucle)", A.APPELS_SESSION_MAX == 40)
s = session(0)
b = FauxBastion(D3, s)
ag = A.Agent(b, "s-essai", Bavard())
ag.boucle()
verifier("appel compté dans la session et dans le compteur du mois", s["appels_ia"] == 1
         and sum(v.get("mistral", {}).get("appels", 0) for v in A.lire_compteur(D3).values()) == 1, (s.get("appels_ia"), A.lire_compteur(D3)))

# ------------------------------------------------------------------ 5. Mistral par défaut, OUI explicite, IA-11 gardé
verifier("bastion : agent IA lancé seulement sur le OUI explicite au fournisseur annoncé",
         'consent_ia = corps.get("modele_ia") is True and bool(fournisseur) and fournisseur == self.agent_fournisseur' in b_src
         and 'if ia and s["modele_ia"] and self.agent_fabrique:' in b_src)
os.environ["IANPF_CONF"] = os.path.join(D, "ianpf.conf")
open(os.environ["IANPF_CONF"], "w").write("")
try:
    import ianpf_assistance as AS
    f = AS.fournisseur_ia()
    verifier("Pare-feu : fournisseur annoncé par défaut = Mistral AI, France, sans transfert hors UE",
             f["cle"] == "mistral" and f["pays"] == "fr" and f["hors_ue"] is False, f)
except Exception as x:   # dépendances de l'agent absentes : vérification par le texte
    a_src = open(os.path.join(RACINE, "agent", "ianpf_assistance.py"), encoding="utf-8").read()
    verifier("Pare-feu : fournisseur par défaut = mistral", 'get("ASSISTANCE_IA_FOURNISSEUR", "mistral")' in a_src, x)
ia_src = open(os.path.join(RACINE, "agent", "ianpf_ia.py"), encoding="utf-8").read()
verifier("IA autonome du pare-feu : plafond QUOTIDIEN d'appels (IA-11) gardé", "BUDGET_JOUR_EN_LIGNE = 30" in ia_src)

# ------------------------------------------------------------------ 6. saisie masquée réelle (Linux : getpass)
if os.name == "posix":
    p = subprocess.run([sys.executable, os.path.join(BASTION, "bastion.py"), "cle-mistral", "--dossier", D2],
                       input=CLE + "\n", capture_output=True, text=True, timeout=60)
    sortie = p.stdout + p.stderr
    verifier("saisie : clé enregistrée, jamais réaffichée", p.returncode == 0 and CLE not in sortie and A.lire_cle_mistral(D2) == CLE, sortie)
    j = open(os.path.join(D2, "journal.jsonl"), encoding="utf-8").read()
    verifier("journal : « clé enregistrée » noté, la clé jamais", "cle_mistral_enregistree" in j and CLE not in j)
    p = subprocess.run([sys.executable, os.path.join(BASTION, "bastion.py"), "cle-mistral", "--dossier", D2, "--retirer"],
                       capture_output=True, text=True, timeout=60)
    verifier("clé retirable", p.returncode == 0 and A.lire_cle_mistral(D2) == "")
srv.shutdown()
print(f"\nBilan : {R['ok']} réussis, {R['ko']} échoués.")
sys.exit(1 if R["ko"] else 0)
