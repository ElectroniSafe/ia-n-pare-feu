#!/usr/bin/env python3
# IA-N Pare-feu — essai LOCAL de « l'IA locale en un clic » (agent/ianpf_ia_locale.py) et du test des clés des services
# en ligne, sans root, sans réseau extérieur, sans systemd : tout vit dans un dossier temporaire ; un FAUX SERVEUR DE
# FICHIERS (127.0.0.1, mode banc) sert un faux moteur et un faux modèle avec leurs empreintes de test ; un FAUX
# FOURNISSEUR d'IA répond à GET /v1/models. Rien n'est téléchargé d'Internet.
# Vérifie :
#   - fichier épinglé officiel : lisible, empreintes au bon format, manifestes recopiés conformes à leur empreinte ;
#     fichier épinglé altéré refusé ; source de test (127.0.0.1) refusée hors banc ;
#   - téléchargement vérifié ; fichier ALTÉRÉ refusé (supprimé, rien d'installé) ; REPRISE après coupure (Range) ;
#     ANNULATION (partiel gardé) ; redirection vers un hôte hors liste refusée ; parcours complet de l'enfant
#     (moteur + couches + manifeste) ; noms de membres d'archive dangereux refusés ;
#   - ESPACE INSUFFISANT : verdict « disque », aucune unité lancée ;
#   - AUCUNE ACTION SANS CLIC : import, état, page /ia (aperçu) n'envoient aucune requête au serveur de fichiers et
#     ne demandent jamais « installer » ;
#   - action root FERMÉE « ia_locale » : aucun paramètre libre (url, empreinte, modèle… refusés), opération inconnue
#     refusée, « installer » exige le code ;
#   - clés externes : faux fournisseur (ok, clé refusée, quota, réseau), anti-SSRF de « autre », clé CHIFFRÉE dans
#     ia.json et jamais rendue par ia_lire.
#   python banc/essai-ia-locale.py          (Windows, Linux ; fastapi + httpx pour la partie « page »)
# Code de sortie 0 = tout passe.
# Licence : GPL-3.0-or-later
import base64, hashlib, http.server, io, json, os, re, shutil, socketserver, sys, tempfile, threading, time

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.dirname(ICI)
TMP = tempfile.mkdtemp(prefix="ianpf-ia-locale-")
OK = [0, 0]


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK   " if cond else "ECHEC"), nom, ("— " + str(detail)) if detail != "" and not cond else "", flush=True)


CONF = os.path.join(TMP, "ianpf.conf")
open(CONF, "w", encoding="utf-8").write('MODE="banc"\nLANGUE="fr"\n')
os.environ.update({
    "IANPF_CONF": CONF, "IANPF_LANGUES": os.path.join(RACINE, "ui", "langues"),
    # passage 30 : journal, verrou et état dans le dossier temporaire (sur une box installée : /var/lib/ianpf refusé)
    "IANPF_EVTS": os.path.join(TMP, "evenements.jsonl"), "IANPF_VERROU": os.path.join(TMP, ".verrou"),
    "IANPF_ETAT": os.path.join(TMP, "etat.json"),
    "IANPF_ACTION_SOCK": os.path.join(TMP, "action.sock"), "IANPF_IA_JSON": os.path.join(TMP, "ia.json"),
    "IANPF_IA_CLE_FICHIER": os.path.join(TMP, "ia-cle"),
    "IANPF_IA_LOCALE_EPINGLE": os.path.join(RACINE, "etc", "ia-locale.json"),
    "IANPF_IA_LOCALE_EPINGLE_BANC": os.path.join(TMP, "ia-locale-banc.json"),
    "IANPF_IA_LOCALE_ETAT": os.path.join(TMP, "ia-locale-etat.json"),
    "IANPF_IA_LOCALE_VAR": os.path.join(TMP, "var"), "IANPF_IA_LOCALE_OPT": os.path.join(TMP, "opt"),
    "IANPF_IA_LOCALE_UNITE": os.path.join(TMP, "ianpf-ollama.service")})
for _k, _v in (("IANPF_VPN_DIR", "vpn-etc"), ("IANPF_VPN_VAR", "vpn-var"), ("IANPF_VPN_CONTRAT", "vpn-utilisateurs.json"),
               ("IANPF_VPN_SOCK", "vpn-portail.sock")):
    os.environ[_k] = os.path.join(TMP, _v)
sys.path.insert(0, os.path.join(RACINE, "agent"))
import ianpf_commun as C
C.EVTS = os.path.join(TMP, "evenements.jsonl")
C.ETAT = os.path.join(TMP, "etat.json")
import ianpf_ia_locale as L
import ianpf_ia as IA
import ianpf_action as A
IA.MATERIEL = os.path.join(TMP, "ia-materiel.json")
A.IA_CONF = os.environ["IANPF_IA_JSON"]

# ------------------------------------------------------------------ 1. fichier épinglé OFFICIEL
def conf_mode(mode):
    open(CONF, "w", encoding="utf-8").write(f'MODE="{mode}"\nLANGUE="fr"\n')


conf_mode("production")
try:
    EP = L.charger_epingle()
    verifier("fichier épinglé officiel : lisible et valide (manifestes = leur empreinte, couches = manifeste)", True)
except L.Erreur as e:
    EP = None
    verifier("fichier épinglé officiel : lisible et valide", False, e.code)
if EP:
    m = EP["moteur"]
    verifier("moteur : version FIXE, 3 fichiers Linux, empreintes SHA-256", m["version"] == "0.40.17"
             and set(m["fichiers"]) == {"amd64", "amd64-rocm", "arm64"} and all(re.fullmatch(r"[0-9a-f]{64}", f["sha256"])
                                                                              for f in m["fichiers"].values()))
    verifier("moteur : empreinte amd64 = sha256sum.txt officiel v0.40.17",
             m["fichiers"]["amd64"]["sha256"] == "1df9d6228bac5a22e420b242708c0d10e5b886db97bab99d446a41760f4e79af")
    verifier("modèles : 6 étiquettes FIXES qwen3 (licence Apache-2.0)", sorted(EP["modeles"]) ==
             sorted(["qwen3:0.6b", "qwen3:1.7b", "qwen3:4b", "qwen3:8b", "qwen3:14b", "qwen3:30b"])
             and all(x["licence"] == "Apache-2.0" for x in EP["modeles"].values()))
    verifier("aucune source de test (127.0.0.1) dans le fichier officiel", "127.0.0.1" not in EP["hotes_permis"])
    verifier("toutes les adresses : HTTPS vers la liste fermée", all(L._url_permise(f["url"], EP["hotes_permis"], False)
                                                                       for f in m["fichiers"].values()))
    # chaque modèle conseillé par ianpf_ia.modele_conseille est épinglé
    verifier("chaque modèle que le pare-feu peut conseiller est épinglé", all(t in EP["modeles"] for _, t, _ in IA.MODELES))

ALT = os.path.join(TMP, "epingle-alteree.json")
d = json.load(open(os.environ["IANPF_IA_LOCALE_EPINGLE"], encoding="utf-8"))
d["modeles"]["qwen3:4b"]["couches"][1]["digest"] = "sha256:" + "0" * 64
json.dump(d, open(ALT, "w", encoding="utf-8"))
L.EPINGLE = ALT
try:
    L.charger_epingle(); verifier("fichier épinglé ALTÉRÉ (couche ≠ manifeste) : refusé", False)
except L.Erreur as e:
    verifier("fichier épinglé ALTÉRÉ (couche ≠ manifeste) : refusé", e.code == "epingle")
d = json.load(open(os.environ["IANPF_IA_LOCALE_EPINGLE"], encoding="utf-8"))
d["hotes_permis"].append("127.0.0.1")
json.dump(d, open(ALT, "w", encoding="utf-8"))
try:
    L.charger_epingle(); verifier("source de test 127.0.0.1 dans le fichier officiel : refusée hors banc", False)
except L.Erreur as e:
    verifier("source de test 127.0.0.1 dans le fichier officiel : refusée hors banc", e.code == "epingle")
L.EPINGLE = os.environ["IANPF_IA_LOCALE_EPINGLE"]

# ------------------------------------------------------------------ 2. faux serveur de fichiers (banc)
MOTEUR = os.urandom(3 * (1 << 20) + 12345)          # faux moteur (le contenu importe peu : seule l'empreinte compte)
COUCHE1, COUCHE2 = os.urandom(2 * (1 << 20) + 7), b'{"num_ctx": 2048}'
CONFIG = b'{"model_format":"gguf","model_family":"qwen3"}'
H = lambda b: hashlib.sha256(b).hexdigest()
MANIFESTE = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
                        "config": {"mediaType": "application/vnd.docker.container.image.v1+json", "digest": "sha256:" + H(CONFIG), "size": len(CONFIG)},
                        "layers": [{"mediaType": "application/vnd.ollama.image.model", "digest": "sha256:" + H(COUCHE1), "size": len(COUCHE1)},
                                   {"mediaType": "application/vnd.ollama.image.params", "digest": "sha256:" + H(COUCHE2), "size": len(COUCHE2)}]}).encode()
SERVI = {"/moteur.tar.zst": MOTEUR, "/v2/blobs/sha256:" + H(COUCHE1): COUCHE1, "/v2/blobs/sha256:" + H(COUCHE2): COUCHE2,
         "/v2/blobs/sha256:" + H(CONFIG): CONFIG}
JOURNAL, REGLAGE = [], {"couper": 0, "alterer": False, "rediriger": ""}


class Fichiers(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        JOURNAL.append((self.path, self.headers.get("Range", "")))
        if REGLAGE["rediriger"]:
            self.send_response(302); self.send_header("Location", REGLAGE["rediriger"]); self.end_headers(); return
        corps = SERVI.get(self.path)
        if corps is None:
            self.send_response(404); self.end_headers(); return
        if REGLAGE["alterer"]:
            corps = corps[:-1] + bytes([corps[-1] ^ 1])
        debut = 0
        m = re.fullmatch(r"bytes=(\d+)-", self.headers.get("Range", ""))
        if m:
            debut = int(m.group(1))
            self.send_response(206)
            self.send_header("Content-Range", f"bytes {debut}-{len(corps) - 1}/{len(corps)}")
        else:
            self.send_response(200)
        self.send_header("Content-Length", str(len(corps) - debut))
        self.end_headers()
        morceau = corps[debut:]
        if REGLAGE["couper"]:
            self.wfile.write(morceau[:REGLAGE["couper"]]); self.wfile.flush()
            self.connection.close()
            return
        self.wfile.write(morceau)


class Serveur(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        # porte p32h (17/12/2026, TUBE-FERMÉ essai-ia-locale-sans-remise) : un client qui coupe EXPRÈS (taille dépassée,
        # délai, reprise) fait échouer l'écriture du faux serveur : voulu, jamais une trace « Broken pipe » ; toute
        # autre erreur reste affichée
        if isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)):
            return
        super().handle_error(request, client_address)


SRV = Serveur(("127.0.0.1", 0), Fichiers)
PORT = SRV.server_address[1]
threading.Thread(target=SRV.serve_forever, daemon=True).start()
BASE = f"http://127.0.0.1:{PORT}"
EPB = {"version_fichier": 1, "hotes_permis": ["127.0.0.1"], "marge_disque_mo": 1,
       "moteur": {"nom": "Ollama", "version": "9.9.9", "licence": "MIT", "installe_mo_estime": {"amd64": 1, "arm64": 1},
                  "fichiers": {"amd64": {"url": BASE + "/moteur.tar.zst", "sha256": H(MOTEUR), "taille": len(MOTEUR)},
                               "arm64": {"url": BASE + "/moteur.tar.zst", "sha256": H(MOTEUR), "taille": len(MOTEUR)}}},
       "modeles": {"qwen3:0.6b": {"nom_affiche": "Essai", "licence": "Apache-2.0", "registre": BASE + "/v2",
                                  "chemin_manifeste": "manifests/registry.ollama.ai/library/qwen3/0.6b",
                                  "manifeste_sha256": H(MANIFESTE), "manifeste_b64": base64.b64encode(MANIFESTE).decode(),
                                  "couches": [{"digest": "sha256:" + H(CONFIG), "taille": len(CONFIG)},
                                              {"digest": "sha256:" + H(COUCHE1), "taille": len(COUCHE1)},
                                              {"digest": "sha256:" + H(COUCHE2), "taille": len(COUCHE2)}],
                                  "taille_totale": len(CONFIG) + len(COUCHE1) + len(COUCHE2)}}}
json.dump(EPB, open(os.environ["IANPF_IA_LOCALE_EPINGLE_BANC"], "w", encoding="utf-8"))

conf_mode("production")
verifier("hors banc : le fichier de test n'est pas lu (fichier officiel)", L.charger_epingle()["moteur"]["version"] == "0.40.17")
conf_mode("banc")
EPT = L.charger_epingle()
verifier("banc : fichier de test lu, source 127.0.0.1 permise SEULEMENT là", EPT["_banc"] and EPT["moteur"]["version"] == "9.9.9")

# ------------------------------------------------------------------ 3. aucune action sans clic
JOURNAL.clear()
_ = L.etat(en_cours=False)
_ = L.verdict(EPT, {"coeurs": 4, "ram_mo": 8192, "avx2": True, "gpus": []})
v_etat = A.a_ia_locale({"op": "etat"})
verifier("aucune action sans clic : import + état + verdict + action « etat » = 0 requête", JOURNAL == [], JOURNAL)
verifier("état sans opération : rien d'installé, aucune étape", v_etat["etat"]["etape"] == "" and not v_etat["etat"]["installee"])

# ------------------------------------------------------------------ 4. téléchargement vérifié, altération, reprise, annulation
DEST = os.path.join(TMP, "dl")
os.makedirs(DEST)
pr = L.Progres(len(MOTEUR), chemin=os.path.join(TMP, "progres.json"))
fin = os.path.join(DEST, "moteur.ok")
REGLAGE.update(alterer=True)
try:
    L.telecharger(BASE + "/moteur.tar.zst", H(MOTEUR), len(MOTEUR), fin, EPT, pr)
    verifier("fichier ALTÉRÉ : refusé", False)
except L.Erreur as e:
    verifier("fichier ALTÉRÉ (1 bit) : refusé « empreinte », supprimé, rien gardé", e.code == "empreinte" and not os.path.exists(fin)
             and not os.path.exists(os.path.join(DEST, H(MOTEUR) + ".partiel")))
REGLAGE.update(alterer=False, couper=(1 << 20) + 333)
try:
    L.telecharger(BASE + "/moteur.tar.zst", H(MOTEUR), len(MOTEUR), fin, EPT, pr)
    verifier("coupure : erreur réseau", False)
except L.Erreur as e:
    part = os.path.join(DEST, H(MOTEUR) + ".partiel")
    verifier("coupure en route : « reseau », partiel GARDÉ pour la reprise", e.code == "reseau" and os.path.getsize(part) == (1 << 20) + 333)
REGLAGE.update(couper=0)
JOURNAL.clear()
L.telecharger(BASE + "/moteur.tar.zst", H(MOTEUR), len(MOTEUR), fin, EPT, pr)
verifier("REPRISE : en-tête Range envoyé depuis l'octet déjà reçu, fichier complet et vérifié",
         JOURNAL and JOURNAL[0][1] == f"bytes={(1 << 20) + 333}-" and open(fin, "rb").read() == MOTEUR)
os.remove(fin)
L.ARRET["demande"] = True
try:
    L.telecharger(BASE + "/moteur.tar.zst", H(MOTEUR), len(MOTEUR), fin, EPT, pr)
    verifier("annulation", False)
except L.Annule:
    verifier("ANNULATION : arrêt net, rien d'installé", not os.path.exists(fin))
L.ARRET["demande"] = False
REGLAGE.update(rediriger="https://exemple-malveillant.invalid/x")
try:
    L.telecharger(BASE + "/moteur.tar.zst", H(MOTEUR), len(MOTEUR), fin, EPT, pr)
    verifier("redirection hors liste", False)
except L.Erreur as e:
    verifier("redirection vers un hôte HORS LISTE : refusée", e.code == "reseau" and not os.path.exists(fin))
REGLAGE.update(rediriger="")
try:
    L.telecharger(BASE + "/absent", "a" * 64, 10, os.path.join(DEST, "x"), EPT, pr)
    verifier("fichier absent", False)
except L.Erreur as e:
    verifier("fichier absent chez l'éditeur : « introuvable »", e.code == "introuvable")
verifier("adresse non HTTPS hors banc : refusée", not L._url_permise("http://github.com/x", ["github.com"], False)
         and not L._url_permise("https://github.com:8443/x", ["github.com"], False)
         and not L._url_permise("https://user@github.com/x", ["github.com"], False))
verifier("noms de membres d'archive dangereux refusés", not L.membres_surs(["bin/ollama", "../etc/passwd"])
         and not L.membres_surs(["/etc/x"]) and L.membres_surs(["./bin/ollama", "lib/ollama/libggml.so"]))

# parcours complet de l'enfant : moteur + couches vérifiées + manifeste épinglé écrit tel quel
L._ecrire_json(L.CHOIX, {"modele": "qwen3:0.6b", "arch": "amd64", "carte": ""})
rc = L.enfant_telecharger()
man = os.path.join(L.MODELES, "manifests/registry.ollama.ai/library/qwen3/0.6b")
verifier("enfant : moteur + 3 couches téléchargés et vérifiés, manifeste épinglé écrit octet pour octet", rc == 0
         and os.path.isfile(os.path.join(L.TELE, H(MOTEUR) + ".ok"))
         and all(os.path.isfile(os.path.join(L.MODELES, "blobs", "sha256-" + H(b))) for b in (CONFIG, COUCHE1, COUCHE2))
         and open(man, "rb").read() == MANIFESTE)
JOURNAL.clear()
rc = L.enfant_telecharger()
verifier("relance (« Réessayer ») : fichiers déjà vérifiés réutilisés, aucun nouveau téléchargement", rc == 0 and JOURNAL == [], JOURNAL)
try:
    L.plan(EPT, {"modele": "malveillant:1b", "arch": "amd64", "carte": ""}); verifier("plan modèle inconnu refusé", False)
except L.Erreur as e:
    verifier("plan : modèle non épinglé refusé", e.code == "epingle")

# ------------------------------------------------------------------ 5. espace insuffisant
shutil.rmtree(L.VAR)
vrai_libre = L._libre_mo
L._libre_mo = lambda chemin: (2, 1)
v = L.verdict(EPT, {"coeurs": 4, "ram_mo": 8192, "avx2": True, "gpus": []}, {"modele": "qwen3:0.6b"})
verifier("ESPACE INSUFFISANT : verdict « disque », chiffres donnés", not v["possible"] and v["raison"] == "disque"
         and v["libre_mo"] == 2 and v["necessaire_mo"] > 2)
LANCEES = []
A.lancer_unite = lambda *a, **k: LANCEES.append(a) or True
A.unite_active = lambda u: False
L.verdict = (lambda vv: (lambda *a, **k: vv))(v)
try:
    A.a_ia_locale({"op": "installer"}); verifier("installer refusé (disque)", False)
except A.Refus as e:
    verifier("installer avec place insuffisante : refusé AVANT tout lancement", e.code == "disque" and LANCEES == [])
L._libre_mo = vrai_libre
v_ok = dict(v, possible=True, raison="")
L.verdict = (lambda vv: (lambda *a, **k: vv))(v_ok)
os.makedirs(L.OPT, exist_ok=True); os.makedirs(L.VAR, exist_ok=True)   # posés par install.sh sur une vraie box
A.a_ia_locale({"op": "installer"})
verifier("installer (après le clic) : UNE unité passagère durcie, commande FIXE, sans paramètre d'appelant",
         len(LANCEES) == 1 and LANCEES[0][0] == "ianpf-ia-locale-operation" and LANCEES[0][1][-1] == "installer"
         and LANCEES[0][1][-2].endswith("ianpf_ia_locale.py"))
verifier("durcissement de l'unité passagère : ProtectSystem=strict, NoNewPrivileges, capacités bornées",
         all(any(x.startswith(k) for x in A.DURCI_IA_LOCALE) for k in ("ProtectSystem=strict", "NoNewPrivileges=yes",
                                                                         "CapabilityBoundingSet=", "PrivateDevices=yes")))
A.unite_active = lambda u: True
try:
    A.a_ia_locale({"op": "installer"}); verifier("deuxième installation refusée", False)
except A.Refus as e:
    verifier("installation déjà en cours : « occupe »", e.code == "occupe")
A.unite_active = lambda u: False

# ------------------------------------------------------------------ 6. action root FERMÉE
for extra in ({"url": BASE + "/x"}, {"sha256": "0" * 64}, {"modele": "qwen3:30b"}, {"version": "1.0.0"}, {"hote": "x"}):
    try:
        A.a_ia_locale({"op": "etat", **extra}); refuse = False
    except A.Refus as e:
        refuse = e.code == "parametre"
    verifier(f"ia_locale : paramètre libre {sorted(extra)[0]!r} refusé", refuse)
try:
    A.a_ia_locale({"op": "telecharger"}); verifier("op inconnue", False)
except A.Refus as e:
    verifier("ia_locale : opération inconnue (« telecharger ») refusée", e.code == "parametre")
try:
    A.ACTIONS["ia_locale"]({"op": "installer", "session": "x" * 40}); exige = False
except A.Refus as e:
    exige = e.code == "elevation_requise"
verifier("ia_locale installer SANS code : « elevation_requise »", exige)
try:
    A.ACTIONS["ia_locale"]({"op": "etat"}); sans_code = True
except A.Refus:
    sans_code = False
verifier("ia_locale état / annuler : sans code", sans_code and not A.SENSIBLES["ia_locale"]({"op": "annuler"}))
verifier("ia_locale désinstaller : code exigé (audit interne MAJ-2)", bool(A.SENSIBLES["ia_locale"]({"op": "desinstaller"})))

# ------------------------------------------------------------------ 7. clés des services en ligne (faux fournisseur)
class Fournisseur(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        cle = (self.headers.get("Authorization", "").replace("Bearer ", "") or self.headers.get("x-api-key", ""))
        code = 200 if cle == "cle-bonne-123456" else 429 if cle == "cle-quota-123456" else 401
        corps = b'{"data": []}'
        self.send_response(code); self.send_header("Content-Length", str(len(corps))); self.end_headers(); self.wfile.write(corps)


F = Serveur(("127.0.0.1", 0), Fournisseur)
threading.Thread(target=F.serve_forever, daemon=True).start()
URLF = f"http://127.0.0.1:{F.server_address[1]}"
verifier("Tester : bonne clé -> « ok »", IA.tester_service("openai", URLF, "cle-bonne-123456") == "ok")
verifier("Tester : clé fausse -> « cle_refusee »", IA.tester_service("openai", URLF, "cle-fausse-123456") == "cle_refusee")
verifier("Tester : quota -> « quota »", IA.tester_service("anthropic", URLF, "cle-quota-123456") == "quota")
verifier("Tester : service injoignable -> « reseau »", IA.tester_service("openai", "http://127.0.0.1:9", "cle-bonne-123456") == "reseau")
try:
    A.a_ia_tester({"fournisseur": "autre", "adresse": URLF, "cle": "cle-bonne-123456"}); ssrf = False
except A.Refus as e:
    ssrf = e.code == "adresse"
verifier("Tester « autre » vers une adresse locale : refusé (anti-SSRF)", ssrf)
for four in ("locale", "aucune", "inconnu"):
    try:
        A.a_ia_tester({"fournisseur": four}); r_ok = False
    except A.Refus as e:
        r_ok = e.code == "parametre"
    verifier(f"Tester fournisseur « {four} » : refusé", r_ok)
A.systemctl = lambda *a, **k: True
A.a_ia_conf({"fournisseur": "mistral", "cle": "cle-bonne-123456", "droits": "lecture"})
brut = open(A.IA_CONF, encoding="utf-8").read()
conf = json.loads(brut)
verifier("clé enregistrée CHIFFRÉE (jamais en clair dans ia.json)", "cle-bonne-123456" not in brut
         and conf.get("cles", {}).get("mistral", "").startswith("v2:") and "cle" not in conf)   # D-IA3 : liée à l'hôte
verifier("clé déchiffrable pour SON fournisseur seulement", IA.cle_de(conf) == "cle-bonne-123456"
         and IA.dechiffrer_cle(conf["cles"]["mistral"], "claude", conf["adresse"]) == ""
         and IA.dechiffrer_cle(conf["cles"]["mistral"], "mistral", "https://autre-hote.example") == "")
lu = A.a_ia_lire({})
verifier("ia_lire : aucune clé rendue (ni claire ni chiffrée), seulement « clé présente »",
         "cle-bonne" not in json.dumps(lu) and "v1:" not in json.dumps(lu) and "v2:" not in json.dumps(lu) and lu["cles_presentes"] == ["mistral"])
try:
    A.a_ia_conf({"fournisseur": "claude", "cle": "cle-bonne-123456"}); consent = False
except A.Refus as e:
    consent = e.code == "consentement"
verifier("service hors UE sans consentement : refusé (consentement existant conservé)", consent)
A.a_ia_conf({"fournisseur": "claude", "cle": "cle-bonne-123456", "consentement": "oui"})
A.a_ia_conf({"fournisseur": "claude", "droits": "agir"})
c2 = json.load(open(A.IA_CONF, encoding="utf-8"))
verifier("même service : consentement gardé, clés des deux services gardées", c2["consentement"] and sorted(c2["cles"]) == ["claude", "mistral"])
try:
    A.a_ia_conf({"fournisseur": "mistral", "cle": "x y z <script>"}); cle_ref = False
except A.Refus as e:
    cle_ref = e.code == "cle"
verifier("clé aux caractères interdits : refusée", cle_ref)
# audit RTE-2 : « Appliquer » en mode simple (ni adresse ni modèle envoyés) garde l'adresse et le modèle actuels
A.a_ia_conf({"fournisseur": "locale", "adresse": "http://127.0.0.1:11434", "modele": "qwen3:1.7b"})
A.a_ia_conf({"fournisseur": "locale", "droits": "agir"})
c3 = json.load(open(A.IA_CONF, encoding="utf-8"))
verifier("RTE-2 : même fournisseur, champs non envoyés = modèle et adresse gardés", c3["modele"] == "qwen3:1.7b"
         and c3["adresse"] == "http://127.0.0.1:11434" and c3["droits"] == "agir")
# audit RTE-4 : la clé d'un service nommé ne suit jamais une adresse non officielle
A.a_ia_conf({"fournisseur": "claude", "cle": "cle-bonne-123456", "consentement": "oui"})
try:   # audit interne IA-5 : plus fort que RTE-4 — l'adresse d'un service nommé n'est plus modifiable du tout
    A.a_ia_conf({"fournisseur": "claude", "adresse": "https://93.184.216.34", "consentement": "oui"})
    refuse_adr = False
except A.Refus as e:
    refuse_adr = e.code == "adresse"
c4 = json.load(open(A.IA_CONF, encoding="utf-8"))
verifier("RTE-4/IA-5 : Claude vers une adresse non officielle = REFUSÉ, adresse officielle gardée",
         refuse_adr and c4.get("adresse") == A.FOURNISSEURS["claude"]["adresse"] and "mistral" in (c4.get("cles") or {}))

# ------------------------------------------------------------------ 8. page (aperçu) : jamais « installer » sans clic
try:
    import importlib.util
    spec = importlib.util.spec_from_file_location("apercu", os.path.join(RACINE, "outils", "apercu-interface.py"))
    if os.path.exists("/etc/ianpf"):
        raise ImportError("/etc/ianpf présent")
    # 19/12 (construction sur un serveur SANS produit installé, essai joué en root par construire-version.sh) :
    # apercu-interface refuse root par SystemExit, qui n'est pas une ImportError : l'essai s'arrêtait en échec
    if os.geteuid() == 0:
        raise ImportError("root : l'aperçu de l'interface refuse root")
    AP = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(AP)
    APPELS = []
    vrai = AP.U.A.appeler
    AP.U.A.appeler = lambda action, p=None, delai=30: APPELS.append((action, dict(p or {}))) or vrai(action, p, delai)
    from fastapi.testclient import TestClient
    cl = TestClient(AP.Apercu(AP.U.app), base_url="http://127.0.0.1", follow_redirects=False)
    for q in ("/ia?mode=simple", "/ia?mode=avance", "/ia"):
        cl.get(q)
    verifier("page /ia (simple et avancé) : seulement l'état de l'IA locale est lu, jamais « installer »",
             any(a == "ia_locale" and p.get("op") == "etat" for a, p in APPELS)
             and not any(a == "ia_locale" and p.get("op") != "etat" for a, p in APPELS))
    h = cl.get("/ia?mode=simple").text
    verifier("mode simple : ni « Ollama », ni champ de clé, ni commande à taper", "Ollama" not in h and 'name="cle"' not in h
             and "ollama pull" not in h and "sudo" not in h)
    h = cl.get("/ia?mode=avance").text
    verifier("mode avancé : « Obtenir ma clé » (nouvel onglet, lien officiel) + « Collez la clé ici » + « Tester »",
             'href="https://console.mistral.ai/api-keys" target="_blank" rel="noopener noreferrer"' in h and "Collez la clé ici" in h
             and 'value="tester"' in h)
    verifier("bouton « Ajouter mon poste (adresse détectée : …) » présent", re.search(r"Ajouter mon poste \(adresse détectée\s: [^<]*192\.168\.10\.14\)", h) is not None)
except ImportError as e:
    print("     (partie page sautée :", e, ")")

# ------------------------------------------------------------------ 9. audit interne MAJ-2 / MAJ-5
vrais_ids = L._ids_utilisateur
L._ids_utilisateur = lambda: (987, 987)
def table(*lignes):
    p = os.path.join(TMP, "tcp-%d" % len(os.listdir(TMP)))
    with open(p, "w", encoding="ascii") as f:
        f.write("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
        for i, (adr, st, uid) in enumerate(lignes):
            f.write(f"   {i}: {adr} 00000000:0000 {st} 00000000:00000000 00:00000000 00000000   {uid}        0 1{i} 1\n")
    return p
verifier("MAJ-2 port tenu par ianpf-ollama : cru",
         L.ecouteur_legitime((table(("0100007F:2CAA", "0A", 987)),)))
verifier("MAJ-2 port tenu par un AUTRE compte local : refusé",
         not L.ecouteur_legitime((table(("0100007F:2CAA", "0A", 1001)),)))
verifier("MAJ-2 second écouteur 0.0.0.0 d'un autre compte : refusé",
         not L.ecouteur_legitime((table(("0100007F:2CAA", "0A", 987), ("00000000:2CAA", "0A", 1001)),)))
verifier("MAJ-2 écouteur IPv6 d'un autre compte : refusé",
         not L.ecouteur_legitime((table(("0100007F:2CAA", "0A", 987)),
                                  table(("00000000000000000000000000000000:2CAA", "0A", 33)))))
verifier("MAJ-2 personne n'écoute : refusé", not L.ecouteur_legitime((table(("0100007F:0016", "0A", 987)),)))
verifier("MAJ-2 connexion établie (pas une écoute) ignorée", not L.ecouteur_legitime((table(("0100007F:2CAA", "01", 987)),)))
try:
    L.configurer_assistant("qwen3:0.6b"); verifier("MAJ-2 configurer_assistant sans écouteur légitime : refusé", False)
except L.Erreur as e:
    verifier("MAJ-2 configurer_assistant sans écouteur légitime : refusé (ia.json inchangé)", e.code == "service")
L._ids_utilisateur = vrais_ids
src = os.path.join(TMP, "maj5-src"); dst = os.path.join(TMP, "maj5-dst")
open(src, "wb").write(b"x" * 1000)
sha = hashlib.sha256(b"x" * 1000).hexdigest()
L._copie_verifiee(src, dst, sha, 1000)
verifier("MAJ-5 copie root bornée : taille épinglée + empreinte OK", open(dst, "rb").read() == b"x" * 1000)
for nom, t in (("taille différente de l'épingle", 999), ("fichier plus gros que l'épingle", 1001)):
    try:
        L._copie_verifiee(src, dst, sha, t); verifier("MAJ-5 " + nom + " : refusé", False)
    except L.Erreur as e:
        verifier("MAJ-5 " + nom + " : refusé", e.code == "empreinte")
tube = os.path.join(TMP, "maj5-tube"); os.mkfifo(tube)
t0 = time.monotonic()
try:
    L._copie_verifiee(tube, dst, sha, 1000); verifier("MAJ-5 tube nommé : refusé", False)
except L.Erreur as e:
    verifier("MAJ-5 tube nommé : refusé sans blocage", e.code == "empreinte" and time.monotonic() - t0 < 5)
t0 = time.monotonic()
verifier("MAJ-5 progression = tube nommé : lecture root non bloquée (valeur par défaut)",
         L._lire_json(tube, {"x": 1}) == {"x": 1} and time.monotonic() - t0 < 5)
lien = os.path.join(TMP, "maj5-lien"); os.symlink(src, lien)
try:
    L._copie_verifiee(lien, dst, sha, 1000); verifier("MAJ-5 lien symbolique : refusé", False)
except L.Erreur as e:
    verifier("MAJ-5 lien symbolique : refusé", e.code == "empreinte")

print(f"\nBilan : {OK[0]} réussis, {OK[1]} échoués.")
shutil.rmtree(TMP, ignore_errors=True)
sys.exit(1 if OK[1] else 0)
