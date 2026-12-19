#!/usr/bin/env python3
# Essai du côté IA de l'audit interne IA-3 (+ IA-5, IA-14) : le service ianpf-ia, sans root, ne lit plus rien de root
# et passe par la socket des effets (lire / verifier / noter) ; il écrit dans SON dossier par descripteur ; root
# (decider) y écrit sans suivre de lien ; une proposition acceptée garde l'échéance de 2 h ; la clé d'un service en
# ligne est liée à son hôte. Linux (WSL suffit) : sockets Unix, O_NOFOLLOW, dir_fd, tubes.
# Licence : GPL-3.0-or-later
import json, os, socket, sys, tempfile, threading, time

if not sys.platform.startswith("linux"):
    print("essai Linux (WSL : wsl -e python3 banc/essai-ia-effets.py)"); sys.exit(2)
RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = tempfile.mkdtemp(prefix="ianpf-ia-effets-")
DOSSIER = os.path.join(TMP, "ia")
os.makedirs(DOSSIER, mode=0o700)
os.environ["IANPF_IA_DOSSIER"] = DOSSIER
os.environ["IANPF_CONF"] = os.path.join(TMP, "ianpf.conf")
os.environ["IANPF_LANGUES"] = os.path.join(RACINE, "ui", "langues")
os.environ["IANPF_ETAT"] = os.path.join(TMP, "etat.json")
os.environ["IANPF_EVTS"] = os.path.join(TMP, "evenements.jsonl")
os.environ["IANPF_VERROU"] = os.path.join(TMP, ".verrou")
os.environ["IANPF_AUTODEFENSE"] = os.path.join(TMP, "autodefense")
os.environ["IANPF_IA_CLE_FICHIER"] = os.path.join(TMP, "ia-cle")
with open(os.environ["IANPF_IA_CLE_FICHIER"], "w") as f:
    f.write("ab" * 32)
with open(os.environ["IANPF_CONF"], "w") as f:
    f.write('MODE="banc"\nBOX_RESEAU="10.99.0.0/24"\nLANGUE="fr"\n')
SOCK = os.path.join(TMP, "effets.sock")
os.environ["IANPF_IA_EFFETS"] = SOCK
sys.path.insert(0, os.path.join(RACINE, "agent"))
import ianpf_commun as C
import ianpf_ia as IA

R = {"ok": 0, "ko": 0}


def verifier(nom, cond, detail=""):
    R["ok" if cond else "ko"] += 1
    print(("OK   " if cond else "ECHEC"), nom, ("— " + str(detail)) if detail and not cond else "", flush=True)


# ------------------------------------------------------------------ faux service root (protocole de ianpf_action)
RECUS = []
GROS = [{"t": "2026-12-09 10:00:%02d" % (i % 60), "type": "alerte", "gravite": "important", "machine": "10.99.0.%d" % (i % 200 + 2),
         "cle": "msg.alerte", "params": {"sig": "x" * 300}} for i in range(400)]


def repondre(req):
    op, p = req.get("op"), req.get("p", {})
    RECUS.append((op, p))
    if op == "lire":
        q = p.get("quoi")
        if q == "conf":
            return {"ok": True, "fait": True, "conf": {"BOX_RESEAU": "10.99.0.0/24", "LANGUE": "de", "IA_BUDGET_JOUR": "7"}}
        if q == "ia":
            return {"ok": True, "fait": True, "ia": {"fournisseur": "mistral", "adresse": "https://api.mistral.ai"}}
        if q == "garde":
            return {"ok": True, "fait": True, "conf": {"actif": True}, "active": True, "suspendue": False,
                    "compteurs": {"blocages_heure": 0}, "en_cours": [["isoler", "10.99.0.7", 0]],
                    "sous_plafond": {"faible": True, "forte": False}}
        if q == "evenements":
            return {"ok": True, "fait": True, "evenements": GROS[-p.get("n", 300):]}
    if op == "verifier":
        return {"ok": True, "fait": True, "refus": "protegee" if p.get("cible") == "10.99.0.1" else ""}
    if op == "noter":
        return {"ok": True, "fait": True}
    return {"ok": False, "erreur": "inconnue"}


def servir():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(SOCK); s.listen(8)
    while True:
        c, _ = s.accept()
        b = b""
        while True:
            x = c.recv(65536)
            if not x:
                break
            b += x
        c.sendall(json.dumps(repondre(json.loads(b))).encode()); c.close()


threading.Thread(target=servir, daemon=True).start()
for _ in range(50):
    if os.path.exists(SOCK):
        break
    time.sleep(0.05)

# ------------------------------------------------------------------ 1. dossier propre
verifier("fichiers de l'IA dans IANPF_IA_DOSSIER", all(os.path.dirname(x) == DOSSIER for x in
         (IA.PROPS, IA.ETAT, IA.SEL, IA.JOURNAL_AUTO, IA.MATERIEL, IA.JOURNAL_ENVOIS)))
verifier("écriture par descripteur du dossier disponible (Linux)", IA._PAR_DESCRIPTEUR)

# ------------------------------------------------------------------ 2. lectures par la socket
# machine démarrée depuis moins de 30 s (horloge monotone ~5 s) : la conf est DEMANDÉE à root, jamais vue vide
# (chaîne de 03e4400 : l'essai tombait de façon certaine sur une machine tout juste démarrée)
_horloge = IA.time
IA.time = type("H", (), {"monotonic": staticmethod(lambda: 5.0), "time": staticmethod(_horloge.time),
                         "sleep": staticmethod(_horloge.sleep)})
try:
    verifier("lire/conf 5 s après le démarrage du système : demandée à root (jamais un cache vide « frais »)",
             IA.lire_conf_box().get("LANGUE") == "de", IA._CONF_CACHE)
finally:
    IA.time = _horloge
    IA._CONF_CACHE.update(t=None, v={})
verifier("lire/conf : configuration DONNÉE par root", IA.lire_conf_box().get("LANGUE") == "de")
verifier("budget quotidien lu par la socket (IA_BUDGET_JOUR=7)", IA.budget_jour(True) == 7)
verifier("lire/ia : ia.json DONNÉ par root", IA.lire_conf_ia().get("fournisseur") == "mistral")
ev = IA.lire_evenements(400, 0)
taille = len(json.dumps({"ok": True, "fait": True, "evenements": GROS}))
verifier("lire/evenements : réponse de plus de 64 Ko lue en entier", len(ev) == 400 and taille > 65536, (len(ev), taille))
verifier("lire/evenements : n borné à 400", (IA.lire_evenements(9999, 0) or True) and RECUS[-1][1].get("n") == 400, RECUS[-1])
g = IA.garde()
verifier("lire/garde : interrupteur, plafonds, compteurs", g["active"] and not g["suspendue"]
         and g["sous_plafond"] == {"faible": True, "forte": False})
verifier("plafond d'isolement lu dans la garde de root", IA._plafond_isoler("faible", g) and not IA._plafond_isoler("forte", g))
verifier("verifier : refus de root rendu tel quel", IA.refus("isoler", "10.99.0.1") == "protegee" and IA.refus("isoler", "10.99.0.5") == "")
RECUS.clear()
IA.tracer_refus("isoler", "10.99.0.1", "protegee", "texte du modèle https://evil.example/x")
op, p = RECUS[-1]
verifier("refus tracé par noter/msg.ia_auto_refus (raison filtrée)", op == "noter" and p.get("cle") == "msg.ia_auto_refus"
         and p.get("motif") == "protegee" and "evil" not in p.get("raison", ""), p)
IA.noter("msg.ia_auto_plafond", "critique", n=3)
verifier("noter/msg.ia_auto_plafond avec n", RECUS[-1] == ("noter", {"cle": "msg.ia_auto_plafond", "n": 3}), RECUS[-1])
IA.noter("msg.ia_alerte", "critique", raison="appelez le 0612345678")
verifier("noter/msg.ia_alerte : raison nettoyée", "0612345678" not in RECUS[-1][1].get("raison", ""), RECUS[-1])

# résumé envoyé au modèle : événements et machines déjà isolées venus de root
donnees, corresp, externes = IA.resume(0)
verifier("résumé construit depuis lire/evenements et lire/garde", donnees["evenements"] and
         donnees["deja_isolees"] == [IA.pseudo("10.99.0.7")], donnees.get("deja_isolees"))

# ------------------------------------------------------------------ 3. socket absente = REFUS (jamais un accord)
IA.EFFETS = os.path.join(TMP, "absente.sock")
IA._CONF_CACHE["t"] = None   # cache vidé (0 = « lu au démarrage du système » : encore frais si la machine a < 30 s)
verifier("socket absente : autodéfense vue SUSPENDUE et inactive", IA.garde()["suspendue"] and not IA.autodefense_active())
verifier("socket absente : verifier -> « indisponible »", IA.refus("isoler", "10.99.0.5") == "indisponible")
verifier("socket absente : aucun événement, aucune conf IA", IA.lire_evenements(10, 0) == [] and IA.lire_conf_ia() == {})
verifier("socket absente : effet non fait", IA.effet_isoler("10.99.0.5", "motif.ia_auto", "ia-auto", "faible", "x") is False)
IA.EFFETS = SOCK

# ------------------------------------------------------------------ 4. dossier de l'IA : écritures de root sans lien
secret = os.path.join(TMP, "secret-root")
with open(secret, "w") as f:
    f.write("NE PAS ECRASER")
os.symlink(secret, IA.PROPS)
verifier("lecture : lien symbolique refusé (rien lu)", IA.lire(IA.PROPS, "defaut") == "defaut")
IA.ecrire(IA.PROPS, [{"id": "a", "statut": "attente"}])
verifier("écriture : le lien est REMPLACÉ, sa cible jamais écrite",
         open(secret).read() == "NE PAS ECRASER" and not os.path.islink(IA.PROPS) and IA.lire(IA.PROPS, [])[0]["id"] == "a")
os.mkfifo(IA.ETAT)
t0 = time.monotonic()
verifier("lecture : tube nommé refusé sans bloquer", IA.lire(IA.ETAT, "defaut") == "defaut" and time.monotonic() - t0 < 2)
os.remove(IA.ETAT)
piege = os.path.join(DOSSIER, "ia-materiel.json.tmp")
os.symlink(secret, piege)
IA.ecrire(IA.MATERIEL, {"ts": 1})
verifier("écriture : ancien .tmp piégé ignoré (nom aléatoire, O_EXCL)", open(secret).read() == "NE PAS ECRASER"
         and IA.lire(IA.MATERIEL, {}).get("ts") == 1)
verifier("écriture : aucun .tmp laissé", not [n for n in os.listdir(DOSSIER) if n.endswith(".tmp") and n.startswith(".")])
os.symlink(secret, os.path.join(DOSSIER, ".verrou"))
try:
    with IA.VerrouIA():
        pris = True
except OSError:
    pris = False
verifier("verrou du dossier : lien refusé", not pris and open(secret).read() == "NE PAS ECRASER")
os.remove(os.path.join(DOSSIER, ".verrou"))
os.remove(IA.SEL)
os.symlink(secret, IA.SEL)
try:
    IA.sel()
except OSError:
    pass
verifier("sel : lien refusé, cible intacte", open(secret).read() == "NE PAS ECRASER")
IA.noter_envoi_ia("https://api.mistral.ai", "m", {"x": 1})
verifier("journal des envois en 0600 dans le dossier", os.stat(IA.JOURNAL_ENVOIS).st_mode & 0o777 == 0o600)
IA.journaliser_auto({"action": "-", "cible": "", "resultat": "essai"})
verifier("journal de l'autodéfense dans le dossier", os.path.exists(IA.JOURNAL_AUTO))
props = []
IA.ajouter_proposition({"type": "conseil", "cible": "", "titre": "t", "detail": "d", "regle": ""})
verifier("proposition ajoutée sous le verrou du dossier", any(p.get("titre") == "t" for p in IA.lire(IA.PROPS, [])))

# ------------------------------------------------------------------ 5. IA-14 : acceptation = échéance 2 h
IA.EFFETS = ""   # decider tourne dans le service d'actions root (sans socket)
temoins = []
C.nft = lambda *a: temoins.append(a) or type("R", (), {"returncode": 0, "stdout": ""})()
C._poser = lambda ip, mac, duree: temoins.append(("poser", ip, duree)) or True
C.mac_de = lambda ip, sonder=True: ""
C.prevenir = lambda *a: None
IA.ecrire(IA.PROPS, [{"id": "p1", "statut": "attente", "type": "isoler", "cible": "10.99.0.9", "detail": "x", "titre": ""},
                     {"id": "p2", "statut": "attente", "type": "bloquer_ip", "cible": "203.0.113.9", "detail": "x", "titre": ""}])
t = time.time()
IA.decider("p1", True)
e = C.charger_etat()["isolees"].get("10.99.0.9", {})
verifier("IA-14 : isolement accepté à échéance de 2 h", e.get("jusqu") and abs(e["jusqu"] - (t + C.DUREE_IA)) < 60, e)
verifier("IA-14 : action d'IA (confirmable, levée seule), qui l'a accepté tracé",
         e.get("auteur") == "ia" and e.get("accepte_par") == "administrateur", e)
verifier("IA-14 : élément nftables posé avec délai (jamais sans échéance)", any(x[0] == "poser" and x[2] > 0 for x in temoins), temoins)
IA.decider("p2", True)
b = C.charger_etat()["bannies"].get("203.0.113.9", {})
verifier("IA-14 : blocage accepté pour 2 h", b.get("jusqu") and abs(b["jusqu"] - (time.time() + C.DUREE_IA)) < 60, b)
verifier("decider : propositions réécrites, toujours lisibles", {p["id"]: p["statut"] for p in IA.lire(IA.PROPS, [])}
         == {"p1": "acceptee", "p2": "acceptee"})

# ------------------------------------------------------------------ 6. IA-5 : clé liée au fournisseur ET à l'hôte
v2 = IA.chiffrer_cle("cle-de-test-123456", "mistral", "https://api.mistral.ai")
verifier("IA-5 : clé v2 lue pour l'adresse officielle", IA.cle_de({"fournisseur": "mistral", "adresse": "https://api.mistral.ai",
                                                                    "cles": {"mistral": v2}}) == "cle-de-test-123456")
verifier("IA-5 : clé d'un service nommé refusée vers un autre hôte",
         IA.cle_de({"fournisseur": "mistral", "adresse": "https://evil.example", "cles": {"mistral": v2}}) == "")
verifier("IA-5 : clé en clair (ancienne) refusée vers un autre hôte",
         IA.cle_de({"fournisseur": "claude", "adresse": "https://evil.example", "cle": "cle-de-test-123456"}) == "")
autre = IA.chiffrer_cle("cle-de-test-123456", "autre", "https://ia.exemple.fr")
verifier("IA-5 : « autre » v2 lue pour SON hôte", IA.cle_de({"fournisseur": "autre", "adresse": "https://ia.exemple.fr",
                                                             "cles": {"autre": autre}}) == "cle-de-test-123456")
verifier("IA-5 : « autre » v2 recopiée vers un autre hôte : indéchiffrable",
         IA.cle_de({"fournisseur": "autre", "adresse": "https://ailleurs.exemple", "cles": {"autre": autre}}) == "")
verifier("IA-5 : v2 sans adresse : indéchiffrable", IA.dechiffrer_cle(autre, "autre") == "")
v1 = IA.chiffrer_cle("cle-de-test-123456", "mistral")
conf = {"fournisseur": "mistral", "adresse": "https://api.mistral.ai", "cles": {"mistral": v1, "claude": "v1:xx"}}
verifier("IA-5 : ancienne clé v1 encore lue (adresse officielle)", IA.cle_de(conf) == "cle-de-test-123456")
m = IA.migrer_cles(conf)
verifier("IA-5 : migration v1 -> v2 du fournisseur courant", m["mistral"].startswith("v2:") and m["claude"] == "v1:xx"
         and IA.cle_de({**conf, "cles": m}) == "cle-de-test-123456")

print(f"\nBilan : {R['ok']} réussis, {R['ko']} échoués.")
sys.exit(1 if R["ko"] else 0)
