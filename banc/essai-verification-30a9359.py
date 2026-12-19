#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE des correctifs de la VÉRIFICATION INDÉPENDANTE de 30a9359 (17/12/2026,
# revue-securite-171226/verification-30a9359.md). Chaque contrôle ÉCHOUE sur 30a9359 et PASSE après ; écrit pour
# trancher aussi sous root Linux (aucun chemin du système touché : dossiers temporaires, faux fcntl, faux systemctl).
#   Y-M1  verrous (flock) de la box : table service × verrou ; tout verrou qu'une unité confinée ne peut pas écrire lui
#         est masqué (portail : alertes, mises à jour, verrou global…) ; unités passagères aussi
#   Y-B1  verrou global tenu : vraie alerte (prevenir, critique), journal écrit quand même, nft borné, verrous de module
#         à attente bornée (évènement nommé)
#   Y-B2  isolement FAIT malgré le verrou (gardé en attente, alerte) ; débannir : exception inscrite AVANT CrowdSec ;
#         DHCP : jamais « oui » écrit pour un DHCP qui ne démarre pas
#   Y-B3  restauration : raison de chaque fichier local gardé (page, 24 langues), règles locales refusées retirées,
#         noms omis portés par l'archive et jamais supprimés
#   Y-B4  switch 169.254/16 et 100.64/10 : seulement portés par une interface INTERNE de la box
#   Y-B5  variables IANPF_* d'essai retirées par PRÉFIXE dans un processus root du produit (Python et bash)
#   Y-B6  évènement de l'adaptateur jamais perdu en silence ; « -$TMPF » dans l'unité de cohérence
#   Y-B7  garde hors dossier : exception = contenu seul (type, droits, propriétaire comparés), gestes jamais exceptés,
#         raison « écrit par … », exceptions de /var/lib/ianpf seulement produit en marche
#   Y-B8  niveau « contenu » : nombre de liens gardé ; « trace-vivante » pour un fichier ; clé d'affichage par passage
#   Y-B9  « cannot create temp file for here-document » = refus ; ianpf-maj : révocation sans tube fermé tôt
#   Y-B10 passage de fin SIGPIPE ignoré (garde_hd_rejouer) ; séries de la batterie au contrôle « tube fermé »
#   TEXTES nouveaux textes dans les 24 langues
#   python3 -I banc/essai-verification-30a9359.py [racine]
#   (racine : par défaut le dépôt ; rejouer sur l'ANCIEN code (git archive 30a9359) : doit échouer)
# Code de sortie 0 = tout passe.
# Licence : GPL-3.0-or-later
import copy, importlib.util, io, json, os, re, shutil, subprocess, sys, tarfile, tempfile, types

try:
    import cryptography  # noqa: F401
except ImportError:
    print("SAUTÉ (python3-cryptography absent) : essai non joué")
    sys.exit(77)
ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.dirname(ICI)
AGENT = os.path.join(RACINE, "agent")
BASH = shutil.which("bash")
TMP = tempfile.mkdtemp(prefix="ianpf-verification-30a9359-")
ETC = os.path.join(TMP, "etc")
VAR = os.path.join(TMP, "var")
REST = os.path.join(TMP, "restauration")
for d in (os.path.join(VAR, "portail"), ETC, REST):
    os.makedirs(d)
for k in ("IANPF_PORTAIL_JOURNAL", "IANPF_EVTS_SERVICE", "IANPF_IA_JSON", "IANPF_IA_CLE_FICHIER"):
    os.environ.pop(k, None)
os.environ.update(IANPF_CONF=os.path.join(ETC, "ianpf.conf"), IANPF_ETC=ETC, IANPF_VAR=VAR,
                  IANPF_JOURNAUX=os.path.join(TMP, "log"), IANPF_PORTAIL_CONF=os.path.join(ETC, "portail.json"),
                  IANPF_PORTAIL_DOSSIER=os.path.join(VAR, "portail"), IANPF_PORTAIL_SANS_SYSTEMCTL="1",
                  IANPF_EVTS=os.path.join(VAR, "evenements.jsonl"), IANPF_ETAT=os.path.join(VAR, "etat.json"),
                  IANPF_VERROU=os.path.join(VAR, ".verrou"), IANPF_INVENTAIRE=os.path.join(VAR, "inventaire.json"),
                  IANPF_RESTAURATION_DOSSIER=REST, IANPF_ASSISTANCE_DOSSIER=os.path.join(VAR, "assistance"),
                  IANPF_ASSISTANCE_SANS_UNITES="1",
                  IANPF_EVTS_PORTAIL_IMPORT=os.path.join(VAR, "portail", "evenements-service.jsonl"))
CONF_LOCALE = 'MODE="banc"\nNETNS=rp-box\nBOX_RESEAU="192.168.1.0/24"\nRESEAUX_INTERNES="100.64.0.0/10"\n'
open(os.path.join(ETC, "ianpf.conf"), "w", encoding="utf-8", newline="\n").write(CONF_LOCALE)
sys.path.insert(0, AGENT)
sys.path.insert(0, os.path.join(RACINE, "ui"))
import ianpf_commun as C          # noqa: E402
import ianpf_portail as P         # noqa: E402

OK = [0, 0]
try:
    sys.stdout.reconfigure(errors="replace")
except (AttributeError, ValueError):
    pass


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK    " if cond else "ECHEC ") + nom + ("" if cond else " — " + str(detail)[:500]), flush=True)


def essai(nom, f):
    try:
        f()
    except Exception as e:
        verifier(nom, False, "exception %s : %s" % (type(e).__name__, e))


def texte(*rel):
    try:
        return open(os.path.join(RACINE, *rel), encoding="utf-8").read()
    except OSError:
        return ""


def b(p):
    return p.replace("\\", "/")


# Stabilité (après 033cca9) : Y-B10 échouait quand l'essai était lui-même lancé par la garde avec GARDE_HD_SIGPIPE=ignore
# dans l'environnement (passage de fin de la porte, essai-maj-chaine) : la garde jouée ICI en héritait, lançait déjà la
# 1re commande SIGPIPE ignoré (« Broken pipe », rc1=86) et ne notait rien à rejouer. Les réglages GARDE_HD_* de
# l'appelant ne passent plus aux gardes jouées par l'essai : chaque contrôle fixe les siens.
ENV_PROPRE = {k: v for k, v in os.environ.items() if not k.startswith("GARDE_HD_")}


def bash(script, env=None, delai=120):
    r = subprocess.run([BASH, "-c", script], capture_output=True, text=True, env=dict(ENV_PROPRE, **(env or {})),
                       timeout=delai, encoding="utf-8", errors="replace")
    return r.returncode, r.stdout, r.stderr


def ecrire(rel, d):
    p = os.path.join(ETC, *rel.split("/"))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "wb").write(d)


def lire(rel):
    try:
        return open(os.path.join(ETC, *rel.split("/")), "rb").read()
    except OSError:
        return None


def regle_ia(corps, sid, rev=1):
    import ianpf_ia
    r = ianpf_ia.regle_sure(corps)
    return (r[:-1] + " sid:%d; rev:%d;)" % (sid, rev)) if r else ""


class FauxFcntl:
    """flock simulé : un chemin « tenu » par un autre processus refuse toute prise (essai déterministe, sans attente
    réelle, identique sous Windows et sous Linux)."""
    LOCK_SH, LOCK_EX, LOCK_NB, LOCK_UN = 1, 2, 4, 8

    def __init__(self):
        self.tenus, self.noms = set(), {}

    def nom(self, f):
        n = self.noms.get(id(f), getattr(f, "name", f))
        if isinstance(n, int):
            n = self.noms.get(n, "fd:%d" % n)
        return os.path.normcase(os.path.abspath(str(n)))

    def tenir(self, chemin):
        self.tenus.add(os.path.normcase(os.path.abspath(chemin)))

    def flock(self, f, op):
        if op & self.LOCK_UN:
            return
        if self.nom(f) in self.tenus:
            raise BlockingIOError(11, "tenu par un autre processus")


def avec_verrou_simule(fn):
    """Lance fn(faux) avec C.fcntl simulé, attentes courtes ; tout est remis ensuite."""
    vrai = C.fcntl, getattr(C, "VERROU_ATTENTE_S", None), getattr(C, "VERROU_SECONDAIRE_S", None)
    faux = FauxFcntl()
    C.fcntl = faux
    ouvrir = getattr(C, "_ouvrir_verrou", None)
    if ouvrir:
        def ouvrir_note(chemin, *a, **k):   # verrou ouvert par descripteur : chemin retenu pour le faux flock
            f = ouvrir(chemin, *a, **k)
            faux.noms[id(f)] = chemin
            try:
                faux.noms[f.fileno()] = chemin
            except (AttributeError, ValueError, OSError):
                if isinstance(f, int):
                    faux.noms[f] = chemin
            return f
        C._ouvrir_verrou = ouvrir_note
    C.VERROU_ATTENTE_S = 0.3
    if vrai[2] is not None:
        C.VERROU_SECONDAIRE_S = 0.3
    if isinstance(getattr(C, "_verrou_alerte", None), dict):
        C._verrou_alerte.update(t=0, indispo=0)
    try:
        return fn(faux)
    finally:
        C.fcntl = vrai[0]
        if ouvrir:
            C._ouvrir_verrou = ouvrir
        if vrai[1] is not None:
            C.VERROU_ATTENTE_S = vrai[1]
        if vrai[2] is not None:
            C.VERROU_SECONDAIRE_S = vrai[2]
        if isinstance(getattr(C, "_verrou_alerte", None), dict):
            C._verrou_alerte.update(t=0, indispo=0)


class Remplacer:
    """Remplace des attributs d'un module le temps d'un bloc."""
    def __init__(self, mod, **v):
        self.mod, self.v, self.avant = mod, v, {}

    def __enter__(self):
        for k, x in self.v.items():
            self.avant[k] = getattr(self.mod, k, None)
            setattr(self.mod, k, x)
        return self

    def __exit__(self, *a):
        for k, x in self.avant.items():
            setattr(self.mod, k, x)


# ================================================================ Y-M1 : table service × verrou
def unites_install():
    s = texte("install.sh")
    return {m.group(1): m.group(2) for m in
            re.finditer(r"cat > \$UNITS/(ianpf-[a-z0-9-]+\.service) <<'?EOF'?\n(.*?)\nEOF\n", s, re.S)}


def y_m1():
    try:
        import ianpf_verrous as V
    except ImportError:
        verifier("Y-M1 liste des verrous de la box et règle de masquage (agent/ianpf_verrous.py)", False, "absent")
        return
    u = unites_install()
    verifier("Y-M1 préalable : unités du produit lues dans install.sh", len(u) >= 30, len(u))
    attendus = ("/var/lib/ianpf/.verrou", "/var/lib/ianpf/alertes-envoyees.json.verrou", "/run/ianpf-maj.lock",
                "/var/lib/ianpf-adapter/.verrou", "/var/lib/ianpf/.reseau-verrou")
    verifier("Y-M1 recensement : les verrous connus du produit sont tous listés (%d)" % len(V.VERROUS),
             all(a in V.VERROUS for a in attendus) and len(V.VERROUS) >= 15, [a for a in attendus if a not in V.VERROUS])
    # tous les verrous ouverts par le code (open/_ouvrir_verrou sur un chemin « …verrou » / « .lock ») sont listés
    vus = set()
    for d in ("agent", "bin"):
        for f in sorted(os.listdir(os.path.join(RACINE, d))):
            if ".bak" in f or f.endswith((".pyc", ".tmp")):
                continue
            for m in re.finditer(r"[\"'](/(?:var/lib|run|etc)/[A-Za-z0-9_./-]*(?:verrou|\.lock))[\"']",
                                 texte(d, f)):
                vus.add(m.group(1))
    hors = sorted(v for v in vus if v not in V.VERROUS)
    verifier("Y-M1 recensement : aucun verrou du code hors de la liste (%d chemins vus)" % len(vus), not hors, hors)
    table, fautes = {}, []
    for nom, t in sorted(u.items()):
        apres = V.appliquer(t)
        visibles = [v for v in V.VERROUS if v not in V.masques(t)] if V.masques(t) or "ProtectSystem=strict" in t \
            else ["(non confinée : root sans ProtectSystem=strict)"]
        table[nom] = visibles
        if "ProtectSystem=strict" in t and V.masques(apres):
            fautes.append((nom, V.masques(apres)))
    print("      table service × verrou (verrous VISIBLES par unité confinée) :")
    for nom, vis in table.items():
        if vis and vis[0].startswith("(non"):
            continue
        print("        %-38s %s" % (nom, ", ".join(os.path.basename(x) for x in vis) or "aucun"))
    verifier("Y-M1 chaque unité confinée : tout verrou qu'elle ne peut pas écrire lui est masqué (bloc appliqué)",
             not fautes, fautes[:5])
    portail = u.get("ianpf-portail.service", "")
    inacc = []
    for l in V.appliquer(portail).splitlines():
        if l.strip().startswith("InaccessiblePaths="):
            inacc += [x.lstrip("-") for x in l.split("=", 1)[1].split()]
    verifier("Y-M1 service du portail : verrou global, registre des alertes, verrou de ianpf-maj et de l'adaptateur "
             "MASQUÉS", all(any(V.sous(a, i) for i in inacc) for a in attendus),
             [a for a in attendus if not any(V.sous(a, i) for i in inacc)])
    i = texte("install.sh")
    verifier("Y-M1 installation : verrous créés AVANT le démarrage (masque « -chemin » ignoré si absent), /run par "
             "tmpfiles.d, unités réécrites", "ianpf-masquer-verrous\" --creer" in i and "ianpf-verrous.conf" in i
             and "systemd-tmpfiles --create" in i)
    pf = os.path.join(TMP, "ianpf-portail.service")
    open(pf, "w", encoding="utf-8", newline="\n").write(portail)
    r = subprocess.run([sys.executable, "-I", os.path.join(RACINE, "bin", "ianpf-masquer-verrous"), "--ajout", pf],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
    verifier("Y-M1 box mise à jour (ianpf-adapter) : fichier d'ajout « InaccessiblePaths » calculé pour le portail",
             r.returncode == 0 and "-/run/ianpf-maj.lock" in r.stdout and "alertes-envoyees.json.verrou" in r.stdout,
             (r.returncode, r.stdout[-300:], r.stderr[-300:]))
    ad = texte("bin", "ianpf-adapter")
    verifier("Y-M1 ianpf-adapter : pose ianpf-verrous.conf (tmpfiles + fichiers d'ajout) via --ajout",
             "--ajout" in ad and "ianpf-verrous.conf" in ad)
    p = V.proprietes(["ProtectSystem=strict", "ReadWritePaths=/var/lib/ianpf/ia"])
    verifier("Y-M1 unités passagères confinées (systemd-run) : verrous non inscriptibles masqués",
             any(x.startswith("InaccessiblePaths=") and "/run/ianpf-maj.lock" in x for x in p), p)


essai("Y-M1", y_m1)


# ================================================================ Y-B1 : verrou global tenu
def y_b1():
    alertes = []

    def fn(faux):
        faux.tenir(C.VERROU)
        with Remplacer(C, prevenir=lambda *a, **k: alertes.append((a, k))):
            try:
                with C.Verrou():
                    pris = True
            except OSError as e:
                pris = e
        return pris
    r = avec_verrou_simule(fn)
    verifier("Y-B1 verrou global tenu : prise refusée (errno 11) après l'attente bornée",
             isinstance(r, OSError) and getattr(r, "errno", None) == 11, r)
    verifier("Y-B1 verrou global tenu : VRAIE alerte envoyée (prevenir, gravité critique), pas une ligne de journal",
             any(k.get("gravite") == "critique" and k.get("cle") == "msg.verrou_global_bloque" for a, k in alertes),
             alertes[:2])

    def fn2(faux):
        faux.tenir(C.VERROU)
        C.evenement("info", "systeme", "box", "msg.demarrage", auteur="box")
        return True
    n0 = len(open(C.EVTS, encoding="utf-8").read().splitlines()) if os.path.exists(C.EVTS) else 0
    try:
        avec_verrou_simule(fn2)
        err = ""
    except Exception as e:
        err = repr(e)
    n1 = len(open(C.EVTS, encoding="utf-8").read().splitlines()) if os.path.exists(C.EVTS) else 0
    verifier("Y-B1 journal des évènements écrit même verrou global tenu (ajout sans verrou)", n1 > n0 and not err,
             (n0, n1, err))

    def lent(*a, **k):
        raise subprocess.TimeoutExpired(a[0] if a else "nft", 20)
    with Remplacer(C.subprocess, run=lent):
        try:
            r = C.nft("list", "tables")
        except subprocess.TimeoutExpired as e:
            r = e
    verifier("Y-B1 nft borné (sous le verrou global) : délai dépassé = code 124, jamais d'attente sans fin",
             getattr(r, "returncode", None) == 124, r)
    fb = getattr(C, "flock_borne", None)
    vt = getattr(C, "verrou_secondaire_tenu", None)
    verifier("Y-B1 verrous de module : attente bornée commune (flock_borne, verrou_secondaire_tenu)",
             callable(fb) and callable(vt))
    if callable(fb) and callable(vt):
        def fn3(faux):
            p = os.path.join(VAR, "categories.verrou")
            open(p, "a").close()
            faux.tenir(p)
            with open(p, "a") as f:
                return fb(f, 0.2)
        verifier("Y-B1 flock_borne : verrou tenu = Faux après le délai (jamais bloqué)", avec_verrou_simule(fn3) is False)
        e = vt("categories")
        ev = [x for x in open(C.EVTS, encoding="utf-8").read().splitlines() if "msg.verrou_module_bloque" in x]
        verifier("Y-B1 verrou de module tenu : erreur errno 11 + évènement nommé au journal",
                 getattr(e, "errno", None) == 11 and ev, (e, len(ev)))
    for m in ("ianpf_switch", "ianpf_categories", "ianpf_assistance", "ianpf_vpn"):
        s = texte("agent", m + ".py")
        verifier("Y-B1 %s : verrou de module pris par C.flock_borne (plus de flock bloquant)" % m,
                 "C.flock_borne(" in s and not re.search(r"fcntl\.flock\([^)]*LOCK_EX\)(?!\s*#)", s.replace(
                     "LOCK_EX | fcntl.LOCK_NB", "")), m)


essai("Y-B1", y_b1)


# ================================================================ Y-B2 : jamais d'état à moitié écrit
def y_b2():
    poses, alertes, etat = [], [], {"isolees": {}, "historique": [], "bannies": {}, "exceptions": {}}

    def fn(faux):
        faux.tenir(C.VERROU)
        if hasattr(C, "_EN_ATTENTE"):
            C._EN_ATTENTE.clear()
        with Remplacer(C, lire_conf=lambda: {"ISOLEMENT_AUTO": "oui"}, interne=lambda ip: True,
                       protegees=lambda: set(), charger_etat=lambda: copy.deepcopy(etat),
                       sauver_etat=lambda e: etat.update(copy.deepcopy(e)),
                       tables_l2=lambda c: None, _mac_sure=lambda ip, c, t: ("", ""),
                       _sous_plafond=lambda *a, **k: True, _complements=lambda *a, **k: ([], ""),
                       _poser=lambda ip, *a, **k: poses.append(ip) or True,
                       prevenir=lambda *a, **k: alertes.append(a), nom_machine=lambda ip: ip):
            try:
                r = C.isoler("192.168.1.50", "msg.isolee", "poste", auteur="agent", force="forte")
            except OSError as e:
                r = e
        return r
    r = avec_verrou_simule(fn)
    attente = dict(getattr(C, "_EN_ATTENTE", {}))
    verifier("Y-B2 isolement avec verrou global tenu : règle POSÉE quand même (sécurité d'abord)",
             poses == ["192.168.1.50"], (r, poses))
    verifier("Y-B2 isolement sans verrou : gardé en attente d'écriture + alerte « isolée mais non enregistrée »",
             "192.168.1.50" in attente and any("NON ENREGISTR" in str(a) for a in alertes), (list(attente), alertes[:2]))
    if hasattr(C, "_EN_ATTENTE"):
        C._EN_ATTENTE.clear()
    # débannir : exception inscrite AVANT CrowdSec ; verrou tenu ensuite = exception « en_cours » visible, pas perdue
    etat2 = {"isolees": {}, "historique": [], "bannies": {"203.0.113.9": {}}, "exceptions": {}}
    vu = {}

    def fn2(faux):
        def blanche(ip):
            vu["exception_avant_crowdsec"] = ip in etat2.get("exceptions", {})
            faux.tenir(C.VERROU)     # puis le verrou devient indisponible (abandon entre deux étapes)
            return True
        with Remplacer(C, charger_etat=lambda: copy.deepcopy(etat2), sauver_etat=lambda e: etat2.update(copy.deepcopy(e)),
                       nft=lambda *a: subprocess.CompletedProcess(a, 0, "", ""),
                       _cscli=lambda *a: subprocess.CompletedProcess(a, 0, "1 decision(s) deleted", ""),
                       _liste_blanche_crowdsec=blanche, ensembles_ban=lambda ip: [], ou_est_bannie=lambda ip, e: [],
                       prevenir=lambda *a, **k: None):
            try:
                return C.debannir("203.0.113.9", "administrateur", "essai")
            except OSError as e:
                return e
    r2 = avec_verrou_simule(fn2)
    verifier("Y-B2 débannir : exception inscrite dans la MÊME prise que la levée, AVANT la liste blanche CrowdSec",
             vu.get("exception_avant_crowdsec") is True, (vu, r2))
    verifier("Y-B2 débannir, verrou perdu ensuite : exception visible (annulable) gardée, levée faite, pas d'exception",
             isinstance(r2, dict) and "203.0.113.9" in etat2["exceptions"] and "203.0.113.9" not in etat2["bannies"],
             (r2, etat2))
    # DHCP du mode pont : démarrage raté puis verrou tenu = jamais « oui » écrit
    import ianpf_adresses as A
    cfg = {"dhcp": {"etat": "arme", "debut": "192.168.1.100", "fin": "192.168.1.200", "arme_depuis": 1.0}}
    ecrits, arrets = [], []

    def fn3(faux):
        def demarrer(c, conf):
            faux.tenir(C.VERROU)
            return False
        with Remplacer(A, lire_config=lambda: copy.deepcopy(cfg), ecrire_config=lambda x: ecrits.append(copy.deepcopy(x)),
                       demarrer_dhcp=demarrer, prereprendre_baux=lambda c, x: 0,
                       systemctl=lambda *a: arrets.append(a), appliquer=lambda c, x: None):
            with Remplacer(C, evenement=lambda *a, **k: None):
                try:
                    return A.basculer_oui({}, "essai")
                except OSError as e:
                    return e
    r3 = avec_verrou_simule(fn3)
    # Z-H1 (vérification de c287570) : « oui » est désormais écrit AVANT le démarrage (l'ExecStartPre le relit), marqué
    # « en_cours » ; démarrage raté puis verrou tenu : jamais de « oui » SANS marque, DHCP arrêté (la veille remet « non »)
    verifier("Y-B2 DHCP : démarrage raté puis verrou tenu = jamais « oui » durable (marqué en cours, DHCP arrêté)",
             not any(x.get("dhcp", {}).get("etat") == "oui" and not x["dhcp"].get("en_cours") for x in ecrits)
             and any(a[:1] == ("stop",) for a in arrets), (r3, ecrits, arrets))


essai("Y-B2", y_b2)


# ================================================================ Y-B3 : fichiers locaux gardés à la restauration
def y_b3():
    bonne = regle_ia('alert tcp any any -> $HOME_NET 445 (msg:"smb"; content:"abcdefgh";)', 9901031)
    mauvaise = regle_ia('alert tcp any any -> $HOME_NET 139 (msg:"nb"; content:"abcdefgh";)', 9901032) \
        .replace("priority:4;", "priority:1;")
    ecrire("regles/ia-validees.rules", (bonne + "\n" + mauvaise + "\n").encode())
    ecrire("qos.json", b'{"actif": false}\n')
    raisons = {}
    try:
        P.ecartes_locaux(raisons=raisons)
    except TypeError as e:
        raisons = {"erreur": str(e)}
    verifier("Y-B3 raison de chaque fichier local gardé (code fermé, ici « regle_refusee »)",
             raisons.get("regles/ia-validees.rules") == "regle_refusee", raisons)
    omis = []
    clair = P.archive_conf(omis)
    with tarfile.open(fileobj=io.BytesIO(P.decompresser_borne(clair) if hasattr(P, "decompresser_borne") else b""),
                      mode="r:") as t:
        noms = t.getnames()
    nom_omis = getattr(P, "OMIS_NOM", "")
    verifier("Y-B3 sauvegarde : liste des noms omis portée par l'archive", bool(nom_omis) and nom_omis in noms, noms)
    # restauration d'une archive qui déclare qos.json omis : qos.json local JAMAIS supprimé
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for rel, d in (("ianpf.conf", CONF_LOCALE.encode()), (nom_omis or "x-omis.txt", b"qos.json\n")):
            ti = tarfile.TarInfo(rel)
            ti.size, ti.mode = len(d), 0o600
            t.addfile(ti, io.BytesIO(d))
    entrees, infos = P.preparer_entrees(buf.getvalue())
    aj, ch, sup = P.resume(entrees, infos["ignores"])
    verifier("Y-B3 nom déclaré omis par la sauvegarde : jamais annoncé supprimé", "qos.json" not in sup, sup)
    n = P.appliquer_archive(entrees, infos["ignores"])
    verifier("Y-B3 nom déclaré omis : jamais supprimé à l'application", lire("qos.json") is not None)
    regles = (lire("regles/ia-validees.rules") or b"").decode()
    verifier("Y-B3 règle locale REFUSÉE retirée à l'application (la règle saine reste ; nombre rendu)",
             "9901032" not in regles and "9901031" in regles and n == 1, (n, regles))
    src = texte("agent", "ianpf_portail.py")
    verifier("Y-B3 résumé : raisons (« locaux_raisons ») ; page : raison traduite et « à vérifier »",
             '"locaux_raisons"' in src and "locaux_raisons" in texte("ui", "modules", "portail.py")
             and "portail.rest_raison_" in texte("ui", "gabarits", "portail.html")
             and "portail.rest_locaux_a_verifier" in texte("ui", "gabarits", "portail.html"))
    try:
        import jinja2
        g = open(os.path.join(RACINE, "ui", "gabarits", "portail.html"), encoding="utf-8").read()
        i, j = g.index("{% if restauration.locaux_gardes %}"), None
        j = g.index("{% endif %}", g.index("rest_locaux_a_verifier")) + len("{% endif %}")
        h = jinja2.Environment().from_string(g[i:j]).render(
            _=lambda k, **p: k + (":" + ",".join(p.values()) if p else ""),
            restauration={"locaux_gardes": ["regles/ia-validees.rules"],
                          "locaux_raisons": [("regles/ia-validees.rules", "regle_refusee")]})
        verifier("Y-B3 page rendue : nom, raison « regle_refusee » et « à vérifier »",
                 "portail.rest_raison_regle_refusee" in h and "rest_locaux_a_verifier" in h, h[:300])
    except ImportError:
        verifier("Y-B3 page rendue (jinja2 absent : rendu NON joué, texte contrôlé ci-dessus)", True)


essai("Y-B3", y_b3)


# ================================================================ Y-B4 : switch
def y_b4():
    import ipaddress
    avant = getattr(C, "RESEAUX_INTERNES_ESSAI", "absent")
    try:
        C.RESEAUX_INTERNES_ESSAI = ()
        r1 = {a: C.adresse_switch_permise(a) for a in ("169.254.1.5", "100.64.1.7", "192.168.1.10")}
        C.RESEAUX_INTERNES_ESSAI = (ipaddress.ip_network("169.254.0.0/16"), ipaddress.ip_network("100.64.1.0/24"))
        r2 = {a: C.adresse_switch_permise(a) for a in ("169.254.1.5", "100.64.1.7", "100.64.2.7", "169.254.0.0")}
    finally:
        if avant == "absent":
            try:
                del C.RESEAUX_INTERNES_ESSAI
            except AttributeError:
                pass
        else:
            C.RESEAUX_INTERNES_ESSAI = avant
    verifier("Y-B4 169.254/16 et 100.64/10 REFUSÉS si aucune interface interne de la box n'y est (même déclarés "
             "dans RESEAUX_INTERNES, qui vient d'une sauvegarde)",
             r1 == {"169.254.1.5": False, "100.64.1.7": False, "192.168.1.10": True}, r1)
    verifier("Y-B4 acceptés seulement dans le sous-réseau porté par une interface interne",
             r2 == {"169.254.1.5": True, "100.64.1.7": True, "100.64.2.7": False, "169.254.0.0": False}, r2)


essai("Y-B4", y_b4)


# ================================================================ Y-B5 : variables d'essai en production
def y_b5():
    f = getattr(C, "variables_essai_retirees", None)
    verifier("Y-B5 refus par préfixe partagé (ianpf_commun.variables_essai_retirees)", callable(f))
    if callable(f):
        env = {"IANPF_ETAT": "/tmp/x", "IANPF_IA_JSON": "/tmp/ia.json", "IANPF_ADAPTER_DEFAITS": "/tmp/d",
               "IANPF_CONF": "/etc/ianpf/ianpf.conf", "IANPF_CLE": "c", "IANPF_AGENT_DIR": "/tmp/agent", "PATH": "/bin"}
        e1 = dict(env)
        r = f(e1, production=True)
        verifier("Y-B5 production root du produit : IANPF_* d'essai retirées (IANPF_IA_JSON compris), celles du "
                 "produit gardées", sorted(r) == ["IANPF_ADAPTER_DEFAITS", "IANPF_AGENT_DIR", "IANPF_ETAT",
                                                  "IANPF_IA_JSON"] and e1.get("IANPF_CONF") and e1.get("IANPF_CLE")
                 and "PATH" in e1, (r, e1))
        e2 = dict(env)
        verifier("Y-B5 hors production (essais, porte, administrateur dans un terminal) : rien retiré",
                 f(e2, production=False) == [] and e2 == env)
    if BASH:
        rc, o, e = bash('. "%s"; ianpf_production_unite() { return 0; }; export IANPF_IA_JSON=/tmp/x IANPF_CLE=c '
                        'IANPF_CONF=/etc/ianpf/ianpf.conf; ianpf_retirer_variables_essai; '
                        'echo "ia=${IANPF_IA_JSON:-retiree} cle=${IANPF_CLE:-} conf=${IANPF_CONF:-}"'
                        % b(os.path.join(RACINE, "bin", "ianpf-conf.sh")))
        verifier("Y-B5 bash (bin/ianpf-conf.sh, sourcé par les scripts root, ianpf-adapter et ianpf-maj) : même règle",
                 "ia=retiree cle=c conf=/etc/ianpf/ianpf.conf" in o, (rc, o[-200:], e[-200:]))
    verifier("Y-B5 ianpf-adapter et ianpf-maj appliquent la règle en tête ; garde du gel (module léger) aussi",
             "ianpf-conf.sh" in texte("bin", "ianpf-adapter").split("SD=${IANPF_SYSTEMD_DIR")[0]
             and "ianpf-conf.sh" in texte("bin", "ianpf-maj").split("CLE=${IANPF_MAJ_CLE")[0]
             and "_dans_unite_produit()" in texte("agent", "ianpf_inspection_gel.py"))


essai("Y-B5", y_b5)


# ================================================================ Y-B6 : évènement de l'adaptateur
def y_b6():
    ad = texte("bin", "ianpf-adapter")
    m = re.search(r"^evenement_box\(\) \{.*?^\}", ad, re.S | re.M)
    if not (BASH and m):
        verifier("Y-B6 evenement_box présent (bash requis)", False, bool(m))
        return
    rc, o, e = bash('R=/nexiste/pas; LIEN_V=/nexiste/pas\n%s\nevenement_box critique msg.adapter_defaire_echec '
                    'version=9.9.9; echo "rc=$?"' % m.group(0), env={"PATH": "/nexiste:" + os.environ.get("PATH", "")})
    verifier("Y-B6 évènement impossible à écrire : JAMAIS perdu en silence (sortie d'erreur de l'unité)",
             "msg.adapter_defaire_echec" in e and "rc=0" in o, (o[-200:], e[-300:]))
    verifier("Y-B6 unité de cohérence : « -$TMPF » (un /etc/tmpfiles.d absent n'empêche pas le démarrage)",
             "ReadWritePaths=$SD -$TMPF" in ad)


essai("Y-B6", y_b6)


# ================================================================ Y-B7 / Y-B8 : garde hors dossier
def charger_garde():
    spec = importlib.util.spec_from_file_location("garde_hd_essai", os.path.join(RACINE, "banc", "garde-hors-dossier.py"))
    g = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(g)
    return g


def y_b7():
    g = charger_garde()
    R = os.path.join(TMP, "garde")
    os.makedirs(os.path.join(R, "sous"))
    etat = os.path.join(R, "etat-vivant.json")
    open(etat, "w").write("1")
    open(os.path.join(R, "sous", "f"), "w").write("1")
    exc_f = os.path.join(TMP, "exc.txt")
    r = b(R)
    open(exc_f, "w", encoding="utf-8").write(
        "chemin %s/etat-vivant.json écrit par ianpf_agent.py en marche normale (essai)\n"
        "sous %s/sous écrit par ianpf_agent.py en marche normale (essai)\n" % (r, r))
    if hasattr(g, "ETAT_PRODUIT"):
        g.ETAT_PRODUIT = r
    try:
        exc = g.lire_exceptions(exc_f, racines=[r], actif=True)
    except TypeError:
        exc = g.lire_exceptions(exc_f, racines=[r])
    av, ap = os.path.join(TMP, "av"), os.path.join(TMP, "ap")

    def releve(p):
        open(p, "w", encoding="utf-8", errors="surrogateescape").write("".join(l + "\n" for l in g.instantane([r], exc)))
    releve(av)
    open(etat, "w").write("2")                                   # contenu : permis
    open(os.path.join(R, "sous", "f"), "w").write("2")
    releve(ap)
    m1 = g.comparer("e", av, ap, exc)
    verifier("Y-B7 exception : le CONTENU peut changer (rien signalé)", m1 == [], m1)
    releve(av)
    os.remove(etat)
    os.mkdir(etat)                                               # type changé : vu
    releve(ap)
    m2 = g.comparer("e", av, ap, exc)
    verifier("Y-B7 exception : TYPE changé (fichier remplacé par un dossier) toujours signalé",
             any("etat-vivant.json" in x for x in m2), m2)
    if hasattr(os, "geteuid"):
        releve(av)
        os.chmod(os.path.join(R, "sous", "f"), 0o666)            # droits changés : vus (Linux)
        releve(ap)
        m3 = g.comparer("e", av, ap, exc)
        verifier("Y-B7 exception « sous » : DROITS changés (rendu lisible par tous) toujours signalés",
                 any("/sous/f" in x for x in m3), m3)
    # Z-H2 (vérification de c287570) : etat.json, réécrit par l'agent toutes les 5 min, est désormais excepté pour son
    # contenu seulement (contrôlé par essai-verification-c287570.py) : retiré de cette liste
    for ligne, quoi in (("sous /var/lib/ianpf/portail écrit par ianpf_portail.py (service)", "portail/"),
                        ("sous /var/lib/ianpf/maj écrit par ianpf-maj (mise à jour)", "maj/"),
                        ("chemin /var/lib/ianpf/auth-verrou.json écrit par ianpf_ui.py (connexion)", "auth-verrou.json"),
                        ("chemin /var/lib/ianpf/stats.json état du produit installé (raison sans programme)",
                         "raison sans « écrit par »")):
        f = os.path.join(TMP, "exc2.txt")
        open(f, "w", encoding="utf-8").write(ligne + "\n")
        try:
            g.lire_exceptions(f)
            refuse = False
        except ValueError:
            refuse = True
        verifier("Y-B7 exception refusée : %s" % quoi, refuse)
    if hasattr(g, "ETAT_PRODUIT"):
        g.ETAT_PRODUIT = "/var/lib/ianpf"
    try:
        e_off = g.lire_exceptions(os.path.join(RACINE, "banc", "garde-hors-dossier-exceptions.txt"), actif=False)
        e_on = g.lire_exceptions(os.path.join(RACINE, "banc", "garde-hors-dossier-exceptions.txt"), actif=True)
    except TypeError as x:
        e_off, e_on = {"/var/lib/ianpf/x": x}, {}
    verifier("Y-B7 produit arrêté : AUCUNE exception de /var/lib/ianpf ne vaut (produit en marche : %d)" % len(e_on),
             not any(k.startswith("/var/lib/ianpf/") or k == "/var/lib/ianpf" for k in e_off) and len(e_on) > 50,
             [k for k in e_off if k.startswith("/var/lib/ianpf")][:3])
    lignes = [l for l in texte("banc", "garde-hors-dossier-exceptions.txt").splitlines()
              if l.split(None, 1)[:1] in (["chemin"], ["sous"])]
    raisons = {}
    for l in lignes:
        raisons.setdefault(l.split(None, 2)[2], 0)
        raisons[l.split(None, 2)[2]] += 1
    verifier("Y-B7 chaque exception nomme le programme qui écrit (plus une raison unique pour 81 lignes)",
             lignes and all(" écrit par " in " " + l.split(None, 2)[2] for l in lignes) and max(raisons.values()) < 20,
             max(raisons.values()) if raisons else 0)


essai("Y-B7", y_b7)


def y_b8():
    g = charger_garde()
    R = os.path.join(TMP, "garde8")
    os.makedirs(R)
    f = os.path.join(R, "sensible")
    open(f, "w").write("x")
    r = b(R)
    av, ap = os.path.join(TMP, "av8"), os.path.join(TMP, "ap8")
    open(av, "w").write("".join(l + "\n" for l in g.instantane([r], {})))
    autre = os.path.join(TMP, "lien-dur")
    try:
        os.link(f, autre)
        lie = True
    except OSError:
        lie = False
    open(ap, "w").write("".join(l + "\n" for l in g.instantane([r], {})))
    m = g.comparer("serie", av, ap, {}, "contenu")
    verifier("Y-B8 niveau « contenu » : lien dur ajouté vers un fichier relevé = signalé (nombre de liens gardé)",
             lie and any("sensible" in x for x in m), (lie, m))
    verifier("Y-B8 « trace-vivante » pour un fichier (verrou) ; « dossier-vivant » réservé aux dossiers",
             "trace-vivante /var/lib/ianpf/.verrou" in texte("banc", "garde-hors-dossier-exceptions.txt")
             and "trace-vivante" in getattr(g, "TYPES_EXC", ()))
    rc = subprocess.run([sys.executable, "-I", "-c",
                         "import importlib.util,sys;s=importlib.util.spec_from_file_location('g',sys.argv[1]);"
                         "g=importlib.util.module_from_spec(s);s.loader.exec_module(g);print(g.montrer(['f','644','0:0','a'*64]))",
                         os.path.join(RACINE, "banc", "garde-hors-dossier.py")], capture_output=True, text=True,
                        env=dict(os.environ, GARDE_HD_CLE="ab" * 32), timeout=60)
    rc2 = subprocess.run(rc.args, capture_output=True, text=True, env=dict(os.environ, GARDE_HD_CLE="ab" * 32), timeout=60)
    verifier("Y-B8 clé d'affichage PAR PASSAGE (GARDE_HD_CLE) : deux essais du même passage se comparent",
             rc.stdout and rc.stdout == rc2.stdout, (rc.stdout, rc2.stdout))
    verifier("Y-B8 la porte tire la clé au début du passage (jamais écrite)",
             "GARDE_HD_CLE=$(od" in texte("outils", "construire-version.sh"))


essai("Y-B8", y_b8)


# ================================================================ Y-B9 / Y-B10 : tubes
def y_b9():
    if not BASH:
        verifier("Y-B9 bash requis", False)
        return
    sortie, journal = os.path.join(TMP, "sortie9"), os.path.join(TMP, "journal9")
    open(sortie, "w").close()
    rc, o, e = bash('. "%s"; GARDE_HD_SORTIE="%s"; GARDE_HD_JOURNAL="%s"; '
                    'garde_hd_lancer essai-ici bash -c "echo \'bash: cannot create temp file for here-document: '
                    'No space left on device\' >&2; exit 0" 2>>"$GARDE_HD_SORTIE"; echo "rc=$?"'
                    % (b(os.path.join(RACINE, "banc", "garde-hors-dossier.sh")), b(sortie), b(journal)))
    # libellé SANS le texte du message cherché : la garde de la porte lit aussi cette ligne OK (vu porte p32f, root)
    verifier("Y-B9 message bash « here-document impossible » (<<< sans dossier temporaire) = essai en ÉCHEC nommé",
             "rc=86" in o, (o[-200:], e[-200:]))
    maj = texte("bin", "ianpf-maj")
    m = re.search(r"^empreinte_revoquee\(\) \{.*?^\}", maj, re.S | re.M)
    if m:
        script = ('set -euo pipefail; trap "" PIPE\nrevoquees() { echo "SHA256:cible"; for i in $(seq 1 30000); do '
                  'echo "SHA256:autre$i"; done; }\n%s\nif empreinte_revoquee "SHA256:cible"; then echo REVOQUEE; '
                  'else echo NON; fi' % m.group(0))
        rc, o, e = bash(script)
        verifier("Y-B9 ianpf-maj : empreinte révoquée trouvée tôt dans une longue liste = « révoquée » (jamais le "
                 "sens ouvert par un tube fermé)", "REVOQUEE" in o, (o[-100:], e[-200:]))
    else:
        verifier("Y-B9 ianpf-maj : empreinte_revoquee présente", False)
    lignes = [n for n, l in enumerate(texte("banc", "essai-minuteries-banc.sh").splitlines(), 1)
              if re.search(r"""printf '%s\\n' "\$F" \|""", l)]
    verifier("Y-B9 essai-minuteries-banc : plus de grande variable dans un tube fermé tôt (lignes 176, 239)",
             not lignes, lignes)
    v = texte("banc", "essai-verification-1c4adb8.py")
    verifier("Y-B9 contrôle PORTE-2 élargi (chiffres, « $1 », « ${var} », espaces, head/awk exit/sed q)",
             "[A-Za-z_0-9]+" in v and "awk\\s+'[^']*exit" in v)


essai("Y-B9", y_b9)


def y_b10():
    if not BASH:
        verifier("Y-B10 bash requis", False)
        return
    sortie, journal, rejeu = (os.path.join(TMP, x) for x in ("sortie10", "journal10", "rejeu10"))
    open(sortie, "w").close()
    rc, o, e = bash('. "%s"; GARDE_HD_SORTIE="%s"; GARDE_HD_JOURNAL="%s"; GARDE_HD_REJEU="%s"; : > "$GARDE_HD_REJEU"\n'
                    'garde_hd_lancer essai-tube bash -c "yes | head -1 >/dev/null" 2>>"$GARDE_HD_SORTIE"; echo "rc1=$?"\n'
                    'garde_hd_rejouer; echo "rc2=$?"; cat "$GARDE_HD_JOURNAL" 2>/dev/null'
                    % (b(os.path.join(RACINE, "banc", "garde-hors-dossier.sh")), b(sortie), b(journal), b(rejeu)))
    verifier("Y-B10 passage de fin SIGPIPE IGNORÉ (comme sous systemd) : le tube fermé tôt y est vu, essai nommé",
             "rc2=1" in o and "TUBE-FERMÉ essai-tube-sans-remise" in o, (o[-300:], e[-200:]))
    cv = texte("outils", "construire-version.sh")
    verifier("Y-B10 la porte note les essais et joue le passage de fin (garde_hd_rejouer)",
             "GARDE_HD_REJEU=$(mktemp)" in cv and "garde_hd_rejouer" in cv)
    verifier("Y-B10 batterie : chaque série passe le contrôle « tube fermé » (garde_hd_tubes)",
             'garde_hd_tubes "$p" "$SORTIE_SERIE"' in texte("banc", "batterie.sh"))


essai("Y-B10", y_b10)


# ================================================================ TEXTES : 24 langues
def textes():
    langues = os.path.join(RACINE, "ui", "langues")
    noms = sorted(f[:-5] for f in os.listdir(langues) if f.endswith(".json") and len(f) == 7)
    manque = []
    cles_p = ["msg.portail_regles_neutralisees", "portail.rest_locaux_a_verifier"] + [
        "portail.rest_raison_" + r for r in ("regle_refusee", "contenu_refuse", "json_invalide", "trop_grand",
                                             "illisible", "non_restaurable")]
    for l in noms:
        g = json.load(open(os.path.join(langues, l + ".json"), encoding="utf-8"))
        po = json.load(open(os.path.join(langues, "portail", l + ".json"), encoding="utf-8"))
        if "{verrou}" not in g.get("msg.verrou_module_bloque", ""):
            manque.append(l + ":msg.verrou_module_bloque")
        manque += [l + ":" + k for k in cles_p if not po.get(k)]
    verifier("TEXTES nouveaux messages et textes de la page dans les 24 langues", len(noms) == 24 and not manque,
             manque[:10])


essai("TEXTES", textes)

shutil.rmtree(TMP, ignore_errors=True)
print("Bilan : %d réussis, %d échoués." % (OK[0], OK[1]))
sys.exit(1 if OK[1] else 0)
