#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE des correctifs de la VÉRIFICATION INDÉPENDANTE de c287570 (17/12/2026,
# revue-securite-171226/verification-c287570.md). Chaque contrôle ÉCHOUE sur c287570 et PASSE après ; écrit pour
# trancher aussi sous root Linux (aucun chemin du système touché : dossiers temporaires, faux fcntl, faux systemctl).
#   Z-H1  DHCP du mode pont : le VRAI chemin est joué (op_dhcp_activer, relais armé, puis l'ExecStartPre RÉEL
#         avant_demarrage() qui relit l'état sur le disque) : DHCP démarré ; échec = état d'avant remis ; abandon du
#         verrou = jamais « oui » durable (marque « en_cours », DHCP arrêté, la veille remet « non »)
#   Z-H2  etat.json et .secours (réécrits par l'agent toutes les 5 min) : exception « contenu seulement »
#   Z-M1  isolement en attente : jamais oublié par sauver_etat(), relu par un autre processus (rechargement)
#   Z-M2  169.254/16 et 100.64/10 : relevé écrit par l'agent, lu par les services sans vue du réseau ; vue
#         indisponible = dit (raison « reseau_invisible »), jamais d'omission silencieuse
#   Z-M3  produit en marche évalué une fois par passage ; écrits normaux exceptés (fichiers nommés) ; « Broken pipe » de
#         ssh écarté par sa forme exacte ; étiquettes « écrit par » corrigées
#   Z-B1..Z-B10 et TEXTES (24 langues)
#   python3 -I banc/essai-verification-c287570.py [racine]
#   (racine : par défaut le dépôt ; rejouer sur l'ANCIEN code (git archive c287570) : doit échouer)
# Code de sortie 0 = tout passe.
# Licence : GPL-3.0-or-later
import copy, importlib.util, io, ipaddress, json, os, re, shutil, subprocess, sys, tarfile, tempfile, time, types

try:
    import cryptography  # noqa: F401
except ImportError:
    print("SAUTÉ (python3-cryptography absent) : essai non joué")
    sys.exit(77)
ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.dirname(ICI)
AGENT = os.path.join(RACINE, "agent")
BASH = shutil.which("bash")
TMP = tempfile.mkdtemp(prefix="ianpf-verification-c287570-")
ETC = os.path.join(TMP, "etc")
VAR = os.path.join(TMP, "var")
REST = os.path.join(TMP, "restauration")
for d in (os.path.join(VAR, "portail"), ETC, REST, os.path.join(TMP, "dhcp")):
    os.makedirs(d)
for k in [k for k in os.environ if k.startswith("IANPF_")]:
    os.environ.pop(k, None)
os.environ.update(IANPF_CONF=os.path.join(ETC, "ianpf.conf"), IANPF_ETC=ETC, IANPF_VAR=VAR,
                  IANPF_JOURNAUX=os.path.join(TMP, "log"), IANPF_PORTAIL_CONF=os.path.join(ETC, "portail.json"),
                  IANPF_PORTAIL_DOSSIER=os.path.join(VAR, "portail"), IANPF_PORTAIL_SANS_SYSTEMCTL="1",
                  IANPF_EVTS=os.path.join(VAR, "evenements.jsonl"), IANPF_ETAT=os.path.join(VAR, "etat.json"),
                  IANPF_VERROU=os.path.join(VAR, ".verrou"), IANPF_INVENTAIRE=os.path.join(VAR, "inventaire.json"),
                  IANPF_RESTAURATION_DOSSIER=REST, IANPF_ASSISTANCE_DOSSIER=os.path.join(VAR, "assistance"),
                  IANPF_ASSISTANCE_SANS_UNITES="1",
                  IANPF_EVTS_PORTAIL_IMPORT=os.path.join(VAR, "portail", "evenements-service.jsonl"),
                  IANPF_ADRESSES=os.path.join(VAR, "adresses.json"), IANPF_NOMS=os.path.join(VAR, "noms.json"),
                  IANPF_RESEAU=os.path.join(ETC, "reseau-absent.json"),
                  IANPF_DETECTIONS=os.path.join(VAR, "adresses-detections.json"),
                  IANPF_SWITCH_ETAT=os.path.join(VAR, "switch-ports.json"), IANPF_DHCP_DIR=os.path.join(TMP, "dhcp"),
                  IANPF_CONF_DNSMASQ=os.path.join(ETC, "dnsmasq-ianpf.conf"),
                  IANPF_NOMS_LOCAUX=os.path.join(ETC, "unbound-noms-locaux.conf"))
CONF_LOCALE = 'MODE="banc"\nNETNS=rp-box\nBOX_RESEAU="192.168.1.0/24"\nBOX_IP="192.168.1.2"\nPASSERELLE="192.168.1.1"\n'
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


def bash(script, env=None, delai=120):
    r = subprocess.run([BASH, "-c", script], capture_output=True, text=True, env=dict(os.environ, **(env or {})),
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
    """flock simulé : un chemin « tenu » refuse toute prise. bloquant=True : une prise SANS LOCK_NB (attente sans
    borne) lève RuntimeError (elle figerait le processus réel) : l'essai voit l'attente sans fin, sans l'attendre."""
    LOCK_SH, LOCK_EX, LOCK_NB, LOCK_UN = 1, 2, 4, 8

    def __init__(self, tout_tenu=False):
        self.tenus, self.noms, self.tout = set(), {}, tout_tenu

    def nom(self, f):
        n = self.noms.get(id(f), getattr(f, "name", f))
        if isinstance(n, int):
            n = self.noms.get(n, "fd:%d" % n)
        return os.path.normcase(os.path.abspath(str(n)))

    def tenir(self, chemin):
        self.tenus.add(os.path.normcase(os.path.abspath(chemin)))

    def lacher(self):
        self.tenus.clear()

    def flock(self, f, op):
        if op & self.LOCK_UN:
            return
        if self.tout or self.nom(f) in self.tenus:
            if not op & self.LOCK_NB:
                raise RuntimeError("attente SANS BORNE sur un verrou tenu")
            raise BlockingIOError(11, "tenu par un autre processus")


def avec_verrou_simule(fn, faux=None):
    vrai = C.fcntl, getattr(C, "VERROU_ATTENTE_S", None), getattr(C, "VERROU_SECONDAIRE_S", None)
    faux = faux or FauxFcntl()
    C.fcntl = faux
    ouvrir = getattr(C, "_ouvrir_verrou", None)
    if ouvrir:
        def ouvrir_note(chemin, *a, **k):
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


def charger_garde():
    spec = importlib.util.spec_from_file_location("garde_hd_essai", os.path.join(RACINE, "banc", "garde-hors-dossier.py"))
    g = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(g)
    return g


# ================================================================ Z-H1 : DHCP du mode pont, vrai chemin
def z_h1():
    import ianpf_adresses as A
    unite = {"actif": False, "panne": False, "tenir": None, "pre": []}

    def sc(op, u, delai=60):
        if u != A.UNITE_DHCP:
            return True
        if op in ("restart", "start"):
            rc = A.avant_demarrage()                 # l'ExecStartPre RÉEL : relit adresses.json sur le disque
            unite["pre"].append(rc)
            if unite["tenir"]:
                unite["tenir"]()                     # verrou perdu pendant le démarrage (abandon entre deux prises)
            unite["actif"] = rc == 0 and not unite["panne"]
            return unite["actif"]
        if op == "stop":
            unite["actif"] = False
        return True

    def disque():
        return A.lire_json(A.CONFIG).get("dhcp", {})

    def poser(etat, **x):
        cfg = A.lire_config()
        cfg["dhcp"].update(etat=etat, debut="192.168.1.100", fin="192.168.1.199", **x)
        A.ecrire_config(cfg)

    evts = []
    rien = types.SimpleNamespace(ok=True)
    with Remplacer(A, systemctl=sc, actif=lambda u: unite["actif"] if u == A.UNITE_DHCP else False,
                   sonder=lambda c=None, sorties=None, duree=None: {"ok": True, "serveurs": []},
                   sonder_netns=lambda delai=30: {"ok": True, "serveurs": []}, appliquer=lambda *a, **k: None,
                   prereprendre_baux=lambda c, x: 0, charger_textes=lambda: None), \
            Remplacer(A.INV, entrer_netns=lambda: None), \
            Remplacer(C, evenement=lambda *a, **k: evts.append(a), prevenir=lambda *a, **k: None):
        # 1. activation manuelle (assistant, aucun autre serveur)
        poser("non")
        r = A.op_dhcp_activer({"attendre": False, "reprendre": False})
        d = disque()
        verifier("Z-H1 activation manuelle : DHCP DÉMARRÉ (l'ExecStartPre réel accepte l'état écrit sur le disque)",
                 r.get("etat") == "oui" and unite["actif"] and unite["pre"][-1:] == [0], (r, unite, d))
        verifier("Z-H1 activation manuelle : « oui » sur le disque, marque « en cours » retirée après le démarrage",
                 d.get("etat") == "oui" and not d.get("en_cours"), d)
        verifier("Z-H1 ExecStartPre rejoué à froid sur l'état final (redémarrage de la box) : accepté",
                 A.avant_demarrage() == 0)
        # 2. relais armé (la box Internet ne répond plus : la veille démarre le DHCP)
        unite.update(actif=False, pre=[])
        poser("arme", arme_depuis=time.time())
        A.Veille.relais_arme(types.SimpleNamespace(conf=C.lire_conf()))
        d = disque()
        verifier("Z-H1 relais armé : DHCP DÉMARRÉ par la veille, « oui » sur le disque",
                 unite["actif"] and d.get("etat") == "oui" and not d.get("en_cours") and unite["pre"][-1:] == [0],
                 (unite, d))
        # 3. échec de démarrage (dnsmasq refuse) : ancien état remis
        unite.update(actif=False, pre=[], panne=True)
        poser("non")
        r = A.op_dhcp_activer({"attendre": False, "reprendre": False})
        d = disque()
        verifier("Z-H1 échec de démarrage : « echec », état d'avant remis (« non »), aucune marque restante",
                 r.get("etat") == "echec" and d.get("etat") == "non" and not d.get("en_cours") and not unite["actif"],
                 (r, d))
        unite.update(actif=False, pre=[], panne=True)
        poser("arme", arme_depuis=time.time())
        A.Veille.relais_arme(types.SimpleNamespace(conf=C.lire_conf()))
        d = disque()
        verifier("Z-H1 relais armé, échec de démarrage : « non » (la veille ne réessaie pas en boucle)",
                 d.get("etat") == "non" and not d.get("en_cours") and not unite["actif"], d)
        # 4. échec PUIS verrou perdu (remise impossible) : jamais « oui » durable
        unite.update(actif=False, pre=[], panne=True)
        poser("non")

        def fn(faux):
            unite["tenir"] = lambda: faux.tenir(C.VERROU)
            try:
                return A.op_dhcp_activer({"attendre": False, "reprendre": False})
            except OSError as e:
                return e
            finally:
                unite["tenir"] = None
        r = avec_verrou_simule(fn)
        d = disque()
        verifier("Z-H1 échec puis verrou perdu : DHCP arrêté, « oui » seulement MARQUÉ en cours (jamais durable)",
                 not unite["actif"] and (d.get("etat") != "oui" or bool(d.get("en_cours"))), (r, d))
        nettoyer = getattr(A, "nettoyer_en_cours", None)
        if callable(nettoyer):
            cfg = A.lire_config()
            if cfg["dhcp"].get("en_cours"):
                cfg["dhcp"]["en_cours"] = time.time() - 3600
                A.ecrire_config(cfg)
            nettoyer()
        d = disque()
        verifier("Z-H1 veille : « oui » marqué en cours d'un DHCP arrêté remis à « non » (nettoyer_en_cours)",
                 callable(nettoyer) and d.get("etat") == "non" and not d.get("en_cours"), d)
        # 5. marque restée alors que l'unité tourne (verrou perdu APRÈS un démarrage réussi) : marque retirée, « oui »
        if callable(nettoyer):
            poser("oui", en_cours=time.time() - 3600)
            unite["actif"] = True
            nettoyer()
            d = disque()
            verifier("Z-H1 veille : DHCP en marche avec marque restante : « oui » gardé, marque retirée",
                     d.get("etat") == "oui" and not d.get("en_cours"), d)
        else:
            verifier("Z-H1 veille : nettoyer_en_cours présent", False)
    verifier("Z-H1 la veille appelle nettoyer_en_cours à chaque tour de sonde",
             "nettoyer_en_cours(v.conf)" in texte("agent", "ianpf_adresses.py"))
    pa = texte("banc", "preuve-adresses.sh")
    verifier("Z-H1 preuve-adresses.sh (Linux root) joue le vrai chemin : dhcp_activer puis « systemctl is-active »",
             "op dhcp_activer '{\"attendre\":false" in pa and "systemctl is-active ianpf-dhcp" in pa)


essai("Z-H1", z_h1)


# ================================================================ Z-H2 / Z-M3 : garde hors dossier
def instantane_ligne(chemin, typ="f", mode="640", prop="0:0", contenu="h1", trace="t1"):
    return "\t".join((chemin, typ, mode, prop, contenu, trace))


def comparer_lignes(g, exc, av, ap, niveau="trace"):
    fa, fb = os.path.join(TMP, "g-av"), os.path.join(TMP, "g-ap")
    open(fa, "w", encoding="utf-8").write("".join(l + "\n" for l in av))
    open(fb, "w", encoding="utf-8").write("".join(l + "\n" for l in ap))
    return g.comparer("e", fa, fb, exc, niveau)


def lire_exc(g, f, actif=True):
    try:
        return g.lire_exceptions(f, actif=actif)
    except TypeError:
        return g.lire_exceptions(f)


def z_h2_m3():
    g = charger_garde()
    if hasattr(g, "ETAT_PRODUIT"):
        g.ETAT_PRODUIT = "/var/lib/ianpf"
    exc = lire_exc(g, os.path.join(RACINE, "banc", "garde-hors-dossier-exceptions.txt"), True)
    for f, quoi in (("/var/lib/ianpf/etat.json", "Z-H2"), ("/var/lib/ianpf/etat.json.secours", "Z-H2"),
                    ("/var/lib/ianpf/alertes-envoyees.json", "Z-M3"), ("/var/lib/ianpf/purge.json", "Z-M3"),
                    ("/var/lib/ianpf/portail/etat.json", "Z-M3"), ("/var/lib/ianpf/portail/envoyes.jsonl", "Z-M3"),
                    ("/var/lib/ianpf/portail/evenements-service.jsonl", "Z-M3")):
        # AA-B5 (vérification de 9646e3b) : etat.json relevé par son SENS (sens_etat) : réécrit au même sens = excepté
        sens = f in getattr(g, "ETAT_SENS", ())
        m = comparer_lignes(g, exc, [instantane_ligne(f, contenu="sens:1" if sens else "h1", trace="t1")],
                            [instantane_ligne(f, contenu="sens:1" if sens else "h2", trace="t2")])
        verifier("%s %s réécrit par le produit en marche (%s) : excepté" % (
            quoi, f, "octets changés, même sens" if sens else "contenu changé"), not m, m)
    m = comparer_lignes(g, exc, [instantane_ligne("/var/lib/ianpf/etat.json", mode="600")],
                        [instantane_ligne("/var/lib/ianpf/etat.json", mode="666", contenu="h2")])
    verifier("Z-H2 etat.json : DROITS changés toujours signalés (contenu seulement excepté)", bool(m), m)
    m = comparer_lignes(g, exc, [instantane_ligne("/var/lib/ianpf/etat.json", prop="0:0")],
                        [instantane_ligne("/var/lib/ianpf/etat.json", prop="1000:0", contenu="h2")])
    verifier("Z-H2 etat.json : PROPRIÉTAIRE changé toujours signalé", bool(m), m)
    m = comparer_lignes(g, exc, [instantane_ligne("/var/lib/ianpf/portail/autre.json")],
                        [instantane_ligne("/var/lib/ianpf/portail/autre.json", contenu="h2")])
    verifier("Z-M3 portail/ : un fichier NON nommé reste signalé (pas d'exception du dossier)", bool(m), m)
    for ligne, quoi in (("sous /var/lib/ianpf/portail écrit par ianpf_portail.py (service)", "sous portail/"),
                        ("chemin /var/lib/ianpf/maj/etat.json écrit par ianpf-maj (mise à jour)", "maj/etat.json"),
                        ("chemin /var/lib/ianpf/auth-verrou.json écrit par ianpf_ui.py (connexion)", "auth-verrou")):
        f = os.path.join(TMP, "exc-z.txt")
        open(f, "w", encoding="utf-8").write(ligne + "\n")
        try:
            g.lire_exceptions(f)
            refuse = False
        except ValueError:
            refuse = True
        verifier("Z-M3 geste toujours refusé en exception : %s" % quoi, refuse)
    # produit en marche : évalué UNE fois
    os.environ.pop("GARDE_HD_PRODUIT_ACTIF", None)
    appels = []
    vrai = subprocess.run

    def compte(*a, **k):
        appels.append(a)
        return subprocess.CompletedProcess(a, 0, "", "")
    subprocess.run = compte
    try:
        if hasattr(g, "_PRODUIT"):
            g._PRODUIT.clear()
        g.produit_actif(), g.produit_actif(), g.produit_actif()
    finally:
        subprocess.run = vrai
    verifier("Z-M3 produit en marche : évalué UNE fois (pas à chaque lecture d'exceptions)", len(appels) == 1, appels)
    if BASH:
        rc, o, e = bash('unset GARDE_HD_PRODUIT_ACTIF; . "%s"; echo "actif=[${GARDE_HD_PRODUIT_ACTIF:-}]"; '
                        'env | grep -c "^GARDE_HD_PRODUIT_ACTIF="' % b(os.path.join(RACINE, "banc", "garde-hors-dossier.sh")))
        verifier("Z-M3 garde-hors-dossier.sh : produit en marche fixé et EXPORTÉ au chargement (une fois par passage)",
                 re.search(r"actif=\[[01]\]", o) is not None and o.strip().endswith("1"), (o[-200:], e[-200:]))
        sortie = os.path.join(TMP, "tubes.txt")
        open(sortie, "w", encoding="utf-8").write(
            "client_loop: send disconnect: Broken pipe\nWrite failed: Broken pipe\nOK    essai\n")
        rc1, o1, _ = bash('. "%s"; garde_hd_tubes s "%s"; echo "rc=$?"' % (
            b(os.path.join(RACINE, "banc", "garde-hors-dossier.sh")), b(sortie)))
        open(sortie, "w", encoding="utf-8").write(
            "client_loop: send disconnect: Broken pipe\nbatterie.sh: line 12: echo: write error: Broken pipe\n")
        rc2, o2, _ = bash('. "%s"; garde_hd_tubes s "%s"; echo "rc=$?"' % (
            b(os.path.join(RACINE, "banc", "garde-hors-dossier.sh")), b(sortie)))
        verifier("Z-M3 tube fermé signalé par ssh (outillage) écarté ; celui d'un essai (forme « line N ») refusé",
                 "rc=0" in o1 and "rc=1" in o2, (o1[-200:], o2[-200:]))
    ex = texte("banc", "garde-hors-dossier-exceptions.txt")
    attendus = {"/var/lib/ianpf/acme": "ianpf_systeme.py", "/var/lib/ianpf/evenements.jsonl": "ianpf_commun.py",
                "/var/lib/ianpf/categories": "ianpf_categories.py", "/var/lib/ianpf/ia": "ianpf_ia.py",
                "/var/lib/ianpf/regles": "ianpf_regles.py", "/var/lib/ianpf/rpz-menaces.zone": "ianpf-listes"}
    faux = [p for p, w in attendus.items()
            if not re.search(r"(?m)^\S+ %s écrit par %s\b" % (re.escape(p), re.escape(w)), ex)]
    verifier("Z-M3 étiquettes « écrit par » : le programme qui écrit vraiment (acme, évènements, catégories…)",
             not faux, faux)


essai("Z-H2/Z-M3", z_h2_m3)


# ================================================================ Z-M1 : isolement en attente jamais perdu
def z_m1():
    poses, etat = [], {"isolees": {}, "historique": [], "bannies": {}, "exceptions": {}}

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
                       prevenir=lambda *a, **k: None, nom_machine=lambda ip: ip):
            try:
                return C.isoler("192.168.1.51", "msg.isolee", "poste", auteur="agent", force="forte")
            except OSError as e:
                return e
    avec_verrou_simule(fn)
    verifier("Z-M1 isolement posé avec verrou tenu (prérequis)", poses == ["192.168.1.51"], poses)
    # autre processus (rechargement du pare-feu, agent relancé) : mémoire du processus vide
    garde = dict(getattr(C, "_EN_ATTENTE", {}))
    C._EN_ATTENTE.clear()
    e = C.charger_etat()
    verifier("Z-M1 autre processus / rechargement : l'isolement EN ATTENTE est relu (jamais levé)",
             "192.168.1.51" in e["isolees"], list(e["isolees"]))
    # sauver_etat d'un état chargé AVANT l'isolement : l'attente n'est pas vidée
    C._EN_ATTENTE.update(garde)
    C.sauver_etat({"isolees": {}, "historique": [], "bannies": {}, "exceptions": {}})
    C._EN_ATTENTE.clear()
    e = C.charger_etat()
    verifier("Z-M1 sauver_etat() d'un état SANS l'isolement en attente : attente gardée (mémoire et fichier)",
             "192.168.1.51" in garde and "192.168.1.51" in e["isolees"], (list(garde), list(e["isolees"])))
    C.sauver_etat(e)                      # état qui CONTIENT l'isolement : enregistré, sorti de l'attente
    C._EN_ATTENTE.clear()
    e2 = C.charger_etat()
    att = C._attente_lire() if hasattr(C, "_attente_lire") else {"?": 1}
    verifier("Z-M1 isolement enregistré : sorti de l'attente, gardé dans l'état",
             "192.168.1.51" in e2["isolees"] and "192.168.1.51" not in att, (list(e2["isolees"]), att))
    # libération : jamais annulée par un reste « en attente »
    if hasattr(C, "_attente_noter"):
        C._attente_noter("192.168.1.51", {"raison": "essai"})
    with Remplacer(C, nft=lambda *a: subprocess.CompletedProcess(a, 0, "", ""), evenement=lambda *a, **k: None):
        try:
            C.liberer("192.168.1.51", auteur="essai")
        except TypeError:
            C.liberer("192.168.1.51")
    C._EN_ATTENTE.clear()
    e3 = C.charger_etat()
    verifier("Z-M1 libération : l'adresse ne revient pas par un reste « en attente »", "192.168.1.51" not in e3["isolees"],
             list(e3["isolees"]))


essai("Z-M1", z_m1)


# ================================================================ Z-M2 : 169.254/16 et 100.64/10 sans vue du réseau
def z_m2():
    # cache vidé = t à -inf (« jamais lu ») ; t=0 valait « lu au démarrage » : encore frais sur une machine < 30 s
    fichier = os.path.join(os.path.dirname(C.ETAT), "reseaux-internes.json")
    C._INTERNES_CACHE.update(t=float("-inf"), v=())
    with Remplacer(C, RESEAUX_INTERNES_ESSAI=None, dans_netns=lambda a: ["ianpf-commande-absente-essai"]):
        try:
            os.remove(fichier)
        except OSError:
            pass
        C._INTERNES_CACHE.update(t=float("-inf"), v=())
        verifier("Z-M2 sans vue du réseau ni relevé : 169.254.10.5 refusé (prérequis)",
                 not C.adresse_switch_permise("169.254.10.5"))
        r = P.switchs_conf_refuse(b"169.254.10.5 v2c\n")
        verifier("Z-M2 sans vue du réseau : raison DITE « reseau_invisible » (jamais une omission muette)",
                 r == "reseau_invisible", r)
        r = P.switchs_conf_refuse(b"8.8.8.8 v2c\n")
        verifier("Z-M2 adresse publique : toujours « contenu_refuse »", r == "contenu_refuse", r)
        ecr = getattr(C, "ecrire_reseaux_internes", None)
        if callable(ecr):
            with Remplacer(C, _ip_internes=lambda: [ipaddress.ip_network("169.254.10.0/24")]):
                ecr()
        C._INTERNES_CACHE.update(t=float("-inf"), v=())
        verifier("Z-M2 relevé écrit par l'agent (vue réelle) : lu par le service sans vue du réseau → 169.254.10.5 permis",
                 callable(ecr) and C.adresse_switch_permise("169.254.10.5"))
        C._INTERNES_CACHE.update(t=float("-inf"), v=())
        verifier("Z-M2 relevé : 169.254.99.5 (hors interfaces internes) toujours refusé",
                 not C.adresse_switch_permise("169.254.99.5"))
        try:
            os.remove(fichier)
        except OSError:
            pass
        C._INTERNES_CACHE.update(t=float("-inf"), v=())
        # restauration : le résumé NOMME le fichier écarté et sa raison
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as t:
            for rel, d in (("ianpf.conf", CONF_LOCALE.encode()), ("switchs.conf", b"169.254.10.5 v2c\n")):
                ti = tarfile.TarInfo(rel)
                ti.size, ti.mode = len(d), 0o600
                t.addfile(ti, io.BytesIO(d))
        entrees, infos = P.preparer_entrees(buf.getvalue())
        verifier("Z-M2 restauration : switchs.conf écarté AVEC sa raison (« reseau_invisible ») dans le résumé",
                 "switchs.conf" in infos.get("ignores", []) and
                 (infos.get("raisons_ignores") or {}).get("switchs.conf") == "reseau_invisible", infos)
    verifier("Z-M2 relevé écrit à chaque reappliquer (agent, toutes les 5 min) ; page : raison de chaque fichier écarté",
             "ecrire_reseaux_internes()" in texte("agent", "ianpf_commun.py")
             and "ignores_raisons" in texte("ui", "modules", "portail.py")
             and "ignores_raisons" in texte("ui", "gabarits", "portail.html"))


essai("Z-M2", z_m2)


# ================================================================ Z-B1 : masques posés après TOUTES les unités
def z_b1():
    s = texte("install.sh")
    i = s.find("ianpf_systeme.py installer-unites")
    j = s.find('ianpf-masquer-verrous" --creer', i if i >= 0 else len(s))
    verifier("Z-B1 installation neuve : masquage rejoué APRÈS l'écriture des unités Système", i >= 0 and j > i, (i, j))
    k = s.find("install -d -m 700 -o root -g root /var/lib/ianpf/regles")
    verifier("Z-B1 dossier des règles créé avant ses verrous", 0 <= k < s.find('ianpf-masquer-verrous" --creer'), k)
    try:
        import ianpf_verrous as V
        t = V.tmpfiles()
    except Exception as e:
        t = "erreur %s" % e
    verifier("Z-B1 tmpfiles : /run/ianpf (dossier) puis /run/ianpf/ssh-local.verrou créés à chaque démarrage",
             "d /run/ianpf " in t and "f /run/ianpf/ssh-local.verrou " in t
             and t.index("d /run/ianpf ") < t.index("f /run/ianpf/ssh-local.verrou "), t)
    try:
        m = V.masques("[Service]\nProtectSystem=strict\nStateDirectory=ianpf\nRuntimeDirectory=ianpf\n")
    except Exception as e:
        m = ["erreur %s" % e]
    verifier("Z-B1 RuntimeDirectory / StateDirectory : verrous de ces dossiers (inscriptibles par l'unité) non masqués",
             "/var/lib/ianpf/.verrou" not in m and "/run/ianpf/ssh-local.verrou" not in m
             and "/run/ianpf-maj.lock" in m, m)


essai("Z-B1", z_b1)


# ================================================================ Z-B2 : attentes bornées (journal des envois, IA)
def z_b2():
    faux = FauxFcntl(tout_tenu=True)
    vrai_p = getattr(P, "fcntl", None)
    try:
        P.fcntl = faux

        def fn(_f):
            P.journaliser("https://portail.exemple", {"x": 1}, "essai-z-b2")
        avec_verrou_simule(fn, faux)
        txt = open(P.JOURNAL_ENVOIS, encoding="utf-8").read() if os.path.exists(P.JOURNAL_ENVOIS) else ""
        verifier("Z-B2 journal des envois verrouillé par un autre : attente BORNÉE, ligne ajoutée quand même",
                 "essai-z-b2" in txt, txt[-200:])
    except RuntimeError as e:
        verifier("Z-B2 journal des envois : attente bornée", False, e)
    finally:
        P.fcntl = vrai_p
    import ianpf_ia as IA
    vrai_ia = getattr(IA, "fcntl", None)
    d = os.path.join(TMP, "ia")
    os.makedirs(d, exist_ok=True)
    try:
        IA.fcntl = faux

        def fn2(_f):
            try:
                with IA.VerrouIA(d):
                    return "pris"
            except OSError as e:
                return e
        r = avec_verrou_simule(fn2, faux)
        verifier("Z-B2 verrou de l'IA tenu : attente BORNÉE puis refus nommé (errno 11)",
                 isinstance(r, OSError) and getattr(r, "errno", None) == 11, r)
    except RuntimeError as e:
        verifier("Z-B2 verrou de l'IA : attente bornée", False, e)
    finally:
        IA.fcntl = vrai_ia


essai("Z-B2", z_b2)


# ================================================================ Z-B3 : fichiers des verrous dans la liste fermée
def z_b3():
    ad = texte("bin", "ianpf-adapter")
    fp = re.search(r'^FICHIERS_POSES=".*?"$', ad, re.S | re.M)
    cg = re.search(r"^chemin_gere\(\) \{.*?^\}", ad, re.S | re.M)
    dg = re.search(r"^dossier_gere\(\) \{.*?^\}", ad, re.S | re.M)
    if not (BASH and fp and cg and dg):
        verifier("Z-B3 fonctions de la liste fermée présentes (bash requis)", False)
        return
    rc, o, e = bash('SD=/s; TMPF=/t\n%s\n%s\n%s\n'
                    'for p in /t/ianpf-verrous.conf /s/ianpf-agent.service.d/ianpf-verrous.conf '
                    '/s/ianpf-a.service.d/autre.conf /s/x/../ianpf-a.service.d/ianpf-verrous.conf '
                    '/s/sshd.service.d/ianpf-verrous.conf; do chemin_gere "$p"; echo "$p=$?"; done; '
                    'dossier_gere /s/ianpf-agent.service.d; echo "d=$?"' % (fp.group(0), cg.group(0), dg.group(0)))
    verifier("Z-B3 tmpfiles.d/ianpf-verrous.conf et <unité ianpf>.d/ianpf-verrous.conf : dans la liste fermée "
             "(manifeste, défaits) ; rien d'autre", "/t/ianpf-verrous.conf=0" in o
             and "/s/ianpf-agent.service.d/ianpf-verrous.conf=0" in o and "/s/ianpf-a.service.d/autre.conf=1" in o
             and "/s/x/../ianpf-a.service.d/ianpf-verrous.conf=1" in o and "/s/sshd.service.d/ianpf-verrous.conf=1" in o
             and "d=0" in o, (o, e[-200:]))
    verifier("Z-B3 plus rien à masquer : ancien fichier retiré ; dossiers détournés (essai) : rien créé sur la machine",
             "elif [ -f \"$SD/$n.d/ianpf-verrous.conf\" ]" in ad
             and '-z "${IANPF_SYSTEMD_DIR:-}${IANPF_TMPFILES_DIR:-}' in ad)


essai("Z-B3", z_b3)


# ================================================================ Z-B4 / Z-B5 : variables d'essai
def z_b4_b5():
    try:
        sys.path.insert(0, AGENT)
        import ianpf_variables as VV
        f = VV.variables_essai_retirees
    except ImportError:
        f = C.variables_essai_retirees
    env = {"IANPF_AUTEUR": "administrateur", "IANPF_PF_SEC": "/tmp/sec", "IANPF_DROITS_UID_ROOT": "1000",
           "IANPF_LISTES_DIR": "/tmp/listes", "IANPF_BIN": "/opt/ianpf/bin", "IANPF_PONT_YAML": "/tmp/p.yaml",
           "IANPF_SAUV": "/etc/netplan/ianpf-sauvegarde-20261217_1200", "IANPF_HUB_BASE": "/tmp/x/../y.yaml",
           "IANPF_CONF": "/etc/ianpf/ianpf.conf", "PATH": "/bin"}
    e1 = dict(env)
    r = f(e1, production=True)
    verifier("Z-B5 IANPF_AUTEUR (auteur passé par le service d'actions) gardée en production",
             e1.get("IANPF_AUTEUR") == "administrateur", r)
    verifier("Z-B4 IANPF_PF_SEC et IANPF_DROITS_* (essais) retirées ; chemins hors valeur de production retirés",
             all(k in r for k in ("IANPF_PF_SEC", "IANPF_DROITS_UID_ROOT", "IANPF_LISTES_DIR", "IANPF_PONT_YAML",
                                  "IANPF_HUB_BASE")), r)
    verifier("Z-B4 chemins à leur valeur / forme de production gardés (IANPF_BIN, IANPF_SAUV, IANPF_CONF)",
             all(k in e1 for k in ("IANPF_BIN", "IANPF_SAUV", "IANPF_CONF")), e1)
    e2 = dict(env, IANPF_LISTES_DIR="/var/lib/ianpf", IANPF_BIN="/opt/ianpf/../tmp/bin")
    r2 = f(e2, production=True)
    verifier("Z-B4 IANPF_LISTES_DIR=/var/lib/ianpf gardée ; IANPF_BIN avec « .. » retirée",
             "IANPF_LISTES_DIR" in e2 and "IANPF_BIN" in r2, (r2, e2))
    if BASH:
        rc, o, e = bash('. "%s"; ianpf_production_unite() { return 0; }; export IANPF_AUTEUR=administrateur '
                        'IANPF_PF_SEC=/tmp/x IANPF_LISTES_DIR=/tmp/l IANPF_BIN=/opt/ianpf/bin; '
                        'ianpf_retirer_variables_essai; echo "a=${IANPF_AUTEUR:-retiree} s=${IANPF_PF_SEC:-retiree} '
                        'l=${IANPF_LISTES_DIR:-retiree} b=${IANPF_BIN:-retiree}"' % b(os.path.join(RACINE, "bin", "ianpf-conf.sh")))
        verifier("Z-B4/Z-B5 bash (bin/ianpf-conf.sh) : même règle", "a=administrateur s=retiree l=retiree b=/opt/ianpf/bin" in o,
                 (o[-200:], e[-200:]))
    # chaque programme Python du produit retire les variables AVANT sa première lecture
    mauvais = []
    noms = [os.path.join("agent", x) for x in os.listdir(AGENT) if x.endswith(".py")]
    noms += [os.path.join("bin", x) for x in os.listdir(os.path.join(RACINE, "bin"))]
    for rel in noms:
        if ".bak" in rel or ".tmp" in rel or not os.path.isfile(os.path.join(RACINE, rel)):
            continue
        s = texte(rel)
        if not (rel.endswith(".py") or s.startswith("#!/usr/bin/env python3")):
            continue
        lignes = s.split("\n")
        lu = next((i for i, l in enumerate(lignes) if re.search(r'os\.environ(\.get\(|\[)\s*"IANPF_', l)
                   and not l.lstrip().startswith("#")), None)
        if lu is None:
            continue
        imp = next((i for i, l in enumerate(lignes) if re.match(
            r"\s*(import ianpf_variables|import ianpf_commun|from ianpf_commun import|from ianpf_variables import)", l)),
            None)
        if imp is None or imp > lu:
            mauvais.append(rel)
    verifier("Z-B4 Python : chaque programme retire les variables d'essai AVANT sa 1re lecture", not mauvais, mauvais)
    mauvais = []
    for x in sorted(os.listdir(os.path.join(RACINE, "bin"))):
        p = os.path.join(RACINE, "bin", x)
        if ".bak" in x or ".tmp" in x or x == "ianpf-conf.sh" or not os.path.isfile(p):
            continue
        s = texte("bin", x)
        if not s.startswith("#!/bin/bash") and not s.startswith("#!/usr/bin/env bash"):
            continue
        lignes = s.split("\n")
        lu = next((i for i, l in enumerate(lignes) if re.search(r"\$\{?IANPF_", l) and not l.lstrip().startswith("#")),
                  None)
        if lu is None:
            continue
        src = next((i for i, l in enumerate(lignes) if re.search(r'^\s*(\[ -[fr] [^]]*ianpf-conf\.sh"? \] && )?\. '
                                                                  r'"?[^ ]*ianpf-conf\.sh', l)), None)
        if src is None or src > lu:
            mauvais.append(x)
    verifier("Z-B4 bash : chaque script retire les variables d'essai AVANT sa 1re lecture", not mauvais, mauvais)
    gel = texte("agent", "ianpf_inspection_gel.py")
    verifier("Z-B4 garde du gel : même règle (module commun), plus de copie qui retire tout",
             "import ianpf_variables" in gel and 'k.startswith("IANPF_")]' not in gel)


essai("Z-B4/Z-B5", z_b4_b5)


# ================================================================ Z-B6 : règles locales, retrait sûr
def z_b6():
    bonne = regle_ia('alert tcp any any -> $HOME_NET 445 (msg:"smb"; content:"abcdefgh";)', 9901041)
    mauvaise = regle_ia('alert tcp any any -> $HOME_NET 139 (msg:"nb"; content:"abcdefgh";)', 9901042) \
        .replace("priority:4;", "priority:1;")
    rel = "regles/ia-validees.rules"
    # non ASCII : rien retiré
    contenu = ("# règle é\n" + bonne + "\n").encode("utf-8")
    ecrire(rel, contenu)
    n = P.neutraliser_regles_locales(rel)
    verifier("Z-B6 fichier non ASCII : RIEN retiré (fichier intact), signalé",
             n == 0 and lire(rel) == contenu and rel in getattr(P, "REGLES_NON_JUGEES", []), (n, lire(rel)))
    # contrôle des règles de l'IA introuvable : rien retiré
    contenu = (bonne + "\n" + mauvaise + "\n").encode()
    ecrire(rel, contenu)
    garde = sys.modules.get("ianpf_ia")
    sys.modules["ianpf_ia"] = None
    try:
        n = P.neutraliser_regles_locales(rel)
    finally:
        if garde is not None:
            sys.modules["ianpf_ia"] = garde
        else:
            sys.modules.pop("ianpf_ia", None)
    verifier("Z-B6 contrôle introuvable (import impossible) : RIEN retiré", n == 0 and lire(rel) == contenu,
             (n, lire(rel)))
    # sid en double : la 2e occurrence retirée, le fichier obtenu passe le contrôle ENTIER
    ecrire(rel, (bonne + "\n" + bonne + "\n").encode())
    n = P.neutraliser_regles_locales(rel)
    apres = lire(rel) or b""
    verifier("Z-B6 sid en double : retiré, fichier obtenu accepté en ENTIER (plus jamais écarté pour toujours)",
             n == 1 and apres.count(b"9901041") == 1 and P.raison_non_restaurable(rel, apres, set()) == "", (n, apres))
    # règle refusée : retirée, gardée dans le dossier du service
    ecrire(rel, (bonne + "\n" + mauvaise + "\n").encode())
    n = P.neutraliser_regles_locales(rel)
    gardes = [x for x in os.listdir(P.DOSSIER) if x.startswith("regles-retirees-")]
    txt = "".join(open(os.path.join(P.DOSSIER, x), encoding="utf-8", errors="replace").read() for x in gardes)
    verifier("Z-B6 règle retirée : gardée (regles-retirees-<date>.txt), jamais perdue", n == 1 and "9901042" in txt,
             (n, gardes))
    # liste des omis jamais tronquée
    buf = io.BytesIO()
    nom = getattr(P, "OMIS_NOM", "ianpf-sauvegarde-omis.txt")
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for r, d in (("ianpf.conf", CONF_LOCALE.encode()), (nom, b"a" * 65530 + b"\nqos.json\n")):
            ti = tarfile.TarInfo(r)
            ti.size, ti.mode = len(d), 0o600
            t.addfile(ti, io.BytesIO(d))
    try:
        P.lire_archive(buf.getvalue())
        refus = False
    except P.ErreurPortail:
        refus = True
    verifier("Z-B6 liste des omis de plus de 64 Kio : archive refusée (jamais un dernier nom tronqué)", refus)
    # date fixe : deux sauvegardes identiques donnent la même liste des omis
    ecrire(rel, (bonne + "\n" + mauvaise + "\n").encode())
    dates = []
    for _ in range(2):
        clair = P.decompresser_borne(P.archive_conf([]))
        with tarfile.open(fileobj=io.BytesIO(clair), mode="r:") as t:
            m = [x for x in t.getmembers() if x.name == nom]
            dates.append(m[0].mtime if m else None)
        time.sleep(1.1)
    verifier("Z-B6 liste des omis : date FIXE (pas l'heure de la sauvegarde)", dates[0] is not None and dates[0] == dates[1],
             dates)


essai("Z-B6", z_b6)


# ================================================================ Z-B7 : levée de bannissement
def z_b7():
    etat = {"isolees": {}, "historique": [], "bannies": {"203.0.113.7": {}}, "exceptions": {}}

    def blanche(ip):   # l'administrateur annule l'exception PENDANT la pose de la liste blanche CrowdSec
        etat["exceptions"].pop(ip, None)
        return True
    with Remplacer(C, charger_etat=lambda: copy.deepcopy(etat), sauver_etat=lambda e: etat.update(copy.deepcopy(e)),
                   nft=lambda *a: subprocess.CompletedProcess(a, 0, "", ""),
                   _cscli=lambda *a: subprocess.CompletedProcess(a, 0, "1 decision(s) deleted", ""),
                   _liste_blanche_crowdsec=blanche, ensembles_ban=lambda ip: [], ou_est_bannie=lambda ip, e: [],
                   evenement=lambda *a, **k: None, prevenir=lambda *a, **k: None):
        C.debannir("203.0.113.7", "administrateur", "essai")
    verifier("Z-B7 exception annulée pendant la levée : jamais remise (relue sous la 2e prise)",
             "203.0.113.7" not in etat["exceptions"], etat["exceptions"])
    with Remplacer(C, nft=lambda *a: subprocess.CompletedProcess(a, 124, "", "")):
        reste = C.ou_est_bannie("203.0.113.7", [("inet", "ianpf", "bannis")])
    verifier("Z-B7 nft sans réponse (code 124) : présence INCONNUE, jamais « absente »", bool(reste), reste)
    rep = getattr(C, "reprendre_debannir_en_cours", None)
    vieux = "2026-01-01T00:00:00"
    etat2 = {"isolees": {}, "historique": [], "bannies": {}, "exceptions": {
        "203.0.113.8": {"jusqu_a": int(time.time()) + 3600, "auteur": "a", "cree": vieux, "en_cours": True},
        "203.0.113.9": {"jusqu_a": int(time.time()) + 3600, "auteur": "a", "cree": vieux, "en_cours": True}}}
    with Remplacer(C, charger_etat=lambda: copy.deepcopy(etat2), sauver_etat=lambda e: etat2.update(copy.deepcopy(e)),
                   _liste_blanche_crowdsec=lambda ip: ip.endswith(".8")):
        n = rep() if callable(rep) else -1
    ex = etat2["exceptions"]
    verifier("Z-B7 veille : levée interrompue reprise (liste blanche posée = exception ordinaire ; refusée = retirée)",
             n == 2 and "203.0.113.8" in ex and not ex["203.0.113.8"].get("en_cours") and "203.0.113.9" not in ex,
             (n, ex))
    verifier("Z-B7 l'agent reprend les levées interrompues à chaque tour de 5 min",
             "reprendre_debannir_en_cours" in texte("agent", "ianpf_agent.py"))


essai("Z-B7", z_b7)


# ================================================================ Z-B8 : révocation en bash pur
def z_b8():
    m = re.search(r"^empreinte_revoquee\(\) \{.*?^\}", texte("bin", "ianpf-maj"), re.S | re.M)
    if not (BASH and m):
        verifier("Z-B8 empreinte_revoquee présente (bash requis)", False, bool(m))
        return
    rc, o, e = bash('revoquees() { printf "SHA256:aaa\\nSHA256:bbb\\n"; }\n'
                    'grep() { return 2; }   # grep en erreur (fichier temporaire impossible, programme absent)\n'
                    '%s\nempreinte_revoquee SHA256:bbb; echo "r1=$?"; empreinte_revoquee SHA256:ccc; echo "r2=$?"; '
                    'empreinte_revoquee SHA256:bb; echo "r3=$?"' % m.group(0))
    verifier("Z-B8 révocation jugée sans grep ni fichier temporaire (grep en erreur : « révoquée » reste vrai)",
             "r1=0" in o and "r2=1" in o and "r3=1" in o, (o, e[-200:]))


essai("Z-B8", z_b8)


# ================================================================ Z-B9 : essais qui jouent le vrai cas
def z_b9():
    r = texte("banc", "essai-maj-retour-duree.sh")
    verifier("Z-B9 M1 : cas « budget nul » joué (le cas qui motive l'échec immédiat)",
             "M1b budget nul" in r and "DELAI_ESSAI=0 lancer_sante 1" in r)
    verifier("Z-B9 RES-2 : libellé = bornes réellement contrôlées (plus « débit ≥ 2 000/s »)",
             "débit ≥ 2 000/s" not in texte("banc", "essai-resilience.py"))
    v = texte("banc", "essai-verification-30a9359.py")
    verifier("Z-B9 DHCP : l'ancien essai ne prétend plus « oui jamais écrit » (vrai chemin joué ici, Z-H1)",
             "jamais « oui » durable" in v)


essai("Z-B9", z_b9)


# ================================================================ Z-B10 : état des unités relevé
def z_b10():
    g = charger_garde()
    verifier("Z-B10 la garde relève l'état des unités ianpf-* (systemd:unites)",
             "systemd:unites" in getattr(g, "RACINES", ()) and "systemd:unites" in texte("banc", "garde-hors-dossier.sh"))
    if not hasattr(g, "etat_unites"):
        verifier("Z-B10 relevé des unités joué", False)
        return
    vrai = subprocess.run
    sorties = ["ianpf-agent.service enabled enabled\nianpf-dhcp.service disabled enabled\n",
               "ianpf-agent.service enabled enabled\nianpf-dhcp.service masked enabled\n"]
    av, ap = os.path.join(TMP, "u-av"), os.path.join(TMP, "u-ap")
    for s, f in zip(sorties, (av, ap)):
        subprocess.run = lambda *a, **k: subprocess.CompletedProcess(a, 0, s, "")
        try:
            lignes = g.instantane(["systemd:unites"], {})
        finally:
            subprocess.run = vrai
        open(f, "w", encoding="utf-8").write("".join(l + "\n" for l in lignes))
    m = g.comparer("e", av, ap, {})
    verifier("Z-B10 unité MASQUÉE par un essai (aucun fichier relevé touché) : vue",
             any("ianpf-dhcp.service" in x for x in m), m)


essai("Z-B10", z_b10)


# ================================================================ P32F : écriture du produit hors root refusée partout
def p32f():
    # AA-M1 / AA-H1 (vérification de 9646e3b) : la barrière globale de 9646e3b/bc403a8 est RETIRÉE de la production ;
    # P32F reste fermé par : droits Unix (ianpf-verif-droits), « root exigé » en tête des programmes root, refus ciblé
    # dans les aides d'écriture root, et la preuve d'essai-sortie-json (aucun fichier « nobody » créé)
    try:
        import ianpf_variables as VV
    except ImportError:
        VV = None
    src = texte("agent", "ianpf_variables.py")
    verifier("P32F aucune barrière globale : ni crochet d'audit, ni os.open/open remplacés par ianpf_variables",
             VV is not None and "addaudithook" not in src and not re.search(r"^\s*(os\.open|builtins\.open|open)\s*=", src, re.M)
             and getattr(os.open, "__wrapped__", None) is None and os.open.__module__ in ("posix", "nt"))
    verifier("P32F aides sans effet de bord : exiger_root et refuser_hors_root",
             VV is not None and callable(getattr(VV, "exiger_root", None)) and callable(getattr(VV, "refuser_hors_root", None)))
    sj = texte("banc", "essai-sortie-json.py")
    verifier("P32F essai-sortie-json (root → nobody) : aucun fichier « nobody » sous les dossiers du produit après "
             "chaque point d'entrée", "P32F" in sj and '"/var/lib/ianpf", "/run/ianpf"' in sj)


essai("P32F", p32f)


def p32f_tube():
    # porte p32f : « TUBE-FERMÉ essai-verification-30a9359 : 1 ligne » = le LIBELLÉ d'un contrôle (OK) contenait le
    # message bash cherché par la garde (« cannot create temp file for here-document »). Aucun libellé affiché d'un
    # essai (verifier(…) / print(…) / v(…), première ligne) ne doit contenir un motif RE_TUBE_FERME.
    g = texte("banc", "garde-hors-dossier.sh")
    m = re.search(r"^RE_TUBE_FERME='([^']*)'", g, re.M)
    if not m:
        verifier("P32F motif RE_TUBE_FERME lu", False)
        return
    motif = re.compile(m.group(1))
    fautifs = []
    for f in sorted(os.listdir(os.path.join(RACINE, "banc"))):
        if not f.endswith(".py") or ".bak" in f:
            continue
        for n, l in enumerate(texte("banc", f).splitlines(), 1):
            if re.match(r"\s*(verifier|print|v|ok|controle)\(\s*f?[\"']", l) and motif.search(l.split("(", 1)[1].split(",")[0]):
                fautifs.append(f"{f}:{n}")
    verifier("P32F aucun libellé de contrôle ne contient un motif de tube fermé (vu : Y-B9 de 30a9359, porte p32f)",
             not fautifs, fautifs)


essai("P32F-TUBE", p32f_tube)


def preuves_reelles():
    # preuves RÉELLES hors batterie (jouées sous root Linux sur le banc) : présentes, syntaxe bash juste, jamais une carte
    # physique configurée (capture passive seulement), aucune écriture de PC simulé hors espace jetable
    for nom in ("preuve-dhcp-relais.sh", "preuve-services-sans-root.sh"):
        t = texte("banc", nom)
        bon = bool(t)
        if bon and BASH:
            rc, o, e = bash("bash -n '%s' && echo SYNTAXE-OK" % b(os.path.join(RACINE, "banc", nom)))
            bon = "SYNTAXE-OK" in o
        verifier(f"PREUVES {nom} présente, syntaxe bash juste", bon)
    d = texte("banc", "preuve-dhcp-relais.sh")
    verifier("PREUVES dhcp-relais : PC simulé par veth sur rp-sw1, capture passive (tcpdump -p) sur les cartes physiques, "
             "aucune commande ip qui touche une carte physique",
             "master br-sw1" in d and "tcpdump -p" in d and not re.search(r"\bip [^\n]*\b(eno|enp|wlp|wlan)[0-9]", d))


essai("PREUVES", preuves_reelles)


# ================================================================ TEXTES : 24 langues
def textes():
    langues = os.path.join(RACINE, "ui", "langues")
    noms = sorted(f[:-5] for f in os.listdir(langues) if f.endswith(".json") and len(f) == 7)
    manque = []
    for l in noms:
        po = json.load(open(os.path.join(langues, "portail", l + ".json"), encoding="utf-8"))
        if "{fichiers}" not in po.get("msg.portail_regles_non_jugees", ""):
            manque.append(l + ":msg.portail_regles_non_jugees")
        if not po.get("portail.rest_raison_reseau_invisible"):
            manque.append(l + ":portail.rest_raison_reseau_invisible")
    verifier("TEXTES nouveaux messages dans les 24 langues", len(noms) == 24 and not manque, manque[:10])


essai("TEXTES", textes)

shutil.rmtree(TMP, ignore_errors=True)
print("Bilan : %d réussis, %d échoués." % (OK[0], OK[1]))
sys.exit(1 if OK[1] else 0)
