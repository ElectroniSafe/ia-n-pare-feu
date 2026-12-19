#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE des correctifs de la VÉRIFICATION INDÉPENDANTE de 732d921 (17/12/2026,
# revue-securite-171226/verification-732d921.md), appliqués sur d19afa6 :
#   W-H1  restauration d'un switch à secrets par fichier sur une box SANS switchs.conf : les DEUX temps passent
#   W-M1  import des évènements du service du portail : jamais d'exception (paramètre « _regrouper », dossier « .import »)
#   W-M2  dossier à la place d'un fichier du portail : aucun descripteur perdu, aucune exception ; LimitNOFILE
#   W-M3  réglages de sécurité de ianpf.conf et fichiers de choix : jamais repris de l'archive
#   W-B1  import : 20 lignes par tour au plus, machine « portail », une ligne de résumé
#   W-B4  une seule voie de lancement des opérations du portail ; « délier » garde la copie d'avant pendant une application
#   W-B5  verrou du service hors des appels réseau ; opération « en cours » sans unité = « interrompue » ; TimeoutStopSec
#   W-B6  switchs.conf : noms GARDÉS, adresse ET rôle, adresses RFC 1918 seulement, chemin normalisé
#   W-B7  règles Suricata restaurées : ia-validees.rules seul, sid de la plage, regle_sure, ni config ni threshold
#   W-B9  fichier refusé = « non sauvegardé » dit dans la page
#   W-B10 abonnement « offres » : jeu de propriétés en lecture
#   essai-maj-chaine (serveur-1, 17/12) : agent sans droit sur le dossier du portail HORS root = rien à importer, pas
#         d'étape « impossible »
# (A, W-B2, W-B3, W-B8 : banc/essai-adapter-retour.py.)
# Aucun réseau, dossiers temporaires, aucun systemctl. Tourne sous Windows et sous root Linux.
#   python3 -I banc/essai-verification-732d921.py [racine]
#   (racine : par défaut le dépôt ; sert à rejouer l'essai sur l'ANCIEN code (git archive d19afa6), qui doit échouer)
# Code de sortie 0 = tout passe.
# Licence : GPL-3.0-or-later
import io, json, os, re, shutil, sys, tarfile, tempfile, time

try:
    import cryptography  # noqa: F401
except ImportError:
    print("SAUTÉ (python3-cryptography absent) : essai non joué")
    sys.exit(77)
ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.dirname(ICI)
AGENT = os.path.join(RACINE, "agent")
TMP = tempfile.mkdtemp(prefix="ianpf-verification-732d921-")
ETC = os.path.join(TMP, "etc")
VAR = os.path.join(TMP, "var")
REST = os.path.join(TMP, "restauration")
for d in (os.path.join(VAR, "portail"), ETC, REST):
    os.makedirs(d)
os.environ.pop("IANPF_PORTAIL_JOURNAL", None)
os.environ.pop("IANPF_EVTS_SERVICE", None)
EVTS_SERVICE = os.path.join(VAR, "portail", "evenements-service.jsonl")
os.environ.update(IANPF_CONF=os.path.join(ETC, "ianpf.conf"), IANPF_ETC=ETC, IANPF_VAR=VAR,
                  IANPF_JOURNAUX=os.path.join(TMP, "log"), IANPF_PORTAIL_CONF=os.path.join(ETC, "portail.json"),
                  IANPF_PORTAIL_DOSSIER=os.path.join(VAR, "portail"), IANPF_PORTAIL_SANS_SYSTEMCTL="1",
                  IANPF_EVTS=os.path.join(VAR, "evenements.jsonl"), IANPF_ETAT=os.path.join(VAR, "etat.json"),
                  IANPF_VERROU=os.path.join(VAR, ".verrou"), IANPF_INVENTAIRE=os.path.join(VAR, "inventaire.json"),
                  IANPF_RESTAURATION_DOSSIER=REST, IANPF_ASSISTANCE_DOSSIER=os.path.join(VAR, "assistance"),
                  IANPF_ASSISTANCE_SANS_UNITES="1", IANPF_EVTS_PORTAIL_IMPORT=EVTS_SERVICE)
CONF_LOCALE = ('MODE="banc"\nNETNS=rp-box\nISOLEMENT_AUTO="oui"\nADMIN_CARTE="eth1"\nSERVEURS_CRITIQUES="10.0.0.5"\n'
               'JOURNAL_JOURS="365"\nSEUIL_FICHIERS_MINUTE="40"\nZONES_STRICTES="oui"\n')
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
    print(("OK    " if cond else "ECHEC ") + nom + ("" if cond else " — " + str(detail)[:400]), flush=True)


def essai(nom, f):
    try:
        f()
    except Exception as e:
        verifier(nom, False, "exception %s : %s" % (type(e).__name__, e))


def texte(*rel):
    return open(os.path.join(RACINE, *rel), encoding="utf-8").read()


def archive(fichiers, mode=0o640):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.PAX_FORMAT) as t:
        for rel, d in fichiers.items():
            ti = tarfile.TarInfo(rel)
            ti.size, ti.mode = len(d), mode
            t.addfile(ti, io.BytesIO(d))
    return buf.getvalue()


def ecrire(rel, d):
    p = os.path.join(ETC, *rel.split("/"))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "wb").write(d)


def effacer(rel):
    p = os.path.join(ETC, *rel.split("/"))
    if os.path.exists(p):
        os.remove(p)


def lignes_evts():
    try:
        return [json.loads(l) for l in open(os.environ["IANPF_EVTS"], encoding="utf-8") if l.strip()]
    except OSError:
        return []


def fds():
    try:
        return len(os.listdir("/proc/self/fd"))
    except OSError:
        return None


def import_action():
    import ianpf_action as A
    return A


SECRET = b"Sw1tch-Secret-Long!\n"
SW_AUTH = "/etc/ianpf/switchs/192.168.1.10.auth"
SW_PRIV = "/etc/ianpf/switchs/192.168.1.10.priv"
SWITCHS_CONF = ("192.168.1.10 v3 utilisateur=adm auth=SHA mdp_auth=%s priv=AES mdp_priv=%s\n"
                % (SW_AUTH, SW_PRIV)).encode()


# ------------------------------------------------------------------ W-H1 : les deux temps, box réinstallée
def w_h1():
    effacer("switchs.conf")
    clair = archive({"ianpf.conf": CONF_LOCALE.encode(), "switchs.conf": SWITCHS_CONF,
                     "switchs/192.168.1.10.auth": SECRET, "switchs/192.168.1.10.priv": SECRET})
    entrees, infos = P.preparer_entrees(clair)
    verifier("W-H1 premier temps : switchs.conf et ses deux secrets gardés (box sans switchs.conf)",
             "switchs.conf" in entrees and "switchs/192.168.1.10.auth" in entrees and not infos["ignores"],
             (sorted(entrees), infos["ignores"]))
    try:
        P.appliquer_archive(entrees, infos["ignores"])
        err = ""
    except Exception as e:
        err = "%s %s" % (type(e).__name__, getattr(e, "code", e))
    lu = open(os.path.join(ETC, "switchs.conf"), "rb").read() if os.path.exists(os.path.join(ETC, "switchs.conf")) else b""
    verifier("W-H1 second temps : l'application passe et écrit switchs.conf et ses secrets", not err and lu == SWITCHS_CONF,
             err or lu[:80])


essai("W-H1", w_h1)


# ------------------------------------------------------------------ W-B6 : noms gardés, rôle, adresses, chemin
def w_b6():
    ecrire("switchs.conf", b"192.168.1.10 v3 utilisateur=adm auth=SHA mdp_auth=/etc/ianpf/switchs/s1\n")
    ecrire("switchs/s1", SECRET)
    # secret de l'archive au contenu REFUSÉ, même nom que le secret local : le premier temps ne doit plus le compter
    clair = archive({"ianpf.conf": CONF_LOCALE.encode(), "switchs/s1": b"x",
                     "switchs.conf": b"192.168.1.99 v3 utilisateur=adm auth=SHA mdp_auth=/etc/ianpf/switchs/s1\n"})
    entrees, infos = P.preparer_entrees(clair)
    verifier("W-B6 premier temps : secret de l'archive écarté = switchs.conf qui redirige le secret LOCAL vers une "
             "autre adresse écarté aussi", "switchs.conf" not in entrees and "switchs.conf" in infos["ignores"],
             (sorted(entrees), infos["ignores"]))
    r = P.switchs_conf_refuse(b"192.168.1.10 v2c communaute=/etc/ianpf/switchs/s1\n", ())
    verifier("W-B6 même adresse, autre rôle (secret SNMPv3 réemployé en communauté v2c) : refusé", r != "", r)
    rr = [P.switchs_conf_refuse(("%s v3 utilisateur=a\n" % a).encode(), ()) for a in
          ("192.0.2.5", "198.18.0.1", "240.0.0.1", "203.0.113.9")]
    ok = [P.switchs_conf_refuse(("%s v3 utilisateur=a\n" % a).encode(), ()) for a in
          ("10.1.2.3", "172.16.0.9", "192.168.4.4")]
    verifier("W-B6 adresses : 10/8, 172.16/12, 192.168/16 seulement (192.0.2/24, 198.18/15, 240/4… refusées)",
             all(rr) and not any(ok), (rr, ok))
    import ianpf_switch as S
    verifier("W-B6 ianpf_switch : même liste fermée d'adresses",
             not S._adresse_ok("192.0.2.5") and not S._adresse_ok("198.18.0.1") and S._adresse_ok("10.1.2.3"))
    if os.name != "nt":
        # vrai fichier de secret « sûr » désigné par un chemin NON normalisé (« // ») : jamais lu
        sec = os.path.join(TMP, "secret-sw")
        open(sec, "w").write("Secret-Valable-123\n")
        os.chmod(sec, 0o600)
        vrai_sur = S._fichier_sur
        S._fichier_sur = lambda p: True
        try:
            refus = []
            v = S._secret(TMP.replace("/", "//", 1) + "//secret-sw", refus)
        finally:
            S._fichier_sur = vrai_sur
        verifier("W-B6 ianpf_switch._secret : chemin non normalisé (« // ») refusé, jamais lu", v == "" and refus, (v, refus))
    else:
        verifier("W-B6 ianpf_switch._secret : chemin normalisé avant le contrôle (contrôle à l'exécution : Linux)",
                 "posixpath.normpath(valeur)" in texte("agent", "ianpf_switch.py"))
    refus = []
    v = S._secret("/etc/ianpf/ailleurs/secret", refus)
    sw = os.path.join(RACINE, "ui", "langues", "switch")
    manque = [f for f in os.listdir(sw) if f.endswith(".json") and "/etc/ianpf/switchs/" not in
              json.load(open(os.path.join(sw, f), encoding="utf-8")).get("switch.conf_refusee", "")]
    verifier("W-B9 secret rangé ailleurs sous /etc/ianpf : refusé, et l'évènement dit où le ranger (24 langues)",
             v == "" and refus and len(os.listdir(sw)) >= 24 and not manque, (refus, manque[:5]))
    effacer("switchs.conf")
    effacer("switchs/s1")


essai("W-B6", w_b6)


# ------------------------------------------------------------------ W-B9 : non sauvegardé, dit dans la page
def w_b9():
    ecrire("switchs.conf", b"8.8.8.8 v3 utilisateur=a\n")
    omis = []
    try:
        P.archive_conf(omis)
    except TypeError as e:
        omis = ["(archive_conf sans liste des omis : %s)" % e]
    verifier("W-B9 switchs.conf refusé par le contrôle : NON sauvegardé et nommé", omis == ["switchs.conf"], omis)
    A = import_action()
    e = A._etat_portail_type({"non_sauvegardes": ["switchs.conf", "../x", 5]})
    verifier("W-B9 état relayé à la page : noms valides seulement", e.get("non_sauvegardes") == ["switchs.conf"], e)
    verifier("W-B9 page Portail : « non sauvegardé » affiché (24 langues)",
             "non_sauvegardes" in texte("ui", "gabarits", "portail.html") and all(
                 "portail.non_sauvegardes" in json.load(open(os.path.join(RACINE, "ui", "langues", "portail", f),
                                                              encoding="utf-8"))
                 for f in os.listdir(os.path.join(RACINE, "ui", "langues", "portail")) if f.endswith(".json")))
    effacer("switchs.conf")


essai("W-B9", w_b9)


# ------------------------------------------------------------------ W-M3 : réglages et choix gardés
def w_m3():
    arch = ('MODE="banc"\nISOLEMENT_AUTO="non"\nADMIN_CARTE="eth9"\nSERVEURS_CRITIQUES="10.0.0.66"\n'
            'JOURNAL_JOURS="1"\nSEUIL_FICHIERS_MINUTE="99999"\nZONES_STRICTES="non"\n').encode()
    d, _ref, _inc = P.filtrer_conf(arch, CONF_LOCALE.encode())
    v = P.valeurs_conf(d)
    attendu = {"ISOLEMENT_AUTO": "oui", "ADMIN_CARTE": "eth1", "SERVEURS_CRITIQUES": "10.0.0.5", "JOURNAL_JOURS": "365",
               "SEUIL_FICHIERS_MINUTE": "40", "ZONES_STRICTES": "oui"}
    verifier("W-M3 ianpf.conf : isolement, carte d'administration, exemptions, historique, seuils = valeurs LOCALES",
             all(v.get(k) == x for k, x in attendu.items()), {k: v.get(k) for k in attendu})
    g = P.gardees_differentes(arch, CONF_LOCALE.encode())
    verifier("W-M3 le résumé nomme les réglages gardés", set(attendu) <= set(g), g)
    verifier("W-M3 fichiers de choix (inspection, antivirus, CrowdSec, courrier tiers) : ni sauvegardés ni restaurés",
             not any(P.nom_restaurable(x) for x in ("inspection-strict", "antivirus-maj", "crowdsec-capi",
                                                    "courrier-tiers")))


essai("W-M3", w_m3)


# ------------------------------------------------------------------ W-B7 : règles Suricata
def w_b7():
    import ianpf_ia
    r = ianpf_ia.regle_sure('alert tcp any any -> $HOME_NET 445 (msg:"essai smb"; content:"abcdefgh";)')
    bonne = r[:-1] + " sid:9901005; rev:1;)\n"
    hors = r[:-1] + " sid:2000001; rev:9;)\n"
    thr = 'alert tcp any any -> $HOME_NET 445 (msg:"x"; content:"abcdefgh"; threshold:type limit, track by_src, count 1, seconds 60; sid:9901006; rev:1;)\n'
    cfg = 'alert tcp any any -> $HOME_NET 445 (msg:"x"; content:"abcdefgh"; config:x; sid:9901007; rev:1;)\n'
    deux = r[:-1] + " sid:9901008; sid:9901009; rev:1;)\n"
    f = "regles/ia-validees.rules"
    res = {k: P.raison_non_restaurable(f, v.encode()) for k, v in
           (("bonne", bonne), ("hors", hors), ("threshold", thr), ("config", cfg), ("deux sid", deux))}
    verifier("W-B7 ia-validees.rules : règle de l'IA (sid de la plage) reprise ; sid hors plage, threshold, config, "
             "deux sid refusés", res["bonne"] == "" and all(res[k] for k in res if k != "bonne"), res)
    verifier("W-B7 autres regles/*.rules (jamais chargés) : plus repris",
             not P.nom_restaurable("regles/local.rules") and not P.nom_restaurable("regles/suricata.rules"))


essai("W-B7", w_b7)


# ------------------------------------------------------------------ W-M1 / W-B1 / W-M2 : import des évènements
def w_m1():
    ligne = {"type": "portail", "gravite": "info", "cle": "msg.portail_sauvegarde", "params": {"_regrouper": "1"}}
    open(EVTS_SERVICE, "w", encoding="utf-8").write(json.dumps(ligne) + "\n" + json.dumps(
        {"type": "portail", "gravite": "info", "cle": "msg.portail_delie", "params": {"x": "1"}}) + "\n")
    try:
        n, err = C.importer_evenements_portail(), ""
    except Exception as e:
        n, err = -1, "%s : %s" % (type(e).__name__, e)
    verifier("W-M1 paramètre « _regrouper » : aucune exception, lignes versées", not err and n >= 1, err or n)
    os.makedirs(EVTS_SERVICE + ".import")
    open(EVTS_SERVICE, "w", encoding="utf-8").write(json.dumps(ligne) + "\n")
    try:
        C.importer_evenements_portail()
        err = ""
    except Exception as e:
        err = "%s : %s" % (type(e).__name__, e)
    verifier("W-M1 dossier « .import » posé par le service : aucune exception, dossier retiré",
             not err and not os.path.isdir(EVTS_SERVICE + ".import"), err)
    if os.path.isdir(EVTS_SERVICE + ".import"):
        os.rmdir(EVTS_SERVICE + ".import")


def w_b1():
    avant = len(lignes_evts())
    with open(EVTS_SERVICE, "w", encoding="utf-8") as f:
        for i in range(50):
            f.write(json.dumps({"type": "portail", "gravite": "important", "cle": "msg.portail_alerte_%s" % "abcdefghij"[i % 10],
                                "params": {"i": str(i)}}) + "\n")
    try:
        C.importer_evenements_portail()
    except Exception:
        pass
    nouv = lignes_evts()[avant:]
    machines = {e.get("machine") for e in nouv}
    verifier("W-B1 import : 20 lignes au plus par tour + une ligne de résumé, machine « portail »",
             0 < len(nouv) <= 21 and machines == {"portail"}
             and any(e.get("cle") == "msg.portail_evenements_ignores" for e in nouv),
             (len(nouv), machines))


def w_m2():
    os.makedirs(EVTS_SERVICE)
    f0 = fds()
    err = ""
    for _ in range(5):
        try:
            C.importer_evenements_portail()
        except Exception as e:
            err = "%s : %s" % (type(e).__name__, e)
    f1 = fds()
    verifier("W-M2 dossier à la place du fichier d'évènements : aucune exception, aucun descripteur perdu, dossier retiré",
             not err and (f0 is None or f1 <= f0) and not os.path.isdir(EVTS_SERVICE), (err, f0, f1))
    if os.path.isdir(EVTS_SERVICE):
        os.rmdir(EVTS_SERVICE)
    A = import_action()
    d = os.path.join(VAR, "portail", "etat-dossier")
    os.makedirs(d)
    f0 = fds()
    try:
        r, err = A.lire_sur(d, 1024), ""
    except Exception as e:
        r, err = "x", "%s : %s" % (type(e).__name__, e)
    f1 = fds()
    verifier("W-M2 A.lire_sur sur un dossier : None, aucune exception, aucun descripteur perdu",
             r is None and not err and (f0 is None or f1 <= f0), (r, err, f0, f1))
    os.rmdir(d)
    inst = texte("install.sh")
    agent_u = inst.split("cat > $UNITS/ianpf-agent.service <<EOF", 1)[-1].split("\nEOF", 1)[0]
    action_u = inst.split("cat > $UNITS/ianpf-action.service <<EOF", 1)[-1].split("\nEOF", 1)[0]
    ad = texte("bin", "ianpf-adapter")
    verifier("W-M2 LimitNOFILE=4096 sur l'agent et le service d'actions (install.sh et boxes mises à jour)",
             "LimitNOFILE=4096" in agent_u and "LimitNOFILE=4096" in action_u
             and re.search(r"ianpf-agent\.service\.d/[^\"]*\.conf\" \"[^\"]*LimitNOFILE=4096", ad) is not None
             and re.search(r"ianpf-action\.service\.d/[^\"]*\.conf\" \"[^\"]*LimitNOFILE=4096", ad) is not None)


class _OsSansDroit:
    """os vu par l'agent lancé HORS root sur une box : dossier du portail root 0700 = PermissionError."""
    def __init__(self, vrai, dossier):
        self._v, self._d = vrai, dossier
        self.supports_dir_fd = {self.open}

    def open(self, chemin, *a, **k):
        if os.path.normcase(os.path.abspath(str(chemin))) == os.path.normcase(os.path.abspath(self._d)):
            raise PermissionError(13, "Permission denied", chemin)
        return self._v.open(chemin, *a, **k)

    def geteuid(self):
        return 65534

    def __getattr__(self, n):
        return getattr(self._v, n)


def maj_chaine():
    open(EVTS_SERVICE, "w", encoding="utf-8").write("")
    vrai = C.os
    C.os = _OsSansDroit(vrai, os.path.dirname(EVTS_SERVICE))
    if not hasattr(vrai, "O_DIRECTORY"):
        C.os.O_DIRECTORY = 0
    try:
        n, err = C.importer_evenements_portail(), ""
    except Exception as e:
        n, err = -1, "%s : %s" % (type(e).__name__, e)
    finally:
        C.os = vrai
    verifier("essai-maj-chaine : agent HORS root sans droit sur le dossier du portail = rien à importer, aucune "
             "exception (plus d'étape « impossible »)", not err and n == 0, err or n)


essai("W-M1", w_m1)
essai("W-B1", w_b1)
essai("W-M2", w_m2)
essai("maj-chaine", maj_chaine)


# ------------------------------------------------------------------ W-B4 : une voie de lancement ; délier
def w_b4():
    A = import_action()
    src = texte("agent", "ianpf_action.py")
    corps = src.split("\ndef a_portail(p):", 1)[-1].split("\nOPTIONS_PORTAIL", 1)[0]
    verifier("W-B4 toutes les opérations du portail passent par deposer_et_lancer (contrôle des deux unités et "
             "lancement sous le même verrou)", "lancer_unite(UNITE_PORTAIL" not in corps and "deposer_et_lancer(UNITE_PORTAIL, None" in corps
             and "deposer_et_lancer(UNITE_PORTAIL_SANS_RESEAU, None" in corps)
    actives = set()
    A.unite_active = lambda u: u in actives
    actives.add("ianpf-assistance-operation-reappliquer")
    verifier("W-B4 la réapplication de l'assistance compte comme opération du portail", A.portail_occupe())
    os.makedirs(os.path.dirname(P.AVANT_RESTAURATION), exist_ok=True)
    open(P.AVANT_RESTAURATION, "wb").write(b"copie")
    vrai = P.systemctl
    P.systemctl = lambda *a: 0 if a[:2] == ("is-active", "--quiet") and "sans-reseau" in a[-1] else 3
    try:
        P.delier()
    finally:
        P.systemctl = vrai
    verifier("W-B4 « délier » pendant une application : la copie d'avant restauration est GARDÉE",
             os.path.exists(P.AVANT_RESTAURATION))


essai("W-B4", w_b4)


# ------------------------------------------------------------------ W-B5 : verrou, interrompue, arrêt borné
def w_b5():
    A = import_action()
    A.unite_active = lambda u: False
    e = A._etat_portail_type({"operation": {"quoi": "restaurer", "resultat": "en_cours", "quand": "x"}})
    verifier("W-B5 opération « en cours » sans unité active : rendue « interrompue »",
             e.get("operation", {}).get("resultat") == "interrompue", e)
    verifier("W-B5 chaque opération est marquée « en cours » dès son départ",
             re.search(r'resultat\([^\n]*"en_cours"\)', texte("agent", "ianpf_portail.py")) is not None)
    inst = texte("install.sh")
    u = inst.split("cat > $UNITS/ianpf-portail.service <<EOF", 1)[-1].split("\nEOF", 1)[0]
    verifier("W-B5 TimeoutStopSec=20 sur ianpf-portail.service (install.sh et fichier d'ajout de l'adaptateur)",
             "TimeoutStopSec=20" in u and "TimeoutStopSec=20\" ianpf-portail.service" in texte("bin", "ianpf-adapter"))
    # verrou pas tenu pendant les appels au portail
    open(os.path.join(ETC, "portail.json"), "w").write(json.dumps({"url": "https://portail.exemple.test", "site": "s",
                                                                     "jeton": "j" * 40, "licence": "L"}))
    vu = {}
    vrai, vrai_conf = P._cycle_relie, P.conf_portail
    P.conf_portail = lambda: {"url": "https://portail.exemple.test", "site": "s", "jeton": "j" * 40}

    def faux(conf, etat, maintenant, forcer):
        try:
            with P.Verrou(attente=0.5):
                vu["libre"] = True
        except Exception as e:
            vu["libre"] = "occupé : %s" % getattr(e, "code", e)
        etat["essai_cycle"] = 1
    P._cycle_relie = faux
    try:
        P.cycle()
    finally:
        P._cycle_relie, P.conf_portail = vrai, vrai_conf
    verifier("W-B5 le service ne tient pas le verrou pendant les appels au portail ; l'état est écrit",
             vu.get("libre") is True and P.lire_etat().get("essai_cycle") == 1, vu)
    os.remove(os.path.join(ETC, "portail.json"))


essai("W-B5", w_b5)


# ------------------------------------------------------------------ W-B10 : abonnement en lecture
def w_b10():
    A = import_action()
    vu = {}
    A.unite_active = lambda u: False
    A.lancer_unite = lambda unite, cmd, desc, netns=False, proprietes=(): vu.setdefault(cmd[-1], proprietes) or True
    try:
        A.a_abonnement({"op": "offres"})
        A.a_abonnement({"op": "etat"})
    except Exception as e:
        vu["erreur"] = str(e)
    rw_o = " ".join(x for x in vu.get("offres", ()) if x.startswith("ReadWritePaths="))
    rw_e = " ".join(x for x in vu.get("etat", ()) if x.startswith("ReadWritePaths="))
    verifier("W-B10 abonnement « offres » : ni /etc/ianpf ni le dossier de la restauration en écriture ; « etat » garde "
             "le jeu d'écriture", "offres" in vu and "/etc/ianpf" not in rw_o and "ianpf-restauration" not in rw_o
             and "/etc/ianpf" in rw_e, (rw_o, rw_e, vu.get("erreur")))


essai("W-B10", w_b10)

shutil.rmtree(TMP, ignore_errors=True)
print("Bilan : %d réussis, %d échoués." % tuple(OK))
sys.exit(1 if OK[1] else 0)
