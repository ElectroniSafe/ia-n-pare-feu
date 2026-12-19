#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE de la SUITE de la revue « restauration » du 17/12/2026 (après 937cc39) :
#   AB-M1  demande d'abonnement (clé saisie, offre) dans le dossier root masqué au service du portail, plus dans le
#          sien ; l'ancien emplacement n'est plus jamais lu (même défaut que PF-M1)
#   AB-H3  unités de l'abonnement durcies comme celles du portail (même défaut que PF-H3), réseau de la box gardé
#   AB-B2  dépôt de la demande et lancement sous un même verrou ; lancement en échec = demande effacée
#   GR-MIXTE  plus d'unité passagère MIXTE : appliquer / abandonner une restauration (sans réseau) sous un AUTRE nom
#          que relier / sauvegarder / ouvrir (espace de la box) ; les deux noms s'excluent
#   GR-DROITS  fichier NOUVEAU restauré : droits de l'installation (règles Suricata et listes 0644, domaine interne
#          0640, secrets des switchs et QoS 0600), jamais ceux de l'archive (0755)
# Aucun réseau, aucun root, aucun systemctl : lancer_unite et unite_active sont remplacés par des témoins.
#   python3 -I banc/essai-restauration-suite-171226.py [racine]
#   (racine : par défaut le dépôt ; sert à rejouer l'essai sur l'ANCIEN code (git archive 937cc39), qui doit échouer)
# Code de sortie 0 = tout passe.
# Licence : GPL-3.0-or-later
import ast, io, json, os, shutil, stat, sys, tempfile, time

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.dirname(ICI)
AGENT = os.path.join(RACINE, "agent")
TMP = tempfile.mkdtemp(prefix="ianpf-restauration-suite-")
ETC = os.path.join(TMP, "etc")
VAR = os.path.join(TMP, "var")
REST = os.path.join(TMP, "restauration")
for d in (os.path.join(VAR, "portail"), ETC, REST):
    os.makedirs(d)
os.environ.update(IANPF_CONF=os.path.join(ETC, "ianpf.conf"), IANPF_ETC=ETC, IANPF_VAR=VAR,
                  IANPF_JOURNAUX=os.path.join(TMP, "log"), IANPF_PORTAIL_CONF=os.path.join(ETC, "portail.json"),
                  IANPF_PORTAIL_DOSSIER=os.path.join(VAR, "portail"), IANPF_PORTAIL_SANS_SYSTEMCTL="1",
                  IANPF_EVTS=os.path.join(VAR, "evenements.jsonl"), IANPF_ETAT=os.path.join(VAR, "etat.json"),
                  IANPF_VERROU=os.path.join(VAR, ".verrou"), IANPF_RESTAURATION_DOSSIER=REST,
                  IANPF_ASSISTANCE_DOSSIER=os.path.join(VAR, "assistance"), IANPF_ASSISTANCE_SANS_UNITES="1")
open(os.path.join(ETC, "ianpf.conf"), "w", encoding="utf-8", newline="\n").write('MODE="banc"\nNETNS=rp-box\n')
sys.path.insert(0, AGENT)
import ianpf_commun as C          # noqa: E402,F401
import ianpf_portail as P         # noqa: E402
import ianpf_abonnement as AB     # noqa: E402
import ianpf_action as A          # noqa: E402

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


# constantes du CODE, lues avant toute redirection vers le dossier temporaire
DEMANDE_ABO_CODE = A.DEMANDE_ABONNEMENT
DOSSIER_REST_CODE = A.DOSSIER_RESTAURATION
DOSSIER_PORTAIL_CODE = A.DOSSIER_PORTAIL
DEMANDE_A_CODE = AB.DEMANDE_A

# témoins : aucun systemd
LANCES, ACTIVES, ECHEC_LANCEMENT = [], set(), [False]


def lancer_unite(unite, cmd, desc, netns=False, proprietes=()):
    vu = {"unite": unite, "cmd": list(cmd), "netns": netns, "proprietes": tuple(proprietes)}
    # contenu de la demande AU MOMENT du lancement (fichier déposé avant)
    for chemin in (A.DEMANDE_ABONNEMENT, A.DEMANDE_PORTAIL):
        if os.path.exists(chemin):
            vu.setdefault("demandes", []).append(chemin)
    LANCES.append(vu)
    return not ECHEC_LANCEMENT[0]


A.lancer_unite = lancer_unite
A.unite_active = lambda u: u in ACTIVES
A.DOSSIER_RESTAURATION = REST
A.DEMANDE_PORTAIL = os.path.join(REST, "demande.json")
A.DEMANDE_ABONNEMENT = os.path.join(REST, os.path.basename(DEMANDE_ABO_CODE))
A.DOSSIER_PORTAIL = os.path.join(VAR, "portail")
LICENCE = "ESSAI-BANC-2026-0001"


def proprietes_ok(pr):
    ecrit = [x.split("=", 1)[1] for x in pr if x.startswith("ReadWritePaths=")]
    chemins = " ".join(ecrit).split()
    return ("ProtectSystem=strict" in pr and "NoNewPrivileges=yes" in pr and "PrivateTmp=yes" in pr
            and any(x.startswith("MemoryMax=") for x in pr)
            and any(x.startswith("InaccessiblePaths=") and "/etc/ianpf/secrets" in x for x in pr)
            # W-B10 (vérification de 732d921) : « offres » n'a que le dossier du portail et le verrou (plus étroit)
            and set(chemins) <= {"/etc/ianpf", "/var/lib/ianpf", "-" + DOSSIER_REST_CODE, "/var/lib/ianpf/portail",
                                 "-/var/lib/ianpf/.verrou"})


def ab_m1():
    verifier("AB-M1 service d'actions : demande d'abonnement déposée dans le dossier root de la restauration "
             "(plus dans celui du service du portail)",
             os.path.dirname(DEMANDE_ABO_CODE) == DOSSIER_REST_CODE and not DEMANDE_ABO_CODE.startswith(DOSSIER_PORTAIL_CODE),
             DEMANDE_ABO_CODE)
    verifier("AB-M1 agent d'abonnement : demande lue dans le dossier de la restauration",
             os.path.dirname(DEMANDE_A_CODE) == P.DOSSIER_RESTAURATION, DEMANDE_A_CODE)
    # une demande posée par le service du portail à l'ANCIEN emplacement n'est jamais prise, et elle est effacée
    ancienne = os.path.join(P.DOSSIER, "abonnement-demande.json")
    open(ancienne, "w").write(json.dumps({"action": "activation", "licence": "PIEGE-PIEGE-PIEGE", "t": time.time()}))
    for p in (DEMANDE_A_CODE,):
        if os.path.exists(p):
            os.remove(p)
    try:
        AB.lire_demande("activation")
        r = "lue"
    except Exception as e:
        r = getattr(e, "code", type(e).__name__)
    verifier("AB-M1 demande déposée par le service du portail (ancien emplacement) : jamais lue, effacée",
             r == "demande_invalide" and not os.path.exists(ancienne), (r, os.path.exists(ancienne)))


def ab_h3():
    del LANCES[:]
    for op in ("offres", "etat", "resiliation", "reprise"):
        A.a_abonnement({"op": op})
    A.a_abonnement({"op": "paiement", "offre": "mois", "langue": "fr"})
    for p in (A.DEMANDE_ABONNEMENT,):
        if os.path.exists(p):
            os.remove(p)
    A.a_abonnement({"op": "activation", "licence": LICENCE})
    vus = [(l["cmd"][3] if len(l["cmd"]) > 3 else "?", l["unite"], l["netns"], proprietes_ok(l["proprietes"])) for l in LANCES]
    verifier("AB-H3 les 6 opérations de l'abonnement tournent durcies (système en lecture seule sauf /etc/ianpf, "
             "/var/lib/ianpf et le dossier de la restauration ; secrets masqués ; sans nouveaux privilèges)",
             len(vus) == 6 and all(v[3] for v in vus), vus)
    verifier("AB-H3 réseau de la box gardé (netns) pour chacune", len(vus) == 6 and all(v[2] is True for v in vus), vus)
    verifier("AB-H3 jamais d'écriture du dossier de l'interface ni de la racine",
             all(not any(x.startswith("ReadWritePaths=") and (" / " in " " + x.split("=", 1)[1] + " " or "/opt" in x)
                         for x in l["proprietes"]) for l in LANCES))


def ab_b2():
    for p in (A.DEMANDE_ABONNEMENT,):
        if os.path.exists(p):
            os.remove(p)
    del LANCES[:]
    A.a_abonnement({"op": "activation", "licence": LICENCE})
    l = LANCES[-1] if LANCES else {}
    st = os.stat(A.DEMANDE_ABONNEMENT) if os.path.exists(A.DEMANDE_ABONNEMENT) else None
    verifier("AB-B2 demande présente au lancement, dans le dossier de la restauration, 0600",
             A.DEMANDE_ABONNEMENT in l.get("demandes", []) and st is not None
             and (os.name == "nt" or stat.S_IMODE(st.st_mode) == 0o600), (l, st))
    # une demande en attente (pas encore lue) n'est jamais remplacée par une autre
    try:
        A.a_abonnement({"op": "paiement", "offre": "an", "langue": "fr"})
        r = "lancé"
    except A.Refus as e:
        r = e.code
    d = json.load(open(A.DEMANDE_ABONNEMENT, encoding="utf-8"))
    verifier("AB-B2 demande en attente : une 2e opération est refusée (« occupe »), la 1re demande intacte",
             r == "occupe" and d.get("action") == "activation", (r, d.get("action")))
    os.remove(A.DEMANDE_ABONNEMENT)
    ECHEC_LANCEMENT[0] = True
    try:
        try:
            A.a_abonnement({"op": "activation", "licence": LICENCE})
            r = "lancé"
        except A.Refus as e:
            r = e.code
    finally:
        ECHEC_LANCEMENT[0] = False
    verifier("AB-B2 lancement en échec : refus « occupe » et clé saisie effacée aussitôt",
             r == "occupe" and not os.path.exists(A.DEMANDE_ABONNEMENT), (r, os.path.exists(A.DEMANDE_ABONNEMENT)))


def gr_mixte():
    del LANCES[:]
    for p in (A.DEMANDE_PORTAIL,):
        if os.path.exists(p):
            os.remove(p)
    A.a_portail({"op": "sauvegarder"})
    A.a_portail({"op": "delier"})
    A.a_portail({"op": "restaurer", "code": "A" * 30})
    os.path.exists(A.DEMANDE_PORTAIL) and os.remove(A.DEMANDE_PORTAIL)
    A.a_portail({"op": "appliquer_restauration", "ancienne": False, "empreinte": "0123456789abcdef"})
    os.path.exists(A.DEMANDE_PORTAIL) and os.remove(A.DEMANDE_PORTAIL)
    A.a_portail({"op": "abandonner_restauration"})
    reseau, prive = {}, {}
    for l in LANCES:
        op = l["cmd"][3] if len(l["cmd"]) > 3 else "?"
        if l["netns"]:
            reseau.setdefault(l["unite"], []).append(op)
        if any(x.startswith("PrivateNetwork=yes") for x in l["proprietes"]):
            prive.setdefault(l["unite"], []).append(op)
    verifier("GR-MIXTE appliquer et abandonner : sans réseau (PrivateNetwork=yes), jamais dans l'espace de la box",
             sorted(sum(prive.values(), [])) == ["abandonner-restauration", "appliquer-restauration"]
             and not any(o in sum(reseau.values(), []) for o in ("abandonner-restauration", "appliquer-restauration")),
             (reseau, prive))
    verifier("GR-MIXTE aucune unité lancée à la fois dans l'espace de la box et sans réseau sous le même nom",
             not set(reseau) & set(prive) and reseau and prive, (reseau, prive))
    # les deux noms s'excluent : une opération sans réseau en cours bloque relier/sauvegarder/restaurer et inversement
    sans = list(prive)[0] if prive else ""
    ACTIVES.clear(); ACTIVES.add(sans)
    refus = []
    for p in ({"op": "sauvegarder"}, {"op": "restaurer", "code": "A" * 30}):
        try:
            A.a_portail(p); refus.append("lancé")
        except A.Refus as e:
            refus.append(e.code)
    ACTIVES.clear(); ACTIVES.add(A.UNITE_PORTAIL)
    for p in ({"op": "appliquer_restauration", "ancienne": False}, {"op": "abandonner_restauration"}):
        try:
            A.a_portail(p); refus.append("lancé")
        except A.Refus as e:
            refus.append(e.code)
    ACTIVES.clear()
    os.path.exists(A.DEMANDE_PORTAIL) and os.remove(A.DEMANDE_PORTAIL)
    verifier("GR-MIXTE les deux unités du portail s'excluent (« occupe » dans les deux sens)",
             refus == ["occupe"] * 4, refus)
    # l'interface voit l'opération sans réseau « en cours »
    src = open(os.path.join(RACINE, "ui", "modules", "portail.py"), encoding="utf-8").read()
    verifier("GR-MIXTE interface : « en cours » couvre aussi l'unité sans réseau",
             sans and ('"%s"' % sans) in src and "actif(UNITE_SANS_RESEAU)" in src, sans)


def gr_droits():
    shutil.rmtree(ETC); os.makedirs(ETC)
    open(os.path.join(ETC, "ianpf.conf"), "w", encoding="utf-8", newline="\n").write('MODE="banc"\nNETNS=rp-box\n')
    P.AVANT_RESTAURATION = os.path.join(REST, "avant-restauration.tar.gz")
    # W-B7 (vérification de 732d921) : seul regles/ia-validees.rules est restaurable (règle de l'IA, sid de la plage)
    entrees = {"regles/ia-validees.rules": (b'alert tcp any any -> $HOME_NET 445 (msg:"IA-N IA essai"; content:"abcdefgh"; '
                                            b'priority:4; sid:9901001; rev:1;)\n', 0o755),
               "menaces-locales.txt": (b"203.0.113.9\n", 0o755), "mail-domaine-interne.map": (b"exemple.test\n", 0o755),
               "switchs/192.168.1.2": (b"secret-snmp-123\n", 0o755), "qos.json": (b"{}", 0o755),
               "reseau.json": (b"{}", 0o755)}
    modes, vrai = {}, os.open

    def espion(chemin, flags, mode=0o777, **k):
        s = str(chemin)
        if s.endswith(".partiel"):
            modes[os.path.relpath(s[:-len(".partiel")], ETC).replace(os.sep, "/")] = mode
        return vrai(chemin, flags, mode, **k)
    os.open = espion
    try:
        P.appliquer_archive(entrees)
        e = "aucune erreur"
    except Exception as x:
        e = getattr(x, "code", type(x).__name__)
    finally:
        os.open = vrai
    attendus = {"regles/ia-validees.rules": 0o644, "menaces-locales.txt": 0o644, "mail-domaine-interne.map": 0o640,
                "switchs/192.168.1.2": 0o600, "qos.json": 0o600, "reseau.json": 0o640}
    verifier("GR-DROITS fichiers nouveaux restaurés : droits de l'installation (règles Suricata et listes 0644, domaine "
             "interne 0640, secrets des switchs et QoS 0600, autres 0640), jamais 0755",
             e == "aucune erreur" and modes == attendus, (e, {k: oct(v) for k, v in modes.items()}))
    verifier("GR-DROITS jamais de bit d'exécution ni d'écriture du groupe ou des autres",
             modes and all(not (m & 0o133) for m in modes.values()), {k: oct(v) for k, v in modes.items()})


for nom, f in (("AB-M1", ab_m1), ("AB-H3", ab_h3), ("AB-B2", ab_b2), ("GR-MIXTE", gr_mixte), ("GR-DROITS", gr_droits)):
    essai(nom, f)
shutil.rmtree(TMP, ignore_errors=True)
print(f"Bilan : {OK[0]} réussis, {OK[1]} échoués.")
sys.exit(1 if OK[1] else 0)
