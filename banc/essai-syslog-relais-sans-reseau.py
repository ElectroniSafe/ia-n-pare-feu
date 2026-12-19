#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE (porte) : le relais des journaux distants (unité ianpf-syslog-relais) n'a besoin
# d'AUCUN réseau, donc PrivateNetwork=yes est le bon confinement (P14B-SYSLOG, passage 14 bis, 10/12/2026).
# Partage des rôles prouvé ici :
#   ianpf-syslog-relais  lit le journal des évènements (et eve.json de Suricata si choisi), écrit des lignes RFC 5424
#                        dans le fichier d'envoi /var/log/ianpf/syslog-distant.log. Rien d'autre.
#   ianpf-syslog         instance rsyslog DÉDIÉE : lit ce seul fichier (imfile) et l'envoie au serveur syslog
#                        configuré (omfwd). C'est ELLE, et elle seule, qui a besoin du réseau.
#   R1  unité du relais (avec et sans espace de noms du banc) : PrivateNetwork=yes, RestrictAddressFamilies=AF_UNIX,
#       aucun NetworkNamespacePath ni IPAddressAllow (qui rouvriraient un réseau)
#   R2  unité d'envoi : familles AF_INET/AF_INET6 (elle seule) ; sa configuration ne lit QUE le fichier d'envoi
#       (un seul imfile, sur SORTIE_SYSLOG) et envoie par omfwd à l'adresse configurée
#   R3  le relais tourne (boucle relais() réelle, une passe) avec TOUT accès réseau interdit (socket hors AF_UNIX,
#       résolution de nom, connexion) : la ligne arrive dans le fichier d'envoi, zéro tentative réseau
#   R4  idem pour le message d'essai (bouton « tester ») et pour les alertes Suricata
# Rien d'installé, rien sur le réseau.
#   python3 banc/essai-syslog-relais-sans-reseau.py
# Licence : GPL-3.0-or-later
import json, os, re, socket, sys, tempfile, time

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = tempfile.mkdtemp(prefix="ianpf-relais-")
os.environ["IANPF_CONF"] = os.path.join(TMP, "ianpf.conf")
os.environ["IANPF_EVTS"] = os.path.join(TMP, "evenements.jsonl")
os.environ["IANPF_LANGUES"] = os.path.join(RACINE, "ui", "langues")
os.environ["IANPF_ETC"] = os.path.join(TMP, "etc")
os.makedirs(os.path.join(TMP, "etc"), exist_ok=True)
open(os.environ["IANPF_CONF"], "w").write("BOX_IP=10.0.0.1\n")
sys.path.insert(0, os.path.join(RACINE, "agent"))
import ianpf_commun as C          # noqa: E402
import ianpf_systeme as S         # noqa: E402

ok = ko = 0


def verifier(nom, cond, detail=""):
    global ok, ko
    if cond:
        ok += 1
        print("OK    ", nom)
    else:
        ko += 1
        print("ECHEC ", nom, detail)


def directives(texte):
    d = {}
    for l in texte.splitlines():
        if "=" in l and not l.startswith("#"):
            k, v = l.split("=", 1)
            d.setdefault(k.strip(), []).append(v.strip())
    return d


# ------------------------------------------------------------------ R1 / R2 : unités
for nsopt, dep, nom in (("", "", "produit"),
                        ("NetworkNamespacePath=/run/netns/rp-box", "Requires=ianpf-banc.service", "banc")):
    u = S.texte_unites(nsopt, dep)
    r = directives(u.get("ianpf-syslog-relais.service", ""))
    verifier(f"R1 ({nom}) relais : PrivateNetwork=yes, AF_UNIX seul, ni NetworkNamespacePath ni IPAddressAllow",
             r.get("PrivateNetwork") == ["yes"] and r.get("RestrictAddressFamilies") == ["AF_UNIX"]
             and "NetworkNamespacePath" not in r and "IPAddressAllow" not in r, r)
    e = directives(u.get("ianpf-syslog.service", ""))
    fam = " ".join(e.get("RestrictAddressFamilies", []))
    verifier(f"R2 ({nom}) envoi (ianpf-syslog) : seule unité de la brique journaux à avoir AF_INET/AF_INET6",
             "AF_INET" in fam and "PrivateNetwork" not in e, e.get("RestrictAddressFamilies"))
cr = S.conf_rsyslog({"hote": "192.0.2.10", "port": 6514, "transport": "tls", "nom_tls": "siem.exemple",
                     "ca_perso": False})
entrees = re.findall(r'input\(type="(\w+)"[^)]*?File="([^"]+)"', cr)
verifier("R2 configuration d'envoi : une seule entrée, le fichier d'envoi du relais (imfile), puis omfwd",
         entrees == [("imfile", S.SORTIE_SYSLOG)] and cr.count('type="omfwd"') == 1 and 'target="192.0.2.10"' in cr,
         entrees)

# ------------------------------------------------------------------ R3 / R4 : relais réel, réseau interdit
TENTATIVES = []
_socket = socket.socket


class SocketInterdite(_socket):
    def __init__(self, family=-1, type=-1, proto=-1, fileno=None):
        fam = socket.AF_INET if family == -1 else family
        if fam != getattr(socket, "AF_UNIX", 1):
            TENTATIVES.append(("socket", fam))
            raise PermissionError("réseau interdit (PrivateNetwork=yes)")
        super().__init__(family, type, proto, fileno)


def interdit(nom):
    def f(*a, **k):
        TENTATIVES.append((nom, a[:1]))
        raise PermissionError("réseau interdit (PrivateNetwork=yes)")
    return f


socket.socket = SocketInterdite
for _n in ("create_connection", "getaddrinfo", "gethostbyname", "gethostbyname_ex", "gethostbyaddr"):
    setattr(socket, _n, interdit(_n))

EVTS = os.environ["IANPF_EVTS"]
C.EVTS = EVTS
S.RELAIS_ETAT = os.path.join(TMP, "relais.json")
S.TEST_SYSLOG = os.path.join(TMP, "test-syslog")
S.SORTIE_SYSLOG = os.path.join(TMP, "log", "syslog-distant.log")   # ouvrir_sortie() RÉELLE (pas de substitut)
S.EVE = os.path.join(TMP, "eve.json")
S.cle_pseudo = lambda creer=False: bytes(range(32))
etats = {}
S.poser_etat = lambda b, **k: etats.setdefault(b, {}).update(k)
S.etat = lambda b: dict(etats.get(b, {}))
S.journal = lambda *a: None
EVS = []
C.evenement = lambda g, t, m, cle, **p: EVS.append(cle)
cfg = dict(S.DEFAUT["syslog"]) if hasattr(S, "DEFAUT") and "syslog" in getattr(S, "DEFAUT") else {}
cfg.update({"actif": True, "hote": "192.0.2.10", "categories": list(S.CATEGORIES), "suricata": True,
            "pseudonymiser": True, "clair_accord": None, "pseudo_rotation": "jour"})
S.conf = lambda: {"syslog": cfg}


class FinPasse(Exception):
    pass


def une_passe():
    """La boucle relais() RÉELLE, arrêtée après une passe (time.sleep remplacé)."""
    dormir = time.sleep

    def stop(_s):
        raise FinPasse()
    S.time.sleep = stop
    try:
        S.relais()
    except FinPasse:
        pass
    finally:
        S.time.sleep = dormir


def evt(i):
    return {"t": "2026-12-11T10:00:%02d" % i, "ts": time.time() + i, "gravite": "important", "type": "isolement",
            "cle": "msg.isolement", "machine": "192.168.1.%d" % (10 + i), "texte": "poste isolé",
            "params": {"ip": "192.168.1.%d" % (10 + i)}}


def sortie():
    try:
        return [l for l in open(S.SORTIE_SYSLOG, encoding="ascii").read().split("\n") if l]
    except OSError:
        return []


open(EVTS, "w").write(json.dumps(evt(0)) + "\n")
open(S.EVE, "w").write("")
une_passe()                       # première activation : départ à la fin
with open(EVTS, "a") as f:
    f.write(json.dumps(evt(1)) + "\n")
une_passe()
l1 = sortie()
verifier("R3 relais() réel, réseau interdit : l'évènement arrive dans le fichier d'envoi, zéro tentative réseau",
         len(l1) == 1 and l1[0].startswith("<") and not TENTATIVES, (l1, TENTATIVES))
open(S.TEST_SYSLOG, "w").close()
with open(S.EVE, "a") as f:
    f.write(json.dumps({"timestamp": "2026-12-11T10:00:05", "event_type": "alert", "src_ip": "192.168.1.20",
                        "dest_ip": "198.51.100.7", "alert": {"signature": "essai", "severity": 2}}) + "\n")
une_passe()
l2 = sortie()
verifier("R4 message d'essai et alerte Suricata : écrits dans le fichier d'envoi, zéro tentative réseau",
         len(l2) >= 3 and any(" test " in l for l in l2) and not TENTATIVES, (l2[1:], TENTATIVES))
verifier("R4b aucun évènement d'erreur du relais pendant les passes", not EVS, EVS)
print(f"ok={ok} ko={ko}")
sys.exit(1 if ko else 0)
