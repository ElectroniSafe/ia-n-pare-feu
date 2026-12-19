#!/usr/bin/env python3
# IA-N Pare-feu — essais HORS LIGNE des corrections du domaine « VPN et postes » de l'audit complet (09/12/2026,
# constats_vpn-postes.md) : VPN-1 (contrôle et complément des isolements), VPN-3 (battements par le VPN), VPN-4 (arrêt
# « veille » forgé), VPN-5 (code de déploiement), VPN-6 (récepteur saturé), VPN-7 (« compromis » d'une autre machine),
# VPN-9 à VPN-12, VPN-14, VPN-18 (adresses par machine) et VPN-21 (ports du VPN rechargés). Sans root, sans réseau, sans nftables : les effets (isoler, nft, alertes) sont remplacés
# par des témoins ; tout vit dans un dossier temporaire.
#   python3 banc/essai-vpn-postes.py        (Linux, WSL, Windows)
# Les rejeux réels (deux adresses, IPv6, récepteur saturé) sont dans banc/preuve-isolement-multi-ip.sh et
# banc/preuve-recepteur-sature.sh (banc seulement).
# Code de sortie 0 = tous les essais passent.
# Licence : GPL-3.0-or-later
import hashlib, json, os, secrets, shutil, socket, sys, tempfile, threading, time

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.dirname(ICI)
TMP = tempfile.mkdtemp(prefix="ianpf-vpn-postes-")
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
open(os.environ["IANPF_CONF"], "w").write('MODE="banc"\nBOX_IP="10.99.0.1"\nBOX_RESEAU="10.99.0.0/24"\nLANGUE="fr"\n'
                                          'UI_PORT="8443"\nPOSTES_PORT="8444"\nPASSERELLE="10.99.0.254"\n')
sys.path.insert(0, os.path.join(RACINE, "agent"))
import ianpf_commun as C
C.EVTS, C.VERROU, C.ETAT = (os.path.join(TMP, "lib", n) for n in ("evenements.jsonl", ".verrou", "etat.json"))
import ianpf_postes as P
OK = [0, 0]
EVTS, ALERTES, ISO = [], [], []


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK   " if cond else "ECHEC"), nom, ("— " + str(detail)) if detail and not cond else "", flush=True)


# ------------------------------------------------------------------ témoins (aucun effet réel)
C.evenement = lambda g, t, m, cle, **k: EVTS.append((cle, m, k)) or {}
C.prevenir = lambda sujet, texte, attendre=False: ALERTES.append(sujet)
C.isoler = lambda ip, cle, t, auteur="", force="", **k: ISO.append(ip) or True
C._sortie = lambda cmd: ""
C.protegees = lambda: {"10.99.0.1", "10.99.0.254"}
C.nom_machine = lambda ip: ip


class FauxNft:
    """Ensembles nftables simulés : list set / add element / delete element."""
    def __init__(self):
        self.ens = {"quarantaine": set(), "quarantaine_mac": set(), "quarantaine_vpn": set(), "quarantaine_lien": set()}
        self.src_lien = ""
        self.cmds = []

    def __call__(self, *a):
        self.cmds.append(a)
        r = type("R", (), {"returncode": 0, "stdout": ""})()
        if a[:2] == ("list", "set"):
            nom = a[4]
            if nom == "src_lien":
                r.stdout = self.src_lien
            else:
                el = sorted(self.ens.get(nom, set()))
                r.stdout = "table x {\n set %s {\n  elements = { %s }\n }\n}\n" % (nom, ", ".join(el))
        elif a[:2] in (("add", "element"), ("delete", "element")):
            nom = a[4]
            corps = " ".join(x for x in a[6:a.index("}")] if x != "timeout" and not x.endswith("s"))
            val = corps.replace(" . ", ".")
            (self.ens[nom].add if a[0] == "add" else self.ens[nom].discard)(val)
        return r


NFT = FauxNft()
C.nft = NFT


def src_lien(entrees):
    """entrees : [(ip, mac, port, secondes_restantes)] -> texte « nft list set bridge ianpf src_lien »."""
    el = ", ".join(f'{ip} . {mac} . "{port}" expires {s // 60}m{s % 60}s' for ip, mac, port, s in entrees)
    return ("table bridge ianpf {\n\tset src_lien {\n\t\ttype ipv4_addr . ether_addr . ifname\n\t\tsize 8192\n"
            f"\t\tflags dynamic,timeout\n\t\ttimeout 10m\n\t\telements = {{ {el} }}\n\t}}\n}}\n")


def tables(fdb):
    return lambda c=None: {"voisins": {}, "fdb": fdb, "liens": [], "inventaire": {}, "brmac": "02:bb:00:00:00:01",
                           "brmacs": {"02:bb:00:00:00:01"}, "wans": {"rp-wan"}}


# ================================================================== VPN-1 : contrôle et complément des isolements
def essai_vpn1():
    t = time.time()
    M1, M2 = "02:00:00:00:00:12", "02:00:00:00:00:13"
    # machine à DEUX adresses (10.99.0.12 et .77), un seul port interne ; isolée par IP seule (adresse matérielle refusée)
    NFT.src_lien = src_lien([("10.99.0.12", M1, "rp-lan", 590), ("10.99.0.77", M1, "rp-lan", 595)])
    NFT.ens["quarantaine"].add("10.99.0.12")
    C.tables_l2 = tables({M1: {"rp-lan"}})
    isolees = {"10.99.0.12": {"ts": t - 30, "mac": "", "jusqu": 0, "applique": True, "mac_refusee": "liée à plusieurs adresses IP"}}
    s = {}
    EVTS.clear(); ALERTES.clear()
    P.verifier_isolements(s, isolees, t)
    verifier("VPN-1 : machine à 2 adresses isolée par IP seule : adresse matérielle mise en quarantaine (IPv4 ET IPv6)",
             M1 in NFT.ens["quarantaine_mac"], NFT.ens)
    verifier("VPN-1 : ... et sa 2e adresse IPv4 aussi", "10.99.0.77" in NFT.ens["quarantaine"], NFT.ens)
    verifier("VPN-1 : ... liaison adresse matérielle . IP posée (DHCP / ARP vers la box gardés)",
             f"{M1}.10.99.0.77" in NFT.ens["quarantaine_lien"], NFT.ens["quarantaine_lien"])
    verifier("VPN-1 : ... complément journalisé (isolement_complete), aucune alerte « partiel »",
             any(e[0] == "msg.isolement_complete" for e in EVTS) and not any(e[0] == "msg.isolement_partiel" for e in EVTS), EVTS)
    EVTS.clear()
    P.verifier_isolements(s, isolees, t + 61)
    verifier("VPN-1 : contrôle suivant : couvert, aucune nouvelle alerte", not EVTS, EVTS)
    # libération par l'administrateur -> compléments retirés
    NFT.ens["quarantaine"].discard("10.99.0.12")
    P.verifier_isolements(s, {}, t + 120)
    verifier("VPN-1 : machine libérée : compléments retirés (adresse matérielle, 2e adresse)",
             M1 not in NFT.ens["quarantaine_mac"] and "10.99.0.77" not in NFT.ens["quarantaine"] and not s["complements"], NFT.ens)
    # adresse matérielle vue sur DEUX ports (risque : ne pas couper un autre équipement) -> alerte « partiel »
    NFT.ens["quarantaine"].add("10.99.0.12")
    C.tables_l2 = tables({M1: {"rp-lan", "rp-srv"}})
    EVTS.clear(); ALERTES.clear(); s = {}
    NFT.src_lien = src_lien([("10.99.0.12", M1, "rp-lan", 590), ("10.99.0.77", M1, "rp-lan", 599)])
    P.verifier_isolements(s, isolees, t)
    partiel = [e for e in EVTS if e[0] == "msg.isolement_partiel"]
    verifier("VPN-1 : adresse matérielle sur 2 ports : pas de complément, alerte « isolement PARTIEL »",
             M1 not in NFT.ens["quarantaine_mac"] and partiel and ALERTES, (EVTS, ALERTES))
    verifier("VPN-1 : ... l'alerte nomme l'autre adresse et le trafic vu APRÈS l'isolement",
             partiel and "10.99.0.77" in partiel[0][2]["fuites"] and "APRÈS" in partiel[0][2]["fuites"], partiel)
    EVTS.clear()
    P.verifier_isolements(s, isolees, t + 61)
    verifier("VPN-1 : même fuite au contrôle suivant : pas de 2e alerte", not EVTS, EVTS)
    # adresse matérielle d'un équipement protégé (la passerelle a aussi cette adresse) -> jamais mise en quarantaine
    C.tables_l2 = tables({M2: {"rp-lan"}})
    NFT.src_lien = src_lien([("10.99.0.13", M2, "rp-lan", 590), ("10.99.0.254", M2, "rp-lan", 590)])
    s = {}
    P.verifier_isolements(s, {"10.99.0.13": {"ts": t, "mac": "", "jusqu": 0, "applique": True}}, t)
    verifier("VPN-1 : adresse matérielle liée à une adresse protégée (passerelle) : jamais mise en quarantaine",
             M2 not in NFT.ens["quarantaine_mac"], NFT.ens)
    # isolement par adresse matérielle confirmée mais absente de l'ensemble (pare-feu rechargé sans réapplication)
    EVTS.clear(); s = {}
    NFT.ens["quarantaine"].add("10.99.0.20")
    P.verifier_isolements(s, {"10.99.0.20": {"ts": t, "mac": "02:00:00:00:00:20", "jusqu": 0, "applique": True}}, t)
    verifier("VPN-1 : adresse matérielle enregistrée mais absente de la quarantaine : alerte",
             any(e[0] == "msg.isolement_partiel" and "absente" in e[2]["fuites"] for e in EVTS), EVTS)
    # accès VPN isolé absent de quarantaine_vpn
    EVTS.clear(); s = {}
    P.verifier_isolements(s, {"10.98.0.5": {"ts": t, "mac": "", "jusqu": 0, "applique": True}}, t)
    verifier("VPN-1 : accès VPN isolé absent de la quarantaine VPN : alerte", any(e[0] == "msg.isolement_partiel" for e in EVTS), EVTS)
    NFT.ens["quarantaine_vpn"].add("10.98.0.5"); EVTS.clear(); s = {}
    P.verifier_isolements(s, {"10.98.0.5": {"ts": t, "mac": "", "jusqu": 0, "applique": True}}, t)
    verifier("VPN-1 : accès VPN dans la quarantaine VPN : couvert (une seule adresse possible, /32)", not EVTS, EVTS)
    for k in NFT.ens:
        NFT.ens[k].clear()
    NFT.src_lien = ""


# ================================================================== VPN-18 : adresses par machine et par port
def essai_vpn18():
    t = time.time()
    M = "02:00:00:00:00:31"
    C.protegees_ia = lambda c=None: {"10.99.0.1": "pc_parefeu", "10.99.0.254": "passerelle", "10.99.0.60": "serveur_critique"}
    for k in NFT.ens:
        NFT.ens[k].clear()
    EVTS.clear(); ALERTES.clear()
    s = {}
    NFT.src_lien = src_lien([(f"10.99.0.{40 + i}", M, "rp-lan", 590) for i in range(4)])
    P.verifier_adresses(s, {}, t)
    verifier("VPN-18 : 4 adresses pour une machine sur un port : rien (seuil)", not EVTS, EVTS)
    NFT.src_lien = src_lien([(f"10.99.0.{40 + i}", M, "rp-lan", 590) for i in range(6)])
    P.verifier_adresses(s, {}, t)
    ev = [e for e in EVTS if e[0] == "msg.adresses_nombreuses"]
    verifier("VPN-18 : 6 adresses pour une machine sur un port : alerte + notification",
             len(ev) == 1 and ev[0][2]["n"] == 6 and ev[0][2]["mac"] == M and len(ALERTES) == 1, (EVTS, ALERTES))
    verifier("VPN-18 : ... et aucun isolement automatique (un point d'accès en ARP mandataire ferait pareil)",
             not NFT.ens["quarantaine"] and not NFT.ens["quarantaine_mac"], NFT.ens)
    EVTS.clear()
    P.verifier_adresses(s, {}, t + 60)
    verifier("VPN-18 : même machine, même nombre, contrôle suivant : pas de 2e alerte", not EVTS, EVTS)
    NFT.src_lien = src_lien([(f"10.99.0.{40 + i}", M, "rp-lan", 590) for i in range(9)])
    P.verifier_adresses(s, {}, t + 120)
    verifier("VPN-18 : elle en prend ENCORE plus : nouvelle alerte", any(e[0] == "msg.adresses_nombreuses" for e in EVTS), EVTS)
    EVTS.clear()
    NFT.src_lien = src_lien([(f"10.99.0.{40 + i}", M, "rp-lan", 590) for i in range(3)]
                            + [(f"10.99.0.{40 + i}", M, f"rp-p{i}", 590) for i in range(3, 6)])
    P.verifier_adresses({}, {}, t)
    verifier("VPN-18 : 6 adresses mais réparties sur plusieurs ports (compte PAR port) : rien", not EVTS, EVTS)
    NFT.src_lien = src_lien([("10.99.0.60", M, "rp-srv", 590)] + [(f"10.99.0.{70 + i}", M, "rp-srv", 590) for i in range(6)])
    P.verifier_adresses({}, {}, t)
    verifier("VPN-18 : serveur déclaré (critique) avec beaucoup d'adresses : exempté", not EVTS, EVTS)
    # machine isolée par son adresse matérielle qui se donne une nouvelle adresse
    s = {}
    NFT.ens["quarantaine"].add("10.99.0.40"); NFT.ens["quarantaine_mac"].add(M)
    isolees = {"10.99.0.40": {"ts": t - 100, "mac": M, "jusqu": 0, "applique": True}}
    NFT.src_lien = src_lien([("10.99.0.40", M, "rp-lan", 500), ("10.99.0.91", M, "rp-lan", 599),
                             ("10.99.0.254", M, "rp-lan", 599)])
    EVTS.clear()
    P.verifier_adresses(s, isolees, t)
    verifier("VPN-18 : machine isolée vue sous une NOUVELLE adresse : adresse ajoutée à l'isolement (quarantaine + liaison)",
             "10.99.0.91" in NFT.ens["quarantaine"] and f"{M}.10.99.0.91" in NFT.ens["quarantaine_lien"]
             and any(e[0] == "msg.isolement_complete" for e in EVTS), (NFT.ens, EVTS))
    verifier("VPN-18 : ... jamais une adresse protégée (la passerelle usurpée n'est pas mise en quarantaine par son IP)",
             "10.99.0.254" not in NFT.ens["quarantaine"], NFT.ens["quarantaine"])
    NFT.ens["quarantaine"].discard("10.99.0.40"); NFT.ens["quarantaine_mac"].discard(M)   # C.liberer
    P.verifier_isolements(s, {}, t + 60)
    verifier("VPN-18 : machine libérée : l'adresse ajoutée est retirée aussi", "10.99.0.91" not in NFT.ens["quarantaine"]
             and not s["complements"], NFT.ens)
    for k in NFT.ens:
        NFT.ens[k].clear()
    NFT.src_lien = ""


# ================================================================== VPN-4 / VPN-6 / VPN-7 / VPN-5 : surveillant
def essai_surveillant():
    t = time.time()
    macs = {f"10.99.0.{10 + i}": f"02:00:00:00:00:{10 + i:02x}" for i in range(8)}
    P.mac_presente = lambda ip: macs.get(ip, "")
    P.eveille = lambda ip: False          # le poste ne répond à AUCUNE sonde (pare-feu local fermé)
    C.charger_etat = lambda: {"isolees": {}}

    def poste(i, **x):
        return {"nom": f"PC{i}", "ip": f"10.99.0.{10 + i}", "etat": "sain", "vu": t - 3600, "vu_sain": t - 3600,
                "arret": "", "arret_ts": 0, "incidents": [], **x}

    def tour(postes, surv=None, n=2):
        P.ecrire_json(P.POSTES, postes, 0o640)
        P.ecrire_json(P.SURV, surv if surv is not None else
                      {"macs": {pid: {"ip": p["ip"], "mac": macs[p["ip"]], "t": int(t)} for pid, p in postes.items()}})
        s = None
        for _ in range(n):
            s = P.surveillant(une_fois=True, depart=t - 7200)
        return s

    P.vivant()
    # ---- VPN-4 : « veille » annoncée avec le jeton, poste fermé aux sondes MAIS la box le voit émettre
    pid = "p" + "c" * 9 + "4"
    NFT.src_lien = src_lien([("10.99.0.14", macs["10.99.0.14"], "rp-lan", 598)])   # paquet il y a 2 s
    ISO.clear(); EVTS.clear()
    tour({pid: poste(4, arret="veille", arret_ts=t - 3000, vu=t - 3100)})
    verifier("VPN-4 : « veille » annoncée, aucune sonde ne répond, mais la box voit son trafic : arrêt faux, isolé",
             ISO == ["10.99.0.14"] and any(e[0] == "msg.poste_arret_faux" for e in EVTS), (ISO, EVTS))
    ISO.clear()
    tour({pid: poste(4, arret="veille", arret_ts=t - 300, vu=t - 400)})
    verifier("VPN-4 : idem DANS le délai de grâce (5 min après l'annonce) : vérifié dès le délai de silence, isolé",
             ISO == ["10.99.0.14"], ISO)
    ISO.clear()
    NFT.src_lien = src_lien([])
    tour({pid: poste(4, arret="veille", arret_ts=t - 3000, vu=t - 3100)})
    verifier("VPN-4 : vraie veille (aucune sonde, aucun trafic) : pas isolé", ISO == [], ISO)
    NFT.src_lien = src_lien([("10.99.0.14", macs["10.99.0.14"], "rp-lan", 598)])
    ISO.clear()
    tour({pid: poste(4, arret="veille", arret_ts=t - 60, vu=t - 120)})
    verifier("VPN-4 : trafic dans la marge après l'annonce (Windows qui s'éteint) : pas isolé", ISO == [], ISO)
    NFT.src_lien = src_lien([("10.99.0.14", "02:00:00:00:00:99", "rp-lan", 598)])
    ISO.clear()
    tour({pid: poste(4, arret="veille", arret_ts=t - 3000, vu=t - 3100)})
    verifier("VPN-4 : trafic de l'adresse IP mais d'une AUTRE adresse matérielle : pas pris pour le poste", ISO == [], ISO)
    NFT.src_lien = ""

    # ---- VPN-6 : récepteur saturé (refus faute de place depuis le dernier battement) : alerte, AUCUN isolement
    trois = {f"p{'d' * 9}{i}": poste(i) for i in range(3)}
    P.ecrire_json(P.SANTE, {"t": t, "boucle": t, "dernier_refus": t - 60, "refus_places": 500, "refus_postes": 0})
    ISO.clear(); EVTS.clear(); ALERTES.clear()
    tour(trois)
    verifier("VPN-6 : récepteur saturé depuis le dernier battement : 3 postes sains muets NON isolés",
             ISO == [], ISO)
    verifier("VPN-6 : ... alerte « récepteur saturé » à la place (journal + notification), une seule fois",
             [e[0] for e in EVTS].count("msg.postes_recepteur_sature") == 1 and len(ALERTES) == 1, (EVTS, ALERTES))
    P.ecrire_json(P.SANTE, {"t": t, "boucle": t, "dernier_refus": t - 7200, "refus_places": 500})
    ISO.clear()
    tour(trois)
    verifier("VPN-6 : refus ANTÉRIEURS au dernier battement (récepteur redevenu sain) : les muets sont isolés (M7 intact)",
             sorted(ISO) == ["10.99.0.10", "10.99.0.11", "10.99.0.12"], ISO)
    P.ecrire_json(P.SANTE, {"t": t, "boucle": t - 300, "dernier_refus": 0})
    ISO.clear(); EVTS.clear()
    tour(trois)
    verifier("VPN-6 : boucle d'acceptation bloquée (témoin « vivant » frais) : disjoncteur, aucun isolement",
             ISO == [] and any(e[0] == "msg.postes_disjoncteur" for e in EVTS), (ISO, EVTS))
    os.remove(P.SANTE)

    # ---- VPN-7 : « compromis » depuis l'adresse d'une AUTRE machine (jeton volé)
    pid = "p" + "e" * 9 + "5"
    surv = {"macs": {pid: {"ip": "10.99.0.15", "mac": "02:00:00:00:00:aa", "t": int(t)}}}
    ISO.clear(); EVTS.clear()
    tour({pid: poste(5, etat="compromis", vu=t, incidents=[{"id": 1, "processus": "x.exe"}])}, surv, n=1)
    verifier("VPN-7 : « compromis » mais une autre adresse matérielle répond à cette IP : pas isolé, alerte",
             ISO == [] and any(e[0] == "msg.poste_autre_machine" for e in EVTS), (ISO, EVTS))
    surv = {"macs": {pid: {"ip": "10.99.0.15", "mac": macs["10.99.0.15"], "t": int(t)}}}
    ISO.clear()
    tour({pid: poste(5, etat="compromis", vu=t, incidents=[{"id": 1, "processus": "x.exe"}])}, surv, n=1)
    verifier("VPN-7 : « compromis » depuis la machine du poste : isolé (aucune régression)", ISO == ["10.99.0.15"], ISO)
    surv = {"macs": {pid: {"ip": "10.99.0.15", "mac": macs["10.99.0.15"], "t": int(t), "avant": "02:00:00:00:00:aa"}}}
    ISO.clear()
    tour({pid: poste(5, etat="compromis", vu=t, incidents=[{"id": 1, "processus": "x.exe"}])}, surv, n=1)
    verifier("VPN-7 : poste qui vient de CHANGER d'adresse et d'adresse matérielle : pas isolé (adresse d'un tiers ?)",
             ISO == [], ISO)

    # ---- VPN-5 : faux postes d'un code de déploiement : plafond propre, le plafond commun n'est pas épuisé
    faux = {f"p{'f' * 9}{i}": poste(i, etat="compromis", vu=t, type_code="deploiement",
                                    incidents=[{"id": 1, "processus": "x.exe"}]) for i in range(5)}
    ISO.clear(); EVTS.clear()
    P.ecrire_json(P.POSTES, faux, 0o640)
    P.ecrire_json(P.SURV, {})
    P.surveillant(une_fois=True, depart=t - 7200)
    verifier("VPN-5 : 5 postes NON approuvés (code de déploiement) se disent compromis : 2 isolés, 3 signalés",
             len(ISO) == 2 and sum(1 for e in EVTS if e[0] == "msg.poste_non_approuve_plafond") == 3, (ISO, EVTS))
    dec = {"postes": {pid: {"approuve": True} for pid in faux}}
    P.ecrire_json(P.DECISIONS, dec)
    ISO.clear()
    P.ecrire_json(P.SURV, {})
    P.surveillant(une_fois=True, depart=t - 7200)
    verifier("VPN-5 : les mêmes postes APPROUVÉS : tous isolés (protection normale)", len(ISO) == 5, ISO)
    os.remove(P.DECISIONS)


# ================================================================== VPN-5 / VPN-6 : récepteur
def essai_recepteur():
    P.ETAT = P.Etat()
    P.CACHE_CODES = P.Cache(P.CODES, {})
    r = P.action({"op": "code", "type": "deploiement", "max": 50, "heures": 1})
    code = r["code"].replace("-", "")
    c, rep = P.traiter("/v1/appairer", "10.99.0.30", {"v": 1, "code": code, "agent": "0.4.0"}, "")
    pid = rep.get("poste")
    verifier("VPN-5 : poste appairé par un code de déploiement : noté « deploiement », non approuvé",
             c == 200 and P.ETAT.p[pid]["type_code"] == "deploiement" and not P.approuve(P.ETAT.p[pid]), (c, rep))
    P.ecrire_json(P.REGLAGES, {"admins": ["10.99.0.50"], "serveurs": ["10.99.0.60"]})
    rr = P.reponse_reglages(pid, P.ETAT.p[pid])
    verifier("VPN-5 : non approuvé, en apprentissage : liste des adresses de confiance NON remise",
             rr["admins"] == [] and rr["serveurs"] == [] and rr["box"] == "10.99.0.1", rr)
    P.CACHE_DECISIONS = P.Cache(P.DECISIONS, {})
    P.action({"op": "poste", "poste": pid, "quoi": "approuver"})
    rr = P.reponse_reglages(pid, P.ETAT.p[pid])
    verifier("VPN-5 : approuvé par l'administrateur : listes remises", rr["admins"] == ["10.99.0.50"], rr)
    e = P.etat_pour_interface()
    verifier("VPN-5 : la page Postes Windows reçoit « approuve » et « type_code »",
             any(x["id"] == pid and x["approuve"] is True and x["type_code"] == "deploiement" for x in e["postes"]), e["postes"])
    # alerte au-delà de 20 appairages en 1 h par le même code
    open(P.A_JOURNALISER, "w").close()
    for i in range(21):
        P.traiter("/v1/appairer", f"10.99.0.{100 + i}", {"v": 1, "code": code, "agent": "0.4.0"}, "")
    lignes = open(P.A_JOURNALISER, encoding="utf-8").read()
    verifier("VPN-5 : plus de 20 appairages en 1 h par le même code : alerte « appairages nombreux »",
             "msg.postes_appairages_nombreux" in lignes, lignes[-300:])
    # VPN-6 : refus faute de place compté (avant : connexion refermée sans aucune trace)
    srv = P.Serveur(("127.0.0.1", 0), None)
    try:
        pris = 0
        while P.PLACES.acquire(blocking=False):
            pris += 1
        a, b = socket.socketpair()
        avant = P.SANTE_V["refus_places"]
        srv.process_request(a, ("10.99.0.40", 5555))
        verifier("VPN-6 : plus de place : la connexion est refusée ET comptée (dernier_refus, refus_places)",
                 P.SANTE_V["refus_places"] == avant + 1 and time.time() - P.SANTE_V["dernier_refus"] < 5, P.SANTE_V)
        for _ in range(pris):
            P.PLACES.release()
        P.IPS_POSTES.add("10.99.0.41")
        P.PAR_IP["10.99.0.41"] = P.CONNEXIONS_PAR_IP
        P.PAR_IP["10.99.0.42"] = P.CONNEXIONS_PAR_IP
        a2, _b2 = socket.socketpair(); a3, _b3 = socket.socketpair()
        avant = P.SANTE_V["refus_postes"]
        srv.process_request(a3, ("10.99.0.42", 5555))   # adresse inconnue au-delà de 4 : refus sans effet sur les postes
        srv.process_request(a2, ("10.99.0.41", 5555))   # adresse d'un poste connu au-delà de 4 : compté
        verifier("VPN-6 : 4 places prises par l'adresse d'un POSTE connu : compté ; par une adresse quelconque : non",
                 P.SANTE_V["refus_postes"] == avant + 1, P.SANTE_V)
        P.PAR_IP.clear()
        P.SANTE_V["boucle"] = time.time()
        P.ecrire_sante()
        en_defaut, raison, dr = P.sante_recepteur()
        verifier("VPN-6 : santé écrite par le récepteur et relue par le surveillant (refus récent visible)",
                 not en_defaut and time.time() - dr < 10, (en_defaut, raison, dr))
        P.SANTE_V["boucle"] = time.time() - 600
        P.ecrire_sante()
        en_defaut, raison, _dr = P.sante_recepteur()
        verifier("VPN-6 : boucle d'acceptation figée : en défaut", en_defaut and raison == "boucle_bloquee", (en_defaut, raison))
    finally:
        srv.server_close()


# ================================================================== VPN-3 / 9 / 10 / 11 / 12 / 14 : VPN
def essai_vpn():
    import ianpf_vpn as V
    V.cmd = lambda *a, **k: (0, "", "")
    coupes = []
    V.couper_flux = lambda ip: coupes.append(ip)
    V.mode_reseau = lambda: "pont"
    with V.Verrou():
        c = V.charger()
        c["utilisateurs"]["paul"] = {"nom": "Paul", "actif": True, "appareils": {"a1": {"ip": "10.98.0.7", "nom": "pc"}},
                                     "groupes": [], "droits": [{"vers": "reseau:10.99.0.0/24", "services": ["tout"]}],
                                     "tunnel_complet": True}
        V.sauver(c)
    txt = V.compiler_nft(V.charger())
    bloc = txt.split("chain box_vpn {", 1)[1].split(chr(10) + "    }", 1)[0]
    i8444, idrop = bloc.find("tcp dport 8444"), bloc.find("counter drop comment \"rien d'autre")
    verifier("VPN-3 : box_vpn accepte les battements (8444) depuis le VPN, AVANT le refus final, avec la marque BIT_BOX",
             0 <= i8444 < idrop and "ct mark set ct mark or 0x40000000 accept comment \"battements" in bloc, bloc)
    verifier("VPN-3 : ... débit borné comme côté réseau local", "add @postes_debit" in bloc and "60/minute" in bloc, bloc)
    u = V.charger()["utilisateurs"]["paul"]
    conf = V.config_client(V.charger(), u, u["appareils"]["a1"], priv="x" * 44)
    verifier("VPN-14 : tunnel complet : AllowedIPs couvre aussi l'IPv6 (::/0)", "AllowedIPs = 0.0.0.0/0, ::/0" in conf, conf)
    u["tunnel_complet"] = False
    conf = V.config_client(V.charger(), u, u["appareils"]["a1"], priv="x" * 44)
    verifier("VPN-3 : tunnel partiel : la box (BOX_IP) est toujours dans AllowedIPs (battements par le tunnel)",
             "10.99.0.1" in conf.split("AllowedIPs = ")[1] or "10.99.0.0/24" in conf.split("AllowedIPs = ")[1], conf)

    def refus(f):
        try:
            f()
            return ""
        except V.Refus as e:
            return e.code
    verifier("VPN-10 : réseau annoncé par un site = plage privée seulement (8.8.8.8/32 refusé)",
             refus(lambda: V.reseau_distant("8.8.8.8/32")) == "reseau_public" and not refus(lambda: V.reseau_distant("192.168.50.0/24")))
    verifier("VPN-10 : 100.64.0.0/10 (CGNAT) accepté", not refus(lambda: V.reseau_distant("100.64.1.0/24")))
    import ipaddress as I
    c = V.charger()
    verifier("VPN-10 : chevauchement avec la passerelle de la box refusé",
             V._chevauche(c, [I.ip_network("10.99.0.254/32")]))
    c["ipsec"]["pairs"]["p1"] = {"reseaux_distants": ["192.168.70.0/24"]}
    verifier("VPN-11 : modification d'un pair : ses propres réseaux d'avant ne comptent pas",
             not V._chevauche(c, [I.ip_network("192.168.70.0/24")], sauf_pair="p1"))
    verifier("VPN-11 : modification d'un pair : le réseau LOCAL comme réseau distant est refusé",
             V._chevauche(c, [I.ip_network("10.99.0.0/24")], sauf_pair="p1"))
    for port in (8443, 8444):
        verifier(f"VPN-12 : port du portail VPN = {port} (service de la box) refusé : port_pris",
                 refus(lambda: V.a_vpn_reglages({"portail_port": port})) == "port_pris")
    for port in (22, 80):
        verifier(f"VPN-12 : port du portail VPN = {port} refusé (hors 1024-65535)",
                 refus(lambda: V.a_vpn_reglages({"portail_port": port})) != "")
    verifier("VPN-12 : port du portail 8446 accepté", not refus(lambda: V.a_vpn_reglages({"portail_port": 8446})))
    # VPN-21 : chaque changement enregistré recharge les ports du VPN du pare-feu (« ianpf-pare-feu --vpn-ports »)
    appels = []
    faux_pf = os.path.join(TMP, "ianpf-pare-feu")
    open(faux_pf, "w").write("#!/bin/sh" + chr(10))
    V.PARE_FEU = faux_pf
    rep = {"code": 0}
    V.cmd = lambda a, **k: (appels.append(list(a)) or (rep["code"] if a[:1] == [faux_pf] else 0, "", "chaîne box_vpn_ports absente"))
    V.a_vpn_utilisateur({"op": "modifier", "id": "paul", "nom": "Paul D."})
    verifier("VPN-21 : changement enregistré : « ianpf-pare-feu --vpn-ports » appelé (hors espace réseau : le script y entre seul)",
             [faux_pf, "--vpn-ports"] in appels, appels[-3:])
    appels.clear(); EVTS.clear()
    rep["code"] = 1
    r = V.a_vpn_appliquer({})
    verifier("VPN-21 : rechargement refusé : événement « ports » écrit, l'enregistrement n'est pas annulé",
             any(e[0] == "vpn.msg.ports_refus" for e in EVTS) and any(str(x).startswith("ports:") for x in r.get("erreurs", [])),
             (EVTS, r))
    verifier("VPN-21 : ... et le reste de l'application a eu lieu (nft des droits chargé avant)",
             any(a[:2] == ["nft", "-f"] for a in appels), appels[:3])
    rep["code"] = 0
    V.PARE_FEU = os.path.join(TMP, "absent")
    appels.clear()
    V.a_vpn_appliquer({})
    verifier("VPN-21 : pare-feu non installé (développement) : rien appelé, aucune erreur", not any("--vpn-ports" in a for a in appels))
    V.cmd = lambda *a, **k: (0, "", "")
    coupes.clear()
    V.a_vpn_utilisateur({"op": "droit_retirer", "id": "paul", "index": 0})
    verifier("VPN-9 : droit retiré : connexions déjà ouvertes de ses appareils purgées", coupes == ["10.98.0.7"], coupes)
    coupes.clear()
    V.a_vpn_utilisateur({"op": "droit_ajouter", "id": "paul", "droit": {"vers": "reseau:10.99.0.0/24", "services": ["tout"]}})
    verifier("VPN-9 : droit AJOUTÉ : rien n'est coupé", coupes == [], coupes)
    r = V.a_vpn_utilisateur({"op": "reinit_mdp", "id": "paul", "revoquer_appareils": True})
    verifier("VPN-15 : réinitialisation du mot de passe avec révocation des appareils : appareils retirés, flux coupés",
             not V.charger()["utilisateurs"]["paul"].get("appareils") and "10.98.0.7" in coupes and r.get("mdp_initial"), r)


if __name__ == "__main__":
    try:
        for f in (essai_vpn1, essai_vpn18, essai_surveillant, essai_recepteur, essai_vpn):
            try:
                f()
            except Exception as e:
                import traceback; traceback.print_exc()
                verifier(f"{f.__name__} : exécution sans exception", False, f"{type(e).__name__}: {e}")
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    print(f"\n{OK[0]}/{OK[0] + OK[1]} essais réussis")
    sys.exit(1 if OK[1] else 0)
