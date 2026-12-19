#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE (sans root, sans réseau) : le contrôle des isolements (ianpf_postes.verifier_isolements,
# vrai code) signale un isolement qui FUIT (ISOLEMENT, passage 12, 10/12/2026 : preuve-isolement-multi-ip n°5 « aucun »).
# Ensembles nftables et liaisons simulés, évènements et notifications notés :
#   1. adresse matérielle retirée de quarantaine_mac (isolement partiel) : msg.isolement_partiel + notification ;
#   2. isolement complet (IP + adresse matérielle) : rien ;
#   3. isolement par IP seule, adresse matérielle non complétable, trafic d'une 2e adresse : alerte ;
#   4. même fuite au tour suivant : pas de 2e alerte (une par changement), puis de nouveau après réparation et rechute.
#   python3 banc/essai-isolement-partiel.py
# Licence : GPL-3.0-or-later
import os, sys, tempfile, time

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.environ.get("IANPF_ESSAI_RACINE") or os.path.dirname(ICI)
T = tempfile.mkdtemp(prefix="ianpf-essai-isolement-")
os.environ.update(IANPF_CONF=os.path.join(T, "c"), IANPF_VAR=T, IANPF_JOURNAUX=T,
                  IANPF_LANGUES=os.path.join(RACINE, "ui", "langues"))
open(os.environ["IANPF_CONF"], "w").write('MODE="banc"\nBOX_IP="10.99.0.1"\nBOX_RESEAU="10.99.0.0/24"\n')
sys.path.insert(0, os.path.join(RACINE, "agent"))
import ianpf_commun as C
import ianpf_postes as P

ok = ko = 0


def verifier(nom, cond, detail=""):
    global ok, ko
    if cond:
        ok += 1; print("OK    " + nom)
    else:
        ko += 1; print("ECHEC " + nom + (" — " + str(detail)[:300] if detail else ""))


IP, IP2, MAC = "10.99.0.12", "10.99.0.77", "e2:8b:5d:33:96:6d"
ENS = {}
P._nft_txt = lambda *a: "set x { " + (("elements = { " + ", ".join(ENS[a[4]]) + " }") if ENS.get(a[4]) else "") + " }"
P.voisins6 = lambda: {}
EVTS = []
C.evenement = lambda g, t, m, cle, **k: EVTS.append(cle) or {}
C.prevenir = lambda *a, **k: EVTS.append("prevenir")
C.nft = lambda *a: type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()
C._sortie = lambda *a, **k: ""
now = time.time()
avec_mac = {IP: {"mac": MAC, "ts": now - 10, "jusqu": 0, "applique": True}}


def tour(isolees, s=None, liens=()):
    EVTS.clear()
    P.lire_src_lien = lambda t=None: list(liens)
    P.verifier_isolements({} if s is None else s, isolees, now)
    return list(EVTS)


ENS.update(quarantaine=[IP, IP2], quarantaine_mac=[], quarantaine_vpn=[])
e = tour(avec_mac)
verifier("1 adresse matérielle retirée (isolement partiel) : msg.isolement_partiel + notification",
         "msg.isolement_partiel" in e and "prevenir" in e, e)
ENS["quarantaine_mac"] = [MAC]
e = tour(avec_mac)
verifier("2 isolement complet : aucune alerte", e == [], e)
ENS["quarantaine_mac"] = []
P.mac_completable = lambda *a, **k: (set(), "port partagé")
e = tour({IP: {"mac": "", "ts": now - 10, "jusqu": 0, "applique": True}}, liens=[(IP, MAC, "p", now), (IP2, MAC, "p", now)])
verifier("3 IP seule, adresse matérielle non complétable, 2e adresse active : alerte", "msg.isolement_partiel" in e, e)
s = {}
ENS["quarantaine_mac"] = []
e1 = tour(avec_mac, s); e2 = tour(avec_mac, s)
ENS["quarantaine_mac"] = [MAC]; tour(avec_mac, s)
ENS["quarantaine_mac"] = []; e3 = tour(avec_mac, s)
verifier("4 une alerte par changement (pas de répétition), de nouveau après réparation puis rechute",
         "msg.isolement_partiel" in e1 and e2 == [] and "msg.isolement_partiel" in e3, (e1, e2, e3))
print(f"Bilan : {ok} réussis, {ko} échoués.")
sys.exit(1 if ko else 0)
