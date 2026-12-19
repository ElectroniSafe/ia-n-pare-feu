#!/usr/bin/env python3
# IA-N Pare-feu — essai hors box de la suite SYS (service root) : relais syslog (SYS-12 avancement par position,
# SYS-2 pseudonymisation par ianpf_commun), portail qui PROPOSE seulement (SYS-11), DNS dynamique confirmé par deux
# sources (SYS-9), --webroot avec repli --standalone (D-SYS-1b), réglages ntfy (D-SYS-3), coupure de port avec
# accord (D-SYS-SW-2). Rien d'installé, rien sur le réseau.
#   python3 banc/essai-sys-suite.py
# Licence : GPL-3.0-or-later
import json, os, socket, sys, tempfile, time

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = tempfile.mkdtemp(prefix="ianpf-sys-")
os.environ["IANPF_CONF"] = os.path.join(TMP, "ianpf.conf")
os.environ["IANPF_EVTS"] = os.path.join(TMP, "evenements.jsonl")
os.environ["IANPF_LANGUES"] = os.path.join(RACINE, "ui", "langues")
os.environ["IANPF_ACTION_SOCK"] = os.path.join(TMP, "action.sock")
os.environ["IANPF_IA_CLE_FICHIER"] = os.path.join(TMP, "ia-cle")
os.environ["IANPF_PORTAIL_DOSSIER"] = os.path.join(TMP, "portail")
os.environ["IANPF_PORTAIL_CONF"] = os.path.join(TMP, "etc", "portail.json")
os.environ["IANPF_ETC"] = os.path.join(TMP, "etc")
os.environ["IANPF_ACME_WEBROOT"] = os.path.join(TMP, "acme")
for _k, _v in (("IANPF_VPN_DIR", "vpn-etc"), ("IANPF_VPN_VAR", "vpn-var"), ("IANPF_VPN_CONTRAT", "vpn.json"),
               ("IANPF_VPN_SOCK", "vpn.sock")):
    os.environ[_k] = os.path.join(TMP, _v)
os.makedirs(os.path.join(TMP, "etc"), exist_ok=True)
os.makedirs(os.path.join(TMP, "portail"), exist_ok=True)
open(os.environ["IANPF_CONF"], "w").write("BOX_IP=10.0.0.1\n")
sys.path.insert(0, os.path.join(RACINE, "agent"))
sys.path.insert(0, os.path.join(RACINE, "ui"))
import ianpf_commun as C          # noqa: E402
import ianpf_systeme as S         # noqa: E402
import ianpf_portail as P         # noqa: E402

ok = ko = 0


def verifier(nom, cond, detail=""):
    global ok, ko
    if cond:
        ok += 1
        print("OK    ", nom)
    else:
        ko += 1
        print("ECHEC ", nom, detail)


EVS = []
C.evenement = lambda g, t, m, cle, **p: EVS.append((g, cle, p))
etats = {}
S.poser_etat = lambda b, **k: etats.setdefault(b, {}).update(k)
S.etat = lambda b: dict(etats.get(b, {}))

# ------------------------------------------------------------------ relais syslog
EVTS = os.environ["IANPF_EVTS"]
C.EVTS = EVTS
S.RELAIS_ETAT = os.path.join(TMP, "relais.json")
S.TEST_SYSLOG = os.path.join(TMP, "test-syslog")
SORTIE = os.path.join(TMP, "sortie.log")
open(SORTIE, "w").close()
S.ouvrir_sortie = lambda: open(SORTIE, "a", encoding="ascii", errors="replace")
CLE = bytes(range(32))
S.cle_pseudo = lambda creer=False: CLE


def ecrire_evts(evs, mode="a"):
    with open(EVTS, mode, encoding="utf-8") as f:
        for e in evs:
            f.write(json.dumps(e) + "\n")


def ev(i, ts=None, **p):
    return {"t": "2026-12-09T10:00:%02d" % (i % 60), "ts": ts if ts is not None else 1000 + i, "gravite": "important",
            "type": "isolement", "cle": "msg.isolement", "machine": "192.168.1.%d" % (10 + i),
            "texte": "Poste-de-Jean isolé (192.168.1.%d)" % (10 + i), "params": {"ip": "192.168.1.%d" % (10 + i),
                                                                                "nom": "Poste-de-Jean", "n": 3}}


def sorties():
    try:
        return [l for l in open(SORTIE, encoding="ascii").read().split("\n") if l]
    finally:
        open(SORTIE, "w").close()


cfg = {"actif": True, "categories": list(S.CATEGORIES), "suricata": False, "pseudonymiser": True,
       "clair_accord": None, "pseudo_rotation": "jour"}
ecrire_evts([ev(0)], "w")
S.relais_passe(cfg, "box")          # première passe : départ à la fin, rien du passé
verifier("première activation : rien du passé n'est envoyé", sorties() == [])
ecrire_evts([ev(1), ev(2, ts=500)])  # ts NON croissant (écrit par un autre processus) : envoyé quand même
n = S.relais_passe(cfg, "box")
lignes = sorties()
verifier("SYS-12 : horodatage non croissant -> ligne envoyée (avancement par position)", n == 2 and len(lignes) == 2, lignes)
tout = "\n".join(lignes)
verifier("SYS-2 : pseudonymisé = aucun texte français ni nom ni IP interne",
         "Poste-de-Jean" not in tout and "192.168.1." not in tout and "texte" not in tout and "isolé" not in tout, tout[:300])
verifier("SYS-2 : nombres gardés", '"n":3' in tout.replace(" ", "") or '"n":"3"' in tout, tout[:300])
# purge RGPD : fichier remplacé, contient encore les 2 dernières lignes envoyées + 1 neuve
os.replace(EVTS, EVTS + ".old")
ecrire_evts([ev(1), ev(2, ts=500), ev(3)], "w")
n = S.relais_passe(cfg, "box")
verifier("SYS-12 : fichier remplacé (purge) -> seule la ligne neuve part (empreintes)", n == 1, n)
sorties()
# fichier remplacé sans aucune ligne déjà vue -> tout est neuf
os.replace(EVTS, EVTS + ".old2")
ecrire_evts([ev(4), ev(5)], "w")
verifier("SYS-12 : fichier remplacé tout neuf -> tout part", S.relais_passe(cfg, "box") == 2)
sorties()
# ligne de plus de 4 Mo sans fin de ligne
S.BLOC_RELAIS = 1024
with open(EVTS, "a", encoding="utf-8") as f:
    f.write("x" * 5000 + "\n")
ecrire_evts([ev(6)])
EVS.clear()
n1 = S.relais_passe(cfg, "box")
n2 = S.relais_passe(cfg, "box")
verifier("SYS-12 : ligne trop longue sautée + évènement, la suite passe",
         n1 + n2 == 1 and any(c == "sys.msg.relais_ligne_sautee" for _g, c, _p in EVS), (n1, n2, EVS))
S.BLOC_RELAIS = 4 * 1024 * 1024
sorties()
# recul d'horloge
st = json.load(open(S.RELAIS_ETAT))
st["horloge"] = time.time() + 3600
json.dump(st, open(S.RELAIS_ETAT, "w"))
EVS.clear()
S.relais_passe(cfg, "box")
verifier("SYS-12 : recul de l'horloge signalé", any(c == "sys.msg.relais_horloge_recul" for _g, c, _p in EVS), EVS)
# clair : seulement pseudonymiser=False ET accord tracé
ecrire_evts([ev(7)])
cfg2 = dict(cfg, pseudonymiser=False)
S.relais_passe(cfg2, "box")
verifier("SYS-2 : case décochée SANS accord -> toujours pseudonymisé", "Poste-de-Jean" not in "\n".join(sorties()))
ecrire_evts([ev(8)])
cfg3 = dict(cfg2, clair_accord={"auteur": "administrateur", "date": "2026-12-09T10:00:00"})
S.relais_passe(cfg3, "box")
verifier("SYS-2 : décochée + accord tracé -> en clair", "Poste-de-Jean" in "\n".join(sorties()))
S.cle_pseudo = lambda creer=False: None
ecrire_evts([ev(9)])
verifier("SYS-2 : clé absente -> rien n'est écrit", S.relais_passe(cfg, "box") == 0 and sorties() == [])
S.cle_pseudo = lambda creer=False: CLE
verifier("SYS-2 : plus de pseudonymisation locale (RE_IP4 / pseudonymiser retirés)",
         not hasattr(S, "RE_IP4") and not hasattr(S, "pseudonymiser"))
a = {"event_type": "alert", "timestamp": "2026-12-09T10:00:00Z", "src_ip": "192.168.1.20", "dest_ip": "8.8.8.8",
     "alert": {"signature": "x", "signature_id": 1, "severity": 2}}
l = S.ligne_suricata(a, cfg, "box", CLE) or ""
verifier("SYS-2 : Suricata -> IP interne pseudonymisée, IP d'Internet lisible", "192.168.1.20" not in l and "8.8.8.8" in l, l)

# ------------------------------------------------------------------ portail : proposition seulement (SYS-11)
etat_p = {"statut": "relie"}
P.lire_reponse({"options": {"maj_auto": True, "sauvegarde": True, "alertes": True}}, etat_p)
verifier("SYS-11 : réponse du portail = proposition, aucune option active sans accord local",
         etat_p.get("propositions", {}).get("maj_auto") is True and not any(P.options_actives(etat_p).values()), etat_p)
json.dump({"sauvegarde": {"date": "2026-12-09T10:00:00"}}, open(P.ACCORDS, "w"))
verifier("SYS-11 : accord local pour « sauvegarde » -> seule cette option agit",
         P.options_actives(etat_p) == {"maj_auto": False, "sauvegarde": True, "alertes": False}, P.options_actives(etat_p))
P.lire_reponse({"options": {"maj_auto": True, "sauvegarde": False, "alertes": True}}, etat_p)
verifier("SYS-11 : le portail retire sa proposition -> option coupée malgré l'accord", not P.options_actives(etat_p)["sauvegarde"])
verifier("SYS-11 : état d'avant (options seules) = proposition, pas activation",
         not P.options_actives({"options": {"maj_auto": True, "sauvegarde": False, "alertes": False}})["maj_auto"])
verifier("SYS-11 : fichier d'accords jamais archivé ni restauré", P.exclu("portail-accords.json") and P.exclu("ntfy-jeton"))

# ------------------------------------------------------------------ DNS dynamique (SYS-9)
cfgd = {"detection": "ipify", "hors_ue": "", "fournisseur": "duckdns", "nom": "x"}
S.adresses_box = lambda: ["81.2.3.4"]
EVS.clear()
verifier("SYS-9 : seconde source (carte publique) en désaccord -> pas de mise à jour + évènement",
         not S.confirmer_changement_ip(cfgd, {}, "82.1.1.1")
         and any(c == "sys.msg.ddns_desaccord" for _g, c, _p in EVS))
verifier("SYS-9 : seconde source concordante -> confirmé", S.confirmer_changement_ip(cfgd, {}, "81.2.3.4"))
S.adresses_box = lambda: ["10.0.0.1"]
etats.clear()
verifier("SYS-9 : pas de seconde source -> 1re lecture en attente", not S.confirmer_changement_ip(cfgd, {}, "82.1.1.1"))
verifier("SYS-9 : même lecture à la passe suivante -> confirmé",
         S.confirmer_changement_ip(cfgd, S.etat("ddns"), "82.1.1.1"))

# ------------------------------------------------------------------ webroot / standalone (D-SYS-1b)
S.ACME_WEBROOT = os.environ["IANPF_ACME_WEBROOT"]
S.dossier = lambda c, mode=0o700, uid=0, gid=0: os.makedirs(c, mode=mode, exist_ok=True)
S._ecoute_80 = lambda attente=0: True
w = S.preparer_webroot()
verifier("D-SYS-1b : ianpf-blocage écoute -> --webroot, dossier des jetons créé",
         w and os.path.isdir(os.path.join(S.ACME_WEBROOT, ".well-known", "acme-challenge"))
         and "--webroot" in S.args_http01(w) and "--standalone" not in S.args_http01(w))
S.retirer_webroot()
verifier("D-SYS-1b : dossier retiré après l'opération", not os.path.exists(S.ACME_WEBROOT))
S._ecoute_80 = lambda attente=0: False
w = S.preparer_webroot()
verifier("D-SYS-1b : personne n'écoute -> repli --standalone, dossier retiré",
         not w and not os.path.exists(S.ACME_WEBROOT) and "--standalone" in S.args_http01(w))
verifier("D-SYS-1b : crochets acme-port dans les deux modes",
         all("acme-port ouvrir" in " ".join(S.args_http01(x)) for x in (True, False)))

# ------------------------------------------------------------------ service d'actions (D-SYS-3, D-SYS-SW-2)
import ianpf_action as A          # noqa: E402
A.C.evenement = C.evenement
A.adresses = lambda h, p: {__import__("ipaddress").ip_address("192.168.1.5")} if "interne" in h else \
    {__import__("ipaddress").ip_address("159.69.1.1")}
SUJET = "https://ntfy.example/AbCdEfGh1234567890xyzW"


def refus(f, *a):
    try:
        f(*a)
    except A.Refus as e:
        return e.code
    return None


ecrits = []
C.ecrire_conf = A.C.ecrire_conf = lambda k, v: ecrits.append((k, v))
verifier("D-SYS-3 : hôte ntfy interne refusé",
         refus(A.a_conf, {"reglages": {"ALERTE_NTFY": "https://ntfy.interne/AbCdEfGh1234567890xyzW"}}) == "ntfy_hote")
verifier("D-SYS-3 : sujet ntfy court refusé",
         refus(A.a_conf, {"reglages": {"ALERTE_NTFY": "https://ntfy.example/court"}}) == "ntfy_sujet")
verifier("D-SYS-3 : sujet ntfy long, hôte public accepté", refus(A.a_conf, {"reglages": {"ALERTE_NTFY": SUJET}}) is None)
verifier("D-SYS-3 : ALERTE_DETAIL oui accepté, valeur libre refusée",
         refus(A.a_conf, {"reglages": {"ALERTE_DETAIL": "oui"}}) is None
         and refus(A.a_conf, {"reglages": {"ALERTE_DETAIL": "tout"}}) == "reglage")
A.NTFY_JETON = os.path.join(TMP, "etc", "ntfy-jeton")
A.a_ntfy_jeton({"jeton": "tk_abcdefghijklmnop"})
verifier("D-SYS-3 : jeton ntfy écrit en 0600", oct(os.stat(A.NTFY_JETON).st_mode & 0o777) == "0o600")
verifier("D-SYS-3 : jeton invalide refusé", refus(A.a_ntfy_jeton, {"jeton": "a b"}) == "parametre")
A.a_ntfy_jeton({"jeton": ""})
verifier("D-SYS-3 : jeton vide = retiré", not os.path.exists(A.NTFY_JETON))
A.C.charger_etat = lambda: {"isolees": {"192.168.1.30": {"jusqu": 0}, "192.168.1.31": {"jusqu": time.time() + 60}}}
lances = []
A.lancer_unite = lambda u, cmd, d, netns=False, proprietes=(): lances.append((u, cmd, proprietes)) or True


def alerte_sw(ip):
    """ZONE-CIBLES-RÉSEAU : la coupure cite l'alerte switch.refus_serveur de CETTE adresse (repère revérifié par root)."""
    e = {"t": time.strftime("%Y-%m-%dT%H:%M:%S"), "ts": time.time(), "gravite": "critique", "type": "switch",
         "machine": ip, "cle": "switch.refus_serveur", "params": {"ip": ip}, "auteur": "box"}
    with open(C.EVTS, "a", encoding="utf-8") as f:   # C.evenement est remplacé par un témoin dans cet essai
        f.write(json.dumps(e) + chr(10))
    return C.ref_alerte(e)


SW = {ip: alerte_sw(ip) for ip in ("192.168.1.30", "192.168.1.31", "192.168.1.40")}
verifier("ZONE-CIBLES-RÉSEAU : coupure sans alerte citée / avec l'alerte d'une autre adresse -> refus, rien lancé",
         refus(A.a_switch_couper_accord, {"cible": "192.168.1.30"}) == "cible_non_prouvee"
         and refus(A.a_switch_couper_accord, {"cible": "192.168.1.30", "alerte": SW["192.168.1.40"]}) == "cible_non_prouvee"
         and not lances, lances)
verifier("D-SYS-SW-2 : machine non isolée -> refus",
         refus(A.a_switch_couper_accord, {"cible": "192.168.1.40", "alerte": SW["192.168.1.40"]}) == "non_isolee")
verifier("D-SYS-SW-2 : isolement à durée limitée -> refus",
         refus(A.a_switch_couper_accord, {"cible": "192.168.1.31", "alerte": SW["192.168.1.31"]}) == "non_isolee")
verifier("D-SYS-SW-2 : isolée sans limite -> --couper-accord en unité confinée",
         refus(A.a_switch_couper_accord, {"cible": "192.168.1.30", "alerte": SW["192.168.1.30"]}) is None and lances
         and lances[-1][1][-2:] == ["--couper-accord", "192.168.1.30"] and "-I" in lances[-1][1]
         and any(p.startswith("SystemCallFilter") for p in lances[-1][2]), lances)
verifier("D-SYS-SW-2 : verifier_mdp, switch_couper_accord, ntfy_jeton exigent le code (sans condition)",
         all(A.SENSIBLES.get(k, 0) is None for k in ("verifier_mdp", "switch_couper_accord", "ntfy_jeton")))
verifier("SYS-11 : portail accord accepté = code ; retiré = sans code",
         A.SENSIBLES["portail"]({"op": "accord", "accepter": True}) and not A.SENSIBLES["portail"]({"op": "accord", "accepter": False}))

# ------------------------------------------------------------------ action « switchs » (D-SYS-SW-5)
A.SWITCHS_CONF = os.path.join(TMP, "etc", "switchs.conf")
A.SWITCHS_SECRETS = os.path.join(TMP, "etc", "switchs")
BON = {"op": "enregistrer", "adresse": "192.168.1.2", "utilisateur": "ianpf", "auth": "SHA-256", "priv": "AES",
       "mdp_auth": "motdepasse-auth1", "mdp_priv": "motdepasse-priv1", "proteges": "24,25", "max_mac": 3,
       "mac": "aa:bb:cc:dd:ee:ff"}
for cle_, val_, code_ in (("adresse", "8.8.8.8", "adresse"), ("utilisateur", "a b", "utilisateur"), ("auth", "MD5", "auth"),
                          ("priv", "DES", "priv"), ("mdp_auth", "court", "mdp"), ("mdp_priv", "a b c d e f g", "mdp"),
                          ("proteges", "Gi1/0/1;" + "re" + "boot", "proteges"), ("proteges", "Gi 1/0/1", "proteges"), ("max_mac", 0, "max_mac"), ("max_mac", True, "max_mac"),
                          ("mac", "zz", "mac")):
    verifier(f"D-SYS-SW-5 : {cle_}={val_!r} refusé ({code_})", refus(A.a_switchs, dict(BON, **{cle_: val_})) == code_)
verifier("D-SYS-SW-5 : nouveau switch sans mots de passe refusé",
         refus(A.a_switchs, dict(BON, mdp_auth="", mdp_priv="")) == "mdp")
verifier("D-SYS-SW-5 : enregistrement valide", refus(A.a_switchs, BON) is None)
conf_ = open(A.SWITCHS_CONF, encoding="utf-8").read()
verifier("D-SYS-SW-5 : aucun mot de passe dans switchs.conf, conf et secrets en 0600",
         "motdepasse" not in conf_ and oct(os.stat(A.SWITCHS_CONF).st_mode & 0o777) == "0o600"
         and all(oct(os.stat(os.path.join(A.SWITCHS_SECRETS, "192.168.1.2." + q)).st_mode & 0o777) == "0o600"
                 for q in ("auth", "priv")))
import ianpf_switch as W          # noqa: E402
W.SWITCHS_CONF = A.SWITCHS_CONF
W._fichier_sur = lambda c: os.path.isfile(c)          # hors root : propriétaire non vérifiable
sws_, refus_ = W.charger_switchs({"SWITCH_SNMP_FAIBLE": "non"})
verifier("D-SYS-SW-5 : relu par ianpf_switch (SNMPv3 authPriv SHA-256/AES, ports, max_mac, mac)",
         len(sws_) == 1 and sws_[0]["auth"] == "SHA-256" and sws_[0]["mdp_auth"] == "motdepasse-auth1"
         and sws_[0]["proteges"] == {24, 25} and sws_[0]["max_mac"] == 3 and sws_[0]["mac"] == "aa:bb:cc:dd:ee:ff"
         and not refus_, (sws_, refus_))
verifier("D-SYS-SW-5 : mots de passe vides sur un switch connu = inchangés",
         refus(A.a_switchs, dict(BON, mdp_auth="", mdp_priv="", max_mac=5)) is None
         and W.charger_switchs({"SWITCH_SNMP_FAIBLE": "non"})[0][0]["mdp_priv"] == "motdepasse-priv1")
e_ = A.a_switchs({"op": "etat"})
verifier("D-SYS-SW-5 : état sans aucun secret", "motdepasse" not in json.dumps(e_) and e_["switchs"][0]["max_mac"] == "5", e_)
A.C.lire_conf = lambda: {}
verifier("D-SYS-SW-5 : mode faible = booléen strict", refus(A.a_switchs, {"op": "faible", "oui": "oui"}) == "parametre"
         and refus(A.a_switchs, {"op": "faible", "oui": True}) is None and ("SWITCH_SNMP_FAIBLE", "oui") in ecrits)
verifier("D-SYS-SW-5 : retirer efface la ligne et les secrets",
         refus(A.a_switchs, {"op": "retirer", "adresse": "192.168.1.2"}) is None
         and "192.168.1.2" not in open(A.SWITCHS_CONF).read() and not os.listdir(A.SWITCHS_SECRETS))
verifier("D-SYS-SW-5 : retirer un switch inconnu -> inconnu",
         refus(A.a_switchs, {"op": "retirer", "adresse": "192.168.1.2"}) == "inconnu")
verifier("D-SYS-SW-5 : écriture = code, lecture sans", A.SENSIBLES["switchs"]({"op": "enregistrer"})
         and A.SENSIBLES["switchs"]({"op": "faible"}) and not A.SENSIBLES["switchs"]({"op": "etat"}))
verifier("D-SYS-SW-5 : la page envoie {ip, alerte} pour couper -> accepté",
         refus(A.a_switch_couper_accord, {"ip": "192.168.1.30", "alerte": SW["192.168.1.30"]}) is None)

print(f"\n{ok} réussi(s), {ko} échec(s)")
sys.exit(1 if ko else 0)
