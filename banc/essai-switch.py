#!/usr/bin/env python3
# IA-N Pare-feu — essais HORS LIGNE de l'option « coupure du port du switch » (agent/ianpf_switch.py) et des
# corrections de l'inventaire, audit complet « système et périphériques » (09/12/2026) :
#   SYS-4  écriture SNMP : SNMPv3 authPriv seulement (v2c / authNoPriv / MD5 / DES refusés sauf SWITCH_SNMP_FAIBLE=oui,
#          alors alerte) ; plus de communauté en clair dans ianpf.conf ; aucun secret dans les refus ni les événements ;
#          adresse matérielle du switch épinglée : un usurpateur ARP ne reçoit aucun secret ;
#   SYS-5  coupure seulement sur un port confirmé (2 relevés identiques, aucune autre place dans l'heure) ; jamais
#          pour un équipement déclaré ni sur son port ; « accord » de l'administrateur ;
#   SYS-6  port d'accès saturé = alerte (contournement) ; entretien : nouvel essai, nom de port revérifié ;
#   SYS-10 inventaire : une trame d'un autre port ou d'une autre IP ne renomme ni ne reclasse une fiche confirmée ;
#          un équipement déclaré n'est jamais renommé ni reclassé ; « caméra » d'après
#          le nom seulement à la création ; jamais de vérification de mot de passe vers un équipement déclaré ;
#   SYS-13 noms et classes DHCP : saut de ligne final refusé.
#   PORT   port protégé par numéro, ifIndex ou NOM (« Gi1/0/1 ») : règle unique valider_port_switch, module ET action
#          root « switchs » ; valeurs piégées refusées ; ARP : « ianpf-pare-feu --switchs-arp » après épinglage
#          et changement de switchs.conf, échec = évènement non bloquant.
# Le switch est SIMULÉ (la fonction snmp du module est remplacée) : aucune commande SNMP, aucun réseau, aucun root.
#   python3 banc/essai-switch.py        (Linux, WSL, Windows)
# Le rejeu réel (snmpd + pont Linux) est banc/preuve-switch.sh (S16 et suivants), au banc seulement.
# Code de sortie 0 = tous les essais passent.
# Licence : GPL-3.0-or-later
import json, os, shutil, sys, tempfile, time

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.dirname(ICI)
TMP = tempfile.mkdtemp(prefix="ianpf-switch-")
os.environ["IANPF_CONF"] = os.path.join(TMP, "ianpf.conf")
os.environ["IANPF_LANGUES"] = os.path.join(RACINE, "ui", "langues")
os.environ["IANPF_SWITCHS"] = os.path.join(TMP, "switchs.conf")
os.environ["IANPF_SWITCH_ETAT"] = os.path.join(TMP, "switch-ports.json")
os.environ["IANPF_INVENTAIRE"] = os.path.join(TMP, "inventaire.json")
os.environ["IANPF_POSTES_ETC"] = os.path.join(TMP, "postes-etc")
os.makedirs(os.path.join(TMP, "postes-etc"), exist_ok=True)
os.makedirs(os.path.join(TMP, "lib"), exist_ok=True)
sys.path.insert(0, os.path.join(RACINE, "agent"))
import ianpf_commun as C
C.EVTS, C.VERROU, C.ETAT = (os.path.join(TMP, "lib", n) for n in ("evenements.jsonl", ".verrou", "etat.json"))
import ianpf_switch as S

OK = [0, 0]
EVTS, ALERTES = [], []
SECRET_AUTH, SECRET_PRIV, COMMU = "Auth-Secret-Essai-1234", "Priv-Secret-Essai-5678", "communaute-ecriture-XYZ"


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK   " if cond else "ECHEC"), nom, ("— " + str(detail)[:400]) if detail and not cond else "", flush=True)


def conf(**k):
    base = {"MODE": "banc", "BOX_IP": "10.99.0.1", "BOX_RESEAU": "10.99.0.0/24", "PASSERELLE": "10.99.0.254",
            "LANGUE": "fr", "SWITCH_COUPURE": "oui"}
    base.update(k)
    open(os.environ["IANPF_CONF"], "w").write("".join(f'{a}="{b}"\n' for a, b in base.items()))


def fichier(nom, contenu):
    p = os.path.join(TMP, nom)
    open(p, "w").write(contenu + "\n")
    # un secret « fichier » commence par « / » : sous Windows, chemin depuis la racine du lecteur courant
    return p.replace("\\", "/")[2:] if len(p) > 1 and p[1] == ":" else p


# ------------------------------------------------------------------ témoins
C.evenement = lambda g, t, m, cle, **k: EVTS.append((cle, g, k)) or {}
C.prevenir = lambda sujet, texte, attendre=False: ALERTES.append((sujet, texte))
C.nom_machine = lambda ip: ip
C.protegees = lambda: {"10.99.0.1", "10.99.0.254"}
PROT_IA = {"10.99.0.60": "serveur_critique", "10.99.0.70": "poste_admin"}
C.protegees_ia = lambda c=None: dict(PROT_IA)
C.tables_l2 = lambda c=None: {"voisins": {"10.99.0.60": "02:00:00:00:00:60", "10.99.0.254": "02:00:00:00:00:fe"},
                              "fdb": {}, "liens": [], "inventaire": {}, "brmac": "02:bb:00:00:00:01",
                              "brmacs": {"02:bb:00:00:00:01"}, "wans": set()}
S.outils_presents = lambda: True
S.time.sleep = lambda s: SWITCH.apres_pause()
S._fichier_sur = lambda p: os.path.isfile(p) and not os.path.basename(p).startswith("ouvert")
ISOLEES = {}
C.charger_etat = lambda: {"isolees": ISOLEES}
MACS_SWITCH = {"10.0.0.2": "02:5a:00:00:00:02"}
C.mac_de = lambda ip, sonder=True: MACS_SWITCH.get(ip, "")


class FauxSwitch:
    """Switch simulé : table des adresses (BRIDGE-MIB), port -> ifIndex, ifName, ifAdminStatus ; journal des envois."""
    def __init__(self):
        self.table = {}
        self.ifindex = {p: 1000 + p for p in range(1, 49)}
        self.noms = {1000 + p: f"Gi1/0/{p}" for p in range(1, 49)}
        self.admin = {}
        self.envois = []           # (switch, commande, conf snmp écrite)
        self.pause = None          # fonction appelée pendant time.sleep (changement entre deux relevés)

    def apres_pause(self):
        if self.pause:
            f, self.pause = self.pause, None
            f()

    def snmp(self, sw, nom, args, delai):
        ok, detail = S.switch_authentique(sw)
        if not ok:
            return 125, "", detail
        self.envois.append((sw["adresse"], nom, S._conf_snmp(sw)))
        oid = args[0]
        if nom == "snmpwalk" and oid == S.OID_FDB_PORT:
            return 0, "".join(f"{oid}.{S.mac_oid(m)} {p}\n" for m, p in self.table.items()), ""
        if nom == "snmpwalk" and oid == S.OID_QFDB_PORT:
            return 0, "", ""
        if nom == "snmpwalk" and oid == S.OID_IFNAME:
            return 0, "".join(f'{oid}.{i} "{n}"\n' for i, n in self.noms.items()), ""
        if nom == "snmpget" and oid.startswith(S.OID_BASE_IFINDEX + "."):
            p = int(oid.rsplit(".", 1)[1])
            return 0, f"{oid} {self.ifindex.get(p, 0)}\n", ""
        if nom == "snmpget" and oid.startswith(S.OID_IFNAME + "."):
            i = int(oid.rsplit(".", 1)[1])
            return 0, f'{oid} "{self.noms.get(i, "")}"\n', ""
        if nom == "snmpget" and oid.startswith(S.OID_ADMIN + "."):
            i = int(oid.rsplit(".", 1)[1])
            return 0, f"{oid} {self.admin.get(i, 1)}\n", ""
        if nom == "snmpget" and oid == S.OID_SYSUPTIME:
            return 0, f"{oid} 12345\n", ""
        if nom == "snmpset" and oid.startswith(S.OID_ADMIN + "."):
            i = int(oid.rsplit(".", 1)[1])
            self.admin[i] = int(args[2])
            return 0, "", ""
        return 1, "", "oid inconnu"


SWITCH = FauxSwitch()
S.snmp = SWITCH.snmp


def remise_a_zero():
    for f in (os.environ["IANPF_SWITCH_ETAT"], os.environ["IANPF_INVENTAIRE"]):
        if os.path.exists(f):
            os.remove(f)
    S._AUTHENTIQUES.clear()
    SWITCH.admin.clear(); SWITCH.envois.clear(); SWITCH.pause = None
    EVTS.clear(); ALERTES.clear(); ISOLEES.clear()


def cles():
    return [e[0] for e in EVTS]


def switchs_conf(ligne):
    open(os.environ["IANPF_SWITCHS"], "w").write(ligne + "\n")


AUTH, PRIV = fichier("sw.auth", SECRET_AUTH), fichier("sw.priv", SECRET_PRIV)
COM = fichier("sw.commu", COMMU)
V3 = f"10.0.0.2 v3 utilisateur=ianpf auth=SHA-256 mdp_auth={AUTH} priv=AES mdp_priv={PRIV} proteges=48"
PC, MPC = "10.99.0.10", "02:00:00:00:00:10"


# ================================================================== SYS-4
def essai_sys4():
    remise_a_zero()
    conf()
    switchs_conf(V3)
    sws, refus = S.charger_switchs()
    verifier("SYS-4 : SNMPv3 authPriv SHA-256 + AES : accepté, non « faible »",
             len(sws) == 1 and sws[0]["niveau"] == "authPriv" and not sws[0]["faible"] and not refus, (sws, refus))
    for ligne, quoi in ((f"10.0.0.2 v2c communaute={COM}", "v2c"),
                        (f"10.0.0.2 v3 utilisateur=ianpf auth=SHA mdp_auth={AUTH} niveau=authNoPriv", "authNoPriv"),
                        (f"10.0.0.2 v3 utilisateur=ianpf auth=MD5 mdp_auth={AUTH} priv=AES mdp_priv={PRIV}", "MD5"),
                        (f"10.0.0.2 v3 utilisateur=ianpf auth=SHA mdp_auth={AUTH} priv=DES mdp_priv={PRIV}", "DES")):
        switchs_conf(ligne)
        sws, refus = S.charger_switchs()
        verifier(f"SYS-4 : {quoi} refusé par défaut (motif donné, aucun secret dans le refus)",
                 not sws and refus and not any(x in " ".join(refus) for x in (SECRET_AUTH, SECRET_PRIV, COMMU)), refus)
    conf(SWITCH_SNMP_FAIBLE="oui")
    switchs_conf(f"10.0.0.2 v2c communaute={COM}")
    sws, refus = S.charger_switchs()
    verifier("SYS-4 : v2c accepté seulement avec SWITCH_SNMP_FAIBLE=oui, marqué « faible »",
             len(sws) == 1 and sws[0]["faible"] == "v2c", (sws, refus))
    EVTS.clear()
    S.get(sws[0], S.OID_SYSUPTIME)
    verifier("SYS-4 : ... et chaque usage du mode faible lève une alerte critique « secret lisible »",
             any(e[0] == "switch.snmp_faible" and e[1] == "critique" for e in EVTS), EVTS)
    # communauté EN CLAIR dans ianpf.conf : refusée, et jamais recopiée dans un refus ni un événement
    os.remove(os.environ["IANPF_SWITCHS"])
    conf(SWITCH_SNMP=f"10.0.0.3:{COMMU}", SWITCH_SNMP_FAIBLE="oui")
    sws, refus = S.charger_switchs()
    verifier("SYS-4 : SWITCH_SNMP=adresse:communauté (en clair dans ianpf.conf) : refusé, même en mode faible",
             not sws and any("en clair" in r for r in refus) and not any(COMMU in r for r in refus), refus)
    conf(SWITCH_SNMP=f"{COMMU}-sans-adresse")
    sws, refus = S.charger_switchs()
    verifier("SYS-4 : entrée SWITCH_SNMP illisible : le refus ne recopie pas la valeur",
             not sws and refus and not any(COMMU in r for r in refus), refus)
    conf(SWITCH_SNMP=f"10.0.0.3:{COM}")
    sws, refus = S.charger_switchs()
    verifier("SYS-4 : SWITCH_SNMP=adresse:/fichier en v2c sans SWITCH_SNMP_FAIBLE : refusé", not sws and refus, refus)
    # adresse matérielle du switch épinglée : un usurpateur ARP ne reçoit rien
    remise_a_zero()
    conf()
    switchs_conf(V3)
    sw = S.charger_switchs()[0][0]
    S.get(sw, S.OID_SYSUPTIME)
    e = S.charger()
    verifier("SYS-4 : 1er contact : adresse matérielle du switch épinglée",
             e.get("macs_switch", {}).get("10.0.0.2") == "02:5a:00:00:00:02", e)
    S._AUTHENTIQUES.clear(); SWITCH.envois.clear(); EVTS.clear()
    MACS_SWITCH["10.0.0.2"] = "02:66:66:66:66:66"     # un poste répond à la place du switch
    ok, v, err = S.get(sw, S.OID_SYSUPTIME)
    verifier("SYS-4 : autre adresse matérielle derrière l'adresse du switch : RIEN envoyé, alerte critique",
             not ok and not SWITCH.envois and any(e[0] == "switch.usurpation_switch" for e in EVTS), (ok, SWITCH.envois, EVTS))
    MACS_SWITCH["10.0.0.2"] = "02:5a:00:00:00:02"
    S._AUTHENTIQUES.clear()
    switchs_conf(V3 + " mac=02:5a:00:00:00:99")
    sw = S.charger_switchs()[0][0]
    ok, _v, _e = S.get(sw, S.OID_SYSUPTIME)
    verifier("SYS-4 : option mac= de switchs.conf prioritaire (différente de la réponse : refus)", not ok)
    S._AUTHENTIQUES.clear()
    switchs_conf(V3)
    verifier("SYS-4 : aucun secret dans les événements écrits",
             not any(x in json.dumps(EVTS, ensure_ascii=False) for x in (SECRET_AUTH, SECRET_PRIV, COMMU)))


# ================================================================== SYS-5 / SYS-6 : coupure
def isoler(ip, mac, **k):
    ISOLEES[ip] = {"ts": time.time() - 600, "mac": mac, "jusqu": 0, "applique": True, **k}


def essai_sys5():
    remise_a_zero()
    conf()
    switchs_conf(V3)
    SWITCH.table = {MPC: 5, "02:00:00:00:00:60": 7, "02:00:00:00:00:61": 8,
                    **{f"02:5b:00:00:00:{i:02x}": 48 for i in range(10)}}
    isoler(PC, MPC)
    code = S.couper(PC)
    verifier("SYS-5 : PC isolé, port confirmé par 2 relevés identiques : port coupé",
             code == 0 and SWITCH.admin.get(1005) == 2 and "switch.port_coupe" in cles(), (code, SWITCH.admin, cles()))
    walks = sum(1 for _a, n, _c in SWITCH.envois if n == "snmpwalk")
    verifier("SYS-5 : ... après DEUX relevés de la table du switch", walks >= 2, walks)
    verifier("SYS-4 : la coupure est faite en SNMPv3 authPriv (conf net-snmp temporaire)",
             all("defSecurityLevel authPriv" in cf for _a, _n, cf in SWITCH.envois))
    ISOLEES.clear()
    S.rouvrir(PC)
    verifier("SYS-5 : libération : port rouvert", SWITCH.admin.get(1005) == 1, SWITCH.admin)

    # serveur déclaré (protegees_ia) : un poste qui se fait passer pour lui ne fait pas couper son port
    remise_a_zero()
    isoler("10.99.0.60", "02:00:00:00:00:60")
    code = S.couper("10.99.0.60")
    verifier("SYS-5 : serveur critique déclaré isolé (usurpation ?) : port JAMAIS coupé, alerte critique",
             code == 1 and not SWITCH.admin and any(e[0] == "switch.refus_serveur" and e[1] == "critique" for e in EVTS),
             (SWITCH.admin, EVTS))
    remise_a_zero()
    isoler("10.99.0.70", "02:00:00:00:00:70")
    S.couper("10.99.0.70")
    verifier("SYS-5 : poste administrateur déclaré : port jamais coupé", not SWITCH.admin and "switch.refus_serveur" in cles())
    remise_a_zero()
    json.dump({"serveurs": ["10.99.0.61"]}, open(os.path.join(TMP, "postes-etc", "reglages.json"), "w"))
    isoler("10.99.0.61", "02:00:00:00:00:61")
    S.couper("10.99.0.61")
    verifier("SYS-5 : serveur de la page Postes Windows : port jamais coupé", not SWITCH.admin and "switch.refus_serveur" in cles())
    os.remove(os.path.join(TMP, "postes-etc", "reglages.json"))
    remise_a_zero()
    json.dump({"version": 2, "appareils": {"02:00:00:00:00:61": {"ip": "10.99.0.61", "zone": "serveurs"}}},
              open(os.environ["IANPF_INVENTAIRE"], "w"))
    isoler("10.99.0.61", "02:00:00:00:00:61")
    S.couper("10.99.0.61")
    verifier("SYS-5 : machine de la zone « serveurs » de l'inventaire : port jamais coupé",
             not SWITCH.admin and "switch.refus_serveur" in cles())
    # le PC isolé est sur le MÊME port qu'un serveur déclaré (petit switch non administré derrière) : refus
    remise_a_zero()
    SWITCH.table[MPC] = 7
    isoler(PC, MPC)
    S.couper(PC)
    verifier("SYS-5 : port où est vu un serveur déclaré : jamais coupé", not SWITCH.admin and "switch.refus_equipement" in cles())
    SWITCH.table[MPC] = 5
    # port déclaré protégé (liaison montante) et port du pare-feu
    remise_a_zero()
    SWITCH.table[MPC] = 48
    SWITCH.table = {k: v for k, v in SWITCH.table.items() if not k.startswith("02:5b")}
    isoler(PC, MPC)
    S.couper(PC)
    verifier("SYS-5 : port déclaré protégé (proteges=48) : jamais coupé", not SWITCH.admin and "switch.refus_protege" in cles())
    remise_a_zero()
    SWITCH.table = {MPC: 9, "02:bb:00:00:00:01": 9}
    isoler(PC, MPC)
    S.couper(PC)
    verifier("SYS-5 : port où est vu le pare-feu : jamais coupé", not SWITCH.admin and "switch.refus_equipement" in cles())
    # accord de l'administrateur : coupure d'un serveur déclaré, les autres contrôles restent
    remise_a_zero()
    SWITCH.table = {"02:00:00:00:00:60": 7}
    isoler("10.99.0.60", "02:00:00:00:00:60")
    code = S.couper("10.99.0.60", accord=True)
    verifier("SYS-5 : serveur déclaré + accord de l'administrateur (--couper-accord) : port coupé",
             code == 0 and SWITCH.admin.get(1007) == 2, (code, SWITCH.admin, cles()))

    # port instable entre les deux relevés (usurpation en cours)
    remise_a_zero()
    SWITCH.table = {MPC: 5}
    isoler(PC, MPC)
    SWITCH.pause = lambda: SWITCH.table.__setitem__(MPC, 6)
    S.couper(PC)
    verifier("SYS-5 : l'adresse change de port entre les deux relevés : aucune coupure",
             not SWITCH.admin and "switch.refus_instable" in cles(), (SWITCH.admin, cles()))
    # historique : l'adresse était sur un autre port il y a 20 min (relevé d'entretien) -> refus + alerte
    remise_a_zero()
    SWITCH.table = {MPC: 3}
    S.entretien()
    e = S.charger()
    e["vus"][MPC]["vu"] = int(time.time()) - 1200
    e["releve_ts"] = 0
    S.sauver(e)
    SWITCH.table = {MPC: 5}
    isoler(PC, MPC)
    S.couper(PC)
    verifier("SYS-5 : adresse vue sur un AUTRE port dans l'heure (historique) : aucune coupure, alerte + notification",
             not SWITCH.admin and "switch.refus_deplacee" in cles() and ALERTES, (SWITCH.admin, cles()))
    # même chose, mais l'autre place date de plus d'une heure : coupure
    remise_a_zero()
    SWITCH.table = {MPC: 3}
    S.entretien()
    e = S.charger()
    e["vus"][MPC]["vu"] = int(time.time()) - 7200
    S.sauver(e)
    SWITCH.table = {MPC: 5}
    isoler(PC, MPC)
    S.couper(PC)
    verifier("SYS-5 : autre place vue il y a plus d'une heure (machine déplacée) : coupure", SWITCH.admin.get(1005) == 2,
             (SWITCH.admin, cles()))


def essai_sys6():
    # port d'accès connu (le PC y était, 1 adresse) qui porte soudain 6 adresses : alerte critique, pas « montant » muet
    remise_a_zero()
    conf()
    switchs_conf(V3)
    SWITCH.table = {MPC: 5}
    S.entretien()
    SWITCH.table = {MPC: 5, **{f"02:5c:00:00:00:{i:02x}": 5 for i in range(5)}}
    isoler(PC, MPC)
    S.couper(PC)
    verifier("SYS-6 : port d'accès connu qui porte soudain 6 adresses : alerte critique « contournement » + notification",
             any(e[0] == "switch.contournement" and e[1] == "critique" for e in EVTS) and ALERTES, (cles(), ALERTES))
    remise_a_zero()
    SWITCH.table = {MPC: 47, **{f"02:5c:00:00:00:{i:02x}": 47 for i in range(5)}}
    isoler(PC, MPC)
    S.couper(PC)
    verifier("SYS-6 : port inconnu avec beaucoup d'adresses (vraie liaison montante) : refus « montant », pas d'alerte",
             "switch.refus_montant" in cles() and not ALERTES, cles())
    # entretien : nouvel essai après un switch injoignable
    remise_a_zero()
    SWITCH.table = {MPC: 5}
    isoler(PC, MPC)
    vrai = S.snmp
    S.snmp = lambda *a, **k: (1, "", "Timeout")
    S.couper(PC)
    S.snmp = vrai
    e = S.charger()
    verifier("SYS-6 : switch injoignable : motif passager retenu", e.get("essais", {}).get(PC, {}).get("motif") == "injoignable", e)
    S.entretien()
    verifier("SYS-6 : entretien avant l'attente (5 min) : pas de nouvel essai", not SWITCH.admin)
    e = S.charger()
    e["essais"][PC]["t"] -= 400
    S.sauver(e)
    S.entretien()
    verifier("SYS-6 : entretien après l'attente : coupure retentée et faite", SWITCH.admin.get(1005) == 2, (SWITCH.admin, cles()))
    # réouverture : le switch a renuméroté ses interfaces, le nom du port est revérifié
    ISOLEES.clear()
    SWITCH.noms = {2000 + p: f"Gi1/0/{p}" for p in range(1, 49)}
    SWITCH.noms[1005] = "Gi1/0/40"
    SWITCH.admin[2005] = 2
    S.rouvrir(PC)
    verifier("SYS-6 : interfaces renumérotées : le port est retrouvé par son NOM et rouvert (pas l'ancien ifIndex)",
             SWITCH.admin.get(2005) == 1 and SWITCH.admin.get(1005) == 2, SWITCH.admin)
    SWITCH.noms = {1000 + p: f"Gi1/0/{p}" for p in range(1, 49)}
    # refus permanent (serveur) : jamais retenté
    remise_a_zero()
    isoler("10.99.0.60", "02:00:00:00:00:60")
    S.couper("10.99.0.60")
    e = S.charger()
    e["essais"]["10.99.0.60"]["t"] -= 100000
    S.sauver(e)
    EVTS.clear()
    S.entretien()
    verifier("SYS-6 : refus permanent (serveur déclaré) : l'entretien ne le retente pas", "switch.refus_serveur" not in cles(), cles())


# ================================================================== SYS-10 / SYS-13 : inventaire
def essai_inventaire():
    import ianpf_inventaire as I
    verifier("SYS-13 : nom DHCP avec saut de ligne final refusé", not I.RE_NOM.match("PC1\n") and I.RE_NOM.match("PC1"))
    verifier("SYS-13 : classe DHCP avec saut de ligne final refusée", not I.RE_CLASSE.match("MSFT 5.0\n"))
    verifier("SYS-13 : _texte (option DHCP) avec saut de ligne final : rien", I._texte(b"PC1\n", I.RE_NOM) == "")
    inv = I.Inventaire.__new__(I.Inventaire)
    inv.__init__()
    inv.brmac, inv.brmacs, inv.objets, inv.zones_cam = "02:bb:00:00:00:01", set(), set(), {"cameras"}
    EVTS.clear()
    M = "02:00:00:00:00:60"
    inv.observer(M, ip="10.99.0.60", zone="serveurs", port="rp-srv", nom="NAS-COMPTA", classe="", confirme=True)
    a = inv.app[M]
    verifier("SYS-10 : fiche du serveur créée et confirmée", a["nom"] == "NAS-COMPTA" and a["confirme"], a)
    inv.observer(M, ip="10.99.0.60", zone="pc", port="rp-lan", nom="Camera-IPC", classe="", confirme=True)
    verifier("SYS-10 : trame d'un AUTRE port avec le nom « Camera-IPC » : nom gardé, pas reclassé en caméra",
             a["nom"] == "NAS-COMPTA" and a["categorie"] != "camera", a)
    verifier("SYS-10 : ... changement de port signalé (une fois)",
             [e[0] for e in EVTS].count("inv.msg.changement_port") == 1, EVTS)
    inv.observer(M, ip="10.99.0.60", zone="pc", port="rp-lan", nom="Camera-IPC", classe="", confirme=True)
    verifier("SYS-10 : même changement redit : pas de 2e signalement", [e[0] for e in EVTS].count("inv.msg.changement_port") == 1)
    M2 = "02:00:00:00:00:61"
    inv.observer(M2, ip="10.99.0.61", zone="pc", port="rp-lan", nom="PC-ACCUEIL", confirme=True)
    inv.observer(M2, ip="10.99.0.61", zone="pc", port="rp-lan", nom="Camera-Hall", confirme=True)
    verifier("SYS-10 : même port, fiche existante renommée « caméra » : catégorie d'après le nom refusée après création",
             inv.app[M2]["categorie"] != "camera", inv.app[M2])
    M3 = "02:00:00:00:00:62"
    inv.observer(M3, ip="10.99.0.62", zone="cameras", port="rp-cam", nom="Camera-Parking", confirme=True)
    verifier("SYS-10 : nouvelle fiche nommée « caméra » : catégorie caméra, marquée « d'après le nom »",
             inv.app[M3]["categorie"] == "camera" and inv.app[M3].get("categorie_par_nom") is True, inv.app[M3])
    # couple IP / adresse matérielle discordant (même port) : ni renommée ni reclassée
    M4 = "02:00:00:00:00:64"
    inv.observer(M4, ip="10.99.0.64", zone="pc", port="rp-lan", nom="PC-COMPTA", confirme=True)
    inv.observer(M4, ip="10.99.0.99", zone="pc", port="rp-lan", nom="Camera-X", confirme=True)
    verifier("SYS-10 : même adresse matérielle annoncée avec une AUTRE IP : fiche ni renommée ni reclassée",
             inv.app[M4]["nom"] == "PC-COMPTA" and inv.app[M4]["categorie"] != "camera", inv.app[M4])
    # serveur déclaré (protegees_ia) : jamais renommé ni reclassé, même depuis son port et son IP
    M5 = "02:00:00:00:00:70"
    inv.observer(M5, ip="10.99.0.60", zone="pc", port="rp-srv2", nom="SRV-AD", confirme=True)
    inv.observer(M5, ip="10.99.0.60", zone="pc", port="rp-srv2", nom="Camera-Y", classe="", confirme=True)
    verifier("SYS-10 : serveur déclaré (10.99.0.60) : jamais renommé ni reclassé par une trame",
             inv.app[M5]["nom"] == "SRV-AD" and inv.app[M5]["categorie"] != "camera", inv.app[M5])
    M6 = "02:00:00:00:00:66"
    inv.observer(M6, ip="10.99.0.66", zone="pc", port="rp-lan", nom="PC-66", confirme=True)
    inv.observer(M6, ip="10.99.0.66", zone="pc", port="rp-lan", nom="PC-66-RENOMME", confirme=True)
    verifier("SYS-10 : poste ordinaire, même IP et même port : renommage normal (aucune régression)",
             inv.app[M6]["nom"] == "PC-66-RENOMME", inv.app[M6])
    # vérification du mot de passe d'usine vers un équipement déclaré : refusée sans aucun essai
    I.adresse_verifiable = lambda ip: True
    I.lire_inventaire = lambda: {M: {"ip": "10.99.0.60", "categorie": "camera"}}
    maj = []
    I.maj_appareil = lambda mac, **k: maj.append((mac, k))
    essais = []
    I.essayer_couples = lambda ip: essais.append(ip) or ("aucun", "")
    r = I.verifier_mdp("10.99.0.60", M)
    verifier("SYS-10 : vérification du mot de passe vers un serveur déclaré (fiche « caméra ») : refusée, aucun essai",
             r == "protege" and not essais and maj and maj[-1][1]["mdp"]["resultat"] == "refuse", (r, essais, maj))


# ================================================================== P31-APPRENTISSAGE (16/12) : première mise en route
def essai_apprentissage():
    """Au film de production : le pont tout neuf découvre le réseau déjà branché dans les minutes qui suivent ; chaque
    appareil était « important » (en-tête « Attention » 24 h). Pendant 15 min après la PREMIÈRE mise en route : info."""
    import ianpf_inventaire as I
    for f in (I.INVENTAIRE, I.APPRENTISSAGE):
        if os.path.exists(f):
            os.remove(f)

    def demarrer():
        inv = I.Inventaire.__new__(I.Inventaire)
        inv.__init__()
        inv.brmac, inv.brmacs, inv.objets, inv.zones_cam = "02:bb:00:00:00:01", set(), set(), {"cameras"}
        return inv

    def gravite_nouveau(inv, mac):
        EVTS.clear()
        inv.observer(mac, ip="10.99.0.%d" % int(mac[-2:], 16), zone="pc", port="rp-lan", nom="PC-" + mac[-2:], confirme=True)
        g = [e[1] for e in EVTS if e[0] == "inv.msg.nouveau"]
        return g[0] if g else None
    inv = demarrer()
    verifier("APPRENTISSAGE : première mise en route : fenêtre de 15 min ouverte et notée sur disque",
             inv.premier and 0 < inv.apprentissage - time.time() <= I.APPRENTISSAGE_S and os.path.exists(I.APPRENTISSAGE))
    verifier("APPRENTISSAGE : appareil découvert pendant la fenêtre : journal en INFORMATION (jamais en silence)",
             gravite_nouveau(inv, "02:00:00:00:00:a1") == "info")
    open(I.INVENTAIRE, "w").write("{}")
    inv = demarrer()
    verifier("APPRENTISSAGE : service relancé dans la fenêtre : fenêtre gardée",
             not inv.premier and gravite_nouveau(inv, "02:00:00:00:00:a2") == "info")
    open(I.APPRENTISSAGE, "w").write(str(int(time.time() - 1)))
    inv = demarrer()
    verifier("APPRENTISSAGE : fenêtre finie : nouvel appareil de nouveau IMPORTANT", gravite_nouveau(inv, "02:00:00:00:00:a3") == "important")
    open(I.APPRENTISSAGE, "w").write(str(int(time.time() + 100000)))
    inv = demarrer()
    verifier("APPRENTISSAGE : fenêtre plus longue que 15 min (heure reculée, fichier piégé) : ignorée, IMPORTANT",
             gravite_nouveau(inv, "02:00:00:00:00:a4") == "important")
    open(I.APPRENTISSAGE, "w").write("x; rm -rf /")
    inv = demarrer()
    verifier("APPRENTISSAGE : fichier illisible : ignoré, IMPORTANT", gravite_nouveau(inv, "02:00:00:00:00:a5") == "important")


# ================================================================== port protégé par nom (règle unique) + garde ARP
PIEGES = ["Gi1/0/1\n", "24;reboot", "Gi 1/0/1", '24"', "24'", "a" * 33, "", "Gi1/0/1#x", "é1", "24=1", "-24",
          "24\r", "$(id)", "24`id`"]


def essai_ports_proteges():
    remise_a_zero()
    conf()
    bons = [S.valider_port_switch(x) for x in ("Gi1/0/1", "1/0/1", "24")]
    verifier("PORT : « Gi1/0/1 », « 1/0/1 », « 24 » acceptés par valider_port_switch",
             bons == ["Gi1/0/1", "1/0/1", "24"], bons)
    refuses = [x for x in PIEGES if S.valider_port_switch(x) is None]
    verifier(f"PORT : {len(PIEGES)} valeurs piégées refusées (saut de ligne, « ; », espace, guillemets, trop long…)",
             len(refuses) == len(PIEGES), [x for x in PIEGES if x not in refuses])
    verifier("PORT : liste « 24, Gi1/0/1,1/0/1 » lue (espaces autour des virgules seulement)",
             S.valider_ports_switch("24, Gi1/0/1,1/0/1") == ["24", "Gi1/0/1", "1/0/1"])
    verifier("PORT : liste piégée refusée en entier (« 24,25\\n », « 24,;id », 65 ports, virgule vide)",
             all(S.valider_ports_switch(x) is None for x in ("24,25\n", "24,;id", ",".join(["1"] * 65), "24,,25")))
    verifier("PORT : configuration illisible -> tout le switch protégé (marque *)", S._ports("24;reboot") == {S.ILLISIBLE})

    # PC sur le port 5 (ifIndex 1005, ifName Gi1/0/5)
    SWITCH.table = {MPC: 5, **{f"02:5b:00:00:00:{i:02x}": 48 for i in range(10)}}
    for proteges, attendu, nom in (("gi1/0/5", "protege", "nom ifName (casse indifférente)"),
                                   ("Gi1/0/6", "ok", "autre nom : coupure permise"),
                                   ("1005", "protege", "ifIndex"), ("5", "protege", "numéro de port"),
                                   ("24;id", "protege", "liste illisible : tout protégé")):
        remise_a_zero()
        switchs_conf(V3.replace("proteges=48", f"proteges={proteges}"))
        isoler(PC, MPC)
        code = S.couper(PC)
        coupe = SWITCH.admin.get(1005) == 2
        ok = (not coupe and code != 0 and "switch.refus_protege" in cles()) if attendu == "protege" else coupe
        verifier(f"PORT : proteges={proteges} ({nom}) -> {'jamais coupé' if attendu == 'protege' else 'coupé'}",
                 ok, (code, SWITCH.admin, cles()))
    ISOLEES.clear()
    S.rouvrir(PC)
    # nom d'interface illisible sur le switch : prudence, pas de coupure
    remise_a_zero()
    switchs_conf(V3.replace("proteges=48", "proteges=Gi1/0/9"))
    noms = dict(SWITCH.noms)
    SWITCH.noms.clear()
    isoler(PC, MPC)
    S.couper(PC)
    SWITCH.noms.update(noms)
    verifier("PORT : ports protégés par nom, ifName illisible -> port jamais coupé", 1005 not in SWITCH.admin
             or SWITCH.admin.get(1005) != 2, SWITCH.admin)
    ISOLEES.clear()

    # ---- côté service root : action « switchs » (agent/ianpf_action.py) avec la MÊME règle
    for k, v in (("IANPF_VPN_DIR", "vpn-etc"), ("IANPF_VPN_VAR", "vpn-var"), ("IANPF_VPN_CONTRAT", "vpn-u.json"),
                 ("IANPF_VPN_SOCK", "vpn.sock"), ("IANPF_SWITCHS_SECRETS", "switchs-secrets")):
        os.environ.setdefault(k, os.path.join(TMP, v))
    import ianpf_action as A
    ecrit = []
    A._lignes_switchs = lambda: []
    A._ecrire_switchs = lambda lignes: ecrit.append(lignes)
    A._secret_switch = lambda a, q, v: f"/etc/ianpf/switchs/{a}.{q}"
    base = {"op": "enregistrer", "adresse": "10.0.0.2", "utilisateur": "ianpf", "auth": "SHA-256", "priv": "AES",
            "mdp_auth": "Secret-Auth-123", "mdp_priv": "Secret-Priv-456", "max_mac": 3, "mac": ""}

    def action(proteges):
        try:
            A.a_switchs(dict(base, proteges=proteges))
            return ecrit[-1][-1][2]["proteges"]
        except A.Refus as x:
            return f"refus:{x}"
    r = action("Gi1/0/1, 1/0/1,24")
    verifier("ROOT : action switchs accepte « Gi1/0/1, 1/0/1,24 » (écrit Gi1/0/1,1/0/1,24)", r == "Gi1/0/1,1/0/1,24", r)
    rs = {x: action(x) for x in ("24\n25", "24;reboot", "Gi 1/0/1", '24"', "a" * 33, "24,,25", "Gi1/0/1#x")}
    verifier("ROOT : valeurs piégées refusées avec le code « proteges »", all(v == "refus:proteges" for v in rs.values()), rs)
    verifier("ROOT : même règle que le module (aucune divergence sur les essais)",
             all((S.valider_ports_switch(x) is None) == (v == "refus:proteges") for x, v in rs.items()))


def essai_garde_arp():
    remise_a_zero()
    conf()
    appels, codes = [], []
    vrai_run = S.subprocess.run

    class R:
        def __init__(self, rc):
            self.returncode, self.stdout, self.stderr = rc, "", ("ensembles vidés" if rc else "")

    def faux_run(cmd, **k):
        if cmd and cmd[0] == S.PARE_FEU:
            appels.append(list(cmd))
            return R(codes.pop(0) if codes else 0)
        return vrai_run(cmd, **k)
    pf = os.path.join(TMP, "ianpf-pare-feu")
    open(pf, "w").write("#!/bin/sh\n")
    S.PARE_FEU, S.GARDE_DEMANDE = pf, os.path.join(TMP, "lib", "switch-garde.demande")
    S.subprocess.run = faux_run
    try:
        switchs_conf(V3)   # sans mac= : épinglage à la première réponse
        sw = S.charger_switchs()[0][0]
        S.switch_authentique(sw)
        verifier("ARP : nouvel épinglage -> « ianpf-pare-feu --switchs-arp » appelé une fois",
                 appels == [[pf, "--switchs-arp"]], appels)
        S._AUTHENTIQUES.clear()
        S.switch_authentique(sw)
        verifier("ARP : adresse déjà épinglée -> pas de nouvel appel", len(appels) == 1, appels)
        # échec : évènement, non bloquant, demande déposée
        remise_a_zero(); appels.clear(); codes[:] = [3]
        r = S.switch_authentique(sw)
        verifier("ARP : échec du rechargement -> évènement switch.garde_arp_refus, épinglage non bloqué",
                 r[0] and "switch.garde_arp_refus" in cles() and os.path.exists(S.GARDE_DEMANDE), (r, cles()))
        # l'entretien réessaie ; succès -> demande retirée, plus d'évènement
        EVTS.clear(); codes[:] = [0]
        S.entretien(releve=False)
        verifier("ARP : entretien suivant -> nouvel essai réussi, demande retirée",
                 len(appels) == 2 and not os.path.exists(S.GARDE_DEMANDE) and not S.charger().get("garde_arp_echec")
                 and "switch.garde_arp_refus" not in cles(), (appels, cles()))
        n = len(appels)
        S.entretien(releve=False)
        verifier("ARP : entretien sans changement -> aucun appel", len(appels) == n, appels)

        switchs_conf(V3 + " max_mac=4")
        S.entretien(releve=False)
        verifier("ARP : switchs.conf modifié -> garde ARP rechargée à l'entretien", len(appels) == n + 1, appels)
        os.remove(pf)
        S._AUTHENTIQUES.clear(); remise_a_zero(); appels.clear()
        S.switch_authentique(sw)
        verifier("ARP : script du pare-feu absent (développement) -> rien, pas d'évènement",
                 not appels and "switch.garde_arp_refus" not in cles(), cles())
    finally:
        S.subprocess.run = vrai_run


if __name__ == "__main__":
    try:
        for f in (essai_sys4, essai_sys5, essai_sys6, essai_inventaire, essai_apprentissage, essai_ports_proteges, essai_garde_arp):
            try:
                f()
            except Exception as e:
                import traceback; traceback.print_exc()
                verifier(f"{f.__name__} : exécution sans exception", False, f"{type(e).__name__}: {e}")
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    print(f"\n{OK[0]}/{OK[0] + OK[1]} essais réussis")
    sys.exit(1 if OK[1] else 0)
