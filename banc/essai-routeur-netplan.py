#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE (porte) de la revue de sécurité n° 11 (16/12/2026) : le passage en mode routeur
#   - garde la configuration de la carte d'administration (ADMIN_CARTE) dans 98-ianpf-admin.yaml ;
#   - met ses fichiers de côté sous SON suffixe « .ianpf-routeur », sans jamais écraser l'original d'avant
#     l'installation (« .ianpf-desactive », posé par le pont) ni un fichier déjà mis de côté ;
#   - au retour au pont, remet l'état du pont et laisse l'original intact ; le désinstalleur remet les fichiers du
#     routeur AVANT ceux du pont.
# bin/ianpf-reseau est chargé comme module ; netplan, sysctl et systemd sont REMPLACÉS (aucune commande système
# lancée, rien hors du dossier temporaire). Usage : python3 -I banc/essai-routeur-netplan.py   Licence : GPL-3.0-or-later
import glob, importlib.machinery, importlib.util, os, shutil, subprocess, sys, tempfile, types

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.dirname(ICI)
T = tempfile.mkdtemp(prefix="ianpf-routeur-netplan-")
OK = [0, 0]


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK    " if cond else "ECHEC ") + nom + ("" if cond else f"  {detail}"))


NP, ETAT, CONF = os.path.join(T, "netplan"), os.path.join(T, "etat"), os.path.join(T, "ianpf.conf")
os.makedirs(NP); os.makedirs(ETAT)
os.environ.update(IANPF_CONF=CONF, IANPF_ETAT_DIR=ETAT)
chargeur = importlib.machinery.SourceFileLoader("ianpf_reseau_cmd", os.path.join(RACINE, "bin", "ianpf-reseau"))
spec = importlib.util.spec_from_loader("ianpf_reseau_cmd", chargeur)
M = importlib.util.module_from_spec(spec)
chargeur.exec_module(M)
M.NETPLAN, M.NETPLAN_IANPF, M.NETPLAN_ADMIN = NP, os.path.join(NP, "99-ianpf-reseau.yaml"), os.path.join(NP, "98-ianpf-admin.yaml")
M.SYSCTL = os.path.join(T, "91-ianpf-routeur.conf")
M.netplan_appliquer = lambda: None
M.pppoe_services = lambda v: None
M.pppoe_fichiers = lambda p: []
M.filtrage_pont = lambda a: None
APPELS = []


def faux_run(cmd, *a, **k):   # seul « netplan get » répond ; tout le reste : rien n'est lancé
    APPELS.append(list(cmd))
    if cmd[:2] == ["netplan", "get"]:
        sortie = {"ethernets.eno2": "dhcp4: true\nroutes:\n- to: default\n  via: 192.168.2.254"}.get(cmd[2], "null")
        return subprocess.CompletedProcess(cmd, 0, sortie + "\n", "")
    return subprocess.CompletedProcess(cmd, 0, "", "")


M.subprocess = types.SimpleNamespace(run=faux_run, CompletedProcess=subprocess.CompletedProcess,
                                     TimeoutExpired=subprocess.TimeoutExpired)
M.commun().CONF_PATH = CONF
ORIGINAL = "# original d'avant l'installation (eno2, eno3, eno4)\n"
COPIE_PONT = "# copie du pont sans les cartes du pont (eno2)\n"
PONT = "# pont br0 (eno3, eno4)\n"


def depart():
    shutil.rmtree(NP); os.makedirs(NP)
    shutil.rmtree(ETAT); os.makedirs(ETAT)
    for n, t in (("50-cloud-init.yaml.ianpf-desactive", ORIGINAL), ("50-cloud-init.yaml", COPIE_PONT), ("99-ianpf-pont.yaml", PONT)):
        open(os.path.join(NP, n), "w").write(t)


def lire(n):
    try:
        return open(os.path.join(NP, n)).read()
    except OSError:
        return None


def conf(admin):
    open(CONF, "w").write(f'MODE=production\nADMIN_CARTE="{admin}"\n')


def plan(wan="eno3", zone="eno4"):
    return {"wans": [{"id": "fibre", "port": wan, "type": "dhcp", "metrique": 10}],
            "zones": [{"id": "lan", "port": zone, "vlan": None, "l2": zone, "pont": "brz-lan", "cidr": "192.168.50.1/24"}]}


# 1. passage en routeur, ADMIN_CARTE=eno2 hors plan
depart(); conf("eno2")
M.appliquer_netplan(plan())
a = lire("98-ianpf-admin.yaml") or ""
verifier("n° 11 : carte d'administration gardée (98-ianpf-admin.yaml : eno2, dhcp4, route)",
         "  ethernets:\n    eno2:\n      dhcp4: true\n" in a and "      - to: default\n" in a, a)
verifier("original d'avant l'installation (.ianpf-desactive) INTACT", lire("50-cloud-init.yaml.ianpf-desactive") == ORIGINAL,
         lire("50-cloud-init.yaml.ianpf-desactive"))
verifier("fichiers du pont mis de côté sous « .ianpf-routeur »",
         lire("50-cloud-init.yaml.ianpf-routeur") == COPIE_PONT and lire("99-ianpf-pont.yaml.ianpf-routeur") == PONT)
verifier("seuls 98-ianpf-admin et 99-ianpf-reseau restent actifs",
         sorted(os.path.basename(f) for f in glob.glob(os.path.join(NP, "*.yaml"))) == ["98-ianpf-admin.yaml", "99-ianpf-reseau.yaml"])
# 2. nouvelle application en routeur : rien d'écrasé
open(os.path.join(NP, "60-ajout.yaml"), "w").write("# ajouté à la main\n")
open(os.path.join(NP, "50-cloud-init.yaml"), "w").write("# recréé par cloud-init\n")
M.appliquer_netplan(plan())
verifier("2e application : le fichier déjà mis de côté n'est pas écrasé (copie horodatée à part)",
         lire("50-cloud-init.yaml.ianpf-routeur") == COPIE_PONT
         and len(glob.glob(os.path.join(NP, "50-cloud-init.yaml.ianpf-routeur-*"))) == 1
         and lire("50-cloud-init.yaml.ianpf-desactive") == ORIGINAL)
# 3. retour au pont : état du pont remis, original intact, fichiers du routeur retirés
M.appliquer_netplan(None)
verifier("retour au pont : état du pont remis (copie + pont), original intact",
         lire("50-cloud-init.yaml") == COPIE_PONT and lire("99-ianpf-pont.yaml") == PONT
         and lire("50-cloud-init.yaml.ianpf-desactive") == ORIGINAL)
verifier("retour au pont : plus aucun fichier du routeur (98-admin, 99-reseau, .ianpf-routeur*)",
         not glob.glob(os.path.join(NP, "*ianpf-routeur*")) and lire("98-ianpf-admin.yaml") is None
         and lire("99-ianpf-reseau.yaml") is None)
# 4. carte d'administration reprise par le plan (Internet) ou absente : aucun fichier d'administration
for nom, adm, p in (("ADMIN_CARTE = accès Internet du plan", "eno3", plan()), ("ADMIN_CARTE vide", "", plan()),
                    ("ADMIN_CARTE mal formée", "eno2;x", plan())):
    depart(); conf(adm)
    M.appliquer_netplan(p)
    verifier(f"{nom} : aucun 98-ianpf-admin.yaml", lire("98-ianpf-admin.yaml") is None)
# 5. netplan muet sur la carte : aucun fichier vide
depart(); conf("eno7")
M.appliquer_netplan(plan())
verifier("carte inconnue de netplan : aucun fichier d'administration vide", lire("98-ianpf-admin.yaml") is None)
# 6. désinstalleur : fichiers du routeur remis AVANT ceux du pont ; .ianpf-desactive seulement sans pont
d = open(os.path.join(RACINE, "bin", "ianpf-desinstaller"), encoding="utf-8").read()
i_r = d.find('for f in /etc/netplan/*.yaml.ianpf-routeur;')
i_d = d.find('for f in /etc/netplan/*.yaml.ianpf-desactive;', d.find('/etc/netplan/99-ianpf-reseau.yaml'))
verifier("désinstalleur : 98-ianpf-admin retiré, « .ianpf-routeur » remis avant « .ianpf-desactive »",
         "/etc/netplan/98-ianpf-admin.yaml" in d and 0 < i_r < i_d)
verifier("désinstalleur (routeur) : « .ianpf-desactive » remis seulement s'il n'y a pas de pont",
         'if [ ! -f /etc/netplan/99-rempart-pont.yaml ] && [ ! -f /etc/netplan/99-ianpf-pont.yaml ]; then' in d[i_r:i_d + 10])
verifier("commandes système toutes remplacées (netplan get, sysctl du fichier d'essai) : rien de lancé",
         all(c[:2] == ["netplan", "get"] or (c[:3] == ["sysctl", "-q", "-p"] and c[3].startswith(T)) for c in APPELS), APPELS)
# 7. revue de sécurité n° 6 : sans zone « lan » ni ADMIN_DEPUIS valable, AUCUNE zone d'administration (comme le précoce)
Z = lambda i, t, b, r: {"id": i, "type": t, "pont": b, "reseau": r, "adresse": r.rsplit(".", 1)[0] + ".1", "cidr": r, "l2": []}
p6 = {"zones": [Z("inv", "invites", "br-inv", "10.20.0.0/24"), Z("cam", "cameras", "br-cam", "10.10.0.0/24")], "wans": []}
open(CONF, "w").write('UI_ECOUTE="10.20.0.1"\nBOX_IP="10.20.0.1"\n')
verifier("n° 6 : plan sans zone « lan », ADMIN_DEPUIS vide : aucune zone d'administration (avant : « invités »)",
         M.zones_admin(p6, "") == ([], []), M.zones_admin(p6, ""))
verifier("n° 6 : ADMIN_DEPUIS=« invites » explicite : la zone invités est permise",
         M.zones_admin(p6, "invites") == (["br-inv"], []), M.zones_admin(p6, "invites"))
p6b = {"zones": p6["zones"] + [Z("pc", "lan", "br-pc", "192.168.2.0/24")], "wans": []}
verifier("n° 6 : avec une zone « lan » : celle-ci seule", M.zones_admin(p6b, "") == (["br-pc"], []), M.zones_admin(p6b, ""))
# 8. revue de sécurité n° 12 : UI_ECOUTE suit BOX_IP quand elle valait l'ancienne adresse ; l'interface est relancée
M.passerelle_de = lambda w: ""
p12 = {"zones": [Z("pc", "lan", "br-pc", "192.168.5.0/24")], "wans": [{}]}
open(CONF, "w").write('UI_ECOUTE="192.168.2.1"\nBOX_IP="192.168.2.1"\nBOX_RESEAU="192.168.2.0/24"\n')
r = M.synchroniser_conf(p12)
c = M.conf()
verifier("n° 12 : UI_ECOUTE = ancienne BOX_IP : suit la nouvelle adresse (192.168.5.1), relance demandée",
         r is True and c.get("UI_ECOUTE") == "192.168.5.1" and c.get("BOX_IP") == "192.168.5.1", (r, c))
open(CONF, "w").write('UI_ECOUTE="127.0.0.1"\nBOX_IP="192.168.2.1"\n')
r = M.synchroniser_conf(p12)
verifier("n° 12 : UI_ECOUTE choisie à part (127.0.0.1) : jamais touchée", r is False and M.conf().get("UI_ECOUTE") == "127.0.0.1", M.conf())
open(CONF, "w").write('UI_ECOUTE="192.168.5.1"\nBOX_IP="192.168.5.1"\n')
verifier("n° 12 : adresse inchangée : rien écrit, pas de relance", M.synchroniser_conf(p12) is False)
del APPELS[:]
open(CONF, "w").write('BOX_IP="192.168.5.1"\n')
M.relancer_services(p12, p12, True)
verifier("n° 12 : relance de ianpf-ui quand l'adresse d'écoute a changé",
         ["systemctl", "--no-block", "restart", "ianpf-ui"] in APPELS, APPELS)
del APPELS[:]
M.relancer_services(p12, p12, False)
verifier("n° 12 : pas de relance de ianpf-ui sinon", not any("ianpf-ui" in c for c in APPELS), APPELS)
shutil.rmtree(T, ignore_errors=True)
print(f"== essai-routeur-netplan : {OK[0]} OK, {OK[1]} échec(s)")
sys.exit(1 if OK[1] else 0)
