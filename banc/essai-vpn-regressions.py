#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE (sans root, sans réseau) des régressions vues au passage 10 du 09/12/2026, chacune
# rejouée là où elle naît, sans le banc :
#   V1   « vpn_groupe creer » renvoyait « parametre » (régression du correctif VPN-9 : la chaîne if/elif réordonnée
#        faisait tomber « creer » dans le refus) -> le compte du groupe « Comptabilité » était refusé (« groupe »)
#        et V2 à V15 / F1 à F4 de preuve-vpn.sh suivaient en cascade ;
#   S2   liaison site à site : le site 2 de preuve-vpn.sh gardait la passerelle du siège, DANS le réseau annoncé par
#        le siège -> « chevauchement » (refus VPN-10 voulu) ; on prouve ici le refus ET la liaison avec une conf juste ;
#   S13  isoler() durait 2,2 s au lieu de 0,15 s : nom_machine() (SYS-10) faisait un ping par message, vers une
#        machine qu'on vient d'isoler (qui ne répond plus) ;
#   R2 / P6  accords SYS-11 : preuve-resilience.sh doit accepter l'option « alertes » avant les alertes en attente, et
#        les deux preuves doivent remettre les accords APRÈS « delier » (qui les efface) ;
#   8    preuve-regles.sh : depuis DUR-5 (NFLOG), la ligne « ianpf-regle » est dans pare-feu.log, plus dans le noyau.
#   python3 banc/essai-vpn-regressions.py      (Linux ou WSL)
# Code de sortie 0 = tout passe.
# Licence : GPL-3.0-or-later
import json, os, re, subprocess, sys, tempfile, time

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.dirname(ICI)
TMP = tempfile.mkdtemp(prefix="ianpf-vpn-regr-")
VPN = os.path.join(RACINE, "agent", "ianpf_vpn.py")
OK = [0, 0]


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK   " if cond else "ECHEC"), nom, ("— " + str(detail)[:300]) if detail and not cond else "", flush=True)


def lire(rel):
    return open(os.path.join(RACINE, rel), encoding="utf-8").read().replace("\r\n", "\n")


def boite(nom, conf, reseau=None, extra=None, strict=False):
    d = os.path.join(TMP, nom)
    os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "ianpf.conf"), "w").write(conf)
    if reseau:
        json.dump(reseau, open(os.path.join(d, "reseau.json"), "w"))
    env = dict(os.environ, IANPF_CONF=os.path.join(d, "ianpf.conf"), IANPF_VPN_DIR=os.path.join(d, "vpn"),
               IANPF_VPN_VAR=os.path.join(d, "var"), IANPF_VPN_CONTRAT=os.path.join(d, "contrat.json"),
               IANPF_RESEAU=os.path.join(d, "reseau.json"), IANPF_SERVICES=os.path.join(d, "aucun"),
               IANPF_OBJETS=os.path.join(d, "aucun"), IANPF_EVTS=os.path.join(d, "evenements.jsonl"),
               IANPF_VPN_SANS_IPSEC="1", IANPF_UNBOUND=os.path.join(d, "aucun"),
               IANPF_PARE_FEU=os.path.join(d, "aucun"), IANPF_LANGUES=os.path.join(RACINE, "ui", "langues"),
               # porte de construction (10/12/2026) : « --cli » exigeait root -> la porte ne passait qu'en root. Mode
               # sans root du produit (tout redirigé dans le dossier temporaire) ; mêmes appels, mêmes attendus.
               IANPF_VPN_ESSAI_SANS_ROOT="1")
    env.update(extra or {})

    def cli(action, p):
        r = subprocess.run([sys.executable, "-B", VPN, "--cli", action, json.dumps(p)], env=env, capture_output=True,
                           text=True, timeout=60)
        try:
            # strict : la sortie standard ENTIÈRE doit être la réponse JSON (comme « jq » dans preuve-vpn.sh)
            return json.loads(r.stdout if strict else r.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            return {"ok": False, "erreur": "sortie:" + r.stdout[-200:] + r.stderr[-200:]}
    return cli


SIEGE = ('MODE="banc"\nBOX_IP="10.99.0.1"\nBOX_RESEAU="10.99.0.0/24"\nPASSERELLE="10.99.0.254"\nDNS_INTERNES=""\n'
         'LISTE_BLANCHE=""\nLANGUE="fr"\n')

# ------------------------------------------------------------------ V1 : groupes du VPN
cli = boite("siege", SIEGE)
r1 = cli("vpn_groupe", {"op": "creer", "id": "preuve_compta", "nom": "Comptabilité (preuve)"})
verifier("V1 : création du groupe « Comptabilité (preuve) » (nom accentué, majuscule)", r1.get("ok") is True, r1)
r2 = cli("vpn_groupe", {"op": "droit_ajouter", "id": "preuve_compta",
                        "droit": {"vers": "reseau:10.99.0.30/32", "services": ["ping"]}})
verifier("V1 : droit ajouté au groupe", r2.get("ok") is True, r2)
r3 = cli("vpn_utilisateur", {"op": "creer", "id": "preuve.alice", "nom": "Alice (preuve)", "groupes": ["preuve_compta"]})
verifier("V1 : compte créé dans ce groupe (mot de passe à usage unique)", bool(r3.get("mdp_initial")), r3)
r4 = cli("vpn_groupe", {"op": "creer", "id": "preuve_compta", "nom": "x"})
verifier("V1 : groupe en double refusé (« deja »)", r4.get("erreur") == "deja", r4)
r5 = cli("vpn_groupe", {"op": "renommer_inconnu", "id": "preuve_compta"})
verifier("V1 : opération inconnue toujours refusée (« parametre »)", r5.get("erreur") == "parametre", r5)
r6 = cli("vpn_groupe", {"op": "supprimer", "id": "preuve_compta"})
r7 = cli("vpn_utilisateur", {"op": "creer", "id": "preuve.bob", "nom": "Bob", "groupes": ["preuve_compta"]})
verifier("V1 : groupe supprimé, puis compte dans ce groupe refusé (« groupe »)",
         r6.get("ok") is True and r7.get("erreur") == "groupe", (r6, r7))

# ------------------------------------------------------------------ S2 : liaison site à site (siège <-> site 2)
RES2 = {"version": 1, "mode": "routeur", "wan": [{"id": "wan1", "port": "s2-wan"}],
        "zones": [{"id": "lan", "nom": "LAN site 2", "adresse": "192.168.72.1/24"}]}


def site2(passerelle):
    return boite("s2-" + passerelle.replace(".", "_"),
                 SIEGE.replace('BOX_IP="10.99.0.1"', 'BOX_IP="192.168.72.1"')
                 .replace('BOX_RESEAU="10.99.0.0/24"', 'BOX_RESEAU="192.168.72.0/24"')
                 .replace('PASSERELLE="10.99.0.254"', f'PASSERELLE="{passerelle}"'), RES2)


o = cli("vpn_site", {"op": "offre", "id": "site2", "nom": "Site 2", "point": "10.99.0.1"})
ja = o.get("jeton", "")
verifier("S1 : offre du siège", bool(ja), o)
acc = {"op": "accepter", "id": "siege", "jeton": ja, "empreinte_confirmee": True, "point": "198.51.100.72",
       "reseaux_locaux": ["192.168.72.0/24"]}
mauvais = site2("10.99.0.254")("vpn_site", acc)
verifier("S2 : site 2 dont la passerelle est DANS le réseau du siège -> refus « chevauchement » (VPN-10 gardé)",
         mauvais.get("erreur") == "chevauchement", mauvais)
bon = site2("192.168.72.254")("vpn_site", acc)
verifier("S2 : site 2 avec sa propre passerelle -> accepté, jeton de retour", bool(bon.get("jeton")), bon)
fin = cli("vpn_site", {"op": "finaliser", "id": "site2", "jeton": bon.get("jeton", ""), "empreinte_confirmee": True})
verifier("S2 : liaison finalisée au siège (« liaison : true »)", fin.get("ok") is True, fin)
# passage 12 (10/12/2026) : au banc, « ianpf-pare-feu --vpn-ports » échoue dans l'instance minimale du site 2
# (vpn.msg.ports_refus) ; ianpf_vpn écrivait alors « vpn : application : ports:… » sur la SORTIE STANDARD, avant la
# réponse : jq ne lisait plus rien (« liaison : false (accepter : ) »). Mêmes conditions ici : faux pare-feu qui refuse,
# sortie standard lue EN ENTIER.
faux_pf = os.path.join(TMP, "faux-pare-feu")
with open(faux_pf, "w") as f:
    f.write("#!/bin/sh\necho 'Error: No such file or directory; list chain inet ianpf box_vpn_ports' >&2\nexit 1\n")
os.chmod(faux_pf, 0o755)
# nftables, ip et wg « réussis » (comme au banc, en root) : appliquer() va jusqu'au rechargement des ports
faux_bin = os.path.join(TMP, "faux-bin")
os.makedirs(faux_bin, exist_ok=True)
for outil in ("nft", "ip", "wg", "conntrack", "sysctl"):
    with open(os.path.join(faux_bin, outil), "w") as f:
        f.write("#!/bin/sh\nexit 0\n")
    os.chmod(os.path.join(faux_bin, outil), 0o755)
EXTRA = {"IANPF_PARE_FEU": faux_pf, "PATH": faux_bin + os.pathsep + os.environ.get("PATH", "")}
cli_s = boite("siege-strict", SIEGE, extra=EXTRA, strict=True)
o2 = cli_s("vpn_site", {"op": "offre", "id": "site2", "nom": "Site 2", "point": "10.99.0.1"})
verifier("S2b : offre du siège, pare-feu qui refuse les ports : réponse JSON seule, ok", o2.get("ok") is True and bool(o2.get("jeton")), o2)
acc2 = dict(acc, jeton=o2.get("jeton", ""))
s2s = boite("s2-strict", SIEGE.replace('BOX_IP="10.99.0.1"', 'BOX_IP="192.168.72.1"')
            .replace('BOX_RESEAU="10.99.0.0/24"', 'BOX_RESEAU="192.168.72.0/24"')
            .replace('PASSERELLE="10.99.0.254"', 'PASSERELLE="192.168.72.254"'), RES2,
            extra=EXTRA, strict=True)
b2 = s2s("vpn_site", acc2)
verifier("S2b : « accepter » au site 2 dans les conditions du banc (ports refusés) : réponse NON VIDE, JSON seul, ok, jeton",
         b2.get("ok") is True and bool(b2.get("jeton")) and any(str(e).startswith("ports:") for e in b2.get("erreurs", [])), b2)
f2 = cli_s("vpn_site", {"op": "finaliser", "id": "site2", "jeton": b2.get("jeton", ""), "empreinte_confirmee": True})
verifier("S2b : liaison finalisée au siège avec ce jeton (« liaison : true »)", f2.get("ok") is True, f2)
pv = lire("banc/preuve-vpn.sh")
verifier("S2 : preuve-vpn.sh donne au site 2 SA passerelle (192.168.72.254), pas celle du siège",
         "s/^PASSERELLE=.*/PASSERELLE=192.168.72.254/" in pv)

# ------------------------------------------------------------------ S13 : isoler() ne doit pas attendre un ping
os.environ["IANPF_CONF"] = os.path.join(TMP, "iso.conf")
os.environ["IANPF_LANGUES"] = os.path.join(RACINE, "ui", "langues")
open(os.environ["IANPF_CONF"], "w").write(SIEGE + 'PONT="br0"\n')
sys.path.insert(0, os.path.join(RACINE, "agent"))
import ianpf_commun as C  # noqa: E402
os.makedirs(os.path.join(TMP, "lib"), exist_ok=True)
C.EVTS, C.VERROU, C.ETAT = (os.path.join(TMP, "lib", n) for n in ("evenements.jsonl", ".verrou", "etat.json"))
C.LANGUES = os.path.join(TMP, "langues-vides")      # textes par défaut : l'essai ne mesure pas la lecture des langues
PINGS = []
ISOLEE = [False]


def sortie(cmd):
    if cmd[:1] == ["ping"]:
        PINGS.append(ISOLEE[0])                  # True = ping envoyé alors que la machine est DÉJÀ isolée
        if ISOLEE[0]:
            time.sleep(1.0)                      # machine isolée : ne répond plus (ping -W1)
        return ""
    if cmd[:2] == ["ip", "neigh"]:
        return "10.99.0.10 dev br0 lladdr 42:9f:a9:b3:66:22 REACHABLE\n"
    if cmd[:3] == ["bridge", "fdb", "show"]:
        return "42:9f:a9:b3:66:22 dev sw-p1 master br0\n"
    return ""


class R:
    returncode, stdout = 0, ""


def faux_nft(*a):
    if a[:2] == ("add", "element"):
        ISOLEE[0] = True                         # dès que la quarantaine est posée
    return R()


C._sortie, C.nft = sortie, faux_nft
C.prevenir = lambda *a, **k: True
_run = subprocess.run
subprocess.run = lambda *a, **k: R()
try:
    PINGS.clear(); ISOLEE[0] = True
    # 17/12/2026 : plus de chronomètre (fragile sous charge, et le ping est simulé : il ne coûtait rien ici). La preuve
    # est le NOMBRE de pings demandés ; chaque ping réel coûte son délai (1 à 2 s) sur une machine muette.
    n = C.nom_machine("10.99.0.10")
    verifier("S13 : nom_machine() ne pingue pas (machine isolée muette)", not PINGS, (len(PINGS), n))
    PINGS.clear(); ISOLEE[0] = False
    ok = C.isoler("10.99.0.10", "msg.isolee_main", "isolement-manuel", auteur="administrateur")
    apres = [p for p in PINGS if p]
    verifier("S13 : isolement posé sans attente : au plus 1 ping, AVANT la pose (contrôle de l'adresse matérielle), "
             "aucun après", ok and len(PINGS) <= 1 and not apres, (ok, len(PINGS), len(apres)))
    v = C.charger_etat()["isolees"].get("10.99.0.10", {})
    verifier("S13 : adresse matérielle retenue (ping non supprimé du contrôle avant la pose)",
             v.get("mac") == "42:9f:a9:b3:66:22", v.get("mac_refusee"))
finally:
    subprocess.run = _run

# ------------------------------------------------------------------ R2 / P6 / 8 : preuves elles-mêmes
pr = lire("banc/preuve-resilience.sh")
i_acc, i_60 = pr.find('"option": "alertes", "accepter": True'), pr.find("for i in range(60):")
verifier("R2 : preuve-resilience.sh accepte l'option « alertes » (SYS-11) AVANT les 60 alertes en attente",
         0 < i_acc < i_60, (i_acc, i_60))
verifier("R2 : attente de R2 inchangée (1 à 20 alertes reçues)", '[ "$na" -ge 1 ] && [ "$na" -le 20 ]' in pr)
for f in ("banc/preuve-resilience.sh", "banc/preuve-portail.sh"):
    s = lire(f)
    corps = s[s.find("fin() {"):]
    corps = corps[:corps.find("\n}\n")]
    i_del, i_rest = corps.find("delier"), corps.find('cp -p "$ACC_SAUVE" "$ACC"')
    verifier(f"{f} : accords locaux remis APRÈS « delier » (qui les efface)", 0 <= i_del < i_rest, (i_del, i_rest))
rg = lire("banc/preuve-regles.sh")
bloc = rg[rg.find("# --- 8."):rg.find("# --- 9.")]
verifier("8 : preuve-regles.sh lit pare-feu.log (NFLOG, DUR-5), plus « journalctl -k », et exige 0 MAC=",
         "pare-feu.log" in bloc and "$(journalctl" not in bloc and '[ "$nmac" = 0 ]' in bloc)

# porte de construction (10/12/2026) : le mode sans root de « --cli » n'ouvre RIEN d'autre (sans root seulement)
if hasattr(os, "geteuid") and os.geteuid() != 0:
    def cli_brut(env):
        r = subprocess.run([sys.executable, "-B", VPN, "--cli", "vpn_groupe", "{}"], env=env, capture_output=True, text=True, timeout=60)
        return r.returncode, (r.stdout + r.stderr)[-200:]
    d = os.path.join(TMP, "sans-root")
    base = dict(os.environ, IANPF_CONF=os.path.join(d, "ianpf.conf"), IANPF_VPN_DIR=os.path.join(d, "vpn"),
                IANPF_VPN_VAR=os.path.join(d, "var"))
    rc, t = cli_brut({k: v for k, v in base.items() if k != "IANPF_VPN_ESSAI_SANS_ROOT"})
    verifier("--cli sans root et sans mode d'essai : refusé (« à lancer en root »)", rc != 0 and "à lancer en root" in t, (rc, t))
    for k, v in (("IANPF_VPN_DIR", "/etc/ianpf/vpn"), ("IANPF_VPN_VAR", "/var/lib/ianpf/vpn"), ("IANPF_CONF", "/etc/ianpf/ianpf.conf")):
        rc, t = cli_brut(dict(base, IANPF_VPN_ESSAI_SANS_ROOT="1", **{k: v}))
        verifier(f"--cli sans root, mode d'essai mais {k} sur un chemin du produit ({v}) : refusé", rc != 0 and "à lancer en root" in t, (rc, t))

print(f"Bilan : {OK[0]} réussis, {OK[1]} échoués.")
sys.exit(1 if OK[1] else 0)
