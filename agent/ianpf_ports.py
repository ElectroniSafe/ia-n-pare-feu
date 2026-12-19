#!/usr/bin/env python3
"""IA-N Pare-feu — cartes réseau de la box : inventaire, carte d'ADMINISTRATION en cours, choix proposé (P26-ADMIN).

Exigence (15/12/2026) : l'installation ne doit jamais couper l'accès de l'administrateur. Avant, l'installateur
prenait les 2 premières cartes dans l'ordre du système (eno1 = Internet, eno2 = PC) : sur une machine dont eno2 porte
la session SSH ou le réseau du bureau, le pont l'aurait emportée. Désormais :
  - « carte d'administration » = carte qui porte l'adresse LOCALE d'une session d'administration en cours :
    connexion SSH établie vers la box (ss), variable SSH_CONNECTION, ou adresse du navigateur de l'assistant
    (route vers cette adresse) ;
  - choix proposé : jamais une carte d'administration ; Internet = carte (non admin) qui porte la route par défaut,
    sinon la première carte branchée (lien présent), sinon la première ; PC = carte suivante branchée, sinon la
    suivante ; caméras / serveurs = cartes restantes, dans l'ordre du système ;
  - activer le pont sur une carte d'administration est REFUSÉ sauf confirmation explicite (ianpf-activer-pont
    --forcer-carte-admin, case « je confirme » de l'assistant).
Usage : ianpf_ports.py inventaire|proposer [--client IP] [--json]  ;  ianpf_ports.py admin  (cartes admin, une par ligne)
Variables d'essai : IANPF_SYSNET (défaut /sys/class/net), IANPF_PORTS_ESSAI_VIRTUEL=1, IANPF_PORTS_ADMIN (cartes
admin imposées, séparées par des espaces), IANPF_PORTS_ROUTE (carte de la route par défaut imposée).
Aucune donnée personnelle conservée ; rien n'est écrit.
Licence : GPL-3.0-or-later
"""
import ipaddress
import json
import os
import re
import subprocess
import sys
# Z-B4 (vérification de c287570) : variables IANPF_* d'essai retirées AVANT toute lecture (unité du produit)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ianpf_variables  # noqa: E402,F401
sys.path.pop(0)

RE_IF = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
SYSNET = os.environ.get("IANPF_SYSNET", "/sys/class/net")


def _lire(chemin, defaut=""):
    try:
        with open(chemin, encoding="utf-8", errors="replace") as f:
            return f.read().strip()
    except OSError:
        return defaut


def _cmd(args, delai=5):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=delai).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def cartes_physiques():
    """Cartes Ethernet physiques (ni wifi, ni virtuelles), ordre naturel du système (même règle que ianpf-ports)."""
    virtuel = os.environ.get("IANPF_PORTS_ESSAI_VIRTUEL") == "1"
    try:
        noms = os.listdir(SYSNET)
    except OSError:
        return []
    out = []
    for n in noms:
        d = os.path.join(SYSNET, n)
        if not RE_IF.match(n) or _lire(os.path.join(d, "type")) != "1":
            continue
        if os.path.exists(os.path.join(d, "wireless")):
            continue
        if not (os.path.exists(os.path.join(d, "device")) or virtuel):
            continue
        out.append(n)

    def cle(n):   # tri « naturel » (eno2 avant eno10), comme sort -V
        return [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", n)]
    return sorted(out, key=cle)


def _adresses():
    """{carte: [adresses IPv4/IPv6 locales]} (ip -j addr)."""
    out = {}
    try:
        for e in json.loads(_cmd(["ip", "-j", "addr"]) or "[]"):
            out[e.get("ifname", "")] = [a.get("local") for a in e.get("addr_info", []) if a.get("local")]
    except ValueError:
        pass
    return out


def _carte_route_defaut():
    imp = os.environ.get("IANPF_PORTS_ROUTE")
    if imp is not None:
        return imp
    try:
        for r in json.loads(_cmd(["ip", "-j", "route", "show", "default"]) or "[]"):
            if r.get("dev"):
                return r["dev"]
    except ValueError:
        pass
    return ""


def _maitre(carte):
    """Carte rattachée à un pont : le pont porte les adresses (ex. eno3 dans br0)."""
    m = os.path.realpath(os.path.join(SYSNET, carte, "master"))
    return os.path.basename(m) if os.path.exists(os.path.join(SYSNET, carte, "master")) else ""


def cartes_admin(client=None):
    """Cartes qui portent une session d'administration EN COURS (adresse locale de la connexion)."""
    imp = os.environ.get("IANPF_PORTS_ADMIN")
    if imp is not None:
        return set(imp.split())
    locales = set()
    sc = os.environ.get("SSH_CONNECTION", "").split()
    if len(sc) == 4:
        locales.add(sc[2])
    # connexions SSH établies vers la box (port d'écoute de sshd : 22 ou celui de sshd -T)
    ports = {"22"}
    for l in _cmd(["sshd", "-T"], 5).splitlines():
        if l.startswith("port "):
            ports.add(l.split()[1])
    for l in _cmd(["ss", "-Htn", "state", "established"]).splitlines():
        c = l.split()
        if len(c) >= 4:
            loc = c[-2]
            h, _, p = loc.rpartition(":")
            if p in ports:
                locales.add(h.strip("[]").split("%")[0])
    adr = _adresses()
    admin = set()
    for carte, liste in adr.items():
        if locales & set(liste):
            admin.add(carte)
    if client:
        try:
            ipaddress.ip_address(client)
            r = json.loads(_cmd(["ip", "-j", "route", "get", client]) or "[]")
            if r and r[0].get("dev") and not ipaddress.ip_address(client).is_loopback:
                admin.add(r[0]["dev"])
        except ValueError:
            pass
    # adresse portée par un pont : ses cartes membres sont des cartes d'administration
    for c in cartes_physiques():
        if _maitre(c) in admin:
            admin.add(c)
    return admin


def pont_actif(pont):
    """P31-ASSISTANT (16/12) : {"pont", "membres", "adresses"} si le pont existe et a au moins une carte, sinon None.
    Chez un client, l'assistant tourne APRÈS ianpf-activer-pont (aucun service avant) : les cartes sont déjà dans le
    pont, rien n'est à choisir (avant : toutes marquées « administration en cours », case « l'accès sera coupé » exigée)."""
    if not pont or not RE_IF.match(pont) or not os.path.isdir(os.path.join(SYSNET, pont, "bridge")):
        return None
    membres = [c for c in cartes_physiques() if _maitre(c) == pont]
    if not membres:
        return None
    return {"pont": pont, "membres": membres, "adresses": [a for a in _adresses().get(pont, []) if ":" not in a]}


def inventaire(client=None):
    admin = cartes_admin(client)
    route = _carte_route_defaut()
    adr = _adresses()
    out = []
    for c in cartes_physiques():
        d = os.path.join(SYSNET, c)
        lien = _lire(os.path.join(d, "carrier"), "0") == "1"
        try:
            vitesse = int(_lire(os.path.join(d, "speed"), "-1"))
        except ValueError:
            vitesse = -1
        out.append({"nom": c, "lien": lien, "vitesse": vitesse if vitesse > 0 else None,
                    "mac": _lire(os.path.join(d, "address")).lower(),
                    "adresses": [a for a in adr.get(c, []) if ":" not in a],
                    "route_defaut": c == route, "admin": c in admin, "pont": _maitre(c)})
    return out


def proposer(inv):
    """{PORT_WAN, PORT_LAN, PORT_CAM, PORT_SRV} : jamais une carte d'administration (voir l'en-tête)."""
    cand = [p for p in inv if not p["admin"]]
    choix = {"PORT_WAN": "", "PORT_LAN": "", "PORT_CAM": "", "PORT_SRV": ""}
    # P29-2PORTS (15/12) : petite box à 2 cartes (cas le plus courant) : l'administrateur est branché, comme la box, sur
    # le réseau de la box opérateur, donc sa session arrive par la future carte INTERNET. Sans autre carte libre, la
    # carte d'administration QUI PORTE LA ROUTE PAR DÉFAUT devient le port Internet : son adresse passe au pont (même
    # adresse matérielle, même réglage DHCP ou fixe : ianpf-activer-pont), la session continue ; ensuite
    # l'administration se fait côté PC. Jamais une carte d'administration côté PC, caméras ou serveurs.
    if len(cand) < 2:
        adm_wan = next((p for p in inv if p["admin"] and p["route_defaut"]), None)
        if adm_wan is not None and cand:
            reste = [p for p in cand]
            lan = next((p for p in reste if p["lien"]), None) or reste[0]
            choix["PORT_WAN"], choix["PORT_LAN"] = adm_wan["nom"], lan["nom"]
            return choix
    if not cand:
        return choix
    wan = next((p for p in cand if p["route_defaut"]), None) or next((p for p in cand if p["lien"]), None) or cand[0]
    reste = [p for p in cand if p is not wan]
    lan = next((p for p in reste if p["lien"]), None) or (reste[0] if reste else None)
    reste = [p for p in reste if p is not lan]
    choix["PORT_WAN"] = wan["nom"]
    choix["PORT_LAN"] = lan["nom"] if lan else ""
    choix["PORT_CAM"] = reste[0]["nom"] if len(reste) > 0 else ""
    choix["PORT_SRV"] = reste[1]["nom"] if len(reste) > 1 else ""
    return choix


def main(argv):
    if not argv or argv[0] not in ("inventaire", "proposer", "admin"):
        print(__doc__.split("Usage : ")[1].split("\n")[0], file=sys.stderr)
        return 2
    client = None
    if "--client" in argv:
        i = argv.index("--client")
        client = argv[i + 1] if i + 1 < len(argv) else None
    if argv[0] == "admin":
        for c in sorted(cartes_admin(client)):
            print(c)
        return 0
    inv = inventaire(client)
    if argv[0] == "inventaire":
        if "--json" in argv:
            print(json.dumps(inv, ensure_ascii=False))
        else:
            for p in inv:
                print(f"{p['nom']:<15} lien={'oui' if p['lien'] else 'non':<3} "
                      f"{(str(p['vitesse']) + ' Mb/s') if p['vitesse'] else '':<11} "
                      f"{' '.join(p['adresses']) or '-':<18} {'route par défaut ' if p['route_defaut'] else ''}"
                      f"{'ADMINISTRATION EN COURS' if p['admin'] else ''}")
        return 0
    ch = proposer(inv)
    if "--json" in argv:
        print(json.dumps(ch))
    else:
        for k, v in ch.items():
            print(f"{k}={v}")
    return 0


if __name__ == "__main__":
    # P32F / AA-M1 (vérification de 9646e3b) : appel égaré hors root = sortie propre AVANT toute écriture
    sys.modules["ianpf_variables"].exiger_root("ianpf_ports.py")
    sys.exit(main(sys.argv[1:]))
