#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE (rien de chargé, aucune requête réseau) : P15B-PAYS (10/12/2026).
# Croisement blocage par pays × listes protégées (LISTES-PROTÉGÉES, CROWDSEC-PROTÉGÉ). Un pays défini sur une plage
# de DOCUMENTATION ou de TEST (198.51.100/24, 192.0.2/24, 203.0.113/24, 198.18/15, 2001:db8::/32) est TOUJOURS
# appliqué, en mode « bloquer ces pays » comme en mode « seulement ces pays » ; le filtre des listes protégées ne
# touche que les listes de MENACES, jamais les ensembles des pays.
#   X1  « bloquer XA » (198.51.100.50 + 2001:db8:80::/48) : ensembles p4_XA / p6_XA complets, règle de refus présente
#   X2  « seulement XB » (192.0.2.0/24, 203.0.113.0/24) : ensemble seul4 complet, règle « saddr != @seul4 » présente
#   X3  ensembles protégés des pays : aucune plage de documentation/test (sinon le pays bloqué passerait)
#   X4  « réservées » des listes protégées = RFC 1918, CGNAT, lien local, bouclage, multidiffusion, ULA (et 0/8,
#       255.255.255.255, ::) : aucune plage de documentation/test ; une menace en 198.51.100.x reste appliquée
#   X5  périmètre : ianpf_pays n'appelle pas le filtre des listes protégées
#   python3 banc/essai-pays-proteges.py [dossier-agent]      (défaut : agent/ du dépôt)
# Licence : GPL-3.0-or-later
import ipaddress, os, re, sys, tempfile

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AGENT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(RACINE, "agent")
TMP = tempfile.mkdtemp(prefix="essai-pays-proteges.")
conf = os.path.join(TMP, "ianpf.conf")
open(conf, "w").write('MODE="production"\nBOX_IP="10.99.0.1"\nBOX_RESEAU="10.99.0.0/24"\nPASSERELLE="10.99.0.254"\n')
os.environ.update(IANPF_CONF=conf, IANPF_PAYS_DIR=os.path.join(TMP, "pays"), IANPF_PAYS_CONF=os.path.join(TMP, "pays.json"),
                  IANPF_RESEAU=os.path.join(TMP, "absent.json"), IANPF_NOMS_PROTEGES=os.path.join(TMP, "noms.json"),
                  # P16Q (10/12/2026) : résolveurs amont ISOLÉS. Sans cela, resolveurs_amont() lisait le VRAI
                  # /etc/ianpf/unbound.conf ; sur le banc, faux-dns-banc.sh y impose « forward-addr: 198.51.100.35 »
                  # (faux DNS = résolveur amont réel de la box pendant la batterie) -> X3 en échec au passage 16 quinquies.
                  IANPF_UNBOUND=os.path.join(TMP, "unbound.conf"))
open(os.environ["IANPF_UNBOUND"], "w").write("forward-zone:\n  name: \".\"\n")
sys.path.insert(0, AGENT)
import ianpf_pays as P                       # noqa: E402
import ianpf_listes_protegees as L           # noqa: E402
P.PORTAIL_JSON = os.path.join(TMP, "absent-portail.json")
P._resoudre = lambda *a, **k: []             # aucune requête DNS (rien à résoudre ici de toute façon)

ok = ko = 0


def v(nom, cond, detail=""):
    global ok, ko
    if cond:
        ok += 1
        print("OK    " + nom)
    else:
        ko += 1
        print("ECHEC " + nom + (" — " + str(detail)[:300] if detail else ""))


DOC = [ipaddress.ip_network(x) for x in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "198.18.0.0/15",
                                         "2001:db8::/32")]
base = os.path.join(TMP, "base")
for ver, cc, lignes in ((4, "XA", ["198.51.100.50-198.51.100.50"]), (6, "XA", ["2001:db8:80::-2001:db8:80:ffff:ffff:ffff:ffff:ffff"]),
                        (4, "XB", ["192.0.2.0-192.0.2.255", "203.0.113.0-203.0.113.255"])):
    os.makedirs(os.path.join(base, str(ver)), exist_ok=True)
    open(os.path.join(base, str(ver), cc), "w").write("\n".join(lignes) + "\n")


def pol(**k):
    return P.valider_politique(dict({"actif": True}, **k))   # politique normalisée comme par l'interface


def ensemble(texte, nom):
    m = re.search(r"add element inet \S+ %s \{([^}]*)\}" % re.escape(nom), texte)
    if not m:
        m = re.search(r"set %s \{[^}]*elements = \{([^}]*)\}" % re.escape(nom), texte)
    return [x.strip() for x in m.group(1).split(",") if x.strip()] if m else []


def couvre(elements, plage):
    """vrai si l'union des éléments couvre toute la plage « a-b » ou l'adresse"""
    a, _, b = plage.partition("-")
    a, b = ipaddress.ip_address(a), ipaddress.ip_address(b or a)
    for e in elements:
        x, _, y = e.partition("-")
        try:
            if "/" in x:
                n = ipaddress.ip_network(x, strict=False)
                lo, hi = n.network_address, n.broadcast_address
            else:
                lo, hi = ipaddress.ip_address(x), ipaddress.ip_address(y or x)
        except ValueError:
            continue
        if lo.version == a.version and lo <= a and b <= hi:
            return True
    return False


try:
    t1, _ = P.compiler(pol(entrant={"bloques": ["XA"]}, sortant={"bloques": ["XA"]}), base, {})
    e4, e6 = ensemble(t1, "p4_XA"), ensemble(t1, "p6_XA")
    v("X1 « bloquer XA » sur plages de documentation : ensembles complets et règle de refus",
      couvre(e4, "198.51.100.50") and couvre(e6, "2001:db8:80::-2001:db8:80:ffff:ffff:ffff:ffff:ffff")
      and re.search(r'ip saddr @p4_XA counter name "e_XA" drop', t1) is not None, (e4, e6))
    t2, _ = P.compiler(pol(entrant={"seulement": ["XB"]}), base, {})
    s4 = ensemble(t2, "seul4")
    v("X2 « seulement XB » sur plages de documentation : ensemble seul4 complet, refus des autres",
      couvre(s4, "192.0.2.0-192.0.2.255") and couvre(s4, "203.0.113.0-203.0.113.255")
      and "ip saddr != @seul4" in t2, s4)
    p4, p6 = P.proteges({})
    trop = [str(n) for n in p4 + p6 for d in DOC if n.version == d.version and n.overlaps(d)]
    v("X3 ensembles protégés des pays : aucune plage de documentation/test", not trop, trop)
    # X3b : les adresses PROPRES de la box (ici son résolveur amont, cas du banc) restent protégées, à l'adresse près
    open(os.environ["IANPF_UNBOUND"], "w").write("forward-zone:\n  name: \".\"\n  forward-addr: 198.51.100.35\n")
    q4, _ = P.proteges({})
    doc4 = [str(n) for n in q4 if n.overlaps(ipaddress.ip_network("198.51.100.0/24"))]
    v("X3b résolveur amont de la box sur plage de documentation : protégé seul (/32), jamais la plage entière",
      doc4 == ["198.51.100.35/32"], doc4)
    open(os.environ["IANPF_UNBOUND"], "w").write("forward-zone:\n  name: \".\"\n")
except Exception as x:   # un refus de compilation est un échec, jamais un « OK »
    v("X1-X3 compilation des pays", False, "%s: %s" % (type(x).__name__, x))

fixes = [ipaddress.ip_network(n) for n, _ in L.FIXES]
attendues = {ipaddress.ip_network(x) for x in ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
                                                 "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4",
                                                 "255.255.255.255/32", "::/128", "::1/128", "fe80::/10", "fc00::/7",
                                                 "ff00::/8")}
doc_fixes = [str(n) for n in fixes for d in DOC if n.version == d.version and n.overlaps(d)]
v("X4 « réservées » des listes protégées : la liste demandée, sans plage de documentation/test",
  set(fixes) == attendues and not doc_fixes, (sorted(map(str, set(fixes) ^ attendues)), doc_fixes))
src = open(os.path.join(AGENT, "ianpf_pays.py"), encoding="utf-8").read()
v("X5 périmètre : ianpf_pays n'appelle pas le filtre des listes protégées (menaces seulement)",
  "ianpf_listes_protegees" not in src)

print("Bilan : %d réussis, %d échoués." % (ok, ko))
sys.exit(0 if ko == 0 else 1)
