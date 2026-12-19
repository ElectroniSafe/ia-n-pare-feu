#!/usr/bin/env python3
# IA-N Pare-feu — essai d'interface : AUCUNE CLÉ DE TRADUCTION BRUTE et AUCUN « box » pour notre machine.
# Visite TOUTES les pages GET de l'interface d'administration (routes de ui/ianpf_ui.py ET des modules :
# courrier, postes, vpn, adresses, regles, objets, nat, pays, interfaces, systeme, web, qos, assistance, ia…),
# découvertes automatiquement (table des routes + liens internes des pages), en mode SIMPLE et en mode AVANCÉ,
# dans les 24 langues de l'UE, puis les pages publiques du portail VPN des utilisateurs. Échoue si :
#   - une clé de traduction apparaît telle quelle dans le texte visible (texte, title, placeholder, aria-label,
#     alt, value des boutons) : clé connue d'un fichier ui/langues/**/<code>.json, ou motif « préfixe.mot(.mot) »
#     dont le préfixe est celui d'une clé connue (hors <script>, <style>, attributs techniques et adresses) ;
#   - le mot « box » est visible pour désigner notre machine (exceptions : « box Internet », « box opérateur »,
#     Bbox, SFR Box, Livebox, Freebox, Fritz!Box, case à cocher « tick the box », commandes dans <pre>/<code>) ;
#   - une route GET de page ne peut pas être visitée (aucun exemple trouvé pour une route à paramètre).
# Sans box : l'interface réelle est servie EN PROCESSUS avec les données de démonstration et le faux service
# d'actions de outils/apercu-interface.py (aucune commande système, aucun fichier hors d'un dossier temporaire).
#   python banc/essai-cles-brutes.py              (fastapi, jinja2, httpx requis ; Windows, Linux)
#   python banc/essai-cles-brutes.py --langues fr,en --detail     (sous-ensemble, liste de chaque page fautive)
# Code de sortie 0 = aucune clé brute, aucun « box ».
# Licence : GPL-3.0-or-later
import argparse, glob, html, html.parser, importlib.util, json, os, re, sys, time
from urllib.parse import urlsplit

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.dirname(ICI)

ap = argparse.ArgumentParser(description="Clés de traduction brutes et mot « box » dans toutes les pages")
ap.add_argument("--langues", default="", help="codes séparés par des virgules (défaut : les 24)")
ap.add_argument("--detail", action="store_true", help="lister chaque page fautive")
args = ap.parse_args()

spec = importlib.util.spec_from_file_location("apercu", os.path.join(RACINE, "outils", "apercu-interface.py"))
AP = importlib.util.module_from_spec(spec)
spec.loader.exec_module(AP)
U = AP.U
try:
    from fastapi.testclient import TestClient
except (ImportError, RuntimeError):   # P31-ORPHELINS : httpx absent (serveur de construction) -> client ASGI direct, même usage
    sys.path.insert(0, os.path.join(RACINE, "banc"))
    from client_asgi import ClientASGI as TestClient
cl = TestClient(AP.Apercu(U.app), base_url="http://127.0.0.1", follow_redirects=False)

CODES = [c for c in (args.langues.split(",") if args.langues else U.CODES) if c]
MODES = ("simple", "avance")

# ------------------------------------------------------------------ clés connues (toutes langues, tous modules)
CLES = set()
for p in glob.glob(os.path.join(RACINE, "ui", "langues", "**", "*.json"), recursive=True):
    if not re.search(r"[\\/][a-z]{2}\.json$", p):
        continue
    try:
        CLES.update(k for k in json.load(open(p, encoding="utf-8")) if not k.startswith("_"))
    except ValueError:
        print("ECHEC JSON illisible :", p)
        sys.exit(1)
PREFIXES = {k.split(".")[0] for k in CLES if "." in k}
RE_CLE = re.compile(r"(?<![\w./@:#=?&%~-])([a-z][a-z0-9_]*(?:\.[a-z0-9_]+){1,5})(?![\w/@-]|\.[a-z0-9_])")
TLD = {"com", "fr", "net", "org", "eu", "de", "io", "cloud", "example", "local", "lan", "arpa", "txt", "json", "csv",
       "pdf", "png", "svg", "js", "css", "html", "conf", "py", "sh", "ps1", "msi", "exe", "zip", "locked", "xlsx", "docx"}


def cle_brute(tok):
    if tok in CLES:
        return True
    morceaux = tok.split(".")
    return morceaux[0] in PREFIXES and morceaux[-1] not in TLD and not morceaux[-1].isdigit()


# ------------------------------------------------------------------ texte visible
ATTRS_VISIBLES = ("title", "placeholder", "aria-label", "alt", "label")
CACHES = ("script", "style", "svg", "template")
TECHNIQUES = ("pre", "code", "kbd", "samp")


class Visible(html.parser.HTMLParser):
    """Deux textes : tout le visible (clés) et le visible hors <pre>/<code> (mot « box »)."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.pile_cache, self.pile_tech, self.tout, self.prose = 0, 0, [], []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        for n in ATTRS_VISIBLES:
            if a.get(n):
                self._ajouter(a[n])
        if tag in ("button",) or (tag == "input" and a.get("type") in ("submit", "button", "reset")):
            if a.get("value") and tag == "input":
                self._ajouter(a["value"])
        if tag in CACHES:
            self.pile_cache += 1
        if tag in TECHNIQUES:
            self.pile_tech += 1

    def handle_startendtag(self, tag, attrs):
        a = dict(attrs)
        for n in ATTRS_VISIBLES:
            if a.get(n):
                self._ajouter(a[n])
        if tag == "input" and a.get("type") in ("submit", "button", "reset") and a.get("value"):
            self._ajouter(a["value"])

    def handle_endtag(self, tag):
        if tag in CACHES and self.pile_cache:
            self.pile_cache -= 1
        if tag in TECHNIQUES and self.pile_tech:
            self.pile_tech -= 1

    def handle_data(self, d):
        if not self.pile_cache:
            self._ajouter(d)

    def _ajouter(self, t):
        self.tout.append(t)
        if not self.pile_tech:
            self.prose.append(t)


def textes(h):
    v = Visible()
    v.feed(h)
    v.close()
    return " \n ".join(v.tout), " \n ".join(v.prose)


RE_BOX = re.compile(r"\bbox(es)?\b", re.I)
# « box » permis : celle de l'opérateur, marques de box, cases à cocher (anglais), nom de paramètre technique
EXCEPTIONS_BOX = re.compile(
    r"box\s+(internet|op[ée]rateur|de\s+l['’]op|du\s+fournisseur|adsl|fibre|4g|5g)"
    r"|(internet|isp|router|operator|provider|broadband)[\s-]*box"
    r"|\bbbox\b|sfr\s+box|livebox|freebox|fritz!?\s*box|services\s+de\s+la\s+box|box\s+services"
    r"|(ticks?|checks?|unticks?|unchecks?|confirmation|consent)\s*(the\s+|one\s+or\s+more\s+|a\s+)?box(es)?"
    r"|box(es)?\s+ticked|(the|these)\s+boxes", re.I)


def box_visibles(t):
    fautes = []
    permis = [e.span() for e in EXCEPTIONS_BOX.finditer(t)]
    for m in RE_BOX.finditer(t):
        # l'exception doit recouvrir CE « box »
        if not any(a <= m.start() < b for a, b in permis):
            fautes.append(re.sub(r"\s+", " ", t[max(0, m.start() - 50):m.end() + 50]).strip())
    return fautes


def fautes_cles(t):
    return sorted({m.group(1) for m in RE_CLE.finditer(t) if cle_brute(m.group(1))})


# auto-contrôle du détecteur (un détecteur muet ne prouverait rien)
_t, _p = textes('<p title="nav.tableau">co.aj.relier imap.gmail.com budget-2026.xlsx.locked</p><pre>-Box 1</pre>'
                '<p>la box est prête ; votre box Internet ; tick the box ; SFR Box</p><script>x.y.z</script>')
assert fautes_cles(_t) == ["co.aj.relier", "nav.tableau"], fautes_cles(_t)
assert len(box_visibles(_p)) == 1, box_visibles(_p)

# ------------------------------------------------------------------ pages : table des routes + liens internes
ROUTES = []
for r in U.app.routes:
    if "GET" in (getattr(r, "methods", None) or ()):
        ROUTES.append(r.path)
NON_PAGES = re.compile(r"^/statique/|\.(csv|json|txt|pdf)$|/pdf/|^/\.well-known/|^/a-propos/licence$")
GABARIT = {p: re.compile("^" + re.sub(r"\\\{[^}]+\\\}", "[^/]+", re.escape(p)) + "$") for p in ROUTES}


def route_de(chemin):
    for p, rx in GABARIT.items():
        if "{" not in p and p == chemin:
            return p
    for p, rx in GABARIT.items():
        if rx.match(chemin):
            return p
    return None


EXTRAS = ["/installation?etape=1", "/installation?etape=2", "/installation?etape=3", "/installation?etape=4",
          "/recit?p=7", "/regles/edition?id=r1", "/regles/edition", "/vpn/utilisateur/direction",
          "/machine/192.168.10.23", "/machine/a4:14:37:8c:22:d0", "/alertes?page=2",
          "/courrier/ajouter?m=parametre", "/courrier/ajouter?m=inconnu_x"]
# États de la page « Relier une boîte » qu'aucun lien n'atteint : erreurs sous chaque champ et messages du service
# (posés dans la session d'aperçu juste avant chaque rendu, comme après un envoi refusé ; jamais de mot de passe).
ETATS_COURRIER = [
    {"adresse": "vide", "hote": "hote_vide", "port": "port", "tls": "tls", "identifiant": "identifiant", "mot_de_passe": "mdp_vide", "general": "m.session"},
    {"adresse": "adresse", "hote": "microsoft", "mot_de_passe": "mdp", "general": "m.parametre"},
    {"hote": "hote", "langue": "langue", "general": "m.imap_desactive"},
    {"hote": "m.imap_dns", "mot_de_passe": "m.gmail_identifiants", "general": "m.imap_boite"},
    {"hote": "m.imap_connexion_refusee", "mot_de_passe": "m.gmail_mdp_application", "general": "m.injoignable"},
    {"hote": "m.imap_delai", "mot_de_passe": "m.gmail_navigateur", "general": "m.trop_de_comptes"},
    {"hote": "m.imap_injoignable", "mot_de_passe": "m.imap_identifiants", "adresse": "m.microsoft_imap", "general": "m.connexion_imap"},
    {"hote": "m.certificat", "tls": "m.imap_tls", "general": "m.hote_refuse"},
    {"hote": "m.code_inconnu_essai", "general": "m.interne"},
]
ETAT_RESULTAT = {len(ETATS_COURRIER): "test_ok"}
for i in range(len(ETATS_COURRIER) + 1):
    EXTRAS.append(f"/courrier/ajouter?etat={i}")


def preparer(u):
    """Pose l'état de session voulu avant le rendu (pages /courrier/ajouter?etat=N)."""
    m = re.search(r"^/courrier/ajouter\?etat=(\d+)", u)
    if m:
        i = int(m.group(1))
        AP.session_apercu()["courrier_imap"] = {"saisie": {"adresse": "nom@exemple.test", "hote": "imap.exemple.test", "port": "993"},
                                                "erreurs": ETATS_COURRIER[i] if i < len(ETATS_COURRIER) else {},
                                                "resultat": ETAT_RESULTAT.get(i, "")}


A_VOIR = [p for p in ROUTES if "{" not in p and not NON_PAGES.search(p)] + EXTRAS
vus, urls, par_route = set(), [], {}
RE_HREF = re.compile(r'href="(/[^"#]*)"')
for mode in MODES:   # exploration en français, dans les deux modes
    file = list(A_VOIR)
    while file:
        u = file.pop(0)
        if u in vus:
            continue
        vus.add(u)
        preparer(u)
        r = cl.get(u + ("&" if "?" in u else "?") + f"lang=fr&mode={mode}")
        if r.status_code != 200 or "text/html" not in r.headers.get("content-type", ""):
            continue
        cle_route = route_de(urlsplit(u).path)
        urls.append(u)
        par_route.setdefault(cle_route, []).append(u)
        for lien in RE_HREF.findall(r.text):
            lien = html.unescape(lien)
            ch = urlsplit(lien).path
            rt = route_de(ch)
            if not rt or NON_PAGES.search(ch) or lien in vus:
                continue
            # une page par route + jeu de paramètres (pas de pagination infinie)
            q = tuple(sorted(x.split("=")[0] for x in urlsplit(lien).query.split("&") if x and not x.startswith(("lang=", "mode=", "theme="))))
            sig = (rt, q)
            if sig in {(route_de(urlsplit(x).path), tuple(sorted(y.split("=")[0] for y in urlsplit(x).query.split("&") if y))) for x in vus}:
                continue
            file.append(lien.split("#")[0])

sans_exemple = [p for p in ROUTES if not NON_PAGES.search(p) and p not in par_route and p not in ("/statique/{nom}",)]
# routes « doublons » (alias historiques) qui redirigent : visitées, mais 30x
alias = [p for p in sans_exemple if cl.get(p).status_code in (301, 302, 303, 307, 308)]
sans_exemple = [p for p in sans_exemple if p not in alias]

# ------------------------------------------------------------------ portail VPN des utilisateurs (pages publiques)
PV = None
try:
    sys.path.insert(0, os.path.join(RACINE, "ui", "portail_vpn"))
    import portail_vpn as PV
    clv = TestClient(PV.app, base_url="https://127.0.0.1", follow_redirects=False)
except Exception as e:   # noqa: BLE001 (dépendance manquante : signalé, pas masqué)
    print("ATTENTION portail VPN non chargé :", e)
PAGES_VPN = ["/connexion", "/connexion?e=identifiants", "/connexion?e=bloque", "/guide"]

# ------------------------------------------------------------------ clés écrites en dur dans le code, absentes d'une langue
# Une clé absente d'une langue ne s'affiche pas brute (repli anglais puis français) mais la page est alors en
# deux langues : chaque _('clé') littéral des gabarits et modules doit exister dans les 24 langues.
RE_APPEL = re.compile(r"""\b_\(\s*['"]([a-z][a-z0-9_]*(?:\.[a-z0-9_]+)+)['"]\s*[,)]""")   # pas les préfixes _('x.' + v)
MANQUES = {}


def manques(fichiers, dico):
    for f in fichiers:
        if ".bak_" in f:
            continue
        for k in set(RE_APPEL.findall(open(f, encoding="utf-8").read())):
            for c in CODES:
                if k not in dico.get(c, {}):
                    MANQUES.setdefault(k, set()).add((c, os.path.relpath(f, RACINE)))


manques(glob.glob(os.path.join(RACINE, "ui", "gabarits", "*.html")) + glob.glob(os.path.join(RACINE, "ui", "modules", "*.py"))
        + [os.path.join(RACINE, "ui", "ianpf_ui.py")], U.langues())
# clés composées des erreurs du formulaire IMAP (« co.champ.<code> », « co.m.<code> ») : présentes dans les 24 langues
for etat in ETATS_COURRIER:
    for code in etat.values():
        if "inconnu" in code:
            continue
        k = "co." + code if code.startswith("m.") else "co.champ." + code
        for c in CODES:
            if k not in U.langues().get(c, {}):
                MANQUES.setdefault(k, set()).add((c, "ui/gabarits/courrier_compte.html (erreur composée)"))
if PV:
    manques(glob.glob(os.path.join(RACINE, "ui", "portail_vpn", "gabarits", "*.html"))
            + [os.path.join(RACINE, "ui", "portail_vpn", "portail_vpn.py")], PV.langues())

# ------------------------------------------------------------------ passage complet
t0 = time.time()
CLES_TROUVEES, BOX_TROUVES, ERREURS = {}, {}, []
n = 0
for lang in CODES:
    for mode in MODES:
        for u in urls:
            preparer(u)
            r = cl.get(u + ("&" if "?" in u else "?") + f"lang={lang}&mode={mode}")
            n += 1
            if r.status_code != 200:
                ERREURS.append(f"{lang}/{mode} {u} : statut {r.status_code}")
                continue
            tout, prose = textes(r.text)
            for k in fautes_cles(tout):
                CLES_TROUVEES.setdefault(k, set()).add((lang, mode, u))
            for b in box_visibles(prose):
                BOX_TROUVES.setdefault(b, set()).add((lang, mode, u))
    if PV:
        for u in PAGES_VPN:
            r = clv.get(u, cookies={PV.COOKIE_LANGUE: lang})
            n += 1
            if r.status_code != 200:
                ERREURS.append(f"{lang} portail-vpn {u} : statut {r.status_code}")
                continue
            tout, prose = textes(r.text)
            for k in fautes_cles(tout):
                CLES_TROUVEES.setdefault(k, set()).add((lang, "portail-vpn", u))
            for b in box_visibles(prose):
                BOX_TROUVES.setdefault(b, set()).add((lang, "portail-vpn", u))

# ------------------------------------------------------------------ menus (travail CS, 12/12/2026 : « postes.menu » au banc)
# Cause : l'archive de transfert vers le banc était faite par « tar --exclude=postes » (motif NON ancré, voulu pour le
# dossier racine postes/ de l'agent Windows) : ui/langues/postes/ disparaissait aussi, et le menu « Réseau » montrait
# la clé brute. Correction : les libellés du menu vivent AUSSI dans ui/langues/fr.json et en.json (fichiers principaux).
# M1 : sur chaque page, aucun libellé du menu latéral n'est une clé (FR et EN, modes simple et avancé).
# M2 : arbre INCOMPLET simulé (traductions des fichiers principaux SEULS, aucun sous-dossier) : menu sans clé brute,
#      en FR et en EN, dans les deux modes, sur toutes les pages.
# M3 : un libellé du menu copié dans un fichier principal a la MÊME valeur que dans son sous-dossier.
RE_NAV = re.compile(r'<nav class="menu">(.*?)</nav>', re.S)


def cles_menu(h):
    m = RE_NAV.search(h)
    if not m:   # pages publiques (connexion, installation) : pas de menu
        return set()
    MENUS_VUS[0] += 1
    return fautes_cles(textes(m.group(1))[0])


MENU_FAUTES, MENU_INCOMPLET, MENU_ECARTS, n_menu = {}, {}, [], 0
MENUS_VUS = [0]
LANGUES_MENU = ("fr", "en")


def relire_menus(dest):
    global n_menu
    for lang in LANGUES_MENU:
        for mode in MODES:
            for u in urls:
                preparer(u)
                r = cl.get(u + ("&" if "?" in u else "?") + f"lang={lang}&mode={mode}")
                if r.status_code == 200:
                    n_menu += 1
                    for k in cles_menu(r.text):
                        dest.setdefault(k, set()).add((lang, mode, u))


relire_menus(MENU_FAUTES)
_sauve = {c: dict(d) for c, d in U.langues().items()}
U._trad.clear()
for c in U.CODES:
    _p = os.path.join(RACINE, "ui", "langues", c + ".json")
    if os.path.exists(_p):
        U._trad[c] = json.load(open(_p, encoding="utf-8"))
try:
    relire_menus(MENU_INCOMPLET)
finally:
    U._trad.clear()
    U._trad.update(_sauve)
for c in ("fr", "en"):
    _princ = json.load(open(os.path.join(RACINE, "ui", "langues", c + ".json"), encoding="utf-8"))
    for _d in sorted(os.listdir(os.path.join(RACINE, "ui", "langues"))):
        _p = os.path.join(RACINE, "ui", "langues", _d, c + ".json")
        if os.path.isfile(_p):
            for k, v in json.load(open(_p, encoding="utf-8")).items():
                if k in _princ and _princ[k] != v and (k.endswith((".menu", ".nav")) or k.startswith(("groupe.", "menu.", "nav."))):
                    MENU_ECARTS.append(f"{c} {k} : {_d}/{c}.json diffère de {c}.json")

# ------------------------------------------------------------------ rapport
print(f"{len(urls)} pages d'administration (routes : {len(par_route)}) × {len(MODES)} modes × {len(CODES)} langues"
      f" + {len(PAGES_VPN) if PV else 0} pages du portail VPN × {len(CODES)} = {n} rendus en {time.time() - t0:.0f} s")
echec = False
if sans_exemple:
    echec = True
    print("\nECHEC routes GET jamais visitées (aucun lien ni exemple) :", ", ".join(sans_exemple))
if ERREURS:
    echec = True
    print(f"\nECHEC {len(ERREURS)} pages en erreur :")
    for e in ERREURS[:40]:
        print("  ", e)
if CLES_TROUVEES:
    echec = True
    print(f"\nECHEC {len(CLES_TROUVEES)} clés brutes visibles :")
    for k, ou in sorted(CLES_TROUVEES.items()):
        langs = sorted({x[0] for x in ou})
        pages = sorted({x[2] for x in ou})
        print(f"   {k}  — {len(langs)} langue(s) [{','.join(langs) if len(langs) < 24 else 'toutes'}] — {', '.join(pages[:4])}")
        if args.detail:
            for x in sorted(ou):
                print("        ", *x)
else:
    print("\nOK   aucune clé de traduction brute visible")
if BOX_TROUVES:
    echec = True
    print(f"\nECHEC {len(BOX_TROUVES)} emplois visibles de « box » (notre machine) :")
    for b, ou in sorted(BOX_TROUVES.items()):
        langs = sorted({x[0] for x in ou})
        print(f"   « …{b}… » — [{','.join(langs) if len(langs) < 24 else 'toutes'}] — {', '.join(sorted({x[2] for x in ou})[:3])}")
else:
    print("OK   aucun « box » visible pour désigner le pare-feu")
if MANQUES:
    echec = True
    print(f"\nECHEC {len(MANQUES)} clés du code absentes d'au moins une langue (page affichée en deux langues) :")
    for k, ou in sorted(MANQUES.items()):
        langs = sorted({x[0] for x in ou})
        print(f"   {k}  — manque en [{','.join(langs)}] — {', '.join(sorted({x[1] for x in ou}))}")
else:
    print("OK   toutes les clés écrites dans le code existent dans les", len(CODES), "langues")
for _nom, _d in (("M1 menu latéral", MENU_FAUTES), ("M2 menu latéral, arbre sans sous-dossiers de langues", MENU_INCOMPLET)):
    if _d:
        echec = True
        print(f"ECHEC {_nom} : {len(_d)} clé(s) brute(s) :")
        for k, ou in sorted(_d.items()):
            print(f"   {k}  — {', '.join(sorted({x[0] + ' ' + x[2] for x in ou})[:4])}")
    else:
        print(f"OK   {_nom} : aucune clé brute (FR et EN, modes simple et avancé)")
if MENUS_VUS[0] < len(urls):   # garde : le motif du menu doit retrouver le menu des pages d'administration
    echec = True
    print(f"ECHEC M1 menu latéral introuvable dans les pages ({MENUS_VUS[0]} menus pour {len(urls)} pages)")
if MENU_ECARTS:
    echec = True
    print("ECHEC M3 libellés du menu différents entre fichier principal et sous-dossier :", "; ".join(MENU_ECARTS[:6]))
else:
    print(f"OK   M3 libellés du menu identiques dans les fichiers principaux et les sous-dossiers ({n_menu} menus relus)")
print("\nRÉSULTAT :", "ECHEC" if echec else "OK")
sys.exit(1 if echec else 0)
