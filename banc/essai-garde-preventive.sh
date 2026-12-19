#!/bin/bash
# IA-N Pare-feu — essai HORS LIGNE (porte) : la garde préventive du banc (banc/garde-preventive.sh) ne change JAMAIS
# l'espace réseau qu'install.sh ou le code donne à une unité, sauf pour les unités qui TÉLÉCHARGENT, nommées dans
# TELECHARGE (GARDE-PRÉVENTIVE-VPN, passage 13 bis, 10/12/2026 : ianpf-vpn-portail, installée depuis etc/ sans
# $NSOPT, avait été déplacée dans rp-box ; le portail n'écoutait plus en 127.0.0.1:8445 ; preuve-vpn 16/14).
#   G1  toutes les unités d'install.sh --banc (modèles « cat > $UNITS/… » ET fichiers etc/*.service installés) :
#       espace réseau effectif avec la garde = sans la garde (fusion des compléments simulée comme systemd : tous
#       les .conf des dossiers <unité>.service.d et des dossiers de préfixe, triés par nom, le dernier l'emporte)
#   G2  toutes les unités passagères du code (systemd-run --unit=…) : idem, sauf TELECHARGE (rp-box, nommées)
#   G3  aucune unité passagère inconnue de la garde (toute nouvelle unité doit y être classée)
#   G4  NS_PROPRE : chaque appel systemd-run de ces unités passe bien NetworkNamespacePath
#   G5  unités exclues : IPAddressDeny=any + boucle locale et plages privées/documentation, sauf SANS_RESTRICTION
#   G6  retrait : plus rien de posé
#   G0/G1c/G5b/G7b  GARDE-TOUTES-UNITÉS : unités écrites par le code retrouvées sans liste ; espace inchangé ; toute
#       unité de l'espace du serveur restreinte ; rp-box seulement pour celles que le produit y met
#   G9  P14B-SYSLOG : toute unité PrivateNetwork=yes (install.sh, etc/, unités écrites par le code, passagères avec
#       PROPRIETES_…) reste SANS réseau avec la garde ; G9b la liste PRIVE ne pose que « NetworkNamespacePath= »
# Licence : GPL-3.0-or-later
set -u
ICI=$(cd "$(dirname "$0")" && pwd); S=${IANPF_ESSAI_RACINE:-$(dirname "$ICI")}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
G=$T/g; mkdir -p "$G"
# P14B-FRESHCLAM : faux systemctl (appels notés ; is-active = inactif sauf si $T/actif existe)
printf '#!/bin/sh\n[ "$1" = -q ] && shift\necho "$*" >> %s/appels\ncase "$1" in is-active) [ -f %s/actif ] ;; *) exit 0 ;; esac\n' "$T" "$T" > "$T/sc"; chmod +x "$T/sc"
GP_RACINE=$G GP_NETNS=rp-box GP_SYSTEMCTL=$T/sc GP_POSEE=$T/posee bash "$ICI/garde-preventive.sh" poser > /dev/null || { echo "ECHEC pose"; exit 1; }
# P14B-M1 (passage 14 bis, M1 de preuve-resilience) : sur le banc, G2/G3 voyaient « ianpf-assistance-operation »
# non classée : deux modules définissent UNITE_OP (ianpf_ia_locale, ianpf_assistance) et la constante était résolue
# dans un dictionnaire GLOBAL, dont la valeur dépendait de l'ORDRE de lecture des fichiers (glob = ordre du système
# de fichiers, différent d'une machine à l'autre). Désormais : constantes résolues PAR FICHIER (et par alias de
# module « import x as L »), fichiers triés ; l'essai est joué deux fois, ordre normal puis INVERSÉ, et doit donner
# le même résultat. Il ne lit jamais le systemd réel : unités simulées sous $G (GP_RACINE), sources sous $S.
r=0
for ordre in normal inverse; do
echo "--- ordre de lecture des fichiers : $ordre"
GP_ORDRE=$ordre python3 - "$S" "$G" "$ICI/garde-preventive.sh" <<'PY' || r=1
import os, re, sys, glob
S, G, GP = sys.argv[1:4]
ok = ko = 0
def v(c, m, d=""):
    global ok, ko
    if c: ok += 1; print("OK    " + m)
    else: ko += 1; print("ECHEC " + m + (" — " + str(d) if d else ""))
gp = open(GP, encoding="utf-8").read().replace("\r", "")
def liste(nom):
    m = re.search(r'^%s="(.*?)"' % nom, gp, re.S | re.M)
    return m.group(1).split() if m else []
TELE, NSP, SANS = liste("TELECHARGE"), liste("NS_PROPRE"), liste("SANS_RESTRICTION")
EXCL, PREF = liste("EXCLUS"), liste("EXCLUS_PREFIXES")
PRV = liste("PRIVE")
inst = open(os.path.join(S, "install.sh"), encoding="utf-8").read().replace("\r", "")
# --- unités d'install.sh : espace réseau propre au banc (NSOPT = rp-box)
unites = {}
for m in re.finditer(r"cat > \$UNITS/(ianpf-[\w@.-]+)\.service <<'?(\w+)'?\n(.*?)\n\2\n", inst, re.S):
    b = m.group(3)
    unites[m.group(1)] = "rp-box" if "$NSOPT" in b else (re.search(r"^NetworkNamespacePath=/run/netns/(\S+)", b, re.M).group(1) if re.search(r"^NetworkNamespacePath=/run/netns/", b, re.M) else "serveur")
for m in re.finditer(r'"\$SRC"/etc/(ianpf-[\w@.-]+)\.service', inst):
    b = open(os.path.join(S, "etc", m.group(1) + ".service"), encoding="utf-8").read()
    unites[m.group(1)] = "rp-box" if "NetworkNamespacePath=/run/netns/" in b else "serveur"
def effectif(u, propre):
    """fusion des compléments comme systemd : dossiers de préfixe (a-.service.d, a-b-.service.d…) et <u>.service.d"""
    dossiers = [u + ".service.d"] + ([u.split("@")[0] + "@.service.d"] if "@" in u else [])
    p = u.split("-")
    dossiers += ["-".join(p[:i]) + "-.service.d" for i in range(1, len(p))]
    confs = {}
    for d in dossiers:
        for f in glob.glob(os.path.join(G, d, "*.conf")):
            n = os.path.basename(f)
            if n not in confs or d in (u + ".service.d", u.split("@")[0] + "@.service.d"): confs[n] = f
    ns = propre
    for n in sorted(confs):
        for l in open(confs[n], encoding="utf-8"):
            l = l.strip()
            if l.startswith("NetworkNamespacePath="):
                x = l.split("=", 1)[1]
                # vide : annule la drop-in de préfixe ; une unité PrivateNetwork=yes retrouve alors son espace privé
                ns = ("prive" if propre == "prive" else "serveur") if not x else x.replace("/run/netns/", "")
    return ns
dif = [f"{u} ({p} -> {effectif(u.replace('@', '@x'), p)})" for u, p in sorted(unites.items())
       if effectif(u.replace("@", "@x"), p) != p and u not in TELE]
v(len(unites) >= 40 and not dif, f"G1 {len(unites)} unités d'install.sh --banc : espace réseau inchangé par la garde", dif)
v("ianpf-vpn-portail" in unites and effectif("ianpf-vpn-portail", unites["ianpf-vpn-portail"]) == "serveur",
  "G1b ianpf-vpn-portail (installée depuis etc/) reste dans l'espace du serveur (portail en 127.0.0.1:8445)")
# --- unités passagères du code
code = ""; fichiers = []; chemins = []
a_lire = sorted(glob.glob(os.path.join(S, "bin", "*")) + glob.glob(os.path.join(S, "agent", "*.py")) + glob.glob(os.path.join(S, "ui", "**", "*.py"), recursive=True))
if os.environ.get("GP_ORDRE") == "inverse": a_lire.reverse()
for f in a_lire:
    if ".bak" in f or not os.path.isfile(f): continue
    try: fichiers.append(open(f, encoding="utf-8").read().replace("\r", "")); code += "\n" + fichiers[-1]; chemins.append(f)
    except UnicodeDecodeError: pass
consts = dict(re.findall(r'^\s*(UNITE_\w+|L\.UNITE_OP)\s*=\s*"(ianpf-[\w-]+)"', code, re.M))
noms = set()
for m in re.finditer(r'--unit[= ]"?\$?\{?([\w$"{}.-]+)', code):
    noms.add(m.group(1))
def consts_de(src):
    return dict(re.findall(r'^\s*(UNITE_\w+)\s*=\s*"(ianpf-[\w-]+)"', src, re.M))
mods = {os.path.splitext(os.path.basename(f))[0]: consts_de(s) for f, s in zip(chemins, fichiers)}
for f, src in zip(chemins, fichiers):   # P14B-M1 : constante du FICHIER (ou du module importé sous un alias)
    loc = consts_de(src)
    alias = {a: mods.get(mo, {}) for mo, a in re.findall(r"^\s*import (\w+) as (\w+)", src, re.M)}
    for m in re.finditer(r'f"--unit=\{(\w+)\}(-?)', src):
        noms.add(loc.get(m.group(1), consts.get(m.group(1), m.group(1))) + m.group(2))
    for m in re.finditer(r'(?:lancer_unite|deposer_et_lancer)\((?:(\w+)\.)?(UNITE_\w+)', src):
        d = alias.get(m.group(1), {}) if m.group(1) else loc
        noms.add(d.get(m.group(2), consts.get(m.group(2), m.group(2))))
passageres = set()
for n in noms:
    n = n.strip('"{}')
    n = re.sub(r"-\{.*$|-\$.*$|\{.*$", "-", n)
    if n == "unite": continue
    if n.startswith("UNITE_"): n = consts.get(n, n)
    if n.startswith("ianpf-") or n in consts.values(): passageres.add(n)
passageres |= {consts[k] for k in consts if k in ("UNITE_OP",)} & set()
for k in ("UNITE_OP",):
    for val in re.findall(r'UNITE_OP = "(ianpf-[\w-]+)"', code): passageres.add(val if "assistance" not in val else val + "-")
# GARDE-RESTAURATION (17/12/2026) : appels relus par l'analyseur Python (plus par une expression sur 3 lignes, qui ne
# voyait ni deposer_et_lancer, ni « PROPRIETES_X + ("PrivateNetwork=yes",) ») : pour chaque unité passagère, lancée
# dans l'espace de la box (netns=True) et/ou sans réseau (PrivateNetwork=yes dans ses propriétés)
import ast
lance_ns, lance_prive = {}, {}
for f in sorted(glob.glob(os.path.join(S, "agent", "*.py"))):
    if ".bak" in f: continue
    src = open(f, encoding="utf-8").read().replace("\r", "")
    try: arbre = ast.parse(src)
    except SyntaxError: continue
    loc = dict(re.findall(r'^\s*(UNITE_\w+)\s*=\s*"(ianpf-[\w-]+)"', src, re.M))
    pdef = {}
    for nd in ast.walk(arbre):
        if isinstance(nd, ast.Assign) and len(nd.targets) == 1 and isinstance(nd.targets[0], ast.Name) and nd.targets[0].id.startswith("PROPRIETES_"):
            pdef[nd.targets[0].id] = nd.value
    def prive_expr(e, vus=()):
        for x in ast.walk(e):
            if isinstance(x, ast.Constant) and isinstance(x.value, str) and x.value.startswith("PrivateNetwork=yes"): return True
            if isinstance(x, ast.Name) and x.id in pdef and x.id not in vus and prive_expr(pdef[x.id], vus + (x.id,)): return True
        return False
    for nd in ast.walk(arbre):
        if not (isinstance(nd, ast.Call) and isinstance(nd.func, ast.Name) and nd.func.id in ("lancer_unite", "deposer_et_lancer")): continue
        if not nd.args or not isinstance(nd.args[0], ast.Name) or not nd.args[0].id.startswith("UNITE_"): continue
        u = loc.get(nd.args[0].id, consts.get(nd.args[0].id))
        if not u: continue
        kw = {k.arg: k.value for k in nd.keywords}
        if isinstance(kw.get("netns"), ast.Constant) and kw["netns"].value is True: lance_ns.setdefault(u, []).append(f"{os.path.basename(f)}:{nd.lineno}")
        if "proprietes" in kw and prive_expr(kw["proprietes"]):
            lance_prive.setdefault(u, []).append(f"{os.path.basename(f)}:{nd.lineno}")
inconnues = sorted(n for n in passageres if not any(n == x or (x.endswith("-") and n.startswith(x)) for x in EXCL + PREF + NSP + TELE + PRV)
                   and n not in unites and not n.startswith("ianpf-essai"))
v(not inconnues and len(passageres) >= 10, f"G3 {len(passageres)} unités passagères du code, toutes classées dans la garde", inconnues)
dif = []
for n in sorted(passageres):
    if n in TELE or n in unites: continue
    propre = "rp-box" if any(n == x or (x.endswith("-") and n.startswith(x)) for x in NSP) else ("prive" if n in PRV else "serveur")
    e = effectif(n + ("x" if n.endswith("-") else ""), propre)
    if e != propre: dif.append(f"{n} ({propre} -> {e})")
v(not dif, "G2 unités passagères : espace réseau inchangé par la garde (hors TELECHARGE : " + " ".join(TELE) + ")", dif)
manque = []
for x in NSP:
    b = x.rstrip("-")
    cles = [re.escape(b)] + [r"\{" + k + r"\}" for k, val in consts.items() if val == b] + [k + r"\b[^\n]*netns=True" for k, val in consts.items() if val == b]
    pos = [m.start() for c in cles for m in re.finditer(c, code)]
    for src in fichiers:   # constante PROPRE au fichier (UNITE_OP existe dans deux modules)
        for k in re.findall(r'^(\w+) = "%s"' % re.escape(b), src, re.M):
            pos += [len(code)] if any("NetworkNamespacePath" in src[max(0, q.start() - 900):q.start() + 900]
                                       for q in re.finditer(r"--unit=\{%s\}" % k, src)) else []
    if b in lance_ns: continue   # GARDE-RESTAURATION : appel lu par l'analyseur Python avec netns=True
    if not any(p == len(code) or "NetworkNamespacePath" in code[max(0, p - 900):p + 900] or "netns=True" in code[p:p + 300] for p in pos): manque.append(x)
v(not manque, "G4 unités à espace propre (NS_PROPRE) : NetworkNamespacePath passé par le code", manque)
mal = []
for u in EXCL:
    f = os.path.join(G, u + ".service.d", "90-banc-hors-rp-box.conf")
    t = open(f, encoding="utf-8").read() if os.path.exists(f) else ""
    a = "IPAddressDeny=any" in t and re.search(r"^IPAddressAllow=localhost .*10\.0\.0\.0/8.*fc00::/7", t, re.M)
    if (u in SANS) == bool(a): mal.append(u)
v(not mal and EXCL, "G5 exclues : aucune adresse publique (IPAddressDeny=any, boucle locale et plages privées/documentation), sauf " + " ".join(SANS), mal)
# IA-13BIS : une unité ne va dans TELECHARGE (rp-box d'office) que si le CODE la lance au moins une fois dans
# l'espace de la box (netns=True) ; sinon elle reste dans l'espace du serveur (ianpf-ia-locale-operation : faux
# serveur de fichiers en 127.0.0.1 injoignable depuis rp-box, preuve-ia-locale 4/8)
sans = []
for x in TELE:
    ks = [k for k, val in consts.items() if val == x]
    if not any(re.search(r"lancer_unite\(%s\b[^\n]*netns=\(?[^F)]" % re.escape(k), code) or
               re.search(r"lancer_unite\(%s\b[^\n]*netns=True" % re.escape(k), code) for k in ks): sans.append(x)
v(not sans, "G7 TELECHARGE : chaque unité y est lancée par le code au moins une fois dans l'espace de la box", sans)
for u in ("ianpf-ia-locale-operation", "ianpf-qos-mesure"):
    v(effectif(u, "serveur") == "serveur", f"G8 {u} (lancée sans NetworkNamespacePath) reste dans l'espace du serveur")
# P14B-SYSLOG : toute unité PrivateNetwork=yes reste SANS réseau avec la garde (ianpf-syslog-relais, écrite par
# ianpf_systeme.py, recevait NetworkNamespacePath=rp-box de la drop-in de préfixe, qui l'emporte sur PrivateNetwork)
prives = {}
for m in re.finditer(r"cat > \$UNITS/(ianpf-[\w@.-]+)\.service <<'?(\w+)'?\n(.*?)\n\2\n", inst, re.S):
    if re.search(r"^PrivateNetwork=yes", m.group(3), re.M): prives[m.group(1)] = "install.sh"
for f in glob.glob(os.path.join(S, "etc", "ianpf-*.service")):
    if re.search(r"^PrivateNetwork=yes", open(f, encoding="utf-8").read(), re.M): prives[os.path.basename(f)[:-8]] = "etc/"
for f in glob.glob(os.path.join(S, "agent", "*.py")):
    if ".bak" in f: continue
    src = open(f, encoding="utf-8").read().replace("\r", "")
    for m in re.finditer(r'u\["(ianpf-[\w@.-]+)\.service"\]\s*=\s*f?"""(.*?)"""', src, re.S):   # unités écrites par le code
        if re.search(r"^PrivateNetwork=yes", m.group(2), re.M): prives[m.group(1)] = os.path.basename(f)
    props = {k for k, val in re.findall(r'^(PROPRIETES_\w+)\s*=\s*(\(.*?\))', src, re.M | re.S) if "PrivateNetwork=yes" in val}
    for m in re.finditer(r"lancer_unite\((UNITE_\w+)[^\n]*(?:\n[^\n]*){0,2}?proprietes=(PROPRIETES_\w+)", src):
        if m.group(2) in props and m.group(1) in consts: prives[consts[m.group(1)]] = os.path.basename(f) + " (passagère)"
for u in lance_prive: prives.setdefault(u, "agent (passagère)")
mixtes = [f"{u} (box : {' '.join(lance_ns[u])} ; sans réseau : {' '.join(lance_prive[u])})" for u in sorted(set(lance_ns) & set(lance_prive))]
v(not mixtes and len(lance_ns) >= 5 and lance_prive,
  "G9c aucune unité passagère MIXTE (lancée à la fois dans l'espace de la box et sans réseau sous le même nom)", mixtes)
mal = [f"{u} [{o}] -> {effectif(u.replace('@', '@x'), 'prive')}" for u, o in sorted(prives.items())
       if effectif(u.replace("@", "@x"), "prive") != "prive"]
v(len(prives) >= 3 and "ianpf-syslog-relais" in prives and not mal,
  f"G9 {len(prives)} unités PrivateNetwork=yes ({' '.join(sorted(prives))}) : laissées sans réseau par la garde", mal)
trop = []
for u in PRV:
    f = os.path.join(G, u + ".service.d", "90-banc-hors-rp-box.conf")
    t = open(f, encoding="utf-8").read() if os.path.exists(f) else "(absent)"
    if "IPAddress" in t or not re.search(r"^NetworkNamespacePath=$", t, re.M): trop.append(u)
v(PRV and not trop and all(u in prives for u in PRV),
  "G9b PRIVE : NetworkNamespacePath= vide seul (aucune restriction ajoutée), chaque unité a bien PrivateNetwork=yes", trop)
# GARDE-TOUTES-UNITÉS (10/12/2026) : la garde ne change JAMAIS l'espace réseau voulu par le produit, et ne peut plus
# « oublier » une unité. Les unités ÉCRITES PAR LE CODE (ianpf_systeme.py « u[…] », ianpf_ia_locale.py, ianpf-reseau…)
# sont retrouvées SANS liste : blocs u["<nom>.service"] et chemins « /etc/systemd/system/<nom>.service » du code. Leur
# espace propre se lit dans leur texte : {ns}/nsopt/NetworkNamespacePath -> rp-box, PrivateNetwork=yes -> privé,
# sinon espace du serveur (ianpf-syslog, ianpf-snmpd, ianpf-systeme-appliquer, ianpf-rapport@ étaient déplacées
# dans rp-box par la drop-in de préfixe ; vérifié : ianpf-syslog et ianpf-snmpd portent {nsopt}, donc rp-box voulu ; les
# vraies oubliées étaient ianpf-systeme-appliquer et ianpf-rapport@).
codees, textes_code = {}, {}
for f, src in zip(chemins, fichiers):
    blocs = [(m.group(1), m.group(2)) for m in re.finditer(r'u\["(ianpf-[\w@.-]+)\.(?:service|timer)"\]\s*=\s*f?"""(.*?)"""', src, re.S)]
    nb_unit = src.count("[Unit]")
    # GARDE-RESTAURATION (17/12/2026) : un dossier de compléments « <nom>.service.d/ » (bin/ianpf-desinstaller, qui
    # les retire) n'est pas une unité écrite par ce fichier : son espace réseau est celui de l'unité elle-même
    for nom in sorted(set(re.findall(r"/etc/systemd/system/(ianpf-[\w@.-]+)\.service(?!\.d)", src))):
        blocs.append((nom, src))   # unité écrite par ce fichier : son texte est dans le fichier
    hors_u = nb_unit - sum(b.count("[Unit]") for n, b in blocs if b is not src)
    if hors_u > 0 and not any(b is src for n, b in blocs):   # texte d'unité sans nom retrouvable
        codees.setdefault("__INCONNUE__", []).append(os.path.basename(f))
    for nom, b in blocs:
        if b is not src and not re.search(r'u\["%s\.service"\]\s*=\s*f?"""%s"""' % (re.escape(nom), re.escape(b)), src): continue   # minuterie (même nom)
        if re.search(r"\{ns\}|\{nsopt\}|^NetworkNamespacePath=", b, re.M): pr = "rp-box"
        elif re.search(r"^PrivateNetwork=yes", b, re.M): pr = "prive"
        else: pr = "serveur"
        codees[nom], textes_code[nom] = pr, b
inconnus = codees.pop("__INCONNUE__", [])
v(not inconnus, "G0 tout texte d'unité « [Unit] » du code est rattaché à un nom d'unité (aucune unité invisible pour l'essai)", inconnus)
dif = [f"{u} ({pr} -> {effectif(u.replace('@', '@x'), pr)})" for u, pr in sorted(codees.items())
       if effectif(u.replace("@", "@x"), pr) != pr]
v(len(codees) >= 8 and not dif, f"G1c {len(codees)} unités écrites par le code ({' '.join(sorted(codees))}) : espace réseau inchangé par la garde", dif)

def restreinte(u):
    """vrai si une drop-in de la garde applicable à u pose IPAddressDeny=any + IPAddressAllow"""
    dossiers = [u + ".service.d"] + ([u.split("@")[0] + "@.service.d"] if "@" in u else [])
    p_ = u.split("-"); dossiers += ["-".join(p_[:i]) + "-.service.d" for i in range(1, len(p_))]
    txt = "".join(open(f, encoding="utf-8").read() for d in dossiers for f in glob.glob(os.path.join(G, d, "*.conf")))
    return "IPAddressDeny=any" in txt and "IPAddressAllow=" in txt

blocs_inst = {m.group(1): m.group(3) for m in re.finditer(r"cat > \$UNITS/(ianpf-[\w@.-]+)\.service <<'?(\w+)'?\n(.*?)\n\2\n", inst, re.S)}
def propre_deny(u):
    b = blocs_inst.get(u) or textes_code.get(u) or ""
    if not b and os.path.exists(os.path.join(S, "etc", u + ".service")): b = open(os.path.join(S, "etc", u + ".service"), encoding="utf-8").read()
    return bool(re.search(r"^IPAddressDeny=any", b, re.M))

INFRA = {"ianpf-banc", "ianpf-banc-machines"}   # l'infrastructure du banc (crée rp-box, sert le faux Internet)
toutes = dict(unites); toutes.update(codees)
for n in passageres:
    if n not in toutes and n not in TELE:
        toutes[n] = "rp-box" if any(n == x or (x.endswith("-") and n.startswith(x)) for x in NSP) else "serveur"
for u, o in prives.items(): toutes[u] = "prive"
libres = []
for u, pr in sorted(toutes.items()):
    e = effectif(u.replace("@", "@x") + ("x" if u.endswith("-") else ""), pr)
    if e != "serveur" or u in INFRA: continue
    if not (restreinte(u.replace("@", "@x") + ("x" if u.endswith("-") else "")) or propre_deny(u)):
        libres.append(u)
v(len(toutes) >= 60 and not libres, f"G5b {len(toutes)} unités (install.sh, etc/, code, passagères) : toute unité de l'espace du serveur "
  "est restreinte (garde ou IPAddressDeny=any du produit), sauf l'infrastructure du banc", libres)
hors = [u for u, pr in sorted(toutes.items()) if effectif(u.replace("@", "@x") + ("x" if u.endswith("-") else ""), pr) == "rp-box"
        and pr != "rp-box" and u not in TELE]
v(not hors, "G7b rp-box SEULEMENT pour les unités que le produit y met ($NSOPT, {ns}, netns=True) ou qui téléchargent (TELECHARGE)", hors)
print(f"ok={ok} ko={ko}")
sys.exit(1 if ko else 0)
PY
done
GP_RACINE=$G GP_NETNS=rp-box GP_SYSTEMCTL=$T/sc GP_POSEE=$T/posee bash "$ICI/garde-preventive.sh" retirer > /dev/null
if [ -z "$(find "$G" -name '*-banc-*')" ]; then echo "OK    G6 retrait : plus rien de posé"; else echo "ECHEC G6 retrait"; r=1; fi
# G10 P14B-FRESHCLAM : clamav-freshclam arrêté et désactivé à la pose ; s'il reste actif, la pose ÉCHOUE
if grep -qx 'disable --now clamav-freshclam.service' "$T/appels"; then echo "OK    G10 pose : clamav-freshclam arrêté et désactivé (inactif pendant la batterie)"; else echo "ECHEC G10 clamav-freshclam non arrêté à la pose"; r=1; fi
touch "$T/actif"; mkdir -p "$T/g10"; GP_RACINE=$T/g10 GP_NETNS=rp-box GP_SYSTEMCTL=$T/sc GP_POSEE=$T/posee10 bash "$ICI/garde-preventive.sh" poser > /dev/null 2>&1; c=$?; rm -f "$T/actif"
if [ $c != 0 ]; then echo "OK    G10b clamav-freshclam encore actif après l'arrêt : pose en ÉCHEC (rc=$c)"; else echo "ECHEC G10b pose réussie avec clamav-freshclam actif"; r=1; fi
exit $r
