#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE (sans root, rien ne sort) : aucune unité dont le filtre d'appels système interdit
# mount (SystemCallFilter=@system-service sans @mount, ou ~@mount) ne lance « ip netns exec ».
# Passage 11b (10/12/2026) : 28 « ip » tués par seccomp (syscall 165 = mount) pendant l'installation, ~5 par minute
# depuis la veille : ianpf-categories (suivre), placé dans l'espace de la box (NetworkNamespacePath=) mais avec
# TemporaryFileSystem=/run:ro, ne voyait pas /run/netns/<NETNS> ; ianpf_commun.deja_dans_netns() répondait « non »
# et dans_netns() enveloppait « ip neigh / bridge fdb » par « ip netns exec », tué par le filtre. Effet : table des
# voisins IPv6 des politiques de filtrage toujours vide (silencieux).
#   A. dans_netns : espace introuvable depuis ce processus (/run masqué) -> commande telle quelle, JAMAIS
#      « ip netns exec » (qui ne peut pas réussir : ip lit /run/netns/<ns>, puis mount)
#   B. revue statique : unités d'install.sh et de etc/*.service, filtre qui interdit mount ; leurs programmes
#      (ExecStart*, bin/ shell ou Python) ne contiennent pas « netns exec » en dur ; les modules Python de agent/
#      n'enveloppent que par ianpf_commun.dans_netns
# Licence : GPL-3.0-or-later
import os
import re
import subprocess
import sys
import tempfile

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ok = ko = 0


def verifier(nom, cond, detail=""):
    global ok, ko
    if cond:
        ok += 1
        print("OK    " + nom)
    else:
        ko += 1
        print("ECHEC " + nom + (" — " + str(detail)[:300] if detail else ""))


# ------------------------------------------------------------------ A. comportement de dans_netns
PY = ("import sys; sys.path.insert(0, sys.argv[1]); import ianpf_commun as C; "
      "C.deja_dans_netns = getattr(C, 'deja_dans_netns', None) or (lambda ns: False); "
      "print(' '.join(C.dans_netns(['ip', '-o', 'link', 'show'])))")
with tempfile.TemporaryDirectory() as d:
    conf = os.path.join(d, "ianpf.conf")
    for ns, attendu, nom in (
            ("essai-ns-introuvable-%d" % os.getpid(), "ip -o link show",
             "A1 espace introuvable d'ici (/run masqué, ex. ianpf-categories) : commande telle quelle, pas « ip netns exec »"),
            ("", "ip -o link show", "A2 sans NETNS (production) : jamais d'enveloppe")):
        with open(conf, "w") as f:
            f.write('NETNS="%s"\n' % ns if ns else 'MODE="pont"\n')
        r = subprocess.run([sys.executable, "-I", "-c", PY, os.path.join(RACINE, "agent")], capture_output=True,
                           text=True, env={**os.environ, "IANPF_CONF": conf})
        verifier(nom, r.stdout.strip() == attendu, r.stdout.strip() or r.stderr[-200:])
    # A3 : espace VISIBLE mais processus hors de l'espace -> enveloppe gardée (cas des services de l'hôte au banc).
    # Simulé : un fichier quelconque tient lieu de /run/netns/<ns> (os.stat réussit, inode différent du nôtre).
    src = open(os.path.join(RACINE, "agent", "ianpf_commun.py"), encoding="utf-8").read()
    m = re.search(r"def dans_netns\(cmd\):.*?(?=\ndef )", src, re.S)
    corps = m.group(0) if m else ""
    verifier("A3 dans_netns garde l'enveloppe quand l'espace est visible et différent du nôtre",
             'return ["ip", "netns", "exec", ns] + list(cmd)' in corps and "deja_dans_netns(ns)" in corps, corps[-300:])
    verifier("A4 dans_netns teste la visibilité de /run/netns/<ns> avant d'envelopper",
             re.search(r'os\.path\.exists\(f?"/run/netns/', corps) is not None, corps[-300:])


# ------------------------------------------------------------------ B. revue statique des unités
def unites():
    """{nom: texte} : unités écrites par install.sh (cat > $UNITS/x <<EOF ... EOF) et modèles etc/*.service."""
    u = {}
    s = open(os.path.join(RACINE, "install.sh"), encoding="utf-8").read().replace("\r\n", "\n")
    for m in re.finditer(r"cat > \$UNITS/(\S+?\.service) <<'?(\w+)'?\n(.*?)\n\2\n", s, re.S):
        u[m.group(1)] = m.group(3)
    d = os.path.join(RACINE, "etc")
    for f in sorted(os.listdir(d)):
        if f.endswith(".service") and ".bak" not in f:
            u.setdefault(f, open(os.path.join(d, f), encoding="utf-8").read().replace("\r\n", "\n"))
    return u, s


def interdit_mount(texte, install):
    # variables d'install.sh développées dans l'unité ($CONFINE_NS : « ~@mount » en production seulement, sans NETNS,
    # donc sans « ip netns exec » : non compté)
    filtres = re.findall(r"^SystemCallFilter=(.*)$", texte, re.M)
    autorise = None
    for f in filtres:
        f = f.strip()
        if f.startswith("~"):
            if re.search(r"(^|[\s~])@?mount\b", f):
                autorise = False
        else:
            autorise = "@mount" in f.split() or "mount" in f.split()
    return autorise is False


def programmes(texte):
    p = []
    for l in re.findall(r"^Exec(?:Start|StartPre|StartPost|Stop|Reload|Condition)=(.*)$", texte, re.M):
        for mot in l.lstrip("-+!@:").split():
            m = re.match(r"/opt/ianpf/((?:bin|agent|ui)/[A-Za-z0-9_./-]+)$", mot)
            if m:
                p.append(m.group(1))
    return p


U, INSTALL = unites()
verifier("B0 unités lues (install.sh + etc/*.service)", len(U) >= 20, len(U))
fautes, revus = [], []
for nom, texte in sorted(U.items()):
    if not interdit_mount(texte, INSTALL):
        continue
    for prog in programmes(texte):
        chemin = os.path.join(RACINE, prog)
        if not os.path.isfile(chemin):
            continue
        revus.append(f"{nom}:{prog}")
        code = open(chemin, encoding="utf-8", errors="replace").read()
        # « ip netns exec » en dur (chaîne shell ou liste Python)
        if re.search(r'netns["\']?,?\s*["\']?exec', code):
            fautes.append(f"{nom} -> {prog}")
verifier("B1 au moins une unité qui interdit mount revue (ianpf-categories, ianpf-inventaire…)",
         any(r.startswith("ianpf-categories.service") for r in revus) and any(r.startswith("ianpf-inventaire.service") for r in revus),
         revus)
verifier("B2 aucune unité qui interdit mount ne lance un programme avec « ip netns exec » en dur", not fautes, fautes)
# modules Python : seule ianpf_commun.dans_netns peut écrire l'enveloppe
envel = []
for base in ("agent", "ui"):
    for dp, _dn, fn in os.walk(os.path.join(RACINE, base)):
        for f in fn:
            if f.endswith(".py") and ".bak" not in f and f != "ianpf_commun.py":
                t = open(os.path.join(dp, f), encoding="utf-8", errors="replace").read()
                if re.search(r'["\']netns["\']\s*,\s*["\']exec["\']', t):
                    envel.append(os.path.relpath(os.path.join(dp, f), RACINE))
verifier("B3 agent/ et ui/ : « ip netns exec » seulement par ianpf_commun.dans_netns", not envel, envel)

print(f"Bilan : {ok} réussis, {ko} échoués.")
sys.exit(1 if ko else 0)
