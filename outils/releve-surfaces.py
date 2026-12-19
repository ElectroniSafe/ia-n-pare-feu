#!/usr/bin/env python3
# IA-N Pare-feu — relevé AUTOMATIQUE des surfaces depuis le code (aucune liste tenue à la main) :
#   routes de l'interface d'administration (ui/ianpf_ui.py + ui/modules/*.py), du portail VPN, du récepteur
#   des postes Windows ; actions du service root à liste fermée (agent/ianpf_action.py ACTIONS + VPN) avec
#   leur condition « sensible » (code d'élévation) recopiée du code.
# Lecture seule, par analyse syntaxique (ast) : rien n'est importé ni exécuté. Sortie : Markdown sur stdout.
# Usage : python3 outils/releve-surfaces.py > releve.md
# Licence : GPL-3.0-or-later
import ast
import glob
import os
import re
import sys

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def lire(rel):
    with open(os.path.join(RACINE, rel), encoding="utf-8") as f:
        return f.read()


def seg(src, noeud):
    return ast.get_source_segment(src, noeud) or ""


APPEL = re.compile(r"\b(\w+)\(")
SESSION = r"\bsession_ou_redir\("          # portail VPN : seul contrôle qui EXIGE une session
CSRF = r"\bcsrf_ok\("


def interieur(source):
    """Corps d'une fonction sans sa ligne « def » (sinon son propre nom compterait comme un appel)."""
    return source.split("\n", 1)[1] if "\n" in source else ""


def routes_fastapi(rel):
    """[(méthode, chemin, fonction, rôle, csrf, actions root, ligne)] pour chaque @app.get/post/… du fichier."""
    src = lire(rel)
    out = []
    arbre = ast.parse(src)
    # fonctions locales (y compris imbriquées) : une route passe souvent par un auxiliaire (entree, debut,
    # formulaire_ok, session_ou_redir…) ; on suit ces appels jusqu'au contrôle réel (point fixe)
    defs = {}
    if rel.startswith("ui/modules/"):   # les modules appellent les auxiliaires de ui/ianpf_ui.py (o.exiger, o.csrf_ok…)
        base = lire("ui/ianpf_ui.py")
        defs = {f.name: interieur(seg(base, f)) for f in ast.walk(ast.parse(base)) if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))}
    defs.update({f.name: interieur(seg(src, f)) for f in ast.walk(arbre) if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))})

    def ferme(motif):
        vrai = {k for k, v in defs.items() if re.search(motif, v)}
        while True:
            neuf = {k for k, v in defs.items() if k not in vrai and any(c in vrai for c in APPEL.findall(v))}
            if not neuf:
                return vrai
            vrai |= neuf
    admin, sess, csrf_f = ferme(r"\bexiger\("), ferme(SESSION), ferme(CSRF)

    def atteint(corps, ens):
        return any(c in ens for c in APPEL.findall(corps))
    for n in ast.walk(arbre):
        if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for d in n.decorator_list:
            if not (isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in ("get", "post", "put", "delete", "api_route")
                    and isinstance(d.func.value, ast.Name) and d.func.value.id == "app" and d.args
                    and isinstance(d.args[0], ast.Constant)):
                continue
            corps = interieur(seg(src, n))
            if re.search(r"\bexiger\(", corps) or atteint(corps, admin):
                role = "administrateur (session)"
            elif re.search(SESSION, corps) or atteint(corps, sess):
                role = "utilisateur VPN (session ; étape « 2fa » / « mot de passe » selon la page)"
            else:
                role = "**aucun**"
            csrf = "oui" if re.search(CSRF, corps) or atteint(corps, csrf_f) else "—"
            acts = sorted(set(re.findall(r"action(?:_sensible)?\((?:[^()\"]*?,\s*)*?\"([a-z_]+)\"", corps))
                          | set(re.findall(r"appeler\((?:[^()\"]*?,\s*)*?\"([a-z_]+)\"", corps)))
            out.append((d.func.attr.upper(), d.args[0].value, n.name, role, csrf, ", ".join(f"`{a}`" for a in acts), n.lineno))
    return out


def actions_root():
    src = lire("agent/ianpf_action.py")
    arbre = ast.parse(src)
    actions, sensibles = {}, {}
    for n in arbre.body:
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
            nom = n.targets[0].id
            if nom == "ACTIONS" and isinstance(n.value, ast.Dict):
                for k, v in zip(n.value.keys, n.value.values):
                    actions[k.value] = seg(src, v)
            if nom == "SENSIBLES" and isinstance(n.value, ast.Dict):
                for k, v in zip(n.value.keys, n.value.values):
                    sensibles[k.value] = seg(src, v)
    vsrc = lire("agent/ianpf_vpn.py")
    for n in ast.parse(vsrc).body:
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
            if n.targets[0].id == "ACTIONS_ADMIN_BRUTES" and isinstance(n.value, ast.Dict):
                for k, v in zip(n.value.keys, n.value.values):
                    actions[k.value] = "ianpf_vpn." + seg(vsrc, v)
            if n.targets[0].id == "SENSIBLES_ADMIN" and isinstance(n.value, ast.Dict):
                for k, v in zip(n.value.keys, n.value.values):
                    sensibles[k.value] = seg(vsrc, v)
    return actions, sensibles


def chemins_postes():
    src = lire("agent/ianpf_postes.py")
    return sorted(set(re.findall(r"\"(/v1/[a-z_]+)\"", src)))


def tableau_routes(titre, fichiers):
    print(f"#### {titre}\n")
    print("| Méthode | Route | Rôle requis | CSRF | Actions root appelées | Source |")
    print("|---|---|---|---|---|---|")
    n = 0
    for rel in fichiers:
        for m, chemin, fn, role, csrf, acts, ligne in sorted(routes_fastapi(rel), key=lambda x: (x[1], x[0])):
            print(f"| {m} | `{chemin}` | {role} | {csrf} | {acts} | `{rel}:{ligne}` ({fn}) |")
            n += 1
    print(f"\n{n} routes.\n")
    return n


def main():
    ui = ["ui/ianpf_ui.py"] + sorted(p.replace(os.sep, "/")[len(RACINE) + 1:] for p in glob.glob(os.path.join(RACINE, "ui", "modules", "*.py")))
    print("### Relevé automatique (`outils/releve-surfaces.py`)\n")
    print("Généré depuis le code par analyse syntaxique ; à régénérer à chaque gel. « Rôle requis » : "
          "`administrateur (session)` = la fonction appelle `exiger()` (sinon redirection vers `/connexion` ou "
          "`/installation`), directement ou par un auxiliaire local suivi jusqu'à ce contrôle ; portail VPN : "
          "`session_ou_redir()` ; **aucun** = accessible sans connexion (connexion, mise en service, préférences, "
          "fichiers statiques, redirections : à vérifier en priorité). L'interface n'a qu'un rôle : le compte "
          "administrateur du client (`admin.json`), plus l'élévation par code pour les actions sensibles (colonne "
          "« Sensible » des actions). « CSRF » = `csrf_ok()` appelé directement ou par un auxiliaire. "
          "« Actions root » = noms littéraux passés à `action()` / `action_sensible()` / `appeler()` dans la "
          "fonction elle-même (une action passée par un auxiliaire générique n'est pas listée).\n")
    tableau_routes("Interface d'administration (`ianpf-ui`, HTTPS 8443)", [r for r in ui if os.path.isfile(os.path.join(RACINE, r))])
    tableau_routes("Portail VPN des utilisateurs (`ianpf-vpnp`, HTTPS 8445)", ["ui/portail_vpn/portail_vpn.py"])
    print("#### Récepteur des postes Windows (`ianpf-postes-recepteur`, HTTPS 8444)\n")
    print("POST seulement (GET refusé) : " + ", ".join(f"`{c}`" for c in chemins_postes()) + " — source `agent/ianpf_postes.py`.\n")
    actions, sensibles = actions_root()
    print("#### Service root `ianpf-action` : liste fermée\n")
    print(f"{len(actions)} actions (dont `elever`). « Sensible » = condition recopiée de `SENSIBLES` "
          "(`None` = toujours ; absente = jamais, sauf plafond propre à l'action).\n")
    print("| Action | Fonction | Sensible (code d'élévation) |")
    print("|---|---|---|")
    for a in sorted(actions):
        s = sensibles.get(a, "—")
        s = "toujours" if s == "None" else s.replace("|", "\\|").replace("\n", " ")
        s = re.sub(r"\s+", " ", s)
        print(f"| `{a}` | `{actions[a]}` | `{s}` |" if s not in ("—", "toujours") else f"| `{a}` | `{actions[a]}` | {s} |")
    print()


if __name__ == "__main__":
    sys.exit(main())
