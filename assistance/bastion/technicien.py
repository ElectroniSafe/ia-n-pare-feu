#!/usr/bin/env python3
# Outil des techniciens ElectroniSafe pour le bastion d'assistance (référence). Ligne de commande, sans navigateur :
# aucune donnée venue d'un client n'est jamais interprétée (ni HTML, ni séquence de terminal : caractères de
# contrôle remplacés avant affichage).
#   technicien.py --url https://127.0.0.1:9443 --ac ac-serveur.crt [--jeton-fichier F] connexion --id t-01
#       (mot de passe : variable IANPF_TECH_MDP ou saisie masquée ; code : IANPF_TECH_CODE ou saisie)
#   technicien.py ... sessions
#   technicien.py ... demander <session> <action> [cle=valeur ...]
#   technicien.py ... resultats <session> [--brut]
#   technicien.py ... terminer <session>
#   technicien.py ... deconnexion
# Licence : GPL-3.0-or-later
import argparse, getpass, http.client, json, os, re, ssl, sys
from urllib.parse import urlsplit

CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f‪-‮⁦-⁩]")


def sur(v):
    """Rend affichable SANS interprétation : caractères de contrôle (ESC, BEL…) et inversions bidirectionnelles
    remplacés par leur code visible."""
    if isinstance(v, str):
        return CTRL.sub(lambda m: "\\x{%02x}" % ord(m.group(0)), v)
    if isinstance(v, dict):
        return {sur(k): sur(x) for k, x in v.items()}
    if isinstance(v, list):
        return [sur(x) for x in v]
    return v


def appeler(a, methode, chemin, corps=None, jeton=None):
    u = urlsplit(a.url)
    ctx = ssl.create_default_context(cafile=a.ac)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    h = http.client.HTTPSConnection(u.hostname, u.port or 443, context=ctx, timeout=30)
    ent = {"Content-Type": "application/json"}
    if jeton:
        ent["Authorization"] = "Bearer " + jeton
    h.request(methode, chemin, body=json.dumps(corps).encode() if corps is not None else None, headers=ent)
    r = h.getresponse()
    brut = r.read(32 * 1024 * 1024)
    return r.status, dict(r.getheaders()), brut


def principal():
    p = argparse.ArgumentParser()
    p.add_argument("--url", required=True)
    p.add_argument("--ac", required=True)
    p.add_argument("--jeton-fichier", default=os.path.expanduser("~/.ianpf-technicien-jeton"))
    sp = p.add_subparsers(dest="cmd", required=True)
    x = sp.add_parser("connexion"); x.add_argument("--id", required=True)
    sp.add_parser("sessions"); sp.add_parser("deconnexion")
    x = sp.add_parser("demander"); x.add_argument("session"); x.add_argument("action"); x.add_argument("params", nargs="*")
    x = sp.add_parser("resultats"); x.add_argument("session"); x.add_argument("--brut", action="store_true")
    x = sp.add_parser("terminer"); x.add_argument("session")
    a = p.parse_args()
    if a.cmd == "connexion":
        mdp = os.environ.get("IANPF_TECH_MDP") or getpass.getpass("mot de passe : ")
        code = os.environ.get("IANPF_TECH_CODE") or input("code à 6 chiffres : ").strip()
        st, _e, brut = appeler(a, "POST", "/admin/connexion", {"utilisateur": a.id, "mdp": mdp, "code": code})
        v = json.loads(brut or b"{}")
        if st != 200:
            print(json.dumps(sur(v)), file=sys.stderr)
            return 1
        fd = os.open(a.jeton_fichier, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(v["jeton"])
        print("connecté")
        return 0
    jeton = open(a.jeton_fichier).read().strip()
    if a.cmd == "sessions":
        st, e, brut = appeler(a, "GET", "/admin/sessions", jeton=jeton)
    elif a.cmd == "deconnexion":
        st, e, brut = appeler(a, "POST", "/admin/deconnexion", {}, jeton)
    elif a.cmd == "demander":
        prm = dict(x.split("=", 1) for x in a.params if "=" in x)
        st, e, brut = appeler(a, "POST", "/admin/demande", {"session": a.session, "action": a.action, "p": prm}, jeton)
    elif a.cmd == "resultats":
        st, e, brut = appeler(a, "POST", "/admin/resultats", {"session": a.session}, jeton)
        if a.brut:   # octets EXACTS reçus du bastion (preuves : rien n'y est interprétable comme HTML)
            sys.stdout.buffer.write(brut)
            return 0 if st == 200 else 1
    else:
        st, e, brut = appeler(a, "POST", "/admin/terminer", {"session": a.session}, jeton)
    try:
        v = json.loads(brut or b"{}")
    except ValueError:
        v = {"erreur": "reponse_illisible"}
    print(json.dumps(sur(v), ensure_ascii=False, indent=1))
    return 0 if st == 200 else 1


if __name__ == "__main__":
    sys.exit(principal())
