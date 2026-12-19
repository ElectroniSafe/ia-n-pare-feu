#!/usr/bin/env python3
# IA-N Pare-feu — unité de PREUVE du nettoyeur de boîtes mail, DÉRIVÉE de l'unité installée (P14B-COURRIER, 10/12/2026).
#   python3 -I banc/courrier-unite-preuve.py <unité de production> <nom de la preuve> <dossier d'état> "<VAR=val …>"
# Écrit l'unité sur la sortie standard. Même durcissement que la production PAR CONSTRUCTION (groupes, chemins
# inaccessibles, appels système, Type=notify + chien de garde, identifiants…). Seuls changent : la description, les
# dossiers d'état et d'exécution (jamais ceux de la production), l'environnement propre à la preuve, la section
# [Install] (une preuve ne démarre jamais seule). Refus (code 1) si l'unité de production manque l'essentiel.
# Licence : GPL-3.0-or-later
import re, sys

ESSENTIEL = ("User=ianpf-courrier", "ExecStart=", "SupplementaryGroups=", "LoadCredential=courrier-cle:")


def deriver(texte, nom, etat, env):
    if not re.fullmatch(r"ianpf-courrier-[a-z0-9-]{1,40}", nom) or not etat.startswith("/var/lib/" + nom):
        raise ValueError("nom ou dossier d'état refusé")
    manque = [e for e in ESSENTIEL if not re.search(r"(?m)^" + re.escape(e), texte)]
    if manque:
        raise ValueError("unité de production incomplète : " + ", ".join(manque))
    out, section = [], ""
    for l in texte.splitlines():
        s = l.strip()
        if s.startswith("[") and s.endswith("]"):
            section = s
            if s == "[Install]":
                continue
        if section == "[Install]" or s.startswith("#") or s.startswith("CPUAccounting="):
            continue
        if s.startswith("Description="):
            l = "Description=IA-N Pare-feu - nettoyeur de boites mail (PREUVE banc, derivee de l'unite installee)"
        elif s.startswith("StateDirectory="):
            l = "StateDirectory=" + nom
        elif s.startswith("RuntimeDirectory="):
            l = "RuntimeDirectory=" + nom
        else:
            l = l.replace("/var/lib/ianpf-courrier", etat).replace("/run/ianpf-courrier/", f"/run/{nom}/")
        out.append(l)
        if s == "[Service]":
            out.append("Environment=" + env)
            out.append(f"Environment=IANPF_CONF=/run/{nom}/conf")
    r = "\n".join(out) + "\n"
    if re.search(r"(?m)^(StateDirectory|RuntimeDirectory)=ianpf-courrier$", r) or "/var/lib/ianpf-courrier/" in r.replace(etat, ""):
        raise ValueError("dossier de production encore présent")
    return r


if __name__ == "__main__":
    if len(sys.argv) != 5:
        print(__doc__ or "usage", file=sys.stderr)
        sys.exit(2)
    try:
        sys.stdout.write(deriver(open(sys.argv[1], encoding="utf-8").read(), sys.argv[2], sys.argv[3], sys.argv[4]))
    except (OSError, ValueError) as e:
        print("refusé :", e, file=sys.stderr)
        sys.exit(1)
