#!/usr/bin/env python3
# IA-N Pare-feu — essai de bout en bout des statistiques vers le VRAI portail (données d'essai,
# remises à zéro par l'équipe du portail ensuite). Passe par le code d'envoi réel (ianpf_stats),
# avec deux identifiants d'essai neufs : un « gratuit », un « payant ». Rien d'autre n'est envoyé.
# Licence : GPL-3.0-or-later
import json, os, sys, tempfile
sys.path.insert(0, "/opt/ianpf/agent")
import ianpf_stats as S

URL = "https://portail.electronisafe.cloud/api/ianpf/stats/v1"
S.adresse = lambda: URL
S.C.lire_conf = (lambda f: (lambda: {**f(), "STATS_ANONYMES": "oui", "STATS_CHOIX": "2026-12-09T00:00:00"}))(S.C.lire_conf)
for offre in ("gratuit", "payant"):
    d = tempfile.mkdtemp()
    S.ETAT = os.path.join(d, "stats.json")          # identifiant neuf, propre à l'essai
    S.JOURNAL = os.path.join(d, "envoyes.jsonl")
    S.offre = (lambda o: (lambda: o))(offre)
    res = [f"{ev}={S.envoyer(ev)}" for ev in ("installation", "actif", "maj", "desinstallation")]
    envoyes = [json.loads(l) for l in open(S.JOURNAL)]
    print(offre, envoyes[0]["corps"]["id"], " ".join(res))
    print("  exemple envoyé :", json.dumps(envoyes[1]["corps"], ensure_ascii=False))
