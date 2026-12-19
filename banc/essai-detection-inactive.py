#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE (sans root, sans réseau, sans Suricata) : Suricata ne devient JAMAIS aveugle en
# silence (passage 10 du 09/12/2026 : règles ET illisibles après la mise à jour du paquet suricata du PPA, 5 règles
# maison chargées, 0 alerte sur D1-D4, aucune erreur).
#   A. Jeu de RÉFÉRENCE embarqué (regles/reference-et-open.rules) : licence BSD d'ET seulement (sids 2000000-2799999,
#      hors règles de décodage 2200000-2299999), sids des preuves présents, classifications toutes définies.
#   B. Configuration : règles lues dans NOTRE dossier (/var/lib/ianpf/suricata-regles), plus dans /var/lib/suricata ;
#      fichiers de classification / références / seuils aussi ; « socle » avant la mise à jour et à chaque démarrage.
#   C. Garde « Détection d'intrusion inactive » (agent/ianpf_suricata_garde.py) : 0 règle, moins que les règles maison,
#      aucun paquet vu 10 min alors que des paquets sont confiés, statistiques figées -> alerte ; réseau calme,
#      redémarrage de Suricata -> rien. Câblage dans ianpf-inspection-garde (alerte critique), textes présents.
# Code de sortie 0 = tout passe.
# Licence : GPL-3.0-or-later
import json, os, re, sys, tempfile, time

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.dirname(ICI)
TMP = tempfile.mkdtemp(prefix="ianpf-detection-")
OK = [0, 0]


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK   " if cond else "ECHEC"), nom, ("— " + str(detail)[:300]) if detail and not cond else "", flush=True)


def lire(rel):
    return open(os.path.join(RACINE, rel), encoding="utf-8").read().replace("\r\n", "\n")


# ------------------------------------------------------------------ A. jeu de référence
ref = lire("regles/reference-et-open.rules")
regles = [l for l in ref.splitlines() if re.match(r"^(alert|drop|reject|pass)\s", l)]
sids = [int(m.group(1)) for l in regles for m in [re.search(r"[; (]sid: ?(\d+);", l)] if m]
verifier("A : jeu de référence non vide (> 1000 règles actives)", len(regles) > 1000, len(regles))
verifier("A : chaque règle a un sid", len(sids) == len(regles), (len(sids), len(regles)))
hors = [s for s in sids if not (2000000 <= s <= 2799999) or 2200000 <= s <= 2299999]
verifier("A : licence BSD d'ET seulement (sids 2000000-2799999, aucun GPLv2, aucune règle de décodage)", not hors, hors[:5])
verifier("A : sids des preuves présents (2100498 D1/D2, 2060842 D3)", 2100498 in sids and 2060842 in sids)
lic = lire("regles/LICENCE-ET-OPEN.txt")
verifier("A : licence jointe (copyright Emerging Threats, texte BSD) et mentionnée en tête du jeu",
         "Copyright (c) 2003-2026, Emerging Threats" in lic and "Redistribution and use" in lic
         and "LICENCE-ET-OPEN.txt" in ref[:2000])
classes = set(re.findall(r"^config classification:\s*([^,\s]+)", lire("regles/classification.config"), re.M))
utilises = set(re.findall(r"classtype:\s*([^;\s]+);", ref + lire("regles/ianpf.rules")))
verifier("A : toutes les classifications utilisées (référence + maison) sont définies", utilises <= classes,
         sorted(utilises - classes)[:5])
verifier("A : règle maison 9900030 (attaque web d'essai) livrée", "sid:9900030;" in lire("regles/ianpf.rules"))

# ------------------------------------------------------------------ B. configuration et installation
conf = lire("bin/ianpf-suricata-conf")
i = conf.find('REGLES_DIR = ')
bloc = conf[i:conf.find('# --- Débit')] if i >= 0 else ""
verifier("B : règles lues dans notre dossier /var/lib/ianpf/suricata-regles (plus /var/lib/suricata, refermé par le paquet)",
         '"/var/lib/ianpf/suricata-regles"' in bloc and '"/var/lib/suricata/rules' not in conf)
verifier("B : classification, références et seuils lus dans ce dossier (plus /etc/suricata en 750)",
         all(f'c["{k}"] = os.path.join(REGLES_DIR' in bloc for k in ("classification-file", "reference-config-file", "threshold-file")))
verifier("B : 3 fichiers de règles (jeu ET ou référence, maison, IA) — R1 de preuve-contournement inchangé",
         bloc.count('os.path.join(REGLES_DIR, "suricata.rules"), "/etc/ianpf/regles/ianpf.rules"') == 1
         and '"/etc/ianpf/regles/ia-validees.rules"' in bloc)
ins = lire("install.sh")
# LISTES (passage 13, 10/12/2026) : la mise à jour ET Open n'est plus lancée directement par install.sh (elle partait de
# l'espace réseau du serveur) ; elle se fait dans l'unité ianpf-listes (espace réseau de la box), lancée explicitement
# en fin d'installation chez un client. Le socle (référence) reste posé par install.sh, AVANT ce lancement.
i_socle = ins.find("/opt/ianpf/bin/ianpf-signatures socle 2>/dev/null")
i_maj = ins.find("systemctl start --no-block ianpf-listes.service")
verifier("B : install.sh pose le socle (référence) AVANT la mise à jour ET Open (unité ianpf-listes)",
         0 < i_socle < i_maj and "\n/opt/ianpf/bin/ianpf-signatures suricata" not in ins
         and "ExecStart=/bin/sh -c '/opt/ianpf/bin/ianpf-signatures suricata" in ins, (i_socle, i_maj))
verifier("B : le socle est aussi rejoué à chaque démarrage de Suricata (ExecStartPre)",
         "ExecStartPre=-+/opt/ianpf/bin/ianpf-signatures socle" in ins)
verifier("B : plus aucun fichier de règles VIDE créé à la place des règles absentes",
         ": > /var/lib/suricata/rules/suricata.rules" not in ins)
sig = lire("bin/ianpf-signatures")
verifier("B : suricata-update écrit dans un dossier TEMPORAIRE (-o), jeu posé seulement s'il contient assez de règles ET",
         "suricata-update -q --no-reload -o \"$NOUV\"" in sig and '[ "$et" -ge "$MIN_ET" ]' in sig)

# ------------------------------------------------------------------ C. garde « Détection d'intrusion inactive »
sys.path.insert(0, os.path.join(RACINE, "agent"))
import ianpf_suricata_garde as G  # noqa: E402


def st(regles=5000, pkts=100):
    return {"detect": {"engines": [{"id": 0, "rules_loaded": regles, "rules_failed": 0}]}, "decoder": {"pkts": pkts}}


t0 = 1_800_000_000
e, a = G.evaluer(t0, st(), 10, {}, t0, maison=5)
verifier("C : normal (5000 règles, paquets vus) -> aucune alerte", a == [], a)
e, a = G.evaluer(t0, st(regles=0), 10, {}, t0, maison=5)
verifier("C : 0 règle chargée -> alerte « regles »", [x["cause"] for x in a] == ["regles"], a)
e, a = G.evaluer(t0, st(regles=5), 10, {}, t0, maison=5)
verifier("C : les 5 règles maison SEULES (passage 10 : base ET illisible) -> alerte « regles »", [x["cause"] for x in a] == ["regles"], a)
etat, _ = G.evaluer(t0, st(pkts=100), 1000, {}, t0, maison=5)
etat, a1 = G.evaluer(t0 + 300, st(pkts=100), 5000, etat, t0 + 300, maison=5)
etat, a2 = G.evaluer(t0 + 600, st(pkts=100), 9000, etat, t0 + 600, maison=5)
verifier("C : paquets CONFIÉS mais aucun vu depuis 10 min -> alerte « paquets » (pas avant 10 min)",
         a1 == [] and [x["cause"] for x in a2] == ["paquets"] and a2[0]["confies"] == 8000, (a1, a2))
etat, _ = G.evaluer(t0, st(pkts=100), 1000, {}, t0, maison=5)
etat, a = G.evaluer(t0 + 900, st(pkts=100), 1000, etat, t0 + 900, maison=5)
verifier("C : réseau calme (rien confié aux files) -> aucune alerte", a == [], a)
etat, _ = G.evaluer(t0, st(pkts=100), 1000, {}, t0, maison=5)
etat, a = G.evaluer(t0 + 900, st(pkts=7), 9000, etat, t0 + 900, maison=5)
verifier("C : Suricata relancé (compteur retombé) -> référence remise, aucune alerte", a == [] and etat["pkts"] == 7, (a, etat))
_, a = G.evaluer(t0 - 700, st(), 10, {}, t0, maison=5)
verifier("C : statistiques figées depuis 10 min -> alerte « stats »", [x["cause"] for x in a] == ["stats"], a)
_, a = G.evaluer(None, None, 10, {}, t0, maison=5)
verifier("C : statistiques absentes -> alerte « stats »", [x["cause"] for x in a] == ["stats"], a)
# bout en bout : vrais fichiers (stats.json au format de Suricata, file NFQUEUE du noyau, règles maison)
d = os.path.join(TMP, "etat"); os.makedirs(d)
fs, fq, fm = (os.path.join(TMP, n) for n in ("stats.json", "nfq.txt", "ianpf.rules"))
open(fm, "w").write(lire("regles/ianpf.rules"))
ts = time.strftime("%Y-%m-%dT%H:%M:%S.000000+0100")
open(fs, "w").write(json.dumps({"timestamp": ts, "event_type": "stats", "stats": st(regles=5, pkts=499760)}) + "\n")
open(fq, "w").write("    0   1234     0 2 65531     0     0  163611  1\n    1   1235     0 2 65531     0     0        6  1\n")
G.STATS, G.NFQ, G.MAISON = fs, fq, fm
# FIN-14BIS : jeu de référence embarqué tel qu'installé (/opt/ianpf/regles) ; son absence a sa propre cause
# (« reference »), prouvée par banc/essai-integrite-regles.py
G.REFERENCE = os.path.join(RACINE, "regles", "reference-et-open.rules")
r = G.garde(d)
verifier("C : bout en bout, situation RÉELLE du passage 10 (5 règles chargées = les seules règles maison) -> alerte",
         [x["cause"] for x in r["alertes"]] == ["regles"] and r["regles"] == 5, r)
open(fs, "w").write(json.dumps({"timestamp": ts, "event_type": "stats", "stats": st(regles=0, pkts=499760)}) + "\n")
r = G.garde(d)
verifier("C : bout en bout, 0 règle -> alerte", [x["cause"] for x in r["alertes"]] == ["regles"], r)
open(fs, "w").write(json.dumps({"timestamp": ts, "event_type": "stats", "stats": st(regles=4531, pkts=499800)}) + "\n")
r = G.garde(d)
verifier("C : bout en bout, jeu de référence + maison chargés (4531 règles), paquets vus -> aucune alerte", r["alertes"] == [], r)
verifier("C : séquence NFQUEUE lue (8e colonne)", G.sequence_nfq(open(fq).read()) == 163617)
garde = lire("bin/ianpf-inspection-garde")
verifier("C : câblage : ianpf-inspection-garde lance la garde et lève une alerte CRITIQUE « Détection d'intrusion inactive »",
         "ianpf_suricata_garde.py --garde" in garde and "alerter critique msg.inspection_detection_inactive" in garde
         and 'IANPF_NFQ="$ETAT/nfq.txt"' in garde)
fr = json.loads(lire("ui/langues/fr.json"))
verifier("C : texte français de l'alerte (ui/langues/fr.json et texte par défaut de l'agent)",
         "msg.inspection_detection_inactive" in fr and '"msg.inspection_detection_inactive"' in lire("agent/ianpf_commun.py"))
fon = lire("banc/batterie-fonctions.sh")
verifier("D : la batterie exige règles > 0 et 9900030, paquets vus > 0 et une alerte RÉELLE 9900030 sur la série",
         "detection_verifier()" in fon and "alertes >= 1" in fon and "paquets > 0" in fon and "maison" in fon
         and 'detection_verifier "$SERIE_DEBUT" || DETECTION_FIN=1' in lire("banc/batterie.sh"))

print(f"Bilan : {OK[0]} réussis, {OK[1]} échoués.")
sys.exit(1 if OK[1] else 0)
