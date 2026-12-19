#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE (porte) : GEL-SURICATA (10/12/2026). Logique de la garde légère du gel de Suricata
# (agent/ianpf_inspection_gel.py) avec de FAUX compteurs (nfnetlink_queue, compteur de la règle nft, état du processus),
# puis un passage complet de main() avec faux nft / systemctl / /proc ; et le câblage (règle nft, Suricata, unités,
# action root, interface, 24 langues).
# Deux cas mesurés : Suricata ARRÊTÉ (aucun lecteur : la règle « bypass » laisse passer, la garde légère n'agit pas) et
# Suricata FIGÉ (lecteurs présents, plus rien de lu : relance, puis redirection retirée ou trafic coupé en strict).
# Licence : GPL-3.0-or-later
import importlib.util, json, os, re, subprocess, sys, tempfile

ICI = os.path.dirname(os.path.abspath(__file__)); RACINE = os.path.dirname(ICI)
OK = KO = 0


def v(nom, cond, detail=""):
    global OK, KO
    if cond:
        OK += 1; print("OK    " + nom)
    else:
        KO += 1; print("ECHEC " + nom + (" — " + str(detail)[:300] if detail else ""))


def lire(rel):
    return open(os.path.join(RACINE, rel), encoding="utf-8").read().replace("\r\n", "\n")


T = tempfile.mkdtemp()
src = lire("agent/ianpf_inspection_gel.py")
p = os.path.join(T, "gel.py"); open(p, "w", encoding="utf-8").write(src)
# AA-M2 (17/12) : le module importe ianpf_variables depuis SON dossier : dépendance copiée à côté
open(os.path.join(T, "ianpf_variables.py"), "w", encoding="utf-8").write(lire("agent/ianpf_variables.py"))
spec = importlib.util.spec_from_file_location("gel", p); G = importlib.util.module_from_spec(spec); spec.loader.exec_module(G)


def m(t, files, confies=0, actif=True, fige=False, stats=None, handle=None, plage=(0, 1)):
    return {"t": t, "plage": list(plage) if plage else None, "confies": confies, "handle": handle, "files": files,
            "actif": actif, "fige": fige, "stats": stats}


def actions(act):
    return [a[0] if a[0] not in ("alerte", "evenement", "json") else a[0] + ":" + str(a[2] if a[0] != "json" else a[1]) for a in act]


SAIN0 = {"0": [111, 0, 100, 0], "1": [222, 0, 50, 0]}
SAIN1 = {"0": [111, 0, 180, 0], "1": [222, 0, 90, 0]}
# --- G1 Suricata FIGÉ (SIGSTOP) : processus arrêté, paquets en attente -> gel dès la première mesure suivante
e, a = G.decider({}, m(0, SAIN0, 1000, stats=0), False)
e, a = G.decider(e, m(15, {"0": [111, 7, 107, 0], "1": [222, 3, 53, 0]}, 1010, fige=True, stats=0), False)
v("G1 figé (SIGSTOP, lecteurs présents) : gel vu en UNE période de 15 s -> alerte « Suricata figé » + UNE relance",
  e["etat"] == "relance" and "alerte:msg.inspection_gel" in actions(a) and actions(a).count("relancer") == 1, actions(a))
# --- G2 figé sans signal visible (interblocage) : file en attente qui ne lit rien sur une période
e2, a2 = G.decider({"etat": "normal", "m": m(0, {"0": [111, 5, 105, 0], "1": [222, 0, 50, 0]}, 1000)},
                   m(15, {"0": [111, 9, 109, 0], "1": [222, 0, 50, 0]}, 1004), False)
v("G2 figé sans signal : paquets en attente, AUCUN lu en 15 s -> gel", e2["etat"] == "relance" and "relancer" in actions(a2), actions(a2))
# --- G3 sain sous trafic : rien
e3, a3 = G.decider({"etat": "normal", "m": m(0, SAIN0, 1000)}, m(15, SAIN1, 1120), False)
v("G3 sain sous trafic (lecture qui avance) : aucune action", e3["etat"] == "normal" and not a3, actions(a3))
# --- G4 Suricata ARRÊTÉ (aucun lecteur) : la règle « bypass » laisse passer ; la garde légère n'agit pas
e4, a4 = G.decider({"etat": "normal", "m": m(0, SAIN0, 1000)}, m(15, {}, 1100, actif=False), False)
v("G4 ARRÊTÉ (aucun lecteur) : pas de gel déclaré (bypass ; la garde de la minute alerte au-delà de 3 min)",
  e4["etat"] == "normal" and not a4, actions(a4))
# --- G5 relance réussie : actif, files liées, statistiques réécrites -> normal, évènement, état ok
e5, a5 = G.decider({"etat": "relance", "depuis": 15, "m": m(15, {}, 1010, actif=False)},
                   m(75, {"0": [333, 0, 4, 0], "1": [444, 0, 2, 0]}, 1100, stats=70), False)
v("G5 relance réussie : retour à normal, évènement de remise, état « ok »",
  e5["etat"] == "normal" and "evenement:msg.inspection_remise" in actions(a5) and "json:ok" in actions(a5), actions(a5))
# --- G6 relance échouée (défaut) : redirection retirée + alerte ROUGE « Inspection en panne : trafic non inspecté »
e6, a6 = G.decider({"etat": "relance", "depuis": 15, "m": m(120, {}, 1010, actif=False)}, m(140, {}, 1100, actif=False), False)
v("G6 relance échouée (défaut) : redirection RETIRÉE, alerte « Inspection en panne : trafic non inspecté », état suspendue",
  e6["etat"] == "suspendue" and "suspendre" in actions(a6) and "alerte:msg.inspection_panne" in actions(a6)
  and "json:suspendue" in actions(a6), actions(a6))
# --- G6b de nouveau figé après la relance (> 30 s) : même échec
e6b, a6b = G.decider({"etat": "relance", "depuis": 15, "m": m(45, {"0": [333, 4, 8, 0], "1": [444, 0, 2, 0]}, 1100, stats=40)},
                     m(60, {"0": [333, 9, 13, 0], "1": [444, 0, 2, 0]}, 1110, stats=40), False)
v("G6b de nouveau figé après la relance : redirection retirée (une seule relance par panne)",
  e6b["etat"] == "suspendue" and "relancer" not in actions(a6b) and "suspendre" in actions(a6b), actions(a6b))
# --- G7 STRICT : relance échouée -> trafic reste COUPÉ (rien retiré), alerte « trafic coupé »
e7, a7 = G.decider({"etat": "relance", "depuis": 15, "m": m(120, {}, 1010, actif=False)}, m(140, {}, 1100, actif=False), True)
v("G7 strict : relance échouée -> rien retiré (trafic COUPÉ), alerte « Inspection en panne : trafic coupé », état coupee",
  e7["etat"] == "coupee" and "suspendre" not in actions(a7) and "alerte:msg.inspection_panne_coupee" in actions(a7), actions(a7))
# --- G8 remise : suspendue, Suricata revient (SIGCONT : lecture qui avance) -> règle retirée, état ok
e8, a8 = G.decider({"etat": "suspendue", "depuis": 140, "m": m(140, {"0": [111, 9, 109, 0], "1": [222, 3, 53, 0]}, 1100, fige=True, handle=9)},
                   m(155, {"0": [111, 0, 109, 0], "1": [222, 0, 53, 0]}, 1100, handle=9, stats=150), False)
v("G8 remise automatique dès que Suricata décode (SIGCONT) : redirection remise (règle retirée), état ok",
  e8["etat"] == "normal" and ("retirer", 9) in a8 and "json:ok" in actions(a8), actions(a8))
# --- G8b strict, coupée -> Suricata revient : normal
e8b, a8b = G.decider({"etat": "coupee", "depuis": 140, "m": m(140, {}, 1100, actif=False)},
                     m(200, {"0": [5, 0, 3, 0], "1": [6, 0, 1, 0]}, 1100, stats=190), True)
v("G8b strict : Suricata revenu -> trafic rétabli, état ok", e8b["etat"] == "normal" and "json:ok" in actions(a8b), actions(a8b))
# --- G9 suspendue, pare-feu rechargé (règle disparue), Suricata toujours figé : redirection retirée de nouveau
e9, a9 = G.decider({"etat": "suspendue", "depuis": 140, "m": m(140, {"0": [111, 9, 109, 0]}, 1100, fige=True)},
                   m(155, {"0": [111, 9, 109, 0]}, 1100, fige=True, handle=None), False)
v("G9 suspendue + pare-feu rechargé : la redirection est retirée de nouveau", e9["etat"] == "suspendue" and "suspendre" in actions(a9), actions(a9))
# --- G9b revue de sécurité n° 7 : suspendue (accept en place) puis inspection STRICTE choisie, Suricata toujours en panne
e9b, a9b = G.decider({"etat": "suspendue", "depuis": 140, "m": m(140, {}, 1100, actif=False)},
                     m(155, {}, 1100, actif=False, handle=7), True)
e9c, a9c = G.decider(e9b, m(170, {}, 1100, actif=False, handle=None), True)
v("G9b n° 7 : strict choisi pendant la panne : exception RETIRÉE, état coupee, jamais remise au passage suivant",
  e9b["etat"] == "coupee" and ("retirer", 7) in a9b and "suspendre" not in actions(a9b)
  and "alerte:msg.inspection_panne_coupee" in actions(a9b) and e9c["etat"] == "coupee" and "suspendre" not in actions(a9c),
  (actions(a9b), actions(a9c)))
e9d, a9d = G.decider({"etat": "coupee", "depuis": 140, "m": m(140, {}, 1100, actif=False)}, m(155, {}, 1100, actif=False), False)
v("G9c strict retiré pendant la panne : état suspendue (exception remise)", e9d["etat"] == "suspendue" and "suspendre" in actions(a9d), actions(a9d))
# --- G9d revue de sécurité n° 7 : ianpf-inspection-strict remet l'ancien choix si l'application échoue
import subprocess as _sp, tempfile as _tf
if os.name == "posix":
    _d = _tf.mkdtemp(); _c = os.path.join(_d, "choix"); open(_c, "w").write("non\n")
    _f = os.path.join(_d, "faux"); open(_f, "w").write("#!/bin/sh\nexit 1\n"); os.chmod(_f, 0o755)
    _env = dict(os.environ, IANPF_ESSAI="1", IANPF_INSPECTION_STRICT=_c, IANPF_SURICATA_CONF=_f, IANPF_PARE_FEU=_f, IANPF_SYSTEMCTL="false")
    _r = _sp.run(["bash", os.path.join(RACINE, "bin", "ianpf-inspection-strict"), "oui"], env=_env, capture_output=True, text=True)
    v("G9d n° 7 : application en échec -> code d'erreur ET ancien choix (« non ») remis", _r.returncode != 0 and open(_c).read().strip() == "non",
      (_r.returncode, open(_c).read()))
    _vrai = os.path.join(_d, "vrai"); open(_vrai, "w").write("#!/bin/sh\nexit 0\n"); os.chmod(_vrai, 0o755)
    _env.update(IANPF_SURICATA_CONF=_vrai, IANPF_PARE_FEU=_vrai)
    _r = _sp.run(["bash", os.path.join(RACINE, "bin", "ianpf-inspection-strict"), "oui"], env=_env, capture_output=True, text=True)
    v("G9d application réussie -> « oui » enregistré, code 0", _r.returncode == 0 and open(_c).read().strip() == "oui", _r.returncode)
else:
    v("G9d SAUTÉ hors Linux (= échec)", False)
# --- G10 reste d'une suspension en état normal : retirée
e10, a10 = G.decider({}, m(0, SAIN0, 1000, handle=4), False)
v("G10 règle de suspension restée en état normal : retirée", ("retirer", 4) in a10, actions(a10))
# --- G11 saturation (fail-open) : file pleine alors que Suricata lit -> alerte une fois par heure ; jamais en strict
pl = {"0": [111, 1010, 5000, 0], "1": [222, 0, 90, 0]}
e11, a11 = G.decider({"etat": "normal", "m": m(0, {"0": [111, 1000, 3000, 0], "1": [222, 0, 50, 0]}, 1000)}, m(15, pl, 3000), False)
e11b, a11b = G.decider(e11, m(30, {"0": [111, 1010, 7000, 0], "1": [222, 0, 95, 0]}, 5000), False)
e11c, a11c = G.decider({"etat": "normal", "m": m(0, {"0": [111, 1000, 3000, 0], "1": [222, 0, 50, 0]}, 1000)}, m(15, pl, 3000), True)
v("G11 file pleine en fail-open (Suricata lit) : alerte « inspection saturée » une fois par heure ; aucune en strict",
  "alerte:msg.inspection_saturee_ouverte" in actions(a11) and not a11b and not a11c and e11["etat"] == "normal",
  (actions(a11), actions(a11b), actions(a11c)))

# --- G12 passage complet de main() : faux nft, systemctl, /proc ; Suricata figé (état T) sous trafic
F = os.path.join(T, "f"); os.makedirs(os.path.join(F, "proc", "4242"), exist_ok=True)
appels = os.path.join(F, "appels")
open(os.path.join(F, "nft"), "w").write(f"""#!/bin/sh
echo "nft $*" >> {appels}
[ "$1" = -a ] && cat {F}/chaine
exit 0
""")
open(os.path.join(F, "systemctl"), "w").write(f"""#!/bin/sh
echo "systemctl $*" >> {appels}
case "$*" in *is-enabled*) exit 0 ;; *is-active*) exit 0 ;; *MainPID*) echo 4242 ;; esac
exit 0
""")
for x in ("nft", "systemctl"):
    os.chmod(os.path.join(F, x), 0o755)


def poser(confies, l0, l1, etat):
    open(os.path.join(F, "chaine"), "w").write(
        "table inet ianpf {\n\tchain inspection { # handle 50\n"
        f"\t\tmeta l4proto {{ tcp, udp, icmp, ipv6-icmp }} counter packets {confies} bytes 1 queue flags bypass to 0-1 # handle 60\n\t}}\n}}\n")
    open(os.path.join(F, "nfq"), "w").write(f"    0 {l0[0]} {l0[1]} 2 65531 0 0 {l0[2]} 1\n    1 {l1[0]} {l1[1]} 2 65531 0 0 {l1[2]} 1\n")
    open(os.path.join(F, "proc", "4242", "stat"), "w").write(f"4242 (Suricata-Main) {etat} 1 4242 4242 0 -1\n")


env = dict(os.environ, IANPF_GEL_ETAT=os.path.join(F, "etat"), IANPF_GEL_SORTIE=os.path.join(F, "gel.json"),
           IANPF_INSPECTION_STRICT=os.path.join(F, "absent"), IANPF_NFQ=os.path.join(F, "nfq"),
           IANPF_SURICATA_STATS=os.path.join(F, "stats-absent"), IANPF_CONF=os.path.join(F, "conf-absent"),
           IANPF_SYSTEMCTL=os.path.join(F, "systemctl"), IANPF_NFT=os.path.join(F, "nft"), IANPF_PROC=os.path.join(F, "proc"),
           IANPF_GEL_ALERTES=os.path.join(F, "alertes"), IANPF_AGENT_DIR=os.path.join(RACINE, "agent"))
poser(1000, (111, 0, 100), (222, 0, 50), "S")
r1 = subprocess.run([sys.executable, p, "--json"], env=env, capture_output=True, text=True, timeout=30)
poser(1012, (111, 8, 108), (222, 4, 54), "T")
r2 = subprocess.run([sys.executable, p, "--json"], env=env, capture_output=True, text=True, timeout=30)
ap = open(appels).read() if os.path.exists(appels) else ""
al = open(os.path.join(F, "alertes")).read() if os.path.exists(os.path.join(F, "alertes")) else ""
v("G12 main() avec faux compteurs : 2e passage figé -> SIGKILL + relance de ianpf-suricata, alerte msg.inspection_gel",
  '"etat": "relance"' in r2.stdout and "systemctl kill -s SIGKILL ianpf-suricata" in ap
  and "systemctl restart --no-block ianpf-suricata" in ap and '"cle": "msg.inspection_gel"' in al, (r1.stdout, r2.stdout, r2.stderr[-300:], ap[-300:]))

# --- câblage
pf, rs, sc = lire("bin/ianpf-pare-feu"), lire("bin/ianpf-reseau"), lire("bin/ianpf-suricata-conf")
v("C1 règle nft : « bypass » par défaut, retiré en inspection stricte (pont ET routeur)",
  "counter queue num $FILES$BYPASS" in pf and 'BYPASS=" bypass"; [ "$(head -c 8 /etc/ianpf/inspection-strict' in pf
  and "{'' if inspection_stricte() else ' bypass'}" in rs)
v("C2 Suricata : fail-open ACTIF par défaut, coupé en inspection stricte", 'nfq = {"mode": "accept", "fail-open": not inspection_stricte()}' in sc)
ins = lire("install.sh")
v("C3 unités : ianpf-inspection-gel toutes les 15 s, activée à l'installation",
  "OnUnitActiveSec=15s" in ins.split("cat > $UNITS/ianpf-inspection-gel.timer <<EOF")[1].split("EOF")[0]
  and "ExecStart=/usr/bin/python3 -I /opt/ianpf/agent/ianpf_inspection_gel.py" in ins and "ianpf-inspection-gel.timer" in ins.split('LISTE="$LISTE ianpf-pays')[1].split("\n")[0])
ac = lire("agent/ianpf_action.py")
v("C4 action root « inspection_strict » : code exigé pour changer, choix au journal ; lecture « inspection-gel »",
  '    "inspection_strict": a_inspection_strict,' in ac and '    "inspection_strict": lambda p: p.get("choix") != "etat",' in ac
  and "msg.inspection_strict_active" in ac and '"inspection-gel": ("/var/lib/ianpf/inspection-gel.json"' in ac)
ui, sy, gb = lire("ui/ianpf_ui.py"), lire("ui/modules/systeme.py"), lire("ui/gabarits/systeme.html")
v("C5 interface : bandeau ROUGE (suspendue / coupée), case « inspection stricte » DÉCOCHÉE par défaut avec avertissement",
  '"pp.inspection_gel" if ge["etat"] == "suspendue" else "pp.inspection_gel_coupee"' in ui
  and '@app.post("/systeme/inspection-strict")' in sy and 'action_sensible(req, s, f, "inspection_strict"' in sy
  and "{% if inspection_strict.strict == 'oui' %} checked{% endif %}" in gb and "sys.strict.avertissement" in gb)
ga = lire("bin/ianpf-inspection-garde")
v("C6 garde de la minute : pas de seconde relance pendant une panne traitée par la garde légère",
  'if [ -s "$GEL_ETAT" ] && ! grep -q \'"etat": "normal"\' "$GEL_ETAT"; then exit 0; fi' in ga)
manque = []
for code in "bg cs da de el en es et fi fr ga hr hu it lt lv mt nl pl pt ro sk sl sv".split():
    d = json.loads(lire(f"ui/langues/{code}.json")); s = json.loads(lire(f"ui/langues/systeme/{code}.json"))
    for k in ("msg.inspection_gel", "msg.inspection_panne", "msg.inspection_panne_coupee", "msg.inspection_remise",
              "msg.inspection_saturee_ouverte", "msg.inspection_strict_active", "msg.inspection_strict_coupee",
              "msg.inspection_strict_echec", "pp.inspection_gel", "pp.inspection_gel_coupee"):
        if not d.get(k): manque.append(code + ":" + k)
    for k in ("sys.strict.titre", "sys.strict.defaut", "sys.strict.case", "sys.strict.avertissement", "sys.strict.ok", "sys.strict.echec"):
        if not s.get(k): manque.append(code + ":" + k)
    if "{attente}" not in d.get("msg.inspection_gel", ""): manque.append(code + ":{attente}")
v("C7 textes (alerte, bandeau, courriel, réglage) dans les 24 langues", not manque, manque[:6])
print(f"Bilan : {OK} réussis, {KO} échoués.")
sys.exit(1 if KO else 0)
