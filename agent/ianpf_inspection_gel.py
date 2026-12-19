#!/usr/bin/env python3
# IA-N Pare-feu — garde légère contre le GEL de Suricata (GEL-SURICATA, décision de l'éditeur du 10/12/2026),
# lancée toutes les 15 s par ianpf-inspection-gel.timer (la garde complète, ianpf-inspection-garde, ne passe que chaque
# minute et dort 20 s : trop lente pour tenir « moins d'une minute »).
#
# Le cas : Suricata FIGÉ (SIGSTOP, interblocage, disque bloqué) GARDE ses lecteurs sur les files NFQUEUE ; la règle nft
# « queue … bypass » ne joue que pour une file SANS lecteur : le trafic attend dans la file, puis (file pleine) passe
# sans inspection (« fail-open », défaut) ou est jeté (mode strict). Constat du banc (P14B-GARDE-IDS) : lecteurs
# présents, plus rien de décodé.
#
# Comportement (par défaut, Internet continue sans inspection ; seule l'inspection Suricata est concernée : filtrage nft,
# DNS des menaces, bannissements CrowdSec et isolement restent actifs) :
#   1. gel détecté (une file liée garde des paquets en attente sans en lire aucun pendant une période de 15 s, ou
#      processus principal arrêté par un signal alors que du trafic lui est confié) -> alerte critique « Suricata figé »
#      et UNE relance (arrêt forcé SIGKILL : un processus figé n'exécute pas son arrêt propre ; sans lecteur, la règle
#      « bypass » laisse passer le trafic pendant le redémarrage) ;
#   2. relance échouée (Suricata pas revenu, files non relues, ou de nouveau figé, au-delà de RELANCE_MAX_S) :
#      - défaut : redirection vers les files RETIRÉE (règle « accept » posée en tête de la chaîne inspection, repère
#        COMMENTAIRE) : le trafic passe en direct ; alerte ROUGE « Inspection en panne : trafic non inspecté » (feu,
#        bandeau, courriel, 24 langues) ; état « suspendue » dans /var/lib/ianpf/inspection-gel.json ;
#      - mode strict (/etc/ianpf/inspection-strict = oui) : rien n'est retiré, le trafic reste COUPÉ ; alerte ROUGE
#        « Inspection en panne : trafic coupé (mode strict) » ; état « coupee » ;
#   3. remise AUTOMATIQUE dès que Suricata décode de nouveau (service actif, toutes les files liées, processus non
#      arrêté, et lecture qui avance ou statistiques réécrites depuis la panne) : règle retirée, état « ok », évènement.
#   4. (fail-open) file pleine alors que Suricata lit : des paquets passent sans inspection -> alerte « inspection
#      saturée » au plus une fois par heure (le noyau ne compte PAS ces paquets : seule la file pleine le montre).
# Aucune donnée personnelle : compteurs du noyau seulement.
# Essai hors ligne : banc/essai-inspection-gel.py (faux compteurs, faux nft et systemctl).
# Licence : GPL-3.0-or-later
import json, os, re, subprocess, sys, time


# Z-B4 (vérification de c287570) : même règle que tout le produit (module léger ianpf_variables, joué à l'import) ;
# avant : une copie à part qui retirait TOUTES les IANPF_*
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ianpf_variables  # noqa: E402
sys.path.pop(0)


def _dans_unite_produit():
    return ianpf_variables._production_root()


ETAT_DIR = os.environ.get("IANPF_GEL_ETAT", "/run/ianpf/inspection-gel")
SORTIE = os.environ.get("IANPF_GEL_SORTIE", "/var/lib/ianpf/inspection-gel.json")
STRICT_F = os.environ.get("IANPF_INSPECTION_STRICT", "/etc/ianpf/inspection-strict")
NFQ = os.environ.get("IANPF_NFQ", "/proc/net/netfilter/nfnetlink_queue")
STATS = os.environ.get("IANPF_SURICATA_STATS", "/var/log/ianpf/suricata/stats.json")
CONF = os.environ.get("IANPF_CONF", "/etc/ianpf/ianpf.conf")
SC = os.environ.get("IANPF_SYSTEMCTL", "systemctl")
NFT = os.environ.get("IANPF_NFT", "nft")
PROC = os.environ.get("IANPF_PROC", "/proc")
ALERTES = os.environ.get("IANPF_GEL_ALERTES", "")   # essais : alertes écrites ici (JSON par ligne) au lieu d'être envoyées
UNITE = "ianpf-suricata"
CHAINE = ["inet", "ianpf", "inspection"]
COMMENTAIRE = "ianpf-gel : inspection suspendue, Suricata en panne"
# longueur d'une file : 4 x max-pending-packets (256, bin/ianpf-suricata-conf) = 1 024 paquets
FILE_MAX = int(os.environ.get("IANPF_GEL_FILE_MAX", "1024"))
RELANCE_MAX_S = int(os.environ.get("IANPF_GEL_RELANCE_MAX_S", "120"))   # démarrage mesuré ~50 s (Xeon de 2010) x 2,4


def commun():
    """ianpf_commun, chargé seulement quand il sert (la mesure toutes les 15 s reste légère)."""
    sys.path.insert(0, os.environ.get("IANPF_AGENT_DIR", "/opt/ianpf/agent"))
    import ianpf_commun
    return ianpf_commun


def X(cmd):
    """Commande dans l'espace réseau de la box (règle du projet : seulement par ianpf_commun.dans_netns)."""
    return commun().dans_netns(cmd)


def lancer(cmd, timeout=20):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout
    except (OSError, subprocess.TimeoutExpired):
        return 1, ""


def strict():
    try:
        return open(STRICT_F, encoding="utf-8").read(8).strip() == "oui"
    except OSError:
        return False


RE_QUEUE = re.compile(r"queue (?:flags [a-z,]+ )?(?:to|num) (\d+)(?:-(\d+))?")


def lire_chaine():
    """(plage (début, fin) ou None, paquets confiés ou None, handle de la règle de suspension ou None)."""
    rc, out = lancer(X([NFT, "-a", "list", "chain"] + CHAINE))
    plage, confies, handle = None, None, None
    if rc != 0:
        return plage, confies, handle
    for l in out.splitlines():
        m = RE_QUEUE.search(l)
        if m:
            plage = (int(m.group(1)), int(m.group(2) or m.group(1)))
            c = re.search(r"counter packets (\d+)", l)
            if c:
                confies = (confies or 0) + int(c.group(1))
        if COMMENTAIRE in l:
            h = re.search(r"# handle (\d+)", l)
            if h:
                handle = int(h.group(1))
    return plage, confies, handle


def lire_files(texte, plage):
    """{file: [lecteur, attente, numéro, jetés]} pour les files de la plage (colonnes de nfnetlink_queue)."""
    f = {}
    for l in texte.splitlines():
        c = l.split()
        if len(c) < 8 or not all(x.isdigit() for x in c[:8]):
            continue
        q = int(c[0])
        if plage and not plage[0] <= q <= plage[1]:
            continue
        f[str(q)] = [int(c[1]), int(c[2]), int(c[7]), int(c[5])]
    return f


def mesurer():
    plage, confies, handle = lire_chaine()
    rc, txt = lancer(X(["cat", NFQ]))
    if rc != 0:
        try:
            txt = open(NFQ, encoding="utf-8").read()
        except OSError:
            txt = ""
    actif = lancer([SC, "is-active", "--quiet", UNITE])[0] == 0
    pid = lancer([SC, "show", "-p", "MainPID", "--value", UNITE])[1].strip()
    fige = False
    if pid.isdigit() and pid != "0":
        try:
            fige = open(os.path.join(PROC, pid, "stat"), encoding="utf-8").read().rsplit(")", 1)[1].split()[0] == "T"
        except (OSError, IndexError):
            pass
    try:
        stats = os.stat(STATS).st_mtime
    except OSError:
        stats = None
    return {"t": time.time(), "plage": list(plage) if plage else None, "confies": confies, "handle": handle,
            "files": lire_files(txt, plage), "actif": actif, "fige": fige, "stats": stats}


def lus(v):
    return v[2] - v[1]   # paquets lus = mis en file (numéro) - encore en attente


def gele(p, m):
    """Vrai si Suricata garde des lecteurs mais ne lit plus : une file liée a des paquets en attente aux deux mesures et
    n'en a lu aucun entre les deux ; ou processus principal arrêté (signal) alors que du trafic lui arrive."""
    if not m["files"]:
        return False
    for q, v in m["files"].items():
        a = (p or {}).get("files", {}).get(q)
        if v[0] != 0 and a and a[0] == v[0] and a[1] > 0 and v[1] > 0 and lus(a) == lus(v):
            return True
    arrive = (m["confies"] or 0) > ((p or {}).get("confies") or 0) or any(v[1] > 0 for v in m["files"].values())
    return bool(m["fige"] and arrive)


def vivant(m, depuis, p=None):
    """Suricata décode de nouveau : actif, toutes les files de la plage liées, processus non arrêté, et lecture qui
    avance (ou statistiques réécrites depuis la panne : sans redirection, plus aucun paquet ne lui arrive)."""
    if not m["actif"] or m["fige"] or not m["files"] or not all(v[0] != 0 for v in m["files"].values()):
        return False
    if m["plage"] and len(m["files"]) < m["plage"][1] - m["plage"][0] + 1:
        return False
    avance = bool(p) and any(q in p.get("files", {}) and lus(v) > lus(p["files"][q]) for q, v in m["files"].items())
    return avance or (m["stats"] is not None and m["stats"] > depuis + 1)


def decider(e, m, est_strict):
    """Machine d'état (pure, essayée hors ligne). e = état précédent ; renvoie (nouvel état, actions)."""
    t = m["t"]
    p = e.get("m")
    etat = e.get("etat", "normal")
    n = {"etat": etat, "depuis": e.get("depuis", t), "m": m, "saturee": e.get("saturee"), "strict": est_strict}
    act = []
    if etat == "normal":
        if m["handle"] is not None:
            act.append(("retirer", m["handle"]))   # reste d'une suspension (état perdu au redémarrage) : jamais laissé
        if p and gele(p, m):
            n.update(etat="relance", depuis=t)
            att = sum(v[1] for v in m["files"].values())
            act += [("alerte", "critique", "msg.inspection_gel", {"attente": str(att)}), ("relancer",)]
            act.append(("json", "relance"))
        elif (not est_strict and p and any(v[0] != 0 and v[1] >= FILE_MAX * 9 // 10 for v in m["files"].values())
              and (n["saturee"] is None or t - n["saturee"] >= 3600)):
            n["saturee"] = t
            act.append(("alerte", "important", "msg.inspection_saturee_ouverte", {}))
    elif etat == "relance":
        if vivant(m, n["depuis"], p) and not (p and gele(p, m)):
            n.update(etat="normal", depuis=t)
            act += [("evenement", "important", "msg.inspection_remise", {"mode": "relance"}), ("json", "ok")]
        elif t - n["depuis"] >= RELANCE_MAX_S or (p and gele(p, m) and t - n["depuis"] >= 30):
            if est_strict:
                n.update(etat="coupee", depuis=t)
                act += [("alerte", "critique", "msg.inspection_panne_coupee", {}), ("json", "coupee")]
            else:
                n.update(etat="suspendue", depuis=t)
                act += [("suspendre",), ("alerte", "critique", "msg.inspection_panne", {}), ("json", "suspendue")]
    elif etat in ("suspendue", "coupee"):
        if vivant(m, n["depuis"], p):
            if m["handle"] is not None:
                act.append(("retirer", m["handle"]))
            n.update(etat="normal", depuis=t)
            act += [("evenement", "important", "msg.inspection_remise", {"mode": etat}), ("json", "ok")]
        elif etat == "suspendue" and est_strict:
            # revue de sécurité n° 7 (16/12) : inspection stricte choisie PENDANT la panne : l'exception (accept) est
            # retirée et n'est plus jamais remise ; trafic inspecté COUPÉ, comme le veut le mode strict
            if m["handle"] is not None:
                act.append(("retirer", m["handle"]))
            n.update(etat="coupee", depuis=t)
            act += [("alerte", "critique", "msg.inspection_panne_coupee", {}), ("json", "coupee")]
        elif etat == "coupee" and not est_strict and m["plage"] is not None:
            # inspection stricte retirée pendant la panne : état « suspendue » (règle « bypass » rechargée)
            n.update(etat="suspendue", depuis=t)
            act += [("suspendre",), ("json", "suspendue")]
        elif etat == "suspendue" and m["handle"] is None and m["plage"] is not None:
            act.append(("suspendre",))   # pare-feu rechargé pendant la panne : la redirection est retirée de nouveau
    return n, act


def alerter(grav, cle, params, prevenir=True):
    if ALERTES:
        with open(ALERTES, "a", encoding="utf-8") as f:
            f.write(json.dumps({"gravite": grav, "cle": cle, "params": params, "prevenir": prevenir}) + "\n")
        return
    try:
        C = commun()
        texte = C.texte_langue(cle, params, "fr") if hasattr(C, "texte_langue") else cle
        subprocess.run(["logger", "-p", "daemon.crit", "-t", "ianpf-inspection", "--", texte[:280]], timeout=5)
        C.evenement(grav, "inspection", "box", cle, auteur="box", sig=texte[:280], **params)
        if prevenir:
            C.prevenir("inspection", texte, cle=cle, params=params)
    except Exception:
        pass


def ecrire_json(etat, m):
    d = {"etat": etat, "ts": int(m["t"])}
    if etat != "ok":
        d.update(files=len(m["files"]), attente=sum(v[1] for v in m["files"].values()))
    tmp = SORTIE + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(d, f)
        os.chmod(tmp, 0o644)
        os.replace(tmp, SORTIE)
    except OSError:
        pass


def agir(act, m):
    for a in act:
        if a[0] == "alerte":
            alerter(a[1], a[2], a[3])
        elif a[0] == "evenement":
            alerter(a[1], a[2], a[3], prevenir=False)   # retour à la normale : journal seulement (pas un courriel « panne »)
        elif a[0] == "relancer":
            lancer([SC, "kill", "-s", "SIGKILL", UNITE])   # figé : l'arrêt propre (SIGTERM) n'aboutirait pas
            lancer([SC, "restart", "--no-block", UNITE])
        elif a[0] == "suspendre":
            lancer(X([NFT, "insert", "rule"] + CHAINE + ["counter", "accept", "comment", f'"{COMMENTAIRE}"']))
        elif a[0] == "retirer":
            lancer(X([NFT, "delete", "rule"] + CHAINE + ["handle", str(a[1])]))
        elif a[0] == "json":
            ecrire_json(a[1], m)


def main():
    if lancer([SC, "is-enabled", "--quiet", UNITE])[0] != 0 and not os.environ.get("IANPF_GEL_FORCER"):
        return 0   # inspection volontairement coupée : rien à garder
    os.makedirs(ETAT_DIR, exist_ok=True)
    fe = os.path.join(ETAT_DIR, "etat.json")
    try:
        e = json.load(open(fe, encoding="utf-8"))
    except (OSError, ValueError):
        e = {}
    m = mesurer()
    n, act = decider(e, m, strict())
    agir(act, m)
    with open(fe + ".tmp", "w", encoding="utf-8") as f:
        json.dump(n, f)
    os.replace(fe + ".tmp", fe)
    if "--json" in sys.argv:
        print(json.dumps({"etat": n["etat"], "actions": [a[0] if a[0] != "alerte" else a[2] for a in act]}))
    return 0


if __name__ == "__main__":
    # P32F / AA-M1 (vérification de 9646e3b) : appel égaré hors root = sortie propre AVANT toute écriture
    sys.modules["ianpf_variables"].exiger_root("ianpf_inspection_gel.py")
    sys.exit(main())
