#!/usr/bin/env python3
# IA-N Pare-feu — « Détection d'intrusion inactive » : Suricata ne doit JAMAIS devenir aveugle en silence
# (passage 10 du 09/12/2026 : règles ET illisibles après une mise à jour du paquet, 5 règles maison seulement, aucune
# erreur ; un client hors ligne ou dont le téléchargement d'ET Open est en panne ne l'aurait jamais su).
# Appelé chaque minute par ianpf-inspection-garde (« --garde <dossier d'état> »), y compris quand des files sont sans
# lecteur (P14B-GARDE-IDS, 10/12/2026 : la garde des files sortait AVANT d'appeler ce contrôle ; au passage 14 bis,
# Suricata n'a plus rien analysé de 08:12 à la fin sans « Détection d'intrusion inactive », seule « 2 files sur 24 »).
# Paquets CONFIÉS : compteur de la règle nft d'inspection (IANPF_NFT_CONFIES, tout le trafic envoyé aux files, y compris
# celui d'une file SANS lecteur, qui passe alors sans inspection) ; à défaut, séquence des files NFQUEUE du noyau (qui
# ne liste que les files AVEC lecteur : 2 files sur 24 -> presque rien n'y arrive, l'alerte ne partait jamais).
# Lit la DERNIÈRE ligne de statistiques de Suricata (stats.json : detect.engines[].rules_loaded, decoder.pkts) et le
# numéro de séquence des files NFQUEUE du noyau (paquets confiés à Suricata). Causes signalées :
#   regles   : 0 règle chargée, ou pas plus que les règles MAISON + BASE_MIN (100) : la base de détection (jeu ET Open ou
#              jeu de référence embarqué, > 4500 règles) n'est pas chargée — c'est la situation du passage 10 (5 règles) ;
#   paquets  : des paquets sont confiés à Suricata (séquence NFQUEUE qui avance) mais il n'en voit AUCUN depuis
#              SEUIL minutes (10 par défaut : 10 relevés de statistiques à 60 s ; un réseau calme n'alerte pas, car
#              rien n'est alors confié aux files) ;
#   stats    : statistiques de Suricata absentes ou figées depuis SEUIL minutes (Suricata ne rend plus compte).
#   FIN-14BIS (10/12/2026, preuve-maj-ppa P9 : dossier réduit à 50 règles, référence retirée, 42 règles chargées) :
#   regles   : aussi quand les règles chargées tombent sous MIN_ET (1000, + maison) : c'est le plancher sous lequel
#              ianpf-signatures REFUSE un jeu ET (IANPF_SIGNATURES_MIN_ET) ; aucun jeu posé par la box n'en a moins, donc
#              moins de 1000 règles chargées = jeu cassé (4531 -> 600 n'est plus muet au-dessus du plancher de 100) ;
#   reference: le jeu de référence embarqué (/opt/ianpf/regles/reference-et-open.rules) est absent ou vide : la box ne
#              peut plus réparer son jeu de règles si ET Open est inaccessible.
#   (Au passage 14 bis, l'alerte manquait surtout parce que la garde installée sortait au contrôle des files — 2 sur
#   24 — AVANT ce contrôle ; corrigé par P14B-GARDE-IDS, qui le fait passer en premier.)
#   DEMARRAGE-DETECTION (0.4.1, 21/12/2026) : Suricata (re)lancé depuis MOINS de SEUIL (« --depuis <s> », temps écoulé
#   depuis l'entrée de ianpf-suricata en « active ») et AUCUNE statistique de CETTE instance encore écrite (absentes, ou
#   antérieures à son départ) : il charge ses règles (~53 000 avec ET Open, plusieurs minutes sur un petit processeur).
#   Ce n'est PAS « stats » : « demarrage » vrai, aucune alerte. Au-delà de SEUIL sans statistique : « stats », comme avant.
#   (Avant : à l'activation du pont et à chaque redémarrage, « Détection d'intrusion inactive » partait pendant le
#   chargement et le tableau de bord restait rouge une heure, Suricata tournant pourtant avec toutes ses règles.)
# Sortie : une ligne JSON {"alertes": [{"cause": …, …}], "regles": n, "paquets": n, "demarrage": bool}. Aucune
# donnée personnelle.
# Licence : GPL-3.0-or-later
import json, os, re, sys, time
# Z-B4 (vérification de c287570) : variables IANPF_* d'essai retirées AVANT toute lecture (unité du produit)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ianpf_variables  # noqa: E402,F401
sys.path.pop(0)

STATS = os.environ.get("IANPF_SURICATA_STATS", "/var/log/ianpf/suricata/stats.json")
NFQ = os.environ.get("IANPF_NFQ", "/proc/net/netfilter/nfnetlink_queue")
MAISON = os.environ.get("IANPF_REGLES_MAISON", "/etc/ianpf/regles/ianpf.rules")
SEUIL_S = int(os.environ.get("IANPF_AVEUGLE_SEUIL_S", "600") or 600)
BASE_MIN = 100   # règles de base attendues au-delà des règles maison (le jeu de référence embarqué en a plus de 4500)
REFERENCE = os.environ.get("IANPF_REGLES_REFERENCE_FICHIER", "/opt/ianpf/regles/reference-et-open.rules")
MIN_ET = int(os.environ.get("IANPF_SIGNATURES_MIN_ET", "1000") or 1000)   # même plancher que bin/ianpf-signatures
RE_REGLE = re.compile(r"^\s*(alert|drop|reject|pass)\s")


def derniere_stats(chemin=STATS, taille=262144):
    """Dernier relevé complet de stats.json (lu depuis la fin) : (horodatage epoch, dict stats) ou (None, None)."""
    try:
        with open(chemin, "rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - taille))
            lignes = f.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return None, None
    for l in reversed(lignes):
        try:
            e = json.loads(l)
        except ValueError:
            continue
        if isinstance(e, dict) and isinstance(e.get("stats"), dict):
            try:
                t = time.mktime(time.strptime(str(e.get("timestamp", ""))[:19], "%Y-%m-%dT%H:%M:%S"))
            except ValueError:
                t = None
            return t, e["stats"]
    return None, None


def regles_chargees(stats):
    eng = (stats.get("detect") or {}).get("engines")
    if not isinstance(eng, list) or not eng:
        return None                       # champ absent : on ne conclut pas
    return sum(int(x.get("rules_loaded", 0) or 0) for x in eng if isinstance(x, dict))


def paquets_vus(stats):
    v = (stats.get("decoder") or {}).get("pkts")
    return int(v) if isinstance(v, (int, float)) else None


def sequence_nfq(texte):
    """Somme des numéros de séquence (8e colonne) : paquets confiés aux files depuis leur création."""
    n = 0
    for l in texte.splitlines():
        c = l.split()
        if len(c) >= 8 and c[7].isdigit():
            n += int(c[7])
    return n


def nb_maison(chemin=MAISON):
    try:
        return sum(1 for l in open(chemin, encoding="utf-8", errors="replace") if RE_REGLE.match(l))
    except OSError:
        return 0


def nb_reference(chemin=REFERENCE):
    """Règles du jeu de référence embarqué ; 0 s'il est absent, illisible ou vide."""
    return nb_maison(chemin)


def en_demarrage(t_stats, stats, t, demarre, seuil=SEUIL_S):
    """Vrai si Suricata a démarré il y a moins de seuil secondes (demarre = secondes écoulées, None = inconnu) et
    qu'aucune statistique de CETTE instance n'existe encore (absentes, ou écrites avant son départ)."""
    if not isinstance(demarre, (int, float)) or isinstance(demarre, bool) or not 0 <= demarre < seuil:
        return False
    return stats is None or t_stats is None or t_stats < t - demarre


def evaluer(t_stats, stats, seq, etat, t, seuil=SEUIL_S, maison=1, reference=None, demarre=None):
    """Renvoie (nouvel état, alertes). etat : {"pkts", "depuis", "seq_ref"} (vide au premier passage).
    reference : règles du jeu de référence embarqué (None = non contrôlé ; 0 = absent ou vide -> alerte).
    demarre : secondes depuis le départ de Suricata (None = inconnu : comportement d'avant, « stats » sans délai)."""
    alertes = []
    etat = dict(etat or {})
    if reference == 0:
        alertes.append({"cause": "reference"})
    if en_demarrage(t_stats, stats, t, demarre, seuil):
        return etat, alertes                                    # chargement des règles : ni « stats » ni « paquets »
    if stats is None or t_stats is None or t - t_stats >= seuil:
        alertes.append({"cause": "stats", "minutes": int((t - t_stats) // 60) if t_stats else -1})
        return etat, alertes
    n = regles_chargees(stats)
    if n is not None and (n == 0 or n < maison + BASE_MIN or n < maison + MIN_ET):
        alertes.append({"cause": "regles", "regles": n, "maison": maison, "minimum": maison + MIN_ET})
    p = paquets_vus(stats)
    if p is not None:
        # historique (10 min) : paquets analysés sur la fenêtre, pour le texte de l'alerte des files (P14B-GARDE-IDS)
        hist = [h for h in etat.get("hist", []) if isinstance(h, list) and len(h) == 2 and t - h[0] <= seuil + 90]
        if hist and p < hist[-1][1]:
            hist = []                                           # Suricata relancé : compteur retombé
        hist.append([t, p])
        if etat.get("pkts") != p or "depuis" not in etat:      # Suricata voit du trafic (ou vient de redémarrer)
            vu = t if (etat.get("pkts") is None or p > etat["pkts"]) else etat.get("vu")   # relance : pas un paquet vu
            etat = {"pkts": p, "depuis": t, "seq_ref": seq, "vu": vu}
        elif seq < etat.get("seq_ref", seq):                    # compteur des paquets confiés remis à zéro (règles
            etat["seq_ref"] = seq                               # rechargées) : nouvelle référence, même début
        elif t - etat["depuis"] >= seuil and seq > etat.get("seq_ref", seq):
            alertes.append({"cause": "paquets", "minutes": int((t - etat["depuis"]) // 60),
                            "confies": seq - etat.get("seq_ref", seq)})
        etat["hist"] = hist
    return etat, alertes


def analyses_fenetre(etat):
    """Paquets analysés par Suricata sur la fenêtre gardée (≈ 10 min) et heure du dernier paquet vu (epoch)."""
    h = etat.get("hist") or []
    n = (h[-1][1] - h[0][1]) if len(h) >= 2 else 0
    return max(0, n), etat.get("vu", etat.get("depuis"))


def garde(dossier, demarre=None):
    fe = os.path.join(dossier, "detection.json")
    try:
        etat = json.load(open(fe, encoding="utf-8"))
    except (OSError, ValueError):
        etat = {}
    t_stats, stats = derniere_stats(STATS)
    c = os.environ.get("IANPF_NFT_CONFIES", "")
    if c.isdigit():
        seq = int(c)                       # compteur de la règle nft : tout ce qui est confié, files lues ou non
    else:
        try:
            seq = sequence_nfq(open(NFQ, encoding="utf-8").read())
        except OSError:
            seq = 0
    t = time.time()
    etat, alertes = evaluer(t_stats, stats, seq, etat, t, maison=max(1, nb_maison(MAISON)),
                            reference=nb_reference(REFERENCE), demarre=demarre)
    tmp = fe + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(etat, f)
    os.replace(tmp, fe)
    n10, dernier = analyses_fenetre(etat)
    return {"alertes": alertes, "regles": regles_chargees(stats) if stats else None,
            "paquets": paquets_vus(stats) if stats else None, "analyses_10min": n10,
            "dernier": time.strftime("%H:%M", time.localtime(dernier)) if dernier else None,
            "demarrage": en_demarrage(t_stats, stats, t, demarre)}


if __name__ == "__main__":
    # P32F / AA-M1 (vérification de 9646e3b) : appel égaré hors root = sortie propre AVANT toute écriture
    sys.modules["ianpf_variables"].exiger_root("ianpf_suricata_garde.py")
    if len(sys.argv) == 3 and sys.argv[1] == "--garde":
        print(json.dumps(garde(sys.argv[2]), ensure_ascii=False))
    elif len(sys.argv) == 5 and sys.argv[1] == "--garde" and sys.argv[3] == "--depuis" and sys.argv[4].isdigit():
        print(json.dumps(garde(sys.argv[2], demarre=int(sys.argv[4])), ensure_ascii=False))
    else:
        print("usage : ianpf_suricata_garde.py --garde <dossier d'état> [--depuis <secondes>]", file=sys.stderr)
        sys.exit(2)
