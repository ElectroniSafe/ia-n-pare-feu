#!/usr/bin/env python3
# IA-N Pare-feu — résistance aux pannes (audit interne « résilience », 09/12/2026).
#  - RES-1 : place disque du système surveillée (/, /var, /var/log : octets ET inodes). 80 % -> alerte « important »,
#    90 % -> alerte critique, 95 % -> le FILTRAGE RESTE ACTIF (rien n'arrête nftables, Suricata ni le DNS filtrant) et
#    les journaux NON ESSENTIELS sont purgés dans l'ordre (archives tournées, ancien journal d'évènements, journald,
#    cache apt, puis remise à zéro des journaux techniques eve.json / unbound.log / stats.json), avec un évènement.
#    État lisible par l'interface : /var/lib/ianpf/disque.json (aucune donnée personnelle).
#  - RES-4 : battement de l'agent anti-rançon (/var/lib/ianpf/agent-battement.json) et contrôle externe par la garde
#    (« --garde », chaque minute) : agent arrêté, figé ou en boucle de redémarrage -> alerte critique par un chemin
#    qui ne dépend pas de l'agent (évènement + courriel/ntfy + syslog).
#  - M5 / RES-13 : plafonds mémoire de Suricata selon la RAM (limites_suricata) et lecture de ses compteurs « stats »
#    (stats.json) : plafond atteint -> flux COUPÉ par Suricata (politique drop-flow) ET évènement critique + état
#    /var/lib/ianpf/suricata-compteurs.json pour la page d'état.
#  - RES-9 : tables nftables « bridge ianpf » et « inet ianpf » présentes (garde) ; absentes 2 fois de suite -> alerte
#    critique et relance du pare-feu.
#  - RES-11 : horloge non synchronisée -> alerte (les échéances ne sont plus levées : ianpf_commun.horloge_fiable).
# Aucune donnée personnelle : pourcentages, compteurs, noms de fichiers techniques.
# Licence : GPL-3.0-or-later
import glob, json, os, re, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ianpf_commun as C

VAR = os.environ.get("IANPF_VAR", "/var/lib/ianpf")
JOURNAUX = os.environ.get("IANPF_JOURNAUX", "/var/log/ianpf")
CHEMINS_DISQUE = os.environ.get("IANPF_DISQUE_CHEMINS", "/ /var /var/log").split()
SEUILS = (80, 90, 95)
CIBLE_APRES_PURGE = 92            # on purge jusqu'à repasser sous 92 % (hystérésis)
# journaux techniques remis à zéro EN DERNIER recours (la détection continue sur les lignes suivantes : l'agent suit
# les troncatures) ; jamais le journal d'évènements courant, jamais l'état, jamais une configuration
JOURNAUX_TECHNIQUES = ("suricata/stats.json", "unbound.log", "suricata/eve.json")


def _f(nom):
    return os.path.join(VAR, nom)


def _lire_json(chemin, defaut=None):
    try:
        with open(chemin, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else (defaut if defaut is not None else {})
    except (OSError, ValueError):
        return defaut if defaut is not None else {}


def _ecrire_json(chemin, d, mode=0o644):
    try:
        os.makedirs(os.path.dirname(chemin), exist_ok=True)
        C.ecrire_atomique(chemin, json.dumps(d, ensure_ascii=False), mode=mode)
        return True
    except OSError as x:
        print("écriture impossible :", chemin, x, file=sys.stderr, flush=True)
        return False


def _syslog(texte):
    """Dernier recours quand le journal de la box ne peut pas être écrit (disque plein) : journald a ses plafonds."""
    try:
        texte = C.sans_donnees_perso(texte, 900)          # DUR-5 : rien de personnel dans le journal système
        subprocess.run(["logger", "-p", "daemon.crit", "-t", "ianpf-resilience", "--", texte], timeout=5,
                       capture_output=True)
    except (OSError, subprocess.SubprocessError):
        pass
    print(texte, file=sys.stderr, flush=True)


def alerter(gravite, cle, sujet, envoyer=True, **params):
    """Évènement + courriel/ntfy, sans jamais lever d'exception (disque plein compris)."""
    texte = C.texte_fr(cle, {k: str(v)[:300] for k, v in params.items()})
    try:
        C.evenement(gravite, "pare-feu", "box", cle, auteur="box", _regrouper=0, **params)
    except Exception as x:
        _syslog(f"[{gravite}] {texte} (journal de la box non écrit : {x})")
    if envoyer:
        try:
            C.prevenir(sujet, texte)
        except Exception as x:
            _syslog(f"alerte non envoyée : {x}")
    return texte


def _une_fois(etat, cle, secondes, maintenant):
    a = etat.setdefault("alertes", {})
    if maintenant - a.get(cle, 0) >= secondes:
        a[cle] = maintenant
        return True
    return False


# ============================================================================================ RES-1 : disque
def utilisation_disque(chemins=None):
    """[{chemin, pct, pct_inodes, libre_mo}] par système de fichiers distinct (le plus rempli d'abord). pct suit
    « df » : la réserve root d'ext4 compte comme occupée (à 100 %, seul root écrit encore)."""
    out, vus = [], set()
    for ch in chemins or CHEMINS_DISQUE:
        try:
            st = os.statvfs(ch)
            dev = os.stat(ch).st_dev
        except (OSError, AttributeError):
            continue
        if dev in vus or not st.f_blocks:
            continue
        vus.add(dev)
        utilise = st.f_blocks - st.f_bfree
        dispo_utilisateur = utilise + st.f_bavail
        pct = 100.0 * utilise / dispo_utilisateur if dispo_utilisateur else 100.0
        pct_i = 100.0 * (st.f_files - st.f_ffree) / st.f_files if st.f_files else 0.0
        out.append({"chemin": ch, "pct": round(pct, 1), "pct_inodes": round(pct_i, 1),
                    "libre_mo": int(st.f_bavail * st.f_frsize / 2**20)})
    return sorted(out, key=lambda d: -max(d["pct"], d["pct_inodes"]))


def _niveau(d):
    p = max(d["pct"], d["pct_inodes"])
    return max([s for s in SEUILS if p >= s], default=0)


def _effacer(chemin):
    try:
        t = os.path.getsize(chemin)
        os.unlink(chemin)
        return t
    except OSError:
        return 0


def _vider(chemin):
    try:
        t = os.path.getsize(chemin)
        with open(chemin, "r+b") as f:
            f.truncate(0)
        return t
    except OSError:
        return 0


def liberer_place(chemins=None, cible=CIBLE_APRES_PURGE, commandes=True):
    """95 % : purge des journaux NON ESSENTIELS dans l'ordre, en s'arrêtant dès que la place est revenue. Le filtrage
    n'est jamais touché. Renvoie la liste des actions faites (textes courts)."""
    actions = []

    def plein():
        u = utilisation_disque(chemins)
        return bool(u) and max(u[0]["pct"], u[0]["pct_inodes"]) >= cible

    # 1. archives tournées des journaux de la box (les plus anciennes d'abord)
    arch = []
    for motif in ("**/*.gz", "**/*.[0-9]", "**/*.[0-9][0-9]", "**/*.old"):
        arch += glob.glob(os.path.join(JOURNAUX, motif), recursive=True)
    arch = sorted(set(arch), key=lambda p: os.path.getmtime(p) if os.path.exists(p) else 0)
    n = o = 0
    for p in arch:
        if not plein():
            break
        t = _effacer(p)
        n, o = n + 1, o + t
    if n:
        actions.append(f"{n} archive(s) de journaux effacée(s) ({o >> 20} Mo)")
    # 2. moitié ancienne du journal d'évènements (evenements.jsonl.1, déjà hors de la vue de l'interface)
    if plein() and os.path.exists(C.EVTS + ".1"):
        o = _effacer(C.EVTS + ".1")
        actions.append(f"ancien journal d'évènements effacé ({o >> 20} Mo)")
    # 3. journald et cache des paquets
    if commandes:
        for cmd, quoi in ((["journalctl", "--vacuum-size=200M"], "journal système réduit à 200 Mo"),
                          (["apt-get", "clean"], "cache des paquets vidé")):
            if not plein():
                break
            try:
                if subprocess.run(cmd, capture_output=True, timeout=60).returncode == 0:
                    actions.append(quoi)
            except (OSError, subprocess.SubprocessError):
                pass
    # 4. dernier recours : journaux techniques remis à zéro (l'historique non encore tourné est perdu, PAS la détection)
    for rel in JOURNAUX_TECHNIQUES:
        if not plein():
            break
        p = os.path.join(JOURNAUX, rel)
        if os.path.exists(p):
            o = _vider(p)
            actions.append(f"{rel} remis à zéro ({o >> 20} Mo)")
    return actions


def controle_disque(chemins=None, commandes=True, maintenant=None):
    """Appelé chaque minute (agent ET garde). Renvoie l'état écrit dans disque.json."""
    maintenant = maintenant or time.time()
    etat = _lire_json(_f("disque.json"))
    u = utilisation_disque(chemins)
    if not u:
        return etat
    pire = u[0]
    niveau = _niveau(pire)
    pct = max(pire["pct"], pire["pct_inodes"])
    actions, apres = [], pct
    if niveau >= 95:
        actions = liberer_place(chemins, commandes=commandes)
        u2 = utilisation_disque(chemins)
        apres = max(u2[0]["pct"], u2[0]["pct_inodes"]) if u2 else pct
        # à chaque purge réelle un évènement ; sinon au plus 1 par heure
        if actions or _une_fois(etat, "95", 3600, maintenant):
            alerter("critique", "msg.disque_95", "DISQUE PLEIN", pct=round(pct), chemin=pire["chemin"],
                    actions="; ".join(actions) or "rien à purger", apres=round(apres))
    elif niveau >= 90:
        if _une_fois(etat, "90", 3600, maintenant):
            alerter("critique", "msg.disque_90", "disque presque plein", pct=round(pct), chemin=pire["chemin"])
    elif niveau >= 80:
        if _une_fois(etat, "80", 6 * 3600, maintenant):
            alerter("important", "msg.disque_80", "disque rempli à 80 %", pct=round(pct), chemin=pire["chemin"],
                    envoyer=False)
    elif etat.get("niveau", 0) >= 90:
        alerter("info", "msg.disque_normal", "place disque revenue", envoyer=False, pct=round(pct), chemin=pire["chemin"])
    etat.update({"ts": maintenant, "niveau": niveau, "pct": pct, "chemin": pire["chemin"], "detail": u,
                 "actions": actions or etat.get("actions", []) if niveau >= 95 else [],
                 "apres": apres})
    _ecrire_json(_f("disque.json"), etat)
    return etat


# ============================================================================================ RES-4 : agent
def battement(capteurs, erreurs=0, degrade=""):
    """Écrit par la boucle de l'agent chaque minute : la garde y lit qu'il tourne vraiment (pas seulement « actif »)."""
    return _ecrire_json(_f("agent-battement.json"), {"ts": time.time(), "pid": os.getpid(), "capteurs": capteurs,
                                                     "erreurs": int(erreurs), "degrade": str(degrade)[:200]})


def _systemctl(*args):
    try:
        return subprocess.run(["systemctl", *args], capture_output=True, text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def controle_agent(etat, maintenant, systemctl=_systemctl, age_max=240):
    """Agent arrêté, figé (battement trop vieux), capteur mort ou en boucle de redémarrage (3 en 1 h) -> alerte."""
    if systemctl("is-enabled", "ianpf-agent") not in ("enabled", "enabled-runtime", "static"):
        return "désactivé"
    actif = systemctl("is-active", "ianpf-agent")
    b = _lire_json(_f("agent-battement.json"))
    age = maintenant - b.get("ts", 0) if C._nombre(b.get("ts")) else 1e9
    morts = [k for k, v in (b.get("capteurs") or {}).items() if v is False]
    detail = ""
    if actif != "active":
        detail = f"service {actif or 'inconnu'}"
    elif age > age_max and maintenant - etat.get("agent_vu_actif_depuis", maintenant) > age_max:
        detail = f"aucun battement depuis {int(min(age, 99999))} s"
    elif morts:
        detail = "capteur(s) arrêté(s) : " + ", ".join(morts)[:200]
    if actif == "active":
        etat.setdefault("agent_vu_actif_depuis", maintenant)
    else:
        etat.pop("agent_vu_actif_depuis", None)
    if detail and _une_fois(etat, "agent_arrete", 3600, maintenant):
        _syslog("agent anti-rançon : " + detail)
        alerter("critique", "msg.agent_arrete", "agent anti-rançon ARRÊTÉ", detail=detail)
    # redémarrages : NRestarts de systemd, historique d'une heure
    try:
        nr = int(systemctl("show", "-p", "NRestarts", "--value", "ianpf-agent") or 0)
    except ValueError:
        nr = 0
    hist = [h for h in etat.get("agent_nrestarts", []) if isinstance(h, list) and maintenant - h[0] < 3600]
    if not hist or hist[-1][1] != nr:
        hist.append([maintenant, nr])
    etat["agent_nrestarts"] = hist[-120:]
    n = max(0, nr - min(h[1] for h in hist)) if hist else 0
    if n >= 3 and _une_fois(etat, "agent_redemarrages", 3600, maintenant):
        alerter("critique", "msg.agent_redemarrages", "agent anti-rançon en boucle", n=n)
    return detail or "ok"


# ============================================================================================ RES-9 : règles présentes
def controle_regles(etat, maintenant, nft=None, systemctl=_systemctl):
    # Passage 8 (09/12) : jeu de règles REFUSÉ par nftables -> la box garde les règles de la version précédente (bon
    # repli) et ianpf-pare-feu redémarre en boucle. Jamais en silence : alerte critique (journal, courriel, portail)
    # au plus une fois par heure, et « refusees » pour le bandeau rouge de l'interface. Repère écrit par
    # bin/ianpf-pare-feu (pare-feu-chargement.json : ok / ts, rien de personnel).
    ch = _lire_json(_f("pare-feu-chargement.json"))
    if ch.get("ok") is False:
        if _une_fois(etat, "regles_refusees", 3600, maintenant):
            alerter("critique", "msg.pf_regles_anciennes", "pare-feu : nouvelles règles REFUSÉES, anciennes gardées")
        return "refusees"
    if systemctl("is-active", "ianpf-pare-feu") not in ("active", "activating"):
        return "pare-feu non actif"      # arrêt volontaire ou échec : déjà alerté par ianpf-pare-feu
    nft = nft or (lambda *a: C.nft(*a).returncode == 0)
    absentes = [f"{fam} ianpf" for fam in ("bridge", "inet") if not nft("list", "table", fam, "ianpf")]
    if not absentes:
        etat["regles_absentes"] = 0
        return "ok"
    etat["regles_absentes"] = etat.get("regles_absentes", 0) + 1
    if etat["regles_absentes"] >= 2:          # 2 passages de suite : pas un rechargement en cours
        alerter("critique", "msg.regles_absentes", "règles du pare-feu ABSENTES", tables=", ".join(absentes))
        systemctl("restart", "--no-block", "ianpf-pare-feu")
        etat["regles_absentes"] = 0
    return "absentes : " + ", ".join(absentes)


# ============================================================================================ services en boucle
# Passage 8 (09/12) : ianpf-pare-feu a redémarré plus de 300 fois sans que rien ne le montre. Tout service du produit
# (ianpf-*.service activé, hors unités du banc et tâches ponctuelles prévues pour s'arrêter) qui redémarre 3 fois en
# une heure, ou reste « failed », lève une alerte critique (journal, courriel, portail) au plus une fois par heure et
# par service ; l'interface affiche le bandeau rouge. L'agent a déjà son propre contrôle (controle_agent).
SERVICES_EXCLUS = re.compile(r"^ianpf-(banc|banc-machines|agent|maj.*)\.service$")


def controle_services(etat, maintenant, systemctl=_systemctl):
    sortie = systemctl("list-unit-files", "ianpf-*.service", "--state=enabled", "--no-legend")
    unites = sorted({l.split()[0] for l in sortie.splitlines() if l.split() and l.split()[0].endswith(".service")
                     and "@" not in l.split()[0] and not SERVICES_EXCLUS.match(l.split()[0])})
    hist_tous = etat.setdefault("nrestarts", {})
    en_boucle = []
    for u in unites:
        try:
            nr = int(systemctl("show", "-p", "NRestarts", "--value", u) or 0)
        except ValueError:
            nr = 0
        actif = systemctl("show", "-p", "ActiveState", "--value", u)
        hist = [h for h in hist_tous.get(u, []) if isinstance(h, list) and len(h) == 2 and maintenant - h[0] < 3600]
        if not hist or hist[-1][1] != nr:
            hist.append([maintenant, nr])
        hist_tous[u] = hist[-60:]
        n = max(0, nr - min(h[1] for h in hist)) if hist else 0
        if n >= 3 or actif == "failed":
            en_boucle.append(u[:-len(".service")])
            if _une_fois(etat, "boucle:" + u, 3600, maintenant):
                alerter("critique", "msg.service_en_boucle", "service du pare-feu en boucle ou en échec",
                        service=u[:-len(".service")], n=n, etat=actif or "?")
    for u in list(hist_tous):
        if u not in unites:
            hist_tous.pop(u, None)
    # 18/12 (batteries du 17 et du 18/12) : une unité .path du produit (garde ARP des switchs, mise à jour automatique)
    # tombée en échec (« unit-start-limit-hit ») restait arrêtée jusqu'au redémarrage, sans rien signaler. Une .path
    # activée et « failed » est RELEVÉE (reset-failed puis start) et signalée comme un service en échec (même alerte,
    # même bandeau, mêmes 24 langues), au plus une alerte par heure et par unité.
    sortie = systemctl("list-unit-files", "ianpf-*.path", "--state=enabled", "--no-legend")
    for u in sorted({l.split()[0] for l in sortie.splitlines() if l.split() and l.split()[0].endswith(".path")}):
        actif = systemctl("show", "-p", "ActiveState", "--value", u)
        if actif == "failed":
            systemctl("reset-failed", u)
            systemctl("start", "--no-block", u)
            en_boucle.append(u)
            if _une_fois(etat, "boucle:" + u, 3600, maintenant):
                alerter("critique", "msg.service_en_boucle", "unité du pare-feu en échec (relevée)",
                        service=u, n=0, etat=actif)
    return ("en boucle : " + ", ".join(en_boucle))[:200] if en_boucle else "ok"


# ============================================================================================ RES-11 : horloge
def controle_horloge(etat, maintenant):
    if not C.horloge_fiable(0, maintenant) and _une_fois(etat, "horloge", 6 * 3600, maintenant):
        alerter("critique", "msg.horloge_non_synchronisee", "horloge non synchronisée")
        return "non synchronisée"
    return "ok"


# ============================================================================================ M5 : Suricata
def limites_suricata(mem_go):
    """Plafonds mémoire de Suricata PROPORTIONNELS à la RAM (aucune valeur propre à une machine) :
      flow.memcap                = 2 % de la RAM, entre 128 Mio et 2 Gio
      stream.memcap              = 2 % de la RAM, entre  64 Mio et 2 Gio
      stream.reassembly.memcap   = 6 % de la RAM, entre 256 Mio et 8 Gio
      stream.reassembly.depth    = 1 Mio (< 7,5 Go), 16 Mio (7,5 à 15 Go), 0 = sans limite de PROFONDEUR (>= 15 Go),
                                   la MÉMOIRE restant toujours bornée par le memcap ci-dessus.
    (flow/stream/réassemblage) 4 Go -> 128/81/256 Mio ; 8 Go -> 163/163/491 ; 16 Go -> 327/327/983 ; 32 Go -> 655/655/1966."""
    mo = max(1.0, float(mem_go)) * 1024

    def borne(x, a, b):
        return int(max(a, min(b, x)))
    return {"flow_memcap_mo": borne(mo * 0.02, 128, 2048),
            "stream_memcap_mo": borne(mo * 0.02, 64, 2048),
            "reassembly_memcap_mo": borne(mo * 0.06, 256, 8192),
            "depth": 0 if mem_go >= 15 else ("16mb" if mem_go >= 7.5 else "1mb")}


def appliquer_limites_suricata(c, mem_go):
    """À appeler par bin/ianpf-suricata-conf APRÈS sa boucle sur les sorties « eve-log » (sinon elle réécrirait la
    sortie stats.json en eve.json). Pose les plafonds, le comportement FERMÉ à la limite et les compteurs « stats »."""
    L = limites_suricata(mem_go)
    c.setdefault("flow", {})["memcap"] = f"{L['flow_memcap_mo']} MiB"
    st = c.setdefault("stream", {})
    st["memcap"] = f"{L['stream_memcap_mo']} MiB"
    ra = st.setdefault("reassembly", {})
    ra["memcap"] = f"{L['reassembly_memcap_mo']} MiB"
    ra["depth"] = L["depth"]
    # plafond atteint = flux COUPÉ (IPS), jamais laissé passer sans inspection ; « auto » vaut déjà drop-flow en IPS,
    # on l'écrit explicitement pour que ça ne dépende pas d'un défaut de version
    st["memcap-policy"] = "drop-flow"
    ra["memcap-policy"] = "drop-flow"
    c["flow"]["memcap-policy"] = "drop-packet"           # pas de flux à couper : le paquet est jeté
    c.setdefault("defrag", {})["memcap-policy"] = "drop-packet"
    # compteurs (aucune donnée personnelle) toutes les 60 s dans un fichier À PART, lu par l'agent
    c["stats"] = {"enabled": True, "interval": 60}
    sorties = [s for s in c.get("outputs", []) if not (isinstance(s, dict) and "eve-log" in s
                                                        and (s["eve-log"] or {}).get("filename") == "stats.json")]
    for s in sorties:                                    # captures de paquets : jamais sur disque (RES-1)
        for k in ("pcap-log", "file-store"):
            if isinstance(s, dict) and isinstance(s.get(k), dict):
                s[k]["enabled"] = False
    sorties.append({"eve-log": {"enabled": True, "filetype": "regular", "filename": "stats.json",
                                "types": [{"stats": {"totals": True, "threads": False, "deltas": False}}]}})
    c["outputs"] = sorties
    return L


def _compteurs(d, prefixe=""):
    """Aplatit les compteurs « stats » de Suricata : {"tcp.segment_memcap_drop": 12, …}."""
    out = {}
    for k, v in (d or {}).items():
        nom = f"{prefixe}{k}"
        if isinstance(v, dict):
            out.update(_compteurs(v, nom + "."))
        elif C._nombre(v):
            out[nom] = v
    return out


def depassement(nom):
    """Compteur qui signale un plafond mémoire ATTEINT (noms des versions 7 et 8 de Suricata)."""
    n = nom.lower()
    if n.endswith(("memuse", "memcap_mo")):
        return False
    # P29 (15/12) : « memcap.pressure » et « memcap.pressure_max » (Suricata 8) sont des JAUGES (pourcentage du plafond
    # occupé), pas des compteurs de dépassement. Leur hausse sous la charge (0 -> 3 %) déclenchait « plafond mémoire
    # atteint, flux COUPÉS » alors qu'aucun paquet n'était jeté (passage 29, 14:56 : drop_reason.*_memcap = 0).
    if n.startswith("memcap.pressure") or n.endswith((".pressure", ".pressure_max")):
        return False
    return "memcap" in n or "emerg_mode_entered" in n


class SuiviStats:
    """Lit les lignes de stats.json (une par minute) ; écart d'un compteur de dépassement -> alerte critique."""

    def __init__(self, fichier=None, delai=3600):
        self.prec = {}
        self.fichier = fichier or _f("suricata-compteurs.json")
        self.delai = delai
        self.derniere = 0.0
        self.cumul = 0

    def traiter(self, ev, maintenant=None):
        if not isinstance(ev, dict) or ev.get("event_type") != "stats":
            return None
        maintenant = maintenant or time.time()
        tout = _compteurs(ev.get("stats"))
        deltas = {}
        for k, v in tout.items():
            if depassement(k):
                p = self.prec.get(k)
                d = v if p is None or v < p else v - p          # Suricata relancé : compteurs repartis de 0
                if p is None:
                    d = 0                                       # première lecture : référence, pas une alerte
                if d > 0:
                    deltas[k] = d
                self.prec[k] = v
        etat = _lire_json(self.fichier)
        hist = [h for h in etat.get("depassements", []) if isinstance(h, list) and maintenant - h[0] < 86400]
        if deltas:
            n = int(sum(deltas.values()))
            hist.append([maintenant, n])
            self.cumul += n
            if maintenant - self.derniere >= self.delai:
                self.derniere = maintenant
                resume = ", ".join(f"{k}={int(v)}" for k, v in sorted(deltas.items()))[:280]
                alerter("critique", "msg.inspection_memoire_pleine", "inspection : mémoire de Suricata pleine",
                        compteurs=f"{self.cumul} en tout : {resume}")
                self.cumul = 0
        memoire = {k: int(v) for k, v in tout.items() if k.endswith("memuse")}
        _ecrire_json(self.fichier, {"ts": maintenant, "memoire": memoire,
                                    "depassements_24h": int(sum(h[1] for h in hist)),
                                    "dernier_depassement": hist[-1][0] if hist else 0,
                                    "depassements": hist[-1440:],
                                    "totaux": {k: int(v) for k, v in tout.items() if depassement(k)}})
        return deltas


# ============================================================================================ garde (chaque minute)
def garde(maintenant=None):
    """Lancé par bin/ianpf-inspection-garde (root, chaque minute) : contrôles qui ne dépendent PAS de l'agent."""
    maintenant = maintenant or time.time()
    etat = _lire_json(_f("resilience-garde.json"))
    res = {}
    for nom, f in (("disque", lambda: controle_disque(maintenant=maintenant).get("niveau")),
                   ("agent", lambda: controle_agent(etat, maintenant)),
                   ("regles", lambda: controle_regles(etat, maintenant)),
                   ("services", lambda: controle_services(etat, maintenant)),
                   ("horloge", lambda: controle_horloge(etat, maintenant))):
        try:
            res[nom] = f()
        except Exception as x:
            res[nom] = f"erreur : {x}"
            _syslog(f"garde résilience, contrôle {nom} impossible : {x}")
    etat["dernier"] = {"ts": maintenant, **{k: str(v)[:200] for k, v in res.items()}}
    _ecrire_json(_f("resilience-garde.json"), etat, mode=0o600)
    return res


if __name__ == "__main__":
    # P32F / AA-M1 (vérification de 9646e3b) : appel égaré hors root = sortie propre AVANT toute écriture
    sys.modules["ianpf_variables"].exiger_root("ianpf_resilience.py")
    if "--garde" in sys.argv:
        print(json.dumps(garde(), ensure_ascii=False))
    elif "--disque" in sys.argv:
        print(json.dumps(controle_disque(), ensure_ascii=False))
    elif "--limites" in sys.argv:
        g = float(sys.argv[sys.argv.index("--limites") + 1]) if len(sys.argv) > sys.argv.index("--limites") + 1 else 8
        print(json.dumps(limites_suricata(g)))
    else:
        print("usage : ianpf_resilience.py --garde | --disque | --limites <Go>", file=sys.stderr)
        sys.exit(2)
