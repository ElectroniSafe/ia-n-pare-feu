#!/usr/bin/env python3
# IA-N Pare-feu — canal des CORRECTIFS DE SÉCURITÉ (22/12/2026), sans abonnement ni portail.
#
# Chaque version publiée porte un petit fichier SIGNÉ « SECURITE » (clé des versions, Ed25519) qui donne la
# VERSION MINIMALE SÛRE : toute box plus ancienne a un défaut de sécurité corrigé dans cette version.
#   IA-N Pare-feu securite 1
#   version 0.4.3
# La box LIT ce fichier (elle n'envoie rien ; la source voit seulement son adresse IP, comme pour tout
# téléchargement) aux mêmes sources que les mises à jour (MAJ_URL, miroirs, GitHub Releases, Codeberg), vérifie la
# signature (ianpf-maj verifier-signature : même chaîne de confiance que les archives), puis selon MAJ_SECURITE :
#   auto    (défaut)  installe SEULE cette version précise (ianpf-maj telecharger + installer : signature, SBOM,
#                     sommes, plancher anti-retour, contrôle de santé, retour automatique) ; les versions de
#                     nouveautés restent à la main : seule une version désignée par SECURITE s'installe seule ;
#   avertir           prévient (évènement + alerte), n'installe rien ;
#   non               ne vérifie plus rien (aucune connexion de ce canal).
# Report temporaire : « reporter 24|72|168 » (heures) ; « reporter 0 » annule le report.
# Alerte (évènement + prevenir) si la vérification échoue plus de MAJ_SECURITE_ALERTE_J jours (défaut 3 : fichier
# introuvable, réseau coupé), et tout de suite (au plus une fois par jour) si une signature est fausse.
# Un échec du canal ne met JAMAIS l'unité en échec (code 0) : la protection de la box n'en dépend pas.
#   ianpf_maj_securite.py controler          (ianpf-maj-securite.service, minuteur)
#   ianpf_maj_securite.py installer <v>      (lancé par « controler » dans l'unité ianpf-maj-operation)
#   ianpf_maj_securite.py reporter <heures>  (service d'actions : 0, 24, 72 ou 168)
#   ianpf_maj_securite.py etat               (JSON)
# Licence : GPL-3.0-or-later
import json, os, re, subprocess, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ianpf_commun as C  # noqa: E402

# chemins de remplacement : essais seulement (compte sans droits, ou root sur le banc : MODE=banc) ; ignorés sinon
_ESSAI = os.geteuid() != 0 or C.lire_conf().get("MODE") == "banc"


def _chemin(var, defaut):
    v = os.environ.get(var, "") if _ESSAI else ""
    return v if v.startswith("/") else defaut


LIEN = _chemin("IANPF_MAJ_LIEN", "/opt/ianpf")
MAJ_BIN = _chemin("IANPF_MAJ_BIN", "/opt/ianpf/bin/ianpf-maj")
DOSSIER = "/var/lib/ianpf/maj"
ETAT = _chemin("IANPF_MAJ_SECU_ETAT", os.path.join(DOSSIER, "securite.json"))
DEPOT = _chemin("IANPF_MAJ_DEPOT", os.path.join(DOSSIER, "depot"))
CYCLES = _chemin("IANPF_MAJ_SECU_CYCLES", os.path.join(DOSSIER, "securite-cycles.jsonl"))
CYCLES_MAX = 500
UNITE_OP = "ianpf-maj-operation"
RE_V = re.compile(r"\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[a-z0-9]{1,16})?")
MODES = ("auto", "avertir", "non")
REPORTS_H = (0, 24, 72, 168)
JOUR = 86400
CURL = ["curl", "-fsSL", "--proto", "=https", "--proto-redir", "=https", "--max-redirs", "5", "--tlsv1.2",
        "--connect-timeout", "15", "--max-time", "30", "-A", "IA-N-Pare-feu-securite/1"]


# ------------------------------------------------------------------ réglages et état
def reglages():
    c = C.lire_conf()
    mode = str(c.get("MAJ_SECURITE", "auto") or "auto").strip().lower()
    mode = {"oui": "auto"}.get(mode, mode)
    if mode not in MODES:
        mode = "auto"
    try:
        j = int(str(c.get("MAJ_SECURITE_ALERTE_J", "3") or "3"))
    except ValueError:
        j = 3
    return mode, min(max(j, 1), 30)


def lire_etat():
    try:
        with open(ETAT, encoding="utf-8") as f:
            e = json.load(f)
        return e if isinstance(e, dict) else {}
    except (OSError, ValueError):
        return {}


def ecrire_etat(e):
    os.makedirs(os.path.dirname(ETAT), exist_ok=True)
    fd, t = tempfile.mkstemp(dir=os.path.dirname(ETAT), prefix=".securite.")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(e, f, ensure_ascii=False, sort_keys=True)
    os.chmod(t, 0o644)   # lu par l'interface (via le service d'actions) : aucun secret dedans
    os.replace(t, ETAT)


def version_courante():
    try:
        cible = os.readlink(LIEN).rstrip("/")
    except OSError:
        return ""
    v = os.path.basename(cible)
    return v if RE_V.fullmatch(v) else ""


def cle_version(v):
    m = re.fullmatch(r"(\d{1,4})\.(\d{1,4})\.(\d{1,4})(?:-([a-z0-9]{1,16}))?", v or "")
    if not m:
        return None
    return (int(m[1]), int(m[2]), int(m[3]), 0 if m[4] else 1, m[4] or "")


def plus_recente(a, b):
    ka, kb = cle_version(a), cle_version(b)
    return ka is not None and kb is not None and ka > kb


def evenement(gravite, cle, alerte=False, **p):
    try:
        C.evenement(gravite, "maj", "box", cle, auteur="correctifs-securite", **p)
        if alerte:   # texte traduit (clé msg.maj_secu_* : CLES_PANNE_BOX), versions et sources seulement
            C.prevenir("correctif de sécurité", cle, attendre=True, gravite=gravite, cle=cle, params=p)
    except Exception as x:   # le journal ou l'envoi ne doit jamais arrêter le contrôle
        print("évènement non écrit :", x, file=sys.stderr)


# ------------------------------------------------------------------ journal des vérifications (22/12/2026)
def _utc(t=None):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() if t is None else t))


def declencheur():
    """Qui a lancé ce contrôle : minuteur (systemd ≥ 250 pose TRIGGER_UNIT et l'heure réelle du départ) ou main."""
    u = os.environ.get("TRIGGER_UNIT", "")
    # 22/12/2026 : TRIGGER_TIMER_REALTIME_USEC et TRIGGER_TIMER_MONOTONIC_USEC gardent le 1er départ après
    # l'activation du minuteur (mesuré sur systemd 259) : l'heure réelle du départ est celle du démarrage de ce
    # processus, lancé par le minuteur (/proc/self/stat, champ 22, + heure de démarrage de la machine)
    depart = None
    try:
        champs = open("/proc/self/stat").read().rsplit(")", 1)[1].split()
        btime = next(int(l.split()[1]) for l in open("/proc/stat") if l.startswith("btime "))
        depart = btime + int(champs[19]) / os.sysconf("SC_CLK_TCK")
    except (OSError, ValueError, IndexError, StopIteration):
        depart = time.time()
    return {"minuteur": u if re.fullmatch(r"[\w@.-]{1,80}", u) else None,
            "depart_utc": _utc(depart) if depart else None, "manuel": not u}


def journal_cycle(d):
    """Une ligne JSON par vérification ou installation (versions, sources, décisions ; aucune donnée personnelle),
    500 dernières gardées. Lu par les preuves et par l'administrateur ; jamais envoyé."""
    try:
        os.makedirs(os.path.dirname(CYCLES), exist_ok=True)
        lignes = []
        if os.path.exists(CYCLES):
            lignes = open(CYCLES, encoding="utf-8", errors="replace").read().splitlines()[-(CYCLES_MAX - 1):]
        lignes.append(json.dumps({"t_utc": _utc(), **d}, ensure_ascii=False, sort_keys=True))
        tmp = CYCLES + ".tmp"
        with open(tmp, "w", encoding="utf-8") as x:
            x.write("\n".join(lignes) + "\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, CYCLES)
    except OSError as x:
        print("journal des vérifications non écrit :", x, file=sys.stderr)


# ------------------------------------------------------------------ lecture des sources
def sources():
    try:
        r = subprocess.run([MAJ_BIN, "sources"], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return []
    out = []
    for l in r.stdout.splitlines():
        p = l.strip().split("|")
        if len(p) == 3 and re.fullmatch(r"[A-Za-z_]{1,16}", p[0]) and p[1].startswith("https://") and p[2].startswith("https://"):
            out.append(tuple(p))
    return out


def telecharger(url, dest, maxi):
    try:
        r = subprocess.run(CURL + ["--max-filesize", str(maxi), "-o", dest, url], capture_output=True, timeout=45)
    except (OSError, subprocess.TimeoutExpired):
        return "reseau"
    if r.returncode == 0 and os.path.isfile(dest) and 0 < os.path.getsize(dest) <= maxi:
        return ""
    return "introuvable" if r.returncode == 22 else "reseau"   # 22 : réponse HTTP d'erreur (404…)


def lire_numero(chemin):
    """Fichier DERNIERE (« 1.2.3 ») ou réponse JSON d'une forge (« tag_name »)."""
    try:
        t = open(chemin, encoding="utf-8", errors="replace").read(262144).strip()
    except OSError:
        return ""
    if t.startswith("{"):
        try:
            t = str(json.loads(t).get("tag_name", ""))
        except (ValueError, AttributeError):
            return ""
    t = t.splitlines()[0].strip() if t else ""
    t = t[1:] if t.startswith("v") else t
    return t if RE_V.fullmatch(t) else ""


def lire_securite(chemin):
    """Version minimale sûre d'un fichier SECURITE (signature déjà vérifiée), ou ""."""
    try:
        lignes = [l.strip() for l in open(chemin, encoding="utf-8").read(4096).splitlines() if l.strip()]
    except (OSError, UnicodeDecodeError):
        return ""
    if not lignes or lignes[0] != "IA-N Pare-feu securite 1":
        return ""
    for l in lignes[1:]:
        m = re.fullmatch(r"version (\S+)", l)
        if m and RE_V.fullmatch(m[1]):
            return m[1]
    return ""


DETAILS = []   # détail par source du dernier contrôle (journal des vérifications)


def lire_sources(trav):
    """-> (versions sûres signées [(source, version)], causes d'échec {source: cause}, sources à signature fausse)."""
    bonnes, causes, fausses = [], {}, []
    for nom, u_num, gabarit in sources():
        det = {"source": nom, "numero_publie": None, "catalogue_lu": None, "signature_catalogue": None,
               "version_securite": None, "cause": None}
        DETAILS.append(det)
        num = os.path.join(trav, nom + ".num")
        c = telecharger(u_num, num, 262144)
        if c:
            causes[nom] = det["cause"] = c
            continue
        n = lire_numero(num)
        if not n:
            causes[nom] = det["cause"] = "introuvable"
            continue
        det["numero_publie"] = n
        f, s = os.path.join(trav, nom + ".securite"), os.path.join(trav, nom + ".securite.sig")
        base = gabarit.replace("{V}", n)
        c = telecharger(base.replace("{F}", "SECURITE"), f, 4096) or telecharger(base.replace("{F}", "SECURITE.sig"), s, 64)
        if c:
            causes[nom] = det["cause"] = c
            continue
        det["catalogue_lu"] = "SECURITE"
        try:
            r = subprocess.run([MAJ_BIN, "verifier-signature", f, s], capture_output=True, text=True, timeout=30)
            ok = r.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            ok = False
        det["signature_catalogue"] = "ok" if ok else "ko"
        if not ok:
            causes[nom] = det["cause"] = "signature"
            fausses.append(nom)
            continue
        v = lire_securite(f)
        if not v:
            causes[nom] = det["cause"] = "format"   # signé mais illisible : traité comme non fiable
            fausses.append(nom)
            continue
        det["version_securite"] = v
        bonnes.append((nom, v))
    return bonnes, causes, fausses


# ------------------------------------------------------------------ contrôle (minuteur)
def operation_en_cours():
    try:
        r = subprocess.run(["systemctl", "is-active", UNITE_OP], capture_output=True, text=True, timeout=10)
        return r.stdout.strip() in ("active", "activating", "reloading")
    except (OSError, subprocess.TimeoutExpired):
        return True


def controler():
    DETAILS.clear()
    c = {"type": "verification", "declencheur": declencheur(), "version_avant": version_courante()}
    try:
        d = _controler(c)
    except Exception as x:   # le journal dit aussi un contrôle cassé
        c["decision"], c["raison"] = "erreur", type(x).__name__
        raise
    finally:
        c["sources"] = list(DETAILS)
        journal_cycle(c)
    return d


def _controler(c):
    maintenant = time.time()
    mode, alerte_j = reglages()
    e = lire_etat()
    e.setdefault("cree", maintenant)
    e.update(mode=mode, dernier_essai=maintenant, version_courante=version_courante())
    c["mode"] = mode
    if mode == "non":
        e.update(resultat="desactive", attente="")
        ecrire_etat(e)
        c["decision"] = "desactivee"
        return 0
    with tempfile.TemporaryDirectory(prefix="ianpf-securite-") as trav:
        bonnes, causes, fausses = lire_sources(trav)
    # signature fausse : dit tout de suite (au plus une fois par jour), même si une autre source est valide
    if fausses and maintenant - float(e.get("alerte_signature", 0) or 0) > JOUR:
        evenement("important", "msg.maj_secu_signature", alerte=True, source=", ".join(fausses)[:60])
        e["alerte_signature"] = maintenant
    if not bonnes:
        cause = "signature" if fausses else ("introuvable" if "introuvable" in causes.values() else "reseau")
        e.update(resultat="echec", cause=cause)
        depuis = float(e.get("dernier_succes") or e.get("cree") or maintenant)
        if maintenant - depuis > alerte_j * JOUR and maintenant - float(e.get("alerte_injoignable", 0) or 0) > JOUR:
            evenement("important", "msg.maj_secu_injoignable_" + cause, alerte=True,
                      jours=str(int((maintenant - depuis) // JOUR)))
            e["alerte_injoignable"] = maintenant
            e["en_alerte"] = True
            c["alerte_emise"] = "msg.maj_secu_injoignable_" + cause
        ecrire_etat(e)
        c["decision"] = "refusee" if cause == "signature" else "echec_consultation"
        c["raison"] = cause
        return 0
    if e.pop("en_alerte", False):
        evenement("info", "msg.maj_secu_retablie")
    e.pop("alerte_injoignable", None)
    cible = max((v for _s, v in bonnes), key=cle_version)
    e.update(resultat="ok", cause="", dernier_succes=maintenant, version_sure=cible,
             sources=sorted({s for s, _v in bonnes}))
    cur = e["version_courante"]
    c["version_proposee"] = cible
    if not cur or not plus_recente(cible, cur):
        e["attente"] = ""
        ecrire_etat(e)
        # une version plus récente publiée mais NON marquée sécurité : ignorée (nouveauté, à la main)
        pub = [x["numero_publie"] for x in DETAILS if x.get("numero_publie")]
        plus = [n for n in pub if cur and plus_recente(n, cur)]
        c["decision"] = "ignoree" if plus else "deja_a_jour"
        if plus:
            c["raison"] = "version publiée %s non marquée sécurité" % max(plus, key=cle_version)
        return 0
    e["attente"] = cible
    deja = e.get("annonce") == cible
    e["annonce"] = cible
    if mode == "avertir":
        if not deja:
            evenement("important", "msg.maj_secu_disponible", alerte=True, version=cible, courante=cur)
        ecrire_etat(e)
        c["decision"], c["raison"] = "signalee", "mode avertir"
        return 0
    jusqu = float(e.get("report_jusqu", 0) or 0)
    if jusqu > maintenant:
        if e.get("report_annonce") != cible:
            evenement("important", "msg.maj_secu_reportee", alerte=True, version=cible,
                      jusqu=time.strftime("%Y-%m-%d %H:%M", time.localtime(jusqu)))
            e["report_annonce"] = cible
        ecrire_etat(e)
        c["decision"], c["echeance_utc"] = "differee", _utc(jusqu)
        return 0
    # version déjà essayée et revenue en arrière (ou refusée) : pas de nouvel essai avant 24 h
    if e.get("echec_version") == cible and maintenant - float(e.get("echec_t", 0) or 0) < JOUR:
        ecrire_etat(e)
        c["decision"], c["raison"] = "ignoree", "échec de cette version il y a moins de 24 h"
        return 0
    if operation_en_cours():
        ecrire_etat(e)
        c["decision"], c["raison"] = "ignoree", "opération de mise à jour déjà en cours"
        return 0
    c["decision"] = "installation_lancee"
    e["lancee"] = maintenant
    ecrire_etat(e)
    try:   # unité à part : l'installation relance les services, jamais celui qui la mène
        subprocess.run(["systemd-run", "--quiet", "--collect", "--unit=" + UNITE_OP,
                        "--description=IA-N Pare-feu - correctif de securite automatique",
                        sys.executable, "-I", os.path.abspath(__file__), "installer", cible],
                       capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as x:
        print("lancement impossible :", x, file=sys.stderr)
    return 0


# ------------------------------------------------------------------ installation (unité ianpf-maj-operation)
def installer(v):
    c = {"type": "installation", "version_proposee": v, "version_avant": version_courante(),
         "archive_telechargee": None, "signature_archive": None}
    try:
        return _installer(v, c)
    finally:
        c["version_active_apres"] = version_courante()
        journal_cycle(c)


def _installer(v, c):
    if not RE_V.fullmatch(v or ""):
        c["decision"] = "refusee"
        return 2
    avant = version_courante()
    e = lire_etat()
    err = ""
    try:
        r = subprocess.run([MAJ_BIN, "telecharger", v], capture_output=True, text=True, timeout=1200)
        rc, err = r.returncode, r.stderr or ""
    except (OSError, subprocess.TimeoutExpired):
        rc = 4
    c["archive_telechargee"] = rc == 0 or "REFUSÉE" in err
    c["signature_archive"] = "ok" if rc == 0 else ("ko" if "REFUSÉE" in err else None)
    if rc != 0:
        c["raison"] = (err.strip().splitlines() or [""])[-1][:200]
    if rc != 0 and "REFUSÉE" in err:
        # une source a servi une archive non signée, mal signée ou modifiée : refus nommé, rien installé, alerte ;
        # nouvel essai dans 24 h (une source honnête peut l'avoir corrigée)
        e.update(dernier_install=time.time(), dernier_install_resultat="refusee", echec_version=v, echec_t=time.time())
        evenement("important", "msg.maj_secu_refusee", alerte=True, version=v)
        ecrire_etat(e)
        c["decision"] = "refusee"
        return 1
    if rc != 0:   # réseau ou source : réessayé au prochain contrôle (la box reste protégée par la version en place)
        if e.get("attente_annonce") != v:   # une fois par version (contrôle toutes les 6 h : pas de répétition)
            evenement("info", "msg.maj_secu_attente", version=v)
            e["attente_annonce"] = v
        e.update(dernier_install=time.time(), dernier_install_resultat="telechargement")
        ecrire_etat(e)
        c["decision"] = "echec_telechargement"
        return 1
    a = os.path.join(DEPOT, f"ianpf-{v}.tar.gz")
    try:
        r = subprocess.run([MAJ_BIN, "installer", a, a + ".sig"], capture_output=True, text=True, timeout=1500)
        rc = r.returncode
    except (OSError, subprocess.TimeoutExpired):
        rc = 4
    apres = version_courante()
    e = lire_etat()   # relu : l'opération a pu durer
    e.update(dernier_install=time.time(), version_courante=apres)
    if rc == 0 and apres == v:
        e.update(dernier_install_resultat="installee", attente="", echec_version="", installee=v, installee_avant=avant)
        evenement("important", "msg.maj_secu_installee", alerte=True, version=v, precedente=avant)
        c["decision"] = "installee"
    elif rc == 3:
        e.update(dernier_install_resultat="retour_automatique", echec_version=v, echec_t=time.time())
        evenement("critique", "msg.maj_secu_retour", alerte=True, version=v, precedente=avant)
        c["decision"] = "retour_arriere"
        c["raison"] = ((r.stdout or "") + (r.stderr or "")).strip().splitlines()[-1][:200] if isinstance(r, subprocess.CompletedProcess) and ((r.stdout or "") + (r.stderr or "")).strip() else None
    else:
        e.update(dernier_install_resultat="refusee", echec_version=v, echec_t=time.time())
        evenement("important", "msg.maj_secu_refusee", alerte=True, version=v)
        c["decision"] = "refusee"
    ecrire_etat(e)
    return 0 if rc == 0 else 1


# ------------------------------------------------------------------ report (service d'actions)
def reporter(heures):
    if heures not in REPORTS_H:
        raise ValueError("report : 0, 24, 72 ou 168 heures")
    e = lire_etat()
    if heures == 0:
        e.pop("report_jusqu", None)
        e.pop("report_annonce", None)
        evenement("info", "msg.maj_secu_report_annule")
    else:
        e["report_jusqu"] = time.time() + heures * 3600
        e.pop("report_annonce", None)
        evenement("info", "msg.maj_secu_report", heures=str(heures),
                  jusqu=time.strftime("%Y-%m-%d %H:%M", time.localtime(e["report_jusqu"])))
    ecrire_etat(e)
    journal_cycle({"type": "report", "heures": heures, "echeance_utc": _utc(e["report_jusqu"]) if heures else None})
    return e


def main(argv):
    if len(argv) >= 2 and argv[1] == "controler":
        return controler()
    if len(argv) == 3 and argv[1] == "installer":
        return installer(argv[2])
    if len(argv) == 3 and argv[1] == "reporter":
        try:
            reporter(int(argv[2]))
        except ValueError as x:
            print(x, file=sys.stderr)
            return 2
        return 0
    if len(argv) == 2 and argv[1] == "etat":
        mode, j = reglages()
        print(json.dumps({**lire_etat(), "mode": mode, "alerte_jours": j}, ensure_ascii=False, sort_keys=True))
        return 0
    print(__doc__ or "usage : controler | installer <v> | reporter <h> | etat", file=sys.stderr)
    return 2


if __name__ == "__main__":
    # Appel égaré hors root = sortie propre AVANT toute écriture (lecture « etat » permise ; essai hors ligne du banc)
    if not (len(sys.argv) == 2 and sys.argv[1] == "etat") and not os.environ.get("IANPF_MAJ_SECU_ESSAI"):
        sys.modules["ianpf_variables"].exiger_root("ianpf_maj_securite.py", json_sortie=False)
    sys.exit(main(sys.argv))
