#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE : nettoyeur des boîtes face à Rspamd 3.8 (universe) ET 4.x (dépôt de l'éditeur,
# DUR-6). Aucun Rspamd n'est lancé : les réponses du contrôleur sont simulées.
#   1. apprentissage (/learnspam, /learnham) : 401/403 (empreinte du contrôleur mal formée, refus total depuis 4.1.4)
#      et 429 (limite d'échecs, 4.1.5) donnent False, une seule ligne de journal SANS le mot de passe, et une pause ;
#      un autre refus (400 « trop peu de mots ») ne met pas en pause ;
#   2. modèles etc/rspamd/local.d : seulement des options documentées en 3.x ET 4.x (voir docs/SOURCES-PAQUETS.md § 2.6).
#   python3 banc/essai-courrier-rspamd4.py   → code 0 si tout passe
# Licence : GPL-3.0-or-later
import io, os, re, sys, contextlib, urllib.error

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ETC = os.path.join(RACINE, "etc") if os.path.isdir(os.path.join(RACINE, "etc")) else os.path.join(RACINE, "etc-modeles")  # copie installée : etc-modeles
sys.path.insert(0, os.path.join(RACINE, "agent"))
import ianpf_courrier as CO   # noqa: E402

ok, ko = 0, 0


def verifier(nom, cond, detail=""):
    global ok, ko
    ok, ko = (ok + 1, ko) if cond else (ok, ko + 1)
    print("OK   " if cond else "ECHEC", nom, "" if cond else detail)


MDP = "mot-de-passe-secret-essai-0123"
os.environ["IANPF_RSPAMD_MDP"] = MDP
appels = []


def simuler(code):
    def faux_local(methode, url, corps, entetes, delai=60):
        appels.append(url)
        if code == 200:
            return b'{"success": true}'
        raise urllib.error.HTTPError(url, code, "refus", {}, None)
    CO._local = faux_local


def apprendre():
    sortie = io.StringIO()
    # SORTIE JSON (10/12/2026) : le journal du nettoyeur va sur la sortie d'ERREUR (la sortie standard ne porte que
    # les réponses JSON) ; les deux sont lues, le contrôle reste le même (une ligne, motif lisible, sans mot de passe)
    with contextlib.redirect_stdout(sortie), contextlib.redirect_stderr(sortie):
        r = CO.rspamd_apprendre(b"Subject: x\r\n\r\ncorps", False)
    return r, sortie.getvalue()


def remise_a_zero():
    CO._APPRENTISSAGE.update(pause_jusqu_a=0.0, dernier_refus="")
    appels.clear()


remise_a_zero(); simuler(200)
r, j = apprendre()
verifier("200 : apprentissage accepté", r is True and appels[-1].endswith("/learnham"), (r, appels))

remise_a_zero(); simuler(403)
r, j = apprendre()
verifier("403 (empreinte mal formée, Rspamd 4.1.4+) : False, motif lisible", r is False and "mot_de_passe_refuse" in j, j)
verifier("403 : le mot de passe n'apparaît JAMAIS dans le journal", MDP not in j, j)
n = len(appels)
r, j2 = apprendre()
verifier("403 : pause, le contrôleur n'est pas sollicité de nouveau", r is False and len(appels) == n and j2 == "", (len(appels), j2))

remise_a_zero(); simuler(429)
r, j = apprendre()
verifier("429 (limite d'échecs, Rspamd 4.1.5+) : False, pause", r is False and "trop_de_refus" in j
         and CO._APPRENTISSAGE["pause_jusqu_a"] > 0, j)

remise_a_zero(); simuler(400)
r, j = apprendre()
r2, j2 = apprendre()
verifier("400 (trop peu de mots, M14b) : False SANS pause, journal une seule fois",
         r is False and r2 is False and len(appels) == 2 and j2 == "" and CO._APPRENTISSAGE["pause_jusqu_a"] == 0, (appels, j, j2))

remise_a_zero(); simuler(403); apprendre()
CO._APPRENTISSAGE["pause_jusqu_a"] = 0.0; simuler(200)
r, j = apprendre()
verifier("retour à la normale après la pause", r is True and CO._APPRENTISSAGE["dernier_refus"] == "", CO._APPRENTISSAGE)

# ------------------------------------------------------------------ modèles Rspamd
D = os.path.join(ETC, "rspamd", "local.d")


def lire(n):
    with open(os.path.join(D, n), encoding="utf-8") as f:
        return re.sub(r"#.*", "", f.read())


av = lire("antivirus.conf")
verifier("antivirus : options documentées 3.x/4.x seulement",
         set(re.findall(r"^\s*([a-z_]+)\s*=", av, re.M)) <= {"scan_mime_parts", "scan_text_mime", "scan_image_mime", "symbol",
                                                            "type", "action", "message", "servers", "timeout", "retransmits", "max_size"},
         re.findall(r"^\s*([a-z_]+)\s*=", av, re.M))
verifier("antivirus : symbole CLAM_VIRUS → échec CLAM_VIRUS_FAIL (« {SYMBOL}_FAIL ») utilisé par force_actions",
         'symbol = "CLAM_VIRUS"' in av and "CLAM_VIRUS_FAIL" in lire("force_actions.conf"))
fa = lire("force_actions.conf")
verifier("force_actions : ni honor_action ni require_action (pas de post-filtre), aucun composite propre au produit",
         "honor_action" not in fa and "require_action" not in fa)
verifier("force_actions : aucun symbole fusionné ou retiré en 4.1 (MX_NXDOMAIN, MX_MISSING, MX_BOGON_ONLY)",
         not re.search(r"MX_NXDOMAIN|MX_MISSING|MX_BOGON_ONLY", fa))
verifier("force_actions : pas de clé « priority » (inconnue en 3.8, introduite en 4.2.3)", "priority" not in fa)
verifier("liste grise coupée (enabled = false, valable 3.x et 4.x)", re.search(r"enabled\s*=\s*false", lire("greylist.conf")) is not None)
px = lire("worker-proxy.inc")
verifier("proxy milter : ni « ssl = true » (retiré en 4.0) ni token_bucket", "ssl" not in px and "token_bucket" not in px)
verifier("nettoyeur : module « mx_check » coupé par Settings (symboles MX fusionnés en 4.1, requêtes DNS)",
         "mx_check" in CO.RSPAMD_SANS_RESEAU["groups_disabled"] and "fuzzy" in CO.RSPAMD_SANS_RESEAU["groups_disabled"])

# COU-8 (passage 12, 10/12/2026 : archive MaxFiles -> 451 « momentanement indisponible ») : simulation de
# lua_scanners/common.lua yield_result (3.8 et 4.x) : « fail » -> symbol_fail, puis patterns_fail ; détection ->
# symbol, puis patterns. Texte rendu par clamav.lua pour une limite dépassée : « Limits Exceeded: <nom ClamAV> ».
def bloc(txt, nom):
    m = re.search(nom + r"\s*\{(.*?)\}", txt, re.S)
    return dict(re.findall(r"(\w+)\s*=\s*'([^']*)'", m.group(1))) if m else {}


def symbole(rendu, echec):
    motifs = bloc(av, "patterns_fail" if echec else "patterns")
    for s, rx in motifs.items():
        if re.search(rx, rendu):
            return s
    return "CLAM_VIRUS_FAIL" if echec else "CLAM_VIRUS"


def action(sym):
    for nom, corps in re.findall(r"(\w+)\s*\{([^{}]*)\}", fa):
        ex = re.search(r'expression\s*=\s*"([^"]*)"', corps)
        if ex and sym in re.split(r"[\s|&()!]+", ex.group(1)):
            a = re.search(r'action\s*=\s*"([^"]*)"', corps)
            msg = re.search(r'message\s*=\s*"([^"]*)"', corps)
            return a.group(1) if a else "", msg.group(1) if msg else ""
    return "", ""


s1 = symbole("Limits Exceeded: Heuristics.Limits.Exceeded.MaxFiles", True)
a1, m1 = action(s1)
verifier("COU-8 archive au-delà des limites (rendue en ÉCHEC par Rspamd) : refus DÉFINITIF (reject), message clair en ASCII",
         a1 == "reject" and s1 != "CLAM_VIRUS_FAIL" and m1.isascii() and "analyser" in m1, (s1, a1, m1))
s2 = symbole("Heuristics.Encrypted.Zip", False)
verifier("COU-8 archive chiffrée : refus définitif (reject)", action(s2)[0] == "reject", (s2, action(s2)))
s3 = symbole("failed to connect: Connection refused", True)
a3, m3 = action(s3)
verifier("COU-8 vraie panne de clamd (connexion refusée) : refus TEMPORAIRE (soft reject, 451), jamais un refus définitif",
         s3 == "CLAM_VIRUS_FAIL" and a3 == "soft reject", (s3, a3))
verifier("COU-8 vraie panne de clamd : alerte « Antivirus du courrier inactif » par la garde (ianpf_antivirus_garde)",
         os.path.isfile(os.path.join(RACINE, "agent", "ianpf_antivirus_garde.py"))
         and "msg.inspection_antivirus_inactif" in open(os.path.join(RACINE, "agent", "ianpf_antivirus_garde.py"), encoding="utf-8").read())

print(f"\n{ok} réussi(s), {ko} échec(s)")
sys.exit(1 if ko else 0)
