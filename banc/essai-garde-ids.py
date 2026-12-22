#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE (porte) : P14B-GARDE-IDS (10/12/2026). Ce jour-là, Suricata n'analysait plus
# RIEN depuis 08:12 (2 files écoutées sur 24, 4 paquets vus) : seule « 2 files sur 24 » est partie, jamais « Détection
# d'intrusion inactive » — la garde des files sortait (« exit 0 ») avant ce contrôle, et les paquets confiés étaient lus
# sur les seules files AVEC lecteur. L'administrateur croyait l'inspection partielle, elle était nulle.
# Le VRAI bin/ianpf-inspection-garde (depuis « alerter() » jusqu'à la fin) et le VRAI chemin d'alerte (ianpf_commun :
# évènement, courriel) sont joués avec des témoins : nft, files NFQUEUE, stats.json de Suricata, systemctl, sendmail.
#   I1  files 2/24 depuis plus de 3 min ET aucun paquet analysé depuis 10 min (paquets confiés : compteur nft qui
#       avance) -> les DEUX alertes critiques : msg.inspection_files_manquantes ET msg.inspection_detection_inactive
#       (cause « paquets »), même juste après une relance de Suricata
#   I2  texte des files : ce qui est RÉELLEMENT analysé (« 0 paquet(s) en 10 min », heure du dernier paquet vu)
#   I3  passage suivant : aucune nouvelle alerte (une ligne par heure au plus)
#   I4  courriel : 2 messages, objet attendu DANS LA LANGUE DU SITE (LANGUE=de), objet encodé, aucune donnée
#       personnelle (ni adresse IP, ni MAC, ni nom de machine), mode minimal (détail non choisi)
#   I5  bandeau : inspection-files.json porte paquets et dernier ; interface : « Protection en panne » (files ET
#       détection) et feu ROUGE
#   I6  24 langues : courriel.* et {paquets}/{dernier} dans msg.inspection_files_manquantes et pp.inspection_files
# Sur l'ancien code : I1 (détection jamais levée), I2, I4 et I6 échouent.
# Licence : GPL-3.0-or-later
import email, email.header, json, os, re, shutil, subprocess, sys, tempfile, time

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.environ.get("GI_RACINE") or os.path.dirname(ICI)
GARDE = os.environ.get("GI_GARDE") or os.path.join(RACINE, "bin", "ianpf-inspection-garde")
TMP = tempfile.mkdtemp(prefix="ianpf-garde-ids-")
OK = [0, 0]


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK   " if cond else "ECHEC"), nom, ("— " + str(detail)[:400]) if detail and not cond else "", flush=True)


def ecrire(nom, texte):
    p = os.path.join(TMP, nom)
    open(p, "w", encoding="utf-8").write(texte)
    return p


ETAT = os.path.join(TMP, "etat"); os.makedirs(ETAT)
LIB = os.path.join(TMP, "lib"); os.makedirs(LIB)
MAILS = os.path.join(TMP, "courriels"); os.makedirs(MAILS)
now = time.time()
conf = ecrire("ianpf.conf", 'MODE="banc"\nBOX_IP="10.99.0.1"\nBOX_RESEAU="10.99.0.0/24"\nLANGUE="de"\n'
                            'ALERTE_COURRIEL="alertes@banc-ianpf.test"\n')
nfq = ecrire("nfq.txt", "    0 2896836     0 2 65531     0     0        4  1\n    1 4110317899     0 2 65531     0     0        0  1\n")
regles = ecrire("ianpf.rules", 'alert tcp any any -> any any (msg:"x"; sid:1;)\n')
stats = os.path.join(TMP, "stats.json")
sendmail = ecrire("sendmail", "#!/bin/bash\ncat > \"%s/$(date +%%s%%N).eml\"\n" % MAILS)
os.chmod(sendmail, 0o755)
ruleset = ("table bridge ianpf {\n chain entree {\n }\n}\ntable inet ianpf {\n chain filtre {\n }\n chain box {\n }\n"
           " chain inspection {\n }\n}\n")
ecrire("ruleset.txt", ruleset)
compteur = os.path.join(TMP, "compteur")
open(compteur, "w").write("5000")
# état de la garde Suricata : 4 paquets vus, inchangés depuis 700 s ; dernier paquet VU il y a 2000 s
json.dump({"pkts": 4, "depuis": now - 700, "seq_ref": 100, "vu": now - 2000}, open(os.path.join(ETAT, "detection.json"), "w"))
open(os.path.join(ETAT, "manque-depuis"), "w").write("%d\n" % (now - 700))
dernier_attendu = time.strftime("%H:%M", time.localtime(now - 2000))

g = open(GARDE, encoding="utf-8").read().replace("\r", "")
corps = g[g.index("alerter() {"):].replace("/opt/ianpf/agent", os.path.join(RACINE, "agent"))
prelude = r'''set -u
ETAT=%(etat)s; Q=%(nfq)s; N=24; T=%(tmp)s
X() {
  case "$1" in
    nft) if [ "$2 $3" = "list ruleset" ]; then cat "$T/ruleset.txt"
         else echo "table inet ianpf {"; echo "  chain inspection {"
              echo "    meta l4proto { icmp, tcp, udp, ipv6-icmp } counter packets $(cat "$T/compteur") bytes 1 queue flags bypass to 0-23"
              echo "  }"; echo "}"; fi ;;
    cat) case "$2" in *bridge-nf-call*) echo 1 ;; *nf_conntrack_count) echo 10 ;; *nf_conntrack_max) echo 1000 ;; *) cat "$2" ;; esac ;;
    *) "$@" ;;
  esac
}
systemctl() {
  echo "$*" >> "$T/systemctl.log"
  case "$*" in
    "-q is-enabled ianpf-unbound") return 1 ;;
    "-q is-enabled ianpf-suricata") return 0 ;;
    *"-p NRestarts"*) echo 0 ;;
    *"-p MainPID"*) echo 4242 ;;
    *ActiveEnterTimestamp*) date -d "@$(( $(date +%%s) - 100 ))" ;;   # Suricata relancé il y a 100 s
    *) return 0 ;;
  esac
}
logger() { :; }
sleep() { :; }
timeout() { shift; "$@"; }
''' % {"etat": ETAT, "nfq": nfq, "tmp": TMP}
script = ecrire("garde.sh", prelude + corps)
env = dict(os.environ, IANPF_CONF=conf, IANPF_LANGUES=os.path.join(RACINE, "ui", "langues"),
           IANPF_EVTS=os.path.join(LIB, "evenements.jsonl"), IANPF_ETAT=os.path.join(LIB, "etat.json"),
           IANPF_VERROU=os.path.join(LIB, ".verrou"), IANPF_HORLOGE_FIABLE="1", IANPF_SENDMAIL=sendmail,
           IANPF_SURICATA_STATS=stats, IANPF_REGLES_MAISON=regles,
           # FIN-14BIS : jeu de référence embarqué tel qu'installé (son absence a sa cause propre, essai-integrite-regles)
           IANPF_REGLES_REFERENCE_FICHIER=os.path.join(RACINE, "regles", "reference-et-open.rules"),
           IANPF_INSPECTION_FILES=os.path.join(LIB, "inspection-files.json"),
           # état de la détection écrit par la garde : dans le dossier de l'essai, jamais dans /var/lib/ianpf
           IANPF_DETECTION_ETAT=os.path.join(LIB, "detection-etat.json"), PYTHONIOENCODING="utf-8")


def passe():
    ts = time.strftime("%Y-%m-%dT%H:%M:%S.000000+0100")
    open(stats, "w").write(json.dumps({"timestamp": ts, "event_type": "stats", "stats": {
        "detect": {"engines": [{"id": 0, "rules_loaded": 5000}]}, "decoder": {"pkts": 4}}}) + "\n")
    c = int(open(compteur).read()) + 3000
    open(compteur, "w").write(str(c))   # du trafic est confié aux files
    return subprocess.run(["bash", script], env=env, capture_output=True, text=True, timeout=180)


def evenements():
    try:
        return [json.loads(l) for l in open(env["IANPF_EVTS"], encoding="utf-8") if l.strip()]
    except OSError:
        return []


r = passe()
ev = evenements()
cles = [e.get("cle") for e in ev]
det = [e for e in ev if e.get("cle") == "msg.inspection_detection_inactive"]
fil = [e for e in ev if e.get("cle") == "msg.inspection_files_manquantes"]
verifier("I1 files 2/24 ET aucun paquet analysé depuis 10 min -> les DEUX alertes critiques (files + détection « paquets »)",
         len(fil) == 1 and len(det) == 1 and "paquets" in str((det[0].get("params") or {}).get("cause", ""))
         and fil[0].get("gravite") == "critique" and det[0].get("gravite") == "critique", (cles, r.stderr[-300:]))
pf = (fil[0].get("params") or {}) if fil else {}
verifier("I2 texte des files : 0 paquet analysé en 10 min, dernier paquet vu à l'heure relevée par Suricata",
         pf.get("paquets") == "0" and pf.get("dernier") == dernier_attendu and pf.get("lues") == "2"
         and "0 paquet(s) analysé(s) en 10 min" in str(pf.get("sig", "")), pf)
n_avant = len(ev)
passe()
verifier("I3 passage suivant : aucune nouvelle alerte (une ligne par heure au plus)",
         len([e for e in evenements()[n_avant:] if str(e.get("cle", "")).startswith("msg.inspection_")]) == 0,
         [e.get("cle") for e in evenements()[n_avant:]])

# I4 courriels
fr_de = json.load(open(os.path.join(RACINE, "ui", "langues", "de.json"), encoding="utf-8"))
msgs = []
for n in sorted(os.listdir(MAILS)):
    m = email.message_from_bytes(open(os.path.join(MAILS, n), "rb").read())
    sujet = str(email.header.make_header(email.header.decode_header(m.get("Subject", ""))))
    corps_m = m.get_payload(decode=True).decode("utf-8", "replace") if not m.is_multipart() else ""
    msgs.append((sujet, corps_m, m.get("Subject", "")))
pre = "[IA-N Pare-feu] " + fr_de.get("courriel.panne_sujet", "§") + " "
attendus = {pre + "Suricata-Prüfung unvollständig", pre + "Angriffserkennung INAKTIV (paquets)"}
perso = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])|(?i:[0-9a-f]{2}(?::[0-9a-f]{2}){5})|10\.99\.")
verifier("I4 courriel : 2 messages, objets attendus dans la langue du site (de), objet encodé, aucune donnée personnelle",
         len(msgs) == 2 and {s for s, _, _ in msgs} == attendus and all(b.startswith("=?utf-8?") for _, _, b in msgs)
         and all("In 10 Min. analysierte Pakete" in c or "Angriffserkennung" in c for _, c, _ in msgs)
         and not any(perso.search(s + c) for s, c, _ in msgs), [(s, c[:160]) for s, c, _ in msgs])

# I5 bandeau et feu
fi = {}
try:
    fi = json.load(open(env["IANPF_INSPECTION_FILES"], encoding="utf-8"))
except (OSError, ValueError):
    pass
verifier("I5 état des files pour le bandeau : paquets analysés et dernier paquet vu", fi.get("etat") == "incomplete"
         and str(fi.get("paquets")) == "0" and fi.get("dernier") == dernier_attendu, fi)
# P15B-SORTIE (10/12/2026) : HERMÉTIQUE. Le 10/12/2026 (porte M1 lancée en root sur le banc), l'interface lisait
# le journal d'événements de la VRAIE box par la prise du service root (/run/ianpf/action.sock) : l'alerte écrite par
# l'essai n'y était pas -> « pp.detection » absent, faux échec. Prise d'essai inexistante + journal de l'essai.
os.environ.update({k: v for k, v in env.items() if k.startswith("IANPF_")}, IANPF_VAR=LIB,
                  IANPF_ACTION_SOCK=os.path.join(TMP, "aucune-prise.sock"))
try:
    sys.path.insert(0, os.path.join(RACINE, "agent")); sys.path.insert(0, os.path.join(RACINE, "ui"))
    import ianpf_ui as U
    U.A.SOCKET = os.path.join(TMP, "aucune-prise.sock")
    U.A.lire_texte = lambda nom: None
    U.A.lire_evenements = lambda n=300, depuis=0.0: [e for e in evenements()
                                                     if isinstance(e, dict) and e.get("ts", 0) > depuis][-n:]
    U.VAR_IANPF = LIB
    U.services_etat = lambda: []
    U._CACHE.clear()
    p = dict(U.pannes_protection())
    sy = U.synthese(evts=evenements(), etat={"isolees": {}})
    t_de = U.traducteur("de") if hasattr(U, "traducteur") else None
    verifier("I5 interface : « Protection en panne » files (0 paquet) ET détection, feu ROUGE",
             p.get("pp.inspection_files", {}).get("paquets") == "0" and "pp.detection" in p and sy["couleur"] == "rouge",
             (p, sy.get("couleur")))
except ImportError as x:
    src = open(os.path.join(RACINE, "ui", "ianpf_ui.py"), encoding="utf-8").read()
    verifier("I5 interface (contrôle du code, " + type(x).__name__ + ") : paquets et dernier passés au bandeau",
             '"paquets": str(fi.get("paquets"' in src and '"pp.detection"' in src)

# I6 langues
manque = []
d = os.path.join(RACINE, "ui", "langues")
fichiers = [n for n in sorted(os.listdir(d)) if re.fullmatch(r"[a-z]{2}\.json", n)]
for n in fichiers:
    t = json.load(open(os.path.join(d, n), encoding="utf-8"))
    for k in ("courriel.panne_sujet", "courriel.voir_interface", "courriel.alerte_sujet", "courriel.alerte_texte",
              "courriel.niveau_critique", "courriel.niveau_importante", "courriel.niveau_information"):
        if not t.get(k):
            manque.append(n + ":" + k)
    for k in ("msg.inspection_files_manquantes", "pp.inspection_files"):
        if "{paquets}" not in t.get(k, "") or "{dernier}" not in t.get(k, ""):
            manque.append(n + ":" + k)
    if "{niveau}" not in t.get("courriel.alerte_sujet", "") or "{niveau}" not in t.get("courriel.alerte_texte", ""):
        manque.append(n + ":niveau")
verifier("I6 24 langues : textes du courriel et {paquets}/{dernier} dans l'alerte et le bandeau des files",
         len(fichiers) == 24 and not manque, manque[:8])

shutil.rmtree(TMP, ignore_errors=True)
print(f"Bilan : {OK[0]} réussis, {OK[1]} échoués.")
sys.exit(1 if OK[1] else 0)
