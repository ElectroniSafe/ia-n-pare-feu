#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE (sans root, sans réseau, sans CrowdSec) du bouton « Débannir » (exigence produit
# du 09/12/2026). Le 09/12/2026, 198.51.100.120 restait dans l'ensemble nft du videur (« ip crowdsec »,
# crowdsec-blacklists-crowdsec) après « cscli decisions delete » : le trafic restait jeté 4 h.
# Un faux nft (tables, ensembles, éléments) et un faux cscli (décisions, liste blanche, videur qui REPOSE les
# décisions restantes, liste communautaire rejouée) remplacent la box ; le code essayé est agent/ianpf_commun.debannir,
# celui qu'appelle le bouton (ui /debannir -> action root « debannir » -> C.debannir).
# Code de sortie 0 = tout passe.
# Licence : GPL-3.0-or-later
import json, os, re, sys, tempfile, time

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.dirname(ICI)
TMP = tempfile.mkdtemp(prefix="ianpf-debannir-")
os.environ["IANPF_CONF"] = os.path.join(TMP, "ianpf.conf")
open(os.environ["IANPF_CONF"], "w").write('LANGUE="fr"\nMODE="banc"\nLISTE_BLANCHE=""\n')
os.environ["IANPF_LANGUES"] = os.path.join(RACINE, "ui", "langues")
sys.path.insert(0, os.path.join(RACINE, "agent"))
import ianpf_commun as C  # noqa: E402

C.EVTS = os.path.join(TMP, "evenements.jsonl")
C.VERROU = os.path.join(TMP, ".verrou")
C.ETAT = os.path.join(TMP, "etat.json")
OK = [0, 0]


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK   " if cond else "ECHEC"), nom, ("— " + str(detail)[:300]) if detail and not cond else "", flush=True)


def lire(rel):
    return open(os.path.join(RACINE, rel), encoding="utf-8").read().replace("\r\n", "\n")


class Res:
    def __init__(self, rc=0, out="", err=""):
        self.returncode, self.stdout, self.stderr = rc, out, err


class Box:
    """Faux pare-feu : ensembles nft (famille, table, ensemble) -> adresses ; décisions CrowdSec ; liste blanche."""
    def __init__(self):
        self.ens = {("inet", "ianpf", "bannis"): set(), ("inet", "ianpf", "bannis6"): set(),
                    ("ip", "crowdsec", "crowdsec-blacklists-crowdsec"): set(),
                    ("ip", "crowdsec", "crowdsec-blacklists-CAPI"): set(),
                    ("ip6", "crowdsec6", "crowdsec6-blacklists-crowdsec"): set()}
        self.decisions = []          # [(ip, origine, ensemble)]
        self.blanche, self.liste_creee, self.tenaces = set(), False, set()
        self.cscli_absent = False
        self.appels = []

    def bannir_crowdsec(self, ip, origine="crowdsec"):
        v6 = ":" in ip
        ens = (("ip6", "crowdsec6", "crowdsec6-blacklists-crowdsec") if v6 else
               ("ip", "crowdsec", "crowdsec-blacklists-" + ("CAPI" if origine == "CAPI" else "crowdsec")))
        self.decisions.append((ip, origine, ens))
        self.ens[ens].add(ip)

    def videur(self):
        """Le videur (et la liste communautaire rejouée) REPOSE chaque décision restante, sauf liste blanche."""
        for ip, _o, ens in self.decisions:
            if ip not in self.blanche:
                self.ens[ens].add(ip)

    def ou(self, ip):
        return sorted(f"{k[0]} {k[1]} {k[2]}" for k, v in self.ens.items() if ip in v)

    def nft(self, *a):
        a = list(a)
        self.appels.append(("nft", a))
        if a[:3] == ["-j", "list", "tables"]:
            t = sorted({(f, n) for f, n, _s in self.ens} | {("inet", "filtre_autre")})
            return Res(0, json.dumps({"nftables": [{"metainfo": {}}] + [{"table": {"family": f, "name": n}} for f, n in t]}))
        if a[:3] == ["-j", "list", "table"]:
            f, n = a[3], a[4]
            sets = [{"set": {"family": f, "table": n, "name": s, "type": "ipv6_addr" if f == "ip6" or s.endswith("6") else "ipv4_addr"}}
                    for (ff, nn, s) in self.ens if (ff, nn) == (f, n)]
            return Res(0, json.dumps({"nftables": sets}))
        if a[:3] == ["-j", "list", "set"]:
            k = (a[3], a[4], a[5])
            return Res(0, json.dumps({"nftables": [{"set": {"name": a[5], "elem": sorted(self.ens.get(k, ()))}}]}))
        if a[0] in ("get", "delete") and a[1] == "element":
            k, ip = (a[2], a[3], a[4]), a[6]
            if k not in self.ens or ip not in self.ens[k]:
                return Res(1, "", "Error: element does not exist")
            if a[0] == "delete" and ip not in self.tenaces:
                self.ens[k].discard(ip)
            return Res(0)
        return Res(0)

    def cscli(self, *a, timeout=20):
        a = list(a)
        self.appels.append(("cscli", a))
        if self.cscli_absent:
            return None
        if a[:3] == ["decisions", "delete", "--ip"]:
            n = sum(1 for d in self.decisions if d[0] == a[3])
            self.decisions = [d for d in self.decisions if d[0] != a[3]]
            return Res(0, "", f'level=info msg="{n} decision(s) deleted"')
        if a[:2] == ["allowlists", "create"]:
            self.liste_creee = True
            return Res(0)
        if a[:2] == ["allowlists", "add"]:
            if not self.liste_creee:
                return Res(1, "", "allowlist not found")
            ok = "--expiration" in a and a[a.index("--expiration") + 1]
            self.blanche.add(a[3])
            return Res(0 if ok else 1)
        if a[:2] == ["allowlists", "remove"]:
            if a[3] not in self.blanche:
                return Res(1, "", "value not found")
            self.blanche.discard(a[3])
            return Res(0)
        return Res(1)


def poser(box):
    C.nft = box.nft
    C._cscli = box.cscli


def evts():
    try:
        return [json.loads(l) for l in open(C.EVTS, encoding="utf-8") if l.strip()]
    except OSError:
        return []


IP = "198.51.100.120"
# ---- 1. situation du 09/12/2026 : décision CrowdSec locale + liste communautaire + bannissement de la box
b = Box(); poser(b)
b.bannir_crowdsec(IP); b.bannir_crowdsec(IP, "CAPI"); b.ens[("inet", "ianpf", "bannis")].add(IP)
with C.Verrou():
    e = C.charger_etat(); e["bannies"][IP] = {"jusqu": time.time() + 3600}; C.sauver_etat(e)
verifier("départ : adresse dans 3 ensembles (box, videur local, liste communautaire)", len(b.ou(IP)) == 3, b.ou(IP))
t0 = time.monotonic()
r = C.debannir(IP, auteur="administrateur", depuis="192.168.2.231")
duree = time.monotonic() - t0
verifier("débannir : fait, adresse dans AUCUN ensemble (box et TOUS les ensembles crowdsec*)",
         r and r["fait"] and r["reste"] == [] and b.ou(IP) == [], (r, b.ou(IP)))
verifier("débannir : 2 décisions CrowdSec supprimées (toutes origines), liste blanche posée (liste créée au besoin)",
         r["decisions"] == 2 and r["liste_blanche"] is True and IP in b.blanche and b.liste_creee, r)
verifier("débannir : état de la box vidé (plus rien à remettre au rechargement)", IP not in C.charger_etat()["bannies"])
verifier("débannir : effet en moins de 60 s (sans attendre le videur)", duree < 60, duree)
b.videur()
verifier("le videur ne REPOSE pas l'adresse (décisions supprimées, liste blanche)", b.ou(IP) == [], b.ou(IP))
b.decisions.append((IP, "CAPI", ("ip", "crowdsec", "crowdsec-blacklists-CAPI")))   # liste communautaire rejouée
b.blanche.discard(IP); b.videur()
verifier("témoin : SANS liste blanche, une liste rejouée la reposerait (la liste blanche est utile)", b.ou(IP) != [], b.ou(IP))
ev = [x for x in evts() if x.get("type") == "debannissement"]
verifier("journal : une ligne « debannissement » avec qui (administrateur), quand, quelle adresse, d'où",
         len(ev) == 1 and ev[0]["auteur"] == "administrateur" and ev[0]["machine"] == IP and ev[0]["t"]
         and ev[0]["params"].get("depuis") == "192.168.2.231" and ev[0]["cle"] == "msg.debannie", ev)
verifier("journal : texte français complet (aucune clé brute ni {paramètre} restant)",
         ev and "{" not in ev[0]["texte"] and "msg." not in ev[0]["texte"], ev and ev[0]["texte"])

# ---- 2. ancienne levée (liberer) : la régression du 09/12/2026 (l'adresse reste dans l'ensemble du videur)
b = Box(); poser(b); b.bannir_crowdsec(IP); b.ens[("inet", "ianpf", "bannis")].add(IP)
C._crochet_switch = lambda *a, **k: None
C.liberer(IP, auteur="administrateur")
verifier("témoin de régression : « liberer » seul laisse l'adresse dans l'ensemble du videur (cas du 09/12/2026)",
         b.ou(IP) == ["ip crowdsec crowdsec-blacklists-crowdsec"], b.ou(IP))

# ---- 3. IPv6
I6 = "2001:db8:0:0::7"
b = Box(); poser(b); b.bannir_crowdsec("2001:db8::7"); b.ens[("inet", "ianpf", "bannis6")].add("2001:db8::7")
r = C.debannir(I6, depuis="192.168.2.231")
verifier("IPv6 : forme canonique, retirée de bannis6 et de la table crowdsec6", r["fait"] and b.ou("2001:db8::7") == [], (r, b.ou("2001:db8::7")))

# ---- 4. élément tenace : jamais « fait » en silence
b = Box(); poser(b); b.bannir_crowdsec(IP); b.tenaces.add(IP)
n0 = len(evts())
r = C.debannir(IP, depuis="192.168.2.231")
e2 = evts()[n0:]
verifier("élément qui ne part pas : « incomplet », ensemble nommé, ligne IMPORTANTE au journal",
         r["fait"] is False and r["reste"] == ["ip crowdsec crowdsec-blacklists-crowdsec"]
         and e2 and e2[-1]["cle"] == "msg.debannie_incomplet" and e2[-1]["gravite"] == "important", (r, e2))

# ---- 5. cscli injoignable : l'adresse sort quand même des ensembles, et c'est dit
b = Box(); poser(b); b.bannir_crowdsec(IP); b.cscli_absent = True
r = C.debannir(IP, depuis="192.168.2.231")
verifier("cscli injoignable : adresse retirée des ensembles, décisions « ? », liste blanche « non » au journal",
         r["fait"] and r["decisions"] == -1 and r["liste_blanche"] is False
         and evts()[-1]["params"].get("liste_blanche") == "non" and evts()[-1]["params"].get("decisions") == "?", r)

# ---- 6. adresses refusées, tables étrangères jamais touchées
b = Box(); poser(b)
verifier("adresse invalide : refus (None), rien touché", C.debannir("198.51.100.300") is None and C.debannir("pas;une-ip") is None
         and not any(x[0] == "cscli" for x in b.appels))
C.debannir(IP, depuis="x")
verifier("seules les tables crowdsec* et inet ianpf sont touchées (jamais une autre table)",
         not any(x[0] == "nft" and "filtre_autre" in x[1] for x in b.appels))
b = Box(); poser(b); b.bannir_crowdsec(IP)
verifier("liste pour l'interface : adresses du videur visibles (source crowdsec)",
         {"ip": IP, "source": "crowdsec", "jusqu": 0} in C.liste_bannies())

# ---- 6a. ensemble PROTÉGÉ des tables du videur (« ianpf_proteges », adresses jamais bannies) : ni listé comme banni,
# ni vidé par « Débannir », ni pris pour « encore bannie » (machine neuve du 22/12/2026 : CDN listés comme bannis)
b = Box(); poser(b)
b.ens[("ip", "crowdsec", "ianpf_proteges")] = {"203.0.113.9", IP}
b.ens[("ip6", "crowdsec6", "ianpf_proteges")] = {"2001:db8::9"}
l = [x["ip"] for x in C.liste_bannies()]
verifier("adresses protégées absentes de la liste des bannies", "203.0.113.9" not in l and "2001:db8::9" not in l and IP not in l, l)
b.bannir_crowdsec(IP)
r = C.debannir(IP, depuis="x")
verifier("débannir : fait, l'adresse RESTE dans l'ensemble protégé (jamais touché)",
         r["fait"] and IP in b.ens[("ip", "crowdsec", "ianpf_proteges")] and r["reste"] == []
         and not any(x[0] == "nft" and "ianpf_proteges" in x[1] for x in b.appels), (r, b.appels[-6:]))

# ---- 6b. exception de 24 h visible, puis annulée (code) : une nouvelle attaque est de nouveau bannie
b = Box(); poser(b); b.bannir_crowdsec(IP)
with C.Verrou():
    e = C.charger_etat(); e.pop("exceptions", None); C.sauver_etat(e)
t0 = time.time()
C.debannir(IP, depuis="192.168.2.231")
ex = C.exceptions_debannir()
verifier("exception visible : adresse, échéance à 24 h, auteur, date de création",
         len(ex) == 1 and ex[0]["adresse"] == IP and abs(ex[0]["jusqu_a"] - (t0 + 86400)) < 60
         and ex[0]["auteur"] == "administrateur" and ex[0]["cree"], ex)
b.bannir_crowdsec(IP); b.decisions = [d for d in b.decisions]; b.ens[("ip", "crowdsec", "crowdsec-blacklists-crowdsec")].discard(IP)
b.videur()
verifier("PENDANT l'exception : une nouvelle attaque n'est pas reposée par le videur (liste blanche)", b.ou(IP) == [], b.ou(IP))
b.decisions = []
n0 = len(evts())
r = C.annuler_exception(IP, auteur="administrateur", depuis="192.168.2.231")
e2 = [x for x in evts()[n0:] if x.get("type") == "exception_annulee"]
verifier("annuler l'exception : liste blanche retirée, plus d'exception listée", r == {"fait": True} and IP not in b.blanche
         and C.exceptions_debannir() == [], (r, b.blanche))
verifier("journal : « exception_annulee » avec qui, quand, adresse, d'où",
         len(e2) == 1 and e2[0]["auteur"] == "administrateur" and e2[0]["machine"] == IP and e2[0]["t"]
         and e2[0]["params"].get("depuis") == "192.168.2.231" and e2[0]["cle"] == "msg.exception_annulee"
         and "{" not in e2[0]["texte"], e2)
b.bannir_crowdsec(IP); b.ens[("ip", "crowdsec", "crowdsec-blacklists-crowdsec")].discard(IP); b.videur()
verifier("APRÈS l'annulation : une nouvelle attaque est de nouveau bannie par le videur", b.ou(IP) == ["ip crowdsec crowdsec-blacklists-crowdsec"], b.ou(IP))
b = Box(); poser(b); b.cscli_absent = True
with C.Verrou():
    e = C.charger_etat(); e["exceptions"] = {IP: {"jusqu_a": time.time() + 3600, "auteur": "administrateur", "cree": "x"}}; C.sauver_etat(e)
r = C.annuler_exception(IP, depuis="x")
verifier("CrowdSec injoignable : annulation NON faite, dite (ligne importante « _echec »)",
         r == {"fait": False} and evts()[-1]["cle"] == "msg.exception_annulee_echec" and evts()[-1]["gravite"] == "important", (r, evts()[-1]))
with C.Verrou():
    e = C.charger_etat(); e["exceptions"] = {"198.51.100.9": {"jusqu_a": time.time() - 5, "auteur": "a", "cree": "x"}}; C.sauver_etat(e)
verifier("exception échue : plus listée, retirée de l'état", C.exceptions_debannir() == [] and not C.charger_etat().get("exceptions"))
verifier("annuler : adresse invalide refusée (None)", C.annuler_exception("pas une ip") is None)

# ---- 7. câblage : bouton -> action root (code) -> C.debannir ; droits du service d'actions
ui, act, ins = lire("ui/ianpf_ui.py"), lire("agent/ianpf_action.py"), lire("install.sh")
verifier("câblage : route /debannir de l'interface -> action « debannir » avec l'adresse de l'administrateur",
         '@app.post("/debannir")' in ui and '"debannir", {"ip_cible": ip, "ip": ip_client(req)}' in ui)
verifier("câblage : action root « debannir » = C.debannir (code exigé), « bannissements » en lecture",
         '"debannir": a_debannir' in act and '"debannir": None' in act and "C.debannir(" in act
         and '"bannissements": a_bannissements' in act)
verifier("câblage action « debannir_annuler_exception » (code exigé) = C.annuler_exception, exceptions dans bannissements",
         '"debannir_annuler_exception": a_debannir_annuler_exception' in act and '"debannir_annuler_exception": None' in act
         and "C.annuler_exception(" in act and '"exceptions": C.exceptions_debannir()' in act
         and '@app.post("/debannir/annuler-exception")' in ui and '"debannir_annuler_exception", {"ip_cible": ip' in ui
         and '"exceptions": (r or {}).get("exceptions", [])' in ui)
unite = ins[ins.index("cat > $UNITS/ianpf-action.service"):]
unite = unite[:unite.index("\nEOF")]
# Revue du 17/12 (07a2e70, N4) : le service d'actions a reçu le dossier root de la restauration du portail
# (/var/lib/ianpf-restauration, demandes et sauvegarde ouverte). L'ancien contrôle COMPTAIT les lignes (5) : il
# refusait cet ajout légitime sans dire lequel, et en aurait laissé passer un autre à la place d'une ligne retirée.
# Désormais : la liste EXACTE des chemins inscriptibles (toute ouverture en plus, ou en moins, est nommée).
RW_ATTENDUS = ["/etc/ianpf", "/var/lib/ianpf", "/run", "-/srv/ianpf-sauvegardes", "-/var/lib/ianpf-restauration",
               "-/var/lib/ianpf-dhcp", "-/etc/crowdsec", "-/var/lib/crowdsec"]
rw = [c for l in unite.splitlines() if l.startswith("ReadWritePaths=") for c in l.split("=", 1)[1].split()]
verifier("service d'actions : base CrowdSec inscriptible (liste blanche), rien d'autre d'ouvert",
         "-/var/lib/crowdsec" in rw and sorted(rw) == sorted(RW_ATTENDUS) and len(rw) == len(set(rw)),
         {"en plus": sorted(set(rw) - set(RW_ATTENDUS)), "en moins": sorted(set(RW_ATTENDUS) - set(rw))})
fr = json.loads(lire("ui/langues/fr.json"))
verifier("textes français du journal (msg.debannie, msg.debannie_incomplet)", "msg.debannie" in fr and "msg.debannie_incomplet" in fr)

print(f"Bilan : {OK[0]} réussis, {OK[1]} échoués.")
sys.exit(1 if OK[1] else 0)
