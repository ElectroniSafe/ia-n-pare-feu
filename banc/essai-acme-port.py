#!/usr/bin/env python3
# IA-N Pare-feu — essai hors box de SYS-1 / D-SYS-1 (port 80 du renouvellement du certificat) : agent/ianpf_systeme.py
# avec un « ianpf-pare-feu » et un nft simulés, rien d'installé.
#   python3 banc/essai-acme-port.py
# Vérifie : ouverture par « ianpf-pare-feu --acme on 15 » (plus de règle en tête de chaîne) ; ouverture refusée =
# certbot NON lancé ; fermeture dans tous les cas (succès, échec, exception de certbot, fonction coupée) ; ancienne
# règle « tcp dport 80 accept » en tête retirée par handle ; unité : ExecStopPost, CAP_SYS_ADMIN au banc seulement.
import os
import subprocess
import sys
import tempfile

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RACINE, "agent"))
ok = ko = 0


def verifier(nom, cond, detail=""):
    global ok, ko
    if cond:
        ok += 1
        print("OK    ", nom)
    else:
        ko += 1
        print("ECHEC ", nom, detail)


t = tempfile.mkdtemp()
journal = os.path.join(t, "pf.log")
pf = os.path.join(t, "ianpf-pare-feu")
code_on = os.path.join(t, "code-on")
with open(pf, "w") as f:
    f.write('#!/bin/sh\necho "$*" >> "%s"\n[ "$2" = on ] && exit "$(cat %s 2>/dev/null || echo 0)"\nexit 0\n' % (journal, code_on))
os.chmod(pf, 0o755)
os.environ["IANPF_PARE_FEU_BIN"] = pf
import ianpf_systeme as S   # noqa: E402

regles = {"liste": ""}
supprimes = []


def faux_nft(*a):
    if a[:2] == ("-a", "list"):
        return subprocess.CompletedProcess(a, 0, regles["liste"], "")
    if a[:2] == ("delete", "rule"):
        supprimes.append(a[-1])
    return subprocess.CompletedProcess(a, 0, "", "")


S.nft = faux_nft
S.PARE_FEU = pf


def appels():
    try:
        return open(journal).read().split("\n")[:-1]
    finally:
        open(journal, "w").close()


open(journal, "w").close()
# 1. acme_port
verifier("ouvrir : « --acme on 15 », réussi", S.acme_port("ouvrir") is True and appels() == ["--acme on 15"])
verifier("fermer : « --acme off »", S.acme_port("fermer") is True and appels() == ["--acme off"])
open(code_on, "w").write("1")
verifier("ouverture refusée par le pare-feu : False", S.acme_port("ouvrir") is False)
appels()
open(code_on, "w").write("0")
# 2. ancienne règle en tête de chaîne
regles["liste"] = ("table inet ianpf {\n\tchain box { # handle 5\n\t\ttype filter hook input priority filter; policy drop;\n"
                   "\t\ttcp dport 80 accept # handle 41\n\t\tct state established accept # handle 7\n\t}\n}\n")
supprimes.clear()
S.acme_port("fermer")
verifier("ancienne règle « tcp dport 80 accept » en TÊTE retirée par handle", supprimes == ["41"], supprimes)
regles["liste"] = ("table inet ianpf {\n\tchain box { # handle 5\n\t\ttype filter hook input priority filter; policy drop;\n"
                   "\t\tct state established accept # handle 7\n\t\ttcp dport 80 accept # handle 42\n\t}\n}\n")
supprimes.clear()
S.acme_port("fermer")
verifier("une règle 80 qui n'est PAS en tête n'est pas touchée", supprimes == [], supprimes)
regles["liste"] = ""
appels()

# 3. certificat() : HTTP-01
cfg = {"actif": True, "nom": "box.example.test", "methode": "http", "courriel": ""}
S.conf = lambda: {"certificat": cfg, "banc": {"url": "", "acme": ""}}
S.certbot = lambda: "/bin/true"
S.dossier = lambda *a, **k: None
S.etat = lambda b: {}
S.poser_etat = lambda *a, **k: None
S.repli_autosigne = lambda r: True
S.info_cert = lambda c: {}
evts = []
S.C.evenement = lambda *a, **k: evts.append(a[3])
lances = []
vrai_run = subprocess.run


def faux_run(cmd, *a, **k):
    if cmd and cmd[0] == "/bin/true":
        lances.append(cmd)
        if faux_run.lever:
            raise subprocess.TimeoutExpired(cmd, 900)
        return subprocess.CompletedProcess(cmd, 0, "", "")
    return vrai_run(cmd, *a, **k)


faux_run.lever = False
S.subprocess.run = faux_run
S.certificat()
a = appels()
verifier("HTTP-01 : port ouvert AVANT certbot puis refermé", a[:1] == ["--acme on 15"] and a[-1] == "--acme off" and len(lances) == 1, a)
open(code_on, "w").write("1")
lances.clear()
S.certificat()
a = appels()
verifier("ouverture refusée : certbot NON lancé, port refermé quand même, évènement d'erreur",
         lances == [] and a[-1] == "--acme off" and "sys.msg.cert_echec" in evts, (a, lances))
open(code_on, "w").write("0")
faux_run.lever = True
S.certificat()
a = appels()
verifier("certbot qui dépasse son délai (exception) : port refermé (finally)", a[-1] == "--acme off", a)
faux_run.lever = False
cfg["methode"] = "dns"
lances.clear()
S.certificat()
verifier("DNS-01 : port 80 jamais ouvert", appels() == [] and len(lances) == 1)
cfg["actif"] = False
S.certificat()
verifier("fonction coupée : port refermé", appels() == ["--acme off"])
S.subprocess.run = vrai_run

# 4. unité
u = S.texte_unites()
cert = u["ianpf-certificat.service"]
verifier("unité : ExecStopPost « --acme off »", "ExecStopPost=-/opt/ianpf/bin/ianpf-pare-feu --acme off" in cert)
cap = [l for l in cert.splitlines() if l.startswith("CapabilityBoundingSet=")]
verifier("unité hors banc : pas de CAP_SYS_ADMIN", len(cap) == 1 and "CAP_SYS_ADMIN" not in cap[0], cap)
verifier("unité au banc : CAP_SYS_ADMIN gardé (ip netns exec)",
         "CAP_SYS_ADMIN" in S.texte_unites(nsopt="NetworkNamespacePath=/run/netns/rp-box")["ianpf-certificat.service"])
verifier("rapports : aucun réseau (AF_UNIX seul)", "RestrictAddressFamilies=AF_UNIX" in u["ianpf-rapport@.service"])
verifier("plus aucune insertion de règle 80 dans le code",
         "tcp dport 80 accept comment" not in open(os.path.join(RACINE, "agent", "ianpf_systeme.py"), encoding="utf-8").read())

print(f"\n{ok} réussi(s), {ko} échec(s)")
sys.exit(1 if ko else 0)
