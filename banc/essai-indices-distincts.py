#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE (sans root, sans réseau) : une même mesure ne compte que pour UN indice faible
# (P25, revue de sécurité de 4c55afb, R3 T1). Vrai code de l'agent (agent/ianpf_agent.py : traiter_eve, indice_faible),
# isolement et journal simulés. Les alertes rejouées suivent les seuils des règles maison (regles/ianpf.rules) :
# 9900010 = 80 SYN en 10 s depuis la machine, 9900011 = 40 RST en 10 s vers la machine.
#   1. page web visitée depuis le LAN : ~240 connexions en 30 s vers des ports fermés d'un serveur d'Internet
#      → 3 alertes 9900010 (dont la 3e « soutenue »), 6 alertes 9900011 (les RST qui répondent) et une alerte ET SCAN :
#      indice « balayage » seulement, AUCUN isolement ;
#   2. trois notes de rançon (même règle 9900020, même fenêtre) : aucun isolement ;
#   3. deux indices VRAIMENT distincts isolent toujours 4 h (« faible ») :
#      3a rafale de SYN + signature de commande sans échange à double sens ; 3b note de rançon + appât écrasé ;
#      3c rafale de SYN + balayage ARP du réseau local (nmap d'un PC infecté) ;
#   4. la table des familles : balayage / balayage_soutenu / refus dans la même famille, les autres distinctes.
#   python3 banc/essai-indices-distincts.py
# Licence : GPL-3.0-or-later
import os, sys, tempfile

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.environ.get("IANPF_ESSAI_RACINE") or os.path.dirname(ICI)
T = tempfile.mkdtemp(prefix="ianpf-essai-indices-")
os.environ.update(IANPF_CONF=os.path.join(T, "c"), IANPF_VAR=T, IANPF_JOURNAUX=T,
                  IANPF_LANGUES=os.path.join(RACINE, "ui", "langues"))
open(os.environ["IANPF_CONF"], "w").write('MODE="banc"\nBOX_IP="10.99.0.1"\nBOX_RESEAU="10.99.0.0/24"\n')
sys.path.insert(0, os.path.join(RACINE, "agent"))
import ianpf_agent as A

ok = ko = 0


def verifier(nom, cond, detail=""):
    global ok, ko
    if cond:
        ok += 1; print("OK    " + nom)
    else:
        ko += 1; print("ECHEC " + nom + (" — " + str(detail)[:300] if detail else ""))


ISOLES, EVTS = [], []
A.isoler = lambda ip, cle, type_, **k: ISOLES.append((ip, cle, k.get("force")))
A.evenement = lambda g, t, ip, cle, **k: EVTS.append((ip, cle))


def remise():
    ISOLES.clear(); EVTS.clear()
    A.indices_faibles.clear()
    A.rafales.d.clear(); A.notes.d.clear()


def alerte(src, dst, sid, sig, proto="TCP", flow=None, sport=50000, dport=443):
    return {"event_type": "alert", "src_ip": src, "dest_ip": dst, "src_port": sport, "dest_port": dport,
            "proto": proto, "flow": flow or {"pkts_toserver": 1, "pkts_toclient": 0},
            "alert": {"signature_id": sid, "signature": sig, "category": "Attempted Information Leak"}}


def rafale_page_web(poste, serveur, connexions=240):
    """Ce que Suricata émet pour une page qui ouvre `connexions` connexions vers des ports fermés de `serveur`."""
    evs = []
    for n in range(1, connexions + 1):
        if n % 80 == 0:     # threshold type threshold, track by_src, count 80, seconds 10
            evs.append(alerte(poste, serveur, 9900010, "IANPF balayage - rafale de connexions depuis une machine interne",
                              dport=10000 + n))
        if n % 40 == 0:     # chaque SYN reçoit un RST (port fermé) : count 40, track by_dst
            evs.append(alerte(serveur, poste, 9900011, "IANPF balayage - nombreux ports fermés visés",
                              sport=10000 + n, dport=50000 + n))
    evs.append(alerte(poste, serveur, 2009582, "ET SCAN Behavioral Unusual Port 445 traffic Potential Scan or Infection"))
    return evs


POSTE = "10.99.0.50"
# 1. page web
remise()
evs = rafale_page_web(POSTE, "203.0.113.80")
for ev in evs:
    A.traiter_eve(ev)
n10 = sum(1 for e in evs if e["alert"]["signature_id"] == 9900010)
n11 = sum(1 for e in evs if e["alert"]["signature_id"] == 9900011)
verifier(f"1 page web (~240 connexions : {n10} alertes 9900010, {n11} alertes 9900011, 1 ET SCAN) : aucun isolement",
         ISOLES == [] and n10 == 3 and n11 == 6, ISOLES)
verifier("1b la rafale est tout de même signalée (indice « balayage »)",
         any(ip == POSTE and cle.startswith("msg.indice") for ip, cle in EVTS), EVTS[:5])
verifier("1c une seule famille retenue pour le poste", list(A.indices_faibles[POSTE]) == ["balayage"],
         dict(A.indices_faibles[POSTE]))
# même rafale répétée trois fois (page rechargée) : toujours rien
for _ in range(3):
    for ev in rafale_page_web(POSTE, "203.0.113.81"):
        A.traiter_eve(ev)
verifier("1d page rechargée 3 fois (~960 connexions) : aucun isolement", ISOLES == [], ISOLES)

# 2. trois notes de rançon (même règle, même fenêtre)
remise()
for k in range(3):
    A.traiter_eve(alerte(POSTE, "10.99.0.30", 9900020, "IANPF rançon - note de rançon déposée sur un partage",
                         dport=445))
verifier("2 trois notes de rançon (même règle 9900020) : aucun isolement", ISOLES == [], ISOLES)

# 3a. rafale + signature de commande sans double sens
remise()
for ev in rafale_page_web(POSTE, "203.0.113.80"):
    A.traiter_eve(ev)
A.traiter_eve(alerte(POSTE, "198.51.100.66", 2999999, "ET MALWARE essai", dport=8080))
verifier("3a rafale de SYN + signature de commande (2 familles) : isolé 4 h",
         ISOLES and ISOLES[-1][0] == POSTE and ISOLES[-1][2] == "faible", ISOLES)
# 3b. note + appât
remise()
A.traiter_eve(alerte(POSTE, "10.99.0.30", 9900020, "IANPF rançon - note de rançon déposée sur un partage", dport=445))
A.traiter_eve({"event_type": "smb", "src_ip": POSTE, "dest_ip": "10.99.0.30", "dest_port": 445,
               "smb": {"command": "SMB2_COMMAND_CREATE", "filename": "partage\\~$ianpf-appat.docx",
                       "disposition": "FILE_OVERWRITE"}})
appat_vu = any(c == "motif.appat" for _, c, _ in ISOLES) or "appat" in A.indices_faibles.get(POSTE, {})
verifier("3b note de rançon + appât écrasé (2 familles) : isolé 4 h",
         ISOLES and ISOLES[-1][0] == POSTE and ISOLES[-1][2] == "faible",
         f"{ISOLES} ; appât reconnu : {appat_vu} ; familles : {dict(A.indices_faibles.get(POSTE, {}))}")
# 3c. rafale + balayage ARP
remise()
for ev in rafale_page_web(POSTE, "10.99.0.30"):
    A.traiter_eve(ev)
A.indice_faible(POSTE, "balayage_arp", "motif.balayage_interne", "balayage", n=120)
verifier("3c rafale de SYN + balayage ARP du réseau local (2 mesures) : isolé 4 h",
         ISOLES and ISOLES[-1][0] == POSTE and ISOLES[-1][2] == "faible", ISOLES)

# 4. table des familles
F = A.famille_indice
verifier("4 familles : balayage = balayage_soutenu = refus ; note = notes_multiples ; autres distinctes",
         F("balayage") == F("balayage_soutenu") == F("refus") and F("note") == F("notes_multiples")
         and len({F(x) for x in ("balayage", "balayage_arp", "note", "appat", "dns", "commande_ip", "commande_sig")}) == 7)
print(f"Bilan : {ok} réussis, {ko} échoués.")
sys.exit(1 if ko else 0)
