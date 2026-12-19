#!/usr/bin/env python3
# IA-N Pare-feu — P25 (revue R2 #2) : la restauration ne supprime plus ce que la sauvegarde ne peut pas voir.
# Le service qui sauvegarde (ianpf-portail) a /etc/ianpf/{courrier,acme,snmp,systeme.json} masqués (InaccessiblePaths) :
# ces fichiers ne sont jamais dans une sauvegarde ; avant P25, la restauration (sans ces masques) les effaçait.
# Hors ligne, sans root : python3 -I banc/essai-restauration-masques.py
# Licence : GPL-3.0-or-later
import io, os, shutil, sys, tarfile, tempfile
ICI = os.path.dirname(os.path.abspath(__file__))
TMP = tempfile.mkdtemp(prefix="ianpf-restauration-")
ETC = os.path.join(TMP, "etc")
os.makedirs(ETC)
open(os.path.join(ETC, "ianpf.conf"), "w").write("MODE=banc\n")
os.environ.update(IANPF_CONF=os.path.join(ETC, "ianpf.conf"), IANPF_ETC=ETC, IANPF_VAR=os.path.join(TMP, "var"),
                  IANPF_JOURNAUX=os.path.join(TMP, "log"), IANPF_PORTAIL_CONF=os.path.join(ETC, "portail.json"),
                  IANPF_PORTAIL_DOSSIER=os.path.join(TMP, "var", "portail"), IANPF_PORTAIL_SANS_SYSTEMCTL="1")
os.makedirs(os.path.join(TMP, "var", "portail"))
sys.path.insert(0, os.path.join(os.path.dirname(ICI), "agent"))
import ianpf_portail as P  # noqa: E402

OK = KO = 0


def verifier(nom, cond, detail=""):
    global OK, KO
    print(("OK    " if cond else "ÉCHEC ") + nom + ("" if cond else f" — {detail}"))
    OK, KO = OK + bool(cond), KO + (not cond)


try:
    masques = ["systeme.json", "courrier/compte.json", "acme/compte.key", "snmp/switchs.json"]
    for rel in masques + ["ianpf.conf", "regles.json"]:
        p = os.path.join(ETC, *rel.split("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        if rel != "ianpf.conf":
            # V-B2 (vérification de 937cc39) : la sauvegarde suit la liste positive : réglage ordinaire = regles.json
            open(p, "w").write('{"x": 1}\n' if rel.endswith(".json") else "x\n")
    liste = P.fichiers_conf()
    verifier("1 sauvegarde : courrier/, acme/, snmp/ et systeme.json jamais listés",
             not [r for r in liste if r in masques], liste)
    verifier("1b sauvegarde : les réglages ordinaires restent listés", "regles.json" in liste and "ianpf.conf" in liste, liste)
    # archive qui ne contient QUE les réglages ordinaires (comme celle du service masqué) -> restauration
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for rel in ("ianpf.conf", "regles.json"):
            d = open(os.path.join(ETC, rel), "rb").read()
            ti = tarfile.TarInfo(rel); ti.size = len(d); ti.mode = 0o640
            t.addfile(ti, io.BytesIO(d))
    for rel in masques:
        verifier(f"2 restauration : {rel} n'est pas dans la liste des fichiers à effacer", P.exclu(rel), rel)
finally:
    shutil.rmtree(TMP, ignore_errors=True)
print(f"Bilan : {OK} réussis, {KO} échoués.")
sys.exit(1 if KO else 0)
