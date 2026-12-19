#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE : réparation des droits par le service d'actions sous RestrictSUIDSGID=yes.
# Passage 8 (09/12/2026) : ianpf-action écrivait « droits : /etc/ianpf PermissionError » CHAQUE minute : la réparation
# voulait poser le setgid de /etc/ianpf, ce que systemd (RestrictSUIDSGID=yes) refuse par EPERM.
# Ici, le refus de systemd est simulé (fchmod portant setuid/setgid -> PermissionError) sur un dossier temporaire.
#   python3 banc/essai-droits-action.py      (Linux / WSL ; aucun réseau, rien hors d'un dossier temporaire)
# Code de sortie 0 = tout passe.
# Licence : GPL-3.0-or-later
import contextlib, io, os, shutil, stat, sys, tempfile

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.dirname(ICI)
sys.path.insert(0, os.path.join(RACINE, "agent"))
if not hasattr(os, "fchmod"):
    print("essai Linux seulement (fchmod)"); sys.exit(0)
TMP = tempfile.mkdtemp(prefix="ianpf-droits-")
os.environ.setdefault("IANPF_CONF", os.path.join(TMP, "ianpf.conf"))
open(os.environ["IANPF_CONF"], "w").write('MODE="banc"\n')
import ianpf_action as A

OK = [0, 0]


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK   " if cond else "ECHEC"), nom, ("— " + str(detail)) if detail and not cond else "", flush=True)


vrai_fchmod = os.fchmod


def fchmod_bac_a_sable(fd, mode):
    if mode & (stat.S_ISUID | stat.S_ISGID):
        raise PermissionError(1, "Operation not permitted (RestrictSUIDSGID simulé)")
    return vrai_fchmod(fd, mode)


d = os.path.join(TMP, "etc-ianpf")
os.mkdir(d, 0o755)
os.fchmod = fchmod_bac_a_sable
try:
    sortie = io.StringIO()
    # SORTIE JSON (10/12/2026) : le journal de ianpf_action va sur la sortie d'erreur ; les deux sont lues
    with contextlib.redirect_stdout(sortie), contextlib.redirect_stderr(sortie):
        for _ in range(60):                        # une heure de réparations périodiques
            A._ajuster(d, None, None, ajouter=0o2050, retirer=0o020, dossier=True)
    lignes = [l for l in sortie.getvalue().splitlines() if l.strip()]
    verifier("60 réparations sous RestrictSUIDSGID : au plus 1 ligne de journal (plus de boucle)", len(lignes) <= 1, lignes[:3])
    verifier("la ligne dit quoi faire (setgid hors bac à sable)", lignes and "hors bac à sable" in lignes[0], lignes[:1])
    verifier("aucune « PermissionError » brute dans le journal", not any("PermissionError" in l for l in lignes), lignes[:3])
    m = stat.S_IMODE(os.stat(d).st_mode)
    verifier("autres droits quand même remis (g+rx, pas g+w)", m & 0o050 == 0o050 and not m & 0o020, oct(m))
    os.chmod(d, 0o770)
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        A._ajuster(d, None, None, ajouter=0o2050, retirer=0o020, dossier=True)
    m = stat.S_IMODE(os.stat(d).st_mode)
    verifier("droit d'écriture du groupe retiré malgré le refus du setgid", not m & 0o020, oct(m))
finally:
    os.fchmod = vrai_fchmod
# hors bac à sable (installation, ExecStartPre « + ») : le setgid est bien posé
os.chmod(d, 0o755)
with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
    A._ajuster(d, None, None, ajouter=0o2050, retirer=0o020, dossier=True)
m = stat.S_IMODE(os.stat(d).st_mode)
verifier("hors bac à sable : setgid posé (2755)", m == 0o2755, oct(m))
shutil.rmtree(TMP, ignore_errors=True)
print(f"Bilan : {OK[0]} réussis, {OK[1]} échoués.")
sys.exit(0 if OK[1] == 0 else 1)
