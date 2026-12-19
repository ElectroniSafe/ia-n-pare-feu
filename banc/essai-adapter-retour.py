#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE du retour arrière des fichiers d'ajout de bin/ianpf-adapter (V-B8, vérification
# indépendante de 937cc39, 17/12/2026) : mise à jour simulée (adaptateur de la version 9.9.9 joué sur des unités
# « d'avant ») puis retour arrière par la fonction defaire_adapter de bin/ianpf-maj -> fichiers d'ajout systemd et
# tmpfiles.d EXACTEMENT ceux d'avant (ajoutés retirés, changés remis, dossiers créés retirés, le reste intact) ;
# jamais de suppression hors des chemins attendus, aucun lien suivi.
# Lot du 17/12 (vérification de 732d921 + défaut A vu sous Linux root sur d19afa6) :
#   A    : le manifeste trafiqué est écrit avec les chemins EXACTS que voit bash (SD + "/" + nom ; sous Windows la forme
#          « C:/… » ne correspondait pas à « $SD » : le défaut, réel sous Linux, passait ici) ; un fichier de
#          l'administrateur nommé ianpf-*.conf, même inscrit avec SA PROPRE empreinte, reste ; un fichier posé puis
#          modifié par l'administrateur reste ; un lien posé à la place n'est ni suivi ni retiré.
#   W-B8 : dossier portail/ créé par l'adaptateur (ReadWritePaths sans « - » dans le fichier d'ajout).
#   W-B3 : manifestes hors de /var/lib/ianpf (aucune unité ne les a en écriture) ; sous root : dossier non 0700 refusé.
#   W-B2 : retour mené par un ANCIEN ianpf-maj (aucun « defaire ») : « ianpf-adapter coherence » (copie root posée par
#          l'adaptateur, minuteur) remet l'état d'avant ; une version plus ancienne retirée du disque n'est pas défaite.
# Aucun réseau, aucun systemctl (témoin), dossiers temporaires ; tourne aussi sous root Linux.
#   python3 -I banc/essai-adapter-retour.py [racine]
#   (racine : par défaut le dépôt ; sert à rejouer l'essai sur l'ANCIEN code (git archive 732d921), qui doit échouer)
# Code de sortie 0 = tout passe.
# Licence : GPL-3.0-or-later
import os, re, shutil, subprocess, sys, tempfile

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.dirname(ICI)
BASH = shutil.which("bash")
OK = [0, 0]
try:
    sys.stdout.reconfigure(errors="replace")
except (AttributeError, ValueError):
    pass
if not BASH:
    print("SAUTÉ (bash absent) : essai non joué")
    sys.exit(77)


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK    " if cond else "ECHEC ") + nom + ("" if cond else " — " + str(detail)[:500]), flush=True)


def b(p):
    return p.replace("\\", "/")


TMP = tempfile.mkdtemp(prefix="ianpf-adapter-retour-")
SD, TF = os.path.join(TMP, "sd"), os.path.join(TMP, "tmpfiles")
VERSIONS = os.path.join(TMP, "versions")
MANIF = os.path.join(TMP, "manifestes")
LIEN = os.path.join(TMP, "opt-ianpf")
PY = os.path.join(TMP, "py")


def ecrire(p, t):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "w", encoding="utf-8", newline="\n").write(t)


def photo():
    out = {}
    for racine in (SD, TF):
        for r, ds, fs in os.walk(racine):
            for d in ds:
                out[os.path.relpath(os.path.join(r, d), TMP).replace(os.sep, "/") + "/"] = None
            for f in fs:
                p = os.path.join(r, f)
                out[os.path.relpath(p, TMP).replace(os.sep, "/")] = \
                    ("LIEN " + os.readlink(p)) if os.path.islink(p) else open(p, "rb").read()
    return out


def preparer_version(v):
    d = os.path.join(VERSIONS, v)
    os.makedirs(os.path.join(d, "bin"))
    os.makedirs(os.path.join(d, "etc-modeles"))
    shutil.copy(os.path.join(RACINE, "bin", "ianpf-adapter"), os.path.join(d, "bin", "ianpf-adapter"))
    ecrire(os.path.join(d, "etc-modeles", "apparmor-unbound-ianpf"), "  /var/lib/ianpf/rpz-menaces-[0-9][0-9].zone r,\n")
    ecrire(os.path.join(d, "bin", "ianpf-rpz-decouper"), "for i in range(16): print('m%02d.ianpf' % i)\n")
    return d


ENV = dict(os.environ, IANPF_SYSTEMD_DIR=SD, IANPF_TMPFILES_DIR=TF, IANPF_ADAPTER_SANS_SYSTEMCTL="1",
           IANPF_AA_PROFIL=os.path.join(TMP, "absent"), IANPF_CLE_LICENCES=os.path.join(TMP, "cle.pem"),
           IANPF_RESTAURATION_DOSSIER=os.path.join(TMP, "rest"), IANPF_ADAPTER_MANIFESTES=MANIF,
           IANPF_VARLIB=os.path.join(TMP, "varlib"), IANPF_EVTS=os.path.join(TMP, "evts.jsonl"),
           IANPF_MAJ_LIEN=LIEN, IANPF_MAJ_VERSIONS=VERSIONS)
SOUS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0
os.makedirs(PY)
ecrire(os.path.join(PY, "python3"), '#!/bin/bash\nexec "%s" "$@"\n' % b(sys.executable))


def bash(script, *args):
    s = 'export PATH="$(cd "$1" && pwd):$PATH"; chmod +x "$1/python3" 2>/dev/null; shift; ' + script
    return subprocess.run([BASH, "-c", s, "x", b(PY)] + [b(a) for a in args], env=ENV, capture_output=True,
                          text=True, encoding="utf-8", errors="replace", timeout=120)


def sha(p):
    import hashlib
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def manifeste(v):
    for nom in (v + ".manifeste", v + ".liste"):          # .liste : format de d19afa6 (ancien code rejoué)
        p = os.path.join(MANIF, nom)
        if os.path.exists(p):
            return p
    return os.path.join(MANIF, v + ".manifeste")


def fonction_maj(nom):
    src = open(os.path.join(RACINE, "bin", "ianpf-maj"), encoding="utf-8").read()
    m = re.search(r"^%s\(\) \{.*?^\}\n" % re.escape(nom), src, re.S | re.M)
    return m.group(0) if m else ""


try:
    # ------------------------------------------------------------------ unités de la version d'AVANT
    ecrire(os.path.join(SD, "ianpf-portail.service.d", "ianpf-restauration.conf"),
           "# posé par la version d'avant\n[Service]\nInaccessiblePaths=-/var/lib/ianpf-restauration\n")
    ecrire(os.path.join(SD, "ianpf-agent.service.d", "ianpf-local.conf"), "[Service]\n# réglage local de l'administrateur\n")
    ecrire(os.path.join(SD, "autre.service.d", "x.conf"), "[Service]\n")
    ecrire(os.path.join(TF, "autre.conf"), "d /tmp/autre 0700 root root\n")
    avant = photo()
    v = preparer_version("9.9.9")
    preparer_version("1.0.0")
    # ------------------------------------------------------------------ mise à jour simulée : adaptateur de 9.9.9
    r = bash('bash "$1" 9.9.9', os.path.join(v, "bin", "ianpf-adapter"))
    apres_maj = photo()
    ajoutes = sorted(k for k in apres_maj if k not in avant)
    changes = sorted(k for k in apres_maj if k in avant and apres_maj[k] != avant[k])
    verifier("mise à jour simulée : l'adaptateur de la nouvelle version pose et change des fichiers d'ajout",
             r.returncode == 0 and ajoutes and changes == ["sd/ianpf-portail.service.d/ianpf-restauration.conf"],
             (r.returncode, r.stderr[-300:], ajoutes, changes))
    verifier("W-B8 : dossier du service du portail (0700) posé par l'adaptateur avant le fichier d'ajout qui l'exige",
             os.path.isdir(os.path.join(TMP, "varlib", "portail")))
    # ------------------------------------------------------------------ retour arrière (fonction de ianpf-maj)
    f = fonction_maj("defaire_adapter")
    verifier("ianpf-maj : fonction defaire_adapter présente", bool(f))
    rr = bash('VERSIONS=$1; RE_VERSION=%s; systemctl() { :; }; %s\ndefaire_adapter 9.9.9'
              % ("'^[0-9]{1,4}\\.[0-9]{1,4}\\.[0-9]{1,4}(-[a-z0-9]{1,16})?$'", f), VERSIONS) if f else None
    apres = photo()
    diff = sorted(set(k for k in set(avant) | set(apres) if avant.get(k, "ABSENT") != apres.get(k, "ABSENT")))
    verifier("retour arrière : fichiers d'ajout et tmpfiles.d EXACTEMENT ceux de la version d'avant (ajoutés retirés, "
             "changé remis, dossiers créés retirés, fichiers des autres intacts)", f and not diff,
             (diff, rr.stderr[-300:] if rr else ""))
    verifier("retour arrière : manifeste de la version annulée retiré",
             not os.path.exists(manifeste("9.9.9")) and not os.path.exists(os.path.join(MANIF, "9.9.9.avant")))
    # ------------------------------------------------------------------ A : prudence (chemins exacts vus par bash)
    r = bash('bash "$1" 9.9.9', os.path.join(v, "bin", "ianpf-adapter"))
    victime = os.path.join(TMP, "victime.conf")
    ecrire(victime, "ne pas toucher\n")
    hors = os.path.join(SD, "ianpf-agent.service.d", "ianpf-local.conf")
    hors_bash = SD + "/ianpf-agent.service.d/ianpf-local.conf"      # EXACTEMENT « $SD/… » côté bash (défaut A)
    pose_modifie = os.path.join(SD, "ianpf-agent.service.d", "ianpf-descripteurs.conf")
    if os.path.exists(pose_modifie):
        with open(pose_modifie, "a", encoding="utf-8", newline="\n") as fm:
            fm.write("# ajouté par l'administrateur après la pose\n")
    liens = True
    lien_p = os.path.join(SD, "ianpf-action.service.d", "ianpf-restauration.conf")
    try:
        os.remove(lien_p)
        os.symlink(victime, lien_p)
    except (OSError, NotImplementedError):
        liens = False
    liste = manifeste("9.9.9")
    if os.path.exists(liste):
        h = sha(hors)
        with open(liste, "a", encoding="utf-8", newline="\n") as fl:
            for p in (hors_bash, b(hors), victime, b(victime), SD + "/../victime.conf"):
                fl.write("nouveau - %s\npose %s - %s\n" % (p, h, p))
    rr = bash('VERSIONS=$1; RE_VERSION=%s; systemctl() { :; }; %s\ndefaire_adapter 9.9.9'
              % ("'^[0-9]{1,4}\\.[0-9]{1,4}\\.[0-9]{1,4}(-[a-z0-9]{1,16})?$'", f), VERSIONS) if f else None
    verifier("A : manifeste trafiqué (chemins exacts de bash, même avec l'empreinte du fichier) : réglage local de "
             "l'administrateur ianpf-local.conf GARDÉ, cible hors de systemd intacte",
             bool(f) and open(victime, encoding="utf-8").read() == "ne pas toucher\n" and os.path.exists(hors),
             (os.path.exists(victime), os.path.exists(hors), rr.stderr[-300:] if rr else ""))
    verifier("A : fichier posé par l'adaptateur puis modifié par l'administrateur : GARDÉ au retour arrière",
             os.path.exists(pose_modifie) and "après la pose" in open(pose_modifie, encoding="utf-8").read(),
             os.path.exists(pose_modifie))
    verifier("A : lien posé à la place d'un fichier de l'adaptateur : ni suivi ni retiré",
             not liens or (os.path.islink(lien_p) and open(victime, encoding="utf-8").read() == "ne pas toucher\n"),
             liens)
    # nettoyage de l'essai A (fichiers gardés exprès)
    for p in (lien_p, pose_modifie):
        if os.path.lexists(p):
            os.remove(p)
    # ------------------------------------------------------------------ W-B3 : manifestes hors de portée
    src_ad = open(os.path.join(RACINE, "bin", "ianpf-adapter"), encoding="utf-8").read()
    m = re.search(r"^MANIF_DIR=\$\{IANPF_ADAPTER_MANIFESTES:-([^}]+)\}", src_ad, re.M)
    defaut = m.group(1) if m else ""
    inst = open(os.path.join(RACINE, "install.sh"), encoding="utf-8").read() + src_ad
    rw = [l for l in inst.splitlines() if l.startswith("ReadWritePaths=")]
    couvert = [l for l in rw for x in l.split("=", 1)[1].split()
               if defaut and (defaut + "/").startswith(x.lstrip("-").rstrip("/") + "/")]
    verifier("W-B3 : manifestes de l'adaptateur hors de /var/lib/ianpf, dans aucun ReadWritePaths des unités",
             defaut.startswith("/var/lib/") and not (defaut + "/").startswith("/var/lib/ianpf/") and not couvert,
             (defaut, couvert[:3]))
    if SOUS_ROOT:
        r = bash('bash "$1" 9.9.9', os.path.join(v, "bin", "ianpf-adapter"))
        os.chmod(MANIF, 0o755)
        avant_l = os.path.exists(manifeste("9.9.9"))
        rr = bash('bash "$1" defaire 9.9.9', os.path.join(v, "bin", "ianpf-adapter"))
        verifier("W-B3 (root) : dossier des manifestes non 0700 : « defaire » refuse et ne touche à rien",
                 rr.returncode != 0 and avant_l and os.path.exists(manifeste("9.9.9")), (rr.returncode, rr.stderr[-200:]))
        os.chmod(MANIF, 0o700)
    bash('bash "$1" defaire 9.9.9', os.path.join(v, "bin", "ianpf-adapter"))
    # ------------------------------------------------------------------ W-B2 : retour par un ANCIEN ianpf-maj
    pris = photo()
    cohe = os.path.join(MANIF, "ianpf-adapter")
    try:
        os.symlink(os.path.join(VERSIONS, "1.0.0"), LIEN)
        a_lien = True
    except (OSError, NotImplementedError):
        a_lien = False
    r = bash('bash "$1" 9.9.9', os.path.join(v, "bin", "ianpf-adapter"))
    pose_ok = os.path.exists(os.path.join(SD, "ianpf-adapter-coherence.timer")) and os.path.isfile(cohe)
    shutil.rmtree(v)      # ancien ianpf-maj : basculer vers 1.0.0, PAS de defaire, version annulée retirée du disque
    rr = bash('bash "$1" coherence', cohe) if os.path.isfile(cohe) else None
    apres = photo()
    diff = sorted(set(k for k in set(pris) | set(apres) if pris.get(k, "ABSENT") != apres.get(k, "ABSENT")))
    verifier("W-B2 : l'adaptateur pose sa copie root et le minuteur de cohérence", pose_ok, r.stderr[-200:])
    verifier("W-B2 : retour mené par un ANCIEN ianpf-maj (aucun « defaire ») : la cohérence remet les fichiers d'ajout "
             "d'avant et oublie le manifeste de la version annulée",
             a_lien and rr is not None and rr.returncode == 0 and not diff and not os.path.exists(manifeste("9.9.9")),
             (a_lien, diff, rr.stderr[-300:] if rr else "pas de copie"))
    # version PLUS ANCIENNE retirée du disque (ménage) : manifeste oublié, fichiers gardés (ils servent la version en service)
    v0 = preparer_version("0.9.0")
    ecrire(os.path.join(SD, "ianpf-portail.service.d", "ianpf-restauration.conf"), "# version 0.8\n")
    bash('bash "$1" 0.9.0', os.path.join(v0, "bin", "ianpf-adapter"))
    pris = photo()
    shutil.rmtree(v0)
    rr = bash('bash "$1" coherence', cohe) if os.path.isfile(cohe) else None
    verifier("W-B2 : version plus ancienne retirée du disque : rien défait, manifeste oublié",
             a_lien and rr is not None and photo() == pris and not os.path.exists(manifeste("0.9.0")),
             (a_lien, rr.stderr[-200:] if rr else ""))
    # ------------------------------------------------------------------ branchement dans ianpf-maj
    src = open(os.path.join(RACINE, "bin", "ianpf-maj"), encoding="utf-8").read()
    auto = src.split("cmd_installer() {", 1)[-1].split("\ncmd_retour() {", 1)[0]
    manuel = src.split("\ncmd_retour() {", 1)[-1].split("\ncmd_reprise() {", 1)[0]
    reprise = src.split("\ncmd_reprise() {", 1)[-1].split("\ncmd_etat() {", 1)[0]
    verifier("ianpf-maj : retour automatique, retour manuel et retour au démarrage défont la version annulée",
             re.search(r'basculer "\$cur"\s*\n\s*defaire_adapter "\$v"', auto) is not None
             and 'defaire_adapter "$cur"' in manuel and 'basculer "$valide"; defaire_adapter "$cur"' in reprise)
    verifier("ianpf-adapter : marqueur du mode « defaire » (un adaptateur plus ancien n'est jamais appelé ainsi)",
             "IANPF-ADAPTER-DEFAIRE" in open(os.path.join(RACINE, "bin", "ianpf-adapter"), encoding="utf-8").read()
             and "grep -q 'IANPF-ADAPTER-DEFAIRE'" in f)
finally:
    shutil.rmtree(TMP, ignore_errors=True)

print("Bilan : %d réussis, %d échoués." % tuple(OK))
sys.exit(1 if OK[1] else 0)
