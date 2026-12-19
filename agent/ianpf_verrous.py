# IA-N Pare-feu — liste de TOUS les verrous (flock / lockf) de la box et masques systemd des services confinés qui n'en
# ont pas l'usage (Y-M1, vérification de 30a9359, 17/12/2026). Utilisé par bin/ianpf-masquer-verrous (unités écrites
# par install.sh) et par ianpf_action.lancer_unite (unités passagères durcies). Règle et raisons : en-tête du programme.
# Licence : GPL-3.0-or-later
import os, sys

# TOUS les verrous (flock / lockf) du produit. Ajouter ici tout nouveau verrou : banc/essai-verification-30a9359.py
# compare cette liste aux verrous trouvés dans le code.
VERROUS = (
    "/var/lib/ianpf/.verrou",                          # verrou global (ianpf_commun.Verrou)
    "/var/lib/ianpf/alertes-envoyees.json.verrou",     # registre des alertes (ianpf_commun._autoriser_envoi)
    "/var/lib/ianpf/.verrou-switch",                   # ianpf_switch.VerrouSwitch
    "/var/lib/ianpf/.reseau-verrou",                   # bin/ianpf-reseau
    "/var/lib/ianpf/.inventaire-mdp",                  # ianpf_inventaire (essai de mot de passe)
    "/var/lib/ianpf/categories/.verrou",               # ianpf_categories.Verrou
    "/var/lib/ianpf/regles/.verrou",                   # ianpf_regles.Verrou
    "/var/lib/ianpf/assistance/.verrou",               # ianpf_assistance.Verrou
    "/var/lib/ianpf/ia/.verrou",                       # ianpf_ia (dossier 0700 du compte de l'IA)
    "/var/lib/ianpf/portail/.verrou",                  # ianpf_portail.Verrou (état du portail)
    "/var/lib/ianpf/portail/.verrou-service",          # verrou global vu par le service du portail (IANPF_VERROU)
    "/var/lib/ianpf-adapter/.verrou",                  # bin/ianpf-adapter
    "/etc/ianpf/vpn/.verrou",                          # ianpf_vpn.Verrou
    "/run/ianpf-maj.lock",                             # bin/ianpf-maj
    "/run/ianpf-qos.verrou",                           # bin/ianpf-qos
    "/run/ianpf-sauvegardes.verrou",                   # bin/ianpf-sauvegardes
    "/run/ianpf-pays.verrou",                          # ianpf_pays.Verrou
    "/run/ianpf/ssh-local.verrou",                     # bin/ianpf-ssh-local
)
DEBUT = "# --- verrous hors de portée (bin/ianpf-masquer-verrous, Y-M1) ---"
FIN = "# --- fin des verrous hors de portée ---"


def _chemins(valeur):
    return [c.lstrip("-+") for c in valeur.split() if c.strip("-+")]


def sous(chemin, racine):
    racine = racine.rstrip("/") or "/"
    return chemin == racine or chemin.startswith(racine + "/")


def masques(texte):
    """Verrous à rendre inaccessibles pour cette unité (vide si l'unité n'est pas confinée par ProtectSystem=strict)."""
    rw, inacc, strict = [], [], False
    for l in texte.splitlines():
        l = l.strip()
        if l.startswith("#") or "=" not in l:
            continue
        k, v = l.split("=", 1)
        k = k.strip()
        if k == "ProtectSystem":
            strict = v.strip() == "strict"
        elif k in ("ReadWritePaths", "BindPaths"):
            rw = rw + [c.split(":")[0] for c in _chemins(v)] if v.strip() else []   # valeur vide = remise à zéro
        elif k == "InaccessiblePaths":
            inacc = inacc + _chemins(v) if v.strip() else []
        # Z-B1 (vérification de c287570) : dossiers que systemd rend inscriptibles à l'unité elle-même
        elif k in ("RuntimeDirectory", "StateDirectory"):
            base = "/run/" if k == "RuntimeDirectory" else "/var/lib/"
            rw = rw + [base + c.split(":")[0].strip("/") for c in v.split() if c.strip("/")]
    if not strict:
        return []
    return [v for v in VERROUS if not any(sous(v, r) for r in rw) and not any(sous(v, i) for i in inacc)]


def appliquer(texte):
    """Texte de l'unité avec le bloc des masques (re)posé à la fin de [Service] ; idempotent."""
    lignes = texte.splitlines()
    if DEBUT in lignes:
        i = lignes.index(DEBUT)
        j = lignes.index(FIN, i) if FIN in lignes[i:] else i
        lignes = lignes[:i] + lignes[j + 1:]
    m = masques("\n".join(lignes))
    if not m:
        return "\n".join(lignes) + "\n"
    bloc = [DEBUT] + ["InaccessiblePaths=-" + v for v in m] + [FIN]
    try:
        s = lignes.index("[Service]")
    except ValueError:
        return "\n".join(lignes) + "\n"
    fin = next((k for k in range(s + 1, len(lignes)) if lignes[k].startswith("[")), len(lignes))
    return "\n".join(lignes[:fin] + bloc + lignes[fin:]) + "\n"


def creer(verrou):
    """Verrou absent : fichier vide 0600, propriétaire = celui de son dossier (s'il existe ; jamais de dossier créé)."""
    if verrou.startswith("/run/") or os.path.lexists(verrou):
        return
    d = os.path.dirname(verrou)
    try:
        st = os.lstat(d)
    except OSError:
        return
    import stat as S
    if not S.S_ISDIR(st.st_mode):
        return
    try:
        fd = os.open(verrou, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except OSError:
        return
    try:
        if hasattr(os, "fchown"):
            os.fchown(fd, st.st_uid, st.st_gid)
    finally:
        os.close(fd)


def proprietes(props):
    """Unité passagère (systemd-run) : propriétés + masques des verrous qu'elle ne peut pas écrire."""
    m = masques("\n".join(props))
    return tuple(props) + (("InaccessiblePaths=" + " ".join("-" + v for v in m),) if m else ())


def tmpfiles():
    """Lignes tmpfiles.d des verrous de /run. Z-B1 (vérification de c287570) : aussi ceux d'un sous-dossier
    (/run/ianpf/ssh-local.verrou) : dossier parent « d … - - - - » (créé s'il manque, jamais réajusté : ses droits
    restent ceux que pose son service), puis le verrou."""
    out, parents = [], []
    for v in VERROUS:
        if not v.startswith("/run/"):
            continue
        p = os.path.dirname(v)
        if p != "/run" and p not in parents:
            parents.append(p)
            out.append("d %s - - - -\n" % p)
        out.append("f %s 0600 root root -\n" % v)
    return "".join(out)


