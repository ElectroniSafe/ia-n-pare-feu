# IA-N Pare-feu — page « Switchs » (demande D-SYS-SW-1, audit SYS-4, 5, 6, 10)
# Réglage SNMPv3 des switchs administrables (coupure du port d'une machine isolée), mode faible à part avec
# avertissement fort, ports protégés, coupure « quand même » d'un équipement déclaré.
# L'interface n'écrit JAMAIS /etc/ianpf/switchs.conf ni les secrets : tout passe par le service d'actions root
# (action « switchs », code exigé pour toute écriture). Les mots de passe ne sont jamais relus ni réaffichés.
import ipaddress, re
from fastapi import Request
import ianpf_commun as C

MENU = [("/switchs", "sw.menu", "avance")]

AUTHS = ("SHA", "SHA-224", "SHA-256", "SHA-384", "SHA-512")
PRIVS = ("AES", "AES-192", "AES-256")
RE_UTILISATEUR = re.compile(r"[A-Za-z0-9._-]{1,32}")
RE_MAC = re.compile(r"([0-9a-f]{2}:){5}[0-9a-f]{2}")
try:   # D-SYS-SW-7 : règle UNIQUE des ports protégés, partagée avec le service root (qui tranche en dernier ressort)
    from ianpf_switch import valider_ports_switch
except Exception:   # module absent : le service root refusera lui-même (code « proteges »)
    valider_ports_switch = None
ERREURS = {"cible_non_prouvee", "adresse", "utilisateur", "auth", "priv", "mdp", "proteges", "max_mac", "mac", "accord", "confirmer",
           "inconnu", "absent", "echec"}
OK = {"enregistre", "retire", "faible", "coupe"}


def _ipv4(x):
    try:
        return ipaddress.IPv4Address(x).is_private
    except ValueError:
        return False


def brancher(app, o):

    async def etat():
        r = await o.action_async("switchs", {"op": "etat"}, delai=20)
        if not r.get("ok"):
            return None
        return r

    def macs_epinglees():
        sp = o.lire_json("switch-ports", {}) or {}
        m = sp.get("macs_switch") if isinstance(sp, dict) else {}
        return {k: str(v).lower() for k, v in (m.items() if isinstance(m, dict) else []) if RE_MAC.fullmatch(str(v).lower())}

    def refus_serveur():
        """Derniers refus « équipement déclaré » (switch.refus_serveur) : bouton « Couper quand même »."""
        vus, out = set(), []
        for ev in reversed(o.lire_evenements(400)):
            p = ev.get("params") if isinstance(ev.get("params"), dict) else {}
            ip = str(p.get("ip", ""))
            if ev.get("cle") == "switch.refus_serveur" and _ipv4(ip) and ip not in vus:
                vus.add(ip)
                out.append({"ip": ip, "t": ev.get("ts", 0), "ref": C.ref_alerte(ev)})   # ZONE-CIBLES-RÉSEAU : alerte citée
        return out[:10]

    @app.get("/switchs", response_class=o.HTMLResponse)
    async def switchs(req: Request):
        s, redir = o.exiger(req)
        if redir:
            return redir
        e = await etat()
        q = req.query_params
        _ = o.traducteur(o.langue_de(req))
        return o.rendu(req, "switchs.html", s, e=e or {"switchs": [], "faible": False}, indisponible=e is None,
                       auths=AUTHS, privs=PRIVS, macs=macs_epinglees(), refus=refus_serveur(),
                       date=lambda ts: o.date(_.lang, ts) if ts else "",
                       ok=q.get("ok", "") if q.get("ok", "") in OK else "",
                       erreur=q.get("e", "") if q.get("e", "") in ERREURS else "")

    async def poster(req):
        s, redir = o.exiger(req)
        if redir:
            return s, None, redir
        f = await o.formulaire(req)
        if not o.csrf_ok(req, f, s):
            return s, None, o.RedirectResponse("/switchs", 303)
        return s, f, None

    def retour(r, ok):
        if r.get("ok"):
            return o.RedirectResponse(f"/switchs?ok={ok}", 303)
        e = r.get("erreur", "")
        return o.RedirectResponse(f"/switchs?e={e if e in ERREURS else 'echec'}#switchs", 303)

    @app.post("/switchs/enregistrer")
    async def switchs_enregistrer(req: Request):
        s, f, redir = await poster(req)
        if redir:
            return redir
        t = lambda k, n=64: str(f.get(k, "")).strip()[:n]
        adresse, utilisateur, auth, priv = t("adresse", 15), t("utilisateur", 32), t("auth", 8), t("priv", 8)
        mdp_auth, mdp_priv = str(f.get("mdp_auth", ""))[:128], str(f.get("mdp_priv", ""))[:128]
        proteges = str(f.get("proteges", ""))[:2200]
        mac = t("mac", 17).lower()
        nouveau = f.get("nouveau") == "oui"
        if not _ipv4(adresse):
            return retour({"erreur": "adresse"}, "")
        if not RE_UTILISATEUR.fullmatch(utilisateur):
            return retour({"erreur": "utilisateur"}, "")
        if auth not in AUTHS:
            return retour({"erreur": "auth"}, "")
        if priv not in PRIVS:
            return retour({"erreur": "priv"}, "")
        # 8 caractères au moins ; laissé vide sur un switch déjà réglé = mot de passe inchangé
        if any(m and len(m) < 8 for m in (mdp_auth, mdp_priv)) or (nouveau and not (mdp_auth and mdp_priv)):
            return retour({"erreur": "mdp"}, "")
        if valider_ports_switch is not None:
            liste = valider_ports_switch(proteges)
            if liste is None:
                return retour({"erreur": "proteges"}, "")
            proteges = ",".join(liste)
        try:
            max_mac = int(t("max_mac", 3) or 3)
        except ValueError:
            max_mac = 0
        if not 1 <= max_mac <= 64:
            return retour({"erreur": "max_mac"}, "")
        if mac and not RE_MAC.fullmatch(mac):
            return retour({"erreur": "mac"}, "")
        p = {"op": "enregistrer", "adresse": adresse, "utilisateur": utilisateur, "auth": auth, "priv": priv,
             "mdp_auth": mdp_auth, "mdp_priv": mdp_priv, "proteges": proteges, "max_mac": max_mac, "mac": mac}
        r = await o.action_sensible(req, s, f, "switchs", p, delai=30)
        return retour(r, "enregistre")

    @app.post("/switchs/retirer")
    async def switchs_retirer(req: Request):
        s, f, redir = await poster(req)
        if redir:
            return redir
        adresse = str(f.get("adresse", "")).strip()[:15]
        if not _ipv4(adresse):
            return retour({"erreur": "adresse"}, "")
        if f.get("confirmer") != "oui":
            return retour({"erreur": "confirmer"}, "")
        r = await o.action_sensible(req, s, f, "switchs", {"op": "retirer", "adresse": adresse}, delai=30)
        return retour(r, "retire")

    @app.post("/switchs/faible")
    async def switchs_faible(req: Request):
        s, f, redir = await poster(req)
        if redir:
            return redir
        oui = f.get("faible") == "oui"
        if oui and f.get("accord") != "oui":   # avertissement fort lu et accepté avant toute écriture
            return retour({"erreur": "accord"}, "")
        r = await o.action_sensible(req, s, f, "switchs", {"op": "faible", "oui": oui}, delai=30)
        return retour(r, "faible")

    @app.post("/switchs/couper")
    async def switchs_couper(req: Request):
        s, f, redir = await poster(req)
        if redir:
            return redir
        ip = str(f.get("ip", "")).strip()[:15]
        if not _ipv4(ip):
            return retour({"erreur": "adresse"}, "")
        if f.get("confirmer") != "oui":
            return retour({"erreur": "confirmer"}, "")
        # D-SYS-SW-2 (SYS-5) : action root « switch_couper_accord » (code exigé) ; les autres contrôles restent au module
        # ZONE-CIBLES-RÉSEAU : l'alerte qui déclenche la coupure est CITÉE ; le service root la revérifie (même adresse)
        ref = str(f.get("alerte", "")).strip()[:17]
        r = await o.action_sensible(req, s, f, "switch_couper_accord", {"ip": ip, "alerte": ref}, delai=30)
        return retour(r, "coupe")
