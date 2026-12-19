#!/usr/bin/env python3
# Assistance payante — partie PORTAIL, implémentation DE RÉFÉRENCE (le portail de production est géré ailleurs :
# rien n'est posé en production ici). Conception : docs/ASSISTANCE-PAYANTE.md.
#   - tarifs : TARIFS ci-dessous (abonné au service facultatif, non abonné), par bloc de 15 min ; mention HT ou TTC réglable ;
#   - paiement : Stripe Checkout (paiement d'un bloc de 15 min), webhook « checkout.session.completed » vérifié par
#     signature (Stripe-Signature : t=…, v1=HMAC-SHA256(secret, "t.corps"), 5 min de tolérance), montant/devise/ticket
#     revérifiés, idempotent ; MODE TEST UNIQUEMENT : une clé qui ne commence pas par « sk_test_ » est refusée ;
#   - après paiement : ticket SIGNÉ (Ed25519, même format que l'assistance gratuite + ticket_id, minutes, offre, agent)
#     rendu au pare-feu abonné qui le demande ; non abonné : CODE À USAGE UNIQUE (24 h) affiché sur la page publique,
#     saisi par le client sur son pare-feu, échangé une seule fois contre le ticket signé ;
#   - facture : interface vers le système du portail (Pennylane) : une ligne par paiement dans factures-a-emettre.jsonl
#     (le portail l'émet, comme ses autres factures) ; un refus de périmètre ou une escalade ne génère aucun bloc de plus.
# Le texte du problème ne passe PAS par ici (il va du pare-feu au bastion) : le portail ne voit que ce qui sert à
# facturer. Licence : GPL-3.0-or-later
import base64, hashlib, hmac, html, json, os, re, secrets, threading, time, urllib.parse, urllib.request

TARIFS = {"abonne": 1500, "non_abonne": 5500}   # centimes par bloc de 15 min
BLOC_MIN = 15
PAYER_MAX, PAYER_FENETRE = 100, 600  # audit B8 : plafond GLOBAL de tickets publics par 10 min (sans jeton)
PAYER_MAX_ORIGINE, PAYER_MAX_RESEAU = 3, 10   # audit IA-16 : par adresse, et par /24 (IPv4) ou /48 (IPv6), par 10 min
TOLERANCE_WEBHOOK = 300
CODE_VIE = 86400
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
RE_SESSION = re.compile(r"s-[a-z2-7]{20}")
RE_HEX64 = re.compile(r"[0-9a-f]{64}")
RE_TICKET = re.compile(r"t[kn]-[a-z2-7]{16}")
EXPLICATION = ("Pourquoi deux tarifs ? Un abonné au service facultatif est déjà relié de façon sûre à ElectroniSafe : l'historique "
               "de son pare-feu et ses sauvegardes de configuration existent, l'intervention va donc plus vite. Pour un "
               "non-abonné, il faut d'abord établir une liaison temporaire sûre et vérifier la version et la configuration, "
               "sans historique.")


class Refus(Exception):
    def __init__(self, code, statut=400):
        super().__init__(code)
        self.code, self.statut = code, statut


def canon(v):
    return json.dumps(v, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


class ServicePaiement:
    def __init__(self, dossier, stripe_url, stripe_cle, webhook_secret, cle_signature, url_publique, mention="HT"):
        if not stripe_cle.startswith("sk_test_") or not webhook_secret.startswith("whsec_"):
            raise SystemExit("service de paiement de RÉFÉRENCE : clés Stripe de TEST seulement (sk_test_…, whsec_…)")
        if mention not in ("HT", "TTC"):
            raise SystemExit("mention : HT ou TTC")
        self.d, self.stripe_url, self.cle, self.secret = dossier, stripe_url.rstrip("/"), stripe_cle, webhook_secret.encode()
        self.signe = cle_signature          # cryptography Ed25519PrivateKey (même clé que les tickets d'assistance)
        self.url_publique, self.mention = url_publique.rstrip("/"), mention
        self.verrou = threading.Lock()
        self.p = os.path.join(dossier, "tickets-payants.json")
        try:
            self.etat = json.load(open(self.p, encoding="utf-8"))
        except (OSError, ValueError):
            self.etat = {"tickets": {}, "evenements": [], "codes": {}}

    def sauver(self):
        tmp = self.p + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.etat, f)
        os.replace(tmp, self.p)

    # ---------- Stripe Checkout (API REST, formulaire encodé)
    def checkout(self, ticket_id, offre, montant, prolongation=False):
        donnees = {"mode": "payment", "line_items[0][quantity]": "1",
                   "line_items[0][price_data][currency]": "eur",
                   "line_items[0][price_data][unit_amount]": str(montant),
                   "line_items[0][price_data][product_data][name]":
                       f"Assistance IA-N Pare-feu — {BLOC_MIN} min ({'abonné' if offre == 'abonne' else 'non abonné'}){' — prolongation' if prolongation else ''}",
                   "metadata[ticket_id]": ticket_id, "metadata[prolongation]": "1" if prolongation else "0",
                   "success_url": f"{self.url_publique}/assistance/merci/{ticket_id}", "cancel_url": f"{self.url_publique}/assistance"}
        req = urllib.request.Request(self.stripe_url + "/v1/checkout/sessions", urllib.parse.urlencode(donnees).encode(),
                                     method="POST", headers={"Authorization": "Bearer " + self.cle,
                                                             "Content-Type": "application/x-www-form-urlencoded",
                                                             "Idempotency-Key": ticket_id + ("-p" if prolongation else "") + "-" + str(len(self.etat["evenements"]))})
        with urllib.request.urlopen(req, timeout=20) as r:
            v = json.loads(r.read(1_000_000))
        if not (isinstance(v.get("id"), str) and v["id"].startswith("cs_test_") and isinstance(v.get("url"), str)):
            raise Refus("stripe", 502)
        return v

    def nouveau(self, offre, site="", session="", csr="", minutes=BLOC_MIN):
        if offre not in TARIFS or minutes != BLOC_MIN:
            raise Refus("parametre")
        if session and not (RE_SESSION.fullmatch(session) and RE_HEX64.fullmatch(csr)):
            raise Refus("parametre")
        with self.verrou:   # audit B8 : tickets jamais payés oubliés après 24 h (le registre ne grossit pas sans fin)
            vieux = [k for k, v in self.etat["tickets"].items() if v.get("etat") == "attente" and v.get("cree", 0) < time.time() - 86400]
            for k in vieux:
                self.etat["tickets"].pop(k, None)
        tid = ("tk-" if offre == "abonne" else "tn-") + base64.b32encode(secrets.token_bytes(10)).decode().lower()[:16]
        montant = TARIFS[offre]
        cs = self.checkout(tid, offre, montant)
        with self.verrou:
            self.etat["tickets"][tid] = {"offre": offre, "site": site, "session": session, "csr": csr, "minutes": minutes,
                                         "montant": montant, "checkout": cs["id"], "etat": "attente", "cree": time.time(),
                                         "prolongations": []}
            self.sauver()
        return tid, cs["url"], montant

    # ---------- webhook Stripe : signature, puis contenu revérifié
    def webhook(self, corps, entete):
        try:
            champs = dict(x.split("=", 1) for x in entete.split(","))
            t = int(champs["t"])
            attendu = hmac.new(self.secret, f"{t}.".encode() + corps, hashlib.sha256).hexdigest()
        except (ValueError, KeyError, AttributeError):
            raise Refus("signature", 400)
        signes = [v for k, v in (x.split("=", 1) for x in entete.split(",")) if k == "v1"]
        if not any(hmac.compare_digest(attendu, s) for s in signes):
            raise Refus("signature", 400)
        if abs(time.time() - t) > TOLERANCE_WEBHOOK:
            raise Refus("signature_perimee", 400)
        ev = json.loads(corps)
        with self.verrou:
            if ev.get("id") in self.etat["evenements"]:
                return {"deja": True}                 # rejeu du même événement : sans effet
            self.etat["evenements"] = (self.etat["evenements"] + [ev.get("id")])[-5000:]
            if ev.get("type") != "checkout.session.completed":
                self.sauver()
                return {"ignore": True}
            o = ev.get("data", {}).get("object", {})
            tid = (o.get("metadata") or {}).get("ticket_id", "")
            t_ = self.etat["tickets"].get(tid)
            prolong = (o.get("metadata") or {}).get("prolongation") == "1"
            if not t_ or o.get("payment_status") != "paid" or o.get("currency") != "eur" or o.get("amount_total") != TARIFS[t_["offre"]]:
                raise Refus("contenu", 400)
            if prolong:
                p = next((x for x in t_["prolongations"] if x["checkout"] == o.get("id") and x["etat"] == "attente"), None)
                if not p:
                    raise Refus("contenu", 400)
                p["etat"] = "paye"
            else:
                if o.get("id") != t_["checkout"]:
                    raise Refus("contenu", 400)
                t_["etat"] = "paye"
                if t_["offre"] == "non_abonne":
                    code = "-".join("".join(secrets.choice(ALPHABET) for _ in range(4)) for _ in range(3))
                    t_["code_h"] = hashlib.sha256(code.encode()).hexdigest()
                    t_["code_jusqu"] = time.time() + CODE_VIE
                    self.etat["codes"][t_["code_h"]] = tid
                    t_["code_a_montrer"] = code       # montré UNE fois sur la page « merci », puis effacé
            self.sauver()
            with open(os.path.join(self.d, "factures-a-emettre.jsonl"), "a", encoding="utf-8") as f:   # → Pennylane (portail)
                f.write(json.dumps({"t": time.time(), "ticket": tid, "montant_centimes": o["amount_total"], "devise": "eur",
                                    "mention": self.mention, "offre": t_["offre"], "objet": f"Assistance {BLOC_MIN} min",
                                    "stripe_checkout": o.get("id"), "client_stripe": o.get("customer", "")}) + "\n")
        return {"ok": True}

    def ticket_signe(self, tid, session, csr, extra=None):
        t_ = self.etat["tickets"][tid]
        maint = int(time.time())
        tk = {"v": 1, "site": t_["site"] or ("na-" + hashlib.sha256(tid.encode()).hexdigest()[:12]), "session": session,
              "csr_sha256": csr, "niveau": 2, "emis": maint, "fin": maint + t_["minutes"] * 60, "ticket_id": tid,
              "minutes": t_["minutes"], "offre": t_["offre"], "agent": "ia", **(extra or {})}
        return {"ticket": tk, "sig": base64.b64encode(self.signe.sign(canon(tk).encode())).decode()}

    # ---------- routes appelées par le pare-feu (via son connecteur portail, journalisé chez le client)
    def statut(self, tid, site):
        with self.verrou:
            t_ = self.etat["tickets"].get(tid)
            if not t_ or t_["site"] != site:
                raise Refus("absent", 404)
            p = next((x for x in t_["prolongations"] if x["etat"] == "paye"), None)
            if p:   # prolongation payée : nouvelle fin = ancienne fin + 15 min (transmise aussi au bastion)
                p["etat"] = "rendu"
                fin = t_["fin_rendue"] + BLOC_MIN * 60
                t_["fin_rendue"] = fin
                self.sauver()
                tk = {"v": 1, "site": t_["site"], "session": t_["session"], "ticket_id": tid, "prolongation": True, "fin": fin}
                return {"etat": "paye", "ticket": tk, "sig": base64.b64encode(self.signe.sign(canon(tk).encode())).decode()}
            if t_["etat"] != "paye":
                return {"etat": t_["etat"]}
            t_["etat"] = "rendu"
            r = self.ticket_signe(tid, t_["session"], t_["csr"])
            t_["fin_rendue"] = r["ticket"]["fin"]
            self.sauver()
            return {"etat": "paye", **r}

    def echanger_code(self, code, session, csr):
        if not (isinstance(code, str) and re.fullmatch(r"[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}", code)
                and RE_SESSION.fullmatch(str(session)) and RE_HEX64.fullmatch(str(csr))):
            raise Refus("parametre")
        h = hashlib.sha256(code.encode()).hexdigest()
        with self.verrou:
            tid = self.etat["codes"].pop(h, None)          # usage UNIQUE : retiré avant toute autre vérification
            t_ = self.etat["tickets"].get(tid or "")
            if not t_ or t_.get("code_jusqu", 0) < time.time() or t_["etat"] != "paye":
                self.sauver()
                raise Refus("code", 403)
            t_.update(etat="rendu", session=session, csr=csr, code_a_montrer="")
            r = self.ticket_signe(tid, session, csr)
            t_["fin_rendue"] = r["ticket"]["fin"]
            self.sauver()
            return r

    def prolongation(self, tid, site, session):
        with self.verrou:
            t_ = self.etat["tickets"].get(tid)
            if not t_ or t_["site"] != site or t_["session"] != session or t_["etat"] != "rendu" or len(t_["prolongations"]) >= 4:
                raise Refus("absent", 404)
        cs = self.checkout(tid, t_["offre"], TARIFS[t_["offre"]], prolongation=True)
        with self.verrou:
            t_["prolongations"].append({"checkout": cs["id"], "etat": "attente"})
            self.sauver()
        return cs["url"]

    @staticmethod
    def _cles_origine(origine):
        import ipaddress
        try:
            a = ipaddress.ip_address(str(origine).split("%")[0])
        except ValueError:
            return ("o:?", "r:?")
        reseau = ipaddress.ip_network(f"{a}/{24 if a.version == 4 else 48}", strict=False)
        return ("o:" + a.compressed, "r:" + str(reseau))

    # ---------- HTTP (appelé par le portail, ou par le faux portail du banc)
    def traiter(self, methode, chemin, corps, entetes, site=None, origine=None):
        """(statut, type, octets). site : site du jeton portail (None = appel public, sans jeton).
        origine : adresse du client vue par le portail (audit IA-16 : débit borné PAR ORIGINE en plus du plafond global)."""
        try:
            if methode == "POST" and chemin == "/webhook/stripe":
                return self._json(200, self.webhook(corps, entetes.get("Stripe-Signature", "")))
            if methode == "POST" and chemin == "/api/v1/assistance/code":
                d = json.loads(corps or b"{}")
                return self._json(200, self.echanger_code(d.get("code"), d.get("session"), d.get("csr_sha256")))
            if methode == "GET" and chemin == "/assistance":
                return self._page_publique()
            if methode == "POST" and chemin == "/assistance/payer":
                # audit B8 : page PUBLIQUE sans jeton : débit borné (chaque appel crée une session Stripe et un ticket)
                with self.verrou:
                    t0 = time.time()
                    self.payer_recents = [x for x in getattr(self, "payer_recents", []) if x > t0 - PAYER_FENETRE]
                    if len(self.payer_recents) >= PAYER_MAX:
                        raise Refus("debit", 429)
                    if origine:
                        cles = self._cles_origine(origine)
                        recents = getattr(self, "payer_origines", {})
                        recents = {k: [x for x in v if x > t0 - PAYER_FENETRE] for k, v in recents.items()}
                        self.payer_origines = {k: v for k, v in recents.items() if v}
                        if len(recents.get(cles[0], [])) >= PAYER_MAX_ORIGINE or len(recents.get(cles[1], [])) >= PAYER_MAX_RESEAU:
                            raise Refus("debit", 429)
                        for k in cles:
                            self.payer_origines.setdefault(k, []).append(t0)
                    self.payer_recents.append(t0)
                tid, url, _m = self.nouveau("non_abonne")
                return 303, "location", url.encode()    # redirection vers la page de paiement Stripe
            m = re.fullmatch(r"/assistance/merci/(tn-[a-z2-7]{16})", chemin)
            if methode == "GET" and m:
                return self._page_merci(m.group(1))
            if site is None:
                raise Refus("jeton", 401)
            d = json.loads(corps or b"{}") if methode == "POST" else {}
            if methode == "POST" and chemin == "/api/v1/assistance/ticket-payant":
                if d.get("site") != site:
                    raise Refus("parametre")
                tid, url, montant = self.nouveau("abonne", site, d.get("session", ""), d.get("csr_sha256", ""), d.get("minutes"))
                return self._json(200, {"ticket_id": tid, "url_paiement": url, "montant": montant, "devise": "eur",
                                        "mention": self.mention, "minutes": BLOC_MIN})
            m = re.fullmatch(r"/api/v1/assistance/ticket-payant/(tk-[a-z2-7]{16})", chemin)
            if methode == "GET" and m:
                return self._json(200, self.statut(m.group(1), site))
            if methode == "POST" and chemin == "/api/v1/assistance/prolongation":
                if not RE_TICKET.fullmatch(str(d.get("ticket_id", ""))):
                    raise Refus("parametre")
                return self._json(200, {"url_paiement": self.prolongation(d["ticket_id"], site, d.get("session"))})
            raise Refus("absent", 404)
        except Refus as e:
            return self._json(e.statut, {"erreur": e.code})
        except (ValueError, KeyError, OSError):
            return self._json(400, {"erreur": "requete"})

    @staticmethod
    def _json(code, v):
        return code, "application/json", json.dumps(v).encode()

    def _page_publique(self):
        e = html.escape
        p = (f"<!doctype html><meta charset=utf-8><title>Assistance IA-N Pare-feu</title>"
             f"<h1>Assistance à distance — non abonné</h1><p>{e(str(TARIFS['non_abonne'] // 100) + ' € ' + self.mention + ' les ' + str(BLOC_MIN) + ' minutes, payés d’avance.')}</p>"
             f"<p>{e(EXPLICATION)}</p><p>Vous échangerez d'abord avec un assistant d'intelligence artificielle ; un humain reste joignable. "
             f"Assistance réservée aux versions officielles non modifiées (voir les conditions).</p>"
             f"<form method=post action=/assistance/payer><button>Payer et recevoir mon code</button></form>")
        return 200, "text/html; charset=utf-8", p.encode()

    def _page_merci(self, tid):
        with self.verrou:
            t_ = self.etat["tickets"].get(tid)
            code = (t_ or {}).get("code_a_montrer", "")
            if code:
                t_["code_a_montrer"] = ""
                self.sauver()
        msg = (f"Votre code à usage unique (valable 24 h) : <b>{html.escape(code)}</b>. Saisissez-le dans la page « Assistance » "
               f"de votre pare-feu, avec la description de votre problème.") if code else "Paiement en cours de validation, ou code déjà affiché."
        return 200, "text/html; charset=utf-8", f"<!doctype html><meta charset=utf-8><p>{msg}</p>".encode()
