#!/usr/bin/env python3
# IA-N Pare-feu — essai dans un VRAI NAVIGATEUR (Chrome / Edge / Chromium sans tête, piloté par le protocole
# DevTools « CDP ») de TOUS les formulaires de l'interface d'administration et du portail VPN utilisateur.
# Les essais TestClient n'envoient pas d'en-tête Origin : ils n'avaient pas vu que Chrome envoyait « Origin: null »
# sur nos formulaires quand la politique de référent était « no-referrer » (07/12 : « La page était ouverte depuis
# trop longtemps » à chaque envoi). Ici, c'est le navigateur qui construit les requêtes (Origin, Referer, cookies).
#
# Serveur visé : banc/apercu-essai.py (vraie interface + vrai portail VPN, faux services, JOURNAL d'essai : Origin
# reçu, résultat de chaque csrf_ok(), appels au service). Preuve « arrivé au service » = appel au faux service
# pendant la requête POST. Le compte d'un client n'est JAMAIS utilisé (session d'aperçu, faux service VPN).
#
# Déroulé :
#   1. parcours « Relier une boîte mail » : gmail, imap.gmail.com, 993, SSL, identifiant VIDE, mot de passe
#      d'application AVEC espaces, « Tester la connexion », /confirmer (code à 6 chiffres), « Relier » ;
#   2. exploration des pages (liens du menu + liste de départ), relevé de TOUS les formulaires POST ;
#   3. pour CHAQUE formulaire : envoi réel (vrai clic) ; 2e onglet ouvert avant le 1er envoi puis envoyé ;
#      rechargement forcé (Ctrl+F5 = Network.clearBrowserCache + Page.reload ignoreCache) puis envoi ;
#      envoi après --attente secondes (par lots d'onglets ouverts en même temps) ;
#   4. portail VPN utilisateur (connexion, 2FA, mot de passe, ajout / configuration / suppression d'appareil,
#      langue, déconnexion) : mêmes 4 variantes ;
#   5. gros formulaires légitimes (import CSV des adresses, listes QoS) ;
#   6. cas NÉGATIFS : envoi depuis une autre origine (refusé), jeton absent (refusé), jeton faux (refusé).
# Critère : aucun rejet CSRF / de session à tort, chaque envoi arrive au service ; les cas négatifs sont refusés.
#
# Usage : python banc/essai-navigateur.py --url http://127.0.0.1:8765 [--url-vpn http://127.0.0.1:8766]
#            [--attente 120] [--attendu succes|echec] [--filtre /courrier] [--navigateur …] [--rapport r.json]
#   --attendu echec : REPRODUIRE l'ancien défaut (code 0 si le refus « m.session » est observé).
#   Certificat auto-signé accepté (--ignore-certificate-errors) : https://127.0.0.1:18443 via ssh -L convient.
# Bibliothèque WebSocket : websockets (sync) si présente, sinon petit client WebSocket en bibliothèque standard.
# Aucun téléchargement ; seul fichier écrit : le profil temporaire du navigateur (supprimé à la fin).
# Licence : GPL-3.0-or-later
import argparse, base64, http.server, json, os, re, shutil, socket, ssl, struct, subprocess, sys, tempfile, threading
import time, urllib.parse, urllib.request

TEXTE_SESSION = "ouverte depuis trop longtemps"          # co.m.session (fr) ; langue forcée à fr par cookie
TEXTE_TEST_OK = "Connexion réussie"                      # co.aj.test_ok (fr)
CODE = "123456"                                           # faux services : 6 chiffres quelconques
ADRESSE = "essai.navigateur.ianpf@gmail.com"              # fictive : le faux service ne contacte personne
MDP_APPLI = "abcd efgh ijkl mnop"                         # mot de passe d'application fictif, AVEC espaces
DESTRUCTIF = re.compile(r"supprimer|revoquer|retirer|desactiver|restaurer|reinit|liberer|deconnexion|degeler|oublier|purger")
SSL_ESSAI = ssl._create_unverified_context()              # certificat auto-signé du serveur d'essai
PAGES_UI = ["/", "/recit", "/alertes", "/appareils", "/reglages", "/sauvegardes", "/ia", "/mises-a-jour", "/portail",
            "/transparence", "/politique-securite", "/a-propos", "/guide", "/interfaces", "/adresses", "/pays", "/postes",
            "/regles", "/regles/edition?id=r1", "/objets", "/nat", "/vpn", "/vpn/utilisateur/direction", "/vpn/groupes",
            "/vpn/sites", "/vpn/ipsec", "/vpn/journal", "/vpn/reglages", "/courrier", "/courrier/ajouter", "/courrier/envoye", "/systeme",
            "/web", "/qos", "/assistance", "/confirmer", "/connexion", "/installation?etape=1", "/installation?etape=2",
            "/installation?etape=3", "/installation?etape=4"]


# ------------------------------------------------------------------ WebSocket (client)
class WsStdlib:
    """Client WebSocket minimal (RFC 6455) en bibliothèque standard : texte, fragments, ping/pong, ws:// seul."""

    def __init__(self, url):
        u = urllib.parse.urlparse(url)
        self.s = socket.create_connection((u.hostname, u.port or 80), timeout=30)
        cle = base64.b64encode(os.urandom(16)).decode()
        chemin = u.path + ("?" + u.query if u.query else "")
        self.s.sendall((f"GET {chemin} HTTP/1.1\r\nHost: {u.hostname}:{u.port}\r\nUpgrade: websocket\r\n"
                        f"Connection: Upgrade\r\nSec-WebSocket-Key: {cle}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        tete = b""
        while b"\r\n\r\n" not in tete:
            m = self.s.recv(4096)
            if not m:
                raise ConnectionError("poignée de main WebSocket interrompue")
            tete += m
        tete, self.tampon = tete.split(b"\r\n\r\n", 1)
        if b" 101 " not in tete.split(b"\r\n", 1)[0]:
            raise ConnectionError("WebSocket refusé : " + tete.split(b"\r\n", 1)[0].decode("latin-1"))

    def _lire(self, n):
        while len(self.tampon) < n:
            m = self.s.recv(65536)
            if not m:
                raise ConnectionError("WebSocket fermé")
            self.tampon += m
        d, self.tampon = self.tampon[:n], self.tampon[n:]
        return d

    def _trame(self, op, data):
        masque = os.urandom(4)
        n = len(data)
        t = bytes([0x80 | op])
        t += bytes([0x80 | n]) if n < 126 else (bytes([0x80 | 126]) + struct.pack(">H", n) if n < 65536
                                                 else bytes([0x80 | 127]) + struct.pack(">Q", n))
        self.s.sendall(t + masque + bytes(b ^ masque[i % 4] for i, b in enumerate(data)))

    def send(self, texte):
        self._trame(1, texte.encode())

    def recv(self, timeout):
        self.s.settimeout(timeout)
        morceaux = []
        while True:
            try:
                b0, b1 = self._lire(2)
            except socket.timeout:
                raise TimeoutError("ws")
            op, n = b0 & 0x0F, b1 & 0x7F
            self.s.settimeout(30)           # trame commencée : la lire en entier
            if n == 126:
                n = struct.unpack(">H", self._lire(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._lire(8))[0]
            masque = self._lire(4) if b1 & 0x80 else None
            data = self._lire(n)
            if masque:
                data = bytes(b ^ masque[i % 4] for i, b in enumerate(data))
            if op == 9:
                self._trame(10, data); continue
            if op == 8:
                raise ConnectionError("WebSocket fermé par le navigateur")
            if op in (0, 1, 2):
                morceaux.append(data)
                if b0 & 0x80:
                    return b"".join(morceaux).decode()

    def close(self):
        try:
            self._trame(8, b"")
            self.s.close()
        except OSError:
            pass


class WsLib:
    """Même interface, avec websockets.sync (bibliothèque déjà installée)."""

    def __init__(self, url):
        from websockets.sync.client import connect
        self.c = connect(url, max_size=None, open_timeout=30)

    def send(self, texte):
        self.c.send(texte)

    def recv(self, timeout):
        return self.c.recv(timeout=timeout)

    def close(self):
        self.c.close()


def ouvrir_ws(url):
    if os.environ.get("IANPF_WS_STDLIB") != "1":
        try:
            import websockets.sync.client  # noqa: F401
            return WsLib(url), "websockets " + __import__("websockets").__version__
        except ImportError:
            pass
    return WsStdlib(url), "client WebSocket stdlib"


# ------------------------------------------------------------------ navigateur + CDP
def trouver_navigateur(force=None):
    if force:
        return force
    cand = []
    for var in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"):
        base = os.environ.get(var)
        if base:
            cand += [os.path.join(base, "Google", "Chrome", "Application", "chrome.exe"),
                     os.path.join(base, "Microsoft", "Edge", "Application", "msedge.exe")]
    for c in cand:
        if os.path.exists(c):
            return c
    for nom in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge"):
        if shutil.which(nom):
            return shutil.which(nom)
    raise SystemExit("essai-navigateur : aucun Chrome / Edge / Chromium trouvé (option --navigateur).")


class Navigateur:
    def __init__(self, chemin):
        self.profil = tempfile.mkdtemp(prefix="ianpf-essai-nav-")
        self.proc = subprocess.Popen([chemin, "--headless=new", "--remote-debugging-port=0", f"--user-data-dir={self.profil}",
                                      "--ignore-certificate-errors", "--no-first-run", "--no-default-browser-check",
                                      "--disable-gpu", "--disable-extensions", "--disable-sync", "--window-size=1280,1000",
                                      # onglets d'arrière-plan NON ralentis (2 onglets, lots d'onglets en attente)
                                      "--disable-background-timer-throttling", "--disable-renderer-backgrounding",
                                      "--disable-backgrounding-occluded-windows", "--disable-ipc-flooding-protection",
                                      "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        fichier = os.path.join(self.profil, "DevToolsActivePort")
        port = None
        for _ in range(300):
            try:   # fichier écrit par le navigateur au démarrage (peut être verrouillé un instant sous Windows)
                with open(fichier) as fh:
                    port = (fh.read().split() or [None])[0]
            except OSError:
                pass
            if port:
                break
            time.sleep(0.1)
        if not port:
            raise SystemExit("essai-navigateur : le navigateur n'a pas ouvert son port DevTools")
        info = json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=10))
        self.version = info.get("Browser", "?")
        self.ws, self.lib_ws = ouvrir_ws(info["webSocketDebuggerUrl"])
        self.n = 0
        self.posts = {}          # requestId -> {url, origin, referer}
        self.ordre = []
        self.console = []        # violations CSP et erreurs JavaScript
        self.charges, self.debuts = {}, {}   # par onglet : documents chargés / chargements commencés
        self.reels = {}          # requestId -> Origin réellement envoyé (requestWillBeSentExtraInfo)
        self.appel("Browser.setDownloadBehavior", {"behavior": "deny"})

    def _evenement(self, m):
        meth, p = m.get("method"), m.get("params", {})
        if meth == "Network.requestWillBeSent":
            r = p["request"]
            if r.get("method") == "POST":
                h = {k.lower(): v for k, v in r.get("headers", {}).items()}
                e = self.posts.setdefault(p["requestId"], {})
                if p["requestId"] not in self.ordre:
                    self.ordre.append(p["requestId"])
                e.update(url=r["url"])
                e.setdefault("origin", h.get("origin"))
        elif meth == "Network.requestWillBeSentExtraInfo":   # en-têtes RÉELLEMENT envoyés (pile réseau)
            h = {k.lower(): v for k, v in p.get("headers", {}).items()}
            self.reels.setdefault(p["requestId"], h.get("origin", "(absent)"))   # 1re = le POST (même id après 303)
        elif meth == "Page.loadEventFired":
            sid = m.get("sessionId")
            self.charges[sid] = self.charges.get(sid, 0) + 1
        elif meth == "Page.frameStartedLoading":
            sid = m.get("sessionId")
            self.debuts[sid] = self.debuts.get(sid, 0) + 1
        elif meth == "Log.entryAdded":
            e = p.get("entry", {})
            if e.get("level") == "error" and ("Content Security Policy" in e.get("text", "") or e.get("source") == "javascript"):
                self.console.append(f"{e.get('url', '')} : {e.get('text', '')[:220]}")
        elif meth == "Runtime.exceptionThrown":
            d = p.get("exceptionDetails", {})
            self.console.append(f"{d.get('url', '')} : exception JS {d.get('text', '')} "
                                f"{(d.get('exception') or {}).get('description', '')[:160]}")

    def appel(self, methode, params=None, session=None, delai=30):
        self.n += 1
        ident = self.n
        m = {"id": ident, "method": methode, "params": params or {}}
        if session:
            m["sessionId"] = session
        self.ws.send(json.dumps(m))
        fin = time.time() + delai
        while True:
            reste = fin - time.time()
            if reste <= 0:
                raise TimeoutError(methode)
            r = json.loads(self.ws.recv(reste))
            if r.get("id") == ident:
                if "error" in r:
                    raise RuntimeError(f"{methode} : {r['error'].get('message')}")
                return r.get("result", {})
            if "method" in r:
                self._evenement(r)

    def pomper(self, duree=0.3):
        fin = time.time() + duree
        while time.time() < fin:
            try:
                r = json.loads(self.ws.recv(max(0.05, fin - time.time())))
            except (TimeoutError, socket.timeout):
                break
            if "method" in r:
                self._evenement(r)

    def origines_depuis(self, n0):
        self.pomper(0.2)
        return [self.origine(i) for i in self.ordre[n0:]]

    def origine(self, i):
        return self.reels.get(i) or self.posts[i].get("origin") or "(absent)"

    def onglet(self):
        t = self.appel("Target.createTarget", {"url": "about:blank"})["targetId"]
        s = self.appel("Target.attachToTarget", {"targetId": t, "flatten": True})["sessionId"]
        for m in ("Page.enable", "Runtime.enable", "Network.enable", "Log.enable"):
            self.appel(m, session=s)
        # boîtes de dialogue (confirm/alert) acceptées d'office : un vrai administrateur cliquerait « OK »
        self.appel("Page.addScriptToEvaluateOnNewDocument",
                   {"source": "window.confirm = () => true; window.alert = () => {}; window.prompt = () => '';"}, session=s)
        self.appel("Emulation.setFocusEmulationEnabled", {"enabled": True}, session=s)
        self.appel("Emulation.setDeviceMetricsOverride", {"width": 1280, "height": 1000, "deviceScaleFactor": 1,
                                                          "mobile": False}, session=s)
        return Onglet(self, t, s)

    def fermer_onglet(self, o):
        try:
            self.appel("Target.closeTarget", {"targetId": o.cible})
        except Exception:
            pass

    def fermer(self):
        try:
            self.appel("Browser.close", delai=5)
        except Exception:
            pass
        try:
            self.ws.close()
        except Exception:
            pass
        try:
            self.proc.wait(10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        for _ in range(20):
            try:
                shutil.rmtree(self.profil)
                break
            except OSError:
                time.sleep(0.3)


class Onglet:
    def __init__(self, nav, cible, session):
        self.nav, self.cible, self.s = nav, cible, session

    def js(self, expr, delai=15):
        r = self.nav.appel("Runtime.evaluate", {"expression": expr, "returnByValue": True, "awaitPromise": True},
                           session=self.s, delai=delai)
        if "exceptionDetails" in r:
            d = r["exceptionDetails"]
            lignes = expr.splitlines()
            ln = d.get("lineNumber", 0)
            raise RuntimeError(f"JS : {(d.get('exception') or {}).get('description', d.get('text', ''))[:200]} ; "
                               f"ligne : {lignes[ln].strip()[:160] if 0 <= ln < len(lignes) else '?'}")
        return r.get("result", {}).get("value")

    def _marquer(self):
        self.nav.pomper(0.05)
        self.c0, self.d0 = self.nav.charges.get(self.s, 0), self.nav.debuts.get(self.s, 0)

    def attendre(self, delai=30):
        """Attend le document suivant (événements Page.loadEventFired) ; False si aucun chargement n'a commencé
        dans les 4 s (téléchargement, envoi bloqué…) ou n'a fini dans le délai."""
        t0 = time.time()
        while time.time() - t0 < delai:
            self.nav.pomper(0.1)
            if self.nav.charges.get(self.s, 0) > self.c0:
                return True
            if time.time() - t0 > 4 and self.nav.debuts.get(self.s, 0) == self.d0:
                return False
        return False

    def aller(self, url):
        self._marquer()
        self.nav.appel("Page.navigate", {"url": url}, session=self.s)
        if not self.attendre(45):
            raise TimeoutError("page non chargée : " + url)

    def recharger_force(self):
        self.nav.appel("Network.clearBrowserCache", session=self.s)
        self._marquer()
        self.nav.appel("Page.reload", {"ignoreCache": True}, session=self.s)
        if not self.attendre(45):
            raise TimeoutError("rechargement")

    def chemin(self):
        return self.js("location.pathname + location.search")

    def taper(self, selecteur, texte):
        """Focus + vraie saisie clavier (Input.insertText) après avoir vidé le champ."""
        ok = self.js(f"""(() => {{ const e = document.querySelector({json.dumps(selecteur)}); if (!e) return false;
            let d = e.closest('details'); while (d) {{ d.open = true; d = d.parentElement.closest('details'); }}
            e.scrollIntoView({{block: 'center'}}); e.focus(); if (e.select) e.select(); return true; }})()""")
        if not ok:
            raise RuntimeError("champ absent : " + selecteur)
        for t in ("keyDown", "keyUp"):
            self.nav.appel("Input.dispatchKeyEvent", {"type": t, "key": "Delete", "code": "Delete",
                                                      "windowsVirtualKeyCode": 46}, session=self.s)
        if texte:
            self.nav.appel("Input.insertText", {"text": texte}, session=self.s)

    def choisir(self, selecteur, valeur):
        self.js(f"""(() => {{ const e = document.querySelector({json.dumps(selecteur)});
            e.value = {json.dumps(valeur)}; e.dispatchEvent(new Event('change', {{bubbles: true}})); }})()""")

    def cliquer_element(self, expr_element, delai=30):
        """Vrai clic souris au centre de l'élément (expression JS qui le rend) ; requestSubmit si invisible.
        Rend True si un nouveau document a été chargé."""
        b = self.js(f"""(() => {{ const e = {expr_element}; if (!e) return null;
            let d = e.closest('details'); while (d) {{ d.open = true; d = d.parentElement.closest('details'); }}
            if (e.form) e.form.noValidate = true;
            e.scrollIntoView({{block: 'center'}}); const r = e.getBoundingClientRect();
            const vu = r.width > 0 && r.height > 0 && getComputedStyle(e).visibility !== 'hidden';
            if (vu) {{ const x = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
                       if (!(x === e || e.contains(x))) return ['masque', 0, 0]; }}
            return vu ? ['souris', r.left + r.width / 2, r.top + r.height / 2] : ['js', 0, 0]; }})()""")
        if not b:
            raise RuntimeError("bouton absent")
        self._marquer()
        if b[0] == "souris":
            for t in ("mouseMoved", "mousePressed", "mouseReleased"):
                self.nav.appel("Input.dispatchMouseEvent", {"type": t, "x": b[1], "y": b[2], "button": "left",
                                                            "clickCount": 1}, session=self.s)
        else:   # bouton masqué (bouton « sans-js », panneau) : envoi par le navigateur, même requête
            self.js(f"(() => {{ const e = {expr_element}; if (e.form) e.form.requestSubmit(e.tagName === 'BUTTON' || "
                    f"e.type === 'submit' ? e : undefined); else e.click(); }})()")
        return self.attendre(delai)

    def cliquer(self, selecteur, delai=30):
        return self.cliquer_element(f"document.querySelector({json.dumps(selecteur)})", delai)

    def etat(self):
        return self.js("""(() => ({chemin: location.pathname + location.search, lang: document.documentElement.lang,
            messages: [...document.querySelectorAll('.message, .erreur-champ')].map(e => e.textContent.trim()).filter(Boolean),
            texte: document.body ? document.body.innerText : ''}))()""")


# ------------------------------------------------------------------ aller-retour du MODE SIMPLE (audit RTE-1 / RTE-2)
# Formulaire choisi par son action (et, s'il y en a plusieurs, le premier) : relevé de TOUS ses champs (cases et
# boutons radio cochés, listes, champs texte et cachés) ; « modifier » coche deux cases de plus par groupe, choisit
# un autre bouton radio et une autre option de liste, applique les textes imposés.
JS_AR = r"""((action, mode, textes) => {
  const f = [...document.forms].find(x => new URL(x.getAttribute('action') || location.href, location.href).pathname === action);
  if (!f) return null;
  const champs = () => { const o = {};
    for (const e of f.elements) {
      if (!e.name || ['csrf', 'code_elevation', 'reprise'].includes(e.name) || e.type === 'submit' || e.tagName === 'BUTTON') continue;
      if ((e.type === 'checkbox' || e.type === 'radio') && !e.checked) { o[e.name] = o[e.name] || []; continue; }
      (o[e.name] = o[e.name] || []).push(e.value);
    }
    for (const k in o) o[k].sort(); return o; };
  if (mode === 'modifier' && !(textes || {})._sans_cases) {
    const groupes = {};
    for (const e of f.elements) if (e.name && (e.type === 'checkbox' || e.type === 'radio')) (groupes[e.name] = groupes[e.name] || []).push(e);
    for (const [n, l] of Object.entries(groupes)) {
      if (l[0].type === 'radio') { if (n === 'fournisseur') continue; const x = l.find(e => !e.checked); if (x) x.checked = true; }
      else l.filter(e => !e.checked).slice(0, 2).forEach(e => e.checked = true);
    }
    for (const e of f.querySelectorAll('select')) if (e.options.length > 1 && e.name !== 'lang')
      e.selectedIndex = (e.selectedIndex + 1) % e.options.length;
  }
  if (mode === 'modifier') {
    for (const [n, v] of Object.entries(textes || {})) { const e = f.elements[n]; if (e && n[0] !== '_') e.value = v; }
    let d = f.closest('details'); while (d) { d.open = true; d = d.parentElement.closest('details'); }
  }
  return champs();
})"""

# ------------------------------------------------------------------ formulaires (relevé, remplissage, envoi)
JS_FORMULAIRES = r"""(() => [...document.forms].map((f, i) => ({i, methode: (f.getAttribute('method') || 'get').toLowerCase(),
    action: new URL(f.getAttribute('action') || location.href, location.href).pathname,
    origine_action: new URL(f.getAttribute('action') || location.href, location.href).origin,
    champs: [...f.elements].filter(e => e.name).map(e => e.name).filter((v, j, a) => a.indexOf(v) === j).sort().join(','),
    bouton: ((f.querySelector('button:not([type=button]):not([type=reset]), input[type=submit]') || {}).textContent || '').trim().slice(0, 40)}))
  .filter(f => f.methode === 'post'))()"""

# remplissage générique : champs vides seulement, valeurs plausibles selon le nom, le type et le motif (pattern)
JS_REMPLIR = r"""((f) => {
  const cand = (e) => { const n = (e.name || '').toLowerCase(), t = (e.type || '').toLowerCase(), l = [];
    if (/mac/.test(n)) l.push('aa:bb:cc:00:11:22');
    if (/service/.test(n)) l.push('tcp/443');
    if (/admins|serveurs|exceptions|blanche|noire|machines/.test(n)) l.push('192.168.10.77');
    if (/cidr|reseau|plage|sous_reseau|destinations|reseaux/.test(n)) l.push('192.168.50.0/24');
    if (/(^|_)ip|ip($|_)|adresse_ip|passerelle|dns|cible|pair|distant|serveur_ip|hote/.test(n)) l.push('192.168.10.77');
    if (/port/.test(n)) l.push('8080');
    if (/code|otp|totp/.test(n)) l.push('123456');
    if (/heure|debut|fin/.test(n) || t === 'time') l.push('08:00');
    if (t === 'email' || /mail|courriel/.test(n)) l.push('essai@example.com');
    if (t === 'url' || /url|adresse_web/.test(n)) l.push('https://example.com/');
    if (t === 'password' || /mdp|mot_de_passe|secret|psk/.test(n)) l.push('Essai-Navig4teur-2026!x');
    if (t === 'date') l.push('2026-12-08');
    if (t === 'number') l.push(String(e.min !== '' ? e.min : 1));
    if (/domaine|fqdn|nom_hote|host/.test(n)) l.push('essai.example.com');
    l.push('essai-navigateur', 'Essai navigateur ' + Date.now() % 100000, 'essai', '1', 'a');
    return l; };
  const ok = (e, v) => { if (e.maxLength > 0 && v.length > e.maxLength) return false;
    if (e.pattern) { try { if (!new RegExp('^(?:' + e.pattern + ')$').test(v)) return false; } catch (x) {} }
    if (e.minLength > 0 && v.length < e.minLength) return false; return true; };
  const radios = {};
  for (const e of f.elements) { try {
    if (!e.name || e.disabled) continue;
    const t = (e.type || '').toLowerCase();
    if (['hidden', 'submit', 'button', 'reset', 'file'].includes(t)) continue;
    if (t === 'checkbox') { if (e.required || /confirm/.test(e.name)) e.checked = true; continue; }
    if (t === 'radio') { radios[e.name] = radios[e.name] || [...f.elements].filter(x => x.name === e.name);
      if (!radios[e.name].some(x => x.checked)) radios[e.name][0].checked = true; continue; }
    if (e.tagName === 'SELECT') { if (!e.value && e.options.length) e.selectedIndex = [...e.options].findIndex(o => o.value) ; continue; }
    if (e.value || !e.required) continue;   // facultatif vide : laissé vide
    let l = cand(e); if (e.tagName === 'TEXTAREA' && e.minLength > 0) l = ['Essai navigateur : texte de plus de dix caractères.'];
    e.value = l.find(v => ok(e, v)) || l[0];
    e.dispatchEvent(new Event('input', {bubbles: true}));
  } catch (x) { console.warn('remplissage', e.name, x); } }
  f.noValidate = true; return true; })"""


def norm_action(a):
    return re.sub(r"/[0-9a-f]{6,}(?=/|$)|/r\d+(?=/|$)", "/*", re.sub(r"/vpn/utilisateur/[^/]+", "/vpn/utilisateur/*", a))


def lire_journal(base, depuis, abandon=False):
    with urllib.request.urlopen(base + f"/__essai/journal?depuis={depuis}" + ("&abandon=1" if abandon else ""),
                                context=SSL_ESSAI, timeout=15) as r:
        return json.load(r)


class Essai:
    def __init__(self, a, nav):
        self.a, self.nav = a, nav
        self.base, self.base_vpn = a.url.rstrip("/"), (a.url_vpn or "").rstrip("/")
        self.lignes, self.formulaires, self.vus_routes = [], [], set()

    # ---------- notes
    def note(self, nom, ok, detail, classe=""):
        self.lignes.append({"essai": nom, "ok": ok, "classe": classe, "detail": detail})
        print(f"  [{'OK ' if ok else 'NON'}] {nom} — {detail}", flush=True)

    def n_journal(self):
        return lire_journal(self.base, 0)["n"]

    def cookies(self, base=None):
        base = base or self.base
        self.nav.appel("Storage.setCookies", {"cookies": [{"name": nom, "value": val, "url": base + "/"} for nom, val in
                                                          (("ianpf_l", "fr"), ("ianpf_m", "avance"), ("ianpf_vl", "fr"))]})

    def aller(self, o, chemin, base=None):
        self.cookies(base)
        o.aller((base or self.base) + chemin)

    # ---------- analyse d'un envoi : journal du serveur d'essai
    def analyser(self, j0, o, n0, attendu_refus=False):
        entrees = lire_journal(self.base, j0)["entrees"]
        origines = sorted({str(x) for x in self.nav.origines_depuis(n0)})
        try:
            e = o.etat()
        except Exception:
            e = {"chemin": "?", "texte": "", "messages": [], "lang": ""}
        csrf = [c for x in entrees for c in x["csrf"]]
        appels = [x2["action"] + (f":{x2['op']}" if x2.get("op") else "") for x in entrees for x2 in x["appels"]]
        # un appel refusé « elevation_requise » n'est pas une arrivée : il faut le code, puis l'action rejouée
        faits = [x2 for x in entrees for x2 in x["appels"] if x2.get("erreur") != "elevation_requise"]
        redir = [x["redirection"] for x in entrees if x.get("redirection")]
        recu = ", ".join(sorted({x["origin"] for x in entrees}))
        if not entrees:
            classe = "NON_ENVOYE"
        elif any(x["chemin"].endswith("/deconnexion") for x in entrees) and e["chemin"].startswith("/connexion"):
            classe = "DECONNECTE"     # déconnexion obtenue (déjà faite dans un autre onglet : rien à refuser)
        elif False in csrf:
            classe = "REJET_CSRF"
        elif TEXTE_SESSION in e["texte"] or any(r.startswith("/connexion") for r in redir if r) and not appels:
            classe = "REJET_SESSION"
        elif e["chemin"].startswith("/confirmer") and not faits:
            classe = "CONFIRMER_BLOQUE"   # code à 6 chiffres demandé mais page /confirmer sans formulaire (rejeu impossible)
        elif faits:
            classe = "ARRIVE"
        elif any(x.get("cookies") for x in entrees) and not csrf:
            classe = "PREFERENCE"     # langue / mode / thème : simple cookie, aucun service par conception

        else:
            classe = "SANS_APPEL"
        detail = (f"{classe} ; Origin envoyé={'/'.join(origines) or '?'} reçu={recu or '?'} ; csrf={csrf or '-'} ; "
                  f"service={','.join(appels[:6]) or '-'} ; page={e['chemin']}")
        if classe in ("SANS_APPEL", "REJET_SESSION", "REJET_CSRF") and e.get("messages"):
            detail += " ; messages=" + " | ".join(e["messages"])[:160]
        return classe, detail, entrees

    def confirmer_si_besoin(self, o):
        try:
            if o.chemin().startswith("/confirmer") and o.js("!!document.querySelector('input[name=code_elevation]')"):
                o.taper("input[name=code_elevation]", CODE)
                o.cliquer_element("document.querySelector('input[name=code_elevation]').form.querySelector('button')")
                return True
        except Exception:
            pass
        return False

    # ---------- 1. parcours « Relier une boîte mail »
    def remplir_courrier(self, o):
        o.taper("#form-imap input[name=adresse]", ADRESSE)
        o.taper("#form-imap input[name=mot_de_passe]", MDP_APPLI)
        o.taper("#form-imap input[name=hote]", "imap.gmail.com")
        o.taper("#form-imap input[name=port]", "993")
        o.choisir("#form-imap select[name=tls]", "ssl")
        o.taper("#form-imap input[name=identifiant]", "")

    def envoi_courrier(self, o, nom, bouton, remplir=True):
        j0, n0 = self.n_journal(), len(self.nav.ordre)
        if remplir:
            self.remplir_courrier(o)
        o.cliquer(f"#form-imap button[name=action][value={bouton}]")
        code = self.confirmer_si_besoin(o)
        classe, detail, _ = self.analyser(j0, o, n0)
        t = o.etat()["texte"]
        res = ("test réussi" if TEXTE_TEST_OK in t else "boîte reliée" if "m=ajoute" in o.chemin()
               else "refus « ouverte depuis trop longtemps »" if TEXTE_SESSION in t else "?")
        ok = classe == "ARRIVE" and TEXTE_SESSION not in t
        self.note(nom, ok, f"{res}{' (code 6 chiffres saisi)' if code else ''} ; {detail}",
                  "REJET_SESSION" if TEXTE_SESSION in t else classe)

    # ---------- 1 bis. page IA : nouveaux boutons (IA locale en un clic, Tester une clé, Ajouter mon poste)
    def parcours_ia(self):
        o = self.nav.onglet()
        self.aller(o, "/ia")
        t = o.etat()["texte"]
        boutons = o.js("[...document.querySelectorAll('form[action=\"/ia/locale\"] button')].map(b => b.textContent.trim())") or []
        self.note("IA : carte « IA locale (recommandé) » + bouton d'installation / désinstallation",
                  "IA locale (recommandé)" in t and bool(boutons), f"boutons={boutons}")
        lien = o.js("(document.querySelector('a[href=\"https://console.mistral.ai/api-keys\"]')||{}).target||''")
        self.note("IA : « Obtenir ma clé » ouvre le lien officiel dans un nouvel onglet", lien == "_blank", f"target={lien!r}")
        # Tester une clé (faux fournisseur de l'aperçu) : vrai clic, résultat affiché
        j0, n0 = self.n_journal(), len(self.nav.ordre)
        o.taper("#service-mistral input[name=cle]", "cle-essai-navigateur")
        o.cliquer("#service-mistral button[name=op][value=tester]")
        classe, detail, entrees = self.analyser(j0, o, n0)
        appels = [x2["action"] for x in entrees for x2 in x["appels"]]
        self.note("IA : « Tester » la clé (faux fournisseur) arrive au service et répond « Ça marche »",
                  classe == "ARRIVE" and "ia_tester" in appels and "Ça marche" in o.etat()["texte"], detail, classe)
        # Ajouter mon poste (adresse détectée)
        self.aller(o, "/ia")
        j0, n0 = self.n_journal(), len(self.nav.ordre)
        o.cliquer("button[name=op][value=poste_ajouter], form input[name=op][value=poste_ajouter] ~ button")
        self.confirmer_si_besoin(o)
        classe, detail, _ = self.analyser(j0, o, n0)
        self.note("IA : « Ajouter mon poste (adresse détectée) » arrive au service", classe == "ARRIVE", detail, classe)
        # mode SIMPLE (rien à taper) : postes admin / serveurs / exceptions cochés dans la liste des machines connues
        self.cookies()
        self.nav.appel("Storage.setCookies", {"cookies": [{"name": "ianpf_m", "value": "simple", "url": self.base + "/"}]})
        o.aller(self.base + "/postes")
        cases = o.js("document.querySelectorAll('input[type=checkbox][name=admins]').length") or 0
        texte_libre = o.js("!!document.querySelector('input[name=admins]:not([type=checkbox])')")
        o.js("(document.querySelector('input[type=checkbox][name=serveurs]:not(:checked)')||{}).checked = true")
        j0, n0 = self.n_journal(), len(self.nav.ordre)
        o.cliquer_element("document.querySelector('input[type=checkbox][name=admins]').form.querySelector('button.principal')")
        self.confirmer_si_besoin(o)
        classe, detail, _ = self.analyser(j0, o, n0)
        self.note("Postes (mode simple) : machines à cocher, aucune saisie libre, l'envoi arrive au service",
                  cases > 0 and not texte_libre and classe == "ARRIVE", f"cases={cases} ; {detail}", classe)
        self.nav.fermer_onglet(o)

    # ---------- 1 quinquies. code frais (D6) : chaque action « à code frais » redemande le code, même session élevée ;
    # machine protégée : refus affiché en clair, « Agir quand même » renvoie la demande avec forcer et exige le code
    def parcours_code_frais(self):
        o = self.nav.onglet()
        form_ia = "document.querySelector('form[action=\"/ia\"] button.principal')"
        resultats = []
        lire_journal(self.base, 0, abandon=True)   # aucune élévation en cours : on part d'une session « normale »
        for i in (1, 2):
            self.aller(o, "/ia")
            j0, n0 = self.n_journal(), len(self.nav.ordre)
            o.cliquer_element(form_ia)
            demande = o.chemin().startswith("/confirmer")
            self.confirmer_si_besoin(o)
            classe, detail, _ = self.analyser(j0, o, n0)
            resultats.append((demande, classe))
            self.note(f"Code frais : réglage de l'IA, envoi n° {i} → code redemandé puis action arrivée",
                      demande and classe == "ARRIVE", f"code demandé={demande} ; {detail}", classe)
        # machine protégée : accepter la proposition « isoler 192.168.30.5 » (serveur critique de la démonstration)
        self.aller(o, "/ia")
        sel = "document.querySelector('form[action=\"/ia/proposition\"] input[name=id][value=\"5e4d3c2b1a09\"] ~ input[name=decision][value=accepter]').form.querySelector('button')"
        o.cliquer_element(sel)
        self.confirmer_si_besoin(o)
        t = o.etat()["texte"]
        bandeau = o.js("!!document.querySelector('#cible-protegee form input[name=forcer][value=oui]')")
        self.note("Cible protégée : refus affiché en clair (« Cette machine est protégée ») + bouton « Agir quand même »",
                  "Cette machine est protégée" in t and bandeau and "Agir quand même" in t, f"bandeau={bandeau} ; page={o.chemin()}")
        j0, n0 = self.n_journal(), len(self.nav.ordre)
        o.cliquer_element("document.querySelector('#cible-protegee button')")
        demande = o.chemin().startswith("/confirmer")
        self.confirmer_si_besoin(o)
        classe, detail, _ = self.analyser(j0, o, n0)
        self.note("Cible protégée : « Agir quand même » exige le code puis arrive au service (forcer)",
                  demande and classe == "ARRIVE" and not o.js("!!document.querySelector('#cible-protegee')"),
                  f"code demandé={demande} ; {detail}", classe)
        self.nav.fermer_onglet(o)

    # ---------- 1 sexies. RES-14 (D10) : bandeau rouge « Protection en panne » (faux fichiers d'état de l'aperçu),
    # état illisible -> « Réinitialiser l'état » (code exigé), « Aucun canal d'alerte réglé »
    def parcours_panne(self):
        def poser(oui):
            with urllib.request.urlopen(self.base + f"/__essai/panne?etat={1 if oui else 0}", context=SSL_ESSAI, timeout=15) as r:
                r.read()
        o = self.nav.onglet()
        poser(True)
        try:
            for page in ("/", "/reglages"):
                self.aller(o, page)
                lignes = [l.replace(chr(0xa0), " ") for l in
                          o.js("[...document.querySelectorAll('#protection-panne li')].map(e => e.textContent.trim())") or []]
                t = o.etat()["texte"]
                attendu = ("Disque du pare-feu presque plein (96 %)", "Agent anti-rançon arrêté", "Inspection saturée",
                           "Règles du pare-feu absentes", "Horloge du pare-feu non synchronisée")
                self.note(f"Protection en panne : bandeau rouge sur {page} (disque, agent, inspection, règles, horloge)",
                          "Protection en panne" in t and len(lignes) == 5 and all(any(a in l for l in lignes) for a in attendu),
                          f"lignes={lignes}")
            self.aller(o, "/")
            t = o.etat()["texte"]
            self.note("Aucun canal d'alerte réglé : avertissement sur la page d'état, lien vers les réglages",
                      "Aucun canal d'alerte réglé" in t and bool(o.js("!!document.querySelector('#sans-canal a[href=\"/reglages\"]')")),
                      f"page={o.chemin()}")
            self.note("Accès de maintenance (D14) : avertissement « accepte encore un mot de passe » sur la page d'état",
                      bool(o.js("!!document.querySelector('#ssh-mot-de-passe')")), f"page={o.chemin()}")
            lire_journal(self.base, 0, abandon=True)   # session non élevée : le code doit être demandé
            j0, n0 = self.n_journal(), len(self.nav.ordre)
            o.cliquer_element("document.querySelector('#etat-illisible button')")
            demande = o.chemin().startswith("/confirmer")
            self.confirmer_si_besoin(o)
            classe, detail, entrees = self.analyser(j0, o, n0)
            appels = [x2["action"] for x in entrees for x2 in x["appels"]]
            self.note("État illisible : « Réinitialiser l'état » exige le code puis appelle etat_reinitialiser",
                      demande and classe == "ARRIVE" and "etat_reinitialiser" in appels and "?etat=reinitialise" in o.chemin(),
                      f"code demandé={demande} ; {detail}", classe)
        finally:
            poser(False)
        # passerelle mail (D14) : mode avancé, refus sans domaine, puis réglage valable arrivé au service (code exigé)
        self.cookies()
        self.nav.appel("Storage.setCookies", {"cookies": [{"name": "ianpf_m", "value": "avance", "url": self.base + "/"}]})
        self.aller(o, "/reglages")
        f_pm = "document.querySelector('#passerelle-mail').closest('form')"
        present = bool(o.js(f"!!document.querySelector('#passerelle-mail') && {f_pm}.querySelectorAll('input[name=passerelle]').length == 2"))
        o.js(f"{f_pm}.querySelector('input[name=passerelle][value=oui]').checked = true;"
             f"{f_pm}.querySelector('input[name=domaine]').value = ''; {f_pm}.querySelector('input[name=serveur]').value = ''")
        o.cliquer_element(f"{f_pm}.querySelector('button.principal')")
        refus = "e=mail" in o.chemin() and "Réglage refusé" in o.etat()["texte"]
        o.js(f"{f_pm}.querySelector('input[name=passerelle][value=oui]').checked = true;"
             f"{f_pm}.querySelector('input[name=domaine]').value = 'entreprise-essai.test';"
             f"{f_pm}.querySelector('input[name=serveur]').value = '192.168.10.25'")
        j0, n0 = self.n_journal(), len(self.nav.ordre)
        o.cliquer_element(f"{f_pm}.querySelector('button.principal')")
        self.confirmer_si_besoin(o)
        classe, detail, _ = self.analyser(j0, o, n0)
        self.aller(o, "/reglages")
        relu = o.js(f"[{f_pm}.querySelector('input[name=passerelle]:checked').value, {f_pm}.querySelector('input[name=domaine]').value,"
                    f" {f_pm}.querySelector('input[name=serveur]').value].join(' ')")
        self.note("Passerelle mail (D14, mode avancé) : refus sans domaine ni serveur, puis réglage arrivé et relu",
                  present and refus and classe == "ARRIVE" and relu == "oui entreprise-essai.test 192.168.10.25",
                  f"refus={refus} ; relu={relu!r} ; {detail}", classe)
        o.js(f"{f_pm}.querySelector('input[name=passerelle][value=non]').checked = true")   # remise à l'état initial
        o.cliquer_element(f"{f_pm}.querySelector('button.principal')")
        self.confirmer_si_besoin(o)
        # D-PAGES-PANNE : règles refusées (anciennes gardées) + service en boucle, dans les deux modes, avec « que faire »
        with urllib.request.urlopen(self.base + "/__essai/panne?etat=2", context=SSL_ESSAI, timeout=15) as r:
            r.read()
        for mode in ("simple", "avance"):
            self.mode(mode); self.aller(o, "/")
            lignes = [l.replace(chr(0xa0), " ") for l in
                      o.js("[...document.querySelectorAll('#protection-panne li')].map(e => e.textContent.trim())") or []]
            self.note(f"Protection en panne ({mode}) : règles refusées et service en boucle, en clair, avec « que faire »",
                      len(lignes) == 5 and "Nouvelles règles du pare-feu refusées" in lignes[3] and "Mises à jour" in lignes[3]
                      and "ianpf-agent, suricata" in lignes[4] and all("Que faire" in l for l in lignes[3:])
                      and not any("box" in l.lower() or "pp." in l for l in lignes), f"lignes={lignes}")
        self.mode("avance"); self.aller(o, "/alertes?g=critique")
        j = o.etat()["texte"].replace(chr(0xa0), " ")
        self.note("Alertes critiques traduites : règles refusées (anciennes gardées), service en boucle",
                  "REFUSÉES par nftables" in j and "Service suricata du pare-feu en boucle" in j and "msg.pf_" not in j
                  and "msg.service_en_boucle" not in j, f"page={o.chemin()}")
        # D-DETECTION-1 : alerte « détection d'intrusion inactive » (< 1 h) = feu rouge + bandeau, causes en clair
        with urllib.request.urlopen(self.base + "/__essai/panne?etat=3", context=SSL_ESSAI, timeout=15) as r:
            r.read()
        for mode in ("simple", "avance"):
            self.mode(mode); self.aller(o, "/")
            lignes = [l.replace(chr(0xa0), " ") for l in
                      o.js("[...document.querySelectorAll('#protection-panne li')].map(e => e.textContent.trim())") or []]
            self.note(f"Détection d'intrusion inactive ({mode}) : bandeau rouge, causes en clair, « que faire »",
                      len(lignes) == 1 and "Détection d'intrusion inactive" in lignes[0]
                      and "la base de règles n'est pas chargée" in lignes[0] and "aucun paquet depuis 10 minutes" in lignes[0]
                      and "Que faire" in lignes[0] and "regles" not in lignes[0] and "pp." not in lignes[0], f"lignes={lignes}")
        self.aller(o, "/alertes?g=critique")
        j = o.etat()["texte"].replace(chr(0xa0), " ")
        self.note("Alerte critique « Détection d'intrusion INACTIVE » traduite, causes en clair",
                  "Détection d'intrusion INACTIVE (la base de règles n'est pas chargée, Suricata ne voit plus" in j
                  and "msg.inspection_detection" not in j, f"page={o.chemin()}")
        # D-ANTIVIRUS-1 : antivirus du courrier en panne (bandeau rouge 2 modes, alerte traduite, page Courrier) ;
        # rétabli (ok) -> bandeau disparu ; non choisi -> « Antivirus non activé », jamais de panne
        def poser_av(n):
            with urllib.request.urlopen(self.base + f"/__essai/panne?etat={n}", context=SSL_ESSAI, timeout=15) as r:
                r.read()
        def lignes_pp():
            return [l.replace(chr(0xa0), " ") for l in
                    o.js("[...document.querySelectorAll('#protection-panne li')].map(e => e.textContent.trim())") or []]
        poser_av(6)
        for mode in ("simple", "avance"):
            self.mode(mode); self.aller(o, "/")
            lp = lignes_pp()
            self.note(f"Antivirus du courrier en panne ({mode}) : bandeau rouge, cause en clair, compteur, « que faire »",
                      len(lp) == 1 and "Antivirus du courrier inactif : l'antivirus est arrêté" in lp[0] and "7 courrier(s) non analysé(s)" in lp[0]
                      and "Que faire" in lp[0] and "antivirus.cause" not in lp[0], f"lignes={lp}")
        self.aller(o, "/alertes?g=critique")
        j = o.etat()["texte"].replace(chr(0xa0), " ")
        self.aller(o, "/courrier")
        c = (o.js("(document.querySelector('#sante-antivirus')||{}).textContent||''") or "").replace(chr(0xa0), " ")
        self.note("Antivirus en panne : alerte critique traduite (cause, compteur) ; page Courrier : cause + compteur en rouge",
                  "Antivirus du courrier INACTIF (l'antivirus est arrêté) : 7 courrier(s)" in j and "msg.inspection_antivirus" not in j
                  and "l'antivirus est arrêté" in c and "7 courrier(s)" in c, f"courrier={c[:120]!r}")
        poser_av(7)
        self.aller(o, "/")
        self.note("Antivirus rétabli (ok) : bandeau disparu", not lignes_pp(), f"lignes={lignes_pp()}")
        poser_av(8)
        self.aller(o, "/")
        sans = not lignes_pp()
        self.aller(o, "/courrier")
        c = (o.js("(document.querySelector('#sante-antivirus')||{}).textContent||''") or "").replace(chr(0xa0), " ")
        self.note("Antivirus non choisi : aucune panne ; page Courrier « Antivirus non activé »",
                  sans and c.strip() == "Antivirus non activé" and not o.js("!!document.querySelector('#sante-antivirus.erreur')"),
                  f"sans panne={sans} ; courrier={c!r}")
        # D-VIDEUR-1 : réglage du videur refusé -> bandeau (2 modes) + ligne traduite aux Alertes ; refus levé -> plus de bandeau
        with urllib.request.urlopen(self.base + "/__essai/panne?etat=4", context=SSL_ESSAI, timeout=15) as r:
            r.read()
        for mode in ("simple", "avance"):
            self.mode(mode); self.aller(o, "/")
            b = (o.js("(document.querySelector('#videur-refuse')||{}).textContent||''") or "").replace(chr(0xa0), " ")
            self.note(f"Videur ({mode}) : bandeau « Réglage refusé, ancien réglage conservé : raison », date et origine en clair",
                      "Réglage refusé, ancien réglage conservé : api_client: invalid value" in b
                      and "mise à jour d'un paquet" in b and "videur." not in b, f"bandeau={b[:160]!r}")
        self.aller(o, "/alertes?t=systeme")
        j = o.etat()["texte"].replace(chr(0xa0), " ")
        self.note("Alertes : « Réglage du videur CrowdSec refusé (mise à jour d'un paquet) » traduit",
                  "Réglage du videur CrowdSec refusé (mise à jour d'un paquet)" in j and "msg.videur" not in j, f"page={o.chemin()}")
        with urllib.request.urlopen(self.base + "/__essai/panne?etat=5", context=SSL_ESSAI, timeout=15) as r:
            r.read()
        self.aller(o, "/")
        self.note("Videur : refus levé (refus=false) -> bandeau disparu", not o.js("!!document.querySelector('#videur-refuse')"),
                  f"page={o.chemin()}")
        with urllib.request.urlopen(self.base + "/__essai/panne?etat=0", context=SSL_ESSAI, timeout=15) as r:
            r.read()
        self.mode("simple")
        self.aller(o, "/")
        self.note("Protection en panne : bandeau absent quand tout va bien",
                  not o.js("!!document.querySelector('#protection-panne')"), f"page={o.chemin()}")
        self.nav.fermer_onglet(o)

    # ---------- 1 septies. écrans D-SYS / D-COU-2 / D-INSTALL-4 : alertes minimales, journaux pseudonymisés, switchs,
    # accord des options du portail, listes non à jour, santé du courrier
    def envoyer(self, o, js_bouton):
        """Session NON élevée d'abord (le code doit être redemandé), clic, code si demandé
        -> (code demandé ?, classe, détail, actions appelées)."""
        lire_journal(self.base, 0, abandon=True)
        j0, n0 = self.n_journal(), len(self.nav.ordre)
        o.cliquer_element(js_bouton)
        demande = o.chemin().startswith("/confirmer")
        self.confirmer_si_besoin(o)
        classe, detail, entrees = self.analyser(j0, o, n0)
        return demande, classe, detail, [x2["action"] for x in entrees for x2 in x["appels"]]

    def mode(self, m):
        self.cookies()
        self.nav.appel("Storage.setCookies", {"cookies": [{"name": "ianpf_m", "value": m, "url": self.base + "/"}]})

    def parcours_dsys(self):
        o = self.nav.onglet()
        lire_journal(self.base, 0, abandon=True)
        # alertes minimales (D-SYS-2) : case décochée par défaut + mention du service tiers, en mode simple
        self.mode("simple"); self.aller(o, "/reglages")
        t = o.etat()["texte"]
        case = o.js("(e => e ? [e.checked, e.form.getAttribute('action')] : null)(document.querySelector('input[name=alerte_detail]'))")
        self.note("Alertes (D-SYS-2) : case « Envoyer le détail » décochée par défaut, mention du service tiers (mode simple)",
                  case == [False, "/reglages"] and "service tiers" in t and "Une alerte de niveau X" in t, f"case={case}")
        o.js("document.querySelector('input[name=alerte_detail]').checked = true")
        demande, classe, detail, appels = self.envoyer(o, "document.querySelector('input[name=alerte_detail]').form.querySelector('button.principal')")
        self.aller(o, "/reglages")
        relu = o.js("document.querySelector('input[name=alerte_detail]').checked")
        self.note("Alertes : détail choisi -> code demandé, « conf » appelé, relu coché", demande and classe == "ARRIVE" and "conf" in appels and relu is True,
                  f"code={demande} ; relu={relu} ; {detail}", classe)
        o.js("document.querySelector('input[name=alerte_detail]').checked = false")
        self.envoyer(o, "document.querySelector('input[name=alerte_detail]').form.querySelector('button.principal')")
        # sujet ntfy court (mode avancé) : avertissement puis « Générer un sujet aléatoire »
        self.mode("avance"); self.aller(o, "/reglages")
        o.js("document.querySelector('input[name=ntfy]').value = 'https://ntfy.example/court'")
        self.envoyer(o, "document.querySelector('input[name=ntfy]').form.querySelector('button.principal')")
        self.aller(o, "/reglages")
        court = bool(o.js("!!document.querySelector('#ntfy-court')"))
        demande, classe, detail, appels = self.envoyer(o, "document.querySelector('button[name=ntfy_generer]')")
        self.aller(o, "/reglages")
        url = o.js("document.querySelector('input[name=ntfy]').value") or ""
        sujet = url.rsplit("/", 1)[-1]
        self.note("ntfy (D-SYS-2) : sujet court signalé, « Générer un sujet aléatoire » pose un sujet de 22 caractères ou plus",
                  court and classe == "ARRIVE" and url.startswith("https://ntfy.example/") and len(sujet) >= 22
                  and not o.js("!!document.querySelector('#ntfy-court')"), f"court={court} ; sujet={len(sujet)} car. ; {detail}", classe)
        jeton = bool(o.js("(e => e && e.type === 'password' && !e.value)(document.querySelector('#ntfy-jeton input[name=jeton]'))"))
        o.js("document.querySelector('#ntfy-jeton input[name=jeton]').value = 'jeton-essai-123'")
        demande, classe, detail, appels = self.envoyer(o, "document.querySelector('#ntfy-jeton').closest('form').querySelector('button')")
        self.aller(o, "/reglages")
        self.note("Jeton ntfy (D-SYS-6) : champ mot de passe vide, code demandé, « ntfy_jeton » appelé, jamais réaffiché",
                  jeton and demande and "ntfy_jeton" in appels and o.js("document.querySelector('#ntfy-jeton input[name=jeton]').value") == "",
                  f"code={demande} ; {detail}", classe)
        # journaux distants : en clair = accord obligatoire ; pseudonymes renouvelés / stables
        self.aller(o, "/systeme/journaux")
        f_j = "document.querySelector('input[name=pseudonymiser]').form"
        defaut = o.js(f"[{f_j}.querySelector('input[name=pseudonymiser]').checked, {f_j}.querySelector('input[name=pseudo_rotation]:checked').value]")
        o.js(f"{f_j}.querySelector('input[name=pseudonymiser]').checked = false; {f_j}.querySelector('input[name=clair_accord]').checked = false")
        self.envoyer(o, f"{f_j}.querySelector('button.principal')")
        refus = "case d'accord" in o.etat()["texte"]
        o.js(f"{f_j}.querySelector('input[name=pseudonymiser]').checked = false; {f_j}.querySelector('input[name=clair_accord]').checked = true;"
             f"{f_j}.querySelector('input[name=pseudo_rotation][value=aucune]').checked = true")
        demande, classe, detail, appels = self.envoyer(o, f"{f_j}.querySelector('button.principal')")
        self.note("Journaux distants (D-SYS-2) : pseudonymisé + renouvelé chaque jour par défaut ; en clair refusé sans accord, accepté avec accord (code)",
                  defaut == [True, "jour"] and refus and demande and "systeme" in appels and classe == "ARRIVE",
                  f"défaut={defaut} ; refus={refus} ; code={demande} ; {detail}", classe)
        # switchs (D-SYS-SW-1 / SW-7)
        self.aller(o, "/switchs")
        t = o.etat()["texte"]
        self.note("Switchs : switch réglé listé, refus « équipement déclaré » avec « Couper quand même »",
                  "192.168.1.2" in t and "192.168.30.5" in t and bool(o.js("!!document.querySelector('#refus-serveur button')")), f"page={o.chemin()}")
        f_a = "document.querySelector('#switch-ajouter form')"
        def remplir(ports):
            o.js(f"{f_a}.querySelector('input[name=adresse]').value = '192.168.1.3';"
                 f"{f_a}.querySelector('input[name=mdp_auth]').value = 'secret-auth-1';"
                 f"{f_a}.querySelector('input[name=mdp_priv]').value = 'secret-priv-1';"
                 f"{f_a}.querySelector('input[name=proteges]').value = {json.dumps(ports)};"
                 f"{f_a}.noValidate = true")
        remplir("24, Gi 1/0/1")
        self.envoyer(o, f"{f_a}.querySelector('button')")
        refus = "e=proteges" in o.chemin() and "sans espace dans un nom" in o.etat()["texte"]
        self.aller(o, "/switchs"); remplir("24, Gi1/0/1, 1/0/1")
        demande, classe, detail, appels = self.envoyer(o, f"{f_a}.querySelector('button')")
        self.aller(o, "/switchs")
        relu = o.js("[...document.querySelectorAll('#switchs summary')].map(e => e.textContent.replace(/\\s+/g, ' ').trim())") or []
        self.note("Switchs : ports « Gi 1/0/1 » refusés (règle unique), « 24, Gi1/0/1, 1/0/1 » acceptés (code), switch relu",
                  refus and demande and "switchs" in appels and any("192.168.1.3" in x and "24,Gi1/0/1,1/0/1" in x for x in relu),
                  f"refus={refus} ; relu={relu} ; {detail}", classe)
        f_f = "document.querySelector('#snmp-faible form')"
        o.js(f"{f_f}.querySelector('input[name=faible][value=oui]').checked = true")
        self.envoyer(o, f"{f_f}.querySelector('button')")
        refus = "e=accord" in o.chemin()
        self.aller(o, "/switchs")
        o.js("document.querySelector('#refus-serveur input[name=confirmer]').checked = true")
        demande, classe, detail, appels = self.envoyer(o, "document.querySelector('#refus-serveur button')")
        self.note("Switchs : mode faible refusé sans l'accord ; « Couper quand même » -> code + switch_couper_accord",
                  refus and demande and "switch_couper_accord" in appels and "ok=coupe" in o.chemin(), f"refus={refus} ; {detail}", classe)
        # portail : option proposée -> Accepter (code) -> acceptée ; Retirer sans code
        self.aller(o, "/portail")
        f_acc = "[...document.querySelectorAll('form[action=\"/portail/accord\"]')].find(f => f.option.value === 'alertes' && f.accepter.value === 'oui')"
        present = bool(o.js(f"!!({f_acc})"))
        demande, classe, detail, appels = self.envoyer(o, f"({f_acc}).querySelector('button')")
        self.aller(o, "/portail")
        f_ret = "[...document.querySelectorAll('form[action=\"/portail/accord\"]')].find(f => f.option.value === 'alertes' && f.accepter.value === 'non')"
        accepte = bool(o.js(f"!!({f_ret})"))
        demande2, classe2, detail2, appels2 = self.envoyer(o, f"({f_ret}).querySelector('button')")
        self.note("Portail (D-SYS-6) : option proposée -> « Accepter » exige le code ; « Retirer » sans code",
                  present and demande and accepte and not demande2 and "portail" in appels2 and classe2 == "ARRIVE",
                  f"accepter : code={demande} {detail} ; retirer : code={demande2} {detail2}", classe2)
        # état : listes non à jour (D-INSTALL-4) ; courrier (D-COU-2)
        self.mode("simple"); self.aller(o, "/")
        lignes = o.js("[...document.querySelectorAll('#listes-non-a-jour li')].map(e => e.textContent.trim())") or []
        self.note("Listes non à jour (D-INSTALL-4) : signalées sur la page d'état avec la date du dernier succès",
                  len(lignes) == 1 and "Suricata" in lignes[0] and "2026" in lignes[0], f"lignes={lignes}")
        self.aller(o, "/courrier")
        t = o.etat()["texte"]
        self.note("Courrier (D-COU-2) : antivirus absent, messages en attente, « Non analysé » / « Illisible » et leur raison",
                  all(x in t for x in ("Aucun antivirus installé", "3 message(s) en attente", "Non analysé — à vérifier vous-même",
                                       "Illisible — mis en quarantaine", "message trop gros pour être analysé")), f"texte={len(t)} car.")
        self.mode("avance"); self.aller(o, "/reglages")   # remise à l'état initial : aucun ntfy (canal d'alerte absent)
        o.js("document.querySelector('input[name=ntfy]').value = ''")
        self.envoyer(o, "document.querySelector('input[name=ntfy]').form.querySelector('button.principal')")
        self.nav.fermer_onglet(o)

    # ---------- 1 octies. partage avec la communauté CrowdSec (D-CAPI-2 / 2bis) : NON coché par défaut, code pour changer
    def parcours_capi(self):
        o = self.nav.onglet()
        texte = ("Partager les adresses des attaquants avec la communauté CrowdSec (CrowdSec SAS, France) "
                 "et recevoir sa liste de blocage")
        o.aller(self.base + "/installation?etape=4")
        case = o.js("(e => e ? [e.type, e.checked] : null)(document.querySelector('input[name=capi]'))")
        t = o.etat()["texte"].replace(chr(0xa0), " ")
        detail = (o.js("(document.querySelector('#crowdsec-capi details')||{}).textContent||''") or "").replace(chr(0xa0), " ")
        self.note("Assistant d'installation : case CrowdSec NON cochée par défaut, texte exact, détail (IP, scénario, heure)",
                  case == ["checkbox", False] and texte in t and all(x in detail for x in ("Ce qui est partagé", "adresse IP de l'attaquant", "scénario", "l'heure")),
                  f"case={case}")
        self.mode("simple"); self.aller(o, "/reglages")
        f_c = "document.querySelector('#form-crowdsec')"
        defaut = o.js(f"{f_c}.querySelector('input[name=capi]').checked")
        o.js(f"{f_c}.querySelector('input[name=capi]').checked = true")
        demande, classe, detail, appels = self.envoyer(o, f"{f_c}.querySelector('button.principal')")
        self.aller(o, "/reglages")
        relu = o.js(f"{f_c}.querySelector('input[name=capi]').checked")
        self.note("Réglages (mode simple) : CrowdSec décoché par défaut ; cocher -> code demandé, crowdsec_capi appelé, relu coché",
                  defaut is False and demande and "crowdsec_capi" in appels and classe == "ARRIVE" and relu is True,
                  f"défaut={defaut} ; code={demande} ; relu={relu} ; {detail}", classe)
        o.js(f"{f_c}.querySelector('input[name=capi]').checked = false")
        demande, classe, detail, appels = self.envoyer(o, f"{f_c}.querySelector('button.principal')")
        self.aller(o, "/reglages")
        relu = o.js(f"{f_c}.querySelector('input[name=capi]').checked")
        self.note("Réglages : décocher -> code demandé, partage désactivé, relu décoché",
                  demande and "crowdsec_capi" in appels and relu is False, f"code={demande} ; relu={relu} ; {detail}", classe)
        self.aller(o, "/reglages?capi=confirmer")
        pre = o.js(f"{f_c}.querySelector('input[name=capi]').checked") and "cliquez sur" in o.etat()["texte"]
        self.aller(o, "/reglages?ec=enregistrement")
        refus = "Inscription auprès de CrowdSec impossible pour le moment" in o.etat()["texte"]
        self.note("Réglages : choix coché dans l'assistant -> pré-coché à confirmer ; refus « enregistrement » affiché clairement",
                  bool(pre) and refus, f"pré-coché={pre} ; refus={refus}")
        self.nav.fermer_onglet(o)

    def parcours_debannir(self):
        """D-DEBANNIR-1/2 : carte « Adresses bannies » (cause, origine, échéance), « Débannir » et « Annuler l'exception »
        avec le code ; la ligne disparaît ; messages succès / incomplet / refus."""
        o = self.nav.onglet()
        def lignes(t):
            return o.js(f"[...document.querySelectorAll('#{t} tbody tr')].map(e => e.dataset.ip)") or []
        for mode in ("simple", "avance"):
            self.mode(mode); self.aller(o, "/")
            t = o.etat()["texte"].replace(chr(0xa0), " ")
            self.note(f"Tableau ({mode}) : carte « Adresses bannies » (2 lignes, cause, origine, échéance), 1 exception + avertissement",
                      lignes("bannies-liste") == ["203.0.113.45", "198.51.100.7"] and lignes("exceptions-liste") == ["192.0.2.150"]
                      and all(x in t for x in ("Adresses bannies", "Pare-feu", "CrowdSec", "Liste de blocage CrowdSec",
                                               "Balayage", "Non précisé", "Exception jusqu'au", "n'est PAS bloquée par le videur")),
                      f"bannies={lignes('bannies-liste')} ; exceptions={lignes('exceptions-liste')}")
        self.mode("simple"); self.aller(o, "/")
        demande, classe, detail, appels = self.envoyer(
            o, "document.querySelector('#bannies-liste tr[data-ip=\"203.0.113.45\"] button')")
        t = o.etat()["texte"]
        self.note("Débannir : code demandé, debannir appelé, message de succès, la ligne disparaît",
                  demande and "debannir" in appels and "Adresse débannie" in t and lignes("bannies-liste") == ["198.51.100.7"],
                  f"code={demande} ; reste={lignes('bannies-liste')} ; {detail}", classe)
        demande, classe, detail, appels = self.envoyer(
            o, "document.querySelector('#exceptions-liste tr[data-ip=\"192.0.2.150\"] button')")
        t = o.etat()["texte"]
        self.note("Annuler l'exception : code demandé, debannir_annuler_exception appelé, la ligne disparaît",
                  demande and "debannir_annuler_exception" in appels and "Exception annulée" in t
                  and not o.js("!!document.querySelector('#exceptions-liste')"), f"code={demande} ; {detail}", classe)
        self.aller(o, "/?r=incomplet")
        t = o.etat()["texte"].replace(chr(0xa0), " ").replace(chr(0x202f), " ")
        inc = "Débannissement INCOMPLET : l'adresse est encore bloquée" in t and bool(o.js("!!document.querySelector('#debannir-message.erreur')"))
        self.aller(o, "/?r=refus")
        ref = "Débannissement refusé" in o.etat()["texte"]
        self.note("Débannir : « incomplet » en rouge (encore bloquée, voir le journal) ; refus clair", inc and ref,
                  f"incomplet={inc} ; refus={ref}")
        self.nav.fermer_onglet(o)

    def parcours_stats(self):
        """D-STATS-2 : compteurs anonymes en opt-in (assistant, Réglages, Transparence), code exigé pour changer."""
        o = self.nav.onglet()
        ip = "L'adresse IP du pare-feu est vue au moment de l'envoi mais jamais enregistrée."
        champs = ["id", "evenement", "jour", "version", "langue", "offre", "alertes_traitees", "menaces_bloquees"]
        def lire():
            return (o.js("(e => e ? [e.type, e.checked] : null)(document.querySelector('#stats-anonymes input[name=stats], #form-stats input[name=stats]'))"),
                    o.js("[...document.querySelectorAll('#stats-champs code')].map(e => e.textContent)") or [],
                    o.etat()["texte"].replace(chr(0xa0), " "))
        o.aller(self.base + "/installation?etape=4")
        case, ch, t = lire()
        self.note("Assistant : case « Aider le projet… » NON cochée, 8 champs exacts, phrase sur l'adresse IP",
                  case == ["checkbox", False] and ch == champs and "Aider le projet en envoyant des chiffres anonymes" in t and ip in t,
                  f"case={case} ; champs={ch}")
        f_s = "document.querySelector('#form-stats')"
        for mode in ("simple", "avance"):
            self.mode(mode); self.aller(o, "/reglages")
            case, ch, t = lire()
            self.note(f"Réglages ({mode}) : case non cochée, 8 champs, phrase IP, lien vers « Ce qui est envoyé »",
                      case == ["checkbox", False] and ch == champs and ip in t
                      and bool(o.js(f"!!{f_s}.querySelector('a[href=\"/transparence\"]')")), f"case={case}")
        self.mode("simple"); self.aller(o, "/reglages")
        o.js(f"{f_s}.querySelector('input[name=stats]').checked = true")
        demande, classe, detail, appels = self.envoyer(o, f"{f_s}.querySelector('button.principal')")
        self.aller(o, "/reglages")
        relu = o.js(f"{f_s}.querySelector('input[name=stats]').checked")
        self.note("Réglages : cocher -> code demandé, stats_anonymes appelé, relu coché",
                  demande and "stats_anonymes" in appels and classe == "ARRIVE" and relu is True,
                  f"code={demande} ; relu={relu} ; {detail}", classe)
        self.mode("avance"); self.aller(o, "/transparence")
        relu_t = o.js(f"{f_s}.querySelector('input[name=stats]').checked")
        o.js(f"{f_s}.querySelector('input[name=stats]').checked = false")
        demande, classe, detail, appels = self.envoyer(o, f"{f_s}.querySelector('button.principal')")
        self.aller(o, "/reglages")
        relu = o.js(f"{f_s}.querySelector('input[name=stats]').checked")
        self.note("Transparence : même état (coché) ; décocher -> code demandé, relu décoché dans les Réglages",
                  relu_t is True and demande and "stats_anonymes" in appels and relu is False,
                  f"transparence={relu_t} ; code={demande} ; relu={relu} ; {detail}", classe)
        self.aller(o, "/reglages?es=echec")
        self.note("Réglages : refus « echec » affiché clairement",
                  "le réglage précédent est gardé" in o.etat()["texte"], f"page={o.chemin()}")
        self.mode("simple")
        self.nav.fermer_onglet(o)

    def parcours_tiers(self):
        """D-RSPAMD-TIERS : listes anti-spam de tiers sur /courrier, décochées par défaut, code exigé, dans les 2 modes."""
        o = self.nav.onglet()
        f_t = "document.querySelector('#courrier-tiers form')"
        for mode in ("simple", "avance"):
            self.mode(mode); self.aller(o, "/courrier")
            t = o.etat()["texte"].replace(chr(0xa0), " ")
            defaut = o.js(f"{f_t} ? {f_t}.querySelector('input[name=tiers]').checked : null")
            self.note(f"Courrier ({mode}) : case listes de tiers décochée par défaut, chaque tiers et ce qui lui est envoyé, avertissement Spamhaus",
                      defaut is False and all(x in t for x in ("Listes anti-spam de tiers", "Spamhaus", "SURBL", "URIBL", "DNSWL.org",
                                                                "Mailspike", "blocklist.de", "l'adresse du serveur d'envoi",
                                                                "domaines tirés du contenu", "résolveurs publics", "usage commercial")),
                      f"défaut={defaut}")
        o.js(f"{f_t}.querySelector('input[name=tiers]').checked = true")
        demande, classe, detail, appels = self.envoyer(o, f"{f_t}.querySelector('button.principal')")
        self.aller(o, "/courrier")
        relu = o.js(f"{f_t}.querySelector('input[name=tiers]').checked")
        self.note("Courrier : cocher -> code demandé, courrier_tiers appelé, relu coché",
                  demande and "courrier_tiers" in appels and classe == "ARRIVE" and relu is True,
                  f"code={demande} ; relu={relu} ; {detail}", classe)
        self.mode("simple"); self.aller(o, "/courrier")
        o.js(f"{f_t}.querySelector('input[name=tiers]').checked = false")
        demande, classe, detail, appels = self.envoyer(o, f"{f_t}.querySelector('button.principal')")
        self.aller(o, "/courrier")
        relu = o.js(f"{f_t}.querySelector('input[name=tiers]').checked")
        self.note("Courrier (simple) : décocher -> code demandé, listes coupées, relu décoché",
                  demande and "courrier_tiers" in appels and relu is False, f"code={demande} ; relu={relu} ; {detail}", classe)
        self.aller(o, "/courrier?m=tiers_echec")
        echec = "le réglage précédent est gardé" in o.etat()["texte"]
        self.mode("avance"); self.aller(o, "/alertes?g=important&t=admin")
        j = o.etat()["texte"].replace(chr(0xa0), " ").replace(chr(0x202f), " ")
        evt = "Listes anti-spam de tiers : changement impossible" in j and "msg.courrier_tiers" not in j
        self.note("Courrier : refus « echec » affiché clairement ; évènement traduit au journal", echec and evt,
                  f"refus={echec} ; évènement={evt}")
        self.nav.fermer_onglet(o)

    # ---------- 1 quater. assistance : écran RGPD avant le ticket, choix avec / sans IA obligatoire (audit IA-4)
    def parcours_assistance(self):
        o = self.nav.onglet()
        self.aller(o, "/assistance")
        t = o.etat()["texte"]
        radios = o.js("[...document.querySelectorAll('form[action=\"/assistance/ticket\"] input[name=ia]')]"
                      ".map(e => e.type + ':' + e.value + ':' + e.checked + ':' + e.required)") or []
        self.note("Assistance : « Qui traite votre demande », Mistral (France) + hébergement UE, sous-traitant, données, base légale, SANS phrase de transfert, conseil",
                  all(x in t for x in ("Qui traite votre demande", "Mistral AI (France)", "Ce qui lui est envoyé",
                                       "Vous pouvez refuser", "traitées dans l'Union européenne, sans transfert",
                                       "Mistral AI est notre sous-traitant", "N'écrivez ni nom de personne ni mot de passe"))
                  and "clauses types de la Commission européenne" not in t, f"texte={len(t)} car.")
        self.note("Assistance : deux boutons radio ia=oui / ia=non, AUCUN coché par défaut, choix obligatoire",
                  sorted(radios) == ["radio:non:false:true", "radio:oui:false:true"], f"radios={radios}")
        # sans choix : le navigateur refuse le formulaire ; validation contournée, le serveur refuse aussi
        o.taper("form[action='/assistance/ticket'] textarea[name=texte]", "Le site web ne répond plus depuis ce matin.")
        o.taper("form[action='/assistance/ticket'] input[name=code]", "ABCD-EFGH-JKLM")
        o.js("document.querySelector('form[action=\"/assistance/ticket\"] input[name=cgv]').checked = true")
        valide = o.js("document.querySelector('form[action=\"/assistance/ticket\"]').checkValidity()")
        self.note("Assistance : sans choix oui/non, le navigateur refuse le formulaire (checkValidity)", valide is False,
                  f"checkValidity={valide}")
        j0, n0 = self.n_journal(), len(self.nav.ordre)
        o.cliquer_element("document.querySelector('form[action=\"/assistance/ticket\"] button.principal')")   # noValidate
        entrees = lire_journal(self.base, j0)["entrees"]
        self.note("Assistance : validation contournée, sans « ia » le serveur refuse (?m=ia) et rien n'arrive au service",
                  o.chemin().endswith("/assistance?m=ia") and bool(entrees) and
                  not any(x2["action"] == "assistance" and x2.get("op") == "ticket" for x in entrees for x2 in x["appels"]),
                  f"entrées={len(entrees)} ; page={o.chemin()}")
        # choix « Sans IA » : le ticket part, le service note le refus, la page le dit
        self.aller(o, "/assistance")
        o.taper("form[action='/assistance/ticket'] textarea[name=texte]", "Le site web ne répond plus depuis ce matin.")
        o.taper("form[action='/assistance/ticket'] input[name=code]", "ABCD-EFGH-JKLM")
        o.js("document.querySelector('form[action=\"/assistance/ticket\"] input[name=cgv]').checked = true;"
             "document.querySelector('form[action=\"/assistance/ticket\"] input[name=ia][value=non]').checked = true")
        j0, n0 = self.n_journal(), len(self.nav.ordre)
        o.cliquer_element("document.querySelector('form[action=\"/assistance/ticket\"] button.principal')")
        self.confirmer_si_besoin(o)
        classe, detail, _ = self.analyser(j0, o, n0)
        self.aller(o, "/assistance")
        t = o.etat()["texte"]
        self.note("Assistance : choix « Sans IA » → ticket arrivé, la conversation affiche « aucune IA ne traite votre demande »",
                  classe == "ARRIVE" and "aucune IA ne traite votre demande" in t, detail, classe)
        o.js("(async () => { const d = new URLSearchParams({csrf: document.querySelector('input[name=csrf]').value});"
             " await fetch('/assistance/revoquer', {method: 'POST', body: d}); })()")   # remise à zéro
        self.nav.fermer_onglet(o)

    # ---------- 1 ter. mode SIMPLE : chaque formulaire enregistré est relu à l'identique (audit RTE-1 / RTE-2)
    def aller_retour_simple(self):
        cas = [("/postes", "/postes/reglages", {}), ("/ia", "/ia", {}),
               ("/regles/edition?id=" + "{premiere_regle}", "/regles/enregistrer", {"commentaire": "Essai aller-retour", "_sans_cases": "1"}),
               ("/objets", "/objets/enregistrer", {"libelle": "Essai aller-retour"}),
               ("/vpn/reglages", "/vpn/reglages", {}), ("/pays", "/pays/politique", {}),
               ("/courrier", "/courrier/reglages", {}), ("/reglages", "/reglages", {"courriel": "alertes@entreprise-essai.test"})]
        o = self.nav.onglet()
        simple = {"cookies": [{"name": "ianpf_m", "value": "simple", "url": self.base + "/"}]}
        for page, action, textes in cas:
            self.cookies(); self.nav.appel("Storage.setCookies", simple)
            if "{premiere_regle}" in page:
                o.aller(self.base + "/regles")
                ident = o.js("(document.querySelector('a[href^=\"/regles/edition?id=\"]')||{}).href||''")
                if not ident:
                    self.note(f"Aller-retour simple {action}", False, "aucune règle à modifier dans l'aperçu"); continue
                page = urllib.parse.urlparse(ident).path + "?" + urllib.parse.urlparse(ident).query
            o.aller(self.base + page)
            modele_avant = None
            if action == "/ia":      # RTE-2 : modèle et adresse NON affichés en mode simple, relus en mode avancé
                self.nav.appel("Storage.setCookies", {"cookies": [{"name": "ianpf_m", "value": "avance", "url": self.base + "/"}]})
                o.aller(self.base + page)
                modele_avant = o.js("[(document.querySelector('input[name=modele]')||{}).value, (document.querySelector('input[name=adresse]')||{}).value]")
                self.nav.appel("Storage.setCookies", simple); o.aller(self.base + page)
            attendu = o.js(JS_AR + f"({json.dumps(action)}, 'modifier', {json.dumps(textes)})")
            if attendu is None:
                self.note(f"Aller-retour simple {action}", False, f"formulaire absent de {page}"); continue
            j0, n0 = self.n_journal(), len(self.nav.ordre)
            o.cliquer_element(f"(f => f.querySelector('button.principal') || f.querySelector('button:not([type=button])'))"
                              f"([...document.forms].find(x => new URL(x.getAttribute('action') || location.href, location.href)"
                              f".pathname === {json.dumps(action)}))")
            self.confirmer_si_besoin(o)
            classe, detail, _ = self.analyser(j0, o, n0)
            o.aller(self.base + page)                      # relecture de la page
            relu = o.js(JS_AR + f"({json.dumps(action)}, 'lire', null)") or {}
            # « base » = empreinte de la configuration : elle change à chaque enregistrement, par construction
            ecarts = sorted(k for k in set(attendu) | set(relu) if k != "base" and attendu.get(k, []) != relu.get(k, []))
            ok = classe == "ARRIVE" and not ecarts
            if modele_avant is not None:
                self.nav.appel("Storage.setCookies", {"cookies": [{"name": "ianpf_m", "value": "avance", "url": self.base + "/"}]})
                o.aller(self.base + page)
                apres = o.js("[(document.querySelector('input[name=modele]')||{}).value, (document.querySelector('input[name=adresse]')||{}).value]")
                ok = ok and apres == modele_avant
                detail += f" ; modèle/adresse avant={modele_avant} après={apres}"
            multi = {k: len(v) for k, v in attendu.items() if len(v) > 1}
            self.note(f"Aller-retour simple {action} : enregistré puis relu à l'identique", ok,
                      f"{classe} ; écarts={[(k, attendu.get(k), relu.get(k)) for k in ecarts][:4]} ; valeurs multiples={multi} ; {detail}", classe)
        self.nav.fermer_onglet(o)

    def parcours_courrier(self):
        o = self.nav.onglet()
        self.aller(o, "/")
        self.note("connexion (session d'aperçu)", not o.chemin().startswith(("/connexion", "/installation")),
                  f"page {o.chemin()} ; aucun compte réel utilisé")
        self.aller(o, "/courrier/ajouter")
        self.envoi_courrier(o, "courrier : Tester la connexion", "tester")
        if not o.chemin().startswith("/courrier/ajouter"):
            self.aller(o, "/courrier/ajouter")
        self.envoi_courrier(o, "courrier : Relier", "relier")
        o2, o3 = self.nav.onglet(), self.nav.onglet()
        self.aller(o3, "/courrier/ajouter")
        self.aller(o2, "/courrier/ajouter")
        self.envoi_courrier(o2, "courrier, 2 onglets : onglet 1", "tester")
        self.envoi_courrier(o3, "courrier, 2 onglets : onglet 2 resté ouvert", "tester")
        self.aller(o, "/courrier/ajouter")
        o.recharger_force()
        self.envoi_courrier(o, "courrier : Ctrl+F5 puis Tester", "tester")
        for x in (o, o2, o3):
            self.nav.fermer_onglet(x)

    # ---------- 2. relevé des formulaires
    def explorer(self):
        o = self.nav.onglet()
        a_voir, vus, motifs = list(PAGES_UI), set(), set()
        while a_voir and len(vus) < self.a.max_pages:
            p = a_voir.pop(0)
            motif = re.sub(r"\d+", "#", p.split("?")[0]) + ("?" + p.split("?")[1] if "?" in p else "")
            if p in vus or motif in motifs:
                continue
            vus.add(p); motifs.add(motif)
            try:
                self.aller(o, p)
                if o.chemin().startswith("/connexion") and p != "/connexion":
                    continue
                forms = o.js(JS_FORMULAIRES)
                liens = o.js("""[...document.querySelectorAll('a[href]')].filter(a => !a.hasAttribute('download')
                    && a.origin === location.origin).map(a => a.pathname + a.search)""")
            except Exception as e:
                self.note(f"page {p}", False, f"chargement : {e}")
                continue
            for f in forms:
                if f["origine_action"] != urllib.parse.urlparse(self.base).scheme + "://" + urllib.parse.urlparse(self.base).netloc:
                    continue
                cle = norm_action(f["action"]) + "|" + f["champs"]
                if any(x["cle"] == cle for x in self.formulaires):
                    continue
                self.formulaires.append({"cle": cle, "page": p, "action": f["action"], "bouton": f["bouton"],
                                         "champs": f["champs"]})
            for l in liens:
                if not re.match(r"/(statique|__essai|deconnexion)|.*\.(csv|json|conf|txt|pdf)$", l) and l not in vus:
                    a_voir.append(l)
        self.nav.fermer_onglet(o)
        if self.a.filtre:
            self.formulaires = [f for f in self.formulaires if self.a.filtre in f["action"] or self.a.filtre in f["page"]]
        self.formulaires.sort(key=lambda f: (bool(DESTRUCTIF.search(f["action"])), f["page"]))
        print(f"  {len(vus)} pages vues, {len(self.formulaires)} formulaires POST distincts", flush=True)

    def trouver(self, o, f):
        """Expression JS du formulaire f dans la page ouverte (ou None : disparu après une action précédente)."""
        i = o.js(f"""(() => {{ const l = {JS_FORMULAIRES}; const c = {json.dumps(f['cle'])};
            const m = l.filter(y => y.action.replace(/\\/vpn\\/utilisateur\\/[^/]+/, '/vpn/utilisateur/*')
              .replace(/\\/[0-9a-f]{{6,}}(?=\\/|$)|\\/r\\d+(?=\\/|$)/g, '/*') + '|' + y.champs === c);
            // de préférence un exemplaire VISIBLE avec un bouton actif (pas le formulaire caché piloté par le script)
            const actif = m.find(y => !document.forms[y.i].hidden && [...document.forms[y.i].querySelectorAll('button, input[type=submit]')]
              .some(b => !b.disabled && b.type !== 'button'));
            const x = actif || m[0]; return x ? x.i : null; }})()""")
        return None if i is None else f"document.forms[{i}]"

    def envoyer_formulaire(self, o, f, expr, remplir=True):
        """Remplit (champs vides) et envoie par un vrai clic ; /confirmer géré ; rend (classe, détail)."""
        if f and f.get("cle"):   # la page a pu se recharger seule (compte à rebours d'un essai de règles…)
            expr = self.trouver(o, f)
            if not expr:
                return "DISPARU", "formulaire absent (page rechargée par elle-même)"
        j0, n0 = self.n_journal(), len(self.nav.ordre)
        if remplir:
            o.js(f"({JS_REMPLIR})({expr})")
        fichiers = o.js(f"[...{expr}.querySelectorAll('input[type=file][name]')].map(e => e.name)")
        if fichiers:
            self.joindre_fichiers(o, expr, fichiers)
        etat_b = o.js(f"""(() => {{ const b = [...{expr}.querySelectorAll('button:not([type=button]):not([type=reset]), input[type=submit]')];
            return b.length === 0 ? 'aucun' : b.some(x => !x.disabled) ? 'actif' : 'inactif'; }})()""")
        if etat_b == "inactif":
            return "INACTIF", "bouton désactivé dans cet état de la page (aucun envoi possible pour l'utilisateur)"
        if etat_b == "aucun":   # formulaire caché envoyé par statique/interface.js (glisser-déposer…) : même envoi
            o._marquer()
            o.js(f"{expr}.requestSubmit()")
            charge = o.attendre(20)
        else:
            charge = o.cliquer_element(f"{expr}.querySelector('button:not([type=button]):not([type=reset]):not([disabled]), "
                                       f"input[type=submit]:not([disabled])')", delai=20)
        code = self.confirmer_si_besoin(o) if charge else False
        if not charge:
            time.sleep(0.5)
        classe, detail, _ = self.analyser(j0, o, n0)
        if not charge and classe != "NON_ENVOYE":
            detail += " ; réponse sans nouvelle page (téléchargement / même page)"
        if code:
            detail += " ; code 6 chiffres saisi"
        try:
            if o.js("document.documentElement.lang") not in ("fr", None, ""):
                self.cookies()
        except Exception:
            pass
        return classe, detail

    def joindre_fichiers(self, o, expr, noms):
        d = getattr(self, "_dossier_fichiers", None) or tempfile.mkdtemp(prefix="ianpf-essai-fichiers-")
        self._dossier_fichiers = d
        for nom in noms:
            chemin = os.path.join(d, {"archive": "ianpf-0.0.1.tar.gz", "signature": "ianpf-0.0.1.tar.gz.sig"}.get(nom, nom + ".csv"))
            with open(chemin, "wb") as fh:
                fh.write(os.urandom(64) if nom == "signature" else b"\x1f\x8b" + os.urandom(2000))
            noeud = self.nav.appel("Runtime.evaluate", {"expression": f"{expr}.querySelector('input[type=file][name={nom}]')"},
                                   session=o.s)["result"]["objectId"]
            self.nav.appel("DOM.setFileInputFiles", {"files": [chemin], "objectId": noeud}, session=o.s)

    def bon(self, classe):
        # SANS_APPEL : jeton accepté, refus de la validation métier (donnée d'essai) ; INACTIF : bouton désactivé
        return classe in ("ARRIVE", "SANS_APPEL", "DISPARU", "INACTIF", "PREFERENCE", "DECONNECTE", "REPRISE_CONSOMMEE")

    @staticmethod
    def reprise(f, c, d):
        """Passage 30 (revue de sécurité n° 8) : la page /confirmer rejoue UNE demande mise de côté. Renvoyée une 2e fois
        (2e onglet, ou après que la 1re a consommé la demande), elle n'a plus rien à rejouer : formulaire sans jeton,
        refusé, RIEN d'appelé. C'est le comportement voulu (double clic sur « Valider » sans effet) : classe
        REPRISE_CONSOMMEE, acceptée seulement si aucun appel n'a atteint le service."""
        if f.get("page", "").startswith("/confirmer") and c == "REJET_CSRF" and "service=- ;" in d:
            return "REPRISE_CONSOMMEE"
        return c

    # ---------- 3. chaque formulaire : envoi, 2 onglets, Ctrl+F5
    def tous_les_formulaires(self, secondes):
        """Formulaires NON destructifs : envoi, 2 onglets, Ctrl+F5, puis envoi après attente (lots d'onglets).
        Formulaires DESTRUCTIFS (supprimer, révoquer…) : les 4 onglets sont ouverts AVANT le 1er envoi (sinon
        l'objet supprimé ferait disparaître le formulaire des autres variantes) ; la suppression d'un contenant
        (ex. compte VPN) passe après celle de ses éléments (ex. appareil de ce compte)."""
        doux = [f for f in self.formulaires if not DESTRUCTIF.search(f["action"])]
        durs = sorted([f for f in self.formulaires if DESTRUCTIF.search(f["action"])],
                      key=lambda f: (-f["action"].count("/"), f["action"].endswith("/deconnexion"), f["page"]))
        for f in doux:
            o1, o2, o3 = self.nav.onglet(), self.nav.onglet(), None
            try:
                self.variantes(f, o1, o2, o3)
            finally:
                self.nav.fermer_onglet(o1); self.nav.fermer_onglet(o2)
        if secondes > 0:
            print(f"   envoi après {secondes} s (formulaires non destructifs)", flush=True)
            self.apres_attente(doux, secondes)
        if not durs:
            return
        print(f"   formulaires destructifs : {len(durs)}", flush=True)
        attente = []
        if secondes > 0:
            for f in durs:
                o = self.nav.onglet()
                try:
                    self.aller(o, f["page"])
                    e = self.trouver(o, f)
                    if e:
                        o.js(f"({JS_REMPLIR})({e})")
                    attente.append((o, f))
                except Exception as ex:
                    self.note(f"{f['action']} : attente", False, f"ouverture : {ex}", "ERREUR")
                    self.nav.fermer_onglet(o)
        t0 = time.time()
        for f in durs:
            o1, o2, o3 = self.nav.onglet(), self.nav.onglet(), self.nav.onglet()
            try:
                self.variantes(f, o1, o2, o3)
            finally:
                for o in (o1, o2, o3):
                    self.nav.fermer_onglet(o)
        if attente:
            while time.time() < t0 + secondes:
                self.nav.pomper(min(5, max(0.1, t0 + secondes - time.time())))
            self.envoyer_lot(attente, secondes)

    def variantes(self, f, o1, o2, o3):
        """o1 : envoi ; o2 : 2e onglet ouvert AVANT l'envoi de o1 ; Ctrl+F5 : o3 rechargé avant l'envoi de o1
        (formulaire destructif) ou o1 rouvert et rechargé après (sinon)."""
        nom = f"{f['action']} [{f['page']}] « {f['bouton']} »"
        try:
            self.aller(o2, f["page"]); self.aller(o1, f["page"])
            if o3:
                self.aller(o3, f["page"]); o3.recharger_force()
            e1, e2 = self.trouver(o1, f), self.trouver(o2, f)
            e3 = self.trouver(o3, f) if o3 else None
            r = {}
            lire_journal(self.base, 0, abandon=True)   # envoi sans élévation : /confirmer exercé pour chaque action sensible
            r["envoi"] = self.envoyer_formulaire(o1, f, e1) if e1 else ("DISPARU", "formulaire absent")
            r["2 onglets"] = self.envoyer_formulaire(o2, f, e2) if e2 else ("DISPARU", "formulaire absent")
            if not o3:
                self.aller(o1, f["page"]); o1.recharger_force()
                o3, e3 = o1, self.trouver(o1, f)
            r["Ctrl+F5"] = self.envoyer_formulaire(o3, f, e3) if e3 else ("DISPARU", "formulaire absent")
            for v, (c, d) in r.items():
                c = self.reprise(f, c, d)
                self.note(f"{nom} : {v}", self.bon(c), d, c)
                if c == "ARRIVE":
                    f["arrive"] = True
        except Exception as ex:
            self.note(f"{nom}", False, f"déroulement : {type(ex).__name__} : {ex}", "ERREUR")

    # ---------- envoi après attente (lots d'onglets ouverts en même temps)
    def apres_attente(self, cibles, secondes, lot=30):
        for k in range(0, len(cibles), lot):
            ouverts = []
            for f in cibles[k:k + lot]:
                o = self.nav.onglet()
                try:
                    self.aller(o, f["page"])
                    e = self.trouver(o, f)
                    if e:
                        o.js(f"({JS_REMPLIR})({e})")
                    ouverts.append((o, f))
                except Exception as ex:
                    self.note(f"{f['action']} : attente", False, f"ouverture : {ex}", "ERREUR")
                    self.nav.fermer_onglet(o)
            print(f"  … lot {k // lot + 1} : {len(ouverts)} pages ouvertes, attente {secondes} s", flush=True)
            fin = time.time() + secondes
            while time.time() < fin:
                self.nav.pomper(min(5, max(0.1, fin - time.time())))
            self.envoyer_lot(ouverts, secondes)

    def envoyer_lot(self, ouverts, secondes):
        for o, f in ouverts:
            try:
                e = self.trouver(o, f)
                c, d = self.envoyer_formulaire(o, f, e, remplir=False) if e else ("DISPARU", "formulaire absent")
                c = self.reprise(f, c, d)
                self.note(f"{f['action']} [{f['page']}] : après {secondes} s", self.bon(c), d, c)
                if c == "ARRIVE":
                    f["arrive"] = True
            except Exception as ex:
                self.note(f"{f['action']} : après {secondes} s", False, f"{type(ex).__name__} : {ex}", "ERREUR")
            finally:
                self.nav.fermer_onglet(o)

    # ---------- 4. portail VPN utilisateur
    def vpn_connexion(self, o, utilisateur):
        self.aller(o, "/connexion", self.base_vpn)
        j0, n0 = self.n_journal(), len(self.nav.ordre)
        o.taper("input[name=utilisateur]", utilisateur)
        o.taper("input[name=mdp]", "Essai-Navig4teur-2026!x")
        if o.js("!!document.querySelector('input[name=code]')"):
            o.taper("input[name=code]", CODE)
        o.cliquer_element("document.querySelector('input[name=utilisateur]').form.querySelector('button')")
        return self.analyser(j0, o, n0)

    def portail_vpn(self):
        if not self.base_vpn:
            return
        etapes = [("connexion", None, "/connexion"), ("2FA", "essai-totp", "/2fa"), ("mot de passe (1re fois)", "essai-mdp", "/mot-de-passe"),
                  ("mot de passe", "essai-ok", "/mot-de-passe"), ("ajouter un appareil", "essai-ok", "/appareils"),
                  ("langue", "essai-ok", "/appareils"), ("configuration", "essai-ok", "/appareils"),
                  ("supprimer un appareil", "essai-ok", "/appareils"), ("déconnexion", "essai-ok", "/appareils")]
        cibles = {"ajouter un appareil": "/appareils/ajouter", "configuration": "/appareils/configuration",
                  "supprimer un appareil": "/appareils/supprimer", "langue": "/langue", "déconnexion": "/deconnexion"}
        for nom, util, page in etapes:
            for variante in ("envoi", "2 onglets", "Ctrl+F5", "attente"):
                o1, o2 = self.nav.onglet(), self.nav.onglet()
                try:
                    if nom == "connexion":
                        self.aller(o2, page, self.base_vpn)
                        if variante == "2 onglets":
                            self.vpn_connexion(o1, "essai-ok")   # 1er onglet envoyé, puis le 2e, resté ouvert
                            o, expr = o2, "document.querySelector('input[name=utilisateur]').form"
                        else:
                            o = o1
                            self.aller(o, page, self.base_vpn)
                            if variante == "Ctrl+F5":
                                o.recharger_force()
                            expr = "document.querySelector('input[name=utilisateur]').form"
                        o.js(f"({JS_REMPLIR})({expr})")
                        o.js("document.querySelector('input[name=utilisateur]').value = 'essai-ok'")
                    else:
                        self.vpn_connexion(o1, util)
                        if nom in ("configuration", "supprimer un appareil"):
                            self.aller(o1, "/appareils", self.base_vpn)
                            o1.taper("form[action='/appareils/ajouter'] input[name=nom]", "Téléphone essai")
                            o1.cliquer("form[action='/appareils/ajouter'] button")
                        self.aller(o2, page, self.base_vpn)
                        self.aller(o1, page, self.base_vpn)
                        if variante == "2 onglets":
                            ex = self.expr_vpn(o1, nom, cibles)
                            if ex:
                                self.envoyer_formulaire(o1, None, ex)
                                if nom == "déconnexion":
                                    self.vpn_connexion(o1, util)
                            o = o2
                        else:
                            o = o1
                            if variante == "Ctrl+F5":
                                o.recharger_force()
                        expr = self.expr_vpn(o, nom, cibles)
                        if expr:
                            o.js(f"({JS_REMPLIR})({expr})")
                    if variante == "attente":
                        fin = time.time() + self.a.attente_vpn
                        while time.time() < fin:
                            self.nav.pomper(min(5, max(0.1, fin - time.time())))
                    if not expr:
                        self.note(f"portail VPN : {nom} : {variante}", False, "formulaire absent", "ERREUR")
                        continue
                    c, d = self.envoyer_formulaire(o, None, expr, remplir=False)
                    self.note(f"portail VPN : {nom} : {variante}", self.bon(c), d, c)
                except Exception as ex:
                    self.note(f"portail VPN : {nom} : {variante}", False, f"{type(ex).__name__} : {ex}", "ERREUR")
                finally:
                    self.nav.fermer_onglet(o1); self.nav.fermer_onglet(o2)

    def expr_vpn(self, o, nom, cibles):
        if nom == "2FA":
            sel = "document.querySelector('input[name=code]')"
        elif nom.startswith("mot de passe"):
            sel = "document.querySelector('input[name=nouveau]')"
        else:
            sel = f"document.querySelector('form[action={json.dumps(cibles[nom])}] button, form[action={json.dumps(cibles[nom])}] select')"
        return f"{sel}.form" if o.js(f"!!{sel}") else None

    # ---------- 5. gros formulaires légitimes
    def gros_formulaires(self):
        o = self.nav.onglet()
        try:
            lignes = "\n".join(f"aa:bb:cc:{i // 256:02x}:{i % 256:02x}:01;192.168.10.{(i % 200) + 20};Poste comptabilité {i};lan"
                               for i in range(1000))
            csv_ = lignes[:17990].rsplit("\n", 1)[0]
            self.aller(o, "/adresses")
            j0, n0 = self.n_journal(), len(self.nav.ordre)
            o.js(f"document.querySelector('#adr-csv').value = {json.dumps(csv_)}")
            o.cliquer("form[action='/adresses/importer'] button")
            self.confirmer_si_besoin(o)
            c, d, ent = self.analyser(j0, o, n0)
            taille = ent[0]["taille"] if ent else "?"
            self.note(f"import CSV légitime ({len(csv_)} caractères, corps {taille} octets)", c == "ARRIVE", d, c)
            self.aller(o, "/qos")
            if o.js("!!document.querySelector('textarea[name=machines]')"):
                j0, n0 = self.n_journal(), len(self.nav.ordre)
                liste = "\n".join(f"192.168.10.{i % 250 + 2} prioritaire Poste-{i}" for i in range(2000))[:19990].rsplit("\n", 1)[0]
                o.js(f"document.querySelector('textarea[name=machines]').value = {json.dumps(liste)}")
                o.cliquer_element("document.querySelector('textarea[name=machines]').form.querySelector('button:not([type=button])')")
                self.confirmer_si_besoin(o)
                c, d, ent = self.analyser(j0, o, n0)
                taille = ent[0]["taille"] if ent else "?"
                self.note(f"QoS : liste de machines légitime ({len(liste)} caractères, corps {taille} octets)",
                          c in ("ARRIVE", "SANS_APPEL"), d, c)
        finally:
            self.nav.fermer_onglet(o)

    # ---------- 6. cas négatifs
    def negatifs(self):
        o = self.nav.onglet()
        try:
            self.aller(o, "/reglages")
            jeton = o.js("document.querySelector('form[action=\"/reglages\"] input[name=csrf]').value")
            pirate = ServeurPirate()
            try:
                for nom, cible, champs, politique, base in [
                    ("autre origine, jeton VALIDE (/reglages)", "/reglages", {"csrf": jeton, "isolement": "non"}, "", self.base),
                    ("autre origine, jeton valide (/courrier/imap)", "/courrier/imap",
                     {"csrf": jeton, "adresse": ADRESSE, "mot_de_passe": MDP_APPLI, "action": "tester"}, "", self.base),
                    ("autre origine masquée (Origin null), jeton absent", "/reglages", {"isolement": "non"}, "no-referrer", self.base),
                ] + ([("portail VPN : autre origine (/connexion)", "/connexion",
                       {"utilisateur": "essai-ok", "mdp": "x", "csrf": "0" * 40}, "", self.base_vpn)] if self.base_vpn else []):
                    j0, n0 = self.n_journal(), len(self.nav.ordre)
                    o.aller(pirate.page(base + cible, champs, politique))
                    o.attendre(15)
                    c, d, _ = self.analyser(j0, o, n0)
                    self.note(f"NÉGATIF {nom}", c in ("REJET_CSRF", "REJET_SESSION"), d, c)
            finally:
                pirate.arreter()
            for nom, action in (("jeton absent", "e.remove()"), ("jeton faux", "e.value = 'faux-' + e.value")):
                for page, sel in (("/reglages", "form[action='/reglages']"), ("/courrier/ajouter", "#form-imap"),
                                  ("/appareils", "form[action='/machine/renommer']")):
                    self.aller(o, page)
                    j0, n0 = self.n_journal(), len(self.nav.ordre)
                    o.js(f"(() => {{ const f = document.querySelector({json.dumps(sel)}); const e = f.querySelector('input[name=csrf]'); {action}; }})()")
                    o.js(f"({JS_REMPLIR})(document.querySelector({json.dumps(sel)}))")
                    o.cliquer_element(f"document.querySelector({json.dumps(sel)}).querySelector('button')")
                    c, d, _ = self.analyser(j0, o, n0)
                    self.note(f"NÉGATIF {nom} ({page})", c in ("REJET_CSRF", "REJET_SESSION"), d, c)
        finally:
            self.nav.fermer_onglet(o)


class ServeurPirate:
    """Page d'une AUTRE origine (127.0.0.1, autre port) qui envoie un formulaire vers l'interface."""

    def __init__(self):
        pages = self.pages = {}

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                corps = pages.get(self.path, "").encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(corps)

            def log_message(self, *a):
                pass
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def page(self, cible, champs, politique):
        n = f"/p{len(self.pages)}"
        meta = f'<meta name="referrer" content="{politique}">' if politique else ""
        entrees = "".join(f'<input type="hidden" name="{k}" value="{v}">' for k, v in champs.items())
        self.pages[n] = (f"<!doctype html><html><head>{meta}</head><body><form id=f method=post action=\"{cible}\">"
                         f"{entrees}</form><script>document.getElementById('f').submit()</script></body></html>")
        return f"http://127.0.0.1:{self.srv.server_address[1]}{n}"

    def arreter(self):
        self.srv.shutdown()


def main():
    for flux in (sys.stdout, sys.stderr):
        try:
            flux.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(description="Essai de l'interface IA-N Pare-feu dans un vrai navigateur (CDP)")
    ap.add_argument("--url", default="http://127.0.0.1:8765")
    ap.add_argument("--url-vpn", default=None, help="portail VPN utilisateur du serveur d'essai (ex. http://127.0.0.1:8766)")
    ap.add_argument("--attente", type=int, default=120, help="secondes page ouverte avant l'envoi (0 = sans)")
    ap.add_argument("--attente-vpn", type=int, default=None)
    ap.add_argument("--attendu", choices=("succes", "echec"), default="succes")
    ap.add_argument("--filtre", help="seulement les formulaires dont l'action ou la page contient ce texte")
    ap.add_argument("--max-pages", type=int, default=150)
    ap.add_argument("--navigateur")
    ap.add_argument("--rapport")
    ap.add_argument("--courrier-seul", action="store_true", help="seulement le parcours « Relier une boîte mail »")
    ap.add_argument("--parcours-seul", action="store_true", help="seulement les parcours 1 à 1 quinquies (pas le relevé)")
    a = ap.parse_args()
    a.attente_vpn = a.attente if a.attente_vpn is None else a.attente_vpn
    if a.filtre:   # Git Bash (Windows) transforme « /vpn » en « C:/Program Files/Git/vpn »
        a.filtre = re.sub(r"^[A-Za-z]:/Program Files/Git(?=/)", "", a.filtre)
    try:
        lire_journal(a.url.rstrip("/"), 0)
    except Exception as e:
        raise SystemExit(f"essai-navigateur : journal d'essai illisible sur {a.url} ({e}) — lancer banc/apercu-essai.py")
    nav = Navigateur(trouver_navigateur(a.navigateur))
    print(f"Navigateur : {nav.version} ({nav.lib_ws}) ; interface : {a.url} ; portail VPN : {a.url_vpn or '-'}", flush=True)
    E = Essai(a, nav)
    t0 = time.time()
    try:
        print("1. parcours « Relier une boîte mail »"); E.parcours_courrier()
        if not a.courrier_seul:
            print("1 bis. page IA (IA locale, Tester une clé, Ajouter mon poste)"); E.parcours_ia()
            print("1 quater. assistance : écran RGPD, choix avec / sans IA obligatoire"); E.parcours_assistance()
            print("1 quinquies. code frais + machine protégée (D6)"); E.parcours_code_frais()
            print("1 sexies. protection en panne, état illisible, canal d'alerte (D10)"); E.parcours_panne()
            print("1 septies. alertes, journaux, switchs, portail, listes, courrier (D-SYS, D-COU-2, D-INSTALL-4)"); E.parcours_dsys()
            print("1 octies. partage CrowdSec (D-CAPI)"); E.parcours_capi()
            print("1 nonies. listes anti-spam de tiers (D-RSPAMD-TIERS)"); E.parcours_tiers()
            print("1 decies. compteurs anonymes en opt-in (D-STATS-2)"); E.parcours_stats()
            print("1 undecies. adresses bannies, Débannir, exceptions (D-DEBANNIR-1/2)"); E.parcours_debannir()
            print("1 ter. mode simple : aller-retour des formulaires enregistrés"); E.aller_retour_simple()
        if not a.courrier_seul and not a.parcours_seul:
            print("2. relevé des formulaires"); E.explorer()
            print("3. chaque formulaire : envoi, 2 onglets, Ctrl+F5, après attente"); E.tous_les_formulaires(a.attente)
            print("4. portail VPN utilisateur"); E.portail_vpn()
            print("5. gros formulaires légitimes"); E.gros_formulaires()
            print("6. cas négatifs"); E.negatifs()
    except Exception as e:
        E.note("déroulement", False, f"{type(e).__name__} : {e}", "ERREUR")
    finally:
        nav.fermer()
    origines = {}
    for i in nav.ordre:
        origines[nav.origine(i)] = origines.get(nav.origine(i), 0) + 1
    pos = [l for l in E.lignes if not l["essai"].startswith("NÉGATIF")]
    refus = [l for l in pos if l["classe"] in ("REJET_CSRF", "REJET_SESSION")]
    classes = {}
    for l in pos:
        classes[l["classe"]] = classes.get(l["classe"], 0) + 1
    print(f"\nDurée : {int(time.time() - t0)} s ; envois POST vus par le navigateur : {len(nav.ordre)}")
    print("En-têtes Origin envoyés par le navigateur : " + ", ".join(f"{k} ×{v}" for k, v in sorted(origines.items())))
    print("Classes : " + ", ".join(f"{k} {v}" for k, v in sorted(classes.items())))
    if E.formulaires:
        jamais = [f["action"] for f in E.formulaires if not f.get("arrive")]
        print(f"Formulaires : {len(E.formulaires)} ; arrivés au service au moins une fois : {len(E.formulaires) - len(jamais)}"
              + (f" ; jamais arrivés : {', '.join(sorted(set(jamais)))}" if jamais else ""))
    if nav.console:
        print(f"Console du navigateur ({len(nav.console)}) : " + " || ".join(sorted(set(nav.console))[:8]))
    print(f"Rejets à tort (CSRF / session) : {len(refus)} ; essais réussis : {sum(l['ok'] for l in E.lignes)}/{len(E.lignes)}")
    if a.rapport:
        with open(a.rapport, "w", encoding="utf-8") as f:
            json.dump({"url": a.url, "url_vpn": a.url_vpn, "navigateur": nav.version, "websocket": nav.lib_ws,
                       "essais": E.lignes, "formulaires": E.formulaires, "origines": origines, "console": nav.console},
                      f, ensure_ascii=False, indent=1)
    if a.attendu == "echec":
        bon = any(l["classe"] == "REJET_SESSION" for l in pos)
        print("RÉSULTAT : défaut REPRODUIT (« ouverte depuis trop longtemps »)" if bon else "RÉSULTAT : défaut NON reproduit")
    else:
        bon = all(l["ok"] for l in E.lignes)
        print("RÉSULTAT : SUCCÈS — aucun rejet à tort, chaque envoi arrive au service, négatifs refusés" if bon
              else "RÉSULTAT : ÉCHEC")
    return 0 if bon else 1


if __name__ == "__main__":
    sys.exit(main())
