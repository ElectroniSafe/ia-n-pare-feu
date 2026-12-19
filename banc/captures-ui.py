#!/usr/bin/env python3
# IA-N Pare-feu — banc : met en service l'interface avec un compte d'ESSAI (mot de passe
# aléatoire rangé dans /root, jamais affiché) puis enregistre les pages pour les captures,
# en mode simple et en mode avancé, en thème sombre, ainsi que la page de reconfirmation par code (/confirmer).
# Licence : GPL-3.0-or-later
import base64, hashlib, hmac, json, os, re, ssl, struct, sys, time, urllib.parse, urllib.request

B = "https://127.0.0.1:8443"
SORTIE = sys.argv[1] if len(sys.argv) > 1 else "/tmp/captures-ui"
ESSAI = "/root/ianpf-banc-compte-essai.json"
os.makedirs(SORTIE, exist_ok=True)
CTX = ssl.create_default_context(); CTX.check_hostname = False; CTX.verify_mode = ssl.CERT_NONE


class N(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


O = urllib.request.build_opener(urllib.request.HTTPSHandler(context=CTX), N)
JAR = {}


def R(ch, data=None):
    h = {"Cookie": "; ".join(f"{k}={v}" for k, v in JAR.items())}
    r = urllib.request.Request(B + ch, data=urllib.parse.urlencode(data).encode() if data is not None else None, headers=h)
    try:
        x = O.open(r); s, c, hd = x.status, x.read().decode(), x.headers
    except urllib.error.HTTPError as e:
        s, c, hd = e.code, e.read().decode(), e.headers
    for k, v in re.findall(r"(ianpf_[a-z])=([^;]+)", ", ".join(hd.get_all("set-cookie") or [])):
        JAR[k] = v
    return s, c


def totp(sec, pas):
    k = base64.b32decode(sec); hm = hmac.new(k, struct.pack(">Q", pas), hashlib.sha1).digest(); o = hm[-1] & 15
    return f"{(struct.unpack('>I', hm[o:o + 4])[0] & 0x7fffffff) % 1000000:06d}"


if not os.path.exists("/etc/ianpf/admin.json"):
    code = open("/etc/ianpf/code-installation").read().strip()
    mdp = base64.urlsafe_b64encode(os.urandom(18)).decode()
    R("/installation", {"code": code, "lang": "fr"})
    R("/installation", {"mdp": mdp, "mdp2": mdp})
    s, c = R("/installation")
    sec = re.search(r'<code class="cle">([A-Z2-7]+)</code>', c).group(1)
    R("/installation", {"code": totp(sec, int(time.time() // 30))})
    R("/installation", {"isolement": "oui", "zones": "oui", "lang": "fr"})
    fd = os.open(ESSAI, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.write(fd, json.dumps({"mdp": mdp, "totp": sec}).encode()); os.close(fd)
    time.sleep(31)
JAR.pop("ianpf_s", None)
e = json.load(open(ESSAI))
R("/connexion", {"utilisateur": "admin", "mdp": e["mdp"], "code": totp(e["totp"], int(time.time() // 30))})
# mode simple (par défaut) puis mode avancé : le menu et les blocs avancés changent
for mode, lang, page in [("simple", "fr", "/"), ("simple", "fr", "/recit?p=7"), ("simple", "fr", "/appareils"),
                         ("simple", "fr", "/sauvegardes"), ("simple", "fr", "/reglages"), ("simple", "fr", "/ia"),
                         ("avance", "fr", "/"), ("avance", "fr", "/reglages"), ("avance", "fr", "/ia"),
                         ("avance", "fr", "/mises-a-jour"), ("avance", "fr", "/a-propos"),
                         ("simple", "de", "/"), ("simple", "pl", "/recit?p=7")]:
    R("/mode", {"mode": mode, "retour": "/"})
    R("/langue", {"lang": lang, "retour": "/"})
    s, c = R(page)
    nom = f"{mode}_{lang}_{page.strip('/').split('?')[0].replace('/', '_') or 'tableau'}.html"
    open(os.path.join(SORTIE, nom), "w", encoding="utf-8").write(c)
    print(nom, s, len(c))
# thème sombre forcé (cookie ianpf_t), puis retour au thème du système
for page in ("/", "/alertes"):
    R("/theme", {"theme": "sombre", "retour": "/"})
    s, c = R(page)
    nom = f"sombre_fr_{page.strip('/') or 'tableau'}.html"
    open(os.path.join(SORTIE, nom), "w", encoding="utf-8").write(c)
    print(nom, s, len(c))
R("/theme", {"theme": "auto", "retour": "/"})
# page « Confirmer avec votre code » : une action sensible sans élévation est renvoyée vers /confirmer
# (libérer une adresse de documentation jamais isolée : sans effet même si la session était confirmée)
R("/mode", {"mode": "simple", "retour": "/"})
R("/langue", {"lang": "fr", "retour": "/"})
s, c = R("/")
csrf = re.search(r'name="csrf" value="([^"]+)"', c).group(1)
s, _c = R("/liberer", {"csrf": csrf, "ip": "192.0.2.1"})
s2, c = R("/confirmer")
open(os.path.join(SORTIE, "simple_fr_confirmer.html"), "w", encoding="utf-8").write(c)
print("simple_fr_confirmer.html", s, s2, len(c))
