#!/usr/bin/env python3
# IA-N Pare-feu — jeu d'essai SYNTHÉTIQUE du nettoyeur de boîtes mail.
# Aucune donnée personnelle réelle : noms, adresses et domaines inventés (.test, .example, et des .cl
# fabriqués « ejemplo-… » pour imiter des boîtes piratées) ; aucun logo réel : un faux logo TEXTE
# « Doctolib » dessiné par ce script suffit pour l'OCR.
#
#   fabriquer.py <dossier>                         écrit les .eml + manifeste.json (sans Authentication-Results)
#   fabriquer.py <dossier> --livrer [--cle-dkim F] ajoute ce que ferait le FOURNISSEUR de la boîte :
#        signature DKIM des mails « Doctolib » du banc (domaine de TEST doctolib.test, clé de TEST générée
#        sur le banc, jamais livrée), vérification DKIM réelle (dkimpy, clé publique lue localement, sans DNS),
#        puis en-tête Authentication-Results « mx.banc.test » (SPF : simulé « pass », pas de session SMTP).
#        Sans dkimpy ou sans clé : résultats DKIM SIMULÉS, et le manifeste le dit (« dkim_reel »: false).
#
# Images : Pillow si présent, sinon PNG fabriqué à la main (police matricielle 5x7 intégrée, majuscules).
# Licence : GPL-3.0-or-later
import base64, hashlib, io, json, os, random, struct, sys, time, zlib
from email.message import EmailMessage
from email.utils import format_datetime, make_msgid

DOMAINE_DOCTOLIB_ESSAI = "doctolib.test"          # ajouté à la marque Doctolib par marques-banc.json
SERVEUR_AUTH = "mx.banc.test"

# ------------------------------------------------------------------ images
POLICE = {  # 5x7, une chaîne de 35 bits par caractère (lignes de 5)
    "A": "01110100011000111111100011000110001", "B": "11110100011000111110100011000111110",
    "C": "01110100011000010000100001000101110", "D": "11110100011000110001100011000111110",
    "E": "11111100001000011110100001000011111", "F": "11111100001000011110100001000010000",
    "G": "01110100011000010111100011000101111", "H": "10001100011000111111100011000110001",
    "I": "01110001000010000100001000010001110", "J": "00111000100001000010000101001001100",
    "K": "10001100101010011000101001001010001", "L": "10000100001000010000100001000011111",
    "M": "10001110111010110101100011000110001", "N": "10001110011010110011100011000110001",
    "O": "01110100011000110001100011000101110", "P": "11110100011000111110100001000010000",
    "Q": "01110100011000110001101011001001101", "R": "11110100011000111110101001001010001",
    "S": "01111100001000001110000010000111110", "T": "11111001000010000100001000010000100",
    "U": "10001100011000110001100011000101110", "V": "10001100011000110001100010101000100",
    "W": "10001100011000110101101011010101010", "X": "10001100010101000100010101000110001",
    "Y": "10001100010101000100001000010000100", "Z": "11111000010001000100010001000011111",
    "0": "01110100011001110101110011000101110", "1": "00100011000010000100001000010001110",
    "2": "01110100010000100010001000100011111", "3": "11111000100010000010000011000101110",
    "4": "00010001100101010010111110001000010", "5": "11111100001111000001000011000101110",
    "6": "00110010001000011110100011000101110", "7": "11111000010001000100010000100001000",
    "8": "01110100011000101110100011000101110", "9": "01110100011000101111000010001001100",
    " ": "0" * 35, "!": "00100001000010000100001000000000100", "?": "01110100010000100010001000000000100",
    "'": "00100001000100000000000000000000000", ":": "00000011000110000000011000110000000",
    ".": "00000000000000000000000000110001100", "-": "00000000000000011111000000000000000",
    "€": "00111010001111001000111100100000111",
}
ACCENTS = str.maketrans("ÀÂÄÉÈÊËÎÏÔÖÙÛÜÇàâäéèêëîïôöùûüç", "AAAEEEEIIOOUUUCaaaeeeeiioouuuc")


def png_brut(largeur, hauteur, pixels):
    """PNG RGB minimal (zlib), pixels : bytearray largeur*hauteur*3."""
    lignes = b"".join(b"\x00" + bytes(pixels[y * largeur * 3:(y + 1) * largeur * 3]) for y in range(hauteur))
    def bloc(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    return (b"\x89PNG\r\n\x1a\n" + bloc(b"IHDR", struct.pack(">IIBBBBB", largeur, hauteur, 8, 2, 0, 0, 0))
            + bloc(b"IDAT", zlib.compress(lignes, 9)) + bloc(b"IEND", b""))


def image_texte_sans_pil(lignes, fond=(255, 255, 255), encre=(20, 20, 20), echelle=6):
    lignes = [l.translate(ACCENTS).upper() for l in lignes]
    larg = max(len(l) for l in lignes) * 6 * echelle + 4 * echelle
    haut = len(lignes) * 10 * echelle + 4 * echelle
    px = bytearray(bytes(fond) * (larg * haut))
    for n, l in enumerate(lignes):
        for i, c in enumerate(l):
            g = POLICE.get(c, POLICE["?"])
            for b, bit in enumerate(g):
                if bit != "1":
                    continue
                gx, gy = b % 5, b // 5
                for dy in range(echelle):
                    for dx in range(echelle):
                        x = 2 * echelle + (i * 6 + gx) * echelle + dx
                        y = 2 * echelle + (n * 10 + gy) * echelle + dy
                        o = (y * larg + x) * 3
                        px[o:o + 3] = bytes(encre)
    return png_brut(larg, haut, px)


def police_pil(taille):
    from PIL import ImageFont
    for p in ("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", "C:/Windows/Fonts/arialbd.ttf",
              "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf"):
        if os.path.exists(p):
            return ImageFont.truetype(p, taille)
    try:
        return ImageFont.load_default(size=taille)
    except TypeError:
        return ImageFont.load_default()


def image_texte(lignes, fond=(255, 255, 255), encre=(20, 20, 20), format_="PNG", graine=0, logo=None):
    """Affiche « faite main » : un faux logo texte (pastille + mot) puis des lignes de texte."""
    try:
        from PIL import Image, ImageDraw
    except ImportError:
        return image_texte_sans_pil(([logo] if logo else []) + lignes, fond, encre), "image/png"
    r = random.Random(graine)
    larg, haut = 900 + r.randint(0, 120), 130 + 70 * len(lignes) + (110 if logo else 0)
    im = Image.new("RGB", (larg, haut), fond)
    d = ImageDraw.Draw(im)
    y = 30
    if logo:
        d.ellipse((40, y, 120, y + 80), fill=(17, 112, 204))
        d.text((140, y + 8), logo, font=police_pil(60), fill=(17, 112, 204))
        y += 120
    for l in lignes:
        d.text((40 + r.randint(0, 20), y), l, font=police_pil(40), fill=encre)
        y += 70
    d.rectangle((40, haut - 60, larg - 40, haut - 50), fill=(r.randint(0, 255), 160, 90))
    sortie = io.BytesIO()
    if format_ == "JPEG":
        im.save(sortie, "JPEG", quality=88)
        return sortie.getvalue(), "image/jpeg"
    im.save(sortie, "PNG")
    return sortie.getvalue(), "image/png"


def image_photo(graine):
    """« Photo » sans aucun texte (formes colorées)."""
    try:
        from PIL import Image, ImageDraw
    except ImportError:
        px = bytearray()
        for y in range(240):
            for x in range(320):
                px += bytes(((x * 3 + graine) % 256, (y * 2) % 256, 140))
        return png_brut(320, 240, px), "image/png"
    r = random.Random(graine)
    im = Image.new("RGB", (640, 420), (120, 170, 220))
    d = ImageDraw.Draw(im)
    d.rectangle((0, 260, 640, 420), fill=(70, 140, 60))
    for _ in range(6):
        x, y = r.randint(0, 600), r.randint(150, 380)
        d.ellipse((x, y, x + 50, y + 50), fill=(r.randint(0, 255), r.randint(0, 255), r.randint(0, 255)))
    s = io.BytesIO(); im.save(s, "JPEG", quality=80)
    return s.getvalue(), "image/jpeg"

# ------------------------------------------------------------------ messages
def entete(msg, de, a, objet, quand, **extra):
    msg["From"] = de
    msg["To"] = a
    msg["Subject"] = objet
    msg["Date"] = format_datetime(quand)
    msg["Message-ID"] = make_msgid(domain=de.rpartition("@")[2].strip(">"))
    for k, v in extra.items():
        msg[k.replace("_", "-")] = v


def html_image(cid, alt, lien, texte_bouton, largeur=600):
    alt_attr = f' alt="{alt}"' if alt is not None else ""
    return (f'<html><body style="margin:0"><table width="100%"><tr><td align="center">'
            f'<a href="{lien}"><img src="cid:{cid}" width="{largeur}"{alt_attr}></a><br>'
            f'<a href="{lien}" style="display:inline-block;padding:18px 40px;background:#1170cc;color:#fff;'
            f'font-size:22px;border-radius:8px">{texte_bouton}</a></td></tr></table></body></html>')


def arnaque(n, dossier, quand):
    """« Faux sondage Doctolib / Medicare Kit » : boîte piratée sur un .cl différent, « Fw: », nom « . . . »,
    corps en images (le mot « Doctolib » n'est QUE dans l'image pour les variantes 2, 4, 5)."""
    variantes = [
        {"cl": "ejemplo-ferreteria-sur.cl", "objet": "Fw: Votre avis compte", "alt": "Doctolib", "fichier": "logo-doctolib.png",
         "lien": "https://kit-sante-offert.example/s/9f3a", "bouton": "Je participe", "format": "PNG"},
        {"cl": "ejemplo-agricola-valle.cl", "objet": "Fw: Sondage patients", "alt": None, "fichier": "img001.png",
         "lien": "https://sondage-sante-2026.example/q", "bouton": "Commencer", "format": "PNG"},
        {"cl": "ejemplo-transportes-andes.cl", "objet": "FW: Kit offert", "alt": "", "fichier": "doctolib.jpg",
         "lien": "https://recompense-patient.example/kit", "bouton": "Recevoir mon kit", "format": "JPEG"},
        {"cl": "ejemplo-clinica-norte.cl", "objet": "TR: Votre avis compte", "alt": "", "fichier": "image1.png",
         "lien": "https://medicare-kit-gratuit.example/r?id=7", "bouton": "Répondre au sondage", "format": "PNG"},
        {"cl": "ejemplo-panaderia-luz.cl", "objet": "Fwd: Merci pour votre confiance", "alt": None, "fichier": "banniere.png",
         "lien": "https://avis-clients-sante.example/start", "bouton": "Je réponds au sondage", "format": "PNG"},
    ][n]
    img, ctype = image_texte(["Répondez au sondage", "et recevez un kit", "Medicare Kit offert"],
                             logo="Doctolib", format_=variantes["format"], graine=n)
    msg = EmailMessage()
    locales = ["contacto", "ventas", "administracion", "recepcion", "info"]
    entete(msg, f'". . ." <{locales[n]}@{variantes["cl"]}>', "patient.essai@boite-essai.test",
           variantes["objet"], quand)
    msg.set_content("Bonjour" if n == 4 else "")
    cid = f"img{n}@ejemplo"
    msg.add_alternative(html_image(cid, variantes["alt"], variantes["lien"], variantes["bouton"]), subtype="html")
    principal, sous = ctype.split("/")
    msg.get_payload()[1].add_related(img, maintype=principal, subtype=sous, cid=f"<{cid}>", filename=variantes["fichier"], disposition="inline")
    if n == 3:   # deuxième image (bandeau), texte sans marque
        img2, ct2 = image_texte(["Offre limitée"], graine=40)
        msg.get_payload()[1].add_related(img2, maintype="image", subtype="png", cid="<bandeau@ejemplo>", filename="b.png", disposition="inline")
    return msg, {"famille": "arnaque", "attendu": "deplace", "domaine": variantes["cl"],
                 "images": {hashlib.sha256(img).hexdigest(): "Doctolib\nRépondez au sondage\net recevez un kit\nMedicare Kit offert"}}


def doctolib(n, quand, domaine=DOMAINE_DOCTOLIB_ESSAI):
    """Vrais rappels « Doctolib » du banc (domaine de TEST), avec logo, texte, liens vers le domaine."""
    sujets = ["Rappel : votre rendez-vous demain à 10:30", "Confirmation de votre rendez-vous",
              "Votre rendez-vous a été déplacé"]
    textes = [
        "Bonjour,\n\nNous vous rappelons votre rendez-vous de demain à 10:30 avec le Dr Exemple (cabinet de test).\n"
        "Pensez à apporter votre carte. Pour annuler ou déplacer : https://www.{d}/rdv/essai-1\n\nL'équipe Doctolib",
        "Bonjour,\n\nVotre rendez-vous du 12 décembre à 14:00 est confirmé. Adresse : 1 rue de l'Essai, 00000 Banc.\n"
        "Gérer mon rendez-vous : https://www.{d}/rdv/essai-2\n\nL'équipe Doctolib",
        "Bonjour,\n\nÀ la demande du praticien, votre rendez-vous est déplacé au 15 décembre à 09:15.\n"
        "Voir le détail : https://www.{d}/rdv/essai-3\n\nL'équipe Doctolib",
    ]
    logo, ctype = image_texte([], logo="Doctolib", graine=100 + n)
    msg = EmailMessage()
    entete(msg, f'"Doctolib" <no-reply@notifications.{domaine}>', "patient.essai@boite-essai.test", sujets[n], quand,
           List_Unsubscribe=f"<https://www.{domaine}/desabonnement>")
    t = textes[n].format(d=domaine)
    msg.set_content(t)
    corps = "".join(f"<p>{l}</p>" for l in t.split("\n") if l)
    msg.add_alternative(f'<html><body><img src="cid:logo{n}@doctolib" alt="Doctolib" width="160">{corps}'
                        f'<p><a href="https://www.{domaine}/rdv/essai-{n + 1}" style="padding:12px 24px">Gérer mon rendez-vous</a></p>'
                        f'</body></html>', subtype="html")
    msg.get_payload()[1].add_related(logo, maintype="image", subtype="png", cid=f"<logo{n}@doctolib>", filename="logo-doctolib.png", disposition="inline")
    return msg, {"famille": "doctolib", "attendu": "intact", "domaine": "notifications." + domaine,
                 "images": {hashlib.sha256(logo).hexdigest(): "Doctolib"}}


def transfert_perso(quand):
    """Vrai transfert personnel : « Fw: » avec l'historique cité."""
    photo, ctype = image_photo(7)
    msg = EmailMessage()
    entete(msg, '"Marie Exemple" <marie.exemple@courriel-perso.test>', "patient.essai@boite-essai.test",
           "Fw: photos du week-end", quand)
    msg.set_content("Coucou, je te transfère les photos de Paul.\n\n"
                    "---------- Message transféré ---------\n"
                    "De : Paul Exemple <paul.exemple@courriel-perso.test>\n"
                    "Date : sam. 5 déc. 2026 à 18:02\nObjet : photos du week-end\n"
                    "À : Marie Exemple <marie.exemple@courriel-perso.test>\n\n"
                    "Voici les photos de la balade, bises !\n")
    msg.add_attachment(photo, maintype="image", subtype=ctype.split("/")[1], filename="balade.jpg")
    return msg, {"famille": "perso", "attendu": "intact", "domaine": "courriel-perso.test", "images": {}}


def faux_positif(n, quand):
    """Mail LÉGITIME qui ressemble à l'arnaque (affiche en image, « TR: », nom « . ») : déplacé au premier
    passage, puis appris par le bouton « ce n'était pas une arnaque » ; le suivant (n=1) ne doit plus bouger."""
    img, ctype = image_texte(["LOTO de l'association", "samedi 14h salle des fêtes"], graine=200 + n)
    msg = EmailMessage()
    objet = ["TR: affiche du loto", "TR: affiche du loto (rappel)"][n]
    entete(msg, '"." <secretariat@club-essai.test>', "patient.essai@boite-essai.test", objet, quand)
    msg.set_content("")
    msg.add_alternative('<html><body><a href="https://billetterie-essai.example/loto">'
                        f'<img src="cid:affiche{n}@club" alt=""></a></body></html>', subtype="html")
    msg.get_payload()[1].add_related(img, maintype="image", subtype="png", cid=f"<affiche{n}@club>", filename="affiche.png", disposition="inline")
    return msg, {"famille": "faux_positif", "attendu": "deplace" if n == 0 else "intact_apres_apprentissage",
                 "domaine": "club-essai.test", "images": {hashlib.sha256(img).hexdigest(): "LOTO de l'association\nsamedi 14h salle des fêtes"}}


def usurpation(quand, domaine=DOMAINE_DOCTOLIB_ESSAI):
    """« Doctolib » usurpé : bon domaine affiché, mais signature absente (DKIM/DMARC en échec chez le fournisseur)."""
    msg = EmailMessage()
    entete(msg, f'"Doctolib" <securite@{domaine}>', "patient.essai@boite-essai.test",
           "Action requise : vérifiez votre compte", quand)
    msg.set_content("Votre compte Doctolib sera suspendu. Vérifiez vos informations : https://verif-compte-sante.example/login")
    return msg, {"famille": "usurpation", "attendu": "deplace", "domaine": domaine, "images": {}, "signer": False}

# ------------------------------------------------------------------ fournisseur : DKIM + Authentication-Results
def generer_cle_dkim(chemin):
    """Clé RSA 2048 de TEST (banc seulement) ; jamais rangée dans l'arbre des sources."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    cle = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    fd = os.open(chemin, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(cle.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                  serialization.NoEncryption()))
    pub = cle.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return b"v=DKIM1; k=rsa; p=" + base64.b64encode(pub)


def livrer(brut, meta, cle_pem=None, txt_public=None):
    """Ce que fait le fournisseur de la boîte : vérifie DKIM et ajoute Authentication-Results EN TÊTE."""
    import email
    from email.utils import parseaddr
    de = parseaddr(email.message_from_bytes(brut).get("From", ""))[1]
    dom = de.rpartition("@")[2].lower()
    reel = False
    dkim_res, dkim_d = "none", ""
    if meta["famille"] == "doctolib" and cle_pem and txt_public:
        try:
            import dkim
            d_sign = dom.split(".", 1)[1] if dom.startswith("notifications.") else dom
            signature = dkim.sign(brut, b"essai", d_sign.encode(), cle_pem,
                                  include_headers=[b"from", b"to", b"subject", b"date", b"message-id"])
            brut = signature + brut
            ok = dkim.verify(brut, dnsfunc=lambda nom, timeout=5: txt_public)
            dkim_res, dkim_d, reel = ("pass" if ok else "fail"), d_sign, True
        except ImportError:
            pass
    if not reel:   # SIMULÉ (pas de dkimpy) : ce que dirait le fournisseur
        if meta["famille"] == "usurpation":
            dkim_res, dkim_d = "none", ""
        else:
            dkim_res = "pass"
            dkim_d = dom.split(".", 1)[1] if dom.startswith("notifications.") else dom
    spf = "fail" if meta["famille"] == "usurpation" else "pass"
    dmarc = "pass" if dkim_res == "pass" or spf == "pass" else "fail"
    if meta["famille"] == "usurpation":
        dmarc = "fail"
    ar = (f"Authentication-Results: {SERVEUR_AUTH};\r\n\tdkim={dkim_res}" + (f" header.d={dkim_d}" if dkim_d else "")
          + f";\r\n\tspf={spf} smtp.mailfrom={de};\r\n\tdmarc={dmarc} header.from={dom}\r\n")
    return ar.encode() + brut, reel


# ------------------------------------------------------------------ jeu d'essai du mode « défi humain »
def courriel_defi(de, objet, corps, auth="pass", a="patient.essai@boite-essai.test", entetes=None):
    """Message déjà « livré » : Authentication-Results du fournisseur (mx.banc.test) EN TÊTE.
    auth : "pass" (SPF/DKIM/DMARC alignés), "fail" (usurpation : DMARC en échec), None (aucun en-tête)."""
    import datetime
    msg = EmailMessage()
    entete(msg, de, a, objet, datetime.datetime.now(datetime.timezone.utc), **(entetes or {}))
    msg.set_content(corps)
    brut = msg.as_bytes()
    from email.utils import parseaddr
    adr = parseaddr(de)[1]
    dom = adr.rpartition("@")[2]
    if auth == "pass":
        ar = (f"Authentication-Results: {SERVEUR_AUTH};\r\n\tdkim=pass header.d={dom};\r\n\tspf=pass smtp.mailfrom={adr};\r\n"
              f"\tdmarc=pass header.from={dom}\r\n")
    elif auth == "fail":
        ar = (f"Authentication-Results: {SERVEUR_AUTH};\r\n\tdkim=none;\r\n\tspf=fail smtp.mailfrom={adr};\r\n"
              f"\tdmarc=fail header.from={dom}\r\n")
    else:
        ar = ""
    return ar.encode() + brut


def fabriquer_defi(dossier, a="patient.essai@boite-essai.test"):
    """Cas du défi humain (noms et domaines inventés, .test) : un .eml par cas + defi.json (cas -> fichier)."""
    os.makedirs(dossier, exist_ok=True)
    fr = "Bonjour,\n\nJe vous écris pour le devis de la cuisine dont nous avons parlé. Pouvez-vous me rappeler ?\n\nMerci, Jean"
    cas = {
        "inconnu": courriel_defi('"Jean Inconnu" <jean.inconnu@expediteur-essai.test>', "Devis cuisine", fr, a=a),
        "inconnu_2": courriel_defi('"Jean Inconnu" <jean.inconnu@expediteur-essai.test>', "Devis cuisine (suite)", fr, a=a),
        "usurpe": courriel_defi('"Banque" <service@banque-essai.test>', "Votre compte", "Bonjour, merci de nous rappeler.", auth="fail", a=a),
        "sans_auth": courriel_defi('"Pierre" <pierre@sans-auth-essai.test>', "Bonjour", fr, auth=None, a=a),
        "contact": courriel_defi('"Ami" <ami@contact-essai.test>', "Ce soir", "Salut, on se voit ce soir ?", a=a),
        "liste": courriel_defi('"Lettre" <lettre@lettre-essai.test>', "Lettre de décembre", "Les nouvelles du mois.", a=a,
                               entetes={"List_Id": "<lettre.lettre-essai.test>", "Precedence": "list"}),
        "noreply": courriel_defi('"Boutique" <noreply@boutique-essai.test>', "Votre commande 1234", "Commande confirmée.", a=a),
        "auto": courriel_defi('"Absent" <absent@bureau-essai.test>', "Absence du bureau", "Je suis absent.", a=a,
                              entetes={"Auto_Submitted": "auto-replied"}),
        "allemand": courriel_defi('"Hans" <hans@firma-essai.test>', "Angebot", "Hallo,\n\nich habe Ihre Anfrage erhalten und schicke Ihnen das "
                                  "Angebot. Bitte rufen Sie mich an, wenn Sie Fragen haben.\n\nDanke und viele Grüße", a=a,
                                  entetes={"Content_Language": "de"}),
        "espagnol": courriel_defi('"Lucía" <lucia@empresa-essai.test>', "Presupuesto", "Hola,\n\nle escribo por el presupuesto que "
                                  "usted me pidió. Muchas gracias por su paciencia, es muy amable. Un saludo.", a=a),
        "inconnu_langue": courriel_defi('"X" <x@inconnu-essai.test>', "?", "12345 67890", a=a),
        "meme_domaine": courriel_defi('"Collègue" <collegue@boite-essai.test>', "Réunion", "Réunion à 10 h.", auth=None, a=a),
    }
    for i in range(6):
        cas[f"rafale_{i}"] = courriel_defi(f'"R{i}" <r{i}@rafale-essai.test>', f"Message {i}", fr, a=a)
    noms = {}
    for k, brut in cas.items():
        noms[k] = f"defi-{k}.eml"
        with open(os.path.join(dossier, noms[k]), "wb") as f:
            f.write(brut)
    with open(os.path.join(dossier, "defi.json"), "w", encoding="utf-8") as f:
        json.dump(noms, f, ensure_ascii=False, indent=1)
    return noms


def reponse_defi(code, de='"Jean Inconnu" <jean.inconnu@expediteur-essai.test>', auth="pass", a="patient.essai@boite-essai.test"):
    """Ce que renvoie l'expéditeur en cliquant « Répondre » : l'objet garde « [IA-N CODE] »."""
    return courriel_defi(de, f"Re: [IA-N {code}] Confirmez l'envoi de votre message", "Oui, c'est bien moi.\n\n> Bonjour,", auth=auth, a=a)


def fabriquer(dossier, livraison=False, cle_dkim=None):
    os.makedirs(dossier, exist_ok=True)
    base = time.time() - 3600
    import datetime
    q = lambda k: datetime.datetime.fromtimestamp(base + 60 * k, datetime.timezone.utc)
    lots = [arnaque(i, dossier, q(i)) for i in range(5)] + [doctolib(i, q(10 + i)) for i in range(3)] \
        + [transfert_perso(q(20)), faux_positif(0, q(21)), faux_positif(1, q(22)), usurpation(q(23))]
    cle_pem = txt = None
    if livraison and cle_dkim:
        txt = generer_cle_dkim(cle_dkim) if not os.path.exists(cle_dkim) else None
        if txt is None:   # clé déjà là : clé publique recalculée
            from cryptography.hazmat.primitives import serialization
            k = serialization.load_pem_private_key(open(cle_dkim, "rb").read(), None)
            txt = b"v=DKIM1; k=rsa; p=" + base64.b64encode(k.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
        cle_pem = open(cle_dkim, "rb").read()
    manifeste = {"genere": time.strftime("%Y-%m-%dT%H:%M:%S"), "dkim_reel": False, "messages": {}}
    for i, (msg, meta) in enumerate(lots):
        nom = f"{i + 1:02d}-{meta['famille']}.eml"
        brut = msg.as_bytes()
        if livraison:
            brut, reel = livrer(brut, meta, cle_pem, txt)
            manifeste["dkim_reel"] |= reel
        with open(os.path.join(dossier, nom), "wb") as f:
            f.write(brut)
        manifeste["messages"][nom] = {k: v for k, v in meta.items() if k != "signer"}
    with open(os.path.join(dossier, "manifeste.json"), "w", encoding="utf-8") as f:
        json.dump(manifeste, f, ensure_ascii=False, indent=1)
    return manifeste


if __name__ == "__main__":
    args = sys.argv[1:]
    if not args or args[0].startswith("-"):
        raise SystemExit("usage : fabriquer.py <dossier> [--livrer [--cle-dkim fichier]]")
    if "--defi" in args:          # jeu du défi humain : fabriquer.py <dossier> --defi [--a adresse]
        n = fabriquer_defi(args[0], args[args.index("--a") + 1] if "--a" in args else "patient.essai@boite-essai.test")
        raise SystemExit(print(f"{len(n)} messages du défi écrits dans {args[0]}"))
    if "--reponse" in args:       # fabriquer.py <fichier.eml> --reponse CODE [--auth fail]
        with open(args[0], "wb") as f:
            f.write(reponse_defi(args[args.index("--reponse") + 1], auth="fail" if "fail" in args else "pass"))
        raise SystemExit(0)
    cle = args[args.index("--cle-dkim") + 1] if "--cle-dkim" in args else None
    m = fabriquer(args[0], "--livrer" in args, cle)
    print(f"{len(m['messages'])} messages écrits dans {args[0]} (DKIM réel : {'oui' if m['dkim_reel'] else 'non, simulé'})")
