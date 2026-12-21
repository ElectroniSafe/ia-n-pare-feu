#!/usr/bin/env python3
# IA-N Pare-feu — construction de la notice PDF (Markdown -> HTML paginé -> PDF par Chrome sans tête).
#
#   python docs/notice-finale/gabarit/construire.py <source.md> [--sortie DOSSIER] [--png] [--dpi 110]
#
# Rien n'est téléchargé : utilise python-markdown, Playwright (Chromium déjà installé) et PyMuPDF.
# Étapes : 1) Markdown -> HTML structuré (chapitres numérotés, figures, encadrés, blocs « gardés ») ;
#          2) rendu PDF ; 3) lecture du PDF : numéros de page du sommaire, grands blancs, titres seuls en bas,
#          captures débordantes ou séparées de leur légende ; 4) ajustements automatiques (numéros du sommaire,
#          réduction mesurée d'une capture qui laisse un grand blanc) puis nouveau rendu (4 passes au plus) ;
#          5) rapport (rapport.txt) et, avec --png, une image par page pour la relecture visuelle.
#
# Conventions du Markdown source (voir LISEZMOI.md) :
#   en-tête  ---  titre: … / sous_titre: … / version: … / date: … / langue: fr|en / pied: … / schema_couverture: x.svg  ---
#   # Chapitre (numéroté 1, 2, …)   ## Section (1.1, 1.2, …)   ### Sous-section (non numérotée)
#   ![Légende](captures/x.png){: .pleine|.moyenne|.petite }      (seule dans son paragraphe = figure)
#   ![Légende](schemas/x.svg)                                    (schéma vectoriel inséré tel quel)
#   > [!ATTENTION] …   > [!ASTUCE] …                             (encadrés)
#   Un paragraphe terminé par « : » juste avant une figure est lié à elle (même page).
# Licence : GPL-3.0-or-later
import argparse, html, json, os, re, sys, pathlib
import xml.etree.ElementTree as ET
import markdown
from markdown.treeprocessors import Treeprocessor
from markdown.extensions import Extension

ICI = pathlib.Path(__file__).resolve().parent
RACINE = ICI.parents[2]                       # racine du dépôt
ICONES = RACINE / "ui" / "statique" / "icones.svg"
LOGO = RACINE / "ui" / "statique" / "logo.svg"
MM = 72 / 25.4                                # points PDF par millimètre
PAGE_H, MARGE_H, MARGE_B = 297 * MM, 20 * MM, 20 * MM
ZONE_H = PAGE_H - MARGE_H - MARGE_B
MARGE_G = 20 * MM
LARG_TEXTE = (210 - 20 - 18) * MM             # largeur de la zone de texte (marges 20 et 18 mm)
ECHELLE = 0.62                                # pt imprimés par px CSS d'une capture (14 px d'interface = 8,7 pt)
HAUT_MAX = 185 * MM                           # hauteur maximale d'une capture
LISIBLE = 6.5                                 # corps minimal (pt) du texte d'interface après réduction

LIBELLES = {"fr": {"attention": "Attention", "astuce": "Astuce", "figure": "Figure", "sommaire": "Sommaire", "chap": "Chapitre"},
            "en": {"attention": "Warning", "astuce": "Tip", "figure": "Figure", "sommaire": "Contents", "chap": "Chapter"}}


LOCALES = {   # icônes du gabarit absentes de ui/statique/icones.svg — Lucide « lightbulb », licence ISC
    "ampoule": ('0 0 24 24', '<path d="M15 14c.2-1 .7-1.7 1.5-2.5 1-.9 1.5-2.2 1.5-3.5A6 6 0 0 0 6 8c0 1 .2 2.2 1.5 3.5.7.7 1.3 1.5 1.5 2.5"/>'
                            '<path d="M9 18h6"/><path d="M10 22h4"/>')}


def symbole(nom):
    if nom in LOCALES:
        return '<svg viewBox="%s" aria-hidden="true">%s</svg>' % LOCALES[nom]
    s = ICONES.read_text(encoding="utf-8")
    m = re.search(r'<symbol id="%s" viewBox="([^"]+)">(.*?)</symbol>' % re.escape(nom), s, re.S)
    return '<svg viewBox="%s" aria-hidden="true">%s</svg>' % (m.group(1), m.group(2))


def texte(el):
    return "".join(el.itertext()).strip()


# ---------------------------------------------------------------------------------------------- structure
class Structure(Treeprocessor):
    def __init__(self, md, ctx):
        super().__init__(md)
        self.ctx = ctx

    def run(self, root):
        c = self.ctx
        lib = LIBELLES[c["langue"]]
        enfants = list(root)
        for e in enfants:
            root.remove(e)
        # 1) figures et encadrés
        fig_chap, n1, out = 0, 0, []
        for e in enfants:
            if e.tag == "h1":
                n1 += 1
                fig_chap = 0
            if e.tag == "p" and len(e) == 1 and e[0].tag == "img" and not (e.text or "").strip() and not (e[0].tail or "").strip():
                img = e[0]
                fig_chap += 1
                fig = ET.Element("figure", {"class": img.get("class", "pleine")})
                src = img.get("src")
                chemin = (c["dossier"] / src).resolve()
                if src.lower().endswith(".svg"):
                    k = len(c["svg"])
                    c["svg"].append(re.sub(r"<\?xml[^>]*>", "", chemin.read_text(encoding="utf-8")))
                    fig.set("class", fig.get("class") + " schema")
                    ph = ET.SubElement(fig, "div")
                    ph.text = "@@SVG%d@@" % k
                else:
                    k = len(c["captures"])
                    c["captures"].append(str(chemin))
                    ET.SubElement(fig, "img", {"src": chemin.as_uri(), "alt": img.get("alt", ""), "data-k": str(k)})
                cap = ET.SubElement(fig, "figcaption")
                b = ET.SubElement(cap, "b")
                b.text = "%s %d.%d" % (lib["figure"], n1, fig_chap)
                b.tail = " — " + img.get("alt", "")
                out.append(fig)
                continue
            if e.tag == "blockquote" and len(e) and e[0].tag == "p" and re.match(r"\s*\[!(ATTENTION|ASTUCE)\]", e[0].text or ""):
                genre = re.match(r"\s*\[!(ATTENTION|ASTUCE)\]", e[0].text).group(1).lower()
                e[0].text = re.sub(r"\s*\[!(ATTENTION|ASTUCE)\]\s*", "", e[0].text, count=1)
                if not texte(e[0]) and len(e[0]) == 0:
                    e.remove(e[0])
                a = ET.Element("aside", {"class": "encadre " + genre})
                t = ET.SubElement(a, "div", {"class": "tete"})
                ic = ET.SubElement(t, "span")
                ic.text = "@@IC:%s@@" % ("triangle" if genre == "attention" else "ampoule")
                s = ET.SubElement(t, "span")
                s.text = lib[genre]
                for x in list(e):
                    a.append(x)
                out.append(a)
                continue
            out.append(e)
        # 2) texte d'introduction + figure liés
        lies = []
        for e in out:
            if e.tag == "figure" and lies and lies[-1].tag == "p" and texte(lies[-1]).endswith(":"):
                d = ET.Element("div", {"class": "lie"})
                d.append(lies.pop())
                d.append(e)
                lies.append(d)
            else:
                lies.append(e)
        # 3) numérotation, sommaire, chapitres, « garder avec le suivant »
        n1 = n2 = 0
        chapitre = None
        sections = []
        i = 0
        while i < len(lies):
            e = lies[i]
            if e.tag == "h1":
                n1 += 1
                n2 = 0
                titre = texte(e)
                ident = "c%d" % n1
                chapitre = ET.Element("section", {"class": "chapitre", "id": ident, "style": "page:%s" % ident})
                e.text = ""
                for x in list(e):
                    e.remove(x)
                num = ET.SubElement(e, "span", {"class": "num"})
                num.text = "%s %d" % (lib["chap"], n1)
                num.tail = titre
                c["toc"].append({"niveau": 1, "num": str(n1), "titre": titre, "id": ident})
                c["chapitres"].append((ident, n1, titre))
                chapitre.append(e)
                sections.append(chapitre)
                i += 1
                continue
            cible = chapitre if chapitre is not None else None
            if e.tag in ("h2", "h3"):
                if e.tag == "h2" and chapitre is not None:
                    n2 += 1
                    titre = texte(e)
                    ident = "c%d-%d" % (n1, n2)
                    e.set("id", ident)
                    num = ET.Element("span", {"class": "num"})
                    num.text = "%d.%d" % (n1, n2)
                    num.tail = e.text
                    e.text = ""
                    e.insert(0, num)
                    c["toc"].append({"niveau": 2, "num": "%d.%d" % (n1, n2), "titre": titre, "id": ident})
                c["titres"].append({"niveau": int(e.tag[1]), "titre": texte(e)})
                g = ET.Element("div", {"class": "garde" + (" g3" if e.tag == "h3" else "")})
                g.append(e)
                if i + 1 < len(lies):
                    suiv = lies[i + 1]
                    if suiv.tag in ("ul", "ol") and len(suiv) > 2:
                        # liste longue : seul le 1er élément part avec le titre, la suite reste sécable
                        prem = ET.SubElement(g, suiv.tag, dict(suiv.attrib))
                        prem.append(suiv[0])
                        suite = ET.Element(suiv.tag, dict(suiv.attrib))
                        suite.set("class", (suiv.get("class", "") + " suite").strip())
                        if suiv.tag == "ol":
                            suite.set("start", str(int(suiv.get("start", "1")) + 1))
                        for x in list(suiv)[1:]:
                            suite.append(x)
                        lies[i + 1] = suite
                        i += 1
                    elif suiv.tag != "table" and suiv.tag not in ("h1", "h2", "h3"):
                        g.append(suiv)
                        i += 2
                    else:
                        i += 1
                else:
                    i += 1
                (cible if cible is not None else root).append(g)
                continue
            (cible if cible is not None else root).append(e)
            i += 1
        for s in sections:
            root.append(s)


class ExtStructure(Extension):
    def __init__(self, ctx):
        super().__init__()
        self.ctx = ctx

    def extendMarkdown(self, md):
        md.treeprocessors.register(Structure(md, self.ctx), "ianpf_structure", 1)


# ---------------------------------------------------------------------------------------------- HTML
def typographie(h, langue):
    """Apostrophe typographique ; en français, espace fine insécable avant : ; ! ? et dans les guillemets.
    Ne touche ni aux balises, ni au contenu de <pre>, <code>, <svg>."""
    morceaux = re.split(r"(<pre.*?</pre>|<code.*?</code>|<svg.*?</svg>|@@SVG\d+@@|<[^>]+>)", h, flags=re.S)
    for i, m in enumerate(morceaux):
        if i % 2 or not m:
            continue
        m = re.sub(r"(\w)'(?=\w)", r"\g<1>" + "\u2019", m)
        # nombre et unit\u00e9 jamais s\u00e9par\u00e9s en fin de ligne (8 Go, 15 minutes, 2,5 Gb/s, 2 \u20ac\u2026)
        m = re.sub(r"(\d) (?=(?:Go|Mo|To|Gb/s|Mb/s|GB|MB|TB|ports?|c\u0153urs?|cores?|minutes?|min|h|s|jours?|days?|mois|"
                   r"months?|ans?|years?|mm|caract\u00e8res|characters|fichiers|files)\b|%|\u20ac)", r"\g<1>" + "\u00a0", m)
        if langue == "fr":
            m = re.sub("[ \u00a0](?=[:;!?])", "\u202f", m)
            m = re.sub("\u00ab[ \u00a0]?", "\u00ab\u202f", m)
            m = re.sub("[ \u00a0]?\u00bb", "\u202f\u00bb", m)
        morceaux[i] = m
    return "".join(morceaux)


def lire_source(chemin):
    s = chemin.read_text(encoding="utf-8")
    meta = {}
    m = re.match(r"---\n(.*?)\n---\n", s, re.S)
    if m:
        for ligne in m.group(1).splitlines():
            if ":" in ligne:
                k, v = ligne.split(":", 1)
                meta[k.strip()] = v.strip()
        s = s[m.end():]
    return meta, s


def construire_html(source, reglages):
    meta, corps = lire_source(source)
    langue = meta.get("langue", "fr")
    ctx = {"langue": langue, "capture_dpr": meta.get("capture_dpr", "1"), "largeurs": {}, "dossier": source.parent, "svg": [], "captures": [], "toc": [], "titres": [], "chapitres": []}
    md = markdown.Markdown(extensions=["tables", "attr_list", "fenced_code", "sane_lists", ExtStructure(ctx)])
    contenu = md.convert(corps)
    for k, s in enumerate(ctx["svg"]):
        contenu = contenu.replace("@@SVG%d@@" % k, s)
    contenu = typographie(contenu, langue)
    contenu = re.sub(r"@@IC:([a-z-]+)@@", lambda m: symbole(m.group(1)), contenu)
    # taille des captures : ÉCHELLE COMMUNE (ECHELLE pt imprimés par px CSS), plafonnée à la zone de texte et à
    # HAUT_MAX ; la passe d'ajustement peut la réduire (largeurs), jamais sous LISIBLE pt pour le texte d'interface.
    from PIL import Image
    dpr = float(ctx["capture_dpr"])
    for k, chemin in enumerate(ctx["captures"]):
        w, h = Image.open(chemin).size
        cw, ch = w / dpr, h / dpr
        larg = min(cw * ECHELLE, LARG_TEXTE, HAUT_MAX * cw / ch)
        larg = float(reglages.get("largeurs", {}).get(str(k), larg))
        ctx["largeurs"][k] = (larg, cw)
        contenu = contenu.replace('data-k="%s"' % k, 'data-k="%s" style="width:%.1fpt"' % (k, larg), 1)
    # sommaire
    pages = reglages.get("pages", {})
    lignes = []
    for t in ctx["toc"]:
        pg = pages.get(t["id"], "00")
        lignes.append('<li class="n%d"><a href="#%s"><span class="tx"><span class="num">%s</span>%s</span>'
                      '<span class="points"></span><span class="pg">%s</span></a></li>'
                      % (t["niveau"], t["id"], t["num"], html.escape(t["titre"], quote=False), pg))
    sommaire = '<nav class="sommaire"><h2>%s</h2><ol>%s</ol></nav>' % (LIBELLES[langue]["sommaire"], "".join(lignes))
    # couverture
    schema = ""
    if meta.get("schema_couverture"):
        schema = '<div class="schema-couv">%s</div>' % re.sub(r"<\?xml[^>]*>", "", (source.parent / meta["schema_couverture"]).read_text(encoding="utf-8"))
    couverture = f'''<div class="couverture"><div class="bandeau"></div>
<div class="logo">{LOGO.read_text(encoding="utf-8")}</div>
<div class="marque">IA-N Pare-feu<small>ElectroniSafe</small></div>
<h1 class="titre-couv">{html.escape(meta.get("titre", ""), quote=False)}</h1>
<div class="sous-titre">{html.escape(meta.get("sous_titre", ""), quote=False)}</div>{schema}
<div class="pied-couv"><span><b>{html.escape(meta.get("version", ""), quote=False)}</b><br>{html.escape(meta.get("date", ""), quote=False)}</span>
<span>electronisafe.cloud<br>GPL-3.0-or-later</span></div></div>'''
    # pages nommées : en-tête courant par chapitre + pied commun
    sommaire, couverture = typographie(sommaire, langue), typographie(couverture, langue)
    pied = meta.get("pied", "IA-N Pare-feu")
    css_pages = ['@page{@bottom-left{content:"%s"}}' % pied.replace('"', "'")]
    for ident, n, titre in ctx["chapitres"]:
        css_pages.append('@page %s{@top-left{content:"%d · %s";font:7.5pt "Segoe UI",sans-serif;color:#636b75}'
                         '@top-right{content:"IA-N Pare-feu";font:600 7.5pt "Segoe UI",sans-serif;color:#047857}}'
                         % (ident, n, titre.replace('"', "”").replace("'", "’")))
    css = (ICI / "notice.css").read_text(encoding="utf-8") + "\n" + "\n".join(css_pages)
    doc = f'''<!doctype html><html lang="{langue}"><head><meta charset="utf-8"><title>{html.escape(meta.get("titre", ""), quote=False)}</title>
<style>{css}</style></head><body>{couverture}{sommaire}{contenu}</body></html>'''
    return doc, ctx, meta


# ---------------------------------------------------------------------------------------------- rendu et analyse
def rendu_pdf(html_path, pdf_path, navigateur):
    page = navigateur.new_page()
    page.goto(html_path.as_uri())
    page.wait_for_load_state("load")
    page.evaluate("document.fonts.ready")
    page.pdf(path=str(pdf_path), prefer_css_page_size=True, print_background=True, outline=True, tagged=True)
    page.close()


def analyser(pdf_path, ctx):
    import fitz
    doc = fitz.open(str(pdf_path))
    # numéros de page des cibles du sommaire : liens internes de la page du sommaire, dans l'ordre
    pages_toc = {}
    liens = []
    for p in range(min(4, doc.page_count)):
        for l in doc[p].get_links():
            if l.get("kind") in (fitz.LINK_GOTO, fitz.LINK_NAMED):
                cible = l.get("page", -1)
                if (cible is None or cible < 0) and l.get("nameddest"):
                    try:
                        cible = doc.resolve_names().get(l["nameddest"], {}).get("page", -1)
                    except Exception:
                        cible = -1
                liens.append((p, l["from"].y0, cible))
    liens.sort()
    for t, (_p, _y, cible) in zip(ctx["toc"], liens):
        pages_toc[t["id"]] = cible + 1 if cible is not None and cible >= 0 else None
    debut_chap = {v - 1 for k, v in pages_toc.items() if re.fullmatch(r"c\d+", k) and v}
    defauts, infos, blancs = [], [], []
    img_k = 0
    figures = {}                                    # k -> (page, bbox)
    n_cap = 0
    for p in range(doc.page_count):
        pg = doc[p]
        d = pg.get_text("dict")
        hauts, bas = [], []
        dernier_txt = None
        for b in d["blocks"]:
            x0, y0, x1, y1 = b["bbox"]
            if y1 < MARGE_H - 2 or y0 > PAGE_H - MARGE_B + 2:
                continue                            # en-tête et pied
            if b["type"] == 1:
                if p > 0 and (x1 - x0) > 20 * MM:
                    figures[img_k] = (p, b["bbox"])
                    if y1 > PAGE_H - MARGE_B + 1 or x1 > MARGE_G + LARG_TEXTE + .5:
                        defauts.append("p.%d : capture %d déborde de la zone de texte" % (p + 1, img_k))
                    img_k += 1
            else:
                dernier_txt = b
            hauts.append(y0)
            bas.append(y1)
        for dr in pg.get_drawings():
            r = dr["rect"]
            if r.height < PAGE_H * .9 and MARGE_H - 2 < r.y1 < PAGE_H - MARGE_B + 2:
                bas.append(r.y1)
                hauts.append(r.y0)
        if p == 0 or not bas:
            continue
        fond = max(bas)
        blanc = (PAGE_H - MARGE_B) - fond
        blancs.append((p, blanc, min(hauts) if hauts else MARGE_H))
        fin_chap = (p + 1) in debut_chap or p == doc.page_count - 1 or p == 1
        rempli = ZONE_H - blanc - ((min(hauts) if hauts else MARGE_H) - MARGE_H)
        if fin_chap and p > 2 and p not in debut_chap and rempli < .2 * ZONE_H:
            defauts.append("p.%d : page de fin de chapitre presque vide (%.0f mm de contenu) : raccourcir le chapitre "
                           "ou réduire une capture de la page précédente" % (p + 1, rempli / MM))
        elif blanc > .22 * ZONE_H:
            (infos if fin_chap else defauts).append("p.%d : blanc de %.0f mm en bas%s" % (p + 1, blanc / MM, " (fin de chapitre ou de sommaire)" if fin_chap else ""))
        # titre seul en bas de page
        if dernier_txt is not None:
            t = " ".join(s["text"] for l in dernier_txt["lines"] for s in l["spans"]).strip()
            tailles = [s["size"] for l in dernier_txt["lines"] for s in l["spans"]]
            if tailles and max(tailles) >= 10.4 and len(t) < 90 and dernier_txt["bbox"][3] > PAGE_H - MARGE_B - 30 * MM:
                gras = any("Bold" in s["font"] or "Semibold" in s["font"] or s["flags"] & 16 for l in dernier_txt["lines"] for s in l["spans"])
                if gras and not t.lower().startswith(("figure", "ia-n")):
                    defauts.append("p.%d : titre possiblement seul en bas : « %s »" % (p + 1, t[:60]))
        # légende séparée de sa capture
        for b in d["blocks"]:
            if b["type"] == 0:
                t = " ".join(s["text"] for l in b["lines"] for s in l["spans"]).strip()
                if re.match(r"(Figure|Fig\.)\s+\d+\.\d+", t):
                    n_cap += 1
    # légendes : chaque capture doit avoir « Figure » juste sous elle, sur la même page
    for k, (p, bb) in figures.items():
        pg = doc[p]
        sous = [b for b in pg.get_text("dict")["blocks"] if b["type"] == 0 and 0 <= b["bbox"][1] - bb[3] < 12 * MM]
        if not any(re.match(r"Figure\s+\d", " ".join(s["text"] for l in b["lines"] for s in l["spans"]).strip()) for b in sous):
            defauts.append("p.%d : capture %d sans sa légende juste dessous" % (p + 1, k))
    # lignes veuves / orphelines : paragraphe coupé entre deux pages avec une seule ligne d'un côté
    def blocs_texte(p):
        r = []
        for b in doc[p].get_text("dict")["blocks"]:
            if b["type"] == 0 and MARGE_H - 2 < b["bbox"][1] and b["bbox"][3] < PAGE_H - MARGE_B + 2:
                lignes = [" ".join(s["text"] for s in l["spans"]).strip() for l in b["lines"]]
                lignes = [l for l in lignes if l]
                if lignes:
                    r.append((b["bbox"], lignes))
        return sorted(r, key=lambda x: x[0][1])
    for p in range(2, doc.page_count - 1):
        a, b = blocs_texte(p), blocs_texte(p + 1)
        if not a or not b:
            continue
        fin, debut = a[-1][1], b[0][1]
        coupe = not re.search(r"[.:;!?»)]$", fin[-1]) and debut[0][:1].islower()
        if coupe and len(fin) == 1:
            defauts.append("p.%d : ligne orpheline en bas de page : « %s »" % (p + 1, fin[-1][:50]))
        if coupe and len(debut) == 1:
            defauts.append("p.%d : ligne veuve en haut de page : « %s »" % (p + 2, debut[0][:50]))
    # lisibilité imprimée : le texte courant de l'interface (14 px CSS) doit sortir à 6,5 pt au moins
    from PIL import Image
    dpr = float(ctx.get("capture_dpr", 1))
    for k, (p, bb) in figures.items():
        if k >= len(ctx["captures"]):
            continue
        largeur_css = Image.open(ctx["captures"][k]).size[0] / dpr
        corps = 14 * ((bb[2] - bb[0]) / largeur_css)          # en points : px CSS × (pt affichés / px CSS)
        nom = os.path.basename(ctx["captures"][k])
        if corps < 6.0:
            defauts.append("p.%d : capture %s illisible imprimée (texte d'interface ≈ %.1f pt < 6 pt) : refaire en 1024 px, "
                           "facteur 2, recadrée" % (p + 1, nom, corps))
        elif corps < 6.5:
            infos.append("p.%d : capture %s limite (texte ≈ %.1f pt)" % (p + 1, nom, corps))
    res = {"pages": doc.page_count, "toc": pages_toc, "defauts": defauts, "infos": infos, "figures": figures, "blancs": blancs, "debut_chap": debut_chap}
    doc.close()
    return res


def ajuster(pdf_path, ana, reglages, ctx):
    """Réduit une capture qui, repoussée à la page suivante, laisse un grand blanc (au plus -35 %)."""
    import fitz
    doc = fitz.open(str(pdf_path))
    change = False
    blanc_de = {p: (b, top) for p, b, top in ana["blancs"]}
    for k, (p, bb) in sorted(ana["figures"].items()):
        prec = p - 1
        if prec < 2 or p in ana["debut_chap"] or prec not in blanc_de:
            continue
        blanc, _ = blanc_de[prec]
        if blanc < .15 * ZONE_H:
            continue
        # la figure doit être le premier bloc « insécable » de sa page : rien d'autre au-dessus que son texte lié
        haut_page = blanc_de.get(p, (0, MARGE_H))[1]
        if bb[1] - haut_page > 45 * MM:
            continue
        pg = doc[p]
        lg = [b for b in pg.get_text("dict")["blocks"] if b["type"] == 0 and 0 <= b["bbox"][1] - bb[3] < 12 * MM]
        fond_unite = max([b["bbox"][3] for b in lg] + [bb[3]])
        unite = fond_unite - haut_page + 4 * MM
        besoin = unite - blanc
        h_img = bb[3] - bb[1]
        nouv = h_img - besoin - 2 * MM
        larg, cw = ctx["largeurs"].get(k, (bb[2] - bb[0], 1e9))
        nouv_larg = larg * nouv / h_img
        if nouv >= .65 * h_img and nouv > 30 * MM and 14 * nouv_larg / cw >= LISIBLE:
            reglages.setdefault("largeurs", {})[str(k)] = round(nouv_larg, 1)
            change = True
    # page de fin de chapitre presque vide (un encadré ou deux lignes seuls) : on réduit la dernière capture de la
    # page précédente pour faire remonter ce reste, dans les mêmes limites
    for p, blanc, haut in ana["blancs"]:
        rempli = ZONE_H - blanc - (haut - MARGE_H)
        if p < 3 or p in ana["debut_chap"] or rempli > .2 * ZONE_H:
            continue
        sur_prec = [(k, bb) for k, (pp, bb) in ana["figures"].items() if pp == p - 1]
        if not sur_prec:
            continue
        k, bb = sur_prec[-1]
        h_img = bb[3] - bb[1]
        nouv = h_img - rempli - 8 * MM
        larg, cw = ctx["largeurs"].get(k, (bb[2] - bb[0], 1e9))
        nouv_larg = larg * nouv / h_img
        if nouv >= .65 * h_img and 14 * nouv_larg / cw >= LISIBLE and str(k) not in reglages.get("largeurs", {}):
            reglages.setdefault("largeurs", {})[str(k)] = round(nouv_larg, 1)
            change = True
    doc.close()
    return change


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    ap = argparse.ArgumentParser()
    ap.add_argument("source")
    ap.add_argument("--sortie")
    ap.add_argument("--png", action="store_true")
    ap.add_argument("--dpi", type=int, default=110)
    ap.add_argument("--passes", type=int, default=4)
    a = ap.parse_args()
    source = pathlib.Path(a.source).resolve()
    sortie = pathlib.Path(a.sortie).resolve() if a.sortie else source.parent / "sortie"
    sortie.mkdir(parents=True, exist_ok=True)
    nom = source.stem
    html_path, pdf_path = sortie / (nom + ".html"), sortie / (nom + ".pdf")
    from playwright.sync_api import sync_playwright
    reglages, journal = {}, []
    with sync_playwright() as pw:
        nav = pw.chromium.launch()
        for n in range(1, a.passes + 1):
            doc, ctx, meta = construire_html(source, reglages)
            html_path.write_text(doc, encoding="utf-8")
            rendu_pdf(html_path, pdf_path, nav)
            ana = analyser(pdf_path, ctx)
            ancien = dict(reglages.get("pages", {}))
            reglages["pages"] = {k: str(v) for k, v in ana["toc"].items() if v}
            fig = ajuster(pdf_path, ana, reglages, ctx)
            journal.append("passe %d : %d pages, %d défauts, sommaire %s, ajustements captures %s"
                           % (n, ana["pages"], len(ana["defauts"]), "stable" if ancien == reglages["pages"] else "mis à jour",
                              json.dumps(reglages.get("largeurs", {}))))
            if ancien == reglages["pages"] and not fig and n > 1:
                break
        if ancien != reglages["pages"] or fig:          # dernier rendu avec les derniers réglages
            doc, ctx, meta = construire_html(source, reglages)
            html_path.write_text(doc, encoding="utf-8")
            rendu_pdf(html_path, pdf_path, nav)
            ana = analyser(pdf_path, ctx)
            journal.append("rendu final : %d pages, %d défauts" % (ana["pages"], len(ana["defauts"])))
        nav.close()
    # signets du PDF : reconstruits proprement depuis le sommaire (numéro + titre, bonnes pages)
    import fitz
    doc = fitz.open(str(pdf_path))
    signets = [[1, LIBELLES[ctx["langue"]]["sommaire"], 2]] + [
        [t["niveau"], "%s  %s" % (t["num"], typographie(t["titre"], ctx["langue"])), ana["toc"].get(t["id"]) or 1] for t in ctx["toc"]]
    doc.set_toc(signets)
    titre = meta.get("titre", "") or next((l[2:].strip() for l in source.read_text(encoding="utf-8").splitlines() if l.startswith("# ")), "IA-N Pare-feu")
    doc.set_metadata({"title": titre, "author": "ElectroniSafe", "subject": meta.get("sous_titre", ""),
                      "creator": "IA-N Pare-feu", "producer": "IA-N Pare-feu"})
    doc.del_xml_metadata()
    # enregistrement complet (pas incrémental) : l'ancien dictionnaire d'informations du moteur de rendu ne reste pas dans le fichier
    complet = pdf_path.with_name(pdf_path.stem + ".complet.pdf")
    doc.save(str(complet), garbage=4, deflate=True)
    doc.close()
    complet.replace(pdf_path)
    rap = ["Rapport de mise en page — " + nom, ""] + journal + ["", "DÉFAUTS (à corriger) :"] + \
          (["  - " + d for d in ana["defauts"]] or ["  aucun"]) + ["", "INFORMATIONS :"] + (["  - " + d for d in ana["infos"]] or ["  aucune"]) + \
          ["", "Sommaire : " + json.dumps(ana["toc"], ensure_ascii=False)]
    (sortie / "rapport.txt").write_text("\n".join(rap) + "\n", encoding="utf-8")
    print("\n".join(rap))
    if a.png:
        import fitz
        d = sortie / "pages"
        d.mkdir(exist_ok=True)
        for f in d.glob("page-*.png"):
            f.unlink()
        doc = fitz.open(str(pdf_path))
        for i, pg in enumerate(doc):
            pg.get_pixmap(dpi=a.dpi).save(str(d / ("page-%02d.png" % (i + 1))))
        doc.close()
        print("PNG :", d)


if __name__ == "__main__":
    main()
