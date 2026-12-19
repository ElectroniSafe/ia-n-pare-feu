#!/usr/bin/env python3
# IA-N Pare-feu — prise des captures de la notice, en lot, depuis l'aperçu local de l'interface.
#
#   1) python outils/apercu-interface.py --port 8767          (autre terminal ; données de démonstration)
#   2) python docs/notice-finale/gabarit/captures.py MANIFESTE.json --base http://127.0.0.1:8767 --sortie DOSSIER
#        [--seulement nom1,nom2] [--lang fr|en]
#
# Réglages imposés (lisibilité imprimée, voir LISEZMOI.md) : fenêtre 1024 px de large, facteur 2 (images nettes),
# thème clair. Chaque entrée du manifeste :
#   {"nom": {"fr": "06-tableau-de-bord", "en": "06-dashboard"}, "url": "/", "mode": "simple",
#    "cadre": "main#contenu" | "page" | "fenetre", "hauteur": 900, "avant": [["cliquer", "sélecteur"], ...],
#    "masquer": ["sélecteur", ...], "coupe": 760 (px CSS gardés depuis le haut du cadre), "methode": "apercu" | "manuel"}
# Les entrées « manuel » (assistant MSI, client WireGuard, portail VPN…) sont listées, pas capturées.
# Ne contacte que l'adresse --base (127.0.0.1). Licence : GPL-3.0-or-later
import argparse, json, pathlib, sys
from urllib.parse import urlencode, urlsplit


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("manifeste")
    ap.add_argument("--base", default="http://127.0.0.1:8767")
    ap.add_argument("--sortie", required=True)
    ap.add_argument("--lang", choices=["fr", "en"], action="append")
    ap.add_argument("--seulement", default="")
    ap.add_argument("--largeur", type=int, default=1024)
    a = ap.parse_args()
    if urlsplit(a.base).hostname not in ("127.0.0.1", "localhost"):
        sys.exit("captures : --base doit être l'aperçu local (127.0.0.1).")
    entrees = json.loads(pathlib.Path(a.manifeste).read_text(encoding="utf-8"))["captures"]
    seul = {s for s in a.seulement.split(",") if s}
    langues = a.lang or ["fr", "en"]
    from playwright.sync_api import sync_playwright
    manuels = []
    with sync_playwright() as pw:
        nav = pw.chromium.launch()
        for lang in langues:
            ctx = nav.new_context(viewport={"width": a.largeur, "height": 900}, device_scale_factor=2, locale=lang)
            page = ctx.new_page()
            dossier = pathlib.Path(a.sortie) / lang
            dossier.mkdir(parents=True, exist_ok=True)
            for e in entrees:
                nom = e["nom"][lang]
                if seul and nom not in seul and e["nom"]["fr"] not in seul:
                    continue
                if e.get("methode", "apercu") != "apercu":
                    manuels.append("%s/%s : %s" % (lang, nom, e.get("note", "capture manuelle")))
                    continue
                q = {"theme": "clair", "lang": lang}
                if e.get("mode"):
                    q["mode"] = e["mode"]
                url = a.base + e["url"] + ("&" if "?" in e["url"] else "?") + urlencode(q)
                page.set_viewport_size({"width": a.largeur, "height": e.get("hauteur", 900)})
                page.goto(url)
                page.wait_for_load_state("networkidle")
                for op, sel in e.get("avant", []):
                    if op == "cliquer":
                        page.click(sel)
                        page.wait_for_load_state("networkidle")
                for sel in e.get("masquer", []):
                    page.add_style_tag(content="%s{visibility:hidden!important}" % sel)
                cible = dossier / (nom + ".png")
                cadre = e.get("cadre", "main#contenu")
                if cadre == "page":
                    page.screenshot(path=str(cible), full_page=True)
                elif cadre == "fenetre":
                    page.screenshot(path=str(cible))
                elif e.get("coupe"):
                    # recadrage : seulement le haut de l'élément, sur « coupe » px CSS (zone utile de la page)
                    # la coupe se cale sur le BAS DU DERNIER BLOC ENTIER (carte, ligne, section) : jamais un
                    # graphique ou une ligne de tableau tranché par le bord
                    bb = page.locator(cadre).first.bounding_box()
                    bas = page.evaluate("""([sel, limite]) => {
                        const racine = document.querySelector(sel), r0 = racine.getBoundingClientRect();
                        let bas = 0;
                        // une « carte » (bordure ou fond visible) est un bloc insécable : on ne descend pas dedans
                        const carte = (el) => { const st = getComputedStyle(el);
                          return parseFloat(st.borderTopWidth) > 0 || parseFloat(st.borderBottomWidth) > 0 ||
                                 (st.backgroundColor !== 'rgba(0, 0, 0, 0)' && st.backgroundColor !== 'transparent'); };
                        const voir = (el, prof) => {
                          for (const c of el.children) {
                            const r = c.getBoundingClientRect();
                            if (r.height === 0) continue;
                            const b = r.bottom - r0.top;
                            if (b <= limite) bas = Math.max(bas, b);
                            else if (r.top - r0.top < limite && prof < 3 && !carte(c)) voir(c, prof + 1);
                          }
                        };
                        voir(racine, 0);
                        // les blocs situés sous la coupe sont masqués : la marge basse ne montre que le fond
                        if (bas) for (const el of racine.querySelectorAll('*')) {
                          if (el.getBoundingClientRect().top - r0.top >= bas) el.style.visibility = 'hidden';
                        }
                        return bas;
                    }""", [cadre, e["coupe"]])
                    haut = min(bb["height"], (bas or e["coupe"]) + 24)   # marge basse = marge latérale de la page capturée
                    page.screenshot(path=str(cible), full_page=True,
                                    clip={"x": bb["x"], "y": bb["y"], "width": bb["width"], "height": haut})
                else:
                    page.locator(cadre).first.screenshot(path=str(cible))
                if e.get("coupe"):
                    # contrôle : la bande du bas d'une capture recadrée doit être unie (aucun bloc tranché)
                    from PIL import Image
                    im = Image.open(cible).convert("RGB")
                    bande = im.crop((0, im.height - 16, im.width, im.height))
                    if len(set(bande.get_flattened_data()) if hasattr(bande, "get_flattened_data") else set(bande.getdata())) > 3:
                        print("ATTENTION", lang, nom, ": bas de capture non uni (bloc tranché ?)", flush=True)
                print("ok", lang, nom, flush=True)
            ctx.close()
        nav.close()
    for m in manuels:
        print("MANUEL", m)


if __name__ == "__main__":
    main()
