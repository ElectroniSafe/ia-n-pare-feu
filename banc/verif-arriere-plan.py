#!/usr/bin/env python3
# IA-N Pare-feu — contrôle des serveurs lancés en arrière-plan par les essais et preuves du banc (P19, 11/12/2026).
# Passage 19 : un « dns.py » d'essai-depots-dns-hote.sh, lancé par une fonction en arrière-plan et sans redirection,
# a survécu à l'essai (parent 1, espace réseau jetable) et tenu le tube de l'appelant pendant 6 h 24. Règles :
#   1. tout script qui lance un serveur en arrière-plan (python3, dns.py, faux-*, http.server, nc -l, socat, tcpdump,
#      dnsmasq, rspamd, unshare -n …) pose un nettoyage sur EXIT, INT et TERM (essai_pieger de nettoyage-essai.sh,
#      ou trois « trap ») ;
#   2. chacun de ces lancements est détaché des descripteurs hérités : entrée (< /dev/null ou <<), sortie (> …)
#      et erreurs (2> … ou &>).
# Usage : python3 -I banc/verif-arriere-plan.py fichier… ; code 0 = conforme, 1 = défauts (listés).
# Licence : GPL-3.0-or-later
import re
import sys

SERVEUR = re.compile(r'(\bpython3\b|dns\.py|faux-[a-z0-9-]+|http\.server|\bnc\b|\bncat\b|\bsocat\b|\btcpdump\b|'
                     r'\bdnsmasq\b|\brspamd\b|unshare +-n)')


def instructions(txt):
    """découpe en commandes (numéro de ligne, texte) au niveau du shell : guillemets, échappements, commentaires,
    continuations ; chaque « & » d'arrière-plan termine une commande marquée fond=True"""
    out = []
    cur, ligne, n = [], 1, 1
    etat = "n"     # n = normal, s = '…', d = "…"
    i, L = 0, len(txt)
    heredoc = []   # fins de here-documents en attente
    debut = 1

    def fin(fond):
        nonlocal cur, debut
        s = "".join(cur)
        if s.strip():
            out.append((debut, s, fond, n))
        cur = []
        debut = n

    while i < L:
        c = txt[i]
        if etat == "n":
            if c == "\\" and i + 1 < L:
                if txt[i + 1] == "\n":
                    n += 1; i += 2; cur.append(" "); continue
                cur.append(txt[i:i + 2]); i += 2; continue
            if c == "'":
                etat = "s"
            elif c == '"':
                etat = "d"
            elif c == "#" and (not cur or cur[-1][-1:] in " \t;(|&"):
                j = txt.find("\n", i)
                i = L if j < 0 else j
                continue
            elif c == "<" and txt.startswith("<<", i) and not txt.startswith("<<<", i):
                m = re.match(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1", txt[i:])
                if m:
                    heredoc.append(m.group(2)); cur.append(m.group(0)); i += len(m.group(0)); continue
            elif c == "&":
                prev = txt[i - 1] if i else ""
                nxt = txt[i + 1] if i + 1 < L else ""
                if nxt == "&" :
                    cur.append("&&"); i += 2; continue
                if prev in "<>|" or nxt == ">":
                    cur.append(c); i += 1; continue
                fin(True); i += 1; continue
            elif c == ";" or (c == "\n"):
                if c == "\n":
                    n += 1
                    if heredoc:
                        # saute le corps des here-documents
                        while heredoc:
                            fine = heredoc.pop(0)
                            while i + 1 < L:
                                j = txt.find("\n", i + 1)
                                j = L if j < 0 else j
                                l = txt[i + 1:j]
                                n += 1
                                i = j
                                if l.strip() == fine:
                                    break
                fin(False); i += 1; continue
            cur.append(c); i += 1; continue
        if etat == "s":
            if c == "'":
                etat = "n"
        elif etat == "d":
            if c == "\\" and i + 1 < L:
                cur.append(txt[i:i + 2])
                if txt[i + 1] == "\n":
                    n += 1
                i += 2; continue
            if c == '"':
                etat = "n"
        if c == "\n":
            n += 1
        cur.append(c); i += 1
    fin(False)
    return out


def sans_guillemets(s):
    return re.sub(r"'[^']*'", "''", s)


def segment(s):
    """dernière commande de la ligne logique (après ; && || { ( then do else)"""
    t = sans_guillemets(s)
    m = list(re.finditer(r"(&&|\|\||\bthen\b|\bdo\b|\belse\b|^\s*[({]|[;{])", t))
    return t[m[-1].end():] if m else t


def analyse(chemin):
    txt = open(chemin, encoding="utf-8", errors="replace").read().replace("\r\n", "\n")
    defauts, fonds = [], []
    for ligne, s, fond, _fin in instructions(txt):
        if not fond:
            continue
        seg = segment(s)
        if not SERVEUR.search(seg):
            continue
        fonds.append(ligne)
        if not re.search(r"<", seg):
            defauts.append("ligne %d : entrée standard héritée (< /dev/null)" % ligne)
        if not re.search(r"(^|[^0-9&<])>|&>", seg):
            defauts.append("ligne %d : sortie standard héritée (> journal)" % ligne)
        if not re.search(r"2>|&>", seg):
            defauts.append("ligne %d : sortie d'erreur héritée (2>&1)" % ligne)
    code = "\n".join(s for _l, s, _f, _n in instructions(txt))   # sans corps de here-documents ni commentaires
    if fonds and not re.search(r"(^|[;&|\s])essai_pieger\b", code):
        traps = " ".join(re.findall(r"\btrap\b[^\n]*", code))
        for sig in ("EXIT", "INT", "TERM"):
            if not re.search(r"\b%s\b" % sig, traps):
                defauts.append("nettoyage sur %s absent (essai_pieger ou trap)" % sig)
    return fonds, defauts


def main():
    ko = 0
    for f in sys.argv[1:]:
        fonds, defauts = analyse(f)
        if defauts:
            ko += 1
            for d in defauts:
                print("%s : %s" % (f, d))
    print("arrière-plan : %d script(s) examiné(s), %d en défaut" % (len(sys.argv) - 1, ko))
    return 1 if ko else 0


if __name__ == "__main__":
    sys.exit(main())
