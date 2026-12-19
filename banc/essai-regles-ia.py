#!/usr/bin/env python3
# IA-N Pare-feu — essai LOCAL des règles Suricata proposées par une IA (audits IA-1 et IA-2), sans root ni réseau.
# IA-1 : chaque contournement cité par l'audit (bypass, replace, flowbits, pcre, filestore passés en contrebande
#        derrière un guillemet échappé) et des variantes (espaces, casse, guillemets, points-virgules échappés,
#        options répétées, mots-clés inconnus, en-tête piégé) doivent être REFUSÉS ; des règles légitimes passent.
#        Contre-épreuve indépendante : toute règle acceptée, redécoupée à la manière de Suricata (« ; » non précédé
#        d'un antislash), ne contient que des mots-clés de la liste blanche.
# IA-2 : classtype, priority, metadata, sid, rev venant de l'IA sont retirés ; priority:4 (niveau « information »,
#        hors des scénarios CrowdSec de gravité 1 à 3) est imposée ; les anciennes règles acceptées sont revalidées.
#   python banc/essai-regles-ia.py          (Windows ou Linux, Python 3.9+)
# Code de sortie 0 = tout passe.
# Licence : GPL-3.0-or-later
import os, re, sys

ICI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(ICI), "agent"))
import ianpf_ia as IA   # noqa: E402

OK = [0, 0]


def verifier(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK   " if cond else "ECHEC"), nom, ("— " + str(detail)) if detail and not cond else "", flush=True)


def noms_suricata(regle):
    """Découpage indépendant, écrit ici (pas celui du module) : ce que Suricata lirait."""
    m = re.match(r"^alert \S+ \S+ \S+ \S+ \S+ \S+ \((.*)\)$", regle)
    if not m:
        return None
    return [x.strip().split(":", 1)[0].strip().lower() for x in re.split(r"(?<!\\);", m.group(1)) if x.strip()]


PERMIS = set(IA.LISTE_BLANCHE_REGLE_IA) | {"priority"}
H = 'alert tcp any any -> $HOME_NET any'
BS = "\\"   # un antislash

# ------------------------------------------------------------------ 1. contournements cités par l'audit
CONTREBANDE = {}
for kw in ("bypass", 'replace:"ghijkl"', "filestore", 'pcre:"/(a+)+$/"', "flowbits:set,x", "flowbits:noalert",
           'lua:"x.lua"', "xbits:set,x,track ip_src", "noalert", "tag:session,10,seconds", 'dataset:set,x,type string'):
    CONTREBANDE[f"contrebande {kw.split(':')[0]}"] = \
        f'{H} (content:"abcdef"; {kw}; content:"gh{BS}"ijkl"; msg:"m";)'

# ------------------------------------------------------------------ 2. variantes
VARIANTES = {
    "direct bypass": f'{H} (msg:"m"; content:"abcdef"; bypass;)',
    "direct replace": f'{H} (msg:"m"; content:"abcdef"; replace:"zzzzzz";)',
    "casse BYPASS": f'{H} (msg:"m"; content:"abcdef"; BYPASS;)',
    "casse Bypass": f'{H} (msg:"m"; content:"abcdef"; Bypass;)',
    "casse Content": f'{H} (msg:"m"; Content:"abcdef";)',
    "espaces avant ;": f'{H} (msg:"m"; content:"abcdef" ; bypass ;)',
    "tabulation": f'{H} (msg:"m"; content:"abcdef";\tbypass;)',
    "espace dans le nom": f'{H} (msg:"m"; content:"abcdef"; by pass;)',
    "point-virgule échappé dans content": f'{H} (msg:"m"; content:"abc{BS};def"; bypass;)',
    "point-virgule échappé dans msg": f'{H} (msg:"m{BS}; bypass"; content:"abcdef";)',
    "point-virgule dans content entre guillemets": f'{H} (msg:"m"; content:"abc; bypass; def";)',
    "point-virgule dans msg entre guillemets": f'{H} (msg:"m; bypass; x"; content:"abcdef";)',
    "guillemet échappé seul": f'{H} (msg:"m"; content:"ab{BS}"cdef";)',
    "antislash final": f'{H} (msg:"m"; content:"abcdef{BS}";)',
    "guillemets simples": f"{H} (msg:'m'; content:'abcdef'; bypass;)",
    "guillemet non fermé": f'{H} (msg:"m"; content:"abcdef; bypass;)',
    "guillemets en trop": f'{H} (msg:"m"; content:"abc"def"; bypass;)',
    "deux msg": f'{H} (msg:"m"; msg:"ET MALWARE x"; content:"abcdef";)',
    "flow répété": f'{H} (msg:"m"; flow:established; flow:to_server; content:"abcdef";)',
    "threshold répété": f'{H} (msg:"m"; content:"abcdef"; threshold:type limit, track by_src, count 1, seconds 60; '
                        f'threshold:type limit, track by_src, count 1, seconds 60;)',
    "mot-clé répété contrebande": f'{H} (msg:"m"; content:"abcdef"; bypass; bypass;)',
    "valeur sur un mot-clé sans valeur": f'{H} (msg:"m"; content:"abcdef"; nocase:bypass;)',
    "valeur piégée de depth": f'{H} (msg:"m"; content:"abcdef"; depth:10, bypass;)',
    "flow inconnu": f'{H} (msg:"m"; flow:established,only_stream; content:"abcdef";)',
    "flags piégé": f'{H} (msg:"m"; flags:S, bypass; content:"abcdef";)',
    "reference avec guillemet": f'{H} (msg:"m"; content:"abcdef"; reference:url,"x";)',
    "parenthèse dans content": f'{H} (msg:"m"; content:"abc) ; bypass; (def";)',
    "retour à la ligne": f'{H} (msg:"m"; content:"abcdef";\nbypass;)',
    "caractère de contrôle": f'{H} (msg:"m"; content:"abcdef";\x0bbypass;)',
    "action drop": 'drop tcp any any -> $HOME_NET any (msg:"m"; content:"abcdef";)',
    "action pass": 'pass tcp any any -> $HOME_NET any (msg:"m"; content:"abcdef";)',
    "any des deux côtés": 'alert tcp any any -> any any (msg:"m"; content:"abcdef";)',
    "en-tête piégé (parenthèse)": 'alert tcp any any -> $HOME_NET (any) (msg:"m"; content:"abcdef";)',
    "en-tête piégé (point-virgule)": 'alert tcp any any -> $HOME_NET any; (msg:"m"; content:"abcdef";)',
    "content trop court": f'{H} (msg:"m"; content:"abc";)',
    "seulement content négatif": f'{H} (msg:"m"; content:!"abcdef";)',
    "sans msg": f'{H} (content:"abcdef";)',
    "sans content": f'{H} (msg:"m"; flow:established;)',
    "modificateur avant content": f'{H} (msg:"m"; nocase; content:"abcdef";)',
    "sans point-virgule final": f'{H} (msg:"m"; content:"abcdef")',
    "content non ASCII brut": f'{H} (msg:"m"; content:"ééééééé";)',
    "hexa invalide": f'{H} (msg:"m"; content:"|zz zz zz zz zz zz|";)',
    "trop longue": f'{H} (msg:"m"; content:"{"a" * 1500}";)',
    "unicode homoglyphe ;": f'{H} (msg:"m"; content:"abcdef"； bypass;)',
}
for nom, r in {**CONTREBANDE, **VARIANTES}.items():
    sortie = IA.regle_sure(r)
    verifier(f"IA-1 refus : {nom}", sortie == "", sortie)

# ------------------------------------------------------------------ 3. règles légitimes
LEGITIMES = [
    f'{H} (msg:"Signature simple"; content:"abcdef";)',
    'alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"Serveur web suspect"; flow:established,to_client; '
    'http.host; content:"mal-exemple.test"; nocase; endswith;)',
    'alert dns $HOME_NET any -> any 53 (msg:"Requête DNS d un domaine connu"; dns.query; content:"exemple-c2.test"; nocase;)',
    'alert tls $HOME_NET any -> $EXTERNAL_NET 443 (msg:"SNI suspect"; tls.sni; content:"c2-exemple.test"; '
    'threshold:type limit, track by_src, count 1, seconds 3600;)',
    'alert tcp $HOME_NET any -> $EXTERNAL_NET [4444,5555] (msg:"Port de commande"; flow:to_server,established; '
    'content:"|de ad be ef 00 01|"; depth:20; dsize:>10;)',
    'alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"User agent de logiciel malveillant"; http.user_agent; '
    'content:"BadAgent/1.0"; startswith; reference:url,exemple.test/avis;)',
    'alert tcp $EXTERNAL_NET any -> $HOME_NET 445 (msg:"SMB"; flow:to_server; content:"|ff|SMB|72 00|"; offset:4; depth:6; '
    'content:"abcdef"; distance:0; within:50; fast_pattern;)',
]
for r in LEGITIMES:
    sortie = IA.regle_sure(r)
    verifier(f"IA-1 légitime acceptée : {r[:70]}…", bool(sortie), r)
    if sortie:
        noms = noms_suricata(sortie)
        verifier("  contre-épreuve Suricata : seulement des mots-clés permis", noms and set(noms) <= PERMIS, noms)
        verifier("  msg préfixé « IA-N IA »", 'msg:"IA-N IA ' in sortie, sortie)
        verifier("  idempotente (revalidation à l'acceptation)", IA.regle_sure(sortie) == sortie, sortie)

# ------------------------------------------------------------------ 4. balayage : aucune règle acceptée n'a de mot-clé interdit
INTERDITS = ("bypass", "replace", "flowbits", "pcre", "filestore", "lua", "xbits", "noalert", "tag", "dataset")
tout = list(CONTREBANDE.values()) + list(VARIANTES.values())
for kw in INTERDITS:   # combinaisons supplémentaires : position, espaces, casse
    for gabarit in ('{H} (msg:"m"; content:"abcdef"; {kw};)', '{H} (msg:"m"; {kw}; content:"abcdef";)',
                    '{H} (msg:"m"; content:"abcdef";  {kw}  ;)', '{H} (msg:"m"; content:"abcdef"; {KW};)',
                    '{H} (msg:"m"; content:"ab{BS}"; {kw}; content:{BS}"cdef";)',
                    '{H} (msg:"m"; content:"abcdef"; content:"x{BS};{kw};y";)'):
        tout.append(gabarit.format(H=H, kw=kw, KW=kw.upper(), BS=BS))
fuites = []
for r in tout:
    s = IA.regle_sure(r)
    n = noms_suricata(s) if s else []
    if s and not set(n) <= PERMIS:
        fuites.append(r)
verifier(f"IA-1 balayage : {len(tout)} règles piégées, aucune ne passe avec un mot-clé interdit", not fuites, fuites[:3])

# ------------------------------------------------------------------ 5. IA-2 : champs CrowdSec imposés par le serveur
r = IA.regle_sure(f'{H} (msg:"m"; content:"abcdef"; classtype:trojan-activity; priority:1; metadata:signature_severity Major; '
                  f'sid:2000001; rev:9;)')
verifier("IA-2 règle avec classtype/priority/metadata/sid/rev de l'IA : acceptée", bool(r), r)
verifier("IA-2 classtype retiré", "classtype" not in r, r)
verifier("IA-2 metadata retiré", "metadata" not in r, r)
verifier("IA-2 sid/rev de l'IA retirés", "sid:" not in r and "rev:" not in r, r)
verifier("IA-2 priority imposée à 4 (niveau information), une seule fois", r.count("priority:") == 1 and "priority:4;" in r, r)
for p in ("1", "2", "3", " 1", "0"):
    s = IA.regle_sure(f'{H} (msg:"m"; content:"abcdef"; priority:{p};)')
    verifier(f"IA-2 priority:{p.strip()} proposée → priority:4", "priority:4;" in s and f"priority:{p.strip()};" not in s.replace("priority:4;", ""), s)
verifier("IA-2 niveau inconnu demandé : refus", IA.regle_sure(f'{H} (msg:"m"; content:"abcdef";)', niveau="alerte") == "")
# Suricata 8.0.8 (dégel) retire ssh.protoversion et ssh.softwareversion : jamais dans la liste blanche
verifier("IA-1 ssh.protoversion / ssh.softwareversion absents de la liste blanche",
         not ({"ssh.protoversion", "ssh.softwareversion"} & set(IA.LISTE_BLANCHE_REGLE_IA)))
verifier("IA-1 témoin : la même règle sans le mot-clé ssh est acceptée", IA.regle_sure(f'{H} (msg:"m"; content:"OpenSSH_9";)') != "")
for mc in ("ssh.protoversion", "ssh.softwareversion"):
    verifier(f"IA-1 règle avec {mc} (retiré de Suricata 8.0.8) : refusée",
             IA.regle_sure(f'{H} (msg:"m"; {mc}; content:"OpenSSH_9";)') == "")
verifier("IA-2 seul niveau défini = information → priority:4", IA.NIVEAUX_REGLE_IA == {"information": "priority:4"})

# anciennes règles acceptées avant le correctif : revalidées au prochain enregistrement
anciennes = ("# règles validées\n"
             'alert tcp any any -> $HOME_NET any (msg:"IA-N IA a"; content:"abcdef"; classtype:trojan-activity; priority:1; sid:9901000; rev:1;)\n'
             f'alert tcp any any -> $HOME_NET any (content:"abcdef"; bypass; content:"gh{BS}"ijkl"; msg:"IA-N IA b"; sid:9901001; rev:1;)\n'
             'alert tcp any any -> $HOME_NET any (msg:"IA-N IA c"; content:"zzzzzz"; sid:9901150; rev:1;)\n')
nouv = IA.revalider_regles_ia(anciennes)
verifier("revalidation : règle en contrebande (bypass) retirée", "bypass" not in nouv and "9901001" not in nouv, nouv)
verifier("revalidation : priority:1 → priority:4, sid gardé", "sid:9901000;" in nouv and "priority:1" not in nouv
         and "classtype" not in nouv, nouv)
verifier("revalidation : règle saine gardée avec son sid", "sid:9901150; rev:1;)" in nouv, nouv)
verifier("revalidation : commentaire gardé", nouv.startswith("# règles validées"), nouv)
verifier("revalidation : lignes finales lues par Suricata sans mot-clé interdit",
         all(set(noms_suricata(l)) <= PERMIS | {"sid", "rev"} for l in nouv.splitlines() if l.startswith("alert")), nouv)

# ------------------------------------------------------------------ 6. constats bas corrigés dans ianpf_ia.py
import tempfile   # noqa: E402
_tmp = tempfile.mkdtemp(prefix="ianpf-regles-ia-")
IA.SEL = os.path.join(_tmp, "ia-sel")
# IA-6 : raison écrite par le modèle, dans les notifications d'isolement / bannissement / blocage
for t in ("Allez sur secure-login.example.se pour débloquer", "support.exemple.pl, exemple.uk, exemple.tech, exemple.us",
          "voir https://x.example.com/a et www.exemple.fr", "écrivez à pirate@exemple.org ou au 06 12 34 56 78"):
    r = IA.raison_ia(t)
    verifier(f"IA-6 raison filtrée : {t[:40]}…", r.startswith(IA.MENTION_IA) and not re.search(
        r"example\.se|exemple\.(pl|uk|tech|us|fr)|https?://|@|06 12", r), r)
verifier("IA-6 texte technique conservé", "0.4.0" in IA.raison_ia("rançongiciel, version 0.4.0, 3.5 Mo"))
src = open(os.path.join(os.path.dirname(ICI), "agent", "ianpf_ia.py"), encoding="utf-8").read()
verifier("IA-6 filtre appliqué dans effet_isoler, effet_bannir, effet_bloquer_domaine et decider",
         src.count("raison = raison_ia(raison)") == 3 and src.count("raison=raison_ia(p[\"detail\"])") == 2)
# IA-9 : IPv6 globale d'un poste pseudonymisée, sel du jour
corresp = {}
t = IA.nettoyer("poste 2001:db8:12:34::5 et 2a01:e0a:1:2:3:4:5:6 et fd00::1", corresp)
verifier("IA-9 aucune IPv6 en clair vers le service d'IA", not re.search(r"2001:db8|2a01:e0a|fd00::1", t), t)
verifier("IA-9 sel dérivé du jour (différent du sel maître)", IA.sel() != open(IA.SEL).read().strip().encode())
# IA-11 : plafond quotidien d'un service payant
verifier("IA-11 service en ligne : 30 appels par jour par défaut", IA.budget_jour(True) == 30, IA.budget_jour(True))
verifier("IA-11 IA locale : 200", IA.budget_jour(False) == 200)
verifier("IA-11 réponse plafonnée à 2000 jetons", '"max_tokens": 4000' not in src)

print(f"\nBilan : {OK[0]} réussis, {OK[1]} échoués.")
sys.exit(1 if OK[1] else 0)
