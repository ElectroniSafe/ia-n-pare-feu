#!/usr/bin/env python3
# IA-N Pare-feu — essai HORS LIGNE (porte) de la revue de sécurité n° 2 (16/12/2026) : l'installation de l'agent Windows
# n'exécute JAMAIS un IA-N-Agent.exe non authentifié.
#   - etc/agent-windows.sha256 = SHA-256 EXACT de postes/agent-windows/sortie/IA-N-Agent.exe (tenu à jour : sinon la
#     commande affichée par la box serait refusée chez le client) ;
#   - la page « Postes Windows » ajoute « -Sha256Agent <valeur> » à la commande ;
#   - installer-agent.ps1 copie d'abord dans un dossier réservé aux administrateurs, vérifie CETTE copie (signature
#     d'un éditeur connu ou SHA-256 donné), refuse sinon, et n'exécute que la copie.
# Usage : python3 -I banc/essai-agent-windows-integrite.py       Licence : GPL-3.0-or-later
import hashlib, os, re, sys

ICI = os.path.dirname(os.path.abspath(__file__)); RACINE = os.path.dirname(ICI)
OK = [0, 0]


def v(nom, cond, detail=""):
    OK[0 if cond else 1] += 1
    print(("OK    " if cond else "ECHEC ") + nom + ("" if cond else f"  {detail}"))


def lire(rel, enc="utf-8"):
    return open(os.path.join(RACINE, rel), encoding=enc).read()


exe = os.path.join(RACINE, "postes", "agent-windows", "sortie", "IA-N-Agent.exe")
h = hashlib.sha256(open(exe, "rb").read()).hexdigest()
f = lire("etc/agent-windows.sha256").strip()
v("etc/agent-windows.sha256 = SHA-256 de IA-N-Agent.exe livré", f == h, (f, h))
sys.path.insert(0, os.path.join(RACINE, "ui", "modules"))
try:
    import postes
    v("page Postes : sha_agent() lit la valeur livrée", postes.sha_agent() == h, postes.sha_agent())
except ImportError as x:   # fastapi absent : contrôle du texte seulement
    v("page Postes : module lisible (" + str(x) + ")", False)
g = lire("ui/gabarits/postes.html")
v("commande d'installation affichée avec « -Sha256Agent {{ sha_agent }} »",
  "-Empreinte {{ empreinte }}{% if sha_agent %} -Sha256Agent {{ sha_agent }}{% endif %}</code></pre>" in g)
s = lire("postes/agent-windows/installateur/installer-agent.ps1", "utf-8-sig").replace("\r\n", "\n")
i_copie = s.find("Copy-Item -LiteralPath $exeSource -Destination $PREP")
i_sig = s.find("Get-AuthenticodeSignature -LiteralPath $exe")
i_exec = s.find("& $exe --preparer-dossier")
v("copie dans le dossier réservé AVANT la vérification, vérification AVANT toute exécution",
  0 < i_copie < i_sig < i_exec and "$exe = Join-Path $PREP 'IA-N-Agent.exe'" in s[i_copie:i_sig], (i_copie, i_sig, i_exec))
v("dossier réservé dans Program Files (écriture administrateurs seuls), vidé avant usage",
  "$PREP = Join-Path $env:ProgramFiles 'IA-N\\installation-en-cours'" in s
  and "if (Test-Path -LiteralPath $PREP) { Remove-Item -LiteralPath $PREP -Recurse -Force }" in s)
v("le fichier SOURCE n'est jamais exécuté ni installé (seulement copié)",
  not re.search(r"&\s*\$exeSource", s) and s.count("$exeSource") == 4 and "Copy-Item -LiteralPath $exe -Destination $DEST" in s)
v("non signé SANS -Sha256Agent : REFUS (plus d'avertissement simple)",
  "if (-not $editeurConnu -and -not $hashDonne) {" in s and "'Yellow'" not in s[i_sig:i_exec])
v("SHA-256 donné mais différent : REFUS", "if ($Sha256Agent -ne '' -and -not $hashDonne) {" in s)
v("signature valide : éditeur contrôlé par l'empreinte du certificat (liste EDITEURS)",
  "$editeurConnu = ($sig.Status -eq 'Valid') -and ($EDITEURS -contains $sig.SignerCertificate.Thumbprint)" in s)
v("signature présente mais invalide : REFUS", "if ($sig.Status -ne 'Valid' -and $sig.Status -ne 'NotSigned') {" in s)
v("paramètre -Sha256Agent borné à 64 caractères hexadécimaux", "[ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$Sha256Agent" in s)
print(f"== essai-agent-windows-integrite : {OK[0]} OK, {OK[1]} échec(s)")
sys.exit(1 if OK[1] else 0)
