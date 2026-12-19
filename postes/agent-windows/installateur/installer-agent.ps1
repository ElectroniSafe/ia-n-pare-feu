<#
.SYNOPSIS
  IA-N Agent pour postes Windows - installation (sans MSI), appairage avec le pare-feu IA-N, service Windows.

.DESCRIPTION
  1. vérifie les droits administrateur et la présence de .NET Framework 4.8 ;
  2. copie IA-N-Agent.exe dans un dossier réservé aux administrateurs, puis vérifie CETTE copie (seule exécutée
     ensuite) : signature Authenticode valide d'un éditeur connu, ou SHA-256 exact donné par le pare-feu IA-N
     (-Sha256Agent, affiché dans la page « Postes Windows ») ; sinon refus (revue de sécurité n° 2) ;
  3. copie les fichiers dans « Program Files\IA-N\Agent » (ancienne version gardée en .bak_<date>) ;
  4. appaire le poste avec le pare-feu IA-N (code affiché dans l'interface du pare-feu IA-N, page « Postes Windows ») ;
  5. crée le service « IANAgent » (compte Système local, démarrage automatique, relance sur échec)
     et le démarre.
  Pendant les 7 premiers jours (réglable dans le pare-feu IA-N), l'agent OBSERVE seulement : rien n'est bloqué.

.PARAMETER Box      Adresse IPv4 du pare-feu IA-N (ex. 192.168.1.2).
.PARAMETER Code     Code d'appairage (ex. K7QF-ABCD-EFGH-JKLM). -Box et -Code sont exigés pour un poste pas encore
                    appairé. Poste DÉJÀ appairé : le script fait une simple mise à jour et garde l'appairage (le
                    relancer à chaque démarrage par GPO/Intune ne crée pas de doublon dans le pare-feu IA-N).
.PARAMETER Reappairer  Force un nouvel appairage d'un poste déjà appairé (retirer d'abord l'ancien poste dans le pare-feu IA-N,
                    sinon il reste « muet » et le PC est isolé au bout du délai).
.PARAMETER Empreinte  Empreinte SHA-256 du certificat du pare-feu IA-N (facultative : sans elle, le pare-feu IA-N prouve
                    qu'elle connaît le code avant que l'agent ne l'envoie).
.PARAMETER Sha256Agent  SHA-256 de IA-N-Agent.exe affiché par le pare-feu IA-N (page « Postes Windows »). Exigé tant que
                    l'agent n'est pas signé par un certificat d'éditeur connu.
.PARAMETER Nom      Nom du poste affiché dans le pare-feu IA-N (facultatif ; sinon identifiant tiré au hasard).
.PARAMETER Source   Dossier contenant IA-N-Agent.exe et langues\ (défaut : dossier du script\..\sortie).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\installer-agent.ps1 -Box 192.168.1.2 -Code K7QF-ABCD-EFGH-JKLM

.NOTES
  IA-N Pare-feu - Licence : GPL-3.0-or-later. Windows PowerShell 5.1 (Windows 10/11, Server 2016+).
  Fichier en UTF-8 avec BOM : prêt à être signé (Set-AuthenticodeSignature).
#>
[CmdletBinding()]
param(
    [ValidatePattern('^\d{1,3}(\.\d{1,3}){3}$')][string]$Box = '',
    [ValidatePattern('^[A-Za-z0-9]{4}(-?[A-Za-z0-9]{4}){3}$')][string]$Code = '',
    [switch]$Reappairer,
    [ValidatePattern('^([0-9A-Fa-f]{2}:?){31}[0-9A-Fa-f]{2}$')][string]$Empreinte = '',
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$')][string]$Nom = '',
    [ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$Sha256Agent = '',
    [ValidateRange(1024, 65535)][int]$Port = 8444,
    [ValidatePattern('^[a-z]{2}$')][string]$Langue = '',
    [string]$Source = ''
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$SERVICE = 'IANAgent'
$DEST = Join-Path $env:ProgramFiles 'IA-N\Agent'
if ($Source -eq '') { $Source = Join-Path (Split-Path -Parent $PSCommandPath) '..\sortie' }

function Dire([string]$t, [string]$c = 'Gray') { Write-Host $t -ForegroundColor $c }

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Dire 'Refusé : lancer PowerShell « en tant qu''administrateur ».' 'Red'; exit 2
}
$net = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue
if ($null -eq $net -or $net.Release -lt 528040) {
    Dire 'Refusé : .NET Framework 4.8 absent (Windows Update l''installe sur Windows 10 1903+ et Server 2016+).' 'Red'; exit 2
}
$exeSource = Join-Path $Source 'IA-N-Agent.exe'
if (-not (Test-Path -LiteralPath $exeSource)) { Dire "Refusé : $exeSource introuvable." 'Red'; exit 2 }
# revue de sécurité n° 2 (16/12/2026) : le dossier source (partage de déploiement, clé USB) peut être modifiable par d'autres
# comptes. Tout est d'abord COPIÉ dans un dossier réservé aux administrateurs (Program Files hérite : écriture
# administrateurs et SYSTEM seuls) ; seule cette copie est vérifiée, exécutée et installée (plus de décalage entre la
# vérification et l'usage). Empreintes des certificats d'éditeur acceptés : vide tant qu'ElectroniSafe n'en a pas.
$EDITEURS = @()
$PREP = Join-Path $env:ProgramFiles 'IA-N\installation-en-cours'
if (Test-Path -LiteralPath $PREP) { Remove-Item -LiteralPath $PREP -Recurse -Force }
New-Item -ItemType Directory -Path (Join-Path $PREP 'langues') -Force | Out-Null
Copy-Item -LiteralPath $exeSource -Destination $PREP -Force
Copy-Item -Path (Join-Path $Source 'langues\*.txt') -Destination (Join-Path $PREP 'langues') -Force
if (Test-Path -LiteralPath (Join-Path $Source 'LICENCE.txt')) { Copy-Item -LiteralPath (Join-Path $Source 'LICENCE.txt') -Destination $PREP -Force }
$Source = $PREP
$exe = Join-Path $PREP 'IA-N-Agent.exe'
$hash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
$sig = Get-AuthenticodeSignature -LiteralPath $exe
$editeurConnu = ($sig.Status -eq 'Valid') -and ($EDITEURS -contains $sig.SignerCertificate.Thumbprint)
$hashDonne = ($Sha256Agent -ne '') -and ($hash -eq $Sha256Agent.ToUpperInvariant())
if ($sig.Status -ne 'Valid' -and $sig.Status -ne 'NotSigned') {
    Dire "Refusé : signature de IA-N-Agent.exe invalide ($($sig.Status))." 'Red'; exit 2
}
if ($Sha256Agent -ne '' -and -not $hashDonne) {
    Dire "Refusé : IA-N-Agent.exe n'est pas celui attendu par le pare-feu IA-N (SHA-256 $hash)." 'Red'; exit 2
}
if (-not $editeurConnu -and -not $hashDonne) {
    Dire 'Refusé : IA-N-Agent.exe n''est pas signé par l''éditeur. Relancer avec -Sha256Agent <valeur affichée par le pare-feu IA-N, page « Postes Windows »>.' 'Red'; exit 2
}

# ------------------------------------------------------------------ déjà appairé ? (mise à jour sans doublon)
# Essai VM 07/12/2026 : relancer le script sur un poste appairé créait un 2e poste dans le pare-feu IA-N ; l'ancien,
# devenu muet alors que le PC reste branché, faisait ISOLER le PC au bout du délai.
$donnees = Join-Path $env:ProgramData 'IA-N\Agent'
# audit VPN-2 : le dossier de données est créé FERMÉ (SYSTEM et Administrateurs seuls, héritage coupé) s'il n'existe pas ;
# s'il existe déjà (un utilisateur standard peut le créer à l'avance et en rester propriétaire), il est CONTRÔLÉ :
# propriétaire, liste d'accès, liens, fichiers. Dossier douteux = installation refusée, jamais « déjà appairé ».
& $exe --preparer-dossier
if ($LASTEXITCODE -ne 0) {
    Dire "Refusé : le dossier $donnees n'est pas sûr (créé ou modifié par un autre compte ?). Un administrateur doit le supprimer, puis relancer l'installation." 'Red'; exit 2
}
$dejaAppaire = (Test-Path -LiteralPath (Join-Path $donnees 'config.json')) -and (Test-Path -LiteralPath (Join-Path $donnees 'jeton.bin'))
if ((-not $dejaAppaire -or $Reappairer) -and ($Box -eq '' -or $Code -eq '')) {
    Dire 'Refusé : -Box et -Code sont exigés pour appairer ce poste.' 'Red'; exit 2
}

# ------------------------------------------------------------------ copie (ancienne version gardée)
$existe = Get-Service -Name $SERVICE -ErrorAction SilentlyContinue
$installe = Join-Path $DEST 'IA-N-Agent.exe'
if ($existe -and $dejaAppaire -and -not $Reappairer -and (Test-Path -LiteralPath $installe) -and
    (Get-FileHash -LiteralPath $installe).Hash -eq (Get-FileHash -LiteralPath $exe).Hash) {
    # déjà à jour (script relancé à chaque démarrage par GPO/Intune) : rien à faire, pas d'arrêt du service
    if ($existe.Status -ne 'Running') { Start-Service -Name $SERVICE }
    Dire 'IA-N Agent déjà installé, à jour et appairé : rien à faire.' 'Green'; exit 0
}
if ($existe) {
    if ($existe.Status -ne 'Stopped') { Stop-Service -Name $SERVICE -Force }   # annonce « arrêt du service » au pare-feu IA-N : mise à jour rapide
}
if (Test-Path -LiteralPath $DEST) {
    $ts = Get-Date -Format 'yyyyMMdd_HHmmss'
    Copy-Item -LiteralPath $DEST -Destination "$DEST.bak_$ts" -Recurse
}
New-Item -ItemType Directory -Path (Join-Path $DEST 'langues') -Force | Out-Null
Copy-Item -LiteralPath $exe -Destination $DEST -Force
Copy-Item -Path (Join-Path $Source 'langues\*.txt') -Destination (Join-Path $DEST 'langues') -Force
if (Test-Path -LiteralPath (Join-Path $Source 'LICENCE.txt')) { Copy-Item -LiteralPath (Join-Path $Source 'LICENCE.txt') -Destination $DEST -Force }
# Program Files hérite déjà des droits « lecture seule » pour les utilisateurs : rien à changer.

# ------------------------------------------------------------------ appairage
$agent = Join-Path $DEST 'IA-N-Agent.exe'
if ($dejaAppaire -and -not $Reappairer) {
    Dire 'Poste déjà appairé : mise à jour du programme, appairage conservé.' 'Gray'
} else {
    $argsA = @('--appairer', $Box, $Code, '--port', "$Port")
    if ($Empreinte -ne '') { $argsA += @('--empreinte', $Empreinte) }
    if ($Nom -ne '') { $argsA += @('--nom', $Nom) }
    if ($Langue -ne '') { $argsA += @('--langue', $Langue) }
    & $agent @argsA
    if ($LASTEXITCODE -ne 0) { Dire 'Appairage refusé : vérifier le code (valable ?), l''adresse du pare-feu IA-N et le port 8444.' 'Red'; exit 1 }
}

# ------------------------------------------------------------------ service
if (-not $existe) {
    New-Service -Name $SERVICE -BinaryPathName "`"$agent`"" -DisplayName 'IA-N Agent' -StartupType Automatic `
        -Description 'IA-N Pare-feu : pilote Defender, isole les postes voisins, fichiers pièges, signe de vie vers le pare-feu (GPL-3.0).' | Out-Null
}
& "$env:SystemRoot\System32\sc.exe" failure $SERVICE reset= 86400 actions= restart/5000/restart/5000/restart/60000 | Out-Null
& "$env:SystemRoot\System32\sc.exe" failureflag $SERVICE 1 | Out-Null
Start-Service -Name $SERVICE
Remove-Item -LiteralPath $PREP -Recurse -Force -ErrorAction SilentlyContinue
if ($dejaAppaire -and -not $Reappairer) { Dire 'IA-N Agent mis à jour et redémarré (réglages et apprentissage inchangés).' 'Green' }
else { Dire 'IA-N Agent installé et démarré. Apprentissage : rien n''est bloqué pendant les premiers jours ; suivre le poste dans le pare-feu IA-N (Postes Windows).' 'Green' }
exit 0
