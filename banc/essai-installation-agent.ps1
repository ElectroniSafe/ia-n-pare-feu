#Requires -Version 5.1
# IA-N Pare-feu — essai hors ligne de l'installation de l'agent Windows : liste du paquet, fichiers modifiés ou en trop.
# Sans élévation, service, certificat, Defender, pare-feu ni réseau : seules les FONCTIONS de installer-agent.ps1 sont
# chargées (jamais le code d'installation), sur une copie du paquet dans un dossier temporaire.
# powershell.exe -NoProfile -ExecutionPolicy Bypass -File banc\essai-installation-agent.ps1
# Licence GPL-3.0-or-later.
[CmdletBinding()]
param([string]$Dossier = [IO.Path]::GetTempPath())
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$sortie = (Resolve-Path (Join-Path $PSScriptRoot '..\postes\agent-windows\sortie')).Path
$installateur = Join-Path $sortie 'installer-agent.ps1'
$essai = Join-Path (Resolve-Path -LiteralPath $Dossier).Path ('ian-essai-' + [guid]::NewGuid())
$script:succes = 0

function Exiger([string]$libelle, [bool]$condition) {
    if (-not $condition) { throw "ÉCHEC $libelle" }
    $script:succes++
    Write-Host "OK $libelle"
}

function Refus([string]$libelle, [scriptblock]$action, [string]$message) {
    try { & $action } catch {
        if ($_.Exception.Message -notmatch $message) { throw }
        Exiger $libelle $true
        return
    }
    throw "ÉCHEC pas de refus ($libelle)"
}

function Hash([string]$chemin) { (Get-FileHash -LiteralPath $chemin -Algorithm SHA256).Hash }

# Fonctions et liste des noms permis du script livré, sans exécuter le reste.
$erreurs = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($installateur, [ref]$null, [ref]$erreurs)
if ($erreurs) { throw $erreurs[0].Message }
$fonctions = $ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $false)
. ([scriptblock]::Create(($fonctions.Extent.Text -join [Environment]::NewLine)))
$noms = $ast.FindAll({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$NOMS' }, $false)
Exiger 'liste des noms permis présente dans le script' (@($noms).Count -eq 1)
$NOMS = (Invoke-Expression $noms[0].Right.Extent.Text)

$Sha256Editeur = ''
$Sha256Liste = Hash (Join-Path $sortie 'paquet.sha256')
try {
    $paquetEssai = Join-Path $essai 'paquet'
    [void][IO.Directory]::CreateDirectory($essai)
    Copy-Item -LiteralPath $sortie -Destination $paquetEssai -Recurse

    $paquet = Lire-Liste $paquetEssai
    Exiger 'liste acceptée (SHA-256 donné par la console)' ($paquet.Fichiers.Count -ge 6)
    Exiger 'le script lancé est celui de la liste' ((Hash $installateur) -eq $paquet.Fichiers['installer-agent.ps1'])
    Verifier-Source $paquetEssai $paquet.Fichiers
    Exiger 'paquet complet sans fichier en trop' $true

    $prep = Join-Path $essai 'preparation'
    Copier-Paquet $paquetEssai $prep $paquet
    Exiger 'chaque fichier copié et vérifié sur la copie, sans certificat' ((Hash (Join-Path $prep 'IA-N-Agent.exe')) -eq $paquet.Fichiers['IA-N-Agent.exe'])
    Exiger 'script d''installation non installé, liste installée' (-not (Test-Path (Join-Path $prep 'installer-agent.ps1')) -and
        (Test-Path (Join-Path $prep 'paquet.sha256')))

    $Sha256Liste = '0' * 64
    Refus 'liste différente de celle de la version du pare-feu' { Lire-Liste $paquetEssai } 'Liste du paquet différente'
    $Sha256Liste = Hash (Join-Path $sortie 'paquet.sha256')

    $liste = Join-Path $paquetEssai 'paquet.sha256'
    $octets = [IO.File]::ReadAllBytes($liste)
    [IO.File]::WriteAllText($liste, [Text.Encoding]::ASCII.GetString($octets).Replace("`n", "`r`n"))
    $Sha256Liste = Hash $liste
    Refus 'liste en CRLF refusée même avec le bon SHA-256' { Lire-Liste $paquetEssai } 'mal formée'
    [IO.File]::WriteAllBytes($liste, $octets)
    $Sha256Liste = Hash $liste

    [IO.File]::WriteAllText((Join-Path $paquetEssai 'outil.exe'), 'en trop')
    Refus 'fichier en trop dans le paquet' { Verifier-Source $paquetEssai $paquet.Fichiers } 'Fichier en trop'
    [IO.File]::Delete((Join-Path $paquetEssai 'outil.exe'))
    [IO.File]::WriteAllText((Join-Path $paquetEssai 'langues\xx.txt'), 'en trop')
    Refus 'langue en trop dans le paquet' { Verifier-Source $paquetEssai $paquet.Fichiers } 'Fichier en trop'
    [IO.File]::Delete((Join-Path $paquetEssai 'langues\xx.txt'))
    [void][IO.Directory]::CreateDirectory((Join-Path $paquetEssai 'outils'))
    Refus 'dossier en trop dans le paquet' { Verifier-Source $paquetEssai $paquet.Fichiers } 'Dossier en trop'
    [IO.Directory]::Delete((Join-Path $paquetEssai 'outils'))

    foreach ($nom in 'IA-N-Agent.exe', 'desinstaller-agent.ps1', 'langues\fr.txt', 'LICENCE.txt') {
        $f = Join-Path $paquetEssai $nom
        $avant = [IO.File]::ReadAllBytes($f)
        [IO.File]::AppendAllText($f, ' ')
        $prep2 = Join-Path $essai ('prep-' + [guid]::NewGuid())
        Refus "fichier modifié refusé ($nom)" { Copier-Paquet $paquetEssai $prep2 $paquet } 'Empreinte SHA-256 inattendue'
        [IO.File]::WriteAllBytes($f, $avant)
    }

    $Sha256Editeur = 'A' * 64
    $prep3 = Join-Path $essai 'prep-editeur'
    Refus 'éditeur exigé (-Sha256Editeur) mais agent non signé : refus' { Copier-Paquet $paquetEssai $prep3 $paquet } 'Signature Authenticode absente'
    $Sha256Editeur = ''

    $texte = [IO.File]::ReadAllText($installateur)
    Exiger 'aucune stratégie d''exécution changée par le script' ($texte -notmatch 'Set-ExecutionPolicy')
    Exiger 'aucune exclusion Defender posée par le script' ($texte -notmatch 'Add-MpPreference|Set-MpPreference')
} finally {
    if (Test-Path -LiteralPath $essai) { Remove-Item -LiteralPath $essai -Recurse -Force }
}
Write-Host "== essai-installation-agent : $script:succes contrôles réussis"
