#Requires -Version 5.1
# IA-N Pare-feu — essai hors ligne sans élévation, service, certificat, Defender ni réseau.
# powershell.exe -NoProfile -File banc\essai-installation-agent.ps1
# Licence GPL-3.0-or-later.
[CmdletBinding()]
param([string]$Dossier = [IO.Path]::GetTempPath())
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$src = (Resolve-Path (Join-Path $PSScriptRoot '..\postes\agent-windows\installateur')).Path
$base = (Resolve-Path -LiteralPath $Dossier).Path
$essai = Join-Path $base ('ian-test-' + [guid]::NewGuid())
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

function Fonctions-Testees([string]$chemin) {
    # Ne charger QUE les fonctions du script. Jamais le code d'installation.
    $erreurs = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($chemin, [ref]$null, [ref]$erreurs)
    if ($erreurs) { throw $erreurs[0].Message }
    $methodes = $ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst]}, $false)
    return [scriptblock]::Create(($methodes.Extent.Text -join [Environment]::NewLine))
}

function Preparer-PaquetSimule {
    # Doubles de test limités à cet appel. Le vrai compilateur est utilisé.
    function Get-ChildItem($Path, $LiteralPath, [switch]$File, [switch]$CodeSigningCert) {
        if ($CodeSigningCert) { return $certificatTest }
        Microsoft.PowerShell.Management\Get-ChildItem -LiteralPath $LiteralPath -File:$File
    }
    function Set-AuthenticodeSignature($LiteralPath, $Certificate, $HashAlgorithm) {
        if ($Certificate -ne $certificatTest -or $HashAlgorithm -ne 'SHA256' -or
            -not $LiteralPath.StartsWith($essai + '\')) { throw 'Signature de test inattendue.' }
    }
    function Get-AuthenticodeSignature($LiteralPath) {
        return [pscustomobject]@{ Status='Valid'; SignerCertificate=$certificatTest }
    }
    & (Join-Path $src 'signer-agent.ps1') -Destination $construction -Sha256Editeur $Sha256Editeur
}

function Verifier-PaquetSimule {
    function Get-AuthenticodeSignature($LiteralPath) {
        return [pscustomobject]@{ Status='Valid'; SignerCertificate=$certificatTest }
    }
    Refus 'Certificat différent malgré une signature déclarée valide' { Verifier-Signature $exe ('0' * 64) } 'Éditeur inattendu'
    Copier-Paquet $paquet $preparation
    Exiger 'Paquet accepté, ressources et désinstallateur vérifiés sur la copie' (Paquet-Identique $preparation $paquet)
    $notice = Join-Path $paquet 'LICENCE.txt'
    [IO.File]::AppendAllText($notice, 'test')
    Exiger 'Une modification du partage ne change pas la copie' (-not (Paquet-Identique $preparation $paquet))
    Refus 'Ressource altérée' { Copier-Paquet $paquet (Join-Path $essai 'non-conforme') } 'Empreinte SHA-256'
    [IO.File]::AppendAllText($exe, 'test')
    Refus 'EXE altéré malgré une signature déclarée valide' { Copier-Paquet $paquet (Join-Path $essai 'modifie') } 'Empreinte SHA-256'
    Verifier-Empreinte (Join-Path $preparation 'IA-N-Agent.exe') $Sha256Agent
}

function Verifier-Autorisations {
    # Descripteur en mémoire uniquement, aucune ACL du poste changée.
    $aclTest = [Security.AccessControl.DirectorySecurity]::new()
    $aclTest.SetSecurityDescriptorSddlForm('O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)')
    function Get-Acl($LiteralPath) { return $aclTest }
    Verifier-DroitsProgramme $preparation
    Exiger 'Lecture seule accordée aux utilisateurs' $true
    $aclTest.SetSecurityDescriptorSddlForm('O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FW;;;BU)')
    Refus 'Écriture ordinaire sur un futur programme SYSTEM' { Verifier-DroitsProgramme $preparation } 'Droits en écriture'
    $aclTest.SetSecurityDescriptorSddlForm('O:BUD:P(A;;FA;;;SY)(A;;FA;;;BA)')
    Refus 'Propriétaire non administrateur' { Verifier-DroitsProgramme $preparation } 'Propriétaire'
}

function Verifier-TransactionSimulee {
    # Aucune commande de gestion réelle du service ni exécution de l'agent.
    $parent = Join-Path $essai 'Programme'
    $destination = Join-Path $parent 'Agent'
    $script:scenario = @{ actif=$false; cree=$false; supprimé=$false; demarrages=0; etat='absent' }
    function Get-Service($Name, $ErrorAction) {
        if ($scenario.etat -ne 'absent') { return [pscustomobject]@{ Status=$scenario.etat } }
    }
    function Get-ItemProperty($chemin) {
        return [pscustomobject]@{ ImagePath=('"' + (Join-Path $destination 'IA-N-Agent.exe') + '"') }
    }
    function New-Service($Name, $BinaryPathName, $DisplayName, $StartupType) { $scenario.cree = $true }
    function Supprimer-ServiceCree { $scenario.supprimé = $true }
    function Configurer-Reprise {}
    function Start-Service($Name) { $scenario.demarrages++; $scenario.actif = $true }
    function Stop-Service($Name) { $scenario.actif = $false }
    function Appairer-Poste { throw 'Échec simulé.' }
    [void][IO.Directory]::CreateDirectory($parent)
    $Code = $null
    Refus 'Échec initial simulé' { Deployer-Service $preparation $true } 'Échec simulé'
    Exiger 'Service retiré et paquet remis en préparation' ($scenario.cree -and $scenario.supprimé -and
        (Test-Path -LiteralPath $preparation) -and -not (Test-Path -LiteralPath $destination))
    Deployer-Service $preparation $false
    $scenario.etat = 'Running'
    Copy-Item -LiteralPath $destination -Destination $preparation -Recurse
    Deployer-Service $preparation $false
    Exiger 'Relance idempotente sans arrêt du service' ($scenario.actif -and $scenario.demarrages -eq 1)
    [IO.File]::AppendAllText((Join-Path $preparation 'LICENCE.txt'), 'nouvelle version')
    Refus 'Échec de mise à jour simulé' { Deployer-Service $preparation $true } 'Échec simulé'
    Exiger 'Version précédente redémarrée après échec' ($scenario.actif -and $scenario.demarrages -eq 2 -and
        -not (Paquet-Identique $preparation $destination))
    [IO.File]::WriteAllText((Join-Path $destination 'externe.txt'), 'à conserver')
    Refus 'Fichier étranger conservé' { Deployer-Service $preparation $false } 'Fichier étranger'
}

function Verifier-Interfaces {
    # Minuscule témoin local. Ne lit que son entrée standard et ses arguments.
    # Aucune configuration Windows, aucun appel à un pare-feu, même simulé.
    $temoin = Join-Path $essai 'temoin.cs'
    $programme = Join-Path $essai 'temoin.exe'
    $csc = Join-Path $env:SystemRoot 'Microsoft.NET\Framework\v4.0.30319\csc.exe'
    [IO.File]::WriteAllText($temoin, @"
using System;
public class Temoin {
    public static int Main(string[] a) {
        if (a.Length == 2 && a[0] == "--nettoyer" && a[1] == "--purger") return 0;
        if (a.Length != 7 || a[0] != "--appairer" || a[1] != "192.168.10.1" ||
            a[2] != "--code-stdin" || a[3] != "--port" || a[4] != "8444" ||
            a[5] != "--empreinte" || a[6] != new string('a',64)) return 1;
        return Console.IsInputRedirected && Console.ReadLine() == "TEST-TEST-TEST-TEST" ? 0 : 1;
    }
}
"@)
    & $csc /nologo "/out:$programme" $temoin
    if ($LASTEXITCODE -ne 0) { throw 'Compilation du témoin impossible.' }
    $Box = '192.168.10.1'
    $Port = 8444
    $Empreinte = 'a' * 64
    $Langue = $Nom = ''
    $secret = ConvertTo-SecureString 'TEST-TEST-TEST-TEST' -AsPlainText -Force
    try { Appairer-Poste $programme $secret }
    finally { $secret.Dispose() }
    Exiger 'Code fictif en entrée standard, absent des arguments' ($LASTEXITCODE -eq 0)

    . (Fonctions-Testees $desinstallation)
    $parent = Join-Path $essai 'retrait'
    $destination = Join-Path $parent 'Agent'
    $langues = Join-Path $destination 'langues'
    $agent = Join-Path $destination 'IA-N-Agent.exe'
    [void][IO.Directory]::CreateDirectory($langues)
    [IO.File]::Copy($programme, $agent)
    [IO.File]::Copy($desinstallation, (Join-Path $destination 'desinstaller-agent.ps1'))
    [IO.File]::WriteAllText((Join-Path $langues 'fr.txt'), 'test')
    $etranger = Join-Path $destination 'a-conserver.txt'
    [IO.File]::WriteAllText($etranger, 'test')
    $etatService = @{ retire=$false; arrete=$false }
    function Get-Service($Name, $ErrorAction) { return [pscustomobject]@{ Status='Running' } }
    function Get-ItemProperty($chemin) { return [pscustomobject]@{ ImagePath=('"' + $agent + '"') } }
    function Stop-Service($Name) { $etatService.arrete = $true }
    function Supprimer-ServiceAgent { $etatService.retire = $true }
    $Purger = $false
    Refus 'Le témoin refuse le nettoyage sans purge' { Retirer-Installation } 'Nettoyage incomplet'
    Exiger 'Après erreur, réessai possible' (-not $etatService.retire -and (Test-Path -LiteralPath $agent))
    $Purger = $true
    Retirer-Installation
    Exiger 'Retrait simulé, purge explicite et conservation des fichiers étrangers' ($etatService.arrete -and
        $etatService.retire -and (Test-Path -LiteralPath $etranger) -and -not (Test-Path -LiteralPath $agent) -and
        -not (Test-Path -LiteralPath $langues))
}

try {
    [void][IO.Directory]::CreateDirectory($essai)
    $construction = Join-Path $essai 'construction de test'
    $preparation = Join-Path $essai 'installation'
    $paquet = Join-Path $construction 'paquet'
    $exe = Join-Path $paquet 'IA-N-Agent.exe'
    $certificatTest = [pscustomobject]@{ HasPrivateKey=$true; RawData=[byte[]](3,1,4,1,5,9) }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $Sha256Editeur = [BitConverter]::ToString($sha.ComputeHash($certificatTest.RawData)).Replace('-', '') }
    finally { $sha.Dispose() }
    Preparer-PaquetSimule
    $meta = Get-Content -Raw -LiteralPath (Join-Path $construction 'agent-windows-signe.json') | ConvertFrom-Json
    $Sha256Agent = $meta.agent
    $installation = Join-Path $paquet 'installer-agent.ps1'
    . (Fonctions-Testees $installation)
    Exiger 'Manifeste créé en dernier avec le SHA-256 du script' ($meta.installateur -eq (Get-FileHash -LiteralPath $installation).Hash)
    Exiger 'Empreinte de certificat dans le manifeste' ($meta.editeur -eq $Sha256Editeur)
    $desinstallation = Join-Path $paquet 'desinstaller-agent.ps1'
    $erreurs = $null
    $null = [Management.Automation.Language.Parser]::ParseFile($desinstallation, [ref]$null, [ref]$erreurs)
    Exiger 'Désinstalleur analysé et lié à la version installée' (-not $erreurs -and
        [IO.File]::ReadAllText($desinstallation).Contains($Sha256Agent))
    Refus 'Authenticode réel, EXE non signé' { Verifier-Signature $exe $Sha256Editeur } 'Signature Authenticode'
    Refus 'Authenticode réel, script non signé' { Verifier-Signature $installation $Sha256Editeur } 'Signature Authenticode'
    Verifier-PaquetSimule
    Verifier-Autorisations
    Verifier-TransactionSimulee
    Verifier-Interfaces
    Write-Host "$script:succes contrôles réussis, aucune installation."
} finally {
    # Dossier GUID unique créé par le test, sans service ni données du poste.
    if ([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($essai)) -eq $base.TrimEnd('\') -and
        [IO.Path]::GetFileName($essai) -match '^ian-test-[0-9a-f-]{36}$' -and [IO.Directory]::Exists($essai)) {
        [IO.Directory]::Delete($essai, $true)
    }
}
