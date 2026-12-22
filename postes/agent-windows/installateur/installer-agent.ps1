#Requires -Version 5.1
<#
.SYNOPSIS
  IA-N Agent, installation ou mise à jour du paquet signé. Licence GPL-3.0-or-later.
.DESCRIPTION
  La page Postes Windows du pare-feu donne la ligne à coller dans PowerShell
  administrateur depuis le dossier du paquet. Elle vérifie une copie du script
  AVANT de l'exécuter. Ne jamais lancer un script provenant d'un partage inconnu.
  -Sha256Editeur désigne le SHA-256 du certificat de signature (DER).
  -Sha256Agent désigne l'exécutable signé, -Empreinte le certificat TLS du pare-feu.
  L'appairage demande le code masqué ou accepte un SecureString fourni par un coffre.
  La mise à jour garde l'appairage sauf demande explicite (-Reappairer).
  Pour retirer l'agent, retirer le poste du pare-feu puis exécuter la copie installée
  de desinstaller-agent.ps1 avec -PosteRetireDeLaBox et éventuellement -Purger.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('\A[0-9A-Fa-f]{64}\z')][string]$Sha256Agent,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9A-Fa-f]{64}\z')][string]$Sha256Editeur,
    [ValidatePattern('\A[0-9]{1,3}(\.[0-9]{1,3}){3}\z')][string]$Box,
    [ValidatePattern('\A[0-9A-Fa-f]{64}\z')][string]$Empreinte,
    [SecureString]$Code,
    [switch]$Reappairer,
    [ValidatePattern('\A[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}\z')][string]$Nom,
    [ValidateRange(1024, 65535)][int]$Port = 8444,
    [ValidatePattern('\A[a-z]{2}\z')][string]$Langue,
    [string]$Source = $PSScriptRoot
)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

function Verifier-Signature([string]$chemin, [string]$editeur) {
    $preuve = Get-AuthenticodeSignature -LiteralPath $chemin
    if ($preuve.Status -ne 'Valid' -or -not $preuve.SignerCertificate) {
        throw "Signature Authenticode absente ou invalide ($chemin)."
    }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $empreinteDer = [BitConverter]::ToString($sha.ComputeHash($preuve.SignerCertificate.RawData)).Replace('-', '') }
    finally { $sha.Dispose() }
    if ($empreinteDer -ne $editeur) { throw "Éditeur inattendu ($chemin)." }
}

function Verifier-Empreinte([string]$chemin, [string]$attendue) {
    if ((Get-FileHash -LiteralPath $chemin -Algorithm SHA256).Hash -ne $attendue) {
        throw "Empreinte SHA-256 inattendue ($chemin)."
    }
}

function Verifier-DroitsProgramme([string]$chemin) {
    # Ne pas se fier au seul libellé Program Files. Une ancienne installation
    # a pu laisser un répertoire modifiable par un utilisateur ordinaire.
    if ([IO.File]::GetAttributes($chemin) -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Lien inattendu dans le programme.'
    }
    $acl = Get-Acl -LiteralPath $chemin
    # SYSTEM, Administrateurs et TrustedInstaller (hérité de Program Files).
    $permis = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $descripteur = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
    if ($null -eq $descripteur.DiscretionaryAcl) { throw 'Liste de contrôle des accès absente.' }
    $sid = [Security.Principal.SecurityIdentifier]
    if ($acl.GetOwner($sid).Value -notin $permis) { throw 'Propriétaire du programme inattendu.' }
    $ecriture = [Security.AccessControl.FileSystemRights]'Write,Delete,DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership'
    foreach ($regle in $acl.GetAccessRules($true, $true, $sid)) {
        if ($regle.AccessControlType -eq 'Allow' -and ($regle.FileSystemRights -band $ecriture) -and
            -not ($regle.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and
            $regle.IdentityReference.Value -notin $permis) { throw 'Droits en écriture excessifs sur le programme.' }
    }
}

function Proteger-Copie([string]$chemin) {
    # Certaines stratégies attribuent les nouveaux objets au compte personnel
    # de l'administrateur, y compris pour un processus élevé. Ne toucher qu'aux
    # objets neufs, jamais aux ACL d'une installation déjà présente.
    $acl = Get-Acl -LiteralPath $chemin
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) {
        $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
        Set-Acl -LiteralPath $chemin -AclObject $acl
    }
    Verifier-DroitsProgramme $chemin
}

function Verifier-DossierProgramme([string]$dossier) {
    # Les dossiers de programme sont créés sous Program Files, héritage normal.
    # Refus des liens et des fichiers étrangers avant toute rotation ou suppression.
    foreach ($item in Get-ChildItem -LiteralPath $dossier -Force) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Lien dans le dossier du programme.' }
        if ($item.PSIsContainer -and $item.Name -eq 'langues') {
            foreach ($langueInstallee in Get-ChildItem -LiteralPath $item.FullName -Force) {
                if ($langueInstallee.Attributes -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Directory) -or
                    $langueInstallee.Name -notmatch '\A[a-z]{2}\.txt\z') { throw 'Ressource de langue inattendue.' }
            }
        } elseif ($item.PSIsContainer -or $item.Name -notin 'IA-N-Agent.exe','desinstaller-agent.ps1','LICENCE.txt','COPYING.txt') {
            throw 'Fichier étranger dans le dossier du programme.'
        }
    }
}

function Copier-Paquet([string]$origine, [string]$cible) {
    [void][IO.Directory]::CreateDirectory((Join-Path $cible 'langues'))
    $exe = Join-Path $cible 'IA-N-Agent.exe'
    [IO.File]::Copy((Join-Path $origine 'IA-N-Agent.exe'), $exe)
    Verifier-Empreinte $exe $Sha256Agent
    Verifier-Signature $exe $Sha256Editeur
    # Carte des fichiers construite AVANT la signature du script. N'énumérer ni
    # les chemins ni les empreintes fournis par un partage de déploiement.
    $ressources = ConvertFrom-Json -InputObject '@RESSOURCES@'
    foreach ($fichier in $ressources.PSObject.Properties) {
        if ($fichier.Name -cnotmatch '\A(langues\\[a-z]{2}\.txt|LICENCE\.txt|COPYING\.txt|desinstaller-agent\.ps1)\z') {
            throw 'Nom de ressource interdit.'
        }
        $copie = Join-Path $cible $fichier.Name
        [IO.File]::Copy((Join-Path $origine $fichier.Name), $copie)
        Verifier-Empreinte $copie $fichier.Value
    }
    Verifier-Signature (Join-Path $cible 'desinstaller-agent.ps1') $Sha256Editeur
}

function Appairer-Poste([string]$agent, [SecureString]$secret) {
    $arguments = @('--appairer', $Box, '--code-stdin', '--port', "$Port", '--empreinte', $Empreinte)
    if ($Nom) { $arguments += @('--nom', $Nom) }
    if ($Langue) { $arguments += @('--langue', $Langue) }
    $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secret)
    try {
        $texte = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
        if ($texte -notmatch '\A[A-Za-z0-9]{4}(-?[A-Za-z0-9]{4}){3}\z') { throw "Format du code d'appairage incorrect." }
        $texte | & $agent @arguments
        if ($LASTEXITCODE -ne 0) { throw 'Appairage refusé.' }
    } finally {
        $texte = $null
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)
    }
}

function Configurer-Reprise {
    $sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
    & $sc failure IANAgent reset= 86400 actions= restart/5000/restart/5000/restart/60000 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Échec de la configuration de la reprise du service.' }
    & $sc failureflag IANAgent 1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Échec de la configuration du service.' }
}

function Supprimer-ServiceCree {
    & (Join-Path ([Environment]::SystemDirectory) 'sc.exe') delete IANAgent | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Échec du retrait du service après erreur.' }
}

function Paquet-Identique([string]$reference, [string]$installe) {
    foreach ($fichier in Get-ChildItem -LiteralPath $reference -File -Recurse) {
        $cible = Join-Path $installe $fichier.FullName.Substring($reference.Length + 1)
        if (-not (Test-Path -LiteralPath $cible -PathType Leaf) -or
            (Get-FileHash -LiteralPath $cible).Hash -ne (Get-FileHash -LiteralPath $fichier.FullName).Hash) {
            return $false
        }
    }
    return $true
}

function Deployer-Service([string]$preparation, [bool]$appairage) {
    $ancien = Join-Path $parent ('precedent-' + [guid]::NewGuid())
    $service = Get-Service -Name IANAgent -ErrorAction SilentlyContinue
    $nouveau = $false
    $bascule = $false
    $actif = $service -and $service.Status -eq 'Running'
    $installe = Join-Path $destination 'IA-N-Agent.exe'
    if ($service) {
        $image = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\IANAgent').ImagePath
        if ($image -ne ('"' + $installe + '"')) { throw 'Le service IANAgent existant a un chemin inattendu.' }
    }
    if (Test-Path -LiteralPath $destination) {
        Verifier-DossierProgramme $destination
        if (Test-Path -LiteralPath $installe) {
            $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($installe).FileVersion
            $cible = [Diagnostics.FileVersionInfo]::GetVersionInfo((Join-Path $preparation 'IA-N-Agent.exe')).FileVersion
            if (-not $version -or [version]$version -gt [version]$cible) { throw 'Retour à une version antérieure refusé.' }
            if ($service -and -not $appairage -and (Paquet-Identique $preparation $destination)) {
                if (-not $actif) { Start-Service -Name IANAgent }
                Write-Host 'IA-N Agent déjà à jour et appairé.'
                return
            }
        }
    }
    try {
        if ($service -and $service.Status -ne 'Stopped') { Stop-Service -Name IANAgent }
        if (Test-Path -LiteralPath $destination) { [IO.Directory]::Move($destination, $ancien) }
        [IO.Directory]::Move($preparation, $destination)
        $bascule = $true
        if (-not $service) {
            $null = New-Service -Name IANAgent -BinaryPathName ('"' + $installe + '"') -DisplayName 'IA-N Agent' -StartupType Automatic
            $nouveau = $true
        }
        Configurer-Reprise
        if ($appairage) { Appairer-Poste $installe $Code }
        Start-Service -Name IANAgent
    } catch {
        if ($nouveau) { Supprimer-ServiceCree }
        if ($bascule) { [IO.Directory]::Move($destination, $preparation) }
        if (Test-Path -LiteralPath $ancien) { [IO.Directory]::Move($ancien, $destination) }
        if ($actif) { Start-Service -Name IANAgent }
        throw
    }
    if (Test-Path -LiteralPath $ancien) { [IO.Directory]::Delete($ancien, $true) }
    Write-Host 'IA-N Agent installé et démarré. Vérifier le premier signe de vie dans le pare-feu.'
}

Verifier-Signature $PSCommandPath $Sha256Editeur
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not [Security.Principal.WindowsPrincipal]::new($id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Ouvrir PowerShell en tant qu''administrateur.'
}
if (([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) -or $env:IANPF_AGENT_DOSSIER) {
    throw 'Utiliser PowerShell natif, hors environnement d''essai.'
}
if ((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Release -lt 528040) {
    throw '.NET Framework 4.8 est nécessaire.'
}
if (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -Name DisplayName -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -eq 'IA-N Agent' }) { throw 'Agent géré par MSI. Utiliser le même mode de déploiement.' }

$parent = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'IA-N'
$destination = Join-Path $parent 'Agent'
$donnees = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'IA-N\Agent'
$prep = Join-Path $parent ('installation-' + [guid]::NewGuid())
if (-not (Test-Path -LiteralPath $parent)) {
    [void][IO.Directory]::CreateDirectory($parent)
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FRFX;;;BU)')
    Set-Acl -LiteralPath $parent -AclObject $acl
}
Verifier-DroitsProgramme $parent
if (Test-Path -LiteralPath $destination) { Verifier-DroitsProgramme $destination }
try {
    Copier-Paquet $Source $prep
    Proteger-Copie $prep
    foreach ($item in Get-ChildItem -LiteralPath $prep -Force -Recurse) { Proteger-Copie $item.FullName }
    # Le programme ne s'exécute que depuis la copie vérifiée dans Program Files.
    $exe = Join-Path $prep 'IA-N-Agent.exe'
    & $exe --preparer-dossier
    if ($LASTEXITCODE -ne 0) { throw 'Dossier de données non sûr.' }
    $appairage = $Reappairer -or -not ((Test-Path -LiteralPath (Join-Path $donnees 'config.json')) -and
        (Test-Path -LiteralPath (Join-Path $donnees 'jeton.bin')))
    if ($appairage) {
        if (-not $Box -or -not $Empreinte) { throw 'Adresse et empreinte du pare-feu requises.' }
        if (-not $Code) { $Code = Read-Host "Code d'appairage IA-N" -AsSecureString }
    }
    Deployer-Service $prep $appairage
} finally {
    if (Test-Path -LiteralPath $prep) { [IO.Directory]::Delete($prep, $true) }
}
