#Requires -Version 5.1
<#
.SYNOPSIS
  IA-N Agent, désinstallation d'une installation par script. Licence GPL-3.0-or-later.
.DESCRIPTION
  Retirer le poste dans le pare-feu avant de confirmer -PosteRetireDeLaBox.
  Lancer la copie installée dans Program Files\IA-N\Agent, en administrateur.
  Les protections Defender restent en place. Sans -Purger, les données locales
  (jeton, état, journal) restent ; -Purger les efface. Dans les deux cas, toute copie
  de documents laissée par une version d'essai de l'agent est effacée.
  Aucun certificat n'est exigé : l'exécutable est contrôlé contre la liste du paquet
  installée avec lui (paquet.sha256, dossier réservé aux administrateurs).
#>
[CmdletBinding()]
param([Parameter(Mandatory)][switch]$PosteRetireDeLaBox, [switch]$Purger)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
if (-not $PosteRetireDeLaBox) { throw 'Retirer le poste dans le pare-feu avant de désinstaller.' }
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not [Security.Principal.WindowsPrincipal]::new($id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Ouvrir PowerShell en tant qu''administrateur.'
}
if (([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) -or $env:IANPF_AGENT_DOSSIER) {
    throw 'Utiliser PowerShell natif, hors environnement d''essai.'
}
$parent = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'IA-N'
$destination = Join-Path $parent 'Agent'
$agent = Join-Path $destination 'IA-N-Agent.exe'
$langues = Join-Path $destination 'langues'
if ($PSCommandPath -ne (Join-Path $destination 'desinstaller-agent.ps1')) { throw 'Utiliser la copie installée.' }
$liste = Join-Path $destination 'paquet.sha256'
foreach ($d in $parent, $destination, $langues, $agent, $liste) {
    if ((Test-Path -LiteralPath $d) -and ([IO.File]::GetAttributes($d) -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Lien inattendu dans le programme.'
    }
}
# Contrôler AVANT tout arrêt du service : exécutable et ce script tels que listés à l'installation.
$attendus = @{}
foreach ($ligne in [IO.File]::ReadAllLines($liste)) {
    if ($ligne -cmatch '\A([0-9a-f]{64})  (IA-N-Agent\.exe|desinstaller-agent\.ps1)\z') { $attendus[$Matches[2]] = $Matches[1] }
}
if ($attendus.Count -ne 2 -or (Get-FileHash -LiteralPath $agent -Algorithm SHA256).Hash -ne $attendus['IA-N-Agent.exe'] -or
    (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash -ne $attendus['desinstaller-agent.ps1']) {
    throw 'Exécutable ou script modifié depuis l''installation.'
}

function Supprimer-ServiceAgent {
    & (Join-Path ([Environment]::SystemDirectory) 'sc.exe') delete IANAgent | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Suppression du service impossible.' }
}

function Retirer-Installation {
    $service = Get-Service -Name IANAgent -ErrorAction SilentlyContinue
    if ($service) {
        if ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\IANAgent').ImagePath -ne ('"' + $agent + '"')) {
            throw 'Le service IANAgent a un chemin inattendu.'
        }
        if ($service.Status -ne 'Stopped') { Stop-Service -Name IANAgent }
    }
    $arguments = @('--nettoyer')
    if ($Purger) { $arguments += '--purger' }
    & $agent @arguments
    if ($LASTEXITCODE -ne 0) { throw 'Nettoyage incomplet. Les fichiers du programme sont conservés pour une nouvelle tentative.' }
    if ($service) { Supprimer-ServiceAgent }
    # Aucun effacement récursif de dossiers tiers.
    if (Test-Path -LiteralPath $langues) {
        foreach ($fichier in Get-ChildItem -LiteralPath $langues -File -Force) {
            if ($fichier.Name -match '\A[a-z]{2}\.txt\z') { [IO.File]::Delete($fichier.FullName) }
        }
        if (-not [IO.Directory]::GetFileSystemEntries($langues).Length) { [IO.Directory]::Delete($langues) }
    }
    foreach ($nom in 'LICENCE.txt','COPYING.txt','IA-N-Agent.exe','paquet.sha256','desinstaller-agent.ps1') {
        [IO.File]::Delete((Join-Path $destination $nom))
    }
    foreach ($d in $destination, $parent) {
        if (-not [IO.Directory]::GetFileSystemEntries($d).Length) { [IO.Directory]::Delete($d) }
    }
}

Retirer-Installation
Write-Host 'IA-N Agent désinstallé. Protections Defender conservées.'
