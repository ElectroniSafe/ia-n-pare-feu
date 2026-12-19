<#
.SYNOPSIS
  IA-N Agent pour postes Windows - désinstallation (installation faite par installer-agent.ps1).

.DESCRIPTION
  AVANT : dans le pare-feu IA-N, page « Postes Windows », cliquer « Retirer ce poste ». Sinon le pare-feu IA-N voit l'agent
  s'arrêter alors que le poste reste branché, et l'ISOLE au bout du délai (comportement voulu contre un
  rançongiciel qui couperait l'agent).
  Le script : arrête et supprime le service, retire les règles « IA-N Agent » du Pare-feu Windows,
  retire les fichiers pièges (appâts cachés) et l'autorisation de l'agent dans l'accès contrôlé aux dossiers,
  supprime les fichiers du programme. Les réglages Defender (temps réel, cloud, règles anti-rançon,
  dossiers protégés) sont LAISSÉS : ce sont de bons réglages.
  -Purger efface aussi C:\ProgramData\IA-N\Agent (jeton, état, journal).

.NOTES
  IA-N Pare-feu - Licence : GPL-3.0-or-later.
#>
[CmdletBinding()]
param([Parameter(Mandatory = $true)][switch]$PosteRetireDeLaBox, [switch]$Purger)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$SERVICE = 'IANAgent'
$DEST = Join-Path $env:ProgramFiles 'IA-N\Agent'
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'Refusé : lancer PowerShell « en tant qu''administrateur ».' -ForegroundColor Red; exit 2
}
$s = Get-Service -Name $SERVICE -ErrorAction SilentlyContinue
if ($s) {
    if ($s.Status -ne 'Stopped') { Stop-Service -Name $SERVICE -Force }
    & "$env:SystemRoot\System32\sc.exe" delete $SERVICE | Out-Null
}
$agent = Join-Path $DEST 'IA-N-Agent.exe'
if (Test-Path -LiteralPath $agent) { & $agent --nettoyer }   # règles « IA-N Agent », appâts, autorisation de l'agent dans l'accès contrôlé
if (Test-Path -LiteralPath $DEST) { Remove-Item -LiteralPath $DEST -Recurse -Force }
if ($Purger) {
    $donnees = Join-Path $env:ProgramData 'IA-N\Agent'
    if (Test-Path -LiteralPath $donnees) { Remove-Item -LiteralPath $donnees -Recurse -Force }
}
Write-Host 'IA-N Agent désinstallé.' -ForegroundColor Green
exit 0
