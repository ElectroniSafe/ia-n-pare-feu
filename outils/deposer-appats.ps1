# IA-N Pare-feu — dépose des fichiers « appâts » dans un partage Windows.
# Un rançongiciel chiffre et renomme tout ce qu'il trouve : s'il renomme un appât, la box
# isole aussitôt la machine. Personne d'autre n'a de raison de renommer ces fichiers.
# Usage (PowerShell, sur le serveur de fichiers ou un poste administrateur) :
#   .\deposer-appats.ps1 -Partage "D:\Partages\Commun" -Prefixe "<préfixe affiché par la box>"
# Le préfixe est tiré au hasard à l'installation de la box (Réglages > Mode avancé) :
# un rançongiciel ne peut pas l'exclure d'avance.
# Les fichiers sont cachés (sans être en lecture seule : beaucoup de rançongiciels
# ignorent les fichiers en lecture seule). Ce script ne modifie AUCUN autre fichier.
# Limite honnête : un rançongiciel qui chiffre SANS renommer n'est vu par la box que si
# le serveur lui transmet son journal d'audit des fichiers.
# Licence : GPL-3.0-or-later
param(
  [Parameter(Mandatory = $true)][string]$Partage,
  [Parameter(Mandatory = $true)][ValidatePattern('^[A-Za-z0-9_-]{6,30}$')][string]$Prefixe,
  [int]$ProfondeurMax = 2
)
if (-not (Test-Path -LiteralPath $Partage -PathType Container)) { Write-Error "Dossier introuvable : $Partage"; exit 1 }
$noms = @("$($Prefixe)0000-Comptabilite.xlsx", "$($Prefixe)0000-Contrats.docx", "$($Prefixe)0000-Scan.pdf")
$dossiers = @(Get-Item -LiteralPath $Partage) + @(Get-ChildItem -LiteralPath $Partage -Directory -Recurse -Depth ($ProfondeurMax - 1) -ErrorAction SilentlyContinue)
$n = 0
foreach ($d in $dossiers) {
  foreach ($nom in $noms) {
    $f = Join-Path $d.FullName $nom
    if (Test-Path -LiteralPath $f) { continue }
    $octets = New-Object byte[] 4096; (New-Object System.Random).NextBytes($octets)
    [System.IO.File]::WriteAllBytes($f, $octets)
    (Get-Item -LiteralPath $f -Force).Attributes = 'Hidden'
    $n++
  }
}
Write-Output "$n fichier(s) appât(s) déposé(s) dans $($dossiers.Count) dossier(s)."
Write-Output "Ne les renommez pas : tout renommage fera isoler la machine qui l'a fait."
