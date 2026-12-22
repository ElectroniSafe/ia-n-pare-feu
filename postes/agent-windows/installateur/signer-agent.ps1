#Requires -Version 5.1
<#
.SYNOPSIS
  Compile et signe le paquet Windows avec une clé de signature déjà provisionnée.
.DESCRIPTION
  Depuis la copie de sources contrôlée par l'éditeur, indiquer un nouveau dossier
  local réservé au constructeur, hors dépôt. Le certificat de signature est identifié
  par le SHA-256 de son DER, pas par son nom. Aucune clé ni autorité n'est importée.
  L'horodatage est facultatif. Seul -Horodatage demande un horodatage externe.
  Distribuer le contenu de paquet\ sans le modifier. Après contrôle indépendant,
  incorporer agent-windows-signe.json dans etc\ de la version SIGNÉE du pare-feu.
  Ne jamais dériver les empreintes de confiance du partage de déploiement.
  -Msi produit aussi un MSI signé (WiX v3, x64). Pour le déploiement administré,
  contrôler sa signature et son fichier .sha256 fourni sur un canal de confiance.
  La ligne de la console utilise le paquet PowerShell et évite le code dans les
  arguments de processus, contrairement à l'ancienne interface MSI BOX/CODE.
  Licence GPL-3.0-or-later.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$Sha256Editeur,
    [Parameter(Mandatory)][string]$Destination,
    [switch]$Msi,
    [ValidatePattern('\Ahttps?://\S+\z')][string]$Horodatage
)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

function Empreinte-Certificat($certificat) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($certificat.RawData)).Replace('-', '') }
    finally { $sha.Dispose() }
}

function Signer-Fichier([string]$chemin) {
    $options = @{ LiteralPath=$chemin; Certificate=$certificat; HashAlgorithm='SHA256' }
    if ($Horodatage) { $options.TimestampServer = $Horodatage }
    $null = Set-AuthenticodeSignature @options
    $preuve = Get-AuthenticodeSignature -LiteralPath $chemin
    if ($preuve.Status -ne 'Valid' -or (Empreinte-Certificat $preuve.SignerCertificate) -ne $Sha256Editeur -or
        ($Horodatage -and -not $preuve.TimeStamperCertificate)) {
        throw "Signature ou horodatage refusé pour $chemin."
    }
    return (Get-FileHash -LiteralPath $chemin -Algorithm SHA256).Hash
}

function Preparer-Script([string]$nom, [hashtable]$valeurs) {
    $modele = [IO.File]::ReadAllText((Join-Path $PSScriptRoot $nom))
    foreach ($cle in $valeurs.Keys) {
        if (-not $modele.Contains("@$cle@")) { throw "Modèle incomplet ($cle)." }
        $modele = $modele.Replace("@$cle@", $valeurs[$cle])
    }
    $chemin = Join-Path $paquet $nom
    [IO.File]::WriteAllText($chemin, $modele, [Text.UTF8Encoding]::new($true))
    return Signer-Fichier $chemin
}

$cles = @(Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Where-Object {
    $_.HasPrivateKey -and (Empreinte-Certificat $_) -eq $Sha256Editeur
})
if ($cles.Count -ne 1) { throw 'Certificat de signature et clé privée introuvables dans Cert:\CurrentUser\My.' }
$certificat = $cles[0]
$Destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Destination)
$depot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..')).TrimEnd('\') + '\'
if (-not ($Destination -match '\A[A-Za-z]:\\') -or $Destination.StartsWith($depot, [StringComparison]::OrdinalIgnoreCase) -or
    (Test-Path -LiteralPath $Destination)) { throw 'Indiquer un nouveau dossier local, hors du dépôt.' }
$paquet = Join-Path $Destination 'paquet'
[void][IO.Directory]::CreateDirectory($paquet)
& (Join-Path $PSScriptRoot '..\construire.cmd') $paquet
if ($LASTEXITCODE -ne 0) { throw 'Compilation refusée.' }
$agent = Signer-Fichier (Join-Path $paquet 'IA-N-Agent.exe')
$ressources = [ordered]@{}
$ressources['desinstaller-agent.ps1'] = Preparer-Script 'desinstaller-agent.ps1' @{ AGENT=$agent; EDITEUR=$Sha256Editeur }
foreach ($fichier in 'LICENCE.txt','COPYING.txt') {
    $ressources[$fichier] = (Get-FileHash -LiteralPath (Join-Path $paquet $fichier) -Algorithm SHA256).Hash
}
foreach ($langue in Get-ChildItem -LiteralPath (Join-Path $paquet 'langues') -File) {
    if ($langue.Name -cnotmatch '\A[a-z]{2}\.txt\z') { throw 'Fichier de langue imprévu.' }
    $ressources['langues\' + $langue.Name] = (Get-FileHash -LiteralPath $langue.FullName -Algorithm SHA256).Hash
}
if (-not $ressources.Contains('langues\fr.txt')) { throw 'Langue de base absente.' }
$installateur = Preparer-Script 'installer-agent.ps1' @{ RESSOURCES=($ressources | ConvertTo-Json -Compress) }
if ($Msi) {
    $dossierMsi = Join-Path $Destination 'msi'
    & (Join-Path $PSScriptRoot 'construire-msi.cmd') $paquet $dossierMsi
    if ($LASTEXITCODE -ne 0) { throw 'Échec de construction du MSI.' }
    $msiSigne = Signer-Fichier (Join-Path $dossierMsi 'IA-N-Agent.msi')
    Set-Content -LiteralPath (Join-Path $Destination 'IA-N-Agent.msi.sha256') -Value $msiSigne -Encoding Ascii
}
# Ce fichier est produit en dernier et ne contient aucun secret.
@{ agent=$agent; editeur=$Sha256Editeur; installateur=$installateur } | ConvertTo-Json |
    Set-Content -LiteralPath (Join-Path $Destination 'agent-windows-signe.json') -Encoding Ascii
