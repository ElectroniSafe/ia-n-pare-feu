#Requires -Version 5.1
# IA-N Pare-feu — stimulus bénin identique sur chaque image de laboratoire. GPL-3.0-or-later.
# Par défaut : dossier temporaire, hors des dossiers surveillés par l'agent installé.
# -VmJetable : uniquement en VM de banc jetable et isolée, risque d'isolement réel !
# N'accepte aucun chemin. Uniquement 12 fichiers texte synthétiques neufs, sans chiffrement.
[CmdletBinding()]
param([switch]$VmJetable, [switch]$Temoin)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$base = [IO.Path]::GetTempPath()
if ($VmJetable) {
    $base = [Environment]::GetFolderPath('MyDocuments')
    if (-not $base -or $base -ne (Join-Path ([Environment]::GetFolderPath('UserProfile')) 'Documents')) {
        throw 'Dossier Documents redirigé ou indisponible. Arrêt.'
    }
}
if ($base -notmatch '\A[A-Za-z]:\\' -or [IO.DriveInfo]::new($base.Substring(0,3)).DriveType -ne 'Fixed') {
    throw 'Disque local requis.'
}
$d = [IO.DirectoryInfo]::new($base)
while ($d) {
    if (-not $d.Exists -or $d.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Lien ou dossier absent.' }
    $d = $d.Parent
}
$racine = Join-Path $base ('IAN-test-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $racine
$suffixe = if ($Temoin) { '.bak' } else { '.simule' }
$fichiers = @()
$renommes = 0
$refuses = 0
$intacts = 0
try {
    foreach ($i in 0..11) {
        $extension = if ($i % 2) { '.csv' } else { '.txt' }
        $f = Join-Path $racine ("document-$i" + $extension)
        $flux = [IO.File]::Open($f, 'CreateNew', 'Write', 'None')
        try {
            $octets = [Text.Encoding]::UTF8.GetBytes("IA-N,simulation,$i")
            $flux.Write($octets, 0, $octets.Length)
        } finally { $flux.Dispose() }
        $fichiers += [pscustomobject]@{ Avant=$f; Apres=($f + $suffixe); Sha=(Get-FileHash -LiteralPath $f).Hash }
    }
    $debut = [DateTime]::UtcNow
    $chrono = [Diagnostics.Stopwatch]::StartNew()
    foreach ($f in $fichiers) {
        try {
            [IO.File]::Move($f.Avant, $f.Apres)
            $renommes++
        } catch [UnauthorizedAccessException] { $refuses++ }
    }
    $chrono.Stop()
    foreach ($f in $fichiers) {
        $actuel = if ([IO.File]::Exists($f.Avant)) { $f.Avant } else { $f.Apres }
        if ([IO.File]::Exists($actuel) -and (Get-FileHash -LiteralPath $actuel).Hash -eq $f.Sha) { $intacts++ }
    }
    [pscustomobject]@{
        DebutUtc=$debut.ToString('o'); DureeRenommagesMs=$chrono.ElapsedMilliseconds; Suffixe=$suffixe
        Renommes=$renommes; AccesRefuses=$refuses; ContenusIntacts=$intacts; DocumentsVm=[bool]$VmJetable
    } | ConvertTo-Json -Compress
} finally {
    # En VM, conserver les témoins jusqu'au retour à l'instantané. Sinon, écarter seulement nos fichiers.
    if (-not $VmJetable) {
        foreach ($f in $fichiers) {
            foreach ($p in $f.Avant,$f.Apres) {
                if ([IO.File]::Exists($p) -and (Get-FileHash -LiteralPath $p).Hash -eq $f.Sha) { [IO.File]::Delete($p) }
            }
        }
        [IO.Directory]::Delete($racine, $false)
    }
}
