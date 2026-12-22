#Requires -Version 5.1
# IA-N Pare-feu. Comparaison locale, sans réseau, sans élévation. GPL-3.0-or-later.
# Depuis le clone complet, powershell.exe -NoProfile -File banc\essai-avant-apres-windows.ps1
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
Add-Type -AssemblyName System.IO.Compression.FileSystem
$racine = Split-Path -Parent $PSScriptRoot
$avant = '4b711df10fe67826ead1c97623a507ab2a9a7419'
$src = 'postes/agent-windows/src'
$compilateur = Join-Path $env:SystemRoot 'Microsoft.NET\Framework\v4.0.30319\csc.exe'
$travail = Join-Path ([IO.Path]::GetTempPath()) ('IAN-avant-apres-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $travail
$archive = Join-Path $travail 'base.zip'
$fichiers = @($archive)
try {
    & git -C $racine archive --format=zip "--output=$archive" $avant -- $src
    if ($LASTEXITCODE) { throw 'Les sources du tag v0.4.1 doivent être présentes localement.' }
    $zip = [IO.Compression.ZipFile]::OpenRead($archive)
    try {
        foreach ($entree in $zip.Entries) {
            if ($entree.FullName -cnotmatch '^postes/agent-windows/src/[A-Za-z]+\.cs$') { continue }
            $fichier = Join-Path $travail $entree.Name
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entree, $fichier)
            $fichiers += $fichier
        }
    } finally { $zip.Dispose() }
    foreach ($version in 'ancien','actuel') {
        $baseSources = if ($version -eq 'ancien') { $travail } else { Join-Path $racine $src }
        $programme = Join-Path $travail ($version + '.exe')
        $fichiers += $programme
        & $compilateur /nologo /codepage:65001 /optimize+ /main:IAN.Agent.AvantApresWindows "/out:$programme" '/r:System.ServiceProcess.dll,System.Management.dll,System.Security.dll,System.Web.Extensions.dll,Microsoft.CSharp.dll' (Join-Path $baseSources '*.cs') (Join-Path $PSScriptRoot 'AvantApresWindows.cs')
        if ($LASTEXITCODE) { throw "Échec de compilation ($version)." }
        Write-Host $version
        & $programme $version
        if ($LASTEXITCODE) { throw "Témoin non conforme ($version)." }
    }
} finally {
    foreach ($fichier in $fichiers) { [IO.File]::Delete($fichier) }
    [IO.Directory]::Delete($travail, $false)
}
