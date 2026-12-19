<#
  IA-N Pare-feu - essai LOCAL (Windows, administrateur) de l'audit VPN-2 / VPN-16 / VPN-20 : dossier de données de
  l'agent Windows créé à l'avance avec de mauvais droits, liens et jonctions.
  Tout se passe dans un dossier TEMPORAIRE (jamais C:\ProgramData) ; rien n'est installé, aucun service n'est créé,
  le MSI n'est jamais lancé. L'exécutable est seulement appelé avec --preparer-dossier / --verifier-dossier <dossier
  d'essai>, --appairer et --essai-reseau (dossier d'essai par IANPF_AGENT_DOSSIER : refus AVANT tout échange réseau).
    powershell -ExecutionPolicy Bypass -File banc\essai-dossier-agent.ps1 [-Exe postes\agent-windows\sortie\IA-N-Agent.exe]
  Code de sortie 0 = tous les essais passent.
  Licence : GPL-3.0-or-later
#>
param([string]$Exe = '')
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if ($Exe -eq '') { $Exe = Join-Path (Split-Path -Parent $PSCommandPath) '..\postes\agent-windows\sortie\IA-N-Agent.exe' }
$Exe = (Resolve-Path -LiteralPath $Exe).Path
$T = Join-Path ([IO.Path]::GetTempPath()) ('ianpf-dossier-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $T | Out-Null
$script:ok = 0; $script:ko = 0
$SY = New-Object Security.Principal.SecurityIdentifier('S-1-5-18')
$BA = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')

function Verifier([string]$nom, [bool]$cond, [string]$detail = '') {
    if ($cond) { $script:ok++; Write-Host "OK    $nom" } else { $script:ko++; Write-Host "ECHEC $nom -- $detail" -ForegroundColor Red }
}
function Agent([string[]]$a, [hashtable]$env = @{}) {
    $sauve = @{}
    foreach ($k in $env.Keys) { $sauve[$k] = [Environment]::GetEnvironmentVariable($k); [Environment]::SetEnvironmentVariable($k, $env[$k]) }
    $eap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try {
        $o = & $Exe @a 2>&1 | ForEach-Object { "$_" } | Out-String
        return @{ code = $LASTEXITCODE; texte = $o.Trim() }
    } finally { $ErrorActionPreference = $eap; foreach ($k in $sauve.Keys) { [Environment]::SetEnvironmentVariable($k, $sauve[$k]) } }
}
function Acl([string]$p) { return Get-Acl -LiteralPath $p }
function Bon([string]$base) {
    $d = Join-Path $base 'IA-N\Agent'
    $r = Agent @('--preparer-dossier', $d)
    return @{ dossier = $d; r = $r }
}

try {
    # ---------------------------------------------------------------- 1. dossier absent : créé FERMÉ
    $b = Bon (Join-Path $T 'a')
    Verifier '1. dossier absent : --preparer-dossier le crée (code 0)' ($b.r.code -eq 0) $b.r.texte
    foreach ($d in @($b.dossier, (Split-Path -Parent $b.dossier))) {
        $acl = Acl $d
        $proprio = $acl.GetOwner([Security.Principal.SecurityIdentifier])
        $autres = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object {
            -not ($_.IdentityReference.Equals($SY) -or $_.IdentityReference.Equals($BA)) })
        Verifier "1. $(Split-Path -Leaf $d) : propriétaire SYSTEM ou Administrateurs" ($proprio.Equals($SY) -or $proprio.Equals($BA)) "$proprio"
        Verifier "1. $(Split-Path -Leaf $d) : héritage coupé" ($acl.AreAccessRulesProtected) ''
        Verifier "1. $(Split-Path -Leaf $d) : SYSTEM et Administrateurs SEULS" ($autres.Count -eq 0) (($autres | ForEach-Object { $_.IdentityReference }) -join ', ')
    }
    $r = Agent @('--verifier-dossier', $b.dossier)
    Verifier '1. contrôle en lecture seule du dossier créé : sûr' ($r.code -eq 0) $r.texte
    $f = Join-Path $b.dossier 'etat.json'
    Set-Content -LiteralPath $f -Value '{}' -Encoding Ascii
    $r = Agent @('--verifier-dossier', $b.dossier)
    Verifier '1. fichier déposé à la main, propriétaire = compte personnel : refusé (contrôle strict)' ($r.code -eq 3) $r.texte
    & icacls.exe $f /setowner '*S-1-5-32-544' /Q | Out-Null   # ce que fait l'agent après chaque écriture (ProprietaireAdmins)
    $r = Agent @('--verifier-dossier', $b.dossier)
    Verifier '1. fichier aux droits hérités, propriétaire Administrateurs (comme l''écrit l''agent) : sûr' ($r.code -eq 0) $r.texte
    $r = Agent @('--preparer-dossier', $b.dossier)
    Verifier '1. réinstallation sur le dossier sûr existant : acceptée' ($r.code -eq 0) $r.texte

    # ---------------------------------------------------------------- 2. créé À L'AVANCE avec de mauvais droits (héritage du dossier temporaire)
    $d2 = Join-Path $T 'b\IA-N\Agent'
    New-Item -ItemType Directory -Path $d2 | Out-Null
    Set-Content -LiteralPath (Join-Path $d2 'jeton.bin') -Value 'faux' -Encoding Ascii
    Set-Content -LiteralPath (Join-Path $d2 'config.json') -Value '{"box":"192.168.66.66","port":8444,"poste":"pabcdef0123"}' -Encoding Ascii
    $avant = (Acl $d2).Sddl
    $r = Agent @('--preparer-dossier', $d2)
    Verifier '2. dossier créé à l''avance (droits hérités, héritage non coupé) : REFUSÉ (code 3)' ($r.code -eq 3) "$($r.code) $($r.texte)"
    Verifier '2. ... et JAMAIS « réparé » en silence (liste d''accès inchangée)' ((Acl $d2).Sddl -eq $avant) ''
    Verifier '2. ... raison donnée' ($r.texte -match 'héritage|droit accordé|propriétaire') $r.texte
    $r = Agent @('--appairer', '127.0.0.1', 'AAAA-BBBB-CCCC-DDDD') @{ IANPF_AGENT_DOSSIER = $d2 }
    Verifier '2. appairage vers ce dossier : refusé AVANT tout échange (code 3, aucun jeton écrit)' ($r.code -eq 3 -and (Get-Content -LiteralPath (Join-Path $d2 'jeton.bin') -Raw).Trim() -eq 'faux') "$($r.code) $($r.texte)"
    $r = Agent @('--essai-reseau') @{ IANPF_AGENT_DOSSIER = $d2 }
    Verifier '2. moteur de l''agent sur ce dossier (comme le service) : refus de démarrer (code 3)' ($r.code -eq 3) "$($r.code) $($r.texte)"
    Verifier '2. aucun journal écrit dans le dossier refusé' (-not (Test-Path -LiteralPath (Join-Path $d2 'agent.log'))) ''

    # ---------------------------------------------------------------- 3. propriétaire = utilisateur standard (groupe Utilisateurs)
    $b = Bon (Join-Path $T 'c')
    & icacls.exe $b.dossier /setowner '*S-1-5-32-545' /Q | Out-Null
    $r = Agent @('--preparer-dossier', $b.dossier)
    Verifier '3. propriétaire « Utilisateurs » (droits fermés par ailleurs) : REFUSÉ' ($r.code -eq 3 -and $r.texte -match 'propriétaire') "$($r.code) $($r.texte)"

    # ---------------------------------------------------------------- 4. droit ajouté pour les utilisateurs
    $b = Bon (Join-Path $T 'd')
    & icacls.exe $b.dossier /grant '*S-1-5-32-545:(OI)(CI)M' /Q | Out-Null
    $r = Agent @('--verifier-dossier', $b.dossier)
    Verifier '4. droit « modifier » pour Utilisateurs sur le dossier : REFUSÉ' ($r.code -eq 3) "$($r.code) $($r.texte)"

    # ---------------------------------------------------------------- 5. parent IA-N ouvert (renommage / remplacement du dossier Agent)
    $b = Bon (Join-Path $T 'e')
    & icacls.exe (Split-Path -Parent $b.dossier) /grant '*S-1-5-32-545:(OI)(CI)F' /Q | Out-Null
    $r = Agent @('--verifier-dossier', $b.dossier)
    Verifier '5. dossier parent IA-N ouvert aux utilisateurs : REFUSÉ' ($r.code -eq 3 -and $r.texte -match 'IA-N') "$($r.code) $($r.texte)"

    # ---------------------------------------------------------------- 6. fichier piégé (droits ou propriétaire) dans un dossier sûr
    $b = Bon (Join-Path $T 'f')
    $f = Join-Path $b.dossier 'config.json'
    Set-Content -LiteralPath $f -Value '{}' -Encoding Ascii
    & icacls.exe $f /grant '*S-1-5-32-545:M' /Q | Out-Null
    $r = Agent @('--verifier-dossier', $b.dossier)
    Verifier '6. config.json modifiable par les utilisateurs : REFUSÉ' ($r.code -eq 3 -and $r.texte -match 'config.json') "$($r.code) $($r.texte)"
    $b = Bon (Join-Path $T 'g')
    $f = Join-Path $b.dossier 'jeton.bin'
    Set-Content -LiteralPath $f -Value 'x' -Encoding Ascii
    & icacls.exe $f /setowner '*S-1-5-32-545' /Q | Out-Null
    $r = Agent @('--verifier-dossier', $b.dossier)
    Verifier '6. jeton.bin appartenant aux utilisateurs : REFUSÉ' ($r.code -eq 3 -and $r.texte -match 'jeton.bin') "$($r.code) $($r.texte)"

    # ---------------------------------------------------------------- 7. liens : jonction à la place du dossier, sous-dossier, lien dans le dossier
    $b = Bon (Join-Path $T 'h')
    $j = Join-Path $T 'i\IA-N'
    $b2 = Bon (Join-Path $T 'i')            # parent IA-N sûr, puis Agent remplacé par une jonction vers un dossier sûr
    Remove-Item -LiteralPath $b2.dossier -Force
    & cmd.exe /c mklink /J "$($b2.dossier)" "$($b.dossier)" | Out-Null
    $r = Agent @('--verifier-dossier', $b2.dossier)
    Verifier '7. dossier Agent = point de jonction (même vers un dossier sûr) : REFUSÉ' ($r.code -eq 3 -and $r.texte -match 'jonction') "$($r.code) $($r.texte)"
    $b = Bon (Join-Path $T 'k')
    New-Item -ItemType Directory -Path (Join-Path $b.dossier 'sous') | Out-Null
    $r = Agent @('--verifier-dossier', $b.dossier)
    Verifier '7. sous-dossier inattendu : REFUSÉ' ($r.code -eq 3) "$($r.code) $($r.texte)"
    $b = Bon (Join-Path $T 'l')
    & cmd.exe /c mklink /J "$(Join-Path $b.dossier 'lien')" "$env:SystemRoot\Temp" | Out-Null
    $r = Agent @('--verifier-dossier', $b.dossier)
    Verifier '7. jonction posée DANS le dossier : REFUSÉE' ($r.code -eq 3) "$($r.code) $($r.texte)"

    # ---------------------------------------------------------------- 9. mise à jour depuis la 0.4.0 : reprise SÛRE seulement
    # état laissé par l'ancienne version installée par installer-agent.ps1 : dossier IA-N ouvert (droits hérités), Agent
    # fermé mais au compte PERSONNEL de l'administrateur, config.json / jeton.bin à ce même compte
    $b9 = Join-Path $T 'm\IA-N\Agent'
    New-Item -ItemType Directory -Path $b9 | Out-Null
    $ds = New-Object Security.AccessControl.DirectorySecurity
    $ds.SetAccessRuleProtection($true, $false)
    foreach ($sid in @($SY, $BA)) { $ds.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))) }
    Set-Acl -LiteralPath $b9 -AclObject $ds
    foreach ($n in @('config.json', 'jeton.bin')) { Set-Content -LiteralPath (Join-Path $b9 $n) -Value '{}' -Encoding Ascii }
    $moi = [Security.Principal.WindowsIdentity]::GetCurrent().User
    Verifier '9. (préparation) dossier de l''ancienne version : propriétaire = compte personnel' ((Acl $b9).GetOwner([Security.Principal.SecurityIdentifier]).Equals($moi)) ''
    $r = Agent @('--verifier-dossier', $b9)
    Verifier '9. ancienne version, contrôle seul (comme le service avant la mise à jour) : refusé' ($r.code -eq 3) $r.texte
    $r = Agent @('--preparer-dossier', $b9)
    Verifier '9. mise à jour (installation) : reprise acceptée (compte administrateur, Agent déjà fermé)' ($r.code -eq 0) "$($r.code) $($r.texte)"
    Verifier '9. ... dossier IA-N fermé, Agent et fichiers aux Administrateurs' (
        (Acl (Split-Path -Parent $b9)).AreAccessRulesProtected -and (Acl $b9).GetOwner([Security.Principal.SecurityIdentifier]).Equals($BA) -and
        (Acl (Join-Path $b9 'jeton.bin')).GetOwner([Security.Principal.SecurityIdentifier]).Equals($BA)) ''
    # même état mais dossier Agent appartenant au groupe Utilisateurs (créé à l'avance par un utilisateur standard) : jamais repris
    $b10 = Join-Path $T 'n\IA-N\Agent'
    New-Item -ItemType Directory -Path $b10 | Out-Null
    Set-Acl -LiteralPath $b10 -AclObject $ds
    & icacls.exe $b10 /setowner '*S-1-5-32-545' /Q | Out-Null
    $avant = (Acl $b10).Sddl
    $r = Agent @('--preparer-dossier', $b10)
    Verifier '9. Agent au groupe Utilisateurs (droits fermés) : PAS repris, refusé, rien changé' ($r.code -eq 3 -and (Acl $b10).Sddl -eq $avant) "$($r.code) $($r.texte)"
    # Agent à l'administrateur mais encore OUVERT (droits hérités) : jamais repris
    $b11 = Join-Path $T 'o\IA-N\Agent'
    New-Item -ItemType Directory -Path $b11 | Out-Null
    $r = Agent @('--preparer-dossier', $b11)
    Verifier '9. Agent à un administrateur mais ouvert (droits hérités) : PAS repris, refusé' ($r.code -eq 3) "$($r.code) $($r.texte)"

    # ---------------------------------------------------------------- 8. VPN-16 : appâts jamais écrits au travers d'un lien
    [void][Reflection.Assembly]::LoadFrom($Exe)
    $normal = Join-Path $T 'profil\Documents'
    New-Item -ItemType Directory -Path $normal | Out-Null
    $lie = Join-Path $T 'profil2\Documents'
    New-Item -ItemType Directory -Path (Split-Path -Parent $lie) | Out-Null
    & cmd.exe /c mklink /J "$lie" "$normal" | Out-Null
    Verifier '8. appâts : dossier ordinaire accepté' ([IAN.Agent.Outils]::SansLien($normal)) ''
    Verifier '8. appâts : Documents remplacé par une jonction : refusé' (-not [IAN.Agent.Outils]::SansLien($lie)) ''
    Verifier '8. appâts : sous-dossier d''une jonction : refusé' (-not [IAN.Agent.Outils]::SansLien((New-Item -ItemType Directory -Path (Join-Path $normal 'x') -Force).FullName.Replace($normal, $lie))) ''
}
finally {
    # jonctions d'abord (jamais suivies par la suppression), puis le dossier temporaire
    Get-ChildItem -LiteralPath $T -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint } |
        ForEach-Object { & cmd.exe /c rmdir "$($_.FullName)" | Out-Null }
    & icacls.exe $T /reset /T /C /Q 2>$null | Out-Null
    & takeown.exe /F $T /R /D O 2>$null | Out-Null
    Remove-Item -LiteralPath $T -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Host ""
Write-Host "$($script:ok) réussis, $($script:ko) ratés"
if ($script:ko -gt 0) { exit 1 } else { exit 0 }
