<#
.SYNOPSIS
  IA-N Pare-feu - isolement des postes Windows entre eux (Pare-feu Windows du poste).

.DESCRIPTION
  Sur un même switch, deux PC se parlent directement : la box IA-N Pare-feu ne voit pas ce
  trafic. Ce script ferme sur le poste les portes d'entrée qu'un rançongiciel utilise pour
  sauter de PC en PC (SMB 445/139, NetBIOS 137/138, RDP 3389, WinRM 5985/5986,
  RPC/DCOM 135 + plage dynamique) et ne les laisse ouvertes que pour une liste d'adresses
  (serveurs, poste d'administration, box).

  Fonctionnement : le Pare-feu Windows fait toujours primer une règle de BLOCAGE sur une
  règle d'autorisation. Le script crée donc, pour chaque service :
    - une règle « bloquer » dont la portée est TOUT SAUF la liste autorisée (complément calculé) ;
    - une règle « autoriser » dont la portée est la liste autorisée.
  Les règles portent le groupe et le préfixe « IA-N isolement » : aucune règle existante n'est
  modifiée, et -Mode Retirer enlève proprement tout ce que le script a posé.

  La journalisation des connexions refusées est activée sur les profils visés
  (%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log) ; l'état précédent est mémorisé
  et remis par -Mode Retirer.

.PARAMETER Autorises
  Adresses qui gardent l'accès : adresses, réseaux CIDR ou plages, séparés par des virgules.
  Exemple : "10.0.0.5,10.0.0.0/28,192.168.1.20-192.168.1.25". Obligatoire pour Appliquer.

.PARAMETER Mode
  Simuler (défaut) : affiche ce qui serait fait, ne change RIEN.
  Appliquer       : pose ou met à jour les règles (idempotent).
  Retirer         : enlève les règles « IA-N isolement » et remet la journalisation d'avant.

.PARAMETER Profil
  Profils du Pare-feu concernés : Domaine, Prive, Public (défaut : Domaine,Prive).

.PARAMETER PlageRpc
  Plage dynamique RPC (défaut 49152-65535, valeur Windows). À adapter si elle a été
  restreinte par la clé HKLM\SOFTWARE\Microsoft\Rpc\Internet.

.PARAMETER Force
  Autorise l'exécution sur un contrôleur de domaine (déconseillé : un contrôleur doit
  rester joignable en SMB/RPC par tous les postes).

.EXAMPLE
  .\isolement-postes.ps1 -Autorises "10.0.0.5,10.0.0.0/28" -Mode Simuler
  .\isolement-postes.ps1 -Autorises "10.0.0.5,10.0.0.0/28" -Mode Appliquer -Profil Domaine,Prive
  .\isolement-postes.ps1 -Mode Retirer

.NOTES
  IA-N Pare-feu - Licence : GPL-3.0-or-later
  Compatible Windows PowerShell 5.1 (Windows 10/11, Windows Server 2016 et suivants).
#>
[CmdletBinding()]
param(
    [string]$Autorises = '',
    [ValidateSet('Appliquer', 'Simuler', 'Retirer')]
    [string]$Mode = 'Simuler',
    [string[]]$Profil = @('Domaine', 'Prive'),
    [string]$PlageRpc = '49152-65535',
    [switch]$Force
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Numerics

$PREFIXE_NOM = 'IANisolement-'
$GROUPE = 'IA-N isolement'
$VERSION_REGLES = 'v1'
$ETAT_DIR = Join-Path $env:ProgramData 'IA-N'
$ETAT_FICHIER = Join-Path $ETAT_DIR 'isolement-postes.json'

function Dire([string]$texte, [string]$couleur = 'Gray') { Write-Host $texte -ForegroundColor $couleur }

# ------------------------------------------------------------------ droits
$identite = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identite)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Dire 'Refusé : lancez ce script dans une fenêtre PowerShell « Exécuter en tant qu''administrateur ».' 'Red'
    exit 2
}
if (-not (Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue)) {
    Dire 'Refusé : module NetSecurity (Pare-feu Windows) absent de ce système.' 'Red'
    exit 2
}

# ------------------------------------------------------------------ profils
$profils = @()
foreach ($p in ($Profil -join ',').Split(',')) {
    $q = $p.Trim().ToLowerInvariant()
    if ($q -eq '') { continue }
    switch -Regex ($q) {
        '^(domaine|domain)$'          { $profils += 'Domain'; break }
        '^(prive|privé|private)$'     { $profils += 'Private'; break }
        '^public$'                    { $profils += 'Public'; break }
        default { Dire "Refusé : profil inconnu « $p » (Domaine, Prive ou Public)." 'Red'; exit 2 }
    }
}
$profils = @($profils | Select-Object -Unique)
if ($profils.Count -eq 0) { Dire 'Refusé : aucun profil.' 'Red'; exit 2 }

# ------------------------------------------------------------------ adresses
$MAX4 = [System.Numerics.BigInteger]::Pow(2, 32) - 1
$MAX6 = [System.Numerics.BigInteger]::Pow(2, 128) - 1

function VersEntier([System.Net.IPAddress]$ip) {
    $b = $ip.GetAddressBytes()
    [Array]::Reverse($b)
    $b2 = New-Object byte[] ($b.Length + 1)   # octet de poids fort à 0 : entier positif
    [Array]::Copy($b, $b2, $b.Length)
    return New-Object System.Numerics.BigInteger (, $b2)
}

function VersAdresse([System.Numerics.BigInteger]$n, [int]$famille) {
    $taille = 4
    if ($famille -eq 6) { $taille = 16 }
    $b = $n.ToByteArray()
    $out = New-Object byte[] $taille
    $max = [Math]::Min($taille, $b.Length)
    for ($i = 0; $i -lt $max; $i++) { $out[$i] = $b[$i] }
    [Array]::Reverse($out)
    return (New-Object System.Net.IPAddress (, $out)).ToString()
}

function LireIp([string]$s) {
    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse($s, [ref]$ip)) { return $null }
    if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        if ($s -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { return $null }   # refuse « 10.1 » et autres raccourcis
        return @{ Ip = $ip; Famille = 4 }
    }
    if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        if ($ip.ScopeId -ne 0) { return $null }
        return @{ Ip = $ip; Famille = 6 }
    }
    return $null
}

# Renvoie @{ Famille; Debut; Fin } ou lève une erreur lisible
function LireEntree([string]$e) {
    if ($e -match '^([^/\-]+)/(\d{1,3})$') {
        $a = LireIp $Matches[1]; $len = [int]$Matches[2]
        if ($null -eq $a) { throw "adresse invalide « $e »" }
        $bits = 32; if ($a.Famille -eq 6) { $bits = 128 }
        if ($len -lt 1 -or $len -gt $bits) { throw "longueur de préfixe invalide « $e » (un /0 ouvrirait à tout le monde)" }
        $n = VersEntier $a.Ip
        $taille = [System.Numerics.BigInteger]::Pow(2, $bits - $len)
        $debut = $n - ($n % $taille)
        return @{ Famille = $a.Famille; Debut = $debut; Fin = $debut + $taille - 1 }
    }
    if ($e -match '^([^\-]+)-([^\-]+)$') {
        $a = LireIp $Matches[1]; $b = LireIp $Matches[2]
        if ($null -eq $a -or $null -eq $b -or $a.Famille -ne $b.Famille) { throw "plage invalide « $e »" }
        $na = VersEntier $a.Ip; $nb = VersEntier $b.Ip
        if ($na -gt $nb) { throw "plage à l'envers « $e »" }
        return @{ Famille = $a.Famille; Debut = $na; Fin = $nb }
    }
    $a = LireIp $e
    if ($null -eq $a) { throw "adresse invalide « $e » (adresse, réseau CIDR ou plage a-b attendus)" }
    $n = VersEntier $a.Ip
    return @{ Famille = $a.Famille; Debut = $n; Fin = $n }
}

# Fusionne des intervalles d'une famille
function Fusionner($liste) {
    $tri = @($liste | Sort-Object -Property @{ Expression = { $_.Debut } })
    $out = New-Object System.Collections.ArrayList
    foreach ($i in $tri) {
        if ($out.Count -gt 0 -and $i.Debut -le ($out[$out.Count - 1].Fin + 1)) {
            if ($i.Fin -gt $out[$out.Count - 1].Fin) { $out[$out.Count - 1].Fin = $i.Fin }
        } else {
            [void]$out.Add(@{ Famille = $i.Famille; Debut = $i.Debut; Fin = $i.Fin })
        }
    }
    return , $out
}

function Complement($fusion, [int]$famille) {
    $max = $MAX4; if ($famille -eq 6) { $max = $MAX6 }
    $out = New-Object System.Collections.ArrayList
    $cur = [System.Numerics.BigInteger]::Zero
    foreach ($i in $fusion) {
        if ($i.Debut -gt $cur) { [void]$out.Add(@{ Famille = $famille; Debut = $cur; Fin = $i.Debut - 1 }) }
        $cur = $i.Fin + 1
    }
    if ($cur -le $max) { [void]$out.Add(@{ Famille = $famille; Debut = $cur; Fin = $max }) }
    return , $out
}

function EnTexte($intervalles) {
    $t = @()
    foreach ($i in $intervalles) {
        $a = VersAdresse $i.Debut $i.Famille
        if ($i.Debut -eq $i.Fin) { $t += $a } else { $t += ($a + '-' + (VersAdresse $i.Fin $i.Famille)) }
    }
    return $t
}

# ------------------------------------------------------------------ règles voulues
if ($PlageRpc -notmatch '^(\d{1,5})-(\d{1,5})$' -or [int]$Matches[1] -lt 1024 -or [int]$Matches[2] -gt 65535 -or [int]$Matches[1] -gt [int]$Matches[2]) {
    Dire "Refusé : plage RPC invalide « $PlageRpc » (ex. 49152-65535)." 'Red'; exit 2
}
$SERVICES = @(
    @{ Cle = 'SMB';     Libelle = 'Partage de fichiers SMB';      Protocole = 'TCP'; Ports = @('445', '139') },
    @{ Cle = 'NetBIOS'; Libelle = 'NetBIOS (noms, datagrammes)';  Protocole = 'UDP'; Ports = @('137', '138') },
    @{ Cle = 'RDP-TCP'; Libelle = 'Bureau à distance (TCP)';      Protocole = 'TCP'; Ports = @('3389') },
    @{ Cle = 'RDP-UDP'; Libelle = 'Bureau à distance (UDP)';      Protocole = 'UDP'; Ports = @('3389') },
    @{ Cle = 'WinRM';   Libelle = 'Gestion à distance WinRM';     Protocole = 'TCP'; Ports = @('5985', '5986') },
    @{ Cle = 'RPC';     Libelle = 'RPC/DCOM (135 + plage dynamique)'; Protocole = 'TCP'; Ports = @('135', $PlageRpc) }
)

function Signature($regle) {
    $txt = $VERSION_REGLES + '|' + $regle.Action + '|' + $regle.Protocole + '|' + ($regle.Ports -join ',') + '|' +
           ($regle.Adresses -join ',') + '|' + (($regle.Profils | Sort-Object) -join ',')
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $h = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($txt))
    return -join ($h[0..11] | ForEach-Object { $_.ToString('x2') })
}

$voulues = @()
if ($Mode -ne 'Retirer') {
    if ($Autorises.Trim() -eq '') {
        if ($Mode -eq 'Appliquer') {
            Dire 'Refusé : -Autorises est obligatoire (serveurs, poste d''administration, box). Sans liste, plus personne' 'Red'
            Dire '         ne pourrait administrer ce poste à distance.' 'Red'
            exit 2
        }
        Dire 'Attention : aucune adresse autorisée donnée ; la simulation montre un blocage pour tout le monde.' 'Yellow'
    }
    $intervalles = @()
    try {
        foreach ($e in ($Autorises -split '[,;\s]+')) {
            if ($e.Trim() -ne '') { $intervalles += LireEntree $e.Trim() }
        }
    } catch {
        Dire ("Refusé : " + $_.Exception.Message) 'Red'; exit 2
    }
    # boucle locale jamais concernée (le Pare-feu Windows ne la filtre pas, on l'écarte par clarté)
    $intervalles += LireEntree '127.0.0.0/8'
    $intervalles += LireEntree '::1'
    $auto4 = Fusionner @($intervalles | Where-Object { $_.Famille -eq 4 })
    $auto6 = Fusionner @($intervalles | Where-Object { $_.Famille -eq 6 })
    $autorisesTxt = @(EnTexte $auto4) + @(EnTexte $auto6)
    $bloquesTxt = @(EnTexte (Complement $auto4 4)) + @(EnTexte (Complement $auto6 6))
    if ($autorisesTxt.Count + $bloquesTxt.Count -gt 900) {
        Dire 'Refusé : liste trop morcelée (plus de 900 plages). Regroupez les adresses en réseaux.' 'Red'; exit 2
    }
    foreach ($s in $SERVICES) {
        $bloc = @{ Nom = $PREFIXE_NOM + $s.Cle + '-Bloquer'; Affiche = "$GROUPE - $($s.Libelle) - bloquer les autres postes"
                   Action = 'Block'; Protocole = $s.Protocole; Ports = $s.Ports; Adresses = $bloquesTxt; Profils = $profils }
        $autor = @{ Nom = $PREFIXE_NOM + $s.Cle + '-Autoriser'; Affiche = "$GROUPE - $($s.Libelle) - autoriser la liste"
                    Action = 'Allow'; Protocole = $s.Protocole; Ports = $s.Ports; Adresses = $autorisesTxt; Profils = $profils }
        $voulues += $bloc
        $voulues += $autor
    }
}

# ------------------------------------------------------------------ état du poste (lecture seule)
$cs = Get-CimInstance Win32_ComputerSystem
if ($Mode -ne 'Retirer' -and ($cs.DomainRole -eq 4 -or $cs.DomainRole -eq 5) -and -not $Force) {
    Dire 'Refusé : ce poste est un CONTRÔLEUR DE DOMAINE. Tous les postes doivent pouvoir le joindre en SMB/RPC ;' 'Red'
    Dire '         l''isoler casserait le domaine. (-Force pour passer outre, déconseillé.)' 'Red'
    exit 2
}
if ($Mode -ne 'Retirer' -and $cs.DomainRole -eq 3) {
    Dire 'Attention : ce système est un SERVEUR membre. S''il partage des fichiers ou des imprimantes, ajoutez' 'Yellow'
    Dire '            dans -Autorises tous les réseaux de postes qui doivent l''utiliser.' 'Yellow'
}
if ($env:SESSIONNAME -like 'RDP-*') {
    Dire 'Attention : vous êtes connecté par Bureau à distance. Vérifiez que l''adresse de VOTRE poste est dans' 'Yellow'
    Dire '            -Autorises, sinon la prochaine connexion sera refusée.' 'Yellow'
}
foreach ($pr in Get-NetFirewallProfile -PolicyStore ActiveStore) {
    if ($profils -contains [string]$pr.Name) {
        if ([string]$pr.Enabled -eq 'False') {
            Dire "Attention : le Pare-feu Windows est DÉSACTIVÉ sur le profil $($pr.Name) : les règles n'auront aucun effet." 'Yellow'
        }
        if ([string]$pr.AllowLocalFirewallRules -eq 'False') {
            Dire "Attention : une stratégie de groupe ignore les règles locales sur le profil $($pr.Name) :" 'Yellow'
            Dire '            déployez-les par GPO (docs/ISOLEMENT-POSTES.md).' 'Yellow'
        }
    }
}

$existantes = @(Get-NetFirewallRule -Group $GROUPE -PolicyStore PersistentStore -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -like ($PREFIXE_NOM + '*') -and $_.Group -eq $GROUPE })
$parNom = @{}
foreach ($r in $existantes) { $parNom[$r.Name] = $r }

Dire ''
Dire "IA-N isolement des postes - mode $Mode - profils : $($profils -join ', ')" 'Cyan'
if ($Mode -ne 'Retirer') {
    Dire ("  Autorisés : " + (($autorisesTxt | Where-Object { $_ -ne '127.0.0.0-127.255.255.255' -and $_ -ne '::1' }) -join ', '))
    Dire ("  Bloqués (complément calculé) : " + ($bloquesTxt -join ', '))
    Dire ("  Règles « IA-N isolement » déjà présentes : $($existantes.Count)")
}

# ------------------------------------------------------------------ actions (rien en Simuler)
$aCreer = @(); $aSupprimer = @(); $inchangees = 0
foreach ($v in $voulues) {
    $sig = Signature $v
    $v.Description = "IA-N Pare-feu : isolement des postes. Ne pas modifier à la main (sig=$sig)."
    if ($parNom.ContainsKey($v.Nom)) {
        if ([string]$parNom[$v.Nom].Description -like "*sig=$sig*") { $inchangees++; continue }
        $aSupprimer += $v.Nom
    }
    $aCreer += $v
}
$nomsVoulus = @($voulues | ForEach-Object { $_.Nom })
foreach ($r in $existantes) {
    if ($nomsVoulus -notcontains $r.Name) { $aSupprimer += $r.Name }
}

$verbe = 'Va'; if ($Mode -eq 'Simuler') { $verbe = '[simulation] Ferait :' }
foreach ($n in $aSupprimer) {
    Dire "  $verbe retirer la règle $n" 'Yellow'
    if ($Mode -ne 'Simuler') { Remove-NetFirewallRule -Name $n -PolicyStore PersistentStore }
}
foreach ($v in $aCreer) {
    $portee = $v.Adresses.Count
    $act = 'AUTORISER'; if ($v.Action -eq 'Block') { $act = 'BLOQUER' }
    Dire ("  $verbe créer « $($v.Affiche) » : $act $($v.Protocole) $($v.Ports -join ',') depuis $portee plage(s)") 'Green'
    if ($Mode -ne 'Simuler') {
        New-NetFirewallRule -Name $v.Nom -DisplayName $v.Affiche -Group $GROUPE -Description $v.Description `
            -Direction Inbound -Action $v.Action -Protocol $v.Protocole -LocalPort $v.Ports `
            -RemoteAddress $v.Adresses -Profile $v.Profils -Enabled True -PolicyStore PersistentStore | Out-Null
    }
}
if ($inchangees -gt 0) { Dire "  $inchangees règle(s) déjà à jour, inchangée(s)." }

# ------------------------------------------------------------------ journalisation des refus
if ($Mode -eq 'Retirer') {
    if (Test-Path $ETAT_FICHIER) {
        $avant = Get-Content $ETAT_FICHIER -Raw | ConvertFrom-Json
        foreach ($p in $avant.profils) {
            Dire "  Va remettre la journalisation des refus du profil $($p.Nom) à « $($p.LogBlocked) »."
            Set-NetFirewallProfile -Name $p.Nom -LogBlocked $p.LogBlocked -LogMaxSizeKilobytes $p.LogMax -PolicyStore PersistentStore
        }
        Remove-Item $ETAT_FICHIER -Force
    }
    Dire "Terminé : $($aSupprimer.Count) règle(s) « IA-N isolement » retirée(s)." 'Cyan'
    exit 0
}

$profilsLocaux = @(Get-NetFirewallProfile -PolicyStore PersistentStore | Where-Object { $profils -contains [string]$_.Name })
$aJournaliser = @($profilsLocaux | Where-Object { [string]$_.LogBlocked -ne 'True' -or $_.LogMaxSizeKilobytes -lt 16384 })
foreach ($p in $aJournaliser) {
    Dire "  $verbe activer la journalisation des refus du profil $($p.Name) (pfirewall.log, 16 Mo)."
}
if ($Mode -eq 'Appliquer' -and $aJournaliser.Count -gt 0) {
    if (-not (Test-Path $ETAT_FICHIER)) {
        # mémorise l'état d'origine une seule fois (pour Retirer)
        $memo = @{ profils = @($profilsLocaux | ForEach-Object {
            $lb = 'NotConfigured'; if ([string]$_.LogBlocked -ne '') { $lb = [string]$_.LogBlocked }
            @{ Nom = [string]$_.Name; LogBlocked = $lb; LogMax = [int]$_.LogMaxSizeKilobytes } }) }
        if (-not (Test-Path $ETAT_DIR)) { New-Item -ItemType Directory -Path $ETAT_DIR | Out-Null }
        $memo | ConvertTo-Json -Depth 4 | Set-Content -Path $ETAT_FICHIER -Encoding UTF8
    }
    foreach ($p in $aJournaliser) {
        $taille = [Math]::Max(16384, [int]$p.LogMaxSizeKilobytes)
        Set-NetFirewallProfile -Name $p.Name -LogBlocked True -LogMaxSizeKilobytes $taille -PolicyStore PersistentStore
    }
}

if ($Mode -eq 'Simuler') {
    Dire 'Simulation terminée : RIEN n''a été modifié. Relancez avec -Mode Appliquer pour poser les règles.' 'Cyan'
} else {
    Dire "Terminé : $($aCreer.Count) règle(s) créée(s), $($aSupprimer.Count) retirée(s), $inchangees inchangée(s)." 'Cyan'
    Dire 'Contrôle : Get-NetFirewallRule -Group "IA-N isolement" | Format-Table DisplayName,Action,Enabled' 'Cyan'
}
exit 0
