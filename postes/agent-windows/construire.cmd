@echo off
rem IA-N Agent - compilation seule, sans installation. Licence GPL-3.0-or-later.
rem construire.cmd [dossier de sortie] ; par defaut : sortie\
rem   Produit le paquet : IA-N-Agent.exe, installer-agent.ps1, desinstaller-agent.ps1, langues\, LICENCE.txt, COPYING.txt,
rem   et sa liste paquet.sha256 (SHA-256 de CHAQUE fichier). Avec la sortie par defaut, la meme liste est ecrite dans
rem   etc\agent-windows-paquet.sha256 : elle part avec la version signee du pare-feu, qui en tire la commande d'installation.
rem construire.cmd --liste
rem   Recalcule seulement la liste de sortie\ (par exemple apres une signature Authenticode facultative des fichiers).
setlocal DisableDelayedExpansion
set "ICI=%~dp0"
if /i "%~1"=="--liste" ( set "SORTIE=%ICI%sortie" & goto liste )
set "SORTIE=%~f1"
if not defined SORTIE set "SORTIE=%ICI%sortie"
set "CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" set "CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe"
if not exist "%CSC%" ( echo csc.exe introuvable ^(.NET Framework 4.x^) & exit /b 1 )
if not exist "%SORTIE%\langues" mkdir "%SORTIE%\langues" || exit /b 1
"%CSC%" /nologo /codepage:65001 /target:exe /platform:anycpu /optimize+ /warn:4 /nowarn:1591 ^
  /out:"%SORTIE%\IA-N-Agent.exe" /win32manifest:"%ICI%src\app.manifest" ^
  /r:System.dll /r:System.Core.dll /r:System.ServiceProcess.dll /r:System.Management.dll ^
  /r:System.Security.dll /r:System.Web.Extensions.dll /r:Microsoft.CSharp.dll /r:System.Xml.dll ^
  "%ICI%src\*.cs"
if errorlevel 1 ( echo ECHEC de la compilation & exit /b 1 )
copy /y "%ICI%langues\*.txt" "%SORTIE%\langues\" >nul || exit /b 1
copy /y "%ICI%installateur\installer-agent.ps1" "%SORTIE%\" >nul || exit /b 1
copy /y "%ICI%installateur\desinstaller-agent.ps1" "%SORTIE%\" >nul || exit /b 1
copy /y "%ICI%..\..\LICENCE" "%SORTIE%\LICENCE.txt" >nul || exit /b 1
copy /y "%ICI%..\..\COPYING" "%SORTIE%\COPYING.txt" >nul || exit /b 1
:liste
rem Liste triee (ordre des octets), ASCII, fins de ligne LF : identique a outils\paquet-agent-windows.py.
"%WINDIR%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command ^
  "$ErrorActionPreference='Stop'; $d=(Resolve-Path -LiteralPath $env:SORTIE).ProviderPath;" ^
  "$noms=@(Get-ChildItem -LiteralPath $d -Recurse -File -Force | ForEach-Object { $_.FullName.Substring($d.Length+1).Replace('\','/') } | Where-Object { $_ -cne 'paquet.sha256' });" ^
  "foreach ($n in $noms) { if ($n -cnotmatch '\A(IA-N-Agent\.exe|installer-agent\.ps1|desinstaller-agent\.ps1|LICENCE\.txt|COPYING\.txt|langues/[a-z]{2}\.txt)\z') { throw ('fichier en trop dans le paquet : ' + $n) } };" ^
  "$l=New-Object 'Collections.Generic.List[string]'; $l.AddRange([string[]]$noms); $l.Sort([StringComparer]::Ordinal); $noms=$l.ToArray();" ^
  "$t=-join ($noms | ForEach-Object { (Get-FileHash -LiteralPath (Join-Path $d $_) -Algorithm SHA256).Hash.ToLowerInvariant() + '  ' + $_ + [char]10 });" ^
  "$o=[Text.Encoding]::ASCII.GetBytes($t); [IO.File]::WriteAllBytes((Join-Path $d 'paquet.sha256'), $o);" ^
  "if ($d -eq (Resolve-Path -LiteralPath (Join-Path $env:ICI 'sortie')).ProviderPath) { [IO.File]::WriteAllBytes((Join-Path $env:ICI '..\..\etc\agent-windows-paquet.sha256'), $o) };" ^
  "$s=[Security.Cryptography.SHA256]::Create(); 'Liste du paquet : ' + $noms.Count + ' fichiers, SHA-256 ' + [BitConverter]::ToString($s.ComputeHash($o)).Replace('-','').ToLowerInvariant()"
if errorlevel 1 ( echo ECHEC de la liste du paquet & exit /b 1 )
echo OK : "%SORTIE%\IA-N-Agent.exe"
exit /b 0
