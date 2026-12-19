@echo off
rem IA-N Agent - construction du paquet MSI avec WiX Toolset v3 (candle.exe, light.exe).
rem Prérequis : construire.cmd (sortie\IA-N-Agent.exe), WiX v3.11+ installé (variable WIX définie par
rem son installateur, ou candle/light dans le PATH). Option : signature si SIGNER_PFX est défini.
rem   construire-msi.cmd   ->  sortie\IA-N-Agent.msi
rem   set VERSION_MSI=0.4.1 avant l'appel : autre numéro de version (essai de mise à jour) ; défaut = celui du .wxs
rem Licence : GPL-3.0-or-later
setlocal
set ICI=%~dp0
set SORTIE=%ICI%..\sortie
if not exist "%SORTIE%\IA-N-Agent.exe" ( echo Lancer d'abord construire.cmd & exit /b 1 )
set CANDLE=candle.exe
set LIGHT=light.exe
if defined WIX ( set CANDLE="%WIX%bin\candle.exe" & set LIGHT="%WIX%bin\light.exe" )
where %CANDLE% >nul 2>nul || if not defined WIX ( echo WiX Toolset v3 introuvable. A installer ^(decision a prendre, voir docs/AGENT-POSTES.md section 8^) : WiX v3.14.1, source officielle https://github.com/wixtoolset/wix3/releases ^(wix314-binaries.zip, sans installation : definir WIX=dossier\^) & exit /b 1 )
if defined SIGNER_PFX signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /f "%SIGNER_PFX%" /p "%SIGNER_MDP%" "%SORTIE%\IA-N-Agent.exe" || exit /b 1
set DVERSION=
if defined VERSION_MSI set DVERSION=-dVersion=%VERSION_MSI%
%CANDLE% -nologo -arch x64 -ext WixUtilExtension -dSortie="%SORTIE%" %DVERSION% -out "%SORTIE%\IA-N-Agent.wixobj" "%ICI%IA-N-Agent.wxs" || exit /b 1
%LIGHT% -nologo -ext WixUtilExtension -cultures:fr-FR -out "%SORTIE%\IA-N-Agent.msi" "%SORTIE%\IA-N-Agent.wixobj" || exit /b 1
if defined SIGNER_PFX signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /f "%SIGNER_PFX%" /p "%SIGNER_MDP%" "%SORTIE%\IA-N-Agent.msi" || exit /b 1
echo OK : %SORTIE%\IA-N-Agent.msi
endlocal
