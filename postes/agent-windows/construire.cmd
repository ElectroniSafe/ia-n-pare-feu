@echo off
rem IA-N Agent - compilation seule, sans installation. Licence GPL-3.0-or-later.
rem construire.cmd [dossier de sortie] ; par defaut : sortie\
setlocal DisableDelayedExpansion
set "ICI=%~dp0"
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
copy /y "%ICI%..\..\LICENCE" "%SORTIE%\LICENCE.txt" >nul || exit /b 1
copy /y "%ICI%..\..\COPYING" "%SORTIE%\COPYING.txt" >nul || exit /b 1
echo OK : "%SORTIE%\IA-N-Agent.exe"
exit /b 0
