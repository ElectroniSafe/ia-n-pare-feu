@echo off
rem IA-N Agent pour postes Windows - compilation SANS SDK, par le compilateur C# livré avec
rem .NET Framework 4.8 (présent sur Windows 10/11 et Windows Server 2016+).
rem   construire.cmd            -> sortie\IA-N-Agent.exe + sortie\langues\*.txt
rem Ne fait QUE compiler : n'installe rien, ne lance rien, ne touche ni au pare-feu ni à Defender.
rem Licence : GPL-3.0-or-later
setlocal
set ICI=%~dp0
set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
if not exist "%CSC%" set CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe
if not exist "%CSC%" ( echo csc.exe introuvable ^(.NET Framework 4.x^) & exit /b 1 )
set REF=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319
if not exist "%ICI%sortie\langues" mkdir "%ICI%sortie\langues"
"%CSC%" /nologo /target:exe /platform:anycpu /optimize+ /warn:4 /nowarn:1591 ^
  /out:"%ICI%sortie\IA-N-Agent.exe" /win32manifest:"%ICI%src\app.manifest" ^
  /r:System.dll /r:System.Core.dll /r:System.ServiceProcess.dll /r:System.Management.dll ^
  /r:System.Security.dll /r:System.Web.Extensions.dll /r:Microsoft.CSharp.dll /r:System.Xml.dll ^
  "%ICI%src\*.cs"
if errorlevel 1 ( echo ECHEC de la compilation & exit /b 1 )
copy /y "%ICI%langues\*.txt" "%ICI%sortie\langues\" >nul
copy /y "%ICI%..\..\LICENCE" "%ICI%sortie\LICENCE.txt" >nul 2>nul
echo OK : %ICI%sortie\IA-N-Agent.exe
endlocal
