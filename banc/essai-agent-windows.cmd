@echo off
rem IA-N Pare-feu. Tests locaux, sans elevation ni reseau. Licence GPL-3.0-or-later.
setlocal DisableDelayedExpansion
set "CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" set "CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe"
if not exist "%CSC%" exit /b 2
set "T=%TEMP%\IAN-tests-%RANDOM%-%RANDOM%-%RANDOM%"
mkdir "%T%" || exit /b 2
"%CSC%" /nologo /codepage:65001 /target:exe /platform:anycpu /optimize+ /warn:4 /warnaserror+ ^
  /main:IAN.Agent.AgentWindowsTests /out:"%T%\tests.exe" ^
  /r:System.dll /r:System.Core.dll /r:System.ServiceProcess.dll /r:System.Management.dll ^
  /r:System.Security.dll /r:System.Web.Extensions.dll /r:Microsoft.CSharp.dll /r:System.Xml.dll ^
  "%~dp0..\postes\agent-windows\src\*.cs" "%~dp0AgentWindowsTests.cs" "%~dp0CopieLocaleTests.cs"
if errorlevel 1 (rmdir "%T%" & exit /b 1)
"%T%\tests.exe"
set "RC=%ERRORLEVEL%"
del "%T%\tests.exe"
rmdir "%T%"
exit /b %RC%
