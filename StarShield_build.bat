@echo off
setlocal enabledelayedexpansion


set "ROOT=%~dp0"
set "PROJECT=%ROOT%Code base\Dashboard\src\StarShield.UI\StarShield.UI.csproj"
set "OUT=%ROOT%Code base\Dashboard\artifacts\publish\StarShield.UI\release_win-x64"
set "STAGING=%ROOT%Code base\Dashboard\artifacts\publish\StarShield.UI\release_win-x64.tmp"
set "LAUNCHER=%ROOT%StarShield.UI.exe"
set "CONFIG=Release"
set "PLATFORM=x64"
set "RUNTIME=win-x64"

echo.
echo === StarShield build script ===
echo Project:  %PROJECT%
echo Output:   %OUT%
echo Config:   %CONFIG% ^| %PLATFORM% ^| %RUNTIME%
echo.

set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" (
    echo [ERROR] vswhere.exe not found. Is Visual Studio installed?
    exit /b 1
)

set "MSBUILD="
for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.Component.MSBuild -find MSBuild\**\Bin\MSBuild.exe`) do (
    set "MSBUILD=%%i"
)

if "%MSBUILD%"=="" (
    echo [ERROR] MSBuild.exe not found via vswhere.
    exit /b 1
)

echo Using MSBuild: %MSBUILD%
echo.

if exist "%STAGING%" (
    echo Removing incomplete temporary build...
    rd /s /q "%STAGING%"
    if exist "%STAGING%" (
        echo [ERROR] Could not remove the temporary build folder: %STAGING%
        exit /b 1
    )
)

echo Creating temporary build folder: %STAGING%
mkdir "%STAGING%"
if errorlevel 1 (
    echo [ERROR] Could not create the temporary build folder: %STAGING%
    exit /b 1
)

"%MSBUILD%" "%PROJECT%" /restore /t:Publish /p:Configuration=%CONFIG% /p:Platform=%PLATFORM% /p:RuntimeIdentifier=%RUNTIME% /p:PublishSingleFile=true /p:SelfContained=false /p:IncludeNativeLibrariesForSelfExtract=true "/p:PublishDir=%STAGING%\\" /m /nologo /v:minimal
if errorlevel 1 (
    echo.
    echo [ERROR] Build failed. See output above.
    rd /s /q "%STAGING%" >nul 2>&1
    exit /b 1
)

echo.
echo Build succeeded.

if not exist "%STAGING%\StarShield.UI.exe" (
    echo [ERROR] Built exe not found in %STAGING%
    rd /s /q "%STAGING%" >nul 2>&1
    exit /b 1
)

if exist "%OUT%" (
    echo Removing previous build folder...
    rd /s /q "%OUT%"
    if exist "%OUT%" (
        echo [ERROR] Could not remove the previous build folder: %OUT%
        echo Close any running StarShield processes and try again.
        rd /s /q "%STAGING%" >nul 2>&1
        exit /b 1
    )
)

move "%STAGING%" "%OUT%" >nul
if errorlevel 1 (
    echo [ERROR] Could not move the new build to: %OUT%
    exit /b 1
)

copy /y "%OUT%\StarShield.UI.exe" "%LAUNCHER%" >nul
if errorlevel 1 (
    echo [ERROR] Build succeeded, but the launcher could not be copied to:
    echo         %LAUNCHER%
    exit /b 1
)

echo.
echo === Done ===
echo Build output:
echo   %OUT%
echo.
echo Application copied here for easy access:
echo   %LAUNCHER%
echo.
pause
endlocal
