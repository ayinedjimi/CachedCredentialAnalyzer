@echo off
echo ========================================
echo CachedCredentialAnalyzer - Compilation
echo ========================================
echo.

where cl.exe >nul 2>&1
if %errorlevel% neq 0 (
    echo Initialisation Visual Studio...
    call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
)

echo Compilation en cours...
cl.exe /W4 /EHsc /std:c++17 /D_UNICODE /DUNICODE /O2 ^
    CachedCredentialAnalyzer.cpp ^
    /Fe:CachedCredentialAnalyzer.exe ^
    /link user32.lib advapi32.lib comctl32.lib ^
    /SUBSYSTEM:WINDOWS /MANIFESTUAC:level='requireAdministrator'

if %errorlevel% equ 0 (
    echo.
    echo ========================================
    echo Compilation reussie!
    echo Executable: CachedCredentialAnalyzer.exe
    echo ========================================
    del *.obj 2>nul
    echo.
    echo AVERTISSEMENT: Requiert privileges SYSTEM
    echo Lancer via: psexec -s -i CachedCredentialAnalyzer.exe
) else (
    echo.
    echo ========================================
    echo Erreur de compilation
    echo ========================================
)

pause
