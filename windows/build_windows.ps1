<#
.SYNOPSIS
    Build script for Flipper Login for Windows.
    Compiles:
      1. Native x64 C++ Windows Credential Provider (FlipperCredentialProvider.dll)
      2. .NET WPF Desktop App & System Tray Companion (FlipperLogin.exe)
      3. Core Unit Tests (FlipperLogin.Core.Tests)
      4. Optional Inno Setup 7 Installer (.exe)
#>

param(
    [string]$Configuration = "Release",
    [switch]$SkipInstaller,
    [string]$CertThumbprint = "",
    [string]$PfxPath = "",
    [string]$PfxPassword = "",
    [string]$TimestampUrl = "http://timestamp.digicert.com"
)

$ErrorActionPreference = "Stop"
$env:DOTNET_CLI_TELEMETRY_OPTOUT = "1"
$env:DOTNET_SKIP_FIRST_TIME_EXPERIENCE = "1"
$env:DOTNET_CLI_HOME = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) ".dotnet_home"
$env:APPDATA = $env:DOTNET_CLI_HOME
$env:NUGET_PACKAGES = Join-Path $env:DOTNET_CLI_HOME "packages"
New-Item -ItemType Directory -Force -Path $env:NUGET_PACKAGES | Out-Null

$winRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$distApp = Join-Path $winRoot "dist\app"
$nativeDir = Join-Path $winRoot "src\FlipperCredentialProvider"
$nativeOut = Join-Path $winRoot "dist\native"

New-Item -ItemType Directory -Force -Path $distApp | Out-Null
New-Item -ItemType Directory -Force -Path $nativeOut | Out-Null

# ----------------------------------------------------------------------------
# 1. Build Native x64 C++ Windows Credential Provider DLL
# ----------------------------------------------------------------------------
Write-Host "`n[1/4] Building native x64 FlipperCredentialProvider.dll..." -ForegroundColor Cyan

$vcvars = @(
    "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat",
    "${env:ProgramFiles}\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat",
    "${env:ProgramFiles}\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat",
    "${env:ProgramFiles}\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat"
) | Where-Object { Test-Path $_ } | Select-Object -First 1

if (-not $vcvars) {
    throw "Visual Studio 2022 C++ Build Tools (vcvars64.bat) not found."
}

$dllPath = Join-Path $nativeOut "FlipperCredentialProvider.dll"
$objDir = Join-Path $nativeOut "obj"
New-Item -ItemType Directory -Force -Path $objDir | Out-Null

$cppFiles = @(
    "ConfigReader.cpp",
    "CtapU2f.cpp",
    "FlipperCredential.cpp",
    "FlipperProvider.cpp",
    "DllMain.cpp"
) | ForEach-Object { "`"$(Join-Path $nativeDir $_)`"" }

$defFile = Join-Path $nativeDir "FlipperCredentialProvider.def"
$clCmd = "call `"$vcvars`" >nul && cl /nologo /LD /EHsc /std:c++17 /O2 /MT /W3 /DUNICODE /D_UNICODE " +
         "/Fo`"$objDir\\`" /Fe:`"$dllPath`" " + ($cppFiles -join " ") +
         " /link /DEF:`"$defFile`" ole32.lib advapi32.lib shlwapi.lib shell32.lib secur32.lib crypt32.lib bcrypt.lib hid.lib setupapi.lib user32.lib gdi32.lib credui.lib"

cmd.exe /c $clCmd
if ($LASTEXITCODE -ne 0) {
    throw "Failed to compile FlipperCredentialProvider.dll (exit code $LASTEXITCODE)."
}
Write-Host "  Built: $dllPath" -ForegroundColor Green

$cppTestDir = Join-Path $winRoot "tests\FlipperCredentialProvider.Tests"
$cppTestSrc = Join-Path $cppTestDir "test_main.cpp"
if (Test-Path $cppTestSrc) {
    Write-Host "`n[1.5/4] Running FlipperCredentialProvider native C++ tests..." -ForegroundColor Cyan
    $cppTestExe = Join-Path $nativeOut "FlipperCredentialProvider.Tests.exe"
    $testCmd = "call `"$vcvars`" >nul && cl /nologo /EHsc /std:c++17 /O2 /MT /W3 /DUNICODE /D_UNICODE " +
               "/Fo`"$objDir\\`" /Fe:`"$cppTestExe`" `"$cppTestSrc`" `"$(Join-Path $nativeDir 'ConfigReader.cpp')`" `"$(Join-Path $nativeDir 'CtapU2f.cpp')`" " +
               "/link ole32.lib advapi32.lib shell32.lib crypt32.lib bcrypt.lib hid.lib setupapi.lib"
    cmd.exe /c $testCmd
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to compile native C++ tests (exit code $LASTEXITCODE)."
    }
    & $cppTestExe
    if ($LASTEXITCODE -ne 0) {
        throw "Native C++ tests failed (exit code $LASTEXITCODE)."
    }
}

# ----------------------------------------------------------------------------
# 2. Build & Run Unit Tests
# ----------------------------------------------------------------------------
Write-Host "`n[2/4] Running FlipperLogin.Core unit tests..." -ForegroundColor Cyan
$nugetCfg = Join-Path $winRoot "NuGet.Config"
$testProj = Join-Path $winRoot "tests\FlipperLogin.Core.Tests\FlipperLogin.Core.Tests.csproj"
dotnet run --project $testProj -c $Configuration -p:RestoreConfigFile="$nugetCfg" -p:UseSharedCompilation=false
if ($LASTEXITCODE -ne 0) {
    throw "Unit tests failed (exit code $LASTEXITCODE)."
}

# ----------------------------------------------------------------------------
# 3. Publish Self-Contained WPF Desktop App (.NET Runtime included) & Bundle Native DLL
# ----------------------------------------------------------------------------
Write-Host "`n[3/4] Publishing self-contained FlipperLogin.exe (WPF + System Tray + .NET Runtime)..." -ForegroundColor Cyan
$appProj = Join-Path $winRoot "src\FlipperLogin.App\FlipperLogin.App.csproj"
dotnet publish $appProj -c $Configuration -r win-x64 --self-contained true -o $distApp -p:UseSharedCompilation=false
if ($LASTEXITCODE -ne 0) {
    throw "Failed to publish FlipperLogin.App (exit code $LASTEXITCODE)."
}

Copy-Item -Path $dllPath -Destination (Join-Path $distApp "FlipperCredentialProvider.dll") -Force
Write-Host "  Bundled self-contained FlipperLogin.exe + .NET runtime + FlipperCredentialProvider.dll into $distApp" -ForegroundColor Green

$signEnabled = (-not [string]::IsNullOrWhiteSpace($CertThumbprint)) -or (-not [string]::IsNullOrWhiteSpace($PfxPath))
$signTool = $null
if ($signEnabled) {
    $signTool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName
    if (-not $signTool) {
        throw "signtool.exe not found in Windows Kits 10."
    }

    function Invoke-CodeSign([string]$TargetPath) {
        $args = @("sign", "/fd", "SHA256", "/tr", $TimestampUrl, "/td", "SHA256")
        if (-not [string]::IsNullOrWhiteSpace($CertThumbprint)) {
            $args += @("/sha1", $CertThumbprint)
        } else {
            $args += @("/f", $PfxPath)
            if (-not [string]::IsNullOrWhiteSpace($PfxPassword)) {
                $args += @("/p", $PfxPassword)
            }
        }
        $args += $TargetPath
        & $signTool @args
        if ($LASTEXITCODE -ne 0) {
            throw "signtool failed for $TargetPath (exit code $LASTEXITCODE)."
        }
    }

    Write-Host "`n[3.5/4] Signing Flipper Login PE binaries (SHA-256)..." -ForegroundColor Cyan
    foreach ($bin in @("FlipperCredentialProvider.dll", "FlipperLogin.Core.dll", "FlipperLogin.dll", "FlipperLogin.exe")) {
        $target = Join-Path $distApp $bin
        if (Test-Path $target) {
            Invoke-CodeSign $target
        }
    }
}

# ----------------------------------------------------------------------------
# 4. Build Inno Setup Installer (if Inno Setup is installed)
# ----------------------------------------------------------------------------
if (-not $SkipInstaller) {
    $iscc = @(
        "${env:ProgramFiles}\Inno Setup 7\ISCC.exe",
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
        "${env:LOCALAPPDATA}\Programs\Inno Setup 6\ISCC.exe"
    ) | Where-Object { Test-Path $_ } | Select-Object -First 1

    if ($iscc) {
        Write-Host "`n[4/4] Building Inno Setup installer..." -ForegroundColor Cyan
        $iss = Join-Path $winRoot "installer\FlipperLogin.iss"
        & $iscc $iss
        if ($LASTEXITCODE -ne 0) {
            throw "Inno Setup compilation failed (exit code $LASTEXITCODE)."
        }
        $setupExe = Join-Path $winRoot "dist\FlipperLogin-Setup-1.2.3-x64.exe"
        if ($signEnabled -and (Test-Path $setupExe)) {
            Write-Host "  Signing installer: $setupExe" -ForegroundColor Cyan
            Invoke-CodeSign $setupExe
        }
        Write-Host "  Installer created in $(Join-Path $winRoot 'dist')" -ForegroundColor Green
    } else {
        Write-Host "`n[4/4] Inno Setup not found — skipping installer build." -ForegroundColor Yellow
    }
}

Write-Host "`nFlipper Login for Windows build complete!" -ForegroundColor Green
