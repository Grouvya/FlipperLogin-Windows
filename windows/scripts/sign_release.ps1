<#
.SYNOPSIS
    Signs Flipper Login PE binaries and recompiles + signs FlipperLogin-Setup-1.2.3-x64.exe
    using a Microsoft Trusted Root Program code-signing certificate (SHA-256).
#>

param(
    [string]$CertThumbprint = "",
    [string]$PfxPath = "",
    [string]$PfxPassword = "",
    [string]$TimestampUrl = "http://timestamp.digicert.com"
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($CertThumbprint) -and [string]::IsNullOrWhiteSpace($PfxPath)) {
    throw "Provide either -CertThumbprint <thumbprint> or -PfxPath <path-to-pfx>."
}

$signTool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
    Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName
if (-not $signTool) {
    throw "signtool.exe not found in Windows Kits 10."
}

$winRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$distApp = Join-Path $winRoot "dist\app"
$iss = Join-Path $winRoot "installer\FlipperLogin.iss"
$setupExe = Join-Path $winRoot "dist\FlipperLogin-Setup-1.2.5-x64.exe"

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

Write-Host "Signing Flipper Login PE binaries..." -ForegroundColor Cyan
foreach ($bin in @("FlipperCredentialProvider.dll", "FlipperLogin.Core.dll", "FlipperLogin.dll", "FlipperLogin.exe")) {
    $target = Join-Path $distApp $bin
    if (Test-Path $target) {
        Invoke-CodeSign $target
    }
}

$iscc = @(
    "${env:ProgramFiles}\Inno Setup 7\ISCC.exe",
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "${env:LOCALAPPDATA}\Programs\Inno Setup 6\ISCC.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1

if (-not $iscc) {
    throw "Inno Setup (ISCC.exe) not found."
}

Write-Host "Rebuilding installer with signed binaries..." -ForegroundColor Cyan
& $iscc $iss
if ($LASTEXITCODE -ne 0) {
    throw "ISCC.exe failed (exit code $LASTEXITCODE)."
}

Write-Host "Signing installer: $setupExe" -ForegroundColor Cyan
Invoke-CodeSign $setupExe

Write-Host "`nVerifying signature..." -ForegroundColor Cyan
& $signTool verify /pa $setupExe
if ($LASTEXITCODE -ne 0) {
    throw "Signature verification failed."
}

Write-Host "Done! Signed installer ready: $setupExe" -ForegroundColor Green
