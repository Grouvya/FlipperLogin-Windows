<#
.SYNOPSIS
    Packages Flipper Login for Windows (self-contained .NET + native Credential Provider DLL)
    into an MSIX package (windows\dist\FlipperLogin-1.2.3-x64.msix) for Microsoft Store submission.
#>

param(
    [string]$PackageName = "",
    [string]$Publisher = "",
    [string]$PublisherDisplayName = "",
    [string]$Version = "1.2.3.0"
)

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Drawing

$winRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$repoRoot = Split-Path -Parent $winRoot
$distApp = Join-Path $winRoot "dist\app"
$msixDir = Join-Path $winRoot "msix"
$stageDir = Join-Path $winRoot "dist\msix_stage"
$outMsix = Join-Path $winRoot "dist\FlipperLogin-$($Version -replace '\.0$','')-x64.msix"

if (-not (Test-Path (Join-Path $distApp "FlipperLogin.exe"))) {
    throw "FlipperLogin.exe not found in $distApp. Build/publish the app first."
}

$makeappx = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\makeappx.exe" -ErrorAction SilentlyContinue |
    Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName
if (-not $makeappx) {
    throw "makeappx.exe not found in Windows Kits 10."
}

if (Test-Path $stageDir) {
    Remove-Item $stageDir -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $stageDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $stageDir "Assets") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $stageDir "scripts") | Out-Null

# Copy app payload (excluding PDBs to keep MSIX lean)
Get-ChildItem -Path $distApp -Force | Where-Object { $_.Extension -ne ".pdb" } | ForEach-Object {
    Copy-Item -Path $_.FullName -Destination (Join-Path $stageDir $_.Name) -Recurse -Force
}
Copy-Item -Path (Join-Path $winRoot "scripts\emergency_restore.ps1") -Destination (Join-Path $stageDir "scripts\emergency_restore.ps1") -Force

# Generate required MSIX logo assets from icon.png
$iconSrcPath = Join-Path $repoRoot "icon.png"
function Save-MsixLogo([int]$size, [string]$destPath) {
    $bmp = New-Object System.Drawing.Bitmap($size, $size)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.Clear([System.Drawing.Color]::Transparent)
    $src = [System.Drawing.Image]::FromFile($iconSrcPath)
    $g.DrawImage($src, 0, 0, $size, $size)
    $src.Dispose()
    $g.Dispose()
    $bmp.Save($destPath, [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
}

Save-MsixLogo 50  (Join-Path $stageDir "Assets\StoreLogo.png")
Save-MsixLogo 44  (Join-Path $stageDir "Assets\Square44x44Logo.png")
Save-MsixLogo 150 (Join-Path $stageDir "Assets\Square150x150Logo.png")

# Copy and optionally patch AppxManifest.xml
$manifestText = Get-Content (Join-Path $msixDir "AppxManifest.xml") -Raw
if (-not [string]::IsNullOrWhiteSpace($PackageName)) {
    $manifestText = $manifestText -replace 'Name="[^"]+"', "Name=`"$PackageName`""
}
if (-not [string]::IsNullOrWhiteSpace($Publisher)) {
    $manifestText = $manifestText -replace 'Publisher="[^"]+"', "Publisher=`"$Publisher`""
}
if (-not [string]::IsNullOrWhiteSpace($PublisherDisplayName)) {
    $manifestText = $manifestText -replace '<PublisherDisplayName>[^<]+</PublisherDisplayName>', "<PublisherDisplayName>$PublisherDisplayName</PublisherDisplayName>"
}
$manifestText = $manifestText -replace '(\s)Version="[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+"', "`$1Version=`"$Version`""
[System.IO.File]::WriteAllText((Join-Path $stageDir "AppxManifest.xml"), $manifestText, [System.Text.UTF8Encoding]::new($false))

if (Test-Path $outMsix) {
    Remove-Item $outMsix -Force
}

Write-Host "Packing MSIX with makeappx.exe..." -ForegroundColor Cyan
& $makeappx pack /d $stageDir /p $outMsix /o
if ($LASTEXITCODE -ne 0) {
    throw "makeappx.exe failed with exit code $LASTEXITCODE."
}

Remove-Item $stageDir -Recurse -Force
$item = Get-Item $outMsix
Write-Host "Created MSIX: $($item.FullName) ($($item.Length) bytes)" -ForegroundColor Green
