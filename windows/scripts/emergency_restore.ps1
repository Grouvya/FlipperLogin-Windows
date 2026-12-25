<#
.SYNOPSIS
    Emergency Recovery Script for Flipper Login on Windows.
    Unregisters the Flipper Login Credential Provider & Filter and restores default Windows login.
.DESCRIPTION
    Run from an elevated PowerShell prompt (or Windows Safe Mode / Recovery Command Prompt):
        powershell -ExecutionPolicy Bypass -File emergency_restore.ps1
#>

param(
    [switch]$WipeVault
)

$ErrorActionPreference = "Continue"

$providerClsid = "{8E4C7A91-5F2B-4D83-9C1E-7A4F2B8D6E10}"
$filterClsid   = "{8E4C7A92-5F2B-4D83-9C1E-7A4F2B8D6E10}"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
    Write-Error "Please run this script as Administrator."
    exit 1
}

Write-Host "Restoring default Windows Login..." -ForegroundColor Cyan

$regPaths = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$providerClsid",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Provider Filters\$filterClsid",
    "HKLM:\SOFTWARE\Classes\CLSID\$providerClsid",
    "HKLM:\SOFTWARE\Classes\CLSID\$filterClsid"
)

foreach ($path in $regPaths) {
    if (Test-Path $path) {
        Remove-Item -Path $path -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "  Removed: $path" -ForegroundColor Green
    }
}

if ($WipeVault) {
    $vaultDir = Join-Path $env:ProgramData "FlipperLogin\vault"
    if (Test-Path $vaultDir) {
        Remove-Item -Path "$vaultDir\*.cred" -Force -ErrorAction SilentlyContinue
        Write-Host "  Wiped DPAPI vault credentials in $vaultDir" -ForegroundColor Yellow
    }
}

Write-Host "`nDone! Standard Windows Password & PIN login has been restored." -ForegroundColor Green
