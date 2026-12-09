# PipelineGuard AI - Windows Automated Installer
$ErrorActionPreference = "Stop"

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "   PIPELINEGUARD AI - WINDOWS INSTALLER " -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan

# 1. Detect Python
$py = "python"
if (-not (Get-Command $py -ErrorAction SilentlyContinue)) {
    if (Get-Command "py" -ErrorAction SilentlyContinue) {
        $py = "py"
    } elseif (Get-Command "python3" -ErrorAction SilentlyContinue) {
        $py = "python3"
    } else {
        Write-Host "Error: Python 3.9+ is required. Please install Python from https://www.python.org" -ForegroundColor Red
        Exit 1
    }
}
$ver = & $py --version
Write-Host "[+] Detected Python: $ver" -ForegroundColor Green

# 2. Locate Wheel or Source Folder
$dir = Split-Path -Parent $PSCommandPath
if (-not $dir) { $dir = (Get-Location).Path }

$wheel = Get-ChildItem -Path "$dir\dist\*.whl" -ErrorAction SilentlyContinue | Select-Object -First 1

if ($wheel) {
    Write-Host "[+] Installing from wheel: $($wheel.Name)..." -ForegroundColor Cyan
    & $py -m pip install --upgrade --user $wheel.FullName
} else {
    Write-Host "[+] Installing from directory: $dir..." -ForegroundColor Cyan
    & $py -m pip install --upgrade --user $dir
}

# 3. Add User Scripts Folder to Windows User PATH
$userScripts = & $py -c "import site, os; print(os.path.join(site.USER_BASE, 'Scripts'))"
if ($userScripts -and (Test-Path $userScripts)) {
    $currentPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if ($currentPath -notlike "*$userScripts*") {
        $newPath = $currentPath + ";" + $userScripts
        [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
        Write-Host "[+] Added $userScripts to User PATH." -ForegroundColor Green
    }
    $env:Path = $userScripts + ";" + $env:Path
}

Write-Host ""
Write-Host "[SUCCESS] PipelineGuard AI is installed and registered in your PATH." -ForegroundColor Green
Write-Host ""
Write-Host "To protect any repository:" -ForegroundColor Cyan
Write-Host "  1. cd C:\path\to\your\git\project" -ForegroundColor White
Write-Host "  2. pipelineguard init" -ForegroundColor White
Write-Host "  3. pipelineguard scan" -ForegroundColor White
Write-Host "  4. pipelineguard serve --port 8765" -ForegroundColor White
Write-Host ""
