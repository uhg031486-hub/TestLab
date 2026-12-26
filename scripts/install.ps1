$ErrorActionPreference = "Stop"

$Repo = "uhg031486-hub/TestLab"
$InstallRoot = Join-Path $env:USERPROFILE ".testlab"
$BinDir = Join-Path $InstallRoot "bin"
$AdaptersDir = Join-Path $InstallRoot "adapters"
$AssetName = $null

New-Item -ItemType Directory -Force -Path $BinDir, $AdaptersDir | Out-Null

Write-Host "Installing TestLab to $InstallRoot ..." -ForegroundColor Cyan

try {
  $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "TestLab-Installer" }
  $asset = $release.assets | Where-Object { $_.name -like "*windows-msvc*.zip" } | Select-Object -First 1
  if ($null -eq $asset) {
    throw "No Windows release asset found yet."
  }
  $tmpZip = Join-Path $env:TEMP $asset.name
  $tmpDir = Join-Path $env:TEMP ("testlab_install_" + [guid]::NewGuid().ToString("N"))
  Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $tmpZip -UseBasicParsing
  Expand-Archive -Path $tmpZip -DestinationPath $tmpDir -Force
  $exe = Get-ChildItem -Path $tmpDir -Recurse -Filter "testlab.exe" | Select-Object -First 1
  $adp = Get-ChildItem -Path $tmpDir -Recurse -Directory -Filter "adapters" | Select-Object -First 1
  Copy-Item $exe.FullName (Join-Path $BinDir "testlab.exe") -Force
  if ($adp) { Copy-Item (Join-Path $adp.FullName "*.json") $AdaptersDir -Force }
  Remove-Item $tmpZip, $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
  Write-Host "Installed $($release.tag_name) binary from GitHub Releases." -ForegroundColor Green
} catch {
  Write-Warning "Prebuilt release download unavailable ($($_.Exception.Message)). Falling back to building from source via cargo..."
  if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    throw "cargo not found. Install Rust from https://rustup.rs/ or download a release manually from https://github.com/$Repo/releases"
  }
  $srcDir = Join-Path $env:TEMP ("testlab_src_" + [guid]::NewGuid().ToString("N"))
  git clone --depth 1 "https://github.com/$Repo.git" $srcDir
  Push-Location $srcDir
  cargo build --release
  Pop-Location
  Copy-Item (Join-Path $srcDir "target\release\testlab.exe") (Join-Path $BinDir "testlab.exe") -Force
  Copy-Item (Join-Path $srcDir "adapters\*.json") $AdaptersDir -Force
  Remove-Item $srcDir -Recurse -Force -ErrorAction SilentlyContinue
  Write-Host "Built and installed TestLab from source." -ForegroundColor Green
}

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not ($userPath -split ";" | Where-Object { $_ -eq $BinDir })) {
  [Environment]::SetEnvironmentVariable("Path", "$userPath;$BinDir", "User")
  Write-Host "Added $BinDir to User PATH (restart your terminal to use 'testlab' directly)." -ForegroundColor Yellow
}

Write-Host ""
Write-Host "Done! Verify with:  $BinDir\testlab.exe --version" -ForegroundColor Green
Write-Host "MCP config:  { `"mcpServers`": { `"testlab`": { `"command`": `"testlab`", `"args`": [`"mcp`"] } } }"
