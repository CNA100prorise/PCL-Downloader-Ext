param(
  [string]$ProfileName = 'pcl-ext-edge-test-profile',
  [int]$Port = 9333
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$edge = 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
if (-not (Test-Path -LiteralPath $edge)) { throw "Edge not found: $edge" }

Get-CimInstance Win32_Process -Filter "Name='msedge.exe'" |
  Where-Object { $_.CommandLine -match "remote-debugging-port=$Port" } |
  ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Start-Sleep -Milliseconds 800

$profile = Join-Path $env:TEMP $ProfileName
if (Test-Path -LiteralPath $profile) { Remove-Item -LiteralPath $profile -Recurse -Force }
New-Item -ItemType Directory -Path (Join-Path $profile 'Default') -Force | Out-Null

# Do not use CDP Browser.setDownloadBehavior(downloadPath): on Edge 159 it makes
# chrome.downloads.download() ignore its filename option. Use the profile pref instead.
$prefs = @{
  download = @{
    default_directory = (Join-Path $root '.e2e-downloads')
    prompt_for_download = $false
    directory_upgrade = $true
  }
}
$json = $prefs | ConvertTo-Json -Depth 5
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[IO.File]::WriteAllText((Join-Path $profile 'Default\Preferences'), $json, $utf8NoBom)

$args = @(
  '--headless=new', "--remote-debugging-port=$Port", "--user-data-dir=$profile",
  "--disable-extensions-except=$root", "--load-extension=$root",
  '--no-first-run', '--no-default-browser-check',
  '--disable-features=msEdgeFirstRunExperience,msEdgeSidebarV2',
  '--window-size=1200,900', 'about:blank'
)
$stderr = Join-Path $env:TEMP 'pcl-ext-edge-stderr.log'
$stdout = Join-Path $env:TEMP 'pcl-ext-edge-stdout.log'
$proc = Start-Process -FilePath $edge -ArgumentList $args -PassThru -RedirectStandardError $stderr -RedirectStandardOutput $stdout
$ready = $false
for ($i = 0; $i -lt 30; $i++) {
  Start-Sleep -Milliseconds 500
  if ($proc.HasExited) { throw "Edge exited early with code $($proc.ExitCode)" }
  try {
    $version = Invoke-RestMethod "http://127.0.0.1:$Port/json/version" -TimeoutSec 2
    $ready = $true
    break
  } catch {}
}
if (-not $ready) { throw "Edge CDP did not come up on port $Port" }
Write-Output "Edge ready: $($version.Browser) (pid $($proc.Id), profile $profile, port $Port)"
