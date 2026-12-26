param(
  [string]$Origin = 'chrome-extension://jpmpnboljflcmchcdcigeaipjminkojc/'
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$hostCmd = Join-Path $here 'native-host-launcher.cmd'
$manifestPath = Join-Path $here 'com.pcl.scan_helper.json'
if (-not (Test-Path -LiteralPath $hostCmd)) {
  throw "native-host-launcher.cmd not found in $here"
}
$manifest = [ordered]@{
  name = 'com.pcl.scan_helper'
  description = 'PCL Downloader local scan helper launcher'
  path = $hostCmd
  type = 'stdio'
  allowed_origins = @($Origin)
}
$json = $manifest | ConvertTo-Json -Depth 4
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($manifestPath, $json, $utf8NoBom)
foreach ($key in @(
  'HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\com.pcl.scan_helper',
  'HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.pcl.scan_helper'
)) {
  New-Item -Path $key -Force | Out-Null
  Set-ItemProperty -Path $key -Name '(default)' -Value $manifestPath
}
Write-Host "[PCL] Native host registered: $manifestPath"
