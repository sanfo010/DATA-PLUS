$ErrorActionPreference = 'Stop'

Write-Host 'DataPlus physical WireGuard readiness check'

$wsl = Get-Command wsl.exe -ErrorAction SilentlyContinue
if (-not $wsl) {
  Write-Host 'FAIL: wsl.exe is unavailable'
  exit 1
}
Write-Host 'PASS: wsl.exe is available'

$wg = Get-Command wg.exe -ErrorAction SilentlyContinue
if ($wg) {
  Write-Host 'PASS: Windows wg.exe is available'
} else {
  Write-Host 'INFO: wg.exe is not on PATH; use the official WireGuard app or add the tools directory'
}

# A failed WSL launch, empty output or failed ip query must never count as
# evidence of a stopped interface. Avoid parsing the UTF-16 distro list.
$check = 'set -e; grep -qi microsoft-standard-WSL2 /proc/sys/kernel/osrelease; command -v wg >/dev/null; ip link show >/dev/null; test -d /sys/class/net/lo; if test -e /sys/class/net/wgdpdev0 || test -e /sys/class/net/wgdataplus; then echo busy; else echo clear; fi'
try {
  $state = (& wsl.exe --distribution Ubuntu --exec bash -ec $check | Out-String).Trim()
  if ($LASTEXITCODE -ne 0) { throw 'WSL probe failed' }
} catch {
  Write-Host 'FAIL - Unable to verify the Ubuntu WSL2 kernel, wg, ip and interface inventory.'
  exit 1
}
if ($state -eq 'busy') {
  Write-Host 'STOP - A lab interface already exists. Its state has been preserved.'
  exit 2
}
if ($state -ne 'clear') {
  Write-Host 'FAIL - The state of the lab interfaces is unknown.'
  exit 1
}
Write-Host 'PASS - Ubuntu WSL2, wg and ip are available. Neither lab interface is present.'
Write-Host 'No route or firewall rule changed. Physical connectivity remains untested.'
exit 0
