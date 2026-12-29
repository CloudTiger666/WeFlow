[CmdletBinding()]
param(
  [string]$DllPath = '',
  [switch]$Force
)

$ErrorActionPreference = 'Stop'

if (-not $DllPath) {
  $scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
  $DllPath = Join-Path (Split-Path -Parent $scriptDir) 'resources\welive\win32\arm64\resources\win32\arm64\wcdb_api.dll'
}

# welive win32/arm64 bundled wcdb_api.dll: skip -1008 helper failures after the
# 2026-07-31 expiry ticks have already been extended.

function Find-Pattern {
  param([byte[]]$Haystack, [byte[]]$Needle)
  $hits = New-Object System.Collections.Generic.List[int]
  $limit = $Haystack.Length - $Needle.Length
  for ($i = 0; $i -le $limit; $i++) {
    if ($Haystack[$i] -ne $Needle[0]) { continue }
    $ok = $true
    for ($j = 1; $j -lt $Needle.Length; $j++) {
      if ($Haystack[$i + $j] -ne $Needle[$j]) { $ok = $false; break }
    }
    if ($ok) { $hits.Add($i) }
  }
  return ,$hits
}

$resolved = (Resolve-Path -LiteralPath $DllPath).Path
$bytes = [System.IO.File]::ReadAllBytes($resolved)
Write-Host "Target : $resolved"
Write-Host "SHA256 : $((Get-FileHash -Algorithm SHA256 -LiteralPath $resolved).Hash)"

$patches = @(
  @{
    Name = 'challenge tbnz #1'
    Old  = [byte[]](0x9F,0xFE,0xFF,0x97,0xA0,0x00,0x00,0x37)
    New  = [byte[]](0x9F,0xFE,0xFF,0x97,0x05,0x00,0x00,0x14)
  },
  @{
    Name = 'challenge tbnz #2'
    Old  = [byte[]](0xA1,0x76,0xFF,0x97,0x60,0x00,0x00,0x37)
    New  = [byte[]](0xA1,0x76,0xFF,0x97,0x03,0x00,0x00,0x14)
  },
  @{
    Name = 'challenge tbnz #3'
    Old  = [byte[]](0x7B,0x74,0xFF,0x97,0xC0,0x00,0x00,0x37)
    New  = [byte[]](0x7B,0x74,0xFF,0x97,0x06,0x00,0x00,0x14)
  }
)

$out = $bytes.Clone()
$applied = @()
$notes = @()
foreach ($p in $patches) {
  $hOld = Find-Pattern -Haystack $bytes -Needle $p.Old
  $hNew = Find-Pattern -Haystack $bytes -Needle $p.New
  if ($hOld.Count -eq 1 -and $hNew.Count -eq 0) {
    for ($i = 0; $i -lt $p.New.Length; $i++) { $out[$hOld[0] + $i] = $p.New[$i] }
    $applied += ('{0} at file 0x{1:X}' -f $p.Name, $hOld[0])
  } elseif ($hNew.Count -eq 1 -and $hOld.Count -eq 0) {
    $notes += ('{0} : already patched' -f $p.Name)
  } else {
    throw ("{0}: unexpected signature counts (original={1}, patched={2})" -f $p.Name, $hOld.Count, $hNew.Count)
  }
}

foreach ($a in $applied) { Write-Host "Patch  : $a" }
foreach ($n in $notes) { Write-Host "Note   : $n" }
if ($applied.Count -eq 0) {
  Write-Host 'Result : ALREADY PATCHED'
  return
}

if (-not $Force) {
  $backup = "$resolved.bak-1008"
  if (Test-Path -LiteralPath $backup) {
    $backup = "$resolved.bak-1008-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
  }
  Copy-Item -LiteralPath $resolved -Destination $backup
  Write-Host "Backup : $backup"
}

[System.IO.File]::WriteAllBytes($resolved, $out)
Write-Host "SHA256 : $((Get-FileHash -Algorithm SHA256 -LiteralPath $resolved).Hash)"
Write-Host 'Result : PATCHED (-1008 challenge branches forced to success).'
