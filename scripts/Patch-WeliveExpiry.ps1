[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [string]$ExePath,

  [string]$OutputPath,

  [switch]$Force
)

$ErrorActionPreference = 'Stop'

# WeFlow welive -- build-expiry gate patcher (community hotfix)
# Original hard-coded expiry: 2026-07-31 16:00:00 UTC (unix 1785513600 /
# Windows FILETIME 0x1DD2105A3F0C000). Extends it to 2100-01-01 00:00:00 UTC.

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

function Write-BytesAt {
  param([byte[]]$Target, [int]$Offset, [byte[]]$Value)
  for ($i = 0; $i -lt $Value.Length; $i++) {
    $Target[$Offset + $i] = $Value[$i]
  }
}

$oldUnix = [BitConverter]::GetBytes([int64]1785513600)
$newUnix = [BitConverter]::GetBytes([int64]4102444800) # 2100-01-01 UTC
$oldFtMov = [byte[]](0x48, 0xB9) + [BitConverter]::GetBytes([uint64]0x1DD2105A3F0C000)
$newFtMov = [byte[]](0x48, 0xB9) + [BitConverter]::GetBytes([uint64]0x22F716377640000)

$resolved = (Resolve-Path -LiteralPath $ExePath).Path
$bytes = [System.IO.File]::ReadAllBytes($resolved)
Write-Host "Target : $resolved"
Write-Host "Size   : $($bytes.Length) bytes"
Write-Host "SHA256 : $((Get-FileHash -Algorithm SHA256 -LiteralPath $resolved).Hash)"

$out = $bytes.Clone()
$applied = @()
$notes = @()

$hUnixOld = Find-Pattern -Haystack $bytes -Needle $oldUnix
$hUnixNew = Find-Pattern -Haystack $bytes -Needle $newUnix
if ($hUnixOld.Count -eq 1 -and $hUnixNew.Count -eq 0) {
  Write-BytesAt -Target $out -Offset $hUnixOld[0] -Value $newUnix
  $applied += ('unix expiry i64 at file 0x{0:X} : 1785513600 -> 4102444800 (2100-01-01 UTC)' -f $hUnixOld[0])
} elseif ($hUnixNew.Count -eq 1 -and $hUnixOld.Count -eq 0) {
  $notes += ('unix expiry i64 at file 0x{0:X} : already updated' -f $hUnixNew[0])
} elseif ($hUnixOld.Count -eq 0 -and $hUnixNew.Count -eq 0) {
  $notes += 'unix expiry i64 : not present in this binary (ok for some builds)'
} else {
  throw ("unix expiry i64: unexpected signature counts (original={0}, patched={1}); refusing to patch." -f $hUnixOld.Count, $hUnixNew.Count)
}

$hFtOld = Find-Pattern -Haystack $bytes -Needle $oldFtMov
$hFtNew = Find-Pattern -Haystack $bytes -Needle $newFtMov
if ($hFtOld.Count -eq 1 -and $hFtNew.Count -eq 0) {
  Write-BytesAt -Target $out -Offset $hFtOld[0] -Value $newFtMov
  $applied += ('win FILETIME movabs at file 0x{0:X} : 2026-07-31 -> 2100-01-01 UTC' -f $hFtOld[0])
} elseif ($hFtNew.Count -eq 1 -and $hFtOld.Count -eq 0) {
  $notes += ('win FILETIME movabs at file 0x{0:X} : already updated' -f $hFtNew[0])
} elseif ($hFtOld.Count -eq 0 -and $hFtNew.Count -eq 0) {
  $notes += 'win FILETIME movabs : not present (non-win32-x64 or different codegen)'
} else {
  throw ("win FILETIME movabs: unexpected signature counts (original={0}, patched={1}); refusing to patch." -f $hFtOld.Count, $hFtNew.Count)
}

Write-Host ''
foreach ($a in $applied) { Write-Host "Patch  : $a" }
foreach ($n in $notes) { Write-Host "Note   : $n" }
if ($applied.Count -eq 0) {
  Write-Host 'Result : ALREADY PATCHED (expiry already extended).'
  return
}

if (-not $OutputPath) {
  if (-not $Force) {
    $backup = "$resolved.bak-expiry"
    if (Test-Path -LiteralPath $backup) {
      $backup = "$resolved.bak-expiry-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
    }
    Copy-Item -LiteralPath $resolved -Destination $backup
    Write-Host "Backup : $backup"
  }
  $OutputPath = $resolved
}

$outDir = Split-Path -Parent $OutputPath
if ($outDir -and -not (Test-Path -LiteralPath $outDir)) { New-Item -ItemType Directory -Force -Path $outDir | Out-Null }
[System.IO.File]::WriteAllBytes($OutputPath, $out)
Write-Host "Output : $OutputPath"
Write-Host "SHA256 : $((Get-FileHash -Algorithm SHA256 -LiteralPath $OutputPath).Hash)"
Write-Host 'Result : PATCHED (build expiry extended to 2100-01-01 UTC).'
