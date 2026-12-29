[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [string]$DllPath,

  [string]$OutputPath,

  [switch]$Force
)

$ErrorActionPreference = 'Stop'

# WeFlow welive-bundled wcdb_api.dll -- build-expiry gate patcher
# Obfuscated export build used by welive.exe ("native transport challenge").
# Original hard-coded expiry: 2026-07-31 16:00:00 UTC, stored as unix*1e7
# ticks (0x3F6F26CEB24000). Returns status -101 when now >= expiry.
# Extends the constant to 2100-01-01 00:00:00 UTC.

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

$oldTicks = [BitConverter]::GetBytes([uint64]17855136000000000) # 1785513600 * 1e7
$newTicks = [BitConverter]::GetBytes([uint64]41024448000000000) # 4102444800 * 1e7
$oldMov = [byte[]](0x48, 0xB9) + $oldTicks
$newMov = [byte[]](0x48, 0xB9) + $newTicks

$resolved = (Resolve-Path -LiteralPath $DllPath).Path
$bytes = [System.IO.File]::ReadAllBytes($resolved)
Write-Host "Target : $resolved"
Write-Host "Size   : $($bytes.Length) bytes"
Write-Host "SHA256 : $((Get-FileHash -Algorithm SHA256 -LiteralPath $resolved).Hash)"

$out = $bytes.Clone()
$applied = @()
$notes = @()

$hMovOld = Find-Pattern -Haystack $bytes -Needle $oldMov
$hMovNew = Find-Pattern -Haystack $bytes -Needle $newMov
if ($hMovOld.Count -ge 1 -and $hMovNew.Count -eq 0) {
  foreach ($off in $hMovOld) {
    Write-BytesAt -Target $out -Offset $off -Value $newMov
    $applied += ('movabs rcx,ticks at file 0x{0:X} : 2026-07-31 -> 2100-01-01 UTC' -f $off)
  }
} elseif ($hMovNew.Count -ge 1 -and $hMovOld.Count -eq 0) {
  $notes += ('movabs rcx,ticks : already updated ({0} site(s))' -f $hMovNew.Count)
} elseif ($hMovOld.Count -eq 0 -and $hMovNew.Count -eq 0) {
  $notes += 'movabs rcx,ticks : not present (arm64/data-only build?)'
} else {
  throw ("movabs ticks: unexpected signature counts (original={0}, patched={1}); refusing to patch." -f $hMovOld.Count, $hMovNew.Count)
}

# Prefer rewriting remaining raw tick constants (covers arm64 immediates in .rdata/.text)
$hRawOld = Find-Pattern -Haystack $out -Needle $oldTicks
$hRawNew = Find-Pattern -Haystack $out -Needle $newTicks
if ($hRawOld.Count -ge 1) {
  foreach ($off in $hRawOld) {
    Write-BytesAt -Target $out -Offset $off -Value $newTicks
    $applied += ('raw unix*1e7 ticks at file 0x{0:X} : 2026-07-31 -> 2100-01-01 UTC' -f $off)
  }
} elseif ($hRawNew.Count -ge 1) {
  $notes += ('raw unix*1e7 ticks : already updated ({0} site(s))' -f $hRawNew.Count)
} else {
  if ($applied.Count -eq 0) {
    throw 'No expiry tick constants found; refusing to patch unknown binary.'
  }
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
Write-Host 'Result : PATCHED (bundled wcdb -101 expiry extended to 2100-01-01 UTC).'
