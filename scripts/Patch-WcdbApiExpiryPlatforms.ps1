[CmdletBinding()]
param(
  [string]$Root = '',
  [switch]$Force
)

$ErrorActionPreference = 'Stop'

if (-not $Root) {
  $scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
  $Root = Split-Path -Parent $scriptDir
}

# Disable remaining 2026-09-30 build-expiry gates in non-x64 / Linux main WCDB libraries.
# Windows x64 is handled separately by Patch-WcdbApiExpiry.ps1.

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

function Patch-File {
  param(
    [string]$Path,
    [object[]]$Patches
  )

  if (-not (Test-Path -LiteralPath $Path)) {
    throw "missing file: $Path"
  }

  $resolved = (Resolve-Path -LiteralPath $Path).Path
  $bytes = [System.IO.File]::ReadAllBytes($resolved)
  Write-Host ""
  Write-Host "Target : $resolved"
  Write-Host "SHA256 : $((Get-FileHash -Algorithm SHA256 -LiteralPath $resolved).Hash)"

  $out = $bytes.Clone()
  $applied = @()
  $notes = @()

  foreach ($p in $Patches) {
    $hOld = Find-Pattern -Haystack $bytes -Needle $p.Old
    $hNew = Find-Pattern -Haystack $bytes -Needle $p.New
    if ($hOld.Count -eq 1 -and $hNew.Count -eq 0) {
      for ($i = 0; $i -lt $p.New.Length; $i++) { $out[$hOld[0] + $i] = $p.New[$i] }
      $applied += ('{0} at file 0x{1:X}' -f $p.Name, $hOld[0])
    } elseif ($hNew.Count -eq 1 -and $hOld.Count -eq 0) {
      $notes += ('{0} : already patched' -f $p.Name)
    } else {
      throw ("{0}: unexpected signature counts (original={1}, patched={2}) in {3}" -f $p.Name, $hOld.Count, $hNew.Count, $resolved)
    }
  }

  foreach ($a in $applied) { Write-Host "Patch  : $a" }
  foreach ($n in $notes) { Write-Host "Note   : $n" }
  if ($applied.Count -eq 0) {
    Write-Host 'Result : ALREADY PATCHED'
    return
  }

  if (-not $Force) {
    $backup = "$resolved.bak-expiry"
    if (Test-Path -LiteralPath $backup) {
      $backup = "$resolved.bak-expiry-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
    }
    Copy-Item -LiteralPath $resolved -Destination $backup
    Write-Host "Backup : $backup"
  }

  [System.IO.File]::WriteAllBytes($resolved, $out)
  Write-Host "SHA256 : $((Get-FileHash -Algorithm SHA256 -LiteralPath $resolved).Hash)"
  Write-Host 'Result : PATCHED'
}

# Linux x64: NOP the expiry branches so InitProtection / wcdb_init continue.
Patch-File -Path (Join-Path $Root 'resources\wcdb\linux\x64\libwcdb_api.so') -Patches @(
  @{
    Name = 'linux InitProtection(-101) jg'
    Old  = [byte[]](0x48,0x3D,0x7F,0xA2,0xBD,0x6A,0x7F,0x18)
    New  = [byte[]](0x48,0x3D,0x7F,0xA2,0xBD,0x6A,0x90,0x90)
  },
  @{
    Name = 'linux wcdb_init(-1000) jl'
    Old  = [byte[]](0x48,0x39,0xC3,0x7C,0x1F,0x31,0xC0)
    New  = [byte[]](0x48,0x39,0xC3,0x90,0x90,0x31,0xC0)
  }
)

# Windows ARM64 main DLL: convert b.le expiry checks into unconditional success branches.
Patch-File -Path (Join-Path $Root 'resources\wcdb\win32\arm64\wcdb_api.dll') -Patches @(
  @{
    Name = 'arm64 InitProtection(-101) b.le'
    Old  = [byte[]](0x1F,0x00,0x08,0xEB,0x8D,0x00,0x00,0x54)
    New  = [byte[]](0x1F,0x00,0x08,0xEB,0x04,0x00,0x00,0x14)
  },
  @{
    Name = 'arm64 wcdb_init(-1000) b.le'
    Old  = [byte[]](0x1F,0x00,0x14,0xEB,0x0D,0x04,0x00,0x54)
    New  = [byte[]](0x1F,0x00,0x14,0xEB,0x20,0x00,0x00,0x14)
  }
)

# macOS universal dylib (arm64 slice in this tree): same b.le -> b rewrite.
Patch-File -Path (Join-Path $Root 'resources\wcdb\macos\universal\libwcdb_api.dylib') -Patches @(
  @{
    Name = 'macos InitProtection(-101) b.le'
    Old  = [byte[]](0x1F,0x00,0x08,0xEB,0x8D,0x00,0x00,0x54)
    New  = [byte[]](0x1F,0x00,0x08,0xEB,0x04,0x00,0x00,0x14)
  },
  @{
    Name = 'macos wcdb_init(-1000) b.le'
    Old  = [byte[]](0x1F,0x00,0x13,0xEB,0x8D,0x06,0x00,0x54)
    New  = [byte[]](0x1F,0x00,0x13,0xEB,0x34,0x00,0x00,0x14)
  }
)
