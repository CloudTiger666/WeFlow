[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [string]$DllPath,

  [string]$OutputPath,

  [switch]$Force
)

$ErrorActionPreference = 'Stop'

# WeFlow welive-bundled wcdb_api.dll (win32/x64) -- native challenge -1008 patcher
# After the 2026-07-31 expiry gate, this build still returns -1008 when a
# secondary integrity/protection helper fails. Force those helpers to succeed
# so welive can load the native backend.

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

$resolved = (Resolve-Path -LiteralPath $DllPath).Path
$bytes = [System.IO.File]::ReadAllBytes($resolved)
Write-Host "Target : $resolved"
Write-Host "Size   : $($bytes.Length) bytes"
Write-Host "SHA256 : $((Get-FileHash -Algorithm SHA256 -LiteralPath $resolved).Hash)"

$out = $bytes.Clone()
$applied = @()
$notes = @()

# Helper at file 0x44B0: original prologue 40 53 48 81 EC 80 00 00 00
$helperOff = 0x44B0
$helperOrig = [byte[]](0x40, 0x53, 0x48, 0x81, 0xEC, 0x80, 0x00, 0x00, 0x00)
$helperStub = [byte[]](0xB0, 0x01, 0xC3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90) # mov al,1; ret
$helperNow = $bytes[$helperOff..($helperOff + 8)]
if ((Compare-Object $helperNow $helperOrig -SyncWindow 0) -eq $null) {
  Write-BytesAt -Target $out -Offset $helperOff -Value $helperStub
  $applied += ('helper 0x50b0 at file 0x{0:X} : stub mov al,1; ret' -f $helperOff)
} elseif ((Compare-Object $helperNow $helperStub -SyncWindow 0) -eq $null) {
  $notes += ('helper 0x50b0 at file 0x{0:X} : already stubbed' -f $helperOff)
} else {
  throw ('helper 0x50b0: unexpected bytes at 0x{0:X}: {1}' -f $helperOff, (($helperNow | ForEach-Object { '{0:X2}' -f $_ }) -join ' '))
}

# Status function at file 0x48E0: original prologue 48 83 EC 28
$statusOff = 0x48E0
$statusOrig = [byte[]](0x48, 0x83, 0xEC, 0x28)
$statusStub = [byte[]](0x33, 0xC0, 0xC3, 0x90) # xor eax,eax; ret
$statusNow = $bytes[$statusOff..($statusOff + 3)]
if ((Compare-Object $statusNow $statusOrig -SyncWindow 0) -eq $null) {
  Write-BytesAt -Target $out -Offset $statusOff -Value $statusStub
  $applied += ('status fn 0x54E0 at file 0x{0:X} : stub xor eax,eax; ret' -f $statusOff)
} elseif ((Compare-Object $statusNow $statusStub -SyncWindow 0) -eq $null) {
  $notes += ('status fn 0x54E0 at file 0x{0:X} : already stubbed' -f $statusOff)
} else {
  throw ('status fn 0x54E0: unexpected bytes at 0x{0:X}: {1}' -f $statusOff, (($statusNow | ForEach-Object { '{0:X2}' -f $_ }) -join ' '))
}

# Remaining challenge sites: test al,al; jne +0x0A; mov eax,-1008
$jneOld = [byte[]](0x84, 0xC0, 0x75, 0x0A, 0xB8, 0x10, 0xFC, 0xFF, 0xFF)
$jneNew = [byte[]](0x84, 0xC0, 0xEB, 0x0A, 0xB8, 0x10, 0xFC, 0xFF, 0xFF)
$hOld = Find-Pattern -Haystack $bytes -Needle $jneOld
$hNew = Find-Pattern -Haystack $bytes -Needle $jneNew
if ($hOld.Count -ge 1 -and $hNew.Count -eq 0) {
  foreach ($off in $hOld) {
    Write-BytesAt -Target $out -Offset $off -Value $jneNew
    $applied += ('challenge jne->jmp at file 0x{0:X}' -f $off)
  }
} elseif ($hNew.Count -ge 1 -and $hOld.Count -eq 0) {
  $notes += ('challenge jne->jmp : already patched ({0} site(s))' -f $hNew.Count)
} elseif ($hOld.Count -eq 0 -and $hNew.Count -eq 0) {
  throw 'challenge jne sites: none found; refusing to patch unknown binary.'
} else {
  throw ('challenge jne sites: mixed original={0} patched={1}; refusing to patch.' -f $hOld.Count, $hNew.Count)
}

Write-Host ''
foreach ($a in $applied) { Write-Host "Patch  : $a" }
foreach ($n in $notes) { Write-Host "Note   : $n" }
if ($applied.Count -eq 0) {
  Write-Host 'Result : ALREADY PATCHED (-1008 gates disabled).'
  return
}

if (-not $OutputPath) {
  if (-not $Force) {
    $backup = "$resolved.bak-1008"
    if (Test-Path -LiteralPath $backup) {
      $backup = "$resolved.bak-1008-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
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
Write-Host 'Result : PATCHED (-1008 native challenge gates disabled).'
