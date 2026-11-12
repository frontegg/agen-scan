<#
agen-scan collector for Windows. NOT TESTED on a Windows device yet.

Copies AI coding assistant transcripts of this device into one bundle for the
agen-scan scanner. It is read-only and copies from a fixed allowlist of paths.
It never copies a credential file.

  .\collect.ps1 -Out C:\agen-scan [-Days 30] [-MaxMb 200] [-AllUsers]

Run as the user: collects that user. Run as SYSTEM or an administrator with
-AllUsers: collects every profile. The bundle holds prompt text. Write it only
to a place that the admin owns. The MCP server inventory is not collected on
Windows in this version.
#>
param(
  [Parameter(Mandatory = $true)][string]$Out,
  [int]$Days = 30,
  [int]$MaxMb = 200,
  [switch]$AllUsers
)
$ErrorActionPreference = 'Stop'
$Version = '0.1.0'
$Stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$HostName = ($env:COMPUTERNAME -replace '[^A-Za-z0-9._-]', '_')
New-Item -ItemType Directory -Force -Path $Out | Out-Null

function Copy-Recent($Source, $Filter, $Dest, [ref]$Used) {
  if (-not (Test-Path $Source)) { return $false }
  $cut = (Get-Date).AddDays(-$Days)
  $truncated = $false
  $items = Get-ChildItem -Path $Source -Recurse -File -Filter $Filter |
    Where-Object { $_.LastWriteTime -gt $cut } | Sort-Object LastWriteTime -Descending
  foreach ($item in $items) {
    if ($Used.Value -ge $MaxMb * 1MB) { $truncated = $true; break }
    $rel = $item.FullName.Substring($Source.Length).TrimStart('\')
    $target = Join-Path $Dest $rel
    New-Item -ItemType Directory -Force -Path (Split-Path $target) | Out-Null
    Copy-Item -LiteralPath $item.FullName -Destination $target
    $Used.Value += $item.Length
  }
  return $truncated
}

function Collect-Home($HomeDir, $User) {
  $cc = Join-Path $HomeDir '.claude\projects'
  $cx = Join-Path $HomeDir '.codex\sessions'
  if (-not ((Test-Path $cc) -or (Test-Path $cx))) { return }
  $safeUser = $User -replace '[^A-Za-z0-9._-]', '_'
  $name = "agen-scan-$HostName-$safeUser-$Stamp"
  $work = Join-Path ([IO.Path]::GetTempPath()) ("agen-scan-" + [IO.Path]::GetRandomFileName())
  $stage = Join-Path $work $name
  New-Item -ItemType Directory -Force -Path $stage | Out-Null
  $used = 0
  $t1 = Copy-Recent $cc '*.jsonl' (Join-Path $stage 'claude-code\projects') ([ref]$used)
  $t2 = Copy-Recent $cx 'rollout-*.jsonl' (Join-Path $stage 'codex\sessions') ([ref]$used)
  $files = (Get-ChildItem -Path $stage -Recurse -File | Measure-Object).Count
  @{ collector_version = $Version; host = $HostName; user = $safeUser; os = 'Windows'; collected_at = $Stamp
     days = $Days; max_mb = $MaxMb; truncated = ($t1 -or $t2); files = $files; mcp_inventory = 'skipped: windows'
  } | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $stage 'manifest.json')
  $bundle = Join-Path $Out "$name.tar.gz"
  tar -czf $bundle -C $work $name
  Remove-Item -Recurse -Force -LiteralPath $work
  Write-Output "wrote $bundle ($files files)"
}

if ($AllUsers) {
  Get-ChildItem 'C:\Users' -Directory |
    Where-Object { $_.Name -notin 'Public', 'Default', 'Default User', 'All Users' } |
    ForEach-Object { Collect-Home $_.FullName $_.Name }
} else {
  Collect-Home $env:USERPROFILE $env:USERNAME
}
