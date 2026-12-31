# Replay a Windows endpoint's EXISTING log history through the wazuh-agent it already has.
#
# Why this exists: logcollector cannot read a channel backwards. `only-future-events: no` only
# enables reading a BOOKMARK, and with no bookmark - every first subscription - the subscribe flag
# stays EvtSubscribeToFutureEvents (src/logcollector/read_win_event_channel.c). Windows offers
# EvtSubscribeStartAtOldestRecord for exactly this read; Wazuh never passes it.
#
# So the history is written into a file that a <localfile> watches. What makes that work is the
# ORDER, not a new-file rule: logcollector opens a file it has never seen at END-OF-FILE
# (logcollector.c w_set_to_last_line_read, no status entry -> w_set_to_pos(lf, 0, SEEK_END)), and
# end-of-file on an EMPTY file is offset 0. So the sink is created empty, declared, and only fed once
# logcollector has logged that it took it. Writing the history BEFORE declaring the <localfile> loses
# all of it in silence. Everything appended after the open is read and shipped the normal way:
#
#   endpoint -> wazuh-manager -> archives.json -> archive-shipper -> gateway /historical
#
# Nothing on the endpoint talks to the gateway. Each line is JSON in Wazuh's own win.system /
# win.eventdata shape, so the gateway's ocsf_wazuh mapper reads the event's OWN systemTime and the
# record lands dated 2025, not today.
#
# NEWEST WINDOW FIRST, ASCENDING INSIDE IT. The range is walked in chunks from the most recent
# backwards, so the history you are most likely to need arrives first and an interrupted run leaves
# the useful part collected. Inside a chunk the order is strictly ascending, which is NOT a
# preference - see the comment above Send-Window.
#
# A channel only holds what it has not yet rotated away, and that ceiling belongs to the endpoint,
# not to this script. To reach further back, point -EvtxPath at archived or restored .evtx files:
# Get-WinEvent reads .evt/.evtx/.etl from disk and the FilterHashtable `Path` key takes the same
# StartTime/EndTime window as a live channel. Wazuh's own agent cannot read an .evtx; this can,
# because it converts before the agent ever sees it.
#
#   .\endpoint-history-export.ps1 -Since 2025-10-01                        # plan only
#   .\endpoint-history-export.ps1 -Since 2025-10-01 -Feed                  # write + feed
#   .\endpoint-history-export.ps1 -Since 2024-01-01 -ChunkDays 3 -Feed     # smaller windows
#   .\endpoint-history-export.ps1 -EvtxPath 'D:\restored\*.evtx' -Feed     # from backup/restore
#   .\endpoint-history-export.ps1 -Path 'C:\inetpub\logs\LogFiles' -Format iis -Feed
#   .\endpoint-history-export.ps1 -Cleanup                                 # remove sinks + blocks
[CmdletBinding()]
param(
  [string[]]$Channels = @(
    'Security','System','Application',
    'Microsoft-Windows-Sysmon/Operational',
    'Microsoft-Windows-PowerShell/Operational'
  ),
  [string]$Path,                       # text-log mode: replay a directory instead of channels
  [string]$Format    = 'iis',          # Wazuh log_format for -Path (iis, syslog, apache, ...)
  [string]$EvtxPath,                   # archived .evtx/.evt/.etl - wildcards allowed
  [datetime]$Since   = (Get-Date).AddYears(-1),
  [datetime]$Until   = (Get-Date),
  # One window per pass. It bounds three things at once: how much is held in memory, how much is
  # lost if the run is interrupted, and how early a delivery problem becomes visible.
  [int]$ChunkDays    = 7,
  [string]$SinkDir   = 'C:\aletheia-replay',
  # events/second poured into the sink. The group's client_buffer is 1000 eps / 10000 queue, and
  # overflow past it is a SILENT drop - feeding at disk speed discards most of the replay.
  [int]$Eps          = 400,
  # Re-run guard. Placing this script in active-response/bin means the MANAGER can fire it, so a
  # compromised manager can fire it in a loop. It does not exfiltrate, but it edits ossec.conf and
  # restarts the agent - repeated, that is a denial of visibility using an operations tool. The
  # damage is the RESTART, not the run, so the restart is what is rate-limited and the run cap is
  # the backstop for feeding alone.
  [int]$MinRestartMinutes = 30,
  [int]$MaxRunsPerHour    = 4,
  [switch]$Force,
  [switch]$Feed,
  [switch]$Cleanup
)
$ErrorActionPreference = 'Stop'
$AgentDir = "C:\Program Files (x86)\ossec-agent"
$Conf     = "$AgentDir\ossec.conf"
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
# Outside $SinkDir on purpose: -Cleanup removes the sink directory, and a guard a caller can reset
# by asking for cleanup first is not a guard.
$StateFile = "$AgentDir\aletheia-replay.state"

function Get-ReplayState {
  if (Test-Path $StateFile) {
    try { return (Get-Content $StateFile -Raw | ConvertFrom-Json) } catch { }
  }
  return [pscustomobject]@{ lastRestart = $null; runs = @() }
}
function Save-ReplayState($st) {
  [System.IO.File]::WriteAllText($StateFile, ($st | ConvertTo-Json -Compress -Depth 4), $Utf8NoBom)
}

function Save-Conf([string]$text) {
  # No BOM: Set-Content -Encoding UTF8 on PowerShell 5.1 writes one, and a BOM ahead of the XML
  # declaration makes the agent refuse to parse its own config.
  [System.IO.File]::WriteAllText($Conf, $text, $Utf8NoBom)
}

# -- cleanup ------------------------------------------------------------------
if ($Cleanup) {
  $c0 = Get-Content $Conf -Raw
  $re = '(?s)<localfile>(?:(?!</localfile>).)*?aletheia-replay(?:(?!</localfile>).)*?</localfile>\s*'
  $c  = [regex]::Replace($c0, $re, '')
  if ($c -ne $c0) { Save-Conf $c; Write-Host "  removed replay <localfile> block(s)" }
  Remove-Item $SinkDir -Recurse -Force -ErrorAction SilentlyContinue
  Restart-Service WazuhSvc
  Write-Host "  sink directory removed, agent restarted"
  return
}
if ($Path -and $EvtxPath) { throw "-Path and -EvtxPath are different modes; pass one" }
if ($Until -le $Since)    { throw "-Until ($Until) must be after -Since ($Since)" }

# -- 1. plan: report the denominator BEFORE touching anything -----------------
$plan = @()
if ($Path) {
  if (-not (Test-Path $Path)) { throw "no such path: $Path" }
  Write-Host ("`n  {0,-56} {1,10}" -f "FILE", "LINES")
  foreach ($f in (Get-ChildItem -Path $Path -Recurse -File | Sort-Object FullName)) {
    $n = (Get-Content $f.FullName -ReadCount 0).Count
    Write-Host ("  {0,-56} {1,10}" -f $f.FullName.Substring([Math]::Max(0,$f.FullName.Length-56)), $n)
    $plan += [pscustomobject]@{ Name = $f.Name; Src = $f.FullName; Count = $n; Kind = 'file' }
  }
} elseif ($EvtxPath) {
  # No RecordCount for a file - reading one to count it costs the same as replaying it. The oldest
  # and newest timestamps are one cheap read each and answer the question that matters: does this
  # archive actually reach further back than the live channel already does?
  Write-Host ("`n  {0,-44} {1,12} {2,12}" -f "ARCHIVE", "OLDEST", "NEWEST")
  foreach ($f in (Get-ChildItem -Path $EvtxPath -File | Sort-Object FullName)) {
    $o = (Get-WinEvent -Path $f.FullName -Oldest -MaxEvents 1 -ErrorAction SilentlyContinue).TimeCreated
    $nw = (Get-WinEvent -Path $f.FullName -MaxEvents 1 -ErrorAction SilentlyContinue).TimeCreated
    if (-not $o) { Write-Host ("  {0,-44} {1,12}" -f $f.Name, "UNREADABLE"); continue }
    Write-Host ("  {0,-44} {1,12} {2,12}" -f $f.Name, $o.ToString('yyyy-MM-dd'), $(if ($nw) { $nw.ToString('yyyy-MM-dd') } else { '?' }))
    $plan += [pscustomobject]@{ Name = ($f.BaseName -replace '[^A-Za-z0-9]','_'); Src = $f.FullName
                                Count = 0; Kind = 'evtx' }
  }
} else {
  # RecordCount is the only number that can tell "collection failed" apart from "the channel is
  # empty at source" - for PowerShell/Operational a 0 usually means script-block logging is off.
  Write-Host ("`n  {0,-46} {1,10} {2,12}" -f "CHANNEL", "RECORDS", "OLDEST")
  foreach ($ch in $Channels) {
    $log = Get-WinEvent -ListLog $ch -ErrorAction SilentlyContinue
    if (-not $log)              { Write-Host ("  {0,-46} {1,10}" -f $ch, "ABSENT"); continue }
    if ($log.RecordCount -eq 0) { Write-Host ("  {0,-46} {1,10}" -f $ch, "EMPTY");  continue }
    $o = (Get-WinEvent -LogName $ch -Oldest -MaxEvents 1 -ErrorAction SilentlyContinue).TimeCreated
    Write-Host ("  {0,-46} {1,10} {2,12}" -f $ch, $log.RecordCount,
                $(if ($o) { $o.ToString('yyyy-MM-dd') } else { '?' }))
    if ($o -and $o -gt $Since) {
      Write-Host ("  {0,-46} {1}" -f "", "^ rotated away before $($Since.ToString('yyyy-MM-dd')) - use -EvtxPath for older")
    }
    $plan += [pscustomobject]@{ Name = ($ch -replace '[^A-Za-z0-9]','_'); Src = $ch
                                Count = $log.RecordCount; Kind = 'channel' }
  }
}
if (-not $plan) { Write-Host "`n  nothing to replay"; return }
if (-not $Feed) {
  Write-Host "`n  plan only. Re-run with -Feed to create the sinks and replay."
  return
}

# -- 1b. re-run guard --------------------------------------------------------
$state = Get-ReplayState
$now   = (Get-Date).ToUniversalTime()
# Each stored stamp back to UTC before it meets $now: [datetime]'...Z' reads as LOCAL time, and a
# DateTime compare ignores Kind - on a +07:00 host "the last hour" was eight, on -05:00 a restart
# read five hours old the moment it happened.
$recent = @($state.runs | Where-Object { $_ -and ([datetime]$_).ToUniversalTime() -gt $now.AddHours(-1) })
if ($recent.Count -ge $MaxRunsPerHour -and -not $Force) {
  throw ("$($recent.Count) replay run(s) in the last hour reaches -MaxRunsPerHour $MaxRunsPerHour. " +
         "A legitimate replay walks every window in ONE run, so repeated runs are either a retry " +
         "loop or something firing this remotely. Pass -Force if it is you.")
}

# -- 2. sinks, created EMPTY so logcollector records offset 0 -----------------
New-Item -ItemType Directory -Force -Path $SinkDir | Out-Null
$logFormat = if ($Path) { $Format } else { 'json' }
$blocks = ""
foreach ($p in $plan) {
  $sink = Join-Path $SinkDir ($p.Name + '.log')
  New-Item -ItemType File -Force -Path $sink | Out-Null
  $blocks += @"
  <localfile>
    <location>$sink</location>
    <log_format>$logFormat</log_format>
  </localfile>

"@
}
$c0 = Get-Content $Conf -Raw
$needRestart = $false
if ($c0 -notmatch 'aletheia-replay') {
  Save-Conf ($c0 -replace '</ossec_config>\s*$', "$blocks</ossec_config>`r`n")
  Write-Host "`n  added $($plan.Count) replay <localfile> block(s)"
  $needRestart = $true
}
# Only restart when the config actually changed. A second run against sinks logcollector already
# holds needs no restart at all, which is what makes the guard below compatible with an operator
# re-running after a failure rather than an obstacle to it.
if ($needRestart) {
  if ($state.lastRestart -and -not $Force) {
    $since = ($now - ([datetime]$state.lastRestart).ToUniversalTime()).TotalMinutes
    if ($since -lt $MinRestartMinutes) {
      throw ("the agent was restarted by this script {0:N0} minute(s) ago and -MinRestartMinutes is " -f $since) +
            "$MinRestartMinutes. Each restart is a gap in live collection; pass -Force to accept another."
    }
  }
  Restart-Service WazuhSvc
  $state.lastRestart = $now.ToString('o')
  Start-Sleep -Seconds 8
} else {
  Write-Host "`n  replay <localfile> blocks already present - not restarting the agent"
}
$state.runs = @($recent) + @($now.ToString('o'))
Save-ReplayState $state

# -- 3. confirm logcollector TOOK the sinks, before feeding anything ----------
# A <localfile> the agent never opened swallows the whole replay in silence: the lines land in a
# file nobody reads and every check downstream reports an empty collection.
$took = Select-String -LiteralPath "$AgentDir\ossec.log" -Pattern 'aletheia-replay' -SimpleMatch |
        Select-Object -Last 3
if (-not $took) { throw "logcollector logged no aletheia-replay sink - inspect $AgentDir\ossec.log before feeding" }
$took | ForEach-Object { Write-Host ("  {0}" -f $_.Line.Trim()) }

# -- 4. probe: does -Oldest work alongside -FilterHashtable on THIS host? -----
# An earlier revision asserted it is rejected and sorted in memory to compensate. Microsoft's own
# syntax lists -Oldest in the HashQuerySet parameter set, so the assertion is at best host-specific.
# Rather than carry a claim either way, ask the host once: if the server streams oldest-first there
# is no need to materialise a window before writing it, which is what puts a ceiling on -ChunkDays.
$canStreamOldest = $false
try {
  $probeCh = ($plan | Where-Object { $_.Kind -ne 'file' } | Select-Object -First 1)
  if ($probeCh) {
    $pf = if ($probeCh.Kind -eq 'evtx') { @{ Path = $probeCh.Src } } else { @{ LogName = $probeCh.Src } }
    Get-WinEvent -FilterHashtable $pf -Oldest -MaxEvents 1 -ErrorAction Stop | Out-Null
    $canStreamOldest = $true
  }
} catch { $canStreamOldest = $false }
Write-Host ("  -Oldest with -FilterHashtable: {0}" -f $(if ($canStreamOldest) { "accepted (streaming, no in-memory sort)" }
                                                        else { "rejected (sorting each window in memory)" }))

# -- 5. feed: newest window first, ascending inside each window ---------------
# ASCENDING INSIDE A WINDOW IS NOT A PREFERENCE. Get-WinEvent returns newest-first by default. Fed
# that way, the first record's timestamp sits at ~now and the three windowed Flink jobs run
# forBoundedOutOfOrderness(30s), so every older record behind it arrives late and is dropped by CEP,
# ThreatScore and UEBA. Only OCSFIcebergSinkJob survives it, because it alone uses noWatermarks().
#
# Walking WINDOWS newest-first costs nothing on top of that: each window is internally ascending, and
# the realtime tier does not take backfill in any case - soc-events is keyed on tenant_id, so a live
# event at `now` advances the shared watermark past the whole replay. History is read by retro hunts
# (`make hunt-retro`), and the lake is what the replay is for.
function Convert-EventToLine {
  param($e, [string]$Channel)
    $sys = [ordered]@{
      # ocsf_wazuh reads THIS field and nothing else for a Windows event's own clock. It must
      # be ISO-8601: PowerShell 5.1 serialises a bare DateTime as "\/Date(1729...)\/", which
      # parse_timestamp rejects, and the mapper then leaves .time on the MANAGER's clock -
      # a 2025 event dated today, which is the one outcome this whole path exists to avoid.
      systemTime    = $e.TimeCreated.ToUniversalTime().ToString('o')
      eventID       = [string]$e.Id
      eventRecordID = [string]$e.RecordId
      channel       = $Channel
      computer      = $e.MachineName
      severityValue = switch ($e.Level) { 1 {'CRITICAL'} 2 {'ERROR'} 3 {'WARNING'} 5 {'VERBOSE'}
                                          default {'INFORMATION'} }
    }
    # Sysmon and Security carry Image, CommandLine, ParentProcessId, SourceIp and User in
    # EventData, which is NOT on the object - without the XML the replay is EventIDs with no
    # process or network detail, and every process hunt reads zero against it.
    $ed = [ordered]@{}
    try {
      foreach ($d in ([xml]$e.ToXml()).Event.EventData.Data) {
        if ($d.Name -and $d.'#text') {
          $ed[($d.Name.Substring(0,1).ToLower() + $d.Name.Substring(1))] = $d.'#text'
        }
      }
    } catch { }
    if ($e.Message) { $ed['message'] = $e.Message }
    return (@{ win = @{ system = $sys; eventdata = $ed } } | ConvertTo-Json -Compress -Depth 6)
}

function Send-Window {
  param($BaseFilter, $Writer, [datetime]$From, [datetime]$To, [string]$Channel, [bool]$Stream, [int]$Eps)
  $f = $BaseFilter.Clone()
  $f['StartTime'] = $From
  $f['EndTime']   = $To
  # The pipeline, not a variable. `$x = Get-WinEvent ...` collects the whole result before the first
  # line is written, and so does `foreach ($e in Get-WinEvent ...)` - either one puts the window back
  # in memory and makes the -Oldest probe above a decoration. Piping keeps the streaming branch
  # actually streaming.
  #
  # $script: is belt and braces, not a fix for a bug: ForEach-Object dot-sources its block into the
  # caller's scope, so a plain local counts correctly - measured, by reverting this to `$sent` and
  # watching the count stay right. The prefix is kept only because that was measured on pwsh 7 and
  # the endpoints run Windows PowerShell 5.1, and a miscount here would be reported as "0 fed" on a
  # run that actually shipped.
  $script:sent = 0
  $src = {
    if ($Stream) { Get-WinEvent -FilterHashtable $f -Oldest -ErrorAction SilentlyContinue }
    else         { @(Get-WinEvent -FilterHashtable $f -ErrorAction SilentlyContinue) | Sort-Object TimeCreated }
  }
  & $src | ForEach-Object {
    $Writer.WriteLine((Convert-EventToLine -e $_ -Channel $Channel))
    $script:sent++
    if ($script:sent % $Eps -eq 0) { $Writer.Flush(); Start-Sleep -Milliseconds 1000 }
  }
  return $script:sent
}

$grand = 0
foreach ($p in $plan) {
  $sink = Join-Path $SinkDir ($p.Name + '.log')
  $w = New-Object System.IO.StreamWriter($sink, $true, $Utf8NoBom)
  $n = 0
  try {
    if ($p.Kind -eq 'file') {
      foreach ($ln in [System.IO.File]::ReadLines($p.Src)) {
        if ($ln.Trim().Length -eq 0) { continue }
        $w.WriteLine($ln); $n++
        if ($n % $Eps -eq 0) { $w.Flush(); Start-Sleep -Milliseconds 1000 }
      }
    } else {
      $base = if ($p.Kind -eq 'evtx') { @{ Path = $p.Src } } else { @{ LogName = $p.Src } }
      $chan = if ($p.Kind -eq 'evtx') { $p.Name } else { $p.Src }
      $wEnd = $Until
      while ($wEnd -gt $Since) {
        $wStart = $wEnd.AddDays(-$ChunkDays)
        if ($wStart -lt $Since) { $wStart = $Since }
        $c = Send-Window -BaseFilter $base -Writer $w -From $wStart -To $wEnd `
                         -Channel $chan -Stream $canStreamOldest -Eps $Eps
        if ($c -gt 0) {
          Write-Host ("    {0:yyyy-MM-dd} .. {1:yyyy-MM-dd}  {2,8}" -f $wStart, $wEnd, $c)
        }
        $n += $c
        $wEnd = $wStart
      }
    }
  } finally { $w.Close() }
  $grand += $n
  Write-Host ("  {0,-46} {1,10}  fed" -f $p.Src, $n)
}

Write-Host "`n  $grand line(s) written into $SinkDir at ~$Eps eps"
Write-Host "  Newest window first; each window ascending. History reaches the lake;"
Write-Host "  CEP/ThreatScore/UEBA do not take backfill - read it with: make hunt-retro"
Write-Host "  Confirm from the cluster, then run this script with -Cleanup:"
Write-Host "    make wazuh-verify-collection HOST=<host>"
