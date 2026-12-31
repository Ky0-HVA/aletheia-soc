#Requires -Version 4.0
<#
.SYNOPSIS
    Applies Aletheia SOC Windows telemetry baseline: Sysmon (sysmon-modular Balanced),
    Advanced Audit Policy, EID 4688 CommandLine, PowerShell 4103/4104 logging, and optional IIS W3C fields.
.DESCRIPTION
    Idempotent installer/verifier for production and air-gapped Windows endpoints.
    Wazuh agent shared group config pushes <localfile> channels centrally; this script
    only configures OS-level event emission and does not overwrite ossec.conf.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$SysmonBinary = "C:\ProgramData\Aletheia\Sysmon64.exe",

    [Parameter(Mandatory = $false)]
    [string]$SysmonConfig,

    [Parameter(Mandatory = $false)]
    [string]$SysmonSha256,

    [Parameter(Mandatory = $false)]
    [switch]$SkipIis,

    [Parameter(Mandatory = $false)]
    [switch]$VerifyOnly,

    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
# Windows PowerShell 5.1 leaves $PSScriptRoot empty in a param() default when the script runs with -File.
if (-not $SysmonConfig) { $SysmonConfig = Join-Path $PSScriptRoot "sysmonconfig-modular.xml" }

function Invoke-BaselineStep {
    param(
        [string]$Description,
        [scriptblock]$Action
    )
    if ($DryRun) {
        Write-Host "[DRY-RUN] $Description" -ForegroundColor Cyan
        return
    }
    Write-Host "[*] $Description" -ForegroundColor Gray
    & $Action
}

function Initialize-AletheiaProgramData {
    param([string]$DirPath = "C:\ProgramData\Aletheia")
    if (-not (Test-Path -LiteralPath $DirPath)) {
        New-Item -ItemType Directory -Force -Path $DirPath | Out-Null
    }
    $acl = Get-Acl $DirPath
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($rule in @($acl.Access)) {
        $acl.RemoveAccessRule($rule) | Out-Null
    }
    $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $prop = [System.Security.AccessControl.PropagationFlags]::None
    foreach ($id in @("NT AUTHORITY\SYSTEM", "BUILTIN\Administrators")) {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($id, "FullControl", $inherit, $prop, "Allow")))
    }
    Set-Acl $DirPath $acl
}

function Assert-ValidAuthenticode {
    param(
        [string]$Path,
        [string]$ExpectedSignerPattern
    )
    $sig = Get-AuthenticodeSignature -LiteralPath $Path
    if (-not $sig -or $sig.Status -ne "Valid") {
        $status = if ($sig) { $sig.Status } else { "Unknown" }
        throw "Authenticode signature check failed for '$Path' (Status=$status)."
    }
    $subj = if ($sig.SignerCertificate) { [string]$sig.SignerCertificate.Subject } else { "" }
    if ($ExpectedSignerPattern -and ($subj -notmatch $ExpectedSignerPattern)) {
        throw "Unexpected Authenticode signer for '$Path': '$subj' (expected '$ExpectedSignerPattern')."
    }
    Write-Host "[OK] Authenticode Valid: $Path ($subj)" -ForegroundColor Green
}

function Assert-OptionalFileSha256 {
    param(
        [string]$Path,
        [string]$ExpectedSha256
    )
    $want = $ExpectedSha256
    if (-not $want) {
        $sidecar = "$Path.sha256"
        if (Test-Path -LiteralPath $sidecar) {
            $raw = (Get-Content -LiteralPath $sidecar -Raw).Trim()
            if ($raw -match '^([0-9a-fA-F]{64})(?:\s|$)') {
                $want = $Matches[1]
            }
            else {
                throw "Invalid SHA-256 sidecar format in '$sidecar'."
            }
        }
    }
    if ($want) {
        if ($want -notmatch '^[0-9a-fA-F]{64}$') {
            throw "Invalid SHA-256 hex digest '$want' (expected 64 hex chars)."
        }
        $actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $want.ToLowerInvariant()) {
            throw "SHA-256 mismatch for '$Path': expected $($want.ToLowerInvariant()), got $actual."
        }
        Write-Host "[OK] SHA-256 verified: $Path ($actual)" -ForegroundColor Green
    }
}

# Windows PowerShell 5.1 turns the first stderr line of a redirected program into a terminating error under "Stop".
# Sysmon prints its banner there. Returns stdout and stderr as text; $LASTEXITCODE is the program's.
function Invoke-NativeText {
    param([scriptblock]$Command)
    $ErrorActionPreference = "Continue"
    & $Command 2>&1 | ForEach-Object { "$_" }
}

function Test-AuditSubcategoryEnabled {
    param(
        [string]$Name,
        [string]$Guid
    )
    $global:LASTEXITCODE = 0
    $raw = Invoke-NativeText { & auditpol.exe /get /subcategory:"$Guid" /r }
    if ($LASTEXITCODE -ne 0) {
        return [pscustomobject]@{ Ok = $false; Detail = "auditpol /get exit=$LASTEXITCODE" }
    }
    $csvLines = @($raw | ForEach-Object { [string]$_ } | Where-Object { $_ -and $_.Trim() -and $_ -match ',' })
    if ($csvLines.Count -lt 2) {
        return [pscustomobject]@{ Ok = $false; Detail = "unexpected auditpol /r output" }
    }
    $rows = @($csvLines | ConvertFrom-Csv)
    $row = $rows | Where-Object {
        $g = [string]($_."Subcategory GUID")
        if (-not $g) {
            $props = @($_.PSObject.Properties)
            if ($props.Count -ge 5) { $g = [string]$props[4].Value }
        }
        $g -ieq $Guid
    } | Select-Object -First 1
    if (-not $row) {
        $row = $rows | Select-Object -First 1
    }
    $inc = [string]($row."Inclusion Setting")
    if (-not $inc) {
        $props = @($row.PSObject.Properties)
        if ($props.Count -ge 6) { $inc = [string]$props[5].Value }
    }
    $ok = ($inc -match 'Success') -and ($inc -match 'Failure')
    return [pscustomobject]@{ Ok = $ok; Detail = $inc }
}

function Warn-IfGpoManaged {
    $reasons = New-Object System.Collections.Generic.List[string]
    try {
        $cs = Get-WmiObject -Class Win32_ComputerSystem -ErrorAction SilentlyContinue
        if ($cs -and $cs.PartOfDomain) {
            $reasons.Add("host is domain-joined ($($cs.Domain))")
        }
    }
    catch {
    }
    try {
        $global:LASTEXITCODE = 0
        $gpOut = (Invoke-NativeText { & gpresult.exe /Scope Computer /R } | Out-String)
        $gpRc = $LASTEXITCODE
        $global:LASTEXITCODE = 0
        if ($gpRc -eq 0 -and ($gpOut -match 'Applied Group Policy Objects' -or $gpOut -match 'Advanced Audit Configuration' -or $gpOut -match 'PowerShell')) {
            $reasons.Add("gpresult reports applied computer GPOs")
        }
    }
    catch {
        $global:LASTEXITCODE = 0
    }
    if (Test-Path -LiteralPath "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging") {
        $reasons.Add("HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging already populated")
    }
    if ($reasons.Count -gt 0) {
        Write-Warning ("Detected potential GPO-managed configuration (" + ($reasons -join "; ") + "). Local auditpol and PowerShell/4688 Policies changes may be reverted on next Group Policy refresh; mirror these 13 subcategories and Policies keys in GPO (SCENoApplyLegacyAuditPolicy was NOT modified).")
    }
}

if (-not (Test-Path -LiteralPath $SysmonConfig)) {
    throw "Sysmon configuration not found: $SysmonConfig"
}

[xml]$xmlCheck = New-Object System.Xml.XmlDocument
$xmlCheck.Load($SysmonConfig)
$schemaStr = [string]$xmlCheck.Sysmon.schemaversion
$schemaVer = 0.0
if (-not [double]::TryParse($schemaStr, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$schemaVer) -or $schemaVer -lt 4.82) {
    throw "Sysmon config schemaversion '$schemaStr' must be >= 4.82."
}
if ($xmlCheck.Sysmon.CheckRevocation -ne "False") {
    Write-Warning "CheckRevocation is not False; air-gapped or proxy-isolated hosts may experience CRL lookup stalls."
}
Write-Host "[OK] Verified Sysmon config schema $schemaStr (CheckRevocation=$($xmlCheck.Sysmon.CheckRevocation))" -ForegroundColor Green

$auditSubcategories = @(
    @{ Name = "Kerberos Service Ticket Operations"; Guid = "{0CCE9240-69AE-11D9-BED3-505054503030}" },
    @{ Name = "Kerberos Authentication Service"; Guid = "{0CCE9242-69AE-11D9-BED3-505054503030}" },
    @{ Name = "Directory Service Access"; Guid = "{0CCE923B-69AE-11D9-BED3-505054503030}" },
    @{ Name = "Directory Service Changes"; Guid = "{0CCE923C-69AE-11D9-BED3-505054503030}" },
    @{ Name = "Security Group Management"; Guid = "{0CCE9237-69AE-11D9-BED3-505054503030}" },
    @{ Name = "User Account Management"; Guid = "{0CCE9235-69AE-11D9-BED3-505054503030}" },
    @{ Name = "Logon"; Guid = "{0CCE9215-69AE-11D9-BED3-505054503030}" },
    @{ Name = "Logoff"; Guid = "{0CCE9216-69AE-11D9-BED3-505054503030}" },
    @{ Name = "File Share"; Guid = "{0CCE9224-69AE-11D9-BED3-505054503030}" },
    @{ Name = "Detailed File Share"; Guid = "{0CCE9244-69AE-11D9-BED3-505054503030}" },
    @{ Name = "Process Creation"; Guid = "{0CCE922B-69AE-11D9-BED3-505054503030}" },
    @{ Name = "Audit Policy Change"; Guid = "{0CCE922F-69AE-11D9-BED3-505054503030}" },
    @{ Name = "Other Object Access Events"; Guid = "{0CCE9227-69AE-11D9-BED3-505054503030}" }
)

if ($VerifyOnly) {
    $failures = 0
    $svc = Get-Service -Name "Sysmon64" -ErrorAction SilentlyContinue
    if (-not $svc) {
        $svc = Get-Service -Name "Sysmon" -ErrorAction SilentlyContinue
    }
    if (-not $svc -or $svc.Status -ne "Running") {
        Write-Host "[FAIL] Sysmon service is not running" -ForegroundColor Red
        $failures++
    }
    else {
        Write-Host "[OK] Sysmon service '$($svc.Name)' is Running" -ForegroundColor Green
    }

    foreach ($chName in @("Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-PowerShell/Operational")) {
        $ch = Get-WinEvent -ListLog $chName -ErrorAction SilentlyContinue
        if (-not $ch -or -not $ch.IsEnabled) {
            Write-Host "[FAIL] Channel '$chName' is missing or disabled" -ForegroundColor Red
            $failures++
        }
        else {
            Write-Host "[OK] Channel '$chName' enabled (records=$($ch.RecordCount))" -ForegroundColor Green
        }
    }

    $auditKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
    $cmdLineVal = (Get-ItemProperty -Path $auditKey -Name "ProcessCreationIncludeCmdLine_Enabled" -ErrorAction SilentlyContinue).ProcessCreationIncludeCmdLine_Enabled
    if ($cmdLineVal -ne 1) {
        Write-Host "[FAIL] ProcessCreationIncludeCmdLine_Enabled is '$cmdLineVal' (expected 1)" -ForegroundColor Red
        $failures++
    }
    else {
        Write-Host "[OK] ProcessCreationIncludeCmdLine_Enabled = 1" -ForegroundColor Green
    }

    $sbKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
    $sbVal = (Get-ItemProperty -Path $sbKey -Name "EnableScriptBlockLogging" -ErrorAction SilentlyContinue).EnableScriptBlockLogging
    if ($sbVal -ne 1) {
        Write-Host "[FAIL] PowerShell EnableScriptBlockLogging is '$sbVal' (expected 1)" -ForegroundColor Red
        $failures++
    }
    else {
        Write-Host "[OK] PowerShell EnableScriptBlockLogging = 1" -ForegroundColor Green
    }

    foreach ($entry in $auditSubcategories) {
        $chk = Test-AuditSubcategoryEnabled -Name $entry.Name -Guid $entry.Guid
        if (-not $chk.Ok) {
            Write-Host "[FAIL] Audit subcategory '$($entry.Name)' ($($entry.Guid)) is '$($chk.Detail)' (expected Success and Failure)" -ForegroundColor Red
            $failures++
        }
        else {
            Write-Host "[OK] Audit subcategory '$($entry.Name)' ($($entry.Guid)): $($chk.Detail)" -ForegroundColor Green
        }
    }

    if ($failures -gt 0) {
        throw "Windows telemetry verification failed with $failures gap(s)."
    }
    Write-Host "[OK] Windows telemetry baseline verification passed." -ForegroundColor Green
    exit 0
}

# 0. Harden C:\ProgramData\Aletheia ACL and back up existing baseline state before edits
Invoke-BaselineStep "Harden C:\ProgramData\Aletheia ACL, verify Sysmon binary, and back up prior Sysmon/auditpol/Policies state" {
    Initialize-AletheiaProgramData -DirPath "C:\ProgramData\Aletheia"
    $resolvedSysmon = $SysmonBinary
    if (-not (Test-Path -LiteralPath $resolvedSysmon)) {
        foreach ($fallback in @("C:\Windows\Sysmon64.exe", "C:\Windows\Sysmon.exe")) {
            if (Test-Path -LiteralPath $fallback) {
                $resolvedSysmon = $fallback
                break
            }
        }
    }
    if (-not (Test-Path -LiteralPath $resolvedSysmon)) {
        throw "Sysmon binary not found at $SysmonBinary, C:\Windows\Sysmon64.exe, or C:\Windows\Sysmon.exe."
    }
    Assert-ValidAuthenticode -Path $resolvedSysmon -ExpectedSignerPattern "Microsoft"
    Assert-OptionalFileSha256 -Path $resolvedSysmon -ExpectedSha256 $SysmonSha256

    $backupDir = Join-Path "C:\ProgramData\Aletheia" ("backup-" + (Get-Date -Format "yyyyMMddHHmmss"))
    New-Item -ItemType Directory -Force -Path $backupDir | Out-Null
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)

    $existingSvc = Get-Service -Name "Sysmon64" -ErrorAction SilentlyContinue
    if (-not $existingSvc) {
        $existingSvc = Get-Service -Name "Sysmon" -ErrorAction SilentlyContinue
    }
    if ($existingSvc) {
        $global:LASTEXITCODE = 0
        $sysDump = (Invoke-NativeText { & $resolvedSysmon -c } | Out-String)
        $dumpPath = Join-Path $backupDir "sysmon-config-dump.txt"
        [System.IO.File]::WriteAllText($dumpPath, $sysDump, $utf8NoBom)
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "Sysmon -c dump exited with code $LASTEXITCODE; partial output saved at $dumpPath"
        }
        else {
            Write-Host "[OK] Backed up existing Sysmon config dump -> $dumpPath" -ForegroundColor Green
        }
    }

    $auditBak = Join-Path $backupDir "auditpol.csv"
    $global:LASTEXITCODE = 0
    & auditpol.exe /backup /file:"$auditBak" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "auditpol /backup failed with code $LASTEXITCODE"
    }
    Write-Host "[OK] Backed up auditpol policy -> $auditBak" -ForegroundColor Green

    $regBackups = @(
        @{ PsPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"; HivePath = "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"; File = "policies-system-audit.reg" },
        @{ PsPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell"; HivePath = "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell"; File = "policies-powershell.reg" }
    )
    foreach ($rb in $regBackups) {
        if (Test-Path -LiteralPath $rb.PsPath) {
            $regOut = Join-Path $backupDir $rb.File
            $global:LASTEXITCODE = 0
            & reg.exe export $rb.HivePath $regOut /y | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "reg export '$($rb.HivePath)' failed with code $LASTEXITCODE"
            }
            Write-Host "[OK] Backed up $($rb.HivePath) -> $regOut" -ForegroundColor Green
        }
    }

    Warn-IfGpoManaged
}

# 1. Install or update Sysmon
Invoke-BaselineStep "Apply Sysmon modular configuration ($SysmonConfig)" {
    $resolvedSysmon = $SysmonBinary
    if (-not (Test-Path -LiteralPath $resolvedSysmon)) {
        foreach ($fallback in @("C:\Windows\Sysmon64.exe", "C:\Windows\Sysmon.exe")) {
            if (Test-Path -LiteralPath $fallback) {
                $resolvedSysmon = $fallback
                break
            }
        }
    }
    if (-not (Test-Path -LiteralPath $resolvedSysmon)) {
        throw "Sysmon binary not found at $SysmonBinary, C:\Windows\Sysmon64.exe, or C:\Windows\Sysmon.exe."
    }
    Assert-ValidAuthenticode -Path $resolvedSysmon -ExpectedSignerPattern "Microsoft"
    Assert-OptionalFileSha256 -Path $resolvedSysmon -ExpectedSha256 $SysmonSha256
    $svc = Get-Service -Name "Sysmon64" -ErrorAction SilentlyContinue
    if (-not $svc) {
        $svc = Get-Service -Name "Sysmon" -ErrorAction SilentlyContinue
    }
    if ($svc) {
        $global:LASTEXITCODE = 0
        & $resolvedSysmon -c $SysmonConfig
    }
    else {
        $global:LASTEXITCODE = 0
        & $resolvedSysmon -accepteula -i $SysmonConfig
    }
    if ($LASTEXITCODE -ne 0) {
        throw "Sysmon exited with code $LASTEXITCODE"
    }
}

# 2. Configure Advanced Audit Policy subcategories (Success + Failure) via locale-safe GUIDs
foreach ($subcat in $auditSubcategories) {
    $targetEntry = $subcat
    Invoke-BaselineStep "Enable auditpol Success/Failure for '$($targetEntry.Name)' ($($targetEntry.Guid))" {
        $global:LASTEXITCODE = 0
        & auditpol.exe /set /subcategory:"$($targetEntry.Guid)" /success:enable /failure:enable | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "auditpol /set failed for '$($targetEntry.Name)' ($($targetEntry.Guid)) with exit code $LASTEXITCODE"
        }
    }
}

# 3. Enable CommandLine in EID 4688 and PowerShell ScriptBlock (4104) / Module (4103) logging
Invoke-BaselineStep "Enable ProcessCreationIncludeCmdLine_Enabled (EID 4688 CommandLine)" {
    $auditKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
    if (-not (Test-Path -LiteralPath $auditKey)) {
        New-Item -Path $auditKey -Force | Out-Null
    }
    Set-ItemProperty -Path $auditKey -Name "ProcessCreationIncludeCmdLine_Enabled" -Type DWord -Value 1
}

Invoke-BaselineStep "Enable PowerShell ScriptBlockLogging (4104) and ModuleLogging (4103)" {
    $sbKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
    if (-not (Test-Path -LiteralPath $sbKey)) {
        New-Item -Path $sbKey -Force | Out-Null
    }
    Set-ItemProperty -Path $sbKey -Name "EnableScriptBlockLogging" -Type DWord -Value 1

    $modKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging"
    if (-not (Test-Path -LiteralPath $modKey)) {
        New-Item -Path $modKey -Force | Out-Null
    }
    Set-ItemProperty -Path $modKey -Name "EnableModuleLogging" -Type DWord -Value 1
    $modNamesKey = Join-Path $modKey "ModuleNames"
    if (-not (Test-Path -LiteralPath $modNamesKey)) {
        New-Item -Path $modNamesKey -Force | Out-Null
    }
    Set-ItemProperty -Path $modNamesKey -Name "*" -Value "*"
}

# 4. Optionally enable IIS W3C UserAgent & Referer fields
if (-not $SkipIis) {
    Invoke-BaselineStep "Configure IIS W3C extended logging fields if IIS is present" {
        $appCmd = Join-Path $env:SystemRoot "System32\inetsrv\appcmd.exe"
        if (Test-Path -LiteralPath $appCmd) {
            $flags = "Date,Time,ClientIP,UserName,ServerIP,Method,UriStem,UriQuery,HttpStatus,HttpSubStatus,Win32Status,TimeTaken,ServerPort,UserAgent,Referer,Host"
            & $appCmd set config -section:system.applicationHost/sites "/siteDefaults.logFile.logExtFileFlags:$flags" | Out-Null
            # Behind a proxy `c-ip` is the proxy; the forwarded client goes in a last column, added once.
            $sites = & $appCmd list config -section:system.applicationHost/sites | Out-String
            if ($sites -notmatch 'logFieldName="X-Forwarded-For"') {
                & $appCmd set config -section:system.applicationHost/sites "/+siteDefaults.logFile.customFields.[logFieldName='X-Forwarded-For',sourceName='X-Forwarded-For',sourceType='RequestHeader']" /commit:apphost | Out-Null
            }
        }
        else {
            Write-Host "[INFO] IIS appcmd.exe not present; skipping IIS logExtFileFlags." -ForegroundColor DarkGray
        }
    }
}

# 5. Confirm Sysmon service & key event channels
Invoke-BaselineStep "Verify Sysmon service and Windows event channels" {
    $svc = Get-Service -Name "Sysmon64" -ErrorAction SilentlyContinue
    if (-not $svc) {
        $svc = Get-Service -Name "Sysmon" -ErrorAction SilentlyContinue
    }
    if (-not $svc -or $svc.Status -ne "Running") {
        throw "Sysmon service did not reach Running state."
    }
    foreach ($chName in @("Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-PowerShell/Operational")) {
        $ch = Get-WinEvent -ListLog $chName -ErrorAction SilentlyContinue
        if (-not $ch -or -not $ch.IsEnabled) {
            throw "Required Windows event channel is not enabled: $chName"
        }
    }
}

Write-Host "[OK] Windows telemetry baseline applied (DryRun=$DryRun)." -ForegroundColor Green
exit 0
