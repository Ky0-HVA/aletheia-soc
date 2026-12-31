#Requires -Version 4.0
<#
.SYNOPSIS
    One-command automated logging setup and verification for Aletheia SOC Windows endpoints.
.DESCRIPTION
    Configures OS telemetry baselines (Sysmon-Modular Schema 4.90 with offline/air-gap bundle
    support, 13 Advanced Audit Policy subcategories, EID 4688 CommandLine, PowerShell 4103/4104
    logging, optional IIS W3C fields) and optionally installs and enrols the Wazuh agent without
    exposing credentials on process command lines.
.EXAMPLE
    .\setup-windows-logging.ps1 -Manager 192.0.2.10 -Group acme -RegistrationPasswordFile .\reg.pass
.EXAMPLE
    .\setup-windows-logging.ps1 -Offline -SysmonArchivePath D:\bundles\Sysmon.zip -SkipWazuh
.EXAMPLE
    .\setup-windows-logging.ps1 -VerifyOnly
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$Manager,

    [Parameter(Mandatory = $false)]
    [string]$Group,

    [Parameter(Mandatory = $false)]
    [string]$EventPort = '1514',

    [Parameter(Mandatory = $false)]
    [string]$AuthdPort = '1515',

    [Parameter(Mandatory = $false)]
    [string]$RegistrationPasswordFile,

    [Parameter(Mandatory = $false)]
    [string]$MsiPath,

    [Parameter(Mandatory = $false)]
    [string]$MsiSha256,

    [Parameter(Mandatory = $false)]
    [string]$MsiUrl = 'https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.7-1.msi',

    [Parameter(Mandatory = $false)]
    [string]$AgentName = $env:COMPUTERNAME,

    [Parameter(Mandatory = $false)]
    [string]$SysmonBinary = 'C:\ProgramData\Aletheia\Sysmon64.exe',

    [Parameter(Mandatory = $false)]
    [string]$SysmonArchivePath,

    [Parameter(Mandatory = $false)]
    [string]$SysmonSha256,

    [Parameter(Mandatory = $false)]
    [string]$SysmonUrl = 'https://download.sysinternals.com/files/Sysmon.zip',

    [Parameter(Mandatory = $false)]
    [string]$SysmonConfig,

    [Parameter(Mandatory = $false)]
    [string]$Sha256Manifest,

    [Parameter(Mandatory = $false)]
    [switch]$SkipIis,

    [Parameter(Mandatory = $false)]
    [switch]$SkipWazuh,

    [Parameter(Mandatory = $false)]
    [switch]$SkipReplayScript,

    [Parameter(Mandatory = $false)]
    [switch]$Offline,

    [Parameter(Mandatory = $false)]
    [switch]$VerifyOnly,

    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
# Windows PowerShell 5.1 leaves $PSScriptRoot empty in a param() default when the script runs with -File.
if (-not $SysmonConfig) { $SysmonConfig = Join-Path $PSScriptRoot 'sysmonconfig-modular.xml' }

function Assert-AdministratorRole {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'This script must run in an elevated Administrator PowerShell session.'
    }
}

function Test-PortNumber {
    param(
        [string]$Value,
        [string]$ParamName
    )
    $portNum = 0
    if (-not [int]::TryParse($Value, [ref]$portNum) -or $portNum -lt 1 -or $portNum -gt 65535) {
        throw "Invalid $ParamName '$Value' (must be integer 1..65535)."
    }
}

function Assert-SafeToken {
    param(
        [string]$Value,
        [string]$ParamName,
        [string]$Pattern = '^[a-zA-Z0-9._-]+$'
    )
    if (-not $Value -or ($Value -notmatch $Pattern)) {
        throw "Invalid $ParamName '$Value' (must match $Pattern)."
    }
}

Test-PortNumber -Value $EventPort -ParamName '-EventPort'
Test-PortNumber -Value $AuthdPort -ParamName '-AuthdPort'
if ($AgentName) {
    Assert-SafeToken -Value $AgentName -ParamName '-AgentName'
}
if ($Manager) {
    Assert-SafeToken -Value $Manager -ParamName '-Manager' -Pattern '^[a-zA-Z0-9._:-]+$'
}
if ($Group) {
    Assert-SafeToken -Value $Group -ParamName '-Group'
}

function Invoke-Step {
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
    param([string]$DirPath = 'C:\ProgramData\Aletheia')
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
    foreach ($id in @('NT AUTHORITY\SYSTEM', 'BUILTIN\Administrators')) {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($id, 'FullControl', $inherit, $prop, 'Allow')))
    }
    Set-Acl $DirPath $acl
}

function Assert-ValidAuthenticode {
    param(
        [string]$Path,
        [string]$ExpectedSignerPattern
    )
    $sig = Get-AuthenticodeSignature -LiteralPath $Path
    if (-not $sig -or $sig.Status -ne 'Valid') {
        $status = if ($sig) { $sig.Status } else { 'Unknown' }
        throw "Authenticode signature check failed for '$Path' (Status=$status)."
    }
    $subj = if ($sig.SignerCertificate) { [string]$sig.SignerCertificate.Subject } else { '' }
    if ($ExpectedSignerPattern -and ($subj -notmatch $ExpectedSignerPattern)) {
        throw "Unexpected Authenticode signer for '$Path': '$subj' (expected '$ExpectedSignerPattern')."
    }
    Write-Host "[OK] Authenticode Valid: $Path ($subj)" -ForegroundColor Green
}

function Resolve-ManifestSha256 {
    param(
        [string]$ManifestPath,
        [string]$ArtifactName
    )
    if (-not $ManifestPath) { return $null }
    if (-not (Test-Path -LiteralPath $ManifestPath)) {
        throw "SHA-256 manifest not found: $ManifestPath"
    }
    foreach ($line in (Get-Content -LiteralPath $ManifestPath)) {
        $trimmed = $line.Trim()
        if (-not $trimmed -or $trimmed.StartsWith('#')) { continue }
        if ($trimmed -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
            $entryName = [System.IO.Path]::GetFileName($Matches[2].Trim())
            if ($entryName -ieq $ArtifactName) {
                return $Matches[1].ToLowerInvariant()
            }
        }
    }
    return $null
}

function Assert-FileSha256 {
    param(
        [string]$FilePath,
        [string]$ExpectedSha256,
        [string]$ManifestPath
    )
    $want = $ExpectedSha256
    $leaf = [System.IO.Path]::GetFileName($FilePath)
    if (-not $want -and $ManifestPath) {
        $want = Resolve-ManifestSha256 -ManifestPath $ManifestPath -ArtifactName $leaf
        if (-not $want) {
            throw "Artifact '$leaf' missing from SHA-256 manifest '$ManifestPath'."
        }
    }
    if (-not $want) {
        $sidecar = "$FilePath.sha256"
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
    if (-not $want) {
        $bundledManifest = Join-Path $PSScriptRoot 'SHA256SUMS'
        if (Test-Path -LiteralPath $bundledManifest) {
            $want = Resolve-ManifestSha256 -ManifestPath $bundledManifest -ArtifactName $leaf
        }
    }
    if ($want) {
        if ($want -notmatch '^[0-9a-fA-F]{64}$') {
            throw "Invalid SHA-256 hex digest '$want' (expected 64 hex chars)."
        }
        $actual = (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $want.ToLowerInvariant()) {
            throw "SHA-256 mismatch for '$FilePath': expected $($want.ToLowerInvariant()), got $actual."
        }
        Write-Host "[OK] SHA-256 verified: $FilePath ($actual)" -ForegroundColor Green
    }
}

function Resolve-ExistingSysmonBinary {
    param([string]$PreferredPath)
    foreach ($cand in @($PreferredPath, 'C:\Windows\Sysmon64.exe', 'C:\Windows\Sysmon.exe')) {
        if ($cand -and (Test-Path -LiteralPath $cand)) {
            return $cand
        }
    }
    return $null
}

function Resolve-OrProvisionSysmonBinary {
    if (-not $DryRun) {
        Initialize-AletheiaProgramData -DirPath 'C:\ProgramData\Aletheia'
    }
    $existing = Resolve-ExistingSysmonBinary -PreferredPath $SysmonBinary
    if ($existing) {
        if (-not $DryRun) {
            Assert-FileSha256 -FilePath $existing -ExpectedSha256 $SysmonSha256 -ManifestPath $Sha256Manifest
            Assert-ValidAuthenticode -Path $existing -ExpectedSignerPattern 'Microsoft'
        }
        Write-Host "[OK] Found Sysmon binary at $existing" -ForegroundColor Green
        return $existing
    }

    $targetDir = Split-Path -Path $SysmonBinary -Parent
    if (-not $targetDir) {
        $targetDir = 'C:\ProgramData\Aletheia'
    }

    if ($SysmonArchivePath) {
        if (-not (Test-Path -LiteralPath $SysmonArchivePath)) {
            throw "Sysmon archive or binary not found: $SysmonArchivePath"
        }
        if ($SysmonArchivePath -match '\.exe$') {
            Invoke-Step "Verify and copy Sysmon binary from '$SysmonArchivePath' to '$SysmonBinary'" {
                Assert-FileSha256 -FilePath $SysmonArchivePath -ExpectedSha256 $SysmonSha256 -ManifestPath $Sha256Manifest
                Assert-ValidAuthenticode -Path $SysmonArchivePath -ExpectedSignerPattern 'Microsoft'
                Initialize-AletheiaProgramData -DirPath $targetDir
                Copy-Item -LiteralPath $SysmonArchivePath -Destination $SysmonBinary -Force
            }
            return $SysmonBinary
        }
        Invoke-Step "Verify and extract Sysmon archive '$SysmonArchivePath' into '$targetDir'" {
            Assert-FileSha256 -FilePath $SysmonArchivePath -ExpectedSha256 $SysmonSha256 -ManifestPath $Sha256Manifest
            $tmpDir = Join-Path 'C:\ProgramData\Aletheia' ('tmp-sysmon-' + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
            try {
                if (Get-Command Expand-Archive -ErrorAction SilentlyContinue) {
                    Expand-Archive -LiteralPath $SysmonArchivePath -DestinationPath $tmpDir -Force
                }
                else {
                    Add-Type -AssemblyName System.IO.Compression.FileSystem
                    [System.IO.Compression.ZipFile]::ExtractToDirectory($SysmonArchivePath, $tmpDir)
                }
                $exe = Get-ChildItem -Path $tmpDir -Recurse -Filter 'Sysmon64.exe' | Select-Object -First 1
                if (-not $exe) {
                    $exe = Get-ChildItem -Path $tmpDir -Recurse -Filter 'Sysmon.exe' | Select-Object -First 1
                }
                if (-not $exe) {
                    throw "Archive '$SysmonArchivePath' does not contain Sysmon64.exe or Sysmon.exe"
                }
                Assert-ValidAuthenticode -Path $exe.FullName -ExpectedSignerPattern 'Microsoft'
                Initialize-AletheiaProgramData -DirPath $targetDir
                Copy-Item -LiteralPath $exe.FullName -Destination $SysmonBinary -Force
            }
            finally {
                Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
        return $SysmonBinary
    }

    if ($Offline) {
        throw "Sysmon binary not found and -Offline was set. Provide -SysmonArchivePath <Sysmon.zip|Sysmon64.exe> or -SysmonBinary <path>."
    }

    Invoke-Step "Download Sysmon archive from $SysmonUrl, verify Authenticode, and install to $SysmonBinary" {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $stageDir = Join-Path 'C:\ProgramData\Aletheia' ('tmp-sysmon-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Force -Path $stageDir | Out-Null
        $tmpZip = Join-Path $stageDir 'Sysmon.zip'
        $tmpDir = Join-Path $stageDir 'unzipped'
        New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
        try {
            Invoke-WebRequest -Uri $SysmonUrl -OutFile $tmpZip -UseBasicParsing
            if ($SysmonSha256) {
                Assert-FileSha256 -FilePath $tmpZip -ExpectedSha256 $SysmonSha256 -ManifestPath $null
            }
            if (Get-Command Expand-Archive -ErrorAction SilentlyContinue) {
                Expand-Archive -LiteralPath $tmpZip -DestinationPath $tmpDir -Force
            }
            else {
                Add-Type -AssemblyName System.IO.Compression.FileSystem
                [System.IO.Compression.ZipFile]::ExtractToDirectory($tmpZip, $tmpDir)
            }
            $exe = Get-ChildItem -Path $tmpDir -Recurse -Filter 'Sysmon64.exe' | Select-Object -First 1
            if (-not $exe) {
                $exe = Get-ChildItem -Path $tmpDir -Recurse -Filter 'Sysmon.exe' | Select-Object -First 1
            }
            if (-not $exe) {
                throw "Downloaded archive from $SysmonUrl did not contain Sysmon64.exe or Sysmon.exe"
            }
            Assert-ValidAuthenticode -Path $exe.FullName -ExpectedSignerPattern 'Microsoft'
            Initialize-AletheiaProgramData -DirPath $targetDir
            Copy-Item -LiteralPath $exe.FullName -Destination $SysmonBinary -Force
        }
        finally {
            Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    return $SysmonBinary
}

function Find-RepoScript {
    param([string]$FileName)
    foreach ($cand in @(
        (Join-Path $PSScriptRoot $FileName),
        (Join-Path $PSScriptRoot ("..\..\..\scripts\" + $FileName))
    )) {
        if (Test-Path -LiteralPath $cand) {
            return (Resolve-Path -LiteralPath $cand).Path
        }
    }
    return $null
}

function Read-RegistrationSecret {
    if ($RegistrationPasswordFile) {
        if (-not (Test-Path -LiteralPath $RegistrationPasswordFile)) {
            throw "Registration password file not found: $RegistrationPasswordFile"
        }
        $val = (Get-Content -LiteralPath $RegistrationPasswordFile -Raw).Trim()
        if (-not $val) {
            throw "Registration password file is empty: $RegistrationPasswordFile"
        }
        return $val
    }
    if ([Environment]::UserInteractive) {
        $ss = Read-Host 'Wazuh registration password' -AsSecureString
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($ss)
        try {
            $val = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        }
        finally {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
        if (-not $val) {
            throw 'Registration password cannot be empty.'
        }
        return $val
    }
    throw 'Pass -RegistrationPasswordFile <path> for non-interactive Wazuh enrolment.'
}

function Resolve-AndVerifyWazuhMsi {
    Initialize-AletheiaProgramData -DirPath 'C:\ProgramData\Aletheia'
    $msi = $null
    $stageDir = $null
    try {
        if ($MsiPath) {
            if (-not (Test-Path -LiteralPath $MsiPath)) {
                throw "Wazuh MSI not found: $MsiPath"
            }
            $msi = $MsiPath
        }
        else {
            if ($Offline) {
                throw 'Wazuh MSI not given and -Offline was set. Provide -MsiPath <path>.'
            }
            $stageDir = Join-Path 'C:\ProgramData\Aletheia' ('tmp-msi-' + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Force -Path $stageDir | Out-Null
            $msi = Join-Path $stageDir 'wazuh-agent.msi'
            Write-Host "[*] Downloading Wazuh agent MSI from $MsiUrl" -ForegroundColor Gray
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -Uri $MsiUrl -OutFile $msi -UseBasicParsing
        }

        Assert-FileSha256 -FilePath $msi -ExpectedSha256 $MsiSha256 -ManifestPath $Sha256Manifest
        Assert-ValidAuthenticode -Path $msi -ExpectedSignerPattern 'Wazuh'
        return [pscustomobject]@{ Path = $msi; TempDir = $stageDir }
    }
    catch {
        if ($stageDir -and (Test-Path -LiteralPath $stageDir)) {
            Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
        }
        throw
    }
}

function Install-WazuhStandalone {
    param([string]$ReplayScriptPath)
    $agentDir = 'C:\Program Files (x86)\ossec-agent'
    $conf = Join-Path $agentDir 'ossec.conf'
    $keyFile = Join-Path $agentDir 'client.keys'
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)

    $secret = Read-RegistrationSecret

    Initialize-AletheiaProgramData -DirPath 'C:\ProgramData\Aletheia'
    $backupDir = $null
    $keyBak = $null
    $hadKey = (Test-Path -LiteralPath $keyFile) -and ((Get-Content -LiteralPath $keyFile -Raw -ErrorAction SilentlyContinue).Trim())
    if ($hadKey) {
        $backupDir = Join-Path 'C:\ProgramData\Aletheia' ('backup-' + (Get-Date -Format 'yyyyMMddHHmmss'))
        New-Item -ItemType Directory -Force -Path $backupDir | Out-Null
        $keyBak = Join-Path $backupDir 'client.keys.bak'
        Copy-Item -LiteralPath $keyFile -Destination $keyBak -Force
        Write-Host "[OK] Preserved existing client.keys at $keyBak" -ForegroundColor Green
    }

    # Ensure temp MSI and backup keys are cleaned/restored even when msiexec or service start fails.
    $msiInfo = $null
    try {
        $msiInfo = Resolve-AndVerifyWazuhMsi
        $msi = $msiInfo.Path

        # Note: WAZUH_REGISTRATION_PASSWORD is omitted intentionally so no secret enters Win32_Process argv.
        $msiArgs = @(
            '/i', "`"$msi`"", '/q',
            "WAZUH_MANAGER=$Manager",
            "WAZUH_MANAGER_PORT=$EventPort",
            "WAZUH_REGISTRATION_SERVER=$Manager",
            "WAZUH_REGISTRATION_PORT=$AuthdPort",
            "WAZUH_AGENT_NAME=$AgentName",
            "WAZUH_AGENT_GROUP=$Group"
        )
        $global:LASTEXITCODE = 0
        $proc = Start-Process msiexec.exe -Wait -PassThru -ArgumentList $msiArgs
        if ($proc.ExitCode -ne 0) {
            throw "msiexec.exe exited with code $($proc.ExitCode)"
        }

        $passFile = Join-Path $agentDir 'authd.pass'
        [System.IO.File]::WriteAllText($passFile, $secret, $utf8NoBom)
        $secret = $null
        $acl = Get-Acl $passFile
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($rule in @($acl.Access)) {
            $acl.RemoveAccessRule($rule) | Out-Null
        }
        foreach ($id in 'NT AUTHORITY\SYSTEM', 'BUILTIN\Administrators') {
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($id, 'FullControl', 'Allow')))
        }
        Set-Acl $passFile $acl

        $localfileRx = '(?s)<localfile>(?:(?!</localfile>).)*?<location>(?:Application|Security|System)</location>(?:(?!</localfile>).)*?</localfile>\s*'
        $rawConf = Get-Content -LiteralPath $conf -Raw
        $cleanConf = [regex]::Replace($rawConf, $localfileRx, '')
        [System.IO.File]::WriteAllText($conf, $cleanConf, $utf8NoBom)
        if (([regex]::Matches($cleanConf, '<location>(Application|Security|System)</location>')).Count -ne 0) {
            throw 'Failed to strip stock Application/Security/System <localfile> blocks from ossec.conf.'
        }

        if (-not $SkipReplayScript -and $ReplayScriptPath) {
            $arBin = Join-Path $agentDir 'active-response\bin'
            New-Item -ItemType Directory -Force -Path $arBin | Out-Null
            Copy-Item -LiteralPath $ReplayScriptPath -Destination (Join-Path $arBin 'endpoint-history-export.ps1') -Force
        }

        Start-Service -Name 'WazuhSvc'
        Start-Sleep -Seconds 10

        $postKey = Get-Content -LiteralPath $keyFile -Raw -ErrorAction SilentlyContinue
        if (-not (Test-Path -LiteralPath $keyFile) -or ($null -eq $postKey) -or (-not $postKey.Trim())) {
            throw "Wazuh enrolment did not populate client.keys. Check $agentDir\ossec.log."
        }

        $merged = Join-Path $agentDir 'shared\merged.mg'
        if (-not (Test-Path -LiteralPath $merged) -or -not (Select-String -LiteralPath $merged -Pattern 'tenant_id' -SimpleMatch -Quiet)) {
            throw "Group configuration has not arrived ($merged missing tenant_id). Ensure group '$Group' exists and is populated on manager."
        }
        Write-Host "[OK] Wazuh agent enrolled in group '$Group' against $Manager`:$EventPort" -ForegroundColor Green
    }
    catch {
        if ($keyBak -and (Test-Path -LiteralPath $keyBak)) {
            $currKey = Get-Content -LiteralPath $keyFile -Raw -ErrorAction SilentlyContinue
            if (-not (Test-Path -LiteralPath $keyFile) -or ($null -eq $currKey) -or (-not $currKey.Trim())) {
                New-Item -ItemType Directory -Force -Path $agentDir | Out-Null
                Copy-Item -LiteralPath $keyBak -Destination $keyFile -Force
            }
        }
        throw
    }
    finally {
        $secret = $null
        if ($msiInfo -and $msiInfo.TempDir -and (Test-Path -LiteralPath $msiInfo.TempDir)) {
            Remove-Item -LiteralPath $msiInfo.TempDir -Recurse -Force -ErrorAction SilentlyContinue
        }
        if ($keyBak -and (Test-Path -LiteralPath $keyBak)) {
            Remove-Item -LiteralPath $keyBak -Force -ErrorAction SilentlyContinue
        }
        if ($backupDir -and (Test-Path -LiteralPath $backupDir) -and -not (Get-ChildItem -LiteralPath $backupDir -Force -ErrorAction SilentlyContinue)) {
            Remove-Item -LiteralPath $backupDir -Force -ErrorAction SilentlyContinue
        }
    }
}

function Test-WazuhHealth {
    $agentDir = 'C:\Program Files (x86)\ossec-agent'
    $conf = Join-Path $agentDir 'ossec.conf'
    if (-not (Test-Path -LiteralPath $conf)) {
        if ($Manager) {
            Write-Host "[FAIL] Wazuh agent not installed ($conf missing)" -ForegroundColor Red
            return 1
        }
        Write-Host '[INFO] Wazuh agent not present; skipping Wazuh verification (OS baseline verified).' -ForegroundColor DarkGray
        return 0
    }

    $failures = 0
    $svc = Get-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue
    if (-not $svc -or $svc.Status -ne 'Running') {
        Write-Host '[FAIL] WazuhSvc is not Running' -ForegroundColor Red
        $failures++
    }
    else {
        Write-Host '[OK] WazuhSvc is Running' -ForegroundColor Green
    }

    $keyFile = Join-Path $agentDir 'client.keys'
    if (-not (Test-Path -LiteralPath $keyFile) -or -not ((Get-Content -LiteralPath $keyFile -Raw -ErrorAction SilentlyContinue).Trim())) {
        Write-Host "[FAIL] $keyFile is empty or missing" -ForegroundColor Red
        $failures++
    }
    else {
        Write-Host "[OK] $keyFile populated" -ForegroundColor Green
    }

    $rawConf = Get-Content -LiteralPath $conf -Raw
    $localfileRx = '<location>(?:Application|Security|System)</location>'
    if ([regex]::IsMatch($rawConf, $localfileRx)) {
        Write-Host "[FAIL] Stock local <localfile> blocks still present in $conf" -ForegroundColor Red
        $failures++
    }
    else {
        Write-Host "[OK] No duplicate stock <localfile> blocks in $conf" -ForegroundColor Green
    }

    $merged = Join-Path $agentDir 'shared\merged.mg'
    if ((Test-Path -LiteralPath $merged) -and (Select-String -LiteralPath $merged -Pattern 'tenant_id' -SimpleMatch -Quiet)) {
        Write-Host "[OK] Group policy tenant_id present in $merged" -ForegroundColor Green
    }
    else {
        Write-Host "[FAIL] tenant_id not found in $merged" -ForegroundColor Red
        $failures++
    }
    return $failures
}

$sysmonInstaller = Join-Path $PSScriptRoot 'install-sysmon-modular.ps1'
if (-not (Test-Path -LiteralPath $sysmonInstaller)) {
    throw "Required helper script not found: $sysmonInstaller"
}
if (-not (Test-Path -LiteralPath $SysmonConfig)) {
    throw "Sysmon baseline config not found: $SysmonConfig"
}

if (-not $DryRun) {
    Assert-AdministratorRole
}

if ($VerifyOnly) {
    $global:LASTEXITCODE = 0
    & $sysmonInstaller -SysmonConfig $SysmonConfig -VerifyOnly
    if ($LASTEXITCODE -ne 0) {
        throw "OS telemetry verification failed (exit=$LASTEXITCODE)"
    }
    if (-not $SkipWazuh) {
        $wFailures = Test-WazuhHealth
        if ($wFailures -gt 0) {
            throw "Wazuh verification failed with $wFailures error(s)."
        }
    }
    Write-Host '[OK] Windows automated logging verification passed.' -ForegroundColor Green
    exit 0
}

if ($Manager -and -not $SkipWazuh -and -not $Group) {
    throw 'When -Manager is specified without -SkipWazuh, -Group <tenant> is required.'
}
if ($Manager -and -not $SkipWazuh -and -not $AgentName) {
    throw 'When -Manager is specified without -SkipWazuh, -AgentName cannot be empty.'
}

$resolvedSysmon = Resolve-OrProvisionSysmonBinary

$baselineParams = @{
    SysmonBinary = $resolvedSysmon
    SysmonConfig = $SysmonConfig
}
if ($SysmonSha256) { $baselineParams['SysmonSha256'] = $SysmonSha256 }
if ($SkipIis) { $baselineParams['SkipIis'] = $true }
if ($DryRun) { $baselineParams['DryRun'] = $true }

$global:LASTEXITCODE = 0
& $sysmonInstaller @baselineParams
if ($LASTEXITCODE -ne 0) {
    throw "install-sysmon-modular.ps1 failed with exit code $LASTEXITCODE"
}

if ($Manager -and -not $SkipWazuh) {
    $wazuhInstaller = Find-RepoScript -FileName 'install-wazuh-agent.ps1'
    $replayScript = Find-RepoScript -FileName 'endpoint-history-export.ps1'
    if ($DryRun) {
        $srcDesc = if ($MsiPath) { "local MSI $MsiPath" } elseif ($Offline) { 'OFFLINE missing -MsiPath' } else { $MsiUrl }
        if ($Offline -and -not $MsiPath) {
            throw 'When -Offline and -Manager are set, -MsiPath <wazuh-agent.msi> is required.'
        }
        Write-Host "[DRY-RUN] Install/enrol Wazuh agent ($srcDesc) with Authenticode/SHA-256 verification for Manager=${Manager}:${EventPort} Authd=${AuthdPort} Group=$Group AgentName=$AgentName" -ForegroundColor Cyan
        Write-Host '[DRY-RUN] Strip duplicate stock <localfile> blocks, write ACL-hardened authd.pass, and verify tenant_id in shared\merged.mg' -ForegroundColor Cyan
    }
    elseif ($wazuhInstaller) {
        if ($Offline -and -not $MsiPath) {
            throw 'When -Offline and -Manager are set, -MsiPath <wazuh-agent.msi> is required.'
        }
        $msiInfo = $null
        $backupDir = $null
        $keyBak = $null
        $agentDir = 'C:\Program Files (x86)\ossec-agent'
        $keyFile = Join-Path $agentDir 'client.keys'
        try {
            $msiInfo = Resolve-AndVerifyWazuhMsi
            $hadKey = (Test-Path -LiteralPath $keyFile) -and ((Get-Content -LiteralPath $keyFile -Raw -ErrorAction SilentlyContinue).Trim())
            if ($hadKey) {
                $backupDir = Join-Path 'C:\ProgramData\Aletheia' ('backup-' + (Get-Date -Format 'yyyyMMddHHmmss'))
                New-Item -ItemType Directory -Force -Path $backupDir | Out-Null
                $keyBak = Join-Path $backupDir 'client.keys.bak'
                Copy-Item -LiteralPath $keyFile -Destination $keyBak -Force
            }
            $wazuhParams = @{
                Manager   = $Manager
                Group     = $Group
                EventPort = $EventPort
                AuthdPort = $AuthdPort
                AgentName = $AgentName
                MsiUrl    = $MsiUrl
                MsiPath   = $msiInfo.Path
            }
            if ($RegistrationPasswordFile) { $wazuhParams['RegistrationPasswordFile'] = $RegistrationPasswordFile }
            if ($SkipReplayScript -or -not $replayScript) {
                $wazuhParams['SkipReplayScript'] = $true
            }
            else {
                $wazuhParams['ReplayScript'] = $replayScript
            }
            $global:LASTEXITCODE = 0
            & $wazuhInstaller @wazuhParams
            if ($LASTEXITCODE -ne 0) {
                throw "install-wazuh-agent.ps1 exited with code $LASTEXITCODE"
            }
        }
        catch {
            if ($keyBak -and (Test-Path -LiteralPath $keyBak)) {
                $currKey = Get-Content -LiteralPath $keyFile -Raw -ErrorAction SilentlyContinue
                if (-not (Test-Path -LiteralPath $keyFile) -or ($null -eq $currKey) -or (-not $currKey.Trim())) {
                    New-Item -ItemType Directory -Force -Path $agentDir | Out-Null
                    Copy-Item -LiteralPath $keyBak -Destination $keyFile -Force
                }
            }
            throw
        }
        finally {
            if ($msiInfo -and $msiInfo.TempDir -and (Test-Path -LiteralPath $msiInfo.TempDir)) {
                Remove-Item -LiteralPath $msiInfo.TempDir -Recurse -Force -ErrorAction SilentlyContinue
            }
            if ($keyBak -and (Test-Path -LiteralPath $keyBak)) {
                Remove-Item -LiteralPath $keyBak -Force -ErrorAction SilentlyContinue
            }
            if ($backupDir -and (Test-Path -LiteralPath $backupDir) -and -not (Get-ChildItem -LiteralPath $backupDir -Force -ErrorAction SilentlyContinue)) {
                Remove-Item -LiteralPath $backupDir -Force -ErrorAction SilentlyContinue
            }
        }
    }
    else {
        Install-WazuhStandalone -ReplayScriptPath $replayScript
    }
}
elseif (-not $Manager) {
    Write-Host '[INFO] -Manager omitted: configured OS telemetry baseline only (Sysmon, auditpol, 4688, PS 4104).' -ForegroundColor DarkGray
}

Write-Host '[OK] Windows automated logging setup complete. Verify on cluster: make wazuh-verify-collection HOST=<hostname> EXPECT_TENANT=<tenant>' -ForegroundColor Green
