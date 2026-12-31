# Install, enrol and prepare a Windows endpoint in one pass.
#
# The install itself is one msiexec call and always was. What this wraps is the three things that
# have to happen around it and that a human retyping a document keeps getting wrong:
#
#   1. the enrolment password must not travel on a command line
#   2. the MSI's own <localfile> blocks must go, or three channels are collected TWICE
#   3. the replay script must be ON the endpoint before the manager can ever trigger it
#
# (3) is the one the onboarding document used to omit entirely. Active Response runs
# AR_BINDIR/<name> and the file must already exist - the manager can trigger but cannot deliver
# (src/os_execd/exec.c). Install is the only moment we are on the machine, so it is the only moment
# that file can arrive.
#
#   .\install-wazuh-agent.ps1 -Manager 192.0.2.1 -Group acme -RegistrationPasswordFile .\reg.pass
#   .\install-wazuh-agent.ps1 -Manager wazuh.acme.local -Group acme -MsiPath \\fs01\pkg\wazuh.msi
#   .\install-wazuh-agent.ps1 -Manager 10.0.0.5 -Group acme        # prompts for the password
[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$Manager,
  [Parameter(Mandatory)][string]$Group,          # the group IS the tenant, and it must be POPULATED
  [string]$EventPort = '1514',
  [string]$AuthdPort = '1515',
  # The password reaches the endpoint as a FILE, never as a parameter value. A string parameter
  # would sit in the caller's history and in this process's command line, and msiexec's
  # WAZUH_REGISTRATION_PASSWORD property is worse still - it is visible in Win32_Process to any
  # local admin for the whole install. Wazuh's own file mechanism avoids both.
  [string]$RegistrationPasswordFile,
  [string]$MsiPath,                              # internal share - preferred for a fleet
  [string]$MsiUrl = 'https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.7-1.msi',
  [string]$ReplayScript,
  # authd runs with <force><enabled>no</enabled></force> and <use_source_ip>no</use_source_ip>, so
  # the agent's identity is its NAME and a name that already exists is REFUSED. A rebuilt host keeps
  # its hostname, so it collides with its own former registration. Override here, or remove the old
  # agent on the manager - those are the only two ways through.
  [string]$AgentName = $env:COMPUTERNAME,
  [switch]$SkipReplayScript
)
$ErrorActionPreference = 'Stop'
# Windows PowerShell 5.1 leaves $PSScriptRoot empty in a param() default when the script runs with -File.
if (-not $ReplayScript) { $ReplayScript = Join-Path $PSScriptRoot 'endpoint-history-export.ps1' }
$AgentDir  = "C:\Program Files (x86)\ossec-agent"
$Conf      = "$AgentDir\ossec.conf"
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
          ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "run as Administrator"
}

# -- 1. the password, before anything else - no file, no install --------------
if ($RegistrationPasswordFile) {
  if (-not (Test-Path $RegistrationPasswordFile)) { throw "no such password file: $RegistrationPasswordFile" }
  $secret = (Get-Content $RegistrationPasswordFile -Raw).Trim()
} elseif ([Environment]::UserInteractive) {
  $ss = Read-Host "registration password" -AsSecureString
  $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($ss)
  try { $secret = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
  finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
} else {
  throw "no -RegistrationPasswordFile and no console to prompt on - a silent deployment must pass the file"
}
if (-not $secret) { throw "the password is empty" }

# -- 1b. an existing identity is preserved, never discarded ------------------
# A valid client.keys means the agent does NOT re-enrol, which is what makes re-running this script
# safe. And deleting it to "force a clean enrolment" is the trap: with force disabled the duplicate
# name is refused and the endpoint is left with no credential at all. So it is copied aside and put
# back if enrolment fails.
$KeyFile  = "$AgentDir\client.keys"
$keyBak   = $null
$hadKey   = (Test-Path $KeyFile) -and ((Get-Content $KeyFile -Raw -ErrorAction SilentlyContinue).Trim())
if ($hadKey) {
  $keyBak = "$env:TEMP\client.keys.$(Get-Date -Format yyyyMMddHHmmss)"
  Copy-Item $KeyFile $keyBak -Force
  Write-Host "  already enrolled - existing client.keys preserved ($keyBak); no re-enrolment will be attempted"
}

# -- 2. the package -----------------------------------------------------------
if ($MsiPath) {
  if (-not (Test-Path $MsiPath)) { throw "no such MSI: $MsiPath" }
  $msi = $MsiPath
} else {
  $msi = Join-Path $env:TEMP 'wazuh-agent.msi'
  Write-Host "  downloading $MsiUrl"
  # TLS 1.2 is not the default on stock PowerShell 5.1 and the download fails with a connection
  # reset that says nothing about protocol versions.
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  Invoke-WebRequest $MsiUrl -OutFile $msi -UseBasicParsing
}

# -- 3. install and enrol - note what is NOT in this argument list ------------
# WAZUH_REGISTRATION_PASSWORD is deliberately absent. The agent enrols on service start using the
# authd.pass written below, so the secret never enters any process's arguments.
$msiArgs = @('/i', "`"$msi`"", '/q',
          "WAZUH_MANAGER=$Manager",
          "WAZUH_MANAGER_PORT=$EventPort",
          "WAZUH_REGISTRATION_SERVER=$Manager",
          "WAZUH_REGISTRATION_PORT=$AuthdPort",
          "WAZUH_AGENT_NAME=$AgentName",
          "WAZUH_AGENT_GROUP=$Group")
Write-Host "  installing (group=$Group, manager=$Manager`:$EventPort)"
$p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList $msiArgs
if ($p.ExitCode -ne 0) { throw "msiexec exited $($p.ExitCode)" }

# -- 4. authd.pass, readable by SYSTEM and Administrators only ----------------
$passFile = "$AgentDir\authd.pass"
[System.IO.File]::WriteAllText($passFile, $secret, $Utf8NoBom)
$secret = $null
$acl = Get-Acl $passFile
$acl.SetAccessRuleProtection($true, $false)          # stop inheriting Users from Program Files
foreach ($r in @($acl.Access)) { $acl.RemoveAccessRule($r) | Out-Null }
foreach ($id in 'NT AUTHORITY\SYSTEM', 'BUILTIN\Administrators') {
  $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
      $id, 'FullControl', 'Allow')))
}
Set-Acl $passFile $acl
Write-Host "  authd.pass written (SYSTEM + Administrators only)"

# -- 5. drop the MSI's own event-log blocks -----------------------------------
# The group config re-declares Application, Security and System, and Wazuh MERGES local with shared
# rather than overriding - so each is subscribed twice and nothing downstream dedups it. Worse, the
# copy that wins is the local one, which carries no only-future-events, so those three lose their
# downtime gap as well. There is no MSI property that suppresses these blocks; the vendor's variable
# list has nothing for supplying a config. Editing after install is the only route.
$re = '(?s)<localfile>(?:(?!</localfile>).)*?<location>(?:Application|Security|System)</location>(?:(?!</localfile>).)*?</localfile>\s*'
$c  = [regex]::Replace((Get-Content $Conf -Raw), $re, '')
# No BOM: Set-Content -Encoding UTF8 on 5.1 writes one, and a BOM ahead of the XML declaration makes
# the agent refuse to parse its own config.
[System.IO.File]::WriteAllText($Conf, $c, $Utf8NoBom)
if (([regex]::Matches($c, '<location>(Application|Security|System)</location>')).Count -ne 0) {
  throw "stock <localfile> blocks still present - the replace did not take, and those channels would be collected twice"
}
Write-Host "  stock event-log blocks removed"

# -- 6. place the replay script where Active Response can reach it ------------
# exec.c builds AR_BINDIR/<name>, rejects '..', and drops a name with no file behind it, logging
# "Active response command not present". So a manager-side trigger against an endpoint that never
# received this file fails with a message nobody is watching for.
if (-not $SkipReplayScript) {
  $arBin = "$AgentDir\active-response\bin"
  if (-not (Test-Path $ReplayScript)) {
    throw "replay script not found at $ReplayScript - pass -ReplayScript, or -SkipReplayScript to accept that Active Response will have nothing to run"
  }
  New-Item -ItemType Directory -Force -Path $arBin | Out-Null
  Copy-Item $ReplayScript (Join-Path $arBin 'endpoint-history-export.ps1') -Force
  Write-Host "  replay script placed in active-response\bin"
}

# -- 7. start, then prove the two things that silently fail -------------------
Start-Service WazuhSvc
Start-Sleep -Seconds 10

if (-not (Test-Path $KeyFile) -or -not (Get-Content $KeyFile -Raw -ErrorAction SilentlyContinue).Trim()) {
  if ($keyBak) {
    Copy-Item $keyBak $KeyFile -Force
    Write-Host "  enrolment failed - the previous client.keys has been restored, identity intact"
  }
  # Ordered by what actually happens, not by what is easiest to check. A re-install or a rebuilt
  # host hits the duplicate first, and blaming the password sends the operator to the wrong system.
  throw ("client.keys is empty - enrolment did not complete. Read $AgentDir\ossec.log for authd's own " +
         "reply, then work down this list:`n" +
         "  1. DUPLICATE NAME - '$AgentName' is already registered. authd runs force.enabled=no and " +
         "use_source_ip=no, so the name is the identity and re-registering it is refused. This is the " +
         "usual cause on a re-install or a rebuilt host. Fix: remove the old agent on the manager " +
         "(/var/ossec/bin/manage_agents), or re-run with -AgentName <something-unique>.`n" +
         "  2. GROUP - '$Group' must EXIST on the manager; authd validates the directory " +
         "etc/shared/$Group and rejects with 'Invalid group'.`n" +
         "  3. PASSWORD - authd.pass must match the manager's.`n" +
         "  4. REACHABILITY - port $AuthdPort on $Manager.")
}
Write-Host ("  enrolled: {0}" -f (((Get-Content $KeyFile -Raw).Trim() -split '\s+')[0..1] -join ' '))
if ($keyBak) { Remove-Item $keyBak -Force -ErrorAction SilentlyContinue }

# merged.mg is the only proof the GROUP is populated. An agent in an empty group is Active, reports
# Synchronized, and collects nothing but its own startup scans - which reads as a healthy agent for
# about twelve hours.
$mg = "$AgentDir\shared\merged.mg"
$ok = (Test-Path $mg) -and (Select-String -LiteralPath $mg -Pattern 'tenant_id' -SimpleMatch -Quiet)
if (-not $ok) {
  throw ("group config has not arrived: $mg carries no tenant_id. The agent is enrolled into a group " +
         "that is EMPTY or nonexistent. Fix it on the MANAGER - the endpoint is not the problem.")
}
Select-String -LiteralPath $mg -Pattern 'tenant_id|Sysmon' | ForEach-Object { Write-Host ("    {0}" -f $_.Line.Trim()) }
Write-Host "`n  done - live collection is running. History is a separate job: endpoint-history-export.ps1"
