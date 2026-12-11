<#
.SYNOPSIS
  Install vaulthound machine layer on a normal Windows device.
  NOT YET TESTED ON WINDOWS. Review every action before running.

.DESCRIPTION
  Elevation is required ONCE, here: create the vh-runner low-privilege
  user, create the vaulthound service under a dedicated account
  (NT SERVICE\vaulthound by default, NEVER LocalSystem unless
  -UseLocalSystem is passed explicitly with its warning), create the
  state directory with a protected ACL (deny interactive user and
  vh-runner), and register WFP objects via the elevated helper.

  The gateway itself must not run as LocalSystem: that is full machine
  control and voids the ACL story. See docs/windows.md.

  Use -WhatIf to see every action without changing anything.
  This script is reversible by uninstall.ps1.

.PARAMETER BinPath
  Path to vh.exe (the gateway binary). Must exist unless -WhatIf.
.PARAMETER UseLocalSystem
  DANGEROUS, debugging only: run the service as LocalSystem.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string]$BinPath = "$env:ProgramFiles\vaulthound\vh.exe",
    [string]$StateDir = "$env:ProgramData\vaulthound\state",
    [string]$WorkDir  = "$env:ProgramData\vaulthound\work",
    [switch]$UseLocalSystem
)

$ErrorActionPreference = 'Stop'
$ServiceName = 'vaulthound'
$RunnerUser  = 'vh-runner'
$ServiceAccount = if ($UseLocalSystem) { 'LocalSystem' } else { "NT SERVICE\$ServiceName" }

if ($UseLocalSystem) {
    Write-Warning 'UseLocalSystem: the gateway will run with FULL machine control. A gateway compromise becomes SYSTEM and the state ACL deny proves nothing about the gateway itself. Debugging only; never the default.'
}

# --- Admin check (install-time only) -------------------------------------
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'install.ps1 must run elevated ONCE (create user/service, set ACLs, register WFP). Day-to-day running needs no elevation.'
}

if (-not $WhatIfPreference -and -not (Test-Path $BinPath)) {
    throw "Gateway binary not found: $BinPath (build it first, or pass -BinPath). Nothing was changed."
}

# --- 1. Low-privilege runner user ----------------------------------------
if (Get-LocalUser -Name $RunnerUser -ErrorAction SilentlyContinue) {
    Write-Host "User $RunnerUser already exists; leaving it as-is."
} elseif ($PSCmdlet.ShouldProcess($RunnerUser, 'Create low-privilege local user (no admin, no interactive logon intended)')) {
    # Random password, never printed or stored by this script. The
    # account is for token creation by the gateway, not human logon.
    $bytes = New-Object byte[] 32
    [Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    $password = ConvertTo-SecureString ([Convert]::ToBase64String($bytes)) -AsPlainText -Force
    New-LocalUser -Name $RunnerUser -Password $password `
        -Description 'Vault Hound low-privilege runner (agent/tool processes)' `
        -PasswordNeverExpires -UserMayNotChangePassword | Out-Null
    Write-Host "Created user $RunnerUser."
}

# --- 2. State/work directories + ACLs ------------------------------------
foreach ($dir in @($StateDir, $WorkDir)) {
    if ($PSCmdlet.ShouldProcess($dir, 'Create directory')) {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
    }
}
# Protected DACL: service account + SYSTEM full; interactive user and
# vh-runner explicitly DENIED on state. Explicit deny beats allow.
# SIDs are resolved here at install time, never hardcoded.
function Get-SidString([string]$Account) {
    (New-Object Security.Principal.NTAccount($Account)).Translate(
        [Security.Principal.SecurityIdentifier]).Value
}
if ($PSCmdlet.ShouldProcess($StateDir, 'Set protected ACL (deny interactive user and vh-runner)')) {
    $interactive = $identity.Name
    # NOTE: NT SERVICE\vaulthound resolves only after the service exists;
    # if resolution fails, stop rather than applying a wrong ACL.
    try {
        $svcSid = Get-SidString $ServiceAccount
    } catch {
        throw "Cannot resolve service account '$ServiceAccount' yet. Create the service first (step 3) or use a dedicated local service user. ACL NOT applied; aborting so state is never left unprotected by mistake."
    }
    $runnerSid = Get-SidString $RunnerUser
    $interactiveSid = Get-SidString $interactive
    $sddl = "D:P(A;OICI;FA;;;$svcSid)(A;OICI;FA;;;SY)(D;OICI;FA;;;$interactiveSid)(D;OICI;FA;;;$runnerSid)"
    $acl = Get-Acl $StateDir
    $acl.SetSecurityDescriptorSddlForm($sddl)
    Set-Acl -Path $StateDir -AclObject $acl
    Write-Host "State ACL applied to $StateDir"
}

# --- 3. Service under dedicated account (not LocalSystem) ----------------
if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    Write-Host "Service $ServiceName already exists; leaving it as-is. Check its account manually: it must NOT be LocalSystem."
} elseif ($PSCmdlet.ShouldProcess($ServiceName, "Create service as $ServiceAccount")) {
    # sc.exe is used so the virtual service account form is explicit.
    # obj= with NT SERVICE\vaulthound needs no password.
    $bin = "`"$BinPath`" serve --state `"$StateDir`""
    if ($UseLocalSystem) {
        & sc.exe create $ServiceName binPath= $bin obj= 'LocalSystem' start= auto
    } else {
        & sc.exe create $ServiceName binPath= $bin obj= $ServiceAccount start= auto
    }
    if ($LASTEXITCODE -ne 0) { throw "sc.exe create failed ($LASTEXITCODE). Service NOT created." }
    Write-Host "Created service $ServiceName as $ServiceAccount (not started; configure engagement first)."
}

# --- 4. WFP provider/filters (elevated helper, not faked here) -----------
# Registering WFP provider/sublayer/persistent default-block filters
# requires administrator. The gateway binary must expose an elevated
# install subcommand; until it exists and is tested on Windows, this
# step MUST NOT pretend filters were installed.
if ($PSCmdlet.ShouldProcess('WFP', 'Register vaulthound provider/sublayer/persistent default-block filters')) {
    Write-Warning 'WFP registration is NOT implemented in the binary yet (src/win/wfp.rs is a skeleton, untested on Windows). No filters were installed by this script. Do not run an agent expecting WFP enforcement.'
    Write-Host 'Verify manually after a future tested install: netsh wfp show state'
}

Write-Host 'Install script finished. NOT YET TESTED ON WINDOWS — run the acceptance tests in docs/windows.md before trusting any boundary.'
