<#
.SYNOPSIS
  Uninstall vaulthound machine layer. NOT YET TESTED ON WINDOWS.

.DESCRIPTION
  Reverses install.ps1 in safe order: stop/remove service, remove WFP
  objects, remove vh-runner user. State directory is KEPT unless
  -RemoveState is passed explicitly (it contains the signed ledger and
  evidence; deleting it destroys the audit record).

  Use -WhatIf to see every action without changing anything.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string]$StateDir = "$env:ProgramData\vaulthound\state",
    [switch]$RemoveState,
    [switch]$RemoveRunnerUser
)

$ErrorActionPreference = 'Stop'
$ServiceName = 'vaulthound'
$RunnerUser  = 'vh-runner'

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'uninstall.ps1 must run elevated (remove service/WFP/user).'
}

# --- 1. Service ------------------------------------------------------------
$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($svc) {
    if ($svc.Status -ne 'Stopped' -and $PSCmdlet.ShouldProcess($ServiceName, 'Stop service')) {
        Stop-Service -Name $ServiceName -Force
    }
    if ($PSCmdlet.ShouldProcess($ServiceName, 'Delete service')) {
        & sc.exe delete $ServiceName
        if ($LASTEXITCODE -ne 0) { throw "sc.exe delete failed ($LASTEXITCODE)." }
        Write-Host "Deleted service $ServiceName."
    }
} else {
    Write-Host "Service $ServiceName not present; nothing to delete."
}

# --- 2. WFP objects ----------------------------------------------------------
# Filters first, then sublayer, then provider — orphaned references to a
# deleted provider/SID are exactly what uninstall must not leave behind.
# The binary helper that enumerates/deletes our GUIDs is not implemented
# or tested yet; do not fake removal.
if ($PSCmdlet.ShouldProcess('WFP', 'Remove vaulthound filters, sublayer, provider')) {
    Write-Warning 'WFP removal helper is NOT implemented/tested yet. This script did NOT remove any WFP filters. Inspect with: netsh wfp show state ; netsh wfp show filters'
}

# --- 3. Runner user (explicit opt-in) ---------------------------------------
if ($RemoveRunnerUser) {
    if (Get-LocalUser -Name $RunnerUser -ErrorAction SilentlyContinue) {
        if ($PSCmdlet.ShouldProcess($RunnerUser, 'Remove low-privilege runner user')) {
            Remove-LocalUser -Name $RunnerUser
            Write-Host "Removed user $RunnerUser."
        }
    }
} else {
    Write-Host "Keeping user $RunnerUser (pass -RemoveRunnerUser to remove it)."
}

# --- 4. State (explicit opt-in, destructive) --------------------------------
if ($RemoveState) {
    if (Test-Path $StateDir) {
        if ($PSCmdlet.ShouldProcess($StateDir, 'DELETE state directory including signed ledger and evidence')) {
            Remove-Item -Recurse -Force $StateDir
            Write-Host "Deleted state directory $StateDir."
        }
    }
} else {
    Write-Host "Keeping state directory $StateDir (signed ledger/evidence). Pass -RemoveState to delete it."
}

Write-Host 'Uninstall script finished. NOT YET TESTED ON WINDOWS.'
