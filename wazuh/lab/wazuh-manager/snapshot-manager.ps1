<#
.SYNOPSIS
  Clean-shutdown VirtualBox snapshot of the Wazuh manager VM wazuh-4-14-dev
  before any ShadowMatrix change (CONTRACT.md section 0.2, design section 8).

.DESCRIPTION
  Windows PowerShell 5.1 compatible (no &&, no ternaries, no ?? operators).

  Take mode (default):
    1. Refuse if free space on C: is below -MinFreeGB (default 10 GB; design stop condition).
    2. cd <HOST_USER_HOME>\wazuh414-vagrant ; vagrant halt (clean power-off)
    3. VBoxManage snapshot wazuh-4-14-dev take "pre-shadowmatrix-wazuh-benchmark-<UTC yyyyMMddTHHmmssZ>" --description "..."
    4. VBoxManage snapshot wazuh-4-14-dev list
    5. vagrant up
    6. Everything is transcribed to <HOST_USER_HOME>\Documents\shadowmatrix\wazuh-benchmark\results\calibration\<UTC>\snapshot-<UTC>.log
       (results\baseline\ is the read-only pre-change inventory per CONTRACT.md section 1 and is never written here;
       override with -LogDir, e.g. an existing results\calibration\<CAL_TS>\ directory)

  Restore mode (-Restore <snapshotName>):
    Prints the EXPORT EVIDENCE FIRST warning and requires -IAcknowledgeEvidenceExported,
    then vagrant halt ; VBoxManage snapshot restore <name> ; vagrant up.
    Restoring erases everything on the manager written after the snapshot,
    including /var/ossec/logs/alerts/alerts.json. Export raw-alerts.jsonl and
    checksums to the host workspace BEFORE restoring.

  -ListOnly prints the snapshot list and exits. -DryRun prints the commands only.

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File .\snapshot-manager.ps1
  powershell -NoProfile -ExecutionPolicy Bypass -File .\snapshot-manager.ps1 -ListOnly
  powershell -NoProfile -ExecutionPolicy Bypass -File .\snapshot-manager.ps1 -Restore pre-shadowmatrix-wazuh-benchmark-20260910T200000Z -IAcknowledgeEvidenceExported
#>
[CmdletBinding()]
param(
  [double]$MinFreeGB = 10,
  [string]$VmName = "wazuh-4-14-dev",
  [string]$VagrantProject = "<HOST_USER_HOME>\wazuh414-vagrant",
  [string]$LogDir = "",
  [string]$Restore = "",
  [switch]$IAcknowledgeEvidenceExported,
  [switch]$ListOnly,
  [switch]$DryRun
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

function Get-UtcStamp {
  return (Get-Date).ToUniversalTime().ToString("yyyyMMdd'T'HHmmss'Z'")
}

function Find-VBoxManage {
  $candidates = @()
  if ($env:VBOX_MSI_INSTALL_PATH) { $candidates += (Join-Path $env:VBOX_MSI_INSTALL_PATH "VBoxManage.exe") }
  if ($env:VBOX_INSTALL_PATH)     { $candidates += (Join-Path $env:VBOX_INSTALL_PATH "VBoxManage.exe") }
  $candidates += "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
  $cmd = Get-Command VBoxManage.exe -ErrorAction SilentlyContinue
  if ($cmd) { $candidates += $cmd.Source }
  foreach ($c in $candidates) {
    if ($c -and (Test-Path $c)) { return $c }
  }
  throw "VBoxManage.exe not found (checked: $($candidates -join '; '))"
}

function Invoke-Logged {
  param([string]$Exe, [string[]]$Arguments)
  $line = "$Exe $($Arguments -join ' ')"
  Write-Host ("[{0}] RUN: {1}" -f (Get-UtcStamp), $line)
  if ($DryRun) { return 0 }
  & $Exe @Arguments
  $code = $LASTEXITCODE
  Write-Host ("[{0}] EXIT {1}: {2}" -f (Get-UtcStamp), $code, $line)
  return $code
}

function Get-VmState {
  param([string]$VBox, [string]$Name)
  $info = & $VBox showvminfo $Name --machinereadable 2>$null
  if ($LASTEXITCODE -ne 0) { return "unknown" }
  foreach ($l in $info) {
    if ($l -like 'VMState="*') { return $l.Split('"')[1] }
  }
  return "unknown"
}

$stamp = Get-UtcStamp
# CONTRACT.md section 1: results/baseline/ is the read-only pre-change inventory. Operational
# snapshot/restore transcripts go under results/calibration/<UTC>/ (never results/measured/).
if ($LogDir -eq "") {
  $LogDir = Join-Path "<HOST_USER_HOME>\Documents\shadowmatrix\wazuh-benchmark\results\calibration" $stamp
}
if ($LogDir -like "*\results\baseline*") { throw "LogDir must not be results\baseline (read-only pre-change inventory, CONTRACT.md section 1)" }
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Force -Path $LogDir | Out-Null }
$logFile = Join-Path $LogDir ("snapshot-{0}.log" -f $stamp)
Start-Transcript -Path $logFile -Append | Out-Null

$exitCode = 0
try {
  Write-Host "ShadowMatrix manager snapshot helper - $stamp"
  Write-Host "VM: $VmName   Vagrant project: $VagrantProject   Log: $logFile"
  if ($DryRun) { Write-Host "DRY RUN: no command is executed." }

  $vbox = Find-VBoxManage
  Write-Host "VBoxManage: $vbox"
  & $vbox --version
  & vagrant --version

  # --- disk check (design section 17 stop condition) -----------------------
  $drive = Get-PSDrive -Name C
  $freeGB = [math]::Round($drive.Free / 1GB, 2)
  Write-Host ("Free space on C: {0} GB (minimum {1} GB)" -f $freeGB, $MinFreeGB)
  if ($freeGB -lt $MinFreeGB) {
    throw ("STOP CONDITION: free disk {0} GB is below the {1} GB threshold; refusing to snapshot." -f $freeGB, $MinFreeGB)
  }

  if ($ListOnly) {
    Invoke-Logged -Exe $vbox -Arguments @("snapshot", $VmName, "list", "--details") | Out-Null
    return
  }

  if (-not (Test-Path $VagrantProject)) { throw "Vagrant project not found: $VagrantProject" }
  Set-Location $VagrantProject

  if ($Restore -ne "") {
    # --- restore mode ------------------------------------------------------
    Write-Host ""
    Write-Host "!!! WARNING: RESTORING A SNAPSHOT DESTROYS ALL DATA WRITTEN ON THE MANAGER AFTER IT !!!"
    Write-Host "!!! Export evidence FIRST: raw-alerts.jsonl, export-report.json, deploy reports,   !!!"
    Write-Host "!!! /var/ossec/backup-shadowmatrix/*, environment.json, checksums.sha256          !!!"
    Write-Host "!!! into <HOST_USER_HOME>\Documents\shadowmatrix\wazuh-benchmark\results\...          !!!"
    Write-Host ""
    if (-not $IAcknowledgeEvidenceExported) {
      throw "Refusing to restore without -IAcknowledgeEvidenceExported."
    }
    $rc = Invoke-Logged -Exe "vagrant" -Arguments @("halt")
    if ($rc -ne 0) { throw "vagrant halt failed ($rc)" }
    if (-not $DryRun) {
      $state = Get-VmState -VBox $vbox -Name $VmName
      Write-Host "VM state after halt: $state"
      if ($state -ne "poweroff") { throw "VM is not powered off (state=$state); refusing to restore" }
    }
    $rc = Invoke-Logged -Exe $vbox -Arguments @("snapshot", $VmName, "restore", $Restore)
    if ($rc -ne 0) { throw "snapshot restore failed ($rc)" }
    Invoke-Logged -Exe $vbox -Arguments @("snapshot", $VmName, "list", "--details") | Out-Null
    $rc = Invoke-Logged -Exe "vagrant" -Arguments @("up")
    if ($rc -ne 0) { throw "vagrant up failed ($rc)" }
    Write-Host "Restore of '$Restore' complete."
    return
  }

  # --- take mode -----------------------------------------------------------
  $snapName = "pre-shadowmatrix-wazuh-benchmark-$stamp"
  $desc = "ShadowMatrix planner-to-Wazuh benchmark: clean power-off state of the manager BEFORE any CDB list, rule, decoder or ossec.conf change. Taken $stamp UTC by lab/wazuh-manager/snapshot-manager.ps1. Restore only after evidence is exported to the host."

  Write-Host "Snapshots before:"
  Invoke-Logged -Exe $vbox -Arguments @("snapshot", $VmName, "list", "--details") | Out-Null

  $rc = Invoke-Logged -Exe "vagrant" -Arguments @("halt")
  if ($rc -ne 0) { throw "vagrant halt failed ($rc)" }
  if (-not $DryRun) {
    $state = Get-VmState -VBox $vbox -Name $VmName
    Write-Host "VM state after halt: $state"
    if ($state -ne "poweroff") { throw "VM is not cleanly powered off (state=$state); refusing to snapshot" }
  }

  $rc = Invoke-Logged -Exe $vbox -Arguments @("snapshot", $VmName, "take", $snapName, "--description", $desc)
  if ($rc -ne 0) { throw "snapshot take failed ($rc)" }

  Write-Host "Snapshots after:"
  Invoke-Logged -Exe $vbox -Arguments @("snapshot", $VmName, "list", "--details") | Out-Null

  $rc = Invoke-Logged -Exe "vagrant" -Arguments @("up")
  if ($rc -ne 0) { throw "vagrant up failed ($rc)" }

  $freeAfter = [math]::Round((Get-PSDrive -Name C).Free / 1GB, 2)
  Write-Host ("Free space on C: after snapshot: {0} GB" -f $freeAfter)
  Write-Host "SNAPSHOT_NAME=$snapName"
  Write-Host "Next: run config/manager/backup-manager-config.sh inside the manager (sudo) before deploying anything."
}
catch {
  Write-Host ("ERROR: {0}" -f $_.Exception.Message)
  $exitCode = 1
}
finally {
  Stop-Transcript | Out-Null
}
exit $exitCode
