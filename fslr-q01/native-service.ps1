param([Parameter(Mandatory)] [string] $Product,
      [Parameter(Mandatory)] [string] $Transfer)
$ErrorActionPreference = 'Stop'
# Ephemeral built-in LocalService, no account creation, no privilege/policy changes.
$root = Join-Path $Transfer 'local-service-witness'
$task = 'FSLR2OneShot' + [Guid]::NewGuid().ToString('N')
$principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\LOCAL SERVICE' -LogonType ServiceAccount -RunLevel Limited
try {
  $null = New-Item -ItemType Directory -Path $root
  Copy-Item -Recurse -LiteralPath $Product -Destination (Join-Path $root 'product')
  Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'service_case.py') -Destination $root
  $null = New-Item -ItemType Directory -Path (Join-Path $root 'scratch'),(Join-Path $root 'result')
  & icacls.exe $root /grant '*S-1-5-19:(OI)(CI)(RX)' | Out-Null
  if ($LASTEXITCODE) {throw 'ACL_SETUP_READ_FAILED'}
  foreach ($child in @('scratch','result')) {
    & icacls.exe (Join-Path $root $child) /grant '*S-1-5-19:(OI)(CI)(M)' | Out-Null
    if ($LASTEXITCODE) {throw 'ACL_SETUP_WRITE_FAILED'}
  }
  & icacls.exe $Transfer /grant '*S-1-5-19:(RX)' | Out-Null
  if ($LASTEXITCODE) {throw 'ACL_SETUP_PARENT_FAILED'}
  $python = (Get-Command python.exe).Source
  $action = New-ScheduledTaskAction -Execute $python -Argument ('-B "' + (Join-Path $root 'service_case.py') + '" "' + $root + '"')
  $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 1)
  $null = Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Settings $settings
  Start-ScheduledTask -TaskName $task
  $result = Join-Path $root 'result/observation.json'
  for ($i=0; $i -lt 45 -and -not (Test-Path -LiteralPath $result); $i++) { Start-Sleep -Seconds 1 }
  if (-not (Test-Path -LiteralPath $result)) {
    $last = (Get-ScheduledTaskInfo -TaskName $task).LastTaskResult
    Write-Output ('FSLR_EVIDENCE {"case":"limited_local_service","harness_error":"NO_RESULT","task_last_result":'+$last+'}')
    throw 'LOCAL_SERVICE_NO_RESULT'
  }
  $obs = Get-Content -LiteralPath $result -Raw | ConvertFrom-Json
  Write-Output ('FSLR_EVIDENCE '+(@{case='native_privilege_required_control'; observations=$obs} | ConvertTo-Json -Depth 20 -Compress))
  if ($obs.is_admin -or $obs.stderr_present -or -not $obs.scratch_empty) { throw 'LOCAL_SERVICE_BOUNDARY_OR_CLEANUP_FAILED' }
  if ($obs.exit -eq 20 -and $obs.native_errors.Count -eq 1 -and $obs.native_errors[0] -eq 1314) {
    if ($obs.report.objective_disposition -ne 'BLOCKED_PREREQUISITE' -or $obs.report.fixtures[0].winerror -ne 1314 -or
        $obs.report.fixtures[1].status -ne 'SKIPPED_KNOWN_SYMLINK_PRIVILEGE_BLOCK' -or
        $obs.report.fixtures[2].reparse_tag -ne '0xa0000003' -or -not $obs.report.cleanup.complete) { throw 'INCORRECT_PERMISSION_CLASSIFICATION' }
  } else { throw 'EXPECTED_NATIVE_1314_NOT_OBSERVED' }
} finally {
  if (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $task -Confirm:$false
  }
}
