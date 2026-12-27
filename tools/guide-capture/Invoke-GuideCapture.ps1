<#
.SYNOPSIS
    Regenerates every image of the user guide with one command.

.DESCRIPTION
    Copies this app to a lab computer, runs the capture steps in an interactive
    session of a lab account (scheduled task, interactive logon), copies the PNG
    files back, and removes the task and the copy. Only the images that already
    exist in docs\images are replaced. A failed step stops the command before any
    image is replaced.

    One capture runs at a time on a lab computer. The script takes the lock file
    C:\guide\capture.lock (New-Item fails when the file exists) and waits while another
    capture holds it. The script touches the lock every 5 seconds while its capture runs, so a
    live capture shows a new write time. The script never renames, removes or changes the lock of another owner, whatever its age.
    The script works in its own folder C:\guide\installer-analysis and its own task
    GuideShots-installer-analysis. It removes the lock and its own files at the end. It never
    removes the folder C:\guide.

    The lab computer needs PowerShell remoting for the account in the credential script.
    The tool needs no Configuration Manager console.
    Read the steps before you run them: they open dialogs of buttons that change
    the site, and they answer No or Cancel. They never confirm a change.

    The script holds no computer name, account or credential. The caller gives them.

.PARAMETER CredentialScript
    A script that sets $LabCredential (a PSCredential). Keep it outside the repository.

.PARAMETER Target
    The lab computer name or address.

.PARAMETER LogonUser
    The domain account that has the interactive session on the lab computer.

.PARAMETER Minutes
    The time limit of the capture run.

.PARAMETER LockWaitMinutes
    How long to wait for the capture lock of another capture before the script stops.

.PARAMETER AddNew
    Also copy images that are not in docs\images yet. Use it for the first capture of a new page.

.EXAMPLE
    .\tools\guide-capture\Invoke-GuideCapture.ps1 -CredentialScript <credential script> -Target <computer> -LogonUser <domain\account>
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'CredentialScript', Justification = 'The parameter is the path of a script, not a password.')]
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$CredentialScript,
    [Parameter(Mandatory)][string]$Target,
    [Parameter(Mandatory)][string]$LogonUser,
    [int]$Minutes = 20,
    [int]$LockWaitMinutes = 90,
    [switch]$AddNew
)
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
# Stops the processes that earlier runs of this tool recorded in the ledger on the lab VM (process id and start time), and nothing else.
# No process is stopped by a command-line pattern: another session may own a process that matches (vault: testing-policy, 'Process rules on a lab VM').
$stopRecorded = @'
param($ledger)
if (Test-Path -LiteralPath $ledger) {
    foreach ($line in @(Get-Content -LiteralPath $ledger)) {
        $id, $ticks = $line -split '\|', 2
        $p = Get-Process -Id ([int]$id) -ErrorAction SilentlyContinue
        if ($p -and $p.Id -ne $PID -and $p.StartTime.Ticks -eq [long]$ticks) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    }
    Remove-Item -LiteralPath $ledger -Force -ErrorAction SilentlyContinue
}
'@
$repo = (Resolve-Path (Join-Path $here '..\..')).Path
$app = 'installer-analysis'
$images = Join-Path $repo 'docs\images'
if (-not (Test-Path -LiteralPath $CredentialScript -PathType Leaf)) { throw "The credential script does not exist: $CredentialScript" }
$LabCredential = $null
. $CredentialScript
if (-not ($LabCredential -is [System.Management.Automation.PSCredential])) { throw 'The credential script must set $LabCredential to a PSCredential.' }
# Own folder and own task name, so that two captures in the lab never meet. The C:\guide folder itself stays.
$root = "C:\guide\$app"
$taskName = "GuideShots-$app"
$lockPath = 'C:\guide\capture.lock'
$lockToken = '{0}|{1}|{2}' -f $app, $PID, (Get-Date).ToString('o')
$haveLock = $false
# After a lost lock the run stops only what it started itself: the processes whose ids it collected while it held the lock, and its
# task. It deletes nothing. When the new holder is a capture of this app, the task and the ledger of the folder are its own.
$stopOwnRun = {
    param($ids, $ledger, $task, $lockPath, $app)
    $sameApp = ([string](Get-Content -LiteralPath $lockPath -Raw -ErrorAction SilentlyContinue)).Trim() -like "$app|*"
    $own = @($ids)
    if (-not $sameApp -and (Test-Path -LiteralPath $ledger)) { $own += @(Get-Content -LiteralPath $ledger) }
    foreach ($line in $own) {
        if (-not $line) { continue }
        $id, $ticks = $line -split '\|', 2
        $p = Get-Process -Id ([int]$id) -ErrorAction SilentlyContinue
        # The open handle keeps the id on this process from the check to the stop.
        if ($p -and $p.Id -ne $PID -and $p.Handle -and $p.StartTime.Ticks -eq [long]$ticks) { try { $p.Kill() } catch { $null = $_ } }
    }
    if (-not $sameApp) { Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue }
}
$ownIds = New-Object 'System.Collections.Generic.HashSet[string]'
$lockLost = $false
$captureJson = '{}'
$failed = New-Object System.Collections.Generic.List[string]
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('guide-capture-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $tmp | Out-Null
$succeeded = $false
$session = $null
try {
    $session = New-PSSession -ComputerName $Target -Credential $LabCredential
    # The lock (D-16): C:\guide\capture.lock, text owner|pid|start. New-Item fails with an IOException when the file exists: busy.
    # The script never renames, removes or changes the lock of another owner, whatever its age. After the wait it stops; a person
    # removes a lock that was left behind. The holder refreshes its own lock in its poll loop.
    $lockEnd = (Get-Date).AddMinutes($LockWaitMinutes)
    $heldReported = $false
    while (-not $haveLock) {
        $got = Invoke-Command $session {
            param($path, $text)
            New-Item -ItemType Directory -Path (Split-Path -Path $path -Parent) -Force | Out-Null
            try { $null = New-Item -ItemType File -Path $path -Value $text -ErrorAction Stop; 'taken' }
            catch [System.IO.IOException] {
                $item = Get-Item -LiteralPath $path -ErrorAction SilentlyContinue
                if (-not $item) { 'gone' }
                else {
                    $held = ([string](Get-Content -LiteralPath $path -Raw -ErrorAction SilentlyContinue)).Trim()
                    'held: {0}|{1}' -f [int]((Get-Date) - $item.LastWriteTime).TotalMinutes, $held
                }
            }
        } -ArgumentList $lockPath, $lockToken
        if ($got -eq 'taken') { $haveLock = $true; continue }
        if ($got -eq 'gone') { continue }
        if ($got -like 'held:*' -and -not $heldReported) {
            $age, $heldText = $got.Substring(6) -split '\|', 2
            Write-Warning "The lab lock $lockPath is held by ""$heldText"" (last write $age minutes ago). Waiting; the lock is not changed."
            $heldReported = $true
        }
        if ((Get-Date) -gt $lockEnd) { throw "Another capture holds $lockPath. The wait of $LockWaitMinutes minutes is over." }
        Start-Sleep -Seconds 15
    }
    foreach ($steps in 'steps-guide.ps1') {
        $dest = $root
        # A fresh copy for each run. Stop only the processes that an earlier capture recorded in its ledger, by process id.
        Invoke-Command $session {
            param($d, $lock, $token)
            if (-not (Test-Path -LiteralPath $lock) -or ([string](Get-Content -LiteralPath $lock -Raw -ErrorAction Stop)).Trim() -ne $token) { throw 'The capture lock is lost.' }
            & ([scriptblock]::Create($using:stopRecorded)) (Join-Path $d 'ui\run.pids')
            Start-Sleep -Seconds 2
            if (Test-Path $d) { Remove-Item $d -Recurse -Force }
            New-Item -ItemType Directory $d, (Join-Path $d 'ui') -Force | Out-Null
        } -ArgumentList $dest, $lockPath, $lockToken
        # The lock is checked again before the files are copied.
        Invoke-Command $session { param($lock, $token) if (-not (Test-Path -LiteralPath $lock) -or ([string](Get-Content -LiteralPath $lock -Raw -ErrorAction Stop)).Trim() -ne $token) { throw 'The capture lock is lost.' } } -ArgumentList $lockPath, $lockToken
        # The app files only: no saved settings, logs, reports, tests or documentation.
        foreach ($item in Get-ChildItem -LiteralPath $repo -Force | Where-Object { $_.Name -notin '.git', '.claude', '.github', '.vs', '.vscode', '.idea', 'node_modules', 'TestOutput', 'Logs', 'History', 'Reports', 'screenshots', 'TestResults', 'docs', 'Tests', 'tools' -and $_.Name -notlike '*.prefs.json' -and $_.Name -notlike '*.windowstate.json' -and $_.Name -notlike '*.lastscan.json' -and $_.Name -notlike '*.suppressions.json' -and $_.Name -notlike '*.local.*' -and $_.Name -notlike '*.png' }) {
            Copy-Item -LiteralPath $item.FullName -Destination "$dest\$($item.Name)" -ToSession $session -Recurse -Force
        }
        Copy-Item (Join-Path $here 'guilib.ps1') (Join-Path $root 'ui\guilib.ps1') -ToSession $session -Force
        Copy-Item (Join-Path $here 'main.ps1') (Join-Path $root 'ui\main.ps1') -ToSession $session -Force
        Copy-Item (Join-Path $here $steps) (Join-Path $root 'ui\steps.ps1') -ToSession $session -Force
        Invoke-Command $session {
            param($r, $user, $json, $task, $lockFile, $token)
            if (-not (Test-Path -LiteralPath $lockFile) -or ([string](Get-Content -LiteralPath $lockFile -Raw -ErrorAction Stop)).Trim() -ne $token) { throw 'The capture lock is lost.' }
            Set-Content (Join-Path $r 'ui\capture.json') $json -Encoding UTF8
            Remove-Item (Join-Path $r 'ui\out') -Recurse -Force -ErrorAction SilentlyContinue
            $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$r\ui\main.ps1`" -GuideRoot `"$r`""
            $pr = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
            if (-not (Test-Path -LiteralPath $lockFile) -or ([string](Get-Content -LiteralPath $lockFile -Raw -ErrorAction Stop)).Trim() -ne $token) { throw 'The capture lock is lost.' }
            Register-ScheduledTask -TaskName $task -Action $act -Principal $pr -Force | Out-Null
            Start-ScheduledTask $task
        } -ArgumentList $root, $LogonUser, $captureJson, $taskName, $lockPath, $lockToken
        $end = (Get-Date).AddMinutes($Minutes)
        $done = $false
        do {
            Start-Sleep 5
            # The poll also touches the lock, so that a long capture never looks stale. Only its own lock.
            try {
                $state = Invoke-Command $session {
                    param($r, $path, $task, $token)
                    # The capture stops when its lock is gone or belongs to another capture.
                    # A failed read is not a lost lock: the next poll reads again. Only its own lock is touched.
                    try { $held = ([string](Get-Content -LiteralPath $path -Raw -ErrorAction Stop)).Trim() } catch { $held = $null }
                    if (-not (Test-Path -LiteralPath $path) -or ($null -ne $held -and $held -ne $token)) { throw 'The capture lock is lost.' }
                    if ($held -eq $token) { (Get-Item -LiteralPath $path).LastWriteTime = Get-Date }
                    [pscustomobject]@{ Done = (Test-Path (Join-Path $r 'ui\out\finished.flag')); Task = (Get-ScheduledTask $task -ErrorAction SilentlyContinue).State; Result = (Get-ScheduledTaskInfo $task -ErrorAction SilentlyContinue).LastTaskResult; Ids = @(Get-Content -LiteralPath (Join-Path $r 'ui\run.pids') -ErrorAction SilentlyContinue) }
                } -ArgumentList $root, $lockPath, $taskName, $lockToken
            }
            catch {
                # A lost lock is not ours: the clean-up must not touch the task, the processes and the folder of another capture.
                if ($_.Exception.Message -match 'The capture lock is lost') { $haveLock = $false; $lockLost = $true }
                throw
            }
            # The run keeps the ids itself: another run of this app can replace the ledger file.
            foreach ($line in @($state.Ids)) { [void]$ownIds.Add([string]$line) }
            $done = $state.Done
            # The task is not running any more, no finished flag exists and the last result is an error: stop now.
            if (-not $done -and $state.Task -eq 'Ready' -and $state.Result -notin 0, 267009, 267011) { throw ('The capture task stopped with result {0}: {1}' -f $state.Result, $steps) }
        } while (-not $done -and (Get-Date) -lt $end)
        if (-not $done) { throw "The capture did not finish: $steps" }
        $out = Join-Path $tmp ([IO.Path]::GetFileNameWithoutExtension($steps))
        New-Item -ItemType Directory $out | Out-Null
        Copy-Item (Join-Path $root 'ui\out\*') $out -FromSession $session -Recurse -Force
        $flag = (Get-Content -LiteralPath (Join-Path $out 'finished.flag') -Raw).Trim()
        if ($flag -ne 'finished') { Write-Warning ('{0}: {1}' -f $steps, $flag); $failed.Add(('{0}: {1}' -f $steps, $flag)) }
        $log = Join-Path $out 'run.log'
        if (-not (Test-Path $log)) { throw "The capture wrote no run.log: $steps" }
        Get-Content $log | Where-Object { $_ -match '^\d\d:\d\d:\d\d\s+ERROR' } | ForEach-Object { Write-Warning $_; $failed.Add($_) }
        Get-Content $log | Where-Object { $_ -match 'TOOLTIP still shown' } | ForEach-Object { Write-Warning $_ }
    }
    # A failed step stops the capture before any guide image is replaced.
    if ($failed.Count) { throw ("The capture failed. No image was replaced.`n" + ($failed -join "`n")) }
    $captured = @(Get-ChildItem $tmp -Recurse -Filter *.png | Where-Object { $_.Name -notlike 'fail-*' })
    $capturedNames = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $duplicate = New-Object System.Collections.Generic.List[string]
    foreach ($png in $captured) { if (-not $capturedNames.Add($png.Name)) { $duplicate.Add($png.Name) } }
    if ($duplicate.Count) { throw ("Two runs produced the same image. No image was replaced.`n" + ($duplicate -join "`n")) }
    $missing = @(Get-ChildItem $images -Filter *.png | Where-Object { -not $capturedNames.Contains($_.Name) } | ForEach-Object { $_.Name })
    if ($missing.Count) { throw ("The capture did not produce these guide images. No image was replaced.`n" + ($missing -join "`n")) }
    # Stage the new files first and move them in one pass. A failed move restores the old files.
    $staging = Join-Path $tmp 'staging'
    New-Item -ItemType Directory $staging | Out-Null
    $backup = Join-Path $tmp 'backup'
    New-Item -ItemType Directory $backup | Out-Null
    $placed = New-Object System.Collections.Generic.List[string]
    try {
        foreach ($png in $captured) {
            $target = Join-Path $images $png.Name
            if (-not ($AddNew -or (Test-Path $target))) { continue }
            Copy-Item $png.FullName (Join-Path $staging $png.Name) -Force
        }
        foreach ($file in Get-ChildItem $staging -Filter *.png) {
            $target = Join-Path $images $file.Name
            if (Test-Path $target) { Copy-Item $target (Join-Path $backup $file.Name) -Force }
            Copy-Item $file.FullName $target -Force
            $placed.Add($file.Name)
        }
    }
    catch {
        foreach ($name in $placed) {
            $old = Join-Path $backup $name
            if (Test-Path $old) { Copy-Item $old (Join-Path $images $name) -Force } else { Remove-Item (Join-Path $images $name) -Force -ErrorAction SilentlyContinue }
        }
        throw
    }
    # The README shows guide images. Each README file takes the captured image of the same view.
    $readmeImages = @{ 'screenshot.png' = 'overview-msi.png'; 'example.png' = 'overview-exe.png' }
    foreach ($key in $readmeImages.Keys) {
        $source = $captured | Where-Object { $_.Name -eq $readmeImages[$key] } | Select-Object -First 1
        $target = Join-Path (Join-Path $repo 'screenshots') $key
        if ($source -and (Test-Path $target)) { Copy-Item $source.FullName $target -Force }
    }
    # One pass is the check run and the capture run (D-21): each shot logs a probe sample (size against the work area), and the
    # guide image test reads the manifest of the images that this run produced.
    $sampleCount = 0; $warnCount = 0; $errorCount = 0
    foreach ($runLog in @(Get-ChildItem $tmp -Recurse -Filter run.log)) {
        $lines = @(Get-Content $runLog.FullName)
        $sampleCount += @($lines | Where-Object { $_ -match '\sSAMPLE\s' }).Count
        $warnCount += @($lines | Where-Object { $_ -match '\sWARN\s' }).Count
        $errorCount += @($lines | Where-Object { $_ -match '\sERROR in\s' }).Count
    }
    $producedNames = @($captured | ForEach-Object { $_.Name } | Sort-Object -Unique)
    $manifest = [ordered]@{ Count = $producedNames.Count; Images = $producedNames } | ConvertTo-Json
    [IO.File]::WriteAllText((Join-Path $here 'produced-images.json'), ($manifest -replace "`r?`n", "`r`n"), (New-Object System.Text.UTF8Encoding($false)))
    Write-Output ('Capture verdict: {0}. Images produced {1}, probe samples {2}, warnings {3}, errors {4}.' -f $(if ($errorCount -eq 0) { 'PASS' } else { 'FAIL' }), $producedNames.Count, $sampleCount, $warnCount, $errorCount)
    $succeeded = $true
}
finally {
    # Each cleanup runs on its own, so that a failed cleanup cannot replace the original error.
    # A lock can be lost outside the poll loop too. Without its own lock the run cleans nothing up.
    if ($haveLock -and $session) {
        try {
            $held = Invoke-Command $session { param($path) if (-not (Test-Path -LiteralPath $path)) { return '' }; try { ([string](Get-Content -LiteralPath $path -Raw -ErrorAction Stop)).Trim() } catch { $null = $_ } } -ArgumentList $lockPath
            if ($null -ne $held -and $held -ne $lockToken) { $haveLock = $false; $lockLost = $true }
        } catch { Write-Warning "Reading the capture lock failed: $($_.Exception.Message)" }
    }
    if ($lockLost -and $session) {
        try { Invoke-Command $session $stopOwnRun -ArgumentList @($ownIds), (Join-Path $root 'ui\run.pids'), $taskName, $lockPath, $app }
        catch { Write-Warning "Stopping the processes of this run failed: $($_.Exception.Message)" }
    }
    # Stop a capture that still runs (a timeout leaves it running), then remove the task. Stop the task first, then the
    # processes that this run recorded in its ledger (by process id), then unregister, so that nothing keeps writing into the folder or the lock.
    # Only a capture that holds the lock cleans up: without the lock the task, the folder and the processes belong to another capture.
    if ($session -and $haveLock) { try {
        Invoke-Command $session {
            param($t, $r)
            Stop-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue
            & ([scriptblock]::Create($using:stopRecorded)) (Join-Path $r 'ui\run.pids')
            Start-Sleep -Seconds 2
            Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction SilentlyContinue
        } -ArgumentList $taskName, $root
    } catch { Write-Warning "Cleanup of the scheduled task failed: $($_.Exception.Message)" }
    try { Invoke-Command $session { param($r) Remove-Item $r -Recurse -Force -ErrorAction SilentlyContinue } -ArgumentList $root } catch { Write-Warning "Cleanup of $root failed: $($_.Exception.Message)" } }
    # Release the lock last. It runs whatever $haveLock says (a lost reply can leave the run's own lock behind) and removes only the own text.
    try {
        if ($session) {
            Invoke-Command $session {
                param($path, $token)
                for ($attempt = 1; $attempt -le 3; $attempt++) {
                    if (-not (Test-Path -LiteralPath $path)) { return }
                    try {
                        if (([string](Get-Content -LiteralPath $path -Raw -ErrorAction Stop)).Trim() -eq $token) { Remove-Item -LiteralPath $path -Force -ErrorAction Stop }
                        return
                    }
                    catch { if ($attempt -eq 3) { throw }; Start-Sleep -Seconds 1 }
                }
            } -ArgumentList $lockPath, $lockToken
        }
    } catch { Write-Warning "Removing the capture lock failed: $($_.Exception.Message)" }
    try { if ($session) { Remove-PSSession $session } } catch { Write-Warning "Closing the session failed: $($_.Exception.Message)" }
    if (-not $succeeded) { Write-Warning "The captured files stay in $tmp for inspection." }
    else { try { Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue } catch { Write-Warning "Cleanup of $tmp failed: $($_.Exception.Message)" } }
}
