#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.1.0' }
# Static checks of the capture scripts in tools\guide-capture. The test opens no window and
# runs no capture. It parses the scripts and checks that they carry no password, secret or
# credential file path: the caller gives the credential script and the lab values as parameters.

BeforeDiscovery {
    $script:CaptureDir = Join-Path (Split-Path -Parent $PSScriptRoot) 'tools\guide-capture'
    $script:ScriptCases = @(Get-ChildItem -LiteralPath $script:CaptureDir -Filter '*.ps1' -File | ForEach-Object { @{ Name = $_.Name; Path = $_.FullName } })
}

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    $script:CaptureDir = Join-Path $script:Root 'tools\guide-capture'
    $script:InvokePath = Join-Path $script:CaptureDir 'Invoke-GuideCapture.ps1'
    $script:InvokeText = [System.IO.File]::ReadAllText($script:InvokePath)
    $script:InvokeAst = [System.Management.Automation.Language.Parser]::ParseFile($script:InvokePath, [ref]$null, [ref]$null)
}

Describe 'Capture scripts' {
    It 'has the four capture scripts' {
        foreach ($n in 'Invoke-GuideCapture.ps1', 'guilib.ps1', 'main.ps1', 'steps-guide.ps1') {
            Test-Path -LiteralPath (Join-Path $script:CaptureDir $n) | Should -BeTrue -Because $n
        }
    }

    It 'parses <Name> without error' -ForEach $script:ScriptCases {
        $errors = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$errors)
        @($errors) | Should -BeNullOrEmpty
    }

    It 'has no password, secret or credential file literal in <Name>' -ForEach $script:ScriptCases {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$null)
        $strings = @($ast.FindAll({
                    param($n)
                    $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -or
                    $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst]
                }, $true) | ForEach-Object { $_.Value })
        $bad = foreach ($s in $strings) {
            if ($s -match '(?i)\b(password|passwd|pwd|secret|apikey|api_key|token)\s*[:=]\s*\S') { "secret: $s"; continue }
            if ($s -match '(?i)credentials?[^\\/]*\.local\.ps1') { "credential file: $s"; continue }
        }
        @($bad) | Should -BeNullOrEmpty
        $plain = @($ast.FindAll({
                    param($n)
                    $n -is [System.Management.Automation.Language.CommandAst] -and
                    $n.GetCommandName() -eq 'ConvertTo-SecureString' -and
                    @($n.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $_.StringConstantType -ne 'BareWord' }).Count -gt 0
                }, $true))
        $plain | Should -BeNullOrEmpty
    }

    It 'takes the lab computer, the logon account and the credential only from mandatory parameters without a default' {
        $params = @{}
        foreach ($p in $script:InvokeAst.ParamBlock.Parameters) { $params[$p.Name.VariablePath.UserPath] = $p }
        foreach ($n in 'CredentialScript', 'Target', 'LogonUser') {
            $params.ContainsKey($n) | Should -BeTrue -Because $n
            $params[$n].DefaultValue | Should -BeNullOrEmpty -Because $n
            ($params[$n].Attributes | Where-Object { $_.Extent.Text -match 'Mandatory' }) | Should -Not -BeNullOrEmpty -Because $n
        }
    }

    It 'connects and schedules the task with the values of the caller' {
        $calls = @($script:InvokeAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -in 'New-PSSession', 'New-ScheduledTaskPrincipal' }, $true))
        $calls.Count | Should -Be 2
        foreach ($c in $calls) {
            $text = $c.Extent.Text
            if ($c.GetCommandName() -eq 'New-PSSession') {
                $text | Should -Match '-ComputerName \$Target\b'
                $text | Should -Match '-Credential \$LabCredential\b'
            }
            else { $text | Should -Match '-UserId \$user\b' }
        }
        $script:InvokeText | Should -Match '-ArgumentList \$root, \$LogonUser, \$captureJson, \$taskName'
    }

    It 'takes the capture lock with New-Item and an IOException catch, and never removes a held lock' {
        $newItem = @($script:InvokeAst.FindAll({
                    param($n)
                    $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'New-Item' -and
                    $n.Extent.Text -match '-ItemType File' -and $n.Extent.Text -match '-ErrorAction Stop'
                }, $true))
        $newItem.Count | Should -Be 1
        $catch = @($script:InvokeAst.FindAll({
                    param($n)
                    $n -is [System.Management.Automation.Language.CatchClauseAst] -and
                    @($n.CatchTypes | Where-Object { $_.TypeName.FullName -eq 'System.IO.IOException' }).Count -gt 0
                }, $true))
        $catch.Count | Should -Be 1
        $script:InvokeText | Should -Match "\`$lockPath = 'C:\\guide\\capture\.lock'"
        $script:InvokeText | Should -Match '-ArgumentList \$lockPath, \$lockToken'
        $script:InvokeText | Should -Not -Match 'The stale lab lock|\$age -gt'
        $script:InvokeText | Should -Match 'Waiting; the lock is not changed\.'
    }

    It 'works in its own folder and its own task, removes only its own files and the lock, and never removes C:\guide' {
        $script:InvokeText | Should -Match '\$root = "C:\\guide\\\$app"'
        $script:InvokeText | Should -Match '\$taskName = "GuideShots-\$app"'
        $script:InvokeText | Should -Not -Match 'TaskName GuideShots\b'
        $removals = @($script:InvokeAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Remove-Item' }, $true))
        foreach ($c in $removals) { $c.Extent.Text | Should -Not -Match "C:\\guide\b(?!\\)" -Because $c.Extent.Text }
    }

    It 'stops a running capture in the finally block before it removes the task, the folder and the lock' {
        $iFinally = $script:InvokeText.LastIndexOf('finally {')
        $iFinally | Should -BeGreaterThan 0
        $tail = $script:InvokeText.Substring($iFinally)
        $iStop = $tail.IndexOf('Stop-ScheduledTask')
        $iKill = $tail.IndexOf('stopRecorded')
        $iUnregister = $tail.IndexOf('Unregister-ScheduledTask')
        $iFolder = $tail.IndexOf('Remove-Item $r -Recurse')
        $iLock = $tail.IndexOf('Remove-Item -LiteralPath $path -Force')
        $tail | Should -Match 'Get-Content -LiteralPath \$path -Raw -ErrorAction Stop\)\)\.Trim\(\)'
        $iStop | Should -BeGreaterThan -1
        $iKill | Should -BeGreaterThan $iStop
        $iUnregister | Should -BeGreaterThan $iKill
        $iFolder | Should -BeGreaterThan $iUnregister
        $iLock | Should -BeGreaterThan $iFolder
    }

    It 'does not spin, never removes a live owner lock and touches the lock while it runs' {
        $script:InvokeText | Should -Match '\.LastWriteTime = Get-Date'
    }

    It 'stops before it replaces an image when a step failed' {
        $iThrow = $script:InvokeText.IndexOf('if ($failed.Count) { throw')
        $iCopy = $script:InvokeText.IndexOf('$staging = ')
        $iThrow | Should -BeGreaterThan 0
        $iCopy | Should -BeGreaterThan $iThrow
        [System.IO.File]::ReadAllText((Join-Path $script:CaptureDir 'main.ps1')) | Should -Match "'failed: '"
    }

    It 'produces in its steps every image of the guide' {
        $steps = Join-Path $script:CaptureDir 'steps-guide.ps1'
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($steps, [ref]$null, [ref]$null)
        $strings = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true) | ForEach-Object { [string]$_.Value })
        $images = @(Get-ChildItem -LiteralPath (Join-Path $script:Root 'docs\images') -Filter '*.png' | ForEach-Object { $_.BaseName })
        $images.Count | Should -BeGreaterThan 10
        @($images | Where-Object { $strings -notcontains $_ }) | Should -BeNullOrEmpty
    }

    It 'documents the one command that retakes the captures' {
        [System.IO.File]::ReadAllText((Join-Path $script:Root 'docs\reference\capture-images.md')) | Should -Match 'tools\\guide-capture\\Invoke-GuideCapture\.ps1'
    }
}

Describe 'The capture tool never touches the lock of another owner' {
    BeforeAll {
        $path = Join-Path (Split-Path -Parent $PSScriptRoot) 'tools\guide-capture\Invoke-GuideCapture.ps1'
        $script:LockAst = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$null)
        $script:LockCode = [regex]::Replace((Get-Content -LiteralPath $path -Raw), '(?s)<#.*?#>', '')
        $script:LockTry = $script:LockAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.TryStatementAst] -and $null -ne $n.Finally }, $false) | Select-Object -First 1
        # The remote blocks of the tool, run here against a lock file in TestDrive.
        $script:PollBlock = $script:LockTry.Body.Find({ param($n) $n -is [System.Management.Automation.Language.ScriptBlockExpressionAst] -and $n.Extent.Text -match 'LastWriteTime = Get-Date' }, $true).ScriptBlock.GetScriptBlock()
        $script:ReleaseBlock = $script:LockTry.Finally.Find({ param($n) $n -is [System.Management.Automation.Language.ScriptBlockExpressionAst] -and $n.Extent.Text -match 'Remove-Item -LiteralPath \$path' }, $true).ScriptBlock.GetScriptBlock()
        # The poll block reads the scheduled task. These tests need no task of the machine.
        Mock Get-ScheduledTask { }
        Mock Get-ScheduledTaskInfo { }
        $script:Own = 'this-app|1|2026-01-01T00:00:00'
        $script:Foreign = 'another-app|2|2026-01-01T00:00:00'
        $script:Old = [datetime]'2026-01-01T12:00:00'
        function Set-TestLock([string]$Text) {
            $file = Join-Path $TestDrive 'capture.lock'
            Set-Content -LiteralPath $file -Value $Text
            (Get-Item -LiteralPath $file).LastWriteTime = $script:Old
            $file
        }
    }

    It 'never renames, removes or rewrites a held lock in the wait loop, whatever its age' {
        $loop = $script:LockAst.Find({ param($n) $n -is [System.Management.Automation.Language.WhileStatementAst] }, $true)
        $loop.Extent.Text | Should -Not -Match '(Move|Rename|Remove|Set|Clear)-(Item|Content)'
        $loop.Extent.Text | Should -Not -Match 'LastWriteTime = '
        ([regex]::Matches($script:LockCode, 'Remove-Item -LiteralPath \$path')).Count | Should -Be 1
    }

    It 'leaves the content and the write time of a foreign lock in the poll, and reports the lock as lost' {
        $file = Set-TestLock $script:Foreign
        $before = [IO.File]::ReadAllText($file)
        { & $script:PollBlock $TestDrive $file 'GuideShots-test-none' $script:Own } | Should -Throw 'The capture lock is lost.'
        [IO.File]::ReadAllText($file) | Should -BeExactly $before
        (Get-Item -LiteralPath $file).LastWriteTime | Should -Be $script:Old
    }

    It 'refreshes its own lock in the poll and keeps its content' {
        $file = Set-TestLock $script:Own
        $before = [IO.File]::ReadAllText($file)
        $null = & $script:PollBlock $TestDrive $file 'GuideShots-test-none' $script:Own
        [IO.File]::ReadAllText($file) | Should -BeExactly $before
        (Get-Item -LiteralPath $file).LastWriteTime | Should -BeGreaterThan $script:Old
    }

    It 'does not count one failed lock read as a lost lock' {
        $file = Set-TestLock $script:Own
        $handle = [IO.File]::Open($file, 'Open', 'ReadWrite', 'None')
        try { { & $script:PollBlock $TestDrive $file 'GuideShots-test-none' $script:Own } | Should -Not -Throw }
        finally { $handle.Close() }
    }

    It 'leaves a foreign lock in the release, content and write time unchanged' {
        $file = Set-TestLock $script:Foreign
        $before = [IO.File]::ReadAllText($file)
        & $script:ReleaseBlock $file $script:Own
        [IO.File]::ReadAllText($file) | Should -BeExactly $before
        (Get-Item -LiteralPath $file).LastWriteTime | Should -Be $script:Old
    }

    It 'removes its own lock in the release' {
        $file = Set-TestLock $script:Own
        & $script:ReleaseBlock $file $script:Own
        Test-Path -LiteralPath $file | Should -BeFalse
    }

    It 'runs the release whatever the lock flag says' {
        $node = $script:LockTry.Finally.Find({ param($n) $n -is [System.Management.Automation.Language.ScriptBlockExpressionAst] -and $n.Extent.Text -match 'Remove-Item -LiteralPath \$path' }, $true)
        for ($parent = $node.Parent; $parent; $parent = $parent.Parent) {
            if ($parent -is [System.Management.Automation.Language.IfStatementAst]) { ($parent.Clauses | ForEach-Object { $_.Item1.Extent.Text }) -join ' ' | Should -Not -Match 'haveLock' }
        }
    }

    It 'compares the token before it copies the files' {
        $script:LockCode | Should -Match 'throw ''The capture lock is lost\.'' \} \} -ArgumentList \$lockPath, \$lock(Token|Text)\s+(#[^\r\n]*\s+)*foreach \(\$item in Get-ChildItem'
    }

    It 'compares the token before it writes into the run folder or removes the old output' {
        $writes = 'Set-Content|Remove-Item[^\r\n]*ui\\out'
        $blocks = @($script:LockTry.Body.FindAll({ param($n) $n -is [System.Management.Automation.Language.ScriptBlockExpressionAst] }, $true) | Where-Object { $_.Extent.Text -match $writes })
        $blocks.Count | Should -BeGreaterThan 0
        foreach ($b in $blocks) {
            $check = $b.Extent.Text.IndexOf('throw ''The capture lock is lost.''')
            $check | Should -BeGreaterThan -1
            $check | Should -BeLessThan ([regex]::Match($b.Extent.Text, $writes).Index)
        }
    }

    It 'compares the token before it registers the scheduled task' {
        $script:LockCode | Should -Match '\.Trim\(\) -ne \$token\) \{ throw ''The capture lock is lost\.'' \}\s+Register-ScheduledTask'
    }

    It 'stops the run when the lock is lost' {
        $script:LockCode | Should -Match '-match ''The capture lock is lost''\) \{ \$haveLock = \$false; \$lockLost = \$true \}'
        ([regex]::Matches($script:LockCode, 'LastWriteTime = Get-Date')).Count | Should -Be 1
        ([regex]::Matches($script:LockCode, "throw 'The capture lock is lost\.'")).Count | Should -Be 5
    }

    It 'stops no task, stops no process and deletes no folder without its lock' {
        $guards = @($script:LockTry.Finally.FindAll({ param($n) $n -is [System.Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -in '$haveLock', '$session -and $haveLock' }, $true))
        $outside = $script:LockTry.Finally.Extent.Text
        $outside | Should -Match 'Unregister-ScheduledTask'
        foreach ($g in $guards) { $outside = $outside.Replace($g.Extent.Text, '') }
        $outside | Should -Not -Match 'Stop-ScheduledTask|stopRecorded|Stop-Process|Unregister-ScheduledTask|Remove-Item \$(r|d)\b'
    }

    It 'checks the lock again before the cleanup' {
        $finally = $script:LockTry.Finally.Extent.Text
        $finally | Should -Match 'if \(\$null -ne \$held -and \$held -ne \$lock(Text|Token)\) \{ \$haveLock = \$false; \$lockLost = \$true \}'
        $finally | Should -Match 'Invoke-Command \$session \$stopOwnRun'
        $script:LockCode | Should -Match '\[void\]\$ownIds\.Add\('
    }

    It 'runs the stop step without an error when the lock file is removed' {
        $ast = $script:LockAst.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$stopOwnRun' }, $true)
        $block = $ast.Right.Expression.ScriptBlock.GetScriptBlock()
        { & { $ErrorActionPreference = 'Stop'; & $block @() (Join-Path $TestDrive 'none.pids') 'GuideTest-no-such-task' (Join-Path $TestDrive 'removed.lock') 'this-app' } } | Should -Not -Throw
    }

    It 'stops only its own processes after a lost lock, and no task when the new holder is this app' {
        $ast = $script:LockAst.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$stopOwnRun' }, $true)
        $stop = $ast.Right.Expression.ScriptBlock.GetScriptBlock()
        Mock Stop-ScheduledTask { }
        $own = Start-Process powershell.exe -ArgumentList '-NoProfile', '-Command', 'Start-Sleep 60' -WindowStyle Hidden -PassThru
        $other = Start-Process powershell.exe -ArgumentList '-NoProfile', '-Command', 'Start-Sleep 60' -WindowStyle Hidden -PassThru
        try {
            $lock = Join-Path $TestDrive 'capture.lock'
            $ledger = Join-Path $TestDrive 'run.pids'
            # The ledger holds the process of the new holder. The run knows its own id.
            Set-Content -LiteralPath $ledger -Value ('{0}|{1}' -f $other.Id, $other.StartTime.Ticks)
            Set-Content -LiteralPath $lock -Value 'this-app|1|2026-01-01T00:00:00'
            & $stop @(('{0}|{1}' -f $own.Id, $own.StartTime.Ticks)) $ledger 'GuideShots-this-app' $lock 'this-app'
            $own.WaitForExit(10000) | Should -BeTrue
            $other.HasExited | Should -BeFalse
            Should -Invoke Stop-ScheduledTask -Times 0 -Exactly
            Set-Content -LiteralPath $lock -Value 'another-app|1|2026-01-01T00:00:00'
            & $stop @() (Join-Path $TestDrive 'none.pids') 'GuideShots-this-app' $lock 'this-app'
            Should -Invoke Stop-ScheduledTask -Times 1 -Exactly
            $other.HasExited | Should -BeFalse
        }
        finally { foreach ($p in $own, $other) { if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force } } }
    }
}
