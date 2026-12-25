#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.1.0' }
# Six patterns of the module run on text from an installer: the PSADT v3 variables, the PSADT v4 values, the module version
# of a PSADT v4 manifest, the execution level of a PE manifest, the {%NAME} constants of an Inno Setup path and a 7-Zip list
# line without a date. Each one has a time limit. A pattern that does not end in time is read as no match, with a warning.

BeforeAll {
    . "$PSScriptRoot\TestHelpers.ps1"
    Import-AppModule
    $script:ModuleText = Get-Content -LiteralPath (Join-Path $script:AppRoot 'Module\InstallerAnalysisCommon.psm1') -Raw
}

Describe 'The time limit of the patterns on installer text' {
    It 'is 5 seconds' {
        InModuleScope InstallerAnalysisCommon {
            $script:RegexTimeout | Should -BeOfType ([TimeSpan])
            $script:RegexTimeout.TotalSeconds | Should -Be 5
        }
    }

    It 'Get-IaBoundedMatch gives the match of a pattern' {
        InModuleScope InstallerAnalysisCommon {
            $pattern = '(?im)^\s*ModuleVersion\s*=\s*[''"]([^''"]+)[''"]'
            (Get-IaBoundedMatch -Text "@{`r`n  ModuleVersion = '4.0.6'`r`n}" -Pattern $pattern).Groups[1].Value | Should -Be '4.0.6'
            (Get-IaBoundedMatch -Text 'no version here' -Pattern $pattern).Success | Should -BeFalse
        }
    }

    It 'Get-IaBoundedMatch reads an empty text and a null text as no match' {
        InModuleScope InstallerAnalysisCommon {
            (Get-IaBoundedMatch -Text $null -Pattern 'a').Success | Should -BeFalse
            (Get-IaBoundedMatch -Text '' -Pattern 'a').Success | Should -BeFalse
        }
    }

    It 'Get-IaBoundedMatch obeys the options' {
        InModuleScope InstallerAnalysisCommon {
            (Get-IaBoundedMatch -Text 'LEVEL' -Pattern 'level').Success | Should -BeFalse
            (Get-IaBoundedMatch -Text 'LEVEL' -Pattern 'level' -Options IgnoreCase).Success | Should -BeTrue
        }
    }

    It 'Get-IaBoundedMatch gives an empty match and a warning after the time limit' {
        Mock -ModuleName InstallerAnalysisCommon Write-Log {}
        InModuleScope InstallerAnalysisCommon {
            $pattern = '(?im)^\s*ModuleVersion\s*=\s*[''"]([^''"]+)[''"]'
            $saved = $script:RegexTimeout
            $script:RegexTimeout = [TimeSpan]::FromSeconds(1)
            try {
                $watch = [System.Diagnostics.Stopwatch]::StartNew()
                $match = Get-IaBoundedMatch -Text ("`n" * 400000) -Pattern $pattern
                $watch.Stop()
            }
            finally { $script:RegexTimeout = $saved }
            $match.Success | Should -BeFalse
            $watch.Elapsed.TotalSeconds | Should -BeLessThan 30
        }
        Should -Invoke -ModuleName InstallerAnalysisCommon Write-Log -Times 1 -Exactly -ParameterFilter { $Level -eq 'WARN' -and $Message -like '*did not end in 1 seconds*' }
    }

    It 'puts the limit back after the test of the time limit' {
        InModuleScope InstallerAnalysisCommon { $script:RegexTimeout.TotalSeconds | Should -Be 5 }
    }
}

Describe 'The six patterns run with the time limit' {
    It 'no longer runs <Name> without the time limit' -ForEach @(
        @{ Name = 'the PSADT v3 variables'; Old = '[regex]::Match($ScriptText, $v3Patterns[$key])' }
        @{ Name = 'the PSADT v4 values'; Old = '[regex]::Match($ScriptText, $v4Patterns[$key])' }
        @{ Name = 'the module version'; Old = '[regex]::Match($psd1Text, ' }
        @{ Name = 'the execution level'; Old = '$text -match ''requestedExecutionLevel' }
        @{ Name = 'the Inno Setup constants'; Old = '(?:\|[^}]*)?\}'', { param($m)' }
        @{ Name = 'the 7-Zip list line'; Old = '$line -match ''^\s+(\.+|D\.+|[\.A-Z]+)' }
    ) {
        $script:ModuleText.Contains($Old) | Should -BeFalse
    }

    It 'runs <Name> with the time limit' -ForEach @(
        @{ Name = 'the PSADT v3 variables'; New = 'Get-IaBoundedMatch -Text $ScriptText -Pattern $v3Patterns[$key]' }
        @{ Name = 'the PSADT v4 values'; New = 'Get-IaBoundedMatch -Text $ScriptText -Pattern $v4Patterns[$key]' }
        @{ Name = 'the module version'; New = 'Get-IaBoundedMatch -Text $psd1Text -Pattern ' }
        @{ Name = 'the execution level'; New = 'Get-IaBoundedMatch -Text $text -Pattern ''requestedExecutionLevel' }
        @{ Name = 'the Inno Setup constants'; New = '[System.Text.RegularExpressions.RegexOptions]::None, $script:RegexTimeout)' }
        @{ Name = 'the 7-Zip list line'; New = 'Get-IaBoundedMatch -Text $line -Pattern ''^\s+(\.+|D\.+|[\.A-Z]+)' }
    ) {
        $script:ModuleText.Contains($New) | Should -BeTrue
    }
}

Describe 'The readers keep their results with the time limit' {
    It 'reads the PSADT v3 variables and a PSADT v4 value' {
        $meta = ConvertFrom-PsadtDeployApplication -ScriptText "  [String]`$appVendor = 'Placeholder Vendor'`r`n[String]`$appName = `"Placeholder App`"`r`n    AppVersion = '1.2.3'`r`n"
        $meta.AppVendor | Should -Be 'Placeholder Vendor'
        $meta.AppName | Should -Be 'Placeholder App'
        $meta.AppVersion | Should -Be '1.2.3'
    }

    It 'lets a PSADT v3 variable win over the PSADT v4 value of the same name' {
        $meta = ConvertFrom-PsadtDeployApplication -ScriptText "[String]`$appVersion = '3.0.0'`r`n    AppVersion = '4.0.0'`r`n"
        $meta.AppVersion | Should -Be '3.0.0'
    }

    It 'turns the {%NAME} constants of an Inno Setup path into environment variables' {
        ConvertTo-InnoWindowsPath -Path '{%TEMP|x}\a' | Should -Be '%TEMP%\a'
        ConvertTo-InnoWindowsPath -Path '{%ProgramData}\b' | Should -Be '%ProgramData%\b'
    }

    It 'reads the execution level of a PE manifest' {
        Get-PeRequestedExecutionLevel -Path (Join-Path $env:SystemRoot 'System32\notepad.exe') | Should -Be 'asInvoker'
    }

    It 'reads the execution level when the manifest writes the attribute name in another case' {
        InModuleScope InstallerAnalysisCommon {
            Mock Get-PeResourceData { , [System.Text.Encoding]::UTF8.GetBytes('<requestedExecutionLevel LEVEL="requireAdministrator" uiAccess="false"/>') }
            Get-PeRequestedExecutionLevel -Path (Join-Path $env:SystemRoot 'System32\notepad.exe') | Should -Be 'requireAdministrator'
        }
    }

    It 'gives an empty execution level after the time limit' {
        Mock -ModuleName InstallerAnalysisCommon Write-Log {}
        InModuleScope InstallerAnalysisCommon {
            Mock Get-PeResourceData { , [System.Text.Encoding]::UTF8.GetBytes('<requestedExecutionLevel level="asInvoker"/>') }
            Mock Get-IaBoundedMatch { [System.Text.RegularExpressions.Match]::Empty }
            Get-PeRequestedExecutionLevel -Path (Join-Path $env:SystemRoot 'System32\notepad.exe') | Should -Be ''
        }
    }
}
