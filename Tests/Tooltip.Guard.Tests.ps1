#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.1.0' }

<#
.SYNOPSIS
    Pester 5.x source guard for tooltips (no window is opened, no ConfigMgr site is needed).
    Every control in the audited list of MainWindow.xaml has a ToolTip that is not empty, is ASCII, ends in a period
    and is at most 200 characters long. Windows PowerShell 5.1 and PowerShell 7.
#>

BeforeDiscovery {
    $script:AuditedName = @(
        'toggleTheme',
        'btnViewOverview', 'btnViewMsi', 'btnViewPayload', 'btnViewFiles', 'btnViewEmbedded', 'btnViewRegistry', 'btnViewStrings', 'btnOptions',
        'btnBreadcrumbBack',
        'txtFilePath', 'btnBrowse',
        'btnCopySummary', 'btnCopyJson', 'btnExportCsv', 'btnExportHtml', 'btnExtractAll',
        'btnExtractAllInner', 'btnAnalyzeSelectedInner', 'btnOpenInNewWindow',
        'btnFilesUp', 'btnFilesExtractSelected', 'btnFilesExtractFolder', 'txtFilesFilter', 'treeFiles',
        'btnRegistryCopyAll', 'txtRegistryFilter',
        'txtStringsFilter'
    )
    $script:AuditedCase = @($script:AuditedName | ForEach-Object { @{ Name = $_ } })
}

BeforeAll {
    $script:Root = Split-Path -Path $PSScriptRoot -Parent
    $script:KeyNamespace = 'http://schemas.microsoft.com/winfx/2006/xaml'
    [xml]$script:Xaml = Get-Content -LiteralPath (Join-Path $script:Root 'MainWindow.xaml') -Raw
    $script:Node = @{}
    foreach ($n in $script:Xaml.SelectNodes('//*')) {
        $name = $n.GetAttribute('Name', $script:KeyNamespace)
        if ($name) { $script:Node[$name] = $n }
    }
}

Describe 'Tooltips of MainWindow.xaml' {
    It 'finds the control <Name>' -ForEach $script:AuditedCase {
        $script:Node.ContainsKey($Name) | Should -BeTrue
    }

    It 'gives <Name> a complete ToolTip' -ForEach $script:AuditedCase {
        $tip = $script:Node[$Name].GetAttribute('ToolTip')
        $tip | Should -Not -BeNullOrEmpty
        $tip | Should -Match '^[\x20-\x7E]+$' -Because 'the tooltip is ASCII text'
        $tip | Should -Match '[.]$' -Because 'the tooltip is a sentence that ends in a period'
        $tip.Length | Should -BeLessOrEqual 200
    }
}

Describe 'Tooltips of the controls that the script builds in code and of the dialog XAML' {
    BeforeAll {
        $script:CtRoot = Split-Path -Parent $PSScriptRoot
        $path = (Get-ChildItem -LiteralPath $script:CtRoot -Filter 'start-*.ps1' | Select-Object -First 1).FullName
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$null)
        $types = 'Button|TextBox|PasswordBox|CheckBox|RadioButton|ComboBox|ListBox|MenuItem|DatePicker|Slider|ToggleButton|ToggleSwitch|NumericUpDown|DateTimePicker'
        # A control with one of these labels needs no tooltip.
        $exempt = 'Close', 'Cancel', 'OK', 'Continue'
        # Navigation and data lists, and boxes that only show a message.
        $exemptNames = 'lstNav', 'lstGroups', 'txtMsg'
        $assignments = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true))
        $script:CtCode = @(foreach ($a in $assignments) {
                if ($a.Right.Extent.Text.Trim() -notmatch "^(New-Object\s+(System\.Windows\.Controls|MahApps\.Metro\.Controls)\.($types)\b|\[(System\.)?Windows\.Controls\.($types)\]::new\()") { continue }
                $var = $a.Left.Extent.Text
                $scope = $a.Parent
                while ($scope.Parent -and $scope -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $scope = $scope.Parent }
                $inScope = @($scope.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true))
                $tips = @($inScope | Where-Object { $_.Left.Extent.Text -eq "$var.ToolTip" } | ForEach-Object { $_.Right.Extent.Text.Trim() })
                $labels = @($inScope | Where-Object { $_.Left.Extent.Text -in "$var.Content", "$var.Header" } | ForEach-Object { $_.Right.Extent.Text.Trim().Trim("'") })
                [pscustomobject]@{ Name = $var; Line = $a.Extent.StartLineNumber; Tips = $tips; Exempt = [bool](@($labels | Where-Object { $_ -in $exempt }).Count) }
            })
        $script:CtDocuments = 0
        $script:CtXaml = @(foreach ($n in $ast.FindAll({ param($x) $x -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $x -is [System.Management.Automation.Language.ExpandableStringExpressionAst] }, $true)) {
                if ($n.Value -notmatch '^\s*<[^>]*xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"') { continue }
                [xml]$x = $n.Value.Replace('<!--SHARED_STYLES-->', '')
                $script:CtDocuments++
                foreach ($el in @($x.SelectNodes('//*'))) {
                    if ($el.LocalName -notmatch "^($types)$") { continue }
                    $inTemplate = $false
                    for ($p = $el.ParentNode; $p; $p = $p.ParentNode) { if ($p.LocalName -in 'ControlTemplate', 'Style') { $inTemplate = $true } }
                    $label = $el.GetAttribute('Content')
                    $name = $el.GetAttribute('Name', 'http://schemas.microsoft.com/winfx/2006/xaml')
                    if ($inTemplate -or $label -in $exempt -or $name -in $exemptNames) { continue }
                    [pscustomobject]@{ Element = $el.LocalName; Name = $name; Label = $label; Line = $n.Extent.StartLineNumber; ToolTip = $el.GetAttribute('ToolTip') }
                }
            })
    }

    It 'gives every control that the script builds in code a tooltip' {
        @($script:CtCode | Where-Object { -not $_.Exempt -and $_.Tips.Count -eq 0 } | ForEach-Object { '{0} (line {1})' -f $_.Name, $_.Line }) | Should -BeNullOrEmpty
    }

    It 'gives every control of the dialog XAML a tooltip' {
        $script:CtDocuments | Should -BeGreaterThan 0 -Because 'the scan must find the dialog XAML'
        @($script:CtXaml | Where-Object { -not $_.ToolTip } | ForEach-Object { '{0} {1} {2} (here-string at line {3})' -f $_.Element, $_.Name, $_.Label, $_.Line }) | Should -BeNullOrEmpty
    }

    It 'writes ConfigMgr in tooltips, never MECM or MCM, in ASCII' {
        $all = @($script:CtCode | ForEach-Object { $_.Tips }) + @($script:CtXaml | ForEach-Object { $_.ToolTip })
        @($all | Where-Object { $_ -cmatch '\b(MECM|MCM)\b' -or $_ -match '[^\x09\x0A\x0D\x20-\x7E]' }) | Should -BeNullOrEmpty
    }
}

Describe 'Tooltips of the context menus' {
    It 'gives each MenuItem of MainWindow.xaml a complete ToolTip' {
        [xml]$x = Get-Content -LiteralPath (Join-Path (Split-Path -Parent $PSScriptRoot) 'MainWindow.xaml') -Raw
        $items = @($x.SelectNodes('//*') | Where-Object { $_.LocalName -eq 'MenuItem' })
        $items.Count | Should -BeGreaterThan 0
        @($items | Where-Object { $_.GetAttribute('ToolTip') -notmatch '^[\x20-\x7E]+[.]$' -or $_.GetAttribute('ToolTip').Length -gt 200 } | ForEach-Object { $_.GetAttribute('Header') }) | Should -BeNullOrEmpty
    }
}
