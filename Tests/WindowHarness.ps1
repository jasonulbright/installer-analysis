# Headless window harness for the Installer Analysis tests.
#
# A WPF window needs an STA thread. Invoke-WpfSta runs a script block on one,
# and the script block returns plain data (never a WPF object), because a WPF
# object cannot cross to the Pester thread. The windows are shown off screen at
# -32000 so layout, templates and triggers run for real.
#
# One STA runspace serves every window test file of a Pester run. A runspace per
# call, or a new runspace after a closed one, hangs: the theme manager keeps
# handlers of closed windows from earlier threads, and the next theme change
# waits on their dead dispatchers. The session lives in $global:HarnessSession,
# so all test files share it. Close-WpfSession does nothing unless -Force.

# Window tests open a window only when SUITE_ALLOW_WINDOW_TESTS is 1.
# Every window test file calls this in BeforeDiscovery and skips its Describe blocks when Allowed is false.
function Test-WindowTestsAllowed {
    [CmdletBinding()]
    param(
        [string]$OptIn = $env:SUITE_ALLOW_WINDOW_TESTS
    )
    if ($OptIn -ne '1') { return [pscustomobject]@{ Allowed = $false; Reason = 'SUITE_ALLOW_WINDOW_TESTS is not 1' } }
    [pscustomobject]@{ Allowed = $true; Reason = '' }
}

$script:HarnessRoot = Split-Path -Parent $PSScriptRoot
. "$PSScriptRoot\WindowMeasure.ps1"

if (-not (Test-Path variable:global:HarnessSession)) { $global:HarnessSession = $null }

# The design size of the main window: the work area of a maximized window in this session (a 1080p screen at 100 percent
# scaling gives 1920x1032). The tests read it here and hardcode no pixel size except the 1024x720 minimum-size case.
function Get-DesignSize {
    Add-Type -AssemblyName PresentationFramework -ErrorAction SilentlyContinue
    $wa = [System.Windows.SystemParameters]::WorkArea
    # A session with a work area as small as the 1024x720 minimum-size case (a CI runner) gets a floor of 1280x800, so that the two cases differ.
    $w = [Math]::Max(1280, [int]$wa.Width); $h = [Math]::Max(800, [int]$wa.Height)
    [pscustomobject]@{ W = $w; H = $h; Key = ('{0}x{1}' -f $w, $h) }
}

# Script text that every STA runspace starts with: assemblies, SuiteCommon, and
# helper functions to open a themed window and measure it.
$script:HarnessBootstrap = {
    $ErrorActionPreference = 'Stop'
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Windows.Forms
    foreach ($dll in 'Microsoft.Xaml.Behaviors.dll', 'ControlzEx.dll', 'MahApps.Metro.dll') {
        [void][System.Reflection.Assembly]::LoadFrom((Join-Path $Root "Lib\$dll"))
    }
    Import-Module (Join-Path $Root 'Lib\SuiteCommon\SuiteCommon.psd1') -Global -DisableNameChecking
    # The start script functions that the dialog tests copy call ConvertTo-IaSafeXml and other module functions.
    Import-Module (Join-Path $Root 'Module\InstallerAnalysisCommon.psd1') -Global -DisableNameChecking

    function Open-TestWindow {
        param([string]$XamlPath, [bool]$Dark = $true, [double]$Width = 0, [double]$Height = 0, [string]$PopulateScript = '')
        [xml]$xaml = Get-Content -LiteralPath $XamlPath -Raw
        $reader = New-Object System.Xml.XmlNodeReader $xaml
        $w = [System.Windows.Markup.XamlReader]::Load($reader)
        $w.WindowStartupLocation = 'Manual'
        # SUITE_VISIBLE_WINDOWS=1 (the visible lab run in the labadmin session) shows the window on the desktop.
        $visible = ($env:SUITE_VISIBLE_WINDOWS -eq '1')
        $w.Left = $(if ($visible) { 0 } else { -32000 }); $w.Top = $(if ($visible) { 0 } else { -32000 })
        $w.ShowInTaskbar = $visible
        if ($Width -le 0 -or $Height -le 0) { $wa = [System.Windows.SystemParameters]::WorkArea; $Width = [Math]::Max(1280, [int]$wa.Width); $Height = [Math]::Max(800, [int]$wa.Height) }
        $w.Width = $Width; $w.Height = $Height
        [void][ControlzEx.Theming.ThemeManager]::Current.ChangeTheme($w, $(if ($Dark) { 'Dark.Steel' } else { 'Light.Blue' }))
        $w.Show()
        # Sample data for apps whose views are empty until a file is loaded.
        if ($PopulateScript) { & ([scriptblock]::Create($PopulateScript)) $w }
        Sync-Layout $w
        # MetroWindow fades its root grid in; measure after the fade ends.
        $root = Get-VisualDescendants $w | Where-Object { $_ -is [System.Windows.FrameworkElement] -and $_.Name -eq 'RootGrid' } | Select-Object -First 1
        for ($i = 0; $root -and $i -lt 100 -and $root.Opacity -lt 0.999; $i++) { Start-Sleep -Milliseconds 50; Sync-Layout $w }
        if ($visible) { Start-Sleep -Milliseconds 600 }
        return $w
    }

    # Applies the theme the way the shell does at start-up and on a toggle:
    # SuiteCommon palette, sidebar buttons, options button, log label, title bar.
    function Initialize-ShellTheme {
        param($Window, [bool]$Dark, [object[]]$Views, [string]$OptionsButtonName, [string]$LogLabelName, [string]$ActiveView, [string]$ActiveMode = 'Fill')
        $global:HarnessDark = $Dark
        $global:HarnessActiveView = $ActiveView
        # Each view definition has a Name (the active view name) and a Button (the x:Name of its sidebar button).
        $viewButtons = @(foreach ($v in $Views) { @{ Name = $v.Name; Button = $Window.FindName($v.Button) } })
        Initialize-SuiteTheme -Window $Window -IsDarkGetter { [bool]$global:HarnessDark } -ActiveViewGetter { $global:HarnessActiveView } `
            -ViewButtons $viewButtons -OptionsButton $(if ($OptionsButtonName) { $Window.FindName($OptionsButtonName) }) `
            -LogLabel $(if ($LogLabelName) { $Window.FindName($LogLabelName) }) -ActiveMode $ActiveMode
        Update-SidebarButtonTheme
        Update-TitleBarBrushes
        Wait-Layout $Window
    }

    # Several layout passes with short pauses, so templates and animations of a newly shown
    # or newly enabled control have run before it is measured.
    function Wait-Layout {
        param($Window, [int]$Passes = 4)
        for ($i = 0; $i -lt $Passes; $i++) { Sync-Layout $Window; Start-Sleep -Milliseconds 40 }
        Sync-Layout $Window
    }

    function Sync-Layout {
        param($Window)
        $Window.UpdateLayout()
        $Window.Dispatcher.Invoke([action] {}, [System.Windows.Threading.DispatcherPriority]::ApplicationIdle)
    }

    function Get-VisualDescendants {
        param([System.Windows.DependencyObject]$Root)
        $stack = New-Object System.Collections.Generic.Stack[System.Windows.DependencyObject]
        $stack.Push($Root)
        while ($stack.Count -gt 0) {
            $n = $stack.Pop()
            $n
            $count = [System.Windows.Media.VisualTreeHelper]::GetChildrenCount($n)
            for ($i = $count - 1; $i -ge 0; $i--) { $stack.Push([System.Windows.Media.VisualTreeHelper]::GetChild($n, $i)) }
        }
    }

    function Test-VisibleInTree {
        param([System.Windows.UIElement]$Element)
        $d = $Element -as [System.Windows.DependencyObject]
        while ($d) {
            if ($d -is [System.Windows.UIElement] -and $d.Visibility -ne 'Visible') { return $false }
            $d = [System.Windows.Media.VisualTreeHelper]::GetParent($d)
        }
        return $true
    }
}

function Get-WpfSession {
    # No code path creates a runspace where the guard says no.
    $guard = Test-WindowTestsAllowed
    if (-not $guard.Allowed) { throw ('Window tests are not allowed here: {0}.' -f $guard.Reason) }
    if ($global:HarnessSession -and $global:HarnessSession.RunspaceStateInfo.State -eq 'Opened') { return $global:HarnessSession }
    $rs = [runspacefactory]::CreateRunspace()
    $rs.ApartmentState = 'STA'
    $rs.ThreadOptions = 'ReuseThread'
    $rs.Open()
    $rs.SessionStateProxy.SetVariable('Root', $script:HarnessRoot)
    $ps = [powershell]::Create()
    $ps.Runspace = $rs
    [void]$ps.AddScript($script:HarnessBootstrap.ToString(), $false)
    [void]$ps.AddScript($script:MeasureFunctions.ToString(), $false)
    try {
        [void]$ps.Invoke()
        if ($ps.HadErrors) { throw (($ps.Streams.Error | ForEach-Object { $_.ToString() }) -join "`n") }
    }
    catch {
        $ps.Dispose()
        $rs.Dispose()
        throw
    }
    $ps.Dispose()
    $global:HarnessSession = $rs
    return $rs
}

# The session is shared by every window test file of one Pester run, so a plain call keeps it open. -Force closes it.
function Close-WpfSession {
    param([switch]$Force)
    if ($Force -and $global:HarnessSession) { $global:HarnessSession.Dispose(); $global:HarnessSession = $null }
}

function Invoke-WpfSta {
    param(
        [Parameter(Mandatory)][scriptblock]$Script,
        [hashtable]$Arguments = @{}
    )
    $rs = Get-WpfSession
    $rs.SessionStateProxy.SetVariable('Arguments', $Arguments)
    $ps = [powershell]::Create()
    try {
        $ps.Runspace = $rs
        [void]$ps.AddScript($Script.ToString(), $false)
        $out = @($ps.Invoke())
        if ($ps.HadErrors -and $ps.Streams.Error.Count -gt 0) {
            throw (($ps.Streams.Error | ForEach-Object { $_.ToString() }) -join "`n")
        }
        return $out
    }
    finally {
        $ps.Dispose()
        # Close every window the call left open (a failed test must not leave a window on the lab desktop).
        $cleanup = [powershell]::Create()
        try {
            $cleanup.Runspace = $rs
            [void]$cleanup.AddScript('if (Get-Command Close-SuiteOpenWindow -ErrorAction SilentlyContinue) { [void](Close-SuiteOpenWindow) }', $false)
            [void]$cleanup.Invoke()
        }
        catch { $null = $_ }
        finally { $cleanup.Dispose() }
    }
}
