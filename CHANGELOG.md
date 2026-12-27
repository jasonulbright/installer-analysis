# Changelog

## [Unreleased]

### Fixed

- Never remove or change the capture lock of another owner.
- Stop a guide capture that loses its lock, and keep other files.
- Clean up without an error when the capture lock file is removed.
- Keep app run output out of the guard tests.

## [2026.12.25.0043] - 2026-12-25

## 6 patterns on installer text now have a time limit

### Fixed

- Put a time limit on six patterns that the module runs on installer text.

## [2026.12.24.0042] - 2026-12-24

## 12 security and hardening fixes in package reading, 7-Zip and exports

### Fixed

- Refuse a zip entry longer than 4 MB when reading text of a package.
- Refuse XML with a DTD in package manifests and in the window files.
- Stop 7-Zip after a time limit or an output limit, with its child processes.
- Close the input of 7-Zip so that a password prompt cannot wait forever.
- Stop searching the PATH for 7z.exe. Use Program Files or the Options path.
- Check the file version and signature of 7z.exe before the first start.
- Give the name of an entry to 7-Zip in a list file. Refuse a quote or control character.
- Quote CSV cells that start with a space and then a formula sign.
- Replace the CSV file in one step, so an interrupted export keeps the old file.
- Keep a lone minus or plus sign in a CSV cell without a quote.
- Show only the write error when a CSV export path has an illegal character.
- Keep quotes and a final backslash in the startup file path on a restart.

## [2026.12.19.0041] - 2026-12-19

## Summary labels and file type names use Title Case

### Changed

- Write the text summary labels, file type filter names and guide block names in Title Case.
- Update the shared library.

## [2026.12.14.0040] - 2026-12-14

## The guide images show the current application

### Changed

- Retake the guide images with the current application.

## [2026.12.12.0039] - 2026-12-12

## 1 change: an updated shared library

### Changed

- Update the shared library copy. It can give the text of an error code.

## [2026.12.12.0038] - 2026-12-12

## 17 tooltips reworded or added in Installer Analysis

### Changed

- Reword 6 tooltips so they use the same words as the other tools.
- Add tooltips to 11 controls that had none.
- Say "dialog" in the tooltips of the dialog buttons.

## [2026.12.07.0037] - 2026-12-07

## 0 internal references left in the lexicon copy

### Changed

- Remove internal references from the lexicon copy.
- Load the shared library under a portable PowerShell 7.

## [2026.12.07.0036] - 2026-12-07

## Drops 6 more secret names when site data is copied

### Changed

- Drop six more secret names from the shared site file copy.

## [2026.12.05.0035] - 2026-12-05

## 1 change: a synchronized shared module

### Changed

- Synchronize the shared SuiteCommon module.

## [2026.12.01.0034] - 2026-12-01

## 8 changes: 7-Zip extraction runs in the background with Cancel

### Added

- Add tooltips for the Options path and log controls and the folder path buttons.
- Add tooltips for the context menu items.

### Changed

- Run interactive 7-Zip extractions in the background behind a progress dialog with Cancel.
- Stop the 7-Zip process of the extraction on Cancel.
- Report changed files and mark a cancelled extraction as incomplete.
- Report finished entries of Extract All Inner and warn the last entry can be partial.
- Remove partial files of a cancelled extraction from the app temp folder and log any that stay.
- Keep the window open during an extraction.

## [2026.11.22.0033] - 2026-11-22

## 1 shared module synchronized: no per-site data

### Changed

- Synchronize the shared SuiteCommon module for the per-site data layout.
- State that the tool keeps no data per site.

## [2026.11.22.0032] - 2026-11-22

## 1 column fixed: DateTime shows a value

### Fixed

- Show a value in the DateTime column of the payload and file browser grids.
- Leave stray tooltips out of guide capture images.
- Name the guide capture lab folder neutrally.

## [2026.11.20.0031] - 2026-11-20

## 5 changes: ConfigMgr wording, tooltips, correct guide images, safer capture tool

### Changed

- Use ConfigMgr terms in the guide, README, hints, Options text and log messages.
- Name only Configuration Manager and Microsoft Intune as packaging targets.
- Add tooltips to buttons and fields.

### Fixed

- Show the MSI sample in the light theme guide images.
- Stop only the processes the capture tool started, not other PowerShell windows.

## [2026.11.18.0030] - 2026-11-18

## 9 changes: 1080p layout, guards, atomic settings save

### Changed

- Compact layout for a 1080p work area: 36 px sidebar buttons, 26 px buttons, 24 px grid rows.
- Open maximized on first start; the default size is the 1920x1032 work area.
- Capture the guide images maximized; one run gives the verdict and the image list.
- Retake all guide and README images at 1920x1032, maximized, in both themes.

### Added

- Add density, vacant space and guide image tests for the 1080p layout.

### Fixed

- Draw grid column headers in the case of their text (Title Case), not in capitals. A window test reads the drawn header text of every view in both themes.

- Guard the buttons of the vendored SuiteCommon dialogs: the check no longer skips them, and the vendored SuiteCommon gives its dialogs ThemedButtonStyle.
- Vendor SuiteCommon with the atomic settings save: the settings file is written to a temp file and replaced in one step, so a failed write cannot leave it truncated.
- Capture tool lock follows D-16: the lock text is owner|pid|start, a lock is stale only after 30 minutes with no running owner process, a live owner lock is never removed, a removed lock is reported, and the holder refreshes it.

## [2026.11.15.0029] - 2026-11-15

## 6 disabled text boxes now dim

### Changed

- Treat disabled controls as exempt from 4.5:1 text contrast and require them to look dimmed.
- Dim disabled text boxes and sidebar buttons so they read as disabled.

## [2026.11.15.0028] - 2026-11-15

## 18 images retaken with blue pressed buttons and the new title bar

### Added

- Map the README images to the capture, with a sync script and a guard test.
- Close stray windows after every window test call, with a guard test.
- Check dialog bodies and the inactive title bar against the theme.
- Measure button states of the main window and one dialog, blue and neutral.

### Changed

- Retake all guide images and README screenshots after the button state changes.
- Keep pressed accent and neutral buttons in their color, never black or white.
- Sync SuiteCommon: light blue inactive title bar with dark caption text.
## [2026.11.14.0027] - 2026-11-14

## 16 guide images retaken with 1 px gray button borders

### Added

- Add a button state window test for hover, focus and pressed in both themes.
- Add a dialog chrome window test: title bar brush, bold buttons, 1 px border.

### Changed

- Share one STA session across the window test files of a run.
- Refresh the vendored SuiteCommon with the shared window test helpers.
- Sync SuiteCommon dialog button borders and retake the guide images and README screenshots.
## [2026.11.14.0026] - 2026-11-14

## 1 px gray border on every button in both themes

### Fixed

- Show button borders at 1 px in gray, not in the text color.
- Add guards for button styles, muted text brushes and the dialog theme call.
- Make PowerShell sources and the files they read plain ASCII, with an encoding guard.

## [2026.11.14.0025] - 2026-11-14

## 4.5:1 contrast for the inactive title bar in both themes

### Changed

- Show inactive title bar text in white at 4.5:1 contrast or more in both themes.
- Use shared border and disabled-text styles for text boxes, combo boxes and grid headers.
- Show test windows at 80,80 when SUITE_VISIBLE_WINDOWS is 1, for visible runs.

## [2026.11.13.0024] - 2026-11-13

## 1 shared footer style and 2 new guard test files

### Fixed

- Restore the weight of the page title, the progress title, the log header, the section headings, the About keys, the drop prompt and the current breadcrumb to SemiBold. The light theme change had made them bold. Only field titles and the app title are bold.

### Added

- Add FontWeight.Guard.Tests.ps1 and FontWeightGuardHelpers.ps1. They fail when a bold weight is set on a label that is not a field title or an app title, in XAML, in the XAML of the scripts and in code that sets a weight at run time.
- Add Footer.Guard.Tests.ps1. It checks the footer status element, the shared footer font and the footer calls. It also checks that the tool has no site code box and no SMS Provider box. It has bad-sample tests.
- Add a bad-sample test to FontWeight.Guard.Tests.ps1: a bold label before a panel that holds an input is not a field title.

### Changed

- Show the status text in the shared footer style of SuiteCommon: the same font in both themes, and no font setting on the status element. The tool has no Configuration Manager connection, so the footer shows no site text.
- Refresh the vendored SuiteCommon library to release 2026.11.13.0082.
- Tighten the field title rule of FontWeightGuardHelpers.ps1. A label counts as a field title only when an input follows or precedes it directly, or shares its grid row.
- Update the README text and the README images. Retake the images of the user guide. The capture tool takes the README images from the same run.

## [2026.11.12.0023] - 2026-11-12

## 1 theme fix: white text on every blue button in light mode

### Fixed

- Show white text on blue buttons in light mode.
- Keep text contrast when the pointer is over a button or a button is pressed.
- Show selected states on the theme highlight.
- Raise the border contrast of dark-mode buttons to 3:1.
- Stop showing raw exception text in the window.

### Changed

- Use one shared themed style for every button.
- Use one gray secondary style for dialogs.
- Update the shared library to version 2026.11.12.0081.
- Retake the images of the user guide.

### Added

- Add guard tests for the button styles and the state contrast.

## [2026.11.07.0022] - 2026-11-07

## 1 change to the window-test guard

### Changed

- Run window tests only when the SUITE_ALLOW_WINDOW_TESTS opt-in is 1.

## [2026.11.07.0021] - 2026-11-07

## 1 shared library refresh and window tests that cannot steal focus

### Added

- Skip the window tests on the development PC and without the opt-in. The console shows the reason.
- Add tests that check the guard and that every window test carries it.
- Print one line when Invoke-Checks skips the window tests.

### Changed

- Update the shared library to version 2026.11.07.0075.
- Check the coverage floor only when the window tests run.

## [2026.11.07.0020] - 2026-11-07

## 1 fix and a user guide

### Fixed

- Show the description of the open view in the page header after an analysis. The header kept the start hint to drag an installer onto the window.

### Added

- Add the user guide (docs/index.md) with images of the running window.
- Add tools/guide-capture, one command that regenerates every image of the guide on a lab computer.

## [2026.11.06.0019] - 2026-11-06

## 8 fixes

### Fixed

- Report a failed payload extraction as a failure in the log and the status bar.
- Stop a single-entry extraction from returning a file left by an earlier run.
- Read MSI properties and summary with the bundled MSI module.
- Name the MSI platform from the Template platform only, and name ARM64 packages.
- Open an inner installer in a new window when a path contains spaces.
- Start again under STA when the install path contains spaces.
- Fix a security issue in the CSV report export.
- Report an error when the HTML report cannot be written.

## [2026.10.25.0018] - 2026-10-25

## 2 fixes

### Fixed

- Fix a security issue in the HTML report export.
- Import the module on its own outside the suite folder.

## [2026.10.12.0017] - 2026-10-12

## 1 PowerShell 7 fix

### Fixed

- Keep the PowerShell 7 module roots when the tool runs under PowerShell 7.

## [2026.10.11.0016] - 2026-10-11

## 1 window fix

### Fixed

- Double-click the title bar to maximize or restore the window.

## [2026.10.11.0015] - 2026-10-11

## 1 suite update notice

### Added

- Show a notice when a newer suite release is available; the launcher installs it.

## [2026.10.07.0014] - 2026-10-07

### Changed

- Sync the shared SuiteCommon module to 2026.10.07.0049.

## [2026.09.21.0013] - 2026-09-21

### Changed

- Correct the branch name in the release procedure.

## [2026.09.21.0012] - 2026-09-21

### Changed

- Use the product name Configuration Manager in the application and the documentation.
- Use date versions.
- Update the shared SuiteCommon module to 2026.09.21.0031.

## [1.3.4.0] - 2026-09-09

### Added

- Detect Velopack Setup.exe installers, including Draftable Desktop Setup,
  and report `--silent` / `-s` install support.
- Read Velopack's embedded nuspec for application metadata, the default
  per-user uninstall command and HKCU detection key. Preserve the full
  package version separately from the shorter ARP DisplayVersion.

### Fixed

- Use the Velopack application's architecture in deployment JSON when it
  differs from the setup launcher's architecture.

## [1.3.3.0] - 2026-09-04

### Changed

- Show each install mode's switch, folder, uninstall command and detection key in the Overview.

### Fixed

- Resolve NSIS detection keys written through a variable or beside a variant key.
- Place NSIS detection keys in the 64-bit view when SetRegView 64 runs in .onInit.
- Register SHCTX keys under HKLM when the script targets Program Files for all users.
- Honour HKLM64 and HKLM32 roots and SetRegView 32 when placing NSIS detection keys.
- Report no detection key for Inno Setup scripts with Uninstallable=no.
- Read NSIS headers faster and without exhausting memory on very large installers.

## [1.3.2.0] - 2026-09-04

### Added

- **Install modes for switchable installers.** `Get-NsisMetadata` and
  `Get-InnoSetupMetadata` report `InstallModes`, the default
  `InstallMode`, the switch literals (`AllUsersSwitch`,
  `CurrentUserSwitch`) and `ModeVariants`, one fully resolved branch per
  mode: install arguments with the mode switch, install folder,
  uninstaller path and silent uninstall command, ARP key with hive and
  registry view, and install context. An NSIS script that carries the
  `/allusers` and `/currentuser` options (electron-builder, MultiUser)
  and a Program Files candidate beside the per-user one gets both modes;
  an Inno Setup script gets both when
  `PrivilegesRequiredOverridesAllowed` includes the command line
  (`/ALLUSERS`, `/CURRENTUSER`). The top-level fields are unchanged and
  keep describing the default branch, so a per-machine deployment built
  from the other branch never mixes values from the per-user one.
- **Summary text** lists the install modes and the switch that selects
  each non-default one.

### Changed

- **Branch resolution is one code path.** The NSIS and Inno Setup
  decoders resolve folder, uninstaller, key, hive, view and context
  through a single per-branch resolver that the default and the
  switchable branches share.

## [1.3.1.0] - 2026-09-04

### Added

- **Inno Setup compiled `[Setup]` header decoded (`Get-InnoSetupMetadata`).**
  The SetupLdr offset table (RCDATA 11111, revision 1 and the 64-bit
  revision 2 of 6.5+) locates the setup-0 block; the CRC-chunked LZMA1
  block is decoded and the leading `TSetupHeader` record parsed by data
  version from 5.x through 7.0.0.3, including the 6.5 encryption header
  and the 6.7 64-bit block size. Reported: `AppId`, `AppName`,
  `AppVersion`, `AppPublisher`, `DefaultDirName` (and its environment
  form), `UninstallFilesDir`, `PrivilegesRequired`,
  `PrivilegesRequiredOverridesAllowed`, `ArchitecturesInstallIn64BitMode`,
  `MinVersion`, `CreateUninstallRegKey`, `Uninstallable`, and the ARP
  values the setup writes. Encrypted headers are reported, not decoded.
- **`ConvertTo-InnoWindowsPath`** rewrites `{autopf}`, `{pf}`, `{cf}`,
  `{localappdata}`, `{userpf}`, `{commonappdata}`, `{sd}`, `{win}`,
  `{sys}`, `{%ENV|default}` and the `{{` escape into environment form
  for the install mode; run-time constants (`{code:...}`, `{reg:...}`)
  stay in place so callers can tell the folder is unresolved.
- **`Get-PeResourceData`** reads one numbered resource from a PE file;
  `Get-PeRequestedExecutionLevel` now uses it for `RT_MANIFEST`.

### Changed

- **Inno Setup deployment fields come from the header.** The predicted
  ARP key is `<AppId>_is1` (GUID or name, with the `{{` escape
  resolved) under HKLM in the 64-bit view, under `WOW6432Node` when the
  setup never enters 64-bit mode, or under HKCU for
  `PrivilegesRequired=lowest`; `DisplayVersion` is `AppVersion` even
  when the stub carries no file version; the silent uninstall string
  names `unins000.exe` in `UninstallFilesDir` (`"%ProgramFiles%\App\unins000.exe"
  /VERYSILENT /SUPPRESSMSGBOXES /NORESTART`); `InstallContext` follows
  `PrivilegesRequired`. The `DisplayName_is1` convention remains the
  fallback when the header is not decoded.
- **Summary text** carries a "Package Metadata (Inno Setup compiled
  [Setup] header)" block and qualifies the manifest `Elevation` line:
  an Inno Setup 6 stub is `asInvoker` and elevates itself for
  `PrivilegesRequired=admin`, so the manifest does not indicate a
  per-user install.

## [1.3.0.2] - 2026-09-04

### Changed

- **Vendored `SuiteCommon` 0.4.3.** The shared module repairs the process
  PSModulePath at import, which supersedes the runspace-local repair 1.3.0.0
  carried in the analysis runspace init; a Windows PowerShell process
  launched from PowerShell 7 no longer hands any runspace or child process
  the 7.x module directories. A background runspace whose module import
  fails is disposed and the original error thrown.

## [1.3.0.1] - 2026-09-04

### Fixed

- **Header string decoding no longer copies the header per call.** The
  strings block is decoded once into a table string and entries index
  into it; binding the header byte array to a typed parameter for every
  string made PowerShell copy it each time, so scripts with thousands of
  entries took minutes.
- **Run-time `$INSTDIR` resolution covers user-variable indirection.**
  `StrCpy $INSTDIR "$0\App"` resolves through the last literal assigned
  to `$0` (electron-builder), `StrCpy $INSTDIR "$INSTDIR\App"` extends
  the assignment before it (MultiUser scripts), and `WriteUninstaller
  "$2"` / an `UninstallString` of `"$2" $0` resolve through `$2`. A
  relative `WriteUninstaller` path is rooted at `$INSTDIR`.
- **Candidate choice follows the elevation model.** With several
  run-time folders, an installer that requests elevation or registers
  under HKLM takes the Program Files candidate; otherwise the per-user
  folder. `SHCTX` resolves to HKLM only when the script switches to the
  all-users context and elevates. A per-user folder picked from the
  candidates keeps its per-user meaning under `SetShellVarContext all`.
- **NSIS 2.x shell encoding.** The registry-resolved Program Files
  constant carries its flag in the high byte in the 2.x line; it decodes
  to `$PROGRAMFILES` / `$PROGRAMFILES64` instead of `$SHELL[..]`.
- **Install context** is decided by where the files land: a Program
  Files target is per-machine even when the script registers under HKCU.

## [1.3.0.0] - 2026-09-04

### Added

- **`Get-NsisMetadata`** - decodes the compiled script inside an NSIS
  installer instead of guessing from FileVersionInfo. Locates the
  firstheader, decompresses the header block (LZMA solid and non-solid
  via a self-contained decoder with BCJ x86 support, zlib via
  `DeflateStream`, uncompressed; bzip2 is reported as not decoded),
  decodes the Unicode or ANSI string table with its shell-folder,
  variable and LangString escapes, and walks the entry list in script
  order. Yields `InstallDir` (compile-time value, or the `StrCpy $INSTDIR`
  assignment that matches the ARP hive when the script chooses the folder
  in `.onInit`), the `WriteUninstaller` path, every value the script
  writes under `...\CurrentVersion\Uninstall\`, the ARP hive and 32/64-bit
  view as of that write (`SetRegView`), `SetShellVarContext`, the
  installer `Name`, and an `InstallContext` of PerUser or PerMachine.
  Paths are also rendered in Windows environment form
  (`%LOCALAPPDATA%\App\Uninstall.exe`, `%ProgramW6432%\...`) so the silent
  uninstall command is executable as emitted.
- **`Get-PeRequestedExecutionLevel`** - reads `requestedExecutionLevel`
  from a PE file's embedded manifest by walking the resource directory,
  without loading the image. Surfaced as `RequestedExecutionLevel` on
  `Get-InstallerFileInfo` for every `.exe` and as an `Elevation:` line in
  the summary.
- **`ConvertTo-NsisWindowsPath`** - rewrites NSIS folder constants to
  environment variables, honouring the all-users shell context.

### Changed

- **`Get-SilentSwitches`** gains `-PackageMetadata`; for NSIS the decoded
  uninstaller path replaces the bare `uninstall.exe` placeholder.
- **`Get-UninstallRegistryKey`** for NSIS returns the script-defined key,
  hive and note ahead of the DisplayName convention, including the
  WOW6432Node placement for 32-bit installers that never call
  `SetRegView 64`.
- **Overview and JSON** carry an NSIS package-metadata block (stream
  type, InstallDir, uninstaller, ARP hive and view, shell context, install
  context, run-time InstallDir candidates) and a detection hint keyed on
  the decoded ARP path. Dictionary-valued metadata renders one row per
  entry in the Overview grid.
- **All shipped PowerShell files are pure ASCII.**

## [1.2.0.1] - 2026-08-16

### Changed

- **Vendored `SuiteCommon` 0.3.2.** Window restore applies the saved
  geometry before maximizing, so un-maximizing returns to the saved size
  instead of the XAML defaults.

## [1.2.0.0] - 2026-08-16

### Changed

- **Window chrome, theming, and the message dialog now come from the
  vendored `SuiteCommon` module** (0.3.0), with this tool's border-based
  active-button visual preserved as the shared layer's Border mode.
  Behavior gains: hook state no longer leaks on window close, a
  maximized close persists the pre-maximize geometry, an off-screen
  saved position clamps into the nearest monitor, and Escape closes
  OK-only dialogs.

## [1.1.0.0] - 2026-08-14

### Changed

- **Shared plumbing moved to the vendored `SuiteCommon` module.** Logging
  (`Initialize-Logging`, `Write-Log`) and preference persistence now load
  from `Lib\SuiteCommon\`, shared across the tool suite and synced from
  the suite-core repository instead of hand-edited per repo.
- **ERROR log lines now reach stdout and stderr.** The previous local
  `Write-Log` sent ERROR lines to stderr only; the suite-wide contract
  writes every level to stdout and mirrors ERROR to stderr. File log
  format is unchanged. `Initialize-Logging` additionally gains `-Attach`.

## [1.0.0.0] - 2026-05-20

Initial public release.

### Installer formats detected

- Classic EXE: NSIS, Inno Setup, InstallShield, WiX Burn, 7-Zip SFX, BitRock
- MSI family: MSI, MSP
- Modern packages: MSIX / APPX (+ bundles), `.intunewin`, NuGet `.nupkg` packages
- Script wrappers: PSAppDeployToolkit v3 + v4, Squirrel / Electron

### Overview

- Source facts: type, architecture, size, SHA-256, Authenticode status and signer.
- Deployment fields: DisplayName, DisplayVersion, Vendor, silent install /
  uninstall command lines, predicted ARP `UninstallRegistryKey` with
  WOW6432Node routing for 32-bit MSIs on x64 and HKCU routing for per-user.
- MSI properties: ProductCode, UpgradeCode, ProductVersion, Manufacturer,
  full Property table for MSI files and EXE wrappers with an embedded MSI.
- Per-type package metadata: nuspec for `.nupkg`, AppxManifest for
  MSIX / APPX, MsiPatchMetadata for MSP, `.wixburn` PE-section bundle ID
  for WiX Burn, Detection.xml for `.intunewin`.
- Effective post-patch detection target: when an outer file contains a
  base MSI plus a cumulative MSP, the analyzer combines the inner MSI's
  ProductCode with the MSP's `MsiPatchMetadata.DisplayName` to render
  the ARP key and DisplayVersion the patched product will write - no
  test install required.

### Inner Installers

A nav tab that classifies installer-class payload entries (inner MSI /
MSP / sub-EXE / CAB / `.nupkg`). Analyze Selected drills into a row;
breadcrumb bar shows `<- Back` plus clickable ancestor segments. Open
in new window spawns a sibling analyzer. Drill depth caps at 5; temp
folder is wiped on shell close.

### Right-click

Context menus on the Payload grid, Inner Installers grid, and the path TextBox.

### Export

- Copy Summary (plain text), Copy JSON (MECM-ready detection digest).
- Export CSV, Export HTML.
- Extract Payload (full 7-Zip extraction).
