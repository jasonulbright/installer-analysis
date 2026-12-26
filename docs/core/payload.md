# Payload and inner installers

The payload views list the files inside an EXE wrapper.

## What it does

For an EXE-wrapped installer (NSIS, Inno Setup, InstallShield, WiX Burn, 7-Zip SFX), the **Payload** view lists the contents with 7-Zip: the name, the size and the date. When the payload has installers inside, the **Inner Installers** view classifies them: inner MSIs, MSPs, EXEs, `.nupkg` files and cabinet files. **File Browser** shows the payload as a folder tree. Right-click menus extract, copy and hash entries.

## When to use it

Use it to find the MSI inside a setup EXE, or to read an inner installer on its own.

## Requirements

- 7-Zip. The tool finds `7z.exe` in Program Files or at the path that you set in [Options dialog](options.md). It does not search the PATH.
- The tool uses `7z.exe` only when its file version is 19.0 or newer and its signature is valid, or when it has no signature and is in Program Files. The official 7-Zip files have no signature. The log names the reason when the tool does not use a file.

## Steps

### List the payload

1. Open an EXE wrapper. Select **Payload** in the sidebar.
2. Review the list. On an MSI, or without 7-Zip, the list is empty.

![The Payload view without entries](../images/view-payload.png)

### Analyze an inner installer

1. Select **Inner Installers** in the sidebar. The button shows only when the payload has installers.
2. Select a row and select **Analyze Selected**. The tool extracts the entry to a sandboxed temporary folder and analyzes it. A breadcrumb bar with a back button shows the path. The drill depth is at most 5.
3. Select **Open in New Window** to compare the outer and the inner installer side by side.
4. Select **Extract All Inner** to extract the inner installers to a folder.

### Browse the files

Select **File Browser** in the sidebar. The tree shows the folders and the grid shows the files. **Up** goes to the parent folder. **Extract Selected** and **Extract This Folder** extract entries.

### Use the right-click menus

A payload row has **Extract to Temp Folder**, **Copy Name**, **Copy Full Path** and **Hash This Entry (SHA-256)**. An inner installer row also has **Analyze Selected** and **Open in New Window**.

This guide ran on a lab computer without 7-Zip. It shows the empty **Payload** view. The **Inner Installers** and **File Browser** views and the right-click menus were read from the README and the code. They were not run.

## Options and settings of this page

| Control | Effect |
|---|---|
| **Analyze Selected**, **Open in New Window**, **Extract All Inner** | Work on the inner installers. |
| **Extract Selected**, **Extract This Folder** | Extract files. |
| **Up** | Goes to the parent folder. |

## Limits

- The tool removes the temporary folder `%LOCALAPPDATA%\InstallerAnalysis\Temp` when you close the window, as far as it can. Removal is best effort. Check the folder when removal matters.
- The tool needs 7-Zip for the payload views. Metadata reads, for example of a Velopack setup, need no 7-Zip.
- The tool stops 7-Zip when a list takes more than 120 seconds, when an extraction takes more than 1800 seconds, or when 7-Zip writes more than 64 MB of output. It closes the input of 7-Zip, so a password prompt cannot wait.
- The tool does not extract one entry whose name has a double quote or a control character.
- The tool does not read the text of a package entry that is longer than 4 MB, and it refuses XML with a DTD.
- Extraction writes files to the folder that you choose.

## Troubleshooting

| Message or symptom | Cause | Fix |
|---|---|---|
| `7-Zip not found. Configure the path in Options > 7-Zip.` | The tool cannot find `7z.exe`. | Install 7-Zip or set the path. |
| `Max drill-down depth (5) reached. Extract manually to continue deeper.` | The nesting is deeper than 5. | Extract the entry and open it. |
| `Extract Payload: canceled (target not empty).` | The target folder has files. | Select an empty folder. |

## Links

- [Options dialog](options.md)
- [Overview](overview.md)
