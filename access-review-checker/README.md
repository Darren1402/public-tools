# Azure Access Review Checker

![Python](https://img.shields.io/badge/Python-3776AB?style=flat&logo=python&logoColor=white)
![Azure CLI](https://img.shields.io/badge/Azure%20CLI-0078D4?style=flat&logo=microsoftazure&logoColor=white)

## Overview
This tool checks whether a monthly Azure access file is correct. It compares every role and scope in the file with the access **your** login really has in Azure right now, using the Azure CLI. It can also generate your own access file in the same format.

It is a desktop window (GUI): choose the file, click **Check against Azure**, and get a colour coded results table showing what matches, what is missing from the file, and what is no longer in Azure.

It replaces the manual workflow of opening each subscription and resource group in the Portal and comparing your role assignments with the file one by one.

## Download
Get the latest version from [Releases](https://github.com/Darren1402/public-tools/releases?q=access-review-checker&expanded=true):
- Desktop window (Windows, macOS, Linux): `access_review_checker.py`

## Use Case
This is designed for a regular access review, when you receive a file listing your Azure access and have to acknowledge that it is correct.

It helps:
- Confirm the file matches Azure before you acknowledge it
- Find access you have that the file does not list
- Find access in the file that you no longer have
- See whether you have each role directly or through a group
- Generate your own access file at any time, across every subscription your login can read

---

## File format
The access file is a CSV or text file with one block per role assignment:

```
DisplayName        : Your Name
RoleDefinitionName : Reader
Scope              : /subscriptions/00000000-0000-0000-0000-000000000000
```

This is the layout PowerShell gives for `Get-AzRoleAssignment`. `.xlsx` files are not supported, save them as CSV first.

---

## Results
| Status | Colour | Meaning |
|---|---|---|
| OK | Green | In the file and in Azure |
| NOT IN FILE | Amber | You have it in Azure, but the file does not list it |
| NOT IN AZURE | Red | In the file, but Azure does not show it |
| IN AZURE | White | Shown when you generate your access without choosing a file |

---

## Features
| Feature | What it does |
|---|---|
| Check against Azure | Compares every role and scope in the file with your live role assignments. Upper and lower case differences are ignored |
| Generate my access file | Reads your access in every subscription your login can read. If a file is already chosen, it is checked at the same time |
| Export access file | Saves the generated access as a CSV in the same format as the monthly file. Can be used again without re-reading Azure |
| Save check result | Saves the full comparison as a CSV, with the login, the time, and the subscriptions checked, to keep as a record |
| How you have it | Shows whether each role is assigned to you directly or through a group, with the group name |
| Subscriptions not covered | Lists subscriptions your login can see that the file does not cover, and any that could not be read |
| Wrong account check | Stops with a message if your login cannot see a subscription in the file, instead of reporting everything as missing |
| File check | Stops with a message if an entry in the file is incomplete or cut off |
| Results table | One row per role and scope, with anything that needs checking at the top |
| Auto-fit columns | Each column is sized to its content after a check. Drag a divider to change the width |
| Copy a single value | Double-click any cell to copy just that value, or right-click for a menu: copy the cell, the selected rows, the column, or all results |
| Read-only | No changes made to any Azure resource |
| No pip installs | Standard library only |

---

## Platform notes

The script works on every platform. It auto-detects the OS at runtime and finds the Azure CLI as `az.cmd` on Windows and `az` on macOS and Linux, so there is no separate Windows-only or Mac/Linux-only file.

The GUI needs tkinter, which is part of Python's standard library but is packaged differently depending on how Python was installed:

| Setup | tkinter |
|---|---|
| Windows (python.org installer) | Included. Check with `python -m tkinter`, a small test window should open |
| macOS (python.org installer) | Included |
| macOS (Homebrew Python) | Installed separately: `brew install python-tk@3.14`. Match the number to your Python version, check it with `python3 --version` |
| Linux (Debian, Ubuntu) | `sudo apt install python3-tk` |
| Azure Cloud Shell | Not available, there is no display |

If tkinter is missing, the script prints a message saying so instead of crashing.

On Windows, the command is `python` rather than `python3`. The Usage section shows both. You can also rename the file to `access_review_checker.pyw` and double-click it to open the window without a console.

---

## Prerequisites
Before running the script, ensure you have:

- Python 3
- tkinter (see Platform notes)
- Azure CLI, logged in (`az login`)
- Reader access to the target subscription(s)

---

## Where to put this

Keep this in its own standalone folder, not inside a Terraform or infrastructure repo:

```
Documents/
├── Terraform/
│   └── my-project/
├── Scripts/
│   └── access-review-checker/
│       ├── access_review_checker.py
│       └── README.md
```

---

## Usage

> **Windows:** type `python` instead of `python3`, for example `python access_review_checker.py`. On macOS and Linux, use `python3`.

```bash
# macOS / Linux
python3 access_review_checker.py

# Windows
python access_review_checker.py
```

The window opens. The version you are running is shown in the title bar.

**To check a file:**

1. Click **Choose file** and pick the access file.
2. Click **Check against Azure**. The banner shows progress, then a summary when done.
3. Look at any amber or red rows before you acknowledge the file.
4. Click **Save check result** to keep a record.

**To generate your own access file:**

1. Click **Generate my access file**.
2. Click **Export access file** to save it.

Keyboard shortcuts:

| Action | macOS | Windows and Linux |
|---|---|---|
| Copy one value | Double-click the cell | Double-click the cell |
| Copy the selected result rows | Cmd+C | Ctrl+C |
| Select all result rows | Cmd+A | Ctrl+A |
| More copy options | Right-click (or Ctrl+click) | Right-click |

---

## Changelog
See [Releases](https://github.com/Darren1402/public-tools/releases?q=access-review-checker&expanded=true) for version history.

---

## Notes
| Note | Detail |
|---|---|
| Read-only | Only runs `az account show`, `az account list`, `az ad signed-in-user show` and `az role assignment list`. If the signed-in user lookup is blocked, it runs `az account get-access-token` to read your object ID. The token is never saved or shown |
| Access is for the signed-in user | Results show the access of the account in `az login`, shown above the table after a check |
| Only the file's subscriptions are checked | Other subscriptions are listed above the table, but not compared. **Generate my access file** covers them |
| Do not acknowledge a generated file | It comes from Azure, so it always matches Azure. Check the file you were sent |
| Group access | In a generated file, access through a group shows the group name as DisplayName |
| PIM not covered | Roles that are eligible but not activated are not shown |
| Other tenants not covered | Subscriptions in a different tenant from your current login are listed as not read |
| Keep the files private | Access files and saved results contain subscription IDs and resource group names. Do not upload them to a public repo |

---

## Author
Built as part of a cloud automation project to speed up NSG and network troubleshooting on Azure.
