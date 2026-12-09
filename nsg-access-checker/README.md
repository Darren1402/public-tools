# Azure NSG Access Checker

![Python](https://img.shields.io/badge/Python-3776AB?style=flat&logo=python&logoColor=white)
![Azure CLI](https://img.shields.io/badge/Azure%20CLI-0078D4?style=flat&logo=microsoftazure&logoColor=white)

## Overview
This tool checks whether you can change the rules on an NSG. For each NSG it returns the Subscription, Resource Group, any resource locks that apply, and whether **you** have the access to edit and delete its rules, using Azure Resource Graph and the Azure CLI.

It is a desktop window (GUI): type IPs, NSG names or resource group names, and / or pick NSG IP Removal reports, click **Check**, and get a results table plus ready-to-send lists of locks to lift and access to request.

It replaces the manual workflow of finding each NSG in the Portal, opening its resource group, checking the Locks blade, and checking your role assignments one by one.

## Download
Get the latest version from [Releases](https://github.com/Darren1402/public-tools/releases?q=nsg-access-checker&expanded=true):
- Desktop window (Windows, macOS, Linux): `nsg_access_checker_gui.py`

## Use Case
This is designed for the step before changing or deleting NSG rules, when you need to know if a lock or missing access will stop you.

It helps:
- Check access by IP, NSG name, or resource group, without knowing where the NSG lives
- Find every NSG with a rule that references an IP or range
- See which locks apply (on the subscription, the resource group, or the NSG itself) and whether they block the change
- Check your effective access to edit and delete rules before you start
- Hand a senior engineer a clean, copy-ready list of locks to lift and access to grant

---

## What you can type
One per line. Each line is detected automatically:

| You type | It checks |
|---|---|
| IP, e.g. `10.1.2.5` | Every NSG with a rule whose source or destination includes that IP (e.g. a rule with `10.1.0.0/16`) |
| CIDR, e.g. `10.1.0.0/16` | Every NSG with a rule that overlaps that range |
| NSG name | That NSG. Flagged amber if the same name exists in more than one resource group |
| Resource group name | Every NSG in that resource group |

Commas, semicolons and spaces also separate entries, so a pasted list works too.

---

## Works with NSG IP Removal
1. **NSG IP Removal**: run it once per VNet. Rename `ip_removal_report.csv` after each run (for example `CMT-20170006.csv`), or the next run overwrites it.
2. **NSG Access Checker**: pick all the renamed reports at once (and type any extra IPs, NSGs or resource groups if needed), then click **Check**. It reads the report's status column, so it knows which NSGs have deleted rules (`RULE_DELETED`, needs delete access) and which only have updated rules (`REMOVED` / `PARTIAL`, needs edit access).
3. Click **Copy unlock list** and send it to whoever can lift the locks. If **Access OK?** shows No anywhere, click **Copy access gaps** and send that too.
4. Once the locks are lifted and access is in place, replace the original CSV with `<name>_updated.csv` and run `terraform plan`, then `terraform apply`.
5. Ask for the locks to be put back.

A `CanNotDelete` lock only blocks deleted rules. Rules that only had IPs removed can go ahead with that lock in place.

Get NSG IP Removal from [Releases](https://github.com/Darren1402/public-tools/releases?q=nsg-ip-removal&expanded=true).

---

## Features
| Feature | What it does |
|---|---|
| Typed input | Type or paste IPs, CIDRs, NSG names, or resource group names. Each line is detected automatically |
| IP search | Finds every NSG with a rule whose source or destination overlaps the IP or range. Matches both ways: an IP inside a rule's range, or a range that contains a rule's IP |
| Subscription filter | Optional. Limits the search to one subscription, by name or ID. Leave blank to search every subscription you can see |
| Reports | Pick one or more NSG IP Removal reports, the tracker Excel, or any CSV / `.xlsx` with an `nsg` or `NetworkSecurityGroupName` column. Typed input and reports can be used together |
| One row per NSG | An NSG found more than one way (by a report, an IP, and its resource group) is shown once. **Matched by / report** lists every match, including the rule names for IP matches |
| Lock check | Lists every lock that applies to the NSG, and where it sits: Subscription, Resource group, or NSG |
| Lock blocks? | Works out whether a lock stops the change. A `CanNotDelete` lock blocks deleting rules, a `ReadOnly` lock blocks any change |
| Your access | Asks Azure what the signed-in user can do on each NSG (effective permissions), so roles from groups, custom roles, and roles inherited from the subscription or resource group all count. Checks **edit rules** (`securityRules/write`) and **delete rules** (`securityRules/delete`) |
| Access OK? | Compares your access with what the change needs. Report rows use the status column; typed input is checked for both edit and delete |
| Copy unlock list | Copies a short summary of each locked resource group, its locks, and the NSGs affected, ready to send |
| Copy access gaps | Copies a short list of the NSGs where you are missing access, grouped by resource group, ready to send |
| Results table | One row per NSG, colour coded: red = a lock or missing access blocks the change, amber = check, green = good to go |
| Auto-fit columns | Each column is sized to its content after a check. Drag a divider to make a column wider, it stays where you put it |
| Sort | Click the **Resource group** heading to group red at the top, then amber, then green. Click again to flip. Every other heading sorts by that column |
| Copy a single value | Double-click any cell to copy just that value, or right-click for a menu: copy the cell, the selected rows, the column, all results, the unlock list, or the access gaps |
| Copy and export | **Copy results** pastes into Excel or a ticket. **Export CSV** saves the table |
| Remembers your input | The last typed input, subscription, and reports are filled in next time |
| Pagination | Looks up NSGs in batches and pages past the Resource Graph 1,000-row limit |
| Read-only | No changes made to any Azure resource |
| No pip installs | Standard library only, including reading Excel files |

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

On Windows, the command is `python` rather than `python3`. The Usage section shows both.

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
│   └── nsg-access-checker/
│       ├── nsg_access_checker_gui.py
│       └── README.md
```

---

## Usage

> **Windows:** type `python` instead of `python3`, for example `python nsg_access_checker_gui.py`. On macOS and Linux, use `python3`.

```bash
# macOS / Linux
python3 nsg_access_checker_gui.py

# Windows
python nsg_access_checker_gui.py
```

1. The window opens. The version you are running is shown in the title bar.
2. In **Check**, type or paste IPs, CIDRs, NSG names, or resource group names, one per line.
3. Optional: type a **Subscription** name or ID to limit the search. This makes IP searches much faster.
4. Optional: click **Browse...** next to **Reports** to pick one or more NSG IP Removal reports (Cmd/Ctrl+click to pick several). **Clear** removes them.
5. Click **Check**. The status line shows progress, then a summary when done.
6. Click **Copy unlock list** and / or **Copy access gaps** to get ready-to-send text. Click **Copy results** to paste into a ticket or Excel, or **Export CSV** to save the table.

Row colours: red means a lock or missing access blocks the change, amber means check it (input matched nothing, duplicate NSG name, a lock that does not block, or access or locks could not be read), green means good to go.

Keyboard shortcuts:

| Action | macOS | Windows and Linux |
|---|---|---|
| Copy one value | Double-click the cell | Double-click the cell |
| Copy the selected result rows | Cmd+C | Ctrl+C |
| Select all result rows | Cmd+A | Ctrl+A |
| More copy options | Right-click (or Ctrl+click) | Right-click |

---

## Changelog
See [Releases](https://github.com/Darren1402/public-tools/releases?q=nsg-access-checker&expanded=true) for version history.

---

## Notes
| Note | Detail |
|---|---|
| Read-only | Only runs `az graph query`, `az lock list`, `az account show`, and a read of the permissions API (`az rest --method get`) |
| IP matching skips wildcards | `*`, service tags (`VirtualNetwork`, `Internet`, ...) and `0.0.0.0/0` are ignored, otherwise every NSG would match |
| IP search is slower | It reads the rules of every NSG you can see. Set **Subscription** to speed it up. Name searches are fast |
| Not found | If an input matches nothing, it isn't in any subscription this account has Reader access to, or no rule references that IP |
| Access is for the signed-in user | Results show the access of the account in `az login`, shown in the status line after a check |
| Typed input needs both | Typed input has no report status, so it is checked for edit and delete access, and a `CanNotDelete` lock counts as blocking |
| Replaces nsg-rg-lookup | Does everything nsg-rg-lookup does, plus typed input |
| Need ALLOW/DENY? | Use `nsg-multihop-checker` instead, this tool only checks locks and access, it doesn't evaluate rules |

---

## Author
Built as part of a cloud automation project to speed up NSG and network troubleshooting on Azure.
