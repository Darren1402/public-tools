# Azure VNet Peering Checker

![Python](https://img.shields.io/badge/Python-3776AB?style=flat&logo=python&logoColor=white)
![Azure CLI](https://img.shields.io/badge/Azure%20CLI-0078D4?style=flat&logo=microsoftazure&logoColor=white)

## Overview
This tool checks whether a hub VNet (for example `VNETPRDMGT`) is peered with a list of target VNets, using the Azure Resource Graph. It checks **both sides** of every peering, shows the state and settings of each link, flags address space overlaps that would stop a peering from being created, and flags setting combinations that block traffic or are invalid.

It is a desktop window (GUI) where you paste VNet names and get a colour-coded results table.

It replaces the manual workflow of opening each VNet's Peerings blade in the Portal, or running Resource Graph queries and comparing the results by eye.

## Download
Get the latest version from [Releases](https://github.com/Darren1402/public-tools/releases?q=vnet-peering-checker&expanded=true):
- Desktop window (Windows, macOS, Linux): `vnet_peering_checker_gui.py`

## Use Case
This is designed for tickets that need VNet peering, for example connecting a management VNet to many application VNets, without clicking through the Portal one VNet at a time.

It helps:
- Find which VNets are not peered with the hub yet
- Catch broken or half-built peerings (one side only, or Disconnected)
- Copy the exact settings of existing peerings when raising new ones
- Spot peerings that show Connected but still block traffic
- Spot address overlaps before raising a peering request
- Cover every subscription your account can read in one run
- Copy the results straight into a ticket or Excel

---

## Features
| Feature | What it does |
|---|---|
| Two-sided check | Checks the hub -> VNet link and the VNet -> hub link separately, and shows the state of each |
| Multiple VNets | Paste a list of VNet names (one per line, or separated by commas, semicolons or spaces). Duplicates are removed |
| Check everything | Leave the target box empty to check the hub against every VNet you can see |
| Results table | One row per VNet with Subscription, both link states, Result, Address overlap and Forwarded traffic. Colour coded, with problems sorted to the top |
| Address overlap | Flags any hub and target ranges that overlap |
| Peering settings | Shows Allow access, Allow forwarded traffic, Gateway transit and Use remote gateway (Y/N) on each side, so new peerings can copy the settings of existing ones |
| Setting issues | Flags settings that block traffic (Allow access off) or invalid gateway combinations, and highlights the row in orange |
| Summary | The status bar shows how many VNets fall into each Result |
| Filter | Type in the filter box and only matching rows stay visible, for example `NOT PEERED` or `VNETUAT` |
| Copy a single value | Double-click any cell to copy just that value, or right-click for a menu: copy the cell, the whole row, or every value in that column |
| Right-click in input boxes | Cut, Copy, Paste and Select all in the Hub VNet, Target VNets and Filter boxes |
| Copy and export | Copy the results to the clipboard (pastes into Excel or a ticket) or export them to a CSV |
| Pagination | Automatically pages through Resource Graph results past the 1,000-row limit |
| Read-only | No changes made to any Azure resource |
| No pip installs | Standard library only. No Azure CLI extensions needed either |

---

## Results explained

A peering is always **two separate links**, one in each direction (hub -> VNet and VNet -> hub). Traffic only flows when both links exist and both show **Connected**.

| Result | Colour | Meaning | Common cause | Fix |
|---|---|---|---|---|
| OK | Green (orange if a setting issue is found) | Both links exist and are Connected | - | Nothing to do |
| ONE-SIDED | Yellow | Only one of the two links exists. The existing side usually shows "Initiated" (waiting for the other half) | Only one side was created, or one side was deleted | Create the missing link |
| NOT CONNECTED | Yellow | Both links exist, but at least one is not Connected (usually "Disconnected") | One side was deleted and recreated, so the old link on the other side no longer pairs with it | Delete the broken link(s) and recreate them |
| NOT PEERED | Red | No link on either side | Peering was never set up | Create both links |
| NOT FOUND | Grey | VNet name not found | Typo in the name, or your account can't read that VNet | Check the name, or ask someone with access to run the check |

Analogy, a phone call between two offices:
- NOT PEERED: neither office has the other's number.
- ONE-SIDED: one office dialled, but the other never picked up.
- NOT CONNECTED: both have each other saved, but the line is dead.
- OK: both ends are on the call.

Other columns:

| Column | Meaning |
|---|---|
| Hub -> VNet | State of the link on the hub side. `MISSING` means that link doesn't exist |
| VNet -> Hub | State of the link on the target side. `MISSING` means that link doesn't exist |
| Address overlap | Hub and target ranges that overlap. Azure won't allow a peering between overlapping VNets, so fix the address space first |
| Access (hub/vnet) | "Allow virtual network access" on each link. If `N`, the peering can show Connected but traffic is blocked |
| Fwd traffic (hub/vnet) | "Allow forwarded traffic" on each link. Only needed when traffic is relayed through another VNet (for example via a firewall) |
| GW transit (hub/vnet) | "Allow gateway or route server transit". Lets the other VNet use this VNet's VPN/ExpressRoute gateway or route server |
| Remote GW (hub/vnet) | "Use remote virtual network's gateway or route server". This VNet sends traffic through the other VNet's gateway. Needs GW transit `Y` on the other side |
| Issues | Problems found in the settings (see below). Empty means the settings look fine |

`-` in any setting column means that link doesn't exist.

**Setting issues flagged** (only when both links exist):

| Issue | Why it matters |
|---|---|
| Allow access OFF on hub or VNet side | Peering looks Connected but traffic is blocked |
| Hub or VNet uses remote gateway, but the other side has gateway transit OFF | Invalid. Azure needs gateway transit enabled on the side that owns the gateway |
| Both sides use remote gateway | Invalid. Only one side can use the other's gateway |

Rows with an issue are highlighted in **orange**, and the status bar shows a SETTING ISSUES count.

---

## Platform notes

The script works on every platform. It finds the Azure CLI automatically, including on Windows where it is `az.cmd` rather than `az`.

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

- Python 3.8+
- tkinter (see Platform notes)
- Azure CLI, logged in (`az login`)
- Reader access to the subscription(s) holding the hub and target VNets

---

## Where to put this

Keep this in its own standalone folder, not inside a Terraform or infrastructure repo:

```
Documents/
├── Terraform/
│   └── my-project/
├── Scripts/
│   ├── nsg-lookup/
│   └── vnet-peering-checker/
│       ├── vnet_peering_checker_gui.py
│       └── README.md
```

---

## Usage

> **Windows:** type `python` instead of `python3`, for example `python vnet_peering_checker_gui.py`. On macOS and Linux, use `python3`.

```bash
# macOS / Linux
python3 vnet_peering_checker_gui.py

# Windows
python vnet_peering_checker_gui.py
```

1. The window opens. The version you are running is shown in the title bar.
2. Enter the hub VNet. It defaults to `VNETPRDMGT`.
3. Paste the target VNet names into the box. Leave it empty to check the hub against every VNet you can see.
4. Click **Check peerings**. The results table fills in, with problems at the top, and the status bar shows a count per Result.
5. Use the **Filter** box to narrow the results down, for example `NOT PEERED`. Press Esc in the filter box to show everything again.
6. Double-click a cell to copy one value, or right-click it to copy the cell, row or whole column. Click **Copy results** to paste into a ticket or Excel, or **Export CSV** to save them. **Clear** empties the box, the results and the filter.

Keyboard shortcuts:

| Action | macOS | Windows and Linux |
|---|---|---|
| Jump to the filter box | Cmd+F | Ctrl+F |
| Clear the filter (while in the filter box) | Esc | Esc |
| Copy one value | Double-click the cell | Double-click the cell |
| Copy the selected result rows | Cmd+C | Ctrl+C |
| Copy menu (cell, row, column) | Right-click (or Ctrl+click) | Right-click |

---

## Changelog
See [Releases](https://github.com/Darren1402/public-tools/releases?q=vnet-peering-checker&expanded=true) for version history.

---

## Notes
| Note | Detail |
|---|---|
| Read-only | Every Azure call this tool makes is a read-only Resource Graph query, sent with `az rest`. Nothing in Azure is changed |
| Not found | If a VNet isn't found, it doesn't exist under that name or this account has no Reader access to it |
| Matching | Peerings are matched by the full VNet resource ID, so two VNets with the same name in different subscriptions both show up |
| Copy and export follow the filter | Copy results and Export CSV include only the rows currently shown. Clear the filter first to get everything |
| Duplicate names | A VNet listed twice is checked once |
| Data is live | Each click of Check peerings pulls fresh data from Azure |
| Need subnet or NSG for an IP? | Use `nsg_lookup` instead. This tool only checks VNet peering |

---

## Author
Built as part of a cloud automation project to speed up network troubleshooting on Azure.
