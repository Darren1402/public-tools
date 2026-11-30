# NSG Port Finder

![Python](https://img.shields.io/badge/Python-3.8%2B-blue?logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20macOS-lightgrey)
![Version](https://img.shields.io/badge/Version-1.1.0-green)

GUI tool that scans the `nsg_rules` CSVs in the Terraform NP GCC repo and exports every NSG rule that matches one or more ports to Excel. One tab per VNET, plus a Summary tab.

## Features

- Search one or more ports at once (e.g. `80` or `80,443,8080`)
- Matches single ports, lists (`80;443`) and ranges (`1-1024`)
- Optional: include `*` (any port) rules, highlighted yellow in the report
- Filter by direction (Inbound / Outbound) and access (Allow / Deny)
- Auto-detects VNET folders, with a name filter (e.g. `NPAL`) and select/clear buttons
- Excel output with frozen headers, auto filters and rules sorted by NSG and priority
- Skips backup CSVs (file name contains `backup`) by default, toggle in the GUI
- Version shown in the window title

## Requirements

- Python 3.8+ (tkinter included with standard Python on Windows and macOS)
- openpyxl

```
pip install openpyxl
```

## Usage

```
python nsg_port_finder_gui.py
```

1. Click **Browse** and select the Terraform repo root (or a single VNET folder)
2. Enter the port(s) to search
3. Set direction / access filters if needed
4. Filter and tick the VNETs to scan (e.g. type `NPAL`, click **Select shown**)
5. Click **Search and export to Excel** and choose where to save

No need to `cd` into the VNET folder. The script walks all subfolders.

## Expected CSV format

Any CSV with `nsg` in the file name, with these columns:

```
local_id, name, priority, direction, access, protocol, port, source, dest, nsg, description
```

Each CSV is grouped under its top-level folder in the repo, e.g. `VNETPRDIA-NPAL` or `cmt-20170016-Empty_NPalDEVIE`.

## Output

| Tab | Contents |
|---|---|
| Summary | Ports searched, settings used, rule count per port per VNET |
| One per VNET | Matching rules with `searched_port`, `match_type`, all CSV columns and the source CSV file |

`match_type` values: `Exact`, `Range x-y`, `Any (*)`

Default file name: `nsg_port_<ports>_<YYYYMMDD_HHMM>.xlsx`

## Changelog

### v1.1.0
- Fixed: CSVs in `cmt-*` folders were grouped under their subfolder name instead of the cmt folder
- VNET list now grouped by top-level repo folder and sorted case-insensitively
- Added option to skip backup CSVs (on by default)
- Skips `.git` and `.terraform` folders

### v1.0.0
- Initial release
- Multi-port search with exact, list, range and optional `*` matching
- Direction and access filters
- VNET auto-detection with name filter
- Excel report with Summary tab and one tab per VNET
