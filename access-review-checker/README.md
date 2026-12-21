# Access Review Checker

![Python 3](https://img.shields.io/badge/python-3-blue)

## Overview

Compares a monthly Azure access file with the access your own login has in Azure right now.

Read-only. It does not change anything in Azure.

## Download

Get the latest version from [Releases](../../releases).

## Use Case

You receive a file every month listing your Azure access and have to acknowledge it. This script tells you whether the file is right before you do.

## Features

| Feature | Description |
|---|---|
| Compare | Checks every role and scope in the file against Azure |
| Direct or group | Shows whether you have the access directly or through a group |
| Copy | Double-click a cell, right-click for more, or select rows and press Ctrl+C (Cmd+C on Mac) |
| Save report | Saves the full result as a CSV that opens in Excel |

## Results

| Status | Meaning |
|---|---|
| OK | In the file and in Azure |
| NOT IN AZURE | In the file, but Azure does not show it |
| NOT IN FILE | You have it in Azure, but the file does not list it |

## Prerequisites

- Python 3 with tkinter (no pip installs)
- Azure CLI, logged in with `az login`

## Usage

**Windows:** rename the file to `access_review_checker.pyw` and double-click it.

**Mac:** `python3 access_review_checker.py`

1. Choose the access file (CSV or text)
2. Check against Azure
3. Save the report

The file should look like this:

```
DisplayName        : Your Name
RoleDefinitionName : Reader
Scope              : /subscriptions/00000000-0000-0000-0000-000000000000
```

## Changelog

See [Releases](../../releases).

## Notes

Not checked:

- Subscriptions that are not in the file (their names are listed)
- PIM roles that are eligible but not activated

## Author

Darren1402
