# Access Review Checker

![Python 3](https://img.shields.io/badge/python-3-blue)

## Overview

Compares a monthly Azure access file with the access your own login has in Azure right now.

It can also generate your own access file from Azure in the same format.

Read-only. It does not change anything in Azure.

## Download

Get the latest version from [Releases](../../releases).

## Use Case

You receive a file every month listing your Azure access and have to acknowledge it. This script tells you whether the file is right before you do.

## Features

| Feature | Description |
|---|---|
| Compare | Checks every role and scope in the file against Azure |
| Generate | Creates your access file from Azure, across every subscription your login can read |
| Direct or group | Shows whether you have the access directly or through a group |
| Copy | Double-click a cell, right-click for more, or select rows and press Ctrl+C (Cmd+C on Mac) |
| Save check result | Saves the full comparison as a CSV that opens in Excel |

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

To check a file:

1. Choose the access file (CSV or text)
2. Check against Azure
3. Save check result

To generate your own access file, click **Generate my access file**. If a file is already chosen, it is checked at the same time. Click **Export access file** to save it again later.

The file should look like this:

```
DisplayName        : Your Name
RoleDefinitionName : Reader
Scope              : /subscriptions/00000000-0000-0000-0000-000000000000
```

## Changelog

See [Releases](../../releases).

## Notes

A generated file always matches Azure at the time it was made. Do not use it in place of the file you are asked to acknowledge.

Not checked:

- Subscriptions that are not in the file (their names are listed)
- Subscriptions in another tenant
- PIM roles that are eligible but not activated

## Author

Darren1402
