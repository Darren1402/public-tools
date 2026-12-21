# Access Review Checker

![Python 3](https://img.shields.io/badge/python-3-blue)

Compares a monthly Azure access file with the access your own login has in Azure right now, so you can check it before you acknowledge it.

Read-only. It does not change anything in Azure.

## Requirements

- Python 3 with tkinter (no pip installs)
- Azure CLI, logged in with `az login`

## How to run

**Windows:** rename the file to `access_review_checker.pyw` and double-click it.

**Mac:** `python3 access_review_checker.py`

Then:

1. Choose the access file (CSV or text)
2. Check against Azure
3. Save the report (CSV, opens in Excel)

## File format

```
DisplayName        : Your Name
RoleDefinitionName : Reader
Scope              : /subscriptions/00000000-0000-0000-0000-000000000000
```

## Results

| Status | Meaning |
|---|---|
| OK | In the file and in Azure |
| NOT IN AZURE | In the file, but Azure does not show it |
| NOT IN FILE | You have it in Azure, but the file does not list it |

The "How you have it" column shows whether access is direct or through a group.

## Not checked

- Subscriptions that are not in the file (their names are listed)
- PIM roles that are eligible but not activated

## Changelog

### v0.1.0
- First version. Not yet tested against a live Azure environment.
