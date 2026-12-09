# Azure NSG Access Checker

![Python](https://img.shields.io/badge/Python-3776AB?style=flat&logo=python&logoColor=white)
![Azure CLI](https://img.shields.io/badge/Azure%20CLI-0078D4?style=flat&logo=microsoftazure&logoColor=white)

## Overview
Checks whether **you** can change NSG rules: your effective access (edit and delete rules) and any resource locks on the subscription, resource group or NSG. Read-only, nothing in Azure is changed.

Type what you want to check, one per line. Each line is detected automatically:

| You type | It checks |
|---|---|
| IP, e.g. `10.1.2.5` | Every NSG with a rule whose source or destination includes that IP (e.g. a rule with `10.1.0.0/16`) |
| CIDR, e.g. `10.1.0.0/16` | Every NSG with a rule that overlaps that range |
| NSG name | That NSG (flags it if the same name exists in more than one RG) |
| Resource group name | Every NSG in that resource group |

Optionally limit the search to one **Subscription** (name or ID). You can also pick NSG IP Removal reports, the same as nsg-rg-lookup. Typed input and reports can be used together, and an NSG found more than one way is shown once with every match listed in **Matched by / report**.

## Download
Get the latest version from [Releases](https://github.com/Darren1402/public-tools/releases?q=nsg-access-checker&expanded=true):
- Desktop window (Windows, macOS, Linux): `nsg_access_checker_gui.py`

## Works with NSG IP Removal
1. Run **NSG IP Removal** per VNet and rename each `ip_removal_report.csv`.
2. In **NSG Access Checker**, pick the reports (and / or type extra IPs, NSGs or RGs), click **Check**.
3. **Copy unlock list** for whoever can lift the locks. **Copy access gaps** if **Access OK?** shows No.
4. Once locks are lifted and access is in place, run `terraform plan` / `apply`, then ask for the locks to be put back.

For report rows it uses the status column: deleted rules need delete access, updated rules need edit access. Typed input is checked for both, and a `CanNotDelete` lock counts as blocking.

## Notes
- IP matching ignores `*`, service tags (`VirtualNetwork`, `Internet`, ...) and `0.0.0.0/0`, otherwise every NSG would match.
- IP search reads the rules of every NSG you can see, so it is slower than a name search. Set **Subscription** to speed it up.
- It only sees subscriptions your `az login` account has Reader on. An NSG in a subscription you cannot read shows as not found.

## Requirements
- Python 3 with tkinter (no pip installs)
- Azure CLI, logged in (`az login`)
- Reader access on the subscriptions to search

## Changelog
### v1.0.0
- First release. Typed input (IP, CIDR, NSG name, resource group) with auto-detect, optional subscription filter, NSG IP Removal reports supported
- Same lock and effective-access checks as nsg-rg-lookup v1.2.0
- Fix: Azure errors now show in a popup instead of failing silently
