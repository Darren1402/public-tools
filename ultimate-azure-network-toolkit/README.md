# Ultimate Azure Network Toolkit

![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey)
![Read-only](https://img.shields.io/badge/Azure-read--only-green)

One desktop window for day-to-day Azure network operations. Four tools, one tab each, sharing a single Azure login and a single data load, so switching between them is instant.

| Tab | What it answers |
|---|---|
| **1. NSG Lookup** | Which Subscription, Resource Group, VNet, Subnet and NSG does this IP belong to? |
| **2. Multihop Checker** | Can source A reach destination B on this port? Shows every NSG on the path as ALLOW or DENY. |
| **3. Access Checker** | Can I change rules on these NSGs? Shows your access (edit / delete rules) and any resource locks. |
| **4. VNet Peering** | Is this hub peered with these VNets on both sides, and are the link settings correct? |

Replaces the standalone scripts `nsg_lookup_gui.py`, `nsg_check_multihop_gui.py`, `nsg_access_checker_gui.py` and `vnet_peering_checker_gui.py`.

---

## Requirements

- Python 3.8 or later, with tkinter (included in the python.org installer for Windows and macOS)
- Azure CLI, logged in (`az login`)
- **Reader** access on the subscriptions you want to see
- Standard library only. No `pip install` needed.

## Run it

**macOS / Linux**

```
python3 ultimate_azure_network_toolkit.py
```

**Windows**

Rename the file to `ultimate_azure_network_toolkit.pyw` and double-click it. The `.pyw` extension opens the window with no console behind it.

On startup the toolkit checks your Azure login and loads subscriptions, VNets, subnets, peerings, Load Balancer frontends and ASGs in one go. The header shows who you are signed in as and what was loaded. Click **Refresh data** to re-pull it.

---

## The tools

### 1. NSG Lookup

Type or paste one or more IPs and click **Look up all**.

- Pasting a list (new lines, commas or spaces) splits it into one IP per row.
- Subnets with several address prefixes are all checked. If ranges overlap, the most specific subnet wins.
- Red rows: IP not found or invalid. Amber rows: subnet has no NSG attached.
- Filter box narrows the results as you type.

No Azure calls per lookup. It uses the shared data, so results are instant.

### 2. Multihop Checker

Enter source IP, destination IP, port(s) and protocol, then click **Trace**. Several checks can run in one batch.

- Ports: one port (`443`), a range (`8000-8100`), a list (`80,443,8000-8100`) or `*` for any.
- Follows route tables (UDRs) and VNet peering hop by hop, and checks the NSG at each hop.
- Handles ASGs, service tags (`VirtualNetwork`, `Internet`) and Load Balancer frontends (Floating IP on or off).
- When the answer differs inside a range, the result is split, for example `8000-8049 ALLOW, 8050-8100 DENY`.
- Each check gets its own tab with hop cards. The **All checks** tab gives a one-line summary per check.
- For a DENY, the summary tells you which NSG needs an Allow rule.

NSG rules and route tables are read fresh from Azure on every trace, so results never use stale rules.

**Limits**

- Cannot see inside a firewall's own policy (for example Panorama). Only the NSG at each Azure-visible hop is checked.
- A hop only appears if an Azure route table points to it.
- Inbound NAT rules on Load Balancers are not checked.

### 3. Access Checker

Checks whether you can change NSG rules: your effective permissions and any resource locks on the subscription, resource group or NSG.

**Check box**, one per line, each detected automatically:

- an IP or CIDR (`10.1.2.5`, `10.1.0.0/16`): every NSG with a rule that references it
- an NSG name: that NSG
- a resource group name: every NSG in it

**NSG list file** (optional): pick one or more CSV / Excel files with an `nsg` column, such as an NSG IP Removal report. With a report, its `status` column decides the access needed (deleted rules need delete, edited rules need edit). Typed input and files can be used together.

**Subscription** (optional): limit the search to one subscription.

Colours: red = a lock or missing access blocks the change, amber = check, green = good to go.

- **Copy unlock list**: resource groups whose locks need lifting, ready to send.
- **Copy access gaps**: NSGs where you are missing access, ready to send as an access request.

This tab calls Azure each time you click **Check** (locks and permissions are not part of the shared data). Your last input is saved and restored next time.

### 4. VNet Peering

Pick the hub VNet (dropdown, or type it) and list the target VNets. Leave targets empty to check every VNet.

For each target it checks both sides of the peering:

| Column | Meaning |
|---|---|
| Hub -> VNet / VNet -> Hub | Peering state on each side (`Connected`, `Initiated`, `Disconnected`, `MISSING`) |
| Result | `OK`, `NOT CONNECTED`, `ONE-SIDED`, `NOT PEERED` or `NOT FOUND` |
| Address overlap | Hub and target address spaces that overlap |
| Access / Fwd traffic / GW transit / Remote GW | Link settings, shown as `hub / vnet` |
| Issues | Settings that block traffic or are invalid, even when both sides are `Connected` |

Issues flagged:

- Allow access OFF on either side (traffic blocked)
- Both sides set to use a remote gateway (invalid)
- One side uses a remote gateway but the other side has gateway transit OFF

Rows with an issue are shown in orange.

---

## Shared features

- **Copy**: double-click a cell to copy it, right-click for more options, `Ctrl+C` / `Cmd+C` copies selected rows.
- **Export CSV** on every tab.
- **Keyboard**: `Ctrl+1` to `Ctrl+4` (`Cmd` on macOS) switches tabs, `Ctrl+F` / `Cmd+F` jumps to the filter, `F11` toggles full screen.
- Works in light and dark mode.

## Read-only

Nothing in Azure is created, changed or deleted. The toolkit only uses:

- `az account show`
- Azure Resource Graph queries (via `az rest`)
- `az network nsg show`, `az network route-table show`, `az resource show`
- `az lock list`
- the Azure permissions API (read)

## Files

| File | Purpose |
|---|---|
| `ultimate_azure_network_toolkit.py` | The toolkit. Rename to `.pyw` on Windows for double-click. |
| `~/.ultimate_azure_network_toolkit.json` | Saved Access Checker input, subscription and file list. Created automatically. |

---

## Changelog

### v1.0.0
- First stable release. All four tools tested and in use.

### v0.5.1
- VNet Peering updated to match `vnet_peering_checker_gui.py` v1.1.0: new Access, GW transit, Remote GW and Issues columns, issue rows in orange, right-click Cut / Copy / Paste on the input boxes.
- VNet Peering: horizontal scrollbar on the results table.
- VNet Peering: Access column treats a missing setting as ON, matching Azure's default and the Issues check.

### v0.5.0
- Multihop Checker added (from `nsg_check_multihop_gui.py` v4.2.1).
- Peerings for the trace come from the shared data, so fewer Azure calls per trace.

### v0.4.1
- Access Checker: "Reports" renamed to "NSG list file", with a description of what it accepts.

### v0.4.0
- Access Checker added (from `nsg_access_checker_gui.py` v1.0.0).
- Settings moved to `~/.ultimate_azure_network_toolkit.json`. Old settings are carried over on first run.
- Subscription box is a dropdown of your subscriptions.

### v0.3.0
- VNet Peering added (from `vnet_peering_checker_gui.py` v1.0.0).
- Hub VNet is a dropdown of your VNets.
- Results re-check automatically after **Refresh data**.

### v0.2.0
- NSG Lookup added (from `nsg_lookup_gui.py` v2.1.0).

### v0.1.0
- Window with four tabs, shared Azure login and data load.
- All Resource Graph queries go through `az rest`, so the `resource-graph` CLI extension is no longer needed.
- Subnets with several address prefixes (`addressPrefixes`) are now included.
