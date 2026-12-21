#!/usr/bin/env python3
"""
NSG Access Checker (GUI) v1.0.0

Checks whether you can change NSG rules: your access (effective permissions) and any
resource locks, on the subscription, the resource group or the NSG itself.

Type what you want to check, one per line, and the script works out what each line is:
  - an IP or CIDR (10.1.2.5, 10.1.0.0/16): every NSG with a rule that references it
  - an NSG name: that NSG
  - a resource group name: every NSG in that resource group
Optionally limit the search to one subscription (name or ID).

You can also pick NSG IP Removal reports (or any CSV / Excel with an NSG column), like
nsg-rg-lookup. Typed input and reports can be used together.

Read-only: it only runs `az graph query`, `az lock list`, `az account show` and a read of
the permissions API. Nothing in Azure is changed.

Run:  python3 nsg_access_checker_gui.py   (Windows: python nsg_access_checker_gui.py)
Needs: Python 3 with tkinter, Azure CLI logged in (az login), Reader access.
Standard library only.
"""
import csv
import fnmatch
import io
import ipaddress
import json
import os
import posixpath
import shutil
import subprocess
import sys
import threading
import xml.etree.ElementTree as ET
import zipfile

VERSION = "1.0.0"
DOCS = os.path.join(os.path.expanduser("~"), "Documents")
SETTINGS = os.path.join(os.path.expanduser("~"), ".nsg_access_checker.json")
NSG_COLUMNS = ("nsg", "networksecuritygroupname", "networksecuritygroup", "nsg_name", "nsgname")
BATCH = 40           # NSG names per Resource Graph query, keeps the command line short on Windows
PAGE = 1000
RULE_PAGE = 200     # NSGs per page when reading full rule sets (bigger rows)


# ---------- reading the input file ----------
NS = {
    "m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
    "r": "http://schemas.openxmlformats.org/officeDocument/2006/relationships",
    "rel": "http://schemas.openxmlformats.org/package/2006/relationships",
}


def col_index(ref):
    n = 0
    for ch in ref:
        if not ch.isalpha():
            break
        n = n * 26 + (ord(ch.upper()) - 64)
    return n - 1


def read_xlsx_rows(path):
    """Read the active sheet of an .xlsx with built-in Python only."""
    with zipfile.ZipFile(path) as z:
        shared = []
        if "xl/sharedStrings.xml" in z.namelist():
            for si in ET.fromstring(z.read("xl/sharedStrings.xml")).findall("m:si", NS):
                shared.append("".join(t.text or "" for t in si.iter(f"{{{NS['m']}}}t")))
        wb = ET.fromstring(z.read("xl/workbook.xml"))
        sheets = wb.findall("m:sheets/m:sheet", NS)
        active = 0
        view = wb.find("m:bookViews/m:workbookView", NS)
        if view is not None and view.get("activeTab"):
            active = int(view.get("activeTab"))
        rid = sheets[active].get(f"{{{NS['r']}}}id")
        rels = ET.fromstring(z.read("xl/_rels/workbook.xml.rels"))
        target = next(r.get("Target") for r in rels.findall("rel:Relationship", NS) if r.get("Id") == rid)
        sheet_path = target.lstrip("/") if target.startswith("/") else posixpath.normpath(posixpath.join("xl", target))
        rows = []
        for row in ET.fromstring(z.read(sheet_path)).iter(f"{{{NS['m']}}}row"):
            values = {}
            for c in row.findall("m:c", NS):
                t, v = c.get("t"), c.find("m:v", NS)
                if t == "s" and v is not None:
                    val = shared[int(v.text)]
                elif t == "inlineStr":
                    val = "".join(x.text or "" for x in c.iter(f"{{{NS['m']}}}t"))
                else:
                    val = v.text if v is not None else None
                values[col_index(c.get("r", "A"))] = val
            rows.append([values.get(i) for i in range(max(values) + 1)] if values else [])
        return rows


def read_csv_rows(path):
    with open(path, "rb") as f:
        raw = f.read()
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw.decode("cp1252")
    return list(csv.reader(io.StringIO(text, newline="")))


def read_nsgs(path):
    """
    Returns an ordered dict-like list of NSGs with counts from the input file:
      [{"nsg": name, "deleted": n, "updated": n, "not_found": n, "rows": n}, ...]
    Works with the NSG IP Removal report (nsg + status columns) or any file with an NSG column.
    """
    rows = read_xlsx_rows(path) if path.lower().endswith((".xlsx", ".xlsm")) else read_csv_rows(path)
    header_idx, header = None, []
    for i, row in enumerate(rows[:20]):
        h = [str(c).strip().lower().replace(" ", "") if c is not None else "" for c in row]
        if any(name in h for name in NSG_COLUMNS):
            header_idx, header = i, h
            break
    if header_idx is None:
        raise ValueError("No NSG column found. The file needs a column called 'nsg' or 'NetworkSecurityGroupName'.")
    nsg_col = next(header.index(n) for n in NSG_COLUMNS if n in header)
    status_col = header.index("status") if "status" in header else None

    out, index = [], {}
    for row in rows[header_idx + 1:]:
        name = str(row[nsg_col]).strip() if nsg_col < len(row) and row[nsg_col] else ""
        if not name:
            continue
        key = name.lower()
        if key not in index:
            index[key] = {"nsg": name, "deleted": 0, "updated": 0, "not_found": 0, "rows": 0}
            out.append(index[key])
        item = index[key]
        item["rows"] += 1
        status = str(row[status_col]).upper() if status_col is not None and status_col < len(row) and row[status_col] else ""
        if status.startswith("RULE_DELETED"):
            item["deleted"] += 1
        elif status.startswith(("REMOVED", "PARTIAL")):
            item["updated"] += 1
        elif status.startswith("RULE_NOT_FOUND"):
            item["not_found"] += 1
    return out


def read_many(paths):
    """Merge several reports. Each NSG appears once, with counts summed and the reports it came from."""
    merged, index, problems = [], {}, []
    for path in paths:
        try:
            items = read_nsgs(path)
        except Exception as e:
            problems.append(f"{os.path.basename(path)}: {e}")
            continue
        for it in items:
            key = it["nsg"].lower()
            if key not in index:
                index[key] = {**it, "sources": []}
                merged.append(index[key])
            else:
                for k in ("deleted", "updated", "not_found", "rows"):
                    index[key][k] += it[k]
            name = os.path.basename(path)
            if name not in index[key]["sources"]:
                index[key]["sources"].append(name)
    return merged, problems


# ---------- Azure CLI ----------
class AzError(Exception):
    pass


def az_exe():
    """Windows resolves the Azure CLI as az.cmd, macOS/Linux as az."""
    for name in (("az.cmd", "az") if sys.platform.startswith("win") else ("az",)):
        path = shutil.which(name)
        if path:
            return path
    raise AzError("Azure CLI (az) not found. Install it and run 'az login' first.")


def az(args):
    cmd = [az_exe()] + args + ["--output", "json", "--only-show-errors"]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except OSError as e:
        raise AzError(f"Could not run the Azure CLI: {e}")
    if p.returncode != 0:
        err = (p.stderr or p.stdout or "").strip()
        if "az login" in err or "AADSTS" in err or "expired" in err.lower():
            raise AzError("Not logged in to Azure (or the login expired). Run 'az login' and try again.\n\n" + err[:600])
        raise AzError(err[:800] or f"az exited with code {p.returncode}")
    try:
        return json.loads(p.stdout) if p.stdout.strip() else None
    except json.JSONDecodeError:
        raise AzError("Unexpected output from the Azure CLI:\n" + p.stdout[:500])


def kql_list(names):
    return ", ".join("'" + n.replace("'", "''") + "'" for n in names)


def graph_query(query, page=PAGE):
    """Run a Resource Graph query and page past the 1,000-row limit."""
    rows, skip = [], None
    while True:
        args = ["graph", "query", "-q", query, "--first", str(page)]
        if skip:
            args += ["--skip-token", skip]
        res = az(args) or {}
        rows += res.get("data", [])
        skip = res.get("skip_token") or res.get("skipToken")
        if not skip:
            return rows


SUBS_JOIN = ("| join kind=leftouter (resourcecontainers "
             "| where type =~ 'microsoft.resources/subscriptions' "
             "| project subscriptionId, subscription=name) on subscriptionId ")


def sub_filter(sub):
    """KQL clause limiting results to one subscription, matched by name or ID. Empty = all."""
    sub = (sub or "").strip()
    if not sub:
        return ""
    v = "'" + sub.replace("'", "''") + "'"
    return f"| where subscriptionId =~ {v} or subscription =~ {v} "


def find_nsgs(names, progress=lambda msg: None, sub=""):
    """name(lower) -> list of {name, resourceGroup, subscriptionId, subscription, location, id}"""
    found = {}
    for i in range(0, len(names), BATCH):
        chunk = names[i:i + BATCH]
        progress(f"Looking up NSGs {i + 1}-{i + len(chunk)} of {len(names)} in Resource Graph...")
        q = ("resources "
             "| where type =~ 'microsoft.network/networksecuritygroups' "
             f"| where name in~ ({kql_list(chunk)}) "
             "| join kind=leftouter (resourcecontainers "
             "| where type =~ 'microsoft.resources/subscriptions' "
             "| project subscriptionId, subscription=name) on subscriptionId "
             + sub_filter(sub) +
             "| project name, resourceGroup, subscriptionId, subscription, location, id")
        for r in graph_query(q):
            found.setdefault(r["name"].lower(), []).append(r)
    return found


# ---------- typed input: IP / CIDR, NSG name, resource group name ----------
def parse_inputs(text):
    """Split the input box into IP networks and names. Commas, semicolons and spaces also separate."""
    ips, names, seen = [], [], set()
    for tok in text.replace(",", "\n").replace(";", "\n").split():
        tok = tok.strip().strip("'\"")
        if not tok or tok.lower() in seen:
            continue
        seen.add(tok.lower())
        try:
            ips.append((tok, ipaddress.ip_network(tok, strict=False)))
        except ValueError:
            names.append(tok)
    return ips, names


def find_by_names(names, progress=lambda msg: None, sub=""):
    """Each name is checked as an NSG name and as a resource group name.
    Returns (list of (graph row, how it matched)), set of names that matched nothing."""
    hits, matched = [], set()
    for i in range(0, len(names), BATCH):
        chunk = names[i:i + BATCH]
        progress(f"Looking up names {i + 1}-{i + len(chunk)} of {len(names)} (NSG or resource group)...")
        lst = kql_list(chunk)
        q = ("resources "
             "| where type =~ 'microsoft.network/networksecuritygroups' "
             f"| where name in~ ({lst}) or resourceGroup in~ ({lst}) "
             + SUBS_JOIN + sub_filter(sub) +
             "| project name, resourceGroup, subscriptionId, subscription, location, id")
        low = {n.lower(): n for n in chunk}
        for r in graph_query(q):
            if r["name"].lower() in low:
                n = low[r["name"].lower()]
                matched.add(n.lower())
                hits.append((r, f"NSG name: {n}", n))
            if r["resourceGroup"].lower() in low:
                n = low[r["resourceGroup"].lower()]
                matched.add(n.lower())
                hits.append((r, f"Resource group: {n}", None))
    return hits, {n for n in names if n.lower() not in matched}


def rule_prefixes(rule):
    """(field, prefix) for every source / destination prefix written in a rule."""
    p = rule.get("properties") or {}
    out = []
    for side, one, many in (("src", "sourceAddressPrefix", "sourceAddressPrefixes"),
                            ("dst", "destinationAddressPrefix", "destinationAddressPrefixes")):
        vals = list(p.get(many) or [])
        if p.get(one):
            vals.append(p[one])
        out += [(side, v) for v in vals]
    return out


def prefix_net(text):
    """IP network for a rule prefix, or None for *, service tags, and 'any' (0.0.0.0/0)."""
    try:
        net = ipaddress.ip_network(str(text).strip(), strict=False)
    except ValueError:
        return None
    return None if net.prefixlen == 0 else net


def find_by_ips(ips, progress=lambda msg: None, sub=""):
    """NSGs with a rule whose source or destination overlaps one of the IPs / CIDRs.
    Matches both ways: 10.1.2.5 matches a rule with 10.1.0.0/16, and 10.1.0.0/16 matches a rule with 10.1.2.5.
    *, service tags and 0.0.0.0/0 are ignored, or every NSG would match.
    Returns (list of (graph row, how it matched)), set of inputs that matched nothing."""
    progress("Reading NSG rules from Resource Graph (IP search reads every NSG you can see)...")
    q = ("resources "
         "| where type =~ 'microsoft.network/networksecuritygroups' "
         + SUBS_JOIN + sub_filter(sub) +
         "| project name, resourceGroup, subscriptionId, subscription, location, id, "
         "rules=properties.securityRules")
    rows = graph_query(q, page=RULE_PAGE)
    progress(f"Matching {len(ips)} IP(s) against the rules of {len(rows)} NSG(s)...")
    hits, matched = [], set()
    for r in rows:
        per_input = {}
        for rule in r.get("rules") or []:
            for side, pre in rule_prefixes(rule):
                net = prefix_net(pre)
                if net is None:
                    continue
                for text, want in ips:
                    if want.version == net.version and want.overlaps(net):
                        per_input.setdefault(text, []).append(f"{rule.get('name', '?')} ({side} {pre})")
        for text, rules in per_input.items():
            matched.add(text)
            shown = ", ".join(rules[:3]) + (f" +{len(rules) - 3} more" if len(rules) > 3 else "")
            r2 = {k: v for k, v in r.items() if k != "rules"}
            hits.append((r2, f"IP {text} in rule {shown}", None))
    return hits, {t for t, _ in ips if t not in matched}


def lock_scope(lock_id):
    """The resource a lock sits on: everything before /providers/Microsoft.Authorization/locks/."""
    low = lock_id.lower()
    cut = low.rfind("/providers/microsoft.authorization/locks/")
    return lock_id[:cut] if cut >= 0 else lock_id


def get_locks(subscription_ids, progress=lambda msg: None):
    """subscriptionId -> (list of locks, error or None). One az call per subscription."""
    out = {}
    for n, sub in enumerate(subscription_ids, 1):
        progress(f"Reading locks for subscription {n} of {len(subscription_ids)}...")
        try:
            out[sub] = (az(["lock", "list", "--subscription", sub]) or [], None)
        except AzError as e:
            out[sub] = ([], str(e).splitlines()[0][:200])
    return out


def locks_for(nsg, sub_locks):
    """Locks that apply to this NSG: on its subscription, its resource group, or the NSG itself."""
    sub_scope = f"/subscriptions/{nsg['subscriptionId']}".lower()
    rg_scope = f"{sub_scope}/resourcegroups/{nsg['resourceGroup']}".lower()
    nsg_scope = nsg["id"].lower()
    hits = []
    for lk in sub_locks:
        scope = lock_scope(lk.get("id", "")).lower().rstrip("/")
        if scope == sub_scope:
            where = "Subscription"
        elif scope == rg_scope:
            where = "Resource group"
        elif scope == nsg_scope:
            where = "NSG"
        else:
            continue
        hits.append({"name": lk.get("name", ""), "level": lk.get("level", ""), "where": where,
                     "notes": lk.get("notes") or ""})
    return hits


# ---------- your access ----------
ACTIONS = {
    "write": "Microsoft.Network/networkSecurityGroups/securityRules/write",    # edit a rule (remove IPs)
    "delete": "Microsoft.Network/networkSecurityGroups/securityRules/delete",  # delete a rule
}
NEED_TEXT = {"write": "edit rules", "delete": "delete rules"}


def whoami():
    try:
        acc = az(["account", "show"]) or {}
        return (acc.get("user") or {}).get("name", "")
    except AzError:
        return ""


def get_permissions(resource_id):
    """Azure's effective-permissions check for the signed-in user on one resource.
    Includes roles from groups, custom roles, and roles inherited from subscription / resource group."""
    url = (f"https://management.azure.com{resource_id}"
           "/providers/Microsoft.Authorization/permissions?api-version=2022-04-01")
    return (az(["rest", "--method", "get", "--url", url]) or {}).get("value", [])


def _match(pattern, action):
    return fnmatch.fnmatchcase(action.lower(), pattern.lower())


def allowed(perms, action):
    """True if any role grants the action and that same role does not exclude it."""
    for p in perms:
        if any(_match(a, action) for a in p.get("actions", [])) and \
                not any(_match(n, action) for n in p.get("notActions", [])):
            return True
    return False


def check_access(resource_ids, progress=lambda msg: None):
    """resource id -> ({"write": bool, "delete": bool} or None, error or None)"""
    out = {}
    for n, rid in enumerate(resource_ids, 1):
        progress(f"Checking your access on NSG {n} of {len(resource_ids)}...")
        try:
            perms = get_permissions(rid)
            out[rid] = ({k: allowed(perms, a) for k, a in ACTIONS.items()}, None)
        except AzError as e:
            out[rid] = (None, str(e).splitlines()[0][:200])
    return out


def needs(r):
    """What this NSG's changes need: delete for deleted rules, write for updated rules.
    A plain NSG list (no status column) is checked for both."""
    need = set()
    if r.get("deleted"):
        need.add("delete")
    if r.get("updated"):
        need.add("write")
    if not need and not r.get("not_found"):
        need = {"write", "delete"}
    return need


def access_ok(r):
    """True / False, or None when access could not be checked (or NSG not found)."""
    if r.get("access") is None:
        return None
    return all(r["access"][n] for n in needs(r))


def describe_access(r):
    if r.get("access_error"):
        return f"Could not check: {r['access_error']}"
    a = r.get("access")
    if a is None:
        return ""
    if a["write"] and a["delete"]:
        return "Edit + delete rules"
    if a["write"]:
        return "Edit rules only"
    if a["delete"]:
        return "Delete rules only"
    return "No change access"


def missing_text(r):
    a = r.get("access") or {}
    return ", ".join(NEED_TEXT[n] for n in sorted(needs(r)) if not a.get(n))


def access_summary(results, user=""):
    """Text to request access: each NSG where the signed-in user is missing what the change needs."""
    groups = {}
    for r in results:
        if access_ok(r) is False:
            groups.setdefault((r["subscription"], r["resourceGroup"]), []).append(r)
    if not groups:
        return "You have the access needed for every NSG that was found."
    who = f" ({user})" if user else ""
    lines = [f"Access needed for the NSG rule changes{who}.",
             "Network Contributor on these resource groups (or the NSGs) would cover it:", ""]
    for (sub, rg), rows in sorted(groups.items()):
        lines.append(f"Subscription:   {sub}")
        lines.append(f"Resource group: {rg}")
        for r in sorted(rows, key=lambda x: x["nsg"].lower()):
            lines.append(f"  NSG: {r['nsg']}  (missing: {missing_text(r)})")
        lines.append("")
    return "\n".join(lines).rstrip()


def empty_item(label, source):
    return {"nsg": label, "deleted": 0, "updated": 0, "not_found": 0, "rows": 0, "sources": [source]}


def lookup(nsg_items, progress=lambda msg: None, typed="", sub=""):
    """Full lookup for report items and / or typed input.
    Returns result rows (dicts), one per NSG found (or one NOT_FOUND row per input that matched nothing)."""
    pairs = []          # (item, [graph rows])
    if nsg_items:
        found = find_nsgs([i["nsg"] for i in nsg_items], progress, sub)
        pairs += [(item, found.get(item["nsg"].lower(), [])) for item in nsg_items]

    ips, names = parse_inputs(typed)
    hits, missing = [], []
    if names:
        h, miss = find_by_names(names, progress, sub)
        hits += h
        missing += sorted(miss, key=str.lower)
    if ips:
        h, miss = find_by_ips(ips, progress, sub)
        hits += h
        missing += [t for t, _ in ips if t in miss]
    # an NSG name typed once but found in several RGs gets the duplicate warning
    by_name = {}
    for r, how, typed_name in hits:
        if typed_name:
            by_name.setdefault(typed_name.lower(), set()).add(r["id"])
    for r, how, typed_name in hits:
        item = empty_item(r["name"], how)
        item["typed"] = True
        n = len(by_name.get((typed_name or "").lower(), ()))
        if n > 1:
            item["dup_note"] = f"name typed matches {n} NSGs"
        pairs.append((item, [r]))
    for m in missing:
        kind = "IP / CIDR in no NSG rule" if any(m == t for t, _ in ips) else "No NSG or resource group with this name"
        item = empty_item(m, kind)
        item["typed"] = True
        pairs.append((item, []))

    subs = sorted({r["subscriptionId"] for _, rs in pairs for r in rs})
    locks = get_locks(subs, progress)
    ids = sorted({r["id"] for _, rs in pairs for r in rs})
    access = check_access(ids, progress)

    results = []
    for item, matches in pairs:
        if not matches:
            results.append({**item, "status": "NOT_FOUND", "subscription": "", "subscriptionId": "",
                            "resourceGroup": "", "locks": [], "lock_error": None,
                            "access": None, "access_error": None})
            continue
        dup_note = item.get("dup_note", "")
        if len(matches) > 1:
            n_subs = len({m["subscriptionId"] for m in matches})
            dup_note = (f"same name in {len(matches)} RGs" if n_subs == 1 else
                        f"same name in {len(matches)} RGs, {n_subs} subscriptions")
        for m in matches:
            sub_locks, err = locks.get(m["subscriptionId"], ([], None))
            hits = locks_for(m, sub_locks)
            if err:
                status = "LOCKS_UNKNOWN"
            elif any(h["level"].lower() == "readonly" for h in hits):
                status = "READ_ONLY_LOCK"
            elif hits:
                status = "DELETE_LOCK"
            else:
                status = "NO_LOCK"
            results.append({**item, "status": status, "subscription": m.get("subscription") or m["subscriptionId"],
                            "subscriptionId": m["subscriptionId"], "resourceGroup": m["resourceGroup"],
                            "locks": hits, "lock_error": err, "multiple": bool(dup_note), "dup_note": dup_note, "id": m["id"],
                            "access": access.get(m["id"], (None, None))[0],
                            "access_error": access.get(m["id"], (None, None))[1]})
    return merge_results(results)


def merge_results(results):
    """One row per NSG: the same NSG found by a report, an IP and its RG name is shown once,
    with every way it matched listed."""
    out, index = [], {}
    for r in results:
        key = r.get("id")
        if not key:
            out.append(r)
            continue
        if key not in index:
            index[key] = {**r, "sources": list(r.get("sources", []))}
            out.append(index[key])
            continue
        g = index[key]
        for k in ("deleted", "updated", "not_found", "rows"):
            g[k] += r.get(k, 0)
        g["typed"] = g.get("typed") and r.get("typed")
        for s_ in r.get("sources", []):
            if s_ not in g["sources"]:
                g["sources"].append(s_)
        if r.get("dup_note") and not g.get("dup_note"):
            g["dup_note"], g["multiple"] = r["dup_note"], True
    return out


def blocks_change(r):
    """Does a lock stop the change this NSG needs? CanNotDelete blocks deleting rules; ReadOnly blocks everything."""
    if r["status"] == "READ_ONLY_LOCK":
        return True
    if r["status"] == "DELETE_LOCK":
        return r["deleted"] > 0 or (r["updated"] == 0 and r["not_found"] == 0)
    return False


def describe_locks(r):
    if r["lock_error"]:
        return f"Could not read locks: {r['lock_error']}"
    return "; ".join(f"{h['name']} ({h['level']}, on {h['where']})" for h in r["locks"])


def unlock_summary(results):
    """Text for the senior engineer: each resource group that needs a lock lifted."""
    groups = {}
    for r in results:
        if not r["subscriptionId"] or not blocks_change(r):
            continue
        key = (r["subscription"], r["resourceGroup"])
        g = groups.setdefault(key, {"nsgs": [], "locks": {}})
        g["nsgs"].append(r["nsg"])
        if r.get("multiple"):
            g.setdefault("dups", []).append(r["nsg"])
        g.setdefault("sources", set()).update(r.get("sources", []))
        for h in r["locks"]:
            g["locks"][(h["name"], h["level"], h["where"])] = 1
    if not groups:
        return "No resource locks block these changes."
    lines = ["Resource groups with locks that block the NSG rule changes:", ""]
    for (sub, rg), g in sorted(groups.items()):
        lines.append(f"Subscription:   {sub}")
        lines.append(f"Resource group: {rg}")
        for (name, level, where) in g["locks"]:
            lines.append(f"  Lock: {name} ({level}, on {where})")
        lines.append("  NSGs: " + ", ".join(sorted(set(g["nsgs"]))))
        for n in sorted(set(g.get("dups", []))):
            lines.append(f"  Check: {n} has the same name in another resource group. Confirm this is the right one")
        if g.get("sources"):
            lines.append("  From: " + ", ".join(sorted(g["sources"])))
        lines.append("")
    return "\n".join(lines).rstrip()


# ---------- GUI ----------
def open_path(path):
    if sys.platform.startswith("win"):
        os.startfile(path)  # noqa
    elif sys.platform == "darwin":
        subprocess.run(["open", path])
    else:
        subprocess.run(["xdg-open", path])


COLOUR_RANK = {"bad": 0, "warn": 1, "ok": 2}   # red, amber, green

STATUS_TEXT = {
    "READ_ONLY_LOCK": "Locked (read-only)",
    "DELETE_LOCK": "Locked (delete)",
    "NO_LOCK": "No lock",
    "NOT_FOUND": "NSG not found",
    "LOCKS_UNKNOWN": "Could not read locks",
}


def gui_main():
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox

    root = tk.Tk()
    root.title(f"NSG Access Checker v{VERSION}")
    root.geometry("1280x720")
    root.minsize(860, 480)

    try:
        with open(SETTINGS, encoding="utf-8") as f:
            saved = json.load(f)
    except Exception:
        saved = {}
    saved_files = saved.get("files") or ([saved["file"]] if saved.get("file") else [])
    state_files = [f for f in saved_files if os.path.isfile(f)]
    file_var = tk.StringVar()

    def show_files():
        fs = state_files
        if not fs:
            file_var.set("")
        elif len(fs) == 1:
            file_var.set(fs[0])
        else:
            file_var.set(f"{len(fs)} files: " + ", ".join(os.path.basename(f) for f in fs))
    show_files()
    status_var = tk.StringVar(value="Type IPs, NSG names or resource groups (one per line), and / or pick reports, then click Check.")
    sub_var = tk.StringVar(value=saved.get("subscription", ""))
    state = {"results": [], "busy": False}

    top = ttk.Frame(root, padding=12)
    top.pack(fill="x")
    top.columnconfigure(1, weight=1)

    def pick_file():
        start = os.path.dirname(state_files[0]) if state_files else DOCS
        ps = filedialog.askopenfilenames(title="Select one or more reports (Cmd/Ctrl+click to pick several)",
                                         initialdir=start if os.path.isdir(start) else None,
                                         filetypes=[("CSV or Excel", "*.csv *.xlsx"), ("All files", "*.*")])
        if ps:
            state_files[:] = [os.path.normpath(p) for p in root.tk.splitlist(ps)]
            show_files()

    def clear_files():
        state_files[:] = []
        show_files()

    ttk.Label(top, text="Check").grid(row=0, column=0, sticky="nw", pady=4)
    box = ttk.Frame(top)
    box.grid(row=0, column=1, columnspan=3, sticky="ew", padx=(8, 0))
    box.columnconfigure(0, weight=1)
    input_txt = tk.Text(box, height=5, wrap="none", undo=True)
    input_txt.grid(row=0, column=0, sticky="ew")
    in_sb = ttk.Scrollbar(box, orient="vertical", command=input_txt.yview)
    in_sb.grid(row=0, column=1, sticky="ns")
    input_txt.configure(yscrollcommand=in_sb.set)
    input_txt.insert("1.0", saved.get("typed", ""))
    ttk.Label(box, foreground="#666666",
              text="One per line: IP (10.1.2.5), CIDR (10.1.0.0/16), NSG name or resource group name. "
                   "Each line is detected automatically.").grid(row=1, column=0, sticky="w", pady=(2, 0))

    ttk.Label(top, text="Subscription").grid(row=1, column=0, sticky="w", pady=4)
    ttk.Entry(top, textvariable=sub_var).grid(row=1, column=1, sticky="ew", padx=8)
    ttk.Label(top, foreground="#666666", text="Optional, name or ID. Blank = all subscriptions you can see"
              ).grid(row=1, column=2, columnspan=2, sticky="w")

    ttk.Label(top, text="Reports").grid(row=2, column=0, sticky="w", pady=4)
    ttk.Entry(top, textvariable=file_var, state="readonly").grid(row=2, column=1, sticky="ew", padx=8)
    ttk.Button(top, text="Browse...", command=pick_file).grid(row=2, column=2)
    ttk.Button(top, text="Clear", command=clear_files).grid(row=2, column=3, padx=(6, 0))

    btns = ttk.Frame(top)
    btns.grid(row=3, column=0, columnspan=4, sticky="w", pady=(10, 0))
    run_btn = ttk.Button(btns, text="Check")
    run_btn.pack(side="left")
    unlock_btn = ttk.Button(btns, text="Copy unlock list", state="disabled")
    unlock_btn.pack(side="left", padx=8)
    access_btn = ttk.Button(btns, text="Copy access gaps", state="disabled")
    access_btn.pack(side="left", padx=(0, 8))
    copy_btn = ttk.Button(btns, text="Copy results", state="disabled")
    copy_btn.pack(side="left")
    export_btn = ttk.Button(btns, text="Export CSV", state="disabled")
    export_btn.pack(side="left", padx=8)
    copied_var = tk.StringVar(value="")
    ttk.Label(btns, textvariable=copied_var, foreground="#1a7f37").pack(side="left", padx=4)

    status_lbl = ttk.Label(root, textvariable=status_var, padding=(12, 4))
    status_lbl.pack(fill="x")
    mod = "Command" if sys.platform == "darwin" else "Control"
    copy_key = "Cmd+C" if sys.platform == "darwin" else "Ctrl+C"
    hint_lbl = ttk.Label(root, foreground="#666666", padding=(12, 0, 12, 4),
                         text=("Red = a lock or missing access blocks the change, amber = check, green = good to go.   "
                               "Click Resource group to group by colour.   "
                               f"Double-click to copy a cell, right-click for more, {copy_key} copies selected rows."))
    hint_lbl.pack(fill="x")

    def rewrap(event):  # wrap long status / hint text instead of cutting it off
        if event.widget is root:
            for lbl in (status_lbl, hint_lbl):
                lbl.configure(wraplength=max(300, event.width - 30))
    root.bind("<Configure>", rewrap, add="+")

    cols = ("nsg", "sub", "rg", "status", "locks", "deleted", "updated", "blocks", "access", "access_ok", "from")
    heads = ("NSG", "Subscription", "Resource group", "Lock status", "Locks", "Rules deleted", "Rules updated",
             "Lock blocks?", "Your access", "Access OK?", "Matched by / report")
    widths = (330, 200, 260, 140, 380, 95, 95, 100, 160, 100, 260)
    frame = ttk.Frame(root, padding=(12, 0, 12, 12))
    frame.pack(fill="both", expand=True)
    tree = ttk.Treeview(frame, columns=cols, show="headings", selectmode="extended")
    for c, h, w in zip(cols, heads, widths):
        tree.heading(c, text=h, command=lambda c=c: sort_by(c))
        tree.column(c, width=w, minwidth=40, anchor="w", stretch=False)  # no stretch: dragged widths stay put
    ysb = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
    xsb = ttk.Scrollbar(frame, orient="horizontal", command=tree.xview)
    tree.configure(yscrollcommand=ysb.set, xscrollcommand=xsb.set)
    tree.grid(row=0, column=0, sticky="nsew")
    ysb.grid(row=0, column=1, sticky="ns")
    xsb.grid(row=1, column=0, sticky="ew")
    frame.rowconfigure(0, weight=1)
    frame.columnconfigure(0, weight=1)
    tree.tag_configure("ok", foreground="#1a7f37")
    tree.tag_configure("warn", foreground="#9a6700")
    tree.tag_configure("bad", foreground="#cf222e")

    # ----- sorting: click a heading to sort, click again to reverse -----
    sort_state = {"col": None, "reverse": False}

    def sort_key(item, c):
        v = tree.set(item, c)
        tag = (tree.item(item, "tags") or ("ok",))[0]
        if c in ("deleted", "updated"):
            return (int(v or 0),)
        if c == "rg":                          # Resource group: red, amber, green, then A to Z
            return (COLOUR_RANK.get(tag, 9), v.lower(), tree.set(item, "nsg").lower())
        if c == "status":                      # Lock status: by colour, then text
            return (COLOUR_RANK.get(tag, 9), v.lower())
        return (v.lower(),)

    def sort_by(c):
        reverse = (not sort_state["reverse"]) if sort_state["col"] == c else False
        items = sorted(tree.get_children(""), key=lambda it: sort_key(it, c), reverse=reverse)
        for i, it in enumerate(items):
            tree.move(it, "", i)
        sort_state.update(col=c, reverse=reverse)
        for col, h in zip(cols, heads):
            tree.heading(col, text=h + ((" \u25bc" if reverse else " \u25b2") if col == c else ""))

    # ----- copy helpers (same behaviour as nsg-lookup) -----
    clear_job = {"id": None}

    def to_clipboard(text, what):
        root.clipboard_clear()
        root.clipboard_append(text)
        root.update()
        copied_var.set(f"Copied {what}")
        if clear_job["id"]:
            root.after_cancel(clear_job["id"])
        clear_job["id"] = root.after(2500, lambda: copied_var.set(""))

    def rows_tsv(items):
        lines = ["\t".join(heads)]
        lines += ["\t".join(str(v) for v in tree.item(it, "values")) for it in items]
        return "\n".join(lines)

    def cell_at(event):
        item, col = tree.identify_row(event.y), tree.identify_column(event.x)
        return (item, int(col[1:]) - 1) if item and col else (None, None)

    def copy_cell(item, idx):
        val = str(tree.item(item, "values")[idx])
        to_clipboard(val, f"{heads[idx]}: {val[:60]}" if val else f"{heads[idx]} (empty)")

    def copy_rows(items):
        if items:
            to_clipboard(rows_tsv(items), f"{len(items)} row(s)")

    def copy_column(idx):
        vals = [str(tree.item(it, "values")[idx]) for it in tree.get_children()]
        to_clipboard("\n".join(vals), f"{heads[idx]} column ({len(vals)} values)")

    def copy_all():
        items = tree.get_children()
        if items:
            to_clipboard(rows_tsv(items), f"all {len(items)} row(s)")

    def copy_unlock():
        to_clipboard(unlock_summary(state["results"]), "unlock list, ready to send")

    def copy_access():
        to_clipboard(access_summary(state["results"], state.get("user", "")), "access gaps, ready to send")

    def on_double(event):
        if tree.identify_region(event.x, event.y) != "cell":
            return
        item, idx = cell_at(event)
        if item is not None:
            copy_cell(item, idx)
        return "break"

    menu = tk.Menu(root, tearoff=0)

    def on_right(event):
        item, idx = cell_at(event)
        if item is None:
            return
        if item not in tree.selection():
            tree.selection_set(item)
        sel = tree.selection()
        menu.delete(0, "end")
        menu.add_command(label=f"Copy cell ({heads[idx]})", command=lambda: copy_cell(item, idx))
        menu.add_command(label=f"Copy {len(sel)} selected row{'s' if len(sel) > 1 else ''}", command=lambda: copy_rows(sel))
        menu.add_command(label=f"Copy {heads[idx]} column", command=lambda: copy_column(idx))
        menu.add_separator()
        menu.add_command(label="Copy all results", command=copy_all)
        menu.add_command(label="Copy unlock list", command=copy_unlock)
        menu.add_command(label="Copy access gaps", command=copy_access)
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    tree.bind("<Double-1>", on_double)
    tree.bind("<Button-3>", on_right)
    if sys.platform == "darwin":
        tree.bind("<Button-2>", on_right)
        tree.bind("<Control-Button-1>", on_right)
    tree.bind(f"<{mod}-c>", lambda e: copy_rows(tree.selection()))
    tree.bind(f"<{mod}-C>", lambda e: copy_rows(tree.selection()))
    tree.bind(f"<{mod}-a>", lambda e: (tree.selection_set(tree.get_children()), "break")[1])
    copy_btn.configure(command=copy_all)
    unlock_btn.configure(command=copy_unlock)
    access_btn.configure(command=copy_access)

    def export_csv():
        p = filedialog.asksaveasfilename(title="Export results", defaultextension=".csv",
                                         initialdir=DOCS if os.path.isdir(DOCS) else None,
                                         initialfile="nsg_access_check.csv", filetypes=[("CSV", "*.csv")])
        if not p:
            return
        with open(p, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f)
            w.writerow(heads)
            for it in tree.get_children():
                w.writerow(tree.item(it, "values"))
        copied_var.set(f"Exported to {os.path.basename(p)}")

    export_btn.configure(command=export_csv)

    # ----- run the lookup in the background so the window stays responsive -----
    def autofit():
        """Size each column to its longest value (capped), like nsg-lookup. Drag a divider to change it."""
        import tkinter.font as tkfont
        try:
            body = tkfont.nametofont(ttk.Style().lookup("Treeview", "font") or "TkDefaultFont")
        except tk.TclError:
            body = tkfont.nametofont("TkDefaultFont")
        head = tkfont.nametofont("TkHeadingFont")
        for i, c in enumerate(cols):
            width = head.measure(heads[i] + " \u25b2") + 24
            for it in tree.get_children():
                width = max(width, body.measure(str(tree.item(it, "values")[i])) + 24)
            tree.column(c, width=min(width, 520))

    def colour(r):
        if r["status"] in ("NOT_FOUND", "LOCKS_UNKNOWN") or r.get("multiple") or r.get("access_error"):
            return "warn"
        if blocks_change(r) or access_ok(r) is False:
            return "bad"
        if r["status"] in ("DELETE_LOCK", "READ_ONLY_LOCK"):
            return "warn"
        return "ok"

    def show(results):
        tree.delete(*tree.get_children())
        sort_state.update(col=None, reverse=False)
        for c, h in zip(cols, heads):
            tree.heading(c, text=h)
        for r in results:
            blocks = blocks_change(r)
            tag = colour(r)
            status = STATUS_TEXT[r["status"]] + (f" ({r['dup_note']})" if r.get("dup_note") else "")
            tree.insert("", "end", tags=(tag,), values=(
                r["nsg"], r["subscription"], r["resourceGroup"], status, describe_locks(r),
                "" if r.get("typed") else r["deleted"], "" if r.get("typed") else r["updated"],
                ("" if r["status"] == "NOT_FOUND" else "Yes" if blocks else "No"), describe_access(r),
                {True: "Yes", False: f"No, missing {missing_text(r)}", None: ""}[access_ok(r)],
                ", ".join(r.get("sources", []))))

        autofit()

        locked_rgs = {(r["subscription"], r["resourceGroup"]) for r in results if blocks_change(r)}
        nf = sum(1 for r in results if r["status"] == "NOT_FOUND")
        unk = sum(1 for r in results if r["status"] == "LOCKS_UNKNOWN")
        n_nsgs = len({r["id"] for r in results if r.get("id")})
        n_subs = len({r["subscriptionId"] for r in results if r.get("subscriptionId")})
        msg = (f"Done. {n_nsgs} NSG(s) in {n_subs} subscription(s) checked. "
               f"{len(locked_rgs)} resource group(s) have a lock that blocks the change.")
        if nf:
            msg += f"  {nf} input(s) matched nothing (amber rows)."
        if unk:
            msg += f"  Locks could not be read for {unk}."
        no_access = sum(1 for r in results if access_ok(r) is False)
        msg += f"  You are missing access on {no_access} NSG(s)." if no_access else "  You have the access needed."
        if state.get("user"):
            msg += f"  (Checked as {state['user']})"
        dups = len({r["nsg"].lower() for r in results if r.get("multiple")})
        if dups:
            msg += f"  {dups} duplicate NSG name(s), see amber rows."
        status_var.set(msg)
        for b in (copy_btn, export_btn, unlock_btn, access_btn):
            b.configure(state="normal" if results else "disabled")
        tree.focus_set()

    def finish(results=None, error=None):
        state["busy"] = False
        run_btn.configure(state="normal")
        if error:
            status_var.set("Failed.")
            messagebox.showerror("Lookup failed", error)
            return
        state["results"] = results
        show(results)

    def run():
        if state["busy"]:
            return
        typed = input_txt.get("1.0", "end").strip()
        sub = sub_var.get().strip()
        files = [f for f in state_files if os.path.isfile(f)]
        if not typed and not files:
            messagebox.showwarning("Nothing to check", "Type an IP, NSG name or resource group, or pick a report.")
            return
        items, problems = read_many(files) if files else ([], [])
        if problems:
            messagebox.showwarning("Some files were skipped", "\n".join(problems))
        if files and not items and not typed:
            messagebox.showwarning("No NSGs", "No NSG names found in the selected file(s).")
            return
        try:
            with open(SETTINGS, "w", encoding="utf-8") as f:
                json.dump({"files": files, "typed": typed, "subscription": sub}, f)
        except Exception:
            pass

        state["busy"] = True
        run_btn.configure(state="disabled")
        tree.delete(*tree.get_children())
        status_var.set("Asking Azure...")

        def progress(msg):
            root.after(0, lambda: status_var.set(msg))

        def work():
            try:
                state["user"] = whoami()
                res = lookup(items, progress, typed=typed, sub=sub)
                root.after(0, lambda: finish(res))
            except AzError as e:
                msg = str(e)   # Python clears e after the except block, so capture the text now
                root.after(0, lambda: finish(error=msg))
            except Exception as e:
                msg = f"{type(e).__name__}: {e}"
                root.after(0, lambda: finish(error=msg))

        threading.Thread(target=work, daemon=True).start()

    run_btn.configure(command=run)
    root.mainloop()


def main():
    try:
        import tkinter  # noqa: F401
    except ImportError:
        sys.exit("This tool needs tkinter, which is missing from this Python install.\n"
                 "Windows: re-run the python.org installer and tick 'tcl/tk and IDLE'.\n"
                 "macOS (Homebrew): brew install python-tk@<your version>, check with python3 --version.\n"
                 "Linux (Debian/Ubuntu): sudo apt install python3-tk")
    gui_main()


if __name__ == "__main__":
    main()
