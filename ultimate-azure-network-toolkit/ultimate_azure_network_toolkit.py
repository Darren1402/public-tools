#!/usr/bin/env python3
"""
ultimate_azure_network_toolkit.py -- Ultimate Azure Network Toolkit

One window, one tab per tool:
  1. NSG Lookup        which Subscription / RG / VNet / Subnet / NSG an IP belongs to
  2. Multihop Checker  traces source -> destination hop by hop, ALLOW / DENY per NSG
  3. Access Checker    your RBAC access and resource locks on NSGs
  4. VNet Peering      hub <-> target peering status on both sides, address overlaps

All tabs share ONE Azure login check and ONE data pull (subscriptions, VNets,
subnets, peerings, load balancers, ASGs). Switching tabs never reloads data.
Click "Refresh data" to re-pull it.

v1.0.0: first stable release. All four tools, VNet Peering at v1.1.0 (link settings + issues).

Read-only. Only reads from Azure (az account show, Resource Graph via az rest).
Requires: Python 3 with tkinter, Azure CLI logged in (az login). Standard library only.

Run: python3 ultimate_azure_network_toolkit.py
     Windows: rename to .pyw and double-click to open with no console window.
"""

__version__ = "1.0.0"
APP_NAME = "Ultimate Azure Network Toolkit"

import csv
import datetime
import ipaddress
import json
import os
import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading

try:
    import tkinter as tk
    from tkinter import ttk, messagebox, filedialog
    import tkinter.font as tkfont
except ImportError:
    raise SystemExit(
        "tkinter is not available in this Python install.\n"
        "Windows: re-run the python.org installer and tick 'tcl/tk and IDLE'.\n"
        "Debian/Ubuntu: sudo apt install python3-tk"
    )

IS_WINDOWS = sys.platform.startswith("win")
IS_MAC = sys.platform == "darwin"
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)   # no console flash on Windows (.pyw)


# ==========================================================================
# SHARED CORE: Azure CLI access (no GUI code in here)
# ==========================================================================

class AzError(Exception):
    pass


_AZ_PATH = None


def az_exe():
    """Windows resolves the Azure CLI as az.cmd, macOS/Linux as az."""
    global _AZ_PATH
    if _AZ_PATH:
        return _AZ_PATH
    for name in (("az.cmd", "az") if IS_WINDOWS else ("az",)):
        path = shutil.which(name)
        if path:
            _AZ_PATH = path
            return path
    raise AzError("Azure CLI (az) not found. Install it and run 'az login' first.")


def is_login_error(text):
    low = (text or "").lower()
    return any(k in low for k in ("az login", "please run", "aadsts", "expired", "authenticat",
                                  "refresh token"))


def az(args, timeout=300):
    """Runs one az command. Returns parsed JSON (or None if no output). Raises AzError."""
    cmd = [az_exe()] + list(args) + ["--output", "json", "--only-show-errors"]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                           errors="replace", creationflags=NO_WINDOW, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise AzError(f"Azure CLI timed out after {timeout}s: az {' '.join(args[:3])} ...")
    except OSError as e:
        raise AzError(f"Could not run the Azure CLI: {e}")
    if p.returncode != 0:
        err = (p.stderr or p.stdout or "").strip()
        if is_login_error(err):
            raise AzError("Not logged in to Azure (or the login expired). "
                          "Run 'az login' in a terminal, then click Refresh data.\n\n" + err[:600])
        raise AzError(err[:800] or f"az exited with code {p.returncode}")
    if not p.stdout.strip():
        return None
    try:
        return json.loads(p.stdout)
    except json.JSONDecodeError:
        raise AzError("Unexpected output from the Azure CLI:\n" + p.stdout[:500])


ARG_URL = ("https://management.azure.com/providers/"
           "Microsoft.ResourceGraph/resources?api-version=2022-10-01")


def graph_query(query, page=1000, max_pages=200):
    """
    Runs a Resource Graph query through `az rest`, following paging past the
    1,000-row limit. The query goes in a temp file, so long queries never hit
    Windows command-line quoting or length problems, and no az extension is needed.
    """
    rows, skip = [], None
    for _ in range(max_pages):
        options = {"$top": page, "resultFormat": "objectArray"}
        if skip:
            options["$skipToken"] = skip
        fd, path = tempfile.mkstemp(suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump({"query": query, "options": options}, f)
            res = az(["rest", "--method", "post", "--url", ARG_URL, "--body", "@" + path]) or {}
        finally:
            try:
                os.remove(path)
            except OSError:
                pass
        rows.extend(res.get("data", []))
        skip = res.get("$skipToken") or res.get("skipToken")
        if not skip:
            break
    return rows


# ==========================================================================
# SHARED CORE: data store (loaded once, used by every tab)
# ==========================================================================

SUB_QUERY = """
resourcecontainers
| where type =~ 'microsoft.resources/subscriptions'
| project subscriptionId, subName = name
"""

# One query gives subnets (NSG, route table), peerings and address space.
VNET_QUERY = """
resources
| where type =~ 'microsoft.network/virtualnetworks'
| project id, name, subscriptionId, resourceGroup, location,
          prefixes = properties.addressSpace.addressPrefixes,
          subnets = properties.subnets,
          peerings = properties.virtualNetworkPeerings
| order by id asc
"""

LB_QUERY = """
resources
| where type =~ 'microsoft.network/loadbalancers'
| mvexpand fic = properties.frontendIPConfigurations
| project LBName = name, ResourceGroup = resourceGroup, LBId = id,
          PrivateIP = tostring(fic.properties.privateIPAddress), id
| where isnotempty(PrivateIP)
| order by id asc, PrivateIP asc
"""

ASG_QUERY = """
resources
| where type =~ 'microsoft.network/networkinterfaces'
| mvexpand ipconfig = properties.ipConfigurations
| mvexpand asg = ipconfig.properties.applicationSecurityGroups
| project PrivateIP = tostring(ipconfig.properties.privateIPAddress),
          ASGId = tostring(asg.id), id
| where isnotempty(ASGId)
| order by id asc, PrivateIP asc, ASGId asc
"""

NO_NSG = "NO NSG ATTACHED"


def _last(resource_id):
    return resource_id.rstrip("/").split("/")[-1] if resource_id else ""


def build_subnet_rows(vnets, sub_names):
    """
    One row per subnet address prefix, in the same shape the original scripts
    used (SubscriptionName, ResourceGroup, VNetName, SubnetName, AddressPrefix,
    NSG_Name, NSG_Id, RouteTableId ...). Subnets with several prefixes
    (addressPrefixes) get one row each. Sorted most-specific prefix first, so a
    lookup always returns the tightest matching subnet.
    """
    rows = []
    for v in vnets:
        for s in v.get("subnets") or []:
            props = s.get("properties") or {}
            prefixes = list(props.get("addressPrefixes") or [])
            if props.get("addressPrefix"):
                prefixes.insert(0, props["addressPrefix"])
            nsg_id = (props.get("networkSecurityGroup") or {}).get("id", "")
            rt_id = (props.get("routeTable") or {}).get("id", "")
            for pfx in dict.fromkeys(prefixes):          # dedupe, keep order
                try:
                    net = ipaddress.ip_network(pfx, strict=False)
                except ValueError:
                    continue
                rows.append({
                    "SubscriptionId": v["subscriptionId"],
                    "SubscriptionName": sub_names.get(v["subscriptionId"], v["subscriptionId"]),
                    "ResourceGroup": v["resourceGroup"],
                    "VNetName": v["name"],
                    "VNetId": v["id"],
                    "SubnetName": s.get("name", ""),
                    "AddressPrefix": pfx,
                    "NSG_Id": nsg_id,
                    "NSG_Name": _last(nsg_id) or NO_NSG,
                    "RouteTableId": rt_id,
                    "_net": net,
                })
    rows.sort(key=lambda r: (-r["_net"].prefixlen, r["VNetId"].lower(), r["SubnetName"].lower()))
    return rows


def find_subnet(ip, rows):
    """Tightest subnet row containing ip, or None. Raises ValueError for a bad IP."""
    target = ipaddress.ip_address(str(ip).strip())
    for r in rows:
        net = r["_net"]
        if net.version == target.version and target in net:
            return r
    return None


def build_asg_membership(asg_rows):
    membership = {}
    for row in asg_rows:
        ip, asg_id = row.get("PrivateIP"), row.get("ASGId")
        if ip and asg_id:
            membership.setdefault(ip, set()).add(asg_id.lower())
    return membership


class DataStore:
    """Everything loaded from Azure in one go. Built in a background thread, then handed to the GUI."""

    def __init__(self):
        self.user = ""
        self.tenant = ""
        self.default_sub = ""
        self.sub_names = {}      # subscriptionId -> name
        self.vnets = []          # raw VNet rows (with subnets and peerings)
        self.subnets = []        # flattened subnet rows, see build_subnet_rows
        self.lb_rows = []        # Load Balancer frontend IPs
        self.asg = {}            # private IP -> set of ASG ids
        self.warnings = []
        self.loaded_at = None

    @property
    def loaded(self):
        return self.loaded_at is not None

    def vnet_by_id(self, vnet_id):
        low = (vnet_id or "").lower()
        return next((v for v in self.vnets if v["id"].lower() == low), None)

    def summary(self):
        if not self.loaded:
            return "No data loaded"
        return (f"{len(self.sub_names)} subscriptions, {len(self.vnets)} VNets, "
                f"{len(self.subnets)} subnets, loaded {self.loaded_at:%H:%M}")


def load_all(progress=lambda msg: None):
    """Pulls all shared data from Azure. Returns a DataStore. Raises AzError if the core data fails."""
    store = DataStore()
    progress("Checking Azure login...")
    acc = az(["account", "show"]) or {}
    store.user = (acc.get("user") or {}).get("name", "")
    store.tenant = acc.get("tenantId", "")
    store.default_sub = acc.get("name", "")

    progress("Reading subscriptions...")
    store.sub_names = {s["subscriptionId"]: s.get("subName") or s["subscriptionId"]
                       for s in graph_query(SUB_QUERY)}

    progress("Reading VNets, subnets and peerings...")
    store.vnets = graph_query(VNET_QUERY, page=500)
    store.subnets = build_subnet_rows(store.vnets, store.sub_names)

    # Extras for the Multihop tab. A failure here should not block the other tabs.
    progress("Reading Load Balancer frontends...")
    try:
        store.lb_rows = graph_query(LB_QUERY)
    except AzError:
        store.warnings.append("Load Balancer data unavailable")
    progress("Reading Application Security Groups...")
    try:
        store.asg = build_asg_membership(graph_query(ASG_QUERY))
    except AzError:
        store.warnings.append("ASG data unavailable")

    store.loaded_at = datetime.datetime.now()
    return store


# ==========================================================================
# GUI: tabs
# ==========================================================================

class ToolTab(ttk.Frame):
    """
    Base class for one tool. Each ported tool subclasses this and overrides
    build() and on_data(). self.app gives access to the shared store, status
    bar and background-task runner.
    """
    title = "Tool"
    description = ""
    planned = ""

    def __init__(self, app, notebook):
        super().__init__(notebook, padding=16)
        self.app = app
        self.build()

    def build(self):
        ttk.Label(self, text=self.title, font=self.app.f_title).pack(anchor="w")
        ttk.Label(self, text=self.description, wraplength=760, justify="left").pack(anchor="w", pady=(6, 14))
        ttk.Label(self, text=f"Coming in {self.planned}.", foreground="gray").pack(anchor="w")
        self.data_lbl = ttk.Label(self, text="", foreground="gray")
        self.data_lbl.pack(anchor="w", pady=(4, 0))

    def on_data(self, store):
        """Called on the GUI thread whenever fresh shared data has been loaded."""
        if hasattr(self, "data_lbl"):
            self.data_lbl.config(text=f"Shared data ready: {store.summary()}")


# --------------------------------------------------------------------------
# Tab 1: NSG Lookup (ported from nsg_lookup_gui.py v2.1.0)
# --------------------------------------------------------------------------

LOOKUP_COLUMNS = [
    ("n", "#", 40),
    ("ip", "IP", 115),
    ("sub", "Subscription", 120),
    ("rg", "Resource Group", 185),
    ("vnet", "VNet", 115),
    ("subnet", "Subnet", 235),
    ("nsg", "NSG", 195),
]


class LookupTab(ToolTab):
    title = "NSG Lookup"
    description = ("Type or paste IPs and see which Subscription, Resource Group, VNet, Subnet "
                   "and NSG each one belongs to.")
    CELL_PAD = 22   # breathing room around text inside a cell, in pixels

    def build(self):
        import tkinter.font as tkfont
        self.root = self.app.root
        self.ip_rows = []           # list of {"frame", "entry", "var", "num"}
        self.full = {}              # result row id -> full (untruncated) values
        self.order = []             # result row ids in original order (incl. filtered-out)
        self._fit_job = None
        self._tip = None
        self._tip_job = None
        self._tip_key = None
        style = ttk.Style()
        try:
            self.font = tkfont.nametofont(style.lookup("Treeview", "font") or "TkDefaultFont")
        except tk.TclError:
            self.font = tkfont.nametofont("TkDefaultFont")
        try:
            self.hfont = tkfont.nametofont("TkHeadingFont")
        except tk.TclError:
            self.hfont = self.font
        self._build_ui()
        self.add_ip_row(focus=True)

    def _build_ui(self):
        outer = self
        self.ip_count_var = tk.StringVar(value="IP addresses")
        ttk.Label(outer, textvariable=self.ip_count_var, font=self.app.f_bold).pack(anchor="w")

        # Scrollable area holding the IP input rows.
        holder = ttk.Frame(outer)
        holder.pack(fill="x", pady=(4, 6))
        self.holder = holder
        cbg = ttk.Style().lookup("TFrame", "background") or self.root.cget("bg")
        self.canvas = tk.Canvas(holder, height=130, highlightthickness=0, yscrollincrement=12, bg=cbg)
        scroll = ttk.Scrollbar(holder, orient="vertical", command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=scroll.set)
        self.canvas.pack(side="left", fill="x", expand=True)
        scroll.pack(side="right", fill="y")
        self.ip_frame = ttk.Frame(self.canvas)
        self.canvas.create_window((0, 0), window=self.ip_frame, anchor="nw")
        self.ip_frame.bind("<Configure>",
                           lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.root.bind_all("<MouseWheel>", self._on_mousewheel, add="+")
        self.root.bind_all("<Button-4>", self._on_mousewheel, add="+")
        self.root.bind_all("<Button-5>", self._on_mousewheel, add="+")

        bar = ttk.Frame(outer)
        bar.pack(fill="x", pady=(0, 10))
        ttk.Button(bar, text="+ Add IP", command=lambda: self.add_ip_row(focus=True)).pack(side="left")
        ttk.Button(bar, text="Clear all", command=self.clear_all).pack(side="left", padx=6)
        self.lookup_btn = ttk.Button(bar, text="Look up all", command=self.lookup_all, state="disabled")
        self.lookup_btn.pack(side="right")

        res_head = ttk.Frame(outer)
        res_head.pack(fill="x")
        ttk.Label(res_head, text="Results", font=self.app.f_bold).pack(side="left")
        self.filter_var = tk.StringVar()
        self.filter_count = tk.StringVar(value="")
        ttk.Button(res_head, text="x", width=3, command=self.clear_filter).pack(side="right")
        self.filter_entry = ttk.Entry(res_head, textvariable=self.filter_var, width=28)
        self.filter_entry.pack(side="right", padx=4)
        ttk.Label(res_head, text="Filter:").pack(side="right")
        ttk.Label(res_head, textvariable=self.filter_count).pack(side="right", padx=(0, 12))
        self.filter_var.trace_add("write", lambda *a: self._apply_filter())
        self.filter_entry.bind("<Escape>", lambda e: self.clear_filter())
        mod = "Command" if IS_MAC else "Control"
        for seq in (f"<{mod}-f>", f"<{mod}-F>"):
            self.root.bind_all(seq, self._on_find, add="+")

        table_frame = ttk.Frame(outer)
        table_frame.pack(fill="both", expand=True, pady=(4, 8))
        self.tree = ttk.Treeview(table_frame, columns=[c[0] for c in LOOKUP_COLUMNS],
                                 show="headings", selectmode="extended")
        for key, title, width in LOOKUP_COLUMNS:
            self.tree.heading(key, text=title)
            if key == "n":
                self.tree.column(key, width=width, minwidth=width, stretch=False, anchor="center")
            else:
                self.tree.column(key, width=width, anchor="w")
        vs = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        hs = ttk.Scrollbar(table_frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=vs.set, xscrollcommand=hs.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        vs.grid(row=0, column=1, sticky="ns")
        hs.grid(row=1, column=0, sticky="ew")
        table_frame.rowconfigure(0, weight=1)
        table_frame.columnconfigure(0, weight=1)
        self.tree.tag_configure("notfound", foreground="#f04438")
        self.tree.tag_configure("nonsg", foreground="#f79009")
        self.tree.bind(f"<{mod}-c>", lambda e: self.copy_results(selected_only=True))
        self.tree.bind("<Configure>", self._schedule_fit)
        self.tree.bind("<Motion>", self._on_tree_motion)
        self.tree.bind("<Leave>", lambda e: self._hide_tip())
        self.tree.bind("<ButtonPress>", lambda e: self._hide_tip(), add="+")
        self.tree.bind("<ButtonRelease-1>", self._on_tree_release, add="+")
        self.tree.bind("<Double-Button-1>", self._on_cell_double_click)
        for seq in ("<Button-3>", "<Button-2>", "<Control-Button-1>"):
            self.tree.bind(seq, self._on_cell_menu)

        foot = ttk.Frame(outer)
        foot.pack(fill="x")
        ttk.Button(foot, text="Copy results", command=self.copy_results).pack(side="left")
        ttk.Button(foot, text="Export CSV", command=self.export_csv).pack(side="left", padx=6)
        self.info_var = tk.StringVar(value="Waiting for Azure data...")
        ttk.Label(foot, textvariable=self.info_var).pack(side="right")

    def _is_active(self):
        try:
            return self.app.nb.select() == str(self)
        except tk.TclError:
            return False

    def _on_find(self, event):
        if not self._is_active():
            return None
        if IS_MAC and event.state & 0x4:     # Cmd+Ctrl+F is fullscreen, not find
            return None
        self.filter_entry.focus_set()
        self.filter_entry.select_range(0, "end")
        return "break"

    # ---- shared data -----------------------------------------------------

    def on_data(self, store):
        self.lookup_btn.config(state="normal")
        self.info_var.set(f"{len(store.subnets)} subnets loaded")

    # ---- IP input rows ---------------------------------------------------

    def add_ip_row(self, focus=False, text=""):
        frame = ttk.Frame(self.ip_frame)
        frame.pack(fill="x", pady=2)
        num = ttk.Label(frame, width=4, anchor="e")
        num.pack(side="left", padx=(0, 6))
        var = tk.StringVar(value=text)
        entry = ttk.Entry(frame, textvariable=var, width=34)
        entry.pack(side="left")
        row = {"frame": frame, "entry": entry, "var": var, "num": num}
        ttk.Button(frame, text="x", width=3,
                   command=lambda r=row: self.remove_ip_row(r)).pack(side="left", padx=4)
        entry.bind("<Return>", lambda e, r=row: self._on_enter(r))
        entry.bind("<<Paste>>", lambda e, r=row: self._on_paste(r))
        var.trace_add("write", lambda *a: self._update_count())
        self.ip_rows.append(row)
        self._renumber()
        if focus:
            entry.focus_set()
            self.root.after(50, lambda: self._sync_scroll(to="bottom"))
        return row

    def remove_ip_row(self, row):
        if len(self.ip_rows) == 1:
            row["var"].set("")
            return
        self.ip_rows.remove(row)
        row["frame"].destroy()
        self._renumber()
        self.root.after_idle(self._sync_scroll)

    def _sync_scroll(self, to=None):
        self.canvas.update_idletasks()
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))
        content_h = self.ip_frame.winfo_reqheight()
        if to == "top" or content_h <= self.canvas.winfo_height():
            self.canvas.yview_moveto(0)
        elif to == "bottom":
            self.canvas.yview_moveto(1.0)
        else:
            self.canvas.yview_moveto(min(self.canvas.yview()[0], 1.0))

    def clear_all(self):
        for row in self.ip_rows[1:]:
            row["frame"].destroy()
        self.ip_rows = self.ip_rows[:1]
        self.ip_rows[0]["var"].set("")
        self.ip_rows[0]["entry"].focus_set()
        self._clear_results()
        self.filter_var.set("")
        self._renumber()
        self.root.after_idle(lambda: self._sync_scroll(to="top"))

    def _renumber(self):
        for i, row in enumerate(self.ip_rows, start=1):
            row["num"].config(text=f"{i}.")
        self._update_count()

    def _update_count(self):
        filled = sum(1 for r in self.ip_rows if r["var"].get().strip())
        self.ip_count_var.set(f"IP addresses ({filled})" if filled else "IP addresses")

    def _over_ip_area(self, x_root, y_root):
        w = self.root.winfo_containing(x_root, y_root)
        while w is not None:
            if w is self.holder:
                return True
            w = w.master
        return False

    def _on_mousewheel(self, event):
        if not self._over_ip_area(event.x_root, event.y_root):
            return None
        if event.num == 4:
            units = -3
        elif event.num == 5:
            units = 3
        else:
            d = event.delta
            if d == 0:
                return None
            step = (abs(d) // 120) * 3 if abs(d) >= 120 else max(1, abs(d)) * 2
            units = -step if d > 0 else step
        self.canvas.yview_scroll(units, "units")
        return "break"

    def _on_enter(self, row):
        idx = self.ip_rows.index(row)
        if idx == len(self.ip_rows) - 1:
            if row["var"].get().strip():
                self.add_ip_row(focus=True)
        else:
            self.ip_rows[idx + 1]["entry"].focus_set()
        return "break"

    def _on_paste(self, row):
        """Pasting several IPs (newline/comma/space separated) splits them into rows."""
        import re
        try:
            clip = self.root.clipboard_get()
        except tk.TclError:
            return None
        parts = [p for p in re.split(r"[\s,;]+", clip.strip()) if p]
        if len(parts) <= 1:
            return None
        idx = self.ip_rows.index(row)
        row["var"].set(parts[0])
        for offset, part in enumerate(parts[1:], start=1):
            target = idx + offset
            if target < len(self.ip_rows) and not self.ip_rows[target]["var"].get().strip():
                self.ip_rows[target]["var"].set(part)
            else:
                self.add_ip_row(text=part)
        return "break"

    # ---- lookup ---------------------------------------------------------

    def lookup_all(self):
        store = self.app.store
        ips = []
        for row in self.ip_rows:
            val = row["var"].get().strip()
            if val and val not in ips:
                ips.append(val)
        if not ips:
            self.info_var.set("Enter at least one IP")
            return
        self._clear_results()
        found = 0
        for n, ip in enumerate(ips, start=1):
            try:
                hit = find_subnet(ip, store.subnets)
            except ValueError:
                self._add_result((n, ip, "Invalid IP", "", "", "", ""), ("notfound",))
                continue
            if not hit:
                self._add_result((n, ip, "Not found", "No known subnet", "", "", ""), ("notfound",))
                continue
            found += 1
            tags = ("nonsg",) if hit["NSG_Name"] == NO_NSG else ()
            self._add_result((n, ip, hit["SubscriptionName"], hit["ResourceGroup"], hit["VNetName"],
                              f"{hit['SubnetName']} ({hit['AddressPrefix']})", hit["NSG_Name"]), tags)
        self._apply_filter()
        self._fit_columns()
        self.info_var.set(f"{found} of {len(ips)} found  |  {len(store.subnets)} subnets loaded")

    def _add_result(self, values, tags):
        iid = self.tree.insert("", "end", values=values, tags=tags)
        self.full[iid] = tuple(str(v) for v in values)
        self.order.append(iid)

    def _clear_results(self):
        if self.order:
            self.tree.delete(*self.order)
        self.order.clear()
        self.full.clear()
        self.filter_count.set("")

    # ---- filter ---------------------------------------------------------

    def _apply_filter(self):
        terms = self.filter_var.get().lower().split()
        self._hide_tip()
        self.tree.detach(*self.tree.get_children())
        shown = 0
        for iid in self.order:
            hay = " ".join(self.full[iid][1:]).lower()
            if all(t in hay for t in terms):
                self.tree.reattach(iid, "", "end")
                shown += 1
        self.filter_count.set(f"{shown} of {len(self.order)} shown" if terms and self.order else "")

    def clear_filter(self):
        self.filter_var.set("")
        self.filter_entry.focus_set()

    # ---- column auto-fit ------------------------------------------------

    def _schedule_fit(self, event=None):
        if self._fit_job is not None:
            self.root.after_cancel(self._fit_job)
        self._fit_job = self.root.after(60, self._fit_columns)

    def _ellipsize(self, text, px):
        if px <= 0 or self.font.measure(text) <= px:
            return text
        lo, hi = 0, len(text)
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if self.font.measure(text[:mid] + "...") <= px:
                lo = mid
            else:
                hi = mid - 1
        return text[:lo] + "..." if lo else "..."

    def _fit_columns(self):
        """Sizes columns to content; squeezes only the widest ones when space is short."""
        self._fit_job = None
        avail = self.tree.winfo_width() - 4
        if avail < 150:
            return
        pad = self.CELL_PAD
        keys = [c[0] for c in LOOKUP_COLUMNS]
        rows = list(self.full.values())
        nat, floor = [], []
        for i, (key, title, default) in enumerate(LOOKUP_COLUMNS):
            head_w = self.hfont.measure(title) + pad
            floor_w = max(head_w, 36 if key == "n" else 60)
            cell_w = max(self.font.measure(r[i]) for r in rows) + pad if rows else default
            nat.append(max(floor_w, cell_w))
            floor.append(floor_w)
        widths = list(nat)
        flex = [i for i, k in enumerate(keys) if k not in ("n", "ip")]
        flex_avail = avail - sum(nat[i] for i in range(len(keys)) if i not in flex)
        total_nat = sum(nat[i] for i in flex)
        if total_nat <= flex_avail:
            extra = flex_avail - total_nat
            for i in flex:
                widths[i] = nat[i] + int(extra * nat[i] / total_nat)
        else:
            def used(cap):
                return sum(max(floor[i], min(nat[i], cap)) for i in flex)
            if used(0) > flex_avail:
                for i in flex:
                    widths[i] = floor[i]
            else:
                lo, hi = 0, max(nat[i] for i in flex)
                while lo < hi:
                    mid = (lo + hi + 1) // 2
                    if used(mid) <= flex_avail:
                        lo = mid
                    else:
                        hi = mid - 1
                for i in flex:
                    widths[i] = max(floor[i], min(nat[i], lo))
        for i, key in enumerate(keys):
            self.tree.column(key, width=widths[i], minwidth=floor[i], stretch=False)
        self._render_text()

    def _render_text(self):
        keys = [c[0] for c in LOOKUP_COLUMNS]
        widths = [self.tree.column(k, "width") for k in keys]
        self._rendered_widths = widths
        for iid, vals in self.full.items():
            shown = [vals[i] if keys[i] == "n" else self._ellipsize(vals[i], widths[i] - self.CELL_PAD)
                     for i in range(len(keys))]
            self.tree.item(iid, values=shown)

    def _on_tree_release(self, event):
        widths = [self.tree.column(c[0], "width") for c in LOOKUP_COLUMNS]
        if widths != getattr(self, "_rendered_widths", None):
            self._render_text()

    # ---- tooltip for shortened values -----------------------------------

    def _hide_tip(self):
        if self._tip_job is not None:
            self.root.after_cancel(self._tip_job)
            self._tip_job = None
        if self._tip is not None:
            self._tip.destroy()
            self._tip = None
        self._tip_key = None

    def _col_index(self, col):
        try:
            return [c[0] for c in LOOKUP_COLUMNS].index(self.tree.column(col, "id"))
        except (tk.TclError, ValueError):
            return None

    def _on_tree_motion(self, event):
        iid = self.tree.identify_row(event.y)
        col = self.tree.identify_column(event.x)
        key = (iid, col)
        if key == self._tip_key:
            return
        self._hide_tip()
        self._tip_key = key
        if not iid or iid not in self.full or not col.startswith("#"):
            return
        ci = self._col_index(col)
        if ci is None or LOOKUP_COLUMNS[ci][0] == "n":
            return
        full = self.full[iid][ci]
        if full:
            self._tip_job = self.root.after(350, lambda: self._show_tip(full, event.x_root, event.y_root))

    def _show_tip(self, text, x, y):
        self._tip_job = None
        if self._tip is not None:
            self._tip.destroy()
        tip = tk.Toplevel(self.root)
        tip.wm_overrideredirect(True)
        tip.wm_geometry(f"+{x + 14}+{y + 18}")
        tk.Label(tip, text=text, background="#2b2b2b", foreground="#f2f2f2",
                 relief="solid", borderwidth=1, padx=6, pady=3).pack()
        self._tip = tip

    # ---- copy / export --------------------------------------------------

    def _cell_at(self, event):
        iid = self.tree.identify_row(event.y)
        col = self.tree.identify_column(event.x)
        if not iid or iid not in self.full or not col.startswith("#"):
            return None
        ci = self._col_index(col)
        return None if ci is None else (iid, ci, LOOKUP_COLUMNS[ci][1])

    def _on_cell_double_click(self, event):
        if self.tree.identify_region(event.x, event.y) != "cell":
            return None
        cell = self._cell_at(event)
        if cell and cell[2] != "#":
            iid, ci, title = cell
            self.app.copy(self.full[iid][ci], f"Copied {title}: {self.full[iid][ci]}")
        return "break"

    def _on_cell_menu(self, event):
        cell = self._cell_at(event)
        if not cell:
            return None
        iid, ci, title = cell
        self.tree.selection_set(iid)
        value = self.full[iid][ci]
        menu = tk.Menu(self.root, tearoff=0)
        if title != "#":
            menu.add_command(label=f"Copy {title}",
                             command=lambda: self.app.copy(value, f"Copied {title}: {value}"))
        menu.add_command(label="Copy row",
                         command=lambda: self.app.copy("\t".join(self.full[iid]), "Copied row"))
        if title != "#":
            menu.add_command(label=f"Copy all in {title} column",
                             command=lambda: self.app.copy(
                                 "\n".join(self.full[i][ci] for i in self.tree.get_children()
                                           if i in self.full), f"Copied {title} column"))
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()
        return "break"

    def _result_lines(self, selected_only=False):
        items = self.tree.selection() if selected_only and self.tree.selection() \
            else self.tree.get_children()
        return [self.full[i] for i in items if i in self.full]

    def copy_results(self, selected_only=False):
        data = self._result_lines(selected_only)
        if not data:
            return "break"
        header = "\t".join(c[1] for c in LOOKUP_COLUMNS)
        self.app.copy(header + "\n" + "\n".join("\t".join(row) for row in data),
                      f"Copied {len(data)} row(s) to clipboard")
        return "break"

    def export_csv(self):
        import csv
        from tkinter import filedialog
        data = self._result_lines()
        if not data:
            messagebox.showinfo("Nothing to export", "Run a lookup first.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV files", "*.csv")],
                                            initialfile="nsg_lookup_results.csv")
        if not path:
            return
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow([c[1] for c in LOOKUP_COLUMNS])
            w.writerows(data)
        self.app.status_var.set(f"Exported {len(data)} row(s) to {path}")


# --------------------------------------------------------------------------
# Tab 4: VNet Peering (ported from vnet_peering_checker_gui.py v1.1.0)
# --------------------------------------------------------------------------

PEER_COLUMNS = [
    ("vnet", "VNet", 210),
    ("subscription", "Subscription", 200),
    ("hub_to_vnet", "Hub -> VNet", 110),
    ("vnet_to_hub", "VNet -> Hub", 110),
    ("result", "Result", 120),
    ("overlap", "Address overlap", 170),
    ("access", "Access (hub/vnet)", 120),
    ("fwd", "Fwd traffic (hub/vnet)", 140),
    ("gwt", "GW transit (hub/vnet)", 140),
    ("rgw", "Remote GW (hub/vnet)", 140),
    ("issues", "Issues", 320),
]
PEER_RESULT_ORDER = {"NOT FOUND": 0, "NOT PEERED": 1, "ONE-SIDED": 2, "NOT CONNECTED": 3, "OK": 4}


def _vnet_prefixes(vnet):
    nets = []
    for p in vnet.get("prefixes") or []:
        try:
            nets.append(ipaddress.ip_network(p, strict=False))
        except ValueError:
            pass
    return nets


def _find_link(src, dst_id):
    """The peering on src that points to dst_id, or None."""
    for p in src.get("peerings") or []:
        props = p.get("properties", {})
        remote = (props.get("remoteVirtualNetwork") or {}).get("id", "")
        if remote.lower() == dst_id.lower():
            return props
    return None


def analyze_peering(vnets, sub_names, hub_name, targets):
    """Returns (rows, error). targets empty = every VNet except the hub."""
    by_name = {}
    for v in vnets:
        by_name.setdefault(v["name"].lower(), []).append(v)
    hubs = by_name.get(hub_name.lower(), [])
    if not hubs:
        return [], f"Hub VNet '{hub_name}' not found (or no read access)."
    if len(hubs) > 1:
        return [], f"More than one VNet named '{hub_name}' found."
    hub = hubs[0]
    hub_nets = _vnet_prefixes(hub)
    if not targets:
        targets = sorted(v["name"] for v in vnets if v["id"].lower() != hub["id"].lower())

    rows = []
    for t in targets:
        matches = by_name.get(t.lower(), [])
        if not matches:
            rows.append({"vnet": t, "subscription": "", "hub_to_vnet": "-", "vnet_to_hub": "-",
                         "result": "NOT FOUND", "overlap": "", "access": "", "fwd": "", "gwt": "",
                         "rgw": "", "issues": ""})
            continue
        for v in matches:
            a = _find_link(hub, v["id"])
            b = _find_link(v, hub["id"])
            a_state = a.get("peeringState", "?") if a else "MISSING"
            b_state = b.get("peeringState", "?") if b else "MISSING"
            if not a and not b:
                result = "NOT PEERED"
            elif not a or not b:
                result = "ONE-SIDED"
            elif a_state == "Connected" and b_state == "Connected":
                result = "OK"
            else:
                result = "NOT CONNECTED"
            overlaps = sorted({f"{h} / {n}" for h in hub_nets for n in _vnet_prefixes(v)
                               if h.version == n.version and h.overlaps(n)})

            def flag(x, key, default):
                return "-" if not x else ("Y" if x.get(key, default) else "N")

            def pair(key, default=False):
                return f"{flag(a, key, default)} / {flag(b, key, default)}"

            # Link settings that block traffic or are invalid.
            issues = []
            if a and b:
                if not a.get("allowVirtualNetworkAccess", True):
                    issues.append("Allow access OFF on hub side: traffic blocked")
                if not b.get("allowVirtualNetworkAccess", True):
                    issues.append("Allow access OFF on VNet side: traffic blocked")
                a_rgw, b_rgw = a.get("useRemoteGateways"), b.get("useRemoteGateways")
                if a_rgw and b_rgw:
                    issues.append("Both sides use remote gateway (invalid)")
                if a_rgw and not b.get("allowGatewayTransit"):
                    issues.append("Hub uses remote gateway but VNet has gateway transit OFF")
                if b_rgw and not a.get("allowGatewayTransit"):
                    issues.append("VNet uses remote gateway but hub has gateway transit OFF")

            rows.append({"vnet": v["name"],
                         "subscription": sub_names.get(v["subscriptionId"], v["subscriptionId"]),
                         "hub_to_vnet": a_state, "vnet_to_hub": b_state, "result": result,
                         "overlap": "; ".join(overlaps),
                         "access": pair("allowVirtualNetworkAccess", True),   # Azure default is ON
                         "fwd": pair("allowForwardedTraffic"),
                         "gwt": pair("allowGatewayTransit"),
                         "rgw": pair("useRemoteGateways"),
                         "issues": "; ".join(issues)})
    rows.sort(key=lambda r: (PEER_RESULT_ORDER.get(r["result"], 9), r["vnet"].lower()))
    return rows, None


def parse_name_list(text):
    seen, out = set(), []
    for i in text.replace(",", "\n").replace(";", "\n").split():
        i = i.strip().strip('"').strip("'")
        if i and i.lower() not in seen:
            seen.add(i.lower())
            out.append(i)
    return out


class PeeringTab(ToolTab):
    title = "VNet Peering"
    description = ("Check a hub VNet against target VNets: peering on both sides, connection "
                   "state, address space overlaps, and each link's settings (allow access, "
                   "forwarded traffic, gateway transit, remote gateway), flagging combinations "
                   "that block traffic or are invalid.")

    def build(self):
        self.root = self.app.root
        self.rows = []
        mod = "Command" if IS_MAC else "Control"

        top = ttk.Frame(self)
        top.pack(fill="x")
        ttk.Label(top, text="Hub VNet:").grid(row=0, column=0, sticky="w")
        self.hub_var = tk.StringVar(value="VNETPRDMGT")
        self.hub_entry = ttk.Combobox(top, textvariable=self.hub_var, width=34)
        self.hub_entry.grid(row=0, column=1, sticky="w", padx=(6, 0))
        ttk.Label(top, text="Type or pick from the list", foreground="gray").grid(
            row=0, column=2, sticky="w", padx=8)
        ttk.Label(top, text="Target VNets (one per line, or comma separated). "
                            "Leave empty to check every VNet:").grid(
            row=1, column=0, columnspan=4, sticky="w", pady=(10, 2))
        self.targets = tk.Text(top, height=6, width=60, undo=True)
        self.targets.grid(row=2, column=0, columnspan=4, sticky="we")
        top.columnconfigure(3, weight=1)

        btns = ttk.Frame(self)
        btns.pack(fill="x", pady=8)
        self.check_btn = ttk.Button(btns, text="Check peerings", command=self.on_check, state="disabled")
        self.check_btn.pack(side="left")
        ttk.Button(btns, text="Clear", command=self.on_clear).pack(side="left", padx=5)
        ttk.Button(btns, text="Copy results", command=self.on_copy).pack(side="left", padx=5)
        ttk.Button(btns, text="Export CSV", command=self.on_export).pack(side="left", padx=5)
        self.filter_var = tk.StringVar()
        self.filter_var.trace_add("write", lambda *_: self.refresh())
        ttk.Button(btns, text="x", width=3, command=lambda: self.filter_var.set("")).pack(side="right")
        self.filter_entry = ttk.Entry(btns, textvariable=self.filter_var, width=28)
        self.filter_entry.pack(side="right", padx=4)
        ttk.Label(btns, text="Filter:").pack(side="right")
        self.filter_entry.bind("<Escape>", lambda e: self.filter_var.set(""))
        for seq in (f"<{mod}-f>", f"<{mod}-F>"):
            self.root.bind_all(seq, self._on_find, add="+")

        mid = ttk.Frame(self)
        mid.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(mid, columns=[c[0] for c in PEER_COLUMNS], show="headings")
        for key, label, width in PEER_COLUMNS:
            self.tree.heading(key, text=label)
            self.tree.column(key, width=width, minwidth=60, anchor="w", stretch=False)
        ys = ttk.Scrollbar(mid, orient="vertical", command=self.tree.yview)
        xs = ttk.Scrollbar(mid, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        ys.grid(row=0, column=1, sticky="ns")
        xs.grid(row=1, column=0, sticky="ew")
        mid.rowconfigure(0, weight=1)
        mid.columnconfigure(0, weight=1)
        # Text colours (not row backgrounds), so rows stay readable in dark mode too.
        self.tree.tag_configure("OK", foreground="#32b45a")
        self.tree.tag_configure("NOT PEERED", foreground="#f04438")
        self.tree.tag_configure("ONE-SIDED", foreground="#f79009")
        self.tree.tag_configure("NOT CONNECTED", foreground="#f79009")
        self.tree.tag_configure("NOT FOUND", foreground="#8c959f")
        self.tree.tag_configure("ISSUE", foreground="#ff7a45")      # setting problem, even if Connected

        self.info_var = tk.StringVar(value="Waiting for Azure data...")
        ttk.Label(self, textvariable=self.info_var).pack(fill="x", pady=(6, 0))

        self.tree.bind(f"<{mod}-c>", self.on_copy_selected)
        self.tree.bind("<Double-1>", self.on_copy_cell)
        self.menu = tk.Menu(self.root, tearoff=0)
        self.menu.add_command(label="Copy cell", command=lambda: self._copy_ctx("cell"))
        self.menu.add_command(label="Copy row", command=lambda: self._copy_ctx("row"))
        self.menu.add_command(label="Copy column", command=lambda: self._copy_ctx("column"))
        self._ctx = (None, None)
        for seq in ("<Button-3>", "<Button-2>", "<Control-Button-1>") if IS_MAC else ("<Button-3>",):
            self.tree.bind(seq, self.on_right_click)

        # Right-click Cut / Copy / Paste on the input boxes.
        self.edit_menu = tk.Menu(self.root, tearoff=0)
        for label, ev in (("Cut", "<<Cut>>"), ("Copy", "<<Copy>>"),
                          ("Paste", "<<Paste>>"), ("Select all", "<<SelectAll>>")):
            self.edit_menu.add_command(label=label,
                                       command=lambda e=ev: self._edit_target.event_generate(e))
        self._edit_target = None
        for w in (self.targets, self.filter_entry, self.hub_entry):
            for seq in ("<Button-3>", "<Button-2>") if IS_MAC else ("<Button-3>",):
                w.bind(seq, self.on_edit_right_click)

    def on_edit_right_click(self, event):
        self._edit_target = event.widget
        event.widget.focus_set()
        try:
            self.edit_menu.tk_popup(event.x_root, event.y_root)
        finally:
            self.edit_menu.grab_release()

    def _on_find(self, event):
        try:
            active = self.app.nb.select() == str(self)
        except tk.TclError:
            active = False
        if not active or (IS_MAC and event.state & 0x4):
            return None
        self.filter_entry.focus_set()
        self.filter_entry.select_range(0, "end")
        return "break"

    def on_data(self, store):
        self.hub_entry["values"] = sorted({v["name"] for v in store.vnets}, key=str.lower)
        self.check_btn.config(state="normal")
        self.info_var.set(f"Ready. {len(store.vnets)} VNets loaded.")
        if self.rows:                  # re-run on fresh data so results are never stale
            self.on_check()

    # actions
    def on_check(self):
        hub = self.hub_var.get().strip()
        if not hub:
            messagebox.showwarning(APP_NAME, "Enter the hub VNet name.")
            return
        store = self.app.store
        targets = parse_name_list(self.targets.get("1.0", "end"))
        rows, err = analyze_peering(store.vnets, store.sub_names, hub, targets)
        if err:
            self.info_var.set("Error.")
            messagebox.showerror(APP_NAME, err)
            return
        self.rows = rows
        self.refresh()
        counts = {}
        for r in rows:
            counts[r["result"]] = counts.get(r["result"], 0) + 1
        overlap = sum(1 for r in rows if r["overlap"])
        summary = "  |  ".join(f"{k}: {counts[k]}" for k in
                               sorted(counts, key=lambda k: PEER_RESULT_ORDER.get(k, 9)))
        issue_n = sum(1 for r in rows if r.get("issues"))
        extra = f"  |  OVERLAP: {overlap}" if overlap else ""
        extra += f"  |  SETTING ISSUES: {issue_n}" if issue_n else ""
        self.info_var.set(f"{len(rows)} checked ({len(store.vnets)} VNets visible)  |  {summary}{extra}")

    def _visible(self):
        f = self.filter_var.get().strip().lower()
        if not f:
            return self.rows
        return [r for r in self.rows if any(f in str(v).lower() for v in r.values())]

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        for r in self._visible():
            tag = "ISSUE" if r.get("issues") else r["result"]
            self.tree.insert("", "end", values=[r[c[0]] for c in PEER_COLUMNS], tags=(tag,))

    def on_clear(self):
        self.targets.delete("1.0", "end")
        self.filter_var.set("")
        self.rows = []
        self.refresh()
        self.info_var.set("Ready.")

    def on_copy(self):
        rows = self._visible()
        if not rows:
            return
        lines = ["\t".join(c[1] for c in PEER_COLUMNS)]
        lines += ["\t".join(str(r[c[0]]) for c in PEER_COLUMNS) for r in rows]
        self.app.copy("\n".join(lines), f"Copied {len(rows)} rows (paste into Excel)")

    def on_copy_selected(self, _event=None):
        sel = self.tree.selection()
        if sel:
            self.app.copy("\n".join("\t".join(str(v) for v in self.tree.item(i, "values")) for i in sel),
                          f"Copied {len(sel)} selected row(s)")
        return "break"

    def on_copy_cell(self, event):
        item, col = self.tree.identify_row(event.y), self.tree.identify_column(event.x)
        if not item or not col:
            return
        values = self.tree.item(item, "values")
        idx = int(col.replace("#", "")) - 1
        if 0 <= idx < len(values):
            self.app.copy(str(values[idx]), f"Copied: {values[idx]}")

    def on_right_click(self, event):
        item, col = self.tree.identify_row(event.y), self.tree.identify_column(event.x)
        if not item:
            return
        self.tree.selection_set(item)
        self._ctx = (item, int(col.replace("#", "")) - 1 if col else 0)
        try:
            self.menu.tk_popup(event.x_root, event.y_root)
        finally:
            self.menu.grab_release()

    def _copy_ctx(self, what):
        item, idx = self._ctx
        if item is None:
            return
        if what == "cell":
            text = str(self.tree.item(item, "values")[idx])
            self.app.copy(text, f"Copied: {text}")
        elif what == "row":
            self.app.copy("\t".join(str(v) for v in self.tree.item(item, "values")), "Copied row")
        else:
            vals = [str(self.tree.item(i, "values")[idx]) for i in self.tree.get_children()]
            self.app.copy("\n".join(vals), f"Copied {len(vals)} values from '{PEER_COLUMNS[idx][1]}'")

    def on_export(self):
        import csv
        from tkinter import filedialog
        rows = self._visible()
        if not rows:
            return
        path = filedialog.asksaveasfilename(defaultextension=".csv", initialfile="vnet_peering_checker.csv",
                                            filetypes=[("CSV", "*.csv")])
        if not path:
            return
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow([c[1] for c in PEER_COLUMNS])
            for r in rows:
                w.writerow([r[c[0]] for c in PEER_COLUMNS])
        self.app.status_var.set(f"Exported {len(rows)} rows to {path}")


# --------------------------------------------------------------------------
# Tab 3: Access Checker (ported from nsg_access_checker_gui.py v1.0.0)
# --------------------------------------------------------------------------

DOCS = os.path.join(os.path.expanduser("~"), "Documents")
SETTINGS = os.path.join(os.path.expanduser("~"), ".ultimate_azure_network_toolkit.json")
OLD_ACCESS_SETTINGS = os.path.join(os.path.expanduser("~"), ".nsg_access_checker.json")
NSG_COLUMNS = ("nsg", "networksecuritygroupname", "networksecuritygroup", "nsg_name", "nsgname")
KQL_BATCH = 40       # NSG names per Resource Graph query
RULE_PAGE = 200      # NSGs per page when reading full rule sets (bigger rows)


def load_settings():
    try:
        with open(SETTINGS, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_settings(section, values):
    data = load_settings()
    data[section] = values
    try:
        with open(SETTINGS, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1)
    except Exception:
        pass


# ---- reading NSG IP Removal reports (CSV / XLSX, standard library only) ----

XLSX_NS = {
    "m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
    "r": "http://schemas.openxmlformats.org/officeDocument/2006/relationships",
    "rel": "http://schemas.openxmlformats.org/package/2006/relationships",
}


def _xlsx_col_index(ref):
    n = 0
    for ch in ref:
        if not ch.isalpha():
            break
        n = n * 26 + (ord(ch.upper()) - 64)
    return n - 1


def read_xlsx_rows(path):
    """Reads the active sheet of an .xlsx."""
    import posixpath
    import zipfile
    import xml.etree.ElementTree as ET
    NS = XLSX_NS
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
                values[_xlsx_col_index(c.get("r", "A"))] = val
            rows.append([values.get(i) for i in range(max(values) + 1)] if values else [])
        return rows


def read_csv_rows(path):
    import csv
    import io
    with open(path, "rb") as f:
        raw = f.read()
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw.decode("cp1252")
    return list(csv.reader(io.StringIO(text, newline="")))


def read_report_nsgs(path):
    """[{"nsg", "deleted", "updated", "not_found", "rows"}] from an NSG IP Removal report
    (nsg + status columns) or any file with an NSG column."""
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


def read_many_reports(paths):
    """Merges several reports. Each NSG appears once, counts summed, with the reports it came from."""
    merged, index, problems = [], {}, []
    for path in paths:
        try:
            items = read_report_nsgs(path)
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


# ---- finding NSGs: by report name, typed name / RG, or IP / CIDR in rules ----

def kql_list(names):
    return ", ".join("'" + n.replace("'", "''") + "'" for n in names)


SUBS_JOIN = ("| join kind=leftouter (resourcecontainers "
             "| where type =~ 'microsoft.resources/subscriptions' "
             "| project subscriptionId, subscription=name) on subscriptionId ")


def sub_filter(sub):
    """KQL clause limiting results to one subscription, by name or ID. Empty = all."""
    sub = (sub or "").strip()
    if not sub:
        return ""
    v = "'" + sub.replace("'", "''") + "'"
    return f"| where subscriptionId =~ {v} or subscription =~ {v} "


def find_nsgs(names, progress=lambda msg: None, sub=""):
    """name(lower) -> list of {name, resourceGroup, subscriptionId, subscription, location, id}"""
    found = {}
    for i in range(0, len(names), KQL_BATCH):
        chunk = names[i:i + KQL_BATCH]
        progress(f"Looking up NSGs {i + 1}-{i + len(chunk)} of {len(names)} in Resource Graph...")
        q = ("resources "
             "| where type =~ 'microsoft.network/networksecuritygroups' "
             f"| where name in~ ({kql_list(chunk)}) "
             + SUBS_JOIN + sub_filter(sub) +
             "| project name, resourceGroup, subscriptionId, subscription, location, id")
        for r in graph_query(q):
            found.setdefault(r["name"].lower(), []).append(r)
    return found


def parse_access_inputs(text):
    """Splits the input box into IP networks and names. Commas, semicolons and spaces also separate."""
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
    Returns ([(graph row, how it matched, typed name or None)], names that matched nothing)."""
    hits, matched = [], set()
    for i in range(0, len(names), KQL_BATCH):
        chunk = names[i:i + KQL_BATCH]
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
    """(side, prefix) for every source / destination prefix written in a rule."""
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
    """IP network for a rule prefix, or None for *, service tags and 0.0.0.0/0."""
    try:
        net = ipaddress.ip_network(str(text).strip(), strict=False)
    except ValueError:
        return None
    return None if net.prefixlen == 0 else net


def find_by_ips(ips, progress=lambda msg: None, sub=""):
    """NSGs with a rule whose source or destination overlaps one of the IPs / CIDRs (both ways).
    *, service tags and 0.0.0.0/0 are ignored, or every NSG would match."""
    progress("Reading NSG rules from Resource Graph (IP search reads every NSG you can see)...")
    q = ("resources "
         "| where type =~ 'microsoft.network/networksecuritygroups' "
         + SUBS_JOIN + sub_filter(sub) +
         "| project name, resourceGroup, subscriptionId, subscription, location, id, "
         "rules=properties.securityRules "
         "| order by id asc")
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


# ---- locks ----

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


# ---- your access (effective permissions) ----

ACCESS_ACTIONS = {
    "write": "Microsoft.Network/networkSecurityGroups/securityRules/write",    # edit a rule
    "delete": "Microsoft.Network/networkSecurityGroups/securityRules/delete",  # delete a rule
}
NEED_TEXT = {"write": "edit rules", "delete": "delete rules"}


def get_permissions(resource_id):
    """Effective permissions of the signed-in user on one resource (groups, custom and inherited roles)."""
    url = (f"https://management.azure.com{resource_id}"
           "/providers/Microsoft.Authorization/permissions?api-version=2022-04-01")
    return (az(["rest", "--method", "get", "--url", url]) or {}).get("value", [])


def action_allowed(perms, action):
    """True if any role grants the action and that same role does not exclude it."""
    import fnmatch

    def match(pattern):
        return fnmatch.fnmatchcase(action.lower(), pattern.lower())
    for p in perms:
        if any(match(a) for a in p.get("actions", [])) and not any(match(n) for n in p.get("notActions", [])):
            return True
    return False


def check_access(resource_ids, progress=lambda msg: None):
    """resource id -> ({"write": bool, "delete": bool} or None, error or None)"""
    out = {}
    for n, rid in enumerate(resource_ids, 1):
        progress(f"Checking your access on NSG {n} of {len(resource_ids)}...")
        try:
            perms = get_permissions(rid)
            out[rid] = ({k: action_allowed(perms, a) for k, a in ACCESS_ACTIONS.items()}, None)
        except AzError as e:
            out[rid] = (None, str(e).splitlines()[0][:200])
    return out


def access_needs(r):
    """Deleted rules need delete, updated rules need write. A plain NSG list is checked for both."""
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
    return all(r["access"][n] for n in access_needs(r))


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
    return ", ".join(NEED_TEXT[n] for n in sorted(access_needs(r)) if not a.get(n))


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


# ---- full check ----

def _empty_item(label, source):
    return {"nsg": label, "deleted": 0, "updated": 0, "not_found": 0, "rows": 0, "sources": [source]}


def access_lookup(nsg_items, progress=lambda msg: None, typed="", sub=""):
    """Full check for report items and / or typed input. One result row per NSG found,
    or one NOT_FOUND row per input that matched nothing."""
    pairs = []          # (item, [graph rows])
    if nsg_items:
        found = find_nsgs([i["nsg"] for i in nsg_items], progress, sub)
        pairs += [(item, found.get(item["nsg"].lower(), [])) for item in nsg_items]

    ips, names = parse_access_inputs(typed)
    hits, missing = [], []
    if names:
        h, miss = find_by_names(names, progress, sub)
        hits += h
        missing += sorted(miss, key=str.lower)
    if ips:
        h, miss = find_by_ips(ips, progress, sub)
        hits += h
        missing += [t for t, _ in ips if t in miss]
    by_name = {}
    for r, how, typed_name in hits:
        if typed_name:
            by_name.setdefault(typed_name.lower(), set()).add(r["id"])
    for r, how, typed_name in hits:
        item = _empty_item(r["name"], how)
        item["typed"] = True
        n = len(by_name.get((typed_name or "").lower(), ()))
        if n > 1:
            item["dup_note"] = f"name typed matches {n} NSGs"
        pairs.append((item, [r]))
    for m in missing:
        kind = "IP / CIDR in no NSG rule" if any(m == t for t, _ in ips) else "No NSG or resource group with this name"
        item = _empty_item(m, kind)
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
            lk = locks_for(m, sub_locks)
            if err:
                status = "LOCKS_UNKNOWN"
            elif any(h["level"].lower() == "readonly" for h in lk):
                status = "READ_ONLY_LOCK"
            elif lk:
                status = "DELETE_LOCK"
            else:
                status = "NO_LOCK"
            results.append({**item, "status": status, "subscription": m.get("subscription") or m["subscriptionId"],
                            "subscriptionId": m["subscriptionId"], "resourceGroup": m["resourceGroup"],
                            "locks": lk, "lock_error": err, "multiple": bool(dup_note), "dup_note": dup_note,
                            "id": m["id"], "access": access.get(m["id"], (None, None))[0],
                            "access_error": access.get(m["id"], (None, None))[1]})
    return merge_access_results(results)


def merge_access_results(results):
    """One row per NSG, with every way it matched listed."""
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
    """CanNotDelete blocks deleting rules; ReadOnly blocks everything."""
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
        g = groups.setdefault((r["subscription"], r["resourceGroup"]), {"nsgs": [], "locks": {}})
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


ACCESS_STATUS_TEXT = {
    "READ_ONLY_LOCK": "Locked (read-only)",
    "DELETE_LOCK": "Locked (delete)",
    "NO_LOCK": "No lock",
    "NOT_FOUND": "NSG not found",
    "LOCKS_UNKNOWN": "Could not read locks",
}
COLOUR_RANK = {"bad": 0, "warn": 1, "ok": 2}
ACCESS_COLS = ("nsg", "sub", "rg", "status", "locks", "deleted", "updated", "blocks", "access",
               "access_ok", "from")
ACCESS_HEADS = ("NSG", "Subscription", "Resource group", "Lock status", "Locks", "Rules deleted",
                "Rules updated", "Lock blocks?", "Your access", "Access OK?", "Matched by / report")
ACCESS_WIDTHS = (330, 200, 260, 140, 380, 95, 95, 100, 160, 100, 260)


def access_colour(r):
    if r["status"] in ("NOT_FOUND", "LOCKS_UNKNOWN") or r.get("multiple") or r.get("access_error"):
        return "warn"
    if blocks_change(r) or access_ok(r) is False:
        return "bad"
    if r["status"] in ("DELETE_LOCK", "READ_ONLY_LOCK"):
        return "warn"
    return "ok"


class AccessTab(ToolTab):
    title = "Access Checker"
    description = ("Check your access (edit / delete NSG rules) and resource locks by IP, CIDR, "
                   "NSG name or resource group, or from NSG IP Removal reports.")

    def build(self):
        from tkinter import filedialog
        self.root = self.app.root
        self.filedialog = filedialog
        self.results = []
        self.running = False
        self.sort_state = {"col": None, "reverse": False}
        mod = "Command" if IS_MAC else "Control"

        saved = load_settings().get("access")
        if saved is None:                       # first run: carry over the old script's settings
            try:
                with open(OLD_ACCESS_SETTINGS, encoding="utf-8") as f:
                    saved = json.load(f)
            except Exception:
                saved = {}
        files = saved.get("files") or ([saved["file"]] if saved.get("file") else [])
        self.files = [f for f in files if os.path.isfile(f)]
        self.file_var = tk.StringVar()
        self.sub_var = tk.StringVar(value=saved.get("subscription", ""))
        self._show_files()

        top = ttk.Frame(self)
        top.pack(fill="x")
        top.columnconfigure(1, weight=1)
        ttk.Label(top, text="Check").grid(row=0, column=0, sticky="nw", pady=4)
        box = ttk.Frame(top)
        box.grid(row=0, column=1, columnspan=3, sticky="ew", padx=(8, 0))
        box.columnconfigure(0, weight=1)
        self.input_txt = tk.Text(box, height=5, wrap="none", undo=True)
        self.input_txt.grid(row=0, column=0, sticky="ew")
        in_sb = ttk.Scrollbar(box, orient="vertical", command=self.input_txt.yview)
        in_sb.grid(row=0, column=1, sticky="ns")
        self.input_txt.configure(yscrollcommand=in_sb.set)
        self.input_txt.insert("1.0", saved.get("typed", ""))
        ttk.Label(box, foreground="gray",
                  text="One per line: IP (10.1.2.5), CIDR (10.1.0.0/16), NSG name or resource group name. "
                       "Each line is detected automatically.").grid(row=1, column=0, sticky="w", pady=(2, 0))

        ttk.Label(top, text="Subscription").grid(row=1, column=0, sticky="w", pady=4)
        self.sub_entry = ttk.Combobox(top, textvariable=self.sub_var)
        self.sub_entry.grid(row=1, column=1, sticky="ew", padx=8)
        ttk.Label(top, foreground="gray", text="Optional, name or ID. Blank = all subscriptions you can see"
                  ).grid(row=1, column=2, columnspan=2, sticky="w")

        ttk.Label(top, text="NSG list file").grid(row=2, column=0, sticky="w", pady=(4, 0))
        ttk.Entry(top, textvariable=self.file_var, state="readonly").grid(row=2, column=1, sticky="ew",
                                                                           padx=8, pady=(4, 0))
        ttk.Button(top, text="Browse...", command=self.pick_files).grid(row=2, column=2, pady=(4, 0))
        ttk.Button(top, text="Clear", command=self.clear_files).grid(row=2, column=3, padx=(6, 0), pady=(4, 0))
        ttk.Label(top, foreground="gray", justify="left",
                  text="Optional. Instead of typing, check every NSG in a CSV / Excel file: an NSG IP Removal "
                       "report, or any file with an 'nsg' column. With a report, its status column decides the "
                       "access needed (deleted rules need delete, edited rules need edit). Typed input and "
                       "files can be used together.").grid(row=3, column=1, columnspan=3, sticky="w", padx=8)
        self.file_hint = top.grid_slaves(row=3, column=1)[0]
        top.bind("<Configure>", lambda e: self.file_hint.configure(wraplength=max(300, e.width - 140)), add="+")

        btns = ttk.Frame(top)
        btns.grid(row=4, column=0, columnspan=4, sticky="w", pady=(10, 0))
        self.run_btn = ttk.Button(btns, text="Check", command=self.run, state="disabled")
        self.run_btn.pack(side="left")
        self.unlock_btn = ttk.Button(btns, text="Copy unlock list", state="disabled", command=self.copy_unlock)
        self.unlock_btn.pack(side="left", padx=8)
        self.access_btn = ttk.Button(btns, text="Copy access gaps", state="disabled", command=self.copy_access)
        self.access_btn.pack(side="left", padx=(0, 8))
        self.copy_btn = ttk.Button(btns, text="Copy results", state="disabled", command=self.copy_all)
        self.copy_btn.pack(side="left")
        self.export_btn = ttk.Button(btns, text="Export CSV", state="disabled", command=self.export_csv)
        self.export_btn.pack(side="left", padx=8)

        self.status_var = tk.StringVar(value="Waiting for Azure data...")
        self.status_lbl = ttk.Label(self, textvariable=self.status_var, padding=(0, 8, 0, 2))
        self.status_lbl.pack(fill="x")
        copy_key = "Cmd+C" if IS_MAC else "Ctrl+C"
        self.hint_lbl = ttk.Label(self, foreground="gray", padding=(0, 0, 0, 4),
                                  text=("Red = a lock or missing access blocks the change, amber = check, "
                                        "green = good to go.   Click Resource group to group by colour.   "
                                        f"Double-click to copy a cell, right-click for more, {copy_key} copies selected rows."))
        self.hint_lbl.pack(fill="x")
        self.bind("<Configure>", self._rewrap, add="+")

        frame = ttk.Frame(self)
        frame.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(frame, columns=ACCESS_COLS, show="headings", selectmode="extended")
        for c, h, w in zip(ACCESS_COLS, ACCESS_HEADS, ACCESS_WIDTHS):
            self.tree.heading(c, text=h, command=lambda c=c: self.sort_by(c))
            self.tree.column(c, width=w, minwidth=40, anchor="w", stretch=False)
        ysb = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        xsb = ttk.Scrollbar(frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=ysb.set, xscrollcommand=xsb.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        ysb.grid(row=0, column=1, sticky="ns")
        xsb.grid(row=1, column=0, sticky="ew")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        # Bright enough to read on both light and dark themes.
        self.tree.tag_configure("ok", foreground="#32b45a")
        self.tree.tag_configure("warn", foreground="#f79009")
        self.tree.tag_configure("bad", foreground="#f04438")

        self.menu = tk.Menu(self.root, tearoff=0)
        self.tree.bind("<Double-1>", self.on_double)
        for seq in ("<Button-3>", "<Button-2>", "<Control-Button-1>") if IS_MAC else ("<Button-3>",):
            self.tree.bind(seq, self.on_right)
        self.tree.bind(f"<{mod}-c>", lambda e: self.copy_rows(self.tree.selection()))
        self.tree.bind(f"<{mod}-C>", lambda e: self.copy_rows(self.tree.selection()))
        self.tree.bind(f"<{mod}-a>", lambda e: (self.tree.selection_set(self.tree.get_children()), "break")[1])

    def _rewrap(self, event):
        if event.widget is self:
            for lbl in (self.status_lbl, self.hint_lbl):
                lbl.configure(wraplength=max(300, event.width - 10))

    def on_data(self, store):
        self.sub_entry["values"] = sorted(store.sub_names.values(), key=str.lower)
        self.run_btn.config(state="disabled" if self.running else "normal")
        if not self.results:
            self.status_var.set("Type IPs, NSG names or resource groups (one per line), and / or pick "
                                "an NSG list file, then click Check.")

    # ---- report files ----

    def _show_files(self):
        fs = self.files
        if not fs:
            self.file_var.set("")
        elif len(fs) == 1:
            self.file_var.set(fs[0])
        else:
            self.file_var.set(f"{len(fs)} files: " + ", ".join(os.path.basename(f) for f in fs))

    def pick_files(self):
        start = os.path.dirname(self.files[0]) if self.files else DOCS
        ps = self.filedialog.askopenfilenames(
            title="Select one or more reports (Cmd/Ctrl+click to pick several)",
            initialdir=start if os.path.isdir(start) else None,
            filetypes=[("CSV or Excel", "*.csv *.xlsx"), ("All files", "*.*")])
        if ps:
            self.files[:] = [os.path.normpath(p) for p in self.root.tk.splitlist(ps)]
            self._show_files()

    def clear_files(self):
        self.files[:] = []
        self._show_files()

    # ---- sorting: click a heading to sort, click again to reverse ----

    def _sort_key(self, item, c):
        v = self.tree.set(item, c)
        tag = (self.tree.item(item, "tags") or ("ok",))[0]
        if c in ("deleted", "updated"):
            return (int(v or 0),)
        if c == "rg":
            return (COLOUR_RANK.get(tag, 9), v.lower(), self.tree.set(item, "nsg").lower())
        if c == "status":
            return (COLOUR_RANK.get(tag, 9), v.lower())
        return (v.lower(),)

    def sort_by(self, c):
        st = self.sort_state
        reverse = (not st["reverse"]) if st["col"] == c else False
        items = sorted(self.tree.get_children(""), key=lambda it: self._sort_key(it, c), reverse=reverse)
        for i, it in enumerate(items):
            self.tree.move(it, "", i)
        st.update(col=c, reverse=reverse)
        for col, h in zip(ACCESS_COLS, ACCESS_HEADS):
            self.tree.heading(col, text=h + ((" ▼" if reverse else " ▲") if col == c else ""))

    # ---- copy helpers ----

    def _rows_tsv(self, items):
        lines = ["\t".join(ACCESS_HEADS)]
        lines += ["\t".join(str(v) for v in self.tree.item(it, "values")) for it in items]
        return "\n".join(lines)

    def _cell_at(self, event):
        item, col = self.tree.identify_row(event.y), self.tree.identify_column(event.x)
        return (item, int(col[1:]) - 1) if item and col else (None, None)

    def copy_cell(self, item, idx):
        val = str(self.tree.item(item, "values")[idx])
        self.app.copy(val, f"Copied {ACCESS_HEADS[idx]}: {val[:60]}" if val else f"Copied {ACCESS_HEADS[idx]} (empty)")

    def copy_rows(self, items):
        if items:
            self.app.copy(self._rows_tsv(items), f"Copied {len(items)} row(s)")
        return "break"

    def copy_column(self, idx):
        vals = [str(self.tree.item(it, "values")[idx]) for it in self.tree.get_children()]
        self.app.copy("\n".join(vals), f"Copied {ACCESS_HEADS[idx]} column ({len(vals)} values)")

    def copy_all(self):
        items = self.tree.get_children()
        if items:
            self.app.copy(self._rows_tsv(items), f"Copied all {len(items)} row(s)")

    def copy_unlock(self):
        self.app.copy(unlock_summary(self.results), "Copied unlock list, ready to send")

    def copy_access(self):
        self.app.copy(access_summary(self.results, self.app.store.user), "Copied access gaps, ready to send")

    def on_double(self, event):
        if self.tree.identify_region(event.x, event.y) != "cell":
            return None
        item, idx = self._cell_at(event)
        if item is not None:
            self.copy_cell(item, idx)
        return "break"

    def on_right(self, event):
        item, idx = self._cell_at(event)
        if item is None:
            return
        if item not in self.tree.selection():
            self.tree.selection_set(item)
        sel = self.tree.selection()
        m = self.menu
        m.delete(0, "end")
        m.add_command(label=f"Copy cell ({ACCESS_HEADS[idx]})", command=lambda: self.copy_cell(item, idx))
        m.add_command(label=f"Copy {len(sel)} selected row{'s' if len(sel) > 1 else ''}",
                      command=lambda: self.copy_rows(sel))
        m.add_command(label=f"Copy {ACCESS_HEADS[idx]} column", command=lambda: self.copy_column(idx))
        m.add_separator()
        m.add_command(label="Copy all results", command=self.copy_all)
        m.add_command(label="Copy unlock list", command=self.copy_unlock)
        m.add_command(label="Copy access gaps", command=self.copy_access)
        try:
            m.tk_popup(event.x_root, event.y_root)
        finally:
            m.grab_release()

    def export_csv(self):
        import csv
        p = self.filedialog.asksaveasfilename(title="Export results", defaultextension=".csv",
                                              initialdir=DOCS if os.path.isdir(DOCS) else None,
                                              initialfile="nsg_access_check.csv", filetypes=[("CSV", "*.csv")])
        if not p:
            return
        with open(p, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f)
            w.writerow(ACCESS_HEADS)
            for it in self.tree.get_children():
                w.writerow(self.tree.item(it, "values"))
        self.app.status_var.set(f"Exported to {p}")

    # ---- show results ----

    def _autofit(self):
        import tkinter.font as tkfont
        try:
            body = tkfont.nametofont(ttk.Style().lookup("Treeview", "font") or "TkDefaultFont")
        except tk.TclError:
            body = tkfont.nametofont("TkDefaultFont")
        head = tkfont.nametofont("TkHeadingFont")
        for i, c in enumerate(ACCESS_COLS):
            width = head.measure(ACCESS_HEADS[i] + " ▲") + 24
            for it in self.tree.get_children():
                width = max(width, body.measure(str(self.tree.item(it, "values")[i])) + 24)
            self.tree.column(c, width=min(width, 520))

    def show(self, results):
        tree = self.tree
        tree.delete(*tree.get_children())
        self.sort_state.update(col=None, reverse=False)
        for c, h in zip(ACCESS_COLS, ACCESS_HEADS):
            tree.heading(c, text=h)
        for r in results:
            blocks = blocks_change(r)
            status = ACCESS_STATUS_TEXT[r["status"]] + (f" ({r['dup_note']})" if r.get("dup_note") else "")
            tree.insert("", "end", tags=(access_colour(r),), values=(
                r["nsg"], r["subscription"], r["resourceGroup"], status, describe_locks(r),
                "" if r.get("typed") else r["deleted"], "" if r.get("typed") else r["updated"],
                ("" if r["status"] == "NOT_FOUND" else "Yes" if blocks else "No"), describe_access(r),
                {True: "Yes", False: f"No, missing {missing_text(r)}", None: ""}[access_ok(r)],
                ", ".join(r.get("sources", []))))
        self._autofit()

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
        if self.app.store.user:
            msg += f"  (Checked as {self.app.store.user})"
        dups = len({r["nsg"].lower() for r in results if r.get("multiple")})
        if dups:
            msg += f"  {dups} duplicate NSG name(s), see amber rows."
        self.status_var.set(msg)
        for b in (self.copy_btn, self.export_btn, self.unlock_btn, self.access_btn):
            b.configure(state="normal" if results else "disabled")
        tree.focus_set()

    # ---- run ----

    def run(self):
        if self.running:
            return
        typed = self.input_txt.get("1.0", "end").strip()
        sub = self.sub_var.get().strip()
        files = [f for f in self.files if os.path.isfile(f)]
        if not typed and not files:
            messagebox.showwarning("Nothing to check", "Type an IP, NSG name or resource group, or pick an NSG list file.")
            return
        items, problems = read_many_reports(files) if files else ([], [])
        if problems:
            messagebox.showwarning("Some files were skipped", "\n".join(problems))
        if files and not items and not typed:
            messagebox.showwarning("No NSGs", "No NSG names found in the selected file(s).")
            return
        save_settings("access", {"files": files, "typed": typed, "subscription": sub})

        self.running = True
        self.run_btn.configure(state="disabled")
        self.tree.delete(*self.tree.get_children())
        self.status_var.set("Asking Azure...")

        def progress(msg):
            self.app.call_soon(self.status_var.set, msg)

        self.app.run_bg(lambda: access_lookup(items, progress, typed=typed, sub=sub), self._finish)

    def _finish(self, results, err):
        self.running = False
        self.run_btn.configure(state="normal")
        if err:
            self.status_var.set("Failed.")
            messagebox.showerror("Check failed", err[:1500])
            return
        self.results = results
        self.show(results)


# --------------------------------------------------------------------------
# Tab 2: Multihop Checker (ported from nsg_check_multihop_gui.py v4.2.1)
# Same decision logic as the original. Subnets, LBs, ASGs and peerings come
# from the shared store; NSG rules and route tables are read fresh per trace.
# --------------------------------------------------------------------------

_mh_cache = {}     # az call results, cleared at the start of every trace batch
_mh_notes = []     # warnings collected while tracing one check
_MH = {"store": None}


def note(msg):
    if msg not in _mh_notes:
        _mh_notes.append(msg)


def mh_az(args, quiet=False):
    """Cached az call for the tracer. Returns parsed JSON, or None on failure (noted)."""
    key = tuple(args)
    if key in _mh_cache:
        return _mh_cache[key]
    try:
        data = az(list(args[1:]) if args and args[0] == "az" else list(args))
    except AzError as e:
        if not quiet:
            note("Azure call failed: " + " ".join(args[:6]) + " ... " + str(e)[:200])
        return None
    _mh_cache[key] = data
    return data


def mh_clear_cache():
    _mh_cache.clear()


def get_peered_vnet_names(row):
    """Connected peerings of the VNet in `row`, as lowercase VNet names. Read from the
    shared store (no az call). Falls back to az only if the VNet is not in the store."""
    store = _MH["store"]
    vnet = store.vnet_by_id(row.get("VNetId")) if store else None
    if vnet is not None:
        names = set()
        for p in vnet.get("peerings") or []:
            props = p.get("properties") or {}
            if props.get("peeringState") != "Connected":
                continue
            remote_id = (props.get("remoteVirtualNetwork") or {}).get("id", "")
            remote = store.vnet_by_id(remote_id)
            names.add((remote["name"] if remote else _last(remote_id)).lower())
        return names
    vnet_name, resource_group = row["VNetName"], row["ResourceGroup"]
    cmd = ["az", "network", "vnet", "peering", "list",
           "--resource-group", resource_group, "--vnet-name", vnet_name]
    if row.get("SubscriptionId"):
        cmd += ["--subscription", row["SubscriptionId"]]
    data = mh_az(cmd)
    if data is None:
        note(f"Could not list peerings for VNet '{vnet_name}' (resource group '{resource_group}'). "
             "Only same-VNet and explicit CIDR rules were checked for that hop.")
        data = []
    return {p.get("remoteVirtualNetwork", {}).get("id", "").split("/")[-1].lower()
            for p in data if p.get("peeringState") == "Connected"}

def parse_ports(text):
    """'443', '8000-8100', '80,443,8000-8100', '*' -> sorted merged [(lo, hi)]."""
    t = (text or "").strip().lower()
    if not t:
        raise ValueError("Enter a port, a range like 8000-8100, a list like 80,443, or *")
    if t in ("*", "any"):
        return [(0, 65535)]
    t = re.sub(r"\s*-\s*", "-", t)
    out = []
    for part in re.split(r"[,\s]+", t):
        if not part:
            continue
        m = re.fullmatch(r"(\d+)(?:-(\d+))?", part)
        if not m:
            raise ValueError(f"'{part}' is not a valid port or range")
        lo = int(m.group(1))
        hi = int(m.group(2)) if m.group(2) else lo
        if lo > hi:
            raise ValueError(f"Range {part} starts higher than it ends")
        if hi > 65535:
            raise ValueError(f"Port {hi} is above 65535")
        out.append((lo, hi))
    if not out:
        raise ValueError("Enter at least one port")
    return ports_union(out)


def ports_union(ivs):
    out = []
    for lo, hi in sorted(ivs):
        if out and lo <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return out


def ports_subtract(a, b):
    """Parts of intervals a that are not covered by intervals b."""
    result = []
    b = ports_union(b)
    for lo, hi in ports_union(a):
        cur = lo
        for blo, bhi in b:
            if bhi < cur or blo > hi:
                continue
            if blo > cur:
                result.append((cur, blo - 1))
            cur = max(cur, bhi + 1)
            if cur > hi:
                break
        if cur <= hi:
            result.append((cur, hi))
    return result


def fmt_ports(ivs):
    if ivs == [(0, 65535)] or ivs == [(1, 65535)]:
        return "any port"
    return ", ".join(str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in ivs)


def split_intervals(ivs, cuts):
    """Splits intervals at every cut point c (a new piece starts at c)."""
    cuts = sorted(set(cuts))
    out = []
    for lo, hi in ivs:
        start = lo
        for c in cuts:
            if start < c <= hi:
                out.append((start, c - 1))
                start = c
        out.append((start, hi))
    return out


def group_by_key(keyed):
    """[(lo, hi, key)] -> [(key, merged_intervals)] in first-seen order."""
    groups = {}
    for lo, hi, key in keyed:
        groups.setdefault(key, []).append((lo, hi))
    return [(k, ports_union(v)) for k, v in groups.items()]


def rule_cuts(rule):
    """Port boundaries a rule introduces (so a range can be split where rules change)."""
    ranges = []
    if rule.get("destinationPortRange"):
        ranges.append(rule["destinationPortRange"])
    ranges += (rule.get("destinationPortRanges") or [])
    cuts = []
    for rg in ranges:
        try:
            if rg == "*":
                continue
            if "-" in rg:
                lo, hi = rg.split("-")
                cuts += [int(lo), int(hi) + 1]
            elif rg.isdigit():
                cuts += [int(rg), int(rg) + 1]
        except ValueError:
            continue
    return cuts


def port_matches(rule, port):
    ranges = []
    if rule.get("destinationPortRange"):
        ranges.append(rule["destinationPortRange"])
    ranges += (rule.get("destinationPortRanges") or [])
    for rg in ranges:
        if rg == "*":
            return True
        if "-" in rg:
            lo, hi = rg.split("-")
            if int(lo) <= int(port) <= int(hi):
                return True
        elif rg.isdigit() and int(rg) == int(port):
            return True
    return False


# --------------------------------------------------------------------------
# Network logic (same decisions as nsg_check_multihop_universal.py)

def asg_matches(rule, asg_field, ip, asg_membership):
    asg_refs = rule.get(asg_field) or []
    ip_asgs = asg_membership.get(ip, set())
    if not asg_refs or not ip_asgs:
        return False
    return any(ref.get("id", "").lower() in ip_asgs for ref in asg_refs)


def get_route_table(route_table_id):
    if not route_table_id:
        return None
    return mh_az(["az", "network", "route-table", "show", "--ids", route_table_id])


def find_matching_route(route_table, dst_ip):
    if not route_table:
        return None
    target = ipaddress.ip_address(dst_ip)
    best, best_len = None, -1
    for route in (route_table.get("routes") or []):
        prefix = route.get("addressPrefix")
        if not prefix:
            continue
        try:
            net = ipaddress.ip_network(prefix, strict=False)
        except ValueError:
            continue
        if target in net and net.prefixlen > best_len:
            best, best_len = route, net.prefixlen
    return best


def ip_matches(rule, ip, prefix_field, prefixes_field, ip_owner_row, self_vnet_name, get_peered_names):
    values = []
    if rule.get(prefix_field):
        values.append(rule[prefix_field])
    values += (rule.get(prefixes_field) or [])
    target = ipaddress.ip_address(ip)
    is_private = target.is_private
    for v in values:
        if v == "*":
            return True
        if v in ("Internet", "AzureCloud"):
            if ip_owner_row is None and not is_private:
                return True
            continue
        if v == "VirtualNetwork":
            if ip_owner_row is None:
                continue
            owner_vnet = ip_owner_row["VNetName"]
            if owner_vnet == self_vnet_name or owner_vnet.lower() in get_peered_names():
                return True
            continue
        try:
            if target in ipaddress.ip_network(v, strict=False):
                return True
        except ValueError:
            continue
    return False


def evaluate_rules(rules, protocol, port, src_ip, src_row, dst_ip, dst_owner_row,
                   self_vnet, get_peered_names, asg):
    """First matching rule for one specific port."""
    for r in rules:
        if r["protocol"].lower() not in ("*", protocol.lower()):
            continue
        if not port_matches(r, port):
            continue
        src_addr = ip_matches(r, src_ip, "sourceAddressPrefix", "sourceAddressPrefixes",
                              src_row, self_vnet, get_peered_names)
        src_asg = asg_matches(r, "sourceApplicationSecurityGroups", src_ip, asg)
        dst_addr = ip_matches(r, dst_ip, "destinationAddressPrefix", "destinationAddressPrefixes",
                              dst_owner_row, self_vnet, get_peered_names)
        dst_asg = asg_matches(r, "destinationApplicationSecurityGroups", dst_ip, asg)
        if not (src_addr or src_asg) or not (dst_addr or dst_asg):
            continue
        via = []
        if src_asg and not src_addr:
            via.append("source ASG")
        if dst_asg and not dst_addr:
            via.append("destination ASG")
        return {"access": r["access"].upper(), "rule": r["name"],
                "priority": r["priority"], "via": via}
    return {"access": "DENY", "rule": None, "priority": None, "via": []}


def seg_text(access, rule, priority, via):
    if rule is None:
        return "no matching rule (default deny)"
    s = f'rule "{rule}" (priority {priority})'
    if via:
        s += f", matched via {', '.join(via)}"
    return s


def check_nsg_ports(nsg_row, direction, src_ip, src_row, dst_ip, dst_row, dst_is_external,
                    ports, protocol, asg):
    """
    Checks one NSG for a set of ports. Returns a list of segments, one per
    distinct outcome, e.g. [ALLOW for 8000-8049, DENY for 8050-8100].
    """
    if nsg_row["NSG_Name"] == "NO NSG ATTACHED":
        return [{"ports": ports, "access": "NONSG", "rule": None, "priority": None,
                 "via": [], "text": "No NSG attached, not restricted here"}]
    nsg = mh_az(["az", "network", "nsg", "show", "--ids", nsg_row["NSG_Id"]])
    if nsg is None:
        return [{"ports": ports, "access": "ERROR", "rule": None, "priority": None,
                 "via": [], "text": "Could not read this NSG's rules"}]
    self_vnet = nsg_row["VNetName"]
    peered = {}

    def get_peered_names():
        if "v" not in peered:
            peered["v"] = get_peered_vnet_names(nsg_row)
        return peered["v"]

    rules = (nsg.get("securityRules") or []) + (nsg.get("defaultSecurityRules") or [])
    rules = [r for r in rules if r["direction"].lower() == direction]
    rules.sort(key=lambda r: r["priority"])
    cuts = []
    for r in rules:
        cuts += rule_cuts(r)
    owner = None if dst_is_external else dst_row
    keyed = []
    for lo, hi in split_intervals(ports, cuts):
        res = evaluate_rules(rules, protocol, lo, src_ip, src_row, dst_ip, owner,
                             self_vnet, get_peered_names, asg)
        keyed.append((lo, hi, (res["access"], res["rule"], res["priority"], tuple(res["via"]))))
    segs = []
    for key, ivs in group_by_key(keyed):
        access, rule, prio, via = key
        segs.append({"ports": ivs, "access": access, "rule": rule, "priority": prio,
                     "via": list(via), "text": seg_text(access, rule, prio, via)})
    return segs


def can_reach_directly(current_row, dst_row):
    if current_row["VNetName"] == dst_row["VNetName"]:
        return True
    return dst_row["VNetName"].lower() in get_peered_vnet_names(current_row)


def lb_partitions(lb, ports, protocol):
    """
    Splits the ports by which Load Balancing Rule covers them and reports, for
    each group: ("floating_on" | "floating_off" | "unknown", backend IPs).
    Returns [{"ports": [...], "status": ..., "backend_ips": [...] or None}]
    """
    lb_full = mh_az(["az", "resource", "show", "--ids", lb["LBId"]])
    if not lb_full:
        return [{"ports": ports, "status": "unknown", "backend_ips": None}]
    usable = []
    for r in (lb_full.get("properties", {}).get("loadBalancingRules", []) or []):
        props = r.get("properties", r)
        proto = str(props.get("protocol", "")).lower()
        if protocol != "*" and proto not in (protocol.lower(), "all", "*"):
            continue
        usable.append(props)
    cuts = []
    for props in usable:
        try:
            n = int(props.get("frontendPort"))
        except (TypeError, ValueError):
            continue
        if n > 0:
            cuts += [n, n + 1]
    keyed = []
    for lo, hi in split_intervals(ports, cuts):
        match = None
        for i, props in enumerate(usable):
            fp = props.get("frontendPort")
            # HA Ports rules cover every port at once, represented as frontend port 0.
            if fp in (0, "0", None) or str(fp) == str(lo):
                match = i
                break
        keyed.append((lo, hi, match))
    out = []
    for key, ivs in group_by_key(keyed):
        if key is None:
            out.append({"ports": ivs, "status": "unknown", "backend_ips": None})
            continue
        props = usable[key]
        if props.get("enableFloatingIP"):
            out.append({"ports": ivs, "status": "floating_on", "backend_ips": None})
            continue
        ips = backend_ips_for_rule(props)
        if ips:
            out.append({"ports": ivs, "status": "floating_off", "backend_ips": ips})
        else:
            out.append({"ports": ivs, "status": "unknown", "backend_ips": None})
    return out


def backend_ips_for_rule(props):
    pool_id = (props.get("backendAddressPool") or {}).get("id")
    if not pool_id:
        return []
    pool = mh_az(["az", "resource", "show", "--ids", pool_id])
    if not pool:
        return []
    pp = pool.get("properties", {}) or {}
    ips = []
    # NIC-based backend pool (VMs/VMSS in the same VNet as the LB).
    for cfg in (pp.get("backendIPConfigurations", []) or []):
        res = mh_az(["az", "resource", "show", "--ids", cfg["id"]])
        ip = (res or {}).get("properties", {}).get("privateIPAddress")
        if ip:
            ips.append(ip)
    # IP-based backend pool (plain addresses, no NIC resource in this subscription).
    for addr in (pp.get("loadBalancerBackendAddresses", []) or []):
        ip = (addr.get("properties") or {}).get("ipAddress")
        if ip:
            ips.append(ip)
    return ips


class Tracer:
    """Walks the path and collects it as plain data the GUI can draw."""

    def __init__(self, data, src_ip, dst_ip, protocol, max_hops):
        self.rows = data.subnets
        self.lb_rows = data.lb_rows
        self.asg = data.asg
        self.src_ip, self.dst_ip = src_ip, dst_ip
        self.protocol, self.max_hops = protocol, max_hops
        self.src_row = find_subnet(src_ip, self.rows)
        self.dst_row = find_subnet(dst_ip, self.rows)
        self.dst_ext = self.dst_row is None
        self.paths = []

    # ---- helpers ---------------------------------------------------------

    def _where(self, row):
        return f"{row['VNetName']} / {row['SubnetName']}"

    def _finish(self, hops, tags, ports, reached=True, incomplete=False):
        if self.dst_ext:
            sub = "External (not in any known Azure subnet)"
        else:
            sub = self._where(self.dst_row)
        end = {"kind": "end", "role": "destination", "title": f"Destination {self.dst_ip}",
               "sub": sub, "reached": reached}
        self.paths.append({"tags": list(tags), "hops": self._restrict(hops, ports) + [end],
                           "incomplete": incomplete, "reached": reached})

    @staticmethod
    def _restrict(hops, ports):
        """Keeps only the part of each NSG result that applies to this path's ports."""
        out = []
        for c in hops:
            if c["kind"] != "hop":
                out.append(c)
                continue
            segs = []
            for s in c["segments"]:
                inter = ports_subtract(s["ports"], ports_subtract(s["ports"], ports))
                if inter:
                    segs.append(dict(s, ports=inter))
            out.append(dict(c, segments=segs or c["segments"]))
        return out

    def _msg(self, level, text):
        return {"kind": "msg", "level": level, "text": text}

    def _hop_card(self, num, row, direction, segs, role="hop", footnote=None):
        return {"kind": "hop", "num": num, "nsg": row["NSG_Name"], "sub": self._where(row),
                "direction": direction, "segments": segs, "role": role, "footnote": footnote}

    def _check(self, row, direction, dst_ip, dst_row, dst_ext, ports):
        return check_nsg_ports(row, direction, self.src_ip, self.src_row, dst_ip, dst_row,
                               dst_ext, ports, self.protocol, self.asg)

    def _group(self, ips):
        groups, unresolved = {}, []
        for ip in ips:
            row = find_subnet(ip, self.rows)
            if not row:
                unresolved.append(ip)
                continue
            key = (row["VNetName"], row["SubnetName"])
            groups.setdefault(key, {"row": row, "ips": []})["ips"].append(ip)
        return list(groups.values()), unresolved

    def _resolve(self, ip, ports):
        """If ip is a Load Balancer frontend, split ports by Floating IP setting."""
        lbs = [r for r in self.lb_rows if r.get("PrivateIP") == ip]
        if not lbs:
            return [{"ports": ports, "ips": [ip], "substituted": False,
                     "note": None, "level": "info", "tag": None}]
        lb = lbs[0]
        parts = lb_partitions(lb, ports, self.protocol)
        many = len(parts) > 1
        out = []
        for p in parts:
            label = fmt_ports(p["ports"])
            pre = f"{ip} is the frontend IP of Load Balancer '{lb['LBName']}'"
            pre += f" (ports {label}). " if many else ". "
            tag = f"Ports {label}" if many else None
            if p["status"] == "floating_on":
                out.append({"ports": p["ports"], "ips": [ip], "substituted": False, "level": "info",
                            "tag": tag, "note": pre + "Floating IP is ON for the matching rule, so "
                            "the NSG sees this frontend IP. Checked as given."})
            elif p["status"] == "floating_off":
                out.append({"ports": p["ports"], "ips": p["backend_ips"], "substituted": True,
                            "level": "info", "tag": tag,
                            "note": pre + "Floating IP is OFF for the matching rule, so the NSG sees "
                            f"the backend IP(s) {', '.join(p['backend_ips'])}. Checked those instead."})
            else:
                out.append({"ports": p["ports"], "ips": [ip], "substituted": False, "level": "warn",
                            "tag": tag, "note": pre + "Could not determine the Floating IP setting "
                            "(no matching load balancing rule, possibly an Inbound NAT rule, which "
                            "is not checked). Verify manually."})
        return out

    # ---- trace -----------------------------------------------------------

    def run(self, ports):
        src = {"kind": "end", "role": "source", "title": f"Source {self.src_ip}",
               "sub": self._where(self.src_row), "reached": True}
        self._trace_hop(self.src_row, [src], [], ports, 1, frozenset(), True)

    def _final_destination(self, hops, tags, ports, hop_num):
        dst_row = self.dst_row
        for part in self._resolve(self.dst_ip, ports):
            h, t = list(hops), list(tags)
            if part["note"]:
                h.append(self._msg(part["level"], part["note"]))
            if part["tag"]:
                t.append(part["tag"])
            if not part["substituted"]:
                segs = self._check(dst_row, "inbound", self.dst_ip, dst_row, False, part["ports"])
                h.append(self._hop_card(hop_num, dst_row, "Inbound", segs, role="destination"))
                self._finish(h, t, part["ports"])
                continue
            groups, unresolved = self._group(part["ips"])
            for ip in unresolved:
                h.append(self._msg("warn", f"Could not resolve backend IP {ip} to a known "
                                           "subnet, skipping its inbound check."))
            if not groups:
                self._finish(h, t, part["ports"], reached=False, incomplete=True)
                continue
            for g in groups:
                h2, t2 = list(h), list(t)
                ips = g["ips"]
                if len(ips) > 1:
                    h2.append(self._msg("info", f"{', '.join(ips)} share the same subnet/NSG, "
                                                "the result below applies to all of them."))
                t2.append("Backend " + ", ".join(ips))
                segs = self._check(g["row"], "inbound", ips[0], g["row"], False, part["ports"])
                h2.append(self._hop_card(hop_num, g["row"], "Inbound", segs, role="destination"))
                self._finish(h2, t2, part["ports"], incomplete=bool(unresolved))

    def _trace_hop(self, current, hops, tags, ports, hop_num, visited, is_first):
        key = (current["SubnetName"], current["VNetName"])
        if key in visited:
            hops = hops + [self._msg("warn", f"Routing loop detected at '{current['SubnetName']}', "
                                             "stopping the trace.")]
            self._finish(hops, tags, ports, reached=False, incomplete=True)
            return
        visited = visited | {key}
        if hop_num > self.max_hops:
            hops = hops + [self._msg("warn", f"Stopped after {self.max_hops} hops, destination not "
                                             "confirmed reached. The real path may be longer, or "
                                             "there may be a routing loop. Raise Max hops if you "
                                             "expect a longer path.")]
            self._finish(hops, tags, ports, reached=False, incomplete=True)
            return

        direction = "Outbound" if is_first else "Inbound"
        segs = self._check(current, direction.lower(), self.dst_ip, self.dst_row, self.dst_ext, ports)
        foot = None if is_first else ("NSG-only result. If this device runs its own firewall or "
                                      "inspection policy (e.g. Panorama), check that separately.")
        hops = hops + [self._hop_card(hop_num, current, direction, segs, footnote=foot)]

        # Reached the destination's own subnet.
        if not self.dst_ext and current["SubnetName"] == self.dst_row["SubnetName"] \
                and current["VNetName"] == self.dst_row["VNetName"]:
            if is_first:
                self._final_destination(hops, tags, ports, hop_num)
            else:
                self._finish(hops, tags, ports)
            return

        # Same or peered VNet: no more hops needed.
        if not self.dst_ext and can_reach_directly(current, self.dst_row):
            self._final_destination(hops, tags, ports, hop_num + 1)
            return

        route_table = get_route_table(current.get("RouteTableId"))
        route = find_matching_route(route_table, self.dst_ip)
        if not route:
            if self.dst_ext:
                if is_first:
                    hops = hops + [self._msg("info", "No further route table found, assuming this "
                                                     "hop can reach the internet directly.")]
                else:
                    hops = hops + [self._msg("info", "No further route table found here. Azure's "
                                                     "visibility ends at this point, whatever happens "
                                                     "next is up to this device's own policy "
                                                     "(e.g. Panorama).")]
                self._finish(hops, tags, ports)
            else:
                hops = hops + [self._msg("warn", f"No route found from '{current['SubnetName']}' toward "
                                                 f"{self.dst_ip}, and it is not in a peered VNet. The "
                                                 "path cannot be traced further.")]
                self._finish(hops, tags, ports, reached=False, incomplete=True)
            return

        nh = route.get("nextHopType")
        if nh == "VirtualAppliance":
            nva_ip = route.get("nextHopIpAddress")
            hops = hops + [self._msg("info", f"Route table sends traffic to a virtual appliance at "
                                             f"{nva_ip} (route \"{route.get('name')}\").")]
            if not nva_ip:
                hops = hops + [self._msg("warn", "No next-hop IP on this route, the trace stops here.")]
                self._finish(hops, tags, ports, reached=False, incomplete=True)
                return
            for part in self._resolve(nva_ip, ports):
                h, t = list(hops), list(tags)
                if part["note"]:
                    h.append(self._msg(part["level"], part["note"]))
                if part["tag"]:
                    t.append(part["tag"])
                groups, unresolved = self._group(part["ips"])
                for ip in unresolved:
                    h.append(self._msg("warn", f"Could not resolve {ip} to a known subnet, the "
                                               "trace stops here."))
                if not groups:
                    self._finish(h, t, part["ports"], reached=False, incomplete=True)
                    continue
                for g in groups:
                    h2, t2 = list(h), list(t)
                    if len(g["ips"]) > 1:
                        h2.append(self._msg("info", f"{', '.join(g['ips'])} share the same "
                                                    "subnet/NSG, the result below applies to all."))
                    elif len(part["ips"]) > 1 or len(groups) > 1:
                        h2.append(self._msg("info", f"Continuing the trace via {g['ips'][0]}."))
                        t2.append(f"via {g['ips'][0]}")
                    self._trace_hop(g["row"], h2, t2, part["ports"], hop_num + 1, visited, False)
            return

        if nh in ("VnetPeering", "VNetLocal"):
            if self.dst_ext:
                self._finish(hops, tags, ports)
            else:
                self._final_destination(hops, tags, ports, hop_num + 1)
            return
        if nh == "Internet":
            hops = hops + [self._msg("info", "Route table sends this traffic to the internet, no "
                                             "further Azure hops to trace.")]
            self._finish(hops, tags, ports)
            return
        hops = hops + [self._msg("warn", f"Route's next hop type is '{nh}', which this tool does "
                                         "not follow further.")]
        self._finish(hops, tags, ports, reached=False, incomplete=True)


def trace_check(data, src_ip, dst_ip, ports_text, protocol, max_hops):
    """Runs one check. Always returns a result dict, never raises for bad input."""
    res = {"src": src_ip, "dst": dst_ip, "ports_text": ports_text, "protocol": protocol,
           "ports": None, "error": None, "info": [], "paths": [], "notes": []}
    try:
        src_ip = str(ipaddress.ip_address(src_ip.strip()))
        dst_ip = str(ipaddress.ip_address(dst_ip.strip()))
    except ValueError:
        res["error"] = "Source and Destination must both be valid IP addresses."
        return res
    res["src"], res["dst"] = src_ip, dst_ip
    try:
        ports = parse_ports(ports_text)
    except ValueError as e:
        res["error"] = str(e)
        return res
    res["ports"] = ports
    del _mh_notes[:]
    _MH["store"] = data
    tracer = Tracer(data, src_ip, dst_ip, protocol, max_hops)
    if not tracer.src_row:
        res["error"] = f"Could not find source IP {src_ip} in any known subnet."
        return res
    if tracer.dst_ext:
        res["info"].append(f"Destination {dst_ip} is not in any known Azure subnet, treating it as external.")
    elif tracer.src_row["VNetName"] == tracer.dst_row["VNetName"]:
        res["info"].append("Source and destination are in the same VNet, no peering check needed.")
    tracer.run(ports)
    res["paths"] = tracer.paths
    res["notes"] = list(_mh_notes)
    return res


def path_verdict(path):
    if any(s["access"] == "DENY" for h in path["hops"] if h["kind"] == "hop" for s in h["segments"]):
        return "DENY"
    if path["incomplete"] or any(s["access"] == "ERROR" for h in path["hops"]
                                 if h["kind"] == "hop" for s in h["segments"]):
        return "INCOMPLETE"
    return "ALLOW"


def check_verdict(res):
    """Returns (verdict, summary, fix). verdict: ALLOW, DENY, PARTIAL, INCOMPLETE, ERROR."""
    if res.get("error"):
        return "ERROR", res["error"], ""
    denied, seen, incomplete = [], set(), False
    denied_ports = []
    for p in res["paths"]:
        if p["incomplete"]:
            incomplete = True
        for h in p["hops"]:
            if h["kind"] != "hop":
                continue
            for s in h["segments"]:
                if s["access"] == "ERROR":
                    incomplete = True
                if s["access"] == "DENY":
                    k = (h["nsg"], h["direction"], tuple(s["ports"]))
                    denied_ports += s["ports"]
                    if k not in seen:
                        seen.add(k)
                        denied.append((h["num"], h["nsg"], h["direction"], fmt_ports(s["ports"])))
    flow = f"{res['src']} -> {res['dst']}"
    proto = "any protocol" if res["protocol"] == "*" else res["protocol"]
    if denied:
        summary = "Blocked at " + "; ".join(
            f"hop {n} ({nsg}, {d}) for {pt}" for n, nsg, d, pt in denied[:4])
        if len(denied) > 4:
            summary += f"; and {len(denied) - 4} more"
        fix = "Add an Allow rule: " + "; ".join(
            f"{nsg} ({d}) for {flow}, {pt}/{proto}" for _n, nsg, d, pt in denied[:4])
        allowed = ports_subtract(res["ports"], denied_ports)
        if allowed:
            return "PARTIAL", summary + f". Allowed: {fmt_ports(allowed)}", fix
        return "DENY", summary, fix
    if incomplete:
        return "INCOMPLETE", ("No DENY found, but the trace could not be completed. "
                              "See the notes in the path below."), ""
    return "ALLOW", "ALLOW at every hop checked", ""


# --------------------------------------------------------------------------
# Plain-text output (copy / export)
# --------------------------------------------------------------------------

def card_text(card, ports_label=""):
    k = card["kind"]
    if k == "end":
        return f"{card['title']} ({card['sub']})"
    if k == "msg":
        return card["text"]
    parts = []
    for s in card["segments"]:
        name = {"NONSG": "NO NSG", "ERROR": "UNKNOWN"}.get(s["access"], s["access"])
        parts.append(f"{fmt_ports(s['ports'])}: {name}, {s['text']}")
    label = "Destination NSG" if card["role"] == "destination" else "NSG"
    return (f"Hop {card['num']} {label} {card['nsg']} ({card['sub']}), {card['direction']}: "
            + "; ".join(parts))


def result_text(res):
    verdict, summary, fix = check_verdict(res)
    proto = "any protocol" if res["protocol"] == "*" else res["protocol"]
    lines = [f"{res['src']} -> {res['dst']}  port(s) {res['ports_text']}/{proto}: {verdict}",
             summary]
    if fix:
        lines.append(fix)
    for i in res["info"]:
        lines.append("Note: " + i)
    many = len(res["paths"]) > 1
    for n, p in enumerate(res["paths"], 1):
        if many or p["tags"]:
            lines.append(f"-- Path {n}" + (": " + "; ".join(p["tags"]) if p["tags"] else "")
                         + f" ({path_verdict(p)})")
        for c in p["hops"]:
            lines.append("  " + card_text(c))
    for n in res["notes"]:
        lines.append("Note: " + n)
    return "\n".join(lines)


def parse_protocol(raw):
    cleaned = raw.strip().lower()
    if cleaned in ("", "tcp"):
        return "Tcp"
    if cleaned == "udp":
        return "Udp"
    if cleaned == "any":
        return "*"
    return None


DARK = {"card": "#2a2a2a", "text": "#e6e8eb", "sub": "#9aa0a8", "link": "#555555",
        "ok": "#32b45a", "okbg": "#173d25", "bad": "#f04438", "badbg": "#3a2323",
        "warn": "#f79009", "warnbg": "#3a2f16", "info": "#5b8def", "infobg": "#1c2a44",
        "infotext": "#9cc0ff", "gray": "#7a808a", "badtext": "#ff8a80"}
LIGHT = {"card": "#f0f1f3", "text": "#1f2328", "sub": "#57606a", "link": "#b6bcc4",
         "ok": "#1a7f37", "okbg": "#dcf5e3", "bad": "#cf222e", "badbg": "#fde8e8",
         "warn": "#9a6700", "warnbg": "#fff4d6", "info": "#0b5fff", "infobg": "#e6efff",
         "infotext": "#0a3d99", "gray": "#8c959f", "badtext": "#a40e26"}

PROTOCOLS = ("Tcp", "Udp", "Any")


class MultihopTab(ToolTab):
    title = "Multihop Checker"
    description = ("Trace source -> destination through route tables and peering, with every NSG "
                   "on the path shown as ALLOW or DENY.")

    def build(self):
        self.root = self.app.root
        self.in_rows = []           # input rows: {"w", "v"}
        self.results = []
        self.tracing = False
        self._wrap_labels = []
        self.wrap = 700
        self.pal = self._detect_palette()
        base = tkfont.nametofont("TkDefaultFont")
        self.f_bold = base.copy()
        self.f_bold.configure(weight="bold")
        self.f_small = base.copy()
        self.f_small.configure(size=max(base.cget("size") - 1, 8))
        self._build_ui()
        self.add_row(focus=False)

    def _detect_palette(self):
        try:
            bg = ttk.Style().lookup("TFrame", "background") or self.root.cget("bg")
            r, g, b = self.root.winfo_rgb(bg)
            lum = (0.299 * r + 0.587 * g + 0.114 * b) / 65535
            return DARK if lum < 0.5 else LIGHT
        except tk.TclError:
            return LIGHT

    def _build_ui(self):
        outer = self
        self.count_var = tk.StringVar(value="Checks")
        ttk.Label(outer, textvariable=self.count_var, font=self.f_bold).pack(anchor="w")

        holder = ttk.Frame(outer)
        holder.pack(fill="x", pady=(4, 6))
        self.holder = holder
        cbg = ttk.Style().lookup("TFrame", "background") or self.root.cget("bg")
        self.icanvas = tk.Canvas(holder, height=130, highlightthickness=0, yscrollincrement=12, bg=cbg)
        iscroll = ttk.Scrollbar(holder, orient="vertical", command=self.icanvas.yview)
        self.icanvas.configure(yscrollcommand=iscroll.set)
        self.icanvas.pack(side="left", fill="x", expand=True)
        iscroll.pack(side="right", fill="y")
        self.iframe = ttk.Frame(self.icanvas)
        self.icanvas.create_window((0, 0), window=self.iframe, anchor="nw")
        self.iframe.bind("<Configure>",
                         lambda e: self.icanvas.configure(scrollregion=self.icanvas.bbox("all")))
        for col, text in enumerate(("", "Source IP", "", "Destination IP", "Port(s)", "Protocol")):
            if text:
                ttk.Label(self.iframe, text=text, font=self.f_small).grid(
                    row=0, column=col, sticky="w", padx=(0, 6))
        self.root.bind_all("<MouseWheel>", self._on_mousewheel, add="+")
        self.root.bind_all("<Button-4>", self._on_mousewheel, add="+")
        self.root.bind_all("<Button-5>", self._on_mousewheel, add="+")

        bar = ttk.Frame(outer)
        bar.pack(fill="x", pady=(0, 10))
        ttk.Button(bar, text="+ Add check", command=lambda: self.add_row(focus=True)).pack(side="left")
        ttk.Button(bar, text="Clear all", command=self.clear_all).pack(side="left", padx=6)
        self.trace_btn = ttk.Button(bar, text="Trace", command=self.trace_all, state="disabled")
        self.trace_btn.pack(side="right")
        self.hops_var = tk.StringVar(value="10")
        ttk.Spinbox(bar, from_=1, to=30, width=4, textvariable=self.hops_var).pack(side="right", padx=(4, 12))
        ttk.Label(bar, text="Max hops:").pack(side="right")

        ttk.Label(outer, text="Results", font=self.f_bold).pack(anchor="w")
        self.cbg = cbg
        self.tab_canvases = []
        self.rnb = ttk.Notebook(outer)
        self.rnb.pack(fill="both", expand=True, pady=(4, 8))
        self._build_overview()
        for seq in ("<Button-3>", "<Button-2>", "<Control-Button-1>"):
            self.rnb.bind(seq, self._on_tab_menu)

        foot = ttk.Frame(outer)
        foot.pack(fill="x")
        ttk.Button(foot, text="Copy summary", command=self.copy_summary).pack(side="left")
        ttk.Button(foot, text="Export CSV", command=self.export_csv).pack(side="left", padx=6)
        self.info_var = tk.StringVar(value="Waiting for Azure data...")
        ttk.Label(foot, textvariable=self.info_var).pack(side="right")

    def on_data(self, store):
        if not self.tracing:
            self.trace_btn.config(state="normal")
        extra = f"  ({', '.join(store.warnings)})" if store.warnings else ""
        self.info_var.set(f"{len(store.subnets)} subnets loaded{extra}")

    # ---- tracing (background thread, results arrive one by one) ----------

    def trace_all(self):
        store = self.app.store
        if self.tracing or not store.loaded:
            return
        checks = []
        for r in self.in_rows:
            v = {k: x.get().strip() for k, x in r["v"].items()}
            if v["src"] or v["dst"]:
                checks.append(v)
        if not checks:
            self.info_var.set("Enter at least one check")
            return
        try:
            max_hops = max(1, min(30, int(self.hops_var.get())))
        except ValueError:
            max_hops = 10
        self._clear_results()
        self.tracing = True
        self.trace_btn.config(state="disabled")
        say = lambda text: self.app.call_soon(self.info_var.set, text)

        def work():
            mh_clear_cache()        # always read the current NSG rules, never a stale copy
            for i, c in enumerate(checks, 1):
                say(f"Tracing {i} of {len(checks)}: {c['src']} -> {c['dst']} ...")
                proto = parse_protocol(c["proto"]) or "Tcp"
                try:
                    res = trace_check(store, c["src"], c["dst"], c["port"], proto, max_hops)
                except Exception as e:      # never let one bad check kill the batch
                    import traceback
                    res = {"src": c["src"], "dst": c["dst"], "ports_text": c["port"],
                           "protocol": proto, "ports": None, "paths": [], "info": [],
                           "notes": [], "error": f"Unexpected error: {e}\n{traceback.format_exc(limit=3)}"}
                self.app.call_soon(self._on_result, res)
            return len(checks)

        self.app.run_bg(work, self._on_done)

    def _on_result(self, res):
        self.results.append(res)
        self._add_tab(res, len(self.results))

    def _on_done(self, n, err):
        self.tracing = False
        self.trace_btn.config(state="normal")
        if err:
            self.info_var.set("Trace failed")
            messagebox.showerror("Trace failed", err[:1500])
            return
        self.info_var.set(f"Done, {n} check(s) traced")
        self.rnb.select(1 if len(self.results) == 1 else 0)

    # ---- input rows / drawing / copy / export (unchanged from v4.2.1) ----

    def add_row(self, focus=False, values=None):
        vs = {"src": tk.StringVar(), "dst": tk.StringVar(),
              "port": tk.StringVar(value="443"), "proto": tk.StringVar(value="Tcp")}
        if values:
            for k, v in values.items():
                vs[k].set(v)
        w = {"num": ttk.Label(self.iframe, width=3, anchor="e")}
        w["src"] = ttk.Entry(self.iframe, textvariable=vs["src"], width=17)
        w["arrow"] = ttk.Label(self.iframe, text="->")
        w["dst"] = ttk.Entry(self.iframe, textvariable=vs["dst"], width=17)
        w["port"] = ttk.Entry(self.iframe, textvariable=vs["port"], width=16)
        w["proto"] = ttk.Combobox(self.iframe, textvariable=vs["proto"], values=PROTOCOLS,
                                  width=6, state="readonly")
        row = {"w": w, "v": vs}
        w["x"] = ttk.Button(self.iframe, text="x", width=3, command=lambda r=row: self.remove_row(r))
        for key in ("src", "dst", "port"):
            w[key].bind("<Return>", lambda e: self.trace_all())
        for v in vs.values():
            v.trace_add("write", lambda *a: self._update_count())
        self.in_rows.append(row)
        self._regrid()
        if focus:
            w["src"].focus_set()
            self.root.after_idle(lambda: self._sync_scroll(to="bottom"))

    def _regrid(self):
        order = ("num", "src", "arrow", "dst", "port", "proto", "x")
        for i, row in enumerate(self.in_rows, start=1):
            row["w"]["num"].config(text=f"{i}.")
            for col, key in enumerate(order):
                row["w"][key].grid(row=i, column=col, sticky="w", padx=(0, 6), pady=2)
        self._update_count()

    def remove_row(self, row):
        if len(self.in_rows) == 1:
            for v in row["v"].values():
                v.set("")
            row["v"]["port"].set("443")
            row["v"]["proto"].set("Tcp")
            return
        for wdg in row["w"].values():
            wdg.destroy()
        self.in_rows.remove(row)
        self._regrid()
        self.root.after_idle(lambda: self._sync_scroll())

    def clear_all(self):
        for row in self.in_rows[1:]:
            for wdg in row["w"].values():
                wdg.destroy()
        self.in_rows = self.in_rows[:1]
        for k, v in self.in_rows[0]["v"].items():
            v.set({"port": "443", "proto": "Tcp"}.get(k, ""))
        self._regrid()
        self._clear_results()
        self.in_rows[0]["w"]["src"].focus_set()
        self.root.after_idle(lambda: self._sync_scroll(to="top"))

    def _update_count(self):
        filled = sum(1 for r in self.in_rows if r["v"]["src"].get().strip() or r["v"]["dst"].get().strip())
        self.count_var.set(f"Checks ({filled})" if filled else "Checks")

    def _sync_scroll(self, to=None):
        self.icanvas.update_idletasks()
        self.icanvas.configure(scrollregion=self.icanvas.bbox("all"))
        if to == "top" or self.iframe.winfo_reqheight() <= self.icanvas.winfo_height():
            self.icanvas.yview_moveto(0)
        elif to == "bottom":
            self.icanvas.yview_moveto(1.0)
        else:
            self.icanvas.yview_moveto(min(self.icanvas.yview()[0], 1.0))

    def _scroll_target(self, x_root, y_root):
        w = self.root.winfo_containing(x_root, y_root)
        while w is not None:
            if w is self.holder:
                return self.icanvas
            if w in self.tab_canvases:
                return w
            w = w.master
        return None

    def _on_mousewheel(self, event):
        canvas = self._scroll_target(event.x_root, event.y_root)
        if canvas is None:
            return None
        if event.num == 4:
            units = -3
        elif event.num == 5:
            units = 3
        else:
            d = event.delta
            if d == 0:
                return None
            step = (abs(d) // 120) * 3 if abs(d) >= 120 else max(1, abs(d)) * 2
            units = -step if d > 0 else step
        canvas.yview_scroll(units, "units")
        return "break"

    def _build_overview(self):
        """First tab: one row per check, double-click a row to open its tab."""
        P = self.pal
        tab = ttk.Frame(self.rnb)
        self.rnb.add(tab, text="All checks")
        self.hint = ttk.Label(tab, foreground="gray", justify="left",
                              text="Enter a source, destination and port, then click Trace.\n"
                                   "Ports can be one port (443), a range (8000-8100), a list (80,443) or *.")
        self.hint.pack(anchor="w", padx=8, pady=8)
        cols = ("n", "src", "dst", "ports", "result", "detail")
        self.ov = ttk.Treeview(tab, columns=cols, show="headings", selectmode="browse")
        for key, title, width, stretch in (("n", "#", 36, False), ("src", "Source", 110, False),
                                           ("dst", "Destination", 110, False), ("ports", "Port(s)", 180, False),
                                           ("result", "Result", 100, False), ("detail", "Detail", 400, True)):
            self.ov.heading(key, text=title, anchor="w")
            self.ov.column(key, width=width, minwidth=width, stretch=stretch, anchor="w")
        for name, colr in (("ALLOW", P["ok"]), ("DENY", P["bad"]), ("PARTIAL", P["bad"]),
                           ("ERROR", P["bad"]), ("INCOMPLETE", P["warn"])):
            self.ov.tag_configure(name, foreground=colr)
        # Full detail of the selected row, since the Detail column can be cut off.
        self.ov_detail = tk.StringVar(value="")
        ttk.Label(tab, textvariable=self.ov_detail, wraplength=900, justify="left").pack(
            side="bottom", fill="x", padx=8, pady=(4, 6))
        ovs = ttk.Scrollbar(tab, orient="vertical", command=self.ov.yview)
        self.ov.configure(yscrollcommand=ovs.set)
        self.ov.pack(side="left", fill="both", expand=True)
        ovs.pack(side="right", fill="y")
        self.ov.bind("<<TreeviewSelect>>", self._on_overview_select)
        self.ov.bind("<Double-Button-1>", self._on_overview_open)
        self.ov.bind("<Return>", self._on_overview_open)

    def _on_overview_select(self, event=None):
        sel = self.ov.selection()
        if sel and 1 <= int(sel[0]) <= len(self.results):
            self.ov_detail.set(check_verdict(self.results[int(sel[0]) - 1])[1])
        else:
            self.ov_detail.set("")

    def _on_overview_open(self, event=None):
        sel = self.ov.selection()
        if sel:
            self.rnb.select(int(sel[0]))      # tab index == check number

    def _clear_results(self):
        self.results = []
        self._wrap_labels = []
        for tab_id in self.rnb.tabs()[1:]:
            tab = self.root.nametowidget(tab_id)
            self.rnb.forget(tab_id)
            tab.destroy()
        self.tab_canvases = []
        self.ov.delete(*self.ov.get_children())
        self.ov_detail.set("")
        self.hint.pack(anchor="w", padx=8, pady=8, before=self.ov)
        self.rnb.select(0)

    def _on_tab_resize(self, canvas, win, event):
        canvas.itemconfigure(win, width=event.width)
        self.wrap = max(240, event.width - 40)
        alive = []
        for lbl, off in self._wrap_labels:
            try:
                lbl.config(wraplength=max(120, self.wrap - off))
                alive.append((lbl, off))
            except tk.TclError:
                pass
        self._wrap_labels = alive

    def _add_tab(self, res, n):
        verdict, summary, _fix = check_verdict(res)
        tab = ttk.Frame(self.rnb)
        canvas = tk.Canvas(tab, highlightthickness=0, yscrollincrement=14, bg=self.cbg)
        sb = ttk.Scrollbar(tab, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=sb.set)
        canvas.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        inner = ttk.Frame(canvas)
        win = canvas.create_window((0, 0), window=inner, anchor="nw")
        inner.bind("<Configure>", lambda e, c=canvas: c.configure(scrollregion=c.bbox("all")))
        canvas.bind("<Configure>", lambda e, c=canvas, w=win: self._on_tab_resize(c, w, e))
        self.tab_canvases.append(canvas)
        self.rnb.add(tab, text=f"{n}  {verdict}")
        self._add_block(res, inner)
        # Overview row.
        self.hint.pack_forget()
        proto = "Any" if res["protocol"] == "*" else res["protocol"]
        self.ov.insert("", "end", iid=str(n), tags=(verdict,),
                       values=(n, res["src"], res["dst"], f"{res['ports_text']}/{proto}",
                               verdict, summary.replace("\n", " ")))

    def _on_tab_menu(self, event):
        try:
            idx = self.rnb.index(f"@{event.x},{event.y}")
        except tk.TclError:
            return None
        if idx < 1 or idx > len(self.results):
            return None
        res = self.results[idx - 1]
        menu = tk.Menu(self.root, tearoff=0)
        menu.add_command(label="Copy this check", command=lambda: self._copy(result_text(res), "Copied check"))
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()
        return "break"

    def _lbl(self, parent, text, bg, fg, offset, bold=False, small=False, **kw):
        """
        Read-only text you can highlight and copy (drag, double-click a word,
        triple-click a line, Cmd/Ctrl+C). It is a Text widget that grows to fit
        its wrapped content, not a Label, because Labels can't be selected.
        """
        font = self.f_bold if bold else (self.f_small if small else tkfont.nametofont("TkDefaultFont"))
        t = tk.Text(parent, bg=bg, fg=fg, font=font, wrap="word", height=1, width=1,
                    borderwidth=0, highlightthickness=0, padx=0, pady=0, relief="flat",
                    cursor="xterm", insertwidth=0, takefocus=0, exportselection=False)
        t._font = font
        t.insert("1.0", text)

        def keys(e):
            # Allow copy / select-all and navigation, block anything that edits.
            if (e.state & 0x4 or e.state & 0x8) and e.keysym.lower() in ("c", "a"):
                return None
            if e.keysym in ("Left", "Right", "Up", "Down", "Home", "End", "Prior", "Next",
                            "Shift_L", "Shift_R", "Control_L", "Control_R", "Meta_L", "Meta_R"):
                return None
            return "break"

        t.bind("<Key>", keys)
        for ev in ("<<Paste>>", "<<Cut>>"):
            t.bind(ev, lambda e: "break")
        t._fit_pending = False
        t._fit_width = -1

        def on_configure(e, w=t):
            # Re-fit only when the WIDTH changed. A height change must never
            # trigger another fit, or resizing would loop forever.
            if e.width != w._fit_width and not w._fit_pending:
                w._fit_pending = True
                w.after_idle(self._fit_text, w)

        t.bind("<Configure>", on_configure)
        t.bind("<FocusOut>", lambda e, w=t: w.tag_remove("sel", "1.0", "end"))
        return t

    @staticmethod
    def _wrapped_lines(font, text, width):
        """How many lines `text` takes when word-wrapped to `width` pixels."""
        total = 0
        for para in text.split("\n"):
            cur, lines = "", 1
            for word in para.split(" "):
                trial = word if not cur else cur + " " + word
                if font.measure(trial) <= width:
                    cur = trial
                    continue
                if cur:                         # start a new line with this word
                    lines += 1
                cur = word
                while font.measure(cur) > width and len(cur) > 1:   # very long word
                    k = max(1, int(len(cur) * width / max(font.measure(cur), 1)))
                    cur = cur[k:]
                    lines += 1
            total += lines
        return total

    def _fit_text(self, t):
        """Sets the Text height to the number of wrapped lines it needs.
        Done with plain font measurement (no Tk 'count -displaylines', which has
        crashed some macOS Tk builds)."""
        t._fit_pending = False
        try:
            width = t.winfo_width()
            if width < 30:
                return                          # not laid out yet
            t._fit_width = width
            n = self._wrapped_lines(t._font, t.get("1.0", "end-1c"), int(width * 0.97) - 2)
            if n != int(t.cget("height")):
                t.configure(height=n)
        except (tk.TclError, AttributeError, ValueError):
            pass

    def _box(self, parent, edge, bg, indent=14):
        outer = tk.Frame(parent, bg=bg)
        tk.Frame(outer, bg=edge, width=5).pack(side="left", fill="y")
        inner = tk.Frame(outer, bg=bg)
        inner.pack(side="left", fill="both", expand=True, padx=10, pady=6)
        outer.pack(fill="x", padx=(indent, 4))
        return outer, inner

    def _tag(self, parent, access, bg):
        P = self.pal
        name, fg, tbg = {
            "ALLOW": ("ALLOW", P["ok"], P["okbg"]),
            "DENY": ("DENY", P["bad"], P["badbg"]),
            "NONSG": ("NO NSG", P["ok"], P["okbg"]),
            "ERROR": ("UNKNOWN", P["warn"], P["warnbg"]),
        }[access]
        return tk.Label(parent, text=f" {name} ", bg=tbg, fg=fg, font=self.f_bold)

    def _link(self, parent):
        tk.Frame(parent, bg=self.pal["link"], width=2, height=10).pack(anchor="w", padx=(26, 0))

    def _add_block(self, res, parent):
        P = self.pal
        verdict, summary, fix = check_verdict(res)
        colors = {"ALLOW": (P["ok"], P["okbg"]), "DENY": (P["bad"], P["badbg"]),
                  "PARTIAL": (P["bad"], P["badbg"]), "INCOMPLETE": (P["warn"], P["warnbg"]),
                  "ERROR": (P["bad"], P["badbg"])}
        fg, bg = colors[verdict]
        block = ttk.Frame(parent)
        block.pack(fill="x", pady=(4, 16), padx=4)

        banner = tk.Frame(block, bg=bg, highlightbackground=fg, highlightthickness=1)
        banner.pack(fill="x")
        proto = "any protocol" if res["protocol"] == "*" else res["protocol"]
        label = {"PARTIAL": "PARTIALLY BLOCKED"}.get(verdict, verdict)
        head = f"{label}   {res['src']} -> {res['dst']}   port(s) {res['ports_text']} / {proto}"
        self._lbl(banner, head, bg, fg, 40, bold=True).pack(fill="x", padx=12, pady=(8, 2))
        self._lbl(banner, summary, bg, P["text"], 40).pack(fill="x", padx=12, pady=(0, 2 if fix else 8))
        if fix:
            self._lbl(banner, fix, bg, P["badtext"], 40).pack(fill="x", padx=12, pady=(0, 8))
        self._bind_menu(banner, lambda e, r=res: self._menu(e, None, r))

        chain = ttk.Frame(block)
        chain.pack(fill="x", pady=(8, 0))
        for text in res["info"]:
            self._msg_card(chain, {"level": "info", "text": text})
        many = len(res["paths"]) > 1
        for n, path in enumerate(res["paths"], 1):
            if many or path["tags"]:
                pv = path_verdict(path)
                head = f"Path {n} of {len(res['paths'])}" if many else "Path"
                if path["tags"]:
                    head += ":  " + "  |  ".join(path["tags"])
                row = ttk.Frame(chain)
                row.pack(fill="x", padx=(14, 0), pady=(6, 4))
                ttk.Label(row, text=head, font=self.f_bold).pack(side="left")
                self._tag(row, {"ALLOW": "ALLOW", "DENY": "DENY", "INCOMPLETE": "ERROR"}[pv], None
                          ).pack(side="left", padx=8)
            for i, card in enumerate(path["hops"]):
                if i:
                    self._link(chain)
                self._draw_card(chain, card, res)
        for text in res["notes"]:
            self._msg_card(chain, {"level": "warn", "text": text})

    def _msg_card(self, parent, card):
        P = self.pal
        warn = card["level"] == "warn"
        edge, bg, fg = ((P["warn"], P["warnbg"], P["warn"]) if warn
                        else (P["info"], P["infobg"], P["infotext"]))
        outer, inner = self._box(parent, edge, bg, indent=40)
        self._lbl(inner, ("Warning: " if warn else "") + card["text"], bg, fg, 90).pack(fill="x")
        return outer

    def _draw_card(self, parent, card, res):
        P = self.pal
        kind = card["kind"]
        if kind == "msg":
            self._msg_card(parent, card)
            return
        if kind == "end":
            edge = P["info"] if card["reached"] else P["gray"]
            outer, inner = self._box(parent, edge, P["card"])
            self._lbl(inner, card["title"], P["card"], P["text"], 60, bold=True).pack(fill="x")
            self._lbl(inner, card["sub"], P["card"], P["sub"], 60, small=True).pack(fill="x")
            self._bind_menu(outer, lambda e, c=card, r=res: self._menu(e, c, r))
            return
        accesses = [s["access"] for s in card["segments"]]
        if "DENY" in accesses:
            edge, bg = P["bad"], P["badbg"]
        elif "ERROR" in accesses:
            edge, bg = P["warn"], P["warnbg"]
        else:
            edge, bg = P["ok"], P["card"]
        outer, inner = self._box(parent, edge, bg)
        top = tk.Frame(inner, bg=bg)
        top.pack(fill="x")
        role = "Destination NSG" if card["role"] == "destination" else "NSG"
        if len(card["segments"]) == 1:
            self._tag(top, card["segments"][0]["access"], bg).pack(side="right")
        self._lbl(top, f"Hop {card['num']}:  {role}  {card['nsg']}", bg, P["text"], 150,
                  bold=True).pack(side="left", fill="x", expand=True)
        self._lbl(inner, f"{card['sub']}   |   {card['direction']}", bg, P["sub"], 60,
                  small=True).pack(fill="x")
        single = len(card["segments"]) == 1
        for s in card["segments"]:
            line = tk.Frame(inner, bg=bg)
            line.pack(fill="x", pady=(3, 0))
            if not single:
                self._tag(line, s["access"], bg).pack(side="left", padx=(0, 8))
                text = f"{fmt_ports(s['ports'])}:  {s['text']}"
            else:
                text = s["text"]
            fg = P["badtext"] if s["access"] == "DENY" else P["text"]
            self._lbl(line, text, bg, fg, 120).pack(side="left", fill="x", expand=True)
        if card.get("footnote"):
            self._lbl(inner, card["footnote"], bg, P["sub"], 60, small=True).pack(fill="x", pady=(4, 0))
        self._bind_menu(outer, lambda e, c=card, r=res: self._menu(e, c, r))

    # ---- copy / export ---------------------------------------------------

    def _bind_menu(self, widget, handler):
        for seq in ("<Button-3>", "<Button-2>", "<Control-Button-1>"):
            widget.bind(seq, handler)
        for child in widget.winfo_children():
            self._bind_menu(child, handler)

    def _menu(self, event, card, res):
        menu = tk.Menu(self.root, tearoff=0)
        if card is not None:
            menu.add_command(label="Copy this card",
                             command=lambda: self._copy(card_text(card), "Copied"))
        menu.add_command(label="Copy this whole check",
                         command=lambda: self._copy(result_text(res), "Copied check"))
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()
        return "break"

    def _copy(self, text, label):
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.app.status_var.set(label)

    def copy_summary(self):
        if not self.results:
            self.app.status_var.set("Nothing to copy yet")
            return
        self._copy("\n\n".join(result_text(r) for r in self.results),
                   f"Copied summary of {len(self.results)} check(s)")

    def export_csv(self):
        if not self.results:
            self.app.status_var.set("Nothing to export yet")
            return
        path = filedialog.asksaveasfilename(defaultextension=".csv", initialfile="nsg_multihop_results.csv",
                                            filetypes=[("CSV", "*.csv")])
        if not path:
            return
        n = 0
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["check", "source", "destination", "ports_requested", "protocol", "verdict",
                        "path", "hop", "nsg", "direction", "segment_ports", "result", "rule", "detail"])
            for i, res in enumerate(self.results, 1):
                verdict = check_verdict(res)[0]
                base = [i, res["src"], res["dst"], res["ports_text"], res["protocol"], verdict]
                if res.get("error") or not res["paths"]:
                    w.writerow(base + ["", "", "", "", "", "", "", res.get("error") or ""])
                    n += 1
                    continue
                for pn, p in enumerate(res["paths"], 1):
                    plabel = f"{pn}: " + "; ".join(p["tags"]) if p["tags"] else str(pn)
                    for c in p["hops"]:
                        if c["kind"] == "hop":
                            for s in c["segments"]:
                                w.writerow(base + [plabel, c["num"], c["nsg"], c["direction"],
                                                   fmt_ports(s["ports"]), s["access"], s["rule"] or "",
                                                   s["text"]])
                                n += 1
                        elif c["kind"] == "msg":
                            w.writerow(base + [plabel, "", "", "", "", c["level"].upper(), "", c["text"]])
                            n += 1
        self.app.status_var.set(f"Exported {n} row(s) to {path}")


# Tab order in the window. Ctrl+1..4 (Cmd on macOS) switches between them.
TABS = (LookupTab, MultihopTab, AccessTab, PeeringTab)


# ==========================================================================
# GUI: main window
# ==========================================================================

class App:
    def __init__(self, root):
        self.root = root
        self.store = DataStore()
        self.inbox = queue.Queue()
        self.loading = False

        root.title(f"{APP_NAME} v{__version__}")
        root.geometry("1200x760")
        root.minsize(860, 560)

        import tkinter.font as tkfont
        base = tkfont.nametofont("TkDefaultFont")
        self.f_bold = base.copy()
        self.f_bold.configure(weight="bold")
        self.f_title = base.copy()
        self.f_title.configure(weight="bold", size=base.cget("size") + 4)

        self._build_ui()
        self.root.after(100, self._poll_inbox)
        self.refresh_data()

    def _build_ui(self):
        # Header: who is signed in, what data is loaded, refresh.
        head = ttk.Frame(self.root, padding=(12, 10, 12, 6))
        head.pack(fill="x")
        self.user_var = tk.StringVar(value="Signed in as: ...")
        self.data_var = tk.StringVar(value="No data loaded")
        ttk.Label(head, textvariable=self.user_var, font=self.f_bold).pack(side="left")
        ttk.Label(head, text="   |   ").pack(side="left")
        ttk.Label(head, textvariable=self.data_var).pack(side="left")
        self.refresh_btn = ttk.Button(head, text="Refresh data", command=self.refresh_data)
        self.refresh_btn.pack(side="right")

        # Tabs.
        self.nb = ttk.Notebook(self.root)
        self.nb.pack(fill="both", expand=True, padx=12, pady=(0, 6))
        self.tabs = []
        for n, cls in enumerate(TABS, 1):
            tab = cls(self, self.nb)
            self.nb.add(tab, text=f" {n}. {cls.title} ")
            self.tabs.append(tab)

        mod = "Command" if IS_MAC else "Control"
        for n in range(1, len(self.tabs) + 1):
            self.root.bind_all(f"<{mod}-Key-{n}>", lambda e, i=n - 1: self.nb.select(i))
        self.root.bind_all("<F11>", self._toggle_fullscreen)

        # Status bar.
        foot = ttk.Frame(self.root, padding=(12, 0, 12, 8))
        foot.pack(fill="x")
        self.status_var = tk.StringVar(value=f"v{__version__}  Starting...")
        ttk.Label(foot, textvariable=self.status_var).pack(side="left")
        self.progress = ttk.Progressbar(foot, mode="indeterminate", length=120)

    def _toggle_fullscreen(self, event=None):
        try:
            self.root.attributes("-fullscreen", not bool(self.root.attributes("-fullscreen")))
        except tk.TclError:
            pass
        return "break"

    # ---- shared helpers for tabs ----------------------------------------

    def set_status(self, text):
        """Safe to call from any thread."""
        self.inbox.put(("status", text))

    def busy(self, on):
        """Counts running jobs, so the bar only stops when the last one finishes."""
        self._busy = max(0, getattr(self, "_busy", 0) + (1 if on else -1))
        if self._busy == 1 and on:
            self.progress.pack(side="right")
            self.progress.start(12)
        elif self._busy == 0:
            self.progress.stop()
            self.progress.pack_forget()

    def copy(self, text, label="Copied"):
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.status_var.set(label)

    def call_soon(self, fn, *args):
        """Run fn(*args) on the GUI thread. Safe to call from any thread."""
        self.inbox.put(("call", fn) + args)

    def run_bg(self, work, on_done):
        """
        Runs work() in a background thread so the window stays responsive, then
        calls on_done(result, error_text) on the GUI thread. error_text is None
        on success. Shows the progress bar while it runs.
        """
        self.busy(True)

        def runner():
            try:
                result, err = work(), None
            except AzError as e:
                result, err = None, str(e)
            except Exception as e:
                result, err = None, f"{type(e).__name__}: {e}"
            self.call_soon(self._bg_done, on_done, result, err)

        threading.Thread(target=runner, daemon=True).start()

    def _bg_done(self, on_done, result, err):
        self.busy(False)
        on_done(result, err)

    # ---- loading shared data --------------------------------------------

    def refresh_data(self):
        if self.loading:
            return
        self.loading = True
        self.refresh_btn.config(state="disabled")
        self.busy(True)

        def work():
            try:
                store = load_all(self.set_status)
                self.inbox.put(("loaded", store, None))
            except AzError as e:
                self.inbox.put(("loaded", None, str(e)))
            except Exception as e:      # never leave the window stuck in "loading"
                self.inbox.put(("loaded", None, f"{type(e).__name__}: {e}"))

        threading.Thread(target=work, daemon=True).start()

    def _on_loaded(self, store, err):
        self.loading = False
        self.refresh_btn.config(state="normal")
        self.busy(False)
        if err:
            self.status_var.set("Could not load data from Azure")
            messagebox.showerror("Azure error", err[:1500])
            return
        self.store = store
        self.user_var.set(f"Signed in as: {store.user or 'unknown'}")
        self.data_var.set(store.summary())
        extra = f"  ({', '.join(store.warnings)})" if store.warnings else ""
        self.status_var.set(f"Ready{extra}")
        for tab in self.tabs:
            try:
                tab.on_data(store)
            except Exception as e:      # one broken tab must not break the others
                self.status_var.set(f"{tab.title}: could not use the new data ({e})")

    def _poll_inbox(self):
        try:
            while True:
                msg = self.inbox.get_nowait()
                if msg[0] == "status":
                    self.status_var.set(msg[1])
                elif msg[0] == "loaded":
                    self._on_loaded(msg[1], msg[2])
                elif msg[0] == "call":
                    try:
                        msg[1](*msg[2:])
                    except Exception as e:     # a tab callback must not stop the inbox
                        self.status_var.set(f"Error: {type(e).__name__}: {e}")
        except queue.Empty:
            pass
        self.root.after(100, self._poll_inbox)


def main():
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
