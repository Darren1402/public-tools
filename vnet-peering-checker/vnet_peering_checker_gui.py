"""
VNet Peering Checker (GUI)

Checks whether a hub VNet (e.g. VNETPRDMGT) is peered with a list of target
VNets, looking at BOTH sides of each peering:
  - hub    -> target link (exists? state?)
  - target -> hub    link (exists? state?)
Also flags address space overlaps, and shows each link's settings
(allow access, forwarded traffic, gateway transit, use remote gateway),
flagging combinations that block traffic or are invalid.

Read-only. Uses Azure Resource Graph through the Azure CLI (`az rest`),
so it sees every subscription your account can read in one call.

Requirements:
  - Python 3.8+ (tkinter included with the standard Windows installer)
  - Azure CLI, already logged in (`az login`)
"""

import csv
import ipaddress
import json
import os
import shutil
import subprocess
import tempfile
import sys
import threading

try:
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
except ImportError:
    print("tkinter is not available in this Python install.\n"
          "See the Platform notes in the README to install it.")
    sys.exit(1)

APP_NAME = "VNet Peering Checker"
VERSION = "1.1.0"

ARG_URL = ("https://management.azure.com/providers/"
           "Microsoft.ResourceGraph/resources?api-version=2022-10-01")

VNET_QUERY = """
resources
| where type =~ 'microsoft.network/virtualnetworks'
| project id, name, subscriptionId, resourceGroup,
          prefixes = properties.addressSpace.addressPrefixes,
          peerings = properties.virtualNetworkPeerings
"""

SUB_QUERY = """
resourcecontainers
| where type =~ 'microsoft.resources/subscriptions'
| project subscriptionId, subName = name
"""

COLUMNS = [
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

RESULT_ORDER = {"NOT FOUND": 0, "NOT PEERED": 1, "ONE-SIDED": 2,
                "NOT CONNECTED": 3, "OK": 4}


# ----------------------------------------------------------------- Azure ---

def _az_path():
    az = shutil.which("az") or shutil.which("az.cmd")
    if not az:
        raise RuntimeError("Azure CLI (az) not found. Install it and run 'az login'.")
    return az


def run_graph_query(query):
    """Run a Resource Graph query via `az rest`, following paging."""
    az = _az_path()
    rows, skip = [], None
    while True:
        options = {"$top": 1000, "resultFormat": "objectArray"}
        if skip:
            options["$skipToken"] = skip
        body = {"query": query, "options": options}
        fd, path = tempfile.mkstemp(suffix=".json")
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(body, f)
            # On Windows, stop az.cmd from flashing a console window
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
            proc = subprocess.run(
                [az, "rest", "--method", "post", "--url", ARG_URL,
                 "--body", "@" + path, "--output", "json"],
                capture_output=True, text=True, creationflags=flags)
        finally:
            os.remove(path)
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip() or "az rest failed")
        data = json.loads(proc.stdout)
        rows.extend(data.get("data", []))
        skip = data.get("$skipToken")
        if not skip:
            return rows


# ---------------------------------------------------------------- Logic ---

def _prefixes(vnet):
    nets = []
    for p in vnet.get("prefixes") or []:
        try:
            nets.append(ipaddress.ip_network(p, strict=False))
        except ValueError:
            pass
    return nets


def _find_link(src, dst_id):
    """Return the peering on src that points to dst_id, or None."""
    for p in src.get("peerings") or []:
        props = p.get("properties", {})
        remote = (props.get("remoteVirtualNetwork") or {}).get("id", "")
        if remote.lower() == dst_id.lower():
            return props
    return None


def analyze(vnets, sub_names, hub_name, targets):
    """
    vnets: list of dicts from VNET_QUERY
    targets: list of VNet names; empty = every VNet except the hub
    Returns (rows, error_message)
    """
    by_name = {}
    for v in vnets:
        by_name.setdefault(v["name"].lower(), []).append(v)

    hubs = by_name.get(hub_name.lower(), [])
    if not hubs:
        return [], f"Hub VNet '{hub_name}' not found (or no read access)."
    if len(hubs) > 1:
        return [], f"More than one VNet named '{hub_name}' found."
    hub = hubs[0]
    hub_nets = _prefixes(hub)

    if not targets:
        targets = sorted(v["name"] for v in vnets
                         if v["id"].lower() != hub["id"].lower())

    rows = []
    for t in targets:
        matches = by_name.get(t.lower(), [])
        if not matches:
            rows.append({"vnet": t, "subscription": "", "hub_to_vnet": "-",
                         "vnet_to_hub": "-", "result": "NOT FOUND",
                         "overlap": "", "access": "", "fwd": "", "gwt": "",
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

            overlaps = sorted({f"{h} / {n}" for h in hub_nets
                               for n in _prefixes(v) if h.overlaps(n)})

            def flag(x, key):
                if not x:
                    return "-"
                return "Y" if x.get(key) else "N"

            def pair(key):
                return f"{flag(a, key)} / {flag(b, key)}"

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

            rows.append({
                "vnet": v["name"],
                "subscription": sub_names.get(v["subscriptionId"], v["subscriptionId"]),
                "hub_to_vnet": a_state,
                "vnet_to_hub": b_state,
                "result": result,
                "overlap": "; ".join(overlaps),
                "access": pair("allowVirtualNetworkAccess"),
                "fwd": pair("allowForwardedTraffic"),
                "gwt": pair("allowGatewayTransit"),
                "rgw": pair("useRemoteGateways"),
                "issues": "; ".join(issues),
            })

    rows.sort(key=lambda r: (RESULT_ORDER.get(r["result"], 9), r["vnet"].lower()))
    return rows, None


def parse_targets(text):
    items = text.replace(",", "\n").replace(";", "\n").split()
    seen, out = set(), []
    for i in items:
        i = i.strip().strip('"').strip("'")
        if i and i.lower() not in seen:
            seen.add(i.lower())
            out.append(i)
    return out


# ------------------------------------------------------------------- GUI ---

class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(f"{APP_NAME} v{VERSION}")
        self.geometry("1500x700")
        self.rows = []
        self._build()

    def _build(self):
        top = ttk.Frame(self, padding=10)
        top.pack(fill="x")

        ttk.Label(top, text="Hub VNet:").grid(row=0, column=0, sticky="w")
        self.hub_var = tk.StringVar(value="VNETPRDMGT")
        self.hub_entry = ttk.Entry(top, textvariable=self.hub_var, width=30)
        self.hub_entry.grid(row=0, column=1, sticky="w", padx=(5, 0))

        ttk.Label(top, text="Target VNets (one per line, or comma separated). "
                            "Leave empty to check every VNet:").grid(
            row=1, column=0, columnspan=4, sticky="w", pady=(10, 2))
        self.targets = tk.Text(top, height=8, width=60)
        self.targets.grid(row=2, column=0, columnspan=4, sticky="we")
        top.columnconfigure(3, weight=1)

        btns = ttk.Frame(top)
        btns.grid(row=3, column=0, columnspan=4, sticky="w", pady=8)
        self.check_btn = ttk.Button(btns, text="Check peerings", command=self.on_check)
        self.check_btn.pack(side="left")
        ttk.Button(btns, text="Clear", command=self.on_clear).pack(side="left", padx=5)
        ttk.Button(btns, text="Copy results", command=self.on_copy).pack(side="left", padx=5)
        ttk.Button(btns, text="Export CSV", command=self.on_export).pack(side="left", padx=5)

        ttk.Label(btns, text="   Filter:").pack(side="left")
        self.filter_var = tk.StringVar()
        self.filter_var.trace_add("write", lambda *_: self.refresh())
        self.filter_entry = ttk.Entry(btns, textvariable=self.filter_var, width=25)
        self.filter_entry.pack(side="left", padx=5)

        mid = ttk.Frame(self, padding=(10, 0))
        mid.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(mid, columns=[c[0] for c in COLUMNS], show="headings")
        for key, label, width in COLUMNS:
            self.tree.heading(key, text=label)
            self.tree.column(key, width=width, anchor="w")
        ys = ttk.Scrollbar(mid, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=ys.set)
        self.tree.pack(side="left", fill="both", expand=True)
        ys.pack(side="right", fill="y")

        self.tree.tag_configure("OK", background="#e2f0d9")
        self.tree.tag_configure("NOT PEERED", background="#fbe2e2")
        self.tree.tag_configure("ONE-SIDED", background="#fff2cc")
        self.tree.tag_configure("NOT CONNECTED", background="#fff2cc")
        self.tree.tag_configure("NOT FOUND", background="#e7e6e6")
        self.tree.tag_configure("ISSUE", background="#fce4d6")

        self.status = tk.StringVar(value="Ready. Make sure you ran 'az login' first.")
        ttk.Label(self, textvariable=self.status, padding=10).pack(fill="x")

        mod = "Command" if sys.platform == "darwin" else "Control"
        self.bind_all(f"<{mod}-f>", lambda e: self.filter_entry.focus_set())
        self.filter_entry.bind("<Escape>", lambda e: self.filter_var.set(""))
        self.tree.bind(f"<{mod}-c>", self.on_copy_selected)
        self.tree.bind("<Double-1>", self.on_copy_cell)

        # right-click menu on results
        self.menu = tk.Menu(self, tearoff=0)
        self.menu.add_command(label="Copy cell", command=lambda: self._copy_ctx("cell"))
        self.menu.add_command(label="Copy row", command=lambda: self._copy_ctx("row"))
        self.menu.add_command(label="Copy column", command=lambda: self._copy_ctx("column"))
        self._ctx = (None, None)
        for btn in ("<Button-3>", "<Button-2>") if sys.platform == "darwin" else ("<Button-3>",):
            self.tree.bind(btn, self.on_right_click)
        if sys.platform == "darwin":
            self.tree.bind("<Control-Button-1>", self.on_right_click)

        # right-click Cut/Copy/Paste on the input boxes
        self.edit_menu = tk.Menu(self, tearoff=0)
        for label, ev in (("Cut", "<<Cut>>"), ("Copy", "<<Copy>>"),
                          ("Paste", "<<Paste>>"), ("Select all", "<<SelectAll>>")):
            self.edit_menu.add_command(
                label=label, command=lambda e=ev: self._edit_target.event_generate(e))
        self._edit_target = None
        for w in (self.targets, self.filter_entry, self.hub_entry):
            for btn in ("<Button-3>", "<Button-2>") if sys.platform == "darwin" else ("<Button-3>",):
                w.bind(btn, self.on_edit_right_click)

    # actions
    def on_check(self):
        hub = self.hub_var.get().strip()
        if not hub:
            messagebox.showwarning(APP_NAME, "Enter the hub VNet name.")
            return
        targets = parse_targets(self.targets.get("1.0", "end"))
        self.check_btn.config(state="disabled")
        self.status.set("Querying Azure Resource Graph...")
        threading.Thread(target=self._worker, args=(hub, targets), daemon=True).start()

    def _worker(self, hub, targets):
        try:
            vnets = run_graph_query(VNET_QUERY)
            subs = {s["subscriptionId"]: s["subName"] for s in run_graph_query(SUB_QUERY)}
            rows, err = analyze(vnets, subs, hub, targets)
        except Exception as e:  # noqa: BLE001
            rows, err = [], str(e)
        self.after(0, self._done, rows, err, len(vnets) if not err else 0)

    def _done(self, rows, err, vnet_count):
        self.check_btn.config(state="normal")
        if err:
            self.status.set("Error.")
            messagebox.showerror(APP_NAME, err)
            return
        self.rows = rows
        self.refresh()
        counts = {}
        for r in rows:
            counts[r["result"]] = counts.get(r["result"], 0) + 1
        overlap = sum(1 for r in rows if r["overlap"])
        issue_n = sum(1 for r in rows if r.get("issues"))
        summary = "  |  ".join(f"{k}: {counts[k]}" for k in
                               sorted(counts, key=lambda k: RESULT_ORDER.get(k, 9)))
        extra = f"  |  OVERLAP: {overlap}" if overlap else ""
        extra += f"  |  SETTING ISSUES: {issue_n}" if issue_n else ""
        self.status.set(f"{len(rows)} checked ({vnet_count} VNets visible)  |  {summary}{extra}")

    def _visible(self):
        f = self.filter_var.get().strip().lower()
        if not f:
            return self.rows
        return [r for r in self.rows if any(f in str(v).lower() for v in r.values())]

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        for r in self._visible():
            tag = "ISSUE" if r.get("issues") else r["result"]
            self.tree.insert("", "end", values=[r[c[0]] for c in COLUMNS], tags=(tag,))

    def on_clear(self):
        self.targets.delete("1.0", "end")
        self.filter_var.set("")
        self.rows = []
        self.refresh()
        self.status.set("Ready.")

    def on_copy(self):
        rows = self._visible()
        if not rows:
            return
        lines = ["\t".join(c[1] for c in COLUMNS)]
        lines += ["\t".join(str(r[c[0]]) for c in COLUMNS) for r in rows]
        self.clipboard_clear()
        self.clipboard_append("\n".join(lines))
        self.status.set(f"Copied {len(rows)} rows (paste into Excel).")

    def on_copy_selected(self, _event=None):
        sel = self.tree.selection()
        if not sel:
            return
        lines = ["\t".join(str(v) for v in self.tree.item(i, "values")) for i in sel]
        self.clipboard_clear()
        self.clipboard_append("\n".join(lines))
        self.status.set(f"Copied {len(sel)} selected row(s).")

    def on_copy_cell(self, event):
        item = self.tree.identify_row(event.y)
        col = self.tree.identify_column(event.x)
        if not item or not col:
            return
        values = self.tree.item(item, "values")
        idx = int(col.replace("#", "")) - 1
        if 0 <= idx < len(values):
            self.clipboard_clear()
            self.clipboard_append(str(values[idx]))
            self.status.set(f"Copied: {values[idx]}")

    def on_right_click(self, event):
        item = self.tree.identify_row(event.y)
        col = self.tree.identify_column(event.x)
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
            msg = f"Copied: {text}"
        elif what == "row":
            text = "\t".join(str(v) for v in self.tree.item(item, "values"))
            msg = "Copied row."
        else:
            vals = [str(self.tree.item(i, "values")[idx]) for i in self.tree.get_children()]
            text = "\n".join(vals)
            msg = f"Copied {len(vals)} values from '{COLUMNS[idx][1]}'."
        self.clipboard_clear()
        self.clipboard_append(text)
        self.status.set(msg)

    def on_edit_right_click(self, event):
        self._edit_target = event.widget
        event.widget.focus_set()
        try:
            self.edit_menu.tk_popup(event.x_root, event.y_root)
        finally:
            self.edit_menu.grab_release()

    def on_export(self):
        rows = self._visible()
        if not rows:
            return
        path = filedialog.asksaveasfilename(defaultextension=".csv",
                                            initialfile="vnet_peering_checker.csv",
                                            filetypes=[("CSV", "*.csv")])
        if not path:
            return
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow([c[1] for c in COLUMNS])
            for r in rows:
                w.writerow([r[c[0]] for c in COLUMNS])
        self.status.set(f"Exported {len(rows)} rows to {path}")


if __name__ == "__main__":
    App().mainloop()
