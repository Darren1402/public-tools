"""
NSG Port Finder (GUI)
Scans nsg_rules CSVs in the Terraform NP GCC repo and exports every rule
that matches the given port(s) to Excel. One tab per VNET plus a Summary tab.

Expected CSV columns:
local_id, name, priority, direction, access, protocol, port, source, dest, nsg, description

Requires: pip install openpyxl
"""

import csv
import os
import re
import tkinter as tk
from datetime import datetime
from tkinter import filedialog, messagebox, ttk

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

VERSION = "1.1.0"
COLUMNS = ["local_id", "name", "priority", "direction", "access",
           "protocol", "port", "source", "dest", "nsg", "description"]
ANY_PORT = {"*", "any"}


# ---------------------------------------------------------------- core logic
def parse_search_ports(text):
    """'80, 443;8080' -> [80, 443, 8080]"""
    ports = []
    for tok in re.split(r"[,;\s]+", text.strip()):
        if not tok:
            continue
        if not tok.isdigit() or not 0 < int(tok) <= 65535:
            raise ValueError(f"Invalid port: {tok}")
        ports.append(int(tok))
    if not ports:
        raise ValueError("Enter at least one port.")
    return sorted(set(ports))


def match_port_field(field, search_ports, include_any):
    """Return list of (port, match_type) the rule's port field matches."""
    hits = []
    tokens = [t.strip() for t in re.split(r"[;,]", str(field)) if t.strip()]
    for tok in tokens:
        low = tok.lower()
        if low in ANY_PORT:
            if include_any:
                hits += [(p, "Any (*)") for p in search_ports]
            continue
        m = re.fullmatch(r"(\d+)\s*-\s*(\d+)", tok)
        if m:
            lo, hi = int(m.group(1)), int(m.group(2))
            hits += [(p, f"Range {tok}") for p in search_ports if lo <= p <= hi]
        elif tok.isdigit():
            hits += [(p, "Exact") for p in search_ports if int(tok) == p]
    # de-dupe by port, keep first match type
    seen, out = set(), []
    for p, t in hits:
        if p not in seen:
            seen.add(p)
            out.append((p, t))
    return out


def read_csv(path):
    for enc in ("utf-8-sig", "cp1252"):
        try:
            with open(path, newline="", encoding=enc) as f:
                reader = csv.DictReader(f)
                rows = []
                for row in reader:
                    rows.append({(k or "").strip().lower(): (v or "").strip()
                                 for k, v in row.items()})
                return rows
        except UnicodeDecodeError:
            continue
    raise UnicodeDecodeError(f"Cannot decode {path}")


def vnet_name_for(path, root):
    """Top-level folder under the repo root (e.g. VNETPRDIA-NPAL or
    cmt-20170016-Empty_NPalDEVIE). If the root itself is that folder, use it."""
    root_name = os.path.basename(os.path.normpath(root))
    if root_name.upper().startswith(("VNET", "CMT-")):
        return root_name
    rel_parts = os.path.relpath(os.path.dirname(path), root).split(os.sep)
    return rel_parts[0] if rel_parts[0] != "." else root_name


def find_csvs(root, skip_backup=True):
    """Return {vnet_name: [csv paths]} for CSVs with 'nsg' in the file name."""
    found = {}
    for dirpath, dirnames, files in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in (".git", ".terraform")]
        for fn in files:
            low = fn.lower()
            if not (low.endswith(".csv") and "nsg" in low):
                continue
            if skip_backup and "backup" in low:
                continue
            path = os.path.join(dirpath, fn)
            found.setdefault(vnet_name_for(path, root), []).append(path)
    return dict(sorted(found.items(), key=lambda kv: kv[0].lower()))


def search(vnet_files, search_ports, include_any, direction="All", access="All"):
    """Return {vnet: [result rows]} and list of warnings."""
    results, warnings = {}, []
    for vnet, paths in vnet_files.items():
        for path in paths:
            try:
                rows = read_csv(path)
            except Exception as e:
                warnings.append(f"{path}: {e}")
                continue
            if rows and "port" not in rows[0]:
                warnings.append(f"{path}: no 'port' column, skipped")
                continue
            for row in rows:
                if direction != "All" and row.get("direction", "").lower() != direction.lower():
                    continue
                if access != "All" and row.get("access", "").lower() != access.lower():
                    continue
                for port, mtype in match_port_field(row.get("port", ""), search_ports, include_any):
                    out = {c: row.get(c, "") for c in COLUMNS}
                    out["searched_port"] = port
                    out["match_type"] = mtype
                    out["csv_file"] = os.path.basename(path)
                    results.setdefault(vnet, []).append(out)
    return results, warnings


def safe_sheet_name(name, used):
    name = re.sub(r"[\[\]:*?/\\]", "_", name)[:31]
    base, i = name, 2
    while name in used:
        suffix = f"_{i}"
        name = base[:31 - len(suffix)] + suffix
        i += 1
    used.add(name)
    return name


def write_excel(results, selected_vnets, search_ports, include_any, out_path):
    wb = Workbook()
    hdr_font = Font(bold=True, color="FFFFFF")
    hdr_fill = PatternFill("solid", fgColor="1F4E78")
    any_fill = PatternFill("solid", fgColor="FFF2CC")
    headers = ["searched_port", "match_type"] + COLUMNS + ["csv_file"]

    # Summary
    ws = wb.active
    ws.title = "Summary"
    ws.append(["NSG Port Finder report"])
    ws["A1"].font = Font(bold=True, size=14)
    ws.append(["Generated", datetime.now().strftime("%Y-%m-%d %H:%M")])
    ws.append(["Ports searched", ", ".join(map(str, search_ports))])
    ws.append(["Include * (any port)", "Yes" if include_any else "No"])
    ws.append([])
    summary_hdr = ["VNET"] + [f"Port {p}" for p in search_ports] + ["Total rules"]
    ws.append(summary_hdr)
    for c in range(1, len(summary_hdr) + 1):
        ws.cell(row=ws.max_row, column=c).font = hdr_font
        ws.cell(row=ws.max_row, column=c).fill = hdr_fill
    for vnet in selected_vnets:
        rows = results.get(vnet, [])
        counts = [sum(1 for r in rows if r["searched_port"] == p) for p in search_ports]
        ws.append([vnet] + counts + [len(rows)])
    ws.column_dimensions["A"].width = 30
    for i in range(2, len(summary_hdr) + 1):
        ws.column_dimensions[get_column_letter(i)].width = 14

    # One tab per VNET that has hits
    used = {"Summary"}
    for vnet in selected_vnets:
        rows = results.get(vnet)
        if not rows:
            continue
        sh = wb.create_sheet(safe_sheet_name(vnet, used))
        sh.append(headers)
        for c in range(1, len(headers) + 1):
            sh.cell(row=1, column=c).font = hdr_font
            sh.cell(row=1, column=c).fill = hdr_fill
        for r in sorted(rows, key=lambda x: (x["searched_port"], x["nsg"],
                                             int(x["priority"]) if x["priority"].isdigit() else 99999)):
            sh.append([r[h] for h in headers])
            if r["match_type"].startswith("Any"):
                for c in range(1, len(headers) + 1):
                    sh.cell(row=sh.max_row, column=c).fill = any_fill
        for i, h in enumerate(headers, 1):
            width = max([len(str(h))] + [len(str(sh.cell(row=j, column=i).value or ""))
                                        for j in range(2, min(sh.max_row, 200) + 1)])
            sh.column_dimensions[get_column_letter(i)].width = min(width + 2, 60)
        sh.freeze_panes = "A2"
        sh.auto_filter.ref = sh.dimensions
        for row in sh.iter_rows(min_row=2):
            for cell in row:
                cell.alignment = Alignment(vertical="top")

    wb.save(out_path)


# ---------------------------------------------------------------------- GUI
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(f"NSG Port Finder v{VERSION}")
        self.geometry("620x620")
        self.vnet_files = {}
        self.vnet_vars = {}
        self.root_dir = tk.StringVar()
        self.ports = tk.StringVar(value="80")
        self.filter_text = tk.StringVar()
        self.include_any = tk.BooleanVar(value=False)
        self.skip_backup = tk.BooleanVar(value=True)
        self.direction = tk.StringVar(value="All")
        self.access = tk.StringVar(value="All")
        self._build()

    def _build(self):
        pad = {"padx": 8, "pady": 4}

        f1 = ttk.LabelFrame(self, text="1. Terraform repo folder")
        f1.pack(fill="x", **pad)
        ttk.Entry(f1, textvariable=self.root_dir).pack(side="left", fill="x", expand=True, padx=4, pady=4)
        ttk.Button(f1, text="Browse", command=self.browse).pack(side="left", padx=4)
        ttk.Checkbutton(self, text="Skip backup CSVs (file name contains 'backup')",
                        variable=self.skip_backup, command=self.rescan).pack(anchor="w", padx=12)

        f2 = ttk.LabelFrame(self, text="2. Search")
        f2.pack(fill="x", **pad)
        ttk.Label(f2, text="Port(s), e.g. 80 or 80,443,8080:").grid(row=0, column=0, sticky="w", padx=4)
        ttk.Entry(f2, textvariable=self.ports, width=25).grid(row=0, column=1, sticky="w", padx=4)
        ttk.Label(f2, text="Direction:").grid(row=1, column=0, sticky="w", padx=4)
        ttk.Combobox(f2, textvariable=self.direction, values=["All", "Inbound", "Outbound"],
                     state="readonly", width=12).grid(row=1, column=1, sticky="w", padx=4)
        ttk.Label(f2, text="Access:").grid(row=2, column=0, sticky="w", padx=4)
        ttk.Combobox(f2, textvariable=self.access, values=["All", "Allow", "Deny"],
                     state="readonly", width=12).grid(row=2, column=1, sticky="w", padx=4)
        ttk.Checkbutton(f2, text="Include rules with port * (any), highlighted yellow",
                        variable=self.include_any).grid(row=3, column=0, columnspan=2, sticky="w", padx=4, pady=2)

        f3 = ttk.LabelFrame(self, text="3. VNETs")
        f3.pack(fill="both", expand=True, **pad)
        top = ttk.Frame(f3)
        top.pack(fill="x")
        ttk.Label(top, text="Filter (e.g. NPAL):").pack(side="left", padx=4)
        ent = ttk.Entry(top, textvariable=self.filter_text, width=15)
        ent.pack(side="left")
        ent.bind("<KeyRelease>", lambda e: self.render_vnets())
        ttk.Button(top, text="Select shown", command=lambda: self.set_shown(True)).pack(side="left", padx=4)
        ttk.Button(top, text="Clear all", command=lambda: self.set_all(False)).pack(side="left")

        self.canvas = tk.Canvas(f3, highlightthickness=0)
        sb = ttk.Scrollbar(f3, orient="vertical", command=self.canvas.yview)
        self.list_frame = ttk.Frame(self.canvas)
        self.list_frame.bind("<Configure>", lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.canvas.create_window((0, 0), window=self.list_frame, anchor="nw")
        self.canvas.configure(yscrollcommand=sb.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        ttk.Button(self, text="Search and export to Excel", command=self.run).pack(pady=8)
        self.status = ttk.Label(self, text="Pick the repo folder to start.")
        self.status.pack(pady=(0, 8))

    def browse(self):
        d = filedialog.askdirectory(title="Select Terraform repo folder")
        if not d:
            return
        self.root_dir.set(d)
        self.rescan()

    def rescan(self):
        d = self.root_dir.get()
        if not d or not os.path.isdir(d):
            return
        self.vnet_files = find_csvs(d, self.skip_backup.get())
        self.vnet_vars = {v: tk.BooleanVar(value=False) for v in self.vnet_files}
        self.render_vnets()
        n = sum(len(p) for p in self.vnet_files.values())
        self.status.config(text=f"Found {n} NSG CSV(s) across {len(self.vnet_files)} VNET folder(s).")

    def shown_vnets(self):
        ft = self.filter_text.get().strip().lower()
        return [v for v in self.vnet_files if ft in v.lower()]

    def render_vnets(self):
        for w in self.list_frame.winfo_children():
            w.destroy()
        for v in self.shown_vnets():
            ttk.Checkbutton(self.list_frame, text=f"{v}  ({len(self.vnet_files[v])} csv)",
                            variable=self.vnet_vars[v]).pack(anchor="w", padx=4)

    def set_shown(self, val):
        for v in self.shown_vnets():
            self.vnet_vars[v].set(val)

    def set_all(self, val):
        for var in self.vnet_vars.values():
            var.set(val)

    def run(self):
        try:
            ports = parse_search_ports(self.ports.get())
        except ValueError as e:
            messagebox.showerror("Port", str(e))
            return
        selected = [v for v, var in self.vnet_vars.items() if var.get()]
        if not selected:
            messagebox.showerror("VNETs", "Select at least one VNET.")
            return

        results, warnings = search({v: self.vnet_files[v] for v in selected}, ports,
                                   self.include_any.get(), self.direction.get(), self.access.get())
        default = f"nsg_port_{'_'.join(map(str, ports))}_{datetime.now():%Y%m%d_%H%M}.xlsx"
        out = filedialog.asksaveasfilename(defaultextension=".xlsx", initialfile=default,
                                           filetypes=[("Excel", "*.xlsx")])
        if not out:
            return
        try:
            write_excel(results, selected, ports, self.include_any.get(), out)
        except PermissionError:
            messagebox.showerror("Save failed", "File is open in Excel. Close it and try again.")
            return

        total = sum(len(r) for r in results.values())
        msg = f"{total} matching rule(s) in {len(results)} of {len(selected)} VNET(s).\nSaved: {out}"
        if warnings:
            msg += "\n\nWarnings:\n" + "\n".join(warnings[:10])
        self.status.config(text=f"{total} rule(s) exported.")
        messagebox.showinfo("Done", msg)


if __name__ == "__main__":
    App().mainloop()
