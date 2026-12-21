#!/usr/bin/env python3
"""
Access Review Checker

Compares the monthly access file (DisplayName / RoleDefinitionName / Scope)
with the access your own login really has in Azure right now.

  OK             in the file and in Azure
  NOT IN AZURE   in the file, but Azure does not show it (file is outdated)
  NOT IN FILE    you have it in Azure, but the file does not list it

It can also generate your own access file from Azure, in the same format.

Read-only. Azure commands used:
  az account show / az account list / az ad signed-in-user show
  az role assignment list
  az account get-access-token   (only if the signed-in-user lookup is blocked;
                                 read in memory for your object ID, never saved or shown)

Not checked: PIM roles that are eligible but not activated.

Requires: Python 3 with tkinter, Azure CLI logged in (az login). No pip installs.
Run: python access_review_checker.py   (or rename to .pyw and double-click on Windows)
"""

__version__ = "1.2.1"
APP_NAME = "Access Review Checker"

import base64
import csv
import datetime
import json
import os
import queue
import re
import shutil
import subprocess
import sys
import threading

IS_WINDOWS = sys.platform.startswith("win")
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

OK, NOT_IN_AZURE, NOT_IN_FILE = "OK", "NOT IN AZURE", "NOT IN FILE"
IN_AZURE = "IN AZURE"                              # generated without a file to compare
SORT_ORDER = {NOT_IN_FILE: 0, NOT_IN_AZURE: 1, OK: 2, IN_AZURE: 3}
FIELDS = {"displayname": "name", "roledefinitionname": "role", "scope": "scope"}


class CheckError(Exception):
    """A problem to show to the user in plain words."""


# ==========================================================================
# Reading the monthly file
# ==========================================================================

def read_text(path):
    with open(path, "rb") as f:
        raw = f.read()
    if raw[:2] == b"PK":
        raise CheckError("This is an .xlsx file. In Excel, use Save As > CSV, then pick the CSV.")
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):      # PowerShell ">" writes UTF-16
        return raw.decode("utf-16")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace")


def parse_file(path):
    """Returns a list of {name, role, scope}. Raises CheckError if any entry is incomplete."""
    entries, current, last = [], {}, None
    for line in read_text(path).splitlines():
        line = line.replace('"', "").rstrip(", \t")
        if not line.strip():
            last = None
            continue
        match = re.match(r"\s*(DisplayName|RoleDefinitionName|Scope)\s*:\s*(.*)$", line, re.I)
        if match:
            field = FIELDS[match.group(1).lower()]
            if field in current:                   # same field again = next entry
                entries.append(current)
                current = {}
            current[field] = match.group(2).strip()
            last = field
        elif last and line[:1].isspace():          # PowerShell wrapped a long value
            joiner = "" if last == "scope" else " "
            current[last] += joiner + line.strip()
        else:
            last = None
    if current:
        entries.append(current)

    if not entries:
        raise CheckError("No access entries found in this file.\n"
                         "Expected lines like 'RoleDefinitionName : Reader'.")
    for number, entry in enumerate(entries, 1):
        missing = [f for f in ("name", "role", "scope") if not entry.get(f)]
        if missing:
            raise CheckError(f"Entry {number} in the file has no {' / '.join(missing)}. "
                             "Fix the file or ask for a new copy, then run again.")
        if entry["scope"].endswith(("...", "\u2026")):
            raise CheckError(f"Entry {number} has a cut-off scope: {entry['scope']}\n"
                             "Ask for a new copy with the full scope.")
    return entries


def subscription_of(scope):
    match = re.match(r"/subscriptions/([^/]+)", scope, re.I)
    return match.group(1).lower() if match else None


# ==========================================================================
# Azure (read-only)
# ==========================================================================

def az(*args):
    names = ("az.cmd", "az") if IS_WINDOWS else ("az",)
    exe = next((p for p in map(shutil.which, names) if p), None)
    if not exe:
        raise CheckError("Azure CLI (az) not found. Install it and run 'az login' first.")
    try:
        result = subprocess.run([exe, *args, "--only-show-errors", "-o", "json"],
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=300,
                                creationflags=NO_WINDOW)
    except subprocess.TimeoutExpired:
        raise CheckError("Azure took more than 5 minutes to answer. Try again.")
    out = result.stdout.decode("utf-8", errors="replace").strip()
    if result.returncode != 0:
        error = result.stderr.decode("utf-8", errors="replace").strip()
        if any(k in error.lower() for k in ("az login", "aadsts", "refresh token")):
            raise CheckError("Azure login is missing or expired. Run 'az login', then try again.")
        raise CheckError("Azure CLI error:\n" + (error[-800:] or "no details given"))
    return json.loads(out) if out else None


def who_am_i():
    """Returns (object ID, display name) of the logged-in account."""
    try:
        user = az("ad", "signed-in-user", "show") or {}
        if user.get("id"):
            return user["id"], user.get("displayName")
    except CheckError:
        pass                                       # Graph can be blocked, use the login token
    token = (az("account", "get-access-token") or {}).get("accessToken", "")
    try:
        payload = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        return claims["oid"], claims.get("name")
    except (IndexError, KeyError, ValueError):
        raise CheckError("Could not work out your Azure object ID from this login.")


def azure_access(object_id, my_name, subscription_id):
    """All role assignments for this login: direct, plus those through groups."""
    rows = az("role", "assignment", "list", "--assignee", object_id, "--all",
              "--include-groups", "--subscription", subscription_id) or []
    access = []
    for row in rows:
        direct = (row.get("principalId") or "").lower() == object_id.lower()
        group = row.get("principalName") or row.get("principalId") or "unknown"
        access.append({
            "role": row.get("roleDefinitionName") or row.get("roleDefinitionId") or "(unknown role)",
            "scope": row.get("scope") or "",
            "name": my_name if direct else group,
            "via": "Direct" if direct else f"Group: {group}",
        })
    return access


# ==========================================================================
# Compare
# ==========================================================================

def key_of(item):
    return item["role"].strip().lower(), item["scope"].strip().rstrip("/").lower()


def compare(file_entries, azure_entries):
    in_file = {key_of(e): e for e in file_entries}
    in_azure = {}
    for entry in azure_entries:
        found = in_azure.setdefault(key_of(entry), {**entry, "via": set()})
        found["via"].add(entry["via"])

    rows = []
    for key in in_file.keys() | in_azure.keys():
        source = in_file.get(key) or in_azure[key]
        if key in in_file and key in in_azure:
            status = OK
        else:
            status = NOT_IN_AZURE if key in in_file else NOT_IN_FILE
        via = ", ".join(sorted(in_azure[key]["via"])) if key in in_azure else "-"
        rows.append({"status": status, "role": source["role"], "scope": source["scope"], "via": via})
    return sorted(rows, key=lambda r: (SORT_ORDER[r["status"]], r["scope"].lower(), r["role"].lower()))


def run(path=None, generate=False, progress=lambda text: None):
    """Checks the file at path (if given). With generate, also reads every subscription."""
    entries = parse_file(path) if path else []
    file_subs = sorted({s for s in (subscription_of(e["scope"]) for e in entries) if s})
    if path and not file_subs:
        raise CheckError("No subscription ID found in the file's scopes.")

    progress("Checking Azure login...")
    account = az("account", "show") or {}
    login = (account.get("user") or {}).get("name", "unknown")
    names, readable = {}, []
    for sub in az("account", "list") or []:
        names[sub["id"].lower()] = sub.get("name", sub["id"])
        if sub.get("tenantId") == account.get("tenantId"):   # your ID differs in other tenants
            readable.append(sub["id"].lower())
    hidden = [s for s in file_subs if s not in readable]
    if hidden:
        # Stop here: carrying on would wrongly report everything as NOT IN AZURE.
        raise CheckError(f"Logged in as {login}, but this login cannot see subscription:\n"
                         + "\n".join(hidden) + "\n\nCheck you are using the right account (az login).")

    object_id, my_name = who_am_i()
    access = {}
    for sub in (sorted(readable, key=names.get) if generate else file_subs):
        progress(f"Reading your access in {names[sub]}...")
        try:
            access[sub] = azure_access(object_id, my_name or login, sub)
        except CheckError:
            if sub in file_subs:
                raise                              # the check needs this one
    if generate and not access:
        raise CheckError("Could not read your access in any subscription.")

    everything = [e for sub in access for e in access[sub]]
    if path:
        rows = compare(entries, [e for sub in file_subs for e in access[sub]])
    else:
        rows = [{**r, "status": IN_AZURE} for r in compare([], everything)]
    return {
        "file": os.path.basename(path) if path else None,
        "names": sorted({e["name"] for e in entries}),
        "login": login,
        "checked": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
        "sub_names": names,
        "subs": [names[s] for s in (file_subs if path else access)],
        "other_subs": sorted(names[s] for s in names if s not in file_subs) if path else [],
        "generated": everything if generate else None,
        "generated_subs": [names[s] for s in access],
        "unread_subs": sorted(names[s] for s in names if s not in access) if generate else [],
        "rows": rows,
    }


def save_access_file(entries, path):
    """Writes entries in the monthly file's format. Returns how many were written."""
    unique = {(e["name"], *key_of(e)): e for e in entries}      # management group roles repeat
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        f.write("\r\n")
        for e in unique.values():
            f.write(f"DisplayName        : {e['name']}\r\n"
                    f"RoleDefinitionName : {e['role']}\r\n"
                    f"Scope              : {e['scope']}\r\n\r\n")
    return len(unique)


def split_scope(scope, sub_names):
    """Splits a scope into (subscription name, resource group) for the table."""
    sub = subscription_of(scope)
    if not sub:
        return "-", scope                          # e.g. management group
    rest = re.sub(r"^/subscriptions/[^/]+/?(resourceGroups/)?", "", scope, flags=re.I)
    return sub_names.get(sub, sub), rest or "(whole subscription)"


def verdict(result):
    if not result["file"]:
        return True, f"You have {len(result['rows'])} access entries in Azure."
    counts = {s: sum(r["status"] == s for r in result["rows"]) for s in SORT_ORDER}
    if counts[OK] == len(result["rows"]):
        return True, f"All {counts[OK]} entries match Azure."
    return False, (f"{counts[OK]} match,  {counts[NOT_IN_FILE]} not in file,  "
                   f"{counts[NOT_IN_AZURE]} not in Azure. Check these before you acknowledge.")


def save_report(result, path):
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        out = csv.writer(f)
        out.writerow(["Status", "Role", "Scope", "How you have it"])
        out.writerows([r["status"], r["role"], r["scope"], r["via"]] for r in result["rows"])
        out.writerow([])
        out.writerow(["Result", verdict(result)[1]])
        out.writerow(["File checked", result["file"]])
        out.writerow(["Name in file", ", ".join(result["names"])])
        out.writerow(["Azure login", result["login"]])
        out.writerow(["Subscriptions checked", ", ".join(result["subs"])])
        out.writerow(["Subscriptions not in file (not checked)", ", ".join(result["other_subs"]) or "none"])
        out.writerow(["Checked at", result["checked"]])
        out.writerow(["Not covered", "PIM roles that are eligible but not activated"])


# ==========================================================================
# Window
# ==========================================================================

def main():
    try:
        import tkinter as tk
        from tkinter import ttk, filedialog, messagebox, font as tkfont
    except ImportError:
        raise SystemExit("tkinter is not available in this Python install.")

    root = tk.Tk()
    root.title(f"{APP_NAME} v{__version__}")
    root.geometry("1100x600")
    root.minsize(760, 400)
    messages = queue.Queue()
    state = {"path": None, "result": None, "generated": None}

    top = ttk.Frame(root, padding=10)
    top.pack(fill="x")
    pick_button = ttk.Button(top, text="1. Choose file")
    check_button = ttk.Button(top, text="2. Check against Azure", state="disabled")
    save_button = ttk.Button(top, text="3. Save check result", state="disabled")
    for button in (pick_button, check_button, save_button):
        button.pack(side="left", padx=(0, 8))
    generate_button = ttk.Button(top, text="Generate my access file")
    export_button = ttk.Button(top, text="Export access file", state="disabled")
    export_button.pack(side="right")
    generate_button.pack(side="right", padx=(0, 8))
    file_label = ttk.Label(top, text="No file chosen")
    file_label.pack(side="left", padx=8)

    banner = tk.Label(root, text="Choose the monthly access file, or generate your own from Azure.", anchor="w",
                      padx=12, pady=10, bg="#e8eaed", fg="#202124", font=("TkDefaultFont", 12, "bold"))
    banner.pack(fill="x", padx=10)
    details = ttk.Label(root, padding=(12, 6), justify="left", wraplength=1050)
    details.pack(fill="x")
    root.bind("<Configure>", lambda e: e.widget is root and details.configure(wraplength=e.width - 40))

    mod, copy_key = ("Command", "Cmd+C") if sys.platform == "darwin" else ("Control", "Ctrl+C")
    hint = ttk.Frame(root, padding=(12, 0, 12, 4))
    hint.pack(fill="x")
    ttk.Label(hint, text="Double-click a cell to copy it. Right-click for more. "
                         f"Select rows and press {copy_key} to copy them.").pack(side="left")
    copied_label = tk.Label(hint, fg="#188038")
    copied_label.pack(side="right")

    frame = ttk.Frame(root, padding=(10, 0, 10, 10))
    frame.pack(fill="both", expand=True)
    columns = (("status", "Status", 120), ("role", "Role", 210),
               ("sub", "Subscription", 240), ("rg", "Resource group", 300),
               ("via", "How you have it", 180))
    heads = [c[1] for c in columns]
    table = ttk.Treeview(frame, columns=[c[0] for c in columns], show="headings", selectmode="extended")
    for name, title, width in columns:
        table.heading(name, text=title, anchor="w")
        table.column(name, width=width, minwidth=60, stretch=name == "via")
    bar_y = ttk.Scrollbar(frame, orient="vertical", command=table.yview)
    bar_x = ttk.Scrollbar(frame, orient="horizontal", command=table.xview)
    table.configure(yscrollcommand=bar_y.set, xscrollcommand=bar_x.set)
    bar_y.pack(side="right", fill="y")
    bar_x.pack(side="bottom", fill="x")
    table.pack(fill="both", expand=True)
    table.tag_configure(IN_AZURE, background="#ffffff", foreground="#202124")
    table.tag_configure(OK, background="#e6f4ea", foreground="#202124")
    table.tag_configure(NOT_IN_AZURE, background="#fce8e6", foreground="#202124")
    table.tag_configure(NOT_IN_FILE, background="#fef7e0", foreground="#202124")

    # ----- copy helpers (same behaviour as nsg-lookup) -----
    copied_job = {"id": None}

    def to_clipboard(text, what):
        root.clipboard_clear()
        root.clipboard_append(text)
        root.update_idletasks()
        copied_label.configure(text=f"Copied {what}")
        if copied_job["id"]:
            root.after_cancel(copied_job["id"])
        copied_job["id"] = root.after(2500, lambda: copied_label.configure(text=""))

    def cell_at(event):
        if table.identify_region(event.x, event.y) != "cell":
            return None, None
        return table.identify_row(event.y), int(table.identify_column(event.x)[1:]) - 1

    def value_of(item, index):
        return table.set(item, columns[index][0])

    def copy_cell(item, index):
        value = value_of(item, index)
        to_clipboard(value, value[:60])

    def copy_rows(items):
        if items:
            lines = ["\t".join(heads)]
            lines += ["\t".join(value_of(i, n) for n in range(len(heads))) for i in items]
            to_clipboard("\n".join(lines), f"{len(items)} row{'s' if len(items) > 1 else ''}")

    def copy_column(index):
        items = table.get_children()
        to_clipboard("\n".join(value_of(i, index) for i in items),
                     f"{heads[index]} column ({len(items)} values)")

    def on_double(event):
        item, index = cell_at(event)
        if item:
            copy_cell(item, index)
            return "break"

    menu = tk.Menu(root, tearoff=0)

    def on_right(event):
        item, index = cell_at(event)
        if not item:
            return
        if item not in table.selection():
            table.selection_set(item)
        table.focus_set()
        chosen = table.selection()
        menu.delete(0, "end")
        menu.add_command(label=f"Copy cell ({heads[index]})", command=lambda: copy_cell(item, index))
        menu.add_command(label=f"Copy {len(chosen)} selected row{'s' if len(chosen) > 1 else ''}",
                         command=lambda: copy_rows(chosen))
        menu.add_command(label=f"Copy {heads[index]} column", command=lambda: copy_column(index))
        menu.add_separator()
        menu.add_command(label="Copy all results", command=lambda: copy_rows(table.get_children()))
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    def select_all(event):
        table.selection_set(table.get_children())
        return "break"

    table.bind("<Double-1>", on_double)
    table.bind("<Button-3>", on_right)
    if sys.platform == "darwin":
        table.bind("<Button-2>", on_right)
        table.bind("<Control-Button-1>", on_right)
    for letter in "cC":
        table.bind(f"<{mod}-{letter}>", lambda e: copy_rows(table.selection()))
    for letter in "aA":
        table.bind(f"<{mod}-{letter}>", select_all)

    def set_banner(text, colour="#e8eaed"):
        banner.configure(text=text, bg=colour)

    def fit_columns():
        """Widens each column to its longest value. Drag the dividers to change it."""
        measure = tkfont.nametofont("TkDefaultFont").measure
        for name, title, _ in columns:
            longest = max([measure(table.set(i, name)) for i in table.get_children()] + [measure(title) + 10])
            table.column(name, width=min(longest + 24, 620))

    def clear():
        state["result"] = None
        table.delete(*table.get_children())
        details.configure(text="")
        save_button.configure(state="disabled")

    def choose():
        path = filedialog.askopenfilename(
            title="Choose the monthly access file",
            filetypes=[("CSV or text", "*.csv *.txt"), ("All files", "*.*")])
        if path:
            state["path"] = path
            file_label.configure(text=os.path.basename(path))
            check_button.configure(state="normal")
            clear()
            set_banner("Ready. Click 'Check against Azure'.")

    def worker(path, generate):
        try:
            messages.put(("done", run(path, generate, lambda t: messages.put(("progress", t)))))
        except CheckError as error:
            messages.put(("error", str(error)))
        except Exception as error:                 # never leave the window stuck
            messages.put(("error", f"Unexpected problem: {type(error).__name__}: {error}"))

    def start(generate):
        clear()
        for button in (pick_button, check_button, generate_button, export_button):
            button.configure(state="disabled")
        set_banner("Starting...")
        threading.Thread(target=worker, args=(state["path"], generate), daemon=True).start()

    def save_generated(result):
        stamp = re.sub(r"\D", "", result["checked"])      # when it was read from Azure
        stamp = f"{stamp[:8]}_{stamp[8:]}"
        path = filedialog.asksaveasfilename(title="Save your access file", defaultextension=".csv",
                                            initialfile=f"my_access_{stamp}.csv",
                                            filetypes=[("CSV (opens in Excel)", "*.csv")])
        if not path:
            return
        try:
            count = save_access_file(result["generated"], path)
        except OSError as error:
            messagebox.showerror(APP_NAME, f"Could not save the file:\n{error}")
            return
        text = f"Access file saved with {count} entries:\n{path}"
        if result["unread_subs"]:
            text += "\n\nNot included (could not be read):\n" + "\n".join(result["unread_subs"])
        messagebox.showinfo(APP_NAME, text)

    def show(result):
        state["result"] = result
        for row in result["rows"]:
            table.insert("", "end", tags=(row["status"],),
                         values=(row["status"], row["role"],
                                 *split_scope(row["scope"], result["sub_names"]), row["via"]))
        fit_columns()
        good, text = verdict(result)
        set_banner(text, "#ceead6" if good else "#feefc3")
        name = f"Name in file: {', '.join(result['names'])}    " if result["file"] else ""
        lines = [f"{name}Azure login: {result['login']}    Checked: {result['checked']}",
                 f"Subscription checked: {', '.join(result['subs'])}"]
        if result["other_subs"]:
            lines.append("Your login also sees subscriptions the monthly file does not cover (not checked): "
                         + ", ".join(result["other_subs"]))
        if result["generated"] is not None:
            lines.append(f"Access file ready, click 'Export access file' to save it. "
                         f"Covers: {', '.join(result['generated_subs'])}")
            if result["unread_subs"]:
                lines.append(f"Not in access file (could not be read): {', '.join(result['unread_subs'])}")
        details.configure(text="\n".join(lines))
        save_button.configure(state="normal" if result["file"] else "disabled")
        if result["generated"] is not None:
            state["generated"] = result            # kept until the next Generate
            export_button.configure(state="normal")

    def save():
        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M")
        path = filedialog.asksaveasfilename(defaultextension=".csv",
                                            initialfile=f"access_review_{stamp}.csv",
                                            filetypes=[("CSV (opens in Excel)", "*.csv")])
        if path:
            try:
                save_report(state["result"], path)
                messagebox.showinfo(APP_NAME, f"Report saved:\n{path}")
            except OSError as error:
                messagebox.showerror(APP_NAME, f"Could not save the report:\n{error}")

    def poll():
        while not messages.empty():
            kind, data = messages.get()
            if kind == "progress":
                set_banner(data)
                continue
            pick_button.configure(state="normal")
            generate_button.configure(state="normal")
            export_button.configure(state="normal" if state["generated"] else "disabled")
            check_button.configure(state="normal" if state["path"] else "disabled")
            if kind == "done":
                show(data)
            else:
                set_banner("Check did not finish. No result.", "#fad2cf")
                messagebox.showerror(APP_NAME, data)
        root.after(100, poll)

    pick_button.configure(command=choose)
    check_button.configure(command=lambda: start(False))
    generate_button.configure(command=lambda: start(True))
    export_button.configure(command=lambda: save_generated(state["generated"]))
    save_button.configure(command=save)
    poll()
    root.mainloop()


if __name__ == "__main__":
    main()
