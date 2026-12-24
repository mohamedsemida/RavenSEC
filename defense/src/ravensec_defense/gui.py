"""Tkinter desktop interface: status, incidents, events, recovery actions."""
from __future__ import annotations

import json

from .config import DefenseConfig
from .engine import DefenseEngine


def run_gui(config: DefenseConfig | None = None) -> int:
    try:
        import tkinter as tk
        from tkinter import messagebox, ttk
    except ImportError:
        print("Tkinter is not available on this system")
        return 1

    engine = DefenseEngine(config or DefenseConfig())
    root = tk.Tk()
    root.title("RavenSEC Defense")
    root.geometry("920x600")

    status_var = tk.StringVar(value="Loading…")
    ttk.Label(root, textvariable=status_var, font=("Segoe UI", 12, "bold"),
              padding=10).pack(anchor="w")

    notebook = ttk.Notebook(root)
    notebook.pack(fill="both", expand=True, padx=10, pady=5)
    texts: dict[str, tk.Text] = {}
    for name in ("Incidents", "Events", "Snapshots"):
        frame = ttk.Frame(notebook)
        text = tk.Text(frame, wrap="word", font=("Consolas", 9))
        text.pack(fill="both", expand=True)
        notebook.add(frame, text=name)
        texts[name] = text

    def refresh() -> None:
        status = engine.status()
        status_var.set(
            f"Mode: {status['mode']}   Decisions: {status['decisions']}   "
            f"Blocked: {status['blocked_operations']}   "
            f"Incidents: {status['incidents']}   Canaries: {status['canaries']}")
        payloads = {
            "Incidents": engine.incidents(50),
            "Events": engine.event_log.read_recent(50),
            "Snapshots": engine.vault.list_snapshots(50),
        }
        for name, payload in payloads.items():
            widget = texts[name]
            widget.delete("1.0", "end")
            widget.insert("end", json.dumps(payload, indent=2, default=str))
        root.after(5000, refresh)

    def deploy_canaries() -> None:
        created = engine.canaries.deploy(engine.config.expanded_protected_roots())
        messagebox.showinfo("RavenSEC Defense",
                            f"Canaries deployed: {len(created)} new")
        refresh()

    def verify_log() -> None:
        result = engine.event_log.verify()
        messagebox.showinfo("Event log", json.dumps(result, indent=2))

    buttons = ttk.Frame(root, padding=10)
    buttons.pack(fill="x")
    ttk.Button(buttons, text="Refresh", command=refresh).pack(side="left", padx=4)
    ttk.Button(buttons, text="Deploy canaries", command=deploy_canaries).pack(
        side="left", padx=4)
    ttk.Button(buttons, text="Verify event log", command=verify_log).pack(
        side="left", padx=4)
    refresh()
    root.mainloop()
    return 0
