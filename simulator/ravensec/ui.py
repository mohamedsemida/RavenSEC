from __future__ import annotations

import json
import threading
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk

from .controller import SimulatorController


def launch(target: Path, workspace: Path) -> None:
    ctrl = SimulatorController(target, workspace)
    profiles = ctrl.list_profiles()

    root = tk.Tk()
    root.title("RavenSEC Safe Simulator v3.0 — Graduation Project Edition")
    root.geometry("1040x760")
    root.minsize(900, 640)

    style = ttk.Style(root)
    style.configure("Title.TLabel", font=("Segoe UI", 17, "bold"), foreground="#142B50")
    style.configure("Sub.TLabel", font=("Segoe UI", 9), foreground="#475569")
    style.configure("Hdr.TLabelframe.Label", font=("Segoe UI", 9, "bold"), foreground="#142B50")

    top = ttk.Frame(root, padding=(14, 12, 14, 6))
    top.pack(fill="x")
    ttk.Label(top, text="RavenSEC Safe Ransomware Behavior Simulator v3.0", style="Title.TLabel").pack(anchor="w")
    ttk.Label(
        top,
        text="6 Family Profiles + COMMON-001 + BENIGN-001  |  Reversible Test-Key Modification  |  Path Guard & Kill Switch  |  Unified JSONL v3.0",
        style="Sub.TLabel",
    ).pack(anchor="w")

    paths = ttk.LabelFrame(root, text="Isolated Lab Boundary", padding=8, style="Hdr.TLabelframe")
    paths.pack(fill="x", padx=14, pady=4)
    ttk.Label(paths, text=f"Dummy Lab Folder : {target}").pack(anchor="w")
    ttk.Label(paths, text=f"Workspace / Logs : {workspace}").pack(anchor="w")

    cfg = ttk.LabelFrame(root, text="Scenario Configuration", padding=10, style="Hdr.TLabelframe")
    cfg.pack(fill="x", padx=14, pady=4)

    ttk.Label(cfg, text="Profile / Scenario").grid(row=0, column=0, sticky="w", padx=6)
    fam_var = tk.StringVar(value="lockbit")
    fam_box = ttk.Combobox(cfg, textvariable=fam_var, values=list(profiles.keys()), state="readonly", width=16)
    fam_box.grid(row=1, column=0, padx=6, pady=2, sticky="w")

    ttk.Label(cfg, text="Mode").grid(row=0, column=1, sticky="w", padx=6)
    mode_var = tk.StringVar(value="impact")
    mode_box = ttk.Combobox(cfg, textvariable=mode_var, values=["impact", "exfil_only", "telemetry", "benign"], state="readonly", width=14)
    mode_box.grid(row=1, column=1, padx=6, pady=2, sticky="w")

    ttk.Label(cfg, text="Variation").grid(row=0, column=2, sticky="w", padx=6)
    var_var = tk.StringVar(value="v1")
    ttk.Combobox(cfg, textvariable=var_var, values=["v1", "v2", "v3"], state="readonly", width=8).grid(row=1, column=2, padx=6, pady=2, sticky="w")

    ttk.Label(cfg, text="VM Role").grid(row=0, column=3, sticky="w", padx=6)
    vm_var = tk.StringVar(value="unprotected")
    ttk.Combobox(cfg, textvariable=vm_var, values=["unprotected", "protected"], state="readonly", width=13).grid(row=1, column=3, padx=6, pady=2, sticky="w")

    ttk.Label(cfg, text="Mod Override").grid(row=0, column=4, sticky="w", padx=6)
    mod_var = tk.StringVar(value="default")
    ttk.Combobox(cfg, textvariable=mod_var, values=["default", "full", "partial", "rename_only", "none"], state="readonly", width=13).grid(row=1, column=4, padx=6, pady=2, sticky="w")

    def on_family_change(_event=None):
        p = profiles[fam_var.get()]
        mode_box["values"] = p["modes"]
        mode_var.set(p["modes"][0])

    fam_box.bind("<<ComboboxSelected>>", on_family_change)

    status_var = tk.StringVar(value="Ready — initialize dummy lab before first run.")
    ttk.Label(root, textvariable=status_var, padding=(16, 4), foreground="#0E4D6B").pack(fill="x")

    log = tk.Text(root, height=20, wrap="word", font=("Consolas", 9), bg="#0F172A", fg="#E2E8F0", insertbackground="#FFFFFF")
    log.pack(fill="both", expand=True, padx=14, pady=4)

    last_run_id = tk.StringVar(value="")

    def write(msg: str) -> None:
        log.insert("end", msg + "\n")
        log.see("end")
        root.update_idletasks()

    def worker(label: str, fn) -> None:
        def task():
            try:
                root.after(0, lambda: status_var.set(f"Running: {label}..."))
                result = fn()
                if isinstance(result, dict) and "run_id" in result:
                    last_run_id.set(result["run_id"])
                    display = {k: v for k, v in result.items() if k != "file_records"}
                else:
                    display = result
                root.after(0, lambda: write(f"=== {label} ===\n" + json.dumps(display, indent=2, ensure_ascii=False) + "\n"))
                root.after(0, lambda: status_var.set(f"Completed: {label}."))
            except Exception as exc:
                root.after(0, lambda: write(f"[ERROR] {label}: {exc}\n"))
                root.after(0, lambda: status_var.set(f"Error in {label} — see log."))
        threading.Thread(target=task, daemon=True).start()

    def run_action():
        ov = None if mod_var.get() == "default" else mod_var.get()
        worker(
            f"Run {fam_var.get().upper()} ({mode_var.get()}/{var_var.get()})",
            lambda: ctrl.run_scenario(
                family=fam_var.get(),
                mode=mode_var.get(),
                variation=var_var.get(),
                vm_role=vm_var.get(),
                override_mod_mode=ov,
            ),
        )

    def restore_action():
        rid = last_run_id.get().strip()
        if not rid:
            runs = ctrl.list_runs()
            if not runs:
                messagebox.showinfo("Restore", "No simulation runs found yet.")
                return
            rid = runs[-1]["run_id"]
        worker(f"Restore {rid}", lambda: ctrl.restore(rid, cleanup_staging=True))

    btns = ttk.Frame(root, padding=(14, 6))
    btns.pack(fill="x")
    ttk.Button(btns, text="1. Init Lab", command=lambda: worker("Init Dummy Lab", lambda: ctrl.init_lab())).pack(side="left", padx=3)
    ttk.Button(btns, text="2. Run Scenario", command=run_action).pack(side="left", padx=3)
    ttk.Button(btns, text="3. Restore Last Run", command=restore_action).pack(side="left", padx=3)
    ttk.Button(btns, text="Verify SHA-256", command=lambda: worker("Verify SHA-256", ctrl.verify)).pack(side="left", padx=3)
    ttk.Button(btns, text="Safety Self-Check", command=lambda: worker("Path Guard Self-Check", ctrl.safety_self_check)).pack(side="left", padx=3)
    ttk.Button(btns, text="List Runs", command=lambda: worker("List Runs", ctrl.list_runs)).pack(side="left", padx=3)

    btns2 = ttk.Frame(root, padding=(14, 0, 14, 10))
    btns2.pack(fill="x")
    ttk.Button(btns2, text="STOP (Kill Switch)", command=lambda: (ctrl.arm_kill(), write("[CONTROL] Kill Switch armed.\n"))).pack(side="left", padx=3)
    ttk.Button(btns2, text="Reset Kill Switch", command=lambda: (ctrl.reset_kill(), write("[CONTROL] Kill Switch cleared.\n"))).pack(side="left", padx=3)
    ttk.Button(btns2, text="Clear Log", command=lambda: log.delete("1.0", "end")).pack(side="left", padx=3)

    root.mainloop()
