"""Backwards-compatible public facade forwarding to the modular v3.0 engine."""
from .controller import SimulatorController, default_paths as defaults, init_lab, list_runs
from .profiles import FamilyProfileManager
from .restore import restore_run, verify_lab as verify
from .safety_guard import MARKER, SafetyGuard
from .logger import SCHEMA_VERSION, sha256_file as digest, utc_now as now


def load_profiles():
    return FamilyProfileManager().list_profiles()


def run_simulation(family, mode, variation, target, workspace, delay_scale=1.0, vm_role="unprotected"):
    return SimulatorController(target, workspace).run_scenario(
        family=family, mode=mode, variation=variation, vm_role=vm_role, delay_scale=delay_scale
    )


def arm_kill(workspace):
    SafetyGuard(workspace, workspace).arm_kill()


def reset_kill(workspace):
    return SafetyGuard(workspace, workspace).reset_kill()
