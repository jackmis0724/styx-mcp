from __future__ import annotations

"""pipeline — batch execution of RE analysis steps on a binary."""

from typing import Callable

from functools import partial

from styx.tools.deobfuscate import deobfuscate
from styx.tools.disasm import disasm
from styx.tools.hexdump import hexdump
from styx.tools.strings import strings
from styx.tools.xref import xref

try:
    from styx.tools.angr import angr_analyze

    def _angr_cfg_step(binary_path: str) -> dict:
        return angr_analyze(binary_path, mode="cfg")

    _ANGR_AVAILABLE = True
except ImportError:
    _ANGR_AVAILABLE = False

    def _angr_cfg_step(binary_path: str) -> dict:
        return {
            "success": False,
            "error": "angr not installed: pip install angr",
            "output": "",
            "discovered_nodes": [],
            "discovered_edges": [],
            "hypothesis_updates": [],
        }


# Step registry: name → callable(binary_path) -> dict
_STEP_REGISTRY: dict[str, Callable[[str], dict]] = {
    "hexdump": hexdump,
    "disasm": disasm,
    "strings": strings,
    "xref": xref,
    "angr_cfg": _angr_cfg_step,
    "deobfuscate": deobfuscate,
}

VALID_STEPS = frozenset(_STEP_REGISTRY)


def run_pipeline(binary_path: str, steps: list[str]) -> dict:
    """Execute a sequence of RE analysis steps on *binary_path*.

    Available steps: hexdump, disasm, strings, xref, angr_cfg.
    Step failure does not block subsequent steps.

    Returns:
        {
            success: bool,          # True if at least one step succeeded
            error: str | None,      # summary of failures, if any
            output: str,            # combined human-readable output
            results: dict,          # step_name -> step result dict
            discovered_nodes: list, # merged from all successful steps
            discovered_edges: list, # merged from all successful steps
        }
    """
    invalid = [s for s in steps if s not in VALID_STEPS]
    if invalid:
        return {
            "success": False,
            "error": f"Unknown steps: {', '.join(invalid)}. Valid: {', '.join(sorted(VALID_STEPS))}",
            "output": "",
            "results": {},
            "discovered_nodes": [],
            "discovered_edges": [],
        }

    if not steps:
        return {
            "success": False,
            "error": "No steps provided",
            "output": "",
            "results": {},
            "discovered_nodes": [],
            "discovered_edges": [],
        }

    results: dict[str, dict] = {}
    output_parts: list[str] = []
    all_nodes: list[dict] = []
    all_edges: list[dict] = []
    failures: list[str] = []
    success_count = 0

    for step_name in steps:
        handler = _STEP_REGISTRY[step_name]
        try:
            result = handler(binary_path)
        except Exception as exc:
            result = {
                "success": False,
                "error": f"{step_name} crashed: {exc}",
                "output": "",
                "discovered_nodes": [],
                "discovered_edges": [],
                "hypothesis_updates": [],
            }

        results[step_name] = result

        if result.get("success"):
            success_count += 1
            all_nodes.extend(result.get("discovered_nodes", []))
            all_edges.extend(result.get("discovered_edges", []))
        else:
            err = result.get("error", "unknown error")
            failures.append(f"{step_name}: {err}")

        step_output = result.get("output", "")
        if step_output:
            output_parts.append(f"=== {step_name} ===\n{step_output}")

    combined_output = "\n\n".join(output_parts)
    error_summary = "; ".join(failures) if failures else None

    return {
        "success": success_count > 0,
        "error": error_summary,
        "output": combined_output,
        "results": results,
        "discovered_nodes": all_nodes,
        "discovered_edges": all_edges,
    }
