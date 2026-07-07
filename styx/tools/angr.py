from __future__ import annotations

"""angr — symbolic execution analysis for binaries.

Three modes:
  cfg     — CFGAccurate control-flow-graph extraction
  explore — path-constraint exploration to a target address
  avoid   — find a path that reaches success while avoiding an address
"""

from pathlib import Path
from typing import Optional

from styx.tools.common import detect_magic, read_file_bytes

# angr is a declared dependency — import at module level so the error is loud.
try:
    import angr
    import claripy
except ImportError as _exc:
    raise ImportError(
        "angr is required: pip install angr"
    ) from _exc


# ── Architecture helpers ────────────────────────────────────────────────────

_ANGR_ARCH_MAP = {
    "x86": "X86",
    "x86_64": "AMD64",
    "ARM": "ARM",
    "AArch64": "AARCH64",
    "MIPS": "MIPS32",
}


def _resolve_angr_arch(path: str, data: bytes) -> Optional[str]:
    """Return angr arch string from auto-detected file header."""
    magic = detect_magic(data)
    if magic is None:
        return None
    arch = magic.get("arch", "unknown")
    return _ANGR_ARCH_MAP.get(arch)


# ── Mode implementations ───────────────────────────────────────────────────

def _mode_cfg(proj: angr.Project, base_addr: int) -> dict:
    """Build CFGFast and return nodes/edges."""
    cfg = proj.analyses.CFGFast(
        cross_references=True,
    )

    nodes = []
    for node in cfg.graph.nodes():
        if node.block is None:
            continue
        nodes.append({
            "type": "block",
            "addr": node.addr,
            "size": node.size if hasattr(node, 'size') else 0,
            "func_addr": node.function_address if hasattr(node, "function_address") else 0,
        })

    edges = []
    for src, dst, data in cfg.graph.edges(data=True):
        edges.append({
            "from_id": str(src.addr),
            "to_id": str(dst.addr),
            "rel_type": data.get("jumpkind", "unknown"),
        })

    func_count = len(cfg.functions)
    output_lines = [
        f"CFG: {len(nodes)} blocks, {len(edges)} edges, {func_count} functions",
    ]
    for func_addr in sorted(cfg.functions.keys())[:30]:
        func = cfg.functions[func_addr]
        output_lines.append(f"  {func.name or f'sub_{func_addr:x}'} @ 0x{func_addr:x} ({len(func.block_addrs_set)} blocks)")

    return {
        "success": True,
        "error": None,
        "output": "\n".join(output_lines),
        "discovered_nodes": nodes,
        "discovered_edges": edges,
        "hypothesis_updates": [],
    }


def _mode_explore(proj: angr.Project, base_addr: int, target_addr: int) -> dict:
    """Explore paths to target_addr and return path constraints."""
    state = proj.factory.entry_state(addr=base_addr)
    simgr = proj.factory.simgr(state)
    simgr.explore(find=target_addr)

    if not simgr.found:
        return {
            "success": True,
            "error": None,
            "output": f"No path found to 0x{target_addr:x} after exploration",
            "discovered_nodes": [],
            "discovered_edges": [],
            "hypothesis_updates": [],
        }

    found_state = simgr.found[0]
    constraints = found_state.solver.constraints

    # Extract concrete input bytes if available
    input_desc = ""
    try:
        stdin_size = 64
        stdin_bytes = found_state.posix.stdin.concrete
        input_desc = f"Concrete stdin ({len(stdin_bytes)} bytes): {stdin_bytes[:128].hex()}"
    except Exception:
        input_desc = "(no concrete stdin input)"

    output_lines = [
        f"Path to 0x{target_addr:x} found",
        f"Constraints: {len(constraints)}",
        input_desc,
    ]

    # Build constraint summaries
    nodes = []
    for i, c in enumerate(constraints[:20]):
        nodes.append({
            "type": "constraint",
            "index": i,
            "constraint": str(c)[:200],
        })

    return {
        "success": True,
        "error": None,
        "output": "\n".join(output_lines),
        "discovered_nodes": nodes,
        "discovered_edges": [],
        "hypothesis_updates": [],
    }


def _mode_avoid(proj: angr.Project, base_addr: int, avoid_addr: int) -> dict:
    """Find a path that avoids avoid_addr and reaches a success condition."""
    state = proj.factory.entry_state(addr=base_addr)
    simgr = proj.factory.simgr(state)
    simgr.explore(avoid=avoid_addr)

    # Any non-avoided path counts as success
    if simgr.active:
        active_state = simgr.active[0]
        output_lines = [
            f"Path avoiding 0x{avoid_addr:x} found (state still active)",
            f"Active states: {len(simgr.active)}",
        ]
        try:
            stdin_bytes = active_state.posix.stdin.concrete
            output_lines.append(f"Concrete stdin ({len(stdin_bytes)} bytes): {stdin_bytes[:128].hex()}")
        except Exception:
            output_lines.append("(no concrete stdin input)")

        return {
            "success": True,
            "error": None,
            "output": "\n".join(output_lines),
            "discovered_nodes": [
                {"type": "state", "addr": active_state.addr, "status": "active"},
            ],
            "discovered_edges": [],
            "hypothesis_updates": [],
        }

    # All states hit avoid or errored
    errored = simgr.errored
    deadended = simgr.deadended
    output_lines = [
        f"No active path after avoiding 0x{avoid_addr:x}",
        f"  Deadended: {len(deadended)}, Errored: {len(errored)}",
    ]
    if errored:
        output_lines.append(f"  First error: {errored[0]}")

    return {
        "success": True,
        "error": None,
        "output": "\n".join(output_lines),
        "discovered_nodes": [],
        "discovered_edges": [],
        "hypothesis_updates": [],
    }


# ── Main entry point ────────────────────────────────────────────────────────

def angr_analyze(
    binary_path: str,
    target_addr: int = 0,
    mode: str = "explore",
) -> dict:
    """Symbolic execution analysis using angr.

    Modes:
      cfg     — CFGAccurate control-flow-graph extraction
      explore — path-constraint exploration to *target_addr*
      avoid   — find a path that avoids *target_addr*

    Returns the standard Styx RE tool format:
      {success, error, output, discovered_nodes, discovered_edges, hypothesis_updates}
    """
    try:
        data = read_file_bytes(binary_path)
    except (FileNotFoundError, ValueError) as exc:
        return _fail(str(exc))

    arch = _resolve_angr_arch(binary_path, data)
    if arch is None:
        return _fail(f"Cannot detect architecture for angr: {binary_path}")

    try:
        proj = angr.Project(binary_path, auto_load_libs=False)
    except Exception as exc:
        return _fail(f"angr load failed: {exc}")

    base_addr = proj.loader.main_object.entry

    if mode == "cfg":
        return _mode_cfg(proj, base_addr)
    if mode == "explore":
        if target_addr == 0:
            return _fail("explore mode requires target_addr != 0")
        return _mode_explore(proj, base_addr, target_addr)
    if mode == "avoid":
        if target_addr == 0:
            return _fail("avoid mode requires target_addr != 0")
        return _mode_avoid(proj, base_addr, target_addr)

    return _fail(f"Unknown mode: {mode!r} (expected cfg/explore/avoid)")


def _fail(msg: str) -> dict:
    return {
        "success": False,
        "error": msg,
        "output": "",
        "discovered_nodes": [],
        "discovered_edges": [],
        "hypothesis_updates": [],
    }
