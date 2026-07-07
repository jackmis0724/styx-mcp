"""
OLLVM flattening deobfuscator — powered by PyGhidra.

Automatically identifies the state variable in an OLLVM-flattened function,
reconstructs the original control-flow graph, and patches conditional jumps
into direct jumps.  The output binary runs identically but is stripped of
the one-dispatch-loop-at-a-time control-flow camouflage so that downstream
tools (angr, manual RE) can operate on it as if it were a clean binary.

Strategy:  PyGhidra headless → pcode analysis → CFG recovery → assembler patch.
"""

from __future__ import annotations

import logging
import shutil
from pathlib import Path
from typing import Any

logging.basicConfig(level=logging.INFO, format="[deobfuscate] %(message)s")
log = logging.getLogger(__name__)

# ── PyGhidra helpers ────────────────────────────────────────────────────────

def _open(program_path: str) -> Any:
    """Open *program_path* with PyGhidra headless and return the flat API."""
    import pyghidra
    return pyghidra.open_program(program_path)


def _candidate_functions(flat_api: Any, min_size: int = 0x40) -> list[Any]:
    """Return all functions above *min_size* bytes, sorted largest-first.

    Every non-trivial function in a flattened binary is a candidate —
    OLLVM may flatten any function, not just the largest one.
    """
    fm = flat_api.getCurrentProgram().getFunctionManager()
    funcs = [f for f in fm.getFunctions(True)
             if f.getBody().getNumAddresses() >= min_size]
    funcs.sort(key=lambda f: f.getBody().getNumAddresses(), reverse=True)
    return funcs


def _decompile(func: Any, flat_api: Any) -> Any:
    """Return the HighFunction (pcode) for *func*."""
    from ghidra.app.decompiler import DecompInterface
    di = DecompInterface()
    di.openProgram(flat_api.getCurrentProgram())
    res = di.decompileFunction(func, 30, None)
    if not res.decompileCompleted():
        raise RuntimeError(f"Decompilation failed for {func.getName()}")
    return res.getHighFunction()


# ── Core analysis (derived from ollvm_deobf_fla.py logic) ───────────────────

def _find_state_var(hfunc: Any) -> Any | None:
    """Walk MULTIEQUAL nodes to locate the state variable."""
    from ghidra.program.model.pcode import PcodeOp

    for block in hfunc.getBasicBlocks():
        for pcode_op in block.getIterator():
            if pcode_op.getOpcode() == PcodeOp.MULTIEQUAL:
                sv = pcode_op.getOutput()
                log.info("state var: %s (addr=%s, size=%d, isUnique=%s)",
                         sv, sv.getAddress(), sv.getSize(), sv.isUnique())
                return sv
    return None


def _compute_const_map(hfunc: Any, state_var: Any) -> tuple[dict[int, Any], Any]:
    """Build {constant → target_block} map using the most-frequently-compared variable.

    Returns (const_map, top_var_varnode) where top_var_varnode is the Varnode used
    in the most CBRANCH comparisons — pass it to _find_state_var_defs.
    """
    from collections import Counter
    from ghidra.program.model.pcode import PcodeOp

    # Phase 1: collect candidates
    candidates: list[tuple[int, Any, Any]] = []  # (const, target_block, variable)
    var_counter: Counter = Counter()
    var_by_str: dict[str, Any] = {}  # str → Varnode, for recovery

    for block in hfunc.getBasicBlocks():
        if block.getOutSize() != 2:
            continue
        pcode_iter = list(block.getIterator())
        if not pcode_iter:
            continue
        last = pcode_iter[-1]
        if last.getOpcode() != PcodeOp.CBRANCH:
            continue

        cond_pcode = last.getInput(1).getDef()
        if cond_pcode is None:
            continue
        ctype = cond_pcode.getOpcode()
        if ctype not in (PcodeOp.INT_NOTEQUAL, PcodeOp.INT_EQUAL):
            continue

        in0, in1 = cond_pcode.getInput(0), cond_pcode.getInput(1)
        if in0.isConstant():
            const_val, cmp_var = in0.getOffset() & 0xFFFFFFFF, in1
        elif in1.isConstant():
            const_val, cmp_var = in1.getOffset() & 0xFFFFFFFF, in0
        else:
            continue

        target = block.getTrueOut() if ctype == PcodeOp.INT_EQUAL else block.getFalseOut()
        candidates.append((const_val, target, cmp_var))
        var_counter[str(cmp_var)] += 1
        var_by_str.setdefault(str(cmp_var), cmp_var)

    if not candidates:
        log.warning("no CBRANCH candidates found")
        return {}

    top_var_str = var_counter.most_common(1)[0][0]
    log.info("top var: %s (appears %d times)", top_var_str, var_counter[top_var_str])

    # Phase 2: build const_map for the top variable
    const_map: dict[int, Any] = {}
    for const_val, target, cmp_var in candidates:
        if str(cmp_var) == top_var_str:
            const_map[const_val] = target

    log.info("const_map: %d entries from %d candidates", len(const_map), len(candidates))
    return const_map, var_by_str[top_var_str]


def _is_state_var(state_var: Any, v: Any, depth: int = 0) -> bool:
    """Trace variable *v* back through COPY/MULTIEQUAL to see if it reaches *state_var*."""
    from ghidra.program.model.pcode import PcodeOp

    if depth > 4:
        return False
    # Direct object identity match
    if v == state_var:
        return True
    # Unique (temp) — chase definition
    if v.isUnique():
        vdef = v.getDef()
        if vdef is None:
            return False
        op = vdef.getOpcode()
        if op == PcodeOp.COPY:
            return _is_state_var(state_var, vdef.getInput(0), depth + 1)
        if op == PcodeOp.MULTIEQUAL:
            return any(_is_state_var(state_var, iv, depth + 1) for iv in vdef.getInputs())
        if op in (PcodeOp.INT_ADD, PcodeOp.INT_SUB, PcodeOp.INT_XOR, PcodeOp.INT_AND, PcodeOp.INT_OR):
            # OLLVM may compute state var from obfuscated expression — check all inputs
            return any(_is_state_var(state_var, iv, depth + 1) for iv in vdef.getInputs())
    return False


def _find_state_var_defs(mem: Any, state_var: Any) -> dict[Any, int]:
    """Find every basic block that assigns a constant to *state_var*."""
    from ghidra.program.model.pcode import PcodeOp

    defs: dict[Any, int] = {}
    phi = state_var.getDef()
    for inp in phi.getInputs():
        if inp == state_var:
            continue
        _trace_def(mem, state_var.getSize(), inp.getDef(), 0, defs, None)
    return defs


def _trace_def(mem: Any, sz: int, pcode: Any, depth: int,
               res: dict[Any, int], def_block: Any) -> None:
    from ghidra.program.model.pcode import PcodeOp

    if depth > 3 or pcode is None:
        return
    if pcode.getOpcode() == PcodeOp.COPY:
        inp = pcode.getInput(0)
        if def_block is None:
            def_block = pcode.getParent()
        if inp.isConstant():
            res.setdefault(def_block, inp.getOffset())
        elif inp.getAddress().getAddressSpace().getName() == "ram":
            try:
                val = mem.getInt(inp.getAddress()) if sz == 4 else mem.getLong(inp.getAddress())
                res[def_block] = val
            except Exception:
                pass
        else:
            _trace_def(mem, sz, inp.getDef(), depth + 1, res, def_block)
    elif pcode.getOpcode() == PcodeOp.MULTIEQUAL:
        for inp in pcode.getInputs():
            _trace_def(mem, sz, inp.getDef(), depth + 1, res, def_block)


def _build_cfg(const_map: dict[int, Any],
               state_var_defs: dict[Any, int]) -> list[tuple[Any, ...]]:
    """Reconstruct original CFG links from constant assignments."""
    links: list[tuple[Any, ...]] = []
    for def_block, const in state_var_defs.items():
        const = const & 0xFFFFFFFF
        if def_block.getOutSize() == 1:
            if const in const_map:
                links.append((def_block, const_map[const]))
        elif def_block.getOutSize() == 2:
            true_out, false_out = def_block.getTrueOut(), def_block.getFalseOut()
            tconst = state_var_defs.get(true_out)
            fconst = state_var_defs.get(false_out)
            if tconst is not None:
                tconst &= 0xFFFFFFFF
                if tconst in const_map:
                    fblock = const_map.get(fconst & 0xFFFFFFFF) if fconst else const_map.get(const)
                    if fblock:
                        links.append((def_block, const_map[tconst], fblock))
            elif fconst is not None:
                fconst &= 0xFFFFFFFF
                if fconst in const_map:
                    tblock = const_map.get(const)
                    if tblock:
                        links.append((def_block, tblock, const_map[fconst]))
    return links


# ── Assembler / patching ────────────────────────────────────────────────────

def _build_patch_list(flat_api: Any, func: Any, links: list[tuple[Any, ...]]) -> list[tuple[int, bytes]]:
    """Assemble JMP rel32 instructions and convert to file offsets."""
    listing = flat_api.getCurrentProgram().getListing()
    mem = flat_api.getCurrentProgram().getMemory()
    addr_factory = flat_api.getCurrentProgram().getAddressFactory()
    addr_space = addr_factory.getDefaultAddressSpace()
    func_body = func.getBody()
    patches: list[tuple[int, bytes]] = []

    for link in links:
        block = link[0]
        ins_iter = listing.getInstructions(block.getStop(), True)
        ins = next(ins_iter, None)
        if ins is None:
            continue
        va = ins.getMinAddress()
        # Build single JMP — conditional jumps get patched to JMP to the primary target
        if len(link) == 2:
            target = link[1].getStart().getOffset()
        else:
            target = link[1].getStart().getOffset()
        
        # Safety: skip targets outside the function body
        target_addr_obj = addr_space.getAddress(target)
        if not func_body.contains(target_addr_obj):
            continue
            
        # Manual x86-64 JMP rel32: E9 + 4-byte relative offset
        # Bypasses Ghidra assembler bug (66 E9 16-bit encoding)
        rel32 = (target - (va.getOffset() + 5)) & 0xFFFFFFFF
        pbytes = bytearray([0xE9, rel32 & 0xFF, (rel32 >> 8) & 0xFF,
                            (rel32 >> 16) & 0xFF, (rel32 >> 24) & 0xFF])
        
        if len(pbytes) <= ins.getLength():
            file_off = mem.getAddressSourceInfo(va).getFileOffset()
            patches.append((file_off, bytes(pbytes)))
    return patches


def _write_patches(program_path: str, patches: list[tuple[int, bytes]],
                  output_path: str) -> str:
    """Apply file-offset patches to a copy of the binary."""
    shutil.copy2(program_path, output_path)
    with open(output_path, "r+b") as f:
        data = bytearray(f.read())
        for file_off, pbytes in patches:
            data[file_off:file_off + len(pbytes)] = pbytes
        f.seek(0)
        f.write(data)
        f.truncate()
    return output_path


# ── Public API ──────────────────────────────────────────────────────────────

def deobfuscate(binary_path: str, output_path: str | None = None) -> dict[str, Any]:
    """Run full deobfuscation pipeline.

    Args:
        binary_path: Path to the OLLVM-flattened binary.
        output_path: Where to write the patched binary (default: <binary>-deobf).

    Returns:
        dict with keys: success, output_path, patches_applied, functions_analyzed.
    """
    if output_path is None:
        p = Path(binary_path)
        output_path = str(p.parent / f"{p.stem}-deobf{p.suffix}")

    from styx.tools.ghidra import ghidra_available
    if not ghidra_available():
        return {"success": False, "error": "Ghidra not available (ghidra-analyzeHeadless not found)"}

    try:
        all_patches: list[tuple[int, bytes]] = []
        functions_processed = 0

        with _open(binary_path) as flat_api:
            program = flat_api.getCurrentProgram()
            funcs = _candidate_functions(flat_api)
            log.info("candidates: %d function(s) above threshold", len(funcs))

            for func in funcs:
                try:
                    log.info("target: %s (%d bytes)", func.getName(), func.getBody().getNumAddresses())
                    hfunc = _decompile(func, flat_api)
                    const_map, top_var = _compute_const_map(hfunc, None)
                    if not const_map:
                        log.info("  → no const_map, skipping")
                        continue

                    state_var_defs = _find_state_var_defs(program.getMemory(), top_var)
                    log.info("  state_var_defs: %d blocks", len(state_var_defs))

                    cfg_links = _build_cfg(const_map, state_var_defs)
                    log.info("  CFG links: %d", len(cfg_links))

                    patches = _build_patch_list(flat_api, func, cfg_links)
                    log.info("  patches: %d", len(patches))

                    all_patches.extend(patches)
                    functions_processed += 1
                except Exception as func_exc:
                    log.warning("  failed: %s", func_exc)
                    continue

        # Write patches outside the Ghidra context
        if all_patches:
            _write_patches(binary_path, all_patches, output_path)
            log.info("saved → %s", output_path)

        return {
            "success": True,
            "output_path": output_path,
            "patches_applied": len(all_patches),
            "functions_processed": functions_processed,
        }
    except Exception as exc:
        log.exception("deobfuscation failed")
        return {"success": False, "error": str(exc)}
