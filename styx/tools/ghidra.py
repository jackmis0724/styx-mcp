from __future__ import annotations

"""ghidra — Ghidra headless decompiler integration (optional dependency)."""

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Optional

# ── Ghidra path resolution ──────────────────────────────────────────────────

_GHIDRA_HEADLESS = "support/analyzeHeadless"
_GHIDRA_SCRIPT = "StyxDecompile.java"


def _ghidra_home() -> Optional[Path]:
    """Resolve Ghidra installation directory from env or default."""
    env = os.environ.get("GHIDRA_HOME")
    if env:
        p = Path(env)
        if p.is_dir():
            return p
    default = Path.home() / "ghidra"
    if default.is_dir():
        return default
    return None


def _headless_binary() -> Optional[Path]:
    """Return the path to analyzeHeadless, or None."""
    # 1. PATH detection (Arch: /usr/bin/ghidra-analyzeHeadless)
    path = shutil.which("ghidra-analyzeHeadless")
    if path:
        return Path(path)
    # 2. GHIDRA_HOME
    home = _ghidra_home()
    if home is not None:
        candidate = home / _GHIDRA_HEADLESS
        if candidate.exists():
            return candidate
    return None


# ── Public API ──────────────────────────────────────────────────────────────


def ghidra_available() -> bool:
    """Check whether Ghidra headless analyzer is reachable."""
    return _headless_binary() is not None


def ghidra_decompile(binary_path: str, func_addr: int = 0) -> dict:
    """Decompile a binary using Ghidra headless mode.

    Args:
        binary_path: Path to the binary to analyze.
        func_addr: If non-zero, decompile only the function at this address.
                   If 0, decompile all functions.

    Returns the standard Styx RE tool format:
      {success, error, output, discovered_nodes, discovered_edges, hypothesis_updates}
    """
    headless = _headless_binary()
    if headless is None:
        return _fail(
            "Ghidra not found. Install to ~/ghidra/ or set GHIDRA_HOME. "
            "Download: https://ghidra-sre.org/"
        )

    bp = Path(binary_path)
    if not bp.exists():
        return _fail(f"No such file: {binary_path}")
    if not bp.is_file():
        return _fail(f"Not a regular file: {binary_path}")

    with tempfile.TemporaryDirectory(prefix="styx_ghidra_") as tmp:
        project_dir = Path(tmp) / "project"
        project_dir.mkdir()
        script_path = _write_decompile_script(Path(tmp), func_addr)

        cmd = [
            str(headless),
            str(project_dir),
            "styx_tmp",
            "-import",
            str(bp.resolve()),
            "-scriptPath", str(Path(tmp)),
            "-postScript", _GHIDRA_SCRIPT,
            "-deleteProject",
            "-analysisTimeoutPerFile",
            "120",
        ]

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=300,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return _fail("Ghidra analysis timed out (300s)")
        except FileNotFoundError:
            return _fail(f"Ghidra headless binary not executable: {headless}")

        # Parse JSON output from the script's file
        output = _parse_script_output(Path(tmp))
        if output is None:
            stderr_tail = result.stderr[-500:] if result.stderr else ""
            return _fail(
                f"Ghidra produced no parseable output (exit={result.returncode}). "
                f"stderr: {stderr_tail}"
            )

        functions = output.get("functions", [])
        nodes = [
            {
                "type": "function",
                "name": f["name"],
                "addr": f["address"],
                "size": f.get("size", 0),
            }
            for f in functions
        ]

        output_lines: list[str] = []
        for f in functions:
            output_lines.append(f"\n{f['name']} (0x{f['address']:x}):")
            output_lines.append(f.get("decompiled", "// no decompilation").replace("\\n", "\n"))

        return {
            "success": True,
            "error": None,
            "output": "\n".join(output_lines).strip() or "// no functions found",
            "discovered_nodes": nodes,
            "discovered_edges": [],
            "hypothesis_updates": [],
        }


# ── Internal helpers ────────────────────────────────────────────────────────


def _write_decompile_script(tmp_dir: Path, func_addr: int) -> Path:
    """Write a Java Ghidra script that decompiles and writes JSON to a file."""
    out_path = str(tmp_dir / "styx_output.json")
    addr_filter = f"0x{func_addr:x}" if func_addr else "0"
    filter_line = f"long target = {addr_filter}L;" if func_addr else "long target = 0L;"
    filter_check = "target != 0L && entry != target" if func_addr else "false"

    # Java source with Ghidra's headless scripting API
    script = (
        "// Styx Ghidra decompile script — auto-generated\n"
        "// @category Styx\n"
        "import ghidra.app.decompiler.DecompInterface;\n"
        "import ghidra.app.decompiler.DecompileResults;\n"
        "import ghidra.program.model.listing.*;\n"
        "import ghidra.util.task.ConsoleTaskMonitor;\n"
        "import java.io.FileWriter;\n"
        "import java.io.File;\n"
        "\n"
        "public class StyxDecompile extends ghidra.app.script.GhidraScript {\n"
        "    @Override\n"
        "    public void run() throws Exception {\n"
        "        DecompInterface decomp = new DecompInterface();\n"
        "        decomp.openProgram(currentProgram);\n"
        "        ConsoleTaskMonitor monitor = new ConsoleTaskMonitor();\n"
        "        FunctionManager fm = currentProgram.getFunctionManager();\n"
        "\n"
        "        StringBuilder json = new StringBuilder();\n"
        '        json.append("{\\"functions\\":[");\n'
        "        int count = 0;\n"
        f"        {filter_line}\n"
        "\n"
        "        for (Function func : fm.getFunctions(true)) {\n"
        "            if (monitor.isCancelled() || count >= 20) break;\n"
        "            long entry = func.getEntryPoint().getOffset();\n"
        f"            if ({filter_check}) continue;\n"
        "\n"
        "            DecompileResults res = decomp.decompileFunction(func, 30, monitor);\n"
        '            String cCode = "";\n'
        "            if (res != null && res.decompileCompleted()) {\n"
        "                cCode = res.getDecompiledFunction().getC()\n"
        '                    .replace("\\\\", "\\\\\\\\")\n'
        "                    .replace(\"\\\"\", \"\\\\\\\"\")\n"
        '                    .replace("\\n", "\\\\n")\n'
        '                    .replace("\\r", "");\n'
        "            }\n"
        "\n"
        '            if (count > 0) json.append(",");\n'
        '            json.append("{\\"name\\":\\"").append(func.getName()).append("\\",");\n'
        '            json.append("\\"address\\":").append(entry).append(",");\n'
        '            json.append("\\"size\\":").append(func.getBody().getNumAddresses()).append(",");\n'
        '            json.append("\\"decompiled\\":\\"").append(cCode).append("\\"");\n'
        '            json.append("}");\n'
        "            count++;\n"
        "        }\n"
        '        json.append("]}");\n'
        "        decomp.dispose();\n"
        "\n"
        f'        FileWriter fw = new FileWriter(new File("{out_path}"));\n'
        "        fw.write(json.toString());\n"
        "        fw.close();\n"
        "    }\n"
        "}\n"
    )

    path = tmp_dir / _GHIDRA_SCRIPT
    path.write_text(script, encoding="utf-8")
    return path


def _parse_script_output(tmp_dir: Path) -> Optional[dict]:
    """Read JSON from the file written by the Ghidra Java script."""
    json_path = tmp_dir / "styx_output.json"
    if json_path.exists():
        try:
            return json.loads(json_path.read_text())
        except (json.JSONDecodeError, ValueError):
            pass
    return None


def _fail(msg: str) -> dict:
    return {
        "success": False,
        "error": msg,
        "output": "",
        "discovered_nodes": [],
        "discovered_edges": [],
        "hypothesis_updates": [],
    }
