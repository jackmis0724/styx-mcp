from __future__ import annotations

"""Tests for styx.pipeline — batch RE step execution."""

import struct
from pathlib import Path

import pytest

from styx.pipeline import VALID_STEPS, run_pipeline


# ── Helpers ────────────────────────────────────────────────────────────────

def _make_elf_x86_64(tmp_path: Path) -> str:
    """Create a minimal ELF x86_64 binary with a simple function."""
    # ELF header (64 bytes) + code section
    code = b"\x55\x48\x89\xe5"  # push rbp; mov rbp, rsp
    code += b"\xc3"              # ret

    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = 2       # ei_class = 64-bit
    header[5] = 1       # ei_data = LE
    header[18:20] = struct.pack("<H", 0x3E)  # e_machine = x86_64
    header[24:32] = struct.pack("<Q", 0x400000)  # e_entry

    path = tmp_path / "test.bin"
    path.write_bytes(bytes(header) + code)
    return str(path)


def _make_text_file(tmp_path: Path, content: bytes = b"hello world\x00") -> str:
    """Create a simple non-ELF file."""
    path = tmp_path / "data.bin"
    path.write_bytes(content)
    return str(path)


# ── Tests ──────────────────────────────────────────────────────────────────

class TestValidSteps:
    def test_all_steps_registered(self) -> None:
        expected = {"hexdump", "disasm", "strings", "xref", "angr_cfg", "deobfuscate"}
        assert VALID_STEPS == expected

    def test_hexdump_only(self, tmp_path: Path) -> None:
        path = _make_text_file(tmp_path)
        result = run_pipeline(path, ["hexdump"])
        assert result["success"] is True
        assert "hexdump" in result["results"]
        assert result["results"]["hexdump"]["success"] is True

    def test_strings_only(self, tmp_path: Path) -> None:
        path = _make_text_file(tmp_path, b"Error: file not found\x00")
        result = run_pipeline(path, ["strings"])
        assert result["success"] is True
        assert "strings" in result["results"]

    def test_two_steps_sequential(self, tmp_path: Path) -> None:
        path = _make_text_file(tmp_path)
        result = run_pipeline(path, ["hexdump", "strings"])
        assert result["success"] is True
        assert "hexdump" in result["results"]
        assert "strings" in result["results"]
        # Both outputs should be present
        assert "=== hexdump ===" in result["output"]
        assert "=== strings ===" in result["output"]

    def test_disasm_on_elf(self, tmp_path: Path) -> None:
        path = _make_elf_x86_64(tmp_path)
        result = run_pipeline(path, ["disasm"])
        assert result["success"] is True
        assert result["results"]["disasm"]["success"] is True

    def test_xref_on_elf(self, tmp_path: Path) -> None:
        path = _make_elf_x86_64(tmp_path)
        result = run_pipeline(path, ["xref"])
        assert result["success"] is True
        assert result["results"]["xref"]["success"] is True


class TestFailureIsolation:
    def test_unknown_step_rejected(self, tmp_path: Path) -> None:
        path = _make_text_file(tmp_path)
        result = run_pipeline(path, ["hexdump", "bogus"])
        assert result["success"] is False
        assert "bogus" in result["error"]

    def test_step_failure_does_not_block(self, tmp_path: Path) -> None:
        """disasm fails on non-ELF, but strings should still run."""
        path = _make_text_file(tmp_path, b"hello\x00")
        result = run_pipeline(path, ["disasm", "strings"])
        assert result["success"] is True  # at least one succeeded
        assert result["results"]["disasm"]["success"] is False
        assert result["results"]["strings"]["success"] is True
        assert "disasm:" in result["error"]

    def test_angr_cfg_on_elf(self, tmp_path: Path) -> None:
        """angr CFG extraction on a minimal ELF. Falls back to graceful error if angr not installed."""
        path = _make_elf_x86_64(tmp_path)
        result = run_pipeline(path, ["angr_cfg"])
        # angr may or may not be installed — accept both success and graceful error
        step = result["results"]["angr_cfg"]
        if not step["success"]:
            # graceful: error message rather than crash
            assert "error" in step
            assert step["error"], "error should be non-empty on failure"
        else:
            assert step.get("discovered_nodes") is not None

    def test_all_steps_fail(self, tmp_path: Path) -> None:
        """If all steps fail, success is False."""
        # disasm and xref fail on non-ELF text, angr_cfg is stub
        path = _make_text_file(tmp_path)
        result = run_pipeline(path, ["disasm", "xref", "angr_cfg"])
        assert result["success"] is False
        assert "disasm:" in result["error"]
        assert "angr_cfg:" in result["error"]

    def test_missing_file(self, tmp_path: Path) -> None:
        """Missing file should fail gracefully per-step."""
        result = run_pipeline("/nonexistent/path", ["hexdump", "strings"])
        assert result["success"] is False
        assert result["results"]["hexdump"]["success"] is False
        assert result["results"]["strings"]["success"] is False


class TestEdgeCases:
    def test_empty_steps(self, tmp_path: Path) -> None:
        path = _make_text_file(tmp_path)
        result = run_pipeline(path, [])
        assert result["success"] is False
        assert "No steps" in result["error"]

    def test_results_structure(self, tmp_path: Path) -> None:
        """Each step result retains its standard format."""
        path = _make_text_file(tmp_path)
        result = run_pipeline(path, ["hexdump"])
        step = result["results"]["hexdump"]
        assert "success" in step
        assert "error" in step
        assert "output" in step
        assert "discovered_nodes" in step
        assert "discovered_edges" in step

    def test_discovered_nodes_merged(self, tmp_path: Path) -> None:
        """Nodes from successful steps are merged into top-level list."""
        path = _make_text_file(tmp_path, b"hello world test string\x00")
        result = run_pipeline(path, ["hexdump", "strings"])
        # Both produce nodes
        assert len(result["discovered_nodes"]) > 0

    def test_step_order_preserved(self, tmp_path: Path) -> None:
        """Results dict preserves insertion order (Python 3.7+)."""
        path = _make_text_file(tmp_path)
        result = run_pipeline(path, ["strings", "hexdump"])
        assert list(result["results"].keys()) == ["strings", "hexdump"]
