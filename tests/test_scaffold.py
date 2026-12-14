"""Bootstrap smoke tests for agent-sandbox scaffold and Containerfiles."""

from __future__ import annotations

import os
import unittest
from pathlib import Path

import agent_sandbox

ROOT = Path(__file__).resolve().parents[1]


class ScaffoldSmokeTests(unittest.TestCase):
    def test_version_bin_and_non_root_containerfiles(self) -> None:
        self.assertEqual(agent_sandbox.__version__, "0.1.0")
        cli_bin = ROOT / "bin" / "agent-sandbox"
        self.assertTrue(cli_bin.is_file())
        self.assertTrue(os.access(cli_bin, os.X_OK))

        for name in ("workload.Containerfile", "proxy.Containerfile"):
            path = ROOT / "images" / name
            self.assertTrue(path.is_file(), f"Missing {name}")
            text = path.read_text(encoding="utf-8")
            user_lines = [ln.strip() for ln in text.splitlines() if ln.strip().startswith("USER ")]
            self.assertTrue(user_lines, f"{name} must specify a non-root USER")
            self.assertNotIn(user_lines[-1], {"USER root", "USER 0", "USER 0:0"})
