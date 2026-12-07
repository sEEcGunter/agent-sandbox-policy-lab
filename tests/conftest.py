"""Load the lab modules by path. The lab directory is not a Python package."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]


def load_module(relative: str, name: str):
    path = ROOT / relative
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def shell_lab():
    return SimpleNamespace(
        vuln=load_module("labs/shell-policy/vulnerable.py", "shell_vuln"),
        fix=load_module("labs/shell-policy/fixed.py", "shell_fix"),
        demo=load_module("labs/shell-policy/demo.py", "shell_demo"),
    )


@pytest.fixture
def sandbox(tmp_path, shell_lab):
    root = tmp_path / "project"
    shell_lab.vuln.fill(root)
    return root
