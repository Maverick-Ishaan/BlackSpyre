"""Architecture & security import-boundary guard tests."""

import ast
from collections.abc import Iterator
from pathlib import Path

import pytest

SRC_ROOT = Path("src/blackspyre")


def _iter_python_files(root: Path) -> Iterator[Path]:
    for path in sorted(root.rglob("*.py")):
        if "contracts/proto" in str(path).replace("\\", "/"):
            continue
        yield path


def _imported_roots(tree: ast.AST) -> set[str]:
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    return roots


@pytest.mark.contract
def test_domain_and_ports_remain_pure() -> None:
    forbidden = {"sqlite3", "grpc", "fastapi", "uvicorn", "httpx", "subprocess", "socket"}
    for sub in ("domain", "ports"):
        for path in _iter_python_files(SRC_ROOT / sub):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            overlap = _imported_roots(tree) & forbidden
            assert not overlap, f"{path} violates purity invariant by importing {overlap}"


@pytest.mark.contract
def test_sqlite3_restricted_to_storage_layer() -> None:
    for path in _iter_python_files(SRC_ROOT):
        normalized = str(path).replace("\\", "/")
        if "/core/storage/" in normalized:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        assert "sqlite3" not in _imported_roots(tree), f"{path} must not import sqlite3 directly"


@pytest.mark.contract
def test_no_eval_exec_or_shell_true() -> None:
    for path in _iter_python_files(SRC_ROOT):
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
                    raise AssertionError(f"Forbidden call to {node.func.id}() in {path}")
                for kw in node.keywords:
                    if (
                        kw.arg == "shell"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True
                    ):
                        raise AssertionError(f"Forbidden shell=True in {path}")
