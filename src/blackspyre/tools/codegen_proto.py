"""Reproducible Protobuf Python & stub generator with drift verification (--check)."""

import argparse
import shutil
import sys
import tempfile
from pathlib import Path

PROTO_ROOT = Path("proto")
OUT_DIR = Path("src/blackspyre/contracts/proto")


def _discover_proto_files(proto_root: Path) -> list[Path]:
    return sorted(proto_root.rglob("*.proto"))


def _generate_into(proto_root: Path, out_dir: Path) -> None:
    try:
        from grpc_tools import protoc
    except ImportError as exc:
        raise RuntimeError(
            "grpcio-tools is required for Protobuf generation. "
            "Install dev/codegen dependencies first."
        ) from exc

    proto_files = _discover_proto_files(proto_root)
    if not proto_files:
        raise RuntimeError(f"No .proto files found under {proto_root}")

    out_dir.mkdir(parents=True, exist_ok=True)
    args = [
        "grpc_tools.protoc",
        f"-I{proto_root.resolve()}",
        f"--python_out={out_dir.resolve()}",
        f"--grpc_python_out={out_dir.resolve()}",
        f"--pyi_out={out_dir.resolve()}",
        *[str(p.resolve()) for p in proto_files],
    ]
    rc = protoc.main(args)
    if rc != 0:
        raise RuntimeError(f"protoc failed with exit code {rc}")

    # Ensure generated package directories contain __init__.py files.
    for directory in [out_dir, *sorted(p for p in out_dir.rglob("*") if p.is_dir())]:
        init_file = directory / "__init__.py"
        if not init_file.exists():
            init_file.write_text(
                '"""Generated Protobuf package (do not hand-edit)."""\n',
                encoding="utf-8",
                newline="\n",
            )

    for gen_file in out_dir.rglob("*"):
        if gen_file.name.endswith(("_pb2.py", "_pb2_grpc.py", "_pb2.pyi")):
            text = gen_file.read_text(encoding="utf-8")
            updated = text.replace(
                "from blackspyre.telemetry.v1 import ",
                "from blackspyre.contracts.proto.blackspyre.telemetry.v1 import ",
            ).replace(
                "from blackspyre.control.v1 import ",
                "from blackspyre.contracts.proto.blackspyre.control.v1 import ",
            )
            if updated != text:
                gen_file.write_text(updated, encoding="utf-8", newline="\n")


def _snapshot_tree(root: Path) -> dict[str, bytes]:
    if not root.exists():
        return {}
    return {
        str(p.relative_to(root)).replace("\\", "/"): p.read_bytes()
        for p in sorted(root.rglob("*"))
        if p.is_file() and "__pycache__" not in p.parts
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate or verify BlackSpyre Protobuf stubs.")
    parser.add_argument("--proto-root", type=Path, default=PROTO_ROOT)
    parser.add_argument("--out-dir", type=Path, default=OUT_DIR)
    parser.add_argument("--check", action="store_true", help="Fail if generated stubs are stale.")
    args = parser.parse_args(argv)

    if args.check:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_out = Path(tmp) / "proto"
            _generate_into(args.proto_root, tmp_out)
            expected = _snapshot_tree(tmp_out)
            actual = _snapshot_tree(args.out_dir)
            if expected != actual:
                print(
                    "ERROR: Generated Protobuf stubs are out of date. "
                    "Run `python -m blackspyre.tools.codegen_proto`.",
                    file=sys.stderr,
                )
                return 1
        print("OK: Protobuf generated stubs match source .proto schemas.")
        return 0

    if args.out_dir.exists():
        shutil.rmtree(args.out_dir)
    _generate_into(args.proto_root, args.out_dir)
    print(f"Generated Protobuf stubs into {args.out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
