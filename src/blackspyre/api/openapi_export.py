"""Deterministic OpenAPI JSON exporter and drift checker (--check)."""

import argparse
import json
import secrets
import sys
import tempfile
from pathlib import Path

from blackspyre.api.app import ApiAppState, create_app
from blackspyre.config.loader import load_yaml_config
from blackspyre.config.models import CoreConfig, ScoringConfig
from blackspyre.core.storage.sqlite_db import SqliteDatabase
from blackspyre.core.storage.writer import SqliteSingleWriter

DEFAULT_OUT = Path("ui/openapi.json")


def build_openapi_dict() -> dict[str, object]:
    with tempfile.TemporaryDirectory() as tmp:
        core_cfg = load_yaml_config(Path("config/default/core.yaml"), CoreConfig).model
        scoring_cfg = load_yaml_config(Path("config/default/scoring.yaml"), ScoringConfig).model
        db = SqliteDatabase(Path(tmp) / "openapi.db")
        writer = SqliteSingleWriter(db)
        writer.start()
        try:
            state = ApiAppState(
                db=db,
                writer=writer,
                config=core_cfg,
                scoring_config=scoring_cfg,
                console_token=secrets.token_urlsafe(24),
            )
            app = create_app(state)
            return dict(app.openapi())
        finally:
            writer.stop()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export or verify BlackSpyre OpenAPI schema.")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)

    schema_text = json.dumps(build_openapi_dict(), indent=2, sort_keys=True) + "\n"
    if args.check:
        if not args.out.is_file():
            print(f"ERROR: Missing OpenAPI schema file: {args.out}", file=sys.stderr)
            return 1
        actual = args.out.read_text(encoding="utf-8")
        if actual != schema_text:
            print(
                "ERROR: ui/openapi.json is out of date. "
                "Run `python -m blackspyre.api.openapi_export`.",
                file=sys.stderr,
            )
            return 1
        print("OK: OpenAPI schema matches FastAPI /api/v1 application.")
        return 0

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(schema_text, encoding="utf-8")
    print(f"Exported OpenAPI schema to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
