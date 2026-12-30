import json
from pathlib import Path

import pytest

from blackspyre.tools.dev_orchestrator import build_m0_role_specs
from blackspyre.tools.preflight import CheckStatus, format_preflight_report, run_preflight


@pytest.mark.unit
def test_preflight_passes_on_valid_m0_defaults() -> None:
    results = run_preflight(Path("config/default"))
    assert results
    assert not any(r.status == CheckStatus.FAIL for r in results)
    report_json = json.loads(format_preflight_report(results, as_json=True))
    assert any(item["check_id"] == "runtime.python" for item in report_json)


@pytest.mark.unit
def test_preflight_fails_safely_on_missing_config_dir(tmp_path: Path) -> None:
    results = run_preflight(tmp_path / "missing")
    assert any(r.status == CheckStatus.FAIL for r in results)
    assert any(r.remediation for r in results if r.status == CheckStatus.FAIL)


@pytest.mark.unit
def test_dev_orchestrator_defines_isolated_roles() -> None:
    specs = build_m0_role_specs(Path("."))
    roles = [s.role for s in specs]
    assert roles == ["core", "sensor", "ui"]
    assert len({s.log_dir for s in specs}) == 3
    core_spec = next(s for s in specs if s.role == "core")
    assert core_spec.requires_unprivileged is True
