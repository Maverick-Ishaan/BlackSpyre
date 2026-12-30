"""Safety negative, protected-target, approval-replay, breaker & prohibited-execution tests."""

import ast
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from pydantic import ValidationError

from blackspyre.config.loader import load_yaml_config
from blackspyre.config.models import ScoringConfig
from blackspyre.core.graph.store import CausalGraphStore
from blackspyre.core.response.engine import ResponseEngine, ResponseError
from blackspyre.core.response.protected import evaluate_protected_target
from blackspyre.core.storage.graph_repo import SqliteGraphRepository
from blackspyre.core.storage.incident_repo import SqliteIncidentRepository
from blackspyre.core.storage.response_repo import SqliteResponseRepository
from blackspyre.core.storage.risk_repo import SqliteRiskLedgerRepository
from blackspyre.core.storage.sqlite_db import SqliteDatabase
from blackspyre.core.storage.writer import SqliteSingleWriter
from blackspyre.core.trust.engine import DynamicRiskEngine
from blackspyre.domain.detections import RuleConfidence, RuleSeverity
from blackspyre.domain.graph import GraphNode, GraphNodeType
from blackspyre.domain.incidents import Incident
from blackspyre.domain.origins import OriginMode
from blackspyre.domain.response import (
    ACTION_TAXONOMY,
    BlastRadius,
    CircuitBreakerConfig,
    CircuitBreakerState,
    PolicyDecisionKind,
    ResponseActionType,
    ResponseMode,
    ResponsePolicyConfig,
    Reversibility,
    SimulationResultKind,
)
from blackspyre.ports.clock import Clock


class _MutableClock(Clock):
    def __init__(self, ts: datetime) -> None:
        self.ts = ts

    def now_utc(self) -> datetime:
        return self.ts


def _make_engine(
    tmp_path: Path, *, clock: Clock | None = None, failure_threshold: int = 2
) -> tuple[ResponseEngine, SqliteIncidentRepository, SqliteGraphRepository, SqliteSingleWriter]:
    db = SqliteDatabase(tmp_path / "m7_unit.db", wal_mode=True)
    writer = SqliteSingleWriter(db, batch_size=16)
    writer.start()
    g_repo = SqliteGraphRepository(db, writer)
    g_store = CausalGraphStore(g_repo)
    scoring = load_yaml_config(Path("config/default/scoring.yaml"), ScoringConfig).model
    risk = DynamicRiskEngine(scoring, SqliteRiskLedgerRepository(db, writer), g_store, clock=clock)
    inc_repo = SqliteIncidentRepository(db, writer)
    resp_repo = SqliteResponseRepository(db, writer)
    policy = ResponsePolicyConfig(
        default_mode=ResponseMode.SIMULATE,
        approval_ttl_seconds=60,
        protected_processes=["lsass.exe", "csrss.exe", "blackspyre", "uvicorn"],
        protected_path_prefixes=[
            "c:\\windows\\",
            "runtime\\core\\",
            "blackspyre.db",
            "evidence_exports",
        ],
        circuit_breaker=CircuitBreakerConfig(
            failure_threshold=failure_threshold, reset_timeout_seconds=60
        ),
    )
    eng = ResponseEngine(
        policy,
        resp_repo,
        incident_repo=inc_repo,
        graph_repo=g_repo,
        risk_engine=risk,
        clock=clock,
    )
    return eng, inc_repo, g_repo, writer


@pytest.mark.unit
def test_controlled_auto_and_real_execution_fail_closed() -> None:
    with pytest.raises(ValidationError):
        ResponsePolicyConfig(
            default_mode=ResponseMode.CONTROLLED_AUTO,
            protected_processes=["lsass.exe"],
            protected_path_prefixes=["c:\\windows\\"],
        )
    with pytest.raises(ValidationError):
        ResponsePolicyConfig(
            allow_controlled_auto=True,
            protected_processes=["lsass.exe"],
            protected_path_prefixes=["c:\\windows\\"],
        )
    with pytest.raises(ValidationError):
        ResponsePolicyConfig(
            enable_real_execution=True,
            protected_processes=["lsass.exe"],
            protected_path_prefixes=["c:\\windows\\"],
        )
    assert ACTION_TAXONOMY[ResponseActionType.ISOLATE_ENDPOINT].blast_radius == BlastRadius.CRITICAL
    assert ACTION_TAXONOMY[ResponseActionType.TERMINATE_PROCESS].reversibility == (
        Reversibility.IRREVERSIBLE
    )
    assert all(spec.execution_support == "SIMULATE_ONLY" for spec in ACTION_TAXONOMY.values())


@pytest.mark.unit
def test_protected_targets_and_ambiguous_identity_denied() -> None:
    policy = ResponsePolicyConfig(
        protected_processes=["lsass.exe", "blackspyre", "uvicorn"],
        protected_path_prefixes=["c:\\windows\\", "blackspyre.db", "evidence_exports"],
    )
    assert evaluate_protected_target(
        policy=policy,
        node_type="process",
        display_name="lsass.exe",
        attributes={"executable_path": r"C:\Windows\System32\lsass.exe"},
        identity_confidence="guid",
    ).is_protected
    assert evaluate_protected_target(
        policy=policy,
        node_type="process",
        display_name="blackspyre-core.exe",
        attributes={},
        identity_confidence="guid",
    ).is_protected
    assert evaluate_protected_target(
        policy=policy,
        node_type="file",
        display_name="blackspyre.db",
        attributes={"path": r"D:\BlackSpyre\runtime\core\data\blackspyre.db"},
        identity_confidence="canonical",
    ).is_protected
    assert evaluate_protected_target(
        policy=policy,
        node_type="file",
        display_name="bundle",
        attributes={"path": r"D:\BlackSpyre\evidence_exports\inc-1"},
        identity_confidence="canonical",
    ).is_protected
    assert evaluate_protected_target(
        policy=policy,
        node_type="process",
        display_name="foo.exe",
        attributes={},
        identity_confidence="uncertain_no_guid",
    ).is_protected


@pytest.mark.unit
def test_approval_ttl_single_use_replay_scope_and_circuit_breaker(tmp_path: Path) -> None:
    t0 = datetime(2026, 12, 30, 0, 0, 0, tzinfo=UTC)
    clock = _MutableClock(t0)
    eng, inc_repo, g_repo, writer = _make_engine(tmp_path, clock=clock, failure_threshold=2)
    try:
        inc = Incident(
            incident_id="inc-m7-safety",
            title="Safety Test",
            summary="Safety test incident",
            severity=RuleSeverity.HIGH,
            confidence=RuleConfidence.HIGH,
            endpoint_id="ep-1",
            origin_mode=OriginMode.LIVE,
            created_at_utc=t0,
            updated_at_utc=t0,
            first_activity_at_utc=t0,
            last_activity_at_utc=t0,
            related_entity_ids=["process:evil"],
            correlation_finding_ids=["corr-1"],
            promotion_reason="Correlated",
            policy_version="incident-policy-v1.0.0",
            policy_hash="a" * 64,
        )
        inc_repo.upsert_incident(inc)
        g_repo.upsert_nodes(
            [
                GraphNode(
                    entity_id="process:evil",
                    node_type=GraphNodeType.PROCESS,
                    endpoint_id="ep-1",
                    display_name="bad.exe",
                    origin_mode=OriginMode.LIVE,
                    identity_confidence="guid",
                    first_seen_utc=t0,
                    last_seen_utc=t0,
                ).model_dump(mode="json")
            ]
        )
        rec, ev = eng.recommend_explicit(
            incident_id=inc.incident_id,
            action_type=ResponseActionType.TERMINATE_PROCESS,
            target_entity_id="process:evil",
            reason="Correlated test",
        )
        assert ev.decision == PolicyDecisionKind.REQUIRE_APPROVAL

        # Cannot simulate without approval!
        with pytest.raises(ResponseError):
            eng.simulate_execution(rec.recommendation_id, actor="analyst")

        # Expired approval rejected.
        app_exp = eng.approve_recommendation(
            rec.recommendation_id, actor="analyst", reason="Valid now"
        )
        clock.ts = t0 + timedelta(seconds=120)
        with pytest.raises(ResponseError, match="expired"):
            eng.simulate_execution(
                rec.recommendation_id, actor="analyst", approval_id=app_exp.approval_id
            )

        # Fresh approval -> simulation succeeds (zero host mutation!), replay REJECTED!
        app = eng.approve_recommendation(
            rec.recommendation_id, actor="analyst", reason="Fresh approval"
        )
        sim = eng.simulate_execution(
            rec.recommendation_id, actor="analyst", approval_id=app.approval_id
        )
        assert sim.result == SimulationResultKind.SIMULATED_SUCCESS
        assert sim.host_mutation_performed is False

        # Replaying same approval triggers circuit breaker OPEN on second failure!
        with pytest.raises(ResponseError, match="replay"):
            eng.simulate_execution(
                rec.recommendation_id, actor="analyst", approval_id=app.approval_id
            )
        assert eng.get_circuit_breaker().state == CircuitBreakerState.OPEN

        # While OPEN, policy denies safely!
        ev_open = eng.evaluate_policy(rec.recommendation_id)
        assert ev_open.decision == PolicyDecisionKind.DENY
        assert ev_open.circuit_breaker_state == CircuitBreakerState.OPEN
    finally:
        writer.stop()


@pytest.mark.contract
def test_no_prohibited_execution_primitives_in_response_subsystem() -> None:
    forbidden_tokens = (
        "subprocess",
        "os.system",
        "shell=True",
        "TerminateProcess",
        "taskkill",
        "netsh",
        "Set-NetFirewallRule",
        "Remove-Item",
        "Stop-Process",
    )
    resp_dir = Path("src/blackspyre/core/response")
    for p in sorted(resp_dir.rglob("*.py")):
        src = p.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(p))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name != "subprocess", f"subprocess forbidden in {p}"
            if isinstance(node, ast.ImportFrom):
                assert node.module != "subprocess", f"subprocess forbidden in {p}"
        for tok in forbidden_tokens:
            assert tok not in src, f"Prohibited token '{tok}' found in {p}"
