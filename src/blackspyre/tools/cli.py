"""Unified BlackSpyre operator CLI (lifecycle, investigation, rules, replay, response)."""

import argparse
import contextlib
import json
import signal
import sys
import threading
from datetime import UTC, datetime
from pathlib import Path

import yaml

from blackspyre.config.loader import load_yaml_config
from blackspyre.config.models import CoreConfig, PolicyConfig, ScoringConfig, SensorConfig
from blackspyre.core.correlation.compiler import load_correlation_rules
from blackspyre.core.correlation.engine import CorrelationEngine, format_correlation_why
from blackspyre.core.deception.manager import DeceptionError, DeceptionManager
from blackspyre.core.deception.paths import DeceptionPathError
from blackspyre.core.detection.engine import AtomicDetectionEngine
from blackspyre.core.detection.explain import format_finding_why
from blackspyre.core.detection.registry import load_rules_from_dirs
from blackspyre.core.detection.test_runner import run_rule_fixture_file
from blackspyre.core.evidence.bundle import EvidenceExportError, verify_evidence_bundle
from blackspyre.core.graph.builder import CausalGraphBuilder
from blackspyre.core.graph.store import CausalGraphStore
from blackspyre.core.incidents.engine import IncidentEngine, IncidentError, format_incident_why
from blackspyre.core.ingest.service import TelemetryIngestionService
from blackspyre.core.response.engine import (
    SIMULATION_BANNER,
    ResponseEngine,
    ResponseError,
    format_response_why,
)
from blackspyre.core.runtime import CoreRuntime
from blackspyre.core.storage.correlation_repo import SqliteCorrelationRepository
from blackspyre.core.storage.deception_repo import SqliteDeceptionRepository
from blackspyre.core.storage.detection_repo import SqliteDetectionRepository
from blackspyre.core.storage.event_repo import SqliteEventRepository
from blackspyre.core.storage.graph_repo import SqliteGraphRepository
from blackspyre.core.storage.incident_repo import SqliteIncidentRepository
from blackspyre.core.storage.response_repo import SqliteResponseRepository
from blackspyre.core.storage.risk_repo import SqliteRiskLedgerRepository
from blackspyre.core.storage.sensor_repo import SqliteSensorCheckpointRepository
from blackspyre.core.storage.sqlite_db import SqliteDatabase
from blackspyre.core.storage.writer import SqliteSingleWriter
from blackspyre.core.trust.engine import DynamicRiskEngine, format_risk_why
from blackspyre.domain.deception import DeceptionAssetType
from blackspyre.domain.detections import RuleSeverity
from blackspyre.domain.errors import BlackSpyreError
from blackspyre.domain.events import EventClassUid
from blackspyre.domain.graph import GraphNodeType
from blackspyre.domain.incidents import (
    IncidentDisposition,
    IncidentPromotionPolicy,
    IncidentState,
)
from blackspyre.domain.origins import OriginMode
from blackspyre.domain.response import ResponsePolicyConfig
from blackspyre.harness.replay import replay_fixture_file
from blackspyre.platform.logging import configure_logging
from blackspyre.platform.secret_factory import build_secret_store
from blackspyre.sensor.adapters.filesystem import validate_user_watch_directory
from blackspyre.sensor.runtime import SensorRuntime
from blackspyre.tools import codegen_proto
from blackspyre.tools.dev_orchestrator import run_dev_orchestration
from blackspyre.tools.preflight import CheckStatus, format_preflight_report, run_preflight
from blackspyre.tools.runtime_layout import materialize_packaged_config
from blackspyre.tools.supervisor import (
    LocalSupervisor,
    StartOptions,
    collect_runtime_status,
    ensure_local_secrets,
    format_doctor_report,
    format_status_report,
    open_desktop_app_window,
    read_component_logs,
    request_stop,
    run_doctor,
)


def _db_path_from_core_config(config_path: Path) -> Path:
    cfg = load_yaml_config(config_path, CoreConfig).model
    return Path(cfg.storage.data_dir) / cfg.storage.sqlite_filename


def _cmd_preflight(args: argparse.Namespace) -> int:
    results = run_preflight(args.config_dir)
    print(format_preflight_report(results, as_json=args.json))
    return 1 if any(r.status == CheckStatus.FAIL for r in results) else 0


def _cmd_config_check(args: argparse.Namespace) -> int:
    cfg_dir: Path = args.config_dir
    checks: list[tuple[str, type[CoreConfig | SensorConfig | ScoringConfig | PolicyConfig]]] = [
        ("core.yaml", CoreConfig),
        ("sensor.yaml", SensorConfig),
        ("scoring.yaml", ScoringConfig),
        ("policy.yaml", PolicyConfig),
    ]
    for name, model_cls in checks:
        loaded = load_yaml_config(cfg_dir / name, model_cls)
        print(f"OK {name} sha256={loaded.sha256}")
    return 0


def _install_stop_signals(callback: object) -> None:
    def _handler(*_args: object) -> None:
        if callable(callback):
            callback()

    signal.signal(signal.SIGINT, _handler)
    signal.signal(signal.SIGTERM, _handler)
    sigbreak = getattr(signal, "SIGBREAK", None)
    if sigbreak is not None:
        signal.signal(sigbreak, _handler)


def _cmd_setup_secrets(args: argparse.Namespace) -> int:
    core_cfg = load_yaml_config(args.core_config, CoreConfig).model
    sensor_cfg = load_yaml_config(args.sensor_config, SensorConfig).model
    report = ensure_local_secrets(
        core_cfg,
        sensor_cfg,
        rotate_grpc=bool(getattr(args, "rotate_grpc", False)),
        rotate_console=bool(getattr(args, "rotate_console", False)),
    )
    grpc_state = "generated/rotated" if report.grpc_created else "reused existing"
    console_state = "generated/rotated" if report.console_created else "reused existing"
    print(
        f"OK: Local gRPC credential '{report.grpc_key}' ({grpc_state}) and "
        f"console credential '{report.console_key}' ({console_state}) managed via "
        f"'{report.provider_name}' (values not displayed)."
    )
    return 0


def _cmd_core(args: argparse.Namespace) -> int:
    cfg = load_yaml_config(args.config, CoreConfig).model
    configure_logging(
        process_role="core",
        component="runtime",
        level=cfg.logging.level,
        log_dir=Path(cfg.logging.log_dir),
    )
    store = build_secret_store(cfg.secrets, environment=cfg.environment)
    token = store.get_secret(cfg.grpc.auth_token_key)
    rule_dirs = [Path(d) for d in args.rules_dir] if args.rules_dir else None
    corr_dirs = [Path(d) for d in args.corr_rules_dir] if args.corr_rules_dir else None
    runtime = CoreRuntime(
        cfg,
        auth_token=token,
        rule_dirs=rule_dirs,
        correlation_rule_dirs=corr_dirs,
    )
    stop_event = threading.Event()
    _install_stop_signals(stop_event.set)
    runtime.run_forever(stop_event)
    return 0


def _cmd_sensor(args: argparse.Namespace) -> int:
    cfg = load_yaml_config(args.config, SensorConfig).model
    configure_logging(
        process_role="sensor",
        component="runtime",
        level=cfg.logging.level,
        log_dir=Path(cfg.logging.log_dir),
    )
    store = build_secret_store(cfg.secrets, environment=cfg.environment)
    token = store.get_secret(cfg.transport.auth_token_key)
    runtime = SensorRuntime(cfg, auth_token=token)
    stop_event = threading.Event()
    _install_stop_signals(stop_event.set)
    runtime.start()
    try:
        while not stop_event.is_set():
            stop_event.wait(0.2)
    finally:
        runtime.stop()
    return 0


def _cmd_events(args: argparse.Namespace) -> int:
    db_path = args.db or _db_path_from_core_config(args.core_config)
    db = SqliteDatabase(db_path)
    repo = SqliteEventRepository(db)

    if args.events_cmd == "count":
        origin = OriginMode(args.origin) if args.origin else None
        cls_uid = EventClassUid(args.class_uid) if args.class_uid else None
        total = repo.count(
            endpoint_id=args.endpoint_id,
            sensor_id=args.sensor_id,
            class_uid=cls_uid,
            origin_mode=origin,
        )
        print(json.dumps({"count": total, "journal_mode": db.journal_mode()}, indent=2))
        return 0

    if args.events_cmd == "get":
        event = repo.get_by_event_id(args.event_id)
        if event is None:
            print(f"Event not found: {args.event_id}", file=sys.stderr)
            return 1
        print(json.dumps(event.model_dump(mode="json", exclude_none=True), indent=2))
        return 0

    origin = OriginMode(args.origin) if args.origin else None
    cls_uid = EventClassUid(args.class_uid) if args.class_uid else None
    rows = repo.query(
        endpoint_id=args.endpoint_id,
        sensor_id=args.sensor_id,
        class_uid=cls_uid,
        origin_mode=origin,
        limit=args.limit,
    )
    print(json.dumps([r.model_dump(mode="json", exclude_none=True) for r in rows], indent=2))
    return 0


def _cmd_entities(args: argparse.Namespace) -> int:
    db_path = args.db or _db_path_from_core_config(args.core_config)
    repo = SqliteGraphRepository(SqliteDatabase(db_path))
    if args.entities_cmd == "get":
        node = repo.get_node(args.entity_id)
        if node is None:
            print(f"Entity not found: {args.entity_id}", file=sys.stderr)
            return 1
        print(json.dumps(node.model_dump(mode="json"), indent=2))
        return 0

    ntype = GraphNodeType(args.node_type) if args.node_type else None
    nodes = repo.list_recent_nodes(node_type=ntype, limit=args.limit)
    print(json.dumps([n.model_dump(mode="json") for n in nodes], indent=2))
    return 0


def _cmd_graph(args: argparse.Namespace) -> int:
    db_path = args.db or _db_path_from_core_config(args.core_config)
    repo = SqliteGraphRepository(SqliteDatabase(db_path))
    store = CausalGraphStore(repo)
    store.reconstruct_from_repository()

    if args.graph_cmd == "stats":
        m = store.metrics_snapshot()
        print(
            json.dumps(
                {
                    "hot_node_count": m.hot_node_count,
                    "hot_edge_count": m.hot_edge_count,
                    "rebuild_duration_ms": m.rebuild_duration_ms,
                },
                indent=2,
            )
        )
        return 0

    if args.graph_cmd == "explain-edge":
        edge = repo.get_edge(args.edge_id)
        if edge is None:
            print(f"Edge not found: {args.edge_id}", file=sys.stderr)
            return 1
        print(json.dumps(edge.model_dump(mode="json"), indent=2))
        return 0

    if args.graph_cmd == "path":
        path = store.shortest_path(
            args.entity_a,
            args.entity_b,
            max_depth=max(1, min(args.max_depth, 8)),
        )
        if path is None:
            print(json.dumps({"found": False, "edges": []}, indent=2))
            return 0
        print(
            json.dumps(
                {"found": True, "edges": [e.model_dump(mode="json") for e in path]}, indent=2
            )
        )
        return 0

    sub = store.neighbors(
        args.entity_id,
        max_depth=max(1, min(args.max_depth, 6)),
        max_nodes=max(1, min(args.max_nodes, 200)),
        max_edges=max(1, min(args.max_edges, 400)),
    )
    print(
        json.dumps(
            {
                "truncated": sub.truncated,
                "nodes": [n.model_dump(mode="json") for n in sub.nodes],
                "edges": [e.model_dump(mode="json") for e in sub.edges],
            },
            indent=2,
        )
    )
    return 0


def _cmd_correlations(args: argparse.Namespace) -> int:
    if args.corr_cmd == "validate":
        dirs = (
            [Path(d) for d in args.corr_rules_dir]
            if args.corr_rules_dir
            else [Path("config/rules/correlation")]
        )
        rules, rejected = load_correlation_rules(dirs)
        print(
            json.dumps(
                {
                    "active_count": len(rules),
                    "rejected_count": rejected,
                    "rules": [
                        {
                            "rule_id": r.rule_id,
                            "version": r.version,
                            "hash": r.rule_hash,
                            "kind": r.kind,
                            "window_seconds": r.window_seconds,
                        }
                        for r in rules
                    ],
                },
                indent=2,
            )
        )
        return 1 if rejected > 0 else 0

    db_path = args.db or _db_path_from_core_config(args.core_config)
    repo = SqliteCorrelationRepository(SqliteDatabase(db_path))

    if args.corr_cmd == "get":
        cf = repo.get_finding(args.correlation_id)
        if cf is None:
            print(f"Correlation finding not found: {args.correlation_id}", file=sys.stderr)
            return 1
        print(json.dumps(cf.model_dump(mode="json"), indent=2))
        return 0

    if args.corr_cmd == "why":
        cf = repo.get_finding(args.correlation_id)
        if cf is None:
            print(f"Correlation finding not found: {args.correlation_id}", file=sys.stderr)
            return 1
        print(format_correlation_why(cf))
        return 0

    origin = OriginMode(args.origin) if args.origin else None
    rows = repo.query(origin_mode=origin, limit=args.limit)
    print(json.dumps([r.model_dump(mode="json") for r in rows], indent=2))
    return 0


def _cmd_risk(args: argparse.Namespace) -> int:
    db_path = args.db or _db_path_from_core_config(args.core_config)
    db = SqliteDatabase(db_path)
    scoring_cfg = load_yaml_config(args.scoring_config, ScoringConfig).model
    risk_repo = SqliteRiskLedgerRepository(db)
    graph_store = CausalGraphStore(SqliteGraphRepository(db))
    engine = DynamicRiskEngine(scoring_cfg, risk_repo, graph_store)
    explanation = engine.explain_entity_risk(args.entity_id)
    if args.risk_cmd == "why":
        print(format_risk_why(explanation))
        return 0
    print(json.dumps(explanation.model_dump(mode="json"), indent=2))
    return 0


def _cmd_sensors_status(args: argparse.Namespace) -> int:
    db_path = args.db or _db_path_from_core_config(args.core_config)
    db = SqliteDatabase(db_path)
    repo = SqliteSensorCheckpointRepository(db)
    print(
        json.dumps(
            {
                "journal_mode": db.journal_mode(),
                "metrics": repo.get_metrics(),
                "latest_heartbeats": list(repo.list_latest_heartbeats(limit=args.limit)),
            },
            indent=2,
        )
    )
    return 0


def _cmd_rules(args: argparse.Namespace) -> int:
    dirs = [Path(d) for d in args.rules_dir] if args.rules_dir else [Path("config/rules/atomic")]
    loaded = load_rules_from_dirs(dirs)

    if args.rules_cmd == "validate":
        output = {
            "active_count": len(loaded.active_rules),
            "valid_count": len(loaded.all_valid_rules),
            "rejected_count": loaded.rejected_count,
            "audit": [
                {
                    "rule_id": e.rule_id,
                    "version": e.rule_version,
                    "hash": e.rule_hash,
                    "action": e.action,
                    "reason": e.reason,
                    "source_path": e.source_path,
                }
                for e in loaded.audit_entries
            ],
        }
        print(json.dumps(output, indent=2))
        return 1 if loaded.rejected_count > 0 else 0

    if args.rules_cmd == "list":
        summary = [
            {
                "rule_id": r.rule_id,
                "version": r.version,
                "hash": r.rule_hash[:16],
                "enabled": r.enabled,
                "status": r.status,
                "severity": r.severity.value,
                "confidence": r.confidence.value,
                "event_classes": sorted(c.name for c in r.event_classes),
                "mitre": [f"{m.technique_id} ({m.tactic})" for m in r.mitre_attack],
                "name": r.name,
            }
            for r in loaded.all_valid_rules
        ]
        print(json.dumps(summary, indent=2))
        return 0

    if args.rules_cmd == "show":
        match = next((r for r in loaded.all_valid_rules if r.rule_id == args.rule_id), None)
        if match is None:
            print(f"Rule not found: {args.rule_id}", file=sys.stderr)
            return 1
        detail = {
            "rule_id": match.rule_id,
            "version": match.version,
            "rule_hash": match.rule_hash,
            "name": match.name,
            "description": match.description,
            "enabled": match.enabled,
            "status": match.status,
            "severity": match.severity.value,
            "confidence": match.confidence.value,
            "event_classes": sorted(c.name for c in match.event_classes),
            "tags": list(match.tags),
            "references": list(match.references),
            "false_positives": list(match.false_positives),
            "mitre_attack": [m.model_dump(mode="json") for m in match.mitre_attack],
            "condition": match.condition.to_canonical_dict(),
            "source_path": match.source_path,
        }
        print(json.dumps(detail, indent=2))
        return 0

    results = run_rule_fixture_file(args.fixtures, loaded.active_rules)
    failed = [r for r in results if not r.passed]
    print(
        json.dumps(
            {
                "total": len(results),
                "passed": len(results) - len(failed),
                "failed": len(failed),
                "results": [
                    {
                        "name": r.fixture_name,
                        "rule_id": r.rule_id,
                        "expected_match": r.expected_match,
                        "actual_match": r.actual_match,
                        "passed": r.passed,
                        "detail": r.detail,
                    }
                    for r in results
                ],
            },
            indent=2,
        )
    )
    return 1 if failed else 0


def _cmd_findings(args: argparse.Namespace) -> int:
    db_path = args.db or _db_path_from_core_config(args.core_config)
    db = SqliteDatabase(db_path)
    repo = SqliteDetectionRepository(db)
    event_repo = SqliteEventRepository(db)

    if args.findings_cmd == "get":
        finding = repo.get_finding(args.finding_id)
        if finding is None:
            print(f"Finding not found: {args.finding_id}", file=sys.stderr)
            return 1
        print(json.dumps(finding.model_dump(mode="json"), indent=2))
        return 0

    if args.findings_cmd == "why":
        finding = repo.get_finding(args.finding_id)
        if finding is None:
            print(f"Finding not found: {args.finding_id}", file=sys.stderr)
            return 1
        src_event = event_repo.get_by_event_id(finding.event_id)
        print(format_finding_why(finding, src_event))
        return 0

    if args.findings_cmd == "by-event":
        rows = repo.query(event_id=args.event_id, limit=args.limit)
        print(json.dumps([r.model_dump(mode="json") for r in rows], indent=2))
        return 0

    if args.findings_cmd == "by-rule":
        rows = repo.query(rule_id=args.rule_id, limit=args.limit)
        print(json.dumps([r.model_dump(mode="json") for r in rows], indent=2))
        return 0

    origin = OriginMode(args.origin) if args.origin else None
    sev = RuleSeverity(args.severity) if args.severity else None
    rows = repo.query(origin_mode=origin, severity=sev, limit=args.limit)
    print(json.dumps([r.model_dump(mode="json") for r in rows], indent=2))
    return 0


def _cmd_replay(args: argparse.Namespace) -> int:
    cfg = load_yaml_config(args.core_config, CoreConfig).model
    scoring_cfg = load_yaml_config(args.scoring_config, ScoringConfig).model
    db_path = args.db or (Path(cfg.storage.data_dir) / cfg.storage.sqlite_filename)
    db = SqliteDatabase(db_path, wal_mode=cfg.storage.wal_mode)
    writer = SqliteSingleWriter(db, batch_size=cfg.storage.writer_batch_size)
    writer.start()
    try:
        rule_dirs = (
            [Path(d) for d in args.rules_dir] if args.rules_dir else [Path("config/rules/atomic")]
        )
        corr_dirs = (
            [Path(d) for d in args.corr_rules_dir]
            if args.corr_rules_dir
            else [Path("config/rules/correlation")]
        )
        loaded = load_rules_from_dirs(rule_dirs)
        corr_rules, _ = load_correlation_rules(corr_dirs)
        graph_repo = SqliteGraphRepository(db, writer)
        graph_store = CausalGraphStore(graph_repo)
        graph_store.reconstruct_from_repository()
        graph_builder = CausalGraphBuilder(graph_store)
        engine = AtomicDetectionEngine(
            loaded.active_rules, invalid_rules_rejected=loaded.rejected_count
        )
        corr_engine = CorrelationEngine(corr_rules, graph_store)
        risk_engine = DynamicRiskEngine(
            scoring_cfg, SqliteRiskLedgerRepository(db, writer), graph_store
        )
        svc = TelemetryIngestionService(
            SqliteEventRepository(db, writer),
            SqliteSensorCheckpointRepository(db, writer),
            detection_engine=engine,
            detection_repo=SqliteDetectionRepository(db, writer),
            graph_builder=graph_builder,
            correlation_engine=corr_engine,
            correlation_repo=SqliteCorrelationRepository(db, writer),
            risk_engine=risk_engine,
        )
        summary = replay_fixture_file(args.fixture, svc)
        m = engine.metrics_snapshot()
        cm = corr_engine.metrics_snapshot()
        rm = risk_engine.metrics_snapshot()
        gm = graph_store.metrics_snapshot()
        print(
            json.dumps(
                {
                    "origin_mode": OriginMode.LAB_REPLAY.value,
                    "fixture": str(args.fixture),
                    "total": summary.total,
                    "accepted": summary.accepted,
                    "duplicates": summary.duplicates,
                    "rejected": summary.rejected,
                    "findings_created": m.findings_created,
                    "graph_nodes": gm.hot_node_count,
                    "graph_edges": gm.hot_edge_count,
                    "correlations_matched": cm.matches,
                    "risk_deltas_created": rm.deltas_created,
                },
                indent=2,
            )
        )
    finally:
        writer.stop()
    return 0


def _cmd_api(args: argparse.Namespace) -> int:
    import uvicorn

    from blackspyre.api.app import ApiAppState, create_app

    cfg = load_yaml_config(args.config, CoreConfig).model
    scoring_cfg = load_yaml_config(args.scoring_config, ScoringConfig).model
    db_path = args.db or (Path(cfg.storage.data_dir) / cfg.storage.sqlite_filename)
    store = build_secret_store(cfg.secrets, environment=cfg.environment)
    token_key = args.token_key or cfg.api.auth_token_key
    token = store.get_secret(token_key)

    bootstrap_code: str | None = None
    if getattr(args, "bootstrap_stdin", False):
        raw_line = sys.stdin.readline().strip()
        if raw_line:
            bootstrap_code = raw_line

    db = SqliteDatabase(db_path, wal_mode=cfg.storage.wal_mode)
    writer = SqliteSingleWriter(db, batch_size=cfg.storage.writer_batch_size)
    writer.start()
    try:
        state = ApiAppState(
            db=db,
            writer=writer,
            config=cfg,
            scoring_config=scoring_cfg,
            console_token=token,
            rule_dirs=[Path(d) for d in args.rules_dir] if args.rules_dir else None,
            corr_rule_dirs=[Path(d) for d in args.corr_rules_dir] if args.corr_rules_dir else None,
            sensor_config_path=(
                (args.config.parent / "sensor.yaml")
                if (args.config.parent / "sensor.yaml").is_file()
                else None
            ),
        )
        if bootstrap_code is not None:
            state.auth.register_bootstrap_code(
                bootstrap_code,
                ttl_seconds=int(getattr(args, "bootstrap_ttl", 60)),
            )
            bootstrap_code = None
        state.graph_store.reconstruct_from_repository()
        ui_dir = Path(args.ui_dist) if args.ui_dist else Path("ui/dist")
        app = create_app(state, ui_dist_dir=ui_dir if ui_dir.is_dir() else None)
        uv_cfg = uvicorn.Config(
            app,
            host=cfg.api.bind_host,
            port=cfg.api.bind_port,
            log_level="warning",
        )
        server = uvicorn.Server(uv_cfg)

        def _trigger_exit() -> None:
            server.should_exit = True

        _install_stop_signals(_trigger_exit)
        server.run()
    finally:
        writer.stop()
        db.checkpoint_wal()
    return 0


def _resolve_lifecycle_paths(args: argparse.Namespace) -> tuple[Path, Path]:
    data_dir: Path | None = getattr(args, "data_dir", None)
    if data_dir is not None:
        resolved_data = data_dir.resolve()
        user_cfg = materialize_packaged_config(args.config_dir, resolved_data)
        return user_cfg, resolved_data
    return args.config_dir, Path(".")


def _cmd_start(args: argparse.Namespace) -> int:
    cfg_dir, base_dir = _resolve_lifecycle_paths(args)
    emit_bs = bool(getattr(args, "bootstrap_stdout", False))
    is_packaged = getattr(args, "data_dir", None) is not None
    opts = StartOptions(
        config_dir=cfg_dir,
        base_dir=base_dir,
        app_dir=Path(".").resolve() if is_packaged else None,
        open_browser=False if emit_bs else (not args.no_browser),
        emit_bootstrap_stdout=emit_bs,
        verbose=bool(args.verbose),
        max_restarts=int(args.max_restarts),
        ui_dist=args.ui_dist,
        rules_dirs=tuple(Path(d) for d in args.rules_dir),
        corr_rules_dirs=tuple(Path(d) for d in args.corr_rules_dir),
    )
    return LocalSupervisor(opts).run()


def _cmd_desktop(args: argparse.Namespace) -> int:
    cfg_dir, base_dir = _resolve_lifecycle_paths(args)
    is_packaged = getattr(args, "data_dir", None) is not None
    opts = StartOptions(
        config_dir=cfg_dir,
        base_dir=base_dir,
        app_dir=Path(".").resolve() if is_packaged else None,
        open_browser=True,
        verbose=bool(args.verbose),
        max_restarts=int(args.max_restarts),
        ui_dist=args.ui_dist,
        rules_dirs=tuple(Path(d) for d in args.rules_dir),
        corr_rules_dirs=tuple(Path(d) for d in args.corr_rules_dir),
    )
    return LocalSupervisor(opts, browser_open=open_desktop_app_window).run()


def _cmd_stop(args: argparse.Namespace) -> int:
    data_dir: Path | None = getattr(args, "data_dir", None)
    base_dir = data_dir.resolve() if data_dir is not None else Path(".")
    return request_stop(base_dir=base_dir, timeout_s=float(args.timeout))


def _cmd_restart(args: argparse.Namespace) -> int:
    stop_rc = _cmd_stop(args)
    if stop_rc != 0:
        return stop_rc
    return _cmd_start(args)


def _cmd_status(args: argparse.Namespace) -> int:
    data_dir: Path | None = getattr(args, "data_dir", None)
    if data_dir is not None:
        resolved_data = data_dir.resolve()
        user_cfg = resolved_data / "config"
        cfg_dir = user_cfg if (user_cfg / "core.yaml").is_file() else args.config_dir
        snapshot = collect_runtime_status(config_dir=cfg_dir, base_dir=resolved_data)
    else:
        snapshot = collect_runtime_status(config_dir=args.config_dir)
    print(format_status_report(snapshot, as_json=bool(args.json)))
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    data_dir: Path | None = getattr(args, "data_dir", None)
    if data_dir is not None:
        resolved_data = data_dir.resolve()
        user_cfg = resolved_data / "config"
        cfg_dir = user_cfg if (user_cfg / "core.yaml").is_file() else args.config_dir
        items, has_fail = run_doctor(topic=args.topic, config_dir=cfg_dir, base_dir=resolved_data)
    else:
        items, has_fail = run_doctor(topic=args.topic, config_dir=args.config_dir)
    print(format_doctor_report(items, as_json=bool(args.json)))
    return 1 if has_fail else 0


def _cmd_logs(args: argparse.Namespace) -> int:
    print(
        read_component_logs(component=args.component, lines=args.lines, config_dir=args.config_dir)
    )
    return 0


def _cmd_config(args: argparse.Namespace) -> int:
    if args.cfg_cmd == "show":
        cfg_dir: Path = args.config_dir
        core = load_yaml_config(cfg_dir / "core.yaml", CoreConfig).model
        sensor = load_yaml_config(cfg_dir / "sensor.yaml", SensorConfig).model
        policy = load_yaml_config(cfg_dir / "policy.yaml", PolicyConfig).model
        sanitized = {
            "endpoint_id": core.endpoint_id,
            "environment": core.environment,
            "api": {
                "bind_host": core.api.bind_host,
                "bind_port": core.api.bind_port,
                "auth_token_key": core.api.auth_token_key,
            },
            "grpc": {
                "bind_host": core.grpc.bind_host,
                "bind_port": core.grpc.bind_port,
                "auth_token_key": core.grpc.auth_token_key,
            },
            "secrets_provider": core.secrets.provider,
            "storage": {
                "data_dir": core.storage.data_dir,
                "sqlite_filename": core.storage.sqlite_filename,
                "evidence_export_dir": core.storage.evidence_export_dir,
            },
            "sensor": {
                "sensor_id": sensor.sensor_id,
                "enable_sysmon": sensor.collectors.enable_sysmon,
                "enable_winevent": sensor.collectors.enable_winevent,
                "winevent_channels": list(sensor.collectors.winevent_channels),
                "enable_filesystem": sensor.collectors.enable_filesystem,
                "watched_directories": list(sensor.collectors.watched_directories),
                "spool_dir": sensor.spool.spool_dir,
            },
            "response_mode": (
                "SIMULATE_ONLY" if policy.default_mode == "SIMULATE" else policy.default_mode
            ),
        }
        if args.json:
            print(json.dumps(sanitized, indent=2))
        else:
            print(yaml.safe_dump(sanitized, sort_keys=False).rstrip())
        return 0

    if args.cfg_cmd == "filesystem":
        sensor_path: Path = args.sensor_config
        sensor_cfg = load_yaml_config(sensor_path, SensorConfig).model
        dirs = list(sensor_cfg.collectors.watched_directories)
        if args.fs_cmd == "list":
            if not dirs:
                print(
                    "No filesystem watch directories configured (safe scoped default).\n"
                    "Use `blackspyre config filesystem add <directory> --yes` to add a scoped "
                    "non-system directory."
                )
            else:
                for d in dirs:
                    print(f"- {d}")
            return 0
        if args.fs_cmd == "add":
            ok, msg = validate_user_watch_directory(args.directory)
            if not ok:
                print(f"ERROR: {msg}", file=sys.stderr)
                return 1
            resolved = str(Path(args.directory).resolve())
            if resolved in {str(Path(d).resolve()) for d in dirs}:
                print(f"Directory already configured: {resolved}")
                return 0
            if not args.yes:
                print(
                    f"Validated directory: {resolved}\n"
                    "Re-run with --yes to update sensor configuration (no recursive whole-drive "
                    "watching).",
                    file=sys.stderr,
                )
                return 2
            raw_data = yaml.safe_load(sensor_path.read_text(encoding="utf-8"))
            if not isinstance(raw_data, dict):
                print("ERROR: Invalid sensor YAML structure.", file=sys.stderr)
                return 1
            raw_collectors = raw_data.setdefault("collectors", {})
            raw_collectors.setdefault("watched_directories", []).append(resolved)
            tmp = sensor_path.with_suffix(".yaml.tmp")
            tmp.write_text(yaml.safe_dump(raw_data, sort_keys=False), encoding="utf-8")
            # Re-validate schema before replacing.
            load_yaml_config(tmp, SensorConfig)
            tmp.replace(sensor_path)
            audit_path = Path(sensor_cfg.logging.log_dir) / "config_audit.jsonl"
            audit_path.parent.mkdir(parents=True, exist_ok=True)
            audit_entry = {
                "timestamp_utc": datetime.now(UTC).isoformat(),
                "action": "config.filesystem.add",
                "target": resolved,
                "config_path": str(sensor_path),
            }
            with audit_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(audit_entry, sort_keys=True) + "\n")
            print(f"Added scoped watch directory: {resolved}")
            return 0
    return 1


def _cmd_deception(args: argparse.Namespace) -> int:
    cfg = load_yaml_config(args.core_config, CoreConfig).model
    db_path = args.db or (Path(cfg.storage.data_dir) / cfg.storage.sqlite_filename)
    db = SqliteDatabase(db_path, wal_mode=cfg.storage.wal_mode)
    writer = SqliteSingleWriter(db, batch_size=cfg.storage.writer_batch_size)
    writer.start()
    try:
        dec_cfg = cfg.deception
        if args.managed_root:
            dec_cfg = dec_cfg.model_copy(update={"managed_root": str(args.managed_root)})
        repo = SqliteDeceptionRepository(db, writer)
        mgr = DeceptionManager(dec_cfg, repo, endpoint_id=cfg.endpoint_id)

        if args.dec_cmd == "list":
            origin = OriginMode(args.origin) if args.origin else None
            assets = repo.list_assets(origin_mode=origin, include_removed=args.include_removed)
            print(json.dumps([a.model_dump(mode="json") for a in assets], indent=2))
            return 0
        if args.dec_cmd == "show":
            asset = repo.get_asset(args.asset_id)
            if asset is None:
                print(f"Deception asset not found: {args.asset_id}", file=sys.stderr)
                return 1
            ints = repo.list_interactions(asset_id=args.asset_id)
            auds = repo.list_audit(asset_id=args.asset_id)
            print(
                json.dumps(
                    {
                        "asset": asset.model_dump(mode="json"),
                        "interactions": [i.model_dump(mode="json") for i in ints],
                        "audit": [a.model_dump(mode="json") for a in auds],
                    },
                    indent=2,
                )
            )
            return 0
        if args.dec_cmd == "verify":
            if args.asset_id:
                res = mgr.verify_asset(args.asset_id, actor="cli-operator")
                print(json.dumps(res.model_dump(mode="json"), indent=2))
            else:
                items = mgr.verify_all(actor="cli-operator")
                print(json.dumps([a.model_dump(mode="json") for a in items], indent=2))
            return 0
        if args.dec_cmd == "provision":
            atype = (
                DeceptionAssetType.CANARY_FILE
                if args.type == "file"
                else DeceptionAssetType.CANARY_DIRECTORY
            )
            if not args.dry_run and not args.yes:
                print(
                    "Refusing mutation without --yes confirmation (or pass --dry-run).",
                    file=sys.stderr,
                )
                return 2
            out = mgr.provision_asset(
                display_name=args.name,
                asset_type=atype,
                relative_name=args.relative_name,
                actor="cli-operator",
                dry_run=args.dry_run,
            )
            print(
                json.dumps(
                    {"message": out.message, "asset": out.asset.model_dump(mode="json")}, indent=2
                )
            )
            return 0
        if args.dec_cmd == "rotate":
            if not args.dry_run and not args.yes:
                print(
                    "Refusing rotation without --yes confirmation (or pass --dry-run).",
                    file=sys.stderr,
                )
                return 2
            old_r, new_r = mgr.rotate_asset(
                args.asset_id,
                new_relative_name=args.new_relative_name,
                actor="cli-operator",
                dry_run=args.dry_run,
            )
            print(
                json.dumps(
                    {
                        "message": new_r.message,
                        "old_asset": old_r.asset.model_dump(mode="json"),
                        "new_asset": new_r.asset.model_dump(mode="json"),
                    },
                    indent=2,
                )
            )
            return 0
        if args.dec_cmd == "teardown":
            if not args.dry_run and not args.yes:
                print(
                    "Refusing teardown without --yes confirmation (or pass --dry-run).",
                    file=sys.stderr,
                )
                return 2
            out = mgr.teardown_asset(args.asset_id, actor="cli-operator", dry_run=args.dry_run)
            print(
                json.dumps(
                    {"message": out.message, "asset": out.asset.model_dump(mode="json")}, indent=2
                )
            )
            return 0
        return 1
    except (DeceptionPathError, DeceptionError) as exc:
        print(f"DECEPTION ERROR: {exc}", file=sys.stderr)
        return 1
    finally:
        writer.stop()


def _cmd_evidence(args: argparse.Namespace) -> int:
    # Standalone verification — zero SQLite database access required!
    res = verify_evidence_bundle(args.bundle)
    print(json.dumps(res.model_dump(mode="json"), indent=2))
    return 0 if res.integrity_state == "VERIFIED" else 1


def _cmd_incidents(args: argparse.Namespace) -> int:
    cfg = load_yaml_config(args.core_config, CoreConfig).model
    db_path = args.db or (Path(cfg.storage.data_dir) / cfg.storage.sqlite_filename)
    policy_path = args.incident_policy or Path("config/default/incidents.yaml")
    policy = (
        load_yaml_config(policy_path, IncidentPromotionPolicy).model
        if policy_path.is_file()
        else IncidentPromotionPolicy()
    )
    db = SqliteDatabase(db_path, wal_mode=cfg.storage.wal_mode)
    writer = SqliteSingleWriter(db, batch_size=cfg.storage.writer_batch_size)
    writer.start()
    try:
        inc_repo = SqliteIncidentRepository(db, writer)
        g_repo = SqliteGraphRepository(db, writer)
        g_store = CausalGraphStore(g_repo)
        eng = IncidentEngine(
            policy,
            inc_repo,
            event_repo=SqliteEventRepository(db, writer),
            detection_repo=SqliteDetectionRepository(db, writer),
            corr_repo=SqliteCorrelationRepository(db, writer),
            graph_repo=g_repo,
            graph_store=g_store,
            risk_repo=SqliteRiskLedgerRepository(db, writer),
            deception_repo=SqliteDeceptionRepository(db, writer),
        )
        if args.inc_cmd == "list":
            origin = OriginMode(args.origin) if args.origin else None
            st = IncidentState(args.state) if args.state else None
            rows = inc_repo.list_incidents(origin_mode=origin, state=st, limit=args.limit)
            print(json.dumps([r.model_dump(mode="json") for r in rows], indent=2))
            return 0
        inc = inc_repo.get_incident(args.incident_id)
        if inc is None:
            print(f"Incident not found: {args.incident_id}", file=sys.stderr)
            return 1
        if args.inc_cmd == "show":
            print(json.dumps(inc.model_dump(mode="json"), indent=2))
            return 0
        if args.inc_cmd == "why":
            print(format_incident_why(inc))
            return 0
        if args.inc_cmd == "timeline":
            tl = eng.build_timeline(args.incident_id)
            print(json.dumps([e.model_dump(mode="json") for e in tl], indent=2))
            return 0
        if args.inc_cmd == "transition":
            updated = eng.transition_state(
                args.incident_id,
                IncidentState(args.state),
                actor="cli-operator",
                reason=args.reason,
            )
            print(json.dumps(updated.model_dump(mode="json"), indent=2))
            return 0
        if args.inc_cmd == "disposition":
            updated = eng.set_disposition(
                args.incident_id,
                IncidentDisposition(args.disposition),
                actor="cli-operator",
                reason=args.reason,
            )
            print(json.dumps(updated.model_dump(mode="json"), indent=2))
            return 0
        if args.inc_cmd == "note":
            note = eng.add_note(args.incident_id, author="cli-operator", text=args.text)
            print(json.dumps(note.model_dump(mode="json"), indent=2))
            return 0
        if args.inc_cmd == "export":
            dest_root = args.destination or Path(cfg.storage.evidence_export_dir)
            rec = eng.export_evidence(args.incident_id, export_root=dest_root, actor="cli-operator")
            print(json.dumps(rec.model_dump(mode="json"), indent=2))
            return 0
        return 1
    except (IncidentError, EvidenceExportError) as exc:
        print(f"INCIDENT ERROR: {exc}", file=sys.stderr)
        return 1
    finally:
        writer.stop()


def _cmd_response(args: argparse.Namespace) -> int:
    print(SIMULATION_BANNER)
    cfg = load_yaml_config(args.core_config, CoreConfig).model
    scoring_cfg = load_yaml_config(args.scoring_config, ScoringConfig).model
    db_path = args.db or (Path(cfg.storage.data_dir) / cfg.storage.sqlite_filename)
    rp_path = args.response_policy or Path("config/default/response.yaml")
    rp = (
        load_yaml_config(rp_path, ResponsePolicyConfig).model
        if rp_path.is_file()
        else ResponsePolicyConfig(
            protected_processes=["lsass.exe", "csrss.exe", "blackspyre"],
            protected_path_prefixes=["c:\\windows\\", "runtime\\core\\"],
        )
    )
    db = SqliteDatabase(db_path, wal_mode=cfg.storage.wal_mode)
    writer = SqliteSingleWriter(db, batch_size=cfg.storage.writer_batch_size)
    writer.start()
    try:
        r_repo = SqliteResponseRepository(db, writer)
        g_repo = SqliteGraphRepository(db, writer)
        g_store = CausalGraphStore(g_repo)
        risk = DynamicRiskEngine(scoring_cfg, SqliteRiskLedgerRepository(db, writer), g_store)
        eng = ResponseEngine(
            rp,
            r_repo,
            incident_repo=SqliteIncidentRepository(db, writer),
            graph_repo=g_repo,
            risk_engine=risk,
        )
        if args.resp_cmd == "circuit-breaker":
            print(json.dumps(eng.get_circuit_breaker().model_dump(mode="json"), indent=2))
            return 0
        if args.resp_cmd == "list":
            origin = OriginMode(args.origin) if args.origin else None
            rows = r_repo.list_recommendations(origin_mode=origin, incident_id=args.incident_id)
            print(json.dumps([r.model_dump(mode="json") for r in rows], indent=2))
            return 0
        rec = r_repo.get_recommendation(args.rec_id)
        if rec is None:
            print(f"Recommendation not found: {args.rec_id}", file=sys.stderr)
            return 1
        ev = r_repo.get_latest_evaluation(args.rec_id)
        apps = r_repo.list_approvals(args.rec_id)
        sims = r_repo.list_simulations(recommendation_id=args.rec_id)
        if args.resp_cmd == "show":
            print(
                json.dumps(
                    {
                        "banner": SIMULATION_BANNER,
                        "recommendation": rec.model_dump(mode="json"),
                        "evaluation": ev.model_dump(mode="json") if ev else None,
                        "approvals": [a.model_dump(mode="json") for a in apps],
                        "simulations": [s.model_dump(mode="json") for s in sims],
                    },
                    indent=2,
                )
            )
            return 0
        if args.resp_cmd == "why":
            print(
                format_response_why(rec, ev, apps[0] if apps else None, sims[0] if sims else None)
            )
            return 0
        if args.resp_cmd == "approve":
            a = eng.approve_recommendation(args.rec_id, actor="cli-operator", reason=args.reason)
            print(json.dumps(a.model_dump(mode="json"), indent=2))
            return 0
        if args.resp_cmd == "deny":
            a = eng.deny_recommendation(args.rec_id, actor="cli-operator", reason=args.reason)
            print(json.dumps(a.model_dump(mode="json"), indent=2))
            return 0
        if args.resp_cmd == "simulate":
            sim = eng.simulate_execution(
                args.rec_id, actor="cli-operator", approval_id=args.approval_id
            )
            print(json.dumps(sim.model_dump(mode="json"), indent=2))
            return 0
        return 1
    except ResponseError as exc:
        print(f"RESPONSE ERROR: {exc}", file=sys.stderr)
        return 1
    finally:
        writer.stop()


def _cmd_demo(args: argparse.Namespace) -> int:
    """Safe one-command LAB_REPLAY + SIMULATION ONLY portfolio demo (isolated temp DB)."""
    import secrets
    import shutil
    import tempfile

    import uvicorn

    from blackspyre.api.app import ApiAppState, create_app
    from blackspyre.domain.response import ResponseActionType
    from blackspyre.harness.replay import ensure_lab_deception_assets

    tmp_dir = Path(tempfile.mkdtemp(prefix="blackspyre_demo_"))
    cfg = load_yaml_config(args.core_config, CoreConfig).model
    port = int(args.port)
    origin = f"http://127.0.0.1:{port}"
    cfg = cfg.model_copy(
        update={
            "api": cfg.api.model_copy(
                update={"bind_host": "127.0.0.1", "bind_port": port, "allowed_origins": [origin]}
            ),
            "storage": cfg.storage.model_copy(
                update={"evidence_export_dir": str(tmp_dir / "exports")}
            ),
            "deception": cfg.deception.model_copy(
                update={"managed_root": str(tmp_dir / "deception")}
            ),
        }
    )
    scoring_cfg = load_yaml_config(args.scoring_config, ScoringConfig).model
    token = secrets.token_urlsafe(24)
    db = SqliteDatabase(tmp_dir / "demo.db", wal_mode=True)
    writer = SqliteSingleWriter(db, batch_size=32)
    writer.start()
    try:
        state = ApiAppState(
            db=db,
            writer=writer,
            config=cfg,
            scoring_config=scoring_cfg,
            console_token=token,
        )
        atomic = load_rules_from_dirs([Path("config/rules/atomic")])
        corrs, _ = load_correlation_rules([Path("config/rules/correlation")])
        svc = TelemetryIngestionService(
            state.event_repo,
            state.sensor_repo,
            detection_engine=AtomicDetectionEngine(atomic.active_rules),
            detection_repo=state.detection_repo,
            graph_builder=CausalGraphBuilder(state.graph_store),
            correlation_engine=CorrelationEngine(corrs, state.graph_store),
            correlation_repo=state.corr_repo,
            risk_engine=state.risk_engine,
            deception_manager=state.deception_manager,
            incident_engine=state.incident_engine,
            sse_hub=state.sse_hub,
        )
        ensure_lab_deception_assets(state.deception_repo)
        replay_fixture_file(Path("tests/fixtures/chains/m5_deception_golden_chain.jsonl"), svc)
        incs = state.incident_repo.list_incidents(origin_mode=OriginMode.LAB_REPLAY)
        if incs:
            inc = incs[0]
            pairs = state.response_engine.generate_recommendations_for_incident(inc.incident_id)
            for rec, ev in pairs:
                if (
                    rec.action_type == ResponseActionType.COLLECT_EVIDENCE
                    and not ev.requires_approval
                ):
                    state.response_engine.simulate_execution(rec.recommendation_id, actor="demo")
                    break
            exp = state.incident_engine.export_evidence(
                inc.incident_id, export_root=tmp_dir / "exports", actor="demo"
            )
            state.incident_engine.verify_export(exp.export_id)

        ui_dir = Path("ui/dist")
        app = create_app(state, ui_dist_dir=ui_dir if ui_dir.is_dir() else None)
        print("============================================================")
        print("BlackSpyre Portfolio Demo — LAB / REPLAY | SIMULATION ONLY")
        print(f"URL:   {origin}")
        print(f"Token: {token}  (ephemeral; discarded on exit)")
        print("No live host mutation or containment occurs in demo mode.")
        print("============================================================")
        uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")
    finally:
        writer.stop()
        shutil.rmtree(tmp_dir, ignore_errors=True)
    return 0


def _cmd_role_status(args: argparse.Namespace) -> int:
    logger = configure_logging(process_role=args.role, component="m0_role_check")
    if args.role == "core":
        loaded = load_yaml_config(Path(args.config), CoreConfig)
        logger.info(
            "Core role boundary ready.",
            extra={"config_sha256": loaded.sha256, "bind_host": loaded.model.api.bind_host},
        )
    elif args.role == "sensor":
        loaded_s = load_yaml_config(Path(args.config), SensorConfig)
        logger.info(
            "Sensor role boundary ready.",
            extra={"config_sha256": loaded_s.sha256, "sensor_id": loaded_s.model.sensor_id},
        )
    else:
        logger.info("UI workspace role boundary ready (no SOC dashboard active in M3).")
    return 0


def _cmd_dev(args: argparse.Namespace) -> int:
    return run_dev_orchestration(
        repo_root=args.repo_root,
        dry_run=args.dry_run,
        allow_elevated_dev=args.allow_elevated_dev,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="blackspyre", description="BlackSpyre operator CLI.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_start = sub.add_parser(
        "start", help="Start BlackSpyre locally (Core, Sensor, API) under supervisor."
    )
    p_start.add_argument("--config-dir", type=Path, default=Path("config/default"))
    p_start.add_argument("--data-dir", type=Path, default=None)
    p_start.add_argument("--no-browser", action="store_true")
    p_start.add_argument(
        "--bootstrap-stdout",
        action="store_true",
        help="Emit one-time loopback #bootstrap URL on stdout pipe for native desktop shell.",
    )
    p_start.add_argument("--verbose", action="store_true")
    p_start.add_argument("--max-restarts", type=int, default=0)
    p_start.add_argument("--ui-dist", type=Path, default=Path("ui/dist"))
    p_start.add_argument("--rules-dir", action="append", default=[])
    p_start.add_argument("--corr-rules-dir", action="append", default=[])
    p_start.set_defaults(func=_cmd_start)

    p_desk = sub.add_parser(
        "desktop",
        help="Start BlackSpyre and open the Protection Center desktop app window.",
    )
    p_desk.add_argument("--config-dir", type=Path, default=Path("config/default"))
    p_desk.add_argument("--data-dir", type=Path, default=None)
    p_desk.add_argument("--verbose", action="store_true")
    p_desk.add_argument("--max-restarts", type=int, default=0)
    p_desk.add_argument("--ui-dist", type=Path, default=Path("ui/dist"))
    p_desk.add_argument("--rules-dir", action="append", default=[])
    p_desk.add_argument("--corr-rules-dir", action="append", default=[])
    p_desk.set_defaults(func=_cmd_desktop)

    p_stop = sub.add_parser("stop", help="Stop supervised local BlackSpyre processes cleanly.")
    p_stop.add_argument("--data-dir", type=Path, default=None)
    p_stop.add_argument("--timeout", type=float, default=15.0)
    p_stop.set_defaults(func=_cmd_stop)

    p_restart = sub.add_parser("restart", help="Restart local BlackSpyre cleanly.")
    p_restart.add_argument("--config-dir", type=Path, default=Path("config/default"))
    p_restart.add_argument("--data-dir", type=Path, default=None)
    p_restart.add_argument("--no-browser", action="store_true")
    p_restart.add_argument("--verbose", action="store_true")
    p_restart.add_argument("--max-restarts", type=int, default=0)
    p_restart.add_argument("--timeout", type=float, default=15.0)
    p_restart.add_argument("--ui-dist", type=Path, default=Path("ui/dist"))
    p_restart.add_argument("--rules-dir", action="append", default=[])
    p_restart.add_argument("--corr-rules-dir", action="append", default=[])
    p_restart.set_defaults(func=_cmd_restart)

    p_status = sub.add_parser(
        "status", help="Show local BlackSpyre component and telemetry status."
    )
    p_status.add_argument("--config-dir", type=Path, default=Path("config/default"))
    p_status.add_argument("--data-dir", type=Path, default=None)
    p_status.add_argument("--json", action="store_true")
    p_status.set_defaults(func=_cmd_status)

    p_doc = sub.add_parser("doctor", help="Run diagnostic checks with remediation guidance.")
    p_doc.add_argument("topic", nargs="?", choices=["sysmon"], default=None)
    p_doc.add_argument("--config-dir", type=Path, default=Path("config/default"))
    p_doc.add_argument("--data-dir", type=Path, default=None)
    p_doc.add_argument("--json", action="store_true")
    p_doc.set_defaults(func=_cmd_doctor)

    p_logs = sub.add_parser("logs", help="View redacted tail of local BlackSpyre logs.")
    p_logs.add_argument("--component", choices=["all", "core", "sensor", "api"], default="all")
    p_logs.add_argument("--lines", type=int, default=40)
    p_logs.add_argument("--config-dir", type=Path, default=Path("config/default"))
    p_logs.set_defaults(func=_cmd_logs)

    p_cfg_cli = sub.add_parser("config", help="Inspect or safely adjust local configuration.")
    cfg_sub = p_cfg_cli.add_subparsers(dest="cfg_cmd", required=True)
    p_cfg_show = cfg_sub.add_parser("show", help="Print sanitized active configuration.")
    p_cfg_show.add_argument("--config-dir", type=Path, default=Path("config/default"))
    p_cfg_show.add_argument("--json", action="store_true")
    p_cfg_show.set_defaults(func=_cmd_config)
    p_cfg_fs = cfg_sub.add_parser("filesystem", help="Manage scoped filesystem watch directories.")
    p_cfg_fs.add_argument("--sensor-config", type=Path, default=Path("config/default/sensor.yaml"))
    fs_sub = p_cfg_fs.add_subparsers(dest="fs_cmd", required=True)
    fs_sub.add_parser("list").set_defaults(func=_cmd_config)
    p_fs_add = fs_sub.add_parser("add")
    p_fs_add.add_argument("directory")
    p_fs_add.add_argument("--yes", action="store_true")
    p_fs_add.set_defaults(func=_cmd_config)

    p_pre = sub.add_parser("preflight", help="Run read-only prerequisite & ACL checks.")
    p_pre.add_argument("--config-dir", type=Path, default=Path("config/default"))
    p_pre.add_argument("--json", action="store_true")
    p_pre.set_defaults(func=_cmd_preflight)

    p_cfg = sub.add_parser("config-check", help="Validate YAML configuration files.")
    p_cfg.add_argument("--config-dir", type=Path, default=Path("config/default"))
    p_cfg.set_defaults(func=_cmd_config_check)

    p_sec = sub.add_parser(
        "setup-secrets", help="Provision distinct gRPC & console tokens via SecretStore."
    )
    p_sec.add_argument("--core-config", type=Path, default=Path("config/default/core.yaml"))
    p_sec.add_argument("--sensor-config", type=Path, default=Path("config/default/sensor.yaml"))
    p_sec.add_argument("--rotate-grpc", action="store_true")
    p_sec.add_argument("--rotate-console", action="store_true")
    p_sec.set_defaults(func=_cmd_setup_secrets)

    p_core = sub.add_parser("core", help="Run BlackSpyre Core ingestion, detection, graph & risk.")
    p_core.add_argument("--config", type=Path, default=Path("config/default/core.yaml"))
    p_core.add_argument("--rules-dir", action="append", default=[])
    p_core.add_argument("--corr-rules-dir", action="append", default=[])
    p_core.set_defaults(func=_cmd_core)

    p_sens = sub.add_parser("sensor", help="Run BlackSpyre Sensor collectors & gRPC client.")
    p_sens.add_argument("--config", type=Path, default=Path("config/default/sensor.yaml"))
    p_sens.set_defaults(func=_cmd_sensor)

    p_ev = sub.add_parser("events", help="Read-only queries over persisted canonical events.")
    p_ev.add_argument("--core-config", type=Path, default=Path("config/default/core.yaml"))
    p_ev.add_argument("--db", type=Path, default=None)
    ev_sub = p_ev.add_subparsers(dest="events_cmd", required=True)
    for cname, default_lim in (("recent", 20), ("query", 50)):
        pe = ev_sub.add_parser(cname)
        pe.add_argument("--limit", type=int, default=default_lim)
        pe.add_argument("--origin", choices=[m.value for m in OriginMode], default=None)
        pe.add_argument("--endpoint-id", default=None)
        pe.add_argument("--sensor-id", default=None)
        pe.add_argument("--class-uid", type=int, default=None)
        pe.set_defaults(func=_cmd_events)
    p_ev_get = ev_sub.add_parser("get")
    p_ev_get.add_argument("event_id")
    p_ev_get.set_defaults(func=_cmd_events)
    p_ev_cnt = ev_sub.add_parser("count")
    p_ev_cnt.add_argument("--origin", choices=[m.value for m in OriginMode], default=None)
    p_ev_cnt.add_argument("--endpoint-id", default=None)
    p_ev_cnt.add_argument("--sensor-id", default=None)
    p_ev_cnt.add_argument("--class-uid", type=int, default=None)
    p_ev_cnt.set_defaults(func=_cmd_events)

    p_ent = sub.add_parser("entities", help="Read-only entity inspection.")
    p_ent.add_argument("--core-config", type=Path, default=Path("config/default/core.yaml"))
    p_ent.add_argument("--db", type=Path, default=None)
    ent_sub = p_ent.add_subparsers(dest="entities_cmd", required=True)
    p_ent_rec = ent_sub.add_parser("recent")
    p_ent_rec.add_argument("--node-type", choices=[t.value for t in GraphNodeType], default=None)
    p_ent_rec.add_argument("--limit", type=int, default=20)
    p_ent_rec.set_defaults(func=_cmd_entities)
    p_ent_get = ent_sub.add_parser("get")
    p_ent_get.add_argument("entity_id")
    p_ent_get.set_defaults(func=_cmd_entities)

    p_gr = sub.add_parser("graph", help="Bounded read-only causal graph investigation.")
    p_gr.add_argument("--core-config", type=Path, default=Path("config/default/core.yaml"))
    p_gr.add_argument("--db", type=Path, default=None)
    gr_sub = p_gr.add_subparsers(dest="graph_cmd", required=True)
    gr_sub.add_parser("stats").set_defaults(func=_cmd_graph)
    p_gr_nb = gr_sub.add_parser("neighbors")
    p_gr_nb.add_argument("entity_id")
    p_gr_nb.add_argument("--max-depth", type=int, default=2)
    p_gr_nb.add_argument("--max-nodes", type=int, default=100)
    p_gr_nb.add_argument("--max-edges", type=int, default=200)
    p_gr_nb.set_defaults(func=_cmd_graph)
    p_gr_path = gr_sub.add_parser("path")
    p_gr_path.add_argument("entity_a")
    p_gr_path.add_argument("entity_b")
    p_gr_path.add_argument("--max-depth", type=int, default=5)
    p_gr_path.set_defaults(func=_cmd_graph)
    p_gr_ed = gr_sub.add_parser("explain-edge")
    p_gr_ed.add_argument("edge_id")
    p_gr_ed.set_defaults(func=_cmd_graph)

    p_co = sub.add_parser("correlations", help="Read-only correlation rule/finding inspection.")
    p_co.add_argument("--core-config", type=Path, default=Path("config/default/core.yaml"))
    p_co.add_argument("--db", type=Path, default=None)
    p_co.add_argument("--corr-rules-dir", action="append", default=[])
    co_sub = p_co.add_subparsers(dest="corr_cmd", required=True)
    co_sub.add_parser("validate").set_defaults(func=_cmd_correlations)
    p_co_rec = co_sub.add_parser("recent")
    p_co_rec.add_argument("--origin", choices=[m.value for m in OriginMode], default=None)
    p_co_rec.add_argument("--limit", type=int, default=20)
    p_co_rec.set_defaults(func=_cmd_correlations)
    p_co_get = co_sub.add_parser("get")
    p_co_get.add_argument("correlation_id")
    p_co_get.set_defaults(func=_cmd_correlations)
    p_co_why = co_sub.add_parser("why")
    p_co_why.add_argument("correlation_id")
    p_co_why.set_defaults(func=_cmd_correlations)

    p_rk = sub.add_parser("risk", help="Read-only dynamic active-risk reconstruction.")
    p_rk.add_argument("--core-config", type=Path, default=Path("config/default/core.yaml"))
    p_rk.add_argument("--scoring-config", type=Path, default=Path("config/default/scoring.yaml"))
    p_rk.add_argument("--db", type=Path, default=None)
    rk_sub = p_rk.add_subparsers(dest="risk_cmd", required=True)
    p_rk_get = rk_sub.add_parser("get")
    p_rk_get.add_argument("entity_id")
    p_rk_get.set_defaults(func=_cmd_risk)
    p_rk_why = rk_sub.add_parser("why")
    p_rk_why.add_argument("entity_id")
    p_rk_why.set_defaults(func=_cmd_risk)

    p_rules = sub.add_parser("rules", help="Validate, inspect, and test YAML atomic rules.")
    p_rules.add_argument("--rules-dir", action="append", default=[])
    r_sub = p_rules.add_subparsers(dest="rules_cmd", required=True)
    r_sub.add_parser("validate").set_defaults(func=_cmd_rules)
    r_sub.add_parser("list").set_defaults(func=_cmd_rules)
    p_r_show = r_sub.add_parser("show")
    p_r_show.add_argument("rule_id")
    p_r_show.set_defaults(func=_cmd_rules)
    p_r_test = r_sub.add_parser("test")
    p_r_test.add_argument("fixtures", type=Path)
    p_r_test.set_defaults(func=_cmd_rules)

    p_find = sub.add_parser("findings", help="Read-only investigation over atomic findings.")
    p_find.add_argument("--core-config", type=Path, default=Path("config/default/core.yaml"))
    p_find.add_argument("--db", type=Path, default=None)
    f_sub = p_find.add_subparsers(dest="findings_cmd", required=True)
    p_f_rec = f_sub.add_parser("recent")
    p_f_rec.add_argument("--limit", type=int, default=20)
    p_f_rec.add_argument("--origin", choices=[m.value for m in OriginMode], default=None)
    p_f_rec.add_argument("--severity", choices=[s.value for s in RuleSeverity], default=None)
    p_f_rec.set_defaults(func=_cmd_findings)
    p_f_get = f_sub.add_parser("get")
    p_f_get.add_argument("finding_id")
    p_f_get.set_defaults(func=_cmd_findings)
    p_f_ev = f_sub.add_parser("by-event")
    p_f_ev.add_argument("event_id")
    p_f_ev.add_argument("--limit", type=int, default=50)
    p_f_ev.set_defaults(func=_cmd_findings)
    p_f_rl = f_sub.add_parser("by-rule")
    p_f_rl.add_argument("rule_id")
    p_f_rl.add_argument("--limit", type=int, default=50)
    p_f_rl.set_defaults(func=_cmd_findings)
    p_f_why = f_sub.add_parser("why")
    p_f_why.add_argument("finding_id")
    p_f_why.set_defaults(func=_cmd_findings)

    p_sstat = sub.add_parser("sensors", help="Read-only sensor status and ingestion metrics.")
    p_sstat.add_argument("--core-config", type=Path, default=Path("config/default/core.yaml"))
    p_sstat.add_argument("--db", type=Path, default=None)
    s_sub = p_sstat.add_subparsers(dest="sensors_cmd", required=True)
    p_s_show = s_sub.add_parser("status")
    p_s_show.add_argument("--limit", type=int, default=5)
    p_s_show.set_defaults(func=_cmd_sensors_status)

    p_rep = sub.add_parser("replay", help="Replay fixture strictly as LAB_REPLAY (M1->M3).")
    p_rep.add_argument("fixture", type=Path)
    p_rep.add_argument("--core-config", type=Path, default=Path("config/default/core.yaml"))
    p_rep.add_argument("--scoring-config", type=Path, default=Path("config/default/scoring.yaml"))
    p_rep.add_argument("--db", type=Path, default=None)
    p_rep.add_argument("--rules-dir", action="append", default=[])
    p_rep.add_argument("--corr-rules-dir", action="append", default=[])
    p_rep.set_defaults(func=_cmd_replay)

    p_api = sub.add_parser("api", help="Run hardened FastAPI /api/v1 SOC server on 127.0.0.1.")
    p_api.add_argument("--config", type=Path, default=Path("config/default/core.yaml"))
    p_api.add_argument("--scoring-config", type=Path, default=Path("config/default/scoring.yaml"))
    p_api.add_argument("--db", type=Path, default=None)
    p_api.add_argument("--token-key", default=None)
    p_api.add_argument("--ui-dist", default="ui/dist")
    p_api.add_argument("--bootstrap-stdin", action="store_true")
    p_api.add_argument("--bootstrap-ttl", type=int, default=60)
    p_api.add_argument("--rules-dir", action="append", default=[])
    p_api.add_argument("--corr-rules-dir", action="append", default=[])
    p_api.set_defaults(func=_cmd_api)

    p_dec = sub.add_parser(
        "deception", help="Manage benign synthetic canary files/directories (M5)."
    )
    p_dec.add_argument("--core-config", type=Path, default=Path("config/default/core.yaml"))
    p_dec.add_argument("--db", type=Path, default=None)
    p_dec.add_argument("--managed-root", default=None)
    dec_sub = p_dec.add_subparsers(dest="dec_cmd", required=True)
    p_dl = dec_sub.add_parser("list")
    p_dl.add_argument("--origin", choices=[m.value for m in OriginMode], default=None)
    p_dl.add_argument("--include-removed", action="store_true")
    p_dl.set_defaults(func=_cmd_deception)
    p_ds = dec_sub.add_parser("show")
    p_ds.add_argument("asset_id")
    p_ds.set_defaults(func=_cmd_deception)
    p_dv = dec_sub.add_parser("verify")
    p_dv.add_argument("asset_id", nargs="?", default=None)
    p_dv.set_defaults(func=_cmd_deception)
    p_dp = dec_sub.add_parser("provision")
    p_dp.add_argument("--name", required=True)
    p_dp.add_argument("--type", choices=["file", "directory"], default="file")
    p_dp.add_argument("--relative-name", default=None)
    p_dp.add_argument("--dry-run", action="store_true")
    p_dp.add_argument("--yes", action="store_true")
    p_dp.set_defaults(func=_cmd_deception)
    p_dr = dec_sub.add_parser("rotate")
    p_dr.add_argument("asset_id")
    p_dr.add_argument("--new-relative-name", default=None)
    p_dr.add_argument("--dry-run", action="store_true")
    p_dr.add_argument("--yes", action="store_true")
    p_dr.set_defaults(func=_cmd_deception)
    p_dt = dec_sub.add_parser("teardown")
    p_dt.add_argument("asset_id")
    p_dt.add_argument("--dry-run", action="store_true")
    p_dt.add_argument("--yes", action="store_true")
    p_dt.set_defaults(func=_cmd_deception)

    p_inc = sub.add_parser("incidents", help="Manage deterministic analyst incidents (M6).")
    p_inc.add_argument("--core-config", type=Path, default=Path("config/default/core.yaml"))
    p_inc.add_argument("--incident-policy", type=Path, default=None)
    p_inc.add_argument("--db", type=Path, default=None)
    inc_sub = p_inc.add_subparsers(dest="inc_cmd", required=True)
    p_il = inc_sub.add_parser("list")
    p_il.add_argument("--origin", choices=[m.value for m in OriginMode], default=None)
    p_il.add_argument("--state", choices=[s.value for s in IncidentState], default=None)
    p_il.add_argument("--limit", type=int, default=50)
    p_il.set_defaults(func=_cmd_incidents)
    for cname in ("show", "why", "timeline"):
        pc = inc_sub.add_parser(cname)
        pc.add_argument("incident_id")
        pc.set_defaults(func=_cmd_incidents)
    p_it = inc_sub.add_parser("transition")
    p_it.add_argument("incident_id")
    p_it.add_argument("state", choices=[s.value for s in IncidentState])
    p_it.add_argument("--reason", required=True)
    p_it.set_defaults(func=_cmd_incidents)
    p_id = inc_sub.add_parser("disposition")
    p_id.add_argument("incident_id")
    p_id.add_argument("disposition", choices=[d.value for d in IncidentDisposition])
    p_id.add_argument("--reason", required=True)
    p_id.set_defaults(func=_cmd_incidents)
    p_in = inc_sub.add_parser("note")
    p_in.add_argument("incident_id")
    p_in.add_argument("--text", required=True)
    p_in.set_defaults(func=_cmd_incidents)
    p_ie = inc_sub.add_parser("export")
    p_ie.add_argument("incident_id")
    p_ie.add_argument("destination", type=Path, nargs="?", default=None)
    p_ie.set_defaults(func=_cmd_incidents)

    p_evi = sub.add_parser("evidence", help="Standalone forensic evidence bundle verification.")
    evi_sub = p_evi.add_subparsers(dest="evi_cmd", required=True)
    p_evv = evi_sub.add_parser("verify")
    p_evv.add_argument("bundle", type=Path)
    p_evv.set_defaults(func=_cmd_evidence)

    p_rsp = sub.add_parser("response", help="Policy-gated defensive response SIMULATION ONLY (M7).")
    p_rsp.add_argument("--core-config", type=Path, default=Path("config/default/core.yaml"))
    p_rsp.add_argument("--scoring-config", type=Path, default=Path("config/default/scoring.yaml"))
    p_rsp.add_argument("--response-policy", type=Path, default=None)
    p_rsp.add_argument("--db", type=Path, default=None)
    rsp_sub = p_rsp.add_subparsers(dest="resp_cmd", required=True)
    rsp_sub.add_parser("circuit-breaker").set_defaults(func=_cmd_response)
    p_rl = rsp_sub.add_parser("list")
    p_rl.add_argument("--origin", choices=[m.value for m in OriginMode], default=None)
    p_rl.add_argument("--incident-id", default=None)
    p_rl.set_defaults(func=_cmd_response)
    for cname in ("show", "why"):
        pr = rsp_sub.add_parser(cname)
        pr.add_argument("rec_id")
        pr.set_defaults(func=_cmd_response)
    p_ra = rsp_sub.add_parser("approve")
    p_ra.add_argument("rec_id")
    p_ra.add_argument("--reason", required=True)
    p_ra.set_defaults(func=_cmd_response)
    p_rd = rsp_sub.add_parser("deny")
    p_rd.add_argument("rec_id")
    p_rd.add_argument("--reason", required=True)
    p_rd.set_defaults(func=_cmd_response)
    p_rs = rsp_sub.add_parser("simulate")
    p_rs.add_argument("rec_id")
    p_rs.add_argument("--approval-id", default=None)
    p_rs.set_defaults(func=_cmd_response)

    p_demo = sub.add_parser(
        "demo", help="Launch isolated LAB_REPLAY + SIMULATION ONLY portfolio demo on 127.0.0.1."
    )
    p_demo.add_argument("--core-config", type=Path, default=Path("config/default/core.yaml"))
    p_demo.add_argument("--scoring-config", type=Path, default=Path("config/default/scoring.yaml"))
    p_demo.add_argument("--port", type=int, default=8443)
    p_demo.set_defaults(func=_cmd_demo)

    p_role = sub.add_parser("role-status", help="Verify an isolated role boundary.")
    p_role.add_argument("--role", choices=["core", "sensor", "ui"], required=True)
    p_role.add_argument("--config", type=str, default="")
    p_role.set_defaults(func=_cmd_role_status)

    p_dev = sub.add_parser("dev", help="Run privilege-separated dev role checks.")
    p_dev.add_argument("--repo-root", type=Path, default=Path("."))
    p_dev.add_argument("--dry-run", action="store_true")
    p_dev.add_argument("--allow-elevated-dev", action="store_true")
    p_dev.set_defaults(func=_cmd_dev)

    p_proto = sub.add_parser("codegen-proto", help="Generate or verify Protobuf stubs.")
    p_proto.add_argument("--check", action="store_true")
    p_proto.set_defaults(
        func=lambda a: codegen_proto.main(["--check"] if a.check else []),
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    # Ensure redirected Windows pipes (e.g., native desktop shell) never fail on Unicode glyphs.
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            with contextlib.suppress(OSError, ValueError):
                reconfigure(encoding="utf-8", errors="replace")
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        handler = args.func
        return int(handler(args))
    except BlackSpyreError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
