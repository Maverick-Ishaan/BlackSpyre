"""Evidence-only causal graph builder projecting CanonicalEvents & Findings into graph."""

from dataclasses import dataclass

from blackspyre.core.graph.store import CausalGraphStore
from blackspyre.domain.detections import Finding
from blackspyre.domain.events import CanonicalEvent, EventClassUid
from blackspyre.domain.graph import (
    EdgeClassification,
    EdgeType,
    GraphEdge,
    GraphNode,
    GraphNodeType,
    make_graph_node_id,
    make_process_node_id,
    make_stable_edge_id,
)


@dataclass(frozen=True)
class GraphBuildResult:
    node_ids: tuple[str, ...]
    edge_ids: tuple[str, ...]
    primary_entity_id: str | None


class CausalGraphBuilder:
    """Builds strictly evidence-supported nodes/edges (never fabricates attribution)."""

    def __init__(self, store: CausalGraphStore) -> None:
        self._store = store

    def ingest_event(self, event: CanonicalEvent) -> GraphBuildResult:
        ext = event.x_blackspyre
        ep = ext.endpoint_id
        origin = ext.origin_mode
        ts = event.time_utc
        prov = ext.provenance
        ev_tuple = (ext.event_id,)

        created_nodes: list[str] = []
        created_edges: list[str] = []

        def _add_node(node: GraphNode) -> str:
            self._store.upsert_node(node)
            created_nodes.append(node.entity_id)
            return node.entity_id

        def _add_edge(
            edge_type: EdgeType,
            src: str,
            dst: str,
            classification: EdgeClassification = EdgeClassification.OBSERVED,
        ) -> str:
            edge = GraphEdge(
                edge_id=make_stable_edge_id(edge_type, src, dst, origin),
                edge_type=edge_type,
                src_id=src,
                dst_id=dst,
                endpoint_id=ep,
                origin_mode=origin,
                classification=classification,
                first_seen_utc=ts,
                last_seen_utc=ts,
                evidence_event_ids=ev_tuple,
                provenance=prov,
            )
            self._store.upsert_edge(edge)
            created_edges.append(edge.edge_id)
            return edge.edge_id

        host_id = _add_node(
            GraphNode(
                entity_id=make_graph_node_id(GraphNodeType.HOST, ep, ep),
                node_type=GraphNodeType.HOST,
                endpoint_id=ep,
                display_name=ep,
                origin_mode=origin,
                first_seen_utc=ts,
                last_seen_utc=ts,
                evidence_event_ids=ev_tuple,
            )
        )

        primary_entity: str | None = host_id
        proc_id: str | None = None
        if event.process is not None and (
            event.process.guid or event.process.pid is not None or event.process.executable_path
        ):
            proc_id, proc_conf = make_process_node_id(
                endpoint_id=ep,
                process_guid=event.process.guid,
                pid=event.process.pid,
                executable_path=event.process.executable_path,
                observed_time_utc=ts,
            )
            _add_node(
                GraphNode(
                    entity_id=proc_id,
                    node_type=GraphNodeType.PROCESS,
                    endpoint_id=ep,
                    display_name=event.process.name or event.process.executable_path or "process",
                    origin_mode=origin,
                    identity_confidence=proc_conf,
                    first_seen_utc=ts,
                    last_seen_utc=ts,
                    attributes={
                        k: v
                        for k, v in {
                            "pid": event.process.pid,
                            "guid": event.process.guid,
                            "name": event.process.name,
                            "executable_path": event.process.executable_path,
                            "sha256": event.process.sha256,
                        }.items()
                        if v is not None
                    },
                    evidence_event_ids=ev_tuple,
                )
            )
            _add_edge(EdgeType.OBSERVED_ON, proc_id, host_id)
            primary_entity = proc_id

        if event.user is not None and event.user.name:
            user_key = f"{(event.user.domain or '').lower()}\\{event.user.name.lower()}"
            user_id = _add_node(
                GraphNode(
                    entity_id=make_graph_node_id(GraphNodeType.USER, ep, user_key),
                    node_type=GraphNodeType.USER,
                    endpoint_id=ep,
                    display_name=f"{event.user.domain}\\{event.user.name}"
                    if event.user.domain
                    else event.user.name,
                    origin_mode=origin,
                    first_seen_utc=ts,
                    last_seen_utc=ts,
                    evidence_event_ids=ev_tuple,
                )
            )
            if proc_id is not None:
                _add_edge(EdgeType.AUTHENTICATED_AS, proc_id, user_id)

        # Parent -> SPAWNED -> Child (only when parent identity exists)
        if (
            event.parent_process is not None
            and proc_id is not None
            and (
                event.parent_process.guid
                or event.parent_process.pid is not None
                or event.parent_process.executable_path
            )
        ):
            parent_id, parent_conf = make_process_node_id(
                endpoint_id=ep,
                process_guid=event.parent_process.guid,
                pid=event.parent_process.pid,
                executable_path=event.parent_process.executable_path,
                observed_time_utc=ts,
            )
            _add_node(
                GraphNode(
                    entity_id=parent_id,
                    node_type=GraphNodeType.PROCESS,
                    endpoint_id=ep,
                    display_name=event.parent_process.name
                    or event.parent_process.executable_path
                    or "parent_process",
                    origin_mode=origin,
                    identity_confidence=parent_conf,
                    first_seen_utc=ts,
                    last_seen_utc=ts,
                    attributes={
                        k: v
                        for k, v in {
                            "pid": event.parent_process.pid,
                            "guid": event.parent_process.guid,
                            "name": event.parent_process.name,
                            "executable_path": event.parent_process.executable_path,
                        }.items()
                        if v is not None
                    },
                    evidence_event_ids=ev_tuple,
                )
            )
            _add_edge(EdgeType.SPAWNED, parent_id, proc_id)

        # M5: DeceptionAsset node & strictly evidence-supported relationships.
        if event.class_uid == EventClassUid.DECEPTION_ACTIVITY and event.deception is not None:
            dec = event.deception
            dec_id = _add_node(
                GraphNode(
                    entity_id=make_graph_node_id(GraphNodeType.DECEPTION_ASSET, ep, dec.asset_id),
                    node_type=GraphNodeType.DECEPTION_ASSET,
                    endpoint_id=ep,
                    display_name=dec.asset_id,
                    origin_mode=origin,
                    identity_confidence="managed_canary",
                    first_seen_utc=ts,
                    last_seen_utc=ts,
                    attributes={
                        "deception_asset_id": dec.asset_id,
                        "asset_type": dec.asset_type,
                        "managed_path": dec.managed_path,
                        "lifecycle_state": dec.lifecycle_state,
                        "synthetic": True,
                        "suppressed": dec.suppressed,
                        "actor_attribution_status": dec.actor_attribution_status,
                    },
                    evidence_event_ids=ev_tuple,
                )
            )
            _add_edge(EdgeType.HAS_DECEPTION_ASSET, host_id, dec_id)
            if proc_id is not None:
                edge_type = (
                    EdgeType.ACCESSED
                    if dec.activity_name == "ASSET_ACCESSED"
                    else EdgeType.MODIFIED
                )
                _add_edge(edge_type, proc_id, dec_id)
            else:
                # Honest attribution: no process context -> link canary directly to host.
                _add_edge(EdgeType.OBSERVED_ON, dec_id, host_id)
                primary_entity = dec_id
            return GraphBuildResult(
                node_ids=tuple(dict.fromkeys(created_nodes)),
                edge_ids=tuple(dict.fromkeys(created_edges)),
                primary_entity_id=primary_entity,
            )

        # File activity (never fabricate process->file edge if process attribution is absent!)
        if event.file is not None and event.file.path:
            file_id = _add_node(
                GraphNode(
                    entity_id=make_graph_node_id(
                        GraphNodeType.FILE, ep, event.file.path.strip().lower()
                    ),
                    node_type=GraphNodeType.FILE,
                    endpoint_id=ep,
                    display_name=event.file.name or event.file.path,
                    origin_mode=origin,
                    first_seen_utc=ts,
                    last_seen_utc=ts,
                    attributes={"path": event.file.path},
                    evidence_event_ids=ev_tuple,
                )
            )
            if proc_id is not None:
                edge_type = EdgeType.CREATED if event.activity_id == 1 else EdgeType.MODIFIED
                _add_edge(edge_type, proc_id, file_id)
            else:
                _add_edge(EdgeType.OBSERVED_ON, file_id, host_id)
                primary_entity = file_id

        # Network / DNS activity
        if event.network is not None:
            if event.class_uid == EventClassUid.DNS_ACTIVITY and event.network.dst_hostname:
                dom = event.network.dst_hostname.strip().lower()
                net_id = _add_node(
                    GraphNode(
                        entity_id=make_graph_node_id(
                            GraphNodeType.NETWORK_TARGET, ep, f"dns:{dom}"
                        ),
                        node_type=GraphNodeType.NETWORK_TARGET,
                        endpoint_id=ep,
                        display_name=dom,
                        origin_mode=origin,
                        first_seen_utc=ts,
                        last_seen_utc=ts,
                        attributes={"hostname": dom},
                        evidence_event_ids=ev_tuple,
                    )
                )
                if proc_id is not None:
                    _add_edge(EdgeType.RESOLVED, proc_id, net_id)
                else:
                    _add_edge(EdgeType.OBSERVED_ON, net_id, host_id)
                    primary_entity = net_id
            elif event.network.dst_ip or event.network.dst_hostname:
                dst = (event.network.dst_ip or event.network.dst_hostname or "").strip().lower()
                port = event.network.dst_port or 0
                net_id = _add_node(
                    GraphNode(
                        entity_id=make_graph_node_id(
                            GraphNodeType.NETWORK_TARGET, ep, f"net:{dst}:{port}"
                        ),
                        node_type=GraphNodeType.NETWORK_TARGET,
                        endpoint_id=ep,
                        display_name=f"{dst}:{port}" if port else dst,
                        origin_mode=origin,
                        first_seen_utc=ts,
                        last_seen_utc=ts,
                        attributes={
                            k: v
                            for k, v in {
                                "dst_ip": event.network.dst_ip,
                                "dst_port": event.network.dst_port,
                                "dst_hostname": event.network.dst_hostname,
                                "protocol": event.network.protocol,
                            }.items()
                            if v is not None
                        },
                        evidence_event_ids=ev_tuple,
                    )
                )
                if proc_id is not None:
                    _add_edge(EdgeType.CONNECTED_TO, proc_id, net_id)
                else:
                    _add_edge(EdgeType.OBSERVED_ON, net_id, host_id)
                    primary_entity = net_id

        # Registry activity
        if event.registry is not None and event.registry.key_path:
            key_norm = event.registry.key_path.strip().lower()
            reg_id = _add_node(
                GraphNode(
                    entity_id=make_graph_node_id(GraphNodeType.REGISTRY_OBJECT, ep, key_norm),
                    node_type=GraphNodeType.REGISTRY_OBJECT,
                    endpoint_id=ep,
                    display_name=event.registry.key_path,
                    origin_mode=origin,
                    first_seen_utc=ts,
                    last_seen_utc=ts,
                    attributes={"key_path": event.registry.key_path},
                    evidence_event_ids=ev_tuple,
                )
            )
            if proc_id is not None:
                _add_edge(EdgeType.MODIFIED, proc_id, reg_id)
            else:
                _add_edge(EdgeType.OBSERVED_ON, reg_id, host_id)
                primary_entity = reg_id

        return GraphBuildResult(
            node_ids=tuple(dict.fromkeys(created_nodes)),
            edge_ids=tuple(dict.fromkeys(created_edges)),
            primary_entity_id=primary_entity,
        )

    def attach_finding(self, finding: Finding, *, target_entity_id: str) -> str:
        """Attach an atomic Finding node linked via inferred GENERATED_FINDING edge."""
        node_id = make_graph_node_id(GraphNodeType.FINDING, finding.endpoint_id, finding.finding_id)
        self._store.upsert_node(
            GraphNode(
                entity_id=node_id,
                node_type=GraphNodeType.FINDING,
                endpoint_id=finding.endpoint_id,
                display_name=finding.rule_id,
                origin_mode=finding.origin_mode,
                first_seen_utc=finding.event_time_utc,
                last_seen_utc=finding.detected_at_utc,
                attributes={
                    "finding_id": finding.finding_id,
                    "rule_id": finding.rule_id,
                    "severity": finding.severity.value,
                },
                evidence_event_ids=(finding.event_id,),
            )
        )
        edge = GraphEdge(
            edge_id=make_stable_edge_id(
                EdgeType.GENERATED_FINDING, target_entity_id, node_id, finding.origin_mode
            ),
            edge_type=EdgeType.GENERATED_FINDING,
            src_id=target_entity_id,
            dst_id=node_id,
            endpoint_id=finding.endpoint_id,
            origin_mode=finding.origin_mode,
            classification=EdgeClassification.INFERRED,
            first_seen_utc=finding.event_time_utc,
            last_seen_utc=finding.detected_at_utc,
            evidence_event_ids=(finding.event_id,),
            provenance=finding.provenance,
        )
        self._store.upsert_edge(edge)
        return node_id
