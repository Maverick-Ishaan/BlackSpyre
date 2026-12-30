import cytoscape from "cytoscape";
import type { Core } from "cytoscape";
import { useEffect, useRef } from "react";

import type { GraphEdgeDTO, GraphNodeDTO, GraphSubgraphDTO } from "../api/client";

const NODE_SHAPE_MAP: Record<string, cytoscape.Css.NodeShape> = {
  host: "hexagon",
  process: "round-rectangle",
  file: "rectangle",
  network_target: "diamond",
  registry_object: "tag",
  user: "ellipse",
  finding: "octagon",
  deception_asset: "star",
};

function nodeColor(node: GraphNodeDTO): string {
  if (node.node_type === "finding") return "#d29922";
  if (node.node_type === "deception_asset") return "#c792ea";
  if (node.active_risk >= 85) return "#d65d5d";
  if (node.active_risk >= 65) return "#d97a41";
  if (node.active_risk >= 40) return "#d29922";
  if (node.node_type === "process") return "#4a82b5";
  if (node.node_type === "host") return "#2f9e84";
  return "#3b4a62";
}

export function AttackGraph({
  subgraph,
  selectedId,
  highlightEdgeIds,
  onSelectNode,
  onSelectEdge,
}: {
  subgraph: GraphSubgraphDTO;
  selectedId: string | null;
  highlightEdgeIds?: ReadonlySet<string>;
  onSelectNode: (node: GraphNodeDTO) => void;
  onSelectEdge: (edge: GraphEdgeDTO) => void;
}) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const cyRef = useRef<Core | null>(null);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const elements: cytoscape.ElementDefinition[] = [
      ...subgraph.nodes.map((n) => ({
        data: {
          id: n.entity_id,
          label: `${n.display_name.slice(0, 24)}${n.active_risk > 0 ? `\n[${n.active_risk.toFixed(0)}]` : ""}`,
          nodeType: n.node_type,
          color: nodeColor(n),
          shape: NODE_SHAPE_MAP[n.node_type] ?? "ellipse",
          raw: n,
        },
      })),
      ...subgraph.edges.map((e) => ({
        data: {
          id: e.edge_id,
          source: e.src_id,
          target: e.dst_id,
          label: e.edge_type,
          classification: e.classification,
          highlighted: highlightEdgeIds?.has(e.edge_id) ? "yes" : "no",
          raw: e,
        },
      })),
    ];

    const cy = cytoscape({
      container: el,
      elements,
      style: [
        {
          selector: "node",
          style: {
            label: "data(label)",
            "background-color": "data(color)",
            shape: "data(shape)" as unknown as cytoscape.Css.NodeShape,
            color: "#e6edf3",
            "font-size": 10,
            "font-family": "ui-monospace, Consolas, monospace",
            "text-valign": "bottom",
            "text-margin-y": 5,
            "text-wrap": "wrap",
            "text-max-width": "130px",
            width: 34,
            height: 34,
            "border-width": 1.5,
            "border-color": "#1d2636",
          },
        },
        {
          selector: "node:selected",
          style: {
            "border-color": "#7cb4e8",
            "border-width": 3,
          },
        },
        {
          selector: "edge",
          style: {
            label: "data(label)",
            "font-size": 8,
            "font-family": "ui-monospace, Consolas, monospace",
            color: "#9aa7b8",
            "text-background-color": "#090c11",
            "text-background-opacity": 0.85,
            "text-background-padding": "2px",
            width: 1.6,
            "line-color": "#4f627d",
            "target-arrow-color": "#4f627d",
            "target-arrow-shape": "triangle",
            "curve-style": "bezier",
          },
        },
        {
          selector: 'edge[classification = "inferred"]',
          style: {
            "line-style": "dashed",
            "line-color": "#d29922",
            "target-arrow-color": "#d29922",
          },
        },
        {
          selector: 'edge[highlighted = "yes"]',
          style: {
            width: 3,
            "line-color": "#7cb4e8",
            "target-arrow-color": "#7cb4e8",
          },
        },
      ],
      layout: {
        name: "breadthfirst",
        directed: true,
        padding: 36,
        spacingFactor: 1.25,
        animate: false,
      },
      wheelSensitivity: 0.25,
    });

    cy.on("tap", "node", (evt) => {
      const raw = evt.target.data("raw") as GraphNodeDTO | undefined;
      if (raw) onSelectNode(raw);
    });
    cy.on("tap", "edge", (evt) => {
      const raw = evt.target.data("raw") as GraphEdgeDTO | undefined;
      if (raw) onSelectEdge(raw);
    });

    if (selectedId) {
      cy.$id(selectedId).select();
    }

    cyRef.current = cy;
    return () => {
      cy.destroy();
      cyRef.current = null;
    };
  }, [subgraph, selectedId, highlightEdgeIds, onSelectNode, onSelectEdge]);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
      <div className="bs-toolbar" style={{ justifyContent: "space-between" }}>
        <div className="bs-toolbar" style={{ fontSize: 11, color: "var(--bs-text-2)" }}>
          <span>━━ OBSERVED</span>
          <span style={{ color: "#f0c665" }}>┄┄ INFERRED</span>
          <span>⬡ Host · ▭ Process · □ File · ◇ Network · ⬟ Finding</span>
        </div>
        <div className="bs-toolbar">
          <button
            type="button"
            className="bs-btn bs-btn-sm"
            aria-label="Zoom in graph"
            onClick={() => cyRef.current?.zoom(cyRef.current.zoom() * 1.25)}
          >
            +
          </button>
          <button
            type="button"
            className="bs-btn bs-btn-sm"
            aria-label="Zoom out graph"
            onClick={() => cyRef.current?.zoom(cyRef.current.zoom() * 0.8)}
          >
            −
          </button>
          <button
            type="button"
            className="bs-btn bs-btn-sm"
            aria-label="Fit graph to view"
            onClick={() => cyRef.current?.fit(undefined, 32)}
          >
            Fit
          </button>
        </div>
      </div>
      <div
        ref={containerRef}
        className="bs-graph-canvas"
        role="img"
        aria-label="Interactive causal investigation graph"
      />
    </div>
  );
}
