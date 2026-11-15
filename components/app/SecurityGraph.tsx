"use client";

import { useMemo, useRef, useState } from "react";

import {
  NODE_TYPE_LABELS,
  type GraphEdge,
  type GraphInsight,
  type GraphNode,
  type GraphNodeType,
} from "@/lib/graph";
import { cn } from "@/lib/cn";

const TYPE_COLORS: Record<GraphNodeType, string> = {
  workspace: "#c9b5ff",
  project: "#a78bfa",
  repository: "#8b9dff",
  commit: "#7dd3fc",
  file: "#5eead4",
  dependency: "#facc15",
  finding: "#fb7185",
  evidence: "#f472b6",
  remediation: "#34d399",
  patch: "#6ee7b7",
  pull_request: "#60a5fa",
  verification: "#c4b5fd",
};

const SEVERITY_RING: Record<string, string> = {
  critical: "#f87171",
  high: "#fb923c",
  medium: "#fbbf24",
  low: "#38bdf8",
  info: "#94a3b8",
};

const TYPE_ORDER: GraphNodeType[] = [
  "workspace",
  "project",
  "repository",
  "commit",
  "file",
  "dependency",
  "finding",
  "evidence",
  "remediation",
  "patch",
  "pull_request",
  "verification",
];

/**
 * Deterministic layered layout: one column per node type, rows within a column.
 * No force simulation, so the same rows always produce the same picture.
 */
function layout(nodes: GraphNode[]) {
  const positions = new Map<string, { x: number; y: number }>();
  const layers = new Map<GraphNodeType, GraphNode[]>();
  for (const node of nodes) {
    layers.set(node.type, [...(layers.get(node.type) ?? []), node]);
  }
  TYPE_ORDER.forEach((type, layerIndex) => {
    const rows = layers.get(type) ?? [];
    rows.forEach((node, rowIndex) => {
      positions.set(node.id, {
        x: 120 + layerIndex * 210,
        y: 80 + rowIndex * 74,
      });
    });
  });
  return positions;
}

export function SecurityGraph({
  nodes,
  edges,
  insights,
  projects,
  initialProjectId = "",
}: {
  nodes: GraphNode[];
  edges: GraphEdge[];
  insights: GraphInsight[];
  projects: Array<{ id: string; name: string }>;
  initialProjectId?: string;
}) {
  const [query, setQuery] = useState("");
  const [projectId, setProjectId] = useState(initialProjectId);
  const [severity, setSeverity] = useState("");
  const [types, setTypes] = useState<Set<GraphNodeType>>(new Set());
  const [selected, setSelected] = useState<string | null>(null);
  const [zoom, setZoom] = useState(1);
  const [offset, setOffset] = useState({ x: 0, y: 0 });
  const [dragging, setDragging] = useState<{ x: number; y: number; ox: number; oy: number } | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);

  const positions = useMemo(() => layout(nodes), [nodes]);

  const visible = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return nodes.filter((node) => {
      if (projectId && node.projectId !== projectId) return false;
      if (severity && node.severity !== severity) return false;
      if (types.size > 0 && !types.has(node.type)) return false;
      if (needle && !node.label.toLowerCase().includes(needle)) return false;
      return true;
    });
  }, [nodes, projectId, severity, types, query]);

  const visibleIds = useMemo(() => new Set(visible.map((node) => node.id)), [visible]);
  const visibleEdges = useMemo(
    () => edges.filter((edge) => visibleIds.has(edge.from) && visibleIds.has(edge.to)),
    [edges, visibleIds],
  );

  const neighbours = useMemo(() => {
    if (!selected) return new Set<string>();
    const ids = new Set<string>();
    for (const edge of edges) {
      if (edge.from === selected) ids.add(edge.to);
      if (edge.to === selected) ids.add(edge.from);
    }
    return ids;
  }, [edges, selected]);

  const maxY = Math.max(
    400,
    ...visible.map((node) => (positions.get(node.id)?.y ?? 0) + 120),
  );
  const maxX = Math.max(900, ...visible.map((node) => (positions.get(node.id)?.x ?? 0) + 220));

  const selectedNode = nodes.find((node) => node.id === selected) ?? null;
  const selectedEdges = selected
    ? edges.filter((edge) => edge.from === selected || edge.to === selected)
    : [];

  function toggleType(type: GraphNodeType) {
    setTypes((current) => {
      const next = new Set(current);
      if (next.has(type)) next.delete(type);
      else next.add(type);
      return next;
    });
  }

  return (
    <div className="grid gap-4 lg:grid-cols-[1fr_290px]">
      <div className="space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <input
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Search nodes…"
            aria-label="Search graph"
            className="h-9 min-w-[180px] border border-hairline bg-void px-3 font-mono text-[11.5px] text-fog outline-none placeholder:text-ash focus:border-lavender/60"
          />
          <select
            value={projectId}
            onChange={(event) => setProjectId(event.target.value)}
            aria-label="Filter by project"
            className="h-9 border border-hairline bg-void px-2 font-mono text-[11px] text-fog"
          >
            <option value="">All projects</option>
            {projects.map((project) => (
              <option key={project.id} value={project.id}>
                {project.name}
              </option>
            ))}
          </select>
          <select
            value={severity}
            onChange={(event) => setSeverity(event.target.value)}
            aria-label="Filter by severity"
            className="h-9 border border-hairline bg-void px-2 font-mono text-[11px] text-fog"
          >
            <option value="">All severities</option>
            {["critical", "high", "medium", "low", "info"].map((level) => (
              <option key={level} value={level}>
                {level}
              </option>
            ))}
          </select>
          <div className="flex items-center gap-1">
            <button
              type="button"
              onClick={() => setZoom((value) => Math.min(2.4, Number((value + 0.2).toFixed(2))))}
              className="h-9 w-9 border border-hairline font-mono text-[13px] text-muted hover:text-fog"
              aria-label="Zoom in"
            >
              +
            </button>
            <button
              type="button"
              onClick={() => setZoom((value) => Math.max(0.4, Number((value - 0.2).toFixed(2))))}
              className="h-9 w-9 border border-hairline font-mono text-[13px] text-muted hover:text-fog"
              aria-label="Zoom out"
            >
              −
            </button>
            <button
              type="button"
              onClick={() => {
                setZoom(1);
                setOffset({ x: 0, y: 0 });
              }}
              className="h-9 border border-hairline px-2 font-mono text-[9px] uppercase tracking-[0.12em] text-muted hover:text-fog"
            >
              Reset
            </button>
          </div>
        </div>

        <div className="flex flex-wrap gap-1.5">
          {TYPE_ORDER.map((type) => {
            const active = types.size === 0 || types.has(type);
            return (
              <button
                key={type}
                type="button"
                onClick={() => toggleType(type)}
                className={cn(
                  "border px-2 py-1 font-mono text-[9px] uppercase tracking-[0.1em]",
                  active ? "border-hairline text-muted" : "border-transparent text-ash/60 line-through",
                )}
              >
                <span
                  className="mr-1.5 inline-block h-2 w-2 rounded-full align-middle"
                  style={{ background: TYPE_COLORS[type] }}
                />
                {NODE_TYPE_LABELS[type]}
              </button>
            );
          })}
        </div>

        <div className="overflow-hidden border border-hairline bg-void">
          <svg
            ref={svgRef}
            viewBox={`0 0 ${maxX} ${maxY}`}
            className="h-[460px] w-full cursor-grab active:cursor-grabbing"
            role="img"
            aria-label="Security context graph"
            onWheel={(event) => {
              event.preventDefault();
              setZoom((value) =>
                Math.min(2.4, Math.max(0.4, Number((value + (event.deltaY > 0 ? -0.1 : 0.1)).toFixed(2)))),
              );
            }}
            onPointerDown={(event) => {
              if (event.target !== svgRef.current) return;
              setDragging({ x: event.clientX, y: event.clientY, ox: offset.x, oy: offset.y });
            }}
            onPointerMove={(event) => {
              if (!dragging) return;
              setOffset({
                x: dragging.ox + (event.clientX - dragging.x),
                y: dragging.oy + (event.clientY - dragging.y),
              });
            }}
            onPointerUp={() => setDragging(null)}
            onPointerLeave={() => setDragging(null)}
          >
            <g transform={`translate(${offset.x} ${offset.y}) scale(${zoom})`}>
              {visibleEdges.map((edge) => {
                const from = positions.get(edge.from);
                const to = positions.get(edge.to);
                if (!from || !to) return null;
                const highlighted = selected !== null && (edge.from === selected || edge.to === selected);
                return (
                  <line
                    key={edge.id}
                    x1={from.x}
                    y1={from.y}
                    x2={to.x}
                    y2={to.y}
                    stroke={highlighted ? "#c9b5ff" : "#2a2a3a"}
                    strokeWidth={highlighted ? 1.6 : 0.9}
                    strokeDasharray={edge.source === "inferred" ? "4 3" : undefined}
                  />
                );
              })}

              {visible.map((node) => {
                const point = positions.get(node.id);
                if (!point) return null;
                const dimmed = selected !== null && node.id !== selected && !neighbours.has(node.id);
                const isSelected = node.id === selected;
                return (
                  <g
                    key={node.id}
                    transform={`translate(${point.x} ${point.y})`}
                    opacity={dimmed ? 0.25 : 1}
                    className="cursor-pointer"
                    onClick={(event) => {
                      event.stopPropagation();
                      setSelected(isSelected ? null : node.id);
                    }}
                  >
                    <circle
                      r={isSelected ? 13 : 9}
                      fill={TYPE_COLORS[node.type]}
                      stroke={SEVERITY_RING[node.severity ?? ""] ?? "#08080d"}
                      strokeWidth={node.severity ? 3 : 1}
                    />
                    <text
                      x={15}
                      y={4}
                      className="fill-[#9b9bb0] font-mono"
                      style={{ fontSize: 9.5 }}
                    >
                      {node.label.length > 34 ? `${node.label.slice(0, 34)}…` : node.label}
                    </text>
                  </g>
                );
              })}
            </g>
          </svg>
        </div>
        <p className="font-mono text-[10px] text-ash">
          {visible.length} node(s), {visibleEdges.length} relationship(s). Scroll to zoom, drag the
          background to pan, click a node to highlight its relationships.
        </p>
      </div>

      <aside className="space-y-3">
        <section className="panel p-4">
          <h2 className="mono mb-2 text-ash">Selected node</h2>
          {!selectedNode ? (
            <p className="font-mono text-[11px] leading-relaxed text-ash">
              Pick a node. Every relationship shown comes from a stored row; dashed edges are
              inferred from stored metadata and are labelled as such.
            </p>
          ) : (
            <div className="space-y-2">
              <p className="mono-sm text-lavender">{NODE_TYPE_LABELS[selectedNode.type]}</p>
              <p className="font-mono text-[12px] text-fog">{selectedNode.label}</p>
              {selectedNode.status ? (
                <p className="font-mono text-[10px] text-ash">state · {selectedNode.status}</p>
              ) : null}
              {selectedNode.href ? (
                <a
                  href={selectedNode.href}
                  target={selectedNode.href.startsWith("http") ? "_blank" : undefined}
                  rel="noreferrer"
                  className="mono-sm inline-block text-lavender hover:underline"
                >
                  Open {selectedNode.type === "pull_request" ? "on GitHub" : "record"} →
                </a>
              ) : null}
              <ul className="mt-2 space-y-1 border-t border-hairline pt-2">
                {selectedEdges.slice(0, 8).map((edge) => {
                  const otherId = edge.from === selected ? edge.to : edge.from;
                  const other = nodes.find((node) => node.id === otherId);
                  return (
                    <li key={edge.id} className="font-mono text-[10px] text-ash">
                      <span className="text-muted">{edge.label}</span> · {other?.label ?? otherId}
                      <span className="ml-1 text-ash/70">({edge.confidence})</span>
                    </li>
                  );
                })}
              </ul>
            </div>
          )}
        </section>

        <section className="panel p-4">
          <h2 className="mono mb-2 text-ash">Graph insights</h2>
          {insights.length === 0 ? (
            <p className="font-mono text-[11px] leading-relaxed text-ash">
              No pattern is supported by the stored rows yet. Insights appear only when at least two
              rows share a file, a dependency, a fingerprint or a verification state.
            </p>
          ) : (
            <ul className="space-y-3">
              {insights.map((insight) => (
                <li key={`${insight.kind}-${insight.title}`}>
                  <button
                    type="button"
                    onClick={() => {
                      setSelected(insight.nodeIds[0] ?? null);
                      setQuery("");
                      setTypes(new Set());
                    }}
                    className="text-left font-mono text-[11px] text-lavender hover:underline"
                  >
                    {insight.title}
                  </button>
                  <p className="mt-1 font-mono text-[10px] leading-relaxed text-ash">{insight.detail}</p>
                  <p className="mt-0.5 font-mono text-[9px] uppercase tracking-[0.1em] text-ash/70">
                    evidence · {insight.evidence}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </section>
      </aside>
    </div>
  );
}
