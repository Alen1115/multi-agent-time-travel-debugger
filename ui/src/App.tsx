import { useEffect, useMemo, useState } from "react";
import {
  Background,
  Controls,
  Handle,
  Panel,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import type { MatdEvent, MatdSession } from "./types";
import { sampleSession } from "./sample";

const LANE_COLORS = ["#e8e8e8", "#9ecbff", "#ffd479", "#a7f3c9", "#f5b8e6", "#ffb59e"];

function kindTone(kind: string): string {
  if (kind.includes("breakpoint")) return "#ff6b6b";
  if (kind.includes("replay")) return "#a7f3c9";
  if (kind.includes("record")) return "#ffd479";
  if (kind.includes("write")) return "#9ecbff";
  return "#cfcfcf";
}

function EventNode({ data, selected }: NodeProps) {
  const folded = Number((data as { folded?: number }).folded ?? 0);
  const event = data.event as MatdEvent;
  const color = data.color as string;
  return (
    <div
      className="event-node"
      style={{
        borderColor: selected ? "#ffffff" : "rgba(255,255,255,0.18)",
        boxShadow: selected ? "0 0 0 1px #fff, 0 18px 50px rgba(0,0,0,.55)" : undefined,
      }}
    >
      <Handle type="target" position={Position.Left} className="handle" />
      <div className="event-top">
        <span className="agent-dot" style={{ background: color }} />
        <span className="agent-name">{event.agent}</span>
        <span className="event-id">#{event.id}</span>
      </div>
      <div className="event-kind" style={{ color: kindTone(event.kind) }}>
        {event.kind}
      </div>
      <div className="event-preview">{payloadPreview(event.payload)}</div>
      <div className="event-clock">
        {Object.entries(event.clock)
          .map(([agent, tick]) => `${agent}:${tick}`)
          .join("  ")}
      </div>
      <Handle type="source" position={Position.Right} className="handle" />
    </div>
  );
}

const nodeTypes = { event: EventNode };

function payloadPreview(payload: unknown): string {
  if (!payload || typeof payload !== "object") return "";
  const entries = Object.entries(payload as Record<string, unknown>)
    .slice(0, 2)
    .map(([key, value]) => {
      const text = typeof value === "string" ? value : JSON.stringify(value);
      return `${key}: ${text.length > 26 ? `${text.slice(0, 26)}…` : text}`;
    });
  return entries.join(" · ");
}

/** A megabyte payload must not freeze the detail panel. */
function truncate(text: string, limit = 20000): string {
  return text.length > limit
    ? `${text.slice(0, limit)}\n… truncated (${text.length} chars total)`
    : text;
}

export default function App() {
  const [session, setSession] = useState<MatdSession>(sampleSession);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [folded, setFolded] = useState(true);

  useEffect(() => {
    const controller = new AbortController();
    fetch("/api/session", { signal: controller.signal })
      .then((res) => (res.ok ? res.json() : Promise.reject()))
      .then((data: MatdSession) => {
        // A malformed session payload must not white-screen the UI.
        if (Array.isArray(data?.events) && Array.isArray(data?.recordings)) {
          setSession(data);
        }
      })
      .catch(() => {
        /* standalone preview: keep the built-in sample */
      });
    return () => controller.abort();
  }, []);

  const agents = useMemo(
    () => [...new Set(session.events.map((e) => e.agent))],
    [session],
  );
  const agentIndex = useMemo(
    () => new Map(agents.map((agent, i) => [agent, i])),
    [agents],
  );
  const agentColor = (agent: string) =>
    LANE_COLORS[(agentIndex.get(agent) ?? 0) % LANE_COLORS.length];

  const ancestorIds = useMemo(() => {
    if (selectedId === null) return new Set<number>();
    const byId = new Map(session.events.map((e) => [e.id, e]));
    const seen = new Set<number>();
    const stack = [...(byId.get(selectedId)?.parents ?? [])];
    while (stack.length) {
      const id = stack.pop()!;
      if (seen.has(id)) continue;
      seen.add(id);
      stack.push(...(byId.get(id)?.parents ?? []));
    }
    return seen;
  }, [selectedId, session]);

  // Swimlane smart folding: runs of 3+ normal same-agent steps
  // collapse into one node; errors, breakpoints and token
  // spikes always stay expanded and highlighted.
  const { visibleEvents, foldedCount } = useMemo(() => {
    const tokens = session.events.map((e) => {
      const payload = e.payload as Record<string, unknown>;
      return Number(payload?.tokens ?? payload?.total_tokens ?? 0);
    });
    const sorted = [...tokens].sort((a, b) => a - b);
    const median = sorted[Math.floor(sorted.length / 2)] ?? 0;
    const isAnomaly = (e: (typeof session.events)[number], i: number) =>
      e.kind.includes("breakpoint") ||
      e.kind.includes("error") ||
      e.kind.includes("shield") ||
      (median > 0 && tokens[i] > median * 4);
    if (!folded) return { visibleEvents: session.events, foldedCount: new Map() };
    const visible: typeof session.events = [];
    const counts = new Map<number, number>();
    let i = 0;
    while (i < session.events.length) {
      const event = session.events[i];
      if (isAnomaly(event, i)) {
        visible.push(event);
        i += 1;
        continue;
      }
      let j = i + 1;
      while (
        j < session.events.length &&
        session.events[j].agent === event.agent &&
        session.events[j].kind === event.kind &&
        !isAnomaly(session.events[j], j)
      ) {
        j += 1;
      }
      visible.push(event);
      if (j - i >= 3) counts.set(event.id, j - i - 1);
      else visible.push(...session.events.slice(i + 1, j));
      i = j;
    }
    return { visibleEvents: visible, foldedCount: counts };
  }, [session, folded]);

  const { nodes, edges } = useMemo(() => {
    const order = new Map(visibleEvents.map((e, i) => [e.id, i]));
    const visibleIds = new Set(visibleEvents.map((e) => e.id));
    const nodes: Node[] = visibleEvents.map((event) => ({
      id: String(event.id),
      type: "event",
      position: {
        x: (order.get(event.id) ?? 0) * 240,
        y: (agentIndex.get(event.agent) ?? 0) * 150,
      },
      data: {
        event,
        color: agentColor(event.agent),
        folded: foldedCount.get(event.id) ?? 0,
      },
      selected: event.id === selectedId,
      style:
        selectedId === null || event.id === selectedId || ancestorIds.has(event.id)
          ? undefined
          : { opacity: 0.32 },
    }));
    const edges: Edge[] = visibleEvents.flatMap((event) =>
      event.parents.filter((parent) => visibleIds.has(parent)).map((parent) => ({
        id: `${parent}->${event.id}`,
        source: String(parent),
        target: String(event.id),
        animated: event.kind.includes("replay"),
        markerEnd: { type: "arrowclosed" as const, width: 16, height: 16, color: "rgba(255,255,255,0.55)" },
        style: {
          stroke: event.kind.includes("breakpoint")
            ? "rgba(255,107,107,0.85)"
            : selectedId !== null &&
                (event.id === selectedId || ancestorIds.has(event.id)) &&
                ancestorIds.has(parent)
              ? "rgba(167,243,201,0.9)"
              : "rgba(255,255,255,0.35)",
          strokeWidth: 1.8,
        },
      })),
    );
    return { nodes, edges };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session, visibleEvents, foldedCount, agentIndex, selectedId, ancestorIds]);

  const selected = session.events.find((e) => e.id === selectedId) ?? null;
  const ancestors = ancestorIds;

  const isDemo = session.source.includes("sample");
  const [copied, setCopied] = useState("");
  const copyInstall = (label: string, command: string) => {
    navigator.clipboard?.writeText(command).catch(() => {});
    setCopied(label);
    setTimeout(() => setCopied(""), 1600);
  };

  return (
    <div className={isDemo ? "shell demo" : "shell"}>
      {isDemo && (
        <section className="hero">
          <div className="hero-kicker">MULTI-AGENT TIME-TRAVEL DEBUGGER</div>
          <h1>
            Rewind your agents.
            <br />
            <span>Never charge twice.</span>
          </h1>
          <p>
            MATD intercepts every external interaction of your multi-agent
            system — charges, messages, tool calls — records it on a causal
            timeline, and replays it from tape. Fork any moment, change the
            prompt, and dangerous effects answer from the recording instead
            of happening again in the real world.
          </p>
          <div className="hero-install">
            <a
              className="hero-download"
              href="https://github.com/Alen1115/multi-agent-time-travel-debugger/releases/latest/download/matd-windows-x86_64.exe"
            >
              Download for Windows
            </a>
            <a
              className="hero-download secondary"
              href="https://github.com/Alen1115/multi-agent-time-travel-debugger/releases/latest/download/matd-macos-arm64"
            >
              Download for macOS
            </a>
            <a
              className="hero-download secondary"
              href="https://github.com/Alen1115/multi-agent-time-travel-debugger/releases/latest/download/matd-linux-x86_64"
            >
              Download for Linux
            </a>
          </div>
          <div className="hero-install">
            <button
              onClick={() =>
                copyInstall(
                  "windows",
                  "irm https://raw.githubusercontent.com/Alen1115/multi-agent-time-travel-debugger/main/install.ps1 | iex",
                )
              }
            >
              {copied === "windows" ? "Copied" : "Install on Windows — copy one line"}
            </button>
            <button
              onClick={() =>
                copyInstall(
                  "unix",
                  "curl -fsSL https://raw.githubusercontent.com/Alen1115/multi-agent-time-travel-debugger/main/install.sh | sh",
                )
              }
            >
              {copied === "unix" ? "Copied" : "Install on macOS / Linux — copy one line"}
            </button>
          </div>
          <div className="hero-cards">
            <div>
              <strong>Causal, not chronological</strong>
              <span>Vector clocks order events by cause, so replay never races.</span>
            </div>
            <div>
              <strong>Side-effect firewall</strong>
              <span>Changed requests stop at a breakpoint. Nothing dangerous runs twice.</span>
            </div>
            <div>
              <strong>One portable capsule</strong>
              <span>SQLite + zstd single file, secrets redacted, tamper-evident.</span>
            </div>
          </div>
          <div className="hero-scroll">Live timeline below — click any event</div>
        </section>
      )}
      <header className="topbar">
        <div className="brand">
          <svg className="brand-mark" viewBox="0 0 48 48" aria-hidden="true">
            <path
              d="M8 24h14M22 24l12-11M22 24l12 11"
              stroke="#f2f2f2"
              strokeWidth="3.4"
              strokeLinecap="round"
              fill="none"
            />
            <circle cx="8" cy="24" r="4" fill="#f2f2f2" />
            <circle cx="22" cy="24" r="4" fill="#f2f2f2" />
            <circle cx="37" cy="11" r="4.4" fill="#a7f3c9" />
            <circle cx="37" cy="37" r="4.4" fill="#ffd479" />
          </svg>
          <div>
            <div className="title">MATD</div>
            <div className="subtitle">Multi-Agent Time-Travel Debugger</div>
          </div>
        </div>
        <div className="meta">
          <span>{session.source}</span>
          <span className="pill">{session.events.length} events</span>
          <span className="pill">{session.recordings.length} recordings</span>
          <span className="pill accent">
            coverage {Math.round(session.confidence * 100)}%
          </span>
        </div>
      </header>

      <div className="lanes">
        {agents.map((agent) => (
          <span key={agent} className="lane">
            <span className="agent-dot" style={{ background: agentColor(agent) }} />
            {agent}
          </span>
        ))}
        {session.coverage.map((c) => (
          <span key={c.channel} className="lane muted">
            {c.channel}: {c.status}
          </span>
        ))}
      </div>

      <main className="main">
        <section className="canvas">
          <ReactFlow
            key={`${session.events.length}-${folded}`}
            nodes={nodes}
            edges={edges}
            nodeTypes={nodeTypes}
            fitView
            fitViewOptions={{ padding: 0.18, maxZoom: 1.25 }}
            onInit={(instance) =>
              instance.fitView({ padding: 0.18, maxZoom: 1.25 })
            }
            onlyRenderVisibleElements
            minZoom={0.05}
            maxZoom={1.6}
            proOptions={{ hideAttribution: true }}
            onNodeClick={(_, node) => setSelectedId(Number(node.id))}
            onPaneClick={() => setSelectedId(null)}
          >
            <Background color="rgba(255,255,255,0.07)" gap={28} />
            <Controls showInteractive={false} />
            <Panel position="top-left" className="canvas-legend">
              Causal timeline · lanes are agents · arrows are parents{" "}
              <button
                className="fold-toggle"
                onClick={() => setFolded((value) => !value)}
              >
                {folded ? "Expand all" : "Smart fold"}
              </button>
            </Panel>
          </ReactFlow>
        </section>

        <aside className="panel">
          {selected ? (
            <>
              <div className="panel-kicker">
                Event #{selected.id} · {selected.agent}
              </div>
              <h2 style={{ color: kindTone(selected.kind) }}>{selected.kind}</h2>
              <div className="kv">
                <span>Parents</span>
                <strong>{selected.parents.join(", ") || "—"}</strong>
              </div>
              <div className="kv">
                <span>Ancestors (fork set)</span>
                <strong>{ancestors.size}</strong>
              </div>
              <div className="kv">
                <span>Vector clock</span>
                <strong>
                  {Object.entries(selected.clock)
                    .map(([k, v]) => `${k}:${v}`)
                    .join("  ") || "—"}
                </strong>
              </div>
              <div className="panel-label">Payload</div>
              <pre>{truncate(JSON.stringify(selected.payload, null, 2))}</pre>
              <p className="hint">
                Forking here replays exactly these {ancestors.size} ancestor
                events; dangerous effects answer from tape, never live.
              </p>
            </>
          ) : (
            <>
              <div className="panel-kicker">Timeline</div>
              <h2>{session.events.length ? "Click an event" : "No session yet"}</h2>
              {session.events.length === 0 && (
                <p className="hint">
                  Record your agents first, then open the capsule here:
                  <br />
                  <code>matd proxy --mode record --capsule session.matd --port 8080</code>
                  <br />
                  Point your agent at the proxy, run it, then:
                  <br />
                  <code>matd ui --capsule session.matd</code>
                </p>
              )}
              <p className="hint">
                Each lane is one agent. Arrows are causal parents from the
                vector-clock DAG — replay follows this partial order, not
                wall-clock time.
              </p>
              <div className="panel-label">Recorded effects</div>
              {session.recordings.slice(0, 100).map((r) => (
                <div key={r.hash} className="recording">
                  <span className="hash">{r.hash.slice(0, 12)}</span>
                  <span className="status">{r.status}</span>
                  <code>{truncate(JSON.stringify(r.body), 200)}</code>
                </div>
              ))}
            </>
          )}
        </aside>
      </main>

      <footer className="footer">Built by Muse</footer>
    </div>
  );
}
