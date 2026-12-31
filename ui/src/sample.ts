import type { MatdSession } from "./types";

// Built-in preview data so the UI renders standalone. When served by
// `matd ui --capsule <path>`, /api/session replaces this with the
// real capsule contents.
export const sampleSession: MatdSession = {
  source: "sample session (preview)",
  confidence: 0.83,
  coverage: [
    { channel: "mcp", status: "Intercepted" },
    { channel: "https", status: "Intercepted" },
    { channel: "filesystem", status: "Intercepted" },
    { channel: "subprocess", status: "Unknown" },
  ],
  recordings: [
    { hash: "27e5f31e5ab87671aa", status: 200, body: { ok: true, hits: 1 } },
    { hash: "9b1c44d02e77f015bb", status: 200, body: { charged: true } },
  ],
  events: [
    { id: 0, agent: "Planner AI", kind: "message:send", parents: [], clock: { "Planner AI": 1 }, payload: { to: "Coder AI", text: "fix the charge bug" } },
    { id: 1, agent: "Coder AI", kind: "file:write", parents: [0], clock: { "Planner AI": 1, "Coder AI": 1 }, payload: { path: "src/pay.ts", version: 2 } },
    { id: 2, agent: "Reviewer AI", kind: "file:read", parents: [1], clock: { "Planner AI": 1, "Coder AI": 1, "Reviewer AI": 1 }, payload: { path: "src/pay.ts", sawVersion: 2 } },
    { id: 3, agent: "Coder AI", kind: "mcp:record", parents: [1], clock: { "Planner AI": 1, "Coder AI": 2 }, payload: { tool: "charge_card", amount: 2000 } },
    { id: 4, agent: "Reviewer AI", kind: "https:record", parents: [2, 3], clock: { "Planner AI": 1, "Coder AI": 2, "Reviewer AI": 2 }, payload: { method: "POST", target: "https://api.example.com/charge", status: 200 } },
    { id: 5, agent: "Planner AI", kind: "message:send", parents: [4], clock: { "Planner AI": 2, "Coder AI": 2, "Reviewer AI": 2 }, payload: { to: "Coder AI", text: "now branch: try amount 1500" } },
    { id: 6, agent: "Coder AI", kind: "https:breakpoint", parents: [5], clock: { "Planner AI": 2, "Coder AI": 3, "Reviewer AI": 2 }, payload: { method: "POST", target: "https://api.example.com/charge", amount: 1500, reason: "changed dangerous request" } },
    { id: 7, agent: "Coder AI", kind: "https:replay", parents: [5], clock: { "Planner AI": 2, "Coder AI": 4, "Reviewer AI": 2 }, payload: { method: "POST", target: "https://api.example.com/charge", source: "tape" } },
  ],
};
