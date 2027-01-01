"""MATD framework adapter (Python), written by Muse.

External interception (proxy / MCP relay) cannot see an agent's
in-process memory. This adapter is how a framework reports that
state: events, state checkpoints with diffs, and tool calls are
written as JSON lines, then imported into a MATD capsule with

    matd import-events events.jsonl --capsule session.matd

The timeline UI then shows internal state next to intercepted
effects, each labeled by source. Nothing here executes tools or
replays effects — that stays with the proxy/MCP gateway, which is
the part that can actually stop a real charge from repeating.
"""

from __future__ import annotations

import json
import threading
from typing import Any, Optional


class Tracer:
    """Record multi-agent events and state checkpoints to JSONL.

    Parents are line indexes of earlier events, so causality is
    explicit: pass the event id returned by another agent's call
    when this event happened *because* of that one.
    """

    def __init__(self, path: str):
        self._path = path
        self._lock = threading.RLock()
        self._count = 0
        self._last_by_agent: dict[str, int] = {}
        self._last_state: dict[str, dict[str, Any]] = {}
        # Truncate: one tracer, one session file.
        open(path, "w", encoding="utf-8").close()

    def event(
        self,
        agent: str,
        kind: str,
        payload: Optional[dict[str, Any]] = None,
        parents: Optional[list[int]] = None,
    ) -> int:
        with self._lock:
            if parents is None:
                last = self._last_by_agent.get(agent)
                parents = [last] if last is not None else []
            event_id = self._count
            record = {
                "agent": agent,
                "kind": kind,
                "parents": parents,
                "payload": payload or {},
                "source": "adapter",
            }
            with open(self._path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
            self._count += 1
            self._last_by_agent[agent] = event_id
            return event_id

    def state(
        self,
        agent: str,
        snapshot: dict[str, Any],
        parents: Optional[list[int]] = None,
    ) -> int:
        """Checkpoint an agent's state, with a diff vs the last one."""
        # Diff computation and update must be atomic with the event
        # write, or concurrent agents can diff against stale state.
        with self._lock:
            return self._state_locked(agent, snapshot, parents)

    def _state_locked(self, agent, snapshot, parents):
        previous = self._last_state.get(agent, {})
        changed = {}
        for key in sorted(set(previous) | set(snapshot)):
            if previous.get(key) != snapshot.get(key):
                changed[key] = {
                    "from": previous.get(key),
                    "to": snapshot.get(key),
                }
        self._last_state[agent] = dict(snapshot)
        return self.event(
            agent,
            "state:checkpoint",
            {"changed": changed, "snapshot": snapshot},
            parents=parents,
        )

    def message(
        self, sender: str, receiver: str, text: str, parents: Optional[list[int]] = None
    ) -> int:
        return self.event(
            sender,
            "message:send",
            {"to": receiver, "text": text},
            parents=parents,
        )


class LangGraphCallbackHandler:
    """Duck-typed LangGraph/LangChain callback handler.

    No langchain import: pass an instance in `callbacks=[...]` and
    the framework calls these methods. Each chain/tool/LLM step
    becomes a MATD event on the agent's lane; tool inputs and
    outputs are recorded so the timeline shows what the agent saw.
    State values come from chain inputs/outputs when they are dicts.
    """

    # Attributes langchain-core's callback manager reads on every
    # handler (found by the real LangGraph test, 2027-01-01).
    raise_error = False
    run_inline = True
    ignore_llm = False
    ignore_chain = False
    ignore_agent = False
    ignore_retriever = False
    ignore_chat_model = False
    ignore_custom_event = False

    def __init__(self, tracer: Tracer, agent: str):
        self.tracer = tracer
        self.agent = agent
        self._open: dict[str, int] = {}

    # -- chains / graph nodes -------------------------------------
    def on_chain_start(self, serialized, inputs, *, run_id=None, **kwargs):
        name = (serialized or {}).get("name", "chain")
        payload: dict[str, Any] = {"node": name}
        if isinstance(inputs, dict):
            payload["inputs"] = inputs
        event_id = self.tracer.event(self.agent, "graph:node:start", payload)
        if run_id is not None:
            self._open[str(run_id)] = event_id

    def on_chain_end(self, outputs, *, run_id=None, **kwargs):
        parents = None
        if run_id is not None and str(run_id) in self._open:
            parents = [self._open.pop(str(run_id))]
        if isinstance(outputs, dict):
            self.tracer.state(self.agent, outputs, parents=parents)
        else:
            self.tracer.event(
                self.agent, "graph:node:end", {"outputs": str(outputs)}, parents=parents
            )

    def on_chain_error(self, error, *, run_id=None, **kwargs):
        self.tracer.event(self.agent, "graph:node:error", {"error": str(error)})

    # -- tools ------------------------------------------------------
    def on_tool_start(self, serialized, input_str, *, run_id=None, **kwargs):
        name = (serialized or {}).get("name", "tool")
        event_id = self.tracer.event(
            self.agent, "tool:start", {"tool": name, "input": input_str}
        )
        if run_id is not None:
            self._open[str(run_id)] = event_id

    def on_tool_end(self, output, *, run_id=None, **kwargs):
        parents = None
        if run_id is not None and str(run_id) in self._open:
            parents = [self._open.pop(str(run_id))]
        self.tracer.event(
            self.agent, "tool:end", {"output": str(output)}, parents=parents
        )

    def on_tool_error(self, error, *, run_id=None, **kwargs):
        self.tracer.event(self.agent, "tool:error", {"error": str(error)})

    # -- LLM --------------------------------------------------------
    def on_llm_start(self, serialized, prompts, *, run_id=None, **kwargs):
        event_id = self.tracer.event(
            self.agent, "llm:start", {"prompts": list(prompts)}
        )
        if run_id is not None:
            self._open[str(run_id)] = event_id

    def on_llm_end(self, response, *, run_id=None, **kwargs):
        parents = None
        if run_id is not None and str(run_id) in self._open:
            parents = [self._open.pop(str(run_id))]
        self.tracer.event(
            self.agent, "llm:end", {"response": str(response)}, parents=parents
        )


__all__ = ["Tracer", "LangGraphCallbackHandler"]


def frozen_time():
    """Recorded epoch seconds under `matd run`, else real time."""
    import os
    import time

    value = os.environ.get("MATD_FROZEN_TIME")
    return int(value) if value else int(time.time())


def rng_seed():
    """Deterministic seed under `matd run`, else None."""
    import os

    value = os.environ.get("MATD_RNG_SEED")
    return int(value) if value else None
