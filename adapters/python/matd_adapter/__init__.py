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

import copy
import json
import math
import os
import threading
from typing import Any, Optional


def _safe_repr(value: Any) -> str:
    try:
        text = repr(value)
    except Exception:
        return f"<unrepresentable {type(value).__name__}>"
    return "".join(
        "\ufffd" if 0xD800 <= ord(ch) <= 0xDFFF else ch for ch in text
    )


def _json_safe(value: Any, _seen: Optional[set] = None) -> Any:
    """Convert arbitrary agent state to strict JSON values.

    Agent state routinely holds datetimes, Decimals, sets,
    bytes, message objects, NaN/Infinity floats, non-string
    dict keys, and occasionally reference cycles. Plain
    json.dumps either raises (crashing the agent being traced)
    or emits NaN/Infinity tokens that are not valid JSON and
    make `matd import-events` reject the whole file. Anything
    unrepresentable becomes its repr string instead.
    """
    if isinstance(value, str):
        # Lone surrogates cannot be written as UTF-8 and are
        # rejected by strict JSON parsers on import.
        return "".join(
            "\ufffd" if 0xD800 <= ord(ch) <= 0xDFFF else ch for ch in value
        )
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else repr(value)
    if _seen is None:
        _seen = set()
    marker = id(value)
    if marker in _seen:
        return "<circular>"
    if isinstance(value, dict):
        _seen.add(marker)
        try:
            return {
                _json_safe(key, _seen)
                if isinstance(key, str)
                else _safe_repr(key): _json_safe(item, _seen)
                for key, item in value.items()
            }
        finally:
            _seen.discard(marker)
    if isinstance(value, (list, tuple)):
        _seen.add(marker)
        try:
            return [_json_safe(item, _seen) for item in value]
        finally:
            _seen.discard(marker)
    if isinstance(value, (set, frozenset)):
        _seen.add(marker)
        try:
            return sorted((_json_safe(item, _seen) for item in value), key=_safe_repr)
        finally:
            _seen.discard(marker)
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="backslashreplace")
    # Objects with a JSON-ish shape (pydantic models, dataclass
    # wrappers, LangChain messages) often expose dict()/model_dump.
    for method in ("model_dump", "dict"):
        dump = getattr(value, method, None)
        if callable(dump):
            try:
                return _json_safe(dump(), _seen)
            except Exception:
                break
    return _safe_repr(value)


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
        # Truncate: one tracer, one session file. The file holds
        # prompts and tool inputs, so create it owner-only and
        # refuse to truncate through a planted symlink.
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        flags |= getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags, 0o600)
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
        finally:
            os.close(fd)

    def event(
        self,
        agent: str,
        kind: str,
        payload: Optional[dict[str, Any]] = None,
        parents: Optional[list[int]] = None,
    ) -> int:
        with self._lock:
            agent = str(agent)
            kind = str(kind)
            if parents is None:
                last = self._last_by_agent.get(agent)
                parents = [last] if last is not None else []
            else:
                # A parent must reference an earlier event;
                # import-events rejects the whole file otherwise.
                # Fail here, at the call site, not at import time.
                checked: list[int] = []
                for parent in parents:
                    if (
                        isinstance(parent, bool)
                        or not isinstance(parent, int)
                        or not 0 <= parent < self._count
                    ):
                        raise ValueError(
                            f"parent {parent!r} does not refer to an earlier event"
                        )
                    if parent not in checked:
                        checked.append(parent)
                parents = checked
            safe_payload = _json_safe(payload) if payload is not None else {}
            if not isinstance(safe_payload, dict):
                safe_payload = {"value": safe_payload}
            event_id = self._count
            record = {
                "agent": agent,
                "kind": kind,
                "parents": parents,
                "payload": safe_payload,
                "source": "adapter",
            }
            line = json.dumps(record, ensure_ascii=False, allow_nan=False) + "\n"
            with open(self._path, "a", encoding="utf-8") as handle:
                handle.write(line)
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
        agent = str(agent)
        if not isinstance(snapshot, dict):
            snapshot = {"value": snapshot}
        previous = self._last_state.get(agent, {})
        changed = {}
        # Mixed-type keys are legal in a Python dict; sort by
        # repr so {1: ..., "b": ...} cannot raise TypeError.
        for key in sorted(set(previous) | set(snapshot), key=repr):
            if previous.get(key) != snapshot.get(key):
                changed[key] = {
                    "from": previous.get(key),
                    "to": snapshot.get(key),
                }
        event_id = self.event(
            agent,
            "state:checkpoint",
            {"changed": changed, "snapshot": snapshot},
            parents=parents,
        )
        # Advance the remembered state only after the event is
        # written, and deep-copy it: a shallow copy shares nested
        # objects with the caller, whose later mutations would
        # silently rewrite "previous" and hide real changes.
        try:
            self._last_state[agent] = copy.deepcopy(snapshot)
        except Exception:
            self._last_state[agent] = _json_safe(snapshot)
        return event_id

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

    # Bound on tracked open runs, so a run whose end callback
    # never fires cannot leak entries forever.
    _MAX_OPEN = 10_000

    def __init__(self, tracer: Tracer, agent: str):
        self.tracer = tracer
        self.agent = agent
        self._open: dict[str, int] = {}
        self._lock = threading.Lock()

    # -- run bookkeeping ------------------------------------------
    def _start(self, kind, payload, run_id, parent_run_id=None):
        parents = None
        with self._lock:
            if parent_run_id is not None and str(parent_run_id) in self._open:
                parents = [self._open[str(parent_run_id)]]
        event_id = self.tracer.event(self.agent, kind, payload, parents=parents)
        if run_id is not None:
            with self._lock:
                if len(self._open) >= self._MAX_OPEN:
                    self._open.pop(next(iter(self._open)))
                self._open[str(run_id)] = event_id
        return event_id

    def _finish_parents(self, run_id):
        if run_id is None:
            return None
        with self._lock:
            start = self._open.pop(str(run_id), None)
        return [start] if start is not None else None

    # -- chains / graph nodes -------------------------------------
    def on_chain_start(self, serialized, inputs, *, run_id=None, parent_run_id=None, **kwargs):
        name = (serialized or {}).get("name", "chain")
        payload: dict[str, Any] = {"node": name}
        if isinstance(inputs, dict):
            payload["inputs"] = inputs
        self._start("graph:node:start", payload, run_id, parent_run_id)

    def on_chain_end(self, outputs, *, run_id=None, **kwargs):
        parents = self._finish_parents(run_id)
        if isinstance(outputs, dict):
            self.tracer.state(self.agent, outputs, parents=parents)
        else:
            self.tracer.event(
                self.agent, "graph:node:end", {"outputs": str(outputs)}, parents=parents
            )

    def on_chain_error(self, error, *, run_id=None, **kwargs):
        # An error ends the run: pop it (the old code leaked the
        # open entry and recorded the error unlinked).
        parents = self._finish_parents(run_id)
        self.tracer.event(
            self.agent, "graph:node:error", {"error": str(error)}, parents=parents
        )

    # -- tools ------------------------------------------------------
    def on_tool_start(self, serialized, input_str, *, run_id=None, parent_run_id=None, **kwargs):
        name = (serialized or {}).get("name", "tool")
        self._start(
            "tool:start",
            {"tool": name, "input": input_str},
            run_id,
            parent_run_id,
        )

    def on_tool_end(self, output, *, run_id=None, **kwargs):
        parents = self._finish_parents(run_id)
        self.tracer.event(
            self.agent, "tool:end", {"output": str(output)}, parents=parents
        )

    def on_tool_error(self, error, *, run_id=None, **kwargs):
        parents = self._finish_parents(run_id)
        self.tracer.event(
            self.agent, "tool:error", {"error": str(error)}, parents=parents
        )

    # -- LLM / chat models ------------------------------------------
    def on_llm_start(self, serialized, prompts, *, run_id=None, parent_run_id=None, **kwargs):
        if isinstance(prompts, str):
            prompts = [prompts]
        self._start(
            "llm:start", {"prompts": list(prompts)}, run_id, parent_run_id
        )

    def on_chat_model_start(
        self, serialized, messages, *, run_id=None, parent_run_id=None, **kwargs
    ):
        # Chat models report here, not on_llm_start; without this
        # method chat-model steps were invisible despite
        # ignore_chat_model = False.
        self._start(
            "llm:start", {"messages": messages}, run_id, parent_run_id
        )

    def on_llm_end(self, response, *, run_id=None, **kwargs):
        parents = self._finish_parents(run_id)
        self.tracer.event(
            self.agent, "llm:end", {"response": str(response)}, parents=parents
        )

    def on_llm_error(self, error, *, run_id=None, **kwargs):
        parents = self._finish_parents(run_id)
        self.tracer.event(
            self.agent, "llm:error", {"error": str(error)}, parents=parents
        )


def frozen_time():
    """Recorded epoch seconds under `matd run`, else real time."""
    import time

    value = os.environ.get("MATD_FROZEN_TIME")
    if value:
        try:
            parsed = int(value)
        except ValueError:
            parsed = -1
        if parsed >= 0:
            return parsed
    return int(time.time())


def rng_seed():
    """Deterministic seed under `matd run`, else None."""
    value = os.environ.get("MATD_RNG_SEED")
    if value:
        try:
            parsed = int(value)
        except ValueError:
            return None
        if parsed >= 0:
            return parsed
    return None


__all__ = ["Tracer", "LangGraphCallbackHandler", "frozen_time", "rng_seed"]
