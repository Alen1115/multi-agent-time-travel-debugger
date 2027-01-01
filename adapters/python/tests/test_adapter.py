import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from matd_adapter import LangGraphCallbackHandler, Tracer, frozen_time, rng_seed


class AdapterTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "events.jsonl")

    def read(self):
        with open(self.path, encoding="utf-8") as handle:
            return [json.loads(line) for line in handle if line.strip()]

    def test_multi_agent_causality_and_state_diff(self):
        tracer = Tracer(self.path)
        sent = tracer.message("planner", "coder", "fix the charge bug")
        tracer.state("coder", {"amount": 2000, "status": "draft"}, parents=[sent])
        tracer.state("coder", {"amount": 1500, "status": "draft"})
        events = self.read()
        self.assertEqual(len(events), 3)
        self.assertEqual(events[1]["parents"], [0])
        self.assertEqual(events[2]["parents"], [1])
        changed = events[2]["payload"]["changed"]
        self.assertEqual(changed, {"amount": {"from": 2000, "to": 1500}})

    def test_langgraph_callback_shape(self):
        tracer = Tracer(self.path)
        handler = LangGraphCallbackHandler(tracer, "coder")
        handler.on_chain_start({"name": "pay_node"}, {"amount": 2000}, run_id="r1")
        handler.on_tool_start({"name": "charge_card"}, '{"amount": 2000}', run_id="r2")
        handler.on_tool_end("charged ok", run_id="r2")
        handler.on_chain_end({"amount": 2000, "status": "charged"}, run_id="r1")
        events = self.read()
        kinds = [e["kind"] for e in events]
        self.assertEqual(
            kinds,
            ["graph:node:start", "tool:start", "tool:end", "state:checkpoint"],
        )
        self.assertEqual(events[3]["payload"]["snapshot"]["status"], "charged")


class AdapterAuditTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "events.jsonl")

    def read_raw(self):
        with open(self.path, encoding="utf-8") as handle:
            return handle.read()

    def read(self):
        return [json.loads(line) for line in self.read_raw().splitlines() if line.strip()]

    def test_non_serializable_and_non_finite_payloads(self):
        import datetime
        from decimal import Decimal

        tracer = Tracer(self.path)
        circular = {"name": "loop"}
        circular["self"] = circular
        tracer.event(
            "coder",
            "tool:call",
            {
                "when": datetime.datetime(2027, 1, 1),
                "price": Decimal("19.99"),
                "tags": {"b", "a"},
                "blob": b"\x00\xff",
                "score": float("nan"),
                "limit": float("inf"),
                "circular": circular,
                1: "int key",
            },
        )
        raw = self.read_raw()
        # Strict JSON only: no NaN/Infinity tokens for the Rust
        # importer to choke on.
        self.assertNotIn("NaN", raw)
        self.assertNotIn("Infinity", raw)
        payload = self.read()[0]["payload"]
        self.assertEqual(payload["circular"]["self"], "<circular>")
        self.assertEqual(payload["tags"], ["a", "b"])

    def test_invalid_parents_rejected_at_call_site(self):
        tracer = Tracer(self.path)
        tracer.event("a", "step")
        for bad in ([1], [5], [-1], [True], ["0"]):
            with self.assertRaises(ValueError):
                tracer.event("a", "step", parents=bad)
        # Failed events do not consume ids.
        self.assertEqual(tracer.event("a", "step", parents=[0]), 1)

    def test_state_deepcopy_and_mixed_keys(self):
        tracer = Tracer(self.path)
        snapshot = {"items": [1], 1: "one", "b": 2}
        tracer.state("coder", snapshot)
        snapshot["items"].append(2)  # caller mutation after checkpoint
        tracer.state("coder", {"items": [1, 2], 1: "one", "b": 2})
        events = self.read()
        changed = events[1]["payload"]["changed"]
        self.assertEqual(changed, {"items": {"from": [1], "to": [1, 2]}})

    def test_handler_errors_chat_model_and_parent_linkage(self):
        tracer = Tracer(self.path)
        handler = LangGraphCallbackHandler(tracer, "coder")
        handler.on_chain_start({"name": "node"}, {}, run_id="r1")
        handler.on_chat_model_start(
            {"name": "chat"}, [[{"role": "user", "content": "hi"}]],
            run_id="r2", parent_run_id="r1",
        )
        handler.on_llm_error(RuntimeError("boom"), run_id="r2")
        handler.on_chain_error(RuntimeError("bad"), run_id="r1")
        events = self.read()
        kinds = [e["kind"] for e in events]
        self.assertEqual(
            kinds,
            ["graph:node:start", "llm:start", "llm:error", "graph:node:error"],
        )
        self.assertEqual(events[1]["parents"], [0])  # parent_run_id
        self.assertEqual(events[2]["parents"], [1])  # error links to start
        self.assertEqual(events[3]["parents"], [0])
        self.assertEqual(handler._open, {})

    def test_env_helpers_tolerate_garbage(self):
        old = {k: os.environ.get(k) for k in ("MATD_FROZEN_TIME", "MATD_RNG_SEED")}
        try:
            os.environ["MATD_FROZEN_TIME"] = "not-a-number"
            os.environ["MATD_RNG_SEED"] = "-5"
            self.assertGreater(frozen_time(), 0)
            self.assertIsNone(rng_seed())
            os.environ["MATD_FROZEN_TIME"] = "0"
            os.environ["MATD_RNG_SEED"] = "42"
            self.assertEqual(frozen_time(), 0)
            self.assertEqual(rng_seed(), 42)
        finally:
            for key, value in old.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "needs O_NOFOLLOW")
    def test_tracer_refuses_symlink_and_is_owner_only(self):
        victim = os.path.join(self.dir, "victim.txt")
        with open(victim, "w", encoding="utf-8") as handle:
            handle.write("keep me")
        os.symlink(victim, self.path)
        with self.assertRaises(OSError):
            Tracer(self.path)
        with open(victim, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "keep me")
        os.unlink(self.path)
        Tracer(self.path)
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
