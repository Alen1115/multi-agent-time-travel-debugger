import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from matd_adapter import LangGraphCallbackHandler, Tracer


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


if __name__ == "__main__":
    unittest.main()
