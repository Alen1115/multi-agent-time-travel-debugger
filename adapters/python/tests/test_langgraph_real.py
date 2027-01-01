"""Real LangGraph integration test (written by Muse).

Runs an actual two-node LangGraph StateGraph with the MATD
callback handler attached, then checks the JSONL events. Skipped
automatically when langgraph is not installed, so the adapter
itself keeps zero dependencies:

    pip install langgraph langchain-core
    python -m unittest adapters.python.tests.test_langgraph_real
"""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(
    0, os.path.join(os.path.dirname(__file__), "..")
)

try:
    from langchain_core.runnables import RunnableLambda
    from langgraph.graph import END, START, StateGraph
    from typing import TypedDict

    HAS_LANGGRAPH = True
except ImportError:
    HAS_LANGGRAPH = False

from matd_adapter import LangGraphCallbackHandler, Tracer


@unittest.skipUnless(HAS_LANGGRAPH, "langgraph not installed")
class RealLangGraphTest(unittest.TestCase):
    def test_two_node_graph_records_events(self):
        class State(TypedDict):
            plan: str
            code: str

        def planner(state):
            return {"plan": "write hello"}

        def coder(state):
            return {"code": "print('hello')  # " + state["plan"]}

        graph = StateGraph(State)
        graph.add_node("planner", RunnableLambda(planner))
        graph.add_node("coder", RunnableLambda(coder))
        graph.add_edge(START, "planner")
        graph.add_edge("planner", "coder")
        graph.add_edge("coder", END)
        app = graph.compile()

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "events.jsonl")
            tracer = Tracer(path)
            handler = LangGraphCallbackHandler(tracer, "LangGraph AI")
            result = app.invoke(
                {"plan": "", "code": ""},
                config={"callbacks": [handler]},
            )
            self.assertEqual(result["plan"], "write hello")
            self.assertIn("print('hello')", result["code"])

            with open(path, encoding="utf-8") as handle:
                events = [json.loads(line) for line in handle if line.strip()]

        self.assertTrue(events, "no MATD events recorded")
        kinds = [e["kind"] for e in events]
        self.assertIn("graph:node:start", kinds)
        # State checkpoints carry the real graph state.
        snapshots = [
            e["payload"].get("snapshot", {})
            for e in events
            if e["kind"] == "state:checkpoint"
        ]
        self.assertTrue(
            any(s.get("plan") == "write hello" for s in snapshots),
            f"planner state not recorded: {snapshots}",
        )
        # Parents only reference earlier events (import-events rule).
        for index, event in enumerate(events):
            for parent in event["parents"]:
                self.assertLess(parent, index)


if __name__ == "__main__":
    unittest.main()
