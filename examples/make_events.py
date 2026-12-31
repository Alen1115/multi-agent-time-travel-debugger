"""Write a sample adapter events file: python3 examples/make_events.py"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "adapters" / "python"))
from matd_adapter import Tracer

tracer = Tracer("events.jsonl")
plan = tracer.event("planner", "plan", {"goal": "ship it"})
tracer.message("planner", "coder", "start", parents=[plan])
tracer.state("coder", {"files_changed": 3, "tests": "passing"})
print("wrote events.jsonl")
