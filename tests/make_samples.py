#!/usr/bin/env python3
"""Writes samples/: the made-up lab runs from 02:00 to 08:00, a disk drops out at 03:15, and what the agent sends is saved
as it is.  No model is attached, so this also shows what the rules do on their own.  Run: python3 tests/make_samples.py"""
import os, sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from synthetic_lab import FakeDT, ROOT, Replay

r = Replay()
lab = r.lab
lab.smart["sde"] = {"pending": 8}
r.step(0)
while FakeDT.T.strftime("%H:%M") < "08:00":
    at = (FakeDT.T.hour, FakeDT.T.minute)
    if at == (3, 0):
        lab.member["sdc"], lab.pool_state["tank"] = "FAULTED", "DEGRADED"
    if at == (5, 0):
        lab.nut["rack2"]["ups.status"] = "OL RB"
    r.step()
assert len(r.pushes) == 1, r.pushes
r.cli("--heartbeat")
for name, text in (("urgent-alert.txt", r.pushes[0]), ("daily-summary.txt", r.pushes[1])):
    with open(os.path.join(ROOT, "samples", name), "w") as fh:
        fh.write(text + "\n")
    print("wrote samples/" + name)
