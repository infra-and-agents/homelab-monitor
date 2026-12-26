#!/usr/bin/env python3
"""Seeded-bug round: each case puts one small bug into a copy of monitor.py; test_replay.py must FAIL on every copy.
It tests the tests: a bug that slips through means the replay has a blind spot.  Run: python3 tests/test_seeded_bugs.py"""
import os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = open(os.path.join(os.path.dirname(HERE), "agent", "monitor.py")).read()
CASES = [
    ("baseline raises events", "    if not prev:\n        for (host, kind, key), value in state.items():", "    if False:\n        for (host, kind, key), value in state.items():"),
    ("a change is stored but no event written", 'events.append((host, kind, key, "changed", old, value))', "pass"),
    ("unreadable capacity counts as gone", "            if (HOST, \"capacity\", name) in last:", "            if False:"),
    ("the severity floor never applies", 'return ("URGENT", "pool is DEGRADED and no resilver is running")', "return None"),
    ("a running resilver no longer lifts the floor", "            if resilver_running(db, host, key):\n                return None ", "            if False:\n                return None "),
    ("the 12-hour window is gone", "DEDUPE_HOURS = 12 ", "DEDUPE_HOURS = 0 "),
    ("the window never ends", "DEDUPE_HOURS = 12 ", "DEDUPE_HOURS = 1200 "),
    ("the push floor is one step too low", 'NOTIFY_MIN = "URGENT"', 'NOTIFY_MIN = "WARNING"'),
    ("the model's advice stands in a disk emergency", "                act_t, tag = fa[0], FIXED_ACTION_TAG[fa[0]]\n", "                pass\n"),
    ("RAIDZ2 counted as able to lose three", '"RAIDZ2": 2', '"RAIDZ2": 3'),
    ("a member out counts as in service", 'return (st not in ("ONLINE", "DEGRADED"))', 'return (st not in ("ONLINE", "DEGRADED", "FAULTED"))'),
    ("a second member leaving is not pushed", '        return ("URGENT", mean, action, tag)\n', '        return ("WARNING", mean, action, tag)\n'),
    ("a pool that is down is only URGENT", 'return ("CRITICAL", "Pool %s is %s', 'return ("URGENT", "Pool %s is %s'),
    ("a silent NVMe drive is skipped", '            out[("nvme", ser)] = "unreadable"\n', ""),
    ("critical NVMe warnings are not urgent", "return bool(d.get(\"crit\", 0) & ~2)", "return bool(d.get(\"crit\", 0) & 2)"),
    ("on battery again pushes again", 'if op and (op[1] or "").startswith(("#onbatt@", "#battery@")):', "if False:"),
    ("the all-clear does not wait", "NUT_CLEAR_MIN = 5 ", "NUT_CLEAR_MIN = 0 "),
    ("the all-clear is not remembered", '"INFO", "#clear@" + op[0]))', '"INFO", "clear"))'),
    ("a silent UPS is never pushed", "UPS_SILENT_MIN = 14 ", "UPS_SILENT_MIN = 14000 "),
    ("a missed poll drops the last readings", "                if h == name and key != \"reachable\":\n                    out[(h, kind, key)] = v\n", "                pass\n"),
    ("Critical hardware is a WARNING", 'sev = "URGENT" if crit else "WARNING"', 'sev = "WARNING"'),
    ("a server that is off is trusted", 'if power == "On" and post == "FinishedPost":', "if True:"),
    ("a login file open to others is accepted", 'if info.st_uid != ILO_CREDS_UID or info.st_mode & 0o077:\n        return None', "if False:\n        return None"),
    ("a refused login is tried every run", "ILO_REFUSED_RETRY_S = 3600 ", "ILO_REFUSED_RETRY_S = 0 "),
    ("the second look can lower a rating", "sev = second[0] if SEV_RANK.get(second[0], -1) > SEV_RANK.get(first[0], -1) else first[0]", "sev = second[0]"),
    ("a dead model server is asked for every event", "            if fails >= 2:\n", "            if fails >= 200:\n"),
    ("events are dropped when the model fails", "            else:       # it stays queued", "            elif cur.execute(\"UPDATE events SET analyzed=1 WHERE id=?\", (eid,)):       # it stays queued"),
    ("the summary cuts its list silently", "        if rest: ", "        if False: "),
]
caught = 0
for name, old, new in CASES:
    n = SRC.count(old)
    if n != 1:
        print("SETUP   %-50s anchor found %d times" % (name, n))
        continue
    fd, path = tempfile.mkstemp(suffix=".py", prefix="seeded-")
    with os.fdopen(fd, "w") as fh:
        fh.write(SRC.replace(old, new))
    try:
        r = subprocess.run([sys.executable, os.path.join(HERE, "test_replay.py")], capture_output=True, text=True, timeout=300,
                           env=dict(os.environ, SCRIPT_UNDER_TEST=path, PYTHONDONTWRITEBYTECODE="1"))
    finally:
        os.remove(path)
    fails = [l[5:].split(" ", 1)[0] for l in r.stdout.splitlines() if l.startswith("FAIL")]
    ok = r.returncode != 0 and bool(fails)
    caught += ok
    print("%s %-50s %s" % ("CAUGHT " if ok else "SLIPPED", name, "by " + ", ".join(fails[:6]) if fails else ""))
print("seeded bugs: %d/%d caught" % (caught, len(CASES)))
sys.exit(0 if caught == len(CASES) else 1)
