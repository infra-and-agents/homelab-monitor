#!/usr/bin/env python3
"""Offline replay tests for the public edition: whole cycles of the agent against a made-up lab (synthetic_lab.py).
Standard library only, no network.  Run: python3 tests/test_replay.py
SCRIPT_UNDER_TEST = another copy of monitor.py (the seeded-bug round uses it)."""
import os, re, sys, traceback

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from synthetic_lab import Replay

checks = []


def check(name, cond, detail=""):
    checks.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  -> " + str(detail)[:600]))


def started(gpu=False):
    """A lab whose baseline is recorded."""
    r = Replay()
    r.lab.gpu = gpu
    r.step()
    return r


def degrade(lab, dev="sdc"):
    lab.member[dev], lab.pool_state["tank"] = "FAULTED", "DEGRADED"


def answer(sev, action="Look at the pool page."):
    return lambda prompt: "MEANING: Synthetic answer.\nSEVERITY: %s\nACTION: %s" % (sev, action)


def t_engine():
    r = started()
    check("1.1 the first run is a baseline: facts stored, no events, no push",
          r.q("SELECT count(*) FROM facts")[0][0] > 30 and not r.events() and not r.pushes, r.log)
    r.step()
    check("1.2 nothing changed: no event", not r.events(), r.events())
    r.lab.nut["rack1"]["ups.load"] = "36"
    r.step()
    check("1.3 a reading that wobbles inside its bucket is no event", not r.events(), r.events())
    r.lab.disks = dict(zip(("sdg", "sdb", "sdc", "sdd", "sde", "sdf"), r.lab.disks.values()))
    r.step()
    ev = r.events()
    check("1.4 a disk that only got a new device name: a devname change, no disk event",
          any(e[1] == "devname" for e in ev) and not any(e[1] == "disk" for e in ev), ev)
    r.lab.used["tank"] = None
    r.step()
    check("1.5 a capacity that cannot be read keeps its last figure", not any(e[1] == "capacity" for e in r.events()), r.events())
    check("1.6 every run is recorded as ok", set(r.q("SELECT ok FROM runs")) == {(1,)}, r.q("SELECT * FROM runs"))


def t_pool_degraded():
    r = started()
    degrade(r.lab)
    p = r.step()
    M = r.M
    check("2.1 a member FAULTED, no model available: exactly one push", len(p) == 1, p)
    check("2.2 ... URGENT by fixed rule, and it says so", p and p[0].startswith("!! URGENT - nas-01") and "by fixed rule" in p[0], p)
    check("2.3 the member's own record is rated, but its pool's alert covers it",
          [v[0] for v in r.verdicts("vdev")] == ["WARNING"] and "its alert covers this" in r.verdicts("vdev")[0][1], r.verdicts("vdev"))
    check("2.4 the state stays: no repeat", r.step() == [], r.pushes)
    r.lab.pool_state["tank"], r.lab.member = "ONLINE", {}
    r.step()
    degrade(r.lab)
    p = r.step()
    check("2.5 back and DEGRADED again inside 12 hours: the pool's push is held back, the member that left again is said once",
          len(p) == 1 and "Vdev raidz2-0" in p[0], p)
    r.lab.pool_state["tank"], r.lab.member = "ONLINE", {}
    r.step()
    degrade(r.lab)
    check("2.6 ... and a third time: held back completely", r.step() == [], r.pushes)
    r.lab.pool_state["tank"], r.lab.member = "ONLINE", {}
    r.step()
    degrade(r.lab)
    p = r.step(13 * 60)
    check("2.7 the same thing 13 hours later: pushed again", len(p) == 1, p)
    r.lab.member["sde"] = "FAULTED"
    p = r.step()
    check("2.8 a second member leaves a pool that is already DEGRADED: its own push", len(p) == 1 and "FAKE-HDD-05" in p[0] and "2 of its 6 members" in p[0], p)
    check("2.9 ... with the fixed text for a pool with a member out", p and M.ACTION_DEGRADED_FLAGGED[:200] in p[0], p)
    r.lab.pool_state["tank"] = "FAULTED"
    p = r.step()
    check("2.10 the pool goes down: one CRITICAL push with the fixed 'do not touch' text",
          len(p) == 1 and p[0].startswith("!!! CRITICAL") and "Do NOT pull, replace or wipe any disk" in p[0], p)


def t_fixed_text():
    r = started()
    M = r.M
    texts = list(M.FIXED_ACTION_TAG)
    check("3.1 every fixed text fits the 250 characters a push carries", all(len(t) <= 250 for t in texts), [len(t) for t in texts])
    check("3.2 every fixed text has a tag for the repeat check, and each tag is its own", len(set(M.FIXED_ACTION_TAG.values())) == len(texts))
    r.lab.smart["sdb"] = {"pending": 8}
    r.step()
    degrade(r.lab)
    p = r.step()
    check("3.3 a member out and another one failing: advice never says to pull the failing one",
          len(p) == 1 and "Do NOT pull any, even with bad SMART" in p[0], p)
    r = started()
    for d in ("sda", "sdb"):
        r.lab.smart[d] = {"realloc": 24}
    r.step()
    r.lab.gpu, r.lab.model = True, answer("WARNING", "Replace both disks now.")
    r.step()
    v = r.verdicts("smart")
    check("3.4 as many failing disks as the vdev can lose: the model's 'replace both' is replaced by 'replace ONE'",
          v and all(x[2] == M.ACTION_MARGIN_NONE for x in v), v)
    raw = r.q("SELECT raw FROM analyses")[0][0]
    check("3.5 ... and what the model had advised is kept in the record", "Replace both disks now." in raw and "[rule action:" in raw, raw)
    r = started()
    degrade(r.lab)
    r.lab.scan["tank"] = ("RESILVER", "SCANNING", 40)
    r.step()
    check("3.6 a resilver is running: no severity floor for DEGRADED", M.severity_floor(__import__("sqlite3").connect(r.M.DB), "nas-01", "pool", "tank", "changed", "ONLINE", "DEGRADED") is None)


def t_drives():
    r = started()
    r.lab.smart["sdd"] = {"crc": 3}
    p = r.step()
    v = r.verdicts("smart")
    check("4.1 only link errors rose: WARNING about the cable, no push", p == [] and v and v[0][0] == "WARNING" and "SATA link" in v[0][1], v)
    r.lab.nvme_log["nvme0n1"] = {"critical_warning": 4}
    p = r.step()
    check("4.2 an NVMe drive reports it is failing: URGENT push by rule", len(p) == 1 and "reliability degraded" in p[0], p)
    r.lab.nvme_log["nvme0n1"] = {"percentage_used": 91}
    p = r.step()
    check("4.3 worn past 90 %: WARNING, no push", p == [] and r.verdicts("nvme")[-1][0] == "WARNING", r.verdicts("nvme"))
    r.lab.nvme_log["nvme0n1"] = None
    p = r.step()
    v = r.verdicts("nvme")[-1]
    check("4.4 a drive that gives no health data is reported, not skipped", p == [] and v[0] == "WARNING" and "gives no health data" in v[1], v)
    r.lab.smart["sdd"] = {"crc": 3, "pending": 2}
    r.step()
    check("4.5 new pending sectors need the model: they wait in the queue while there is none",
          r.q("SELECT kind,analyzed FROM events ORDER BY id DESC LIMIT 1") == [("smart", 0)], r.events()[-1])


def t_ups():
    r = started()
    r.lab.nut["rack1"].update({"ups.status": "OB DISCHRG", "battery.runtime": "2350"})
    p = r.step()
    check("5.1 on battery: one URGENT push that says what it feeds and the runtime left",
          len(p) == 1 and "Rack UPS 1 is on battery" in p[0] and "core switch" in p[0] and "runtime 30 min+" in p[0], p)
    r.lab.nut["rack1"]["ups.status"] = "OL CHRG"
    p = r.step(1, "--if-ups-changed")
    check("5.2 a check inside two minutes of the last run steps aside", r.rc == 3 and p == [], (r.rc, p))
    p = r.step(2, "--if-ups-changed")
    check("5.3 the minute check sees mains power back and starts a short run; too early for the all-clear", r.rc is None and p == [], (r.rc, p))
    r.lab.nut["rack1"]["ups.status"] = "OB DISCHRG"
    check("5.4 on battery again before the all-clear: the same outage, no second push", r.step(3) == [], r.pushes)
    r.lab.nut["rack1"]["ups.status"] = "OL"
    r.step(3)
    p = r.step()
    check("5.5 normal for five minutes: one all-clear", len(p) == 1 and "back to normal" in p[0], p)
    check("5.6 ... and only one", r.step() == [], r.pushes)
    p = r.step(3, "--if-ups-changed")
    check("5.7 no UPS changed: the minute check does nothing", r.rc == 3 and p == [], (r.rc, p))
    r.lab.nut["rack2"]["ups.status"] = "OL LB"
    p = r.step()
    check("5.8 battery LOW: URGENT push", len(p) == 1 and "battery LOW" in p[0], p)
    r.lab.nut["rack2"].update({"ups.status": "OL", "ups.load": "88"})
    p = r.step()
    check("5.9 load at 88 %: URGENT push", any("carries 88% of rated capacity" in x for x in p), p)


def t_ups_silent():
    r = started()
    r.lab.card_silent = True
    p = r.step()
    check("6.1 one missed poll: one WARNING event, no push, last readings kept",
          p == [] and [e[2] for e in r.events()] == ["reachable"] and r.verdicts("ups")[0][0] == "WARNING", r.events())
    p = r.step()
    check("6.2 still silent at the next check: URGENT push", len(p) == 1 and "has not answered its status poll" in p[0], p)
    check("6.3 ... once", r.step() == [], r.pushes)
    r = started()
    r.lab.card["4.1.1"] = 3
    r.step()
    r.lab.card_silent = True
    p = r.step()
    check("6.4 silent right after it was on battery: pushed at the first missed poll", len(p) == 1 and "may have run empty" in p[0], p)


def t_hardware():
    r = started()
    s = r.lab.ilo["192.0.2.12"]
    s["parts"] = {"Memory": "Warning"}
    p = r.step()
    check("7.1 a hardware Warning: recorded, no push", p == [] and r.verdicts("hw")[-1][0] == "WARNING", r.verdicts("hw"))
    s["parts"] = {"Fans": "Critical"}
    p = r.step()
    check("7.2 a Critical part: URGENT push", len(p) == 1 and "Fans Critical" in p[0], p)
    s["parts"] = {"Fans": "Critical", "PowerSupplies": "Critical"}
    check("7.3 another Critical part inside 12 hours is another finding: pushed", len(r.step()) == 1, r.pushes)
    s["parts"] = {}
    r.step()
    s.update(power="Off", parts={"Fans": "Warning"})
    n = len(r.verdicts("hw", "health"))
    check("7.4 the server is off: its sensors are not trusted, the last health is kept", r.step() == [] and len(r.verdicts("hw", "health")) == n, r.verdicts("hw", "health"))
    check("7.5 one login for all these runs: the session is reused", [m for ip, m in r.lab.ilo_calls if ip == "192.0.2.12"].count("POST") == 1)
    r.lab.ilo_fault["192.0.2.12"] = "refused"
    r.M._ilo_sessions_save({})
    r.step()
    n = len(r.lab.ilo_calls)
    r.step()
    check("7.6 a refused login is not tried again within the hour", not [c for c in r.lab.ilo_calls[n:] if c[0] == "192.0.2.12"]
          and "refuses the agent's login" in r.verdicts("hw", "ilo")[-1][1], r.lab.ilo_calls[n:])
    r = started()
    r.lab.ilo_fault["192.0.2.12"] = "cert"
    p = r.step()
    check("7.7 a certificate that is not the pinned one: WARNING", p == [] and "not the pinned one" in r.verdicts("hw", "ilo")[-1][1], r.verdicts("hw"))
    r = started()
    r.creds(0o644)
    n = len(r.lab.ilo_calls)
    r.step()
    check("7.8 a login file others can read is refused: no request is made", len(r.lab.ilo_calls) == n and "not root-only" in r.verdicts("hw", "ilo")[-1][1], r.verdicts("hw"))


def t_model():
    r = started(gpu=True)
    r.lab.model = answer("WARNING", "Replace the failed disk.")
    r.lab.second = "MEANING: Second synthetic reading.\nSEVERITY: WARNING\nACTION: Wait."
    r.lab.smart["sdb"] = {"pending": 8}
    r.step()
    check("8.1 a SMART change the rules cannot rate goes to the model, as a card with the parity margin worked out",
          len(r.lab.model_calls) == 1 and "parity margin 1 more failure tolerated" in r.lab.model_calls[0], r.lab.model_calls)
    degrade(r.lab)
    p = r.step()
    v = r.verdicts("pool")[-1]
    check("8.2 the model calls DEGRADED a WARNING: the rule floor raises it to URGENT and it is pushed", v[0] == "URGENT" and p and p[0].startswith("!! URGENT"), (v, p))
    check("8.3 the pushed advice is the fixed text, not the model's", v[2] == r.M.ACTION_DEGRADED_FLAGGED and "Replace the failed disk" not in "".join(p), (v, p))
    check("8.4 the second model re-checks it after the push: a follow-up that cannot lower the rating",
          len(p) == 2 and p[1].startswith("(second look) rated WARNING; !! URGENT stands"), p)
    n = len(r.lab.second_calls)
    r.lab.model = answer("INFO", "none")
    r.lab.used["tank"] = 63
    p = r.step()
    check("8.5 an INFO verdict is stored: no push, no second look", p == [] and r.verdicts("capacity")[-1][0] == "INFO" and len(r.lab.second_calls) == n, p)
    r.lab.used["tank"] = 64
    r.step()
    check("8.6 the card tells the model what happened to this item before", "seen 1 time before; last assessed INFO" in r.lab.model_calls[-1], r.lab.model_calls[-1])
    r = started(gpu=True)                    # the model server does not answer
    for i, d in enumerate("abdef"):
        r.lab.smart["sd" + d] = {"pending": 2 + i}
    degrade(r.lab)
    p = r.step()
    check("8.7 the model does not answer: two calls, then no more in this run", len(r.lab.model_calls) == 2, len(r.lab.model_calls))
    check("8.8 ... what the rules can rate is still pushed", len(p) == 1 and "did not answer" in p[0], p)
    check("8.9 ... the rest waits, nothing is dropped", r.q("SELECT count(*) FROM events WHERE kind='smart' AND analyzed=0") == [(5,)])
    r.lab.model = answer("WARNING")
    r.step()
    check("8.10 ... and is rated once the model is back", r.q("SELECT count(*) FROM events WHERE analyzed=0") == [(0,)])


def t_daily():
    r = started()
    out = r.cli("--heartbeat")
    check("9.1 a quiet day: no 'Needs attention', every pool and UPS listed", "Needs attention" not in out and all(x in out for x in ("tank", "fast", "rack 1", "rack 2", "rack 3")), out)
    degrade(r.lab)
    r.lab.nut["rack2"]["ups.status"] = "OL RB"
    r.step()
    out = r.cli("--heartbeat")
    check("9.2 a bad day: the pool and the UPS battery are named", "! nas-01: pool tank is DEGRADED" in out and "! rack 2: battery REPLACE" in out, out)
    r.lab.alerts = [{"klass": "Example%d" % i, "key": "k", "level": "WARNING", "formatted": "Synthetic alert number %d with a text that is much longer than one line" % i} for i in range(9)]
    r.step()
    out = r.cli("--heartbeat")
    lines = [l for l in out.splitlines() if l.startswith("! ")]
    check("9.3 more than eight lines: cut, but the summary says how many more and from where", len(lines) == 9 and lines[-1].startswith("! +3 more: nas-01"), lines)
    check("9.4 every line fits a phone", all(len(l) <= 62 for l in lines), lines)
    eid = r.q("SELECT id FROM events WHERE kind='pool' AND key='tank'")[0][0]
    r.cli("--outcome", str(eid), "Synthetic note: bay cable reseated.")
    check("9.5 what the operator writes down is shown in the item's history", "outcome: Synthetic note" in r.cli("--history", "tank"), r.log)


def t_report_only():
    path = os.environ.get("SCRIPT_UNDER_TEST", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "agent", "monitor.py"))
    src = open(path).read()
    calls = set(re.findall(r'\bmid\("([\w.]+)"', src))
    check("10.1 the storage API calls in the code are four queries, nothing else", calls == {"alert.list", "pool.query", "disk.query", "boot.get_disks"}, calls)
    cmds = set(re.findall(r'\bsh\("(\w+ ?-?\w*)', src)) | set(re.findall(r'subprocess\.run\(\["(\w+)"', src))
    check("10.2 the shell commands spelled out in the code are zpool list and smartctl reads", cmds <= {"zpool list", "smartctl -n", "smartctl -l", "smartctl"}, cmds)


for t in (t_engine, t_pool_degraded, t_fixed_text, t_drives, t_ups, t_ups_silent, t_hardware, t_model, t_daily, t_report_only):
    try:
        t()
    except Exception:
        check("%s ran to its end" % t.__name__, False, traceback.format_exc()[-500:])
print("replay: %d/%d passed" % (sum(checks), len(checks)))
sys.exit(0 if all(checks) else 1)
