#!/usr/bin/env python3
"""Infrastructure state collector, differ, and analyzer for a home storage server and the machines around it.

TRIMMED PUBLIC EDITION of a private agent at version 2.38.  The engine is the private agent's own code: the collection
loop, the fact and event store, change detection, the rules, the severity floor, the fixed advice where a wrong step could cost data,
the optional local-model step, the second look, and the push with its 12-hour repeat window.  Checks that belong to one
house are cut, names and addresses are placeholders, and every device comes from a config file (config.example.json).
This edition changes no settings on the systems it watches: it reads them, asks the local model server, and sends alerts.
Comments marked v2.x name the private release that brought the line in.

Runs from cron as root on TrueNAS SCALE.  Three phases:

  collect   snapshot current state from midclt / smartctl / UPS cards and UPS servers / server management cards
  diff      compare against the last snapshot; write an event for every change
  analyze   rate new events by rule; send what no rule can rate to the local LLM, WITH the prior history for that
            same item, and store the verdict

The point of the events table is that it accumulates. When a disk is swapped,
a pool degrades, or a UPS starts dropping out, there is a dated record - and
the next time the same key misbehaves, that record goes into the prompt so the
model can reason about recurrence instead of seeing every incident as novel.

Usage:
  monitor.py                 full cycle (what cron runs)
  monitor.py --no-analyze    collect + diff only
  monitor.py --heartbeat     the daily summary
  monitor.py --report [N]    print recent events and verdicts
  monitor.py --history KEY   everything ever recorded for one item
  monitor.py --note TEXT     record a planned change (drive swap, new hardware); --until YYYY-MM-DD sets its end
  monitor.py --notes         list the active planned-change notes
  monitor.py --outcome EVENT_ID NOTE   record what an event turned out to be
  monitor.py --if-ups-changed          the minute check: a short run only when a UPS changed
"""
import argparse
import datetime
import fcntl
import json
import os
import re
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request


def _load_config():
    """Public edition: every address, name and login path comes from this file.  Without it nothing outside this machine is read."""
    try:
        with open(os.environ.get("MONITOR_CONFIG", "/opt/monitor/config.json")) as fh:
            return json.load(fh)
    except FileNotFoundError:
        return {}


CFG = _load_config()
HOST = CFG.get("host", "nas-01")
BASE = CFG.get("base", "/opt/monitor")
DB = os.path.join(BASE, "agent.db")
LLM_URL = CFG.get("llm_url", "http://127.0.0.1:8080")       # the local model server; nothing goes to a cloud model
GPU_CHECK_CMD = CFG.get("gpu_check_cmd", "")                # a command that lists the GPU ("GPU 0: ..."); "" = no model step
SECOND_MODEL = CFG.get("second_model", "local-model-large")  # second look at pushed events, thinking ON. "" = off.
SECOND_MIN = "URGENT"          # only verdicts that were pushed get a second look
SECOND_PER_RUN = 1             # the most serious one; the run lock is held meanwhile
SECOND_TIMEOUT = 150           # seconds for the answer; past this there is no follow-up
SECOND_LOAD_TIMEOUT = 90       # seconds to load it; past this no second look in this run
SECOND_RECHECK_S = 2           # the server's list of loaded models can lag the load call: look once more after this
SECOND_FOLLOWUP = True         # send the second reading to the phone even when the severity is unchanged
SECOND_OPTS = {"num_ctx": 8192, "num_predict": 3000, "temperature": 0.2, "top_k": 64, "top_p": 0.95}
MODEL_FLOOR_TIMEOUT = 120      # seconds the first model gets for an event the facts already rate (3-20 s is
                               # normal); past this the rule's own verdict goes out and the model rests this run
UPS_SILENT_MIN = 14            # a UPS that misses a status poll is noted; silent for this long (= still silent at the next
                               # 15-minute check) it is pushed. One missed poll is usually the UPS's own network card.
MODEL = CFG.get("model", "local-model")   # reads the fact card; its system prompt defines the fields
SHORT_GAP_S = 120              # --if-ups-changed: a flapping UPS must not turn the agent into a loop

# Which EVENTS on each kind of fact earn a verdict. The model is a scarce
# resource (3-20s per call) and most changes are noise, but the decision has to
# be per event type, not per kind.
#
# The distinction that matters: an item VANISHING is almost always worth an
# alert even when its value changes are pure noise.
#
# Conversely a CLEARED alert is good news (the condition resolved) and the
# underlying pool/disk event gets analyzed anyway, so it is not worth a call.

POLICY = {
    #  kind         events that get an LLM verdict
    "alert":     {"appeared", "changed"},
    "pool":      {"appeared", "changed", "cleared"},
    "disk":      {"appeared", "changed", "cleared"},   # serial = hardware swap
    "smart":     {"appeared", "changed"},
    "capacity":  {"changed", "cleared"},
    "scan":      {"cleared"},      # resilver % churns; its absence does not
    "vdev":      {"appeared", "changed"},   # by rule only (vdev_rule): a member newly out of service; never the model
    "devname":   set(),            # kernel device name: renumbers when drives are added
    # a UPS changing state, or dropping off SNMP, is always worth a verdict
    "ups":       {"appeared", "changed", "cleared"},
    # v2.13, all by rule. A vanished NVMe health fact is the drive vanishing, which `disk` reports.
    "nvme":      {"appeared", "changed"},
    # v2.19: server hardware health from the iLOs, by rule
    "hw":        {"appeared", "changed", "cleared"},
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  started_at TEXT, finished_at TEXT, host TEXT,
  ok INTEGER, collectors TEXT, note TEXT);

CREATE TABLE IF NOT EXISTS facts(
  host TEXT, kind TEXT, key TEXT, value TEXT,
  first_seen TEXT, last_seen TEXT, last_run INTEGER,
  PRIMARY KEY(host, kind, key));

CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT, host TEXT, kind TEXT, key TEXT,
  event TEXT, old_value TEXT, new_value TEXT,
  run_id INTEGER, analyzed INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS ix_events_key ON events(host, kind, key, ts);
CREATE INDEX IF NOT EXISTS ix_events_ts ON events(ts);

CREATE TABLE IF NOT EXISTS analyses(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id INTEGER, ts TEXT, model TEXT,
  severity TEXT, meaning TEXT, action TEXT,
  had_history INTEGER, raw TEXT);
CREATE INDEX IF NOT EXISTS ix_analyses_event ON analyses(event_id);

-- One row per push that was sent: the 12-hour repeat window reads it.
CREATE TABLE IF NOT EXISTS notifications(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT, host TEXT, kind TEXT, key TEXT, severity TEXT, tag TEXT DEFAULT '');
CREATE INDEX IF NOT EXISTS ix_notif ON notifications(host,kind,key,severity,ts);

-- Failed model calls per event that is still waiting for the model (analyze_new_events asks those last).
CREATE TABLE IF NOT EXISTS model_fails(event_id INTEGER PRIMARY KEY, n INTEGER NOT NULL DEFAULT 0);

-- Operator feedback. Nothing writes here automatically; it is the channel for
-- telling the agent what actually happened, which then feeds future prompts.
CREATE TABLE IF NOT EXISTS outcomes(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id INTEGER, ts TEXT, note TEXT, resolved INTEGER DEFAULT 1);

-- Planned changes the operator announces ahead of time (drive swap, adding
-- hardware, maintenance). Active notes ride on every fact card's CONTEXT so an
-- expected change is judged as expected. host '*' applies to every host.
CREATE TABLE IF NOT EXISTS notes(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT, host TEXT, text TEXT, until TEXT);
"""


def recent_run(seconds):
    try:
        con = sqlite3.connect("file:%s?mode=ro" % DB, uri=True, timeout=30)
        r = con.execute("SELECT started_at FROM runs ORDER BY id DESC LIMIT 1").fetchone()
        con.close()
        return bool(r) and (datetime.datetime.now() - datetime.datetime.fromisoformat(r[0])).total_seconds() < seconds
    except Exception:
        return False


def _facts_in_db(kinds):
    """Facts already filed, for collectors that must carry the last value forward when a source cannot be read."""
    kinds = tuple(kinds)
    try:
        con = sqlite3.connect("file:%s?mode=ro" % DB, uri=True, timeout=30)
        rows = con.execute("SELECT host,kind,key,value FROM facts WHERE kind IN (%s)" % ",".join("?" * len(kinds)),
                           kinds).fetchall()
        con.close()
        return {(h, k, key): v for h, k, key, v in rows}
    except Exception:
        return {}


def now():
    return datetime.datetime.now().isoformat(timespec="seconds")


def sh(cmd, timeout=90):
    """Run a command, return stdout or None. Never raises."""
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True,
                           text=True, timeout=timeout)
        return r.stdout if r.returncode == 0 else None
    except Exception:
        return None


def mid(call, *args):
    """midclt call, parsed as JSON. None on any failure."""
    cmd = "midclt call %s %s" % (call, " ".join("'%s'" % a for a in args))
    out = sh(cmd)
    if not out:
        return None
    try:
        return json.loads(out)
    except Exception:
        return None


# ---------------------------------------------------------------- collectors
# Each returns {(kind, key): value}. Values are strings and must be STABLE
# between runs for unchanged state, or they generate phantom change events.


def c_alerts():
    out = {}
    rows = mid("alert.list") or []
    for a in rows:
        if a.get("dismissed"):
            continue
        # klass+key is stable across re-raises; uuid is not.
        k = "%s/%s" % (a.get("klass", "?"), (a.get("key") or "")[:60])
        out[("alert", k)] = "%s :: %s" % (a.get("level"),
                                          (a.get("formatted") or "")[:400])
    return out


def c_pools():
    out, last = {}, None
    for p in mid("pool.query") or []:
        name = p.get("name")
        out[("pool", name)] = p.get("status", "?")
        scan = p.get("scan") or {}
        if scan.get("state"):
            # Bucket progress to 10% so a resilver does not emit an event per run.
            pct = scan.get("percentage") or 0
            # A paused scrub still reports state SCANNING; only scan.pause tells the two apart.
            state = "PAUSED" if scan.get("pause") and scan.get("state") == "SCANNING" else scan.get("state", "?")
            out[("scan", name)] = "%s %s %d0%%" % (
                scan.get("function", "?"), state, int(pct // 10))
        used = _pool_pct(name)
        if used is not None:
            out[("capacity", name)] = "%d%%" % used
        else:
            # zpool cannot say (pool FAULTED or not imported): keep the last figure - "not readable" is not "empty"
            if last is None:
                last = _facts_in_db(("capacity",))
            if (HOST, "capacity", name) in last:
                out[("capacity", name)] = last[(HOST, "capacity", name)]
    return out


def _pool_pct(name):
    """Percent used, or None when zpool cannot say: it prints '-' for a pool it cannot open
    and fails for a pool that is not imported. Neither is 0%."""
    out = sh("zpool list -H -o capacity %s" % name)
    try:
        return int((out or "").strip().rstrip("%"))
    except Exception:
        return None


def _leaves(c):
    """Every disk under one member slot. A slot that is being replaced or covered by a spare nests them."""
    kids = c.get("children") or []
    return [x for k in kids for x in _leaves(k)] if kids else [c]


def _leaf_out(l):
    """True when ZFS is not using this member: FAULTED, OFFLINE, UNAVAIL, REMOVED. DEGRADED is NOT out - ZFS
    marks a disk DEGRADED after too many errors, or instead of FAULTED when it holds the only valid copy, and
    KEEPS USING it. ZFS's own status decides; the disk name is only a label and may be missing for a healthy
    member, so it decides only when a record carries no status at all."""
    st = str(l.get("status") or "").upper()
    return (st not in ("ONLINE", "DEGRADED")) if st else not l.get("disk")


def _leaf_label(l, by_name):
    """What a member is called in the vdev record: the serial of its disk; for a member whose disk is gone,
    the serial TrueNAS remembers for it (unavail_disk), else the last digits of its ZFS guid."""
    if l.get("disk"):
        return by_name.get(l.get("disk"), l.get("disk"))
    ud = l.get("unavail_disk")
    lab = (ud.get("serial") or ud.get("name")) if isinstance(ud, dict) else None
    if not lab and l.get("guid"):
        lab = "guid-" + str(l.get("guid"))[-6:]
    return re.sub(r"[\s,+]+", "_", str(lab)) if lab else "?"


def c_vdevs():
    """Pool topology keyed <pool>/<vdev>: type, member count, member SERIALS.

    The fact card uses this to compute how many members of the SAME vdev are
    failing against its parity - the fact no model inferred on its own. Serials
    come from disk.query; disk.query's own `pool` field is None for members and
    must not be used.
    """
    out = {}
    by_name = {d.get("name"): d.get("serial") or d.get("name") for d in mid("disk.query") or []}
    for p in mid("pool.query") or []:
        for v in (p.get("topology") or {}).get("data") or []:
            # v2.14: one entry per member SLOT. Every disk under a slot is listed, so that its own events find the
            # pool: a slot that is being replaced or covered by a spare holds two, written "A+B". A member whose
            # disk is gone is listed by the serial TrueNAS remembers or by its ZFS guid. After "out=": members
            # ZFS is not using; after "deg=": members ZFS marks DEGRADED and still uses. With every member
            # ONLINE the value is exactly what v2.13 wrote.
            slots = v.get("children") or [v]
            groups, gone, deg = [], [], []
            for c in slots:
                labs = []
                for l in _leaves(c):
                    lab = _leaf_label(l, by_name)
                    labs.append(lab)
                    if _leaf_out(l):
                        gone.append(lab)
                    elif str(l.get("status") or "").upper() == "DEGRADED":
                        deg.append(lab)
                groups.append("+".join(labs))
            vtype = (v.get("type") or "DISK").upper()
            out[("vdev", "%s/%s" % (p.get("name"), v.get("name") or vtype.lower()))] = \
                "%s n=%d members=%s" % (vtype, len(slots), ",".join(groups)) \
                + (" out=" + ",".join(gone) if gone else "") + (" deg=" + ",".join(deg) if deg else "")
    return out


def c_disks():
    """Keyed by SERIAL: that is what makes a physical swap visible.

    The value carries only identity-stable attributes (model, size, pool
    membership). The kernel device name is NOT part of it: adding drives
    renumbers nvmeN for every existing disk (nvme2n1 -> nvme4n1, say),
    which produced a "changed" event per disk and one URGENT hallucination.
    The name lives in the separate `devname` fact - context, never an event.
    Pool membership comes from pool.query's topology (plus boot.get_disks):
    disk.query's own `pool` field is None for members.
    """
    out = {}
    member_of = {}
    for p in mid("pool.query") or []:
        for v in (p.get("topology") or {}).get("data") or []:
            for l in _leaves(v):
                if l.get("disk"):
                    member_of[l.get("disk")] = p.get("name")
    for n in mid("boot.get_disks") or []:
        member_of[n] = "boot-pool"
    for d in mid("disk.query") or []:
        ser, name = d.get("serial"), d.get("name")
        if not ser:
            continue
        out[("disk", ser)] = "%s %s pool=%s" % (
            d.get("model"), _tb(d.get("size")), member_of.get(name) or "-")
        if name:
            out[("devname", ser)] = name
    return out


def _tb(nbytes):
    try:
        return "%.1fTB" % (int(nbytes) / 1e12)
    except Exception:
        return "?TB"


def _pool_of(v):
    m = re.search(r"pool=(\S+)", v or "")
    return m.group(1) if m else None


def c_smart():
    """Only the attributes that predict failure. Bucketed to avoid churn."""
    out = {}
    for d in mid("disk.query") or []:
        name, ser = d.get("name"), d.get("serial")
        if not name or not ser or name.startswith("nvme"):
            continue
        # -n standby: never spin a sleeping drive back up just to read SMART.
        # smartctl exits non-zero when the drive is asleep, so sh() returns
        # None and the disk is simply skipped this cycle.
        raw = sh("smartctl -n standby -A /dev/%s" % name, timeout=30)
        if not raw:
            continue
        # The five attributes Backblaze uses to decide a drive is failing
        # (5, 187, 188, 197, 198) minus 188 (Seagate packs three counters into
        # it), plus 199 as cable/backplane context. 187 > 0 is their replace
        # trigger. Values are lifetime counts, so they only ever move up.
        realloc = pending = uncorr = offline_uncorr = crc = None
        for line in raw.splitlines():
            if "Reallocated_Sector_Ct" in line or "Reallocated_Event" in line:
                realloc = _last_int(line)
            elif "Current_Pending_Sector" in line:
                pending = _last_int(line)
            elif "Reported_Uncorrect" in line:
                uncorr = _last_int(line)
            elif "Offline_Uncorrectable" in line:
                offline_uncorr = _last_int(line)
            elif "UDMA_CRC_Error_Count" in line or "CRC_Error_Count" in line:
                crc = _last_int(line)
        if realloc is None and pending is None:
            continue
        st = sh("smartctl -l selftest -n standby /dev/%s" % name, timeout=30) or ""
        m1 = re.search(r"^#\s*1\s.*?(Completed without error|Completed: read failure|Completed: [^\n]*?failure|Interrupted|Aborted|Self-test routine in progress)", st, re.M | re.I)
        v = (m1.group(1).lower() if m1 else "")
        selftest = ("read_failure" if "failure" in v else "passed" if v.startswith("completed without") else
                    "interrupted" if "interrupt" in v or "abort" in v else "running" if "progress" in v else "unknown")
        out[("smart", ser)] = "realloc=%s pending=%s uncorr=%s offline_uncorr=%s crc=%s selftest=%s" % (
            realloc or 0, pending or 0, uncorr or 0, offline_uncorr or 0, crc or 0, selftest)
    return out


def _last_int(line):
    parts = line.split()
    for p in reversed(parts):
        if p.isdigit():
            return int(p)
    return None


# ---- NVMe drive health ----
NVME_WEAR_WARN = 90      # % of the rated endurance used
NVME_CRIT_BITS = ((0, "spare capacity below its threshold"), (1, "temperature outside its limits"),
                  (2, "reliability degraded"), (3, "drive is read-only"), (4, "volatile memory backup failed"),
                  (5, "persistent memory region unreliable"))


def c_nvme():
    """NVMe health log, only what predicts failure: critical warning, spare against its own threshold,
    wear, media errors. Left out on purpose because they move without meaning: error-log entries
    (some healthy drives count every unsupported command), unsafe shutdowns, temperature.

    Not through sh(): smartctl exits non-zero exactly when a drive is failing, and sh() drops the
    output of a failed command - the drive that most needs reporting would vanish. A drive that is
    present but gives no health data is reported as 'unreadable', never skipped."""
    out = {}
    for d in mid("disk.query") or []:
        name, ser = d.get("name"), d.get("serial")
        if not name or not ser or not name.startswith("nvme"):
            continue
        h = None
        try:
            r = subprocess.run(["smartctl", "-H", "-A", "-j", "/dev/" + name], capture_output=True, text=True, timeout=30)
            h = (json.loads(r.stdout or "{}").get("nvme_smart_health_information_log") or None)
        except Exception:
            h = None
        if not h or h.get("critical_warning") is None:
            out[("nvme", ser)] = "unreadable"
            continue
        out[("nvme", ser)] = "crit=%d spare=%d%% thr=%d%% used=%d%% media_err=%d" % (
            int(h.get("critical_warning") or 0), int(h.get("available_spare") or 0),
            int(h.get("available_spare_threshold") or 0), int(h.get("percentage_used") or 0), int(h.get("media_errors") or 0))
    return out


def parse_nvme(v):
    return {k: int(x) for k, x in re.findall(r"(\w+)=(\d+)", v or "")}


def nvme_bad(v):
    """Reasons an NVMe health fact needs attention; [] when healthy or when there is no fact."""
    if not v:
        return []
    if v == "unreadable":
        return ["gives no health data"]
    d, reasons = parse_nvme(v), []
    crit = d.get("crit", 0)
    reasons += ["critical warning: " + text for bit, text in NVME_CRIT_BITS if crit & (1 << bit)]
    if crit >> 6:
        reasons.append("critical warning code %d" % crit)
    if d.get("thr", 0) > 0 and d.get("spare", 100) <= d["thr"] and not crit & 1:
        reasons.append("spare capacity %d%% at or below its %d%% threshold" % (d.get("spare", 0), d.get("thr", 0)))
    if d.get("media_err", 0) > 0:
        reasons.append("%d media errors" % d["media_err"])
    if d.get("used", 0) >= NVME_WEAR_WARN:
        reasons.append("%d%% of its rated endurance used" % d["used"])
    return reasons


def nvme_urgent(v):
    """True when the drive itself says it is failing: any critical warning except temperature, or spare at its threshold."""
    d = parse_nvme(v)
    return bool(d.get("crit", 0) & ~2) or (d.get("thr", 0) > 0 and d.get("spare", 100) <= d["thr"])


# --------------------------------------------------------------- iLO hardware health
# v2.19: the servers' own hardware health, read from their management cards (iLO 5, Redfish, read-only, two GETs per iLO
# per regular run over a kept session, none in the short runs).  Source = Systems/1 Oem.Hpe.AggregateHealthStatus (fans,
# temperatures, power supplies and their redundancy, memory, processors, storage, network, BIOS/hardware, battery) +
# Managers/1 (the iLO itself).  The Integrated Management Log is NOT used: it can hold old Critical entries that nobody
# marked repaired.
# Health is trusted only when the server is On AND has finished POST; while it is off (its sensors read Absent/Warning)
# or starting, the last health is kept - except a Critical reading while off (the fault may be why it went off).
# By rule: Critical = URGENT (pushed; the set of Critical parts is the dedupe detail, so a different fault pushes
# again), Warning = WARNING (daily check), back = INFO.
# Login: a dedicated iLO account with only the Login privilege.  Its file is root-only (refused otherwise),
# {"<iLO address>": {"user": ..., "password": ..., "sha256": "<iLO certificate fingerprint>"}}.  The certificate is
# pinned: a different certificate gets no password and no session token.
# Sessions: every Basic-auth request writes a login and a logout line into the iLO event log, so the agent logs in once
# (POST SessionService/Sessions), keeps the token in ilo_sessions.json beside the credentials (root-only) and reuses it.
ILOS = CFG.get("ilos", {})              # {"host name": "address of its iLO"}
ILO_IGNORE = ("AgentlessManagementService", "AggregateServerHealth")   # AMS is software (not installed); the rollup is summarised below
ILO_OK = ("OK", "Redundant")
ILO_FAIL_RUNS = 2                       # an iLO that does not answer this many regular runs in a row (~15 min) is reported
ILO_REFUSED_RETRY_S = 3600              # after a refused login, try again only this much later (each try is a failed login in its log)
ILO_CREDS = CFG.get("ilo_creds", "/opt/monitor/secrets/ilo_creds.json")
ILO_CREDS_UID = 0
ILO_PORT = 443
SHORT_RUN = False                       # set by main() for --if-ups-changed runs: the iLOs are not read then


class IloError(Exception):
    def __init__(self, kind, text):
        Exception.__init__(self, text)
        self.kind, self.text = kind, text


def ilo_state_file():
    return os.path.join(BASE, "ilo_state.json")


def ilo_sessions_file():
    return os.path.join(os.path.dirname(ILO_CREDS), "ilo_sessions.json")


def _ilo_request(ip, method, path, headers, pin, body=None, timeout=20):
    """One HTTPS request to an iLO -> (status, X-Auth-Token header, body). The certificate is checked against the
    pinned SHA-256 BEFORE anything (password or token) is sent."""
    import hashlib, http.client, ssl
    ctx = ssl._create_unverified_context()          # the iLO's self-signed certificate is pinned below instead
    conn = http.client.HTTPSConnection(ip, ILO_PORT, timeout=timeout, context=ctx)
    try:
        conn.connect()
        fp = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
        if fp != (pin or "").lower():
            raise IloError("cert", "certificate changed (now sha256 %s...)" % fp[:16])
        conn.request(method, path, body=body, headers=dict(headers, Accept="application/json"))
        r = conn.getresponse()
        return r.status, r.getheader("X-Auth-Token"), r.read()
    except IloError:
        raise
    except Exception as e:
        raise IloError("unreachable", str(e)[:80])
    finally:
        conn.close()


def _ilo_login(ip, c):
    """New Redfish session -> token. One "Browser login" line in the iLO event log."""
    st, token, _ = _ilo_request(ip, "POST", "/redfish/v1/SessionService/Sessions/", {"Content-Type": "application/json"},
                                c["sha256"], json.dumps({"UserName": c["user"], "Password": c["password"]}))
    if st in (400, 401, 403):
        raise IloError("refused", "login refused (HTTP %d)" % st)
    if st not in (200, 201) or not token:
        raise IloError("unreachable", "session HTTP %d" % st)
    return token


def _ilo_get(ip, path, token, pin):
    st, _, body = _ilo_request(ip, "GET", path, {"X-Auth-Token": token}, pin)
    if st == 401:
        raise IloError("expired", "session ended")
    if st != 200:
        raise IloError("unreachable", "HTTP %d" % st)
    try:
        return json.loads(body)
    except Exception:
        raise IloError("unreachable", "answer is not JSON")


def _ilo_read(ip, c, sessions):
    """(Systems/1, Managers/1) over the kept session; logs in again only when there is none or the iLO ended it.
    sessions = {ip: {"user", "token"}}, updated in place."""
    s = sessions.get(ip)
    s = s if isinstance(s, dict) else {}
    token = s.get("token") if s.get("user") == c["user"] and isinstance(s.get("token"), str) else None
    for fresh in ((False, True) if token else (True,)):
        if fresh:
            token = _ilo_login(ip, c)
            sessions[ip] = {"user": c["user"], "token": token}
        try:
            return (_ilo_get(ip, "/redfish/v1/Systems/1/", token, c["sha256"]),
                    _ilo_get(ip, "/redfish/v1/Managers/1/", token, c["sha256"]))
        except IloError as e:
            if e.kind != "expired":
                raise
            sessions.pop(ip, None)
            if fresh:
                raise IloError("refused", "login refused (new session not accepted)")
    raise IloError("unreachable", "no session")      # not reached


def _ilo_sessions_load():
    try:
        info = os.stat(ilo_sessions_file())
        if info.st_uid != ILO_CREDS_UID or info.st_mode & 0o077:
            return {}                                # not root-only: not used (a new login replaces it)
        with open(ilo_sessions_file()) as fh:
            d = json.load(fh)
        return {k: v for k, v in d.items() if isinstance(v, dict) and isinstance(v.get("user"), str)
                and isinstance(v.get("token"), str)} if isinstance(d, dict) else {}   # malformed entries: dropped, new login
    except Exception:
        return {}


def _ilo_sessions_save(d):
    try:
        tmp = ilo_sessions_file() + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump(d, fh)
        os.chmod(tmp, 0o600)
        os.replace(tmp, ilo_sessions_file())
    except Exception:
        pass                                         # without the file every run logs in (works, but one log line each)


def ilo_health(system):
    """'OK' or the parts that are not OK, Critical first, e.g. 'Fans Critical, Memory Warning'. Stable text = one event per change."""
    agg = ((system.get("Oem") or {}).get("Hpe") or {}).get("AggregateHealthStatus") or {}
    bad = []
    for k in sorted(agg):
        v = agg[k]
        st = ((v.get("Status") or {}).get("Health") if isinstance(v, dict) else v) or "Unknown"
        if k not in ILO_IGNORE and st not in ILO_OK:
            bad.append((0 if st == "Critical" else 1, k, st))
    if not bad:
        r = agg.get("AggregateServerHealth")
        roll = ((r.get("Status") or {}).get("Health") if isinstance(r, dict) else r) or (system.get("Status") or {}).get("HealthRollup") or "OK"
        if roll not in ILO_OK:
            bad.append((0 if roll == "Critical" else 1, "Server", roll))
    return ", ".join("%s %s" % (k, st) for _, k, st in sorted(bad)) or "OK"


def ilo_facts(host, system, manager, prev):
    """Facts for one server from its Systems/1 and Managers/1 answers."""
    out = {}
    power = (system or {}).get("PowerState")
    post = (((system or {}).get("Oem") or {}).get("Hpe") or {}).get("PostState")
    if power in ("On", "Off"):
        out[(host, "hw", "power")] = power
    elif (host, "hw", "power") in prev:
        out[(host, "hw", "power")] = prev[(host, "hw", "power")]   # PoweringOn/Off, Reset: keep the filed value
    health = ilo_health(system) if system else None
    if power == "On" and post == "FinishedPost":
        out[(host, "hw", "health")] = health
    elif power == "Off" and health and "Critical" in health:
        out[(host, "hw", "health")] = health                         # a fault may be why it is off
    elif (host, "hw", "health") in prev:
        out[(host, "hw", "health")] = prev[(host, "hw", "health")]   # off or starting: its sensors are not trusted
    if manager is not None:
        out[(host, "hw", "ilo")] = (manager.get("Status") or {}).get("Health") or "Unknown"
    return out


def _ilo_load_creds():
    """(creds dict or None, problem text or None, missing?)"""
    try:
        info = os.stat(ILO_CREDS)
    except FileNotFoundError:
        return None, "credentials file missing", True
    except Exception:
        return None, "credentials file unreadable", False
    if info.st_uid != ILO_CREDS_UID or info.st_mode & 0o077:
        return None, "credentials file not root-only", False
    try:
        with open(ILO_CREDS) as fh:
            creds = json.load(fh)
        if not isinstance(creds, dict):
            raise ValueError
        return creds, None, False
    except Exception:
        return None, "credentials file unreadable or invalid", False


def c_ilo():
    prev = _facts_in_db(("hw",))
    if SHORT_RUN:
        return dict(prev)                        # short runs: no iLO reads; everything stays as filed
    try:
        with open(ilo_state_file()) as fh:
            st = json.load(fh)
        st = st if isinstance(st, dict) else {}
    except Exception:
        st = {}
    creds, problem, missing = _ilo_load_creds()
    if missing and not st.get("_configured"):
        return dict(prev)                        # not set up yet
    out, new_st = {}, {"_configured": True}
    sessions = _ilo_sessions_load() if creds else {}
    sessions_before = json.dumps(sessions, sort_keys=True)
    for host, ip in ILOS.items():
        hs = st.get(host) or {}
        keep = {k: v for k, v in prev.items() if k[0] == host and k[2] != "ilo"}
        ilo = (host, "hw", "ilo")
        c = (creds or {}).get(ip) or {}
        why = problem or (None if c.get("user") and c.get("password") and c.get("sha256") else "no credentials for this iLO in the file")
        if why:
            out.update(keep)
            out[ilo] = "not read: %s" % why
            continue
        if hs.get("refused_at") and time.time() - hs["refused_at"] < ILO_REFUSED_RETRY_S:
            out.update(keep)
            out[ilo] = prev.get(ilo) or "login refused"
            new_st[host] = hs
            continue
        try:
            system, manager = _ilo_read(ip, c, sessions)
        except IloError as e:
            out.update(keep)
            if e.kind == "refused":
                sessions.pop(ip, None)
                new_st[host] = {"refused_at": time.time()}
                out[ilo] = e.text
            elif e.kind == "cert":
                out[ilo] = e.text
            else:
                fails = int(hs.get("fails", 0)) + 1
                since = hs.get("since") or now()
                new_st[host] = {"fails": fails, "since": since}
                if fails >= ILO_FAIL_RUNS:
                    out[ilo] = "unreachable since %s" % since[:16].replace("T", " ")
                elif ilo in prev:
                    out[ilo] = prev[ilo]
            continue
        out.update(ilo_facts(host, system, manager, prev))
    if json.dumps(sessions, sort_keys=True) != sessions_before:
        _ilo_sessions_save(sessions)
    if new_st != st:
        try:
            tmp = ilo_state_file() + ".tmp"
            with open(tmp, "w") as fh:
                json.dump(new_st, fh)
            os.replace(tmp, ilo_state_file())
        except Exception:
            pass
    return out


def hw_rule(db, host, key, ev, old, new):
    """Server hardware from the iLO, by rule (v2.19)."""
    who = HOST_LABELS.get(host, host)
    ilo = ILOS.get(host, "?")
    v = new or ""
    if ev == "cleared":
        return ("INFO", "The iLO %s reading '%s' of %s is no longer recorded." % (key, old, who), "none")
    if key == "power":
        return ("INFO", "%s is powered %s (iLO %s)." % (who, v.lower() or "?", ilo), "none")
    if key == "ilo":
        if v.startswith("unreachable"):
            return ("WARNING", "The iLO of %s (%s) has not answered since %s, so its hardware health is not being read."
                    % (who, ilo, v[len("unreachable since "):]), "Check the iLO's network port and that https://%s opens." % ilo)
        if v.startswith("login refused"):
            return ("WARNING", "The iLO of %s (%s) refuses the agent's login (%s), so its hardware health is not being read; "
                    "the agent tries again once an hour." % (who, ilo, v[len("login refused "):].strip("()")),
                    "Check the agent's account on https://%s (Administration > User Management) and its password in %s." % (ilo, ILO_CREDS))
        if v.startswith("certificate changed"):
            return ("WARNING", "The iLO of %s (%s) shows a certificate that is not the pinned one, so the agent did not send its login: %s."
                    % (who, ilo, v), "If you replaced the iLO certificate, update its sha256 in %s; if not, find out what answers at %s." % (ILO_CREDS, ilo))
        if v.startswith("not read:"):
            return ("WARNING", "The agent does not read the iLO of %s (%s): %s." % (who, ilo, v[len("not read: "):]),
                    "Fix %s: root-only, keyed by iLO IP with user, password and sha256." % ILO_CREDS)
        if v != "OK":
            return ("WARNING", "The iLO of %s (%s) reports its own health as %s." % (who, ilo, v), "Open https://%s > Information > Diagnostics." % ilo)
        return ("INFO", "The iLO of %s (%s) is read%s." % (who, ilo, " again" if old and old != "OK" else ""), "none")
    if key == "health":
        if v == "OK":
            return ("INFO", "%s: the iLO reports all hardware OK%s." % (who, " again (was: %s)" % old if old and old != "OK" else ""), "none")
        crit = sorted(p.rsplit(" ", 1)[0] for p in v.split(", ") if p.endswith(" Critical"))
        sev = "URGENT" if crit else "WARNING"
        return (sev, "%s: the iLO reports hardware not OK: %s%s." % (who, v, " (was: %s)" % old if old else ""),
                "Open https://%s > Information > Overview / Integrated Management Log for the part and its slot." % ilo,
                ("#" + ",".join(crit)) if crit else "")
    return None


# ------------------------------------------------------------------- UPS cards

# UPS network cards that speak SNMP v1 with the CyberPower private MIB; the standard UPS-MIB is NOT
# implemented on them (every RFC1628 OID returns noSuchName).
UPS_CARDS = CFG.get("ups_cards", {})             # {"unit": "address of its network card"}
# Display names, for the daily summary and the alerts. The unit and host names themselves are history
# (facts/events are keyed by them) and stay as they are.
UPS_LABELS = CFG.get("ups_labels", {})
HOST_LABELS = CFG.get("host_labels", {})
_CP = "1.3.6.1.4.1.3808.1.1.1."
UPS_STATUS = {1: "unknown", 2: "online", 3: "on-battery", 4: "on-smart-boost",
              5: "timed-sleeping", 6: "software-bypass", 7: "OFF", 8: "rebooting",
              9: "switched-bypass", 10: "hardware-failure-bypass",
              11: "sleeping-until-power-return", 12: "on-smart-trim", 13: "eco-mode"}
UPS_XFER = {1: "none", 2: "high-line-voltage", 3: "brownout", 4: "self-test",
            5: "rate-of-voltage-change", 6: "blackout", 7: "large-momentary-spike",
            8: "large-momentary-sag", 9: "small-momentary-sag", 10: "small-momentary-spike"}

# ---- v2.36: UPSes read through NUT (Network UPS Tools), not SNMP ----
# Some units have no network card (USB only) or run their own NUT server, so they are read from the UPS servers already
# in place: read-only (upsc only lists values), no login, nothing set up on any device.
# Their facts have the shapes of the SNMP units' (reachable / model / status / battery_status / load / battery / input_v,
# alert ups_load), so the daily check lists them the same way; every event of theirs is rated by rule (nut_ups_rule),
# none by the model.  "feeds" and "note" are quoted in the pushes.
NUT_UPS = CFG.get("nut_ups", {})                 # {"unit": {"ups": "name@server", "name", "via", "where", "feeds", "fix"}}
NUT_FAST = tuple(CFG.get("nut_fast", ()))        # read by the minute check too: a new state starts a run at once
NUT_CLEAR_MIN = 5    # after an urgent push, ONE all-clear once the unit has been normal this long (flapping power: one, not ten)
NUT_STATE = (("FSD", "forced-shutdown"), ("OFF", "OFF"), ("OB", "on-battery"), ("BYPASS", "bypass"), ("OL", "online"))
# v2.37: the SNMP-card units (UPS_CARDS) under the same rules.
UPS_CARD_INFO = CFG.get("ups_card_info", {})     # {"unit": {"name", "via", "where"}}
UPS_RULED = dict(NUT_UPS, **UPS_CARD_INFO)     # every event of these hosts (kinds ups, alert) is rated by rule
UPS_OFF_STATES = ("OFF", "timed-sleeping", "sleeping-until-power-return")          # output off: nothing it feeds has power
UPS_BYPASS_STATES = ("bypass", "software-bypass", "switched-bypass", "hardware-failure-bypass")
UPS_QUIET_STATES = ("on-smart-boost", "on-smart-trim", "eco-mode")   # it corrects the mains voltage itself: recorded only


def nut_status(raw):
    """NUT's ups.status flags ("OL", "OL CHRG", "OB DISCHRG LB", "FSD OB LB") -> the status names the SNMP units use."""
    flags = (raw or "").split()
    for flag, name in NUT_STATE:
        if flag in flags:
            return name
    return " ".join(flags) or "unknown"


def nut_battery_status(raw):
    flags = (raw or "").split()
    return "LOW" if "LB" in flags else "REPLACE" if "RB" in flags else "normal"


def _nut_num(v):
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return None


def nut_read(host, timeout=20):
    """One NUT_UPS unit's variables as a dict, or None when it cannot be read: its UPS server or the network is down,
    or the driver lost the UPS (upsc then says "Data stale" / "Driver not connected" and exits non-zero).
    Read-only: upsc only lists values."""
    cfg = NUT_UPS[host]
    cmd = "upsc %s 2>/dev/null" % cfg["ups"]
    vals = {}
    for line in (sh(cmd, timeout=timeout) or "").splitlines():
        k, sep, v = line.partition(": ")
        if sep and k.strip():
            vals[k.strip()] = v.strip()
    return vals if vals.get("ups.status") else None


def ups_pending():
    """v2.36, for the minute check (--if-ups-changed): True when a UPS, read now, shows another status or
    battery status than the one on file - on battery, back on mains, OFF, battery LOW.  Then a short run starts at once
    and its push goes out within about two minutes instead of up to 15.  A unit that cannot be read, or is not on file
    yet, starts nothing (the 15-minute runs handle both).  Read: NUT_FAST and, v2.37, the SNMP cards (two
    reads each, 1 s limit)."""
    prev = _facts_in_db(("ups",))
    for host in NUT_FAST:
        filed = prev.get((host, "ups", "status"))
        if filed is None:
            continue
        try:
            v = nut_read(host, timeout=5)
        except Exception:
            v = None
        if v and (nut_status(v["ups.status"]), nut_battery_status(v["ups.status"])) != (
                filed, prev.get((host, "ups", "battery_status"))):
            return True
    for host, ip in UPS_CARDS.items():
        filed = prev.get((host, "ups", "status"))
        if filed is None:
            continue
        try:
            st = _snmp_get(ip, _CP + "4.1.1.0", timeout=1.0)
            bs = _snmp_get(ip, _CP + "2.1.1.0", timeout=1.0) if st is not None else None
        except Exception:
            st = bs = None
        if st is None:
            continue
        bstat = {1: "unknown", 2: "normal", 3: "LOW"}.get(bs, str(bs)) if bs is not None else prev.get((host, "ups", "battery_status"))
        if (UPS_STATUS.get(st, str(st)), bstat) != (filed, prev.get((host, "ups", "battery_status"))):
            return True
    return False


def _snmp_get(ip, oid, community="public", timeout=2.0):
    """Minimal SNMPv1 GET with no dependencies (the box has no net-snmp)."""
    import socket, random
    def ln(n): return bytes([n]) if n < 128 else bytes([0x81, n])
    def tlv(t, p): return bytes([t]) + ln(len(p)) + p
    def integer(v): return tlv(0x02, v.to_bytes((v.bit_length() + 8) // 8, "big", signed=True))
    def oid_bytes(s):
        a = [int(x) for x in s.split(".")]; out = bytes([40 * a[0] + a[1]])
        for x in a[2:]:
            c = [x & 0x7f]; x >>= 7
            while x: c.insert(0, 0x80 | (x & 0x7f)); x >>= 7
            out += bytes(c)
        return tlv(0x06, out)
    def rd(b, i):
        t = b[i]; i += 1; n = b[i]; i += 1
        if n & 0x80: k = n & 0x7f; n = int.from_bytes(b[i:i + k], "big"); i += k
        return t, b[i:i + n], i + n
    pdu = tlv(0xA0, integer(random.randint(1, 1 << 30)) + integer(0) + integer(0)
              + tlv(0x30, tlv(0x30, oid_bytes(oid) + tlv(0x05, b""))))
    msg = tlv(0x30, integer(0) + tlv(0x04, community.encode()) + pdu)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(timeout)
    try:
        s.sendto(msg, (ip, 161)); data, _ = s.recvfrom(4096)
    except (socket.timeout, OSError):
        return None
    finally:
        s.close()
    _, body, _ = rd(data, 0); i = 0
    _, _, i = rd(body, i); _, _, i = rd(body, i); _, pdu, _ = rd(body, i)
    j = 0; _, _, j = rd(pdu, j); _, err, j = rd(pdu, j); _, _, j = rd(pdu, j)
    if int.from_bytes(err, "big"):
        return None
    _, vbl, _ = rd(pdu, j); _, vb, _ = rd(vbl, 0); _, _, k = rd(vb, 0); vt, val, _ = rd(vb, k)
    if vt in (0x02, 0x41, 0x42, 0x43):
        return int.from_bytes(val, "big", signed=(vt == 0x02))
    return val.decode(errors="replace") if vt == 0x04 else None


def c_ups():
    """Output status, load, battery and input voltage of every UPS card.

    Bucketed so that a wobbling reading does not become an event:
    load and battery to 10 %, input voltage to 5 V. Status and the last
    transfer reason are the readings that matter - and 'OFF' or 0 % load on a unit
    that normally carries a rack.
    """
    out, prev = {}, None
    for name, ip in UPS_CARDS.items():
        status = _snmp_get(ip, _CP + "4.1.1.0")
        if status is None:
            # v2.14: one missed poll is ONE event. The last readings stay on file (they are the last known state;
            # clearing them made eight "disappeared" events, each judged by the model). The value says since when
            # the unit is silent and, once, that it has been silent for UPS_SILENT_MIN minutes: that second
            # change is the one that pushes.
            if prev is None:
                prev = _facts_in_db(("ups", "alert"))
            m = re.match(r"no since (\S+)", prev.get((name, "ups", "reachable"), ""))
            since = m.group(1) if m else datetime.datetime.now().isoformat(timespec="minutes")
            try:
                late = (datetime.datetime.now() - datetime.datetime.fromisoformat(since)).total_seconds() >= UPS_SILENT_MIN * 60
            except ValueError:
                since, late = datetime.datetime.now().isoformat(timespec="minutes"), False
            out[(name, "ups", "reachable")] = "no since %s%s" % (since, " (%d+ min)" % UPS_SILENT_MIN if late else "")
            for (h, kind, key), v in prev.items():
                if h == name and key != "reachable":
                    out[(h, kind, key)] = v
            continue
        out[(name, "ups", "reachable")] = "yes"
        out[(name, "ups", "model")] = str(_snmp_get(ip, _CP + "1.1.1.0"))
        out[(name, "ups", "status")] = UPS_STATUS.get(status, str(status))
        if status == 3:       # v2.37: on battery - the runtime left (TimeTicks), for the push; on mains it wobbles with the load
            rt = _snmp_get(ip, _CP + "2.2.4.0")
            if rt is not None:
                out[(name, "ups", "runtime")] = "%d min+" % (rt // 6000 // 10 * 10)
        load = _snmp_get(ip, _CP + "4.2.3.0")
        if load is not None:
            out[(name, "ups", "load")] = "%d%%+" % (load // 10 * 10)
            # Hard thresholds, independent of the LLM.
            if load >= 85:
                out[(name, "alert", "ups_load")] = "URGENT: %d%% of rated capacity" % load
            elif load >= 70:
                out[(name, "alert", "ups_load")] = "WARNING: %d%% of rated capacity" % load
        if status != 2:
            out[(name, "alert", "ups_status")] = "UPS is %s" % UPS_STATUS.get(status, status)
        batt = _snmp_get(ip, _CP + "2.2.1.0")
        if batt is not None:
            out[(name, "ups", "battery")] = "%d%%+" % (batt // 10 * 10)
        vin = _snmp_get(ip, _CP + "3.2.1.0")
        if vin is not None:
            out[(name, "ups", "input_v")] = "%dV" % (vin // 50 * 5)
        xfer = _snmp_get(ip, _CP + "3.2.5.0")
        if xfer is not None:
            out[(name, "ups", "last_transfer")] = UPS_XFER.get(xfer, str(xfer))
        bstat = _snmp_get(ip, _CP + "2.1.1.0")
        if bstat is not None:
            out[(name, "ups", "battery_status")] = {1: "unknown", 2: "normal", 3: "LOW"}.get(bstat, str(bstat))
        lost = [k for k in ("model", "load", "battery", "input_v", "last_transfer", "battery_status")
                if out.get((name, "ups", k)) in (None, "None")]
        if lost:
            if prev is None:
                prev = _facts_in_db(("ups", "alert"))
            for k in lost:
                out.pop((name, "ups", k), None)
                if (name, "ups", k) in prev:
                    out[(name, "ups", k)] = prev[(name, "ups", k)]
    return out


def c_nut_ups():
    """v2.36: the NUT_UPS units, in the fact shapes of c_ups.  Bucketed the same way (load and battery to 10 %, input
    voltage to 5 V).  The runtime is filed only for a unit with "runtime": true and only while it is on battery (on
    mains the estimate wobbles with the load, and some units report no usable one).  A unit that
    cannot be read keeps its last readings and says since when ("no since <time>", once more with "(14+ min)") - exactly
    like a silent SNMP card.  Never raises: a missing fact would be a "cleared" event."""
    out, prev = {}, None
    for name in NUT_UPS:
        try:
            v = nut_read(name)
        except Exception:
            v = None
        if v is None:
            if prev is None:
                prev = _facts_in_db(("ups", "alert"))
            m = re.match(r"no since (\S+)", prev.get((name, "ups", "reachable"), ""))
            since = m.group(1) if m else datetime.datetime.now().isoformat(timespec="minutes")
            try:
                late = (datetime.datetime.now() - datetime.datetime.fromisoformat(since)).total_seconds() >= UPS_SILENT_MIN * 60
            except ValueError:
                since, late = datetime.datetime.now().isoformat(timespec="minutes"), False
            out[(name, "ups", "reachable")] = "no since %s%s" % (since, " (%d+ min)" % UPS_SILENT_MIN if late else "")
            for (h, kind, key), val in prev.items():
                if h == name and key != "reachable":
                    out[(h, kind, key)] = val
            continue
        flags = v.get("ups.status", "")
        status = nut_status(flags)
        out[(name, "ups", "reachable")] = "yes"
        out[(name, "ups", "model")] = v.get("device.model") or v.get("ups.model") or "?"
        out[(name, "ups", "status")] = status
        out[(name, "ups", "battery_status")] = nut_battery_status(flags)
        load = _nut_num(v.get("ups.load"))
        if load is not None:
            out[(name, "ups", "load")] = "%d%%+" % (load // 10 * 10)
            if load >= 85:
                out[(name, "alert", "ups_load")] = "URGENT: %d%% of rated capacity" % load
            elif load >= 70:
                out[(name, "alert", "ups_load")] = "WARNING: %d%% of rated capacity" % load
        batt = _nut_num(v.get("battery.charge"))
        if batt is not None:
            out[(name, "ups", "battery")] = "%d%%+" % (batt // 10 * 10)
        vin = _nut_num(v.get("input.voltage"))
        if vin is not None:
            out[(name, "ups", "input_v")] = "%dV" % (vin // 5 * 5)
        rt = _nut_num(v.get("battery.runtime"))
        if NUT_UPS[name].get("runtime") and status in ("on-battery", "forced-shutdown") and rt is not None:
            out[(name, "ups", "runtime")] = "%d min+" % (rt // 600 * 10)
        if "ALARM" in flags.split():
            out[(name, "ups", "alarm")] = (v.get("ups.alarm") or "set")[:80]
    return out


COLLECTORS = [("alerts", c_alerts), ("pools", c_pools), ("vdevs", c_vdevs), ("disks", c_disks),
              ("smart", c_smart), ("nvme", c_nvme),
              ("ups", c_ups), ("nut_ups", c_nut_ups), ("ilo", c_ilo)]
# ---------------------------------------------------------------------- core


def collect():
    state, ran, failed = {}, [], []
    for name, fn in COLLECTORS:
        try:
            got = fn()
            for k, v in got.items():
                state[k if len(k) == 3 else (HOST,) + k] = v
            ran.append("%s:%d" % (name, len(got)))
        except Exception as e:
            failed.append("%s(%s)" % (name, str(e)[:60]))
    return state, ran, failed


def diff_and_record(db, run_id, state):
    """Compare observed state to stored facts; write events for differences.

    The very first run for a host records a BASELINE: every fact is stored but
    no events are emitted. Without this, initial startup reports 50+ "appeared"
    events for hardware that has been sitting there healthily for months, and
    burns the whole LLM budget interpreting them.
    """
    cur = db.cursor()
    # Every host the agent knows about, not just the local one: UPS units and
    # management cards contribute facts tagged with their own host.
    prev = {(h, k, key): (val, first)
            for h, k, key, val, first in cur.execute(
                "SELECT host,kind,key,value,first_seen FROM facts")}
    ts = now()
    events = []

    if not prev:
        for (host, kind, key), value in state.items():
            cur.execute("INSERT INTO facts VALUES(?,?,?,?,?,?,?)",
                        (host, kind, key, str(value), ts, ts, run_id))
        db.commit()
        return None  # tells the caller: this was the baseline

    for (host, kind, key), value in state.items():
        value = str(value)
        if (host, kind, key) not in prev:
            events.append((host, kind, key, "appeared", None, value))
            cur.execute("INSERT INTO facts VALUES(?,?,?,?,?,?,?)",
                        (host, kind, key, value, ts, ts, run_id))
        else:
            old, first = prev[(host, kind, key)]
            if old != value:
                events.append((host, kind, key, "changed", old, value))
            cur.execute("UPDATE facts SET value=?,last_seen=?,last_run=? "
                        "WHERE host=? AND kind=? AND key=?",
                        (value, ts, run_id, host, kind, key))

    for (host, kind, key), (old, _first) in prev.items():
        if (host, kind, key) not in state:
            events.append((host, kind, key, "cleared", old, None))
            cur.execute("DELETE FROM facts WHERE host=? AND kind=? AND key=?",
                        (host, kind, key))

    for host, kind, key, ev, old, new in events:
        cur.execute(
            "INSERT INTO events(ts,host,kind,key,event,old_value,new_value,run_id)"
            " VALUES(?,?,?,?,?,?,?,?)", (ts, host, kind, key, ev, old, new, run_id))
    db.commit()
    return events


def prior_history(db, host, kind, key, before_id, limit=6):
    """Everything previously recorded for this same item - the learning input."""
    cur = db.cursor()
    rows = cur.execute(
        "SELECT e.id,e.ts,e.event,e.old_value,e.new_value,"
        "       a.severity,a.action,o.note "
        "FROM events e "
        "LEFT JOIN analyses a ON a.event_id=e.id "
        "LEFT JOIN outcomes o ON o.event_id=e.id "
        "WHERE e.host=? AND e.kind=? AND e.key=? AND e.id<? "
        "ORDER BY e.id DESC LIMIT ?",
        (host, kind, key, before_id, limit)).fetchall()
    if not rows:
        return ""
    lines = []
    for _id, ts, ev, old, new, sev, act, note in reversed(rows):
        line = "  %s  %s: %s -> %s" % (ts, ev, (old or "-")[:70], (new or "-")[:70])
        if sev:
            line += "\n      previously assessed %s, advised: %s" % (sev, (act or "")[:90])
        if note:
            line += "\n      operator recorded outcome: %s" % note[:140]
        lines.append(line)
    return "\n".join(lines)


def related_state(db, host, kind, key):
    """Other currently-observed facts about the same named thing.

    Without this the model judges a pool going DEGRADED with no idea that a
    resilver is already running against it, and advises starting a replacement
    that is half finished. Siblings are matched on the key, across kinds.
    """
    cur = db.cursor()
    rows = cur.execute(
        "SELECT kind,value FROM facts WHERE host=? AND key=? AND kind<>? "
        "ORDER BY kind", (host, key, kind)).fetchall()
    # Alerts name the pool inside their text rather than their key, so sweep
    # those separately.
    rows += cur.execute(
        "SELECT kind,value FROM facts WHERE host=? AND kind='alert' "
        "AND value LIKE ?", (host, "%" + key + "%")).fetchall()
    if not rows:
        return ""
    seen, out = set(), []
    for k, v in rows:
        line = "  %s: %s" % (k, str(v)[:220])
        if line not in seen:
            seen.add(line)
            out.append(line)
    return "\n".join(out)


def ask_llm(prompt, timeout=300):
    """A model that thinks by default spends the whole num_predict budget doing it, which
    leaves no SEVERITY line to parse. Thinking is switched off in the request; a model
    that does not know the switch gets the plain request instead."""
    for extra in ({"think": False}, {}):
        body = json.dumps(dict({"model": MODEL, "prompt": prompt, "stream": False}, **extra)).encode()
        req = urllib.request.Request(LLM_URL + "/api/generate", data=body,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode()).get("response", "").strip()
        except urllib.error.HTTPError:
            if not extra:
                raise


SEV_RE = re.compile(r"^SEVERITY:\s*(INFO|WARNING|URGENT|CRITICAL)\s*$", re.M)
MEAN_RE = re.compile(r"^MEANING:\s*(.+?)(?=^SEVERITY:)", re.M | re.S)
ACT_RE = re.compile(r"^ACTION:\s*(.+)$", re.M | re.S)

_SYSTEM_TEXT = None
_UNSET = object()


def agent_system_text():
    """The rubric lives in the tuned model MODEL; the second model is given the same text,
    so there is one set of instructions to maintain."""
    global _SYSTEM_TEXT
    if _SYSTEM_TEXT is None:
        req = urllib.request.Request(LLM_URL + "/api/show", data=json.dumps({"model": MODEL}).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=30) as r:
            _SYSTEM_TEXT = json.loads(r.read().decode()).get("system", "") or ""
    return _SYSTEM_TEXT


def second_on_card():
    """Share of the second model that sits on the GPU right now (1.0 = all of it); None when the server does
    not list it as loaded or gives no size for it. A failed /api/ps raises: "cannot tell" is not "not loaded"."""
    with urllib.request.urlopen(LLM_URL + "/api/ps", timeout=20) as r:
        for m in json.loads(r.read().decode()).get("models") or []:
            if SECOND_MODEL in (m.get("name"), m.get("model")):
                return (m.get("size_vram", 0) / m["size"]) if m.get("size") else None
    return None


def _second_call(body, timeout):
    req = urllib.request.Request(LLM_URL + "/api/generate", data=json.dumps(dict({"model": SECOND_MODEL, "stream": False}, **body)).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


def second_load():
    """Loads the second model without asking it anything (an empty prompt is the server's load-only call) and
    returns the share of it that sits on the GPU. With other work on the card it
    would spill to the CPU and crawl, so the fit is measured before the question is asked."""
    share = None
    for attempt in (1, 2):
        # Not listed after a load call that returned normally was seen in back-to-back test runs (cause not
        # proven; an unload asked for a moment earlier may take effect after the load). Look once more, then
        # load once more.
        _second_call({"keep_alive": "3m", "options": SECOND_OPTS}, SECOND_LOAD_TIMEOUT)
        share = second_on_card()
        if share is None and SECOND_RECHECK_S:
            time.sleep(SECOND_RECHECK_S)
            share = second_on_card()
        if share is not None:
            break
    return share


def second_unload():
    """Gives the card back at once (other models do not fit beside it)."""
    try:
        _second_call({"keep_alive": 0}, 30)
    except Exception:
        pass


def second_look(prompt):
    """The same card, read by the larger model with thinking on.
    Returns (severity, meaning, action, raw) or None when it gives no complete three-line verdict."""
    system = agent_system_text()
    if not system:
        raise RuntimeError("no instructions text from %s" % MODEL)
    raw = (_second_call({"system": system, "prompt": prompt, "think": True, "keep_alive": "3m", "options": SECOND_OPTS},
                        SECOND_TIMEOUT).get("response") or "").strip()
    raw = re.sub(r"<think>.*?</think>", "", raw, flags=re.S).strip()
    if "<think>" in raw:
        return None                       # the budget went on thinking: there is no verdict to read
    last = raw.rfind("\nMEANING:")
    body = raw[last + 1:] if last > 0 else raw      # a draft verdict followed by a final one: the last one counts
    s, m, a = SEV_RE.search(body), MEAN_RE.search(body), ACT_RE.search(body)
    action = a.group(1).strip().split("\n\n")[0].strip() if a else ""     # after a blank line it is commentary, not the action
    if not (s and m and m.group(1).strip() and action):
        return None
    return s.group(1), m.group(1).strip(), action, raw


def combine(first, second, own=_UNSET):
    """first = (severity after any floor, meaning, action); second likewise, or None; own = the first
    model's own severity before a floor raised it (None = its answer had no rating: no judgement of its
    to keep). Severity: the higher of the two. Text: the second look's when it rated the event at least
    as high as the first model itself did - a floor is a fact, not the first model's judgement - else
    the first verdict's."""
    if not second:
        return first
    if own is _UNSET:
        own = first[0]
    sev = second[0] if SEV_RANK.get(second[0], -1) > SEV_RANK.get(first[0], -1) else first[0]
    if SEV_RANK.get(second[0], -1) >= SEV_RANK.get(own, -1):
        return (sev, second[1], second[2])
    return (sev, first[1], first[2])


# ------------------------------------------------------------------ delivery
# Public edition: with no PUSH_URL a push is printed to standard output.  With one it is posted to a self-hosted
# message gateway on the local network, as the private agent does.
PUSH_URL = CFG.get("push_url", "")
PUSH_FROM = CFG.get("push_from", "")     # the sending account
PUSH_TO = CFG.get("push_to", [])         # the recipients
NOTIFY_MIN = "URGENT"                 # immediate push floor
DEDUPE_HOURS = 12                     # same item, same severity: stay quiet

IGNORE_KEYS = ()                      # key prefixes that never push (things that come and go by design)
SEV_RANK = {"INFO": 0, "WARNING": 1, "URGENT": 2, "CRITICAL": 3}
SEV_ICON = {"INFO": "i", "WARNING": "!", "URGENT": "!!", "CRITICAL": "!!!"}


def push_ready():
    """True only if an account is actually linked. Never raises."""
    if not PUSH_URL:
        return True          # standard output is always there
    try:
        req = urllib.request.Request(PUSH_URL + "/v1/accounts")
        with urllib.request.urlopen(req, timeout=10) as r:
            return bool(json.loads(r.read().decode() or "[]"))
    except Exception:
        return False


def push_send(text, styled=False):
    """styled=True enables text styles: **bold**, `monospace` (a backtick
    pair may span lines, which is how the daily tables keep their columns)."""
    if not PUSH_URL:
        print("----- push -----\n%s\n----------------" % text)
        return True
    payload = {"message": text, "number": PUSH_FROM, "recipients": PUSH_TO}
    if styled:
        payload["text_mode"] = "styled"
    body = json.dumps(payload).encode()
    req = urllib.request.Request(PUSH_URL + "/v2/send", data=body,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return 200 <= r.status < 300
    except Exception as e:
        print("        push failed: %s" % str(e)[:120])
        return False


def migrate(db):
    """v2.14: the live notifications table predates the tag column (CREATE TABLE IF NOT EXISTS does not
    add it). Older code ignores the column, so a rollback to v2.13 still works on the same database."""
    if "tag" not in [r[1] for r in db.execute("PRAGMA table_info(notifications)")]:
        try:
            db.execute("ALTER TABLE notifications ADD COLUMN tag TEXT DEFAULT ''")
            db.commit()
        except sqlite3.OperationalError:
            # "duplicate column": another run added it a moment ago. Anything else (a locked database) has to
            # stop this run here, before an event is rated: a push made without the column would be lost.
            if "tag" not in [r[1] for r in db.execute("PRAGMA table_info(notifications)")]:
                raise


# How strong a rule-set action is. The same item at the same severity is pushed again inside the window only
# when the action got stronger: DEGRADED then FAULTED pushes twice, the way back down stays quiet.
# "zfs-marked" ranks with a model's own advice: it orders nothing stronger than "look first", so it is no reason for a
# second push inside the window (a member newly marked is pushed by vdev_rule, whose tag names the members).
TAG_RANK = {"": 0, "zfs-marked": 0, "margin-none": 1, "margin-exceeded": 2, "resilver-running": 3, "degraded-flagged": 3, "pool-down": 4}


def already_notified(db, host, kind, key, sev, tag=""):
    """Suppress a repeat of the same finding inside the dedupe window.

    Without this, one flapping condition empties the phone battery and trains
    the operator to ignore the channel - which is worse than no alerting.
    A repeat = the same item, the same severity, and an action at least as strong (TAG_RANK) already sent.
    A tag may carry a detail after '#' (the vdev rule names the members out): another detail is another finding.
    """
    cutoff = (datetime.datetime.now()
              - datetime.timedelta(hours=DEDUPE_HOURS)).isoformat(timespec="seconds")
    base, _, detail = (tag or "").partition("#")
    for (t,) in db.execute(
            "SELECT COALESCE(tag,'') FROM notifications WHERE host=? AND kind=? AND key=? "
            "AND severity=? AND ts>?", (host, kind, key, sev, cutoff)):
        b, _, d = t.partition("#")
        if d == detail and TAG_RANK.get(b, 0) >= TAG_RANK.get(base, 0):
            return True
    return False


def notify(db, host, kind, key, sev, meaning, action, tag=""):
    """Push one finding, if it clears the severity floor and dedupe window. tag = the name of a rule-set
    action (FIXED_ACTION_TAG); see already_notified() for what counts as a repeat."""
    if any(key.startswith(x) for x in IGNORE_KEYS):
        return False
    if SEV_RANK.get(sev, 0) < SEV_RANK[NOTIFY_MIN]:
        return False
    if already_notified(db, host, kind, key, sev, tag):
        return False
    if not push_ready():
        print("        sender not ready - alert not sent (%s %s/%s)" % (sev, kind, key))
        return False
    text = "%s %s - %s\n%s\n\nAction: %s" % (
        SEV_ICON.get(sev, ""), sev, host, (meaning or "")[:400], (action or "-")[:250])
    if push_send(text):
        db.execute("INSERT INTO notifications(ts,host,kind,key,severity,tag) "
                   "VALUES(?,?,?,?,?,?)", (now(), host, kind, key, sev, tag or ""))
        db.commit()
        print("        NOTIFIED %s %s/%s" % (sev, kind, key))
        return True
    return False


ATTN_MAX = 8      # v2.35: lines of the daily check's Needs attention list; more = one "+N more: <devices>" line after them
ATTN_COLS = 60    # each Needs attention line is cut here after "! "


def heartbeat(db):
    """Daily proof-of-life.

    Renders whatever facts exist rather than a fixed set of hand-picked ones.
    An earlier version only knew how to print the hosts I had in mind when I
    wrote it, and silently dropped the rest - including the single most
    actionable thing it had collected.
    """
    cur = db.cursor()
    f = {}
    for host, kind, key, val in cur.execute("SELECT host,kind,key,value FROM facts").fetchall():
        f.setdefault(host, {})[(kind, key)] = val

    # Facts that mean "something is wrong" rather than "here is a number".
    def problems(d, host):
        out = []
        for (kind, key), v in sorted(d.items()):
            if kind == "pool" and v != "ONLINE":
                out.append("pool %s is %s" % (key, v))
            elif kind == "hw" and key == "health" and v != "OK":
                out.append("hardware: %s" % v)
            elif kind == "hw" and key == "ilo" and v != "OK":
                out.append("iLO %s" % v)
            elif kind == "alert" and v.startswith(("CRITICAL", "URGENT", "WARNING")):
                out.append("alert: %s" % v[:80])
            elif kind == "ups" and key == "reachable" and v != "yes" and ("ups", "model") in d:
                out.append("UNREACHABLE over %s (answered before)" % ("NUT" if host in NUT_UPS else "SNMP"))
            elif kind == "ups" and key == "status" and v != "online":
                out.append("UPS is %s" % v)
            elif kind == "ups" and key == "battery_status" and v in ("LOW", "REPLACE"):
                out.append("battery %s" % v)
            elif kind == "ups" and key == "alarm":
                out.append("UPS alarm: %s" % v[:50])
            elif kind == "nvme" and nvme_bad(v):
                out.append("nvme %s: %s" % (d.get(("devname", key)) or key, nvme_bad(v)[0].replace("critical warning: ", "")))
        return out

    MONO_BLOCK = True   # one backtick pair per table (variant A); False = per line (variant B)
    def mono(lines):
        lines = [l.rstrip() for l in lines]
        return ("`" + "\n".join(lines) + "`") if MONO_BLOCK else "\n".join("`%s`" % l for l in lines)
    def short_host(h):
        return HOST_LABELS.get(h, h)[:13]
    def short_pool(p):
        return p[:8]
    def short_scan(v):
        # "RESILVER SCANNING 60%" / "SCRUB FINISHED 100%" -> "resilver 60%" / "" when finished
        parts = (v or "").split()
        if len(parts) < 3 or "SCANNING" not in v.upper():
            return ""
        return "%s %s" % (parts[0].lower(), parts[-1])

    probs_all, host_rows, pool_rows, ups_rows = [], [], [], []
    for host in sorted(f):
        d = f[host]
        probs = problems(d, host)
        probs_all += ["%s: %s" % (short_host(host), p) for p in probs]
        ups = {k[1]: v for k, v in d.items() if k[0] == "ups"}
        if ups:
            label = UPS_LABELS.get(host, host.replace("ups-", ""))
            if ups.get("reachable") == "yes":
                ups_rows.append("%-12s %-7s %4s %4s %4s" % (label[:12], ups.get("status", "?").replace("on-battery", "on-batt")[:7],
                                                        ups.get("load", "?").rstrip("+"), ups.get("battery", "?").rstrip("+"), ups.get("input_v", "?")))
            else:
                ups_rows.append("%-12s no %s answer" % (label[:12], "NUT" if host in NUT_UPS else "SNMP"))
            continue
        pools = {k[1]: v for k, v in d.items() if k[0] == "pool"}
        cap = {k[1]: v for k, v in d.items() if k[0] == "capacity"}
        scan = {k[1]: v for k, v in d.items() if k[0] == "scan"}
        for p in sorted(pools):
            pool_rows.append("%-8s %4s  %s %s" % (short_pool(p), cap.get(p, "?"), pools[p], short_scan(scan.get(p, ""))))
        bits = []
        if d.get(("hw", "power")) == "Off":
            bits.append("off")
        status = "ATTN (see above)" if probs else "ok"
        host_rows.append("%-13s %s" % (short_host(host), (status + ("; " if bits else "") + ", ".join(bits))[:23]))

    day = (datetime.datetime.now() - datetime.timedelta(days=1)).isoformat(timespec="seconds")
    ev = cur.execute("SELECT COUNT(*) FROM events WHERE ts>?", (day,)).fetchone()[0]
    nt = cur.execute("SELECT COUNT(*) FROM notifications WHERE ts>?", (day,)).fetchone()[0]
    un = cur.execute("SELECT COUNT(*) FROM events WHERE analyzed=0").fetchone()[0]

    parts = ["**Daily check** " + datetime.datetime.now().strftime("%a %d %b %H:%M")]
    if probs_all:
        lines = ["! " + p[:ATTN_COLS] for p in probs_all[:ATTN_MAX]]
        rest = probs_all[ATTN_MAX:]
        if rest:          # v2.35: never cut silently (a 9th line was once dropped without a trace)
            names = []
            for p in rest:
                n = p.split(": ", 1)[0]
                if n not in names:
                    names.append(n)
            lines.append(("! +%d more: %s" % (len(rest), ", ".join(names)))[:62])
        parts.append("**Needs attention**\n" + "\n".join(lines))
    parts.append("**Hosts**\n" + mono(["%-13s %s" % ("HOST", "STATUS")] + host_rows))
    if pool_rows:
        parts.append("**Pools**\n" + mono(["%-8s %4s  %s" % ("POOL", "USED", "STATE")] + pool_rows))
    if ups_rows:
        parts.append("**UPS**\n" + mono(["%-12s %-7s %4s %4s %4s" % ("UPS", "STATE", "LOAD", "BATT", "IN")] + ups_rows))
    tail = "24h: %d changes, %d alert%s sent" % (ev, nt, "" if nt == 1 else "s")
    if un:
        tail += " · %d awaiting analysis" % un
    if not gpu_available():
        tail += " · GPU absent, analysis paused"
    parts.append(tail)
    body = "\n\n".join(parts)
    sent = push_ready() and push_send(body, styled=True)
    if PUSH_URL:
        sys.stdout.write(("SENT\n" if sent else "NOT SENT\n") + body + "\n")
    sys.stdout.flush()


def gpu_available():
    """True only if a GPU actually enumerates.

    When the GPU drops off the bus, the model server happily serves the model from CPU at
    roughly 1/20th the speed while pinning most CPU cores. Recording events without
    analysing them is strictly better than that.
    """
    out = sh(GPU_CHECK_CMD, timeout=20) if GPU_CHECK_CMD else None
    return bool(out and "GPU 0" in out)


# ---- fact card: hand the model computed facts, most important first ----
"""Fact card.

Rules compute, models judge. Every field is either a fact from the DB or a
deterministic derivation from facts; nothing here guesses.
"""

PARITY = {"RAIDZ1": 1, "RAIDZ2": 2, "RAIDZ3": 3}
FIELDS = ("EVENT", "IMPACT", "DATA_AT_RISK", "IN_PROGRESS", "HISTORY", "CONTEXT", "QUESTION")


def _facts(db, host, kind):
    return dict(db.execute("SELECT key,value FROM facts WHERE host=? AND kind=?", (host, kind)).fetchall())


def parse_smart(v):
    d = {}
    for m in re.finditer(r"(\w+)=(\S+)", v or ""):
        d[m.group(1)] = m.group(2)
    for k in ("realloc", "pending", "uncorr", "offline_uncorr", "crc"):
        try: d[k] = int(d.get(k, 0))
        except ValueError: d[k] = 0
    return d


SMART_FAIL_KEYS = ("realloc", "pending", "uncorr", "offline_uncorr")   # the failure-predicting set


def smart_bad(v):
    d = parse_smart(v)
    reasons = []
    if d["pending"] > 0: reasons.append("%d pending" % d["pending"])
    if d["realloc"] > 0: reasons.append("%d reallocated" % d["realloc"])
    if d["uncorr"] > 0: reasons.append("%d reported uncorrectable (replace trigger)" % d["uncorr"])
    if d["offline_uncorr"] > 0: reasons.append("%d offline uncorrectable" % d["offline_uncorr"])
    if "selftest" in d and "fail" in d["selftest"].lower(): reasons.append("self-test failed")
    return reasons


def disk_label(db, host, serial):
    v = _facts(db, host, "disk").get(serial, "")
    dev = _facts(db, host, "devname").get(serial)
    model = re.sub(r"\s+pool=\S+$", "", v or "").strip()
    return "%s%s serial %s" % ((dev + " ") if dev else "", model or "?", serial)


VDEV_RE = re.compile(r"(\S+) n=(\d+) members=(.*?)(?: out=(\S+))?(?: deg=(\S+))?$")


def parse_vdev(val):
    """(type, member slots, slot groups, labels out of service, labels ZFS marks DEGRADED) or None.
    '<TYPE> n=<slots> members=<groups>[ out=<labels>][ deg=<labels>]'. A group is one member slot: one label,
    or the disks that share a slot while it is being replaced or covered by a spare, joined by '+'."""
    m = VDEV_RE.match(val or "")
    if not m:
        return None
    split = lambda t: [x for x in (t or "").split(",") if x]
    return (m.group(1), int(m.group(2)), [g.split("+") for g in split(m.group(3))], split(m.group(4)), split(m.group(5)))


def vdev_members(pv):
    return [d for g in pv[2] for d in g]


def vdev_slots(pv):
    """The slots of a parsed vdev record as (lost, rebuilding, serving). lost = out of service and no other
    disk in the slot is in service; rebuilding = out, but a second disk in the slot is in service (the
    replacement, resilvering) - no redundancy yet, and not a new loss; serving = in service. A label after
    out= that no slot lists (a record written by hand or by an older draft) is one more lost slot."""
    lost, rebuilding, serving = [], [], []
    for g in pv[2]:
        if any(d in pv[3] for d in g):
            (rebuilding if any(d not in pv[3] for d in g) else lost).append(g)
        else:
            serving.append(g)
    listed = vdev_members(pv)
    return lost + [[x] for x in pv[3] if x not in listed], rebuilding, serving


def vdev_of(db, host, serial):
    for key, val in _facts(db, host, "vdev").items():
        pv = parse_vdev(val)
        if pv and serial in vdev_members(pv):
            pool, vname = key.split("/", 1)
            return pool, vname, pv[0], vdev_members(pv)
    return None


def former_pool(db, host, serial):
    """The pool a disk was a member of when it dropped out of the vdev facts. That happens to every
    member when its pool is not imported (topology null) and to a member that became unreachable,
    so vdev_of() finds nothing for exactly the disks of a pool that just went down.
    Read from the disk's own recorded changes, newest first; None if it never left a pool."""
    for old, new in db.execute("SELECT old_value, new_value FROM events WHERE host=? AND kind='disk' AND key=? "
                               "ORDER BY id DESC LIMIT 20", (host, serial)):
        if _pool_of(new) not in (None, "-"):
            return None
        if _pool_of(old) not in (None, "-"):
            return _pool_of(old)
    return None


def troubled_pool_of(db, host, serial):
    """(pool, state) when the disk's former pool is not ONLINE now, else None."""
    was = former_pool(db, host, serial)
    state = str(_facts(db, host, "pool").get(was, "")).upper() if was else ""
    return (was, state) if state and state != "ONLINE" else None


def parity(vtype, n):
    if vtype in PARITY: return PARITY[vtype]
    if vtype == "MIRROR": return max(n - 1, 0)
    return 0


def failing_in(db, host, serials):
    smart, nvme = _facts(db, host, "smart"), _facts(db, host, "nvme")
    flags = lambda s: smart_bad(smart.get(s, "")) + nvme_bad(nvme.get(s, ""))
    return [(s, flags(s)) for s in serials if flags(s)]


def failing_hard(db, host, serials):
    """Members whose own health data says they are failing: what the margin counts. An NVMe that is only
    hot, past 90 % of its rated wear, or gave no health data for one run is watch-level (nvme_rule rates
    those WARNING) and does not count against the margin."""
    smart, nvme = _facts(db, host, "smart"), _facts(db, host, "nvme")
    out = []
    for s in serials:
        v = nvme.get(s, "")
        hard = smart_bad(smart.get(s, ""))
        if v and v != "unreadable" and (nvme_urgent(v) or parse_nvme(v).get("media_err", 0) > 0):
            hard = hard + nvme_bad(v)
        if hard:
            out.append((s, hard))
    return out


DEG_WHY = "marked DEGRADED by ZFS (too many errors) but still in service"


def vdev_states(db, host, pool):
    """One record per vdev of the pool. margin = slots it can lose by layout, minus slots out of service,
    minus slots in service that hold a failing disk (failing_hard, or marked DEGRADED by ZFS). Each slot
    counts once: a slot that is out is not also counted for a failing disk in it."""
    res = []
    for key, val in _facts(db, host, "vdev").items():
        if key.split("/", 1)[0] != pool: continue
        pv = parse_vdev(val)
        if not pv: continue
        vtype, n, groups, out, deg = pv
        lost, rebuilding, serving = vdev_slots(pv)
        bad, watch, n_fail, n_zfs = [], [], 0, 0
        for g in serving:
            hard = dict(failing_hard(db, host, g))
            why = [(d, list(hard.get(d, [])) + ([DEG_WHY] if d in deg else [])) for d in g]
            hit = [(d, w) for d, w in why if w]
            bad += hit
            n_fail += 1 if hit else 0
            # the slot's only failure sign is ZFS's own mark: no disk in it has a SMART or NVMe flag of its own
            n_zfs += 1 if hit and not failing_in(db, host, g) else 0
            watch += failing_in(db, host, [d for d, w in why if not w])
        n_out = len(lost) + len(rebuilding)
        res.append({"name": key.split("/", 1)[1], "type": vtype, "n": n, "out": out, "n_out": n_out, "rebuilding": len(rebuilding),
                    "deg": [d for d in deg if d not in out], "bad": bad, "n_fail": n_fail, "n_zfs": n_zfs, "watch": watch,
                    "margin": parity(vtype, n) - n_out - n_fail, "redundant": parity(vtype, n) > 0})
    return res


def out_label(db, host, label):
    """A member as the owner can find it: device name, model and the serial printed on the drive."""
    if label == "?": return "not identified"
    if label.startswith("guid-"): return "not identified (ZFS guid ...%s)" % label[5:]
    lab = disk_label(db, host, label)
    return ("serial " + label) if lab.startswith("? serial") else lab


def pool_impact(db, host, pool):
    """One line per vdev of the pool: members out of service and failing members vs parity."""
    lines = []
    short = lambda pairs: "; ".join("%s (%s)" % (disk_label(db, host, d).split(" serial")[0], ", ".join(r)) for d, r in pairs)
    for v in vdev_states(db, host, pool):
        margin = v["margin"]
        if v["n_out"] > parity(v["type"], v["n"]): verdict = "EXCEEDED — more members are out of service than the vdev can lose"
        elif margin < 0:  verdict = "EXCEEDED — if the flagged disks fail outright the vdev is lost"
        elif margin == 0: verdict = "NONE — one more member failure loses the vdev"
        else:             verdict = "%d more failure%s tolerated" % (margin, "" if margin == 1 else "s")
        members = "%d members" % v["n"]
        if v["n_out"]:
            members += ", %d OUT of service: %s%s" % (v["n_out"], ", ".join(out_label(db, host, x) for x in v["out"]),
                                                     " (%d of these slots being rebuilt)" % v["rebuilding"] if v["rebuilding"] else "")
        # With a member out, say plainly that the failing ones are other disks: a model otherwise merges the two.
        line = "vdev %s (%s, %s): %s %d -> %s; parity margin %s" % (
            v["name"], v["type"], members, "of the members still in service, failing" if v["n_out"] else "failing",
            len(v["bad"]), short(v["bad"]) or "none", verdict)
        if v["watch"]:
            line += "; watch-level, not counted as failing: " + short(v["watch"])
        lines.append(line)
    return lines


def data_at_risk(db, host, pool):
    cap = _facts(db, host, "capacity").get(pool)
    state = _facts(db, host, "pool").get(pool, "?")
    if any(x in str(state).upper() for x in POOL_DOWN):
        # The figure is the last one read before the pool went down (a 0% may be v2.13's "could not read").
        return "unknown — pool is %s and cannot be read%s" % (state, "" if cap in (None, "0%") else " (last reading: %s used)" % cap)
    if cap is None: return "unknown"
    try: pct = int(cap.rstrip("%"))
    except ValueError: return "%s used, pool %s" % (cap, state)
    return ("none — pool empty" if pct == 0 else "%d%% of pool used" % pct) + ", pool %s" % state


def in_progress(db, host, pool):
    s = _facts(db, host, "scanstate").get(pool) or _facts(db, host, "scan").get(pool, "")
    if not s or "SCANNING" not in s.upper(): return "nothing (no scrub/resilver running)"     # FINISHED, CANCELED, PAUSED
    return s


def resilver_running(db, host, pool):
    """True only while a RESILVER is scanning. A scrub is a check: it gives no redundancy back."""
    return in_progress(db, host, pool).upper().startswith("RESILVER")


def active_notes(db, host):
    today = datetime.date.today().isoformat()
    return db.execute("SELECT text, until FROM notes WHERE (host=? OR host='*') AND until>=? ORDER BY id DESC",
                      (host, today)).fetchall()


def card_history(db, host, kind, key, before_id):
    rows = db.execute(
        "SELECT e.event,a.severity,a.action,o.note FROM events e "
        "LEFT JOIN analyses a ON a.event_id=e.id LEFT JOIN outcomes o ON o.event_id=e.id "
        "WHERE e.host=? AND e.kind=? AND e.key=? AND e.id<? ORDER BY e.id DESC LIMIT 6",
        (host, kind, key, before_id)).fetchall()
    if not rows: return "first occurrence for this item"
    n = db.execute("SELECT COUNT(*) FROM events WHERE host=? AND kind=? AND key=? AND id<?", (host, kind, key, before_id)).fetchone()[0]
    ev, sev, act, note = rows[0]
    routine = n >= 5 and all((r[2] or "none").strip().lower() == "none" for r in rows)
    s = "seen %d time%s before; last assessed %s, advised: %s" % (n, "" if n == 1 else "s", sev or "-", (act or "-")[:80])
    if routine:
        s = "ROUTINE — recurring change, no action was ever needed (%d prior occurrences); " % n + s
    notes = [r[3] for r in rows if r[3]]
    if notes: s += " | operator outcome: " + notes[0][:160]
    return s


def build_card(db, host, kind, key, event, old, new, ts, before_id):
    c = {f: None for f in FIELDS}
    change = "%s: %s -> %s" % (event, (old or "(none)")[:80], (new or "(disappeared)")[:80])
    pool = None
    if kind in ("smart", "disk"):
        label = disk_label(db, host, key)
        c["EVENT"] = "disk %s — %s" % (label, change)
        if kind == "smart":
            o, n = parse_smart(old), parse_smart(new)
            if o["realloc"] == n["realloc"] and o["pending"] == n["pending"]:
                c["EVENT"] += " [NO MATERIAL CHANGE in failure-predicting attributes]"
        vd = vdev_of(db, host, key)
        if vd:
            pool = vd[0]
            c["IMPACT"] = "member of %s; " % pool + "; ".join(pool_impact(db, host, pool))
        else:
            tp = troubled_pool_of(db, host, key)
            if tp:
                pool = tp[0]
                c["IMPACT"] = ("last recorded as a member of pool %s, which is %s now — it may be the member that "
                               "dropped out; " % tp + ("; ".join(pool_impact(db, host, pool)) or "no vdev facts recorded"))
            else:
                c["IMPACT"] = "disk is not a member of any pool (spare/unused) — no data depends on it"
    elif kind in ("pool", "capacity", "scan", "scanstate"):
        pool = key
        c["EVENT"] = "pool %s %s — %s" % (pool, kind, change)
        c["IMPACT"] = "; ".join(pool_impact(db, host, pool)) or "no vdev facts recorded"
        if kind == "capacity":
            try: pct = int((new or "0").rstrip("%"))
            except ValueError: pct = 0
            level = "ABOVE the 90% urgent threshold" if pct >= 90 else "ABOVE the 80% warning threshold" if pct >= 80 else "below all thresholds (warn 80%, urgent 90%)"
            c["IMPACT"] = "capacity %d%% — %s; " % (pct, level) + c["IMPACT"]
    elif kind == "alert":
        c["EVENT"] = "TrueNAS alert — %s" % change
        m = re.search(r"Pool (\S+) state", (new or old or ""))
        if m:
            pool = m.group(1); c["IMPACT"] = "; ".join(pool_impact(db, host, pool))
    elif kind == "ups":
        c["EVENT"] = "UPS %s — %s" % (key, change)
        u = _facts(db, host, "ups")
        c["IMPACT"] = "status %s, load %s, battery %s" % (u.get("status", "?"), u.get("load", "?"), u.get("battery", "?"))
    else:
        c["EVENT"] = "%s %s — %s" % (kind, key, change)
    if pool:
        c["DATA_AT_RISK"] = data_at_risk(db, host, pool)
        c["IN_PROGRESS"] = in_progress(db, host, pool)
    c["HISTORY"] = card_history(db, host, kind, key, before_id)
    rel = db.execute("SELECT kind,value FROM facts WHERE host=? AND key=? AND kind<>? ORDER BY kind", (host, key, kind)).fetchall()
    c["CONTEXT"] = "; ".join("%s=%s" % (k, str(v)[:60]) for k, v in rel) or "none"
    notes = active_notes(db, host)
    if notes:
        c["CONTEXT"] = "PLANNED (operator note): " + " | ".join("%s (until %s)" % (t[:200], u) for t, u in notes[:3]) + "; " + c["CONTEXT"]
    c["QUESTION"] = "Severity per the rubric and the single next action. Do not advise starting anything listed under IN_PROGRESS."
    return "\n".join("%-13s%s" % (f, c[f]) for f in FIELDS if c[f])


def nvme_rule(db, host, key, ev, old, new):
    who = disk_label(db, host, key)
    reasons = nvme_bad(new)
    if new == "unreadable":
        return ("WARNING", "NVMe drive %s is present but gives no health data." % who,
                "Check the drive and its slot; see whether its pool reports errors.")
    d = parse_nvme(new)
    state = "no critical warning, spare capacity %d%% (threshold %d%%), wear %d%%, %d media errors" % (
        d.get("spare", 0), d.get("thr", 0), d.get("used", 0), d.get("media_err", 0))
    if not reasons:
        return ("INFO", "NVMe drive %s is healthy: %s.%s" % (who, state, "" if ev == "appeared" else " Was: %s." % old), "none")
    if nvme_urgent(new):
        return ("URGENT", "NVMe drive %s reports it is failing: %s." % (who, "; ".join(reasons)),
                "Replace this drive; check that its pool's other mirror half is healthy first.")
    return ("WARNING", "NVMe drive %s needs attention: %s.%s" % (who, "; ".join(reasons), "" if ev == "appeared" else " Was: %s." % old),
            "Watch this drive and plan its replacement; check its pool for errors.")


def _pool_pushed_at_or_above(db, host, pool, sev):
    """True when a push for the pool itself sits in the dedupe window at severity sev or higher."""
    return any(already_notified(db, host, "pool", pool, s, "") for s in SEV_RANK if SEV_RANK[s] >= SEV_RANK[sev])


def _pool_event_covers(db, host, pool, eid):
    """True when the pool's own change of state was recorded in the same check as event eid AND that pool
    event is certain to be pushed: it has a severity floor (or the pool-down rule) and its dedupe slot is
    free. Then the pool's event carries the push for the incident. While a resilver runs there is no floor,
    and inside 12 hours of an earlier push the slot is taken: then the member's own rule has to push."""
    if not eid:
        return False
    r = db.execute("SELECT run_id FROM events WHERE id=?", (eid,)).fetchone()
    if not r:
        return False
    row = db.execute("SELECT event, old_value, new_value FROM events WHERE host=? AND kind='pool' AND key=? AND run_id=? "
                     "AND event IN ('appeared','changed') ORDER BY id DESC LIMIT 1", (host, pool, r[0])).fetchone()
    if not row:
        return False
    if any(x in (row[2] or "").upper() for x in POOL_DOWN):
        return True                      # CRITICAL by rule; a repeat of that inside the window was already said
    fl = severity_floor(db, host, "pool", pool, row[0], row[1], row[2])
    # The floor is only the LOWEST rating the pool event can get: the model may rate it higher, and then it is
    # the slot of that higher severity that decides. So the push counts as certain only when no push for the
    # pool sits in the window at the floor's severity or above.
    return bool(fl) and SEV_RANK.get(fl[0], 0) >= SEV_RANK[NOTIFY_MIN] and not _pool_pushed_at_or_above(db, host, pool, fl[0])


def _pool_lists_members(db, host, pool):
    """True when a vdev fact of the pool names at least one disk that is still detected."""
    disks = _facts(db, host, "disk")
    for key, val in _facts(db, host, "vdev").items():
        pv = parse_vdev(val) if key.split("/", 1)[0] == pool else None
        if pv and any(d in disks for d in vdev_members(pv)):
            return True
    return False


def _pool_not_settled(db, host, serial):
    """True when the disk is a member of a pool that is anything but ONLINE, or that is resilvering: no time
    to pull a drive for a reseat."""
    vd = vdev_of(db, host, serial)
    return bool(vd) and (str(_facts(db, host, "pool").get(vd[0], "")).upper() != "ONLINE" or resilver_running(db, host, vd[0]))


def vdev_rule(db, host, key, ev, old, new, eid=None):
    """A member newly out of service (or newly marked DEGRADED by ZFS) is a fact. When the pool's own event of
    the same check is certain to be pushed, that event reports it. Otherwise nothing does - a second member
    leaving a pool that is already DEGRADED, a member ZFS faulted while the disk is still attached, a loss
    during a resilver or inside the pool's dedupe window - so this rule pushes. WHICH members are out counts,
    not how many: one back and another out between two checks is a new loss. A slot whose replacement is
    resilvering is out of service but is not a new loss."""
    try:
        if ev == "appeared" and not old and eid:
            # The vdev facts were dropped for a check (pool.query gave nothing) and are back: "before" is the
            # record that was cleared, not nothing. A member that was already out then is not a new loss; one
            # that went out during the gap still is.
            r = db.execute("SELECT event, old_value FROM events WHERE host=? AND kind='vdev' AND key=? AND id<? "
                           "ORDER BY id DESC LIMIT 1", (host, key, eid)).fetchone()
            if r and r[0] == "cleared" and r[1]:
                old = r[1]
        po, pn = parse_vdev(old), parse_vdev(new)
        pool, vname = key.split("/", 1)
        if not pn:
            return ("INFO", "The record of vdev %s changed and could not be read: %s" % (key, (new or "")[:120]), "none")
        lost_o, reb_o, serv_o = vdev_slots(po) if po else ([], [], [])
        lost_n, reb_n, serv_n = vdev_slots(pn)
        in_service_before = set(d for g in serv_o + reb_o for d in g if d not in po[3]) if po else set()
        in_service_now = set(d for g in serv_n + reb_n for d in g if d not in pn[3])
        # A record written by v2.13 counted the disks present, so a member that was already missing shows as a
        # smaller n and is not listed. (A vdev that GREW lists a serial the old record did not have: not this.)
        legacy = bool(po) and not po[3] and not po[4] and po[1] < pn[1] and len(vdev_members(po)) == po[1] \
            and not (in_service_now - set(vdev_members(po)))
        gone_now = [d for g in lost_n for d in g]
        newly_out = gone_now if not po else [d for d in gone_now if d in in_service_before]
        if po:
            listed_before = set(vdev_members(po))
            for g in reb_n:
                if all(d in listed_before for d in g if d not in pn[3]):
                    newly_out += [d for d in g if d in pn[3] and d in in_service_before]
        now_out, was_out = len(lost_n) + len(reb_n), (pn[1] - po[1]) if legacy else len(lost_o) + len(reb_o)
        more_lost = now_out > was_out if legacy else len(lost_n) > len(lost_o)
        # newly marked DEGRADED; a member that was OUT and came back DEGRADED is an improvement, not a finding
        newly_deg = [d for d in pn[4] if d not in pn[3] and (not po or (d not in po[4] and d not in po[3]))]
        if po and newly_deg and len(pn[4]) <= len(po[4]) and len(pn[2]) == len(po[2]):
            # A label is a name, and the name can change while the member does not: when disk.query answers
            # nothing for one check, c_vdevs writes every serial as the device name, and as the serial again in
            # the next check; a member pool.query does not name is written by its guid. So with no more members
            # marked than before, a label the old record does not list, in a slot (same position) whose member
            # was already marked, is that same member - when the label is not the serial of a recorded disk, or
            # the old label was that disk's device name or no name at all. (A replaced disk has its own record.)
            listed, slot = vdev_members(po), dict((d, i) for i, g in enumerate(pn[2]) for d in g)
            disks, devs = _facts(db, host, "disk"), _facts(db, host, "devname")
            def renamed(d):
                was = [x for x in po[2][slot[d]] if x in po[4]] if d in slot else []
                return bool(was) and d not in listed and (
                    d not in disks or any(x == devs.get(d) or x == "?" or x.startswith("guid-") for x in was))
            newly_deg = [d for d in newly_deg if not renamed(d)]
        names = lambda labels: ", ".join(out_label(db, host, x) for x in labels)
        said = ("%d of its %d members out of service (%s)%s, %d before." % (
                    now_out, pn[1], names(pn[3]), ", %d of these slots being rebuilt" % len(reb_n) if reb_n else "", was_out)
                if now_out else "no member out of service, %d before." % was_out)
        if not (newly_out or more_lost or newly_deg):
            return ("INFO", "Vdev %s of pool %s: %s No member newly out of service." % (vname, pool, said), "none")
        state = str(_facts(db, host, "pool").get(pool, "")).upper()
        mine = [v for v in vdev_states(db, host, pool) if v["name"] == vname]
        margin = mine[0]["margin"] if mine else None
        pmx = pool_margin(db, host, pool)
        if margin is not None and pmx and not pmx["rebuilding"] and resilver_running(db, host, pool):
            margin -= 1                   # a member is catching up and gives no redundancy yet
        mean = "Vdev %s of pool %s: %s" % (vname, pool, said)
        if newly_out and now_out <= was_out:
            mean += " Newly out since the last check: %s." % names(newly_out)
        if pn[4]:
            mean += " Marked DEGRADED by ZFS (too many errors) but STILL IN SERVICE and holding data: %s." % names(
                [d for d in pn[4] if d not in pn[3]])
        mean += "" if margin is None else " It can lose no further member." if margin <= 0 else " It can lose %d more." % margin
        # another member out is another finding for the dedupe - and so is a member that was marked DEGRADED
        # (still in service) and is OUT now: the two lists are kept apart, "#<out>|<marked DEGRADED>"
        detail = "#" + ",".join(sorted(pn[3])) + ("|" + ",".join(sorted(pn[4])) if pn[4] else "")
        if any(x in state for x in POOL_DOWN):
            return ("WARNING", mean + " The pool is %s: the alert for the pool covers this." % state, ACTION_POOL_DOWN, "pool-down" + detail)
        look = "Run zpool status on pool %s now. Do not pull or offline any disk before you have read it." % pool
        fa = pool_fixed(db, host, pool, state)
        action = fa[0] if fa else ACTION_DEGRADED_FLAGGED if (now_out and mine and mine[0]["redundant"]) else look
        tag = FIXED_ACTION_TAG.get(action, "") + detail
        if _pool_event_covers(db, host, pool, eid):
            return ("WARNING", mean + " The pool's own state changed in the same check: its alert covers this.", action, tag)
        if state == "ONLINE" and not _pool_pushed_at_or_above(db, host, pool, NOTIFY_MIN):
            # Two readings of one check disagree (the pool was read a moment before its members): the pool's
            # own event follows in the next check and carries the push.
            return ("WARNING", mean + " The pool was still reported ONLINE in this check; its own alert follows.", look, "" + detail)
        return ("URGENT", mean, action, tag)
    except Exception as e:
        return ("WARNING", "The record of vdev %s changed (%s -> %s) and the member check failed: %s" % (
            key, (old or "")[:60], (new or "")[:60], str(e)[:80]), "Run zpool status and compare it with the pool page.")


def ups_reach_rule(db, host, old, new):
    """A UPS that does not answer its status poll, by rule. One missed poll once came out of
    v2.13 as five warnings and one URGENT push, while the unit was on mains with a full battery throughout."""
    label = UPS_LABELS.get(host, host)
    u = _facts(db, host, "ups")
    last = "status %s, battery %s, load %s, input %s, last transfer %s" % tuple(
        u.get(k, "?") for k in ("status", "battery", "load", "input_v", "last_transfer"))
    when = lambda v: (re.match(r"no since (\S+)", v or "") or [None, "?"])[1].replace("T", " ")
    if new == "yes":
        return ("INFO", "UPS %s answers its status poll again%s. Now: %s." % (
            label, " (it was silent since %s)" % when(old) if (old or "").startswith("no since") else "", last), "none")
    # A unit that was ON BATTERY when it last answered: silence after that is most likely the unit itself going
    # dark (it ran empty), not its network card, so the first missed poll is pushed. For the dedupe this is its own
    # finding ("#battery"): a plain silence pushed earlier does not hide it, and it does not hide a later plain one.
    onbatt = u.get("status") == "on-battery"
    if (new or "").startswith("no") and "min)" in new:
        return ("URGENT", "UPS %s has not answered its status poll since %s (%d+ minutes). Readings before that: %s. "
                "The agent cannot see whether it is on battery now." % (label, when(new), UPS_SILENT_MIN, last),
                "Look at UPS %s: its display and the link light of its network card. It may be off, or only its "
                "network card may have dropped off the network." % label,
                ("#battery@" if onbatt else "#") + when(new).replace(" ", "T"))
    if (new or "").startswith("no") and onbatt:
        return ("URGENT", "UPS %s did not answer its status poll at %s, and it was on battery%s when last read: %s. "
                "It may have run empty or switched off." % (
                    label, when(new), " with its battery LOW" if u.get("battery_status") == "LOW" else "", last),
                "Look at UPS %s now: its display, its input power, and what it feeds." % label,
                "#battery@" + when(new).replace(" ", "T"))
    if (new or "").startswith("no"):
        return ("WARNING", "UPS %s did not answer its status poll at %s. Readings before that: %s. One missed poll is "
                "usually the UPS's own network card; a push follows if it stays silent for %d minutes."
                % (label, when(new), last, UPS_SILENT_MIN), "none")
    return None


def _event_ts(db, eid):
    r = db.execute("SELECT ts FROM events WHERE id=?", (eid,)).fetchone() if eid else None
    return r[0] if r else now()


def nut_readings(u):
    bits = ["battery %s" % u.get("battery", "?"), "load %s" % u.get("load", "?"), "input %s" % u.get("input_v", "?")]
    if u.get("runtime"):
        bits.append("runtime %s" % u["runtime"])
    return ", ".join(bits)


def nut_open_push(db, host):
    """The newest urgent push about this unit's state (kind ups) that no all-clear has answered yet: (ts, tag), or None."""
    clear = db.execute("SELECT max(ts) FROM notifications WHERE host=? AND kind='ups' AND tag LIKE '#clear@%'",
                       (host,)).fetchone()[0] or ""
    return db.execute("SELECT ts, tag FROM notifications WHERE host=? AND kind='ups' AND severity IN ('URGENT','CRITICAL') "
                      "AND ts > ? ORDER BY ts DESC LIMIT 1", (host, clear)).fetchone()


def nut_reach_rule(db, host, ev, old, new, u, ts):
    cfg = NUT_UPS[host]
    name, seen = cfg["name"], ts[11:16]
    last = "status %s, %s" % (u.get("status", "?"), nut_readings(u))
    when = lambda v: (re.match(r"no since (\S+)", v or "") or [None, "?"])[1].replace("T", " ")
    if ev == "cleared":
        return ("INFO", "%s: not watched any more." % name, "none")
    if new == "yes":
        if ev == "appeared":
            return ("INFO", "%s can be read through %s." % (name, cfg["via"]), "none")
        return ("INFO", "%s can be read again%s. Now: %s." % (
            name, " (it could not be read since %s)" % when(old) if (old or "").startswith("no since") else "", last), "none")
    if not (new or "").startswith("no"):
        return ("INFO", "%s: read state %s (was %s)." % (name, new, old or "-"), "none")
    # A unit that was ON BATTERY when it was last read: silence after that is most likely the unit itself going dark
    # (it ran empty), so the first failed read is pushed ("#battery@": its own finding, as for the SNMP cards).
    if u.get("status") == "on-battery":
        return ("URGENT", "%s could not be read at %s, and it was on battery when last read: %s. It may have run empty "
                "or switched off." % (name, seen, last), "Check the power at %s now." % cfg["where"],
                "#battery@" + when(new).replace(" ", "T"))
    if "min)" in new:
        return ("URGENT", "%s could not be read through %s since %s (%d+ minutes). Readings before that: %s. The agent "
                "cannot see whether it is on battery now." % (name, cfg["via"], when(new), UPS_SILENT_MIN, last),
                cfg["fix"], "#silent@" + when(new).replace(" ", "T"))
    return ("WARNING", "%s could not be read through %s at %s. Readings before that: %s. A push follows if it stays "
            "unreadable for %d minutes." % (name, cfg["via"], seen, last, UPS_SILENT_MIN), "none")


def nut_ups_rule(db, host, kind, key, ev, old, new, eid=None):
    """v2.36: every event of a UPS_RULED unit, by rule - a UPS state needs no judgement (v2.37: the SNMP cards
    too).  URGENT (pushed, any hour): on battery, output OFF or asleep, forced shutdown, battery LOW, load >= 85 %,
    unreadable for UPS_SILENT_MIN minutes (at once if it was on battery).  A new on-battery reading while the last push
    about the unit was an on-battery one and no all-clear has gone out since is the same outage: recorded, not pushed
    again.  WARNING (recorded): bypass, battery to replace, an alarm, load >= 70 %, one failed read, rebooting.  INFO: the rest."""
    cfg, ts = UPS_RULED[host], _event_ts(db, eid)
    name, seen, feeds = cfg["name"], ts[11:16], cfg.get("feeds")
    u = _facts(db, host, "ups")
    now_ = "Now: %s." % nut_readings(u)
    if kind == "alert":
        if key == "ups_load" and ev in ("appeared", "changed") and (new or "").startswith(("URGENT", "WARNING")):
            # one push per 12 h (DEDUPE_HOURS): the value carries the exact percent and changes from run to run
            return (new.split(":", 1)[0], "%s carries %s (seen %s).%s" % (name, new.split(": ", 1)[-1], seen,
                    " It feeds %s." % feeds if feeds else ""), "Move some of the load off %s before it overloads." % name, "#load")
        if key == "ups_status":
            return ("INFO", "%s: %s (its status reading carries any push)." % (name, new or "status alert gone"), "none")
        return ("INFO", "%s: %s %s (%s -> %s)." % (name, key, ev, old or "-", new or "-"), "none")
    if key == "reachable":
        if host in NUT_UPS:
            return nut_reach_rule(db, host, ev, old, new, u, ts)
        rv = ups_reach_rule(db, host, old, new) if ev == "changed" else None
        return rv or ("INFO", "%s: status poll %s (%s -> %s)." % (name, ev, old or "-", new or "-"), "none")
    if key == "status":
        if ev == "cleared":
            return ("INFO", "%s: no status on file any more (it was %s)." % (name, old), "none")
        if new == "online":
            if ev == "appeared":
                return ("INFO", "%s is watched by the agent from now on, read through %s. %s" % (name, cfg["via"], now_), "none")
            return ("INFO", "%s is on mains again (seen %s; it was %s). %s" % (name, seen, old, now_), "none")
        if new == "on-battery":
            meaning = "%s is on battery (seen %s). %s%s%s" % (
                name, seen, now_, " It feeds %s." % feeds if feeds else "", " " + cfg["note"] if cfg.get("note") else "")
            action = "Check the power at %s." % cfg["where"]
            op = nut_open_push(db, host)
            if op and (op[1] or "").startswith(("#onbatt@", "#battery@")):
                return ("WARNING", meaning + " Not pushed again: the push of %s covers this outage (no all-clear since)."
                        % op[0][11:16], action, "#onbatt@" + ts)
            return ("URGENT", meaning, action, "#onbatt@" + ts)
        if new in UPS_OFF_STATES:
            meaning = "%s reports its output %s (seen %s): nothing it feeds has power%s. %s" % (
                name, "OFF" if new == "OFF" else "off (%s)" % new, seen, " (%s)" % feeds if feeds else "", now_)
            action = "Check %s at %s." % (name, cfg["where"])
            op = nut_open_push(db, host)
            if op and (op[1] or "").startswith("#off@"):       # OFF, then asleep: the same episode, one push
                return ("WARNING", meaning + " Not pushed again: the push of %s covers it (no all-clear since)." % op[0][11:16],
                        action, "#off@" + ts)
            return ("URGENT", meaning, action, "#off@" + ts)
        if new == "forced-shutdown":
            return ("URGENT", "%s: its UPS server has ordered the computers on it to shut down (seen %s). %s" % (name, seen, now_),
                    "Check the power at %s." % cfg["where"], "#fsd@" + ts)
        if new in UPS_BYPASS_STATES:
            return ("WARNING", "%s is on bypass%s (seen %s): what it feeds%s runs straight from the wall, without battery "
                    "protection. %s" % (name, " after a hardware fault" if new == "hardware-failure-bypass" else "", seen,
                                        " (%s)" % feeds if feeds else "", now_),
                    "Look at %s itself: a UPS goes on bypass after an overload or a fault." % name)
        if new in UPS_QUIET_STATES:
            return ("INFO", "%s: %s (seen %s) - it corrects the mains voltage itself; what it feeds stays protected. %s"
                    % (name, new, seen, now_), "none")
        return ("WARNING", "%s reports the status '%s' (seen %s). %s" % (name, new, seen, now_), "Look at %s itself." % name)
    if key == "battery_status":
        if new == "LOW":
            return ("URGENT", "%s reports its battery LOW (seen %s): what it feeds goes dark when it is empty. %s" % (name, seen, now_),
                    "Check the power at %s now." % cfg["where"], "#low@" + ts)
        if new == "REPLACE":
            return ("WARNING", "%s asks for a new battery (seen %s). %s" % (name, seen, now_), "Plan a battery replacement for %s." % name)
        return ("INFO", "%s battery status %s (was %s)." % (name, new or "-", old or "-"), "none")
    if key == "alarm":
        if ev == "cleared":
            return ("INFO", "%s: its alarm '%s' is gone." % (name, old), "none")
        return ("WARNING", "%s reports an alarm: %s (seen %s). %s" % (name, new, seen, now_), "Look at %s itself." % name)
    if key == "last_transfer" and ev == "changed":
        return ("INFO", "%s: the reason of its last switch to battery is now '%s' (was '%s'), so it switched at least once "
                "since the last read. %s" % (name, new, old, now_), "none")
    # readings (load / battery / input_v / runtime / model): recorded, shown in the daily check
    return ("INFO", "%s %s: %s -> %s." % (name, key.replace("_", " "), old or "(none)", new or "(none)"), "none")


def ups_back_step(db, now_dt=None):
    """v2.36: after an urgent push about a NUT_UPS unit's state (on battery, OFF, forced shutdown, battery LOW,
    unreadable), ONE all-clear message once the unit has been normal - read, on mains, battery normal - for NUT_CLEAR_MIN
    minutes; sent at the first run after that (normally the next 15-minute run).  Without it the last word on the phone
    would stay "on battery".  Returns the units it went out for (text for the run log), or None."""
    now_dt = now_dt or datetime.datetime.now()
    sent = []
    for host in UPS_RULED:                 # v2.37: the SNMP cards too
        u = _facts(db, host, "ups")
        if (u.get("reachable"), u.get("status")) != ("yes", "online") or u.get("battery_status") == "LOW":
            continue
        op = nut_open_push(db, host)
        if not op:
            continue
        since = db.execute("SELECT max(ts) FROM events WHERE host=? AND kind='ups' AND key IN ('status','reachable','battery_status')",
                           (host,)).fetchone()[0]
        if not since or since <= op[0] or (now_dt - datetime.datetime.fromisoformat(since)).total_seconds() < NUT_CLEAR_MIN * 60:
            continue
        meaning = "%s is back to normal since %s: on mains, %s. Urgent message before: %s." % (
            UPS_RULED[host]["name"], since[11:16], nut_readings(u), op[0][11:16])
        if not push_ready():
            print("        sender not ready - all-clear not sent (%s)" % host)
            continue
        if push_send("%s INFO - %s\n%s\n\nAction: none" % (SEV_ICON["INFO"], host, meaning[:400])):
            db.execute("INSERT INTO notifications(ts,host,kind,key,severity,tag) VALUES(?,?,?,?,?,?)",
                       (now(), host, "ups", "status", "INFO", "#clear@" + op[0]))
            db.commit()
            print("        NOTIFIED INFO %s all-clear" % host)
            sent.append(host)
    return ", ".join(sent) or None


def rule_verdict(db, host, kind, key, ev, old, new, eid=None):
    """Deterministic verdicts for events no model should be asked about.

    Returns (severity, meaning, action) or None. Rules compute, models judge:
    a SMART fact whose failure-predicting values did not move is not a
    judgement call, and asking a model to narrate "changed" invents a story.
    """
    if host in UPS_RULED and kind in ("ups", "alert"):
        return nut_ups_rule(db, host, kind, key, ev, old, new, eid)       # v2.36/v2.37: these units never reach the model
    if kind == "nvme":
        return nvme_rule(db, host, key, ev, old, new)
    if kind == "hw":
        return hw_rule(db, host, key, ev, old, new)
    if kind == "vdev" and ev in ("appeared", "changed"):
        return vdev_rule(db, host, key, ev, old, new, eid)
    if kind == "ups" and key == "reachable" and ev == "changed":
        rv = ups_reach_rule(db, host, old, new)
        if rv:
            return rv
    if kind == "pool" and ev in ("appeared", "changed") and any(x in (new or "").upper() for x in POOL_DOWN):
        # The floor already made this CRITICAL and the action is fixed text, so nothing is left for a model
        # to judge: as a rule it needs no GPU and no model budget, and it is pushed in the run that sees it.
        # "appeared": a pool whose facts were dropped for one run (pool.query gave nothing) and came back down.
        return ("CRITICAL", "Pool %s is %s (was %s): its data cannot be read." % (key, new, old or "not listed in the last check"),
                ACTION_POOL_DOWN)
    if kind == "smart" and ev == "changed":
        o, n = parse_smart(old), parse_smart(new)
        same = all(o[k] == n[k] for k in SMART_FAIL_KEYS)
        st = n.get("selftest", "")
        if same and "fail" not in st and "crc=" in (old or "") and n["crc"] > o["crc"]:
            # Interface errors, not media: a cable/backplane symptom worth a heads-up, never a replace.
            return ("WARNING",
                    "UDMA CRC error count rose %d -> %d while every media attribute stayed at 0. "
                    "That is the SATA link (cable, backplane bay, controller port), not the platters." % (o["crc"], n["crc"]),
                    "If it keeps rising, reseat the drive in its bay / check the bay's cabling; no replacement needed."
                    if not _pool_not_settled(db, host, key) else
                    "Its pool is not ONLINE or is resilvering: do NOT reseat or pull this drive now. Wait until the pool "
                    "is ONLINE and the resilver has finished, then check this bay's cabling.")
        if same and "fail" not in st:
            return ("INFO",
                    "No material change: reallocated %d, pending %d, reported-uncorrectable %d, offline-uncorrectable %d "
                    "all unchanged; self-test %s. Only the recorded attribute set or a context counter changed."
                    % (n["realloc"], n["pending"], n["uncorr"], n["offline_uncorr"], st or "not reported"),
                    "none")
    if kind == "disk":
        # Membership is the only thing about a disk record worth a judgement.
        # Every pool ONLINE is the guard that keeps a real loss (member vanishes,
        # pool goes DEGRADED) out of these rules and in front of the model.
        pool_old, pool_new = _pool_of(old), _pool_of(new)
        pools = _facts(db, host, "pool")
        all_online = bool(pools) and all(str(v).upper() == "ONLINE" for v in pools.values())
        member = vdev_of(db, host, key)
        if ev == "cleared" or (ev == "changed" and pool_new in (None, "-")):
            # A pool that is down takes its members out of the disk records: all of them when it lists no
            # detected member (not imported: topology null; or every disk gone), some of them when a cable or
            # a shelf drops out. Either way it is the pool's state, pushed by the pool's own CRITICAL rule -
            # not one model card and one push per disk. With the pool down a card leaves a model nothing to
            # judge, so the disk's record is a rule too: stored, not pushed.
            was = member[0] if member else (pool_old if pool_old not in (None, "-") else former_pool(db, host, key))
            was_state = str(pools.get(was, "")).upper() if was else ""
            if was and any(x in was_state for x in POOL_DOWN):
                if _pool_lists_members(db, host, was):
                    return ("WARNING", "Disk is no longer %s. It was last recorded as a member of pool %s, which is %s and "
                            "still lists other members. The alert for the pool covers it."
                            % ("detected" if ev == "cleared" else "recorded as a member (the disk itself is still detected)", was, was_state),
                            ACTION_POOL_DOWN)
                if ev == "cleared":
                    return ("WARNING", "Disk is no longer detected. It was a member of pool %s, which is %s and lists no "
                            "members, so the agent cannot tell whether this disk is why the pool is down. The alert for "
                            "the pool covers it." % (was, was_state), ACTION_POOL_DOWN)
                return ("INFO", "Disk is no longer recorded as a member of pool %s because that pool is %s and lists no "
                        "members at all; the disk itself is still detected. The alert for the pool covers it."
                        % (was, was_state), "none")
        if ev == "changed":
            if pool_old == pool_new:
                return ("INFO", "Same disk, same pool membership (%s); only recorded attributes or the "
                        "kernel device name changed." % (pool_new if pool_new not in (None, "-") else "unassigned"), "none")
            if pool_old in (None, "-") and pool_new not in (None, "-"):
                return ("INFO", "Disk is now recorded as a member of pool %s (it was listed as unassigned)." % pool_new, "none")
            if pool_new in (None, "-") and not member and all_online:
                return ("INFO", "Disk left pool %s; no pool lists it as a member and every pool is ONLINE - "
                        "a completed replacement or an operator removal." % pool_old, "none")
        elif ev == "appeared":
            if pool_new in (None, "-"):
                return ("INFO", "New disk detected, not assigned to any pool.", "none")
            return ("INFO", "New disk detected as a member of pool %s." % pool_new, "none")
        elif ev == "cleared":
            if not member and all_online:
                return ("INFO", "Disk removed; no pool lists it as a member and every pool is ONLINE - "
                        "a pulled spare or a replaced drive.", "none")
    return None


POOL_DOWN = ("FAULTED", "UNAVAIL", "SUSPENDED", "REMOVED", "OFFLINE")


# Action text that is NOT left to a model. In one test four of five model answers to "three members
# failing in a RAIDZ2, pool FAULTED" said to replace all three disks at once - that loses the vdev.
# None of the texts says "parity": each is true for RAIDZ and for mirrors. A vdev without redundancy by
# layout (a single disk, a stripe member) is kept out by pool_margin(): no text here is
# true for a lone disk, so the model advises as in v2.13. Each must fit the 250 characters notify() sends.
# "Failure signs" = SMART or NVMe health (failing_hard), or ZFS marks the member DEGRADED. "Out" = out of
# service: ZFS is not using the member (FAULTED, UNAVAIL, REMOVED, OFFLINE). A disk shown DEGRADED is in use.
ACTION_POOL_DOWN = ("Pool is down: its data cannot be read. Do NOT pull, replace or wipe any disk, and do not export, "
                    "force-import or recreate the pool. Pause backup and replication jobs that read from or write to it. "
                    "Then check power and cabling to its disks.")
ACTION_DEGRADED_FLAGGED = ("A pool member is out; every disk shown ONLINE or DEGRADED holds data. Do NOT pull any, even with "
                           "bad SMART. Copy off what you cannot replace before any shutdown, then reconnect or replace only "
                           "the member not shown ONLINE or DEGRADED. Let it resilver.")
ACTION_MARGIN_EXCEEDED = ("More disks in a vdev have failure signs than it can lose. Do NOT pull or offline any yet. Stop "
                          "writes; copy off what you cannot replace. Then replace ONE, the worst: old disk left in if a bay "
                          "is free, else Offline, swap, Replace. Let it resilver.")
ACTION_MARGIN_NONE = ("As many disks in one vdev have failure signs as it can lose. Copy off what you cannot replace, then "
                      "replace ONE, the worst: old disk left in if a bay is free, else Offline, swap (power off if not "
                      "hot-swap), Replace. Let it resilver before the next.")
ACTION_RESILVER_RUNNING = ("A resilver is running on a vdev with no margin for another failure: let it finish. Do not pull, "
                           "offline or replace any disk until it has, avoid reboots and heavy load, and do not start other "
                           "work on the pool.")
# For members whose ONLY failure sign is ZFS's own DEGRADED mark, with no member out (pool_fixed).
ACTION_ZFS_MARKED = ("A pool member is marked DEGRADED by ZFS for errors but still serves, SMART/NVMe data clean. Do NOT pull, "
                     "offline or replace any disk yet. Check cabling, bay or slot, controller and power, then zpool clear "
                     "and scrub. Replace it only if errors return.")
# v2.31: a text that is not about disks. In tests the second look's model advised "replace the UPS battery" for a UPS on
# battery at 15 %, in every run.
# A LOW battery while the UPS is on mains is an old battery: that advice is right, so the model keeps it there.
ACTION_UPS_LOW = ("The UPS is on battery and its battery is LOW: power is about to run out. Shut down what it powers now, "
                  "cleanly: VMs and apps first, then the servers. Start them again only once mains power is back.")
# The tag names the rule-set action in the notifications table; TAG_RANK orders them for the dedupe.
FIXED_ACTION_TAG = {ACTION_ZFS_MARKED: "zfs-marked", ACTION_POOL_DOWN: "pool-down", ACTION_DEGRADED_FLAGGED: "degraded-flagged",
                    ACTION_MARGIN_EXCEEDED: "margin-exceeded", ACTION_MARGIN_NONE: "margin-none",
                    ACTION_RESILVER_RUNNING: "resilver-running", ACTION_UPS_LOW: "ups-low"}
FIXED_ACTION_KINDS = ("pool", "smart", "disk", "alert", "nvme")     # the events whose advice is about disks
FIXED_ACTION_MIN = "WARNING"                                         # an INFO verdict keeps the model's own "none"


def event_pool(db, host, kind, key, old, new):
    """The pool an event is about. A member that dropped out is no longer in the vdev fact, so a disk event
    falls back to the pool its own record names or last named; an alert that names a member by device name
    or serial instead of the pool is mapped through devname (a disk that left its pool: only while that
    pool is not ONLINE)."""
    if kind in ("smart", "disk", "nvme"):
        vd = vdev_of(db, host, key)
        if vd:
            return vd[0]
        if kind == "disk":
            for v in (new, old):
                p = _pool_of(v)
                if p and p != "-":
                    return p
        return former_pool(db, host, key)
    if kind == "pool":
        return key
    if kind == "alert":
        text = new or old or ""
        m = re.search(r"Pool (\S+) state", text)
        if m:
            return m.group(1)
        for serial, dev in _facts(db, host, "devname").items():
            if any(x and re.search(r"(?<![A-Za-z0-9])%s(?![A-Za-z0-9])" % re.escape(x), text) for x in (serial, dev)):
                vd = vdev_of(db, host, serial)
                if vd:
                    return vd[0]
                tp = troubled_pool_of(db, host, serial)
                if tp:
                    return tp[0]
        return None
    return None


def pool_margin(db, host, pool):
    """None when no redundant vdev of the pool has a slot out of service, a failing member or one at watch
    level. Otherwise, over the vdevs that do: the smallest margin (see vdev_states) and the counts. A vdev
    without redundancy by layout is left out: an untroubled stripe has margin 0 by nature, and for a troubled
    one none of the fixed texts is true."""
    hit = [v for v in vdev_states(db, host, pool) if v["redundant"] and (v["n_out"] or v["bad"] or v["watch"])]
    if not hit:
        return None
    return {"margin": min(v["margin"] for v in hit), "flagged": sum(v["n_fail"] for v in hit),
            "out": sum(v["n_out"] for v in hit), "rebuilding": sum(v["rebuilding"] for v in hit),
            "deg": sum(len(v["deg"]) for v in hit), "watch": sum(len(v["watch"]) for v in hit),
            "zfs_only": sum(v["n_zfs"] for v in hit)}


def pool_fixed(db, host, pool, state, member=True):
    """The rule itself. state = the pool's state; member = False when the event is about a disk that is
    not a member of the pool now (the two "replace ONE" texts are for current members). Returns
    (action text, reason) or None when the facts leave the advice to the model."""
    state = str(state or "").upper()
    if any(x in state for x in POOL_DOWN):
        return (ACTION_POOL_DOWN, "pool %s is %s" % (pool, state))
    pm = pool_margin(db, host, pool)
    if not pm:
        return None                 # nothing out, nothing failing: the model advises (a floor still sets the severity)
    margin, flagged, out = pm["margin"], pm["flagged"], pm["out"]
    if resilver_running(db, host, pool):
        # A slot that is being rebuilt gives no redundancy until the resilver ends. A slot recorded as being
        # rebuilt is already counted as out. When no such slot is recorded, the resilver belongs to a member
        # that came back and is catching up: it is listed as usual, so one slot more is counted.
        if margin - (0 if pm["rebuilding"] else 1) <= 0:
            return (ACTION_RESILVER_RUNNING, "%d out, %d failing, a resilver running, no margin for another failure" % (out, flagged))
        return None
    if out or ("DEGRADED" in state and not pm["deg"]):
        # A member is out (or the pool says DEGRADED and the record does not show why): "replace the failing
        # disk" could name the last good copy. A watch-level member counts here - this text orders nothing replaced.
        if flagged or pm["watch"] or margin <= 0:
            return (ACTION_DEGRADED_FLAGGED, "pool %s: %d out, %d failing, margin %d" % (pool, out, flagged, margin))
        return None
    # No member is out: every member still serves, one that ZFS marks DEGRADED included.
    if not member or not flagged or not (state == "ONLINE" or "DEGRADED" in state):
        return None
    if pm["zfs_only"] == flagged:
        # Every failure sign is ZFS's own mark (ZED: checksum errors or slow I/O) and no marked disk has a SMART
        # or NVMe flag of its own. ZFS keeps using such a disk. OpenZFS, message ZFS-8000-9P: first decide
        # whether the device needs replacing, then clear the errors or replace it - the cause is often the path
        # (cable, bay, slot, controller). "Replace ONE ... Offline, swap" would take a serving member out for it.
        return (ACTION_ZFS_MARKED, "%d marked DEGRADED by ZFS only, no health flag of their own, none out" % flagged)
    if margin > 0:
        return None
    if margin < 0:
        return (ACTION_MARGIN_EXCEEDED, "%d failing, more than the vdev can lose" % flagged)
    return (ACTION_MARGIN_NONE, "%d failing, as many as the vdev can lose" % flagged)


def fixed_action(db, host, kind, key, ev, old, new):
    """Returns (action text, reason) when the facts decide the next step, else None."""
    if kind == "ups" and key == "battery_status" and ev in ("appeared", "changed") and new == "LOW":
        if _facts(db, host, "ups").get("status") == "on-battery":
            return (ACTION_UPS_LOW, "on battery with its battery LOW")
        return None                       # LOW on mains = an old battery: the model's own advice stands
    if kind not in FIXED_ACTION_KINDS:
        return None
    pool = event_pool(db, host, kind, key, old, new)
    if not pool:
        return None
    state = (new if kind == "pool" and new else _facts(db, host, "pool").get(pool, "")) or ""
    member = kind not in ("smart", "disk", "nvme") or bool(vdev_of(db, host, key))
    return pool_fixed(db, host, pool, state, member)


def severity_floor(db, host, kind, key, ev, old, new):
    """Lowest severity the facts allow, whatever the model says. Returns (severity, reason) or None.

    The card's IMPACT line counts SMART-flagged members only, so a pool that went
    DEGRADED because a member dropped out reads "parity margin 2 more failures
    tolerated". The model believes the card, as instructed, and rated that WARNING -
    below the push floor - in a replay. The state itself is a fact.
    """
    n = (new or "").upper()
    if kind == "pool" and ev in ("appeared", "changed"):
        if any(x in n for x in POOL_DOWN):
            return ("CRITICAL", "pool state is %s" % new)
        if "DEGRADED" in n:
            if resilver_running(db, host, key):
                return None      # a resilver is running: the model and the operator note decide (a scrub repairs nothing)
            return ("URGENT", "pool is DEGRADED and no resilver is running")
    if kind == "alert" and ev in ("appeared", "changed"):
        m = re.match(r"\s*(CRITICAL|ALERT|EMERGENCY)\b", new or "")
        if m:
            return ("URGENT", "TrueNAS classes this alert %s" % m.group(1))
    return None


def floor_verdict(db, host, kind, key, ev, old, new, why):
    """A whole verdict from the facts alone, for an event the first model cannot be asked about in this run.
    Returns (severity, meaning, action, tag), or None when no floor applies - that event waits for the model."""
    fl = severity_floor(db, host, kind, key, ev, old, new)
    if not fl:
        return None
    try:
        fa = fixed_action(db, host, kind, key, ev, old, new)
    except Exception:
        fa = None
    meaning = "%s %s %s: %s -> %s. Rated %s by fixed rule (%s); no model reading, because %s." % (
        kind, key, ev, (old or "(none)")[:60], (new or "(disappeared)")[:160], fl[0], fl[1], why)
    action = fa[0] if fa else "Check %s %s on %s now." % (kind, key, HOST_LABELS.get(host, host))
    return (fl[0], meaning, action, FIXED_ACTION_TAG[fa[0]] if fa else "")


def second_looks(db, cand):
    """After every first verdict of the run is stored AND pushed: the most serious pushed event is read
    again by the larger model. Whatever goes wrong here, nothing is lost - this only adds a follow-up."""
    if not cand or not SECOND_MODEL:
        return
    cur = db.cursor()
    cand.sort(key=lambda c: -SEV_RANK.get(c["sev"], 0))
    try:
        for c in cand[:SECOND_PER_RUN]:
            raw, t0, got = c["raw"], time.time(), None
            try:
                share = second_load()
                if share is None:
                    print("   %-9s %-28s second look skipped: %s is not listed as loaded after the load call" % (
                        c["kind"], c["key"][:28], SECOND_MODEL))
                    raw += "\n[second look by %s skipped: not listed as loaded after the load call]" % SECOND_MODEL
                elif share < 0.99:
                    print("   %-9s %-28s second look skipped: %d%% of %s fits on the GPU now" % (
                        c["kind"], c["key"][:28], round(share * 100), SECOND_MODEL))
                    raw += "\n[second look by %s skipped: %d%% of it fits on the GPU now - the card is busy]" % (
                        SECOND_MODEL, round(share * 100))
                else:
                    got = second_look(c["prompt"])
                    if got is None:
                        print("   %-9s %-28s second look gave no complete verdict" % (c["kind"], c["key"][:28]))
                        raw += "\n[second look by %s gave no complete verdict]" % SECOND_MODEL
            except Exception as e:
                print("   %-9s %-28s second look failed: %s" % (c["kind"], c["key"][:28], str(e)[:100]))
                raw += "\n[second look by %s failed: %s]" % (SECOND_MODEL, str(e)[:160])
            if not got:
                cur.execute("UPDATE analyses SET raw=? WHERE id=?", (raw[:8000], c["aid"]))
                db.commit()
                break                       # one failure ends the second looks of this run
            s2, m2, a2, raw2 = got
            if c["tag"]:
                a2 = c["act"]               # the rule's action stands whatever either model advises
            final = combine((c["sev"], c["mean"], c["act"]), (s2, m2, a2), c["own"])
            raw = "%s\n[second look by %s, thinking on, %.0f s: %s%s]\n%s" % (
                raw[:4500], SECOND_MODEL, time.time() - t0, s2,
                "" if s2 == c["sev"] else " (first verdict %s; the higher stands)" % c["sev"], raw2[:3000])
            cur.execute("UPDATE analyses SET severity=?, meaning=?, action=?, raw=? WHERE id=?",
                        (final[0], final[1][:600] if final[1] else None, final[2][:400] if final[2] else None, raw[:8000], c["aid"]))
            db.commit()
            print("   %-9s %-28s %-8s second look: %s (first %s) in %.0f s" % (c["kind"], c["key"][:28], c["ev"], s2, c["sev"], time.time() - t0))
            raised = SEV_RANK.get(final[0], 0) > SEV_RANK.get(c["sev"], 0)
            if raised and notify(db, c["host"], c["kind"], c["key"], final[0], final[1], final[2], c["tag"]):
                pass                        # a raise is a new push
            elif SECOND_FOLLOWUP and (raised or (final[1], final[2]) != (c["mean"], c["act"])):
                # A follow-up, outside the dedupe table: the fuller reading, or a raise the dedupe held back.
                head = "(second look) %s %s - %s" % (SEV_ICON.get(final[0], ""), final[0], c["host"])
                if s2 != final[0]:
                    head = "(second look) rated %s; %s %s stands by rule - %s" % (s2, SEV_ICON.get(final[0], ""), final[0], c["host"])
                text = "%s\n%s" % (head, (final[1] or "")[:400])
                if final[2] != c["act"]:
                    text += "\n\nAction: %s" % (final[2] or "-")[:250]      # an unchanged action is not repeated
                push_send(text)
    finally:
        second_unload()


def analyze_new_events(db, limit=12):
    cur = db.cursor()
    # Without the GPU the model would run on CPU at 1/20th speed with 11 cores busy, so
    # model-rated events stay queued - but rule-rated ones (a UPS on battery) need no model at all.
    gpu = gpu_available()
    if not gpu:
        print("        GPU absent - rule-rated events only; model-rated events stay queued")
    rows = cur.execute(
        "SELECT id,ts,host,kind,key,event,old_value,new_value FROM events "
        "WHERE analyzed=0 ORDER BY id LIMIT 2000").fetchall()

    # The budget is for the MODEL (3-20 s a call): at most `limit` model verdicts per run, from a
    # window of limit*4 model-path events; model events past the budget inside the window are
    # marked done unrated, as before, and events past the window wait. Rules cost nothing, so
    # every rule-rated event is rated every run - a power cut must never be dropped by a busy run.
    # An event whose facts set a severity floor (pool DEGRADED with no resilver, a CRITICAL-class TrueNAS
    # alert) is outside the budget and the window: it is always rated in the run that sees it,
    # and it does not use up one of the `limit` slots of the other events.
    #
    # Order of work: rule-rated events, then events with a floor, then the rest; by id inside each group.
    # A rule needs no model, so a pool-down push must not wait behind model calls that may each run into a
    # timeout. After two failed model calls in a row the model is not asked again in this run: events with a
    # floor are then rated by rule and the others stay queued. The call after a failure gets the short time
    # limit. (Two in a row, not one: a single card the model cannot answer must not stop the others.)
    done = spent = model_seen = fails = 0      # done: model verdicts of the run (returned); spent: those that used the budget
    model_ok, why = gpu, "the GPU is absent"
    cand = []         # verdicts that were pushed at SECOND_MIN or above: candidates for the second look
    plan = []
    for row in rows:
        eid, ts, ehost, kind, key, ev, old, new = row
        # Unknown kinds default to analysing appear/change but never staying
        # silent about a disappearance.
        wanted = POLICY.get(kind, {"appeared", "changed", "cleared"})
        if ev not in wanted:
            cur.execute("UPDATE events SET analyzed=1 WHERE id=?", (eid,))
            continue
        rv = rule_verdict(db, ehost, kind, key, ev, old, new, eid)
        fl = None if rv else severity_floor(db, ehost, kind, key, ev, old, new)
        plan.append((0 if rv else 1 if fl else 2, row, rv))
    # An event the model failed on in an earlier run is asked after the others of its group, the least-failed
    # first. Without this the same events head every run, and TWO cards the model can never answer would end the
    # model calls of every run before any other event is asked (the two-in-a-row rule below).
    try:
        failed = dict(cur.execute("SELECT event_id, n FROM model_fails").fetchall())
    except sqlite3.Error:
        failed = {}
    plan.sort(key=lambda p: (p[0], failed.get(p[1][0], 0)))
    for group, (eid, ts, ehost, kind, key, ev, old, new), rv in plan:
        if not rv and not model_ok:
            # No model in this run: what the facts decide is rated and pushed now, the rest waits.
            rv = floor_verdict(db, ehost, kind, key, ev, old, new, why)
        if not rv and group == 2:
            model_seen += 1
            if model_seen > limit * 4:
                continue                  # outside this run's window: waits for the next run
            if spent >= limit:
                if not failed.get(eid):     # one the model was asked about and could not answer waits for a calmer run
                    cur.execute("UPDATE events SET analyzed=1 WHERE id=?", (eid,))
                continue
        hist = prior_history(db, ehost, kind, key, eid)
        rel = related_state(db, ehost, kind, key)
        if rv:
            sev, meaning, action = rv[:3]
            rtag = rv[3] if len(rv) > 3 else FIXED_ACTION_TAG.get(action, "")
            if not rtag and kind in FIXED_ACTION_KINDS and SEV_RANK.get(sev, -1) >= SEV_RANK[FIXED_ACTION_MIN]:
                # The pool rule stands over an older rule's own advice as well ("Replace this drive" for the
                # last copy of a mirror, "reseat the drive" in a pool with a member out). One failing half of
                # an otherwise healthy mirror keeps nvme_rule's own sentence: that case is what it is for.
                try:
                    fa = fixed_action(db, ehost, kind, key, ev, old, new)
                except Exception:
                    fa = None
                if fa and not (kind == "nvme" and fa[0] in (ACTION_MARGIN_NONE, ACTION_ZFS_MARKED)):
                    action, rtag = fa[0], FIXED_ACTION_TAG[fa[0]]
            cur.execute("INSERT INTO analyses(event_id,ts,model,severity,meaning,action,had_history,raw)"
                        " VALUES(?,?,?,?,?,?,?,?)",
                        (eid, datetime.datetime.now().isoformat(timespec="seconds"), "rule", sev, meaning, action, 0,
                         "MEANING: %s\nSEVERITY: %s\nACTION: %s" % (meaning, sev, action)))
            cur.execute("UPDATE events SET analyzed=1 WHERE id=?", (eid,))
            db.commit()
            print("   %-9s %-28s %-8s rule: %s" % (kind, key[:28], ev, sev))
            notify(db, ehost, kind, key, sev, meaning, action, rtag)   # no-op below NOTIFY_MIN
            continue
        if not model_ok:
            continue      # stays analyzed=0 for the model once it can be asked again
        try:
            prompt = build_card(db, ehost, kind, key, ev, old, new, ts, eid)
        except Exception as e:
            print("   fact card failed for event %d (%s) - using legacy prompt" % (eid, str(e)[:80]))
            parts = ["HOST: %s" % ehost,
                     "OBSERVED: %s" % ts,
                     "ITEM: %s / %s" % (kind, key),
                     "CHANGE: %s" % ev,
                     "PREVIOUS VALUE: %s" % (old or "(none)"),
                     "CURRENT VALUE: %s" % (new or "(item disappeared)")]
            if ev == "cleared":
                parts += ["", "This item was present on the previous check and is "
                          "NO LONGER DETECTED AT ALL. For hardware or a service "
                          "that is expected to be present, treat disappearance as "
                          "a fault, not as a resolved condition."]
            if rel:
                parts += ["", "CURRENT RELATED STATE ON THIS SAME ITEM:", rel,
                          "", "If this shows an operation already running against "
                          "the item, do not advise starting it again."]
            if hist:
                parts += ["", "PRIOR HISTORY FOR THIS SAME ITEM:", hist,
                          "", "Take the history into account: if this has happened "
                          "before, say so and whether the earlier action worked."]
            prompt = "\n".join(parts)

        try:
            raw = ask_llm(prompt, MODEL_FLOOR_TIMEOUT) if (group == 1 or fails) else ask_llm(prompt)
            fails = 0
        except Exception as e:
            fails += 1
            print("   analyze failed for event %d: %s" % (eid, str(e)[:120]))
            if fails >= 2:
                model_ok, why = False, "the model is not answering"
                print("        the model is not answering - no more model calls in this run")
            fv = floor_verdict(db, ehost, kind, key, ev, old, new, "the model did not answer")
            if fv:      # the facts decide enough to rate and push it now; anything else waits for the model
                cur.execute("INSERT INTO analyses(event_id,ts,model,severity,meaning,action,had_history,raw)"
                            " VALUES(?,?,?,?,?,?,?,?)",
                            (eid, now(), "rule", fv[0], fv[1][:600], fv[2][:400], 0,
                             "MEANING: %s\nSEVERITY: %s\nACTION: %s" % (fv[1], fv[0], fv[2])))
                cur.execute("UPDATE events SET analyzed=1 WHERE id=?", (eid,))
                db.commit()
                print("   %-9s %-28s %-8s rule (model unavailable): %s" % (kind, key[:28], ev, fv[0]))
                notify(db, ehost, kind, key, fv[0], fv[1], fv[2], fv[3])
            else:       # it stays queued: remember the failed call, so that it is asked after the others next time
                try:
                    cur.execute("INSERT OR IGNORE INTO model_fails(event_id, n) VALUES(?, 0)", (eid,))
                    cur.execute("UPDATE model_fails SET n = n + 1 WHERE event_id=?", (eid,))
                    db.commit()
                except sqlite3.Error as e2:
                    print("        could not record the failed model call for event %d: %s" % (eid, str(e2)[:80]))
            continue

        sev = (SEV_RE.search(raw) or [None, None])[1] if SEV_RE.search(raw) else None
        own = sev         # the first model's own rating, before any floor
        mean = MEAN_RE.search(raw)
        act = ACT_RE.search(raw)
        fl = severity_floor(db, ehost, kind, key, ev, old, new)
        if fl and SEV_RANK.get(sev, -1) < SEV_RANK[fl[0]]:
            print("   %-9s %-28s %-8s model said %s, raised to %s (%s)" % (kind, key[:28], ev, sev, fl[0], fl[1]))
            raw += "\n[rule floor: model said %s, raised to %s - %s]" % (sev, fl[0], fl[1])
            sev = fl[0]
        mean_t = mean.group(1).strip() if mean else None
        act_t = act.group(1).strip() if act else None
        if fl and not mean_t:
            # An answer with no readable verdict, pushed because of the floor: the message must still say what happened.
            fv = floor_verdict(db, ehost, kind, key, ev, old, new, "the model gave no readable verdict")
            if fv:
                mean_t, act_t = fv[1], act_t or fv[2]
                if SEV_RANK.get(own, -1) > SEV_RANK[fl[0]]:      # the model's own rating stands above the floor: say whose it is
                    mean_t = "%s %s %s: %s -> %s. Rated %s by the model, whose answer had no MEANING line." % (
                        kind, key, ev, (old or "(none)")[:60], (new or "(disappeared)")[:160], sev)
        tag = ""
        if SEV_RANK.get(sev, -1) >= SEV_RANK[FIXED_ACTION_MIN]:
            try:
                fa = fixed_action(db, ehost, kind, key, ev, old, new)
            except Exception as e:
                print("   fixed action check failed for event %d: %s" % (eid, str(e)[:80]))
                fa = None
            if fa:
                print("   %-9s %-28s %-8s action set by rule (%s)" % (kind, key[:28], ev, fa[1]))
                raw += "\n[rule action: %s - the model advised: %s]" % (fa[1], (act_t or "-")[:300])
                act_t, tag = fa[0], FIXED_ACTION_TAG[fa[0]]
        aid = cur.execute(
            "INSERT INTO analyses(event_id,ts,model,severity,meaning,action,"
            "had_history,raw) VALUES(?,?,?,?,?,?,?,?)",
            (eid, now(), MODEL, sev,
             mean_t[:600] if mean_t else None,
             act_t[:400] if act_t else None,
             1 if hist else 0, raw[:4000])).lastrowid
        cur.execute("UPDATE events SET analyzed=1 WHERE id=?", (eid,))
        db.commit()
        if sev:
            pushed = notify(db, ehost, kind, key, sev, mean_t, act_t, tag)      # at once, as in v2.13: a push never waits
            if pushed and SECOND_MODEL and SEV_RANK.get(sev, 0) >= SEV_RANK[SECOND_MIN]:
                cand.append({"aid": aid, "host": ehost, "kind": kind, "key": key, "ev": ev, "prompt": prompt, "sev": sev,
                             "own": own, "mean": mean_t, "act": act_t, "tag": tag, "raw": raw})
        done += 1
        if group == 2:
            spent += 1                # only an event without a floor uses a slot of the budget
    db.commit()
    try:
        second_looks(db, cand)
    except Exception as e:      # the first verdicts are stored and pushed; a fault here must not fail the run
        print("        second look stage failed: %s" % str(e)[:120])
    return done


# -------------------------------------------------------------------- output


def report(db, n=25):
    cur = db.cursor()
    rows = cur.execute(
        "SELECT e.ts,e.kind,e.key,e.event,e.old_value,e.new_value,"
        "       a.severity,a.meaning,a.action,a.had_history "
        "FROM events e LEFT JOIN analyses a ON a.event_id=e.id "
        "ORDER BY e.id DESC LIMIT ?", (n,)).fetchall()
    if not rows:
        print("no events recorded yet")
        return
    for ts, kind, key, ev, old, new, sev, mean, act, hh in rows:
        head = "[%s] %-9s %-34s %s" % (ts, kind, key[:34], ev)
        print(head)
        if old and new:
            print("        %s  ->  %s" % (old[:80], new[:80]))
        elif new:
            print("        %s" % new[:110])
        if sev:
            flag = " (had prior history)" if hh else ""
            print("        %s%s - %s" % (sev, flag, (act or "").replace("\n", " ")[:100]))


def history(db, key_substr):
    cur = db.cursor()
    rows = cur.execute(
        "SELECT e.id,e.ts,e.kind,e.key,e.event,e.old_value,e.new_value,"
        "       a.severity,a.action,o.note "
        "FROM events e LEFT JOIN analyses a ON a.event_id=e.id "
        "LEFT JOIN outcomes o ON o.event_id=e.id "
        "WHERE e.key LIKE ? ORDER BY e.id", ("%" + key_substr + "%",)).fetchall()
    if not rows:
        print("nothing recorded for '%s'" % key_substr)
        return
    for eid, ts, kind, key, ev, old, new, sev, act, note in rows:
        print("#%-5d %s  %s/%s  %s" % (eid, ts, kind, key, ev))
        if old:
            print("         was: %s" % old[:100])
        if new:
            print("         now: %s" % new[:100])
        if sev:
            print("         verdict: %s - %s" % (sev, (act or "").replace("\n", " ")[:100]))
        if note:
            print("         outcome: %s" % note[:140])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-analyze", action="store_true")
    ap.add_argument("--report", nargs="?", const=25, type=int)
    ap.add_argument("--history")
    ap.add_argument("--heartbeat", action="store_true",
                    help="send the daily proof-of-life summary")
    ap.add_argument("--note", help="record a planned change (drive swap, new hardware, "
                    "maintenance) so events it explains are judged as expected")
    ap.add_argument("--until", help="expiry date for --note, YYYY-MM-DD (default: 7 days)")
    ap.add_argument("--notes", action="store_true", help="list active planned-change notes")
    ap.add_argument("--if-ups-changed", action="store_true",
                    help="run a cycle now only if a UPS shows a state not yet filed "
                         "(exit 3 = nothing to do); cron runs this every minute")
    ap.add_argument("--outcome", nargs=2, metavar=("EVENT_ID", "NOTE"),
                    help="record what actually happened for an event; the note "
                         "is fed into future prompts about that same item")
    args = ap.parse_args()

    trigger = ""
    if args.if_ups_changed:
        if recent_run(SHORT_GAP_S):
            return 3
        if ups_pending():                # v2.36: a UPS read every minute shows a new state
            trigger = "ups-triggered: "
        else:
            return 3

    os.makedirs(BASE, exist_ok=True)
    db = sqlite3.connect(DB, timeout=60)
    db.executescript(SCHEMA)
    migrate(db)

    if args.note:
        until = args.until or (datetime.date.today() + datetime.timedelta(days=7)).isoformat()
        db.execute("INSERT INTO notes(ts,host,text,until) VALUES(?,?,?,?)", (now(), HOST, args.note, until))
        db.commit()
        print("noted until %s: %s" % (until, args.note))
        return
    if args.notes:
        rows = active_notes(db, HOST)
        print("\n".join("  until %s: %s" % (u, t) for t, u in rows) or "  no active notes")
        return
    if args.report is not None:
        report(db, args.report)
        return
    if args.history:
        history(db, args.history)
        return
    if args.heartbeat:
        heartbeat(db)
        return
    if args.outcome:
        eid, note = args.outcome
        row = db.execute("SELECT kind,key,event FROM events WHERE id=?",
                         (eid,)).fetchone()
        if not row:
            print("no event #%s" % eid)
            return
        db.execute("INSERT INTO outcomes(event_id,ts,note,resolved) "
                   "VALUES(?,?,?,1)", (int(eid), now(), note))
        db.commit()
        print("recorded outcome for event #%s (%s/%s %s):\n  %s"
              % (eid, row[0], row[1], row[2], note))
        print("This note will now be included in prompts about %s/%s."
              % (row[0], row[1]))
        return

    # One cycle at a time: the 15-minute run waits; a UPS-triggered run steps aside,
    # and the next minute's check picks up anything the running cycle missed.
    lockf = open(os.path.join(BASE, ".run.lock"), "w")
    try:
        fcntl.flock(lockf, fcntl.LOCK_EX | (fcntl.LOCK_NB if args.if_ups_changed else 0))
    except OSError:
        return 3

    started = now()
    cur = db.cursor()
    cur.execute("INSERT INTO runs(started_at,host,ok) VALUES(?,?,0)", (started, HOST))
    run_id = cur.lastrowid
    db.commit()

    global SHORT_RUN
    SHORT_RUN = bool(args.if_ups_changed)              # v2.19: the short runs do not read the iLOs
    state, ran, failed = collect()
    events = diff_and_record(db, run_id, state)
    print("run %d: %d facts observed (%s)%s" % (
        run_id, len(state), " ".join(ran),
        "  FAILED: " + ",".join(failed) if failed else ""))

    if events is None:
        print("        BASELINE established - no events, nothing analyzed.")
        print("        Changes from here on will be recorded as events.")
        note, n = "baseline: %d facts" % len(state), 0
    else:
        print("        %d change events" % len(events))
        for host, kind, key, ev, old, new in events[:20]:
            print("        %-12s %-9s %-28s %s" % (host, kind, key[:28], ev))
        n = 0
        if not args.no_analyze:
            n = analyze_new_events(db)
            print("        %d events analyzed by %s" % (n, MODEL))
            try:
                ub = ups_back_step(db)          # v2.36: in every analyzing run, short ones too
                if ub:
                    print("        ups all-clear: %s" % ub)
            except Exception as e:
                print("        ups all-clear FAILED: %s" % str(e)[:160])
        note = "%s%d events, %d analyzed" % (trigger, len(events), n)

    cur.execute("UPDATE runs SET finished_at=?,ok=?,collectors=?,note=? WHERE id=?",
                (now(), 0 if failed else 1, " ".join(ran),
                 ("failed: " + ",".join(failed)) if failed else note,
                 run_id))
    db.commit()
    db.close()


if __name__ == "__main__":
    sys.exit(main() or 0)
