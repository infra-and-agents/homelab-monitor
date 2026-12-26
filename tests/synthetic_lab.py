"""A made-up home lab that answers the agent's reads, so whole runs can be replayed offline.

Every serial, name, address and reading here is invented.  Nothing is read from or sent to any device: the agent's own
collectors run, but the calls below them (midclt, smartctl, zpool, upsc, SNMP, Redfish, the model server) are answered
by this file, and the clock is a fake one that the test moves.
"""
import contextlib, datetime, importlib.util, io, json, os, sys, tempfile, types

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
REAL = datetime.datetime


class FakeDT(REAL):
    T = REAL(2030, 1, 7, 2, 0)          # a Monday far away from any real record

    @classmethod
    def now(cls, tz=None):
        return cls.T.replace(tzinfo=tz) if tz else cls.T


class FakeDate(datetime.date):
    @classmethod
    def today(cls):
        return FakeDT.T.date()


def smart_table(realloc=0, pending=0, uncorr=0, offline=0, crc=0):
    rows = ((5, "Reallocated_Sector_Ct", realloc), (187, "Reported_Uncorrect", uncorr), (197, "Current_Pending_Sector", pending),
            (198, "Offline_Uncorrectable", offline), (199, "UDMA_CRC_Error_Count", crc))
    return "\n".join("%3d %-24s 0x0033   100   100   010    Old_age   Always       -       %d" % r for r in rows)


class Lab:
    """State first (change it between runs), then the answers built from it."""

    def __init__(self):
        self.disks = {"sd" + c: "FAKE-HDD-%02d" % i for i, c in enumerate("abcdef", 1)}
        self.nvmes = {"nvme0n1": "FAKE-NVME-01", "nvme1n1": "FAKE-NVME-02"}
        self.pool_state = {"tank": "ONLINE", "fast": "ONLINE"}
        self.used = {"tank": 62, "fast": 38}
        self.scan = {"tank": ("SCRUB", "FINISHED", 100), "fast": ("SCRUB", "FINISHED", 100)}
        self.member = {}                         # device -> ZFS status, when it is not ONLINE
        self.smart = {}                          # device -> smart_table() arguments
        self.nvme_log = {}                       # device -> changed fields, or None = the drive gives no health data
        self.alerts = []
        self.nut = {u: {"ups.status": "OL", "device.model": "Example 1500", "ups.load": "32", "battery.charge": "100",
                        "input.voltage": "121", "battery.runtime": "2400"} for u in ("rack1", "rack2")}
        self.card = {"4.1.1": 2, "1.1.1": "Example 1500", "4.2.3": 27, "2.2.1": 100, "3.2.1": 1210, "3.2.5": 1, "2.1.1": 2, "2.2.4": 180000}
        self.card_silent = False
        self.ilo = {ip: {"power": "On", "post": "FinishedPost", "parts": {}} for ip in ("192.0.2.11", "192.0.2.12")}
        self.ilo_fault = {}                      # address -> "refused", "cert" or "unreachable"
        self.ilo_calls = []
        self.gpu = False
        self.model = None                        # a function(prompt) -> answer; raising = the server does not answer
        self.model_calls = []
        self.second = None                       # the larger model's answer
        self.second_calls = []

    # ---- midclt
    def mid(self, call, *args):
        if call == "alert.list":
            return self.alerts
        if call == "boot.get_disks":
            return []
        if call == "disk.query":
            return ([{"name": n, "serial": s, "model": "EXAMPLE-HDD", "size": 12 * 10**12} for n, s in self.disks.items()]
                    + [{"name": n, "serial": s, "model": "EXAMPLE-NVME", "size": 2 * 10**12} for n, s in self.nvmes.items()])
        if call == "pool.query":
            return [self._pool("tank", "raidz2-0", "RAIDZ2", self.disks), self._pool("fast", "mirror-0", "MIRROR", self.nvmes)]
        raise AssertionError("the agent asked for something it should not: %s" % call)

    def _pool(self, name, vdev, vtype, devs):
        fn, state, pct = self.scan[name]
        kids = [{"disk": d, "status": self.member.get(d, "ONLINE"), "guid": "90000000%02d" % i, "children": []} for i, d in enumerate(devs)]
        return {"name": name, "status": self.pool_state[name], "scan": {"function": fn, "state": state, "percentage": pct},
                "topology": {"data": [{"name": vdev, "type": vtype, "children": kids}]}}

    # ---- shell
    def sh(self, cmd, timeout=90):
        w = cmd.split()
        if w[0] == "zpool":
            return None if self.used[w[-1]] is None else "%d%%\n" % self.used[w[-1]]
        if w[0] == "smartctl" and "-A" in w:
            return smart_table(**self.smart.get(w[-1].split("/")[-1], {}))
        if w[0] == "smartctl":
            return "# 1  Short offline       Completed without error       00%      1000         -\n"
        if w[0] == "upsc":
            v = self.nut[w[1].split("@")[0]]
            return "".join("%s: %s\n" % kv for kv in v.items()) if v else None
        if w[0] == "gpu-list":
            return "GPU 0: example\n" if self.gpu else None
        raise AssertionError("the agent ran a command it should not: %s" % cmd)

    def run(self, argv, **kw):                   # subprocess.run, used directly by the NVMe collector only
        assert argv[:4] == ["smartctl", "-H", "-A", "-j"], argv
        extra = self.nvme_log.get(argv[-1].split("/")[-1], {})
        if extra is None:
            return types.SimpleNamespace(stdout="{}", returncode=2)
        log = dict({"critical_warning": 0, "available_spare": 100, "available_spare_threshold": 10, "percentage_used": 12, "media_errors": 0}, **extra)
        return types.SimpleNamespace(stdout=json.dumps({"nvme_smart_health_information_log": log}), returncode=8 if log["critical_warning"] else 0)

    # ---- network
    def snmp(self, ip, oid, community="public", timeout=2.0):
        assert ip == "192.0.2.23", ip
        return None if self.card_silent else self.card.get(".".join(oid.split(".")[-4:-1]))

    def ilo_request(self, M):
        def request(ip, method, path, headers, pin, body=None, timeout=20):
            self.ilo_calls.append((ip, method))
            fault = self.ilo_fault.get(ip)
            if fault == "cert":
                raise M.IloError("cert", "certificate changed (now sha256 0000...)")
            if fault == "unreachable":
                raise M.IloError("unreachable", "timed out")
            if method == "POST":
                return (401, None, b"") if fault == "refused" else (201, "fake-token", b"{}")
            s = self.ilo[ip]
            if "Managers" in path:
                return 200, None, json.dumps({"Status": {"Health": "OK"}}).encode()
            parts = {k: {"Status": {"Health": s["parts"].get(k, "OK")}} for k in ("Fans", "Memory", "PowerSupplies", "Temperatures")}
            return 200, None, json.dumps({"PowerState": s["power"], "Oem": {"Hpe": {"PostState": s["post"], "AggregateHealthStatus": parts}}}).encode()
        return request

    # ---- models
    def ask(self, prompt, timeout=300):
        self.model_calls.append(prompt)
        if self.model is None:
            raise OSError("no model server in this test")
        return self.model(prompt)

    def second_call(self, body, timeout):
        self.second_calls.append(body)
        return {"response": self.second or ""}


class Replay:
    """One agent, its own empty database, one lab.  step() moves the clock and runs one whole cycle through main()."""

    def __init__(self, path=None):
        os.environ["MONITOR_CONFIG"] = os.path.join(ROOT, "config.example.json")
        spec = importlib.util.spec_from_file_location("monitor", path or os.environ.get("SCRIPT_UNDER_TEST", os.path.join(ROOT, "agent", "monitor.py")))
        M = self.M = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(M)
        FakeDT.T = REAL(2030, 1, 7, 2, 0)
        lab = self.lab = Lab()
        self.tmp = tempfile.TemporaryDirectory(prefix="monitor-replay-")
        M.BASE, M.DB = self.tmp.name, os.path.join(self.tmp.name, "agent.db")
        M.datetime = types.SimpleNamespace(datetime=FakeDT, date=FakeDate, timedelta=datetime.timedelta, timezone=datetime.timezone)
        M.mid, M.sh, M._snmp_get, M._ilo_request = lab.mid, lab.sh, lab.snmp, lab.ilo_request(M)
        M.subprocess = types.SimpleNamespace(run=lab.run)
        M.GPU_CHECK_CMD = "gpu-list"
        M.ask_llm, M._second_call, M.second_on_card, M.agent_system_text = lab.ask, lab.second_call, lambda: 1.0, lambda: "rubric"
        M.ILO_CREDS, M.ILO_CREDS_UID = os.path.join(self.tmp.name, "creds.json"), os.getuid()
        self.creds(0o600)
        self.pushes = []
        real_send = M.push_send
        def send(text, styled=False):
            self.pushes.append(text)
            return real_send(text, styled)
        M.push_send = send
        self.log = ""

    def creds(self, mode):
        with open(self.M.ILO_CREDS, "w") as fh:
            json.dump({ip: {"user": "monitor", "password": "not-a-real-one", "sha256": "0" * 8} for ip in self.lab.ilo}, fh)
        os.chmod(self.M.ILO_CREDS, mode)

    def cli(self, *args):
        out, argv = io.StringIO(), sys.argv
        sys.argv = ["monitor.py"] + list(args)
        try:
            with contextlib.redirect_stdout(out):
                self.rc = self.M.main()
        finally:
            sys.argv = argv
        self.log = out.getvalue()
        return self.log

    def step(self, minutes=15, *args):
        """Move the clock, run one cycle; returns the pushes of this cycle."""
        FakeDT.T += datetime.timedelta(minutes=minutes)
        n = len(self.pushes)
        self.cli(*args)
        return self.pushes[n:]

    def q(self, sql, *a):
        import sqlite3
        con = sqlite3.connect(self.M.DB)
        try:
            return con.execute(sql, a).fetchall()
        finally:
            con.close()

    def verdicts(self, kind, key=None):
        """(severity, meaning, action, model) of every rated event of one kind, oldest first."""
        return self.q("SELECT a.severity,a.meaning,a.action,a.model FROM events e JOIN analyses a ON a.event_id=e.id "
                      "WHERE e.kind=? AND (? IS NULL OR e.key=?) ORDER BY a.id", kind, key, key)

    def events(self):
        return self.q("SELECT host,kind,key,event,old_value,new_value FROM events ORDER BY id")
