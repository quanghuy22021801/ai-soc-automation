"""Phase 1 tests: normalisation, behaviour outcome, generic collector, correlation (user key,
dedup, non-anchor groups), L2 agent (mocked Groq), approved actions (dry-run/live with fakes),
feedback/metrics, integration plugins, and one offline end-to-end run on fixture alerts.
No network, no live DB, no lab change."""
import json
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app"
sys.path.insert(0, str(APP))
import collector  # noqa: E402
import integrations  # noqa: E402
import m4_notify  # noqa: E402
import m4_response  # noqa: E402
import soc_actions  # noqa: E402
import soc_agent  # noqa: E402
import soc_behavior  # noqa: E402
import soc_feedback  # noqa: E402
from integrations import thehive  # noqa: E402
from m4_engine import (build_payload, case_outcome, correlate_entities, digest, dt, load_profiles, load_settings,  # noqa: E402
                       open_db)
from soc_normalize import normalize, trusted_view, untrusted_view  # noqa: E402

SETTINGS = load_settings(ROOT / "config" / "soc.json")
PROFILES = load_profiles(ROOT / "config" / "m4_profiles.json")
FIXTURES = json.loads((ROOT / "tests" / "fixtures" / "phase1_alerts.json").read_text(encoding="utf-8"))
BASE = datetime(2026, 12, 5, 12, 58, 39, 662000, tzinfo=timezone.utc)
AGENT = {"id": "001", "ip": "10.10.30.20", "name": "ubuntu-endpoint"}


def iso(when):
    return when.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def alert(rule_id, level, groups, data, when=BASE, agent=AGENT):
    return {"timestamp": iso(when), "agent": agent, "rule": {"id": rule_id, "level": level, "groups": groups,
                                                              "description": f"rule {rule_id}"}, "data": data}


class DBCase(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        path = Path(self.folder.name) / "t.sqlite3"
        conn = sqlite3.connect(path)
        conn.executescript("CREATE TABLE alerts(id INTEGER PRIMARY KEY,source_id TEXT UNIQUE,agent_id TEXT,rule_id TEXT,"
                           "raw_json TEXT,sha256 TEXT,event_time_utc TEXT,ingested_at_utc TEXT);")
        conn.commit(); conn.close()
        self.conn = open_db(path, writable=True)
        self.addCleanup(self.conn.close)
        self.n = 0

    def add(self, event):
        self.n += 1
        raw = json.dumps(event, sort_keys=True, separators=(",", ":"))
        self.conn.execute("INSERT INTO alerts(source_id,agent_id,rule_id,raw_json,sha256,event_time_utc,ingested_at_utc) VALUES(?,?,?,?,?,?,?)",
                          (f"s{self.n:03d}", event["agent"]["id"], event["rule"]["id"], raw, digest(raw), event["timestamp"], event["timestamp"]))
        self.conn.commit()

    def load(self, scenario, base=BASE):
        for item in FIXTURES[scenario]:
            a = dict(item["alert"])
            self.add({**a, "agent": AGENT, "timestamp": iso(base + timedelta(seconds=item["offset_s"]))})

    def correlate(self, base=BASE):
        return correlate_entities(self.conn, SETTINGS, base - timedelta(hours=1), base + timedelta(hours=1))

    def only_case(self):
        rows = self.conn.execute("SELECT * FROM m4_cases").fetchall()
        self.assertEqual(len(rows), 1)
        return rows[0]

    def priority(self, case, clock=None):
        with patch("m4_notify.now", return_value=clock or BASE + timedelta(minutes=20)):
            decision, priority, reasons, text, _ = m4_notify.evaluate(self.conn, case, PROFILES, SETTINGS, no_ai=True)
        return priority, text


class NormalizeTests(unittest.TestCase):
    def test_suricata_alert(self):
        n = normalize(FIXTURES["case06_failed_404"][1]["alert"] | {"timestamp": iso(BASE), "agent": AGENT},
                      SETTINGS["normalize"], SETTINGS["rules"])
        self.assertEqual((n["category"], n["src_ip"], n["dst_ip"], n["dst_port"], n["http_status"], n["host"]),
                         ("network", "10.10.20.40", "10.10.30.20", 8081, 404, "10.10.30.20"))
        self.assertEqual(n["mitre"], ["T1083"])
        self.assertNotIn("url", trusted_view(n))
        self.assertIn("url", untrusted_view(n))

    def test_access_log_line_parsed(self):
        n = normalize(FIXTURES["case06_failed_404"][2]["alert"] | {"timestamp": iso(BASE), "agent": AGENT},
                      SETTINGS["normalize"], SETTINGS["rules"])
        self.assertEqual((n["category"], n["src_ip"], n["http_method"], n["http_status"]), ("http", "10.10.20.40", "GET", 404))
        self.assertEqual(n["host"], "10.10.30.20")  # agent IP: the web server itself

    def test_audit_and_docker(self):
        e = normalize(FIXTURES["rce_success"][2]["alert"] | {"timestamp": iso(BASE), "agent": AGENT}, SETTINGS["normalize"], SETTINGS["rules"])
        self.assertEqual(e["category"], "endpoint")
        self.assertEqual((e["process"]["exe"], e["process"]["uid"], e["process"]["ppid"]), ("/bin/sh", "1", 81047))
        self.assertNotIn("cmd", trusted_view(e)["process"])  # command line is attacker-influenced
        d = normalize(FIXTURES["docker_exec_before_attack"][0]["alert"] | {"timestamp": iso(BASE), "agent": AGENT},
                      SETTINGS["normalize"], SETTINGS["rules"])
        self.assertEqual((d["category"], d["container"]), ("asset", "socv4-case06-apache"))
        self.assertIn("exec_start", d["docker_action"])

    def test_unknown_source_by_heuristic_and_bad_ip(self):
        n = normalize({"rule": {"id": "5", "level": 9, "groups": ["custom"]}, "data": {"src_ip": "not-an-ip", "dest_ip": "10.1.1.1"}})
        self.assertIsNone(n["src_ip"])
        self.assertEqual(n["category"], "network")


def norm_items(spec):
    out = []
    for i, (role, event) in enumerate(spec, 1):
        out.append((role, normalize(event, SETTINGS["normalize"], SETTINGS["rules"]), f"E{i:02d}"))
    return out


class BehaviorTests(unittest.TestCase):
    cfg = SETTINGS["behavior"]

    def attack(self, status, when=BASE):
        return ("network", alert("100601", 10, ["attack", "web_attack"], {"src_ip": "10.10.20.40", "dest_ip": "10.10.30.20",
                                                                          "http": {"status": str(status)}}, when))

    def exe(self, when, uid="1", parent=None):
        audit = {"uid": uid, "exe": "/bin/sh"}
        if parent:
            audit["parent_exe"] = parent
        return ("endpoint", alert("100603", 12, ["audit"], {"audit": audit}, when))

    def test_404_is_failed_attempt(self):
        r = soc_behavior.assess(norm_items([self.attack(404)]), self.cfg)
        self.assertEqual(r["verdict"], "attempt_failed_http_4xx_5xx")

    def test_2xx_is_possible_success(self):
        self.assertEqual(soc_behavior.assess(norm_items([self.attack(200)]), self.cfg)["verdict"], "possible_success_http_2xx")

    def test_web_user_exec_right_after_attack_is_success(self):
        r = soc_behavior.assess(norm_items([self.attack(404), self.exe(BASE + timedelta(seconds=3))]), self.cfg)
        self.assertEqual(r["verdict"], "post_exploitation_signs")

    def test_exec_before_attack_is_admin(self):
        r = soc_behavior.assess(norm_items([self.exe(BASE - timedelta(minutes=7)), self.attack(404)]), self.cfg)
        self.assertEqual(r["verdict"], "attempt_failed_http_4xx_5xx")
        self.assertIn("before", r["admin_activity"][0]["why"])

    def test_exec_outside_causal_window_and_root_exec(self):
        r = soc_behavior.assess(norm_items([self.attack(404), self.exe(BASE + timedelta(minutes=5)),
                                            self.exe(BASE + timedelta(seconds=2), uid="0")]), self.cfg)
        self.assertEqual(r["verdict"], "attempt_failed_http_4xx_5xx")
        self.assertEqual(len(r["admin_activity"]), 2)

    def test_parent_lineage_rules(self):
        ok = soc_behavior.assess(norm_items([self.attack(404), self.exe(BASE + timedelta(minutes=9), parent="/usr/local/apache2/bin/httpd")]), self.cfg)
        self.assertEqual(ok["verdict"], "post_exploitation_signs")  # web server spawned it: no time window needed
        sudo = soc_behavior.assess(norm_items([self.attack(404), self.exe(BASE + timedelta(seconds=2), parent="/usr/bin/sudo")]), self.cfg)
        self.assertEqual(sudo["verdict"], "attempt_failed_http_4xx_5xx")

    def test_outbound_from_victim_after_attack(self):
        out = ("network", alert("86601", 6, ["ids"], {"src_ip": "10.10.30.20", "dest_ip": "203.0.113.9", "dest_port": "4444"},
                                BASE + timedelta(minutes=2)))
        r = soc_behavior.assess(norm_items([self.attack(404), out]), self.cfg)
        self.assertEqual(r["verdict"], "outbound_after_attack")
        # Reverse connection straight back to the attacker (Suricata sid 1099001 -> rule 100703).
        back = ("network", alert("100703", 12, ["soc_behavior", "ids", "suricata", "outbound"],
                                 {"src_ip": "10.10.30.20", "dest_ip": "10.10.20.40", "dest_port": "4444"}, BASE + timedelta(seconds=30)))
        r = soc_behavior.assess(norm_items([back, self.attack(404)]), self.cfg)
        self.assertEqual(r["verdict"], "outbound_after_attack")
        # Server-zone connection with no attack before it is not a success sign.
        early = ("network", alert("100703", 12, ["soc_behavior", "ids", "suricata", "outbound"], {"src_ip": "10.10.30.20", "dest_ip": "10.10.20.40"}, BASE - timedelta(minutes=5)))
        self.assertNotEqual(soc_behavior.assess(norm_items([early, self.attack(404)]), self.cfg)["verdict"], "outbound_after_attack")

    def test_profile_case_keeps_endpoint_as_evidence(self):
        r = soc_behavior.assess(norm_items([self.exe(BASE - timedelta(minutes=1), uid="0")]), self.cfg, profile_case=True)
        self.assertEqual(r["verdict"], "post_exploitation_signs")


class CollectorGenericTests(unittest.TestCase):
    def test_generic_group_from_real_config(self):
        settings = collector.load_settings(ROOT / "config" / "collector.json")
        g = next(x for x in settings.groups if x.name == "GENERIC_BEHAVIOR")
        self.assertTrue(g.generic)
        self.assertTrue(g.accepts({"rule": {"id": "5712", "level": 10, "groups": ["sshd"]}}))
        self.assertTrue(g.accepts({"rule": {"id": "87907", "level": 3, "groups": ["docker"]}}))
        self.assertFalse(g.accepts({"rule": {"id": "80792", "level": 3, "groups": ["audit"]}}))
        q = collector.Indexer._query(settings, g, BASE, BASE + timedelta(hours=1))
        should = q["bool"]["filter"][1]["bool"]["should"]
        self.assertIn({"range": {"rule.level": {"gte": 7}}}, should)
        fixed = next(x for x in settings.groups if x.name == "CASE04_LIVE")
        self.assertEqual(collector.Indexer._query(settings, fixed, BASE, BASE)["bool"]["filter"][1], {"terms": {"rule.id": ["100422"]}})

    def test_old_fixed_group_fingerprint_unchanged(self):
        g = collector.Group("CASE04_LIVE", ("100422",), dt("2026-11-15T00:00:00+07:00"))
        g2 = collector.Group("CASE04_LIVE", ("100422",), dt("2026-11-15T00:00:00+07:00"), True, 7, ("web",), ())
        settings = collector.load_settings(ROOT / "config" / "collector.json")
        self.assertEqual(collector.fingerprint(g, settings), collector.fingerprint(g2, settings))


class CorrelationTests(DBCase):
    def test_dedup_and_non_anchor_docker(self):
        for i in range(3):  # same alert repeated within 60 s -> one evidence item
            self.add(alert("100601", 10, ["attack"], {"src_ip": "10.10.20.40", "dest_ip": "10.10.30.20", "http": {"status": "404"}},
                           BASE + timedelta(seconds=10 * i)))
        self.add(alert("87907", 3, ["docker"], {"docker": {"Action": "start"}}, BASE + timedelta(hours=-0.5)))
        self.assertEqual(self.correlate(), (1, 0))
        self.assertEqual(self.only_case()["evidence_count"], 1)

    def test_docker_events_alone_never_open_a_case(self):
        self.add(alert("87907", 9, ["docker"], {"docker": {"Action": "exec_start: sh"}}))
        self.assertEqual(self.correlate(), (0, 0))

    def test_user_key_links_auth_alerts(self):
        other = {"id": "002", "ip": "10.10.40.5", "name": "win"}
        self.add(alert("60122", 9, ["authentication_failed"], {"dstuser": "alice"}, BASE, agent=other))
        self.add(alert("5712", 10, ["authentication_failures"], {"srcuser": "alice"}, BASE + timedelta(minutes=5)))
        self.add(alert("5712", 10, ["authentication_failures"], {"srcuser": "root"}, BASE + timedelta(minutes=6),
                       agent={"id": "003", "ip": "10.10.50.5", "name": "x"}))
        self.correlate()
        counts = sorted(r[0] for r in self.conn.execute("SELECT evidence_count FROM m4_cases"))
        self.assertEqual(counts, [1, 2])  # alice joins across hosts; root is ignored as a key


    def test_own_asset_firewall_blocks_and_docker_promisc_do_not_open_cases(self):
        wazuh = {"id": "000", "ip": "10.10.10.10", "name": "wazuh-server"}
        # pfSense dropping the Windows asset's NetBIOS / enrolment and Wazuh's update checks
        self.add(alert("87702", 10, ["pfsense", "multiple_blocks"], {"srcip": "10.10.50.30", "dstip": "140.248.166.172", "dstport": "137"}, agent=wazuh))
        self.add(alert("87702", 10, ["pfsense", "multiple_blocks"], {"srcip": "10.10.10.10", "dstip": "99.86.50.123", "dstport": "443"},
                       BASE + timedelta(minutes=1), agent=wazuh))
        # Docker bridge toggling promiscuous mode on the lab host
        self.add(alert("80710", 10, ["audit", "audit_anom"], {"audit": {"type": "ANOM_PROMISCUOUS"}}, BASE + timedelta(minutes=2)))
        self.assertEqual(self.correlate(), (0, 0))

    def test_firewall_blocks_from_attacker_still_open_a_case(self):
        wazuh = {"id": "000", "ip": "10.10.10.10", "name": "wazuh-server"}
        self.add(alert("87702", 10, ["pfsense", "multiple_blocks"], {"srcip": "10.10.20.40", "dstip": "10.10.30.20", "dstport": "8081"}, agent=wazuh))
        self.assertEqual(self.correlate(), (1, 0))


class GroqRateLimitTests(DBCase):
    def test_429_defers_the_cycle_instead_of_failing_it(self):
        import m4_ai
        self.load("case06_failed_404")
        self.correlate()
        calls = []
        def fake_assess(conn, case_id, profiles, send=False, allow_partial=False, settings=None):
            calls.append(case_id)
            raise ValueError("Groq API HTTP 429 code=rate_limit_exceeded. retry later")
        db = Path(self.folder.name) / "t.sqlite3"
        with patch.object(m4_ai, "assess", fake_assess):
            m4_ai.cli(["pending", "--send", "--db", str(db)])  # must not raise
        self.assertEqual(len(calls), 1)  # stopped after the first 429


class ReverseConnectionTests(DBCase):
    def test_outbound_back_to_attacker_joins_case_and_is_p1(self):
        self.load("case06_failed_404")
        self.add(alert("100703", 12, ["soc_behavior", "ids", "suricata", "outbound"],
                       {"src_ip": "10.10.30.20", "src_port": "40112", "dest_ip": "10.10.20.40", "dest_port": "4444",
                        "alert": {"signature_id": "1099001", "signature": "SOC outbound connection from server zone to attacker zone"}},
                       BASE + timedelta(seconds=40)))
        self.correlate()
        case = self.only_case()
        self.assertEqual(case["evidence_count"], 4)
        self.assertEqual(case_outcome(self.conn, case["case_id"], SETTINGS)["verdict"], "outbound_after_attack")
        self.assertEqual(self.priority(case)[0], "P1")
        meta = self.conn.execute("SELECT entity_key FROM m4_case_meta").fetchone()[0]
        self.assertNotIn("ent:", meta)


class E2ETests(DBCase):
    """Fixture alerts -> correlation -> payload -> behaviour outcome -> priority -> response proposals."""

    def test_case06_404_is_p2_without_isolation(self):
        self.load("case06_failed_404")
        self.correlate()
        case = self.only_case()
        payload, _, _ = build_payload(self.conn, case["case_id"], PROFILES, SETTINGS, enrich=False)
        self.assertEqual(payload["outcome_signals"]["verdict"], "attempt_failed_http_4xx_5xx")
        self.assertEqual(payload["outcome_signals"]["http_statuses"], [404])
        self.assertEqual({e["role"] for e in payload["evidence"]}, {"network", "http"})
        self.assertIn("T1083", [m["id"] for m in payload["mitre_attack"]])  # from ET metadata
        priority, text = self.priority(case)
        self.assertEqual(priority, "P2")
        m4_response.propose(self.conn, SETTINGS)
        self.assertEqual({r[0] for r in self.conn.execute("SELECT action FROM m4_response_actions")}, {"block_ip"})

    def test_docker_exec_before_attack_does_not_escalate(self):
        # Replays the shape of live case M4E-690E75D43FAF2DFD7DA4 (docker exec -u daemon 7 min before the re-fire).
        self.load("docker_exec_before_attack")
        self.correlate()
        case = self.only_case()
        outcome = case_outcome(self.conn, case["case_id"], SETTINGS)
        self.assertEqual(outcome["verdict"], "attempt_failed_http_4xx_5xx")
        self.assertEqual(len(outcome["admin_activity"]), 2)
        self.assertEqual(self.priority(case)[0], "P2")

    def test_docker_exec_after_attack_is_admin_activity(self):
        self.load("docker_exec_after_attack")
        self.correlate()
        case = self.only_case()
        outcome = case_outcome(self.conn, case["case_id"], SETTINGS)
        self.assertEqual(outcome["verdict"], "attempt_failed_http_4xx_5xx")
        self.assertIn("docker exec", outcome["admin_activity"][0]["why"])
        self.assertEqual(self.priority(case)[0], "P2")

    def test_rce_success_is_p1_and_isolation_proposed(self):
        self.load("rce_success")
        self.correlate()
        case = self.only_case()
        outcome = case_outcome(self.conn, case["case_id"], SETTINGS)
        self.assertEqual(outcome["verdict"], "post_exploitation_signs")
        self.assertEqual(self.priority(case)[0], "P1")
        m4_response.propose(self.conn, SETTINGS)
        actions = {r[0] for r in self.conn.execute("SELECT action FROM m4_response_actions")}
        self.assertEqual(actions, {"block_ip", "isolate_container"})


def tool_call(i, name, args):
    return {"id": f"call_{i}", "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}


class FakeChat:
    def __init__(self, turns, final):
        self.turns, self.final, self.bodies = list(turns), final, []

    def __call__(self, body, key):
        self.bodies.append(body)
        if "response_format" in body:
            return {"choices": [{"message": {"content": json.dumps(self.final)}}]}
        calls = self.turns.pop(0) if self.turns else []
        return {"choices": [{"message": {"content": "", "tool_calls": calls} if calls else {"content": "done"}}]}


VERDICT = {"verdict": "failed", "confidence": "high", "summary": "Yêu cầu bị 404.",
           "timeline": [{"time_utc": "2026-12-05T12:58:39Z", "event": "traversal 404", "refs": ["E01", "Q1-01"]}],
           "mitre": [{"id": "T1190", "reason": "x"}, {"id": "bogus", "reason": "y"}],
           "missing_evidence": [], "recommended_checks": []}


class AgentTests(DBCase):
    def setUp(self):
        super().setUp()
        self.load("docker_exec_before_attack")
        self.correlate()
        self.case = self.only_case()

    def run_agent(self, chat, **kw):
        with patch.dict("os.environ", {"GROQ_API_KEY": "MOCK"}), patch("soc_agent.load_dotenv"):
            return soc_agent.investigate(self.conn, self.case["case_id"], PROFILES, SETTINGS, send=True, chat=chat, few_shot=[], **kw)

    def test_bounded_steps_logged_and_untrusted(self):
        turns = [[tool_call(1, "query_alerts", {"ip": "10.10.20.40", "minutes_before": 999})],
                 [tool_call(2, "process_lookup", {"host": "ubuntu-endpoint"})],
                 [tool_call(3, "threat_intel", {"ip": "10.10.20.40"})]] + \
                [[tool_call(9 + i, "query_alerts", {"host": "10.10.30.20"})] for i in range(10)]
        chat = FakeChat(turns, VERDICT)
        self.assertEqual(self.run_agent(chat), "created")
        steps = self.conn.execute("SELECT step,tool,source FROM soc_agent_steps ORDER BY step").fetchall()
        self.assertEqual(len(steps), SETTINGS["agent"]["max_steps"])  # loop stops at the budget
        self.assertEqual(steps[0]["source"], "local_db")
        tool_msgs = [m for m in chat.bodies[-2]["messages"] if m["role"] == "tool"]
        self.assertTrue(all("untrusted_tool_result" in m["content"] for m in tool_msgs))
        first = json.loads(tool_msgs[0]["content"])["untrusted_tool_result"]
        self.assertGreater(first["returned"], 0)
        self.assertIn("url", first["hits"][0]["untrusted"])  # attacker URL kept apart and sanitised
        proc = json.loads(tool_msgs[1]["content"])["untrusted_tool_result"]
        classes = [h["pipeline_classification"]["possible_compromise"] for h in proc["hits"] if "pipeline_classification" in h]
        self.assertEqual(classes, [False, False])  # docker exec before the attack
        out = json.loads(self.conn.execute("SELECT output_json FROM soc_agent_runs").fetchone()[0])
        self.assertEqual(out["verdict"], "failed")
        self.assertEqual([m["id"] for m in out["mitre"]], ["T1190"])
        self.assertEqual(out["deterministic_outcome_signal"], "attempt_failed_http_4xx_5xx")
        self.assertNotIn("tools", chat.bodies[-1])  # final call is tool-free with a strict schema
        self.assertEqual(self.run_agent(FakeChat([], VERDICT)), "duplicate")

    def test_invalid_args_and_unknown_tools_are_refused(self):
        tools = soc_agent.Tools(self.conn, self.case, build_payload(self.conn, self.case["case_id"], PROFILES, SETTINGS, enrich=False)[0], SETTINGS)
        self.assertIn("error", tools.call(1, "query_alerts", {"ip": "1.2.3.4; rm -rf /"}))
        self.assertIn("error", tools.call(1, "process_lookup", {"host": "a b"}))
        self.assertIn("error", tools.call(1, "delete_index", {}))
        start, end = tools.window(10_000, 10_000)
        self.assertLessEqual((end - start), timedelta(minutes=2 * 30 + 10))

    def test_indexer_failure_falls_back_to_local_db(self):
        class Broken:
            def api(self, *a, **k):
                raise OSError("tunnel down")
        tools = soc_agent.Tools(self.conn, self.case, build_payload(self.conn, self.case["case_id"], PROFILES, SETTINGS, enrich=False)[0],
                                SETTINGS, indexer=Broken())
        r = tools.query_alerts(1, ip="10.10.20.40")
        self.assertTrue(r["source"].startswith("local_db (indexer unavailable: OSError)"))

    def test_indexer_used_when_available(self):
        seen = {}
        class Fake:
            def api(self, method, path, data=None):
                seen["q"] = data
                return {"hits": {"total": {"value": 1}, "hits": [{"_source": alert("100601", 10, ["attack"], {"src_ip": "10.10.20.40"})}]}}
        tools = soc_agent.Tools(self.conn, self.case, build_payload(self.conn, self.case["case_id"], PROFILES, SETTINGS, enrich=False)[0],
                                SETTINGS, indexer=Fake())
        r = tools.query_alerts(2, ip="10.10.20.40")
        self.assertEqual((r["source"], r["returned"], r["hits"][0]["id"]), ("indexer", 1, "Q2-01"))
        self.assertEqual(seen["q"]["size"], SETTINGS["agent"]["indexer_max_hits"])

    def test_unknown_refs_rejected_and_rate_limit(self):
        bad = dict(VERDICT, timeline=[{"time_utc": "x", "event": "y", "refs": ["E99"]}])
        self.assertEqual(self.run_agent(FakeChat([], bad)), "failed")
        def limited(body, key):
            raise soc_agent.RateLimited("Groq API HTTP 429 code=rate_limit_exceeded")
        self.assertEqual(self.run_agent(limited), "rate_limited")
        statuses = [r[0] for r in self.conn.execute("SELECT status FROM soc_agent_runs ORDER BY id")]
        self.assertEqual(statuses, ["failed", "rate_limited"])

    def test_agent_verdict_only_raises_priority(self):
        self.assertEqual(m4_notify.combine("P3", None, {"verdict": "unknown"}, "succeeded"), "P2")
        self.assertEqual(m4_notify.combine("P2", None, {"verdict": "unknown"}, "succeeded"), "P2")  # P1 needs success signs
        self.assertEqual(m4_notify.combine("P2", None, {"verdict": "unknown"}, "failed"), "P2")  # never lowers


class ActionTests(DBCase):
    def setUp(self):
        super().setUp()
        self.load("rce_success")
        self.correlate()
        m4_response.propose(self.conn, SETTINGS)
        self.ids = {r["action"]: r["id"] for r in self.conn.execute("SELECT id,action FROM m4_response_actions")}

    def approve(self, action):
        m4_response.decide(self.conn, self.ids[action], "approved", "an1", "ok")

    def test_requires_approval_and_defaults_to_dry_run(self):
        with self.assertRaisesRegex(ValueError, "approved"):
            soc_actions.execute(self.conn, self.ids["block_ip"], "op", SETTINGS)
        self.approve("block_ip")
        def never(*a, **k):
            raise AssertionError("must not touch the network")
        mode, _ = soc_actions.execute(self.conn, self.ids["block_ip"], "op", SETTINGS, live=True, opener=never, runner=never)
        self.assertEqual(mode, "dry_run")  # execute_live=false in soc.json wins over --live
        audit = self.conn.execute("SELECT * FROM soc_action_audit").fetchone()
        self.assertEqual((audit["mode"], json.loads(audit["plan_json"])["address"]), ("dry_run", "10.10.20.40"))
        self.assertEqual(self.conn.execute("SELECT status FROM m4_response_actions WHERE id=?", (self.ids["block_ip"],)).fetchone()[0], "approved")

    def test_live_pfsense_with_fake_api(self):
        self.approve("block_ip")
        settings = json.loads(json.dumps(SETTINGS))
        settings["response"].update({"execute_live": True})
        settings["response"]["pfsense"]["base_url"] = "https://pfsense.lab.test"
        calls = []
        class Resp:
            def __init__(self, body): self.body = body
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self, n): return json.dumps(self.body).encode()
        def opener(req, timeout, context):
            calls.append((req.get_method(), req.full_url, req.data and json.loads(req.data), req.get_header("X-api-key")))
            if req.get_method() == "GET":
                return Resp({"data": [{"id": 3, "name": "SOC_BLOCKLIST", "address": ["203.0.113.1"]}]})
            return Resp({"code": 200})
        with patch.dict("os.environ", {"PFSENSE_API_KEY": "K"}), patch("soc_actions.load_dotenv"):
            mode, result = soc_actions.execute(self.conn, self.ids["block_ip"], "op", settings, live=True, opener=opener)
        self.assertEqual(mode, "live")
        self.assertEqual(calls[1][:3], ("PATCH", "https://pfsense.lab.test/api/v2/firewall/alias",
                                        {"id": 3, "address": ["203.0.113.1", "10.10.20.40"], "apply": True}))
        self.assertEqual(calls[2][:2], ("POST", "https://pfsense.lab.test/api/v2/firewall/apply"))
        self.assertTrue(all(c[3] == "K" for c in calls))
        self.assertEqual(self.conn.execute("SELECT status FROM m4_response_actions WHERE id=?", (self.ids["block_ip"],)).fetchone()[0], "done")

    def test_isolate_needs_container_name_and_uses_argv(self):
        self.approve("isolate_container")
        target = self.conn.execute("SELECT target FROM m4_response_actions WHERE id=?", (self.ids["isolate_container"],)).fetchone()[0]
        self.assertEqual(target, "socv4-case06-apache")  # from assets.json services
        mode, _ = soc_actions.execute(self.conn, self.ids["isolate_container"], "op", SETTINGS)
        self.assertEqual(mode, "dry_run")
        with self.assertRaisesRegex(ValueError, "container name"):  # unmapped service stays manual
            soc_actions.plan({"action": "isolate_container", "target": "10.10.30.20:9999"}, SETTINGS)
        settings = json.loads(json.dumps(SETTINGS))
        settings["response"].update({"execute_live": True})
        settings["response"]["docker_host"]["ssh_target"] = "soc@10.10.30.20"
        p = soc_actions.plan({"action": "isolate_container", "target": "socv4-case06-apache"}, settings)
        ran = []
        r = soc_actions.run_docker(p, runner=lambda argv, **k: ran.append((argv, k)) or SimpleNamespace(returncode=0, stdout="ok", stderr=""))
        self.assertEqual(ran[0][0][-3:], ["docker", "pause", "socv4-case06-apache"])
        self.assertFalse(ran[0][1]["shell"])
        self.assertIn("pause ok", r)
        with self.assertRaises(ValueError):
            soc_actions.plan({"action": "isolate_container", "target": "x;reboot"}, settings)

    def test_protected_ip_refused(self):
        with self.assertRaisesRegex(ValueError, "protected"):
            soc_actions.plan({"action": "block_ip", "target": "10.10.10.10"}, SETTINGS)


class FeedbackTests(DBCase):
    def test_record_fewshot_and_fp_rate(self):
        self.load("case06_failed_404")
        self.load("rce_success", BASE + timedelta(hours=3))
        self.correlate(); self.correlate(BASE + timedelta(hours=3))
        cases = [r[0] for r in self.conn.execute("SELECT case_id FROM m4_cases ORDER BY anchor_utc")]
        self.assertEqual(len(cases), 2)
        soc_feedback.record(self.conn, cases[0], "true_positive", "an1", "Thử khai thác thất bại", "failed")
        soc_feedback.record(self.conn, cases[1], "false_positive", "an1", "Lab test", "unknown")
        soc_feedback.record(self.conn, cases[1], "true_positive", "an1", "Đã xác minh RCE", "succeeded")  # latest wins
        with self.assertRaises(ValueError):
            soc_feedback.record(self.conn, cases[0], "maybe", "an1", "x")
        shots = soc_feedback.few_shot(self.conn, SETTINGS, exclude_case=cases[0])
        self.assertEqual(len(shots), 1)
        self.assertEqual((shots[0]["analyst_verdict"], shots[0]["pipeline_outcome_signal"]), ("true_positive", "post_exploitation_signs"))
        self.assertNotIn("passwd", json.dumps(shots))  # no attacker text in examples
        s = soc_feedback.metrics(self.conn)["summary"]
        self.assertEqual((s["feedback_cases"], s["false_positive_rate"]), (2, 0.0))


class IntegrationTests(DBCase):
    def test_registry_and_thehive_stub(self):
        self.assertEqual([m.NAME for m in integrations.enabled(SETTINGS)], ["telegram"])
        both = {"integrations": {"telegram": {"enabled": True}, "thehive": {"enabled": True, "url": "https://hive.lab.test"}}}
        self.assertEqual([m.NAME for m in integrations.enabled(both)], ["telegram", "thehive"])
        with patch.dict("os.environ", {"THEHIVE_API_KEY": ""}):
            self.assertFalse(thehive.configured(both["integrations"]["thehive"]))
        self.load("case06_failed_404")
        self.correlate()
        case = self.only_case()
        payload, _, _ = build_payload(self.conn, case["case_id"], PROFILES, SETTINGS, enrich=False)
        a = thehive.build_alert(case, "P2", payload)
        self.assertEqual((a["sourceRef"], a["severity"]), (case["case_id"], 3))
        self.assertNotIn("passwd", json.dumps(a))

    def test_unconfigured_channel_is_skipped_per_channel(self):
        self.load("case06_failed_404")
        self.correlate()
        both = json.loads(json.dumps(SETTINGS))
        both["integrations"]["thehive"].update({"enabled": True, "url": "https://hive.lab.test"})
        sent = []
        with patch("m4_notify.load_dotenv"), patch("m4_notify.now", return_value=BASE + timedelta(minutes=20)), \
             patch.dict("os.environ", {"TELEGRAM_BOT_TOKEN": "T", "TELEGRAM_CHAT_ID": "C", "THEHIVE_API_KEY": ""}):
            self.assertEqual(m4_notify.pending(self.conn, PROFILES, both, send=True, sender=lambda *a, **k: sent.append(a)), 1)
        self.assertEqual([r[0] for r in self.conn.execute("SELECT channel FROM m4_notifications")], ["telegram"])


if __name__ == "__main__":
    unittest.main()
