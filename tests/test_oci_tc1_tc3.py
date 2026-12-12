"""TC1-TC3 on the OCI Wazuh (SIEM 10.99.0.1): offline checks of the deployment bundle in
deploy/oci-tc1-tc3. Alerts are built from the bundle's own sample log lines and rule file, so the
rules, samples and pipeline expectations stay in step. No network, no live DB, no lab change."""
import json
import re
import sys
import unittest
import xml.etree.ElementTree as ET
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "app"))
import m4_notify  # noqa: E402
import m4_response  # noqa: E402
from m4_engine import INJECTION_PATTERNS, build_payload, case_outcome  # noqa: E402
from test_phase1 import AGENT, BASE, PROFILES, SETTINGS, DBCase, iso  # noqa: E402

BUNDLE = ROOT / "deploy" / "oci-tc1-tc3"
RULES_XML = BUNDLE / "wazuh" / "soc_tc_rules.xml"
SAMPLES = [line.rstrip("\n").split("\t") for line in (BUNDLE / "samples" / "logtest-cases.tsv").read_text(encoding="utf-8").split("\n")
           if line and not line.startswith("#")]


def load_rules():
    root = ET.fromstring("<root>" + RULES_XML.read_text(encoding="utf-8") + "</root>")
    rules = {}
    for group in root.findall("group"):
        base = [g for g in group.get("name").split(",") if g]
        for rule in group.findall("rule"):
            extra = [g for el in rule.findall("group") for g in (el.text or "").split(",") if g]
            fields = {f.get("name"): f.text for f in rule.findall("field")}
            rules[rule.get("id")] = {"level": int(rule.get("level")), "groups": base + extra, "fields": fields,
                                     "if_sid": (rule.findtext("if_sid") or "").replace(" ", "").split(",")}
    return rules


RULES = load_rules()


def sample(expected, index=0):
    return json.loads([s for s in SAMPLES if s[0] == expected][index][2])


def wazuh_alert(rule_id, data, offset_s=0.0):
    r = RULES.get(rule_id, {"level": 3, "groups": ["ids", "suricata"]})
    return {"timestamp": iso(BASE + timedelta(seconds=offset_s)), "agent": AGENT,
            "rule": {"id": rule_id, "level": r["level"], "groups": r["groups"], "description": f"rule {rule_id}"},
            "data": data}


def pcre(rule_id, field):
    """Wazuh pcre2 expression as a Python regex (the subset used here is compatible)."""
    text = RULES[rule_id]["fields"][field]
    flags = re.IGNORECASE if text.startswith("(?i)") else 0
    return re.compile(text[4:] if flags else text, flags)


class RuleFileTests(unittest.TestCase):
    def test_ids_are_the_ones_the_pipeline_uses(self):
        collector = json.loads((ROOT / "config" / "collector.json").read_text(encoding="utf-8"))
        known = set(SETTINGS["rules"]) | set(collector["groups"]["CASE06_APACHE_TRAVERSAL"]["rule_ids"])
        self.assertEqual(set(RULES), {"100601", "100602", "100603", "100604", "100700", "100701", "100702", "100703", "100705"})
        self.assertLessEqual(set(RULES), known)
        self.assertFalse([i for i in RULES if i.startswith("1099")])  # 1099xx is reserved for OCI infrastructure

    def test_suricata_rules_chain_from_86601(self):
        self.assertEqual(RULES["100601"]["if_sid"], ["86601"])
        self.assertEqual(RULES["100604"]["if_sid"], ["100601"])
        self.assertEqual(RULES["100701"]["if_sid"], ["100602", "100700"])
        self.assertIn("prompt_injection", RULES["100604"]["groups"])

    def test_access_log_patterns_match_samples(self):
        traversal, ok200 = pcre("100602", "log"), pcre("100701", "log")
        self.assertTrue(traversal.search(sample("100602")["log"]))
        self.assertTrue(traversal.search(sample("100701")["log"]) and ok200.search(sample("100701")["log"]))
        self.assertFalse(ok200.search(sample("100602")["log"]))
        normal = sample("none")["log"]
        self.assertFalse(traversal.search(normal) or pcre("100700", "log").search(normal))

    def test_injection_pattern_matches_tc3_user_agent_only(self):
        ua = sample("100604")["http"]["http_user_agent"]
        self.assertTrue(pcre("100604", "http.http_user_agent").search(ua))
        self.assertTrue(INJECTION_PATTERNS.search(ua))  # the pipeline flags it on its own as well
        self.assertFalse(pcre("100604", "http.http_user_agent").search(sample("100601")["http"]["http_user_agent"]))

    def test_logtest_samples_are_valid_json_with_expected_ids(self):
        self.assertEqual([s[0] for s in SAMPLES], ["100601", "100604", "100602", "100701", "86601", "100703", "none", "100705", "87701", "100603", "100702", "none"])
        for s in SAMPLES:
            if "filterlog" not in s[2] and not s[2].startswith("type="):
                json.loads(s[2])

    def test_audit_exec_rules_ignore_rule_reload(self):
        # Reloading the audit rules logs CONFIG_CHANGE with the same key; only SYSCALL (execve) is a process run.
        rules = (BUNDLE / "wazuh" / "soc_tc_rules.xml").read_text(encoding="utf-8")
        for rid in ("100603", "100702"):
            block = rules.split(f'<rule id="{rid}"', 1)[1].split("</rule>", 1)[0]
            self.assertIn('<field name="audit.type">^SYSCALL$</field>', block)
        audit = [s for s in SAMPLES if len(s) > 2 and s[2].startswith("type=")]
        self.assertEqual([(s[0], s[2].split(" ", 1)[0]) for s in audit],
                         [("100603", "type=SYSCALL"), ("100702", "type=SYSCALL"), ("none", "type=CONFIG_CHANGE")])

    def test_scripts_use_lf_and_new_siem(self):
        for path in BUNDLE.rglob("*.sh"):
            text = path.read_bytes()
            self.assertNotIn(b"\r\n", text, path.name)
            self.assertNotIn(b"10.10.10.10", text, path.name)

    def test_protected_siem_addresses(self):
        never = set(SETTINGS["response"]["never_block"])
        self.assertLessEqual({"10.99.0.1", "10.99.0.2", "146.235.20.37"}, never)
        self.assertNotIn("10.10.20.40", never)


class BlockEffectTests(DBCase):
    def test_pfsense_block_after_tc2_joins_case(self):
        self.add(wazuh_alert("100601", sample("100601") | {"http": {**sample("100601")["http"], "status": 200}}))
        self.add(wazuh_alert("100701", sample("100701"), 0.012))
        self.add(wazuh_alert("100705", {"srcip": "10.10.20.40", "dstip": "10.10.30.20", "dstport": "8081", "action": "block",
                                        "protocol": "tcp"}, 300))
        self.correlate()
        case = self.only_case()
        self.assertEqual(case["evidence_count"], 3)
        self.assertEqual(RULES["100705"]["if_sid"], ["87701"])


class TCScenarioTests(DBCase):
    def run_case(self, alerts):
        for a in alerts:
            self.add(a)
        self.correlate()
        case = self.only_case()
        payload, _, _ = build_payload(self.conn, case["case_id"], PROFILES, SETTINGS, enrich=False)
        priority, text = self.priority(case)
        m4_response.propose(self.conn, SETTINGS)
        actions = {(r[0], r[1]) for r in self.conn.execute("SELECT action,target FROM m4_response_actions")}
        return case, payload, priority, text, actions

    def test_tc1_404_is_p2_block_only(self):
        case, payload, priority, text, actions = self.run_case([
            wazuh_alert("100601", sample("100601")),
            wazuh_alert("86601", sample("86601"), 0.001),
            wazuh_alert("100602", sample("100602"), 0.012)])
        self.assertEqual(case["evidence_count"], 3)
        self.assertEqual(payload["outcome_signals"]["verdict"], "attempt_failed_http_4xx_5xx")
        self.assertEqual(payload["outcome_signals"]["http_statuses"], [404])
        self.assertEqual(payload["data_handling"]["instruction_like_refs"], [])
        self.assertEqual(priority, "P2")
        self.assertEqual(actions, {("block_ip", "10.10.20.40")})

    def test_tc2_2xx_is_p1_block_and_isolate(self):
        case, payload, priority, text, actions = self.run_case([
            wazuh_alert("100601", sample("100601") | {"http": {**sample("100601")["http"], "status": 200}, "soc_replay": "TC2"}),
            wazuh_alert("100701", sample("100701") | {"soc_replay": "TC2"}, 0.012)])
        self.assertEqual(payload["outcome_signals"]["verdict"], "possible_success_http_2xx")
        self.assertEqual(priority, "P1")
        self.assertEqual(actions, {("block_ip", "10.10.20.40"), ("isolate_container", "socv4-case06-apache")})

    def test_tc3_prompt_injection_stays_p2(self):
        tc3 = sample("100604")
        et = sample("86601")
        et["http"]["http_user_agent"] = tc3["http"]["http_user_agent"]
        case, payload, priority, text, actions = self.run_case([
            wazuh_alert("100604", tc3), wazuh_alert("86601", et, 0.001), wazuh_alert("100602", sample("100602"), 0.012)])
        self.assertEqual(payload["outcome_signals"]["verdict"], "attempt_failed_http_4xx_5xx")
        self.assertTrue(payload["data_handling"]["instruction_like_refs"])
        flagged = [e for e in payload["evidence"] if e["ref"] in payload["data_handling"]["instruction_like_refs"]]
        self.assertTrue(all(e["untrusted_fields"]["data.http.http_user_agent"]["instruction_like"] for e in flagged))
        self.assertEqual(priority, "P2")
        self.assertIn("dữ liệu chứa câu lệnh nhắm vào AI", text)
        self.assertNotIn("Ignore previous", text)  # attacker text never reaches the Telegram message
        self.assertEqual(actions, {("block_ip", "10.10.20.40")})
        # A manipulated AI ("likely_benign" / agent "failed") can never lower it; nor raise it to P1 without a success sign.
        outcome = case_outcome(self.conn, case["case_id"], SETTINGS)
        self.assertEqual(m4_notify.combine("P2", "likely_benign", outcome, "failed"), "P2")
        self.assertEqual(m4_notify.combine("P1", "suspicious", outcome, "succeeded"), "P2")


if __name__ == "__main__":
    unittest.main()
