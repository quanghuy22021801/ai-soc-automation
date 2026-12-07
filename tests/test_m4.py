import hashlib
import json
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime,timezone
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"app"))
from m4_engine import SCHEMA, correlate,build_payload,load_profiles,open_db,digest,ts,dt,attach_artifact,DEFAULT_ARTIFACT_ROOT
from m4_ai import eligibility,effective_hash,assess

CONF=Path(__file__).resolve().parents[1]/"config"/"m4_profiles.json"

def t(x):return "2026-11-18T"+x+"Z"

class M4Tests(unittest.TestCase):
    def setUp(self):
        self.folder=tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.path=Path(self.folder.name)/"test.sqlite3"
        conn=sqlite3.connect(self.path)
        conn.executescript('''CREATE TABLE alerts(id INTEGER PRIMARY KEY,source_id TEXT UNIQUE,agent_id TEXT,rule_id TEXT,raw_json TEXT,sha256 TEXT,event_time_utc TEXT);''')
        conn.commit()
        conn.close()
        self.conn=open_db(self.path,writable=True)
        self.addCleanup(self.conn.close)
        self.profiles=load_profiles(CONF)

    def event(self,source,rule,clock,extra,good=True,agent="001"):
        x={"timestamp":t(clock),"agent":{"id":agent},"rule":{"id":rule},"data":extra}
        raw=json.dumps(x,sort_keys=True,separators=(",",":"))
        sha=digest(raw) if good else "bad"
        self.conn.execute("INSERT INTO alerts(source_id,agent_id,rule_id,raw_json,sha256,event_time_utc) VALUES(?,?,?,?,?,?)",
                          (source,agent,rule,raw,sha,t(clock)))
        self.conn.commit()

    def seed(self):
        self.event("n1","100423","08:20:18",{"alert":{"signature_id":10046604},"src_ip":"10.10.20.40","dest_ip":"10.10.10.20","dest_port":61626})
        self.event("n2","100423","08:20:19",{"alert":{"signature_id":"10046604"},"src_ip":"10.10.20.40","dest_ip":"10.10.10.20","dest_port":61626})
        self.event("h1","100424","08:20:20",{"event_type":"socv3_http_access","method":"GET","uri":"/poc.xml","status":200,"src_ip":"172.18.0.2","dst_ip":"172.18.0.1"})
        self.event("h2","100424","08:20:20",{"event_type":"socv3_http_access","method":"HEAD","uri":"/poc.xml","status":200,"src_ip":"172.18.0.1","dst_ip":"172.18.0.1"})
        self.event("e1","100422","08:20:31",{"audit":{"cwd":"/opt/activemq","exe":"/bin/touch","pid":"304091","ppid":"42222","success":"yes","execve":{"a0":"touch"}}})
        self.event("d1","100425","08:00:00",{"event_type":"socv3_docker_inventory","container_name":"/socv3-case04-activemq","image":"vulhub/activemq:5.17.3"})
        # Old host alert outside correlation window must not be included.
        self.event("e-old","100422","05:00:00",{"audit":{"cwd":"/opt/activemq","exe":"/bin/touch","success":"yes"}})

    def run_correlation(self):
        return correlate(self.conn,self.profiles,dt(t("08:18:00")),dt(t("08:24:00")))

    def test_multi_source_no_old_or_head_and_dedupe(self):
        self.seed()
        self.assertEqual(self.run_correlation(),(1,0))
        case=self.conn.execute("SELECT * FROM m4_cases").fetchone()
        self.assertEqual(case["evidence_count"],5) # 2 network, HTTP GET, audit, inventory
        payload, mapping, row=build_payload(self.conn,case["case_id"],self.profiles)
        self.assertEqual({e["role"] for e in payload["evidence"]},{"network","http","endpoint","asset"})
        self.assertEqual(len(mapping),5)
        self.assertTrue(eligibility(row,payload,self.profiles[0],allow_partial=True)[0])
        self.assertEqual(self.run_correlation(),(0,0))
        self.assertEqual(self.conn.execute("SELECT count(*) FROM m4_cases").fetchone()[0],1)
        self.assertNotIn("HEAD",json.dumps(payload))
        self.assertNotIn("05:00:00",json.dumps(payload))

    def test_reject_corrupted_m1_hash(self):
        self.event("evil","100423","08:20:18",{"alert":{"signature_id":10046604},"dest_ip":"10.10.10.20","dest_port":61626},good=False)
        with self.assertRaisesRegex(ValueError,"SHA-256 mismatch"):
            self.run_correlation()

    def test_two_close_sessions_do_not_share_http_or_audit(self):
        self.event("nA","100423","08:20:18",{"alert":{"signature_id":10046604},"dest_ip":"10.10.10.20","dest_port":61626})
        self.event("nB","100423","08:22:00",{"alert":{"signature_id":10046604},"dest_ip":"10.10.10.20","dest_port":61626})
        self.event("hB","100424","08:22:10",{"event_type":"socv3_http_access","method":"GET","uri":"/poc.xml","status":200,"src_ip":"172.18.0.2","dst_ip":"172.18.0.1"})
        self.event("eB","100422","08:22:22",{"audit":{"cwd":"/opt/activemq","exe":"/bin/touch","success":"yes"}})
        self.assertEqual(self.run_correlation(),(2,0))
        pairs=[(r["case_id"],r["source_id"]) for r in self.conn.execute("SELECT case_id,source_id FROM m4_case_evidence")]
        self.assertEqual(len([a for a,b in pairs if b=="hB"]),1)
        self.assertEqual(len([a for a,b in pairs if b=="eB"]),1)
        self.assertEqual(self.conn.execute("SELECT count(*) FROM m4_cases").fetchone()[0],2)

    def test_mocked_groq_one_assessment_per_evidence_version(self):
        self.seed();self.run_correlation()
        case=self.conn.execute("SELECT * FROM m4_cases").fetchone()
        output={"classification":"suspicious","summary":"Synthetic test only", "observations":[{"finding":"Matched demo network event","evidence_refs":["E01"]}],"limitations":["No independent exploit success validation"],"next_checks":["Review PCAP"]}
        stub=SimpleNamespace(request_assessment=lambda *args:("fake-response-1","openai/gpt-oss-120b",output))
        with patch.dict(sys.modules,{"ai_triage":stub}),patch.dict("os.environ",{"GROQ_API_KEY":"MOCK_KEY"}),patch("m4_ai.now",return_value=dt(t("09:00:00"))):
            self.assertEqual(assess(self.conn,case["case_id"],self.profiles,send=True),"created")
            self.assertEqual(assess(self.conn,case["case_id"],self.profiles,send=True),"duplicate")
        self.assertEqual(self.conn.execute("SELECT count(*) FROM m4_assessments").fetchone()[0],1)

    def test_no_matching_agent_or_time(self):
        self.event("other-agent","100423","08:20:18",{"alert":{"signature_id":10046604},"dest_ip":"10.10.10.20","dest_port":61626},agent="002")
        self.assertEqual(self.run_correlation(),(0,0))

    def test_artifact_verified_and_fingerprint_changes(self):
        self.seed();self.run_correlation()
        case=self.conn.execute("SELECT * FROM m4_cases").fetchone()
        payload,_,_=build_payload(self.conn,case["case_id"],self.profiles)
        initial=effective_hash(case,payload)
        p=Path(self.folder.name)/"edge.pcap0"
        p.write_bytes(b"\xd4\xc3\xb2\xa1"+b"\x00"*40)
        # Imported test artifacts go to an explicit temporary target, never the live data/ tree.
        target=Path(self.folder.name)/"m4_artifacts"
        with self.assertRaisesRegex(ValueError,"SHA-256 mismatch"):
            attach_artifact(self.conn,case["case_id"],p,"pcap_edge","00"*32,target_root=target)
        attach_artifact(self.conn,case["case_id"],p,"pcap_edge",hashlib.sha256(p.read_bytes()).hexdigest(),target_root=target)
        self.assertTrue((target/case["case_id"]).is_dir())
        self.assertFalse((DEFAULT_ARTIFACT_ROOT/case["case_id"]).exists())
        payload2,_,_=build_payload(self.conn,case["case_id"],self.profiles)
        self.assertNotEqual(initial,effective_hash(case,payload2))

    def test_payload_context_comes_from_own_profile(self):
        self.seed();self.run_correlation()
        case=self.conn.execute("SELECT * FROM m4_cases").fetchone()
        payload,_,_=build_payload(self.conn,case["case_id"],self.profiles)
        self.assertEqual(payload["context"]["limitations"],self.profiles[0]["assessment_context"]["limitations"])
        other=json.loads(json.dumps(self.profiles))
        other[0]["assessment_context"]={"pfSense_clock":"synchronized via NTP","limitations":["Synthetic new-case caveat"]}
        payload2,_,_=build_payload(self.conn,case["case_id"],other)
        self.assertEqual(payload2["context"]["limitations"],["Synthetic new-case caveat"])
        self.assertEqual(payload2["context"]["pfSense_clock"],"synchronized via NTP")
        self.assertNotIn("CVE-2023-46604",json.dumps(payload2))

    def test_profile_without_assessment_context_is_rejected(self):
        raw=json.loads(CONF.read_text(encoding="utf-8"))
        raw["profiles"][0].pop("assessment_context")
        bad=Path(self.folder.name)/"bad_profiles.json"
        bad.write_text(json.dumps(raw),encoding="utf-8")
        with self.assertRaisesRegex(ValueError,"assessment_context"):
            load_profiles(bad)

if __name__=="__main__":unittest.main()
