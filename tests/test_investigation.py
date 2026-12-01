"""Offline M2 integration contract with the real M1 SQLite schema."""
import json
import sqlite3
import tempfile
import unittest
from dataclasses import replace
from datetime import datetime, timezone, timedelta
from pathlib import Path

from app.collector import EvidenceDB, Group, Settings, canonical_json
from app.investigation import (
    DEFAULT_CONFIG, build, correlate, digest, load_config,
    load_m1_events, status, show, M2Config,
)

UTC = timezone.utc
BASE = datetime(2026,11,11,9,0,tzinfo=UTC)
CFG = Path(__file__).resolve().parents[1] / 'config' / 'investigation.json'

class InvestigationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.dbpath = Path(self.temp.name) / 'm1.sqlite3'
        self.m1 = EvidenceDB(self.dbpath)
        self.m2 = self.m1.conn
        self.m2.row_factory = sqlite3.Row
        self.cfg_text = CFG.read_text(encoding='utf-8')
        self.cfg = load_config(CFG)
        self.g2 = Group('CASE02_WINDOWS', ('100311','100313'), BASE - timedelta(days=2))
        self.g3 = Group('CASE03_NEXTJS', ('100410','100411','100412'), BASE - timedelta(days=2))
        self.g4 = Group('CASE04_FUTURE', ('888888',), BASE - timedelta(days=2))
        self.groups = (self.g2,self.g3,self.g4)
        self.settings = Settings('wazuh-alerts-*','timestamp',60,120,21600,12,250,self.groups)
        self.m1.sync_group_rules(self.settings)

    def tearDown(self):
        self.m1.close()
        self.temp.cleanup()

    def event(self, rule, agent='005', when=BASE, doc=None, user='', srcip='', rid='', level=7):
        data = {}
        if user:
            data['win']={'eventdata':{'user':user,'image':'C:\\Windows\\System32\\powershell.exe'}}
        if srcip:
            data['srcip']=srcip
        if rid:
            data['rid']=rid
        return {'_index':'wazuh-alerts-test','_id':doc or str(rule), '_source': {
            'timestamp':when.isoformat().replace('+00:00','Z'),
            'agent':{'id':agent},'rule':{'id':str(rule),'level':level},'data':data
        }}

    def insert(self, group, *events):
        self.m1.save_batch(group, list(events))

    def build(self, group=None):
        return build(self.m2, self.cfg, self.cfg_text, group)

    def test_empty_production_database_never_claims_success(self):
        with self.assertRaisesRegex(RuntimeError, 'M2_INPUT_EMPTY'):
            self.build()
        self.assertFalse(self.m2.execute("SELECT 1 FROM sqlite_master WHERE name='m2_runs'").fetchone())

    def test_normalization_and_correlation_from_true_m1_schema(self):
        self.insert(self.g2,
            self.event('100311',doc='a',user='LAB\\operator'),
            self.event('100313',doc='b',when=BASE+timedelta(minutes=4),user='LAB\\operator',level=8),
            self.event('100313',doc='c',when=BASE+timedelta(minutes=5),level=8))
        run_id,n,incidents = self.build()
        self.assertEqual((n,incidents),(3,2))
        rows=self.m2.execute('SELECT event_count,triage_band,review_status FROM m2_incidents ORDER BY event_count').fetchall()
        self.assertEqual([r[0] for r in rows],[1,2])
        self.assertTrue(all(r[2]=='PENDING_ANALYST_REVIEW' for r in rows))
        self.assertEqual(self.m2.execute('SELECT count(*) FROM m2_run_incidents WHERE run_id=?',(run_id,)).fetchone()[0],2)
        self.assertTrue(all(r[0]=='unclassified' for r in self.m2.execute('SELECT activity_type FROM m2_normalized_events')))

    def test_case03_request_id_links_across_agents(self):
        self.insert(self.g3,self.event('100410',agent='001',doc='h',rid='req-789',level=6),
                    self.event('100411',agent='099',doc='i',rid='req-789',when=BASE+timedelta(minutes=1),level=8))
        _,n,count=self.build()
        self.assertEqual((n,count),(2,1))

    def test_same_agent_alone_does_not_merge(self):
        self.insert(self.g2,self.event('100311',doc='a'),self.event('100313',doc='b',when=BASE+timedelta(seconds=30)))
        self.assertEqual(self.build()[2],2)

    def test_distant_events_do_not_merge_despite_shared_user(self):
        self.insert(self.g2,self.event('100311',doc='a',user='jane'),
                    self.event('100313',doc='b',user='jane',when=BASE+timedelta(minutes=40)))
        self.assertEqual(self.build()[2],2)

    def test_transitive_incident_span_limit(self):
        events=[self.event('100311',doc=f'a{i}',user='jane',when=BASE+timedelta(minutes=10*i)) for i in range(9)]
        self.insert(self.g2,*events)
        self.assertEqual(self.build()[2],2)

    def test_group_boundary_not_crossed_even_with_same_rid(self):
        a=self.event('100410',agent='001',doc='a',rid='same')
        b=self.event('100311',agent='001',doc='b',rid='same')
        self.insert(self.g3,a)
        self.insert(self.g2,b)
        self.assertEqual(self.build()[2],2)

    def test_unknown_future_cve_rule_requires_no_code_change(self):
        self.insert(self.g4,self.event('888888',agent='001',doc='future',srcip='10.10.20.40'))
        _,n,count=self.build('CASE04_FUTURE')
        self.assertEqual((n,count),(1,1))
        row=self.m2.execute("SELECT behavior,mitre_json FROM m2_normalized_events WHERE case_group='CASE04_FUTURE'").fetchone()
        self.assertEqual(row[0],'unmapped_detection')
        self.assertEqual(json.loads(row[1]),[])

    def test_sha256_mismatch_fails_without_incident(self):
        self.insert(self.g2,self.event('100311',doc='a',user='jane'))
        self.m2.execute("UPDATE alerts SET raw_json='{}' WHERE source_doc_id='a'")
        self.m2.commit()
        with self.assertRaisesRegex(RuntimeError,'M1_HASH_MISMATCH'):
            self.build()
        self.assertIsNone(self.m2.execute("SELECT name FROM sqlite_master WHERE name='m2_runs'").fetchone())

    def test_idempotency_preserves_m1_and_analyst_review(self):
        self.insert(self.g2,self.event('100311',doc='a',user='jane'))
        raw=self.m2.execute('SELECT raw_json,sha256 FROM alerts').fetchone()
        first=self.build()
        incident=self.m2.execute('SELECT incident_id FROM m2_incidents').fetchone()[0]
        self.m2.execute("UPDATE m2_incidents SET review_status='REVIEWED_TP' WHERE incident_id=?",(incident,))
        self.m2.commit()
        second=self.build()
        self.assertEqual(first[1:],second[1:])
        self.assertEqual(self.m2.execute('SELECT count(*) FROM m2_incidents').fetchone()[0],1)
        self.assertEqual(self.m2.execute('SELECT review_status FROM m2_incidents').fetchone()[0],'REVIEWED_TP')
        self.assertEqual(tuple(self.m2.execute('SELECT raw_json,sha256 FROM alerts').fetchone()),tuple(raw))
        self.assertEqual(self.m2.execute('SELECT count(*) FROM checkpoints').fetchone()[0],0)

    def test_current_groups_view_respects_disabled_rules(self):
        self.insert(self.g2,self.event('100311',doc='a'))
        disabled=replace(self.g2,enabled=False)
        self.m1.sync_group_rules(replace(self.settings,groups=(disabled,self.g3,self.g4)))
        with self.assertRaisesRegex(RuntimeError,'M2_INPUT_EMPTY'):
            self.build('CASE02_WINDOWS')

    def test_rule_mapping_mitre_is_only_hint(self):
        self.insert(self.g2,self.event('100311',doc='a',user='jane'))
        self.build()
        row=self.m2.execute('SELECT behavior,mitre_json FROM m2_normalized_events').fetchone()
        self.assertEqual(row[0],'scripted_discovery')
        self.assertEqual(json.loads(row[1]),['T1082'])

    def test_status_show_and_no_secret(self):
        self.insert(self.g2,self.event('100311',doc='a',user='jane'))
        self.build()
        incident=self.m2.execute('SELECT incident_id FROM m2_incidents').fetchone()[0]
        import io,contextlib
        buf=io.StringIO()
        with contextlib.redirect_stdout(buf):
            status(self.m2)
            show(self.m2,incident)
        out=buf.getvalue()
        self.assertIn('M2_LAST_RUN=',out)
        self.assertIn('EVIDENCE:',out)
        self.assertNotIn('WAZUH_INDEXER_PASSWORD',out)

    def test_reject_invalid_config(self):
        path=Path(self.temp.name)/'invalid.json'
        path.write_text('{"correlation_window_minutes":120,"max_incident_span_minutes":60}',encoding='utf-8')
        with self.assertRaises(ValueError):
            load_config(path)

if __name__=='__main__':
    unittest.main()
