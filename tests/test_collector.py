"""Offline contract tests: no access to Wazuh and no real incident claims."""
import json
import io
from contextlib import redirect_stdout
from pathlib import Path
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))
from collector import (EvidenceDB, Group, Settings, canonical_json, collect_range,
                       fingerprint, iso, parse_time, sha256)

UTC = timezone.utc


class FakeIndexer:
    """Simulates Wazuh PIT pages, so >100 and recovery are tested."""
    def __init__(self, rows):
        self.rows = rows
        self.calls = 0
        self.fail_at = None

    def iterate(self, settings, group, start, end):
        items = [row for row in self.rows if str(row["_source"]["rule"]["id"]) in group.rules
                 and start <= parse_time(row["_source"]["timestamp"]) < end]
        items.sort(key=lambda r: (r["_source"]["timestamp"], r["_id"]))
        for offset in range(0, len(items), settings.page_size):
            self.calls += 1
            if self.fail_at == self.calls:
                raise RuntimeError("simulated page failure")
            yield from items[offset:offset+settings.page_size]


def mkhit(i, rule="100311", timestamp="2026-11-06T09:35:00.000Z"):
    return {"_index": "wazuh-alerts-4.x-2026.11.06", "_id": f"id-{i:05d}",
            "_source": {"timestamp": timestamp, "rule": {"id": rule, "level": 7},
                        "agent": {"id": "005"}, "data": {"event_num": i}}}


class ContractTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = EvidenceDB(Path(self.tmp.name) / "evidence.db")
        self.group = Group("CASE02_WINDOWS", ("100311", "100313"), parse_time("2026-11-06T00:00:00Z"))
        self.settings = Settings("wazuh-alerts-*", "timestamp", 60, 120, 21600, 12, 100, (self.group,))
        self.start, self.end = parse_time("2026-11-06T00:00:00Z"), parse_time("2026-11-07T00:00:00Z")

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def test_backfill_more_than_100_and_dedup(self):
        client = FakeIndexer([mkhit(i) for i in range(555)])
        self.assertEqual(collect_range(client, self.db, self.settings, self.group, self.start, self.end, set_checkpoint=False)[:2], (555,0))
        self.assertGreaterEqual(client.calls, 6)
        self.assertEqual(collect_range(client, self.db, self.settings, self.group, self.start, self.end, set_checkpoint=False)[:2], (0,555))
        self.assertEqual(self.db.verify(), (555,0))
        self.assertEqual(self.db.conn.execute("SELECT COUNT(*) FROM m2_events").fetchone()[0], 555)

    def test_atomic_checkpoint_resume(self):
        client = FakeIndexer([mkhit(i) for i in range(250)])
        client.fail_at = 2
        with self.assertRaises(RuntimeError):
            collect_range(client,self.db,self.settings,self.group,self.start,self.end,set_checkpoint=True)
        self.assertEqual(self.db.get_cursor(self.group,self.settings),self.group.from_utc)
        self.assertEqual(self.db.conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0],100)
        client.fail_at = None
        new, duplicates, _ = collect_range(client,self.db,self.settings,self.group,self.start,self.end,set_checkpoint=True)
        self.assertEqual((new,duplicates),(150,100))
        self.assertEqual(self.db.get_cursor(self.group,self.settings),self.end)

    def test_changed_filter_does_not_inherit_checkpoint(self):
        self.db.checkpoint(self.group,self.settings,self.end)
        changed = Group("CASE02_WINDOWS", ("100311", "100313", "101010"),self.group.from_utc)
        self.assertNotEqual(fingerprint(self.group,self.settings),fingerprint(changed,self.settings))
        self.assertEqual(self.db.get_cursor(changed,self.settings),changed.from_utc)

    def test_changed_backfill_start_resets_checkpoint(self):
        self.db.checkpoint(self.group, self.settings, self.end)
        earlier = Group(self.group.name, self.group.rules,
                        parse_time("2026-11-03T00:00:00Z"))
        self.assertNotEqual(fingerprint(self.group, self.settings), fingerprint(earlier, self.settings))
        self.assertEqual(self.db.get_cursor(earlier, self.settings), earlier.from_utc)

    def test_m2_current_rules_do_not_show_obsolete_labels(self):
        row = mkhit(1)
        old = Group("CASE_OLD", ("100311",), self.start)
        old_cfg = Settings("wazuh-alerts-*", "timestamp", 60, 120, 21600, 12, 100, (old,))
        self.db.sync_group_rules(old_cfg)
        self.db.save_batch(old, [row])
        self.assertEqual(self.db.conn.execute("SELECT count(*) FROM m2_events_current").fetchone()[0], 1)
        changed = Group("CASE_OLD", ("100313",), self.start)
        changed_cfg = Settings("wazuh-alerts-*", "timestamp", 60, 120, 21600, 12, 100, (changed,))
        self.db.sync_group_rules(changed_cfg)
        self.assertEqual(self.db.conn.execute("SELECT count(*) FROM m2_events_current").fetchone()[0], 0)
        self.assertEqual(self.db.conn.execute("SELECT count(*) FROM alerts").fetchone()[0], 1)

    def test_multi_group_raw_and_integrity(self):
        a = mkhit(1)
        group2 = Group("CASE_OTHER",("100311",),self.start)
        self.db.save_batch(self.group,[a])
        self.db.save_batch(group2,[a])
        self.assertEqual(self.db.conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0],1)
        self.assertEqual(self.db.conn.execute("SELECT COUNT(*) FROM m2_events").fetchone()[0],2)
        self.assertEqual(self.db.verify(),(1,0))
        self.db.conn.execute("UPDATE alerts SET raw_json = 'BAD' WHERE id=1")
        self.db.conn.commit()
        with redirect_stdout(io.StringIO()):
            self.assertEqual(self.db.verify(),(1,1))

    def test_timestamp_timezone_and_validation(self):
        self.assertEqual(iso(parse_time("2026-11-06T16:35:00+07:00")),"2026-11-06T09:35:00.000Z")
        with self.assertRaises(ValueError):
            parse_time("2026-11-06T09:35:00")

    def test_mutated_source_detected(self):
        a = mkhit(1)
        self.db.save_batch(self.group,[a])
        modified = json.loads(json.dumps(a))
        modified["_source"]["data"]["event_num"] = 999
        with self.assertRaises(RuntimeError):
            self.db.save_batch(self.group,[modified])
        self.assertEqual(self.db.verify(),(1,0))


    def test_interrupted_backfill_does_not_return_success(self):
        # Ctrl+C must not silently report success for an unfinished range.
        import collector
        original = collector.STOP
        try:
            collector.STOP = True
            with self.assertRaises(InterruptedError):
                collect_range(FakeIndexer([mkhit(1)]), self.db,
                              self.settings, self.group, self.start,
                              self.end, set_checkpoint=True)
            self.assertEqual(self.db.get_cursor(self.group, self.settings), self.group.from_utc)
        finally:
            collector.STOP = original



if __name__ == "__main__":
    unittest.main(verbosity=2)
