"""Simulated OpenSearch REST response tests; not a live Wazuh test."""
import sys
from pathlib import Path
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))
from collector import Indexer, Group, Settings, parse_time


class FakePIT(Indexer):
    def __init__(self, docs, fail_search_at=None):
        self.docs = docs
        self.page_calls = 0
        self.closed = False
        self.fail_search_at = fail_search_at

    def api(self, method, path, *, params=None, data=None):
        if path.endswith('/_search/point_in_time') and method == 'POST':
            return {'pit_id':'fake-pit'}
        if path == '/_search' and method == 'POST':
            self.page_calls += 1
            if self.fail_search_at == self.page_calls:
                return {'timed_out': True, '_shards': {'failed':1,'total':1,'successful':0,'skipped':0}, 'hits': {'hits':[]}}
            filters = data['query']['bool']['filter']
            tw = filters[0]['range']['timestamp']
            ids = filters[1]['terms']['rule.id']
            docs = [h for h in self.docs if h['_source']['rule']['id'] in ids
                    and tw['gte'] <= h['_source']['timestamp'] < tw['lt']]
            docs.sort(key=lambda r: tuple(r['sort']))
            if 'search_after' in data:
                docs = [h for h in docs if tuple(h['sort']) > tuple(data['search_after'])]
            return {'_shards': {'failed': 0,'total':1,'successful':1,'skipped':0}, 'timed_out': False,
                    'hits': {'hits': docs[:data['size']]}, 'pit_id':'fake-pit'}
        if path == '/_search/point_in_time' and method == 'DELETE':
            self.closed = True
            return {'succeeded':True}
        raise AssertionError((method,path))


class PITTests(unittest.TestCase):
    def setUp(self):
        self.start=parse_time('2026-11-06T00:00:00Z')
        self.end=parse_time('2026-11-07T00:00:00Z')
        self.group=Group('CASE02',('100311',),self.start)
        self.cfg=Settings('wazuh-alerts-*','timestamp',60,120,21600,12,100,(self.group,), 'pit')
        self.docs=[]
        for i in range(551):
            doc={"_index":"wazuh-alerts-4.x-2026.11.06", "_id":f"{i:04d}",
                "_source":{"timestamp":"2026-11-06T09:35:00.000Z", "rule":{"id":"100311"}}}
            doc['sort']=['2026-11-06T09:35:00.000Z', i]
            self.docs.append(doc)
        self.docs.append({"_index":"wazuh-alerts-x", "_id":"wrong-rule", "sort":['2026-11-06T09:35:00.000Z',999],
                          "_source":{"timestamp":"2026-11-06T09:35:00.000Z", "rule":{"id":"100313"}}})

    def test_full_pit_pagination_without_100_limit(self):
        fake=FakePIT(self.docs)
        rows=list(fake.iterate(self.cfg,self.group,self.start,self.end))
        self.assertEqual(len(rows),551)
        self.assertEqual(fake.page_calls,6)
        self.assertTrue(fake.closed)
        self.assertEqual(len({r['_id'] for r in rows}),551)

    def test_pit_closes_on_failed_shards(self):
        fake=FakePIT(self.docs,fail_search_at=2)
        with self.assertRaisesRegex(RuntimeError,'timed out|failed shards'):
            list(fake.iterate(self.cfg,self.group,self.start,self.end))
        self.assertTrue(fake.closed)


if __name__ == '__main__':
    unittest.main()
