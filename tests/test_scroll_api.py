"""Simulated OpenSearch scroll protocol: full pagination, cleanup and failure safety."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))
from collector import Group, Indexer, Settings, parse_time


class FakeScrollIndexer(Indexer):
    def __init__(self, docs, fail_at=None, partial_first=False):
        self.docs = docs
        self.fail_at = fail_at
        self.page_calls = 0
        self.closed = False
        self.partial_first = partial_first

    def api(self, method, path, *, params=None, data=None):
        if method == "POST" and path.endswith("/_search"):
            self.page_calls += 1
            assert params["scroll"] == "2m"
            assert data["sort"] == ["_doc"]
            # Regression: Wazuh Indexer rejects disabling track_total_hits in scroll.
            assert "track_total_hits" not in data
            assert data["query"]["bool"]["filter"][1]["terms"]["rule.id"] == ["100311"]
            return self.page(0, data["size"])
        if method == "POST" and path == "/_search/scroll":
            self.page_calls += 1
            assert data["scroll"] == "2m"
            return self.page(int(data["scroll_id"].split("-")[-1]), 100)
        if method == "DELETE" and path == "/_search/scroll":
            self.closed = True
            return {"succeeded": True}
        raise AssertionError((method, path))

    def page(self, offset, size):
        if self.fail_at == self.page_calls:
            raise RuntimeError("simulated network interruption")
        if self.partial_first and self.page_calls == 1:
            return {"_shards": {"total": 3, "successful": 2, "failed": 1, "skipped": 0},
                    "_scroll_id": "cursor-100", "timed_out": False,
                    "hits": {"hits": self.docs[:size]}}
        return {"_shards": {"total": 1, "successful": 1, "failed": 0, "skipped": 0},
                "_scroll_id": f"cursor-{offset + size}", "timed_out": False,
                "hits": {"hits": self.docs[offset: offset + size]}}


class ScrollTests(unittest.TestCase):
    def setUp(self):
        self.start = parse_time("2026-11-06T00:00:00Z")
        self.end = parse_time("2026-11-07T00:00:00Z")
        self.group = Group("CASE02", ("100311",), self.start)
        self.settings = Settings("wazuh-alerts-*", "timestamp", 60, 120, 21600, 12, 100, (self.group,))
        self.docs = [{"_index": "wazuh-alerts-test", "_id": str(i),
                      "_source": {"timestamp": "2026-11-06T09:00:00Z",
                                  "rule": {"id": "100311"}}} for i in range(551)]

    def test_scroll_551_events_and_cleanup(self):
        fake = FakeScrollIndexer(self.docs)
        got = list(fake.iterate(self.settings, self.group, self.start, self.end))
        self.assertEqual(len(got), 551)
        self.assertEqual(fake.page_calls, 6)
        self.assertTrue(fake.closed)

    def test_scroll_cleanup_on_failed_page(self):
        fake = FakeScrollIndexer(self.docs, fail_at=3)
        with self.assertRaisesRegex(RuntimeError, "network interruption"):
            list(fake.iterate(self.settings, self.group, self.start, self.end))
        self.assertTrue(fake.closed)

    def test_scroll_rejects_partial_shards(self):
        fake = FakeScrollIndexer(self.docs, partial_first=True)
        with self.assertRaisesRegex(RuntimeError, "failed shards"):
            list(fake.iterate(self.settings, self.group, self.start, self.end))
        self.assertTrue(fake.closed)

    def test_scroll_rejects_missing_context(self):
        fake = FakeScrollIndexer(self.docs)
        orig = fake.page
        def broken(offset, size):
            result = orig(offset, size)
            del result["_scroll_id"]
            return result
        fake.page = broken
        with self.assertRaisesRegex(RuntimeError, "scroll ID"):
            list(fake.iterate(self.settings, self.group, self.start, self.end))


if __name__ == "__main__":
    unittest.main()
