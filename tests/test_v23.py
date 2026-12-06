import os
import sys
import tempfile
import unittest

SRC = os.path.join(os.path.dirname(__file__), "..", "server")
sys.path.insert(0, os.path.abspath(SRC))

import security
import windows_agent


class BridgeV23Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.cfg = {"allowed_folders": [self.root], "allowed_apps": {}}
        windows_agent.BASE_DIR = self.root

    def tearDown(self):
        self.tmp.cleanup()

    def test_token_hash_and_audit_redaction(self):
        digest = security.sha256_text("secret-token")
        self.assertTrue(security.token_matches("secret-token", "", digest))
        self.assertFalse(security.token_matches("wrong", "", digest))
        security.audit_jsonl(self.root, "test", token="secret-token", ok=True)
        with open(os.path.join(self.root, "audit.jsonl"), encoding="utf-8") as f:
            text = f.read()
        self.assertIn("[redacted]", text)
        self.assertNotIn("secret-token", text)

    def test_conditional_write_and_versions(self):
        path = os.path.join(self.root, "a.txt")
        r1 = windows_agent.do_write_file({"path": path, "content": "one"}, self.cfg)
        self.assertTrue(r1["ok"])
        self.assertEqual(r1["edit_version"], security.sha256_text("one"))
        bad = windows_agent.do_write_file(
            {"path": path, "content": "two", "mode": "overwrite", "if_version": "0" * 64},
            self.cfg,
        )
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["current_version"], r1["edit_version"])
        good = windows_agent.do_write_file(
            {"path": path, "content": "two", "mode": "overwrite", "if_version": r1["edit_version"]},
            self.cfg,
        )
        self.assertTrue(good["ok"])
        self.assertTrue(os.path.isfile(good["backup"]))
        read = windows_agent.do_read_file({"path": path}, self.cfg)
        self.assertEqual(read["content"], "two")
        self.assertEqual(read["edit_version"], good["edit_version"])

    def test_stat_and_search(self):
        path = os.path.join(self.root, "Needle_Report.txt")
        windows_agent.do_write_file({"path": path, "content": "x"}, self.cfg)
        stat = windows_agent.do_stat_file({"path": path}, self.cfg)
        self.assertTrue(stat["ok"])
        self.assertEqual(stat["edit_version"], security.sha256_text("x"))
        found = windows_agent.do_search_files({"query": "needle", "limit": 10}, self.cfg)
        self.assertTrue(found["ok"])
        self.assertEqual(found["count"], 1)
        self.assertEqual(found["items"][0]["name"], "Needle_Report.txt")


if __name__ == "__main__":
    unittest.main()
