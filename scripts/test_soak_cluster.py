import unittest
from unittest.mock import patch

import soak_cluster as soak


class SoakTest(unittest.TestCase):
    def test_digest_checks_body_and_header(self):
        body = b"fixture"
        digest = soak.check.digest(body)
        url = soak.repo("node-01") + "/blobs/" + digest
        with patch.object(soak.check, "request") as get:
            get.return_value = (body, {"Docker-Content-Digest": digest})
            self.assertEqual(soak.verify_blob(url, digest), len(body))
            get.assert_called_once_with(url, "tester", timeout=10)
            for bad in ((body, {}), (b"other", {"Docker-Content-Digest": digest})):
                get.return_value = bad
                with self.assertRaisesRegex(RuntimeError, "digest mismatch"):
                    soak.verify_blob(url, digest)

    def test_growth_keeps_lifetimes_separate(self):
        rows = []
        for start, count in [(50, 16), (90, 14), (120, 4)]:
            rows.extend(
                dict(
                    node="node-01",
                    process_start_time_seconds=start,
                    **{metric: start + i for metric in soak.GAUGES[:3]},
                )
                for i in range(count)
            )
        result = soak.growth(rows)
        self.assertEqual([r["started"] for r in result], [50, 90])
        self.assertEqual(result[0]["medians"]["go_goroutines"], [55, 63])
        self.assertEqual(result[1]["medians"]["go_goroutines"], [95, 101])
