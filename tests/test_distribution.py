import base64
import io
import json
import sys
import tarfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import release
from telemetry import totals
from generate import credentials


class PackageTest(unittest.TestCase):
    def test_single_file_and_https_are_identical(self):
        key = credentials()["TOKEN"]
        blob = release.archive()
        self.assertEqual(blob, release.archive())
        shell, parts = release.installer(blob)
        self.assertNotIn(key.encode(), shell)
        self.assertIn(release.sha(blob).encode(), shell)
        self.assertEqual(base64.b64decode("".join(parts), validate=True), blob)
        cfg = {"domain": "gateway.example.org"}
        files, acl, url = release.share(cfg, key)
        self.assertEqual(url, f"https://gateway.example.org/{key}/install.sh")
        self.assertIn(key, acl)
        self.assertIn(release.sha(blob).encode(), files["release-install.sh"])
        self.assertIn(release.sha(files["release-install.sh"]), release.command(cfg, key, True))
        self.assertEqual(
            blob,
            base64.b64decode(
                b"".join(files[f"release-part-{i}"] for i in range(len(parts))), validate=True
            ),
        )
        self.assertTrue(all(len(part) < 18000 for part in files.values()))
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tf:
            self.assertEqual(set(tf.getnames()), set(release.FILES))
            for x in tf:
                self.assertTrue(x.isfile())
                self.assertNotIn(key.encode(), tf.extractfile(x).read())
        with self.assertRaises(ValueError):
            release.share(cfg, "malformed")

    def test_aggregate_privacy(self):
        raw = {
            "connections": [
                {
                    "metadata": {
                        "type": "hysteria2/quic",
                        "host": "private.example.org",
                        "sourceIP": "192.0.2.1",
                    },
                    "chains": ["account-phone"],
                },
                {
                    "metadata": {"type": "anytls/tcp", "destinationIP": "192.0.2.5"},
                    "chains": ["account-phone"],
                },
                {"metadata": {"type": "anytls/tcp"}, "chains": ["account-owner"]},
                {"metadata": {"type": "anytls/tcp"}, "chains": ["unknown"]},
                {"metadata": {"type": "direct"}, "chains": ["irrelevant"]},
            ]
        }
        s = totals(raw)
        self.assertEqual(len(s["accounts"]), 2)
        self.assertEqual(s["hysteria2"], 1)
        self.assertEqual(s["anytls"], 3)
        self.assertEqual(s["unknown"], 1)
        self.assertNotIn("example.org", json.dumps(s))
        self.assertNotIn("192.0.2", json.dumps(s))


if __name__ == "__main__":
    unittest.main()
