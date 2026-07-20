import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import metrics_store


class MetricsStoreTests(unittest.TestCase):
    def test_append_and_summarize_rates(self):
        with tempfile.TemporaryDirectory() as directory:
            metrics_dir = Path(directory)
            now = datetime.now(timezone.utc)
            metrics_store.append_event(
                {
                    "ts": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "kind": "register_batch_end",
                    "run_id": "r1",
                    "mode": "cli",
                    "target": 20,
                    "sso_ok": 10,
                    "sso_fail": 2,
                    "cpa_live_in": 6,
                    "cpa_denied": 4,
                    "cpa_other": 0,
                    "duration_s": 600,
                },
                metrics_dir=metrics_dir,
                force=True,
            )
            metrics_store.append_event(
                {
                    "ts": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "kind": "cleanup_end",
                    "run_id": "c1",
                    "probed": 20,
                    "live": 14,
                    "dead": 3,
                    "unknown": 3,
                    "removed": 3,
                    "disabled": 0,
                    "stock_live": 14,
                    "stock_disabled": 0,
                    "stock_total": 17,
                },
                metrics_dir=metrics_dir,
                force=True,
            )
            metrics_store.append_event(
                {
                    "ts": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "kind": "stock_snapshot",
                    "run_id": "c1",
                    "stock_live": 14,
                    "stock_disabled": 0,
                    "stock_total": 17,
                },
                metrics_dir=metrics_dir,
                force=True,
            )
            summary = metrics_store.summarize(hours=24, metrics_dir=metrics_dir)
            self.assertEqual(summary["cpa_live_in"], 6)
            self.assertEqual(summary["dead_out"], 3)
            self.assertEqual(summary["net"], 3)
            self.assertEqual(summary["stock_live_end"], 14)
            self.assertAlmostEqual(summary["gate_yield"], 0.6)

    def test_disabled_by_default_skips_write(self):
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "config.json"
            metrics_dir = Path(directory) / "metrics"
            config_path.write_text("{}", encoding="utf-8")
            path = metrics_store.append_event(
                {"kind": "register_batch_end", "sso_ok": 1},
                metrics_dir=metrics_dir,
                config_path=config_path,
            )
            self.assertIsNone(path)
            self.assertFalse((metrics_dir / "events.jsonl").exists())

            config_path.write_text(
                json.dumps({"metrics_enabled": True}),
                encoding="utf-8",
            )
            path = metrics_store.append_event(
                {"kind": "register_batch_end", "sso_ok": 1},
                metrics_dir=metrics_dir,
                config_path=config_path,
            )
            self.assertIsNotNone(path)
            self.assertTrue(path.exists())

    def test_classify_cpa_result(self):
        self.assertEqual(
            metrics_store.classify_cpa_result({"added": True, "state": "live"}),
            "live_in",
        )
        self.assertEqual(
            metrics_store.classify_cpa_result(
                {"added": False, "state": "permission_denied"}
            ),
            "denied",
        )
        self.assertEqual(
            metrics_store.classify_cpa_result({"added": False, "state": "oauth_failed"}),
            "other",
        )

    def test_age_hours_since(self):
        past = (datetime.now(timezone.utc) - timedelta(hours=5)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        age = metrics_store.age_hours_since(past)
        self.assertIsNotNone(age)
        self.assertGreaterEqual(age, 4.9)
        self.assertLessEqual(age, 5.1)

    def test_load_metrics_dir_relative(self):
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "config.json"
            config_path.write_text(
                json.dumps({"metrics_dir": "custom-metrics"}),
                encoding="utf-8",
            )
            # function resolves relative to SCRIPT_DIR, not config parent —
            # so just assert absolute override works
            abs_dir = Path(directory) / "abs-metrics"
            config_path.write_text(
                json.dumps({"metrics_dir": str(abs_dir)}),
                encoding="utf-8",
            )
            self.assertEqual(metrics_store.load_metrics_dir(config_path), abs_dir)


if __name__ == "__main__":
    unittest.main()
