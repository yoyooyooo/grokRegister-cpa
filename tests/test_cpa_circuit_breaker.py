import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import grok_register_ttk as app


class CPACircuitBreakerTests(unittest.TestCase):
    def setUp(self):
        self.original_config = app.config.copy()
        app.config["cpa_circuit_breaker_threshold"] = 3

    def tearDown(self):
        app.config = self.original_config

    def test_opens_after_consecutive_terminal_rejections(self):
        streak = 0
        for expected in (1, 2):
            streak, is_open = app.update_cpa_rejection_streak(
                {"added": False, "state": "permission_denied"}, streak
            )
            self.assertEqual(streak, expected)
            self.assertFalse(is_open)

        streak, is_open = app.update_cpa_rejection_streak(
            {"added": False, "state": "permission_denied"}, streak
        )
        self.assertEqual(streak, 3)
        self.assertTrue(is_open)

    def test_zero_threshold_disables_circuit(self):
        app.config["cpa_circuit_breaker_threshold"] = 0
        self.assertEqual(
            app.update_cpa_rejection_streak(
                {"added": False, "state": "permission_denied"}, 99
            ),
            (0, False),
        )

    def test_live_result_resets_streak(self):
        self.assertEqual(
            app.update_cpa_rejection_streak(
                {"added": True, "state": "live"}, 2
            ),
            (0, False),
        )

    def test_transient_network_error_does_not_open_circuit(self):
        self.assertEqual(
            app.update_cpa_rejection_streak(
                {"added": False, "state": "network_error"}, 2
            ),
            (0, False),
        )

    def test_circuit_marker_contains_timestamp_without_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "circuit"
            with patch.object(app, "CPA_CIRCUIT_FILE", str(marker)), patch.object(
                app.time, "time", return_value=1234
            ):
                app.write_cpa_circuit_marker("permission_denied")
            lines = marker.read_text(encoding="utf-8").splitlines()
        self.assertEqual(lines, ["1234", "permission_denied"])


if __name__ == "__main__":
    unittest.main()
