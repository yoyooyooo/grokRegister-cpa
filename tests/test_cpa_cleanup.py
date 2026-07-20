import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import cpa_cleanup


class FakeResponse:
    def __init__(self, status_code, body):
        self.status_code = status_code
        self._body = body
        self.text = json.dumps(body)

    def json(self):
        return self._body


class CPACleanupTests(unittest.TestCase):
    def test_2xx_without_model_output_is_not_live(self):
        with patch.object(
            cpa_cleanup.requests,
            "post",
            return_value=FakeResponse(200, {"type": "error", "message": "capacity"}),
        ):
            result = cpa_cleanup.probe_token("token", timeout=1)
        self.assertFalse(result["live"])
        self.assertEqual(result["status"], 200)

    def test_2xx_with_output_is_live(self):
        body = {
            "output": [
                {
                    "type": "message",
                    "content": [{"type": "output_text", "text": "OK"}],
                }
            ]
        }
        with patch.object(
            cpa_cleanup.requests,
            "post",
            return_value=FakeResponse(200, body),
        ):
            result = cpa_cleanup.probe_token("token", timeout=1)
        self.assertTrue(result["live"])

    def test_disable_auth_is_reversible_and_preserves_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "xai-test.json"
            path.write_text(
                json.dumps({"access_token": "secret", "disabled": False}),
                encoding="utf-8",
            )
            cpa_cleanup.disable_auth(path, "permission denied")
            data = json.loads(path.read_text(encoding="utf-8"))
        self.assertTrue(data["disabled"])
        self.assertEqual(data["access_token"], "secret")
        self.assertIn("permission denied", data["disabled_reason"])

    def test_429_is_never_a_cleanup_candidate(self):
        result = {"live": False, "status": 429, "summary": "capacity"}
        self.assertFalse(cpa_cleanup.is_cleanup_candidate(result, {401, 402, 403, 429}))

    def test_explicit_unavailable_status_is_cleanup_candidate(self):
        result = {"live": False, "status": 403, "summary": "permission denied"}
        self.assertTrue(cpa_cleanup.is_cleanup_candidate(result, {401, 402, 403}))

    def test_disabled_probe_status_only_reads_tool_reason(self):
        self.assertEqual(
            cpa_cleanup.disabled_probe_status(
                {"disabled": True, "disabled_reason": "probe HTTP 403: denied"}
            ),
            403,
        )
        self.assertEqual(
            cpa_cleanup.disabled_probe_status(
                {"disabled": True, "disabled_reason": "disabled by operator"}
            ),
            0,
        )

    def test_resolve_cpa_auth_dir_prefers_cli_over_config(self):
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "config.json"
            config_path.write_text(
                json.dumps({"cpa_auth_dir": "/from/config"}),
                encoding="utf-8",
            )
            self.assertEqual(
                cpa_cleanup.resolve_cpa_auth_dir("/from/cli", config_path=config_path),
                "/from/cli",
            )
            self.assertEqual(
                cpa_cleanup.resolve_cpa_auth_dir(None, config_path=config_path),
                "/from/config",
            )
            self.assertEqual(
                cpa_cleanup.resolve_cpa_auth_dir("", config_path=config_path),
                "/from/config",
            )

    def test_resolve_cpa_auth_dir_empty_when_config_missing(self):
        missing = Path(tempfile.gettempdir()) / "cpa-cleanup-missing-config.json"
        if missing.exists():
            missing.unlink()
        self.assertEqual(cpa_cleanup.resolve_cpa_auth_dir(None, config_path=missing), "")


if __name__ == "__main__":
    unittest.main()
