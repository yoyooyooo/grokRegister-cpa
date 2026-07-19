import base64
import hashlib
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import sso_to_auth_json as app


def make_jwt(payload):
    def encode(value):
        raw = json.dumps(value, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    return f"{encode({'alg': 'none', 'typ': 'JWT'})}.{encode(payload)}.signature"


def make_probe_payload(text="OK"):
    return {
        "model": "grok-4.5",
        "status": "completed",
        "output": [
            {
                "type": "message",
                "content": [{"type": "output_text", "text": text}],
            }
        ],
    }


class FakeCookies:
    def __init__(self):
        self.values = []

    def set(self, name, value, **kwargs):
        self.values.append((name, value, kwargs))


class FakeResponse:
    def __init__(self, status_code=200, url="", text="", payload=None):
        self.status_code = status_code
        self.url = url
        self.text = text
        self._payload = payload

    def json(self):
        return self._payload


class FakeSession:
    consent_url = "https://accounts.x.ai/oauth2/consent?fixture=1"

    def __init__(self, referrer=app.GROK_REFERRER):
        self.referrer = referrer
        self.proxies = None
        self.cookies = FakeCookies()
        self.get_calls = []
        self.post_calls = []
        self.closed = False

    def get(self, url, **kwargs):
        self.get_calls.append((url, kwargs))
        return FakeResponse(url=self.consent_url)

    def post(self, url, **kwargs):
        self.post_calls.append((url, kwargs))
        if url == self.consent_url:
            body = '1:{"success":true,"action":"allow","code":"auth-code"}\n'
            return FakeResponse(url=url, text=body)
        if url == app.CPA_TOKEN_ENDPOINT:
            access_payload = {
                "sub": "user-1",
                "scope": app.SCOPES,
                "referrer": self.referrer,
                "exp": 2_000_000_000,
            }
            id_payload = {"sub": "user-1", "email": "fixture@example.com"}
            return FakeResponse(
                url=url,
                payload={
                    "access_token": make_jwt(access_payload),
                    "refresh_token": "refresh-token",
                    "id_token": make_jwt(id_payload),
                    "token_type": "Bearer",
                    "expires_in": 21600,
                },
            )
        raise AssertionError(f"unexpected POST {url}")

    def close(self):
        self.closed = True


class FakeProbeSession:
    def __init__(self, status_code, payload):
        self.status_code = status_code
        self.payload = payload
        self.proxies = None
        self.calls = []
        self.closed = False

    def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return FakeResponse(status_code=self.status_code, url=url, payload=self.payload)

    def close(self):
        self.closed = True


class SequenceProbeSession(FakeProbeSession):
    def __init__(self, responses):
        super().__init__(0, {})
        self.responses = list(responses)

    def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        status_code, payload = self.responses.pop(0)
        return FakeResponse(status_code=status_code, url=url, payload=payload)


class AuthorizationCodeFlowTests(unittest.TestCase):
    def test_duckmail_config_can_select_non_default_domain(self):
        domains = [
            {"domain": "duckmail.sbs", "isVerified": True},
            {"domain": "baldur.edu.kg", "isVerified": True},
        ]
        import grok_register_ttk as register_app

        with patch.object(register_app, "get_domains", return_value=domains):
            with patch.dict(
                register_app.config,
                {"duckmail_domain": "baldur.edu.kg"},
            ):
                self.assertEqual(register_app.pick_domain(), "baldur.edu.kg")

    def test_yyds_configured_domains_rotate(self):
        import grok_register_ttk as register_app

        domains = [
            {"domain": "first.example", "isVerified": True, "isPublic": True},
            {"domain": "second.example", "isVerified": True, "isPublic": True},
        ]
        previous_index = register_app._yyds_domain_index
        register_app._yyds_domain_index = 0
        try:
            with patch.object(
                register_app,
                "yyds_get_domains",
                return_value=domains,
            ), patch.dict(
                register_app.config,
                {"yyds_domain": "second.example,first.example"},
            ):
                self.assertEqual(register_app.yyds_pick_domain(), "second.example")
                self.assertEqual(register_app.yyds_pick_domain(), "first.example")
        finally:
            register_app._yyds_domain_index = previous_index

    def test_registration_error_is_extracted_from_next_rsc(self):
        import grok_register_ttk as register_app

        packet = SimpleNamespace(
            response=SimpleNamespace(
                body='1:{"error":"[invalid_argument] email: Email provider not permitted. [WKE=form-invalid:disposable-email:email]\\n"}'
            )
        )
        error = register_app._registration_packet_error(packet)
        self.assertIn("Email provider not permitted", error)
        self.assertIn("disposable-email", error)

    def test_pkce_challenge_matches_verifier(self):
        flow = app._new_auth_code_flow()
        expected = base64.urlsafe_b64encode(
            hashlib.sha256(flow["code_verifier"].encode()).digest()
        ).rstrip(b"=").decode()
        self.assertEqual(flow["code_challenge"], expected)

    def test_sso_to_token_sends_grok_build_referrer(self):
        session = FakeSession()
        logs = []
        with patch.object(app.requests, "Session", return_value=session):
            token = app.sso_to_token(
                "sso=fixture-sso",
                proxy="http://127.0.0.1:17998",
                log=logs.append,
            )

        self.assertIsNotNone(token)
        self.assertTrue(session.closed)
        self.assertEqual(
            session.proxies,
            {
                "http": "http://127.0.0.1:17998",
                "https": "http://127.0.0.1:17998",
            },
        )
        self.assertEqual(
            [(name, value) for name, value, _ in session.cookies.values],
            [("sso", "fixture-sso"), ("sso-rw", "fixture-sso")],
        )

        _, authorize_kwargs = session.get_calls[0]
        self.assertEqual(authorize_kwargs["params"]["referrer"], app.GROK_REFERRER)
        self.assertEqual(authorize_kwargs["params"]["redirect_uri"], app.REDIRECT_URI)

        _, consent_kwargs = session.post_calls[0]
        consent = json.loads(consent_kwargs["data"])[0]
        self.assertEqual(consent["referrer"], app.GROK_REFERRER)
        self.assertEqual(consent["codeChallengeMethod"], "S256")
        self.assertEqual(
            consent_kwargs["headers"]["Next-Action"], app.CONSENT_NEXT_ACTION
        )

        _, token_kwargs = session.post_calls[1]
        self.assertEqual(token_kwargs["data"]["grant_type"], "authorization_code")
        self.assertEqual(token_kwargs["data"]["redirect_uri"], app.REDIRECT_URI)
        self.assertTrue(token_kwargs["data"]["code_verifier"])
        self.assertTrue(any("referrer=grok-build" in line for line in logs))

    def test_sso_to_token_rejects_token_without_referrer(self):
        session = FakeSession(referrer=None)
        logs = []
        with patch.object(app.requests, "Session", return_value=session):
            token = app.sso_to_token("fixture-sso", log=logs.append)

        self.assertIsNone(token)
        self.assertTrue(any("拒绝写入不可用凭据" in line for line in logs))

    def test_cpa_record_carries_build_headers_and_redirect(self):
        token = {
            "access_token": make_jwt(
                {
                    "sub": "user-1",
                    "referrer": app.GROK_REFERRER,
                    "exp": 2_000_000_000,
                }
            ),
            "refresh_token": "refresh-token",
            "id_token": make_jwt({"email": "fixture@example.com"}),
            "expires_in": 21600,
        }

        record = app.token_to_cpa_record(token)

        self.assertEqual(record["base_url"], app.CPA_GROK_BASE_URL)
        self.assertFalse(record["using_api"])
        self.assertEqual(record["redirect_uri"], app.REDIRECT_URI)
        self.assertEqual(
            record["headers"]["x-grok-client-identifier"], "grok-pager"
        )
        self.assertEqual(
            record["headers"]["x-authenticateresponse"], "authenticate-response"
        )
        self.assertEqual(record["headers"]["User-Agent"], app.GROK_TOKEN_USER_AGENT)

    def test_cpa_record_rejects_device_flow_token(self):
        token = {"access_token": make_jwt({"sub": "user-1"})}
        with self.assertRaisesRegex(ValueError, "referrer=grok-build"):
            app.token_to_cpa_record(token)

    def test_cpa_import_gate_allows_only_live_or_quota_exhausted(self):
        self.assertTrue(app.cpa_probe_allows_import({"state": "live"}))
        self.assertTrue(app.cpa_probe_allows_import({"state": "quota_exhausted"}))
        for state in (
            "permission_denied",
            "not_purchased",
            "invalid_token",
            "network_error",
            "invalid_response",
            "unknown",
        ):
            self.assertFalse(app.cpa_probe_allows_import({"state": state}))

    def test_probe_uses_minimal_grok_45_inference(self):
        session = FakeProbeSession(200, make_probe_payload())
        token = {"access_token": "fixture-token"}
        with patch.object(app.requests, "Session", return_value=session):
            result = app.probe_grok_build_token(
                token,
                proxy="http://127.0.0.1:17998",
            )

        self.assertEqual(result["state"], "live")
        self.assertTrue(result["credential_valid"])
        self.assertTrue(session.closed)
        _, kwargs = session.calls[0]
        self.assertEqual(kwargs["json"]["model"], "grok-4.5")
        self.assertEqual(
            kwargs["headers"]["x-grok-model-override"], "grok-4.5"
        )

    def test_probe_rejects_empty_http_200_response(self):
        session = FakeProbeSession(
            200,
            {"model": "grok-4.5", "status": "completed", "output": []},
        )
        with patch.object(app.requests, "Session", return_value=session):
            result = app.probe_grok_build_token(
                {"access_token": "fixture-token"},
                attempts=1,
                retry_delay=0,
            )

        self.assertEqual(result["state"], "invalid_response")
        self.assertFalse(result["credential_valid"])
        self.assertFalse(result["output_verified"])

    def test_probe_rejects_permission_denied_account(self):
        session = FakeProbeSession(
            403,
            {
                "code": "permission-denied",
                "error": "Access to the chat endpoint is denied.",
            },
        )
        with patch.object(app.requests, "Session", return_value=session):
            result = app.probe_grok_build_token(
                {"access_token": "fixture-token"},
                attempts=1,
                retry_delay=0,
            )

        self.assertEqual(result["state"], "permission_denied")
        self.assertFalse(result["credential_valid"])

    def test_probe_retries_transient_permission_denied(self):
        session = SequenceProbeSession(
            [
                (403, {"code": "permission-denied", "error": "retry"}),
                (200, make_probe_payload()),
            ]
        )
        with patch.object(app.requests, "Session", return_value=session):
            result = app.probe_grok_build_token(
                {"access_token": "fixture-token"},
                attempts=3,
                retry_delay=0,
            )

        self.assertEqual(result["state"], "live")
        self.assertEqual(result["attempt"], 2)
        self.assertEqual(len(session.calls), 2)

    def test_probe_keeps_quota_exhausted_credential(self):
        session = FakeProbeSession(
            429,
            {
                "code": "subscription:free-usage-exhausted",
                "error": "free usage exhausted",
            },
        )
        with patch.object(app.requests, "Session", return_value=session):
            result = app.probe_grok_build_token({"access_token": "fixture-token"})

        self.assertEqual(result["state"], "quota_exhausted")
        self.assertTrue(result["credential_valid"])

    def test_live_probe_returns_added_result(self):
        import grok_register_ttk as register_app

        token = {
            "access_token": make_jwt(
                {
                    "sub": "fixture-user",
                    "referrer": app.GROK_REFERRER,
                    "exp": 4_102_444_800,
                }
            ),
            "refresh_token": "fixture-refresh",
            "expires_in": 21600,
        }
        with patch.dict(
            register_app.config,
            {
                "cpa_auto_add": True,
                "cpa_auth_dir": "/fixture/auths",
                "cpa_remote_url": "",
                "cpa_probe_before_add": False,
                "cpa_require_live": True,
            },
        ), patch.object(
            register_app._s2cpa,
            "sso_to_token",
            return_value=token,
        ), patch.object(
            register_app._s2cpa,
            "probe_grok_build_token",
            return_value={"state": "live", "status": 200, "attempt": 1},
        ), patch.object(
            register_app._s2cpa,
            "write_cpa_auth",
            return_value="/fixture/auths/xai-fixture.json",
        ) as write_auth:
            result = register_app.add_sso_to_cpa("fixture-sso")

        self.assertEqual(result["state"], "live")
        self.assertTrue(result["added"])
        write_auth.assert_called_once()

    def test_require_live_does_not_import_quota_exhausted_auth(self):
        import grok_register_ttk as register_app

        with patch.dict(
            register_app.config,
            {
                "cpa_auto_add": True,
                "cpa_auth_dir": "/fixture/auths",
                "cpa_remote_url": "",
                "cpa_probe_before_add": True,
                "cpa_require_live": True,
            },
        ), patch.object(
            register_app._s2cpa,
            "sso_to_token",
            return_value={"access_token": "fixture-token"},
        ), patch.object(
            register_app._s2cpa,
            "probe_grok_build_token",
            return_value={
                "state": "quota_exhausted",
                "status": 429,
                "attempt": 1,
            },
        ), patch.object(
            register_app._s2cpa,
            "write_cpa_auth",
        ) as write_auth:
            result = register_app.add_sso_to_cpa("fixture-sso")

        self.assertEqual(result["state"], "quota_exhausted")
        self.assertFalse(result["added"])
        write_auth.assert_not_called()


if __name__ == "__main__":
    unittest.main()
