import os
import unittest
from unittest.mock import patch

import yyds_mail as app


class FakeResponse:
    def __init__(self, payload, status_code=200, text=""):
        self._payload = payload
        self.status_code = status_code
        self.text = text

    def json(self):
        return self._payload


class FakeSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []
        self.proxies = None
        self.closed = False

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response

    def close(self):
        self.closed = True


class YydsClientTests(unittest.TestCase):
    def test_api_key_auth_and_verified_domain_selection(self):
        session = FakeSession(
            [
                FakeResponse(
                    {
                        "success": True,
                        "data": [
                            {
                                "domain": "public.example",
                                "isVerified": True,
                                "isPublic": True,
                            },
                            {
                                "domain": "private.example",
                                "isVerified": True,
                                "isPublic": False,
                            },
                            {
                                "domain": "invalid.example",
                                "isVerified": False,
                                "isPublic": False,
                            },
                        ],
                    }
                )
            ]
        )
        client = app.YydsClient(api_key="fixture-key", session=session)

        self.assertEqual(client.pick_domain(), "private.example")
        _, url, kwargs = session.calls[0]
        self.assertTrue(url.endswith("/domains"))
        self.assertEqual(kwargs["headers"]["X-API-Key"], "fixture-key")

    def test_preferred_domains_keep_caller_order(self):
        session = FakeSession(
            [
                FakeResponse(
                    {
                        "success": True,
                        "data": [
                            {
                                "domain": "first.example",
                                "isVerified": True,
                                "isPublic": True,
                            },
                            {
                                "domain": "second.example",
                                "isVerified": True,
                                "isPublic": True,
                            },
                        ],
                    }
                )
            ]
        )
        client = app.YydsClient(session=session)

        candidates = client.domain_candidates(["second.example", "first.example"])

        self.assertEqual(candidates, ["second.example", "first.example"])

    def test_create_mailbox_fetches_missing_mailbox_token(self):
        session = FakeSession(
            [
                FakeResponse(
                    {
                        "success": True,
                        "data": {"address": "box@example.com"},
                    }
                ),
                FakeResponse(
                    {
                        "success": True,
                        "data": {"token": "mailbox-token"},
                    }
                ),
            ]
        )
        client = app.YydsClient(api_key="fixture-key", session=session)

        mailbox = client.create_mailbox(address="box", domain="example.com")

        self.assertEqual(mailbox.address, "box@example.com")
        self.assertEqual(mailbox.token, "mailbox-token")
        self.assertEqual(mailbox.domain, "example.com")
        self.assertNotIn("mailbox-token", repr(mailbox))
        self.assertEqual(session.calls[0][2]["json"], {"address": "box", "domain": "example.com"})
        self.assertEqual(session.calls[1][2]["json"], {"address": "box@example.com"})

    def test_mailbox_token_takes_precedence_over_jwt_and_api_key(self):
        session = FakeSession(
            [FakeResponse({"success": True, "data": {"messages": []}})]
        )
        client = app.YydsClient(
            api_key="fixture-key",
            jwt="fixture-jwt",
            session=session,
        )

        client.list_messages("box@example.com", mailbox_token="mailbox-token")

        headers = session.calls[0][2]["headers"]
        self.assertEqual(headers["Authorization"], "Bearer mailbox-token")
        self.assertNotIn("X-API-Key", headers)

    def test_wait_for_code_reads_matching_recipient(self):
        session = FakeSession(
            [
                FakeResponse(
                    {
                        "success": True,
                        "data": {
                            "messages": [
                                {
                                    "id": "message-1",
                                    "to": [{"address": "box@example.com"}],
                                }
                            ]
                        },
                    }
                ),
                FakeResponse(
                    {
                        "success": True,
                        "data": {
                            "id": "message-1",
                            "subject": "Your confirmation code",
                            "html": ["<strong>ABC-123</strong>"],
                        },
                    }
                ),
            ]
        )
        client = app.YydsClient(session=session)

        code = client.wait_for_code(
            "box@example.com",
            mailbox_token="mailbox-token",
            timeout=1,
            poll_interval=0,
        )

        self.assertEqual(code, "ABC-123")

    def test_wait_retries_transient_message_detail_failure(self):
        summary = {
            "success": True,
            "data": {
                "messages": [
                    {
                        "id": "message-1",
                        "to": [{"address": "box@example.com"}],
                    }
                ]
            },
        }
        session = FakeSession(
            [
                FakeResponse(summary),
                RuntimeError("temporary detail failure"),
                FakeResponse(summary),
                FakeResponse(
                    {
                        "success": True,
                        "data": {
                            "id": "message-1",
                            "subject": "Verification code",
                            "text": "ABC-123",
                        },
                    }
                ),
            ]
        )
        client = app.YydsClient(session=session)

        code = client.wait_for_code(
            "box@example.com",
            mailbox_token="mailbox-token",
            timeout=1,
            poll_interval=0,
        )

        self.assertEqual(code, "ABC-123")
        self.assertEqual(len(session.calls), 4)

    def test_wait_can_be_cancelled_without_request(self):
        session = FakeSession([])
        client = app.YydsClient(session=session)

        with self.assertRaisesRegex(app.YydsError, "cancelled"):
            client.wait_for_message(
                "box@example.com",
                timeout=1,
                poll_interval=0,
                cancel_callback=lambda: True,
            )

        self.assertEqual(session.calls, [])

    def test_request_error_does_not_expose_auth_header(self):
        session = FakeSession([RuntimeError("network down")])
        client = app.YydsClient(api_key="secret-key", session=session)

        with self.assertRaisesRegex(app.YydsError, "network down") as context:
            client.list_domains()

        self.assertNotIn("secret-key", str(context.exception))

    def test_custom_regex_extractor_uses_first_capture_group(self):
        extractor = app.regex_code_extractor(r"OTP[: ]+(\d{8})")

        self.assertEqual(extractor("Use OTP: 12345678", "Login"), "12345678")
        self.assertIsNone(extractor("No code here", "Login"))
        with self.assertRaisesRegex(app.YydsError, "invalid code regex"):
            app.regex_code_extractor("[")

    def test_cli_defaults_to_local_ignored_config_and_env_can_override(self):
        local = {
            "yyds_api_key": "local-key",
            "yyds_jwt": "local-jwt",
            "proxy": "http://local-proxy:7890",
        }
        with patch.dict(os.environ, {}, clear=True):
            args = app.build_parser(local).parse_args(["domains"])
        self.assertEqual(args.api_key, "local-key")
        self.assertEqual(args.jwt, "local-jwt")
        self.assertEqual(args.proxy, "http://local-proxy:7890")

        with patch.dict(
            os.environ,
            {
                "YYDS_API_KEY": "env-key",
                "YYDS_JWT": "env-jwt",
                "YYDS_PROXY": "http://env-proxy:7890",
            },
            clear=True,
        ):
            args = app.build_parser(local).parse_args(["domains"])
        self.assertEqual(args.api_key, "env-key")
        self.assertEqual(args.jwt, "env-jwt")
        self.assertEqual(args.proxy, "http://env-proxy:7890")

    def test_cli_parser_has_reusable_commands(self):
        parser = app.build_parser({})
        for argv, command in (
            (["domains"], "domains"),
            (["create"], "create"),
            (
                [
                    "messages",
                    "--address",
                    "box@example.com",
                    "--mailbox-token",
                    "fixture-token",
                ],
                "messages",
            ),
            (
                [
                    "wait-code",
                    "--address",
                    "box@example.com",
                    "--mailbox-token",
                    "fixture-token",
                ],
                "wait-code",
            ),
        ):
            with self.subTest(command=command):
                self.assertEqual(parser.parse_args(argv).command, command)

        args = parser.parse_args(
            [
                "wait-code",
                "--address",
                "box@example.com",
                "--pattern",
                r"OTP[: ]+(\d{8})",
            ]
        )
        self.assertEqual(args.pattern, r"OTP[: ]+(\d{8})")


if __name__ == "__main__":
    unittest.main()
