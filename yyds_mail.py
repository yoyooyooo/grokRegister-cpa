#!/usr/bin/env python3
"""Reusable YYDS temporary-mail client and CLI.

Authentication can use a YYDS API key or JWT. Mailbox-scoped tokens returned by
``create_mailbox`` take precedence when reading messages.
"""
from __future__ import annotations

import argparse
import html
import json
import os
import re
import secrets
import string
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Sequence

from curl_cffi import requests

DEFAULT_API_BASE = "https://maliapi.215.im/v1"
DEFAULT_TIMEOUT = 15


class YydsError(RuntimeError):
    """YYDS API or response error."""

    def __init__(self, message: str, *, status: int = 0):
        super().__init__(message)
        self.status = status


class YydsTimeout(YydsError):
    """No matching message arrived before the deadline."""


@dataclass(frozen=True)
class Mailbox:
    address: str
    token: str = field(repr=False)
    domain: str

    def to_dict(self) -> dict[str, str]:
        return {
            "address": self.address,
            "token": self.token,
            "domain": self.domain,
        }


def generate_username(length: int = 10) -> str:
    if length < 1:
        raise ValueError("username length must be positive")
    alphabet = string.ascii_lowercase + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def extract_verification_code(text: str, subject: str = "") -> str | None:
    """Best-effort generic code extraction; callers may inject a site-specific extractor."""
    source = f"{subject}\n{text}"
    patterns = (
        r"\b([A-Z0-9]{3}-[A-Z0-9]{3})\b",
        r"(?i)(?:verification|confirm(?:ation)?|security|验证码|校验码|确认码)"
        r"[^A-Z0-9]{0,30}([A-Z0-9]{6,8})\b",
        r"\b(\d{6})\b",
    )
    for pattern in patterns:
        match = re.search(pattern, source, re.IGNORECASE)
        if match:
            return match.group(1).upper()
    return None


def regex_code_extractor(
    expression: str,
) -> Callable[[str, str], str | None]:
    """Build a reusable code extractor from a regular expression."""
    try:
        pattern = re.compile(expression, re.IGNORECASE)
    except re.error as exc:
        raise YydsError(f"invalid code regex: {exc}") from exc

    def extract(text: str, subject: str = "") -> str | None:
        match = pattern.search(f"{subject}\n{text}")
        if not match:
            return None
        value = match.group(1) if match.lastindex else match.group(0)
        return str(value)

    return extract


def message_text(message: dict[str, Any]) -> str:
    """Flatten common YYDS message text/HTML fields for search or code extraction."""
    parts: list[str] = []
    for field in ("text", "content", "body", "html", "html_content"):
        value = message.get(field)
        values = value if isinstance(value, list) else [value]
        for item in values:
            if not isinstance(item, str) or not item.strip():
                continue
            cleaned = re.sub(r"<[^>]+>", " ", item)
            cleaned = html.unescape(re.sub(r"\s+", " ", cleaned)).strip()
            if cleaned:
                parts.append(cleaned)
    return "\n".join(parts)


def _recipient_addresses(message: dict[str, Any]) -> set[str]:
    recipients: set[str] = set()
    raw = message.get("to") or []
    if isinstance(raw, (str, dict)):
        raw = [raw]
    for item in raw:
        if isinstance(item, dict):
            value = item.get("address") or item.get("email")
        else:
            value = item
        if value:
            recipients.add(str(value).strip().lower())
    return recipients


class YydsClient:
    def __init__(
        self,
        *,
        api_key: str = "",
        jwt: str = "",
        api_base: str = DEFAULT_API_BASE,
        proxy: str = "",
        timeout: int = DEFAULT_TIMEOUT,
        session=None,
    ):
        self.api_key = str(api_key or "").strip()
        self.jwt = str(jwt or "").strip()
        self.api_base = str(api_base or DEFAULT_API_BASE).rstrip("/")
        self.timeout = max(1, int(timeout))
        self.session = session or requests.Session()
        self._owns_session = session is None
        if proxy:
            self.session.proxies = {"http": proxy, "https": proxy}

    def close(self) -> None:
        if self._owns_session:
            self.session.close()

    def __enter__(self) -> "YydsClient":
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()

    def _headers(
        self,
        *,
        mailbox_token: str = "",
        json_body: bool = False,
    ) -> dict[str, str]:
        headers: dict[str, str] = {}
        token = str(mailbox_token or "").strip() or self.jwt
        if token:
            headers["Authorization"] = f"Bearer {token}"
        elif self.api_key:
            headers["X-API-Key"] = self.api_key
        if json_body:
            headers["Content-Type"] = "application/json"
        return headers

    def _request(
        self,
        method: str,
        path: str,
        *,
        mailbox_token: str = "",
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> Any:
        url = f"{self.api_base}/{path.lstrip('/')}"
        try:
            response = self.session.request(
                method,
                url,
                params=params,
                json=json_body,
                headers=self._headers(
                    mailbox_token=mailbox_token,
                    json_body=json_body is not None,
                ),
                timeout=self.timeout,
            )
        except Exception as exc:
            raise YydsError(f"YYDS request failed: {type(exc).__name__}: {exc}") from exc

        status = int(getattr(response, "status_code", 0) or 0)
        try:
            payload = response.json()
        except Exception as exc:
            excerpt = str(getattr(response, "text", "") or "").strip()[:240]
            raise YydsError(
                f"YYDS returned non-JSON HTTP {status}: {excerpt}",
                status=status,
            ) from exc

        if status < 200 or status >= 300:
            detail = payload.get("error") if isinstance(payload, dict) else payload
            raise YydsError(f"YYDS HTTP {status}: {detail}", status=status)
        if not isinstance(payload, dict) or not payload.get("success"):
            raise YydsError(f"YYDS operation failed: {payload}", status=status)
        return payload.get("data")

    def list_domains(self) -> list[dict[str, Any]]:
        data = self._request("GET", "/domains")
        return data if isinstance(data, list) else []

    def domain_candidates(
        self,
        preferred: Sequence[str] | None = None,
    ) -> list[str]:
        domains = self.list_domains()
        available = {
            str(item.get("domain") or "").strip().lower(): item
            for item in domains
            if isinstance(item, dict) and item.get("isVerified") and item.get("domain")
        }
        requested = [
            str(value).strip().lower()
            for value in (preferred or [])
            if str(value).strip()
        ]
        if requested:
            candidates = [domain for domain in requested if domain in available]
            if not candidates:
                raise YydsError(
                    "configured YYDS domains are unavailable: " + ", ".join(requested)
                )
            return candidates

        private = [
            domain for domain, item in available.items() if not item.get("isPublic")
        ]
        public = [
            domain for domain, item in available.items() if item.get("isPublic")
        ]
        candidates = private or public or list(available)
        if not candidates:
            raise YydsError("YYDS returned no verified domains")
        return candidates

    def pick_domain(
        self,
        preferred: Sequence[str] | None = None,
        *,
        index: int = 0,
    ) -> str:
        candidates = self.domain_candidates(preferred)
        return candidates[index % len(candidates)]

    def get_token(self, address: str) -> str:
        data = self._request("POST", "/token", json_body={"address": address})
        token = data.get("token") if isinstance(data, dict) else ""
        if not token:
            raise YydsError("YYDS token response is missing token")
        return str(token)

    def create_mailbox(
        self,
        *,
        address: str | None = None,
        domain: str | None = None,
        username_length: int = 10,
    ) -> Mailbox:
        local = str(address or generate_username(username_length)).strip()
        payload: dict[str, Any] = {"address": local}
        if domain:
            payload["domain"] = str(domain).strip().lower()
        elif self.api_key or self.jwt:
            payload["autoDomainStrategy"] = "prefer_owned"

        data = self._request("POST", "/accounts", json_body=payload)
        if not isinstance(data, dict):
            raise YydsError("YYDS account response is malformed")
        full_address = str(data.get("address") or "").strip() or local
        if domain and "@" not in full_address:
            full_address = f"{full_address}@{str(domain).strip().lower()}"
        if not full_address or "@" not in full_address:
            raise YydsError("YYDS account response is missing a full email address")
        token = str(data.get("token") or "").strip() or self.get_token(full_address)
        mailbox_domain = full_address.rsplit("@", 1)[-1].lower()
        return Mailbox(address=full_address, token=token, domain=mailbox_domain)

    def list_messages(
        self,
        address: str,
        *,
        mailbox_token: str = "",
    ) -> list[dict[str, Any]]:
        data = self._request(
            "GET",
            "/messages",
            mailbox_token=mailbox_token,
            params={"address": address},
        )
        if isinstance(data, dict):
            messages = data.get("messages") or []
        else:
            messages = data or []
        return [item for item in messages if isinstance(item, dict)]

    def get_message(
        self,
        message_id: str,
        *,
        mailbox_token: str = "",
    ) -> dict[str, Any]:
        data = self._request(
            "GET",
            f"/messages/{message_id}",
            mailbox_token=mailbox_token,
        )
        if not isinstance(data, dict):
            raise YydsError("YYDS message response is malformed")
        return data

    def wait_for_message(
        self,
        address: str,
        *,
        mailbox_token: str = "",
        predicate: Callable[[dict[str, Any]], bool] | None = None,
        timeout: float = 180,
        poll_interval: float = 3,
        cancel_callback: Callable[[], bool] | None = None,
        on_message: Callable[[dict[str, Any]], None] | None = None,
        on_error: Callable[[str, Exception], None] | None = None,
    ) -> dict[str, Any]:
        deadline = time.monotonic() + max(0, timeout)
        seen_ids: set[str] = set()
        normalized_address = address.strip().lower()
        last_error: Exception | None = None

        while time.monotonic() < deadline:
            if cancel_callback and cancel_callback():
                raise YydsError("YYDS message wait cancelled")
            try:
                messages = self.list_messages(
                    address,
                    mailbox_token=mailbox_token,
                )
            except Exception as exc:
                last_error = exc
                if on_error:
                    on_error("list", exc)
                time.sleep(max(0, poll_interval))
                continue

            for summary in messages:
                message_id = str(summary.get("id") or "").strip()
                if not message_id or message_id in seen_ids:
                    continue
                recipients = _recipient_addresses(summary)
                if recipients and normalized_address not in recipients:
                    seen_ids.add(message_id)
                    continue
                try:
                    detail = self.get_message(
                        message_id,
                        mailbox_token=mailbox_token,
                    )
                except Exception as exc:
                    last_error = exc
                    if on_error:
                        on_error("detail", exc)
                    continue
                seen_ids.add(message_id)
                if on_message:
                    on_message(detail)
                if predicate is None or predicate(detail):
                    return detail
            time.sleep(max(0, poll_interval))

        suffix = f"; last error: {last_error}" if last_error else ""
        raise YydsTimeout(f"no matching message for {address} within {timeout}s{suffix}")

    def wait_for_code(
        self,
        address: str,
        *,
        mailbox_token: str = "",
        extractor: Callable[[str, str], str | None] = extract_verification_code,
        timeout: float = 180,
        poll_interval: float = 3,
        cancel_callback: Callable[[], bool] | None = None,
        on_message: Callable[[dict[str, Any]], None] | None = None,
        on_error: Callable[[str, Exception], None] | None = None,
    ) -> str:
        found: dict[str, str] = {}

        def has_code(message: dict[str, Any]) -> bool:
            code = extractor(message_text(message), str(message.get("subject") or ""))
            if code:
                found["code"] = str(code)
                return True
            return False

        self.wait_for_message(
            address,
            mailbox_token=mailbox_token,
            predicate=has_code,
            timeout=timeout,
            poll_interval=poll_interval,
            cancel_callback=cancel_callback,
            on_message=on_message,
            on_error=on_error,
        )
        return found["code"]


def _print_json(value: Any) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2))


def load_local_config(path: Path | None = None) -> dict[str, Any]:
    """Load ignored local defaults without exposing them in source or output."""
    config_path = path or Path(__file__).with_name("config.json")
    if not config_path.is_file():
        return {}
    try:
        value = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def build_parser(
    local_defaults: dict[str, Any] | None = None,
) -> argparse.ArgumentParser:
    defaults = load_local_config() if local_defaults is None else local_defaults
    parser = argparse.ArgumentParser(description="YYDS temporary-mail client")
    parser.add_argument(
        "--api-base",
        default=(
            os.environ.get("YYDS_API_BASE")
            or defaults.get("yyds_api_base")
            or DEFAULT_API_BASE
        ),
    )
    parser.add_argument(
        "--api-key",
        default=os.environ.get("YYDS_API_KEY") or defaults.get("yyds_api_key", ""),
        help="defaults to YYDS_API_KEY or ignored local config.json",
    )
    parser.add_argument(
        "--jwt",
        default=os.environ.get("YYDS_JWT") or defaults.get("yyds_jwt", ""),
        help="defaults to YYDS_JWT or ignored local config.json",
    )
    parser.add_argument(
        "--proxy",
        default=os.environ.get("YYDS_PROXY") or defaults.get("proxy", ""),
        help="defaults to YYDS_PROXY or ignored local config.json",
    )
    parser.add_argument("--request-timeout", type=int, default=DEFAULT_TIMEOUT)
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("domains", help="list available domains")

    create = subparsers.add_parser("create", help="create a mailbox")
    create.add_argument("--address", help="local part; generated when omitted")
    create.add_argument("--domain", help="specific verified domain")
    create.add_argument("--username-length", type=int, default=10)

    messages = subparsers.add_parser("messages", help="list mailbox messages")
    messages.add_argument("--address", required=True)
    messages.add_argument(
        "--mailbox-token",
        default=os.environ.get("YYDS_MAILBOX_TOKEN", ""),
        help="mailbox token; falls back to JWT/API key",
    )

    read = subparsers.add_parser("read", help="read one message")
    read.add_argument("--id", required=True, dest="message_id")
    read.add_argument(
        "--mailbox-token",
        default=os.environ.get("YYDS_MAILBOX_TOKEN", ""),
        help="mailbox token; falls back to JWT/API key",
    )

    wait = subparsers.add_parser("wait-code", help="wait for a verification code")
    wait.add_argument("--address", required=True)
    wait.add_argument(
        "--mailbox-token",
        default=os.environ.get("YYDS_MAILBOX_TOKEN", ""),
        help="mailbox token; falls back to JWT/API key",
    )
    wait.add_argument("--timeout", type=float, default=180)
    wait.add_argument("--poll-interval", type=float, default=3)
    wait.add_argument(
        "--pattern",
        help="custom code regex; first capture group is returned when present",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        with YydsClient(
            api_key=args.api_key,
            jwt=args.jwt,
            api_base=args.api_base,
            proxy=args.proxy,
            timeout=args.request_timeout,
        ) as client:
            if args.command == "domains":
                _print_json(client.list_domains())
            elif args.command == "create":
                domain = args.domain or client.pick_domain()
                mailbox = client.create_mailbox(
                    address=args.address,
                    domain=domain,
                    username_length=args.username_length,
                )
                _print_json(mailbox.to_dict())
            elif args.command == "messages":
                _print_json(
                    client.list_messages(
                        args.address,
                        mailbox_token=args.mailbox_token,
                    )
                )
            elif args.command == "read":
                _print_json(
                    client.get_message(
                        args.message_id,
                        mailbox_token=args.mailbox_token,
                    )
                )
            elif args.command == "wait-code":
                extractor = (
                    regex_code_extractor(args.pattern)
                    if args.pattern
                    else extract_verification_code
                )
                code = client.wait_for_code(
                    args.address,
                    mailbox_token=args.mailbox_token,
                    extractor=extractor,
                    timeout=args.timeout,
                    poll_interval=args.poll_interval,
                )
                _print_json({"address": args.address, "code": code})
            else:
                raise YydsError(f"unsupported command: {args.command}")
        return 0
    except (YydsError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("cancelled", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
