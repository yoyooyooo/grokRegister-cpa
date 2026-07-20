#!/usr/bin/env python3
"""
SSO cookie → ~/.grok/auth.json / CLIProxyAPI auth（Authorization Code + PKCE）

用法:
  # 单个 / 批量 SSO，写出多个独立 auth 文件（每个可直接 cp 到 ~/.grok/auth.json）
  python3 sso_to_auth_json.py --sso sso_list.txt --out-dir ./auth_out

  # 合并到一个 json（key 带 user_id 后缀，避免覆盖）
  python3 sso_to_auth_json.py --sso sso_list.txt --out auth_merged.json --merge

  # 单行 sso
  python3 sso_to_auth_json.py --sso-cookie 'eyJ...' --out ~/.grok/auth.json
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from curl_cffi import requests

CLIENT_ID = "b1a00492-073a-47ea-816f-4c329264a828"
OIDC_ISSUER = "https://auth.x.ai"
AUTH_KEY = f"{OIDC_ISSUER}::{CLIENT_ID}"
SCOPES = (
    "openid profile email offline_access grok-cli:access "
    "api:access conversations:read conversations:write"
)
REDIRECT_URI = "http://127.0.0.1:56121/callback"
GROK_REFERRER = "grok-build"
GROK_VERSION = "0.2.93"
GROK_PROBE_MODEL = "grok-4.5"
GROK_TOKEN_USER_AGENT = (
    f"grok-pager/{GROK_VERSION} grok-shell/{GROK_VERSION} (linux; x86_64)"
)
# xAI Next.js Server Action ID —— xAI 每次部署前端都会变。
# 过期症状: [CPA] consent HTTP 404: Server action not found
# 更新方法见 README.md § CONSENT_NEXT_ACTION 维护 / 常见问题
CONSENT_NEXT_ACTION = "404454cfbd852ce5c8a509c4f06c692fd60f911545"
BROWSER_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"
)

# --- CLIProxyAPI (CPA) 扁平格式常量 ------------------------------------------
# CPA 的 internal/auth/xai/token.go TokenStorage 读的是扁平字段。
# Build/CLI token（scope 含 grok-cli:access）必须走 cli-chat-proxy.grok.com，
# 不能用默认 api.x.ai/v1（那是计费通道，会 402）。
CPA_TOKEN_ENDPOINT = f"{OIDC_ISSUER}/oauth2/token"
CPA_GROK_BASE_URL = "https://cli-chat-proxy.grok.com/v1"
CPA_GROK_HEADERS = {
    "X-XAI-Token-Auth": "xai-grok-cli",
    "x-grok-client-version": GROK_VERSION,
    "x-authenticateresponse": "authenticate-response",
    "x-grok-client-identifier": "grok-pager",
    "User-Agent": GROK_TOKEN_USER_AGENT,
}


def b64url_decode(seg: str) -> bytes:
    seg += "=" * (-len(seg) % 4)
    return base64.urlsafe_b64decode(seg)


def decode_jwt_payload(token: str) -> dict:
    try:
        return json.loads(b64url_decode(token.split(".")[1]))
    except Exception:
        return {}


def rfc3339_ns(ts: float | None = None) -> str:
    """2026-07-10T01:00:00.000000000Z"""
    if ts is None:
        ts = time.time()
    dt = datetime.fromtimestamp(ts, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + ".000000000Z"


def _random_base64url(size: int) -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(size)).rstrip(b"=").decode()


def _new_auth_code_flow() -> dict[str, str]:
    verifier = _random_base64url(32)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()
    ).rstrip(b"=").decode()
    return {
        "state": _random_base64url(16),
        "nonce": _random_base64url(16),
        "code_verifier": verifier,
        "code_challenge": challenge,
    }


def _authorize_params(flow: dict[str, str]) -> dict[str, str]:
    return {
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "scope": SCOPES,
        "code_challenge": flow["code_challenge"],
        "code_challenge_method": "S256",
        "state": flow["state"],
        "nonce": flow["nonce"],
        "referrer": GROK_REFERRER,
    }


def _browser_navigation_headers() -> dict[str, str]:
    return {
        "User-Agent": BROWSER_USER_AGENT,
        "Sec-CH-UA": '"Not(A:Brand";v="99", "Google Chrome";v="133", "Chromium";v="133"',
        "Sec-CH-UA-Mobile": "?0",
        "Sec-CH-UA-Platform": '"Linux"',
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.7",
        "Accept-Language": "en-US,en;q=0.9",
        "Upgrade-Insecure-Requests": "1",
        "Sec-Fetch-Site": "none",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Dest": "document",
    }


def _consent_headers(consent_url: str) -> dict[str, str]:
    return {
        "User-Agent": BROWSER_USER_AGENT,
        "Sec-CH-UA": '"Not(A:Brand";v="99", "Google Chrome";v="133", "Chromium";v="133"',
        "Sec-CH-UA-Mobile": "?0",
        "Sec-CH-UA-Platform": '"Linux"',
        "Accept": "text/x-component",
        "Accept-Language": "en-US,en;q=0.9",
        "Content-Type": "text/plain;charset=UTF-8",
        "Origin": "https://accounts.x.ai",
        "Referer": consent_url,
        "Sec-Fetch-Site": "same-origin",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Dest": "empty",
        "Next-Action": CONSENT_NEXT_ACTION,
    }


def _token_headers() -> dict[str, str]:
    return {
        "User-Agent": GROK_TOKEN_USER_AGENT,
        "Accept": "*/*",
        "X-Grok-Client-Version": GROK_VERSION,
        "Content-Type": "application/x-www-form-urlencoded",
    }


def _parse_consent_action(body: str) -> dict | None:
    decoder = json.JSONDecoder()
    for line in body.splitlines():
        start = line.find("{")
        if start < 0:
            continue
        try:
            value, _ = decoder.raw_decode(line[start:])
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict) and (value.get("code") or value.get("error")):
            return value
    return None


def _response_excerpt(response, limit: int = 300) -> str:
    text = str(getattr(response, "text", "") or "").strip().replace("\n", " ")
    return text[:limit]


def sso_to_token(sso_cookie: str, proxy: str = "", log=print) -> dict | None:
    """SSO → auth-code + PKCE token；access token 必须带 referrer=grok-build。"""
    sso_cookie = str(sso_cookie or "").strip()
    if sso_cookie.startswith("sso="):
        sso_cookie = sso_cookie[4:].strip()
    if not sso_cookie:
        log("  ❌ sso 为空")
        return None

    session = requests.Session()
    if proxy:
        session.proxies = {"http": proxy, "https": proxy}
    for cookie_name in ("sso", "sso-rw"):
        session.cookies.set(cookie_name, sso_cookie, domain=".x.ai", path="/")

    try:
        flow = _new_auth_code_flow()
        response = session.get(
            f"{OIDC_ISSUER}/oauth2/authorize",
            params=_authorize_params(flow),
            headers=_browser_navigation_headers(),
            impersonate="chrome",
            timeout=30,
            allow_redirects=True,
        )
        if response.status_code < 200 or response.status_code >= 300:
            log(f"  ❌ authorize HTTP {response.status_code}: {_response_excerpt(response)}")
            return None

        consent_url = str(response.url)
        if "sign-in" in consent_url or "sign-up" in consent_url:
            log("  ❌ sso 无效")
            return None
        if "/oauth2/consent" not in consent_url:
            log(f"  ❌ authorize 未进入 consent: {consent_url}")
            return None
        log("  ✅ sso 有效")
        log("  🔑 Authorization Code + PKCE (referrer=grok-build)...")

        consent_payload = [{
            "action": "allow",
            "clientId": CLIENT_ID,
            "redirectUri": REDIRECT_URI,
            "scope": SCOPES,
            "state": flow["state"],
            "codeChallenge": flow["code_challenge"],
            "codeChallengeMethod": "S256",
            "nonce": flow["nonce"],
            "principalType": "User",
            "principalId": "",
            "referrer": GROK_REFERRER,
        }]
        response = session.post(
            consent_url,
            data=json.dumps(consent_payload, separators=(",", ":")),
            headers=_consent_headers(consent_url),
            impersonate="chrome",
            timeout=30,
            allow_redirects=True,
        )
        if response.status_code < 200 or response.status_code >= 300:
            log(f"  ❌ consent HTTP {response.status_code}: {_response_excerpt(response)}")
            return None

        action = _parse_consent_action(response.text)
        if not action or not action.get("success") or not action.get("code"):
            error = (action or {}).get("error") or "响应缺少授权 code"
            log(f"  ❌ consent 失败: {error}")
            return None
        log("  ✅ 授权确认")

        response = session.post(
            CPA_TOKEN_ENDPOINT,
            data={
                "grant_type": "authorization_code",
                "code": action["code"],
                "redirect_uri": REDIRECT_URI,
                "client_id": CLIENT_ID,
                "code_verifier": flow["code_verifier"],
            },
            headers=_token_headers(),
            impersonate="chrome",
            timeout=30,
        )
        if response.status_code < 200 or response.status_code >= 300:
            log(f"  ❌ token HTTP {response.status_code}: {_response_excerpt(response)}")
            return None
        token = response.json()
        access_payload = decode_jwt_payload(str(token.get("access_token") or ""))
        if access_payload.get("referrer") != GROK_REFERRER:
            log(
                "  ❌ access_token 缺少 referrer=grok-build，拒绝写入不可用凭据"
            )
            return None

        log(
            f"  ✅ access_token referrer={GROK_REFERRER} "
            f"(expires_in={token.get('expires_in')}s)"
            + (" + refresh_token" if token.get("refresh_token") else "")
        )
        return token
    except Exception as exc:
        log(f"  ❌ auth-code 异常: {exc}")
        return None
    finally:
        session.close()


def extract_grok_response_text(data) -> str:
    """提取 Responses API 的模型正文；HTTP 2xx 本身不代表推理成功。"""
    if not isinstance(data, dict) or data.get("error"):
        return ""
    direct = data.get("output_text")
    if isinstance(direct, str) and direct.strip():
        return direct.strip()
    texts = []
    for item in data.get("output") or []:
        if not isinstance(item, dict):
            continue
        for part in item.get("content") or []:
            if not isinstance(part, dict):
                continue
            text = part.get("text")
            if isinstance(text, str) and text.strip():
                texts.append(text.strip())
    return "\n".join(texts)


def probe_grok_build_token(
    token: dict,
    proxy: str = "",
    timeout: int = 60,
    model: str = GROK_PROBE_MODEL,
    attempts: int = 3,
    retry_delay: float = 1.0,
) -> dict:
    """Run minimal inference with retries; GET /models cannot detect blocked accounts."""
    access_token = str(token.get("access_token") or token.get("key") or "").strip()
    if not access_token:
        return {
            "state": "missing_token",
            "credential_valid": False,
            "status": 0,
            "detail": "missing access_token",
            "attempt": 0,
        }

    session = requests.Session()
    if proxy:
        session.proxies = {"http": proxy, "https": proxy}
    headers = {
        "Authorization": f"Bearer {access_token}",
        "Accept": "application/json",
        "Content-Type": "application/json",
        **CPA_GROK_HEADERS,
        "x-grok-model-override": model,
    }
    payload = {
        "model": model,
        "stream": False,
        "input": "Reply exactly: OK",
        "reasoning": {"effort": "low"},
        "max_output_tokens": 8,
        "store": False,
    }
    attempts = max(1, int(attempts))
    last_result = {
        "state": "network_error",
        "credential_valid": None,
        "status": 0,
        "detail": "probe not executed",
        "attempt": 0,
    }

    try:
        for attempt in range(1, attempts + 1):
            try:
                response = session.post(
                    f"{CPA_GROK_BASE_URL}/responses",
                    headers=headers,
                    json=payload,
                    impersonate="chrome",
                    timeout=timeout,
                )
                status = int(response.status_code)
                try:
                    data = response.json()
                except Exception:
                    data = {}
                if 200 <= status < 300:
                    output_text = extract_grok_response_text(data)
                    if output_text:
                        return {
                            "state": "live",
                            "credential_valid": True,
                            "output_verified": True,
                            "status": status,
                            "model": data.get("model") or model,
                            "attempt": attempt,
                        }
                    last_result = {
                        "state": "invalid_response",
                        "credential_valid": False,
                        "output_verified": False,
                        "status": status,
                        "detail": "HTTP 2xx 但响应中没有模型输出",
                        "attempt": attempt,
                    }
                    if attempt < attempts:
                        if retry_delay > 0:
                            time.sleep(retry_delay)
                        continue
                    return last_result

                code = ""
                message = ""
                if isinstance(data, dict):
                    code = str(data.get("code") or "")
                    error = data.get("error")
                    if isinstance(error, dict):
                        code = code or str(error.get("code") or "")
                        message = str(error.get("message") or "")
                    elif error is not None:
                        message = str(error)
                detail = " ".join(x for x in (code, message) if x).strip()
                if not detail:
                    detail = _response_excerpt(response)
                detail_lower = detail.lower()

                if status == 429:
                    return {
                        "state": "quota_exhausted",
                        "credential_valid": True,
                        "status": status,
                        "detail": detail,
                        "attempt": attempt,
                    }
                if status == 401:
                    return {
                        "state": "invalid_token",
                        "credential_valid": False,
                        "status": status,
                        "detail": detail,
                        "attempt": attempt,
                    }
                if status == 402 or "notpurchased" in detail_lower:
                    return {
                        "state": "not_purchased",
                        "credential_valid": False,
                        "status": status,
                        "detail": detail,
                        "attempt": attempt,
                    }
                if status == 403 or "permission-denied" in detail_lower:
                    last_result = {
                        "state": "permission_denied",
                        "credential_valid": False,
                        "status": status,
                        "detail": detail,
                        "attempt": attempt,
                    }
                else:
                    last_result = {
                        "state": "upstream_error",
                        "credential_valid": None,
                        "status": status,
                        "detail": detail,
                        "attempt": attempt,
                    }
            except Exception as exc:
                last_result = {
                    "state": "network_error",
                    "credential_valid": None,
                    "status": 0,
                    "detail": f"{type(exc).__name__}: {exc}",
                    "attempt": attempt,
                }

            if attempt < attempts and retry_delay > 0:
                time.sleep(retry_delay)
        return last_result
    finally:
        session.close()


def cpa_probe_allows_import(probe: dict) -> bool:
    """只有可推理或仅额度耗尽的凭据允许进入 CPA。"""
    return str(probe.get("state") or "") in {"live", "quota_exhausted"}


def token_to_auth_entry(token: dict, email: str = "") -> tuple[str, dict]:
    """
    返回 (top_level_key, entry)
    top_level_key 固定为 issuer::client_id（与 ~/.grok/auth.json 一致）
    """
    access = token.get("access_token") or token.get("key") or ""
    refresh = token.get("refresh_token") or ""
    payload = decode_jwt_payload(access)

    user_id = payload.get("sub") or payload.get("principal_id") or ""
    principal_id = payload.get("principal_id") or user_id
    principal_type = payload.get("principal_type") or "User"

    expires_in = int(token.get("expires_in") or 21600)
    # 优先用 JWT exp
    if "exp" in payload:
        expires_at = rfc3339_ns(float(payload["exp"]))
    else:
        expires_at = rfc3339_ns(time.time() + expires_in)

    iat = payload.get("iat")
    create_time = rfc3339_ns(float(iat) if iat else time.time())

    entry = {
        "key": access,
        "auth_mode": "oidc",
        "create_time": create_time,
        "user_id": user_id,
        "email": email or "",
        "principal_type": principal_type,
        "principal_id": principal_id,
        "refresh_token": refresh,
        "expires_at": expires_at,
        "oidc_issuer": OIDC_ISSUER,
        "oidc_client_id": CLIENT_ID,
    }
    return AUTH_KEY, entry


def _iso_utc_from_unix(ts) -> str:
    """unix 秒 → CPA 认的 RFC3339（秒级，带 Z）。"""
    try:
        return datetime.fromtimestamp(int(ts), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return ""


def _safe_email_for_filename(email: str) -> str:
    safe = "".join(ch if ch.isalnum() or ch in "._-@" else "_" for ch in email)
    return safe or "unknown"


def _protect_private_path(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def token_to_cpa_record(token: dict, email: str = "") -> dict:
    """token dict → CLIProxyAPI 扁平 xai auth 记录。

    对齐 CPA internal/auth/xai/token.go 的 TokenStorage 字段，以及
    grok-build-auth build_cliproxyapi_auth_record 的输出。
    """
    access = token.get("access_token") or token.get("key") or ""
    refresh = token.get("refresh_token") or ""
    id_token = token.get("id_token") or ""
    payload = decode_jwt_payload(access)
    id_payload = decode_jwt_payload(id_token) if id_token else {}
    if payload.get("referrer") != GROK_REFERRER:
        raise ValueError("access_token 缺少 referrer=grok-build")

    if not email:
        email = id_payload.get("email") or payload.get("email") or ""
    sub = payload.get("sub") or id_payload.get("sub") or ""

    # expired: 优先 access token 的 exp，其次 expires_in 推算
    expired = ""
    if "exp" in payload:
        expired = _iso_utc_from_unix(payload["exp"])
    elif token.get("expires_in") is not None:
        try:
            expired = _iso_utc_from_unix(int(time.time()) + int(token["expires_in"]))
        except Exception:
            expired = ""

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "type": "xai",
        "auth_kind": "oauth",
        "email": email or "",
        "sub": sub,
        "access_token": access,
        "refresh_token": refresh,
        "id_token": id_token,
        "token_type": token.get("token_type", "Bearer"),
        "expires_in": token.get("expires_in", None),
        "expired": expired,
        "added_at": now_iso,
        "last_refresh": now_iso,
        "redirect_uri": REDIRECT_URI,
        "token_endpoint": CPA_TOKEN_ENDPOINT,
        "base_url": CPA_GROK_BASE_URL,
        "using_api": False,
        "disabled": False,
        "headers": dict(CPA_GROK_HEADERS),
    }


def cpa_auth_filename(record: dict) -> str:
    """生成 CPA auth 文件名：xai-<email>.json。"""
    ident = str(record.get("email") or "").strip() or str(record.get("sub") or "").strip()
    safe = _safe_email_for_filename(ident)
    # 避免 email 本地部分已是 xai 时出现 "xai-xai..."
    fname = safe if safe.lower().startswith("xai") else f"xai-{safe}"
    return f"{fname}.json"


def write_cpa_auth(auth_dir: Path, record: dict) -> Path:
    """写出 CPA 可热加载的 xai-<email>.json（原子替换）。

    无 email 时用 sub(user_id) 命名，避免多个无 email 账号写成同一个
    xai-unknown.json 互相覆盖。
    """
    auth_dir.mkdir(parents=True, exist_ok=True)
    path = auth_dir / cpa_auth_filename(record)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    _protect_private_path(tmp)
    os.replace(tmp, path)
    _protect_private_path(path)
    return path


def upload_cpa_auth_remote(
    base_url: str,
    management_key: str,
    record: dict,
    timeout: int = 30,
) -> str:
    """通过 CPA Management API 上传 auth 文件到远程实例。

    POST /v0/management/auth-files?name=<file.json>
    Header: Authorization: Bearer <management_key>
    Body: raw JSON auth record
    """
    import requests

    base = str(base_url or "").strip().rstrip("/")
    key = str(management_key or "").strip()
    if not base:
        raise ValueError("cpa_remote_url 为空")
    if not key:
        raise ValueError("cpa_management_key 为空")

    name = cpa_auth_filename(record)
    url = f"{base}/v0/management/auth-files"
    resp = requests.post(
        url,
        params={"name": name},
        headers={
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
        },
        data=json.dumps(record, ensure_ascii=False).encode("utf-8"),
        timeout=timeout,
    )
    if resp.status_code >= 400:
        body = (resp.text or "").strip()
        if len(body) > 300:
            body = body[:300] + "..."
        raise RuntimeError(f"远程上传失败 HTTP {resp.status_code}: {body or resp.reason}")
    return name


def write_auth_json(path: Path, auth_key: str, entry: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {auth_key: entry}
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    _protect_private_path(tmp)
    os.replace(tmp, path)
    _protect_private_path(path)


def merge_auth_json(path: Path, auth_key: str, entry: dict, unique: bool = True) -> None:
    """
    合并写入。unique=True 时 key 变成 issuer::client_id::user_id，避免多账号互相覆盖。
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    existing: dict = {}
    if path.exists():
        try:
            existing = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            existing = {}
    key = auth_key
    if unique and entry.get("user_id"):
        key = f"{auth_key}::{entry['user_id']}"
    existing[key] = entry
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(existing, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    _protect_private_path(tmp)
    os.replace(tmp, path)
    _protect_private_path(path)


def load_sso_list(path: str | None, single: str | None) -> list[str]:
    if single:
        return [single.strip()]
    if not path:
        return []
    out = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # 兼容 邮箱----密码----sso
        if "----" in line:
            parts = line.split("----")
            line = parts[-1].strip()
        out.append(line)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="SSO cookie → grok auth.json (纯 HTTP)")
    ap.add_argument("--sso", metavar="FILE", help="sso 列表文件（一行一个 JWT，或 邮箱----密码----sso）")
    ap.add_argument("--sso-cookie", metavar="JWT", help="单个 sso cookie")
    ap.add_argument("--out", default=None, help="输出 auth.json 路径（单账号或 --merge）")
    ap.add_argument(
        "--out-dir",
        default=None,
        help="批量时每个账号写一个 {user_id}.json（可直接 cp 到 ~/.grok/auth.json）",
    )
    ap.add_argument(
        "--merge",
        action="store_true",
        help="合并到 --out，key 用 issuer::client_id::user_id",
    )
    ap.add_argument("--delay", type=int, default=0, help="每个间隔秒数")
    ap.add_argument("--email", default="", help="写入 entry.email（可选）")
    ap.add_argument(
        "--cpa-auth-dir",
        default=None,
        help="额外写出 CLIProxyAPI 扁平格式 xai-<email>.json 到该目录（CPA 热加载）",
    )
    ap.add_argument(
        "--cpa-remote-url",
        default=None,
        help="远程 CPA 地址，如 http://你的CPA地址:8317；配合 --cpa-management-key 通过 Management API 上传",
    )
    ap.add_argument(
        "--cpa-management-key",
        default=None,
        help="远程 CPA 管理密钥（remote-management.secret-key 明文）",
    )
    ap.add_argument(
        "--cpa-probe-attempts",
        type=int,
        default=3,
        help="CPA 入库前 grok-4.5 测活重试次数（默认 3）",
    )
    ap.add_argument(
        "--skip-cpa-probe",
        action="store_true",
        help="跳过 CPA 入库前推理测活（不推荐）",
    )
    ap.add_argument("--proxy", default="", help="auth-code OAuth 与 CPA 入库前测活全程走代理，如 http://127.0.0.1:7890")
    args = ap.parse_args()

    cookies = load_sso_list(args.sso, args.sso_cookie)
    if not cookies:
        ap.error("需要 --sso 或 --sso-cookie")

    if args.cpa_remote_url and not args.cpa_management_key:
        ap.error("使用 --cpa-remote-url 时必须同时提供 --cpa-management-key")
    if args.cpa_management_key and not args.cpa_remote_url:
        ap.error("使用 --cpa-management-key 时必须同时提供 --cpa-remote-url")

    if len(cookies) > 1 and not args.out_dir and not args.merge:
        # 默认批量写目录
        args.out_dir = args.out_dir or "./auth_out"
        print(f"批量模式默认 --out-dir {args.out_dir}")

    # 只指定 CPA 目标时不再默认写官方 ~/.grok/auth.json
    if (
        args.out is None
        and args.out_dir is None
        and not args.cpa_auth_dir
        and not args.cpa_remote_url
        and len(cookies) == 1
    ):
        args.out = str(Path.home() / ".grok" / "auth.json")

    print(f"🚀 SSO → auth.json: {len(cookies)} 个, delay={args.delay}s")
    ok = 0
    fail = 0

    for i, sso in enumerate(cookies, 1):
        print(f"\n{'=' * 60}\n[{i}/{len(cookies)}] ...\n{'=' * 60}")
        try:
            token = sso_to_token(sso, proxy=args.proxy)
            if not token:
                fail += 1
                print(f"  ❌ [{i}] 失败")
                continue
            if (args.cpa_auth_dir or args.cpa_remote_url) and not args.skip_cpa_probe:
                probe = probe_grok_build_token(
                    token,
                    proxy=args.proxy,
                    attempts=max(1, args.cpa_probe_attempts),
                )
                state = str(probe.get("state") or "unknown")
                status = int(probe.get("status") or 0)
                attempt = int(probe.get("attempt") or 0)
                if not cpa_probe_allows_import(probe):
                    detail = str(probe.get("detail") or "")[:240]
                    fail += 1
                    print(
                        f"  ❌ CPA 测活未通过: {state} HTTP {status} "
                        f"(attempt={attempt}) {detail}；未写入任何输出"
                    )
                    continue
                print(
                    f"  ✅ CPA 测活通过: {state} HTTP {status} "
                    f"(attempt={attempt})"
                )

            key, entry = token_to_auth_entry(token, email=args.email)
            uid = entry.get("user_id") or secrets.token_hex(4)

            if args.out_dir:
                p = Path(args.out_dir) / f"{uid}.json"
                write_auth_json(p, key, entry)
                print(f"  💾 {p}")
            if args.out:
                if args.merge or len(cookies) > 1:
                    merge_auth_json(Path(args.out), key, entry, unique=True)
                    print(f"  💾 merge → {args.out}")
                else:
                    write_auth_json(Path(args.out), key, entry)
                    print(f"  💾 {args.out}")

            if args.cpa_auth_dir or args.cpa_remote_url:
                record = token_to_cpa_record(token, email=args.email)
                if args.cpa_auth_dir:
                    cp = write_cpa_auth(Path(args.cpa_auth_dir), record)
                    print(f"  💾 CPA 本地 → {cp}")
                if args.cpa_remote_url:
                    name = upload_cpa_auth_remote(
                        args.cpa_remote_url,
                        args.cpa_management_key,
                        record,
                    )
                    print(f"  💾 CPA 远程 → {args.cpa_remote_url.rstrip('/')}/.../{name}")

            ok += 1
            print(f"  ✅ [{i}] 完成 user_id={uid[:12]}...")
        except Exception as e:
            fail += 1
            print(f"  ❌ [{i}] 异常: {e}")

        if args.delay > 0 and i < len(cookies):
            time.sleep(args.delay)

    print(f"\n{'=' * 60}\n📊 完成: {ok}/{len(cookies)} 成功, {fail} 失败")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
