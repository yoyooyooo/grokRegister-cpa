#!/usr/bin/env python3
"""
CPA 死号治理：对所有 xai auth 文件逐一做真实推理测活，并可逆地禁用失效凭据。

- 对 cli-chat-proxy.grok.com/v1/responses 发最小请求测活
- HTTP 2xx 还必须包含模型正文，避免把 SSE error / 空响应误判为 live
- 403 permission-denied / 401 / 402 默认标记为失效
- --disable 可逆禁用；兼容的 --yes 会把失效文件移入系统废纸篓

用法:
  python cpa_cleanup.py                          # 读 config.json 的 cpa_auth_dir，仅预览
  python cpa_cleanup.py --disable                # 禁用确定失效的凭据
  python cpa_cleanup.py --yes                    # 将确定失效的文件移入系统废纸篓
  python cpa_cleanup.py --delete-statuses 401,402,403
  python cpa_cleanup.py --cpa-auth-dir /path/to/auths
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

from curl_cffi import requests

import metrics_store

SCRIPT_DIR = Path(__file__).resolve().parent
CONFIG_FILE = SCRIPT_DIR / "config.json"

GROK_BASE = "https://cli-chat-proxy.grok.com/v1"
GROK_VERSION = "0.2.93"
GROK_HEADERS = {
    "Accept": "application/json",
    "Content-Type": "application/json",
    "User-Agent": f"grok-pager/{GROK_VERSION} grok-shell/{GROK_VERSION} (linux; x86_64)",
    "X-XAI-Token-Auth": "xai-grok-cli",
    "x-authenticateresponse": "authenticate-response",
    "x-grok-client-identifier": "grok-pager",
    "x-grok-client-version": GROK_VERSION,
    "x-grok-model-override": "grok-4.5",
}
PROBE_PAYLOAD = {
    "model": "grok-4.5",
    "stream": False,
    "input": "Reply exactly: OK",
    "reasoning": {"effort": "low"},
    "max_output_tokens": 8,
    "store": False,
}


def load_config_cpa_auth_dir(config_path: Path | None = None) -> str:
    """从本地 config.json 读取 cpa_auth_dir；缺省/解析失败返回空串。"""
    path = config_path or CONFIG_FILE
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, TypeError):
        return ""
    if not isinstance(data, dict):
        return ""
    return str(data.get("cpa_auth_dir") or "").strip()


def resolve_cpa_auth_dir(cli_value: str | None = None, config_path: Path | None = None) -> str:
    """CLI 显式传参优先，否则读 config.json 的 cpa_auth_dir。"""
    if cli_value is not None and str(cli_value).strip():
        return str(cli_value).strip()
    return load_config_cpa_auth_dir(config_path)


def find_auth_files(root: str) -> list[Path]:
    root_path = Path(root)
    if not root_path.exists():
        return []
    files = sorted(root_path.glob("xai-*.json"))
    return [f for f in files if f.is_file() and f.stat().st_size > 10]


def read_auth(file: Path) -> dict | None:
    try:
        return json.loads(file.read_text(encoding="utf-8"))
    except Exception as e:
        print(f"  ⚠ 读取失败 {file.name}: {e}", file=sys.stderr)
        return None


def extract_output_text(data) -> str:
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


def disabled_probe_status(auth: dict) -> int:
    """只识别本工具写入的 probe HTTP 状态，避免清理人工禁用凭据。"""
    reason = str(auth.get("disabled_reason") or "")
    match = re.search(r"\bprobe HTTP (\d{3})\b", reason)
    return int(match.group(1)) if match else 0


def is_cleanup_candidate(result: dict, statuses: set[int]) -> bool:
    """429、网络错误及无输出的 2xx 永远不会进入清理候选。"""
    status = int(result.get("status") or 0)
    if status == 429 or 200 <= status < 300:
        return False
    return result.get("live") is False and status in statuses


def disable_auth(file: Path, reason: str) -> None:
    auth = read_auth(file)
    if auth is None:
        raise ValueError("invalid auth JSON")
    auth["disabled"] = True
    auth["disabled_reason"] = reason[:500]
    auth["disabled_at"] = datetime.now(timezone.utc).isoformat()
    file.write_text(json.dumps(auth, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(file, 0o600)
    except OSError:
        pass


def probe_token(access_token: str, timeout: int = 20) -> dict:
    """返回 {status, summary, live}；只有有模型正文的响应才算 live。"""
    headers = {
        **GROK_HEADERS,
        "Authorization": f"Bearer {access_token}",
    }
    try:
        resp = requests.post(
            f"{GROK_BASE}/responses",
            headers=headers,
            json=PROBE_PAYLOAD,
            timeout=timeout,
        )
        status = resp.status_code
        try:
            body = resp.json()
        except Exception:
            body = {}
        if 200 <= status < 300:
            if extract_output_text(body):
                return {"status": status, "summary": "live", "live": True}
            if isinstance(body, dict) and body.get("type") == "error":
                detail = str(body.get("message") or body.get("error") or "SSE error")
            else:
                detail = "HTTP 2xx but response has no model output"
            return {"status": status, "summary": detail, "live": False}
        code = body.get("code", "") if isinstance(body, dict) else ""
        error = body.get("error", "") if isinstance(body, dict) else ""
        if isinstance(error, dict):
            error = error.get("message") or error.get("code") or error
        detail = " ".join(x for x in (str(code), str(error)) if x).strip()
        if not detail:
            detail = (resp.text or "")[:200].strip().replace("\n", " ")
        return {"status": status, "summary": detail, "live": False}
    except Exception as e:
        return {"status": 0, "summary": f"network: {e}", "live": None}


def main():
    ap = argparse.ArgumentParser(description="CPA xai auth 死号检测与清理")
    ap.add_argument(
        "--cpa-auth-dir",
        default=None,
        help="CPA auth 目录；省略时读取同目录 config.json 的 cpa_auth_dir",
    )
    ap.add_argument(
        "--delete-statuses",
        default="401,402,403",
        help="逗号分隔的 HTTP 状态码，命中则标记为候选删除",
    )
    ap.add_argument("--workers", type=int, default=8, help="并发数")
    ap.add_argument("--timeout", type=int, default=20, help="每个请求超时秒数")
    ap.add_argument("--dry-run", action="store_true", help="仅检测（默认行为，保留兼容参数）")
    ap.add_argument("--disable", action="store_true", help="可逆禁用候选凭据")
    ap.add_argument("--yes", action="store_true", help="确认将候选文件移入系统废纸篓")
    args = ap.parse_args()

    if args.disable and args.yes:
        ap.error("--disable 与 --yes 只能选择一个")

    auth_dir = resolve_cpa_auth_dir(args.cpa_auth_dir)
    if not auth_dir:
        print(
            "未配置 CPA auth 目录：请在 config.json 设置 cpa_auth_dir，或传入 --cpa-auth-dir",
            file=sys.stderr,
        )
        return 2

    delete_statuses = {int(s.strip()) for s in args.delete_statuses.split(",") if s.strip()}

    files = find_auth_files(auth_dir)
    if not files:
        print(f"未找到 xai-*.json 文件于 {auth_dir}")
        return 1

    print(f"检测 {len(files)} 个 auth 文件 (workers={args.workers})...")
    
    results = []
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {}
        for f in files:
            auth = read_auth(f)
            if not auth:
                results.append({"file": f, "email": "?", "live": None, "status": 0, "summary": "parse error"})
                continue
            token = auth.get("access_token") or ""
            email = auth.get("email") or "?"
            if auth.get("disabled"):
                disabled_status = disabled_probe_status(auth)
                results.append({
                    "file": f,
                    "email": email,
                    "live": False if disabled_status else None,
                    "status": disabled_status,
                    "summary": str(auth.get("disabled_reason") or "already disabled"),
                })
                continue
            futures[pool.submit(probe_token, token, args.timeout)] = (f, email)
        
        for future in as_completed(futures):
            f, email = futures[future]
            probe = future.result()
            results.append({"file": f, "email": email, **probe})

    # Sort by file name
    results.sort(key=lambda r: r["file"].name)

    live_count = 0
    dead_count = 0
    unknown_count = 0

    for r in results:
        status = r["status"]
        fname = r["file"].name
        email = r["email"]
        summary = r.get("summary", "")[:100]
        
        if r["live"] is True:
            print(f"  ✅ {fname}  {email}  HTTP {status}")
            live_count += 1
        elif is_cleanup_candidate(r, delete_statuses):
            print(f"  💀 {fname}  {email}  HTTP {status}  {summary}")
            dead_count += 1
        else:
            label = "❓" if r["live"] is None else "⚠️"
            print(f"  {label} {fname}  {email}  HTTP {status}  {summary}")
            unknown_count += 1

    print(f"\n统计: live={live_count} dead={dead_count} unknown={unknown_count}")

    dead_with_age = 0
    dead_age_hours_sum = 0.0
    for r in results:
        if not is_cleanup_candidate(r, delete_statuses):
            continue
        auth = read_auth(r["file"]) or {}
        age = metrics_store.age_hours_since(str(auth.get("added_at") or ""))
        if age is not None:
            dead_with_age += 1
            dead_age_hours_sum += age

    removed = 0
    disabled = 0
    trashed_paths: set[Path] = set()
    if dead_count == 0:
        print("无待清理死号")
    elif not args.disable and not args.yes:
        print("\n[dry-run] 以上 💀 为确定失效凭据。加 --disable 可逆禁用；加 --yes 移入系统废纸篓。")
    else:
        for r in results:
            if not is_cleanup_candidate(r, delete_statuses):
                continue
            try:
                if args.disable:
                    disable_auth(r["file"], f"probe HTTP {r['status']}: {r.get('summary', '')}")
                    print(f"  ⏸ {r['file'].name}")
                    disabled += 1
                else:
                    import subprocess

                    subprocess.run(
                        ["/usr/bin/trash", str(r["file"])],
                        check=True,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.PIPE,
                        text=True,
                    )
                    print(f"  🗑 {r['file'].name}")
                    removed += 1
                    trashed_paths.add(r["file"])
            except Exception as e:
                print(f"  ❌ 处理失败 {r['file'].name}: {e}")

        action = "禁用" if args.disable else "移入废纸篓"
        print(f"\n已{action} {removed + disabled} 个死号文件")

    stock_live = live_count
    stock_disabled = 0
    stock_total = 0
    for r in results:
        if r["file"] in trashed_paths:
            continue
        stock_total += 1
        auth = read_auth(r["file"]) or {}
        if auth.get("disabled"):
            stock_disabled += 1

    try:
        metrics_store.emit_cleanup_end(
            run_id=metrics_store.new_run_id(),
            probed=len(results),
            live=live_count,
            dead=dead_count,
            unknown=unknown_count,
            removed=removed,
            disabled=disabled,
            stock_live=stock_live,
            stock_disabled=stock_disabled,
            stock_total=stock_total,
            dead_with_age=dead_with_age,
            dead_age_hours_sum=dead_age_hours_sum,
        )
    except Exception as metrics_exc:
        print(f"[metrics] 写入失败: {metrics_exc}", file=sys.stderr)

    return 0


if __name__ == "__main__":
    sys.exit(main())
