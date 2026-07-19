#!/usr/bin/env python3
"""
CPA 死号清理：对所有 xai auth 文件逐一测活，标记并可选删除失效凭据。

策略来自 linux.do/t/topic/2575223：
- 对 cli-chat-proxy.grok.com/v1/responses 发最小请求测活
- store: false 避免留会话历史
- 403 permission-denied / 401 / 402 标记为候选删除
- 支持 --dry-run 预览、--yes 自动删除

用法:
  python cpa_cleanup.py                          # 预览 CPA auth 目录下死号
  python cpa_cleanup.py --yes                    # 自动删除死号
  python cpa_cleanup.py --delete-statuses 401,402,403  # 自定义删除条件
  python cpa_cleanup.py --cpa-auth-dir /path/to/auths  # 指定目录
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from curl_cffi import requests

GROK_BASE = "https://cli-chat-proxy.grok.com/v1"
GROK_VERSION = "0.2.93"
GROK_HEADERS = {
    "x-grok-client-version": GROK_VERSION,
    "Accept": "application/json",
    "Content-Type": "application/json",
}
PROBE_PAYLOAD = {
    "model": "grok-4.5",
    "input": "ping",
    "max_output_tokens": 1,
    "store": False,
}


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


def probe_token(access_token: str, timeout: int = 20) -> dict:
    """返回 {status, summary}"""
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
            return {"status": status, "summary": "live", "live": True}
        code = body.get("code", "") if isinstance(body, dict) else ""
        error = body.get("error", "") if isinstance(body, dict) else ""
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
        default="",
        help="CPA auth 目录",
    )
    ap.add_argument(
        "--delete-statuses",
        default="401,402,403",
        help="逗号分隔的 HTTP 状态码，命中则标记为候选删除",
    )
    ap.add_argument("--workers", type=int, default=8, help="并发数")
    ap.add_argument("--timeout", type=int, default=20, help="每个请求超时秒数")
    ap.add_argument("--dry-run", action="store_true", help="仅检测不删除（默认）")
    ap.add_argument("--yes", action="store_true", help="确认删除候选文件")
    args = ap.parse_args()

    delete_statuses = {int(s.strip()) for s in args.delete_statuses.split(",") if s.strip()}

    files = find_auth_files(args.cpa_auth_dir)
    if not files:
        print(f"未找到 xai-*.json 文件于 {args.cpa_auth_dir}")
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
        elif r["live"] is False and status in delete_statuses:
            print(f"  💀 {fname}  {email}  HTTP {status}  {summary}")
            dead_count += 1
        else:
            label = "❓" if r["live"] is None else "⚠️"
            print(f"  {label} {fname}  {email}  HTTP {status}  {summary}")
            unknown_count += 1

    print(f"\n统计: live={live_count} dead={dead_count} unknown={unknown_count}")

    if dead_count == 0:
        print("无待清理死号")
        return 0

    if args.dry_run and not args.yes:
        print("\n[dry-run] 以上 💀 标记文件可删除。加 --yes 执行删除。")
        return 0

    if not args.yes:
        print("\n加 --yes 确认删除。")
        return 0

    # Delete candidates
    # Move to trash (macOS system trash)
    deleted = 0
    for r in results:
        if r["live"] is False and r["status"] in delete_statuses:
            path = str(r["file"])
            try:
                # Move to trash instead of permanent delete per safety policy
                os.system(f"/usr/bin/trash '{path}'")
                print(f"  🗑 {r['file'].name}")
                deleted += 1
            except Exception as e:
                print(f"  ❌ 删除失败 {r['file'].name}: {e}")

    print(f"\n已清理 {deleted} 个死号文件")
    return 0


if __name__ == "__main__":
    sys.exit(main())
