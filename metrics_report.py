#!/usr/bin/env python3
"""读取 data/metrics/events.jsonl，汇总摄入/死亡/净增趋势。"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import metrics_store


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Grok 注册 / CPA 死号 metrics 报表")
    ap.add_argument("--hours", type=float, default=24.0, help="回看小时数（默认 24）")
    ap.add_argument(
        "--metrics-dir",
        default="",
        help="metrics 目录；默认读 config.json 的 metrics_dir 或 data/metrics",
    )
    ap.add_argument("--json", action="store_true", help="输出 JSON 而非文本")
    args = ap.parse_args(argv)

    metrics_dir = None
    if str(args.metrics_dir or "").strip():
        metrics_dir = Path(args.metrics_dir).expanduser()
        if not metrics_dir.is_absolute():
            metrics_dir = metrics_store.SCRIPT_DIR / metrics_dir

    if not metrics_store.is_metrics_enabled() and not metrics_dir:
        print(
            "metrics 未开启：在 config.json 设置 \"metrics_enabled\": true 后才会采集。\n"
            "仍可用 --metrics-dir 直接读已有 events.jsonl。",
            file=sys.stderr,
        )

    summary = metrics_store.summarize(hours=args.hours, metrics_dir=metrics_dir)
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        print(metrics_store.format_summary(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
