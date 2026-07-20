#!/usr/bin/env python3
"""无 PII 的本地 metrics 事件存储（append-only JSONL）。

默认关闭：config.json 的 metrics_enabled 为 true 时才落盘。
默认目录: <repo>/data/metrics/
可用 metrics_dir 覆盖；路径相对仓库根解析。

事件 kind:
  - register_batch_end
  - cleanup_end
  - stock_snapshot
"""
from __future__ import annotations

import json
import os
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_METRICS_DIR = SCRIPT_DIR / "data" / "metrics"
EVENTS_NAME = "events.jsonl"
CONFIG_FILE = SCRIPT_DIR / "config.json"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_run_id() -> str:
    return uuid.uuid4().hex[:12]


def _read_config(config_path: Path | None = None) -> dict:
    path = config_path or CONFIG_FILE
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, TypeError):
        return {}
    return data if isinstance(data, dict) else {}


def is_metrics_enabled(config_path: Path | None = None) -> bool:
    """config.metrics_enabled 为真时才采集；缺省关闭。"""
    return bool(_read_config(config_path).get("metrics_enabled"))


def load_metrics_dir(config_path: Path | None = None) -> Path:
    raw = str(_read_config(config_path).get("metrics_dir") or "").strip()
    if not raw:
        return DEFAULT_METRICS_DIR
    candidate = Path(raw).expanduser()
    if not candidate.is_absolute():
        candidate = SCRIPT_DIR / candidate
    return candidate


def events_path(metrics_dir: Path | None = None) -> Path:
    return (metrics_dir or load_metrics_dir()) / EVENTS_NAME


def append_event(
    event: dict[str, Any],
    metrics_dir: Path | None = None,
    *,
    force: bool = False,
    config_path: Path | None = None,
) -> Path | None:
    """追加一条事件。metrics_enabled=false 时返回 None（除非 force=True）。"""
    if not force and not is_metrics_enabled(config_path):
        return None
    directory = metrics_dir or load_metrics_dir(config_path)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / EVENTS_NAME
    payload = dict(event)
    payload.setdefault("ts", utc_now_iso())
    line = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    with path.open("a", encoding="utf-8") as f:
        f.write(line + "\n")
        f.flush()
        os.fsync(f.fileno())
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def emit_register_batch_end(
    *,
    run_id: str,
    mode: str,
    target: int,
    sso_ok: int,
    sso_fail: int,
    cpa_live_in: int,
    cpa_denied: int,
    cpa_other: int,
    duration_s: float,
    metrics_dir: Path | None = None,
    force: bool = False,
    config_path: Path | None = None,
) -> Path | None:
    return append_event(
        {
            "kind": "register_batch_end",
            "run_id": run_id,
            "mode": mode,
            "target": int(target),
            "sso_ok": int(sso_ok),
            "sso_fail": int(sso_fail),
            "cpa_live_in": int(cpa_live_in),
            "cpa_denied": int(cpa_denied),
            "cpa_other": int(cpa_other),
            "duration_s": round(float(duration_s), 1),
        },
        metrics_dir=metrics_dir,
        force=force,
        config_path=config_path,
    )


def emit_cleanup_end(
    *,
    run_id: str,
    probed: int,
    live: int,
    dead: int,
    unknown: int,
    removed: int,
    disabled: int,
    stock_live: int,
    stock_disabled: int = 0,
    stock_total: int | None = None,
    dead_with_age: int = 0,
    dead_age_hours_sum: float = 0.0,
    metrics_dir: Path | None = None,
    force: bool = False,
    config_path: Path | None = None,
) -> Path | None:
    if not force and not is_metrics_enabled(config_path):
        return None
    total = stock_total if stock_total is not None else int(stock_live) + int(stock_disabled)
    event = {
        "kind": "cleanup_end",
        "run_id": run_id,
        "probed": int(probed),
        "live": int(live),
        "dead": int(dead),
        "unknown": int(unknown),
        "removed": int(removed),
        "disabled": int(disabled),
        "stock_live": int(stock_live),
        "stock_disabled": int(stock_disabled),
        "stock_total": int(total),
    }
    if dead_with_age > 0:
        event["dead_with_age"] = int(dead_with_age)
        event["dead_age_hours_avg"] = round(dead_age_hours_sum / dead_with_age, 2)
    append_event(
        event,
        metrics_dir=metrics_dir,
        force=True,
        config_path=config_path,
    )
    return append_event(
        {
            "kind": "stock_snapshot",
            "run_id": run_id,
            "stock_live": int(stock_live),
            "stock_disabled": int(stock_disabled),
            "stock_total": int(total),
        },
        metrics_dir=metrics_dir,
        force=True,
        config_path=config_path,
    )


def classify_cpa_result(result: dict | None) -> str:
    """把 add_sso_to_cpa 结果归成 live_in / denied / other。"""
    data = result or {}
    state = str(data.get("state") or "unknown")
    if data.get("added") and state in {"live", "quota_exhausted", "not_probed"}:
        return "live_in"
    if state in {"permission_denied"}:
        return "denied"
    return "other"


def parse_ts(value: str) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def age_hours_since(added_at: str, now: datetime | None = None) -> float | None:
    start = parse_ts(added_at)
    if start is None:
        return None
    end = now or datetime.now(timezone.utc)
    return max(0.0, (end - start).total_seconds() / 3600.0)


def iter_events(
    metrics_dir: Path | None = None,
    *,
    since: datetime | None = None,
    kinds: Iterable[str] | None = None,
) -> list[dict[str, Any]]:
    path = events_path(metrics_dir)
    if not path.exists():
        return []
    kind_set = set(kinds) if kinds else None
    out: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(event, dict):
                continue
            if kind_set and event.get("kind") not in kind_set:
                continue
            ts = parse_ts(str(event.get("ts") or ""))
            if since is not None and (ts is None or ts < since):
                continue
            out.append(event)
    return out


def summarize(hours: float = 24.0, metrics_dir: Path | None = None) -> dict[str, Any]:
    hours = max(0.1, float(hours))
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    events = iter_events(metrics_dir, since=since)
    register = [e for e in events if e.get("kind") == "register_batch_end"]
    cleanup = [e for e in events if e.get("kind") == "cleanup_end"]
    stocks = [e for e in events if e.get("kind") == "stock_snapshot"]

    sso_ok = sum(int(e.get("sso_ok") or 0) for e in register)
    sso_fail = sum(int(e.get("sso_fail") or 0) for e in register)
    cpa_live_in = sum(int(e.get("cpa_live_in") or 0) for e in register)
    cpa_denied = sum(int(e.get("cpa_denied") or 0) for e in register)
    cpa_other = sum(int(e.get("cpa_other") or 0) for e in register)
    dead_out = sum(int(e.get("removed") or 0) + int(e.get("disabled") or 0) for e in cleanup)
    duration_s = sum(float(e.get("duration_s") or 0) for e in register)

    stock_start = int(stocks[0]["stock_live"]) if stocks else None
    stock_end = int(stocks[-1]["stock_live"]) if stocks else None
    stock_delta = None if stock_start is None or stock_end is None else stock_end - stock_start

    gate_den = cpa_live_in + cpa_denied + cpa_other
    gate_yield = (cpa_live_in / gate_den) if gate_den else None
    net = cpa_live_in - dead_out

    age_vals = []
    for e in cleanup:
        n = int(e.get("dead_with_age") or 0)
        avg = e.get("dead_age_hours_avg")
        if n > 0 and avg is not None:
            age_vals.extend([float(avg)] * n)
    dead_age_avg = (sum(age_vals) / len(age_vals)) if age_vals else None

    return {
        "hours": hours,
        "since": since.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "register_batches": len(register),
        "cleanup_runs": len(cleanup),
        "sso_ok": sso_ok,
        "sso_fail": sso_fail,
        "cpa_live_in": cpa_live_in,
        "cpa_denied": cpa_denied,
        "cpa_other": cpa_other,
        "dead_out": dead_out,
        "net": net,
        "cpa_live_in_per_hour": round(cpa_live_in / hours, 2),
        "dead_out_per_hour": round(dead_out / hours, 2),
        "net_per_hour": round(net / hours, 2),
        "gate_yield": None if gate_yield is None else round(gate_yield, 4),
        "register_duration_hours": round(duration_s / 3600.0, 2),
        "stock_live_start": stock_start,
        "stock_live_end": stock_end,
        "stock_live_delta": stock_delta,
        "dead_age_hours_avg": None if dead_age_avg is None else round(dead_age_avg, 2),
        "events_path": str(events_path(metrics_dir)),
    }


def format_summary(summary: dict[str, Any]) -> str:
    lines = [
        f"窗口: 近 {summary['hours']}h (since {summary['since']})",
        f"事件文件: {summary['events_path']}",
        f"注册批次: {summary['register_batches']} | cleanup 轮次: {summary['cleanup_runs']}",
        f"SSO 成功/失败: {summary['sso_ok']}/{summary['sso_fail']}",
        (
            f"CPA live_in/denied/other: "
            f"{summary['cpa_live_in']}/{summary['cpa_denied']}/{summary['cpa_other']}"
        ),
        f"死号流出 dead_out: {summary['dead_out']} (删+禁)",
        f"净增 net: {summary['net']}",
        (
            f"速率 /h: live_in={summary['cpa_live_in_per_hour']}  "
            f"dead_out={summary['dead_out_per_hour']}  "
            f"net={summary['net_per_hour']}"
        ),
    ]
    if summary.get("gate_yield") is not None:
        lines.append(f"入库前存活率 gate_yield: {summary['gate_yield']:.1%}")
    if summary.get("stock_live_start") is not None:
        lines.append(
            f"库存 stock_live: {summary['stock_live_start']} → {summary['stock_live_end']} "
            f"(Δ {summary['stock_live_delta']:+d})"
        )
    if summary.get("dead_age_hours_avg") is not None:
        lines.append(f"死号平均存活时长: {summary['dead_age_hours_avg']} h")
    if summary.get("register_duration_hours"):
        lines.append(f"注册累计耗时: {summary['register_duration_hours']} h")
    return "\n".join(lines)
