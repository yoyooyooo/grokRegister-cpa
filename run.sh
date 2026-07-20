#!/usr/bin/env bash
# Grok 注册 → CPA 入库 一键脚本
# 用法:
#   ./run.sh          # 交互式 CLI（输入 start 开始）
#   ./run.sh 5        # 注册 5 个（非交互）
#   ./run.sh 5 --bg   # 后台跑，日志写到 /tmp/grok-register.log
#
# 全局并发锁：/tmp/grok_register_runner.lock/
# 若已有正在运行的实例（PID 存活且未超过 60 分钟），本轮直接跳过；
# 若 PID 已死 / 锁超时，则视为孤儿锁并接管。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
COUNT="${1:-}"
BG="${2:-}"

cd "$SCRIPT_DIR"

LOCK_DIR="/tmp/grok_register_runner.lock"
LOCK_STALE_MIN=60
CPA_CIRCUIT_FILE="/tmp/grok_register_cpa_circuit_open"
read -r CPA_CIRCUIT_THRESHOLD CPA_CIRCUIT_COOLDOWN_MIN < <(python3 - <<'PY'
import json
try:
    with open("config.json", encoding="utf-8") as f:
        config = json.load(f)
    threshold = max(0, int(config.get("cpa_circuit_breaker_threshold", 0) or 0))
    cooldown = max(1, int(config.get("cpa_circuit_breaker_cooldown_minutes", 60) or 60))
    print(threshold, cooldown)
except Exception:
    print(0, 60)
PY
)
CPA_CLEANUP_LOCK_DIR="/tmp/grok_register_cpa_cleanup.lock"
CPA_CLEANUP_LOG="/tmp/grok-register-cpa-cleanup.log"
CPA_CLEANUP_LOCK_STALE_MIN=30

# 原子获取锁：mkdir 是 POSIX 原子操作；竞争失败时检查旧锁是否失效。
acquire_lock() {
  if mkdir "$LOCK_DIR" 2>/dev/null; then
    printf '%s\n' "$$"  > "$LOCK_DIR/pid"
    date +%s             > "$LOCK_DIR/started_at"
    trap 'release_lock' EXIT
    return 0
  fi
  local existing_pid="" started_at=0
  [[ -f "$LOCK_DIR/pid"        ]] && existing_pid=$(cat "$LOCK_DIR/pid"        2>/dev/null || echo "")
  [[ -f "$LOCK_DIR/started_at" ]] && started_at=$( cat "$LOCK_DIR/started_at" 2>/dev/null || echo "0")
  local now; now=$(date +%s)
  local age_min=$(( (now - started_at) / 60 ))
  if [[ -n "$existing_pid" ]] && kill -0 "$existing_pid" 2>/dev/null && (( age_min < LOCK_STALE_MIN )); then
    echo "[lock] 上一轮未结束 (PID=$existing_pid, 已跑 ${age_min} 分钟)，跳过本轮"
    exit 0
  fi
  # 失效锁（进程已死 / 锁超时）：移入系统废纸篓后重试一次
  /usr/bin/trash "$LOCK_DIR"
  if mkdir "$LOCK_DIR" 2>/dev/null; then
    printf '%s\n' "$$" > "$LOCK_DIR/pid"
    date +%s           > "$LOCK_DIR/started_at"
    trap 'release_lock' EXIT
    echo "[lock] 旧锁已失效 (PID=${existing_pid:-?}, age=${age_min}m)，已接管"
    return 0
  fi
  echo "[lock] 并发竞争未能获取锁，跳过本轮"
  exit 0
}

release_lock() {
  [[ -d "$LOCK_DIR" && -f "$LOCK_DIR/pid" ]] || return 0
  local owner; owner=$(cat "$LOCK_DIR/pid" 2>/dev/null || echo "")
  [[ "$owner" == "$$" ]] && /usr/bin/trash "$LOCK_DIR"
}

start_cpa_cleanup() {
  local auth_dir
  auth_dir=$(python3 - <<'PY'
import json
try:
    with open("config.json", encoding="utf-8") as f:
        print(str(json.load(f).get("cpa_auth_dir") or "").strip())
except Exception:
    print("")
PY
)
  if [[ -z "$auth_dir" ]]; then
    echo "[cleanup] 未配置 cpa_auth_dir，跳过独立清理进程"
    return 0
  fi

  if ! mkdir "$CPA_CLEANUP_LOCK_DIR" 2>/dev/null; then
    local existing_pid="" started_at=0 now age_min
    [[ -f "$CPA_CLEANUP_LOCK_DIR/pid" ]] && existing_pid=$(cat "$CPA_CLEANUP_LOCK_DIR/pid" 2>/dev/null || echo "")
    [[ -f "$CPA_CLEANUP_LOCK_DIR/started_at" ]] && started_at=$(cat "$CPA_CLEANUP_LOCK_DIR/started_at" 2>/dev/null || echo 0)
    now=$(date +%s)
    age_min=$(( (now - started_at) / 60 ))
    if [[ -n "$existing_pid" ]] && kill -0 "$existing_pid" 2>/dev/null; then
      echo "[cleanup] 清理进程仍在运行 (PID=$existing_pid)，本轮不重复启动"
      return 0
    fi
    if (( age_min < CPA_CLEANUP_LOCK_STALE_MIN )); then
      echo "[cleanup] 清理锁刚创建或状态未明，本轮不重复启动"
      return 0
    fi
    /usr/bin/trash "$CPA_CLEANUP_LOCK_DIR"
    mkdir "$CPA_CLEANUP_LOCK_DIR" 2>/dev/null || {
      echo "[cleanup] 未能获取清理锁，本轮跳过"
      return 0
    }
  fi

  date +%s > "$CPA_CLEANUP_LOCK_DIR/started_at"
  nohup bash -c '
    script_dir=$1
    lock_dir=$2
    auth_dir=$3
    log_file=$4
    printf "%s\n" "$$" > "$lock_dir/pid"
    trap '\''/usr/bin/trash "$lock_dir"'\'' EXIT
    cd "$script_dir"
    {
      echo "=== $(date "+%Y-%m-%d %H:%M:%S") CPA cleanup start ==="
      .venv/bin/python cpa_cleanup.py \
        --cpa-auth-dir "$auth_dir" \
        --delete-statuses 401,402,403 \
        --workers 12 \
        --timeout 10 \
        --yes
      echo "=== $(date "+%Y-%m-%d %H:%M:%S") CPA cleanup end ==="
    } >> "$log_file" 2>&1
  ' _ "$SCRIPT_DIR" "$CPA_CLEANUP_LOCK_DIR" "$auth_dir" "$CPA_CLEANUP_LOG" >/dev/null 2>&1 &
  echo "[cleanup] 已启动独立 CPA 清理进程 (PID=$!)，日志: $CPA_CLEANUP_LOG"
}

if [ ! -d .venv ]; then
  echo "[run] 创建 venv ..."
  python3 -m venv .venv
fi

source .venv/bin/activate

if ! python3 -c "import DrissionPage" 2>/dev/null; then
  echo "[run] 安装依赖 ..."
  pip install -r requirements.txt -q
fi

# 清理与注册相互独立；即使注册处于熔断冷却，清理仍会执行。
start_cpa_cleanup

if (( CPA_CIRCUIT_THRESHOLD > 0 )) && [[ -f "$CPA_CIRCUIT_FILE" ]]; then
  circuit_started=$(head -n 1 "$CPA_CIRCUIT_FILE" 2>/dev/null || echo 0)
  [[ "$circuit_started" =~ ^[0-9]+$ ]] || circuit_started=0
  now=$(date +%s)
  circuit_age_min=$(( (now - circuit_started) / 60 ))
  if (( circuit_age_min < CPA_CIRCUIT_COOLDOWN_MIN )); then
    echo "[circuit] CPA 批量拒绝冷却中 (${circuit_age_min}/${CPA_CIRCUIT_COOLDOWN_MIN} 分钟)，仅执行清理并跳过注册"
    exit 0
  fi
fi

if [ "$BG" = "--bg" ]; then
  # 后台模式：把锁函数导出到临时脚本，让后台子进程自己持锁、退出时释放。
  HELPER="$(mktemp -t grok_register.XXXXXX)"
  {
    declare -f acquire_lock release_lock
    printf 'export LOCK_DIR=%q LOCK_STALE_MIN=%q\n' "$LOCK_DIR" "$LOCK_STALE_MIN"
    printf 'acquire_lock\n'
    printf 'trap '\''release_lock; /usr/bin/trash "$0"'\'' EXIT\n'
    printf 'echo start | python3 grok_register_ttk.py cli %q\n' "${COUNT:-}"
  } > "$HELPER"
  nohup bash "$HELPER" > /tmp/grok-register.log 2>&1 &
  echo "[run] 后台启动 (PID=$!), 日志: /tmp/grok-register.log"
else
  acquire_lock
  echo start | python3 grok_register_ttk.py cli ${COUNT:-}
fi