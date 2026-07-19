#!/usr/bin/env bash
# Grok 注册 → CPA 入库 一键脚本
# 用法:
#   ./run.sh          # 交互式 CLI（输入 start 开始）
#   ./run.sh 5        # 注册 5 个（非交互）
#   ./run.sh 5 --bg   # 后台跑，日志写到 /tmp/grok-register.log
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
COUNT="${1:-}"
BG="${2:-}"

cd "$SCRIPT_DIR"

if [ ! -d .venv ]; then
  echo "[run] 创建 venv ..."
  python3 -m venv .venv
fi

source .venv/bin/activate

if ! python3 -c "import DrissionPage" 2>/dev/null; then
  echo "[run] 安装依赖 ..."
  pip install -r requirements.txt -q
fi

# 临时覆盖注册数量
if [ -n "$COUNT" ]; then
  python3 -c "
import json
with open('config.json') as f:
    c = json.load(f)
c['register_count'] = $COUNT
with open('config.json', 'w') as f:
    json.dump(c, f, indent=2)
"
fi

if [ "$BG" = "--bg" ]; then
  nohup bash -c "echo start | python3 grok_register_ttk.py cli" > /tmp/grok-register.log 2>&1 &
  echo "[run] 后台启动 (PID=$!), 日志: /tmp/grok-register.log"
else
  echo start | python3 grok_register_ttk.py cli
fi
