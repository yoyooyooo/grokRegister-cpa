# Grok Register → CPA

批量注册 Grok 账号并入库 CLIProxyAPI 的自动化流程。

## 快速开始

```bash
./run.sh      # 交互式，输入 start 开始，Ctrl+C 停止
./run.sh 10   # 非交互跑 10 个
./run.sh 10 --bg  # 后台跑注册；同时独立清理 CPA 死号
```

## 架构

```
┌──────────────┐     SSO      ┌──────────────────┐
│  grok_register │ ──────────→ │  sso_to_auth_json │
│  (浏览器注册)  │             │  (auth-code+PKCE) │
└──────────────┘             └────────┬─────────┘
                                      │ grok-build token
                                      ▼
┌──────────────┐     xai-*.json      ┌──────────────────┐
│  CLIProxyAPI  │ ←───────────────   │  probe + upload   │
│  (localhost   │                    │  (cpa_auth_dir /   │
│   :8317)      │                    │   cpa_remote_url)  │
└──────────────┘                    └──────────────────┘
```

## 日常运维

| 操作 | 命令 |
|------|------|
| 开始注册 | `./run.sh N` |
| 后台跑 | `./run.sh N --bg` |
| 查看注册进度 | `tail -f /tmp/grok-register.log` |
| 查看清理进度 | `tail -f /tmp/grok-register-cpa-cleanup.log` |
| 停止 | `pkill -f grok_register` |
| 手工清理死号 | `source .venv/bin/activate && python cpa_cleanup.py --yes` |
| 查看 CPA 库存 | `curl -s http://127.0.0.1:8317/v0/management/auth-files -H 'Authorization: Bearer <key>'` |
| 同步上游 | `git fetch upstream && git rebase upstream/main && git push origin main` |

## 关键配置

`config.json` 不被 Git 跟踪，每台机器独立维护。关注三项：

- `cpa_auto_add` — 总开关
- `cpa_auth_dir` — 本地 auth 目录（CPA 热加载）
- `cpa_remote_url` — 远程 CPA 管理 API（如 `http://127.0.0.1:8317`）

## 注意事项

- `CONSENT_NEXT_ACTION` 会随 xAI 前端部署过期，症状 `[CPA] consent HTTP 404`，见 README 排查方法
- 注册 ≠ 推理可用，脚本内置 `grok-4.5` 测活，只有 `live` 才入库
