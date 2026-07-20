<div align="center">

[![Grok Register — 注册即入库 CLIProxyAPI](assets/banner.png)](https://github.com/Git-creat7/grokRegister-cpa)

批量注册 Grok 账号，注册成功后自动把 OAuth 凭证写入 [CLIProxyAPI (CPA)](https://github.com/router-for-me/CLIProxyAPI)：支持本地 auth 目录热加载，也支持 Management API 远程上传。

<p>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/Python-3.9%2B-3776AB.svg" alt="Python 3.9+">
  <img src="https://img.shields.io/badge/Interface-GUI%20%2B%20CLI-success.svg" alt="GUI + CLI">
  <img src="https://img.shields.io/badge/Output-CLIProxyAPI-orange.svg" alt="CLIProxyAPI">
</p>

</div>

---

> 仅用于自动化流程研究、测试环境验证和个人学习。请遵守目标网站服务条款、当地法律法规与第三方服务限制。

## 核心流程

```text
打开注册页 → 创建临时邮箱 → 收验证码 → 填资料 / 过人机验证
   → 拿到 SSO cookie → auth-code + PKCE 换 grok-build OAuth token
   → grok-4.5 最小请求测活 → 仅有效凭据写入本地/远程 CPA
   → CPA 热加载，立即可用
```

## 功能

- 注册成功后自动入库 CPA（本地目录 / 远程 Management API，可同时开）
- `run.sh` 同时启动独立 CPA 死号清理进程；仅清理 401/402/403，始终保留 429
- GUI + CLI 两种运行方式（CLI 仍会打开浏览器完成注册页）
- Chromium/Chrome 自动处理 Turnstile
- DuckMail / YYDS / Cloudflare / FreeMail 临时邮箱
- 注册后可选开启 NSFW
- 页面卡住重试、验证码失败换邮箱、浏览器重启与内存清理
- CLI：一次 `Ctrl+C` 安全停止，清理阶段不刷 traceback；再按一次强制中断

## 环境要求

- Python 3.9+
- Google Chrome 或 Chromium
- 可用的 [CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI)，建议 `v7.2.67+`（旧版可能缺少 `grok-4.5` / Build 路由）
- 能访问注册页、临时邮箱 API、`accounts.x.ai`、`auth.x.ai` 的网络（auth-code OAuth 需要）

## 安装

```bash
git clone https://github.com/Git-creat7/grokRegister-cpa.git
cd grokRegister-cpa
pip install -r requirements.txt
cp config.example.json config.json
```

编辑 `config.json` 后运行。

## 配置

| 配置项 | 说明 |
| --- | --- |
| `cpa_auto_add` | 是否开启 CPA 自动入库 |
| `cpa_probe_before_add` | 入库前发最小 `grok-4.5` 请求测活；默认 `true` |
| `cpa_probe_attempts` | 测活重试次数；默认 `3`，避免上游偶发策略误判 |
| `cpa_require_live` | `true` 时只有实测推理 2xx、响应含模型正文且成功写入 CPA 才计入目标数量 |
| `cpa_circuit_breaker_threshold` | 可选批量熔断阈值；默认 `0`（关闭），保持串行注册持续运行；大于 `0` 时连续达到阈值才停止本轮 |
| `cpa_circuit_breaker_cooldown_minutes` | 启用熔断后，定时启动器跳过新任务的分钟数；默认 `60` |
| `cpa_auth_dir` | 本地 CPA auth 目录；写入 `xai-<email>.json`，可留空 |
| `cpa_remote_url` | 远程 CPA 地址，如 `http://你的CPA地址:8317` |
| `cpa_management_key` | 远程 CPA 管理密钥（`remote-management.secret-key` 明文） |
| `email_provider` | `duckmail` / `yyds` / `cloudflare` / `freemail` |
| `duckmail_domain` | 可选；指定 DuckMail 返回的可用域名 |
| `yyds_api_key` | YYDS API Key；也可在独立 CLI 中用 `YYDS_API_KEY` 环境变量 |
| `yyds_jwt` | 可选；YYDS JWT，优先于 API Key |
| `yyds_domain` | 可选；逗号分隔的 YYDS 候选域名，注册被拒时按顺序轮换 |
| `register_count` | 目标注册数量 |
| `proxy` | 代理；auth-code OAuth 换 token 也走此代理 |
| `enable_nsfw` | 注册后是否尝试开启 NSFW |
| `cloudflare_api_base` | Cloudflare 临时邮箱 API 根地址 |
| `cloudflare_api_key` | 默认匿名模式留空；admin 模式填 `ADMIN_PASSWORD` |
| `cloudflare_auth_mode` | `none` / `bearer` / `x-api-key` / `x-admin-auth` / `query-key` |
| `cloudflare_custom_auth` | Worker 全局密码（`PASSWORDS`），注入 `x-custom-auth` |
| `cloudflare_path_*` | domains / accounts / token / messages 路径 |
| `defaultDomains` | Cloudflare 默认收信域名 |

### 邮箱域名与推理准入

邮箱能收到验证码、注册成功、`/v1/models` 能列出模型，都不能证明账号可调用 Build 推理。程序以真实 `grok-4.5` 请求为最终判据。

xAI 可能在注册阶段直接返回 `Email provider not permitted`（实测 `@duck.com` 为 `disposable-email`），也可能允许注册但在推理阶段返回 `403 permission-denied`。配置多个 `yyds_domain` 只能用于轮换验证，不能绕过上游账号准入。

### YYDS 独立模块与 CLI

`yyds_mail.py` 不依赖 Grok 注册流程，可在其他项目中直接导入，也可单独运行。在本仓库中会自动读取被 Git 忽略的 `config.json`；`YYDS_API_KEY`、`YYDS_JWT`、`YYDS_PROXY` 环境变量可覆盖本地配置。

```bash
# 本仓库已有 config.json 时可直接运行
python yyds_mail.py domains
python yyds_mail.py create --domain example.com

# create 输出中的 token 是邮箱凭据；建议通过环境变量传给后续命令
export YYDS_MAILBOX_TOKEN='create 返回的 token'
python yyds_mail.py messages --address box@example.com
python yyds_mail.py wait-code --address box@example.com --timeout 180
# 特殊验证码格式：返回正则的第一个捕获组
python yyds_mail.py wait-code --address box@example.com --pattern 'OTP[: ]+([0-9]{8})'

# 在其他目录或机器上也可显式提供
export YYDS_API_KEY='你的 API Key'
export YYDS_PROXY='http://127.0.0.1:7890' # 可选
```

Python 调用：

```python
from yyds_mail import YydsClient

with YydsClient(api_key="...", proxy="http://127.0.0.1:7890") as client:
    domain = client.pick_domain()
    mailbox = client.create_mailbox(domain=domain)
    code = client.wait_for_code(
        mailbox.address,
        mailbox_token=mailbox.token,
        timeout=180,
    )
```

核心接口包括 `list_domains()`、`pick_domain()`、`create_mailbox()`、`list_messages()`、`get_message()`、`wait_for_message()` 和 `wait_for_code()`。目标网站若使用特殊验证码格式，可向 `wait_for_code(extractor=...)` 注入自定义提取器。

### Cloudflare 邮箱（默认匿名）

```json
{
  "email_provider": "cloudflare",
  "cloudflare_api_base": "https://你的-worker-api-域名",
  "cloudflare_api_key": "",
  "cloudflare_auth_mode": "none",
  "cloudflare_path_domains": "/api/domains",
  "cloudflare_path_accounts": "/api/new_address",
  "cloudflare_path_token": "/api/token",
  "cloudflare_path_messages": "/api/mails",
  "defaultDomains": "你的收信域名.com"
}
```

匿名创建失败（例如 Turnstile）时可改 admin 创建：

```json
{
  "cloudflare_api_key": "你的 ADMIN_PASSWORD",
  "cloudflare_auth_mode": "x-admin-auth",
  "cloudflare_path_accounts": "/admin/new_address"
}
```

调试创建接口：

```bash
python cf_mail_debug.py \
  --api-base "https://你的-worker-api-域名" \
  --auth-mode x-admin-auth \
  --api-key "你的 ADMIN_PASSWORD" \
  --create-path /admin/new_address \
  --domain "你的收信域名.com"
```

Worker 若配置了全局 `PASSWORDS`，再加：

```json
{ "cloudflare_custom_auth": "你的全局访问密码" }
```

## CPA 自动入库

SSO 不是 CPA 凭据。程序会：

1. 用 SSO 走 Authorization Code + PKCE，并在 authorize / consent 带 `referrer=grok-build`
2. 校验 `access_token` JWT 含 `referrer: grok-build`；缺失则拒绝入库
3. 对 `cli-chat-proxy.grok.com/v1/responses` 发最小 `grok-4.5` 请求，要求 HTTP 2xx 且响应包含模型正文，默认最多重试 3 次
4. `permission-denied` / `NotPurchased` / 空 2xx 响应账号跳过；`429` 仅在 `cpa_require_live=false` 时允许入库
5. 组装 `type=xai` 扁平 auth，并显式设置 `using_api=false`
6. 本地：`cpa_auth_dir` → `xai-<email>.json`（CPA 热加载）
7. 远程：`POST {cpa_remote_url}/v0/management/auth-files?name=...`（需管理密钥）
8. `cpa_require_live=true` 时，测活或写入失败会保留账号文件并继续尝试下一账号
9. 默认不启用跨账号熔断，测活失败后继续串行尝试下一账号；仅当 `cpa_circuit_breaker_threshold > 0` 时才会停止本轮并进入冷却

### 本地目录

```json
{
  "cpa_auto_add": true,
  "cpa_probe_before_add": true,
  "cpa_probe_attempts": 3,
  "cpa_require_live": true,
  "cpa_circuit_breaker_threshold": 0,
  "cpa_circuit_breaker_cooldown_minutes": 60,
  "cpa_auth_dir": "你的CPA auth目录"
}
```

`cpa_auth_dir` 填 CPA 实际监听的 auth 目录路径即可。

### CPA 代理一致性

注册、OAuth、直连测活和 CPA 上游请求应使用同一可用出口。CPA 在 Docker 内运行时，宿主机代理不能写成容器自身的 `127.0.0.1`：

```yaml
# CLIProxyAPI/config.yaml
proxy-url: "http://host.docker.internal:17998"
```

宿主机直接运行 CPA 时才使用 `http://127.0.0.1:17998`。代理不可达可能被上游表现为 `NotPurchased` 等误导性错误，因此必须用同一 token 先直连、再经 CPA 对照。

### 远程 Management API

```json
{
  "cpa_auto_add": true,
  "cpa_auth_dir": "",
  "cpa_remote_url": "http://你的CPA地址:8317",
  "cpa_management_key": "你的管理密钥明文"
}
```

要求 CPA：`remote-management.allow-remote` 按访问方式配置；密钥为配置里的明文（启动后配置文件可能被写成 bcrypt，上传仍用明文）。

本地与远程可同时开启。日志前缀：`[CPA]`。

### 独立转换

已有 SSO 时可脱离注册流程：

```bash
# 写本地目录
python sso_to_auth_json.py --sso sso_list.txt --cpa-auth-dir /path/to/auths

# 上传远程 CPA
python sso_to_auth_json.py --sso sso_list.txt \
  --cpa-remote-url http://你的CPA地址:8317 \
  --cpa-management-key '你的管理密钥'

# 单个 cookie + 代理
python sso_to_auth_json.py --sso-cookie 'eyJ...' \
  --cpa-auth-dir ./auths \
  --proxy http://127.0.0.1:7890
```

`sso_list.txt`：一行一个 SSO，或 `邮箱----密码----sso`。指定 CPA 目标时默认先真实测活，失败不会写入任何输出；可用 `--cpa-probe-attempts N` 调整重试。仅排障时才使用 `--skip-cpa-probe`。

## 运行

### CLI

```bash
python grok_register_ttk.py cli
```

提示后输入 `start`。  
`Ctrl+C` 一次：当前账号收尾后停止；清理浏览器时不会因二次中断刷 traceback。再按一次强制退出。

### GUI

```bash
python grok_register_ttk.py
```

可在界面里改 CPA 开关、auth 目录、远程地址与管理密钥。

## 输出文件

| 文件 | 内容 |
| --- | --- |
| `accounts_*.txt` | 邮箱、密码、SSO |
| `mail_credentials.txt` | 临时邮箱凭证 |

均含敏感信息，已在 `.gitignore` 中忽略。`config.json` 也不提交，请用 `config.example.json` 复制。

## 存活率

grok-build 推理准入与注册是分开的：注册成功（拿到 SSO）不代表能调 `/v1/responses`。实测同一域名下不同账号的存活率约 30-50%，xAI 在推理阶段随机返回 `403 permission-denied`。脚本的测活+`cpa_require_live` 机制会自动拦截死号不入 CPA。

## 摄入 / 死号趋势（可选）

默认关闭。在本机 `config.json`（gitignore，不进仓库）开启：

```json
{
  "metrics_enabled": true,
  "metrics_dir": ""
}
```

开启后，注册批结束与 `cpa_cleanup` 结束会向 `data/metrics/events.jsonl`（无邮箱/token）追加事件：

```bash
python metrics_report.py --hours 24
python metrics_report.py --hours 168 --json
```

输出含 `cpa_live_in`、`dead_out`、`net`、每小时速率、`gate_yield` 和 `stock_live` 变化。`metrics_dir` 可改目录。新写入的 CPA auth 带 `added_at`，cleanup 可估算死号存活时长。

## CONSENT_NEXT_ACTION 维护

`sso_to_auth_json.py:44` 的 `CONSENT_NEXT_ACTION` 是 xAI Next.js 前端的 Server Action ID。xAI 每次部署前端都会改变此值，导致 SSO→Token 时返回 `HTTP 404: Server action not found`。更新方法见[常见问题](#常见问题)。

## 稳定性

- 每账号结束后重启浏览器
- 每成功 5 个账号做一次内存清理
- 邮箱提交后确认页面前进，避免空等验证码
- 未收到验证码时换邮箱重试
- 最终页卡住时重试当前账号
- 域名被拒或被限时自动轮换 `yyds_domain` 列表

## 常见问题

**CPA 没出现新账号**  
检查 `cpa_auto_add`、`cpa_auth_dir` 或 `cpa_remote_url` + `cpa_management_key`；看 `[CPA]` 日志。若显示 `permission_denied`，说明账号未通过真实推理测活，程序会主动跳过，避免污染 CPA 凭据池。

**远程上传失败**  
确认 CPA 管理 API 已启用、密钥明文正确；远程访问需 `allow-remote: true`。可用：

```bash
curl -H "Authorization: Bearer <管理密钥>" \
  http://你的CPA地址:8317/v0/management/auth-files
```

**CLI 为什么还开浏览器**  
CLI 只是不启动 Tk；注册页、Turnstile、SSO 仍依赖真实浏览器。

**NSFW 失败**
常见为 Cloudflare 拦截。账号仍会保存并入库 CPA。

**如何验证 CPA 入库后确实可用**
```bash
# 用 CPA 全局 API key 调 grok-4.5 推理
curl -s http://127.0.0.1:8317/v1/chat/completions \
  -H "Authorization: Bearer <CPA_API_KEY>" \
  -H "Content-Type: application/json" \
  -d '{"model":"grok-4.5","messages":[{"role":"user","content":"ping"}],"max_tokens":5}'
# 应返回 model=grok-4.5-build-free 且有正常输出
```
也可在 CPA 管理面板查看已入库文件：
```bash
curl -s http://127.0.0.1:8317/v0/management/auth-files \
  -H "Authorization: Bearer <管理密钥>"
```

**CPA 返回 `NotPurchased` / 调模型超时**
先用同一 token 和同一代理直连 `cli-chat-proxy.grok.com/v1/responses`。若直连 2xx、CPA 失败，检查 CPA `proxy-url`；Docker 中宿主机代理应使用 `host.docker.internal`，并在改动后重启 CPA 以清掉旧凭据与连接状态。

**[CPA] consent HTTP 404: Server action not found**
`sso_to_auth_json.py` 中的 `CONSENT_NEXT_ACTION` 是 xAI 前端的 Next.js Server Action ID，xAI 每次部署前端都会变。出现此错误时需更新该常量。获取当前值：
```bash
# 用有效 SSO 拉 consent 页面，从 JS 中提取
cd grokRegister-cpa && source .venv/bin/activate
python3 -c "
from curl_cffi import requests
import sso_to_auth_json as app, re

sso = '你的有效SSO'
session = requests.Session()
session.proxies = {'http': 'http://127.0.0.1:17998', 'https': 'http://127.0.0.1:17998'}
for cn in ('sso', 'sso-rw'):
    session.cookies.set(cn, sso, domain='.x.ai', path='/')
resp = session.get('https://accounts.x.ai/oauth2/consent?response_type=code&client_id=b1a00492-073a-47ea-816f-4c329264a828&redirect_uri=http%3A%2F%2F127.0.0.1%3A56121%2Fcallback&scope=openid%20profile%20email%20offline_access%20grok-cli%3Aaccess%20api%3Aaccess%20conversations%3Aread%20conversations%3Awrite&code_challenge=test&code_challenge_method=S256&state=test&nonce=test&referrer=grok-build',
    headers={'User-Agent': 'Mozilla/5.0'}, impersonate='chrome', timeout=30)
scripts = re.findall(r'src=\"([^\"]+\\.js)\"', resp.text)
found = set()
for s in scripts:
    if not s.startswith('/'): continue
    try:
        js = requests.get(f'https://accounts.x.ai{s}', impersonate='chrome', timeout=15).text
        for h in re.findall(r'\"([a-f0-9]{40,})\"', js):
            found.add(h)
    except: pass
# 逐个测试 candidate 直到 consent 返回 success + code
for c in found:
    ...  # 测试 POST consent 时带 Next-Action: <candidate>
"
```
然后更新 `sso_to_auth_json.py:44` 的 `CONSENT_NEXT_ACTION` 值。

**邮箱域名被拒（disposable-email / Email provider not permitted）**
务必在 `config.json` 中配置 `yyds_domain` 填入多个候选域名，逗号分隔。实测部分 YYDS 共享域名已被 xAI 标记为临时邮箱而拒绝注册（如 `007.hzeg.eu.org`），且同一域名在多次使用后可能被 YYDS 限流（`This shared domain is currently restricted`）。脚本在域名被拒或受限时会自动按顺序轮换。

## CPA 死号清理

注册量上去后 CPA auth 目录会积累 `permission-denied` 死号。每次运行 `run.sh` 都会用独立子进程执行一次治理（独立锁与日志 `/tmp/grok-register-cpa-cleanup.log`），也可手工运行 `cpa_cleanup.py`：

```bash
python cpa_cleanup.py                            # 读 config.json 的 cpa_auth_dir，仅预览
python cpa_cleanup.py --disable                  # 可逆禁用确定失效的凭据（推荐）
python cpa_cleanup.py --yes                      # 移入系统废纸篓
python cpa_cleanup.py --cpa-auth-dir ./auths     # 显式指定目录（覆盖 config）
python cpa_cleanup.py --delete-statuses 401,403  # 仅处理 401/403
```

策略来自 [linux.do/t/topic/2575223](https://linux.do/t/topic/2575223)：
- `store: false` 避免留会话历史
- 对 `/v1/responses` 发最小请求
- HTTP 2xx 仍必须包含模型正文，空响应或 SSE error 不算存活
- HTTP 401/402/403 标记为确定失效；429 容量或滚动额度状态保留

## 目录结构

```text
.
├── grok_register_ttk.py      # 主程序（GUI / CLI + CPA 入库）
├── sso_to_auth_json.py       # SSO → grok-build OAuth → CPA（可独立运行）
├── cpa_cleanup.py            # CPA 死号批量检测与清理
├── metrics_store.py          # 无 PII 的 metrics JSONL 写入
├── metrics_report.py         # 摄入/死亡/净增报表
├── yyds_mail.py              # 通用 YYDS 临时邮箱模块与 CLI
├── cf_mail_debug.py          # Cloudflare 邮箱调试
├── config.example.json
├── requirements.txt
├── tests/
└── assets/banner.png
```

## License

[MIT](LICENSE)

## Acknowledgments

Thanks to [linux.do](https://linux.do) and [CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI).
