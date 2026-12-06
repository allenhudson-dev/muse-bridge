# Muse Bridge

> **中文简介：** 让 Linux 上的 AI 助手通过 Tailscale 安全操作 Windows 电脑 —— 文件操作、执行 Python、启动程序、GUI 自动化，全部走 token 验证，只碰一个白名单文件夹。

A secure relay that lets an AI agent (or your own scripts) on Linux operate a
Windows PC over Tailscale: file operations, Python execution, app launching,
and optional GUI automation — all behind a token, confined to one whitelisted
folder on the Windows machine.

No shell. No arbitrary commands. No public exposure.

一座安全的“桥”，让 Linux 上的 AI 助手（或你自己的脚本）通过 Tailscale
操作一台 Windows 电脑：文件操作、执行 Python、启动程序，还可以做 GUI
自动化 —— 全部走 token（口令）验证，只能碰 Windows 电脑上的一个白名单
文件夹。

没有 shell，没有任意命令，不对外暴露。

## Architecture 架构

```
Linux client (send.py)
      │  token auth, JSON jobs
      ▼
Tailscale (private network, no port forwarding)
      │
      ▼
Windows PC — relay_server.py  (127.0.0.1:8765 by default)
      │  job queue in jobs.json
      ▼
Windows PC — windows_agent.py (polls the relay every 2s)
      │
      ▼
Whitelisted folder only (default: <bridge folder>\shared_work)
```

- **Relay** (`server/relay_server.py`): an HTTP job queue. Receives jobs,
  hands them to the agent, stores results. Persists jobs in `jobs.json`
  (survives restarts). No database.
- **Agent** (`server/windows_agent.py`): polls the relay, executes jobs,
  posts results back. It only *outbound*-polls; it never opens a port.
- **Client** (`client/send.py`): submits jobs and polls for results.
  Token only ever comes from the `BRIDGE_TK` environment variable.

- **中转服务 Relay**（`server/relay_server.py`）：一个 HTTP 任务队列。接收
  任务、交给执行端、保存结果。任务持久化在 `jobs.json` 里（重启不丢），
  不用数据库。
- **执行端 Agent**（`server/windows_agent.py`）：轮询中转服务、执行任务、
  把结果回传。它只会主动向外轮询，自己不打开任何端口。
- **发送端 Client**（`client/send.py`）：提交任务、轮询取结果。token 只
  从环境变量 `BRIDGE_TK` 读取。

## Security model 安全模型

Read this before running the bridge — it can execute code on your Windows PC.

运行这座桥之前请先读完这一节 —— 它能在你的 Windows 电脑上执行代码。

- **Token auth everywhere.** Every job, poll and result needs the token.
  The token is generated automatically on first run (see Quick start) and
  stored in `bridge_config.json`. The relay stores only its **sha256 hash**
  for verification; the agent needs the plaintext token to poll.
- **5 wrong tokens = 10-minute lockout** (HTTP 429), logged to `security.log`.
- **Whitelisted folder only.** Every file path is checked against
  `allowed_folders`; `..` traversal is blocked after `normpath`.
- **Blocked extensions.** `.exe` / `.dll` / `.bat` / `.ps1` / `.vbs` / `.js`
  / `.msi` / `.scr` / `.com` / `.pif` / `.sys` / `.cmd` can never be written
  or renamed into existence through the bridge.
- **Script hash pinning.** The first run of a `.py` script records its
  sha256; a modified script is refused until re-approved (use a new filename
  for edits). Suspicious content (encoded PowerShell, remote download+exec,
  registry autorun, `rundll32`, `mshta`…) is refused at write/run time;
  milder suspicious patterns are logged.
- **Create-only writes by default.** Overwriting needs explicit
  `--mode overwrite`, supports `--if-version <sha256>` conditional writes,
  and backs the old file up into `.trash/` first. Writes are atomic
  (temp file + replace).
- **Delete is soft-delete.** `delete_file` only moves files into `.trash/`
  (30-day retention by default); `purge_trash` is the only true delete.
- **Bridge self-protection.** Bridge files (`relay_server.py`,
  `windows_agent.py`, `security.py`, `bridge_config.json`, the `.bat` files,
  `jobs.json`, …) cannot be deleted, moved or overwritten through the bridge.
- **App allowlist.** `run_app` only starts programs listed in
  `allowed_apps`, with `shell=False`, no `-` switches, no shell metacharacters,
  and no shell programs (`cmd.exe`, `powershell.exe`, …) ever. Arguments must
  be http(s) URLs, pure numbers, or files inside the whitelist.
- **GUI is opt-in.** Screenshot/click/type/keys only work when an empty file
  `gui_enabled.txt` exists in the bridge folder; delete it to disable
  instantly. `type_text` refuses password/secret-like words. Clicks must land
  inside the last confirmed foreground window.
- **Audit trail.** Job submits/results go to `audit.jsonl` (tokens redacted);
  security events go to `security.log`.
- **Kill switch.** Create `STOP.txt` in the bridge folder and the agent stops
  immediately.

- **处处都要 token 验证。** 每个任务、每次轮询、每次回传结果都要 token。
  token 在首次运行时自动生成（见“快速上手”），存进 `bridge_config.json`。
  中转服务只存它的 **sha256 哈希**用于校验；执行端轮询时需要明文 token。
- **输错 5 次 token 就锁定 10 分钟**（HTTP 429），记入 `security.log`。
- **只碰白名单文件夹。** 每个文件路径都会对照 `allowed_folders` 检查；
  `..` 越界经过 `normpath` 后会被拦截。
- **禁写扩展名。** `.exe` / `.dll` / `.bat` / `.ps1` / `.vbs` / `.js` /
  `.msi` / `.scr` / `.com` / `.pif` / `.sys` / `.cmd` 这些文件永远无法
  通过桥写入或改名得到。
- **脚本哈希锁定。** 一个 `.py` 脚本第一次运行时会记录它的 sha256；改过
  内容的脚本会被拒绝，直到重新确认（改脚本请用新文件名）。可疑内容
  （编码过的 PowerShell、远程下载后执行、注册表自启动、`rundll32`、
  `mshta`……）在写入/运行时直接拒绝；较轻的可疑模式只记日志。
- **默认只允许新建、不允许覆盖。** 覆盖要显式加 `--mode overwrite`，
  支持 `--if-version <sha256>` 条件写入，覆盖前先把旧文件备份到
  `.trash/`。写入是原子的（临时文件 + 替换）。
- **删除只是软删除。** `delete_file` 只把文件移到 `.trash/`（默认保留
  30 天）；只有 `purge_trash` 才是真正的删除。
- **桥的自我保护。** 桥自身的文件（`relay_server.py`、`windows_agent.py`、
  `security.py`、`bridge_config.json`、`.bat` 文件、`jobs.json`……）无法
  通过桥删除、移动或覆盖。
- **程序白名单。** `run_app` 只能启动 `allowed_apps` 里列出的程序，
  用 `shell=False`，不带 `-` 开关、没有 shell 特殊字符，永远不启动
  shell 程序（`cmd.exe`、`powershell.exe`……）。参数只能是 http(s) 链接、
  纯数字，或白名单内的文件。
- **GUI 功能默认关闭。** 截屏/点击/打字/按键只有在桥文件夹里存在一个空
  文件 `gui_enabled.txt` 时才可用；删掉它就立刻关闭。`type_text` 会拒
  绝密码/密钥类词语。点击必须落在最近确认过的前台窗口内。
- **审计记录。** 任务的提交和结果记入 `audit.jsonl`（token 已脱敏）；
  安全事件记入 `security.log`。
- **紧急停止。** 在桥文件夹里新建 `STOP.txt`，执行端会立刻停下来。

### ⚠️ Warnings 警告

- **NEVER expose port 8765 to the public internet.** No router port
  forwarding, no frp/ngrok/cloudflare tunnel to it. Only ever reach it over
  Tailscale (or your own LAN). The token + lockout is a last line of defense,
  not a substitute for keeping the port private.
- **Use a strong token.** First run generates one automatically; never reuse
  someone else's token and never post it in a public chat or repo.
- **The bridge can run code on your PC.** Only give the token and the client
  to people you trust.
- This is a defense-in-depth layer, **not a replacement for Windows Defender
  or any antivirus**. First runs of scripts are also passed to Defender when
  available.
- GUI automation needs an optional `screen.py` in the server folder
  (providing `screenshot`, `click`, `double_click`, `type_text`, `press_key`,
  `get_foreground_window`, `get_screen_size`, `log_preview`); it is not
  included in this repo, and GUI jobs fail gracefully without it.

- **绝对不要把 8765 端口暴露到公网。** 不要做路由器端口映射，不要用
  frp/ngrok/cloudflare 隧道把它挂到公网。只通过 Tailscale（或你自己的
  局域网）访问。token 加锁定只是最后一道防线，不能代替“端口本身不
  对外”。
- **用强 token。** 首次运行会自动生成一个；不要沿用别人的 token，也
  不要把它发到公开聊天或仓库里。
- **这座桥能在你的电脑上执行代码。** 只把 token 和客户端交给信任的人。
- 这是一层纵深防御，**不能代替 Windows Defender 或任何杀毒软件**。
  脚本首次运行也会送给 Defender 检查（如果可用）。
- GUI 自动化需要服务端文件夹里有一个可选的 `screen.py`（提供
  `screenshot`、`click`、`double_click`、`type_text`、`press_key`、
  `get_foreground_window`、`get_screen_size`、`log_preview`）；本仓库
  不包含它，没有它时 GUI 任务会优雅地失败，不会崩。

## Quick start 快速上手

### Windows PC (server side) Windows 电脑（服务端）

Requirements: Python 3.10+ (tick **Add to PATH** when installing), Tailscale
installed and logged in. For GUI/CAD features also `pip install pywin32 Pillow`.

前置条件：Python 3.10+（安装时勾选 **Add to PATH**），装好 Tailscale 并
登录。GUI/CAD 功能还需要 `pip install pywin32 Pillow`。

1. Copy this repo's `server/` folder to the Windows PC, e.g. `D:\muse-bridge`.
2. Optional: copy `examples/bridge_config.example.json` to
   `server\bridge_config.json` and edit `allowed_folders` / `allowed_apps`.
   If you skip this, a default config is generated on first run.
3. Double-click `server\start_bridge.bat`. Two minimized windows open
   (relay + agent — don't close them).
   - **First run:** a strong token is generated into `bridge_config.json`
     and printed once in the relay window. Copy it — the client needs it.
4. Verify: `curl http://127.0.0.1:8765/health` should return `{"ok": true, ...}`.
5. Stop with `server\stop_bridge.bat`.

1. 把本仓库的 `server/` 文件夹复制到 Windows 电脑上，例如 `D:\muse-bridge`。
2. （可选）把 `examples/bridge_config.example.json` 复制为
   `server\bridge_config.json`，按需改 `allowed_folders` / `allowed_apps`。
   不写也没关系，首次启动会自动生成一份默认配置。
3. 双击 `server\start_bridge.bat`，会打开两个最小化窗口（中转服务 +
   执行端，**不要关**）。
   - **首次运行：** 会自动生成一个强 token，写进 `bridge_config.json`，
     并在中转窗口里打印一次。复制它，发送端要用。
4. 验证：`curl http://127.0.0.1:8765/health` 返回 `{"ok": true, ...}` 就是通了。
5. 停止：双击 `server\stop_bridge.bat`。

### Linux side (client) Linux 一侧（客户端）

Requirements: Python 3 (standard library only).

前置条件：Python 3（只用标准库）。

```bash
export BRIDGE_TK='<token from bridge_config.json>'
export BRIDGE_URL='http://<Windows-PC-Tailscale-IP>:8765'   # e.g. http://100.x.x.x:8765
export BRIDGE_WORK_DIR='D:\muse-bridge\shared_work'          # must match the server config

python3 client/send.py health
python3 client/send.py list
python3 client/send.py write hello.py hello.py
python3 client/send.py run hello.py
```

`client/bridge.sh` is a wrapper that keeps the bridge host out of any HTTP
proxy (`BRIDGE_PROXY` env var for tunnel proxies).

`client/bridge.sh` 是一个包装脚本，让桥的主机地址不走任何 HTTP 代理
（隧道代理用 `BRIDGE_PROXY` 环境变量）。

### Remote access (the relay binds loopback by default) 远程访问（中转默认只绑本机）

The relay listens on `127.0.0.1:8765` only, so a remote client cannot reach it
directly. Pick one:

- **Recommended — Tailscale Serve** (relay stays off the LAN entirely).
  On the Windows PC:
  ```
  tailscale serve --bg tcp:8765 tcp://127.0.0.1:8765
  ```
  Then the client uses the PC's Tailscale IP as `BRIDGE_URL`.
- **Alternative — bind the Tailscale IP:** set `BRIDGE_HOST=<your Tailscale IP>`
  (or `0.0.0.0`) before starting the relay. Note `0.0.0.0` also exposes the
  relay to your LAN — only on trusted networks, with a strong token.

中转只监听 `127.0.0.1:8765`，远程的发送端直连是连不上的。二选一：

- **推荐：Tailscale Serve**（中转本身不暴露到局域网）。在 Windows 电脑上：
  ```
  tailscale serve --bg tcp:8765 tcp://127.0.0.1:8765
  ```
  之后发送端用这台电脑的 Tailscale IP 作为 `BRIDGE_URL`。
- **备选：改绑定地址：** 启动前设置 `BRIDGE_HOST=<你的 Tailscale IP>`
  （或 `0.0.0.0`）。注意：`0.0.0.0` 会同时暴露到局域网，只在受信任的
  网络里这么做，且务必使用强 token。

> **Migrating from the older 0.0.0.0 default:** if you used to reach the relay
> directly at the PC's Tailscale IP, set `BRIDGE_HOST` or use Tailscale Serve
> as above — the new default binds loopback only.

> **从旧版 0.0.0.0 默认迁移过来：** 如果你以前是直接用电脑的 Tailscale IP
> 访问中转服务的，请按上面设置 `BRIDGE_HOST` 或用 Tailscale Serve —— 新版
> 默认只绑本机回环地址。

## Commands 命令

| Client command 客户端命令 | What it does 作用 |
|---|---|
| `send.py health` | Relay health check / 中转服务健康检查 |
| `send.py list` | List the whitelisted folder / 列出白名单文件夹 |
| `send.py write <local> <remote> [--mode overwrite] [--if-version SHA256]` | Upload a text file / 上传文本文件 |
| `send.py read64 <remote> <local_out>` | Download a file (binary-safe, base64) / 下载文件（二进制也行，base64） |
| `send.py stat <remote>` | File status + sha256 version / 文件状态和 sha256 版本 |
| `send.py search <keyword> [limit]` | Search by filename in the whitelist / 按文件名搜索白名单文件夹 |
| `send.py run <remote.py> [timeout_s]` | Run a Python script on the PC / 在电脑上跑一个 Python 脚本 |
| `send.py run_app <app> [args...] [--wait] [--timeout N]` | Launch a whitelisted program / 启动白名单里的程序 |
| `send.py delete <remote>` | Soft-delete into `.trash/` / 软删除进 `.trash/` |
| `send.py move <src> <dst>` / `copy <src> <dst>` | Move / copy inside the whitelist / 在白名单内移动 / 复制 |
| `send.py purge_trash [older_than_days]` | Permanently delete trashed files / 永久删除回收站里的文件 |
| `send.py wait <job_id> [limit_s]` | Wait for a submitted job's result / 等待已提交任务的结果 |

Relay API (all JSON, all token-authenticated except `/health`):

- `GET /health` — `{"ok": true, "service": "muse-bridge-relay", ...}`
- `POST /job` — `{"token", "type", "params"}` → `{"ok": true, "id"}`
- `GET /job?token=...` — agent polling, returns the next pending job
- `POST /result` — agent posts a job result
- `GET /result/<id>?token=...` — query a job's status/result

中转 API（全是 JSON，除了 `/health` 都要 token 验证）：

- `GET /health` — `{"ok": true, "service": "muse-bridge-relay", ...}`
- `POST /job` — `{"token", "type", "params"}` → `{"ok": true, "id"}`
- `GET /job?token=...` — 执行端轮询，返回下一个待处理任务
- `POST /result` — 执行端回传任务结果
- `GET /result/<id>?token=...` — 查询某个任务的状态/结果

Job types 任务类型：`list_dir`, `read_file`, `read_file_base64`, `write_file`,
`stat_file`, `search_files`, `run_python`, `run_zwcad_script`,
`run_sw_script`, `run_app`, `delete_file`, `move_file`, `copy_file`,
`purge_trash`, `screenshot`, `click`, `double_click`, `type_text`,
`press_key`, `get_window`.

## Configuration (`bridge_config.json`) 配置

Created automatically on first run; copy `examples/bridge_config.example.json`
to customize:

首次运行自动生成；复制 `examples/bridge_config.example.json` 再按需修改：

| Key 配置项 | Meaning 含义 |
|---|---|
| `allowed_folders` | Whitelist of folders the bridge may touch / 桥可以碰的文件夹白名单 |
| `relay_url` | Where the agent polls (default `http://127.0.0.1:8765`) / 执行端轮询的地址（默认 `http://127.0.0.1:8765`） |
| `poll_interval_seconds` | Agent poll interval (default 2) / 执行端轮询间隔（默认 2 秒） |
| `token` | Plaintext token (`"AUTO_GENERATE"` = generate on first run). The agent needs this; the relay verifies against `token_sha256` when present / 明文 token（`"AUTO_GENERATE"` = 首次运行自动生成）。执行端需要它；中转服务在有 `token_sha256` 时按哈希校验 |
| `token_sha256` | sha256 of the token (filled in automatically) / token 的 sha256（自动填写） |
| `allowed_apps` | `{name: exe-path}` programs `run_app` may start / `run_app` 可以启动的程序 `{名字: exe 路径}` |
| `trash_retention_days` | `.trash/` retention (default 30) / `.trash/` 保留天数（默认 30） |

Environment overrides for the relay: `BRIDGE_HOST`, `BRIDGE_PORT`
(default 8765), `BRIDGE_TOKEN` / `BRIDGE_TOKEN_SHA256`.
Environment for the client: `BRIDGE_URL`, `BRIDGE_TK`, `BRIDGE_WORK_DIR`,
`BRIDGE_PROXY`.

中转的环境变量覆盖：`BRIDGE_HOST`、`BRIDGE_PORT`（默认 8765）、
`BRIDGE_TOKEN` / `BRIDGE_TOKEN_SHA256`。
客户端的环境变量：`BRIDGE_URL`、`BRIDGE_TK`、`BRIDGE_WORK_DIR`、
`BRIDGE_PROXY`。

## File layout 文件结构

```
server/
  relay_server.py    # HTTP job queue (Windows) / HTTP 任务队列（Windows）
  windows_agent.py   # job executor (Windows) / 任务执行端（Windows）
  security.py        # shared security: token, lockout, scans, hash pinning / 共用安全模块：token、锁定、扫描、哈希锁定
  start_bridge.bat   # start relay + agent (two minimized windows) / 启动中转 + 执行端（两个最小化窗口）
  stop_bridge.bat    # stop both, clear leftover :8765 listeners / 停止两者，清掉占用 8765 的残留进程
client/
  send.py            # CLI client (Linux/macOS/Windows, stdlib only) / 命令行客户端（Linux/macOS/Windows，只用标准库）
  bridge.sh          # proxy-aware wrapper for send.py / send.py 的代理感知包装脚本
examples/
  bridge_config.example.json
docs/
  usage.md           # detailed usage guide / 详细使用说明
  history-and-lessons.md
tests/
  test_v23.py        # unit tests (token hash, audit redaction, conditional write, stat/search) / 单元测试（token 哈希、审计脱敏、条件写入、stat/search）
```

Run tests with `python -m unittest discover -s tests -v` (needs the `server/`
folder on the path — the test adds it itself).

跑测试：`python -m unittest discover -s tests -v`（需要 `server/` 文件夹在
路径上 —— 测试自己会加）。

## Limitations 局限

- The server side is Windows-only (relies on Windows paths, Defender, and
  optional `pywin32` for CAD/GUI).
- Payloads are capped at 1 MB per job and 5 MB per file read/copy.
- `write_file` is text mode (UTF-8); for byte-exact deployment, transfer
  base64 and decode on the PC, then compare hashes.
- The relay stores jobs in a single `jobs.json` file — fine for one operator,
  not a multi-user service.

- 服务端只能跑在 Windows 上（依赖 Windows 路径、Defender，以及可选的
  `pywin32` 来做 CAD/GUI）。
- 单个任务载荷上限 1 MB，单次读文件/复制上限 5 MB。
- `write_file` 是文本模式（UTF-8）；要字节级精确部署时，先用 base64
  传过去、在电脑上解码，再比对哈希。
- 中转把任务存在单个 `jobs.json` 文件里 —— 一个人用没问题，不是给
  多用户服务准备的。

## License 许可证

MIT — see [LICENSE](LICENSE).

MIT —— 详见 [LICENSE](LICENSE)。
