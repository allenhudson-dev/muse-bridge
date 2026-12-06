# muse-bridge 使用说明 / Usage Guide

In one sentence: this is a "bridge" running on a Windows PC. While the bridge is up, outside programs (like an AI assistant, or your own scripts) can send jobs into one designated folder on that PC: upload files, read files, run Python scripts, run CAD scripts, take screenshots. Everything is token-authenticated, and it can only touch one whitelisted folder — nothing else.

一句话：这是一座跑在 Windows 电脑上的「桥」。桥开着的时候，外面的程序（比如 AI 助手或你自己的脚本）可以往这台电脑的指定文件夹里发任务：传文件、读文件、跑 Python 脚本、跑 CAD 脚本、截屏。全部走 token（口令）验证，只能碰一个白名单文件夹，其他地方动不了。

## 一、它由三部分组成 / Three parts

1. **Relay `relay_server.py`** (runs on the Windows PC). Binds only `127.0.0.1:8765` by default; receives jobs, queues them, stores results.
2. **Agent `windows_agent.py`** (runs on the Windows PC). Asks the relay every 2 seconds "any new jobs?", executes them, and posts the results back. It can only operate inside the whitelisted folder (default: `shared_work` under the bridge folder).
3. **Client `send.py`** (runs wherever jobs are sent from — another computer or a server). Sends jobs to the relay, then polls for results.

Connection: the client and the Windows PC talk over a **Tailscale** private network (install Tailscale on both sides and log into the same account — no public IP, no port forwarding). Sending jobs from the same machine can also use `127.0.0.1:8765`.

1. **中转服务 relay_server.py**（跑在 Windows 电脑上）
   默认只绑 `127.0.0.1:8765`，负责收任务、排队、存结果。
2. **执行端 windows_agent.py**（跑在 Windows 电脑上）
   每 2 秒向中转服务问一次「有没有新任务」，有就执行，执行完把结果回传。它只能操作白名单文件夹（默认桥文件夹下的 `shared_work`）。
3. **发送端 send.py**（跑在发任务的那一侧，可以是另一台电脑/服务器）
   把任务发给中转服务，再轮询取回结果。

连接方式：发送端和 Windows 电脑之间走 **Tailscale** 私有网络（两边装 Tailscale、登同一个账号即可，不用公网 IP、不用做端口映射）。同一台机器上发任务也可以走 `127.0.0.1:8765`。

## 二、Windows 电脑这边：安装和启动 / Windows PC: install and start

Prerequisites: Python 3 (tick "Add to PATH" during install), Tailscale installed and logged in. GUI features and CAD scripts also need `pip install pywin32 Pillow`.

1. Copy the whole repo folder to the Windows PC, e.g. `D:\muse-bridge`; the `server/` subfolder holds the server files.
2. (Optional) Following `examples/bridge_config.example.json`, write your own `bridge_config.json` in the `server/` folder: the whitelisted folder and the programs to allow (`allowed_apps`). Skip this and a default config is generated on first run.
3. Double-click `server\start_bridge.bat`:
   - On first run a strong token is generated automatically, written into `bridge_config.json`, and printed once in the relay window (copy it — the client needs it);
   - Then the relay and the agent start (two minimized windows — **don't close them**).
4. Verify: `curl http://127.0.0.1:8765/health` returning `{"ok": true, ...}` means it's up.
5. To stop the bridge: double-click `server\stop_bridge.bat` (it also clears leftover processes holding port 8765).

前置：装好 Python 3（安装时勾选 Add to PATH），装好 Tailscale 并登录。GUI 功能和 CAD 脚本还需要 `pip install pywin32 Pillow`。

1. 把整个仓库文件夹放到 Windows 电脑上，例如 `D:\muse-bridge`，`server` 子文件夹里就是服务端文件。
2. （可选）按 `examples/bridge_config.example.json` 的样子，在 `server` 文件夹里写好自己的 `bridge_config.json`：白名单文件夹、要允许启动的程序（`allowed_apps`）。不写也没关系，首次启动会自动生成一份默认配置。
3. 双击 `server\start_bridge.bat`：
   - 首次运行会自动生成一个强 token，写进 `bridge_config.json`，并在中转窗口里打印一次（复制它，发送端要用）；
   - 然后启动中转服务和执行端（两个最小化窗口，**不要关**）。
4. 验证：`curl http://127.0.0.1:8765/health` 返回 `{"ok": true, ...}` 就是通了。
5. 想停桥：双击 `server\stop_bridge.bat`（它会顺带清掉占用 8765 端口的残留进程）。

## 三、发送端：怎么连上 / Client: how to connect

1. Open `bridge_config.json` on the Windows PC in Notepad and copy the `token` value.
2. Set environment variables on the client (the token only ever travels via environment variables — never write it into code, never send it in a chat):

   - `BRIDGE_TK` = the token you just copied
   - `BRIDGE_URL` = `http://<Windows-PC-Tailscale-IP>:8765`
     (you can see the Tailscale IP in the Tailscale client; it looks like 100.x.x.x)
   - `BRIDGE_WORK_DIR` = the whitelisted folder (default `D:\muse-bridge\shared_work`, matching the server config)

3. Test the connection:

   ```
   python send.py health    # 200 means it's up
   python send.py list      # list the whitelisted folder
   ```

The token is only read from `bridge_config.json` — one single source. As long as the client's token matches it, you won't get 401s.

1. 用记事本打开 Windows 电脑上的 `bridge_config.json`，复制里面的 `token` 值。
2. 在发送端设置环境变量（token 只走环境变量，不要写进代码、不要发到聊天里）：

   - `BRIDGE_TK` = 刚才复制的 token
   - `BRIDGE_URL` = `http://<Windows电脑的Tailscale IP>:8765`
     （Tailscale IP 在 Tailscale 客户端里能看到，形如 100.x.x.x）
   - `BRIDGE_WORK_DIR` = 白名单文件夹（默认 `D:\muse-bridge\shared_work`，与服务端配置一致）

3. 测试连通：

   ```
   python send.py health    # 返回 200 就是通了
   python send.py list      # 列出白名单文件夹的内容
   ```

token 只从 `bridge_config.json` 这一个文件读，发送端的 token 与它一致就不会出问题。

## 四、远程访问：中转默认只绑本机 / Remote access: relay binds loopback by default

The relay only listens on `127.0.0.1`, so a remote client can't reach it directly — that's expected. Pick one:

- **Recommended: Tailscale Serve** (the relay itself stays off the LAN). On Windows, run:
  ```
  tailscale serve --bg tcp:8765 tcp://127.0.0.1:8765
  ```
  The relay is then only visible to your tailnet, and the client accesses it via the Windows PC's Tailscale IP.
- **Alternative: change the bind address** — set `BRIDGE_HOST=<your Tailscale IP>` (or `0.0.0.0`) before starting. Note: `0.0.0.0` also exposes the relay to your LAN — only do this on a trusted network, and always with a strong token.

中转默认只监听 `127.0.0.1`，远程的发送端连不上是正常的。二选一：

- **推荐：Tailscale Serve**（中转本身不暴露到局域网）——在 Windows 上跑：
  ```
  tailscale serve --bg tcp:8765 tcp://127.0.0.1:8765
  ```
  这样中转只对你的 tailnet 可见，发送端用 Windows 电脑的 Tailscale IP 访问。
- **备选：改绑定地址**——启动前设置环境变量 `BRIDGE_HOST=<你的 Tailscale IP>`（或 `0.0.0.0`）。注意：`0.0.0.0` 会同时暴露到局域网，只在受信任的网络里这么做，且务必使用强 token。

## 五、能发什么任务 / What jobs you can send

| Command 命令 | What it does 作用 |
|---|---|
| `python send.py list` | List the whitelisted folder / 列白名单文件夹内容 |
| `python send.py write <local file> <remote name>` | Upload a text file into the whitelisted folder / 把文本文件传进白名单文件夹 |
| `python send.py run <remote py file> [timeout seconds]` | Run that Python script on the Windows PC / 在 Windows 电脑上跑这个 Python 脚本 |
| `python send.py read64 <remote file> <local output>` | Fetch a remote file back (binary-safe) / 把远程文件（二进制也行）取回来 |
| `python send.py stat <remote file>` | File status and version (sha256) / 看文件状态和版本（sha256） |
| `python send.py search <keyword>` | Search the whitelisted folder by filename / 按文件名搜索白名单文件夹 |
| `python send.py delete/move/copy <...>` | Delete (to trash), move, copy files / 删除（进回收站）、移动、复制文件 |
| `python send.py run_app <app name> [args]` | Launch a whitelisted program / 启动白名单里的程序 |

More underlying job types: `read_file` (read text), `run_zwcad_script` (run a ZWCAD script), `run_sw_script` (run a SolidWorks script), `screenshot` (take a screenshot).
GUI controls like screenshot/click/type are **off by default**: they only turn on when you create an empty file `gui_enabled.txt` in the bridge folder, and deleting it turns them off again. Keep them off if other people use the bridge.

底层任务类型还有：`read_file`（读文本）、`run_zwcad_script`（跑中望 CAD 脚本）、`run_sw_script`（跑 SolidWorks 脚本）、`screenshot`（截屏）。
截屏/点击/打字这类 GUI 控制**默认关闭**：只有在桥文件夹里新建一个空文件 `gui_enabled.txt` 才开启，删掉即关。给别人用建议保持关闭。

## 六、常见问题 / FAQ

- **401**: the token doesn't match. Check that the client's `BRIDGE_TK` is identical to the token in `bridge_config.json` (watch out for stray spaces). First confirm the length/fingerprint of the token you actually sent, before suspecting the other side.
- **Can't connect remotely**: first confirm Tailscale is online on both sides and on the same network; then confirm the bridge's two windows are still open and port 8765 isn't taken by another program; then confirm how the relay is bound (see section 4).
- **"Path not allowed"**: expected — the bridge can only touch the whitelisted folder. Put the file in that folder first.
- **Edited script refused**: `run_python` has a script hash whitelist — a script whose content changed gets refused. Use a new filename for edits, or delete the matching entry in `script_hashes.json` after confirming it's fine, then run again.

- **报 401**：token 对不上。检查发送端 `BRIDGE_TK` 和 `bridge_config.json` 里的 token 是否一字不差（注意别带空格）。先确认自己实际发出去的 token 长度/指纹，再怀疑对方。
- **远程连不上**：先确认两边 Tailscale 都在线、在同一网络；再确认桥的两个窗口还开着、8765 端口没被别的程序占；再确认中转的绑定方式（见第四节）。
- **任务说路径不允许**：正常，桥只能碰白名单文件夹，把文件先放进这个文件夹再操作。
- **脚本改过后被拒**：`run_python` 有脚本哈希白名单，改过内容的脚本会被拒绝。改脚本请用新文件名，或者确认无误后删掉 `script_hashes.json` 里的对应记录再跑。

## 七、安全须知（重要）/ Security notes (important)

- A token is the key to that PC's whitelisted folder: **when you run your own bridge, use the token auto-generated on first run**. Don't reuse an old token from someone else's package, and never post a token in a public group.
- The bridge only exposes one folder, but it can run scripts — which means it can execute code on that PC. Only share the package and connection details with people you trust.
- **NEVER expose 8765 to the public internet** (no router port forwarding, no frp/ngrok or similar to put it on the public internet). Tailscale or LAN only.
- When you're done, stop it with `stop_bridge.bat` — once the windows are closed, the bridge is down.

- token 就等于这台电脑白名单文件夹的钥匙：**每人用自己的桥时，请用首次运行自动生成的 token**，不要沿用别人包里的旧 token，更不要把 token 发到公开群里。
- 桥只暴露一个文件夹，但能跑脚本，等于能在那台电脑上执行代码。只给自己信任的人发这个包和连接方式。
- **绝对不要把 8765 暴露到公网**（不要做路由器端口映射、不要用 frp/ngrok 之类把它挂到公网）。只走 Tailscale 或内网。
- 不用的时候用 `stop_bridge.bat` 关掉，窗口关了桥就断了。
