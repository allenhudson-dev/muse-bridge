#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
muse-bridge relay v0.2 (bridge v2: token from config)（跑在用户 Windows 电脑上）
Python 标准库 only，无额外依赖。

接口：
  GET  /health            健康检查
  POST /job               提交一个任务（JSON，带 token）
  GET  /job?token=...     Windows agent 轮询：取下一个待处理任务
  POST /result            agent 回传结果（JSON，带 token 和 id）
  GET  /result/<id>?token=...  查某个任务的结果

任务存在 jobs.json 里，重启不丢。没有数据库。

安全（security.py）：
  - 任务体超过 1MB 直接拒绝；write_file 任务的文件名带禁扩名直接拒绝。
  - 口令连续错 5 次锁定 10 分钟，安全事件记 security.log。
  - 这层防御不能替代杀毒软件 / 防火墙。

安全设计要点：
  - 服务端任务类型 allowlist：未知类型 400 拒收，不进 jobs.json。
  - run_app 参数中转侧预检（元字符/开关参数）。
  - move_file/copy_file 目标禁扩名检查。
  - 默认只绑 127.0.0.1（loopback）：远程访问请走 Tailscale Serve，
    或用环境变量 BRIDGE_HOST 显式指定要绑的地址（见 DEFAULT_HOST 处注释）。
"""

import json
import os
import sys
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

import security

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
JOBS_FILE = os.path.join(BASE_DIR, "jobs.json")
LOCKOUT_FILE = os.path.join(BASE_DIR, "lockout.json")

# v2：服务端任务类型 allowlist（与 agent 的 HANDLERS 保持一致）。
ALLOWED_JOB_TYPES = frozenset({
    "list_dir", "read_file", "read_file_base64", "write_file",
    "stat_file", "search_files",
    "run_python", "run_zwcad_script", "run_sw_script", "run_app",
    "delete_file", "move_file", "copy_file", "purge_trash",
    "screenshot", "click", "double_click", "type_text", "press_key",
    "get_window",
})

# 默认只绑 loopback（127.0.0.1）：本机 agent 轮询（relay_url 默认
# http://127.0.0.1:8765）与本机自测都不受影响，且不向局域网暴露端口。
# 远程访问有两种办法（二选一）：
#   1. 推荐：Tailscale Serve —— 在 Windows 上跑
#      tailscale serve --bg tcp:8765 tcp://127.0.0.1:8765
#      这样中转只对你的 tailnet 可见，不经过局域网；
#   2. 环境变量 BRIDGE_HOST=<你的 Tailscale IP>（或 0.0.0.0），
#      让中转直接监听该地址。注意：绑 0.0.0.0 会同时暴露到局域网，
#      只在受信任的网络里这么做，且务必使用强 token。
# 历史教训：只绑 Tailscale IP 会断掉 agent 的 loopback 轮询，
# 所以不要把 BRIDGE_HOST 设成只有 Tailscale IP 而丢掉 loopback；
# 需要同时服务两者时用 0.0.0.0 或 Tailscale Serve。
DEFAULT_HOST = "127.0.0.1"


def _load_token():
    """Load the token. If bridge_config.json is missing or still holds a
    placeholder, a strong random token is generated and written back
    (see security.ensure_token_file); the plaintext token is printed
    once at startup so the operator can copy it to the client.
    The relay prefers token_sha256 when present (hash at rest); the
    plaintext token remains supported for backward compatibility."""
    cfg_path = os.path.join(BASE_DIR, "bridge_config.json")
    generated, cfg = security.ensure_token_file(cfg_path, BASE_DIR)
    if generated:
        print("首次运行：已生成强 token 并写入 bridge_config.json。")
        print("客户端 token（只显示这一次，请复制到发送端环境变量 BRIDGE_TK）：")
        print("  " + str(cfg.get("token", "")))
    digest = str(cfg.get("token_sha256", "")).strip().lower()
    if digest:
        return "", digest, "bridge_config.json:token_sha256"
    tok = cfg.get("token", "")
    if tok:
        return tok, "", "bridge_config.json"
    digest = os.environ.get("BRIDGE_TOKEN_SHA256", "").strip().lower()
    if digest:
        return "", digest, "env:BRIDGE_TOKEN_SHA256"
    return os.environ.get("BRIDGE_TOKEN", "CHANGE_ME"), "", "env/default"


TOKEN, TOKEN_SHA256, TOKEN_SOURCE = _load_token()
HOST = os.environ.get("BRIDGE_HOST", DEFAULT_HOST)
PORT = int(os.environ.get("BRIDGE_PORT", "8765"))
LOCKOUT = security.TokenLockout(LOCKOUT_FILE)


def load_jobs():
    if not os.path.exists(JOBS_FILE):
        return {}
    try:
        with open(JOBS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_jobs(jobs):
    tmp = JOBS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(jobs, f, ensure_ascii=False, indent=2)
    os.replace(tmp, JOBS_FILE)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):  # 安静一点
        print("[%s] %s" % (time.strftime("%H:%M:%S"), fmt % args))

    def _send(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        """读请求体。超过 1MB 返回 (None, 错误信息)，不再继续读。"""
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}, None
        if length > security.MAX_PAYLOAD_BYTES:
            # 必须把超大体读掉丢弃，否则连接会乱；这里直接关连接更简单，
            # 由调用方返回 413。
            return None, "任务体超过 1MB（%d 字节），拒绝" % length
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8")), None
        except Exception:
            return {}, None

    def _auth(self, token):
        """口令校验 + 锁定。返回 (ok, 状态码, 错误信息)。"""
        locked, remaining = LOCKOUT.is_locked()
        if locked:
            return False, 429, "口令错误太多次，已锁定 %d 秒后再试" % remaining
        if security.token_matches(token, TOKEN, TOKEN_SHA256):
            LOCKOUT.record_success()
            return True, 200, ""
        triggered = LOCKOUT.record_failure()
        security.security_log(BASE_DIR, "BAD_TOKEN",
                              "口令错误，来源 %s" % self.client_address[0])
        if triggered:
            security.security_log(BASE_DIR, "LOCKOUT",
                                  "连续错口令 5 次，锁定 10 分钟，来源 %s"
                                  % self.client_address[0])
        return False, 401, "token 无效"

    def _require_auth(self, token):
        ok, code, msg = self._auth(token)
        if not ok:
            self._send(code, {"ok": False, "error": msg})
        return ok

    # ---------- GET ----------
    def do_GET(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        token = qs.get("token", [""])[0]

        if parsed.path == "/health":
            self._send(200, {"ok": True, "service": "muse-bridge-relay", "version": "0.3",
                             "capabilities": ["token_sha256", "audit_jsonl",
                                              "stat_file", "search_files",
                                              "conditional_write"]})
            return

        if parsed.path == "/job":
            if not self._require_auth(token):
                return
            jobs = load_jobs()
            # 取最早提交的 pending 任务
            pending = [j for j in jobs.values() if j.get("status") == "pending"]
            pending.sort(key=lambda j: j.get("created_at", 0))
            if not pending:
                self._send(200, {"ok": True, "job": None})
                return
            job = pending[0]
            job["status"] = "dispatched"
            job["dispatched_at"] = time.time()
            save_jobs(jobs)
            self._send(200, {"ok": True, "job": job})
            return

        if parsed.path.startswith("/result/"):
            if not self._require_auth(token):
                return
            job_id = parsed.path[len("/result/"):]
            jobs = load_jobs()
            job = jobs.get(job_id)
            if not job:
                self._send(404, {"ok": False, "error": "任务不存在: " + job_id})
                return
            self._send(200, {"ok": True, "id": job_id, "status": job.get("status"),
                             "result": job.get("result")})
            return

        self._send(404, {"ok": False, "error": "未知路径: " + parsed.path})

    # ---------- POST ----------
    def do_POST(self):
        parsed = urlparse(self.path)
        body, read_err = self._read_json()
        if read_err:
            security.security_log(BASE_DIR, "OVERSIZE_PAYLOAD",
                                  "来源 %s：%s" % (self.client_address[0], read_err))
            self._send(413, {"ok": False, "error": read_err})
            return

        if parsed.path == "/job":
            if not self._require_auth(body.get("token", "")):
                return
            job_type = body.get("type", "")
            if not job_type:
                self._send(400, {"ok": False, "error": "缺少 type 字段"})
                return
            # v2：服务端任务类型 allowlist —— 未知类型直接 400，不进 jobs.json。
            if job_type not in ALLOWED_JOB_TYPES:
                security.security_log(BASE_DIR, "BLOCKED_JOB",
                                      "拒绝未知任务类型: " + job_type)
                self._send(400, {"ok": False,
                                 "error": "不支持的任务类型: %s（服务端 allowlist 已拒收）"
                                 % job_type})
                return
            params = body.get("params", {}) or {}
            # v2：run_app 参数中转侧预检（agent 侧还会再查一遍，双保险）。
            if job_type == "run_app":
                app = params.get("app", "")
                if not isinstance(app, str) or not app:
                    self._send(400, {"ok": False,
                                     "error": "run_app 需要 app 程序名（白名单里的 key）"})
                    return
                reasons = security.scan_app_args(params.get("args", []))
                if reasons:
                    security.security_log(BASE_DIR, "BLOCKED_JOB",
                                          "拒绝 run_app 参数: %s" % "; ".join(reasons))
                    self._send(400, {"ok": False,
                                     "error": "参数被拒： " + "; ".join(reasons)})
                    return
            # v2：move/copy 目标禁扩名检查（防把 .txt 改名成 .bat 绕过写检查）。
            if job_type in ("move_file", "copy_file"):
                dst = str(params.get("dst", ""))
                if security.is_blocked_filename(dst):
                    security.security_log(BASE_DIR, "BLOCKED_JOB",
                                          "拒绝 %s 目标禁扩名: %s" % (job_type, dst))
                    self._send(400, {"ok": False,
                                     "error": "拒绝：禁止的扩展名 %s（安全策略）"
                                     % os.path.splitext(dst)[1]})
                    return
            # 安全检查：write_file 任务的文件名、内容
            if job_type == "write_file":
                target = str(params.get("path", ""))
                if security.is_blocked_filename(target):
                    security.security_log(BASE_DIR, "BLOCKED_JOB",
                                          "拒绝 write_file 禁扩名任务: " + target)
                    self._send(400, {"ok": False,
                                     "error": "拒绝：禁止的扩展名 %s（安全策略）"
                                     % os.path.splitext(target)[1]})
                    return
                high = security.is_high_risk(
                    security.scan_text(str(params.get("content", ""))))
                if high:
                    security.security_log(BASE_DIR, "BLOCKED_JOB",
                                          "拒绝 write_file 高危内容任务: %s，原因：%s"
                                          % (target, "; ".join(high)))
                    self._send(400, {"ok": False,
                                     "error": "拒绝：内容命中高危特征："
                                     + "; ".join(high)})
                    return
            jobs = load_jobs()
            job_id = uuid.uuid4().hex[:12]
            job = {
                "id": job_id,
                "type": job_type,
                "params": params,
                "status": "pending",
                "created_at": time.time(),
                "result": None,
            }
            jobs[job_id] = job
            save_jobs(jobs)
            security.audit_jsonl(BASE_DIR, "job_submit", job_id=job_id,
                                 job_type=job_type, source=self.client_address[0],
                                 path=str(params.get("path", ""))[:300])
            self._send(200, {"ok": True, "id": job_id})
            return

        if parsed.path == "/result":
            if not self._require_auth(body.get("token", "")):
                return
            job_id = body.get("id", "")
            jobs = load_jobs()
            job = jobs.get(job_id)
            if not job:
                self._send(404, {"ok": False, "error": "任务不存在: " + job_id})
                return
            job["status"] = "done"
            job["result"] = body.get("result")
            job["finished_at"] = time.time()
            save_jobs(jobs)
            result = body.get("result") or {}
            security.audit_jsonl(BASE_DIR, "job_result", job_id=job_id,
                                 job_type=job.get("type", ""),
                                 ok=bool(result.get("ok")) if isinstance(result, dict) else False)
            self._send(200, {"ok": True, "id": job_id})
            return

        self._send(404, {"ok": False, "error": "未知路径: " + parsed.path})


def main():
    print("muse-bridge relay v0.3 (bridge v2.3: token hash + audit + search)")
    print("监听 %s:%d   jobs 文件: %s" % (HOST, PORT, JOBS_FILE))
    if TOKEN == "CHANGE_ME" and not TOKEN_SHA256:
        print("WARNING: token is CHANGE_ME, set a real token in bridge_config.json")
    elif TOKEN_SHA256:
        print("token source: %s, sha256 fingerprint: %s***" % (TOKEN_SOURCE, TOKEN_SHA256[:8]))
    else:
        print("token source: %s, fingerprint: %s*** (len %d)"
              % (TOKEN_SOURCE, TOKEN[:3], len(TOKEN)))
    try:
        server = ThreadingHTTPServer((HOST, PORT), Handler)
    except OSError as e:
        print("启动失败：绑不上 %s:%d（%s）" % (HOST, PORT, e))
        print("检查 BRIDGE_HOST 是否正确；远程访问建议用 Tailscale Serve，"
              "或把 BRIDGE_HOST 设为你的 Tailscale IP。")
        sys.exit(2)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止")
        server.shutdown()


if __name__ == "__main__":
    main()
