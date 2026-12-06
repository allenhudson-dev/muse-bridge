#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
muse-bridge 安全模块 v0.2（security.py）— v2 升级
标准库 only，Linux 和 Windows 两边都能 import。

这是一层基础纵深防御，不是杀毒软件，不能替代 Windows Defender
或任何正经杀毒软件。它能挡住的是：有人通过桥塞可执行文件、
改掉已批准的脚本、反复试口令这类“顺手牵羊”式的入侵。
零日漏洞、免杀木马、网络流量窃听，它都挡不住 —— README 里写明了。

v2 新增（2026-11-25，见 bridge-v2-upgrade/01-design.md）：
  - 桥自身文件自保清单 PROTECTED_FILENAMES（删/移/覆盖命中即拒）。
  - 回收站暂存区常量 TRASH_DIRNAME / 保留期默认 30 天。
  - run_app 参数检查 scan_app_args()（禁开关参数、禁 shell 元字符）。
  - shell 类程序黑名单 SHELL_EXE_NAMES（永不进 allowed_apps）。
  - 网址参数检查 is_http_url() / check_url_arg()。
"""

import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import time
from urllib.parse import urlparse

# 绝不允许经桥写入 / 运行的扩展名
BLOCKED_EXTS = {
    ".exe", ".dll", ".sys", ".bat", ".cmd", ".ps1", ".vbs", ".js",
    ".scr", ".msi", ".com", ".pif",
}

MAX_PAYLOAD_BYTES = 1 * 1024 * 1024        # 任务体上限 1MB
MAX_READ_BYTES = 5 * 1024 * 1024           # 读文件上限 5MB（与 agent 原有规则一致）
MAX_TEXT_SCAN_BYTES = 2 * 1024 * 1024      # 文本扫描最多读 2MB
MAX_FAILED_TOKENS = 5                       # 连续错口令 5 次后锁定
LOCKOUT_SECONDS = 10 * 60                  # 锁定 10 分钟

# ---- v2 新增常量 ----
TRASH_DIRNAME = ".trash"                    # 回收站暂存区文件夹名（白名单首文件夹下）
SCREENSHOTS_DIRNAME = "screenshots"        # 截屏归档子文件夹名（白名单首文件夹下）
TRASH_RETENTION_DAYS_DEFAULT = 30           # 回收站默认保留天数
MAX_APP_ARGS = 16                           # run_app 一次最多带几个参数

# 桥自身文件自保清单：按文件名匹配，不论目录。删/移/覆盖目标命中即拒绝。
# 桥不能自杀。
PROTECTED_FILENAMES = {
    "relay_server.py", "windows_agent.py", "security.py", "screen.py",
    "send_job.py", "mcp_server.py", "watch_folder.py",
    "get_token.py", "ensure_token.py",
    "bridge_config.json",
    "start_bridge.bat", "stop_bridge.bat",
    "jobs.json", "lockout.json", "audit.log", "security.log",
    "script_hashes.json", "STOP.txt", "gui_enabled.txt",
}

# shell 类程序：永不进 allowed_apps；就算配置里写了，agent 也拒绝启动。
SHELL_EXE_NAMES = {
    "cmd.exe", "powershell.exe", "pwsh.exe",
    "wscript.exe", "cscript.exe", "mshta.exe",
    "rundll32.exe", "regedit.exe", "conhost.exe",
    "bash.exe", "sh.exe",
}
# 同样永不作为 run_app 的 exe：脚本/安装类扩展名
SHELL_EXE_EXTS = {".bat", ".cmd", ".ps1", ".vbs", ".js", ".msi", ".scr", ".pif"}

# run_app 网址参数的域名黑名单（默认空，由部署方按需填；空 = 只查 http(s) 形态）。
APP_URL_BLOCKED_DOMAINS = frozenset()

# 可疑文本特征（大小写不敏感，正则）。命中即标记，不直接定罪 ——
# 由 scan_file / scan_text 返回原因，再由调用方决定隔离或拒绝。
SUSPICIOUS_PATTERNS = [
    (r"powershell[^a-z0-9]{0,10}-enc", "powershell 编码执行 (-enc)"),
    (r"powershell[^a-z0-9]{0,10}-e\s+[A-Za-z0-9+/=]{20,}", "powershell 编码命令"),
    (r"invoke-expression", "Invoke-Expression 动态执行"),
    (r"iex\s*\(", "iex() 动态执行"),
    (r"rundll32", "rundll32 调用"),
    (r"certutil\s+.*-urlcache", "certutil 下载"),
    (r"bitsadmin\s+.*(/transfer|/create)", "bitsadmin 下载"),
    (r"mshta\s+", "mshta 执行"),
    (r"wscript|cscript", "wscript/cscript 执行"),
    (r"reg\s+add.*\\run", "写注册表自启动项"),
    (r"Invoke-WebRequest|Invoke-RestMethod", "PowerShell 联网下载"),
    (r"curl\s+.*\|\s*(sh|bash|powershell)", "curl 管道执行"),
    (r"wget\s+.*\|\s*(sh|bash|powershell)", "wget 管道执行"),
    (r"base64\s+-d.*\|\s*(sh|bash)", "base64 解码后执行"),
    (r"DownloadString|DownloadFile", "远程下载代码"),
    (r"from\s+base64\s+import|base64\.b64decode", "base64 解码（脚本内）"),
    (r"eval\s*\(|exec\s*\(", "eval/exec 动态执行"),
    (r"__import__\s*\(|subprocess\.Popen|os\.system\s*\(", "动态导入/系统命令执行"),
    (r"socket\.socket|urllib\.request\.urlopen|requests\.(get|post)", "脚本内联网"),
]
_COMPILED_PATTERNS = [(re.compile(p, re.IGNORECASE), label)
                      for p, label in SUSPICIOUS_PATTERNS]

# 注意：上面几条在正经脚本里也可能出现（比如脚本自己要用 subprocess 跑
# 中望、要用 urllib 拉数据）。所以 scan_file 的结果是“标记 + 原因”，
# 只有“编码执行 / 远程下载后执行 / 写自启动”这类高危组合才直接拒绝；
# 一般标记由调用方记日志并交用户判断。真正硬拒绝的是：禁扩名、
# 哈希变了的脚本、超大载荷、口令锁定。


HIGH_RISK_KEYWORDS = ("编码执行", "编码命令", "管道执行", "远程下载", "自启动",
                      "rundll32", "mshta", "Invoke-Expression", "iex()")


def is_high_risk(reasons):
    """从 scan_text 返回的原因里挑出高危项（命中即应拒绝/隔离）。"""
    return [r for r in reasons if any(k in r for k in HIGH_RISK_KEYWORDS)]


def security_log(base_dir, event, detail=""):
    """写 security.log（与 audit.log 分开）。永不抛错。"""
    line = "%s | SECURITY | %s | %s\n" % (
        time.strftime("%Y-%m-%d %H:%M:%S"), event, str(detail)[:500])
    try:
        with open(os.path.join(base_dir, "security.log"), "a",
                  encoding="utf-8") as f:
            f.write(line)
    except Exception:
        pass


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_text(text):
    return hashlib.sha256(str(text).encode("utf-8")).hexdigest()


def token_matches(provided, expected_plain="", expected_sha256=""):
    """Constant-time token check. Supports plaintext config (legacy) and
    token_sha256 config (preferred: plaintext token need not sit in config)."""
    provided = "" if provided is None else str(provided)
    if expected_sha256:
        return hmac.compare_digest(sha256_text(provided), str(expected_sha256).lower())
    if expected_plain:
        return hmac.compare_digest(provided, str(expected_plain))
    return False


# ---------------- token 自动生成 ----------------
# 首次运行时 relay 和 agent 共用这套逻辑：配置文件缺失或 token 仍是
# 占位符时，生成一个强随机 token 写回去。明文 token 必须留在配置文件里，
# 因为 Windows agent 要用它轮询 relay；relay 本身优先用 token_sha256
# 校验。配置文件务必保密（已进 .gitignore），不要提交、不要外发。

PLACEHOLDER_TOKENS = {"", "AUTO_GENERATE", "CHANGE_ME", "REPLACE_WITH_RANDOM_TOKEN"}


def generate_token():
    """Generate a strong random token (URL-safe, 32 bytes of entropy)."""
    return secrets.token_urlsafe(32)


def default_bridge_config(base_dir):
    """Default bridge_config.json content for a fresh install."""
    token = generate_token()
    return {
        "allowed_folders": [os.path.join(base_dir, "shared_work")],
        "relay_url": "http://127.0.0.1:8765",
        "poll_interval_seconds": 2,
        "token": token,
        "token_sha256": sha256_text(token),
        "allowed_apps": {},
        "trash_retention_days": 30,
    }


def _save_json_atomic(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def ensure_token_file(config_path, base_dir):
    """Make sure config_path exists and holds a real token.

    Returns (generated, cfg): generated=True when a token was created
    (or a placeholder replaced) during this call. Both the relay and
    the agent call this at startup; creation is atomic (open(mode="x"))
    so two processes starting at once cannot generate different tokens.
    """
    cfg = None
    try:
        with open(config_path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    except (OSError, ValueError):
        cfg = None
    if isinstance(cfg, dict):
        token = str(cfg.get("token", "")).strip()
        if token and token not in PLACEHOLDER_TOKENS:
            digest = sha256_text(token)
            if str(cfg.get("token_sha256", "")).strip().lower() != digest:
                cfg["token_sha256"] = digest
                _save_json_atomic(config_path, cfg)
            return False, cfg
        if str(cfg.get("token_sha256", "")).strip():
            # Relay-only setup: a real hash exists but no plaintext token.
            # Leave it alone; the operator must fill in "token" before
            # starting the agent.
            return False, cfg
        new_token = generate_token()
        cfg["token"] = new_token
        cfg["token_sha256"] = sha256_text(new_token)
        _save_json_atomic(config_path, cfg)
        return True, cfg
    fresh = default_bridge_config(base_dir)
    try:
        with open(config_path, "x", encoding="utf-8") as f:
            json.dump(fresh, f, ensure_ascii=False, indent=2)
    except FileExistsError:
        # Lost a race with another process: use what it wrote.
        with open(config_path, "r", encoding="utf-8") as f:
            return False, json.load(f)
    except OSError:
        os.makedirs(os.path.dirname(os.path.abspath(config_path)), exist_ok=True)
        with open(config_path, "x", encoding="utf-8") as f:
            json.dump(fresh, f, ensure_ascii=False, indent=2)
    return True, fresh


def _redact_audit_value(key, value):
    lk = str(key).lower()
    if any(s in lk for s in ("token", "secret", "password", "passwd", "api_key", "apikey")):
        return "[redacted]"
    if isinstance(value, dict):
        return {k: _redact_audit_value(k, v) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_audit_value(key, v) for v in value[:20]]
    text = str(value)
    return text[:500]


def audit_jsonl(base_dir, event, **fields):
    """Append one redacted JSON audit event. Never raises."""
    record = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "event": str(event)}
    for key, value in fields.items():
        record[str(key)] = _redact_audit_value(key, value)
    try:
        with open(os.path.join(base_dir, "audit.jsonl"), "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
    except Exception:
        pass


def is_blocked_filename(name):
    """文件名（或路径）的扩展名是否在禁单上。"""
    ext = os.path.splitext(str(name))[1].lower()
    return ext in BLOCKED_EXTS


# ---- v2 新增：自保清单 / run_app 参数检查 / 网址检查 ----

def is_protected_filename(name):
    """文件名是否在桥自身文件自保清单上（按 basename 匹配，不论目录，大小写不敏感）。"""
    return os.path.basename(str(name)).lower() in PROTECTED_FILENAMES


def is_shell_program(exe_path):
    """exe 是否 shell 类程序（名字或扩展名命中黑名单）。"""
    base = os.path.basename(str(exe_path)).lower()
    if base in SHELL_EXE_NAMES:
        return True
    return os.path.splitext(base)[1] in SHELL_EXE_EXTS


# run_app 参数里禁止的 shell 元字符（命中一个即拒绝整条参数）
SHELL_META_CHARS = ("&", "|", ";", "$", "`", "\n", "\r", "<", ">")


def scan_app_args(args):
    """检查 run_app 的 args 列表。返回拒绝原因列表（空 = 通过）。

    只做形态检查（中转侧预检与 agent 侧复检共用）：
      - args 必须是 list，每项是 non-empty 字符串；
      - 禁止 - 开关与单段 / 开关（如 /silent）；含分隔符的 / 路径
        （如 /etc/hostname、D:/x/y）按文件走，后面由 agent 侧做
        白名单/存在检查，不在这里当开关拒掉；
      - 禁止 shell 元字符。
    文件/网址的语义检查（白名单内、存在、域名）由 agent 侧另外做。
    """
    if not isinstance(args, list):
        return ["run_app 的 args 必须是一个列表"]
    if len(args) > MAX_APP_ARGS:
        return ["run_app 参数太多（最多 %d 个）" % MAX_APP_ARGS]
    reasons = []
    for a in args:
        if not isinstance(a, str) or not a:
            reasons.append("run_app 参数必须是 non-empty 字符串: %r" % (a,))
            continue
        if a[0] == "-":
            reasons.append("禁止开关参数: %s" % a)
            continue
        if a[0] == "/" and "/" not in a[1:] and "\\" not in a[1:]:
            reasons.append("禁止开关参数: %s" % a)
            continue
        for ch in SHELL_META_CHARS:
            if ch in a:
                reasons.append("参数含 shell 元字符 %r: %s" % (ch, a))
                break
    return reasons


def is_http_url(arg):
    """参数是不是 http(s):// 开头的网址。"""
    return isinstance(arg, str) and (
        arg.startswith("http://") or arg.startswith("https://"))


def check_url_arg(arg):
    """检查一个网址参数。返回 None = 合法，否则返回中文原因。"""
    if not is_http_url(arg):
        return "不是 http(s):// 网址: " + arg
    try:
        host = urlparse(arg).hostname
    except Exception:
        return "网址解析失败: " + arg
    if not host:
        return "网址没有域名: " + arg
    if host.lower() in APP_URL_BLOCKED_DOMAINS:
        return "域名在黑名单内: " + host
    return None


def scan_text(content):
    """扫一段文本，返回命中的可疑原因列表（空 = 干净）。"""
    if not isinstance(content, str):
        try:
            content = content.decode("utf-8", errors="replace")
        except Exception:
            return []
    reasons = []
    for pattern, label in _COMPILED_PATTERNS:
        if pattern.search(content):
            reasons.append(label)
    return reasons


def scan_file(path):
    """扫一个磁盘文件。返回 (ok, reasons)：ok=False 表示应拒绝/隔离。

    拒绝条件：禁扩名、文件不存在、读不到、超大（>5MB 不扫直接拒）。
    可疑文本只返回原因，不直接判 False —— 调用方决定是隔离还是放行，
    例外：命中“编码执行 / 下载后执行 / 写自启动”这类高危特征时直接拒。
    """
    if not os.path.isfile(path):
        return False, ["文件不存在: " + str(path)]
    if is_blocked_filename(path):
        return False, ["禁止的扩展名: " + os.path.splitext(path)[1]]
    try:
        size = os.path.getsize(path)
    except Exception as e:
        return False, ["无法读取文件大小: %s" % e]
    if size > MAX_READ_BYTES:
        return False, ["文件超过 5MB，拒绝处理: %s" % path]
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_TEXT_SCAN_BYTES)
    except Exception as e:
        return False, ["无法读取文件: %s" % e]
    # 二进制文件（不可解码为文本的）不在文本扫描范围内，放行文本检查
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return True, []
    reasons = scan_text(text)
    high_risk = is_high_risk(reasons)
    if high_risk:
        return False, high_risk
    return True, reasons


# ---------------- 脚本哈希白名单 ----------------

def _load_hashes(hashes_file):
    try:
        with open(hashes_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_hashes(hashes_file, hashes):
    tmp = hashes_file + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(hashes, f, ensure_ascii=False, indent=2)
    os.replace(tmp, hashes_file)


def check_script_hash(path, hashes_file):
    """脚本哈希检查。返回 (ok, status, reasons)。

    status: "first"（首次运行，记录哈希并放行）、"match"（与记录一致）、
            "changed"（哈希变了，拒绝运行，需用户确认后批准）。
    """
    digest = sha256_file(path)
    hashes = _load_hashes(hashes_file)
    key = os.path.abspath(path)
    recorded = hashes.get(key)
    if recorded is None:
        hashes[key] = {"sha256": digest, "first_seen": time.strftime("%Y-%m-%d %H:%M:%S")}
        _save_hashes(hashes_file, hashes)
        return True, "first", ["首次运行，已记录哈希: " + digest[:16] + "..."]
    if recorded.get("sha256") == digest:
        return True, "match", []
    return False, "changed", [
        "脚本哈希变了！记录 %s... 现在 %s...，拒绝运行。请检查脚本是否被改过，"
        "确认无误后用 approve_script_hash 批准。" % (
            str(recorded.get("sha256", ""))[:16], digest[:16])]


def approve_script_hash(path, hashes_file):
    """用户确认脚本无误后，更新记录的哈希（批准新版本）。"""
    digest = sha256_file(path)
    hashes = _load_hashes(hashes_file)
    hashes[os.path.abspath(path)] = {
        "sha256": digest,
        "first_seen": time.strftime("%Y-%m-%d %H:%M:%S"),
        "approved": True,
    }
    _save_hashes(hashes_file, hashes)
    return digest


# ---------------- 隔离 ----------------

def quarantine(path, quarantine_dir):
    """把可疑文件移到 quarantine/ 文件夹，永不执行。返回目标路径。"""
    os.makedirs(quarantine_dir, exist_ok=True)
    base = os.path.basename(path)
    dest = os.path.join(quarantine_dir, base)
    if os.path.exists(dest):
        stem, ext = os.path.splitext(base)
        dest = os.path.join(
            quarantine_dir, "%s_%s%s" % (stem, time.strftime("%Y%m%d_%H%M%S"), ext))
    shutil.move(path, dest)
    return dest


# ---------------- 口令锁定 ----------------

class TokenLockout:
    """连续错口令计数，5 次后锁定 10 分钟。状态存在磁盘文件里，重启不丢。"""

    def __init__(self, state_file):
        self.state_file = state_file

    def _load(self):
        try:
            with open(self.state_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _save(self, data):
        try:
            tmp = self.state_file + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False)
            os.replace(tmp, self.state_file)
        except Exception:
            pass

    def is_locked(self):
        state = self._load()
        locked_until = float(state.get("locked_until", 0))
        if locked_until and time.time() < locked_until:
            return True, int(locked_until - time.time())
        return False, 0

    def record_failure(self):
        state = self._load()
        fails = int(state.get("fails", 0)) + 1
        state["fails"] = fails
        if fails >= MAX_FAILED_TOKENS:
            state["locked_until"] = time.time() + LOCKOUT_SECONDS
            state["fails"] = 0
            self._save(state)
            return True  # 刚触发锁定
        self._save(state)
        return False

    def record_success(self):
        state = self._load()
        if state.get("fails") or state.get("locked_until"):
            self._save({"fails": 0, "locked_until": 0})
