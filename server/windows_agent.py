#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
muse-bridge Windows agent v0.4（跑在用户 Windows 电脑上）
Python 3.10+，标准库 + pywin32 + Pillow（只在需要时用到）。

安全原则：
  - 只向外连（轮询中转服务），绝不对外开端口。
  - 只做白名单里的事：白名单文件夹内的文件读写、白名单文件夹内的 .py 脚本。
  - 没有任意命令执行，没有 shell。run_python 只跑指定的 .py 文件。
  - 每个任务都记审计日志 audit.log。
  - 杀开关：agent 文件夹里出现 STOP.txt，立即停止。
  - 安全模块 security.py：禁扩名、文本特征扫描、脚本哈希白名单、
    隔离区、可疑新文件扫描、Defender 扫描。安全事件记 security.log。
    注意：这层防御不能替代 Windows Defender / 杀毒软件。

v2 改动（2026-11-25，见 bridge-v2-upgrade/01-design.md）：
  - 写文件默认 create-only：同名写拒绝；mode="overwrite" 须显式传，
    且旧文件先备份进回收站暂存区 .trash/。
  - 新任务：delete_file（只进 .trash/，永不直接删）、move_file、
    copy_file（>5MB 拒）、purge_trash（唯一真删入口，只清超期暂存）、
    run_app（程序白名单 + 参数白名单，shell=False 写死）、
    run_sw_script（SolidWorks COM 接线，与 run_zwcad_script 对等）。
  - 桥自身文件自保清单：删/移/覆盖命中即拒（security.PROTECTED_FILENAMES）。
  - GUI 加固：截屏归档到 screenshots/ 子文件夹；点击前校验窗口矩形；
    type_text 敏感词拒绝；GUI 审计加 gui=1 标记。
"""

import json
import os
import re
import shutil
import subprocess
import sys
import time
import traceback
import urllib.request
import urllib.error

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

import security  # noqa: E402

CONFIG_FILE = os.path.join(BASE_DIR, "bridge_config.json")
AUDIT_FILE = os.path.join(BASE_DIR, "audit.log")
STOP_FILE = os.path.join(BASE_DIR, "STOP.txt")
HASHES_FILE = os.path.join(BASE_DIR, "script_hashes.json")
GUI_ENABLED_FILE = os.path.join(BASE_DIR, "gui_enabled.txt")
MAX_BASE64_BYTES = 700 * 1024  # 回传 base64 的文件上限（中转任务体上限 1MB，留余量）

# ---- v2：GUI 点击校验用的最近窗口矩形（模块级状态，单线程轮询，无需锁）----
# rect = (x0, y0, x1, y1) 屏幕绝对像素；超过 10 分钟未刷新即失效。
_LAST_GUI_RECT = {"rect": None, "ts": 0.0}
GUI_RECT_MAX_AGE_SECONDS = 600

# v2：type_text 敏感词（大小写不敏感匹配 latin 词；中文按子串匹配）。
# 命中即拒绝 —— 密码/密钥永远由用户自己手输，不走 type_text。
TYPE_BLOCKED_WORDS = ("password", "passwd", "token", "secret",
                      "api_key", "apikey", "密码", "密钥", "口令")


def gui_enabled():
    """GUI 控制开关：只有 bridge 文件夹里有 gui_enabled.txt 才允许。

    用户自己建这个文件表示“我同意这台电脑可以被点鼠标/打字”，
    删掉它就立刻停用，不用重启 agent。"""
    return os.path.isfile(GUI_ENABLED_FILE)


def gui_guard():
    """GUI 任务进门检查。返回 None = 通过，否则返回错误 dict。"""
    if not gui_enabled():
        security.security_log(BASE_DIR, "GUI_BLOCKED",
                              "GUI 任务被拒：gui_enabled.txt 不存在（未 opt-in）")
        return {"ok": False,
                "error": "GUI 控制未启用：请先在桥文件夹（%s）里新建一个空文件 "
                         "gui_enabled.txt（表示你同意这台电脑可以被点鼠标/打字），"
                         "删掉它就立刻停用。" % BASE_DIR}
    return None


def load_config():
    # First run: generate a strong token + default config if missing.
    security.ensure_token_file(CONFIG_FILE, BASE_DIR)
    with open(CONFIG_FILE, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    return cfg


def audit(job_type, path, result_ok, note=""):
    line = "%s | %s | %s | ok=%s | %s\n" % (
        time.strftime("%Y-%m-%d %H:%M:%S"), job_type, path, result_ok, note[:200])
    try:
        with open(AUDIT_FILE, "a", encoding="utf-8") as f:
            f.write(line)
    except Exception:
        pass


def is_allowed(path, allowed_folders):
    """路径必须落在白名单文件夹内，.. 穿透会被 normpath 后挡住。"""
    try:
        norm = os.path.normpath(os.path.abspath(path))
    except Exception:
        return False
    for folder in allowed_folders:
        base = os.path.normpath(os.path.abspath(folder))
        if norm == base or norm.startswith(base + os.sep):
            return True
    return False


def http_get(url, token, timeout=10):
    req = urllib.request.Request(url + ("&" if "?" in url else "?") + "token=" + token)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def http_post(url, payload, timeout=15):
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=data,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


# ---------------- 任务执行 ----------------

def do_list_dir(params, cfg):
    path = params.get("path", "")
    if not is_allowed(path, cfg["allowed_folders"]):
        return {"ok": False, "error": "路径不在白名单内: " + path}
    if not os.path.isdir(path):
        return {"ok": False, "error": "文件夹不存在: " + path}
    items = []
    for name in sorted(os.listdir(path)):
        full = os.path.join(path, name)
        items.append({"name": name, "is_dir": os.path.isdir(full),
                      "size": os.path.getsize(full) if os.path.isfile(full) else 0})
    return {"ok": True, "path": path, "items": items}


def do_read_file(params, cfg):
    path = params.get("path", "")
    if not is_allowed(path, cfg["allowed_folders"]):
        return {"ok": False, "error": "路径不在白名单内: " + path}
    if not os.path.isfile(path):
        return {"ok": False, "error": "文件不存在: " + path}
    size = os.path.getsize(path)
    if size > 5 * 1024 * 1024:
        return {"ok": False, "error": "文件超过 5MB，不读取: " + path}
    digest = security.sha256_file(path)
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        content = f.read()
    return {"ok": True, "path": path, "content": content, "size_bytes": size,
            "sha256": digest, "edit_version": digest,
            "mtime": os.path.getmtime(path)}


def quarantine_dir(cfg):
    """隔离区：白名单第一个文件夹下的 quarantine/。"""
    return os.path.join(cfg["allowed_folders"][0], "quarantine")


def defender_scan(path):
    """用 Windows Defender 扫一个文件。

    找 MpCmdRun.exe，找到就跑 `MpCmdRun -Scan -ScanType 3 -File <path>`，
    超时 120 秒，返回 (found, exit_code, note)。
    Defender 返回 0 = 没发现威胁，2 = 发现威胁并处理。
    找不到 Defender 时返回 (False, None, ...)，绝不崩溃。
    """
    candidates = []
    for root in (os.environ.get("ProgramFiles"),
                 os.environ.get("ProgramFiles(x86)"),
                 r"C:\Program Files"):
        if root:
            candidates.append(os.path.join(
                root, "Windows Defender", "MpCmdRun.exe"))
    mp = next((c for c in candidates if c and os.path.isfile(c)), None)
    if not mp:
        return False, None, "Defender 未找到（MpCmdRun.exe 不存在），已跳过扫描"
    try:
        proc = subprocess.run(
            [mp, "-Scan", "-ScanType", "3", "-File", path],
            capture_output=True, text=True, timeout=120)
        if proc.returncode == 0:
            note = "Defender 扫描通过（exit 0，未发现威胁）"
        elif proc.returncode == 2:
            note = "Defender 发现威胁并已处理（exit 2），请勿运行此文件"
        else:
            note = "Defender 扫描返回 exit %d，输出：%s" % (
                proc.returncode, (proc.stdout + proc.stderr)[-300:])
        return True, proc.returncode, note
    except subprocess.TimeoutExpired:
        return True, None, "Defender 扫描超时（120 秒），未确认安全"
    except Exception as e:
        return True, None, "Defender 扫描出错: %s" % e


def scan_work_folder(cfg, snapshot):
    """扫描工作区新增或修改的文件，只记录风险，不自动隔离。
    返回新发现的文件数。"""
    folder = cfg["allowed_folders"][0]
    found = 0

    if not os.path.isdir(folder):
        return 0

    for name in sorted(os.listdir(folder)):
        full = os.path.join(folder, name)

        if not os.path.isfile(full):
            continue

        if name.endswith(".log") or name in (
            "script_hashes.json", "STOP.txt"
        ):
            continue

        try:
            digest = security.sha256_file(full)
        except Exception as e:
            security.security_log(
                BASE_DIR, "SCAN_ERROR", "%s: %s" % (full, e)
            )
            continue

        absolute = os.path.abspath(full)

        if snapshot.get(absolute) == digest:
            continue

        snapshot[absolute] = digest
        found += 1

        try:
            ok, reasons = security.scan_file(full)
            if not ok or reasons:
                security.security_log(
                    BASE_DIR,
                    "REVIEW_REQUIRED",
                    "%s；扫描结果：%s"
                    % (full, "; ".join(reasons))
                )
        except Exception as e:
            security.security_log(
                BASE_DIR, "SCAN_ERROR", "%s: %s" % (full, e)
            )

    return found


def do_write_file(params, cfg):
    """v2（以 live 安全补丁为底）：默认 create-only；同名写须显式传
    mode="overwrite"，且旧文件先备份进回收站暂存区（返回里带 backup 路径）。
    错误信息不带路径（沿用 live 口径）；父目录不存在时拒绝，不自动建目录。"""
    path = params.get("path", "")
    content = params.get("content", "")
    mode = params.get("mode", "create")
    if mode not in ("create", "overwrite"):
        return {"ok": False, "error": "mode 只能是 create 或 overwrite"}
    if not isinstance(path, str) or not isinstance(content, str):
        return {"ok": False, "error": "路径和内容必须是文本"}
    if not is_allowed(path, cfg["allowed_folders"]):
        return {"ok": False, "error": "路径不在白名单内"}
    if security.is_protected_filename(path):
        security.security_log(BASE_DIR, "BLOCKED_WRITE",
                              "拒绝写入桥自身文件: " + path)
        return {"ok": False, "error": "拒绝写入：桥自身文件（自保清单），禁止覆盖/新建"}
    if security.is_blocked_filename(path):
        security.security_log(
            BASE_DIR, "BLOCKED_WRITE", "拒绝写入禁扩名文件: " + path
        )
        return {"ok": False, "error": "禁止写入该文件扩展名"}
    encoded = content.encode("utf-8")
    if len(encoded) > security.MAX_PAYLOAD_BYTES:
        return {"ok": False, "error": "写入内容超过大小限制"}
    reasons = security.scan_text(content)
    high = security.is_high_risk(reasons)
    if high:
        security.security_log(
            BASE_DIR, "BLOCKED_WRITE",
            "%s；原因：%s" % (path, "; ".join(high))
        )
        return {"ok": False, "error": "内容命中高危特征，拒绝写入"}
    target = os.path.realpath(os.path.abspath(path))
    roots = [
        os.path.realpath(os.path.abspath(folder))
        for folder in cfg["allowed_folders"]
    ]
    inside = False
    for root in roots:
        try:
            if target != root and os.path.commonpath([root, target]) == root:
                inside = True
                break
        except ValueError:
            continue
    if not inside:
        return {"ok": False, "error": "真实路径超出白名单"}
    parent = os.path.dirname(target)
    if not os.path.isdir(parent):
        return {"ok": False, "error": "目标文件夹不存在"}
    if_version = str(params.get("if_version", "") or "").lower()
    backup = None
    existed = os.path.lexists(target)
    if existed:
        if mode == "create":
            return {"ok": False, "error": "文件已存在，禁止自动覆盖"}
        if if_version:
            try:
                current_version = security.sha256_file(target)
            except Exception:
                return {"ok": False, "error": "无法校验当前文件版本，拒绝覆盖"}
            if current_version.lower() != if_version:
                return {"ok": False, "error": "文件已被修改，版本冲突，拒绝覆盖",
                        "current_version": current_version}
        try:
            backup = _trash_file(cfg, target)
        except Exception as e:
            return {"ok": False, "error": "覆盖前备份旧文件失败，拒绝写入"}
    tmp = target + ".tmp-%d" % os.getpid()
    try:
        with open(tmp, "x", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        if not existed and os.path.lexists(target):
            os.remove(tmp)
            return {"ok": False, "error": "文件已存在，禁止覆盖"}
        os.replace(tmp, target)
    except FileExistsError:
        try:
            os.remove(tmp)
        except Exception:
            pass
        return {"ok": False, "error": "文件已存在，禁止覆盖"}
    except Exception as e:
        try:
            os.remove(tmp)
        except Exception:
            pass
        return {"ok": False, "error": "创建文件失败: %s" % e}
    digest = security.sha256_bytes(encoded)
    result = {"ok": True, "path": target, "mode": mode,
              "bytes": len(encoded), "sha256": digest,
              "edit_version": digest}
    if backup:
        result["backup"] = backup
    return result


def do_run_python(params, cfg):
    path = params.get("path", "")
    timeout = int(params.get("timeout", 120))
    if not is_allowed(path, cfg["allowed_folders"]):
        return {"ok": False, "error": "路径不在白名单内: " + path}
    if not path.lower().endswith(".py"):
        return {"ok": False, "error": "只允许运行 .py 文件: " + path}
    if not os.path.isfile(path):
        return {"ok": False, "error": "脚本不存在: " + path}
    # 安全检查 1：文件扫描（禁扩名已在上面挡住，这里扫高危文本特征）
    ok, reasons = security.scan_file(path)
    if not ok:
        try:
            dest = security.quarantine(path, quarantine_dir(cfg))
        except Exception:
            dest = path + "（隔离失败）"
        security.security_log(BASE_DIR, "BLOCKED_RUN",
                              "拒绝运行并隔离: %s -> %s，原因：%s"
                              % (path, dest, "; ".join(reasons)))
        return {"ok": False, "error": "拒绝运行：脚本命中高危特征，已隔离到 %s：%s"
                % (dest, "; ".join(reasons))}
    if reasons:
        security.security_log(BASE_DIR, "SUSPICIOUS_RUN",
                              "运行脚本有可疑特征（仍运行，仅记录）: %s，原因：%s"
                              % (path, "; ".join(reasons)))
    # 安全检查 2：脚本哈希白名单 —— 哈希变了就拒绝，等用户批准
    hash_ok, status, hash_reasons = security.check_script_hash(path, HASHES_FILE)
    if not hash_ok:
        security.security_log(BASE_DIR, "HASH_CHANGED",
                              "%s，原因：%s" % (path, "; ".join(hash_reasons)))
        return {"ok": False, "error": "; ".join(hash_reasons)}
    if status == "first":
        security.security_log(BASE_DIR, "HASH_FIRST_RUN",
                              "%s，原因：%s" % (path, "; ".join(hash_reasons)))
        # 安全检查 3：首次运行的脚本，有 Defender 就让它先扫一遍
        found, code, note = defender_scan(path)
        security.security_log(BASE_DIR, "DEFENDER_SCAN", "%s：%s" % (path, note))
        if found and code == 2:
            return {"ok": False, "error": "Defender 发现威胁，已拒绝运行: " + path}
    try:
        proc = subprocess.run(
            [sys.executable, path],
            capture_output=True, text=True, timeout=timeout,
            cwd=os.path.dirname(os.path.abspath(path)))
        return {"ok": proc.returncode == 0, "returncode": proc.returncode,
                "stdout": proc.stdout[-4000:], "stderr": proc.stderr[-4000:]}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "脚本运行超时（%d 秒）: %s" % (timeout, path)}


def do_run_zwcad_script(params, cfg):
    """跑一个驱动中望的 .py 脚本。先确认中望已打开，否则返回中文错误，不崩溃。"""
    try:
        import win32com.client
        try:
            win32com.client.GetActiveObject("ZWCAD.Application")
        except Exception:
            return {"ok": False,
                    "error": "中望没有打开：请先在 Windows 上打开中望（开一张空白图别关），再发这个任务。"}
    except ImportError:
        return {"ok": False, "error": "缺少 pywin32，请先安装依赖：pip install pywin32"}
    return do_run_python(params, cfg)



# ---------------- v2 新增：回收站暂存区 ----------------

def trash_dir(cfg):
    """回收站暂存区：白名单第一个文件夹下的 .trash/（与 quarantine/ 并列）。"""
    return os.path.join(cfg["allowed_folders"][0], security.TRASH_DIRNAME)


def _trash_dest(cfg, original_path):
    """生成回收站暂存路径：.trash/<YYYYMMDD-HHMMSS>_<原文件名>，重名加 _1/_2。"""
    os.makedirs(trash_dir(cfg), exist_ok=True)
    base = os.path.basename(original_path)
    stamp = time.strftime("%Y%m%d_%H%M%S")
    dest = os.path.join(trash_dir(cfg), "%s_%s" % (stamp, base))
    if not os.path.exists(dest):
        return dest
    stem, ext = os.path.splitext(base)
    i = 1
    while True:
        cand = os.path.join(trash_dir(cfg), "%s_%s_%d%s" % (stamp, stem, i, ext))
        if not os.path.exists(cand):
            return cand
        i += 1


def _trash_file(cfg, path):
    """把一个文件移入回收站暂存区；成功后把 mtime 拨到现在，
    这样保留期从进站时间算（而不是按文件原来的修改时间）。返回暂存路径。"""
    dest = _trash_dest(cfg, path)
    shutil.move(path, dest)
    try:
        now = time.time()
        os.utime(dest, (now, now))
    except Exception:
        pass
    return dest


def _is_in_trash(path, cfg):
    try:
        tdir = os.path.abspath(trash_dir(cfg))
        return os.path.abspath(path).startswith(tdir + os.sep)
    except Exception:
        return False


def do_delete_file(params, cfg):
    """v2：删除文件 —— 不直接删，移入回收站暂存区（30 天内可 move_file 恢复）。"""
    path = params.get("path", "")
    if not is_allowed(path, cfg["allowed_folders"]):
        return {"ok": False, "error": "路径不在白名单内: " + path}
    if security.is_protected_filename(path):
        security.security_log(BASE_DIR, "BLOCKED_DELETE",
                              "拒绝删除桥自身文件: " + path)
        return {"ok": False, "error": "拒绝删除：桥自身文件，禁止删除 %s（自保清单）"
                % os.path.basename(path)}
    if _is_in_trash(path, cfg):
        return {"ok": False, "error": "文件已在回收站暂存区，请用 purge_trash 清理（不要重复删除）: " + path}
    if os.path.isdir(path):
        return {"ok": False, "error": "v2 只删文件，不删目录: " + path}
    if not os.path.isfile(path):
        return {"ok": False, "error": "文件不存在: " + path}
    try:
        dest = _trash_file(cfg, path)
    except Exception as e:
        return {"ok": False, "error": "移入回收站失败: %s" % e}
    audit("delete_file", path, True, "trashed=%s" % dest)
    return {"ok": True, "trashed": dest, "original": path}


def _check_file_move_params(src, dst, cfg, action):
    """move/copy 共用的参数检查。返回 None = 通过，否则返回错误 dict。"""
    for label, p in (("源", src), ("目标", dst)):
        if not is_allowed(p, cfg["allowed_folders"]):
            return {"ok": False, "error": "%s路径不在白名单内: %s" % (label, p)}
        if security.is_protected_filename(p):
            security.security_log(BASE_DIR, "BLOCKED_MOVE",
                                  "拒绝%s桥自身文件: %s" % (action, p))
            return {"ok": False, "error": "拒绝%s：桥自身文件，禁止%s %s（自保清单）"
                    % (action, action, os.path.basename(p))}
    if not os.path.isfile(src):
        return {"ok": False, "error": "源文件不存在（v2 只移动/复制文件）: " + src}
    if os.path.exists(dst):
        return {"ok": False, "error": "目标已存在，拒绝覆盖: " + dst}
    if security.is_blocked_filename(dst):
        return {"ok": False, "error": "拒绝%s：目标是禁止的扩展名 %s（安全策略）"
                % (action, os.path.splitext(dst)[1])}
    return None


def do_move_file(params, cfg):
    """v2：移动/改名文件。两端都须在白名单内；目标已存在拒绝；目标父目录不存在则自动建。
    从回收站恢复 = src 为暂存路径、dst 为原路径。"""
    src = params.get("src", "")
    dst = params.get("dst", "")
    err = _check_file_move_params(src, dst, cfg, "移动")
    if err:
        return err
    try:
        parent = os.path.dirname(os.path.abspath(dst))
        if parent:
            os.makedirs(parent, exist_ok=True)
        shutil.move(src, dst)
    except Exception as e:
        return {"ok": False, "error": "移动失败: %s" % e}
    size = os.path.getsize(dst)
    audit("move_file", src, True, "dst=%s bytes=%d" % (dst, size))
    return {"ok": True, "src": src, "dst": dst, "bytes": size}


def do_copy_file(params, cfg):
    """v2：复制文件（源文件不动）。规则同 move_file；>5MB 拒绝。"""
    src = params.get("src", "")
    dst = params.get("dst", "")
    err = _check_file_move_params(src, dst, cfg, "复制")
    if err:
        return err
    if os.path.getsize(src) > security.MAX_READ_BYTES:
        return {"ok": False, "error": "文件超过 5MB，不复制: " + src}
    try:
        parent = os.path.dirname(os.path.abspath(dst))
        if parent:
            os.makedirs(parent, exist_ok=True)
        shutil.copy2(src, dst)
    except Exception as e:
        return {"ok": False, "error": "复制失败: %s" % e}
    size = os.path.getsize(dst)
    audit("copy_file", src, True, "dst=%s bytes=%d" % (dst, size))
    return {"ok": True, "src": src, "dst": dst, "bytes": size}


def do_purge_trash(params, cfg):
    """v2：清理回收站暂存区 —— 全桥唯一允许真删的入口，且只删 .trash/ 内超期的文件。
    older_than_days 默认取配置 trash_retention_days（默认 30）；传 0 表示全部清掉。"""
    days = params.get("older_than_days", None)
    if days is None:
        days = int(cfg.get("trash_retention_days",
                           security.TRASH_RETENTION_DAYS_DEFAULT))
    try:
        days = int(days)
    except Exception:
        return {"ok": False, "error": "older_than_days 必须是整数天数: %r"
                % (params.get("older_than_days"),)}
    if days < 0:
        return {"ok": False, "error": "older_than_days 不能为负数"}
    tdir = trash_dir(cfg)
    if not os.path.isdir(tdir):
        return {"ok": True, "purged": [], "days": days,
                "note": "回收站暂存区不存在，无事可做"}
    cutoff = time.time() - days * 86400
    purged = []
    for name in sorted(os.listdir(tdir)):
        full = os.path.join(tdir, name)
        if not os.path.isfile(full):
            continue
        try:
            if os.path.getmtime(full) < cutoff:
                os.remove(full)
                purged.append(full)
        except Exception as e:
            security.security_log(BASE_DIR, "PURGE_FAILED",
                                  "%s 清理失败: %s" % (full, e))
    audit("purge_trash", tdir, True, "days=%d purged=%d" % (days, len(purged)))
    return {"ok": True, "purged": purged, "days": days}


# ---------------- v2 新增：跑程序 ----------------

def _clean_env_for_app():
    """启动子进程前清掉敏感环境变量（以 TOKEN/SECRET/KEY 结尾的变量一律不继承）。"""
    bad_suffixes = ("TOKEN", "SECRET", "KEY")
    return {k: v for k, v in os.environ.items()
            if not k.upper().endswith(bad_suffixes)}


def do_run_app(params, cfg):
    """v2：跑一个白名单程序。app 必须是配置 allowed_apps 里的 key；
    args 只允许「打开文件/网址/纯数字实参」三类；shell=False 写死；默认不等待。"""
    app = params.get("app", "")
    args = params.get("args", []) or []
    wait = bool(params.get("wait", False))
    try:
        timeout = int(params.get("timeout", 30))
    except Exception:
        timeout = 30
    timeout = max(1, min(timeout, 300))
    if not isinstance(app, str) or not app:
        return {"ok": False, "error": "run_app 需要 app 程序名（白名单里的 key）"}
    allowed_apps = cfg.get("allowed_apps") or {}
    if not isinstance(allowed_apps, dict) or app not in allowed_apps:
        return {"ok": False, "error": "程序不在白名单内: " + str(app)}
    exe = allowed_apps[app]
    if not isinstance(exe, str) or not exe:
        return {"ok": False, "error": "白名单里 %s 的路径不对: %r" % (app, exe)}
    if security.is_shell_program(exe):
        security.security_log(BASE_DIR, "BLOCKED_RUN_APP",
                              "拒绝启动 shell 类程序: %s -> %s" % (app, exe))
        return {"ok": False, "error": "拒绝启动：shell 类程序永不进白名单: " + str(app)}
    if not os.path.isfile(exe):
        return {"ok": False, "error": "程序路径不存在（未安装或路径不对）: " + exe}
    reasons = security.scan_app_args(args)
    if reasons:
        security.security_log(BASE_DIR, "BLOCKED_RUN_APP",
                              "%s 参数被拒: %s" % (app, "; ".join(reasons)))
        return {"ok": False, "error": "参数被拒： " + "; ".join(reasons)}
    for a in args:
        if security.is_http_url(a):
            err = security.check_url_arg(a)
            if err:
                return {"ok": False, "error": err}
        elif re.fullmatch(r"\d+", a):
            # 纯数字实参（如 sleep 的秒数）：无路径、无元字符，放行。
            continue
        else:
            if not is_allowed(a, cfg["allowed_folders"]):
                return {"ok": False, "error": "参数文件不在白名单内: " + a}
            if not os.path.isfile(a):
                return {"ok": False, "error": "参数文件不存在: " + a}
    try:
        if wait:
            proc = subprocess.run(
                [exe] + list(args), shell=False, env=_clean_env_for_app(),
                capture_output=True, text=True, errors="replace", timeout=timeout)
            out = (proc.stdout or "")[-2000:]
            err = (proc.stderr or "")[-2000:]
            audit("run_app", exe, proc.returncode == 0,
                  "app=%s wait returncode=%d args=%s"
                  % (app, proc.returncode, " ".join(args)[:150]))
            return {"ok": proc.returncode == 0, "app": app,
                    "returncode": proc.returncode,
                    "stdout_tail": out, "stderr_tail": err}
        proc = subprocess.Popen(
            [exe] + list(args), shell=False, env=_clean_env_for_app(),
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
        audit("run_app", exe, True, "app=%s pid=%d args=%s"
              % (app, proc.pid, " ".join(args)[:150]))
        return {"ok": True, "app": app, "pid": proc.pid, "exe": exe}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "程序运行超时（%d 秒）已终止: %s" % (timeout, app)}
    except Exception as e:
        return {"ok": False, "error": "启动程序失败: %s" % e}


def do_run_sw_script(params, cfg):
    """v2：跑一个驱动 SolidWorks 的 .py 脚本（与 run_zwcad_script 对等）。
    先确认 SolidWorks 已打开，否则返回中文错误，不崩溃。"""
    try:
        import win32com.client
        try:
            win32com.client.GetActiveObject("SldWorks.Application")
        except Exception:
            return {"ok": False,
                    "error": "SolidWorks 没有打开：请先在 Windows 上打开 SolidWorks（开一张空白零件别关），再发这个任务。"}
    except ImportError:
        return {"ok": False, "error": "缺少 pywin32，请先安装依赖：pip install pywin32"}
    return do_run_python(params, cfg)


# ---------------- v2：GUI 加固 ----------------

def _gui_rect_store(rect):
    """记下最近确认的窗口矩形（绝对像素）。"""
    global _LAST_GUI_RECT
    _LAST_GUI_RECT = {"rect": rect, "ts": time.time()}


def _gui_rect_check(x, y):
    """点击前校验：坐标必须落在最近确认的前台窗口矩形内，且矩形未超过 10 分钟。
    返回 None = 通过，否则返回错误 dict。"""
    rect = _LAST_GUI_RECT["rect"]
    if rect is None:
        return {"ok": False,
                "error": "点之前请先用 get_window 确认前台窗口位置（不知道窗口在哪，不敢点）"}
    if time.time() - _LAST_GUI_RECT["ts"] > GUI_RECT_MAX_AGE_SECONDS:
        return {"ok": False,
                "error": "窗口位置信息已超过 10 分钟，请重新 get_window 再点"}
    x0, y0, x1, y1 = rect
    if not (x0 <= x < x1 and y0 <= y < y1):
        return {"ok": False,
                "error": "坐标 (%s, %s) 不在最近确认的前台窗口内（%d,%d-%d,%d），"
                         "请先 get_window 确认窗口位置" % (x, y, x0, y0, x1, y1)}
    return None


def _type_text_sensitive(text):
    """打字内容是否疑似含密码/密钥类敏感词。返回命中的词或 None。"""
    low = text.lower()
    for w in TYPE_BLOCKED_WORDS:
        if w in low or w in text:
            return w
    return None


def do_screenshot(params, cfg):
    """v2：用 screen.py 截屏，图片缩到最长边 1280 存 JPG。

    除了返回本地路径，还把图片 base64 一起回传（<=700KB 才带，
    太大就不带，只留本地文件），这样远端不用再跑一次下载就能看到图。
    v2 改动：截屏统一存到白名单内 screenshots/ 子文件夹（不再散落工作区根目录）；
    全屏截屏后刷新点击校验用的窗口矩形。
    """
    blocked = gui_guard()
    if blocked:
        return blocked
    try:
        import screen
    except ImportError as e:
        return {"ok": False, "error": "读不到 screen.py: %s" % e}
    folder = os.path.join(cfg["allowed_folders"][0], security.SCREENSHOTS_DIRNAME)
    try:
        os.makedirs(folder, exist_ok=True)
    except Exception as e:
        return {"ok": False, "error": "建 screenshots 文件夹失败: %s" % e}
    result = screen.screenshot(folder, window=params.get("window") or None)
    if not result.get("ok"):
        return result
    result["saved_path"] = result["path"]
    if not params.get("window"):
        # 全屏截屏：刷新点击校验矩形为整个屏幕。窗口截屏不刷新
        #（screen.py 不返回窗口的绝对坐标，agent 无法知道矩形在哪——
        #  点窗口里的位置请先 get_window）。
        try:
            w, h = screen.get_screen_size()
            _gui_rect_store((0, 0, int(w), int(h)))
        except Exception:
            pass
    if result.get("size_bytes", 0) <= MAX_BASE64_BYTES:
        try:
            import base64
            with open(result["path"], "rb") as f:
                result["image_base64"] = base64.b64encode(f.read()).decode("ascii")
        except Exception as e:
            result["image_base64"] = None
            result["note"] = "图片回传失败（本地文件还在）: %s" % e
    else:
        result["note"] = "图片 %d 字节太大，没随结果回传；请用 read_file_base64 分段取，或直接在电脑上看 %s" % (
            result["size_bytes"], result["path"])
    audit("screenshot", result["path"], True,
          "window=%s %dx%d gui=1" % (result.get("window", ""), result["width"], result["height"]))
    return result


def do_read_file_base64(params, cfg):
    """读一个白名单内的二进制文件（截屏 JPG 等），base64 回传。<=700KB 才给。"""
    path = params.get("path", "")
    if not is_allowed(path, cfg["allowed_folders"]):
        return {"ok": False, "error": "路径不在白名单内: " + path}
    if not os.path.isfile(path):
        return {"ok": False, "error": "文件不存在: " + path}
    size = os.path.getsize(path)
    if size > MAX_BASE64_BYTES:
        return {"ok": False, "error": "文件 %d 字节，超过 base64 回传上限 %d 字节" % (size, MAX_BASE64_BYTES)}
    try:
        import base64
        with open(path, "rb") as f:
            data = base64.b64encode(f.read()).decode("ascii")
    except Exception as e:
        return {"ok": False, "error": "读取失败: %s" % e}
    digest = security.sha256_file(path)
    return {"ok": True, "path": path, "size_bytes": size, "data_base64": data,
            "sha256": digest, "edit_version": digest}


def _gui_handler(fn_name, params, cfg):
    """GUI 任务通用入口：先过开关，再调 screen.py 的同名函数。"""
    blocked = gui_guard()
    if blocked:
        return blocked
    try:
        import screen
    except ImportError as e:
        return {"ok": False, "error": "读不到 screen.py: %s" % e}
    fn = getattr(screen, fn_name, None)
    if fn is None:
        return {"ok": False, "error": "screen.py 里没有 %s" % fn_name}
    try:
        return fn(**params)
    except ValueError as e:
        return {"ok": False, "error": str(e)}
    except RuntimeError as e:
        return {"ok": False, "error": str(e)}
    except Exception as e:
        return {"ok": False, "error": "GUI 操作失败: %s" % e}


def do_click(params, cfg):
    blocked = gui_guard()
    if blocked:
        return blocked
    if "x" not in params or "y" not in params:
        return {"ok": False, "error": "click 需要 x 和 y 两个数字（屏幕像素坐标）"}
    rect_err = _gui_rect_check(params["x"], params["y"])
    if rect_err:
        return rect_err
    result = _gui_handler("click", {"x": params["x"], "y": params["y"]}, cfg)
    audit("click", "", result.get("ok", False),
          "x=%s y=%s gui=1" % (params["x"], params["y"]))
    return result


def do_double_click(params, cfg):
    blocked = gui_guard()
    if blocked:
        return blocked
    if "x" not in params or "y" not in params:
        return {"ok": False, "error": "double_click 需要 x 和 y 两个数字（屏幕像素坐标）"}
    rect_err = _gui_rect_check(params["x"], params["y"])
    if rect_err:
        return rect_err
    result = _gui_handler("double_click", {"x": params["x"], "y": params["y"]}, cfg)
    audit("double_click", "", result.get("ok", False),
          "x=%s y=%s gui=1" % (params["x"], params["y"]))
    return result


def do_type_text(params, cfg):
    text = params.get("text", "")
    if not isinstance(text, str) or not text:
        return {"ok": False, "error": "type_text 需要 text 文字（不能为空）"}
    hit = _type_text_sensitive(text)
    if hit:
        security.security_log(BASE_DIR, "BLOCKED_TYPE",
                              "打字内容疑似含敏感词 %r，已拒绝" % hit)
        return {"ok": False,
                "error": "打字内容疑似包含密码/密钥类敏感词，已拒绝（密码请自己手输）"}
    result = _gui_handler("type_text", {"text": text}, cfg)
    try:
        import screen
        preview = screen.log_preview(text)
    except Exception:
        preview = "(%d chars)" % len(text)
    audit("type_text", "", result.get("ok", False), preview + " gui=1")
    return result


def do_press_key(params, cfg):
    key = params.get("key", "")
    if not isinstance(key, str) or not key:
        return {"ok": False, "error": "press_key 需要 key 按键名，例如 Enter / Esc / Ctrl+S"}
    result = _gui_handler("press_key", {"name": key}, cfg)
    audit("press_key", "", result.get("ok", False), "key=%s gui=1" % key)
    return result


def do_get_window(params, cfg):
    blocked = gui_guard()
    if blocked:
        return blocked
    try:
        import screen
    except ImportError as e:
        return {"ok": False, "error": "读不到 screen.py: %s" % e}
    try:
        result = screen.get_foreground_window()
    except Exception as e:
        return {"ok": False, "error": "取前台窗口失败: %s" % e}
    if result.get("ok") and result.get("width", 0) > 0 and result.get("height", 0) > 0:
        x, y = result.get("x", 0), result.get("y", 0)
        _gui_rect_store((x, y, x + result["width"], y + result["height"]))
    audit("get_window", "", result.get("ok", False),
          "title=%s gui=1" % result.get("title", ""))
    return result


def do_stat_file(params, cfg):
    path = params.get("path", "")
    if not is_allowed(path, cfg["allowed_folders"]):
        return {"ok": False, "error": "路径不在白名单内: " + path}
    if not os.path.exists(path):
        return {"ok": False, "error": "路径不存在: " + path}
    st = os.stat(path)
    result = {"ok": True, "path": path, "is_dir": os.path.isdir(path),
              "size_bytes": st.st_size if os.path.isfile(path) else 0,
              "mtime": st.st_mtime}
    if os.path.isfile(path) and st.st_size <= 32 * 1024 * 1024:
        digest = security.sha256_file(path)
        result["sha256"] = digest
        result["edit_version"] = digest
    return result


def do_search_files(params, cfg):
    """Filename-only search inside whitelist roots. No content search."""
    query = str(params.get("query", "")).strip().lower()
    if not query:
        return {"ok": False, "error": "search_files 需要 query 文件名关键词"}
    try:
        limit = int(params.get("limit", 100))
    except Exception:
        limit = 100
    limit = max(1, min(limit, 200))
    roots = cfg.get("allowed_folders") or []
    requested_root = params.get("path", "")
    if requested_root:
        if not is_allowed(requested_root, roots):
            return {"ok": False, "error": "路径不在白名单内: " + str(requested_root)}
        roots = [requested_root]
    skip_dirs = {security.TRASH_DIRNAME, "quarantine", security.SCREENSHOTS_DIRNAME,
                 "__pycache__", ".git"}
    results = []
    deadline = time.time() + 8
    for root in roots:
        if not os.path.isdir(root):
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            if time.time() > deadline or len(results) >= limit:
                break
            dirnames[:] = [d for d in dirnames if d not in skip_dirs]
            for name in filenames:
                if query in name.lower():
                    full = os.path.join(dirpath, name)
                    try:
                        size = os.path.getsize(full)
                    except Exception:
                        size = 0
                    results.append({"name": name, "path": full, "size_bytes": size})
                    if len(results) >= limit:
                        break
        if len(results) >= limit:
            break
    return {"ok": True, "query": query, "count": len(results), "items": results}


HANDLERS = {
    "list_dir": do_list_dir,
    "stat_file": do_stat_file,
    "search_files": do_search_files,
    "read_file": do_read_file,
    "read_file_base64": do_read_file_base64,
    "write_file": do_write_file,
    "run_python": do_run_python,
    "run_zwcad_script": do_run_zwcad_script,
    "run_sw_script": do_run_sw_script,
    "run_app": do_run_app,
    "delete_file": do_delete_file,
    "move_file": do_move_file,
    "copy_file": do_copy_file,
    "purge_trash": do_purge_trash,
    "screenshot": do_screenshot,
    "click": do_click,
    "double_click": do_double_click,
    "type_text": do_type_text,
    "press_key": do_press_key,
    "get_window": do_get_window,
}


def execute_job(job, cfg):
    job_type = job.get("type", "")
    params = job.get("params", {}) or {}
    handler = HANDLERS.get(job_type)
    if not handler:
        return {"ok": False, "error": "不支持的任务类型: " + job_type}
    try:
        result = handler(params, cfg)
    except Exception as e:
        result = {"ok": False, "error": "执行出错: %s\n%s" % (e, traceback.format_exc()[-1000:])}
    audit(job_type, params.get("path", ""), result.get("ok", False),
          str(result.get("error", ""))[:200])
    return result


def main():
    print("muse-bridge Windows agent v0.4")
    try:
        cfg = load_config()
    except Exception as e:
        print("读不到 bridge_config.json: %s" % e)
        print("请先复制 bridge_config.json，填好 relay_url 和 token。")
        return
    relay = cfg["relay_url"].rstrip("/")
    token = cfg["token"]
    interval = float(cfg.get("poll_interval_seconds", 2))
    if token == "CHANGE_ME":
        print("警告: token 还是默认的 CHANGE_ME，请先改掉，否则中转会拒绝。")
    print("中转: %s  轮询间隔: %s 秒  白名单: %s" % (relay, interval, cfg["allowed_folders"]))
    print("杀开关: 在本文件夹新建 STOP.txt 即可立即停止 agent。Ctrl+C 也可以停。")
    print("安全: security.log 记录安全事件；可疑文件隔离到 %s" % quarantine_dir(cfg))
    print("v2: 文件自由（回收站 %s）/跑程序（白名单 %d 个）已启用；"
          "GUI 仍需 gui_enabled.txt。"
          % (trash_dir(cfg), len(cfg.get("allowed_apps") or {})))
    print("GUI v0.3: %s（删掉 gui_enabled.txt 立刻停用）"
          % ("已启用" if gui_enabled() else "未启用，请在 bridge 文件夹新建 gui_enabled.txt 开启"))
    snapshot = {}
    while True:
        if os.path.exists(STOP_FILE):
            print("检测到 STOP.txt，agent 已停止。删掉 STOP.txt 后重新启动。")
            return
        try:
            found = scan_work_folder(cfg, snapshot)
            if found:
                print("安全：工作文件夹新增 %d 个文件，可疑项见 security.log" % found)
        except Exception as e:
            print("工作文件夹安全扫描出错: %s" % e)
        try:
            data = http_get(relay + "/job", token)
            job = data.get("job")
            if job:
                print("[%s] 收到任务 %s (%s)" % (time.strftime("%H:%M:%S"), job["id"], job["type"]))
                result = execute_job(job, cfg)
                http_post(relay + "/result", {"token": token, "id": job["id"], "result": result})
                print("  结果已回传，ok=%s" % result.get("ok"))
        except urllib.error.URLError as e:
            print("连不上中转 (%s)，%s 秒后重试" % (e, interval))
        except Exception as e:
            print("轮询出错: %s" % e)
        time.sleep(interval)


if __name__ == "__main__":
    main()
