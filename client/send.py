"""Tiny client for muse-bridge.

Token comes from env BRIDGE_TK (never hardcode it here).
Relay address comes from env BRIDGE_URL (default http://127.0.0.1:8765;
for a remote Windows PC use its Tailscale address, e.g.
http://<TAILSCALE_IP>:8765).
The remote work folder comes from env BRIDGE_WORK_DIR
(default D:\\muse-bridge\\shared_work).

Usage:
  send.py health
  send.py list
  send.py write <local_file> <remote_name> [--mode overwrite] [--if-version SHA256]
  send.py stat <remote_name>
  send.py search <filename_keyword> [limit]
  send.py run <remote_py_name> [timeout_s]
  send.py read64 <remote_name> <local_out>
  send.py delete <remote_name>
  send.py move <src_remote_name> <dst_remote_name>
  send.py copy <src_remote_name> <dst_remote_name>
  send.py purge_trash [older_than_days]
  send.py run_app <app> [args...] [--wait] [--timeout N]
  send.py wait <job_id> [limit_s]

Notes:
  write defaults to mode=create (existing file is refused, no silent
  overwrite); delete only moves the file into .trash/ (30-day retention);
  move/copy refuse an existing destination; run_app only starts programs
  in the bridge's allowed_apps list.
"""
import base64
import json
import os
import sys
import time
import urllib.parse
import urllib.request

BASE = os.environ.get("BRIDGE_URL", "http://127.0.0.1:8765")
TK = os.environ.get("BRIDGE_TK", "")
if not TK:
    print("BRIDGE_TK is required: export BRIDGE_TK='<token from bridge_config.json>'")
    sys.exit(2)
WORK = os.environ.get("BRIDGE_WORK_DIR", r"D:\muse-bridge\shared_work")

USAGE = __doc__


def submit(job_type, params):
    # relay protocol: FLAT body {"token", "type", "params"}
    data = json.dumps({"token": TK, "type": job_type, "params": params}).encode()
    req = urllib.request.Request(BASE + "/job", data=data,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read())["id"]


def wait(jid, limit=240):
    t0 = time.time()
    while time.time() - t0 < limit:
        url = BASE + "/result/" + jid + "?" + urllib.parse.urlencode({"token": TK})
        with urllib.request.urlopen(url, timeout=30) as r:
            d = json.loads(r.read())
        if d.get("status") not in ("pending", "dispatched"):
            return d
        time.sleep(2)
    return {"status": "timeout", "id": jid}


def main():
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help", "help"):
        print(USAGE)
        return
    cmd = sys.argv[1]
    if cmd == "health":
        with urllib.request.urlopen(BASE + "/health", timeout=15) as r:
            print(r.status, r.read()[:200])
    elif cmd == "list":
        print(json.dumps(wait(submit("list_dir", {"path": WORK})),
                         ensure_ascii=False))
    elif cmd == "write":
        local, name = sys.argv[2], sys.argv[3]
        mode = "create"
        if_version = ""
        i = 4
        while i < len(sys.argv):
            if sys.argv[i] == "--mode" and i + 1 < len(sys.argv):
                mode = sys.argv[i + 1]
                i += 2
            elif sys.argv[i] == "--if-version" and i + 1 < len(sys.argv):
                if_version = sys.argv[i + 1]
                i += 2
            else:
                print("unknown write option: " + sys.argv[i])
                sys.exit(2)
        if mode not in ("create", "overwrite"):
            print("write --mode must be create or overwrite")
            sys.exit(2)
        with open(local, encoding="utf-8") as f:
            content = f.read()
        params = {"path": WORK + "\\" + name, "content": content,
                  "mode": mode}
        if if_version:
            params["if_version"] = if_version
        jid = submit("write_file", params)
        print(json.dumps(wait(jid), ensure_ascii=False))
    elif cmd == "stat":
        name = sys.argv[2]
        jid = submit("stat_file", {"path": WORK + "\\" + name})
        print(json.dumps(wait(jid), ensure_ascii=False))
    elif cmd == "search":
        query = sys.argv[2]
        limit = int(sys.argv[3]) if len(sys.argv) > 3 else 100
        jid = submit("search_files", {"path": WORK, "query": query,
                                      "limit": limit})
        print(json.dumps(wait(jid), ensure_ascii=False))
    elif cmd == "delete":
        name = sys.argv[2]
        jid = submit("delete_file", {"path": WORK + "\\" + name})
        print(json.dumps(wait(jid), ensure_ascii=False))
    elif cmd == "move":
        src, dst = sys.argv[2], sys.argv[3]
        jid = submit("move_file",
                     {"src": WORK + "\\" + src, "dst": WORK + "\\" + dst})
        print(json.dumps(wait(jid), ensure_ascii=False))
    elif cmd == "copy":
        src, dst = sys.argv[2], sys.argv[3]
        jid = submit("copy_file",
                     {"src": WORK + "\\" + src, "dst": WORK + "\\" + dst})
        print(json.dumps(wait(jid), ensure_ascii=False))
    elif cmd == "purge_trash":
        days = int(sys.argv[2]) if len(sys.argv) > 2 else 30
        jid = submit("purge_trash", {"older_than_days": days})
        print(json.dumps(wait(jid), ensure_ascii=False))
    elif cmd == "run_app":
        app = sys.argv[2]
        args, wait_flag, timeout = [], False, 30
        i = 3
        while i < len(sys.argv):
            a = sys.argv[i]
            if a == "--wait":
                wait_flag = True
            elif a == "--timeout" and i + 1 < len(sys.argv):
                timeout = int(sys.argv[i + 1])
                i += 1
            else:
                args.append(a)
            i += 1
        jid = submit("run_app",
                     {"app": app, "args": args,
                      "wait": wait_flag, "timeout": timeout})
        print(json.dumps(wait(jid, timeout + 60), ensure_ascii=False))
    elif cmd == "run":
        name = sys.argv[2]
        timeout = int(sys.argv[3]) if len(sys.argv) > 3 else 300
        jid = submit("run_python",
                     {"path": WORK + "\\" + name, "timeout": timeout})
        print(json.dumps(wait(jid, timeout + 60), ensure_ascii=False))
    elif cmd == "wait":
        jid = sys.argv[2]
        limit = int(sys.argv[3]) if len(sys.argv) > 3 else 240
        print(json.dumps(wait(jid, limit), ensure_ascii=False))
    elif cmd == "read64":
        name, out = sys.argv[2], sys.argv[3]
        jid = submit("read_file_base64", {"path": WORK + "\\" + name})
        d = wait(jid)
        if d.get("status") == "done":
            raw = base64.b64decode(d["result"]["data_base64"])
            with open(out, "wb") as f:
                f.write(raw)
            print("wrote", out, len(raw), "bytes; remote size:",
                  d["result"]["size_bytes"])
        else:
            print(json.dumps(d, ensure_ascii=False))
    else:
        print("unknown command", cmd)
        print(USAGE)
        sys.exit(2)


if __name__ == "__main__":
    main()
