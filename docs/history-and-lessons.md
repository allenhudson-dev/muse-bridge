# 桥演进与教训 / Bridge evolution and lessons

- The earliest bridge: relay listening on 8765, token auth, Windows agent polling every 2 s; the whitelist was a single working folder.
- v2 converged the token source to one single file, `bridge_config.json`, fixing the old problem of two token sources disagreeing and random 401s.
- v2.1 lesson: binding only the Tailscale IP breaks the agent's loopback polling (the agent's `relay_url` defaults to `http://127.0.0.1:8765`). Now the default binds only `127.0.0.1`; remote access goes through Tailscale Serve, or set `BRIDGE_HOST` explicitly.
- v2.3 upgrade: token hash verification (the config may store only the sha256), redacted audit logs (`audit.jsonl`, no tokens recorded), version-guarded writes (`if_version` conditional writes), atomic writes, file status (`stat_file`) and filename search (`search_files`).
- Lesson: when auth fails, first check the length/fingerprint of the token the client actually sent before suspecting the other side; pass secrets via environment variables or temp files, never via stdin heredocs.
- Lesson: the bridge's `write_file` is text mode and may convert CRLF; for deploying code, upload base64, decode on the PC, and compare hashes.
- Lesson: script hash whitelist — a script whose content changed gets refused; use a new filename for edits.

- 最早的桥：relay 监听 8765、token 认证、Windows agent 每 2 秒轮询；白名单是一个工作文件夹。
- v2 把 token 来源收敛到 `bridge_config.json` 这一个文件，解决了双来源 token 对不上、动不动报 401 的问题。
- v2.1 教训：只绑 Tailscale IP 会断掉 agent 的 loopback 轮询（agent 的 `relay_url` 默认是 `http://127.0.0.1:8765`）。现在默认只绑 `127.0.0.1`，远程访问走 Tailscale Serve，或用 `BRIDGE_HOST` 环境变量显式指定。
- v2.3 升级：令牌哈希校验（配置里可只存 sha256）、脱敏审计日志（`audit.jsonl`，不记 token）、文件版本防覆盖（`if_version` 条件写入）、原子写入、文件状态（`stat_file`）和按文件名搜索（`search_files`）。
- 经验：鉴权失败先确认客户端实际发出的 token 长度/指纹自查；传密钥用环境变量或临时文件，不要用 stdin 给 heredoc 传。
- 经验：桥 `write_file` 是文本模式，可能转换 CRLF；部署代码用 base64 上传、PC 侧解码、哈希比对。
- 经验：脚本哈希白名单——改过内容的脚本会被拒绝运行，改脚本请用新文件名。
