#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Muse 与 kyky WebSocket 消息服务 — 服务端（单进程，Python 3.12 标准库，无第三方依赖）

设计来源：~/workspace/goals/muse-kyky-websocket-message-service/files/
         muse-kyky-websocket-design/muse-kyky-websocket-design.pdf（v4）

一个进程同时提供：
  * wss WebSocket（/ws）：两边桥接客户端的长连接
  * HTTPS 文件上传 / 下载（/api/files/...）
  * JSON API 与 Web 控制台（/api/...、/）
数据库：SQLite 单文件；文件：服务端文件区按 file_id 存放。

安全要点（见设计第 9 节）：不做端到端加密，只用 TLS；正文存明文，
密码 / 密钥 / 完整卡号 / 银行账号一律不进系统；日志只记编号不记正文和令牌。
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import signal
import sqlite3
import ssl
import struct
import sys
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

VERSION = "1.1.5"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
BODY_MAX_BYTES = 64 * 1024  # 单条正文上限 64KB（设计第 3 节）

# 敏感内容提醒用（设计第 9 节）：只标红提醒，不删除。
SENSITIVE_PATTERNS = [
    re.compile(r"(?i)\b(password|passwd|pwd)\s*[:=]\s*\S+"),
    re.compile(r"(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*\S+"),
    re.compile(r"\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}"),  # 16 位数字串（疑似卡号）
    re.compile(r"(?i)\b\d{6,11}\s*银行"),
]
# 文件上传黑名单：可执行与脚本类一律不收（设计第 7 节）
BLOCKED_EXTS = {".exe", ".sh", ".bat", ".com", ".scr", ".ps1", ".py", ".js",
                ".vbs", ".msi", ".apk", ".jar", ".php", ".pl", ".rb", ".dll", ".so"}

# 任务状态机（设计第 6 节）：数字越大越“往前”，避免状态倒退。
STATUS_RANK = {"created": 0, "sent": 1, "delivered": 2, "received": 3,
               "in_progress": 4, "waiting_question": 4, "completed": 5,
               "failed": 5, "cancelled": 5}
# 消息类型 -> 任务状态
TYPE_TO_STATUS = {"task": "sent", "eta": "in_progress", "progress": "in_progress",
                  "result": "completed", "question": "waiting_question",
                  "received": "received", "ack": "delivered"}


# ---------------------------------------------------------------- 工具函数
def utcnow():
    return datetime.now(timezone.utc)


def utcnow_iso():
    return utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(s):
    try:
        return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return utcnow()


def uuid7():
    """UUIDv7：48 位毫秒时间戳 + 版本 7 + 62 位随机数（标准库实现）。"""
    ms = int(time.time() * 1000)
    rand = secrets.randbits(62)
    # 128 位：时间戳(48) | 版本(4)=0111 | 随机高位(12) | 变体(2)=10 | 随机低位(62)
    value = (ms << 80) | (7 << 76) | ((rand >> 50) << 64) | (0b10 << 62) | (rand & ((1 << 62) - 1))
    return str(uuid.UUID(int=value))


def is_flagged(body):
    """正文疑似敏感内容则标红（只提醒，不删除）。"""
    if not body:
        return False
    return any(p.search(body) for p in SENSITIVE_PATTERNS)


def hash_password(password, salt_hex=None):
    """PBKDF2-HMAC-SHA256，20 万次迭代。返回 (salt_hex, hash_hex)。"""
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return salt.hex(), dk.hex()


def verify_password(password, salt_hex, hash_hex):
    _, dk = hash_password(password, salt_hex)
    return hmac.compare_digest(dk, hash_hex)


def log(*args):
    """只记编号与操作，不记正文、令牌和密码。"""
    print(f"[{utcnow_iso()}]", *args, flush=True)


# ---------------------------------------------------------------- 配置
PLACEHOLDER_MARKERS = ("CHANGE_ME", "PLACEHOLDER", "TODO", "xxx")


def load_config(path):
    with open(path, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    for key in ("host", "port", "cert_file", "key_file", "db_path",
                "files_dir", "backup_dir", "tokens", "console_users"):
        if key not in cfg:
            raise SystemExit(f"配置缺少字段：{key}")
    for who, tok in cfg["tokens"].items():
        if not tok or len(tok) < 16 or any(m in tok for m in PLACEHOLDER_MARKERS):
            raise SystemExit(f"令牌无效或仍是占位值（{who}），拒绝启动。请用 setup_config.py 生成。")
    if set(cfg["tokens"]) != {"muse", "kyky"}:
        raise SystemExit("tokens 必须恰好是 muse 与 kyky 各一个。")
    if not cfg["console_users"]:
        raise SystemExit("至少要有一个控制台账号。")
    for u in cfg["console_users"]:
        if not u.get("password_hash_hex") or not u.get("salt_hex"):
            raise SystemExit(f"控制台账号 {u.get('username')} 没有密码哈希，拒绝启动。")
    for p in (cfg["cert_file"], cfg["key_file"]):
        if not os.path.exists(p):
            raise SystemExit(f"证书文件不存在：{p}")
    cfg.setdefault("retention_days", 90)
    cfg.setdefault("file_quota_bytes", 2 * 1024 ** 3)
    cfg.setdefault("file_max_bytes", 50 * 1024 ** 2)
    return cfg


# ---------------------------------------------------------------- 数据库
SCHEMA = """
CREATE TABLE IF NOT EXISTS messages (
    server_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL,
    msg_id TEXT UNIQUE NOT NULL,
    from_id TEXT NOT NULL,
    to_id TEXT NOT NULL,
    type TEXT NOT NULL,
    body TEXT NOT NULL DEFAULT '',
    files_json TEXT NOT NULL DEFAULT '[]',
    reply_to TEXT,
    created_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'sent'
);
CREATE TABLE IF NOT EXISTS tasks (
    task_id TEXT PRIMARY KEY,
    title TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'created',
    eta TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS files (
    file_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    filename TEXT NOT NULL,
    size INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    uploaded_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    path TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_task ON messages(task_id, server_seq);
CREATE INDEX IF NOT EXISTS idx_messages_to ON messages(to_id, server_seq);
CREATE INDEX IF NOT EXISTS idx_tasks_updated ON tasks(updated_at);
"""


class Store:
    """SQLite 访问：每次操作新建连接，全局一把锁串行化（消息量每天几十条，够用）。"""

    def __init__(self, db_path):
        self.db_path = db_path
        os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
        self.lock = threading.RLock()
        with self._conn() as c:
            c.executescript(SCHEMA)
            c.execute("INSERT OR IGNORE INTO settings(key, value) VALUES('retention_days', '90')")

    def _conn(self):
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    # -- 设置 --
    def get_retention_days(self, default=90):
        with self.lock, self._conn() as c:
            row = c.execute("SELECT value FROM settings WHERE key='retention_days'").fetchone()
        try:
            return int(row["value"]) if row else default
        except ValueError:
            return default

    def set_retention_days(self, days):
        with self.lock, self._conn() as c:
            c.execute("INSERT INTO settings(key, value) VALUES('retention_days', ?) "
                      "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (str(days),))

    # -- 审计 --
    def audit(self, actor, action, detail=""):
        with self.lock, self._conn() as c:
            c.execute("INSERT INTO audit(ts, actor, action, detail) VALUES(?,?,?,?)",
                      (utcnow_iso(), actor, action, detail[:500]))

    # -- 消息 --
    def insert_message(self, msg):
        """插入一条消息；msg_id 重复时返回 (None, True)。成功返回 (server_seq, False)。"""
        with self.lock, self._conn() as c:
            try:
                cur = c.execute(
                    "INSERT INTO messages(task_id, msg_id, from_id, to_id, type, body,"
                    " files_json, reply_to, created_at, status) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (msg["task_id"], msg["msg_id"], msg["from"], msg["to"], msg["type"],
                     msg["body"], json.dumps(msg.get("files") or [], ensure_ascii=False),
                     msg.get("reply_to"), msg["created_at"], "sent"))
            except sqlite3.IntegrityError:
                return None, True
            return cur.lastrowid, False

    def get_message(self, msg_id):
        with self.lock, self._conn() as c:
            return c.execute("SELECT * FROM messages WHERE msg_id=?", (msg_id,)).fetchone()

    def set_message_status(self, msg_id, status):
        with self.lock, self._conn() as c:
            c.execute("UPDATE messages SET status=? WHERE msg_id=?", (status, msg_id))

    def messages_for(self, to_id, after_seq, limit=500):
        with self.lock, self._conn() as c:
            rows = c.execute(
                "SELECT * FROM messages WHERE to_id=? AND server_seq>? "
                "ORDER BY server_seq ASC LIMIT ?", (to_id, after_seq, limit)).fetchall()
        return [dict(r) for r in rows]

    def messages_of_task(self, task_id, limit=None, offset=0):
        """任务时间线；limit=None 时返回全部（重发 / 导出用），否则分页。"""
        sql = "SELECT * FROM messages WHERE task_id=? ORDER BY server_seq ASC"
        args = [task_id]
        if limit is not None:
            sql += " LIMIT ? OFFSET ?"
            args += [limit, max(0, offset)]
        with self.lock, self._conn() as c:
            rows = c.execute(sql, args).fetchall()
        return [dict(r) for r in rows]

    def max_seq(self):
        with self.lock, self._conn() as c:
            row = c.execute("SELECT MAX(server_seq) AS m FROM messages").fetchone()
        return row["m"] or 0

    def count_messages(self, task_id):
        with self.lock, self._conn() as c:
            row = c.execute("SELECT COUNT(*) AS n FROM messages WHERE task_id=?", (task_id,)).fetchone()
        return row["n"]

    # -- 任务 --
    def upsert_task(self, task_id, title, status, eta=None):
        now = utcnow_iso()
        with self.lock, self._conn() as c:
            row = c.execute("SELECT status FROM tasks WHERE task_id=?", (task_id,)).fetchone()
            if row is None:
                c.execute("INSERT INTO tasks(task_id, title, status, eta, created_at, updated_at)"
                          " VALUES(?,?,?,?,?,?)", (task_id, title, status, eta, now, now))
                return
            old = row["status"]
            if self._status_allows(old, status):
                c.execute("UPDATE tasks SET status=?, updated_at=? WHERE task_id=?",
                          (status, now, task_id))
            if eta:
                c.execute("UPDATE tasks SET eta=? WHERE task_id=?", (eta, task_id))

    @staticmethod
    def _status_allows(old, new):
        if new == "cancelled":
            return old != "completed"
        if old == "completed":
            return False
        if new == "waiting_question":
            return old in ("in_progress", "waiting_question", "received", "delivered")
        return STATUS_RANK.get(new, 0) >= STATUS_RANK.get(old, 0)

    def set_task_status(self, task_id, status):
        with self.lock, self._conn() as c:
            row = c.execute("SELECT status FROM tasks WHERE task_id=?", (task_id,)).fetchone()
            if row and self._status_allows(row["status"], status):
                c.execute("UPDATE tasks SET status=?, updated_at=? WHERE task_id=?",
                          (status, utcnow_iso(), task_id))
                return True
        return False

    def get_task(self, task_id):
        with self.lock, self._conn() as c:
            row = c.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        return dict(row) if row else None

    @staticmethod
    def _task_where(status=None, from_id=None, q=None):
        """任务列表与计数的共用 WHERE 子句（分页 total 必须与列表用同一条件）。"""
        sql = " WHERE 1=1"
        args = []
        if status:
            sql += " AND t.status=?"; args.append(status)
        if q:
            sql += " AND (t.task_id LIKE ? OR t.title LIKE ?)"; args += [f"%{q}%", f"%{q}%"]
        if from_id:
            sql += (" AND EXISTS (SELECT 1 FROM messages m WHERE m.task_id=t.task_id"
                    " AND m.from_id=? LIMIT 1)"); args.append(from_id)
        return sql, args

    def count_tasks(self, status=None, from_id=None, q=None):
        where, args = self._task_where(status, from_id, q)
        with self.lock, self._conn() as c:
            row = c.execute(f"SELECT COUNT(*) AS n FROM tasks t{where}", args).fetchone()
        return row["n"]

    def list_tasks(self, status=None, from_id=None, q=None, limit=200, offset=0):
        where, args = self._task_where(status, from_id, q)
        sql = ("SELECT t.*, (SELECT COUNT(*) FROM messages m WHERE m.task_id=t.task_id) AS msg_count,"
               " (SELECT MAX(server_seq) FROM messages m WHERE m.task_id=t.task_id) AS last_seq,"
               " (SELECT from_id FROM messages m WHERE m.task_id=t.task_id"
               " ORDER BY m.server_seq ASC LIMIT 1) AS initiator,"
               " (SELECT from_id FROM messages m WHERE m.task_id=t.task_id"
               " ORDER BY m.server_seq DESC LIMIT 1) AS last_sender"
               f" FROM tasks t{where} ORDER BY t.updated_at DESC LIMIT ? OFFSET ?")
        args += [limit, max(0, offset)]
        with self.lock, self._conn() as c:
            return [dict(r) for r in c.execute(sql, args).fetchall()]

    def task_senders(self, task_id):
        """某任务的发起人（最早一条消息的发送方）与最后回复人（最晚一条消息的发送方）。"""
        with self.lock, self._conn() as c:
            first = c.execute("SELECT from_id FROM messages WHERE task_id=?"
                              " ORDER BY server_seq ASC LIMIT 1", (task_id,)).fetchone()
            last = c.execute("SELECT from_id FROM messages WHERE task_id=?"
                             " ORDER BY server_seq DESC LIMIT 1", (task_id,)).fetchone()
        return {"initiator": first["from_id"] if first else None,
                "last_sender": last["from_id"] if last else None}

    # -- 文件 --
    def insert_file(self, rec):
        with self.lock, self._conn() as c:
            c.execute("INSERT INTO files(file_id, task_id, filename, size, sha256,"
                      " uploaded_by, created_at, path) VALUES(?,?,?,?,?,?,?,?)",
                      (rec["file_id"], rec["task_id"], rec["filename"], rec["size"],
                       rec["sha256"], rec["uploaded_by"], rec["created_at"], rec["path"]))

    def get_file(self, file_id):
        with self.lock, self._conn() as c:
            row = c.execute("SELECT * FROM files WHERE file_id=?", (file_id,)).fetchone()
        return dict(row) if row else None

    def count_files(self, task_id=None):
        with self.lock, self._conn() as c:
            if task_id:
                row = c.execute("SELECT COUNT(*) AS n FROM files WHERE task_id=?",
                                (task_id,)).fetchone()
            else:
                row = c.execute("SELECT COUNT(*) AS n FROM files").fetchone()
        return row["n"]

    def list_files(self, task_id=None, limit=200, offset=0):
        with self.lock, self._conn() as c:
            if task_id:
                rows = c.execute("SELECT * FROM files WHERE task_id=? ORDER BY created_at DESC"
                                 " LIMIT ? OFFSET ?", (task_id, limit, max(0, offset))).fetchall()
            else:
                rows = c.execute("SELECT * FROM files ORDER BY created_at DESC LIMIT ? OFFSET ?",
                                 (limit, max(0, offset))).fetchall()
        return [dict(r) for r in rows]

    def stored_files_total(self):
        with self.lock, self._conn() as c:
            row = c.execute("SELECT COALESCE(SUM(size),0) AS s FROM files WHERE path != ''").fetchone()
        return row["s"]

    def expired_files(self, cutoff_iso):
        with self.lock, self._conn() as c:
            rows = c.execute("SELECT * FROM files WHERE created_at < ? AND path != ''",
                             (cutoff_iso,)).fetchall()
        return [dict(r) for r in rows]

    def clear_file_path(self, file_id):
        with self.lock, self._conn() as c:
            c.execute("UPDATE files SET path='' WHERE file_id=?", (file_id,))

    def expire_message_bodies(self, cutoff_iso):
        with self.lock, self._conn() as c:
            cur = c.execute("UPDATE messages SET body='[expired]' WHERE created_at < ?"
                            " AND body != '[expired]'", (cutoff_iso,))
            return cur.rowcount

    # -- 会话 --
    def create_session(self, username, hours=24):
        token = secrets.token_hex(32)
        expires = (utcnow() + timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.lock, self._conn() as c:
            c.execute("INSERT INTO sessions(token_hash, username, expires_at) VALUES(?,?,?)",
                      (hashlib.sha256(token.encode()).hexdigest(), username, expires))
        return token, expires

    def check_session(self, token):
        if not token:
            return None
        h = hashlib.sha256(token.encode()).hexdigest()
        with self.lock, self._conn() as c:
            row = c.execute("SELECT username, expires_at FROM sessions WHERE token_hash=?", (h,)).fetchone()
        if not row or parse_iso(row["expires_at"]) < utcnow():
            return None
        return row["username"]

    def delete_session(self, token):
        h = hashlib.sha256(token.encode()).hexdigest()
        with self.lock, self._conn() as c:
            c.execute("DELETE FROM sessions WHERE token_hash=?", (h,))


def message_to_wire(row):
    """DB 行 -> 推送给桥接客户端的格式（type 保留给信封，用 msg_type 装消息类型）。"""
    files = []
    try:
        files = json.loads(row.get("files_json") or "[]")
    except (ValueError, TypeError):
        files = []
    return {"type": "message", "server_seq": row["server_seq"], "msg_id": row["msg_id"],
            "task_id": row["task_id"], "from": row["from_id"], "to": row["to_id"],
            "msg_type": row["type"], "body": row["body"], "files": files,
            "reply_to": row.get("reply_to"), "created_at": row["created_at"],
            "status": row.get("status"), "flagged": is_flagged(row["body"])}


# ---------------------------------------------------------------- WebSocket 帧
def ws_send_frame(wfile, payload: bytes, opcode=1):
    """服务端 -> 客户端：不掩码。payload 为 bytes。"""
    header = bytearray([0x80 | opcode])
    n = len(payload)
    if n < 126:
        header.append(n)
    elif n < 65536:
        header.append(126); header += struct.pack("!H", n)
    else:
        header.append(127); header += struct.pack("!Q", n)
    wfile.write(bytes(header) + payload)
    wfile.flush()


def ws_send_json(wfile, obj):
    ws_send_frame(wfile, json.dumps(obj, ensure_ascii=False).encode("utf-8"), opcode=1)


def ws_read_frame(rfile):
    """读一帧。返回 (opcode, payload_bytes)；连接断开返回 (None, b'')。"""
    head = rfile.read(2)
    if len(head) < 2:
        return None, b""
    b1, b2 = head[0], head[1]
    fin = bool(b1 & 0x80)
    opcode = b1 & 0x0F
    masked = bool(b2 & 0x80)
    length = b2 & 0x7F
    if length == 126:
        length = struct.unpack("!H", rfile.read(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", rfile.read(8))[0]
    mask = rfile.read(4) if masked else b""
    payload = b""
    while len(payload) < length:
        chunk = rfile.read(min(65536, length - len(payload)))
        if not chunk:
            return None, b""
        payload += chunk
    if masked:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    # 分片帧：简单拼装（桥接客户端发短消息一般不分片，这里兜底）
    if not fin and opcode in (1, 2):
        op2, more = ws_read_frame(rfile)
        if op2 is None:
            return None, b""
        return opcode, payload + more
    return opcode, payload


# ---------------------------------------------------------------- 在线客户端
class ClientRegistry:
    """identity -> {handler, last_seen}。在线 = 60 秒内有过任意帧。"""

    def __init__(self):
        self.lock = threading.Lock()
        self.clients = {}

    def add(self, identity, handler):
        with self.lock:
            self.clients[identity] = {"handler": handler, "last_seen": time.time()}

    def remove(self, identity, handler):
        with self.lock:
            cur = self.clients.get(identity)
            if cur and cur["handler"] is handler:
                del self.clients[identity]

    def touch(self, identity):
        with self.lock:
            if identity in self.clients:
                self.clients[identity]["last_seen"] = time.time()

    def is_online(self, identity):
        with self.lock:
            c = self.clients.get(identity)
            return bool(c and time.time() - c["last_seen"] < 60)

    def last_seen_iso(self, identity):
        with self.lock:
            c = self.clients.get(identity)
            if not c:
                return None
            return datetime.fromtimestamp(c["last_seen"], tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def push(self, identity, obj):
        """向在线客户端推送一条消息；失败返回 False。"""
        with self.lock:
            c = self.clients.get(identity)
            if not c:
                return False
            handler = c["handler"]
        try:
            with handler.send_lock:
                ws_send_json(handler.wfile, obj)
            return True
        except (OSError, ValueError):
            return False



class _MultipartReader:
    """带回推缓冲的二进制读取器：readline 与 read_until 共用同一缓冲。"""

    def __init__(self, f):
        self.f = f
        self.buf = bytearray()

    def close(self):
        self.f.close()

    def readline(self):
        while True:
            idx = self.buf.find(b"\n")
            if idx != -1:
                line = bytes(self.buf[:idx + 1])
                del self.buf[:idx + 1]
                return line
            chunk = self.f.read(65536)
            if not chunk:
                line = bytes(self.buf)
                self.buf.clear()
                return line
            self.buf += chunk

    def read_until(self, marker, sink=None):
        """读到 marker 之前的内容（不含 marker 本身），marker 留在缓冲中。
        返回 True 表示找到了 marker，False 表示读到文件尾。"""
        while True:
            idx = self.buf.find(marker)
            if idx != -1:
                if sink and idx:
                    sink(bytes(self.buf[:idx]))
                del self.buf[:idx]
                return True
            keep = len(marker) - 1
            if len(self.buf) > keep:
                emit = bytes(self.buf[:-keep])
                del self.buf[:-keep]
                if sink:
                    sink(emit)
            chunk = self.f.read(65536)
            if not chunk:
                if self.buf and sink:
                    sink(bytes(self.buf))
                self.buf.clear()
                return False
            self.buf += chunk


# ---------------------------------------------------------------- HTTP 处理
class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "MuseKykyMsg/1.0"
    # 由 main() 注入：self.server.store / .cfg / .registry / .login_guard
    send_lock = None  # 每个连接一个实例锁，在 handle_one_request 前由 ws 循环创建

    def log_message(self, fmt, *args):
        # 不用默认的 access log 格式，改走 log()（且不记请求体）
        log("HTTP", self.address_string(), fmt % args)

    # -- 小工具 --
    def _json(self, obj, status=200, headers=None):
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        if self.close_connection:
            self.send_header("Connection", "close")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _error(self, status, msg):
        self._json({"error": msg}, status=status)

    def _read_json_body(self, limit=1 * 1024 * 1024):
        length = int(self.headers.get("Content-Length") or 0)
        if length > limit:
            return None
        raw = self.rfile.read(length) if length else b""
        try:
            return json.loads(raw.decode("utf-8")) if raw else {}
        except ValueError:
            return None

    def _session_user(self):
        cookie = self.headers.get("Cookie") or ""
        for part in cookie.split(";"):
            part = part.strip()
            if part.startswith("session="):
                return self.server.store.check_session(part[len("session="):])
        return None

    def _require_session(self):
        user = self._session_user()
        if not user:
            self._error(401, "需要登录")
            return None
        return user

    @staticmethod
    def _parse_pagination(qs, limit_key="limit", offset_key="offset",
                          default_limit=20, max_limit=100):
        """解析分页参数：非法 / 越界时回落到默认值并截断，保证向后兼容。

        不带新参数的老调用方行为不变：默认 limit 与 offset=0。
        """
        def _int(raw, default):
            try:
                return int(raw)
            except (TypeError, ValueError):
                return default
        limit = _int((qs.get(limit_key) or [None])[0], default_limit)
        limit = max(1, min(max_limit, limit))
        offset = _int((qs.get(offset_key) or [None])[0], 0)
        return limit, max(0, offset)

    def _bearer_identity(self):
        auth = self.headers.get("Authorization") or ""
        if not auth.startswith("Bearer "):
            return None
        token = auth[len("Bearer "):].strip()
        for who, tok in self.server.cfg["tokens"].items():
            if hmac.compare_digest(token, tok):
                return who
        return None

    # -- 路由 --
    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)
        try:
            if path == "/":
                return self._serve_console()
            if path == "/api/status":
                return self._api_status()
            if path == "/api/tasks":
                return self._api_list_tasks(qs)
            if path.startswith("/api/tasks/"):
                return self._api_task_detail(path[len("/api/tasks/"):], qs)
            if path == "/api/files":
                return self._api_list_files(qs)
            if path.startswith("/api/files/"):
                return self._api_download_file(path[len("/api/files/"):])
            if path == "/api/settings":
                return self._api_get_settings()
            if path.startswith("/api/export/"):
                return self._api_export(path[len("/api/export/"):])
            if path == "/ws":
                return self._ws_handshake()
            self._error(404, "不存在")
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:  # noqa: BLE001 - 顶层兜底，不让一个请求拖垮进程
            log("HTTP 错误", path, type(exc).__name__)
            try:
                self._error(500, "服务端错误")
            except (BrokenPipeError, ConnectionResetError):
                pass

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            if path == "/api/login":
                return self._api_login()
            if path == "/api/logout":
                return self._api_logout()
            if path == "/api/files/upload":
                return self._api_upload_file()
            if path == "/api/settings":
                return self._api_set_settings()
            if path.startswith("/api/tasks/") and path.endswith("/cancel"):
                return self._api_cancel_task(path[len("/api/tasks/"):-len("/cancel")])
            if path.startswith("/api/tasks/") and path.endswith("/resend"):
                return self._api_resend_task(path[len("/api/tasks/"):-len("/resend")])
            self._error(404, "不存在")
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:  # noqa: BLE001
            log("HTTP 错误", path, type(exc).__name__)
            try:
                self._error(500, "服务端错误")
            except (BrokenPipeError, ConnectionResetError):
                pass

    # -- 控制台页面 --
    def _serve_console(self):
        data = CONSOLE_HTML.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    # -- 登录 / 会话 --
    def _api_login(self):
        body = self._read_json_body()
        if body is None:
            return self._error(400, "请求体不是合法 JSON")
        username = str(body.get("username") or "")
        password = str(body.get("password") or "")
        guard = self.server.login_guard
        now = time.time()
        with guard["lock"]:
            entry = guard["users"].setdefault(username, {"fails": [], "locked_until": 0})
            if now < entry["locked_until"]:
                return self._error(429, "账号已锁定，请 15 分钟后再试")
        user = next((u for u in self.server.cfg["console_users"]
                     if u["username"] == username), None)
        ok = bool(user and verify_password(password, user["salt_hex"], user["password_hash_hex"]))
        if not ok:
            with guard["lock"]:
                entry["fails"] = [t for t in entry["fails"] if now - t < 600]
                entry["fails"].append(now)
                if len(entry["fails"]) >= 5:
                    entry["locked_until"] = now + 900
                    entry["fails"] = []
                    log("登录锁定", username)
            return self._error(401, "用户名或密码错误")
        with guard["lock"]:
            entry["fails"] = []
            entry["locked_until"] = 0
        token, expires = self.server.store.create_session(username)
        self.server.store.audit(username, "login", "控制台登录成功")
        log("登录成功", username)
        self._json({"ok": True, "username": username, "expires_at": expires},
                   headers={"Set-Cookie": f"session={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=86400"})

    def _api_logout(self):
        cookie = self.headers.get("Cookie") or ""
        for part in cookie.split(";"):
            part = part.strip()
            if part.startswith("session="):
                self.server.store.delete_session(part[len("session="):])
        self._json({"ok": True},
                   headers={"Set-Cookie": "session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"})

    # -- 任务 / 状态 API --
    def _api_status(self):
        user = self._require_session()
        if not user:
            return
        reg = self.server.registry
        self._json({
            "muse": {"online": reg.is_online("muse"), "last_seen": reg.last_seen_iso("muse")},
            "kyky": {"online": reg.is_online("kyky"), "last_seen": reg.last_seen_iso("kyky")},
            "server_time": utcnow_iso(),
        })

    def _api_list_tasks(self, qs):
        user = self._require_session()
        if not user:
            return
        status = (qs.get("status") or [None])[0]
        from_id = (qs.get("from") or [None])[0]
        q = (qs.get("q") or [None])[0]
        limit, offset = self._parse_pagination(qs, default_limit=20, max_limit=100)
        store = self.server.store
        tasks = store.list_tasks(status=status, from_id=from_id, q=q,
                                 limit=limit, offset=offset)
        self._json({"tasks": tasks,
                    "total": store.count_tasks(status=status, from_id=from_id, q=q),
                    "limit": limit, "offset": offset})

    def _api_task_detail(self, task_id, qs=None):
        # 控制台会话或桥接令牌任一即可（令牌只用于读单个任务，供桥接做任务编号撞号检查）
        user = self._session_user()
        identity = self._bearer_identity() if not user else None
        if not user and not identity:
            return self._error(401, "需要登录或令牌")
        task = self.server.store.get_task(unquote(task_id))
        if not task:
            return self._error(404, "任务不存在")
        task.update(self.server.store.task_senders(task["task_id"]))
        msg_limit, msg_offset = self._parse_pagination(
            qs or {}, limit_key="msg_limit", offset_key="msg_offset",
            default_limit=50, max_limit=200)
        store = self.server.store
        msgs = [message_to_wire(m) for m in store.messages_of_task(
            task["task_id"], limit=msg_limit, offset=msg_offset)]
        files = store.list_files(task_id=task["task_id"])
        self._json({"task": task, "messages": msgs, "files": files,
                    "msg_total": store.count_messages(task["task_id"]),
                    "msg_limit": msg_limit, "msg_offset": msg_offset})

    def _api_list_files(self, qs):
        user = self._require_session()
        if not user:
            return
        task_id = (qs.get("task_id") or [None])[0]
        limit, offset = self._parse_pagination(qs, default_limit=20, max_limit=100)
        store = self.server.store
        files = store.list_files(task_id=task_id, limit=limit, offset=offset)
        self._json({"files": files,
                    "total": store.count_files(task_id=task_id),
                    "limit": limit, "offset": offset,
                    "total_bytes": store.stored_files_total(),
                    "quota_bytes": self.server.cfg["file_quota_bytes"]})

    def _api_get_settings(self):
        user = self._require_session()
        if not user:
            return
        self._json({"retention_days": self.server.store.get_retention_days(
                        self.server.cfg.get("retention_days", 90)),
                    "file_quota_bytes": self.server.cfg["file_quota_bytes"],
                    "file_max_bytes": self.server.cfg["file_max_bytes"]})

    def _api_set_settings(self):
        user = self._require_session()
        if not user:
            return
        body = self._read_json_body()
        if body is None:
            return self._error(400, "请求体不是合法 JSON")
        days = body.get("retention_days")
        if not isinstance(days, int) or not 1 <= days <= 365:
            return self._error(400, "retention_days 须为 1-365 的整数")
        self.server.store.set_retention_days(days)
        self.server.store.audit(user, "settings", f"保留期改为 {days} 天")
        log("保留期修改", user, days)
        self._json({"ok": True, "retention_days": days})

    def _api_cancel_task(self, task_id):
        user = self._require_session()
        if not user:
            return
        task_id = unquote(task_id)
        if not self.server.store.get_task(task_id):
            return self._error(404, "任务不存在")
        self.server.store.set_task_status(task_id, "cancelled")
        self.server.store.audit(user, "cancel", f"取消任务 {task_id}")
        self._json({"ok": True})

    def _api_resend_task(self, task_id):
        user = self._require_session()
        if not user:
            return
        task_id = unquote(task_id)
        task = self.server.store.get_task(task_id)
        if not task:
            return self._error(404, "任务不存在")
        # 未送达的消息（状态为 sent）重新推送；对方离线时仍留在队列，等重连补发。
        resent = 0
        for m in self.server.store.messages_of_task(task_id):
            if m["status"] == "sent":
                if self.server.registry.push(m["to_id"], message_to_wire(m)):
                    resent += 1
        self.server.store.audit(user, "resend", f"任务 {task_id} 重发 {resent} 条")
        self._json({"ok": True, "resent": resent})

    def _api_export(self, task_id):
        user = self._require_session()
        if not user:
            return
        task_id = unquote(task_id)
        task = self.server.store.get_task(task_id)
        if not task:
            return self._error(404, "任务不存在")
        lines = [f"任务 {task['task_id']}（{task['title']}）",
                 f"状态：{task['status']}  预计完成：{task.get('eta') or '-'}",
                 f"创建：{task['created_at']}  更新：{task['updated_at']}", ""]
        for m in self.server.store.messages_of_task(task_id):
            lines.append(f"[{m['server_seq']}] {m['created_at']} {m['from_id']} -> {m['to_id']} "
                         f"({m['type']}) {m['body']}")
        data = "\n".join(lines).encode("utf-8")
        self.server.store.audit(user, "export", f"导出任务 {task_id}")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Disposition", f'attachment; filename="task-{task_id}.txt"')
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    # -- 文件上传 / 下载 --
    def _api_upload_file(self):
        identity = self._bearer_identity()
        if not identity:
            return self._error(401, "令牌无效")
        cfg = self.server.cfg
        ctype = self.headers.get("Content-Type") or ""
        if "multipart/form-data" not in ctype or "boundary=" not in ctype:
            return self._error(400, "须为 multipart/form-data")
        boundary = ctype.split("boundary=", 1)[1].strip().strip('"').encode()
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return self._error(400, "请求体为空")
        if length > cfg["file_max_bytes"] + 1024 * 1024:
            # 拒绝前必须把请求体排空，否则残留字节会被当成下一个 HTTP 请求解析、
            # 连接直接断掉。超过 64MB 的直接关连接，不再排空（防恶意大体）。
            if length <= 64 * 1024 * 1024:
                remaining = length
                while remaining > 0:
                    chunk = self.rfile.read(min(65536, remaining))
                    if not chunk:
                        break
                    remaining -= len(chunk)
            else:
                self.close_connection = True
            return self._error(400, "请求体过大")
        tmp_path = os.path.join(cfg["files_dir"], ".upload-tmp-" + secrets.token_hex(8))
        try:
            # 先把请求体流式写到临时文件（分块读，不整段进内存）
            remaining = length
            with open(tmp_path, "wb") as f:
                while remaining > 0:
                    chunk = self.rfile.read(min(65536, remaining))
                    if not chunk:
                        break
                    f.write(chunk)
                    remaining -= len(chunk)
            fields, file_info = self._parse_multipart(tmp_path, boundary)
        finally:
            pass
        try:
            if file_info is None:
                return self._error(400, "缺少 file 字段")
            task_id = fields.get("task_id", "")
            filename = file_info["filename"]
            ext = os.path.splitext(filename)[1].lower()
            if ext in BLOCKED_EXTS:
                return self._error(400, f"不接受此类文件：{ext}")
            if file_info["size"] > cfg["file_max_bytes"]:
                return self._error(400, "文件超过 50MB 上限")
            if self.server.store.stored_files_total() + file_info["size"] > cfg["file_quota_bytes"]:
                return self._error(400, "文件区已满 2GB，请先清理过期文件")
            file_id = "file_" + uuid7()
            dest = os.path.join(cfg["files_dir"], file_id)
            os.replace(file_info["tmp_path"], dest)
            file_info["tmp_path"] = None
            self.server.store.insert_file({
                "file_id": file_id, "task_id": task_id, "filename": filename,
                "size": file_info["size"], "sha256": file_info["sha256"],
                "uploaded_by": identity, "created_at": utcnow_iso(), "path": dest})
            log("文件上传", identity, file_id, filename, file_info["size"])
            self._json({"file_id": file_id, "sha256": file_info["sha256"],
                        "size": file_info["size"], "filename": filename})
        finally:
            for p in (tmp_path, (file_info or {}).get("tmp_path")):
                if p and os.path.exists(p):
                    os.unlink(p)

    def _parse_multipart(self, tmp_path, boundary):
        """流式解析 multipart：字段值只收小文本，文件部分边读边写临时文件并算 SHA256。

        返回 (fields dict, file_info dict|None)，file_info 含 filename/size/sha256/tmp_path。
        """
        reader = _MultipartReader(open(tmp_path, "rb"))
        fields = {}
        file_info = None
        try:
            first = reader.readline()
            if not first.startswith(b"--" + boundary):
                return fields, None
            marker = b"\r\n--" + boundary
            while True:
                headers = {}
                while True:
                    line = reader.readline()
                    if not line or line in (b"\r\n", b"\n"):
                        break
                    if b":" in line:
                        k, v = line.decode("utf-8", "replace").split(":", 1)
                        headers[k.strip().lower()] = v.strip()
                disp = headers.get("content-disposition", "")
                m_name = re.search(r'name="([^"]*)"', disp)
                if not m_name:
                    break
                name = m_name.group(1)
                m_file = re.search(r'filename="([^"]*)"', disp)
                if m_file:
                    file_tmp = os.path.join(os.path.dirname(tmp_path),
                                            ".file-tmp-" + secrets.token_hex(8))
                    hasher = hashlib.sha256()
                    size = 0
                    with open(file_tmp, "wb") as out:
                        def _sink(chunk, _o=out, _h=hasher):
                            nonlocal size
                            _o.write(chunk)
                            _h.update(chunk)
                            size += len(chunk)
                        found = reader.read_until(marker, sink=_sink)
                    line = reader.readline()  # 读掉边界行：--boundary 或 --boundary--
                    final = line.rstrip(b"\r\n").endswith(b"--")
                    file_info = {"filename": os.path.basename(m_file.group(1)),
                                 "size": size, "sha256": hasher.hexdigest(),
                                 "tmp_path": file_tmp}
                    if final or not found:
                        break
                else:
                    buf = bytearray()

                    def _sink2(chunk, _b=buf):
                        _b.extend(chunk)

                    found = reader.read_until(marker, sink=_sink2)
                    fields[name] = bytes(buf).decode("utf-8", "replace")
                    line = reader.readline()
                    final = line.rstrip(b"\r\n").endswith(b"--")
                    if final or not found:
                        break
        finally:
            reader.close()
        return fields, file_info

    def _api_download_file(self, file_id):
        # 下载可用令牌或控制台会话（二者任一）
        identity = self._bearer_identity()
        user = self._session_user() if not identity else None
        if not identity and not user:
            return self._error(401, "需要登录或令牌")
        rec = self.server.store.get_file(unquote(file_id))
        if not rec or not rec["path"] or not os.path.exists(rec["path"]):
            return self._error(404, "文件不存在或已过期删除")
        import mimetypes
        from urllib.parse import quote as _url_quote
        mime, _ = mimetypes.guess_type(rec["filename"])
        # 文件名可能含中文：HTTP 头只能是 latin-1，直接放中文会报
        # UnicodeEncodeError 导致下载 500。用 RFC 5987 编码中文名，
        # 再配一个纯 ASCII 备用名给老客户端。
        _ascii = "".join(ch if 32 <= ord(ch) < 127 and ch not in '"\\' else "_"
                         for ch in rec["filename"]) or "file"
        _disp = (f'attachment; filename="{_ascii}"; '
                 f"filename*=UTF-8''{_url_quote(rec['filename'])}")
        self.send_response(200)
        self.send_header("Content-Type", mime or "application/octet-stream")
        self.send_header("Content-Disposition", _disp)
        self.send_header("Content-Length", str(rec["size"]))
        self.end_headers()
        with open(rec["path"], "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                self.wfile.write(chunk)
        log("文件下载", identity or user, rec["file_id"], rec["filename"])

    # -- WebSocket --
    def _ws_handshake(self):
        identity = self._bearer_identity()
        if not identity:
            return self._error(401, "令牌无效")
        if (self.headers.get("Upgrade") or "").lower() != "websocket":
            return self._error(400, "需要 WebSocket 升级")
        key = self.headers.get("Sec-WebSocket-Key") or ""
        accept = base64.b64encode(
            hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
        self.send_response(101, "Switching Protocols")
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        self.send_lock = threading.Lock()
        self.server.registry.add(identity, self)
        log("WS 连接", identity)
        try:
            self._ws_loop(identity)
        finally:
            self.server.registry.remove(identity, self)
            log("WS 断开", identity)

    def _ws_loop(self, identity):
        store = self.server.store
        registry = self.server.registry
        hello_done = False
        while True:
            opcode, payload = ws_read_frame(self.rfile)
            if opcode is None:
                return
            registry.touch(identity)
            if opcode == 9:  # ping -> pong
                ws_send_frame(self.wfile, payload, opcode=10)
                continue
            if opcode == 8:  # close
                try:
                    ws_send_frame(self.wfile, payload, opcode=8)
                except (OSError, ValueError):
                    pass
                return
            if opcode == 10:  # pong
                continue
            if opcode != 1:
                continue
            try:
                msg = json.loads(payload.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                continue
            if not isinstance(msg, dict):
                continue
            mtype = msg.get("type")
            if mtype == "ping":
                ws_send_json(self.wfile, {"type": "pong"})
                continue
            if mtype == "hello":
                last_seq = int(msg.get("last_seq") or 0)
                queued = [message_to_wire(m) for m in store.messages_for(identity, last_seq)]
                ws_send_json(self.wfile, {"type": "hello", "queued": queued,
                                          "server_seq": store.max_seq()})
                hello_done = True
                continue
            if mtype == "ack":
                # 接收方桥接客户端确认已落盘 -> 标记已送达
                target = store.get_message(msg.get("msg_id") or "")
                if target:
                    store.set_message_status(target["msg_id"], "delivered")
                    store.set_task_status(target["task_id"], "delivered")
                    log("送达确认", identity, target["msg_id"])
                    ws_send_json(self.wfile, {"type": "ack", "msg_id": target["msg_id"],
                                              "server_seq": target["server_seq"],
                                              "status": "delivered", "duplicate": False})
                continue
            # 普通消息：校验发送方身份与字段
            if msg.get("from") != identity:
                ws_send_json(self.wfile, {"type": "error", "msg_id": msg.get("msg_id"),
                                          "error": "from 与令牌身份不一致"})
                continue
            if msg.get("to") not in ("muse", "kyky") or msg.get("to") == identity:
                ws_send_json(self.wfile, {"type": "error", "msg_id": msg.get("msg_id"),
                                          "error": "to 须为对方"})
                continue
            body = msg.get("body") or ""
            if len(body.encode("utf-8")) > BODY_MAX_BYTES:
                ws_send_json(self.wfile, {"type": "error", "msg_id": msg.get("msg_id"),
                                          "error": "正文超过 64KB"})
                continue
            files = msg.get("files") or []
            for f in files:
                if not store.get_file(f.get("file_id") or ""):
                    ws_send_json(self.wfile, {"type": "error", "msg_id": msg.get("msg_id"),
                                              "error": f"文件不存在：{f.get('file_id')}"})
                    files = None
                    break
            if files is None:
                continue
            record = {"task_id": msg.get("task_id") or "", "msg_id": msg.get("msg_id") or "",
                      "from": identity, "to": msg["to"], "type": mtype,
                      "body": body, "files": files, "reply_to": msg.get("reply_to"),
                      "created_at": msg.get("created_at") or utcnow_iso()}
            if not record["task_id"] or not record["msg_id"]:
                ws_send_json(self.wfile, {"type": "error", "msg_id": record["msg_id"],
                                          "error": "缺少 task_id 或 msg_id"})
                continue
            seq, duplicate = store.insert_message(record)
            if duplicate:
                old = store.get_message(record["msg_id"])
                ws_send_json(self.wfile, {"type": "ack", "msg_id": record["msg_id"],
                                          "server_seq": old["server_seq"] if old else 0,
                                          "status": "sent", "duplicate": True})
                log("重复消息已忽略", identity, record["msg_id"])
                continue
            # 任务状态流转
            # 任务标题取正文首行，最多 48 字（v1.1.1 前为 100 字；已存标题不迁移）
            title = (body.strip().splitlines() or [""])[0][:48]
            if mtype == "task":
                store.upsert_task(record["task_id"], title, "sent",
                                  eta=msg.get("eta"))
            else:
                store.upsert_task(record["task_id"], title,
                                  TYPE_TO_STATUS.get(mtype, "sent"), eta=msg.get("eta"))
            ws_send_json(self.wfile, {"type": "ack", "msg_id": record["msg_id"],
                                      "server_seq": seq, "status": "sent", "duplicate": False})
            log("消息落库", identity, record["msg_id"], "seq", seq)
            # 实时推送给对方（在线才推，不在线等重连时补发）
            wire = message_to_wire(dict(store.get_message(record["msg_id"])))
            registry.push(msg["to"], wire)


# ---------------------------------------------------------------- Web 控制台（单页，内联 CSS/JS，无外部资源）
CONSOLE_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Muse · kyky 消息控制台</title>
<style>
:root{
  --bg:#f4f6f8; --surface:#fff; --surface2:#f8fafc; --text:#1f2937; --muted:#6b7280;
  --border:#e2e8f0; --accent:#2563eb; --accent-hover:#1d4ed8; --accent-soft:#dbeafe;
  --ok:#16a34a; --ok-soft:#dcfce7; --warn:#d97706; --warn-soft:#fef3c7;
  --bad:#dc2626; --bad-soft:#fee2e2; --info:#0284c7; --info-soft:#e0f2fe;
  --shadow:0 1px 3px rgba(15,23,42,.08),0 1px 2px rgba(15,23,42,.06);
  --radius:10px;
}
@media (prefers-color-scheme: dark){
  :root{
    --bg:#0f172a; --surface:#1e293b; --surface2:#16233a; --text:#e2e8f0; --muted:#94a3b8;
    --border:#334155; --accent:#60a5fa; --accent-hover:#93c5fd; --accent-soft:#1e3a5f;
    --ok:#4ade80; --ok-soft:#14532d; --warn:#fbbf24; --warn-soft:#451a03;
    --bad:#f87171; --bad-soft:#450a0a; --info:#38bdf8; --info-soft:#0c4a6e;
    --shadow:0 1px 3px rgba(0,0,0,.4);
  }
}
*{box-sizing:border-box}
body{font-family:system-ui,-apple-system,"PingFang SC","Hiragino Sans GB","Microsoft YaHei",sans-serif;
  margin:0;background:var(--bg);color:var(--text);font-size:15px;line-height:1.55}
a{color:var(--accent)}
button{font:inherit;cursor:pointer;border:1px solid var(--border);background:var(--surface);
  color:var(--text);border-radius:8px;padding:6px 12px}
button:hover:not(:disabled){border-color:var(--accent);color:var(--accent)}
button:disabled{opacity:.45;cursor:default}
button.primary{background:var(--accent);border-color:var(--accent);color:#fff}
button.primary:hover:not(:disabled){background:var(--accent-hover);color:#fff}
button.danger:hover:not(:disabled){border-color:var(--bad);color:var(--bad)}
input,select{font:inherit;color:var(--text);background:var(--surface);
  border:1px solid var(--border);border-radius:8px;padding:6px 10px}
input:focus,select:focus{outline:2px solid var(--accent);outline-offset:1px}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px}
.muted{color:var(--muted);font-size:13px}

/* ---- 顶栏 ---- */
.topbar{position:sticky;top:0;z-index:10;display:flex;align-items:center;gap:14px;flex-wrap:wrap;
  background:var(--surface);border-bottom:1px solid var(--border);padding:10px 20px;
  box-shadow:var(--shadow)}
.brand{font-size:18px;font-weight:700;white-space:nowrap}
.brand small{display:block;font-size:12px;font-weight:400;color:var(--muted)}
.status-pills{display:flex;gap:8px;flex-wrap:wrap}
.pill{display:inline-flex;align-items:center;gap:6px;border:1px solid var(--border);
  border-radius:999px;padding:3px 12px 3px 8px;font-size:13px;background:var(--surface2)}
.dot{width:9px;height:9px;border-radius:50%;background:#9ca3af;flex:none}
.dot.on{background:var(--ok);box-shadow:0 0 0 3px var(--ok-soft)}
.dot.off{background:var(--bad)}
.topbar .spacer{flex:1}

/* ---- 主体 ---- */
.wrap{margin:0;padding:20px 16px 48px}
.tabs{display:flex;gap:4px;border-bottom:1px solid var(--border);margin-bottom:18px}
.tabs button{border:none;background:none;border-radius:8px 8px 0 0;padding:9px 18px;
  font-weight:600;color:var(--muted);border-bottom:2px solid transparent}
.tabs button[aria-selected="true"]{color:var(--accent);border-bottom-color:var(--accent)}
.tabs button:hover{color:var(--text)}
.panel{display:none}
.panel.active{display:block}
.card{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);
  box-shadow:var(--shadow);padding:16px 18px;margin-bottom:18px}
.card h2{font-size:16px;margin:0 0 12px}
.toolbar{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:12px}
.toolbar label{font-size:13px;color:var(--muted)}
.toolbar input[type="search"]{min-width:200px;flex:1;max-width:320px}
.summary{font-size:13px;color:var(--muted);margin:0 0 10px}

/* ---- 表格 ---- */
.tablewrap{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:14px}
th,td{padding:9px 10px;text-align:left;border-bottom:1px solid var(--border);vertical-align:top}
th{font-size:13px;color:var(--muted);white-space:nowrap;background:var(--surface2)}
tbody tr{cursor:pointer}
tbody tr:hover{background:var(--surface2)}
tbody tr.selected{background:var(--accent-soft)}
td.title{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
/* 任务表：固定布局，编号列不换行，其余窄列定宽，多余空间全给标题列 */
table.task-table{table-layout:fixed}
table.task-table th:nth-child(1),table.task-table td:nth-child(1){width:190px;white-space:nowrap}
table.task-table th:nth-child(3),table.task-table td:nth-child(3){width:78px;white-space:nowrap}
table.task-table th:nth-child(4),table.task-table td:nth-child(4){width:94px;white-space:nowrap}
table.task-table th:nth-child(5),table.task-table td:nth-child(5){width:86px;white-space:nowrap}
table.task-table th:nth-child(6),table.task-table td:nth-child(6){width:150px;white-space:nowrap}
table.task-table th:nth-child(7),table.task-table td:nth-child(7){width:56px;white-space:nowrap}
table.task-table th:nth-child(8),table.task-table td:nth-child(8){width:168px;white-space:nowrap}
.sender{white-space:nowrap}
.sdot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:5px}
.sdot.muse{background:#2563eb}
.sdot.kyky{background:#059669}
.idcopy{border:none;background:none;padding:0;font:inherit;color:var(--accent);cursor:pointer;white-space:nowrap}
.tablewrap td.mono{white-space:nowrap}
.idcopy:hover{text-decoration:underline}
.empty{color:var(--muted);text-align:center;padding:22px 0}

/* ---- 状态徽章 ---- */
.badge{display:inline-block;padding:1px 9px;border-radius:999px;font-size:12px;font-weight:600;white-space:nowrap}
.st-created{background:var(--surface2);color:var(--muted)}
.st-sent{background:var(--surface2);color:var(--muted)}
.st-delivered{background:var(--info-soft);color:var(--info)}
.st-received{background:var(--info-soft);color:var(--info)}
.st-in_progress{background:var(--accent-soft);color:var(--accent)}
.st-waiting_question{background:var(--warn-soft);color:var(--warn)}
.st-completed{background:var(--ok-soft);color:var(--ok)}
.st-cancelled,.st-failed{background:var(--bad-soft);color:var(--bad)}
.type-badge{display:inline-block;padding:0 8px;border-radius:6px;font-size:12px;
  background:var(--surface2);border:1px solid var(--border);white-space:nowrap}
.flag{color:var(--bad);font-weight:600}

/* ---- 分页 ---- */
.pager{display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-top:14px}
.pager .info{margin-right:auto;font-size:13px;color:var(--muted)}
.pager button{min-width:34px;padding:4px 9px}
.pager button[aria-current="page"]{background:var(--accent);border-color:var(--accent);color:#fff}
.pager .ellipsis{color:var(--muted);padding:0 2px}

/* ---- 任务详情 / 时间线 ---- */
.detail-head{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:6px}
/* ---- 任务详情弹窗 ---- */
.modal-overlay{position:fixed;inset:0;background:rgba(15,23,42,.5);display:none;align-items:flex-start;justify-content:center;padding:40px 16px;z-index:100;overflow-y:auto}
.modal-overlay.open{display:flex}
.modal{position:relative;background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);box-shadow:var(--shadow);width:100%;max-width:1100px;padding:20px 22px}
.modal-close{position:absolute;top:8px;right:12px;border:none;background:none;font-size:24px;line-height:1;color:var(--muted);cursor:pointer;padding:6px}
.modal-close:hover{color:var(--text)}
/* ---- 附件预览弹窗 ---- */
.preview-overlay{z-index:110}
.preview-modal{max-width:1000px}
.preview-head{display:flex;gap:12px;align-items:baseline;flex-wrap:wrap;margin-bottom:12px}
.preview-head h3{margin:0;font-size:16px;word-break:break-all}
.preview-body img,.preview-body video{max-width:100%;max-height:calc(100vh - 230px);display:block;margin:0 auto}
.preview-body video{width:100%;background:#000}
.preview-body pre{white-space:pre-wrap;word-break:break-word;max-height:calc(100vh - 230px);overflow:auto;background:var(--surface2);border:1px solid var(--border);border-radius:8px;padding:12px;margin:0;font-size:13px}
.preview-actions{margin-top:14px}
.preview-note{color:var(--muted);font-size:13px}
.detail-head h3{margin:0;font-size:16px;word-break:break-all}
.detail-actions{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0 16px}
.timeline{list-style:none;margin:0;padding:0}
.timeline li{display:flex;gap:12px;padding:12px 0;border-top:1px solid var(--border)}
.timeline li:first-child{border-top:none}
.avatar{width:34px;height:34px;border-radius:50%;flex:none;display:flex;align-items:center;
  justify-content:center;font-weight:700;font-size:13px;color:#fff}
.avatar.muse{background:#2563eb}
.avatar.kyky{background:#059669}
.msg-body{flex:1;min-width:0}
.msg-meta{display:flex;gap:8px;flex-wrap:wrap;align-items:baseline;font-size:13px;color:var(--muted)}
.msg-meta .who{font-weight:700;color:var(--text)}
.msg-text{white-space:pre-wrap;word-break:break-word;margin-top:4px}
.msg-files{margin:8px 0 0;padding:0;list-style:none;font-size:13px}
.msg-files li{margin:2px 0}
.loadmore{display:block;margin:14px auto 0}

/* ---- 配额条 ---- */
.quota-bar{height:10px;border-radius:999px;background:var(--surface2);
  border:1px solid var(--border);overflow:hidden;margin:6px 0 4px}
.quota-fill{height:100%;background:var(--accent);transition:width .3s}

/* ---- 登录 ---- */
.login-wrap{min-height:80vh;display:flex;align-items:center;justify-content:center;padding:20px}
.login-card{background:var(--surface);border:1px solid var(--border);border-radius:14px;
  box-shadow:var(--shadow);padding:28px;width:100%;max-width:360px}
.login-card h1{font-size:20px;margin:0 0 4px}
.login-card p{color:var(--muted);font-size:13px;margin:0 0 18px}
.login-card label{display:block;font-size:13px;color:var(--muted);margin:10px 0 4px}
.login-card input{width:100%}
.login-card .primary{width:100%;margin-top:16px;padding:9px}
.err{color:var(--bad);font-size:13px;min-height:18px;margin-top:10px}
#app{display:none}

@media (max-width:640px){
  .topbar{padding:10px 12px}
  .wrap{padding:14px 10px 40px}
  .toolbar input[type="search"]{max-width:none}
}
</style></head><body>

<header class="topbar">
  <div class="brand">Muse · kyky 消息控制台<small>WebSocket 消息服务</small></div>
  <div class="status-pills" id="statusPills" aria-label="桥接在线状态">
    <span class="pill"><span class="dot" id="dotMuse"></span>Muse <span id="stMuse">—</span></span>
    <span class="pill"><span class="dot" id="dotKyky"></span>kyky <span id="stKyky">—</span></span>
  </div>
  <div class="spacer"></div>
  <button type="button" onclick="loadAll()">刷新</button>
  <button type="button" onclick="doLogout()">退出</button>
</header>

<div id="login" class="login-wrap">
  <div class="login-card">
    <h1>登录控制台</h1>
    <p>请输入控制台账号与密码。</p>
    <label for="u">用户名</label>
    <input id="u" autocomplete="username" placeholder="用户名">
    <label for="p">密码</label>
    <input id="p" type="password" autocomplete="current-password" placeholder="密码">
    <button type="button" class="primary" onclick="doLogin()">登录</button>
    <p class="err" id="loginErr" role="alert"></p>
  </div>
</div>

<div id="app" class="wrap">
  <nav class="tabs" role="tablist" aria-label="控制台栏目">
    <button type="button" role="tab" id="tab-tasks" aria-selected="true" onclick="switchTab('tasks')">任务</button>
    <button type="button" role="tab" id="tab-files" aria-selected="false" onclick="switchTab('files')">文件</button>
    <button type="button" role="tab" id="tab-settings" aria-selected="false" onclick="switchTab('settings')">设置</button>
  </nav>

  <section class="panel active" id="panel-tasks" role="tabpanel" aria-labelledby="tab-tasks">
    <div class="card">
      <div class="toolbar">
        <label for="fQ">搜索</label>
        <input type="search" id="fQ" placeholder="任务编号 / 标题关键词" autocomplete="off">
        <label for="fStatus">状态</label>
        <select id="fStatus">
          <option value="">全部</option>
          <option value="created">已创建</option>
          <option value="sent">已发送</option>
          <option value="delivered">已送达</option>
          <option value="received">已接收</option>
          <option value="in_progress">进行中</option>
          <option value="waiting_question">等待提问</option>
          <option value="completed">已完成</option>
          <option value="cancelled">已取消</option>
          <option value="failed">失败</option>
        </select>
        <label for="fPageSize">每页</label>
        <select id="fPageSize">
          <option>10</option><option selected>20</option><option>50</option>
        </select>
        <span class="muted">时间均为北京时间</span>
      </div>
      <p class="summary" id="taskSummary">加载中…</p>
      <div class="tablewrap"><table class="task-table">
        <thead><tr><th>任务编号</th><th>标题</th><th>发起人</th><th>最后回复人</th><th>状态</th><th>预计完成</th><th>消息</th><th>更新时间</th></tr></thead>
        <tbody id="taskRows"></tbody>
      </table></div>
      <div class="pager" id="taskPager"></div>
    </div>
  </section>

  <section class="panel" id="panel-files" role="tabpanel" aria-labelledby="tab-files">
    <div class="card">
      <h2>文件区用量</h2>
      <div class="quota-bar" role="progressbar" aria-label="文件区用量"><div class="quota-fill" id="quotaFill" style="width:0%"></div></div>
      <p class="muted" id="quota"></p>
      <div class="toolbar">
        <label for="filePageSize">每页</label>
        <select id="filePageSize">
          <option>10</option><option selected>20</option><option>50</option>
        </select>
      </div>
      <p class="summary" id="fileSummary">加载中…</p>
      <div class="tablewrap"><table>
        <thead><tr><th>文件名</th><th>大小</th><th>发送方</th><th>所属任务</th><th>上传时间</th><th>操作</th></tr></thead>
        <tbody id="fileRows"></tbody>
      </table></div>
      <div class="pager" id="filePager"></div>
    </div>
  </section>

  <section class="panel" id="panel-settings" role="tabpanel" aria-labelledby="tab-settings">
    <div class="card">
      <h2>保留期</h2>
      <p>
        <label for="retention">保留期（天）：</label>
        <input id="retention" type="number" min="1" max="365" style="width:90px">
        <button type="button" class="primary" onclick="saveSettings()">保存</button>
        <span id="setMsg" role="status"></span>
      </p>
      <p class="muted">保留期到期后，正文变 “[expired]”、文件本体删除，只留元数据。修改后立即生效，无需重启。</p>
      <p class="muted" id="settingsInfo"></p>
    </div>
  </section>
</div>

<div class="modal-overlay" id="detailModal" role="dialog" aria-modal="true" aria-label="任务详情">
  <div class="modal" id="detailCard">
    <button type="button" class="modal-close" id="btnCloseDetail" aria-label="关闭">×</button>
    <div class="detail-head">
      <h3 id="detailTitle"></h3><span id="detailBadge"></span>
    </div>
    <p class="muted mono" id="detailMeta"></p>
    <div class="detail-actions">
      <button type="button" class="danger" id="btnCancel">取消任务</button>
      <button type="button" id="btnResend">重发未送达</button>
      <a id="btnExport" href="#"><button type="button">导出 .txt</button></a>
    </div>
    <ul class="timeline" id="timeline"></ul>
    <p class="summary" id="msgSummary"></p>
    <button type="button" class="loadmore" id="btnMore" style="display:none">加载更多消息</button>
    <h3 style="font-size:14px;margin:18px 0 8px">附件</h3>
    <ul class="msg-files" id="detailFiles"></ul>
  </div>
</div>

<div class="modal-overlay preview-overlay" id="previewModal" role="dialog" aria-modal="true" aria-label="附件预览">
  <div class="modal preview-modal">
    <button type="button" class="modal-close" id="btnClosePreview" aria-label="关闭">×</button>
    <div class="preview-head"><h3 id="previewTitle"></h3><span id="previewMeta" class="muted"></span></div>
    <div class="preview-body" id="previewBody"></div>
    <div class="preview-actions"><a id="previewDownload" href="#"><button type="button">下载原文件</button></a></div>
  </div>
</div>

<script>
"use strict";
const STATUS_LABEL = {created:"已创建", sent:"已发送", delivered:"已送达", received:"已接收",
  in_progress:"进行中", waiting_question:"等待提问", completed:"已完成",
  cancelled:"已取消", failed:"失败"};
const TYPE_LABEL = {task:"任务", eta:"预计", progress:"进度", result:"结果",
  question:"提问", received:"已接收", ack:"确认"};
const PAGE_SIZES = [10, 20, 50];

const state = {
  tab: "tasks",
  tasks: {page: 1, pageSize: 20, total: 0},
  files: {page: 1, pageSize: 20, total: 0},
  detail: null, // {taskId, offset, total, limit}
  filesLoaded: false, settingsLoaded: false,
};

function $(id){ return document.getElementById(id); }
function esc(s){ return (s==null?"":String(s)).replace(/[&<>"]/g,
  c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c])); }
/* ---- 时间：服务端存 UTC（Z 后缀），一律按北京时间显示 ---- */
const BJ_FMT = new Intl.DateTimeFormat("zh-CN", {timeZone: "Asia/Shanghai",
  year: "numeric", month: "2-digit", day: "2-digit",
  hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false});
function fmtTime(s){
  if (!s) return "—";
  let v = String(s);
  if (!/[Zz]|[+-]\d{2}:?\d{2}$/.test(v)) v += "Z"; // 无时区标记的按 UTC 解析
  const d = new Date(v);
  if (isNaN(d)) return String(s);
  const p = {};
  for (const part of BJ_FMT.formatToParts(d)) p[part.type] = part.value;
  return `${p.year}-${p.month}-${p.day} ${p.hour}:${p.minute}:${p.second}`;
}
function senderLabel(who){
  if (who === "muse") return `<span class="sender"><span class="sdot muse"></span>Muse</span>`;
  if (who === "kyky") return `<span class="sender"><span class="sdot kyky"></span>kyky</span>`;
  return who ? esc(who) : "—";
}
/* 任务编号显示：新格式（task_ + 8 位时间戳 + - + 6 位随机，共 20 字）显示完整；
   旧长格式只显示 task_ 后的前 8 位 + …；完整编号放提示与点击复制 */
const NEW_TASK_ID_RE = /^task_[0-9a-f]{8}-[0-9a-f]{6}$/;
function displayTaskId(tid){
  tid = String(tid || "");
  if (NEW_TASK_ID_RE.test(tid)) return esc(tid);
  const hex = tid.startsWith("task_") ? tid.slice(5) : tid;
  return esc(hex.slice(0, 8)) + "…";
}
async function copyId(btn, fullId){
  let ok = false;
  try { await navigator.clipboard.writeText(fullId); ok = true; }
  catch (e) {
    const ta = document.createElement("textarea");
    ta.value = fullId; document.body.appendChild(ta); ta.select();
    try { ok = document.execCommand("copy"); } catch (e2) { ok = false; }
    ta.remove();
  }
  if (!ok) return;
  const old = btn.textContent;
  btn.textContent = "已复制";
  setTimeout(() => { btn.textContent = old; }, 1200);
}
function fmtBytes(n){
  n = Number(n)||0;
  if (n < 1024) return n + " B";
  if (n < 1048576) return (n/1024).toFixed(1) + " KB";
  if (n < 1073741824) return (n/1048576).toFixed(1) + " MB";
  return (n/1073741824).toFixed(2) + " GB";
}
function badge(s){ return `<span class="badge st-${esc(s)}">${esc(STATUS_LABEL[s]||s)}</span>`; }

async function api(path, opt){
  const r = await fetch(path, opt);
  if (r.status === 401) { showLogin(); throw new Error("未登录"); }
  return r;
}
function showLogin(){ $("login").style.display="flex"; $("app").style.display="none"; }
function showApp(){ $("login").style.display="none"; $("app").style.display="block"; }

async function doLogin(){
  $("loginErr").textContent = "";
  const r = await fetch("/api/login", {method:"POST",
    headers:{"Content-Type":"application/json"},
    body: JSON.stringify({username: $("u").value, password: $("p").value})});
  if (!r.ok) {
    let msg = "用户名或密码错误";
    if (r.status === 429) msg = "账号已锁定，请 15 分钟后再试";
    $("loginErr").textContent = msg;
    return;
  }
  showApp(); loadAll();
}
async function doLogout(){ await fetch("/api/logout", {method:"POST"}); showLogin(); }
$("p").addEventListener("keydown", e => { if (e.key === "Enter") doLogin(); });
$("u").addEventListener("keydown", e => { if (e.key === "Enter") $("p").focus(); });

/* ---- 栏目切换 ---- */
function switchTab(name){
  state.tab = name;
  for (const t of ["tasks","files","settings"]) {
    $("tab-"+t).setAttribute("aria-selected", t===name ? "true" : "false");
    $("panel-"+t).classList.toggle("active", t===name);
  }
  if (name === "files") loadFiles();
  if (name === "settings") loadSettings();
}

/* ---- 在线状态 ---- */
async function loadStatus(){
  try {
    const d = await (await api("/api/status")).json();
    for (const who of ["muse","kyky"]) {
      const s = d[who];
      $("dot"+(who==="muse"?"Muse":"Kyky")).className = "dot " + (s.online ? "on" : "off");
      $("st"+(who==="muse"?"Muse":"Kyky")).textContent =
        (s.online ? "在线" : "离线") + (s.last_seen ? " · " + fmtTime(s.last_seen) : "");
    }
  } catch (e) { /* 未登录时 api() 已切回登录页 */ }
}

/* ---- 分页条（共用）：页码窗口最多 7 个，含首尾与省略号 ---- */
function renderPager(el, page, pageSize, total, onPage){
  const pages = Math.max(1, Math.ceil(total / pageSize));
  page = Math.min(Math.max(1, page), pages);
  const from = total === 0 ? 0 : (page-1)*pageSize + 1;
  const to = Math.min(total, page*pageSize);
  let nums = [];
  if (pages <= 7) { for (let i=1;i<=pages;i++) nums.push(i); }
  else {
    nums = [1];
    let lo = Math.max(2, page-2), hi = Math.min(pages-1, page+2);
    if (lo > 2) nums.push("…");
    for (let i=lo;i<=hi;i++) nums.push(i);
    if (hi < pages-1) nums.push("…");
    nums.push(pages);
  }
  el.innerHTML =
    `<span class="info">第 ${from}–${to} 条，共 ${total} 条</span>` +
    `<button type="button" ${page<=1?"disabled":""} data-p="${page-1}">上一页</button>` +
    nums.map(n => n==="…"
      ? `<span class="ellipsis">…</span>`
      : `<button type="button" ${n===page?'aria-current="page"':""} data-p="${n}">${n}</button>`).join("") +
    `<button type="button" ${page>=pages?"disabled":""} data-p="${page+1}">下一页</button>`;
  el.querySelectorAll("button[data-p]").forEach(b =>
    b.addEventListener("click", () => onPage(parseInt(b.dataset.p, 10))));
}

/* ---- 任务列表 ---- */
async function loadTasks(){
  const st = $("fStatus").value, q = $("fQ").value.trim();
  const {page, pageSize} = state.tasks;
  const url = `/api/tasks?status=${encodeURIComponent(st)}&q=${encodeURIComponent(q)}` +
              `&limit=${pageSize}&offset=${(page-1)*pageSize}`;
  let d;
  try { d = await (await api(url)).json(); }
  catch (e) { return; }
  state.tasks.total = d.total;
  const rows = d.tasks;
  $("taskSummary").textContent = rows.length === 0 && d.total === 0
    ? "暂无符合条件的任务" : "";
  $("taskRows").innerHTML = rows.map(t => `<tr data-id="${esc(t.task_id)}">
    <td><button type="button" class="idcopy mono" data-copy="${esc(t.task_id)}"
      title="完整编号：${esc(t.task_id)}，点击复制">${displayTaskId(t.task_id)}</button></td>
    <td class="title" title="${esc(t.title)}">${esc(t.title)||"—"}</td>
    <td>${senderLabel(t.initiator)}</td>
    <td>${senderLabel(t.last_sender)}</td>
    <td>${badge(t.status)}</td>
    <td>${esc(t.eta||"—")}</td>
    <td>${t.msg_count}</td>
    <td class="mono">${fmtTime(t.updated_at)}</td></tr>`).join("") ||
    `<tr><td colspan="8" class="empty">暂无符合条件的任务</td></tr>`;
  $("taskRows").querySelectorAll("button[data-copy]").forEach(b => {
    b.addEventListener("click", e => { e.stopPropagation(); copyId(b, b.dataset.copy); });
  });
  $("taskRows").querySelectorAll("tr[data-id]").forEach(tr => {
    tr.addEventListener("click", () => showTask(tr.dataset.id));
    if (state.detail && state.detail.taskId === tr.dataset.id) tr.classList.add("selected");
  });
  renderPager($("taskPager"), page, pageSize, d.total, p => { state.tasks.page = p; loadTasks(); });
}
let searchTimer = null;
$("fQ").addEventListener("input", () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => { state.tasks.page = 1; loadTasks(); }, 300);
});
$("fStatus").addEventListener("change", () => { state.tasks.page = 1; loadTasks(); });
$("fPageSize").addEventListener("change", () => {
  state.tasks.pageSize = parseInt($("fPageSize").value, 10); state.tasks.page = 1; loadTasks();
});

/* ---- 任务详情 ---- */
function msgHtml(m){
  const who = m.from === "muse" ? "Muse" : "kyky";
  return `<li>
    <div class="avatar ${esc(m.from)}">${who === "Muse" ? "M" : "K"}</div>
    <div class="msg-body">
      <div class="msg-meta"><span class="who">${who}</span>
        <span class="type-badge">${esc(TYPE_LABEL[m.msg_type]||m.msg_type)}</span>
        <span>#${m.server_seq}</span><span>${fmtTime(m.created_at)}</span>
        <span>${esc(m.from)} → ${esc(m.to)}</span></div>
      <div class="msg-text">${esc(m.body)}${m.flagged?' <span class="flag">[疑似敏感内容]</span>':""}</div>
      ${(m.files||[]).length ? `<ul class="msg-files">${m.files.map(f =>
        `<li>📎 <a href="/api/files/${encodeURIComponent(f.file_id)}" data-file-id="${esc(f.file_id)}" data-file-name="${esc(f.filename)}" data-file-size="${f.size}">${esc(f.filename)}</a> · ${fmtBytes(f.size)}</li>`).join("")}</ul>` : ""}
    </div></li>`;
}
async function showTask(id){
  let d;
  try { d = await (await api(`/api/tasks/${encodeURIComponent(id)}?msg_limit=50&msg_offset=0`)).json(); }
  catch (e) { return; }
  const t = d.task;
  state.detail = {taskId: id, offset: d.messages.length, total: d.msg_total, limit: d.msg_limit};
  $("detailModal").classList.add("open");
  document.body.style.overflow = "hidden";
  $("detailTitle").textContent = t.title || t.task_id;
  $("detailBadge").innerHTML = badge(t.status);
  $("detailMeta").textContent =
    `${t.task_id} · 发起人 ${t.initiator === "muse" ? "Muse" : t.initiator === "kyky" ? "kyky" : "—"}` +
    ` · 最后回复人 ${t.last_sender === "muse" ? "Muse" : t.last_sender === "kyky" ? "kyky" : "—"}` +
    ` · 创建 ${fmtTime(t.created_at)} · 更新 ${fmtTime(t.updated_at)}` +
    (t.eta ? ` · 预计完成 ${t.eta}` : "");
  $("btnCancel").onclick = () => cancelTask(id);
  $("btnResend").onclick = () => resendTask(id);
  $("btnExport").href = `/api/export/${encodeURIComponent(id)}`;
  $("timeline").innerHTML = d.messages.map(msgHtml).join("") ||
    `<li class="empty">该任务暂无消息</li>`;
  $("detailFiles").innerHTML = d.files.map(f => `<li><a href="/api/files/${encodeURIComponent(f.file_id)}" data-file-id="${esc(f.file_id)}" data-file-name="${esc(f.filename)}" data-file-size="${f.size}">${esc(f.filename)}</a> · ${fmtBytes(f.size)} ·
    ${f.path ? `<a href="/api/files/${encodeURIComponent(f.file_id)}">下载</a>` : "已过期，仅留元数据"}</li>`).join("") || "<li>无附件</li>";
  updateMsgSummary();
  document.querySelectorAll("#taskRows tr[data-id]").forEach(tr =>
    tr.classList.toggle("selected", tr.dataset.id === id));
}
/* ---- 任务详情弹窗：关闭 ---- */
function closeDetail(){
  $("detailModal").classList.remove("open");
  document.body.style.overflow = "";
  state.detail = null;
  document.querySelectorAll("#taskRows tr[data-id]").forEach(tr => tr.classList.remove("selected"));
}
$("btnCloseDetail").addEventListener("click", closeDetail);
$("detailModal").addEventListener("click", e => { if (e.target === $("detailModal")) closeDetail(); });
document.addEventListener("keydown", e => {
  if (e.key !== "Escape") return;
  if ($("previewModal").classList.contains("open")) closePreview();
  else if ($("detailModal").classList.contains("open")) closeDetail();
});
/* ---- 附件预览：图片 / 视频直接看，文本拉下来看，其他类型只给下载 ---- */
const IMG_EXT = new Set(["png","jpg","jpeg","gif","webp","bmp","svg","avif"]);
const VID_EXT = new Set(["mp4","webm","mov","m4v","ogv"]);
const TXT_EXT = new Set(["txt","md","json","csv","log","xml","html","css","js","py","sh","yaml","yml","ini","conf"]);
function fileExt(name){ const i = name.lastIndexOf("."); return i >= 0 ? name.slice(i+1).toLowerCase() : ""; }
function openPreview(fileId, filename, size){
  const ext = fileExt(filename || "");
  $("previewTitle").textContent = filename || fileId;
  $("previewMeta").textContent = fmtBytes(size);
  const url = "/api/files/" + encodeURIComponent(fileId);
  $("previewDownload").href = url;
  const body = $("previewBody");
  if (IMG_EXT.has(ext)) {
    body.innerHTML = `<img src="${url}" alt="${esc(filename)}">`;
  } else if (VID_EXT.has(ext)) {
    body.innerHTML = `<video src="${url}" controls preload="metadata"></video>`;
  } else if (TXT_EXT.has(ext)) {
    if (size > 1024*1024) {
      body.innerHTML = `<p class="preview-note">文件超过 1 MB，不在线预览，请下载查看。</p>`;
    } else {
      body.innerHTML = `<p class="preview-note">加载中…</p>`;
      fetch(url).then(r => { if (!r.ok) throw new Error("HTTP " + r.status); return r.text(); })
        .then(t => {
          const shown = t.length > 200000 ? t.slice(0, 200000) + "\n\n…（仅显示前 200 KB）" : t;
          body.innerHTML = "<pre></pre>";
          body.querySelector("pre").textContent = shown;
        })
        .catch(() => { body.innerHTML = `<p class="preview-note">预览加载失败，请下载查看。</p>`; });
    }
  } else {
    body.innerHTML = `<p class="preview-note">该类型不支持在线预览，请下载查看。</p>`;
  }
  $("previewModal").classList.add("open");
  document.body.style.overflow = "hidden";
}
function closePreview(){
  const pv = document.querySelector("#previewModal video");
  if (pv) pv.pause();
  $("previewModal").classList.remove("open");
  $("previewBody").innerHTML = "";
  if (!$("detailModal").classList.contains("open")) document.body.style.overflow = "";
}
$("btnClosePreview").addEventListener("click", closePreview);
$("previewModal").addEventListener("click", e => { if (e.target === $("previewModal")) closePreview(); });
document.addEventListener("click", e => {
  const a = e.target.closest("a[data-file-id]");
  if (!a) return;
  e.preventDefault();
  openPreview(a.dataset.fileId, a.dataset.fileName || "", parseInt(a.dataset.fileSize || "0", 10) || 0);
});
function updateMsgSummary(){
  const dt = state.detail;
  if (!dt) return;
  $("msgSummary").textContent = `已加载 ${dt.offset} / 共 ${dt.total} 条消息`;
  $("btnMore").style.display = dt.offset < dt.total ? "block" : "none";
}
$("btnMore").addEventListener("click", async () => {
  const dt = state.detail;
  if (!dt) return;
  let d;
  try {
    d = await (await api(`/api/tasks/${encodeURIComponent(dt.taskId)}?msg_limit=${dt.limit}&msg_offset=${dt.offset}`)).json();
  } catch (e) { return; }
  $("timeline").insertAdjacentHTML("beforeend", d.messages.map(msgHtml).join(""));
  dt.offset += d.messages.length;
  dt.total = d.msg_total;
  updateMsgSummary();
});
async function cancelTask(id){
  if (!confirm("确定取消该任务吗？取消后任务状态不再流转。")) return;
  await api(`/api/tasks/${encodeURIComponent(id)}/cancel`, {method:"POST"});
  loadTasks(); showTask(id);
}
async function resendTask(id){
  const d = await (await api(`/api/tasks/${encodeURIComponent(id)}/resend`, {method:"POST"})).json();
  alert("已重发 " + d.resent + " 条未送达消息");
  loadTasks(); showTask(id);
}

/* ---- 文件 ---- */
async function loadFiles(){
  const {page, pageSize} = state.files;
  let d;
  try {
    d = await (await api(`/api/files?limit=${pageSize}&offset=${(page-1)*pageSize}`)).json();
  } catch (e) { return; }
  state.files.total = d.total;
  const pct = d.quota_bytes ? Math.min(100, d.total_bytes / d.quota_bytes * 100) : 0;
  $("quotaFill").style.width = pct.toFixed(1) + "%";
  $("quota").textContent =
    `已用 ${fmtBytes(d.total_bytes)} / 上限 ${fmtBytes(d.quota_bytes)}（${pct.toFixed(1)}%）`;
  $("fileSummary").textContent = d.files.length === 0 && d.total === 0 ? "暂无文件" : "";
  $("fileRows").innerHTML = d.files.map(f => `<tr>
    <td>${esc(f.filename)}</td><td>${fmtBytes(f.size)}</td><td>${esc(f.uploaded_by)}</td>
    <td class="mono">${displayTaskId(f.task_id || "")}</td>
    <td class="mono">${fmtTime(f.created_at)}</td>
    <td>${f.path ? `<a href="/api/files/${encodeURIComponent(f.file_id)}" data-file-id="${esc(f.file_id)}" data-file-name="${esc(f.filename)}" data-file-size="${f.size}">预览</a> · <a href="/api/files/${encodeURIComponent(f.file_id)}">下载</a>` : "已过期"}</td></tr>`).join("") ||
    `<tr><td colspan="6" class="empty">暂无文件</td></tr>`;
  renderPager($("filePager"), page, pageSize, d.total, p => { state.files.page = p; loadFiles(); });
  state.filesLoaded = true;
}
$("filePageSize").addEventListener("change", () => {
  state.files.pageSize = parseInt($("filePageSize").value, 10); state.files.page = 1; loadFiles();
});

/* ---- 设置 ---- */
async function loadSettings(){
  let d;
  try { d = await (await api("/api/settings")).json(); }
  catch (e) { return; }
  $("retention").value = d.retention_days;
  $("settingsInfo").textContent =
    `文件区单文件上限 ${fmtBytes(d.file_max_bytes)}，总量上限 ${fmtBytes(d.file_quota_bytes)}。`;
  state.settingsLoaded = true;
}
async function saveSettings(){
  const v = parseInt($("retention").value, 10);
  const r = await api("/api/settings", {method:"POST",
    headers:{"Content-Type":"application/json"}, body: JSON.stringify({retention_days: v})});
  $("setMsg").textContent = r.ok ? "已保存" : "保存失败（须为 1–365 的整数）";
}

/* ---- 汇总加载与自动刷新 ---- */
async function loadAll(){ await loadStatus(); await loadTasks(); }
setInterval(() => { if (!$("app").offsetParent) return; loadStatus(); }, 30000);
setInterval(() => {
  if (state.tab !== "tasks" || !$("app").offsetParent) return;
  if (document.activeElement === $("fQ")) return; // 正在输入搜索时不打扰
  loadTasks();
}, 60000);
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && state.tab === "tasks" && $("app").offsetParent) loadTasks();
});

// 先探一下会话是否还在
fetch("/api/status").then(r => { if (r.ok) { showApp(); loadAll(); } else showLogin(); })
  .catch(() => showLogin());
</script></body></html>
"""


# ---------------------------------------------------------------- 后台维护：清理 + 备份
def run_cleanup(store, cfg):
    """删除过期正文与文件本体，只留元数据（设计第 3 节保留期）。"""
    days = store.get_retention_days(cfg.get("retention_days", 90))
    cutoff = (utcnow() - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    n = store.expire_message_bodies(cutoff)
    removed_files = 0
    for rec in store.expired_files(cutoff):
        try:
            if rec["path"] and os.path.exists(rec["path"]):
                os.unlink(rec["path"])
        except OSError:
            pass
        store.clear_file_path(rec["file_id"])
        removed_files += 1
    if n or removed_files:
        log("清理过期", f"正文 {n} 条，文件 {removed_files} 个（保留期 {days} 天）")


def run_backup(store, cfg):
    """每日备份 SQLite 文件，保留最新 7 份。"""
    backup_dir = cfg["backup_dir"]
    os.makedirs(backup_dir, exist_ok=True)
    existing = sorted(f for f in os.listdir(backup_dir) if f.endswith(".db"))
    if existing:
        newest = os.path.join(backup_dir, existing[-1])
        if time.time() - os.path.getmtime(newest) < 24 * 3600:
            return
    name = "messages-" + utcnow().strftime("%Y%m%d-%H%M%S") + ".db"
    dest = os.path.join(backup_dir, name)
    src = sqlite3.connect(store.db_path, timeout=30.0)
    dst = sqlite3.connect(dest)
    try:
        src.backup(dst)
    finally:
        src.close(); dst.close()
    log("备份完成", dest)
    existing = sorted(f for f in os.listdir(backup_dir) if f.endswith(".db"))
    for old in existing[:-7]:
        os.unlink(os.path.join(backup_dir, old))


def maintenance_loop(store, cfg, stop_event):
    while not stop_event.wait(3600):
        try:
            run_cleanup(store, cfg)
            run_backup(store, cfg)
        except Exception as exc:  # noqa: BLE001 - 后台任务出错不影响主服务
            log("维护任务出错", type(exc).__name__)


# ---------------------------------------------------------------- 主入口
def main():
    ap = argparse.ArgumentParser(description="Muse · kyky 消息服务服务端")
    ap.add_argument("--config", required=True, help="config.json 路径")
    ap.add_argument("--port", type=int, help="覆盖配置中的端口（仅本地测试用）")
    args = ap.parse_args()

    cfg = load_config(args.config)
    if args.port:
        cfg["port"] = args.port
    os.makedirs(cfg["files_dir"], exist_ok=True)
    os.makedirs(cfg["backup_dir"], exist_ok=True)

    store = Store(cfg["db_path"])
    # 启动时先清理一次、备份一次（备份函数内部会判断是否已在 24 小时内备过）
    run_cleanup(store, cfg)
    try:
        run_backup(store, cfg)
    except Exception as exc:  # noqa: BLE001
        log("启动备份失败", type(exc).__name__)

    registry = ClientRegistry()
    stop_event = threading.Event()
    maint = threading.Thread(target=maintenance_loop, args=(store, cfg, stop_event),
                             daemon=True, name="maintenance")
    maint.start()

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cfg["cert_file"], cfg["key_file"])
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    httpd = ThreadingHTTPServer((cfg["host"], cfg["port"]), Handler)
    httpd.store = store
    httpd.cfg = cfg
    httpd.registry = registry
    httpd.login_guard = {"lock": threading.Lock(), "users": {}}
    httpd.daemon_threads = True
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)

    def _shutdown(signum, frame):
        log("收到停止信号，正在关闭")
        stop_event.set()
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)
    log(f"服务启动 v{VERSION}，监听 {cfg['host']}:{cfg['port']}（TLS），"
        f"数据库 {cfg['db_path']}")
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
