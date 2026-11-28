#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Muse · kyky 消息服务 — 桥接客户端（bridge.py）

职责（设计第 2、4 节）：在 Muse / kyky 各自的运行环境里常驻，负责三件事——
  1. 保持一条到服务端的 wss 长连接（25 秒心跳、断线退避重连、重连后按
     server_seq 补发缺口）；
  2. 收到的消息先落盘到本地收件箱（原子写入 + fsync），落盘成功后才发
     ack；没落盘成功绝不回确认；
  3. 监视本地发件箱，Muse 写好的任务经 WS 发给服务端，收到服务端 ack
     后把发件箱文件移到已发送目录；失败则保留原文件重试，同一 msg_id
     绝不换号重发（服务端按 msg_id 去重）。

只用 Python 3.12 标准库，不依赖任何第三方包。
本文件不含任何令牌或密码——令牌只存在配置文件里（0600），启动时读入。

配置（JSON，见 bridge_config.example.json）：
  server_url   wss 地址，如 wss://rn.061125.xyz:9443
  api_url      https 地址（不填则由 server_url 把 wss:// 换成 https:// 推导）
  token        本方令牌（muse 或 kyky 各一个，互不相同）
  identity     本方身份：muse 或 kyky
  inbox_dir    收件箱目录（桥接客户端写，hook 扫）
  outbox_dir   发件箱目录（Muse 写，桥接客户端读）
  sent_dir     已发送目录（收到服务端 ack 后移入，做发送记录）
  state_file   状态文件：last_seq + 已处理 msg_id 清单（原子写入）
  log_file     可选，日志文件；不填只输出到 stdout
  ca_file      可选，本地自签测试证书的 CA/证书文件
  verify_tls   默认 true；本地自签测试时可设 false（正式环境必须 true）
  heartbeat_secs  默认 25；outbox_poll_secs 默认 1

收件箱文件格式：<server_seq 20 位补零>_<msg_id>.json，内容是服务端推送的
完整信封 + received_at + 本地下载的文件路径（见 README）。
发件箱文件格式（Muse / send_task.py 写）：见 README，写入时必须先写
.tmp 临时文件再改名，桥接客户端只认 *.json，忽略 *.tmp。

日志只记编号（task_id / msg_id / file_id）和时间，绝不记正文与令牌。
"""
import argparse
import base64
import hashlib
import http.client
import json
import mimetypes
import os
import re
import secrets
import signal
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.parse
import uuid
from datetime import datetime, timezone

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
BODY_MAX_BYTES = 64 * 1024
PROCESSED_CAP = 10000
RECONNECT_BACKOFF = [1, 2, 5, 10, 30, 60]
ACK_TIMEOUT = 30.0
SEND_RETRY_DELAY = 30.0
LOG_MAX_BYTES = 10 * 1024 * 1024
LOG_KEEP = 7
ALLOWED_TYPES = {"task", "eta", "progress", "result", "question", "ack", "received"}


def utcnow_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def uuid7():
    """UUIDv7：48 位毫秒时间戳 + 版本 7 + 62 位随机数（与服务端同算法）。"""
    ms = int(time.time() * 1000)
    rand = secrets.randbits(62)
    value = (ms << 80) | (7 << 76) | ((rand >> 50) << 64) | (0b10 << 62) | (rand & ((1 << 62) - 1))
    return str(uuid.UUID(int=value))


TASK_ID_RE = re.compile(r"^task_[0-9a-f]{8}-[0-9a-f]{6}$")


_generated_task_ids = set()


def new_task_id():
    """新任务编号：task_<8 位十六进制毫秒时间戳>-<6 位随机十六进制>，共 20 字符。
    时间部分沿用 UUIDv7 的前 8 位（毫秒时间戳高 32 位，保持时间有序、肉眼可辨
    大概时间）；随机 6 位（24 位）防止同一毫秒内两边同时建任务撞号。
    同一进程内用已生成集合去重（生成后若撞上就换随机部分重生成），保证本进程内
    绝不重复；跨进程仍靠随机位 + 服务端存在性检查兜底。
    注意：时间部分的 8 位十六进制是毫秒时间戳的高 32 位，约 65 秒才变一次，
    不能拿它当毫秒桶做计数器。
    msg_id / file_id 仍用 UUIDv7，不变。旧格式 task_<UUIDv7>（41 字符）继续有效。"""
    for _ in range(10):
        cand = f"task_{uuid7().split('-')[0]}-{secrets.token_hex(3)}"
        if cand not in _generated_task_ids:
            _generated_task_ids.add(cand)
            return cand
    raise RuntimeError("生成任务编号连续 10 次撞号")


def make_ssl_context(verify_tls=True, ca_file=None):
    if not verify_tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    if ca_file:
        return ssl.create_default_context(cafile=ca_file)
    return ssl.create_default_context()


def task_exists_via_api(api_url, token, task_id, verify_tls=True, ca_file=None):
    """查服务端是否已有该任务编号（令牌认证的 GET /api/tasks/<id>）。
    返回 True（已存在）/ False（404 不存在）/ None（网络或服务端异常，查不到）。
    调用方对 None 应记日志后按不存在处理（撞号概率极低，不应因此阻塞发送）。"""
    try:
        u = urllib.parse.urlparse(api_url.rstrip("/"))
        conn = http.client.HTTPSConnection(u.hostname, u.port or 443,
                                           context=make_ssl_context(verify_tls, ca_file),
                                           timeout=15)
        conn.request("GET", "/api/tasks/" + urllib.parse.quote(task_id, safe=""),
                     headers={"Authorization": f"Bearer {token}"})
        resp = conn.getresponse()
        resp.read()
        conn.close()
        if resp.status == 200:
            return True
        if resp.status == 404:
            return False
        return None
    except (OSError, ValueError):
        return None


def atomic_write_json(path, obj):
    """原子写 JSON：同目录写临时文件，fsync 后改名。"""
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    tmp = os.path.join(d, ".tmp-" + secrets.token_hex(8))
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    try:
        dfd = os.open(d, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


def atomic_write_bytes(path, data: bytes):
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    tmp = os.path.join(d, ".tmp-" + secrets.token_hex(8))
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def safe_filename(name):
    """收到的文件名只取 basename，去掉危险字符，防路径穿越。"""
    name = os.path.basename(name or "file")
    name = re.sub(r"[^A-Za-z0-9._\-]", "_", name)
    return name or "file"


class Logger:
    def __init__(self, log_file=None):
        self.log_file = log_file
        self.lock = threading.Lock()
        if log_file:
            os.makedirs(os.path.dirname(os.path.abspath(log_file)), exist_ok=True)

    def _rotate(self):
        if not self.log_file:
            return
        try:
            if os.path.exists(self.log_file) and os.path.getsize(self.log_file) > LOG_MAX_BYTES:
                for i in range(LOG_KEEP - 1, 0, -1):
                    old = f"{self.log_file}.{i}"
                    new = f"{self.log_file}.{i + 1}"
                    if os.path.exists(old):
                        os.replace(old, new)
                os.replace(self.log_file, f"{self.log_file}.1")
        except OSError:
            pass

    def log(self, *args):
        line = f"[{utcnow_iso()}] " + " ".join(str(a) for a in args)
        with self.lock:
            print(line, flush=True)
            if self.log_file:
                try:
                    self._rotate()
                    with open(self.log_file, "a", encoding="utf-8") as f:
                        f.write(line + "\n")
                except OSError:
                    pass


# ---------------------------------------------------------------- WebSocket 客户端
class WSConnection:
    """一条 wss 连接：握手、收发帧、ping/pong。只做传输，不做业务。"""

    def __init__(self, url, token, ssl_ctx, timeout=30):
        self.url = url
        self.token = token
        self.ssl_ctx = ssl_ctx
        self.timeout = timeout
        self.sock = None
        self.buf = bytearray()
        self.send_lock = threading.Lock()

    def connect(self):
        u = urllib.parse.urlparse(self.url)
        host, port = u.hostname, u.port or 443
        raw = socket.create_connection((host, port), timeout=self.timeout)
        self.sock = self.ssl_ctx.wrap_socket(raw, server_hostname=host)
        self.sock.settimeout(5)  # 收帧用短超时，靠上层循环检查停止标志
        key = base64.b64encode(os.urandom(16)).decode()
        req = (f"GET {u.path or '/ws'} HTTP/1.1\r\nHost: {host}:{port}\r\n"
               "Upgrade: websocket\r\nConnection: Upgrade\r\n"
               f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
               f"Authorization: Bearer {self.token}\r\n\r\n")
        self.sock.sendall(req.encode())
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("WS 握手无响应")
            resp += chunk
        status_line = resp.split(b"\r\n", 1)[0].decode(errors="replace")
        if "101" not in status_line:
            raise ConnectionError(f"WS 握手被拒：{status_line}")

    def _read_exact(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("WS 连接已断开")
            self.buf += chunk
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def recv_frame(self):
        """读一帧。返回 (opcode, payload)；5 秒无数据抛 socket.timeout。"""
        head = self._read_exact(2)
        opcode = head[0] & 0x0F
        length = head[1] & 0x7F
        if length == 126:
            length = struct.unpack("!H", self._read_exact(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", self._read_exact(8))[0]
        payload = self._read_exact(length) if length else b""
        # 服务端不掩码；若收到掩码帧按协议解掩码
        if head[1] & 0x80:
            mask = self._read_exact(4)
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        return opcode, payload

    def send_frame(self, payload: bytes, opcode=1):
        mask = os.urandom(4)
        header = bytearray([0x80 | opcode])
        n = len(payload)
        if n < 126:
            header.append(0x80 | n)
        elif n < 65536:
            header.append(0x80 | 126)
            header += struct.pack("!H", n)
        else:
            header.append(0x80 | 127)
            header += struct.pack("!Q", n)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        with self.send_lock:
            self.sock.sendall(bytes(header) + mask + masked)

    def send_json(self, obj):
        self.send_frame(json.dumps(obj, ensure_ascii=False).encode("utf-8"), opcode=1)

    def send_ping(self):
        with self.send_lock:
            self.sock.sendall(bytes([0x89, 0x80]) + os.urandom(4))

    def send_pong(self, payload=b""):
        with self.send_lock:
            header = bytearray([0x8A, 0x80 | len(payload)])
            mask = os.urandom(4)
            masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            self.sock.sendall(bytes(header) + mask + masked)

    def close(self):
        try:
            with self.send_lock:
                self.sock.sendall(bytes([0x88, 0x00]))
        except (OSError, AttributeError):
            pass
        try:
            self.sock.close()
        except (OSError, AttributeError):
            pass


# ---------------------------------------------------------------- 桥接客户端
class Bridge:
    def __init__(self, cfg):
        self.cfg = cfg
        self.identity = cfg["identity"]
        self.peer = "kyky" if self.identity == "muse" else "muse"
        self.logger = Logger(cfg.get("log_file"))
        self.stop_event = threading.Event()
        self.conn = None
        self.conn_lock = threading.Lock()
        self.last_seq = 0
        self.processed = []          # 已处理 msg_id（最近 PROCESSED_CAP 条）
        self.processed_set = set()
        self.state_lock = threading.Lock()
        self.pending = {}            # msg_id -> threading.Event（等服务端 ack）
        self.pending_lock = threading.Lock()
        self.retry_at = {}           # outbox 文件路径 -> 下次可重试时间戳
        self._load_state()
        for d in (cfg["inbox_dir"], cfg["outbox_dir"], cfg["sent_dir"]):
            os.makedirs(d, exist_ok=True)

    # -- 日志（只记编号，不记正文与令牌）--
    def log(self, *args):
        self.logger.log(*args)

    # -- 状态文件 --
    def _load_state(self):
        path = self.cfg["state_file"]
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    st = json.load(f)
                self.last_seq = int(st.get("last_seq") or 0)
                self.processed = list(st.get("processed") or [])[-PROCESSED_CAP:]
                self.processed_set = set(self.processed)
            except (ValueError, OSError, KeyError):
                self.last_seq, self.processed, self.processed_set = 0, [], set()

    def _save_state(self):
        with self.state_lock:
            atomic_write_json(self.cfg["state_file"], {
                "last_seq": self.last_seq,
                "processed": self.processed[-PROCESSED_CAP:],
            })

    def _mark_processed(self, msg_id, server_seq):
        with self.state_lock:
            if msg_id not in self.processed_set:
                self.processed.append(msg_id)
                self.processed_set.add(msg_id)
                if len(self.processed) > PROCESSED_CAP:
                    old = self.processed[:-PROCESSED_CAP]
                    del self.processed[:-PROCESSED_CAP]
                    self.processed_set.difference_update(old)
            if server_seq and server_seq > self.last_seq:
                self.last_seq = server_seq
        self._save_state()

    # -- TLS --
    def _ssl_context(self):
        return make_ssl_context(self.cfg.get("verify_tls", True), self.cfg.get("ca_file"))

    def _api_url(self):
        if self.cfg.get("api_url"):
            return self.cfg["api_url"].rstrip("/")
        return self.cfg["server_url"].replace("wss://", "https://").replace("ws://", "http://").rstrip("/")

    def _https_conn(self):
        u = urllib.parse.urlparse(self._api_url())
        return http.client.HTTPSConnection(u.hostname, u.port or 443,
                                           context=self._ssl_context(), timeout=60)

    # -- 任务编号：生成 + 撞号检查 --
    def task_exists(self, task_id):
        """查服务端是否已有该任务编号；查不到（网络异常等）时记日志后按不存在处理。"""
        ok = task_exists_via_api(self._api_url(), self.cfg["token"], task_id,
                                 self.cfg.get("verify_tls", True), self.cfg.get("ca_file"))
        if ok is None:
            self.log("任务编号检查失败，按不存在处理", task_id)
            return False
        return ok

    def new_unique_task_id(self, tries=5):
        """生成新任务编号；若服务端已存在则只换随机部分重生成（最多 tries 次）。"""
        task_id = new_task_id()
        for _ in range(tries):
            if not self.task_exists(task_id):
                return task_id
            self.log("任务编号撞号，换随机部分重生成", task_id)
            task_id = task_id.rsplit("-", 1)[0] + "-" + secrets.token_hex(3)
        return task_id

    # -- 文件上传 / 下载（HTTPS，独立于 WS）--
    def upload_file(self, task_id, path, filename=None):
        """上传一个文件，返回服务端元数据 {file_id, filename, size, sha256}。"""
        filename = filename or os.path.basename(path)
        size = os.path.getsize(path)
        boundary = "----muse-kyky-" + secrets.token_hex(16)
        u = urllib.parse.urlparse(self._api_url())
        conn = self._https_conn()
        # 手动算 Content-Length，分块流式上传（50MB 不必整段进内存）
        part1 = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"task_id\"\r\n\r\n"
                 f"{task_id}\r\n").encode()
        part2_head = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; "
                      f"filename=\"{filename}\"\r\n"
                      f"Content-Type: {mimetypes.guess_type(filename)[0] or 'application/octet-stream'}\r\n\r\n").encode()
        tail = f"\r\n--{boundary}--\r\n".encode()
        total = len(part1) + len(part2_head) + size + len(tail)
        try:
            conn.putrequest("POST", "/api/files/upload")
            conn.putheader("Authorization", f"Bearer {self.cfg['token']}")
            conn.putheader("Content-Type", f"multipart/form-data; boundary={boundary}")
            conn.putheader("Content-Length", str(total))
            conn.endheaders()
            conn.send(part1)
            conn.send(part2_head)
            with open(path, "rb") as f:
                while True:
                    chunk = f.read(65536)
                    if not chunk:
                        break
                    conn.send(chunk)
            conn.send(tail)
            resp = conn.getresponse()
            data = resp.read()
            if resp.status != 200:
                raise RuntimeError(f"上传被拒 {resp.status}：{data[:200].decode(errors='replace')}")
            return json.loads(data.decode("utf-8"))
        finally:
            conn.close()

    def download_file(self, meta, dest_dir):
        """按 file_id 下载并校验 SHA256，返回本地路径；失败抛错（不算送达）。"""
        file_id = meta["file_id"]
        expect_sha = meta.get("sha256", "")
        expect_size = int(meta.get("size") or 0)
        filename = safe_filename(meta.get("filename") or file_id)
        dest = os.path.join(dest_dir, f"{file_id}_{filename}")
        if os.path.exists(dest):
            h = hashlib.sha256()
            with open(dest, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
            if h.hexdigest() == expect_sha and (not expect_size or os.path.getsize(dest) == expect_size):
                return dest
        conn = self._https_conn()
        try:
            conn.request("GET", f"/api/files/{urllib.parse.quote(file_id)}",
                         headers={"Authorization": f"Bearer {self.cfg['token']}"})
            resp = conn.getresponse()
            if resp.status != 200:
                resp.read()
                raise RuntimeError(f"下载被拒 {resp.status}")
            tmp = dest + ".tmp-" + secrets.token_hex(8)
            h = hashlib.sha256()
            size = 0
            with open(tmp, "wb") as f:
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    f.write(chunk)
                    h.update(chunk)
                    size += len(chunk)
            if expect_sha and h.hexdigest() != expect_sha:
                os.unlink(tmp)
                raise RuntimeError("SHA256 校验不一致，已丢弃")
            if expect_size and size != expect_size:
                os.unlink(tmp)
                raise RuntimeError("文件大小不一致，已丢弃")
            os.replace(tmp, dest)
            return dest
        finally:
            conn.close()

    # -- 收消息：落盘 -> 下载附件 -> ack（落盘成功前绝不 ack）--
    def handle_incoming(self, wire):
        msg_id = wire.get("msg_id") or ""
        server_seq = int(wire.get("server_seq") or 0)
        task_id = wire.get("task_id") or ""
        if not msg_id:
            return
        if msg_id in self.processed_set:
            # 重复投递：只回 ack，不重复落盘（服务端已去重，这是双保险）
            self._send_ack(msg_id)
            return
        files_dir = os.path.join(self.cfg["inbox_dir"], "files")
        os.makedirs(files_dir, exist_ok=True)
        local_files = []
        try:
            for meta in (wire.get("files") or []):
                local_path = self.download_file(meta, files_dir)
                local_files.append({**meta, "local_path": local_path})
        except (OSError, RuntimeError, ValueError) as e:
            # 附件没下完：不算送达，不更新 last_seq、不 ack；
            # 下次重连服务端会按 last_seq 重新补发。
            self.log("附件下载失败，暂不确认", task_id, msg_id, str(e)[:100])
            return
        record = dict(wire)
        record["received_at"] = utcnow_iso()
        record["local_files"] = local_files
        inbox_path = os.path.join(
            self.cfg["inbox_dir"], f"{server_seq:020d}_{msg_id}.json")
        try:
            atomic_write_json(inbox_path, record)
        except OSError as e:
            self.log("收件箱落盘失败，暂不确认", task_id, msg_id, str(e)[:100])
            return
        self._mark_processed(msg_id, server_seq)
        self.log("收到消息已落盘", task_id, msg_id, f"seq={server_seq}")
        self._send_ack(msg_id)

    def _send_ack(self, msg_id):
        with self.conn_lock:
            conn = self.conn
        if conn is None:
            return
        try:
            conn.send_json({"type": "ack", "msg_id": msg_id})
        except (OSError, ValueError):
            pass

    def _on_ack_envelope(self, env):
        """服务端对我方发送的确认：唤醒等待的发送者。"""
        msg_id = env.get("msg_id") or ""
        with self.pending_lock:
            ev = self.pending.get(msg_id)
        if ev is not None:
            ev.set()

    def _on_error_envelope(self, env):
        msg_id = env.get("msg_id") or ""
        self.log("服务端拒绝", msg_id, str(env.get("error") or "")[:120])
        with self.pending_lock:
            ev = self.pending.get(msg_id)
        if ev is not None:
            ev.set()

    # -- 发消息：发件箱 -> 上传附件 -> WS 发送 -> 等 ack -> 移入已发送 --
    def _prepare_outgoing(self, env, path):
        """校验并发件箱信封补全字段；返回 (wire_msg, error)。"""
        to = env.get("to")
        mtype = env.get("type")
        body = env.get("body") or ""
        if to != self.peer:
            return None, f"to 须为 {self.peer}，收到 {to}"
        if mtype not in ALLOWED_TYPES or mtype in ("ack",):
            return None, f"type 非法：{mtype}"
        if len(body.encode("utf-8")) > BODY_MAX_BYTES:
            return None, "正文超过 64KB"
        task_id = env.get("task_id") or self.new_unique_task_id()
        msg_id = env.get("msg_id") or f"msg_{self.identity}_{uuid7()}"
        wire = {"msg_id": msg_id, "task_id": task_id, "from": self.identity,
                "to": to, "type": mtype, "body": body,
                "reply_to": env.get("reply_to"),
                "created_at": env.get("created_at") or utcnow_iso()}
        if env.get("eta"):
            wire["eta"] = env["eta"]
        files = []
        for f in (env.get("files") or []):
            if f.get("file_id"):
                files.append({"file_id": f["file_id"], "filename": f.get("filename") or f["file_id"],
                              "size": f.get("size") or 0, "sha256": f.get("sha256") or ""})
            elif f.get("path"):
                local_path = f["path"]
                if not os.path.exists(local_path):
                    return None, f"附件不存在：{local_path}"
                meta = self.upload_file(task_id, local_path, f.get("filename"))
                files.append(meta)
                self.log("文件已上传", task_id, msg_id, meta["file_id"], meta["size"])
        if files:
            wire["files"] = files
        return wire, None

    def send_outbox_file(self, path):
        """处理一个发件箱文件。成功返回 True（已移入 sent_dir）。"""
        try:
            with open(path, "r", encoding="utf-8") as f:
                env = json.load(f)
        except (ValueError, OSError) as e:
            self.log("发件箱文件无法解析，移入 .bad", os.path.basename(path), str(e)[:100])
            self._move_bad(path)
            return False
        if not isinstance(env, dict):
            self.log("发件箱文件不是 JSON 对象，移入 .bad", os.path.basename(path))
            self._move_bad(path)
            return False
        try:
            wire, err = self._prepare_outgoing(env, path)
        except (OSError, RuntimeError, ValueError) as e:
            self.log("发送准备失败，稍后重试", str(e)[:120])
            self.retry_at[path] = time.time() + SEND_RETRY_DELAY
            return False
        if err:
            self.log("发件箱信封非法，移入 .bad", str(err)[:120])
            self._move_bad(path)
            return False
        with self.conn_lock:
            conn = self.conn
        if conn is None:
            return False
        ev = threading.Event()
        with self.pending_lock:
            self.pending[wire["msg_id"]] = ev
        try:
            conn.send_json(wire)
        except (OSError, ValueError):
            with self.pending_lock:
                self.pending.pop(wire["msg_id"], None)
            self.retry_at[path] = time.time() + SEND_RETRY_DELAY
            return False
        if not ev.wait(ACK_TIMEOUT):
            # 超时：消息可能已落库（服务端 ack 丢失），保留原文件稍后重试；
            # 重试用同一 msg_id，服务端按去重回 duplicate ack，不会重复执行。
            self.log("等服务端 ack 超时，稍后重试", wire["task_id"], wire["msg_id"])
            with self.pending_lock:
                self.pending.pop(wire["msg_id"], None)
            self.retry_at[path] = time.time() + SEND_RETRY_DELAY
            return False
        with self.pending_lock:
            self.pending.pop(wire["msg_id"], None)
        self.retry_at.pop(path, None)
        dest = os.path.join(self.cfg["sent_dir"], os.path.basename(path))
        try:
            os.replace(path, dest)
        except OSError:
            pass
        self.log("已发送并确认", wire["task_id"], wire["msg_id"])
        return True

    def _move_bad(self, path):
        bad_dir = os.path.join(self.cfg["outbox_dir"], ".bad")
        os.makedirs(bad_dir, exist_ok=True)
        try:
            os.replace(path, os.path.join(bad_dir, os.path.basename(path)))
        except OSError:
            pass

    def scan_outbox(self):
        now = time.time()
        try:
            names = sorted(os.listdir(self.cfg["outbox_dir"]))
        except OSError:
            return
        for name in names:
            if not name.endswith(".json"):
                continue
            path = os.path.join(self.cfg["outbox_dir"], name)
            if not os.path.isfile(path):
                continue
            if self.retry_at.get(path, 0) > now:
                continue
            if self.stop_event.is_set():
                return
            self.send_outbox_file(path)

    # -- 连接与接收循环 --
    def _receiver_loop(self, conn):
        while not self.stop_event.is_set():
            try:
                opcode, payload = conn.recv_frame()
            except socket.timeout:
                continue
            except (ConnectionError, OSError, ValueError, struct.error):
                return
            if opcode == 9:  # 服务端 ping -> 回 pong
                try:
                    conn.send_pong(payload)
                except (OSError, ValueError):
                    return
                continue
            if opcode == 8:  # 服务端要求关闭
                return
            if opcode == 10:  # pong
                continue
            if opcode != 1:
                continue
            try:
                env = json.loads(payload.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                continue
            if not isinstance(env, dict):
                continue
            etype = env.get("type")
            if etype == "message":
                try:
                    self.handle_incoming(env)
                except Exception as e:  # noqa: BLE001 - 接收处理绝不能打断连接
                    self.log("处理收到的消息异常", str(e)[:120])
            elif etype == "ack":
                self._on_ack_envelope(env)
            elif etype == "error":
                self._on_error_envelope(env)
            elif etype == "hello":
                # hello 只在握手后由服务端发一次（补发列表在里面）
                for wire in (env.get("queued") or []):
                    if isinstance(wire, dict):
                        try:
                            self.handle_incoming(wire)
                        except Exception as e:  # noqa: BLE001
                            self.log("处理补发消息异常", str(e)[:120])
                if env.get("server_seq"):
                    # 补发列表处理完后再以服务端最大序号为准（只前进不后退）
                    with self.state_lock:
                        if int(env["server_seq"]) > self.last_seq:
                            self.last_seq = int(env["server_seq"])
                    self._save_state()
            # pong / 其他信封忽略

    def _connect_once(self):
        conn = WSConnection(self.cfg["server_url"], self.cfg["token"], self._ssl_context())
        conn.connect()
        with self.conn_lock:
            self.conn = conn
        conn.send_json({"type": "hello", "last_seq": self.last_seq})
        self.log("已连接", self.cfg["server_url"], f"last_seq={self.last_seq}")
        return conn

    def run(self):
        attempt = 0
        while not self.stop_event.is_set():
            try:
                conn = self._connect_once()
            except (ConnectionError, OSError, ValueError, ssl.SSLError) as e:
                delay = RECONNECT_BACKOFF[min(attempt, len(RECONNECT_BACKOFF) - 1)]
                attempt += 1
                self.log("连接失败", str(e)[:120], f"{delay}s 后重试")
                self.stop_event.wait(delay)
                continue
            attempt = 0
            receiver = threading.Thread(target=self._receiver_loop, args=(conn,),
                                        name="ws-receiver", daemon=True)
            receiver.start()
            last_ping = 0.0
            try:
                while not self.stop_event.is_set() and receiver.is_alive():
                    now = time.time()
                    if now - last_ping >= self.cfg.get("heartbeat_secs", 25):
                        try:
                            conn.send_ping()
                        except (OSError, ValueError):
                            break
                        last_ping = now
                    with self.conn_lock:
                        connected = self.conn is conn
                    if connected:
                        try:
                            self.scan_outbox()
                        except Exception as e:  # noqa: BLE001 - 扫描异常不打断连接
                            self.log("扫描发件箱异常", str(e)[:120])
                    self.stop_event.wait(self.cfg.get("outbox_poll_secs", 1))
            finally:
                with self.conn_lock:
                    if self.conn is conn:
                        self.conn = None
                try:
                    conn.close()
                except (OSError, ValueError):
                    pass
                receiver.join(timeout=5)
                if not self.stop_event.is_set():
                    self.log("连接断开，准备重连")
        self._save_state()
        self.log("桥接客户端已停止")


def load_config(path):
    with open(path, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    for key in ("server_url", "token", "identity", "inbox_dir", "outbox_dir",
                "sent_dir", "state_file"):
        if not cfg.get(key):
            raise ValueError(f"配置缺少 {key}")
    if cfg["identity"] not in ("muse", "kyky"):
        raise ValueError("identity 须为 muse 或 kyky")
    if "CHANGE_ME" in json.dumps(cfg) or "PLACEHOLDER" in json.dumps(cfg):
        raise ValueError("配置含占位值，请用真实令牌填写")
    cfg.setdefault("heartbeat_secs", 25)
    cfg.setdefault("outbox_poll_secs", 1)
    cfg.setdefault("verify_tls", True)
    return cfg


def main():
    ap = argparse.ArgumentParser(description="Muse · kyky 消息服务桥接客户端")
    ap.add_argument("--config", required=True, help="桥接配置文件路径（JSON）")
    ap.add_argument("--server-url", help="覆盖配置中的 wss 地址")
    ap.add_argument("--token", help="覆盖配置中的令牌")
    ap.add_argument("--identity", choices=["muse", "kyky"], help="覆盖配置中的身份")
    ap.add_argument("--inbox", help="覆盖收件箱目录")
    ap.add_argument("--outbox", help="覆盖发件箱目录")
    ap.add_argument("--sent", help="覆盖已发送目录")
    ap.add_argument("--state", help="覆盖状态文件路径")
    ap.add_argument("--log-file", help="覆盖日志文件路径")
    ap.add_argument("--insecure", action="store_true", help="不校验 TLS 证书（仅本地自签测试）")
    args = ap.parse_args()
    try:
        cfg = load_config(args.config)
    except (OSError, ValueError, KeyError) as e:
        print(f"配置错误：{e}", file=sys.stderr)
        return 2
    if args.server_url:
        cfg["server_url"] = args.server_url
    if args.token:
        cfg["token"] = args.token
    if args.identity:
        cfg["identity"] = args.identity
    if args.inbox:
        cfg["inbox_dir"] = args.inbox
    if args.outbox:
        cfg["outbox_dir"] = args.outbox
    if args.sent:
        cfg["sent_dir"] = args.sent
    if args.state:
        cfg["state_file"] = args.state
    if args.log_file:
        cfg["log_file"] = args.log_file
    if args.insecure:
        cfg["verify_tls"] = False
    bridge = Bridge(cfg)

    def _stop(signum, frame):
        bridge.log(f"收到信号 {signum}，正在停止")
        bridge.stop_event.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    bridge.log("桥接客户端启动", cfg["identity"], cfg["server_url"])
    bridge.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
