#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""服务端本地自测：自签证书 + 临时端口 + 临时目录，跑完即删。

覆盖（对应任务书）：
  (1) HTTPS 控制台加载与登录（错密码拒绝）
  (2) 双边 WS 收发与送达确认
  (3) 重复 msg_id 去重
  (4) 离线排队 3 条，重连按 server_seq 顺序补发
  (5) 1MB 文件上传下载 SHA256 一致；51MB 上传拒绝
  (6) 任务状态 task -> eta -> result 变为 completed
  (7) 错误令牌拒绝
  (8) 新建任务标题截断为首行 48 字（v1.1.1，【…】前缀保留）；新格式任务编号经 WS 建任务可查

用法：python3 test_server.py
退出码 0 表示全部通过。
"""
import base64
import hashlib
import http.client
import json
import os
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bridge"))
import server as srv  # noqa: E402  (复用服务端的 uuid7)
from bridge import new_task_id, TASK_ID_RE  # noqa: E402  (新格式任务编号)

PORT = 19443
HOST = "127.0.0.1"
RESULTS = []


def check(name, fn):
    try:
        fn()
    except Exception as exc:  # noqa: BLE001
        RESULTS.append((name, False, f"{type(exc).__name__}: {exc}"))
        print(f"FAIL  {name}: {type(exc).__name__}: {exc}")
    else:
        RESULTS.append((name, True, ""))
        print(f"PASS  {name}")


def assert_eq(a, b, what=""):
    if a != b:
        raise AssertionError(f"{what} 期望 {b!r}，实际 {a!r}")


def assert_true(cond, what=""):
    if not cond:
        raise AssertionError(f"断言失败：{what}")


# ---------------------------------------------------------------- HTTPS 工具
CTX = ssl._create_unverified_context()


def https_request(method, path, body=None, headers=None, cookies=None):
    conn = http.client.HTTPSConnection(HOST, PORT, context=CTX, timeout=15)
    h = dict(headers or {})
    if cookies:
        h["Cookie"] = cookies
    raw = None
    if body is not None:
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        h.setdefault("Content-Type", "application/json")
    conn.request(method, path, body=raw, headers=h)
    resp = conn.getresponse()
    data = resp.read()
    conn.close()
    return resp.status, dict(resp.getheaders()), data


def login_cookies(username, password):
    status, headers, data = https_request("POST", "/api/login",
                                          {"username": username, "password": password})
    if status != 200:
        return status, None
    set_cookie = headers.get("Set-Cookie", "")
    return status, set_cookie.split(";")[0]


# ---------------------------------------------------------------- WS 客户端（标准库手写）
class WSAuthError(Exception):
    pass


class WSClient:
    def __init__(self, token):
        raw = socket.create_connection((HOST, PORT), timeout=10)
        self.sock = CTX.wrap_socket(raw, server_hostname=HOST)
        self.sock.settimeout(10)
        self.buf = bytearray()
        key = base64.b64encode(os.urandom(16)).decode()
        req = (f"GET /ws HTTP/1.1\r\nHost: {HOST}:{PORT}\r\nUpgrade: websocket\r\n"
               f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
               f"Sec-WebSocket-Version: 13\r\nAuthorization: Bearer {token}\r\n\r\n")
        self.sock.sendall(req.encode())
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise WSAuthError("握手无响应")
            resp += chunk
        head, _, rest = resp.partition(b"\r\n\r\n")
        self.buf += rest
        status_line = head.split(b"\r\n", 1)[0].decode()
        if "101" not in status_line:
            raise WSAuthError(f"握手被拒：{status_line} {head.decode(errors='replace')[:300]}")

    def _read_exact(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("WS 连接已断开")
            self.buf += chunk
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def send_json(self, obj):
        payload = json.dumps(obj, ensure_ascii=False).encode()
        mask = os.urandom(4)
        header = bytearray([0x81])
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
        self.sock.sendall(bytes(header) + mask + masked)

    def _recv_frame(self):
        head = self._read_exact(2)
        opcode = head[0] & 0x0F
        length = head[1] & 0x7F
        if length == 126:
            length = struct.unpack("!H", self._read_exact(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", self._read_exact(8))[0]
        payload = self._read_exact(length) if length else b""
        return opcode, payload

    def recv_json(self, timeout=10):
        self.sock.settimeout(timeout)
        while True:
            opcode, payload = self._recv_frame()
            if opcode == 9:  # ping -> pong
                header = bytearray([0x8A, len(payload)])
                self.sock.sendall(bytes(header) + payload)
                continue
            if opcode == 8:
                raise ConnectionError("WS 被服务端关闭")
            if opcode == 1:
                return json.loads(payload.decode("utf-8"))
            # 其他帧忽略，继续等

    def close(self):
        try:
            self.sock.sendall(bytes([0x88, 0x00]))
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


# ---------------------------------------------------------------- 主流程
def main():
    tmp = tempfile.mkdtemp(prefix="mk-test-")
    print(f"临时目录：{tmp}")
    try:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                        "-keyout", f"{tmp}/key.pem", "-out", f"{tmp}/cert.pem",
                        "-days", "2", "-nodes", "-subj", "/CN=localhost"],
                       check=True, capture_output=True)
        salt = secrets.token_bytes(16)
        pw_hash = hashlib.pbkdf2_hmac("sha256", b"TestPass123!", salt, 200_000).hex()
        cfg = {
            "host": HOST, "port": PORT,
            "cert_file": f"{tmp}/cert.pem", "key_file": f"{tmp}/key.pem",
            "db_path": f"{tmp}/messages.db", "files_dir": f"{tmp}/files",
            "backup_dir": f"{tmp}/backups",
            "tokens": {"muse": secrets.token_hex(32), "kyky": secrets.token_hex(32)},
            "console_users": [{"username": "admin", "salt_hex": salt.hex(),
                               "password_hash_hex": pw_hash}],
            "retention_days": 90,
            "file_quota_bytes": 2 * 1024 ** 3,
            "file_max_bytes": 50 * 1024 ** 2,
        }
        cfg_path = f"{tmp}/config.json"
        with open(cfg_path, "w", encoding="utf-8") as f:
            json.dump(cfg, f)
        log_path = f"{tmp}/server.log"
        with open(log_path, "w", encoding="utf-8") as logf:
            proc = subprocess.Popen(
                [sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                              "server.py"),
                 "--config", cfg_path],
                stdout=logf, stderr=subprocess.STDOUT)
        state = {}
        try:
            # 等待服务就绪
            deadline = time.time() + 20
            up = False
            while time.time() < deadline:
                try:
                    status, _, _ = https_request("GET", "/")
                    if status == 200:
                        up = True
                        break
                except OSError:
                    pass
                time.sleep(0.3)
            assert_true(up, "服务端 20 秒内未就绪（见 server.log）")

            def t1_console_login():
                status, _, data = https_request("GET", "/")
                assert_eq(status, 200, "控制台首页状态码")
                assert_true("消息控制台" in data.decode("utf-8"), "控制台首页内容")
                status, _ = login_cookies("admin", "错密码")
                assert_eq(status, 401, "错密码应 401")
                status, cookie = login_cookies("admin", "TestPass123!")
                assert_eq(status, 200, "正确密码应 200")
                assert_true(cookie and cookie.startswith("session="), "登录应返回会话 Cookie")
                state["cookie"] = cookie

            check("(1) 控制台加载与登录", t1_console_login)

            def t2_ws_send_receive():
                muse = WSClient(cfg["tokens"]["muse"])
                kyky = WSClient(cfg["tokens"]["kyky"])
                state["muse"], state["kyky"] = muse, kyky
                muse.send_json({"type": "hello", "last_seq": 0})
                hello = muse.recv_json()
                assert_eq(hello["type"], "hello", "muse hello 回应")
                kyky.send_json({"type": "hello", "last_seq": 0})
                hello = kyky.recv_json()
                assert_eq(hello["type"], "hello", "kyky hello 回应")
                assert_eq(hello["queued"], [], "初始队列应为空")
                task_id = "task_" + srv.uuid7()
                msg_id = "msg_muse_" + srv.uuid7()
                state["task1"], state["msg1"] = task_id, msg_id
                muse.send_json({"type": "task", "msg_id": msg_id, "task_id": task_id,
                                "from": "muse", "to": "kyky",
                                "body": "测试任务：整理本周台账",
                                "created_at": srv.utcnow_iso()})
                ack = muse.recv_json()
                assert_eq(ack["type"], "ack", "muse 应收到 ack")
                assert_eq(ack["duplicate"], False, "首次发送不应判重")
                assert_true(ack["server_seq"] > 0, "ack 应带 server_seq")
                state["seq1"] = ack["server_seq"]
                push = kyky.recv_json()
                assert_eq(push["type"], "message", "kyky 应收到推送")
                assert_eq(push["msg_id"], msg_id, "推送 msg_id")
                assert_eq(push["server_seq"], ack["server_seq"], "推送 server_seq 与 ack 一致")
                assert_eq(push["msg_type"], "task", "推送消息类型")
                kyky.send_json({"type": "ack", "msg_id": msg_id})
                ack2 = kyky.recv_json()
                assert_eq(ack2["status"], "delivered", "送达确认后状态为 delivered")
                status, _, data = https_request("GET", f"/api/tasks/{task_id}",
                                                cookies=state["cookie"])
                assert_eq(status, 200, "任务详情接口")
                assert_eq(json.loads(data)["task"]["status"], "delivered", "任务状态应为 delivered")

            check("(2) 双边 WS 收发与送达确认", t2_ws_send_receive)

            def t3_duplicate():
                muse = state["muse"]
                muse.send_json({"type": "task", "msg_id": state["msg1"],
                                "task_id": state["task1"], "from": "muse", "to": "kyky",
                                "body": "测试任务：整理本周台账"})
                ack = muse.recv_json()
                assert_eq(ack["duplicate"], True, "重发同一 msg_id 应判重")
                assert_eq(ack["server_seq"], state["seq1"], "判重 ack 应回原 server_seq")
                status, _, data = https_request("GET", f"/api/tasks/{state['task1']}",
                                                cookies=state["cookie"])
                assert_eq(len(json.loads(data)["messages"]), 1, "重复消息不应多存一条")

            check("(3) 重复 msg_id 去重", t3_duplicate)

            def t4_offline_queue():
                state["kyky"].close()
                time.sleep(0.2)
                muse = state["muse"]
                seqs = []
                for i in range(3):
                    mid = "msg_muse_" + srv.uuid7()
                    tid = "task_" + srv.uuid7()
                    muse.send_json({"type": "task", "msg_id": mid, "task_id": tid,
                                    "from": "muse", "to": "kyky", "body": f"离线任务 {i + 1}"})
                    ack = muse.recv_json()
                    assert_eq(ack["duplicate"], False, f"离线任务 {i + 1} ack")
                    seqs.append(ack["server_seq"])
                state["offline_seqs"] = seqs
                kyky2 = WSClient(cfg["tokens"]["kyky"])
                state["kyky"] = kyky2
                kyky2.send_json({"type": "hello", "last_seq": state["seq1"]})
                hello = kyky2.recv_json()
                assert_eq(hello["type"], "hello", "重连 hello 回应")
                queued = hello["queued"]
                assert_eq(len(queued), 3, "重连应补发 3 条")
                got = [m["server_seq"] for m in queued]
                assert_eq(got, seqs, "补发顺序与 server_seq 应与发送顺序一致")
                assert_eq([m["msg_type"] for m in queued], ["task"] * 3, "补发类型")

            check("(4) 离线排队 3 条重连补发", t4_offline_queue)

            def t5_file_upload_download():
                data_1mb = os.urandom(1024 * 1024)
                sha = hashlib.sha256(data_1mb).hexdigest()
                boundary = "----mk-test-boundary-1234"
                task_id = "task_" + srv.uuid7()
                body = (f"--{boundary}\r\n"
                        f'Content-Disposition: form-data; name="task_id"\r\n\r\n{task_id}\r\n'
                        f"--{boundary}\r\n"
                        f'Content-Disposition: form-data; name="file"; filename="report.txt"\r\n'
                        f"Content-Type: text/plain\r\n\r\n").encode() + data_1mb + \
                       f"\r\n--{boundary}--\r\n".encode()
                status, _, resp = https_request(
                    "POST", "/api/files/upload", body=body,
                    headers={"Content-Type": f"multipart/form-data; boundary={boundary}",
                             "Authorization": f"Bearer {cfg['tokens']['muse']}"})
                assert_eq(status, 200, f"1MB 上传应 200，实际 {resp[:200]!r}")
                info = json.loads(resp)
                assert_eq(info["sha256"], sha, "上传返回的 SHA256")
                assert_eq(info["size"], len(data_1mb), "上传返回的大小")
                file_id = info["file_id"]
                state["file_id"] = file_id
                status, _, down = https_request(
                    "GET", f"/api/files/{file_id}",
                    headers={"Authorization": f"Bearer {cfg['tokens']['kyky']}"})
                assert_eq(status, 200, "下载应 200")
                assert_eq(hashlib.sha256(down).hexdigest(), sha, "下载 SHA256 一致")
                assert_eq(down, data_1mb, "下载内容一致")
                # 51MB 拒绝：写临时大文件再上传（不全进内存）
                big_path = f"{tmp}/big.bin"
                with open(big_path, "wb") as f:
                    chunk = b"B" * (1024 * 1024)
                    for _ in range(51):
                        f.write(chunk)
                conn = http.client.HTTPSConnection(HOST, PORT, context=CTX, timeout=60)
                conn.putrequest("POST", "/api/files/upload")
                conn.putheader("Authorization", f"Bearer {cfg['tokens']['muse']}")
                conn.putheader("Content-Type", f"multipart/form-data; boundary={boundary}")
                head = (f"--{boundary}\r\n"
                        f'Content-Disposition: form-data; name="task_id"\r\n\r\n{task_id}\r\n'
                        f"--{boundary}\r\n"
                        f'Content-Disposition: form-data; name="file"; filename="big.bin"\r\n'
                        f"Content-Type: application/octet-stream\r\n\r\n").encode()
                tail = f"\r\n--{boundary}--\r\n".encode()
                total = len(head) + 51 * 1024 * 1024 + len(tail)
                conn.putheader("Content-Length", str(total))
                conn.endheaders()
                conn.send(head)
                with open(big_path, "rb") as f:
                    while True:
                        b = f.read(65536)
                        if not b:
                            break
                        conn.send(b)
                conn.send(tail)
                resp = conn.getresponse()
                resp.read()
                conn.close()
                assert_eq(resp.status, 400, f"51MB 上传应 400，实际 {resp.status}")

            check("(5) 文件上传下载与 51MB 拒绝", t5_file_upload_download)

            def t6_status_transitions():
                muse, kyky = state["muse"], state["kyky"]
                task_id = "task_" + srv.uuid7()
                state["task6"] = task_id
                muse.send_json({"type": "task", "msg_id": "msg_muse_" + srv.uuid7(),
                                "task_id": task_id, "from": "muse", "to": "kyky",
                                "body": "测试任务：核对一笔报销"})
                ack = muse.recv_json()
                assert_eq(ack["duplicate"], False, "task6 ack")
                push = kyky.recv_json()
                assert_eq(push["msg_id"] and push["task_id"], task_id, "kyky 收到 task6")
                kyky.send_json({"type": "eta", "msg_id": "msg_kyky_" + srv.uuid7(),
                                "task_id": task_id, "from": "kyky", "to": "muse",
                                "body": "预计 30 分钟", "eta": "30 分钟"})
                ack = kyky.recv_json()
                assert_eq(ack["duplicate"], False, "eta ack")
                push = muse.recv_json()
                assert_eq(push["msg_type"], "eta", "muse 收到 eta 推送")
                status, _, data = https_request("GET", f"/api/tasks/{task_id}",
                                                cookies=state["cookie"])
                assert_eq(json.loads(data)["task"]["status"], "in_progress", "eta 后应为 in_progress")
                kyky.send_json({"type": "result", "msg_id": "msg_kyky_" + srv.uuid7(),
                                "task_id": task_id, "from": "kyky", "to": "muse",
                                "body": "已完成：报销已核对无误"})
                ack = kyky.recv_json()
                assert_eq(ack["duplicate"], False, "result ack")
                push = muse.recv_json()
                assert_eq(push["msg_type"], "result", "muse 收到 result 推送")
                status, _, data = https_request("GET", f"/api/tasks/{task_id}",
                                                cookies=state["cookie"])
                assert_eq(json.loads(data)["task"]["status"], "completed", "result 后应为 completed")

            check("(6) 任务状态流转至 completed", t6_status_transitions)

            def t7_wrong_token():
                try:
                    WSClient("00" * 32)
                except WSAuthError:
                    return
                raise AssertionError("错误令牌应被拒绝，却连上了")

            check("(7) 错误令牌拒绝", t7_wrong_token)

            def t8_title_truncated_to_48():
                muse = state["muse"]
                long_first = ("【测试任务】这是一个非常长的任务标题，用来验证新建任务时标题"
                              "只取正文首行的前 48 个字符，多余的部分应当被截断掉不要出现在标题里")
                assert_true(len(long_first) > 48, "测试用首行须超过 48 字")
                task_id = "task_" + srv.uuid7()
                muse.send_json({"type": "task", "msg_id": "msg_muse_" + srv.uuid7(),
                                "task_id": task_id, "from": "muse", "to": "kyky",
                                "body": long_first + "\n第二行正文不应进入标题"})
                ack = muse.recv_json()
                assert_eq(ack["duplicate"], False, "长标题任务 ack")
                status, _, data = https_request("GET", f"/api/tasks/{task_id}",
                                                cookies=state["cookie"])
                assert_eq(status, 200, "长标题任务详情接口")
                title = json.loads(data)["task"]["title"]
                assert_eq(title, long_first[:48], "标题应为首行前 48 字")
                assert_true(len(title) <= 48, "标题长度不超过 48 字")
                assert_true(title.startswith("【测试任务】"), "【…】前缀应保留")
                # 新格式编号经 WS 建任务可查（旧格式由 (2) 覆盖）
                new_tid = new_task_id()
                assert_true(TASK_ID_RE.match(new_tid) is not None, "新编号应合规")
                muse.send_json({"type": "task", "msg_id": "msg_muse_" + srv.uuid7(),
                                "task_id": new_tid, "from": "muse", "to": "kyky",
                                "body": "新格式编号任务"})
                ack = muse.recv_json()
                assert_eq(ack["duplicate"], False, "新格式任务 ack")
                status, _, data = https_request("GET", f"/api/tasks/{new_tid}",
                                                cookies=state["cookie"])
                assert_eq(status, 200, "新格式任务详情接口")
                assert_eq(json.loads(data)["task"]["task_id"], new_tid, "新格式任务可查")

            check("(8) 新建任务标题截断为 48 字", t8_title_truncated_to_48)

        finally:
            for c in (state.get("muse"), state.get("kyky")):
                try:
                    if c:
                        c.close()
                except Exception:
                    pass
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
            print(f"服务端日志：{log_path}")
    finally:
        pass  # 临时目录在下面按结果决定是否保留

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    if passed == len(RESULTS):
        shutil.rmtree(tmp, ignore_errors=True)
    else:
        print(f"临时目录已保留（可查服务端日志）：{tmp}")
    print(f"\n==== 结果：{passed}/{len(RESULTS)} 通过 ====")
    for name, ok, err in RESULTS:
        if not ok:
            print(f"  FAIL {name}: {err}")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
