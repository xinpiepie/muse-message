#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""桥接客户端本地双边自测。

启动真实 server.py（临时端口 + 自签证书 + 临时目录），再起两个桥接
实例（muse 与 kyky，不同目录、不同令牌），验证：
  (1) muse 发任务 -> kyky 收件箱落盘、服务端确认送达
  (2) kyky 回 result -> muse 收件箱落盘、任务状态 completed
  (3) muse 桥接被 kill -9 后重启：离线期间的 2 条任务按序补发、无重复
  (4) 同一 msg_id 手动重发：接收方收件箱只留一份
  (5) 1MB 文件随任务发送：接收方下载成功且 SHA256 一致
只用临时目录与自签证书，不连线上服务；令牌只存在临时配置里，跑完即删。
"""
import hashlib
import json
import os
import random
import re
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER_DIR = os.path.join(HERE, "..", "server")
PORT = 19444
HOST = "127.0.0.1"

PASS_COUNT = [0]


def check(name, cond, detail=""):
    if cond:
        PASS_COUNT[0] += 1
        print(f"PASS  ({name}) {detail}")
    else:
        print(f"FAIL  ({name}) {detail}")
        raise AssertionError(name)


def wait_for(fn, timeout=25, desc=""):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if fn():
                return True
        except Exception:  # noqa: BLE001 - 轮询中忽略瞬时错误
            pass
        time.sleep(0.3)
    raise AssertionError(f"等待超时：{desc}")


def wait_port(port, timeout=20):
    import socket
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((HOST, port), timeout=2):
                return
        except OSError:
            time.sleep(0.3)
    raise AssertionError("服务端端口未起来")


def inbox_files(d):
    return sorted(f for f in os.listdir(d) if f.endswith(".json")) if os.path.isdir(d) else []


def read_inbox(d):
    out = []
    for f in inbox_files(d):
        with open(os.path.join(d, f), encoding="utf-8") as fh:
            out.append(json.load(fh))
    return out


def db_query(db_path, sql, args=()):
    conn = sqlite3.connect(db_path)
    try:
        return conn.execute(sql, args).fetchall()
    finally:
        conn.close()


def send_task(outbox, to, mtype, body, identity, task_id=None, msg_id=None,
              reply_to=None, files=None):
    cmd = [sys.executable, os.path.join(HERE, "send_task.py"),
           "--outbox", outbox, "--to", to, "--type", mtype,
           "--body", body, "--identity", identity]
    if task_id:
        cmd += ["--task-id", task_id]
    if msg_id:
        cmd += ["--msg-id", msg_id]
    if reply_to:
        cmd += ["--reply-to", reply_to]
    for f in (files or []):
        cmd += ["--file", f]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        raise AssertionError(f"send_task 失败：{r.stderr.strip()}")
    return json.loads(r.stdout)


def write_bridge_config(path, token, identity, base):
    cfg = {
        "server_url": f"wss://localhost:{PORT}",
        "api_url": f"https://localhost:{PORT}",
        "token": token,
        "identity": identity,
        "inbox_dir": os.path.join(base, "inbox"),
        "outbox_dir": os.path.join(base, "outbox"),
        "sent_dir": os.path.join(base, "sent"),
        "state_file": os.path.join(base, "state.json"),
        "log_file": os.path.join(base, "bridge.log"),
        "ca_file": os.path.join(base, "..", "cert.pem"),
        "verify_tls": True,
        "heartbeat_secs": 25,
        "outbox_poll_secs": 1,
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    return cfg


def main():
    tmp = tempfile.mkdtemp(prefix="mk-bridge-test-")
    print(f"临时目录：{tmp}")
    procs = []
    try:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                        "-keyout", f"{tmp}/key.pem", "-out", f"{tmp}/cert.pem",
                        "-days", "2", "-nodes", "-subj", "/CN=localhost"],
                       check=True, capture_output=True)
        # 服务端配置（令牌与控制台密码只解析，不打印）
        r = subprocess.run(
            [sys.executable, os.path.join(SERVER_DIR, "setup_config.py"),
             "--out", f"{tmp}/server-config.json", "--console-user", "admin",
             "--cert-file", f"{tmp}/cert.pem", "--key-file", f"{tmp}/key.pem",
             "--db-path", f"{tmp}/messages.db", "--files-dir", f"{tmp}/files",
             "--backup-dir", f"{tmp}/backups"],
            capture_output=True, text=True, check=True, timeout=30)
        m_muse = re.search(r"muse 令牌：(\S+)", r.stdout)
        m_kyky = re.search(r"kyky 令牌：(\S+)", r.stdout)
        assert m_muse and m_kyky, "解析服务端令牌失败"
        tokens = {"muse": m_muse.group(1), "kyky": m_kyky.group(1)}

        server = subprocess.Popen(
            [sys.executable, os.path.join(SERVER_DIR, "server.py"),
             "--config", f"{tmp}/server-config.json", "--port", str(PORT)],
            stdout=open(f"{tmp}/server.log", "w"), stderr=subprocess.STDOUT)
        procs.append(server)
        wait_port(PORT)

        def start_bridge(identity):
            base = os.path.join(tmp, identity)
            os.makedirs(base, exist_ok=True)
            cfg_path = os.path.join(tmp, f"bridge-{identity}.json")
            write_bridge_config(cfg_path, tokens[identity], identity, base)
            p = subprocess.Popen(
                [sys.executable, os.path.join(HERE, "bridge.py"), "--config", cfg_path],
                stdout=open(os.path.join(base, "stdout.log"), "w"),
                stderr=subprocess.STDOUT)
            procs.append(p)
            return p, base

        muse_proc, muse_base = start_bridge("muse")
        kyky_proc, kyky_base = start_bridge("kyky")
        db = f"{tmp}/messages.db"
        time.sleep(2)  # 等两边连上并完成 hello

        # (1) muse 发任务 -> kyky 收件箱 + 服务端送达
        sent1 = send_task(os.path.join(muse_base, "outbox"), "kyky", "task",
                          "桥接测试任务：请回一个 result", "muse")
        tid, mid1 = sent1["task_id"], sent1["msg_id"]
        wait_for(lambda: len(read_inbox(os.path.join(kyky_base, "inbox"))) >= 1,
                 desc="kyky 收件箱收到任务")
        wait_for(lambda: len(os.listdir(os.path.join(muse_base, "sent"))) >= 1,
                 desc="muse 发件箱文件移入 sent")
        wait_for(lambda: db_query(db, "SELECT status FROM messages WHERE msg_id=?",
                                  (mid1,)) == [("delivered",)],
                 desc="服务端把消息标为 delivered")
        got = read_inbox(os.path.join(kyky_base, "inbox"))
        check("(1) 双边收发与送达确认",
              len(got) == 1 and got[0]["msg_id"] == mid1
              and got[0]["msg_type"] == "task" and got[0]["task_id"] == tid,
              f"task={tid[:20]}…")

        # (2) kyky 回 result -> muse 收件箱，任务 completed
        sent2 = send_task(os.path.join(kyky_base, "outbox"), "muse", "result",
                          "桥接测试结果：已完成", "kyky", task_id=tid, reply_to=mid1)
        wait_for(lambda: len(read_inbox(os.path.join(muse_base, "inbox"))) >= 1,
                 desc="muse 收件箱收到 result")
        wait_for(lambda: db_query(db, "SELECT status FROM tasks WHERE task_id=?",
                                  (tid,)) == [("completed",)],
                 desc="任务状态变为 completed")
        got = read_inbox(os.path.join(muse_base, "inbox"))
        check("(2) kyky 回 result，任务 completed",
              len(got) == 1 and got[0]["msg_id"] == sent2["msg_id"]
              and got[0]["msg_type"] == "result",
              f"task={tid[:20]}…")

        # (3) kill -9 muse 桥接，离线期间 kyky 发 2 条，重启后按序补发、无重复
        muse_proc.kill()
        muse_proc.wait()
        procs.remove(muse_proc)
        time.sleep(1)
        s3a = send_task(os.path.join(kyky_base, "outbox"), "muse", "task",
                        "离线补发第一条", "kyky")
        s3b = send_task(os.path.join(kyky_base, "outbox"), "muse", "task",
                        "离线补发第二条", "kyky")
        wait_for(lambda: db_query(db, "SELECT COUNT(*) FROM messages WHERE msg_id IN (?,?)",
                                  (s3a["msg_id"], s3b["msg_id"])) == [(2,)],
                 desc="离线期间 2 条消息已落库")
        muse_proc, muse_base = start_bridge("muse")
        wait_for(lambda: len(read_inbox(os.path.join(muse_base, "inbox"))) >= 3,
                 desc="muse 重启后收到补发的 2 条")
        got = read_inbox(os.path.join(muse_base, "inbox"))
        seqs = [g["server_seq"] for g in got]
        ids = [g["msg_id"] for g in got]
        check("(3) 断线重连补发且不重复",
              seqs == sorted(seqs) and len(set(ids)) == len(ids)
              and s3a["msg_id"] in ids and s3b["msg_id"] in ids,
              f"inbox={len(got)} 条，seq 按序")

        # (4) 同一 msg_id 手动重发，接收方只留一份
        # 注意：重发文件与首发文件同名，移入 sent 时会覆盖同名文件，
        # 所以断言以 outbox 文件消失（服务端回 duplicate ack）为准。
        before = len([g for g in read_inbox(os.path.join(kyky_base, "inbox"))
                      if g["msg_id"] == mid1])
        dup = send_task(os.path.join(muse_base, "outbox"), "kyky", "task",
                        "桥接测试任务：请回一个 result", "muse",
                        task_id=tid, msg_id=mid1)
        wait_for(lambda: not os.path.exists(dup["outbox_file"]),
                 desc="重发文件移出 outbox（服务端回 duplicate ack）")
        time.sleep(2)
        after = len([g for g in read_inbox(os.path.join(kyky_base, "inbox"))
                     if g["msg_id"] == mid1])
        check("(4) 重复 msg_id 去重", before == 1 and after == 1,
              f"kyky 收件箱中该 msg_id 份数 {before} -> {after}")

        # (5) 1MB 文件随任务发送，接收方下载并校验 SHA256
        data = os.urandom(1024 * 1024)
        src = os.path.join(tmp, "test-1mb.bin")
        with open(src, "wb") as f:
            f.write(data)
        want_sha = hashlib.sha256(data).hexdigest()
        sent5 = send_task(os.path.join(muse_base, "outbox"), "kyky", "task",
                          "带 1MB 附件的任务", "muse", files=[src])
        wait_for(lambda: any(g["msg_id"] == sent5["msg_id"] and g.get("files")
                             for g in read_inbox(os.path.join(kyky_base, "inbox"))),
                 desc="kyky 收到带附件的消息")
        got5 = [g for g in read_inbox(os.path.join(kyky_base, "inbox"))
                if g["msg_id"] == sent5["msg_id"]][0]
        local = got5["local_files"][0]["local_path"]
        with open(local, "rb") as f:
            got_sha = hashlib.sha256(f.read()).hexdigest()
        check("(5) 1MB 文件上传下载 SHA256 一致",
              got_sha == want_sha and os.path.getsize(local) == len(data),
              f"sha256 前 12 位 {got_sha[:12]}")

        print(f"\n==== 结果：{PASS_COUNT[0]}/5 通过 ====")
        return 0
    finally:
        for p in list(procs):
            try:
                if p.poll() is None:
                    p.send_signal(signal.SIGTERM)
            except (OSError, ValueError):
                pass
        for p in list(procs):
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
