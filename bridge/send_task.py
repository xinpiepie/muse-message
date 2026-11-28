#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""往发件箱写一条任务/消息（Muse 与测试用）。

用法：
    python3 send_task.py --outbox <发件箱目录> --to kyky --type task \
        --body "请帮我查一下……" [--file /path/to/a.xlsx] [--task-id task_...] \
        [--msg-id msg_muse_...] [--reply-to msg_kyky_...] [--eta "2026-11-28 18:00"]

行为：
  - 没给 --task-id 就新生成一个 task_<8 位毫秒时间戳>-<6 位随机十六进制>
    （共 20 字符，例如 task_01a2207b-7f3a9c；时间部分沿用 UUIDv7 前 8 位）；
    没给 --msg-id 就新生成 msg_<本方身份>_<UUIDv7>。本方身份由 --identity
    指定（默认 muse）。生成任务编号后，若能读到桥接配置（--config 指定，
    或发件箱目录上一级的 config.json），会用令牌查服务端 GET /api/tasks/<id>
    是否已存在，存在则只换随机部分重生成；读不到配置时跳过检查（仍生成新格式）。
  - 信封先写 .tmp 临时文件再改名（原子写入），桥接客户端只认 *.json，
    不会读到写一半的文件。
  - 只打印 task_id / msg_id / 发件箱文件路径，不打印正文回显以外的东西。
  - 本脚本除撞号检查的一次 GET 外不连服务端；真正发送由桥接客户端完成。
"""
import argparse
import json
import os
import secrets
import sys
import time
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bridge import uuid7, new_task_id, task_exists_via_api  # noqa: E402


def load_bridge_config(outbox, explicit):
    """读桥接配置（供撞号检查用）：--config 优先，否则试发件箱目录上一级的
    config.json；读不到返回 None（调用方跳过检查）。"""
    path = explicit
    if not path:
        cand = os.path.join(os.path.dirname(os.path.abspath(outbox)), "config.json")
        path = cand if os.path.exists(cand) else None
    if not path:
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (ValueError, OSError):
        return None


def new_unique_task_id(cfg):
    """生成新任务编号；有桥接配置时查服务端是否已存在，存在只换随机部分重生成。"""
    task_id = new_task_id()
    if not cfg:
        return task_id, False
    api_url = cfg.get("api_url") or (cfg.get("server_url") or "").replace(
        "wss://", "https://").replace("ws://", "http://")
    token = cfg.get("token")
    if not api_url or not token:
        return task_id, False
    for _ in range(5):
        exists = task_exists_via_api(api_url, token, task_id,
                                     cfg.get("verify_tls", True), cfg.get("ca_file"))
        if not exists:
            return task_id, True
        task_id = task_id.rsplit("-", 1)[0] + "-" + secrets.token_hex(3)
    return task_id, True


def main():
    ap = argparse.ArgumentParser(description="往桥接客户端发件箱写一条消息")
    ap.add_argument("--outbox", required=True, help="发件箱目录")
    ap.add_argument("--to", required=True, choices=["muse", "kyky"], help="接收方")
    ap.add_argument("--type", default="task", dest="mtype",
                    choices=["task", "eta", "progress", "result", "question", "received"],
                    help="消息类型（默认 task）")
    ap.add_argument("--body", default="", help="正文（纯文本，上限 64KB）")
    ap.add_argument("--body-file", help="从文件读正文（与 --body 二选一）")
    ap.add_argument("--file", dest="files", action="append", default=[],
                    help="要随消息发送的本地文件路径，可重复指定")
    ap.add_argument("--task-id", help="复用已有任务编号（不给则新生成）")
    ap.add_argument("--msg-id", help="指定消息编号（重发同一条消息时用，不给则新生成）")
    ap.add_argument("--reply-to", help="回复哪条消息的 msg_id")
    ap.add_argument("--eta", help="预计完成时间（eta 类型消息用）")
    ap.add_argument("--identity", default="muse", choices=["muse", "kyky"],
                    help="本方身份（默认 muse，决定 msg_id 前缀）")
    ap.add_argument("--config", help="桥接配置文件路径（供新任务编号撞号检查用；"
                    "不给则试发件箱目录上一级的 config.json，读不到则跳过检查）")
    args = ap.parse_args()

    if args.body_file:
        with open(args.body_file, "r", encoding="utf-8") as f:
            body = f.read()
    else:
        body = args.body
    if len(body.encode("utf-8")) > 64 * 1024:
        print("正文超过 64KB", file=sys.stderr)
        return 2

    if args.task_id:
        task_id = args.task_id
    else:
        task_id, checked = new_unique_task_id(load_bridge_config(args.outbox, args.config))
        if not checked:
            print("未读到桥接配置，跳过任务编号撞号检查", file=sys.stderr)
    msg_id = args.msg_id or f"msg_{args.identity}_{uuid7()}"
    env = {"task_id": task_id, "msg_id": msg_id, "to": args.to,
           "type": args.mtype, "body": body,
           "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    if args.reply_to:
        env["reply_to"] = args.reply_to
    if args.eta:
        env["eta"] = args.eta
    if args.files:
        env["files"] = [{"path": os.path.abspath(p)} for p in args.files]

    os.makedirs(args.outbox, exist_ok=True)
    tmp = os.path.join(args.outbox, ".tmp-" + secrets.token_hex(8))
    final = os.path.join(args.outbox, f"{msg_id}.json")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(env, f, ensure_ascii=False, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, final)
    print(json.dumps({"task_id": task_id, "msg_id": msg_id, "outbox_file": final},
                     ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
