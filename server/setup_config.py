#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""生成消息服务的 config.json（令牌与控制台密码均为现生成的随机值，只打印一次）。

用法（在 VPS 上）：
    python3 setup_config.py --out /opt/muse-kyky/config.json --console-user admin
    # 控制台密码若不指定 --console-password，将随机生成并只打印一次，请立即记下。
    # 令牌也要立即记下，分别交给两边的桥接客户端，之后不要再在聊天里发。

注意：本脚本不会把生成的秘密写到任何别处；config.json 权限为 0600。
"""
import argparse
import hashlib
import json
import os
import secrets
import string
import sys

DEFAULTS = {
    "host": "0.0.0.0",
    "port": 9443,
    "cert_file": "/root/cert/rn.061125.xyz/fullchain.pem",
    "key_file": "/root/cert/rn.061125.xyz/privkey.pem",
    "db_path": "/opt/muse-kyky/data/messages.db",
    "files_dir": "/opt/muse-kyky/files",
    "backup_dir": "/opt/muse-kyky/backups",
}


def random_password(length=20):
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def main():
    ap = argparse.ArgumentParser(description="生成 muse-kyky 消息服务配置")
    ap.add_argument("--out", required=True, help="输出的 config.json 路径")
    ap.add_argument("--console-user", default="admin", help="控制台用户名（默认 admin）")
    ap.add_argument("--console-password", help="控制台密码；不给则随机生成并只打印一次")
    ap.add_argument("--host", default=DEFAULTS["host"])
    ap.add_argument("--port", type=int, default=DEFAULTS["port"])
    ap.add_argument("--cert-file", default=DEFAULTS["cert_file"])
    ap.add_argument("--key-file", default=DEFAULTS["key_file"])
    ap.add_argument("--db-path", default=DEFAULTS["db_path"])
    ap.add_argument("--files-dir", default=DEFAULTS["files_dir"])
    ap.add_argument("--backup-dir", default=DEFAULTS["backup_dir"])
    ap.add_argument("--force", action="store_true", help="覆盖已存在的配置文件")
    args = ap.parse_args()

    if os.path.exists(args.out) and not args.force:
        print(f"已存在：{args.out}，不覆盖。如需重建请加 --force（旧令牌将失效）。", file=sys.stderr)
        return 1

    password = args.console_password or random_password()
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)

    cfg = {
        "host": args.host,
        "port": args.port,
        "cert_file": args.cert_file,
        "key_file": args.key_file,
        "db_path": args.db_path,
        "files_dir": args.files_dir,
        "backup_dir": args.backup_dir,
        "tokens": {"muse": secrets.token_hex(32), "kyky": secrets.token_hex(32)},
        "console_users": [{
            "username": args.console_user,
            "salt_hex": salt.hex(),
            "password_hash_hex": dk.hex(),
        }],
        "retention_days": 90,
        "file_quota_bytes": 2 * 1024 ** 3,
        "file_max_bytes": 50 * 1024 ** 2,
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    os.chmod(args.out, 0o600)
    print(f"已写入：{args.out}（权限 0600）")
    print()
    print("=== 只显示一次，请立即记下并妥善保存，不要提交到任何仓库 ===")
    print(f"muse 令牌：{cfg['tokens']['muse']}")
    print(f"kyky 令牌：{cfg['tokens']['kyky']}")
    print(f"控制台账号：{args.console_user}")
    print(f"控制台密码：{password}")
    print("================================================================")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
