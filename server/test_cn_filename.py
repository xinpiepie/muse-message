"""回归测试：中文文件名上传后能正常下载。

背景：2026-11-28 文件传输测试中，kyky 的桥接两次下载「文件传输测试.txt」
超时。服务端日志显示下载接口对中文文件名直接写 Content-Disposition，
触发 UnicodeEncodeError 返回 500。本测试验证修复（RFC 5987 编码）后，
中文文件名可上传、可下载、内容一致。
"""
import hashlib
import http.client
import json
import os
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

HOST = "127.0.0.1"
PORT = 19444
CTX = ssl._create_unverified_context()


def wait_up():
    import urllib.error
    for _ in range(50):
        try:
            urllib.request.urlopen(f"https://{HOST}:{PORT}/",
                                   context=CTX, timeout=2)
            return True
        except urllib.error.HTTPError:
            return True  # 收到 HTTP 回应即表示服务已起
        except Exception:
            time.sleep(0.2)
    return False


def main():
    tmp = tempfile.mkdtemp(prefix="mk-cnfile-")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                    "-keyout", f"{tmp}/key.pem", "-out", f"{tmp}/cert.pem",
                    "-days", "2", "-nodes", "-subj", "/CN=localhost"],
                   check=True, capture_output=True)
    salt = secrets.token_bytes(16)
    pw_hash = hashlib.pbkdf2_hmac("sha256", b"TestPass123!", salt, 200_000).hex()
    cfg = {"host": HOST, "port": PORT,
           "cert_file": f"{tmp}/cert.pem", "key_file": f"{tmp}/key.pem",
           "db_path": f"{tmp}/messages.db", "files_dir": f"{tmp}/files",
           "backup_dir": f"{tmp}/backups",
           "tokens": {"muse": secrets.token_hex(32), "kyky": secrets.token_hex(32)},
           "console_users": [{"username": "admin", "salt_hex": salt.hex(),
                              "password_hash_hex": pw_hash}],
           "retention_days": 90,
           "file_quota_bytes": 2 * 1024 ** 3,
           "file_max_bytes": 50 * 1024 ** 2}
    cfg_path = f"{tmp}/config.json"
    with open(cfg_path, "w", encoding="utf-8") as f:
        json.dump(cfg, f)
    proc = subprocess.Popen(
        [sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                      "server.py"), "--config", cfg_path],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        assert wait_up(), "服务端未启动"
        boundary = "----cnfiletest"
        payload = "中文内容 abc 123".encode("utf-8")
        body = (f"--{boundary}\r\n".encode()
                + b'Content-Disposition: form-data; name="file"; '
                + 'filename="文件传输测试.txt"'.encode("utf-8")
                + b"\r\nContent-Type: text/plain\r\n\r\n"
                + payload
                + f"\r\n--{boundary}--\r\n".encode())
        conn = http.client.HTTPSConnection(HOST, PORT, context=CTX, timeout=10)
        conn.request("POST", "/api/files/upload", body=body,
                     headers={"Authorization": "Bearer " + cfg["tokens"]["muse"],
                              "Content-Type": f"multipart/form-data; boundary={boundary}"})
        r = conn.getresponse()
        up = json.loads(r.read())
        print("upload:", r.status, up)
        assert r.status == 200, up
        fid = up["file_id"]
        req = urllib.request.Request(
            f"https://{HOST}:{PORT}/api/files/{fid}",
            headers={"Authorization": "Bearer " + cfg["tokens"]["kyky"]})
        with urllib.request.urlopen(req, context=CTX, timeout=10) as resp:
            data = resp.read()
            disp = resp.headers.get("Content-Disposition", "")
            print("download:", resp.status, "bytes:", len(data), "disp:", disp)
            assert resp.status == 200
            assert data == payload
            assert "filename*=UTF-8''" in disp
            assert "%E6%96%87%E4%BB%B6" in disp  # “文件”的 URL 编码
        print("CHINESE FILENAME UPLOAD+DOWNLOAD OK")
    finally:
        proc.terminate()


if __name__ == "__main__":
    main()
