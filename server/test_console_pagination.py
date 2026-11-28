#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""控制台分页自测：自签证书 + 临时端口 + 临时目录，跑完即删。

覆盖：
  (1) /api/tasks 默认分页：total + 20 条 + limit/offset 回显
  (2) 任务分页全覆盖：按 limit=10 逐页取，无重叠、无遗漏
  (3) limit 越界截断（>100 -> 100）、非法值回落默认
  (4) status / q 过滤与分页联动
  (5) 任务详情消息分页：msg_total=60，逐页覆盖全部消息；默认 50 条
  (6) /api/files 分页 + total + 配额字段
  (7) 控制台 HTML 加载（200）且含新分页/标签控件
  (8) 错密码 401、未登录 401
  (9) 导出与取消仍可用（回归）
  (10) 发起人 / 最后回复人：列表与详情均含 initiator / last_sender
  (11) 控制台 v1.1.1：北京时间显示、短编号显示、发起人/最后回复人列
  (12) API 时间戳仍为 UTC-Z
  (13) 新格式任务编号：正则、20 字符、连续生成 1000 个无重复、时间戳部分为当前毫秒
  (14) 服务端接受新旧两种格式任务并可查询；桥接 task_exists / new_unique_task_id 撞号检查

用法：python3 test_console_pagination.py
退出码 0 表示全部通过。
"""
import hashlib
import http.client
import json
import os
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bridge"))
import server as srv  # noqa: E402
from bridge import new_task_id, Bridge, TASK_ID_RE  # noqa: E402

PORT = 19444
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


def api_get(path, cookie):
    status, _, data = https_request("GET", path, cookies=cookie)
    assert_eq(status, 200, f"GET {path} 状态码")
    return json.loads(data)


def main():
    tmp = tempfile.mkdtemp(prefix="mk-page-test-")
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

            # 登录
            status, _, _ = https_request("POST", "/api/login",
                                         {"username": "admin", "password": "错密码"})
            assert_eq(status, 401, "错密码应 401")
            status, headers, _ = https_request("POST", "/api/login",
                                               {"username": "admin", "password": "TestPass123!"})
            assert_eq(status, 200, "正确密码应 200")
            cookie = headers.get("Set-Cookie", "").split(";")[0]
            assert_true(cookie.startswith("session="), "登录应返回会话 Cookie")
            state["cookie"] = cookie

            # 造数据：直接写库（与服务端同一 SQLite 文件，WAL 模式）
            store = srv.Store(cfg["db_path"])
            task_ids = []
            for i in range(1, 26):
                # i=1 用新格式编号；i=25 由 kyky 发起、muse 最后回复
                tid = new_task_id() if i == 1 else f"task_page_{i:02d}_" + srv.uuid7()
                task_ids.append(tid)
                status_i = "completed" if i <= 5 else "sent"
                frm, to = ("kyky", "muse") if i == 25 else ("muse", "kyky")
                store.insert_message({
                    "task_id": tid, "msg_id": "msg_" + frm + "_" + srv.uuid7(),
                    "from": frm, "to": to, "type": "task",
                    "body": f"分页测试任务 {i:02d}",
                    "files": [], "reply_to": None, "created_at": srv.utcnow_iso()})
                if i == 25:
                    store.insert_message({
                        "task_id": tid, "msg_id": "msg_muse_" + srv.uuid7(),
                        "from": "muse", "to": "kyky", "type": "result",
                        "body": "muse 回复",
                        "files": [], "reply_to": None, "created_at": srv.utcnow_iso()})
                store.upsert_task(tid, f"分页测试任务 {i:02d}", status_i)
            state["new_format"] = task_ids[0]
            big_tid = "task_big_" + srv.uuid7()
            state["big"] = big_tid
            types = ["task", "eta", "progress", "result", "question"]
            for j in range(60):
                store.insert_message({
                    "task_id": big_tid, "msg_id": "msg_muse_" + srv.uuid7(),
                    "from": "muse" if j % 2 == 0 else "kyky",
                    "to": "kyky" if j % 2 == 0 else "muse",
                    "type": types[j % len(types)],
                    "body": f"大任务消息 {j + 1:02d}",
                    "files": [], "reply_to": None, "created_at": srv.utcnow_iso()})
            store.upsert_task(big_tid, "大任务时间线", "completed")
            file_ids = []
            os.makedirs(cfg["files_dir"], exist_ok=True)
            for k in range(25):
                fid = "file_" + srv.uuid7()
                file_ids.append(fid)
                p = os.path.join(cfg["files_dir"], fid)
                with open(p, "wb") as f:
                    f.write(b"x" * (100 + k))
                store.insert_file({
                    "file_id": fid, "task_id": task_ids[k % len(task_ids)],
                    "filename": f"附件_{k + 1:02d}.txt", "size": 100 + k,
                    "sha256": hashlib.sha256(b"x" * (100 + k)).hexdigest(),
                    "uploaded_by": "muse", "created_at": srv.utcnow_iso(), "path": p})
            state["task_ids"] = task_ids
            state["file_ids"] = file_ids

            def t1_tasks_default_page():
                d = api_get("/api/tasks", state["cookie"])
                assert_eq(d["total"], 26, "任务总数 25 + 大任务 1")
                assert_eq(len(d["tasks"]), 20, "默认每页 20 条")
                assert_eq(d["limit"], 20, "limit 回显")
                assert_eq(d["offset"], 0, "offset 回显")

            check("(1) 任务列表默认分页", t1_tasks_default_page)

            def t2_tasks_full_coverage():
                seen = []
                for off in (0, 10, 20):
                    d = api_get(f"/api/tasks?limit=10&offset={off}", state["cookie"])
                    assert_eq(len(d["tasks"]), 10 if off < 20 else 6, f"offset={off} 条数")
                    seen += [t["task_id"] for t in d["tasks"]]
                assert_eq(len(seen), 26, "三页合计 26 条")
                assert_eq(len(set(seen)), 26, "逐页无重叠")
                assert_eq(set(seen), set(state["task_ids"]) | {state["big"]}, "逐页无遗漏")
                # 倒序一致：offset=0 的第一条应为最新更新的任务
                d0 = api_get("/api/tasks?limit=1&offset=0", state["cookie"])
                assert_eq(d0["tasks"][0]["task_id"], state["big"], "最新任务排第一")

            check("(2) 任务分页逐页全覆盖", t2_tasks_full_coverage)

            def t3_pagination_clamping():
                d = api_get("/api/tasks?limit=500", state["cookie"])
                assert_eq(d["limit"], 100, "limit>100 截断为 100")
                assert_eq(len(d["tasks"]), 26, "截断后仍返回全部")
                d = api_get("/api/tasks?limit=abc&offset=-5", state["cookie"])
                assert_eq(d["limit"], 20, "非法 limit 回落默认 20")
                assert_eq(d["offset"], 0, "负 offset 回落 0")
                d = api_get("/api/tasks?offset=1000", state["cookie"])
                assert_eq(d["tasks"], [], "offset 超出返回空列表")
                assert_eq(d["total"], 26, "offset 超出 total 不变")

            check("(3) 分页参数越界与非法值", t3_pagination_clamping)

            def t4_filters_with_paging():
                d = api_get("/api/tasks?status=completed", state["cookie"])
                assert_eq(d["total"], 6, "completed 应为 5 个小任务 + 大任务")
                assert_true(all(t["status"] == "completed" for t in d["tasks"]),
                            "过滤后状态应全为 completed")
                from urllib.parse import quote
                d = api_get("/api/tasks?q=" + quote("分页测试任务 01"), state["cookie"])
                assert_eq(d["total"], 1, "关键词应只命中 1 条")
                assert_eq(d["tasks"][0]["title"], "分页测试任务 01", "关键词命中标题")
                d = api_get("/api/tasks?status=sent&limit=5&offset=5", state["cookie"])
                assert_eq(d["total"], 20, "sent 总数 20")
                assert_eq(len(d["tasks"]), 5, "过滤后分页条数")

            check("(4) 过滤与分页联动", t4_filters_with_paging)

            def t5_task_detail_msg_paging():
                d = api_get(f"/api/tasks/{state['big']}", state["cookie"])
                assert_eq(d["msg_total"], 60, "大任务消息总数 60")
                assert_eq(len(d["messages"]), 50, "默认 msg_limit=50")
                assert_eq(d["msg_limit"], 50, "msg_limit 回显")
                assert_eq(d["msg_offset"], 0, "msg_offset 回显")
                seen = []
                for off in (0, 20, 40):
                    dd = api_get(f"/api/tasks/{state['big']}?msg_limit=20&msg_offset={off}",
                                 state["cookie"])
                    assert_eq(len(dd["messages"]), 20, f"msg_offset={off} 条数")
                    seen += [m["server_seq"] for m in dd["messages"]]
                assert_eq(len(set(seen)), 60, "消息逐页无重叠")
                assert_eq(seen, sorted(seen), "消息按 server_seq 升序")
                dd = api_get(f"/api/tasks/{state['big']}?msg_limit=200&msg_offset=0",
                             state["cookie"])
                assert_eq(len(dd["messages"]), 60, "msg_limit=200 一次取全")
                dd = api_get(f"/api/tasks/{state['big']}?msg_limit=500", state["cookie"])
                assert_eq(dd["msg_limit"], 200, "msg_limit>200 截断为 200")

            check("(5) 任务详情消息分页", t5_task_detail_msg_paging)

            def t6_files_paging():
                d = api_get("/api/files", state["cookie"])
                assert_eq(d["total"], 25, "文件总数 25")
                assert_eq(len(d["files"]), 20, "文件默认每页 20 条")
                assert_true(d["total_bytes"] > 0, "total_bytes 应大于 0")
                assert_eq(d["quota_bytes"], 2 * 1024 ** 3, "quota_bytes 为 2GB")
                seen = []
                for off in (0, 10, 20):
                    dd = api_get(f"/api/files?limit=10&offset={off}", state["cookie"])
                    seen += [f["file_id"] for f in dd["files"]]
                assert_eq(len(set(seen)), 25, "文件逐页无重叠无遗漏")
                assert_eq(set(seen), set(state["file_ids"]), "文件逐页全覆盖")
                d = api_get(f"/api/files?task_id={state['task_ids'][0]}", state["cookie"])
                assert_eq(d["total"], 1, "按 task_id 过滤文件")
                d = api_get("/api/files?limit=7&offset=21", state["cookie"])
                assert_eq(len(d["files"]), 4, "最后一页余数")

            check("(6) 文件列表分页", t6_files_paging)

            def t7_console_html():
                status, _, data = https_request("GET", "/", cookies=state["cookie"])
                assert_eq(status, 200, "控制台首页 200")
                html = data.decode("utf-8")
                for needle in ("taskPager", "filePager", "加载更多消息", "每页",
                               "tab-files", "tab-settings", "stMuse", "stKyky",
                               "switchTab", "msg_limit", "quotaFill",
                               "已创建", "等待提问"):
                    assert_true(needle in html, f"控制台应含 {needle}")
                assert_true("cdn" not in html.lower() and "http://" not in html
                            and "https://" not in html,
                            "控制台不应引用外部资源")

            check("(7) 控制台新版 HTML", t7_console_html)

            def t8_auth_regression():
                status, _, _ = https_request("GET", "/api/tasks")
                assert_eq(status, 401, "未登录查任务应 401")
                status, _, _ = https_request("GET", "/")
                assert_eq(status, 200, "控制台首页本身不强制登录（JS 探会话）")
                # task_ids[0] 是 i=1 的 completed 任务，取 i=6（下标 5）才是 sent
                status, _, data = https_request(
                    "GET", f"/api/tasks/{state['task_ids'][5]}", cookies=state["cookie"])
                assert_eq(status, 200, "任务详情回归")
                assert_eq(json.loads(data)["task"]["status"], "sent", "小任务状态 sent")

            check("(8) 鉴权限流回归", t8_auth_regression)

            def t9_export_cancel_regression():
                tid = state["task_ids"][5]  # i=6，sent 状态（completed 任务不可取消）
                status, headers, data = https_request(
                    "GET", f"/api/export/{tid}", cookies=state["cookie"])
                assert_eq(status, 200, "导出应 200")
                assert_true(b"task_page_06" in data, "导出内容含任务编号")
                status, _, data = https_request(
                    "POST", f"/api/tasks/{tid}/cancel", body={},
                    cookies=state["cookie"])
                assert_eq(status, 200, "取消应 200")
                d = api_get(f"/api/tasks/{tid}", state["cookie"])
                assert_eq(d["task"]["status"], "cancelled", "取消后状态为 cancelled")

            check("(9) 导出与取消回归", t9_export_cancel_regression)

            def t10_senders():
                d = api_get("/api/tasks?limit=100", state["cookie"])
                by_id = {t["task_id"]: t for t in d["tasks"]}
                big = by_id[state["big"]]
                assert_eq(big["initiator"], "muse", "大任务发起人 muse")
                assert_eq(big["last_sender"], "kyky", "大任务最后回复 kyky")
                t25 = by_id[state["task_ids"][24]]
                assert_eq(t25["initiator"], "kyky", "kyky 发起的任务")
                assert_eq(t25["last_sender"], "muse", "muse 最后回复")
                t1 = by_id[state["task_ids"][0]]
                assert_eq(t1["initiator"], "muse", "单条消息任务发起人")
                assert_eq(t1["last_sender"], "muse", "单条消息任务最后回复人")
                dd = api_get(f"/api/tasks/{state['big']}", state["cookie"])
                assert_eq(dd["task"]["initiator"], "muse", "详情也含发起人")
                assert_eq(dd["task"]["last_sender"], "kyky", "详情也含最后回复人")

            check("(10) 发起人 / 最后回复人", t10_senders)

            def t11_console_v111():
                status, _, data = https_request("GET", "/", cookies=state["cookie"])
                assert_eq(status, 200, "控制台首页 200")
                html = data.decode("utf-8")
                for needle in ("Asia/Shanghai", "时间均为北京时间", "idcopy", "已复制",
                               "displayTaskId", "NEW_TASK_ID_RE", "senderLabel",
                               "发起人", "最后回复人"):
                    assert_true(needle in html, f"控制台应含 {needle}")
                assert_true("t.task_id.slice(0,18)" not in html,
                            "列表不应再用 18 位截断显示完整编号")
                assert_true("table.task-table{table-layout:fixed}" in html,
                            "任务表固定布局，多余空间给标题列")
                assert_true("max-width:1080px" not in html,
                            "页面宽度自适应，不再限 1080px 居中")
                assert_true("td.title{overflow:hidden;text-overflow:ellipsis" in html,
                            "标题列省略显示、无固定宽度上限")
                assert_true('<table class="task-table">' in html,
                            "任务表确实挂了 task-table class（定宽才生效）")
                assert_true("white-space:nowrap}" in html and ".idcopy{" in html,
                            "编号按钮本身不换行")
                for needle in ("detailModal", "modal-overlay", "btnCloseDetail",
                               'classList.add("open")', "Escape"):
                    assert_true(needle in html, f"任务详情应为弹窗：控制台应含 {needle}")
                assert_true("scrollIntoView" not in html,
                            "详情不再在页面下方展开滚动定位")
                for needle in ("previewModal", "openPreview", "previewBody",
                               "data-file-id", "IMG_EXT", "VID_EXT", "TXT_EXT",
                               "btnClosePreview"):
                    assert_true(needle in html, f"附件预览应含 {needle}")
                assert_true("Intl.DateTimeFormat" in html, "时间用 Intl 按时区格式化")

            check("(11) 控制台 v1.1.1（北京时间/短编号/发起人列）", t11_console_v111)

            def t12_api_timestamps_utc():
                d = api_get("/api/tasks?limit=1", state["cookie"])
                t = d["tasks"][0]
                assert_true(t["created_at"].endswith("Z"), "任务 created_at 仍为 UTC-Z")
                assert_true(t["updated_at"].endswith("Z"), "任务 updated_at 仍为 UTC-Z")
                dd = api_get(f"/api/tasks/{state['big']}?msg_limit=1", state["cookie"])
                assert_true(dd["messages"][0]["created_at"].endswith("Z"),
                            "消息 created_at 仍为 UTC-Z")

            check("(12) API 时间戳仍为 UTC-Z", t12_api_timestamps_utc)

            def t13_new_task_id_format():
                ids = [new_task_id() for _ in range(1000)]
                assert_eq(len(set(ids)), 1000, "连续生成 1000 个无重复")
                now_ms = int(time.time() * 1000) >> 16
                for tid in ids:
                    assert_true(TASK_ID_RE.match(tid) is not None, f"新编号应合规：{tid}")
                    assert_eq(len(tid), 20, "新编号共 20 字符")
                    assert_true(abs(int(tid[5:13], 16) - now_ms) <= 2,
                                "时间戳部分应为当前毫秒时间戳")

            check("(13) 新格式任务编号规则", t13_new_task_id_format)

            def t14_both_formats_and_exists():
                d = api_get(f"/api/tasks/{state['new_format']}", state["cookie"])
                assert_eq(d["task"]["task_id"], state["new_format"], "新格式任务可查")
                assert_eq(d["task"]["initiator"], "muse", "新格式任务发起人")
                d = api_get(f"/api/tasks/{state['task_ids'][1]}", state["cookie"])
                assert_eq(d["task"]["task_id"], state["task_ids"][1], "旧格式任务仍可查")
                bcfg = {"identity": "muse", "token": cfg["tokens"]["muse"],
                        "server_url": f"https://{HOST}:{PORT}", "verify_tls": False,
                        "inbox_dir": os.path.join(tmp, "b-inbox"),
                        "outbox_dir": os.path.join(tmp, "b-outbox"),
                        "sent_dir": os.path.join(tmp, "b-sent"),
                        "state_file": os.path.join(tmp, "b-state.json"),
                        "log_file": os.path.join(tmp, "b-bridge.log")}
                br = Bridge(bcfg)
                assert_true(br.task_exists(state["new_format"]), "已存在的任务应查到")
                assert_true(not br.task_exists("task_01a2207b-000000"),
                            "不存在的编号应查不到")
                uid = br.new_unique_task_id()
                assert_true(TASK_ID_RE.match(uid) is not None, "桥接生成的新编号应合规")
                assert_true(uid != state["new_format"], "生成的新编号不应撞已有编号")

            check("(14) 新旧编号兼容 + 撞号检查", t14_both_formats_and_exists)

        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
            print(f"服务端日志：{log_path}")
    finally:
        pass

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
