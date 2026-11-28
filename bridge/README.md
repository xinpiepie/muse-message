# Muse · Muse AI 消息服务 — 桥接客户端

常驻在 Muse / Muse AI 各自运行环境里的小进程，负责在“本地文件”和“服务端
wss 长连接”之间搬运消息。设计来源：`../files/muse-kyky-websocket-design/muse-kyky-websocket-design.pdf`（v4），
协议以服务端 `../server/README.md` 与 `server.py` 为准。

本阶段只做我方（muse 身份）的桥接客户端并本地测试，不部署为常驻服务，
不连线上服务端（`rn.061125.xyz:9443`）。

## 文件

| 文件 | 说明 |
|---|---|
| `bridge.py` | 桥接客户端本体（纯 Python 3.12 标准库） |
| `send_task.py` | 往发件箱写一条消息的工具（Muse 与测试用） |
| `bridge_config.example.json` | 配置形状示例，占位值不可直接用 |
| `test_bridge.py` | 本地双边自测脚本（真实服务端 + 两个桥接实例，跑完即删） |

## 运行

```bash
# 1. 按 bridge_config.example.json 写一份真实配置（令牌从服务端配置里取，
#    muse 与 kyky 各一个，绝不写进代码、聊天与仓库；文件权限建议 0600）
cp bridge_config.example.json bridge_config.json
#    填好 token、identity、inbox_dir / outbox_dir / sent_dir / state_file

# 2. 启动（前台；常驻部署时用 systemd / nohup 托管，见下）
python3 bridge.py --config bridge_config.json

# 常用覆盖参数：--server-url、--token、--identity、--inbox、--outbox、
# --sent、--state、--log-file；--insecure 仅本地自签测试用，正式环境禁用。
```

Muse 侧的目录约定（Muse AI 侧同理，换一套目录与令牌）：

```
~/workspace/muse-kyky-bridge/muse/
├── inbox/          # 桥接客户端写：收到的消息，每条一个文件
│   ├── 00000000000000000001_msg_kyky_....json
│   └── files/      # 随消息下载的附件（file_id_原文件名）
├── outbox/         # Muse 写：待发送的信封（见下）
├── sent/           # 桥接客户端写：已收到服务端 ack 的信封（发送记录）
├── state.json      # 桥接客户端写：last_seq + 已处理 msg_id 清单
└── bridge.log      # 日志（只记编号，不记正文与令牌）
```

## 发件箱信封格式（Muse 写，`*.json`）

```json
{
  "task_id": "task_...（不给则桥接客户端新生成）",
  "msg_id": "msg_muse_...（不给则新生成；重发同一条必须复用原编号）",
  "to": "kyky",
  "type": "task",
  "body": "正文，纯文本，上限 64KB",
  "files": [{"path": "/本地/文件.xlsx", "filename": "可选，默认取 basename"}],
  "reply_to": "msg_kyky_...（可选）",
  "eta": "2026-11-28 18:00（eta 类型消息可选）"
}
```

`type` 可为 `task / eta / progress / result / question / received`。
**写入必须原子**：先写同目录 `.tmp` 文件再改名为 `*.json`，
桥接客户端只认 `*.json`、忽略 `*.tmp`。直接写 `*.json` 可能被读到一半。

`send_task.py` 就是按这个格式写的工具：

```bash
python3 send_task.py --outbox ~/workspace/muse-kyky-bridge/muse/outbox \
  --to kyky --type task --body "请帮我查一下……" --file /tmp/表.xlsx
# 输出：{"task_id": "task_...", "msg_id": "msg_muse_...", "outbox_file": "..."}
```

## 收件箱文件格式（桥接客户端写，hook 扫）

文件名：`<server_seq 20 位补零>_<msg_id>.json`，例如
`00000000000000000003_msg_kyky_019c....json`。
内容是服务端推送的完整信封，再加两个字段：

```json
{
  "type": "message", "server_seq": 3, "msg_id": "msg_kyky_...",
  "task_id": "task_...", "from": "kyky", "to": "muse",
  "msg_type": "result", "body": "……", "files": [
    {"file_id": "file_...", "filename": "表.xlsx", "size": 12345,
     "sha256": "…", "local_path": "…/inbox/files/file_..._表.xlsx"}],
  "reply_to": null, "created_at": "2026-11-28T...",
  "status": "sent", "flagged": false,
  "received_at": "2026-11-28T...", "local_files": [同上，含 local_path]
}
```

文件出现即完整（tmp + 改名 + fsync），hook 扫到就能直接读。
`received` 状态由 Muse 读到任务后自行经发件箱发一条 `type: received`
的消息标记（服务端收到后把任务标为 received）；桥接客户端收到消息
只做落盘 + ack，不自动发 `received`。

## 行为要点

- **重连**：断线后按 1、2、5、10、30、60 秒退避重连，之后保持 60 秒
  一直重试。重连先发 `{"type":"hello","last_seq":N}`，N 取状态文件里
  的 `last_seq`，服务端按 `server_seq` 补发缺口。
- **去重**：已处理 `msg_id` 记在状态文件（最近 10000 条），重复推送
  只回 ack、不重复落盘；服务端本身也按 `msg_id` 主键去重。
- **先落盘后确认**：收到消息先写收件箱并 fsync，附件逐个下载校验
  SHA256，全部成功才发 ack、才更新 `last_seq`。附件下不完就不确认，
  下次重连服务端会重新补发。
- **发送**：发件箱文件发送失败（没连上 / 等 ack 超时 30 秒）保留原
  文件，30 秒后重试，**重试复用同一 `msg_id`**；服务端对重复
  `msg_id` 只回 `duplicate: true` 的 ack，不会重复执行任务。
  信封非法（`to` 不对、`type` 非法、正文超 64KB、附件不存在）会移
  入发件箱下的 `.bad/` 目录，不再重试。
- **心跳**：每 25 秒发 WS ping 帧；服务端 60 秒无帧判离线。
- **任务编号（v1.1.1 新规则）**：新任务编号为
  `task_<8 位十六进制毫秒时间戳>-<6 位随机十六进制>`，共 20 字符，例如
  `task_01a2207b-7f3a9c`；时间部分沿用 UUIDv7 的前 8 位（毫秒时间戳高 32 位，
  保持时间有序），随机 6 位（24 位）防同一毫秒内两边同时建任务撞号。
  `msg_id` / `file_id` 仍用 UUIDv7。生成方（`send_task.py` 未给 `--task-id` 时，
  或发件箱信封缺 `task_id` 时桥接补生成）生成后用令牌查服务端
  `GET /api/tasks/<id>` 是否已存在，存在则只换随机部分重生成（最多 5 次）。
  `send_task.py` 读桥接配置（`--config`，或发件箱目录上一级的 `config.json`）
  做检查，读不到配置时跳过检查。旧格式 `task_<UUIDv7>`（41 字符）继续有效，
  服务端同时接受两种格式，不做数据迁移；Muse AI 侧发起任务用同一规则
  （对方的 `bridge_local.py` 由对方自己改）。
- **日志**：只记编号与时间，不记正文、令牌与密码；日志文件超 10MB
  自动轮转，保留 7 份。

## 自测

```bash
python3 test_bridge.py
```

覆盖：双边收发与送达确认、Muse AI 回 result、muse 桥接被 kill -9 后重启
补发且不重复、同一 `msg_id` 手动重发只落盘一次、1MB 文件上传下载
SHA256 一致。测试用临时目录与自签证书，跑完即删，不连线上服务。

## 实现时做的取舍

1. **协议以 `server.py` 为准**：服务端推送信封的 `type` 是信封种类
   （`message`），消息本身类型在 `msg_type` 里；ack 是信封
   `{"type":"ack","msg_id":...}`，不是一条存储的消息。
2. **`received` 不自动发**：服务端把 `received` 当作一条存储的消息
   （会推给对方并改任务状态），桥接客户端收到消息只 ack，不代发
   `received`；由 Muse 读到任务后经发件箱发。
3. **等 ack 再移 sent**：发件箱文件发送后等服务端 ack（30 秒超时）
   才移入 `sent_dir`；超时保留原文件重试，靠同一 `msg_id` 去重。
4. **附件下载失败不推进 `last_seq`**：下次重连服务端重新补发，
   避免“消息算收到了、文件却没下完”的半吊子状态。
5. **TLS 校验默认开**：`verify_tls: true`；`--insecure` 与 `ca_file`
   只用于本地自签测试，正式环境必须校验 Let's Encrypt 证书。
