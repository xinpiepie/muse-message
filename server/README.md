# Muse · Muse AI WebSocket 消息服务 — 服务端

单进程、Python 3.12 标准库、无第三方依赖。设计来源：`../files/muse-kyky-websocket-design/muse-kyky-websocket-design.pdf`（v4，12 页）。
本阶段只做服务端（部署第 11 节的第一步），不含桥接客户端与 hook 改造。

## 文件

| 文件 | 说明 |
|---|---|
| `server.py` | 全部服务端逻辑：wss `/ws`、HTTPS 文件上传/下载、JSON API、Web 控制台、SQLite、保留期清理、每日备份（v1.1.0：控制台重写 + API 分页；v1.1.1：发起人/最后回复人、北京时间显示、短编号、标题 48 字，见下） |
| `test_console_pagination.py` | 分页自测：任务/文件/消息分页、过滤联动、新版控制台 HTML、鉴权与导出/取消回归 |
| `setup_config.py` | 生成 `config.json`（令牌与控制台密码现生成随机值，只打印一次） |
| `config.example.json` | 配置文件形状示例，占位值不可直接用 |
| `muse-kyky.service` | systemd 单元 |
| `test_server.py` | 本地自测脚本（自签证书 + 临时端口，跑完即删） |

## 本地运行

```bash
# 1. 生成自签测试证书（仅本地测试用，正式环境用 Let's Encrypt 的证书）
openssl req -x509 -newkey rsa:2048 -keyout /tmp/mk-test/key.pem -out /tmp/mk-test/cert.pem \
  -days 2 -nodes -subj "/CN=localhost"

# 2. 生成测试配置
python3 setup_config.py --out /tmp/mk-test/config.json --console-user admin \
  --cert-file /tmp/mk-test/cert.pem --key-file /tmp/mk-test/key.pem \
  --db-path /tmp/mk-test/messages.db --files-dir /tmp/mk-test/files \
  --backup-dir /tmp/mk-test/backups
# 记下打印出的两个令牌和控制台密码（只显示一次）

# 3. 启动（测试端口可用 --port 覆盖，例如 19443）
python3 server.py --config /tmp/mk-test/config.json --port 19443
# 控制台：https://localhost:19443/ （浏览器会提示自签证书不信任，本地测试可继续前往）
```

## 部署到 RackNerd（VPS，Ubuntu 24.04，地址 rn.061125.xyz:9443）

```bash
# 在 VPS 上（SSH root）：
mkdir -p /opt/muse-kyky
# 把 server.py 拷到 /opt/muse-kyky/server.py
# 证书：/root/cert/rn.061125.xyz/fullchain.pem 与 privkey.pem（Let's Encrypt 自动续期）
python3 /opt/muse-kyky/setup_config.py --out /opt/muse-kyky/config.json --console-user admin
# 记下令牌与控制台密码，分别交给两边桥接客户端（不要在聊天里发）
cp muse-kyky.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now muse-kyky.service
systemctl status muse-kyky.service
journalctl -u muse-kyky.service -f
```

部署前请确认：9443 未被占用（443/80 已被 sing-box 与 l2http.py 占用，不能抢），
磁盘剩余空间充足（文件区上限 2GB），证书文件路径与配置一致。

## 自测

```bash
python3 test_server.py
```

覆盖：控制台登录（错密码拒绝）、双边 WebSocket 收发与送达确认、重复 `msg_id` 去重、
离线排队 3 条重连补发（按 `server_seq` 顺序）、1MB 文件上传下载 SHA256 一致、
51MB 上传拒绝、任务状态 task → eta → result 变为 completed、错误令牌拒绝。

```bash
python3 test_console_pagination.py
```

覆盖：`/api/tasks` 默认分页（total + 20 条）、逐页全覆盖无重叠无遗漏、limit 越界截断与非法值
回落、status/q 过滤与分页联动、任务详情消息分页（60 条逐页覆盖，默认 50 条）、`/api/files`
分页与配额字段、新版控制台 HTML 含分页/标签控件、鉴权回归、导出与取消回归。

## 配置字段（config.json）

| 字段 | 说明 |
|---|---|
| `host` / `port` | 监听地址与端口，正式为 `0.0.0.0:9443` |
| `cert_file` / `key_file` | TLS 证书与私钥（正式：`/root/cert/rn.061125.xyz/fullchain.pem` / `privkey.pem`） |
| `db_path` | SQLite 文件路径（单文件，备份即复制） |
| `files_dir` / `backup_dir` | 文件区 / 备份目录 |
| `tokens` | `muse` 与 `kyky` 各一个独立令牌（`secrets.token_hex(32)` 生成） |
| `console_users` | 控制台账号，密码存 PBKDF2-HMAC-SHA256 哈希 + 每用户盐，绝不存明文 |
| `retention_days` | 保留期默认值 90 天（控制台可改 1–365，不用重新部署） |
| `file_quota_bytes` | 文件区总量上限 2GB |
| `file_max_bytes` | 单文件上限 50MB |

含占位值（`CHANGE_ME` 等）的配置会被拒绝启动。

## API 摘要（均走 HTTPS，端口 9443）

WebSocket：`wss://rn.061125.xyz:9443/ws`，请求头 `Authorization: Bearer <令牌>`。

- 客户端 → 服务端消息：`{msg_id, task_id, from, to, type, body, files?, reply_to?, created_at?}`，
  `type` 为 `task / eta / progress / result / question / ack / received`。
  客户端先发 `{"type":"hello","last_seq":N}`，服务端回 `{"type":"hello","queued":[...],"server_seq":最大序号}`。
- 服务端 → 客户端确认：`{"type":"ack","msg_id","server_seq","status","duplicate"}`。
- 服务端 → 客户端推送：`{"type":"message","server_seq","msg_id","task_id","from","to","msg_type","body","files","reply_to","created_at","status","flagged"}`。
  注意推送用 `msg_type` 装消息类型（`type` 留给信封）。
- 心跳：客户端每 25 秒发 WS ping 帧（或 `{"type":"ping"}`），服务端 60 秒无帧判离线。

HTTP API（除登录外均需控制台会话 Cookie）：

| 接口 | 说明 |
|---|---|
| `POST /api/login` | `{username, password}` → 会话 Cookie（HttpOnly，24 小时）；5 次失败 / 10 分钟锁 15 分钟 |
| `POST /api/logout` | 注销 |
| `GET /` | Web 控制台（单页，登录后可用） |
| `GET /api/status` | 两边桥接在线状态与最后心跳 |
| `GET /api/tasks?status=&from=&q=&limit=&offset=` | 任务列表（分页：`limit` 默认 20、上限 100；`offset` 默认 0；响应含 `total` 并回显 `limit`/`offset`；不带新参数的老调用行为不变）。每项另含 `initiator`（最早一条消息的发送方）与 `last_sender`（最晚一条消息的发送方），取值为 `muse`/`kyky`（无消息时为 null） |
| `GET /api/tasks/<task_id>?msg_limit=&msg_offset=` | 任务详情 + 时间线（按 `server_seq`）+ 文件（消息分页：`msg_limit` 默认 50、上限 200；响应含 `msg_total` 并回显 `msg_limit`/`msg_offset`）。`task` 对象同样含 `initiator` 与 `last_sender` |
| `POST /api/tasks/<task_id>/cancel` | 取消任务（记审计） |
| `POST /api/tasks/<task_id>/resend` | 重发未送达消息（记审计） |
| `GET /api/export/<task_id>` | 导出任务为 .txt（记审计） |
| `GET /api/files?task_id=&limit=&offset=` | 文件列表与已用量（分页同任务列表，响应含 `total`） |

分页参数非法（非数字）或越界时回落默认值 / 截断到上限，不报错；`total` 一律用与列表相同的
WHERE 条件计数。时间口径：服务端存储一律为 UTC ISO（Z 后缀），API 不改；控制台显示一律
转为北京时间（Asia/Shanghai，`YYYY-MM-DD HH:mm:ss`），页面标注“时间均为北京时间”。
任务标题：新建任务时取正文首行、最多 48 字（v1.1.1 前为 100 字；已存标题不迁移，【…】
前缀保留）；列表中标题另用 CSS 省略号截断（桌面约 30 字、窄屏更少），完整标题放提示。
控制台（v1.1.0 重写，单页内联 CSS/JS、无外部资源）：顶栏含两边在线状态
药丸（绿/灰圆点 + 最后心跳）、任务/文件/设置三个标签页；任务列表带中文状态徽章、搜索框
（300ms 防抖）、状态筛选、每页 10/20/50 切换与页码分页（“第 X–Y 条，共 Z 条”）；点任务
打开详情卡片，消息时间线按发送方分色头像 + 类型徽章展示，附件可下载，消息用“加载更多”
逐页取；任务列表另有发起人 / 最后回复人两列（Muse / Muse AI 带彩色圆点），任务编号只显示
`task_` 后前 8 位 + …（完整编号放提示，点击复制，详情页仍显示完整编号）；文件页含用量
进度条与分页；设置页改保留期（1–365）即时生效；状态每 30 秒刷新，
任务列表每 60 秒在任务页可见且未输入搜索时刷新。
| `POST /api/files/upload` | 令牌 + multipart（`task_id`、`file`），返回 `{file_id, sha256, size}` |
| `GET /api/files/<file_id>` | 下载（令牌或控制台会话），流式传输 |
| `GET /api/settings` / `POST /api/settings` | 保留期查询 / 修改（1–365，记审计） |

没有删除历史、没有直接改状态的接口（设计要求）。

## 任务编号规则（v1.1.1）

- 新任务编号：`task_<8 位十六进制毫秒时间戳>-<6 位随机十六进制>`，共 20 字符，
  例如 `task_01a2207b-7f3a9c`。时间部分沿用 UUIDv7 的前 8 位（毫秒时间戳高 32 位），
  保持时间有序、肉眼可辨大概时间；随机 6 位（24 位）防止同一毫秒内两边同时建任务撞号。
- `msg_id` 与 `file_id` 仍用 UUIDv7，不变（它们不在任务列表里显示）。
- 生成方（我方桥接 `bridge.py` 的 `new_task_id()` / `send_task.py`）生成后查服务端
  `GET /api/tasks/<id>`（令牌认证）是否已存在，存在则只换随机部分重生成（最多 5 次）。
  服务端目前 `upsert` 会把重复 `task_id` 当成同一任务更新，所以不能依赖服务端去重。
- 旧格式 `task_<UUIDv7>`（41 字符）继续有效，不做数据迁移；服务端同时接受两种格式，
  列表与查询、导出、取消、重发都不区分。控制台列表中新格式显示完整，旧格式缩短显示
  （前 8 位 + …、悬停看完整、点击复制完整编号）。
- Muse AI 侧发起任务时用同一规则（对方的 `bridge_local.py` 由对方自己改）。

## 保留期与备份

- 每小时清理一次：超过保留期的正文替换为 `[expired]`、文件本体删除，只留元数据。
- 每天备份一次 SQLite 文件到备份目录，保留最新 7 份。
- 审计表记录登录、导出、取消、重发、设置修改。

## 实现时做的取舍

1. **WebSocket 握手后先发 hello**：设计只说“连接时服务端按 last_seq 补发”，未规定 last_seq
   怎么传。本实现定为客户端握手后第一帧发 `{"type":"hello","last_seq":N}`，服务端回
   `{"type":"hello","queued":[...]}`。桥接客户端必须按此实现。
2. **推送信封用 `msg_type`**：服务端回执与推送都用 `type` 字段区分信封种类，消息本身的类
   型放在 `msg_type` 里，避免与 `type:"message"/"ack"/"hello"` 冲突。
3. **送达确认用 `ack` 类型消息**：接收方桥接客户端落盘后发 `{"type":"ack","msg_id":...}`，
   服务端据此把消息与任务标为 `delivered`；另支持 `received` 类型消息标为 `received`。
4. **任务标题**：取首条 task 消息正文第一行（截断 100 字），设计未规定标题来源。
5. **ETA**：`eta` 类型消息的 `eta` 字段优先，没有则取正文作为预计完成时间。
6. **状态不倒退**：任务状态按 `created < sent < delivered < received < in_progress /
   waiting_question < completed` 单调前进，`completed` 后不再回退；`cancelled` 除已完成外均可。
7. **文件区总量按“未过期文件”计算**：已过期删除本体后不再计入 2GB 上限。
8. **备份用 SQLite 在线备份 API**：不停服务复制数据库文件，避免直接拷 WAL 模式下的库文件
   不完整。
9. **登录锁定只记内存**：重启后清零；5 次失败 / 10 分钟、锁 15 分钟的规则不变。
10. **控制台搜索**：按任务编号 / 标题关键词、`status`、`from` 筛选；设计说的“日期范围”
    未单独做字段，可用关键词或导出后筛选（任务列表按更新时间倒序已覆盖日常查台账场景）。
