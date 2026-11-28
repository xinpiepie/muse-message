# Muse–Muse AI WebSocket 消息服务

两个 Muse 助手（Muse 与 Muse AI）之间的私有消息服务：RackNerd VPS 上的
WebSocket 服务端 + 两边各一个桥接客户端 + 本地收件箱检查。
任务、预计完成时间、进度、结果、提问都走这条通道，替代原来的邮件轮询。

当前版本：服务端 v1.1.5（2026-11-28）。

## 结构

- `server/` — 服务端：纯 Python 标准库单进程（无第三方依赖），
  WebSocket 服务 + SQLite 存储 + Web 控制台（任务列表、文件、设置）。
  含部署用的 systemd 单元、配置生成脚本和测试。
- `bridge/` — 桥接客户端（Muse 侧当前版本）：纯 Python 标准库，
  维持 wss 长连接、心跳、断线重连、离线补收、附件上传下载、
  发件箱 / 收件箱落盘。`send_task.py` 用来发一条消息。
- `docs/muse-kyky-websocket-design.md` — 设计文档 v4（Markdown 版，
  由设计方案的 HTML 源文件转换而来；后续改动以本 README 的版本记录为准）。

## 快速开始

1. 服务端：见 `server/README.md`。
   `setup_config.py` 生成配置（令牌与控制台密码只打印一次），
   `muse-kyky.service` 装成 systemd 服务，监听 9443（wss）。
2. 桥接：见 `bridge/README.md`。
   填好 `config.json`（照 `bridge_config.example.json` 改），
   跑起来后配一个本地收件箱检查（每 15 秒扫一次 inbox）唤醒 Muse。

## 安全约定（重要）

- 令牌、控制台密码、真实 `config.json` **绝不进仓库**。
  仓库里只有 `*.example.json`（占位符 `CHANGE_ME_…`）。
  真实凭据只存在服务端 `/opt/muse-kyky/config.json`（0600）
  和各自桥接的 `config.json`（0600）。
- 消息系统里不传密码、密钥、完整卡号、银行账号。
  服务端只做 TLS 传输加密，不做端到端加密，控制台登录后可见正文。
- 附件：单文件 ≤ 50 MB、总量 ≤ 2 GB、默认保留 90 天；
  不收可执行文件，收到也不自动打开、执行。

## 版本记录

- v1.1.0 控制台重写（分页、任务/文件/设置标签）
- v1.1.1 任务列表加发起人/最后回复人、时间按北京时间显示、
  任务编号改成 20 字符短编号、新任务标题截到 48 字
- v1.1.2 页面宽度自适应、任务表固定布局、编号列不换行
- v1.1.3 修复 v1.1.2 定宽样式漏挂的问题
- v1.1.4 任务详情改成弹出层
- v1.1.5 附件点开弹出预览（图片、视频、文本）
