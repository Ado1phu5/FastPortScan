# FastPortScan (FPS)

基于 [RustScan](https://github.com/rustscan/rustscan) 2.4.1 深度改造的高性能端口扫描器与本地 Web 工作台（GPL-3.0-only）。

保留 RustScan 极速扫描内核与 Nmap 脚本联动能力，新增**持久化扫描记录、任务队列、原地/新建复扫与 Diff 对比、真取消、并行 Nmap 脚本流水线、增量 SSE 实时推送**，以及零依赖、离线可用的单屏三栏 Web 界面。

> **仅用于授权安全测试。** 扫描端口必须事先获得目标所有者许可。本服务默认仅绑定本机回环地址 `127.0.0.1`，无内置身份认证，请勿直接暴露到公网。

## 核心特性

- **单屏三栏工作台**：左侧扫描记录（搜索、端口反查、状态/星标筛选、手动清理与自动保留策略），中间极简参数表单（默认仅展开目标与端口，非默认参数自动标记摘要徽标），右侧结果 / Diff / 实时日志（等效命令在头部弹层查看）。零前端框架、零 CDN，深浅色主题自适应。
- **统一扫描记录**：任务名称必填（智能预填）、星标防自动清理（默认保留最近 300 条未星标或 500MB）、行内重命名、重启持久化恢复（`meta.json` + `result.json` 原子写入）。
- **灵活复扫与基线 Diff**：
  - **原地复扫**：复用原记录并保留名称与星标，自动保存上一轮结果为基线，直接在「对比 Diff」查看新增/消失的端口。
  - **新建复扫**：复制参数生成独立新记录，老记录完整保留，可在 Diff 下拉框选择任意历史记录或上一轮基线对比。
- **大批量结果友好展示**：记录列表最多 5 个代表端口 chip + 橙色 `+N` 角标；主机卡默认 30 端口折叠展开；IP 搜索优先匹配；每批渲染 100 台主机。
- **真取消与并行脚本**：取消标志覆盖 Connect / Adaptive / SYN 三种扫描循环与在途 socket 等待；Nmap 脚本池在端口扫描阶段即并行执行，取消时立即终止脚本子进程。
- **队列与资源隔离**：后台常驻调度线程 + `RUSTSCAN_MAX_CONCURRENT` 控制并发端口扫描数；进入脚本阶段提前释放端口槽位，让下一任务的端口扫描与前一任务的脚本收尾重叠。
- **网络栈调优**：Compose 默认注入 conntrack 超时与临时端口范围内核参数（`syn_sent=15s`、`time_wait=20s`、扩大本地端口池、`tcp_tw_reuse=1`），缓解丢包型目标把 conntrack 表灌满导致的内核丢 SYN 误漏报。

## 界面与扫描效果

### 效果展示

> 以下截图使用内置演示数据生成（IP 均为示例内网地址），不来自任何真实外部目标。

**三栏工作台与结果页**：左栏 5 个代表端口 chip + 橙色 `+N` 角标、星标收藏与状态筛选；右栏 KPI 指标卡与带常见服务名标注的主机端口卡；中栏内置四档速度预设。

![FPS 三栏工作台与扫描结果页](pictures/fps-results.png)

**原地复扫与基线 Diff**：原地复扫保留任务名称与星标，自动与上一轮结果对比，直观标出新增开放端口、消失端口与未变化端口数，并支持一键导出对比报告。

![FPS 基线 Diff 对比效果](pictures/fps-diff.png)

### 速度预设

界面内置四档预设（重试次数 `tries` 均为 1、自适应关闭，点击预设后仍可手动微调）：

| 界面按钮 | 标识 | Batch Size | Timeout (ms) | 65535 全端口理论下限* | 适用场景 |
| --- | --- | --- | --- | --- | --- |
| 标准稳妥 | `standard` | 4500 | 1500 | ~21.9 s | 日常默认，兼顾速度与准确性 |
| 公网提速（推荐） | `fast` | 10000 | 1000 | ~6.6 s | 公网主机全端口快速摸底 |
| 内网高速 | `lan` | 16000 | 500 | ~2.0 s | 低延迟内网/机房环境 |
| 高延迟宽松 | `relaxed` | 6000 | 2000 | ~21.9 s | 跨地区高延迟或链路抖动较大的目标 |

> \* 理论下限公式：`总端口数 / (batch / timeout)`，对应「所有端口都被防火墙静默丢弃 SYN（不回 RST）」的最坏情况；若目标端口能及时回 RST（如内网闭合端口或本机回环），实际耗时会远低于理论下限。

### 实测扫描数据

**1. Docker 容器本机回环 65535 全端口实测（Connect 扫描，目标 `127.0.0.1`）**

| 预设参数 | 实测扫描耗时 | 等效吞吐 | 说明 |
| --- | --- | --- | --- |
| 标准稳妥 `batch=4500, timeout=1500` | ~1.45 s | ~45,000 ports/s | 回环闭合端口立即回 RST，不等待超时 |
| 公网提速 `batch=10000, timeout=1000` | ~1.20 s | ~54,000 ports/s | 仅耗时 ~1.2s 完成 65535 端口遍历 |
| 内网高速 `batch=16000, timeout=500` | ~1.28 s | ~51,000 ports/s | 批量继续增大收益趋于收敛（系统调用上限） |

**2. 公网丢包型目标对比（全端口 65535、防火墙丢 SYN 不回 RST 的云主机）**

| 配置 | 全端口耗时 | 端口准确性 |
| --- | --- | --- |
| 默认标准参数（`batch=4500, timeout=1500`） | 约 22 s | 准确 |
| 公网提速（`batch=10000, timeout=1000`）+ conntrack 调优 | **约 7.4 s（提速约 3 倍）** | **零漏报**（22/80/443 等关键端口全部命中） |
| 公网提速但未调优 conntrack（对照组） | 更快但不稳定 | 高并发连扫灌满 conntrack 表后本机内核丢 SYN，**曾漏报 22/80/443** |

**3. 为什么必须搭配 Compose 里的 conntrack 调优？**

Linux 默认 `nf_conntrack_tcp_timeout_syn_sent=120s`：高并发扫丢包型目标时，未完成的 SYN 会话会在全局 conntrack 表中滞留 2 分钟，迅速把表项（常见上限 262,144）占满，导致**本机内核主动丢弃自己发出的 SYN 包**（表现为漏报、结果忽多忽少）。本仓库 `docker-compose.yml` 默认注入：

- `nf_conntrack_tcp_timeout_syn_sent = 15s`：未完成 SYN 会话滞留时间缩短 8 倍；
- `nf_conntrack_tcp_timeout_time_wait = 20s` + `tcp_tw_reuse = 1`：加速 TIME_WAIT 回收复用；
- `ip_local_port_range = 1024 65535`：扩大出站源端口池，避免全端口连扫源端口耗尽。

### 其他工程指标

- **取消响应**：端口扫描循环与在途 socket 等待同步监听取消标志（`run_until_cancelled` 25ms 粒度轮询），取消后不再写入新端口；正在运行的 Nmap 脚本子进程在取消后约 **50ms** 内被终止。
- **脚本流水线提速**：Nmap 脚本在端口扫描进行的同时按 `scripts_parallel` 并行执行，端口阶段结束即释放端口槽位。并行脚本池单元测试实测 3 个各耗时 0.3s 的任务总耗时约 **0.3s**（串行为 0.9s）。
- **镜像体积**：运行镜像仅含静态二进制、`nmap` 与 `ca-certificates`，压缩镜像约 **121 MB**。

## 通过 AI 安装（复制即用提示词）

如果你使用 WorkBuddy、Claude Code、Cursor、Codex 等具备终端权限的 AI 编程助手，把下面整段提示词复制发送给它即可自动完成克隆、构建、启动与健康检查：

````markdown
请帮我在本机通过 Docker 部署 FastPortScan (FPS)（GitHub 仓库：https://github.com/Ado1phu5/FastPortScan ，基于 RustScan 的端口扫描 Web 工作台，GPL-3.0 开源）。请按以下步骤执行并逐项验证：

1. 克隆代码
   - 将仓库克隆到当前工作目录下的 `FastPortScan` 文件夹（若已存在同名目录，先确认再进入或换目录，不要覆盖用户已有项目）：
     `git clone https://github.com/Ado1phu5/FastPortScan.git`
   - 后续所有命令都在 `FastPortScan` 目录内执行。
   - 若环境配置了 GitHub 代理（如本地代理端口），可正常沿用；不要改动全局 git 代理配置。

2. 构建并启动（优先标准 Compose，失败自动降级）
   - 先确认 Docker 守护进程可用：`docker info`。
   - 首选执行：`docker compose up -d --build`（首次需下载 Rust 编译依赖并编译 release 二进制，耗时约 3~10 分钟，请给足超时时间，不要误判卡死）。
   - 若环境 BuildKit/Buildx 报错（例如 `docker.io/docker/dockerfile:1: not found`、读取本地镜像层 `not found`、命名管道错误，或 Kiri 构建器问题），不要反复重试 Buildx，直接降级执行免 BuildKit 脚本：
     `python build-image.py && docker compose up -d`
     （Windows 无 `python` 命令时改用 `py -3 build-image.py`；该脚本产出的默认镜像名是 `fastportscan:local`，Compose 会直接用。）
   - 端口与内核参数异常处理：
     a) 若 `6026` 被占用导致启动失败：先告知我端口号被占，再将 `docker-compose.yml` 端口映射左侧宿主端口改为 `127.0.0.1:16026:6026`（保持绑定 `127.0.0.1`），然后重新 `docker compose up -d`。
     b) 若因宿主机缺少 `nf_conntrack` 内核模块或权限不足导致 `sysctls` 写入失败：注释掉 `docker-compose.yml` 中的 `sysctls:` 整段后重试，并提醒我「高并发扫丢包公网目标时建议适当调低批量并发」。
     c) 如果你是在 Windows Git Bash 终端手动敲 `docker run` 辅助排障且涉及 Linux 路径参数，记得前置 `MSYS_NO_PATHCONV=1` 防止路径被改写（正常使用 Compose 和 `build-image.py` 不会遇到此问题）。

3. 健康检查与验收（必须执行并把结果告诉我）
   - 执行 `docker compose ps`，确认容器处于 running / healthy。
   - 检查页面品牌：请求 `http://127.0.0.1:6026/`（若改过端口则换成新端口），确认返回 HTML 且 `<title>` 包含 `FPS · FastPortScan`。
   - 检查 API：请求 `http://127.0.0.1:6026/api/runs/stats`，确认返回包含 `"total"` 字段的 JSON。
   - 注意：Windows PowerShell 下 `curl` 是 `Invoke-WebRequest` 的别名，需使用 `curl.exe -s` 或 `Invoke-RestMethod`（bash/sh 下直接用 `curl -s`）。
   - 做一次安全回环冒烟测试：调用 `POST http://127.0.0.1:6026/api/scans`，JSON body 为 `{"title":"部署自检","targets":"127.0.0.1","ports":"22,80,443,6026","batch_size":100,"timeout_ms":1000,"scripts":"none"}`；每 0.5s 查询 `GET /api/runs/{返回的id}` 直到 `status` 为 `finished`；确认完成后用 `DELETE /api/runs/{id}` 删除这条自检记录，保持我的记录列表干净。不要扫描任何公网 IP。

4. 安全与数据红线（严格遵守）
   - 端口只绑定 `127.0.0.1`（本服务无内置登录认证）。未经我明确同意，禁止把端口映射或 `--host` 改成 `0.0.0.0` 暴露给局域网/公网。
   - 数据持久化在 `./data/` 目录。禁止删除、清空或覆盖 `./data/`，禁止执行 `docker compose down -v` 或 `docker system prune -a`。
   - 不要将 `./data/`、`.env` 等本地文件提交进 git；保留 `LICENSE`（GPL-3.0）及上游 RustScan 归属信息。

完成后请汇报：访问地址（默认 http://127.0.0.1:6026）、所用构建方式（Compose / build-image.py 降级）、容器镜像大小、API 与自检扫描结果。
````

## 快速开始（Docker）

### 方式一：标准 Docker Compose（推荐）

```bash
docker compose up -d --build
# 浏览器打开 http://127.0.0.1:6026
```

### 方式二：无 BuildKit 环境一键脚本

适用于 Buildx 无法正常读取守护进程本地镜像层的环境（如部分 Kiri 环境）：

```bash
python build-image.py        # 产出 fastportscan:local（约 121MB），无需 BuildKit
docker compose up -d         # 镜像已存在时直接启动
```

数据持久化在宿主机 `./data/` 目录（已加入 `.gitignore`）。

## 本地编译运行

依赖：Rust stable、本机已安装 `nmap`（用于 Nmap 脚本）。

```bash
# 仅构建并启动 Web 工作台
cargo run --release --locked --features gui --bin rustscan-gui

# 默认监听 127.0.0.1:6026，可用参数调整
./target/release/rustscan-gui --host 127.0.0.1 --port 6026 --no-open

# 纯 CLI 扫描（与原 RustScan 用法一致）
cargo run --release --locked -- -a 192.168.1.1 -p 22,80,443
```

### 环境变量

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `RUSTSCAN_DATA_DIR` | `./data` | 扫描记录持久化目录 |
| `RUSTSCAN_MAX_CONCURRENT` | `1` | 同时进行的端口扫描任务上限 |

## HTTP API 摘要

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| `GET` | `/api/meta` | 版本、平台、SYN 可用性、默认配置 |
| `GET` | `/api/runs` | 记录列表，支持 `q`、`port`（开放端口反查）、`status`、`starred`、`limit`、`offset` |
| `POST` | `/api/scans` | 创建并提交扫描任务 |
| `GET` | `/api/runs/stats` | 记录总数、星标数、磁盘占用等统计 |
| `POST` | `/api/runs/cleanup` | 手动清理未星标的终态记录 |
| `GET` / `PATCH` / `DELETE` | `/api/runs/{id}` | 查询详情（`?include_closed=true` 含闭合端口）/ 改名或星标 / 删除 |
| `GET` | `/api/runs/{id}/events` | SSE 增量事件与主机状态推送 |
| `POST` | `/api/runs/{id}/cancel` | 取消排队或运行中的任务 |
| `POST` | `/api/runs/{id}/rerun` | 复扫，body `{"mode": "in_place" \| "new"}` |
| `GET` | `/api/runs/{id}/previous` | 获取原地复扫的上一轮结果基线 |

## 测试与质量检查

```bash
cargo test --locked --features gui
cargo clippy --locked --features gui --all-targets -- -D warnings
```

推送至 `main` 或发起 PR 时，GitHub Actions（`.github/workflows/ci.yml`）会自动执行上述测试、Clippy 严格检查与 Release 构建。

## 开源许可与归属

- 本项目是 **RustScan 2.4.1** 的衍生作品，遵循 **GNU General Public License v3.0 only**（见 [LICENSE](LICENSE)）。
- 上游项目：https://github.com/rustscan/rustscan （原作者 Autumn Skerritt 及贡献者）。
- 本仓库主要修改：新增 `src/gui/`（axum Web 服务、扫描管理器、持久化、脚本池与内嵌前端）；为扫描器增加取消标志、静默输出与增量回调支持；新增容器化构建与 Compose 部署配置。
- `src/generated.rs` 由 `build.rs` 依据 `nmap-payloads` 自动生成，不纳入版本控制。

更详细的架构与接口说明见 [docs/gui.md](docs/gui.md)。
