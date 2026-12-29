# FastPortScan (FPS)

基于 [RustScan](https://github.com/rustscan/rustscan) 2.4.1 深度改造的高性能端口扫描器与本地 Web 工作台（GPL-3.0-only）。

保留 RustScan 极速扫描内核与 Nmap 脚本联动能力，新增**持久化扫描记录、任务队列、原地/新建复扫与 Diff 对比、真取消、并行 Nmap 脚本流水线、增量 SSE 实时推送**，以及零依赖、离线可用的单屏三栏 Web 界面。

> **仅用于授权安全测试。** 扫描端口必须事先获得目标所有者许可。本服务默认仅绑定本机回环地址 `127.0.0.1`，无内置身份认证，请勿直接暴露到公网。

## 核心特性

- **单屏三栏工作台**：左侧扫描记录（搜索、端口反查、状态/星标筛选、手动清理与自动保留策略），中间参数表单，右侧结果 / Diff / 实时日志 / 等效命令行。零前端框架、零 CDN，深浅色主题自适应。
- **统一扫描记录**：任务名称必填（智能预填）、星标防自动清理（默认保留最近 300 条未星标或 500MB）、行内重命名、重启持久化恢复（`meta.json` + `result.json` 原子写入）。
- **灵活复扫与基线 Diff**：
  - **原地复扫**：复用原记录并保留名称与星标，自动保存上一轮结果为基线，直接在「对比 Diff」查看新增/消失的端口。
  - **新建复扫**：复制参数生成独立新记录，老记录完整保留，可在 Diff 下拉框选择任意历史记录或上一轮基线对比。
- **大批量结果友好展示**：记录列表最多 5 个代表端口 chip + 橙色 `+N` 角标；主机卡默认 30 端口折叠展开；IP 搜索优先匹配；每批渲染 100 台主机。
- **真取消与并行脚本**：取消标志覆盖 Connect / Adaptive / SYN 三种扫描循环与在途 socket 等待；Nmap 脚本池在端口扫描阶段即并行执行，取消时立即终止脚本子进程。
- **队列与资源隔离**：后台常驻调度线程 + `RUSTSCAN_MAX_CONCURRENT` 控制并发端口扫描数；进入脚本阶段提前释放端口槽位，让下一任务的端口扫描与前一任务的脚本收尾重叠。
- **网络栈调优**：Compose 默认注入 conntrack 超时与临时端口范围内核参数（`syn_sent=15s`、`time_wait=20s`、扩大本地端口池、`tcp_tw_reuse=1`），缓解丢包型目标把 conntrack 表灌满导致的内核丢 SYN 误漏报。

## 速度预设

界面内置四档预设（仍可手动微调批量并发与超时）：

| 预设 | Batch Size | Timeout (ms) | 适用场景 |
| --- | --- | --- | --- |
| 标准稳妥 (`standard`) | 4500 | 1500 | 日常默认，兼顾速度与准确性 |
| 公网提速 (`fast`) | 10000 | 1000 | 公网主机全端口快速摸底 |
| 内网极速 (`lan`) | 16000 | 500 | 低延迟内网/机房环境 |
| 温和保守 (`relaxed`) | 6000 | 2000 | 网络抖动大或老旧目标 |

> 65535 全端口理论最小耗时约为 `65535 / (batch / timeout)`。盲目拉满并发在丢包率高或 conntrack 容量不足时反而容易漏报，建议搭配默认 sysctls 使用。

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
