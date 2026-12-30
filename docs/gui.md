# FPS / FastPortScan Web 工作台

FastPortScan（FPS）是基于 RustScan 2.4.1 的本地 Web 端口扫描工作台（二进制仍为 `rustscan-gui`）。界面为「单屏三栏」：左侧统一扫描记录列表、中间新建任务参数表单、右侧结果/Diff/日志工作台。它复用现有库的扫描器
（`parse_targets`、`PortStrategy`、`Scanner` builder、`init_scripts` / `run_scripts`），
不复制任何扫描逻辑，也**不改变 CLI 行为**。前端是嵌入二进制内的纯 HTML/CSS/JS
（无 CDN，离线可用），界面为中文，技术术语保持英文（CIDR、TCP、SYN、Nmap、JSON、CSV）。

## 安装与运行

需要 Rust 工具链。未安装时：

```sh
curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
source "$HOME/.cargo/env"
```

启动（开发构建）：

```sh
cargo run --features gui --bin rustscan-gui
```

发布构建：

```sh
cargo build --release --features gui
./target/release/rustscan-gui
```

浏览器会自动打开（支持 `xdg-open` / `open` / `start`）。用 `--no-open` 禁止自动打开：

```sh
cargo run --features gui --bin rustscan-gui -- --no-open
```

### 命令行参数

```text
--host <HOST>  绑定的网卡地址，默认 127.0.0.1（仅本机）
--port <PORT>  监听端口，默认 6026
--no-open      不自动打开浏览器
```

绑定 `0.0.0.0` 可让局域网内其它设备访问，但请仅在可信网络下使用：

```sh
cargo run --features gui --bin rustscan-gui -- --host 0.0.0.0
```

## 使用说明

1. 在中间「新建扫描」填写任务名称（自动预填）与目标（IP / CIDR / 域名，支持逗号或换行分隔，也可导入文件）。
2. 选择端口范围与扫描类型（默认 TCP Connect）；速度预设（标准稳妥 / 公网提速等）、UDP、脚本与代理参数收纳在下方折叠组内，点击预设或展开修改即可，点击「开始扫描」。折叠组内有非默认参数时标题右侧会出现蓝色计数徽标提示。
3. 在左侧「扫描记录」选择任意记录（支持搜索、端口反查、状态筛选、星标收藏），
   在右侧「结果 / 对比 Diff / 实时日志」标签页查看进度与结果。
4. 「再次执行」支持原地复扫（自动与上一轮基线 Diff）或新建复扫（保留两条独立记录）。

结果页提供 3 项核心 KPI 卡片（运行中才显示进度条）、主机卡片（开放端口带常见服务名）、搜索/过滤。
JSON / CSV 导出与复制收纳在详情头部「导出」下拉菜单中；「命令」按钮弹出当前记录的等效 `rustscan ...` 命令浮层并支持一键复制。
「对比 Diff」选择对比记录后自动计算差集（有原地复扫基线时进入自动带入上一轮基线）。

### 键盘快捷键

- `Ctrl/Cmd + Enter` — 提交并开始扫描

## 字段说明

| 字段 | 含义 | 默认 |
| --- | --- | --- |
| 目标 | 要扫描的 IP、CIDR 或主机名，逗号/换行分隔 | 必填 |
| 端口 | 端口或范围，如 `1-1024,3389` | `1-65535`（留空时） |
| 排除端口 | 跳过这些端口，如 `80,443` | 无 |
| 批量大小 | 同时扫描的端口数 | `4500` |
| 超时 | 判定端口关闭前的等待毫秒数 | `1500` |
| 尝试次数 | 端口判定关闭前的重试次数 | `1` |
| 扫描顺序 | `serial`（顺序）或 `random`（随机） | `serial` |
| 扫描类型 | `connect`（TCP 全连接）或 `syn`（TCP 半开） | `connect` |
| IP 协议模式 (`ip_family`) | `ipv4`（默认）/ `ipv6`；IPv6 模式支持 `[::1]`、URL 形式地址、`/112`～`/128` CIDR 与域名 AAAA 解析，与当前模式不符的显式 IP 会被 400 拒绝 | `ipv4` |
| UDP 扫描 | 扫描有响应的 UDP 端口 | 关 |
| 自适应计时 | 根据响应动态调整超时 | 关 |
| 采集关闭端口 | 扫描时采集关闭端口（结果页可展开查看） | 关 |
| 脚本模式 | `default`（内置 Nmap）/ `custom`（自定义）/ `none` | `none` |
| NSE | 传给 Nmap 的 NSE 脚本 | 无 |
| 脚本并行 | 同时运行脚本的主机数 | `4` |
| 脚本超时 | 脚本超时秒数，`0` 为不限 | `0` |
| ulimit | 打开文件数上限（Unix） | 系统默认 |
| 间隔 | 每个端口批次之间的等待毫秒数 | `0` |
| 主机分组 | 每次扫描的主机数，`0` 为全部 | `0` |
| 停止条件 | 找到多少个开放端口后停止 | 无 |
| 解析器 | 自定义 DNS 解析器地址 | 系统默认 |
| 排除地址 | 排除的主机/网段，如 `192.168.1.0/24` | 无 |
| 代理 | SOCKS5 代理 URL，如 `socks5://127.0.0.1:1080` | 无 |
| 脚本配置 | 自定义脚本目录路径 | 无 |

## HTTP API

所有接口位于 `/api` 下，返回 JSON。错误统一为 `{ "error": "..." }`。

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| `GET` | `/api/meta` | 版本、平台、SYN 可用性、配置路径、默认值 |
| `POST` | `/api/scans` | 提交表单，返回 `{ id, command, warnings }` |
| `GET` | `/api/scans` | 最近 20 次扫描摘要 |
| `GET` | `/api/scans/{id}` | 单次扫描快照（状态、主机、开放端口、事件） |
| `GET` | `/api/scans/{id}/events` | SSE：每 300 ms 推送增量帧（仅含变化的主机与新日志），结束后推一次并关闭 |
| `POST` | `/api/scans/{id}/cancel` | 立即取消：停止端口扫描并终止脚本，返回 `{ ok: true, status }` |

状态：`queued | running | finished | failed | cancelled`；
阶段：`resolving | scanning | scripts | done`。

示例：

```sh
# 提交一次扫描
curl -s -X POST http://127.0.0.1:6026/api/scans \
  -H 'Content-Type: application/json' \
  -d '{"targets":"127.0.0.1","ports":"1-1024","scripts":"none"}'

# 查看结果
curl -s http://127.0.0.1:6026/api/scans/<id>
```

## 限制

- **立即取消**：点击「停止扫描」会关闭在途端口连接、停止新的探测，并在 50 ms 内终止运行中的脚本子进程。
  已发现的开放端口会保留在结果中，取消后不会再写入新结果。
- **脚本并行流水线**：脚本在端口扫描进行的同时按 `scripts_parallel` 并行执行（与 CLI 一致），
  端口扫描结束后只等待未跑完的脚本收尾。
- **SYN 扫描需要权限**：需要 `root` 或 `CAP_NET_RAW`；无权限时自动回退为 connect 扫描。
- **脚本依赖本机工具**：`default` 脚本运行 `nmap`，需已安装且位于 `PATH` 中。
  未安装时会以 `failed` 状态报错，改用「脚本模式 = none」即可仅做端口扫描。
- **代理仅作用于端口扫描**：脚本不会经过 SOCKS5 代理。
- 与 CLI 一致，只有发现开放端口（或开启「显示关闭端口」）的主机才会出现在结果卡片中。

## Docker 部署（精简镜像）

仓库根目录直接提供完整的容器化部署文件：

- `Dockerfile.gui`：标准多阶段构建（固定 digest 的 `rust:1-bookworm` → `debian:12-slim`），
  运行镜像仅含二进制、`nmap`、`ca-certificates`，约 **121 MB**。
  普通 Docker Desktop / Linux 直接 `docker compose up -d --build` 即可。
- `build-image.py`：适用于 Buildx/BuildKit 无法读取守护进程本地镜像层的环境（如部分 Kiri 环境），
  用 `docker run` 在官方 Rust 容器内编译，再在干净 `debian:12-slim` 容器内组装并 commit 为 `fastportscan:local`（可用环境变量 `FPS_IMAGE` 覆盖镜像名）：
  ```bash
  python build-image.py
  docker compose up -d
  ```
- `docker-compose.yml` 已固化：仅绑定 `127.0.0.1:6026`、`init: true` 信号转发、`NET_RAW`（支持 SYN）、conntrack 内核参数调优、
  `nofile` 上限 1,048,576、健康检查、日志滚动（10 MB × 3）与 `restart: unless-stopped`。
- 镜像启动参数默认含 `--no-open`（容器内不自动打开浏览器），启动后浏览器访问 `http://127.0.0.1:6026/`。

## 统一扫描记录与持久化

- **任务名称必填但智能预填**：表单第一项为任务名称，随目标与端口自动生成默认名称（手动改过即锁定），去首尾空格后 1–80 字，允许重名。支持行内重命名与星标收藏。
- **星标永不自动清理**：自动保留策略默认最多保留 **300 条未星标记录**或历史目录 **500MB**，超出时从最旧的未星标记录开始清理；星标记录与排队/运行中记录永不自动删除。
- **队列与并发**：端口扫描默认并发 **1**（环境变量 `RUSTSCAN_MAX_CONCURRENT` 可调）；排队中的任务可立即取消，运行中的任务触发真取消；进入脚本收尾阶段时提前释放端口扫描槽位给下一个排队任务。
- **落盘持久化**：数据目录由环境变量 `RUSTSCAN_DATA_DIR` 指定（compose 挂载宿主 `./data` → 容器 `/data`）。每次扫描一个目录 `runs/<id>/`：`meta.json`（摘要+参数快照，2s 节流原子写）与 `result.json`（主机与日志，终态原子写）。服务重启后上次未跑完的记录标记为 `failed`（原因“服务重启导致任务中断”）。
- **回退**：回退旧版执行 `docker tag <old-image-tag> fastportscan:local && docker compose up -d --force-recreate`（旧版忽略 `data/` 目录，不受影响）。回退前建议先备份宿主机 `./data/` 目录。

### 统一记录 API（`/api/runs`）

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| `GET` | `/api/runs` | 分页列表，参数：`limit`/`offset`/`q`/`port`（开放端口反查）/`status`/`starred`，返回 `{ total, items }` |
| `GET` | `/api/runs/{id}` | 完整详情（含 `params` 快照、`hosts`、`events`；`include_closed` 默认 false） |
| `PATCH` | `/api/runs/{id}` | 修改 `{ title?, starred? }`（标题同步写回 `params.title`） |
| `POST` | `/api/runs/{id}/rerun` | 复扫：body `{"mode":"in_place"}` 原地复扫（保留 id/标题/星标，上一轮开放端口存入 `prev_result.json` 作基线，不新增卡片；运行/排队中返回 409）；`{"mode":"new"}` 新建复扫保留旧记录。前端主按钮+下拉可切换并记忆偏好 |
| `GET` | `/api/runs/{id}/previous` | 获取原地复扫前的上一轮结果基线（供「对比 Diff」直接选择「上一次执行基线」） |
| `POST` | `/api/runs/{id}/cancel` | 取消排队或运行中的记录 |
| `DELETE` | `/api/runs/{id}` | 删除记录（排队/运行中返回 409） |
| `GET` | `/api/runs/stats` | 统计 `{ total, starred, running, queued, disk_bytes, data_dir, max_unstarred }` |
| `POST` | `/api/runs/cleanup` | `{ all_unstarred }` / `{ before_ms }` / `{}` 清理 |

旧接口 `/api/scans`（列表/详情/SSE/取消）保留兼容，内部共用同一执行器与持久化存储。

## 相关文档

- [scripting.md](scripting.md) — 脚本引擎
- [syn-scan.md](syn-scan.md) — SYN 扫描
- [proxies.md](proxies.md) — 代理
- [interactive-mode.md](interactive-mode.md) — TUI 交互模式
