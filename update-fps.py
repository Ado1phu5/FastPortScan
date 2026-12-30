#!/usr/bin/env python3
"""Cross-platform host updater for a git-cloned FastPortScan deployment.

Usage examples:
  python update-fps.py --check
  python update-fps.py --yes
  python update-fps.py --yes --proxy http://127.0.0.1:7890 --branch main

Exit codes:
  0   already up to date, update succeeded, or interactive prompt declined
  10  (--check only) a newer commit is available on origin/<branch>
  1   fetch/pull/build/restart/health-check or rollback failure
  2   dirty working tree, non-git checkout, or missing required repository files
  3   non-interactive invocation without --yes, or invalid arguments

Safety guarantees:
  * Never overwrites uncommitted work: a dirty worktree aborts before any mutation.
  * Only fast-forwards (`git pull --ff-only`) and tags the previous image before build.
  * `git reset --hard <old_sha>` is used ONLY inside the rollback branch after step 2
    already proved the worktree clean, restoring the pre-update committed revision.
  * Local health probes explicitly disable proxy settings (Windows proxy safe).
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Mapping, Optional

REQUIRED_FILES = ("Dockerfile.gui", "docker-compose.yml", "build-image.py")
DEFAULT_IMAGE = "fastportscan:local"
ROLLBACK_TAG = "fastportscan:rollback"
CONTAINER_PORT = "6026"


class UpdateError(RuntimeError):
    pass


def first_non_empty(values) -> Optional[str]:
    for value in values:
        if value and value.strip():
            return value.strip()
    return None


def select_proxy(cli_proxy: Optional[str], environ: Mapping[str, str]) -> Optional[str]:
    return first_non_empty([
        cli_proxy,
        environ.get("FPS_UPDATE_PROXY"),
        environ.get("HTTPS_PROXY"),
        environ.get("https_proxy"),
        environ.get("HTTP_PROXY"),
        environ.get("http_proxy"),
    ])


def git_command(args, proxy: Optional[str] = None) -> list[str]:
    cmd = ["git"]
    if proxy:
        cmd += ["-c", f"http.proxy={proxy}"]
    cmd.extend(args)
    return cmd


def compare_semver(left: str, right: str) -> int:
    """Compare dotted numeric versions (v1.2.3 == 1.2.3, 1.2.10 > 1.2.3)."""
    def key(text: str) -> tuple[int, int, int]:
        core = text.strip().lstrip("vV").split("+", 1)[0].split("-", 1)[0]
        nums: list[int] = []
        for part in core.split("."):
            match = re.match(r"\d+", part)
            nums.append(int(match.group(0)) if match else 0)
        while len(nums) < 3:
            nums.append(0)
        return (nums[0], nums[1], nums[2])

    a, b = key(left), key(right)
    return (a > b) - (a < b)


def normalize_compose_address(raw: str) -> str:
    """Turn `docker compose port` output (0.0.0.0/[::]/multi-line) into probe host:port."""
    candidates: list[str] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
        host, _, port = line.rpartition(":")
        host = host.strip().strip("[]")
        if not port.isdigit():
            continue
        if host in ("0.0.0.0", "::", ""):
            host = "127.0.0.1"
        formatted = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        candidates.append(formatted)
    if not candidates:
        raise UpdateError(f"无法解析 compose 端口映射输出：{raw.strip()!r}")
    for item in candidates:
        if item.startswith("127.0.0.1:"):
            return item
    return candidates[0]


def parse_first_nonempty(raw: str, default: str) -> str:
    for line in raw.splitlines():
        line = line.strip()
        if line:
            return line
    return default


def run_capture(
    args: list[str],
    cwd: Path,
    timeout: int = 60,
    env: Optional[dict[str, str]] = None,
) -> subprocess.CompletedProcess:
    return subprocess.run(
        args,
        cwd=str(cwd),
        env=env,
        timeout=timeout,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def require_ok(result: subprocess.CompletedProcess, action: str) -> str:
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        raise UpdateError(f"{action}失败（退出码 {result.returncode}）：{detail[:500]}")
    return result.stdout or ""


def git_output(repo: Path, args: list[str], proxy: Optional[str], action: str) -> str:
    result = run_capture(git_command(args, proxy), cwd=repo, timeout=120)
    return require_ok(result, action).strip()


def valid_branch(name: str) -> bool:
    return bool(
        re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,127}", name)
        and ".." not in name
        and not name.endswith("/")
        and not name.endswith(".lock")
    )


def compose_image_name(repo: Path) -> str:
    try:
        result = run_capture(["docker", "compose", "config", "--images"], cwd=repo, timeout=30)
        if result.returncode == 0:
            return parse_first_nonempty(result.stdout or "", DEFAULT_IMAGE)
    except (OSError, subprocess.SubprocessError):
        pass
    return DEFAULT_IMAGE


def compose_service_name(repo: Path) -> str:
    try:
        result = run_capture(["docker", "compose", "config", "--services"], cwd=repo, timeout=30)
        if result.returncode == 0:
            return parse_first_nonempty(result.stdout or "", "fps")
    except (OSError, subprocess.SubprocessError):
        pass
    return "fps"


def backup_current_image(repo: Path, image_name: str) -> bool:
    """Tag the current image as rollback, using container image fallback if needed."""
    inspect_img = run_capture(["docker", "image", "inspect", image_name], cwd=repo, timeout=30)
    sources = [image_name] if inspect_img.returncode == 0 else []
    if not sources:
        ps = run_capture(["docker", "compose", "ps", "-q"], cwd=repo, timeout=30)
        if ps.returncode == 0:
            for cid in (ps.stdout or "").split():
                if cid.strip():
                    sources.append(cid.strip())
                    break
    for source in sources:
        tagged = run_capture(["docker", "tag", source, ROLLBACK_TAG], cwd=repo, timeout=30)
        if tagged.returncode == 0:
            return True
    return False


def local_http_opener() -> urllib.request.OpenerDirector:
    # Explicitly ignore HTTP(S)_PROXY and Windows system proxy for loopback checks.
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def wait_healthy(repo: Path, service: str, timeout_seconds: float = 60.0) -> None:
    port_res = run_capture(
        ["docker", "compose", "port", service, CONTAINER_PORT], cwd=repo, timeout=30
    )
    raw_port = require_ok(port_res, f"读取 {service} 端口映射")
    address = normalize_compose_address(raw_port)
    opener = local_http_opener()
    url = f"http://{address}/"
    deadline = time.monotonic() + timeout_seconds
    last_reason = "未收到响应"
    while time.monotonic() < deadline:
        try:
            with opener.open(url, timeout=3) as response:
                if response.status == 200:
                    return
                last_reason = f"HTTP {response.status}"
        except Exception as exc:  # network errors are retried until deadline
            last_reason = str(exc)[:200]
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(2.0, remaining))
    raise UpdateError(f"健康检查超时（{url}）：{last_reason}")


def rollback(repo: Path, old_sha: str, image_name: str, backup_made: bool, proxy: Optional[str]) -> None:
    rollback_ok = True

    def attempt(cmd: list[str], timeout: int, label: str) -> None:
        nonlocal rollback_ok
        try:
            res = run_capture(cmd, cwd=repo, timeout=timeout)
            if res.returncode != 0:
                rollback_ok = False
                print(f"{label}失败：" + ((res.stderr or res.stdout or "").strip()), file=sys.stderr)
        except Exception as exc:
            rollback_ok = False
            print(f"{label}异常：{exc}", file=sys.stderr)

    if backup_made:
        attempt(["docker", "tag", ROLLBACK_TAG, image_name], 30, "回滚镜像 tag 恢复")
        attempt(["docker", "compose", "up", "-d", "--force-recreate"], 120, "回滚容器重启")

    # Safe ONLY here: step 2 verified `git status --porcelain` was empty before any
    # mutation, and old_sha is the pre-update commit. This never discards uncommitted
    # user edits present at script start and only rewinds the fast-forwarded commit.
    attempt(git_command(["reset", "--hard", old_sha], proxy), 60, "回滚代码版本")
    if not rollback_ok:
        print("警告：部分回滚步骤未完全成功，请手动检查 docker compose 与 git 状态。", file=sys.stderr)


def run_self_test() -> int:
    assert normalize_compose_address("127.0.0.1:6026") == "127.0.0.1:6026"
    assert normalize_compose_address("0.0.0.0:6026\n") == "127.0.0.1:6026"
    assert normalize_compose_address("[::]:6026") == "127.0.0.1:6026"
    assert normalize_compose_address(":::6026") == "127.0.0.1:6026"
    assert normalize_compose_address("0.0.0.0:6026\n[::]:6026\n") == "127.0.0.1:6026"
    assert normalize_compose_address("[2001:db8::2]:6026") == "[2001:db8::2]:6026"

    proxy = "http://127.0.0.1:7890"
    assert git_command(["fetch", "origin", "main"], None) == ["git", "fetch", "origin", "main"]
    assert git_command(["fetch", "origin", "main"], proxy) == [
        "git", "-c", f"http.proxy={proxy}", "fetch", "origin", "main",
    ]
    assert select_proxy(None, {"FPS_UPDATE_PROXY": proxy, "HTTPS_PROXY": "http://other"}) == proxy
    assert select_proxy("http://cli:1", {"FPS_UPDATE_PROXY": proxy}) == "http://cli:1"
    assert select_proxy(None, {"HTTPS_PROXY": proxy, "HTTP_PROXY": "http://other"}) == proxy
    assert select_proxy(None, {}) is None

    assert compare_semver("v1.2.3", "1.2.3") == 0
    assert compare_semver("1.2.10", "1.2.3") == 1
    assert compare_semver("1.2.3", "1.3.0") == -1
    assert compare_semver("v2.0", "1.9.9") == 1
    assert parse_first_nonempty("\n fastportscan:local \nother:1\n", DEFAULT_IMAGE) == "fastportscan:local"
    assert parse_first_nonempty("\n", DEFAULT_IMAGE) == DEFAULT_IMAGE
    assert valid_branch("main") and valid_branch("release/v1.2")
    assert not valid_branch("--upload-pack=x") and not valid_branch("bad..branch")

    print("PASS: update-fps.py self-test passed")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="FastPortScan 宿主机安全一键更新脚本（失败自动回滚镜像与代码）"
    )
    parser.add_argument("--check", action="store_true", help="只检查是否有新提交，不做改动；有更新退出码为 10")
    parser.add_argument("--yes", "-y", action="store_true", help="跳过交互确认（CI/自动化使用）")
    parser.add_argument("--proxy", default=None, help="git / GitHub 使用的 HTTP 代理地址")
    parser.add_argument("--branch", default="main", help="要跟踪更新的远端分支（默认 main）")
    parser.add_argument("--self-test", action="store_true", help="运行内置纯函数测试后退出，不访问 git/docker/网络")
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.self_test:
        return run_self_test()
    if not valid_branch(args.branch):
        print(f"错误：非法分支名 {args.branch!r}", file=sys.stderr)
        return 3

    repo = Path(__file__).resolve().parent
    missing = [name for name in REQUIRED_FILES if not (repo / name).is_file()]
    if missing:
        print(f"错误：仓库根目录缺少必要文件：{', '.join(missing)}", file=sys.stderr)
        return 2
    if not shutil.which("git"):
        print("错误：未找到 git 可执行程序。请使用 git clone 部署以支持在线更新。", file=sys.stderr)
        return 2

    proxy = select_proxy(args.proxy, os.environ)
    inside = run_capture(git_command(["rev-parse", "--is-inside-work-tree"], proxy), cwd=repo, timeout=15)
    if inside.returncode != 0 or (inside.stdout or "").strip() != "true":
        print("错误：当前目录不是 git 工作区。请使用 git clone 部署以支持在线更新。", file=sys.stderr)
        return 2

    status = run_capture(git_command(["status", "--porcelain"], proxy), cwd=repo, timeout=30)
    if status.returncode != 0:
        print("错误：无法读取 git 工作区状态：" + (status.stderr or "").strip(), file=sys.stderr)
        return 2
    dirty = (status.stdout or "").strip()
    if dirty:
        print("检测到工作区存在未提交改动，已中止更新（不会覆盖或重置你的修改）：")
        print(dirty)
        print("请先提交或备份以上本地改动后再运行更新。")
        return 2

    try:
        git_output(repo, ["fetch", "origin", args.branch], proxy, "git fetch")
        old_sha = git_output(repo, ["rev-parse", "HEAD"], proxy, "读取本地 HEAD")
        remote_ref = f"origin/{args.branch}"
        remote_sha = git_output(repo, ["rev-parse", remote_ref], proxy, "读取远端分支")
    except (OSError, subprocess.SubprocessError, UpdateError) as exc:
        print(f"错误：获取远端版本失败：{exc}", file=sys.stderr)
        return 1

    old_short = old_sha[:12]
    if old_sha == remote_sha:
        print(f"已是最新 {old_short}")
        return 0

    log_res = run_capture(
        git_command(["log", "--oneline", f"{old_sha}..{remote_ref}"], proxy),
        cwd=repo,
        timeout=30,
    )
    print(f"发现远端新版本：{old_short} → {remote_sha[:12]}")
    if log_res.returncode == 0 and log_res.stdout:
        lines = log_res.stdout.splitlines()[:30]
        print("\n将包含以下提交（最多显示 30 条）：")
        for line in lines:
            print("  " + line)

    if args.check:
        return 10

    if not args.yes:
        if not sys.stdin.isatty():
            print("错误：当前为非交互终端，请添加 --yes（或 -y）参数确认自动更新。", file=sys.stderr)
            return 3
        answer = input("确认更新并重启服务？[y/N] ").strip().lower()
        if answer not in ("y", "yes"):
            print("已取消更新。")
            return 0

    image_name = compose_image_name(repo)
    service = compose_service_name(repo)
    try:
        backup_made = backup_current_image(repo, image_name)
    except (OSError, subprocess.SubprocessError):
        backup_made = False
    if backup_made:
        print(f"已备份当前镜像到 {ROLLBACK_TAG}（镜像 {image_name}）")
    else:
        print("警告：未能备份当前 Docker 镜像（镜像不存在或 Docker 不可用），将继续尝试构建。", file=sys.stderr)

    try:
        git_output(repo, ["pull", "--ff-only", "origin", args.branch], proxy, "git pull --ff-only")
        new_short = git_output(repo, ["rev-parse", "--short=12", "HEAD"], proxy, "读取新版本 SHA")
        if not (repo / "build-image.py").is_file():
            raise UpdateError("仓库中缺少 build-image.py，无法编译镜像")

        build_env = os.environ.copy()
        build_env["FPS_IMAGE"] = image_name
        build_env["FPS_GIT_SHA"] = new_short
        if proxy:
            build_env.setdefault("HTTPS_PROXY", proxy)
            build_env.setdefault("HTTP_PROXY", proxy)
        print(f"开始重新编译镜像 {image_name}（{new_short}）...", flush=True)
        try:
            build_res = subprocess.run(
                [sys.executable, str(repo / "build-image.py")],
                cwd=str(repo),
                env=build_env,
                timeout=1800,
            )
        except subprocess.TimeoutExpired as exc:
            raise UpdateError("build-image.py 编译超时") from exc
        if build_res.returncode != 0:
            raise UpdateError(f"镜像编译失败（退出码 {build_res.returncode}）")

        print("重启 Docker Compose 服务...")
        up_res = run_capture(["docker", "compose", "up", "-d"], cwd=repo, timeout=120)
        require_ok(up_res, "docker compose up -d")
        wait_healthy(repo, service, timeout_seconds=60.0)
    except Exception as exc:
        print(f"更新过程中断：{exc}", file=sys.stderr)
        try:
            rollback(repo, old_sha, image_name, backup_made, proxy)
        except Exception as rb_exc:
            print(f"执行回滚时出现异常：{rb_exc}", file=sys.stderr)
        print(f"更新失败已回滚至 {old_short}")
        return 1

    print(f"更新成功：{old_short} → {new_short}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
