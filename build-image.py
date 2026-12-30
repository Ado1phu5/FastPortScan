#!/usr/bin/env python3
"""Builds a slim standalone FastPortScan (fastportscan:local) image without BuildKit.

Works on Docker Desktop, Linux Docker, and Kiri (whose container buildx
driver cannot read images pulled into the daemon's content store).

Steps:
  1. Compile `rustscan-gui` inside an official `rust:1-bookworm` container
     (cached cargo registry / target volumes, source tree kept clean).
  2. Install `nmap` + `ca-certificates` into a fresh `debian:12-slim` container.
  3. Commit the binary and metadata to `fastportscan:local` (override with FPS_IMAGE).

Usage:
  python build-image.py
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC_DIR = HERE
IMAGE = os.environ.get("FPS_IMAGE", "fastportscan:local")
BUILDER_CONTAINER = "fps-image-build-tmp"
RUST_IMAGE = os.environ.get("RUST_BUILD_IMAGE", "rust:1-bookworm")
RUNTIME_IMAGE = os.environ.get("RUST_RUNTIME_IMAGE", "debian:12-slim")
APT_MIRROR = os.environ.get("APT_MIRROR", "")


def run(args: list[str], check: bool = True) -> subprocess.CompletedProcess:
    print("+", " ".join(args), flush=True)
    return subprocess.run(args, check=check, text=True)


def git_short_sha() -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short=12", "HEAD"],
            cwd=SRC_DIR,
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=10,
        ).strip()
        return out or "local"
    except (OSError, subprocess.SubprocessError):
        return "local"


def main() -> int:
    if not (SRC_DIR / "Cargo.toml").is_file():
        print(f"error: Cargo.toml not found under {SRC_DIR}", file=sys.stderr)
        return 1

    git_sha = git_short_sha()
    tmp_dir = Path(tempfile.mkdtemp(prefix="rustscan-gui-dist-"))
    try:
        # 1. Compile release binary in an official Rust container.
        run([
            "docker", "run", "--rm",
            "-v", f"{SRC_DIR.as_posix()}:/src",
            "-v", "fps-cargo-reg:/usr/local/cargo/registry",
            "-v", "fps-target-linux:/target",
            "-v", f"{tmp_dir.as_posix()}:/out",
            "-e", "CARGO_TARGET_DIR=/target",
            "-e", f"FPS_GIT_SHA={git_sha}",
            "-w", "/src",
            RUST_IMAGE,
            "bash", "-c",
            "mkdir -p /usr/local/cargo && "
            "printf '[source.crates-io]\\nreplace-with = \"rsproxy-sparse\"\\n"
            "[source.rsproxy-sparse]\\nregistry = \"sparse+https://rsproxy.cn/index/\"\\n' "
            "> /usr/local/cargo/config.toml && "
            "cargo build --release --locked --features gui --bin rustscan-gui && "
            "cp /target/release/rustscan-gui /out/rustscan-gui",
        ])

        # 2. Clean runtime rootfs from debian:12-slim with only nmap + ca-certificates.
        run(["docker", "rm", "-f", BUILDER_CONTAINER], check=False)
        apt_mirror_setup = (
            f"sed -i 's|deb.debian.org|{APT_MIRROR}|g' "
            "/etc/apt/sources.list.d/debian.sources; "
            if APT_MIRROR
            else ""
        )
        run([
            "docker", "run", "--name", BUILDER_CONTAINER,
            "--entrypoint", "bash",
            "-v", f"{tmp_dir.as_posix()}:/out:ro",
            RUNTIME_IMAGE, "-ec",
            f"{apt_mirror_setup}"
            "apt-get update && "
            "DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "
            "ca-certificates nmap && "
            "rm -rf /var/lib/apt/lists/* && "
            "cp /out/rustscan-gui /usr/local/bin/rustscan-gui && "
            "chmod 0755 /usr/local/bin/rustscan-gui",
        ])

        # 3. Commit with runtime metadata (no BuildKit needed; healthcheck lives in compose).
        run([
            "docker", "commit",
            "--change", "EXPOSE 6026",
            "--change", 'LABEL org.opencontainers.image.title="rustscan-gui" org.opencontainers.image.source="FastPortScan-local-build"',
            "--change", 'ENTRYPOINT ["/usr/local/bin/rustscan-gui"]',
            "--change", 'CMD ["--host", "0.0.0.0", "--port", "6026", "--no-open"]',
            BUILDER_CONTAINER, IMAGE,
        ])
        run(["docker", "rm", "-f", BUILDER_CONTAINER])
    finally:
        run(["docker", "rm", "-f", BUILDER_CONTAINER], check=False)
        shutil.rmtree(tmp_dir, ignore_errors=True)

    run(["docker", "images", IMAGE, "--format", "IMAGE {{.Repository}}:{{.Tag}}  SIZE {{.Size}}"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
