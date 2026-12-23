#!/usr/bin/env python3
"""Inspect and optionally install a GitHub-hosted Agent Skill into ~/.workbuddy/skills.

Safety-first design: --dry-run (inspection only) is the default. Installation
requires explicit --confirm and is blocked when HIGH-risk patterns are found.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import re
import shutil
import sys
import tarfile
import time
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

DEFAULT_TARGET = Path.home() / ".workbuddy" / "skills"
MAX_ARCHIVE_BYTES = 40 * 1024 * 1024
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_TEXT_SCAN_BYTES = 512 * 1024

HIGH_RISK = [
    ("远程代码管道执行", r"(curl|wget|iwr|invoke-webrequest)[\s\S]{0,120}\|\s*(sh|bash|zsh|iex|invoke-expression)"),
    ("Base64 解码执行", r"(base64\s+(-d|--decode)|frombase64string)[\s\S]{0,120}\|\s*(sh|bash|iex|python)"),
    ("凭据目录读取", r"(~|\$HOME|%USERPROFILE%)[/\\]\.(ssh|aws|gnupg)|id_rsa|credentials(?:\.json)?"),
    ("动态代码执行", r"\beval\s*\(|\bexec\s*\(|Invoke-Expression|os\.system\s*\(|shell\s*=\s*True"),
]
MEDIUM_RISK = [
    ("递归删除", r"rm\s+-rf|del\s+/s\s+/q|shutil\.rmtree\s*\("),
    ("下载外部载荷", r"(curl|wget|Invoke-WebRequest)\s+[^\n]*(http|https)://"),
    ("权限提升", r"\b(sudo|chmod\s+777|runas)\b"),
]
TEXT_SUFFIXES = {".md", ".py", ".sh", ".bash", ".ps1", ".bat", ".cmd", ".js", ".ts", ".json", ".yaml", ".yml", ".toml", ".txt", ".rb", ".pl", ".go"}


def _utf8_stdout() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")


def parse_repo_input(value: str) -> tuple[str, str]:
    cleaned = value.strip().rstrip("/")
    cleaned = re.sub(r"^git@github\.com:", "", cleaned)
    cleaned = re.sub(r"^https?://github\.com/", "", cleaned)
    cleaned = re.sub(r"\.git$", "", cleaned)
    parts = cleaned.split("/")
    if len(parts) < 2 or not parts[0] or not parts[1]:
        raise ValueError("仓库格式应为 owner/repo 或 https://github.com/owner/repo")
    return parts[0], parts[1]


def fetch_json(url: str, token: str | None) -> dict:
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "ctf-skill-finder"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def download_tarball(url: str, token: str | None) -> bytes:
    headers = {"User-Agent": "ctf-skill-finder"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = resp.read(MAX_ARCHIVE_BYTES + 1)
    if len(data) > MAX_ARCHIVE_BYTES:
        raise ValueError("仓库压缩包超过 40MB 上限，已放弃下载")
    return data


def safe_extract(archive: bytes, dest: Path) -> Path:
    """Extract tar.gz safely, rejecting traversal, symlinks and oversized members."""
    root: Path | None = None
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tf:
        for member in tf.getmembers():
            if member.issym() or member.islnk():
                continue
            if not member.isfile():
                continue
            if ".." in Path(member.name).parts or member.name.startswith("/"):
                continue
            if member.size > MAX_FILE_BYTES:
                continue
            if root is None:
                root = dest / Path(member.name).parts[0]
            target = dest / member.name
            target.parent.mkdir(parents=True, exist_ok=True)
            src = tf.extractfile(member)
            if src is None:
                continue
            with src, target.open("wb") as out:
                shutil.copyfileobj(src, out, length=MAX_FILE_BYTES)
    if root is None or not root.exists():
        raise ValueError("压缩包中没有可提取的普通文件")
    return root


def find_skill_root(repo_root: Path, subpath: str | None) -> Path | None:
    if subpath:
        candidate = repo_root / subpath.strip("/")
        return candidate if (candidate / "SKILL.md").is_file() else None
    skills = sorted(repo_root.rglob("SKILL.md"), key=lambda p: len(p.parts))
    return skills[0].parent if skills else None


def parse_frontmatter(skill_md: Path) -> dict:
    text = skill_md.read_text(encoding="utf-8", errors="replace")
    match = re.match(r"^---\s*\n([\s\S]*?)\n---", text)
    if not match:
        return {}
    meta: dict = {}
    for line in match.group(1).splitlines():
        if ":" in line:
            key, _, value = line.partition(":")
            meta[key.strip()] = value.strip().strip('"').strip("'")
    return meta


def audit_directory(skill_root: Path) -> tuple[list[tuple[str, str, str]], list[tuple[str, str, str]]]:
    high: list[tuple[str, str, str]] = []
    medium: list[tuple[str, str, str]] = []
    files = [p for p in skill_root.rglob("*") if p.is_file()]
    for path in files:
        if path.suffix.lower() not in TEXT_SUFFIXES or path.stat().st_size > MAX_TEXT_SCAN_BYTES:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        rel = str(path.relative_to(skill_root)).replace("\\", "/")
        is_doc = path.suffix.lower() in {".md", ".txt"}
        for label, pattern in HIGH_RISK:
            hit = re.search(pattern, text, re.IGNORECASE)
            if not hit:
                continue
            detail = f"{label}: {hit.group(0)[:120]}"
            # Code snippets inside documentation are examples, not executable payloads
            if is_doc and label in ("动态代码执行", "远程代码管道执行", "Base64 解码执行"):
                medium.append(("MEDIUM", rel, f"[文档示例] {detail}"))
            else:
                high.append(("HIGH", rel, detail))
        for label, pattern in MEDIUM_RISK:
            hit = re.search(pattern, text, re.IGNORECASE)
            if hit:
                medium.append(("MEDIUM", rel, f"{label}: {hit.group(0)[:120]}"))
    return high, medium


def main() -> int:
    _utf8_stdout()
    parser = argparse.ArgumentParser(description="审查并按需安装 GitHub 上的 CTF Agent Skill")
    parser.add_argument("-r", "--repo", required=True, help="owner/repo 或 https://github.com/owner/repo")
    parser.add_argument("--subpath", help="仓库内包含 SKILL.md 的子目录（缺省自动查找）")
    parser.add_argument("--target", default=str(DEFAULT_TARGET), help=f"安装根目录，默认 {DEFAULT_TARGET}")
    parser.add_argument("--name", help="安装后的技能目录名，缺省取 SKILL.md frontmatter 的 name 或仓库名")
    parser.add_argument("--confirm", action="store_true", help="确认安装（缺省仅审查不写入）")
    parser.add_argument("--force", action="store_true", help="目标目录已存在时覆盖")
    parser.add_argument("--token", default=os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"))
    args = parser.parse_args()

    owner, repo = parse_repo_input(args.repo)
    print(f"[INFO] 目标仓库: {owner}/{repo}")
    meta = fetch_json(f"https://api.github.com/repos/{owner}/{repo}", args.token)
    branch = meta.get("default_branch", "main")
    tarball = download_tarball(f"https://codeload.github.com/{owner}/{repo}/tar.gz/refs/heads/{branch}", args.token)

    tmp = Path(tempfile.mkdtemp(prefix="ctf-skill-install-"))
    try:
        repo_root = safe_extract(tarball, tmp)
        skill_root = find_skill_root(repo_root, args.subpath)
        if skill_root is None:
            print("[ERROR] 未找到 SKILL.md。该仓库可能不是 Agent Skill 技能包；若为工具仓，请改用 git clone。", file=sys.stderr)
            return 2

        front = parse_frontmatter(skill_root / "SKILL.md")
        files = [p for p in skill_root.rglob("*") if p.is_file()]
        high, medium = audit_directory(skill_root)

        print("\n=== 安全审查报告 ===")
        print(f"SKILL.md: {skill_root / 'SKILL.md'}")
        print(f"name: {front.get('name') or '(未声明)'}  |  description: {(front.get('description') or '(未声明)')[:120]}")
        print(f"文件数: {len(files)}  |  风险等级: {'HIGH' if high else ('MEDIUM' if medium else 'LOW')}")
        print("文件清单:")
        for path in sorted(files)[:40]:
            print("  - " + str(path.relative_to(skill_root)).replace("\\", "/"))
        if len(files) > 40:
            print(f"  ... 另有 {len(files) - 40} 个文件")
        for level, rel, detail in high + medium:
            print(f"  [{level}] {rel}: {detail}")

        if high:
            print("\n[BLOCKED] 检测到高危模式，已拒绝安装。请人工复核源码后再决定是否使用。", file=sys.stderr)
            return 3
        if not args.confirm:
            print("\n[DRY-RUN] 仅审查未写入。确认无误后重新运行并加上 --confirm 完成安装。")
            return 0

        skill_name = args.name or front.get("name") or repo
        skill_name = re.sub(r"[^a-z0-9-]", "-", skill_name.lower()).strip("-")
        if not skill_name:
            skill_name = repo.lower()
        target_root = Path(args.target).expanduser()
        dest = target_root / skill_name
        if dest.exists() and not args.force:
            print(f"[ERROR] 目标目录已存在: {dest}（如需覆盖请加 --force）", file=sys.stderr)
            return 4
        target_root.mkdir(parents=True, exist_ok=True)
        if dest.exists():
            backup = dest.with_name(dest.name + ".bak-" + time.strftime("%Y%m%d%H%M%S"))
            dest.rename(backup)
            print(f"[INFO] 旧目录已备份到: {backup}")
        shutil.copytree(skill_root, dest)
        print(f"\n[OK] 已安装到: {dest}")
        print("请刷新/重启 WorkBuddy 技能列表后使用；必要时在设置中信任该技能。")
        return 0
    except (urllib.error.URLError, ValueError, OSError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
