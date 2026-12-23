#!/usr/bin/env python3
"""Search GitHub for CTF Agent Skills and tooling, grouped by challenge category.

Uses only the Python standard library. Respects GitHub Search API anonymous rate
limits and degrades to ready-to-open GitHub search URLs when rate limited.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

TAXONOMY_PATH = Path(__file__).resolve().parent.parent / "references" / "ctf_taxonomy.json"
API_URL = "https://api.github.com/search/repositories"
WEB_URL = "https://github.com/search"


def _utf8_stdout() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")


def load_taxonomy() -> dict:
    with TAXONOMY_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def resolve_categories(raw_values: list[str], taxonomy: dict) -> tuple[list[str], list[str]]:
    """Map Chinese/English user phrases to taxonomy keys. Returns (keys, unmatched_texts)."""
    categories = taxonomy["categories"]
    text = " ".join(raw_values).lower()
    matched: list[str] = []
    for key, cfg in categories.items():
        aliases = [key, cfg["label"].lower()] + [a.lower() for a in cfg["aliases"]]
        hit = False
        for alias in aliases:
            if re.search(r"[\u4e00-\u9fff]", alias):
                # Chinese aliases match as substrings
                if alias in text:
                    hit = True
                    break
            else:
                # English aliases require word boundaries to avoid e.g. "ics" in "forensics"
                if re.search(r"(?<![a-z0-9])" + re.escape(alias) + r"(?![a-z0-9])", text):
                    hit = True
                    break
        if hit:
            matched.append(key)

    if not matched:
        return ["general"], raw_values
    # Drop the generic bucket when a specific category was matched
    if "general" in matched and len(matched) > 1 and not any(
        "通用" in v or "全方向" in v or v.strip().lower() in ("ctf", "all", "general")
        for v in raw_values
    ):
        matched.remove("general")
    return matched, []


def build_queries(
    key: str,
    cfg: dict,
    mode: str,
    extra: list[str],
    min_stars: int,
    since: str | None,
    quick: bool,
) -> list[tuple[str, str]]:
    """Return list of (query_string, mode_label) tuples.

    GitHub repository search does not reliably support parenthesized OR groups,
    so every query uses simple keyword combinations plus search qualifiers.
    """
    filters = ""
    if min_stars > 0:
        filters += f" stars:>{min_stars}"
    if since:
        filters += f" pushed:>{since}"
    suffix = " ".join(extra).strip()
    terms = cfg["terms"]
    primary = terms[0]
    secondary = terms[1] if len(terms) > 1 else primary
    queries: list[tuple[str, str]] = []

    if mode in ("all", "skills"):
        q = f'ctf "{primary}" "SKILL.md" in:readme{filters}'
        if suffix:
            q += f" {suffix}"
        queries.append((q, "skills"))
        if not quick:
            q2 = f'ctf skills "SKILL.md" in:readme{filters}'
            if suffix:
                q2 += f" {suffix}"
            queries.append((q2, "skills"))

    if mode in ("all", "tools"):
        q = f'ctf "{primary}" in:name,description{filters}'
        if suffix:
            q += f" {suffix}"
        queries.append((q, "tools"))
        if not quick:
            q2 = f'"{secondary}" toolkit in:name,description{filters}'
            if suffix:
                q2 += f" {suffix}"
            queries.append((q2, "tools"))
    return queries


class RateWindow:
    """Keep anonymous search requests under GitHub's 10 req/min limit."""

    def __init__(self, max_requests: int, window: float = 60.0):
        self.max_requests = max_requests
        self.window = window
        self.times: list[float] = []

    def acquire(self) -> None:
        now = time.time()
        self.times = [t for t in self.times if now - t < self.window]
        if len(self.times) >= self.max_requests:
            wait = self.window - (now - self.times[0]) + 0.5
            print(
                f"[INFO] 限速保护：等待 {wait:.0f} 秒以避免 403（设置 GITHUB_TOKEN 可提高限额）",
                file=sys.stderr,
            )
            time.sleep(wait)
            now = time.time()
            self.times = [t for t in self.times if now - t < self.window]
        self.times.append(time.time())


def api_search(
    query: str,
    token: str | None,
    delay: float,
    per_page: int,
    window: RateWindow | None = None,
) -> dict:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "ctf-skill-finder",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if window:
        window.acquire()
    url = f"{API_URL}?q={urllib.parse.quote(query)}&sort=stars&order=desc&per_page={per_page}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            remaining = resp.headers.get("x-ratelimit-remaining")
            reset = resp.headers.get("x-ratelimit-reset")
            data = json.loads(resp.read().decode("utf-8"))
            data["_rate_remaining"] = remaining
            data["_rate_reset"] = reset
            return data
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        msg = ""
        try:
            msg = json.loads(body).get("message", "")
        except json.JSONDecodeError:
            pass
        if exc.code in (403, 429) and "rate limit" in msg.lower():
            reset = exc.headers.get("x-ratelimit-reset")
            wait = 0
            if reset:
                try:
                    wait = max(0, int(reset) - int(time.time())) + 2
                except ValueError:
                    wait = 0
            raise RateLimitError(wait, reset) from exc
        raise RuntimeError(f"GitHub API HTTP {exc.code}: {msg or body[:200]}") from exc
    finally:
        if delay > 0:
            time.sleep(delay)


class RateLimitError(Exception):
    def __init__(self, wait_seconds: int, reset: str | None):
        self.wait_seconds = wait_seconds
        self.reset = reset
        super().__init__(f"GitHub 搜索 API 触发限流，预计 {wait_seconds} 秒后恢复")


SECURITY_WORDS = (
    "ctf", "security", "forensic", "crypto", "exploit", "pwn",
    "reverse", "pentest", "hacking", "vulnerability", "skill", "solver",
)


def score_repo(repo: dict, mode: str, query: str) -> float:
    """Rank by CTF relevance first, then popularity and freshness."""
    stars = int(repo.get("stargazers_count") or 0)
    score = math.log2(stars + 2) * 0.5
    pushed = repo.get("pushed_at") or ""
    try:
        dt = datetime.fromisoformat(pushed.replace("Z", "+00:00"))
        days = (datetime.now(timezone.utc) - dt).days
        if days < 90:
            score += 2.0
        elif days < 365:
            score += 1.0
        elif days > 1095:
            score -= 1.0
    except ValueError:
        pass
    blob = " ".join(
        str(repo.get(k) or "") for k in ("full_name", "description", "name")
    ).lower()
    name_desc = f"{repo.get('name') or ''} {repo.get('description') or ''}".lower()
    for term in re.findall(r'"([^"]+)"', query):
        if term.lower() in name_desc:
            score += 2.5
    if any(word in name_desc for word in SECURITY_WORDS):
        score += 2.0
    if mode == "skills" and ("skill" in name_desc or "claude" in name_desc):
        score += 1.0
    return round(score, 2)


def web_search_url(query: str) -> str:
    return WEB_URL + "?" + urllib.parse.urlencode({"q": query, "type": "repositories"})


def truncate(text: str, size: int = 95) -> str:
    text = re.sub(r"\s+", " ", (text or "").strip())
    return text if len(text) <= size else text[: size - 1] + "…"


def render_markdown(
    results: dict[str, dict[str, list[dict]]],
    queries_log: list[tuple[str, str, str]],
    categories: list[str],
    taxonomy: dict,
) -> str:
    lines = ["# GitHub CTF 技能与工具检索结果", ""]
    for key in categories:
        label = taxonomy["categories"][key]["label"]
        lines.append(f"## {label} (`{key}`)")
        lines.append("")
        for mode, title in (("skills", "Agent Skill 技能包（含 SKILL.md / Claude / Agent Skills）"), ("tools", "开源工具与资源仓库")):
            items = results[key][mode]
            lines.append(f"### {title}")
            lines.append("")
            if not items:
                lines.append("_未命中候选仓库，可使用下方直达搜索链接人工筛选。_")
                lines.append("")
                continue
            lines.append("| 仓库 | Stars | 最近更新 | 语言 | 说明 | 一键克隆 |")
            lines.append("| --- | ---: | --- | --- | --- | --- |")
            for item in items[:20]:
                name = item["full_name"]
                url = item["html_url"]
                stars = item["stargazers_count"]
                pushed = (item.get("pushed_at") or "")[:10]
                lang = item.get("language") or "-"
                desc = truncate(item.get("description") or "", 80).replace("|", "\\|")
                clone = f"`git clone {url}.git`"
                lines.append(
                    f"| [{name}]({url}) | {stars} | {pushed} | {lang} | {desc} | {clone} |"
                )
            lines.append("")

    lines.append("## GitHub 网页直达搜索链接")
    lines.append("")
    seen = set()
    for key, mode, q in queries_log:
        url = web_search_url(q)
        if url in seen:
            continue
        seen.add(url)
        lines.append(f"- [{key} / {mode}] {url}")
    lines.append("")
    lines.append("> 提示：安装第三方 Agent Skill 前，请先运行 `install_ctf_skill.py --dry-run` 审查 SKILL.md 与脚本内容。")
    return "\n".join(lines)


def main() -> int:
    _utf8_stdout()
    parser = argparse.ArgumentParser(description="按 CTF 题型检索 GitHub 上的 Agent Skill 与工具仓库")
    parser.add_argument("-t", "--type", action="append", required=True, help="题型，可多次或逗号分隔，如 crypto,forensics 或 应急响应")
    parser.add_argument("-m", "--mode", choices=["all", "skills", "tools"], default="all", help="检索范围，默认 all")
    parser.add_argument("-k", "--extra", action="append", default=[], help="附加英文关键词")
    parser.add_argument("--limit", type=int, default=8, help="每题型每模式最多输出条数，默认 8")
    parser.add_argument("--min-stars", type=int, default=0, help="最低 Star 数过滤")
    parser.add_argument("--since", help="仅看指定日期后有推送的仓库，格式 YYYY-MM-DD")
    parser.add_argument("--per-page", type=int, default=30, help="每次 API 请求返回条数，默认 30")
    parser.add_argument("--delay", type=float, default=1.2, help="请求间隔秒数，默认 1.2")
    parser.add_argument("--token", default=os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"), help="GitHub Token，缺省读环境变量 GITHUB_TOKEN")
    parser.add_argument("--format", choices=["markdown", "json"], default="markdown")
    parser.add_argument("--quick", action="store_true", help="每模式只发 1 次查询，减少 API 请求")
    parser.add_argument("--links-only", action="store_true", help="只输出 GitHub 网页搜索链接，不调用 API")
    args = parser.parse_args()

    taxonomy = load_taxonomy()
    raw_types = [part.strip() for value in args.type for part in re.split(r"[,，;；、]", value) if part.strip()]
    categories, _ = resolve_categories(raw_types, taxonomy)
    extra = [part.strip() for value in args.extra for part in value.split() if part.strip()]

    queries_log: list[tuple[str, str, str]] = []
    for key in categories:
        cfg = taxonomy["categories"][key]
        for q, mode in build_queries(key, cfg, args.mode, extra, args.min_stars, args.since, args.quick):
            queries_log.append((key, mode, q))

    if args.links_only:
        lines = ["# GitHub CTF 检索直达链接", ""]
        for key, mode, q in queries_log:
            lines.append(f"- [{key} / {mode}] {web_search_url(q)}")
        print("\n".join(lines))
        return 0

    results: dict[str, dict[str, list[dict]]] = {
        key: {"skills": [], "tools": []} for key in categories
    }
    seen: dict[str, dict] = {}
    rate_limited = False
    rate_window = RateWindow(25 if args.token else 8)
    for key, mode, q in queries_log:
        try:
            data = api_search(q, args.token, args.delay, args.per_page, rate_window)
        except RateLimitError as exc:
            print(f"[WARN] {exc}", file=sys.stderr)
            if not args.token and exc.wait_seconds and exc.wait_seconds <= 65:
                print(f"[INFO] 等待 {exc.wait_seconds} 秒后重试，或设置 GITHUB_TOKEN 提高限额", file=sys.stderr)
                time.sleep(exc.wait_seconds)
                try:
                    data = api_search(q, args.token, 0, args.per_page)
                except (RateLimitError, RuntimeError) as retry_exc:
                    print(f"[WARN] 重试失败: {retry_exc}", file=sys.stderr)
                    rate_limited = True
                    continue
            else:
                rate_limited = True
                continue
        except (urllib.error.URLError, RuntimeError) as exc:
            print(f"[WARN] 查询失败 ({key}/{mode}): {exc}", file=sys.stderr)
            continue

        for repo in data.get("items", []):
            full_name = repo["full_name"]
            score = score_repo(repo, mode, q)
            item = {
                "full_name": full_name,
                "html_url": repo["html_url"],
                "description": repo.get("description") or "",
                "stargazers_count": repo.get("stargazers_count") or 0,
                "pushed_at": repo.get("pushed_at") or "",
                "language": repo.get("language") or "",
                "topics": repo.get("topics") or [],
                "default_branch": repo.get("default_branch") or "main",
                "mode": mode,
                "category": key,
                "score": score,
            }
            existing = seen.get(full_name)
            if existing is None:
                seen[full_name] = item
                results[key][mode].append(item)
            elif item["score"] > existing["score"]:
                existing.update(item)

    for key in categories:
        for mode in ("skills", "tools"):
            results[key][mode].sort(key=lambda x: x["score"], reverse=True)
            results[key][mode] = results[key][mode][: args.limit]

    if args.format == "json":
        payload = {
            "categories": categories,
            "rate_limited": rate_limited,
            "queries": [{"category": k, "mode": m, "query": q, "url": web_search_url(q)} for k, m, q in queries_log],
            "results": results,
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        if rate_limited:
            print("[WARN] 部分查询受 API 限流或网络影响，请结合末尾网页直达链接补充。", file=sys.stderr)
        print(render_markdown(results, queries_log, categories, taxonomy))
    return 0


if __name__ == "__main__":
    sys.exit(main())
