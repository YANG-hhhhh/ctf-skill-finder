---
name: ctf-skill-finder
description: 根据 CTF 题目类型（Web、PWN、Reverse、Crypto、Misc、数字取证、应急响应、隐写、移动端等）在 GitHub 上检索相关的 Agent Skill 技能包（含 SKILL.md）与开源工具/知识库仓库，输出结构化清单，并在用户确认与安全审查后按需安装技能包。This skill should be used when a user asks to find GitHub CTF skills, tools, or resources for a challenge category, e.g. "帮我找 Crypto 方向的 CTF 技能"、"应急响应有哪些 GitHub 工具/技能"、"查找数字取证 Agent Skill"、或提及赛项模块对应的题型检索需求。
agent_created: true
---

# CTF 题型 GitHub 技能检索

## 用途

按 CTF 题型定位 GitHub 上的两类资源，并支持安全按需安装：

1. **Agent Skill 技能包**：仓库内含 `SKILL.md`（Claude / Agent Skills 格式），可直接装进 WorkBuddy 扩展能力。
2. **开源工具与知识库**：解题脚本、利用框架、Cheatsheet、靶场与 Writeup 资源仓。

默认只输出结构化清单，不改动本地文件；安装需用户明确指定仓库并经过安全审查。

## 工作流

### 第 1 步：识别题型并归一化

从用户描述中抽取所有题型，包括中文别名、英文缩写与赛项说法（如「模块二应急响应」「内存取证」「RSA 攻击」）。读取 `references/ctf_taxonomy.json` 获取标准分类键、别名与英文检索词；该文件是分类映射的唯一权威来源。

- 支持一次多题型，如「Crypto 和取证」→ `crypto`、`forensics`。
- 未命中任何标准分类时，使用 `general` 分类并把用户原文作为 `--extra` 关键词。
- 若用户提供具体赛题文本或报错特征，先提炼出题型与细分技术关键词（如 `RSA`、`Volatility`、`SSRF`），再进入检索。

### 第 2 步：执行 GitHub 检索

运行检索脚本（纯标准库，无需安装依赖）：

```bash
python "<skill-dir>/scripts/github_ctf_search.py" -t "crypto,forensics"
```

常用参数：

| 参数 | 用途 |
| --- | --- |
| `-t, --type` | 题型，可多次或逗号分隔，支持中文，如 `-t 应急响应 -t 密码学` |
| `-m, --mode` | `all`（默认）/`skills`（仅技能包）/`tools`（仅工具资源） |
| `-k, --extra` | 附加英文关键词，如 `-k rsa -k lattice` |
| `--limit N` | 每题型每模式最多输出条数，默认 8 |
| `--min-stars N` | 最低 Star 数过滤 |
| `--since YYYY-MM-DD` | 只看该日期后有推送的仓库 |
| `--quick` | 每模式 1 次查询，减少 API 请求 |
| `--links-only` | 不调用 API，只输出 GitHub 网页搜索直达链接 |
| `--format json` | 输出 JSON，便于后续筛选或生成报告 |

匿名 GitHub Search API 限流约 10 次/分钟，脚本内置节流与 403 重试提示；设置环境变量 `GITHUB_TOKEN` 可提高限额。若网络受限或 API 持续限流，改用 `--links-only` 生成搜索链接，再用 `WebFetch` 打开 GitHub 搜索页或 `WebSearch` 以 `site:github.com` 补充检索。

### 第 3 步：整理并呈现清单

- 按题型分组，明确区分 **Agent Skill 技能包** 与 **开源工具与资源仓库**。
- 优先推荐与题型强相关、近期仍在维护且描述清晰的仓库；不要只按 Star 数堆砌，剔除明显无关的高星通用技能集合。
- 每条给出：仓库名与链接、Stars、最近更新、一句话适用性说明、一键 `git clone` 命令。
- 附上 GitHub 网页直达搜索链接，便于进一步筛选特定细分方向。
- 若结果偏少或相关性不足，去掉 `--quick` 以启用补充查询、用 `--extra` 追加英文技术词，或降低 `--min-stars` 过滤。
- 若用户关注某个具体题型（如密码学、Misc、应急响应），可结合 `typical_tools` 字段提示该方向最常用的基线工具，帮助判断仓库价值。

### 第 4 步：按需安装 Agent Skill（须用户确认）

仅当用户明确选定某个仓库并要求安装时执行；工具仓不走本流程，直接给 `git clone` 命令并提示阅读 README 与许可证。

1. 先做只审查不写入的安全检查：

```bash
python "<skill-dir>/scripts/install_ctf_skill.py" --repo "owner/repo"
```

   脚本会自动下载仓库压缩包、定位 `SKILL.md`、解析 frontmatter、扫描远程代码管道执行、动态代码执行、凭据读取、递归下载与破坏性命令等风险模式，并输出文件清单与风险等级。

2. 向用户展示审查报告（技能名、文件数、风险等级、命中规则）。检测到 **HIGH** 风险时直接阻断安装，不得绕过；存在 MEDIUM 风险时须明确告知并获得确认。
3. 用户确认后再执行安装：

```bash
python "<skill-dir>/scripts/install_ctf_skill.py" --repo "owner/repo" --confirm
```

   默认安装到 `~/.workbuddy/skills/<skill-name>/`；可用 `--target`、`--name` 调整。多技能合集仓库会自动定位第一个 `SKILL.md`，需用 `--subpath` 指定具体题型子目录（如 `crypto/`）。目标已存在时默认拒绝覆盖，`--force` 会先备份旧目录再替换。
4. 安装完成后提示刷新或重启 WorkBuddy 以加载新技能，并在首次使用时按技能说明核验运行环境。

## 安全约束

- 不自动安装任何第三方技能，不自动执行下载仓库中的脚本或命令。
- 安装前必须先完成安全审查并得到用户明确确认；高危模式命中时拒绝安装。
- 解压第三方压缩包时拒绝路径穿越与符号链接，单文件超过 5MB 或压缩包超过 40MB 时跳过。
- 检索结果仅供学习与授权范围内的安全测试使用，不协助未授权攻击。

## 资源

- `references/ctf_taxonomy.json`：题型标准分类、中英文别名、检索词与典型基线工具。
- `scripts/github_ctf_search.py`：GitHub 仓库检索、去重排序、Markdown/JSON 输出。
- `scripts/install_ctf_skill.py`：第三方 Agent Skill 安全审查与确认安装。
