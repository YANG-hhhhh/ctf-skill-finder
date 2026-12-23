# ctf-skill-finder

按 CTF 题型在 GitHub 上检索相关的 **Agent Skill 技能包** 与 **开源工具 / 知识库仓库**，输出结构化清单，并在用户确认与安全审查后按需安装的 WorkBuddy 技能。

A WorkBuddy skill that finds CTF-related Agent Skills and tooling on GitHub by challenge category, with safe review-and-install support.

## 功能

- 按题型检索：覆盖 Web / 应用程序安全、PWN、Reverse、Crypto、Misc、数字取证、应急响应、隐写、Mobile、IoT/工控、OSINT、区块链、硬件、通用 CTF 共 14 类
- 中英文题型别名自动映射（如「模块二应急响应」「内存取证」「RSA 攻击」）
- 区分两类结果：**Agent Skill 技能包**（含 `SKILL.md`）与 **开源工具与资源仓库**
- 按 CTF 相关性而非单纯 Star 数排序，附 GitHub 网页直达搜索链接
- 按需安装第三方技能包：安装前自动做安全审查（风险分级、文件清单、危险模式扫描），默认仅审查不写入
- 匿名 GitHub API 限流保护（节流 + 重试），支持 `GITHUB_TOKEN`

## 目录结构

```
ctf-skill-finder/
├── SKILL.md                        # 技能入口与工作流说明
├── references/
│   └── ctf_taxonomy.json           # 题型分类、别名、检索词映射（唯一权威来源）
└── scripts/
    ├── github_ctf_search.py        # GitHub 检索、去重排序、Markdown/JSON 输出
    └── install_ctf_skill.py        # 第三方技能包安全审查与确认安装
```

## 安装

方式一：把本目录复制到 WorkBuddy 用户技能目录：

```bash
git clone https://github.com/<owner>/ctf-skill-finder.git ~/.workbuddy/skills/ctf-skill-finder
```

方式二：在 WorkBuddy 中直接使用已释放的 `ctf-skill-finder.zip`，解压到 `~/.workbuddy/skills/`。

安装后刷新或重启 WorkBuddy 技能列表即可使用。

## 用法

### 1. 按题型检索

```bash
python scripts/github_ctf_search.py -t "crypto,forensics"

# 只看技能包，追加细分关键词
python scripts/github_ctf_search.py -t 应急响应 -m skills -k sysmon

# 输出 JSON / 只生成 GitHub 网页搜索链接
python scripts/github_ctf_search.py -t "web" --format json
python scripts/github_ctf_search.py -t "pwn" --links-only
```

常用参数：

| 参数 | 说明 |
| --- | --- |
| `-t, --type` | 题型，可多次或逗号分隔，支持中文 |
| `-m, --mode` | `all`（默认）/ `skills` / `tools` |
| `-k, --extra` | 附加英文关键词 |
| `--limit N` | 每题型每模式最多输出条数，默认 8 |
| `--min-stars N` | 最低 Star 数过滤 |
| `--since YYYY-MM-DD` | 只看该日期后有推送的仓库 |
| `--quick` | 每模式 1 次查询，减少 API 请求 |
| `--links-only` | 不调用 API，只输出网页搜索链接 |
| `--format json` | 输出 JSON |

### 2. 审查并安装第三方技能包

```bash
# 默认只审查，不写入任何文件
python scripts/install_ctf_skill.py --repo "owner/repo"

# 确认后安装到 ~/.workbuddy/skills/<name>/
python scripts/install_ctf_skill.py --repo "owner/repo" --confirm
```

安装前会下载仓库压缩包、定位 `SKILL.md`、解析 frontmatter 并扫描高危模式（远程代码管道执行、动态代码执行、凭据读取等）。检测到高危模式会拒绝安装；文档中的代码示例会降级为提示，不阻断。

## 依赖与环境

- Python 3.10+，仅使用标准库，无需安装第三方依赖
- 匿名访问 GitHub Search API 约 10 次/分钟，脚本内置节流；设置环境变量 `GITHUB_TOKEN` 可提高限额
- 不自动安装任何第三方技能，不执行下载仓库中的脚本

## 免责声明

本技能用于学习与授权的安全测试、CTF 竞赛及应急响应场景，不得用于未授权攻击。

## License

[MIT](LICENSE)
