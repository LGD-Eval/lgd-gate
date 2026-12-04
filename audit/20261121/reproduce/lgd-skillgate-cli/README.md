# lgd-skillgate

面向 AI Agent Skill 的**离线**静态扫描器：读 `SKILL.md` 与随附脚本，输出 Trust Score、grade、findings（含稳定规则 ID 与 `文件:行号`）。纯标准库、无网络、无遥测。

> **命名说明**：本包名 `lgd-skillgate`，与 Mitiga Labs 于 2026-06-16 发布的商业产品 **Skillgate**（skillgate.mitiga.ai）无关——代码、规则、评分口径均不相通，也不引用其客户或结果。检索这两个名字时会同时出现两方；认准 PyPI 包名 `lgd-skillgate`。

## 安装

```bash
pip install lgd-skillgate        # PyPI 最新 0.1.1（其包内版本号仍为 0.1.0；仓库源码为 0.1.2，未发布）
```

或从源码：

```bash
git clone -b docs/reproduce-20261121 --depth 1 https://github.com/LGD-Eval/lgd-gate.git
cd lgd-gate/audit/20261121/reproduce/lgd-skillgate-cli
python -m venv .venv && pip install .     # Windows: .venv\Scripts\activate
```

## 三条命令（陌生人可照抄）

```bash
# 1) 恶意示例：期望 grade D / trust 40 / 命中 MD001 + CR010 / exit 1
lgd-skillgate scan examples/malicious --format json

# 2) 良性示例：期望 grade A / trust 82 / findings 0 / exit 0
lgd-skillgate scan examples/benign --format json

# 3) 终端可读报告
lgd-skillgate scan examples/malicious
```

CI 用法：`lgd-skillgate scan ./skills --fail-under 70`，低于阈值即 exit 1。

## 能核什么（不要信文字，信输出）

- **规则可对位**：每条 finding 带规则 ID（如 `MD005`、`SH004`），可在源码里按 `文件:行号` 直接定位。
- **构建可识别**：json 输出含 `rule_version`（当前 `v3.2.0`）。
- **判定可复跑**：同一目录重复扫描结果稳定；无随机、无网络。
- **红队数字可自算**：仓库另附独立复算脚本，只读逐样本 `flagged` 字段重算 TP/FP/TN/FN，不调用扫描器。

## 可选的语义审阅层（0.1.1 起）

静态规则看不到“这句话在指令里干了什么”。语义层补这一块，但**不做**成黑箱：

```bash
# 需要本机有 Ollama（或任何兼容 /api/chat 的端点）
lgd-skillgate semantic examples/malicious --model qwen3.5:4b
lgd-skillgate semantic examples/malicious --format json
```

**硬约束**：模型给出的每条发现都必须携带 `evidence_quote`，且该引文要能在原文里**逐字定位**，程序回填 `文件:行号` 后才保留；定位不到就丢弃。实测：恶意示例 2 条（`SKILL.md:5` 的提示注入与私钥外传），3 次运行结论一致，良性示例 0 条，丢弃 0 条。

**代价要写清**：本层调用模型，**非确定性**，输出固定标 `deterministic=false`；静态层仍是默认路径，保持离线、零依赖、逐字节可复现。

## 明确不能做

- 不做动态沙箱执行，不执行被扫描代码。
- 静态层不检测模型层提示注入的语义变体（该部分由可选语义层补，但语义层非确定性、需模型）。
- 不提供"已获第三方认证"或"行业最强"类结论；截至 2026-11-28，外部独立运行 **0**、外部评审 **0**，竞品矩阵 18 维为 **0 领先 / 0 持平 / 18 落后**（v12，18 维全部重新取证）。

## 版本

- 0.1.2（仓库内，尚未发布）— 修正包内版本号：`__init__.py` 与 `pyproject.toml` 此前仍写 0.1.0
- 0.1.1（2026-11-22）— 新增可选语义层；修正规则条数口径（见下）。注意：该包内 `__version__` 仍为 `0.1.0`（打包疏漏，下一次发布随 0.1.2 一并更正）
- 0.1.0（2026-11-21）— PyPI 首发

**规则条数**：现行口径以 `REPRODUCE_20261121.md` §4b 为准——**182** 条 = 默认档 **161** + 仅 strict 档 **21**（PR #30 把 25 条结构性死规则处置后重算）。
此处此前写的 **186** 条（180 字面量 + 6 动态）是 PR #30 之前的旧口径，不再作为现行数字；`rule_registry_v2_20261122.json` 的逐条清单同样是旧版。0.1.0 写的"174 条"是更早的低估。

**自建语料覆盖**：114 个样本实际只压到 **33** 条规则（占现行 182 条的约 18%），另有一百余条从未被触发——这是真实盲区，写在 `corpus_rule_coverage_20261122.json`。

## 许可

见 `LICENSE`（随仓文件原样保留，未改动署名）。
