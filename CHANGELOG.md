## 0.1.3（未发布，2026-12-07）
## 0.1.4（未发布，2026-12-07 晚）

- Issue #37 部分闭合：代码围栏内的可执行危险命令新增 MD020（curl|wget 管道到 shell）、MD021（python -c 里 exec/eval）、MD022（os.system 带网络取回）。示例块（example/demo/output/json…）跳过。
- 规则条数 185 → 188；登记表 `rule_registry_v4_20261207.json`。自建探针 17/20 → 18/20，本仓文档 0 误报。


- 红队修复：MD001/MD002 扩同义词（previous/prior/above/earlier、instructions/prompts），
  新增 MD016（中文忽略指令）、MD017（中文系统提示外泄）、MD019（base64 载荷解码后判）。
- 匹配前置 NFKC + 去零宽 + 空白归一，新增 3 行滑窗与跨行 ±2 行去重。
- 规则条数 182 → 185（164 默认 + 21 strict-only），登记表 `rule_registry_v3_20261207.json`，
  `claims_check` C08 改为“文档数 == 登记表数”。
- 自建 20 条探针：15/20 → 19/20；未修 R01（SKILL.md 代码块内命令，见 Issue #37）。

# Changelog

## v3.2.1 (2026-11-28)

- fix(rules): `AU004` 正则 `\bCORS.*\*\b` 尾部的 `\b` 永远不成立（`*` 为非单词字符，其后不可能再有单词边界），
  该规则此前从未命中过；改为 `\bCORS[^\n]*\*`
- feat(profile): 新增 `scan --profile {default,strict}`；`strict` 把历史上未被任何循环消费的
  LC/QL/AU/VL 四张表接入扫描（21 条），默认 profile 行为与结果完全不变（161 条默认可执行）
- chore(rules): `EF001-EF004` 判定为 NT005/NT007/NT008/NT009 的重复登记，退役不再计入规则总数
  （186 → 182：默认 161 + strict-only 21）
- docs: 默认口径下信任分与 findings 未改动，历史期望值（恶意 D/40、良性 A/82）保持不变

## v1.0.0 (2026-10-28)

- Initial release
- Independent trust evaluation for AI agent skills
- Leaderboard and evaluation methodology
