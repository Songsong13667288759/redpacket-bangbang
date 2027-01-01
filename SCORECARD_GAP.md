# OpenSSF Scorecard 官方 4.6/10 差距与整改清单

> 版本：2.14.0 · 记录日期：2027-01-01 · 适用范围：所有者托管仓库（本地离线目录不是 git 仓库）
> 边界：本文件不伪造官方综合分；所有本地整改均 `unlocksNoGate=true`，不改变
> `productionReadinessGate=blocked`、`publicLaunchAllowed=false`、`externallyCertified=false`、`ownerEvidenceCompleted=0` 与 B01–B07。

## 1. 观测事实

| 项 | 值 | 来源 |
|---|---|---|
| 托管仓库最新 commit | `6e7f7da` | 所有者反馈 |
| 官方 Scorecard 复测综合分 | `4.6 / 10` | 所有者反馈（对 `6e7f7da`） |
| Actions 中 `Scorecard supply-chain security` 运行次数 | 4 次 | 所有者反馈 |
| 本地 `scorecard_selfcheck.json` | `10/10` 布尔机验，`computedScore=null` | 本地文件（非官方分数） |
| 本地工作流目录 | 仅 `.github/workflows/verify.yml` | 本地文件 |

## 2. 为什么「4 次 Actions 运行」没有把 4.6 抬起来

**结论：Scorecard Action 是测量器，不是修复器。**

依据 `ossf/scorecard-action` README，Action 每次运行做的是扫描仓库当时的可观测状态、产出 `results.sarif`，并可选发布到 Scorecard API / Code Scanning。在 **commit 内容、仓库设置、workflow 权限与 token 权限均未变化** 的前提下，同一 commit 重复扫描得到的是同一份评分，运行次数本身不产生任何加分。因此「4 次运行」与「仍是 4.6」是同一原因的两个表现，而非矛盾。

同一 commit 上分数可能变化的唯一情形是运行间发生了 **被评估对象或可见性变化**：仓库设置（分支保护 / Repository Rules）、workflow 文件与权限、token 是否能读到分支保护、外部徽章 / Release 资产，或 Scorecard 检查规则本身更新。

## 3. 纠正上一轮的一处误判（重要）

上一轮曾把本仓库的 `dist/*.tar.gz`（15 个）与 `npm_dist/*.tgz`（3 个）怀疑为 `Binary-Artifacts` 扣分来源。**该判断不成立，现依据 Scorecard 源码更正：**

`ossf/scorecard` 的 `checks/raw/binary_artifact.go` 中 `binaryFileTypes` 仅包含
`crx, deb, dex, dey, elf, o, a, so, macho, iso, class, jar, bundle, dylib, lib, msi, dll, drv, efi, exe, ocx, pyc, pyo, par, rpm, wasm, whl`，
**不包含 `.tar.gz` / `.tgz` / `.zip` / `.gz`**。因此这些归档不是 `Binary-Artifacts` 的判负对象。

**不得为「刷分」删除或移走 `dist/` 与 `npm_dist/`**：它们是离线发行证据链、分离签名、四文件验签器与离线 CI 镜像的组成部分，删除会破坏现有 100/100 不动点，且不会提高官方分数。

## 4. 本地已完成的可验证整改（提交后才会影响托管分数）

| 检查项 | 原状态 | 整改 | 依据 |
|---|---|---|---|
| `Pinned-Dependencies`（Medium） | `actions/checkout@v4`（可变 tag） | `actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4` | `docs/checks.md`：依赖须显式绑定到特定 hash；该 SHA 已通过 GitHub API `repos/actions/checkout/git/ref/tags/v4` 核实 |
| `CI-Tests`（Low） | job 名 `verify`（不含 CI 关键字） | job 显示名 `test-verify-offline-release` | `docs/checks.md`：CI-Tests 依据最近约 30 个提交上的 CheckRuns 名称是否含 `github-actions`、`test` 等关键字；仅统计成功运行 |

> 这两项是本地能确定性对齐 Scorecard 判定口径的改动。它们**不会自动改变** `6e7f7da` 的 4.6；必须由所有者推送新 commit 并在托管仓库积累真实 PR / CheckRuns 后，Scorecard 才会按新状态重新计分。

## 5. 托管侧真正决定 4.6 的杠杆（按收益排序）

以下均为**托管仓库真实设置 / 历史 / 外部徽章**，本地无法代做或伪造。

| 优先级 | 检查项（风险权重） | 当前约束 | 所有者动作 |
|---|---|---|---|
| 1 | `Branch-Protection`（High，分层 3/6/8/9/10） | 若用 classic Branch Protection，默认 `GITHUB_TOKEN` 可能读不到设置，Scorecard 记 0；`Scorecard Action` README 明确建议改用 Repository Rules | 在 GitHub Settings → Rules → Rulesets 启用默认分支保护（禁 force push / 删分支、要求 PR 与至少 1–2 名审查者、要求状态检查通过）；**优先 Repository Rules 而非 classic Branch Protection** |
| 2 | `Code-Review`（High） | 需要托管 PR 审查历史 | 所有变更走 PR + 至少 1 名 reviewer 批准；避免直接 push 到默认分支 |
| 3 | `SAST`（High） | Scorecard 识别 CodeQL 等，不识别本地属性测试 | 启用 CodeQL workflow（Python）；上传 SARIF 后累积运行记录 |
| 4 | `Signed-Releases`（High） | 本地 ECDSA 分离签名不在 GitHub Release 资产上 | 创建 GitHub Release 并上传源码归档与 `.sig` / SLSA provenance；使用签名 provenance |
| 5 | `CII-Best-Practices`（High） | 未申请徽章；截图中的 Gold 10 / Silver 7 / Passing 5 / In Progress 2 是**单项**评分表 | 到 bestpractices.dev 申请 Passing / Silver / Gold 徽章 |
| 6 | `Maintained`（High） | 看近 90 天 issue / commit / PR 活动 | 保持真实维护节奏与 issue 响应 |
| 7 | `CI-Tests`（Low） | 需 PR 上成功的 CI CheckRuns | 推送本次整改后，用 PR 触发 `verify.yml` 并合并，累积约 30 个提交内的成功记录 |
| 8 | `Dependency-Update-Tool`（Medium） | 本项目零第三方依赖 | 若不引入第三方依赖，该项属设计不适用；不必为刷分强行加 Dependabot |

## 6. 关于 Scorecard Action 工作流本身

若托管上的 `Scorecard supply-chain security` 已配置 `publish_results: true`，需满足 `id-token: write` 与 Scorecard API 的 workflow 限制（无顶层 `env`/`defaults`、无 workflow 级写权限、job 仅允许 `actions/checkout`、`actions/upload-artifact`、`github/codeql-action/upload-sarif`、`ossf/scorecard-action`、`step-security/harden-runner`，且运行在 Ubuntu hosted runner）。这些限制只影响**结果能否发布到徽章 / API**，不影响本地评分口径；发布失败时应在 Actions Job summary 中查看原因。

## 7. 可验证的下一步

1. 所有者推送本次 `verify.yml` 整改（新 commit，非 `6e7f7da`）。
2. 用 PR 触发并合并 `test-verify-offline-release`，确认 CheckRuns 成功。
3. 在 Repository Rules 中启用默认分支保护（不要用 classic Branch Protection）。
4. 启用 CodeQL、创建带签名资产的 GitHub Release，并申请 CII 徽章。
5. 再次运行 Scorecard 官方扫描或等待下一次公开复测；届时对比单项分数而非仅看总分。

> 以上任何一步都不解除 B01–B07，也不把 `productionReadinessGate` 从 `blocked` 改为 `ready`。
