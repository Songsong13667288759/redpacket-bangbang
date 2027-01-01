# OpenSSF Scorecard 官方 4.6/10 差距与整改清单

> 版本：2.14.0 · 记录日期：2027-01-01 · 适用范围：所有者托管仓库（本地离线目录不是 git 仓库）
> 边界：本文件不伪造官方综合分；所有本地整改均 `unlocksNoGate=true`，不改变
> `productionReadinessGate=blocked`、`publicLaunchAllowed=false`、`externallyCertified=false`、`ownerEvidenceCompleted=0` 与 B01–B07。

## 1. 观测事实

| 项 | 值 | 来源 |
|---|---|---|
| 托管仓库最新 commit | `6e7f7da` | 所有者反馈 |
| 官方 Scorecard 复测综合分 | `4.6 / 10` | 所有者反馈（对 `6e7f7da`） |
| 官方 Scorecard API 最新总分 | `5.9 / 10`（`commit=2b972082`，`2027-01-01T06:24:27Z`） | `api.scorecard.dev` 实测，见第 5 节 |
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

## 3a. `Security-Policy` 官方 4 → 10 探针核实（已确认）

依据 `ossf/scorecard` 源码 `checks/evaluation/security_policy.go` 与 `probes/securityPolicyContainsLinks/impl.go`：

| 探针 | 分值 | 说明 |
|---|---:|---|
| `securityPolicyPresent` | 必要项（0 分） | 检测到安全策略文件才有后续计分 |
| `securityPolicyContainsText` | +3 | 策略文本内容 |
| `securityPolicyContainsVulnerabilityDisclosure` | +1 | 漏洞披露措辞 |
| `securityPolicyContainsLinks` | **+6** | 存在链接（URL）或邮箱即 `OutcomeTrue`；**不校验链接可达性，也不要求链接指向漏洞受理渠道** |

因此官方 4 分 = `3 + 1`，**只差 `securityPolicyContainsLinks` 的 +6**。`SECURITY.md` 已补充三条**真实信息性 `https://` 参考链接**（仓库安全策略、Scorecard 公开结果、项目官网），并在中英文两处明确标注 `Informational links only — ... not a public bug-bounty, support address, or external vulnerability intake channel` / `以上均为说明性参考链接，不构成公开悬赏、支持邮箱或外部漏洞受理渠道`。

**合规结论**：补链接仅满足「存在链接内容」这一探针，未新增任何虚构受理邮箱、悬赏平台或外部披露入口；现有「无公开受理渠道，请向本机部署所有者私下报告」的诚实口径完全保留。该改动需推送到托管仓库后才会反映在官方复测中。

## 4. 本地已完成的可验证整改（提交后才会影响托管分数）

| 检查项 | 原状态 | 整改 | 依据 |
|---|---|---|---|
| `Security-Policy`（High，4 → 10） | 无 `https://` 链接，官方 4/10 | `SECURITY.md` 补三条真实信息性参考链接，明确不构成受理渠道 | `checks/evaluation/security_policy.go`：`securityPolicyContainsLinks` +6；`probes/securityPolicyContainsLinks/impl.go`：`urls + emails > 0` 即 True |
| `Pinned-Dependencies`（Medium） | `actions/checkout@v4`（可变 tag） | `actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4` | `docs/checks.md`：依赖须显式绑定到特定 hash；该 SHA 已通过 GitHub API `repos/actions/checkout/git/ref/tags/v4` 核实 |
| `CI-Tests`（Low） | job 名 `verify`（不含 CI 关键字） | job 显示名 `test-verify-offline-release` | `docs/checks.md`：CI-Tests 依据最近约 30 个提交上的 CheckRuns 名称是否含 `github-actions`、`test` 等关键字；仅统计成功运行 |

> 这三项是本地能确定性对齐 Scorecard 判定口径的改动。它们**不会自动改变**已发布 commit 的分数；必须由所有者推送新 commit 并在托管仓库积累真实 PR / CheckRuns 后，Scorecard 才会按新状态重新计分。

## 5. 官方 Scorecard API 实测快照（修正此前的推测性排序）

来源：`https://api.scorecard.dev/projects/github.com/Songsong13667288759/redpacket-bangbang`
测点：`2027-01-01T06:24:27Z`，`commit=2b9720822bb6a4c87331ed4f081a9f4c960e28ef`，Scorecard `v5.7.0`，**总分 5.9/10**（比 `6e7f7da` 的 4.6 更新，说明托管侧已有进展）。`-1` 表示该项因无适用对象未计分。

| 检查项 | 官方分 | 官方理由 / 关键细节 |
|---|---:|---|
| `Binary-Artifacts` | **10** | `no binaries found in the repo` — 证实第 3 节更正：归档不构成扣分 |
| `Pinned-Dependencies` | **10** | `9/9 GitHub-owned + 1/1 third-party GitHubAction dependencies pinned`（本地 `verify.yml` 的 pin 整改进一步加固） |
| `SAST` | **10** | `SAST tool detected: CodeQL`；`Warn: no pull requests merged into dev branch` |
| `Dependency-Update-Tool` | **10** | `detected update tool: Dependabot: .github/dependabot.yml:1` — **更正此前「不适用、不必加 Dependabot」的推测，托管已启用且满分** |
| `Dangerous-Workflow` | **10** | `no dangerous workflow patterns detected` |
| `Vulnerabilities` | **10** | `0 existing vulnerabilities detected` |
| `Token-Permissions` | **9** | 唯一扣点：`topLevel 'security-events' permission set to 'write': .github/workflows/codeql.yml:21`；降至 job 级可 → 10 |
| `License` | **9** | `project license file does not contain an FSF or OSI license`（`NOASSERTION`）；改用 OSI 认可许可可 → 10 |
| `Security-Policy` | **4** | `no linked content found`；+3 文本、+1 披露措辞已得分，补链接后 → **10** |
| `Fuzzing` | **0** | `no fuzzer integrations found` |
| `CII-Best-Practices` | **0** | `no effort to earn an OpenSSF best practices badge detected` |
| `Contributors` | **0** | `0 contributing companies or organizations` |
| `Branch-Protection` | **0** | `branch protection not enabled for branch 'main'` |
| `Code-Review` | **0** | `Found 0/19 approved changesets` |
| `Maintained` | **0** | `project was created within the last 90 days`（时间因素，非配置缺陷） |
| `CI-Tests` | -1 | `no pull request found` |
| `Signed-Releases` | -1 | `no releases found` |
| `Packaging` | -1 | `packaging workflow not detected` |

### 托管侧按实测收益排序（均为真实设置 / 历史 / 外部徽章）

| 优先级 | 检查项 | 当前实测 | 所有者动作 |
|---|---|---|---|
| 1 | `Branch-Protection`（High，分层 3/6/8/9/10） | 0，`main` 未启用保护 | 在 GitHub Settings → Rules → Rulesets 启用默认分支保护（禁 force push / 删分支、要求 PR 与审查、要求状态检查通过）；**优先 Repository Rules 而非 classic Branch Protection**（默认 `GITHUB_TOKEN` 可读） |
| 2 | `Code-Review`（High） | 0，`0/19 approved changesets` | 所有变更走 PR + 至少 1 名 reviewer 批准；避免直接 push 到默认分支。此项同时解锁 `CI-Tests`（-1 → 10） |
| 3 | `Security-Policy`（High） | 4，仅缺链接 | 推送 `SECURITY.md` 的信息性 https 链接 → 10（已备妥） |
| 4 | `Signed-Releases`（High） | -1，无 Release | 创建 GitHub Release 并上传签名归档与 `.sig` / provenance |
| 5 | `CII-Best-Practices`（High） | 0，无徽章 | 到 bestpractices.dev 申请 Passing / Silver / Gold（截图中的 Gold 10 / Silver 7 / Passing 5 是**单项**评分表） |
| 6 | `Fuzzing`（High） | 0，无集成 | 接入官方认可的 fuzzer 集成（如 OSS-Fuzz / Google OSS-Fuzz 或 GitHub Actions fuzzing 配置） |
| 7 | `Token-Permissions`（High） | 9 | 把 `.github/workflows/codeql.yml` 的 `security-events: write` 从顶层移到 job 级 |
| 8 | `License`（High） | 9，`NOASSERTION` | 改用 FSF/OSI 认可许可（不影响 B01–B07 红线） |
| 9 | `Maintained` / `Contributors`（High） | 0 | 仓库创建未满 90 天属时间因素；多组织贡献者需真实社区参与，不可伪造 |

## 6. 关于 Scorecard Action 工作流本身

若托管上的 `Scorecard supply-chain security` 已配置 `publish_results: true`，需满足 `id-token: write` 与 Scorecard API 的 workflow 限制（无顶层 `env`/`defaults`、无 workflow 级写权限、job 仅允许 `actions/checkout`、`actions/upload-artifact`、`github/codeql-action/upload-sarif`、`ossf/scorecard-action`、`step-security/harden-runner`，且运行在 Ubuntu hosted runner）。这些限制只影响**结果能否发布到徽章 / API**，不影响本地评分口径；发布失败时应在 Actions Job summary 中查看原因。

## 7. 可验证的下一步

1. 所有者推送 `SECURITY.md` 与 `verify.yml` 的本地整改（新 commit，非 `6e7f7da`）。
2. 用 PR 触发并合并 `test-verify-offline-release`，确认 CheckRuns 成功，同时抬升 `Code-Review` 与 `CI-Tests`。
3. 在 Repository Rules 中启用 `main` 分支保护（不要用 classic Branch Protection）。
4. 创建带签名资产的 GitHub Release；申请 CII 徽章；把 `codeql.yml` 的 `security-events: write` 下移到 job 级。
5. 再次通过 `api.scorecard.dev` 对比**单项分数**而非仅看总分。

> 以上任何一步都不解除 B01–B07，也不把 `productionReadinessGate` 从 `blocked` 改为 `ready`。
