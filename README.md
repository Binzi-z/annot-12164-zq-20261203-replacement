# feedback-auditor —— 虚构组件修复缺口离线审计器

一个纯 Go（仅标准库、无网络、无第三方依赖）的离线审计器。输入**清单（实例）**、**组件实例关系（引用边）**与**维护者已确认的修复列表**，回答：

> 哪些部署仍然缺少已确认修复？哪些“看似旧版本”只是上游包装声明、实际已由沿引用可达的修订实例覆盖？一处修复撤回后，哪些证书与部署受影响？

**本仓库所有组件名、版本、证书均为虚构标签。样例与夹具不含任何真实组件漏洞、载荷或扫描步骤；程序也不做任何扫描或网络访问。**

模块路径：`example.com/feedback/task-12164`（`go 1.22`，Go 1.27 工具链下验证通过）。

---

## 1. 快速开始

```powershell
# 运行全部测试（含 35 项验收断言与 10 万实例规模测试，约 4 秒）
go test ./... -count=1

# 内置小图验收：多代同名依赖 / 共享依赖 / 多层循环包装 / 缺失元数据 /
# 两产品共享包装 + 不同可选组件 / 支撑冲突组 / ID 复用批次 /
# 撤回修复的局部更新 ↔ 全量对照 / 增删循环一致性
go run . acceptance

# 直接运行任务自带样例（task/sample.json 的 revision 撤回场景）
go run . scenario -inventory task/sample.json

# 十万实例：只更新一个已修订依赖，报告实际重查实例/引用数
go run . scale -n 100000

# 对内置小图做一次完整审计（文本报告；-json 输出 JSON）
go run . audit -inventory internal/audit/testdata/acceptance.json

# 两次清单差异（解释每个缺项为何新增/解除）
go run . diff -old old.json -new new.json
```

两个入口等价：根包 `main.go`（`go run .` / `go build .`）与 `cmd/auditor/main.go`（`go run ./cmd/auditor`）都只是调用 `internal/cli`。

也可先构建二进制：`go build -o auditor.exe .`，然后 `.\auditor.exe acceptance`。

---

## 2. 命令一览

| 命令 | 作用 | 主要输出 |
|---|---|---|
| `audit -inventory <f.json> [-out r.json] [-json] [-fail-on-missing]` | 单次全量审计 | 中文文本报告或 JSON `Report` |
| `diff -old <a.json> -new <b.json> [-out d.json]` | 两份清单差异 + 原因解释 | 文本 `DiffReport` / JSON |
| `scenario -inventory task/sample.json [-out r.json]` | 执行样例 `revision` 块：撤回一处已验修复，先局部更新再当场与全量重展开对照 | 指标、撤销证书、差异解释、`ParityWithFull` |
| `acceptance [-out r.json]` | 内置完整验收脚本（35 项检查） | 逐检查 `[PASS]/[FAIL]` 与 `ALL CHECKS PASSED`，结构化 `AcceptanceResult` |
| `scale [-n 100000] [-out r.json]` | 十万实例拓扑下的单点更新实验 | 实际重查实例/引用计数、对等校验 |

所有报告 JSON 的 schema 标记为 `feedback-audit/v1`。

---

## 3. 输入格式（单一 JSON 清单）

任务样例 `task/sample.json` 与验收夹具 `internal/audit/testdata/acceptance.json` 是完整范例。顶层字段：

```jsonc
{
  "name": "可选清单名",
  "roots": ["app-a"],            // 可选；缺省时取“无 component 的非包装节点”为部署根
  "equivalences": [              // 等价版本归并映射：所有 alias 归一到 canonical
    { "component": "zeta-ui", "canonical": "2", "aliases": ["2-hotfix", "2.0.1"] }
  ],
  "instances": [                  // 清单 + 组件实例
    { "id": "app-a", "kind": "deployment" },
    { "id": "dep-r3", "component": "synthetic-lib", "revision": 3 },
    { "id": "ui-fix2hf", "component": "zeta-ui", "version": "2-hotfix" },
    { "id": "decl-core8", "kind": "declaration", "declared": true,
      "component": "zeta-core", "version": "8" },
    { "id": "wrap-shared", "kind": "wrapper", "component": "wrap-layer", "version": "1.0" }
  ],
  "edges": [                     // 组件实例关系（引用边）
    { "from": "app-a", "to": "dep-r3", "name": "synthetic-lib", "group": "bg-a-synth" },
    { "from": "wrap-shared", "to": "decl-core8", "kind": "declare", "name": "zeta-core" },
    { "from": "app-b", "to": "dep-r4", "optional": true, "enabledBy": "app-b", "group": "bg-b-synth" }
  ],
  "verifiedRepairs": [           // 维护者已确认的修复版本表
    { "component": "synthetic-lib", "revision": 4, "source": "dep-r4" },
    { "component": "zeta-ui", "version": "2", "source": "ui-fix2hf" }
  ],
  "bindingGroups": [             // 可选：声明互斥/独占绑定组（支撑冲突分析）
    { "id": "bg-alpha-widget", "exclusive": true, "conflictsWith": ["bg-beta-widget"] }
  ],
  "revision": { "action": "withdraw_verified_repair", "source": "dep-r4",
                "withOptionalBindings": ["app-a", "app-b"] }
}
```

要点：

- **版本两种写法**：数字 `revision`（任务样例风格）或字符串 `version`；都先经 `equivalences` 归一化。
- **短依赖形式**：实例可直接写 `"dependencies": ["dep-r3", ...]`（样例即用此形式），加载时物化为默认 `bind` 边。
- **边类型**：`bind`（默认，具体绑定/引用）、`ref`、`declare`（上游包装声明）、`optional`；`optional:true` 的边仅在 `enabledBy` 等于当前展开根时生效。
- **节点角色**：`kind` 可为 `deployment/product/wrapper/optional-pack/component/declaration`；`declared:true` 表示该节点只是上游包装的声明陈述，**永远不能作为“实际已修订实例”支撑证书**。
- **ID 跨批次复用**：同一 `id` 在新批次携带不同版本/边/`batch` 时，内容指纹变化，增量引擎据此失效旧状态（见阶段 D 测试）。
- 悬空引用、重复 ID、缺修复版本等只产生 `warnings`，不会使审计崩溃。

---

## 4. 审计语义

### 4.1 全量展开

对每个部署根做 BFS（环安全：每节点最多入队一次，路径用父指针还原为最短、按边序确定的规范路径），统计到达实例数与引用检查数。可选边按根过滤；反向失效传播则不过滤（保守）。

### 4.2 三类结论

1. **缺修复项 `missing`**
   - `concrete-binding`：展开中到达的具体组件实例，版本可证明且归一化键不在当前生效修复表中（同一服务可同时绑定同名组件的不同代，如 `dep-r3@3` 与 `dep-r4@4`，分别判定；绑定了新一代修复版**不会**自动豁免旧代实例）。
   - `wrapper-declaration`：仅作为上游包装**声明**出现的组件版本，且沿该声明所在包装的具体依赖引用找不到任何可达的实际修订实例。
2. **版本无法证明 `unprovable`**：具体组件实例缺少可用版本/修订元数据（如夹具中的 `mystery-dep`（`omega-net` 无版本））。单独成表，**不签发证书**。
3. **覆盖证书 `certificates`**：对每条包装声明主张，从声明边的源包装出发，沿所有非 `declare` 引用做 BFS，找同组件的、**具体的、版本命中生效修复表（含等价归并）**的实例作为候选支撑；证书记录完整引用路径、绑定组、所依赖的修复键与确定性签名（SHA-256，仅覆盖证书自身语义内容）。

### 4.3 最小独立支撑集合与支撑冲突

- 每张证书给出 `supports`：在全部候选中按“最小基数 → 路径跳数 → 实例 ID”选出的**最小独立支撑实例集合**（单条主张一个不可替代锚点；选择器是通用最小集合覆盖形状）。
- `supportPlan.globalMinimalIndependentSets` 给出**范围级**最小集合，例如共享包装层 `wrap-shared` 同时声明 `zeta-core@8` 与 `zeta-ui@1`，跨 app-a/app-b 的证书并集为 `{core-fix9, ui-fix2hf}`——不同组件的锚点不可互相替代。
- 当多张证书会共用同一个修订支撑实例、而其支撑路径经过被声明为互斥/独占的绑定组时，输出：
  - `supportConflicts` 与 `nonShareableBindingGroups`：**不能共用的绑定组对**（夹具中 `bg-alpha-widget` ↔ `bg-beta-widget` 共用 `widget-fix3`）；
  - 冲突消解：为有备选锚点的证书改选独立实例（`app-b` 的证书改选 `widget-fix3b`），得到冲突簇最小独立集合 `{widget-fix3, widget-fix3b}`；无备选时标记 `resolved:false`。

### 4.4 证书撤销的作用域

修复撤回/支撑实例失效时，**只有依赖该支撑的证书被撤销**，对应声明重新成为缺项；其他证书签名不变、不重签。撤回某组件最后一条修复后，该组件的原修订锚点自身也会被如实判为新的具体缺项（修复表是“已确认修复”的当前参照，撤回即不再受保护）。

---

## 5. 两次清单差异与原因解释

`diff` 对两份清单分别做全量审计，以稳定键（`missing|<deployment>|<node>`、`cert|<deployment>|<claimNode>` 等）对齐，并比对实例/边/修复表/等价映射的结构变化，为每个新增或解除的缺项给出中文解释与原因码：

- 新增：`new-binding`（新绑定/新实例/新引用）、`new-wrapper-declaration`、`version-regressed`（复用旧 ID 的批次改回旧版本）、`repair-withdrawn`（修复表撤回）、`certificate-revoked`（证书支撑失效）、`optional-binding-enabled`、`version-metadata-missing`。
- 解除：`binding-removed`/`instance-removed`、`version-became-fixed`（复用 ID 的批次更新到修复版）、`repair-added`、`certificate-issued`（沿引用找到修订锚点）、`optional-binding-disabled`、`version-metadata-provided`。
- 证书生命周期：`issued` / `revoked` / `resigned`（签名变化）。

验收脚本的阶段 B 用 `v1 → v2 → v3` 两次差异演示：v2 新增 `app-d/new-dep@1`（`new-binding`）并把复用标识 `dep-r3` 批次改为 rev4（`version-became-fixed` 解除）；v3 新增 `new-lib@1` 修复（`repair-added` 解除 app-d 缺项）。

---

## 6. 增量引擎：局部更新、计数与一致性

`internal/audit.Engine` 持有当前快照、按根缓存的 `RootResult` 与证书签名表：

1. 变更（撤回修复、增删改实例/边/修复、批次复用 ID）作用于快照；修复撤回的种子 = 所有归一化版本命中被撤键的具体实例 + 修复的 `source` 证据实例。
2. 用**反向邻接锥** `ReverseCone(seeds)` 求祖先闭包（环安全、保守忽略可选过滤），计数 `dirtyConeInstances` 与 `coneReferenceInspections`。
3. 仅重评落在锥内的部署根（`EvaluateRoot` 与全量审计共用同一函数；未受影响根的缓存与证书对象原样保留）。
4. 重组报告并做证书生命周期差分：`issued / revoked / reSigned（签名变化）/ unchanged`。
5. **当场**对新快照跑一次 `FullAudit`，用 `SameState`（规范化 JSON 比较 `Missing/Unprovable/Certificates/SupportPlan/Warnings`）校验增量结果与整张清单重新展开完全一致（`UpdateResult.ParityWithFull`）。

计数口径（`UpdateMetrics`）：

- `dirtyConeInstances` / `coneReferenceInspections`：反向传播实际访问的去重实例与检查的入边记录；
- `forwardInstanceVisits` / `forwardReferenceExaminations`：受影响根前向重展开的访问量；
- `requeriedInstances`：反向锥与前向展开的**去重并集**；`requeriedReferenceInspections` 为两个方向检查次数之和；`requeriedReferencesDistinct` 为触及的去重边数；
- `visitedInstanceIds`：实际重查的实例 ID 清单。

增删循环的一致性保证由验收阶段 E 与测试锁定：每轮新增一个独立临时部署时，受影响根只有 `tmp-app`、访问实例全部为 `tmp-*`、9 张既有证书签名不变且无重签；删除后状态哈希回到基线，连续 4 轮增删哈希一致、临时证书签名逐轮稳定。

---

## 7. 验收与实测结果

运行 `go run . acceptance`（或 `go test ./...` 中的 `TestAcceptanceRunnerAllChecksPass`）：**35 项检查全部 PASS，退出码 0**。内置小图（`internal/audit/testdata/acceptance.json`，25 实例 / 27 引用 / 3 部署根）完整覆盖：

| 要求 | 实测 |
|---|---|
| 多代同名依赖 | `app-a` 同时绑 `synthetic-lib@3`（缺项 `missing\|app-a\|dep-r3`）与 `@4`（已修）；@4 不误报 |
| 共享依赖 | `dep-r4` 被 app-a（必选）与 app-b（可选）共用；`wrap-shared` 被两产品共用 |
| 环 | `cyc-w1→cyc-w2→cyc-w3→cyc-w1` 三层循环包装被环安全展开；证书路径 `cyc-w3→cyc-w1→cyc-w2→cyc-fix2` 到达修订实例 |
| 缺失元数据 | `mystery-dep`（`omega-net` 无版本）单列 `unprovable`；悬空边 `app-b→ghost-node` 仅告警 |
| 等价归并 | `zeta-ui` 的 `2-hotfix/2.0.1 ≡ 2`，`ui-fix2hf` 被认定已修订并支撑声明 `decl-ui1@1` |
| 两产品共享包装 + 不同可选组件 | Alpha 启用 `opt-alpha-pack`（组 `bg-alpha-widget`），Beta 启用 `opt-beta-pack`（组 `bg-beta-widget`/`bg-beta-alt`） |
| 最小独立支撑集合 | `wrapper:wrap-shared = {core-fix9, ui-fix2hf}`；冲突簇消解后 `{widget-fix3, widget-fix3b}` |
| 不能共用的绑定组 | 输出 `bg-alpha-widget <-> bg-beta-widget`（共用 `widget-fix3`，独占互斥） |
| 证书沿引用到实际修订实例 | 基线 9 张有效证书（app-a 4 / app-b 4 / app-c 1），均含完整路径 |
| 多层循环包装 + 旧 ID 复用批次 | 阶段 D：`reuse-id` 批次 b1=rev1（缺）→ b2 同 ID 改 rev2（解除）→ b3 回退 rev1（同键重现），每次对等 |
| 撤回一处已验修复 + 局部↔全量对照 | 撤回 `zeta-core@9`（证据 `core-fix9`）：反向锥 **4 实例 / 3 反向引用**（`core-fix9→wrap-shared→app-a,app-b`），仅重评 app-a/app-b；**撤销且仅撤销** 2 张 core 证书；6 张被重评的非 core 证书签名不变；app-c 链路 4 实例完全未访问；`ParityWithFull=true`；撤回后缺项 5 个（2 个 decl-core8、2 个 core-fix9 锚点自身、1 个 dep-r3） |
| 增删反复一致 | 4 轮新增/删除临时部署：每轮删除后状态哈希均等于基线 `c5e24b3e…`，既有 9 证书集合与签名完全一致 |

任务样例 `task/sample.json`（`go run . scenario -inventory task/sample.json`）：基线 3 实例 / 2 引用，缺项 `app-a/dep-r3`；按 `revision` 块撤回 `dep-r4` 所代表的 `synthetic-lib@4` 修复：锥 **2 实例 / 1 反向引用**，重查去重实例 3、引用检查 3；`ParityWithFull=true`；差异新增 `missing|app-a|dep-r4`，原因码 `repair-withdrawn` 并给出中文解释；`withOptionalBindings=[app-a,app-b]` 中 app-a 在清单内、app-b 不存在（如实报告）。

十万实例实验（`go run . scale -n 100000`，`TestScale100kLocalizedUpdate` 锁定）：

- 拓扑精确为 **100,000 实例 / 66,667 引用 / 33,333 部署根**：1 条目标链 `sc-app-target→sc-wrap-target→sc-fix-target(sc-lib@7 已修)` + 33,332 个独立三节点块 + 1 个余量叶子；
- 初始全量审计约 0.7–0.8 秒，整个 scale 命令约 4 秒（含两次带全量对等校验的增量更新）；
- **只更新一个已修订依赖**（`sc-fix-target` 同 ID 重新发布批次）：实际重查 **3 个实例**（`sc-fix-target, sc-wrap-target, sc-app-target`）、**2 条反向引用**（前向重展开 2 条，合计引用检查 4 次、去重引用 2 条），受影响根仅 `[sc-app-target]`；重查实例占比 **0.003%**；
- 追加撤回 `sc-lib@7`：同一锥，目标部署正确新增 `missing|sc-app-target|sc-fix-target`，两次更新 `ParityWithFull` 均为 `true`，`InvariantOK=true`。

---

## 8. 代码结构

```
go.mod                          module example.com/feedback/task-12164
main.go                         根入口（go run .）
cmd/auditor/main.go             子命令入口（go run ./cmd/auditor）
internal/cli/cli.go             命令行分发与 flag/JSON 输出（可测试）
internal/cli/cli_test.go       CLI 端到端测试（audit/diff/scenario/acceptance/scale）
internal/audit/
  model.go        输入类型、加载、等价归一化、快照、线性指纹
  hash.go         确定性哈希/规范化 JSON
  graph.go        邻接索引、环安全 BFS 展开、反向锥、修订支撑路径搜索
  report.go       Report/Finding/Certificate/SupportPlan/Diff 等 JSON 类型与对等比较
  audit.go        全量审计、根评估、声明→证书、最小支撑选择、签名
  plan.go         全局最小独立支撑集合、冲突检测与绑定组消解
  diff.go         两快照差异与新增/解除原因解释
  incremental.go  Engine：缓存、反向锥传播、证书生命周期、计数、变更辅助
  scenario.go     RunAcceptance：35 项验收脚本（小图核对/两次 diff/撤回/ID 复用/增删循环）
  sample.go       RunSampleScenario：task/sample.json 的 revision 场景
  scale.go        BuildScaleSnapshot / RunScale：10 万实例实验
  render.go       中文文本报告/差异/指标渲染
  fixture.go      go:embed 内置验收夹具
  testdata/acceptance.json      小图验收夹具（也可直接喂给 audit/diff）
  *_test.go       单元/场景/规模测试
task/sample.json                任务提供的最小样例 + revision 描述块
```

## 9. 验证方式

```powershell
go vet ./...
gofmt -l internal cmd main.go     # 无输出即格式干净
go test ./... -count=1              # 全部通过（audit 包约 4s，含 10 万规模）
go build ./...
```

设计上的确定性与离线保证：结果不依赖当前时间、随机数或网络；所有遍历按切片/ID 排序确定 tie-break；证书签名与报告状态可重复；除标准库外无任何依赖，可在断网环境构建。
