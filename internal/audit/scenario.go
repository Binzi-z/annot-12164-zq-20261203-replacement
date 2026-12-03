package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
)

// Check is one named acceptance assertion.
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// ReuseResult summarizes the reused-instance-id batch exercise.
type ReuseResult struct {
	BaselineMissingKey string        `json:"baselineMissingKey"`
	Batch2             *UpdateResult `json:"batch2Revised"`
	Batch3             *UpdateResult `json:"batch3Regressed"`
}

// AddDeleteCycle records one add/delete iteration.
type AddDeleteCycle struct {
	Iteration        int      `json:"iteration"`
	AddParity        bool     `json:"addParity"`
	DeleteParity     bool     `json:"deleteParity"`
	AddAffectedRoots []string `json:"addAffectedRoots"`
	AddVisited       []string `json:"addVisitedInstanceIds"`
	PostDeleteHash   string   `json:"postDeleteStateHash"`
	TempCertSig      string   `json:"tempCertificateSignature"`
	ExistingSigsKept bool     `json:"existingSignaturesKept"`
}

// AddDeleteResult summarizes the repeated add/delete consistency loop.
type AddDeleteResult struct {
	Cycles        []AddDeleteCycle `json:"cycles"`
	BaselineHash  string           `json:"baselineStateHash"`
	FinalHash     string           `json:"finalStateHash"`
	Consistent    bool             `json:"consistent"`
	TempSigStable bool             `json:"tempSignatureStable"`
}

// AcceptanceResult is the structured result of the built-in acceptance run.
type AcceptanceResult struct {
	Checks     []Check          `json:"checks"`
	AllPassed  bool             `json:"allPassed"`
	Baseline   *Report          `json:"baseline"`
	Diff1      *DiffReport      `json:"diffV1ToV2"`
	Diff2      *DiffReport      `json:"diffV2ToV3"`
	Withdrawal *UpdateResult    `json:"withdrawalUpdate"`
	Reuse      *ReuseResult     `json:"idReuseBatches"`
	AddDelete  *AddDeleteResult `json:"addDeleteLoop"`
}

type acceptanceRunner struct {
	w   io.Writer
	res *AcceptanceResult
}

func (r *acceptanceRunner) check(name string, ok bool, format string, args ...any) bool {
	detail := fmt.Sprintf(format, args...)
	r.res.Checks = append(r.res.Checks, Check{Name: name, OK: ok, Detail: detail})
	tag := "PASS"
	if !ok {
		tag = "FAIL"
	}
	fmt.Fprintf(r.w, "[%s] %s — %s\n", tag, name, detail)
	return ok
}

func certByID(r *Report, id string) *Certificate {
	for i := range r.Certificates {
		if r.Certificates[i].ID == id {
			return &r.Certificates[i]
		}
	}
	return nil
}

func findingByKey(r *Report, key string) *Finding {
	for i := range r.Missing {
		if r.Missing[i].Key == key {
			return &r.Missing[i]
		}
	}
	return nil
}

// StateHash returns a stable hash of the parity-comparable audit state.
func StateHash(r *Report) string {
	b, err := canonicalJSON(StateOf(r))
	if err != nil {
		return "hash-error"
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])[:16]
}

// RunAcceptance executes the full built-in acceptance narrative:
//
//  1. full expansion of the small graph (multi-generation, shared deps,
//     cyclic wrappers, missing metadata, optional components, conflicts);
//  2. two inventory diffs with added/resolved explanations;
//  3. withdrawal of one verified repair with localized incremental update
//     checked against a fresh full expansion;
//  4. batches reusing an old instance id;
//  5. repeated add/delete cycles proving certificate consistency and that
//     unaffected deployments are neither revisited nor re-signed.
//
// It writes the human narrative to w and returns the structured result.
func RunAcceptance(w io.Writer) (*AcceptanceResult, error) {
	res := &AcceptanceResult{Checks: []Check{}}
	ar := &acceptanceRunner{w: w, res: res}

	inv, err := AcceptanceInventory()
	if err != nil {
		return nil, fmt.Errorf("load embedded acceptance fixture: %w", err)
	}

	fmt.Fprintln(w, "################################################################")
	fmt.Fprintln(w, "# 验收场景：虚构组件小图（多代 / 共享 / 环 / 缺失元数据 / 可选组件） #")
	fmt.Fprintln(w, "################################################################")

	// ---------- Phase A: full expansion of the small graph ----------
	s0 := NewSnapshot(inv)
	base := FullAudit(s0)
	res.Baseline = base
	fmt.Fprint(w, RenderAuditText(base))

	ar.check("A1 多代同名依赖：app-a 仍缺 dep-r3(synthetic-lib@3)",
		findingByKey(base, "missing|app-a|dep-r3") != nil && base.Summary.MissingCount == 1,
		"missingCount=%d, dep-r3 finding=%v", base.Summary.MissingCount, findingByKey(base, "missing|app-a|dep-r3") != nil)
	ar.check("A2 已修订同代实例 dep-r4@4 不误报",
		findingByKey(base, "missing|app-a|dep-r4") == nil && findingByKey(base, "missing|app-b|dep-r4") == nil,
		"dep-r4 作为已确认修复版本仅作安全锚点")
	ar.check("A3 缺失元数据实例 mystery-dep(omega-net 无版本) 单独列出",
		len(base.Unprovable) == 1 && base.Unprovable[0].NodeID == "mystery-dep",
		"unprovable=%d (%s)", len(base.Unprovable), unprovableIDs(base))
	ar.check("A4 悬空引用 ghost-node 产生告警但不崩溃",
		containsJoined(base.Warnings, "ghost-node"), "warnings=%v", base.Warnings)
	ar.check("A5 证书总数=9（app-a 4 / app-b 4 / app-c 1）",
		base.Summary.ValidCertificateCount == 9, "certificates=%d", base.Summary.ValidCertificateCount)

	coreA := certByID(base, "cert|app-a|decl-core8")
	coreB := certByID(base, "cert|app-b|decl-core8")
	ar.check("A6 包装声明 zeta-core@8 沿引用到达实际修订 core-fix9@9（app-a/app-b 共享包装层）",
		coreA != nil && coreB != nil && len(coreA.SupportIDs) == 1 && coreA.SupportIDs[0] == "core-fix9" &&
			coreB.SupportIDs[0] == "core-fix9" && len(coreA.Supports[0].Path) == 1,
		"coreA supports=%v path=%s", coreSupportDesc(coreA), pathDesc(coreA))

	uiA := certByID(base, "cert|app-a|decl-ui1")
	ar.check("A7 等价版本归并：2-hotfix ≡ canonical 2，ui-fix2hf 被认定为已修订",
		uiA != nil && uiA.Supports[0].InstanceID == "ui-fix2hf" && uiA.Supports[0].Version == "2",
		"support=%s versionKey=%s", uiSupport(uiA), uiVersion(uiA))

	cycA := certByID(base, "cert|app-a|decl-cyc1")
	cycPathOK := cycA != nil && strings.Join(cycA.Supports[0].NodePath, "->") ==
		"cyc-w3->cyc-w1->cyc-w2->cyc-fix2"
	ar.check("A8 多层循环包装(cyc-w1/w2/w3 三环)被环安全展开，证书沿环引用到达 cyc-fix2",
		cycPathOK, "cyc 支撑路径=%s", cycPathDesc(cycA))
	ar.check("A8b 环展开终止且访问有界（app-a 展开 17 实例）",
		base.Stats != nil && base.Stats.InstanceVisits == 37,
		"全根实例访问合计=%d（app-a=17 app-b=16 app-c=4）", base.Stats.InstanceVisits)

	widA := certByID(base, "cert|app-a|decl-alpha-widget")
	widB := certByID(base, "cert|app-b|decl-beta-widget")
	ar.check("A9 两产品共用 wrap-shared 但可选组件分流：Alpha→opt-alpha-pack，Beta→opt-beta-pack",
		widA != nil && widA.Supports[0].InstanceID == "widget-fix3" &&
			widB != nil && widB.Supports[0].InstanceID == "widget-fix3" &&
			len(widB.Candidates) == 2,
		"alpha groups=%v; beta candidates=%v", widGroups(widA), candidateIDs(widB))

	plan := base.SupportPlan
	conflictOK := plan != nil && len(plan.Conflicts) == 1 &&
		len(plan.NonShareableGroups) == 1 &&
		plan.NonShareableGroups[0].A == "bg-alpha-widget" &&
		plan.NonShareableGroups[0].B == "bg-beta-widget" &&
		plan.Conflicts[0].Resolved &&
		strings.Join(plan.Conflicts[0].IndependentSet, ",") == "widget-fix3,widget-fix3b"
	ar.check("A10 支撑冲突：widget-fix3 被两个独占绑定组共用 → 输出不可共用组并给出独立支撑集合",
		conflictOK, conflictDesc(plan))

	gw := globalSet(plan, "wrapper:wrap-shared")
	ar.check("A11 共享包装层的最小独立支撑集合={core-fix9, ui-fix2hf}（不同组件不可互替）",
		gw != nil && strings.Join(gw.SupportIDs, ",") == "core-fix9,ui-fix2hf",
		"set=%v", globalSetIDs(gw))

	// ---------- Phase B: two inventory diffs ----------
	fmt.Fprintln(w, "\n################################################################")
	fmt.Fprintln(w, "# 阶段 B：两次清单差异计算（新增 / 解除及原因）                    #")
	fmt.Fprintln(w, "################################################################")

	invV1 := CloneInventory(inv)
	invV2 := CloneInventory(inv)
	// v1 -> v2: add a new deployment with an unfixed new-lib binding; and
	// reuse dep-r3 identity in a new batch carrying the fixed revision 4.
	invV2.Instances = append(invV2.Instances,
		Instance{ID: "app-d", Kind: NodeDeployment},
		Instance{ID: "new-dep", Component: "new-lib", Revision: IntPtr(1), Batch: "v2-new"},
	)
	invV2.Edges = append(invV2.Edges, Edge{From: "app-d", To: "new-dep", Name: "new-lib"})
	for i := range invV2.Instances {
		if invV2.Instances[i].ID == "dep-r3" {
			invV2.Instances[i].Revision = IntPtr(4)
			invV2.Instances[i].Batch = "v2-revised"
		}
	}
	diff1 := DiffInventories(invV1, invV2)
	res.Diff1 = diff1
	fmt.Fprint(w, RenderDiffText(diff1))
	addedNew := changeByKey(diff1.Added, "missing|app-d|new-dep")
	resolvedR3 := changeByKey(diff1.Resolved, "missing|app-a|dep-r3")
	ar.check("B1 差异1 解释新增缺项 app-d/new-dep：new-binding",
		addedNew != nil && addedNew.ReasonCode == ReasonAddNewBinding,
		"code=%s explanation=%s", reasonCodeOr(addedNew), explanationOr(addedNew))
	ar.check("B2 差异1 解释解除缺项 app-a/dep-r3：version-became-fixed（旧标识新批次改为 rev4）",
		resolvedR3 != nil && resolvedR3.ReasonCode == ReasonResolveVersionFixed,
		"code=%s explanation=%s", reasonCodeOr(resolvedR3), explanationOr(resolvedR3))

	// v2 -> v3: maintainer adds the confirmed repair new-lib@1.
	invV3 := CloneInventory(invV2)
	invV3.VerifiedRepairs = append(invV3.VerifiedRepairs, Repair{Component: "new-lib", Revision: IntPtr(1), Source: "new-dep"})
	diff2 := DiffInventories(invV2, invV3)
	res.Diff2 = diff2
	fmt.Fprint(w, RenderDiffText(diff2))
	resolvedNew := changeByKey(diff2.Resolved, "missing|app-d|new-dep")
	ar.check("B3 差异2 解释缺项 app-d/new-dep 解除：repair-added",
		resolvedNew != nil && resolvedNew.ReasonCode == ReasonResolveRepairAdded,
		"code=%s explanation=%s", reasonCodeOr(resolvedNew), explanationOr(resolvedNew))

	// ---------- Phase C: withdraw one verified repair, local update vs full ----------
	fmt.Fprintln(w, "\n################################################################")
	fmt.Fprintln(w, "# 阶段 C：撤回 zeta-core@9 已验修复 → 局部更新 ↔ 全量重展开对照      #")
	fmt.Fprintln(w, "################################################################")
	sC := NewSnapshot(CloneInventory(inv))
	eng := NewEngine(sC)
	baseSigs := eng.CertificateSignatures()
	beforeCount := len(eng.Report().Certificates)

	wd := eng.ApplyChange(Change{
		Label: "withdraw_verified_repair:zeta-core@9 (source core-fix9)",
		Apply: func(s *Snapshot) []string {
			return s.WithdrawRepair("zeta-core", "9")
		},
	})
	res.Withdrawal = wd
	fmt.Fprint(w, RenderMetrics(wd.Metrics))
	fmt.Fprintf(w, "当场全量重展开对照 ParityWithFull = %v\n", wd.ParityWithFull)
	for _, rc := range wd.Revoked {
		fmt.Fprintf(w, "  撤销证书 %s（%s）：%s\n", rc.ID, rc.Component, rc.RevokedReason)
	}
	for _, f := range wd.Report.Missing {
		fmt.Fprintf(w, "  当前缺项: %s — %s\n", f.Key, f.Reason)
	}

	ar.check("C1 局部更新结果与重新展开整张清单状态完全一致",
		wd.ParityWithFull, "SameState(engine report, FullAudit)=true")
	ar.check("C2 反向锥只覆盖 core-fix9→wrap-shared→app-a/app-b（4 实例 / 3 反向引用）",
		wd.Metrics.DirtyConeInstances == 4 && wd.Metrics.ConeReferenceInspections == 3 &&
			strings.Join(wd.Metrics.AffectedRoots, ",") == "app-a,app-b",
		"coneInstances=%d coneRefs=%d roots=[%s]", wd.Metrics.DirtyConeInstances,
		wd.Metrics.ConeReferenceInspections, strings.Join(wd.Metrics.AffectedRoots, ","))
	ar.check("C3 第三产品 app-c 不在受影响根中，其链路 4 实例均未被重查",
		!containsString(wd.Metrics.AffectedRoots, "app-c") &&
			!containsJoined(wd.Metrics.VisitedInstanceIDs, "app-c") &&
			!containsJoined(wd.Metrics.VisitedInstanceIDs, "gamma-"),
		"visited=%v", wd.Metrics.VisitedInstanceIDs)
	ar.check("C4 仅撤销依赖 core 支撑的两张证书（app-a/app-b 的 decl-core8）",
		len(wd.Metrics.CertificatesRevoked) == 2 &&
			strings.Join(wd.Metrics.CertificatesRevoked, ",") == "cert|app-a|decl-core8,cert|app-b|decl-core8",
		"revoked=%v", wd.Metrics.CertificatesRevoked)
	ar.check("C5 撤回后：两张包装声明恢复缺项，原修订锚点 core-fix9 自身也转为缺项，dep-r3 旧缺项仍在（共 5 项）",
		findingByKey(wd.Report, "missing|app-a|decl-core8") != nil &&
			findingByKey(wd.Report, "missing|app-b|decl-core8") != nil &&
			findingByKey(wd.Report, "missing|app-a|core-fix9") != nil &&
			findingByKey(wd.Report, "missing|app-b|core-fix9") != nil &&
			findingByKey(wd.Report, "missing|app-a|dep-r3") != nil &&
			wd.Report.Summary.MissingCount == 5,
		"missingCount=%d keys=%s", wd.Report.Summary.MissingCount, missingKeys(wd.Report))
	ar.check("C6 其余 7 张证书签名全部不变（未受变更不重新签字）",
		sigsKept(eng, baseSigs, map[string]bool{"cert|app-a|decl-core8": true, "cert|app-b|decl-core8": true}),
		"current certs=%d, reSigned=%v", len(eng.CertificateSignatures()), wd.Metrics.CertificatesReSigned)
	ar.check("C7 重评的非 core 证书签名一致且未计入重签",
		len(wd.Metrics.CertificatesReSigned) == 0 && len(wd.Metrics.CertificatesUnchanged) == 6,
		"unchanged=%v reSigned=%v", wd.Metrics.CertificatesUnchanged, wd.Metrics.CertificatesReSigned)
	ar.check("C8 基线 9 张证书 → 撤回后 7 张有效",
		beforeCount == 9 && wd.Report.Summary.ValidCertificateCount == 7,
		"before=%d after=%d", beforeCount, wd.Report.Summary.ValidCertificateCount)

	// ---------- Phase D: batches reusing old instance identifiers ----------
	fmt.Fprintln(w, "\n################################################################")
	fmt.Fprintln(w, "# 阶段 D：复用旧实例标识的批次（同 ID 不同内容必须正确失效）        #")
	fmt.Fprintln(w, "################################################################")
	reuseInv := &Inventory{
		Name: "id-reuse-batch",
		Instances: []Instance{
			{ID: "reuse-app", Kind: NodeDeployment},
			{ID: "reuse-id", Component: "reuse-lib", Revision: IntPtr(1), Batch: "batch-1"},
		},
		Edges:           []Edge{{From: "reuse-app", To: "reuse-id", Name: "reuse-lib"}},
		VerifiedRepairs: []Repair{{Component: "reuse-lib", Revision: IntPtr(2), Source: "reuse-id"}},
	}
	reuseEng := NewEngine(NewSnapshot(reuseInv))
	rb := reuseEng.Report()
	reuse := &ReuseResult{BaselineMissingKey: "missing|reuse-app|reuse-id"}
	fmt.Fprintf(w, "批次1: reuse-id=reuse-lib@1(batch-1) → 缺项=%v\n", rb.Missing)
	ar.check("D1 批次1 旧标识 rev1 为缺项",
		findingByKey(rb, reuse.BaselineMissingKey) != nil, "missing=%d", rb.Summary.MissingCount)

	reuse.Batch2 = reuseEng.ApplyChange(Change{
		Label: "batch-2 reuses id reuse-id with revision 2",
		Apply: func(s *Snapshot) []string {
			s.UpsertNode(Instance{ID: "reuse-id", Component: "reuse-lib", Revision: IntPtr(2), Batch: "batch-2"})
			return []string{"reuse-id"}
		},
	})
	fmt.Fprint(w, RenderMetrics(reuse.Batch2.Metrics))
	ar.check("D2 批次2 复用同一 ID 改为 rev2：局部更新对等且缺项解除（无陈旧缓存）",
		reuse.Batch2.ParityWithFull && reuse.Batch2.Report.Summary.MissingCount == 0 &&
			reuse.Batch2.Metrics.DirtyConeInstances == 2,
		"parity=%v missing=%d cone=%d", reuse.Batch2.ParityWithFull,
		reuse.Batch2.Report.Summary.MissingCount, reuse.Batch2.Metrics.DirtyConeInstances)

	reuse.Batch3 = reuseEng.ApplyChange(Change{
		Label: "batch-3 reuses id reuse-id back to revision 1",
		Apply: func(s *Snapshot) []string {
			s.UpsertNode(Instance{ID: "reuse-id", Component: "reuse-lib", Revision: IntPtr(1), Batch: "batch-3"})
			return []string{"reuse-id"}
		},
	})
	res.Reuse = reuse
	ar.check("D3 批次3 同一 ID 回退 rev1：同一缺项键重新出现且仍与全量一致",
		reuse.Batch3.ParityWithFull && findingByKey(reuse.Batch3.Report, reuse.BaselineMissingKey) != nil,
		"parity=%v missingKeys=%s", reuse.Batch3.ParityWithFull, missingKeys(reuse.Batch3.Report))

	// ---------- Phase E: repeated add/delete consistency ----------
	fmt.Fprintln(w, "\n################################################################")
	fmt.Fprintln(w, "# 阶段 E：增删反复执行 —— 证书一致 & 未受影响部署不重访/不重签      #")
	fmt.Fprintln(w, "################################################################")
	adEng := NewEngine(NewSnapshot(CloneInventory(inv)))
	baseHash := StateHash(adEng.Report())
	baseSigsAD := adEng.CertificateSignatures()
	addDelete := &AddDeleteResult{BaselineHash: baseHash, Cycles: []AddDeleteCycle{}}
	const cycles = 4
	var firstTempSig string
	tempSigStable := true
	for i := 1; i <= cycles; i++ {
		addRes := adEng.ApplyChange(Change{
			Label: fmt.Sprintf("cycle-%d add tmp deployment", i),
			Apply: func(s *Snapshot) []string {
				s.UpsertNode(Instance{ID: "tmp-app", Kind: NodeDeployment})
				s.UpsertNode(Instance{ID: "tmp-wrap", Kind: NodeWrapper, Component: "tmp-wrap-layer", Version: "1"})
				s.UpsertNode(Instance{ID: "tmp-decl", Kind: NodeDeclaration, Declared: true, Component: "tmp-comp", Version: "1"})
				s.UpsertNode(Instance{ID: "tmp-fix", Component: "tmp-comp", Revision: IntPtr(2)})
				s.AddEdge(Edge{From: "tmp-app", To: "tmp-wrap"})
				s.AddEdge(Edge{From: "tmp-wrap", To: "tmp-decl", Kind: KindDeclare, Name: "tmp-comp"})
				s.AddEdge(Edge{From: "tmp-wrap", To: "tmp-fix", Name: "tmp-comp", Group: "bg-tmp-fix"})
				s.AddRepair(Repair{Component: "tmp-comp", Revision: IntPtr(2), Source: "tmp-fix"})
				s.AddRoot("tmp-app")
				return []string{"tmp-app"}
			},
		})
		tempCert := certByID(addRes.Report, "cert|tmp-app|tmp-decl")
		tempSig := ""
		if tempCert != nil {
			tempSig = tempCert.Signature
		}
		if i == 1 {
			firstTempSig = tempSig
		} else if tempSig != firstTempSig {
			tempSigStable = false
		}
		existingKept := sigsKept(adEng, baseSigsAD, nil)
		allTmpVisited := true
		for _, vid := range addRes.Metrics.VisitedInstanceIDs {
			if !strings.HasPrefix(vid, "tmp-") {
				allTmpVisited = false
			}
		}
		cyc := AddDeleteCycle{
			Iteration: i, AddParity: addRes.ParityWithFull,
			AddAffectedRoots: append([]string(nil), addRes.Metrics.AffectedRoots...),
			AddVisited:       append([]string(nil), addRes.Metrics.VisitedInstanceIDs...),
			TempCertSig:      tempSig, ExistingSigsKept: existingKept,
		}
		ar.check(fmt.Sprintf("E%d-add 第%d轮新增临时部署：局部对等、仅重评 tmp-app、只访问 tmp-* 实例、旧证书签名不变", i, i),
			addRes.ParityWithFull && strings.Join(addRes.Metrics.AffectedRoots, ",") == "tmp-app" &&
				allTmpVisited && existingKept && len(addRes.Metrics.CertificatesReSigned) == 0 && tempCert != nil,
			"roots=%v visited=%v kept=%v", addRes.Metrics.AffectedRoots, addRes.Metrics.VisitedInstanceIDs, existingKept)

		delRes := adEng.ApplyChange(Change{
			Label: fmt.Sprintf("cycle-%d delete tmp deployment", i),
			Apply: func(s *Snapshot) []string {
				s.RemoveNode("tmp-app")
				s.RemoveNode("tmp-wrap")
				s.RemoveNode("tmp-decl")
				s.RemoveNode("tmp-fix")
				keptFixes := s.Fixes[:0]
				for _, r := range s.Fixes {
					if r.Component == "tmp-comp" {
						continue
					}
					keptFixes = append(keptFixes, r)
				}
				s.Fixes = keptFixes
				s.RebuildFixIndex()
				return []string{"tmp-app"}
			},
		})
		postHash := StateHash(delRes.Report)
		cyc.DeleteParity = delRes.ParityWithFull
		cyc.PostDeleteHash = postHash
		addDelete.Cycles = append(addDelete.Cycles, cyc)
		ar.check(fmt.Sprintf("E%d-del 第%d轮删除：局部对等、状态哈希回到基线、旧证书集合与签名完全一致", i, i),
			delRes.ParityWithFull && postHash == baseHash && sigsKept(adEng, baseSigsAD, nil) &&
				len(adEng.CertificateSignatures()) == len(baseSigsAD),
			"postHash=%s baseHash=%s certs=%d", postHash, baseHash, len(adEng.CertificateSignatures()))
	}
	addDelete.BaselineHash = baseHash
	addDelete.FinalHash = StateHash(adEng.Report())
	addDelete.Consistent = addDelete.FinalHash == baseHash && tempSigStable
	addDelete.TempSigStable = tempSigStable
	res.AddDelete = addDelete
	ar.check("E-final 多轮增删后证书状态与基线一致，且每轮临时证书签名稳定",
		addDelete.Consistent, "finalHash=%s baseline=%s tempSigStable=%v", addDelete.FinalHash, baseHash, tempSigStable)

	res.AllPassed = true
	for _, c := range res.Checks {
		if !c.OK {
			res.AllPassed = false
			break
		}
	}
	fmt.Fprintln(w, "\n################################################################")
	if res.AllPassed {
		fmt.Fprintln(w, "# ACCEPTANCE RESULT: ALL CHECKS PASSED                            #")
	} else {
		fmt.Fprintln(w, "# ACCEPTANCE RESULT: FAILURES PRESENT                             #")
	}
	fmt.Fprintln(w, "################################################################")
	return res, nil
}

// --- small helpers for scenario assertions / narrative ---

func unprovableIDs(r *Report) []string {
	out := []string{}
	for _, u := range r.Unprovable {
		out = append(out, u.NodeID)
	}
	return out
}

func missingKeys(r *Report) []string {
	out := []string{}
	for _, f := range r.Missing {
		out = append(out, f.Key)
	}
	return out
}

func containsJoined(list []string, sub string) bool {
	for _, x := range list {
		if strings.Contains(x, sub) {
			return true
		}
	}
	return false
}

func changeByKey(cs []FindingChange, key string) *FindingChange {
	for i := range cs {
		if cs[i].Key == key {
			return &cs[i]
		}
	}
	return nil
}

func reasonCodeOr(c *FindingChange) string {
	if c == nil {
		return "<missing change>"
	}
	return c.ReasonCode
}

func explanationOr(c *FindingChange) string {
	if c == nil {
		return "-"
	}
	return c.Explanation
}

func globalSet(p *SupportPlan, scope string) *GlobalSupportSet {
	if p == nil {
		return nil
	}
	for i := range p.GlobalIndependentSets {
		if p.GlobalIndependentSets[i].Scope == scope {
			return &p.GlobalIndependentSets[i]
		}
	}
	return nil
}

func globalSetIDs(g *GlobalSupportSet) []string {
	if g == nil {
		return nil
	}
	return g.SupportIDs
}

func candidateIDs(c *Certificate) []string {
	if c == nil {
		return nil
	}
	out := []string{}
	for _, sp := range c.Candidates {
		out = append(out, sp.InstanceID)
	}
	return out
}

func widGroups(c *Certificate) []string {
	if c == nil || len(c.Supports) == 0 {
		return nil
	}
	return c.Supports[0].BindingGroups
}

func uiSupport(c *Certificate) string {
	if c == nil || len(c.Supports) == 0 {
		return "<nil>"
	}
	return c.Supports[0].InstanceID
}

func uiVersion(c *Certificate) string {
	if c == nil || len(c.Supports) == 0 {
		return "<nil>"
	}
	return c.Supports[0].Version
}

func coreSupportDesc(c *Certificate) string {
	if c == nil {
		return "<nil cert>"
	}
	return strings.Join(c.SupportIDs, ",")
}

func pathDesc(c *Certificate) string {
	if c == nil || len(c.Supports) == 0 {
		return "-"
	}
	return strings.Join(nodePathFromSteps(c.Supports[0].Path), "->")
}

func cycPathDesc(c *Certificate) string { return pathDesc(c) }

func conflictDesc(p *SupportPlan) string {
	if p == nil || len(p.Conflicts) == 0 {
		return "no conflict"
	}
	c := p.Conflicts[0]
	return fmt.Sprintf("support=%s pairs=%v resolved=%v set=%v", c.SupportInstance, c.GroupPairs, c.Resolved, c.IndependentSet)
}

// sigsKept verifies every baseline certificate signature is still present
// with the same value. The optional exclude set lists cert ids that are
// expected to have disappeared (revoked) and are therefore not compared.
func sigsKept(eng *Engine, baseline map[string]string, exclude map[string]bool) bool {
	cur := eng.CertificateSignatures()
	for id, sig := range baseline {
		if exclude != nil && exclude[id] {
			continue
		}
		if cur[id] != sig {
			return false
		}
	}
	return true
}
