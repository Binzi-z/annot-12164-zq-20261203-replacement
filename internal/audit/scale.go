package audit

import (
	"fmt"
	"io"
	"time"
)

// ScaleResult reports the 100k-instance localized update experiment.
type ScaleResult struct {
	N               int           `json:"n"`
	Nodes           int           `json:"nodes"`
	References      int           `json:"references"`
	Roots           int           `json:"roots"`
	BuildMS         int64         `json:"buildMs"`
	BaselineAuditMS int64         `json:"baselineAuditMs"`
	BaselineMissing int           `json:"baselineMissing"`
	Touch           *UpdateResult `json:"touchOneRevisedDependency"`
	Withdraw        *UpdateResult `json:"withdrawRepairExtra"`
	InvariantOK     bool          `json:"invariantOk"`
	RatioRequeried  float64       `json:"requeriedInstanceRatio"`
}

// BuildScaleSnapshot builds a deterministic graph with exactly n instances:
// one target chain (deployment -> wrapper -> one revised sc-lib@7 dependency)
// plus many independent three-node blocks (deployment -> wrapper -> leaf),
// with a small remainder of extra leaves attached to the last wrapper.
func BuildScaleSnapshot(n int) *Snapshot {
	if n < 3 {
		n = 3
	}
	inv := &Inventory{
		Name:            fmt.Sprintf("scale-%d", n),
		VerifiedRepairs: []Repair{{Component: "sc-lib", Revision: IntPtr(7), Source: "sc-fix-target"}},
	}
	k := n / 3
	rem := n - 3*k

	// Target chain: the single revised dependency we update.
	inv.Instances = append(inv.Instances,
		Instance{ID: "sc-app-target", Kind: NodeDeployment},
		Instance{ID: "sc-wrap-target", Kind: NodeWrapper, Component: "sc-wrap", Version: "1"},
		Instance{ID: "sc-fix-target", Component: "sc-lib", Revision: IntPtr(7), Batch: "baseline"},
	)
	inv.Edges = append(inv.Edges,
		Edge{From: "sc-app-target", To: "sc-wrap-target"},
		Edge{From: "sc-wrap-target", To: "sc-fix-target", Name: "sc-lib", Group: "bg-sc-target"},
	)

	for i := 1; i < k; i++ {
		aid := fmt.Sprintf("sc-app-%06d", i)
		wid := fmt.Sprintf("sc-wrap-%06d", i)
		did := fmt.Sprintf("sc-dep-%06d", i)
		inv.Instances = append(inv.Instances,
			Instance{ID: aid, Kind: NodeDeployment},
			Instance{ID: wid, Kind: NodeWrapper, Component: "sc-wrap", Version: "1"},
			Instance{ID: did, Component: "sc-lib", Revision: IntPtr(5), Batch: "fleet"},
		)
		inv.Edges = append(inv.Edges,
			Edge{From: aid, To: wid},
			Edge{From: wid, To: did, Name: "sc-lib", Group: fmt.Sprintf("bg-sc-%06d", i)},
		)
	}

	hostWrap := "sc-wrap-target"
	if k > 1 {
		hostWrap = fmt.Sprintf("sc-wrap-%06d", k-1)
	}
	for r := 0; r < rem; r++ {
		eid := fmt.Sprintf("sc-extra-%d", r)
		inv.Instances = append(inv.Instances, Instance{ID: eid, Component: "sc-lib", Revision: IntPtr(5)})
		inv.Edges = append(inv.Edges, Edge{From: hostWrap, To: eid, Name: "sc-lib"})
	}
	return NewSnapshot(inv)
}

// RunScale builds the large graph, establishes the baseline with a full audit,
// then updates exactly one revised dependency through the incremental engine
// and reports the actual re-queried instances and references. A second
// withdrawal step verifies the same cone under repair invalidation.
func RunScale(n int, w io.Writer) (*ScaleResult, error) {
	t0 := time.Now()
	s := BuildScaleSnapshot(n)
	buildMS := time.Since(t0).Milliseconds()

	t1 := time.Now()
	eng := NewEngine(s) // initial full expansion + report
	baseMS := time.Since(t1).Milliseconds()

	res := &ScaleResult{
		N:               n,
		Nodes:           len(s.Nodes),
		References:      len(s.Edges),
		Roots:           len(s.Roots),
		BuildMS:         buildMS,
		BaselineAuditMS: baseMS,
		BaselineMissing: eng.Report().Summary.MissingCount,
	}

	fmt.Fprintln(w, "################################################################")
	fmt.Fprintf(w, "# 十万实例规模实验 (n=%d)                                          #\n", n)
	fmt.Fprintln(w, "################################################################")
	fmt.Fprintf(w, "构建: 实例=%d 引用=%d 部署根=%d (build=%dms, 初始全量审计=%dms, 基线缺项=%d)\n",
		res.Nodes, res.References, res.Roots, buildMS, baseMS, res.BaselineMissing)

	// The required experiment: update ONE already-revised dependency (republish
	// the same identity with a new batch/fingerprint; version stays fixed).
	t2 := time.Now()
	touch := eng.ApplyChange(Change{
		Label: "update-one-revised-dependency:sc-fix-target",
		Apply: func(sn *Snapshot) []string {
			sn.UpsertNode(Instance{ID: "sc-fix-target", Component: "sc-lib", Revision: IntPtr(7), Batch: "republished"})
			return []string{"sc-fix-target"}
		},
	})
	touchMS := time.Since(t2).Milliseconds()
	res.Touch = touch
	res.RatioRequeried = float64(touch.Metrics.RequeriedInstances) / float64(res.Nodes)

	fmt.Fprintln(w, "\n-- 更新一个已修订依赖后的局部重查指标 --")
	fmt.Fprint(w, RenderMetrics(touch.Metrics))
	fmt.Fprintf(w, "局部更新耗时=%dms; 对等校验 ParityWithFull=%v\n", touchMS, touch.ParityWithFull)
	fmt.Fprintf(w, "对比: 实际重查实例 %d / 总实例 %d = %.5f%%\n",
		touch.Metrics.RequeriedInstances, res.Nodes, res.RatioRequeried*100)
	fmt.Fprintf(w, "对比: 实际触及引用记录 %d（反向检查 %d + 前向检查 %d）/ 总引用 %d\n",
		touch.Metrics.RequeriedReferenceInspections, touch.Metrics.ConeReferenceInspections,
		touch.Metrics.ForwardReferenceExaminations, res.References)

	// Extra step: withdraw the sc-lib@7 repair; the same single anchor flips
	// to unfixed and only the target deployment gains a missing item.
	wd := eng.ApplyChange(Change{
		Label: "withdraw-verified-repair:sc-lib@7",
		Apply: func(sn *Snapshot) []string { return sn.WithdrawRepair("sc-lib", "7") },
	})
	res.Withdraw = wd
	fmt.Fprintln(w, "\n-- 追加：撤回 sc-lib@7 已验修复 --")
	fmt.Fprintf(w, "受影响根=%v 重查实例=%d 引用检查=%d 对等=%v; 目标链新增缺项=%v\n",
		wd.Metrics.AffectedRoots, wd.Metrics.RequeriedInstances,
		wd.Metrics.RequeriedReferenceInspections, wd.ParityWithFull,
		findingByKey(wd.Report, "missing|sc-app-target|sc-fix-target") != nil)

	res.InvariantOK = touch.ParityWithFull && wd.ParityWithFull &&
		touch.Metrics.AffectedRoots != nil && len(touch.Metrics.AffectedRoots) == 1 &&
		touch.Metrics.AffectedRoots[0] == "sc-app-target" &&
		touch.Metrics.RequeriedInstances == 3 &&
		touch.Metrics.ConeReferenceInspections == 2 &&
		wd.Metrics.RequeriedInstances == 3
	fmt.Fprintln(w, "\n################################################################")
	if res.InvariantOK {
		fmt.Fprintln(w, "# SCALE RESULT: INVARIANTS OK — 单点更新只重查目标锥 (3 实例/2 反向引用) #")
	} else {
		fmt.Fprintln(w, "# SCALE RESULT: INVARIANT FAILURE                                    #")
	}
	fmt.Fprintln(w, "################################################################")
	return res, nil
}
