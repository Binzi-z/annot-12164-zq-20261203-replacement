package audit

import (
	"fmt"
	"io"
)

// SampleScenarioResult runs the revision block carried by task/sample.json.
type SampleScenarioResult struct {
	Path                    string        `json:"path"`
	Action                  string        `json:"action"`
	Source                  string        `json:"source"`
	DerivedComponent        string        `json:"derivedComponent"`
	DerivedVersion          string        `json:"derivedVersion"`
	WithOptionalBindings    []string      `json:"withOptionalBindings"`
	PresentOptionalBindings []string      `json:"presentOptionalBindings"`
	AbsentOptionalBindings  []string      `json:"absentOptionalBindings"`
	Baseline                *Report       `json:"baseline"`
	Update                  *UpdateResult `json:"update"`
	Diff                    *DiffReport   `json:"diff"`
}

// RunSampleScenario loads the task sample (or any inventory carrying a
// "revision" scenario block), audits the baseline, then performs the described
// withdrawal as a localized incremental update and compares it with a full
// re-expansion. A two-snapshot diff explains the newly added missing item.
func RunSampleScenario(path string, w io.Writer) (*SampleScenarioResult, error) {
	inv, err := LoadInventoryFile(path)
	if err != nil {
		return nil, err
	}
	if inv.Revision == nil {
		return nil, fmt.Errorf("inventory %q has no \"revision\" scenario block", path)
	}
	rev := inv.Revision

	pristine := NewSnapshot(CloneInventory(inv))
	eng := NewEngine(NewSnapshot(inv))
	baseline := eng.Report()

	fmt.Fprintln(w, "################################################################")
	fmt.Fprintf(w, "# 样例场景: %s (action=%s source=%s) #\n", path, rev.Action, rev.Source)
	fmt.Fprintln(w, "################################################################")
	fmt.Fprint(w, RenderAuditText(baseline))

	src := eng.Snap.Nodes[rev.Source]
	if src == nil {
		return nil, fmt.Errorf("revision.source %q does not name an instance", rev.Source)
	}
	comp := src.Component
	raw, _ := src.RawVersion()
	key := eng.Snap.Norm.Normalize(comp, raw)

	res := &SampleScenarioResult{
		Path:                 path,
		Action:               rev.Action,
		Source:               rev.Source,
		DerivedComponent:     comp,
		DerivedVersion:       key,
		WithOptionalBindings: append([]string(nil), rev.WithOptionalBindings...),
	}
	for _, b := range rev.WithOptionalBindings {
		if _, ok := eng.Snap.Nodes[b]; ok {
			res.PresentOptionalBindings = append(res.PresentOptionalBindings, b)
		} else {
			res.AbsentOptionalBindings = append(res.AbsentOptionalBindings, b)
		}
	}
	fmt.Fprintf(w, "修订动作解析: 撤回证据实例 %s 所代表的已验修复 %s@%s（原始版本 token=%q）\n",
		rev.Source, comp, key, raw)
	fmt.Fprintf(w, "revision.withOptionalBindings=%v → 清单内存在=%v 缺失=%v\n",
		res.WithOptionalBindings, res.PresentOptionalBindings, res.AbsentOptionalBindings)

	upd := eng.ApplyChange(Change{
		Label: rev.Action + ":" + comp + "@" + key + " via " + rev.Source,
		Apply: func(s *Snapshot) []string {
			return s.WithdrawRepair(comp, raw)
		},
	})
	res.Update = upd
	fmt.Fprintln(w, "\n-- 局部更新（先局部）--")
	fmt.Fprint(w, RenderMetrics(upd.Metrics))
	fmt.Fprintf(w, "当场与重新展开整张清单对照 ParityWithFull = %v\n", upd.ParityWithFull)
	for _, rc := range upd.Revoked {
		fmt.Fprintf(w, "撤销证书: %s — %s\n", rc.ID, rc.RevokedReason)
	}

	d := DiffSnapshots(pristine, eng.Snap)
	res.Diff = d
	fmt.Fprintln(w, "\n-- 两次清单差异（撤回前 vs 撤回后）--")
	fmt.Fprint(w, RenderDiffText(d))

	fmt.Fprintln(w, "################################################################")
	if upd.ParityWithFull && len(upd.Metrics.CertificatesRevoked) == 0 {
		fmt.Fprintln(w, "# SAMPLE SCENARIO OK: 局部更新与全量重展开一致                      #")
	} else if upd.ParityWithFull {
		fmt.Fprintln(w, "# SAMPLE SCENARIO OK: 局部更新与全量重展开一致（含证书撤销）        #")
	} else {
		fmt.Fprintln(w, "# SAMPLE SCENARIO FAIL: 局部与全量状态不一致                       #")
	}
	fmt.Fprintln(w, "################################################################")

	return res, nil
}
