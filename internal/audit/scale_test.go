package audit

import (
	"io"
	"testing"
)

// TestScale100kLocalizedUpdate verifies the headline scale requirement:
// with 100,000 instances, updating one already-revised dependency re-queries
// only the tiny reverse cone (3 instances, 2 reverse references) and the
// incremental state still matches a full re-expansion.
func TestScale100kLocalizedUpdate(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping 100k scale test in -short mode")
	}
	res, err := RunScale(100000, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if res.Nodes != 100000 {
		t.Errorf("nodes = %d, want 100000", res.Nodes)
	}
	if res.References != 66667 {
		t.Errorf("references = %d, want 66667", res.References)
	}
	tm := res.Touch.Metrics
	if tm.RequeriedInstances != 3 {
		t.Errorf("requeried instances = %d, want 3; visited=%v", tm.RequeriedInstances, tm.VisitedInstanceIDs)
	}
	if tm.DirtyConeInstances != 3 || tm.ConeReferenceInspections != 2 {
		t.Errorf("cone = %d instances / %d refs, want 3/2", tm.DirtyConeInstances, tm.ConeReferenceInspections)
	}
	if len(tm.AffectedRoots) != 1 || tm.AffectedRoots[0] != "sc-app-target" {
		t.Errorf("affected roots = %v, want [sc-app-target]", tm.AffectedRoots)
	}
	if !res.Touch.ParityWithFull {
		t.Error("touch update parity with full audit failed")
	}
	if !res.Withdraw.ParityWithFull {
		t.Error("withdrawal update parity with full audit failed")
	}
	if !res.InvariantOK {
		t.Error("scale invariants reported not OK")
	}
	// The re-query footprint must be a negligible fraction of the fleet.
	if res.RatioRequeried > 0.001 { // 0.1%
		t.Errorf("requeried ratio = %v, unexpectedly large", res.RatioRequeried)
	}
}

// TestScaleSmallShape checks the generator's exact accounting at a small n.
func TestScaleSmallShape(t *testing.T) {
	s := BuildScaleSnapshot(30)
	if len(s.Nodes) != 30 {
		t.Errorf("nodes = %d, want 30", len(s.Nodes))
	}
	// k=10, rem=0: target chain 2 edges + 9 numbered blocks * 2 = 20 edges.
	if len(s.Edges) != 20 {
		t.Errorf("edges = %d, want 20", len(s.Edges))
	}
	if len(s.Roots) != 10 {
		t.Errorf("roots = %d, want 10", len(s.Roots))
	}
}
