package audit

import (
	"io"
	"strings"
	"testing"
)

func TestEquivalenceNormalization(t *testing.T) {
	n := NewNormalizer([]Equivalence{{
		Component: "zeta-ui", Canonical: "2", Aliases: []string{"2-hotfix", "2.0.1"},
	}})
	cases := map[string]string{
		"2":          "2",
		"2-hotfix":   "2",
		"2.0.1":      "2",
		"1":          "1",
		" 2-hotfix ": "2",
	}
	for raw, want := range cases {
		if got := n.Normalize("zeta-ui", raw); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", raw, got, want)
		}
	}
	// Unknown component passes through.
	if got := n.Normalize("other", "9-x"); got != "9-x" {
		t.Errorf("unknown component normalize = %q", got)
	}
}

func TestSampleInventoryShape(t *testing.T) {
	inv, err := LoadInventoryFile("../../task/sample.json")
	if err != nil {
		t.Fatalf("load task/sample.json: %v", err)
	}
	s := NewSnapshot(inv)
	if len(s.Roots) != 1 || s.Roots[0] != "app-a" {
		t.Fatalf("roots = %v, want [app-a]", s.Roots)
	}
	if !s.FixedKeys("synthetic-lib")["4"] {
		t.Fatalf("fixed keys = %v, want synthetic-lib@4", s.FixedKeys("synthetic-lib"))
	}
	rep := FullAudit(s)
	if rep.Summary.MissingCount != 1 {
		t.Fatalf("missing = %d, want 1", rep.Summary.MissingCount)
	}
	if f := findingByKey(rep, "missing|app-a|dep-r3"); f == nil {
		t.Fatal("expected missing|app-a|dep-r3 (synthetic-lib@3)")
	}
	if f := findingByKey(rep, "missing|app-a|dep-r4"); f != nil {
		t.Fatal("dep-r4@4 is confirmed repaired and must not be a finding")
	}
	if inv.Revision == nil || inv.Revision.Action != "withdraw_verified_repair" || inv.Revision.Source != "dep-r4" {
		t.Fatalf("sample revision block unexpected: %+v", inv.Revision)
	}
}

func TestFixtureSmallGraphFullExpansion(t *testing.T) {
	inv, err := LoadInventoryFile("testdata/acceptance.json")
	if err != nil {
		t.Fatalf("load fixture: %v", err)
	}
	r := FullAudit(NewSnapshot(inv))

	if r.Summary.MissingCount != 1 {
		t.Errorf("missing count = %d, want 1: %+v", r.Summary.MissingCount, r.Missing)
	}
	if r.Summary.UnprovableCount != 1 || r.Unprovable[0].NodeID != "mystery-dep" {
		t.Errorf("unprovable = %+v", r.Unprovable)
	}
	if r.Summary.ValidCertificateCount != 9 {
		t.Errorf("certificates = %d, want 9", r.Summary.ValidCertificateCount)
	}
	if !containsJoined(r.Warnings, "ghost-node") {
		t.Errorf("expected dangling ghost-node warning, got %v", r.Warnings)
	}

	// Equivalence merge makes ui-fix2hf (2-hotfix) a revised anchor.
	ui := certByID(r, "cert|app-a|decl-ui1")
	if ui == nil || ui.Supports[0].InstanceID != "ui-fix2hf" || ui.Supports[0].Version != "2" {
		t.Fatalf("ui cert support wrong: %+v", ui)
	}

	// Multi-layer cycle: path must traverse the cycle and terminate.
	cyc := certByID(r, "cert|app-a|decl-cyc1")
	if cyc == nil {
		t.Fatal("missing cyc certificate")
	}
	gotPath := strings.Join(nodePathFromSteps(cyc.Supports[0].Path), "->")
	if want := "cyc-w3->cyc-w1->cyc-w2->cyc-fix2"; gotPath != want {
		t.Errorf("cycle support path = %q, want %q", gotPath, want)
	}

	// Shared wrapper backs both products.
	for _, id := range []string{"cert|app-a|decl-core8", "cert|app-b|decl-core8"} {
		c := certByID(r, id)
		if c == nil || c.SupportIDs[0] != "core-fix9" {
			t.Errorf("%s not backed by core-fix9: %+v", id, c)
		}
	}

	// Conflict groups and minimal independent set.
	p := r.SupportPlan
	if p == nil || len(p.Conflicts) != 1 {
		t.Fatalf("expected 1 conflict, got %+v", p)
	}
	cf := p.Conflicts[0]
	if cf.SupportInstance != "widget-fix3" || !cf.Resolved {
		t.Errorf("conflict wrong: %+v", cf)
	}
	if got := strings.Join(cf.IndependentSet, ","); got != "widget-fix3,widget-fix3b" {
		t.Errorf("independent set = %q", got)
	}
	if len(p.NonShareableGroups) != 1 || p.NonShareableGroups[0].A != "bg-alpha-widget" ||
		p.NonShareableGroups[0].B != "bg-beta-widget" {
		t.Errorf("non-shareable groups = %+v", p.NonShareableGroups)
	}
	gw := globalSet(p, "wrapper:wrap-shared")
	if gw == nil || strings.Join(gw.SupportIDs, ",") != "core-fix9,ui-fix2hf" {
		t.Errorf("wrap-shared minimal set wrong: %+v", gw)
	}
}

func TestDeterministicReports(t *testing.T) {
	inv, err := AcceptanceInventory()
	if err != nil {
		t.Fatal(err)
	}
	r1 := FullAudit(NewSnapshot(CloneInventory(inv)))
	r2 := FullAudit(NewSnapshot(CloneInventory(inv)))
	if !SameState(r1, r2) {
		t.Fatal("two full audits of the same snapshot differ in state")
	}
	if r1.Fingerprint != r2.Fingerprint {
		t.Fatalf("fingerprints differ: %s vs %s", r1.Fingerprint, r2.Fingerprint)
	}
	for _, c := range r1.Certificates {
		c2 := certByID(r2, c.ID)
		if c2 == nil || c2.Signature != c.Signature {
			t.Errorf("certificate %s signature not deterministic", c.ID)
		}
	}
}

func TestDiffAddedAndResolvedReasons(t *testing.T) {
	oldInv := &Inventory{
		Name: "diff-unit",
		Instances: []Instance{
			{ID: "app1", Kind: NodeDeployment},
			{ID: "lib-old", Component: "widget", Revision: IntPtr(1)},
		},
		Edges:           []Edge{{From: "app1", To: "lib-old", Name: "widget"}},
		VerifiedRepairs: []Repair{{Component: "widget", Revision: IntPtr(2)}},
	}
	newInv := CloneInventory(oldInv)
	// Resolve lib-old by reusing its id in a batch carrying the fixed revision.
	for i := range newInv.Instances {
		if newInv.Instances[i].ID == "lib-old" {
			newInv.Instances[i].Revision = IntPtr(2)
			newInv.Instances[i].Batch = "batch-2"
		}
	}
	// Add a brand-new deployment binding an unfixed component.
	newInv.Instances = append(newInv.Instances,
		Instance{ID: "app2", Kind: NodeDeployment},
		Instance{ID: "lib-new", Component: "gadget", Revision: IntPtr(1)},
	)
	newInv.Edges = append(newInv.Edges, Edge{From: "app2", To: "lib-new", Name: "gadget"})

	d := DiffInventories(oldInv, newInv)
	added := changeByKey(d.Added, "missing|app2|lib-new")
	if added == nil || added.ReasonCode != ReasonAddNewBinding {
		t.Fatalf("expected new-binding added change, got %+v", d.Added)
	}
	resolved := changeByKey(d.Resolved, "missing|app1|lib-old")
	if resolved == nil || resolved.ReasonCode != ReasonResolveVersionFixed {
		t.Fatalf("expected version-became-fixed resolved change, got %+v", d.Resolved)
	}
	if !strings.Contains(added.Explanation, "app2") || !strings.Contains(resolved.Explanation, "lib-old") {
		t.Fatal("explanations should name the affected deployment/instance")
	}

	// Next diff: maintainer adds the gadget repair → the added item resolves.
	v3 := CloneInventory(newInv)
	v3.VerifiedRepairs = append(v3.VerifiedRepairs, Repair{Component: "gadget", Revision: IntPtr(1)})
	d2 := DiffInventories(newInv, v3)
	r2 := changeByKey(d2.Resolved, "missing|app2|lib-new")
	if r2 == nil || r2.ReasonCode != ReasonResolveRepairAdded {
		t.Fatalf("expected repair-added resolution, got %+v", d2.Resolved)
	}
}

func TestIncrementalWithdrawalMatchesFullAndExplains(t *testing.T) {
	inv, err := LoadInventoryFile("../../task/sample.json")
	if err != nil {
		t.Fatal(err)
	}
	pristine := NewSnapshot(CloneInventory(inv))
	eng := NewEngine(NewSnapshot(inv))
	rev := inv.Revision
	src := eng.Snap.Nodes[rev.Source]
	comp := src.Component
	raw, _ := src.RawVersion()

	upd := eng.ApplyChange(Change{
		Label: "withdraw",
		Apply: func(s *Snapshot) []string { return s.WithdrawRepair(comp, raw) },
	})
	if !upd.ParityWithFull {
		t.Fatal("incremental update does not match fresh full audit")
	}
	if findingByKey(upd.Report, "missing|app-a|dep-r4") == nil {
		t.Fatal("withdrawn repair evidence dep-r4 must become a missing item")
	}
	if findingByKey(upd.Report, "missing|app-a|dep-r3") == nil {
		t.Fatal("pre-existing dep-r3 gap must remain")
	}
	if upd.Metrics.DirtyConeInstances != 2 || upd.Metrics.ConeReferenceInspections != 1 {
		t.Errorf("cone = %d instances / %d refs, want 2/1",
			upd.Metrics.DirtyConeInstances, upd.Metrics.ConeReferenceInspections)
	}
	if len(upd.Metrics.AffectedRoots) != 1 || upd.Metrics.AffectedRoots[0] != "app-a" {
		t.Errorf("affected roots = %v", upd.Metrics.AffectedRoots)
	}

	d := DiffSnapshots(pristine, eng.Snap)
	ch := changeByKey(d.Added, "missing|app-a|dep-r4")
	if ch == nil || ch.ReasonCode != ReasonAddRepairWithdrawn {
		t.Fatalf("expected repair-withdrawn explanation, got %+v", d.Added)
	}
}

func TestIDReuseBatchesInvalidate(t *testing.T) {
	inv := &Inventory{
		Instances: []Instance{
			{ID: "reuse-app", Kind: NodeDeployment},
			{ID: "reuse-id", Component: "reuse-lib", Revision: IntPtr(1), Batch: "b1"},
		},
		Edges:           []Edge{{From: "reuse-app", To: "reuse-id"}},
		VerifiedRepairs: []Repair{{Component: "reuse-lib", Revision: IntPtr(2), Source: "reuse-id"}},
	}
	eng := NewEngine(NewSnapshot(inv))
	if findingByKey(eng.Report(), "missing|reuse-app|reuse-id") == nil {
		t.Fatal("batch 1: rev1 should be missing")
	}
	u2 := eng.ApplyChange(Change{Apply: func(s *Snapshot) []string {
		s.UpsertNode(Instance{ID: "reuse-id", Component: "reuse-lib", Revision: IntPtr(2), Batch: "b2"})
		return []string{"reuse-id"}
	}})
	if !u2.ParityWithFull || u2.Report.Summary.MissingCount != 0 {
		t.Fatalf("batch 2 (same id, rev2) should clear the gap; parity=%v missing=%d",
			u2.ParityWithFull, u2.Report.Summary.MissingCount)
	}
	u3 := eng.ApplyChange(Change{Apply: func(s *Snapshot) []string {
		s.UpsertNode(Instance{ID: "reuse-id", Component: "reuse-lib", Revision: IntPtr(1), Batch: "b3"})
		return []string{"reuse-id"}
	}})
	if !u3.ParityWithFull || findingByKey(u3.Report, "missing|reuse-app|reuse-id") == nil {
		t.Fatal("batch 3 (same id back to rev1) must re-surface the same gap")
	}
}

func TestAcceptanceRunnerAllChecksPass(t *testing.T) {
	res, err := RunAcceptance(io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	var failed []string
	for _, c := range res.Checks {
		if !c.OK {
			failed = append(failed, c.Name+" :: "+c.Detail)
		}
	}
	if len(failed) > 0 {
		t.Fatalf("acceptance checks failed (%d/%d):\n%s", len(failed), len(res.Checks), strings.Join(failed, "\n"))
	}
	if !res.AllPassed {
		t.Fatal("AllPassed=false despite no recorded failures")
	}
	if res.AddDelete == nil || !res.AddDelete.Consistent {
		t.Fatal("add/delete loop not consistent")
	}
	if res.Withdrawal == nil || !res.Withdrawal.ParityWithFull {
		t.Fatal("withdrawal parity missing")
	}
}
