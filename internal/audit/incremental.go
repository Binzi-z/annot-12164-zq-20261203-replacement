package audit

import (
	"sort"
	"strings"
)

// UpdateMetrics reports exactly what one incremental change re-queried.
type UpdateMetrics struct {
	Step                         int      `json:"step"`
	Label                        string   `json:"label,omitempty"`
	Seeds                        []string `json:"seeds"`
	DirtyConeInstances           int      `json:"dirtyConeInstances"`
	ConeReferenceInspections     int      `json:"coneReferenceInspections"`
	AffectedRoots                []string `json:"affectedRoots"`
	RootsReevaluated             int      `json:"rootsReevaluated"`
	ForwardInstanceVisits        int      `json:"forwardInstanceVisits"`
	ForwardReferenceExaminations int      `json:"forwardReferenceExaminations"`
	// RequeriedInstances is the distinct union of the reverse cone and the
	// forward expansions of affected roots.
	RequeriedInstances int `json:"requeriedInstances"`
	// RequeriedReferenceInspections sums reverse-cone and forward-walk edge
	// examinations (the same edge may be counted in both directions).
	RequeriedReferenceInspections int `json:"requeriedReferenceInspections"`
	// RequeriedReferencesDistinct counts distinct edge records touched.
	RequeriedReferencesDistinct int      `json:"requeriedReferencesDistinct"`
	VisitedInstanceIDs          []string `json:"visitedInstanceIds,omitempty"`
	CertificatesReevaluated     int      `json:"certificatesReevaluated"`
	CertificatesIssued          []string `json:"certificatesIssued"`
	CertificatesRevoked         []string `json:"certificatesRevoked"`
	CertificatesReSigned        []string `json:"certificatesReSigned"`
	CertificatesUnchanged       []string `json:"certificatesUnchanged"`
}

// UpdateResult is the outcome of one localized update.
type UpdateResult struct {
	Metrics        UpdateMetrics `json:"metrics"`
	Issued         []Certificate `json:"issuedCertificates"`
	Revoked        []Certificate `json:"revokedCertificates"`
	ReSigned       []Certificate `json:"resignedCertificates"`
	Report         *Report       `json:"report"`
	ParityWithFull bool          `json:"parityWithFull"`
}

// Change is one mutation applied to the snapshot. Apply mutates the snapshot
// and returns the seed instance ids whose state changed; the engine propagates
// invalidation through the reverse reference cone.
type Change struct {
	Label string
	Apply func(s *Snapshot) []string
}

// Engine is the incremental auditor. It keeps per-root results and certificate
// signatures; only roots in the reverse cone of a change are re-expanded.
type Engine struct {
	Snap      *Snapshot
	idx       *Index
	cache     map[string]*RootResult
	certState map[string]*Certificate // current valid certificates by id
	report    *Report
	step      int
}

// NewEngine builds the index and performs the initial full evaluation.
func NewEngine(s *Snapshot) *Engine {
	e := &Engine{
		Snap:      s,
		cache:     map[string]*RootResult{},
		certState: map[string]*Certificate{},
	}
	e.rebuildIndex()
	for _, root := range s.Roots {
		e.reevaluate(root)
	}
	e.assemble()
	e.indexCertState()
	return e
}

// indexCertState fills the certificate lifecycle map from cached root results.
func (e *Engine) indexCertState() {
	e.certState = map[string]*Certificate{}
	for _, rr := range e.cache {
		for _, c := range rr.Certificates {
			e.certState[c.ID] = c
		}
	}
}

func (e *Engine) rebuildIndex() { e.idx = BuildIndex(e.Snap) }

func (e *Engine) reevaluate(root string) *RootResult {
	res := EvaluateRoot(e.Snap, e.idx, root)
	e.cache[root] = res
	return res
}

// Report returns the current assembled report (same state as FullAudit).
func (e *Engine) Report() *Report { return e.report }

// CertificateSignatures returns the current certificate id -> signature map.
func (e *Engine) CertificateSignatures() map[string]string {
	out := map[string]string{}
	for id, c := range e.certState {
		out[id] = c.Signature
	}
	return out
}

// RootCache returns the cached per-root result (tests/observability).
func (e *Engine) RootCache(root string) *RootResult { return e.cache[root] }

// ApplyChange applies one change, runs the localized incremental update and
// checks parity against a fresh full expansion.
func (e *Engine) ApplyChange(ch Change) *UpdateResult {
	e.step++
	m := UpdateMetrics{
		Step:                  e.step,
		Label:                 ch.Label,
		Seeds:                 []string{},
		AffectedRoots:         []string{},
		CertificatesIssued:    []string{},
		CertificatesRevoked:   []string{},
		CertificatesReSigned:  []string{},
		CertificatesUnchanged: []string{},
	}

	// Certificates from the previous state live in e.certState; old cert
	// objects stay reachable there until the delta below is computed.
	seeds := ch.Apply(e.Snap)
	m.Seeds = append(m.Seeds, seeds...)

	// Drop caches for roots that no longer exist (e.g. a whole deployment
	// removed in a batch).
	rootSet := map[string]bool{}
	for _, r := range e.Snap.Roots {
		rootSet[r] = true
	}
	for r := range e.cache {
		if !rootSet[r] {
			delete(e.cache, r)
		}
	}

	e.rebuildIndex()
	cone, coneRefs := e.idx.ReverseCone(seeds)
	m.DirtyConeInstances = len(cone)
	m.ConeReferenceInspections = coneRefs

	affected := []string{}
	for _, r := range e.Snap.Roots { // roots already sorted
		if cone[r] {
			affected = append(affected, r)
		}
	}
	m.AffectedRoots = append(m.AffectedRoots, affected...)
	m.RootsReevaluated = len(affected)

	visitedUnion := map[string]bool{}
	for id := range cone {
		visitedUnion[id] = true
	}
	distinctEdges := map[*Edge]bool{}
	// Count distinct reverse edges touched (ReverveCone inspects each incoming
	// edge once; recover them via the index for the distinct count).
	for id := range cone {
		for _, ed := range e.idx.in[id] {
			distinctEdges[ed] = true
		}
	}

	affectedCertIDs := map[string]bool{}
	for _, r := range affected {
		res := e.reevaluate(r)
		m.ForwardInstanceVisits += res.Visited
		m.ForwardReferenceExaminations += res.RefsExamined
		for _, id := range res.Expansion.Order {
			visitedUnion[id] = true
		}
		for _, ed := range res.Expansion.WalkedEdges() {
			distinctEdges[ed] = true
		}
		for _, c := range res.Certificates {
			affectedCertIDs[c.ID] = true
			m.CertificatesReevaluated++
		}
	}

	m.RequeriedInstances = len(visitedUnion)
	m.RequeriedReferenceInspections = coneRefs + m.ForwardReferenceExaminations
	m.RequeriedReferencesDistinct = len(distinctEdges)
	ids := make([]string, 0, len(visitedUnion))
	for id := range visitedUnion {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	m.VisitedInstanceIDs = ids

	report := e.assemble()

	// Delta certificate lifecycle against the previous valid state.
	newState := map[string]*Certificate{}
	for _, res := range e.cache {
		for _, c := range res.Certificates {
			newState[c.ID] = c
		}
	}
	res := &UpdateResult{Metrics: m, Report: report}

	for id, nc := range newState {
		oc, existed := e.certState[id]
		switch {
		case !existed:
			res.Issued = append(res.Issued, *nc)
			m.CertificatesIssued = append(m.CertificatesIssued, id)
		case oc.Signature != nc.Signature:
			res.ReSigned = append(res.ReSigned, *nc)
			m.CertificatesReSigned = append(m.CertificatesReSigned, id)
		default:
			if affectedCertIDs[id] {
				m.CertificatesUnchanged = append(m.CertificatesUnchanged, id)
			}
		}
	}
	for id, oc := range e.certState {
		if _, still := newState[id]; still {
			continue
		}
		revoked := *oc
		revoked.Status = CertRevoked
		revoked.RevokedReason = explainCertRevoked(e.Snap, e.Snap, *oc)
		// explainCertRevoked compares oldS/newS; here the snapshot is already
		// the new state and the old cert carries its old supports. The helper
		// inspects the current snapshot for those support ids, which is exactly
		// the invalidation cause.
		res.Revoked = append(res.Revoked, revoked)
		m.CertificatesRevoked = append(m.CertificatesRevoked, id)
	}
	sort.Strings(m.CertificatesIssued)
	sort.Strings(m.CertificatesRevoked)
	sort.Strings(m.CertificatesReSigned)
	sort.Strings(m.CertificatesUnchanged)
	sort.Slice(res.Issued, func(i, j int) bool { return res.Issued[i].ID < res.Issued[j].ID })
	sort.Slice(res.Revoked, func(i, j int) bool { return res.Revoked[i].ID < res.Revoked[j].ID })
	sort.Slice(res.ReSigned, func(i, j int) bool { return res.ReSigned[i].ID < res.ReSigned[j].ID })
	// m was copied into res.Metrics before the certificate delta lists were
	// appended; publish the final counters now.
	res.Metrics = m

	e.certState = newState

	// On-the-spot parity against a complete re-expansion of the whole list.
	full := FullAudit(e.Snap)
	res.ParityWithFull = SameState(report, full)
	return res
}

// assemble rebuilds the report from cached per-root results in root order.
func (e *Engine) assemble() *Report {
	results := make([]*RootResult, 0, len(e.Snap.Roots))
	for _, r := range e.Snap.Roots {
		if rr := e.cache[r]; rr != nil {
			results = append(results, rr)
		}
	}
	e.report = AssembleReport(e.Snap, results)
	return e.report
}

// VerifyFull expands the whole current snapshot fresh and compares state.
func (e *Engine) VerifyFull() (*Report, bool) {
	full := FullAudit(e.Snap)
	return full, SameState(e.report, full)
}

// AssembleReport builds a Report from ordered per-root results.
func AssembleReport(s *Snapshot, results []*RootResult) *Report {
	allMissing := []Finding{}
	allUnknown := []Unprovable{}
	allCerts := []*Certificate{}
	totalVisits, totalRefs := 0, 0
	for _, res := range results {
		allMissing = append(allMissing, res.Findings...)
		allUnknown = append(allUnknown, res.Unprovable...)
		allCerts = append(allCerts, res.Certificates...)
		totalVisits += res.Visited
		totalRefs += res.RefsExamined
	}
	sort.SliceStable(allMissing, func(i, j int) bool { return allMissing[i].Key < allMissing[j].Key })
	sort.SliceStable(allUnknown, func(i, j int) bool { return allUnknown[i].Key < allUnknown[j].Key })
	sort.SliceStable(allCerts, func(i, j int) bool { return allCerts[i].ID < allCerts[j].ID })

	plan := BuildSupportPlan(s, allCerts)
	conflicts, unresolved := 0, 0
	if plan != nil {
		conflicts = len(plan.Conflicts)
		for _, c := range plan.Conflicts {
			if !c.Resolved {
				unresolved++
			}
		}
	}
	return &Report{
		Schema:      SchemaVersion,
		Name:        s.Name,
		Fingerprint: s.SnapshotFingerprint(),
		Summary: Summary{
			Instances:               len(s.Nodes),
			References:              len(s.Edges),
			Roots:                   len(s.Roots),
			MissingCount:            len(allMissing),
			UnprovableCount:         len(allUnknown),
			ValidCertificateCount:   len(allCerts),
			SupportConflictCount:    conflicts,
			UnresolvedConflictCount: unresolved,
		},
		Missing:      allMissing,
		Unprovable:   allUnknown,
		Certificates: certsToValues(allCerts),
		SupportPlan:  plan,
		Warnings:     append([]string(nil), s.Warnings...),
		Stats: &AuditStats{
			RootsExpanded:         len(results),
			InstanceVisits:        totalVisits,
			ReferenceExaminations: totalRefs,
		},
	}
}

// --- Snapshot mutation helpers used by scenarios and the CLI ---

// RebuildFixIndex recomputes the normalized repair lookup after fixes change.
func (s *Snapshot) RebuildFixIndex() {
	s.fixed = map[string]map[string]bool{}
	for _, r := range s.Fixes {
		raw, ok := r.RawVersion()
		if !ok || strings.TrimSpace(r.Component) == "" {
			continue
		}
		key := s.Norm.Normalize(r.Component, raw)
		m, ok := s.fixed[r.Component]
		if !ok {
			m = map[string]bool{}
			s.fixed[r.Component] = m
		}
		m[key] = true
	}
}

// WithdrawRepair removes every confirmed repair matching component/version
// (after equivalence normalization) and returns the seed instance ids whose
// revised status flips: all concrete instances of the component at the merged
// key plus the repair's evidence source.
func (s *Snapshot) WithdrawRepair(component, versionToken string) []string {
	key := s.Norm.Normalize(component, versionToken)
	kept := s.Fixes[:0]
	seeds := []string{}
	for _, r := range s.Fixes {
		raw, ok := r.RawVersion()
		if ok && r.Component == component && s.Norm.Normalize(component, raw) == key {
			if r.Source != "" {
				seeds = append(seeds, r.Source)
			}
			continue // withdrawn
		}
		kept = append(kept, r)
	}
	s.Fixes = kept
	s.RebuildFixIndex()
	for id, in := range s.Nodes {
		if in.Component == component {
			k, proven := s.NormalizedVersion(in)
			if proven && k == key && !in.Declared && in.Kind != NodeDeclaration {
				seeds = append(seeds, id)
			}
		}
	}
	return uniqueSorted(seeds)
}

// AddRepair appends a confirmed repair and rebuilds the index.
func (s *Snapshot) AddRepair(r Repair) {
	s.Fixes = append(s.Fixes, r)
	s.RebuildFixIndex()
}

// UpsertNode inserts or replaces an instance identity. IDs reused across
// batches with different content naturally change Fingerprint.
func (s *Snapshot) UpsertNode(in Instance) {
	if _, exists := s.Nodes[in.ID]; !exists {
		s.Order = append(s.Order, in.ID)
	}
	cp := in
	s.Nodes[in.ID] = &cp
}

// RemoveNode deletes a node and every edge incident to it.
func (s *Snapshot) RemoveNode(id string) {
	delete(s.Nodes, id)
	out := s.Order[:0]
	for _, x := range s.Order {
		if x != id {
			out = append(out, x)
		}
	}
	s.Order = out
	kept := s.Edges[:0]
	for _, e := range s.Edges {
		if e.From == id || e.To == id {
			continue
		}
		kept = append(kept, e)
	}
	s.Edges = kept
	roots := s.Roots[:0]
	for _, r := range s.Roots {
		if r != id {
			roots = append(roots, r)
		}
	}
	sort.Strings(s.Roots)
}

// AddEdge appends a reference edge.
func (s *Snapshot) AddEdge(e Edge) {
	ec := e
	s.Edges = append(s.Edges, &ec)
}

// RemoveEdgeBySig removes edges whose canonical signature matches.
func (s *Snapshot) RemoveEdgeBySig(sig string) int {
	kept := s.Edges[:0]
	removed := 0
	for _, e := range s.Edges {
		if edgeSig(e) == sig {
			removed++
			continue
		}
		kept = append(kept, e)
	}
	s.Edges = kept
	return removed
}

// AddRoot registers a deployment root (and keeps roots sorted).
func (s *Snapshot) AddRoot(id string) {
	for _, r := range s.Roots {
		if r == id {
			return
		}
	}
	s.Roots = append(s.Roots, id)
	sort.Strings(s.Roots)
}
