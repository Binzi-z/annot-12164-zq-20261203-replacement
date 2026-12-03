package audit

// Report is the pure current-state result of a full audit. The incremental
// engine assembles reports from cached per-root results and must produce a
// state identical to FullAudit on the same snapshot.
type Report struct {
	Schema       string        `json:"schema"`
	Name         string        `json:"name,omitempty"`
	Fingerprint  string        `json:"fingerprint"`
	Summary      Summary       `json:"summary"`
	Missing      []Finding     `json:"missing"`
	Unprovable   []Unprovable  `json:"unprovable"`
	Certificates []Certificate `json:"certificates"`
	SupportPlan  *SupportPlan  `json:"supportPlan,omitempty"`
	Warnings     []string      `json:"warnings,omitempty"`
	Stats        *AuditStats   `json:"stats,omitempty"`
}

// Summary counts the headline outcomes.
type Summary struct {
	Instances               int `json:"instances"`
	References              int `json:"references"`
	Roots                   int `json:"roots"`
	MissingCount            int `json:"missingCount"`
	UnprovableCount         int `json:"unprovableCount"`
	ValidCertificateCount   int `json:"validCertificateCount"`
	SupportConflictCount    int `json:"supportConflictCount"`
	UnresolvedConflictCount int `json:"unresolvedConflictCount"`
}

// AuditStats are traversal counters for one complete expansion pass.
type AuditStats struct {
	RootsExpanded         int `json:"rootsExpanded"`
	InstanceVisits        int `json:"instanceVisits"` // sum of reached nodes per root
	ReferenceExaminations int `json:"referenceExaminations"`
}

// Finding is one deployment dependency that still lacks a confirmed fix and
// is not covered by a valid certificate.
type Finding struct {
	Key               string     `json:"key"`
	Deployment        string     `json:"deployment"`
	NodeID            string     `json:"nodeId"`
	Component         string     `json:"component"`
	RawVersion        string     `json:"rawVersion,omitempty"`
	NormalizedVersion string     `json:"normalizedVersion,omitempty"`
	Kind              string     `json:"kind"` // concrete-binding | wrapper-declaration
	ViaDeclaration    bool       `json:"viaDeclaration"`
	Wrapper           string     `json:"wrapper,omitempty"`
	BindingName       string     `json:"bindingName,omitempty"`
	BindingGroup      string     `json:"bindingGroup,omitempty"`
	Optional          bool       `json:"optional,omitempty"`
	EnabledBy         string     `json:"enabledBy,omitempty"`
	Path              []PathStep `json:"path"`
	Reason            string     `json:"reason"`
}

// Unprovable is an instance whose version cannot be proven (missing metadata).
// Such instances are listed separately and never receive a certificate.
type Unprovable struct {
	Key          string     `json:"key"`
	Deployment   string     `json:"deployment"`
	NodeID       string     `json:"nodeId"`
	Component    string     `json:"component"`
	BindingGroup string     `json:"bindingGroup,omitempty"`
	Path         []PathStep `json:"path"`
	Reason       string     `json:"reason"`
}

// RepairRef is a normalized repair table entry a certificate depends on.
type RepairRef struct {
	Component string `json:"component"`
	Version   string `json:"version"`
}

// Support is one concrete revised instance that backs a certificate claim,
// together with the reference path traced to it.
type Support struct {
	InstanceID    string     `json:"instanceId"`
	Component     string     `json:"component"`
	Version       string     `json:"version"`
	Path          []PathStep `json:"path"`
	NodePath      []string   `json:"nodePath"`
	BindingGroups []string   `json:"bindingGroups"`
	PathHops      int        `json:"pathHops"`
}

// Certificate is the coverage proof for one wrapper-declaration claim.
type Certificate struct {
	ID         string     `json:"id"`
	Signature  string     `json:"signature"`
	Status     string     `json:"status"`
	Deployment string     `json:"deployment"`
	Wrapper    string     `json:"wrapper"`
	ClaimNode  string     `json:"claimNode"`
	Component  string     `json:"component"`
	ClaimedRaw string     `json:"claimedRawVersion,omitempty"`
	ClaimedKey string     `json:"claimedVersion"`
	ClaimPath  []PathStep `json:"claimPath"`
	ClaimEdge  PathStep   `json:"claimEdge"`
	// Supports is the minimal independent support set for this claim (a single
	// claim needs one indispensable revised anchor; the set is computed by
	// minimum-cardinality selection over all reachable candidates).
	Supports []Support `json:"supports"`
	// Candidates is every reachable revised anchor before minimization.
	Candidates []Support `json:"candidates,omitempty"`
	SupportIDs []string  `json:"supportInstanceIds"`
	// BindingGroups lists groups used by the selected support path.
	BindingGroups    []string    `json:"bindingGroups"`
	DependsOnRepairs []RepairRef `json:"dependsOnRepairs"`
	RevokedReason    string      `json:"revokedReason,omitempty"`
}

// BindingGroupInfo describes a named binding group.
type BindingGroupInfo struct {
	ID            string   `json:"id"`
	Exclusive     bool     `json:"exclusive"`
	ConflictsWith []string `json:"conflictsWith,omitempty"`
	EdgeCount     int      `json:"edgeCount"`
	Instances     []string `json:"instances,omitempty"`
	EnabledBy     []string `json:"enabledBy,omitempty"`
	Note          string   `json:"note,omitempty"`
}

// CertSupportSet is the per-certificate minimal support set.
type CertSupportSet struct {
	CertID            string   `json:"certificateId"`
	Deployment        string   `json:"deployment"`
	ClaimNode         string   `json:"claimNode"`
	Component         string   `json:"component"`
	MinimalSupportIDs []string `json:"minimalSupportInstanceIds"`
	CandidateCount    int      `json:"candidateCount"`
	GroupsUsed        []string `json:"groupsUsed"`
}

// GroupPair is a pair of binding groups that cannot share a support instance.
type GroupPair struct {
	A               string `json:"a"`
	B               string `json:"b"`
	SupportInstance string `json:"supportInstance,omitempty"`
	Reason          string `json:"reason"`
}

// SupportConflict describes two or more certificates that would share one
// revised support instance through non-shareable binding groups.
type SupportConflict struct {
	SupportInstance string      `json:"supportInstance"`
	CertificateIDs  []string    `json:"certificateIds"`
	Deployments     []string    `json:"deployments"`
	GroupPairs      []GroupPair `json:"groupPairs"`
	Resolved        bool        `json:"resolved"`
	Resolution      string      `json:"resolution,omitempty"`
	// IndependentSet is the minimal independent support instances after the
	// conflict-aware allocation.
	IndependentSet []string `json:"independentSupportSet,omitempty"`
}

// GlobalSupportSet is a minimal independent support set covering a scope of
// certificates (a shared wrapper layer or a conflict cluster).
type GlobalSupportSet struct {
	Scope          string   `json:"scope"`
	CertificateIDs []string `json:"certificateIds"`
	SupportIDs     []string `json:"supportInstanceIds"`
	Reason         string   `json:"reason"`
}

// SupportPlan is the cross-certificate support allocation and conflict report.
type SupportPlan struct {
	BindingGroups         []BindingGroupInfo `json:"bindingGroups"`
	CertificateSets       []CertSupportSet   `json:"certificateSupportSets"`
	Conflicts             []SupportConflict  `json:"supportConflicts"`
	NonShareableGroups    []GroupPair        `json:"nonShareableBindingGroups"`
	GlobalIndependentSets []GlobalSupportSet `json:"globalMinimalIndependentSets"`
}

// AuditState is the parity-comparable subset of a report.
type AuditState struct {
	Missing      []Finding     `json:"missing"`
	Unprovable   []Unprovable  `json:"unprovable"`
	Certificates []Certificate `json:"certificates"`
	SupportPlan  *SupportPlan  `json:"supportPlan"`
	Warnings     []string      `json:"warnings"`
}

// StateOf extracts the parity-comparable state.
func StateOf(r *Report) AuditState {
	return AuditState{
		Missing:      r.Missing,
		Unprovable:   r.Unprovable,
		Certificates: r.Certificates,
		SupportPlan:  r.SupportPlan,
		Warnings:     r.Warnings,
	}
}

// SameState reports whether two reports carry identical audit state.
func SameState(a, b *Report) bool {
	ba, err := canonicalJSON(StateOf(a))
	if err != nil {
		return false
	}
	bb, err := canonicalJSON(StateOf(b))
	if err != nil {
		return false
	}
	return string(ba) == string(bb)
}
