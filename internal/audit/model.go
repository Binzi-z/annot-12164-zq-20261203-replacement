// Package audit implements an offline, deterministic auditor for fictional
// component inventories.
//
// The domain is intentionally fictional: component names and revisions are
// synthetic labels. There are no real vulnerabilities, payloads, or scanning
// steps anywhere in this module.
//
// Core ideas:
//
//   - A Snapshot is one point-in-time inventory: instances (nodes), typed
//     reference edges, maintainer-confirmed verified repairs, and a
//     version-equivalence map.
//   - FullAudit expands every deployment root through the reference graph
//     (cycle-safe), classifies each sighted component instance, and issues
//     coverage certificates for claims that exist only as upstream wrapper
//     declarations. A certificate traces reference edges to concrete,
//     actually-revised instances.
//   - Incremental keeps per-root results and certificate signatures; a change
//     propagates only through the reverse reference cone, so unaffected
//     deployments are neither re-visited nor re-signed.
//   - Diff compares two snapshots and explains why each missing item was
//     added or resolved.
package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// SchemaVersion is the report schema tag.
const SchemaVersion = "feedback-audit/v1"

// Edge kinds. Empty kind is treated as KindBind.
const (
	KindBind     = "bind"     // concrete binding / dependency reference
	KindRef      = "ref"      // generic dependency reference
	KindDeclare  = "declare"  // upstream packaging/wrapper declaration
	KindOptional = "optional" // optional binding (still a concrete reference)
)

// Node kinds. Empty kind is inferred: a node with a component is a component
// instance unless Declared is set; a component-less node is a deployment root.
const (
	NodeDeployment   = "deployment"
	NodeProduct      = "product"
	NodeWrapper      = "wrapper"
	NodeComponent    = "component"
	NodeDeclaration  = "declaration"
	NodeOptionalPack = "optional-pack"
)

// Finding / certificate statuses.
const (
	StatusMissing    = "missing-fix"
	StatusUnprovable = "unprovable"

	CertValid   = "valid"
	CertRevoked = "revoked"
)

// Instance is one inventory node: a deployment, a wrapper, a concrete
// component instance, or an upstream wrapper declaration.
type Instance struct {
	ID        string `json:"id"`
	Component string `json:"component,omitempty"`
	Kind      string `json:"kind,omitempty"`
	// Version is the proven version token (e.g. "2-hotfix", "9.0.0").
	Version string `json:"version,omitempty"`
	// Revision is the numeric-revision form used by the task sample.
	Revision *int `json:"revision,omitempty"`
	// Declared marks a node that only represents an upstream packaging
	// declaration statement (not a concretely installed artifact).
	Declared bool `json:"declared,omitempty"`
	// Batch tags the batch that last wrote this identity. IDs may be reused
	// across batches with different content.
	Batch string `json:"batch,omitempty"`
	// Fingerprint is an optional caller-supplied content fingerprint; when
	// absent the auditor computes one from the node's semantic fields.
	Fingerprint string `json:"fingerprint,omitempty"`
	// Dependencies is the short form used by task/sample.json: each entry is
	// the ID of a referenced instance, materialized as a default bind edge.
	Dependencies []string          `json:"dependencies,omitempty"`
	Metadata     map[string]string `json:"metadata,omitempty"`
}

// RawVersion returns the raw version token and whether any version evidence
// exists.
func (in *Instance) RawVersion() (string, bool) {
	if in.Revision != nil {
		return strconv.Itoa(*in.Revision), true
	}
	v := strings.TrimSpace(in.Version)
	if v != "" {
		return v, true
	}
	return "", false
}

// Edge is a typed reference from one instance to another.
type Edge struct {
	From      string `json:"from"`
	To        string `json:"to"`
	Name      string `json:"name,omitempty"`
	Kind      string `json:"kind,omitempty"`
	Optional  bool   `json:"optional,omitempty"`
	EnabledBy string `json:"enabledBy,omitempty"`
	Group     string `json:"group,omitempty"`
	// Note is free-form provenance, e.g. "wrapper manifest declaration".
	Note string `json:"note,omitempty"`
}

func (e *Edge) EffectiveKind() string {
	switch e.Kind {
	case KindDeclare:
		return KindDeclare
	case KindRef:
		return KindRef
	case KindOptional:
		return KindOptional
	default:
		return KindBind
	}
}

// ActiveFor reports whether the edge participates in the expansion of root.
// Optional edges are active only when they name the enabling root (or name no
// enabler, in which case they are active for every root).
func (e *Edge) ActiveFor(root string) bool {
	if !e.Optional {
		return true
	}
	if e.EnabledBy == "" {
		return true
	}
	return e.EnabledBy == root
}

// Repair is one maintainer-confirmed verified repair (known fixed version).
type Repair struct {
	Component string `json:"component"`
	Version   string `json:"version,omitempty"`
	Revision  *int   `json:"revision,omitempty"`
	// Source is an optional evidence instance id (the actual revised instance
	// the maintainer confirmed this repair from).
	Source string `json:"source,omitempty"`
}

func (r Repair) RawVersion() (string, bool) {
	if r.Revision != nil {
		return strconv.Itoa(*r.Revision), true
	}
	v := strings.TrimSpace(r.Version)
	if v != "" {
		return v, true
	}
	return "", false
}

// Equivalence merges version tokens of one component into one canonical key.
// Every alias (and the canonical token itself) normalizes to Canonical.
type Equivalence struct {
	Component string   `json:"component"`
	Canonical string   `json:"canonical"`
	Aliases   []string `json:"aliases,omitempty"`
}

// BindingGroupSpec declares non-shareable binding groups.
type BindingGroupSpec struct {
	ID            string   `json:"id"`
	Exclusive     bool     `json:"exclusive,omitempty"`
	ConflictsWith []string `json:"conflictsWith,omitempty"`
	Note          string   `json:"note,omitempty"`
}

// RevisionSpec is the optional scenario block carried by task/sample.json.
type RevisionSpec struct {
	Action               string   `json:"action"`
	Source               string   `json:"source,omitempty"`
	WithOptionalBindings []string `json:"withOptionalBindings,omitempty"`
	Repair               *Repair  `json:"repair,omitempty"`
}

// Inventory is the on-disk input shape.
type Inventory struct {
	Name            string             `json:"name,omitempty"`
	Roots           []string           `json:"roots,omitempty"`
	Equivalences    []Equivalence      `json:"equivalences,omitempty"`
	Instances       []Instance         `json:"instances"`
	Edges           []Edge             `json:"edges,omitempty"`
	VerifiedRepairs []Repair           `json:"verifiedRepairs,omitempty"`
	BindingGroups   []BindingGroupSpec `json:"bindingGroups,omitempty"`
	Revision        *RevisionSpec      `json:"revision,omitempty"`
}

// Normalizer applies the equivalence map.
type Normalizer struct {
	// alias[component][rawToken] = canonical key
	alias map[string]map[string]string
}

// NewNormalizer builds a Normalizer. Tokens are trimmed; canonical maps to
// itself.
func NewNormalizer(eqs []Equivalence) *Normalizer {
	n := &Normalizer{alias: map[string]map[string]string{}}
	for _, eq := range eqs {
		c := strings.TrimSpace(eq.Component)
		if c == "" {
			continue
		}
		m, ok := n.alias[c]
		if !ok {
			m = map[string]string{}
			n.alias[c] = m
		}
		can := strings.TrimSpace(eq.Canonical)
		if can != "" {
			m[can] = can
		}
		for _, a := range eq.Aliases {
			a = strings.TrimSpace(a)
			if a != "" {
				m[a] = can
			}
		}
	}
	return n
}

// Normalize maps a raw version token to its merged canonical key. If no
// mapping exists the trimmed token is returned unchanged.
func (n *Normalizer) Normalize(component, raw string) string {
	raw = strings.TrimSpace(raw)
	if n == nil {
		return raw
	}
	if m, ok := n.alias[strings.TrimSpace(component)]; ok {
		if can, ok := m[raw]; ok && can != "" {
			return can
		}
	}
	return raw
}

// HasEquivalence reports whether the component has any mapping.
func (n *Normalizer) HasEquivalence(component string) bool {
	if n == nil {
		return false
	}
	_, ok := n.alias[strings.TrimSpace(component)]
	return ok
}

// Snapshot is the loaded, normalized, indexed inventory state used by the
// auditor and the incremental engine.
type Snapshot struct {
	Name     string
	Roots    []string
	Norm     *Normalizer
	Nodes    map[string]*Instance
	Order    []string
	Edges    []*Edge
	Fixes    []Repair
	Groups   map[string]BindingGroupSpec
	Revision *RevisionSpec
	Warnings []string

	// fixed[component] = set of normalized verified-repair keys.
	fixed map[string]map[string]bool
}

// LoadInventoryFile reads and decodes an inventory JSON file.
func LoadInventoryFile(path string) (*Inventory, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read inventory %q: %w", path, err)
	}
	var inv Inventory
	if err := json.Unmarshal(b, &inv); err != nil {
		return nil, fmt.Errorf("parse inventory %q: %w", path, err)
	}
	return &inv, nil
}

// NewSnapshot builds a Snapshot from an Inventory, materializing the short
// dependency form into edges and validating basic referential integrity.
func NewSnapshot(inv *Inventory) *Snapshot {
	s := &Snapshot{
		Name:     inv.Name,
		Roots:    append([]string(nil), inv.Roots...),
		Norm:     NewNormalizer(inv.Equivalences),
		Nodes:    map[string]*Instance{},
		Groups:   map[string]BindingGroupSpec{},
		Revision: inv.Revision,
		fixed:    map[string]map[string]bool{},
	}
	for _, g := range inv.BindingGroups {
		s.Groups[g.ID] = g
	}

	// Instances first (so dependency edges can be validated).
	for i := range inv.Instances {
		in := inv.Instances[i]
		if strings.TrimSpace(in.ID) == "" {
			s.Warnings = append(s.Warnings, "instance with empty id ignored")
			continue
		}
		if _, dup := s.Nodes[in.ID]; dup {
			s.Warnings = append(s.Warnings, fmt.Sprintf("duplicate instance id %q: last definition wins", in.ID))
		}
		cp := in
		s.Nodes[in.ID] = &cp
		s.Order = append(s.Order, in.ID)
	}

	// Explicit edges.
	for i := range inv.Edges {
		e := inv.Edges[i]
		s.Edges = append(s.Edges, &e)
	}
	// Short-form dependencies (task/sample.json).
	for _, id := range s.Order {
		in := s.Nodes[id]
		for _, dep := range in.Dependencies {
			s.Edges = append(s.Edges, &Edge{From: id, To: dep, Kind: KindBind})
		}
	}

	// Repairs -> normalized fixed-key sets.
	for _, r := range inv.VerifiedRepairs {
		s.Fixes = append(s.Fixes, r)
		raw, ok := r.RawVersion()
		if !ok || strings.TrimSpace(r.Component) == "" {
			s.Warnings = append(s.Warnings, fmt.Sprintf("repair without component/version ignored: %+v", r))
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

	// Referential warnings (dangling references do not crash the audit).
	seenEdge := map[string]bool{}
	for _, e := range s.Edges {
		key := e.From + "->" + e.To + "|" + e.Kind + "|" + e.Name + "|" + e.Group
		if seenEdge[key] {
			continue
		}
		seenEdge[key] = true
		if _, ok := s.Nodes[e.From]; !ok {
			s.Warnings = append(s.Warnings, fmt.Sprintf("edge %s->%s has unknown source %q", e.From, e.To, e.From))
		}
		if _, ok := s.Nodes[e.To]; !ok {
			s.Warnings = append(s.Warnings, fmt.Sprintf("edge %s->%s has unknown target %q", e.From, e.To, e.To))
		}
	}

	// Roots: explicit list wins; otherwise component-less, non-declaration
	// nodes are deployment roots.
	if len(s.Roots) == 0 {
		for _, id := range s.Order {
			in := s.Nodes[id]
			if in.Component == "" && !in.Declared && !isWrapperKind(in.Kind) {
				s.Roots = append(s.Roots, id)
			}
		}
		sort.Strings(s.Roots)
	} else {
		sort.Strings(s.Roots)
		for _, r := range s.Roots {
			if _, ok := s.Nodes[r]; !ok {
				s.Warnings = append(s.Warnings, fmt.Sprintf("root %q does not exist", r))
			}
		}
	}
	return s
}

func isWrapperKind(k string) bool {
	switch k {
	case NodeWrapper, NodeOptionalPack:
		return true
	}
	return false
}

// FixedKeys returns the normalized verified-repair keys for a component.
func (s *Snapshot) FixedKeys(component string) map[string]bool {
	return s.fixed[component]
}

// IsTracked reports whether the component has any confirmed repair.
func (s *Snapshot) IsTracked(component string) bool {
	return len(s.fixed[component]) > 0
}

// NormalizedVersion returns (key, proven).
func (s *Snapshot) NormalizedVersion(in *Instance) (string, bool) {
	raw, ok := in.RawVersion()
	if !ok {
		return "", false
	}
	return s.Norm.Normalize(in.Component, raw), true
}

// IsRevised reports whether the instance is a concrete (non-declaration)
// component instance whose proven normalized version is a confirmed repair.
func (s *Snapshot) IsRevised(in *Instance) bool {
	if in == nil || in.Declared || in.Kind == NodeDeclaration {
		return false
	}
	if in.Component == "" || isWrapperKind(in.Kind) {
		return false
	}
	key, proven := s.NormalizedVersion(in)
	if !proven {
		return false
	}
	return s.fixed[in.Component][key]
}

// edgeFingerprintSig is the per-outgoing-edge signature used by node
// fingerprints (the source id is implied by the node).
func edgeFingerprintSig(e *Edge) string {
	return fmt.Sprintf("%s|%s|%s|%v|%s|%s", e.To, e.EffectiveKind(), e.Name, e.Optional, e.EnabledBy, e.Group)
}

func nodeFingerprint(in *Instance, edgeSigs []string) string {
	raw, _ := in.RawVersion()
	meta := make([]string, 0, len(in.Metadata))
	for k, v := range in.Metadata {
		meta = append(meta, k+"="+v)
	}
	sort.Strings(meta)
	canon := strings.Join([]string{
		in.ID, in.Component, in.Kind, raw,
		strconv.FormatBool(in.Declared), in.Batch,
		strings.Join(meta, ","), strings.Join(edgeSigs, ";"),
	}, "\x00")
	return sha256Hex(canon)[:16]
}

// outgoingEdgeSigs builds (or returns) the sorted outgoing-edge signatures
// for one node by scanning the edge list. Used only for single-node lookups;
// bulk fingerprinting uses outgoingSigMap for linear scaling.
func (s *Snapshot) outgoingEdgeSigs(id string) []string {
	edges := []string{}
	for _, e := range s.Edges {
		if e.From == id {
			edges = append(edges, edgeFingerprintSig(e))
		}
	}
	sort.Strings(edges)
	return edges
}

// Fingerprint computes a stable content fingerprint for an instance identity.
// Reusing an old ID with changed semantic content yields a different
// fingerprint, which drives incremental invalidation.
func (s *Snapshot) Fingerprint(id string) string {
	in := s.Nodes[id]
	if in == nil {
		return "missing"
	}
	if in.Fingerprint != "" {
		return "fp:" + in.Fingerprint
	}
	return nodeFingerprint(in, s.outgoingEdgeSigs(id))
}

// outgoingSigMap indexes outgoing edge signatures by source id in one pass.
func (s *Snapshot) outgoingSigMap() map[string][]string {
	out := map[string][]string{}
	for _, e := range s.Edges {
		out[e.From] = append(out[e.From], edgeFingerprintSig(e))
	}
	for id := range out {
		sort.Strings(out[id])
	}
	return out
}

// SnapshotFingerprint is a stable hash of the whole state (nodes, edges,
// repairs, roots). Linear in nodes+edges.
func (s *Snapshot) SnapshotFingerprint() string {
	type nodeFP struct {
		ID, Component, Kind, Version, Raw string
		Declared                          bool
		Batch                             string
		FP                                string
	}
	outSigs := s.outgoingSigMap()
	nodes := make([]nodeFP, 0, len(s.Order))
	for _, id := range s.Order {
		in := s.Nodes[id]
		raw, _ := in.RawVersion()
		nodes = append(nodes, nodeFP{
			ID: id, Component: in.Component, Kind: in.Kind, Version: in.Version,
			Raw: raw, Declared: in.Declared, Batch: in.Batch,
			FP: nodeFingerprint(in, outSigs[id]),
		})
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
	edges := make([]string, 0, len(s.Edges))
	for _, e := range s.Edges {
		edges = append(edges, fmt.Sprintf("%s->%s|%s|%s|%v|%s|%s", e.From, e.To, e.EffectiveKind(), e.Name, e.Optional, e.EnabledBy, e.Group))
	}
	sort.Strings(edges)
	fixes := []string{}
	for _, r := range s.Fixes {
		raw, _ := r.RawVersion()
		fixes = append(fixes, r.Component+"@"+s.Norm.Normalize(r.Component, raw))
	}
	sort.Strings(fixes)
	b, _ := json.Marshal(struct {
		Nodes []nodeFP `json:"nodes"`
		Edges []string `json:"edges"`
		Fixes []string `json:"fixes"`
		Roots []string `json:"roots"`
	}{nodes, edges, fixes, s.Roots})
	return sha256Hex(string(b))
}
