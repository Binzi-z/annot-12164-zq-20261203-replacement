package audit

import (
	"fmt"
	"sort"
)

// Classification reasons (stable vocabulary used by diff explanations too).
const (
	ReasonConcreteUnfixed   = "concrete instance version is proven but not in the confirmed repair table"
	ReasonVersionUnprovable = "instance has no usable version/revision metadata"
	ReasonDeclNoSupport     = "wrapper declaration has no reachable concrete revised instance"
)

// RootResult is the per-deployment evaluation cached by the incremental engine.
type RootResult struct {
	Root         string
	Expansion    *Expansion
	Findings     []Finding
	Unprovable   []Unprovable
	Certificates []*Certificate
	Visited      int
	RefsExamined int
}

// FullAudit expands every root from scratch and returns the complete report.
func FullAudit(s *Snapshot) *Report {
	idx := BuildIndex(s)
	results := make([]*RootResult, 0, len(s.Roots))
	for _, root := range s.Roots {
		results = append(results, EvaluateRoot(s, idx, root))
	}
	return AssembleReport(s, results)
}

func certsToValues(cs []*Certificate) []Certificate {
	out := make([]Certificate, 0, len(cs))
	for _, c := range cs {
		out = append(out, *c)
	}
	return out
}

// EvaluateRoot performs the complete expansion and classification for one
// deployment root.
func EvaluateRoot(s *Snapshot, idx *Index, root string) *RootResult {
	exp := idx.Expand(root)
	res := &RootResult{Root: root, Expansion: exp, Visited: exp.VisitedInstances, RefsExamined: exp.EdgeExaminations}

	// Deterministic sighting order follows BFS discovery.
	for _, nodeID := range exp.Order {
		if nodeID == root {
			continue
		}
		in := s.Nodes[nodeID]
		if in == nil {
			continue // dangling target; warning already recorded at load
		}
		pathEdges := exp.PathTo(nodeID)
		pathSteps := StepsOf(pathEdges)
		inEdge := pathEdges[len(pathEdges)-1] // edge that first reached nodeID

		isDecl := in.Declared || in.Kind == NodeDeclaration
		if isDecl {
			evaluateDeclaration(s, idx, root, in, nodeID, pathSteps, inEdge, res)
			continue
		}

		// Context / wrapper nodes are traversed but never classified as
		// vulnerable component instances.
		if in.Component == "" || isWrapperKind(in.Kind) {
			continue
		}

		// Concrete component instance.
		key, proven := s.NormalizedVersion(in)
		if !proven {
			// Missing/unusable version metadata: listed separately and never
			// certified, because the version cannot be proven.
			res.Unprovable = append(res.Unprovable, Unprovable{
				Key:          "unprovable|" + root + "|" + nodeID,
				Deployment:   root,
				NodeID:       nodeID,
				Component:    in.Component,
				BindingGroup: inEdge.Group,
				Path:         pathSteps,
				Reason:       ReasonVersionUnprovable,
			})
			continue
		}
		// The confirmed-repair table is the reference for "fixed": a proven
		// version that does not normalize to an active repair key is a
		// missing-fix item even when the component currently has no table
		// entry (a withdrawal of the last repair must stay visible).
		if s.IsRevised(in) {
			// Actual revised instance: a safe anchor and harmless bound artifact.
			continue
		}
		res.Findings = append(res.Findings, Finding{
			Key:               "missing|" + root + "|" + nodeID,
			Deployment:        root,
			NodeID:            nodeID,
			Component:         in.Component,
			RawVersion:        rawToken(in),
			NormalizedVersion: key,
			Kind:              "concrete-binding",
			ViaDeclaration:    false,
			BindingName:       inEdge.Name,
			BindingGroup:      inEdge.Group,
			Optional:          inEdge.Optional,
			EnabledBy:         inEdge.EnabledBy,
			Path:              pathSteps,
			Reason:            ReasonConcreteUnfixed,
		})
	}
	return res
}

func rawToken(in *Instance) string {
	raw, _ := in.RawVersion()
	return raw
}

// evaluateDeclaration handles an upstream wrapper declaration claim. The
// claim is covered only when reference edges from its declaring wrapper reach
// a concrete actually-revised instance of the same component.
func evaluateDeclaration(s *Snapshot, idx *Index, root string, decl *Instance, declID string, claimPath []PathStep, claimEdge *Edge, res *RootResult) {
	component := decl.Component
	raw, proven := decl.RawVersion()
	key := s.Norm.Normalize(component, raw)

	// A declaration that itself states a confirmed fixed version is benign.
	if proven && s.FixedKeys(component)[key] {
		return
	}

	wrapperID := claimEdge.From
	candidates := idx.FindRevisedSupports(wrapperID, component, root, s)

	if len(candidates) == 0 {
		res.Findings = append(res.Findings, Finding{
			Key:               "missing|" + root + "|" + declID,
			Deployment:        root,
			NodeID:            declID,
			Component:         component,
			RawVersion:        raw,
			NormalizedVersion: key,
			Kind:              "wrapper-declaration",
			ViaDeclaration:    true,
			Wrapper:           wrapperID,
			BindingName:       claimEdge.Name,
			BindingGroup:      claimEdge.Group,
			Optional:          claimEdge.Optional,
			EnabledBy:         claimEdge.EnabledBy,
			Path:              claimPath,
			Reason:            ReasonDeclNoSupport,
		})
		return
	}

	chosen := SelectMinimalSupports(candidates)
	cert := buildCertificate(s, root, wrapperID, decl, declID, raw, key, claimPath, claimEdge, candidates, chosen)
	res.Certificates = append(res.Certificates, cert)
}

// SelectMinimalSupports returns the minimum-cardinality independent support
// set for a single claim. Any one reachable revised anchor of the claimed
// component independently covers the claim, so the minimal set has size one;
// ties break by shortest path then instance id (candidates are already
// ordered that way). The set-cover shape is kept generic so a certificate
// carrying multiple demands could reuse it.
func SelectMinimalSupports(candidates []SupportCandidate) []Support {
	if len(candidates) == 0 {
		return nil
	}
	best := candidates[0]
	return []Support{toSupport(best)}
}

func toSupport(c SupportCandidate) Support {
	return Support{
		InstanceID:    c.InstanceID,
		Component:     c.Component,
		Version:       c.VersionKey,
		Path:          StepsOf(c.Path),
		NodePath:      NodePath(c.Path),
		BindingGroups: append([]string(nil), c.Groups...),
		PathHops:      c.PathHops,
	}
}

func buildCertificate(s *Snapshot, root, wrapperID string, decl *Instance, declID, raw, key string, claimPath []PathStep, claimEdge *Edge, candidates []SupportCandidate, chosen []Support) *Certificate {
	id := "cert|" + root + "|" + declID
	candVals := make([]Support, 0, len(candidates))
	for _, c := range candidates {
		candVals = append(candVals, toSupport(c))
	}
	supportIDs := make([]string, 0, len(chosen))
	groups := map[string]bool{}
	for _, sp := range chosen {
		supportIDs = append(supportIDs, sp.InstanceID)
		for _, g := range sp.BindingGroups {
			groups[g] = true
		}
	}
	groupList := sortedKeys(groups)

	depends := []RepairRef{}
	for k := range s.FixedKeys(decl.Component) {
		depends = append(depends, RepairRef{Component: decl.Component, Version: k})
	}
	sort.Slice(depends, func(i, j int) bool {
		if depends[i].Component != depends[j].Component {
			return depends[i].Component < depends[j].Component
		}
		return depends[i].Version < depends[j].Version
	})

	cert := &Certificate{
		ID:               id,
		Status:           CertValid,
		Deployment:       root,
		Wrapper:          wrapperID,
		ClaimNode:        declID,
		Component:        decl.Component,
		ClaimedRaw:       raw,
		ClaimedKey:       key,
		ClaimPath:        claimPath,
		ClaimEdge:        StepsOf([]*Edge{claimEdge})[0],
		Supports:         chosen,
		Candidates:       candVals,
		SupportIDs:       supportIDs,
		BindingGroups:    groupList,
		DependsOnRepairs: depends,
	}
	cert.Signature = ComputeCertSignature(cert)
	return cert
}

// ComputeCertSignature hashes only the certificate's own semantic content:
// claim identity/version/path, selected supports with their traced paths,
// and the active repair keys for the claimed component. A repair withdrawal
// for another component or an unrelated graph change leaves it unchanged.
func ComputeCertSignature(c *Certificate) string {
	return signatureOf(struct {
		ID            string      `json:"id"`
		Deployment    string      `json:"deployment"`
		Wrapper       string      `json:"wrapper"`
		ClaimNode     string      `json:"claimNode"`
		Component     string      `json:"component"`
		ClaimedKey    string      `json:"claimedKey"`
		ClaimNodePath []string    `json:"claimNodePath"`
		ClaimEdgeKey  string      `json:"claimEdgeKey"`
		Supports      []Support   `json:"supports"`
		RepairKeys    []RepairRef `json:"repairKeys"`
	}{
		ID: c.ID, Deployment: c.Deployment, Wrapper: c.Wrapper,
		ClaimNode: c.ClaimNode, Component: c.Component, ClaimedKey: c.ClaimedKey,
		ClaimNodePath: nodePathFromSteps(c.ClaimPath),
		ClaimEdgeKey:  edgeKeyFromStep(c.ClaimEdge),
		Supports:      c.Supports,
		RepairKeys:    c.DependsOnRepairs,
	})
}

func nodePathFromSteps(steps []PathStep) []string {
	if len(steps) == 0 {
		return nil
	}
	p := []string{steps[0].From}
	for _, st := range steps {
		p = append(p, st.To)
	}
	return p
}

func edgeKeyFromStep(st PathStep) string {
	return fmt.Sprintf("%s->%s|%s|%s|%s|%v|%s", st.From, st.To, st.EdgeKind, st.Name, st.Group, st.Optional, st.EnabledBy)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
