package audit

import "sort"

// PathStep is one reference edge in a provenance path.
type PathStep struct {
	From      string `json:"from"`
	To        string `json:"to"`
	EdgeKind  string `json:"edgeKind,omitempty"`
	Name      string `json:"name,omitempty"`
	Group     string `json:"group,omitempty"`
	Optional  bool   `json:"optional,omitempty"`
	EnabledBy string `json:"enabledBy,omitempty"`
}

// StepsOf converts edges into JSON-friendly path steps.
func StepsOf(edges []*Edge) []PathStep {
	out := make([]PathStep, 0, len(edges))
	for _, e := range edges {
		out = append(out, PathStep{
			From: e.From, To: e.To, EdgeKind: e.EffectiveKind(),
			Name: e.Name, Group: e.Group, Optional: e.Optional, EnabledBy: e.EnabledBy,
		})
	}
	return out
}

// NodePath returns the node ids of a path: source, ..., target.
func NodePath(edges []*Edge) []string {
	if len(edges) == 0 {
		return nil
	}
	p := []string{edges[0].From}
	for _, e := range edges {
		p = append(p, e.To)
	}
	return p
}

// Index is the adjacency index over a snapshot.
type Index struct {
	snap *Snapshot
	out  map[string][]*Edge
	in   map[string][]*Edge
}

// BuildIndex constructs out/in adjacency. Edges are kept in snapshot order so
// all traversal tie-breaks are deterministic.
func BuildIndex(s *Snapshot) *Index {
	idx := &Index{snap: s, out: map[string][]*Edge{}, in: map[string][]*Edge{}}
	for _, e := range s.Edges {
		idx.out[e.From] = append(idx.out[e.From], e)
		idx.in[e.To] = append(idx.in[e.To], e)
	}
	return idx
}

// Expansion is the cycle-safe forward expansion of one deployment root.
type Expansion struct {
	Root               string
	Reached            map[string]bool
	parent             map[string]*Edge
	pathCache          map[string][]*Edge
	Order              []string
	Walked             []*Edge
	VisitedInstances   int
	EdgeExaminations   int
	DistinctReferences int
}

// WalkedEdges returns the distinct edge records traversed by the expansion.
func (x *Expansion) WalkedEdges() []*Edge { return x.Walked }

// PathTo returns the canonical shortest (then edge-order) path of edges from
// the root to id, or nil when unreachable.
func (x *Expansion) PathTo(id string) []*Edge {
	if x.pathCache == nil {
		return nil
	}
	return x.pathCache[id]
}

// Expand performs a BFS from root using only edges active for that root.
// Cycles are collapsed by the visited set; every node is reached at most once
// and every active outgoing edge of a reached node is examined once.
func (idx *Index) Expand(root string) *Expansion {
	x := &Expansion{
		Root:      root,
		Reached:   map[string]bool{root: true},
		parent:    map[string]*Edge{},
		pathCache: map[string][]*Edge{},
		Order:     []string{root},
	}
	x.pathCache[root] = nil
	queue := []string{root}
	walked := map[*Edge]bool{}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, e := range idx.out[cur] {
			x.EdgeExaminations++
			if !e.ActiveFor(root) {
				continue
			}
			if !walked[e] {
				walked[e] = true
				x.DistinctReferences++
				x.Walked = append(x.Walked, e)
			}
			if _, ok := idx.snap.Nodes[e.To]; !ok {
				// Dangling reference: counted as an examined reference but no
				// node to expand.
				continue
			}
			if x.Reached[e.To] {
				continue
			}
			x.Reached[e.To] = true
			x.parent[e.To] = e
			x.Order = append(x.Order, e.To)
			queue = append(queue, e.To)
		}
	}
	x.VisitedInstances = len(x.Reached)
	// Materialize canonical paths from parent pointers.
	for _, id := range x.Order {
		if id == root {
			continue
		}
		var rev []*Edge
		cur := id
		for {
			e := x.parent[cur]
			if e == nil {
				break
			}
			rev = append(rev, e)
			cur = e.From
			if cur == root {
				break
			}
		}
		// reverse
		for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
			rev[i], rev[j] = rev[j], rev[i]
		}
		x.pathCache[id] = rev
	}
	return x
}

// ReverseCone walks incoming edges backwards from seeds and returns the
// ancestor closure (all nodes that have a directed path to a seed) together
// with the number of incoming edge records inspected. It ignores optional
// activation on purpose: invalidation must be conservative.
func (idx *Index) ReverseCone(seeds []string) (map[string]bool, int) {
	seen := map[string]bool{}
	queue := []string{}
	for _, sd := range seeds {
		if sd == "" || seen[sd] {
			continue
		}
		seen[sd] = true
		queue = append(queue, sd)
	}
	inspections := 0
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, e := range idx.in[cur] {
			inspections++
			if seen[e.From] {
				continue
			}
			seen[e.From] = true
			queue = append(queue, e.From)
		}
	}
	return seen, inspections
}

// SupportCandidate is one concrete revised instance that can back a claim.
type SupportCandidate struct {
	InstanceID string
	Component  string
	VersionKey string
	Path       []*Edge
	Groups     []string
	PathHops   int
}

// FindRevisedSupports BFS-walks concrete dependency references (all edge kinds
// except declare) starting at start and returns every reachable concrete
// revised instance of component. Paths are canonical shortest paths under
// edge order; cycles terminate.
func (idx *Index) FindRevisedSupports(start, component, root string, snap *Snapshot) []SupportCandidate {
	type parentRec struct {
		node string
		edge *Edge
	}
	visited := map[string]bool{start: true}
	parent := map[string]*Edge{}
	queue := []string{start}
	var found []SupportCandidate
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, e := range idx.out[cur] {
			if e.EffectiveKind() == KindDeclare {
				continue
			}
			if !e.ActiveFor(root) {
				continue
			}
			if _, ok := snap.Nodes[e.To]; !ok {
				continue
			}
			if !visited[e.To] {
				visited[e.To] = true
				parent[e.To] = e
				queue = append(queue, e.To)
			}
		}
	}
	// Collect matching revised anchors in sorted id order for determinism.
	ids := make([]string, 0, len(visited))
	for id := range visited {
		ids = append(ids, id)
	}
	sortStrings(ids)
	for _, id := range ids {
		in := snap.Nodes[id]
		if in.Component != component || !snap.IsRevised(in) {
			continue
		}
		// Build path start -> id.
		var rev []*Edge
		cur := id
		for cur != start {
			e := parent[cur]
			if e == nil {
				rev = nil
				break
			}
			rev = append(rev, e)
			cur = e.From
		}
		if rev == nil && id != start {
			continue
		}
		for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
			rev[i], rev[j] = rev[j], rev[i]
		}
		groups := []string{}
		gseen := map[string]bool{}
		for _, e := range rev {
			if e.Group != "" && !gseen[e.Group] {
				gseen[e.Group] = true
				groups = append(groups, e.Group)
			}
		}
		sort.Strings(groups)
		key, _ := snap.NormalizedVersion(in)
		found = append(found, SupportCandidate{
			InstanceID: id, Component: component, VersionKey: key,
			Path: rev, Groups: groups, PathHops: len(rev),
		})
	}
	// Deterministic candidate order: fewest hops, then id.
	sort.SliceStable(found, func(i, j int) bool {
		if found[i].PathHops != found[j].PathHops {
			return found[i].PathHops < found[j].PathHops
		}
		return found[i].InstanceID < found[j].InstanceID
	})
	return found
}

func sortStrings(in []string) {
	sort.Strings(in)
}
