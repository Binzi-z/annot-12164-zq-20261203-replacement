package audit

import (
	"fmt"
	"sort"
	"strings"
)

// supportUsage is one certificate's use of a selected support instance.
type supportUsage struct {
	cert   *Certificate
	groups []string
}

// BuildSupportPlan derives the minimal independent support sets and the
// non-shareable binding-group conflicts across all valid certificates.
func BuildSupportPlan(s *Snapshot, certs []*Certificate) *SupportPlan {
	plan := &SupportPlan{
		BindingGroups:         buildGroupInfos(s),
		CertificateSets:       []CertSupportSet{},
		Conflicts:             []SupportConflict{},
		NonShareableGroups:    []GroupPair{},
		GlobalIndependentSets: []GlobalSupportSet{},
	}

	certByID := map[string]*Certificate{}
	for _, c := range certs {
		certByID[c.ID] = c
		plan.CertificateSets = append(plan.CertificateSets, CertSupportSet{
			CertID:            c.ID,
			Deployment:        c.Deployment,
			ClaimNode:         c.ClaimNode,
			Component:         c.Component,
			MinimalSupportIDs: append([]string(nil), c.SupportIDs...),
			CandidateCount:    len(c.Candidates),
			GroupsUsed:        append([]string(nil), c.BindingGroups...),
		})
	}
	sort.Slice(plan.CertificateSets, func(i, j int) bool {
		return plan.CertificateSets[i].CertID < plan.CertificateSets[j].CertID
	})

	// usage of each selected support instance across certificates.
	usages := map[string][]supportUsage{}
	for _, c := range certs {
		for _, sp := range c.Supports {
			usages[sp.InstanceID] = append(usages[sp.InstanceID], supportUsage{cert: c, groups: append([]string(nil), sp.BindingGroups...)})
		}
	}

	conflictSupports := []string{}
	for sup := range usages {
		if len(usages[sup]) >= 2 {
			conflictSupports = append(conflictSupports, sup)
		}
	}
	sort.Strings(conflictSupports)

	for _, sup := range conflictSupports {
		uu := usages[sup]
		pairSet := map[string]GroupPair{}
		for i := 0; i < len(uu); i++ {
			for j := i + 1; j < len(uu); j++ {
				for _, ga := range uu[i].groups {
					for _, gb := range uu[j].groups {
						if groupsNonShareable(s, ga, gb) {
							key := pairKey(ga, gb)
							pairSet[key] = GroupPair{
								A: ga, B: gb, SupportInstance: sup,
								Reason: groupConflictReason(s, ga, gb),
							}
						}
					}
				}
			}
		}
		if len(pairSet) == 0 {
			continue
		}
		pairs := make([]GroupPair, 0, len(pairSet))
		for _, p := range pairSet {
			pairs = append(pairs, p)
			plan.NonShareableGroups = append(plan.NonShareableGroups, p)
		}
		sort.Slice(pairs, func(i, j int) bool {
			if pairs[i].A != pairs[j].A {
				return pairs[i].A < pairs[j].A
			}
			return pairs[i].B < pairs[j].B
		})

		ids := []string{}
		deps := []string{}
		certIDSet := map[string]bool{}
		for _, u := range uu {
			if !certIDSet[u.cert.ID] {
				certIDSet[u.cert.ID] = true
				ids = append(ids, u.cert.ID)
			}
			deps = append(deps, u.cert.Deployment)
		}
		sort.Strings(ids)
		sort.Strings(deps)
		deps = uniqueSorted(deps)

		conflict := SupportConflict{
			SupportInstance: sup,
			CertificateIDs:  ids,
			Deployments:     deps,
			GroupPairs:      pairs,
		}

		// Conflict-aware allocation: give each participating certificate an
		// independent anchor when an alternative candidate exists whose path
		// groups do not form a non-shareable pair with the peers.
		finalSupport := map[string]string{} // certID -> chosen support id
		for _, u := range uu {
			finalSupport[u.cert.ID] = sup
		}
		order := append([]string(nil), ids...)
		sort.Strings(order)
		resolved := true
		var notes []string
		for _, cid := range order {
			c := certByID[cid]
			if len(c.Supports) == 0 || c.Supports[0].InstanceID != sup {
				continue
			}
			alt := findIndependentAlternative(s, c, sup, uu)
			if alt == nil {
				resolved = false
				notes = append(notes, fmt.Sprintf("%s 无替代修订实例，仍只能共用 %s", cid, sup))
				continue
			}
			finalSupport[cid] = alt.InstanceID
			notes = append(notes, fmt.Sprintf("%s 改选独立支撑 %s（路径组 %s），不再与其他证书共用 %s",
				cid, alt.InstanceID, strings.Join(alt.BindingGroups, ","), sup))
		}
		indepSet := map[string]bool{}
		for _, cid := range ids {
			indepSet[finalSupport[cid]] = true
		}
		conflict.IndependentSet = sortedKeys(indepSet)
		// Sharing is eliminated only when every involved certificate lands on
		// a distinct support instance.
		if len(conflict.IndependentSet) == len(ids) {
			resolved = true
		} else {
			resolved = false
		}
		conflict.Resolved = resolved
		conflict.Resolution = strings.Join(notes, "; ")
		plan.Conflicts = append(plan.Conflicts, conflict)

		plan.GlobalIndependentSets = append(plan.GlobalIndependentSets, GlobalSupportSet{
			Scope:          "conflict-cluster:" + sup,
			CertificateIDs: ids,
			SupportIDs:     conflict.IndependentSet,
			Reason:         "support conflict over " + sup + ": non-shareable binding groups require distinct independent support instances",
		})
	}
	sort.Slice(plan.Conflicts, func(i, j int) bool { return plan.Conflicts[i].SupportInstance < plan.Conflicts[j].SupportInstance })
	sort.Slice(plan.NonShareableGroups, func(i, j int) bool {
		if plan.NonShareableGroups[i].A != plan.NonShareableGroups[j].A {
			return plan.NonShareableGroups[i].A < plan.NonShareableGroups[j].A
		}
		return plan.NonShareableGroups[i].B < plan.NonShareableGroups[j].B
	})

	// Wrapper-scoped minimal independent sets: union of selected supports of
	// all certificates emitted by the same declaring wrapper. Different
	// claimed components cannot substitute for one another, so each demands
	// its own indispensable revised instance.
	byWrapper := map[string][]*Certificate{}
	for _, c := range certs {
		byWrapper[c.Wrapper] = append(byWrapper[c.Wrapper], c)
	}
	wrappers := make([]string, 0, len(byWrapper))
	for w := range byWrapper {
		wrappers = append(wrappers, w)
	}
	sort.Strings(wrappers)
	for _, w := range wrappers {
		wc := byWrapper[w]
		set := map[string]bool{}
		cids := []string{}
		comps := map[string]bool{}
		for _, c := range wc {
			cids = append(cids, c.ID)
			comps[c.Component] = true
			for _, sp := range c.Supports {
				set[sp.InstanceID] = true
			}
		}
		sort.Strings(cids)
		plan.GlobalIndependentSets = append(plan.GlobalIndependentSets, GlobalSupportSet{
			Scope:          "wrapper:" + w,
			CertificateIDs: uniqueSorted(cids),
			SupportIDs:     sortedKeys(set),
			Reason:         "shared wrapper layer declares " + strings.Join(sortedKeys(comps), "/") + "; one independent revised anchor per claimed component",
		})
	}
	sort.SliceStable(plan.GlobalIndependentSets, func(i, j int) bool {
		return plan.GlobalIndependentSets[i].Scope < plan.GlobalIndependentSets[j].Scope
	})
	return plan
}

// altCandidate is a candidate support with its groups.
type altCandidate struct {
	InstanceID    string
	BindingGroups []string
}

func findIndependentAlternative(s *Snapshot, c *Certificate, sharedSup string, peers []supportUsage) *altCandidate {
	for _, cand := range c.Candidates {
		if cand.InstanceID == sharedSup {
			continue
		}
		// The alternative path must not form a non-shareable group pair with
		// any peer's selected path groups.
		ok := true
		for _, u := range peers {
			if u.cert.ID == c.ID {
				continue
			}
			for _, cg := range cand.BindingGroups {
				for _, pg := range u.groups {
					if groupsNonShareable(s, cg, pg) {
						ok = false
					}
				}
			}
		}
		if ok {
			return &altCandidate{InstanceID: cand.InstanceID, BindingGroups: append([]string(nil), cand.BindingGroups...)}
		}
	}
	return nil
}

func buildGroupInfos(s *Snapshot) []BindingGroupInfo {
	info := map[string]*BindingGroupInfo{}
	get := func(id string) *BindingGroupInfo {
		g, ok := info[id]
		if !ok {
			g = &BindingGroupInfo{ID: id}
			if spec, has := s.Groups[id]; has {
				g.Exclusive = spec.Exclusive
				g.ConflictsWith = append([]string(nil), spec.ConflictsWith...)
				g.Note = spec.Note
			}
			info[id] = g
		}
		return g
	}
	for _, e := range s.Edges {
		if e.Group == "" {
			continue
		}
		g := get(e.Group)
		g.EdgeCount++
		if e.To != "" {
			g.Instances = append(g.Instances, e.To)
		}
		if e.EnabledBy != "" {
			g.EnabledBy = append(g.EnabledBy, e.EnabledBy)
		}
	}
	out := make([]BindingGroupInfo, 0, len(info))
	for _, g := range info {
		g.Instances = uniqueSorted(g.Instances)
		g.EnabledBy = uniqueSorted(g.EnabledBy)
		g.ConflictsWith = uniqueSorted(g.ConflictsWith)
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func groupsNonShareable(s *Snapshot, a, b string) bool {
	if a == "" || b == "" || a == b {
		return false
	}
	if ga, ok := s.Groups[a]; ok {
		if containsString(ga.ConflictsWith, b) {
			return true
		}
		if ga.Exclusive && containsString(ga.ConflictsWith, b) {
			return true
		}
	}
	if gb, ok := s.Groups[b]; ok {
		if containsString(gb.ConflictsWith, a) {
			return true
		}
	}
	return false
}

func groupConflictReason(s *Snapshot, a, b string) string {
	if ga, ok := s.Groups[a]; ok && (ga.Exclusive || containsString(ga.ConflictsWith, b)) {
		return "binding group " + a + " is declared exclusive/conflicting with " + b + " and cannot share one support instance"
	}
	if _, ok := s.Groups[b]; ok {
		return "binding group " + b + " is declared exclusive/conflicting with " + a + " and cannot share one support instance"
	}
	return "binding groups " + a + " and " + b + " cannot share the support instance"
}

func pairKey(a, b string) string {
	if a > b {
		a, b = b, a
	}
	return a + "||" + b
}

func containsString(in []string, v string) bool {
	for _, x := range in {
		if x == v {
			return true
		}
	}
	return false
}

func uniqueSorted(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, x := range in {
		if x == "" || seen[x] {
			continue
		}
		seen[x] = true
		out = append(out, x)
	}
	sort.Strings(out)
	return out
}
