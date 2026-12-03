package audit

import (
	"fmt"
	"sort"
	"strings"
)

// Diff reason codes.
const (
	ReasonAddNewBinding       = "new-binding"
	ReasonAddNewDeclaration   = "new-wrapper-declaration"
	ReasonAddVersionRegressed = "version-regressed"
	ReasonAddRepairWithdrawn  = "repair-withdrawn"
	ReasonAddCertRevoked      = "certificate-revoked"
	ReasonAddOptionalEnabled  = "optional-binding-enabled"
	ReasonAddMetadataMissing  = "version-metadata-missing"
	ReasonAddOther            = "inventory-change"

	ReasonResolveBindingRemoved   = "binding-removed"
	ReasonResolveNodeRemoved      = "instance-removed"
	ReasonResolveVersionFixed     = "version-became-fixed"
	ReasonResolveRepairAdded      = "repair-added"
	ReasonResolveCertIssued       = "certificate-issued"
	ReasonResolveOptionalDisabled = "optional-binding-disabled"
	ReasonResolveMetadataProvided = "version-metadata-provided"
	ReasonResolveOther            = "inventory-change-resolved"

	CertChangeIssued   = "issued"
	CertChangeRevoked  = "revoked"
	CertChangeReSigned = "resigned"
)

// InventoryChanges summarizes structural/table differences between snapshots.
type InventoryChanges struct {
	NodesAdded         []string     `json:"nodesAdded"`
	NodesRemoved       []string     `json:"nodesRemoved"`
	NodesChanged       []NodeChange `json:"nodesChanged"`
	EdgesAdded         []string     `json:"edgesAdded"`
	EdgesRemoved       []string     `json:"edgesRemoved"`
	FixesAdded         []string     `json:"fixesAdded"`
	FixesRemoved       []string     `json:"fixesRemoved"`
	EquivalenceChanged bool         `json:"equivalenceChanged"`
}

// NodeChange describes a reused instance identity whose content changed.
type NodeChange struct {
	ID             string `json:"id"`
	OldFingerprint string `json:"oldFingerprint"`
	NewFingerprint string `json:"newFingerprint"`
	OldVersion     string `json:"oldVersion,omitempty"`
	NewVersion     string `json:"newVersion,omitempty"`
	OldBatch       string `json:"oldBatch,omitempty"`
	NewBatch       string `json:"newBatch,omitempty"`
}

// FindingChange explains one missing/unprovable item appearing or disappearing.
type FindingChange struct {
	Direction   string            `json:"direction"` // added | resolved
	Kind        string            `json:"kind"`      // missing | unprovable
	Key         string            `json:"key"`
	Deployment  string            `json:"deployment"`
	NodeID      string            `json:"nodeId"`
	Component   string            `json:"component"`
	Version     string            `json:"version,omitempty"`
	ReasonCode  string            `json:"reasonCode"`
	Explanation string            `json:"explanation"`
	Detail      map[string]string `json:"detail,omitempty"`
}

// CertChange describes certificate lifecycle between two snapshots.
type CertChange struct {
	Direction    string `json:"direction"` // issued | revoked | resigned
	CertID       string `json:"certificateId"`
	Deployment   string `json:"deployment"`
	ClaimNode    string `json:"claimNode"`
	Component    string `json:"component"`
	OldSignature string `json:"oldSignature,omitempty"`
	NewSignature string `json:"newSignature,omitempty"`
	Explanation  string `json:"explanation"`
}

// DiffReport is the two-snapshot difference with human-readable causes.
type DiffReport struct {
	Schema         string           `json:"schema"`
	OldFingerprint string           `json:"oldFingerprint"`
	NewFingerprint string           `json:"newFingerprint"`
	Changes        InventoryChanges `json:"inventoryChanges"`
	Added          []FindingChange  `json:"added"`
	Resolved       []FindingChange  `json:"resolved"`
	CertChanges    []CertChange     `json:"certificateChanges"`
	Summary        DiffSummary      `json:"summary"`
}

// DiffSummary counts.
type DiffSummary struct {
	AddedMissing       int `json:"addedMissing"`
	ResolvedMissing    int `json:"resolvedMissing"`
	AddedUnprovable    int `json:"addedUnprovable"`
	ResolvedUnprovable int `json:"resolvedUnprovable"`
	CertsIssued        int `json:"certsIssued"`
	CertsRevoked       int `json:"certsRevoked"`
	CertsReSigned      int `json:"certsReSigned"`
	NodesChanged       int `json:"nodesChanged"`
}

// DiffInventories builds snapshots from two inventories and diffs them.
func DiffInventories(oldInv, newInv *Inventory) *DiffReport {
	return DiffSnapshots(NewSnapshot(oldInv), NewSnapshot(newInv))
}

// DiffSnapshots computes the difference between two already-loaded snapshots.
func DiffSnapshots(oldS, newS *Snapshot) *DiffReport {
	oldR := FullAudit(oldS)
	newR := FullAudit(newS)
	d := &DiffReport{
		Schema:         SchemaVersion,
		OldFingerprint: oldS.SnapshotFingerprint(),
		NewFingerprint: newS.SnapshotFingerprint(),
		Added:          []FindingChange{},
		Resolved:       []FindingChange{},
		CertChanges:    []CertChange{},
	}
	d.Changes = diffInventory(oldS, newS)

	oldMissing := map[string]Finding{}
	for _, f := range oldR.Missing {
		oldMissing[f.Key] = f
	}
	newMissing := map[string]Finding{}
	for _, f := range newR.Missing {
		newMissing[f.Key] = f
	}
	oldUnknown := map[string]Unprovable{}
	for _, u := range oldR.Unprovable {
		oldUnknown[u.Key] = u
	}
	newUnknown := map[string]Unprovable{}
	for _, u := range newR.Unprovable {
		newUnknown[u.Key] = u
	}
	oldCerts := map[string]Certificate{}
	for _, c := range oldR.Certificates {
		oldCerts[c.ID] = c
	}
	newCerts := map[string]Certificate{}
	for _, c := range newR.Certificates {
		newCerts[c.ID] = c
	}

	// Added missing items.
	for key, nf := range newMissing {
		if _, ok := oldMissing[key]; ok {
			continue
		}
		d.Added = append(d.Added, explainAddedMissing(oldS, newS, oldR, newR, oldCerts, nf, d.Changes))
	}
	// Resolved missing items.
	for key, of := range oldMissing {
		if _, ok := newMissing[key]; ok {
			continue
		}
		d.Resolved = append(d.Resolved, explainResolvedMissing(oldS, newS, oldR, newR, newCerts, of, d.Changes))
	}
	// Added / resolved unprovable.
	for key, nu := range newUnknown {
		if _, ok := oldUnknown[key]; ok {
			continue
		}
		d.Added = append(d.Added, FindingChange{
			Direction: "added", Kind: "unprovable", Key: key,
			Deployment: nu.Deployment, NodeID: nu.NodeID, Component: nu.Component,
			ReasonCode:  ReasonAddMetadataMissing,
			Explanation: fmt.Sprintf("部署 %s 的实例 %s（%s）缺少可用版本/修订元数据，无法证明是否已修复，单独列出。", nu.Deployment, nu.NodeID, nu.Component),
		})
	}
	for key, ou := range oldUnknown {
		if _, ok := newUnknown[key]; ok {
			continue
		}
		d.Resolved = append(d.Resolved, FindingChange{
			Direction: "resolved", Kind: "unprovable", Key: key,
			Deployment: ou.Deployment, NodeID: ou.NodeID, Component: ou.Component,
			ReasonCode:  ReasonResolveMetadataProvided,
			Explanation: fmt.Sprintf("部署 %s 的实例 %s（%s）现已提供可解析版本元数据，离开无法证明列表。", ou.Deployment, ou.NodeID, ou.Component),
		})
	}

	// Certificate lifecycle.
	for id, nc := range newCerts {
		oc, ok := oldCerts[id]
		if !ok {
			d.CertChanges = append(d.CertChanges, CertChange{
				Direction: CertChangeIssued, CertID: id, Deployment: nc.Deployment,
				ClaimNode: nc.ClaimNode, Component: nc.Component, NewSignature: nc.Signature,
				Explanation: fmt.Sprintf("为声明 %s（%s@%s）签发覆盖证书，沿引用到达实际已修订实例 %s。",
					nc.ClaimNode, nc.Component, nc.ClaimedKey, strings.Join(nc.SupportIDs, ",")),
			})
			continue
		}
		if oc.Signature != nc.Signature {
			d.CertChanges = append(d.CertChanges, CertChange{
				Direction: CertChangeReSigned, CertID: id, Deployment: nc.Deployment,
				ClaimNode: nc.ClaimNode, Component: nc.Component,
				OldSignature: oc.Signature, NewSignature: nc.Signature,
				Explanation: fmt.Sprintf("证书 %s 的支撑内容或修复依据发生变化，已重新签字（支撑实例 %s → %s）。",
					id, strings.Join(oc.SupportIDs, ","), strings.Join(nc.SupportIDs, ",")),
			})
		}
	}
	for id, oc := range oldCerts {
		if _, ok := newCerts[id]; ok {
			continue
		}
		reason := explainCertRevoked(oldS, newS, oc)
		d.CertChanges = append(d.CertChanges, CertChange{
			Direction: CertChangeRevoked, CertID: id, Deployment: oc.Deployment,
			ClaimNode: oc.ClaimNode, Component: oc.Component, OldSignature: oc.Signature,
			Explanation: fmt.Sprintf("证书 %s 被撤销：%s 仅撤去依赖它的覆盖，其他证书不受影响。", id, reason),
		})
	}

	sortChanges(d)
	d.Summary = DiffSummary{
		AddedMissing:       countKind(d.Added, "added", "missing"),
		ResolvedMissing:    countKind(d.Resolved, "resolved", "missing"),
		AddedUnprovable:    countKind(d.Added, "added", "unprovable"),
		ResolvedUnprovable: countKind(d.Resolved, "resolved", "unprovable"),
		CertsIssued:        countCert(d.CertChanges, CertChangeIssued),
		CertsRevoked:       countCert(d.CertChanges, CertChangeRevoked),
		CertsReSigned:      countCert(d.CertChanges, CertChangeReSigned),
		NodesChanged:       len(d.Changes.NodesChanged),
	}
	return d
}

func countKind(cs []FindingChange, dir, kind string) int {
	n := 0
	for _, c := range cs {
		if c.Direction == dir && c.Kind == kind {
			n++
		}
	}
	return n
}

func countCert(cs []CertChange, dir string) int {
	n := 0
	for _, c := range cs {
		if c.Direction == dir {
			n++
		}
	}
	return n
}

func diffInventory(oldS, newS *Snapshot) InventoryChanges {
	ch := InventoryChanges{
		NodesAdded: []string{}, NodesRemoved: []string{}, NodesChanged: []NodeChange{},
		EdgesAdded: []string{}, EdgesRemoved: []string{},
		FixesAdded: []string{}, FixesRemoved: []string{},
	}
	oldNodes := map[string]bool{}
	for _, id := range oldS.Order {
		oldNodes[id] = true
		if _, ok := newS.Nodes[id]; !ok {
			ch.NodesRemoved = append(ch.NodesRemoved, id)
			continue
		}
		of := oldS.Fingerprint(id)
		nf := newS.Fingerprint(id)
		if of != nf {
			oi := oldS.Nodes[id]
			ni := newS.Nodes[id]
			ov, _ := oi.RawVersion()
			nv, _ := ni.RawVersion()
			ch.NodesChanged = append(ch.NodesChanged, NodeChange{
				ID: id, OldFingerprint: of, NewFingerprint: nf,
				OldVersion: ov, NewVersion: nv, OldBatch: oi.Batch, NewBatch: ni.Batch,
			})
		}
	}
	for _, id := range newS.Order {
		if !oldNodes[id] {
			ch.NodesAdded = append(ch.NodesAdded, id)
		}
	}
	sort.Strings(ch.NodesAdded)
	sort.Strings(ch.NodesRemoved)
	sort.Slice(ch.NodesChanged, func(i, j int) bool { return ch.NodesChanged[i].ID < ch.NodesChanged[j].ID })

	oldEdges := map[string]bool{}
	for _, e := range oldS.Edges {
		oldEdges[edgeSig(e)] = true
	}
	newEdges := map[string]bool{}
	for _, e := range newS.Edges {
		sig := edgeSig(e)
		newEdges[sig] = true
		if !oldEdges[sig] {
			ch.EdgesAdded = append(ch.EdgesAdded, sig)
		}
	}
	for _, e := range oldS.Edges {
		sig := edgeSig(e)
		if !newEdges[sig] {
			ch.EdgesRemoved = append(ch.EdgesRemoved, sig)
		}
	}
	sort.Strings(ch.EdgesAdded)
	sort.Strings(ch.EdgesRemoved)

	oldFix := map[string]bool{}
	for _, r := range oldS.Fixes {
		raw, _ := r.RawVersion()
		oldFix[r.Component+"@"+oldS.Norm.Normalize(r.Component, raw)] = true
	}
	newFix := map[string]bool{}
	for _, r := range newS.Fixes {
		raw, _ := r.RawVersion()
		k := r.Component + "@" + newS.Norm.Normalize(r.Component, raw)
		newFix[k] = true
		if !oldFix[k] {
			ch.FixesAdded = append(ch.FixesAdded, k)
		}
	}
	for k := range oldFix {
		if !newFix[k] {
			ch.FixesRemoved = append(ch.FixesRemoved, k)
		}
	}
	sort.Strings(ch.FixesAdded)
	sort.Strings(ch.FixesRemoved)

	ch.EquivalenceChanged = !equivEqual(oldS, newS)
	return ch
}

func edgeSig(e *Edge) string {
	return fmt.Sprintf("%s->%s|%s|%s|%v|%s|%s", e.From, e.To, e.EffectiveKind(), e.Name, e.Optional, e.EnabledBy, e.Group)
}

func equivEqual(a, b *Snapshot) bool {
	// Compare the normalized alias tables indirectly via canonical JSON of the
	// original equivalences is not retained; compare normalization behavior on
	// all raw tokens present in either snapshot plus common tokens.
	tokens := map[string]bool{}
	for _, s := range []*Snapshot{a, b} {
		for _, in := range s.Nodes {
			if raw, ok := in.RawVersion(); ok {
				tokens[in.Component+"\x00"+raw] = true
			}
		}
		for _, r := range s.Fixes {
			if raw, ok := r.RawVersion(); ok {
				tokens[r.Component+"\x00"+raw] = true
			}
		}
	}
	for t := range tokens {
		parts := strings.SplitN(t, "\x00", 2)
		if a.Norm.Normalize(parts[0], parts[1]) != b.Norm.Normalize(parts[0], parts[1]) {
			return false
		}
	}
	return true
}

func explainAddedMissing(oldS, newS *Snapshot, oldR, newR *Report, oldCerts map[string]Certificate, nf Finding, ch InventoryChanges) FindingChange {
	fc := FindingChange{
		Direction: "added", Kind: "missing", Key: nf.Key,
		Deployment: nf.Deployment, NodeID: nf.NodeID, Component: nf.Component,
		Version: nf.NormalizedVersion,
		Detail:  map[string]string{},
	}
	oid := nf.NodeID
	_, nodeNew := newS.Nodes[oid]
	_, nodeOld := oldS.Nodes[oid]
	change := nodeChange(ch, oid)

	// Certificate revocation path (declaration claim that used to be covered).
	certID := "cert|" + nf.Deployment + "|" + oid
	if oc, wasCert := oldCerts[certID]; wasCert {
		fc.ReasonCode = ReasonAddCertRevoked
		why := explainCertRevoked(oldS, newS, oc)
		fc.Explanation = fmt.Sprintf("缺项新增：部署 %s 的包装声明 %s（%s@%s）原由证书 %s 覆盖；该证书依赖的实际修订支撑失效（%s），覆盖被撤销后声明重新成为缺项。",
			nf.Deployment, oid, nf.Component, nf.NormalizedVersion, certID, why)
		fc.Detail["oldCertificate"] = certID
		return fc
	}

	if nf.ViaDeclaration {
		if !nodeOld && nodeNew {
			fc.ReasonCode = ReasonAddNewDeclaration
			fc.Explanation = fmt.Sprintf("缺项新增：新清单中部署 %s 经上游包装 %s 引入声明节点 %s（%s@%s），且沿引用找不到实际已修订实例。",
				nf.Deployment, nf.Wrapper, oid, nf.Component, nf.NormalizedVersion)
			return fc
		}
		if change != nil && change.OldVersion != change.NewVersion {
			fc.ReasonCode = ReasonAddVersionRegressed
			fc.Explanation = fmt.Sprintf("缺项新增：声明 %s 的版本由 %s 变为 %s（归并键 %s），落入未修复集合且无有效支撑。", oid, change.OldVersion, change.NewVersion, nf.NormalizedVersion)
			return fc
		}
		if containsString(ch.FixesRemoved, nf.Component+"@"+nf.NormalizedVersion) {
			fc.ReasonCode = ReasonAddRepairWithdrawn
			fc.Explanation = fmt.Sprintf("缺项新增：维护者确认的修复 %s@%s 被撤回，包装声明 %s 失去保护且无其他修订支撑。", nf.Component, nf.NormalizedVersion, oid)
			return fc
		}
		fc.ReasonCode = ReasonAddOther
		fc.Explanation = fmt.Sprintf("缺项新增：部署 %s 的包装声明 %s（%s@%s）在新清单中不再有有效证书覆盖。", nf.Deployment, oid, nf.Component, nf.NormalizedVersion)
		return fc
	}

	// Concrete binding.
	if !nodeOld && nodeNew {
		fc.ReasonCode = ReasonAddNewBinding
		fc.Explanation = fmt.Sprintf("缺项新增：新清单中部署 %s 新绑定实例 %s（%s@%s，%s），该版本不在已确认修复表中。",
			nf.Deployment, oid, nf.Component, nf.NormalizedVersion, bindingDesc(nf))
		return fc
	}
	if change != nil && change.OldVersion != change.NewVersion {
		fc.ReasonCode = ReasonAddVersionRegressed
		fc.Explanation = fmt.Sprintf("缺项新增：复用旧实例标识 %s 的批次把版本从 %s 改为 %s（归一化 %s），新版本未获修复。",
			oid, change.OldVersion, change.NewVersion, nf.NormalizedVersion)
		fc.Detail["reusedId"] = oid
		return fc
	}
	if containsString(ch.FixesRemoved, nf.Component+"@"+nf.NormalizedVersion) {
		fc.ReasonCode = ReasonAddRepairWithdrawn
		fc.Explanation = fmt.Sprintf("缺项新增：已确认修复 %s@%s 被撤回（证据实例可能为 %s），部署 %s 对 %s 的绑定重新成为缺项。",
			nf.Component, nf.NormalizedVersion, repairSource(oldS, nf.Component, nf.NormalizedVersion), nf.Deployment, oid)
		return fc
	}
	if nf.Optional {
		fc.ReasonCode = ReasonAddOptionalEnabled
		fc.Explanation = fmt.Sprintf("缺项新增：可选绑定 %s（组 %s，启用方 %s）在新清单中对部署 %s 生效，引入未修复实例 %s@%s。",
			nf.BindingName, nf.BindingGroup, nf.EnabledBy, nf.Deployment, oid, nf.NormalizedVersion)
		return fc
	}
	if edgeAddedForNode(ch, oid) {
		fc.ReasonCode = ReasonAddNewBinding
		fc.Explanation = fmt.Sprintf("缺项新增：关系变化使部署 %s 新引用实例 %s（%s@%s）。", nf.Deployment, oid, nf.Component, nf.NormalizedVersion)
		return fc
	}
	fc.ReasonCode = ReasonAddOther
	fc.Explanation = fmt.Sprintf("缺项新增：部署 %s 的绑定实例 %s（%s@%s）在两次清单间变为未修复状态。", nf.Deployment, oid, nf.Component, nf.NormalizedVersion)
	return fc
}

func explainResolvedMissing(oldS, newS *Snapshot, oldR, newR *Report, newCerts map[string]Certificate, of Finding, ch InventoryChanges) FindingChange {
	fc := FindingChange{
		Direction: "resolved", Kind: "missing", Key: of.Key,
		Deployment: of.Deployment, NodeID: of.NodeID, Component: of.Component,
		Version: of.NormalizedVersion, Detail: map[string]string{},
	}
	oid := of.NodeID
	_, nodeNew := newS.Nodes[oid]
	_, nodeOld := oldS.Nodes[oid]
	change := nodeChange(ch, oid)

	certID := "cert|" + of.Deployment + "|" + oid
	if nc, hasCert := newCerts[certID]; hasCert {
		fc.ReasonCode = ReasonResolveCertIssued
		fc.Explanation = fmt.Sprintf("缺项解除：包装声明 %s（%s@%s）现由证书 %s 覆盖，沿依赖引用到达实际已修订实例 %s（路径 %d 跳）。",
			oid, of.Component, of.NormalizedVersion, certID, strings.Join(nc.SupportIDs, ","), firstHops(nc))
		return fc
	}

	if of.ViaDeclaration {
		if !nodeNew && nodeOld {
			fc.ReasonCode = ReasonResolveBindingRemoved
			fc.Explanation = fmt.Sprintf("缺项解除：上游包装声明节点 %s 已从清单移除。", oid)
			return fc
		}
		if change != nil && change.OldVersion != change.NewVersion && newS.IsRevised(newS.Nodes[oid]) {
			fc.ReasonCode = ReasonResolveVersionFixed
			fc.Explanation = fmt.Sprintf("缺项解除：声明 %s 的版本更新为 %s，归并后命中已确认修复。", oid, change.NewVersion)
			return fc
		}
		if containsString(ch.FixesAdded, of.Component+"@"+of.NormalizedVersion) {
			fc.ReasonCode = ReasonResolveRepairAdded
			fc.Explanation = fmt.Sprintf("缺项解除：维护者新增确认修复 %s@%s，声明版本获得保护。", of.Component, of.NormalizedVersion)
			return fc
		}
		fc.ReasonCode = ReasonResolveOther
		fc.Explanation = fmt.Sprintf("缺项解除：声明 %s（%s@%s）在新清单中已不再被判定为缺项。", oid, of.Component, of.NormalizedVersion)
		return fc
	}

	if !nodeNew && nodeOld {
		fc.ReasonCode = ReasonResolveNodeRemoved
		fc.Explanation = fmt.Sprintf("缺项解除：实例 %s（%s@%s）已从清单删除，部署 %s 不再绑定它。", oid, of.Component, of.NormalizedVersion, of.Deployment)
		return fc
	}
	if change != nil && change.OldVersion != change.NewVersion {
		ni := newS.Nodes[oid]
		if newS.IsRevised(ni) {
			fc.ReasonCode = ReasonResolveVersionFixed
			fc.Explanation = fmt.Sprintf("缺项解除：复用标识 %s 的批次将版本从 %s 更新为 %s（归一化 %s），该实例已是实际已修订实例。",
				oid, change.OldVersion, change.NewVersion, mustKey(newS, ni))
			return fc
		}
	}
	if containsString(ch.FixesAdded, of.Component+"@"+of.NormalizedVersion) {
		fc.ReasonCode = ReasonResolveRepairAdded
		fc.Explanation = fmt.Sprintf("缺项解除：修复表新增 %s@%s，实例 %s 的版本被确认修复覆盖（含等价归并）。", of.Component, of.NormalizedVersion, oid)
		return fc
	}
	if of.Optional && !optionalStillActive(newS, of) {
		fc.ReasonCode = ReasonResolveOptionalDisabled
		fc.Explanation = fmt.Sprintf("缺项解除：可选绑定 %s（组 %s）对部署 %s 不再启用。", of.BindingName, of.BindingGroup, of.Deployment)
		return fc
	}
	if edgeRemovedForNode(ch, oid) {
		fc.ReasonCode = ReasonResolveBindingRemoved
		fc.Explanation = fmt.Sprintf("缺项解除：到实例 %s 的引用关系已移除。", oid)
		return fc
	}
	fc.ReasonCode = ReasonResolveOther
	fc.Explanation = fmt.Sprintf("缺项解除：部署 %s 的实例 %s（%s@%s）在新清单中已获得修复覆盖或不再可达。", of.Deployment, oid, of.Component, of.NormalizedVersion)
	return fc
}

// explainCertRevoked pinpoints why a previously valid certificate lost coverage.
func explainCertRevoked(oldS, newS *Snapshot, oc Certificate) string {
	// 1) support instance removed / changed / no longer revised
	for _, sid := range oc.SupportIDs {
		ni, ok := newS.Nodes[sid]
		if !ok {
			return fmt.Sprintf("支撑实例 %s 已从新清单移除", sid)
		}
		if !newS.IsRevised(ni) {
			key, _ := newS.NormalizedVersion(ni)
			if containsString(diffFixKeysRemoved(oldS, newS), oc.Component+"@"+key) ||
				!newS.FixedKeys(oc.Component)[key] {
				return fmt.Sprintf("支撑实例 %s 现版本 %s（归并 %s）不再是已确认修复版本（修复撤回或版本变更）", sid, rawOr(ni), key)
			}
			return fmt.Sprintf("支撑实例 %s 现版本 %s 未命中修复表", sid, key)
		}
	}
	// 2) reference path broken (edge removed)
	for _, st := range oc.Supports {
		for _, p := range st.Path {
			sig := fmt.Sprintf("%s->%s|%s|%s|%v|%s|%s", p.From, p.To, p.EdgeKind, p.Name, p.Optional, p.EnabledBy, p.Group)
			still := false
			for _, e := range newS.Edges {
				if edgeSig(e) == sig {
					still = true
					break
				}
			}
			if !still {
				return fmt.Sprintf("支撑引用 %s->%s 已不存在", p.From, p.To)
			}
		}
	}
	return "支撑不再满足证书条件"
}

func diffFixKeysRemoved(oldS, newS *Snapshot) []string {
	oldFix := map[string]bool{}
	for _, r := range oldS.Fixes {
		raw, _ := r.RawVersion()
		oldFix[r.Component+"@"+oldS.Norm.Normalize(r.Component, raw)] = true
	}
	out := []string{}
	for k := range oldFix {
		comp, ver := splitFixKey(k)
		found := false
		for _, r := range newS.Fixes {
			raw, _ := r.RawVersion()
			if r.Component == comp && newS.Norm.Normalize(r.Component, raw) == ver {
				found = true
				break
			}
		}
		if !found {
			out = append(out, k)
		}
	}
	return out
}

func splitFixKey(k string) (string, string) {
	i := strings.Index(k, "@")
	if i < 0 {
		return k, ""
	}
	return k[:i], k[i+1:]
}

func repairSource(s *Snapshot, component, key string) string {
	for _, r := range s.Fixes {
		raw, _ := r.RawVersion()
		if r.Component == component && s.Norm.Normalize(component, raw) == key && r.Source != "" {
			return r.Source
		}
	}
	return "（未记录证据实例）"
}

func bindingDesc(f Finding) string {
	if f.BindingGroup != "" {
		return "绑定组 " + f.BindingGroup
	}
	if f.BindingName != "" {
		return "依赖名 " + f.BindingName
	}
	return "直接绑定"
}

func firstHops(c Certificate) int {
	if len(c.Supports) > 0 {
		return c.Supports[0].PathHops
	}
	return 0
}

func rawOr(in *Instance) string {
	if in == nil {
		return "?"
	}
	r, ok := in.RawVersion()
	if !ok {
		return "<missing>"
	}
	return r
}

func mustKey(s *Snapshot, in *Instance) string {
	k, _ := s.NormalizedVersion(in)
	return k
}

func nodeChange(ch InventoryChanges, id string) *NodeChange {
	for i := range ch.NodesChanged {
		if ch.NodesChanged[i].ID == id {
			return &ch.NodesChanged[i]
		}
	}
	return nil
}

func edgeAddedForNode(ch InventoryChanges, nodeID string) bool {
	prefix := "->" + nodeID + "|"
	for _, sig := range ch.EdgesAdded {
		if strings.Contains(sig, prefix) || strings.HasPrefix(sig, nodeID+"->") {
			return true
		}
	}
	return false
}

func edgeRemovedForNode(ch InventoryChanges, nodeID string) bool {
	prefix := "->" + nodeID + "|"
	for _, sig := range ch.EdgesRemoved {
		if strings.Contains(sig, prefix) || strings.HasPrefix(sig, nodeID+"->") {
			return true
		}
	}
	return false
}

func optionalStillActive(s *Snapshot, f Finding) bool {
	for _, e := range s.Edges {
		if e.To == f.NodeID && e.Optional && e.EnabledBy == f.Deployment {
			return true
		}
	}
	return false
}

func sortChanges(d *DiffReport) {
	sort.SliceStable(d.Added, func(i, j int) bool { return d.Added[i].Key < d.Added[j].Key })
	sort.SliceStable(d.Resolved, func(i, j int) bool { return d.Resolved[i].Key < d.Resolved[j].Key })
	sort.SliceStable(d.CertChanges, func(i, j int) bool {
		if d.CertChanges[i].CertID != d.CertChanges[j].CertID {
			return d.CertChanges[i].CertID < d.CertChanges[j].CertID
		}
		return d.CertChanges[i].Direction < d.CertChanges[j].Direction
	})
}
