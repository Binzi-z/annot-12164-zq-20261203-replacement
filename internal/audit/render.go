package audit

import (
	"fmt"
	"strings"
)

// RenderAuditText renders a full audit report as a human-readable Chinese
// summary. It is intended for CLI output and acceptance logs.
func RenderAuditText(r *Report) string {
	var b strings.Builder
	b.WriteString("================ 离线审计报告 ================\n")
	if r.Name != "" {
		fmt.Fprintf(&b, "清单: %s\n", r.Name)
	}
	fmt.Fprintf(&b, "指纹: %s\n", r.Fingerprint)
	fmt.Fprintf(&b, "实例 %d | 引用 %d | 部署根 %d\n", r.Summary.Instances, r.Summary.References, r.Summary.Roots)
	fmt.Fprintf(&b, "缺修复项 %d | 版本无法证明 %d | 有效覆盖证书 %d | 支撑冲突 %d（未解决 %d）\n",
		r.Summary.MissingCount, r.Summary.UnprovableCount, r.Summary.ValidCertificateCount,
		r.Summary.SupportConflictCount, r.Summary.UnresolvedConflictCount)
	if r.Stats != nil {
		fmt.Fprintf(&b, "全量展开: 根 %d, 实例访问 %d 次, 引用检查 %d 次\n",
			r.Stats.RootsExpanded, r.Stats.InstanceVisits, r.Stats.ReferenceExaminations)
	}

	b.WriteString("\n-- 仍缺修复的部署依赖 --\n")
	if len(r.Missing) == 0 {
		b.WriteString("（无）\n")
	}
	for _, f := range r.Missing {
		fmt.Fprintf(&b, "• [%s] 键=%s\n", f.Kind, f.Key)
		fmt.Fprintf(&b, "    部署=%s 实例=%s 组件=%s 版本=%s(归并=%s)\n",
			f.Deployment, f.NodeID, f.Component, nz(f.RawVersion, "?"), f.NormalizedVersion)
		if f.ViaDeclaration {
			fmt.Fprintf(&b, "    来源: 上游包装声明 包装=%s 声明节点=%s\n", f.Wrapper, f.NodeID)
		}
		fmt.Fprintf(&b, "    路径: %s\n", formatPathSteps(f.Path))
		fmt.Fprintf(&b, "    原因: %s\n", f.Reason)
	}

	b.WriteString("\n-- 版本无法证明的实例（单独列出，不签发证书）--\n")
	if len(r.Unprovable) == 0 {
		b.WriteString("（无）\n")
	}
	for _, u := range r.Unprovable {
		fmt.Fprintf(&b, "• 部署=%s 实例=%s 组件=%s 组=%s\n", u.Deployment, u.NodeID, u.Component, nz(u.BindingGroup, "-"))
		fmt.Fprintf(&b, "    路径: %s\n", formatPathSteps(u.Path))
		fmt.Fprintf(&b, "    原因: %s\n", u.Reason)
	}

	b.WriteString("\n-- 覆盖证书（沿依赖引用到实际已修订实例）--\n")
	if len(r.Certificates) == 0 {
		b.WriteString("（无）\n")
	}
	for _, c := range r.Certificates {
		fmt.Fprintf(&b, "• 证书=%s 状态=%s\n", c.ID, c.Status)
		fmt.Fprintf(&b, "    部署=%s 包装=%s 声明=%s 组件=%s 声明版本=%s(归并=%s)\n",
			c.Deployment, c.Wrapper, c.ClaimNode, c.Component, nz(c.ClaimedRaw, "?"), c.ClaimedKey)
		for _, sp := range c.Supports {
			fmt.Fprintf(&b, "    最小支撑: 实例=%s 修订版本=%s 跳数=%d 组=%s\n",
				sp.InstanceID, sp.Version, sp.PathHops, strings.Join(sp.BindingGroups, ","))
			fmt.Fprintf(&b, "    支撑路径: %s\n", formatPathSteps(sp.Path))
		}
		if len(c.Candidates) > 1 {
			cand := []string{}
			for _, sp := range c.Candidates {
				cand = append(cand, fmt.Sprintf("%s@%s(%d跳)", sp.InstanceID, sp.Version, sp.PathHops))
			}
			fmt.Fprintf(&b, "    全部候选支撑: %s\n", strings.Join(cand, "; "))
		}
		fmt.Fprintf(&b, "    签名=%s\n", shortSig(c.Signature))
	}

	if r.SupportPlan != nil {
		b.WriteString("\n-- 覆盖证书的最小独立支撑实例集合 --\n")
		for _, g := range r.SupportPlan.GlobalIndependentSets {
			fmt.Fprintf(&b, "• 范围=%s\n    证书=%s\n    最小独立支撑集合={%s}\n    依据: %s\n",
				g.Scope, strings.Join(g.CertificateIDs, ", "), strings.Join(g.SupportIDs, ", "), g.Reason)
		}
		b.WriteString("\n-- 支撑冲突与不能共用的绑定组 --\n")
		if len(r.SupportPlan.NonShareableGroups) == 0 {
			b.WriteString("（无冲突）\n")
		}
		for _, p := range r.SupportPlan.NonShareableGroups {
			fmt.Fprintf(&b, "• 不能共用: 组 %s <-> 组 %s（共用支撑=%s）\n    原因: %s\n", p.A, p.B, p.SupportInstance, p.Reason)
		}
		for _, c := range r.SupportPlan.Conflicts {
			fmt.Fprintf(&b, "• 冲突簇 支撑=%s 证书=%s 已消解=%v\n", c.SupportInstance, strings.Join(c.CertificateIDs, ", "), c.Resolved)
			if c.Resolution != "" {
				fmt.Fprintf(&b, "    消解: %s\n", c.Resolution)
			}
			if len(c.IndependentSet) > 0 {
				fmt.Fprintf(&b, "    冲突后最小独立支撑集合={%s}\n", strings.Join(c.IndependentSet, ", "))
			}
		}
	}

	if len(r.Warnings) > 0 {
		b.WriteString("\n-- 数据告警 --\n")
		for _, w := range r.Warnings {
			fmt.Fprintf(&b, "! %s\n", w)
		}
	}
	b.WriteString("================================================\n")
	return b.String()
}

// RenderDiffText renders a two-snapshot diff with explanations.
func RenderDiffText(d *DiffReport) string {
	var b strings.Builder
	b.WriteString("================ 两次清单差异 ================\n")
	fmt.Fprintf(&b, "旧指纹 %s\n新指纹 %s\n", shortSig(d.OldFingerprint), shortSig(d.NewFingerprint))
	ch := d.Changes
	fmt.Fprintf(&b, "实例: 新增 %d %v | 删除 %d %v | 复用标识变更 %d\n",
		len(ch.NodesAdded), ch.NodesAdded, len(ch.NodesRemoved), ch.NodesRemoved, len(ch.NodesChanged))
	for _, nc := range ch.NodesChanged {
		fmt.Fprintf(&b, "  ~ 复用ID %s: 版本 %s -> %s (批次 %s -> %s)\n", nc.ID, nz(nc.OldVersion, "?"), nz(nc.NewVersion, "?"), nz(nc.OldBatch, "-"), nz(nc.NewBatch, "-"))
	}
	fmt.Fprintf(&b, "引用: 新增 %d | 删除 %d\n", len(ch.EdgesAdded), len(ch.EdgesRemoved))
	fmt.Fprintf(&b, "修复表: 新增 %v | 撤回 %v | 等价映射变更=%v\n", ch.FixesAdded, ch.FixesRemoved, ch.EquivalenceChanged)

	b.WriteString("\n-- 新增缺项（解释为何新增）--\n")
	if d.Summary.AddedMissing+d.Summary.AddedUnprovable == 0 {
		b.WriteString("（无）\n")
	}
	for _, c := range d.Added {
		fmt.Fprintf(&b, "＋ [%s/%s] %s\n", c.Kind, c.ReasonCode, c.Key)
		fmt.Fprintf(&b, "    %s\n", c.Explanation)
	}
	b.WriteString("\n-- 解除缺项（解释为何解除）--\n")
	if d.Summary.ResolvedMissing+d.Summary.ResolvedUnprovable == 0 {
		b.WriteString("（无）\n")
	}
	for _, c := range d.Resolved {
		fmt.Fprintf(&b, "－ [%s/%s] %s\n", c.Kind, c.ReasonCode, c.Key)
		fmt.Fprintf(&b, "    %s\n", c.Explanation)
	}
	b.WriteString("\n-- 证书生命周期 --\n")
	if len(d.CertChanges) == 0 {
		b.WriteString("（无变化）\n")
	}
	for _, c := range d.CertChanges {
		fmt.Fprintf(&b, "◆ %s %s (%s)\n", c.Direction, c.CertID, c.Component)
		fmt.Fprintf(&b, "    %s\n", c.Explanation)
	}
	b.WriteString("==============================================\n")
	return b.String()
}

// RenderMetrics renders incremental update counters.
func RenderMetrics(m UpdateMetrics) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("-- 局部更新指标(step=%d label=%s) --\n", m.Step, m.Label))
	fmt.Fprintf(&b, "种子实例: %s\n", strings.Join(m.Seeds, ", "))
	fmt.Fprintf(&b, "反向锥: 实例 %d, 反向引用检查 %d\n", m.DirtyConeInstances, m.ConeReferenceInspections)
	fmt.Fprintf(&b, "受影响部署根: %s (重评 %d)\n", strings.Join(m.AffectedRoots, ", "), m.RootsReevaluated)
	fmt.Fprintf(&b, "前向重展开: 实例访问 %d, 引用检查 %d\n", m.ForwardInstanceVisits, m.ForwardReferenceExaminations)
	fmt.Fprintf(&b, "实际重查: 去重实例 %d, 引用检查合计 %d, 去重引用 %d\n",
		m.RequeriedInstances, m.RequeriedReferenceInspections, m.RequeriedReferencesDistinct)
	fmt.Fprintf(&b, "重查实例清单: %s\n", strings.Join(m.VisitedInstanceIDs, ", "))
	fmt.Fprintf(&b, "证书: 重评 %d | 签发 %v | 撤销 %v | 重签 %v | 签名不变 %v\n",
		m.CertificatesReevaluated, m.CertificatesIssued, m.CertificatesRevoked,
		m.CertificatesReSigned, m.CertificatesUnchanged)
	return b.String()
}

func formatPathSteps(steps []PathStep) string {
	if len(steps) == 0 {
		return "-"
	}
	parts := make([]string, 0, len(steps)+1)
	parts = append(parts, steps[0].From)
	for _, st := range steps {
		tag := st.EdgeKind
		if st.Group != "" {
			tag += "/" + st.Group
		}
		parts = append(parts, fmt.Sprintf("--%s--> %s", tag, st.To))
	}
	return strings.Join(parts, " ")
}

func shortSig(s string) string {
	if len(s) <= 16 {
		return s
	}
	return s[:12] + "…" + s[len(s)-6:]
}

func nz(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}
