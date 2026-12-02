package tui

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"
	"k666s/internal/k8s"
	"k666s/internal/rbac"
)

func (a *App) rbacIndex() *rbac.IndexedRBAC {
	if a.rbac.report != nil && a.rbac.report.Index != nil {
		return a.rbac.report.Index
	}
	if a.snapshot != nil {
		ctxName := "offline"
		if a.client != nil {
			ctxName = a.client.CurrentContext()
		}
		return rbac.BuildIndex(rbac.InputFromClusterSnapshot(ctxName, a.snapshot))
	}
	return nil
}

func (a *App) lookupLocalCanITrace(saNS, saName, targetNS, verb, resource, resName string) []rbac.WhoCanMatch {
	idx := a.rbacIndex()
	if idx == nil {
		return nil
	}
	matches := rbac.WhoCan(idx, rbac.WhoCanQuery{
		Verb:          verb,
		Resource:      resource,
		Namespace:     targetNS,
		ResourceName:  resName,
		ExpandGroups:  true,
		IncludeSystem: true,
	})
	if saName == "" {
		return matches
	}
	if saNS == "" {
		saNS = "default"
	}
	wantKey := rbac.CanonicalSubjectKey(rbacv1.ServiceAccountKind, saNS, saName)
	var out []rbac.WhoCanMatch
	for _, m := range matches {
		if m.Subject.Key == wantKey {
			out = append(out, m)
		}
	}
	return out
}

func (a *App) runWhoCanInModal() {
	fields := strings.Fields(strings.TrimSpace(a.modal.input))
	if len(fields) < 2 {
		a.modal.inputErr = "Format: <verb> <resource>[/sub] [namespace], e.g.: get secrets kube-system"
		return
	}
	idx := a.rbacIndex()
	if idx == nil {
		a.modal.inputErr = "No RBAC snapshot loaded yet; press 'r' to sync cluster first"
		return
	}
	ns := a.namespace
	if len(fields) >= 3 {
		ns = fields[2]
	}
	resName := ""
	if len(fields) >= 4 {
		resName = fields[3]
	}
	a.modal.inputErr = ""
	a.modal.whoCanQueried = true
	a.modal.cursor = 0
	a.modal.whoCanMatches = rbac.WhoCan(idx, rbac.WhoCanQuery{
		Verb:         fields[0],
		Resource:     fields[1],
		Namespace:    ns,
		ResourceName: resName,
		ExpandGroups: a.modal.whoCanExpandGroups,
	})
}

func (a *App) runRemediationCmd(plan *rbac.RemediationPlan, dryRun bool) tea.Cmd {
	if a.client == nil || plan == nil {
		return nil
	}
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		msg, err := a.client.ApplyRBACRemediation(ctx, plan.TargetKind, plan.Namespace, plan.Name, plan.PatchType, plan.NativePatch, plan.DeleteTarget, dryRun)
		return remediationResultMsg{dryRun: dryRun, msg: msg, err: err}
	}
}

func saveRemediationToFile(plan *rbac.RemediationPlan) (string, error) {
	if plan == nil {
		return "", fmt.Errorf("no remediation plan available")
	}
	safeName := sanitizeTempToken(plan.Name)
	var content strings.Builder
	ext := "yaml"
	if plan.SuggestedYAML != "" {
		content.WriteString("# k666s Minimal-Change RBAC Remediation\n")
		content.WriteString("# Action: " + plan.ActionType + "\n")
		content.WriteString("# Impact: " + plan.Impact + "\n")
		content.WriteString("# Command: " + plan.KubectlCmd + "\n")
		content.WriteString("# Safety: " + plan.SafetyNotes + "\n---\n")
		content.WriteString(plan.SuggestedYAML)
		if !strings.HasSuffix(plan.SuggestedYAML, "\n") {
			content.WriteString("\n")
		}
	} else {
		ext = "sh"
		content.WriteString("#!/usr/bin/env sh\n")
		content.WriteString("# k666s Minimal-Change RBAC Remediation\n")
		content.WriteString("# Action: " + plan.ActionType + "\n")
		content.WriteString("# Impact: " + plan.Impact + "\n")
		content.WriteString("# Safety: " + plan.SafetyNotes + "\n")
		content.WriteString(plan.KubectlCmd + "\n")
	}
	fname := fmt.Sprintf("k666s-remediation-%s-%s.%s", safeName, time.Now().Format("20060102-150405"), ext)
	if err := os.WriteFile(fname, []byte(content.String()), 0600); err != nil {
		return "", err
	}
	return fname, nil
}

func (a *App) openTightenedPolicyPreview(d *k8s.ResourceDetail) {
	if d == nil {
		return
	}
	switch obj := d.RawObject.(type) {
	case *rbacv1.Role:
		safeRules, stripped := rbac.StripHighRiskRules(obj.Rules, false)
		rCopy := obj.DeepCopy()
		rCopy.ManagedFields = nil
		rCopy.ResourceVersion = ""
		rCopy.UID = ""
		rCopy.Rules = safeRules
		rCopy.TypeMeta = metav1.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "Role"}
		y, _ := yaml.Marshal(rCopy)
		a.modal.openPolicyPreview(
			fmt.Sprintf("Least-Privilege Role YAML (%s/%s)", obj.Namespace, obj.Name),
			fmt.Sprintf("Stripped %d high-risk rule(s); kept %d least-privilege rule(s).", stripped, len(safeRules)),
			string(y),
		)
	case *rbacv1.ClusterRole:
		safeRules, stripped := rbac.StripHighRiskRules(obj.Rules, true)
		crCopy := obj.DeepCopy()
		crCopy.ManagedFields = nil
		crCopy.ResourceVersion = ""
		crCopy.UID = ""
		crCopy.Rules = safeRules
		crCopy.TypeMeta = metav1.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRole"}
		y, _ := yaml.Marshal(crCopy)
		a.modal.openPolicyPreview(
			fmt.Sprintf("Least-Privilege ClusterRole YAML (%s)", obj.Name),
			fmt.Sprintf("Stripped %d high-risk rule(s); kept %d least-privilege rule(s).", stripped, len(safeRules)),
			string(y),
		)
	default:
		// For ServiceAccount / Binding: synthesize tightened Role from effective safe rules or standard read-only baseline
		ns := d.Namespace
		if ns == "" {
			ns = "default"
		}
		var safeRules []rbacv1.PolicyRule
		stripped := 0
		if idx := a.rbacIndex(); idx != nil && d.Kind == k8s.KindServiceAccounts {
			eff := idx.EffectiveRulesForSubject(rbac.CanonicalSubject{
				Key:       rbac.CanonicalSubjectKey(rbacv1.ServiceAccountKind, d.Namespace, d.Name),
				Kind:      rbacv1.ServiceAccountKind,
				Namespace: d.Namespace,
				Name:      d.Name,
			}, false)
			raw := make([]rbacv1.PolicyRule, 0, len(eff))
			for _, er := range eff {
				raw = append(raw, er.Rule)
			}
			safeRules, stripped = rbac.StripHighRiskRules(raw, false)
		}
		if len(safeRules) == 0 {
			if genRes, gerr := rbac.GenerateLeastPrivilegePolicy(rbac.PolicyGenOptions{
				Kind:                   "Role",
				Namespace:              ns,
				Name:                   d.Name + "-least-priv",
				AllowVerbs:             []string{"get", "list", "watch"},
				IncludeDefaultDenylist: true,
			}, rbac.DefaultK8sAPIResources); gerr == nil {
				a.modal.openPolicyPreview(
					fmt.Sprintf("Least-Privilege Policy Suggestion (%s/%s)", ns, d.Name),
					fmt.Sprintf("Stripped %d high-risk rule(s); %s", stripped, genRes.Summary),
					genRes.YAML,
				)
				return
			}
			safeRules = []rbacv1.PolicyRule{
				{APIGroups: []string{""}, Resources: []string{"pods", "services", "endpoints", "events"}, Verbs: []string{"get", "list", "watch"}},
			}
		}
		roleObj := &rbacv1.Role{
			TypeMeta:   metav1.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "Role"},
			ObjectMeta: metav1.ObjectMeta{Name: d.Name + "-least-priv", Namespace: ns},
			Rules:      safeRules,
		}
		y, _ := yaml.Marshal(roleObj)
		a.modal.openPolicyPreview(
			fmt.Sprintf("Least-Privilege Policy Suggestion (%s/%s)", ns, d.Name),
			fmt.Sprintf("Stripped %d high-risk rule(s); generated safe Role template without secrets/exec/wildcards.", stripped),
			string(y),
		)
	}
}
