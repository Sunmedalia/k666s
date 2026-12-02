package diag

import (
	"context"
	"fmt"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	"k666s/internal/k8s"
)

var ruleWebhookFailureDeadlock = RuleMeta{
	ID:              "K6D-AVAIL-013",
	Name:            "Admission Webhook Fail-Closed Backend Down",
	Pillar:          PillarAvailability,
	DefaultSeverity: SeverityCritical,
	DefaultWeight:   10,
	MinProfile:      ProfileTriage,
	Description:     "Detects Mutating/ValidatingWebhookConfigurations with failurePolicy=Fail pointing to a missing Service or Service with zero ready endpoints.",
	Remediation:     "Restore the webhook backend controller pods, or temporarily switch failurePolicy to Ignore / remove the broken webhook to unblock cluster mutations.",
	RequiredRes:     []ResourceKey{ResServices},
}

type webhookAnalyzer struct{}

func (a *webhookAnalyzer) ID() string { return "webhook" }
func (a *webhookAnalyzer) Description() string {
	return "Checks Mutating and Validating Admission Webhooks for fail-closed deadlocks"
}
func (a *webhookAnalyzer) RequiredResources() []ResourceKey { return []ResourceKey{ResServices} }
func (a *webhookAnalyzer) OptionalResources() []ResourceKey {
	return []ResourceKey{ResMutatingWebhooks, ResValidatingWebhooks, ResEndpoints, ResEndpointSlices, ResPods}
}
func (a *webhookAnalyzer) Rules() []RuleMeta {
	return []RuleMeta{ruleWebhookFailureDeadlock}
}

func (a *webhookAnalyzer) Analyze(_ context.Context, ac *AnalysisContext) (AnalyzerResult, error) {
	ds := ac.Index.Diag
	if ds == nil || !ac.IsRuleEnabled(ruleWebhookFailureDeadlock.ID) {
		return AnalyzerResult{}, nil
	}
	if !ac.HasResource(ResEndpoints) && !ac.HasResource(ResEndpointSlices) {
		return AnalyzerResult{}, nil
	}
	allNS := ac.Namespace == "" || ac.Namespace == "all" || ac.Namespace == "*"

	st := newStatTracker()
	var out []Finding

	inspectWebhook := func(kind k8s.ResourceKind, cfgName string, labels, anns map[string]string, whName string, fp *admissionv1.FailurePolicyType, svcRef *admissionv1.ServiceReference) {
		if svcRef == nil {
			return
		}
		// Only inspect services visible in our snapshot namespace scope to avoid false positives in single-NS mode.
		if !allNS && svcRef.Namespace != ac.Namespace {
			return
		}
		// Per Kubernetes API spec, nil FailurePolicy defaults to Fail.
		isFail := fp == nil || *fp == admissionv1.Fail
		if !isFail {
			return
		}

		svcKey := svcRef.Namespace + "/" + svcRef.Name
		svc := ac.Index.ServicesByKey[svcKey]
		if svc == nil {
			f := ac.NewFinding(ruleWebhookFailureDeadlock, SeverityCritical, "Webhook Deadlock", kind, "", cfgName)
			f.Title = fmt.Sprintf("Fail-Closed Webhook Missing Service (%s)", svcKey)
			f.RootCause = fmt.Sprintf("Webhook %q in %s has failurePolicy=Fail, but target Service %s does not exist — API create/update requests matching its rules will fail", whName, cfgName, svcKey)
			f.Suggestion = "Restore the webhook controller and Service, or set failurePolicy=Ignore / delete the stale webhook configuration"
			f.TUIHint = "Enter: Webhook Details | y: Inspect YAML"
			f.GroupKey = "webhook-fail:" + cfgName
			f.Labels = labels
			f.Annotations = anns
			f.Evidence = append(f.Evidence, fmt.Sprintf("Webhook=%s FailurePolicy=Fail MissingService=%s", whName, svcKey))
			out = append(out, f)
			return
		}

		ready, notReady, _ := ac.Index.ServiceEndpointCounts(svc.Namespace, svc.Name)
		if ready == 0 {
			f := ac.NewFinding(ruleWebhookFailureDeadlock, SeverityCritical, "Webhook Deadlock", kind, "", cfgName)
			f.Title = fmt.Sprintf("Fail-Closed Webhook Has 0 Ready Endpoints (%s)", svcKey)
			f.RootCause = fmt.Sprintf("Webhook %q in %s has failurePolicy=Fail, but backend Service %s has 0 ready endpoints (NotReady=%d) — cluster mutations will be blocked", whName, cfgName, svcKey, notReady)
			f.Suggestion = "Inspect webhook backend Pods/logs to restore readiness, or temporarily adjust failurePolicy to recover cluster control plane"
			f.TUIHint = "Enter: Webhook Details | J: Jump to Service/Pods"
			f.GroupKey = "webhook-fail:" + cfgName
			f.Labels = labels
			f.Annotations = anns
			f.Evidence = append(f.Evidence, fmt.Sprintf("Webhook=%s FailurePolicy=Fail Service=%s ReadyEndpoints=0 NotReady=%d", whName, svcKey, notReady))
			f.Related = append(f.Related, k8s.ResourceRef{
				Relation:  "Webhook Service",
				Kind:      k8s.KindServices,
				Namespace: svc.Namespace,
				Name:      svc.Name,
				Status:    fmt.Sprintf("0 ready (%d notReady)", notReady),
				Health:    k8s.HealthError,
			})
			for _, p := range ac.Index.PodsMatchingMap(svc.Namespace, svc.Spec.Selector) {
				_, _, _, pst, hl := k8s.PodStatusSummary(p)
				f.Related = append(f.Related, k8s.ResourceRef{
					Relation:  "Webhook Pod",
					Kind:      k8s.KindPods,
					Namespace: p.Namespace,
					Name:      p.Name,
					Status:    pst,
					Health:    hl,
				})
			}
			out = append(out, f)
		}
	}

	if ac.HasResource(ResMutatingWebhooks) {
		evalCount := 0
		for i := range ds.MutatingWebhooks {
			cfg := &ds.MutatingWebhooks[i]
			for _, w := range cfg.Webhooks {
				evalCount++
				inspectWebhook(k8s.KindMutatingWebhooks, cfg.Name, cfg.Labels, cfg.Annotations, w.Name, w.FailurePolicy, w.ClientConfig.Service)
			}
		}
		st.eval(ac, ruleWebhookFailureDeadlock, k8s.KindMutatingWebhooks, evalCount)
	}

	if ac.HasResource(ResValidatingWebhooks) {
		evalCount := 0
		for i := range ds.ValidatingWebhooks {
			cfg := &ds.ValidatingWebhooks[i]
			for _, w := range cfg.Webhooks {
				evalCount++
				inspectWebhook(k8s.KindValidatingWebhooks, cfg.Name, cfg.Labels, cfg.Annotations, w.Name, w.FailurePolicy, w.ClientConfig.Service)
			}
		}
		st.eval(ac, ruleWebhookFailureDeadlock, k8s.KindValidatingWebhooks, evalCount)
	}

	return AnalyzerResult{
		Findings: out,
		Stats:    st.finalize(out),
	}, nil
}
