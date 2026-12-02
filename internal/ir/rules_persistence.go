package ir

import (
	"fmt"
	"strings"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	"k666s/internal/k8s"
)

func analyzePersistenceAndNetwork(snap *k8s.IRSnapshot) []IRFinding {
	if snap == nil || snap.ClusterSnapshot == nil {
		return nil
	}
	var out []IRFinding
	cluster := snap.ClusterName

	// 1. Admission Webhook backdoor / secret-interception checks
	for _, mwc := range snap.MutatingWebhooks {
		for _, wh := range mwc.Webhooks {
			out = append(out, inspectAdmissionWebhook(cluster, "MutatingWebhook", mwc.Name, wh.Name, wh.ClientConfig, wh.Rules, mwc.CreationTimestamp.Time)...)
		}
	}
	for _, vwc := range snap.ValidatingWebhooks {
		for _, wh := range vwc.Webhooks {
			out = append(out, inspectAdmissionWebhook(cluster, "ValidatingWebhook", vwc.Name, wh.Name, wh.ClientConfig, wh.Rules, vwc.CreationTimestamp.Time)...)
		}
	}

	// 2. Suspicious non-system CronJobs (classic persistence)
	for _, cj := range snap.CronJobs {
		if isSystemNS(cj.Namespace) {
			continue
		}
		if cj.Spec.Suspend != nil && *cj.Spec.Suspend {
			continue
		}
		podSpec := cj.Spec.JobTemplate.Spec.Template.Spec
		var risks []string
		sev := SeverityLow
		if podSpec.HostPID || podSpec.HostNetwork {
			risks = append(risks, "hostPID/hostNetwork")
			sev = SeverityCritical
		}
		allCJConts := append(append([]corev1.Container{}, podSpec.InitContainers...), podSpec.Containers...)
		for _, c := range allCJConts {
			if c.SecurityContext != nil && c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged {
				risks = append(risks, "privileged")
				sev = SeverityCritical
			}
			if rawIPImageRe.MatchString(c.Image) {
				risks = append(risks, "raw-IP image "+c.Image)
				sev = minSev(sev, SeverityHigh)
			}
			cmdStr := strings.Join(append(append([]string{}, c.Command...), c.Args...), " ")
			for _, pat := range suspiciousCmdPatterns {
				if pat.pattern.MatchString(cmdStr) {
					risks = append(risks, pat.label)
					sev = minSev(sev, pat.sev)
					break
				}
			}
		}
		if len(risks) > 0 {
			out = append(out, IRFinding{
				Cluster:     cluster,
				Severity:    sev,
				Category:    "Persistence",
				MITRE:       "T1053.003 Scheduled Task/CronJob",
				Kind:        k8s.KindCronJobs,
				Namespace:   cj.Namespace,
				Name:        cj.Name,
				Title:       fmt.Sprintf("Suspicious active CronJob (%s)", cj.Spec.Schedule),
				Evidence:    fmt.Sprintf("CronJob %s/%s (%s) risks: %s", cj.Namespace, cj.Name, cj.Spec.Schedule, strings.Join(risks, "; ")),
				Remediation: "Suspend CronJob immediately ('k666s ir suspend' or spec.suspend=true) while preserving manifest for forensics",
				Timestamp:   cj.CreationTimestamp.Time,
			})
		}
	}

	// 3. Non-system DaemonSets running privileged/hostPath (cluster-wide node persistence)
	for _, ds := range snap.DaemonSets {
		if isSystemNS(ds.Namespace) {
			continue
		}
		podSpec := ds.Spec.Template.Spec
		var risks []string
		if podSpec.HostPID {
			risks = append(risks, "hostPID")
		}
		for _, v := range podSpec.Volumes {
			if v.HostPath != nil {
				if _, _, bad := classifyHostPath(v.HostPath.Path); bad {
					risks = append(risks, "hostPath:"+v.HostPath.Path)
				}
			}
		}
		allDSConts := append(append([]corev1.Container{}, podSpec.InitContainers...), podSpec.Containers...)
		for _, c := range allDSConts {
			if c.SecurityContext != nil && c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged {
				risks = appendUnique(risks, "privileged")
			}
		}
		if len(risks) > 0 {
			out = append(out, IRFinding{
				Cluster:     cluster,
				Severity:    SeverityHigh,
				Category:    "Persistence",
				MITRE:       "T1610 DaemonSet Persistence",
				Kind:        k8s.KindDaemonSets,
				Namespace:   ds.Namespace,
				Name:        ds.Name,
				Title:       "Non-system privileged/host-access DaemonSet",
				Evidence:    fmt.Sprintf("DaemonSet %s/%s runs across nodes with: %s", ds.Namespace, ds.Name, strings.Join(risks, ", ")),
				Remediation: "Confirm this DaemonSet is an authorized security/infra agent; otherwise remove to stop node-wide persistence",
				Timestamp:   ds.CreationTimestamp.Time,
			})
		}
	}

	// 4. Network Exposure: ExternalIPs MITM (CVE-2020-8554), NodePort / LoadBalancer exposure
	nsWithNetPol := make(map[string]bool)
	for _, np := range snap.NetworkPolicies {
		nsWithNetPol[np.Namespace] = true
	}

	exposedNS := make(map[string]bool)
	for _, svc := range snap.Services {
		if isSystemNS(svc.Namespace) {
			continue
		}
		if len(svc.Spec.ExternalIPs) > 0 {
			out = append(out, IRFinding{
				Cluster:     cluster,
				Severity:    SeverityHigh,
				Category:    "Network",
				MITRE:       "T1557 MitM (CVE-2020-8554 ExternalIPs)",
				Kind:        k8s.KindServices,
				Namespace:   svc.Namespace,
				Name:        svc.Name,
				Title:       "Service specifies spec.externalIPs",
				Evidence:    fmt.Sprintf("Service %s/%s claims externalIPs=%v", svc.Namespace, svc.Name, svc.Spec.ExternalIPs),
				Remediation: "Verify externalIPs ownership; unauthorized externalIPs can hijack cluster traffic",
				Timestamp:   svc.CreationTimestamp.Time,
			})
		}
		if svc.Spec.Type == corev1.ServiceTypeNodePort || svc.Spec.Type == corev1.ServiceTypeLoadBalancer {
			exposedNS[svc.Namespace] = true
			var ports []string
			for _, sp := range svc.Spec.Ports {
				if sp.NodePort > 0 {
					ports = append(ports, fmt.Sprintf("%d->%d", sp.NodePort, sp.Port))
				} else {
					ports = append(ports, fmt.Sprintf("%d", sp.Port))
				}
			}
			out = append(out, IRFinding{
				Cluster:     cluster,
				Severity:    SeverityLow,
				Category:    "Network",
				MITRE:       "T1190 Exploit Public-Facing App",
				Kind:        k8s.KindServices,
				Namespace:   svc.Namespace,
				Name:        svc.Name,
				Title:       fmt.Sprintf("Externally exposed %s Service", svc.Spec.Type),
				Evidence:    fmt.Sprintf("Service %s/%s exposes ports [%s]", svc.Namespace, svc.Name, strings.Join(ports, ", ")),
				Remediation: "Confirm external exposure is intentional and protected by firewall/NetworkPolicy",
				Timestamp:   svc.CreationTimestamp.Time,
			})
		}
	}

	for _, ing := range snap.Ingresses {
		if isSystemNS(ing.Namespace) {
			continue
		}
		exposedNS[ing.Namespace] = true
		if len(ing.Spec.TLS) == 0 {
			out = append(out, IRFinding{
				Cluster:     cluster,
				Severity:    SeverityMedium,
				Category:    "Network",
				MITRE:       "T1040 Cleartext Traffic",
				Kind:        k8s.KindIngresses,
				Namespace:   ing.Namespace,
				Name:        ing.Name,
				Title:       "Ingress has no TLS configured",
				Evidence:    fmt.Sprintf("Ingress %s/%s exposes HTTP endpoints without spec.tls", ing.Namespace, ing.Name),
				Remediation: "Configure TLS certificates or restrict internal Ingress exposure",
				Timestamp:   ing.CreationTimestamp.Time,
			})
		}
	}

	for ns := range exposedNS {
		if !nsWithNetPol[ns] {
			out = append(out, IRFinding{
				Cluster:     cluster,
				Severity:    SeverityLow,
				Category:    "Network",
				MITRE:       "T1021 Lateral Movement",
				Kind:        k8s.KindNamespaces,
				Namespace:   ns,
				Name:        ns,
				Title:       "Exposed namespace has zero NetworkPolicies",
				Evidence:    fmt.Sprintf("Namespace %q has externally exposed Services/Ingresses but 0 NetworkPolicies", ns),
				Remediation: "Define default-deny ingress/egress NetworkPolicies to contain lateral movement",
			})
		}
	}

	return out
}

func inspectAdmissionWebhook(
	cluster, whType, cfgName, whName string,
	clientCfg admissionv1.WebhookClientConfig,
	rules []admissionv1.RuleWithOperations,
	created time.Time,
) []IRFinding {
	var out []IRFinding
	var reasons []string
	sev := SeverityMedium

	if clientCfg.URL != nil && *clientCfg.URL != "" {
		reasons = append(reasons, "external URL endpoint "+*clientCfg.URL)
		sev = SeverityCritical
	}
	for _, r := range rules {
		for _, res := range r.Resources {
			if res == "secrets" || res == "*" {
				reasons = appendUnique(reasons, "intercepts "+res)
				sev = minSev(sev, SeverityHigh)
			}
			if whType == "MutatingWebhook" && (res == "pods" || res == "*") {
				reasons = appendUnique(reasons, "can mutate pod specs (sidecar injection risk)")
			}
		}
	}
	if len(reasons) == 0 {
		return nil
	}

	whKind := k8s.KindMutatingWebhooks
	if whType == "ValidatingWebhook" {
		whKind = k8s.KindValidatingWebhooks
	}
	target := cfgName + "/" + whName
	out = append(out, IRFinding{
		Cluster:     cluster,
		Severity:    sev,
		Category:    "Persistence",
		MITRE:       "T1556 Admission Webhook Backdoor",
		Kind:        whKind,
		Name:        cfgName,
		Title:       fmt.Sprintf("%s %s warrants audit", whType, target),
		Evidence:    fmt.Sprintf("%s %s: %s", whType, target, strings.Join(reasons, "; ")),
		Remediation: "Verify webhook certificate and owner; attackers use rogue webhooks to steal Secrets or inject backdoor sidecars",
		Timestamp:   created,
	})
	return out
}
