package rbac

import (
	"fmt"
	"sort"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
)

// wireEscalationPrimitives translates all 16 RBAC escalation & lateral-movement rules (RBAC-001..RBAC-016)
// into directed weighted attack edges on the in-memory AttackGraph.
func (g *AttackGraph) wireEscalationPrimitives(
	in *RBACInput,
	idx *IndexedRBAC,
	wl *Whitelist,
	roleInsts []*scopedRoleInstance,
	saNodesByNS map[string][]string,
	wlNodesByNS map[string][]*workloadNodeInfo,
	cpNodes map[string]bool,
) {
	// Precompute PSA Restricted namespaces
	psaRestricted := make(map[string]bool, len(in.Namespaces))
	for _, ns := range in.Namespaces {
		if strings.EqualFold(ns.Labels["pod-security.kubernetes.io/enforce"], "restricted") {
			psaRestricted[ns.Name] = true
		}
	}

	// Precompute legacy SA token Secrets from optional --inspect-secret-meta
	legacyTokenSAsByNS := make(map[string][]string)
	for _, sm := range in.SecretMeta {
		if sm.ServiceAccountName != "" {
			saID := fmt.Sprintf("sa:%s/%s", sm.Namespace, sm.ServiceAccountName)
			if g.Nodes[saID] != nil {
				legacyTokenSAsByNS[sm.Namespace] = appendUniqueStr(legacyTokenSAsByNS[sm.Namespace], saID)
			}
		}
	}

	// Precompute which SAs are "interesting targets" (have bindings, cloud IAM, or high privilege)
	// so POD_CREATE_SA / TOKEN_MINT / POD_EXEC_STEAL edges only link to meaningful pivot targets,
	// preventing dense O(N^2) noise across hundreds of empty ServiceAccounts.
	interestingSA := make(map[string]bool)
	for _, n := range g.Nodes {
		if n.Kind != NodeServiceAccount {
			continue
		}
		// Has direct bindings or Cloud IAM edge
		for _, e := range g.OutEdges[n.ID] {
			if e.Kind == EdgeBoundVia || e.Kind == EdgeCloudIAMAssume {
				interestingSA[n.ID] = true
				break
			}
		}
	}

	// Index aggregated parent role instances for RBAC-006 aggregation injection edges.
	var aggParentRoleInsts []*scopedRoleInstance
	for _, inst := range roleInsts {
		if inst.isAggParent && inst.roleKind == "ClusterRole" {
			aggParentRoleInsts = append(aggParentRoleInsts, inst)
		}
	}

	// Helper to collect target SAs in a scope
	targetSAsInScope := func(scopeNS string, restrictedNames []string) []string {
		var out []string
		if len(restrictedNames) > 0 {
			for _, rn := range restrictedNames {
				if scopeNS == "*" {
					for _, saList := range saNodesByNS {
						for _, saID := range saList {
							if n := g.Nodes[saID]; n != nil && n.Name == rn && interestingSA[saID] {
								out = append(out, saID)
							}
						}
					}
				} else {
					saID := fmt.Sprintf("sa:%s/%s", scopeNS, rn)
					if interestingSA[saID] {
						out = append(out, saID)
					}
				}
			}
			sort.Strings(out)
			return out
		}

		if scopeNS == "*" {
			for _, saList := range saNodesByNS {
				for _, saID := range saList {
					if interestingSA[saID] {
						out = append(out, saID)
					}
				}
			}
		} else {
			for _, saID := range saNodesByNS[scopeNS] {
				if interestingSA[saID] {
					out = append(out, saID)
				}
			}
		}
		sort.Strings(out)
		return out
	}

	// Helper to collect target running Workloads/Pods in a scope (for POD_EXEC_STEAL)
	targetWorkloadsInScope := func(scopeNS string, restrictedNames []string) []*workloadNodeInfo {
		var out []*workloadNodeInfo
		match := func(w *workloadNodeInfo) bool {
			if !w.automount && !w.hasEscape {
				return false
			}
			if w.automount && !interestingSA[w.saNodeID] && !w.hasEscape {
				return false
			}
			if len(restrictedNames) > 0 {
				node := g.Nodes[w.nodeID]
				if node == nil {
					return false
				}
				found := false
				for _, rn := range restrictedNames {
					if node.Name == rn {
						found = true
						break
					}
					for _, sp := range node.SamplePods {
						if sp == rn {
							found = true
							break
						}
					}
				}
				if !found {
					return false
				}
			}
			return true
		}

		if scopeNS == "*" {
			for _, list := range wlNodesByNS {
				for _, w := range list {
					if match(w) {
						out = append(out, w)
					}
				}
			}
		} else {
			for _, w := range wlNodesByNS[scopeNS] {
				if match(w) {
					out = append(out, w)
				}
			}
		}
		return out
	}

	// Also wire Node -> mounted interesting SA edges (compromising a Node allows reading pod SA tokens on that Node).
	for _, list := range wlNodesByNS {
		for _, w := range list {
			if !w.automount || !interestingSA[w.saNodeID] {
				continue
			}
			for nn := range w.scheduledNodes {
				nodeID := "node:" + nn
				if g.Nodes[nodeID] == nil {
					continue
				}
				g.addEdge(&GraphEdge{
					From:     nodeID,
					To:       w.saNodeID,
					Kind:     EdgeNodeControlPlane,
					RuleID:   "RBAC-015",
					ScopeNS:  w.namespace,
					Weight:   2,
					Severity: SeverityHigh,
					MITRE:    "T1528 Steal Application Access Token",
					Evidence: fmt.Sprintf("Host root on Node %s can read projected SA token of %s", nn, w.saNodeID),
				})
			}
		}
	}

	// Evaluate every scoped Role instance and add outgoing attack primitive edges.
	for _, inst := range roleInsts {
		clusterScoped := inst.scopeNS == "*"
		rawRules := make([]rbacv1.PolicyRule, 0, len(inst.rules))
		for _, ar := range inst.rules {
			rawRules = append(rawRules, ar.Rule)
		}
		if len(rawRules) == 0 {
			continue
		}

		// Multi-rule composite check for RBAC-011 (CSR) and presence of bind verb (for RBAC-005 weight).
		fullCSR, _ := HasFullCSRPrivilegeEscalation(rawRules)
		hasBindVerb := false
		for _, r := range rawRules {
			if RuleMatches(r, RuleQuery{Verb: "bind", APIGroup: "rbac.authorization.k8s.io", Resource: "clusterroles"}).Matched ||
				RuleMatches(r, RuleQuery{Verb: "bind", APIGroup: "rbac.authorization.k8s.io", Resource: "roles"}).Matched {
				hasBindVerb = true
				break
			}
		}

		if fullCSR {
			g.addEdge(&GraphEdge{
				From:     inst.nodeID,
				To:       SinkClusterAdmin,
				Kind:     EdgeCSRApprove,
				RuleID:   "RBAC-011",
				ScopeNS:  inst.scopeNS,
				Weight:   2,
				Severity: SeverityCritical,
				MITRE:    "T1649 Steal or Forge Authentication Certificates",
				Evidence: "Role grants full CSR create + approval update + signers approve (can mint system:masters client cert)",
			})
		}

		for ruleIdx, ar := range inst.rules {
			r := ar.Rule
			aggNote := ""
			if ar.AggregatedFrom != "" {
				aggNote = fmt.Sprintf(" [Aggregated<-%s]", ar.AggregatedFrom)
			}
			hits := ClassifyPolicyRule(r, clusterScoped)

			for _, h := range hits {
				ev := fmt.Sprintf("Rule[%d]: %s%s", ruleIdx, h.Evidence, aggNote)

				switch h.RuleID {
				case "RBAC-001":
					if clusterScoped {
						g.addEdge(&GraphEdge{
							From:     inst.nodeID,
							To:       SinkClusterAdmin,
							Kind:     EdgeRBACEscalate,
							RuleID:   "RBAC-001",
							ScopeNS:  "*",
							Weight:   1,
							Severity: SeverityCritical,
							MITRE:    h.MITRE,
							Evidence: ev + " (cluster-admin equivalent)",
						})
					} else {
						// Single-namespace wildcard: derives all in-namespace lateral & escape branches
						g.addPodCreateBranches(inst, ev, psaRestricted, targetSAsInScope(inst.scopeNS, nil))
						for _, w := range targetWorkloadsInScope(inst.scopeNS, nil) {
							g.addEdge(&GraphEdge{
								From:     inst.nodeID,
								To:       w.nodeID,
								Kind:     EdgePodExecSteal,
								RuleID:   "RBAC-008",
								ScopeNS:  inst.scopeNS,
								Weight:   2,
								Severity: SeverityHigh,
								MITRE:    "T1609 Container Admin Command",
								Evidence: ev + " -> pods/exec in ns " + inst.scopeNS,
							})
						}
						for _, saID := range targetSAsInScope(inst.scopeNS, nil) {
							g.addEdge(&GraphEdge{
								From:     inst.nodeID,
								To:       saID,
								Kind:     EdgeTokenMint,
								RuleID:   "RBAC-010",
								ScopeNS:  inst.scopeNS,
								Weight:   1,
								Severity: SeverityCritical,
								MITRE:    "T1528 Steal Application Access Token",
								Evidence: ev + " -> serviceaccounts/token in ns " + inst.scopeNS,
							})
						}
						g.addSecretReadBranches(inst, ev, nil, legacyTokenSAsByNS)
					}

				case "RBAC-002": // Impersonation
					if len(h.RestrictedNames) == 0 || sliceHasStr(h.RestrictedNames, "system:masters") {
						g.addEdge(&GraphEdge{
							From:     inst.nodeID,
							To:       SinkClusterAdmin,
							Kind:     EdgeImpersonate,
							RuleID:   "RBAC-002",
							ScopeNS:  inst.scopeNS,
							Weight:   1,
							Severity: SeverityCritical,
							MITRE:    h.MITRE,
							Evidence: ev + " (can impersonate system:masters)",
						})
					} else {
						// Connect only to named target subjects
						for _, rn := range h.RestrictedNames {
							for _, candidateID := range []string{
								"user:" + rn,
								"group:" + rn,
								fmt.Sprintf("sa:%s/%s", inst.scopeNS, rn),
							} {
								if g.Nodes[candidateID] != nil {
									g.addEdge(&GraphEdge{
										From:     inst.nodeID,
										To:       candidateID,
										Kind:     EdgeImpersonate,
										RuleID:   "RBAC-002",
										ScopeNS:  inst.scopeNS,
										Weight:   1,
										Severity: SeverityHigh,
										MITRE:    h.MITRE,
										Evidence: fmt.Sprintf("%s (resourceNames=%v)", ev, h.RestrictedNames),
									})
								}
							}
						}
					}

				case "RBAC-003": // bind verb
					if len(h.RestrictedNames) == 0 || sliceHasStr(h.RestrictedNames, "cluster-admin") {
						g.addEdge(&GraphEdge{
							From:     inst.nodeID,
							To:       SinkClusterAdmin,
							Kind:     EdgeRBACBind,
							RuleID:   "RBAC-003",
							ScopeNS:  inst.scopeNS,
							Weight:   1,
							Severity: SeverityCritical,
							MITRE:    h.MITRE,
							Evidence: ev + " (bypasses K8s RBAC escalation prevention)",
						})
					} else {
						for _, rn := range h.RestrictedNames {
							targetRoleID := fmt.Sprintf("role:*/ClusterRole/%s", rn)
							if g.Nodes[targetRoleID] == nil && inst.scopeNS != "*" {
								targetRoleID = fmt.Sprintf("role:%s/Role/%s", inst.scopeNS, rn)
							}
							if g.Nodes[targetRoleID] != nil {
								g.addEdge(&GraphEdge{
									From:     inst.nodeID,
									To:       targetRoleID,
									Kind:     EdgeRBACBind,
									RuleID:   "RBAC-003",
									ScopeNS:  inst.scopeNS,
									Weight:   1,
									Severity: SeverityHigh,
									MITRE:    h.MITRE,
									Evidence: fmt.Sprintf("%s (bind target %s)", ev, rn),
								})
							}
						}
					}

				case "RBAC-004": // escalate verb
					if clusterScoped {
						g.addEdge(&GraphEdge{
							From:     inst.nodeID,
							To:       SinkClusterAdmin,
							Kind:     EdgeRBACEscalate,
							RuleID:   "RBAC-004",
							ScopeNS:  "*",
							Weight:   1,
							Severity: SeverityCritical,
							MITRE:    h.MITRE,
							Evidence: ev + " (can inject */* rules into existing ClusterRoles)",
						})
					} else {
						g.addPodCreateBranches(inst, ev+" (escalate Role in ns)", psaRestricted, targetSAsInScope(inst.scopeNS, nil))
						g.addSecretReadBranches(inst, ev+" (escalate Role in ns)", nil, legacyTokenSAsByNS)
					}

				case "RBAC-005": // Binding mutation
					if clusterScoped && RuleMatches(r, RuleQuery{Verb: "create", APIGroup: "rbac.authorization.k8s.io", Resource: "clusterrolebindings"}).Matched ||
						RuleMatches(r, RuleQuery{Verb: "patch", APIGroup: "rbac.authorization.k8s.io", Resource: "clusterrolebindings"}).Matched ||
						RuleMatches(r, RuleQuery{Verb: "update", APIGroup: "rbac.authorization.k8s.io", Resource: "clusterrolebindings"}).Matched {
						w := 3
						note := " (requires bind or existing high-priv grant to reach cluster-admin)"
						if hasBindVerb {
							w = 2
							note = " (paired with bind verb -> direct cluster-admin)"
						}
						g.addEdge(&GraphEdge{
							From:     inst.nodeID,
							To:       SinkClusterAdmin,
							Kind:     EdgeRBACMutate,
							RuleID:   "RBAC-005",
							ScopeNS:  "*",
							Weight:   w,
							Severity: SeverityCritical,
							MITRE:    h.MITRE,
							Evidence: ev + note,
						})
					}

				case "RBAC-006": // Role mutation & Aggregated ClusterRole label injection
					canMutateCR := false
					for _, v := range []string{"create", "update", "patch"} {
						if RuleMatches(r, RuleQuery{Verb: v, APIGroup: "rbac.authorization.k8s.io", Resource: "clusterroles"}).Matched {
							canMutateCR = true
							break
						}
					}
					if canMutateCR && clusterScoped {
						// Connect to aggregated parent ClusterRoles (e.g. admin/edit/custom aggregated roles)
						for _, parent := range aggParentRoleInsts {
							if parent.nodeID == inst.nodeID {
								continue
							}
							if len(h.RestrictedNames) > 0 && !sliceHasStr(h.RestrictedNames, parent.roleName) {
								// Check if restricted name is one of the contributing child roles of this parent!
								matchedChild := false
								for _, ch := range parent.contribCRs {
									if sliceHasStr(h.RestrictedNames, ch) {
										matchedChild = true
										break
									}
								}
								if !matchedChild {
									continue
								}
							}
							g.addEdge(&GraphEdge{
								From:     inst.nodeID,
								To:       parent.nodeID,
								Kind:     EdgeRBACMutate,
								RuleID:   "RBAC-006",
								ScopeNS:  parent.scopeNS,
								Weight:   2,
								Severity: SeverityCritical,
								MITRE:    h.MITRE,
								Evidence: fmt.Sprintf("%s -> inject rules into Aggregated ClusterRole/%s via aggregation label", ev, parent.roleName),
							})
						}
					}

				case "RBAC-007": // Create/modify Pod or workload controller
					g.addPodCreateBranches(inst, ev, psaRestricted, targetSAsInScope(inst.scopeNS, nil))

				case "RBAC-008": // pods/exec, pods/attach, pods/ephemeralcontainers
					for _, w := range targetWorkloadsInScope(inst.scopeNS, h.RestrictedNames) {
						g.addEdge(&GraphEdge{
							From:     inst.nodeID,
							To:       w.nodeID,
							Kind:     EdgePodExecSteal,
							RuleID:   "RBAC-008",
							ScopeNS:  inst.scopeNS,
							Weight:   2,
							Severity: SeverityHigh,
							MITRE:    h.MITRE,
							Evidence: fmt.Sprintf("%s -> exec into %s (mounts %s)", ev, w.nodeID, w.saNodeID),
						})
					}

				case "RBAC-009": // Secrets read
					g.addSecretReadBranches(inst, ev, h.RestrictedNames, legacyTokenSAsByNS)

				case "RBAC-010": // serviceaccounts/token minting
					for _, saID := range targetSAsInScope(inst.scopeNS, h.RestrictedNames) {
						g.addEdge(&GraphEdge{
							From:     inst.nodeID,
							To:       saID,
							Kind:     EdgeTokenMint,
							RuleID:   "RBAC-010",
							ScopeNS:  inst.scopeNS,
							Weight:   1,
							Severity: SeverityCritical,
							MITRE:    h.MITRE,
							Evidence: fmt.Sprintf("%s -> mint JWT for %s", ev, saID),
						})
					}

				case "RBAC-012": // Admission webhook hijack
					if clusterScoped {
						g.addEdge(&GraphEdge{
							From:     inst.nodeID,
							To:       SinkAdmissionBackdoor,
							Kind:     EdgeWebhookHijack,
							RuleID:   "RBAC-012",
							ScopeNS:  "*",
							Weight:   2,
							Severity: SeverityCritical,
							MITRE:    h.MITRE,
							Evidence: ev,
						})
					}

				case "RBAC-013": // nodes/proxy & pods/proxy
					if strings.Contains(h.Evidence, "nodes/proxy") && clusterScoped {
						g.addEdge(&GraphEdge{
							From:     inst.nodeID,
							To:       SinkNodeEscape,
							Kind:     EdgeNodeProxy,
							RuleID:   "RBAC-013",
							ScopeNS:  "*",
							Weight:   1,
							Severity: SeverityCritical,
							MITRE:    h.MITRE,
							Evidence: ev + " (direct Kubelet API /run & WebSocket /exec bypassing API audit)",
						})
						// If cluster has control-plane nodes, nodes/proxy on them reaches cluster-admin too!
						for nn, isCP := range cpNodes {
							if isCP && g.Nodes["node:"+nn] != nil {
								g.addEdge(&GraphEdge{
									From:     inst.nodeID,
									To:       "node:" + nn,
									Kind:     EdgeNodeProxy,
									RuleID:   "RBAC-013",
									ScopeNS:  "*",
									Weight:   1,
									Severity: SeverityCritical,
									MITRE:    h.MITRE,
									Evidence: ev + " on control-plane node " + nn,
								})
							}
						}
					} else if strings.Contains(h.Evidence, "pods/proxy") {
						for _, w := range targetWorkloadsInScope(inst.scopeNS, h.RestrictedNames) {
							g.addEdge(&GraphEdge{
								From:     inst.nodeID,
								To:       w.nodeID,
								Kind:     EdgeNodeProxy,
								RuleID:   "RBAC-013",
								ScopeNS:  inst.scopeNS,
								Weight:   2,
								Severity: SeverityHigh,
								MITRE:    h.MITRE,
								Evidence: ev + " -> proxy to " + w.nodeID,
							})
						}
					}

				case "RBAC-014": // PV hostPath injection
					if strings.Contains(h.Evidence, "persistentvolumes") && clusterScoped {
						g.addEdge(&GraphEdge{
							From:     inst.nodeID,
							To:       SinkNodeEscape,
							Kind:     EdgePVHostPathInject,
							RuleID:   "RBAC-014",
							ScopeNS:  "*",
							Weight:   4,
							Severity: SeverityHigh,
							MITRE:    h.MITRE,
							Evidence: ev + " (hostPath '/' PV + PVC mount escape)",
						})
					}
				}
			}
		}
	}

	_ = idx
	_ = wl
}

func (g *AttackGraph) addPodCreateBranches(inst *scopedRoleInstance, ev string, psaRestricted map[string]bool, targetSAs []string) {
	// Branch 1: Create Pod mounting any higher-privilege SA in scope
	for _, saID := range targetSAs {
		g.addEdge(&GraphEdge{
			From:     inst.nodeID,
			To:       saID,
			Kind:     EdgePodCreateMountSA,
			RuleID:   "RBAC-007",
			ScopeNS:  inst.scopeNS,
			Weight:   2,
			Severity: SeverityHigh,
			MITRE:    "T1610 Deploy Container",
			Evidence: fmt.Sprintf("%s -> schedule pod mounting %s", ev, saID),
		})
	}

	// Branch 2: Create privileged/hostPath Pod -> sink:node-escape (mitigated by PSA Restricted)
	escapeWeight := 3
	escapeSev := SeverityCritical
	escapeNote := " (schedule privileged/hostPath pod -> host escape)"
	if inst.scopeNS != "*" && psaRestricted[inst.scopeNS] {
		escapeWeight += 4 // weight 7 under PSA Restricted
		escapeSev = SeverityMedium
		escapeNote = " (mitigated by PSA Restricted enforce=restricted in ns " + inst.scopeNS + ")"
	}
	g.addEdge(&GraphEdge{
		From:     inst.nodeID,
		To:       SinkNodeEscape,
		Kind:     EdgePodCreateEscape,
		RuleID:   "RBAC-007",
		ScopeNS:  inst.scopeNS,
		Weight:   escapeWeight,
		Severity: escapeSev,
		MITRE:    "T1611 Escape to Host",
		Evidence: ev + escapeNote,
	})
}

func (g *AttackGraph) addSecretReadBranches(inst *scopedRoleInstance, ev string, restrictedNames []string, legacyTokenSAsByNS map[string][]string) {
	// If --inspect-secret-meta revealed legacy kubernetes.io/service-account-token Secrets in scope,
	// add direct lateral movement edges to those specific SAs!
	if inst.scopeNS == "*" {
		for ns, saIDs := range legacyTokenSAsByNS {
			for _, saID := range saIDs {
				g.addEdge(&GraphEdge{
					From:     inst.nodeID,
					To:       saID,
					Kind:     EdgeSecretRead,
					RuleID:   "RBAC-009",
					ScopeNS:  ns,
					Weight:   1,
					Severity: SeverityCritical,
					MITRE:    "T1552.007 Container API Secrets",
					Evidence: fmt.Sprintf("%s -> read legacy SA token Secret for %s", ev, saID),
				})
			}
		}
	} else {
		for _, saID := range legacyTokenSAsByNS[inst.scopeNS] {
			g.addEdge(&GraphEdge{
				From:     inst.nodeID,
				To:       saID,
				Kind:     EdgeSecretRead,
				RuleID:   "RBAC-009",
				ScopeNS:  inst.scopeNS,
				Weight:   1,
				Severity: SeverityCritical,
				MITRE:    "T1552.007 Container API Secrets",
				Evidence: fmt.Sprintf("%s -> read legacy SA token Secret for %s", ev, saID),
			})
		}
	}

	// Static RBAC inference to sink:credential-theft (default path without requiring Secrets API listing)
	if len(restrictedNames) > 0 {
		// Single named Secret read in non-system namespace does not automatically reach cluster credential-theft
		if inst.scopeNS != "*" && inst.scopeNS != "kube-system" {
			return
		}
	}
	w := 3
	sev := SeverityHigh
	note := " (namespace secrets exfiltration)"
	if inst.scopeNS == "*" || inst.scopeNS == "kube-system" {
		w = 2
		sev = SeverityCritical
		note = " (cluster-wide / kube-system secrets exfiltration)"
	}
	g.addEdge(&GraphEdge{
		From:     inst.nodeID,
		To:       SinkCredentialTheft,
		Kind:     EdgeSecretRead,
		RuleID:   "RBAC-009",
		ScopeNS:  inst.scopeNS,
		Weight:   w,
		Severity: sev,
		MITRE:    "T1552.007 Container API Secrets",
		Evidence: ev + note,
	})
}
