package k8s

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"

	authnv1 "k8s.io/api/authentication/v1"
	authzv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
	"k666s/internal/rbac/rules"
)

func (c *Client) listServiceAccounts(ctx context.Context, ns string, allNS bool) (*ResourceList, error) {
	cs := c.Clientset()
	sas, err := cs.CoreV1().ServiceAccounts(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	// Best-effort count bindings per SA for quick visibility
	rbs, _ := cs.RbacV1().RoleBindings(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
	crbs, _ := cs.RbacV1().ClusterRoleBindings().List(ctx, metav1.ListOptions{})
	var rbItems []rbacv1.RoleBinding
	if rbs != nil {
		rbItems = rbs.Items
	}
	var crbItems []rbacv1.ClusterRoleBinding
	if crbs != nil {
		crbItems = crbs.Items
	}
	return buildServiceAccountList(sas.Items, rbItems, crbItems, allNS), nil
}

func buildServiceAccountList(sas []corev1.ServiceAccount, rbs []rbacv1.RoleBinding, crbs []rbacv1.ClusterRoleBinding, allNS bool) *ResourceList {
	bindCount := map[string]int{}
	isClusterAdmin := map[string]bool{}
	for _, rb := range rbs {
		for _, sub := range rb.Subjects {
			if sub.Kind == rbacv1.ServiceAccountKind {
				subNS := sub.Namespace
				if subNS == "" {
					subNS = rb.Namespace
				}
				bindCount[subNS+"/"+sub.Name]++
			}
		}
	}
	for _, crb := range crbs {
		for _, sub := range crb.Subjects {
			if sub.Kind == rbacv1.ServiceAccountKind {
				key := sub.Namespace + "/" + sub.Name
				bindCount[key]++
				if crb.RoleRef.Name == "cluster-admin" {
					isClusterAdmin[key] = true
				}
			}
		}
	}

	cols := nsCols(allNS,
		TableColumn{Title: "NAME", Weight: 28, Min: 16},
		TableColumn{Title: "SECRETS", Weight: 9, Min: 7},
		TableColumn{Title: "BINDINGS", Weight: 10, Min: 8},
		TableColumn{Title: "PRIVILEGE", Weight: 16, Min: 10},
		TableColumn{Title: "CREATED", Weight: 19, Min: 19},
	)

	items := make([]ResourceItem, 0, len(sas))
	for _, sa := range sas {
		key := sa.Namespace + "/" + sa.Name
		cnt := bindCount[key]
		priv := "Normal"
		health := HealthOK
		if isClusterAdmin[key] {
			priv = "cluster-admin (!)"
			if !IsSystemNamespace(sa.Namespace) {
				health = HealthWarn
			}
		} else if cnt == 0 {
			priv = "NoBindings"
			health = HealthMuted
		}
		cells := withNS(allNS, sa.Namespace,
			sa.Name,
			fmt.Sprintf("%d", len(sa.Secrets)),
			fmt.Sprintf("%d", cnt),
			priv,
			FormatCreationTime(sa.CreationTimestamp.Time),
		)
		items = append(items, ResourceItem{
			Kind:       KindServiceAccounts,
			Namespace:  sa.Namespace,
			Name:       sa.Name,
			Status:     priv,
			Health:     health,
			Cells:      cells,
			SearchText: strings.ToLower(sa.Namespace + " " + sa.Name + " " + priv),
			CreatedAt:  sa.CreationTimestamp.Time,
		})
	}
	sortResourceItems(items)
	return &ResourceList{Kind: KindServiceAccounts, Columns: cols, Items: items}
}

func buildRoleList(roles []rbacv1.Role, allNS bool) *ResourceList {
	cols := nsCols(allNS,
		TableColumn{Title: "NAME", Weight: 28, Min: 16},
		TableColumn{Title: "RULES", Weight: 8, Min: 6},
		TableColumn{Title: "SUMMARY", Weight: 36, Min: 18},
		TableColumn{Title: "CREATED", Weight: 19, Min: 19},
	)
	items := make([]ResourceItem, 0, len(roles))
	for _, r := range roles {
		summary, highRisk := summarizePolicyRules(r.Rules)
		health := HealthOK
		status := "Normal"
		if highRisk {
			health = HealthWarn
			status = "HighPrivilege"
		}
		cells := withNS(allNS, r.Namespace, r.Name, fmt.Sprintf("%d", len(r.Rules)), summary, FormatCreationTime(r.CreationTimestamp.Time))
		items = append(items, ResourceItem{
			Kind:       KindRoles,
			Namespace:  r.Namespace,
			Name:       r.Name,
			Status:     status,
			Health:     health,
			Cells:      cells,
			SearchText: strings.ToLower(r.Namespace + " " + r.Name + " " + summary),
			CreatedAt:  r.CreationTimestamp.Time,
		})
	}
	sortResourceItems(items)
	return &ResourceList{Kind: KindRoles, Columns: cols, Items: items}
}

func buildClusterRoleList(roles []rbacv1.ClusterRole) *ResourceList {
	cols := []TableColumn{
		{Title: "NAME", Weight: 34, Min: 18},
		{Title: "RULES", Weight: 8, Min: 6},
		{Title: "SUMMARY", Weight: 36, Min: 18},
		{Title: "CREATED", Weight: 19, Min: 19},
	}
	items := make([]ResourceItem, 0, len(roles))
	for _, r := range roles {
		summary, highRisk := summarizePolicyRules(r.Rules)
		health := HealthOK
		status := "Normal"
		if highRisk && !strings.HasPrefix(r.Name, "system:") {
			health = HealthWarn
			status = "HighPrivilege"
		}
		items = append(items, ResourceItem{
			Kind:       KindClusterRoles,
			Name:       r.Name,
			Status:     status,
			Health:     health,
			Cells:      []string{r.Name, fmt.Sprintf("%d", len(r.Rules)), summary, FormatCreationTime(r.CreationTimestamp.Time)},
			SearchText: strings.ToLower(r.Name + " " + summary),
			CreatedAt:  r.CreationTimestamp.Time,
		})
	}
	sortResourceItems(items)
	return &ResourceList{Kind: KindClusterRoles, Columns: cols, Items: items}
}

func buildRoleBindingList(rbs []rbacv1.RoleBinding, allNS bool) *ResourceList {
	cols := nsCols(allNS,
		TableColumn{Title: "NAME", Weight: 26, Min: 14},
		TableColumn{Title: "ROLE", Weight: 22, Min: 14},
		TableColumn{Title: "SUBJECTS", Weight: 32, Min: 16},
		TableColumn{Title: "CREATED", Weight: 19, Min: 19},
	)
	items := make([]ResourceItem, 0, len(rbs))
	for _, rb := range rbs {
		roleRef := rb.RoleRef.Kind + "/" + rb.RoleRef.Name
		subs := formatSubjects(rb.Subjects, rb.Namespace)
		health := HealthOK
		status := "Bound"
		if len(rb.Subjects) == 0 {
			health = HealthWarn
			status = "NoSubjects"
		}
		cells := withNS(allNS, rb.Namespace, rb.Name, roleRef, subs, FormatCreationTime(rb.CreationTimestamp.Time))
		items = append(items, ResourceItem{
			Kind:       KindRoleBindings,
			Namespace:  rb.Namespace,
			Name:       rb.Name,
			Status:     status,
			Health:     health,
			Cells:      cells,
			SearchText: strings.ToLower(rb.Namespace + " " + rb.Name + " " + roleRef + " " + subs),
			CreatedAt:  rb.CreationTimestamp.Time,
		})
	}
	sortResourceItems(items)
	return &ResourceList{Kind: KindRoleBindings, Columns: cols, Items: items}
}

func buildClusterRoleBindingList(crbs []rbacv1.ClusterRoleBinding) *ResourceList {
	cols := []TableColumn{
		{Title: "NAME", Weight: 28, Min: 16},
		{Title: "ROLE", Weight: 22, Min: 14},
		{Title: "SUBJECTS", Weight: 34, Min: 16},
		{Title: "CREATED", Weight: 19, Min: 19},
	}
	items := make([]ResourceItem, 0, len(crbs))
	for _, crb := range crbs {
		roleRef := crb.RoleRef.Kind + "/" + crb.RoleRef.Name
		subs := formatSubjects(crb.Subjects, "")
		health := HealthOK
		status := "Bound"
		if crb.RoleRef.Name == "cluster-admin" && !strings.HasPrefix(crb.Name, "system:") && crb.Name != "cluster-admin" {
			health = HealthWarn
			status = "cluster-admin"
		}
		items = append(items, ResourceItem{
			Kind:       KindClusterRoleBindings,
			Name:       crb.Name,
			Status:     status,
			Health:     health,
			Cells:      []string{crb.Name, roleRef, subs, FormatCreationTime(crb.CreationTimestamp.Time)},
			SearchText: strings.ToLower(crb.Name + " " + roleRef + " " + subs),
			CreatedAt:  crb.CreationTimestamp.Time,
		})
	}
	sortResourceItems(items)
	return &ResourceList{Kind: KindClusterRoleBindings, Columns: cols, Items: items}
}

func (c *Client) getServiceAccountDetail(ctx context.Context, namespace, name string) (*ResourceDetail, error) {
	cs := c.Clientset()
	sa, err := cs.CoreV1().ServiceAccounts(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}

	var imgPulls []string
	for _, s := range sa.ImagePullSecrets {
		imgPulls = append(imgPulls, s.Name)
	}
	var secNames []string
	for _, s := range sa.Secrets {
		secNames = append(secNames, s.Name)
	}
	autoMount := "default (true)"
	if sa.AutomountServiceAccountToken != nil {
		autoMount = fmt.Sprintf("%v", *sa.AutomountServiceAccountToken)
	}

	detail := &ResourceDetail{
		Kind:      KindServiceAccounts,
		Namespace: sa.Namespace,
		Name:      sa.Name,
		Status:    "Active",
		Health:    HealthOK,
		RawObject: sa,
	}

	// Resolve all RoleBindings & ClusterRoleBindings granting permissions to this SA
	// Batch-list Roles and ClusterRoles once to eliminate N+1 API requests.
	roleMap := make(map[string]rbacv1.Role)
	if allRoles, rerr := cs.RbacV1().Roles(metav1.NamespaceAll).List(ctx, metav1.ListOptions{}); rerr == nil {
		for _, r := range allRoles.Items {
			roleMap[r.Namespace+"/"+r.Name] = r
		}
	} else if nsRoles, nerr := cs.RbacV1().Roles(sa.Namespace).List(ctx, metav1.ListOptions{}); nerr == nil {
		for _, r := range nsRoles.Items {
			roleMap[r.Namespace+"/"+r.Name] = r
		}
	}
	var expandedCRs map[string]*rules.ExpandedClusterRole
	if allCRs, cerr := cs.RbacV1().ClusterRoles().List(ctx, metav1.ListOptions{}); cerr == nil {
		expandedCRs = rules.ExpandAggregatedClusterRoles(allCRs.Items)
	}

	resolveRoleRules := func(roleKind, roleNS, roleName string) []rules.AttributedRule {
		if roleKind == "ClusterRole" {
			if expandedCRs != nil {
				if exp, ok := expandedCRs[roleName]; ok {
					return exp.Rules
				}
			}
			// Fallback single Get only if ClusterRole list was forbidden.
			if cr, cerr := cs.RbacV1().ClusterRoles().Get(ctx, roleName, metav1.GetOptions{}); cerr == nil {
				out := make([]rules.AttributedRule, 0, len(cr.Rules))
				for _, r := range cr.Rules {
					out = append(out, rules.AttributedRule{Rule: r})
				}
				return out
			}
			return nil
		}
		if r, ok := roleMap[roleNS+"/"+roleName]; ok {
			out := make([]rules.AttributedRule, 0, len(r.Rules))
			for _, pr := range r.Rules {
				out = append(out, rules.AttributedRule{Rule: pr})
			}
			return out
		}
		if r, rerr := cs.RbacV1().Roles(roleNS).Get(ctx, roleName, metav1.GetOptions{}); rerr == nil {
			out := make([]rules.AttributedRule, 0, len(r.Rules))
			for _, pr := range r.Rules {
				out = append(out, rules.AttributedRule{Rule: pr})
			}
			return out
		}
		return nil
	}

	var effRules []PolicyRuleView
	var rels []ResourceRef
	bindingCount := 0
	implicitBindingCount := 0

	if rbs, err := cs.RbacV1().RoleBindings(metav1.NamespaceAll).List(ctx, metav1.ListOptions{}); err == nil {
		for _, rb := range rbs.Items {
			matched, viaGroup := rules.SubjectsMatchSA(rb.Subjects, rb.Namespace, sa.Namespace, sa.Name)
			if !matched {
				continue
			}
			bindingCount++
			viaTag := ""
			relLabel := "RoleBinding"
			if viaGroup != "" {
				implicitBindingCount++
				viaTag = " [via " + viaGroup + "]"
				relLabel = "Implicit RB"
			}
			rels = append(rels, ResourceRef{
				Relation:  relLabel,
				Kind:      KindRoleBindings,
				Namespace: rb.Namespace,
				Name:      rb.Name,
				Status:    rb.RoleRef.Kind + "/" + rb.RoleRef.Name + viaTag,
				Health:    HealthOK,
			})
			rk := KindRoles
			rns := rb.Namespace
			if rb.RoleRef.Kind == "ClusterRole" {
				rk = KindClusterRoles
				rns = ""
			}
			arules := resolveRoleRules(rb.RoleRef.Kind, rb.Namespace, rb.RoleRef.Name)
			rels = append(rels, ResourceRef{
				Relation:  "Granted " + rb.RoleRef.Kind,
				Kind:      rk,
				Namespace: rns,
				Name:      rb.RoleRef.Name,
				Status:    "scope: " + rb.Namespace + viaTag,
			})
			src := fmt.Sprintf("%s/%s (via RB %s)%s", rb.RoleRef.Kind, rb.RoleRef.Name, rb.Name, viaTag)
			effRules = append(effRules, attributedRulesToViews(arules, rb.Namespace, src, false)...)
		}
	}

	if crbs, err := cs.RbacV1().ClusterRoleBindings().List(ctx, metav1.ListOptions{}); err == nil {
		for _, crb := range crbs.Items {
			matched, viaGroup := rules.SubjectsMatchSA(crb.Subjects, "", sa.Namespace, sa.Name)
			if !matched {
				continue
			}
			bindingCount++
			viaTag := ""
			relLabel := "ClusterRoleBinding"
			if viaGroup != "" {
				implicitBindingCount++
				viaTag = " [via " + viaGroup + "]"
				relLabel = "Implicit CRB"
			}
			hl := HealthOK
			if crb.RoleRef.Name == "cluster-admin" && !isSystemNamespace(sa.Namespace) {
				hl = HealthWarn
				detail.Health = HealthWarn
				detail.Status = "cluster-admin"
			}
			rels = append(rels, ResourceRef{
				Relation: relLabel,
				Kind:     KindClusterRoleBindings,
				Name:     crb.Name,
				Status:   "ClusterRole/" + crb.RoleRef.Name + viaTag,
				Health:   hl,
			})
			rels = append(rels, ResourceRef{
				Relation: "Granted ClusterRole",
				Kind:     KindClusterRoles,
				Name:     crb.RoleRef.Name,
				Status:   "scope: * (cluster-wide)" + viaTag,
				Health:   hl,
			})
			arules := resolveRoleRules("ClusterRole", "", crb.RoleRef.Name)
			src := fmt.Sprintf("ClusterRole/%s (via CRB %s)%s", crb.RoleRef.Name, crb.Name, viaTag)
			effRules = append(effRules, attributedRulesToViews(arules, "*", src, true)...)
		}
	}

	// Pods using this ServiceAccount
	if pods, err := cs.CoreV1().Pods(sa.Namespace).List(ctx, metav1.ListOptions{}); err == nil {
		for _, p := range pods.Items {
			pSA := p.Spec.ServiceAccountName
			if pSA == "" {
				pSA = "default"
			}
			if pSA == sa.Name {
				_, _, _, st, hl := PodStatusSummary(&p)
				rels = append(rels, ResourceRef{
					Relation:  "Used By Pod",
					Kind:      KindPods,
					Namespace: p.Namespace,
					Name:      p.Name,
					Status:    st,
					Health:    hl,
				})
			}
		}
	}

	for _, s := range sa.Secrets {
		rels = append(rels, ResourceRef{Relation: "Secret", Kind: KindSecrets, Namespace: sa.Namespace, Name: s.Name})
	}

	bindDesc := fmt.Sprintf("%d bindings (%d via implicit groups) | %d effective rules (switch to Rules tab)", bindingCount, implicitBindingCount, len(effRules))
	if implicitBindingCount == 0 {
		bindDesc = fmt.Sprintf("%d bindings | %d effective rules (switch to Rules tab)", bindingCount, len(effRules))
	}

	cloudIAMs := rules.DetectCloudIAMAnnotations(sa.Annotations)
	cloudDisp := "-"
	if len(cloudIAMs) > 0 {
		parts := make([]string, 0, len(cloudIAMs))
		for _, ciam := range cloudIAMs {
			parts = append(parts, fmt.Sprintf("%s: %s", ciam.Provider, ciam.Identity))
		}
		cloudDisp = strings.Join(parts, "; ")
	}

	detail.Rules = effRules
	detail.Relations = rels
	detail.Sections = []DetailSection{
		{
			Title: "ServiceAccount Overview",
			Items: []KeyValue{
				{Key: "Name", Value: sa.Name},
				{Key: "Namespace", Value: sa.Namespace},
				{Key: "RBAC Subject", Value: fmt.Sprintf("system:serviceaccount:%s:%s", sa.Namespace, sa.Name)},
				{Key: "Implicit Groups", Value: fmt.Sprintf("system:serviceaccounts:%s, system:serviceaccounts, system:authenticated", sa.Namespace)},
				{Key: "Bindings / Rules", Value: bindDesc, Level: detail.Health},
				{Key: "Automount Token", Value: autoMount},
				{Key: "Cloud IAM", Value: cloudDisp},
				{Key: "Secrets", Value: emptyDash(strings.Join(secNames, ", "))},
				{Key: "ImagePullSecrets", Value: emptyDash(strings.Join(imgPulls, ", "))},
				{Key: "Quick Actions", Value: "B Bind Role | T Issue Token & Export kubeconfig | I Can-I Check | G Gen Policy"},
				{Key: "Created", Value: formatTimestamp(sa.CreationTimestamp.Time)},
			},
		},
		buildMapSection("Labels", sa.Labels),
	}
	return detail, nil
}

func (c *Client) getRoleDetail(ctx context.Context, namespace, name string) (*ResourceDetail, error) {
	cs := c.Clientset()
	role, err := cs.RbacV1().Roles(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	summary, highRisk := summarizePolicyRules(role.Rules)
	hl := HealthOK
	st := "Normal"
	if highRisk {
		hl = HealthWarn
		st = "HighPrivilege"
	}
	detail := &ResourceDetail{
		Kind:      KindRoles,
		Namespace: role.Namespace,
		Name:      role.Name,
		Status:    st,
		Health:    hl,
		RawObject: role,
		Rules:     policyRulesToViews(role.Rules, role.Namespace, "Role/"+role.Name),
		Sections: []DetailSection{
			{
				Title: "Role Overview",
				Items: []KeyValue{
					{Key: "Name", Value: role.Name},
					{Key: "Namespace", Value: role.Namespace},
					{Key: "Rules", Value: fmt.Sprintf("%d rules (%s)", len(role.Rules), summary), Level: hl},
					{Key: "Created", Value: formatTimestamp(role.CreationTimestamp.Time)},
				},
			},
			buildMapSection("Labels", role.Labels),
		},
	}
	if rbs, err := cs.RbacV1().RoleBindings(namespace).List(ctx, metav1.ListOptions{}); err == nil {
		for _, rb := range rbs.Items {
			if rb.RoleRef.Kind == "Role" && rb.RoleRef.Name == name {
				detail.Relations = append(detail.Relations, ResourceRef{
					Relation:  "Referenced By RB",
					Kind:      KindRoleBindings,
					Namespace: rb.Namespace,
					Name:      rb.Name,
					Status:    formatSubjects(rb.Subjects, rb.Namespace),
				})
			}
		}
	}
	return detail, nil
}

func (c *Client) getClusterRoleDetail(ctx context.Context, name string) (*ResourceDetail, error) {
	cs := c.Clientset()
	cr, err := cs.RbacV1().ClusterRoles().Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}

	var ruleViews []PolicyRuleView
	var contributing []string
	rawRules := cr.Rules
	if cr.AggregationRule != nil && len(cr.AggregationRule.ClusterRoleSelectors) > 0 {
		if allCRs, lerr := cs.RbacV1().ClusterRoles().List(ctx, metav1.ListOptions{}); lerr == nil {
			expanded := rules.ExpandAggregatedClusterRoles(allCRs.Items)
			if exp, ok := expanded[cr.Name]; ok {
				contributing = exp.ContributingRoles
				ruleViews = attributedRulesToViews(exp.Rules, "*", "ClusterRole/"+cr.Name, true)
				rawRules = make([]rbacv1.PolicyRule, 0, len(exp.Rules))
				for _, ar := range exp.Rules {
					rawRules = append(rawRules, ar.Rule)
				}
			}
		}
	}
	if ruleViews == nil {
		ruleViews = policyRulesToViews(cr.Rules, "*", "ClusterRole/"+cr.Name)
	}

	summary, highRisk := summarizePolicyRules(rawRules)
	hl := HealthOK
	st := "Normal"
	if highRisk && !strings.HasPrefix(cr.Name, "system:") {
		hl = HealthWarn
		st = "HighPrivilege"
	}
	overviewItems := []KeyValue{
		{Key: "Name", Value: cr.Name},
		{Key: "Rules", Value: fmt.Sprintf("%d rules (%s)", len(ruleViews), summary), Level: hl},
		{Key: "Created", Value: formatTimestamp(cr.CreationTimestamp.Time)},
	}
	if len(contributing) > 0 {
		overviewItems = append(overviewItems, KeyValue{
			Key:   "Aggregated From",
			Value: strings.Join(contributing, ", "),
		})
	}
	detail := &ResourceDetail{
		Kind:      KindClusterRoles,
		Name:      cr.Name,
		Status:    st,
		Health:    hl,
		RawObject: cr,
		Rules:     ruleViews,
		Sections: []DetailSection{
			{
				Title: "ClusterRole Overview",
				Items: overviewItems,
			},
			buildMapSection("Labels", cr.Labels),
		},
	}
	for _, child := range contributing {
		detail.Relations = append(detail.Relations, ResourceRef{
			Relation: "Aggregated Child",
			Kind:     KindClusterRoles,
			Name:     child,
			Status:   "contributes rules",
		})
	}
	if crbs, err := cs.RbacV1().ClusterRoleBindings().List(ctx, metav1.ListOptions{}); err == nil {
		for _, crb := range crbs.Items {
			if crb.RoleRef.Kind == "ClusterRole" && crb.RoleRef.Name == name {
				detail.Relations = append(detail.Relations, ResourceRef{
					Relation: "ClusterRoleBinding",
					Kind:     KindClusterRoleBindings,
					Name:     crb.Name,
					Status:   formatSubjects(crb.Subjects, ""),
				})
			}
		}
	}
	if rbs, err := cs.RbacV1().RoleBindings(metav1.NamespaceAll).List(ctx, metav1.ListOptions{}); err == nil {
		for _, rb := range rbs.Items {
			if rb.RoleRef.Kind == "ClusterRole" && rb.RoleRef.Name == name {
				detail.Relations = append(detail.Relations, ResourceRef{
					Relation:  "RoleBinding",
					Kind:      KindRoleBindings,
					Namespace: rb.Namespace,
					Name:      rb.Name,
					Status:    formatSubjects(rb.Subjects, rb.Namespace),
				})
			}
		}
	}
	return detail, nil
}

func (c *Client) getRoleBindingDetail(ctx context.Context, namespace, name string) (*ResourceDetail, error) {
	cs := c.Clientset()
	rb, err := cs.RbacV1().RoleBindings(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	detail := &ResourceDetail{
		Kind:      KindRoleBindings,
		Namespace: rb.Namespace,
		Name:      rb.Name,
		Status:    "Bound",
		Health:    HealthOK,
		RawObject: rb,
		Sections: []DetailSection{
			{
				Title: "RoleBinding Overview",
				Items: []KeyValue{
					{Key: "Name", Value: rb.Name},
					{Key: "Namespace", Value: rb.Namespace},
					{Key: "RoleRef", Value: rb.RoleRef.Kind + "/" + rb.RoleRef.Name},
					{Key: "Subjects", Value: formatSubjects(rb.Subjects, rb.Namespace)},
					{Key: "Created", Value: formatTimestamp(rb.CreationTimestamp.Time)},
				},
			},
		},
	}
	// Resolve referenced role rules and relations
	if rb.RoleRef.Kind == "ClusterRole" {
		detail.Relations = append(detail.Relations, ResourceRef{
			Relation: "RoleRef",
			Kind:     KindClusterRoles,
			Name:     rb.RoleRef.Name,
		})
		if cr, err := cs.RbacV1().ClusterRoles().Get(ctx, rb.RoleRef.Name, metav1.GetOptions{}); err == nil {
			detail.Rules = policyRulesToViews(cr.Rules, rb.Namespace, "ClusterRole/"+cr.Name)
		}
	} else {
		detail.Relations = append(detail.Relations, ResourceRef{
			Relation:  "RoleRef",
			Kind:      KindRoles,
			Namespace: rb.Namespace,
			Name:      rb.RoleRef.Name,
		})
		if r, err := cs.RbacV1().Roles(rb.Namespace).Get(ctx, rb.RoleRef.Name, metav1.GetOptions{}); err == nil {
			detail.Rules = policyRulesToViews(r.Rules, rb.Namespace, "Role/"+r.Name)
		}
	}
	for _, sub := range rb.Subjects {
		if sub.Kind == rbacv1.ServiceAccountKind {
			sns := sub.Namespace
			if sns == "" {
				sns = rb.Namespace
			}
			detail.Relations = append(detail.Relations, ResourceRef{
				Relation:  "Subject SA",
				Kind:      KindServiceAccounts,
				Namespace: sns,
				Name:      sub.Name,
			})
		}
	}
	return detail, nil
}

func (c *Client) getClusterRoleBindingDetail(ctx context.Context, name string) (*ResourceDetail, error) {
	cs := c.Clientset()
	crb, err := cs.RbacV1().ClusterRoleBindings().Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	hl := HealthOK
	st := "Bound"
	if crb.RoleRef.Name == "cluster-admin" && !strings.HasPrefix(crb.Name, "system:") && crb.Name != "cluster-admin" {
		hl = HealthWarn
		st = "cluster-admin"
	}
	detail := &ResourceDetail{
		Kind:      KindClusterRoleBindings,
		Name:      crb.Name,
		Status:    st,
		Health:    hl,
		RawObject: crb,
		Sections: []DetailSection{
			{
				Title: "ClusterRoleBinding Overview",
				Items: []KeyValue{
					{Key: "Name", Value: crb.Name},
					{Key: "RoleRef", Value: crb.RoleRef.Kind + "/" + crb.RoleRef.Name, Level: hl},
					{Key: "Subjects", Value: formatSubjects(crb.Subjects, "")},
					{Key: "Created", Value: formatTimestamp(crb.CreationTimestamp.Time)},
				},
			},
		},
	}
	detail.Relations = append(detail.Relations, ResourceRef{
		Relation: "RoleRef",
		Kind:     KindClusterRoles,
		Name:     crb.RoleRef.Name,
		Health:   hl,
	})
	if cr, err := cs.RbacV1().ClusterRoles().Get(ctx, crb.RoleRef.Name, metav1.GetOptions{}); err == nil {
		detail.Rules = policyRulesToViews(cr.Rules, "*", "ClusterRole/"+cr.Name)
	}
	for _, sub := range crb.Subjects {
		if sub.Kind == rbacv1.ServiceAccountKind {
			detail.Relations = append(detail.Relations, ResourceRef{
				Relation:  "Subject SA",
				Kind:      KindServiceAccounts,
				Namespace: sub.Namespace,
				Name:      sub.Name,
			})
		}
	}
	return detail, nil
}

// CreateServiceAccount creates a new ServiceAccount in the given namespace.
func (c *Client) CreateServiceAccount(ctx context.Context, namespace, name string) error {
	if c.readOnly {
		return ErrReadOnly
	}
	if namespace == "" || namespace == "all" {
		namespace = "default"
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("ServiceAccount name cannot be empty")
	}
	sa := &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
		},
	}
	_, err := c.Clientset().CoreV1().ServiceAccounts(namespace).Create(ctx, sa, metav1.CreateOptions{})
	return err
}

// BindServiceAccount creates a RoleBinding (when scopeNS != "" && scopeNS != "*")
// or ClusterRoleBinding (when scopeNS == "" || scopeNS == "*") binding a SA to a Role or ClusterRole.
func (c *Client) BindServiceAccount(ctx context.Context, saNS, saName, roleKind, roleName, scopeNS string) (string, error) {
	if c.readOnly {
		return "", ErrReadOnly
	}
	if roleKind == "" {
		roleKind = "ClusterRole"
	}
	roleName = strings.TrimSpace(roleName)
	if roleName == "" {
		return "", fmt.Errorf("role name cannot be empty")
	}
	cs := c.Clientset()
	sub := rbacv1.Subject{
		Kind:      rbacv1.ServiceAccountKind,
		Name:      saName,
		Namespace: saNS,
	}
	roleRef := rbacv1.RoleRef{
		APIGroup: rbacv1.GroupName,
		Kind:     roleKind,
		Name:     roleName,
	}

	bindingName := sanitizeBindingName(fmt.Sprintf("k666s-%s-%s", saName, roleName))
	if scopeNS == "" || scopeNS == "*" || scopeNS == "cluster" {
		if roleKind != "ClusterRole" {
			return "", fmt.Errorf("cluster-wide binding can only reference a ClusterRole")
		}
		crb := &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name: sanitizeBindingName(fmt.Sprintf("k666s-%s-%s-%s", saNS, saName, roleName)),
			},
			Subjects: []rbacv1.Subject{sub},
			RoleRef:  roleRef,
		}
		created, err := cs.RbacV1().ClusterRoleBindings().Create(ctx, crb, metav1.CreateOptions{})
		if err != nil {
			return "", err
		}
		return "ClusterRoleBinding/" + created.Name, nil
	}

	rb := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:      bindingName,
			Namespace: scopeNS,
		},
		Subjects: []rbacv1.Subject{sub},
		RoleRef:  roleRef,
	}
	created, err := cs.RbacV1().RoleBindings(scopeNS).Create(ctx, rb, metav1.CreateOptions{})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("RoleBinding/%s/%s", created.Namespace, created.Name), nil
}

// CreateServiceAccountToken requests a short-lived JWT via the native Kubernetes TokenRequest API.
func (c *Client) CreateServiceAccountToken(ctx context.Context, namespace, name string, expirationSeconds int64) (*SATokenResult, error) {
	if c.readOnly {
		return nil, ErrReadOnly
	}
	if expirationSeconds <= 0 {
		expirationSeconds = 86400 // 24h
	}
	tr := &authnv1.TokenRequest{
		Spec: authnv1.TokenRequestSpec{
			ExpirationSeconds: &expirationSeconds,
		},
	}
	resp, err := c.Clientset().CoreV1().ServiceAccounts(namespace).CreateToken(ctx, name, tr, metav1.CreateOptions{})
	if err != nil {
		return nil, fmt.Errorf("failed to issue SA token: %w", err)
	}
	return &SATokenResult{
		Namespace: namespace,
		Name:      name,
		Token:     resp.Status.Token,
		ExpiresAt: resp.Status.ExpirationTimestamp.Time,
	}, nil
}

// ExportSAKubeconfig writes a self-contained kubeconfig file authenticated with the SA token.
func (c *Client) ExportSAKubeconfig(res *SATokenResult) (string, error) {
	if res == nil || res.Token == "" {
		return "", fmt.Errorf("token is empty, cannot export")
	}
	rc := c.RestConfig()
	if rc == nil {
		return "", fmt.Errorf("cluster rest config unavailable")
	}
	var caData []byte
	if len(rc.CAData) > 0 {
		caData = append([]byte(nil), rc.CAData...)
	} else if rc.CAFile != "" {
		if b, err := os.ReadFile(rc.CAFile); err == nil {
			caData = b
		}
	}

	clusterName := c.CurrentContext()
	if clusterName == "" {
		clusterName = "k8s"
	}
	ctxUser := fmt.Sprintf("sa-%s-%s", res.Namespace, res.Name)
	ctxKey := fmt.Sprintf("%s@%s", ctxUser, clusterName)

	clusterCfg := &clientcmdapi.Cluster{
		Server:                   rc.Host,
		CertificateAuthorityData: caData,
	}
	// Preserve TLS verification by default (including clusters using public system CAs);
	// only set InsecureSkipTLSVerify when the active rest.Config explicitly opted into Insecure.
	if len(caData) == 0 && rc.Insecure {
		clusterCfg.InsecureSkipTLSVerify = true
	}

	kubeCfg := clientcmdapi.Config{
		APIVersion: "v1",
		Kind:       "Config",
		Clusters: map[string]*clientcmdapi.Cluster{
			clusterName: clusterCfg,
		},
		Contexts: map[string]*clientcmdapi.Context{
			ctxKey: {
				Cluster:   clusterName,
				Namespace: res.Namespace,
				AuthInfo:  ctxUser,
			},
		},
		CurrentContext: ctxKey,
		AuthInfos: map[string]*clientcmdapi.AuthInfo{
			ctxUser: {
				Token: res.Token,
			},
		},
	}

	data, err := clientcmd.Write(kubeCfg)
	if err != nil {
		return "", fmt.Errorf("failed to serialize kubeconfig: %w", err)
	}

	fname := fmt.Sprintf("kubeconfig-sa-%s-%s.yaml", sanitizeBindingName(res.Namespace), sanitizeBindingName(res.Name))
	if err := os.WriteFile(fname, data, 0600); err != nil {
		return "", err
	}
	return fname, nil
}

// CheckPermission runs a SubjectAccessReview (for a ServiceAccount) or SelfSubjectAccessReview (current user).
// Supports subresources such as "pods/exec" or "serviceaccounts/token".
func (c *Client) CheckPermission(ctx context.Context, saNS, saName, targetNS, verb, resource, apiGroup string) (*PermissionCheckResult, error) {
	return c.CheckPermissionWithName(ctx, saNS, saName, targetNS, verb, resource, apiGroup, "")
}

// CheckPermissionWithName runs a SubjectAccessReview or SelfSubjectAccessReview with full subresource
// and optional resourceName support.
func (c *Client) CheckPermissionWithName(ctx context.Context, saNS, saName, targetNS, verb, resource, apiGroup, resourceName string) (*PermissionCheckResult, error) {
	verb = strings.TrimSpace(strings.ToLower(verb))
	res, sub := rules.ParseResourceSubresource(resource)
	if verb == "" || res == "" {
		return nil, fmt.Errorf("provide verb and resource, e.g.: get pods default or create pods/exec prod")
	}
	if apiGroup == "" {
		apiGroup = rules.InferAPIGroup(res)
	}
	if targetNS == "all" || targetNS == "*" {
		targetNS = ""
	}
	resourceName = strings.TrimSpace(resourceName)
	ra := &authzv1.ResourceAttributes{
		Namespace:   targetNS,
		Verb:        verb,
		Group:       apiGroup,
		Resource:    res,
		Subresource: sub,
		Name:        resourceName,
	}

	dispResource := rules.FormatResourceSubresource(res, sub)
	cs := c.Clientset()
	if saName != "" {
		if saNS == "" {
			saNS = "default"
		}
		user := fmt.Sprintf("system:serviceaccount:%s:%s", saNS, saName)
		sar := &authzv1.SubjectAccessReview{
			Spec: authzv1.SubjectAccessReviewSpec{
				User:               user,
				Groups:             []string{"system:serviceaccounts", "system:serviceaccounts:" + saNS, "system:authenticated"},
				ResourceAttributes: ra,
			},
		}
		resp, err := cs.AuthorizationV1().SubjectAccessReviews().Create(ctx, sar, metav1.CreateOptions{})
		if err != nil {
			return nil, fmt.Errorf("SubjectAccessReview failed: %w", err)
		}
		return &PermissionCheckResult{
			Subject:      user,
			Namespace:    targetNS,
			Verb:         verb,
			Resource:     dispResource,
			Subresource:  sub,
			ResourceName: resourceName,
			APIGroup:     apiGroup,
			Allowed:      resp.Status.Allowed,
			Denied:       resp.Status.Denied,
			Reason:       resp.Status.Reason,
		}, nil
	}

	ssar := &authzv1.SelfSubjectAccessReview{
		Spec: authzv1.SelfSubjectAccessReviewSpec{
			ResourceAttributes: ra,
		},
	}
	resp, err := cs.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, ssar, metav1.CreateOptions{})
	if err != nil {
		return nil, fmt.Errorf("SelfSubjectAccessReview failed: %w", err)
	}
	return &PermissionCheckResult{
		Subject:      "Current User (" + c.CurrentContext() + ")",
		Namespace:    targetNS,
		Verb:         verb,
		Resource:     dispResource,
		Subresource:  sub,
		ResourceName: resourceName,
		APIGroup:     apiGroup,
		Allowed:      resp.Status.Allowed,
		Denied:       resp.Status.Denied,
		Reason:       resp.Status.Reason,
	}, nil
}

func inferAPIGroup(resource string) string {
	return rules.InferAPIGroup(resource)
}

func policyRulesToViews(policyRules []rbacv1.PolicyRule, scope, source string) []PolicyRuleView {
	arules := make([]rules.AttributedRule, 0, len(policyRules))
	for _, r := range policyRules {
		arules = append(arules, rules.AttributedRule{Rule: r})
	}
	return attributedRulesToViews(arules, scope, source, scope == "*")
}

func attributedRulesToViews(arules []rules.AttributedRule, scope, source string, clusterScoped bool) []PolicyRuleView {
	out := make([]PolicyRuleView, 0, len(arules))
	for _, ar := range arules {
		r := ar.Rule
		groups := make([]string, 0, len(r.APIGroups))
		for _, g := range r.APIGroups {
			if g == "" {
				groups = append(groups, "core")
			} else {
				groups = append(groups, g)
			}
		}
		resources := append([]string{}, r.Resources...)
		if len(r.NonResourceURLs) > 0 {
			for _, u := range r.NonResourceURLs {
				resources = append(resources, "url:"+u)
			}
		}
		src := source
		if ar.AggregatedFrom != "" {
			src += " [Aggregated<-" + ar.AggregatedFrom + "]"
		}
		matches := rules.ClassifyPolicyRule(r, clusterScoped)
		highRisk := false
		riskSev := ""
		var ids []string
		if len(matches) > 0 {
			best := rules.HighestSeverity(matches)
			riskSev = best.String()
			highRisk = best <= rules.SeverityHigh
			for _, m := range matches {
				ids = append(ids, m.RuleID)
			}
		}
		out = append(out, PolicyRuleView{
			Scope:         scope,
			Source:        src,
			APIGroups:     emptyDash(strings.Join(groups, ",")),
			Resources:     emptyDash(strings.Join(resources, ",")),
			ResourceNames: emptyDash(strings.Join(r.ResourceNames, ",")),
			Verbs:         emptyDash(strings.Join(r.Verbs, ",")),
			HighRisk:      highRisk,
			RiskSeverity:  riskSev,
			RuleIDs:       strings.Join(ids, ","),
		})
	}
	return out
}

// IsHighRiskRule delegates to the unified RBAC risk dictionary in internal/rbac/rules.
func IsHighRiskRule(r rbacv1.PolicyRule) bool {
	return rules.IsHighRiskRule(r)
}

func summarizePolicyRules(rules []rbacv1.PolicyRule) (string, bool) {
	if len(rules) == 0 {
		return "-", false
	}
	resSet := map[string]bool{}
	highRisk := false
	for _, r := range rules {
		if IsHighRiskRule(r) {
			highRisk = true
		}
		for _, res := range r.Resources {
			resSet[res] = true
		}
	}
	var resList []string
	for k := range resSet {
		resList = append(resList, k)
	}
	sort.Strings(resList)
	if len(resList) > 5 {
		resList = append(resList[:5], fmt.Sprintf("+%d", len(resList)-5))
	}
	s := strings.Join(resList, ",")
	if highRisk {
		s = "[HIGH] " + s
	}
	return s, highRisk
}

func formatSubjects(subs []rbacv1.Subject, defaultNS string) string {
	if len(subs) == 0 {
		return "-"
	}
	var parts []string
	for _, s := range subs {
		switch s.Kind {
		case rbacv1.ServiceAccountKind:
			ns := s.Namespace
			if ns == "" {
				ns = defaultNS
			}
			parts = append(parts, fmt.Sprintf("SA:%s/%s", ns, s.Name))
		case rbacv1.UserKind:
			parts = append(parts, "User:"+s.Name)
		case rbacv1.GroupKind:
			parts = append(parts, "Group:"+s.Name)
		default:
			parts = append(parts, s.Kind+":"+s.Name)
		}
	}
	return strings.Join(parts, ", ")
}

// IsSystemNamespace reports whether ns is a well-known Kubernetes control-plane/system namespace.
func IsSystemNamespace(ns string) bool {
	return ns == "kube-system" || ns == "kube-public" || ns == "kube-node-lease" || ns == "kube-flannel"
}

func isSystemNamespace(ns string) bool {
	return IsSystemNamespace(ns)
}

func sanitizeBindingName(s string) string {
	s = strings.ToLower(s)
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-.")
	if len(out) > 63 {
		out = strings.TrimRight(out[:63], "-.")
	}
	if out == "" {
		return "k666s-binding"
	}
	return out
}
