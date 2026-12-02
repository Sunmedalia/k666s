package rbac

import (
	"fmt"
	"os"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
	"sigs.k8s.io/yaml"
	"k666s/internal/k8s"
)

// Whitelist configures Krane-inspired fine-grained exemptions for legitimate system components
// and trusted third-party operators (e.g., cert-manager, ingress-nginx, velero).
// SECURITY INVARIANT: system:anonymous, system:unauthenticated, and built-in cluster-admin CRB
// tampering can NEVER be whitelisted or bypassed.
type Whitelist struct {
	Namespaces []string          `json:"namespaces,omitempty" yaml:"namespaces,omitempty"`
	Subjects   []string          `json:"subjects,omitempty" yaml:"subjects,omitempty"`   // e.g. "SA:cert-manager/cert-manager" or "Group:system:masters"
	Bindings   []string          `json:"bindings,omitempty" yaml:"bindings,omitempty"`   // e.g. "CRB/cert-manager-controller" or "RB/prod/my-rb" or exact name
	Roles      []string          `json:"roles,omitempty" yaml:"roles,omitempty"`         // e.g. "ClusterRole/velero-server" or exact name
	Rules      []WhitelistRule   `json:"rules,omitempty" yaml:"rules,omitempty"`         // granular rule+subject exceptions

	nsSet      map[string]bool
	subjectSet map[string]bool
	bindingSet map[string]bool
	roleSet    map[string]bool
}

// WhitelistRule exempts a specific (subject, ruleId) pair with an audit reason.
type WhitelistRule struct {
	Subject string `json:"subject" yaml:"subject"`
	RuleID  string `json:"ruleId,omitempty" yaml:"ruleId,omitempty"`
	Reason  string `json:"reason,omitempty" yaml:"reason,omitempty"`
}

// DefaultWhitelist returns the baseline system whitelist aligned with Kubernetes control-plane defaults.
func DefaultWhitelist() *Whitelist {
	w := &Whitelist{
		Namespaces: []string{
			"kube-system",
			"kube-public",
			"kube-node-lease",
			"kube-flannel",
		},
		Subjects: []string{
			"Group:system:masters",
			"User:system:kube-controller-manager",
			"User:system:kube-scheduler",
			"User:system:kube-proxy",
			"User:system:apiserver",
		},
		Bindings: []string{
			"cluster-admin",
		},
	}
	w.compile()
	return w
}

// LoadWhitelist loads a user YAML/JSON whitelist file and merges it onto DefaultWhitelist.
func LoadWhitelist(path string) (*Whitelist, error) {
	if strings.TrimSpace(path) == "" {
		return DefaultWhitelist(), nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read whitelist file %s: %w", path, err)
	}
	return ParseWhitelist(raw)
}

// ParseWhitelist parses YAML/JSON whitelist data and merges it onto DefaultWhitelist.
func ParseWhitelist(data []byte) (*Whitelist, error) {
	base := DefaultWhitelist()
	var user Whitelist
	if err := yaml.Unmarshal(data, &user); err != nil {
		return nil, fmt.Errorf("failed to parse whitelist YAML: %w", err)
	}
	base.Namespaces = append(base.Namespaces, user.Namespaces...)
	base.Subjects = append(base.Subjects, user.Subjects...)
	base.Bindings = append(base.Bindings, user.Bindings...)
	base.Roles = append(base.Roles, user.Roles...)
	base.Rules = append(base.Rules, user.Rules...)
	base.compile()
	return base, nil
}

func (w *Whitelist) compile() {
	w.nsSet = make(map[string]bool, len(w.Namespaces))
	for _, ns := range w.Namespaces {
		if s := strings.TrimSpace(ns); s != "" {
			w.nsSet[s] = true
		}
	}
	w.subjectSet = make(map[string]bool, len(w.Subjects))
	for _, sub := range w.Subjects {
		s := strings.TrimSpace(sub)
		if s == "" || isNonExemptableSubject(s) {
			continue
		}
		w.subjectSet[s] = true
	}
	w.bindingSet = make(map[string]bool, len(w.Bindings))
	for _, b := range w.Bindings {
		if s := strings.TrimSpace(b); s != "" {
			w.bindingSet[s] = true
		}
	}
	w.roleSet = make(map[string]bool, len(w.Roles))
	for _, r := range w.Roles {
		if s := strings.TrimSpace(r); s != "" {
			w.roleSet[s] = true
		}
	}
}

func isNonExemptableSubject(sub string) bool {
	low := strings.ToLower(strings.TrimSpace(sub))
	return strings.Contains(low, "system:anonymous") || strings.Contains(low, "system:unauthenticated")
}

// IsSystemNamespace reports whether ns is in the configured system/whitelisted namespace set.
func (w *Whitelist) IsSystemNamespace(ns string) bool {
	if k8s.IsSystemNamespace(ns) {
		return true
	}
	if w == nil {
		return false
	}
	return w.nsSet[ns]
}

// IsSubjectExempt reports whether a principal is whitelisted.
// Anonymous and unauthenticated principals are NEVER exempt.
func (w *Whitelist) IsSubjectExempt(sub CanonicalSubject) bool {
	if IsAnonymousKey(sub.Key) {
		return false
	}
	if w == nil {
		return false
	}
	if sub.Kind == rbacv1.ServiceAccountKind && w.IsSystemNamespace(sub.Namespace) {
		return true
	}
	if w.subjectSet[string(sub.Key)] || w.subjectSet[sub.Name] {
		return true
	}
	if sub.Kind == rbacv1.UserKind && (strings.HasPrefix(sub.Name, "system:node:") || strings.HasPrefix(sub.Name, "system:serviceaccount:kube-system:")) {
		return true
	}
	return false
}

// IsBindingExempt reports whether a RoleBinding/ClusterRoleBinding is system-baseline or whitelisted.
// Note: callers MUST still check IsAnonymousSubject and built-in cluster-admin tampering unconditionally.
func (w *Whitelist) IsBindingExempt(kind, ns, name string) bool {
	if ns != "" && w.IsSystemNamespace(ns) {
		return true
	}
	if strings.HasPrefix(name, "system:") || strings.HasPrefix(name, "kubeadm:") {
		return true
	}
	if w == nil {
		return name == "cluster-admin"
	}
	if w.bindingSet[name] || w.bindingSet[kind+"/"+name] {
		return true
	}
	if ns != "" && (w.bindingSet[kind+"/"+ns+"/"+name] || w.bindingSet["RB/"+ns+"/"+name]) {
		return true
	}
	if kind == "ClusterRoleBinding" && w.bindingSet["CRB/"+name] {
		return true
	}
	return false
}

// IsRoleExempt reports whether a Role/ClusterRole is whitelisted.
func (w *Whitelist) IsRoleExempt(kind, ns, name string) bool {
	if ns != "" && w.IsSystemNamespace(ns) {
		return true
	}
	if strings.HasPrefix(name, "system:") || strings.HasPrefix(name, "kubeadm:") {
		return true
	}
	if w == nil {
		return false
	}
	if w.roleSet[name] || w.roleSet[kind+"/"+name] {
		return true
	}
	if ns != "" && w.roleSet[kind+"/"+ns+"/"+name] {
		return true
	}
	return false
}

// IsRuleExempt checks granular (subject, ruleID) exceptions, while refusing to exempt anonymous subjects.
func (w *Whitelist) IsRuleExempt(subjectKey SubjectKey, ruleID string) bool {
	if IsAnonymousKey(subjectKey) || w == nil {
		return false
	}
	for _, r := range w.Rules {
		if isNonExemptableSubject(r.Subject) {
			continue
		}
		if r.Subject == string(subjectKey) && (r.RuleID == "" || r.RuleID == ruleID) {
			return true
		}
	}
	return false
}

// IsExpectedAnonymousRole returns true for standard public discovery ClusterRoles that Kubernetes
// legitimately binds to system:unauthenticated / system:anonymous.
func IsExpectedAnonymousRole(roleName string) bool {
	return roleName == "system:public-info-viewer" || roleName == "system:discovery" || roleName == "system:basic-user"
}

// IsClusterAdminTamperedSubject reports whether a subject inside the built-in ClusterRoleBinding/cluster-admin
// is unexpected (only Group/system:masters is standard).
func IsClusterAdminTamperedSubject(sub rbacv1.Subject) bool {
	return !(sub.Kind == rbacv1.GroupKind && sub.Name == "system:masters")
}
