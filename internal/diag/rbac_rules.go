package diag

import (
	"fmt"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
	"k666s/internal/k8s"
)

func analyzeRBAC(snap *k8s.ClusterSnapshot) []Finding {
	var out []Finding

	// Build lookup maps (only validate references when the corresponding list was fetched)
	roleSet := make(map[string]bool, len(snap.Roles))
	for _, r := range snap.Roles {
		roleSet[r.Namespace+"/"+r.Name] = true
	}
	crSet := make(map[string]bool, len(snap.ClusterRoles))
	for _, cr := range snap.ClusterRoles {
		crSet[cr.Name] = true
	}
	saSet := make(map[string]bool, len(snap.ServiceAccounts))
	for _, sa := range snap.ServiceAccounts {
		saSet[sa.Namespace+"/"+sa.Name] = true
	}
	allNS := snap.Namespace == "" || snap.Namespace == "all" || snap.Namespace == "*"

	// 1. Check RoleBindings
	for _, rb := range snap.RoleBindings {
		if isSystemRBAC(rb.Namespace, rb.Name) {
			continue
		}
		// Dangling RoleRef
		if rb.RoleRef.Kind == "Role" && len(snap.Roles) > 0 && !roleSet[rb.Namespace+"/"+rb.RoleRef.Name] {
			out = append(out, Finding{
				Severity:   SeverityWarning,
				Category:   "RBAC 悬空绑定",
				Kind:       k8s.KindRoleBindings,
				Namespace:  rb.Namespace,
				Name:       rb.Name,
				Title:      fmt.Sprintf("引用的 Role/%s 不存在", rb.RoleRef.Name),
				RootCause:  fmt.Sprintf("RoleBinding %s/%s 指向的 Role/%s 在当前命名空间中不存在，授权无效", rb.Namespace, rb.Name, rb.RoleRef.Name),
				Suggestion: "创建对应的 Role 或按 E 修正 RoleBinding 中的 roleRef.name",
			})
		} else if rb.RoleRef.Kind == "ClusterRole" && len(snap.ClusterRoles) > 0 && !crSet[rb.RoleRef.Name] {
			out = append(out, Finding{
				Severity:   SeverityWarning,
				Category:   "RBAC 悬空绑定",
				Kind:       k8s.KindRoleBindings,
				Namespace:  rb.Namespace,
				Name:       rb.Name,
				Title:      fmt.Sprintf("引用的 ClusterRole/%s 不存在", rb.RoleRef.Name),
				RootCause:  fmt.Sprintf("RoleBinding %s/%s 指向的 ClusterRole/%s 不存在，授权无效", rb.Namespace, rb.Name, rb.RoleRef.Name),
				Suggestion: "核对 ClusterRole 名称或删除失效的 RoleBinding",
			})
		}

		for _, sub := range rb.Subjects {
			if sub.Kind != rbacv1.ServiceAccountKind {
				continue
			}
			sns := sub.Namespace
			if sns == "" {
				sns = rb.Namespace
			}
			// Check missing SA (when in same namespace or viewing all namespaces)
			if len(snap.ServiceAccounts) > 0 && (allNS || sns == snap.Namespace) && !saSet[sns+"/"+sub.Name] {
				out = append(out, Finding{
					Severity:   SeverityWarning,
					Category:   "RBAC 主体缺失",
					Kind:       k8s.KindRoleBindings,
					Namespace:  rb.Namespace,
					Name:       rb.Name,
					Title:      fmt.Sprintf("绑定的 SA %s/%s 不存在", sns, sub.Name),
					RootCause:  fmt.Sprintf("RoleBinding %s/%s 授权给了不存在的 ServiceAccount %s/%s", rb.Namespace, rb.Name, sns, sub.Name),
					Suggestion: "在 ServiceAccounts 视图按 a 创建对应 SA，或清理该无效绑定",
				})
			}
			// Overly permissive default SA
			if sub.Name == "default" && isHighPrivilegeRoleName(rb.RoleRef.Name) {
				out = append(out, Finding{
					Severity:   SeverityWarning,
					Category:   "RBAC 权限过宽",
					Kind:       k8s.KindServiceAccounts,
					Namespace:  sns,
					Name:       sub.Name,
					Title:      fmt.Sprintf("default SA 绑定了高危角色 %s", rb.RoleRef.Name),
					RootCause:  fmt.Sprintf("默认 ServiceAccount (%s/default) 通过 RoleBinding/%s 获得了 %s 权限，同命名空间所有未指定 SA 的 Pod 都会继承该权限", sns, rb.Name, rb.RoleRef.Name),
					Suggestion: "建议为业务创建专用 ServiceAccount 并遵循最小权限原则",
				})
			}
		}
	}

	// 2. Check ClusterRoleBindings
	for _, crb := range snap.ClusterRoleBindings {
		if isSystemRBAC("", crb.Name) {
			continue
		}
		// Only inspect CRBs relevant to selected namespace when namespace-filtered
		if !allNS && !crbTouchesNamespace(crb.Subjects, snap.Namespace) {
			continue
		}
		if len(snap.ClusterRoles) > 0 && !crSet[crb.RoleRef.Name] {
			out = append(out, Finding{
				Severity:   SeverityWarning,
				Category:   "RBAC 悬空绑定",
				Kind:       k8s.KindClusterRoleBindings,
				Name:       crb.Name,
				Title:      fmt.Sprintf("引用的 ClusterRole/%s 不存在", crb.RoleRef.Name),
				RootCause:  fmt.Sprintf("ClusterRoleBinding %s 指向的 ClusterRole/%s 不存在", crb.Name, crb.RoleRef.Name),
				Suggestion: "核对 ClusterRole 名称或删除失效的 ClusterRoleBinding",
			})
		}

		for _, sub := range crb.Subjects {
			if sub.Kind != rbacv1.ServiceAccountKind {
				continue
			}
			if !isSystemNS(sub.Namespace) && crb.RoleRef.Name == "cluster-admin" {
				out = append(out, Finding{
					Severity:   SeverityWarning,
					Category:   "RBAC 高危权限",
					Kind:       k8s.KindClusterRoleBindings,
					Name:       crb.Name,
					Title:      fmt.Sprintf("非系统 SA %s/%s 拥有 cluster-admin", sub.Namespace, sub.Name),
					RootCause:  fmt.Sprintf("ClusterRoleBinding %s 将集群最高权限 cluster-admin 授予了 %s/%s", crb.Name, sub.Namespace, sub.Name),
					Suggestion: "按 Enter 检查该绑定，生产环境建议降级为最小权限自定义 Role/ClusterRole",
				})
			}
			if sub.Name == "default" && !isSystemNS(sub.Namespace) && isHighPrivilegeRoleName(crb.RoleRef.Name) {
				out = append(out, Finding{
					Severity:   SeverityWarning,
					Category:   "RBAC 权限过宽",
					Kind:       k8s.KindServiceAccounts,
					Namespace:  sub.Namespace,
					Name:       sub.Name,
					Title:      fmt.Sprintf("default SA 拥有集群级角色 %s", crb.RoleRef.Name),
					RootCause:  fmt.Sprintf("默认 SA %s/default 通过 ClusterRoleBinding/%s 获得了全集群 %s 权限", sub.Namespace, crb.Name, crb.RoleRef.Name),
					Suggestion: "移除 default SA 的集群级高危绑定，改用专用 ServiceAccount",
				})
			}
		}
	}

	return out
}

func isSystemRBAC(ns, name string) bool {
	if isSystemNS(ns) {
		return true
	}
	return strings.HasPrefix(name, "system:") || name == "cluster-admin" || strings.HasPrefix(name, "kubeadm:")
}

func isSystemNS(ns string) bool {
	return ns == "kube-system" || ns == "kube-public" || ns == "kube-node-lease" || ns == "kube-flannel"
}

func isHighPrivilegeRoleName(name string) bool {
	return name == "cluster-admin" || name == "admin" || name == "edit"
}

func crbTouchesNamespace(subs []rbacv1.Subject, ns string) bool {
	for _, s := range subs {
		if s.Kind == rbacv1.ServiceAccountKind && s.Namespace == ns {
			return true
		}
	}
	return false
}
