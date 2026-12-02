package k8s

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/metadata"
)

// FetchRBACSnapshot fetches an IRSnapshot plus optional opt-in metadata-only inspection
// of legacy ServiceAccount token Secrets when inspectSecretMeta is true.
// By default (inspectSecretMeta=false), the Secrets API is NEVER called.
func (c *Client) FetchRBACSnapshot(ctx context.Context, namespace string, inspectSecretMeta bool) (*IRSnapshot, error) {
	snap, err := c.FetchIRSnapshot(ctx, namespace)
	if err != nil {
		return nil, err
	}
	if inspectSecretMeta {
		meta, warns := c.FetchLegacySATokenSecretMetadata(ctx, namespace)
		snap.SecretMeta = meta
		snap.Warnings = append(snap.Warnings, warns...)
	}
	return snap, nil
}

// FetchLegacySATokenSecretMetadata performs a strictly Metadata-only (PartialObjectMetadataList)
// query filtered to type=kubernetes.io/service-account-token Secrets.
// Zero bytes of Secret.Data are ever requested or loaded into memory.
func (c *Client) FetchLegacySATokenSecretMetadata(ctx context.Context, namespace string) ([]SecretMetadata, []string) {
	rc := c.RestConfig()
	if rc == nil {
		return nil, []string{"secrets-meta: skipped (rest config unavailable)"}
	}
	metaClient, err := metadata.NewForConfig(rc)
	if err != nil {
		return nil, []string{fmt.Sprintf("secrets-meta: %v", err)}
	}
	ns := NormalizeNamespace(namespace)
	gvr := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "secrets"}
	opts := metav1.ListOptions{
		FieldSelector: "type=kubernetes.io/service-account-token",
	}

	var list *metav1.PartialObjectMetadataList
	if ns == metav1.NamespaceAll {
		list, err = metaClient.Resource(gvr).List(ctx, opts)
	} else {
		list, err = metaClient.Resource(gvr).Namespace(ns).List(ctx, opts)
	}
	if err != nil {
		if apierrors.IsForbidden(err) {
			return nil, []string{"secrets-meta: skipped (RBAC forbidden)"}
		}
		return nil, []string{fmt.Sprintf("secrets-meta: %v", err)}
	}

	out := make([]SecretMetadata, 0, len(list.Items))
	for _, item := range list.Items {
		saName := ""
		if item.Annotations != nil {
			saName = strings.TrimSpace(item.Annotations["kubernetes.io/service-account.name"])
		}
		// Copy only safe non-secret metadata annotations
		safeAnn := map[string]string{}
		if saName != "" {
			safeAnn["kubernetes.io/service-account.name"] = saName
		}
		out = append(out, SecretMetadata{
			Namespace:          item.Namespace,
			Name:               item.Name,
			Type:               "kubernetes.io/service-account-token",
			ServiceAccountName: saName,
			Annotations:        safeAnn,
		})
	}
	return out, nil
}

// ApplyRBACRemediation executes a server-side Dry-Run or live Patch/Delete for an RBAC remediation plan.
// Always refuses execution when --readonly is active (even for dry-run? No: wait — dry-run is read-like validation,
// while live apply MUST be strictly blocked in --readonly; to stay ultra-conservative with ErrReadOnly guardrails,
// mutating calls without dryRun are strictly rejected in --readonly, and dryRun is also guarded if requested).
func (c *Client) ApplyRBACRemediation(ctx context.Context, kind ResourceKind, namespace, name string, patchType types.PatchType, patchBytes []byte, deleteObj bool, dryRun bool) (string, error) {
	if c.readOnly {
		return "", ErrReadOnly
	}
	cs := c.Clientset()
	var dryRunSlice []string
	if dryRun {
		dryRunSlice = []string{metav1.DryRunAll}
	}

	if deleteObj {
		delOpts := metav1.DeleteOptions{DryRun: dryRunSlice}
		var err error
		switch kind {
		case KindRoleBindings:
			err = cs.RbacV1().RoleBindings(namespace).Delete(ctx, name, delOpts)
		case KindClusterRoleBindings:
			err = cs.RbacV1().ClusterRoleBindings().Delete(ctx, name, delOpts)
		case KindRoles:
			err = cs.RbacV1().Roles(namespace).Delete(ctx, name, delOpts)
		case KindClusterRoles:
			err = cs.RbacV1().ClusterRoles().Delete(ctx, name, delOpts)
		default:
			return "", fmt.Errorf("remediation delete not supported for %s", kind)
		}
		if err != nil {
			return "", err
		}
		if dryRun {
			return fmt.Sprintf("Server-Side Dry-Run OK: delete %s %s", kind, formatNSName(namespace, name)), nil
		}
		return fmt.Sprintf("Deleted %s %s", kind, formatNSName(namespace, name)), nil
	}

	if len(patchBytes) == 0 {
		return "", fmt.Errorf("empty remediation patch payload")
	}
	if patchType == "" {
		patchType = types.MergePatchType
	}
	patchOpts := metav1.PatchOptions{DryRun: dryRunSlice}

	var resultObj any
	var err error
	switch kind {
	case KindServiceAccounts:
		resultObj, err = cs.CoreV1().ServiceAccounts(namespace).Patch(ctx, name, patchType, patchBytes, patchOpts)
	case KindRoleBindings:
		resultObj, err = cs.RbacV1().RoleBindings(namespace).Patch(ctx, name, patchType, patchBytes, patchOpts)
	case KindClusterRoleBindings:
		resultObj, err = cs.RbacV1().ClusterRoleBindings().Patch(ctx, name, patchType, patchBytes, patchOpts)
	case KindRoles:
		resultObj, err = cs.RbacV1().Roles(namespace).Patch(ctx, name, patchType, patchBytes, patchOpts)
	case KindClusterRoles:
		resultObj, err = cs.RbacV1().ClusterRoles().Patch(ctx, name, patchType, patchBytes, patchOpts)
	case KindDeployments:
		resultObj, err = cs.AppsV1().Deployments(namespace).Patch(ctx, name, patchType, patchBytes, patchOpts)
	case KindDaemonSets:
		resultObj, err = cs.AppsV1().DaemonSets(namespace).Patch(ctx, name, patchType, patchBytes, patchOpts)
	case KindStatefulSets:
		resultObj, err = cs.AppsV1().StatefulSets(namespace).Patch(ctx, name, patchType, patchBytes, patchOpts)
	default:
		return "", fmt.Errorf("remediation patch not supported for %s", kind)
	}
	if err != nil {
		return "", err
	}
	if dryRun {
		summary := fmt.Sprintf("Server-Side Dry-Run OK: patch %s %s", kind, formatNSName(namespace, name))
		if b, merr := json.Marshal(resultObj); merr == nil && len(b) > 0 {
			summary += fmt.Sprintf(" (validated %d bytes)", len(b))
		}
		return summary, nil
	}
	return fmt.Sprintf("Patched %s %s", kind, formatNSName(namespace, name)), nil
}

func formatNSName(ns, name string) string {
	if ns != "" {
		return ns + "/" + name
	}
	return name
}
