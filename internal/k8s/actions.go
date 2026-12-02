package k8s

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/yaml"
)

// Scale updates replica count for a Deployment or StatefulSet.
func (c *Client) Scale(ctx context.Context, kind ResourceKind, namespace, name string, replicas int32) error {
	if c.readOnly {
		return ErrReadOnly
	}
	if replicas < 0 {
		return fmt.Errorf("replicas cannot be negative")
	}
	cs := c.Clientset()
	switch kind {
	case KindDeployments:
		scale, err := cs.AppsV1().Deployments(namespace).GetScale(ctx, name, metav1.GetOptions{})
		if err != nil {
			return err
		}
		scale.Spec.Replicas = replicas
		_, err = cs.AppsV1().Deployments(namespace).UpdateScale(ctx, name, scale, metav1.UpdateOptions{})
		return err
	case KindStatefulSets:
		scale, err := cs.AppsV1().StatefulSets(namespace).GetScale(ctx, name, metav1.GetOptions{})
		if err != nil {
			return err
		}
		scale.Spec.Replicas = replicas
		_, err = cs.AppsV1().StatefulSets(namespace).UpdateScale(ctx, name, scale, metav1.UpdateOptions{})
		return err
	default:
		return fmt.Errorf("%s does not support scaling", kind)
	}
}

// RolloutRestart triggers a rolling restart by patching the pod template annotation.
func (c *Client) RolloutRestart(ctx context.Context, kind ResourceKind, namespace, name string) error {
	if c.readOnly {
		return ErrReadOnly
	}
	patchObj := map[string]any{
		"spec": map[string]any{
			"template": map[string]any{
				"metadata": map[string]any{
					"annotations": map[string]string{
						"kubectl.kubernetes.io/restartedAt": time.Now().Format(time.RFC3339),
					},
				},
			},
		},
	}
	patchBytes, err := json.Marshal(patchObj)
	if err != nil {
		return err
	}
	cs := c.Clientset()
	switch kind {
	case KindDeployments:
		_, err = cs.AppsV1().Deployments(namespace).Patch(ctx, name, types.StrategicMergePatchType, patchBytes, metav1.PatchOptions{})
		return err
	case KindStatefulSets:
		_, err = cs.AppsV1().StatefulSets(namespace).Patch(ctx, name, types.StrategicMergePatchType, patchBytes, metav1.PatchOptions{})
		return err
	case KindDaemonSets:
		_, err = cs.AppsV1().DaemonSets(namespace).Patch(ctx, name, types.StrategicMergePatchType, patchBytes, metav1.PatchOptions{})
		return err
	default:
		return fmt.Errorf("%s does not support rollout restart", kind)
	}
}

// Delete deletes a Kubernetes resource, with optional force deletion for Pods.
func (c *Client) Delete(ctx context.Context, kind ResourceKind, namespace, name string, force bool) error {
	if c.readOnly {
		return ErrReadOnly
	}
	opts := metav1.DeleteOptions{}
	if force {
		zero := int64(0)
		opts.GracePeriodSeconds = &zero
	}
	cs := c.Clientset()
	switch kind {
	case KindPods:
		return cs.CoreV1().Pods(namespace).Delete(ctx, name, opts)
	case KindDeployments:
		return cs.AppsV1().Deployments(namespace).Delete(ctx, name, opts)
	case KindStatefulSets:
		return cs.AppsV1().StatefulSets(namespace).Delete(ctx, name, opts)
	case KindDaemonSets:
		return cs.AppsV1().DaemonSets(namespace).Delete(ctx, name, opts)
	case KindJobs:
		bg := metav1.DeletePropagationBackground
		opts.PropagationPolicy = &bg
		return cs.BatchV1().Jobs(namespace).Delete(ctx, name, opts)
	case KindCronJobs:
		return cs.BatchV1().CronJobs(namespace).Delete(ctx, name, opts)
	case KindServices:
		return cs.CoreV1().Services(namespace).Delete(ctx, name, opts)
	case KindIngresses:
		return cs.NetworkingV1().Ingresses(namespace).Delete(ctx, name, opts)
	case KindNetworkPolicies:
		return cs.NetworkingV1().NetworkPolicies(namespace).Delete(ctx, name, opts)
	case KindConfigMaps:
		return cs.CoreV1().ConfigMaps(namespace).Delete(ctx, name, opts)
	case KindSecrets:
		return cs.CoreV1().Secrets(namespace).Delete(ctx, name, opts)
	case KindPVCs:
		return cs.CoreV1().PersistentVolumeClaims(namespace).Delete(ctx, name, opts)
	case KindPVs:
		return cs.CoreV1().PersistentVolumes().Delete(ctx, name, opts)
	case KindNamespaces:
		return cs.CoreV1().Namespaces().Delete(ctx, name, opts)
	case KindServiceAccounts:
		return cs.CoreV1().ServiceAccounts(namespace).Delete(ctx, name, opts)
	case KindRoles:
		return cs.RbacV1().Roles(namespace).Delete(ctx, name, opts)
	case KindClusterRoles:
		return cs.RbacV1().ClusterRoles().Delete(ctx, name, opts)
	case KindRoleBindings:
		return cs.RbacV1().RoleBindings(namespace).Delete(ctx, name, opts)
	case KindClusterRoleBindings:
		return cs.RbacV1().ClusterRoleBindings().Delete(ctx, name, opts)
	default:
		return fmt.Errorf("delete is not supported for %s", kind)
	}
}

// SetNodeUnschedulable cordons (true) or uncordons (false) a Node.
func (c *Client) SetNodeUnschedulable(ctx context.Context, nodeName string, unschedulable bool) error {
	if c.readOnly {
		return ErrReadOnly
	}
	patchBytes, err := json.Marshal(map[string]any{
		"spec": map[string]any{
			"unschedulable": unschedulable,
		},
	})
	if err != nil {
		return err
	}
	_, err = c.Clientset().CoreV1().Nodes().Patch(ctx, nodeName, types.MergePatchType, patchBytes, metav1.PatchOptions{})
	return err
}

// DeleteDynamic deletes any Kubernetes resource (including arbitrary CRDs) via dynamicClient.
func (c *Client) DeleteDynamic(ctx context.Context, gvr schema.GroupVersionResource, namespaced bool, namespace, name string, force bool) error {
	if c.readOnly {
		return ErrReadOnly
	}
	dyn := c.DynamicClient()
	if dyn == nil {
		return fmt.Errorf("dynamic client unavailable")
	}
	opts := metav1.DeleteOptions{}
	if force {
		zero := int64(0)
		opts.GracePeriodSeconds = &zero
	}
	if namespaced {
		return dyn.Resource(gvr).Namespace(namespace).Delete(ctx, name, opts)
	}
	return dyn.Resource(gvr).Delete(ctx, name, opts)
}

// ApplyYAML updates an edited YAML manifest back into the cluster using the dynamic client.
func (c *Client) ApplyYAML(ctx context.Context, kind ResourceKind, namespace, name string, yamlText string) error {
	if c.readOnly {
		return ErrReadOnly
	}
	gvr, namespaced, ok := resourceKindToGVR(kind)
	if !ok {
		return fmt.Errorf("YAML edit is not supported for %s", kind)
	}
	return c.ApplyYAMLDynamic(ctx, gvr, namespaced, namespace, name, yamlText)
}

// ApplyYAMLDynamic updates an edited YAML manifest for any GVR (built-in or CRD).
func (c *Client) ApplyYAMLDynamic(ctx context.Context, gvr schema.GroupVersionResource, namespaced bool, namespace, name, yamlText string) error {
	if c.readOnly {
		return ErrReadOnly
	}
	dyn := c.DynamicClient()
	if dyn == nil {
		return fmt.Errorf("dynamic client unavailable")
	}
	jsonBytes, err := yaml.YAMLToJSON([]byte(yamlText))
	if err != nil {
		return fmt.Errorf("YAML parse error: %w", err)
	}
	obj := &unstructured.Unstructured{}
	if err := json.Unmarshal(jsonBytes, &obj.Object); err != nil {
		return fmt.Errorf("object unmarshal error: %w", err)
	}
	// Strip status so API server doesn't reject status mutations
	delete(obj.Object, "status")

	var resClient interface {
		Get(context.Context, string, metav1.GetOptions, ...string) (*unstructured.Unstructured, error)
		Update(context.Context, *unstructured.Unstructured, metav1.UpdateOptions, ...string) (*unstructured.Unstructured, error)
	}
	if namespaced {
		resClient = dyn.Resource(gvr).Namespace(namespace)
	} else {
		resClient = dyn.Resource(gvr)
	}

	// Preserve current resourceVersion if the user edited a compact YAML without it
	if obj.GetResourceVersion() == "" {
		existing, err := resClient.Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return fmt.Errorf("failed to fetch current resourceVersion: %w", err)
		}
		obj.SetResourceVersion(existing.GetResourceVersion())
	}

	_, err = resClient.Update(ctx, obj, metav1.UpdateOptions{})
	if err != nil {
		return fmt.Errorf("update failed: %w", err)
	}
	return nil
}

// ResourceKindToGVR maps a built-in ResourceKind to its GroupVersionResource and namespaced flag.
func ResourceKindToGVR(kind ResourceKind) (schema.GroupVersionResource, bool, bool) {
	switch kind {
	case KindPods:
		return schema.GroupVersionResource{Group: "", Version: "v1", Resource: "pods"}, true, true
	case KindDeployments:
		return schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}, true, true
	case KindStatefulSets:
		return schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "statefulsets"}, true, true
	case KindDaemonSets:
		return schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "daemonsets"}, true, true
	case KindJobs:
		return schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "jobs"}, true, true
	case KindCronJobs:
		return schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "cronjobs"}, true, true
	case KindServices:
		return schema.GroupVersionResource{Group: "", Version: "v1", Resource: "services"}, true, true
	case KindIngresses:
		return schema.GroupVersionResource{Group: "networking.k8s.io", Version: "v1", Resource: "ingresses"}, true, true
	case KindEndpoints:
		return schema.GroupVersionResource{Group: "", Version: "v1", Resource: "endpoints"}, true, true
	case KindNetworkPolicies:
		return schema.GroupVersionResource{Group: "networking.k8s.io", Version: "v1", Resource: "networkpolicies"}, true, true
	case KindConfigMaps:
		return schema.GroupVersionResource{Group: "", Version: "v1", Resource: "configmaps"}, true, true
	case KindSecrets:
		return schema.GroupVersionResource{Group: "", Version: "v1", Resource: "secrets"}, true, true
	case KindPVCs:
		return schema.GroupVersionResource{Group: "", Version: "v1", Resource: "persistentvolumeclaims"}, true, true
	case KindPVs:
		return schema.GroupVersionResource{Group: "", Version: "v1", Resource: "persistentvolumes"}, false, true
	case KindStorageClasses:
		return schema.GroupVersionResource{Group: "storage.k8s.io", Version: "v1", Resource: "storageclasses"}, false, true
	case KindNodes:
		return schema.GroupVersionResource{Group: "", Version: "v1", Resource: "nodes"}, false, true
	case KindNamespaces:
		return schema.GroupVersionResource{Group: "", Version: "v1", Resource: "namespaces"}, false, true
	case KindEvents:
		return schema.GroupVersionResource{Group: "", Version: "v1", Resource: "events"}, true, true
	case KindServiceAccounts:
		return schema.GroupVersionResource{Group: "", Version: "v1", Resource: "serviceaccounts"}, true, true
	case KindRoles:
		return schema.GroupVersionResource{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "roles"}, true, true
	case KindClusterRoles:
		return schema.GroupVersionResource{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "clusterroles"}, false, true
	case KindRoleBindings:
		return schema.GroupVersionResource{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "rolebindings"}, true, true
	case KindClusterRoleBindings:
		return schema.GroupVersionResource{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "clusterrolebindings"}, false, true
	default:
		return schema.GroupVersionResource{}, false, false
	}
}

func resourceKindToGVR(kind ResourceKind) (schema.GroupVersionResource, bool, bool) {
	if kind == KindEvents || kind == KindEndpoints {
		return schema.GroupVersionResource{}, false, false
	}
	return ResourceKindToGVR(kind)
}
