package k8s

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	// DebugProfileAuto builds a PodSecurity-restricted-compatible SecurityContext matching the target container UID.
	DebugProfileAuto = "auto"
	// DebugProfileForensic requests CAP_SYS_PTRACE when namespace PSA allows it for cross-UID /proc/<pid>/root inspection.
	DebugProfileForensic = "forensic"
	// EphemeralDebugPrefix identifies ephemeral debug containers created by k666s IR.
	EphemeralDebugPrefix = "k666s-ir-dbg-"
)

// EphemeralCollectorOptions configures a cdebug-style ephemeral debug container collector
// that shares the target container's PID namespace to inspect distroless/scratch workloads.
type EphemeralCollectorOptions struct {
	Namespace       string
	PodName         string
	TargetContainer string
	DebugImage      string
	Profile         string // "auto" (default) or "forensic"
	Command         []string
	MaxLogBytes     int
	PollInterval    time.Duration
}

// EphemeralResult records metadata about an executed ephemeral debug container.
type EphemeralResult struct {
	EphemeralName  string `json:"ephemeralName"`
	DebugImage     string `json:"debugImage"`
	AppliedProfile string `json:"appliedProfile"`
	NamespacePSA   string `json:"namespacePSA,omitempty"`
	SecurityNote   string `json:"securityNote,omitempty"`
	ExitCode       int32  `json:"exitCode"`
}

// BuildAdaptedSecurityContext derives a safe SecurityContext for an ephemeral debug container
// based on the target container's SecurityContext, PodSecurityContext, namespace PSA enforce label,
// and requested debug profile ("auto" vs "forensic").
func BuildAdaptedSecurityContext(pod *corev1.Pod, targetContainer string, nsLabels map[string]string, profile string) (*corev1.SecurityContext, string, string) {
	prof := strings.ToLower(strings.TrimSpace(profile))
	if prof != DebugProfileForensic {
		prof = DebugProfileAuto
	}
	psaLevel := strings.ToLower(strings.TrimSpace(nsLabels["pod-security.kubernetes.io/enforce"]))

	allowPrivEsc := false
	readOnlyRootFS := true
	sc := &corev1.SecurityContext{
		AllowPrivilegeEscalation: &allowPrivEsc,
		ReadOnlyRootFilesystem:   &readOnlyRootFS,
		Capabilities: &corev1.Capabilities{
			Drop: []corev1.Capability{"ALL"},
		},
		SeccompProfile: &corev1.SeccompProfile{
			Type: corev1.SeccompProfileTypeRuntimeDefault,
		},
	}

	// Inherit UID/GID/RunAsNonRoot from target container or Pod so same-UID /proc/<pid>/root traversal works without root.
	var targetSC *corev1.SecurityContext
	if pod != nil {
		for _, c := range pod.Spec.Containers {
			if c.Name == targetContainer {
				targetSC = c.SecurityContext
				break
			}
		}
		if pod.Spec.SecurityContext != nil {
			if pod.Spec.SecurityContext.RunAsNonRoot != nil {
				v := *pod.Spec.SecurityContext.RunAsNonRoot
				sc.RunAsNonRoot = &v
			}
			if pod.Spec.SecurityContext.RunAsUser != nil {
				v := *pod.Spec.SecurityContext.RunAsUser
				sc.RunAsUser = &v
			}
			if pod.Spec.SecurityContext.RunAsGroup != nil {
				v := *pod.Spec.SecurityContext.RunAsGroup
				sc.RunAsGroup = &v
			}
		}
		if targetSC != nil {
			if targetSC.RunAsNonRoot != nil {
				v := *targetSC.RunAsNonRoot
				sc.RunAsNonRoot = &v
			}
			if targetSC.RunAsUser != nil {
				v := *targetSC.RunAsUser
				sc.RunAsUser = &v
			}
			if targetSC.RunAsGroup != nil {
				v := *targetSC.RunAsGroup
				sc.RunAsGroup = &v
			}
		}
	}

	var note string
	if psaLevel == "restricted" {
		// PodSecurity restricted requires runAsNonRoot=true and no non-zero-risk capabilities.
		nonRoot := true
		sc.RunAsNonRoot = &nonRoot
		if sc.RunAsUser != nil && *sc.RunAsUser == 0 {
			uid := int64(65534)
			sc.RunAsUser = &uid
			note = "Target container runs as UID 0 under PSA restricted; debug container downgraded to UID 65534 (use --deep-node if /proc/<pid>/root is unreadable)"
		} else if sc.RunAsUser == nil {
			uid := int64(65534)
			sc.RunAsUser = &uid
		}
		if prof == DebugProfileForensic {
			prof = DebugProfileAuto
			note = "PSA restricted blocked CAP_SYS_PTRACE; downgraded to restricted auto profile (use --deep-node for full cross-UID inspection)"
		}
	} else {
		// Prevent CreateContainerConfigError when target sets runAsNonRoot=true without explicit runAsUser
		// and the debug image (e.g. busybox:1.36) defaults to UID 0.
		if sc.RunAsNonRoot != nil && *sc.RunAsNonRoot && sc.RunAsUser == nil {
			uid := int64(65534)
			sc.RunAsUser = &uid
		}
		if prof == DebugProfileForensic {
			sc.Capabilities.Add = []corev1.Capability{"SYS_PTRACE"}
			note = "Forensic profile added CAP_SYS_PTRACE for cross-UID /proc/<target-pid>/root inspection"
		}
	}

	return sc, prof, note
}

// RunEphemeralDebugCollector attaches a one-shot EphemeralContainer targeting opts.TargetContainer
// (sharing its PID namespace), waits for exit, captures bounded stdout logs, and returns structured metadata.
// Strictly blocked in --readonly mode because Kubernetes records ephemeralContainers permanently in pod.spec.
func (c *Client) RunEphemeralDebugCollector(ctx context.Context, opts EphemeralCollectorOptions) (string, *EphemeralResult, error) {
	if c.readOnly {
		return "", nil, ErrReadOnly
	}
	if opts.Namespace == "" || opts.PodName == "" || opts.TargetContainer == "" {
		return "", nil, fmt.Errorf("namespace, podName, and targetContainer are required for ephemeral debug collector")
	}
	if len(opts.Command) == 0 {
		return "", nil, fmt.Errorf("empty ephemeral collector command")
	}
	if strings.TrimSpace(opts.DebugImage) == "" {
		opts.DebugImage = "busybox:1.36"
	}
	if opts.MaxLogBytes <= 0 {
		opts.MaxLogBytes = 512 * 1024
	}
	if opts.PollInterval <= 0 {
		opts.PollInterval = 400 * time.Millisecond
	}

	cs := c.Clientset()
	var nsLabels map[string]string
	if nsObj, nerr := cs.CoreV1().Namespaces().Get(ctx, opts.Namespace, metav1.GetOptions{}); nerr == nil && nsObj != nil {
		nsLabels = nsObj.Labels
	}
	psaLevel := strings.ToLower(strings.TrimSpace(nsLabels["pod-security.kubernetes.io/enforce"]))

	var (
		ephemName      string
		appliedProfile string
		secNote        string
	)
	const maxAttachAttempts = 3
	for attempt := 1; attempt <= maxAttachAttempts; attempt++ {
		pod, err := cs.CoreV1().Pods(opts.Namespace).Get(ctx, opts.PodName, metav1.GetOptions{})
		if err != nil {
			return "", nil, fmt.Errorf("get target pod %s/%s: %w", opts.Namespace, opts.PodName, err)
		}
		if pod.Status.Phase != corev1.PodRunning {
			return "", nil, fmt.Errorf("pod %s/%s is not Running (phase=%s)", opts.Namespace, opts.PodName, pod.Status.Phase)
		}

		sc, prof, note := BuildAdaptedSecurityContext(pod, opts.TargetContainer, nsLabels, opts.Profile)
		appliedProfile = prof
		secNote = note
		ephemName = ephemeralContainerName(opts.TargetContainer, time.Now().UnixNano()+int64(attempt))
		podCopy := pod.DeepCopy()
		podCopy.Spec.EphemeralContainers = append(podCopy.Spec.EphemeralContainers, corev1.EphemeralContainer{
			EphemeralContainerCommon: corev1.EphemeralContainerCommon{
				Name:            ephemName,
				Image:           opts.DebugImage,
				ImagePullPolicy: corev1.PullIfNotPresent,
				Command:         opts.Command,
				SecurityContext: sc,
			},
			TargetContainerName: opts.TargetContainer,
		})

		_, err = cs.CoreV1().Pods(opts.Namespace).UpdateEphemeralContainers(ctx, opts.PodName, podCopy, metav1.UpdateOptions{})
		if err == nil {
			break
		}
		if apierrors.IsConflict(err) && attempt < maxAttachAttempts {
			select {
			case <-ctx.Done():
				return "", nil, fmt.Errorf("attach ephemeral debug container to %s/%s cancelled: %w", opts.Namespace, opts.PodName, ctx.Err())
			case <-time.After(100 * time.Millisecond):
				continue
			}
		}
		return "", nil, classifyEphemeralAttachError(err, opts.Namespace, opts.PodName, psaLevel)
	}

	res := &EphemeralResult{
		EphemeralName:  ephemName,
		DebugImage:     opts.DebugImage,
		AppliedProfile: appliedProfile,
		NamespacePSA:   psaLevel,
		SecurityNote:   secNote,
	}

	ticker := time.NewTicker(opts.PollInterval)
	defer ticker.Stop()

	for {
		p, gerr := cs.CoreV1().Pods(opts.Namespace).Get(ctx, opts.PodName, metav1.GetOptions{})
		if gerr != nil {
			return "", res, fmt.Errorf("poll ephemeral container %s on %s/%s: %w", ephemName, opts.Namespace, opts.PodName, gerr)
		}
		for _, st := range p.Status.EphemeralContainerStatuses {
			if st.Name != ephemName {
				continue
			}
			if st.State.Waiting != nil {
				switch st.State.Waiting.Reason {
				case "ErrImagePull", "ImagePullBackOff", "InvalidImageName":
					return "", res, fmt.Errorf("debug image pull failed (%s): %s; pass --debug-image with a node-cached or private registry image", opts.DebugImage, st.State.Waiting.Message)
				case "CreateContainerConfigError", "CreateContainerError", "RunContainerError":
					return "", res, fmt.Errorf("ephemeral debug container failed to start (%s): %s; try --debug-profile=auto or --deep-node", st.State.Waiting.Reason, st.State.Waiting.Message)
				}
			}
			if st.State.Terminated != nil {
				res.ExitCode = st.State.Terminated.ExitCode
				stream, lerr := cs.CoreV1().Pods(opts.Namespace).GetLogs(opts.PodName, &corev1.PodLogOptions{
					Container: ephemName,
				}).Stream(ctx)
				if lerr != nil {
					return "", res, fmt.Errorf("read ephemeral container %s logs: %w", ephemName, lerr)
				}
				data, rerr := io.ReadAll(io.LimitReader(stream, int64(opts.MaxLogBytes)))
				_ = stream.Close()
				if rerr != nil {
					return "", res, fmt.Errorf("stream ephemeral container %s logs: %w", ephemName, rerr)
				}
				return string(data), res, nil
			}
		}

		select {
		case <-ctx.Done():
			return "", res, fmt.Errorf("ephemeral debug container %s timed out on %s/%s: %w", ephemName, opts.Namespace, opts.PodName, ctx.Err())
		case <-ticker.C:
		}
	}
}

func ephemeralContainerName(target string, nonce int64) string {
	h := shortHash8(fmt.Sprintf("%s-%d", target, nonce))
	return EphemeralDebugPrefix + h
}

func classifyEphemeralAttachError(err error, ns, pod, psaLevel string) error {
	msg := err.Error()
	lower := strings.ToLower(msg)
	if apierrors.IsNotFound(err) || strings.Contains(lower, "could not find the requested resource") {
		return fmt.Errorf("ephemeral containers API unavailable on cluster (requires Kubernetes >= 1.23); fall back to --deep-node: %w", err)
	}
	if apierrors.IsForbidden(err) && (strings.Contains(lower, "podsecurity") || strings.Contains(lower, "violates podsecurity")) {
		return fmt.Errorf("ephemeral container blocked by PodSecurity Admission (enforce=%q) on %s/%s; try --debug-profile=auto or fall back to --deep-node: %w", psaLevel, ns, pod, err)
	}
	if apierrors.IsForbidden(err) {
		return fmt.Errorf("RBAC denied pods/ephemeralcontainers update on %s/%s (fall back to --deep-node): %w", ns, pod, err)
	}
	return fmt.Errorf("attach ephemeral debug container to %s/%s: %w", ns, pod, err)
}
