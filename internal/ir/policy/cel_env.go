package policy

import (
	"bytes"
	"context"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"text/template"
	"time"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"k666s/internal/k8s"
)

// Shared security reference tables used by both CEL helper functions and Declarative checks.
var (
	RawIPImageRe = regexp.MustCompile(`^(?:https?://)?(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?/`)

	SensitiveHostPaths = map[string]struct {
		Severity string
		Desc     string
	}{
		"/":                                   {"CRITICAL", "Full host root filesystem mount"},
		"/etc":                                {"CRITICAL", "Host /etc configuration directory"},
		"/etc/kubernetes":                     {"CRITICAL", "Kubernetes control-plane manifests & PKI"},
		"/root":                               {"CRITICAL", "Host root home directory & SSH keys"},
		"/var/run/docker.sock":                {"CRITICAL", "Docker daemon socket (trivial container escape)"},
		"/run/docker.sock":                    {"CRITICAL", "Docker daemon socket (trivial container escape)"},
		"/run/containerd/containerd.sock":     {"CRITICAL", "containerd runtime socket (container escape)"},
		"/var/run/containerd/containerd.sock": {"CRITICAL", "containerd runtime socket (container escape)"},
		"/var/run/crio/crio.sock":             {"CRITICAL", "CRI-O runtime socket (container escape)"},
		"/proc":                               {"CRITICAL", "Host /proc filesystem"},
		"/sys":                                {"HIGH", "Host /sys filesystem"},
		"/var/log":                            {"MEDIUM", "Host /var/log directory (log tampering/token leak)"},
		"/var/lib/kubelet":                    {"HIGH", "Kubelet state & pod volumes"},
	}

	DangerousCaps = map[string]string{
		"SYS_ADMIN":       "CRITICAL",
		"SYS_PTRACE":      "CRITICAL",
		"SYS_MODULE":      "CRITICAL",
		"DAC_READ_SEARCH": "CRITICAL",
		"ALL":             "CRITICAL",
		"NET_ADMIN":       "HIGH",
		"NET_RAW":         "MEDIUM",
		"SYS_RAWIO":       "CRITICAL",
		"DAC_OVERRIDE":    "HIGH",
	}

	ExpectedControlPlaneStaticPrefixes = []string{
		"kube-apiserver-",
		"kube-controller-manager-",
		"kube-scheduler-",
		"etcd-",
	}

	SuspiciousEnvNameRe   = regexp.MustCompile(`(?i)^(LD_PRELOAD|LD_LIBRARY_PATH|BASH_ENV|ENV|PROMPT_COMMAND|PYTHONSTARTUP|NODE_OPTIONS)$`)
	HardcodedSecretNameRe = regexp.MustCompile(`(?i)(PASSWORD|PASSWD|SECRET|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|AUTH_?TOKEN|DB_PASS|AWS_SECRET_ACCESS_KEY)`)
	sortedSensitiveHostPathPrefixes []string
)

func init() {
	sortedSensitiveHostPathPrefixes = make([]string, 0, len(SensitiveHostPaths))
	for prefix := range SensitiveHostPaths {
		if prefix == "/" {
			continue
		}
		sortedSensitiveHostPathPrefixes = append(sortedSensitiveHostPathPrefixes, prefix)
	}
	// Longest prefix first (tie-break lexicographically) so /etc/kubernetes always wins over /etc deterministically.
	sort.Slice(sortedSensitiveHostPathPrefixes, func(i, j int) bool {
		if len(sortedSensitiveHostPathPrefixes[i]) != len(sortedSensitiveHostPathPrefixes[j]) {
			return len(sortedSensitiveHostPathPrefixes[i]) > len(sortedSensitiveHostPathPrefixes[j])
		}
		return sortedSensitiveHostPathPrefixes[i] < sortedSensitiveHostPathPrefixes[j]
	})
}

// ClassifyHostPath normalizes path traversal and double slashes before checking SensitiveHostPaths.
func ClassifyHostPath(p string) (string, string, bool) {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return "INFO", "", false
	}
	cleaned := path.Clean(trimmed)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	if info, ok := SensitiveHostPaths[cleaned]; ok {
		return info.Severity, info.Desc, true
	}
	for _, prefix := range sortedSensitiveHostPathPrefixes {
		if strings.HasPrefix(cleaned, prefix+"/") {
			info := SensitiveHostPaths[prefix]
			return info.Severity, info.Desc, true
		}
	}
	return "INFO", "", false
}

// CELEvaluator compiles and evaluates Kubernetes-native CEL expressions safely across goroutines.
type CELEvaluator struct {
	env      *cel.Env
	mu       sync.RWMutex
	programs map[string]cel.Program
	tmpls    map[string]*template.Template
}

const (
	maxRegexCacheEntries = 1024
	maxRegexPatternLen   = 4096
	celEvalCostLimit     = 100000
	celEvalTimeout       = 250 * time.Millisecond
)

var (
	regexCacheMu sync.RWMutex
	regexCache   = make(map[string]*regexp.Regexp)
)

func getCachedRegex(pattern string) (*regexp.Regexp, error) {
	if len(pattern) > maxRegexPatternLen {
		return nil, fmt.Errorf("regex pattern exceeds maximum length (%d bytes)", maxRegexPatternLen)
	}
	regexCacheMu.RLock()
	re, ok := regexCache[pattern]
	regexCacheMu.RUnlock()
	if ok {
		return re, nil
	}
	compiled, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	regexCacheMu.Lock()
	if len(regexCache) < maxRegexCacheEntries {
		regexCache[pattern] = compiled
	}
	regexCacheMu.Unlock()
	return compiled, nil
}

// NewCELEvaluator initializes a restricted, deterministic CEL environment with K8s IR helpers.
func NewCELEvaluator() (*CELEvaluator, error) {
	env, err := cel.NewEnv(
		cel.Variable("object", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("cluster", cel.StringType),
		cel.Variable("namespace", cel.StringType),
		cel.Variable("kind", cel.StringType),
		cel.Variable("name", cel.StringType),
		cel.Variable("isSystemNS", cel.BoolType),
		cel.Variable("isKnownSystemPod", cel.BoolType),
		cel.Function("allContainers",
			cel.Overload("allContainers_map",
				[]*cel.Type{cel.MapType(cel.StringType, cel.DynType)},
				cel.ListType(cel.MapType(cel.StringType, cel.DynType)),
				cel.UnaryBinding(celAllContainers),
			),
		),
		cel.Function("isSensitiveHostPath",
			cel.Overload("isSensitiveHostPath_string",
				[]*cel.Type{cel.StringType},
				cel.BoolType,
				cel.UnaryBinding(func(val ref.Val) ref.Val {
					s, ok := val.Value().(string)
					if !ok {
						return types.False
					}
					_, _, bad := ClassifyHostPath(s)
					return types.Bool(bad)
				}),
			),
		),
		cel.Function("hasDangerousCap",
			cel.Overload("hasDangerousCap_list",
				[]*cel.Type{cel.ListType(cel.DynType)},
				cel.BoolType,
				cel.UnaryBinding(celHasDangerousCap),
			),
		),
		cel.Function("isRawIPImage",
			cel.Overload("isRawIPImage_string",
				[]*cel.Type{cel.StringType},
				cel.BoolType,
				cel.UnaryBinding(func(val ref.Val) ref.Val {
					s, ok := val.Value().(string)
					if !ok {
						return types.False
					}
					return types.Bool(RawIPImageRe.MatchString(s))
				}),
			),
		),
		cel.Function("isSystemNamespace",
			cel.Overload("isSystemNamespace_string",
				[]*cel.Type{cel.StringType},
				cel.BoolType,
				cel.UnaryBinding(func(val ref.Val) ref.Val {
					s, ok := val.Value().(string)
					if !ok {
						return types.False
					}
					return types.Bool(k8s.IsSystemNamespace(s))
				}),
			),
		),
		cel.Function("matchesRegex",
			cel.Overload("matchesRegex_string_string",
				[]*cel.Type{cel.StringType, cel.StringType},
				cel.BoolType,
				cel.BinaryBinding(func(lhs, rhs ref.Val) ref.Val {
					s, ok1 := lhs.Value().(string)
					pat, ok2 := rhs.Value().(string)
					if !ok1 || !ok2 {
						return types.False
					}
					re, err := getCachedRegex(pat)
					if err != nil {
						return types.False
					}
					return types.Bool(re.MatchString(s))
				}),
			),
		),
		cel.Function("isStaticMirrorPod",
			cel.Overload("isStaticMirrorPod_map",
				[]*cel.Type{cel.MapType(cel.StringType, cel.DynType)},
				cel.BoolType,
				cel.UnaryBinding(celIsStaticMirrorPod),
			),
		),
	)
	if err != nil {
		return nil, fmt.Errorf("init CEL environment: %w", err)
	}
	return &CELEvaluator{
		env:      env,
		programs: make(map[string]cel.Program),
		tmpls:    make(map[string]*template.Template),
	}, nil
}

func (e *CELEvaluator) Name() string { return "cel" }

func (e *CELEvaluator) Supports(rule *SecurityRule) bool {
	if rule == nil {
		return false
	}
	return rule.EffectiveEngine() == "cel" && strings.TrimSpace(rule.Spec.Match.CEL) != ""
}

func (e *CELEvaluator) Compile(rule *SecurityRule) error {
	if rule == nil {
		return fmt.Errorf("CEL rule is nil")
	}
	if strings.TrimSpace(rule.Spec.Match.CEL) == "" {
		return fmt.Errorf("CEL rule %q has empty expression", rule.Metadata.ID)
	}
	ast, iss := e.env.Compile(rule.Spec.Match.CEL)
	if iss != nil && iss.Err() != nil {
		return fmt.Errorf("CEL compile error for rule %s: %w", rule.Metadata.ID, iss.Err())
	}
	if ast.OutputType() != cel.BoolType && ast.OutputType() != cel.DynType {
		return fmt.Errorf("CEL rule %s must evaluate to bool, got %s", rule.Metadata.ID, ast.OutputType())
	}
	prg, err := e.env.Program(
		ast,
		cel.CostLimit(celEvalCostLimit),
		cel.InterruptCheckFrequency(100),
	)
	if err != nil {
		return fmt.Errorf("CEL program error for rule %s: %w", rule.Metadata.ID, err)
	}
	var tmpl *template.Template
	if strings.TrimSpace(rule.Spec.EvidenceTemplate) != "" {
		tmpl, err = template.New(rule.Metadata.ID).Option("missingkey=zero").Parse(rule.Spec.EvidenceTemplate)
		if err != nil {
			return fmt.Errorf("evidenceTemplate parse error for rule %s: %w", rule.Metadata.ID, err)
		}
	}
	e.mu.Lock()
	e.programs[rule.Metadata.ID] = prg
	if tmpl != nil {
		e.tmpls[rule.Metadata.ID] = tmpl
	}
	e.mu.Unlock()
	return nil
}

func (e *CELEvaluator) Evaluate(rule *SecurityRule, input *EvalInput) ([]RuleMatchResult, error) {
	if rule == nil || input == nil {
		return nil, nil
	}
	e.mu.RLock()
	prg, ok := e.programs[rule.Metadata.ID]
	tmpl := e.tmpls[rule.Metadata.ID]
	e.mu.RUnlock()
	if !ok {
		if err := e.Compile(rule); err != nil {
			return nil, err
		}
		e.mu.RLock()
		prg = e.programs[rule.Metadata.ID]
		tmpl = e.tmpls[rule.Metadata.ID]
		e.mu.RUnlock()
	}

	obj := input.Object
	if obj == nil {
		obj = map[string]any{}
	}
	evalCtx, cancel := context.WithTimeout(context.Background(), celEvalTimeout)
	defer cancel()

	out, _, err := prg.ContextEval(evalCtx, map[string]any{
		"object":           obj,
		"cluster":          input.Cluster,
		"namespace":        input.Namespace,
		"kind":             input.Kind,
		"name":             input.Name,
		"isSystemNS":       input.IsSystemNS,
		"isKnownSystemPod": input.IsKnownSystemPod,
	})
	if err != nil {
		return nil, fmt.Errorf("CEL eval error for rule %s on %s/%s: %w", rule.Metadata.ID, input.Namespace, input.Name, err)
	}
	matched, ok := out.Value().(bool)
	if !ok || !matched {
		return nil, nil
	}

	evidence := renderEvidenceTemplate(tmpl, rule, input)
	return []RuleMatchResult{{
		Matched:    true,
		Evidence:   evidence,
		Confidence: rule.Metadata.Confidence,
	}}, nil
}

func renderEvidenceTemplate(tmpl *template.Template, rule *SecurityRule, input *EvalInput) string {
	if tmpl != nil {
		var buf bytes.Buffer
		data := map[string]any{
			"Cluster":   input.Cluster,
			"Kind":      input.Kind,
			"Namespace": input.Namespace,
			"Name":      input.Name,
			"NodeName":  input.NodeName,
			"Object":    input.Object,
		}
		if err := tmpl.Execute(&buf, data); err == nil {
			s := strings.TrimSpace(buf.String())
			if s != "" {
				return s
			}
		}
	}
	target := input.Name
	if input.Namespace != "" {
		target = input.Namespace + "/" + input.Name
	}
	return fmt.Sprintf("%s %s matched rule %s (%s)", input.Kind, target, rule.Metadata.ID, rule.Metadata.Title)
}

func extractMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func extractSlice(v any) []any {
	if s, ok := v.([]any); ok {
		return s
	}
	return nil
}

func toNativeMap(val ref.Val) map[string]any {
	if val == nil {
		return nil
	}
	raw := val.Value()
	if m, ok := raw.(map[string]any); ok {
		return m
	}
	if m, ok := raw.(map[ref.Val]ref.Val); ok {
		out := make(map[string]any, len(m))
		for k, v := range m {
			if ks, ok := k.Value().(string); ok {
				out[ks] = unwrapCELVal(v)
			}
		}
		return out
	}
	return nil
}

func unwrapCELVal(v ref.Val) any {
	if v == nil {
		return nil
	}
	switch x := v.Value().(type) {
	case map[ref.Val]ref.Val:
		m := make(map[string]any, len(x))
		for k, mv := range x {
			if ks, ok := k.Value().(string); ok {
				m[ks] = unwrapCELVal(mv)
			}
		}
		return m
	case []ref.Val:
		s := make([]any, 0, len(x))
		for _, item := range x {
			s = append(s, unwrapCELVal(item))
		}
		return s
	default:
		return x
	}
}

// celAllContainers extracts containers, initContainers, and ephemeralContainers from a Pod, CronJob, or DaemonSet object.
func celAllContainers(val ref.Val) ref.Val {
	obj := toNativeMap(val)
	if obj == nil {
		return types.DefaultTypeAdapter.NativeToValue([]map[string]any{})
	}
	podSpec := findPodSpecMap(obj)
	if podSpec == nil {
		return types.DefaultTypeAdapter.NativeToValue([]map[string]any{})
	}
	var out []map[string]any
	for _, field := range []string{"initContainers", "containers", "ephemeralContainers"} {
		for _, rawC := range extractSlice(podSpec[field]) {
			if cm := extractMap(rawC); cm != nil {
				out = append(out, cm)
			}
		}
	}
	return types.DefaultTypeAdapter.NativeToValue(out)
}

func findPodSpecMap(obj map[string]any) map[string]any {
	spec := extractMap(obj["spec"])
	if spec == nil {
		return nil
	}
	// Pod directly has spec.containers
	if _, ok := spec["containers"]; ok {
		return spec
	}
	// Deployment / DaemonSet / StatefulSet / Job have spec.template.spec
	if tmpl := extractMap(spec["template"]); tmpl != nil {
		if ts := extractMap(tmpl["spec"]); ts != nil {
			return ts
		}
	}
	// CronJob has spec.jobTemplate.spec.template.spec
	if jt := extractMap(spec["jobTemplate"]); jt != nil {
		if js := extractMap(jt["spec"]); js != nil {
			if tmpl := extractMap(js["template"]); tmpl != nil {
				if ts := extractMap(tmpl["spec"]); ts != nil {
					return ts
				}
			}
		}
	}
	return spec
}

func celHasDangerousCap(val ref.Val) ref.Val {
	raw := unwrapCELVal(val)
	list, ok := raw.([]any)
	if !ok {
		if sl, ok2 := raw.([]string); ok2 {
			for _, c := range sl {
				upper := strings.ToUpper(strings.TrimPrefix(c, "CAP_"))
				if _, bad := DangerousCaps[upper]; bad {
					return types.True
				}
			}
		}
		return types.False
	}
	for _, item := range list {
		if s, ok := item.(string); ok {
			upper := strings.ToUpper(strings.TrimPrefix(s, "CAP_"))
			if _, bad := DangerousCaps[upper]; bad {
				return types.True
			}
		}
	}
	return types.False
}

func celIsStaticMirrorPod(val ref.Val) ref.Val {
	obj := toNativeMap(val)
	if obj == nil {
		return types.False
	}
	meta := extractMap(obj["metadata"])
	if meta == nil {
		return types.False
	}
	if anns := extractMap(meta["annotations"]); anns != nil {
		if src, _ := anns["kubernetes.io/config.source"].(string); src == "file" {
			return types.True
		}
		if mir, _ := anns["kubernetes.io/config.mirror"].(string); mir != "" {
			return types.True
		}
	}
	for _, rawRef := range extractSlice(meta["ownerReferences"]) {
		if refMap := extractMap(rawRef); refMap != nil {
			if k, _ := refMap["kind"].(string); k == "Node" {
				return types.True
			}
		}
	}
	return types.False
}
