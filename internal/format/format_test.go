package format

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k666s/internal/config"
	"k666s/internal/k8s"
)

func TestRenderObjectYAMLCompact(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "demo",
			Namespace:       "default",
			ResourceVersion: "12345",
			UID:             "abc-uid",
			ManagedFields:   []metav1.ManagedFieldsEntry{{Manager: "kubectl"}},
			Annotations: map[string]string{
				"kubectl.kubernetes.io/last-applied-configuration": "{}",
				"keep": "yes",
			},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	compactYAML, err := RenderObjectYAML(pod, true)
	if err != nil {
		t.Fatalf("RenderObjectYAML compact error: %v", err)
	}
	for _, forbidden := range []string{"managedFields", "resourceVersion", "abc-uid", "last-applied-configuration", "status:"} {
		if strings.Contains(compactYAML, forbidden) {
			t.Errorf("compact YAML should omit %q, got:\n%s", forbidden, compactYAML)
		}
	}
	if !strings.Contains(compactYAML, "keep: \"yes\"") && !strings.Contains(compactYAML, "keep: yes") {
		t.Errorf("compact YAML should preserve custom annotation, got:\n%s", compactYAML)
	}

	fullYAML, err := RenderObjectYAML(pod, false)
	if err != nil {
		t.Fatalf("RenderObjectYAML full error: %v", err)
	}
	if !strings.Contains(fullYAML, "resourceVersion") || !strings.Contains(fullYAML, "status:") {
		t.Errorf("full YAML should keep metadata and status, got:\n%s", fullYAML)
	}
}

func TestHighlightYAMLAndLineNumbers(t *testing.T) {
	src := "apiVersion: v1\nkind: Pod\nspec:\n  replicas: 3\n  enabled: true"
	out := HighlightYAML(src, "Pod", true)
	if !strings.Contains(out, "1 ") || !strings.Contains(out, "5 ") {
		t.Errorf("expected line numbers in output, got:\n%s", out)
	}
	if !strings.Contains(out, "apiVersion") || !strings.Contains(out, "replicas") {
		t.Errorf("expected YAML content preserved, got:\n%s", out)
	}
}

func TestFormatLogLineJSONAndSearch(t *testing.T) {
	line := k8s.LogLine{
		Source:    "api",
		Timestamp: "10:15:01.123",
		Text:      `{"level":"error","msg":"db timeout","latency_ms":502}`,
	}
	if !MatchesLogSearch(line, "TIMEOUT") {
		t.Fatalf("expected case-insensitive search match")
	}

	pretty := FormatLogLine(line, LogFormatOpts{ShowTimestamp: true, PrettyJSON: true, Search: "timeout"})
	if len(pretty) < 4 {
		t.Fatalf("expected multi-line pretty JSON, got %d lines: %v", len(pretty), pretty)
	}
	joined := strings.Join(pretty, "\n")
	if !strings.Contains(joined, "db ") || !strings.Contains(joined, "latency_ms") {
		t.Errorf("pretty JSON missing fields: %s", joined)
	}

	single := FormatLogLine(line, LogFormatOpts{ShowTimestamp: true, PrettyJSON: false})
	if len(single) != 1 {
		t.Fatalf("expected 1 line when PrettyJSON=false, got %d", len(single))
	}
}

func TestFormatConfigEntrySecretMasking(t *testing.T) {
	entry := k8s.ConfigEntry{
		Key:      "db_password",
		RawBytes: []byte("super-secret-value"),
		IsSecret: true,
		IsBinary: false,
	}
	masked := FormatConfigEntry(entry, false, "")
	if strings.Contains(masked, "super-secret-value") {
		t.Fatalf("secret must be masked by default, got: %s", masked)
	}
	revealed := FormatConfigEntry(entry, true, "")
	if !strings.Contains(revealed, "super-secret-value") {
		t.Fatalf("secret should be visible when revealSecret=true, got: %s", revealed)
	}
}

func TestProgressBar(t *testing.T) {
	bar := ProgressBar(0.5, 10)
	if !strings.Contains(bar, "50%") {
		t.Fatalf("expected 50%% in progress bar, got: %s", bar)
	}
}

func TestHighlightYAMLUnicodeCaseFoldingDoesNotPanic(t *testing.T) {
	// 'İ' (U+0130, 2 bytes) lowercases to "i\u0307" (3 bytes); 'K' (U+212A, 3 bytes) lowercases to "k" (1 byte).
	src := "note: \"İSTANBUL Kelvin match_me end\""
	out := HighlightYAML(src, "match_me", true)
	if !strings.Contains(out, "match_me") {
		t.Fatalf("expected unicode-safe highlight to preserve match_me, got: %s", out)
	}
}

func TestApplyThemeSwitchesFormatStylesCleanly(t *testing.T) {
	t.Cleanup(func() { ApplyTheme(config.DefaultTheme()) })
	for _, skin := range config.BuiltinSkinNames() {
		th, err := config.LoadTheme("", skin)
		if err != nil {
			t.Fatalf("LoadTheme(%s) err=%v", skin, err)
		}
		ApplyTheme(th)
		if ActiveThemeName() != skin {
			t.Fatalf("expected ActiveThemeName=%s, got %s", skin, ActiveThemeName())
		}
		if y := HighlightYAML("kind: Pod\nreplicas: 2\nenabled: true", "Pod", true); !strings.Contains(y, "replicas") {
			t.Fatalf("HighlightYAML failed under skin %s", skin)
		}
		if l := FormatLogLine(k8s.LogLine{PodName: "api-1", ContainerName: "app", Timestamp: "12:00:00", Text: "ERROR boom"}, LogFormatOpts{ShowTimestamp: true}); len(l) != 1 {
			t.Fatalf("FormatLogLine failed under skin %s", skin)
		}
		if b := ProgressBar(0.9, 10); !strings.Contains(b, "90%") {
			t.Fatalf("ProgressBar failed under skin %s", skin)
		}
	}
}
