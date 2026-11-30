package tui

import (
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"k666s/internal/diag"
	"k666s/internal/k8s"
)

func samplePodList() *k8s.ResourceList {
	return &k8s.ResourceList{
		Kind: k8s.KindPods,
		Columns: []k8s.TableColumn{
			{Title: "NAMESPACE", Weight: 14, Min: 10},
			{Title: "NAME", Weight: 30, Min: 16},
			{Title: "READY", Weight: 8, Min: 6},
			{Title: "STATUS", Weight: 16, Min: 10},
		},
		Items: []k8s.ResourceItem{
			{
				Kind:       k8s.KindPods,
				Namespace:  "kube-system",
				Name:       "coredns-1",
				Status:     "Running",
				Health:     k8s.HealthOK,
				Cells:      []string{"kube-system", "coredns-1", "1/1", "Running"},
				SearchText: "kube-system coredns-1 running",
			},
			{
				Kind:       k8s.KindPods,
				Namespace:  "prod",
				Name:       "payments-crash",
				Status:     "CrashLoopBackOff",
				Health:     k8s.HealthError,
				Cells:      []string{"prod", "payments-crash", "0/1", "CrashLoopBackOff"},
				SearchText: "prod payments-crash crashloopbackoff",
			},
		},
	}
}

func TestAppNavigationSearchAndAbnormalFilter(t *testing.T) {
	app := NewApp(nil, "all", 4*time.Second)
	app.Update(tea.WindowSizeMsg{Width: 120, Height: 34})
	app.Update(listLoadedMsg{kind: k8s.KindPods, list: samplePodList()})

	if len(app.table.filtered) != 2 {
		t.Fatalf("expected 2 items, got %d", len(app.table.filtered))
	}

	// Toggle abnormal-only (!)
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'!'}})
	if len(app.table.filtered) != 1 || app.table.filtered[0].Name != "payments-crash" {
		t.Fatalf("expected only unhealthy pod after '!', got %+v", app.table.filtered)
	}

	// Reset with Esc
	app.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if len(app.table.filtered) != 2 {
		t.Fatalf("expected 2 items after Esc reset, got %d", len(app.table.filtered))
	}

	// Search with /
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'/'}})
	for _, r := range "coredns" {
		app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if len(app.table.filtered) != 1 || app.table.filtered[0].Name != "coredns-1" {
		t.Fatalf("expected coredns-1 after search, got %+v", app.table.filtered)
	}

	// Render view should not panic and should include core UI markers
	out := app.View()
	if !strings.Contains(out, "k666s") || !strings.Contains(out, "coredns-1") {
		t.Errorf("rendered view missing expected elements")
	}
}

func TestAppViewSwitchingAndHelpModal(t *testing.T) {
	app := NewApp(nil, "all", 4*time.Second)
	app.Update(tea.WindowSizeMsg{Width: 120, Height: 34})
	app.Update(snapshotLoadedMsg{
		snap: &k8s.ClusterSnapshot{},
		report: &diag.Report{
			Findings: []diag.Finding{
				{
					Severity:   diag.SeverityCritical,
					Category:   "镜像拉取失败",
					Kind:       k8s.KindPods,
					Namespace:  "prod",
					Name:       "broken-web",
					Title:      "ImagePullBackOff",
					RootCause:  "image not found",
					Suggestion: "check image tag",
				},
			},
			CriticalCount: 1,
		},
	})

	// Press 2 -> Health diagnostics view
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'2'}})
	if app.activeKind != k8s.KindHealth {
		t.Fatalf("expected KindHealth after pressing '2', got %s", app.activeKind)
	}
	v := app.View()
	if !strings.Contains(v, "broken-web") || !strings.Contains(v, "镜像拉取失败") {
		t.Errorf("health view missing diagnostic finding")
	}

	// Open and close Help modal
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
	if app.modal.kind != modalHelp {
		t.Fatalf("expected modalHelp after pressing '?'")
	}
	if !strings.Contains(app.View(), "快捷键帮助") {
		t.Errorf("help modal did not render help content")
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if app.modal.kind != modalNone {
		t.Fatalf("expected modal closed after Esc")
	}
}

func TestDetailSecretMaskToggleAndConfirmModal(t *testing.T) {
	app := NewApp(nil, "default", 4*time.Second)
	app.Update(tea.WindowSizeMsg{Width: 120, Height: 34})

	secDetail := &k8s.ResourceDetail{
		Kind:      k8s.KindSecrets,
		Namespace: "default",
		Name:      "db-creds",
		Status:    "Ready",
		ConfigEntries: []k8s.ConfigEntry{
			{Key: "password", RawBytes: []byte("my-secret-pass-999"), IsSecret: true},
		},
	}
	app.Update(detailLoadedMsg{detail: secDetail})
	if app.mode != modeDetail || app.detail.activeTab() != tabConfig {
		t.Fatalf("expected Secrets detail to land on tabConfig, mode=%v tab=%v", app.mode, app.detail.activeTab())
	}

	maskedView := app.View()
	if strings.Contains(maskedView, "my-secret-pass-999") {
		t.Fatalf("secret value must be masked by default in TUI")
	}

	// Press 'b' to reveal secret plaintext
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'b'}})
	revealedView := app.View()
	if !strings.Contains(revealedView, "my-secret-pass-999") {
		t.Fatalf("secret value should appear after pressing 'b'")
	}
}

func TestRBACViewsRulesTabAndCanIModal(t *testing.T) {
	app := NewApp(nil, "default", 4*time.Second)
	app.Update(tea.WindowSizeMsg{Width: 120, Height: 34})

	// Press '9' -> ServiceAccounts view
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'9'}})
	if app.activeKind != k8s.KindServiceAccounts {
		t.Fatalf("expected KindServiceAccounts after pressing '9', got %s", app.activeKind)
	}

	// Open Role detail -> should auto-focus tabRules
	roleDetail := &k8s.ResourceDetail{
		Kind:      k8s.KindRoles,
		Namespace: "prod",
		Name:      "deployer",
		Status:    "HighPrivilege",
		Rules: []k8s.PolicyRuleView{
			{Scope: "prod", Source: "Role/deployer", APIGroups: "apps", Resources: "deployments", Verbs: "get,list,update,patch", HighRisk: false},
			{Scope: "prod", Source: "Role/deployer", APIGroups: "core", Resources: "secrets", Verbs: "*", HighRisk: true},
		},
	}
	app.Update(detailLoadedMsg{detail: roleDetail})
	if app.detail.activeTab() != tabRules {
		t.Fatalf("expected Role detail to auto-focus tabRules, got %v", app.detail.activeTab())
	}
	view := app.View()
	if !strings.Contains(view, "deployments") || !strings.Contains(view, "secrets") {
		t.Errorf("Rules tab did not render policy rules")
	}

	// Press 'I' -> open Can-I modal and display result
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'I'}})
	if app.modal.kind != modalCanI {
		t.Fatalf("expected modalCanI after pressing 'I', got %v", app.modal.kind)
	}
	app.Update(canIResultMsg{res: &k8s.PermissionCheckResult{
		Subject:   "system:serviceaccount:prod:ci-bot",
		Namespace: "prod",
		Verb:      "get",
		Resource:  "pods",
		Allowed:   true,
	}})
	canIView := app.View()
	if !strings.Contains(canIView, "ALLOWED") || !strings.Contains(canIView, "ci-bot") {
		t.Errorf("Can-I modal did not render ALLOWED result")
	}
}
