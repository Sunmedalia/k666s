package tui

import (
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode"

	tea "github.com/charmbracelet/bubbletea"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k666s/internal/diag"
	"k666s/internal/ir"
	"k666s/internal/k8s"
	"k666s/internal/rbac"
)

func samplePodList() *k8s.ResourceList {
	now := time.Now()
	return &k8s.ResourceList{
		Kind: k8s.KindPods,
		Columns: []k8s.TableColumn{
			{Title: "NAMESPACE", Weight: 14, Min: 10},
			{Title: "NAME", Weight: 30, Min: 16},
			{Title: "READY", Weight: 8, Min: 6},
			{Title: "STATUS", Weight: 16, Min: 10},
			{Title: "RESTARTS", Weight: 9, Min: 8},
			{Title: "CREATED", Weight: 19, Min: 19},
		},
		Items: []k8s.ResourceItem{
			{
				Kind:       k8s.KindPods,
				Namespace:  "kube-system",
				Name:       "coredns-1",
				Status:     "Running",
				Health:     k8s.HealthOK,
				Cells:      []string{"kube-system", "coredns-1", "1/1", "Running", "2", now.Add(-2 * time.Hour).Format("2006-01-02 15:04:05")},
				SearchText: "kube-system coredns-1 running",
				CreatedAt:  now.Add(-2 * time.Hour),
			},
			{
				Kind:       k8s.KindPods,
				Namespace:  "prod",
				Name:       "payments-crash",
				Status:     "CrashLoopBackOff",
				Health:     k8s.HealthError,
				Cells:      []string{"prod", "payments-crash", "0/1", "CrashLoopBackOff", "15", now.Add(-10 * time.Minute).Format("2006-01-02 15:04:05")},
				SearchText: "prod payments-crash crashloopbackoff",
				CreatedAt:  now.Add(-10 * time.Minute),
			},
		},
	}
}

func assertNoCJK(t *testing.T, s string) {
	t.Helper()
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			t.Fatalf("TUI output must be English-only, found Han rune %q", r)
		}
	}
}

func TestSidebarOrderHasRBACAtBottom(t *testing.T) {
	var hotkeys []string
	for _, e := range navEntries {
		if !e.isHeader && e.hotkey != "" {
			hotkeys = append(hotkeys, e.hotkey)
		}
	}
	want := "1,2,0,3,4,5,6,7,8,9"
	if got := strings.Join(hotkeys, ","); got != want {
		t.Fatalf("sidebar hotkeys not in expected order: got %s, want %s", got, want)
	}
	last := navEntries[len(navEntries)-1]
	if last.kind != k8s.KindClusterRoleBindings {
		t.Fatalf("expected RBAC group at bottom of sidebar, last entry is %+v", last)
	}
}

func TestAppNavigationSearchSortAndAbnormalFilter(t *testing.T) {
	app := NewApp(nil, "all", 4*time.Second)
	app.Update(tea.WindowSizeMsg{Width: 120, Height: 34})
	app.Update(listLoadedMsg{kind: k8s.KindPods, list: samplePodList()})

	if len(app.table.filtered) != 2 {
		t.Fatalf("expected 2 items, got %d", len(app.table.filtered))
	}

	// Verify circular wrap-around: Up at top (0) jumps to bottom (1), Down at bottom (1) jumps to top (0)
	if app.table.cursor != 0 {
		t.Fatalf("expected initial cursor=0, got %d", app.table.cursor)
	}
	app.Update(tea.KeyMsg{Type: tea.KeyUp})
	if app.table.cursor != 1 {
		t.Fatalf("expected Up at top to wrap to bottom (1), got %d", app.table.cursor)
	}
	app.Update(tea.KeyMsg{Type: tea.KeyDown})
	if app.table.cursor != 0 {
		t.Fatalf("expected Down at bottom to wrap to top (0), got %d", app.table.cursor)
	}

	// Press S to enter Sort Mode, move Right 4 times to RESTARTS (index 4): must NOT re-sort until Space!
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'S'}})
	if !app.table.sortSelecting {
		t.Fatalf("expected sortSelecting=true after pressing 'S'")
	}
	for i := 0; i < 4; i++ {
		app.Update(tea.KeyMsg{Type: tea.KeyRight})
	}
	if app.table.sortCursor != 4 || app.table.sortCol != 0 {
		t.Fatalf("expected sortCursor=4 while sortCol stays 0 before Space, got cursor=%d col=%d", app.table.sortCursor, app.table.sortCol)
	}
	// Press Space -> applies RESTARTS ASC (2 before 15)
	app.Update(tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}})
	if app.table.sortCol != 4 || app.table.sortDesc {
		t.Fatalf("expected Space to apply sortCol=4 ASC, got col=%d desc=%v", app.table.sortCol, app.table.sortDesc)
	}
	if app.table.filtered[0].Name != "coredns-1" {
		t.Fatalf("expected coredns-1 (2 restarts) first in ASC, got %s", app.table.filtered[0].Name)
	}
	// Press Space again -> flips DESC (15 before 2)
	app.Update(tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}})
	if !app.table.sortDesc || app.table.filtered[0].Name != "payments-crash" {
		t.Fatalf("expected payments-crash (15 restarts) first in DESC, got %s", app.table.filtered[0].Name)
	}
	// Move Right to CREATED (index 5): sortCol must STILL be 4 until Space is pressed!
	app.Update(tea.KeyMsg{Type: tea.KeyRight})
	if app.table.sortCursor != 5 || app.table.sortCol != 4 {
		t.Fatalf("expected sortCursor=5 without changing sortCol=4 before Space, got cursor=%d col=%d", app.table.sortCursor, app.table.sortCol)
	}
	// Press Space -> applies CREATED ASC (oldest coredns-1 first), Space again -> DESC (newest payments-crash first)
	app.Update(tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}})
	if app.table.sortCol != 5 || app.table.sortDesc || app.table.filtered[0].Name != "coredns-1" {
		t.Fatalf("expected CREATED ASC oldest first (coredns-1), got col=%d desc=%v first=%s", app.table.sortCol, app.table.sortDesc, app.table.filtered[0].Name)
	}
	app.Update(tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}})
	if !app.table.sortDesc || app.table.filtered[0].Name != "payments-crash" {
		t.Fatalf("expected CREATED DESC newest first (payments-crash), got desc=%v first=%s", app.table.sortDesc, app.table.filtered[0].Name)
	}
	// Press Enter -> exits Sort Mode while preserving sort
	app.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if app.table.sortSelecting {
		t.Fatalf("expected Enter to exit sortSelecting mode")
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

	out := app.View()
	assertNoCJK(t, out)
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
					Category:   "Image Pull",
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

	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'2'}})
	if app.activeKind != k8s.KindHealth {
		t.Fatalf("expected KindHealth after pressing '2', got %s", app.activeKind)
	}
	v := app.View()
	assertNoCJK(t, v)
	if !strings.Contains(v, "broken-web") || !strings.Contains(v, "Image Pull") {
		t.Errorf("health view missing diagnostic finding")
	}

	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
	if app.modal.kind != modalHelp {
		t.Fatalf("expected modalHelp after pressing '?'")
	}
	hv := app.View()
	assertNoCJK(t, hv)
	if !strings.Contains(hv, "Keyboard Shortcuts") {
		t.Errorf("help modal did not render English help content")
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if app.modal.kind != modalNone {
		t.Fatalf("expected modal closed after Esc")
	}
}

func TestDetailSecretMaskToggleAndRBACViews(t *testing.T) {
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
	assertNoCJK(t, maskedView)
	if strings.Contains(maskedView, "my-secret-pass-999") {
		t.Fatalf("secret value must be masked by default in TUI")
	}

	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'b'}})
	revealedView := app.View()
	assertNoCJK(t, revealedView)
	if !strings.Contains(revealedView, "my-secret-pass-999") {
		t.Fatalf("secret value should appear after pressing 'b'")
	}

	// Switch to Role detail -> auto-focus tabRules & Can-I modal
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
	rv := app.View()
	assertNoCJK(t, rv)
	if !strings.Contains(rv, "deployments") || !strings.Contains(rv, "secrets") {
		t.Errorf("Rules tab did not render policy rules")
	}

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
	cv := app.View()
	assertNoCJK(t, cv)
	if !strings.Contains(cv, "ALLOWED") || !strings.Contains(cv, "ci-bot") {
		t.Errorf("Can-I modal did not render ALLOWED result")
	}
}

func TestLogPaginationAndHighlightOnlySearch(t *testing.T) {
	app := NewApp(nil, "default", 4*time.Second)
	app.Update(tea.WindowSizeMsg{Width: 100, Height: 20})
	app.mode = modeLogs
	app.logs.open(k8s.KindPods, "default", "api-0", []string{"api"})
	app.logs.resize(100, 17)

	for i := 1; i <= 60; i++ {
		text := fmt.Sprintf("info line %02d", i)
		if i == 10 || i == 45 {
			text = fmt.Sprintf("ERROR timeout line %02d", i)
		}
		app.logs.appendLine(k8s.LogLine{Timestamp: "10:00:00.000", Text: text})
	}

	// Verify pagination: first page -> next page -> prev page
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'g'}})
	p1, totalP, _, _, totalL := app.logs.pageInfo()
	if p1 != 1 || totalP < 3 || totalL != 60 {
		t.Fatalf("unexpected pagination state: page=%d/%d totalLines=%d", p1, totalP, totalL)
	}

	app.Update(tea.KeyMsg{Type: tea.KeyRight})
	p2, _, _, _, _ := app.logs.pageInfo()
	if p2 != 2 {
		t.Fatalf("expected page 2 after Right arrow, got %d", p2)
	}

	app.Update(tea.KeyMsg{Type: tea.KeyLeft})
	pBack, _, _, _, _ := app.logs.pageInfo()
	if pBack != 1 {
		t.Fatalf("expected page 1 after Left arrow, got %d", pBack)
	}

	// Search must highlight ONLY and preserve all 60 lines (no filter-only hiding)
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'/'}})
	for _, r := range "timeout" {
		app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if len(app.logs.renderedLines) != 60 {
		t.Fatalf("highlight-only search must preserve all 60 log lines, got %d", len(app.logs.renderedLines))
	}
	if len(app.logs.matchLines) != 2 {
		t.Fatalf("expected 2 match hits for 'timeout', got %d", len(app.logs.matchLines))
	}
	if app.logs.matchIdx != 0 {
		t.Fatalf("expected Enter to jump to first match (0), got %d", app.logs.matchIdx)
	}
	// Press 'n' -> jump to second match
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	if app.logs.matchIdx != 1 {
		t.Fatalf("expected 'n' to jump to match 1, got %d", app.logs.matchIdx)
	}

	lv := app.View()
	assertNoCJK(t, lv)
	if !strings.Contains(lv, "PAGE ") || !strings.Contains(lv, "HIGHLIGHT: timeout (2/2)") {
		t.Errorf("log view missing expected PAGE or HIGHLIGHT indicators")
	}
}

func TestSpaceBottomSplitQuickPane(t *testing.T) {
	app := NewApp(nil, "all", 4*time.Second)
	app.Update(tea.WindowSizeMsg{Width: 140, Height: 42})
	app.Update(listLoadedMsg{kind: k8s.KindPods, list: samplePodList()})

	// Press Space on selected pod -> opens bottom split pane (NOT a modal)
	app.Update(tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}})
	if !app.quick.open || app.modal.kind != modalNone {
		t.Fatalf("expected bottom quick pane open and no modal, quick.open=%v modal=%v", app.quick.open, app.modal.kind)
	}

	// Simulate async detail load with a long Command (>120 chars), Image, Args, and Relations
	longCmd := []string{
		"kube-apiserver",
		"--advertise-address=192.168.1.12",
		"--authorization-mode=Node,RBAC",
		"--enable-admission-plugins=NodeRestriction",
		"--etcd-servers=https://127.0.0.1:2379",
		"--tail-marker-visible-end",
	}
	app.Update(detailLoadedMsg{
		quickInspect: true,
		detail: &k8s.ResourceDetail{
			Kind:      k8s.KindPods,
			Namespace: "kube-system",
			Name:      "coredns-1",
			Status:    "Running",
			Health:    k8s.HealthOK,
			Containers: []k8s.ContainerInfo{
				{
					Name:    "coredns",
					Image:   "registry.aliyuncs.com/google_containers/coredns:v1.10.1",
					Command: longCmd,
					Args:    []string{"-conf", "/etc/coredns/Corefile"},
					State:   "Running",
					Health:  k8s.HealthOK,
				},
			},
			Relations: []k8s.ResourceRef{
				{Relation: "Node", Kind: k8s.KindNodes, Name: "k8s-node1", Status: "192.168.1.10"},
				{Relation: "Owner Deployment", Kind: k8s.KindDeployments, Namespace: "kube-system", Name: "coredns"},
			},
		},
	})

	qv := app.View()
	assertNoCJK(t, qv)
	// Top table + bottom Left (Images & Command) | Right (Relations) side-by-side must all be visible!
	for _, want := range []string{"payments-crash", "Quick Inspect", "Images & Command (1)", "coredns:v1.10.1", "--advertise-address=192.168.1.12", "--tail-marker-visible-end", "-conf /etc/coredns/Corefile", "Relations (2)", "k8s-node1", " │ "} {
		if !strings.Contains(qv, want) {
			t.Errorf("Split Quick Inspect view missing %q", want)
		}
	}

	// Tab focuses bottom split pane; Right switches to Relations side; Up wraps to Owner Deployment; Enter jumps!
	app.Update(tea.KeyMsg{Type: tea.KeyTab})
	if app.focus != focusQuick {
		t.Fatalf("expected Tab to move focus to focusQuick, got %v", app.focus)
	}
	app.Update(tea.KeyMsg{Type: tea.KeyRight})
	if app.quick.activeSide != 1 {
		t.Fatalf("expected Right arrow inside focusQuick to focus Right (Relations) pane, got %d", app.quick.activeSide)
	}
	// Up from relation 0 wraps to last relation (index 1: Owner Deployment)
	app.Update(tea.KeyMsg{Type: tea.KeyUp})
	if app.quick.relCursor != 1 {
		t.Fatalf("expected Up at relation 0 to wrap to index 1, got %d", app.quick.relCursor)
	}
	// Enter jumps directly to Deployments LIST page (NOT detail), closes quick pane, and selects target item!
	app.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if app.mode != modeMain || app.activeKind != k8s.KindDeployments || app.quick.open || app.focus != focusMain {
		t.Fatalf("expected Enter on Owner Deployment relation to jump to KindDeployments list, got mode=%v kind=%s open=%v focus=%v", app.mode, app.activeKind, app.quick.open, app.focus)
	}
	// Simulate Deployments list arriving with coredns at index 1 -> cursor must land on index 1!
	app.Update(listLoadedMsg{
		kind: k8s.KindDeployments,
		list: &k8s.ResourceList{
			Kind: k8s.KindDeployments,
			Columns: []k8s.TableColumn{
				{Title: "NAMESPACE", Weight: 14, Min: 10},
				{Title: "NAME", Weight: 30, Min: 16},
			},
			Items: []k8s.ResourceItem{
				{Kind: k8s.KindDeployments, Namespace: "default", Name: "alpha-app", Cells: []string{"default", "alpha-app"}},
				{Kind: k8s.KindDeployments, Namespace: "kube-system", Name: "coredns", Cells: []string{"kube-system", "coredns"}},
			},
		},
	})
	if sel := app.table.selected(); sel == nil || sel.Name != "coredns" || sel.Namespace != "kube-system" {
		t.Fatalf("expected cursor to auto-select kube-system/coredns in list, got %+v", sel)
	}
}

func TestTableWrapsLongNamesWithoutEllipsis(t *testing.T) {
	app := NewApp(nil, "all", 4*time.Second)
	app.Update(tea.WindowSizeMsg{Width: 96, Height: 24})
	longName := "kube-controller-manager-super-long-pod-name-endmarker"
	app.Update(listLoadedMsg{
		kind: k8s.KindPods,
		list: &k8s.ResourceList{
			Kind: k8s.KindPods,
			Columns: []k8s.TableColumn{
				{Title: "NAMESPACE", Weight: 14, Min: 10},
				{Title: "NAME", Weight: 20, Min: 16},
				{Title: "STATUS", Weight: 14, Min: 10},
				{Title: "CREATED", Weight: 19, Min: 19},
			},
			Items: []k8s.ResourceItem{
				{
					Kind:      k8s.KindPods,
					Namespace: "kube-system",
					Name:      longName,
					Status:    "Running",
					Health:    k8s.HealthOK,
					Cells:     []string{"kube-system", longName, "Running", "2026-11-30 15:00:00"},
				},
			},
		},
	})

	out := app.View()
	assertNoCJK(t, out)
	if strings.Contains(out, "…") {
		t.Fatalf("table cell should wrap long names instead of truncating with ellipsis")
	}
	if !strings.Contains(out, "endmarker") || !strings.Contains(out, "kube-controller-") {
		t.Fatalf("expected full wrapped name pieces to appear in table output")
	}
}

func TestSpaceQuickInspectIngressConfig(t *testing.T) {
	app := NewApp(nil, "all", 4*time.Second)
	app.Update(tea.WindowSizeMsg{Width: 140, Height: 42})
	app.activeKind = k8s.KindIngresses
	app.Update(listLoadedMsg{
		kind: k8s.KindIngresses,
		list: &k8s.ResourceList{
			Kind: k8s.KindIngresses,
			Columns: []k8s.TableColumn{
				{Title: "NAMESPACE", Weight: 14, Min: 10},
				{Title: "NAME", Weight: 24, Min: 14},
				{Title: "HOSTS", Weight: 26, Min: 14},
			},
			Items: []k8s.ResourceItem{
				{Kind: k8s.KindIngresses, Namespace: "prod", Name: "web-ing", Cells: []string{"prod", "web-ing", "app.example.com"}},
			},
		},
	})

	app.Update(tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}})
	app.Update(detailLoadedMsg{
		quickInspect: true,
		detail: &k8s.ResourceDetail{
			Kind:      k8s.KindIngresses,
			Namespace: "prod",
			Name:      "web-ing",
			Status:    "Active",
			Health:    k8s.HealthOK,
			Sections: []k8s.DetailSection{
				{
					Title: "Ingress Config",
					Items: []k8s.KeyValue{
						{Key: "IngressClass", Value: "nginx"},
						{Key: "Address", Value: "192.168.1.12"},
					},
				},
				{
					Title: "Routing Rules",
					Items: []k8s.KeyValue{
						{Key: "app.example.com/api", Value: "-> api-svc:8080 [Prefix]"},
					},
				},
				{
					Title: "TLS",
					Items: []k8s.KeyValue{
						{Key: "web-tls-cert", Value: "app.example.com"},
					},
				},
				{
					Title: "Annotations",
					Items: []k8s.KeyValue{
						{Key: "nginx.ingress.kubernetes.io/rewrite-target", Value: "/$1"},
					},
				},
			},
			Relations: []k8s.ResourceRef{
				{Relation: "Backend Service", Kind: k8s.KindServices, Namespace: "prod", Name: "api-svc", Status: "api-svc:8080"},
				{Relation: "TLS Secret", Kind: k8s.KindSecrets, Namespace: "prod", Name: "web-tls-cert", Status: "app.example.com"},
			},
		},
	})

	out := app.View()
	assertNoCJK(t, out)
	for _, want := range []string{"Ingress Config", "nginx", "Routing Rules", "api-svc:8080", "TLS", "web-tls-cert", "Backend", "TLS Secret"} {
		if !strings.Contains(out, want) {
			t.Errorf("Ingress Quick Inspect missing %q", want)
		}
	}

	// Focus left pane and jump to bottom -> Annotations (rewrite-target) visible
	app.Update(tea.KeyMsg{Type: tea.KeyTab})
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'G'}})
	scrolled := app.View()
	if !strings.Contains(scrolled, "Annotations") || !strings.Contains(scrolled, "rewrite-target") {
		t.Errorf("Ingress Quick Inspect scrolled view missing Annotations / rewrite-target")
	}

	// Verify hjkl inside focusQuick: l switches to Right (Relations), h switches back to Left
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	if app.quick.activeSide != 1 {
		t.Fatalf("expected 'l' in focusQuick to focus Right pane (1), got %d", app.quick.activeSide)
	}
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'h'}})
	if app.quick.activeSide != 0 {
		t.Fatalf("expected 'h' in focusQuick to focus Left pane (0), got %d", app.quick.activeSide)
	}
}

func TestIRWorkspaceAndHJKLTabNavigation(t *testing.T) {
	app := NewApp(nil, "all", 4*time.Second)
	app.Update(tea.WindowSizeMsg{Width: 140, Height: 40})

	// Test sidebar hjkl: h focuses sidebar, l returns right to main
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'h'}})
	if app.focus != focusSidebar {
		t.Fatalf("expected 'h' in main table to focus sidebar, got %v", app.focus)
	}
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	if app.focus != focusMain {
		t.Fatalf("expected 'l' in sidebar to focus main, got %v", app.focus)
	}

	// Press '0' to enter IR Hunt workspace
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'0'}})
	if app.activeKind != k8s.KindIR {
		t.Fatalf("expected KindIR after pressing '0', got %s", app.activeKind)
	}

	now := time.Now()
	app.Update(irScanLoadedMsg{
		report: &ir.MultiIRReport{
			GeneratedAt: now,
			Namespace:   "all",
			Clusters:    []ir.ClusterStatus{{Cluster: "k8s-local-vm", Nodes: 3, Pods: 21, Critical: 1}},
			Findings: []ir.IRFinding{
				{
					Cluster:     "k8s-local-vm",
					Severity:    ir.SeverityCritical,
					Category:    "Escape",
					MITRE:       "T1611 Escape to Host",
					Kind:        k8s.KindPods,
					Namespace:   "default",
					Name:        "pwn-pod",
					Title:       "Privileged container (exploit)",
					Evidence:    "privileged=true on k8s-node1",
					Remediation: "Quarantine immediately",
				},
			},
			Timeline: []ir.TimelineEvent{
				{Time: now, Cluster: "k8s-local-vm", Source: "Pod", Kind: k8s.KindPods, Namespace: "default", Name: "pwn-pod", Action: "Created", Severity: ir.SeverityMedium, Detail: "node=k8s-node1"},
			},
			NodeRisks: []ir.NodeRisk{
				{Cluster: "k8s-local-vm", NodeName: "k8s-node1", InternalIP: "192.168.1.10", TotalPods: 8, PrivilegedPods: 1, RiskLevel: ir.SeverityHigh, RiskSummary: "1 privileged"},
			},
			CriticalCount: 1,
		},
	})

	// Test h / l switching across the 4 IR sub-tabs
	if app.ir.activeTab != irTabFindings {
		t.Fatalf("expected initial IR tab Findings, got %v", app.ir.activeTab)
	}
	v0 := app.View()
	assertNoCJK(t, v0)
	if !strings.Contains(v0, "T1611 Escape to Host") || !strings.Contains(v0, "pwn-pod") {
		t.Errorf("IR Findings tab missing expected finding")
	}

	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	if app.ir.activeTab != irTabTimeline {
		t.Fatalf("expected 'l' to advance IR tab to Timeline, got %v", app.ir.activeTab)
	}
	assertNoCJK(t, app.View())

	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	if app.ir.activeTab != irTabLiveHunt {
		t.Fatalf("expected 'l' to advance IR tab to LiveHunt, got %v", app.ir.activeTab)
	}
	assertNoCJK(t, app.View())

	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	if app.ir.activeTab != irTabNodes {
		t.Fatalf("expected 'l' to advance IR tab to Nodes, got %v", app.ir.activeTab)
	}
	vNodes := app.View()
	assertNoCJK(t, vNodes)
	if !strings.Contains(vNodes, "k8s-node1") {
		t.Errorf("IR Nodes tab missing k8s-node1")
	}

	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'h'}})
	if app.ir.activeTab != irTabLiveHunt {
		t.Fatalf("expected 'h' to move IR tab left back to LiveHunt, got %v", app.ir.activeTab)
	}

	// Open Live Hunt modal with 'H' and verify rendering + Esc close
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'H'}})
	if app.modal.kind != modalIRHunt {
		t.Fatalf("expected modalIRHunt after 'H', got %v", app.modal.kind)
	}
	assertNoCJK(t, app.View())
	app.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if app.modal.kind != modalNone {
		t.Fatalf("expected Esc to close modalIRHunt")
	}

	// Test DetailView h / l tab switching
	app.Update(detailLoadedMsg{
		detail: &k8s.ResourceDetail{
			Kind:      k8s.KindPods,
			Namespace: "default",
			Name:      "pwn-pod",
			Status:    "Running",
		},
	})
	if app.mode != modeDetail || app.detail.activeTab() != tabSummary {
		t.Fatalf("expected DetailView on tabSummary, mode=%v tab=%v", app.mode, app.detail.activeTab())
	}
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	if app.detail.activeTab() != tabYAML {
		t.Fatalf("expected 'l' in DetailView to switch right to tabYAML, got %v", app.detail.activeTab())
	}
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'h'}})
	if app.detail.activeTab() != tabSummary {
		t.Fatalf("expected 'h' in DetailView to switch left back to tabSummary, got %v", app.detail.activeTab())
	}
}

func TestLogBatchIncrementalAppendAndEviction(t *testing.T) {
	app := NewApp(nil, "default", 4*time.Second)
	app.Update(tea.WindowSizeMsg{Width: 100, Height: 20})
	app.mode = modeLogs
	app.logs.open(k8s.KindPods, "default", "api-0", []string{"api"})
	app.logs.maxLines = 50
	app.logs.streamID = 7
	app.logs.resize(100, 17)

	batch1 := make([]k8s.LogLine, 40)
	for i := range batch1 {
		batch1[i] = k8s.LogLine{Timestamp: "10:00:00.000", Text: fmt.Sprintf("line-%03d", i)}
	}
	app.Update(logBatchMsg{streamID: 7, lines: batch1})
	if len(app.logs.rawLines) != 40 || len(app.logs.renderedLines) != 40 {
		t.Fatalf("expected 40 raw/rendered lines after batch1, got raw=%d rendered=%d", len(app.logs.rawLines), len(app.logs.renderedLines))
	}

	// Second batch triggers eviction to maxLines=50
	batch2 := make([]k8s.LogLine, 25)
	for i := range batch2 {
		batch2[i] = k8s.LogLine{Timestamp: "10:00:01.000", Text: fmt.Sprintf("line-%03d", 40+i)}
	}
	app.Update(logBatchMsg{streamID: 7, lines: batch2})
	if len(app.logs.rawLines) != 50 || app.logs.rawLines[0].Text != "line-015" || app.logs.rawLines[49].Text != "line-064" {
		t.Fatalf("unexpected eviction window: len=%d first=%s last=%s", len(app.logs.rawLines), app.logs.rawLines[0].Text, app.logs.rawLines[len(app.logs.rawLines)-1].Text)
	}

	// Stale streamID must be ignored
	app.Update(logBatchMsg{streamID: 6, lines: []k8s.LogLine{{Text: "stale-line"}}})
	if app.logs.rawLines[49].Text != "line-064" {
		t.Fatalf("stale stream batch should have been ignored")
	}
}

func TestStaleScopeSeqDroppedAndMultiClusterIRModalAndEditorParsing(t *testing.T) {
	app := NewApp(nil, "all", 4*time.Second)
	app.Update(tea.WindowSizeMsg{Width: 140, Height: 40})
	oldSeq := app.scopeSeq

	// Simulate namespace switch bumping scopeSeq
	app.bumpScope()
	app.namespace = "prod"
	app.Update(listLoadedMsg{seq: oldSeq, kind: k8s.KindPods, list: samplePodList()})
	if app.table.list != nil {
		t.Fatalf("stale listLoadedMsg with old seq must be dropped")
	}

	// Multi-cluster IR quarantine modal must retain target cluster name
	app.activeKind = k8s.KindIR
	app.Update(irScanLoadedMsg{
		report: &ir.MultiIRReport{
			Clusters: []ir.ClusterStatus{{Cluster: "cluster-b"}},
			Findings: []ir.IRFinding{
				{
					Cluster: "cluster-b", Severity: ir.SeverityCritical, Category: "Escape",
					Kind: k8s.KindPods, Namespace: "prod", Name: "evil-pod", Title: "Privileged",
				},
			},
			CriticalCount: 1,
		},
	})
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'Q'}})
	if app.modal.kind != modalConfirm || app.modal.confirm.cluster != "cluster-b" || app.modal.confirm.name != "evil-pod" {
		t.Fatalf("expected quarantine confirm modal to carry cluster='cluster-b', got %+v", app.modal.confirm)
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEsc})

	// Modal IR Hunt Mode 3 lets user edit explicit trusted Probe Image via Tab (no untrusted snapshot auto-pick)
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'H'}})
	app.Update(tea.KeyMsg{Type: tea.KeyDown}) // Mode 1
	app.Update(tea.KeyMsg{Type: tea.KeyDown}) // Mode 2 (Deep Node Probe)
	if app.modal.irHuntMode != 2 || app.modal.irProbeImage != "busybox:1.36" {
		t.Fatalf("expected Mode 2 with default busybox:1.36, got mode=%d img=%q", app.modal.irHuntMode, app.modal.irProbeImage)
	}
	app.Update(tea.KeyMsg{Type: tea.KeyTab})
	if app.modal.irHuntFocus != 1 {
		t.Fatalf("expected Tab in Mode 2 to focus Probe Image field")
	}
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'-'}, })
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'o'}, })
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'k'}, })
	if app.modal.irProbeImage != "busybox:1.36-ok" {
		t.Fatalf("expected Probe Image editable in modal, got %q", app.modal.irProbeImage)
	}
	v := app.View()
	assertNoCJK(t, v)
	if !strings.Contains(v, "busybox:1.36-ok") {
		t.Errorf("IR Hunt modal view missing edited Probe Image")
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEsc})

	// Verify $EDITOR parsing with flags
	parts := parseEditorCommand("code --wait -n")
	if len(parts) != 3 || parts[0] != "code" || parts[1] != "--wait" || parts[2] != "-n" {
		t.Fatalf("unexpected parseEditorCommand result: %v", parts)
	}
}

func TestLargeTableBottomJumpAndConfigKeyScrolling(t *testing.T) {
	app := NewApp(nil, "all", 4*time.Second)
	app.Update(tea.WindowSizeMsg{Width: 120, Height: 30})

	items := make([]k8s.ResourceItem, 2000)
	for i := range items {
		name := fmt.Sprintf("workload-pod-%04d", i)
		items[i] = k8s.ResourceItem{
			Kind:       k8s.KindPods,
			Namespace:  "default",
			Name:       name,
			Status:     "Running",
			Health:     k8s.HealthOK,
			Cells:      []string{"default", name, "1/1", "Running"},
			SearchText: name,
		}
	}
	app.Update(listLoadedMsg{
		kind: k8s.KindPods,
		list: &k8s.ResourceList{
			Kind: k8s.KindPods,
			Columns: []k8s.TableColumn{
				{Title: "NAMESPACE", Weight: 12, Min: 10},
				{Title: "NAME", Weight: 30, Min: 16},
				{Title: "READY", Weight: 8, Min: 6},
				{Title: "STATUS", Weight: 14, Min: 10},
			},
			Items: items,
		},
	})

	start := time.Now()
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'G'}})
	out := app.View()
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("jumping to bottom of 2000-row table took too long: %v", elapsed)
	}
	if !strings.Contains(out, "workload-pod-1999") {
		t.Fatalf("expected last row workload-pod-1999 to be visible after G")
	}

	// ConfigMap detail with 40 keys -> navigate to last key and verify it scrolls into view
	entries := make([]k8s.ConfigEntry, 40)
	for i := range entries {
		entries[i] = k8s.ConfigEntry{Key: fmt.Sprintf("key-%02d.yaml", i), RawBytes: []byte("val: true")}
	}
	app.Update(detailLoadedMsg{detail: &k8s.ResourceDetail{
		Kind:          k8s.KindConfigMaps,
		Namespace:     "default",
		Name:          "big-cm",
		Status:        "Ready",
		ConfigEntries: entries,
	}})
	// Up from 0 wraps to last key (index 39: key-39.yaml)
	app.Update(tea.KeyMsg{Type: tea.KeyUp})
	cmView := app.View()
	assertNoCJK(t, cmView)
	if !strings.Contains(cmView, "key-39.yaml") {
		t.Fatalf("expected wrapped key-39.yaml to scroll into ConfigMap key pane")
	}
}

func sampleRBACReportForTUI() *rbac.RBACReport {
	in := &rbac.RBACInput{
		ClusterName: "prod-k8s",
		Namespace:   "all",
		ServiceAccounts: []corev1.ServiceAccount{
			{ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "ci-runner"}},
			{ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "backup-sa"}},
		},
		Pods: []corev1.Pod{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "ci-pod"},
				Spec:       corev1.PodSpec{ServiceAccountName: "ci-runner"},
				Status:     corev1.PodStatus{Phase: corev1.PodRunning},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "backup-pod"},
				Spec:       corev1.PodSpec{ServiceAccountName: "backup-sa"},
				Status:     corev1.PodStatus{Phase: corev1.PodRunning},
			},
		},
		Roles: []rbacv1.Role{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "pod-debugger"},
				Rules: []rbacv1.PolicyRule{
					{APIGroups: []string{""}, Resources: []string{"pods/exec"}, Verbs: []string{"create"}},
				},
			},
		},
		ClusterRoles: []rbacv1.ClusterRole{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "secrets-super"},
				Rules: []rbacv1.PolicyRule{
					{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}},
				},
			},
		},
		RoleBindings: []rbacv1.RoleBinding{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "ci-ops"},
				RoleRef:    rbacv1.RoleRef{Kind: "Role", Name: "pod-debugger"},
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "prod", Name: "ci-runner"}},
			},
		},
		ClusterRoleBindings: []rbacv1.ClusterRoleBinding{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "backup-super-crb"},
				RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "secrets-super"},
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "prod", Name: "backup-sa"}},
			},
		},
	}
	return rbac.Analyze(in, rbac.AnalyzeOptions{MaxDepth: 6, TopChokePoints: 5})
}

func TestRBACAuditWorkspaceModalsAndReadOnlyGuard(t *testing.T) {
	// Read-only mock client so --readonly remediation guard is verified
	roClient := k8s.NewClientFromInterfaces("prod-k8s", nil, nil, nil, nil, true)
	app := NewApp(roClient, "all", 4*time.Second)
	app.Update(tea.WindowSizeMsg{Width: 140, Height: 42})

	rep := sampleRBACReportForTUI()
	app.Update(rbacReportLoadedMsg{report: rep})

	// 1. Verify '9' -> ServiceAccounts and 'A' jumps straight to KindRBACAudit
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'9'}})
	if app.activeKind != k8s.KindServiceAccounts {
		t.Fatalf("expected KindServiceAccounts after '9', got %s", app.activeKind)
	}
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'A'}})
	if app.activeKind != k8s.KindRBACAudit {
		t.Fatalf("expected KindRBACAudit after pressing 'A' in RBAC view, got %s", app.activeKind)
	}

	// 2. Render all 4 RBAC Audit tabs and assert pure-English (assertNoCJK)
	vPaths := app.View()
	assertNoCJK(t, vPaths)
	if !strings.Contains(vPaths, "RBAC Governance & Attack Paths") || !strings.Contains(vPaths, "sink:cluster-admin") || !strings.Contains(vPaths, "RBAC Audit (") {
		t.Fatalf("RBAC Audit Attack Paths view missing expected elements")
	}

	// Step hops with f/b
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'f'}})
	if app.rbac.hopCursor != 1 {
		t.Fatalf("expected 'f' to advance hopCursor to 1, got %d", app.rbac.hopCursor)
	}
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'b'}})
	if app.rbac.hopCursor != 0 {
		t.Fatalf("expected 'b' to move hopCursor back to 0, got %d", app.rbac.hopCursor)
	}

	// Switch across Choke Points -> Who-Can & Matrix -> Risky Pods & SAs
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	if app.rbac.activeTab != rbacTabChokes {
		t.Fatalf("expected rbacTabChokes after 'l', got %v", app.rbac.activeTab)
	}
	vChokes := app.View()
	assertNoCJK(t, vChokes)
	if !strings.Contains(vChokes, "CHOKE POINT TARGET") {
		t.Errorf("Choke Points tab missing table header")
	}

	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	if app.rbac.activeTab != rbacTabMatrix {
		t.Fatalf("expected rbacTabMatrix after 'l', got %v", app.rbac.activeTab)
	}
	assertNoCJK(t, app.View())

	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	if app.rbac.activeTab != rbacTabRisky {
		t.Fatalf("expected rbacTabRisky after 'l', got %v", app.rbac.activeTab)
	}
	vRisky := app.View()
	assertNoCJK(t, vRisky)
	if !strings.Contains(vRisky, "Joint Risk Score Breakdown") {
		t.Errorf("Risky Pods & SAs tab missing score breakdown")
	}

	// 3. Open Who-Can modal ('W'), execute in-memory query, verify result + English-only
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'W'}})
	if app.modal.kind != modalWhoCan {
		t.Fatalf("expected modalWhoCan after 'W', got %v", app.modal.kind)
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEnter})
	wcView := app.View()
	assertNoCJK(t, wcView)
	if len(app.modal.whoCanMatches) == 0 || !strings.Contains(wcView, "SA:prod/backup-sa") {
		t.Fatalf("Who-Can modal did not return expected SA:prod/backup-sa match")
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEsc})

	// 4. Open Remediation modal ('R') on Choke Points tab and verify --readonly blocks 'a' and 'd'
	app.rbac.activeTab = rbacTabChokes
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'R'}})
	if app.modal.kind != modalRemediation || !app.modal.remReadOnly {
		t.Fatalf("expected modalRemediation in readonly mode, got kind=%v ro=%v", app.modal.kind, app.modal.remReadOnly)
	}
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
	remView := app.View()
	assertNoCJK(t, remView)
	if !strings.Contains(app.modal.inputErr, "read-only") || !strings.Contains(remView, "Apply blocked (--readonly)") {
		t.Fatalf("expected --readonly to block live apply in remediation modal, err=%q", app.modal.inputErr)
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEsc})

	// 5. Verify ServiceAccount detail shows Attack Paths tab & 'G' policy preview modal
	app.Update(detailLoadedMsg{
		detail: &k8s.ResourceDetail{
			Kind:      k8s.KindServiceAccounts,
			Namespace: "prod",
			Name:      "ci-runner",
			Status:    "Active",
		},
	})
	if len(app.detail.attackPaths) == 0 {
		t.Fatalf("expected SA detail for prod/ci-runner to attach matching attack paths")
	}
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'G'}})
	if app.modal.kind != modalPolicyPreview {
		t.Fatalf("expected modalPolicyPreview after 'G' in SA detail, got %v", app.modal.kind)
	}
	polView := app.View()
	assertNoCJK(t, polView)
	if !strings.Contains(polView, "Least-Privilege") || !strings.Contains(polView, "kind: Role") {
		t.Fatalf("Policy preview modal did not render least-privilege Role YAML")
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEsc})
}
