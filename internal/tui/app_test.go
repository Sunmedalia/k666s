package tui

import (
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode"

	tea "github.com/charmbracelet/bubbletea"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k666s/internal/config"
	"k666s/internal/diag"
	"k666s/internal/format"
	"k666s/internal/ir"
	"k666s/internal/k8s"
	"k666s/internal/k8s/discovery"
	"k666s/internal/k8s/logstream"
	"k666s/internal/rbac"
	"k666s/internal/tui/appctx"
	"k666s/internal/tui/components"
	"k666s/internal/tui/focus"
	"k666s/internal/tui/modals"
	"k666s/internal/tui/pages"
	"k666s/internal/tui/styles"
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
	for _, e := range components.NavEntries {
		if !e.IsHeader && e.Hotkey != "" {
			hotkeys = append(hotkeys, e.Hotkey)
		}
	}
	want := "1,2,0,3,4,5,6,7,8,9"
	if got := strings.Join(hotkeys, ","); got != want {
		t.Fatalf("sidebar hotkeys not in expected order: got %s, want %s", got, want)
	}
	last := components.NavEntries[len(components.NavEntries)-1]
	if last.Kind != k8s.KindClusterRoleBindings {
		t.Fatalf("expected RBAC group at bottom of sidebar, last entry is %+v", last)
	}
}

func TestAppNavigationSearchSortAndAbnormalFilter(t *testing.T) {
	app := NewApp(nil, "all", 4*time.Second)
	app.Update(tea.WindowSizeMsg{Width: 120, Height: 34})
	app.Update(appctx.ListLoadedMsg{Kind: k8s.KindPods, List: samplePodList()})

	if len(app.TablePage().Filtered()) != 2 {
		t.Fatalf("expected 2 items, got %d", len(app.TablePage().Filtered()))
	}

	// Verify circular wrap-around: Up at top (0) jumps to bottom (1), Down at bottom (1) jumps to top (0)
	if app.TablePage().Cursor() != 0 {
		t.Fatalf("expected initial cursor=0, got %d", app.TablePage().Cursor())
	}
	app.Update(tea.KeyMsg{Type: tea.KeyUp})
	if app.TablePage().Cursor() != 1 {
		t.Fatalf("expected Up at top to wrap to bottom (1), got %d", app.TablePage().Cursor())
	}
	app.Update(tea.KeyMsg{Type: tea.KeyDown})
	if app.TablePage().Cursor() != 0 {
		t.Fatalf("expected Down at bottom to wrap to top (0), got %d", app.TablePage().Cursor())
	}

	// Press S to enter Sort Mode, move Right 4 times to RESTARTS (index 4): must NOT re-sort until Space!
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'S'}})
	if !app.TablePage().SortSelecting() {
		t.Fatalf("expected sortSelecting=true after pressing 'S'")
	}
	for i := 0; i < 4; i++ {
		app.Update(tea.KeyMsg{Type: tea.KeyRight})
	}
	if app.TablePage().SortCursor() != 4 || app.TablePage().SortCol() != 0 {
		t.Fatalf("expected sortCursor=4 while sortCol stays 0 before Space, got cursor=%d col=%d", app.TablePage().SortCursor(), app.TablePage().SortCol())
	}
	// Press Space -> applies RESTARTS ASC (2 before 15)
	app.Update(tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}})
	if app.TablePage().SortCol() != 4 || app.TablePage().SortDesc() {
		t.Fatalf("expected Space to apply sortCol=4 ASC, got col=%d desc=%v", app.TablePage().SortCol(), app.TablePage().SortDesc())
	}
	if app.TablePage().Filtered()[0].Name != "coredns-1" {
		t.Fatalf("expected coredns-1 (2 restarts) first in ASC, got %s", app.TablePage().Filtered()[0].Name)
	}
	// Press Space again -> flips DESC (15 before 2)
	app.Update(tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}})
	if !app.TablePage().SortDesc() || app.TablePage().Filtered()[0].Name != "payments-crash" {
		t.Fatalf("expected payments-crash (15 restarts) first in DESC, got %s", app.TablePage().Filtered()[0].Name)
	}
	// Move Right to CREATED (index 5): sortCol must STILL be 4 until Space is pressed!
	app.Update(tea.KeyMsg{Type: tea.KeyRight})
	if app.TablePage().SortCursor() != 5 || app.TablePage().SortCol() != 4 {
		t.Fatalf("expected sortCursor=5 without changing sortCol=4 before Space, got cursor=%d col=%d", app.TablePage().SortCursor(), app.TablePage().SortCol())
	}
	// Press Space -> applies CREATED ASC (oldest coredns-1 first), Space again -> DESC (newest payments-crash first)
	app.Update(tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}})
	if app.TablePage().SortCol() != 5 || app.TablePage().SortDesc() || app.TablePage().Filtered()[0].Name != "coredns-1" {
		t.Fatalf("expected CREATED ASC oldest first (coredns-1), got col=%d desc=%v first=%s", app.TablePage().SortCol(), app.TablePage().SortDesc(), app.TablePage().Filtered()[0].Name)
	}
	app.Update(tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}})
	if !app.TablePage().SortDesc() || app.TablePage().Filtered()[0].Name != "payments-crash" {
		t.Fatalf("expected CREATED DESC newest first (payments-crash), got desc=%v first=%s", app.TablePage().SortDesc(), app.TablePage().Filtered()[0].Name)
	}
	// Press Enter -> exits Sort Mode while preserving sort
	app.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if app.TablePage().SortSelecting() {
		t.Fatalf("expected Enter to exit sortSelecting mode")
	}

	// Toggle abnormal-only (!)
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'!'}})
	if len(app.TablePage().Filtered()) != 1 || app.TablePage().Filtered()[0].Name != "payments-crash" {
		t.Fatalf("expected only unhealthy pod after '!', got %+v", app.TablePage().Filtered())
	}

	// Reset with Esc
	app.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if len(app.TablePage().Filtered()) != 2 {
		t.Fatalf("expected 2 items after Esc reset, got %d", len(app.TablePage().Filtered()))
	}

	// Search with /
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'/'}})
	for _, r := range "coredns" {
		app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if len(app.TablePage().Filtered()) != 1 || app.TablePage().Filtered()[0].Name != "coredns-1" {
		t.Fatalf("expected coredns-1 after search, got %+v", app.TablePage().Filtered())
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
	app.Update(appctx.SnapshotLoadedMsg{
		Snap: &k8s.ClusterSnapshot{},
		Report: &diag.Report{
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
	if app.ActiveKind() != k8s.KindHealth {
		t.Fatalf("expected KindHealth after pressing '2', got %s", app.ActiveKind())
	}
	v := app.View()
	assertNoCJK(t, v)
	if !strings.Contains(v, "broken-web") || !strings.Contains(v, "Image Pull") {
		t.Errorf("health view missing diagnostic finding")
	}

	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
	if app.ModalHost().Kind() != modals.KindHelp {
		t.Fatalf("expected modals.KindHelp after pressing '?'")
	}
	// Modal focus must prevent keys like '3' from leaking through to root navigation
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'3'}})
	if app.ActiveKind() != k8s.KindHealth {
		t.Fatalf("expected modal focus to block '3' navigation bleed, got %s", app.ActiveKind())
	}
	hv := app.View()
	assertNoCJK(t, hv)
	if !strings.Contains(hv, "Keyboard Shortcuts") {
		t.Errorf("help modal did not render English help content")
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if app.ModalHost().Kind() != modals.KindNone {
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
	app.Update(appctx.DetailLoadedMsg{Detail: secDetail})
	if app.Router().Current().ID() != "detail" || app.DetailPage().ActiveTab() != pages.TabConfig {
		t.Fatalf("expected Secrets detail to land on TabConfig, page=%s tab=%v", app.Router().Current().ID(), app.DetailPage().ActiveTab())
	}

	maskedView := app.View()
	assertNoCJK(t, maskedView)
	if strings.Contains(maskedView, "my-secret-pass-999") {
		t.Fatalf("secret value must be masked by default in TUI")
	}
	// Verify breadcrumb shows Pods > default/db-creds
	if !strings.Contains(maskedView, "default/db-creds") {
		t.Errorf("expected breadcrumb in header to show default/db-creds")
	}

	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'b'}})
	revealedView := app.View()
	assertNoCJK(t, revealedView)
	if !strings.Contains(revealedView, "my-secret-pass-999") {
		t.Fatalf("secret value should appear after pressing 'b'")
	}

	// Switch to Role detail -> auto-focus TabRules & Can-I modal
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
	app.Update(appctx.DetailLoadedMsg{Detail: roleDetail})
	if app.DetailPage().ActiveTab() != pages.TabRules {
		t.Fatalf("expected Role detail to auto-focus TabRules, got %v", app.DetailPage().ActiveTab())
	}
	rv := app.View()
	assertNoCJK(t, rv)
	if !strings.Contains(rv, "deployments") || !strings.Contains(rv, "secrets") {
		t.Errorf("Rules tab did not render policy rules")
	}

	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'I'}})
	if app.ModalHost().Kind() != modals.KindCanI {
		t.Fatalf("expected KindCanI after pressing 'I', got %v", app.ModalHost().Kind())
	}
	app.Update(appctx.CanIResultMsg{Res: &k8s.PermissionCheckResult{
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
	app.LogPage().Open(k8s.KindPods, "default", "api-0", []string{"api"})
	app.LogPage().Resize(100, 17)
	app.Router().Push(app.LogPage(), app.Context())

	for i := 1; i <= 60; i++ {
		text := fmt.Sprintf("info line %02d", i)
		if i == 10 || i == 45 {
			text = fmt.Sprintf("ERROR timeout line %02d", i)
		}
		app.LogPage().AppendLine(k8s.LogLine{Timestamp: "10:00:00.000", Text: text})
	}

	// Verify pagination: first page -> next page -> prev page
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'g'}})
	p1, totalP, _, _, totalL := app.LogPage().PageInfo()
	if p1 != 1 || totalP < 3 || totalL != 60 {
		t.Fatalf("unexpected pagination state: page=%d/%d totalLines=%d", p1, totalP, totalL)
	}

	app.Update(tea.KeyMsg{Type: tea.KeyRight})
	p2, _, _, _, _ := app.LogPage().PageInfo()
	if p2 != 2 {
		t.Fatalf("expected page 2 after Right arrow, got %d", p2)
	}

	app.Update(tea.KeyMsg{Type: tea.KeyLeft})
	pBack, _, _, _, _ := app.LogPage().PageInfo()
	if pBack != 1 {
		t.Fatalf("expected page 1 after Left arrow, got %d", pBack)
	}

	// Search must highlight ONLY and preserve all 60 lines (no filter-only hiding)
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'/'}})
	for _, r := range "timeout" {
		app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if len(app.LogPage().RenderedLines()) != 60 {
		t.Fatalf("highlight-only search must preserve all 60 log lines, got %d", len(app.LogPage().RenderedLines()))
	}
	if len(app.LogPage().MatchLines()) != 2 {
		t.Fatalf("expected 2 match hits for 'timeout', got %d", len(app.LogPage().MatchLines()))
	}
	if app.LogPage().MatchIdx() != 0 {
		t.Fatalf("expected Enter to jump to first match (0), got %d", app.LogPage().MatchIdx())
	}
	// Press 'n' -> jump to second match
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	if app.LogPage().MatchIdx() != 1 {
		t.Fatalf("expected 'n' to jump to match 1, got %d", app.LogPage().MatchIdx())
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
	app.Update(appctx.ListLoadedMsg{Kind: k8s.KindPods, List: samplePodList()})

	// Press Space on selected pod -> opens bottom split pane (NOT a modal)
	app.Update(tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}})
	if !app.QuickPane().IsOpen() || app.ModalHost().Kind() != modals.KindNone {
		t.Fatalf("expected bottom quick pane open and no modal, quick.open=%v modal=%v", app.QuickPane().IsOpen(), app.ModalHost().Kind())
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
	app.Update(appctx.DetailLoadedMsg{
		QuickInspect: true,
		Detail: &k8s.ResourceDetail{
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
	if app.Focus().Top() != focus.AreaQuick {
		t.Fatalf("expected Tab to move focus to AreaQuick, got %v", app.Focus().Top())
	}
	app.Update(tea.KeyMsg{Type: tea.KeyRight})
	if app.QuickPane().ActiveSide() != 1 {
		t.Fatalf("expected Right arrow inside AreaQuick to focus Right (Relations) pane, got %d", app.QuickPane().ActiveSide())
	}
	// Up from relation 0 wraps to last relation (index 1: Owner Deployment)
	app.Update(tea.KeyMsg{Type: tea.KeyUp})
	if app.QuickPane().RelCursor() != 1 {
		t.Fatalf("expected Up at relation 0 to wrap to index 1, got %d", app.QuickPane().RelCursor())
	}
	// Enter jumps directly to Deployments LIST page (NOT detail), closes quick pane, and selects target item!
	app.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if app.Router().Depth() != 1 || app.ActiveKind() != k8s.KindDeployments || app.QuickPane().IsOpen() || app.Focus().Top() != focus.AreaMain {
		t.Fatalf("expected Enter on Owner Deployment relation to jump to KindDeployments list, got depth=%d kind=%s open=%v focus=%v", app.Router().Depth(), app.ActiveKind(), app.QuickPane().IsOpen(), app.Focus().Top())
	}
	// Simulate Deployments list arriving with coredns at index 1 -> cursor must land on index 1!
	app.Update(appctx.ListLoadedMsg{
		Kind: k8s.KindDeployments,
		List: &k8s.ResourceList{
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
	if sel := app.TablePage().Selected(); sel == nil || sel.Name != "coredns" || sel.Namespace != "kube-system" {
		t.Fatalf("expected cursor to auto-select kube-system/coredns in list, got %+v", sel)
	}
}

func TestTableWrapsLongNamesWithoutEllipsis(t *testing.T) {
	app := NewApp(nil, "all", 4*time.Second)
	app.Update(tea.WindowSizeMsg{Width: 96, Height: 24})
	longName := "kube-controller-manager-super-long-pod-name-endmarker"
	app.Update(appctx.ListLoadedMsg{
		Kind: k8s.KindPods,
		List: &k8s.ResourceList{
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
	app.switchKind(k8s.KindIngresses)
	app.Update(appctx.ListLoadedMsg{
		Kind: k8s.KindIngresses,
		List: &k8s.ResourceList{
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
	app.Update(appctx.DetailLoadedMsg{
		QuickInspect: true,
		Detail: &k8s.ResourceDetail{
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

	// Verify hjkl inside AreaQuick: l switches to Right (Relations), h switches back to Left
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	if app.QuickPane().ActiveSide() != 1 {
		t.Fatalf("expected 'l' in AreaQuick to focus Right pane (1), got %d", app.QuickPane().ActiveSide())
	}
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'h'}})
	if app.QuickPane().ActiveSide() != 0 {
		t.Fatalf("expected 'h' in AreaQuick to focus Left pane (0), got %d", app.QuickPane().ActiveSide())
	}
}

func TestIRWorkspaceAndHJKLTabNavigation(t *testing.T) {
	app := NewApp(nil, "all", 4*time.Second)
	app.Update(tea.WindowSizeMsg{Width: 140, Height: 40})

	// Test sidebar hjkl: h focuses sidebar, l returns right to main
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'h'}})
	if app.Focus().Top() != focus.AreaSidebar {
		t.Fatalf("expected 'h' in main table to focus sidebar, got %v", app.Focus().Top())
	}
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	if app.Focus().Top() != focus.AreaMain {
		t.Fatalf("expected 'l' in sidebar to focus main, got %v", app.Focus().Top())
	}

	// Press '0' to enter IR Hunt workspace
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'0'}})
	if app.ActiveKind() != k8s.KindIR {
		t.Fatalf("expected KindIR after pressing '0', got %s", app.ActiveKind())
	}

	now := time.Now()
	app.Update(appctx.IRScanLoadedMsg{
		Report: &ir.MultiIRReport{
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
	if app.IRPage().ActiveTab() != pages.IRTabFindings {
		t.Fatalf("expected initial IR tab Findings, got %v", app.IRPage().ActiveTab())
	}
	v0 := app.View()
	assertNoCJK(t, v0)
	if !strings.Contains(v0, "T1611 Escape to Host") || !strings.Contains(v0, "pwn-pod") {
		t.Errorf("IR Findings tab missing expected finding")
	}

	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	if app.IRPage().ActiveTab() != pages.IRTabTimeline {
		t.Fatalf("expected 'l' to advance IR tab to Timeline, got %v", app.IRPage().ActiveTab())
	}
	assertNoCJK(t, app.View())

	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	if app.IRPage().ActiveTab() != pages.IRTabLiveHunt {
		t.Fatalf("expected 'l' to advance IR tab to LiveHunt, got %v", app.IRPage().ActiveTab())
	}
	assertNoCJK(t, app.View())

	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	if app.IRPage().ActiveTab() != pages.IRTabNodes {
		t.Fatalf("expected 'l' to advance IR tab to Nodes, got %v", app.IRPage().ActiveTab())
	}
	vNodes := app.View()
	assertNoCJK(t, vNodes)
	if !strings.Contains(vNodes, "k8s-node1") {
		t.Errorf("IR Nodes tab missing k8s-node1")
	}

	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'h'}})
	if app.IRPage().ActiveTab() != pages.IRTabLiveHunt {
		t.Fatalf("expected 'h' to move IR tab left back to LiveHunt, got %v", app.IRPage().ActiveTab())
	}

	// Open Live Hunt modal with 'H' and verify rendering + Esc close
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'H'}})
	if app.ModalHost().Kind() != modals.KindIRHunt {
		t.Fatalf("expected KindIRHunt after 'H', got %v", app.ModalHost().Kind())
	}
	assertNoCJK(t, app.View())
	app.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if app.ModalHost().Kind() != modals.KindNone {
		t.Fatalf("expected Esc to close KindIRHunt")
	}

	// Test DetailView h / l tab switching
	app.Update(appctx.DetailLoadedMsg{
		Detail: &k8s.ResourceDetail{
			Kind:      k8s.KindPods,
			Namespace: "default",
			Name:      "pwn-pod",
			Status:    "Running",
		},
	})
	if app.Router().Current().ID() != "detail" || app.DetailPage().ActiveTab() != pages.TabSummary {
		t.Fatalf("expected DetailView on TabSummary, page=%s tab=%v", app.Router().Current().ID(), app.DetailPage().ActiveTab())
	}
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	if app.DetailPage().ActiveTab() != pages.TabYAML {
		t.Fatalf("expected 'l' in DetailView to switch right to TabYAML, got %v", app.DetailPage().ActiveTab())
	}
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'h'}})
	if app.DetailPage().ActiveTab() != pages.TabSummary {
		t.Fatalf("expected 'h' in DetailView to switch left back to TabSummary, got %v", app.DetailPage().ActiveTab())
	}
}

func TestLogBatchIncrementalAppendAndEviction(t *testing.T) {
	app := NewApp(nil, "default", 4*time.Second)
	app.Update(tea.WindowSizeMsg{Width: 100, Height: 20})
	app.LogPage().Open(k8s.KindPods, "default", "api-0", []string{"api"})
	app.LogPage().SetMaxLines(50)
	app.LogPage().SetStreamID(7)
	app.LogPage().Resize(100, 17)
	app.Router().Push(app.LogPage(), app.Context())

	batch1 := make([]k8s.LogLine, 40)
	for i := range batch1 {
		batch1[i] = k8s.LogLine{Timestamp: "10:00:00.000", Text: fmt.Sprintf("line-%03d", i)}
	}
	app.Update(appctx.LogBatchMsg{StreamID: 7, Lines: batch1})
	if len(app.LogPage().RawLines()) != 40 || len(app.LogPage().RenderedLines()) != 40 {
		t.Fatalf("expected 40 raw/rendered lines after batch1, got raw=%d rendered=%d", len(app.LogPage().RawLines()), len(app.LogPage().RenderedLines()))
	}

	// Second batch triggers eviction to maxLines=50
	batch2 := make([]k8s.LogLine, 25)
	for i := range batch2 {
		batch2[i] = k8s.LogLine{Timestamp: "10:00:01.000", Text: fmt.Sprintf("line-%03d", 40+i)}
	}
	app.Update(appctx.LogBatchMsg{StreamID: 7, Lines: batch2})
	raw := app.LogPage().RawLines()
	if len(raw) != 50 || raw[0].Text != "line-015" || raw[49].Text != "line-064" {
		t.Fatalf("unexpected eviction window: len=%d first=%s last=%s", len(raw), raw[0].Text, raw[len(raw)-1].Text)
	}

	// Stale streamID must be ignored
	app.Update(appctx.LogBatchMsg{StreamID: 6, Lines: []k8s.LogLine{{Text: "stale-line"}}})
	if app.LogPage().RawLines()[49].Text != "line-064" {
		t.Fatalf("stale stream batch should have been ignored")
	}
}

func TestStaleScopeSeqDroppedAndMultiClusterIRModalAndEditorParsing(t *testing.T) {
	app := NewApp(nil, "all", 4*time.Second)
	app.Update(tea.WindowSizeMsg{Width: 140, Height: 40})
	oldSeq := app.Context().ScopeGen

	// Simulate namespace switch bumping ScopeGen
	app.Context().BumpScope()
	app.Context().Namespace = "prod"
	app.Update(appctx.ListLoadedMsg{Seq: oldSeq, Kind: k8s.KindPods, List: samplePodList()})
	if app.TablePage().List() != nil {
		t.Fatalf("stale ListLoadedMsg with old seq must be dropped")
	}

	// Multi-cluster IR quarantine modal must retain target cluster name
	app.switchKind(k8s.KindIR)
	app.Update(appctx.IRScanLoadedMsg{
		Report: &ir.MultiIRReport{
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
	if app.ModalHost().Kind() != modals.KindConfirm || app.ModalHost().Confirm().Cluster != "cluster-b" || app.ModalHost().Confirm().Name != "evil-pod" {
		t.Fatalf("expected quarantine confirm modal to carry cluster='cluster-b', got %+v", app.ModalHost().Confirm())
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEsc})

	// Modal IR Hunt Mode 3 lets user edit explicit trusted Probe Image via Tab (no untrusted snapshot auto-pick)
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'H'}})
	app.Update(tea.KeyMsg{Type: tea.KeyDown}) // Mode 1
	app.Update(tea.KeyMsg{Type: tea.KeyDown}) // Mode 2 (Deep Node Probe)
	if app.ModalHost().IRHuntMode() != 2 || app.ModalHost().IRProbeImage() != "busybox:1.36" {
		t.Fatalf("expected Mode 2 with default busybox:1.36, got mode=%d img=%q", app.ModalHost().IRHuntMode(), app.ModalHost().IRProbeImage())
	}
	app.Update(tea.KeyMsg{Type: tea.KeyTab})
	if app.ModalHost().IRHuntFocus() != 1 {
		t.Fatalf("expected Tab in Mode 2 to focus Probe Image field")
	}
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'-'}})
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'o'}})
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'k'}})
	if app.ModalHost().IRProbeImage() != "busybox:1.36-ok" {
		t.Fatalf("expected Probe Image editable in modal, got %q", app.ModalHost().IRProbeImage())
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
	app.Update(appctx.ListLoadedMsg{
		Kind: k8s.KindPods,
		List: &k8s.ResourceList{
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
	app.Update(appctx.DetailLoadedMsg{Detail: &k8s.ResourceDetail{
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

func TestRouterMultiLevelDrillDownAndStaleQuickInspectDrop(t *testing.T) {
	app := NewApp(nil, "all", 4*time.Second)
	app.Update(tea.WindowSizeMsg{Width: 120, Height: 34})
	app.Update(appctx.ListLoadedMsg{Kind: k8s.KindPods, List: samplePodList()})

	// Push Detail -> Push YAML -> Esc pops YAML back to Detail -> Esc pops Detail back to Table
	app.Update(appctx.DetailLoadedMsg{Detail: &k8s.ResourceDetail{
		Kind:      k8s.KindPods,
		Namespace: "kube-system",
		Name:      "coredns-1",
		Status:    "Running",
	}})
	if app.Router().Depth() != 2 {
		t.Fatalf("expected router depth 2, got %d", app.Router().Depth())
	}
	app.Update(appctx.DetailLoadedMsg{ToYAML: true, Detail: &k8s.ResourceDetail{
		Kind:      k8s.KindPods,
		Namespace: "kube-system",
		Name:      "coredns-1",
		RawObject: map[string]any{"kind": "Pod"},
	}})
	if app.Router().Depth() != 3 || app.Router().BreadcrumbString() != "Pods > kube-system/coredns-1 > YAML" {
		t.Fatalf("unexpected multi-level router state: depth=%d crumb=%q", app.Router().Depth(), app.Router().BreadcrumbString())
	}
	assertNoCJK(t, app.View())

	app.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if app.Router().Depth() != 2 || app.Router().Current().ID() != "detail" {
		t.Fatalf("expected Esc to pop YAML back to Detail, depth=%d cur=%s", app.Router().Depth(), app.Router().Current().ID())
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if app.Router().Depth() != 1 || app.Router().Current().ID() != "table:pods" {
		t.Fatalf("expected Esc to pop Detail back to table:pods, depth=%d cur=%s", app.Router().Depth(), app.Router().Current().ID())
	}

	// Verify TaskManager reqID rejects stale quick-inspect detail message
	app.Update(tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}})
	app.Tasks().Cancel("quick-inspect") // bumps latestID for "quick-inspect"
	staleReqID := app.Tasks().LatestID("quick-inspect") - 1
	if staleReqID == 0 {
		staleReqID = 999999
	}
	app.Update(appctx.DetailLoadedMsg{
		ReqID:        staleReqID,
		QuickInspect: true,
		Detail: &k8s.ResourceDetail{
			Kind:      k8s.KindPods,
			Namespace: "kube-system",
			Name:      "coredns-1",
			Status:    "StaleStatusShouldBeDropped",
		},
	})
	if app.QuickPane().Detail() != nil {
		t.Fatalf("expected stale quick-inspect DetailLoadedMsg to be dropped by TaskManager reqID check")
	}

	// Verify narrow terminal dimensions render cleanly without panic or CJK
	for _, sz := range [][2]int{{40, 12}, {80, 24}, {30, 10}} {
		app.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		out := app.View()
		assertNoCJK(t, out)
		if len(out) == 0 {
			t.Fatalf("expected non-empty output for size %dx%d", sz[0], sz[1])
		}
	}
}

func TestCommandPaletteCRDNavigationAndReadOnlyGuard(t *testing.T) {
	app := NewApp(nil, "all", 4*time.Second)
	app.Context().ReadOnly = true
	app.Update(tea.WindowSizeMsg{Width: 140, Height: 40})

	// Register a mock Certificate CRD into discovery registry and refresh sidebar
	certGVR := schema.GroupVersionResource{Group: "cert-manager.io", Version: "v1", Resource: "certificates"}
	if reg, ok := app.Context().Registry.(*discovery.ClusterRegistry); ok {
		reg.RegisterManual(&discovery.ResourceMeta{
			GVR:        certGVR,
			Kind:       "Certificate",
			Plural:     "certificates",
			Singular:   "certificate",
			ShortNames: []string{"cert"},
			Namespaced: true,
			IsCRD:      true,
			PrinterColumns: []discovery.PrinterColumn{
				{Name: "Ready", Type: "string", JSONPath: ".status.ready"},
				{Name: "Secret", Type: "string", JSONPath: ".spec.secretName"},
			},
		})
	}
	app.Update(appctx.DiscoveryLoadedMsg{Seq: app.Context().ScopeGen})

	// Open ':' Command Palette, type "cert", press Enter -> navigates to Certificate CRD table
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{':'}})
	if !app.Palette().IsOpen() || app.Focus().Top() != focus.AreaPalette {
		t.Fatalf("expected Command Palette open with AreaPalette focus")
	}
	pv := app.View()
	assertNoCJK(t, pv)
	if !strings.Contains(pv, "Command Palette") {
		t.Fatalf("expected Command Palette rendered")
	}
	for _, r := range "cert" {
		app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if app.Palette().IsOpen() || app.ActiveMeta() == nil || app.ActiveMeta().GVR != certGVR {
		t.Fatalf("expected :cert to navigate to Certificate CRD, activeMeta=%+v", app.ActiveMeta())
	}

	// Deliver CRD list items and verify Ctrl+D is blocked in --readonly mode
	app.Update(appctx.ListLoadedMsg{
		Kind: "certificates",
		List: &k8s.ResourceList{
			Kind:  "certificates",
			GVR:   certGVR,
			IsCRD: true,
			Columns: []k8s.TableColumn{
				{Title: "NAMESPACE", Weight: 14, Min: 10},
				{Title: "NAME", Weight: 28, Min: 16},
				{Title: "READY", Weight: 10, Min: 6},
			},
			Items: []k8s.ResourceItem{
				{Kind: "certificates", GVR: certGVR, Namespaced: true, IsCRD: true, Namespace: "prod", Name: "web-tls", Cells: []string{"prod", "web-tls", "True"}},
			},
		},
	})
	crdView := app.View()
	assertNoCJK(t, crdView)
	if !strings.Contains(crdView, "Certificate (cert-manager.io/v1)") || !strings.Contains(crdView, "web-tls") || !strings.Contains(crdView, "CUSTOM RESOURCES") {
		t.Fatalf("CRD table or Sidebar CUSTOM RESOURCES missing expected strings")
	}
	app.Update(tea.KeyMsg{Type: tea.KeyCtrlD})
	if app.ModalHost().Kind() != modals.KindNone {
		t.Fatalf("expected Ctrl+D on CRD to be blocked in --readonly mode")
	}

	// Verify ':ns prod' switches namespace cleanly
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{':'}})
	for _, r := range "ns prod" {
		app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if app.Context().Namespace != "prod" {
		t.Fatalf("expected ':ns prod' to switch namespace to prod, got %q", app.Context().Namespace)
	}
}

func TestLogPageVirtualViewport20KPerformanceAndSternFeatures(t *testing.T) {
	app := NewApp(nil, "prod", 4*time.Second)
	app.Update(tea.WindowSizeMsg{Width: 140, Height: 36})

	// Open via ':logs app=payments' in Command Palette
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{':'}})
	for _, r := range "logs app=payments" {
		app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if app.Router().Current().ID() != "logs" {
		t.Fatalf("expected ':logs app=payments' to push LogPage, cur=%s", app.Router().Current().ID())
	}

	// Push 20,000 structured JSON + healthcheck log entries into RingBuffer
	entries := make([]logstream.LogEntry, 20000)
	for i := range entries {
		if i%10 == 0 {
			entries[i] = logstream.LogEntry{
				Namespace: "prod", PodName: "payments-0", ContainerName: "api",
				TimestampStr: "10:00:00.000",
				RawText:      fmt.Sprintf(`{"level":"error","msg":"timeout calling bank %d","http":{"status":504},"trace_id":"tr-%d"}`, i, i),
			}
		} else {
			entries[i] = logstream.LogEntry{
				Namespace: "prod", PodName: "payments-1", ContainerName: "api",
				TimestampStr: "10:00:00.001",
				RawText:      fmt.Sprintf("GET /healthcheck 200 ok line-%d", i),
			}
		}
	}
	app.LogPage().AppendEntries(entries)
	if app.LogPage().VisibleLineCount() != 20000 {
		t.Fatalf("expected 20000 buffered entries, got %d", app.LogPage().VisibleLineCount())
	}

	// Measure single-frame virtual viewport render latency (target < 5ms; allow generous CI margin 50ms under -race)
	app.View() // warm up
	start := time.Now()
	const frames = 10
	for i := 0; i < frames; i++ {
		_ = app.View()
	}
	avgFrame := time.Since(start) / frames
	if avgFrame > 50*time.Millisecond {
		t.Fatalf("virtual viewport average frame latency too high for 20K lines: %v", avgFrame)
	}

	// Test 'J' cycles JSON mode: RAW -> COMPACT -> PRETTY -> RAW
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'J'}})
	if app.LogPage().JSONMode() != format.JSONModeCompact {
		t.Fatalf("expected JSONModeCompact after 1st J, got %v", app.LogPage().JSONMode())
	}
	assertNoCJK(t, app.View())

	// Test 'K' custom JSON fields projection
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'K'}})
	for _, r := range "level,http.status,msg" {
		app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if len(app.LogPage().JSONFields()) != 3 {
		t.Fatalf("expected 3 JSON projection fields, got %v", app.LogPage().JSONFields())
	}

	// Test 'F' Include/Exclude regex filter: "timeout !healthcheck" keeps only 2000 error lines
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'F'}})
	for _, r := range "timeout !healthcheck" {
		app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if app.LogPage().VisibleLineCount() != 2000 {
		t.Fatalf("expected 2000 matching lines after filter, got %d", app.LogPage().VisibleLineCount())
	}
	fv := app.View()
	assertNoCJK(t, fv)
	if !strings.Contains(fv, "http.status=504") || !strings.Contains(fv, "FILTER: timeout !healthcheck") {
		t.Fatalf("expected projected JSON field http.status=504 and FILTER badge in log view")
	}

	// Test 'T' cycles --since: ALL -> 5m -> 15m -> 1h
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'T'}})
	if app.LogPage().SinceLabel() != "5m" {
		t.Fatalf("expected SINCE 5m after T, got %s", app.LogPage().SinceLabel())
	}
}

func BenchmarkLogPageView20KLines(b *testing.B) {
	app := NewApp(nil, "prod", 4*time.Second)
	app.Update(tea.WindowSizeMsg{Width: 140, Height: 36})
	app.LogPage().Open(k8s.KindDeployments, "prod", "api", nil)
	app.Router().Push(app.LogPage(), app.Context())
	entries := make([]logstream.LogEntry, 20000)
	for i := range entries {
		entries[i] = logstream.LogEntry{
			PodName: "api-0", ContainerName: "api", TimestampStr: "10:00:00.000",
			RawText: fmt.Sprintf(`{"level":"info","msg":"handled request %d","latency_ms":12}`, i),
		}
	}
	app.LogPage().AppendEntries(entries)
	app.LogPage().CycleJSONMode() // compact JSON projection
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = app.View()
	}
}

func TestSkinHotSwapViewsOverrideAndPluginsReadOnlyGuard(t *testing.T) {
	t.Cleanup(func() { ApplyTheme(config.DefaultTheme()) })

	cfg := config.DefaultConfig()
	cfg.Views["pods"] = config.ViewColumnConfig{
		Columns:  []string{"NAME", "STATUS", "RESTARTS"},
		SortBy:   "RESTARTS",
		SortDesc: true,
	}
	confirmFalse := false
	plugins := config.NewPluginRegistry([]config.PluginSpec{
		{
			Name:        "mutate-pod",
			ShortCut:    "Shift-P",
			Description: "Mutate Pod",
			Scopes:      []string{"pods"},
			ReadOnly:    false,
			// Confirm omitted -> must default to true
			Command: "/bin/echo",
			Args:    []string{"mutate", "$NAMESPACE/$NAME"},
		},
		{
			Name:        "inspect-echo",
			ShortCut:    "Shift-V",
			Description: "Inspect Pod",
			Scopes:      []string{"pods"},
			ReadOnly:    true,
			Confirm:     &confirmFalse,
			Background:  true,
			Command:     "/bin/echo",
			Args:        []string{"hello", "$NAMESPACE/$NAME"},
		},
	})

	app := NewAppWithOptions(nil, "all", 4*time.Second, AppOptions{
		Config:  cfg,
		Theme:   config.DefaultTheme(),
		Plugins: plugins,
	})
	app.Update(tea.WindowSizeMsg{Width: 140, Height: 36})

	// 1) views.yaml column filtering & initial descending sort by RESTARTS
	app.Update(appctx.ListLoadedMsg{Kind: k8s.KindPods, List: samplePodList()})
	if len(app.TablePage().List().Columns) != 3 {
		t.Fatalf("expected views.yaml to filter to 3 columns, got %d", len(app.TablePage().List().Columns))
	}
	if app.TablePage().Filtered()[0].Name != "payments-crash" {
		t.Fatalf("expected views.yaml sortBy=RESTARTS desc to place payments-crash first, got %s", app.TablePage().Filtered()[0].Name)
	}
	assertNoCJK(t, app.View())

	// Manual sort flip 'O' must be preserved across subsequent SetData refreshes
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'O'}})
	app.Update(appctx.ListLoadedMsg{Kind: k8s.KindPods, List: samplePodList()})
	if app.TablePage().SortDesc() {
		t.Fatalf("expected manual sort flip (ASC) to be preserved across refresh")
	}

	// 2) Runtime ':skin nord' hot-swap updates TUI + format palettes with zero CJK
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{':'}})
	for _, r := range "skin nord" {
		app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if styles.ActivePalette.Name != "nord" || format.ActiveThemeName() != "nord" || app.Context().Theme.Name != "nord" {
		t.Fatalf("expected nord theme active everywhere, got styles=%s format=%s ctx=%s",
			styles.ActivePalette.Name, format.ActiveThemeName(), app.Context().Theme.Name)
	}
	assertNoCJK(t, app.View())

	// Empty ':skin' opens KindSelectSkin modal and Enter switches skin cleanly
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{':'}})
	for _, r := range "skin" {
		app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if app.ModalHost().Kind() != modals.KindSelectSkin {
		t.Fatalf("expected empty ':skin' to open KindSelectSkin modal, got %v", app.ModalHost().Kind())
	}
	assertNoCJK(t, app.View())
	app.Update(tea.KeyMsg{Type: tea.KeyEsc})

	// 3) YAML Plugin in --readonly mode: write plugin strictly hidden & blocked, readOnly plugin allowed
	app.Context().ReadOnly = true
	hintsRO := app.TablePage().HelpBindings(true)
	for _, hb := range hintsRO {
		if hb.Help().Key == "Shift-P" {
			t.Fatalf("write plugin must be hidden from HelpBindings in --readonly mode")
		}
	}
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'P'}})
	if app.ModalHost().Kind() != modals.KindNone {
		t.Fatalf("write plugin must not open confirm modal in --readonly mode")
	}
	if !app.toastIsErr || !strings.Contains(app.toastText, "read-only") {
		t.Fatalf("expected ErrReadOnly toast when triggering write plugin in --readonly mode, got %q", app.toastText)
	}

	// ReadOnly background plugin executes cleanly even in --readonly mode
	_, cmd := app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'V'}})
	if cmd == nil {
		t.Fatalf("expected background readOnly plugin to return tea.Cmd")
	}
	resMsg := cmd()
	pf, ok := resMsg.(appctx.PluginFinishedMsg)
	if !ok || pf.Err != nil || !strings.Contains(pf.Output, "hello ") {
		t.Fatalf("expected successful PluginFinishedMsg from echo, got %#v", resMsg)
	}
	app.Update(pf)
	if app.toastIsErr {
		t.Fatalf("expected non-error toast after readOnly plugin completed, got %q", app.toastText)
	}

	// 4) In normal mode, write plugin opens KindConfirm modal showing full expanded command preview
	app.Context().ReadOnly = false
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'P'}})
	if app.ModalHost().Kind() != modals.KindConfirm {
		t.Fatalf("expected write plugin with default confirm:true to open KindConfirm modal, got %v", app.ModalHost().Kind())
	}
	confirmView := app.View()
	assertNoCJK(t, confirmView)
	if !strings.Contains(confirmView, "/bin/echo mutate") {
		t.Fatalf("expected confirm modal to show expanded command preview, got:\n%s", confirmView)
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEsc})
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
	roClient := k8s.NewClientFromInterfaces("prod-k8s", nil, nil, nil, nil, true)
	app := NewApp(roClient, "all", 4*time.Second)
	app.Update(tea.WindowSizeMsg{Width: 140, Height: 42})

	rep := sampleRBACReportForTUI()
	app.Update(appctx.RBACReportLoadedMsg{Seq: app.Context().ScopeGen, Report: rep})

	// 1. Verify '9' -> ServiceAccounts and 'A' jumps straight to KindRBACAudit
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'9'}})
	if app.ActiveKind() != k8s.KindServiceAccounts {
		t.Fatalf("expected KindServiceAccounts after '9', got %s", app.ActiveKind())
	}
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'A'}})
	if app.ActiveKind() != k8s.KindRBACAudit {
		t.Fatalf("expected KindRBACAudit after pressing 'A' in RBAC view, got %s", app.ActiveKind())
	}

	// 2. Render all 4 RBAC Audit tabs and assert pure-English (assertNoCJK)
	vPaths := app.View()
	assertNoCJK(t, vPaths)
	if !strings.Contains(vPaths, "RBAC Governance & Attack Paths") || !strings.Contains(vPaths, "sink:cluster-admin") || !strings.Contains(vPaths, "RBAC Audit (") {
		t.Fatalf("RBAC Audit Attack Paths view missing expected elements")
	}

	// Step hops with f/b
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'f'}})
	if app.RBACPage().HopCursor() != 1 {
		t.Fatalf("expected 'f' to advance hopCursor to 1, got %d", app.RBACPage().HopCursor())
	}
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'b'}})
	if app.RBACPage().HopCursor() != 0 {
		t.Fatalf("expected 'b' to move hopCursor back to 0, got %d", app.RBACPage().HopCursor())
	}

	// Switch across Choke Points -> Who-Can & Matrix -> Risky Pods & SAs
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	if app.RBACPage().ActiveTab() != pages.RBACTabChokes {
		t.Fatalf("expected RBACTabChokes after 'l', got %v", app.RBACPage().ActiveTab())
	}
	vChokes := app.View()
	assertNoCJK(t, vChokes)
	if !strings.Contains(vChokes, "CHOKE POINT TARGET") {
		t.Errorf("Choke Points tab missing table header")
	}

	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	if app.RBACPage().ActiveTab() != pages.RBACTabMatrix {
		t.Fatalf("expected RBACTabMatrix after 'l', got %v", app.RBACPage().ActiveTab())
	}
	assertNoCJK(t, app.View())

	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	if app.RBACPage().ActiveTab() != pages.RBACTabRisky {
		t.Fatalf("expected RBACTabRisky after 'l', got %v", app.RBACPage().ActiveTab())
	}
	vRisky := app.View()
	assertNoCJK(t, vRisky)
	if !strings.Contains(vRisky, "Joint Risk Score Breakdown") {
		t.Errorf("Risky Pods & SAs tab missing score breakdown")
	}

	// 3. Open Who-Can modal ('W'), execute in-memory query, verify result + English-only
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'W'}})
	if app.ModalHost().Kind() != modals.KindWhoCan {
		t.Fatalf("expected KindWhoCan after 'W', got %v", app.ModalHost().Kind())
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEnter})
	wcView := app.View()
	assertNoCJK(t, wcView)
	if len(app.ModalHost().WhoCanMatches()) == 0 || !strings.Contains(wcView, "SA:prod/backup-sa") {
		t.Fatalf("Who-Can modal did not return expected SA:prod/backup-sa match")
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEsc})

	// 4. Open Remediation modal ('R') on Choke Points tab and verify --readonly blocks 'a' and 'd'
	app.RBACPage().SetActiveTab(pages.RBACTabChokes)
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'R'}})
	if app.ModalHost().Kind() != modals.KindRemediation || !app.ModalHost().RemReadOnly() {
		t.Fatalf("expected KindRemediation in readonly mode, got kind=%v ro=%v", app.ModalHost().Kind(), app.ModalHost().RemReadOnly())
	}
	staleSeq := app.ModalHost().RemSeq() + 99
	app.Update(appctx.RemediationResultMsg{Seq: staleSeq, DryRun: true, Msg: "STALE DRY-RUN"})
	if strings.Contains(app.View(), "STALE DRY-RUN") {
		t.Fatalf("stale RemediationResultMsg with mismatched seq must be ignored")
	}
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
	remView := app.View()
	assertNoCJK(t, remView)
	if !strings.Contains(app.ModalHost().InputErr(), "read-only") || !strings.Contains(remView, "Apply blocked (--readonly)") {
		t.Fatalf("expected --readonly to block live apply in remediation modal, err=%q", app.ModalHost().InputErr())
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEsc})

	// 5. Verify ServiceAccount detail shows Attack Paths tab, YAML 'G' stays scroll-bottom, and non-YAML 'G' opens Policy Preview
	app.Update(appctx.DetailLoadedMsg{
		Detail: &k8s.ResourceDetail{
			Kind:      k8s.KindServiceAccounts,
			Namespace: "prod",
			Name:      "ci-runner",
			Status:    "Active",
		},
	})
	if len(app.DetailPage().AttackPaths()) == 0 {
		t.Fatalf("expected SA detail for prod/ci-runner to attach matching attack paths")
	}
	// Advance to TabAttackPaths and TabYAML; verify Attack Paths renders cleanly and YAML 'G' stays scroll-bottom
	for i := 0; i < 4 && app.DetailPage().ActiveTab() != pages.TabAttackPaths; i++ {
		app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	}
	if app.DetailPage().ActiveTab() != pages.TabAttackPaths {
		t.Fatalf("expected TabAttackPaths in SA detail tabs, got %v", app.DetailPage().ActiveTab())
	}
	assertNoCJK(t, app.View())
	for i := 0; i < 4 && app.DetailPage().ActiveTab() != pages.TabYAML; i++ {
		app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	}
	if app.DetailPage().ActiveTab() != pages.TabYAML {
		t.Fatalf("expected TabYAML in SA detail tabs, got %v", app.DetailPage().ActiveTab())
	}
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'G'}})
	if app.ModalHost().Kind() == modals.KindPolicyPreview {
		t.Fatalf("'G' on TabYAML must jump to bottom, not hijack into KindPolicyPreview")
	}
	// Switch back to TabAttackPaths and press 'G' -> opens KindPolicyPreview
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'h'}})
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'G'}})
	if app.ModalHost().Kind() != modals.KindPolicyPreview {
		t.Fatalf("expected KindPolicyPreview after 'G' in SA detail summary, got %v", app.ModalHost().Kind())
	}
	polView := app.View()
	assertNoCJK(t, polView)
	if !strings.Contains(polView, "Least-Privilege") || !strings.Contains(polView, "kind: Role") {
		t.Fatalf("Policy preview modal did not render least-privilege Role YAML")
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEsc})
}

func TestHealthWorkspaceFourTabsFiltersProfileAndModals(t *testing.T) {
	app := NewApp(nil, "all", 4*time.Second)
	app.Update(tea.WindowSizeMsg{Width: 160, Height: 45})

	rep1 := int32(1)
	ds := &k8s.DiagSnapshot{
		Tier2Loaded: true,
		ClusterSnapshot: &k8s.ClusterSnapshot{
			Namespace: "all",
			Nodes: []corev1.Node{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "worker-bad"},
					Status: corev1.NodeStatus{
						Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse, Message: "kubelet down"}},
					},
				},
			},
			Pods: []corev1.Pod{
				{
					ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "pay-crash"},
					Spec:       corev1.PodSpec{NodeName: "worker-bad", Containers: []corev1.Container{{Name: "pay", Image: "pay:latest"}}},
					Status: corev1.PodStatus{
						Phase: corev1.PodRunning,
						ContainerStatuses: []corev1.ContainerStatus{
							{Name: "pay", RestartCount: 8, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}},
						},
					},
				},
			},
			Deployments: []appsv1.Deployment{
				{
					ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "single-web"},
					Spec: appsv1.DeploymentSpec{
						Replicas: &rep1,
						Template: corev1.PodTemplateSpec{
							Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "web", Image: "nginx:latest"}}},
						},
					},
					Status: appsv1.DeploymentStatus{ReadyReplicas: 1},
				},
			},
		},
	}

	// Load Tier 2 diag snapshot under default Triage profile
	repTriage := app.DiagEngine().RunDiag(nil, ds, app.BuildDiagRunOptions()...)
	app.Update(appctx.DiagSnapshotLoadedMsg{Seq: app.Context().ScopeGen, DiagSnap: ds, Report: repTriage})

	// Check Overview shows Health Grade card and is English-only
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'1'}})
	ov := app.View()
	assertNoCJK(t, ov)
	if !strings.Contains(ov, "Health Grade") || !strings.Contains(ov, "Grade ") {
		t.Errorf("Overview / Header missing Health Grade badge")
	}

	// Switch to Health view ('2')
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'2'}})
	if app.ActiveKind() != k8s.KindHealth || app.HealthPage().Profile() != diag.ProfileTriage {
		t.Fatalf("expected Health view in Triage profile, got kind=%s profile=%s", app.ActiveKind(), app.HealthPage().Profile())
	}
	vFindings := app.View()
	assertNoCJK(t, vFindings)
	if !strings.Contains(vFindings, "K6D-AVAIL-001") || !strings.Contains(vFindings, "Profile:TRIAGE") {
		t.Errorf("Health Findings tab missing K6D-AVAIL-001 or Profile:TRIAGE")
	}

	// Press 'h' on Tab 0 -> focuses sidebar; 'l' returns to main
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'h'}})
	if app.Focus().Top() != focus.AreaSidebar {
		t.Fatalf("expected 'h' on Health Tab 0 to focus sidebar, got %v", app.Focus().Top())
	}
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	if app.Focus().Top() != focus.AreaMain {
		t.Fatalf("expected 'l' from sidebar to return to main, got %v", app.Focus().Top())
	}

	// Cycle 4 Health tabs via 'l' and verify English-only rendering on every tab
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	if app.HealthPage().ActiveTab() != pages.HealthTabScorecard {
		t.Fatalf("expected HealthTabScorecard, got %v", app.HealthPage().ActiveTab())
	}
	vScore := app.View()
	assertNoCJK(t, vScore)
	if !strings.Contains(vScore, "Five-Pillar Health Scorecard") {
		t.Errorf("Scorecard tab missing Five-Pillar Health Scorecard")
	}

	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	if app.HealthPage().ActiveTab() != pages.HealthTabCorrelations {
		t.Fatalf("expected HealthTabCorrelations, got %v", app.HealthPage().ActiveTab())
	}
	vCorr := app.View()
	assertNoCJK(t, vCorr)
	if !strings.Contains(vCorr, "node-notready:worker-bad") {
		t.Errorf("Correlations tab missing node-notready:worker-bad group")
	}

	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	if app.HealthPage().ActiveTab() != pages.HealthTabSuppressed {
		t.Fatalf("expected HealthTabSuppressed, got %v", app.HealthPage().ActiveTab())
	}
	assertNoCJK(t, app.View())

	// Wrap back to Findings tab
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	if app.HealthPage().ActiveTab() != pages.HealthTabFindings {
		t.Fatalf("expected wrap back to HealthTabFindings, got %v", app.HealthPage().ActiveTab())
	}

	// Press 'P' -> instant switch to AUDIT profile on cached DiagSnapshot increases findings!
	triageCnt := len(app.Context().Report.Findings)
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'P'}})
	if app.HealthPage().Profile() != diag.ProfileAudit || len(app.Context().Report.Findings) <= triageCnt {
		t.Fatalf("expected 'P' to switch to Audit profile with more baseline findings (triage=%d audit=%d)", triageCnt, len(app.Context().Report.Findings))
	}

	// Test keyword search '/' -> filter -> Esc clear
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'/'}})
	for _, r := range "worker-bad" {
		app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if len(app.HealthPage().Filtered()) != 1 || app.HealthPage().Filtered()[0].Name != "worker-bad" {
		t.Fatalf("expected search 'worker-bad' to narrow to 1 finding, got %d", len(app.HealthPage().Filtered()))
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if len(app.HealthPage().Filtered()) != len(app.Context().Report.Findings) {
		t.Fatalf("expected Esc to clear Health search filter")
	}

	// Test 'f' severity filter & 'p' pillar filter
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'f'}})
	if app.HealthPage().SevFilter() != 1 {
		t.Fatalf("expected sevFilter=1 (Critical), got %d", app.HealthPage().SevFilter())
	}
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	if app.HealthPage().PillarFilter() != 1 {
		t.Fatalf("expected pillarFilter=1 (Availability), got %d", app.HealthPage().PillarFilter())
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEsc})

	// Test 'Space' Quick Inspect with Finding Evidence + Causal Chain
	app.Update(tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}})
	if !app.QuickPane().IsOpen() || app.QuickPane().Finding() == nil {
		t.Fatalf("expected Space in Health view to open QuickPane with finding context")
	}
	qv := app.View()
	assertNoCJK(t, qv)
	if !strings.Contains(qv, "Diagnostic Evidence") || !strings.Contains(qv, "Causal Chain") {
		t.Errorf("Health QuickPane missing Diagnostic Evidence / Causal Chain headers")
	}
	app.Update(tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}})

	// Test 'J' Causal Chain Jump modal
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'J'}})
	if app.ModalHost().Kind() != modals.KindHealthJump {
		t.Fatalf("expected KindHealthJump on 'J', got %v", app.ModalHost().Kind())
	}
	assertNoCJK(t, app.View())
	app.Update(tea.KeyMsg{Type: tea.KeyEsc})

	// Test 'i' Ignore/Mute modal -> Enter mutes finding for session and moves it to Suppressed!
	beforeMute := len(app.Context().Report.Findings)
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'i'}})
	if app.ModalHost().Kind() != modals.KindHealthIgnore {
		t.Fatalf("expected KindHealthIgnore on 'i', got %v", app.ModalHost().Kind())
	}
	assertNoCJK(t, app.View())
	app.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if len(app.Context().Report.Findings) >= beforeMute || app.Context().Report.SuppressedCount < 1 {
		t.Fatalf("expected Enter in KindHealthIgnore to mute finding (before=%d after=%d supp=%d)", beforeMute, len(app.Context().Report.Findings), app.Context().Report.SuppressedCount)
	}

	// Test 'E' Export modal & 'X' Explain modal
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'E'}})
	if app.ModalHost().Kind() != modals.KindHealthExport {
		t.Fatalf("expected KindHealthExport on 'E', got %v", app.ModalHost().Kind())
	}
	assertNoCJK(t, app.View())
	app.Update(tea.KeyMsg{Type: tea.KeyEsc})

	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'X'}})
	if app.ModalHost().Kind() != modals.KindHealthExplain {
		t.Fatalf("expected KindHealthExplain on 'X', got %v", app.ModalHost().Kind())
	}
	assertNoCJK(t, app.View())
	// Verify async HealthExplainLoadedMsg populates explanation cleanly, matches Container+Title, and survives reanalyze!
	selF := app.HealthPage().Selected()
	app.Update(appctx.HealthExplainLoadedMsg{
		RuleID:    selF.RuleID,
		Cluster:   selF.Cluster,
		TargetID:  selF.TargetID(),
		Container: selF.Container,
		Title:     selF.Title,
		Exp: &diag.AIExplanation{
			Summary:    "Simulated anonymized explanation summary.",
			Steps:      []string{"Inspect pod events", "Check limits"},
			Provider:   "ollama",
			Model:      "qwen2.5:14b",
			Anonymized: true,
		},
	})
	expView := app.View()
	assertNoCJK(t, expView)
	if !strings.Contains(expView, "Simulated anonymized explanation") || !strings.Contains(expView, "Inspect pod events") {
		t.Errorf("KindHealthExplain did not render async explanation payload")
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEsc})

	// Verify AI explanation is preserved across report refresh (DiagAnalyzedMsg)
	freshRep := app.DiagEngine().RunDiag(nil, ds, app.BuildDiagRunOptions()...)
	app.Update(appctx.DiagAnalyzedMsg{Seq: app.Context().ScopeGen, Report: freshRep})
	if curSel := app.HealthPage().Selected(); curSel == nil || curSel.Explanation == nil || curSel.Explanation.Summary != "Simulated anonymized explanation summary." {
		t.Fatalf("expected cached AI explanation to survive refresh, got %+v", curSel)
	}

	// Verify stale DiagSnapshotLoadedMsg clears tier2Loading instead of leaking it stuck true
	app.HealthPage().SetTier2Loading(true)
	app.Update(appctx.DiagSnapshotLoadedMsg{Seq: app.Context().ScopeGen + 99})
	if app.HealthPage().Tier2Loading() {
		t.Fatalf("stale DiagSnapshotLoadedMsg must reset tier2Loading to false")
	}

	// Compact window (80x24) renders cleanly without panic or CJK
	app.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	assertNoCJK(t, app.View())

	// Container pre-selection in LogPage
	app.Update(appctx.ContainersLoadedMsg{
		Seq:                app.Context().ScopeGen,
		Kind:               k8s.KindPods,
		Namespace:          "prod",
		Name:               "pay-crash",
		Containers:         []string{"sidecar", "pay"},
		PreferredContainer: "pay",
	})
	if app.Router().Current().ID() != "logs" || app.LogPage().CurrentContainer() != "pay" {
		t.Fatalf("expected preferred container 'pay' pre-selected in LogPage, got page=%s container=%q", app.Router().Current().ID(), app.LogPage().CurrentContainer())
	}
}

func TestQuickPaneTabCyclesLeftAndRightAsSeparateBlocks(t *testing.T) {
	app := NewApp(nil, "all", 4*time.Second)
	app.Update(tea.WindowSizeMsg{Width: 140, Height: 42})
	app.Update(appctx.ListLoadedMsg{Kind: k8s.KindPods, List: samplePodList()})

	// With QuickPane closed, Tab cycles Main <-> Sidebar only.
	app.Update(tea.KeyMsg{Type: tea.KeyTab})
	if app.Focus().Top() != focus.AreaSidebar {
		t.Fatalf("expected Tab with closed QuickPane to focus Sidebar, got %v", app.Focus().Top())
	}
	app.Update(tea.KeyMsg{Type: tea.KeyTab})
	if app.Focus().Top() != focus.AreaMain {
		t.Fatalf("expected second Tab to return to Main, got %v", app.Focus().Top())
	}

	// Open bottom Quick Inspect pane with Space and populate Images/Command + Relations.
	app.Update(tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}})
	app.Update(appctx.DetailLoadedMsg{
		QuickInspect: true,
		Detail: &k8s.ResourceDetail{
			Kind:      k8s.KindPods,
			Namespace: "kube-system",
			Name:      "coredns-1",
			Status:    "Running",
			Health:    k8s.HealthOK,
			Containers: []k8s.ContainerInfo{
				{
					Name:    "coredns",
					Image:   "registry.k8s.io/coredns/coredns:v1.11.1",
					Command: []string{"/coredns", "-conf", "/etc/coredns/Corefile"},
					State:   "Running",
					Health:  k8s.HealthOK,
				},
			},
			Relations: []k8s.ResourceRef{
				{Relation: "Node", Kind: k8s.KindNodes, Name: "k8s-node1"},
				{Relation: "Owner Deployment", Kind: k8s.KindDeployments, Namespace: "kube-system", Name: "coredns"},
			},
		},
	})

	// Forward Tab cycle: Main -> Quick Left (Images & Command) -> Quick Right (Relations) -> Sidebar -> Main.
	app.Update(tea.KeyMsg{Type: tea.KeyTab})
	if app.Focus().Top() != focus.AreaQuick || app.QuickPane().ActiveSide() != 0 {
		t.Fatalf("Tab #1 expected Quick Left (side=0), got focus=%v side=%d", app.Focus().Top(), app.QuickPane().ActiveSide())
	}
	vLeft := app.View()
	assertNoCJK(t, vLeft)
	if !strings.Contains(vLeft, "CMD/IMAGE") || !strings.Contains(vLeft, "Relations") {
		t.Errorf("Quick Left focused view missing expected CMD/IMAGE pill or hints")
	}

	app.Update(tea.KeyMsg{Type: tea.KeyTab})
	if app.Focus().Top() != focus.AreaQuick || app.QuickPane().ActiveSide() != 1 {
		t.Fatalf("Tab #2 expected Quick Right (side=1), got focus=%v side=%d", app.Focus().Top(), app.QuickPane().ActiveSide())
	}
	vRight := app.View()
	assertNoCJK(t, vRight)
	if !strings.Contains(vRight, "RELATIONS") || !strings.Contains(vRight, "Jump") {
		t.Errorf("Quick Right focused view missing expected RELATIONS pill or Jump hint")
	}
	// Up/Down inside Quick Right navigates relations directly after Tabbing into it.
	app.Update(tea.KeyMsg{Type: tea.KeyDown})
	if app.QuickPane().RelCursor() != 1 {
		t.Fatalf("expected Down in Tab-focused Relations block to move relCursor to 1, got %d", app.QuickPane().RelCursor())
	}

	app.Update(tea.KeyMsg{Type: tea.KeyTab})
	if app.Focus().Top() != focus.AreaSidebar {
		t.Fatalf("Tab #3 expected Sidebar, got focus=%v", app.Focus().Top())
	}

	app.Update(tea.KeyMsg{Type: tea.KeyTab})
	if app.Focus().Top() != focus.AreaMain {
		t.Fatalf("Tab #4 expected Main, got focus=%v", app.Focus().Top())
	}

	// Reverse Shift+Tab cycle: Main -> Sidebar -> Quick Right -> Quick Left -> Main.
	app.Update(tea.KeyMsg{Type: tea.KeyShiftTab})
	if app.Focus().Top() != focus.AreaSidebar {
		t.Fatalf("Shift+Tab #1 expected Sidebar, got focus=%v", app.Focus().Top())
	}
	app.Update(tea.KeyMsg{Type: tea.KeyShiftTab})
	if app.Focus().Top() != focus.AreaQuick || app.QuickPane().ActiveSide() != 1 {
		t.Fatalf("Shift+Tab #2 expected Quick Right (side=1), got focus=%v side=%d", app.Focus().Top(), app.QuickPane().ActiveSide())
	}
	app.Update(tea.KeyMsg{Type: tea.KeyShiftTab})
	if app.Focus().Top() != focus.AreaQuick || app.QuickPane().ActiveSide() != 0 {
		t.Fatalf("Shift+Tab #3 expected Quick Left (side=0), got focus=%v side=%d", app.Focus().Top(), app.QuickPane().ActiveSide())
	}
	app.Update(tea.KeyMsg{Type: tea.KeyShiftTab})
	if app.Focus().Top() != focus.AreaMain {
		t.Fatalf("Shift+Tab #4 expected Main, got focus=%v", app.Focus().Top())
	}

	// Interop between h/l and Tab: Tab -> Left, l -> Right, Tab -> Sidebar.
	app.Update(tea.KeyMsg{Type: tea.KeyTab})
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	if app.Focus().Top() != focus.AreaQuick || app.QuickPane().ActiveSide() != 1 {
		t.Fatalf("expected 'l' to switch to Quick Right, got focus=%v side=%d", app.Focus().Top(), app.QuickPane().ActiveSide())
	}
	app.Update(tea.KeyMsg{Type: tea.KeyTab})
	if app.Focus().Top() != focus.AreaSidebar {
		t.Fatalf("expected Tab after 'l' on Quick Right to advance to Sidebar, got focus=%v", app.Focus().Top())
	}
	app.Update(tea.KeyMsg{Type: tea.KeyTab}) // back to Main

	// Collapse sidebar ('['): Tab cycles Main -> Quick Left -> Quick Right -> Main.
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'['}})
	app.Update(tea.KeyMsg{Type: tea.KeyTab})
	if app.Focus().Top() != focus.AreaQuick || app.QuickPane().ActiveSide() != 0 {
		t.Fatalf("collapsed sidebar Tab #1 expected Quick Left, got focus=%v side=%d", app.Focus().Top(), app.QuickPane().ActiveSide())
	}
	app.Update(tea.KeyMsg{Type: tea.KeyTab})
	if app.Focus().Top() != focus.AreaQuick || app.QuickPane().ActiveSide() != 1 {
		t.Fatalf("collapsed sidebar Tab #2 expected Quick Right, got focus=%v side=%d", app.Focus().Top(), app.QuickPane().ActiveSide())
	}
	app.Update(tea.KeyMsg{Type: tea.KeyTab})
	if app.Focus().Top() != focus.AreaMain {
		t.Fatalf("collapsed sidebar Tab #3 expected Main, got focus=%v", app.Focus().Top())
	}

	// Pressing Esc while focused on Quick Right closes QuickPane AND returns focus to Main.
	app.Update(tea.KeyMsg{Type: tea.KeyTab})
	app.Update(tea.KeyMsg{Type: tea.KeyTab})
	app.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if app.QuickPane().IsOpen() || app.Focus().Top() != focus.AreaMain {
		t.Fatalf("expected Esc inside Quick Right to close QuickPane and restore Main focus, got open=%v focus=%v", app.QuickPane().IsOpen(), app.Focus().Top())
	}

	// Pressing Space while focused on Quick Left closes QuickPane AND returns focus to Main.
	app.Update(tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}})
	app.Update(tea.KeyMsg{Type: tea.KeyTab})
	app.Update(tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}})
	if app.QuickPane().IsOpen() || app.Focus().Top() != focus.AreaMain {
		t.Fatalf("expected Space inside Quick Left to close QuickPane and restore Main focus, got open=%v focus=%v", app.QuickPane().IsOpen(), app.Focus().Top())
	}

	// Re-expand sidebar and verify compact 120x36 rendering + resize safety when height shrinks below split threshold.
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'['}})
	app.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	app.Update(tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}})
	app.Update(tea.KeyMsg{Type: tea.KeyTab})
	assertNoCJK(t, app.View())
	app.Update(tea.WindowSizeMsg{Width: 120, Height: 16}) // bodyH = 13 < 16 -> bottomH = 0
	if app.Focus().Top() != focus.AreaMain {
		t.Fatalf("expected shrinking window below QuickPane threshold to restore Main focus, got %v", app.Focus().Top())
	}
	app.Update(tea.WindowSizeMsg{Width: 140, Height: 42})

	// Verify Health view ('2') QuickPane also cycles Left (Evidence) -> Right (Causal Chain) via Tab.
	app.Update(appctx.SnapshotLoadedMsg{
		Snap: &k8s.ClusterSnapshot{},
		Report: &diag.Report{
			Findings: []diag.Finding{
				{
					Severity:   diag.SeverityCritical,
					RuleID:     "K6D-AVAIL-001",
					Category:   "Image Pull",
					Kind:       k8s.KindPods,
					Namespace:  "prod",
					Name:       "broken-web",
					Title:      "ImagePullBackOff",
					RootCause:  "image not found",
					Suggestion: "check image tag",
					Related: []k8s.ResourceRef{
						{Relation: "Node", Kind: k8s.KindNodes, Name: "node-1"},
					},
				},
			},
			CriticalCount: 1,
		},
	})
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'2'}})
	app.Update(tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}})
	app.Update(tea.KeyMsg{Type: tea.KeyTab})
	if app.Focus().Top() != focus.AreaQuick || app.QuickPane().ActiveSide() != 0 {
		t.Fatalf("Health Tab #1 expected Quick Left (Evidence), got focus=%v side=%d", app.Focus().Top(), app.QuickPane().ActiveSide())
	}
	hvLeft := app.View()
	assertNoCJK(t, hvLeft)
	if !strings.Contains(hvLeft, "EVIDENCE") {
		t.Errorf("Health Quick Left view missing EVIDENCE badge")
	}
	app.Update(tea.KeyMsg{Type: tea.KeyTab})
	if app.Focus().Top() != focus.AreaQuick || app.QuickPane().ActiveSide() != 1 {
		t.Fatalf("Health Tab #2 expected Quick Right (Causal Chain), got focus=%v side=%d", app.Focus().Top(), app.QuickPane().ActiveSide())
	}
	app.Update(tea.KeyMsg{Type: tea.KeyTab})
	if app.Focus().Top() != focus.AreaSidebar {
		t.Fatalf("Health Tab #3 expected Sidebar, got focus=%v", app.Focus().Top())
	}
	app.Update(tea.KeyMsg{Type: tea.KeyTab})
	if app.Focus().Top() != focus.AreaMain {
		t.Fatalf("Health Tab #4 expected Main, got focus=%v", app.Focus().Top())
	}

	// Verify IR view ('0') still allows Shift+Tab to cycle IR sub-tabs backwards when focused on Main.
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'0'}})
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	if app.IRPage().ActiveTab() != pages.IRTabTimeline {
		t.Fatalf("expected IRTabTimeline after 'l', got %v", app.IRPage().ActiveTab())
	}
	app.Update(tea.KeyMsg{Type: tea.KeyShiftTab})
	if app.IRPage().ActiveTab() != pages.IRTabFindings || app.Focus().Top() != focus.AreaMain {
		t.Fatalf("expected Shift+Tab on IR main page to return to IRTabFindings, got tab=%v focus=%v", app.IRPage().ActiveTab(), app.Focus().Top())
	}
}
