package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/spf13/cobra"
	"k666s/internal/config"
	"k666s/internal/diag"
	"k666s/internal/k8s"
	"k666s/internal/tui"
)

var version = "v0.1.0"

func main() {
	var (
		kubeconfig string
		ctxName    string
		namespace  string
		configPath string
		skinName   string
		readOnly   bool
		noWatch    bool
		refresh    time.Duration
	)

	rootCmd := &cobra.Command{
		Use:   "k666s",
		Short: "Fast, clean Go TUI for Kubernetes management, RBAC, and troubleshooting",
		Long:  "k666s is a single-binary Kubernetes terminal UI for cluster management, diagnostics, log viewing, YAML/Secret inspection, and SA/RBAC administration.",
		RunE: func(cmd *cobra.Command, args []string) error {
			k8s.SilenceKlog()
			cfg, theme, plugins, cfgErr := config.Load(configPath, skinName)
			if cfg == nil {
				cfg = config.DefaultConfig()
			}
			if theme == nil {
				theme = config.DefaultTheme()
			}
			if plugins == nil {
				plugins = config.NewPluginRegistry(nil)
			}
			tui.ApplyTheme(theme)

			effNoWatch := cfg.NoWatch
			if cmd.Flags().Changed("no-watch") {
				effNoWatch = noWatch
			}
			effRefresh := cfg.RefreshInterval
			if cmd.Flags().Changed("refresh") {
				effRefresh = refresh
			}

			var startupWarn string
			if cfgErr != nil {
				startupWarn = "Config warning (using defaults): " + cfgErr.Error()
			}

			client, err := k8s.NewClient(kubeconfig, ctxName, readOnly)
			if err != nil {
				return err
			}
			defer client.Close()
			app := tui.NewAppWithOptions(client, namespace, effRefresh, tui.AppOptions{
				NoWatch:        effNoWatch,
				Config:         cfg,
				Theme:          theme,
				Plugins:        plugins,
				StartupWarning: startupWarn,
			})
			defer app.Close()
			p := tea.NewProgram(app, tea.WithAltScreen())
			if _, err := p.Run(); err != nil {
				return fmt.Errorf("TUI runtime error: %w", err)
			}
			return nil
		},
	}

	rootCmd.PersistentFlags().StringVar(&kubeconfig, "kubeconfig", "", "Path to kubeconfig file (default: $KUBECONFIG or ~/.kube/config)")
	rootCmd.PersistentFlags().StringVar(&ctxName, "context", "", "Kubernetes context name override")
	rootCmd.PersistentFlags().StringVarP(&namespace, "namespace", "n", "all", "Initial namespace (default: all)")
	rootCmd.PersistentFlags().StringVar(&configPath, "config", "", "Path to k666s config directory or config.yaml (default: $XDG_CONFIG_HOME/k666s)")
	rootCmd.PersistentFlags().StringVar(&skinName, "skin", "", "Color skin override (catppuccin-mocha, dracula, nord, light-high-contrast, or custom)")
	rootCmd.PersistentFlags().BoolVar(&readOnly, "readonly", false, "Start in read-only mode (blocks all mutating operations)")
	rootCmd.PersistentFlags().BoolVar(&noWatch, "no-watch", false, "Disable Informer/Watch cache and fall back to periodic polling")
	rootCmd.PersistentFlags().DurationVar(&refresh, "refresh", 4*time.Second, "Background auto-refresh interval (used with --no-watch)")

	doctorCmd := &cobra.Command{
		Use:   "doctor",
		Short: "Run non-interactive cluster health & RBAC diagnostics",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDoctor(kubeconfig, ctxName, namespace)
		},
	}

	versionCmd := &cobra.Command{
		Use:   "version",
		Short: "Print k666s version",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("k666s %s\n", version)
		},
	}

	irCmd := newIRCommand(&kubeconfig, &ctxName, &namespace, &readOnly)
	rbacCmd := newRBACCommand(&kubeconfig, &ctxName, &namespace, &readOnly)

	rootCmd.AddCommand(doctorCmd, irCmd, rbacCmd, versionCmd)

	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func runDoctor(kubeconfig, ctxName, namespace string) error {
	client, err := k8s.NewClient(kubeconfig, ctxName, true)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	snap, err := client.FetchSnapshot(ctx, namespace)
	if err != nil {
		return fmt.Errorf("failed to fetch cluster snapshot: %w", err)
	}
	rep := diag.Analyze(snap)

	titleStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#89b4fa")).Bold(true)
	okStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#a6e3a1")).Bold(true)
	warnStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#f9e2af")).Bold(true)
	errStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#f38ba8")).Bold(true)
	mutedStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#6c7086"))

	readyNodes := 0
	for _, n := range snap.Nodes {
		if st, _ := k8s.NodeStatusSummary(&n); strings.HasPrefix(st, "Ready") {
			readyNodes++
		}
	}
	fmt.Println(titleStyle.Render("k666s Cluster Health & RBAC Diagnostics"))
	fmt.Printf("  Context: %s  |  Version: %s  |  Namespace: %s\n", client.CurrentContext(), client.ServerVersion(), namespace)
	fmt.Printf("  Nodes: %d/%d Ready  |  Pods: %d  |  Deployments: %d  |  Services: %d\n",
		readyNodes, len(snap.Nodes), len(snap.Pods), len(snap.Deployments), len(snap.Services))
	fmt.Println(mutedStyle.Render(strings.Repeat("─", 76)))
	for _, w := range snap.Warnings {
		fmt.Println(warnStyle.Render("  WARN: " + w))
	}

	if len(rep.Findings) == 0 {
		fmt.Println(okStyle.Render("OK: " + rep.Summary()))
		return nil
	}

	fmt.Println(errStyle.Render("! " + rep.Summary()))
	fmt.Println()
	for i, f := range rep.Findings {
		sev := warnStyle.Render("[" + f.Severity.String() + "]")
		if f.Severity == diag.SeverityCritical {
			sev = errStyle.Render("[" + f.Severity.String() + "]")
		} else if f.Severity == diag.SeverityInfo {
			sev = mutedStyle.Render("[" + f.Severity.String() + "]")
		}
		fmt.Printf("%d. %s %s  %s - %s\n", i+1, sev, titleStyle.Render(f.Category), f.TargetID(), f.Title)
		fmt.Printf("   Root Cause: %s\n", f.RootCause)
		fmt.Printf("   Suggestion: %s\n\n", okStyle.Render(f.Suggestion))
	}
	return nil
}
