package main

import (
	"errors"
	"fmt"
	"os"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/spf13/cobra"
	"k666s/internal/config"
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
		Use:           "k666s",
		Short:         "Fast, clean Go TUI for Kubernetes management, RBAC, and troubleshooting",
		Long:          "k666s is a single-binary Kubernetes terminal UI for cluster management, diagnostics, log viewing, YAML/Secret inspection, and SA/RBAC administration.",
		SilenceErrors: true,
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

	doctorCmd := newDoctorCommand(&kubeconfig, &ctxName, &namespace)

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
		var exitErr *ExitError
		if errors.As(err, &exitErr) {
			if exitErr.Message != "" {
				fmt.Fprintf(os.Stderr, "%s\n", exitErr.Message)
			}
			os.Exit(exitErr.Code)
		}
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}
