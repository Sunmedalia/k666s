package main

import (
	"errors"
	"fmt"
	"os"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/spf13/cobra"
	"k666s/internal/k8s"
	"k666s/internal/tui"
)

var version = "v0.1.0"

func main() {
	var (
		kubeconfig string
		ctxName    string
		namespace  string
		readOnly   bool
		refresh    time.Duration
	)

	rootCmd := &cobra.Command{
		Use:           "k666s",
		Short:         "Fast, clean Go TUI for Kubernetes management, RBAC, and troubleshooting",
		Long:          "k666s is a single-binary Kubernetes terminal UI for cluster management, diagnostics, log viewing, YAML/Secret inspection, and SA/RBAC administration.",
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := k8s.NewClient(kubeconfig, ctxName, readOnly)
			if err != nil {
				return err
			}
			app := tui.NewApp(client, namespace, refresh)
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
	rootCmd.PersistentFlags().BoolVar(&readOnly, "readonly", false, "Start in read-only mode (blocks all mutating operations)")
	rootCmd.PersistentFlags().DurationVar(&refresh, "refresh", 4*time.Second, "Background auto-refresh interval")

	doctorCmd := newDoctorCommand(&kubeconfig, &ctxName, &namespace)

	versionCmd := &cobra.Command{
		Use:   "version",
		Short: "Print k666s version",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("k666s %s\n", version)
		},
	}

	irCmd := newIRCommand(&kubeconfig, &ctxName, &namespace, &readOnly)

	rootCmd.AddCommand(doctorCmd, irCmd, versionCmd)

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
