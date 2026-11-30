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
		readOnly   bool
		refresh    time.Duration
	)

	rootCmd := &cobra.Command{
		Use:   "k666s",
		Short: "简洁、全面的 Go Kubernetes 运维管理与故障排查 TUI 工具",
		Long:  "k666s 是一款面向日常管理与故障定位的 Kubernetes 终端 TUI 工具，内置智能巡检、分色日志流、精简 YAML 与 Secret 可视化管理。",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := k8s.NewClient(kubeconfig, ctxName, readOnly)
			if err != nil {
				return err
			}
			app := tui.NewApp(client, namespace, refresh)
			p := tea.NewProgram(app, tea.WithAltScreen())
			if _, err := p.Run(); err != nil {
				return fmt.Errorf("TUI 运行异常: %w", err)
			}
			return nil
		},
	}

	rootCmd.PersistentFlags().StringVar(&kubeconfig, "kubeconfig", "", "指定 kubeconfig 路径（默认遵循 $KUBECONFIG / ~/.kube/config）")
	rootCmd.PersistentFlags().StringVar(&ctxName, "context", "", "指定 Kubernetes context 名称")
	rootCmd.PersistentFlags().StringVarP(&namespace, "namespace", "n", "all", "初始命名空间（默认 all 查看全部命名空间）")
	rootCmd.PersistentFlags().BoolVar(&readOnly, "readonly", false, "以只读排查模式启动，禁止所有集群变更操作")
	rootCmd.PersistentFlags().DurationVar(&refresh, "refresh", 4*time.Second, "后台自动刷新间隔")

	doctorCmd := &cobra.Command{
		Use:   "doctor",
		Short: "执行非交互式集群健康巡检并输出根因排查报告",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDoctor(kubeconfig, ctxName, namespace)
		},
	}

	versionCmd := &cobra.Command{
		Use:   "version",
		Short: "输出 k666s 版本信息",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("k666s %s\n", version)
		},
	}

	rootCmd.AddCommand(doctorCmd, versionCmd)

	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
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
		return fmt.Errorf("采集集群状态失败: %w", err)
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
	fmt.Println(titleStyle.Render("k666s 集群健康巡检报告"))
	fmt.Printf("  Context: %s  |  Version: %s  |  Namespace: %s\n", client.CurrentContext(), client.ServerVersion(), namespace)
	fmt.Printf("  Nodes: %d/%d Ready  |  Pods: %d  |  Deployments: %d  |  Services: %d\n",
		readyNodes, len(snap.Nodes), len(snap.Pods), len(snap.Deployments), len(snap.Services))
	fmt.Println(mutedStyle.Render(strings.Repeat("─", 76)))

	if len(rep.Findings) == 0 {
		fmt.Println(okStyle.Render("✓ " + rep.Summary()))
		return nil
	}

	fmt.Println(errStyle.Render("▲ " + rep.Summary()))
	fmt.Println()
	for i, f := range rep.Findings {
		sev := warnStyle.Render("[" + f.Severity.String() + "]")
		if f.Severity == diag.SeverityCritical {
			sev = errStyle.Render("[" + f.Severity.String() + "]")
		} else if f.Severity == diag.SeverityInfo {
			sev = mutedStyle.Render("[" + f.Severity.String() + "]")
		}
		fmt.Printf("%d. %s %s  %s — %s\n", i+1, sev, titleStyle.Render(f.Category), f.TargetID(), f.Title)
		fmt.Printf("   根因: %s\n", f.RootCause)
		fmt.Printf("   建议: %s\n\n", okStyle.Render(f.Suggestion))
	}
	return nil
}
