package tui

import (
	"strings"

	"k666s/internal/k8s"
)

type keyPair struct {
	key  string
	desc string
}

func renderKeyHints(pairs []keyPair, maxWidth int) string {
	var parts []string
	curLen := 0
	for _, p := range pairs {
		rawLen := len(p.key) + len(p.desc) + 4
		if curLen+rawLen > maxWidth && len(parts) > 0 {
			break
		}
		parts = append(parts, styleKeyHint.Render(p.key)+" "+styleKeyDesc.Render(p.desc))
		curLen += rawLen
	}
	return strings.Join(parts, "  ")
}

func hintsForContext(mode viewMode, kind k8s.ResourceKind, detailTab detailTabKind, readOnly bool) []keyPair {
	switch mode {
	case modeLogs:
		return []keyPair{
			{"f", "实时流"},
			{"p", "崩溃前日志"},
			{"C", "容器"},
			{"j", "JSON美化"},
			{"w", "换行"},
			{"t", "尾行数"},
			{"/", "搜索"},
			{"F", "仅匹配"},
			{"S", "导出"},
			{"Esc", "返回"},
		}
	case modeYAML:
		h := []keyPair{
			{"m", "精简/完整"},
			{"/", "搜索"},
		}
		if !readOnly {
			h = append(h, keyPair{"E", "编辑"})
		}
		h = append(h, keyPair{"Esc", "返回"})
		return h
	case modeDetail:
		h := []keyPair{
			{"Tab", "切换页签"},
			{"↑/↓", "滚动"},
		}
		if detailTab == tabConfig {
			h = append(h, keyPair{"b", "Secret明文"}, keyPair{"j/k", "切Key"})
		}
		if detailTab == tabYAML {
			h = append(h, keyPair{"m", "精简YAML"})
			if !readOnly {
				h = append(h, keyPair{"E", "编辑"})
			}
		}
		if detailTab == tabRelations {
			h = append(h, keyPair{"Enter", "跳转资源"})
		}
		if kind.SupportsLogs() {
			h = append(h, keyPair{"l", "日志"})
		}
		if kind == k8s.KindPods && !readOnly {
			h = append(h, keyPair{"x", "进终端"})
		}
		if kind == k8s.KindServiceAccounts {
			if !readOnly {
				h = append(h, keyPair{"B", "绑定角色"}, keyPair{"T", "签发Token"})
			}
			h = append(h, keyPair{"I", "权限校验"})
		} else if kind == k8s.KindRoles || kind == k8s.KindClusterRoles || kind == k8s.KindRoleBindings || kind == k8s.KindClusterRoleBindings {
			h = append(h, keyPair{"I", "权限校验"})
		}
		h = append(h, keyPair{"Esc", "返回"})
		return h
	default:
		if kind == k8s.KindHealth {
			return []keyPair{
				{"↑/↓", "选择异常"},
				{"Enter", "定位详情"},
				{"l", "查崩溃日志"},
				{"n", "命名空间"},
				{"c", "切换集群"},
				{"r", "刷新"},
				{"?", "帮助"},
			}
		}
		if kind == k8s.KindOverview {
			return []keyPair{
				{"Tab", "导航栏"},
				{"2", "健康诊断"},
				{"3", "Pods"},
				{"n", "命名空间"},
				{"c", "切换集群"},
				{"r", "刷新"},
				{"?", "帮助"},
			}
		}
		h := []keyPair{
			{"Enter", "详情"},
		}
		if kind.SupportsLogs() {
			h = append(h, keyPair{"l", "日志"})
		}
		h = append(h, keyPair{"y", "配置/YAML"})
		if kind == k8s.KindPods && !readOnly {
			h = append(h, keyPair{"x", "进终端"})
		}
		if kind.SupportsPortForward() && !readOnly {
			h = append(h, keyPair{"P", "端口转发"})
		}
		if kind.SupportsScale() && !readOnly {
			h = append(h, keyPair{"s", "扩缩容"})
		}
		if kind.SupportsRestart() && !readOnly {
			h = append(h, keyPair{"R", "重启"})
		}
		if kind == k8s.KindNodes && !readOnly {
			h = append(h, keyPair{"o", "封锁/恢复"})
		}
		if kind == k8s.KindServiceAccounts {
			if !readOnly {
				h = append(h, keyPair{"a", "新建SA"}, keyPair{"B", "绑定授权"}, keyPair{"T", "签发Token"})
			}
			h = append(h, keyPair{"I", "Can-I校验"})
		} else if kind == k8s.KindRoles || kind == k8s.KindClusterRoles || kind == k8s.KindRoleBindings || kind == k8s.KindClusterRoleBindings {
			h = append(h, keyPair{"I", "Can-I校验"})
		}
		if !readOnly && kind != k8s.KindEvents && kind != k8s.KindEndpoints {
			h = append(h, keyPair{"Ctrl+D", "删除"})
		}
		h = append(h,
			keyPair{"/", "过滤"},
			keyPair{"!", "仅异常"},
			keyPair{"n", "命名空间"},
			keyPair{"?", "帮助"},
		)
		return h
	}
}

const fullHelpText = `全局导航与快捷键
  Tab / ← →       在左侧导航栏与主工作区之间切换焦点
  [               折叠 / 展开左侧导航栏
  ↑/↓ 或 j/k      移动选中行 / 滚动内容
  PgUp / PgDn     快速翻页；g 回到顶部，G 跳到底部
  1 ~ 9           快速切换常用视图：
                  1 概览 | 2 诊断 | 3 Pods | 4 Deploy | 5 Service | 6 ConfigMap | 7 Nodes | 8 Events | 9 SA用户
  n               切换 Namespace（支持 All Namespaces）
  c               切换 Kubernetes Context
  F               查看 / 管理后台端口转发会话
  r               立即刷新当前数据
  q / Ctrl+C      退出 k666s

列表过滤与排查
  /               实时关键词过滤（按 Enter 确认，Esc 清空）
  !               一键仅显示异常状态资源
  Enter / d       进入资源详情页（Tab 切换 Summary / Config / YAML / Events / Relations）
  l               直达实时日志视图（支持 Pod、Deployment、StatefulSet、DaemonSet）
  y               直达语法高亮 YAML / 配置视图

日志视图专属
  f               开启/暂停实时流式追踪 (Follow)
  p               查看上次容器崩溃前日志 (--previous)
  C               切换容器 / 全部容器聚合
  j               开启/关闭 JSON 结构化日志美化
  w               开启/关闭自动换行
  t               切换尾行数 (100 / 300 / 1000 / All)
  / & F           关键词搜索高亮 / 仅展示匹配行
  S               导出当前日志到本地文件

配置与 Secret 视图
  m               切换精简 YAML（隐藏 managedFields/status）与完整 YAML
  b               Secret 一键切换 Base64 明文 / 掩码脱敏
  E               调用系统编辑器 ($EDITOR / vi) 编辑并提交回集群

安全运维操作（均带二次确认，--readonly 下禁用）
  x               原生 SPDY 进入 Pod 容器终端 (自动 bash/sh，exit 返回)
  P               创建本地端口转发 (支持 Pod 与 Service)
  s               调整 Deployment / StatefulSet 副本数
  R               滚动重启 Deployment / StatefulSet / DaemonSet
  o               Node 封锁调度 (Cordon) / 恢复调度 (Uncordon)
  Ctrl+D          安全删除资源

SA 用户与 RBAC 权限管理
  9               快速跳转到 ServiceAccounts 视图（侧边栏含 Roles/ClusterRoles/Bindings）
  a               在 ServiceAccounts 视图一键创建新 SA (namespace/name)
  B               为选中 SA 快速绑定 Role / ClusterRole（支持命名空间级或全集群级）
  T               为选中 SA 签发短期 Token (24h)，并支持按 w 导出独立 kubeconfig 文件
  I               打开交互式 Can-I 权限校验（基于 SubjectAccessReview 排查 403 问题）`
