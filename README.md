# k666s

使用 **Go + Bubble Tea + client-go** 编写的单二进制 Kubernetes 运维管理与故障排查 TUI 工具（零外部 `kubectl` 依赖）。

## 核心特性

- **极简三段式 TUI 布局**：顶部双行集群健康速览、可折叠分组导航栏、自适应主工作区与动态上下文快捷键栏。
- **全量核心资源管理**：
  - 概览与排查：`Overview 集群概览`、`Health 智能异常诊断`
  - 工作负载：`Pods`、`Deployments`、`StatefulSets`、`DaemonSets`、`Jobs`、`CronJobs`
  - 网络：`Services`（自动标注空 Endpoints）、`Ingresses`、`Endpoints`、`NetworkPolicies`
  - 配置与存储：`ConfigMaps`、`Secrets`、`PVCs`、`PVs`、`StorageClasses`
  - 权限与认证（RBAC）：`ServiceAccounts`、`Roles`、`ClusterRoles`、`RoleBindings`、`ClusterRoleBindings`
  - 集群与事件：`Nodes`、`Namespaces`、`Events`
- **SA 用户与 Kubernetes RBAC 权限管理**：
  - **有效权限聚合与规则可视化**：Role / ClusterRole 权限规则表（高危动词 `*`/`delete`/`escalate`/`impersonate` 醒目标注），并在 ServiceAccount 详情页自动聚合其在全集群与各命名空间的全部有效权限
  - **一键新建 SA (`a`) & 角色授权绑定 (`B`)**：支持命名空间级 `RoleBinding` 或全集群级 `ClusterRoleBinding`
  - **短期 Token 签发与独立 kubeconfig 导出 (`T`)**：基于原生 `TokenRequest` API 签发 24h Token，按 `w` 一键导出最小权限 `kubeconfig-sa-*.yaml`
  - **交互式 Can-I 权限校验 (`I`)**：基于 `SubjectAccessReview` 即时验证任意 SA 或当前用户的 `verb resource [ns]` 权限，秒级排查 403 Forbidden
  - **RBAC 安全与错误配置巡检**：自动检测悬空 RoleRef、绑定不存在的 SA、非系统 SA 拥有 `cluster-admin`、`default` SA 权限过宽等问题
- **内置故障排查引擎（支持 TUI + `k666s doctor` CLI）**：
  - 自动识别 `OOMKilled`、`CrashLoopBackOff`、`ImagePullBackOff`、`Pending (FailedScheduling)`、Init 容器异常、高频重启、`Node NotReady/Pressure`、工作负载副本不足、Service 无可用后端 Endpoints，直接给出**根因分析与排查建议**，支持一键跳转详情与崩溃前日志。
- **清晰的专业日志视图**：
  - 时间戳 / 容器彩色标签 / 日志级别（ERROR/WARN/INFO/DEBUG）自动着色
  - 支持 JSON 日志一键美化展开（`j`）、实时流式追踪（`f`）、崩溃前日志（`p` / `--previous`）、多容器切换与聚合（`C`）、关键词搜索高亮与仅看匹配行（`/` & `F`）、导出到本地文件（`S`）
  - 支持直接聚合查看 Deployment / StatefulSet / DaemonSet 下所有 Pod 日志
- **清晰的配置与 YAML 视图**：
  - YAML 语法高亮 + 行号 + 一键切换精简模式（`m`，自动隐藏 `managedFields`、`status` 等冗余字段）
  - ConfigMap / Secret 专属左右分栏键值视图，Secret 默认脱敏并支持一键 Base64 明文/掩码切换（`b`）
  - 支持调用 `$EDITOR`（默认 `vi`）在线编辑并提交更新回集群（`E`）
- **安全且完整的运维能力**：
  - 原生 SPDY 容器终端 Exec（`x`，自动探测 `bash`/`sh`，退出自动回到 TUI）
  - 原生后台 Port-Forward 端口转发（`P` 创建、`F` 统一管理与停止）
  - 扩缩容（`s`）、滚动重启（`R`）、Node Cordon/Uncordon（`o`）、删除资源（`Ctrl+D`）—— 全部强制二次确认，并支持 `--readonly` 只读模式。

## 快速开始

### 构建与安装

```bash
# 编译到 ./bin/k666s
make build

# 或安装到 $GOPATH/bin
make install
```

### 运行方式

```bash
# 启动 TUI（默认读取当前 kubeconfig context，展示全命名空间）
./bin/k666s

# 指定集群 context 与命名空间
./bin/k666s --context k8s-local-vm -n kube-system

# 以只读排查模式启动（禁止所有集群写操作）
./bin/k666s --context k8s-local-vm --readonly

# 非交互式一键集群健康巡检
./bin/k666s doctor --context k8s-local-vm
```

## 常用快捷键速查

| 场景 | 快捷键 | 说明 |
| --- | --- | --- |
| **全局导航** | `Tab` / `[` | 切换导航栏焦点 / 折叠侧边栏 |
| | `1` ~ `9` | 速切：`1 概览` `2 诊断` `3 Pods` `4 Deploy` `5 Svc` `6 CM` `7 Nodes` `8 Events` `9 SA用户` |
| | `n` / `c` / `r` | 切换 Namespace / 切换 Context / 立即刷新 |
| | `F` / `?` / `q` | 管理后台端口转发 / 完整帮助 / 返回或退出 |
| **列表排查** | `/` / `!` / `Esc` | 实时过滤 / 仅看异常资源 / 清空过滤 |
| | `Enter` / `l` / `y` | 详情页 / 直达日志 / 直达 YAML 配置 |
| **详情页** | `Tab` / `Enter` | 切换 Summary / Config / YAML / Events / Relations；关联页穿透跳转 |
| **日志视图** | `f` / `p` / `C` / `j` | Follow 实时流 / Previous 崩溃前日志 / 切换容器 / JSON 美化 |
| | `/` / `F` / `w` / `t` / `S` | 搜索 / 仅匹配行 / 自动换行 / 尾行数 / 导出日志 |
| **配置视图** | `m` / `b` / `E` | 精简/完整 YAML / Secret Base64 明文切换 / 编辑配置 |
| **运维操作** | `x` / `P` / `s` / `R` / `o` / `Ctrl+D` | 进容器终端 / 端口转发 / 扩缩容 / 滚动重启 / 节点封锁 / 删除 |
| **SA 与 RBAC** | `a` / `B` / `T` / `I` | 新建 SA / 角色授权绑定 / 签发 Token 并导出 kubeconfig / Can-I 权限校验 |
