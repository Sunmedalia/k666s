<p align="center">
  <img src="assets/banner.svg" alt="k666s — 一体化 Kubernetes 终端指挥台" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/Sunmedalia/k666s/releases/tag/v0.1.0"><img src="https://img.shields.io/badge/release-v0.1.0-38BDF8?style=flat-square&logo=github" alt="Release v0.1.0" /></a>
  <img src="https://img.shields.io/badge/Go-1.24%2B-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.24+" />
  <img src="https://img.shields.io/badge/client--go-v0.31.4-326CE5?style=flat-square&logo=kubernetes&logoColor=white" alt="Kubernetes client-go v0.31.4" />
  <img src="https://img.shields.io/badge/kubectl-%E9%9B%B6%E4%BE%9D%E8%B5%96-34D399?style=flat-square" alt="零 kubectl 依赖" />
  <img src="https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows-818CF8?style=flat-square" alt="macOS | Linux | Windows" />
</p>

<p align="center">
  <a href="README.md">English</a> · <strong>简体中文</strong>
</p>

<p align="center">
  <strong>单二进制、零 <code>kubectl</code> 依赖的一体化 Kubernetes 终端指挥台：集实时集群运维、五维健康诊断、纯 Go 多跳 RBAC 攻击路径图与应急响应取证于一身。</strong>
</p>

<p align="center">
  <a href="#为什么选择-k666s">核心优势</a> •
  <a href="#四大核心引擎">四大核心引擎</a> •
  <a href="#系统架构">系统架构</a> •
  <a href="#安装与快速上手">安装上手</a> •
  <a href="#cli-工具套件">CLI 套件</a> •
  <a href="#tui-快捷键速查">快捷键</a> •
  <a href="#配置与主题">配置与主题</a>
</p>

---

## 为什么选择 k666s？

在生产环境中运维和保护 Kubernetes 集群，往往需要在五个割裂的工具之间来回切换：终端面板、多 Pod 日志聚合工具、集群巡检器、依赖图数据库的 RBAC 审计工具，以及零散的应急排查脚本。**k666s** 将这些能力深度融合进 **单个静态 Go 二进制文件**，**无需 `kubectl`**、**无需 Neo4j 等外部图数据库**、**无需提前部署集群 Agent**，放上跳板机即可直接开战。

| 能力领域 | 传统割裂工具栈 | **k666s** |
| :--- | :--- | :--- |
| **实时 TUI 与 CRD 浏览** | `k9s` + 手写 `kubectl` | 内置 `SharedInformer` 实时 Watch TUI + 动态 CRD 自动发现 + `:` 模糊命令面板 |
| **多 Pod 聚合日志** | `stern` + `jq` | 内置 Stern 级虚拟化 20,000 行环形缓冲、正则过滤 `F`/`K`、JSON 字段投影 `J`、`--since` |
| **集群健康诊断与 CI 门禁** | `popeye` + 零散脚本 | **5 大维度 51 条规则**、跨资源因果链根因归因、A–F 评分、6 种报告格式 + 脱敏 AI `--explain` |
| **RBAC 攻击路径分析** | `krane` / `rbac-tool` + Neo4j | 纯 Go 内存图引擎（**16 类提权/横向规则**）、贪心最小割窒息点、最小权限生成 & GitOps What-If Diff |
| **应急响应、合规与取证** | `kubescape` + 人工排查脚本 | **29 条 YAML+CEL 规则**（MITRE / NSA-CISA / CIS 1.8）、`SHA256SUMS` 证据链、离线审计日志、CNI 隔离 & CO-RE eBPF |
| **运行环境依赖** | `kubectl` + Python/Node/DB | **单个静态 Go 二进制（`CGO_ENABLED=0`）**，跨平台零依赖开箱即用 |

### 核心优势亮点

- **单文件零依赖，落地即用**：基于 Kubernetes `client-go` (`v0.31.4`)、Bubble Tea、Lip Gloss 与 Google `cel-go` 原生打造，不调用外部 `kubectl`，不依赖图数据库，macOS / Linux / Windows 下载即运行。
- **安全优先与 Fail-Closed 设计**：全局 `--readonly` 严格拦截一切写操作与写插件；RBAC/诊断/取证全程绝不读取或落盘业务 `Secret.Data` 与敏感环境变量（仅元数据或 TLS 证书有效期）；核心安全红线规则支持 `NonSuppressible` 不可豁免锁定；Opt-in AI 诊断采用确定性脱敏并支持 `--explain-dry-run` 零网络预览审查。
- **受限 RBAC 生产友好**：事件驱动 `SharedInformer` + Watch 合并防抖，遇到集群级 `403` 自动降级为 Namespace 级 Watch/List，既丝滑流畅又不会压垮 API Server。
- **交互式 TUI + 无头 CI/CD 双栖**：诊断（`k666s doctor`）、RBAC（`k666s rbac`）、应急响应（`k666s ir`）三大引擎同时驱动全键盘终端界面与非交互式 CLI 流水线，原生支持 SARIF 2.1.0、JUnit XML、HTML、JSON、Mermaid 与退出码门禁。

---

## 四大核心引擎

### 1. 模块化实时 TUI、动态 CRD 发现与 Stern 级日志

- **实时数据层**：基于 `SharedInformer` 与防抖 Watch 合并的实时缓存引擎，支持受限权限自动降级与 `--no-watch` 轮询模式。
- **动态 CRD 发现**：运行时自动发现集群内所有 CustomResourceDefinitions，直接投影 `additionalPrinterColumns`，通过 `:` 命令面板秒级模糊跳转。
- **Stern 级多 Pod 聚合日志**：支持按 Pod、Deployment、ReplicaSet、StatefulSet、DaemonSet、Job 并发聚合流式日志，内置 20,000 行环形缓冲、正则包含/排除（`F`/`K`）、JSON 原始/紧凑/美化与字段投影（`J`）、时间窗口（`T`）以及保留上下文的高亮搜索（`/`/`n`/`N`）。
- **高频运维操作一体化**：底部 Quick Inspect 分屏（`Space`）、结构化详情页（`Enter`/`d`）、语法高亮 YAML（`y`）、Pod 交互式 Shell（`x`）、扩缩容（`s`）、滚动重启（`R`）、节点封锁（`o`）、SA 创建与 kubeconfig 一键签发（`a`/`B`/`T`/`I`），并内置 4 套主题（`catppuccin-mocha`、`dracula`、`nord`、`light-high-contrast`）与自定义 YAML 皮肤/视图/插件。

### 2. 纯 Go 多跳 RBAC 攻击路径图与治理（`k666s rbac`）

- **内存级多跳提权图引擎**：内置 **16 类权限提升与横向移动规则（`RBAC-001`..`RBAC-016`）**，覆盖通配符管理员、`impersonate`、`bind`/`escalate`、绑定/角色篡改、Aggregated ClusterRole 标签注入、工作负载创建、`pods/exec`、Secret 读取、CSR 审批及节点/准入控制面向量，并完整解析隐式组继承与可选的只读元数据遗留 SA Token 检查（`--inspect-secret-meta`）。
- **贪心最小割 Top-K 窒息点（Choke Points）**：精准定位阻断最多高危攻击路径的最小 RBAC 边集合，输出非破坏性修复预览与最小变更补丁。
- **最小权限策略生成与 GitOps Diff**：支持反选模式与 `--tighten` 收敛模式生成无通配符的最小权限 Role/ClusterRole YAML（`gen`），提供毫秒级内存反查（`who-can`）、主体权限矩阵（`matrix`）、脱敏基线快照（`snapshot`）以及面向 PR 变更的 **GitOps What-If Diff**（`diff`）。
- **多格式导出与 4-Tab TUI 工作台**：支持 `table` / `json` / `md` / Graphviz `dot` / `mermaid` / `sarif` 导出，也可在 TUI 中按 `A` 或 `:rbac` 直接交互式探索。

### 3. 可插拔五维集群诊断与脱敏 AI 根因解释（`k666s doctor`）

- **5 大维度 51 条内置诊断规则**：
  - **Availability 可用性（15 条）**：节点 NotReady/资源压力、Pod 调度失败、镜像拉取失败、OOMKilled、CrashLoop、副本降级、Fail-Closed Webhook 失效、HPA 瓶颈、PVC/PV 故障等。
  - **Reliability 可靠性（11 条）**：探针缺失或端口未声明、单副本 SPOF、缺失 PDB 或 PDB 驱逐死锁、高危滚动策略、裸 Pod、版本偏移、缺失 ConfigMap/Secret 引用等。
  - **Efficiency 效率（9 条）**：缺失 Requests/Limits、过高突发比例、节点/Pod 实时资源饱和、超售密度、ResourceQuota 告警、孤儿 PVC 等。
  - **Network 网络（7 条）**：无就绪 Endpoints 的 Service、`targetPort` 不匹配、失效 Ingress 后端、缺失或临期 TLS 证书、孤儿 NetworkPolicy、阻断 DNS（53 端口）的 Egress 策略、Pending LoadBalancer 等。
  - **Security 安全（9 条）**：特权容器/共享宿主机命名空间、Root/提权风险、高危 Capabilities、缺失只读根文件系统/Seccomp、`:latest` 镜像、悬空 RBAC 绑定、过度授权主体等。
- **因果链根因关联与 A–F 评分卡**：自动将级联故障现象（如 `Node NotReady` → `Pod Pending` → `Service 无 Endpoints`）归因至根因节点；内置 `triage` / `audit` / `strict` 三档策略、Spinach 风格 YAML 豁免配置（`.k666s-diag.yaml`）、6 种报告格式（`table`/`json`/`md`/`sarif`/`junit`/`html`）与 CI/CD 退出码门禁（`--fail-on`、`--min-score`）。
- **可选确定性脱敏 AI 根因解释（`--explain`）**：支持 OpenAI 兼容接口或本地 **Ollama**，在发送前对集群名、IP、URL 与 Token 执行确定性脱敏，并可通过 `--explain-dry-run` 在零网络请求下先行审查脱敏后的 Prompt。

### 4. 应急响应、安全合规、司法级取证与 CO-RE eBPF（`k666s ir`）

- **数据驱动 YAML + Google CEL 策略引擎**：内置 **29 条安全规则**，完整映射 **MITRE ATT&CK**、**NSA-CISA** 与 **CIS Kubernetes 1.8** 三大合规框架；支持 `NonSuppressible` 不可豁免安全红线（`K6S-RBAC-001`、`K6S-RBAC-002`）、自定义规则包与 SARIF 2.1.0 导出。
- **多 Pod / 多节点并发运行时狩猎（6 维 IOC）**：跨上下文并发检测无文件 `memfd` 执行、伪装内核线程、RCE 异常进程树、异常 `CapEff`、IMDS/RAW 套接字与持久化后门；针对 distroless/scratch 容器提供 Opt-in **PSA 适配临时调试容器**，并配套 Linux ≥ 5.8 BTF 的**最小权限短窗 CO-RE eBPF 探针**（`cmd/k666s-ebpf-probe`）。
- **防篡改证据链打包与离线审计日志分析**：`ir collect` 一键保全 Pod 清单、控制器链、日志、RBAC、脱敏配置元数据、镜像 Digest 漂移、`/proc` 现场与可选 OverlayFS upperdir 差异并生成 `SHA256SUMS` 与 `.tar.gz` 归档，通过 `ir verify` 离线验真；支持流式解析 GB 级 Kubernetes 离线审计日志（原生 / EKS / GKE / ACK，`.gz`），导出关联时间线或 Timesketch / ECS / CSV。
- **保留现场的可逆隔离遏制**：`ir quarantine` 提供 CNI 感知的一键断网隔离（检测 Additive NetworkPolicy 冲突、支持可逆 `--detach-from-services` 服务摘流及 Calico/Cilium `--cni-native-deny`），在不销毁易失性证据的前提下快速止损；同时支持 `ir suspend` 冻结可疑 CronJob。

---

## 系统架构

```mermaid
flowchart LR
    K8S["Kubernetes APIs<br/>(多 Context kubeconfig)"] --> DATA
    AUDIT["离线审计日志 /<br/>GitOps 清单"] --> IR
    AUDIT --> RBAC

    subgraph BIN["k666s 单体静态 Go 二进制（零 kubectl / 零外部数据库）"]
        DATA["实时数据层<br/>SharedInformer · Watch 合并<br/>403 降级 · 动态 CRD · Stern 日志"]
        TUI["模块化 TEA TUI<br/>总览 · 资源 · 健康诊断<br/>RBAC 审计 · 应急狩猎 · 日志"]
        DIAG["五维诊断引擎<br/>51 条规则 · 因果链归因<br/>A-F 评分 · 脱敏 AI 解释"]
        RBAC["RBAC 图分析引擎<br/>16 类提权规则 · 最小割<br/>Who-Can · 策略生成 · Diff"]
        IR["应急响应与取证引擎<br/>29 条 YAML+CEL · 实时狩猎<br/>CO-RE eBPF · 证据链保全"]

        DATA --> TUI
        DATA --> DIAG
        DATA --> RBAC
        DATA --> IR
        DIAG --> TUI
        RBAC --> TUI
        IR --> TUI
    end

    TUI --> TERM["交互式终端界面<br/>4 套内置主题 · 皮肤 · 插件"]
    DIAG --> REPORTS["CI/CD 与安全报告<br/>SARIF 2.1.0 · HTML · JUnit · JSON · MD"]
    RBAC --> GRAPH["攻击路径与修复导出<br/>Mermaid · Graphviz DOT · Patch YAML"]
    IR --> EVIDENCE["取证与时间线产物<br/>SHA256SUMS .tar.gz · Timesketch · ECS"]
```

---

## 安装与快速上手

### 方式一：下载预编译 Release 二进制（推荐）

前往 [v0.1.0 Release 页面](https://github.com/Sunmedalia/k666s/releases/tag/v0.1.0) 下载对应平台压缩包：

```bash
# macOS (Apple Silicon)
curl -fsSLO https://github.com/Sunmedalia/k666s/releases/download/v0.1.0/k666s_v0.1.0_darwin_arm64.tar.gz
tar -xzf k666s_v0.1.0_darwin_arm64.tar.gz
sudo mv k666s /usr/local/bin/

# Linux (amd64)
curl -fsSLO https://github.com/Sunmedalia/k666s/releases/download/v0.1.0/k666s_v0.1.0_linux_amd64.tar.gz
tar -xzf k666s_v0.1.0_linux_amd64.tar.gz
sudo mv k666s /usr/local/bin/

# 使用 SHA256SUMS.txt 校验安装包完整性
curl -fsSLO https://github.com/Sunmedalia/k666s/releases/download/v0.1.0/SHA256SUMS.txt
shasum -a 256 -c --ignore-missing SHA256SUMS.txt
```

提供 `darwin_arm64`、`darwin_amd64`、`linux_amd64`、`linux_arm64` 与 `windows_amd64`（`.zip`）全平台产物。

### 方式二：从源码编译（Go 1.24+）

```bash
git clone https://github.com/Sunmedalia/k666s.git
cd k666s
make build        # 生成 ./bin/k666s
make install      # 安装至 $GOPATH/bin/k666s
```

> **可选（Linux ≥ 5.8 BTF）**：可通过 `go build ./cmd/k666s-ebpf-probe` 编译配套 CO-RE eBPF 短窗探针。

### 启动交互式 TUI

```bash
# 默认启动（自动读取 $KUBECONFIG 或 ~/.kube/config）
k666s

# 生产只读模式（严格阻止所有写操作与写插件）
k666s --readonly

# 指定 Context、Namespace 与主题皮肤
k666s --context prod-us-east -n payments --skin dracula
```

---

## CLI 工具套件

### 集群健康诊断（`k666s doctor`）

```bash
# 执行五维健康巡检并输出 A-F 评分卡
k666s doctor

# 跨所有集群执行快速故障分诊（triage 模式）
k666s doctor --profile triage --all-contexts

# 导出 SARIF / HTML 报告并启用 CI/CD 质量门禁
k666s doctor --profile strict --format sarif -o doctor.sarif --fail-on critical --min-score 80
k666s doctor --format html -o cluster-health.html

# 先以零网络预览脱敏 Prompt，再调用本地 Ollama 输出 AI 根因解释
k666s doctor --explain --explain-dry-run --explain-provider ollama --explain-model qwen2.5:14b
k666s doctor --explain --explain-provider ollama --explain-endpoint http://127.0.0.1:11434/v1 --explain-model qwen2.5:14b

# 生成带注释的 .k666s-diag.yaml 豁免配置模板
k666s doctor --init-config > .k666s-diag.yaml
```

### RBAC 攻击路径分析（`k666s rbac`）

```bash
# 全面扫描 RBAC 治理风险与多跳提权路径
k666s rbac scan

# 计算加权最短攻击路径并导出 Mermaid 拓扑图
k666s rbac paths --format mermaid -o attack-paths.mmd

# 毫秒级内存反查：哪些主体拥有指定操作权限？
k666s rbac who-can create pods/exec -n production

# 计算贪心最小割 Top-K 窒息点并给出最小变更修复建议
k666s rbac choke-points

# 将过度授权的 Role/ClusterRole 收敛为无通配符最小权限 YAML
k666s rbac gen --tighten ClusterRole/ci-deployer

# 采集脱敏基线快照并对 GitOps PR 清单执行 What-If 攻击面 Diff
k666s rbac snapshot -o baseline.json
k666s rbac diff baseline.json --apply-manifests ./k8s/rbac-pr/ --fail-on-new-path
```

### 应急响应与取证（`k666s ir`）

```bash
# 控制面 MITRE ATT&CK / NSA-CISA / CIS 1.8 合规扫描与 SARIF 导出
k666s ir scan --format sarif -o ir-scan.sarif

# 查看所有内置/自定义 YAML+CEL 安全规则及红线锁定状态
k666s ir rules list

# 多 Pod / 多节点并发运行时应急排查与 IOC 狩猎
k666s ir hunt -n production

# 关联控制面事件与离线 Kubernetes 审计日志（支持 .json / .gz）
k666s ir timeline --audit-log ./kube-audit.json.gz

# 采集防篡改证据链包（SHA256SUMS）并执行离线完整性校验
k666s ir collect production/suspicious-pod-abc12 --archive -o ./evidence/
k666s ir verify ./evidence/suspicious-pod-abc12.tar.gz

# 保留现场的 CNI 感知 Pod 隔离与一键恢复
k666s ir quarantine production/suspicious-pod-abc12 --detach-from-services
k666s ir unquarantine production/suspicious-pod-abc12
```

---

## TUI 快捷键速查

在 `k666s` 界面任意位置按 `?` 即可随时唤出实时快捷键帮助。

| 分类 | 按键 | 功能说明 |
| :--- | :--- | :--- |
| **全局导航** | `1`–`9`, `0` | 秒切工作台：`1` 总览 · `2` 健康 · `0` 应急狩猎 · `3` Pods · `4` Deploy · `5` Svc · `6` CM · `7` Nodes · `8` Events · `9` SA |
| **命令与切换** | `:` / `n` / `c` / `r` | 模糊命令面板（支持 CRD 跳转、`:rbac`、`:skin`） / 切命名空间 / 切集群 / 立即刷新 |
| **列表与详情** | `/` / `!` / `S` / `O` / `Space` | 实时过滤 / 仅看异常 / 列排序 / 反转排序 / 切换底部 Quick Inspect 分屏 |
| **资源操作** | `Enter` / `y` / `l` / `x` / `s` / `R` / `o` | 结构化详情 / YAML 高亮 / 聚合日志 / Shell / 扩缩容 / 滚动重启 / Node Cordon |
| **聚合日志** | `F` / `K` / `T` / `J` / `f` / `p` / `C` | 正则包含与排除 / JSON 字段投影 / `--since` / JSON 格式化 / Follow / 前容器 / 切容器 |
| **健康诊断 (`2`)** | `P` / `f` / `p` / `J` / `i` / `E` / `X` | 切 Profile / 级别与维度筛选 / 因果链跳转 / 静默规则 / 导出报告 / 脱敏 AI 解释 |
| **RBAC (`A`)** | `A` / `W` / `R` / `G` | 打开 RBAC 审计台 / Who-Can 反查 / 修复预览 / 最小权限策略生成 |
| **应急狩猎 (`0`)** | `F` / `H` / `M` / `W` / `Q` / `B` / `E` | 维度与框架筛选 / 运行时狩猎 / 多集群 / 时间窗 / CNI 隔离 / 证据包 / 导出 MD 报告 |

---

## 配置与主题

`k666s` 支持**零配置开箱即用**。如需自定义皮肤、表格列、插件或排除规则，可在 `$XDG_CONFIG_HOME/k666s`（默认 `~/.config/k666s`）放置对应 YAML 文件：

- `config.yaml`：默认皮肤、Watch/刷新间隔、日志缓冲与默认 JSON 投影字段
- `views.yaml`：按资源或 CRD GVR 自定义展示列与默认排序
- `plugins.yaml`：自定义键盘绑定的外部插件命令（`--readonly` 下自动拦截写插件）
- `skins/<name>.yaml`：自定义配色方案（内置 `catppuccin-mocha`、`dracula`、`nord`、`light-high-contrast`）
- `diag.yaml`（或项目内 `.k666s-diag.yaml`）：Spinach 风格诊断排除规则
- `ir.yaml`：自定义 YAML+CEL 应急规则与白名单

---

<p align="center">
  <img src="assets/logo.svg" alt="k666s 品牌徽标" width="56" />
</p>

<p align="center">
  基于 Go、Bubble Tea、Lip Gloss、Google CEL 与 Kubernetes <code>client-go</code> 构建。<br/>
  如果 <strong>k666s</strong> 在故障排查或安全审计中帮到了你，欢迎点亮一颗 ⭐ Star！
</p>
