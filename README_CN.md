<p align="center">
  <img src="assets/banner.svg" alt="k666s — 一体化 Kubernetes 终端指挥台" width="100%" />
</p>

<h3 align="center">运维 · 诊断 · RBAC 审计 · 应急响应 —— 一个终端，一个二进制。</h3>

<p align="center">
  <a href="https://github.com/Sunmedalia/k666s/releases/tag/v0.1.0"><img src="https://img.shields.io/badge/release-v0.1.0-38BDF8?style=for-the-badge&logo=github&logoColor=white" alt="Release v0.1.0" /></a>
  <img src="https://img.shields.io/badge/Go-1.24+-00ADD8?style=for-the-badge&logo=go&logoColor=white" alt="Go 1.24+" />
  <img src="https://img.shields.io/badge/client--go-v0.31.4-326CE5?style=for-the-badge&logo=kubernetes&logoColor=white" alt="client-go v0.31.4" />
  <br/>
  <img src="https://img.shields.io/badge/kubectl-%E6%97%A0%E9%9C%80%E5%AE%89%E8%A3%85-34D399?style=for-the-badge" alt="无需 kubectl" />
  <img src="https://img.shields.io/badge/CGO-disabled-F59E0B?style=for-the-badge" alt="CGO disabled" />
  <img src="https://img.shields.io/badge/macOS%20·%20Linux%20·%20Windows-818CF8?style=for-the-badge" alt="macOS · Linux · Windows" />
</p>

<p align="center">
  <a href="README.md">English</a> · <strong>简体中文</strong>
</p>

<p align="center">
  <a href="#quick-start">快速开始</a> ·
  <a href="#features">功能一览</a> ·
  <a href="#install">安装</a> ·
  <a href="#cookbook">命令速查</a> ·
  <a href="#cicd">CI/CD</a> ·
  <a href="#shortcuts">快捷键</a> ·
  <a href="#config">配置</a> ·
  <a href="#safety">安全模型</a>
</p>

---

**k666s** 是一个键盘驱动的 Kubernetes 终端指挥台，把日常要来回切换的五类工具 —— 实时集群 TUI、多 Pod 日志聚合、集群健康巡检、RBAC 攻击路径分析、应急响应工具箱 —— 合并进**一个静态 Go 二进制**。无需 `kubectl`，无需图数据库，集群内也不用装任何东西：有 kubeconfig 就能用。

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│  k666s            →  实时 TUI · CRD · exec · 扩缩容 · Stern 级日志           │
│  k666s doctor     →  51 条健康规则 · 五大维度 · A–F 评分 · CI 门禁           │
│  k666s rbac       →  16 类提权规则 · 攻击路径 · 关键阻断点                   │
│  k666s ir         →  29 条 YAML+CEL 规则 · 实时狩猎 · 取证 · 隔离            │
└──────────────────────────────────────────────────────────────────────────────┘
```

<a id="quick-start"></a>

## ⚡ 快速开始

```bash
# 1. 安装（以 Linux amd64 为例，其他平台见「安装」）
curl -fsSL https://github.com/Sunmedalia/k666s/releases/download/v0.1.0/k666s_v0.1.0_linux_amd64.tar.gz | tar -xz
sudo mv k666s /usr/local/bin/

# 2. 以只读模式打开 TUI（使用当前 kubeconfig 上下文，不会改动集群）
k666s --readonly

# 3. 或直接用命令行
k666s doctor                 # 集群健康评分卡
k666s rbac scan              # 提权路径扫描
k666s ir scan                # MITRE / NSA-CISA / CIS 合规扫描
```

> [!TIP]
> 在 TUI 任意位置按 <kbd>?</kbd> 查看快捷键，按 <kbd>:</kbd> 打开模糊命令面板。

---

<a id="features"></a>

## ✨ 功能一览

<table>
<tr>
<td width="50%" valign="top">

### 🖥️ 实时 TUI
`k666s`

- 基于 `SharedInformer` 缓存与防抖 Watch 实时刷新；遇到 HTTP `403` 自动降级为命名空间级 Watch，也可用 `--no-watch` 切换为轮询
- **动态发现 CRD**，展示 `additionalPrinterColumns`，可通过 `:` 面板直达
- **Stern 级日志**：跨 Pod / Deployment / StatefulSet / DaemonSet / Job 聚合，2 万行环形缓冲、正则过滤、JSON 字段投影、`--since` 时间窗
- 快速预览、详情、YAML、`exec` 终端、扩缩容、滚动重启、节点封锁、ServiceAccount 与 kubeconfig 签发
- 4 套内置主题，支持自定义皮肤、视图与插件

</td>
<td width="50%" valign="top">

### 🩺 集群诊断
`k666s doctor`

- 五大维度共 **51 条规则**：可用性 (15)、可靠性 (11)、资源效率 (9)、网络 (7)、安全 (9)
- **因果根因链**，如 `Node NotReady → Pod Pending → Service 无 Endpoints`
- **A–F 评分卡**，支持 `triage` / `audit` / `strict` 三种配置与 YAML 豁免
- 报告格式：`table`、`json`、`md`、`sarif`、`junit`、`html`
- 可选 **AI 根因解释**（OpenAI 兼容接口或本地 Ollama），发送前确定性脱敏，`--explain-dry-run` 可离线预览

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 🕸️ RBAC 攻击路径
`k666s rbac`

- 纯 Go 内存图，覆盖 **16 类提权规则**（`RBAC-001`…`RBAC-016`）：通配符、`impersonate`、`bind`/`escalate`、聚合 ClusterRole、`pods/exec`、读取 Secret、CSR 审批、节点与准入控制等
- **贪心最小割阻断点**：删掉最少的边，切断最多通往 cluster-admin 的路径
- `who-can` 反查、权限 `matrix`、最小权限 `gen --tighten`
- `snapshot` + **GitOps What-If `diff`**，在 RBAC PR 合并前拦截风险
- 导出 `table`、`json`、`md`、`dot`、`mermaid`、`sarif`

</td>
<td width="50%" valign="top">

### 🚨 应急响应
`k666s ir`

- **29 条 YAML + CEL 规则**，映射 MITRE ATT&CK for Containers、NSA-CISA 加固指南、CIS Benchmark 1.8，含 `NonSuppressible` 红线
- **实时狩猎** Pod 与节点：`memfd` 无文件执行、伪装内核线程、RCE 进程树、异常 `CapEff`、IMDS 访问、持久化、自定义 IOC
- **证据链包**（`SHA256SUMS`、`manifest.json`、`.tar.gz`），可离线 `ir verify`
- **审计日志时间线**（Raw / EKS / GKE / ACK，支持 `.gz`）→ Timesketch、ECS、CSV
- **可回滚隔离**：CNI 感知 `quarantine`、CronJob `suspend`
- 可选 CO-RE **eBPF** 节点探针（Linux ≥ 5.8 且支持 BTF）

</td>
</tr>
</table>

### 为什么是一个二进制？

| 平时要用… | …来做这件事 | k666s |
| :--- | :--- | :--- |
| `k9s` + `kubectl` | 浏览、操作资源与 CRD | `k666s` |
| `stern` + `jq` | 多 Pod 日志聚合与过滤 | `k666s` → <kbd>l</kbd> |
| `popeye` / 脚本 | 集群健康巡检、CI 门禁 | `k666s doctor` |
| `krane` / `rbac-tool` + Neo4j | 提权路径分析 | `k666s rbac` |
| `kubescape` + 排查脚本 | 合规、狩猎、取证 | `k666s ir` |

全部基于 `client-go`、Bubble Tea、Lip Gloss 与 `cel-go` 构建，`CGO_ENABLED=0` 编译，拷到堡垒机上即可运行。

---

## 🏗️ 系统架构

```mermaid
flowchart LR
    K8S["☸️ Kubernetes API<br/>多上下文 kubeconfig"] --> DATA
    OFF["📄 离线输入<br/>审计日志 · GitOps 清单"] --> IR
    OFF --> RBAC

    subgraph BIN["k666s — 单个静态二进制"]
        DATA["数据层<br/>SharedInformer · Watch 合并<br/>403 降级 · CRD · 日志流"]
        TUI["TUI<br/>总览 · 资源 · 健康<br/>RBAC 审计 · IR 狩猎 · 日志"]
        DIAG["诊断引擎<br/>51 条规则 · 因果图 · A–F 评分"]
        RBAC["RBAC 图引擎<br/>16 类规则 · 最小割 · who-can · diff"]
        IR["应急取证引擎<br/>29 条 CEL 规则 · 狩猎 · eBPF · 证据链"]
        DATA --> TUI & DIAG & RBAC & IR
        DIAG & RBAC & IR --> TUI
    end

    DIAG --> R1["SARIF · JUnit · HTML · JSON · MD"]
    RBAC --> R2["Mermaid · DOT · 补丁 YAML"]
    IR --> R3["证据 .tar.gz · Timesketch · ECS"]
```

---

<a id="install"></a>

## 📦 安装

<details open>
<summary><strong>macOS / Linux —— 预编译二进制（推荐）</strong></summary>

在 [v0.1.0 Release](https://github.com/Sunmedalia/k666s/releases/tag/v0.1.0) 选择平台：`darwin_arm64`、`darwin_amd64`、`linux_amd64`、`linux_arm64`。

```bash
VERSION=v0.1.0
PLATFORM=darwin_arm64        # 或 darwin_amd64 / linux_amd64 / linux_arm64
BASE=https://github.com/Sunmedalia/k666s/releases/download/$VERSION

curl -fsSLO "$BASE/k666s_${VERSION}_${PLATFORM}.tar.gz"
curl -fsSLO "$BASE/SHA256SUMS.txt"

# 校验（Linux 上可用 `sha256sum -c --ignore-missing`）
shasum -a 256 -c --ignore-missing SHA256SUMS.txt

tar -xzf "k666s_${VERSION}_${PLATFORM}.tar.gz"
sudo mv k666s /usr/local/bin/
k666s version
```

</details>

<details>
<summary><strong>Windows —— 预编译二进制</strong></summary>

```powershell
$Version = "v0.1.0"
Invoke-WebRequest "https://github.com/Sunmedalia/k666s/releases/download/$Version/k666s_${Version}_windows_amd64.zip" -OutFile k666s.zip
Expand-Archive k666s.zip -DestinationPath "$env:LOCALAPPDATA\k666s"
# 把 "$env:LOCALAPPDATA\k666s" 加入 PATH 后：
k666s version
```

</details>

<details>
<summary><strong>从源码编译（Go 1.24+）</strong></summary>

```bash
git clone https://github.com/Sunmedalia/k666s.git && cd k666s
make build      # → ./bin/k666s
make install    # → $GOPATH/bin/k666s
```

</details>

<details>
<summary><strong>可选：CO-RE eBPF 节点探针</strong></summary>

`k666s ir hunt --deep-node --node-mode=ebpf` 使用的探针是独立 Go 模块，以保证主程序不依赖 CGO。它需要 clang/LLVM 与 libbpf，建议构建为容器镜像：

```bash
cd cmd/k666s-ebpf-probe
docker build -t <registry>/k666s-ebpf-probe:<tag> .
docker push  <registry>/k666s-ebpf-probe:<tag>
```

然后通过 `--ebpf-image`（或 `ir.yaml` 中的 `ebpfImage`）指定镜像。离线构建与探针细节见 [`cmd/k666s-ebpf-probe/README.md`](cmd/k666s-ebpf-probe/README.md)。

</details>

### 启动 TUI

```bash
k666s                                              # 读取 $KUBECONFIG 或 ~/.kube/config，全部命名空间
k666s --readonly                                   # 拒绝一切写操作与写插件
k666s --context prod-us-east -n payments --skin dracula
k666s --no-watch --refresh 10s                     # 受限集群下使用轮询
```

| 全局参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `--kubeconfig` | `$KUBECONFIG` 或 `~/.kube/config` | kubeconfig 路径 |
| `--context` | 当前上下文 | 指定上下文 |
| `-n, --namespace` | `all` | 初始命名空间 |
| `--readonly` | `false` | 拒绝所有变更（TUI、插件、CLI） |
| `--skin` | `catppuccin-mocha` | `catppuccin-mocha`、`dracula`、`nord`、`light-high-contrast` 或自定义皮肤 |
| `--no-watch` / `--refresh` | `false` / `4s` | 关闭 Informer，按间隔轮询 |
| `--config` | `$XDG_CONFIG_HOME/k666s` | 配置目录或 `config.yaml` |

---

<a id="cookbook"></a>

## 📖 命令速查

<details open>
<summary><strong>🩺 <code>k666s doctor</code> —— 集群健康</strong></summary>

```bash
k666s doctor                                         # 五维全量巡检 + A–F 评分卡
k666s doctor --profile triage --all-contexts         # 跨所有上下文快速分诊
k666s doctor --pillars Security,Network --min-severity warning
k666s doctor --list-rules                            # 列出全部 51 条规则（K6D-*）

# 报告
k666s doctor --format html  -o cluster-health.html
k666s doctor --format sarif -o doctor.sarif --profile strict

# 豁免：先生成带注释的模板再编辑
k666s doctor --init-config > .k666s-diag.yaml

# AI 解释：先离线预览脱敏后的 Prompt，再发送给本地 Ollama
k666s doctor --explain --explain-dry-run --explain-provider ollama --explain-model qwen2.5:14b
k666s doctor --explain --explain-provider ollama \
  --explain-endpoint http://127.0.0.1:11434/v1 --explain-model qwen2.5:14b
```

使用 OpenAI 兼容接口时，API Key 从环境变量 `K666S_LLM_API_KEY` 读取（可用 `--explain-api-key-env` 修改）。

</details>

<details>
<summary><strong>🕸️ <code>k666s rbac</code> —— 攻击路径与治理</strong></summary>

```bash
k666s rbac scan                                      # 提权发现 + 攻击路径
k666s rbac paths --to cluster-admin --format mermaid -o attack-paths.mmd
k666s rbac who-can create pods/exec -n production    # 内存反查
k666s rbac matrix --only-risky                       # 主体 × 权限矩阵
k666s rbac choke-points --top 5 --emit-patch         # 最少改动的阻断点及补丁

# 最小权限
k666s rbac gen --tighten ClusterRole/ci-deployer -o ci-deployer.yaml

# GitOps What-If：这个 PR 会不会引入新的攻击路径？
k666s rbac snapshot -o baseline.json
k666s rbac diff baseline.json --apply-manifests ./k8s/rbac-pr/ --fail-on-new-path
```

</details>

<details>
<summary><strong>🚨 <code>k666s ir</code> —— 应急响应与取证</strong></summary>

```bash
# 检测
k666s ir scan --framework mitre,cis --format sarif -o ir-scan.sarif
k666s ir rules list                                  # 内置与自定义规则、红线
k666s ir rules validate --policy-dir ./policies      # 校验自定义 CEL 规则

# 狩猎
k666s ir hunt -n production
k666s ir hunt --suspicious-only --ioc-ip 203.0.113.0/24 --ioc-domain evil.example
k666s ir hunt --deep-node --node-mode=ebpf --duration 30s

# 时间线
k666s ir timeline --audit-log ./kube-audit.json.gz
k666s ir timeline --audit-log ./audit/ --audit-only --format timesketch -o timeline.jsonl

# 固定证据
k666s ir collect production/suspicious-pod-abc12 --case-id INC-1042 --archive -o ./evidence/
k666s ir verify ./evidence/<context>_production_suspicious-pod-abc12_<timestamp>.tar.gz

# 隔离（可回滚；Pod 保持运行，内存与文件系统证据不丢失）
k666s ir quarantine   production/suspicious-pod-abc12 --detach-from-services
k666s ir unquarantine production/suspicious-pod-abc12
k666s ir suspend      production/crypto-miner-cron
k666s ir cleanup                                     # 清理残留探针 Pod
```

</details>

---

<a id="cicd"></a>

## 🔁 CI/CD 集成

各引擎在门禁触发时返回非零退出码，可直接让流水线失败。

| 命令 | 门禁参数 | 退出码 |
| :--- | :--- | :--- |
| `k666s doctor` | `--fail-on critical\|warning\|info\|none`（默认 `critical`） | `2` |
| `k666s doctor` | `--min-score <0-100>` | `3` |
| `k666s rbac scan` | `--fail-on critical\|high\|medium` | 非零 |
| `k666s rbac diff` | `--fail-on-new-path` | 非零 |
| `k666s ir scan` | `--fail-on critical\|high\|medium\|low` | 非零 |

<details>
<summary>示例：GitHub Actions 上传 SARIF 到 Code Scanning</summary>

```yaml
- name: Cluster health gate
  run: k666s doctor --profile strict --format sarif -o doctor.sarif --fail-on critical --min-score 80

- name: Upload SARIF
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: doctor.sarif
```

</details>

---

<a id="shortcuts"></a>

## ⌨️ 快捷键

在 TUI 中按 <kbd>?</kbd> 查看随上下文变化的完整列表。

<details open>
<summary><strong>导航</strong></summary>

| 按键 | 功能 |
| :--- | :--- |
| <kbd>1</kbd> 总览 · <kbd>2</kbd> 健康 · <kbd>3</kbd> Pods · <kbd>4</kbd> Deploy · <kbd>5</kbd> Svc · <kbd>6</kbd> CM · <kbd>7</kbd> Nodes · <kbd>8</kbd> Events · <kbd>9</kbd> SA · <kbd>0</kbd> IR 狩猎 | 跳转视图 |
| <kbd>:</kbd> | 命令面板（`:pods`、`:crds`、`:rbac`、`:ns`、`:ctx`、`:logs`、`:skin`） |
| <kbd>j</kbd>/<kbd>k</kbd> · <kbd>g</kbd>/<kbd>G</kbd> · <kbd>PgUp</kbd>/<kbd>PgDn</kbd> | 移动 · 顶部/底部 · 翻页 |
| <kbd>h</kbd>/<kbd>l</kbd> | 切换标签页 / 面板 |
| <kbd>Tab</kbd> / <kbd>Shift</kbd>+<kbd>Tab</kbd> · <kbd>[</kbd> | 切换焦点（主视图 / 快速预览左 / 快速预览右 / 侧边栏） · 折叠侧边栏 |
| <kbd>n</kbd> · <kbd>c</kbd> · <kbd>r</kbd> | 命名空间 · 上下文 · 刷新 |
| <kbd>?</kbd> · <kbd>q</kbd> · <kbd>Ctrl</kbd>+<kbd>C</kbd> | 帮助 · 返回 · 退出 |

</details>

<details>
<summary><strong>资源列表</strong></summary>

| 按键 | 功能 |
| :--- | :--- |
| <kbd>/</kbd> · <kbd>!</kbd> | 过滤 · 仅显示异常 |
| <kbd>S</kbd> · <kbd>O</kbd> | 排序模式 · 反转顺序 |
| <kbd>Space</kbd> · <kbd>Enter</kbd>/<kbd>d</kbd> · <kbd>y</kbd> | 快速预览（<kbd>Tab</kbd> 或 <kbd>h</kbd>/<kbd>l</kbd> 切换面板） · 详情 · YAML |
| <kbd>l</kbd>/<kbd>L</kbd> | 查看所选资源日志 |
| <kbd>x</kbd> · <kbd>s</kbd> · <kbd>R</kbd> · <kbd>o</kbd> | exec 终端 · 扩缩容 · 滚动重启 · 封锁/解封节点 |
| <kbd>Ctrl</kbd>+<kbd>D</kbd> | 删除（需确认） |
| <kbd>a</kbd> · <kbd>B</kbd> · <kbd>T</kbd> · <kbd>I</kbd> | ServiceAccount：创建 · 绑定角色 · 签发 Token/kubeconfig · can-i 检查 |
| <kbd>A</kbd> · <kbd>W</kbd> | 在 RBAC 列表中：RBAC 审计 · who-can |

</details>

<details>
<summary><strong>日志查看器</strong></summary>

| 按键 | 功能 |
| :--- | :--- |
| <kbd>F</kbd> | 过滤 —— 空格分隔、不区分大小写的正则；`!` 前缀表示排除（`error !healthz`） |
| <kbd>/</kbd> · <kbd>n</kbd>/<kbd>N</kbd> | 高亮搜索 · 下一个/上一个匹配 |
| <kbd>J</kbd> · <kbd>K</kbd> | JSON 模式（原始 → 紧凑 → 美化） · 选择要显示的 JSON 字段 |
| <kbd>T</kbd> · <kbd>t</kbd> | 切换 `--since` 时间窗 · 切换 tail 行数 |
| <kbd>f</kbd> · <kbd>p</kbd> · <kbd>C</kbd> | 跟随 · 上一个容器实例日志 · 切换容器 |
| <kbd>w</kbd> · <kbd>S</kbd> | 自动换行 · 保存到文件 |
| <kbd>h</kbd>/<kbd>l</kbd>、<kbd>[</kbd>/<kbd>]</kbd> | 上一页 / 下一页 |

</details>

<details>
<summary><strong>健康、RBAC 审计与 IR 狩猎工作区</strong></summary>

| 工作区 | 按键 |
| :--- | :--- |
| **健康** <kbd>2</kbd> | <kbd>P</kbd> 切换配置 · <kbd>f</kbd>/<kbd>p</kbd> 严重度与维度过滤 · <kbd>J</kbd> 沿因果链跳转 · <kbd>i</kbd> 静音 · <kbd>E</kbd> 导出 · <kbd>X</kbd> AI 解释 |
| **RBAC 审计** <kbd>A</kbd> / `:rbac` | <kbd>W</kbd> who-can · <kbd>R</kbd> 修复预览 · <kbd>G</kbd> 策略生成 |
| **IR 狩猎** <kbd>0</kbd> | <kbd>F</kbd> 过滤（全部 / 严重+高危 / MITRE / NSA / CIS） · <kbd>H</kbd> 实时狩猎 · <kbd>M</kbd> 多集群 · <kbd>W</kbd> 时间窗 · <kbd>Q</kbd> 隔离 · <kbd>B</kbd> 证据包 · <kbd>E</kbd> 导出 |

</details>

---

<a id="config"></a>

## ⚙️ 配置

k666s 开箱即用，无需配置。可选配置文件位于 `$XDG_CONFIG_HOME/k666s`（默认 `~/.config/k666s`）：

```text
~/.config/k666s/
├── config.yaml        # 皮肤、Watch/刷新、日志缓冲上限
├── views.yaml         # 各资源的列与默认排序
├── plugins.yaml       # 绑定快捷键的外部命令（--readonly 下禁用写插件）
├── skins/<name>.yaml  # 自定义配色
├── diag.yaml          # doctor 豁免（或项目内 ./.k666s-diag.yaml）
└── ir.yaml            # 自定义 IR 规则、豁免、镜像仓库 / 探针镜像
```

```yaml
# ~/.config/k666s/config.yaml
skin: catppuccin-mocha
noWatch: false
refreshInterval: 4s
logs:
  maxLines: 20000
  maxStreams: 32
  defaultJsonFields: ["level", "msg", "err"]
```

---

<a id="safety"></a>

## 🛡️ 安全模型

k666s 的设计目标就是可以放心对着生产集群使用。

- **`--readonly` 在客户端层强制生效**，不只是隐藏按钮：TUI 操作、写插件和会写集群的 CLI 命令都会被拒绝。
- **报告与证据包从不落盘 Secret 明文。** RBAC 与诊断仅采集元数据（诊断对 `kubernetes.io/tls` 读取证书过期时间）；`ir collect` 仅在内存中对引用的 Secret 键值计算哈希而不写入原始值（TUI 仅在主动查看 Secret 详情时读取）。
- **所有写集群的行为都需显式开启**：`--deep-node`、`--ephemeral-fallback`、`--include-fs-diff`、`quarantine`、`suspend`。探针 Pod 带有 `k666s.io/ir-probe=true` 标签并自动删除（也可用 `ir cleanup` 清理）。
- **隔离可回滚。** `quarantine` 保持 Pod 运行，保留内存与文件系统证据；`unquarantine` 恢复标签并删除隔离策略。
- **关键控制项无法被静音。** `K6S-RBAC-001`/`K6S-RBAC-002` 等红线规则为 `NonSuppressible`。
- **AI 需主动开启且先脱敏。** 集群名、IP、URL、Token 在发出前确定性替换；`--explain-dry-run` 可查看实际发送内容。

---

## 🧑‍💻 开发

```bash
make vet      # go vet ./...
make test     # go test -v -race ./...
make build    # ./bin/k666s
make run      # 编译并启动
```

<details>
<summary>目录结构</summary>

```text
cmd/k666s/              CLI 入口（TUI、doctor、rbac、ir）
cmd/k666s-ebpf-probe/   CO-RE eBPF 节点探针（独立 Go 模块）
internal/k8s/           client-go 封装、Informer、操作、exec、日志
internal/tui/           Bubble Tea 应用：页面、弹窗、路由、按键、样式
internal/diag/          诊断引擎、规则、关联器、报告格式、AI 解释
internal/rbac/          RBAC 图、攻击路径、阻断点、策略生成、diff
internal/ir/            IR 引擎、CEL 策略引擎、狩猎、证据、时间线
internal/config/        配置、皮肤、视图、插件
```

</details>

---

<p align="center">
  <img src="assets/logo.svg" alt="k666s" width="56" />
</p>

<p align="center">
  基于 Go、<a href="https://github.com/charmbracelet/bubbletea">Bubble Tea</a>、<a href="https://github.com/charmbracelet/lipgloss">Lip Gloss</a>、<a href="https://github.com/google/cel-go">CEL</a> 与 <a href="https://github.com/kubernetes/client-go">client-go</a> 构建。<br/>
  如果 k666s 在排障或审计时帮你省了时间，点个 ⭐ 让更多人看到它。
</p>
