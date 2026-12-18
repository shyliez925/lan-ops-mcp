# Lan-Ops-MCP：局域网私有模型 AI 运维平台

Lan-Ops-MCP 是一套面向企业内网（尤其是离线/半离线工业与办公局域网）的终端 AI 辅助运维平台。它通过 **MCP (Model Context Protocol)** 将内网私有大模型（vLLM / SGLang / Ollama，含 Qwen2.5-VL / Qwen3-VL 等多模态视觉模型）与分散在各业务部门的 Windows/Linux 终端安全连接起来，采用 **“安装即纳管（Managed）+ Ed25519 能力令牌 + L1/L2/L3 分级 Shell + 截图直传多模态模型（MCP ImageContent）”** 架构，把看现场画面、查日志、查网络、只读 Shell 排查与受控变更审批标准化，同时把写权限严格锁定在 IT 管理员人工审批与一次性签名令牌之内。

---

## 一、目录结构与三层架构

```text
lan-ops-mcp/
├── hub/                        # 中心网关（Python / FastAPI，必须单 worker 部署）
│   ├── main.py                 # HTTP/WebSocket 入口、RBAC/会话认证、CSRF 防护与控制台托管
│   ├── mcp_server.py           # JSON-RPC 2.0 MCP 协议实现（只读诊断、L1 Shell、多模态截图与变更提案）
│   ├── agent_manager.py        # 端侧 WebSocket 连接池、mTLS/Token 鉴权、Ed25519 能力令牌签发与 RPC 调度
│   ├── runbook_engine.py       # 白名单自愈与 L2 exec_shell 提案、IT 管理员审批状态机与执行分发
│   ├── redactor.py             # 敏感凭据与个人信息强制脱敏器
│   ├── audit.py                # SQLite WAL 防篡改哈希链审计日志库
│   └── config.py               # Hub YAML 配置与环境变量加载器
├── agent/                      # 端侧代理（Go，零外部依赖单二进制编译）
│   ├── cmd/ops-agent/          # 端侧主程序入口
│   ├── internal/auth/          # Ed25519 能力令牌验签、防重放与本地状态控制
│   ├── internal/config/        # 白名单与 Hub Ed25519 公钥配置解析（YAML / JSON）
│   ├── internal/diag/          # 只读诊断采集（健康、网络、进程、日志、事件、配置、全屏截图、L1 只读 Shell）
│   └── internal/runbook/       # 受控白名单自愈与 L2 Shell 执行器（L3 高危命令硬拦截）
├── console/                    # IT 审批运维控制台（纯静态 HTML/JS/CSS，支持 L2 Shell 高亮与截图预览）
├── llm-client/                 # 内网私有模型多模态 Copilot 客户端（ops_copilot.py，支持 ImageContent 透传与 --no-vision）
├── deploy/                     # 生产交付与安全加固套件
│   ├── scripts/gen_mtls_certs.sh      # 信任域分层 mTLS + Hub Ed25519 密钥对生成脚本（ca/ hub/ agents/）
│   ├── config/hub.example.yaml        # Hub 生产配置模板（含 ed25519_private_key_path 与 exec_shell 剧本）
│   ├── config/agent.example.yaml      # Agent 生产模板（含 hub_ed25519_public_key 与 wss:///agent_token）
│   ├── windows/install_agent_gpo.ps1  # AD GPO 静默分发脚本（强制验签、UNC 白名单、取证日志）
│   ├── windows/sign_binary.ps1        # 企业 CA Authenticode 代码签名脚本（零命令行密码泄露）
│   └── docker/                        # Hub 生产 Dockerfile（依赖钉死）与 docker-compose.yml
└── README.md
```

### 核心架构升级与三层解耦

1. **安装即纳管（Managed）**：业务终端通过 AD GPO 或运维安装包部署签名后的 `ops-agent`，经 `wss://` 双向 mTLS 与每机独立 `agent_token` 建连 Hub 后即进入 **Managed（安装即纳管）** 状态，不再依赖员工每次现场点击临时授权窗口。
2. **Ed25519 能力令牌（Capability Token）**：Hub 持有 `hub_ed25519.key`（0600 仅存于 Hub），每台 Agent 仅内置对应公钥 `hub_ed25519.pub` / `hub_ed25519.pub.b64`：
   - **只读能力令牌**：短生命周期签名令牌，用于放行只读诊断、L1 只读 Shell（`exec_readonly_shell`）与现场截图（`capture_screen`）；
   - **一次性写令牌**：IT 管理员在控制台人工审批变更提案后，Hub 签发绑定目标 `host_id`、具体命令 SHA-256 哈希与一次性 `nonce` 的写令牌，端侧验签并校验命令哈希一致后方可执行，杜绝篡改与重放。
3. **L1 / L2 / L3 分级 Shell 安全模型**：
   - **L1（只读诊断 Shell · `exec_readonly_shell`）**：仅允许只读查询类命令，凭只读能力令牌直达，支持查看目录、文件、网络、进程与服务状态；
   - **L2（受控变更 Shell · `propose_shell_command` / `exec_shell`）**：大模型仅可提交提案，IT 管理员在控制台高亮核对完整 `shell` + `command` 与高危提醒后一键批准下发，并返回结构化 `stdout` / `stderr` / `exit_code` 回执；
   - **L3（高危禁区命令）**：格式化磁盘、清空系统目录、关闭安全防护、修改凭据库/植入后门等毁灭性或提权命令，在网关与端侧双重硬拦截，严禁执行。
5. **双模式授权（`authorization_mode`）**：
   - `managed`（默认）：安装即纳管，每调用一次都由 Ed25519 能力令牌约束；
   - `local_consent`：保留现场员工 15 分钟授权窗口，员工点"紧急中止"后 Hub 侧立即拒绝后续 RPC（配置 `hub.yaml` 的 `authorization_mode: local_consent` 或环境变量 `OPS_HUB_AUTHORIZATION_MODE`）。
   两种模式下，L2 变更仍必须经 it_admin 人工审批，L3 红线在网关与端侧双重硬拦截。
6. **自托管诊断（可选）**：`POST /api/diag/trigger`（仅 it_admin）或端侧本地页"一键诊断"按钮可创建诊断工单，支持两种模式——`baseline_triage`（确定性证据采集 + Markdown 报告）与 `self_hosted_llm`（对接内网 OpenAI 兼容模型跑受限 ReAct 循环，工具集仅限只读与提案）。配置键为 `self_hosted_llm_base_url` / `self_hosted_llm_model` / `self_hosted_llm_api_key`。

4. **截图直传多模态模型（MCP `ImageContent`）**：`capture_screen` 截取终端报错现场画面并以标准 MCP `ImageContent`（`{"type": "image", "mimeType": "image/jpeg", "data": "..."}`）返回；Web 控制台直接渲染可放大预览的截图卡片，`llm-client/ops_copilot.py` 自动封装为 OpenAI 兼容 `image_url` 透传给内网多模态模型（如 Qwen2.5-VL / Qwen3-VL），同时提供 `--no-vision` 开关用于纯文本模型平滑降级。

---

## 二、本地 3 分钟联调启动

本地联调默认在 `dev_mode` 下运行（免去本机反复配证书的开销），验证通过后再切换至 `dev_mode: false` + mTLS + Ed25519 生产配置。

### 1. 启动 Ops-MCP Hub（含 Web 控制台）

```bash
cd lan-ops-mcp
python3 -m venv .venv && source .venv/bin/activate
pip install fastapi==0.139.2 "uvicorn[standard]==0.35.0" pydantic==2.13.5 PyYAML==6.0 websockets==17.2 httpx==0.23.3

# 启动 Hub（本地开发绑定 127.0.0.1:8443，dev_mode=true，单 worker）
OPS_HUB_HOST=127.0.0.1 OPS_HUB_DEV_MODE=true OPS_HUB_MTLS_ENABLED=false python3 -m hub.main
```

浏览器打开 `http://127.0.0.1:8443/` 即可进入 **IT 审批运维控制台**，调用 `GET http://127.0.0.1:8443/api/health` 返回 `{"status":"ok",...}` 即表示网关就绪。

### 2. 启动端侧 Agent

在另一个终端编译并启动端侧代理（支持 Linux/macOS/Windows 本地模拟）：

```bash
cd lan-ops-mcp/agent

# 推荐：先跑标准验证（build + gofmt + vet + test 一键完成）
bash scripts/verify.sh          # Linux / macOS / Git Bash
# scriptserify.bat           # Windows cmd

go build -o ops-agent ./cmd/ops-agent

# 基于模板生成本地联调配置（仅本地 dev_mode 测试可改为 ws://，生产必须使用 wss://）
cp ../deploy/config/agent.example.yaml ./agent.local.yaml
sed -i.bak 's|wss://ops-hub.corp.local:8443/ws/agent|ws://127.0.0.1:8443/ws/agent|' ./agent.local.yaml
sed -i.bak '/ca_cert:/d; /client_cert:/d; /client_key:/d' ./agent.local.yaml

./ops-agent -config ./agent.local.yaml
```

启动并建连后，终端会在 Web 控制台“在线终端与纳管状态”面板自动显示为 **安装即纳管（Managed）** 状态，无需员工现场点击授权即可开展只读诊断与截图排查。

### 3. 启动 Local LLM Copilot 联调（支持多模态与 `--no-vision` 降级）

`llm-client/ops_copilot.py` 支持通过环境变量 `OPS_HUB_API_KEY` 或命令行参数 `--hub-api-key` 传递 Hub MCP 鉴权密钥（生产环境建议优先使用环境变量，避免密钥残留在 Shell 历史或进程列表中）：

```bash
cd lan-ops-mcp/llm-client
pip install -r requirements.txt

export MCP_HUB_URL="http://127.0.0.1:8443/mcp"
export OPS_HUB_API_KEY="dev-mcp-key"
export LLM_BASE_URL="http://127.0.0.1:8000/v1"       # 指向内网 vLLM / SGLang / Ollama
export LLM_API_KEY="EMPTY"
export LLM_MODEL="Qwen2.5-VL-32B-Instruct"           # 推荐多模态视觉模型（Qwen2.5-VL / Qwen3-VL）

# 默认开启多模态 ImageContent -> image_url 透传
python3 ops_copilot.py

# 若对接纯文本模型，追加 --no-vision 降级省略截图数据
python3 ops_copilot.py --no-vision --model "qwen2.5:14b"

# 离线自检模式（验证多轮 ReAct 与工具转换）
python3 ops_copilot.py --dry-run
```

输入示例指令：`看看 pc-mes-001 当前报错画面，用只读 Shell 排查一下服务和端口，如需重启或修复请提交 Shell 变更提案`。模型会自动调用 `capture_screen` / `exec_readonly_shell` 取证，并在需要变更时调用 `propose_shell_command` 提交提案至 Web 控制台由 IT 管理员审批执行。

---

## 二·五、代码验证

```bash
cd lan-ops-mcp/agent && bash scripts/verify.sh
```

脚本会依次执行 `go build` → `gofmt -l`（要求无输出）→ `go vet -unsafeptr=false` → `go test ./...`。

> **关于 `-unsafeptr=false`**：`capture_windows.go` 用 `CreateDIBSection` 取 GDI 分配的像素缓冲区指针后转 `unsafe.Pointer` 逐像素读取（Windows 屏幕捕获的标准做法，缓冲区生命周期由 GDI 管理而非 Go GC）。该转换已隔离在单个带 `//go:nocheckptr` 的 `copyDIBToRGBA` 函数内，指针在 `defer DeleteObject` 前始终有效。`unsafeptr` 分析器无法证明这类 syscall 缓冲区的安全性，只能保守告警，因此仅关闭该单一分析器，**其余 vet 检查全部保持开启**。

## 三、Windows 10 LTSC / Windows 11 交叉编译与 AD GPO 批量部署

### 1. Linux / macOS 交叉编译 Windows 64 位单文件

```bash
cd lan-ops-mcp/agent
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
  go build -trimpath -ldflags="-s -w" -o ../dist/ops-agent.exe ./cmd/ops-agent
```

### 2. 使用企业内部 CA 进行 Authenticode 代码签名

未签名的内网自研 Go 程序通过 GPO 下发时，会被 `install_agent_gpo.ps1` 强制验签拦截，也容易触发 Windows Defender SmartScreen / EDR 误报。请使用企业 AD CS 签发的代码签名证书离线签名：

```powershell
# 推荐：使用已导入本机证书存储区的企业代码签名证书（无明文密码文件）
.\deploy\windows\sign_binary.ps1 `
    -BinaryPath ".\dist\ops-agent.exe" `
    -CertThumbprint "0123456789ABCDEF0123456789ABCDEF01234567" `
    -Offline

# 使用 PFX 签名：脚本将 PFX 临时导入 CurrentUser\My 后按 /sha1 调用 signtool 并在 finally 自动卸载，
# 绝不通过 /p 将明文密码暴露于命令行参数（argv）；终检仅接受 Status -eq 'Valid'
.\deploy\windows\sign_binary.ps1 `
    -BinaryPath ".\dist\ops-agent.exe" `
    -PfxPath "D:\Certs\corp-codesign.pfx" `
    -Offline
```

若处于测试环境无 AD CS，可传 `-CreateTestCert` 生成内部测试证书，并先通过 GPO 将导出的 `.cer` 公钥导入签名机与终端的 **受信任的根证书颁发机构** 与 **受信任的发布者**（否则严格 `Valid` 终检将拒绝通过）。

### 3. 生成信任域分层的内网 mTLS PKI 证书与 Hub Ed25519 密钥对

在离线/受控签发机上执行证书脚本（内置 `umask 077` 与目录 `chmod 700`，所有私钥创建即 `0600`，并同步生成 Hub Ed25519 能力签名密钥对）：

```bash
# 首次运行：生成分层目录（ca/、hub/、agents/<host_id>/），同步生成 hub_ed25519 密钥对
./deploy/scripts/gen_mtls_certs.sh \
  --out-dir ./deploy/certs \
  --hub-ip 10.10.20.100 \
  --hub-dns ops-hub.corp.local \
  --host-id pc-erp-001,pc-mes-002

# 后续扩容新终端：复用 ca/ 中现有 CA 签发新 Agent 证书，并自动同步 hub_ed25519 公钥
./deploy/scripts/gen_mtls_certs.sh \
  --out-dir ./deploy/certs \
  --agent-only \
  --host-id pc-oa-003
```

生成的分层信任域目录如下：

```text
deploy/certs/                   # chmod 700
├── ca/                         # 【仅留存离线签发机，严禁拷贝至 Hub 宿主机或文件共享】
│   ├── ca.crt                  # 0644 根 CA 公钥
│   ├── ca.key                  # 0600 根 CA 私钥（最高机密）
│   └── ca.srl                  # 签发序列号
├── hub/                        # 【仅将此目录文件部署至 Hub 宿主机并逐文件只读挂载进容器】
│   ├── ca.crt                  # 0644
│   ├── hub.crt                 # 0644
│   ├── hub.key                 # 0600 Hub mTLS 私钥
│   ├── hub_ed25519.key         # 0600 Hub 能力令牌签名私钥（仅放 Hub，严禁下发 Agent）
│   ├── hub_ed25519.pub         # 0644 Ed25519 PEM 公钥
│   └── hub_ed25519.pub.b64     # 0644 Ed25519 原始 32 字节 Base64 公钥
└── agents/                     # 【按主机独立目录分发，配合按计算机账号的 SMB/NTFS ACL】
    ├── pc-erp-001/
    │   ├── ca.crt              # 0644
    │   ├── agent.crt           # 0644
    │   ├── agent.key           # 0600
    │   ├── hub_ed25519.pub     # 0644 用于端侧验签 Hub 能力令牌
    │   └── hub_ed25519.pub.b64 # 0644 原始 32 字节 Base64 公钥
    └── pc-mes-002/
        ├── ca.crt
        ├── agent.crt
        ├── agent.key
        ├── hub_ed25519.pub
        └── hub_ed25519.pub.b64
```

### 4. AD 域组策略（GPO）静默分发与私钥隔离

1. 在内网文件服务器准备受控共享目录（如 `\\fileserver.corp.local\Software\lan-ops-agent`），放入已签名的 `ops-agent.exe`、`install_agent_gpo.ps1`，以及按主机隔离的 `certs\agents\<host_id>\` 子目录（每台主机目录下仅含 `ca.crt`、`agent.crt`、`agent.key`、`hub_ed25519.pub`、`hub_ed25519.pub.b64`）。
2. **最小化 SMB / NTFS ACL 配置**：
   - 对每个 `certs\agents\<host_id>\` 子目录禁用权限继承，**仅授予**对应域计算机账号 `<DOMAIN>\<HOSTNAME>$` 读取权限（若启用 `-RemoveSourceKeyAfterInstall`，额外仅对 `agent.key` 授予删除权限）与 PKI 管理员完全控制权限；
   - 显式移除 `Domain Computers`、`Authenticated Users` 与 `Everyone` 的列目录和读取权限，并开启 SMB 3.1.1 传输加密。
3. 打开 **组策略管理（GPMC）**，在目标 OU 的 `计算机配置 -> 策略 -> Windows 设置 -> 脚本(启动/关机) -> 启动 -> PowerShell 脚本` 中添加 `install_agent_gpo.ps1`，配置参数：
   ```text
   -HubUrl "wss://10.10.20.100:8443/ws/agent" -SourceShare "\\fileserver.corp.local\Software\lan-ops-agent" -AllowedShareRegex "^\\\\fileserver\.corp\.local\\Software\\lan-ops-agent(\\.*)?$" -ExpectedSignerThumbprint "0123456789ABCDEF0123456789ABCDEF01234567" -Dept "steel-informatization" -RemoveSourceKeyAfterInstall
   ```
4. 终端开机或执行 `gpupdate /force` 后，脚本以 `NT AUTHORITY\SYSTEM` 执行校验、落盘、NTFS ACL 加固及 Windows EventLog 取证记录，并完成安装即纳管注册。
5. **中期 PKI 演进路径**：建议中期切换至企业 **AD CS Auto-Enrollment** 或 **SCEP / EST (RFC 7030)** 自动签发机制，由终端本地在 Windows CNG / TPM 中生成不可导出的私钥并提交 CSR，彻底消除私钥经由 SMB 共享分发。

### 5. Hub 侧 Docker Compose 生产部署与单 Worker 约束

```bash
# 1. 仅将 certs/hub/{ca.crt,hub.crt,hub.key,hub_ed25519.key,hub_ed25519.pub} 放入 Hub 宿主机的 deploy/certs/hub/
#    严禁将 certs/ca/（含 ca.key）或 certs/agents/ 放进容器宿主机！
cp deploy/config/hub.example.yaml deploy/config/hub.yaml
# 2. 编辑 deploy/config/hub.yaml，替换 api_keys、agent_tokens（openssl rand -hex 24/32）
#    确认 dev_mode: false 且 ed25519_private_key_path 指向只读挂载路径
# 3. 绑定内网管理网卡 IP 并以单 worker 启动
OPS_HUB_BIND_IP=10.10.20.100 docker compose -f deploy/docker/docker-compose.yml up -d --build
```

> **【强制部署约束：单 Worker 模式与 SQLite WAL 原子性】**
> Ops-MCP Hub 必须始终以 **单进程单 Worker（`workers=1`，即默认 `python3 -m hub.main`）** 模式运行，严禁配置 Uvicorn/Gunicorn 多 worker（`--workers > 1`）：
> 1. **SQLite WAL 审计哈希链原子性**：防篡改审计日志表在写入每条记录时需原子读取上一条 `entry_hash` 计算新哈希链；在 SQLite WAL 模式下，多进程并发写会引发 `SQLITE_BUSY` 锁竞争并破坏进程内串行锁对哈希链连续性的保证。
> 2. **进程内 Agent 长连接池**：端侧 Agent 的反向 WebSocket 连接句柄与纳管状态保存在 Hub 进程内存中，多 worker 会导致请求落到未持有该主机 WebSocket 连接的进程上。

---

## 四、MCP 工具速查表与安全架构基线

### MCP 工具速查表

| 分类 | 工具名 | 权限/分级 | 功能说明 |
| :--- | :--- | :--- | :--- |
| 只读诊断 | `list_authorized_hosts` | 只读 | 列出当前在线且已纳管（Managed）的终端主机列表 |
| 只读诊断 | `get_host_health` | 只读 | 采集主机 CPU、内存、磁盘使用率与系统运行时长 |
| 只读诊断 | `check_network_reachability` | 只读 | 从终端侧探测内网业务地址的 DNS 解析、TCP 端口与 HTTP 连通性 |
| 只读诊断 | `inspect_processes_services` | 只读 | 查询目标主机指定进程与 Windows 服务运行状态 |
| 只读诊断 | `tail_app_logs` | 只读 | 按白名单逻辑键读取 ERP/MES/OA/Oracle/串口采集日志末尾行（自动脱敏） |
| 只读诊断 | `query_windows_events` | 只读 | 查询 Windows 应用程序/系统事件日志中的近期错误与告警 |
| 只读诊断 | `read_app_config` | 只读 | 按白名单逻辑键读取客户端配置文件内容（自动脱敏凭据） |
| 多模态取证 | `capture_screen` | 只读（Ed25519 只读令牌） | 截取终端当前屏幕报错画面，以 MCP `ImageContent`（`image/jpeg`）直传多模态模型与控制台 |
| 只读取证 | `capture_error_window_ocr` | 只读 | `capture_screen` 的兼容别名，返回截图图片（不再做 OCR 文字提取） |
| L1 只读 Shell | `exec_readonly_shell` | L1 只读（Ed25519 只读令牌） | 在目标主机执行受只读白名单保护的诊断命令（查目录/文件/进程/网络状态） |
| L2 变更 Shell | `propose_shell_command` | L2 高危提案（需 IT 审批） | 提交 `exec_shell` 变更命令提案，IT 管理员核对完整命令批准后签发绑定命令哈希的一次性写令牌执行 |
| 受控自愈 | `propose_restart_service` | 高危提案（需 IT 审批） | 提交白名单服务重启提案（如 `Spooler`、`MESSerialCollector`），审批后执行 |
| 受控自愈 | `propose_network_repair` | 中危提案（需 IT 审批） | 提交预定义内网修复提案（`flush_dns` / `reset_proxy` / `remap_share`），审批后执行 |
| 受控自愈 | `propose_clear_client_cache` | 中危提案（需 IT 审批） | 提交白名单桌面客户端缓存清理提案，支持保留登录态，审批后执行 |
| 受控自愈 | `propose_collect_diag_bundle` | 低危提案（需 IT 审批） | 提交只读脱敏诊断包打包采集提案，审批后执行 |

### 安全架构与四道安全红线

1. **L1/L2/L3 分级 Shell 与强白名单**：只读排查仅开放 L1 `exec_readonly_shell` 与预定义诊断工具；任何写/变更命令必须走 L2 `propose_shell_command`（`exec_shell`）或白名单 Runbook 提案流；L3 高危禁区命令由网关与端侧双重硬拦截。端侧二进制下发前强制经 Authenticode 签名与发布者指纹校验。
2. **安装即纳管 + 双向 mTLS + Ed25519 能力令牌**：生产环境强制使用 `wss://` 双向 mTLS（证书 `CN` 与 `host_id` 绑定）叠加每机独立 `agent_token`；Hub 私钥 `hub_ed25519.key` 仅存于 Hub 容器只读挂载，Agent 使用内置公钥验签只读能力令牌与绑定命令 SHA-256 哈希的一次性写令牌，防越权、防篡改、防重放。
3. **读写分离、IT 管理员直接审批与控制台 CSRF 防护**：
   - 大模型只能直接调用只读诊断、`capture_screen` 与 L1 `exec_readonly_shell`；所有变更提案（含 L2 `exec_shell`）必须在控制台由 `it_admin` 逐字符核对命令后人工批准，批准即签发一次性写令牌下发执行并回传 `stdout`/`stderr`/`exit_code` 回执。
   - **Web 控制台登录认证与 CSRF 防护**：生产环境关闭 `dev_mode` 后，管理员须通过 RBAC API Key 登录，由 Hub 签发 `HttpOnly; SameSite=Strict` 会话 Cookie，所有状态变更类请求均校验内存态 `X-CSRF-Token`；控制台保持严格 CSP（`img-src 'self' data:` 允许安全渲染本地截图，无内联脚本与样式）。
4. **全链路脱敏、提示词注入隔离与防篡改审计**：所有返回给私有模型的日志、配置与 Shell 输出均经 `hub/redactor.py` 强制脱敏并包裹在 `<UNTRUSTED_ENDPOINT_DATA>` 边界内；全量调用、审批决策与执行回执写入单 worker SQLite WAL 哈希链审计库，支持 `/api/audit/verify` 一键验真。

---

## 五、对接内网私有大模型配置示例

平台通过标准 OpenAI Chat Completions + Tool Calling（及多模态 `image_url`）协议对接内网推理引擎，无需访问任何公网 API。建议优先选用支持多模态视觉与工具调用的中文开源模型（如 `Qwen2.5-VL-32B-Instruct`、`Qwen3-VL` 等）；若使用纯文本模型（如 `Qwen2.5-32B-Instruct`），启动 `ops_copilot.py` 时追加 `--no-vision` 即可自动降级。

### 1. 对接内网 vLLM（推荐多模态 Qwen2.5-VL / Qwen3-VL）

启动 vLLM 时开启自动工具调用解析器：

```bash
vllm serve /models/Qwen2.5-VL-32B-Instruct \
  --host 0.0.0.0 --port 8000 \
  --served-model-name Qwen2.5-VL-32B-Instruct \
  --enable-auto-tool-choice \
  --tool-call-parser hermes
```

Copilot 环境变量与启动示例：

```bash
export LLM_BASE_URL="http://10.10.20.200:8000/v1"
export LLM_API_KEY="EMPTY"
export LLM_MODEL="Qwen2.5-VL-32B-Instruct"
export MCP_HUB_URL="https://10.10.20.100:8443/mcp"
export OPS_HUB_API_KEY="replace-with-strong-mcp-client-key-01"

python3 llm-client/ops_copilot.py --hub-api-key "$OPS_HUB_API_KEY"
```

### 2. 对接内网 SGLang

```bash
python3 -m sglang.launch_server \
  --model-path /models/Qwen2.5-VL-32B-Instruct \
  --host 0.0.0.0 --port 30000 \
  --tool-call-parser qwen25
```

对应环境变量：

```bash
export LLM_BASE_URL="http://10.10.20.200:30000/v1"
export LLM_API_KEY="EMPTY"
export LLM_MODEL="Qwen2.5-VL-32B-Instruct"
```

### 3. 对接内网 Ollama（轻量工控机 / 运维笔记本快速验证）

```bash
# 多模态视觉模型
ollama pull qwen2.5vl:7b

# 或纯文本模型（配合 --no-vision 使用）
ollama pull qwen2.5:14b
```

对应环境变量：

```bash
export LLM_BASE_URL="http://10.10.20.201:11434/v1"
export LLM_API_KEY="ollama"
export LLM_MODEL="qwen2.5vl:7b"
```
