# Lan-Ops-MCP：局域网私有模型 AI 运维平台

Lan-Ops-MCP 是一套面向企业内网（尤其是离线/半离线工业与办公局域网）的终端 AI 辅助运维平台。它通过 **MCP (Model Context Protocol)** 将内网私有大模型（vLLM / SGLang / Ollama）与分散在各业务部门的 Windows/Linux 终端安全连接起来，把“看日志、查网络、看事件、查服务、清理缓存、重启外设服务”等高频桌面与工位排障工作标准化，同时把执行权限锁死在白名单、临时授权与人工审批之内。

---

## 一、目录结构与三层架构

```text
lan-ops-mcp/
├── hub/                        # 中心网关（Python / FastAPI）
│   ├── main.py                 # HTTP/WebSocket 入口、RBAC 鉴权与控制台静态托管
│   ├── mcp_server.py           # JSON-RPC 2.0 MCP 协议实现（12 个标准化运维工具）
│   ├── agent_manager.py        # 端侧 WebSocket 连接池、心跳与 RPC 调度
│   ├── runbook_engine.py       # 白名单自愈提案、人工审批状态机与执行分发
│   ├── redactor.py             # 敏感凭据与个人信息强制脱敏器
│   ├── audit.py                # SQLite 防篡改哈希链审计日志库
│   └── config.py               # Hub YAML 配置与环境变量加载器
├── agent/                      # 端侧代理（Go，零外部依赖单二进制编译）
│   ├── cmd/ops-agent/          # 端侧主程序入口
│   ├── internal/auth/          # 本机 127.0.0.1:19876 临时会话授权与吊销控制
│   ├── internal/config/        # 白名单配置解析（YAML / JSON）
│   ├── internal/diag/          # 只读诊断采集（健康、网络、进程、日志、事件、配置、OCR）
│   └── internal/runbook/       # 受控白名单自愈执行器（Windows / Unix 平台实现）
├── console/                    # 运维管理与审批控制台（纯静态 HTML/JS/CSS，由 Hub 托管）
├── llm-client/                 # 内网私有模型 Copilot 客户端（OpenAI 兼容接口 + MCP 调用）
├── deploy/                     # 生产交付套件
│   ├── scripts/gen_mtls_certs.sh      # 内网 PKI 根 CA、Hub 与 Agent mTLS 证书生成脚本
│   ├── config/hub.example.yaml        # Hub 生产配置模板
│   ├── config/agent.example.yaml      # Agent 企业信息化系统白名单模板
│   ├── windows/install_agent_gpo.ps1  # AD GPO 静默分发与计划任务/服务安装脚本
│   ├── windows/sign_binary.ps1        # 企业 CA Authenticode 代码签名脚本
│   └── docker/                        # Hub 生产 Dockerfile 与 docker-compose.yml
└── README.md
```

### 三层解耦架构

1. **决策层（Local LLM Copilot / `llm-client/`）**：运行在企业内网 GPU 服务器或运维工作站上，对接本地 vLLM / SGLang / Ollama 模型。大模型只通过 `POST /mcp` 调用 Hub 暴露的 12 个声明式工具，永远无法直接触达终端网络或操作系统。
2. **管控层（Ops-MCP Hub / `hub/` + `console/`）**：部署在运维管理区，统一终止端侧 mTLS 长连接（`wss://<hub>:8443/ws/agent`），负责 RBAC 鉴权、敏感信息脱敏、高危变更提案审批流以及 SQLite 防篡改审计落库，并直接在根路径 `/` 提供 Web 控制台。
3. **执行层（Ops-Agent / `agent/`）**：以单一静态 Go 二进制部署在业务终端（Windows 10 LTSC / Windows 11 等），通过反向出向长连接接入 Hub（无需在终端开放入站端口）。所有日志读取、配置查看和服务重启均受本地白名单约束，且需终端用户在本机 `127.0.0.1:19876` 授予限时会话后才放行。

---

## 二、本地 3 分钟联调启动

本地联调默认在 `dev_mode` 下运行（免去本机反复配证书的开销），验证通过后再切换至 mTLS 生产配置。

### 1. 启动 Ops-MCP Hub（含 Web 控制台）

```bash
cd lan-ops-mcp
python3 -m venv .venv && source .venv/bin/activate
pip install fastapi "uvicorn[standard]" pydantic pyyaml websockets httpx

# 启动 Hub（默认监听 0.0.0.0:8443，dev_mode=true）
OPS_HUB_DEV_MODE=true OPS_HUB_MTLS_ENABLED=false python3 -m hub.main
```

浏览器打开 `http://127.0.0.1:8443/` 即可进入 **Web 运维控制台**，调用 `GET http://127.0.0.1:8443/api/health` 返回 `{"status":"ok",...}` 即表示网关就绪。

### 2. 启动端侧 Agent

在另一个终端编译并启动端侧代理（支持 Linux/macOS/Windows 本地模拟）：

```bash
cd lan-ops-mcp/agent
go build -o ops-agent ./cmd/ops-agent

# 基于模板生成本地联调配置，将 hub_url 设为 ws://127.0.0.1:8443/ws/agent
cp ../deploy/config/agent.example.yaml ./agent.local.yaml
sed -i.bak 's|wss://ops-hub.corp.local:8443/ws/agent|ws://127.0.0.1:8443/ws/agent|' ./agent.local.yaml
sed -i.bak '/ca_cert:/d; /client_cert:/d; /client_key:/d' ./agent.local.yaml

./ops-agent -config ./agent.local.yaml
```

启动后，终端会在 Web 控制台的主机列表中上线。可在控制台点击该主机的 **临时授权（Demo Authorize）**，或在终端本机调用 `127.0.0.1:19876` 开启 15 分钟运维授权窗口。

### 3. 启动 Local LLM Copilot 联调

```bash
cd lan-ops-mcp/llm-client
pip install -r requirements.txt

export OPS_HUB_URL="http://127.0.0.1:8443/mcp"
export OPS_HUB_API_KEY="dev-mcp-key"
export OPENAI_BASE_URL="http://127.0.0.1:11434/v1"   # 或指向内网 vLLM/SGLang
export OPENAI_API_KEY="ollama"
export LLM_MODEL="qwen2.5:14b"

python3 copilot.py
```

输入示例指令：`帮我检查 pc-mes-001 的健康状态和 ERP 客户端日志，如果打印服务异常请提交重启提案`。模型会自动调用只读工具排障，并在需要写操作时生成审批单推送到 Web 控制台。

---

## 三、Windows 10 LTSC / Windows 11 交叉编译与 AD GPO 批量部署

### 1. Linux / macOS 交叉编译 Windows 64 位单文件

```bash
cd lan-ops-mcp/agent
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
  go build -trimpath -ldflags="-s -w" -o ../dist/ops-agent.exe ./cmd/ops-agent
```

### 2. 使用企业内部 CA 进行 Authenticode 代码签名

未签名的内网自研 Go 程序通过 GPO 下发时，容易被 Windows Defender SmartScreen 或终端 EDR 拦截。将 `ops-agent.exe` 复制到签名机（或 Windows 构建节点），使用企业 AD CS 签发的代码签名证书离线签名：

```powershell
# 离线内网环境使用 PFX 签名（跳过外部时间戳服务器避免阻塞）
.\deploy\windows\sign_binary.ps1 `
    -BinaryPath ".\dist\ops-agent.exe" `
    -PfxPath "D:\Certs\corp-codesign.pfx" `
    -Offline

# 或使用已导入本机证书存储区的企业代码签名证书
.\deploy\windows\sign_binary.ps1 `
    -BinaryPath ".\dist\ops-agent.exe" `
    -Thumbprint "YOUR_CERT_THUMBPRINT" `
    -Offline
```

若处于测试环境无 AD CS，可传 `-CreateTestCert` 生成内部测试证书，并通过 GPO 将导出的 `.cer` 公钥下发到终端的 **受信任的根证书颁发机构** 与 **受信任的发布者**。

### 3. 生成内网 mTLS PKI 证书

在运维管理服务器上执行证书脚本（默认自动包含 `DNS:localhost,IP:127.0.0.1` 及自定义内网 IP）：

```bash
# 首次运行：生成根 CA、Hub 服务端证书及首批终端客户端证书
./deploy/scripts/gen_mtls_certs.sh \
  --out-dir ./deploy/certs \
  --hub-ip 10.10.20.100 \
  --hub-dns ops-hub.corp.local \
  --host-id pc-erp-001,pc-mes-002

# 后续扩容新终端：复用现有 CA 仅签发新 Agent 证书
./deploy/scripts/gen_mtls_certs.sh \
  --out-dir ./deploy/certs \
  --agent-only \
  --host-id pc-oa-003
```

### 4. AD 域组策略（GPO）静默分发

1. 在内网文件服务器准备只读共享目录（如 `\\fileserver.corp.local\Software\lan-ops-agent`），放入已签名的 `ops-agent.exe`、`install_agent_gpo.ps1`，以及 `certs/` 子目录（含 `ca.crt` 和各主机的 `agent-<hostname>.crt/.key`）。
2. 打开 **组策略管理（GPMC）**，针对目标 OU（如办公终端、产线工控机）新建 GPO，定位至：
   `计算机配置 -> 策略 -> Windows 设置 -> 脚本(启动/关机) -> 启动 -> PowerShell 脚本`
3. 添加脚本 `install_agent_gpo.ps1`，并配置参数：
   ```text
   -HubUrl "wss://10.10.20.100:8443/ws/agent" -SourceShare "\\fileserver.corp.local\Software\lan-ops-agent" -Dept "steel-informatization"
   ```
4. 终端下次开机或执行 `gpupdate /force` 后，脚本会以 `NT AUTHORITY\SYSTEM` 静默完成 SHA-256 增量校验、自动按计算机名写入 `agent.yaml`、加固 `certs/` 与 `config/` 目录的 NTFS 权限，并注册开机自启计划任务（或传 `-RunMode Service` 注册原生服务）。

### 5. Hub 侧 Docker Compose 内网部署

```bash
cp deploy/config/hub.example.yaml deploy/config/hub.yaml
# 编辑 deploy/config/hub.yaml，替换 api_keys 为高强度随机密钥
docker compose -f deploy/docker/docker-compose.yml up -d --build
```

---

## 四、12 个 MCP 工具速查表与四道安全红线

### 12 个 MCP 工具速查表

| 分类 | 工具名 | 权限/风险 | 功能说明 |
| :--- | :--- | :--- | :--- |
| 只读诊断 | `list_authorized_hosts` | 只读 | 列出当前在线且处于终端用户授权有效期内的主机列表 |
| 只读诊断 | `get_host_health` | 只读 | 采集主机 CPU、内存、磁盘使用率与系统运行时长 |
| 只读诊断 | `check_network_reachability` | 只读 | 从终端侧探测内网业务地址的 DNS 解析、TCP 端口与 HTTP 连通性 |
| 只读诊断 | `inspect_processes_services` | 只读 | 查询目标主机指定进程与 Windows 服务运行状态 |
| 只读诊断 | `tail_app_logs` | 只读 | 按白名单逻辑键读取 ERP/MES/OA/Oracle/串口采集日志末尾行（自动脱敏） |
| 只读诊断 | `query_windows_events` | 只读 | 查询 Windows 应用程序/系统事件日志中的近期错误与告警 |
| 只读诊断 | `read_app_config` | 只读 | 按白名单逻辑键读取客户端配置文件内容（自动脱敏凭据） |
| 只读诊断 | `capture_error_window_ocr` | 只读 | 截取前台报错弹窗并在本地执行 OCR 提取文字，不回传原始截图 |
| 受控自愈 | `propose_restart_service` | 高危提案 | 提交白名单服务重启提案（如 `Spooler`、`MESSerialCollector`），审批后执行 |
| 受控自愈 | `propose_network_repair` | 中危提案 | 提交预定义内网修复提案（`flush_dns` / `reset_proxy` / `remap_share`） |
| 受控自愈 | `propose_clear_client_cache` | 中危提案 | 提交白名单桌面客户端缓存清理提案，支持保留登录态 |
| 受控自愈 | `propose_collect_diag_bundle` | 低危提案 | 提交只读脱敏诊断包打包采集提案，便于离线深度排查 |

### 四道安全红线

1. **零任意 Shell 与强白名单**：端侧 Agent 不暴露 `cmd.exe`、`powershell.exe` 或 `/bin/sh` 任意命令执行接口。所有日志路径、配置键、可重启服务与可清理缓存目录均必须在端侧 `agent.yaml` 与 Hub 侧 `hub.yaml` 双重显式登记，且严防路径穿越。
2. **双向 mTLS + 终端用户限时授权**：Agent 与 Hub 之间强制 mTLS 双向校验，证书 `CN` 与 `host_id` 绑定；即使网关与终端已建连，运维操作也必须先由终端用户在本地 `127.0.0.1:19876` 开启限时会话（默认 15 分钟，到期自动失效，可随时一键吊销）。
3. **读写分离与人工审批闭环**：大模型只能直接执行 8 个只读诊断工具；涉及状态变更的 4 个自愈工具全部采用 `propose_*` 提案模式，必须由具备 `it_admin` 角色的运维人员在 Web 控制台核对目标主机、动作与参数后点击批准，Hub 才会向 Agent 下发执行指令。
4. **全链路脱敏与防篡改审计**：所有返回给私有模型的日志、配置与 OCR 文本均经过 `hub/redactor.py` 强制脱敏（抹除密码、Token、连接串、手机号、身份证号等），所有工具调用、审批决策与执行结果均写入 SQLite 哈希链审计库，支持通过 `/api/audit/verify` 随时核验日志是否被篡改。

---

## 五、对接内网私有大模型配置示例

平台通过标准 OpenAI Chat Completions + Tool Calling 协议对接内网推理引擎，无需访问任何公网 API。建议选用工具调用能力稳定的中文开源模型（如 `Qwen2.5-14B/32B-Instruct`、`DeepSeek-R1-Distill-Qwen-32B` 等）。

### 1. 对接内网 vLLM

启动 vLLM 时务必开启自动工具调用解析器：

```bash
vllm serve /models/Qwen2.5-32B-Instruct \
  --host 0.0.0.0 --port 8000 \
  --served-model-name Qwen2.5-32B-Instruct \
  --enable-auto-tool-choice \
  --tool-call-parser hermes
```

Copilot / Docker Compose 环境变量配置：

```bash
export LLM_PROVIDER="vllm"
export OPENAI_BASE_URL="http://10.10.20.200:8000/v1"
export OPENAI_API_KEY="EMPTY"
export LLM_MODEL="Qwen2.5-32B-Instruct"
export OPS_HUB_URL="https://10.10.20.100:8443/mcp"
export OPS_HUB_API_KEY="replace-with-strong-mcp-client-key-01"
```

### 2. 对接内网 SGLang

```bash
python3 -m sglang.launch_server \
  --model-path /models/Qwen2.5-32B-Instruct \
  --host 0.0.0.0 --port 30000 \
  --tool-call-parser qwen25
```

对应环境变量：

```bash
export LLM_PROVIDER="sglang"
export OPENAI_BASE_URL="http://10.10.20.200:30000/v1"
export OPENAI_API_KEY="EMPTY"
export LLM_MODEL="Qwen2.5-32B-Instruct"
```

### 3. 对接内网 Ollama（轻量工控机 / 运维笔记本快速验证）

```bash
ollama pull qwen2.5:14b
```

对应环境变量：

```bash
export LLM_PROVIDER="ollama"
export OPENAI_BASE_URL="http://10.10.20.201:11434/v1"
export OPENAI_API_KEY="ollama"
export LLM_MODEL="qwen2.5:14b"
```
