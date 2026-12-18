# Lan-Ops-MCP：局域网私有模型 AI 运维平台

Lan-Ops-MCP 是一套面向企业内网（尤其是离线/半离线工业与办公局域网）的终端 AI 辅助运维平台。它通过 **MCP (Model Context Protocol)** 将内网私有大模型（vLLM / SGLang / Ollama）与分散在各业务部门的 Windows/Linux 终端安全连接起来，把“看日志、查网络、看事件、查服务、清理缓存、重启外设服务”等高频桌面与工位排障工作标准化，同时把执行权限锁死在白名单、临时授权与人工审批之内。

---

## 一、目录结构与三层架构

```text
lan-ops-mcp/
├── hub/                        # 中心网关（Python / FastAPI，必须单 worker 部署）
│   ├── main.py                 # HTTP/WebSocket 入口、RBAC/会话认证、CSRF 防护与控制台托管
│   ├── mcp_server.py           # JSON-RPC 2.0 MCP 协议实现（12 个标准化运维工具）
│   ├── agent_manager.py        # 端侧 WebSocket 连接池、mTLS/Token 鉴权、心跳与 RPC 调度
│   ├── runbook_engine.py       # 白名单自愈提案、人工审批状态机与执行分发
│   ├── redactor.py             # 敏感凭据与个人信息强制脱敏器
│   ├── audit.py                # SQLite WAL 防篡改哈希链审计日志库
│   └── config.py               # Hub YAML 配置与环境变量加载器
├── agent/                      # 端侧代理（Go，零外部依赖单二进制编译）
│   ├── cmd/ops-agent/          # 端侧主程序入口
│   ├── internal/auth/          # 本机 127.0.0.1:19876 临时会话授权与吊销控制
│   ├── internal/config/        # 白名单配置解析（YAML / JSON）
│   ├── internal/diag/          # 只读诊断采集（健康、网络、进程、日志、事件、配置、OCR）
│   └── internal/runbook/       # 受控白名单自愈执行器（Windows / Unix 平台实现）
├── console/                    # 运维管理与审批控制台（纯静态 HTML/JS/CSS，由 Hub 托管）
├── llm-client/                 # 内网私有模型 Copilot 客户端（ops_copilot.py，支持 MCP 调用）
├── deploy/                     # 生产交付与安全加固套件
│   ├── scripts/gen_mtls_certs.sh      # 信任域分层 mTLS PKI 证书生成脚本（ca/ hub/ agents/）
│   ├── config/hub.example.yaml        # Hub 生产配置模板（默认 127.0.0.1、dev_mode: false）
│   ├── config/agent.example.yaml      # Agent 企业白名单与 wss:///agent_token 模板
│   ├── windows/install_agent_gpo.ps1  # AD GPO 静默分发脚本（强制验签、UNC 白名单、取证日志）
│   ├── windows/sign_binary.ps1        # 企业 CA Authenticode 代码签名脚本（零命令行密码泄露）
│   └── docker/                        # Hub 生产 Dockerfile（依赖钉死）与 docker-compose.yml
└── README.md
```

### 三层解耦架构

1. **决策层（Local LLM Copilot / `llm-client/`）**：运行在企业内网 GPU 服务器或运维工作站上，对接本地 vLLM / SGLang / Ollama 模型。大模型只通过 `POST /mcp`（携带 `mcp_client` 角色密钥）调用 Hub 暴露的 12 个声明式工具，永远无法直接触达终端网络或操作系统。
2. **管控层（Ops-MCP Hub / `hub/` + `console/`）**：部署在运维管理区，统一终止端侧 `wss://` mTLS 长连接（`wss://<hub>:8443/ws/agent`）并校验 `agent_token`，负责 RBAC 与控制台会话/CSRF 鉴权、敏感信息脱敏、全量变更提案人工审批流以及 SQLite WAL 防篡改哈希链审计落库，并在根路径 `/` 提供 Web 控制台。
3. **执行层（Ops-Agent / `agent/`）**：以经企业 CA Authenticode 签名的单一静态 Go 二进制部署在业务终端（Windows 10 LTSC / Windows 11 等），通过反向出向 `wss://` 长连接接入 Hub（终端无需开放入站端口）。所有日志读取、配置查看和服务重启均受本地白名单约束，且需终端用户在本机 `127.0.0.1:19876` 授予限时会话后才放行。

---

## 二、本地 3 分钟联调启动

本地联调默认在 `dev_mode` 下运行（免去本机反复配证书的开销），验证通过后再切换至 `dev_mode: false` + mTLS 生产配置。

### 1. 启动 Ops-MCP Hub（含 Web 控制台）

```bash
cd lan-ops-mcp
python3 -m venv .venv && source .venv/bin/activate
pip install fastapi==0.139.2 "uvicorn[standard]==0.35.0" pydantic==2.13.5 PyYAML==6.0 websockets==17.2 httpx==0.23.3

# 启动 Hub（本地开发绑定 127.0.0.1:8443，dev_mode=true，单 worker）
OPS_HUB_HOST=127.0.0.1 OPS_HUB_DEV_MODE=true OPS_HUB_MTLS_ENABLED=false python3 -m hub.main
```

浏览器打开 `http://127.0.0.1:8443/` 即可进入 **Web 运维控制台**，调用 `GET http://127.0.0.1:8443/api/health` 返回 `{"status":"ok",...}` 即表示网关就绪。

### 2. 启动端侧 Agent

在另一个终端编译并启动端侧代理（支持 Linux/macOS/Windows 本地模拟）：

```bash
cd lan-ops-mcp/agent
go build -o ops-agent ./cmd/ops-agent

# 基于模板生成本地联调配置（仅本地 dev_mode 测试可改为 ws://，生产必须使用 wss://）
cp ../deploy/config/agent.example.yaml ./agent.local.yaml
sed -i.bak 's|wss://ops-hub.corp.local:8443/ws/agent|ws://127.0.0.1:8443/ws/agent|' ./agent.local.yaml
sed -i.bak '/ca_cert:/d; /client_cert:/d; /client_key:/d' ./agent.local.yaml

./ops-agent -config ./agent.local.yaml
```

启动后，终端会在 Web 控制台的主机列表中上线。可在控制台点击该主机的 **临时授权（Demo Authorize）**，或在终端本机调用 `127.0.0.1:19876` 开启 15 分钟运维授权窗口。

### 3. 启动 Local LLM Copilot 联调

`llm-client/ops_copilot.py` 支持通过环境变量 `OPS_HUB_API_KEY` 或命令行参数 `--hub-api-key` 传递 Hub MCP 鉴权密钥（生产环境建议优先使用环境变量，避免密钥残留在 Shell 历史或进程列表中）：

```bash
cd lan-ops-mcp/llm-client
pip install -r requirements.txt

export OPS_HUB_URL="http://127.0.0.1:8443/mcp"
export OPS_HUB_API_KEY="dev-mcp-key"
export OPENAI_BASE_URL="http://127.0.0.1:11434/v1"   # 或指向内网 vLLM/SGLang
export OPENAI_API_KEY="ollama"
export LLM_MODEL="qwen2.5:14b"

python3 ops_copilot.py

# 或显式通过命令行参数指定（覆盖环境变量）
python3 ops_copilot.py --hub-url "https://10.10.20.100:8443/mcp" --hub-api-key "$OPS_HUB_API_KEY"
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

### 3. 生成信任域分层的内网 mTLS PKI 证书

在离线/受控签发机上执行证书脚本（内置 `umask 077` 与目录 `chmod 700`，所有 `.key` 文件创建即 `0600`，消除瞬时 `0644` 窗口）：

```bash
# 首次运行：生成分层目录（ca/、hub/、agents/<host_id>/）
./deploy/scripts/gen_mtls_certs.sh \
  --out-dir ./deploy/certs \
  --hub-ip 10.10.20.100 \
  --hub-dns ops-hub.corp.local \
  --host-id pc-erp-001,pc-mes-002

# 后续扩容新终端：复用 ca/ 中现有 CA 仅签发新 Agent 证书
./deploy/scripts/gen_mtls_certs.sh \
  --out-dir ./deploy/certs \
  --agent-only \
  --host-id pc-oa-003
```

生成的分层信任域目录如下：

```text
deploy/certs/                # chmod 700
├── ca/                      # 【仅留存离线签发机，严禁拷贝至 Hub 宿主机或文件共享】
│   ├── ca.crt               # 0644 根 CA 公钥
│   ├── ca.key               # 0600 根 CA 私钥（最高机密）
│   └── ca.srl               # 签发序列号
├── hub/                     # 【仅将此目录的 3 个文件部署至 Hub 宿主机并只读挂载进容器】
│   ├── ca.crt               # 0644
│   ├── hub.crt              # 0644
│   └── hub.key              # 0600
└── agents/                  # 【按主机独立目录分发，配合按计算机账号的 SMB/NTFS ACL】
    ├── pc-erp-001/
    │   ├── ca.crt           # 0644
    │   ├── agent.crt        # 0644
    │   └── agent.key        # 0600
    └── pc-mes-002/
        ├── ca.crt
        ├── agent.crt
        └── agent.key
```

### 4. AD 域组策略（GPO）静默分发与私钥隔离

1. 在内网文件服务器准备受控共享目录（如 `\\fileserver.corp.local\Software\lan-ops-agent`），放入已签名的 `ops-agent.exe`、`install_agent_gpo.ps1`，以及按主机隔离的 `certs\agents\<host_id>\` 子目录（每台主机目录下仅含 `ca.crt`、`agent.crt`、`agent.key`）。
2. **最小化 SMB / NTFS ACL 配置**：
   - 对每个 `certs\agents\<host_id>\` 子目录禁用权限继承，**仅授予**对应域计算机账号 `<DOMAIN>\<HOSTNAME>$` 读取权限（若启用 `-RemoveSourceKeyAfterInstall`，额外仅对 `agent.key` 授予删除权限）与 PKI 管理员完全控制权限；
   - 显式移除 `Domain Computers`、`Authenticated Users` 与 `Everyone` 的列目录和读取权限，并开启 SMB 3.1.1 传输加密。
3. 打开 **组策略管理（GPMC）**，在目标 OU 的 `计算机配置 -> 策略 -> Windows 设置 -> 脚本(启动/关机) -> 启动 -> PowerShell 脚本` 中添加 `install_agent_gpo.ps1`，配置参数：
   ```text
   -HubUrl "wss://10.10.20.100:8443/ws/agent" -SourceShare "\\fileserver.corp.local\Software\lan-ops-agent" -AllowedShareRegex "^\\\\fileserver\.corp\.local\\Software\\lan-ops-agent(\\.*)?$" -ExpectedSignerThumbprint "0123456789ABCDEF0123456789ABCDEF01234567" -Dept "steel-informatization" -RemoveSourceKeyAfterInstall
   ```
4. 终端开机或执行 `gpupdate /force` 后，脚本以 `NT AUTHORITY\SYSTEM` 执行以下安全流程：
   - 校验 `-SourceShare` 匹配 UNC 白名单正则（拒绝任意路径及 `..` 遍历）；
   - 复制 `ops-agent.exe` 至临时文件后，强制调用 `Get-AuthenticodeSignature` 验证 `Status -eq 'Valid'`、发布者指纹匹配 `-ExpectedSignerThumbprint`（及可选 `-ExpectedBinarySha256`），任一失败立即删除临时文件并退出非零状态码；
   - 从主机隔离目录拉取证书并加固本地 `certs/`、`config/` NTFS ACL，启用 `-RemoveSourceKeyAfterInstall` 时自动清理共享源端 `agent.key`；
   - 对写入 `agent.yaml` 的 `hub_url`、`host_id`、`dept`、`agent_token` 做严格 YAML 转义（防引号/换行注入），并将关键步骤记入 Windows EventLog（`Application / LanOpsAgentInstaller`）与 Transcript 日志便于取证。
5. **中期 PKI 演进路径**：建议中期切换至企业 **AD CS Auto-Enrollment** 或 **SCEP / EST (RFC 7030)** 自动签发机制，由终端本地在 Windows CNG / TPM 中生成不可导出的私钥并提交 CSR，彻底消除私钥经由 SMB 共享分发。

### 5. Hub 侧 Docker Compose 生产部署与单 Worker 约束

```bash
# 1. 仅将 certs/hub/{ca.crt,hub.crt,hub.key} 放入 Hub 宿主机的 deploy/certs/hub/
#    严禁将 certs/ca/（含 ca.key）或 certs/agents/ 放进容器宿主机！
cp deploy/config/hub.example.yaml deploy/config/hub.yaml
# 2. 编辑 deploy/config/hub.yaml，替换 api_keys、agent_tokens（openssl rand -hex 24/32）
#    确认 dev_mode: false 且所有 4 类 Runbook 保持 requires_user_approval: true
# 3. 绑定内网管理网卡 IP 并以单 worker 启动
OPS_HUB_BIND_IP=10.10.20.100 docker compose -f deploy/docker/docker-compose.yml up -d --build
```

> **【强制部署约束：单 Worker 模式与 SQLite WAL 原子性】**
> Ops-MCP Hub 必须始终以 **单进程单 Worker（`workers=1`，即默认 `python3 -m hub.main`）** 模式运行，严禁配置 Uvicorn/Gunicorn 多 worker（`--workers > 1`）：
> 1. **SQLite WAL 审计哈希链原子性**：防篡改审计日志表在写入每条记录时需原子读取上一条 `entry_hash` 计算新哈希链；在 SQLite WAL 模式下，多进程并发写不仅会引发 `SQLITE_BUSY` 锁竞争，还可能破坏应用层进程内串行锁对哈希链连续性的保证。
> 2. **进程内 Agent 长连接池**：端侧 Agent 的反向 WebSocket 连接句柄与会话状态保存在 Hub 进程内存中，多 worker 会导致请求落到未持有该主机 WebSocket 连接的进程上。

---

## 四、12 个 MCP 工具速查表与安全架构基线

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
| 受控自愈 | `propose_network_repair` | 中危提案 | 提交预定义内网修复提案（`flush_dns` / `reset_proxy` / `remap_share`），审批后执行 |
| 受控自愈 | `propose_clear_client_cache` | 中危提案 | 提交白名单桌面客户端缓存清理提案，支持保留登录态，审批后执行 |
| 受控自愈 | `propose_collect_diag_bundle` | 低危提案 | 提交只读脱敏诊断包打包采集提案，审批后执行 |

### 安全架构与四道安全红线

1. **零任意 Shell 与强白名单**：端侧 Agent 不暴露 `cmd.exe`、`powershell.exe` 或 `/bin/sh` 任意命令执行接口。所有日志路径、配置键、可重启服务与可清理缓存目录均必须在端侧 `agent.yaml` 与 Hub 侧 `hub.yaml` 双重显式登记，严防路径穿越；且二进制下发前强制经 Authenticode 签名与发布者指纹校验。
2. **双向 mTLS + 主机独立 `agent_token` + 终端用户限时授权**：生产环境强制使用 `wss://` 与双向 mTLS（证书 `CN` 与 `host_id` 绑定），并叠加每台主机独立的 `agent_token` 校验；容器仅挂载 `certs/hub/` 三个文件（绝不挂载 `ca.key` 或其他终端私钥）。即便已建连，运维操作仍需终端用户在本机 `127.0.0.1:19876` 开启限时会话（默认 15 分钟，可随时吊销）。
3. **读写分离、全量变更审批与控制台登录/CSRF 防护**：
   - 大模型只能直接调用 8 个只读诊断工具；涉及端侧执行的 4 个自愈 Runbook（`restart_service`、`network_repair`、`clear_client_cache`、`collect_diag_bundle`）在 `hub.example.yaml` 中统一配置 `requires_user_approval: true`，必须经 `it_admin` 在 Web 控制台核对并批准后方可下发。
   - **Web 控制台登录认证与 CSRF 防护**：生产环境关闭 `dev_mode` 后，管理员须在控制台登录页通过 RBAC API Key 完成登录，由 Hub 签发带 `HttpOnly`、`SameSite=Strict`（HTTPS 下含 `Secure`）属性的会话 Cookie，前端严禁在静态资源或 URL 中硬编码明文密钥；所有状态变更类 API（如审批/驳回提案、触发授权、登出等 `POST`/`PUT`/`DELETE` 请求）均须校验与会话绑定的 **CSRF Token** 请求头（如 `X-CSRF-Token`），阻断跨站请求伪造攻击。
4. **全链路脱敏与防篡改审计**：所有返回给私有模型的日志、配置与 OCR 文本均经过 `hub/redactor.py` 强制脱敏（抹除密码、Token、连接串、手机号、身份证号等），所有工具调用、审批决策与执行结果均写入单 worker 托管的 SQLite WAL 哈希链审计库，支持通过 `/api/audit/verify` 随时核验完整性。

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

python3 llm-client/ops_copilot.py --hub-api-key "$OPS_HUB_API_KEY"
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
