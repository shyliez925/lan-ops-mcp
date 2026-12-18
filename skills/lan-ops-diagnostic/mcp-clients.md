# 外部 Agent 通过 MCP + Skill 主动接入指南

中心 **Ops-MCP Hub** 暴露标准 Streamable HTTP MCP 端点（`POST /mcp`），支持任意兼容 MCP 协议的外部 Agent 在内网直接接入，配合同目录下的 `SKILL.md` 即可按统一 SOP 主动诊断已纳管终端。

## 前置准备

1. 在 Hub 的 `hub.yaml`（或 `OPS_HUB_API_KEYS`）中为外部 Agent 分配独立的 `mcp_client` 角色 API Key（切勿分配 `it_admin`，确保外部 Agent 只能只读取证与提交提案，无法越权自批）。
2. 确保外部 Agent 所在机器可访问内网 Hub 地址（如 `https://ops-hub.corp.local:8443/mcp`）。

## 1. Claude Code 接入示例

```bash
claude mcp add --transport http lan-ops-hub https://ops-hub.corp.local:8443/mcp \
  --header "X-API-Key: <your-mcp-client-api-key>"
```

将 `skills/lan-ops-diagnostic/` 目录复制到项目的 `.claude/skills/` 或用户级 `~/.claude/skills/` 下，即可在对话中直接说：

> 用 lan-ops-diagnostic 查一下 3 号车间计量电脑刚才 ERP 报什么错，先截个图看看。

## 2. Gemini CLI / Antigravity / Cursor 通用 MCP 配置

在客户端的 MCP 配置文件（如 `mcp.json` / `settings.json`）中加入：

```json
{
  "mcpServers": {
    "lan-ops-hub": {
      "url": "https://ops-hub.corp.local:8443/mcp",
      "headers": {
        "X-API-Key": "<your-mcp-client-api-key>"
      }
    }
  }
}
```

将 `skills/lan-ops-diagnostic/SKILL.md` 导入对应客户端的 Skills / Rules 目录即可生效。

## 3. 自研 Agent / Dify / 本地 Copilot 接入

- 直接使用仓库自带的 `llm-client/ops_copilot.py` 对接内网 vLLM / SGLang / Ollama 多模态模型：
  ```bash
  OPS_HUB_API_KEY=<your-mcp-client-api-key> \
  python3 llm-client/ops_copilot.py \
    --hub-url https://ops-hub.corp.local:8443 \
    --hub-ca-cert deploy/certs/hub/ca.crt \
    --llm-base-url http://10.10.20.200:8000/v1 \
    --model Qwen2.5-VL-32B-Instruct
  ```
- 若使用 Dify、LangGraph 等编排平台，直接添加 HTTP MCP Server（URL 指向 `/mcp`，Header 携带 `X-API-Key`），并将 `SKILL.md` 核心内容填入 System Prompt 即可。
