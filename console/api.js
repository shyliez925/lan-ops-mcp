/**
 * LAN-Ops MCP 控制台 API 客户端（纯原生 ES Module，零外部依赖）
 * 调用同源 Hub FastAPI 接口与 JSON-RPC 2.0 /mcp 端点。
 */

let rpcIdCounter = 1;

async function requestJson(url, options = {}) {
  const response = await fetch(url, {
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json",
      ...(options.headers || {}),
    },
    ...options,
  });

  const text = await response.text();
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { raw: text };
    }
  }

  if (!response.ok) {
    const detail =
      (data && (data.detail || data.message || data.error?.message || data.error)) ||
      `HTTP ${response.status} ${response.statusText}`;
    throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
  }

  return data;
}

/**
 * 兼容数组或包裹对象 ({ hosts: [...] } / { items: [...] } / { data: [...] })
 */
function extractArray(payload, keys = []) {
  if (Array.isArray(payload)) return payload;
  if (payload && typeof payload === "object") {
    for (const k of keys) {
      if (Array.isArray(payload[k])) return payload[k];
    }
    for (const k of ["items", "data", "results"]) {
      if (Array.isArray(payload[k])) return payload[k];
    }
  }
  return [];
}

/**
 * 1. 获取在线终端列表
 */
export async function fetchHosts() {
  const payload = await requestJson("/api/hosts");
  return extractArray(payload, ["hosts", "endpoints", "nodes"]);
}

/**
 * 模拟员工授权（15 分钟窗口，测试用）
 */
export async function demoAuthorizeHost(hostId, durationMinutes = 15) {
  return requestJson(`/api/hosts/${encodeURIComponent(hostId)}/demo-authorize`, {
    method: "POST",
    body: JSON.stringify({ duration_minutes: durationMinutes }),
  });
}

/**
 * 2. 获取 AI 剧本提案队列
 */
export async function fetchProposals() {
  const payload = await requestJson("/api/proposals");
  return extractArray(payload, ["proposals"]);
}

/**
 * 批准执行提案
 */
export async function approveProposal(proposalId, comment = "") {
  return requestJson(`/api/proposals/${encodeURIComponent(proposalId)}/approve`, {
    method: "POST",
    body: JSON.stringify({
      approver: "it-admin-console",
      comment: comment || "控制台人工复核通过",
    }),
  });
}

/**
 * 驳回提案
 */
export async function rejectProposal(proposalId, reason = "") {
  return requestJson(`/api/proposals/${encodeURIComponent(proposalId)}/reject`, {
    method: "POST",
    body: JSON.stringify({
      approver: "it-admin-console",
      reason: reason || "管理员驳回该变更提案",
    }),
  });
}

/**
 * 3. 获取全量审计日志
 */
export async function fetchAuditLogs() {
  const payload = await requestJson("/api/audit");
  return extractArray(payload, ["logs", "entries", "audit_logs", "records"]);
}

/**
 * 一键校验 SHA-256 哈希链完整性
 */
export async function verifyAuditChain() {
  return requestJson("/api/audit/verify");
}

/**
 * 4. MCP JSON-RPC 2.0 通用调用 (POST /mcp)
 */
export async function callMcpRpc(method, params = {}) {
  const reqBody = {
    jsonrpc: "2.0",
    id: rpcIdCounter++,
    method,
    params,
  };
  const resp = await requestJson("/mcp", {
    method: "POST",
    body: JSON.stringify(reqBody),
  });
  if (resp && resp.error) {
    const errMsg = resp.error.message || JSON.stringify(resp.error);
    throw new Error(`MCP 错误 (${resp.error.code ?? "RPC"}): ${errMsg}`);
  }
  return { request: reqBody, response: resp };
}

export async function mcpInitialize() {
  return callMcpRpc("initialize", {
    protocolVersion: "2024-11-05",
    capabilities: {},
    clientInfo: {
      name: "lan-ops-console-workbench",
      version: "1.0.0",
    },
  });
}

export async function mcpListTools() {
  const { request, response } = await callMcpRpc("tools/list", {});
  const tools = response?.result?.tools || response?.tools || [];
  return { request, response, tools };
}

export async function mcpCallTool(name, args = {}) {
  return callMcpRpc("tools/call", {
    name,
    arguments: args,
  });
}
