import {
  fetchAuthMe,
  loginWithApiKey,
  logoutSession,
  setUnauthorizedHandler,
  fetchHosts,
  demoAuthorizeHost,
  fetchProposals,
  approveProposal,
  rejectProposal,
  fetchAuditLogs,
  verifyAuditChain,
  mcpInitialize,
  mcpListTools,
  mcpCallTool,
} from "./api.js";

const state = {
  auth: {
    authenticated: false,
    name: null,
    role: null,
    dev_mode: false,
  },
  hosts: [],
  proposals: [],
  auditLogs: [],
  mcpTools: [],
  mcpInitialized: false,
  proposalFilter: "pending",
  hostQuery: "",
  auditQuery: "",
  auditStatusFilter: "all",
  lastChainVerify: null,
  lastRpcPayload: null,
  wbHistory: [],
  autoRefresh: true,
  refreshTimer: null,
  countdownTimer: null,
};

/* ---------- 工具函数 ---------- */

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatTime(ts) {
  if (!ts) return "--";
  const d = typeof ts === "number" ? new Date(ts < 1e12 ? ts * 1000 : ts) : new Date(ts);
  if (Number.isNaN(d.getTime())) return String(ts);
  return d.toLocaleString("zh-CN", {
    hour12: false,
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function formatDuration(seconds) {
  const s = Math.max(0, Math.floor(seconds));
  const mm = String(Math.floor(s / 60)).padStart(2, "0");
  const ss = String(s % 60).padStart(2, "0");
  return `${mm}:${ss}`;
}

function computeRemainingSeconds(host) {
  const now = Date.now();
  const expiresAt =
    host.authorized_until ||
    host.auth_expires_at ||
    host.consent_expires_at ||
    host.expires_at;

  if (expiresAt) {
    const ms =
      typeof expiresAt === "number"
        ? expiresAt < 1e12
          ? expiresAt * 1000
          : expiresAt
        : Date.parse(expiresAt);
    if (!Number.isNaN(ms)) {
      return Math.max(0, Math.floor((ms - now) / 1000));
    }
  }

  if (typeof host._localExpireMs === "number") {
    return Math.max(0, Math.floor((host._localExpireMs - now) / 1000));
  }

  const rawRem =
    host.auth_remaining_seconds ??
    host.remaining_seconds ??
    host.consent_ttl_seconds;
  if (typeof rawRem === "number" && rawRem > 0) {
    return Math.floor(rawRem);
  }
  return 0;
}

function normalizeHost(raw) {
  const hostId = raw.host_id || raw.id || raw.hostname || "unknown-host";
  const rem =
    raw.auth_remaining_seconds ??
    raw.remaining_seconds ??
    raw.consent_ttl_seconds;
  const localExpireMs =
    typeof rem === "number" && rem > 0 ? Date.now() + rem * 1000 : null;

  return {
    ...raw,
    host_id: hostId,
    hostname: raw.hostname || hostId,
    department: raw.department || raw.dept || "未分配部门",
    os: raw.os || raw.os_version || raw.platform || "Unknown OS",
    online: raw.online !== undefined ? Boolean(raw.online) : raw.status !== "offline",
    authorized:
      Boolean(raw.authorized) ||
      Boolean(raw.is_authorized) ||
      raw.auth_status === "authorized" ||
      (typeof rem === "number" && rem > 0),
    _localExpireMs: localExpireMs,
  };
}

function normalizeProposal(raw) {
  const statusRaw = String(raw.status || "pending").toLowerCase();
  return {
    ...raw,
    id: raw.id || raw.proposal_id || "",
    host_id: raw.host_id || raw.target_host || raw.host || "--",
    action_id: raw.action_id || raw.playbook_id || raw.tool_name || raw.action || "--",
    params: raw.params ?? raw.arguments ?? raw.parameters ?? {},
    reason: raw.reason || raw.diagnosis || raw.ai_reason || raw.description || "未提供诊断说明",
    status: statusRaw,
    high_risk: Boolean(raw.high_risk),
    created_at: raw.created_at || raw.timestamp || raw.submitted_at,
    proposer: raw.proposer || raw.model || raw.actor || "AI Copilot",
    receipt: raw.receipt ?? raw.execution_receipt ?? raw.execution_result ?? raw.result ?? null,
    reject_reason: raw.reject_reason || raw.comment || "",
  };
}

function normalizeAudit(raw) {
  const statusRaw = String(raw.status || raw.result_status || raw.outcome || "ok").toLowerCase();
  return {
    ...raw,
    timestamp: raw.timestamp || raw.created_at || raw.time,
    actor: raw.actor || raw.operator || raw.model || raw.caller || "system",
    host_id: raw.host_id || raw.target_host || raw.host || "--",
    tool_name: raw.tool_name || raw.action || raw.method || "--",
    redaction_count: Number(raw.redaction_count ?? raw.redactions ?? raw.masked_count ?? 0),
    status: statusRaw,
    hash: raw.hash || raw.entry_hash || raw.sha256 || raw.digest || "",
  };
}

function showToast(message, type = "info") {
  const container = document.getElementById("toastContainer");
  const el = document.createElement("div");
  el.className = `toast ${type === "success" ? "toast-success" : type === "error" ? "toast-error" : ""}`;
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => {
    el.remove();
  }, 3600);
}

function setHubConnection(connected, message) {
  const dot = document.getElementById("hubStatusDot");
  const text = document.getElementById("hubStatusText");
  dot.className = `status-dot ${connected ? "online" : "offline"}`;
  text.textContent = message || (connected ? "Hub 已连接" : "Hub 连接异常");
}

/* ---------- 认证状态与登录面板 ---------- */

function setAuthState(payload) {
  if (payload && payload.authenticated !== false && payload.name) {
    state.auth = {
      authenticated: true,
      name: String(payload.name),
      role: String(payload.role || "unknown"),
      dev_mode: payload.dev_mode === true,
    };
  } else {
    state.auth = {
      authenticated: false,
      name: null,
      role: null,
      dev_mode: Boolean(payload && payload.dev_mode === true),
    };
  }
  renderAuthIdentity();
}

function renderAuthIdentity() {
  const nameEl = document.getElementById("authUserName");
  const roleEl = document.getElementById("authUserRole");
  const devBadge = document.getElementById("authDevModeBadge");
  const btnOpenLogin = document.getElementById("btnOpenLogin");
  const btnLogout = document.getElementById("btnLogout");

  if (state.auth.authenticated) {
    nameEl.textContent = state.auth.name || "已认证用户";
    roleEl.textContent = state.auth.role || "unknown";
    roleEl.className = `badge ${state.auth.role === "it_admin" ? "badge-teal" : "badge-info"}`;
    devBadge.classList.toggle("hidden", state.auth.dev_mode !== true);
    btnOpenLogin.classList.add("hidden");
    btnLogout.classList.remove("hidden");
  } else {
    nameEl.textContent = "未登录";
    roleEl.textContent = "--";
    roleEl.className = "badge badge-neutral";
    devBadge.classList.add("hidden");
    btnOpenLogin.classList.remove("hidden");
    btnLogout.classList.add("hidden");
  }
}

function showAuthModal(errorMessage = "") {
  const modal = document.getElementById("authModal");
  const errBanner = document.getElementById("authErrorBanner");
  const input = document.getElementById("authApiKeyInput");

  if (errorMessage) {
    errBanner.textContent = errorMessage;
    errBanner.classList.remove("hidden");
  } else {
    errBanner.textContent = "";
    errBanner.classList.add("hidden");
  }

  modal.classList.remove("hidden");
  setTimeout(() => {
    input.focus();
  }, 30);
}

function hideAuthModal() {
  const modal = document.getElementById("authModal");
  const errBanner = document.getElementById("authErrorBanner");
  const input = document.getElementById("authApiKeyInput");
  modal.classList.add("hidden");
  errBanner.textContent = "";
  errBanner.classList.add("hidden");
  input.value = "";
}

function handleUnauthorized(err) {
  setAuthState(null);
  setHubConnection(false, "未认证 · 请登录");
  showAuthModal(err?.message || "登录会话已失效或未认证，请输入管理员 API Key 重新登录。");
}

async function checkAuthStatus() {
  try {
    const me = await fetchAuthMe();
    if (me && me.authenticated !== false && me.name) {
      setAuthState(me);
      hideAuthModal();
      return true;
    }
    setAuthState(me);
    setHubConnection(false, "未认证 · 请登录");
    showAuthModal("");
    return false;
  } catch (err) {
    setAuthState(null);
    setHubConnection(false, err.status === 401 ? "未认证 · 请登录" : "Hub 连接异常");
    showAuthModal(err.status === 401 ? "" : `认证状态检查失败：${err.message}`);
    return false;
  }
}

/* ---------- 渲染模块 ---------- */

function updateKpis() {
  const onlineHosts = state.hosts.filter((h) => h.online);
  const authHosts = state.hosts.filter((h) => h.authorized && computeRemainingSeconds(h) > 0);
  const pendingProposals = state.proposals.filter((p) => p.status === "pending");
  const totalRedactions = state.auditLogs.reduce((acc, row) => acc + (row.redaction_count || 0), 0);

  document.getElementById("kpiHostsOnline").textContent = String(onlineHosts.length);
  document.getElementById("kpiHostsAuth").textContent = `已授权: ${authHosts.length} / ${state.hosts.length} 台`;

  document.getElementById("kpiPendingProposals").textContent = String(pendingProposals.length);
  document.getElementById("kpiTotalProposals").textContent = `累计提案: ${state.proposals.length} 条`;

  document.getElementById("kpiAuditTotal").textContent = String(state.auditLogs.length);
  document.getElementById("kpiRedactionsTotal").textContent = `累计脱敏字段: ${totalRedactions} 次`;

  document.getElementById("badgePendingCount").textContent = String(pendingProposals.length);
  document.getElementById("badgeHostsCount").textContent = String(state.hosts.length);
}

function renderHosts() {
  const tbody = document.getElementById("hostsTableBody");
  const q = state.hostQuery.trim().toLowerCase();
  const filtered = state.hosts.filter((h) => {
    if (!q) return true;
    return (
      h.host_id.toLowerCase().includes(q) ||
      h.hostname.toLowerCase().includes(q) ||
      h.department.toLowerCase().includes(q) ||
      h.os.toLowerCase().includes(q)
    );
  });

  if (filtered.length === 0) {
    tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">暂无匹配的在线终端</td></tr>`;
    syncWorkbenchHostSelect();
    return;
  }

  const isDevMode = state.auth.dev_mode === true;

  tbody.innerHTML = filtered
    .map((h) => {
      const rem = computeRemainingSeconds(h);
      const isAuthActive = h.authorized && rem > 0;
      const expiringSoon = isAuthActive && rem <= 120;

      const onlineBadge = h.online
        ? `<span class="badge badge-success">● 在线</span>`
        : `<span class="badge badge-neutral">○ 离线</span>`;

      const authCell = isAuthActive
        ? `<span class="badge badge-teal">已授权</span>
           <span class="countdown-chip ${expiringSoon ? "expiring" : ""}" data-countdown-host="${escapeHtml(h.host_id)}">${formatDuration(rem)}</span>`
        : `<span class="badge badge-warning">未授权 / 已过期</span>`;

      const actionCell = isDevMode
        ? `<button
            class="btn btn-primary btn-sm"
            type="button"
            data-action="demo-auth"
            data-host-id="${escapeHtml(h.host_id)}"
          >
            模拟员工授权（测试用）
          </button>`
        : `<span class="muted-text">由终端员工本地授权</span>`;

      return `
        <tr>
          <td>
            <div class="host-id-main">${escapeHtml(h.host_id)}</div>
            <div class="host-sub">${escapeHtml(h.ip || h.hostname)}</div>
          </td>
          <td>${escapeHtml(h.department)}</td>
          <td>${escapeHtml(h.os)}</td>
          <td>${onlineBadge}</td>
          <td>${authCell}</td>
          <td>${actionCell}</td>
        </tr>
      `;
    })
    .join("");

  syncWorkbenchHostSelect();
}

function syncWorkbenchHostSelect() {
  const select = document.getElementById("wbTargetHost");
  const prev = select.value;
  if (state.hosts.length === 0) {
    select.innerHTML = `<option value="">暂无在线主机（可手动在 JSON 中填写）</option>`;
    return;
  }
  select.innerHTML = state.hosts
    .map((h) => {
      const rem = computeRemainingSeconds(h);
      const tag = h.authorized && rem > 0 ? "已授权" : "未授权";
      return `<option value="${escapeHtml(h.host_id)}">${escapeHtml(h.host_id)} (${escapeHtml(h.department)} · ${tag})</option>`;
    })
    .join("");
  if (prev && state.hosts.some((h) => h.host_id === prev)) {
    select.value = prev;
  }
}

function tickCountdowns() {
  const els = document.querySelectorAll("[data-countdown-host]");
  if (!els.length) return;
  let needRerender = false;
  els.forEach((el) => {
    const hostId = el.getAttribute("data-countdown-host");
    const host = state.hosts.find((h) => h.host_id === hostId);
    if (!host) return;
    const rem = computeRemainingSeconds(host);
    if (rem <= 0) {
      host.authorized = false;
      needRerender = true;
    } else {
      el.textContent = formatDuration(rem);
      el.classList.toggle("expiring", rem <= 120);
    }
  });
  if (needRerender) {
    renderHosts();
    updateKpis();
  }
}

function getProposalStatusMeta(status) {
  switch (status) {
    case "pending":
      return { label: "待审批", cls: "badge-info" };
    case "approved":
      return { label: "已批准", cls: "badge-success" };
    case "executed":
    case "completed":
    case "succeeded":
      return { label: "已批准并执行", cls: "badge-success" };
    case "rejected":
      return { label: "已驳回", cls: "badge-danger" };
    case "failed":
    case "error":
      return { label: "执行失败", cls: "badge-danger" };
    default:
      return { label: status, cls: "badge-neutral" };
  }
}

function renderProposals() {
  const container = document.getElementById("proposalsList");
  const filter = state.proposalFilter;

  const filtered = state.proposals.filter((p) => {
    if (filter === "all") return true;
    if (filter === "approved") {
      return ["approved", "executed", "completed", "succeeded"].includes(p.status);
    }
    if (filter === "rejected") {
      return ["rejected", "failed", "error"].includes(p.status);
    }
    return p.status === filter;
  });

  if (filtered.length === 0) {
    container.innerHTML = `<div class="empty-state">当前筛选条件下暂无 AI 剧本提案。</div>`;
    return;
  }

  container.innerHTML = filtered
    .map((p) => {
      const meta = getProposalStatusMeta(p.status);
      const paramsPretty = JSON.stringify(p.params, null, 2);
      const isPending = p.status === "pending";
      const isHighRisk = p.high_risk === true;

      let receiptHtml = "";
      if (p.receipt !== null && p.receipt !== undefined && p.receipt !== "") {
        const receiptText =
          typeof p.receipt === "string" ? p.receipt : JSON.stringify(p.receipt, null, 2);
        const isErr = ["failed", "error", "rejected"].includes(p.status);
        receiptHtml = `
          <div class="receipt-box ${isErr ? "receipt-error" : ""}">
            <div class="info-block-label">执行回执 / 审批结果</div>
            <pre>${escapeHtml(receiptText)}</pre>
          </div>
        `;
      } else if (p.status === "rejected" && p.reject_reason) {
        receiptHtml = `
          <div class="receipt-box receipt-error">
            <div class="info-block-label">驳回理由</div>
            <pre>${escapeHtml(p.reject_reason)}</pre>
          </div>
        `;
      }

      const highRiskBadge = isHighRisk
        ? `<span class="badge badge-danger">高危提案 · 需终端同意</span>`
        : "";

      const highRiskCheckboxHtml =
        isPending && isHighRisk
          ? `
            <label class="high-risk-confirm" for="user-approved-${escapeHtml(p.id)}">
              <input
                type="checkbox"
                id="user-approved-${escapeHtml(p.id)}"
                data-user-approved-for="${escapeHtml(p.id)}"
              />
              <span>已核验终端用户同意 (<code>user_approved</code>)</span>
            </label>
          `
          : "";

      const actionsHtml = isPending
        ? `
          <div class="proposal-actions-bar">
            ${highRiskCheckboxHtml}
            <input
              type="text"
              class="input-field proposal-comment-input"
              id="comment-${escapeHtml(p.id)}"
              placeholder="可选：填写审批备注或驳回理由..."
            />
            <div class="proposal-btn-group">
              <button
                class="btn btn-danger"
                type="button"
                data-action="reject-proposal"
                data-proposal-id="${escapeHtml(p.id)}"
              >
                驳回
              </button>
              <button
                class="btn btn-primary"
                type="button"
                data-action="approve-proposal"
                data-proposal-id="${escapeHtml(p.id)}"
              >
                批准执行
              </button>
            </div>
          </div>
        `
        : "";

      return `
        <article class="proposal-card status-${escapeHtml(p.status)}">
          <div class="proposal-top">
            <div>
              <div class="proposal-title-row">
                <span class="badge ${meta.cls}">${escapeHtml(meta.label)}</span>
                <span class="proposal-action-id">${escapeHtml(p.action_id)}</span>
                <span class="badge badge-teal">目标主机: ${escapeHtml(p.host_id)}</span>
                ${highRiskBadge}
              </div>
              <div class="proposal-meta">
                提案 ID: <code>${escapeHtml(p.id)}</code> · 提交者: ${escapeHtml(p.proposer)} · 时间: ${escapeHtml(formatTime(p.created_at))}
              </div>
            </div>
          </div>

          <div class="proposal-body-grid">
            <div>
              <div class="info-block-label">AI 诊断原因</div>
              <div class="reason-box">${escapeHtml(p.reason)}</div>
            </div>
            <div>
              <div class="info-block-label">白名单参数 JSON</div>
              <pre class="code-block">${escapeHtml(paramsPretty)}</pre>
            </div>
          </div>

          ${actionsHtml}
          ${receiptHtml}
        </article>
      `;
    })
    .join("");
}

function renderAuditLogs() {
  const tbody = document.getElementById("auditTableBody");
  const q = state.auditQuery.trim().toLowerCase();
  const statusFilter = state.auditStatusFilter;

  const filtered = state.auditLogs.filter((row) => {
    const isOk = ["ok", "success", "succeeded", "approved", "executed", "allowed"].includes(row.status);
    if (statusFilter === "success" && !isOk) return false;
    if (statusFilter === "error" && isOk) return false;
    if (!q) return true;
    return (
      row.actor.toLowerCase().includes(q) ||
      row.host_id.toLowerCase().includes(q) ||
      row.tool_name.toLowerCase().includes(q) ||
      row.hash.toLowerCase().includes(q)
    );
  });

  if (filtered.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">暂无匹配的审计记录</td></tr>`;
    return;
  }

  tbody.innerHTML = filtered
    .map((row) => {
      const isOk = ["ok", "success", "succeeded", "approved", "executed", "allowed"].includes(row.status);
      const statusBadge = isOk
        ? `<span class="badge badge-success">${escapeHtml(row.status)}</span>`
        : `<span class="badge badge-danger">${escapeHtml(row.status)}</span>`;

      const redactionBadge =
        row.redaction_count > 0
          ? `<span class="badge badge-warning">${row.redaction_count} 次</span>`
          : `<span class="badge badge-neutral">0</span>`;

      const shortHash = row.hash ? `${row.hash.slice(0, 12)}…${row.hash.slice(-6)}` : "--";

      return `
        <tr>
          <td class="nowrap-cell">${escapeHtml(formatTime(row.timestamp))}</td>
          <td>${escapeHtml(row.actor)}</td>
          <td><code>${escapeHtml(row.host_id)}</code></td>
          <td><code>${escapeHtml(row.tool_name)}</code></td>
          <td>${redactionBadge}</td>
          <td>${statusBadge}</td>
          <td>
            <button
              class="hash-chip"
              type="button"
              title="点击复制完整 SHA-256: ${escapeHtml(row.hash)}"
              data-copy-hash="${escapeHtml(row.hash)}"
            >
              ${escapeHtml(shortHash)}
            </button>
          </td>
        </tr>
      `;
    })
    .join("");
}

function renderChainVerification(result) {
  state.lastChainVerify = result;
  const valid = Boolean(result.valid ?? result.ok ?? result.verified ?? result.intact);
  const checked = result.checked ?? result.total ?? result.count ?? state.auditLogs.length;
  const detailMsg =
    result.message ||
    result.detail ||
    (valid
      ? `SHA-256 哈希链校验通过，共验证 ${checked} 条审计记录，无篡改痕迹。`
      : `检测到哈希链断裂或篡改！异常位置：${result.broken_at ?? result.failed_index ?? "未知"}`);

  const badge = document.getElementById("auditVerifyBadge");
  badge.className = `badge ${valid ? "badge-success" : "badge-danger"}`;
  badge.textContent = valid ? `✓ 完整 (${checked} 条)` : "✕ 哈希链异常";

  const kpiStatus = document.getElementById("kpiChainStatus");
  kpiStatus.textContent = valid ? "✓ 完整可信" : "✕ 校验失败";
  kpiStatus.classList.toggle("text-success", valid);
  kpiStatus.classList.toggle("text-danger", !valid);
  document.getElementById("kpiChainMeta").textContent = valid
    ? `已校验 ${checked} 条 · ${formatTime(Date.now())}`
    : detailMsg;

  const banner = document.getElementById("auditVerifyDetail");
  banner.className = `banner ${valid ? "banner-success" : "banner-danger"}`;
  banner.textContent = detailMsg;
}

/* ---------- AI 排障工作台 (MCP) ---------- */

function buildArgsTemplateFromSchema(tool, selectedHostId) {
  const schema = tool?.inputSchema || tool?.input_schema || {};
  const props = schema.properties || {};
  const args = {};
  for (const [key, def] of Object.entries(props)) {
    if (key === "host_id" || key === "target_host" || key === "host") {
      args[key] = selectedHostId || (state.hosts[0]?.host_id ?? "host-01");
    } else if (def.default !== undefined) {
      args[key] = def.default;
    } else if (def.type === "integer" || def.type === "number") {
      args[key] = 10;
    } else if (def.type === "boolean") {
      args[key] = false;
    } else if (def.type === "array") {
      args[key] = [];
    } else if (def.type === "object") {
      args[key] = {};
    } else {
      args[key] = "";
    }
  }
  return args;
}

function renderMcpToolSelector() {
  const select = document.getElementById("wbToolSelect");
  const countBadge = document.getElementById("mcpToolCountBadge");
  countBadge.textContent = `${state.mcpTools.length} 个工具`;

  if (state.mcpTools.length === 0) {
    select.innerHTML = `<option value="">未获取到 MCP 工具</option>`;
    return;
  }

  select.innerHTML = state.mcpTools
    .map((t) => `<option value="${escapeHtml(t.name)}">${escapeHtml(t.name)}</option>`)
    .join("");

  updateSelectedToolMeta();
}

function updateSelectedToolMeta() {
  const select = document.getElementById("wbToolSelect");
  const descEl = document.getElementById("wbToolDesc");
  const argsEl = document.getElementById("wbToolArgs");
  const hostId = document.getElementById("wbTargetHost").value;

  const tool = state.mcpTools.find((t) => t.name === select.value);
  if (!tool) {
    descEl.textContent = "选择工具后将自动填充参数模板。";
    return;
  }

  descEl.textContent = tool.description || "无工具描述";
  const template = buildArgsTemplateFromSchema(tool, hostId);
  argsEl.value = JSON.stringify(template, null, 2);
}

function extractMcpText(rpcResponse) {
  const result = rpcResponse?.result ?? rpcResponse;
  if (!result) return "";
  if (Array.isArray(result.content)) {
    return result.content
      .map((item) => (typeof item === "string" ? item : item.text ?? JSON.stringify(item, null, 2)))
      .join("\n");
  }
  return typeof result === "string" ? result : JSON.stringify(result, null, 2);
}

function highlightRedactedText(rawText) {
  const safe = escapeHtml(rawText);
  return safe.replace(/(\[REDACTED[^\]]*\])/g, `<span class="redacted-token">$1</span>`);
}

function renderWorkbenchOutput(toolName, rpcExchange) {
  state.lastRpcPayload = rpcExchange;
  const text = extractMcpText(rpcExchange.response);
  const hasUntrusted =
    text.includes("<UNTRUSTED_ENDPOINT_DATA>") || text.includes("[REDACTED");

  document.getElementById("wbLastToolTag").textContent = toolName;
  document.getElementById("wbRedactionNotice").classList.toggle("hidden", !hasUntrusted);

  // 检查是否生成了提案
  const proposalBanner = document.getElementById("wbProposalBanner");
  const isProposal = toolName.startsWith("propose_") || /proposal_id/i.test(text);
  if (isProposal) {
    document.getElementById("wbProposalBannerText").textContent =
      `工具 ${toolName} 已生成待审批提案，请前往“待审批提案队列”人工复核。`;
    proposalBanner.classList.remove("hidden");
  } else {
    proposalBanner.classList.add("hidden");
  }

  state.wbHistory.unshift({
    time: formatTime(Date.now()),
    toolName,
    text,
    isError: Boolean(rpcExchange.response?.result?.isError),
  });
  if (state.wbHistory.length > 12) state.wbHistory.pop();

  const container = document.getElementById("wbResultContainer");
  container.innerHTML = state.wbHistory
    .map(
      (item) => `
      <div class="trace-entry">
        <div class="trace-header">
          <span>工具: <code>${escapeHtml(item.toolName)}</code></span>
          <span>${escapeHtml(item.time)}</span>
        </div>
        <pre class="trace-content">${highlightRedactedText(item.text)}</pre>
      </div>
    `
    )
    .join("");

  const rawEl = document.getElementById("wbRawJson");
  rawEl.textContent = JSON.stringify(rpcExchange, null, 2);
}

async function ensureMcpToolsLoaded() {
  if (!state.mcpInitialized) {
    try {
      await mcpInitialize();
      state.mcpInitialized = true;
    } catch (err) {
      if (err.status === 401) throw err;
      // 部分简化版 Hub 可能直接支持 tools/list
    }
  }
  const { request, response, tools } = await mcpListTools();
  state.mcpTools = tools;
  renderMcpToolSelector();
  return { request, response, tools };
}

function resolveToolByIntent(text, tools) {
  const lower = text.toLowerCase();
  const findTool = (patterns) =>
    tools.find((t) => {
      const hay = `${t.name} ${t.description || ""}`.toLowerCase();
      return patterns.some((p) => hay.includes(p));
    });

  if (/清理|clean|临时|temp|提案|propose|修复|重启|restart/.test(lower)) {
    const t = findTool(["propose_clean", "propose_restart", "propose_"]);
    if (t) return t;
  }
  if (/进程|cpu|内存|top|process|卡顿/.test(lower)) {
    const t = findTool(["process", "top", "cpu", "mem"]);
    if (t) return t;
  }
  if (/磁盘|空间|disk|storage|df/.test(lower)) {
    const t = findTool(["disk", "storage", "filesystem"]);
    if (t) return t;
  }
  if (/网络|端口|dns|ping|net|port|连通/.test(lower)) {
    const t = findTool(["network", "net", "port", "dns", "ping"]);
    if (t) return t;
  }
  if (/日志|错误|log|event|journal/.test(lower)) {
    const t = findTool(["log", "event", "journal"]);
    if (t) return t;
  }
  return findTool(["sysinfo", "system", "host_info", "info", "status"]) || tools[0] || null;
}

/* ---------- 数据刷新 ---------- */

async function refreshAll({ silent = false } = {}) {
  if (!state.auth.authenticated) {
    if (!silent) {
      showAuthModal("请先使用管理员 API Key 登录控制台。");
    }
    return;
  }

  try {
    const [hostsRaw, proposalsRaw, auditRaw] = await Promise.all([
      fetchHosts(),
      fetchProposals(),
      fetchAuditLogs(),
    ]);

    state.hosts = hostsRaw.map(normalizeHost);
    state.proposals = proposalsRaw.map(normalizeProposal);
    state.auditLogs = auditRaw.map(normalizeAudit);

    setHubConnection(true, `Hub 已连接 · ${formatTime(Date.now())}`);
    updateKpis();
    renderHosts();
    renderProposals();
    renderAuditLogs();
  } catch (err) {
    if (err.status === 401) {
      return;
    }
    setHubConnection(false, "Hub 连接失败");
    if (!silent) {
      showToast(`刷新数据失败: ${err.message}`, "error");
    }
  }
}

/* ---------- 事件绑定 ---------- */

function switchTab(tabName) {
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    const active = btn.dataset.tab === tabName;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", String(active));
  });
  document.querySelectorAll(".panel").forEach((panel) => {
    panel.classList.toggle("active", panel.id === `panel-${tabName}`);
  });
  if (tabName === "workbench" && state.auth.authenticated && state.mcpTools.length === 0) {
    ensureMcpToolsLoaded().catch(() => {});
  }
}

function bindEvents() {
  // 管理员登录表单
  document.getElementById("authLoginForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const input = document.getElementById("authApiKeyInput");
    const submitBtn = document.getElementById("btnAuthSubmit");
    const errBanner = document.getElementById("authErrorBanner");
    const apiKey = input.value.trim();

    if (!apiKey) {
      errBanner.textContent = "请输入有效的 API Key。";
      errBanner.classList.remove("hidden");
      return;
    }

    submitBtn.disabled = true;
    errBanner.classList.add("hidden");
    try {
      const loginResp = await loginWithApiKey(apiKey);
      input.value = "";
      // 登录成功后以 /api/auth/me 为权威状态源同步 name / role / dev_mode / csrf_token
      let me = loginResp;
      try {
        me = await fetchAuthMe();
      } catch {
        // 若 /api/auth/me 暂不可用则回退使用 loginResp
      }
      setAuthState(me);
      hideAuthModal();
      showToast(`欢迎回来，${state.auth.name} (${state.auth.role})`, "success");
      await refreshAll({ silent: false });
    } catch (err) {
      errBanner.textContent = `认证失败：${err.message}`;
      errBanner.classList.remove("hidden");
      input.select();
    } finally {
      submitBtn.disabled = false;
    }
  });

  document.getElementById("btnOpenLogin").addEventListener("click", () => {
    showAuthModal("");
  });

  document.getElementById("btnLogout").addEventListener("click", async () => {
    try {
      await logoutSession();
    } catch {
      // 忽略网络错误，始终清理本地会话视图
    }
    setAuthState(null);
    state.hosts = [];
    state.proposals = [];
    state.auditLogs = [];
    state.mcpTools = [];
    state.mcpInitialized = false;
    state.wbHistory = [];
    updateKpis();
    renderHosts();
    renderProposals();
    renderAuditLogs();
    setHubConnection(false, "已退出登录");
    showToast("已安全退出控制台登录", "info");
    showAuthModal("");
  });

  // 标签切换
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  // 手动刷新 & 自动刷新开关
  document.getElementById("manualRefreshBtn").addEventListener("click", async () => {
    if (!state.auth.authenticated) {
      const ok = await checkAuthStatus();
      if (!ok) return;
    }
    await refreshAll({ silent: false });
  });
  document.getElementById("autoRefreshToggle").addEventListener("change", (e) => {
    state.autoRefresh = e.target.checked;
  });

  // 提案筛选
  document.getElementById("proposalFilterGroup").addEventListener("click", (e) => {
    const btn = e.target.closest(".seg-btn");
    if (!btn) return;
    state.proposalFilter = btn.dataset.filter;
    document.querySelectorAll("#proposalFilterGroup .seg-btn").forEach((b) => {
      b.classList.toggle("active", b === btn);
    });
    renderProposals();
  });

  // 提案批准与驳回（事件委托）
  document.getElementById("proposalsList").addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-action]");
    if (!btn) return;
    const action = btn.dataset.action;
    const id = btn.dataset.proposalId;
    const proposal = state.proposals.find((p) => p.id === id);
    const commentInput = document.getElementById(`comment-${id}`);
    const note = commentInput ? commentInput.value.trim() : "";

    let userApproved = false;
    if (action === "approve-proposal" && proposal?.high_risk === true) {
      const checkbox = document.getElementById(`user-approved-${id}`);
      if (!checkbox || !checkbox.checked) {
        showToast("高危提案须先勾选“已核验终端用户同意 (user_approved)”后再批准执行", "error");
        if (checkbox) checkbox.focus();
        return;
      }
      userApproved = true;
    }

    btn.disabled = true;
    try {
      if (action === "approve-proposal") {
        await approveProposal(id, note, userApproved);
        showToast(`提案 ${id} 已批准并下发执行`, "success");
      } else if (action === "reject-proposal") {
        await rejectProposal(id, note);
        showToast(`提案 ${id} 已驳回`, "info");
      }
      await refreshAll({ silent: true });
    } catch (err) {
      showToast(`审批操作失败: ${err.message}`, "error");
      btn.disabled = false;
    }
  });

  // 主机搜索 & 模拟员工授权（仅 dev_mode 允许）
  document.getElementById("hostSearchInput").addEventListener("input", (e) => {
    state.hostQuery = e.target.value;
    renderHosts();
  });

  document.getElementById("hostsTableBody").addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-action='demo-auth']");
    if (!btn) return;
    if (state.auth.dev_mode !== true) {
      showToast("生产模式已禁用模拟员工授权", "error");
      return;
    }
    const hostId = btn.dataset.hostId;
    btn.disabled = true;
    try {
      await demoAuthorizeHost(hostId, 15);
      showToast(`已为主机 ${hostId} 开启 15 分钟员工临时授权`, "success");
      await refreshAll({ silent: true });
    } catch (err) {
      showToast(`模拟授权失败: ${err.message}`, "error");
    } finally {
      btn.disabled = false;
    }
  });

  // 审计搜索、筛选、复制哈希、哈希链校验
  document.getElementById("auditSearchInput").addEventListener("input", (e) => {
    state.auditQuery = e.target.value;
    renderAuditLogs();
  });
  document.getElementById("auditStatusFilter").addEventListener("change", (e) => {
    state.auditStatusFilter = e.target.value;
    renderAuditLogs();
  });

  document.getElementById("auditTableBody").addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-copy-hash]");
    if (!btn) return;
    const fullHash = btn.dataset.copyHash;
    if (!fullHash) return;
    try {
      await navigator.clipboard.writeText(fullHash);
      showToast("已复制完整 SHA-256 哈希值", "success");
    } catch {
      showToast(`SHA-256: ${fullHash}`, "info");
    }
  });

  document.getElementById("btnVerifyChain").addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    btn.disabled = true;
    try {
      const res = await verifyAuditChain();
      renderChainVerification(res);
      showToast("SHA-256 哈希链校验完成", "success");
    } catch (err) {
      showToast(`哈希链校验失败: ${err.message}`, "error");
    } finally {
      btn.disabled = false;
    }
  });

  // AI 排障工作台
  document.getElementById("btnLoadMcpTools").addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    btn.disabled = true;
    try {
      const { request, response, tools } = await ensureMcpToolsLoaded();
      renderWorkbenchOutput("tools/list", { request, response });
      showToast(`已加载 ${tools.length} 个 MCP 工具`, "success");
    } catch (err) {
      showToast(`获取 MCP 工具列表失败: ${err.message}`, "error");
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("wbToolSelect").addEventListener("change", updateSelectedToolMeta);
  document.getElementById("wbTargetHost").addEventListener("change", updateSelectedToolMeta);

  document.getElementById("btnInvokeMcpTool").addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    const toolName = document.getElementById("wbToolSelect").value;
    if (!toolName) {
      showToast("请先选择要调用的 MCP 工具", "error");
      return;
    }
    let parsedArgs = {};
    try {
      parsedArgs = JSON.parse(document.getElementById("wbToolArgs").value || "{}");
    } catch (err) {
      showToast(`参数 JSON 格式无效: ${err.message}`, "error");
      return;
    }

    btn.disabled = true;
    try {
      const exchange = await mcpCallTool(toolName, parsedArgs);
      renderWorkbenchOutput(toolName, exchange);
      showToast(`已执行 MCP 工具 ${toolName}`, "success");
      refreshAll({ silent: true });
    } catch (err) {
      showToast(`MCP 调用失败: ${err.message}`, "error");
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("btnRunNlDiag").addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    const prompt = document.getElementById("wbPromptInput").value.trim();
    if (!prompt) {
      showToast("请输入排障指令，或点击下方快捷诊断模板", "error");
      return;
    }
    btn.disabled = true;
    try {
      if (state.mcpTools.length === 0) {
        await ensureMcpToolsLoaded();
      }
      const matched = resolveToolByIntent(prompt, state.mcpTools);
      if (!matched) {
        throw new Error("Hub 未暴露可用 MCP 工具");
      }
      const hostId = document.getElementById("wbTargetHost").value;
      const args = buildArgsTemplateFromSchema(matched, hostId);
      if ("reason" in args && !args.reason) {
        args.reason = prompt;
      }
      document.getElementById("wbToolSelect").value = matched.name;
      document.getElementById("wbToolArgs").value = JSON.stringify(args, null, 2);

      const exchange = await mcpCallTool(matched.name, args);
      renderWorkbenchOutput(matched.name, exchange);
      showToast(`智能路由已调用 ${matched.name}`, "success");
      refreshAll({ silent: true });
    } catch (err) {
      showToast(`智能诊断失败: ${err.message}`, "error");
    } finally {
      btn.disabled = false;
    }
  });

  document.querySelectorAll(".chip-btn[data-quick]").forEach((chip) => {
    chip.addEventListener("click", () => {
      const hostId = document.getElementById("wbTargetHost").value || "目标主机";
      const map = {
        sysinfo: `查看 ${hostId} 的系统概览与硬件状态`,
        processes: `排查 ${hostId} 当前 CPU 和内存占用最高的进程`,
        disk: `检查 ${hostId} 的磁盘空间使用率`,
        network: `诊断 ${hostId} 的网络连通性与监听端口`,
        logs: `采集 ${hostId} 最近的系统错误日志`,
      };
      document.getElementById("wbPromptInput").value = map[chip.dataset.quick] || "";
      document.getElementById("btnRunNlDiag").click();
    });
  });

  document.getElementById("btnClearWb").addEventListener("click", () => {
    state.wbHistory = [];
    document.getElementById("wbResultContainer").innerHTML =
      `<div class="empty-state">已清空调用轨迹。</div>`;
    document.getElementById("wbRawJson").textContent = "";
    document.getElementById("wbProposalBanner").classList.add("hidden");
    document.getElementById("wbRedactionNotice").classList.add("hidden");
    document.getElementById("wbLastToolTag").textContent = "等待执行";
  });

  document.getElementById("wbShowRawToggle").addEventListener("change", (e) => {
    document.getElementById("wbRawJson").classList.toggle("hidden", !e.target.checked);
  });

  document.getElementById("btnJumpToProposals").addEventListener("click", () => {
    switchTab("proposals");
    refreshAll({ silent: true });
  });
}

/* ---------- 启动初始化 ---------- */

async function bootstrap() {
  setUnauthorizedHandler(handleUnauthorized);
  bindEvents();

  const authenticated = await checkAuthStatus();
  if (authenticated) {
    await refreshAll({ silent: true });
  }

  // 启动 1 秒倒计时与 5 秒轮询
  state.countdownTimer = setInterval(tickCountdowns, 1000);
  state.refreshTimer = setInterval(() => {
    if (state.autoRefresh && state.auth.authenticated) {
      refreshAll({ silent: true });
    }
  }, 5000);
}

bootstrap();
