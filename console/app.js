import {
  fetchAuthMe,
  loginWithApiKey,
  logoutSession,
  setUnauthorizedHandler,
  fetchHosts,
  fetchProposals,
  approveProposal,
  rejectProposal,
  fetchAuditLogs,
  verifyAuditChain,
  mcpInitialize,
  mcpListTools,
  mcpCallTool,
} from "./api.js";

const SAFE_IMAGE_MIMES = new Set([
  "image/jpeg",
  "image/jpg",
  "image/png",
  "image/webp",
  "image/gif",
]);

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

function normalizeHost(raw) {
  const hostId = raw.host_id || raw.id || raw.hostname || "unknown-host";
  const online = raw.online !== undefined ? Boolean(raw.online) : raw.status !== "offline";
  const managed =
    raw.managed !== undefined
      ? Boolean(raw.managed)
      : raw.management_mode === "managed" || online || Boolean(raw.authorized);

  return {
    ...raw,
    host_id: hostId,
    hostname: raw.hostname || hostId,
    department: raw.department || raw.dept || "未分配部门",
    os: raw.os || raw.os_version || raw.platform || "Unknown OS",
    online,
    managed,
  };
}

function normalizeProposal(raw) {
  const statusRaw = String(raw.status || "pending").toLowerCase();
  const actionId =
    raw.action_id || raw.runbook_id || raw.playbook_id || raw.tool_name || raw.action || "--";
  const isExecShell = actionId === "exec_shell" || actionId === "propose_shell_command";

  return {
    ...raw,
    id: raw.id || raw.proposal_id || "",
    host_id: raw.host_id || raw.target_host || raw.host || "--",
    action_id: actionId,
    is_exec_shell: isExecShell,
    params: raw.params ?? raw.arguments ?? raw.parameters ?? {},
    reason: raw.reason || raw.diagnosis || raw.ai_reason || raw.description || "未提供诊断说明",
    status: statusRaw,
    high_risk: Boolean(raw.high_risk) || isExecShell,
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

function showImagePreviewModal(src, title) {
  const modal = document.getElementById("imagePreviewModal");
  const img = document.getElementById("imagePreviewTarget");
  const titleEl = document.getElementById("imagePreviewTitle");
  img.src = src;
  titleEl.textContent = title || "终端现场截图预览";
  modal.classList.remove("hidden");
}

function hideImagePreviewModal() {
  const modal = document.getElementById("imagePreviewModal");
  const img = document.getElementById("imagePreviewTarget");
  modal.classList.add("hidden");
  img.removeAttribute("src");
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
  const managedHosts = state.hosts.filter((h) => h.managed || h.online);
  const pendingProposals = state.proposals.filter((p) => p.status === "pending");
  const totalRedactions = state.auditLogs.reduce((acc, row) => acc + (row.redaction_count || 0), 0);

  document.getElementById("kpiHostsOnline").textContent = String(onlineHosts.length);
  document.getElementById("kpiHostsAuth").textContent =
    `已纳管 (Managed): ${managedHosts.length} / ${state.hosts.length} 台`;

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

  tbody.innerHTML = filtered
    .map((h) => {
      const onlineBadge = h.online
        ? `<span class="badge badge-success">● 在线</span>`
        : `<span class="badge badge-neutral">○ 离线</span>`;

      const managedCell = h.online
        ? `<span class="badge badge-teal">✓ 安装即纳管 (Managed)</span>
           <span class="badge badge-info">Ed25519 令牌</span>`
        : `<span class="badge badge-neutral">已登记 · 离线</span>`;

      const actionCell = h.online
        ? `<button
            class="btn btn-secondary btn-sm"
            type="button"
            data-action="jump-workbench"
            data-host-id="${escapeHtml(h.host_id)}"
          >
            前往 MCP 排障
          </button>`
        : `<span class="muted-text">等待终端重连</span>`;

      return `
        <tr>
          <td>
            <div class="host-id-main">${escapeHtml(h.host_id)}</div>
            <div class="host-sub">${escapeHtml(h.ip || h.hostname)}</div>
          </td>
          <td>${escapeHtml(h.department)}</td>
          <td>${escapeHtml(h.os)}</td>
          <td>${onlineBadge}</td>
          <td>${managedCell}</td>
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
      const tag = h.online ? "已纳管" : "离线";
      return `<option value="${escapeHtml(h.host_id)}">${escapeHtml(h.host_id)} (${escapeHtml(h.department)} · ${tag})</option>`;
    })
    .join("");
  if (prev && state.hosts.some((h) => h.host_id === prev)) {
    select.value = prev;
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

function extractShellReceiptFields(rawReceipt) {
  let obj = rawReceipt;
  if (typeof obj === "string") {
    try {
      obj = JSON.parse(obj);
    } catch {
      return null;
    }
  }
  if (!obj || typeof obj !== "object") return null;

  const candidates = [obj, obj.result, obj.output, obj.data];
  for (const c of candidates) {
    if (
      c &&
      typeof c === "object" &&
      ("stdout" in c || "stderr" in c || "exit_code" in c)
    ) {
      return {
        exit_code: c.exit_code ?? c.returncode ?? null,
        stdout: c.stdout !== undefined && c.stdout !== null ? String(c.stdout) : "",
        stderr: c.stderr !== undefined && c.stderr !== null ? String(c.stderr) : "",
        shell: c.shell || obj.shell || "",
        duration_ms: c.duration_ms ?? obj.duration_ms ?? null,
      };
    }
  }
  return null;
}

function renderProposalReceipt(p) {
  if (p.receipt !== null && p.receipt !== undefined && p.receipt !== "") {
    const isErr = ["failed", "error", "rejected"].includes(p.status);
    const shellFields = extractShellReceiptFields(p.receipt);

    if (shellFields) {
      const exitNum = shellFields.exit_code;
      const exitOk = exitNum === 0 || exitNum === "0";
      const exitBadgeCls = exitNum === null ? "badge-neutral" : exitOk ? "badge-success" : "badge-danger";
      const exitLabel = exitNum === null ? "exit_code: --" : `exit_code: ${exitNum}`;
      const durationBadge =
        shellFields.duration_ms !== null
          ? `<span class="badge badge-neutral">耗时 ${escapeHtml(shellFields.duration_ms)} ms</span>`
          : "";
      const shellBadge = shellFields.shell
        ? `<span class="badge badge-info">${escapeHtml(shellFields.shell)}</span>`
        : "";

      const stdoutBlock = `
        <div class="receipt-stream-label">stdout</div>
        <pre class="receipt-stream-stdout">${escapeHtml(shellFields.stdout || "(空)")}</pre>
      `;
      const stderrBlock = shellFields.stderr
        ? `
          <div class="receipt-stream-label">stderr</div>
          <pre class="receipt-stream-stderr">${escapeHtml(shellFields.stderr)}</pre>
        `
        : `
          <div class="receipt-stream-label">stderr</div>
          <pre class="receipt-stream-stdout">(空)</pre>
        `;

      return `
        <div class="receipt-box ${isErr || (exitNum !== null && !exitOk) ? "receipt-error" : ""}">
          <div class="info-block-label">Shell 执行回执 (stdout / stderr / exit_code)</div>
          <div class="receipt-shell-meta">
            <span class="badge ${exitBadgeCls}">${escapeHtml(exitLabel)}</span>
            ${shellBadge}
            ${durationBadge}
          </div>
          ${stdoutBlock}
          ${stderrBlock}
        </div>
      `;
    }

    const receiptText =
      typeof p.receipt === "string" ? p.receipt : JSON.stringify(p.receipt, null, 2);
    return `
      <div class="receipt-box ${isErr ? "receipt-error" : ""}">
        <div class="info-block-label">执行回执 / 审批结果</div>
        <pre>${escapeHtml(receiptText)}</pre>
      </div>
    `;
  }

  if (p.status === "rejected" && p.reject_reason) {
    return `
      <div class="receipt-box receipt-error">
        <div class="info-block-label">驳回理由</div>
        <pre>${escapeHtml(p.reject_reason)}</pre>
      </div>
    `;
  }

  return "";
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
    container.innerHTML = `<div class="empty-state">当前筛选条件下暂无 AI 变更提案。</div>`;
    return;
  }

  container.innerHTML = filtered
    .map((p) => {
      const meta = getProposalStatusMeta(p.status);
      const paramsPretty = JSON.stringify(p.params, null, 2);
      const isPending = p.status === "pending";
      const isHighRisk = p.high_risk === true;
      const isExecShell = p.is_exec_shell === true;

      const receiptHtml = renderProposalReceipt(p);

      const highRiskBadge = isExecShell
        ? `<span class="badge badge-danger">L2 Shell 高危变更</span>`
        : isHighRisk
          ? `<span class="badge badge-danger">高危提案</span>`
          : "";

      let shellHighlightHtml = "";
      if (isExecShell) {
        const shellName = p.params?.shell || p.params?.interpreter || "powershell";
        const commandStr = p.params?.command || p.params?.cmd || "(未提供命令文本)";
        const timeoutInfo = p.params?.timeout_seconds
          ? `超时上限: ${p.params.timeout_seconds}s`
          : "绑定命令 SHA-256 哈希一次性写令牌";
        shellHighlightHtml = `
          <div class="shell-risk-banner">
            <strong>⚠️ L2 Shell 高危提醒：</strong>请逐字符复核下方完整待执行命令及目标主机。IT 管理员点击“批准并下发执行”后，Hub 将签发绑定该命令哈希的一次性 Ed25519 写令牌直接下发终端执行。
          </div>
          <div class="shell-command-card">
            <div class="shell-command-header">
              <span>待执行完整命令 · Shell: <code>${escapeHtml(shellName)}</code></span>
              <span class="muted-text">${escapeHtml(timeoutInfo)}</span>
            </div>
            <pre class="shell-command-code">${escapeHtml(commandStr)}</pre>
          </div>
        `;
      }

      const actionsHtml = isPending
        ? `
          <div class="proposal-actions-bar">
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
                ${isExecShell ? "批准并下发执行" : "批准执行"}
              </button>
            </div>
          </div>
        `
        : "";

      return `
        <article class="proposal-card status-${escapeHtml(p.status)} ${isExecShell ? "proposal-card-shell" : ""}">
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

          ${shellHighlightHtml}

          <div class="proposal-body-grid">
            <div>
              <div class="info-block-label">AI 诊断原因</div>
              <div class="reason-box">${escapeHtml(p.reason)}</div>
            </div>
            <div>
              <div class="info-block-label">提案参数 JSON</div>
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
    } else if (key === "shell") {
      args[key] = Array.isArray(def.enum) && def.enum.length > 0 ? def.enum[0] : "powershell";
    } else if (key === "command") {
      args[key] = "whoami";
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

function extractMcpContent(rpcResponse) {
  const result = rpcResponse?.result ?? rpcResponse;
  if (!result) return { text: "", images: [] };

  const textParts = [];
  const images = [];

  if (Array.isArray(result.content)) {
    for (const item of result.content) {
      if (typeof item === "string") {
        textParts.push(item);
      } else if (item && typeof item === "object" && item.type === "image" && typeof item.data === "string") {
        const rawMime = String(item.mimeType || item.mime_type || "image/jpeg").toLowerCase().trim();
        const safeMime = SAFE_IMAGE_MIMES.has(rawMime) ? rawMime : "image/jpeg";
        const cleanedData = item.data.replace(/\s+/g, "");
        if (/^[A-Za-z0-9+/=]+$/.test(cleanedData) && cleanedData.length > 0) {
          images.push({ mimeType: safeMime, data: cleanedData });
        }
      } else if (item && typeof item === "object" && "text" in item) {
        textParts.push(String(item.text));
      } else {
        textParts.push(JSON.stringify(item, null, 2));
      }
    }
    return { text: textParts.join("\n"), images };
  }

  const fallback = typeof result === "string" ? result : JSON.stringify(result, null, 2);
  return { text: fallback, images: [] };
}

function formatRawRpcForDisplay(rpcExchange) {
  return JSON.stringify(
    rpcExchange,
    (key, value) => {
      if (key === "data" && typeof value === "string" && value.length > 512) {
        return `${value.slice(0, 96)}... [base64 truncated, total ${value.length} chars]`;
      }
      return value;
    },
    2
  );
}

function highlightRedactedText(rawText) {
  const safe = escapeHtml(rawText);
  return safe.replace(/(\[REDACTED[^\]]*\])/g, `<span class="redacted-token">$1</span>`);
}

function renderWorkbenchOutput(toolName, rpcExchange) {
  state.lastRpcPayload = rpcExchange;
  const { text, images } = extractMcpContent(rpcExchange.response);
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
    images,
    isError: Boolean(rpcExchange.response?.result?.isError),
  });
  if (state.wbHistory.length > 12) state.wbHistory.pop();

  const container = document.getElementById("wbResultContainer");
  container.innerHTML = state.wbHistory
    .map((item) => {
      const imagesHtml = (item.images || [])
        .map((img, idx) => {
          const dataUri = `data:${img.mimeType};base64,${img.data}`;
          return `
            <div class="screenshot-card">
              <div class="screenshot-card-header">
                <span class="badge badge-info">现场截图 #${idx + 1} (${escapeHtml(img.mimeType)})</span>
                <span class="muted-text">点击图片放大预览</span>
              </div>
              <img
                class="screenshot-preview-img"
                src="${dataUri}"
                alt="终端现场截图 (${escapeHtml(item.toolName)})"
                data-preview-image="true"
                data-preview-title="${escapeHtml(item.toolName)} · ${escapeHtml(item.time)}"
              />
            </div>
          `;
        })
        .join("");

      const textHtml = item.text
        ? `<pre class="trace-content">${highlightRedactedText(item.text)}</pre>`
        : "";

      return `
        <div class="trace-entry">
          <div class="trace-header">
            <span>工具: <code>${escapeHtml(item.toolName)}</code></span>
            <span>${escapeHtml(item.time)}</span>
          </div>
          ${imagesHtml}
          ${textHtml}
        </div>
      `;
    })
    .join("");

  const rawEl = document.getElementById("wbRawJson");
  rawEl.textContent = formatRawRpcForDisplay(rpcExchange);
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

  if (/截图|截屏|画面|屏幕|capture_screen|screenshot/.test(lower)) {
    const t = findTool(["capture_screen", "capture_error_window"]);
    if (t) return t;
  }
  if (/只读\s*shell|readonly_shell|exec_readonly_shell|执行只读命令/.test(lower)) {
    const t = findTool(["exec_readonly_shell"]);
    if (t) return t;
  }
  if (/清理|clean|临时|temp|提案|propose|修复|重启|restart/.test(lower)) {
    const t = findTool(["propose_shell_command", "propose_clean", "propose_restart", "propose_"]);
    if (t) return t;
  }
  if (/进程|cpu|内存|top|process|卡顿/.test(lower)) {
    const t = findTool(["process", "top", "cpu", "mem"]);
    if (t) return t;
  }
  if (/磁盘|空间|disk|storage|df/.test(lower)) {
    const t = findTool(["disk", "storage", "filesystem", "health"]);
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
  return findTool(["sysinfo", "health", "system", "host_info", "info", "status"]) || tools[0] || null;
}

async function runQuickDirectTool(toolName, customArgsBuilder) {
  if (state.mcpTools.length === 0) {
    await ensureMcpToolsLoaded();
  }
  const hostId = document.getElementById("wbTargetHost").value || (state.hosts[0]?.host_id ?? "host-01");
  const matched = state.mcpTools.find((t) => t.name === toolName);
  const baseArgs = matched ? buildArgsTemplateFromSchema(matched, hostId) : { host_id: hostId };
  const args = customArgsBuilder ? customArgsBuilder(baseArgs, hostId) : baseArgs;

  if (matched) {
    document.getElementById("wbToolSelect").value = matched.name;
    document.getElementById("wbToolDesc").textContent = matched.description || "无工具描述";
  }
  document.getElementById("wbToolArgs").value = JSON.stringify(args, null, 2);

  const exchange = await mcpCallTool(toolName, args);
  renderWorkbenchOutput(toolName, exchange);
  showToast(`已执行快捷调试工具 ${toolName}`, "success");
  refreshAll({ silent: true });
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

  // 截图大图预览模态框关闭
  document.getElementById("btnCloseImagePreview").addEventListener("click", hideImagePreviewModal);
  document.getElementById("imagePreviewModal").addEventListener("click", (e) => {
    if (e.target.id === "imagePreviewModal") {
      hideImagePreviewModal();
    }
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

  // 提案批准与驳回（IT 管理员直接审批下发，不再强制勾选员工现场确认）
  document.getElementById("proposalsList").addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-action]");
    if (!btn) return;
    const action = btn.dataset.action;
    const id = btn.dataset.proposalId;
    const commentInput = document.getElementById(`comment-${id}`);
    const note = commentInput ? commentInput.value.trim() : "";

    btn.disabled = true;
    try {
      if (action === "approve-proposal") {
        await approveProposal(id, note, true);
        showToast(`提案 ${id} 已由 IT 管理员批准并直接下发执行`, "success");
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

  // 主机搜索 & 快捷跳转排障工作台
  document.getElementById("hostSearchInput").addEventListener("input", (e) => {
    state.hostQuery = e.target.value;
    renderHosts();
  });

  document.getElementById("hostsTableBody").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-action='jump-workbench']");
    if (!btn) return;
    const hostId = btn.dataset.hostId;
    const select = document.getElementById("wbTargetHost");
    if (hostId && select) {
      select.value = hostId;
      updateSelectedToolMeta();
    }
    switchTab("workbench");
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

  // AI 排障工作台：截图点击放大预览（事件委托）
  document.getElementById("wbResultContainer").addEventListener("click", (e) => {
    const img = e.target.closest("img[data-preview-image='true']");
    if (!img) return;
    showImagePreviewModal(img.src, img.dataset.previewTitle || "终端现场截图预览");
  });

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
    chip.addEventListener("click", async () => {
      const quickType = chip.dataset.quick;
      const hostId = document.getElementById("wbTargetHost").value || (state.hosts[0]?.host_id ?? "host-01");

      if (quickType === "capture_screen") {
        chip.disabled = true;
        try {
          document.getElementById("wbPromptInput").value = `截取 ${hostId} 当前桌面报错画面 (capture_screen)`;
          await runQuickDirectTool("capture_screen", (base, targetHost) => ({
            ...base,
            host_id: targetHost,
          }));
        } catch (err) {
          showToast(`capture_screen 调用失败: ${err.message}`, "error");
        } finally {
          chip.disabled = false;
        }
        return;
      }

      if (quickType === "readonly_shell") {
        chip.disabled = true;
        try {
          document.getElementById("wbPromptInput").value = `在 ${hostId} 执行 L1 只读 Shell 诊断 (exec_readonly_shell)`;
          await runQuickDirectTool("exec_readonly_shell", (base, targetHost) => ({
            ...base,
            host_id: targetHost,
            shell: base.shell || "powershell",
            command: base.command || "whoami && hostname",
          }));
        } catch (err) {
          showToast(`exec_readonly_shell 调用失败: ${err.message}`, "error");
        } finally {
          chip.disabled = false;
        }
        return;
      }

      const map = {
        sysinfo: `查看 ${hostId} 的系统概览与硬件状态`,
        processes: `排查 ${hostId} 当前 CPU 和内存占用最高的进程`,
        disk: `检查 ${hostId} 的磁盘空间使用率`,
        network: `诊断 ${hostId} 的网络连通性与监听端口`,
        logs: `采集 ${hostId} 最近的系统错误日志`,
      };
      document.getElementById("wbPromptInput").value = map[quickType] || "";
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

  // 启动 5 秒自动轮询
  state.refreshTimer = setInterval(() => {
    if (state.autoRefresh && state.auth.authenticated) {
      refreshAll({ silent: true });
    }
  }, 5000);
}

bootstrap();
