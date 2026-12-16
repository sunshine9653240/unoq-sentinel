const $ = (id) => document.getElementById(id);

const ui = new WebUI();
let currentState = null;
let events = [];
let pollTimer = null;
let portsRendered = false;
let lastAnalysisSeen = "";

const levelMeta = {
  low: { label: "系統正常，持續監看中", cls: "alert-low" },
  medium: { label: "發現可疑活動，請注意", cls: "alert-medium" },
  high: { label: "疑似攻擊，已發出警報", cls: "alert-high" },
};

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function formatClock(date = new Date()) {
  return date.toLocaleTimeString("zh-Hant", { hour12: false });
}

function formatEventTime(iso) {
  if (!iso) return "--:--:--";
  try {
    return new Date(iso).toLocaleTimeString("zh-Hant", { hour12: false });
  } catch {
    return "--:--:--";
  }
}

function formatReportTime(iso) {
  if (!iso) return "--";
  try {
    return new Date(iso).toLocaleString("zh-Hant", {
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    });
  } catch {
    return "--";
  }
}

function formatAnalyticsRange(firstIso, lastIso) {
  if (!firstIso || !lastIso) return "—";
  const first = new Date(firstIso);
  const last = new Date(lastIso);
  const firstText = formatReportTime(firstIso);
  if (
    !Number.isNaN(first.getTime()) &&
    !Number.isNaN(last.getTime()) &&
    first.toDateString() === last.toDateString()
  ) {
    return `${firstText} – ${last.toLocaleTimeString("zh-Hant", {
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    })}`;
  }
  return `${firstText} – ${formatReportTime(lastIso)}`;
}

function formatEpochTime(seconds) {
  try {
    return new Date(Number(seconds) * 1000).toLocaleTimeString("zh-Hant", {
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    });
  } catch {
    return "--:--";
  }
}

function formatUptime(seconds) {
  const s = Number(seconds || 0);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m`;
  return `${Math.floor(m / 60)}h ${m % 60}m`;
}

function formatDuration(ms) {
  const s = Number(ms || 0) / 1000;
  return s >= 10 ? `${s.toFixed(0)}s` : `${s.toFixed(1)}s`;
}

function formatBytes(bytes) {
  const n = Number(bytes || 0);
  if (n >= 1024 * 1024) return `${(n / 1048576).toFixed(1)} MB`;
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${n} B`;
}

function renderAnalysisStats(stats) {
  const container = $("llmStats");
  if (!container) return;
  if (!stats || !Number(stats.event_count)) {
    container.hidden = true;
    container.innerHTML = "";
    return;
  }

  const chips = [`事件 ${stats.event_count}`];
  if (stats.unique_sources != null) chips.push(`來源 ${stats.unique_sources}`);
  if (stats.unique_ports != null) chips.push(`端口 ${stats.unique_ports}`);
  if (stats.http_requests) chips.push(`HTTP ${stats.http_requests}`);
  if (stats.ssh_attempts) chips.push(`SSH ${stats.ssh_attempts}`);
  if (stats.malicious_http_events) chips.push(`惡意路徑 ${stats.malicious_http_events}`);
  if (stats.payload_bytes) chips.push(`payload ${formatBytes(stats.payload_bytes)}`);
  if (stats.bonus) chips.push(`加成 +${stats.bonus}`);

  const topList = (items, key, limit = 4) => {
    if (!Array.isArray(items) || !items.length) return "—";
    return items
      .slice(0, limit)
      .map((item) => `${escapeHtml(item[key])}×${item.count ?? 0}`)
      .join("、");
  };
  const lines = [];
  if (Array.isArray(stats.event_types) && stats.event_types.length) {
    lines.push(`<div class="stat-line">事件類型：${topList(stats.event_types, "event")}</div>`);
  }
  if (Array.isArray(stats.ports) && stats.ports.length) {
    lines.push(`<div class="stat-line">端口：${topList(stats.ports, "port")}</div>`);
  }
  if (Array.isArray(stats.http_paths) && stats.http_paths.length) {
    lines.push(`<div class="stat-line">HTTP 路徑：${topList(stats.http_paths, "path")}</div>`);
  }

  container.innerHTML =
    chips.map((text) => `<span class="stat-chip">${escapeHtml(text)}</span>`).join("") +
    lines.join("");
  container.hidden = false;
}

function applyLLMState(llm) {
  if (!llm) return;
  $("llmText").textContent = llm.text || "LLM 尚未分析事件。";
  const phase = llm.phase || (llm.running ? "running" : llm.last_at ? "done" : "idle");
  const statusMap = {
    idle: { label: "待機", cls: "" },
    settling: { label: "等待沉澱", cls: "warn" },
    running: { label: "分析中", cls: "warn" },
    done: { label: "完成", cls: "ok" },
    error: { label: "分析失敗", cls: "bad" },
  };
  const workerBusy = Boolean(llm.worker_busy);
  const analysisBusy = phase === "running" || workerBusy;
  let status = statusMap[phase] || statusMap.idle;
  if (workerBusy && phase !== "running") {
    status = { label: "收尾中", cls: "warn" };
  }
  $("llmStatus").textContent = status.label;
  $("llmStatus").className = `status-chip ${status.cls}`.trim();
  const analyzeBtn = $("analyzeBtn");
  if (analyzeBtn) {
    analyzeBtn.disabled = analysisBusy;
    analyzeBtn.textContent = analysisBusy ? "分析中..." : "立即分析事件";
  }
  renderAnalysisStats(llm.stats);

  const meta = [];
  if (phase !== "idle") meta.push(llm.auto ? "自動分析" : "手動分析");
  if (llm.context_level && llm.context_level !== "low") {
    meta.push(`判定 ${String(llm.context_level).toUpperCase()}`);
  }
  if (phase === "settling") meta.push("等待事件沉澱");
  if (phase === "running" && llm.started_at) meta.push(`開始 ${formatEventTime(llm.started_at)}`);
  if (workerBusy && phase !== "running") meta.push("舊分析仍在收尾");
  if (llm.duration_ms != null && ["done", "error"].includes(phase)) {
    meta.push(`耗時 ${formatDuration(llm.duration_ms)}`);
  }
  if (llm.last_at && ["done", "error"].includes(phase)) {
    meta.push(`完成 ${formatEventTime(llm.last_at)}`);
  }
  if (Number(llm.backoff_remaining_sec) > 0) {
    meta.push(`自動重試退避 ${llm.backoff_remaining_sec} 秒`);
  }
  $("llmMeta").textContent = meta.length
    ? meta.join(" · ")
    : "規則引擎優先 · Qwen3.5 0.8B 離線分析";

  if (phase === "done" && Number(llm.stats?.event_count || 0) > 0) {
    const finishedAt = String(llm.last_at || llm.started_at || "");
    if (finishedAt && finishedAt !== lastAnalysisSeen) {
      lastAnalysisSeen = finishedAt;
      refreshAnalyses(true);
    }
  }
}

function setThreat(level, score, reasons, lastEventAt) {
  const normalized = levelMeta[level] ? level : "low";
  const meta = levelMeta[normalized];
  $("threatLevel").textContent = normalized.toUpperCase();
  $("threatLabel").textContent = meta.label;
  $("score").textContent = String(score ?? 0);
  $("scoreBar").style.width = `${Math.max(0, Math.min(100, Number(score) || 0))}%`;
  $("threatPanel").className = `panel threat-panel ${meta.cls}`;
  $("shield").textContent = normalized === "high" ? "⚠️" : normalized === "medium" ? "◉" : "🛡️";
  $("lastEvent").textContent = lastEventAt ? `最近事件 ${formatEventTime(lastEventAt)}` : "尚無事件";
  const list = Array.isArray(reasons) && reasons.length ? reasons : ["目前沒有可疑事件"];
  $("reasonList").innerHTML = list.map((reason) => `<span class="reason">${escapeHtml(reason)}</span>`).join("");
}

function applyState(data) {
  if (!data) return;
  currentState = data;
  if (data.version && $("appVersion")) {
    $("appVersion").textContent = `v${data.version}`;
  }
  if (data.threat) {
    const t = data.threat;
    setThreat(t.level, t.score, t.reasons, t.last_event_at);
    $("eventCount").textContent = String(data.events_count ?? 0);
    $("recentCount").textContent = String(data.recent_events ?? 0);
    $("uptime").textContent = formatUptime(data.uptime_sec);
  }
  if (data.llm) applyLLMState(data.llm);
  if (Array.isArray(data.honeypot_ports)) {
    $("portGrid").innerHTML = data.honeypot_ports.map((item) => `
      <div class="port-item">
        <div><div class="port-led"></div><strong>:${item.port}</strong></div>
        <span>${escapeHtml(item.service)}</span>
      </div>
    `).join("");
    if (!portsRendered) {
      $("customPorts").innerHTML = data.honeypot_ports.map((item, index) => `
        <label class="port-choice">
          <input type="checkbox" value="${item.port}" ${index === 3 ? "checked" : ""}>
          :${item.port}
        </label>
      `).join("");
      portsRendered = true;
    }
  }
  if (data.ntfy_topic) {
    $("ntfyTopic").textContent = data.ntfy_topic;
    $("ntfyLink").href = data.ntfy_url || `https://ntfy.sh/${encodeURIComponent(data.ntfy_topic)}`;
  }
  if (data.notification) {
    const n = data.notification;
    const parts = [];
    if (n.count) parts.push(`${n.ok ? "規則推播" : "規則推播失敗"} ${n.count}`);
    if (n.ai_count) parts.push(`${n.ai_ok ? "AI 推播" : "AI 推播失敗"} ${n.ai_count}`);
    if (parts.length) {
      $("notifyStatus").textContent = parts.join(" · ");
      $("notifyStatus").className = `status-chip ${
        n.ok && (!n.ai_count || n.ai_ok) ? "ok" : "bad"
      }`;
    }
  }
}

function riskClass(event) {
  const path = String(event.path || "").toLowerCase();
  if (/\.env|wp-login|passwd|\.\.|admin|phpmyadmin|cgi-bin/.test(path)) return "bad";
  if (event.service === "ssh" || event.service === "telnet") return "warn";
  return "";
}

function addEvent(event) {
  if (!event || !event.id) return;
  events = [event, ...events.filter((item) => item.id !== event.id)].slice(0, 40);
  renderEvents();
}

function renderEvents() {
  const container = $("eventList");
  if (!events.length) {
    container.innerHTML = '<div class="empty-state">等待 honeypot 或外部事件...</div>';
    return;
  }
  container.innerHTML = events.map((event) => {
    const cls = riskClass(event);
    const meta = [
      event.source || "unknown",
      event.port ? `:${event.port}` : "",
      event.path || event.detail || "",
    ].filter(Boolean).join(" · ");
    return `
      <div class="event-item ${cls}">
        <div class="event-time">${formatEventTime(event.iso_time)}</div>
        <div class="event-main">
          <div class="event-title">${escapeHtml(event.event)}</div>
          <div class="event-meta">${escapeHtml(meta)}</div>
        </div>
        <div class="event-tag">${escapeHtml(event.service || "event")}</div>
      </div>
    `;
  }).join("");
}

async function fetchJson(path, options = {}) {
  const response = await fetch(path, { cache: "no-store", ...options });
  if (!response.ok) throw new Error(`${path}: HTTP ${response.status}`);
  return response.json();
}

async function post(path, body = undefined) {
  try {
    const options = { method: "POST" };
    if (body !== undefined) {
      options.headers = { "Content-Type": "application/json" };
      options.body = JSON.stringify(body);
    }
    return await fetchJson(path, options);
  } catch (error) {
    showToast(`操作失敗：${error.message}`);
    return null;
  }
}

function refreshState() {
  fetchJson("/api/state")
    .then((data) => {
      applyState(data);
    })
    .catch(() => {});
}

function refreshEvents() {
  fetchJson("/api/events")
    .then((data) => {
      events = Array.isArray(data.events) ? data.events : [];
      renderEvents();
    })
    .catch(() => {});
}

async function refreshAnalyses(preferLatest = true) {
  const select = $("analysisSelect");
  if (!select) return;
  try {
    const data = await fetchJson("/api/analyses?limit=50");
    const analyses = Array.isArray(data.analyses) ? data.analyses : [];
    const total = Number(data.count ?? analyses.length);
    const previous = select.value;
    select.innerHTML = "";
    if (!analyses.length) {
      const empty = document.createElement("option");
      empty.value = "";
      empty.textContent = "尚無已保存分析";
      select.appendChild(empty);
      $("analysisCount").textContent = total ? `已存 ${total} 份` : "尚無存檔";
      $("reportHtmlBtn").disabled = true;
      $("reportMdBtn").disabled = true;
      return;
    }
    for (const item of analyses) {
      const option = document.createElement("option");
      option.value = String(item.id);
      const stamp = formatReportTime(item.created_at);
      const level = String(item.level || "low").toUpperCase();
      const mode = item.auto ? "自動" : "手動";
      option.textContent =
        `${stamp} · ${level} ${item.score ?? 0}/100 · ${item.event_count ?? 0} 筆 · ${mode}`;
      select.appendChild(option);
    }
    const previousStillExists = analyses.some((item) => String(item.id) === previous);
    select.value = !preferLatest && previousStillExists
      ? previous
      : String(analyses[0].id);
    $("analysisCount").textContent = `已存 ${total} 份`;
    $("reportHtmlBtn").disabled = false;
    $("reportMdBtn").disabled = false;
  } catch {
    // Keep the last rendered report list if the API is temporarily unavailable.
  }
}

function downloadAnalysisReport(format) {
  const select = $("analysisSelect");
  const id = select ? select.value : "";
  if (!id) return;
  const link = document.createElement("a");
  link.href = `/api/analyses/export?format=${encodeURIComponent(format)}&id=${encodeURIComponent(id)}`;
  link.rel = "noopener";
  document.body.appendChild(link);
  link.click();
  link.remove();
}

function emptyPlaceholder(text) {
  const element = document.createElement("div");
  element.className = "analytics-empty";
  element.textContent = text;
  return element;
}

function renderTrend(trend) {
  const chart = $("trendChart");
  const axis = $("trendAxis");
  const points = Array.isArray(trend.points) ? trend.points : [];
  const minutes = Number(trend.window_minutes || 60);
  const total = points.reduce((sum, point) => sum + (Number(point.count) || 0), 0);
  chart.innerHTML = "";
  axis.innerHTML = "";
  $("trendSummary").textContent = `${minutes} 分鐘共 ${total} 筆`;
  chart.setAttribute(
    "aria-label",
    `近 ${minutes} 分鐘每分鐘事件數，共 ${total} 筆`
  );
  if (!points.length) {
    chart.appendChild(emptyPlaceholder("沒有趨勢資料"));
    return;
  }
  const maxCount = Math.max(...points.map((point) => Number(point.count) || 0), 1);
  for (const point of points) {
    const count = Number(point.count) || 0;
    const bar = document.createElement("div");
    bar.className = `trend-bar${count ? " has-events" : ""}`;
    bar.style.height = count ? `${Math.max(4, (count / maxCount) * 100)}%` : "2px";
    bar.title = `${formatEpochTime(point.ts)} · ${count} 筆`;
    chart.appendChild(bar);
  }
  const indexes = [...new Set([0, Math.floor(points.length / 2), points.length - 1])];
  for (const index of indexes) {
    const label = document.createElement("span");
    label.textContent = formatEpochTime(points[index].ts);
    axis.appendChild(label);
  }
}

function renderSources(items) {
  const list = $("sourceRank");
  list.innerHTML = "";
  if (!items.length) {
    list.appendChild(emptyPlaceholder("尚無來源事件"));
    return;
  }
  const maxCount = Math.max(...items.map((item) => Number(item.count) || 0), 1);
  items.forEach((item, index) => {
    const count = Number(item.count) || 0;
    const width = Math.max(2, (count / maxCount) * 100);
    const meta = [`端口 ${Number(item.ports) || 0}`];
    if (Number(item.reports) > 0) meta.push(`報告 ${Number(item.reports)} 次`);
    if (item.first_seen) meta.push(`首次 ${formatReportTime(item.first_seen)}`);
    if (item.last_seen) meta.push(`最近 ${formatReportTime(item.last_seen)}`);
    const badge = item.recurring
      ? '<span class="repeat-badge" title="出現在 2 次以上的已保存分析">重複來源</span>'
      : "";
    const row = document.createElement("div");
    row.className = "rank-row";
    row.innerHTML = `
      <div class="rank-top">
        <span class="rank-index">${index + 1}</span>
        <span class="rank-name" title="${escapeHtml(item.source)}">${escapeHtml(item.source)}</span>
        ${badge}
        <span class="rank-count">${count}</span>
      </div>
      <div class="rank-track"><span style="width:${width}%"></span></div>
      <div class="rank-meta">${escapeHtml(meta.join(" · "))}</div>
    `;
    list.appendChild(row);
  });
}

function renderPorts(items) {
  const list = $("portRank");
  list.innerHTML = "";
  if (!items.length) {
    list.appendChild(emptyPlaceholder("尚無端口事件"));
    return;
  }
  const maxCount = Math.max(...items.map((item) => Number(item.count) || 0), 1);
  items.forEach((item, index) => {
    const count = Number(item.count) || 0;
    const width = Math.max(2, (count / maxCount) * 100);
    const service = item.service
      ? `<span class="port-service">${escapeHtml(item.service)}</span>`
      : "";
    const row = document.createElement("div");
    row.className = "rank-row";
    row.innerHTML = `
      <div class="rank-top">
        <span class="rank-index">${index + 1}</span>
        <span class="rank-name">:${Number(item.port) || 0}</span>
        ${service}
        <span class="rank-count">${count}</span>
      </div>
      <div class="rank-track"><span style="width:${width}%"></span></div>
    `;
    list.appendChild(row);
  });
}

function renderEventTypes(items) {
  const list = $("eventTypeList");
  list.innerHTML = "";
  if (!items.length) {
    list.appendChild(emptyPlaceholder("尚無事件類型"));
    return;
  }
  for (const item of items) {
    const pill = document.createElement("span");
    pill.className = "type-pill";
    pill.textContent = String(item.event ?? "—");
    const count = document.createElement("b");
    count.textContent = String(Number(item.count) || 0);
    pill.appendChild(count);
    list.appendChild(pill);
  }
}

function renderLevels(levels) {
  const bars = $("levelBars");
  const sampleCount = Number(levels.sample_count || 0);
  const windowHours = Math.max(1, Math.round(Number(levels.window_sec || 0) / 3600));
  const sampleInterval = Number(levels.sample_interval_sec || 0);
  bars.innerHTML = "";
  $("levelSummary").textContent = sampleCount
    ? `最近 ${windowHours} 小時`
    : "取樣中";
  if (sampleCount) {
    $("levelNote").textContent =
      `每 ${sampleInterval || "?"} 秒取樣，保留最近 ${windowHours} 小時` +
      `（${sampleCount} 個樣本）。`;
  } else {
    $("levelNote").textContent =
      sampleInterval
        ? `每 ${sampleInterval} 秒取樣，保留最近 ${windowHours} 小時。`
        : "尚未累積等級取樣資料。";
    bars.appendChild(emptyPlaceholder("尚未累積等級取樣資料"));
    return;
  }
  const labelMap = { low: "LOW", medium: "MEDIUM", high: "HIGH" };
  for (const item of Array.isArray(levels.levels) ? levels.levels : []) {
    const key = Object.hasOwn(labelMap, item.level) ? item.level : "low";
    const pct = Math.max(0, Math.min(100, Number(item.pct) || 0));
    const row = document.createElement("div");
    row.className = "level-row";
    row.innerHTML = `
      <span class="level-label ${key}">${labelMap[key]}</span>
      <div class="level-track"><div class="level-fill ${key}" style="width:${pct}%"></div></div>
      <span class="level-pct">${pct.toFixed(1)}%</span>
    `;
    bars.appendChild(row);
  }
}

function renderAnalytics(data) {
  if (!data) return;
  const totals = data.totals || {};
  $("analyticsEvents").textContent = String(Number(totals.events) || 0);
  $("analyticsSources").textContent = String(Number(totals.sources) || 0);
  $("analyticsPorts").textContent = String(Number(totals.ports) || 0);
  if (totals.first_seen && totals.last_seen) {
    $("analyticsRange").textContent = formatAnalyticsRange(
      totals.first_seen,
      totals.last_seen
    );
  } else {
    $("analyticsRange").textContent = "—";
  }
  $("analyticsUpdated").textContent = data.generated_at
    ? `更新 ${formatEventTime(data.generated_at)}`
    : "已更新";
  renderTrend(data.trend || {});
  renderSources(Array.isArray(data.top_sources) ? data.top_sources : []);
  renderPorts(Array.isArray(data.top_ports) ? data.top_ports : []);
  renderEventTypes(Array.isArray(data.event_types) ? data.event_types : []);
  renderLevels(data.levels || {});
}

async function refreshAnalytics() {
  try {
    const data = await fetchJson("/api/analytics");
    renderAnalytics(data);
  } catch {
    const status = $("analyticsUpdated");
    if (status) status.textContent = "更新失敗";
  }
}

function showToast(message) {
  const toast = $("toast");
  toast.textContent = message;
  toast.classList.add("show");
  clearTimeout(showToast.timer);
  showToast.timer = setTimeout(() => toast.classList.remove("show"), 2600);
}

function updateConnection(connected) {
  $("connectionText").textContent = connected ? "LIVE · 已連線" : "連線中斷";
  document.querySelector(".live-pill").style.opacity = connected ? "1" : ".55";
}

ui.on_connect(() => {
  updateConnection(true);
  refreshState();
  refreshEvents();
  refreshAnalyses();
  refreshAnalytics();
});
ui.on_disconnect(() => updateConnection(false));
ui.on_message("security_state", applyState);
ui.on_message("llm_analysis", applyLLMState);
ui.on_message("new_event", addEvent);

const rulesModal = $("rulesModal");
const rulesHelpBtn = $("rulesInfoBtn");
const rulesCloseBtn = $("rulesCloseBtn");

function openRulesHelp() {
  if (!rulesModal || !rulesHelpBtn) return;
  rulesModal.hidden = false;
  rulesHelpBtn.setAttribute("aria-expanded", "true");
  document.body.classList.add("rules-open");
  rulesCloseBtn?.focus();
}

function closeRulesHelp() {
  if (!rulesModal || rulesModal.hidden) return;
  rulesModal.hidden = true;
  rulesHelpBtn?.setAttribute("aria-expanded", "false");
  document.body.classList.remove("rules-open");
  rulesHelpBtn?.focus();
}

rulesHelpBtn?.addEventListener("click", openRulesHelp);
rulesCloseBtn?.addEventListener("click", closeRulesHelp);
rulesModal?.addEventListener("click", (event) => {
  if (event.target === rulesModal) closeRulesHelp();
});
document.addEventListener("keydown", (event) => {
  if (!rulesModal || rulesModal.hidden) return;
  if (event.key === "Escape") {
    closeRulesHelp();
  } else if (event.key === "Tab") {
    event.preventDefault();
    rulesCloseBtn?.focus();
  }
});

async function runSimulation(path, button, workingText, doneText) {
  button.disabled = true;
  button.textContent = workingText;
  await post("/api/reset");
  await post(path);
  showToast("已送出測試流量，正在等待規則引擎判定");
  setTimeout(() => {
    button.disabled = false;
    button.textContent = doneText;
  }, 2600);
}

$("simulateMediumBtn").addEventListener("click", async () => {
  await runSimulation("/api/simulate-medium", $("simulateMediumBtn"), "模擬中...", "模擬中風險");
});

$("simulateBtn").addEventListener("click", async () => {
  await runSimulation("/api/simulate", $("simulateBtn"), "模擬中...", "模擬高風險");
});

$("simulateFloodBtn").addEventListener("click", async () => {
  await runSimulation("/api/simulate-flood", $("simulateFloodBtn"), "灌流量中...", "模擬單端口洪水");
});

$("runCustom").addEventListener("click", async () => {
  const ports = [...document.querySelectorAll("#customPorts input:checked")].map((input) => Number(input.value));
  if (!ports.length) {
    $("customStatus").textContent = "請至少選擇一個端口";
    return;
  }
  const payload = {
    ports,
    connections: Number($("customConnections").value) || 1,
    payload_bytes: (Number($("customPayload").value) || 0) * 1024,
    delay_ms: Number($("customDelay").value) || 0,
    malicious_http: $("customMalicious").checked,
  };
  $("runCustom").disabled = true;
  $("runCustom").textContent = "執行中...";
  $("customStatus").textContent = "送出測試中（後端會套用參數上限）";
  await post("/api/reset");
  const result = await post("/api/simulate-custom", payload);
  if (result?.ok) {
    const actualConnections = Number(result.connections ?? payload.connections);
    const actualPayloadBytes = Number(result.payload_bytes ?? payload.payload_bytes);
    const actualPayloadKb = Math.round(actualPayloadBytes / 1024);
    const actualDelay = Number(result.delay_ms ?? payload.delay_ms);
    const actualPorts = Array.isArray(result.ports) ? result.ports.length : ports.length;
    const clamped =
      actualConnections !== payload.connections ||
      actualPayloadBytes !== payload.payload_bytes ||
      actualDelay !== payload.delay_ms;
    $("customConnections").value = actualConnections;
    $("customPayload").value = actualPayloadKb;
    $("customDelay").value = actualDelay;
    $("customStatus").textContent =
      `實際執行：${actualPorts} 端口 × ${actualConnections} 次連線 × ${actualPayloadKb} KB，` +
      `間隔 ${actualDelay} ms，等待規則引擎判定`;
    showToast(clamped ? "部分參數超過上限，已改用實際執行值" : "已送出測試");
  } else {
    $("customStatus").textContent = "測試送出失敗";
  }
  setTimeout(() => {
    $("runCustom").disabled = false;
    $("runCustom").textContent = "執行自訂測試";
  }, 2500);
});

$("testNotify").addEventListener("click", async () => {
  $("notifyStatus").textContent = "傳送中";
  $("notifyStatus").className = "status-chip warn";
  const result = await post("/api/test-notify");
  if (result?.ok) {
    $("notifyStatus").textContent = "已送出";
    $("notifyStatus").className = "status-chip ok";
    showToast("已送出 ntfy 測試通知");
  } else {
    $("notifyStatus").textContent = "失敗";
    $("notifyStatus").className = "status-chip bad";
    showToast("推播失敗，請檢查網路與 ntfy topic");
  }
});

$("analyzeBtn").addEventListener("click", async () => {
  $("analyzeBtn").disabled = true;
  $("analyzeBtn").textContent = "分析中...";
  const result = await post("/api/analyze");
  if (result === null) {
    refreshState();
    return;
  }
  if (result.ok) {
    showToast("LLM 分析已開始");
  } else if (result.busy) {
    showToast("LLM 分析正在進行中");
  } else if (result.empty) {
    showToast("最近 45 秒沒有可分析的事件");
  } else {
    showToast("目前無法開始 LLM 分析");
  }
  refreshState();
});

$("reportHtmlBtn").addEventListener("click", () => downloadAnalysisReport("html"));
$("reportMdBtn").addEventListener("click", () => downloadAnalysisReport("md"));

$("resetBtn").addEventListener("click", async () => {
  const result = await post("/api/reset");
  if (!result?.ok) return;
  refreshState();
  showToast("威脅狀態已重置；歷史事件保留");
});

$("clearHistoryBtn").addEventListener("click", async () => {
  if (!window.confirm("確定要清除 SQLite 裡的全部歷史事件、已保存的 AI 報告與等級取樣資料？此操作無法復原。")) return;
  const result = await post("/api/history/clear");
  if (!result?.ok) {
    showToast("清除歷史失敗");
    return;
  }
  events = [];
  renderEvents();
  refreshState();
  refreshAnalyses();
  refreshAnalytics();
  showToast(
    `已清除 ${result.removed ?? 0} 筆歷史事件、${result.removed_analyses ?? 0} 份 AI 報告、` +
    `${result.removed_level_samples ?? 0} 筆等級取樣`
  );
});

setInterval(() => { $("clock").textContent = formatClock(); }, 1000);
$("clock").textContent = formatClock();
refreshState();
refreshEvents();
refreshAnalyses();
refreshAnalytics();
pollTimer = setInterval(refreshState, 5000);
setInterval(refreshAnalytics, 15000);
