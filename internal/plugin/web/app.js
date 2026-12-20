"use strict";
const $ = id => document.getElementById(id);
const base = "/v0/management/plugins/better-cpa/", oauth = "/v8/management/oauth/";
const panelSession = document.body.hasAttribute("data-panel-session");
const gateway = "/better-cpa-session/";
const loginHint = "请登录 CPA 管理面板，在侧栏重新打开 Better CPA。";
let session = "", opening;
function sessionLabel(text, connected=false) {
  $("session").textContent = text;
  $("session").className = connected ? "badge normal" : "badge";
}
async function openSession() {
  if (window.parent === window) throw Error(loginHint);
  const r = await fetch(gateway+"open", {
    method:"POST", credentials:"same-origin", cache:"no-store", redirect:"error",
    headers:{"X-Better-CPA":"open"}
  });
  if (!r.ok) throw Error(loginHint);
  const data = await r.json();
  if (!/^[a-f0-9]{64}$/.test(data.session || "")) throw Error(loginHint);
  session = data.session;
  sessionLabel("已连接 · 服务器密钥",true);
}
if (panelSession) {
  $("key").remove();
  $("session").hidden = false;
  sessionLabel("正在连接面板…");
  window.addEventListener("pagehide",()=>{
    if (!session) return;
    const token = session;
    session = "";
    fetch(gateway+"close", {method:"POST", credentials:"omit", keepalive:true,
      redirect:"error", headers:{Authorization:"BetterCPA "+token}}).catch(()=>{});
  });
} else {
  $("key").hidden = false;
  $("refresh").textContent = "连接 / 刷新";
}
let current, rows = [], polling, flow, dirty = false, sequence = 0;
let accountPage = 1, accountPageSize = 9, accountDensity = "even";
const selectedAccounts = new Set();
const quotaState = new Map();
const watchedAutomation = new Set();
let pendingTest = null;
let noticeTimer;
function notice(message, warn = false, timeout = 0) {
  clearTimeout(noticeTimer);
  $("message").textContent = message;
  $("message").hidden = !message;
  $("message").className = warn ? "warn" : "";
  if (message && timeout > 0) {
    noticeTimer = setTimeout(() => {
      if ($("message").textContent === message) $("message").hidden = true;
    }, timeout);
  }
}
async function api(path, data, method = data ? "POST" : "GET") {
  const headers = {"Content-Type":"application/json"};
  let target = path.startsWith("/") ? path : base + path;
  if (panelSession) {
    if (!session) {
      opening ??= openSession().catch(e=>{sessionLabel("面板未连接");throw e;}).finally(()=>{opening=null;});
      await opening;
    }
    headers.Authorization = "BetterCPA " + session;
    target = gateway + target.slice(1);
  } else if ($("key").value.trim()) headers.Authorization = "Bearer " + $("key").value.trim();
  const response = await fetch(target, {
    method, headers, credentials:panelSession?"omit":"same-origin", redirect:"error", cache:"no-store",
    body: data ? JSON.stringify(data) : undefined
  });
  const r = await response.json().catch(() => null);
  if (!response.ok || !r) {
    if (response.status === 401 || response.status === 403) {
      if (panelSession) {
        session = "";
        sessionLabel("会话已失效");
        throw Error(loginHint);
      }
      throw Error("请输入有效的 CPA 管理密钥。");
    }
    if (path === "import" && r?.failed_index) {
      $("previewText").textContent = "第 " + r.failed_index + " 条写入失败，请仅重试未保存项。已保存文件\n" + r.imported.join("\n");
    }
    throw Error(!path.startsWith("/") && typeof r?.error === "string" ? r.error : "CPA 请求失败，HTTP " + response.status);
  }
  return r;
}
function action(id, fn) {
  $(id).onclick = async () => {
    try { await fn(); } catch(e) { notice(e.message,true); }
  };
}
function node(tag, text, cls) {
  const n = document.createElement(tag);
  if (text !== undefined) n.textContent = text;
  if (cls) n.className = cls;
  return n;
}
function btn(text, fn) {
  const b = node("button",text);
  b.onclick = async () => {
    b.disabled = true;
    try { await fn(); } catch(e) { notice(e.message,true); }
    finally { b.disabled = false; }
  };
  return b;
}
function date(s) {return s ? new Date(s).toLocaleString("zh-CN",{hour12:false}) : "—";}
function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return "";
  if (bytes < 1024) return bytes + " B";
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1).replace(/\.0$/, "") + " KB";
  return (bytes / 1024 / 1024).toFixed(1).replace(/\.0$/, "") + " MB";
}
function shortDate(value) {
  if (!value) return "";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return "";
  return d.toLocaleString("zh-CN", {month:"2-digit", day:"2-digit", hour:"2-digit", minute:"2-digit", hour12:false});
}
function updateBatchControls() {
  if (!current) return;
  const count = selectedAccounts.size, running = !!current.running, ready = !!current.ready;
  $("selectedCount").textContent = "已选 " + count + " 项";
  $("clearSelection").disabled = !count;
  $("batchBar").hidden = count === 0;
  document.body.classList.toggle("af-batch-open", count > 0);
  document.querySelectorAll("[data-batch-test]").forEach(b=>{ b.disabled = !count || running; });
  document.querySelectorAll("[data-batch-auto]").forEach(b=>{ b.disabled = !count || !ready; });
  document.querySelectorAll("[data-batch-status]").forEach(b=>{ b.disabled = !count || !ready || running; });
}
function visibleAccountList() {
  const list = filterAccounts(current?.accounts || [], $("search").value, $("statusFilter").value);
  const sort = $("sortBy")?.value || "default";
  if (sort === "az") {
    list.sort((a,b) => String(a.email || a.name || a.id).localeCompare(String(b.email || b.name || b.id), "zh-CN"));
  } else if (sort === "priority") {
    list.sort((a,b) => (Number(b.priority) || 0) - (Number(a.priority) || 0) ||
      String(a.email || a.name || a.id).localeCompare(String(b.email || b.name || b.id), "zh-CN"));
  }
  return list;
}
function currentPageAccounts() {
  const list = visibleAccountList();
  const start = (accountPage - 1) * accountPageSize;
  return list.slice(start, start + accountPageSize);
}
function quotaPlanLabel(value) {
  const key = String(value || "").trim().toLowerCase();
  const labels = {
    plus: "Plus", team: "Team", free: "Free", pro: "Pro 200", prolite: "Pro 100",
    "pro-lite": "Pro 100", pro_lite: "Pro 100", promax: "Pro 500", "pro-max": "Pro 500",
    pro_max: "Pro 500", self_serve_business_prolite: "Business Premium",
  };
  return labels[key] || String(value || "");
}
function quotaResetText(window) {
  if (!window) return "";
  let date = window.reset_at ? new Date(window.reset_at) : null;
  if ((!date || Number.isNaN(date.getTime())) && Number.isFinite(window.reset_after_seconds)) {
    date = new Date(Date.now() + window.reset_after_seconds * 1000);
  }
  if (!date || Number.isNaN(date.getTime())) return "";
  return date.toLocaleString("zh-CN", {month:"2-digit", day:"2-digit", hour:"2-digit", minute:"2-digit", hour12:false});
}
function renderQuotaSection(a) {
  const state = quotaState.get(a.id);
  if (!state) return null;
  const box = node("div", undefined, "af-quota");
  const head = node("div", undefined, "af-quotaHead");
  head.append(node("span", "额度", "af-healthLabel"));
  if (state.status === "loading") {
    head.append(node("span", "查询中…", "af-quotaUpdated"));
    box.append(head, node("div", "正在查询额度…", "af-quotaMessage"));
    return box;
  }
  if (state.status === "error") {
    head.append(node("span", "查询失败", "af-quotaUpdated"));
    box.append(head, node("div", "额度查询失败：" + (state.error || "未知错误"), "af-quotaMessage af-quotaError"));
    return box;
  }
  const data = state.data || {};
  if (data.fetched_at) head.append(node("span", "更新 " + shortDate(data.fetched_at), "af-quotaUpdated"));
  box.append(head);
  const plan = node("div", undefined, "af-codexPlan");
  if (data.plan_type) {
    const item = node("span", undefined, "af-codexPlanItem");
    item.append(node("span", "方案", "af-codexPlanLabel"), node("span", quotaPlanLabel(data.plan_type), "af-codexPlanValue"));
    plan.append(item);
  }
  if (data.subscription_active_until) {
    const item = node("span", undefined, "af-codexPlanItem");
    item.append(node("span", "续期时间", "af-codexPlanLabel"), node("span", shortDate(data.subscription_active_until), "af-codexPlanValue"));
    plan.append(item);
  }
  if (data.credits_unlimited || data.credit_balance !== undefined) {
    const item = node("span", undefined, "af-codexPlanItem");
    item.append(node("span", "Credit 余额", "af-codexPlanLabel"),
      node("span", data.credits_unlimited ? "无限额" : data.credit_balance, "af-codexPlanValue"));
    plan.append(item);
  }
  if (Number.isFinite(data.reset_credits_available)) {
    const item = node("span", undefined, "af-codexPlanItem");
    item.append(node("span", "重置券", "af-codexPlanLabel"), node("span", String(data.reset_credits_available), "af-codexPlanValue"));
    plan.append(item);
  }
  if (plan.childNodes.length) box.append(plan);
  const windows = Array.isArray(data.windows) ? data.windows : [];
  if (!windows.length) {
    box.append(node("div", "暂无额度数据", "af-quotaMessage"));
    return box;
  }
  for (const window of windows) {
    const remaining = typeof window.remaining_percent === "number" ? Math.round(window.remaining_percent) : null;
    const tone = remaining === null ? "" : remaining >= 70 ? " high" : remaining >= 30 ? " medium" : " low";
    const row = node("div", undefined, "af-quotaRow");
    const rowHead = node("div", undefined, "af-quotaRowHead");
    rowHead.append(node("span", window.label || "额度", "af-quotaModel"),
      node("span", remaining === null ? "额度未知" : "剩余 " + remaining + "%", "af-quotaPercent" + tone));
    row.append(rowHead);
    const bar = node("div", undefined, "af-quotaBar");
    const fill = node("span", undefined, "af-quotaFill" + tone);
    fill.style.width = (remaining === null ? 0 : Math.max(0, Math.min(100, remaining))) + "%";
    bar.append(fill);
    row.append(bar);
    const reset = quotaResetText(window);
    if (reset || window.limit_reached) {
      const meta = node("div", undefined, "af-quotaMeta");
      if (window.limit_reached) meta.append(node("span", "额度已用尽", "af-quotaWarn"));
      if (reset) meta.append(node("span", "重置 " + reset));
      row.append(meta);
    }
    box.append(row);
  }
  return box;
}
async function refreshQuotas(accounts) {
  if (!current?.ready) return notice("请先配置服务端管理密钥，再查询额度。", true);
  const targets = [...new Map((accounts || []).filter(a => a && a.id).map(a => [a.id, a])).values()];
  if (!targets.length) return notice("当前页没有可查询额度的账号。", true);
  for (const a of targets) quotaState.set(a.id, {status:"loading"});
  renderAccounts();
  let ok = 0, failed = 0;
  for (const a of targets) {
    try {
      const data = await api("quota-query", {id:a.id});
      quotaState.set(a.id, {status:"success", data});
      ok++;
    } catch (error) {
      quotaState.set(a.id, {status:"error", error:error.message});
      failed++;
    }
  }
  renderAccounts();
  notice("额度查询完成：" + ok + " 个成功" + (failed ? "，" + failed + " 个失败" : ""), failed > 0);
}
function accountCard(a, index) {
  const {state} = current;
  const linked = !!a.email && state.links[a.id] === a.email.trim().toLowerCase();
  const automation = state.automation?.[a.id];
  const actions = accountActions(a);
  const history = (state.history?.[a.id] || []).slice();
  const last = history.at(-1);
  const selected = selectedAccounts.has(a.id);
  const busy = automation?.state === "running";
  const card = node("article", undefined, [
    "af-card", a.disabled ? "af-cardDisabled" : "", selected ? "af-cardSelected" : "",
    accountDensity === "compact" ? "af-cardCompact" : ""
  ].filter(Boolean).join(" "));
  card.style.setProperty("--card-delay", Math.min(index, 12) * 18 + "ms");

  const head = node("header", undefined, "af-head");
  const selection = node("label", undefined, "af-selection");
  const checkbox = node("input");
  checkbox.type = "checkbox"; checkbox.checked = selected;
  checkbox.setAttribute("aria-label", "选择认证文件 " + (a.name || a.email || a.id));
  const box = node("span", selected ? "✓" : "", "af-box" + (selected ? " af-boxChecked" : ""));
  checkbox.onchange = () => {
    if (checkbox.checked) selectedAccounts.add(a.id); else selectedAccounts.delete(a.id);
    box.textContent = checkbox.checked ? "✓" : "";
    box.classList.toggle("af-boxChecked", checkbox.checked);
    card.classList.toggle("af-cardSelected", checkbox.checked);
    updateBatchControls();
  };
  selection.append(checkbox, box);
  const identity = node("h3", undefined, "af-identity");
  identity.append(node("span", a.provider || "Codex", "af-providerBadge"),
    node("span", a.email || a.name || "未提供邮箱", "af-account" + (!a.email ? " af-accountMono" : "")));
  head.append(selection, identity);
  card.append(head);
  if (a.name) card.append(node("p", a.name, "af-fileName"));
  if (a.note) card.append(node("p", a.note, "af-note"));

  const warnings = [];
  if (!a.known) warnings.push("无法读取账号配置，请刷新或检查认证文件");
  if (a.use_siwc && !a.bound) warnings.push("SIWC 绑定不完整，自动绑定或手动授权后可恢复");
  if (warnings.length) {
    const warning = node("div", undefined, "af-warning");
    warning.append(node("span", warnings.join(" · ")));
    card.append(warning);
  }
  if (a.requires_sign_in) {
    const row = node("div", undefined, "af-signIn");
    const status = node("span", undefined, "af-signInStatus");
    status.append(node("span", undefined, "af-signInDot"), node("span", "需要重新登录"));
    row.append(status);
    if (a.credential_saved && current.ready) {
      const relogin = btn("自动重新登录", () => runAutomation(a, "relogin"));
      relogin.className = "af-signInAction"; relogin.disabled = busy || current.running;
      row.append(relogin);
    } else {
      const manual = btn("手动重新登录", () => authorize(a, false));
      manual.className = "af-signInAction";
      row.append(manual);
    }
    card.append(row);
  }

  const health = node("div", undefined, "af-health");
  const healthHead = node("div", undefined, "af-healthHead");
  healthHead.append(node("span", "巡检记录", "af-healthLabel"));
  const normal = history.filter(h => h.verdict === "normal").length;
  const risk = history.filter(h => h.verdict === "risk").length;
  const counts = node("span", undefined, "af-healthCounts");
  counts.append(node("span", "正常 " + normal, "af-countOk" + (normal ? " af-countLive" : "")),
    node("span", "风险 " + risk, "af-countFail" + (risk ? " af-countLive" : "")));
  healthHead.append(counts);
  const statusBar = node("div", undefined, "af-statusBar");
  const blocks = node("div", undefined, "af-statusBlocks");
  const recent = history.slice(-7);
  while (recent.length < 7) recent.unshift(null);
  for (const h of recent) {
    const wrapper = node("span", undefined, "af-statusBlockWrapper");
    const block = node("span", undefined, "af-statusBlock" + (h ? " " + h.verdict : ""));
    if (h) wrapper.title = [date(h.at), h.method, h.model, h.detail, h.action].filter(Boolean).join(" · ");
    wrapper.append(block); blocks.append(wrapper);
  }
  const rate = history.length ? Math.round(normal / history.length * 100) : null;
  statusBar.append(blocks, node("span", rate === null ? "—" : rate + "%", "af-statusRate" + (rate === null ? "" : rate >= 90 ? " high" : rate >= 50 ? " medium" : " low")));
  health.append(healthHead, statusBar);
  const verdict = last ? verdictLabel(last.verdict) : "";
  const lastClass = "af-lastResult" + (last ? " " + (last.verdict === "normal" ? "af-verdictNormal" : last.verdict === "risk" ? "af-verdictRisk" : "af-verdictUnknown") : "");
  health.append(node("p", last ? [last.method, verdict, last.detail, last.action, date(last.at)].filter(Boolean).join(" · ") : "尚未检查", lastClass));
  card.append(health);

  const badges = node("div", undefined, "af-pluginBadges");
  const modeText = !a.known ? "配置未知" : a.use_siwc ? (a.bound ? "SIWC 已绑定" : "SIWC 未绑定") : "模型指纹";
  if (!a.use_siwc || !a.known) badges.append(node("span", modeText, "af-miniBadge " + (a.known && !(a.use_siwc && !a.bound) ? "good" : "warn")));
  badges.append(node("span", a.credential_saved ? "凭据已保存" : "凭据未保存", "af-miniBadge " + (a.credential_saved ? "good" : "")));
  if (linked) badges.append(node("span", "已关联邮箱", "af-miniBadge good"));
  if (automation?.state === "running") {
    badges.append(node("span", "自动化进行中" + (automation.step ? " · " + automation.step : ""), "af-miniBadge"));
  }
  if (a.credential_saved && !current.ready) badges.append(node("span", "已保存凭据 · 配置管理密钥后可自动化", "af-miniBadge"));
  card.append(badges);

  if (a.use_siwc) {
    const siwc = node("div", undefined, "af-siwcRow");
    siwc.append(node("span", a.bound ? "SIWC 有效" : "SIWC 未绑定", "af-miniBadge " + (a.bound ? "good" : "warn")));
    card.append(siwc);
  }

  const meta = node("div", undefined, "af-metaRow");
  const bits = [];
  const size = formatBytes(a.size); if (size) bits.push(node("span", size));
  const modified = shortDate(a.modtime); if (modified) bits.push(node("span", modified));
  if (Number.isFinite(a.priority)) bits.push(node("span", "优先级 " + a.priority, "af-metaChip"));
  if (bits.length) {
    bits.forEach((bit, i) => { if (i) meta.append(node("span", "·", "af-metaDivider")); meta.append(bit); });
    card.append(meta);
  }

  const quotaBox = renderQuotaSection(a);
  if (quotaBox) card.append(quotaBox);

  const footer = node("footer", undefined, "af-actions");
  const main = node("div", undefined, "af-actionsMain");
  const quotaButton = btn(quotaState.get(a.id)?.status === "loading" ? "查询中…" : "刷新额度", () => refreshQuotas([a]));
  quotaButton.className = "af-btn af-btnSecondary";
  quotaButton.title = "仅刷新该认证文件的额度";
  quotaButton.disabled = !current.ready || quotaState.get(a.id)?.status === "loading";
  main.append(quotaButton);
  if (current.ready) {
    const fingerprint = btn("指纹测试", () => runSingleTest(a, "fingerprint"));
    fingerprint.className = "af-btn af-btnSecondary"; fingerprint.disabled = current.running || busy;
    main.append(fingerprint);
    const siwcTest = btn("SIWC 测试", () => runSingleTest(a, "siwc"));
    siwcTest.className = "af-btn af-btnSecondary"; siwcTest.disabled = current.running || busy;
    main.append(siwcTest);
    if (a.credential_saved && actions.bind) {
      const autoSIWC = btn("自动绑定 SIWC", () => runAutomation(a, "siwc"));
      autoSIWC.className = "af-btn af-btnSecondary"; autoSIWC.disabled = busy;
      main.append(autoSIWC);
    }
  }
  if (actions.bind) {
    const manual = btn("手动绑定 SIWC", () => authorize(a, true));
    manual.className = "af-btn af-btnGhost"; main.append(manual);
  }
  if (actions.relogin && !a.requires_sign_in) {
    const manual = btn("手动重新登录", () => authorize(a, false));
    manual.className = "af-btn af-btnGhost"; main.append(manual);
  }
  if (linked) {
    const unlink = btn("解除关联", async () => { await api("links", {remove:a.id}); await refresh(); });
    unlink.className = "af-btn af-btnGhost"; main.append(unlink);
  }
  if (busy) {
    const stop = btn("停止", async () => { await api("automation/cancel", {id:a.id}); await refresh(); });
    stop.className = "af-btn af-btnSecondary"; main.append(stop);
  }
  footer.append(main);

  const toggleWrap = node("div", undefined, "af-toggleWrap");
  toggleWrap.append(node("span", "启用", "af-toggleLabel"));
  const toggle = node("label", undefined, "af-switch");
  const switchInput = node("input");
  switchInput.type = "checkbox"; switchInput.checked = !a.disabled;
  switchInput.disabled = !current.ready || current.running || busy;
  switchInput.setAttribute("aria-label", "启用认证文件 " + (a.name || a.email || a.id));
  switchInput.onchange = async () => {
    switchInput.disabled = true;
    try {
      const r = await api("status", {id:a.id, disabled:!switchInput.checked});
      notice(r.changed ? (r.disabled ? "账号已停用：" : "账号已启用：") + (a.email || a.name) : "账号状态未变化");
      await refresh();
    } catch (error) {
      switchInput.checked = !switchInput.checked;
      switchInput.disabled = false;
      notice(error.message, true);
    }
  };
  const track = node("span", undefined, "af-switchTrack");
  track.append(node("span", undefined, "af-switchThumb"));
  toggle.append(switchInput, track);
  toggleWrap.append(toggle);
  footer.append(toggleWrap);
  card.append(footer);
  return card;
}
function renderTestSummary() {
  const box = $("testSummary");
  const summary = summarizeTestReport(current?.accounts || [], current?.state || {});
  if (!summary) {
    box.hidden = true;
    box.replaceChildren();
    return;
  }
  const running = !!current.running && current.state?.report?.started === summary.report.started;
  box.hidden = false;
  box.className = "af-testSummary " + (running ? "running" : summary.hasProblems ? "warn" : "success");
  const head = node("div", undefined, "af-testSummaryHead");
  head.append(node("strong", "最近 " + summary.label, "af-testSummaryTitle"),
    node("span", running ? "测试中 " + summary.done + "/" + summary.total : summary.hasProblems ? "需关注" : "全部正常", "af-testSummaryState"));
  const detail = node("div", undefined, "af-testSummaryBody");
  if (running) {
    detail.append(node("span", "已完成 " + summary.done + "/" + summary.total));
  } else {
    detail.append(node("span", ["正常 " + summary.counts.normal, "风险 " + summary.counts.risk, "未判定 " + summary.counts.unknown, "完成 " + summary.done + "/" + summary.total].join(" · ")));
    if (summary.findings.length === 1) {
      const item = summary.findings[0];
      detail.append(node("span", [item.account.email || item.account.name || item.account.id, verdictLabel(item.finding.verdict), item.finding.detail].filter(Boolean).join(" · "), "af-testSummaryDetail"));
    } else {
      const issues = summary.findings.filter(item => item.finding.verdict !== "normal").slice(0, 2)
        .map(item => [item.account.email || item.account.name || item.account.id, verdictLabel(item.finding.verdict), item.finding.detail].filter(Boolean).join(" · "));
      if (issues.length) detail.append(node("span", issues.join("；"), "af-testSummaryDetail af-testSummaryIssue"));
    }
    if (summary.report.error) detail.append(node("span", "错误：" + summary.report.error, "af-testSummaryDetail af-testSummaryIssue"));
  }
  box.replaceChildren(head, detail);
}
function renderAccounts() {
  if (!current) return;
  const accounts = current.accounts || [];
  $("oauthTotal").textContent = accounts.length + " 个凭证";
  $("oauthActive").textContent = accounts.filter(a => !a.disabled).length + " 个启用";
  $("oauthProblem").textContent = accounts.filter(accountNeedsAttention).length + " 个异常";

  const filtered = visibleAccountList();
  const totalPages = Math.max(1, Math.ceil(filtered.length / accountPageSize));
  accountPage = Math.min(Math.max(1, accountPage), totalPages);
  const pageItems = currentPageAccounts();
  const grid = $("accounts");
  grid.replaceChildren();
  grid.classList.toggle("af-gridCompact", accountDensity === "compact");
  pageItems.forEach((a, i) => grid.append(accountCard(a, i)));

  const empty = $("oauthEmpty");
  if (!filtered.length) {
    grid.hidden = true; empty.hidden = false;
    const hasAccounts = accounts.length > 0;
    $("oauthEmptyTitle").textContent = hasAccounts ? "没有匹配的凭证" : "还没有凭证";
    $("oauthEmptyDesc").textContent = hasAccounts ? "换个关键词，或清除筛选条件。" : "上传认证文件，或通过 OAuth 连接一个提供商开始使用。";
    $("oauthEmptyImport").hidden = hasAccounts;
    $("oauthEmptyClear").hidden = !hasAccounts;
  } else {
    grid.hidden = false; empty.hidden = true;
  }
  $("pageInfo").textContent = "第 " + accountPage + " / " + totalPages + " 页 · 共 " + filtered.length + " 个文件";
  $("prevPage").disabled = accountPage <= 1;
  $("nextPage").disabled = accountPage >= totalPages;
  updateBatchControls();
}
function renderMatches() {
  const tbody = $("matches");
  tbody.replaceChildren();
  const results = matchedFiles(rows, current?.accounts || []);
  for (const r of results) {
    const tr = tbody.insertRow();
    const credentialStatus = r.error ? "—" : (r.password && r.twofa ? "已识别" : "—");
    for (const value of [r.line,r.email || "—",credentialStatus,r.reason || r.file.name]) tr.insertCell().textContent = value;
  }
  if (!results.length) {
    const cell = tbody.insertRow().insertCell();
    cell.colSpan = 4; cell.className = "empty";
    cell.textContent = "粘贴整段文本后，这里只显示自动提取出的账号记录。";
  }
  const count = results.filter(r=>r.file).length;
  $("link").disabled = !count;
  $("link").textContent = "保存关联 ("+count+")";
}
async function refresh() {
  const n = ++sequence;
  const data = await api("state");
  if (n !== sequence) return;
  current = data;
  const {accounts,state,running,ready,models,storage_error} = data;
  const accountIDs = new Set(accounts.map(a=>a.id));
  for (const id of selectedAccounts) if (!accountIDs.has(id)) selectedAccounts.delete(id);
  for (const id of quotaState.keys()) if (!accountIDs.has(id)) quotaState.delete(id);
  for (const [id, automation] of Object.entries(state.automation || {})) {
    if (!watchedAutomation.has(id) || automation.state === "running") continue;
    watchedAutomation.delete(id);
    const account = accounts.find(a=>a.id===id);
    const actionLabel = automation.action === "relogin" ? "自动重新登录" : "自动绑定 SIWC";
    const outcome = automation.state === "success" ? "已完成" : automation.state === "canceled" ? "已停止" : "失败：" + (automation.message || "请稍后重试");
    notice(actionLabel + " · " + (account?.email || id) + " · " + outcome, automation.state !== "success", 8000);
  }
  const c = state.config, r = state.report;
  $("count").textContent = accounts.length;
  $("offCount").textContent = accounts.filter(a=>a.disabled).length;
  $("onCount").textContent = accounts.filter(a=>!a.disabled).length;
  $("siwcCount").textContent = accounts.filter(a=>a.use_siwc).length;
  if (!dirty) {
    $("model").replaceChildren(...models.map(m=>new Option(m,m)));
    $("model").value = c.model;
  }
  for (const group of ["active","inactive"]) {
    if (!dirty) {
      $(group).checked = c[group].on;
      $(group+"Min").value = c[group].minutes;
    }
    $(group+"Next").textContent = c[group].on ? "下次巡检 "+date(c[group].next) : "定时巡检已关闭";
  }
  $("ready").textContent = ready ? "已配置本机管理密钥，执行前将核验 CPA。" : "未配置服务端管理密钥，当前仅支持手动检测。";
  $("apply").disabled = !ready;
  if (!ready) $("apply").checked = false;
  $("save").disabled = running;
  $("cancel").hidden = !running;
  document.querySelectorAll("[data-run]").forEach(b=>b.disabled=running);
  const runLabel = r.group==="selected" ? (r.mode==="siwc"?"批量 SIWC 测试":"批量指纹测试") : r.group==="active" ? "已启用组" : "已停用组";
  const runMode = r.group==="selected" ? "" : (r.apply?"同步启停":"仅检测");
  $("runStatus").textContent = !r.started ? "暂无巡检记录" :
    [runLabel,runMode,running?"检查中":"已结束",r.done+"/"+r.total,date(r.started),r.error].filter(Boolean).join(" · ");
  renderAccounts();renderTestSummary();renderMatches();
  if (storage_error) notice(storage_error,true);
  else watchPendingTest(data);
  clearTimeout(polling);
  const autoRunning = Object.values(state.automation || {}).some(x => x.state === "running");
  if (running || autoRunning) polling=setTimeout(()=>refresh().catch(e=>notice(e.message,true)),2500);
}
async function requestTest(ids, mode) {
  const response = await api("run", {ids, mode});
  pendingTest = {ids:new Set(ids), mode, started:""};
  return response;
}
async function startTest(ids, mode) {
  if (!ids.length) return;
  const label = mode==="siwc" ? "SIWC 测试" : "指纹测试";
  const cost = mode==="siwc" ? "每个账号消耗 1 次模型请求。" : "每个账号最多消耗 3 次模型请求。";
  if (!confirm("将对 "+ids.length+" 个账号执行"+label+"，"+cost+"继续？")) return;
  const response = await requestTest(ids, mode);
  notice("已开始"+label+"："+response.count+" 个账号");
  return response;
}
async function runSingleTest(a, mode) {
  const label = mode==="siwc" ? "SIWC 测试" : "指纹测试";
  if (!confirm("将对 " + (a.email || a.name) + " 执行" + label + "，继续？")) return;
  await requestTest([a.id], mode);
  notice("已开始" + label + "：" + (a.email || a.name));
  await refresh();
}
function watchPendingTest(data) {
  if (!pendingTest) return;
  const report = data.state?.report;
  if (!report || report.group !== "selected" || report.mode !== pendingTest.mode) return;
  if (!pendingTest.started) pendingTest.started = report.started || "";
  if (!pendingTest.started || report.started !== pendingTest.started || data.running) return;
  const summary = summarizeTestReport(data.accounts || [], data.state || {});
  const targets = pendingTest.ids;
  pendingTest = null;
  if (!summary) {
    notice("测试已结束，但没有返回结果摘要。", true, 12000);
    return;
  }
  const items = summary.findings.filter(item => targets.has(item.account.id));
  if (!items.length) {
    notice(summary.label + "结束，但没有返回账号结果" + (report.error ? "：" + report.error : "。"), true, 12000);
    return;
  }
  if (targets.size === 1 && items.length === 1) {
    const item = items[0];
    const verdict = verdictLabel(item.finding.verdict);
    const message = summary.label + "完成 · " + (item.account.email || item.account.name || item.account.id) + " · " + verdict +
      (item.finding.detail ? " · " + item.finding.detail : "") + (report.error ? " · " + report.error : "");
    notice(message, item.finding.verdict !== "normal" || !!report.error, 12000);
    return;
  }
  const counts = {normal:0, risk:0, unknown:0};
  for (const item of items) {
    const verdict = item.finding.verdict;
    counts[Object.prototype.hasOwnProperty.call(counts, verdict) ? verdict : "unknown"]++;
  }
  const missing = Math.max(0, targets.size - items.length);
  const message = summary.label + "完成：正常 " + counts.normal + " · 风险 " + counts.risk + " · 未判定 " + counts.unknown +
    (missing ? " · 未返回 " + missing : "") + (report.error ? " · " + report.error : "");
  notice(message, counts.risk > 0 || counts.unknown > 0 || missing > 0 || !!report.error, 12000);
}
async function runBatchTest(mode) {
  const ids = [...selectedAccounts];
  const response = await startTest(ids, mode);
  if (!response) return;
  selectedAccounts.clear(); renderAccounts();
  await refresh();
}
async function runBatchAutomation(action) {
  const ids = [...selectedAccounts];
  if (!ids.length) return;
  if (!current?.ready) return notice("请先配置服务端管理密钥，再执行自动化。", true);
  const label = action==="siwc" ? "自动绑定 SIWC" : "自动重新登录";
  if (!confirm("将为已选的 "+ids.length+" 个账号启动"+label+"，不符合条件或正在运行的账号会自动跳过。继续？")) return;
  const response = await api("automation", {ids, action});
  selectedAccounts.clear(); renderAccounts();
  const skipped = response.skipped || 0;
  notice("已启动 "+response.started+" 个"+label+"任务"+(skipped?"，跳过 "+skipped+" 个":""), response.started===0 || skipped>0);
  await refresh();
}
async function runBatchStatus(disabled) {
  const ids = [...selectedAccounts];
  if (!ids.length) return;
  if (!current?.ready) return notice("请先配置服务端管理密钥，再修改账号状态。", true);
  const label = disabled ? "停用" : "启用";
  if (!confirm("将" + label + "已选的 " + ids.length + " 个账号？")) return;
  let ok = 0, failed = 0;
  for (const id of ids) {
    try { await api("status", {id, disabled}); ok++; } catch { failed++; }
  }
  selectedAccounts.clear(); renderAccounts();
  notice(label + "完成：" + ok + " 个" + (failed ? "，失败 " + failed + " 个" : ""), failed > 0);
  await refresh();
}

for (const b of document.querySelectorAll("[data-tab]")) b.onclick=()=>{
  document.querySelectorAll("section").forEach(s=>s.hidden=s.id!==b.dataset.tab);
  document.querySelectorAll("[data-tab]").forEach(t=>t.classList.toggle("selected",t===b));
};
const searchInput = $("search");
function unlockSearch() {
  if (!searchInput.readOnly) return;
  searchInput.value = "";
  searchInput.readOnly = false;
}
searchInput.addEventListener("pointerdown", unlockSearch, {passive:true});
searchInput.addEventListener("touchstart", unlockSearch, {passive:true});
searchInput.addEventListener("focus", unlockSearch);
searchInput.addEventListener("keydown", unlockSearch);
searchInput.value = "";
searchInput.oninput = () => { accountPage = 1; renderAccounts(); };
document.querySelectorAll("[data-status-filter]").forEach(button => button.onclick = () => {
  const value = button.dataset.statusFilter;
  $("statusFilter").value = value;
  document.querySelectorAll("[data-status-filter]").forEach(item => {
    const active = item === button;
    item.classList.toggle("af-segmentActive", active);
    item.setAttribute("aria-pressed", String(active));
  });
  accountPage = 1;
  renderAccounts();
});
$("sortBy").onchange = () => { accountPage = 1; renderAccounts(); };
$("prevPage").onclick = () => { if (accountPage > 1) { accountPage--; renderAccounts(); } };
$("nextPage").onclick = () => {
  const totalPages = Math.max(1, Math.ceil(visibleAccountList().length / accountPageSize));
  if (accountPage < totalPages) { accountPage++; renderAccounts(); }
};
$("pageSize").onchange = () => {
  accountPageSize = Math.min(30, Math.max(3, Number($("pageSize").value) || 9));
  $("pageSize").value = accountPageSize;
  accountPage = 1;
  renderAccounts();
};
document.querySelectorAll("[data-density]").forEach(button => button.onclick = () => {
  accountDensity = button.dataset.density === "compact" ? "compact" : "even";
  document.querySelectorAll("[data-density]").forEach(item => {
    const active = item === button;
    item.classList.toggle("af-densityActive", active);
    item.setAttribute("aria-pressed", String(active));
  });
  renderAccounts();
});
const displayMenu = $("displayMenu"), displayPopover = $("displayPopover"), displayOptions = $("displayOptions");
function closeDisplayPopover() {
  displayPopover.hidden = true;
  displayOptions.classList.remove("af-displayButtonActive");
  displayOptions.setAttribute("aria-expanded", "false");
}
displayOptions.onclick = event => {
  event.stopPropagation();
  const opening = displayPopover.hidden;
  displayPopover.hidden = !opening;
  displayOptions.classList.toggle("af-displayButtonActive", opening);
  displayOptions.setAttribute("aria-expanded", String(opening));
};
document.addEventListener("click", event => { if (!displayMenu.contains(event.target)) closeDisplayPopover(); });
document.addEventListener("keydown", event => { if (event.key === "Escape") closeDisplayPopover(); });
$("oauthImport").onclick = () => document.querySelector('[data-tab="importer"]').click();
$("oauthEmptyImport").onclick = () => document.querySelector('[data-tab="importer"]').click();
$("oauthEmptyClear").onclick = () => {
  searchInput.value = "";
  $("statusFilter").value = "all";
  document.querySelectorAll("[data-status-filter]").forEach(item => {
    const active = item.dataset.statusFilter === "all";
    item.classList.toggle("af-segmentActive", active);
    item.setAttribute("aria-pressed", String(active));
  });
  accountPage = 1;
  renderAccounts();
};
action("oauthRefresh", async () => { notice(""); await refresh(); });
action("refreshQuotas", async () => { await refreshQuotas(currentPageAccounts()); });
for (const b of document.querySelectorAll("[data-select-page]")) b.onclick = () => {
  for (const a of currentPageAccounts()) selectedAccounts.add(a.id);
  renderAccounts();
};
for (const b of document.querySelectorAll("[data-select-filtered]")) b.onclick = () => {
  for (const a of visibleAccountList()) selectedAccounts.add(a.id);
  renderAccounts();
};
for (const b of document.querySelectorAll("[data-invert-page]")) b.onclick = () => {
  for (const a of currentPageAccounts()) {
    if (selectedAccounts.has(a.id)) selectedAccounts.delete(a.id); else selectedAccounts.add(a.id);
  }
  renderAccounts();
};
$("clearSelection").onclick = () => { selectedAccounts.clear(); renderAccounts(); };
document.querySelectorAll("[data-batch-test]").forEach(b => b.onclick = async () => {
  b.disabled = true;
  try { await runBatchTest(b.dataset.batchTest); }
  catch(error) { notice(error.message, true); }
  finally { updateBatchControls(); }
});
document.querySelectorAll("[data-batch-auto]").forEach(b => b.onclick = async () => {
  b.disabled = true;
  try { await runBatchAutomation(b.dataset.batchAuto); }
  catch(error) { notice(error.message, true); }
  finally { updateBatchControls(); }
});
document.querySelectorAll("[data-batch-status]").forEach(b => b.onclick = async () => {
  b.disabled = true;
  try { await runBatchStatus(b.dataset.batchStatus === "true"); }
  catch(error) { notice(error.message, true); }
  finally { updateBatchControls(); }
});
window.addEventListener("pageshow", event => {
  if (!event.persisted) return;
  searchInput.value = ""; searchInput.readOnly = true; accountPage = 1; renderAccounts();
});
if (!panelSession) $("key").onkeydown=e=>{if(e.key==="Enter")$("refresh").click();};
action("refresh",async()=>{notice("");await refresh();});
for (const id of ["active","inactive","activeMin","inactiveMin","model"]) $(id).oninput=()=>dirty=true;
action("save",async()=>{
  const group=id=>({on:$(id).checked,minutes:Number($(id+"Min").value)});
  const config={model:$("model").value,active:group("active"),inactive:group("inactive")};
  if ((config.active.on || config.inactive.on) && !confirm("定时巡检会消耗额度并自动变更账号状态。确认保存？"))return;
  await api("schedule",config,"PUT");dirty=false;notice("巡检计划已保存");await refresh();
});
for (const b of document.querySelectorAll("[data-run]")) b.onclick=async()=>{
  if (dirty) return notice("请先保存计划，再按新配置检查。",true);
  const apply=$("apply").checked;
  if (!confirm("检查该组全部账号将消耗模型额度。"+(apply?"将自动变更启停状态。":"仅检测，保持原状态。"))) return;
  try {await api("run",{group:b.dataset.run,apply});notice("");await refresh();}
  catch(e){notice(e.message,true);}
};
action("cancel",async()=>{await api("cancel",{});await refresh();});
$("json").oninput=()=>{$("import").disabled=true;$("previewText").textContent="";};
action("clear",()=>{$("json").value="";$("json").oninput();});
action("preview",async()=>{
  const text=$("json").value;
  const r=await api("import",{text,import:false});
  if ($("json").value!==text)return;
  $("previewText").textContent = "可导入 "+r.count+" 条，跳过序号 "+(r.skipped?.join(", ")||"无")+"\n"+
    r.records.map(x=>[x.index,x.type,x.email||"—",x.keys.join(", ")].join(" · ")).join("\n");
  $("import").disabled=!r.count;
});
action("import",async()=>{
  $("import").disabled=true;$("json").disabled=true;$("preview").disabled=true;$("clear").disabled=true;
  try{
    const r=await api("import",{text:$("json").value,import:true});
    $("json").value="";$("previewText").textContent="已保存\n"+r.imported.join("\n");
    const saved=Number(r.credentials_saved||0), failed=Number(r.credential_save_failed||0);
    let message="已导入 "+r.imported.length+" 个认证文件";
    if(saved) message+="，已自动加密保存 "+saved+" 组 OAuth 凭据";
    if(failed) message+="，另有 "+failed+" 组凭据未能加密保存";
    notice(message,failed>0);await refresh();
  }finally{$("json").disabled=false;$("preview").disabled=false;$("clear").disabled=false;}
});
$("paste").onpaste=e=>{
  e.preventDefault();$("paste").value="";rows=[];
  try {
    rows = parseRows(e.clipboardData.getData("text/plain"));
    const valid = rows.filter(r=>!r.error).length, invalid = rows.length - valid;
    if (!rows.length) notice("未识别到账号记录，请确认内容包含「邮箱----密码----2FA 密钥」。", true);
    else if (invalid) notice("已提取 "+valid+" 条有效账号，另有 "+invalid+" 条格式需要检查。", true);
    else notice("已自动剥离无关内容，识别到 "+valid+" 条账号记录。");
  } catch(error) { notice(error.message, true); }
  renderMatches();
};
$("paste").oninput=()=>{$("paste").value="";};
action("reset",()=>{rows=[];renderMatches();});
action("link",async()=>{
  const accounts=matchedFiles(rows,current.accounts).filter(r=>r.file).map(r=>({email:r.email,password:r.password,twofa:r.twofa}));
  if (!accounts.length) return;
  const r=await api("links",{accounts});
  rows=[]; $("paste").value=""; renderMatches();
  notice("已保存 "+r.linked+" 个关联，其中 "+r.credentials_saved+" 组凭据已加密保存");
  await refresh();
});
async function runAutomation(a,action){
  await api("automation",{id:a.id,action});
  watchedAutomation.add(a.id);
  notice((action==="siwc"?"已启动自动绑定 SIWC：":"已启动自动重新登录：")+(a.email||a.name));
  await refresh();
}
async function authorize(a,bind) {
  const r=await api(oauth+(bind?"siwc/bind":"auth-url"),bind?{name:a.id}:{provider:"codex",name:a.id});
  const url=new URL(r.url);
  if (url.origin!=="https://auth.openai.com" || !r.state || url.searchParams.get("state")!==r.state ||
      (bind ? r.flow!=="siwc_bind" : r.target_auth_id!==a.id)) throw Error("授权地址或目标账号校验失败");
  flow={state:r.state,until:Date.now()+300000};
  $("flowTitle").textContent=bind?"绑定 SIWC":"重新登录";
  $("target").textContent=(a.email||"")+" · "+a.name;
  $("authorize").href=url.href;
  $("flowStatus").textContent="正在等待授权…";
  $("oauth").showModal();
  poll(flow);
}
async function poll(f){
  if (flow!==f) return;
  try{
    const r=await api(oauth+"status?state="+encodeURIComponent(f.state));
    if (flow!==f)return;
    if (r.status==="ok"){
      $("oauth").close();notice("CPA 已确认授权，请核对账号及 SIWC 开关。");await refresh();return;
    }
    if (r.status==="error" || Date.now()>f.until){$("flowStatus").textContent="授权失败或过期，请关闭后重试。";return;}
    f.timer=setTimeout(()=>poll(f),2500);
  }catch(e){if(flow===f)$("flowStatus").textContent="无法查询授权状态，请检查管理连接。";else notice(e.message,true);}
}
action("send",async()=>{
  try{
    const raw=$("callback").value.trim();$("callback").value="";
    const u=new URL(raw);
    if (!["http://localhost:1455","http://127.0.0.1:1455"].includes(u.origin)||u.pathname!=="/auth/callback"||u.searchParams.get("state")!==flow.state) throw Error();
    await api(oauth+"callback",{provider:"codex",state:flow.state,redirect_url:raw});
    $("flowStatus").textContent="已提交，等待 CPA 确认。";
  }catch{$("flowStatus").textContent="回调无效，请检查完整地址及会话是否匹配。";}
});
action("close",()=>$("oauth").close());
$("oauth").onclose=()=>{clearTimeout(flow?.timer);flow=null;$("callback").value="";$("authorize").removeAttribute("href");};
refresh().catch(e=>notice(e.message,true));
