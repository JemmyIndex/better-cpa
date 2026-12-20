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
const selectedAccounts = new Set();
function notice(message, warn = false) {
  $("message").textContent = message;
  $("message").hidden = !message;
  $("message").className = warn ? "warn" : "";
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
function updateBatchControls() {
  if (!current) return;
  const count = selectedAccounts.size, running = !!current.running, ready = !!current.ready;
  $("selectedCount").textContent = count ? "已选择 "+count+" 个账号" : "未选择账号";
  $("clearSelection").disabled = !count;
  $("batchBar").classList.toggle("selected", count > 0);
  document.querySelectorAll("[data-batch-test]").forEach(b=>{ b.disabled = !count || running; });
  document.querySelectorAll("[data-batch-auto]").forEach(b=>{ b.disabled = !count || !ready; });
}
function renderAccounts() {
  if (!current) return;
  const {accounts,state} = current;
  const tbody = $("accounts"), q = $("search").value.trim().toLowerCase();
  const status = $("statusFilter").value;
  const visible = filterAccounts(accounts, q, status);
  tbody.replaceChildren();
  for (const a of visible) {
    const tr = tbody.insertRow(), choose = tr.insertCell();
    choose.className = "select-col";
    const checkbox = node("input");
    checkbox.type = "checkbox"; checkbox.checked = selectedAccounts.has(a.id);
    checkbox.setAttribute("aria-label", "选择 " + (a.email || a.name));
    checkbox.onchange = () => {
      if (checkbox.checked) selectedAccounts.add(a.id); else selectedAccounts.delete(a.id);
      updateBatchControls();
    };
    choose.append(checkbox);
    const id = tr.insertCell();
    const linked = !!a.email && state.links[a.id] === a.email.trim().toLowerCase();
    id.append(node("b",a.email || "未提供邮箱"), node("small",a.name + (linked ? " · 已关联" : "")));
    tr.insertCell().append(node("span",a.disabled ? "已停用" : "已启用","badge "+(a.disabled?"":"normal")));
    tr.insertCell().textContent = !a.known ? "配置未知" : a.use_siwc ? (a.bound?"SIWC":"SIWC 未绑定") : "模型指纹";
    const cell = tr.insertCell(), history = state.history[a.id];
    if (!history?.length) cell.textContent = "尚未检查";
    else {
      const r = history.at(-1), d = node("details"), summary = node("summary");
      summary.append(node("span",r.detail,"badge "+r.verdict));
      d.append(summary);
      for (const h of history.slice().reverse()) d.append(node("small",[date(h.at),h.method,h.model,h.detail,h.action].join(" · ")));
      cell.append(d,node("small",r.action+" · "+date(r.at)));
    }
    const buttons = tr.insertCell();
    buttons.className = "actions";
    const automation = state.automation?.[a.id];
    const actions = accountActions(a);
    if (a.credential_saved && current.ready) {
      const busy = automation?.state === "running";
      if (actions.bind) {
        const autoSIWC = btn("自动绑定 SIWC",()=>runAutomation(a,"siwc"));
        autoSIWC.disabled = busy;
        buttons.append(autoSIWC);
      }
      if (actions.relogin) {
        const autoLogin = btn("自动重新登录",()=>runAutomation(a,"relogin"));
        autoLogin.disabled = busy;
        buttons.append(autoLogin);
      }
    }
    if (actions.bind) buttons.append(btn("手动绑定 SIWC",()=>authorize(a,true)));
    if (actions.relogin) buttons.append(btn("手动重新登录",()=>authorize(a,false)));
    if (linked) buttons.append(btn("解除关联",async()=>{await api("links",{remove:a.id});await refresh();}));
    if (automation) {
      const label = automation.state==="running" ? "自动化进行中" : automation.state==="success" ? "自动化成功" : automation.state==="canceled" ? "自动化已停止" : "自动化失败";
      const cls = automation.state==="success" ? "badge normal" : automation.state==="failed" ? "badge risk" : "badge";
      buttons.append(node("small", label + (automation.step || automation.message ? " · " + (automation.step || automation.message) : ""), cls));
      if (automation.state==="running") buttons.append(btn("停止",async()=>{await api("automation/cancel",{id:a.id});await refresh();}));
    } else if (a.credential_saved && !current.ready) {
      buttons.append(node("small","已保存凭据 · 配置管理密钥后可自动化","badge"));
    }
  }
  if (!tbody.rows.length) {
    const c = tbody.insertRow().insertCell(); c.colSpan=6; c.className="empty";
    c.textContent = status ? "当前状态下没有符合条件的账号" : q ? "没有符合条件的账号" : "暂无 Codex OAuth 文件，可先导入凭证。";
  }
  const selectAll = $("selectAll");
  const allVisible = visible.length > 0 && visible.every(a=>selectedAccounts.has(a.id));
  const someVisible = visible.some(a=>selectedAccounts.has(a.id));
  selectAll.disabled = !visible.length; selectAll.checked = allVisible; selectAll.indeterminate = someVisible && !allVisible;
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
  renderAccounts();renderMatches();
  if (storage_error) notice(storage_error,true);
  clearTimeout(polling);
  const autoRunning = Object.values(state.automation || {}).some(x => x.state === "running");
  if (running || autoRunning) polling=setTimeout(()=>refresh().catch(e=>notice(e.message,true)),2500);
}
async function runBatchTest(mode) {
  const ids = [...selectedAccounts];
  if (!ids.length) return;
  const label = mode==="siwc" ? "SIWC 测试" : "指纹测试";
  const cost = mode==="siwc" ? "每个账号消耗 1 次模型请求。" : "每个账号最多消耗 3 次模型请求。";
  if (!confirm("将对 "+ids.length+" 个账号执行"+label+"，"+cost+"继续？")) return;
  const response = await api("run", {ids, mode});
  selectedAccounts.clear(); renderAccounts();
  notice("已开始"+label+"："+response.count+" 个账号");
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
searchInput.oninput = renderAccounts;
$("statusFilter").onchange = renderAccounts;
$("selectAll").onchange = () => {
  const visible = filterAccounts(current?.accounts || [], searchInput.value, $("statusFilter").value);
  for (const a of visible) {
    if ($("selectAll").checked) selectedAccounts.add(a.id); else selectedAccounts.delete(a.id);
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
window.addEventListener("pageshow", event => {
  if (!event.persisted) return;
  searchInput.value = ""; searchInput.readOnly = true; renderAccounts();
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
