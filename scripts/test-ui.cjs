const {test} = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const {parseRows,matchedFiles,normalizeTwoFA,accountActions,filterAccounts,summarizeTestReport,verdictLabel} = require("../internal/plugin/web/parse.js");
const seed = "A".repeat(32);
test("parses credentials in memory without displaying them",()=>{
  const input = "[ONE@example.org----fake](mailto:ONE@example.org----fake)\\*pass!----"+seed+
    "\r\ntwo@example.org----fake----extra----"+seed+"\n\none@example.org----x----"+seed;
  const rows=parseRows(input);
  assert.deepEqual(rows[0],{line:1,email:"one@example.org",password:"fake*pass!",twofa:seed,error:""});
  assert.equal(rows[1].password,"fake----extra");
  assert.equal(rows[1].twofa,seed);
  assert.equal(rows[2].error,"重复行");
  assert.equal(rows[2].password,"");
  assert.equal(rows[2].twofa,"");
  const matched=matchedFiles(rows,[{email:"One@example.org",id:"a"},{email:"two@example.org"},{email:"two@example.org"}]);
  assert.equal(matched[0].file.id,"a");
  assert.equal(matched[0].password,"fake*pass!");
  assert.equal(matched[1].file,null);
  assert.equal(matched[2].file,null);
  const app=fs.readFileSync(path.join(__dirname,"../internal/plugin/web/app.js"),"utf8");
  assert.match(app,/const credentialStatus = r\.error \? "—"/);
  assert.doesNotMatch(app,/textContent\s*=\s*r\.(password|twofa)/);
  assert.match(app,/api\("automation",\{id:a\.id,action\}\)/);
  assert.match(app,/api\("automation\/cancel",\s*\{id:a\.id\}\)/);
});
test("shows bind only for unbound SIWC accounts and relogin only when required",()=>{
  assert.deepEqual(accountActions({known:true,bound:false,requires_sign_in:false}),{bind:true,relogin:false});
  assert.deepEqual(accountActions({known:true,bound:true,requires_sign_in:true}),{bind:false,relogin:true});
  assert.deepEqual(accountActions({known:true,bound:true,requires_sign_in:false}),{bind:false,relogin:false});
  assert.deepEqual(accountActions({known:false,bound:false,requires_sign_in:true}),{bind:false,relogin:true});
  assert.deepEqual(accountActions(null),{bind:false,relogin:false});
  const app=fs.readFileSync(path.join(__dirname,"../internal/plugin/web/app.js"),"utf8");
  assert.match(app,/const actions = accountActions\(a\)/);
  assert.match(app,/btn\("手动绑定 SIWC", \(\) => authorize\(a, true\)\)/);
  assert.match(app,/btn\("手动重新登录", \(\) => authorize\(a, false\)\)/);
  assert.doesNotMatch(app,/重绑 SIWC/);
});
test("normalizes 2fa.fun compatible Base32 input",()=>{
  assert.equal(normalizeTwoFA("jbsw y3dp-ehpk 3pxp===="),"JBSWY3DPEHPK3PXP");
  assert.equal(normalizeTwoFA("JBSW-Y3DP-EHPK-3PXP"),"JBSWY3DPEHPK3PXP");
  assert.equal(normalizeTwoFA("0000"),"");
});
test("extracts accounts from noisy wrapped text and trailing URLs",()=>{
  const noisy = [
    "\\=== 使用说明 ===\\",
    "售出后不退不换。邮箱密码2fa 都正确才会上架，1、不会用不在售后范围！\\",
    "\\",
    "\\=== 卡密内容 ===\\",
    "first@example.org----P@ss!w0rd&More----"+seed+"----https\\://api.example.test/getcode?id=first@example.org\\",
    "\\",
    "[second@example.org----fake----extra](mailto:ignored)\\*pass!----"+seed+"----https://api.example.test/getcode?id=second@example.org\\",
    "备注 third@example.org 不应作为账号",
    "third@example.org----abc#DEF%^----"+seed+"——备注\\",
    "\\= end =\\",
  ].join("\r\n");
  const rows = parseRows(noisy);
  assert.equal(rows.length, 3);
  assert.deepEqual(rows.map(r=>[r.line,r.email,r.password,r.twofa,r.error]), [
    [5,"first@example.org","P@ss!w0rd&More",seed,""],
    [7,"second@example.org","fake----extra*pass!",seed,""],
    [9,"third@example.org","abc#DEF%^",seed,""],
  ]);
  const compact = parseRows("说明\\one@example.org----p&1----"+seed+"----https\\://api.example.test/x?id=one@example.org\\two@example.org----p#2----"+seed);
  assert.deepEqual(compact.map(r=>r.email), ["one@example.org","two@example.org"]);
  assert.equal(compact[0].password, "p&1");
  assert.equal(compact[1].password, "p#2");
});
test("ignores unrelated lines and enforces batch limits",()=>{
  assert.deepEqual(parseRows("broken\n说明"), []);
  assert.doesNotThrow(()=>parseRows("无关说明\n".repeat(5000)));
  for (const row of ["one@example.org--------"+seed,"one@example.org----p----0000"]) assert.ok(parseRows(row)[0].error);
  assert.throws(()=>parseRows(Array.from({length:501},(_,i)=>"u"+i+"@example.org----p----"+seed).join("\n")),/500/);
  assert.throws(()=>parseRows("x".repeat(1024*1024+1)),/1 MiB/);
});
test("filters OAuth accounts by state and free text",()=>{
  const accounts=[
    {id:"a.json",email:"alpha@example.org",name:"alpha.json",disabled:false},
    {id:"b.json",email:"beta@example.org",name:"beta.json",disabled:true},
    {id:"c.json",email:"gamma@example.org",name:"gamma.json",disabled:false},
  ];
  assert.deepEqual(filterAccounts(accounts,"","active").map(a=>a.id),["a.json","c.json"]);
  assert.deepEqual(filterAccounts(accounts,"","inactive").map(a=>a.id),["b.json"]);
  assert.deepEqual(filterAccounts(accounts,"beta","").map(a=>a.id),["b.json"]);
  assert.deepEqual(filterAccounts(accounts,"gamma","inactive"),[]);
  const withProblems=[...accounts,{id:"p.json",email:"problem@example.org",known:false}];
  assert.deepEqual(filterAccounts(withProblems,"","problem").map(a=>a.id),["p.json"]);
  assert.deepEqual(filterAccounts(withProblems,"alpha*","all").map(a=>a.id),["a.json"]);
});
test("supports OAuth batch selection and actions in the dashboard",()=>{
  const html=fs.readFileSync(path.join(__dirname,"../internal/plugin/web/ui.html"),"utf8");
  const app=fs.readFileSync(path.join(__dirname,"../internal/plugin/web/app.js"),"utf8");
  const css=fs.readFileSync(path.join(__dirname,"../internal/plugin/web/style.css"),"utf8");
  for (const id of ["statusFilter","batchBar","selectedCount","clearSelection","sortBy","displayOptions","pageSize","prevPage","nextPage","refreshQuotas"]) assert.ok(html.includes('id="'+id+'"'),id);
  for (const selector of ['data-select-page','data-select-filtered','data-invert-page','data-density="compact"']) assert.ok(html.includes(selector),selector);
  for (const action of ['data-batch-test="fingerprint"','data-batch-test="siwc"','data-batch-auto="siwc"','data-batch-auto="relogin"']) assert.ok(html.includes(action),action);
  assert.match(app,/filterAccounts\(current\?\.accounts \|\| \[\], \$\("search"\)\.value, \$\("statusFilter"\)\.value\)/);
  assert.match(app,/api\("run", \{ids, mode\}\)/);
  assert.match(app,/api\("automation", \{ids, action\}\)/);
  assert.match(app,/data-batch-test/);
  assert.match(app,/data-batch-auto/);
  for (const cls of ['af-page','af-header','af-toolbar','af-grid','af-card','af-switch','af-batchBar']) assert.ok(html.includes(cls)||app.includes(cls)||css.includes(cls),cls);
});
test("shows automatic OAuth credential saving during import",()=>{
  const html=fs.readFileSync(path.join(__dirname,"../internal/plugin/web/ui.html"),"utf8");
  const app=fs.readFileSync(path.join(__dirname,"../internal/plugin/web/app.js"),"utf8");
  assert.match(html,/自动加密保存其中的 Codex OAuth 凭证/);
  assert.match(app,/credentials_saved/);
  assert.match(app,/credential_save_failed/);
  assert.match(app,/已自动加密保存/);
});
test("supports enabling and disabling a single account",()=>{
  const app=fs.readFileSync(path.join(__dirname,"../internal/plugin/web/app.js"),"utf8");
  assert.match(app,/api\("status", \{id:a\.id, disabled:!switchInput\.checked\}\)/);
  assert.match(app,/af-switch/);
  assert.match(app,/switchInput\.disabled = !current\.ready \|\| current\.running \|\| busy/);
  assert.match(app,/toggleWrap\.append\(node\("span", "启用", "af-toggleLabel"\)\)/);
});
test("queries and renders per-account quota windows",()=>{
  const html=fs.readFileSync(path.join(__dirname,"../internal/plugin/web/ui.html"),"utf8");
  const app=fs.readFileSync(path.join(__dirname,"../internal/plugin/web/app.js"),"utf8");
  const css=fs.readFileSync(path.join(__dirname,"../internal/plugin/web/style.css"),"utf8");
  const quotaGo=fs.readFileSync(path.join(__dirname,"../internal/plugin/quota.go"),"utf8");
  assert.match(html,/刷新本页额度/);
  assert.match(app,/api\("quota-query", \{id:a\.id\}\)/);
  assert.match(app,/renderQuotaSection\(a\)/);
  assert.match(quotaGo,/5 小时限额/);
  assert.match(quotaGo,/周限额/);
  assert.match(app,/剩余 "/);
  assert.match(app,/刷新额度/);
  assert.ok(css.includes(".af-quotaBar") && css.includes(".af-codexPlan"));
});
test("does not keep completed automation failures on cards",()=>{
  const app=fs.readFileSync(path.join(__dirname,"../internal/plugin/web/app.js"),"utf8");
  assert.match(app,/automation\?\.state === "running"/);
  assert.doesNotMatch(app,/自动化失败/);
  assert.doesNotMatch(app,/automation\.state === "failed"/);
  assert.match(app,/watchedAutomation\.add\(a\.id\)/);
  assert.match(app,/automation\.state !== "success", 8000/);
});
test("shows explicit SIWC test progress and per-account results",()=>{
  const started = "2026-12-20T08:00:00Z";
  const accounts = [
    {id:"a.json",email:"a@example.org"},
    {id:"b.json",email:"b@example.org"},
    {id:"c.json",email:"c@example.org"},
  ];
  const summary = summarizeTestReport(accounts, {
    report:{group:"selected",mode:"siwc",started,total:2,done:2},
    history:{
      "a.json":[{method:"SIWC",verdict:"normal",detail:"SIWC 可用",at:"2026-12-20T08:00:05Z"}],
      "b.json":[{method:"SIWC",verdict:"risk",detail:"订阅共享受限",at:"2026-12-20T08:00:06Z"}],
      "c.json":[{method:"指纹",verdict:"risk",detail:"旧记录",at:"2026-12-20T08:00:07Z"}],
    },
  });
  assert.equal(summary.label, "SIWC 测试");
  assert.equal(summary.method, "SIWC");
  assert.deepEqual(summary.counts, {normal:1,risk:1,unknown:0});
  assert.deepEqual(summary.findings.map(item=>item.account.id), ["a.json","b.json"]);
  assert.equal(summary.hasProblems, true);
  assert.equal(verdictLabel("normal"), "正常");
  assert.equal(verdictLabel("risk"), "风险");
  assert.equal(verdictLabel("unknown"), "未判定");
  const html=fs.readFileSync(path.join(__dirname,"../internal/plugin/web/ui.html"),"utf8");
  const app=fs.readFileSync(path.join(__dirname,"../internal/plugin/web/app.js"),"utf8");
  const css=fs.readFileSync(path.join(__dirname,"../internal/plugin/web/style.css"),"utf8");
  assert.ok(html.includes('id="testSummary"'));
  assert.match(app,/pendingTest = \{ids:new Set\(ids\), mode, started:""\}/);
  assert.match(app,/watchPendingTest\(data\)/);
  assert.match(app,/summary\.label \+ "完成/);
  assert.match(app,/renderTestSummary\(\)/);
  assert.match(css,/\.af-testSummary/);
});
test("keeps browser password managers from filling the OAuth filter",()=>{
  const html=fs.readFileSync(path.join(__dirname,"../internal/plugin/web/ui.html"),"utf8");
  const app=fs.readFileSync(path.join(__dirname,"../internal/plugin/web/app.js"),"utf8");
  const search=(html.match(/<input[^>]*id="search"[^>]*>/)||[""])[0];
  const key=(html.match(/<input[^>]*id="key"[^>]*>/)||[""])[0];
  assert.ok(search.includes('autocomplete="off"') && search.includes("readonly") && search.includes("data-lpignore"));
  assert.ok(key.includes('autocomplete="new-password"'));
  assert.match(app,/searchInput\.value = ""/);
  assert.match(app,/searchInput\.addEventListener\("focus", unlockSearch\)/);
});
