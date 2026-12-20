const {test} = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const {parseRows,matchedFiles,normalizeTwoFA,accountActions,filterAccounts} = require("../internal/plugin/web/parse.js");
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
  assert.match(app,/api\("automation\/cancel",\{id:a\.id\}\)/);
});
test("shows bind only for unbound SIWC accounts and relogin only when required",()=>{
  assert.deepEqual(accountActions({known:true,bound:false,requires_sign_in:false}),{bind:true,relogin:false});
  assert.deepEqual(accountActions({known:true,bound:true,requires_sign_in:true}),{bind:false,relogin:true});
  assert.deepEqual(accountActions({known:true,bound:true,requires_sign_in:false}),{bind:false,relogin:false});
  assert.deepEqual(accountActions({known:false,bound:false,requires_sign_in:true}),{bind:false,relogin:true});
  assert.deepEqual(accountActions(null),{bind:false,relogin:false});
  const app=fs.readFileSync(path.join(__dirname,"../internal/plugin/web/app.js"),"utf8");
  assert.match(app,/const actions = accountActions\(a\)/);
  assert.match(app,/if \(actions\.bind\) buttons\.append\(btn\("手动绑定 SIWC"/);
  assert.match(app,/if \(actions\.relogin\) buttons\.append\(btn\("手动重新登录"/);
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
});
test("supports OAuth batch selection and actions in the dashboard",()=>{
  const html=fs.readFileSync(path.join(__dirname,"../internal/plugin/web/ui.html"),"utf8");
  const app=fs.readFileSync(path.join(__dirname,"../internal/plugin/web/app.js"),"utf8");
  for (const id of ["statusFilter","selectAll","batchBar","selectedCount","clearSelection"]) assert.ok(html.includes('id="'+id+'"'),id);
  for (const action of ['data-batch-test="fingerprint"','data-batch-test="siwc"','data-batch-auto="siwc"','data-batch-auto="relogin"']) assert.ok(html.includes(action),action);
  assert.match(app,/filterAccounts\(accounts, q, status\)/);
  assert.match(app,/api\("run", \{ids, mode\}\)/);
  assert.match(app,/api\("automation", \{ids, action\}\)/);
  assert.match(app,/data-batch-test/);
  assert.match(app,/data-batch-auto/);
});
test("shows automatic OAuth credential saving during import",()=>{
  const html=fs.readFileSync(path.join(__dirname,"../internal/plugin/web/ui.html"),"utf8");
  const app=fs.readFileSync(path.join(__dirname,"../internal/plugin/web/app.js"),"utf8");
  assert.match(html,/自动加密保存其中的 Codex OAuth 凭证/);
  assert.match(app,/credentials_saved/);
  assert.match(app,/credential_save_failed/);
  assert.match(app,/已自动加密保存/);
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
