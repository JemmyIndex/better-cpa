const {test} = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const {parseRows,matchedFiles,normalizeTwoFA,accountActions} = require("../internal/plugin/web/parse.js");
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
test("invalid input and oversized batches",()=>{
  for (const row of ["broken","one@example.org--------"+seed,"one@example.org----p----0000"]) assert.ok(parseRows(row)[0].error);
  assert.throws(()=>parseRows("x\n".repeat(501)));
  assert.throws(()=>parseRows("x".repeat(1024*1024+1)));
});
