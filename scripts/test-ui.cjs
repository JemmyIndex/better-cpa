const {test} = require("node:test");
const assert = require("node:assert/strict");
const {parseRows,matchedFiles} = require("../internal/plugin/web/parse.js");
const seed = "A".repeat(32);
test("mixed Markdown and plain rows discard both secrets",()=>{
  const input = "[ONE@example.org----fake](mailto:ONE@example.org----fake)\\*pass!----"+seed+
    "\r\ntwo@example.org----fake----extra----"+seed+"\n\none@example.org----x----"+seed;
  const rows=parseRows(input);
  assert.deepEqual(rows[0],{line:1,email:"one@example.org",error:""});
  assert.equal(rows[1].error,"");
  assert.equal(rows[2].error,"重复行");
  assert.doesNotMatch(JSON.stringify(rows),/fake|pass|AAAA/);
  const matched=matchedFiles(rows,[{email:"One@example.org",id:"a"},{email:"two@example.org"},{email:"two@example.org"}]);
  assert.equal(matched[0].file.id,"a");
  assert.equal(matched[1].file,null);
  assert.equal(matched[2].file,null);
});
test("invalid input and oversized batches",()=>{
  for (const row of ["broken","one@example.org--------"+seed,"one@example.org----p----0000"]) assert.ok(parseRows(row)[0].error);
  assert.throws(()=>parseRows("x\n".repeat(501)));
  assert.throws(()=>parseRows("x".repeat(1024*1024+1)));
});
