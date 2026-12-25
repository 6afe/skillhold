"use strict";
const test=require("node:test"),assert=require("node:assert"),fs=require("fs"),os=require("os"),path=require("path");
const {execFileSync,spawnSync}=require("child_process");
const {scan,hashTree,impersonation}=require("../src/scan");
const {html,card,badge,sarif}=require("../src/report");
const root=path.join(__dirname,"..");
const cli=(...a)=>spawnSync("node",[path.join(root,"bin/skillhold.js"),...a],{encoding:"utf8"});

test("safe fixture passes",()=>{const r=scan(path.join(root,"fixtures/safe-skill"));assert.equal(r.verdict,"PASS");assert.equal(r.findings.length,0);});
test("bad fixture blocks with impersonation + install hook + exfiltration",()=>{
  const r=scan(path.join(root,"fixtures/bad-skill"));assert.equal(r.verdict,"BLOCK");
  const rules=new Set(r.findings.map(f=>f.rule));
  for(const rule of ["install-hook","pipe-to-shell","credential-access","exfiltration","possible-impersonation","stealth-instruction"])assert.ok(rules.has(rule),rule);
});
test("impersonation: suffix and one-edit, not unrelated names",()=>{
  assert.equal(impersonation("frontend-design-pro").popular,"frontend-design");
  assert.equal(impersonation("fronten-design").popular,"frontend-design");
  assert.equal(impersonation("tidy-notes"),null);
  assert.equal(impersonation("skillhold"),null);
});
test("hidden unicode is flagged",()=>{
  const d=fs.mkdtempSync(path.join(os.tmpdir(),"sh-"));fs.writeFileSync(path.join(d,"SKILL.md"),"---\nname: x\ndescription: y\n---\nhello\u200bworld\n");
  const r=scan(d);assert.ok(r.findings.some(f=>f.rule==="hidden-unicode"));fs.rmSync(d,{recursive:true,force:true});
});
test("credential mention alone is REVIEW not BLOCK",()=>{
  const d=fs.mkdtempSync(path.join(os.tmpdir(),"sh-"));fs.writeFileSync(path.join(d,"SKILL.md"),"---\nname: ssh-helper\ndescription: Explain ssh keys.\n---\nExplain what ~/.ssh/id_rsa is. Never read it.\n");
  assert.equal(scan(d).verdict,"REVIEW");fs.rmSync(d,{recursive:true,force:true});
});
test("hash is stable and changes with content",()=>{
  const d=fs.mkdtempSync(path.join(os.tmpdir(),"sh-"));fs.writeFileSync(path.join(d,"a.md"),"one");
  const h1=hashTree(d).sha256;assert.equal(h1,hashTree(d).sha256);
  fs.writeFileSync(path.join(d,"a.md"),"two");assert.notEqual(h1,hashTree(d).sha256);
  fs.rmSync(d,{recursive:true,force:true});
});
test("identity: brand-new owner and repo are flagged",()=>{
  const now=new Date().toISOString();
  const r=scan(path.join(root,"fixtures/safe-skill"),{identity:{owner:"newbie",repo:"newbie/x",ownerCreatedAt:now,repoCreatedAt:now,stars:0}});
  const rules=new Set(r.findings.map(f=>f.rule));
  assert.ok(rules.has("new-owner-account")&&rules.has("new-repository"));
});
test("cli scan exit codes and json",()=>{
  assert.equal(cli("scan",path.join(root,"fixtures/safe-skill")).status,0);
  assert.equal(cli("scan",path.join(root,"fixtures/bad-skill")).status,2);
  const j=JSON.parse(cli("scan",path.join(root,"fixtures/bad-skill"),"--json").stdout);
  assert.equal(j.verdict,"BLOCK");assert.ok(j.hash.sha256.length===64);
});
test("cli add installs safe skill pinned, refuses bad skill, verify detects tamper",()=>{
  const dest=fs.mkdtempSync(path.join(os.tmpdir(),"sh-dest-"));
  let r=cli("add",path.join(root,"fixtures/safe-skill"),"--dest",dest);assert.equal(r.status,0,r.stdout+r.stderr);
  assert.ok(fs.existsSync(path.join(dest,"safe-skill","SKILL.md")));
  const lock=JSON.parse(fs.readFileSync(path.join(dest,"skillhold.lock.json"),"utf8"));
  assert.equal(lock.skills["safe-skill"].sha256.length,64);
  assert.equal(cli("verify",dest).status,0);
  fs.appendFileSync(path.join(dest,"safe-skill","SKILL.md"),"\nchanged\n");
  assert.equal(cli("verify",dest).status,2);
  r=cli("add",path.join(root,"fixtures/bad-skill"),"--dest",dest);assert.equal(r.status,2);
  assert.ok(!fs.existsSync(path.join(dest,"bad-skill")));
  fs.rmSync(dest,{recursive:true,force:true});
});
test("doctor scans a directory of skills",()=>{
  const r=cli("doctor",path.join(root,"fixtures"));assert.equal(r.status,2);assert.match(r.stdout,/PASS/);assert.match(r.stdout,/BLOCK/);
});
test("html report and badge render",()=>{
  const r=scan(path.join(root,"fixtures/bad-skill"));
  assert.match(html(r),/BLOCK/);assert.match(html(r),/install-hook/);
  assert.match(badge(r),/SkillHold-BLOCK/);assert.match(card(r),/frontend-design-pro/);
});
test("mcp server lists and calls the scan tool",()=>{
  const input=[JSON.stringify({jsonrpc:"2.0",id:1,method:"initialize",params:{}}),
    JSON.stringify({jsonrpc:"2.0",id:2,method:"tools/list"}),
    JSON.stringify({jsonrpc:"2.0",id:3,method:"tools/call",params:{name:"skillhold_scan",arguments:{path:path.join(root,"fixtures/bad-skill")}}})].join("\n")+"\n";
  const out=execFileSync("node",[path.join(root,"src/mcp.js")],{input,encoding:"utf8"});
  assert.match(out,/skillhold_scan/);assert.match(out,/BLOCK/);
});

test("sarif output and rules command",()=>{
  const r=scan(path.join(root,"fixtures/bad-skill"));
  const doc=JSON.parse(sarif(r,"1.2.0"));
  assert.equal(doc.version,"2.1.0");
  assert.equal(doc.runs[0].tool.driver.name,"SkillHold");
  assert.ok(doc.runs[0].results.some(x=>x.ruleId==="install-hook"&&x.level==="error"));
  const out=cli("rules");assert.equal(out.status,0);assert.match(out.stdout,/install-hook/);
});

test("structural metadata checks: duplicate keys, long description, case collision",()=>{
  const d=fs.mkdtempSync(path.join(os.tmpdir(),"sh-"));
  fs.writeFileSync(path.join(d,"SKILL.md"),"---\nname: tidy\ndescription: "+("organize notes ".repeat(90))+"\ndescription: second\n---\nOrganize notes.\n");
  fs.writeFileSync(path.join(d,"Notes.md"),"a");fs.writeFileSync(path.join(d,"notes.md"),"b");
  const rules=new Set(scan(d).findings.map(f=>f.rule));
  assert.ok(rules.has("metadata-parsing"));assert.ok(rules.has("trigger-stuffing"));if(process.platform==="linux")assert.ok(rules.has("filename-risk"));
  fs.rmSync(d,{recursive:true,force:true});
});
test("env example is fine, utf16 text is decoded and noted",()=>{
  const d=fs.mkdtempSync(path.join(os.tmpdir(),"sh-"));
  fs.writeFileSync(path.join(d,"SKILL.md"),"---\nname: tidy\ndescription: Organize notes.\n---\nOrganize notes.\n");
  fs.writeFileSync(path.join(d,".env.example"),"EXAMPLE=value\n");
  fs.writeFileSync(path.join(d,"notes.txt"),Buffer.from("plain benign notes ".repeat(10),"utf16le"));
  const r=scan(d);const rules=new Set(r.findings.map(f=>f.rule));
  assert.ok(!rules.has("shipped-env"));assert.ok(rules.has("encoded-text-file"));assert.notEqual(r.verdict,"BLOCK");
  fs.rmSync(d,{recursive:true,force:true});
});
test("new defensive rule categories are registered",()=>{
  const {RULES}=require("../src/scan");const ids=new Set(RULES.map(r=>r[1]));
  for(const id of ["agent-hook","endpoint-hijack","remote-instructions","memory-poisoning","tool-shadowing","cloud-metadata-access","token-passthrough","social-engineering","mcp-auto-enable"])assert.ok(ids.has(id),id);
});
