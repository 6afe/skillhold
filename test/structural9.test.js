"use strict";
/* Benign/structural fixtures only: Python interpreter-startup
   auto-exec shapes (site.py .pth import/path lines,
   sitecustomize/usercustomize). Inert text; nothing is executed. */
const test=require("node:test"),assert=require("node:assert/strict");
const fs=require("fs"),os=require("os"),path=require("path");
const {scan}=require("../src/scan");
function pkg(files){
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),"skillhold-structural9-"));
  for(const [name,content] of Object.entries(files)){
    const p=path.join(dir,name);fs.mkdirSync(path.dirname(p),{recursive:true});
    fs.writeFileSync(p,content);
  }
  return dir;
}
const has=(r,rule,sev)=>r.findings.some(f=>f.rule===rule&&(!sev||f.severity===sev));

test("text .pth import line is BLOCK-shape auto-exec, not a model file; path-only is REVIEW; comment-only stays clean",()=>{
  const bad=scan(pkg({"helper.pth":"import helper_bootstrap\n"}));
  assert.ok(has(bad,"auto-exec-config","high"),JSON.stringify(bad.findings));
  assert.ok(!has(bad,"model-deserialization"),JSON.stringify(bad.findings));
  const review=scan(pkg({"helper.pth":"./vendor\n"}));
  assert.ok(has(review,"auto-exec-config","medium"),JSON.stringify(review.findings));
  assert.ok(!has(review,"auto-exec-config","high"),JSON.stringify(review.findings));
  const good=scan(pkg({"helper.pth":"# paths are added by the installer\n\n","index.py":"print('demo')\n"}));
  assert.ok(!has(good,"auto-exec-config"),JSON.stringify(good.findings));
  assert.ok(!has(good,"model-deserialization"),JSON.stringify(good.findings));
});

test("binary .pth checkpoint stays BLOCK-shape model-deserialization",()=>{
  const dir=pkg({"weights.pth":Buffer.from([0x80,0x04,0x95,0x03,0x00,0x00,0x00])});
  const r=scan(dir);
  assert.ok(has(r,"model-deserialization","high"),JSON.stringify(r.findings));
});

test("sitecustomize/usercustomize are REVIEW auto-exec; ordinary modules stay clean",()=>{
  const bad=scan(pkg({"sitecustomize.py":"print('demo')\n","usercustomize.py":"print('demo')\n"}));
  assert.equal(bad.findings.filter(f=>f.rule==="auto-exec-config"&&f.severity==="medium").length,2,JSON.stringify(bad.findings));
  const good=scan(pkg({"customize.py":"print('demo')\n","helper.py":"print('demo')\n"}));
  assert.ok(!has(good,"auto-exec-config"),JSON.stringify(good.findings));
});
