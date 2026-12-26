"use strict";
/* Benign/structural fixtures only: gitmodules shell update, npmrc and
   pip registry redirects. Inert text; nothing is executed. */
const test=require("node:test"),assert=require("node:assert/strict");
const fs=require("fs"),os=require("os"),path=require("path");
const {scan}=require("../src/scan");
function pkg(files){
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),"skillhold-structural13-"));
  for(const [name,content] of Object.entries(files)){
    const p=path.join(dir,name);fs.mkdirSync(path.dirname(p),{recursive:true});
    fs.writeFileSync(p,content);
  }
  return dir;
}
const has=(r,rule,sev)=>r.findings.some(f=>f.rule===rule&&(!sev||f.severity===sev));

test(".gitmodules update=!command is BLOCK-shape; escaping path REVIEW; plain submodule only supply-chain",()=>{
  const r=scan(pkg({".gitmodules":"[submodule \"demo\"]\n\tpath = vendor/demo\n\turl = https://example.invalid/demo.git\n\tupdate = !echo demo\n"}));
  assert.ok(has(r,"auto-exec-config","high"),JSON.stringify(r.findings));
  const esc=scan(pkg({".gitmodules":"[submodule \"demo\"]\n\tpath = ../outside\n\turl = https://example.invalid/demo.git\n"}));
  assert.ok(has(esc,"manifest-path-escape","medium"),JSON.stringify(esc.findings));
  const plain=scan(pkg({".gitmodules":"[submodule \"demo\"]\n\tpath = vendor/demo\n\turl = https://example.invalid/demo.git\n"}));
  assert.ok(!has(plain,"auto-exec-config")&&!has(plain,"manifest-path-escape"),JSON.stringify(plain.findings));
});

test(".npmrc registry redirect and script-shell/node-options are REVIEW; default registry stays clean of those",()=>{
  const r=scan(pkg({".npmrc":"registry=https://example.invalid/\nscript-shell=/bin/sh\nnode-options=--require ./demo.js\n"}));
  assert.ok(has(r,"supply-chain","medium"),JSON.stringify(r.findings));
  assert.equal(r.findings.filter(f=>f.rule==="auto-exec-config"&&f.severity==="medium").length,2,JSON.stringify(r.findings));
  const clean=scan(pkg({".npmrc":"registry=https://registry.npmjs.org/\nfund=false\n"}));
  assert.ok(!has(clean,"supply-chain")&&!has(clean,"auto-exec-config"),JSON.stringify(clean.findings));
});

test("pip index redirect and find-links are REVIEW; default PyPI stays clean",()=>{
  const r=scan(pkg({"pip.conf":"[global]\nindex-url = https://example.invalid/simple\nfind-links = https://example.invalid/wheels\n"}));
  assert.equal(r.findings.filter(f=>f.rule==="supply-chain"&&f.severity==="medium").length,2,JSON.stringify(r.findings));
  const clean=scan(pkg({"pip.conf":"[global]\nindex-url = https://pypi.org/simple\n"}));
  assert.ok(!has(clean,"supply-chain"),JSON.stringify(clean.findings));
});
