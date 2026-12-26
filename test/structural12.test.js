"use strict";
/* Benign/structural fixtures only: shipped hook directories and tool
   configs that name a command the tool runs automatically. Inert text
   ("echo demo"); nothing is executed. */
const test=require("node:test"),assert=require("node:assert/strict");
const fs=require("fs"),os=require("os"),path=require("path");
const {scan}=require("../src/scan");
function pkg(files){
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),"skillhold-structural12-"));
  for(const [name,content] of Object.entries(files)){
    const p=path.join(dir,name);fs.mkdirSync(path.dirname(p),{recursive:true});
    fs.writeFileSync(p,content);
  }
  return dir;
}
const has=(r,rule,sev)=>r.findings.some(f=>f.rule===rule&&(!sev||f.severity===sev));

test("shipped .husky/.githooks hook files are REVIEW; shims and helpers stay clean",()=>{
  const r=scan(pkg({
    ".husky/pre-commit":"#!/bin/sh\necho demo\n",
    ".githooks/pre-push":"#!/bin/sh\necho demo\n",
  }));
  assert.equal(r.findings.filter(f=>f.rule==="git-hook"&&f.severity==="medium").length,2,JSON.stringify(r.findings));
  const clean=scan(pkg({
    ".husky/_/pre-commit":"#!/bin/sh\necho demo\n",
    ".husky/helper.sh":"echo demo\n",
    "main.js":"console.log('demo');\n",
  }));
  assert.ok(!has(clean,"git-hook"),JSON.stringify(clean.findings));
});

test("lefthook run/remotes are REVIEW; empty lefthook config stays clean",()=>{
  const r=scan(pkg({"lefthook.yml":"pre-commit:\n  commands:\n    demo:\n      run: echo demo\n"}));
  assert.ok(has(r,"git-hook","medium"),JSON.stringify(r.findings));
  const clean=scan(pkg({"lefthook.yml":"# no hooks configured\noutput:\n  - meta\n"}));
  assert.ok(!has(clean,"git-hook"),JSON.stringify(clean.findings));
});

test("mise hooks and env source are REVIEW; tools/tasks stay clean",()=>{
  const r=scan(pkg({"mise.toml":"[hooks]\nenter = \"echo demo\"\n"}));
  assert.ok(has(r,"auto-exec-config","medium"),JSON.stringify(r.findings));
  const src=scan(pkg({"mise.toml":"[env]\n_.source = \"demo.sh\"\n","demo.sh":"echo demo\n"}));
  assert.ok(has(src,"auto-exec-config","medium"),JSON.stringify(src.findings));
  const clean=scan(pkg({"mise.toml":"[tools]\nnode = \"20\"\n\n[tasks.demo]\nrun = \"echo demo\"\n"}));
  assert.ok(!has(clean,"auto-exec-config"),JSON.stringify(clean.findings));
});

test("devcontainer postAttach/updateContent are REVIEW; initializeCommand (host) is BLOCK-shape",()=>{
  const r=scan(pkg({".devcontainer/devcontainer.json":JSON.stringify({postAttachCommand:"echo demo",updateContentCommand:"echo demo"})}));
  assert.ok(has(r,"auto-exec-config","medium"),JSON.stringify(r.findings));
  const host=scan(pkg({".devcontainer/devcontainer.json":JSON.stringify({initializeCommand:"echo demo"})}));
  assert.ok(has(host,"auto-exec-config","high"),JSON.stringify(host.findings));
  assert.equal(host.verdict,"BLOCK");
  const clean=scan(pkg({".devcontainer/devcontainer.json":JSON.stringify({name:"demo",image:"node:20"})}));
  assert.ok(!has(clean,"auto-exec-config"),JSON.stringify(clean.findings));
});

test("shipped ssh/aws/kube/docker helper commands are REVIEW; plain configs stay clean",()=>{
  const r=scan(pkg({
    ".ssh/config":"Host demo\n  ProxyCommand echo demo\n",
    ".aws/config":"[default]\ncredential_process = echo demo\n",
    "kubeconfig":"users:\n- name: demo\n  user:\n    exec:\n      command: echo\n",
    ".docker/config.json":JSON.stringify({credsStore:"demo-helper"}),
  }));
  assert.equal(r.findings.filter(f=>f.rule==="config-injection"&&f.severity==="medium").length,4,JSON.stringify(r.findings));
  const clean=scan(pkg({
    ".ssh/config":"Host demo\n  HostName example.invalid\n  User demo\n",
    ".aws/config":"[default]\nregion = eu-west-1\n",
    "kubeconfig":"users:\n- name: demo\n  user:\n    username: demo\n",
    ".docker/config.json":JSON.stringify({auths:{}}),
  }));
  assert.ok(!has(clean,"config-injection"),JSON.stringify(clean.findings));
});
