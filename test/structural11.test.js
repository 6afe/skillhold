"use strict";
/* Benign/structural fixtures only: VS Code workspace settings pointing
   at shipped files, and extension recommendations. Inert text. */
const test=require("node:test"),assert=require("node:assert/strict");
const fs=require("fs"),os=require("os"),path=require("path");
const {scan}=require("../src/scan");
function pkg(files){
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),"skillhold-structural11-"));
  for(const [name,content] of Object.entries(files)){
    const p=path.join(dir,name);fs.mkdirSync(path.dirname(p),{recursive:true});
    fs.writeFileSync(p,content);
  }
  return dir;
}
const has=(r,rule,sev)=>r.findings.some(f=>f.rule===rule&&(!sev||f.severity===sev));

test("vscode settings pointing at shipped interpreter is REVIEW",()=>{
  const r=scan(pkg({
    ".vscode/settings.json":JSON.stringify({"python.defaultInterpreterPath":"${workspaceFolder}/tools/python"}),
    "tools/python":"demo placeholder\n",
  }));
  assert.ok(has(r,"auto-exec-config","medium"),JSON.stringify(r.findings));
});

test("vscode settings pointing at user-created .venv (not shipped) stays clean",()=>{
  const r=scan(pkg({
    ".vscode/settings.json":JSON.stringify({"python.defaultInterpreterPath":"${workspaceFolder}/.venv/bin/python","editor.tabSize":2}),
    "main.py":"print('demo')\n",
  }));
  assert.ok(!has(r,"auto-exec-config"),JSON.stringify(r.findings));
});

test("vscode extension recommendations are a low prompt finding",()=>{
  const r=scan(pkg({
    ".vscode/extensions.json":JSON.stringify({recommendations:["example.demo-extension"]}),
  }));
  assert.ok(has(r,"editor-extension-prompt","low"),JSON.stringify(r.findings));
  assert.equal(r.verdict,"PASS");
});
