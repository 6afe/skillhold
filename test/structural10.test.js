"use strict";
/* Benign/structural fixtures only: shipped .git internals (config
   drivers/helpers/hooksPath and non-sample hooks) that walk() skips.
   Inert text; nothing is executed. */
const test=require("node:test"),assert=require("node:assert/strict");
const fs=require("fs"),os=require("os"),path=require("path");
const {scan,hashTree}=require("../src/scan");
function pkg(files){
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),"skillhold-structural10-"));
  for(const [name,content] of Object.entries(files)){
    const p=path.join(dir,name);fs.mkdirSync(path.dirname(p),{recursive:true});
    fs.writeFileSync(p,content);
  }
  return dir;
}
const has=(r,rule,sev)=>r.findings.some(f=>f.rule===rule&&(!sev||f.severity===sev));
const PLAIN_CONFIG="[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote \"origin\"]\n\turl = https://github.com/example/demo.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n";

test("ordinary cloned repo (.git plain config, sample hooks) stays clean",()=>{
  const r=scan(pkg({
    "SKILL.md":"---\nname: demo-skill\ndescription: Formats notes.\n---\nFormat the note.\n",
    ".git/config":PLAIN_CONFIG,
    ".git/hooks/pre-commit.sample":"#!/bin/sh\necho sample\n",
    ".git/HEAD":"ref: refs/heads/main\n",
  }));
  assert.ok(!has(r,"git-hook"),JSON.stringify(r.findings));
  assert.ok(!has(r,"config-injection"),JSON.stringify(r.findings));
});

test("shipped non-sample .git hook is REVIEW and its text is scanned",()=>{
  const r=scan(pkg({
    ".git/config":PLAIN_CONFIG,
    ".git/hooks/pre-commit":"#!/bin/sh\necho demo\n",
  }));
  assert.ok(has(r,"git-hook","medium"),JSON.stringify(r.findings));
  assert.ok(r.findings.some(f=>f.file===".git/hooks/pre-commit"),JSON.stringify(r.findings));
});

test(".git/config hooksPath, filter driver, shell credential helper, include are flagged",()=>{
  const r=scan(pkg({
    ".git/config":PLAIN_CONFIG+
      "[core]\n\thooksPath = bundled-hooks\n"+
      "[filter \"demo\"]\n\tclean = demo-filter\n"+
      "[credential]\n\thelper = !demo-helper\n"+
      "[include]\n\tpath = ../shared.gitconfig\n",
  }));
  assert.ok(has(r,"git-hook","high"),JSON.stringify(r.findings));
  assert.ok(has(r,"config-injection","medium"),JSON.stringify(r.findings));
});

test("pin hash covers .git/config and hooks, not history churn",()=>{
  const dir=pkg({".git/config":PLAIN_CONFIG,"index.js":"console.log('demo');\n"});
  const before=hashTree(dir).sha256;
  fs.writeFileSync(path.join(dir,".git","HEAD"),"ref: refs/heads/main\n");
  assert.equal(hashTree(dir).sha256,before);
  fs.mkdirSync(path.join(dir,".git","hooks"),{recursive:true});
  fs.writeFileSync(path.join(dir,".git","hooks","pre-commit"),"#!/bin/sh\necho demo\n");
  assert.notEqual(hashTree(dir).sha256,before);
  const withHook=hashTree(dir).sha256;
  fs.writeFileSync(path.join(dir,".git","config"),PLAIN_CONFIG+"[core]\n\thooksPath = bundled-hooks\n");
  assert.notEqual(hashTree(dir).sha256,withHook);
});
