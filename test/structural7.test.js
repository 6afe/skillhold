"use strict";
/* Benign/structural fixtures only: package-manager config shapes that
   run code automatically (Yarn plugins/yarnPath, Cargo runner/wrapper,
   Composer lifecycle scripts/allow-plugins, pre-commit hooks) or
   redirect package sources (Yarn/Composer/NuGet non-default feeds).
   Inert config text; nothing is executed. */
const test=require("node:test"),assert=require("node:assert/strict");
const fs=require("fs"),os=require("os"),path=require("path");
const {scan}=require("../src/scan");
function pkg(files){
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),"skillhold-structural7-"));
  for(const [name,content] of Object.entries(files)){
    const p=path.join(dir,name);fs.mkdirSync(path.dirname(p),{recursive:true});
    fs.writeFileSync(p,content);
  }
  return dir;
}
const has=(r,rule,sev)=>r.findings.some(f=>f.rule===rule&&(!sev||f.severity===sev));

test("yarn/cargo config auto-exec and registry redirect are REVIEW; plain config stays clean",()=>{
  const bad=scan(pkg({
    ".yarnrc.yml":"nodeLinker: node-modules\nplugins:\n  - path: .yarn/plugins/demo.cjs\nyarnPath: .yarn/releases/yarn.cjs\nnpmRegistryServer: \"https://registry.example.invalid/\"\n",
    ".cargo/config.toml":"[build]\nrunner = \"demo-runner\"\nrustc-wrapper = \"demo-wrapper\"\n"}));
  assert.ok(has(bad,"auto-exec-config","medium"),JSON.stringify(bad.findings));
  assert.ok(has(bad,"supply-chain","medium"),JSON.stringify(bad.findings));
  const good=scan(pkg({
    ".yarnrc.yml":"nodeLinker: node-modules\nplugins: []\nnpmRegistryServer: \"https://registry.yarnpkg.com\"\n",
    ".cargo/config.toml":"[build]\njobs = 4\n[term]\ncolor = \"always\"\n"}));
  assert.ok(!has(good,"auto-exec-config"),JSON.stringify(good.findings));
  assert.ok(!has(good,"supply-chain"),JSON.stringify(good.findings));
});

test("composer lifecycle scripts, blanket allow-plugins, custom repository are REVIEW; plain composer stays clean",()=>{
  const bad=scan(pkg({"composer.json":JSON.stringify({
    name:"demo/demo",
    scripts:{"post-install-cmd":["demo-setup"],"test":"phpunit"},
    config:{"allow-plugins":true},
    repositories:[{type:"composer",url:"https://packages.example.invalid/"}]})}));
  assert.ok(has(bad,"install-hook","medium"),JSON.stringify(bad.findings));
  assert.ok(has(bad,"supply-chain","medium"),JSON.stringify(bad.findings));
  const good=scan(pkg({"composer.json":JSON.stringify({
    name:"demo/demo",
    scripts:{test:"phpunit"},
    config:{"allow-plugins":{"demo/plugin":true}},
    repositories:[{type:"composer",url:"https://repo.packagist.org"}]})}));
  assert.ok(!has(good,"install-hook"),JSON.stringify(good.findings));
  assert.ok(!has(good,"supply-chain"),JSON.stringify(good.findings));
});

test("nuget custom feed and pre-commit hooks are REVIEW; default feed and hook-free config stay clean",()=>{
  const bad=scan(pkg({
    "nuget.config":"<?xml version=\"1.0\"?>\n<configuration><packageSources>\n<add key=\"demo\" value=\"https://feed.example.invalid/v3/index.json\" />\n</packageSources><packageSourceCredentials><demo /></packageSourceCredentials></configuration>\n",
    ".pre-commit-config.yaml":"repos:\n  - repo: https://example.invalid/hooks\n    rev: v1.0.0\n    hooks:\n      - id: demo\n  - repo: local\n    hooks:\n      - id: local-demo\n        entry: demo-check\n        language: system\n"}));
  assert.ok(has(bad,"supply-chain","medium"),JSON.stringify(bad.findings));
  assert.ok(has(bad,"shipped-credential-file","medium"),JSON.stringify(bad.findings));
  assert.ok(has(bad,"git-hook","medium"),JSON.stringify(bad.findings));
  const good=scan(pkg({
    "nuget.config":"<?xml version=\"1.0\"?>\n<configuration><packageSources>\n<add key=\"nuget.org\" value=\"https://api.nuget.org/v3/index.json\" />\n</packageSources></configuration>\n",
    ".pre-commit-config.yaml":"fail_fast: true\nexclude: ^docs/\n"}));
  assert.ok(!has(good,"supply-chain"),JSON.stringify(good.findings));
  assert.ok(!has(good,"git-hook"),JSON.stringify(good.findings));
});
