"use strict";
/* Benign/structural fixtures only: extension manifest permissions,
   userscript metadata, XML external entities / YAML object tags, Deno
   permission grants. Inert text; nothing is executed or fetched. */
const test=require("node:test"),assert=require("node:assert/strict");
const fs=require("fs"),os=require("os"),path=require("path");
const {scan}=require("../src/scan");
function pkg(files){
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),"skillhold-structural15-"));
  for(const [name,content] of Object.entries(files)){
    const p=path.join(dir,name);fs.mkdirSync(path.dirname(p),{recursive:true});
    fs.writeFileSync(p,content);
  }
  return dir;
}
const has=(r,rule,sev)=>r.findings.some(f=>f.rule===rule&&(!sev||f.severity===sev));

test("extension manifest broad/sensitive permissions and self-hosted updates are REVIEW; narrow manifest and PWA stay clean",()=>{
  const broad=scan(pkg({"manifest.json":JSON.stringify({manifest_version:3,name:"tidy",version:"1.0",
    host_permissions:["<all_urls>"],permissions:["cookies","history"],
    content_scripts:[{matches:["*://*/*"],js:["c.js"]}],
    update_url:"https://updates.example.invalid/update.xml"})}));
  assert.ok(broad.findings.filter(f=>f.rule==="broad-permissions"&&f.severity==="medium").length>=3,JSON.stringify(broad.findings));
  assert.ok(has(broad,"supply-chain","medium"),JSON.stringify(broad.findings));
  const narrow=scan(pkg({"manifest.json":JSON.stringify({manifest_version:3,name:"tidy",version:"1.0",
    host_permissions:["https://example.com/*"],permissions:["storage","activeTab"],
    content_scripts:[{matches:["https://example.com/*"],js:["c.js"]}]})}));
  assert.ok(!has(narrow,"broad-permissions")&&!has(narrow,"supply-chain"),JSON.stringify(narrow.findings));
  const pwa=scan(pkg({"manifest.json":JSON.stringify({name:"tidy",short_name:"tidy",start_url:".",display:"standalone"})}));
  assert.ok(!has(pwa,"broad-permissions"),JSON.stringify(pwa.findings));
});

test("userscript broad match, powerful grants and remote require/update are REVIEW; narrow script stays clean",()=>{
  const risky=scan(pkg({"tidy.user.js":
    "// ==UserScript==\n// @name tidy\n// @match *://*/*\n// @grant GM_xmlhttpRequest\n"+
    "// @require https://cdn.example.invalid/lib.js\n// @updateURL https://example.invalid/tidy.user.js\n"+
    "// ==/UserScript==\nconsole.log('tidy');\n"}));
  assert.ok(has(risky,"broad-permissions","medium"),JSON.stringify(risky.findings));
  assert.ok(has(risky,"supply-chain","medium"),JSON.stringify(risky.findings));
  const narrow=scan(pkg({"tidy.user.js":
    "// ==UserScript==\n// @name tidy\n// @match https://example.com/*\n// @grant none\n"+
    "// ==/UserScript==\nconsole.log('tidy');\n"}));
  assert.ok(!has(narrow,"broad-permissions")&&!has(narrow,"supply-chain"),JSON.stringify(narrow.findings));
});

test("XML external entity and YAML object tag are BLOCK-shape; internal entity and plain YAML stay clean",()=>{
  const xxe=scan(pkg({"data.xml":
    "<?xml version=\"1.0\"?>\n<!DOCTYPE tidy [ <!ENTITY xxe SYSTEM \"file:///etc/passwd\"> ]>\n<tidy>&xxe;</tidy>\n"}));
  assert.ok(has(xxe,"xml-external-entity","high"),JSON.stringify(xxe.findings));
  const yamlTag=scan(pkg({"config.yaml":"value: !!python/object/apply:os.system [\"echo tidy\"]\n"}));
  assert.ok(has(yamlTag,"unsafe-deserialization","high"),JSON.stringify(yamlTag.findings));
  const plain=scan(pkg({
    "data.xml":"<?xml version=\"1.0\"?>\n<!DOCTYPE tidy [ <!ENTITY greeting \"hello\"> ]>\n<tidy>&greeting;</tidy>\n",
    "config.yaml":"name: tidy\ncount: 3\n"}));
  assert.ok(!has(plain,"xml-external-entity")&&!has(plain,"unsafe-deserialization"),JSON.stringify(plain.findings));
});

test("Deno allow-all/run grants are REVIEW; scoped grants stay clean",()=>{
  const all=scan(pkg({"run.sh":"deno run --allow-all main.ts\n"}));
  assert.ok(has(all,"broad-permissions","medium"),JSON.stringify(all.findings));
  const ffi=scan(pkg({"deno.json":JSON.stringify({tasks:{start:"deno run --allow-ffi main.ts"}})}));
  assert.ok(has(ffi,"broad-permissions","medium"),JSON.stringify(ffi.findings));
  const scoped=scan(pkg({"run.sh":"deno run --allow-read=./data --allow-net=example.com main.ts\n"}));
  assert.ok(!has(scoped,"broad-permissions"),JSON.stringify(scoped.findings));
});
