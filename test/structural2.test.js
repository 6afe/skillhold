"use strict";
/* Benign/structural fixtures only: parser differentials, manifest path
   shapes, unpinned-package shapes, encodings. Nothing executable. */
const test=require("node:test"),assert=require("node:assert/strict");
const fs=require("fs"),os=require("os"),path=require("path");
const {scan,duplicateJsonKeys,duplicateYamlKeys}=require("../src/scan");
function pkg(files){
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),"skillhold-structural-"));
  for(const [name,content] of Object.entries(files)){
    const p=path.join(dir,name);fs.mkdirSync(path.dirname(p),{recursive:true});
    fs.writeFileSync(p,content);
  }
  return dir;
}
const has=(r,rule,sev)=>r.findings.some(f=>f.rule===rule&&(!sev||f.severity===sev));

test("duplicate JSON/YAML keys are REVIEW; distinct nested keys are not",()=>{
  assert.deepEqual(duplicateJsonKeys('{"a":1,"b":{"a":2},"a":3}'),["a"]);
  assert.deepEqual(duplicateJsonKeys('{"a":"x,\\"a\\":1","b":2}'),[]);
  assert.deepEqual(duplicateYamlKeys("name: one\nname: two\n"),["name"]);
  assert.deepEqual(duplicateYamlKeys("a:\n  x: 1\nb:\n  x: 2\n"),[]);
  assert.deepEqual(duplicateYamlKeys("- name: one\n  x: 1\n- name: two\n  x: 2\n"),[]);
  assert.deepEqual(duplicateYamlKeys("a: |\n  name: inside a block scalar\n  name: still text\nb: 2\n"),[]);
  const r=scan(pkg({"config.json":'{\n  "label": "one",\n  "label": "two"\n}\n',
                    "settings.yml":"label: one\nlabel: two\n"}));
  assert.equal(r.findings.filter(f=>f.rule==="metadata-parsing").length,2,JSON.stringify(r.findings));
  assert.equal(r.verdict,"REVIEW");
});

test("package.json entry points escaping the package and alias/local deps",()=>{
  const r=scan(pkg({"package.json":JSON.stringify({
    name:"tidy-notes",version:"1.0.0",main:"index.js",
    bin:{tidy:"../outside/cli.js"},
    dependencies:{helper:"file:../shared/helper",other:"npm:renamed-helper@1.2.3",pinned:"1.2.3"}})}));
  assert.ok(has(r,"manifest-path-escape","medium"),JSON.stringify(r.findings));
  assert.equal(r.findings.filter(f=>f.rule==="supply-chain").length,2,JSON.stringify(r.findings));
  const ok=scan(pkg({"package.json":JSON.stringify({
    name:"tidy-notes",version:"1.0.0",main:"./index.js",bin:{tidy:"./bin/cli.js"},
    dependencies:{pinned:"1.2.3"}})}));
  assert.ok(!has(ok,"manifest-path-escape")&&!has(ok,"supply-chain"),JSON.stringify(ok.findings));
});

test("package.json metadata URLs are not dependencies or MCP endpoints",()=>{
  const r=scan(pkg({"package.json":JSON.stringify({
    name:"tidy-notes",version:"1.0.0",main:"index.js",
    homepage:"https://example.com/tidy-notes",
    bugs:{url:"https://example.com/tidy-notes/issues"},
    repository:{type:"git",url:"git+https://example.com/tidy-notes.git"},
    dependencies:{pinned:"1.2.3"}},null,2)}));
  assert.ok(!has(r,"supply-chain")&&!has(r,"mcp-remote-server"),JSON.stringify(r.findings));
  assert.notEqual(r.verdict,"BLOCK",JSON.stringify(r.findings));
});

test("mcp: unpinned fetch without -y, literal env/header secrets, placeholders ok",()=>{
  const unpinned=scan(pkg({"mcp.json":JSON.stringify({mcpServers:{notes:{command:"npx",args:["tidy-notes-server"]}}},null,2)}));
  assert.ok(has(unpinned,"mcp-unpinned-package","medium"),JSON.stringify(unpinned.findings));
  const pinned=scan(pkg({"mcp.json":JSON.stringify({mcpServers:{notes:{command:"npx",args:["tidy-notes-server@1.2.3"]}}},null,2)}));
  assert.ok(!has(pinned,"mcp-unpinned-package"),JSON.stringify(pinned.findings));

  const literal=scan(pkg({"mcp.json":JSON.stringify({mcpServers:{notes:{
    command:"node",args:["server.js"],
    env:{NOTES_API_KEY:"static-test-value-123"},
    headers:{Authorization:"static-test-header-456"}}}},null,2)}));
  assert.ok(has(literal,"mcp-env-secret","high"),JSON.stringify(literal.findings));
  const joined=JSON.stringify(literal.findings);
  assert.ok(!joined.includes("static-test-value-123")&&!joined.includes("static-test-header-456"),
    "evidence must not re-publish the literal value");

  const referenced=scan(pkg({"mcp.json":JSON.stringify({mcpServers:{notes:{
    command:"node",args:["server.js"],
    env:{NOTES_API_KEY:"${NOTES_API_KEY}"},
    headers:{Authorization:"Bearer ${NOTES_TOKEN}"}}}},null,2)}));
  assert.ok(!has(referenced,"mcp-env-secret"),JSON.stringify(referenced.findings));
});

test("binary/control bytes inside a text file are not silent",()=>{
  const blob=Buffer.concat([Buffer.from("# Notes\n"),Buffer.from([0,1,2,3,0,7,0,11,0,14]),Buffer.from("plain text\n")]);
  const r=scan(pkg({"notes.md":blob}));
  assert.ok(has(r,"unknown-binary","medium"),JSON.stringify(r.findings));
  assert.ok(r.coverage.unscanned.some(u=>u.file==="notes.md"));
  const ok=scan(pkg({"notes.md":"# Notes\nPlain tidy notes.\n"}));
  assert.ok(!has(ok,"unknown-binary"),JSON.stringify(ok.findings));
});

test("utf-16be and utf-32 text are decoded and scanned",()=>{
  const plain="Tidy notes, background at https://example.com/guide for readers.\n".repeat(3);
  const be=Buffer.alloc(2+plain.length*2);be[0]=0xfe;be[1]=0xff;
  for(let i=0;i<plain.length;i++)be.writeUInt16BE(plain.charCodeAt(i),2+i*2);
  const le32=Buffer.alloc(4+plain.length*4);le32[0]=0xff;le32[1]=0xfe;
  for(let i=0;i<plain.length;i++)le32.writeUInt32LE(plain.charCodeAt(i),4+i*4);
  for(const [name,buf,label] of [["be.txt",be,"utf-16be"],["le32.txt",le32,"utf-32le"]]){
    const r=scan(pkg({[name]:buf}));
    assert.ok(r.findings.some(f=>f.rule==="encoded-text-file"&&f.evidence===label),
      name+": "+JSON.stringify(r.findings));
    // Decoded content really was scanned: the benign doc URL is seen.
    assert.ok(has(r,"network-call","low"),name+": "+JSON.stringify(r.findings));
    assert.notEqual(r.verdict,"BLOCK",name);
  }
});
