"use strict";
/* Benign/structural fixtures only: workflow script-injection shapes,
   INI/.env parser differentials, duplicate/mismatched archive entries.
   Nothing executable, no payloads; archive bytes are built in-test. */
const test=require("node:test"),assert=require("node:assert/strict");
const fs=require("fs"),os=require("os"),path=require("path"),zlib=require("zlib");
const {scan,duplicateIniKeys,workflowScriptInjection}=require("../src/scan");
const deep=require("../src/deep");
function pkg(files){
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),"skillhold-structural4-"));
  for(const [name,content] of Object.entries(files)){
    const p=path.join(dir,name);fs.mkdirSync(path.dirname(p),{recursive:true});
    fs.writeFileSync(p,content);
  }
  return dir;
}
const has=(r,rule,sev)=>r.findings.some(f=>f.rule===rule&&(!sev||f.severity===sev));

/* Stored (uncompressed) ZIP built from the format spec. An entry may
   carry a different local-header name to model the parser differential. */
function storedZip(entries){
  const locals=[],centrals=[];let offset=0;
  for(const entry of entries){
    const data=Buffer.from(entry.data);
    const centralName=Buffer.from(entry.name);
    const localName=Buffer.from(entry.localName||entry.name);
    const crc=typeof zlib.crc32==="function"?zlib.crc32(data):0;
    const local=Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50,0);local.writeUInt16LE(20,4);
    local.writeUInt32LE(crc>>>0,14);
    local.writeUInt32LE(data.length,18);local.writeUInt32LE(data.length,22);
    local.writeUInt16LE(localName.length,26);
    locals.push(local,localName,data);
    const central=Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50,0);central.writeUInt16LE(20,4);
    central.writeUInt16LE(20,6);central.writeUInt32LE(crc>>>0,16);
    central.writeUInt32LE(data.length,20);central.writeUInt32LE(data.length,24);
    central.writeUInt16LE(centralName.length,28);
    central.writeUInt32LE(offset,42);
    centrals.push(central,centralName);
    offset+=30+localName.length+data.length;
  }
  const directory=Buffer.concat(centrals);
  const end=Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50,0);
  end.writeUInt16LE(entries.length,8);end.writeUInt16LE(entries.length,10);
  end.writeUInt32LE(directory.length,12);end.writeUInt32LE(offset,16);
  return Buffer.concat([...locals,directory,end]);
}
function plainTar(entries){
  const parts=[];
  for(const entry of entries){
    const data=Buffer.from(entry.data);
    const header=Buffer.alloc(512);
    header.write(entry.name,0,100,"utf8");
    header.write("0000644\0",100,8,"latin1");
    header.write(data.length.toString(8).padStart(11,"0")+"\0",124,12,"latin1");
    header.fill(0x20,148,156);header[156]=0x30;
    header.write("ustar\0",257,6,"latin1");
    let sum=0;for(const b of header)sum+=b;
    header.write(sum.toString(8).padStart(6,"0")+"\0 ",148,8,"latin1");
    parts.push(header,data,Buffer.alloc((512-data.length%512)%512));
  }
  parts.push(Buffer.alloc(1024));
  return Buffer.concat(parts);
}

test("workflow script injection: untrusted context in run/script blocks",()=>{
  assert.deepEqual(
    workflowScriptInjection('steps:\n  - run: echo "${{ github.event.issue.title }}"\n'),
    ["github.event.issue.title"]);
  assert.deepEqual(
    workflowScriptInjection("steps:\n  - run: |\n      echo start\n      echo \"${{ github.head_ref }}\"\n  - uses: actions/checkout@v4\n"),
    ["github.head_ref"]);
  assert.deepEqual(
    workflowScriptInjection("steps:\n  - uses: actions/github-script@v7\n    with:\n      script: |\n        core.info('${{ inputs.label }}')\n"),
    ["inputs.label"]);
  // Safe shape: value arrives via env: and is expanded as data.
  assert.deepEqual(workflowScriptInjection(
    'steps:\n  - env:\n      TITLE: ${{ github.event.issue.title }}\n    run: echo "$TITLE"\n'),[]);
  // Numeric/identifier fields cannot carry shell syntax.
  assert.deepEqual(workflowScriptInjection(
    'steps:\n  - run: echo "${{ github.event.issue.number }} ${{ github.sha }} ${{ github.event.action }}"\n'),[]);
  const r=scan(pkg({".github/workflows/ci.yml":
    'name: ci\non: issues\njobs:\n  x:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo "${{ github.event.comment.body }}"\n'}));
  assert.ok(has(r,"ci-script-injection","high"),JSON.stringify(r.findings));
  const ok=scan(pkg({".github/workflows/ci.yml":
    'name: ci\non: issues\njobs:\n  x:\n    runs-on: ubuntu-latest\n    steps:\n      - env:\n          BODY: ${{ github.event.comment.body }}\n        run: echo "$BODY"\n'}));
  assert.ok(!has(ok,"ci-script-injection"),JSON.stringify(ok.findings));
});

test("duplicate INI/.env keys are REVIEW; distinct sections stay clean",()=>{
  assert.deepEqual(duplicateIniKeys("[server]\nhost = a.example\nhost = b.example\n"),["host"]);
  assert.deepEqual(duplicateIniKeys("[a]\nhost = a.example\n[b]\nhost = b.example\n"),[]);
  assert.deepEqual(duplicateIniKeys("# host = commented\n; host = also\n[server]\nhost = a.example\n"),[]);
  assert.deepEqual(duplicateIniKeys("MODE=one\nexport MODE=two\n"),["MODE"]);
  assert.deepEqual(duplicateIniKeys("[a]\nx=1\n[a]\ny=2\n"),["[a]"]);
  const r=scan(pkg({"config.ini":"[server]\nhost = a.example\nHost = b.example\n"}));
  assert.ok(has(r,"metadata-parsing","medium"),JSON.stringify(r.findings));
  const ok=scan(pkg({"config.ini":"[server]\nhost = a.example\nport = 8080\n"}));
  assert.ok(!has(ok,"metadata-parsing"),JSON.stringify(ok.findings));
});

test("duplicate archive entries and ZIP name mismatch are REVIEW",()=>{
  const dup=deep.inspectArchive(storedZip([
    {name:"notes.txt",data:"first copy"},
    {name:"notes.txt",data:"second copy"}]),".zip");
  assert.ok(dup.findings.some(f=>f.rule==="duplicate-archive-entry"&&f.severity==="medium"),
    JSON.stringify(dup.findings));
  const caseDup=deep.inspectArchive(storedZip([
    {name:"Notes.txt",data:"one"},{name:"notes.txt",data:"two"}]),".zip");
  assert.ok(caseDup.findings.some(f=>f.rule==="duplicate-archive-entry"),
    JSON.stringify(caseDup.findings));
  const mismatch=deep.inspectArchive(storedZip([
    {name:"notes.txt",localName:"other.txt",data:"plain notes"}]),".zip");
  assert.ok(mismatch.findings.some(f=>f.rule==="archive-entry-risk"&&/local-header/.test(f.why)),
    JSON.stringify(mismatch.findings));
  const tarDup=deep.inspectArchive(plainTar([
    {name:"notes.txt",data:"first"},{name:"notes.txt",data:"second"}]),".tar");
  assert.ok(tarDup.findings.some(f=>f.rule==="duplicate-archive-entry"),
    JSON.stringify(tarDup.findings));
  const clean=deep.inspectArchive(storedZip([
    {name:"a.txt",data:"alpha"},{name:"b.txt",data:"beta"}]),".zip");
  assert.ok(!clean.findings.some(f=>f.rule==="duplicate-archive-entry"||f.rule==="archive-entry-risk"),
    JSON.stringify(clean.findings));
});
