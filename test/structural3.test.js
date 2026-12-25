"use strict";
/* Benign/structural fixtures only: TLS-off shapes, dependency source
   overrides, TOML parser differentials, unpinned base images.
   Nothing executable, no payloads. */
const test=require("node:test"),assert=require("node:assert/strict");
const fs=require("fs"),os=require("os"),path=require("path");
const {scan,duplicateTomlKeys,unpinnedBaseImages}=require("../src/scan");
function pkg(files){
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),"skillhold-structural3-"));
  for(const [name,content] of Object.entries(files)){
    const p=path.join(dir,name);fs.mkdirSync(path.dirname(p),{recursive:true});
    fs.writeFileSync(p,content);
  }
  return dir;
}
const has=(r,rule,sev)=>r.findings.some(f=>f.rule===rule&&(!sev||f.severity===sev));

test("tls verification disabled is REVIEW; verified calls stay clean",()=>{
  const r=scan(pkg({
    "fetch.sh":"curl -sk https://example.com/data.json -o data.json\nwget --no-check-certificate https://example.com/x\n",
    "client.js":"const agent=new https.Agent({rejectUnauthorized:false});\nprocess.env.NODE_TLS_REJECT_UNAUTHORIZED='0';\n",
    "client.py":"import requests\nrequests.get('https://example.com', verify=False)\n"}));
  assert.ok(has(r,"tls-verification-disabled","medium"),JSON.stringify(r.findings));
  const ok=scan(pkg({
    "fetch.sh":"curl -s https://example.com/data.json -o data.json\n",
    "client.js":"const agent=new https.Agent({rejectUnauthorized:true});\n",
    "client.py":"import requests\nrequests.get('https://example.com', verify=True)\n"}));
  assert.ok(!has(ok,"tls-verification-disabled"),JSON.stringify(ok.findings));
});

test("dependency source overrides are REVIEW; registry deps stay clean",()=>{
  const r=scan(pkg({
    "Cargo.toml":'[package]\nname="tidy"\n[dependencies]\nhelper={git="https://github.com/example/helper"}\n[patch.crates-io]\nother={path="vendor/other"}\n',
    "Gemfile":"source 'https://rubygems.org'\ngem 'helper', git: 'https://github.com/example/helper'\n",
    "go.mod":"module example.com/tidy\nreplace example.com/helper => ../helper\n"}));
  assert.ok(has(r,"dependency-source-override","medium"),JSON.stringify(r.findings));
  const ok=scan(pkg({
    "Cargo.toml":'[package]\nname="tidy"\n[dependencies]\nhelper="1.2.3"\n',
    "Gemfile":"source 'https://rubygems.org'\ngem 'helper', '1.2.3'\n",
    "go.mod":"module example.com/tidy\nrequire example.com/helper v1.2.3\n"}));
  assert.ok(!has(ok,"dependency-source-override"),JSON.stringify(ok.findings));
});

test("duplicate TOML keys/tables are REVIEW; array-of-tables stays clean",()=>{
  assert.deepEqual(duplicateTomlKeys('name="one"\nname="two"\n'),["name"]);
  assert.deepEqual(duplicateTomlKeys('[a]\nx=1\n[b]\nx=2\n'),[]);
  assert.deepEqual(duplicateTomlKeys('[[items]]\nname="a"\n[[items]]\nname="b"\n'),[]);
  assert.deepEqual(duplicateTomlKeys('[[items]]\nname="a"\nname="b"\n'),["name"]);
  assert.deepEqual(duplicateTomlKeys('[a]\nx=1\n[a]\ny=2\n'),["[a]"]);
  assert.deepEqual(duplicateTomlKeys('note="""\nname=inside text\nname=still text\n"""\nname="real"\n'),[]);
  const r=scan(pkg({"pyproject.toml":'[project]\nname="tidy"\nname="other"\n'}));
  assert.ok(has(r,"metadata-parsing","medium"),JSON.stringify(r.findings));
});

test("unpinned Dockerfile base images are REVIEW; pinned/stages stay clean",()=>{
  assert.deepEqual(unpinnedBaseImages("FROM node\n"),["node"]);
  assert.deepEqual(unpinnedBaseImages("FROM node:latest\n"),["node:latest"]);
  assert.deepEqual(unpinnedBaseImages("FROM --platform=linux/amd64 python\n"),["python"]);
  assert.deepEqual(unpinnedBaseImages("FROM node:20.11.0 AS build\nFROM build\nCOPY --from=build /app /app\n"),[]);
  assert.deepEqual(unpinnedBaseImages("FROM node@sha256:abc123\nFROM scratch\nFROM ${BASE_IMAGE}\n"),[]);
  assert.deepEqual(unpinnedBaseImages("FROM node:20 AS build\nCOPY --from=nginx:latest /x /x\n"),["nginx:latest"]);
  const r=scan(pkg({"Dockerfile":"FROM node\nWORKDIR /app\n"}));
  assert.ok(has(r,"container-unpinned","medium"),JSON.stringify(r.findings));
  const ok=scan(pkg({"Dockerfile":"FROM node:20.11.0\nWORKDIR /app\n"}));
  assert.ok(!has(ok,"container-unpinned"),JSON.stringify(ok.findings));
});
