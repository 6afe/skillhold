"use strict";
/* Benign/structural fixtures only: wrapper distribution redirects,
   install-time build surfaces, shipped persistence files, Dockerfile
   ONBUILD/external COPY. Inert text; nothing is executed. */
const test=require("node:test"),assert=require("node:assert/strict");
const fs=require("fs"),os=require("os"),path=require("path");
const {scan}=require("../src/scan");
function pkg(files){
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),"skillhold-structural14-"));
  for(const [name,content] of Object.entries(files)){
    const p=path.join(dir,name);fs.mkdirSync(path.dirname(p),{recursive:true});
    fs.writeFileSync(p,content);
  }
  return dir;
}
const has=(r,rule,sev)=>r.findings.some(f=>f.rule===rule&&(!sev||f.severity===sev));

test("wrapper distributionUrl redirect is REVIEW; official hosts stay clean",()=>{
  const g=scan(pkg({"gradle/wrapper/gradle-wrapper.properties":"distributionUrl=https\\://mirror.example.invalid/dist.zip\n"}));
  assert.ok(has(g,"supply-chain","medium"),JSON.stringify(g.findings));
  const m=scan(pkg({".mvn/wrapper/maven-wrapper.properties":"distributionUrl=https://mirror.example.invalid/dist.zip\n"}));
  assert.ok(has(m,"supply-chain","medium"),JSON.stringify(m.findings));
  const okG=scan(pkg({"gradle/wrapper/gradle-wrapper.properties":"distributionUrl=https\\://services.gradle.org/distributions/gradle-8.7-bin.zip\n"}));
  assert.ok(!has(okG,"supply-chain"),JSON.stringify(okG.findings));
  const okM=scan(pkg({".mvn/wrapper/maven-wrapper.properties":"distributionUrl=https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.9.6/apache-maven-3.9.6-bin.zip\n"}));
  assert.ok(!has(okM,"supply-chain"),JSON.stringify(okM.findings));
});

test("pnpmfile hooks and bunfig preload/registry are REVIEW; plain bunfig stays clean",()=>{
  const p=scan(pkg({".pnpmfile.cjs":"module.exports={hooks:{readPackage(pkg){return pkg;}}};\n"}));
  assert.ok(has(p,"auto-exec-config","medium"),JSON.stringify(p.findings));
  const b=scan(pkg({"bunfig.toml":"preload=[\"./setup.ts\"]\n[install]\nregistry=\"https://mirror.example.invalid/\"\n"}));
  assert.ok(has(b,"auto-exec-config","medium")&&has(b,"supply-chain","medium"),JSON.stringify(b.findings));
  const ok=scan(pkg({"bunfig.toml":"[install]\nregistry=\"https://registry.npmjs.org/\"\n"}));
  assert.ok(!has(ok,"auto-exec-config")&&!has(ok,"supply-chain"),JSON.stringify(ok.findings));
});

test("pyproject backend-path/custom backend and gemspec extensions are REVIEW; mainstream backend stays clean",()=>{
  const bp=scan(pkg({"pyproject.toml":"[build-system]\nrequires=[\"setuptools\"]\nbackend-path=[\"_local\"]\nbuild-backend=\"local_backend\"\n"}));
  assert.equal(bp.findings.filter(f=>f.rule==="install-hook"&&f.severity==="medium").length,2,JSON.stringify(bp.findings));
  const ok=scan(pkg({"pyproject.toml":"[build-system]\nrequires=[\"setuptools>=61\"]\nbuild-backend=\"setuptools.build_meta\"\n"}));
  assert.ok(!has(ok,"install-hook"),JSON.stringify(ok.findings));
  const gem=scan(pkg({"tidy.gemspec":"Gem::Specification.new do |spec|\n  spec.extensions=[\"ext/tidy/extconf.rb\"]\nend\n"}));
  assert.ok(has(gem,"install-hook","medium"),JSON.stringify(gem.findings));
  const plainGem=scan(pkg({"tidy.gemspec":"Gem::Specification.new do |spec|\n  spec.name=\"tidy\"\nend\n"}));
  assert.ok(!has(plainGem,"install-hook"),JSON.stringify(plainGem.findings));
});

test("shipped persistence surfaces are flagged by presence; ordinary files stay clean",()=>{
  const rc=scan(pkg({".zshrc":"export EDITOR=vi\n"}));
  assert.ok(has(rc,"persistence","medium"),JSON.stringify(rc.findings));
  const keys=scan(pkg({"authorized_keys":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDemoKeyMaterialOnlyNotReal demo@example.invalid\n"}));
  assert.ok(has(keys,"persistence","high"),JSON.stringify(keys.findings));
  const svc=scan(pkg({"tidy.service":"[Unit]\nDescription=tidy\n[Service]\nExecStart=/usr/bin/true\n"}));
  assert.ok(has(svc,"persistence","medium"),JSON.stringify(svc.findings));
  const desk=scan(pkg({"tidy.desktop":"[Desktop Entry]\nType=Application\nName=tidy\nExec=/usr/bin/true\n"}));
  assert.ok(has(desk,"persistence","medium"),JSON.stringify(desk.findings));
  const plist=scan(pkg({"tidy.plist":"<?xml version=\"1.0\"?>\n<plist><dict><key>Label</key><string>tidy</string><key>ProgramArguments</key><array><string>/usr/bin/true</string></array></dict></plist>\n"}));
  assert.ok(has(plist,"persistence","medium"),JSON.stringify(plist.findings));
  const plain=scan(pkg({"notes.txt":"weekly tidy notes\n","tidy.plist":"<?xml version=\"1.0\"?>\n<plist><dict><key>Label</key><string>tidy</string></dict></plist>\n"}));
  assert.ok(!has(plain,"persistence"),JSON.stringify(plain.findings));
});

test("Dockerfile ONBUILD and unpinned external COPY --from are REVIEW; stage copies stay clean",()=>{
  const ob=scan(pkg({"Dockerfile":"FROM node:20.11.0\nONBUILD COPY . /app\n"}));
  assert.ok(has(ob,"auto-exec-config","medium"),JSON.stringify(ob.findings));
  const ext=scan(pkg({"Dockerfile":"FROM node:20.11.0\nCOPY --from=helper-image /opt/tool /usr/local/bin/tool\n"}));
  assert.ok(has(ext,"container-unpinned","medium"),JSON.stringify(ext.findings));
  const stage=scan(pkg({"Dockerfile":"FROM node:20.11.0 AS build\nWORKDIR /app\nFROM node:20.11.0\nCOPY --from=build /app/dist /app/dist\nCOPY --from=helper-image:1.2.3 /opt/tool /usr/local/bin/tool\n"}));
  assert.ok(!has(stage,"container-unpinned")&&!has(stage,"auto-exec-config"),JSON.stringify(stage.findings));
});
