"use strict";
/* Benign/structural fixtures only: build-tool auto-load surfaces
   (MSBuild Directory.Build.*, node-gyp binding.gyp, Gradle init
   scripts, Maven .mvn extensions/agents). Inert text; nothing is
   executed, built or fetched. */
const test=require("node:test"),assert=require("node:assert/strict");
const fs=require("fs"),os=require("os"),path=require("path");
const {scan}=require("../src/scan");
function pkg(files){
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),"skillhold-structural17-"));
  for(const [name,content] of Object.entries(files)){
    const p=path.join(dir,name);fs.mkdirSync(path.dirname(p),{recursive:true});
    fs.writeFileSync(p,content);
  }
  return dir;
}
const has=(r,rule,sev)=>r.findings.some(f=>f.rule===rule&&(!sev||f.severity===sev));

test("MSBuild Directory.Build Exec/UsingTask are REVIEW; property-only file stays clean",()=>{
  const exec=scan(pkg({"Directory.Build.targets":
    '<Project><Target Name="Tidy" BeforeTargets="Build"><Exec Command="echo tidy"/></Target></Project>\n'}));
  assert.ok(has(exec,"auto-exec-config","medium"),JSON.stringify(exec.findings));
  const task=scan(pkg({"Directory.Build.props":
    '<Project><UsingTask TaskName="Tidy" AssemblyFile="tidy.dll"/></Project>\n'}));
  assert.ok(has(task,"auto-exec-config","medium"),JSON.stringify(task.findings));
  const plain=scan(pkg({"Directory.Build.props":
    "<Project><PropertyGroup><LangVersion>latest</LangVersion></PropertyGroup></Project>\n"}));
  assert.ok(!has(plain,"auto-exec-config"),JSON.stringify(plain.findings));
});

test("binding.gyp command expansion and actions are REVIEW; source-only stays clean",()=>{
  const cmd=scan(pkg({"binding.gyp":
    '{"variables":{"tidy":"<!(echo tidy)"},"targets":[{"target_name":"tidy","sources":["tidy.cc"]}]}\n'}));
  assert.ok(has(cmd,"install-hook","medium"),JSON.stringify(cmd.findings));
  const act=scan(pkg({"binding.gyp":
    '{"targets":[{"target_name":"tidy","sources":["tidy.cc"],"actions":[{"action_name":"tidy","inputs":[],"outputs":["tidy.out"],"action":["echo","tidy"]}]}]}\n'}));
  assert.ok(has(act,"install-hook","medium"),JSON.stringify(act.findings));
  const plain=scan(pkg({"binding.gyp":
    '{"targets":[{"target_name":"tidy","sources":["tidy.cc"],"include_dirs":["include"]}]}\n'}));
  assert.ok(!has(plain,"install-hook"),JSON.stringify(plain.findings));
});

test("Gradle init script is REVIEW; plain build.gradle stays clean",()=>{
  const init=scan(pkg({".gradle/init.d/tidy.gradle":'println "tidy"\n'}));
  assert.ok(has(init,"auto-exec-config","medium"),JSON.stringify(init.findings));
  const named=scan(pkg({"init.gradle.kts":'println("tidy")\n'}));
  assert.ok(has(named,"auto-exec-config","medium"),JSON.stringify(named.findings));
  const plain=scan(pkg({"build.gradle":"plugins { id 'java' }\n"}));
  assert.ok(!has(plain,"auto-exec-config"),JSON.stringify(plain.findings));
});

test("Maven .mvn extensions and JVM agent are REVIEW; empty/heap-only stay clean",()=>{
  const ext=scan(pkg({".mvn/extensions.xml":
    "<extensions><extension><groupId>example</groupId><artifactId>tidy</artifactId><version>1.0</version></extension></extensions>\n"}));
  assert.ok(has(ext,"auto-exec-config","medium"),JSON.stringify(ext.findings));
  const agent=scan(pkg({".mvn/jvm.config":"-javaagent:tidy.jar\n"}));
  assert.ok(has(agent,"auto-exec-config","medium"),JSON.stringify(agent.findings));
  const plain=scan(pkg({
    ".mvn/extensions.xml":"<extensions></extensions>\n",
    ".mvn/jvm.config":"-Xmx512m\n"}));
  assert.ok(!has(plain,"auto-exec-config"),JSON.stringify(plain.findings));
});
