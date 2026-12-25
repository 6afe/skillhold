"use strict";
/* Benign/structural fixtures only: git driver config shapes,
   .gitattributes custom drivers, direnv/VS Code auto-exec config,
   special/setuid archive entries. No payloads; archive bytes are
   built in-test from the format specs. */
const test=require("node:test"),assert=require("node:assert/strict");
const fs=require("fs"),os=require("os"),path=require("path"),zlib=require("zlib");
const {scan}=require("../src/scan");
function pkg(files){
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),"skillhold-structural5-"));
  for(const [name,content] of Object.entries(files)){
    const p=path.join(dir,name);fs.mkdirSync(path.dirname(p),{recursive:true});
    fs.writeFileSync(p,content);
  }
  return dir;
}
const has=(r,rule,sev)=>r.findings.some(f=>f.rule===rule&&(!sev||f.severity===sev));

test("git filter/diff/merge drivers and helpers are REVIEW; plain config stays clean",()=>{
  const bad=scan(pkg({"gitconfig.ini":
    "[filter \"demo\"]\n\tclean = demo-filter %f\n[diff \"demo\"]\n\ttextconv = demo-textconv\n"+
    "[credential]\n\thelper = !demo-helper\n[core]\n\tsshCommand = demo-ssh\n[include]\n\tpath = ../shared.ini\n"}));
  assert.ok(has(bad,"config-injection","medium"),JSON.stringify(bad.findings));
  const dotted=scan(pkg({"notes.txt":"filter.demo.smudge = demo-smudge %f\nmerge.demo.driver = demo-merge %O %A %B\n"}));
  assert.ok(has(dotted,"config-injection","medium"));
  const good=scan(pkg({"gitconfig.ini":
    "[user]\n\tname = Demo\n\temail = demo@example.com\n[credential]\n\thelper = osxkeychain\n[core]\n\teditor = code --wait\n"}));
  assert.ok(!has(good,"config-injection"),JSON.stringify(good.findings));
});

test(".gitattributes custom drivers are REVIEW; built-ins and git-lfs stay clean",()=>{
  const bad=scan(pkg({".gitattributes":"*.bin filter=demo diff=demo merge=demo\n"}));
  assert.ok(has(bad,"git-attributes-driver","medium"),JSON.stringify(bad.findings));
  const good=scan(pkg({".gitattributes":
    "* text=auto eol=lf\n*.png binary\n*.psd filter=lfs diff=lfs merge=lfs -text\ndocs/** linguist-documentation\n"}));
  assert.ok(!has(good,"git-attributes-driver"),JSON.stringify(good.findings));
});

test(".envrc and VS Code automatic tasks are REVIEW; prompted tasks stay clean",()=>{
  const envrc=scan(pkg({".envrc":"export DEMO_MODE=on\n"}));
  assert.ok(has(envrc,"auto-exec-config","medium"),JSON.stringify(envrc.findings));
  const on=scan(pkg({".vscode/settings.json":"{\"task.allowAutomaticTasks\":\"on\"}\n"}));
  assert.ok(has(on,"auto-exec-config","medium"));
  const off=scan(pkg({".vscode/settings.json":"{\"task.allowAutomaticTasks\":\"off\",\"editor.tabSize\":2}\n"}));
  assert.ok(!has(off,"auto-exec-config"),JSON.stringify(off.findings));
});

function storedZip(entries){
  const locals=[],centrals=[];let offset=0;
  for(const entry of entries){
    const data=Buffer.from(entry.data),name=Buffer.from(entry.name);
    const crc=typeof zlib.crc32==="function"?zlib.crc32(data):0;
    const local=Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50,0);local.writeUInt16LE(20,4);
    local.writeUInt32LE(crc>>>0,14);
    local.writeUInt32LE(data.length,18);local.writeUInt32LE(data.length,22);
    local.writeUInt16LE(name.length,26);
    locals.push(local,name,data);
    const central=Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50,0);central.writeUInt16LE(20,4);
    central.writeUInt16LE(20,6);central.writeUInt32LE(crc>>>0,16);
    central.writeUInt32LE(data.length,20);central.writeUInt32LE(data.length,24);
    central.writeUInt16LE(name.length,28);
    central.writeUInt32LE(((entry.mode||0o100644)&0xffff)<<16>>>0,38);
    central.writeUInt32LE(offset,42);
    centrals.push(central,name);
    offset+=30+name.length+data.length;
  }
  const directory=Buffer.concat(centrals),end=Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50,0);
  end.writeUInt16LE(entries.length,8);end.writeUInt16LE(entries.length,10);
  end.writeUInt32LE(directory.length,12);end.writeUInt32LE(offset,16);
  return Buffer.concat([...locals,directory,end]);
}
function plainTar(entries){
  const parts=[];
  for(const entry of entries){
    const data=Buffer.from(entry.data||"");
    const header=Buffer.alloc(512);
    header.write(entry.name,0,100,"utf8");
    header.write((entry.mode||0o644).toString(8).padStart(7,"0")+"\0",100,8,"latin1");
    header.write(data.length.toString(8).padStart(11,"0")+"\0",124,12,"latin1");
    header.fill(0x20,148,156);header[156]=(entry.type||"0").charCodeAt(0);
    header.write("ustar\0",257,6,"latin1");
    let sum=0;for(const b of header)sum+=b;
    header.write(sum.toString(8).padStart(6,"0")+"\0 ",148,8,"latin1");
    parts.push(header,data,Buffer.alloc((512-data.length%512)%512));
  }
  parts.push(Buffer.alloc(1024));
  return Buffer.concat(parts);
}

test("archive special-file and setuid/setgid entries are flagged; plain entries stay clean",()=>{
  const zip=scan(pkg({"bundle.zip":storedZip([
    {name:"readme.txt",data:"hello\n"},
    {name:"tool",data:"demo\n",mode:0o104755},
  ])}));
  assert.ok(has(zip,"archive-entry-risk","medium"),JSON.stringify(zip.findings));
  const tar=scan(pkg({"bundle.tar":plainTar([
    {name:"readme.txt",data:"hello\n"},
    {name:"pipe",type:"6"},
    {name:"tool",data:"demo\n",mode:0o2755},
  ])}));
  assert.ok(has(tar,"archive-entry-risk","high"),JSON.stringify(tar.findings));
  assert.ok(has(tar,"archive-entry-risk","medium"));
  const good=scan(pkg({
    "a.zip":storedZip([{name:"readme.txt",data:"hello\n",mode:0o100644}]),
    "b.tar":plainTar([{name:"readme.txt",data:"hello\n",mode:0o644}]),
  }));
  assert.ok(!has(good,"archive-entry-risk"),JSON.stringify(good.findings));
});
