#!/usr/bin/env node
"use strict";
const fs=require("fs"),path=require("path"),os=require("os");
const {execFileSync}=require("child_process");
const {scan,hashTree,RULES,deep}=require("../src/scan");
const {card,html,badge,sarif}=require("../src/report");
const VERSION=require("../package.json").version;
const HELP=`SkillHold ${VERSION} — hold agent skills in quarantine until they pass inspection.

Usage:
  skillhold scan <path> [path ...] [--json] [--html <file>] [--sarif <file>] [--badge]
      [--quiet] [--max-findings <n>] [--exclude <text>]... [--no-hash]
      [--no-ocr] [--ocr-lang <lang>] [--fail-on review|block] [--color|--no-color]
      OCR of drawn text in images/scanned PDFs runs only if a local
      tesseract binary exists; --no-ocr (or SKILLHOLD_OCR=0) disables it.
  skillhold doctor [dir ...] [--json] [--html <file>]
      Scan already-installed skills. Default dirs: ~/.claude/skills,
      ~/.codex/skills, ~/.config/opencode/skills, ./.claude/skills
  skillhold add <owner/repo | path> [--dest <dir>] [--force]
      Download/copy into quarantine, scan identity + content, and only
      install the exact scanned bytes (pinned by sha256 in skillhold.lock.json).
      BLOCK refuses. REVIEW needs --force.
  skillhold verify [dir]     Re-hash installed skills against skillhold.lock.json
  skillhold rules            List every detection rule
  skillhold tools pin <tools.json> [--lock <file>]
      Pin MCP tool definitions (name+description+schema hash) against rug pulls.
      Input: [tools], {tools:[...]}, or {serverName:[tools]}.
  skillhold tools verify <tools.json> [--lock <file>]
      Diff current tool definitions against the pin; changed = BLOCK.
  skillhold tools inventory <tools.json>
      Cross-server tool-shadowing check (same/near-identical names).
  skillhold provenance <path> [--online]
      Check dependency existence + npm provenance. Default is OFFLINE:
      nothing is verified and the report says so. --online queries the
      public npm/PyPI registries (no credentials).
  skillhold --help | --version

Exit codes: 0 PASS, 1 REVIEW, 2 BLOCK, 3 usage/error.
SkillHold never executes scanned code.`;
function args(argv){const o={_:[]};for(let i=0;i<argv.length;i++){const a=argv[i];if(a.startsWith("--")){const k=a.slice(2);if(["json","force","badge","help","version","online","quiet","no-ocr","no-hash","color","no-color"].includes(k))o[k]=true;else if(k==="exclude"){(o.exclude=o.exclude||[]).push(argv[++i]);}else o[k]=argv[++i];}else o._.push(a);}return o;}
function exitFor(reports,o={}){const v=reports.map(r=>r.verdict);
  if(v.includes("BLOCK"))return 2;
  if(v.includes("REVIEW"))return o["fail-on"]==="block"?0:1;
  return 0;}
function scanOpts(o){return{ocr:o["no-ocr"]?false:undefined,ocrLang:o["ocr-lang"],
  exclude:o.exclude,noHash:!!o["no-hash"]};}
function emit(reports,o){
  if(o.html)fs.writeFileSync(o.html,html(reports));
  if(o.sarif)fs.writeFileSync(o.sarif,sarif(reports,VERSION));
  const useColor=o.color||(!o["no-color"]&&!process.env.NO_COLOR&&process.stdout.isTTY);
  if(o.json)console.log(JSON.stringify(reports.length===1?reports[0]:reports,null,2));
  else if(o.quiet){for(const r of reports)console.log(`${r.verdict} ${r.target} (${r.counts.high} high, ${r.counts.medium} medium, ${r.counts.low} low)`);}
  else{for(const r of reports)console.log(card(r,{color:useColor,maxFindings:o["max-findings"]?+o["max-findings"]:undefined})+"\n");if(o.html)console.log("HTML report: "+o.html);}
  if(o.badge)for(const r of reports)console.log(badge(r));
  process.exitCode=exitFor(reports,o);
}
async function githubIdentity(owner,repo){
  try{
    const headers={"User-Agent":"skillhold","Accept":"application/vnd.github+json"};
    if(process.env.GITHUB_TOKEN)headers.Authorization="Bearer "+process.env.GITHUB_TOKEN;
    const [r,u]=await Promise.all([
      fetch(`https://api.github.com/repos/${owner}/${repo}`,{headers}).then(x=>x.ok?x.json():null),
      fetch(`https://api.github.com/users/${owner}`,{headers}).then(x=>x.ok?x.json():null)]);
    if(!r)return null;
    return {owner,repo:owner+"/"+repo,stars:r.stargazers_count,forks:r.forks_count,repoCreatedAt:r.created_at,pushedAt:r.pushed_at,ownerCreatedAt:u&&u.created_at,ownerFollowers:u&&u.followers,license:r.license&&r.license.spdx_id};
  }catch{return null;}
}
function copyTree(src,dst){
  fs.mkdirSync(dst,{recursive:true});
  for(const e of fs.readdirSync(src,{withFileTypes:true})){
    if(e.name===".git")continue;
    const s=path.join(src,e.name),d=path.join(dst,e.name);
    if(e.isSymbolicLink())throw new Error("Refusing to install symlink: "+e.name);
    if(e.isDirectory())copyTree(s,d);else if(e.isFile())fs.copyFileSync(s,d);
  }
}
async function main(){
  const o=args(process.argv.slice(2));const cmd=o._[0];
  if(o.help||!cmd){console.log(HELP);return;}
  if(o.version||cmd==="--version"){console.log(VERSION);return;}
  if(cmd==="rules"){for(const [sev,id,,why] of [...new Map(RULES.map(r=>[r[1],r])).values()])console.log(`${id}\t${sev}\t${why}`);return;}
  if(cmd==="scan"){
    const targets=o._.slice(1);if(!targets.length){console.error(HELP);process.exitCode=3;return;}
    emit(targets.map(t=>scan(t,scanOpts(o))),o);return;
  }
  if(cmd==="doctor"){
    let dirs=o._.slice(1);
    if(!dirs.length)dirs=[path.join(os.homedir(),".claude","skills"),path.join(os.homedir(),".codex","skills"),path.join(os.homedir(),".config","opencode","skills"),path.join(process.cwd(),".claude","skills")].filter(d=>fs.existsSync(d));
    const reports=[];
    for(const d of dirs){
      if(!fs.existsSync(d)){console.error("skip (missing): "+d);continue;}
      const children=fs.readdirSync(d,{withFileTypes:true}).filter(e=>e.isDirectory());
      if(children.length&&fs.existsSync(path.join(d,"SKILL.md"))===false)for(const c of children)reports.push(scan(path.join(d,c.name),scanOpts(o)));
      else reports.push(scan(d,scanOpts(o)));
    }
    if(!reports.length){console.log("No installed skill directories found. Pass a directory: skillhold doctor <dir>");return;}
    emit(reports,o);return;
  }
  if(cmd==="add"){
    const spec=o._[1];if(!spec){console.error(HELP);process.exitCode=3;return;}
    const destRoot=path.resolve(o.dest||path.join(os.homedir(),".claude","skills"));
    const quarantine=fs.mkdtempSync(path.join(os.tmpdir(),"skillhold-quarantine-"));
    let identity=null,name;
    try{
      const gh=spec.match(/^([\w.-]+)\/([\w.-]+)$/);
      if(gh&&!fs.existsSync(spec)){
        name=gh[2];
        identity=await githubIdentity(gh[1],gh[2]);
        console.log(`Quarantine: cloning ${spec} (agent cannot see it yet)…`);
        execFileSync("git",["clone","--depth","1","--quiet",`https://github.com/${gh[1]}/${gh[2]}.git`,quarantine],{stdio:"inherit"});
        fs.rmSync(path.join(quarantine,".git"),{recursive:true,force:true});
      }else{
        name=path.basename(path.resolve(spec));
        copyTree(path.resolve(spec),quarantine);
      }
      const report=scan(quarantine,{identity});
      console.log(card(report));
      if(report.verdict==="BLOCK"){console.error("\nBLOCKED — not installed. Quarantine deleted.");process.exitCode=2;return;}
      if(report.verdict==="REVIEW"&&!o.force){console.error("\nREVIEW — read the findings, then re-run with --force to install anyway.");process.exitCode=1;return;}
      const dest=path.join(destRoot,name);
      if(fs.existsSync(dest)){console.error("Already exists: "+dest+" (remove it first)");process.exitCode=3;return;}
      copyTree(quarantine,dest);
      const installed=hashTree(dest);
      if(installed.sha256!==report.hash.sha256){fs.rmSync(dest,{recursive:true,force:true});console.error("Hash mismatch after install — rolled back.");process.exitCode=3;return;}
      const lockPath=path.join(destRoot,"skillhold.lock.json");
      let lock={version:1,skills:{}};try{lock=JSON.parse(fs.readFileSync(lockPath,"utf8"));}catch{}
      lock.skills[name]={source:spec,sha256:installed.sha256,files:installed.files,verdict:report.verdict,installedAt:new Date().toISOString(),identity};
      fs.writeFileSync(lockPath,JSON.stringify(lock,null,2)+"\n");
      console.log(`\nInstalled ${name} → ${dest}\nPinned sha256 ${installed.sha256}\nLockfile: ${lockPath}`);
    }finally{fs.rmSync(quarantine,{recursive:true,force:true});}
    return;
  }
  if(cmd==="verify"){
    const root=path.resolve(o._[1]||path.join(os.homedir(),".claude","skills"));
    const lockPath=path.join(root,"skillhold.lock.json");
    if(!fs.existsSync(lockPath)){console.error("No lockfile at "+lockPath);process.exitCode=3;return;}
    const lock=JSON.parse(fs.readFileSync(lockPath,"utf8"));let bad=0;
    for(const [name,entry] of Object.entries(lock.skills||{})){
      const dir=path.join(root,name);
      if(!fs.existsSync(dir)){console.log(`MISSING ${name}`);bad++;continue;}
      const now=hashTree(dir);
      if(now.sha256===entry.sha256)console.log(`OK      ${name} ${now.sha256.slice(0,16)}…`);
      else{console.log(`CHANGED ${name} pinned ${entry.sha256.slice(0,16)}… now ${now.sha256.slice(0,16)}… — re-scan before trusting it`);bad++;}
    }
    process.exitCode=bad?2:0;return;
  }
  if(cmd==="tools"){
    const sub=o._[1],file=o._[2];
    if(!sub||!file){console.error(HELP);process.exitCode=3;return;}
    let input;try{input=JSON.parse(fs.readFileSync(file,"utf8"));}
    catch(e){console.error("Cannot read tools JSON: "+e.message);process.exitCode=3;return;}
    const lockPath=o.lock||"skillhold-tools.lock.json";
    if(sub==="pin"){
      const pinned=deep.pinTools(input);
      fs.writeFileSync(lockPath,JSON.stringify(pinned,null,2)+"\n");
      const n=Object.values(pinned.servers).reduce((a,s)=>a+Object.keys(s).length,0);
      console.log(`Pinned ${n} tool definition(s) → ${lockPath}`);return;
    }
    if(sub==="verify"){
      if(!fs.existsSync(lockPath)){console.error("No pin file at "+lockPath+" — run: skillhold tools pin <tools.json>");process.exitCode=3;return;}
      const pinned=JSON.parse(fs.readFileSync(lockPath,"utf8"));
      const changes=deep.diffTools(pinned,input);
      if(!changes.length){console.log("OK — tool definitions match the pin.");return;}
      for(const c of changes)console.log(`[${c.severity}] ${c.kind} ${c.server}/${c.tool} — ${c.why}`);
      process.exitCode=changes.some(c=>c.severity==="high")?2:1;return;
    }
    if(sub==="inventory"){
      const findings=deep.toolInventory(input);
      if(!findings.length){console.log("OK — no cross-server tool shadowing found.");return;}
      for(const f of findings)console.log(`[${f.severity}] ${f.rule} — ${f.why}`);
      process.exitCode=1;return;
    }
    console.error("Unknown tools subcommand: "+sub);process.exitCode=3;return;
  }
  if(cmd==="provenance"){
    const target=o._[1];if(!target){console.error(HELP);process.exitCode=3;return;}
    const root=path.resolve(target),files=[];
    const walkP=(d,base)=>{for(const e of fs.readdirSync(d,{withFileTypes:true})){
      if(e.name==="node_modules"||e.name===".git")continue;
      const abs=path.join(d,e.name),rel=path.relative(base,abs);
      if(e.isDirectory())walkP(abs,base);
      else if(/package\.json$/.test(e.name)||/^requirements[^/]*\.txt$/.test(e.name))
        files.push({rel,text:fs.readFileSync(abs,"utf8")});}};
    if(fs.statSync(root).isDirectory())walkP(root,root);
    else files.push({rel:path.basename(root),text:fs.readFileSync(root,"utf8")});
    const packages=deep.collectPackages(files);
    if(!packages.length){console.log("No npm/PyPI dependencies found.");return;}
    if(!o.online)console.log("OFFLINE mode — registry existence/provenance NOT verified. Re-run with --online to query npm/PyPI.");
    const results=await deep.checkPackages(packages,{online:!!o.online});
    for(const r of results)console.log(`${r.status.padEnd(16)} ${r.ecosystem}:${r.name} — ${r.why}`);
    process.exitCode=results.some(r=>r.status==="not-found")?2:
      results.some(r=>r.status!=="exists")?1:0;return;
  }
  console.error("Unknown command: "+cmd+"\n\n"+HELP);process.exitCode=3;
}
main().catch(e=>{console.error("skillhold: "+e.message);process.exitCode=3;});
