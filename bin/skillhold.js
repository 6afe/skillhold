#!/usr/bin/env node
"use strict";
const fs=require("fs"),path=require("path"),os=require("os");
const {execFileSync}=require("child_process");
const {scan,hashTree,RULES}=require("../src/scan");
const {card,html,badge,sarif}=require("../src/report");
const VERSION=require("../package.json").version;
const HELP=`SkillHold ${VERSION} — hold agent skills in quarantine until they pass inspection.

Usage:
  skillhold scan <path> [--json] [--html <file>] [--sarif <file>] [--badge]
  skillhold doctor [dir ...] [--json] [--html <file>]
      Scan already-installed skills. Default dirs: ~/.claude/skills,
      ~/.codex/skills, ~/.config/opencode/skills, ./.claude/skills
  skillhold add <owner/repo | path> [--dest <dir>] [--force]
      Download/copy into quarantine, scan identity + content, and only
      install the exact scanned bytes (pinned by sha256 in skillhold.lock.json).
      BLOCK refuses. REVIEW needs --force.
  skillhold verify [dir]     Re-hash installed skills against skillhold.lock.json
  skillhold rules            List every detection rule
  skillhold --help | --version

Exit codes: 0 PASS, 1 REVIEW, 2 BLOCK, 3 usage/error.
SkillHold never executes scanned code.`;
function args(argv){const o={_:[]};for(let i=0;i<argv.length;i++){const a=argv[i];if(a.startsWith("--")){const k=a.slice(2);if(["json","force","badge","help","version"].includes(k))o[k]=true;else o[k]=argv[++i];}else o._.push(a);}return o;}
function exitFor(reports){const v=reports.map(r=>r.verdict);return v.includes("BLOCK")?2:v.includes("REVIEW")?1:0;}
function emit(reports,o){
  if(o.html)fs.writeFileSync(o.html,html(reports));
  if(o.sarif)fs.writeFileSync(o.sarif,sarif(reports,VERSION));
  if(o.json)console.log(JSON.stringify(reports.length===1?reports[0]:reports,null,2));
  else{for(const r of reports)console.log(card(r)+"\n");if(o.html)console.log("HTML report: "+o.html);}
  if(o.badge)for(const r of reports)console.log(badge(r));
  process.exitCode=exitFor(reports);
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
    const target=o._[1];if(!target){console.error(HELP);process.exitCode=3;return;}
    emit([scan(target)],o);return;
  }
  if(cmd==="doctor"){
    let dirs=o._.slice(1);
    if(!dirs.length)dirs=[path.join(os.homedir(),".claude","skills"),path.join(os.homedir(),".codex","skills"),path.join(os.homedir(),".config","opencode","skills"),path.join(process.cwd(),".claude","skills")].filter(d=>fs.existsSync(d));
    const reports=[];
    for(const d of dirs){
      if(!fs.existsSync(d)){console.error("skip (missing): "+d);continue;}
      const children=fs.readdirSync(d,{withFileTypes:true}).filter(e=>e.isDirectory());
      if(children.length&&fs.existsSync(path.join(d,"SKILL.md"))===false)for(const c of children)reports.push(scan(path.join(d,c.name)));
      else reports.push(scan(d));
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
  console.error("Unknown command: "+cmd+"\n\n"+HELP);process.exitCode=3;
}
main().catch(e=>{console.error("skillhold: "+e.message);process.exitCode=3;});
