"use strict";
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const COLOR={PASS:"#16a34a",REVIEW:"#d97706",BLOCK:"#dc2626"};
function card(r){
  const lines=[`SkillHold  ${r.verdict}  ${r.target}`,`${r.counts.high} high · ${r.counts.medium} medium · ${r.counts.low} low`];
  for(const f of r.findings.slice(0,12))lines.push(`[${f.severity}] ${f.rule} ${f.file?f.file+":"+f.line:""} — ${f.why}`);
  if(r.findings.length>12)lines.push(`… and ${r.findings.length-12} more`);
  if(r.hash)lines.push(`sha256 ${r.hash.sha256.slice(0,16)}… (${r.hash.files} files)`);
  return lines.join("\n");
}
function html(reports){
  const list=Array.isArray(reports)?reports:[reports];
  const sections=list.map(r=>`<section><h2><span class="badge" style="background:${COLOR[r.verdict]}">${r.verdict}</span> ${esc(r.target)}</h2>
<p class="meta">${r.counts.high} high · ${r.counts.medium} medium · ${r.counts.low} low · scanned ${esc(r.scannedAt)}${r.hash?` · sha256 <code>${esc(r.hash.sha256)}</code> (${r.hash.files} files, ${r.hash.bytes} bytes)`:""}</p>
${r.findings.length?`<table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Why</th><th>Evidence</th></tr></thead><tbody>${r.findings.map(f=>`<tr><td class="sev ${f.severity}">${f.severity}</td><td><code>${esc(f.rule)}</code></td><td><code>${esc(f.file)}${f.line?":"+f.line:""}</code></td><td>${esc(f.why)}</td><td><code>${esc(f.evidence)}</code></td></tr>`).join("")}</tbody></table>`:"<p>No findings.</p>"}
</section>`).join("\n");
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SkillHold report</title><style>body{font-family:system-ui,sans-serif;max-width:1000px;margin:2rem auto;padding:0 1rem;color:#111827}table{border-collapse:collapse;width:100%;font-size:.9rem}th,td{border:1px solid #e5e7eb;padding:.45rem;text-align:left;vertical-align:top}.badge{color:#fff;padding:.15rem .6rem;border-radius:999px;font-size:.85rem}.meta{color:#6b7280}.sev{font-weight:700}.high{color:#dc2626}.medium{color:#d97706}.low{color:#6b7280}code{word-break:break-all}@media(prefers-color-scheme:dark){body{background:#0b1220;color:#e5e7eb}th,td{border-color:#1f2937}}</style></head>
<body><h1>🛡️ SkillHold report</h1><p>Static pre-install scan. SkillHold never executes scanned code. A PASS is not a guarantee — read the code of anything you install.</p>${sections}</body></html>`;
}
function badge(r){return `https://img.shields.io/badge/SkillHold-${r.verdict}-${COLOR[r.verdict].slice(1)}`;}
function sarif(reports,version="0.0.0"){
  const list=Array.isArray(reports)?reports:[reports];
  const level={high:"error",medium:"warning",low:"note"};
  const rules=[...new Map(list.flatMap(r=>r.findings).map(f=>[f.rule,{id:f.rule,name:f.rule,shortDescription:{text:f.why},fullDescription:{text:f.why},defaultConfiguration:{level:level[f.severity]||"warning"}}])).values()];
  const results=list.flatMap(r=>r.findings.map(f=>({ruleId:f.rule,level:level[f.severity]||"warning",message:{text:`${f.why}${f.evidence?" — "+f.evidence:""}`},locations:[{physicalLocation:{artifactLocation:{uri:f.file||r.target},region:{startLine:Math.max(1,f.line||1)}}}] ,properties:{verdict:r.verdict,target:r.target}})));
  return JSON.stringify({$schema:"https://json.schemastore.org/sarif-2.1.0.json",version:"2.1.0",runs:[{tool:{driver:{name:"SkillHold",version,informationUri:"https://github.com/6afe/skillhold",rules}},results}]},null,2);
}
module.exports={card,html,badge,esc,sarif};
